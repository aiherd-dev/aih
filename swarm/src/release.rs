//! Signed relay releases. Gossip and artifact servers only transport bytes;
//! only genesis release roots authorize them. This is not a TUF implementation.
use crate::{admission, bootstrap::Swarm};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, io::Read};

pub const MAX_MANIFEST_BYTES: usize = 32 * 1024;
pub const MAX_ARTIFACT_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_LIFETIME: u64 = 7 * 24 * 60 * 60;
const DOMAIN: &[u8] = b"aiherd/relay-release/v1\0";

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Channel {
    Canary,
    Stable,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Artifact {
    /// Exact Rust target triple, selected by local configuration, never a path.
    pub target: String,
    /// SHA-256 of the raw executable. No archive extraction or shell commands.
    pub sha256: String,
    pub length: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub version: u32,
    pub swarm: String,
    /// Monotonic across all release roots for this channel. The human version
    /// label is not used for ordering. Root operators coordinate this counter.
    pub sequence: u64,
    pub channel: Channel,
    pub release: String,
    pub issued: u64,
    pub expires: u64,
    pub not_before: u64,
    /// Inclusive supported mesh protocol range.
    pub protocol_min: u32,
    pub protocol_max: u32,
    /// Percentage in basis points: zero pauses installation, 10000 allows all.
    pub rollout_bps: u16,
    pub artifacts: Vec<Artifact>,
}

fn label(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.+".contains(&b))
}

impl Manifest {
    fn validate(&self, swarm: &Swarm) -> Result<(), String> {
        admission::validate_roots(swarm)?;
        if swarm.genesis.version != 2 || self.version != 1 || self.swarm != swarm.id {
            return Err("release belongs to another swarm or protocol".into());
        }
        if self.sequence == 0
            || self.expires <= self.issued
            || self.expires - self.issued > MAX_LIFETIME
            || self.not_before < self.issued
            || self.not_before >= self.expires
            || self.protocol_min == 0
            || self.protocol_max < self.protocol_min
            || self.rollout_bps > 10000
            || !label(&self.release, 64)
            || self.artifacts.is_empty()
            || self.artifacts.len() > 16
        {
            return Err("invalid release sequence, lifetime, rollout or compatibility".into());
        }
        let mut targets = BTreeSet::new();
        for artifact in &self.artifacts {
            admission::decode_key(&artifact.sha256)?;
            if !label(&artifact.target, 128)
                || !targets.insert(&artifact.target)
                || artifact.length == 0
                || artifact.length > MAX_ARTIFACT_BYTES
            {
                return Err("invalid or duplicate release artifact".into());
            }
        }
        Ok(())
    }
}

/// Signature verified, not yet accepted against a durable version floor.
/// Fields stay private so callers cannot alter a verified authorization.
#[derive(Clone)]
pub struct Verified {
    manifest: Manifest,
}

impl Verified {
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    pub fn current(&self, now: u64) -> Result<(), String> {
        if self.manifest.issued > now.saturating_add(30) || self.manifest.expires <= now {
            return Err("release metadata is not current".into());
        }
        Ok(())
    }

    /// Local policy supplies channel, target and protocol. Call again before
    /// installation after a slow download; a successful earlier check can expire.
    pub fn artifact(
        &self,
        channel: Channel,
        target: &str,
        protocol: u32,
        node_id: &str,
        now: u64,
    ) -> Result<&Artifact, String> {
        self.current(now)?;
        let m = &self.manifest;
        let node = admission::decode_key(node_id)?;
        if channel != m.channel
            || now < m.not_before
            || !(m.protocol_min..=m.protocol_max).contains(&protocol)
        {
            return Err("release is not eligible for local channel, protocol or schedule".into());
        }
        let artifact = m
            .artifacts
            .iter()
            .find(|a| a.target == target)
            .ok_or("release does not contain the local target")?;
        // The cohort is stable for this artifact across metadata reissuance
        // and rollout increases. Peers cannot choose a different node ID.
        let mut hash = Sha256::new();
        hash.update(b"aiherd/release-cohort/v1\0");
        hash.update(admission::decode_key(&m.swarm)?);
        hash.update([match channel {
            Channel::Canary => 0,
            Channel::Stable => 1,
        }]);
        hash.update(admission::decode_key(&artifact.sha256)?);
        hash.update(node);
        let digest = hash.finalize();
        let bucket = u64::from_be_bytes(digest[..8].try_into().unwrap()) % 10000;
        if bucket >= u64::from(m.rollout_bps) {
            return Err("node is outside the release rollout cohort".into());
        }
        Ok(artifact)
    }

    /// Bounded streaming verification, independent of the source or filename.
    /// Reads at most signed length + 1 bytes. The caller owns a network deadline.
    pub fn verify_artifact(&self, target: &str, reader: impl Read) -> Result<(), String> {
        let artifact = self
            .manifest
            .artifacts
            .iter()
            .find(|a| a.target == target)
            .ok_or("release does not contain the local target")?;
        let mut reader = reader.take(artifact.length + 1);
        let mut hash = Sha256::new();
        let mut length = 0;
        let mut buffer = [0; 64 * 1024];
        loop {
            let n = reader.read(&mut buffer).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            length += n as u64;
            hash.update(&buffer[..n]);
        }
        if length != artifact.length || admission::hex(&hash.finalize()) != artifact.sha256 {
            return Err("artifact length or SHA-256 mismatch".into());
        }
        Ok(())
    }
}

pub fn sign(key: &SigningKey, manifest: &Manifest, swarm: &Swarm) -> Result<Vec<u8>, String> {
    manifest.validate(swarm)?;
    if !swarm
        .genesis
        .release_roots
        .contains(&admission::hex(key.verifying_key().as_bytes()))
    {
        return Err("signer is not a release root".into());
    }
    let body = serde_json::to_vec(manifest).map_err(|e| e.to_string())?;
    if body.len() + 96 > MAX_MANIFEST_BYTES {
        return Err("release metadata too large".into());
    }
    let mut message = DOMAIN.to_vec();
    message.extend(&body);
    let mut blob = key.verifying_key().to_bytes().to_vec();
    blob.extend(key.sign(&message).to_bytes());
    blob.extend(body);
    Ok(blob)
}

/// Also accepts expired metadata so persisted sequence floors can be checked.
/// Installation needs Store::observe and current local eligibility separately.
pub fn verify(blob: &[u8], swarm: &Swarm) -> Result<Verified, String> {
    if !(97..=MAX_MANIFEST_BYTES).contains(&blob.len()) {
        return Err("invalid release metadata size".into());
    }
    if !swarm
        .genesis
        .release_roots
        .contains(&admission::hex(&blob[..32]))
    {
        return Err("record was not signed by a release root".into());
    }
    let key =
        VerifyingKey::from_bytes(blob[..32].try_into().unwrap()).map_err(|e| e.to_string())?;
    if key.is_weak() {
        return Err("weak release root".into());
    }
    let mut message = DOMAIN.to_vec();
    message.extend(&blob[96..]);
    key.verify_strict(
        &message,
        &Signature::from_bytes(blob[32..96].try_into().unwrap()),
    )
    .map_err(|e| e.to_string())?;
    let manifest: Manifest = serde_json::from_slice(&blob[96..]).map_err(|e| e.to_string())?;
    manifest.validate(swarm)?;
    Ok(Verified { manifest })
}

#[cfg(all(feature = "storage", unix))]
pub mod artifacts;
#[cfg(feature = "storage")]
pub mod store;

#[cfg(test)]
mod tests;
