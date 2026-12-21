//! Root-signed node permissions and fail-closed revocation policy.
//!
//! A certificate grants permission; it is public and is NOT proof that the
//! presenter holds the node's private key. A transport must also verify a
//! fresh, audience-bound proof of possession before accepting a connection.
use crate::bootstrap::Swarm;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_CERTIFICATE_BYTES: usize = 2048;
pub const MAX_REVOCATION_BYTES: usize = 64 * 1024;
pub const MAX_CERTIFICATES: usize = 4096;
pub const MAX_REVOCATIONS: usize = 512;
pub const MAX_CERTIFICATE_TTL: u64 = 30 * 24 * 60 * 60;
pub const MAX_POLICY_TTL: u64 = 24 * 60 * 60;
const CLOCK_SKEW: u64 = 30;
const CERTIFICATE_DOMAIN: &[u8] = b"aiherd/node-admission/v1\0";
const REVOCATION_DOMAIN: &[u8] = b"aiherd/node-revocations/v1\0";
const PROOF_DOMAIN: &[u8] = b"aiherd/node-possession/v1\0";

/// A transport issues an unpredictable, single-use challenge and consumes it
/// after verifying a proof. Keeping a challenge fresh is the transport's job;
/// a valid signature by itself does not prevent replay of the same exchange.
pub struct Challenge {
    pub swarm: String,
    /// Receiving node ID, or a random client/session ID of the same size.
    pub audience: String,
    pub nonce: [u8; 32],
    pub purpose: Purpose,
}

#[derive(Clone, Copy)]
pub enum Purpose {
    NodeProbe = 1,
    GossipRequest = 2,
    GossipResponse = 3,
    GossipChallenge = 4,
    PublicNodeProbe = 5,
    PeerLookup = 6,
    DirectoryRead = 7,
    DirectoryWrite = 8,
    PeerJoin = 9,
    RecordRead = 10,
    RecordWrite = 11,
    RouteRead = 12,
    RouteWrite = 13,
}

fn proof_message(challenge: &Challenge, payload: &[u8]) -> Result<Vec<u8>, String> {
    let mut message = PROOF_DOMAIN.to_vec();
    message.extend(decode_key(&challenge.swarm)?);
    message.extend(decode_key(&challenge.audience)?);
    message.extend(challenge.nonce);
    message.push(challenge.purpose as u8);
    message.extend(Sha256::digest(payload));
    Ok(message)
}

pub fn prove(key: &SigningKey, challenge: &Challenge, payload: &[u8]) -> Result<[u8; 64], String> {
    Ok(key.sign(&proof_message(challenge, payload)?).to_bytes())
}

/// One permission decision. Obtain a new decision for each operation rather
/// than retaining it across revocation-policy updates.
pub struct Admitted {
    certificate: Certificate,
}

impl Admitted {
    pub fn certificate(&self) -> &Certificate {
        &self.certificate
    }

    pub fn verify_proof(
        &self,
        challenge: &Challenge,
        payload: &[u8],
        signature: &[u8],
    ) -> Result<(), String> {
        if challenge.swarm != self.certificate.swarm {
            return Err("possession proof belongs to another swarm".into());
        }
        let signature = Signature::from_slice(signature).map_err(|e| e.to_string())?;
        public_key(&self.certificate.node_key)?
            .verify_strict(&proof_message(challenge, payload)?, &signature)
            .map_err(|e| e.to_string())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Mesh,
    Relay,
    Directory,
    Artifact,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Certificate {
    pub version: u32,
    pub swarm: String,
    /// Monotonic for this node key, including changes of issuing root.
    pub sequence: u64,
    pub issued: u64,
    pub expires: u64,
    pub node_key: String,
    /// Authority-assigned stable group ID; not another signing authority.
    pub operator: String,
    pub failure_domain: String,
    pub origins: Vec<String>,
    pub roles: Vec<Role>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Revocations {
    pub version: u32,
    pub swarm: String,
    /// Each admission root publishes its own complete, monotonic snapshot.
    pub sequence: u64,
    pub issued: u64,
    pub expires: u64,
    /// SHA-256 of the raw node public key, as returned by `node_id`.
    pub node_ids: Vec<String>,
    pub operators: Vec<String>,
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn decode_key(raw: &str) -> Result<[u8; 32], String> {
    if raw.len() != 64
        || !raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("expected a lowercase 32-byte hex key or ID".into());
    }
    let mut out = [0; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&raw[i * 2..i * 2 + 2], 16).unwrap();
    }
    Ok(out)
}

fn public_key(raw: &str) -> Result<VerifyingKey, String> {
    let key = VerifyingKey::from_bytes(&decode_key(raw)?).map_err(|e| e.to_string())?;
    if key.is_weak() {
        return Err("weak Ed25519 public key".into());
    }
    Ok(key)
}

pub fn node_id(node_key: &str) -> Result<String, String> {
    Ok(hex(&Sha256::digest(public_key(node_key)?.as_bytes())))
}

/// Admission must not accidentally grant update-signing authority or use an
/// unusable root. Kept separate from legacy genesis parsing during migration.
pub fn validate_roots(swarm: &Swarm) -> Result<(), String> {
    let mut seen = BTreeSet::new();
    for key in swarm
        .genesis
        .admission_roots
        .iter()
        .chain(&swarm.genesis.release_roots)
    {
        public_key(key)?;
        if !seen.insert(key) {
            return Err("admission and release roots must be distinct and unique".into());
        }
    }
    Ok(())
}

fn lifetime(sequence: u64, issued: u64, expires: u64, ttl: u64) -> Result<(), String> {
    if sequence == 0 || expires <= issued || expires - issued > ttl {
        return Err("invalid authority sequence or lifetime".into());
    }
    Ok(())
}

fn fresh(issued: u64, expires: u64, now: u64) -> Result<(), String> {
    if issued > now.saturating_add(CLOCK_SKEW) || expires <= now {
        return Err("authority record is not current".into());
    }
    Ok(())
}

impl Certificate {
    fn validate(&self, swarm: &Swarm) -> Result<(), String> {
        lifetime(
            self.sequence,
            self.issued,
            self.expires,
            MAX_CERTIFICATE_TTL,
        )?;
        if self.version != 1 || self.swarm != swarm.id {
            return Err("admission certificate belongs to another protocol or swarm".into());
        }
        public_key(&self.node_key)?;
        decode_key(&self.operator)?;
        if swarm.genesis.admission_roots.contains(&self.node_key)
            || swarm.genesis.release_roots.contains(&self.node_key)
        {
            return Err("a node key must not be an authority key".into());
        }
        if self.failure_domain.is_empty()
            || self.failure_domain.len() > 128
            || !self
                .failure_domain
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
            || self.origins.is_empty()
            || self.origins.len() > 4
            || self.roles.is_empty()
            || self.roles.len() > 4
            || self.roles.iter().collect::<BTreeSet<_>>().len() != self.roles.len()
        {
            return Err("invalid admission roles, origins or failure domain".into());
        }
        let mut seen = BTreeSet::new();
        for origin in &self.origins {
            if origin.len() > 256 || &swarm.endpoint(origin)? != origin || !seen.insert(origin) {
                return Err("admission origins must be distinct normalized swarm origins".into());
            }
        }
        Ok(())
    }
}

impl Revocations {
    fn validate(&self, swarm: &Swarm) -> Result<(), String> {
        lifetime(self.sequence, self.issued, self.expires, MAX_POLICY_TTL)?;
        if self.version != 1
            || self.swarm != swarm.id
            || self.node_ids.len() + self.operators.len() > MAX_REVOCATIONS
        {
            return Err("invalid revocation namespace or size".into());
        }
        for entries in [&self.node_ids, &self.operators] {
            for entry in entries {
                decode_key(entry)?;
            }
            if entries.windows(2).any(|p| p[0] >= p[1]) {
                return Err("revocation lists must be sorted and unique".into());
            }
        }
        Ok(())
    }
}

// Wire: authority public key(32) | Ed25519 signature(64) | exact JSON bytes.
fn sign<T: Serialize>(
    key: &SigningKey,
    body: &T,
    domain: &[u8],
    limit: usize,
) -> Result<Vec<u8>, String> {
    let body = serde_json::to_vec(body).map_err(|e| e.to_string())?;
    if body.len() + 96 > limit {
        return Err("authority record exceeds byte limit".into());
    }
    let mut message = domain.to_vec();
    message.extend(&body);
    let mut blob = key.verifying_key().to_bytes().to_vec();
    blob.extend(key.sign(&message).to_bytes());
    blob.extend(body);
    Ok(blob)
}

fn verify<T: DeserializeOwned>(
    blob: &[u8],
    swarm: &Swarm,
    domain: &[u8],
    limit: usize,
) -> Result<(String, T), String> {
    if !(97..=limit).contains(&blob.len()) {
        return Err("invalid authority record size".into());
    }
    let issuer = hex(&blob[..32]);
    if !swarm.genesis.admission_roots.contains(&issuer) {
        return Err("record was not signed by an admission root".into());
    }
    let key = public_key(&issuer)?;
    let mut message = domain.to_vec();
    message.extend(&blob[96..]);
    key.verify_strict(
        &message,
        &Signature::from_bytes(blob[32..96].try_into().unwrap()),
    )
    .map_err(|e| e.to_string())?;
    let body = serde_json::from_slice(&blob[96..]).map_err(|e| e.to_string())?;
    Ok((issuer, body))
}

pub fn sign_certificate(
    key: &SigningKey,
    certificate: &Certificate,
    swarm: &Swarm,
) -> Result<Vec<u8>, String> {
    validate_roots(swarm)?;
    if !swarm
        .genesis
        .admission_roots
        .contains(&hex(key.verifying_key().as_bytes()))
    {
        return Err("signer is not an admission root".into());
    }
    certificate.validate(swarm)?;
    sign(key, certificate, CERTIFICATE_DOMAIN, MAX_CERTIFICATE_BYTES)
}

/// Verifies expired records too: their durable sequence floors must survive.
pub fn verify_certificate(blob: &[u8], swarm: &Swarm) -> Result<Certificate, String> {
    let (_, certificate): (_, Certificate) =
        verify(blob, swarm, CERTIFICATE_DOMAIN, MAX_CERTIFICATE_BYTES)?;
    certificate.validate(swarm)?;
    Ok(certificate)
}

pub fn sign_revocations(
    key: &SigningKey,
    policy: &Revocations,
    swarm: &Swarm,
) -> Result<Vec<u8>, String> {
    validate_roots(swarm)?;
    if !swarm
        .genesis
        .admission_roots
        .contains(&hex(key.verifying_key().as_bytes()))
    {
        return Err("signer is not an admission root".into());
    }
    policy.validate(swarm)?;
    sign(key, policy, REVOCATION_DOMAIN, MAX_REVOCATION_BYTES)
}

pub fn verify_revocations(blob: &[u8], swarm: &Swarm) -> Result<(String, Revocations), String> {
    let (issuer, policy): (_, Revocations) =
        verify(blob, swarm, REVOCATION_DOMAIN, MAX_REVOCATION_BYTES)?;
    policy.validate(swarm)?;
    Ok((issuer, policy))
}

/// Validated authority records, including expired records needed for rollback
/// protection. No expiry-based garbage collection: forgetting a floor can
/// revive a superseded permission. Exhaustion fails closed.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    version: u32,
    swarm: String,
    certificates: BTreeMap<String, Vec<u8>>,
    revocations: BTreeMap<String, Vec<u8>>,
}

impl Policy {
    pub fn revocation_blobs(&self) -> Vec<Vec<u8>> {
        self.revocations.values().cloned().collect()
    }
    pub fn new(swarm: &Swarm) -> Result<Self, String> {
        validate_roots(swarm)?;
        Ok(Self {
            version: 1,
            swarm: swarm.id.clone(),
            certificates: BTreeMap::new(),
            revocations: BTreeMap::new(),
        })
    }

    fn context(&self, swarm: &Swarm) -> Result<(), String> {
        validate_roots(swarm)?;
        if self.version != 1 || self.swarm != swarm.id {
            return Err("admission state belongs to another protocol or swarm".into());
        }
        if self.certificates.len() > MAX_CERTIFICATES
            || self.revocations.len() > swarm.genesis.admission_roots.len()
        {
            return Err("admission state exceeds capacity".into());
        }
        Ok(())
    }

    /// Reverify persisted records, without discarding expired floors.
    pub fn validate(&self, swarm: &Swarm) -> Result<(), String> {
        self.context(swarm)?;
        for (id, blob) in &self.certificates {
            let certificate = verify_certificate(blob, swarm)?;
            if &node_id(&certificate.node_key)? != id {
                return Err("admission state node ID mismatch".into());
            }
        }
        for (issuer, blob) in &self.revocations {
            if &verify_revocations(blob, swarm)?.0 != issuer {
                return Err("admission state issuer mismatch".into());
            }
        }
        Ok(())
    }

    pub fn observe_certificate(
        &mut self,
        blob: Vec<u8>,
        swarm: &Swarm,
        now: u64,
    ) -> Result<bool, String> {
        self.context(swarm)?;
        let new = verify_certificate(&blob, swarm)?;
        fresh(new.issued, new.expires, now)?;
        let id = node_id(&new.node_key)?;
        if let Some(old) = self.certificates.get(&id) {
            if old == &blob {
                return Ok(false);
            }
            if verify_certificate(old, swarm)?.sequence >= new.sequence {
                return Err("admission certificate rollback or equal-sequence conflict".into());
            }
        } else if self.certificates.len() >= MAX_CERTIFICATES {
            return Err("admission certificate capacity exhausted".into());
        }
        self.certificates.insert(id, blob);
        Ok(true)
    }

    pub fn observe_revocations(
        &mut self,
        blob: Vec<u8>,
        swarm: &Swarm,
        now: u64,
    ) -> Result<bool, String> {
        self.context(swarm)?;
        let (issuer, new) = verify_revocations(&blob, swarm)?;
        fresh(new.issued, new.expires, now)?;
        if let Some(old) = self.revocations.get(&issuer) {
            if old == &blob {
                return Ok(false);
            }
            if verify_revocations(old, swarm)?.1.sequence >= new.sequence {
                return Err("revocation policy rollback or equal-sequence conflict".into());
            }
        }
        self.revocations.insert(issuer, blob);
        Ok(true)
    }

    /// Permission only. The transport still needs a fresh proof of possession.
    /// The exact certificate must first be observed (and durably persisted by
    /// native consumers), so an old role grant cannot return after a restart.
    pub fn authorize(
        &self,
        blob: &[u8],
        swarm: &Swarm,
        role: Role,
        origin: &str,
        now: u64,
    ) -> Result<Admitted, String> {
        self.context(swarm)?;
        let certificate = verify_certificate(blob, swarm)?;
        fresh(certificate.issued, certificate.expires, now)?;
        if self
            .certificates
            .get(&node_id(&certificate.node_key)?)
            .map(Vec::as_slice)
            != Some(blob)
        {
            return Err("admission certificate is not the current observed grant".into());
        }
        if !certificate.roles.contains(&role) || !certificate.origins.iter().any(|o| o == origin) {
            return Err("node is not admitted for this role and origin".into());
        }
        for root in &swarm.genesis.admission_roots {
            let blob = self
                .revocations
                .get(root)
                .ok_or("missing current revocation policy")?;
            let (_, policy) = verify_revocations(blob, swarm)?;
            fresh(policy.issued, policy.expires, now)?;
            if policy.node_ids.contains(&node_id(&certificate.node_key)?)
                || policy.operators.contains(&certificate.operator)
            {
                return Err("node or operator has been revoked".into());
            }
        }
        Ok(Admitted { certificate })
    }
}

#[cfg(test)]
mod tests;

#[cfg(feature = "storage")]
pub mod store;

pub mod pinned;
pub mod probe;
