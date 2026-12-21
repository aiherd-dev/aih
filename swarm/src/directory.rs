//! Direct signed-data replicas, separate from gossip. These are expiring caches;
//! clients retain their durable sequence floors and end-to-end location pins.
use crate::{
    admission::{self, probe, Challenge, Purpose, Role},
    bootstrap::Swarm,
    location,
};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const MAX_REQUEST_BYTES: usize = probe::MAX_REQUEST_BYTES + 2 * location::MAX_BYTES + 256;
pub const MAX_REPLY_BYTES: usize = probe::MAX_REPLY_BYTES + 2 * location::MAX_BYTES + 256;
pub const MAX_RECORDS: usize = 10_000;
pub const REPLICAS: usize = 3;
pub const MAX_RECORD_BYTES: usize = 1024;
pub const MAX_RECORD_TTL: u64 = 25 * 3600;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    #[default]
    Location,
    EncryptionRecord,
    Route,
}

struct Metadata {
    sequence: u64,
    expiry: u64,
    valid_after: u64,
}

impl Kind {
    fn is_location(&self) -> bool {
        *self == Self::Location
    }
    pub fn endpoint(self) -> &'static str {
        match self {
            Self::Location => "/v3/location",
            Self::EncryptionRecord => "/v3/record",
            Self::Route => "/v3/route",
        }
    }
    pub fn max_bytes(self) -> usize {
        match self {
            Self::Location | Self::Route => location::MAX_BYTES,
            Self::EncryptionRecord => MAX_RECORD_BYTES,
        }
    }
    pub fn target(self, key: &str) -> Result<[u8; 32], String> {
        use sha2::{Digest, Sha256};
        match self {
            Self::Location => admission::decode_key(key),
            Self::EncryptionRecord | Self::Route => {
                let bytes = crate::discovery::unhex(key, 16)?;
                if bytes.len() != 16 {
                    return Err("invalid directory routing ID".into());
                }
                let mut digest = Sha256::new();
                digest.update(if self == Self::Route {
                    b"aiherd/route-replicas/v1\0".as_slice()
                } else {
                    b"aiherd/encryption-record-replicas/v1\0".as_slice()
                });
                digest.update(bytes);
                Ok(digest.finalize().into())
            }
        }
    }
    fn max_ttl(self) -> u64 {
        match self {
            Self::Location | Self::Route => location::MAX_TTL,
            Self::EncryptionRecord => MAX_RECORD_TTL,
        }
    }
    fn verified(self, swarm: &Swarm, key: &str, blob: &[u8], now: u64) -> Result<Metadata, String> {
        self.target(key)?;
        if blob.len() > self.max_bytes() {
            return Err("directory value exceeds byte limit".into());
        }
        match self {
            Self::Location | Self::Route => {
                let record = if self == Self::Route {
                    let record = crate::route::verify(blob, key, &swarm.id)?;
                    if !record.fresh(now)
                        || record
                            .body
                            .relays
                            .iter()
                            .any(|r| swarm.endpoint(r).is_err())
                    {
                        return Err("unusable directory route lease".into());
                    }
                    record
                } else {
                    verified(swarm, key, blob, now)?
                };
                Ok(Metadata {
                    sequence: record.sequence,
                    expiry: record.expiry,
                    valid_after: record.body.issued.saturating_sub(30),
                })
            }
            Self::EncryptionRecord => {
                let record = aih_ohttp::verify_record(key, blob, now).map_err(|e| e.to_string())?;
                if record.expiry > now.saturating_add(MAX_RECORD_TTL + 30) {
                    return Err("encryption record lifetime exceeds limit".into());
                }
                Ok(Metadata {
                    sequence: record.seq,
                    expiry: record.expiry,
                    valid_after: record.expiry.saturating_sub(MAX_RECORD_TTL + 30),
                })
            }
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub node: probe::Request,
    pub key: String,
    /// None reads; Some publishes these exact signed value bytes.
    pub value: Option<String>,
    // Omit the default so existing location signatures/wire bytes stay valid.
    #[serde(default, skip_serializing_if = "Kind::is_location")]
    pub kind: Kind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Found,
    Missing,
    Stored,
    Stale,
    Full,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reply {
    pub node: probe::Reply,
    pub status: Status,
    pub value: Option<String>,
    pub proof: String,
}

pub fn verified(
    swarm: &Swarm,
    key: &str,
    blob: &[u8],
    now: u64,
) -> Result<location::Location, String> {
    admission::decode_key(key)?;
    let record = location::verify(blob, key, &swarm.id)?;
    if !record.fresh(now)
        || record
            .body
            .relays
            .iter()
            .any(|r| swarm.endpoint(r).is_err())
    {
        return Err("unusable directory location lease".into());
    }
    Ok(record)
}

impl Request {
    pub fn challenge(&self, swarm: &Swarm) -> Result<Challenge, String> {
        let mut challenge = self.node.validate(swarm)?;
        if self.node.target.is_some() || self.node.role != Role::Directory {
            return Err("location replicas require a directory challenge".into());
        }
        self.kind.target(&self.key)?;
        if let Some(value) = &self.value {
            crate::discovery::unhex(value, self.kind.max_bytes())?;
        }
        challenge.purpose = match (self.kind, self.value.is_some()) {
            (Kind::Location, true) => Purpose::DirectoryWrite,
            (Kind::Location, false) => Purpose::DirectoryRead,
            (Kind::EncryptionRecord, true) => Purpose::RecordWrite,
            (Kind::EncryptionRecord, false) => Purpose::RecordRead,
            (Kind::Route, true) => Purpose::RouteWrite,
            (Kind::Route, false) => Purpose::RouteRead,
        };
        Ok(challenge)
    }
}

impl Reply {
    fn payload(&self, request: &Request) -> Result<Vec<u8>, String> {
        serde_json::to_vec(&(request, &self.node, self.status, &self.value))
            .map_err(|e| e.to_string())
    }
    fn shape(&self, request: &Request, swarm: &Swarm, now: u64) -> Result<Option<Vec<u8>>, String> {
        match (request.value.is_some(), self.status, &self.value) {
            (false, Status::Found, Some(raw)) => {
                let blob = crate::discovery::unhex(raw, request.kind.max_bytes())?;
                request.kind.verified(swarm, &request.key, &blob, now)?;
                Ok(Some(blob))
            }
            (true, Status::Stored, None) => {
                let blob = crate::discovery::unhex(
                    request.value.as_ref().unwrap(),
                    request.kind.max_bytes(),
                )?;
                request.kind.verified(swarm, &request.key, &blob, now)?;
                Ok(None)
            }
            (false, Status::Missing, None) | (true, Status::Stale | Status::Full, None) => Ok(None),
            _ => Err("invalid directory response shape".into()),
        }
    }
    pub fn sign(
        key: &SigningKey,
        request: &Request,
        node: probe::Reply,
        status: Status,
        value: Option<Vec<u8>>,
        swarm: &Swarm,
        now: u64,
    ) -> Result<Self, String> {
        let challenge = request.challenge(swarm)?;
        let cert = admission::verify_certificate(
            &crate::discovery::unhex(&node.certificate, admission::MAX_CERTIFICATE_BYTES)?,
            swarm,
        )?;
        if cert.node_key != admission::hex(key.verifying_key().as_bytes()) {
            return Err("directory signer does not match certificate".into());
        }
        let mut reply = Self {
            node,
            status,
            value: value.map(|v| admission::hex(&v)),
            proof: String::new(),
        };
        reply.shape(request, swarm, now)?;
        reply.proof = admission::hex(&admission::prove(
            key,
            &challenge,
            &reply.payload(request)?,
        )?);
        Ok(reply)
    }
    #[cfg(feature = "storage")]
    pub fn verify(
        &self,
        request: &Request,
        swarm: &Swarm,
        store: &admission::store::Store,
        now: u64,
    ) -> Result<Option<Vec<u8>>, String> {
        let challenge = request.challenge(swarm)?;
        let proof = crate::discovery::unhex(&self.proof, 64)?;
        let admitted = store.admit_probe(&request.node, &self.node, swarm, now)?;
        admitted.verify_proof(&challenge, &self.payload(request)?, &proof)?;
        self.shape(request, swarm, now)
    }
}

/// Choose by signed version after collecting replies, so response order cannot
/// let a conflict at an obsolete version mask a newer unambiguous lease.
pub fn newest(
    swarm: &Swarm,
    key: &str,
    copies: Vec<Vec<u8>>,
    now: u64,
) -> Result<Option<Vec<u8>>, String> {
    newest_kind(Kind::Location, swarm, key, copies, now)
}

pub fn newest_kind(
    kind: Kind,
    swarm: &Swarm,
    key: &str,
    copies: Vec<Vec<u8>>,
    now: u64,
) -> Result<Option<Vec<u8>>, String> {
    let mut valid: Vec<_> = copies
        .into_iter()
        .filter_map(|blob| {
            kind.verified(swarm, key, &blob, now)
                .ok()
                .map(|record| (record.sequence, blob))
        })
        .collect();
    valid.sort_by_key(|(sequence, _)| std::cmp::Reverse(*sequence));
    let Some((sequence, blob)) = valid.first() else {
        return Ok(None);
    };
    if valid
        .iter()
        .skip(1)
        .take_while(|(s, _)| s == sequence)
        .any(|(_, other)| other != blob)
    {
        return Err("conflicting directory records at equal sequence".into());
    }
    Ok(Some(blob.clone()))
}

struct Entry {
    blob: Vec<u8>,
    record: Metadata,
}

/// Volatile replica cache. No global replication and no forwarding on reads or
/// writes. Floors outlive a lease by one maximum TTL plus clock skew; durable
/// client floors remain necessary after replica retirement or process restart.
pub struct Replicas {
    kind: Kind,
    capacity: usize,
    entries: BTreeMap<String, Entry>,
    next_gc: u64,
}
impl Default for Replicas {
    fn default() -> Self {
        Self::new(MAX_RECORDS)
    }
}
impl Replicas {
    pub fn new(capacity: usize) -> Self {
        Self::for_kind(Kind::Location, capacity)
    }
    pub fn for_kind(kind: Kind, capacity: usize) -> Self {
        Self {
            kind,
            capacity: capacity.min(MAX_RECORDS),
            entries: BTreeMap::new(),
            next_gc: 0,
        }
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn get(&self, key: &str, now: u64) -> Option<Vec<u8>> {
        self.entries
            .get(key)
            .filter(|e| now < e.record.expiry && now >= e.record.valid_after)
            .map(|e| e.blob.clone())
    }
    pub fn put(
        &mut self,
        swarm: &Swarm,
        key: &str,
        blob: Vec<u8>,
        now: u64,
    ) -> Result<Status, String> {
        let record = self.kind.verified(swarm, key, &blob, now)?;
        if now >= self.next_gc {
            self.entries
                .retain(|_, e| now <= e.record.expiry.saturating_add(self.kind.max_ttl() + 30));
            self.next_gc = now.saturating_add(30);
        }
        if let Some(old) = self.entries.get(key) {
            if old.blob == blob {
                return Ok(Status::Stored);
            }
            if old.record.sequence >= record.sequence {
                return Ok(Status::Stale);
            }
        } else if self.entries.len() >= self.capacity {
            return Ok(Status::Full);
        }
        self.entries.insert(key.into(), Entry { blob, record });
        Ok(Status::Stored)
    }
}

fn independent(certificates: &[&admission::Certificate]) -> bool {
    for (i, a) in certificates.iter().enumerate() {
        for b in &certificates[i + 1..] {
            if a.node_key == b.node_key
                || a.operator == b.operator
                || a.failure_domain == b.failure_domain
            {
                return false;
            }
        }
    }
    true
}

/// Closest feasible triple among at most eight certificate-bound hints. This
/// is placement only, not possession/current admission; RPCs prove those again.
pub fn placement(
    swarm: &Swarm,
    target: &[u8; 32],
    contacts: &[crate::discovery::Contact],
) -> Result<Vec<crate::discovery::Contact>, String> {
    if contacts.len() > crate::discovery::REPLY_CONTACTS {
        return Err("too many placement candidates".into());
    }
    let mut nodes = Vec::new();
    for contact in contacts {
        let checked = contact.validate(swarm)?;
        let cert = admission::verify_certificate(checked.certificate(), swarm)?;
        nodes.push((
            crate::discovery::distance(target, &checked.id()),
            contact.clone(),
            cert,
        ));
    }
    nodes.sort_by_key(|n| n.0);
    // Exhaustive triples avoid greedy failures when an operator has nodes in
    // several domains. At most 56 triples, with deterministic XOR tie ordering.
    for a in 0..nodes.len() {
        for b in a + 1..nodes.len() {
            for c in b + 1..nodes.len() {
                let indices = [a, b, c];
                if independent(&indices.iter().map(|i| &nodes[*i].2).collect::<Vec<_>>()) {
                    return Ok(indices.into_iter().map(|i| nodes[i].1.clone()).collect());
                }
            }
        }
    }
    Err("three independent directory replicas are unavailable".into())
}

#[cfg(feature = "network")]
pub mod network;

#[cfg(test)]
mod tests;
