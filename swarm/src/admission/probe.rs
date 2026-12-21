//! Public node-key challenge used before clients send traffic to a relay.
//! Nonce generation, deadlines and one-shot use belong to the caller. A proof
//! authenticates an origin; authority permission still needs current policy.
use super::*;

pub const MAX_REQUEST_BYTES: usize = 1024;
pub const MAX_REPLY_BYTES: usize = 2 * 16 * MAX_REVOCATION_BYTES
    + 2 * MAX_CERTIFICATE_BYTES
    + 1024
    + crate::discovery::REPLY_CONTACTS * (2 * MAX_CERTIFICATE_BYTES + 512);

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub version: u32,
    pub swarm: String,
    pub origin: String,
    pub role: Role,
    pub audience: String,
    pub nonce: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reply {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peers: Option<Vec<crate::discovery::Contact>>,
    pub certificate: String,
    pub policies: Vec<String>,
    pub proof: String,
    /// Signed placement withdrawal; permission and existing paths remain valid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drain_until: Option<u64>,
}

impl Request {
    pub fn validate(&self, swarm: &Swarm) -> Result<Challenge, String> {
        if self.version != 1
            || self.swarm != swarm.id
            || swarm.genesis.version != 2
            || self.origin.len() > 256
            || swarm.endpoint(&self.origin)? != self.origin
        {
            return Err("invalid public node challenge namespace or origin".into());
        }
        if let Some(target) = &self.target {
            decode_key(target)?;
            if self.role != Role::Directory {
                return Err("peer lookup requires directory role".into());
            }
        }
        decode_key(&self.audience)?;
        Ok(Challenge {
            swarm: self.swarm.clone(),
            audience: self.audience.clone(),
            nonce: decode_key(&self.nonce)?,
            purpose: if self.target.is_some() {
                Purpose::PeerLookup
            } else {
                Purpose::PublicNodeProbe
            },
        })
    }
}

fn bytes(raw: &str, limit: usize) -> Result<Vec<u8>, String> {
    if raw.len() > limit * 2 || raw.len() % 2 != 0 {
        return Err("node proof field exceeds limit or has invalid hex".into());
    }
    raw.as_bytes()
        .chunks_exact(2)
        .map(|b| {
            fn digit(b: u8) -> Result<u8, String> {
                match b {
                    b'0'..=b'9' => Ok(b - b'0'),
                    b'a'..=b'f' => Ok(b - b'a' + 10),
                    _ => Err("node proof requires lowercase hex".into()),
                }
            }
            Ok(digit(b[0])? * 16 + digit(b[1])?)
        })
        .collect()
}

impl Reply {
    /// Bounds and root signatures are verified before persistence. The role,
    /// time window and durable floors are checked by Store::admit_probe.
    pub(super) fn bundle(&self, swarm: &Swarm) -> Result<(Vec<u8>, Vec<Vec<u8>>, Vec<u8>), String> {
        if let Some(peers) = &self.peers {
            if peers.len() > crate::discovery::REPLY_CONTACTS {
                return Err("too many discovery contacts".into());
            }
            let mut ids = BTreeSet::new();
            for peer in peers {
                peer.validate(swarm)?;
                if !ids.insert(&peer.node_id) {
                    return Err("duplicate discovery contact".into());
                }
            }
        }
        if self.policies.len() != swarm.genesis.admission_roots.len() {
            return Err("node proof must carry one snapshot per admission root".into());
        }
        let certificate = bytes(&self.certificate, MAX_CERTIFICATE_BYTES)?;
        verify_certificate(&certificate, swarm)?;
        let mut roots = BTreeSet::new();
        let mut policies = Vec::new();
        for raw in &self.policies {
            let blob = bytes(raw, MAX_REVOCATION_BYTES)?;
            let (root, _) = verify_revocations(&blob, swarm)?;
            if !roots.insert(root) {
                return Err("duplicate policy root in node proof".into());
            }
            policies.push(blob);
        }
        let proof = bytes(&self.proof, 64)?;
        if proof.len() != 64 {
            return Err("invalid node proof signature size".into());
        }
        Ok((certificate, policies, proof))
    }

    pub(super) fn payload(&self, request: &Request) -> Result<Vec<u8>, String> {
        match (&request.target, &self.peers) {
            (Some(target), Some(peers)) => {
                return serde_json::to_vec(&(
                    &request.origin,
                    request.role,
                    &self.certificate,
                    &self.policies,
                    self.drain_until,
                    target,
                    peers,
                ))
                .map_err(|e| e.to_string())
            }
            (None, None) => {}
            _ => return Err("node proof lookup capability mismatch".into()),
        }
        // Typed canonical encoding binds the exact certificate/snapshot bytes,
        // requested role and origin, independent of outer JSON whitespace.
        if let Some(deadline) = self.drain_until {
            return serde_json::to_vec(&(
                &request.origin,
                request.role,
                &self.certificate,
                &self.policies,
                deadline,
            ))
            .map_err(|e| e.to_string());
        }
        serde_json::to_vec(&(
            &request.origin,
            request.role,
            &self.certificate,
            &self.policies,
        ))
        .map_err(|e| e.to_string())
    }

    pub fn sign(
        key: &SigningKey,
        request: &Request,
        certificate: &[u8],
        policies: &[Vec<u8>],
        swarm: &Swarm,
    ) -> Result<Self, String> {
        Self::sign_with_drain(key, request, certificate, policies, swarm, None)
    }

    pub fn sign_with_drain(
        key: &SigningKey,
        request: &Request,
        certificate: &[u8],
        policies: &[Vec<u8>],
        swarm: &Swarm,
        drain_until: Option<u64>,
    ) -> Result<Self, String> {
        Self::sign_with_peers(
            key,
            request,
            certificate,
            policies,
            swarm,
            drain_until,
            None,
        )
    }

    pub fn sign_with_peers(
        key: &SigningKey,
        request: &Request,
        certificate: &[u8],
        policies: &[Vec<u8>],
        swarm: &Swarm,
        drain_until: Option<u64>,
        peers: Option<Vec<crate::discovery::Contact>>,
    ) -> Result<Self, String> {
        let challenge = request.validate(swarm)?;
        let cert = verify_certificate(certificate, swarm)?;
        if cert.node_key != hex(key.verifying_key().as_bytes()) {
            return Err("node proof signing key does not match certificate".into());
        }
        let mut reply = Self {
            peers,
            drain_until,
            certificate: hex(certificate),
            policies: policies.iter().map(|b| hex(b)).collect(),
            proof: "00".repeat(64),
        };
        reply.bundle(swarm)?;
        reply.proof = hex(&prove(key, &challenge, &reply.payload(request)?)?);
        Ok(reply)
    }
}
