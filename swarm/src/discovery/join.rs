//! Bounded contact introduction. A receiver challenges the advertised origin
//! before caching it; an announcement alone is never a possession proof.
use super::Contact;
use crate::{
    admission::{self, probe, Challenge, Purpose, Role},
    bootstrap::Swarm,
};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};

pub const MAX_REQUEST_BYTES: usize =
    probe::MAX_REQUEST_BYTES + 2 * admission::MAX_CERTIFICATE_BYTES + 512;
pub const MAX_REPLY_BYTES: usize = probe::MAX_REPLY_BYTES + 256;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub node: probe::Request,
    pub contact: Contact,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reply {
    pub node: probe::Reply,
    /// False means the bounded routing table did not retain this contact.
    pub stored: bool,
    pub proof: String,
}

impl Request {
    pub fn challenge(&self, swarm: &Swarm) -> Result<Challenge, String> {
        let mut challenge = self.node.validate(swarm)?;
        if self.node.target.is_some() || self.node.role != Role::Directory {
            return Err("join requires a directory challenge without lookup target".into());
        }
        self.contact.validate(swarm)?;
        challenge.purpose = Purpose::PeerJoin;
        Ok(challenge)
    }
}

impl Reply {
    fn payload(&self, request: &Request) -> Result<Vec<u8>, String> {
        serde_json::to_vec(&(request, &self.node, self.stored)).map_err(|e| e.to_string())
    }

    pub fn sign(
        key: &SigningKey,
        request: &Request,
        node: probe::Reply,
        stored: bool,
        swarm: &Swarm,
    ) -> Result<Self, String> {
        let challenge = request.challenge(swarm)?;
        let cert = admission::verify_certificate(
            &super::unhex(&node.certificate, admission::MAX_CERTIFICATE_BYTES)?,
            swarm,
        )?;
        if cert.node_key != admission::hex(key.verifying_key().as_bytes()) {
            return Err("join signer does not match certificate".into());
        }
        let mut reply = Self {
            node,
            stored,
            proof: String::new(),
        };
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
    ) -> Result<admission::Admitted, String> {
        let challenge = request.challenge(swarm)?;
        let admitted = store.admit_probe(&request.node, &self.node, swarm, now)?;
        admitted.verify_proof(
            &challenge,
            &self.payload(request)?,
            &super::unhex(&self.proof, 64)?,
        )?;
        Ok(admitted)
    }
}

#[cfg(feature = "network")]
pub mod network;
