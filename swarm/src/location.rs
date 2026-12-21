//! Short-lived herd locations signed by a dedicated, client-pinned key.
//! Wire: public key(32) | signature(64) | sequence(8) | expiry(8) | JSON.
//! The key's hash is the directory key; it is not the canonical herd ID.
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const MAX_BYTES: usize = 2048;
pub const MAX_RELAYS: usize = 4;
pub const MAX_TTL: u64 = 120;
const DOMAIN: &[u8] = b"aiherd/location/v1\0";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Body {
    pub version: u32,
    pub swarm: String,
    pub herd: String,
    pub issued: u64,
    pub min_protocol: u32,
    pub max_protocol: u32,
    /// Preferred first. Empty means no recently verified attachments.
    pub relays: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Location {
    pub sequence: u64,
    pub expiry: u64,
    pub body: Body,
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

impl Location {
    fn validate(&self) -> Result<(), String> {
        let b = &self.body;
        if b.version != 1
            || !is_hex(&b.swarm, 64)
            || !is_hex(&b.herd, 32)
            || self.sequence == 0
            || self.expiry <= b.issued
            || self.expiry - b.issued > MAX_TTL
            || b.relays.len() > MAX_RELAYS
            || b.min_protocol == 0
            || b.min_protocol > b.max_protocol
        {
            return Err("invalid location fields".into());
        }
        let mut seen = std::collections::HashSet::new();
        for origin in &b.relays {
            if origin.len() > 256 {
                return Err("location origin too long".into());
            }
            let normalized = crate::bootstrap::endpoint(origin, false)
                .or_else(|_| crate::bootstrap::endpoint(origin, true))?;
            if &normalized != origin || !seen.insert(origin) {
                return Err("location origins must be distinct normalized origins".into());
            }
        }
        Ok(())
    }

    pub fn fresh(&self, now: u64) -> bool {
        self.expiry > now && self.body.issued <= now.saturating_add(30)
    }
}

pub fn key_id(blob: &[u8]) -> Result<String, String> {
    let key = blob.get(..32).ok_or("location has no signing key")?;
    Ok(Sha256::digest(key)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

pub fn sign(key: &SigningKey, location: &Location) -> Result<Vec<u8>, String> {
    sign_domain(key, location, DOMAIN)
}

pub(crate) fn sign_domain(
    key: &SigningKey,
    location: &Location,
    domain: &[u8],
) -> Result<Vec<u8>, String> {
    location.validate()?;
    let mut body = location.sequence.to_be_bytes().to_vec();
    body.extend(location.expiry.to_be_bytes());
    body.extend(serde_json::to_vec(&location.body).map_err(|e| e.to_string())?);
    if body.len() + 96 > MAX_BYTES {
        return Err("location exceeds byte limit".into());
    }
    let mut signed = domain.to_vec();
    signed.extend(&body);
    let mut blob = key.verifying_key().to_bytes().to_vec();
    blob.extend(key.sign(&signed).to_bytes());
    blob.extend(body);
    Ok(blob)
}

/// Verify integrity and namespace, including expired records so a client's
/// persisted sequence floor survives expiry. Call `fresh` before publication
/// or serving and before treating the addresses as current locations.
pub fn verify(blob: &[u8], expected_key: &str, swarm: &str) -> Result<Location, String> {
    verify_domain(blob, expected_key, swarm, DOMAIN)
}

pub(crate) fn verify_domain(
    blob: &[u8],
    expected_key: &str,
    swarm: &str,
    domain: &[u8],
) -> Result<Location, String> {
    if !(112..=MAX_BYTES).contains(&blob.len()) || key_id(blob)? != expected_key {
        return Err("invalid location size or signing key".into());
    }
    let key =
        VerifyingKey::from_bytes(blob[..32].try_into().unwrap()).map_err(|e| e.to_string())?;
    let signature = Signature::from_bytes(blob[32..96].try_into().unwrap());
    let mut signed = domain.to_vec();
    signed.extend(&blob[96..]);
    key.verify_strict(&signed, &signature)
        .map_err(|e| e.to_string())?;
    let location = Location {
        sequence: u64::from_be_bytes(blob[96..104].try_into().unwrap()),
        expiry: u64::from_be_bytes(blob[104..112].try_into().unwrap()),
        body: serde_json::from_slice(&blob[112..]).map_err(|e| e.to_string())?,
    };
    location.validate()?;
    if location.body.swarm != swarm {
        return Err("location belongs to a different swarm".into());
    }
    Ok(location)
}

/// One client pin. Only an authenticated herd response can establish it;
/// network records may advance the sequence but cannot establish/change a key.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pin {
    pub key: String,
    pub blob: Vec<u8>,
}

impl Pin {
    pub fn from_authenticated(
        blob: Vec<u8>,
        herd: &str,
        swarm: &str,
        now: u64,
    ) -> Result<Self, String> {
        let key = key_id(&blob)?;
        let location = verify(&blob, &key, swarm)?;
        if location.body.herd != herd || !location.fresh(now) {
            return Err("location does not match authenticated herd or time".into());
        }
        Ok(Self { key, blob })
    }

    pub fn checked(&self, herd: &str, swarm: &str) -> Result<Location, String> {
        let location = verify(&self.blob, &self.key, swarm)?;
        if location.body.herd != herd {
            return Err("location belongs to a different herd".into());
        }
        Ok(location)
    }

    pub fn update(
        &mut self,
        blob: Vec<u8>,
        herd: &str,
        swarm: &str,
        now: u64,
    ) -> Result<bool, String> {
        let old = self.checked(herd, swarm)?;
        let new = verify(&blob, &self.key, swarm)?;
        if new.body.herd != herd
            || !new.fresh(now)
            || new.sequence < old.sequence
            || (new.sequence == old.sequence && blob != self.blob)
        {
            return Err("stale or conflicting location".into());
        }
        if blob == self.blob {
            return Ok(false);
        }
        self.blob = blob;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn location() -> Location {
        Location {
            sequence: 10,
            expiry: 190,
            body: Body {
                version: 1,
                swarm: "aa".repeat(32),
                herd: "bb".repeat(16),
                issued: 100,
                min_protocol: 1,
                max_protocol: 1,
                relays: vec!["https://a.test".into(), "https://b.test".into()],
            },
        }
    }
    #[test]
    fn signature_namespace_and_expiry_are_independent_checks() {
        let key = SigningKey::from_bytes(&[1; 32]);
        let loc = location();
        let mut blob = sign(&key, &loc).unwrap();
        let id = key_id(&blob).unwrap();
        assert_eq!(verify(&blob, &id, &loc.body.swarm).unwrap(), loc);
        assert!(!loc.fresh(190));
        assert!(!loc.fresh(0));
        assert!(verify(&blob, &id, &"cc".repeat(32)).is_err());
        assert!(verify(&blob, &"00".repeat(32), &loc.body.swarm).is_err());
        blob[104] ^= 1;
        assert!(verify(&blob, &id, &loc.body.swarm).is_err());
    }
    #[test]
    fn pins_reject_key_changes_rollbacks_and_equal_sequence_conflicts() {
        let key = SigningKey::from_bytes(&[1; 32]);
        let mut loc = location();
        let old = sign(&key, &loc).unwrap();
        let mut pin =
            Pin::from_authenticated(old.clone(), &loc.body.herd, &loc.body.swarm, 100).unwrap();
        loc.sequence += 1;
        let new = sign(&key, &loc).unwrap();
        assert!(pin
            .update(new.clone(), &loc.body.herd, &loc.body.swarm, 101)
            .unwrap());
        assert!(!pin
            .update(new, &loc.body.herd, &loc.body.swarm, 101)
            .unwrap());
        assert!(pin
            .update(old, &loc.body.herd, &loc.body.swarm, 101)
            .is_err());
        loc.body.relays.clear();
        assert!(pin
            .update(
                sign(&key, &loc).unwrap(),
                &loc.body.herd,
                &loc.body.swarm,
                101
            )
            .is_err());
        loc.sequence += 1;
        let stranger = SigningKey::from_bytes(&[2; 32]);
        assert!(pin
            .update(
                sign(&stranger, &loc).unwrap(),
                &loc.body.herd,
                &loc.body.swarm,
                101
            )
            .is_err());
        assert!(pin.checked(&"cc".repeat(16), &loc.body.swarm).is_err());
        assert!(pin.checked(&loc.body.herd, &loc.body.swarm).is_ok());
    }
    #[test]
    fn bounded_origins_and_lease_reject_unsafe_input() {
        let key = SigningKey::from_bytes(&[1; 32]);
        for bad in [
            "http://public.test",
            "https://user@a.test",
            "https://a.test/path",
            "https://a.test/",
        ] {
            let mut loc = location();
            loc.body.relays = vec![bad.into()];
            assert!(sign(&key, &loc).is_err());
        }
        let mut loc = location();
        loc.expiry = 221;
        assert!(sign(&key, &loc).is_err());
        loc.expiry = 190;
        loc.body.relays = vec!["http://127.0.0.1:1234".into()];
        assert!(sign(&key, &loc).is_ok());
        loc.body.relays = vec!["https://a.test".into(); 5];
        assert!(sign(&key, &loc).is_err());
    }
}
