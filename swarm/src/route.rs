//! Short routing leases whose signing key is pinned by the routing ID itself.
//! This works for a canonical herd or a transient pairing ID, before a client
//! has learned the separate location-signing key in an authenticated response.
use crate::location;
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};

pub use location::{Body, Location as Lease, MAX_BYTES, MAX_RELAYS, MAX_TTL};
const DOMAIN: &[u8] = b"aiherd/route/v1\0";

pub fn id(key: &SigningKey) -> String {
    crate::admission::hex(&Sha256::digest(key.verifying_key().as_bytes())[..16])
}

pub fn sign(key: &SigningKey, lease: &Lease) -> Result<Vec<u8>, String> {
    if lease.body.herd != id(key) {
        return Err("route signer does not own the routing ID".into());
    }
    location::sign_domain(key, lease, DOMAIN)
}

/// Verify signed identity and namespace even after expiry, for retained client
/// floors. Callers must also require `fresh` before using these route hints.
/// A lease does not prove relay admission or that any advertised path works.
pub fn verify(blob: &[u8], routing_id: &str, swarm: &str) -> Result<Lease, String> {
    let key = location::key_id(blob)?;
    if routing_id.len() != 32 || &key[..32] != routing_id {
        return Err("route signing key does not match the routing ID".into());
    }
    let lease = location::verify_domain(blob, &key, swarm, DOMAIN)?;
    if lease.body.herd != routing_id {
        return Err("route belongs to another routing ID".into());
    }
    Ok(lease)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lease(key: &SigningKey) -> Lease {
        Lease {
            sequence: 10,
            expiry: 190,
            body: Body {
                version: 1,
                swarm: "ab".repeat(32),
                herd: id(key),
                issued: 100,
                min_protocol: 1,
                max_protocol: 1,
                relays: vec!["https://relay.test".into()],
            },
        }
    }

    #[test]
    fn canonical_and_pairing_ids_pin_owners_and_separate_signature_domains() {
        for secret in [[3; 32], [4; 32]] {
            let keys = aih_ohttp::Keys::derive(&secret);
            assert_eq!(id(&keys.sig), keys.id());
            let lease = lease(&keys.sig);
            let blob = sign(&keys.sig, &lease).unwrap();
            assert_eq!(verify(&blob, &keys.id(), &lease.body.swarm).unwrap(), lease);
            assert!(!lease.fresh(190));
            assert!(verify(&blob, &keys.id(), &"cd".repeat(32)).is_err());
            assert!(verify(&blob, &"aa".repeat(16), &lease.body.swarm).is_err());
            assert!(verify(&blob, &keys.id().to_uppercase(), &lease.body.swarm).is_err());
            let full = location::key_id(&blob).unwrap();
            assert!(location::verify(&blob, &full, &lease.body.swarm).is_err());
            let other = location::sign(&keys.sig, &lease).unwrap();
            assert!(verify(&other, &keys.id(), &lease.body.swarm).is_err());
            let mut tampered = blob.clone();
            tampered[104] ^= 1;
            assert!(verify(&tampered, &keys.id(), &lease.body.swarm).is_err());
            let mut wrong = lease.clone();
            wrong.body.herd = "aa".repeat(16);
            assert!(sign(&keys.sig, &wrong).is_err());
            // Bypass the signing helper to exercise the receiver's body check.
            let wrong = location::sign_domain(&keys.sig, &wrong, DOMAIN).unwrap();
            assert!(verify(&wrong, &keys.id(), &lease.body.swarm).is_err());
        }
    }

    #[test]
    fn bounded_routes_allow_explicit_withdrawal_and_keep_time_checks_separate() {
        let key = SigningKey::from_bytes(&[5; 32]);
        let mut route = lease(&key);
        route.body.relays.clear();
        let empty = sign(&key, &route).unwrap();
        assert!(verify(&empty, &id(&key), &route.body.swarm)
            .unwrap()
            .body
            .relays
            .is_empty());
        assert!(route.fresh(70));
        assert!(!route.fresh(69));
        assert!(!route.fresh(190));
        route.expiry = route.body.issued + MAX_TTL + 1;
        assert!(sign(&key, &route).is_err());
        route.expiry = 190;
        route.body.relays = vec!["https://relay.test".into(); MAX_RELAYS + 1];
        assert!(sign(&key, &route).is_err());
        for url in [
            "https://user@relay.test",
            "https://relay.test/path",
            "http://public.test",
        ] {
            route.body.relays = vec![url.into()];
            assert!(sign(&key, &route).is_err());
        }
    }
}

#[cfg(feature = "storage")]
mod storage;
#[cfg(feature = "storage")]
pub use storage::Store;
