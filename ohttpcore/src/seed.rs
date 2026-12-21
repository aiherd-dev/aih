//! The seed list (docs/remote-protocol.md §12): how a client finds the mesh,
//! never how it trusts what it finds. This module is only the signature —
//! the `relays` payload is signed and verified as raw bytes, and each client
//! parses the JSON inside with the parser its platform already has, so no
//! JSON library rides into the wasm or the FFI for it.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

use crate::Error;

const SEED_SIG_CONTEXT: &[u8] = b"aiherd/seeds/v1";
/// The advisory channel (`docs/notice.md`). A separate context so a notice
/// signature can never be presented as a seed list, or the reverse — the two
/// documents ride the same key and only this string keeps them apart.
const NOTICE_SIG_CONTEXT: &[u8] = b"aiherd/notice/v1";

/// Public key for verifying the signed relay list and release notice.
pub const SEED_PUBKEY: [u8; 32] = [
    0xb1, 0x6b, 0xff, 0x23, 0xed, 0xe6, 0x71, 0x11, 0xdf, 0x21, 0x44, 0x8f, 0x4d, 0xce, 0xef, 0xb8,
    0x4f, 0x1e, 0xe8, 0x5c, 0xd1, 0x92, 0x28, 0x84, 0x84, 0x9b, 0x65, 0x4b, 0x84, 0xb2, 0xef, 0xc2,
];

/// No length prefixes: `payload` is the only variable-length field and it is
/// last, so the boundary cannot walk. The context comes first and is a fixed
/// string, so no two document types can collide.
fn message(ctx: &[u8], seq: u64, payload: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(ctx.len() + 8 + payload.len());
    m.extend_from_slice(ctx);
    m.extend_from_slice(&seq.to_be_bytes());
    m.extend_from_slice(payload);
    m
}

fn verify_with(
    ctx: &[u8],
    pk: &[u8; 32],
    seq: u64,
    payload: &[u8],
    sig: &[u8],
) -> Result<(), Error> {
    let vk = VerifyingKey::from_bytes(pk).map_err(|_| Error::Crypto)?;
    let sig = Signature::from_slice(sig).map_err(|_| Error::Format)?;
    vk.verify(&message(ctx, seq, payload), &sig)
        .map_err(|_| Error::BadSignature)
}

/// A `seed.json`'s signature against the baked-in key. The caller hands the
/// `relays` string byte-for-byte as it appeared in the document — verified
/// first, parsed second.
pub fn verify_seed(seq: u64, relays: &[u8], sig: &[u8]) -> Result<(), Error> {
    verify_with(SEED_SIG_CONTEXT, &SEED_PUBKEY, seq, relays, sig)
}

pub fn sign_seed(sk: &SigningKey, seq: u64, relays: &[u8]) -> [u8; 64] {
    sk.sign(&message(SEED_SIG_CONTEXT, seq, relays)).to_bytes()
}

/// A `notice.json`'s signature (`docs/notice.md`), same key, same
/// verify-first-parse-second rule: `notice` is handed over byte-for-byte as it
/// appeared in the document.
pub fn verify_notice(seq: u64, notice: &[u8], sig: &[u8]) -> Result<(), Error> {
    verify_with(NOTICE_SIG_CONTEXT, &SEED_PUBKEY, seq, notice, sig)
}

pub fn sign_notice(sk: &SigningKey, seq: u64, notice: &[u8]) -> [u8; 64] {
    sk.sign(&message(NOTICE_SIG_CONTEXT, seq, notice))
        .to_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    #[test]
    fn roundtrip() {
        let sk = key();
        let relays = br#"[{"url":"https://r.example","ip":"192.0.2.1"}]"#;
        let sig = sign_seed(&sk, 3, relays);
        verify_with(
            SEED_SIG_CONTEXT,
            &sk.verifying_key().to_bytes(),
            3,
            relays,
            &sig,
        )
        .unwrap();
    }

    #[test]
    fn tamper_and_replay_fail() {
        let sk = key();
        let pk = sk.verifying_key().to_bytes();
        let relays = br#"[{"url":"https://r.example","ip":"192.0.2.1"}]"#;
        let sig = sign_seed(&sk, 3, relays);
        let mut bent = relays.to_vec();
        bent[10] ^= 1;
        let v =
            |seq, payload: &[u8], sig: &[u8]| verify_with(SEED_SIG_CONTEXT, &pk, seq, payload, sig);
        assert_eq!(v(3, &bent, &sig), Err(Error::BadSignature));
        // A signature is bound to its seq, so an old list cannot wear a new one.
        assert_eq!(v(4, relays, &sig), Err(Error::BadSignature));
        assert_eq!(v(3, relays, &sig[..63]), Err(Error::Format));
    }

    /// The whole reason one key can carry two documents: neither signature is
    /// accepted as the other's, at the same seq over the same bytes.
    #[test]
    fn contexts_do_not_cross() {
        let sk = key();
        let pk = sk.verifying_key().to_bytes();
        let body = br#"{"latest":"0.4.28"}"#;
        let seed_sig = sign_seed(&sk, 5, body);
        let notice_sig = sign_notice(&sk, 5, body);
        assert_ne!(seed_sig, notice_sig);
        assert_eq!(
            verify_with(NOTICE_SIG_CONTEXT, &pk, 5, body, &seed_sig),
            Err(Error::BadSignature)
        );
        assert_eq!(
            verify_with(SEED_SIG_CONTEXT, &pk, 5, body, &notice_sig),
            Err(Error::BadSignature)
        );
    }

    /// The drift guard for the advisory document, same as the seed list's: the
    /// file we ship must verify under the baked-in key, or the build says so
    /// rather than every client silently ignoring the channel.
    #[test]
    fn shipped_notice_verifies() {
        let doc: serde_json::Value = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../resources/notice.json"
        )))
        .unwrap();
        let seq = doc["seq"].as_u64().unwrap();
        let notice = doc["notice"].as_str().unwrap();
        let sig = crate::unhex(doc["sig"].as_str().unwrap()).unwrap();
        verify_notice(seq, notice.as_bytes(), &sig).unwrap();
        let body: serde_json::Value = serde_json::from_str(notice).unwrap();
        assert!(body["latest"].as_str().is_some());
    }

    /// The shipped seed.json (resources/, copied verbatim into every
    /// client's builtin constant) must verify under the baked-in key — this is
    /// the drift guard between the file and SEED_PUBKEY.
    #[test]
    fn shipped_seed_verifies() {
        let doc: serde_json::Value = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../resources/seed.json"
        )))
        .unwrap();
        let seq = doc["seq"].as_u64().unwrap();
        let relays = doc["relays"].as_str().unwrap();
        let sig = crate::unhex(doc["sig"].as_str().unwrap()).unwrap();
        verify_seed(seq, relays.as_bytes(), &sig).unwrap();
        let list: serde_json::Value = serde_json::from_str(relays).unwrap();
        assert!(list.as_array().is_some_and(|a| !a.is_empty()));
        assert!(list[0]["url"].as_str().unwrap().starts_with("https://"));
    }
}
