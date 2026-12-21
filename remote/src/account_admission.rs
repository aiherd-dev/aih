//! Same-account approval is verified inside the sealed request at the herd.
use aih_auth::{
    client,
    crypto::{self},
};
use anyhow::{Context, Result};
use axum::http::HeaderMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{HashMap, HashSet},
    sync::LazyLock,
};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Binding {
    pub account: String,
    pub enrollment: String,
    pub owner_enrollment: String,
    pub renewal_required_at: Option<u64>,
}
#[derive(Clone)]
pub struct PairTarget(pub String);
#[derive(Clone)]
pub struct PairSecret(pub [u8; 32]);
#[derive(Clone)]
pub struct PendingPairId(pub String);
#[derive(Default)]
struct Cache {
    keys: Value,
    revoked: HashSet<String>,
    fetched: u64,
    attempted: u64,
    proofs: HashMap<String, u64>,
}
static CACHE: LazyLock<tokio::sync::Mutex<Cache>> =
    LazyLock::new(|| tokio::sync::Mutex::new(Cache::default()));
async fn cached() -> Result<tokio::sync::MutexGuard<'static, Cache>> {
    let mut cache = CACHE.lock().await;
    if crypto::now().saturating_sub(cache.attempted) >= 30 {
        cache.attempted = crypto::now();
        let http = client::http()?;
        let keys = http
            .get(format!("{}/jwks.json", client::ISSUER))
            .send()
            .await?
            .error_for_status()?
            .json::<Value>()
            .await?;
        let revocations = http
            .get(format!("{}/v1/credential-revocations", client::ISSUER))
            .send()
            .await?
            .error_for_status()?
            .json::<Value>()
            .await?;
        anyhow::ensure!(
            keys["keys"].as_array().is_some_and(|v| !v.is_empty()),
            "empty issuer keys"
        );
        let revoked: HashSet<String> = serde_json::from_value(revocations["revoked"].clone())?;
        cache.keys = keys;
        cache.revoked.extend(revoked);
        cache.fetched = crypto::now();
    }
    anyhow::ensure!(
        cache.fetched > 0 && crypto::now().saturating_sub(cache.fetched) <= 90,
        "issuer revocations are stale"
    );
    Ok(cache)
}
fn owner() -> Result<client::Credentials> {
    let owner = client::read(&client::default_dir())?;
    anyhow::ensure!(owner.issuer == client::ISSUER, "untrusted issuer");
    anyhow::ensure!(
        owner
            .renewal_required_at
            .is_none_or(|at| at > crypto::now()),
        "owner enrollment expired"
    );
    Ok(owner)
}
pub async fn authorize(headers: &HeaderMap, target: &str, path: &str) -> Result<Binding> {
    let token = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("DPoP "))
        .context("missing phone credential")?;
    anyhow::ensure!(token.len() <= 8192, "oversized credential");
    let mut cache = cached().await?;
    let claims = crypto::verify_mobile(token, client::ISSUER, &cache.keys)?;
    let owner = owner()?;
    let owner_claims = crypto::verify_access(owner.relay_token(), client::ISSUER, &cache.keys)?;
    anyhow::ensure!(
        claims.sub == owner_claims.sub,
        "phone belongs to another account"
    );
    let enrollment = claims.credential_id.clone().context("missing enrollment")?;
    let owner_enrollment = owner_claims
        .credential_id
        .context("owner needs permanent credential")?;
    anyhow::ensure!(
        !cache.revoked.contains(&enrollment) && !cache.revoked.contains(&owner_enrollment),
        "revoked enrollment"
    );
    let proof = headers
        .get("dpop")
        .and_then(|v| v.to_str().ok())
        .context("missing DPoP proof")?;
    let (jkt, proof) = crypto::verify_dpop(
        proof,
        "POST",
        &format!("https://aiherd.dev/herds/{target}{path}"),
        Some(token),
    )?;
    anyhow::ensure!(jkt == claims.cnf.jkt, "wrong proof key");
    cache.proofs.retain(|_, expiry| *expiry > crypto::now());
    anyhow::ensure!(cache.proofs.len() < 10000, "too many proofs");
    anyhow::ensure!(
        cache
            .proofs
            .insert(
                crypto::hash(&format!("{jkt}:{}", proof.jti)),
                crypto::now() + 120
            )
            .is_none(),
        "replayed proof"
    );
    Ok(Binding {
        account: claims.sub,
        enrollment,
        owner_enrollment,
        renewal_required_at: claims.renewal_required_at,
    })
}

#[cfg(any(test, feature = "test-util"))]
pub static TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(any(test, feature = "test-util"))]
pub async fn test_account(
    dir: &std::path::Path,
) -> (String, crypto::ProofKey, Option<std::ffi::OsString>) {
    let old = std::env::var_os("AIH_AUTH_CLIENT_DIR");
    std::env::set_var("AIH_AUTH_CLIENT_DIR", dir);
    let signer = crypto::SigningKey::load(&dir.join("issuer.der")).unwrap();
    let phone = crypto::ProofKey::load(&dir.join("phone.der")).unwrap();
    let key = phone.proof("POST", "https://example.test", None).unwrap();
    let (jkt, _) = crypto::verify_dpop(&key, "POST", "https://example.test", None).unwrap();
    let owner = signer
        .device(
            client::ISSUER,
            "account",
            "herd-key",
            "owner-enrollment",
            crypto::now(),
            None,
        )
        .unwrap();
    let credentials = client::Credentials {
        issuer: client::ISSUER.into(),
        access_token: String::new(),
        refresh_token: String::new(),
        expires_at: 0,
        device_credential: Some(owner),
        issued_at: Some(crypto::now()),
        renewal_required_at: None,
        account: None,
        sponsored_attempt: None,
    };
    crypto::private_write(
        &dir.join("credentials.json"),
        &serde_json::to_vec(&credentials).unwrap(),
    )
    .unwrap();
    *CACHE.lock().await = Cache {
        keys: serde_json::json!({"keys":[signer.jwk]}),
        fetched: crypto::now(),
        attempted: crypto::now(),
        ..Default::default()
    };
    let token = signer
        .device_for_client(
            client::ISSUER,
            "account",
            &jkt,
            "phone-enrollment",
            crypto::now(),
            None,
            "aih-ios",
        )
        .unwrap();
    (token, phone, old)
}

#[cfg(any(test, feature = "test-util"))]
pub fn restore(old: Option<std::ffi::OsString>) {
    match old {
        Some(old) => std::env::set_var("AIH_AUTH_CLIENT_DIR", old),
        None => std::env::remove_var("AIH_AUTH_CLIENT_DIR"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn same_account_proof_is_verified_at_the_herd() {
        let _guard = TEST_LOCK.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let (token, phone, old_dir) = test_account(dir.path()).await;
        let signer = crypto::SigningKey::load(&dir.path().join("issuer.der")).unwrap();
        let key = phone.proof("POST", "https://example.test", None).unwrap();
        let (jkt, _) = crypto::verify_dpop(&key, "POST", "https://example.test", None).unwrap();
        let uri = "https://aiherd.dev/herds/target/api/pair/request";
        let mut headers = HeaderMap::new();
        headers.insert("authorization", format!("DPoP {token}").parse().unwrap());
        headers.insert(
            "dpop",
            phone
                .proof("POST", uri, Some(&token))
                .unwrap()
                .parse()
                .unwrap(),
        );
        let binding = authorize(&headers, "target", "/api/pair/request")
            .await
            .unwrap();
        assert_eq!(binding.enrollment, "phone-enrollment");
        assert!(
            authorize(&headers, "target", "/api/pair/request")
                .await
                .is_err(),
            "DPoP replay"
        );
        headers.insert(
            "dpop",
            phone
                .proof("POST", uri, Some(&token))
                .unwrap()
                .parse()
                .unwrap(),
        );
        assert!(
            authorize(&headers, "other-herd", "/api/pair/request")
                .await
                .is_err(),
            "proof for another herd"
        );
        let other = signer
            .device_for_client(
                client::ISSUER,
                "other-account",
                &jkt,
                "other-enrollment",
                crypto::now(),
                None,
                "aih-android",
            )
            .unwrap();
        headers.insert("authorization", format!("DPoP {other}").parse().unwrap());
        headers.insert(
            "dpop",
            phone
                .proof("POST", uri, Some(&other))
                .unwrap()
                .parse()
                .unwrap(),
        );
        assert!(
            authorize(&headers, "target", "/api/pair/request")
                .await
                .is_err(),
            "account mismatch"
        );
        *CACHE.lock().await = Cache::default();
        restore(old_dir);
    }
}
