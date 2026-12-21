use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use jsonwebtoken::{
    decode, decode_header, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation,
};
use ring::{
    rand::{SecureRandom, SystemRandom},
    signature::{Ed25519KeyPair, KeyPair},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
#[cfg(unix)]
use std::{fs::OpenOptions, io::Write};

pub const AUDIENCE: &str = "urn:aiherd:relay";
pub const ACCESS_TTL: u64 = 600;
/// Upper bound keeps byte arithmetic and SQLite representation comfortably bounded.
pub const MAX_BANDWIDTH_BYTES: u64 = 1 << 40;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BandwidthMode {
    Limited,
    Unlimited,
    Blocked,
}
impl BandwidthMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Limited => "limited",
            Self::Unlimited => "unlimited",
            Self::Blocked => "blocked",
        }
    }
}
impl std::str::FromStr for BandwidthMode {
    type Err = String;
    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value {
            "limited" => Ok(Self::Limited),
            "unlimited" => Ok(Self::Unlimited),
            "blocked" => Ok(Self::Blocked),
            _ => Err("mode must be limited, unlimited or blocked".into()),
        }
    }
}

/// Immutable signed account policy. Absence on an old credential means unlimited,
/// but must never replace a newer policy already accepted by a relay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BandwidthPolicy {
    pub version: u64,
    pub mode: BandwidthMode,
    pub bytes_per_second: u64,
    pub burst_bytes: u64,
}
impl Default for BandwidthPolicy {
    fn default() -> Self {
        Self {
            version: 1,
            mode: BandwidthMode::Unlimited,
            bytes_per_second: 0,
            burst_bytes: 0,
        }
    }
}
impl BandwidthPolicy {
    pub fn validate(&self) -> Result<()> {
        anyhow::ensure!(
            (1..=i64::MAX as u64).contains(&self.version),
            "invalid bandwidth policy version"
        );
        match self.mode {
            BandwidthMode::Limited => anyhow::ensure!(
                (1..=MAX_BANDWIDTH_BYTES).contains(&self.bytes_per_second)
                    && (1..=MAX_BANDWIDTH_BYTES).contains(&self.burst_bytes),
                "limited bandwidth rate and burst must be between 1 byte and 1 TiB"
            ),
            _ => anyhow::ensure!(
                self.bytes_per_second == 0 && self.burst_bytes == 0,
                "unlimited and blocked policies require zero rate and burst"
            ),
        }
        Ok(())
    }
}

/// A policy update, not a login credential. It deliberately has no expiry and
/// cannot be used for tunnel admission. Relays persist the highest version seen.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BandwidthEntitlement {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub iat: u64,
    pub bandwidth: BandwidthPolicy,
}
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
pub fn random() -> String {
    let mut b = [0; 32];
    SystemRandom::new().fill(&mut b).expect("OS randomness");
    B64.encode(b)
}
pub fn hash(s: &str) -> String {
    B64.encode(Sha256::digest(s.as_bytes()))
}

#[cfg(unix)]
pub fn private_write(path: &Path, data: &[u8]) -> Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

pub struct SigningKey {
    storage_key: [u8; 32],
    key: EncodingKey,
    pub jwk: Value,
    pub kid: String,
}
impl SigningKey {
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            let der = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
                .map_err(|_| anyhow::anyhow!("key generation failed"))?;
            private_write(path, der.as_ref())?;
        }
        let der = std::fs::read(path)?;
        let pair =
            Ed25519KeyPair::from_pkcs8(&der).map_err(|_| anyhow::anyhow!("invalid signing key"))?;
        let x = B64.encode(pair.public_key().as_ref());
        let kid = hash(&x);
        Ok(Self {
            storage_key: Sha256::digest([b"aih-private-storage-v1".as_slice(), &der].concat())
                .into(),
            key: EncodingKey::from_ed_der(&der),
            jwk: json!({"kty":"OKP","crv":"Ed25519","x":x,"use":"sig","alg":"EdDSA","kid":kid}),
            kid,
        })
    }
    pub fn seal_private(&self, value: &str) -> Result<String> {
        use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
        let key = LessSafeKey::new(
            UnboundKey::new(&AES_256_GCM, &self.storage_key)
                .map_err(|_| anyhow::anyhow!("storage key"))?,
        );
        let mut nonce = [0u8; 12];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| anyhow::anyhow!("randomness"))?;
        let mut bytes = value.as_bytes().to_vec();
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(b"apple-revocation"),
            &mut bytes,
        )
        .map_err(|_| anyhow::anyhow!("storage encryption"))?;
        Ok(B64.encode([nonce.as_slice(), &bytes].concat()))
    }
    pub fn open_private(&self, value: &str) -> Result<String> {
        use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
        let mut bytes = B64.decode(value)?;
        anyhow::ensure!(bytes.len() >= 28, "invalid stored token");
        let nonce: [u8; 12] = bytes[..12].try_into()?;
        let key = LessSafeKey::new(
            UnboundKey::new(&AES_256_GCM, &self.storage_key)
                .map_err(|_| anyhow::anyhow!("storage key"))?,
        );
        let plain = key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(b"apple-revocation"),
                &mut bytes[12..],
            )
            .map_err(|_| anyhow::anyhow!("storage decryption"))?;
        Ok(String::from_utf8(plain.to_vec())?)
    }
    pub fn access(&self, issuer: &str, sub: &str, jkt: &str) -> Result<String> {
        self.access_with_bandwidth(issuer, sub, jkt, None)
    }
    pub fn access_with_bandwidth(
        &self,
        issuer: &str,
        sub: &str,
        jkt: &str,
        bandwidth: Option<&BandwidthPolicy>,
    ) -> Result<String> {
        if let Some(policy) = bandwidth {
            policy.validate()?;
        }
        let mut header = Header::new(Algorithm::EdDSA);
        header.typ = Some("at+jwt".into());
        header.kid = Some(self.kid.clone());
        Ok(encode(
            &header,
            &Claims {
                iss: issuer.into(),
                sub: sub.into(),
                aud: AUDIENCE.into(),
                client_id: "aih-herd".into(),
                scope: "relay:connect".into(),
                iat: now(),
                exp: now() + ACCESS_TTL,
                jti: random(),
                cnf: Confirmation { jkt: jkt.into() },
                credential_id: None,
                renewal_required_at: None,
                bandwidth: bandwidth.cloned(),
            },
            &self.key,
        )?)
    }
    /// Permanent proof-of-possession credential. iat is the original enrollment time.
    pub fn device(
        &self,
        issuer: &str,
        sub: &str,
        jkt: &str,
        id: &str,
        issued_at: u64,
        renewal_required_at: Option<u64>,
    ) -> Result<String> {
        self.device_for_client(
            issuer,
            sub,
            jkt,
            id,
            issued_at,
            renewal_required_at,
            "aih-herd",
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub fn device_for_client(
        &self,
        issuer: &str,
        sub: &str,
        jkt: &str,
        id: &str,
        issued_at: u64,
        renewal_required_at: Option<u64>,
        client: &str,
    ) -> Result<String> {
        self.device_for_client_with_bandwidth(
            issuer,
            sub,
            jkt,
            id,
            issued_at,
            renewal_required_at,
            client,
            None,
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub fn device_for_client_with_bandwidth(
        &self,
        issuer: &str,
        sub: &str,
        jkt: &str,
        id: &str,
        issued_at: u64,
        renewal_required_at: Option<u64>,
        client: &str,
        bandwidth: Option<&BandwidthPolicy>,
    ) -> Result<String> {
        if let Some(policy) = bandwidth {
            policy.validate()?;
        }
        let mobile = matches!(client, "aih-ios" | "aih-android");
        anyhow::ensure!(mobile || client == "aih-herd", "unknown client");
        let mut header = Header::new(Algorithm::EdDSA);
        header.typ = Some("aih-device+jwt".into());
        header.kid = Some(self.kid.clone());
        Ok(encode(
            &header,
            &Claims {
                iss: issuer.into(),
                sub: sub.into(),
                aud: if mobile { "urn:aiherd:herd" } else { AUDIENCE }.into(),
                client_id: client.into(),
                scope: if mobile {
                    "herd:connect"
                } else {
                    "relay:connect"
                }
                .into(),
                iat: issued_at,
                exp: unlimited(),
                jti: id.into(),
                cnf: Confirmation { jkt: jkt.into() },
                credential_id: Some(id.into()),
                renewal_required_at,
                bandwidth: bandwidth.cloned(),
            },
            &self.key,
        )?)
    }
    pub fn bandwidth_entitlement(
        &self,
        issuer: &str,
        account: &str,
        policy: &BandwidthPolicy,
    ) -> Result<String> {
        policy.validate()?;
        anyhow::ensure!(
            !issuer.is_empty() && !account.is_empty(),
            "missing policy identity"
        );
        let mut header = Header::new(Algorithm::EdDSA);
        header.typ = Some("aih-bandwidth+jwt".into());
        header.kid = Some(self.kid.clone());
        Ok(encode(
            &header,
            &BandwidthEntitlement {
                iss: issuer.into(),
                sub: account.into(),
                aud: AUDIENCE.into(),
                iat: now(),
                bandwidth: policy.clone(),
            },
            &self.key,
        )?)
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Confirmation {
    pub jkt: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Claims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub client_id: String,
    pub scope: String,
    pub iat: u64,
    #[serde(default = "unlimited", skip_serializing_if = "is_unlimited")]
    pub exp: u64,
    pub jti: String,
    pub cnf: Confirmation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renewal_required_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bandwidth: Option<BandwidthPolicy>,
}

pub fn verify_bandwidth_entitlement(
    token: &str,
    issuer: &str,
    jwks: &Value,
) -> Result<BandwidthEntitlement> {
    anyhow::ensure!(token.len() <= 8192, "bandwidth entitlement too large");
    let h = decode_header(token)?;
    anyhow::ensure!(
        h.typ.as_deref() == Some("aih-bandwidth+jwt") && h.alg == Algorithm::EdDSA,
        "wrong bandwidth token type"
    );
    let kid = h.kid.context("missing kid")?;
    let jwk = jwks["keys"]
        .as_array()
        .context("invalid JWKS")?
        .iter()
        .find(|k| k["kid"].as_str() == Some(&kid))
        .context("unknown signing key")?;
    let key = DecodingKey::from_jwk(&serde_json::from_value(jwk.clone())?)?;
    let mut validation = Validation::new(Algorithm::EdDSA);
    validation.set_issuer(&[issuer]);
    validation.set_audience(&[AUDIENCE]);
    validation.required_spec_claims.remove("exp");
    validation.validate_exp = false;
    let entitlement = decode::<BandwidthEntitlement>(token, &key, &validation)?.claims;
    anyhow::ensure!(
        !entitlement.sub.is_empty() && entitlement.iat <= now() + 5,
        "invalid bandwidth entitlement claims"
    );
    entitlement.bandwidth.validate()?;
    Ok(entitlement)
}

fn unlimited() -> u64 {
    u64::MAX
}
fn is_unlimited(value: &u64) -> bool {
    *value == unlimited()
}
impl Claims {
    pub fn deadline(&self) -> u64 {
        self.renewal_required_at.unwrap_or(self.exp)
    }
}

pub fn verify_access(token: &str, issuer: &str, jwks: &Value) -> Result<Claims> {
    verify_role(token, issuer, jwks, false)
}
pub fn verify_mobile(token: &str, issuer: &str, jwks: &Value) -> Result<Claims> {
    verify_role(token, issuer, jwks, true)
}
fn verify_role(token: &str, issuer: &str, jwks: &Value, mobile: bool) -> Result<Claims> {
    let h = decode_header(token)?;
    let device = h.typ.as_deref() == Some("aih-device+jwt");
    if (!device && h.typ.as_deref() != Some("at+jwt")) || h.alg != Algorithm::EdDSA {
        bail!("wrong token type");
    }
    let kid = h.kid.context("missing kid")?;
    let jwk = jwks["keys"]
        .as_array()
        .context("invalid JWKS")?
        .iter()
        .find(|k| k["kid"].as_str() == Some(&kid))
        .context("unknown signing key")?;
    let key = DecodingKey::from_jwk(&serde_json::from_value(jwk.clone())?)?;
    let mut v = Validation::new(Algorithm::EdDSA);
    v.set_issuer(&[issuer]);
    v.set_audience(&[if mobile { "urn:aiherd:herd" } else { AUDIENCE }]);
    v.leeway = 5;
    if device {
        v.required_spec_claims.remove("exp");
        v.validate_exp = false;
    }
    let c = decode::<Claims>(token, &key, &v)?.claims;
    if let Some(policy) = &c.bandwidth {
        policy.validate()?;
    }
    if (device
        && (c.exp != unlimited()
            || c.credential_id.as_deref() != Some(c.jti.as_str())
            || c.jti.is_empty()))
        || (!device && (c.credential_id.is_some() || c.exp.saturating_sub(c.iat) > ACCESS_TTL))
        || c.deadline() <= now()
        || c.iat > now() + 5
        || c.sub.is_empty()
        || (if mobile {
            !device || !matches!(c.client_id.as_str(), "aih-ios" | "aih-android")
        } else {
            c.client_id != "aih-herd"
        })
        || !c.scope.split_whitespace().any(|s| {
            s == if mobile {
                "herd:connect"
            } else {
                "relay:connect"
            }
        })
    {
        bail!("invalid claims");
    }
    Ok(c)
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Proof {
    pub jti: String,
    pub htm: String,
    pub htu: String,
    pub iat: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ath: Option<String>,
}
fn p256_thumbprint(jwk: &Value) -> String {
    hash(&format!(
        r#"{{"crv":"P-256","kty":"EC","x":{},"y":{}}}"#,
        jwk["x"], jwk["y"]
    ))
}
/// Verifies RFC 9449 semantics. Caller atomically records (jkt, jti) to prevent replay.
pub fn verify_dpop(
    token: &str,
    method: &str,
    uri: &str,
    access: Option<&str>,
) -> Result<(String, Proof)> {
    if token.len() > 8192 {
        bail!("oversized proof");
    }
    let h = decode_header(token)?;
    if h.typ.as_deref() != Some("dpop+jwt") || h.alg != Algorithm::ES256 {
        bail!("invalid proof type");
    }
    let jwk = h.jwk.context("missing public key")?;
    // Inspect the original header: typed JWK decoding can discard unknown
    // private-key members, which RFC 9449 requires recipients to reject.
    let raw_header: Value =
        serde_json::from_slice(&B64.decode(token.split('.').next().context("missing header")?)?)?;
    let raw = &raw_header["jwk"];
    if raw["kty"] != "EC" || raw["crv"] != "P-256" || raw.get("d").is_some() {
        bail!("invalid proof key");
    }
    let x = raw["x"].as_str().context("missing x")?;
    let y = raw["y"].as_str().context("missing y")?;
    if B64.decode(x)?.len() != 32 || B64.decode(y)?.len() != 32 {
        bail!("invalid coordinates");
    }
    let mut v = Validation::new(Algorithm::ES256);
    v.required_spec_claims.clear();
    v.validate_exp = false;
    v.validate_aud = false;
    let p = decode::<Proof>(token, &DecodingKey::from_jwk(&jwk)?, &v)?.claims;
    if p.htm != method
        || p.htu != uri
        || p.iat.abs_diff(now()) > 60
        || p.jti.is_empty()
        || p.jti.len() > 128
        || p.ath != access.map(hash)
    {
        bail!("invalid proof claims");
    }
    Ok((p256_thumbprint(raw), p))
}

pub struct ProofKey {
    key: EncodingKey,
    pub jwk: Value,
}
impl ProofKey {
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            let der = ring::signature::EcdsaKeyPair::generate_pkcs8(
                &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
                &SystemRandom::new(),
            )
            .map_err(|_| anyhow::anyhow!("key generation"))?;
            private_write(path, der.as_ref())?;
        }
        let der = std::fs::read(path)?;
        let pair = ring::signature::EcdsaKeyPair::from_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            &der,
            &SystemRandom::new(),
        )
        .map_err(|_| anyhow::anyhow!("invalid proof key"))?;
        let public = pair.public_key().as_ref();
        Ok(Self {
            key: EncodingKey::from_ec_der(&der),
            jwk: json!({"kty":"EC","crv":"P-256","x":B64.encode(&public[1..33]),"y":B64.encode(&public[33..65])}),
        })
    }
    pub fn jkt(&self) -> String {
        p256_thumbprint(&self.jwk)
    }
    pub fn proof(&self, method: &str, uri: &str, access: Option<&str>) -> Result<String> {
        let mut h = Header::new(Algorithm::ES256);
        h.typ = Some("dpop+jwt".into());
        h.jwk = Some(serde_json::from_value(self.jwk.clone())?);
        Ok(encode(
            &h,
            &Proof {
                jti: random(),
                htm: method.into(),
                htu: uri.into(),
                iat: now(),
                ath: access.map(hash),
            },
            &self.key,
        )?)
    }
}

#[cfg(windows)]
pub fn private_write(path: &Path, data: &[u8]) -> Result<()> {
    aih_platform::create_private(path, data)?;
    Ok(())
}
