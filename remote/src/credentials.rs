//! Paired routing ID + secret: one durable record on Linux, app-compatible
//! Keychain on macOS (legacy UserDefaults are imported on read). Persistence failures are returned to the caller.
use crate::error::{AppError, Result};
pub use aih_platform::Credential;

#[cfg(target_os = "macos")]
mod keychain;
#[cfg(target_os = "macos")]
use keychain::read;
#[cfg(target_os = "macos")]
pub(crate) use keychain::{
    is_locked as keychain_is_locked, prompt_to_unlock as prompt_keychain_unlock, UnlockReason,
};

#[cfg(target_os = "macos")]
pub(crate) fn alternate_keychain_id() -> Option<String> {
    use sha2::{Digest, Sha256};

    keychain::alternate_path()
        .map(|path| aih_ohttp::hex(&Sha256::digest(path.as_os_str().as_encoded_bytes())))
}

#[cfg(target_os = "macos")]
pub fn enable_standalone_cli() {
    keychain::enable_standalone_cli();
}

#[cfg(all(target_os = "macos", feature = "client-cli"))]
pub fn grant_app(path: &std::path::Path) -> Result<usize> {
    if keychain::alternate_path().is_some() {
        return Err(AppError::Client(
            "allow-app requires the default Keychain used by the macOS app".into(),
        ));
    }
    let domain = crate::relay_client::DEFAULTS_DOMAIN;
    if std::env::var_os("AIH_DEFAULTS_DOMAIN").is_some_and(|selected| selected != domain) {
        return Err(AppError::Client(
            "allow-app requires the production AIHerd credential domain".into(),
        ));
    }
    let _lock = credential_lock()?;
    keychain::grant_app(domain, path)
}

fn normalize(mut value: Credential) -> Result<Credential> {
    if value.id.is_empty() {
        let secret = aih_ohttp::unhex(&value.secret)
            .filter(|s| s.len() == 32)
            .ok_or_else(|| AppError::Client("invalid saved paired credential".into()))?;
        value.id = aih_ohttp::Keys::derive(&secret).id();
    }
    Ok(value)
}

pub struct CredentialStore;
impl CredentialStore {
    #[cfg(target_os = "macos")]
    pub(crate) fn store_token(domain: &str, base: &str, token: &str) -> Result<()> {
        let _lock = credential_lock()?;
        keychain::put(domain, &format!("aiherdToken:{base}"), token)
    }
    #[cfg(any(target_os = "linux", windows))]
    fn native() -> aih_platform::CredentialStore {
        let path = std::env::var_os("AIH_CREDENTIALS_FILE")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(aih_platform::CredentialStore::default_path);
        #[cfg(windows)]
        if std::env::var("AIH_CREDENTIALS_DPAPI").as_deref() == Ok("1") {
            return aih_platform::CredentialStore::encrypted(path);
        }
        aih_platform::CredentialStore::new(path)
    }
    pub fn get(domain: &str, key: &str) -> Result<Option<Credential>> {
        #[cfg(target_os = "macos")]
        let _lock = credential_lock()?;
        Self::get_unlocked(domain, key)
    }
    fn get_unlocked(domain: &str, key: &str) -> Result<Option<Credential>> {
        #[cfg(any(target_os = "linux", windows))]
        {
            Self::native()
                .get(&format!("{domain}|{key}"))?
                .map(normalize)
                .transpose()
        }
        #[cfg(target_os = "macos")]
        {
            fn record(domain: &str, key: &str) -> Result<Option<Credential>> {
                if let Some(raw) = read(domain, &format!("aiherdToken:pairedV2:{key}"))? {
                    return serde_json::from_str(&raw)
                        .map_err(|_| {
                            AppError::Client("invalid saved paired credential record".into())
                        })
                        .and_then(normalize)
                        .map(Some);
                }
                let Some(secret) = read(domain, &format!("aiherdToken:paired:{key}"))? else {
                    return Ok(None);
                };
                let id = read(domain, &format!("aiherdToken:pairedId:{key}"))?.unwrap_or_default();
                normalize(Credential { id, secret }).map(Some)
            }
            let Some(value) = record(domain, key)? else {
                return Ok(None);
            };
            let base = key.split('|').next().unwrap_or(key);
            let canonical = format!("{base}|{}", value.id);
            if key == canonical {
                return Ok(Some(value));
            }
            Ok(record(domain, &canonical)?.or(Some(value)))
        }
    }
    pub fn put(domain: &str, key: &str, value: Credential) -> Result<()> {
        #[cfg(target_os = "macos")]
        let _lock = credential_lock()?;
        Self::put_unlocked(domain, key, value)
    }
    fn put_unlocked(domain: &str, key: &str, value: Credential) -> Result<()> {
        if aih_ohttp::unhex(&value.secret).is_none_or(|s| s.len() != 32) || value.id.is_empty() {
            return Err(AppError::Client("invalid paired credential".into()));
        }
        #[cfg(any(target_os = "linux", windows))]
        {
            Self::native().put(&format!("{domain}|{key}"), value)?;
        }
        #[cfg(target_os = "macos")]
        {
            let base = key.split('|').next().unwrap_or(key);
            let canonical = format!("{base}|{}", value.id);
            write_keychain(domain, &canonical, &value)?;
            if canonical != key {
                write_keychain(domain, key, &value)?;
            }
        }
        Ok(())
    }
    pub fn replace(
        domain: &str,
        key: &str,
        expected: &Credential,
        value: Credential,
    ) -> Result<bool> {
        #[cfg(any(target_os = "linux", windows))]
        {
            let store = Self::native();
            let key = format!("{domain}|{key}");
            let Some(raw) = store.get(&key)? else {
                return Ok(false);
            };
            if normalize(raw.clone())? != *expected {
                return Ok(false);
            }
            Ok(store.replace(&key, &raw, value)?)
        }
        #[cfg(target_os = "macos")]
        {
            let _lock = credential_lock()?;
            if Self::get_unlocked(domain, key)?.as_ref() != Some(expected) {
                return Ok(false);
            }
            Self::put_unlocked(domain, key, value)?;
            Ok(true)
        }
    }
    pub fn remove(domain: &str, key: &str) -> Result<()> {
        #[cfg(target_os = "macos")]
        let _lock = credential_lock()?;
        #[cfg(any(target_os = "linux", windows))]
        {
            Self::native().remove(&format!("{domain}|{key}"))?;
        }
        #[cfg(target_os = "macos")]
        for name in [
            format!("aiherdToken:paired:{key}"),
            format!("aiherdToken:pairedId:{key}"),
            format!("aiherdToken:pairedV2:{key}"),
        ] {
            keychain::remove(domain, &name)?;
        }
        Ok(())
    }
    pub fn list(domain: &str) -> Result<Vec<String>> {
        #[cfg(any(target_os = "linux", windows))]
        {
            Ok(Self::native()
                .list()?
                .into_iter()
                .filter_map(|k| k.strip_prefix(&format!("{domain}|")).map(str::to_owned))
                .collect())
        }
        #[cfg(target_os = "macos")]
        {
            Ok(keychain::list(domain)?
                .into_iter()
                .filter_map(|key| {
                    key.strip_prefix("aiherdToken:pairedV2:")
                        .or_else(|| key.strip_prefix("aiherdToken:paired:"))
                        .map(str::to_owned)
                })
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect())
        }
    }
}

#[cfg(target_os = "macos")]
fn credential_lock() -> Result<aih_platform::Lock> {
    #[cfg(test)]
    let dir =
        keychain::test_directory().unwrap_or_else(|| aih_platform::root(aih_platform::Root::Data));
    #[cfg(not(test))]
    let dir = aih_platform::root(aih_platform::Root::Data);
    std::fs::create_dir_all(&dir)?;
    Ok(aih_platform::Lock::acquire(
        &dir.join("paired-credentials.lock"),
    )?)
}

/// Canonical V2 records are authoritative; compatibility mirrors also live only
/// in Keychain. Both the app and CLI use the same service/account names.
#[cfg(target_os = "macos")]
fn write_keychain(domain: &str, key: &str, value: &Credential) -> Result<()> {
    let record = serde_json::to_string(value).map_err(|e| AppError::Client(e.to_string()))?;
    keychain::put(domain, &format!("aiherdToken:pairedV2:{key}"), &record)?;
    keychain::put(domain, &format!("aiherdToken:pairedId:{key}"), &value.id)?;
    keychain::put(domain, &format!("aiherdToken:paired:{key}"), &value.secret)?;
    Ok(())
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use keychain::testing::Rig;

    #[test]
    fn legacy_secret_without_id_is_migrated_before_refresh_and_compare() {
        let rig = Rig::new();
        let key = "https://relay.example";
        let name = format!("aiherdToken:paired:{key}");
        rig.legacy(&name, Some(&"11".repeat(32)));
        let old = CredentialStore::get(&rig.domain, key).unwrap().unwrap();
        assert_eq!(old.id, aih_ohttp::Keys::derive(&[0x11; 32]).id());
        assert!(rig.preference(&name).is_none());
        let new = Credential {
            id: old.id.clone(),
            secret: "22".repeat(32),
        };
        assert!(CredentialStore::replace(&rig.domain, key, &old, new.clone()).unwrap());
        assert_eq!(CredentialStore::get(&rig.domain, key).unwrap(), Some(new));
    }

    #[test]
    fn stale_writer_cannot_replace_a_newer_shared_credential() {
        let rig = Rig::new();
        let key = "https://relay.example";
        let a = Credential {
            id: "ab".repeat(16),
            secret: "11".repeat(32),
        };
        let b = Credential {
            id: a.id.clone(),
            secret: "22".repeat(32),
        };
        let c = Credential {
            id: a.id.clone(),
            secret: "33".repeat(32),
        };
        CredentialStore::put(&rig.domain, key, a.clone()).unwrap();
        assert!(CredentialStore::replace(&rig.domain, key, &a, b.clone()).unwrap());
        assert!(!CredentialStore::replace(&rig.domain, key, &a, c).unwrap());
        assert_eq!(CredentialStore::get(&rig.domain, key).unwrap(), Some(b));
    }

    #[test]
    fn new_credentials_are_keychain_only_and_preserve_unrelated_preferences() {
        let rig = Rig::new();
        rig.legacy("unrelated", Some("keep me"));
        let key = "https://relay.example|herd";
        for secret in ["00".repeat(32), "ab".repeat(32)] {
            let value = Credential {
                id: "cd".repeat(16),
                secret,
            };
            CredentialStore::put(&rig.domain, key, value.clone()).unwrap();
            assert_eq!(CredentialStore::get(&rig.domain, key).unwrap(), Some(value));
            for prefix in ["paired:", "pairedId:", "pairedV2:"] {
                assert!(rig
                    .preference(&format!("aiherdToken:{prefix}{key}"))
                    .is_none());
            }
            assert!(CredentialStore::list(&rig.domain)
                .unwrap()
                .contains(&key.to_string()));
        }
        CredentialStore::remove(&rig.domain, key).unwrap();
        assert!(CredentialStore::get(&rig.domain, key).unwrap().is_none());
        assert_eq!(rig.preference("unrelated").as_deref(), Some("keep me"));
    }

    #[test]
    fn migration_prefers_v2_and_cleans_legacy_mirrors() {
        let rig = Rig::new();
        let key = "https://relay.example|herd";
        let value = Credential {
            id: "cd".repeat(16),
            secret: "ab".repeat(32),
        };
        rig.legacy(
            &format!("aiherdToken:pairedV2:{key}"),
            Some(&serde_json::to_string(&value).unwrap()),
        );
        rig.legacy(&format!("aiherdToken:paired:{key}"), Some(&"11".repeat(32)));
        rig.legacy(&format!("aiherdToken:pairedId:{key}"), Some("stale"));
        assert_eq!(CredentialStore::get(&rig.domain, key).unwrap(), Some(value));
        for prefix in ["paired:", "pairedId:", "pairedV2:"] {
            assert!(rig
                .preference(&format!("aiherdToken:{prefix}{key}"))
                .is_none());
        }
    }

    #[test]
    fn locked_keychain_preserves_legacy_and_rejects_new_plaintext_fallback() {
        let rig = Rig::new();
        let key = "aiherdToken:https://legacy.example";
        rig.legacy(key, Some("old-fixture"));
        rig.lock();
        let read = keychain::read(&rig.domain, key);
        let write = keychain::put(&rig.domain, "aiherdToken:new", "new-fixture");
        rig.unlock();
        assert!(read.is_err());
        assert!(write.is_err());
        assert_eq!(rig.preference(key).as_deref(), Some("old-fixture"));
        assert!(rig.preference("aiherdToken:new").is_none());
        assert_eq!(
            keychain::read(&rig.domain, key).unwrap().as_deref(),
            Some("old-fixture")
        );
        assert!(rig.preference(key).is_none());
    }
}
