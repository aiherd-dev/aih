//! Shared private storage and credentials.
use std::io;
use std::path::{Path, PathBuf};
#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub use unix::*;
#[cfg(windows)]
pub mod windows;
#[cfg(windows)]
pub use windows::*;

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct Credential {
    pub id: String,
    pub secret: String,
}

/// A durable signing generation. Starting a replacement issuer fences the
/// previous one even if one of its background tasks has not stopped yet.
pub struct SequenceIssuer {
    path: PathBuf,
    generation: u64,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SequenceState {
    generation: u64,
    sequence: u64,
}

impl SequenceIssuer {
    fn transact<T>(
        path: &Path,
        f: impl FnOnce(&mut SequenceState) -> io::Result<T>,
    ) -> io::Result<T> {
        private_dir(
            path.parent()
                .ok_or_else(|| io::Error::other("sequence path has no parent"))?,
        )?;
        let _lock = Lock::acquire(&path.with_extension("sequence.lock"))?;
        let mut state = match read_private(path) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(io::Error::other)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => SequenceState {
                generation: 0,
                sequence: 0,
            },
            Err(e) => return Err(e),
        };
        let result = f(&mut state)?;
        atomic_write(path, &serde_json::to_vec(&state)?)?;
        Ok(result)
    }

    pub fn start(path: PathBuf) -> io::Result<Self> {
        let generation = Self::transact(&path, |state| {
            state.generation = state
                .generation
                .checked_add(1)
                .ok_or_else(|| io::Error::other("signing generation exhausted"))?;
            Ok(state.generation)
        })?;
        Ok(Self { path, generation })
    }

    /// Persist before handing the sequence to a signer. `floor` supports
    /// migration from clock-based sequences but is never allowed to roll back.
    pub fn next(&self, floor: u64) -> io::Result<u64> {
        Self::transact(&self.path, |state| {
            if state.generation != self.generation {
                return Err(io::Error::other("signing generation superseded"));
            }
            state.sequence = state
                .sequence
                .checked_add(1)
                .ok_or_else(|| io::Error::other("signing sequence exhausted"))?
                .max(floor);
            Ok(state.sequence)
        })
    }
}
#[derive(serde::Serialize, serde::Deserialize)]
struct Records {
    version: u32,
    records: std::collections::BTreeMap<String, Credential>,
}

pub struct CredentialStore {
    path: PathBuf,
    #[cfg(windows)]
    encrypted: bool,
}
impl CredentialStore {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            #[cfg(windows)]
            encrypted: false,
        }
    }
    /// An opt-in, current-user DPAPI store. Separate UI storage avoids changing
    /// the on-disk contract of older installed CLI clients.
    #[cfg(windows)]
    pub fn encrypted(path: PathBuf) -> Self {
        Self {
            path,
            encrypted: true,
        }
    }
    pub fn default_path() -> PathBuf {
        root(Root::Data).join("credentials.json")
    }
    fn transact<T>(&self, write: bool, action: impl FnOnce(&mut Records) -> T) -> io::Result<T> {
        let parent = self
            .path
            .parent()
            .ok_or_else(|| io::Error::other("credential path has no parent"))?;
        private_dir(parent)?;
        let _lock = Lock::acquire(&self.path.with_extension("lock"))?;
        let mut records = match read_private(&self.path) {
            Ok(b) => {
                #[cfg(windows)]
                let b = if self.encrypted {
                    windows::unprotect_credentials(&b)?
                } else {
                    b
                };
                let mut b = b;
                let parsed = serde_json::from_slice::<Records>(&b).map_err(io::Error::other);
                b.fill(0);
                parsed?
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Records {
                version: 1,
                records: Default::default(),
            },
            Err(e) => return Err(e),
        };
        if records.version != 1 {
            return Err(io::Error::other("unsupported credential store version"));
        }
        let result = action(&mut records);
        if write {
            let bytes = serde_json::to_vec(&records)?;
            #[cfg(windows)]
            let bytes = if self.encrypted {
                let mut bytes = bytes;
                let protected = windows::protect_credentials(&bytes);
                bytes.fill(0);
                protected?
            } else {
                bytes
            };
            atomic_write(&self.path, &bytes)?;
        }
        Ok(result)
    }
    pub fn get(&self, key: &str) -> io::Result<Option<Credential>> {
        self.transact(false, |r| r.records.get(key).cloned())
    }
    pub fn put(&self, key: &str, value: Credential) -> io::Result<()> {
        self.transact(true, |r| {
            r.records.insert(key.into(), value);
        })
    }
    /// Compare and replace under the same process/file lock as the write.
    pub fn replace(&self, key: &str, expected: &Credential, value: Credential) -> io::Result<bool> {
        self.transact(true, |r| {
            if r.records.get(key) != Some(expected) {
                return false;
            }
            r.records.insert(key.into(), value);
            true
        })
    }
    pub fn remove(&self, key: &str) -> io::Result<()> {
        self.transact(true, |r| {
            r.records.remove(key);
        })
    }
    pub fn list(&self) -> io::Result<Vec<String>> {
        self.transact(false, |r| r.records.keys().cloned().collect())
    }
}

#[cfg(test)]
mod credential_handoff_tests {
    use super::*;
    #[test]
    fn compare_and_replace_preserves_the_winning_credential_after_reload() {
        let dir = std::env::temp_dir().join(format!(
            "aih-credential-cas-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let path = dir.join("credentials.json");
        let store = CredentialStore::new(path.clone());
        let a = Credential {
            id: "herd".into(),
            secret: "old".into(),
        };
        let b = Credential {
            id: "herd".into(),
            secret: "new".into(),
        };
        store.put("device", a.clone()).unwrap();
        assert!(store.replace("device", &a, b.clone()).unwrap());
        assert!(!store.replace("device", &a, a.clone()).unwrap());
        assert_eq!(CredentialStore::new(path).get("device").unwrap(), Some(b));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
