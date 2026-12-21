//! Durable client encryption-record floors, scoped to a swarm and routing ID.
//! A signature proves ownership, not freshness. Keep the newest signed bytes
//! after expiry so an older, longer-lived record cannot become acceptable again.
use aih_ohttp::Record;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

const MAX_STATE_BYTES: usize = 8 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    version: u32,
    swarm: String,
    id: String,
    blob: Vec<u8>,
}

pub struct Store {
    path: PathBuf,
    swarm: String,
    id: String,
}

impl Store {
    pub fn new(directory: &Path, swarm: &str, id: &str) -> Result<Self, String> {
        fn hex(value: &str, len: usize) -> bool {
            value.len() == len
                && value
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }
        if !directory.is_absolute() || !hex(swarm, 64) || !hex(id, 32) {
            return Err("invalid encryption-record store namespace or path".into());
        }
        Ok(Self {
            path: directory.join(format!("{swarm}-{id}.json")),
            swarm: swarm.into(),
            id: id.into(),
        })
    }

    fn verify(&self, blob: &[u8], now: u64) -> Result<Record, String> {
        if blob.len() > crate::directory::MAX_RECORD_BYTES {
            return Err("encryption record exceeds byte limit".into());
        }
        aih_ohttp::verify_record(&self.id, blob, now).map_err(|e| e.to_string())
    }

    fn read(&self) -> Result<Option<(State, Record)>, String> {
        let bytes = match aih_platform::read_private_bounded(&self.path, MAX_STATE_BYTES) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.to_string()),
        };
        let state: State = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        if state.version != 1 || state.swarm != self.swarm || state.id != self.id {
            return Err("encryption-record store namespace mismatch".into());
        }
        // Expiry does not discard the ordering floor. Recheck the signature,
        // pinned identity and key configuration even for an expired record.
        let record = self.verify(&state.blob, 0)?;
        Ok(Some((state, record)))
    }

    /// Read the durable value on every cache use. Other processes can have
    /// advanced it since this Dial last fetched a record. Atomic replacement
    /// gives each read one complete state without waiting for a writer's lock.
    pub fn cached(&self, now: u64) -> Result<Option<Record>, String> {
        Ok(self
            .read()?
            .and_then(|(_, record)| (record.expiry > now).then_some(record)))
    }

    /// Persist before exposing the key. A busy writer fails this attempt rather
    /// than blocking a bounded network worker indefinitely. The caller may retry.
    pub fn accept(&self, blob: Vec<u8>, now: u64) -> Result<Record, String> {
        let record = self.verify(&blob, now)?;
        aih_platform::private_dir(self.path.parent().unwrap()).map_err(|e| e.to_string())?;
        let _lock = aih_platform::Lock::try_acquire(&self.path.with_extension("lock"))
            .map_err(|e| e.to_string())?;
        if let Some((stored, floor)) = self.read()? {
            if record.seq < floor.seq {
                return Err("encryption-record sequence rollback".into());
            }
            if record.seq == floor.seq {
                if blob != stored.blob {
                    return Err("conflicting encryption records at the same sequence".into());
                }
                return Ok(record);
            }
        }
        let state = State {
            version: 1,
            swarm: self.swarm.clone(),
            id: self.id.clone(),
            blob,
        };
        let bytes = serde_json::to_vec(&state).map_err(|e| e.to_string())?;
        aih_platform::atomic_write(&self.path, &bytes).map_err(|e| e.to_string())?;
        Ok(record)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aih_ohttp::{gen_kem_keypair, key_config, sign_record, Keys};
    struct Fixture {
        root: PathBuf,
        keys: Keys,
        key: Vec<u8>,
    }
    impl Fixture {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "aih-record-floor-{}",
                aih_ohttp::hex(&aih_ohttp::rand_bytes::<16>())
            ));
            let (_, pk) = gen_kem_keypair();
            Self {
                root,
                keys: Keys::derive(&[19; 32]),
                key: key_config(1, &pk),
            }
        }
        fn store(&self) -> Store {
            Store::new(&self.root, &"ab".repeat(32), &self.keys.id()).unwrap()
        }
        fn blob(&self, seq: u64, expiry: u64) -> Vec<u8> {
            sign_record(
                &self.keys,
                &Record {
                    seq,
                    expiry,
                    key_config: self.key.clone(),
                },
            )
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn restart_and_independent_readers_retain_expired_floors_and_conflicts() {
        let f = Fixture::new();
        let a = f.store();
        let b = f.store();
        assert!(a.cached(100).unwrap().is_none());
        a.accept(f.blob(10, 200), 100).unwrap();
        b.accept(f.blob(20, 150), 100).unwrap();
        assert_eq!(a.cached(110).unwrap().unwrap().seq, 20);
        assert!(a
            .accept(f.blob(15, 200), 110)
            .unwrap_err()
            .contains("rollback"));
        assert!(a
            .accept(f.blob(20, 200), 110)
            .unwrap_err()
            .contains("conflicting"));
        assert_eq!(a.accept(f.blob(20, 150), 110).unwrap().seq, 20);
        assert!(f.store().cached(150).unwrap().is_none());
        assert!(f.store().accept(f.blob(19, 500), 151).is_err());
        assert_eq!(f.store().accept(f.blob(21, 500), 151).unwrap().seq, 21);
    }

    #[test]
    fn invalid_input_namespace_corruption_and_oversized_state_fail_closed() {
        let f = Fixture::new();
        let s = f.store();
        let mut bad = f.blob(10, 200);
        bad[33] ^= 1;
        assert!(s.accept(bad, 100).is_err());
        assert!(s
            .accept(vec![0; crate::directory::MAX_RECORD_BYTES + 1], 100)
            .is_err());
        assert!(s.accept(f.blob(10, 100), 100).is_err());
        assert!(!s.path.exists());
        s.accept(f.blob(10, 200), 100).unwrap();
        let other = Store::new(&f.root, &"cd".repeat(32), &f.keys.id()).unwrap();
        assert!(other.cached(100).unwrap().is_none());
        aih_platform::atomic_write(&other.path, &std::fs::read(&s.path).unwrap()).unwrap();
        assert!(other.cached(100).is_err());
        for bad in [b"broken".to_vec(), vec![0; MAX_STATE_BYTES + 1]] {
            aih_platform::atomic_write(&s.path, &bad).unwrap();
            assert!(s.cached(100).is_err());
            assert!(s.accept(f.blob(20, 200), 100).is_err());
        }
        assert!(Store::new(&f.root, &"ab".repeat(32), "../wrong").is_err());
        assert!(Store::new(Path::new("relative"), &"ab".repeat(32), &f.keys.id()).is_err());
    }

    #[test]
    fn busy_writer_does_not_block_or_return_an_unpersisted_key() {
        let f = Fixture::new();
        let s = f.store();
        s.accept(f.blob(10, 200), 100).unwrap();
        let guard = aih_platform::Lock::acquire(&s.path.with_extension("lock")).unwrap();
        assert!(s.accept(f.blob(20, 200), 100).is_err());
        assert_eq!(s.cached(100).unwrap().unwrap().seq, 10);
        drop(guard);
        assert_eq!(s.accept(f.blob(20, 200), 100).unwrap().seq, 20);
    }
}
