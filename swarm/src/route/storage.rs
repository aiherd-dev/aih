//! Durable client route-lease floors, scoped to a swarm and routing ID.
//! A signature proves ownership, not freshness. Keep the newest signed bytes
//! after expiry so an older, longer-lived record cannot become acceptable again.
use super::Lease;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

const MAX_STATE_BYTES: usize = 16 * 1024;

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
            return Err("invalid route-lease store namespace or path".into());
        }
        Ok(Self {
            path: directory.join(format!("{swarm}-{id}.json")),
            swarm: swarm.into(),
            id: id.into(),
        })
    }

    fn verify(&self, blob: &[u8]) -> Result<Lease, String> {
        if blob.len() > super::MAX_BYTES {
            return Err("route lease exceeds byte limit".into());
        }
        super::verify(blob, &self.id, &self.swarm)
    }

    fn read(&self) -> Result<Option<(State, Lease)>, String> {
        let bytes = match aih_platform::read_private_bounded(&self.path, MAX_STATE_BYTES) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.to_string()),
        };
        let state: State = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        if state.version != 1 || state.swarm != self.swarm || state.id != self.id {
            return Err("route-lease store namespace mismatch".into());
        }
        // Expiry does not discard the ordering floor. Recheck the signature,
        // pinned identity and swarm namespace even for an expired record.
        let record = self.verify(&state.blob)?;
        Ok(Some((state, record)))
    }

    /// Read the durable value on every cache use. Other processes can have
    /// advanced it since this Dial last fetched a record. Atomic replacement
    /// gives each read one complete state without waiting for a writer's lock.
    pub fn cached(&self, now: u64) -> Result<Option<Lease>, String> {
        Ok(self
            .read()?
            .and_then(|(_, record)| (record.fresh(now)).then_some(record)))
    }

    /// Persist before exposing the routes. A busy writer fails this attempt rather
    /// than blocking a bounded network worker indefinitely. The caller may retry.
    pub fn accept(&self, blob: Vec<u8>, now: u64) -> Result<Lease, String> {
        let record = self.verify(&blob)?;
        if !record.fresh(now) {
            return Err("route lease is expired or issued in the future".into());
        }
        aih_platform::private_dir(self.path.parent().unwrap()).map_err(|e| e.to_string())?;
        let _lock = aih_platform::Lock::try_acquire(&self.path.with_extension("lock"))
            .map_err(|e| e.to_string())?;
        if let Some((stored, floor)) = self.read()? {
            if record.sequence < floor.sequence {
                return Err("route-lease sequence rollback".into());
            }
            if record.sequence == floor.sequence {
                if blob != stored.blob {
                    return Err("conflicting route leases at the same sequence".into());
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
    use crate::route::{id, sign, Body};
    use ed25519_dalek::SigningKey;
    struct Fixture {
        root: PathBuf,
        key: SigningKey,
    }
    impl Fixture {
        fn new() -> Self {
            Self {
                root: std::env::temp_dir().join(format!(
                    "aih-route-floor-{}",
                    aih_ohttp::hex(&aih_ohttp::rand_bytes::<16>())
                )),
                key: SigningKey::from_bytes(&[22; 32]),
            }
        }
        fn store(&self) -> Store {
            Store::new(&self.root, &"ab".repeat(32), &id(&self.key)).unwrap()
        }
        fn blob(&self, sequence: u64, expiry: u64, empty: bool) -> Vec<u8> {
            sign(
                &self.key,
                &Lease {
                    sequence,
                    expiry,
                    body: Body {
                        version: 1,
                        swarm: "ab".repeat(32),
                        herd: id(&self.key),
                        issued: 100,
                        min_protocol: 1,
                        max_protocol: 1,
                        relays: if empty {
                            vec![]
                        } else {
                            vec!["https://relay.test".into()]
                        },
                    },
                },
            )
            .unwrap()
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn withdrawals_supersede_cached_routes_and_expired_floors_survive_restart() {
        let f = Fixture::new();
        let a = f.store();
        let b = f.store();
        assert!(a.cached(100).unwrap().is_none());
        a.accept(f.blob(10, 210, false), 100).unwrap();
        b.accept(f.blob(20, 150, true), 100).unwrap();
        assert!(a.cached(110).unwrap().unwrap().body.relays.is_empty());
        assert!(a
            .accept(f.blob(15, 210, false), 110)
            .unwrap_err()
            .contains("rollback"));
        assert!(a
            .accept(f.blob(20, 210, false), 110)
            .unwrap_err()
            .contains("conflicting"));
        assert_eq!(a.accept(f.blob(20, 150, true), 110).unwrap().sequence, 20);
        assert!(f.store().cached(150).unwrap().is_none());
        assert!(f.store().accept(f.blob(19, 210, false), 151).is_err());
        assert_eq!(
            f.store()
                .accept(f.blob(21, 210, false), 151)
                .unwrap()
                .sequence,
            21
        );
    }

    #[test]
    fn invalid_signatures_times_namespaces_corruption_and_oversize_fail_closed() {
        let f = Fixture::new();
        let s = f.store();
        let mut bad = f.blob(10, 200, false);
        bad[33] ^= 1;
        assert!(s.accept(bad, 100).is_err());
        assert!(s.accept(vec![0; crate::route::MAX_BYTES + 1], 100).is_err());
        assert!(s.accept(f.blob(10, 200, false), 200).is_err());
        assert!(s.accept(f.blob(10, 200, false), 69).is_err());
        assert!(!s.path.exists());
        s.accept(f.blob(10, 200, false), 100).unwrap();
        let other = Store::new(&f.root, &"cd".repeat(32), &id(&f.key)).unwrap();
        assert!(other.cached(100).unwrap().is_none());
        aih_platform::atomic_write(&other.path, &std::fs::read(&s.path).unwrap()).unwrap();
        assert!(other.cached(100).is_err());
        assert!(other.accept(f.blob(10, 200, false), 100).is_err());
        for bad in [b"broken".to_vec(), vec![0; MAX_STATE_BYTES + 1]] {
            aih_platform::atomic_write(&s.path, &bad).unwrap();
            assert!(s.cached(100).is_err());
            assert!(s.accept(f.blob(20, 200, false), 100).is_err());
        }
        assert!(Store::new(&f.root, &"ab".repeat(32), "../wrong").is_err());
        assert!(Store::new(Path::new("relative"), &"ab".repeat(32), &id(&f.key)).is_err());
    }

    #[test]
    fn busy_writer_cannot_expose_unpersisted_routes() {
        let f = Fixture::new();
        let s = f.store();
        s.accept(f.blob(10, 200, false), 100).unwrap();
        let lock = aih_platform::Lock::acquire(&s.path.with_extension("lock")).unwrap();
        assert!(s.accept(f.blob(20, 200, true), 100).is_err());
        assert_eq!(s.cached(100).unwrap().unwrap().sequence, 10);
        drop(lock);
        assert_eq!(s.accept(f.blob(20, 200, true), 100).unwrap().sequence, 20);
    }
}
