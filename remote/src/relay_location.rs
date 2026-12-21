//! Per-herd location key pins and sequence floors. A directory response may
//! update an existing pin; only an authenticated herd response may create one.
use aih_swarm::location::Pin;
use std::path::PathBuf;

pub struct Cache {
    pub herd: String,
    swarm: String,
    local_only: Option<bool>,
    path: PathBuf,
    pub pin: Option<Pin>,
}

impl Cache {
    pub fn load(herd: &str) -> Result<Self, String> {
        if herd.len() != 32
            || !herd
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err("invalid herd ID for location cache".into());
        }
        let swarm = aih_swarm::namespace(aih_swarm::selected()?);
        let local_only = aih_swarm::selected()?.map(|s| s.genesis.local_only);
        let dir = crate::relay_seed::cache_path(&crate::relay_seed::Mode::Seed)
            .with_extension("locations");
        let dir = if dir.is_absolute() {
            dir
        } else {
            std::env::current_dir()
                .map_err(|e| e.to_string())?
                .join(dir)
        };
        let path = dir.join(format!("{swarm}-{herd}.json"));
        let mut cache = Self {
            herd: herd.into(),
            swarm,
            local_only,
            path,
            pin: None,
        };
        cache.pin = cache.read()?;
        Ok(cache)
    }

    fn read(&self) -> Result<Option<Pin>, String> {
        match aih_platform::read_private(&self.path) {
            Ok(bytes) => {
                if bytes.len() > 16 * 1024 {
                    return Err("location cache exceeds byte limit".into());
                }
                let pin: Pin = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
                pin.checked(&self.herd, &self.swarm)?;
                Ok(Some(pin))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }

    /// Expired records retain their sequence floor and offer probe hints only.
    pub fn hints(&self) -> Vec<String> {
        self.pin
            .as_ref()
            .and_then(|p| p.checked(&self.herd, &self.swarm).ok())
            .filter(|l| l.body.min_protocol <= 1 && l.body.max_protocol >= 1)
            .map(|l| l.body.relays)
            .unwrap_or_default()
    }

    pub fn learn_authenticated(&mut self, blob: Vec<u8>, now: u64) -> Result<bool, String> {
        self.merge(blob, now, true)
    }

    pub fn update_from_directory(&mut self, blob: Vec<u8>, now: u64) -> Result<bool, String> {
        self.merge(blob, now, false)
    }

    fn merge(&mut self, blob: Vec<u8>, now: u64, authenticated: bool) -> Result<bool, String> {
        // The usual response repeats an already verified immutable record.
        // Avoid signature work and disk locks when no state can change.
        if self.pin.as_ref().is_some_and(|p| {
            p.blob == blob && u64::from_be_bytes(p.blob[104..112].try_into().unwrap()) > now
        }) {
            return Ok(false);
        }
        // Check the supplied envelope before creating anything on disk.
        let candidate = Pin::from_authenticated(blob.clone(), &self.herd, &self.swarm, now)?;
        if let Some(local_only) = self.local_only {
            for origin in candidate.checked(&self.herd, &self.swarm)?.body.relays {
                aih_swarm::bootstrap::endpoint(&origin, local_only)?;
            }
        }
        let dir = self.path.parent().unwrap();
        aih_platform::private_dir(dir).map_err(|e| e.to_string())?;
        let _lock = aih_platform::Lock::acquire(&self.path.with_extension("lock"))
            .map_err(|e| e.to_string())?;
        let disk = self.read()?;
        let mut pin = match (self.pin.clone(), disk) {
            (Some(memory), Some(disk)) => {
                if memory.key != disk.key {
                    return Err("location key changed on disk".into());
                }
                if memory.checked(&self.herd, &self.swarm)?.sequence
                    > disk.checked(&self.herd, &self.swarm)?.sequence
                {
                    Some(memory)
                } else {
                    Some(disk)
                }
            }
            (memory, disk) => memory.or(disk),
        };
        // Adopt a newer durable floor even when the incoming record is stale.
        self.pin = pin.clone();
        let changed = if let Some(pin) = &mut pin {
            pin.update(blob, &self.herd, &self.swarm, now)?
        } else if authenticated {
            pin = Some(candidate);
            true
        } else {
            return Err("directory cannot establish a location key pin".into());
        };
        if changed {
            let bytes = serde_json::to_vec(pin.as_ref().unwrap()).map_err(|e| e.to_string())?;
            aih_platform::atomic_write(&self.path, &bytes).map_err(|e| e.to_string())?;
        }
        self.pin = pin;
        Ok(changed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn cache() -> Cache {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        Cache {
            herd: "aa".repeat(16),
            swarm: "bb".repeat(32),
            local_only: Some(true),
            pin: None,
            path: std::env::temp_dir()
                .join(format!(
                    "aih-location-cache-{}-{}",
                    std::process::id(),
                    N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                ))
                .join("record.json"),
        }
    }
    fn blob(cache: &Cache, sequence: u64, seed: u8, origin: &str) -> Vec<u8> {
        let keys = aih_ohttp::Keys::derive(&[seed; 32]);
        aih_swarm::location::sign(
            &keys.sig,
            &aih_swarm::location::Location {
                sequence,
                expiry: 190,
                body: aih_swarm::location::Body {
                    version: 1,
                    swarm: cache.swarm.clone(),
                    herd: cache.herd.clone(),
                    issued: 100,
                    min_protocol: 1,
                    max_protocol: 1,
                    relays: vec![origin.into()],
                },
            },
        )
        .unwrap()
    }
    #[test]
    fn directory_cannot_pin_and_local_swarm_rejects_public_origins() {
        let mut c = cache();
        assert!(c
            .update_from_directory(blob(&c, 10, 1, "http://127.0.0.1:1"), 100)
            .is_err());
        assert!(!c.path.exists());
        assert!(c
            .learn_authenticated(blob(&c, 10, 1, "https://public.test"), 100)
            .is_err());
        assert!(c
            .learn_authenticated(blob(&c, 10, 1, "http://127.0.0.1:1"), 100)
            .unwrap());
        assert!(c
            .learn_authenticated(blob(&c, 11, 2, "http://127.0.0.1:2"), 101)
            .is_err());
    }
    #[test]
    fn independent_caches_merge_durable_floors_without_regression() {
        let mut a = cache();
        a.learn_authenticated(blob(&a, 10, 1, "http://127.0.0.1:1"), 100)
            .unwrap();
        let mut b = Cache {
            herd: a.herd.clone(),
            swarm: a.swarm.clone(),
            local_only: a.local_only,
            path: a.path.clone(),
            pin: a.read().unwrap(),
        };
        b.update_from_directory(blob(&b, 20, 1, "http://127.0.0.1:2"), 101)
            .unwrap();
        assert!(a
            .update_from_directory(blob(&a, 15, 1, "http://127.0.0.1:3"), 102)
            .is_err());
        assert_eq!(a.hints(), vec!["http://127.0.0.1:2"]);
        assert_eq!(
            a.read()
                .unwrap()
                .unwrap()
                .checked(&a.herd, &a.swarm)
                .unwrap()
                .sequence,
            20
        );
        aih_platform::atomic_write(&a.path, b"broken").unwrap();
        assert!(a
            .learn_authenticated(blob(&a, 30, 1, "http://127.0.0.1:3"), 103)
            .is_err());
    }
}
