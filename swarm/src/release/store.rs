//! Durable per-channel release floors. Expiry never discards a floor. A newer
//! release for an unsupported target still prevents fallback to an older one.
use super::{Channel, Verified, MAX_MANIFEST_BYTES};
use crate::bootstrap::Swarm;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
};

const MAX_STATE_BYTES: usize = MAX_MANIFEST_BYTES * 8 + 4096;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct State {
    version: u32,
    swarm: String,
    time_floor: u64,
    channels: BTreeMap<Channel, Vec<u8>>,
}

pub struct Store {
    path: PathBuf,
    existed: AtomicBool,
}

impl Store {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            existed: AtomicBool::new(false),
        }
    }

    /// Read verified persisted announcements, including expired rollback floors.
    pub fn snapshot(&self, swarm: &Swarm) -> Result<BTreeMap<Channel, Vec<u8>>, String> {
        aih_platform::private_dir(self.path.parent().ok_or("release state has no parent")?)
            .map_err(|e| e.to_string())?;
        let _lock = aih_platform::Lock::acquire(&self.path.with_extension("release.lock"))
            .map_err(|e| e.to_string())?;
        match aih_platform::read_private_bounded(&self.path, MAX_STATE_BYTES) {
            Ok(bytes) => {
                self.existed.store(true, Ordering::Relaxed);
                let state: State = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
                if state.version != 1 || state.swarm != swarm.id || state.channels.len() > 2 {
                    return Err("invalid release state context".into());
                }
                for (channel, blob) in &state.channels {
                    if super::verify(blob, swarm)?.manifest().channel != *channel {
                        return Err("release state channel mismatch".into());
                    }
                }
                Ok(state.channels)
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    && !self.existed.load(Ordering::Relaxed) =>
            {
                Ok(BTreeMap::new())
            }
            Err(e) => Err(e.to_string()),
        }
    }

    /// Persists before returning permission to consider an artifact. Admission
    /// and release authorities are separate. No receipt bypasses this floor.
    pub fn observe(&self, blob: &[u8], swarm: &Swarm, now: u64) -> Result<Verified, String> {
        let incoming = super::verify(blob, swarm)?;
        aih_platform::private_dir(self.path.parent().ok_or("release state has no parent")?)
            .map_err(|e| e.to_string())?;
        let _lock = aih_platform::Lock::acquire(&self.path.with_extension("release.lock"))
            .map_err(|e| e.to_string())?;
        let mut state = match aih_platform::read_private_bounded(&self.path, MAX_STATE_BYTES) {
            Ok(bytes) => {
                self.existed.store(true, Ordering::Relaxed);
                let state: State = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
                if state.version != 1 || state.swarm != swarm.id || state.channels.len() > 2 {
                    return Err("invalid release state context".into());
                }
                for (channel, old) in &state.channels {
                    if super::verify(old, swarm)?.manifest().channel != *channel {
                        return Err("release state channel mismatch".into());
                    }
                }
                state
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if self.existed.load(Ordering::Relaxed) {
                    return Err("release state disappeared".into());
                }
                State {
                    version: 1,
                    swarm: swarm.id.clone(),
                    time_floor: 0,
                    channels: BTreeMap::new(),
                }
            }
            Err(e) => return Err(e.to_string()),
        };
        let time = now.max(state.time_floor);
        let current = incoming.current(time);
        // Remember elapsed time even on expiry; a clock rollback must not
        // revive a previously expired announcement on the next invocation.
        let mut changed = time != state.time_floor;
        state.time_floor = time;
        let m = incoming.manifest();
        let decision = match state.channels.get(&m.channel) {
            Some(old) if old == blob => current,
            Some(old) if super::verify(old, swarm)?.manifest().sequence >= m.sequence => {
                Err("release rollback or equal-sequence conflict".into())
            }
            _ => {
                // A valid signed higher version is a rollback floor even if
                // expired or not yet usable. Never fall back to an older
                // announcement merely because the newest cannot install.
                state.channels.insert(m.channel, blob.to_vec());
                changed = true;
                current
            }
        };
        if changed {
            let bytes = serde_json::to_vec(&state).map_err(|e| e.to_string())?;
            if bytes.len() > MAX_STATE_BYTES {
                return Err("release state too large".into());
            }
            aih_platform::atomic_write(&self.path, &bytes).map_err(|e| e.to_string())?;
            self.existed.store(true, Ordering::Relaxed);
        }
        decision?;
        Ok(incoming)
    }
}
