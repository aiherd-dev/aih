//! Native persistence for admission floors. Every operation merges under a
//! file lock, so independent processes cannot overwrite a newer authority
//! record with a stale in-memory snapshot. Corruption never resets trust.
use super::{Admitted, Certificate, Policy, Role};
use crate::bootstrap::Swarm;
use std::collections::BTreeMap;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

const MAX_STATE_BYTES: usize = 64 * 1024 * 1024;

pub struct Store {
    path: PathBuf,
    cache: Mutex<Option<Cached>>,
    existed: AtomicBool,
}

type Stamp = (u64, u64, u64, i64, i64, i64, i64, u32, u32, u64);
struct Cached {
    stamp: Option<Stamp>,
    swarm: String,
    genesis: crate::bootstrap::Genesis,
    policy: Policy,
    permits: BTreeMap<(Vec<u8>, Role, String), Permit>,
}

struct Permit {
    certificate: Certificate,
    not_before: u64,
    expires: u64,
}

#[cfg(unix)]
fn stamp(path: &std::path::Path) -> Result<Option<Stamp>, String> {
    match std::fs::symlink_metadata(path) {
        Ok(m) => Ok(Some((
            m.dev(),
            m.ino(),
            m.len(),
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec(),
            m.mode(),
            m.uid(),
            m.nlink(),
        ))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

impl Store {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            cache: Mutex::new(None),
            existed: AtomicBool::new(false),
        }
    }

    fn transact<T>(
        &self,
        swarm: &Swarm,
        action: impl FnOnce(&mut Cached) -> Result<(T, bool), String>,
    ) -> Result<T, String> {
        let parent = self.path.parent().ok_or("admission state has no parent")?;
        aih_platform::private_dir(parent).map_err(|e| e.to_string())?;
        let _lock = aih_platform::Lock::acquire(&self.path.with_extension("admission.lock"))
            .map_err(|e| e.to_string())?;
        let current_stamp = stamp(&self.path)?;
        if current_stamp.is_some() {
            self.existed.store(true, Ordering::Relaxed);
        } else if self.existed.load(Ordering::Relaxed) {
            return Err("admission state disappeared".into());
        }
        let mut cache = self.cache.lock().map_err(|_| "admission cache poisoned")?;
        let previous = cache.take();
        let mut snapshot = if let Some(cached) = previous.filter(|c| {
            c.stamp == current_stamp && c.swarm == swarm.id && c.genesis == swarm.genesis
        }) {
            cached
        } else {
            let policy = match aih_platform::read_private_bounded(&self.path, MAX_STATE_BYTES) {
                Ok(bytes) => {
                    let policy: Policy =
                        serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
                    policy.validate(swarm)?;
                    policy
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Policy::new(swarm)?,
                Err(e) => return Err(e.to_string()),
            };
            Cached {
                stamp: current_stamp,
                swarm: swarm.id.clone(),
                genesis: swarm.genesis.clone(),
                policy,
                permits: BTreeMap::new(),
            }
        };
        let (result, changed) = action(&mut snapshot)?;
        if changed {
            snapshot.permits.clear();
            let bytes = serde_json::to_vec(&snapshot.policy).map_err(|e| e.to_string())?;
            if bytes.len() > MAX_STATE_BYTES {
                return Err("admission state exceeds byte limit".into());
            }
            aih_platform::atomic_write(&self.path, &bytes).map_err(|e| e.to_string())?;
            self.existed.store(true, Ordering::Relaxed);
        }
        snapshot.stamp = stamp(&self.path)?;
        *cache = Some(snapshot);
        Ok(result)
    }

    /// Record the root's new permission even when the requested role will be
    /// denied. Otherwise a role downgrade could be followed by an old grant.
    /// Returning success always means persistence completed before permission
    /// was handed back to the caller.
    pub fn authorize(
        &self,
        blob: Vec<u8>,
        swarm: &Swarm,
        role: Role,
        origin: &str,
        now: u64,
    ) -> Result<Admitted, String> {
        self.transact(swarm, |snapshot| {
            let key = (blob, role, origin.to_owned());
            if let Some(permit) = snapshot.permits.get(&key) {
                // This exact permission was proved against this unchanged
                // durable snapshot. Time is still checked on every use,
                // including clock rollback and the earliest root expiry.
                if now >= permit.not_before && now < permit.expires {
                    return Ok((
                        Ok(Admitted {
                            certificate: permit.certificate.clone(),
                        }),
                        false,
                    ));
                }
                return Ok((Err("authority record is not current".into()), false));
            }
            let changed = snapshot
                .policy
                .observe_certificate(key.0.clone(), swarm, now)?;
            let result = snapshot.policy.authorize(&key.0, swarm, role, origin, now);
            if let Ok(admitted) = &result {
                let certificate = admitted.certificate().clone();
                let mut issued = certificate.issued;
                let mut expires = certificate.expires;
                for blob in snapshot.policy.revocations.values() {
                    let (_, policy) = super::verify_revocations(blob, swarm)?;
                    issued = issued.max(policy.issued);
                    expires = expires.min(policy.expires);
                }
                if snapshot.permits.len() >= super::MAX_CERTIFICATES {
                    snapshot.permits.clear();
                }
                snapshot.permits.insert(
                    key,
                    Permit {
                        certificate,
                        not_before: issued.saturating_sub(super::CLOCK_SKEW),
                        expires,
                    },
                );
            }
            // transact invalidates permissions on every persisted change,
            // and does not expose a new permission until its write succeeds.
            Ok((result, changed))
        })?
    }

    pub fn observe_revocations(
        &self,
        blob: Vec<u8>,
        swarm: &Swarm,
        now: u64,
    ) -> Result<bool, String> {
        self.transact(swarm, |snapshot| {
            let changed = snapshot.policy.observe_revocations(blob, swarm, now)?;
            Ok((changed, changed))
        })
    }

    pub fn revocation_blobs(&self, swarm: &Swarm) -> Result<Vec<Vec<u8>>, String> {
        self.transact(swarm, |snapshot| {
            Ok((snapshot.policy.revocation_blobs(), false))
        })
    }

    /// Merge independently authorized root records before deciding permission
    /// and checking possession. A denied/revoked or forged node reply cannot
    /// erase a newer signed revocation or certificate floor we just learned.
    pub fn admit_probe(
        &self,
        request: &super::probe::Request,
        reply: &super::probe::Reply,
        swarm: &Swarm,
        now: u64,
    ) -> Result<Admitted, String> {
        let challenge = request.validate(swarm)?;
        let (certificate, policies, proof) = reply.bundle(swarm)?;
        let admitted = self.transact(swarm, |snapshot| {
            let mut changed = false;
            for blob in policies {
                let (issuer, incoming) = super::verify_revocations(&blob, swarm)?;
                if let Some(old) = snapshot.policy.revocations.get(&issuer) {
                    if super::verify_revocations(old, swarm)?.1.sequence > incoming.sequence {
                        // Older mirrors cannot displace a newer local floor.
                        continue;
                    }
                }
                match snapshot.policy.observe_revocations(blob, swarm, now) {
                    Ok(updated) => changed |= updated,
                    Err(e) => return Ok((Err(e), changed)),
                }
            }
            match snapshot
                .policy
                .observe_certificate(certificate.clone(), swarm, now)
            {
                Ok(updated) => changed |= updated,
                Err(e) => return Ok((Err(e), changed)),
            }
            Ok((
                snapshot
                    .policy
                    .authorize(&certificate, swarm, request.role, &request.origin, now),
                changed,
            ))
        })??;
        admitted.verify_proof(&challenge, &reply.payload(request)?, &proof)?;
        Ok(admitted)
    }
}

// Windows ACL changes are not represented by modification times: revalidate every read.
#[cfg(windows)]
fn stamp(path: &std::path::Path) -> Result<Option<Stamp>, String> {
    static SERIAL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(Some((
            SERIAL.fetch_add(1, Ordering::Relaxed),
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}
