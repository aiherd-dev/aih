//! Independent, typed capability identities. No device or herd credential enters this registry.
use super::CapabilityKind;
pub use crate::expose::CapabilityClient;
use aih_ohttp::{rand_bytes, Keys, PrivateKey, Record, ReplayGuard};
use std::{
    collections::{HashMap, HashSet},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, LazyLock, Mutex,
    },
    time::{Duration, Instant},
};

pub struct CapabilityIdentity {
    pub id: String,
    pub kind: CapabilityKind,
    pub(crate) signer: Keys,
    pub(crate) keys: Keys,
    pub(crate) sk: PrivateKey,
    pub(crate) record: Vec<u8>,
    pub expires: u64,
    pub(crate) revoked: AtomicBool,
    pub(crate) replay: Mutex<ReplayGuard>,
    pub(crate) ready: Mutex<HashSet<String>>,
}
impl CapabilityIdentity {
    pub fn new(kind: CapabilityKind, capability: &[u8], expires: u64) -> Arc<Self> {
        let signer = Keys::derive(&rand_bytes::<32>());
        let (sk, pk) = aih_ohttp::gen_kem_keypair();
        let record = aih_ohttp::sign_record(
            &signer,
            &Record {
                seq: crate::ohttp::now(),
                expiry: expires,
                key_config: aih_ohttp::key_config(0, &pk),
            },
        );
        Arc::new(Self {
            id: signer.id(),
            kind,
            signer,
            keys: kind.derive_keys(capability),
            sk,
            record,
            expires,
            revoked: AtomicBool::new(false),
            replay: Mutex::new(ReplayGuard::default()),
            ready: Mutex::new(HashSet::new()),
        })
    }
    pub fn alive(&self) -> bool {
        !self.revoked.load(Ordering::SeqCst) && self.expires > crate::ohttp::now()
    }
    pub fn available(&self) -> bool {
        self.alive() && !self.ready.lock().unwrap().is_empty()
    }
}
static IDENTITIES: LazyLock<Mutex<HashMap<String, Arc<CapabilityIdentity>>>> =
    LazyLock::new(Default::default);
pub struct CapabilityRegistry;
impl CapabilityRegistry {
    pub fn insert(identity: Arc<CapabilityIdentity>) {
        IDENTITIES
            .lock()
            .unwrap()
            .insert(identity.id.clone(), identity);
    }
    pub fn remove(id: &str) {
        if let Some(s) = IDENTITIES.lock().unwrap().remove(id) {
            s.revoked.store(true, Ordering::SeqCst);
            s.ready.lock().unwrap().clear();
        }
    }
    pub fn lookup(id: &str) -> Option<Arc<CapabilityIdentity>> {
        IDENTITIES.lock().unwrap().get(id).cloned()
    }
    fn live() -> Vec<Arc<CapabilityIdentity>> {
        IDENTITIES
            .lock()
            .unwrap()
            .values()
            .filter(|s| s.alive())
            .cloned()
            .collect()
    }
}
pub struct CapabilityPublisher;
impl CapabilityPublisher {
    pub async fn run(base: String, bearer: String) {
        publish_loop(base, bearer).await
    }
}
/// Called by the tunnel's own reconciliation task. The bearer never enters a share or worker.
pub async fn publish_loop(base: String, bearer: String) {
    struct Cleanup {
        base: String,
        shares: Vec<Arc<CapabilityIdentity>>,
    }
    impl Drop for Cleanup {
        fn drop(&mut self) {
            for s in &self.shares {
                s.ready.lock().unwrap().remove(&self.base);
            }
        }
    }
    let mut cleanup = Cleanup {
        base: base.clone(),
        shares: Vec::new(),
    };
    let mut checked: HashMap<String, Instant> = HashMap::new();
    loop {
        let current = CapabilityRegistry::live();
        checked.retain(|id, _| current.iter().any(|s| &s.id == id));
        for s in &cleanup.shares {
            if !current.iter().any(|c| c.id == s.id) {
                s.ready.lock().unwrap().remove(&base);
                crate::ohttp::claim(&base, &base, &s.id, &s.signer, &bearer, "DELETE").await;
            }
        }
        cleanup.shares = current.clone();
        if !current.is_empty() {
            let b = base.clone();
            let capable = tokio::task::spawn_blocking(move || {
                crate::relay_admission::agent()
                    .get(&format!("{b}/v1/version"))
                    .timeout(Duration::from_secs(3))
                    .call()
                    .ok()
                    .and_then(|r| {
                        serde_json::from_reader::<_, serde_json::Value>(std::io::Read::take(
                            r.into_reader(),
                            65536,
                        ))
                        .ok()
                    })
                    .and_then(|v| {
                        v["features"]
                            .as_array()
                            .map(|a| a.iter().any(|f| f == "file-share-v1"))
                    })
                    .unwrap_or(false)
            })
            .await
            .unwrap_or(false);
            for s in current {
                if checked
                    .get(&s.id)
                    .is_some_and(|t| t.elapsed() < Duration::from_secs(10))
                {
                    continue;
                }
                let published = capable
                    && crate::ohttp::put_bytes(
                        &base,
                        &format!("/v1/reg/{}", s.id),
                        s.record.clone(),
                    )
                    .await;
                let claimed = published
                    && crate::ohttp::claim(&base, &base, &s.id, &s.signer, &bearer, "PUT").await;
                if claimed && s.alive() {
                    s.ready.lock().unwrap().insert(base.clone());
                    checked.insert(s.id.clone(), Instant::now());
                } else {
                    s.ready.lock().unwrap().remove(&base);
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn capability_kinds_and_signers_are_isolated() {
        let secret = [8; 32];
        let share =
            CapabilityIdentity::new(CapabilityKind::FileShare, &secret, crate::ohttp::now() + 60);
        let exposure =
            CapabilityIdentity::new(CapabilityKind::Expose, &secret, crate::ohttp::now() + 60);
        let request = crate::ohttp::client_request(
            &share.keys,
            &aih_ohttp::verify_record(&exposure.id, &exposure.record, crate::ohttp::now())
                .unwrap()
                .key_config,
            "GET",
            "/",
            &[],
            &[],
        )
        .unwrap();
        assert!(
            aih_ohttp::decapsulate_any(&[&exposure.keys], &[(0, &exposure.sk)], &request.blob)
                .is_err()
        );
        assert_ne!(share.id, exposure.id);
        assert_ne!(share.id, Keys::derive(&secret).id());
        let record = aih_ohttp::verify_record(&exposure.id, &exposure.record, crate::ohttp::now());
        assert!(record.is_ok());
    }
}
