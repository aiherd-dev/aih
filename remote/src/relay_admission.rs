//! Admission at native client/herd relay boundaries. Discovery supplies hints;
//! only a fresh node proof and current durable authority policy permit traffic.
use aih_swarm::{
    admission::{self, probe, store::Store, Role},
    bootstrap::Swarm,
};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};

const PROOF_LIFETIME: Duration = Duration::from_secs(5);
const NEGATIVE_LIFETIME: Duration = Duration::from_secs(1);
const FETCH_BUDGET: Duration = Duration::from_millis(1500);
pub(crate) const CHECK_BUDGET: Duration = Duration::from_secs(2);
const MAX_ORIGINS: usize = 256;

#[derive(Clone, Debug)]
pub struct Node {
    pub id: String,
    pub operator: String,
    pub failure_domain: String,
    pub drain_until: Option<u64>,
}
struct Receipt {
    certificate: Vec<u8>,
    node: Node,
    proved: Instant,
}
#[derive(Default)]
struct Entry {
    receipt: Option<Receipt>,
    failed: Option<(Instant, String)>,
}
struct Client {
    swarm: Swarm,
    store: Arc<Store>,
    entries: Mutex<BTreeMap<(String, Role), Arc<tokio::sync::Mutex<Entry>>>>,
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

impl Client {
    async fn policy<T: Send + 'static>(
        &self,
        action: impl FnOnce(&Store) -> Result<T, String> + Send + 'static,
    ) -> Result<T, String> {
        // File locks and signature verification cannot block the deadline.
        // Cancelled jobs may finish persisting independently signed authority
        // facts, but cannot install a possession receipt. Bound these jobs.
        static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
        let permit = SLOTS
            .acquire()
            .await
            .map_err(|_| "admission verifier unavailable")?;
        let store = self.store.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            action(&store)
        })
        .await
        .map_err(|e| e.to_string())?
    }

    fn entry(&self, origin: &str, role: Role) -> Result<Arc<tokio::sync::Mutex<Entry>>, String> {
        let key = (origin.to_owned(), role);
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| "node proof cache poisoned")?;
        if !entries.contains_key(&key) && entries.len() >= MAX_ORIGINS {
            // Drop idle entries, never a gate another request is using.
            entries.retain(|_, entry| Arc::strong_count(entry) > 1);
            if entries.len() >= MAX_ORIGINS {
                return Err("node proof concurrency limit reached".into());
            }
        }
        Ok(entries.entry(key).or_default().clone())
    }

    async fn check(&self, origin: &str, role: Role) -> Result<Node, String> {
        let entry = self.entry(origin, role)?;
        let mut entry = entry.lock().await;
        if let Some(receipt) = &entry.receipt {
            if receipt.proved.elapsed() < PROOF_LIFETIME {
                let certificate = receipt.certificate.clone();
                let swarm = self.swarm.clone();
                let origin = origin.to_owned();
                if self
                    .policy(move |store| {
                        store
                            .authorize(certificate, &swarm, role, &origin, now())
                            .map(|_| ())
                    })
                    .await
                    .is_ok()
                {
                    return Ok(receipt.node.clone());
                }
            }
        }
        entry.receipt = None;
        if let Some((at, error)) = &entry.failed {
            if at.elapsed() < NEGATIVE_LIFETIME {
                return Err(error.clone());
            }
        }
        let result = tokio::time::timeout(FETCH_BUDGET, self.fetch(origin, role))
            .await
            .map_err(|_| "node admission proof deadline exceeded".to_string())
            .and_then(|r| r);
        match result {
            Ok(receipt) => {
                let node = receipt.node.clone();
                entry.receipt = Some(receipt);
                entry.failed = None;
                Ok(node)
            }
            Err(error) => {
                entry.failed = Some((Instant::now(), error.clone()));
                Err(error)
            }
        }
    }

    async fn fetch(&self, origin: &str, role: Role) -> Result<Receipt, String> {
        let request = probe::Request {
            target: None,
            version: 1,
            swarm: self.swarm.id.clone(),
            origin: origin.into(),
            role,
            audience: admission::hex(&aih_ohttp::rand_bytes::<32>()),
            nonce: admission::hex(&aih_ohttp::rand_bytes::<32>()),
        };
        let body = serde_json::to_vec(&request).map_err(|e| e.to_string())?;
        let (status, body) = crate::client::bounded_probe_request(
            &crate::client::Target::parse(origin),
            "POST",
            "/v3/node",
            body,
            probe::MAX_REPLY_BYTES,
        )
        .await
        .map_err(|e| e.to_string())?;
        if status != 200 {
            return Err(format!("node admission proof returned {status}"));
        }
        let reply: probe::Reply = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
        let swarm = self.swarm.clone();
        self.policy(move |store| {
            let admitted = store.admit_probe(&request, &reply, &swarm, now())?;
            let cert = admitted.certificate();
            let node = Node {
                drain_until: reply.drain_until,
                id: admission::node_id(&cert.node_key)?,
                operator: cert.operator.clone(),
                failure_domain: cert.failure_domain.clone(),
            };
            Ok(Receipt {
                certificate: aih_ohttp::unhex(&reply.certificate)
                    .ok_or("invalid certificate hex")?,
                node,
                proved: Instant::now(),
            })
        })
        .await
    }
}

pub(crate) fn pinned_request(swarm: &Swarm, origin: &str, role: Role) -> probe::Request {
    probe::Request {
        target: None,
        version: 1,
        swarm: swarm.id.clone(),
        origin: origin.into(),
        role,
        audience: admission::hex(&aih_ohttp::rand_bytes::<32>()),
        nonce: admission::hex(&aih_ohttp::rand_bytes::<32>()),
    }
}

pub(crate) fn pinned_node(
    swarm: &Swarm,
    request: &probe::Request,
    status: u16,
    body: &[u8],
) -> Result<Node, String> {
    if status != 200 {
        return Err(format!("pinned relay proof returned {status}"));
    }
    let reply: admission::pinned::Reply =
        serde_json::from_slice(body).map_err(|e| e.to_string())?;
    Ok(Node {
        id: admission::pinned::verify(request, &reply, swarm)?,
        operator: "pinned".into(),
        failure_domain: request.origin.clone(),
        drain_until: None,
    })
}

async fn pinned_check(swarm: &Swarm, origin: &str, role: Role) -> Result<Node, String> {
    static PROVED: Mutex<BTreeMap<(String, Role), (Instant, Node)>> = Mutex::new(BTreeMap::new());
    if let Some(suffix) = swarm.tailnet() {
        crate::tailscale::require_suffix(suffix).await?;
    }
    let key = (origin.to_owned(), role);
    if let Some((at, node)) = PROVED.lock().unwrap().get(&key) {
        if at.elapsed() < PROOF_LIFETIME {
            return Ok(node.clone());
        }
    }
    let request = pinned_request(swarm, origin, role);
    let body = serde_json::to_vec(&request).map_err(|e| e.to_string())?;
    let (status, body) = tokio::time::timeout(
        FETCH_BUDGET,
        crate::client::bounded_probe_request(
            &crate::client::Target::parse(origin),
            "POST",
            "/v3/pinned",
            body,
            admission::pinned::MAX_REPLY_BYTES,
        ),
    )
    .await
    .map_err(|_| "pinned relay proof deadline exceeded".to_string())?
    .map_err(|e| e.to_string())?;
    let node = pinned_node(swarm, &request, status, &body)?;
    let mut proved = PROVED.lock().unwrap();
    proved.retain(|_, (at, _)| at.elapsed() < PROOF_LIFETIME);
    proved.insert(key, (Instant::now(), node.clone()));
    Ok(node)
}

/// Verify a selected v2 relay before sending credentials, payloads, directory
/// requests or redirects. V1 and unselected legacy mode retain their protocol.
/// Cached possession lives at most five seconds, while durable permission and
/// policy expiry are checked on every use. Callers retain the end-to-end herd
/// proof as a separate requirement: node admission does not prove forwarding.
pub async fn check(origin: &str, role: Role) -> Result<Option<Node>, String> {
    let Some(swarm) = aih_swarm::selected()? else {
        return Ok(None);
    };
    if swarm.pinned() {
        let origin = swarm.endpoint(origin)?;
        return tokio::time::timeout(CHECK_BUDGET, pinned_check(swarm, &origin, role))
            .await
            .map_err(|_| "pinned relay check deadline exceeded".to_string())?
            .map(Some);
    }
    if swarm.genesis.version != 2 {
        return Ok(None);
    }
    let origin = swarm.endpoint(origin)?;
    let client = client(swarm);
    tokio::time::timeout(CHECK_BUDGET, client.check(&origin, role))
        .await
        .map_err(|_| "node admission check deadline exceeded".to_string())?
        .map(Some)
}

fn client(swarm: &Swarm) -> &'static Client {
    static CLIENT: OnceLock<Client> = OnceLock::new();
    CLIENT.get_or_init(|| Client {
        swarm: swarm.clone(),
        store: Arc::new(Store::new(
            crate::relay_seed::cache_path(&crate::relay_seed::Mode::Seed)
                .with_extension("admission")
                .join("policy.json"),
        )),
        entries: Mutex::new(BTreeMap::new()),
    })
}

/// Discovery shares the same durable authority floors as traffic admission.
pub(crate) async fn discover(
    seeds: &[String],
) -> Result<aih_swarm::discovery::network::Discovery, String> {
    let swarm = aih_swarm::selected()?
        .filter(|s| s.genesis.version == 2)
        .ok_or("peer discovery requires an admitted swarm")?;
    let client = client(swarm);
    // Randomize background contact samples so all clients don't select the
    // same few nodes. This target is not directory-record placement.
    aih_swarm::discovery::network::discover(
        Arc::new(swarm.clone()),
        client.store.clone(),
        aih_ohttp::rand_bytes::<32>(),
        seeds,
    )
    .await
}

pub(crate) fn directory_context() -> Result<(Arc<Swarm>, Arc<Store>), String> {
    let swarm = aih_swarm::selected()?
        .filter(|s| s.replica_directory())
        .ok_or("swarm has not selected the replica directory")?;
    Ok((Arc::new(swarm.clone()), client(swarm).store.clone()))
}

pub fn check_blocking(origin: &str, role: Role) -> Result<Option<Node>, String> {
    // Legacy calls don't create a worker/runtime at all.
    if !aih_swarm::selected()?.is_some_and(|s| matches!(s.genesis.version, 2 | 3)) {
        return Ok(None);
    }
    crate::relay_recovery::run(check(origin, role)).ok_or("node admission worker unavailable")?
}

/// Relay service calls cannot silently follow a redirect to an unchecked
/// origin. Explicit application redirects are admitted in Dial's route walk.
#[cfg(feature = "gateway")]
pub(crate) fn agent() -> ureq::Agent {
    static AGENT: OnceLock<ureq::Agent> = OnceLock::new();
    AGENT
        .get_or_init(|| {
            crate::tailnet::relay_agent()
                .redirects(0)
                .max_idle_connections(8)
                .build()
        })
        .clone()
}

#[cfg(test)]
mod pinned_tests {
    use super::*;
    use aih_swarm::admission::pinned;
    use ed25519_dalek::SigningKey;

    const ORIGIN: &str = "http://127.0.0.1:17871";

    fn swarm(key: &SigningKey) -> Swarm {
        Swarm::from_bytes(
            &serde_json::to_vec(&serde_json::json!({
                "version": 3, "name": "herd-test", "local_only": true,
                "bootstrap": [ORIGIN], "auth": "tailnet",
                "relay_keys": [admission::hex(key.verifying_key().as_bytes())]
            }))
            .unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn a_proven_pinned_relay_becomes_a_node() {
        let key = SigningKey::from_bytes(&[5; 32]);
        let swarm = swarm(&key);
        let request = pinned_request(&swarm, ORIGIN, Role::Relay);
        let body = serde_json::to_vec(&pinned::sign(&key, &request, &swarm).unwrap()).unwrap();
        let node = pinned_node(&swarm, &request, 200, &body).unwrap();
        assert_eq!(node.operator, "pinned");
        assert_eq!(node.failure_domain, ORIGIN);
        assert!(node.drain_until.is_none());
    }

    #[test]
    fn anything_else_is_refused() {
        let key = SigningKey::from_bytes(&[5; 32]);
        let swarm = swarm(&key);
        let request = pinned_request(&swarm, ORIGIN, Role::Relay);
        let good = serde_json::to_vec(&pinned::sign(&key, &request, &swarm).unwrap()).unwrap();
        assert!(pinned_node(&swarm, &request, 404, &good).is_err());
        assert!(pinned_node(&swarm, &request, 200, b"{}").is_err());
        let later = pinned_request(&swarm, ORIGIN, Role::Relay);
        assert!(
            pinned_node(&swarm, &later, 200, &good).is_err(),
            "replayed proof"
        );
    }
}
