//! Bounded direct-replica RPCs and three-operator publication.
use super::*;
use crate::{admission::store::Store, discovery::network::discover};
use futures_util::{stream, StreamExt};
use http_body_util::BodyExt;
use std::{
    sync::{Arc, LazyLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

static VERIFY: LazyLock<Arc<tokio::sync::Semaphore>> =
    LazyLock::new(|| Arc::new(tokio::sync::Semaphore::new(4)));
const ATTEMPT: Duration = Duration::from_secs(3);
const TOTAL: Duration = Duration::from_secs(25);
pub struct Response {
    pub status: Status,
    pub value: Option<Vec<u8>>,
    pub node_id: String,
    pub certificate: admission::Certificate,
    raw_certificate: Vec<u8>,
    origin: String,
}

async fn current(
    swarm: Arc<Swarm>,
    store: Arc<Store>,
    responses: Vec<Response>,
) -> Result<Vec<Response>, String> {
    let permit = VERIFY
        .clone()
        .acquire_owned()
        .await
        .map_err(|e| e.to_string())?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        responses
            .into_iter()
            .filter(|r| {
                store
                    .authorize(
                        r.raw_certificate.clone(),
                        &swarm,
                        Role::Directory,
                        &r.origin,
                        now(),
                    )
                    .is_ok()
            })
            .collect()
    })
    .await
    .map_err(|e| e.to_string())
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

async fn exchange(
    kind: Kind,
    swarm: Arc<Swarm>,
    store: Arc<Store>,
    origin: String,
    key: String,
    value: Option<Vec<u8>>,
) -> Result<Response, String> {
    let mut nonce = [0; 32];
    let mut audience = [0; 32];
    getrandom::fill(&mut nonce).map_err(|e| e.to_string())?;
    getrandom::fill(&mut audience).map_err(|e| e.to_string())?;
    let request = Request {
        kind,
        node: probe::Request {
            target: None,
            version: 1,
            swarm: swarm.id.clone(),
            origin,
            role: Role::Directory,
            nonce: admission::hex(&nonce),
            audience: admission::hex(&audience),
        },
        key,
        value: value.map(|b| admission::hex(&b)),
    };
    request.challenge(&swarm)?;
    let mut response = crate::fetch::request(
        &format!("{}{}", request.node.origin, kind.endpoint()),
        "POST",
        serde_json::to_vec(&request).map_err(|e| e.to_string())?,
    )
    .await?;
    if response.response.status() != 200
        || response.response.headers().contains_key("content-encoding")
    {
        return Err("directory RPC returned a non-200 or encoded response".into());
    }
    let mut body = Vec::new();
    while let Some(frame) = response.response.body_mut().frame().await {
        let frame = frame.map_err(|e| e.to_string())?;
        if let Some(bytes) = frame.data_ref() {
            if body.len().saturating_add(bytes.len()) > MAX_REPLY_BYTES {
                return Err("directory RPC reply too large".into());
            }
            body.extend_from_slice(bytes);
        }
    }
    let reply: Reply = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
    let permit = VERIFY
        .clone()
        .acquire_owned()
        .await
        .map_err(|e| e.to_string())?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let value = reply.verify(&request, &swarm, &store, now())?;
        let raw_certificate =
            crate::discovery::unhex(&reply.node.certificate, admission::MAX_CERTIFICATE_BYTES)?;
        let certificate = admission::verify_certificate(&raw_certificate, &swarm)?;
        Ok(Response {
            status: reply.status,
            value,
            node_id: admission::node_id(&certificate.node_key)?,
            certificate,
            raw_certificate,
            origin: request.node.origin,
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Public location bytes only. The nonce-bound reply proves current directory
/// admission and binds the exact operation; a bare HTTP acknowledgement fails.
pub async fn rpc(
    swarm: Arc<Swarm>,
    store: Arc<Store>,
    origin: String,
    key: String,
    value: Option<Vec<u8>>,
) -> Result<Response, String> {
    rpc_kind(Kind::Location, swarm, store, origin, key, value).await
}

pub async fn rpc_kind(
    kind: Kind,
    swarm: Arc<Swarm>,
    store: Arc<Store>,
    origin: String,
    key: String,
    value: Option<Vec<u8>>,
) -> Result<Response, String> {
    tokio::time::timeout(ATTEMPT, exchange(kind, swarm, store, origin, key, value))
        .await
        .map_err(|_| "directory RPC deadline exceeded".to_string())?
}

#[derive(Serialize)]
pub struct Publication {
    pub replicas: Vec<crate::discovery::Contact>,
    pub stored: Vec<String>,
    pub failures: Vec<String>,
}

/// Select three independent operators/domains among the discovered candidates.
/// Success requires two signed acknowledgements; `stored` exposes degradation.
/// Acknowledgements describe volatile leases, not durable or globally latest data.
pub async fn publish(
    swarm: Arc<Swarm>,
    store: Arc<Store>,
    key: String,
    blob: Vec<u8>,
    seeds: &[String],
) -> Result<Publication, String> {
    publish_kind(Kind::Location, swarm, store, key, blob, seeds).await
}

pub async fn publish_kind(
    kind: Kind,
    swarm: Arc<Swarm>,
    store: Arc<Store>,
    key: String,
    blob: Vec<u8>,
    seeds: &[String],
) -> Result<Publication, String> {
    tokio::time::timeout(TOTAL, async {
        kind.verified(&swarm, &key, &blob, now())?;
        let replicas = discover_replicas(kind, swarm.clone(), store.clone(), &key, seeds).await?;
        store_at(kind, swarm, store, key, blob, replicas).await
    })
    .await
    .map_err(|_| "directory publication deadline exceeded".to_string())?
}

async fn discover_replicas(
    kind: Kind,
    swarm: Arc<Swarm>,
    store: Arc<Store>,
    key: &str,
    seeds: &[String],
) -> Result<Vec<crate::discovery::Contact>, String> {
    let target = kind.target(key)?;
    let found = discover(swarm.clone(), store, target, seeds).await?;
    let contacts: Vec<_> = found
        .peers
        .into_iter()
        .filter(|p| p.drain_until.is_none())
        .map(|p| p.contact)
        .collect();
    placement(&swarm, &target, &contacts)
}

/// Cached placement is only a hint. Check current local admission before sending
/// even public signed values; replies still need fresh possession proofs too.
async fn current_contacts(
    swarm: Arc<Swarm>,
    store: Arc<Store>,
    contacts: Vec<crate::discovery::Contact>,
) -> Result<Vec<crate::discovery::Contact>, String> {
    let permit = VERIFY
        .clone()
        .acquire_owned()
        .await
        .map_err(|e| e.to_string())?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        contacts
            .into_iter()
            .filter(|contact| {
                contact.validate(&swarm).is_ok_and(|checked| {
                    store
                        .authorize(
                            checked.certificate().to_vec(),
                            &swarm,
                            Role::Directory,
                            &contact.origin,
                            now(),
                        )
                        .is_ok()
                })
            })
            .collect()
    })
    .await
    .map_err(|e| e.to_string())
}

async fn store_at(
    kind: Kind,
    swarm: Arc<Swarm>,
    store: Arc<Store>,
    key: String,
    blob: Vec<u8>,
    replicas: Vec<crate::discovery::Contact>,
) -> Result<Publication, String> {
    kind.verified(&swarm, &key, &blob, now())?;
    let permitted = current_contacts(swarm.clone(), store.clone(), replicas.clone()).await?;
    let mut pending = stream::iter(permitted.into_iter().map(|peer| {
        let swarm = swarm.clone();
        let store = store.clone();
        let key = key.clone();
        let blob = blob.clone();
        async move {
            (
                peer.node_id,
                rpc_kind(kind, swarm, store, peer.origin, key, Some(blob)).await,
            )
        }
    }))
    .buffer_unordered(REPLICAS);
    let mut acknowledgements = Vec::new();
    while let Some((id, response)) = pending.next().await {
        if let Ok(response) = response {
            if response.node_id == id && response.status == Status::Stored {
                acknowledgements.push(response);
            }
        }
    }
    drop(pending);
    let acknowledgements = current(swarm.clone(), store.clone(), acknowledgements).await?;
    let mut stored = Vec::new();
    // A newer certificate can change an operator/domain during the walk.
    // Count the largest independent subset of the actual acknowledgers.
    for mask in 1usize..(1 << acknowledgements.len()) {
        if mask.count_ones() as usize <= stored.len() {
            continue;
        }
        let selected: Vec<_> = acknowledgements
            .iter()
            .enumerate()
            .filter(|(i, _)| mask & (1 << i) != 0)
            .map(|(_, r)| r)
            .collect();
        if super::independent(&selected.iter().map(|r| &r.certificate).collect::<Vec<_>>()) {
            stored = selected.into_iter().map(|r| r.node_id.clone()).collect();
        }
    }
    stored.sort();
    let mut failures: Vec<_> = replicas
        .iter()
        .filter(|p| !stored.contains(&p.node_id))
        .map(|p| p.node_id.clone())
        .collect();
    failures.sort();
    if stored.len() < 2 {
        return Err("fewer than two independent replicas acknowledged publication".into());
    }
    // Lease may have expired while the replies were in flight.
    kind.verified(&swarm, &key, &blob, now())?;
    Ok(Publication {
        replicas,
        stored,
        failures,
    })
}

/// Per-key placement cache. Each refresh still obtains fresh signed RPC
/// acknowledgements; cached placement is never an enduring admission grant.
pub struct Publisher {
    kind: Kind,
    key: String,
    swarm: Option<String>,
    cached: Option<(tokio::time::Instant, Vec<crate::discovery::Contact>)>,
}
impl Publisher {
    pub fn new(key: String) -> Self {
        Self::for_kind(Kind::Location, key)
    }
    pub fn for_kind(kind: Kind, key: String) -> Self {
        Self {
            kind,
            key,
            swarm: None,
            cached: None,
        }
    }
    pub async fn publish(
        &mut self,
        swarm: Arc<Swarm>,
        store: Arc<Store>,
        blob: Vec<u8>,
        seeds: &[String],
    ) -> Result<Publication, String> {
        tokio::time::timeout(TOTAL, async {
            self.kind.verified(&swarm, &self.key, &blob, now())?;
            if self.swarm.as_deref() != Some(&swarm.id) {
                self.cached = None;
                self.swarm = Some(swarm.id.clone());
            }
            // Keep the last validated placement across failure and cancellation.
            // Even below quorum, a survivor needs fresh leases while discovery
            // attempts to replace the failed owners. Age still forces discovery.
            if let Some((at, peers)) = self.cached.clone() {
                if let Ok(result) = store_at(
                    self.kind,
                    swarm.clone(),
                    store.clone(),
                    self.key.clone(),
                    blob.clone(),
                    peers,
                )
                .await
                {
                    if result.stored.len() == REPLICAS && at.elapsed() < Duration::from_secs(60) {
                        return Ok(result);
                    }
                }
            }
            let peers =
                discover_replicas(self.kind, swarm.clone(), store.clone(), &self.key, seeds)
                    .await?;
            self.cached = Some((tokio::time::Instant::now(), peers.clone()));
            // One stored copy still returns an error, never publication success.
            store_at(self.kind, swarm, store, self.key.clone(), blob, peers).await
        })
        .await
        .map_err(|_| "directory publication deadline exceeded".to_string())?
    }
}

/// Query up to eight proved contacts, at most three at once. Never forwards
/// recursively or falls back to full gossip. Callers enforce their pinned key
/// and durable sequence floor; finding a signed lease does not prove a route.
pub async fn lookup(
    swarm: Arc<Swarm>,
    store: Arc<Store>,
    key: String,
    seeds: &[String],
) -> Result<Option<Vec<u8>>, String> {
    lookup_kind(Kind::Location, swarm, store, key, seeds).await
}

pub async fn lookup_kind(
    kind: Kind,
    swarm: Arc<Swarm>,
    store: Arc<Store>,
    key: String,
    seeds: &[String],
) -> Result<Option<Vec<u8>>, String> {
    tokio::time::timeout(TOTAL, async {
        let target = kind.target(&key)?;
        let found = discover(swarm.clone(), store.clone(), target, seeds).await?;
        let discovery_incomplete = found.failures != 0 || found.budget_exhausted;
        let mut pending = stream::iter(found.peers.into_iter().map(|peer| {
            rpc_kind(
                kind,
                swarm.clone(),
                store.clone(),
                peer.contact.origin,
                key.clone(),
                None,
            )
        }))
        .buffer_unordered(REPLICAS);
        let mut replies = Vec::new();
        let mut failed = discovery_incomplete;
        while let Some(reply) = pending.next().await {
            match reply {
                Ok(reply) => replies.push(reply),
                Err(_) => failed = true,
            }
        }
        let received = replies.len();
        let replies = current(swarm.clone(), store.clone(), replies).await?;
        failed |= replies.len() != received;
        let mut copies = Vec::new();
        for reply in replies {
            match (reply.status, reply.value) {
                (Status::Found, Some(blob)) => copies.push(blob),
                (Status::Missing, None) => {}
                _ => failed = true,
            }
        }
        let had_copies = !copies.is_empty();
        let best = newest_kind(kind, &swarm, &key, copies, now())?;
        failed |= had_copies && best.is_none();
        match best {
            Some(blob) => {
                kind.verified(&swarm, &key, &blob, now())?;
                Ok(Some(blob))
            }
            None if failed => Err("directory lookup incomplete: a replica request failed".into()),
            None => Ok(None),
        }
    })
    .await
    .map_err(|_| "directory lookup deadline exceeded".to_string())?
}
