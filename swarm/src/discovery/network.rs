//! Iterative discovery with bounded hints, requests, parallelism and wall time.
use super::*;
use crate::admission::{probe, store::Store, Role};
use futures_util::{stream, StreamExt};
use http_body_util::BodyExt;
use std::{
    collections::{BTreeSet, HashSet},
    sync::{Arc, LazyLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub const CANDIDATES: usize = 32;
pub const REQUESTS: usize = 32;
pub const PARALLEL: usize = 3;
const ATTEMPT: Duration = Duration::from_secs(2);
const TOTAL: Duration = Duration::from_secs(15);
static VERIFY: LazyLock<Arc<tokio::sync::Semaphore>> =
    LazyLock::new(|| Arc::new(tokio::sync::Semaphore::new(4)));

#[derive(Clone, Serialize)]
pub struct Found {
    pub contact: Contact,
    pub drain_until: Option<u64>,
}
#[derive(Serialize)]
pub struct Discovery {
    pub peers: Vec<Found>,
    pub requests: usize,
    pub failures: usize,
    pub candidate_peak: usize,
    pub budget_exhausted: bool,
}
/// Local evidence from a completed request, never a remote failure report.
/// No observation is emitted for requests cancelled by the whole-walk budget.
pub struct Observation {
    pub origin: String,
    pub started: Instant,
    pub finished: Instant,
    pub proved: Option<Contact>,
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

async fn query(
    swarm: Arc<Swarm>,
    store: Arc<Store>,
    origin: String,
    target: Option<[u8; 32]>,
) -> Result<(Found, Vec<CertifiedContact>), String> {
    let mut nonce = [0; 32];
    let mut audience = [0; 32];
    getrandom::fill(&mut nonce).map_err(|e| e.to_string())?;
    getrandom::fill(&mut audience).map_err(|e| e.to_string())?;
    let request = probe::Request {
        target: target.map(|t| admission::hex(&t)),
        version: 1,
        swarm: swarm.id.clone(),
        origin: origin.clone(),
        role: Role::Directory,
        nonce: admission::hex(&nonce),
        audience: admission::hex(&audience),
    };
    let mut exchange = crate::fetch::request(
        &format!(
            "{origin}/v3/{}",
            if target.is_some() { "peers" } else { "node" }
        ),
        "POST",
        serde_json::to_vec(&request).map_err(|e| e.to_string())?,
    )
    .await?;
    if exchange.response.status() != 200
        || exchange.response.headers().contains_key("content-encoding")
    {
        return Err("peer lookup returned a non-200 or encoded response".into());
    }
    let mut body = Vec::new();
    while let Some(frame) = exchange.response.body_mut().frame().await {
        let frame = frame.map_err(|e| e.to_string())?;
        if let Some(bytes) = frame.data_ref() {
            if body.len().saturating_add(bytes.len()) > probe::MAX_REPLY_BYTES {
                return Err("peer lookup reply exceeds limit".into());
            }
            body.extend_from_slice(bytes);
        }
    }
    let reply: probe::Reply = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
    let permit = VERIFY
        .clone()
        .acquire_owned()
        .await
        .map_err(|e| e.to_string())?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let admitted = store.admit_probe(&request, &reply, &swarm, now())?;
        let contact = Contact {
            node_id: admission::node_id(&admitted.certificate().node_key)?,
            origin,
            certificate: reply.certificate.clone(),
        };
        let mut hints = Vec::new();
        for contact in reply.peers.as_deref().unwrap_or_default() {
            let certified = contact.validate(&swarm)?;
            // Newer local revocations/floors can make a validly signed hint stale.
            if store
                .authorize(
                    certified.certificate().to_vec(),
                    &swarm,
                    Role::Directory,
                    &contact.origin,
                    now(),
                )
                .is_ok()
            {
                hints.push(certified);
            }
        }
        Ok((
            Found {
                contact,
                drain_until: reply.drain_until,
            },
            hints,
        ))
    })
    .await
    .map_err(|e| e.to_string())?
}

/// One fresh proof, with admission checked before contacting the advertised
/// endpoint. Used for joining; it never walks the receiver's returned hints.
pub async fn prove_contact(
    swarm: Arc<Swarm>,
    store: Arc<Store>,
    contact: Contact,
) -> Result<Found, String> {
    tokio::time::timeout(ATTEMPT, async move {
        let s = swarm.clone();
        let policy = store.clone();
        let proposed = contact.clone();
        let permit = VERIFY
            .clone()
            .acquire_owned()
            .await
            .map_err(|e| e.to_string())?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let certified = proposed.validate(&s)?;
            policy.authorize(
                certified.certificate().to_vec(),
                &s,
                Role::Directory,
                &proposed.origin,
                now(),
            )?;
            Ok::<_, String>(())
        })
        .await
        .map_err(|e| e.to_string())??;
        let (found, _) = query(swarm, store, contact.origin.clone(), None).await?;
        if found.contact != contact {
            return Err("join callback contact does not match announcement".into());
        }
        Ok(found)
    })
    .await
    .map_err(|_| "join callback deadline exceeded".to_string())?
}

#[derive(Clone)]
struct Candidate {
    id: Option<[u8; 32]>,
    origin: String,
}

/// Returned nodes have proved possession during this walk. This is discovery,
/// not an enduring permission grant or a claim to globally closest placement.
/// Traffic callers must still recheck admission and their end-to-end herd proof.
pub async fn discover(
    swarm: Arc<Swarm>,
    store: Arc<Store>,
    target: [u8; 32],
    seeds: &[String],
) -> Result<Discovery, String> {
    discover_observed(swarm, store, target, seeds, |_| {}).await
}

/// The observer must do only bounded, nonblocking local bookkeeping. It sees
/// individual attempts even when every peer fails and the walk returns Err.
pub async fn discover_observed(
    swarm: Arc<Swarm>,
    store: Arc<Store>,
    target: [u8; 32],
    seeds: &[String],
    mut observe: impl FnMut(Observation),
) -> Result<Discovery, String> {
    if swarm.genesis.version != 2 {
        return Err("bounded discovery requires admitted swarm".into());
    }
    let mut candidates = Vec::new();
    let mut origins = HashSet::new();
    for seed in seeds.iter().take(4) {
        let origin = swarm.endpoint(seed)?;
        if origins.insert(origin.clone()) {
            candidates.push(Candidate { id: None, origin });
        }
    }
    if candidates.is_empty() {
        return Err("peer lookup has no seed".into());
    }
    let mut last_error = String::from("no seed answered");
    let mut asked = BTreeSet::new();
    let mut proved = BTreeSet::new();
    let mut result = Discovery {
        peers: vec![],
        requests: 0,
        failures: 0,
        candidate_peak: candidates.len(),
        budget_exhausted: false,
    };
    let deadline = tokio::time::Instant::now() + TOTAL;
    loop {
        candidates.sort_by_key(|p| p.id.map(|id| distance(&target, &id)).unwrap_or([0; 32]));
        // Once eight nodes have answered, only a closer unqueried contact
        // can improve the result. Do not exhaust the budget on farther hints.
        let mut proved_distances: Vec<_> = result
            .peers
            .iter()
            .map(|p| distance(&target, &admission::decode_key(&p.contact.node_id).unwrap()))
            .collect();
        proved_distances.sort();
        let horizon = proved_distances.get(REPLY_CONTACTS - 1).copied();
        let batch: Vec<_> = candidates
            .iter()
            .filter(|p| !asked.contains(&p.origin))
            .filter(|p| {
                horizon.is_none_or(|limit| p.id.is_none_or(|id| distance(&target, &id) < limit))
            })
            .take(PARALLEL.min(REQUESTS - result.requests))
            .cloned()
            .collect();
        if batch.is_empty() {
            break;
        }
        for peer in &batch {
            asked.insert(peer.origin.clone());
        }
        result.requests += batch.len();
        let requests = batch.into_iter().map(|peer| {
            let swarm = swarm.clone();
            let store = store.clone();
            async move {
                let started = Instant::now();
                let answer = tokio::time::timeout(
                    ATTEMPT,
                    query(swarm, store, peer.origin.clone(), Some(target)),
                )
                .await;
                (peer.origin, started, answer)
            }
        });
        let mut pending = stream::iter(requests).buffer_unordered(PARALLEL);
        loop {
            let answer = match tokio::time::timeout_at(deadline, pending.next()).await {
                Ok(Some(answer)) => answer,
                Ok(None) => break,
                Err(_) => {
                    result.budget_exhausted = true;
                    break;
                }
            };
            let (origin, started, answer) = answer;
            observe(Observation {
                origin,
                started,
                finished: Instant::now(),
                proved: answer
                    .as_ref()
                    .ok()
                    .and_then(|r| r.as_ref().ok())
                    .map(|(found, _)| found.contact.clone()),
            });
            match answer {
                Ok(Ok((found, hints))) => {
                    if proved.insert(found.contact.node_id.clone()) {
                        result.peers.push(found);
                    }
                    for hint in hints {
                        if asked.contains(&hint.contact().origin)
                            || proved.contains(&hint.contact().node_id)
                        {
                            continue;
                        }
                        if candidates
                            .iter()
                            .any(|p| p.origin == hint.contact().origin || p.id == Some(hint.id()))
                        {
                            continue;
                        }
                        candidates.push(Candidate {
                            id: Some(hint.id()),
                            origin: hint.contact().origin.clone(),
                        });
                    }
                    candidates
                        .sort_by_key(|p| p.id.map(|id| distance(&target, &id)).unwrap_or([0; 32]));
                    candidates.truncate(CANDIDATES);
                    result.candidate_peak = result.candidate_peak.max(candidates.len());
                }
                Ok(Err(error)) => {
                    result.failures += 1;
                    last_error = error;
                }
                Err(_) => {
                    result.failures += 1;
                    last_error = "peer attempt timed out".into();
                }
            }
        }
        if result.budget_exhausted || result.requests == REQUESTS {
            result.budget_exhausted = true;
            break;
        }
    }
    // Recheck after the last reply: another peer may have supplied newer
    // authority policy that revokes a node proved earlier in the walk.
    let finish = async move {
        let permit = VERIFY
            .clone()
            .acquire_owned()
            .await
            .map_err(|e| e.to_string())?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            result.peers.retain(|peer| {
                peer.contact
                    .validate(&swarm)
                    .and_then(|p| {
                        store.authorize(
                            p.certificate().to_vec(),
                            &swarm,
                            Role::Directory,
                            &peer.contact.origin,
                            now(),
                        )
                    })
                    .is_ok()
            });
            result.peers.sort_by_key(|p| {
                distance(&target, &admission::decode_key(&p.contact.node_id).unwrap())
            });
            result.peers.truncate(REPLY_CONTACTS);
            if result.peers.is_empty() {
                Err(format!(
                    "no directory peer proved admission during lookup: {last_error}"
                ))
            } else {
                Ok(result)
            }
        })
        .await
        .map_err(|e| e.to_string())?
    };
    tokio::time::timeout_at(deadline, finish)
        .await
        .map_err(|_| "peer lookup deadline exceeded")?
}
