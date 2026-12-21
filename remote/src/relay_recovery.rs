//! Bounded read-only path proofs for the synchronous Rust relay transport.
use crate::client::{bounded_probe_request, Target};
use crate::relay_client::diagnostics::{Failure, Stage};
use futures_util::{stream::FuturesUnordered, StreamExt};
use std::time::Duration;

// Keep DNS worker threads bounded and avoid waiting for an OS resolver when
// dropping a per-campaign runtime after the caller's deadline expires.
static RUNTIME: std::sync::LazyLock<std::io::Result<tokio::runtime::Runtime>> =
    std::sync::LazyLock::new(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(4)
            .enable_all()
            .build()
    });

pub(crate) struct Proof {
    pub origin: String,
    pub key_config: Vec<u8>,
    pub headers: Vec<(String, String)>,
}

#[derive(Default)]
pub(crate) struct Outcome {
    pub winner: Option<Proof>,
    pub failed: Vec<String>,
    pub failures: Vec<Failure>,
}

async fn probe(
    origin: &str,
    secret: &[u8],
    id: &str,
    key: Option<&[u8]>,
    stale: &std::sync::atomic::AtomicBool,
) -> Result<Proof, Failure> {
    let failure = |stage, status, detail: String| Failure::new(origin, stage, status, detail);
    crate::relay_admission::check(origin, aih_swarm::admission::Role::Relay)
        .await
        .map_err(|e| failure(Stage::Discovery, None, e))?;
    let target = Target::parse(origin);
    let key_config = if let Some(key) = key {
        key.to_vec()
    } else {
        let (status, record) =
            bounded_probe_request(&target, "GET", &format!("/v1/reg/{id}"), vec![], 1024)
                .await
                .map_err(|e| failure(Stage::Discovery, None, e.to_string()))?;
        if status != 200 {
            return Err(failure(
                Stage::Discovery,
                Some(status),
                format!("encryption record returned {status}"),
            ));
        }
        crate::relay_record::verify(id, record, record_now())
            .await
            .map_err(|e| failure(Stage::Discovery, None, e))?
            .key_config
    };
    let keys = aih_ohttp::Keys::derive(secret);
    let request = crate::ohttp::client_request(&keys, &key_config, "GET", "/api/health", &[], &[])
        .map_err(|e| failure(Stage::Health, None, format!("seal: {e:?}")))?;
    crate::relay_route::check(id, origin).map_err(|e| failure(Stage::Discovery, None, e))?;
    let (status, body) = bounded_probe_request(
        &target,
        "POST",
        &format!("/v1/q/{id}"),
        request.blob,
        16 * 1024,
    )
    .await
    .map_err(|e| failure(Stage::Relay, None, e.to_string()))?;
    if status != 200 {
        if status == 400 {
            stale.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        return Err(failure(
            Stage::Relay,
            Some(status),
            format!("relay answered {status}"),
        ));
    }
    let response = crate::ohttp::client_response(&request.ctx, &body)
        .map_err(|e| failure(Stage::Response, None, format!("open: {e:?}")))?;
    if !matches!(response.status, 200 | 204) {
        return Err(failure(
            Stage::Health,
            Some(response.status),
            format!("herd health returned {}", response.status),
        ));
    }
    Ok(Proof {
        origin: origin.into(),
        key_config,
        headers: response.headers,
    })
}

/// One campaign uses at most two simultaneous probes, each bounded across
/// DNS, connection, record fetch and authenticated response. No redirects.
/// The scoped worker permits synchronous callers inside or outside Tokio.
fn record_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

async fn fresh_key(id: &str, origins: &[String]) -> Option<Vec<u8>> {
    tokio::time::timeout(Duration::from_secs(8), async {
        let blob = crate::relay_directory::lookup_record(id, origins).await?;
        crate::relay_record::verify(id, blob, record_now())
            .await
            .ok()
            .map(|r| r.key_config)
    })
    .await
    .ok()
    .flatten()
}

pub(crate) fn candidates(origins: Vec<String>, secret: &[u8], id: &str) -> Outcome {
    run(async {
        let origins: Vec<_> = origins.into_iter().take(2).collect();
        if crate::relay_directory::routes_enabled() {
            match crate::relay_route::cached(id) {
                // Refresh expiry before judging an idle preferred path. Lease
                // renewal alone must not penalize or migrate a healthy relay.
                Ok(None) => {
                    if !tokio::time::timeout(
                        Duration::from_secs(8),
                        crate::relay_route::refresh(id, &origins),
                    )
                    .await
                    .is_ok_and(|r| r.is_ok())
                    {
                        return Outcome::default();
                    }
                }
                Err(_) => return Outcome::default(),
                Ok(Some(_)) => {}
            }
        }
        let replicas = crate::relay_directory::records_enabled();
        let mut key = if replicas {
            // The cached bytes are reread from durable state, never a bare
            // in-memory key. Record discovery happens once per campaign.
            match crate::relay_record::current(id, record_now()).await {
                Ok(Some(key)) => Some(key),
                Ok(None) => fresh_key(id, &origins).await,
                Err(_) => return Outcome::default(),
            }
        } else {
            None
        };
        if replicas && key.is_none() {
            return Outcome::default();
        }
        for round in 0..2 {
            let stale = std::sync::atomic::AtomicBool::new(false);
            let mut pending = FuturesUnordered::new();
            for origin in &origins {
                let key = key.as_deref();
                let stale = &stale;
                pending.push(async move {
                    let result = tokio::time::timeout(
                        Duration::from_secs(2),
                        probe(origin, secret, id, key, stale),
                    )
                    .await
                    .unwrap_or_else(|_| {
                        Err(Failure::new(
                            origin,
                            Stage::Health,
                            None,
                            "health probe timed out",
                        ))
                    });
                    (origin.clone(), result)
                });
            }
            let mut outcome = Outcome::default();
            while let Some((origin, proof)) = pending.next().await {
                match proof {
                    Ok(proof) => {
                        outcome.winner = Some(proof);
                        return outcome; // Losing path proofs are cancelled.
                    }
                    Err(failure) => outcome.failures.push(failure),
                }
                outcome.failed.push(origin);
            }
            drop(pending);
            if !replicas || round == 1 || !stale.load(std::sync::atomic::Ordering::Relaxed) {
                return outcome;
            }
            key = fresh_key(id, &origins).await;
            if key.is_none() {
                return outcome;
            }
        }
        Outcome::default()
    })
    .unwrap_or_default()
}

pub(crate) fn location(origin: &str, key: &str) -> Option<Vec<u8>> {
    run(async {
        let target = Target::parse(origin);
        let path = format!("/v1/loc/{key}");
        let response = tokio::time::timeout(Duration::from_secs(2), async {
            crate::relay_admission::check(origin, aih_swarm::admission::Role::Directory)
                .await
                .ok()?;
            bounded_probe_request(
                &target,
                "GET",
                &path,
                vec![],
                aih_swarm::location::MAX_BYTES,
            )
            .await
            .ok()
        })
        .await
        .ok()??;
        (response.0 == 200).then_some(response.1)
    })
    .flatten()
}

pub(crate) fn run<T: Send>(future: impl std::future::Future<Output = T> + Send) -> Option<T> {
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                RUNTIME
                    .as_ref()
                    .ok()
                    .map(|runtime| runtime.block_on(future))
            })
            .join()
            .ok()
            .flatten()
    })
}
