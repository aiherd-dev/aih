//! Native publication and recovery for an explicitly selected replica directory.
use aih_swarm::directory::network;
#[cfg(feature = "gateway")]
use aih_swarm::directory::network::Publisher;
use std::sync::atomic::{AtomicUsize, Ordering};
#[cfg(feature = "gateway")]
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

pub(crate) fn enabled() -> bool {
    aih_swarm::selected()
        .ok()
        .flatten()
        .is_some_and(|s| s.replica_directory())
}

pub(crate) fn records_enabled() -> bool {
    aih_swarm::selected()
        .ok()
        .flatten()
        .is_some_and(|s| s.replica_records())
}

pub(crate) fn routes_enabled() -> bool {
    aih_swarm::selected()
        .ok()
        .flatten()
        .is_some_and(|s| s.replica_routes())
}

pub(crate) async fn lookup_route(key: &str, preferred: &[String]) -> Option<Vec<u8>> {
    lookup_kind(aih_swarm::directory::Kind::Route, key, preferred).await
}

pub(crate) fn seeds(preferred: &[String]) -> Vec<String> {
    let Ok(Some(swarm)) = aih_swarm::selected() else {
        return vec![];
    };
    let mut out = Vec::new();
    for raw in preferred.iter().take(2) {
        if let Ok(origin) = swarm.endpoint(raw) {
            if !out.contains(&origin) {
                out.push(origin);
            }
        }
    }
    let mut pool = Vec::new();
    for raw in swarm
        .genesis
        .bootstrap
        .iter()
        .cloned()
        .chain(crate::relay_seed::client_candidates(None))
    {
        if let Ok(origin) = swarm.endpoint(&raw) {
            if !pool.contains(&origin) {
                pool.push(origin);
            }
        }
    }
    static CURSOR: AtomicUsize = AtomicUsize::new(0);
    let offset = CURSOR.fetch_add(1, Ordering::Relaxed);
    for i in 0..pool.len() {
        let origin = &pool[(offset.wrapping_add(i)) % pool.len()];
        if !out.contains(origin) {
            out.push(origin.clone());
        }
        if out.len() == 4 {
            break;
        }
    }
    out
}

pub(crate) async fn lookup(key: &str, preferred: &[String]) -> Option<Vec<u8>> {
    lookup_kind(aih_swarm::directory::Kind::Location, key, preferred).await
}

pub(crate) async fn lookup_record(key: &str, preferred: &[String]) -> Option<Vec<u8>> {
    lookup_kind(aih_swarm::directory::Kind::EncryptionRecord, key, preferred).await
}

async fn lookup_kind(
    kind: aih_swarm::directory::Kind,
    key: &str,
    preferred: &[String],
) -> Option<Vec<u8>> {
    let (swarm, store) = crate::relay_admission::directory_context().ok()?;
    match network::lookup_kind(kind, swarm, store, key.to_owned(), &seeds(preferred)).await {
        Ok(value) => value,
        Err(error) => {
            tracing::debug!(%error, "replica directory lookup failed");
            None
        }
    }
}

/// Owns one bounded placement cache per gateway. Repair repeats exact signed
/// bytes every fifteen seconds, even if the lease sequence has not changed.
#[cfg(feature = "gateway")]
pub(crate) async fn publish_loop(gateway: Arc<crate::ohttp::Gateway>) {
    let mut publisher: Option<Publisher> = None;
    let mut sent: Option<(Vec<u8>, Instant)> = None;
    loop {
        if let Ok(blob) = gateway.location_blob() {
            if !sent
                .as_ref()
                .is_some_and(|(old, at)| old == &blob && at.elapsed() < Duration::from_secs(15))
            {
                if let Ok((swarm, store)) = crate::relay_admission::directory_context() {
                    let key = aih_swarm::location::key_id(&blob).unwrap();
                    let publisher = publisher.get_or_insert_with(|| Publisher::new(key));
                    let preferred = crate::tunnel::verified_relays();
                    match publisher
                        .publish(swarm, store, blob.clone(), &seeds(&preferred))
                        .await
                    {
                        Ok(result) if result.failures.is_empty() => {
                            tracing::debug!(
                                replicas = result.stored.len(),
                                "location replicas refreshed"
                            );
                            sent = Some((blob, Instant::now()));
                        }
                        Ok(result) => tracing::warn!(
                            stored = result.stored.len(),
                            "location publication has missing replicas; retrying"
                        ),
                        Err(error) => {
                            tracing::warn!(%error, "location replica publication failed; retrying")
                        }
                    }
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}
