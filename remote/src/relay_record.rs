//! Native record verification shared by cold lookup, recovery and cache reuse.
//! Explicit admitted swarms retain floors independently of a Dial's lifetime.
use aih_swarm::record::Store;
use std::sync::{Arc, LazyLock};

fn store(id: &str) -> Result<Option<Store>, String> {
    let Some(swarm) = aih_swarm::selected()? else {
        return Ok(None);
    };
    if swarm.genesis.version != 2 {
        return Ok(None);
    }
    // Floors are security state, not disposable seed/discovery cache entries.
    let directory = aih_platform::root(aih_platform::Root::State).join("relay-records");
    Store::new(&directory, &swarm.id, id).map(Some)
}

pub(crate) fn cached(
    id: &str,
    previous: Option<Vec<u8>>,
    now: u64,
) -> Result<Option<Vec<u8>>, String> {
    // An outer stale-key response clears `previous`, forcing a fresh network
    // read. That invalidates the optimization, never the durable sequence floor.
    if previous.is_none() {
        return Ok(None);
    }
    match store(id)? {
        Some(store) => Ok(store.cached(now)?.map(|record| record.key_config)),
        None => Ok(previous),
    }
}

fn accept(id: &str, blob: Vec<u8>, now: u64) -> Result<aih_ohttp::Record, String> {
    match store(id)? {
        Some(store) => store.accept(blob, now),
        None => aih_ohttp::verify_record(id, &blob, now).map_err(|e| e.to_string()),
    }
}

static WORKERS: LazyLock<Arc<tokio::sync::Semaphore>> =
    LazyLock::new(|| Arc::new(tokio::sync::Semaphore::new(4)));

pub(crate) async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    let permit = WORKERS
        .clone()
        .acquire_owned()
        .await
        .map_err(|e| e.to_string())?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        work()
    })
    .await
    .map_err(|e| e.to_string())?
}

pub(crate) async fn verify(id: &str, blob: Vec<u8>, now: u64) -> Result<aih_ohttp::Record, String> {
    let id = id.to_owned();
    blocking(move || accept(&id, blob, now)).await
}

pub(crate) async fn cached_async(
    id: &str,
    previous: Option<Vec<u8>>,
    now: u64,
) -> Result<Option<Vec<u8>>, String> {
    let id = id.to_owned();
    blocking(move || cached(&id, previous, now)).await
}

/// Read an admitted swarm's durable record without requiring an in-memory key.
pub(crate) async fn current(id: &str, now: u64) -> Result<Option<Vec<u8>>, String> {
    let id = id.to_owned();
    blocking(move || match store(&id)? {
        Some(store) => Ok(store.cached(now)?.map(|record| record.key_config)),
        None => Ok(None),
    })
    .await
}
