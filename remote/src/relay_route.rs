//! Durable route hints, pinned directly by the canonical or pairing routing ID.
use aih_swarm::route::{Lease, Store};

fn store(id: &str) -> Result<Store, String> {
    let swarm = aih_swarm::selected()?.ok_or("no selected swarm")?;
    Store::new(
        &aih_platform::root(aih_platform::Root::State).join("relay-routes"),
        &swarm.id,
        id,
    )
}

pub(crate) fn cached(id: &str) -> Result<Option<Lease>, String> {
    let route = store(id)?.cached(crate::ohttp::now())?;
    if let Some(route) = &route {
        let swarm = aih_swarm::selected()?.ok_or("no selected swarm")?;
        for origin in &route.body.relays {
            swarm.endpoint(origin)?;
        }
    }
    Ok(route)
}

pub(crate) async fn refresh(id: &str, preferred: &[String]) -> Result<(), String> {
    let blob = crate::relay_directory::lookup_route(id, preferred)
        .await
        .ok_or("no route lease found")?;
    // Replica lookup validates endpoint policy. Store verifies again and persists
    // the ordering floor before a caller can use the returned routes.
    let store = store(id)?;
    crate::relay_record::blocking(move || store.accept(blob, crate::ohttp::now())).await?;
    Ok(())
}

/// Recheck at dispatch as well as candidate selection: another process may
/// have accepted a withdrawal while a request was queued or being redirected.
pub(crate) fn check(id: &str, origin: &str) -> Result<(), String> {
    if !crate::relay_directory::routes_enabled() {
        return Ok(());
    }
    if cached(id)?.is_some_and(|lease| lease.body.relays.iter().any(|r| r == origin)) {
        Ok(())
    } else {
        Err("relay is absent from the current signed route lease".into())
    }
}
