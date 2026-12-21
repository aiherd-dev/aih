//! The profile pins identity and network. This profile-specific file changes
//! only the origin where the relay holding that identity can be reached.
use aih_swarm::bootstrap::{Magnet, Swarm, MAX_GENESIS_BYTES};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;
use std::{io, path::PathBuf};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Locator {
    origin: String,
}

fn path(swarm: &Swarm) -> PathBuf {
    aih_platform::root(aih_platform::Root::Config).join(format!("org-relay-{}.json", swarm.id))
}

pub fn configured(swarm: &Swarm) -> Result<Option<String>, String> {
    if !swarm.pinned() {
        return Ok(None);
    }
    let file = path(swarm);
    let bytes = match std::fs::read(&file) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", file.display())),
    };
    let locator: Locator =
        serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", file.display()))?;
    swarm.endpoint(&locator.origin).map(Some)
}

pub fn set(swarm: &Swarm, raw: &str) -> Result<(), String> {
    let origin = swarm.endpoint(raw)?;
    let file = path(swarm);
    std::fs::create_dir_all(file.parent().unwrap()).map_err(|e| e.to_string())?;
    let bytes = serde_json::to_vec_pretty(&Locator { origin }).map_err(|e| e.to_string())?;
    aih_platform::atomic_write(&file, &bytes).map_err(|e| e.to_string())
}

pub fn reset(swarm: &Swarm) -> Result<(), String> {
    match std::fs::remove_file(path(swarm)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

pub(crate) fn hash_in_link(link: &str) -> Result<Option<&str>, String> {
    let Some((_, params)) = link.split_once(['?', '#']) else {
        return Ok(None);
    };
    let mut hashes = params.split(['&', '#']).filter_map(|p| {
        p.split_once('=')
            .filter(|(name, _)| crate::relay_client::pct_decode(name) == "g")
            .map(|(_, value)| value)
            .or_else(|| (crate::relay_client::pct_decode(p) == "g").then_some(""))
    });
    let Some(hash) = hashes.next() else {
        return Ok(None);
    };
    if !link.starts_with("aih+relay://")
        || link.contains('#')
        || hashes.next().is_some()
        || hash.len() != 64
        || !hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("invalid private relay pairing link".into());
    }
    Ok(Some(hash))
}

fn selected_pin(hash: Option<&str>) -> Result<Option<Arc<Swarm>>, String> {
    let selected = aih_swarm::selected()?;
    if let Some(swarm) = selected {
        if swarm.pinned() || hash.is_some() {
            if Some(swarm.id.as_str()) != hash || !swarm.pinned() {
                return Err("this connection requires the selected organization profile".into());
            }
            return Ok(Some(Arc::new(swarm.clone())));
        }
    }
    Ok(None)
}

pub(crate) fn for_link(link: &str, base: &str) -> Result<Option<Arc<Swarm>>, String> {
    let hash = hash_in_link(link)?;
    if let Some(profile) = selected_pin(hash)? {
        profile.endpoint(base)?;
        return Ok(Some(profile));
    }
    let Some(hash) = hash else {
        return Ok(None);
    };
    from_hint(hash, base).map(Some)
}

fn from_hint(hash: &str, base: &str) -> Result<Arc<Swarm>, String> {
    if hash.len() != 64
        || !hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("invalid private relay genesis hash".into());
    }
    let magnet = Magnet {
        id: hash.to_string(),
        sources: vec![],
        peers: vec![base.into()],
    };
    let swarm = Swarm::load_selection(std::ffi::OsStr::new(&magnet.encode()))?;
    if !swarm.pinned() || swarm.id != hash {
        return Err("invalid private relay genesis".into());
    }
    swarm.endpoint(base)?;
    Ok(Arc::new(swarm))
}

pub(crate) fn for_row(row: &Value) -> Result<Option<Arc<Swarm>>, String> {
    let hash = row
        .get("genesisHash")
        .filter(|v| !v.is_null())
        .map(|v| v.as_str().ok_or("invalid saved genesis hash"))
        .transpose()?;
    let embedded = row.get("genesisBytes").filter(|v| !v.is_null());
    let selected = selected_pin(hash)?;
    let Some(hash) = hash else {
        if embedded.is_some() {
            return Err("saved relay genesis has no pin".into());
        }
        return Ok(None);
    };
    if let Some(profile) = selected {
        return Ok(Some(profile));
    }
    let Some(embedded) = embedded else {
        let base = row["link"]
            .as_str()
            .and_then(crate::relay_client::relay_base)
            .ok_or("missing private relay origin")?;
        return from_hint(hash, &base).map(Some);
    };
    let bytes = embedded
        .as_str()
        .filter(|s| s.len() <= MAX_GENESIS_BYTES.div_ceil(3) * 4)
        .ok_or("missing or oversized saved relay genesis")?;
    let bytes = STANDARD
        .decode(bytes)
        .map_err(|_| "invalid saved relay genesis")?;
    let swarm = Swarm::from_bytes(&bytes)?;
    if !swarm.pinned() || swarm.id != hash {
        return Err("saved relay genesis does not match its pin".into());
    }
    Ok(Some(Arc::new(swarm)))
}

pub(crate) fn save_pin(row: &mut Value, swarm: &Swarm) {
    row["genesisHash"] = Value::String(swarm.id.clone());
    row["genesisBytes"] = Value::String(STANDARD.encode(swarm.bytes()));
}

pub(crate) fn origins(swarm: &Swarm, hint: &str) -> Result<Vec<String>, String> {
    if let Some(origin) = configured(swarm)? {
        return Ok(vec![origin]);
    }
    let mut origins = vec![];
    // A freshly scanned link also locates a relocated relay. A bundled build
    // gets its locators only from its own configured origin or bootstrap list.
    if !aih_swarm::bundled() && swarm.tailnet().is_some() {
        origins.push(swarm.endpoint(hint)?);
    }
    for raw in &swarm.genesis.bootstrap {
        let origin = swarm.endpoint(raw)?;
        if !origins.contains(&origin) {
            origins.push(origin);
        }
    }
    Ok(origins)
}

pub(crate) async fn read_metadata(
    swarm: &Swarm,
    origin: &str,
    path: &str,
    limit: usize,
) -> crate::error::Result<Vec<u8>> {
    use crate::error::AppError;
    use http_body_util::BodyExt;
    let mut exchange =
        crate::client::private_exchange(swarm, origin, "GET", path, vec![], Default::default())
            .await?;
    if exchange.response.status() != 200 {
        return Err(AppError::Client(format!(
            "private relay metadata returned {}",
            exchange.response.status()
        )));
    }
    let mut bytes = Vec::new();
    while let Some(frame) = exchange.response.body_mut().frame().await {
        if let Some(data) = frame?.data_ref() {
            if bytes.len().saturating_add(data.len()) > limit {
                return Err(AppError::Client("oversized relay metadata".into()));
            }
            bytes.extend_from_slice(data);
        }
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn malformed_or_repeated_pin_cannot_select_public_mode() {
        let hash = "a9".repeat(32);
        let link = format!("aih+relay://relay.example?s={}&g={hash}", "cd".repeat(32));
        assert_eq!(hash_in_link(&link).unwrap(), Some(hash.as_str()));
        for bad in [
            format!("{link}&g={hash}"),
            format!("{link}#token"),
            "aih+relay://relay.example?s=x&%67=".into(),
            "aih+relay://relay.example?s=x&g".into(),
        ] {
            assert!(hash_in_link(&bad).is_err());
        }
        assert_eq!(hash_in_link("aih+relay://relay.example?s=x").unwrap(), None);
    }

    #[test]
    fn saved_profile_verifies_the_original_bytes() {
        let raw = br#"{"version":3,"name":"test","local_only":true,"bootstrap":["http://127.0.0.1:8787"],"relay_keys":["d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"],"auth":"tailnet"}"#;
        let swarm = Swarm::from_bytes(raw).unwrap();
        let mut row = json!({});
        save_pin(&mut row, &swarm);
        assert_eq!(for_row(&row).unwrap().unwrap().bytes(), raw);
        row["genesisHash"] = json!("ab".repeat(32));
        assert!(for_row(&row).is_err());
        row.as_object_mut().unwrap().remove("genesisHash");
        assert!(for_row(&row).is_err());
    }
}
