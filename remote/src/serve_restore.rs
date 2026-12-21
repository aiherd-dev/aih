//! What this herd was publishing when the server last went down, so it comes
//! back up publishing the same way.
//!
//! The extra HTTP listeners already survive a restart (see
//! [`crate::http_backend::config_path`]), but the serve modes did not — and the
//! app reaps and respawns the server on every launch, so quitting it silently
//! dropped whoever was connected. Written when a serve starts, cleared when it is stopped: stopping is the only way to say
//! "not any more", which is why a failed restore keeps its entry rather than
//! forgetting the intent.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// One entry per transport, because a herd can be published several ways at
/// once.
#[derive(Serialize, Deserialize, Clone, Default, Debug, PartialEq)]
pub struct ServeRestoreJson {
    pub tailscale: Option<TailscaleServeJson>,
    /// The relay this herd dials out to. Unlike the others it survives on its
    /// own config file too (the secret), but that says which relay we *would*
    /// use, not that we are using one.
    #[serde(default)]
    pub relay: Option<RelayServeJson>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct RelayServeJson {
    pub url: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct TailscaleServeJson {
    #[serde(default)]
    pub no_auth: bool,
}

pub fn path() -> PathBuf {
    // Overridable for the same reason as AIHERD_HTTP_CONFIG: a test run must
    // not leave a file the real app dials out from on its next launch.
    if let Ok(p) = std::env::var("AIHERD_SERVE_RESTORE") {
        return PathBuf::from(p);
    }
    crate::http_backend::config_path().with_file_name("serve.json")
}

pub fn load() -> ServeRestoreJson {
    load_at(&path())
}

fn load_at(p: &PathBuf) -> ServeRestoreJson {
    crate::private_record::json_optional(p, crate::private_record::CONFIG_LIMIT)
        .unwrap_or_else(|error| {
            tracing::warn!(path = %p.display(), %error, "cannot load private serve configuration");
            None
        })
        .unwrap_or_default()
}

pub fn validate_startup_record() -> std::io::Result<()> {
    let _: Option<ServeRestoreJson> =
        crate::private_record::json_optional(&path(), crate::private_record::CONFIG_LIMIT)?;
    Ok(())
}

/// Read-modify-write, so remembering one transport never forgets another.
/// Best-effort: a herd that cannot write its restore file should still serve.
pub fn update(f: impl FnOnce(&mut ServeRestoreJson)) {
    update_at(&path(), f)
}

fn update_at(p: &PathBuf, f: impl FnOnce(&mut ServeRestoreJson)) {
    let mut cfg = load_at(p);
    f(&mut cfg);
    match serde_json::to_string_pretty(&cfg) {
        Ok(s) => {
            if let Err(e) = aih_platform::atomic_write(p, s.as_bytes()) {
                tracing::warn!(%e, path = %p.display(), "cannot write serve restore");
            }
        }
        Err(e) => tracing::warn!(%e, "cannot encode serve restore"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remembers_each_transport_without_forgetting_the_others() {
        let dir = std::env::temp_dir().join(format!("aiherd-serve-restore-{}", std::process::id()));
        let p = dir.join("serve.json");
        let _ = std::fs::remove_file(&p);

        assert_eq!(
            load_at(&p),
            ServeRestoreJson::default(),
            "missing file is empty"
        );

        update_at(&p, |c| {
            c.tailscale = Some(TailscaleServeJson { no_auth: false })
        });
        update_at(&p, |c| {
            c.relay = Some(RelayServeJson {
                url: "wss://relay.example".into(),
            })
        });
        let both = load_at(&p);
        assert!(both.tailscale.is_some());
        assert_eq!(both.relay.as_ref().unwrap().url, "wss://relay.example");

        // Stopping one leaves the other publishing.
        update_at(&p, |c| c.tailscale = None);
        let after = load_at(&p);
        assert!(after.tailscale.is_none());
        assert_eq!(after.relay.as_ref().unwrap().url, "wss://relay.example");

        let _ = std::fs::remove_file(&p);
    }
}
