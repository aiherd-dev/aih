//! Transport-independent swarm policy shared by relays, herds and clients.
pub mod admission;
pub mod attachments;
pub mod bootstrap;
pub mod directory;
pub mod discovery;
#[cfg(feature = "network")]
mod fetch;
pub mod health;
pub mod location;
#[cfg(feature = "storage")]
pub mod record;
pub mod release;
pub mod route;
#[cfg(feature = "network")]
pub mod tls;

/// Header deadlines allow five seconds for transport at each hop. The relay
/// cannot distinguish an encrypted exposure request from other herd traffic.
pub const UPSTREAM_HEADERS: std::time::Duration = std::time::Duration::from_secs(60);
pub const RELAY_HEADERS: std::time::Duration =
    UPSTREAM_HEADERS.saturating_add(std::time::Duration::from_secs(5));
pub const CLIENT_HEADERS: std::time::Duration =
    RELAY_HEADERS.saturating_add(std::time::Duration::from_secs(5));

/// Stable namespace for legacy discovery; explicit genesis always overrides it.
pub fn namespace(swarm: Option<&bootstrap::Swarm>) -> String {
    use sha2::{Digest, Sha256};
    swarm.map(|s| s.id.clone()).unwrap_or_else(|| {
        Sha256::digest(b"aiherd/default-swarm/v1")
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    })
}

struct Selection {
    swarm: Option<bootstrap::Swarm>,
    bundled: bool,
}

fn bundled_path() -> Result<Option<std::path::PathBuf>, String> {
    let exe = std::env::current_exe()
        .and_then(|p| p.canonicalize())
        .map_err(|e| e.to_string())?;
    let Some(dir) = exe.parent().and_then(|p| p.parent()) else {
        return Ok(None);
    };
    let path = dir.join("Resources/org-swarm.json");
    match std::fs::symlink_metadata(&path) {
        Ok(_) if path.is_file() => Ok(Some(path)),
        Ok(_) => Err(format!("invalid org profile at {}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

fn select(
    bundled: Option<std::path::PathBuf>,
    env: Option<std::ffi::OsString>,
) -> Result<Selection, String> {
    let Some(path) = bundled else {
        return Ok(Selection {
            swarm: env
                .map(|s| bootstrap::Swarm::load_selection(&s))
                .transpose()?,
            bundled: false,
        });
    };
    if env.is_some() {
        eprintln!("AIHERD_SWARM is ignored: this build carries an org profile");
    }
    let swarm = bootstrap::Swarm::load(&path)?;
    if !swarm.pinned() {
        return Err("an org profile must be a version 3 genesis".into());
    }
    Ok(Selection {
        swarm: Some(swarm),
        bundled: true,
    })
}

fn selection() -> &'static Result<Selection, String> {
    static SELECTED: std::sync::OnceLock<Result<Selection, String>> = std::sync::OnceLock::new();
    SELECTED.get_or_init(|| select(bundled_path()?, std::env::var_os("AIHERD_SWARM")))
}

/// Process-wide selection. Load once so an edited file cannot silently move
/// a running client or server into another swarm. Errors never select default.
pub fn selected() -> Result<Option<&'static bootstrap::Swarm>, &'static str> {
    match selection() {
        Ok(s) => Ok(s.swarm.as_ref()),
        Err(e) => Err(e),
    }
}

pub fn bundled() -> bool {
    matches!(selection(), Ok(s) if s.bundled)
}

fn is_private(selected: Result<Option<&bootstrap::Swarm>, &str>) -> bool {
    match selected {
        Ok(None) => false,
        Ok(Some(swarm)) => swarm.pinned(),
        Err(_) => true,
    }
}

pub fn private() -> bool {
    is_private(selected())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(name: &str, version: u32) -> std::path::PathBuf {
        let mut doc = serde_json::json!({
            "version": version, "name": name, "local_only": true,
            "bootstrap": ["http://127.0.0.1:17871"],
        });
        if version == 3 {
            doc["relay_keys"] = serde_json::json!([
                "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29"
            ]);
            doc["auth"] = "tailnet".into();
        } else {
            doc["admission_roots"] = serde_json::json!(["01".repeat(32)]);
            doc["release_roots"] = serde_json::json!(["02".repeat(32)]);
        }
        let path =
            std::env::temp_dir().join(format!("aih-select-{}-{name}.json", std::process::id()));
        std::fs::write(&path, serde_json::to_vec(&doc).unwrap()).unwrap();
        path
    }

    #[test]
    fn a_bundled_profile_wins_over_the_environment() {
        let org = write("org", 3);
        let env = write("env", 3);
        let s = select(Some(org.clone()), Some(env.clone().into())).unwrap();
        assert!(s.bundled);
        assert_eq!(s.swarm.unwrap().genesis.name, "org");
        let s = select(None, Some(env.clone().into())).unwrap();
        assert!(!s.bundled);
        assert_eq!(s.swarm.unwrap().genesis.name, "env");
        let s = select(None, None).unwrap();
        assert!(!s.bundled && s.swarm.is_none());
        for p in [org, env] {
            let _ = std::fs::remove_file(p);
        }
    }

    #[test]
    fn a_bundled_profile_must_be_a_loadable_pinned_genesis() {
        let v1 = write("old", 1);
        assert!(
            select(None, Some(v1.clone().into())).is_ok(),
            "a valid legacy genesis"
        );
        assert!(
            select(Some(v1.clone()), None).is_err(),
            "but not as an org profile"
        );
        let _ = std::fs::remove_file(v1);
        let missing = std::env::temp_dir().join("aih-select-missing.json");
        let env = write("fallback", 3);
        assert!(
            select(Some(missing), Some(env.clone().into())).is_err(),
            "never falls back"
        );
        let _ = std::fs::remove_file(env);
    }

    #[test]
    fn a_failed_selection_counts_as_private() {
        let v1 = write("legacy", 1);
        let v3 = write("pinned", 3);
        let load = |p: &std::path::PathBuf| bootstrap::Swarm::load(p).unwrap();
        assert!(!is_private(Ok(None)));
        assert!(!is_private(Ok(Some(&load(&v1)))));
        assert!(is_private(Ok(Some(&load(&v3)))));
        assert!(is_private(Err("unreadable profile")));
        for p in [v1, v3] {
            let _ = std::fs::remove_file(p);
        }
    }
}
