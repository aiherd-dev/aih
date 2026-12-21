//! `tailscale serve` in front of a loopback listener, so the dashboard is
//! reachable at the node's own `https://<host>.<tailnet>.ts.net` name.
//!
//! Detection of the tailnet itself lives in `http_backend::tailscale_ip` — an
//! interface walk, no CLI needed. The CLI is only used here, where publishing
//! a name genuinely requires talking to tailscaled.

use std::path::PathBuf;
#[cfg(feature = "gateway")]
use std::sync::Mutex;

#[cfg(feature = "gateway")]
use serde::Serialize;
#[cfg(feature = "gateway")]
use typeshare::typeshare;

/// The URL the live `tailscale serve` publishes, so the UI can show it without
/// shelling out on every status poll. In memory only: the listener behind it is
/// ephemeral, so a restart has nothing to describe anyway.
#[cfg(feature = "gateway")]
static SERVED: Mutex<Option<String>> = Mutex::new(None);

#[cfg(feature = "gateway")]
pub fn served_url() -> Option<String> {
    SERVED.lock().unwrap().clone()
}

/// A machine on this tailnet, as the connect picker lists them.
#[derive(Serialize, Clone)]
#[typeshare]
#[cfg(feature = "gateway")]
pub struct TailscalePeerJson {
    /// MagicDNS name, which is what ssh should be pointed at.
    pub host: String,
    pub ip: String,
    pub os: String,
    pub online: bool,
}

/// The GUI app's CLI first: the Homebrew wrapper fails with "Failed to load
/// preferences" against a macsys (system-extension) daemon.
fn cli_path() -> Option<PathBuf> {
    let app = PathBuf::from("/Applications/Tailscale.app/Contents/MacOS/Tailscale");
    if app.exists() {
        return Some(app);
    }
    for dir in std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()) {
        let p = dir.join(if cfg!(windows) {
            "tailscale.exe"
        } else {
            "tailscale"
        });
        if p.exists() {
            return Some(p);
        }
    }
    None
}

async fn run(args: &[&str]) -> Result<String, String> {
    let cli = cli_path().ok_or("tailscale is not installed")?;
    let out = crate::util::command_output(
        tokio::process::Command::new(&cli).args(args),
        std::time::Duration::from_secs(30),
    )
    .await
    .map_err(|e| format!("{}: {e}", cli.display()))?
    .ok_or_else(|| format!("{} timed out", cli.display()))?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if out.status.success() {
        return Ok(stdout);
    }
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    Err(if stderr.is_empty() { stdout } else { stderr })
}

/// The name `tailscale serve` would publish under, or why it can't. Checked up
/// front so a tailnet with HTTPS off reports the setting to change instead of
/// the CLI's own error.
#[cfg(feature = "gateway")]
pub async fn servable_host() -> Result<String, String> {
    host_from_status(&status().await?)
}

/// This node's MagicDNS name, without the certificate requirement `serve` has:
/// an `aih+tailscale://` link only needs a name its peers can resolve.
#[cfg(feature = "gateway")]
pub async fn magic_dns_host() -> Result<String, String> {
    named_host(&status().await?)
}

/// Whether a link naming `host` belongs to the tailnet this machine is on, and
/// whether that peer is up — the two ways a paste fails before any dial, and
/// worth telling apart from "connection refused".
#[cfg(feature = "gateway")]
pub async fn verify(host: &str) -> Result<(), String> {
    let v = status().await?;
    let suffix = v["CurrentTailnet"]["MagicDNSSuffix"]
        .as_str()
        .unwrap_or_default();
    if suffix.is_empty() || !host.ends_with(suffix) {
        return Err(format!(
            "that link is for another tailnet — you are on {}",
            v["CurrentTailnet"]["Name"].as_str().unwrap_or("none")
        ));
    }
    let me = v["Self"]["DNSName"]
        .as_str()
        .unwrap_or_default()
        .trim_end_matches('.');
    if me == host {
        return Ok(());
    }
    match peers_from(&v).into_iter().find(|p| p.host == host) {
        Some(p) if p.online => Ok(()),
        Some(_) => Err(format!("{host} is on this tailnet but offline")),
        None => Err(format!("{host} is not a machine on this tailnet")),
    }
}

async fn status() -> Result<serde_json::Value, String> {
    let raw = run(&["status", "--json"]).await?;
    serde_json::from_str(&raw).map_err(|e| format!("unreadable tailscale status: {e}"))
}

fn suffix_matches(v: &serde_json::Value, suffix: &str) -> Result<(), String> {
    if v["BackendState"] != "Running" {
        return Err(format!(
            "this build requires the tailnet {suffix}, and tailscale is {}",
            v["BackendState"].as_str().unwrap_or("not running")
        ));
    }
    let have = v["CurrentTailnet"]["MagicDNSSuffix"]
        .as_str()
        .unwrap_or_default();
    if have != suffix {
        return Err(format!(
            "this build requires the tailnet {suffix}; this machine is on {}",
            if have.is_empty() { "none" } else { have }
        ));
    }
    Ok(())
}

pub async fn require_suffix(suffix: &str) -> Result<(), String> {
    suffix_matches(&status().await?, suffix)
}

/// Running, with MagicDNS on and a name for this node — everything a resolvable
/// tailnet URL needs, and nothing `serve`'s certificate check adds.
#[cfg(feature = "gateway")]
fn named_host(v: &serde_json::Value) -> Result<String, String> {
    if v["BackendState"] != "Running" {
        return Err(format!(
            "tailscale is {}",
            v["BackendState"].as_str().unwrap_or("not running")
        ));
    }
    if v["CurrentTailnet"]["MagicDNSEnabled"] != true {
        return Err(
            "this tailnet has MagicDNS disabled — an admin must enable it \
                    on the DNS page of the admin console"
                .into(),
        );
    }
    let host = v["Self"]["DNSName"]
        .as_str()
        .unwrap_or_default()
        .trim_end_matches('.')
        .to_string();
    if host.is_empty() {
        return Err("this node has no MagicDNS name yet".into());
    }
    Ok(host)
}

#[cfg(feature = "gateway")]
fn host_from_status(v: &serde_json::Value) -> Result<String, String> {
    let host = named_host(v)?;
    if v["CertDomains"].as_array().is_none_or(|d| d.is_empty()) {
        return Err(
            "this tailnet has HTTPS certificates disabled — an admin must \
                    enable them on the DNS page of the admin console"
                .into(),
        );
    }
    Ok(host)
}

/// Publish `127.0.0.1:port` at the node's HTTPS name.
///
/// `--yes` matters: without it the CLI stops on an interactive prompt, and a
/// child spawned from the app would hang there forever. `--bg` hands the config
/// to tailscaled, so there is nothing here to supervise or tear down.
#[cfg(feature = "gateway")]
pub async fn serve(port: u16) -> Result<String, String> {
    let host = servable_host().await?;
    run(&[
        "serve",
        "--bg",
        "--yes",
        "--https=443",
        &format!("127.0.0.1:{port}"),
    ])
    .await?;
    let url = format!("https://{host}");
    *SERVED.lock().unwrap() = Some(url.clone());
    Ok(url)
}

/// Everyone else on the tailnet, online first then by name — the machines a
/// herd could be running on.
#[cfg(feature = "gateway")]
pub async fn peers() -> Result<Vec<TailscalePeerJson>, String> {
    Ok(peers_from(&status().await?))
}

#[cfg(feature = "gateway")]
fn peers_from(v: &serde_json::Value) -> Vec<TailscalePeerJson> {
    let mut out: Vec<TailscalePeerJson> = v["Peer"]
        .as_object()
        .map(|m| m.values().map(peer_from).collect())
        .unwrap_or_default();
    out.sort_by(|a, b| b.online.cmp(&a.online).then(a.host.cmp(&b.host)));
    out
}

#[cfg(feature = "gateway")]
fn peer_from(p: &serde_json::Value) -> TailscalePeerJson {
    TailscalePeerJson {
        host: p["DNSName"]
            .as_str()
            .unwrap_or_default()
            .trim_end_matches('.')
            .to_string(),
        ip: p["TailscaleIPs"][0]
            .as_str()
            .unwrap_or_default()
            .to_string(),
        os: p["OS"].as_str().unwrap_or_default().to_string(),
        online: p["Online"] == true,
    }
}

/// Turns off port 443 only, never `serve reset`: the node's serve config is
/// shared, and a reset also drops foreground sessions belonging to whatever
/// else on this machine is serving.
#[cfg(feature = "gateway")]
pub async fn reset() -> Result<(), String> {
    *SERVED.lock().unwrap() = None;
    run(&["serve", "--https=443", "off"]).await.map(|_| ())
}

#[cfg(test)]
#[cfg(feature = "gateway")]
mod tests {
    use super::*;

    fn status(magic_dns: bool, certs: serde_json::Value) -> serde_json::Value {
        serde_json::json!({
            "BackendState": "Running",
            "CurrentTailnet": {"MagicDNSEnabled": magic_dns},
            "Self": {"DNSName": "mbp.example-net.ts.net."},
            "CertDomains": certs,
        })
    }

    #[test]
    fn serves_under_the_node_name_when_the_tailnet_allows_it() {
        let ok = status(true, serde_json::json!(["mbp.example-net.ts.net"]));
        assert_eq!(host_from_status(&ok).unwrap(), "mbp.example-net.ts.net");
    }

    #[test]
    fn a_tailnet_without_https_names_the_setting_to_change() {
        // What the CLI alone would report here is a bare cert error.
        for off in [
            status(false, serde_json::json!(null)),
            status(true, serde_json::json!(null)),
        ] {
            let e = host_from_status(&off).unwrap_err();
            assert!(e.contains("admin"), "unhelpful: {e}");
        }
        let stopped = serde_json::json!({"BackendState": "Stopped"});
        assert!(host_from_status(&stopped).unwrap_err().contains("Stopped"));
    }

    #[test]
    fn magic_dns_name_needs_no_certificate() {
        // The interface bind is plain http, so a tailnet with certs off still
        // has a name worth putting in a link.
        let no_certs = status(true, serde_json::json!(null));
        assert_eq!(named_host(&no_certs).unwrap(), "mbp.example-net.ts.net");
        assert!(host_from_status(&no_certs).is_err());
        assert!(named_host(&status(false, serde_json::json!(null))).is_err());
    }

    #[test]
    fn a_peer_is_named_by_magic_dns_without_the_root_dot() {
        let p = peer_from(&serde_json::json!({
            "DNSName": "desktop.example-net.ts.net.",
            "TailscaleIPs": ["100.64.240.78", "fd7a:115c:a1e0::1"],
            "OS": "linux",
            "Online": true,
        }));
        assert_eq!(p.host, "desktop.example-net.ts.net");
        // IPv4 first: it is what ssh and a browser both take without brackets.
        assert_eq!(p.ip, "100.64.240.78");
        assert!(p.online);
        // A peer the daemon reports with nothing filled in must not panic.
        let empty = peer_from(&serde_json::json!({}));
        assert_eq!(empty.host, "");
        assert!(!empty.online);
    }
}

#[cfg(test)]
mod require_tests {
    use super::*;

    #[test]
    fn the_running_tailnet_must_be_the_required_one() {
        let on = |suffix: &str| {
            serde_json::json!({
                "BackendState": "Running", "CurrentTailnet": {"MagicDNSSuffix": suffix}
            })
        };
        assert!(suffix_matches(&on("tail1a2b3c.ts.net"), "tail1a2b3c.ts.net").is_ok());
        assert!(suffix_matches(&on("other.ts.net"), "tail1a2b3c.ts.net").is_err());
        let stopped = serde_json::json!({
            "BackendState": "Stopped", "CurrentTailnet": {"MagicDNSSuffix": "tail1a2b3c.ts.net"}
        });
        assert!(suffix_matches(&stopped, "tail1a2b3c.ts.net").is_err());
        assert!(suffix_matches(&serde_json::json!({}), "tail1a2b3c.ts.net").is_err());
    }
}
