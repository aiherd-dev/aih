//! Shared herd relay client for SSH, RDP, VNC, pairing and exposed services.
//! Owns credentials, authenticated discovery/recovery and sealed unary/stream
//! requests; protocol adapters supply their payloads and request deadlines.
use crate::credentials::{Credential, CredentialStore};
use crate::error::{AppError, Result};
use crate::ohttp::{client_request, client_response, StreamFrame, StreamReader, REKEY_HEADER};
use aih_ohttp::Keys;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tracing::{debug, info};

pub(crate) mod diagnostics;
pub(crate) mod http;
pub(crate) mod progress;
pub(crate) mod stream;
#[cfg(feature = "gateway")]
pub(crate) use stream::StreamRequest;

/// Default budget for one unary exchange, including its complete response.
pub(crate) const POST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(8);

#[derive(Clone, Copy)]
enum UnaryTimeout {
    Fixed(std::time::Duration),
    Transfer,
}
fn err(s: impl Into<String>) -> AppError {
    AppError::Client(s.into())
}

pub(crate) const DEFAULTS_DOMAIN: &str = "dev.aiherd.AIHerd";

/// The credential a dial opens with, and where a rekey is written back to.
pub struct Creds {
    pub profile: Option<Arc<aih_swarm::bootstrap::Swarm>>,
    pub base: String,
    pub id: String,
    pub secret: Vec<u8>,
    /// `(defaults domain, key suffix)` when the credential came out of the
    /// app's store and a rotation has to land back there.
    pub store: Option<(String, String)>,
}

/// The relay base the phones and the mac dial, from either spelling of the
/// link: `aih+relay://host:port?s=…`, or the browser's
/// `https://web.aiherd.dev/#s=<code>&p=<relay-host[:port]>` (§11.1), which is
/// what the app files in `remote.json`.
pub fn relay_base(link: &str) -> Option<String> {
    let link = link.trim();
    let hostport = if let Some(rest) = link.strip_prefix("aih+relay://") {
        rest.split(['?', '#', '/']).next()?.to_string()
    } else if link.starts_with("http://") || link.starts_with("https://") {
        let frag = link.split_once('#')?.1;
        pct_decode(
            frag.split('&')
                .find_map(|kv| kv.strip_prefix("p="))
                .filter(|p| !p.is_empty())?,
        )
    } else {
        return None;
    };
    if hostport.is_empty() {
        return None;
    }
    let host = hostport
        .rsplit_once(':')
        .map(|(h, _)| h)
        .unwrap_or(&hostport);
    let plain = ["127.0.0.1", "localhost", "::1", "[::1]", "10.0.2.2"].contains(&host);
    Some(format!(
        "{}://{hostport}",
        if plain { "http" } else { "https" }
    ))
}

/// The herd percent-encodes the fragment's values (`src/access_link.rs`).
pub(crate) fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            // Malformed escapes may contain multibyte UTF-8. Examine bytes,
            // never slice a user-provided string at an arbitrary byte boundary.
            if let (Some(hi), Some(lo)) = (
                (b[i + 1] as char).to_digit(16),
                (b[i + 2] as char).to_digit(16),
            ) {
                out.push((hi * 16 + lo) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Packaged macOS CLIs use their matching app's store. Unpackaged builds
/// retain the installed-first lookup. An explicit override selects one store.
pub(crate) fn defaults_domains() -> Vec<String> {
    #[cfg(target_os = "macos")]
    if let Some(id) = crate::credentials::alternate_keychain_id() {
        return vec![format!("{DEFAULTS_DOMAIN}.keychain.{id}")];
    }
    if let Ok(domain) = std::env::var("AIH_DEFAULTS_DOMAIN") {
        return vec![domain];
    }
    match option_env!("AIH_MAC_CLI").filter(|_| cfg!(target_os = "macos")) {
        Some("dev") => vec![format!("{DEFAULTS_DOMAIN}-dev")],
        Some("release" | "standalone") => vec![DEFAULTS_DOMAIN.into()],
        _ => vec![DEFAULTS_DOMAIN.into(), format!("{DEFAULTS_DOMAIN}-dev")],
    }
}

pub(crate) fn remote_json_path() -> PathBuf {
    if let Some(path) = std::env::var_os("AIH_REMOTE_JSON") {
        return PathBuf::from(path);
    }
    let root = aih_platform::root(aih_platform::Root::Config);
    #[cfg(target_os = "macos")]
    if let Some(id) = crate::credentials::alternate_keychain_id() {
        return root.join("keychains").join(id).join("remote.json");
    }
    root.join("remote.json")
}

pub fn resolve(
    herd: Option<&str>,
    url: Option<&str>,
    secret: Option<&str>,
    id: Option<&str>,
) -> Result<Creds> {
    if let Some(hex) = secret {
        let base = url.ok_or_else(|| err("--secret needs --url <relay base>"))?;
        let k = aih_ohttp::unhex(hex).filter(|k| k.len() == 32);
        let k = k.ok_or_else(|| err("--secret must be 32 bytes of hex"))?;
        let id = id
            .map(str::to_string)
            .unwrap_or_else(|| Keys::derive(&k).id());
        return Ok(Creds {
            profile: None,
            base: base.trim_end_matches('/').to_string(),
            id,
            secret: k,
            store: None,
        });
    }
    let relays = relay_rows()?;
    let row = match herd {
        Some(name) => relays
            .iter()
            .find(|r| {
                r["name"]
                    .as_str()
                    .is_some_and(|n| n.eq_ignore_ascii_case(name))
            })
            .ok_or_else(|| {
                let names: Vec<&str> = relays.iter().filter_map(|r| r["name"].as_str()).collect();
                err(format!("no relay herd named {name:?}; known: {names:?}"))
            })?,
        None if relays.len() == 1 => &relays[0],
        None => {
            let names: Vec<&str> = relays.iter().filter_map(|r| r["name"].as_str()).collect();
            return Err(err(format!("which herd? one of {names:?}")));
        }
    };
    resolve_row(row)
}

/// The saved rows that reach a herd through a relay.
fn relay_rows() -> Result<Vec<serde_json::Value>> {
    Ok(crate::connection::rows()?
        .into_iter()
        .filter(|r| r["link"].as_str().is_some_and(|l| relay_base(l).is_some()))
        .collect())
}

/// The saved relay herds as picker rows: name, relay host, nothing.
pub fn herd_rows() -> Result<Vec<crate::pane_cli::Row>> {
    Ok(relay_rows()?
        .iter()
        .filter_map(|r| {
            let base = relay_base(r["link"].as_str()?)?;
            Some(crate::pane_cli::Row {
                tty: r["name"].as_str()?.to_string(),
                manager: base.split("://").last().unwrap_or(&base).to_string(),
                what: String::new(),
            })
        })
        .collect())
}

/// Stable saved IDs avoid ambiguous case-insensitive display-name matches.
pub fn resolve_saved(id: &str) -> Result<Creds> {
    let rows = crate::connection::rows()?;
    let row = rows
        .iter()
        .find(|row| row["id"].as_str() == Some(id))
        .ok_or_else(|| err("saved herd is unavailable"))?;
    resolve_row(row)
}

fn resolve_row(row: &serde_json::Value) -> Result<Creds> {
    let link = row["link"].as_str().unwrap_or_default();
    let base = relay_base(link).ok_or_else(|| err(format!("bad link {link:?}")))?;
    let profile = crate::org_relay::for_row(row).map_err(err)?;
    let key = match row["herdId"].as_str().filter(|s| !s.is_empty()) {
        Some(h) => format!("{base}|{h}"),
        None => base.clone(),
    };
    // Use the store for this CLI's build, or the explicit override.
    let domains = defaults_domains();
    let mut found = None;
    for domain in domains {
        if let Some(record) = CredentialStore::get(&domain, &key)? {
            if let Some(secret) = aih_ohttp::unhex(&record.secret).filter(|s| s.len() == 32) {
                let id = if record.id.is_empty() {
                    Keys::derive(&secret).id()
                } else {
                    record.id
                };
                found = Some((domain, secret, id));
                break;
            }
        }
    }
    let (domain, secret, id) = found.ok_or_else(|| {
        err(format!(
            "{} is not paired yet — use `aih conn add <link>`",
            row["name"].as_str().unwrap_or("that herd")
        ))
    })?;
    Ok(Creds {
        profile,
        base,
        id,
        secret,
        store: Some((domain, key)),
    })
}

/// Direct local HTTP with raw body chunks and caller-supplied deadlines.
/// Local requests bypass relay discovery and envelope encryption.
struct LocalDial {
    target: crate::client::Target,
    /// Its own, because the callers are `bridge`'s plain threads and
    /// `list_panes` has no runtime at all. Multi-thread on purpose: the sender
    /// and the reader block on it at the same time, the reader for hours.
    rt: Option<tokio::runtime::Runtime>,
}

impl Drop for LocalDial {
    fn drop(&mut self) {
        // The last Arc<Dial> can belong to an SSH bridge future. Blocking
        // Runtime::drop there panics, even if every request already finished.
        // Cancel runtime tasks without blocking the surrounding executor.
        if let Some(rt) = self.rt.take() {
            rt.shutdown_background();
        }
    }
}

impl LocalDial {
    fn new(url: &str) -> Result<LocalDial> {
        let target = crate::client::Target::parse(url);
        if matches!(&target, crate::client::Target::Tcp { tls: true, .. }) {
            return Err(err(
                "--local reaches a herd on this machine over http or a socket, not https",
            ));
        }
        Ok(LocalDial {
            target,
            rt: Some(tokio::runtime::Runtime::new()?),
        })
    }

    fn runtime(&self) -> &tokio::runtime::Runtime {
        self.rt
            .as_ref()
            .expect("runtime present until local dial is dropped")
    }

    fn post(
        &self,
        path: &str,
        content_type: &str,
        body: &[u8],
        timeout: std::time::Duration,
    ) -> Result<(u16, Vec<u8>)> {
        self.runtime().block_on(async {
            let request = crate::client::status_request(
                &self.target,
                "POST",
                path,
                content_type,
                body.to_vec(),
            );
            tokio::time::timeout(timeout, request)
                .await
                .map_err(|_| err("local input acknowledgement timed out"))?
        })
    }

    fn post_transfer(&self, path: &str, content_type: &str, body: &[u8]) -> Result<(u16, Vec<u8>)> {
        self.runtime().block_on(async {
            let progress = progress::Progress::default();
            let policy = progress::TransferPolicy::for_request_size(body.len());
            let request = crate::client::status_request_progress(
                &self.target,
                "POST",
                path,
                content_type,
                body.to_vec(),
                progress.clone(),
            );
            policy
                .run(&progress, tokio::time::Instant::now(), request)
                .await
                .map_err(|e| err(format!("local input acknowledgement {e}")))?
        })
    }

    fn get(&self, path: &str) -> Result<(u16, Vec<u8>)> {
        self.runtime().block_on(crate::client::status_request(
            &self.target,
            "GET",
            path,
            "application/octet-stream",
            Vec::new(),
        ))
    }

    fn stream(
        &self,
        path: &str,
        on_frame: &mut (dyn FnMut(Vec<u8>) + Send),
        on_ready: &mut (dyn FnMut() + Send),
    ) -> Result<u16> {
        self.runtime()
            .block_on(crate::client::stream_frames_on_ready(
                &self.target,
                path,
                on_frame,
                on_ready,
            ))
    }
}

#[derive(Default)]
struct Recovery {
    generation: u64,
    finished: Option<std::time::Instant>,
    route: Option<String>,
    campaigns: u64,
}

/// Shared authenticated access to a herd. Relay requests walk admitted routes,
/// seal their envelopes and apply authenticated response metadata.
pub struct Dial {
    profile: Option<Arc<aih_swarm::bootstrap::Swarm>>,
    capability: Option<crate::capability::CapabilityKind>,
    /// Set by `--local`: no relay, no seal, no failover.
    local: Option<LocalDial>,
    bases: Vec<String>,
    health: Mutex<aih_swarm::health::Health>,
    location: Mutex<Option<crate::relay_location::Cache>>,
    recovery: Mutex<Recovery>,
    diagnostics: Mutex<diagnostics::Diagnostics>,
    epoch: std::time::Instant,
    link: String,
    seed_attempt: Mutex<Option<std::time::Instant>>,
    creds: Mutex<(Vec<u8>, String)>,
    key_cfg: Mutex<Option<Vec<u8>>>,
    store: Option<(String, String)>,
    refreshed: std::sync::atomic::AtomicBool,
    monitoring: std::sync::atomic::AtomicBool,
    monitor_probes: std::sync::atomic::AtomicU64,
    route_change: tokio::sync::watch::Sender<u64>,
}

impl Dial {
    /// Last route proven by an authenticated herd response, for diagnostics.
    pub fn current_relay(&self) -> Option<String> {
        self.health.lock().unwrap().preferred().map(str::to_string)
    }

    /// The herd on this machine, straight at its socket (or a plain
    /// `http://host:port` listener). `url` empty means the socket `serve`
    /// binds.
    pub fn local(url: &str) -> Result<Dial> {
        let url = if url.is_empty() {
            crate::local_transport::default_socket_path()
        } else {
            url.to_string()
        };
        Ok(Dial {
            profile: None,
            capability: None,
            local: Some(LocalDial::new(&url)?),
            bases: Vec::new(),
            health: Mutex::new(aih_swarm::health::Health::new(std::process::id() as u64)),
            location: Mutex::new(None),
            recovery: Mutex::new(Recovery::default()),
            diagnostics: Mutex::new(diagnostics::Diagnostics::default()),
            epoch: std::time::Instant::now(),
            link: String::new(),
            seed_attempt: Mutex::new(None),
            creds: Mutex::new((Vec::new(), String::new())),
            key_cfg: Mutex::new(None),
            store: None,
            refreshed: std::sync::atomic::AtomicBool::new(false),
            monitoring: std::sync::atomic::AtomicBool::new(false),
            monitor_probes: std::sync::atomic::AtomicU64::new(0),
            route_change: tokio::sync::watch::channel(0).0,
        })
    }

    pub fn new(c: Creds) -> Dial {
        let profile = c.profile.or_else(|| {
            aih_swarm::selected()
                .ok()
                .flatten()
                .filter(|s| s.pinned())
                .cloned()
                .map(Arc::new)
        });
        let bases = if profile.is_some() {
            vec![]
        } else {
            crate::relay_seed::client_candidates(Some(&c.base))
        };
        Dial {
            profile,
            capability: None,
            local: None,
            bases,
            health: Mutex::new(aih_swarm::health::Health::new(std::process::id() as u64)),
            location: Mutex::new(None),
            recovery: Mutex::new(Recovery::default()),
            diagnostics: Mutex::new(diagnostics::Diagnostics::default()),
            epoch: std::time::Instant::now(),
            link: c.base.clone(),
            seed_attempt: Mutex::new(None),
            creds: Mutex::new((c.secret, c.id)),
            key_cfg: Mutex::new(None),
            store: c.store,
            refreshed: std::sync::atomic::AtomicBool::new(false),
            monitoring: std::sync::atomic::AtomicBool::new(false),
            monitor_probes: std::sync::atomic::AtomicU64::new(0),
            route_change: tokio::sync::watch::channel(0).0,
        }
    }

    /// Parse a bearer link without consulting or updating paired-device credentials.
    #[cfg(feature = "gateway")]
    pub(crate) fn from_capability_link(
        link: &str,
        kind: crate::capability::CapabilityKind,
    ) -> Result<Self> {
        use crate::capability::CapabilityKind;
        use base64::Engine;
        use std::collections::HashMap;

        let (base, fragment) = link
            .split_once('#')
            .ok_or_else(|| err("missing link fragment"))?;
        let mut fields = HashMap::new();
        for part in fragment.split('&') {
            let (k, v) = part
                .split_once('=')
                .ok_or_else(|| err("invalid link field"))?;
            if fields.insert(k, v).is_some() {
                return Err(err("repeated link field"));
            }
        }
        let id = match kind {
            CapabilityKind::Expose
                if matches!(
                    base,
                    crate::expose::WEB_BASE | crate::expose::LEGACY_WEB_BASE
                ) =>
            {
                fields.remove("i")
            }
            CapabilityKind::Expose => base.strip_prefix("aih+expose://"),
            CapabilityKind::FileShare if base == "https://share.aiherd.dev/" => fields.remove("i"),
            _ => None,
        }
        .filter(|id| id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| err("invalid capability link or ID"))?;
        if fields.get("v") != Some(&"1") {
            return Err(err("unsupported link version"));
        }
        if fields.keys().any(|k| !["v", "k", "p"].contains(k)) {
            return Err(err("unknown link field"));
        }
        let key = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(fields.get("k").copied().unwrap_or_default())
            .map_err(|_| err("invalid capability"))?;
        if key.len() != 32 {
            return Err(err("invalid capability length"));
        }
        let base = crate::relay_client::pct_decode(fields.get("p").copied().unwrap_or_default());
        let uri: hyper::Uri = base.parse().map_err(|_| err("invalid relay origin"))?;
        if !matches!(uri.scheme_str(), Some("http" | "https"))
            || uri.authority().is_none()
            || base.contains(['@', '#', '?'])
            || uri
                .path_and_query()
                .is_some_and(|p| p.as_str() != "/" && !p.as_str().is_empty())
        {
            return Err(err("invalid relay origin"));
        }
        if uri.scheme_str() == Some("http")
            && !uri.host().is_some_and(|h| {
                h == "localhost"
                    || h.trim_matches(['[', ']'])
                        .parse::<std::net::IpAddr>()
                        .is_ok_and(|ip| ip.is_loopback())
            })
        {
            return Err(err("remote relay must use HTTPS"));
        }
        Ok(Self::capability(
            base.trim_end_matches('/').into(),
            id.into(),
            key,
            kind,
        ))
    }

    pub fn capability(
        base: String,
        id: String,
        secret: Vec<u8>,
        kind: crate::capability::CapabilityKind,
    ) -> Self {
        let mut dial = Self::new(Creds {
            profile: None,
            base,
            id,
            secret,
            store: None,
        });
        dial.capability = Some(kind);
        dial
    }
    fn encryption_keys(&self, secret: &[u8]) -> Keys {
        match self.capability {
            Some(kind) => kind.derive_keys(secret),
            None => Keys::derive(secret),
        }
    }
    /// Keep an active remote client's preferred path checked even while the
    /// application is idle. One worker per Dial, shared by all its sessions.
    /// The worker holds only a weak reference between bounded probe campaigns.
    pub fn start_monitor(self: &Arc<Self>) -> Result<()> {
        use std::sync::atomic::Ordering;
        if self.local.is_some()
            || self.profile.is_some()
            || self.monitoring.swap(true, Ordering::SeqCst)
        {
            return Ok(());
        }
        let weak = Arc::downgrade(self);
        let salt = self.link.bytes().fold(std::process::id() as u64, |s, b| {
            s.wrapping_mul(31).wrapping_add(b as u64)
        });
        let interval = std::time::Duration::from_millis(5_000 + salt % 2_001);
        if let Err(e) = std::thread::Builder::new()
            .name("aih-path-monitor".into())
            .spawn(move || loop {
                std::thread::sleep(interval);
                let Some(dial) = weak.upgrade() else { break };
                dial.monitor_tick();
            })
        {
            self.monitoring.store(false, Ordering::SeqCst);
            return Err(e.into());
        }
        Ok(())
    }

    fn monitor_tick(&self) {
        // Legacy discovery needs an authenticated location pin; route replicas
        // pin their signer through the routing ID. Share the recovery campaign.
        let Ok(recovery) = self.recovery.try_lock() else {
            return;
        };
        if self.location_key().is_none() && !crate::relay_directory::routes_enabled() {
            return;
        }
        let (origin, generation) = {
            let mut health = self.health.lock().unwrap();
            (health.preferred().map(str::to_string), health.attempt())
        };
        let Some(origin) = origin else {
            drop(recovery);
            self.recover("", generation);
            return;
        };
        let identity = self.creds.lock().unwrap().clone();
        self.monitor_probes
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let outcome =
            crate::relay_recovery::candidates(vec![origin.clone()], &identity.0, &identity.1);
        for failure in outcome.failures {
            self.diagnostic_failure(&identity, generation, failure);
        }
        // A probe for replaced credentials cannot alter the new identity's path.
        if *self.creds.lock().unwrap() != identity {
            return;
        }
        if let Some(proof) = outcome.winner {
            self.diagnostic_response(&identity, generation);
            if self.answered(&proof.origin, generation) {
                *self.key_cfg.lock().unwrap() = Some(proof.key_config);
                if let Err(e) = self.authenticated_headers_for(&proof.headers, &identity) {
                    debug!(%e, "path monitor credential update could not be persisted");
                }
            }
        } else {
            self.failed(&origin, generation);
            // A newer foreground success may have superseded this probe.
            let needs_recovery = self.current_relay().is_none();
            drop(recovery);
            if needs_recovery {
                self.recover(&origin, generation);
            }
        }
    }

    /// Count primary-path probes, for diagnostics and local failure fixtures.
    pub fn monitor_probes(&self) -> u64 {
        self.monitor_probes
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    fn now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn elapsed_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    /// Re-read discovery for long-running sessions, with local cooldown taking
    /// precedence over the saved last-good endpoint.
    fn order(&self) -> Vec<String> {
        if let Some(profile) = &self.profile {
            return crate::org_relay::origins(profile, &self.link).unwrap_or_default();
        }
        if crate::relay_directory::routes_enabled() {
            let id = self.creds.lock().unwrap().1.clone();
            let mut routes = crate::relay_route::cached(&id)
                .ok()
                .flatten()
                .map(|lease| lease.body.relays)
                .unwrap_or_default();
            // A link's relay is a preference only when the current signed
            // lease includes it. Never add a bootstrap-only origin as a route.
            routes.sort_by_key(|origin| origin != &self.link);
            return self.health.lock().unwrap().order(routes, self.elapsed_ms());
        }
        let discovered = crate::relay_seed::client_candidates(Some(&self.link));
        let hints = self.location_hints();
        self.health.lock().unwrap().order(
            hints
                .into_iter()
                .chain(discovered)
                .chain(self.bases.clone()),
            self.elapsed_ms(),
        )
    }

    /// Only an exhausted walk pays for discovery. Successful requests never
    /// wait on seed hosting, and each candidate is tried at most once.
    fn recovery_order(&self) -> impl Iterator<Item = String> + '_ {
        let mut pending = self.order().into_iter();
        let mut tried = std::collections::HashSet::new();
        let mut refreshed = false;
        std::iter::from_fn(move || loop {
            for base in pending.by_ref() {
                if tried.insert(base.clone()) {
                    return Some(base);
                }
            }
            if refreshed || !self.public_seed_recovery() {
                return None;
            }
            refreshed = true;
            if self.seed_fetch_due() {
                crate::relay_seed::refresh_channels_blocking();
            }
            // The cooldown limits downloads, not attempts through seeds we
            // already have, even when stale membership fills the normal walk.
            pending = self.seed_order().into_iter();
        })
    }

    fn public_seed_recovery(&self) -> bool {
        self.profile.is_none()
            && !crate::relay_seed::loopback(&self.link)
            && matches!(aih_swarm::selected(), Ok(None))
    }

    fn seed_fetch_due(&self) -> bool {
        if !self.public_seed_recovery() {
            return false;
        }
        let mut attempt = self.seed_attempt.lock().unwrap();
        if attempt.is_some_and(|at| at.elapsed() < std::time::Duration::from_secs(30)) {
            return false;
        }
        *attempt = Some(std::time::Instant::now());
        true
    }

    fn seed_order(&self) -> Vec<String> {
        if self.profile.is_some() {
            return self.order();
        }
        let mut candidates = crate::relay_seed::client_seed_candidates(&self.link);
        candidates.extend(self.order());
        let mut seen = std::collections::HashSet::new();
        candidates
            .into_iter()
            .filter(|u| seen.insert(u.clone()))
            .collect()
    }

    fn with_location<T>(
        &self,
        f: impl FnOnce(&mut crate::relay_location::Cache) -> T,
    ) -> Option<T> {
        if self.profile.is_some() {
            return None;
        }
        let id = self.creds.lock().unwrap().1.clone();
        let mut location = self.location.lock().unwrap();
        if location.as_ref().is_none_or(|c| c.herd != id) {
            *location = crate::relay_location::Cache::load(&id).ok();
        }
        location.as_mut().map(f)
    }

    fn location_hints(&self) -> Vec<String> {
        self.with_location(|c| c.hints())
            .unwrap_or_default()
            .into_iter()
            .filter(|url| {
                match aih_swarm::selected() {
                    Ok(Some(swarm)) => swarm.endpoint(url).is_ok(),
                    Err(_) => false,
                    Ok(None) => {
                        // A legacy loopback test link remains confined to loopback.
                        let local = aih_swarm::bootstrap::endpoint(&self.link, true).is_ok();
                        aih_swarm::bootstrap::endpoint(url, local).is_ok()
                    }
                }
            })
            .collect()
    }

    #[cfg(test)]
    fn authenticated_headers(&self, headers: &[(String, String)]) -> Result<()> {
        let identity = self.creds.lock().unwrap().clone();
        self.authenticated_headers_for(headers, &identity)
    }
    fn authenticated_headers_for(
        &self,
        headers: &[(String, String)],
        identity: &(Vec<u8>, String),
    ) -> Result<()> {
        if let Some((_, directive)) = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(REKEY_HEADER))
        {
            // A storage failure must not hide a successful mutation and invite
            // retry. Keep using the last durable key and defer the handoff.
            if let Err(e) = self.rekey_from(directive, identity) {
                debug!(%e, "credential handoff deferred");
            }
        }
        if let Some((_, encoded)) = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(crate::ohttp::LOCATION_HEADER))
        {
            if encoded.len() <= aih_swarm::location::MAX_BYTES * 2 {
                if let Some(blob) = aih_ohttp::unhex(encoded) {
                    if let Some(Err(e)) =
                        self.with_location(|c| c.learn_authenticated(blob, Self::now()))
                    {
                        debug!(%e, "ignoring unusable authenticated location");
                    }
                }
            }
        }
        Ok(())
    }

    fn refresh_location(&self) -> bool {
        if self.profile.is_some() {
            return false;
        }
        if crate::relay_directory::routes_enabled() {
            let id = self.creds.lock().unwrap().1.clone();
            return crate::relay_recovery::run(crate::relay_route::refresh(&id, &self.order()))
                .is_some_and(|r| r.is_ok());
        }
        let Some(Some(key)) = self.with_location(|c| c.pin.as_ref().map(|p| p.key.clone())) else {
            return false;
        };
        if crate::relay_directory::enabled() {
            let Some(Some(blob)) =
                crate::relay_recovery::run(crate::relay_directory::lookup(&key, &self.order()))
            else {
                return false;
            };
            return self
                .with_location(|c| c.update_from_directory(blob, Self::now()))
                .is_some_and(|r| r == Ok(true));
        }
        for origin in self.order().into_iter().take(3) {
            let Some(blob) = crate::relay_recovery::location(&origin, &key) else {
                continue;
            };
            if self
                .with_location(|c| c.update_from_directory(blob, Self::now()))
                .is_some_and(|r| r == Ok(true))
            {
                return true;
            }
        }
        false
    }

    /// Verified metadata diagnostics; this never claims these routes are live.
    pub fn location_routes(&self) -> Vec<String> {
        self.location_hints()
    }

    pub fn location_key(&self) -> Option<String> {
        self.with_location(|c| c.pin.as_ref().map(|p| p.key.clone()))
            .flatten()
    }

    /// Shared by requests and streams using this Dial. Waiters reuse the
    /// leader's result; no recovery lock is held by normal network requests.
    fn recover(&self, failed: &str, failed_generation: u64) -> Option<String> {
        if self.profile.is_some() {
            return None;
        }
        let mut recovery = self.recovery.lock().unwrap();
        if let Some(route) = self.current_relay().filter(|r| {
            r != failed && crate::relay_route::check(&self.creds.lock().unwrap().1, r).is_ok()
        }) {
            return Some(route);
        }
        if recovery.route.is_none()
            && (failed_generation <= recovery.generation
                || recovery
                    .finished
                    .is_some_and(|t| t.elapsed() < std::time::Duration::from_secs(1)))
        {
            return recovery.route.clone();
        }
        recovery.campaigns += 1;
        let generation = self.health.lock().unwrap().attempt();
        let identity = self.creds.lock().unwrap().clone();
        let mut tried = std::collections::HashSet::from([failed.to_string()]);
        let mut winner = None;
        for round in 0..3 {
            if round == 1 {
                self.refresh_location();
            }
            if round == 2 {
                if !crate::relay_recovery::run(crate::relay_seed::repair(
                    &self.link,
                    &crate::relay_seed::Mode::Seed,
                ))
                .unwrap_or(false)
                {
                    break;
                }
                self.refresh_location();
            }
            let candidates: Vec<_> = self
                .order()
                .into_iter()
                .filter(|u| !tried.contains(u))
                .take(2)
                .collect();
            if candidates.is_empty() {
                continue;
            }
            tried.extend(candidates.iter().cloned());
            let outcome = crate::relay_recovery::candidates(candidates, &identity.0, &identity.1);
            for failure in outcome.failures {
                self.diagnostic_failure(&identity, generation, failure);
            }
            for origin in outcome.failed {
                self.failed(&origin, generation);
            }
            if outcome.winner.is_some() {
                winner = outcome.winner;
                break;
            }
        }
        let mut route = None;
        if let Some(proof) = winner {
            self.diagnostic_response(&identity, generation);
            // Do not install a proof for credentials replaced during discovery.
            if *self.creds.lock().unwrap() == identity && self.answered(&proof.origin, generation) {
                *self.key_cfg.lock().unwrap() = Some(proof.key_config);
                if let Err(e) = self.authenticated_headers_for(&proof.headers, &identity) {
                    debug!(%e, "recovery credential update could not be persisted");
                }
                route = Some(proof.origin);
            }
        }
        recovery.generation = generation;
        recovery.finished = Some(std::time::Instant::now());
        recovery.route = route.clone();
        route
    }

    /// Diagnostics for the local concurrency/failure suite.
    pub fn recovery_campaigns(&self) -> u64 {
        self.recovery.lock().unwrap().campaigns
    }

    fn failed(&self, base: &str, generation: u64) {
        let mut health = self.health.lock().unwrap();
        let old = health.preferred().map(str::to_string);
        health.failed(base, self.elapsed_ms(), generation);
        if health.preferred() != old.as_deref() {
            self.route_change.send_modify(|v| *v = v.wrapping_add(1));
        }
    }

    /// Only authenticated herd responses promote the route, never an outer
    /// relay status or a cached rendezvous record.
    fn answered(&self, base: &str, generation: u64) -> bool {
        let mut health = self.health.lock().unwrap();
        let old = health.preferred().map(str::to_string);
        if !health.succeeded(base, self.elapsed_ms(), generation) {
            return false;
        }
        if health.preferred() != old.as_deref() {
            self.route_change.send_modify(|v| *v = v.wrapping_add(1));
        }
        // Keep preference and its persisted hint in the same generation order.
        if self.profile.is_some() {
            return true;
        }
        crate::relay_seed::mark_client_good(base);
        drop(health);
        if !self
            .refreshed
            .swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            let via = base.to_string();
            std::thread::spawn(move || {
                crate::relay_seed::refresh_blocking(&via, &crate::relay_seed::Mode::Seed)
            });
        }
        true
    }

    async fn exchange(
        &self,
        origin: &str,
        method: &str,
        path: &str,
        body: Vec<u8>,
        progress: progress::Progress,
    ) -> Result<crate::client::RelayExchange> {
        if let Some(profile) = &self.profile {
            return crate::client::private_exchange(profile, origin, method, path, body, progress)
                .await;
        }
        crate::client::relay_exchange_progress(
            &crate::client::Target::parse(origin),
            method,
            path,
            body,
            progress,
        )
        .await
    }

    fn exhausted(&self, last: Option<String>) -> AppError {
        err(format!(
            "no relay reached this herd — tried {}{}",
            self.order().join(", "),
            last.map(|l| format!("; last: {l}")).unwrap_or_default()
        ))
    }

    fn record(&self, id: &str) -> Result<Vec<u8>> {
        let previous = self.key_cfg.lock().unwrap().clone();
        let route_ready = !crate::relay_directory::routes_enabled()
            || crate::relay_route::cached(id)
                .map_err(err)?
                .is_some_and(|lease| !lease.body.relays.is_empty());
        if route_ready {
            if let Some(k) = crate::relay_record::cached(id, previous, Self::now()).map_err(err)? {
                return Ok(k);
            }
        }
        let key = crate::relay_recovery::run(async {
            tokio::time::timeout(
                std::time::Duration::from_secs(20),
                self.encryption_record(id, 8),
            )
            .await
            .map_err(|_| err("encryption record discovery deadline exceeded"))?
        })
        .ok_or_else(|| err("record discovery worker unavailable"))??;
        *self.key_cfg.lock().unwrap() = Some(key.clone());
        Ok(key)
    }

    #[cfg(test)]
    fn rekey(&self, directive: &str) -> Result<()> {
        let identity = self.creds.lock().unwrap().clone();
        self.rekey_from(directive, &identity)
    }
    fn refresh_credentials(&self) -> Result<()> {
        let Some((domain, key)) = &self.store else {
            return Ok(());
        };
        let mut c = self.creds.lock().unwrap();
        let saved = CredentialStore::get(domain, key)?
            .ok_or_else(|| err("saved credential was removed"))?;
        let secret = aih_ohttp::unhex(&saved.secret)
            .filter(|v| v.len() == 32)
            .ok_or_else(|| err("invalid saved credential"))?;
        if saved.id != c.1 {
            return Err(err("saved herd changed; reconnect before sending"));
        }
        *c = (secret, saved.id);
        Ok(())
    }
    fn rekey_from(&self, directive: &str, expected: &(Vec<u8>, String)) -> Result<()> {
        if self.capability.is_some() {
            return Err(err("capability credentials cannot rotate"));
        }
        let (secret, id) = match directive.split_once(',') {
            Some((s, i)) => (s.trim(), i.trim()),
            None => (directive.trim(), ""),
        };
        let Some(k) = aih_ohttp::unhex(secret).filter(|k| k.len() == 32) else {
            return Err(err("invalid rekey directive"));
        };
        let mut c = self.creds.lock().unwrap();
        if &*c != expected {
            return Ok(());
        }
        let id = if id.is_empty() {
            c.1.clone()
        } else {
            id.to_string()
        };
        // Keep the old in-memory credential if durable persistence fails.
        if let Some((domain, key)) = &self.store {
            if !CredentialStore::replace(
                domain,
                key,
                &Credential {
                    id: c.1.clone(),
                    secret: aih_ohttp::hex(&c.0),
                },
                Credential {
                    id: id.clone(),
                    secret: secret.into(),
                },
            )? {
                return Ok(());
            }
        }
        *c = (k, id);
        self.diagnostics.lock().unwrap().reset();
        info!("relay: the herd rotated our credential");
        Ok(())
    }

    fn send_with_policy(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
        timeout: UnaryTimeout,
        max_body: usize,
    ) -> Result<(
        Vec<u8>,
        aih_ohttp::ClientCtx,
        String,
        u64,
        (Vec<u8>, String),
    )> {
        // Ciphertext has fixed AEAD overhead plus BHTTP headers. Bound it before
        // collection/decryption; bhttp also checks available bytes before allocation.
        let max_ciphertext = if self.capability.is_some() {
            1024 * 1024
        } else {
            max_body.saturating_add(128 * 1024)
        };
        // Requests arriving during recovery wait for the bounded campaign
        // before selecting a route. In-flight requests retain their envelope.
        drop(self.recovery.lock().unwrap());
        let mut recovered = false;
        let mut retried = false;
        // Route changes and credential refresh must not replenish an active
        // transfer's finite allowance. Discovery before the first attempt has
        // its existing independent deadlines.
        let mut transfer_started = None;
        'seal: loop {
            self.refresh_credentials()?;
            let (secret, id) = self.creds.lock().unwrap().clone();
            let identity = (secret.clone(), id.clone());
            let keys = self.encryption_keys(&secret);
            let key_cfg = self.record(&id)?;
            let known_location = self
                .with_location(|c| {
                    c.pin.as_ref().map(|p| {
                        format!(
                            "{}:{}",
                            p.key,
                            u64::from_be_bytes(p.blob[96..104].try_into().unwrap())
                        )
                    })
                })
                .flatten();
            let mut inner_headers: Vec<_> = headers
                .iter()
                .copied()
                .filter(|(name, _)| !name.eq_ignore_ascii_case("aih-rekey-ack"))
                .collect();
            if self.store.is_some() {
                inner_headers.push(("aih-rekey-ack", "durable-v1"));
            }
            if let Some(version) = &known_location {
                inner_headers.push((crate::ohttp::LOCATION_VERSION_HEADER, version.as_str()));
            }
            let req = client_request(&keys, &key_cfg, method, path, &inner_headers, body)
                .map_err(|e| err(format!("seal: {e:?}")))?;
            // Include packet overshoot, inner headers and encryption overhead,
            // rather than deriving timing from the batching target.
            let transfer_policy = progress::TransferPolicy::for_request_size(req.blob.len());
            let mut last = None;
            let mut pending: std::collections::VecDeque<_> = self.order().into();
            let mut visited = std::collections::HashSet::new();
            let mut refreshed_location = false;
            let mut refreshed_seeds = false;
            'relay: loop {
                if matches!(timeout, UnaryTimeout::Transfer)
                    && transfer_started.is_some_and(|started: tokio::time::Instant| {
                        started.elapsed() >= transfer_policy.max_elapsed
                    })
                {
                    return Err(err(progress::TimeoutKind::SizeBudget.to_string()));
                }
                let base = match pending.pop_front() {
                    Some(base) => base,
                    None if !refreshed_location => {
                        refreshed_location = true;
                        if self.refresh_location() {
                            pending
                                .extend(self.order().into_iter().filter(|u| !visited.contains(u)));
                        }
                        continue;
                    }
                    None if !refreshed_seeds => {
                        refreshed_seeds = true;
                        pending.extend(self.recovery_order().filter(|u| !visited.contains(u)));
                        continue;
                    }
                    None => break,
                };
                visited.insert(base.clone());
                let generation = self.health.lock().unwrap().attempt();
                let mut url = format!("{base}/v1/q/{id}");
                let mut hops = 0;
                loop {
                    if matches!(timeout, UnaryTimeout::Transfer)
                        && transfer_started.is_some_and(|started: tokio::time::Instant| {
                            started.elapsed() >= transfer_policy.max_elapsed
                        })
                    {
                        return Err(err(progress::TimeoutKind::SizeBudget.to_string()));
                    }
                    let served = url.strip_suffix(&format!("/v1/q/{id}")).unwrap_or(&base);
                    if let Err(error) = if self.profile.is_some() {
                        Ok(())
                    } else {
                        crate::relay_admission::check_blocking(
                            served,
                            aih_swarm::admission::Role::Relay,
                        )
                        .map(|_| ())
                    } {
                        self.diagnostic_failure(
                            &identity,
                            generation,
                            diagnostics::Failure::new(
                                served,
                                diagnostics::Stage::Discovery,
                                None,
                                &error,
                            ),
                        );
                        self.failed(served, generation);
                        self.failed(&base, generation);
                        last = Some(format!("{served}: {error}"));
                        if !recovered && self.location_key().is_some() {
                            recovered = true;
                            refreshed_location = true;
                            pending.clear();
                            match self.recover(&base, generation) {
                                Some(route) => pending.push_back(route),
                                None => return Err(self.exhausted(last)),
                            }
                        }
                        continue 'relay;
                    }
                    if let Err(error) = crate::relay_route::check(&id, served) {
                        self.diagnostic_failure(
                            &identity,
                            generation,
                            diagnostics::Failure::new(
                                served,
                                diagnostics::Stage::Discovery,
                                None,
                                &error,
                            ),
                        );
                        last = Some(error);
                        continue 'relay;
                    }
                    let mut received_head = false;
                    let transfer_start =
                        *transfer_started.get_or_insert_with(tokio::time::Instant::now);
                    let mut size_budget_exhausted = false;
                    let r = crate::relay_recovery::run(async {
                        let progress = progress::Progress::default();
                        let request_path = format!("/v1/q/{id}");
                        let request = self.exchange(
                            served,
                            "POST",
                            &request_path,
                            req.blob.clone(),
                            progress.clone(),
                        );
                        let exchange = async {
                            use http_body_util::BodyExt;
                            let mut exchange = request.await?;
                            received_head = true;
                            let status = exchange.response.status().as_u16();
                            let location = exchange
                                .response
                                .headers()
                                .get("location")
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_owned);
                            let mut body = Vec::new();
                            while let Some(frame) = exchange.response.body_mut().frame().await {
                                let frame = frame?;
                                if let Ok(data) = frame.into_data() {
                                    progress.record_read(data.len());
                                    if body.len().saturating_add(data.len()) > max_ciphertext {
                                        return Err(err("relay response exceeds byte limit"));
                                    }
                                    body.extend_from_slice(&data);
                                }
                            }
                            Ok::<_, AppError>((status, location, body))
                        };
                        match timeout {
                            UnaryTimeout::Fixed(budget) => tokio::time::timeout(budget, exchange)
                                .await
                                .map_err(|_| err("relay request timed out"))?,
                            UnaryTimeout::Transfer => match transfer_policy
                                .run(&progress, transfer_start, exchange)
                                .await
                            {
                                Ok(result) => result,
                                Err(kind) => {
                                    size_budget_exhausted =
                                        kind == progress::TimeoutKind::SizeBudget;
                                    Err(err(kind.to_string()))
                                }
                            },
                        }
                    })
                    .ok_or_else(|| err("relay HTTP worker unavailable"))?;
                    if size_budget_exhausted {
                        // Expired caller budget is not evidence that another
                        // relay failed. Do not probe, retry, or poison routes
                        // which this request never reached.
                        return Err(err(progress::TimeoutKind::SizeBudget.to_string()));
                    }
                    if received_head && r.is_err() {
                        self.diagnostic_failure(
                            &identity,
                            generation,
                            diagnostics::Failure::new(
                                served,
                                diagnostics::Stage::Response,
                                None,
                                r.as_ref().err().unwrap(),
                            ),
                        );
                        self.failed(served, generation);
                        // The relay answered: a truncated body must not replay
                        // an operation that the herd may already have executed.
                        return Err(r.err().unwrap());
                    }
                    match r {
                        // §3: a 404 with a hint — the holder is one hop away.
                        Ok((307, _, _)) if self.profile.is_some() => {
                            return Err(err("private relay redirected the request"))
                        }
                        Ok((307, location, _)) => {
                            hops += 1;
                            if hops > 3 {
                                last = Some(format!("{base}: redirect loop"));
                                continue 'relay;
                            }
                            url = location.ok_or_else(|| err("307 without location"))?;
                            if let Ok(Some(swarm)) = aih_swarm::selected() {
                                // A redirect cannot escape a selected local swarm.
                                let origin = url
                                    .strip_suffix(&format!("/v1/q/{id}"))
                                    .ok_or_else(|| err("invalid relay redirect path"))?;
                                swarm.endpoint(origin).map_err(err)?;
                            }
                        }
                        Ok((200..=299, _, body)) => {
                            return Ok((body, req.ctx, served.to_string(), generation, identity));
                        }
                        // A bare 400 is the gateway saying the record we sealed to is
                        // stale (§11.6); one refetch, then it is what it says.
                        Ok((400, _, _)) if !retried && method == "GET" => {
                            *self.key_cfg.lock().unwrap() = None;
                            retried = true;
                            continue 'seal;
                        }
                        result @ (Err(_) | Ok((404 | 502 | 503 | 504, _, _))) => {
                            self.diagnostic_failure(
                                &identity,
                                generation,
                                diagnostics::Failure::new(
                                    served,
                                    diagnostics::Stage::Relay,
                                    result.as_ref().ok().map(|r| r.0),
                                    match &result {
                                        Err(e) => e.to_string(),
                                        Ok((s, _, _)) => format!("relay answered {s}"),
                                    },
                                ),
                            );
                            let e = match result {
                                Err(e) => e.to_string(),
                                Ok((status, _, _)) => format!("relay answered {status}"),
                            };
                            self.failed(&base, generation);
                            if let Some(served) = url.strip_suffix(&format!("/v1/q/{id}")) {
                                if served != base {
                                    self.failed(served, generation);
                                }
                            }
                            debug!(%base, %e, "relay: wrong relay; walking on");
                            last = Some(format!("{base}: {e}"));
                            if !recovered && self.location_key().is_some() {
                                recovered = true;
                                refreshed_location = true;
                                pending.clear();
                                match self.recover(&base, generation) {
                                    Some(route) => pending.push_back(route),
                                    None => return Err(self.exhausted(last)),
                                }
                            }
                            continue 'relay;
                        }
                        Ok((code, _, body)) => {
                            self.diagnostic_failure(
                                &identity,
                                generation,
                                diagnostics::Failure::new(
                                    served,
                                    diagnostics::Stage::Relay,
                                    Some(code),
                                    format!("relay answered {code}"),
                                ),
                            );
                            return Err(err(format!(
                                "relay answered {code} for {path}: {}",
                                String::from_utf8_lossy(&body).trim()
                            )));
                        }
                    }
                }
            }
            return Err(self.exhausted(last));
        }
    }

    /// A unary request, opened: the status and the body. `aih-rekey` on the
    /// answer is applied first.
    pub fn post(
        &self,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<(u16, Vec<u8>)> {
        self.post_timeout(path, headers, body, POST_TIMEOUT)
    }

    /// Full authenticated unary response for native clients. Credential and
    /// location metadata is committed before returning application data.
    pub fn response(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
        timeout: std::time::Duration,
    ) -> Result<aih_ohttp::client::ClientResponse> {
        self.response_bounded(method, path, headers, body, timeout, 32 * 1024 * 1024)
    }

    pub fn response_bounded(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
        timeout: std::time::Duration,
        max_body: usize,
    ) -> Result<aih_ohttp::client::ClientResponse> {
        self.response_with_policy(
            method,
            path,
            headers,
            body,
            UnaryTimeout::Fixed(timeout),
            max_body,
        )
    }

    fn response_with_policy(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
        timeout: UnaryTimeout,
        max_body: usize,
    ) -> Result<aih_ohttp::client::ClientResponse> {
        if self.local.is_some() {
            return Err(err("full relay responses require a remote connection"));
        }
        let (resp, ctx, served, generation, identity) =
            self.send_with_policy(method, path, headers, body, timeout, max_body)?;
        let opened = client_response(&ctx, &resp).map_err(|e| {
            self.diagnostic_failure(
                &identity,
                generation,
                diagnostics::Failure::new(
                    &served,
                    diagnostics::Stage::Response,
                    None,
                    format!("open: {e:?}"),
                ),
            );
            self.failed(&served, generation);
            err(format!("open: {e:?}"))
        })?;
        self.diagnostic_response(&identity, generation);
        if self.answered(&served, generation) {
            self.authenticated_headers_for(&opened.headers, &identity)?;
        }
        if opened.body.len() > max_body {
            return Err(err("herd response exceeds byte limit"));
        }
        Ok(opened)
    }

    /// Retry-safe stream input: detect transport stalls while allowing the
    /// actual request size to determine its bounded transfer allowance.
    pub(crate) fn post_transfer(
        &self,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<(u16, Vec<u8>)> {
        if let Some(local) = &self.local {
            let content_type = headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                .map_or("application/octet-stream", |(_, value)| *value);
            return local.post_transfer(path, content_type, body);
        }
        let response = self.response_with_policy(
            "POST",
            path,
            headers,
            body,
            UnaryTimeout::Transfer,
            32 * 1024 * 1024,
        )?;
        Ok((response.status, response.body))
    }

    pub(crate) fn post_timeout(
        &self,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
        timeout: std::time::Duration,
    ) -> Result<(u16, Vec<u8>)> {
        if let Some(l) = &self.local {
            let content_type = headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                .map_or("application/octet-stream", |(_, v)| *v);
            return l.post(path, content_type, body, timeout);
        }
        let opened = self.response("POST", path, headers, body, timeout)?;
        Ok((opened.status, opened.body))
    }

    pub fn get(&self, path: &str) -> Result<(u16, Vec<u8>)> {
        if let Some(l) = &self.local {
            return l.get(path);
        }
        let opened = self.response("GET", path, &[], &[], POST_TIMEOUT)?;
        Ok((opened.status, opened.body))
    }

    /// The credential in use now — after any rekey — as hex, with its routing id.
    pub fn current(&self) -> (String, String) {
        let c = self.creds.lock().unwrap();
        (aih_ohttp::hex(&c.0), c.1.clone())
    }

    /// A chunked GET: calls `on_frame` for every body frame as it arrives.
    /// Returns the head status once known; Err if the stream was cut.
    pub fn stream(&self, path: &str, on_frame: impl FnMut(Vec<u8>) + Send) -> Result<u16> {
        self.stream_on_ready(path, on_frame, || {})
    }

    pub fn stream_until(
        &self,
        path: &str,
        mut on_frame: impl FnMut(Vec<u8>) + Send,
        stop: &tokio::sync::Notify,
    ) -> Result<u16> {
        if let Some(l) = &self.local {
            return l.runtime().block_on(async {
                tokio::select! {
                    status = crate::client::stream_frames(&l.target, path, &mut on_frame) => status,
                    _ = stop.notified() => Ok(0),
                }
            });
        }
        crate::relay_recovery::run(async {
            let mut on_ready = || {};
            tokio::select! {
                status = self.stream_remote_on_ready(path, &mut on_frame, &mut on_ready) => status,
                _ = stop.notified() => Ok(0),
            }
        })
        .unwrap_or_else(|| Err(err("stream runtime unavailable")))
    }

    /// Server-sent events from `path` until `on_event` returns false (true) or
    /// `timeout` passes (false).
    pub fn events(
        &self,
        path: &str,
        timeout: std::time::Duration,
        mut on_event: impl FnMut(&str, &str) -> bool + Send,
    ) -> Result<bool> {
        let stop = Arc::new(tokio::sync::Notify::new());
        let timer = Arc::clone(&stop);
        std::thread::spawn(move || {
            std::thread::sleep(timeout);
            timer.notify_one();
        });
        let mut decoder = crate::client::SseDecoder::default();
        let mut outcome = None;
        let status = self.stream_until(
            path,
            |frame| {
                if outcome.is_none() {
                    match decoder.push(&frame, &mut on_event) {
                        Ok(true) => return,
                        Ok(false) => outcome = Some(Ok(())),
                        Err(error) => outcome = Some(Err(error)),
                    }
                    stop.notify_one();
                }
            },
            &stop,
        )?;
        match (outcome, status) {
            (Some(done), _) => done.map(|()| true),
            (None, 0) => Ok(false),
            (None, 200) => Err(err(format!("{path} ended before an answer"))),
            (None, status) => Err(err(format!("GET {path}: HTTP {status}"))),
        }
    }

    pub(crate) fn stream_on_ready(
        &self,
        path: &str,
        mut on_frame: impl FnMut(Vec<u8>) + Send,
        mut on_ready: impl FnMut() + Send,
    ) -> Result<u16> {
        if let Some(l) = &self.local {
            return l.stream(path, &mut on_frame, &mut on_ready);
        }
        crate::relay_recovery::run(self.stream_remote_on_ready(path, &mut on_frame, &mut on_ready))
            .unwrap_or_else(|| Err(err("stream runtime unavailable")))
    }
}

#[cfg(all(test, feature = "gateway"))]
mod tests;
