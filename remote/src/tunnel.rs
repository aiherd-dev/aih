//! Reach this herd from a public URL, without opening a port.
//!
//! `aih serve --proxy wss://…` dials out to an `aih-proxy`, then runs hyper's
//! HTTP/2 *server* down the connection it just opened — so a relay with a real
//! address ends up holding a client pointed back at a laptop that has none.
//! Browsers hit the relay; their requests arrive here as ordinary axum calls.
//!
//! The relay is not trusted and knows the tunnel credential. Its router exposes
//! only POST /ohttp; device/capability authentication happens inside decryption.
//! Application routes are dispatched internally and never mounted on the tunnel.

use std::collections::HashMap;
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, Mutex as StdMutex};
use std::time::{Duration, Instant};

use axum::http::header::AUTHORIZATION;
use axum::Router;
use futures_util::{SinkExt, StreamExt};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::service::TowerToHyperService;
use serde::{Deserialize, Serialize};
use tokio::sync::{watch, Mutex};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message;
use tracing::{debug, info, warn};
use typeshare::typeshare;

use crate::error::{AppError, Result};

/// Set once by server startup, before restoring or starting any relay tasks.
static SCRATCH_HERD: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn set_herd_mode(socket: &str) -> Result<()> {
    let detected = scratch_mode(
        socket,
        &crate::web::default_socket_path(),
        std::env::var_os("AIHERD_PROXY_CONFIG").is_some(),
    );
    let mode = match std::env::var("AIHERD_HERD_TYPE") {
        Ok(value) => match value.as_str() {
            "scratch" => true,
            "real" => false,
            _ => {
                return Err(AppError::Client(
                    "AIHERD_HERD_TYPE must be scratch or real".into(),
                ))
            }
        },
        Err(std::env::VarError::NotPresent) => detected,
        Err(_) => return Err(AppError::Client("invalid AIHERD_HERD_TYPE".into())),
    };
    SCRATCH_HERD.store(mode, std::sync::atomic::Ordering::Relaxed);
    Ok(())
}

fn scratch_mode(socket: &str, default_socket: &str, isolated_config: bool) -> bool {
    socket != default_socket || isolated_config
}

pub(crate) fn scratch_marker() -> Option<&'static str> {
    SCRATCH_HERD
        .load(std::sync::atomic::Ordering::Relaxed)
        .then_some("scratch")
}

/// Relay control-plane credential header. Never authorizes herd API access.

/// The relay's contract version, which it stamps on every response it answers
/// itself. Must match `API_HEADER` in the proxy crate.
const API_HEADER: &str = "x-aih-relay-api";

/// The relay contracts this build speaks, inclusive. Outside it the herd will
/// not hold a tunnel: the number moves only when the contract breaks, so a
/// relay too new is as unusable as one too old, and the herd is the only end
/// that can tell — the relay itself enforces nothing.
///
/// Widening, then bumping, is how a break ships without a flag day. A release
/// that accepts `1..=2` talks to relays either side of the change; once every
/// relay serves 2 the next release narrows to `2..=2`, and a herd still on
/// `1..=1` is told to upgrade instead of failing at whatever broke.
const MIN_RELAY_API: u32 = 1;
const MAX_RELAY_API: u32 = 2;

/// How long one WebSocket dial may take, all of it: DNS, TCP, TLS, upgrade.
/// A laptop's dark wake leaves a dial that neither connects nor fails — the
/// socket is up and the upgrade is never answered, and hyper's keepalives only
/// guard a tunnel that already came up. [`run`] dials serially, so without this
/// one such dial defeats every retry after it: the loop that retries forever
/// sits on attempt one until something restarts the whole relay serve.
const DIAL_TIMEOUT: Duration = Duration::from_secs(20);

const BACKOFF_MIN: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(30);
/// A tunnel that lasted this long counts as healthy, so a later drop starts
/// its backoff from scratch rather than from wherever the last one ended.
const HEALTHY: Duration = Duration::from_secs(30);

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ProxyConfig {
    /// `ws://` or `wss://` base of the relay.
    pub url: String,
    /// 32 random bytes, hex. Proves identity to the relay in both directions:
    /// this server presents it to claim the tunnel, browsers present it to be
    /// routed down it.
    pub secret: String,
    /// A specific relay to dial instead of the seed list. Kept when switched
    /// off, so toggling the debug section back on does not mean retyping it.
    #[serde(default)]
    pub debug_url: Option<String>,
    #[serde(default)]
    pub debug_enabled: bool,
}

impl ProxyConfig {
    /// The URL behind the QR code — what a phone actually opens.
    ///
    /// It points at the code origin, never at the relay. The relay used to
    /// answer `/j/<secret>` with a cookie and then serve the dashboard down
    /// the tunnel, which handed whoever ran the relay the right to choose the
    /// JavaScript — and code chosen by the middle reads everything the
    /// encryption was protecting (§11.8). The key rides the fragment, so it
    /// reaches neither host in a request.
    ///
    /// `code` is a short-lived secret minted for the pane, **not** this
    /// config's tunnel credential. It used to be the tunnel credential, which
    /// is what made a photograph of the pane full access forever; a QR-sourced
    /// secret can now only ask to pair, and one approval retires it.
    pub fn join_url(&self, code: &str) -> String {
        use crate::access_link::{pct, relay_host, web_base};
        if let Ok(Some(swarm)) = aih_swarm::selected() {
            if swarm.pinned() {
                return format!(
                    "aih+relay://{}?s={}&g={}",
                    relay_host(&self.url),
                    pct(code),
                    swarm.id
                );
            }
        }
        format!(
            "{}/#s={}&p={}",
            web_base().trim_end_matches('/'),
            pct(code),
            pct(relay_host(&self.url))
        )
    }

    fn tunnel_url(&self) -> String {
        format!("{}/tunnel", self.url.trim_end_matches('/'))
    }
}

pub use crate::client::SECRET_HEADER;

pub use crate::relay_seed::base_config_path;

/// The debug override as stored, whether or not it is switched on.
fn swarm_config_path() -> Option<PathBuf> {
    match aih_swarm::selected() {
        Ok(Some(swarm)) => {
            Some(base_config_path().with_file_name(format!("proxy-swarm-{}.json", swarm.id)))
        }
        Err(_) => Some(base_config_path().with_file_name("proxy-invalid-swarm.json")),
        Ok(None) => None,
    }
}

fn settings() -> Option<ProxyConfig> {
    read_at(&swarm_config_path().unwrap_or_else(base_config_path))
}

/// The config this herd is actually running out of: `proxy.json` normally, and
/// `proxy-debug-<host>-<port>.json` while the override points somewhere.
///
/// A debug session is a whole separate file — its own relay-in-use, its own
/// identity lock, its own saved relay list — because the two would otherwise
/// share one: both herds' `on_up` would take turns writing the relay they
/// landed on into the same `url`, so the real walk would inherit a debug
/// relay's address as its best hint and the debug switch itself would be
/// clobbered by whichever herd published last. The credential is copied across
/// rather than minted, so a debug session is the same herd to every paired
/// client — only the relay it is reachable through changes.
pub fn config_path() -> PathBuf {
    if let Some(path) = swarm_config_path() {
        return path;
    }
    let base = base_config_path();
    let cfg = settings();
    let Some(u) = debug_relay(cfg.as_ref()) else {
        return base;
    };
    let stem = base
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("proxy")
        .to_string();
    base.with_file_name(format!("{stem}-debug-{}.json", relay_slug(u)))
}

fn read_at(path: &std::path::Path) -> Option<ProxyConfig> {
    crate::private_record::json_optional(path, crate::private_record::CONFIG_LIMIT)
        .unwrap_or_else(|error| {
            tracing::warn!(path = %path.display(), %error, "cannot load private relay configuration");
            None
        })
}

pub fn validate_startup_records() -> std::io::Result<()> {
    let base = base_config_path();
    let _: Option<ProxyConfig> =
        crate::private_record::json_optional(&base, crate::private_record::CONFIG_LIMIT)?;
    let effective = config_path();
    if effective != base {
        let _: Option<ProxyConfig> =
            crate::private_record::json_optional(&effective, crate::private_record::CONFIG_LIMIT)?;
    }
    Ok(())
}

/// Read the config this herd runs out of. `None` when it has never published.
pub fn load() -> Option<ProxyConfig> {
    read_at(&config_path())
}

/// Load the config, minting a secret on first use. The secret outlives a
/// change of relay, so moving proxies doesn't invalidate saved QR codes — and
/// a first debug session inherits it from `proxy.json` rather than minting,
/// which is what keeps paired clients pointing at the same herd.
pub fn load_or_create(url: &str) -> Result<ProxyConfig> {
    validate_startup_records()?;
    let stored = load();
    let secret = match stored.as_ref().map(|c| c.secret.clone()) {
        Some(s) => s,
        None => match settings().map(|c| c.secret) {
            Some(s) => s,
            None => {
                // A new credential is a new canonical routing id, and every
                // paired client is stranded on the old one with no way to be
                // told. Silent, this reads as the relay being broken for hours.
                tracing::warn!(path = %config_path().display(), "no tunnel credential — minting one; every paired client must pair again");
                new_secret()?
            }
        },
    };
    let cfg = ProxyConfig {
        url: url.to_string(),
        secret,
        // Only ever read off the base file, but carried so a debug config is a
        // complete one and says on its face what it is.
        debug_url: stored.as_ref().and_then(|c| c.debug_url.clone()),
        debug_enabled: stored.is_some_and(|c| c.debug_enabled),
    };
    save(&cfg)?;
    Ok(cfg)
}

/// Which relays this herd may dial, best first (docs/remote-protocol.md §12.2).
///
/// `explicit` is a relay named outright — `--proxy`, a test rig, the API's
/// escape hatch. It is one candidate and **no walk**: letting it fall through
/// to the seed list is exactly how a rig ends up dialling a production relay.
pub fn resolve(explicit: Option<&str>) -> Vec<String> {
    match aih_swarm::selected() {
        Err(_) => return vec![],
        Ok(Some(swarm)) => {
            if let Some(url) = explicit {
                return swarm
                    .endpoint(url)
                    .ok()
                    .into_iter()
                    .map(|s| s.replacen("http", "ws", 1))
                    .collect();
            }
            let cfg = settings();
            return crate::relay_seed::candidates(
                cfg.as_ref().map(|c| c.url.as_str()),
                &crate::relay_seed::Mode::Seed,
            );
        }
        Ok(None) => {}
    }
    if let Some(u) = explicit.filter(|u| !u.is_empty()) {
        return vec![u.to_string()];
    }
    let cfg = settings();
    if let Some(u) = debug_relay(cfg.as_ref()) {
        // The debug section names one server on purpose; walking off it would
        // hide the very failure it was opened to look at.
        return vec![u.to_string()];
    }
    // The relay in `proxy.json` is where the last tunnel landed, which is the
    // best hint the seed walk can have — *unless* it landed there because the
    // debug switch pointed it there. A relay reached only because it was typed
    // in is no evidence about the mesh, and leaving it at the head of the walk
    // is the third way "switch the debug section off" could quietly do nothing.
    // `proxy.json`'s own url — never a debug session's, which now lives in its
    // own file and so cannot get in here at all.
    let last_good = cfg.as_ref().map(|c| c.url.as_str());
    crate::relay_seed::candidates(last_good, &crate::relay_seed::Mode::Seed)
}

/// The debug override, if it is switched on and names something.
fn debug_relay(cfg: Option<&ProxyConfig>) -> Option<&str> {
    cfg.filter(|c| c.debug_enabled)
        .and_then(|c| c.debug_url.as_deref())
        .filter(|u| !u.is_empty())
}

/// Which saved relay list this herd is reading and writing right now. Debug
/// sessions keep their own, so a relay reached only because the override
/// pointed there never ends up in the list the real walk trusts.
pub fn mode() -> crate::relay_seed::Mode {
    if !matches!(aih_swarm::selected(), Ok(None)) {
        return crate::relay_seed::Mode::Seed;
    }
    match debug_relay(settings().as_ref()) {
        Some(u) => crate::relay_seed::Mode::Debug(relay_slug(u)),
        None => crate::relay_seed::Mode::Seed,
    }
}

/// Store the debug override without disturbing the credential or the relay in
/// use. `None` leaves that half alone, so the UI can flip the switch without
/// resending the URL.
pub fn set_debug(url: Option<String>, enabled: Option<bool>) -> Result<()> {
    if aih_swarm::bundled() {
        return Err(AppError::HttpError(
            "this build is locked to its org relay: the debug relay is not available".into(),
        ));
    }
    let Some(mut cfg) = settings() else {
        // Nothing to amend yet: the credential is minted on the first dial,
        // and `resolve` reads the override off the same file.
        let secret = new_secret()?;
        let cfg = ProxyConfig {
            url: String::new(),
            secret,
            debug_url: url,
            debug_enabled: enabled.unwrap_or(false),
        };
        return save_at(&base_config_path(), &cfg);
    };
    if let Some(u) = url {
        cfg.debug_url = Some(u).filter(|u| !u.is_empty());
    }
    if let Some(e) = enabled {
        cfg.debug_enabled = e;
    }
    save_at(&base_config_path(), &cfg)
}

fn save(cfg: &ProxyConfig) -> Result<()> {
    save_at(&config_path(), cfg)
}

fn save_at(path: &std::path::Path, cfg: &ProxyConfig) -> Result<()> {
    let json = serde_json::to_string_pretty(cfg).map_err(|e| AppError::HttpError(e.to_string()))?;
    aih_platform::atomic_write(path, json.as_bytes())?;
    Ok(())
}

pub(crate) fn new_secret() -> Result<String> {
    // The system RNG supports both Unix and Windows.
    use ring::rand::SecureRandom;
    let mut bytes = [0u8; 32];
    ring::rand::SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| AppError::HttpError("OS randomness failed".into()))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Flat rather than a tagged enum, so typeshare emits one struct.
#[derive(Serialize, Clone, PartialEq, Default)]
#[typeshare]
pub struct RelayServeStateJson {
    /// "off" | "serving" | "failed".
    pub phase: String,
    /// The relay being dialled, `wss://…`.
    pub url: Option<String>,
    /// Dashboards currently attached through this tunnel. The relay forwards
    /// them, so only this end can count them.
    pub clients: u32,
    /// Unix seconds since the tunnel last came up, absent while it is down.
    /// The dial loop retries forever, so "serving" and "connected" differ.
    // `Option<I54>`, not `I54`: with the bare form typeshare drops the
    // optionality and Swift gets a non-null `Int64`, so every state with no
    // connection — which is exactly when a UI needs to say something — fails
    // to decode and the client shows nothing at all.
    #[typeshare(serialized_as = "Option<I54>")]
    pub connected_since: Option<u64>,
    pub error: Option<String>,
    /// The debug section: a specific relay to dial instead of the seed list,
    /// and whether it is switched on. Read off `proxy.json` by [`state`] rather
    /// than held in the live state, so both UIs render the same setting whether
    /// or not this herd is currently publishing.
    pub debug_url: Option<String>,
    pub debug_enabled: bool,
    /// Relays refuse this herd until it signs in.
    pub sign_in_required: Option<bool>,
    /// A browser sign-in in progress: the page to open and the code to confirm.
    pub sign_in_url: Option<String>,
    pub sign_in_code: Option<String>,
    pub sign_in_error: Option<String>,
    /// The issuer's canonical account, and the provider and name that signed in.
    pub account_id: Option<String>,
    pub account_provider: Option<String>,
    pub account_name: Option<String>,
}

impl RelayServeStateJson {
    fn off() -> RelayServeStateJson {
        RelayServeStateJson {
            phase: "off".into(),
            ..Default::default()
        }
    }
}

/// Who is watching through the tunnel. The same map type the extra HTTP
/// listeners keep, handed to the relay's router copy as an extension — so
/// `sse_processes` registers and drops clients here with no special case.
static CLIENTS: LazyLock<Arc<StdMutex<HashMap<u64, crate::http_backend::HttpClientJson>>>> =
    LazyLock::new(|| Arc::new(StdMutex::new(HashMap::new())));

static STATE: LazyLock<watch::Sender<RelayServeStateJson>> =
    LazyLock::new(|| watch::channel(RelayServeStateJson::off()).0);

/// The walk, which runs forever — so stopping is aborting it, not asking it to
/// finish. The per-relay tasks hang off it (see [`Aborting`]) rather than
/// sitting here, because the walk replaces them every time it moves.
static RUNNING: LazyLock<Mutex<Vec<tokio::task::JoinHandle<()>>>> =
    LazyLock::new(|| Mutex::new(Vec::new()));

// Serialize start/stop through cancellation and identity-lock handover.
static CONTROL: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));
static ATTACHMENTS: LazyLock<StdMutex<aih_swarm::attachments::Attachments>> =
    LazyLock::new(|| StdMutex::new(aih_swarm::attachments::Attachments::new(2, 0)));
static ATTACHMENT_EPOCH: LazyLock<Instant> = LazyLock::new(Instant::now);

fn attachment_now() -> u64 {
    ATTACHMENT_EPOCH.elapsed().as_millis() as u64
}

pub(crate) fn verified_relays() -> Vec<String> {
    ATTACHMENTS
        .lock()
        .unwrap()
        .verified_routes(attachment_now())
        .into_iter()
        .map(|u| {
            u.replacen("wss://", "https://", 1)
                .replacen("ws://", "http://", 1)
        })
        .collect()
}

/// Holds the reservation for exactly this connection attempt. Drop also runs
/// on task cancellation, before stop releases the herd identity lock.
struct Attachment {
    ticket: aih_swarm::attachments::Ticket,
    cfg: ProxyConfig,
}

impl Attachment {
    fn finish(&self, failed: bool) {
        let mut attachments = ATTACHMENTS.lock().unwrap();
        if attachments.release(&self.ticket, attachment_now(), failed) {
            crate::traffic::register(&self.cfg.url).disconnected();
            publish_preferred(&attachments, &self.cfg);
        }
    }
}

impl Drop for Attachment {
    fn drop(&mut self) {
        self.finish(false);
    }
}

// Called with the attachment lock held so standby handshakes and primary
// failures cannot reorder status, saved hints and the pusher's route.
fn publish_preferred(attachments: &aih_swarm::attachments::Attachments, base: &ProxyConfig) {
    let Some(url) = attachments.preferred().or_else(|| attachments.dial_hint()) else {
        return;
    };
    *TUNNELLED.lock().unwrap() = Some((url.to_string(), base.secret.clone()));
    STATE.send_if_modified(|s| {
        if s.url.as_deref() == Some(url) {
            return false;
        }
        s.url = Some(url.to_string());
        true
    });
    if attachments.preferred().is_some() && load().as_ref().map(|c| c.url.as_str()) != Some(url) {
        let cfg = ProxyConfig {
            url: url.to_string(),
            ..base.clone()
        };
        if let Err(e) = save(&cfg) {
            warn!(%e, %url, "cannot record the active relay");
        }
    }
}

/// The relays whose seed list has already been refreshed this process. §12.2's
/// refresh is once per live node, not once per reconnect — a flapping tunnel
/// must not turn into a fetch loop.
static REFRESHED: LazyLock<StdMutex<Vec<String>>> = LazyLock::new(|| StdMutex::new(Vec::new()));

/// The relay this walk is currently dialling, and the credential that names our
/// tunnel there. Read by the pusher, which has to reach the relay from
/// *outside* the tunnel (`docs/push-server.md`) — inside it the roles are
/// inverted and a herd cannot originate a request.
static TUNNELLED: LazyLock<StdMutex<Option<(String, String)>>> = LazyLock::new(Default::default);

/// The relay this walk last dialled, live or not. The mailbox wants it as a
/// hint rather than as a route — it is publishing *because* the tunnel is about
/// to be gone — so unlike `relay_now` this does not check the connection.
pub fn tunnelled_url() -> Option<String> {
    TUNNELLED.lock().unwrap().as_ref().map(|(u, _)| u.clone())
}

/// The relay's https base and our bearer, or `None` when nothing is connected —
/// which is also when a voucher would be refused, so callers need no second
/// check.
pub fn relay_now() -> Option<(String, String)> {
    let attachments = ATTACHMENTS.lock().unwrap();
    let url = attachments.preferred()?.to_string();
    let (_, secret) = TUNNELLED.lock().unwrap().clone()?;
    drop(attachments);
    crate::traffic::snapshot()
        .into_iter()
        .find(|p| p.via == url)
        .and_then(|p| p.connected_since)?;
    Some((
        url.trim_end_matches('/')
            .replacen("wss://", "https://", 1)
            .replacen("ws://", "http://", 1),
        secret,
    ))
}

/// The record publisher and the QR-id loop, aborted when the walk moves on or
/// is stopped. Dropping a tokio `JoinHandle` does **not** abort its task, and
/// these no longer sit in `RUNNING` where [`stop`] would reach them — without
/// this a stopped herd goes on publishing its record to the relay forever,
/// which every paired client reads as the split brain `IDENTITY_LOCK` exists
/// to prevent.
#[derive(Default)]
struct Aborting(Vec<tokio::task::JoinHandle<()>>);

impl Drop for Aborting {
    fn drop(&mut self) {
        for t in self.0.drain(..) {
            t.abort();
        }
    }
}

/// What makes a relay identity single-holder. Two herds sharing one
/// proxy.json both dial the relay with the same bearer and the same ids, and
/// the relay cannot tell the second from the first reconnecting — it flips the
/// route and the record between them, and every paired client reads the split
/// brain as "this herd no longer recognises this device". flock(2), so the
/// kernel releases it on any exit and there is no stale-pid cleanup; held
/// while the tunnel tasks run, dropped by [`stop`]. Herds that mean to coexist
/// each set AIHERD_PROXY_CONFIG and therefore lock different paths.
static IDENTITY_LOCK: LazyLock<StdMutex<Option<std::fs::File>>> =
    LazyLock::new(|| StdMutex::new(None));

pub use crate::access_link::relay_slug;

/// The identity lock, one per config in play — so it is `proxy.lock` normally
/// and `proxy-debug-<host>-<port>.lock` in a debug session, and a herd being
/// debugged against a local relay is not refused because the real herd holds
/// the lock. Two herds pointed at the *same* relay still share a lock, which
/// is what the rule is actually for.
///
/// ⚠ The credential is copied across, so this relaxes single-holder rather
/// than extending it: point the debug section at a relay that is *in* the mesh
/// while the real herd is up and one id is published from two herds. Off-mesh
/// relays — what the section is for — cannot collide, because no client
/// walking the seed list reaches one.
fn lock_path() -> PathBuf {
    config_path().with_extension("lock")
}

fn lock_identity() -> std::result::Result<(), String> {
    let file = lock_identity_at(&lock_path())?;
    *IDENTITY_LOCK.lock().unwrap() = Some(file);
    Ok(())
}

#[cfg(unix)]
fn lock_identity_at(path: &std::path::Path) -> std::result::Result<std::fs::File, String> {
    use std::io::{Read, Seek, Write};
    use std::os::fd::AsRawFd;
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let mut pid = String::new();
        let _ = f.read_to_string(&mut pid);
        let pid = pid.trim();
        let who = if pid.is_empty() {
            "another aih serve".to_string()
        } else {
            format!("another aih serve (pid {pid})")
        };
        return Err(format!(
            "{who} already publishes this relay identity ({}); this herd stays local-only — stop it, or give this one its own identity with AIHERD_PROXY_CONFIG",
            path.display()
        ));
    }
    // A breadcrumb for the refusal message above; the lock itself is the flock.
    let _ = f.set_len(0);
    let _ = f.rewind();
    let _ = write!(f, "{}", std::process::id());
    Ok(f)
}

/// Live state reports connection time only for an externally verified primary.
/// Traffic counters also expose transport-only handshakes for diagnostics.
pub fn state() -> RelayServeStateJson {
    let mut s = STATE.borrow().clone();
    let preferred = ATTACHMENTS.lock().unwrap().preferred().map(str::to_string);
    s.connected_since = None;
    if let Some(url) = s.url.as_ref().filter(|u| preferred.as_ref() == Some(u)) {
        s.connected_since = crate::traffic::snapshot()
            .into_iter()
            .find(|p| &p.via == url)
            .and_then(|p| p.connected_since);
    }
    // A tunnel that is up now says everything a stale dial error would
    // contradict.
    if s.connected_since.is_some() {
        s.error = None;
    }
    s.clients = CLIENTS.lock().unwrap().len() as u32;
    // The base file, never the running one: the switch is what the UI renders,
    // and only `proxy.json` is authoritative about it.
    if let Some(cfg) = settings() {
        s.debug_url = cfg.debug_url;
        s.debug_enabled = cfg.debug_enabled;
    }
    with_sign_in(&mut s, aih_auth::client::sign_in());
    s
}

fn with_sign_in(s: &mut RelayServeStateJson, a: aih_auth::client::SignIn) {
    s.sign_in_required = Some(a.required);
    (s.account_id, s.account_provider, s.account_name) = (None, None, None);
    if a.required {
        s.connected_since = None;
        if let Some(error) = &a.error {
            s.error = Some(error.clone());
        }
    }
    (s.sign_in_url, s.sign_in_code, s.sign_in_error) = (a.url, a.code, a.error);
    if let Some(account) = a.account.filter(|_| !a.required) {
        s.account_id = Some(account.id);
        s.account_provider = Some(account.provider);
        s.account_name = Some(account.display);
    }
}

/// Publish this herd through a relay, now, and keep it published. Safe to call
/// twice: pointing at a different relay stops the old tunnel first.
///
/// `url` names a relay outright; `None` asks [`resolve`] — the debug override
/// if one is switched on, otherwise the seed list. `hb` supplies the router.
/// The relay receives only the OHTTP router. Its tunnel credential identifies
/// the connection but cannot authorize application requests.
pub async fn start(
    hb: &crate::http_backend::Ctl,
    url: Option<&str>,
) -> std::result::Result<RelayServeStateJson, String> {
    let _control = CONTROL.lock().await;
    let started = start_locked(hb, url).await;
    // Into STATE as well as the return: the settings pane gets the Err from
    // its own request, but the boot and restore paths only log it — and the
    // apps poll the state, which is where a human actually sees why remote
    // access is off.
    if let Err(e) = &started {
        STATE.send_replace(RelayServeStateJson {
            phase: "failed".into(),
            url: resolve(url).first().cloned(),
            error: Some(e.clone()),
            ..Default::default()
        });
    }
    started
}

fn profile_locks(
    explicit: Option<&str>,
    bundled: bool,
    tailnet: bool,
    env: impl Fn(&str) -> Option<String>,
) -> std::result::Result<(), String> {
    if bundled && explicit.is_some() {
        return Err("this build is locked to its org relay: --proxy is not available".into());
    }
    if bundled && env("AIHERD_SEED_CHANNELS").is_some() {
        return Err("this build is locked to its org relay: unset AIHERD_SEED_CHANNELS".into());
    }
    if tailnet && env("AIH_TUNNEL_QUIC").as_deref() == Some("1") {
        return Err(
            "this swarm's relay is on tailscale, which carries no QUIC: unset AIH_TUNNEL_QUIC"
                .into(),
        );
    }
    Ok(())
}

async fn start_locked(
    hb: &crate::http_backend::Ctl,
    url: Option<&str>,
) -> std::result::Result<RelayServeStateJson, String> {
    let swarm = aih_swarm::selected().map_err(|e| format!("invalid swarm selection: {e}"))?;
    profile_locks(
        url,
        aih_swarm::bundled(),
        swarm.is_some_and(|s| s.tailnet().is_some()),
        |k| std::env::var(k).ok(),
    )?;
    if let Some(swarm) = swarm {
        crate::org_relay::configured(swarm)?;
    }
    stop_inner().await;
    let candidates = resolve(url);
    let Some(first) = candidates.first().cloned() else {
        return Err("no relay to dial: the seed list is empty".into());
    };
    if let Err(e) = lock_identity() {
        warn!(%e, "refusing to publish through the relay");
        return Err(e);
    }
    // Mints the credential on first use and records the first candidate; the
    // walk rewrites the URL as it moves (see [`on_up`]).
    let cfg = load_or_create(&first).map_err(|e| e.to_string())?;
    if hb.ungated_router().is_none() {
        return Err("server not ready".into());
    }
    let n = candidates.len();
    // Minted once per serve start, shared by attachments and reconnects: a fresh gateway is a fresh
    // KEM keypair, and every client holding the old record would get `Crypto`
    // back until it refetched (§11.7). The relay it is published to changes as
    // the walk moves; the key does not.
    // Existing proxy directories need not be private. Keep the new durable
    // state in its own private directory instead of changing their permissions.
    let sequence_path = config_path()
        .canonicalize()
        .map_err(|e| e.to_string())?
        .with_extension("signing")
        .join("record-sequence.json");
    let gw = crate::ohttp::Gateway::new_persistent(&cfg.secret, hb.clone(), sequence_path)
        .map_err(|e| format!("cannot start record signer: {e}"))?
        .ok_or("invalid tunnel identity: OHTTP is required")?;
    // Whoever is about to disappear needs something that can sign a box, and
    // this is the only thing that can (docs/mailbox.md).
    crate::mailbox::attach(Some(gw.clone()));
    // A relay named outright is pinned: the walk must never re-resolve off it,
    // or `--proxy` and the test rigs would drift onto the seed list.
    let pinned = url.map(|_| candidates);
    let count = if pinned.is_some() || matches!(mode(), crate::relay_seed::Mode::Debug(_)) {
        1
    } else {
        2
    };
    *ATTACHMENTS.lock().unwrap() =
        aih_swarm::attachments::Attachments::new(count, std::process::id() as u64);
    let s = RelayServeStateJson {
        phase: "serving".into(),
        url: Some(first.clone()),
        // No join URL in the status any more: what a pane shows carries a code
        // that expires, so it is minted when a pane asks for it rather
        // than held in a struct every dashboard polls.
        ..Default::default()
    };
    info!(url = %first, candidates = n, attachments = count, "relay serve");
    crate::awake::set_relay_serving(true);
    STATE.send_replace(s.clone());
    let mut tasks: Vec<_> = (0..count)
        .map(|_| tokio::spawn(run(hb.clone(), cfg.clone(), gw.clone(), pinned.clone())))
        .collect();
    {
        if crate::relay_directory::records_enabled() {
            tasks.push(tokio::spawn(crate::ohttp::publish_record_replicas(
                gw.clone(),
            )));
        }
        if crate::relay_directory::routes_enabled() {
            tasks.push(tokio::spawn(crate::ohttp::publish_route_replicas(
                gw.clone(),
            )));
        }
        tasks.push(tokio::spawn(crate::oauth_entry::sync_loop(
            gw.clone(),
            hb.clone(),
        )));
        tasks.push(tokio::spawn(crate::ohttp::publish_locations_loop(gw)));
    }
    if pinned.is_none() && count == 2 && crate::relay_seed::admitted() {
        tasks.push(tokio::spawn(maintain_discovery()));
    }
    *RUNNING.lock().await = tasks;
    Ok(s)
}

/// Cancelled with the serving task set. Discover before the first attachment,
/// repair incomplete attachment sets promptly, and refresh healthy sets slowly.
async fn maintain_discovery() {
    let jitter = u64::from(std::process::id()) % 2_001;
    loop {
        if let Some(via) = resolve(None).first() {
            crate::relay_seed::repair(via, &crate::relay_seed::Mode::Seed).await;
        }
        let complete = ATTACHMENTS
            .lock()
            .unwrap()
            .verified_routes(attachment_now())
            .len()
            == 2;
        let delay = if complete { 60_000 } else { 10_000 };
        tokio::time::sleep(Duration::from_millis(delay + jitter)).await;
    }
}

fn set_error(e: Option<String>) {
    STATE.send_if_modified(|s| {
        if s.error == e {
            return false;
        }
        s.error = e;
        true
    });
}

pub async fn stop() {
    let _control = CONTROL.lock().await;
    stop_inner().await;
}

async fn stop_inner() {
    let tasks = std::mem::take(&mut *RUNNING.lock().await);
    for t in &tasks {
        t.abort();
    }
    for t in tasks {
        let _ = t.await;
    }
    // Dropping the file releases the flock: a herd that stopped serving must
    // not keep blocking whoever takes the identity next.
    *IDENTITY_LOCK.lock().unwrap() = None;
    CLIENTS.lock().unwrap().clear();
    crate::awake::set_relay_serving(false);
    crate::mailbox::attach(None);
    STATE.send_replace(RelayServeStateJson::off());
}

/// What the connection log calls this transport's one job.
const RELAY: &str = "publishing this herd through the relay";

/// The relay's ALPN for this transport (`docs/quic-tunnel.md`). Not `h3`: the
/// relay opens the streams, which HTTP/3 forbids.
const TUNNEL_ALPN: &[u8] = b"aih-tunnel";

/// The relay says so on any answer it owns, the 101 upgrade included, once its
/// UDP socket has actually bound. Absent means dial the WebSocket.
const QUIC_HEADER: &str = "x-aih-relay-quic";

/// How long a QUIC dial gets before the WebSocket is tried instead. A network
/// that blackholes UDP does not refuse, it goes quiet, so this is the whole
/// cost of trying somewhere it cannot work.
const QUIC_BUDGET: Duration = Duration::from_secs(1);
const QUIC_HELLO_BUDGET: Duration = Duration::from_secs(10);

/// A relay whose QUIC dial failed is left alone for this long. A laptop moves
/// between networks, so "blocked" is a fact about where we are, not about the
/// relay.
const QUIC_RETRY: Duration = Duration::from_secs(24 * 60 * 60);

/// The herd pings, and only the herd. One `TransportConfig` serves the relay's
/// whole endpoint, so pinging from there would hold every idle phone and
/// browser h3 connection open too — and a tunnel is idle almost all the time,
/// which without this is 30 seconds from up to torn down.
const QUIC_KEEPALIVE: Duration = Duration::from_secs(15);

pub(crate) fn tag_relay(app: axum::Router, url: &str) -> axum::Router {
    app.layer(axum::Extension(crate::http_backend::ViaTag(
        url.to_string(),
    )))
    .layer(axum::Extension(crate::http_backend::Tunneled))
}

/// Hold a tunnel open forever, walking the candidates (§12.2) and reconnecting
/// with backoff. Never returns.
///
/// The router, the record publisher and the QR-id loop are all bound to one
/// relay — the `ViaTag` a request is filed under, the host a record is
/// published to, the audience a claim is addressed to — so they are built here
/// rather than in [`start`], and torn down every time the walk moves.
///
/// `pinned` is a relay named outright, which gets that one candidate forever.
/// Otherwise the list is resolved again each time round: §12.2's refresh
/// learns the mesh from the relay that just carried us, and a walk holding the
/// list it started with would never see what it just learned — which is the
/// difference between failing over to a sibling and failing over to nothing.
async fn run(
    hb: crate::http_backend::Ctl,
    base: ProxyConfig,
    gw: std::sync::Arc<crate::ohttp::Gateway>,
    pinned: Option<Vec<String>>,
) {
    // Seed channels are independent of relay availability. Waiting for on_up
    // would strand a fresh install whenever its bundled seeds are all down.
    let mut discovery = Aborting::default();
    if pinned.is_none()
        && matches!(aih_swarm::selected(), Ok(None))
        && mode() == crate::relay_seed::Mode::Seed
        && !crate::relay_seed::loopback(&base.url)
    {
        discovery
            .0
            .push(tokio::spawn(crate::relay_seed::refresh_channels()));
    }
    let mut backoff = BACKOFF_MIN;
    loop {
        let candidates = match &pinned {
            Some(c) => c.clone(),
            None => resolve(None),
        };
        // `start` checked this once, but a re-resolve can come back empty —
        // and indexing into it would panic rather than retry.
        if candidates.is_empty() {
            set_error(Some("no relay to dial: the seed list is empty".into()));
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(BACKOFF_MAX);
            continue;
        }
        let ticket = ATTACHMENTS
            .lock()
            .unwrap()
            .reserve(candidates, attachment_now());
        let Some(ticket) = ticket else {
            // The other worker may own the only known seed. Discovery can add
            // another later, without tearing down the working attachment.
            tokio::time::sleep(BACKOFF_MIN).await;
            continue;
        };
        let url = ticket.url.clone();
        let cfg = ProxyConfig {
            url: url.clone(),
            ..base.clone()
        };
        let attachment = Attachment {
            ticket,
            cfg: cfg.clone(),
        };
        {
            let attachments = ATTACHMENTS.lock().unwrap();
            publish_preferred(&attachments, &cfg);
        }
        if attachment.ticket.cooling {
            // All candidates are cooling down. Keep probing at a bounded
            // rate; new membership can still replace this list on the next lap.
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(BACKOFF_MAX);
        }
        if let Err(error) = crate::relay_admission::check(&url, aih_swarm::admission::Role::Relay)
            .await
            .and_then(|node| {
                if node.is_some_and(|n| n.drain_until.is_some()) {
                    Err("relay is draining placements".into())
                } else {
                    Ok(())
                }
            })
        {
            warn!(%url, %error, "relay admission refused before tunnel setup");
            set_error(Some(error));
            attachment.finish(true);
            continue;
        }
        let Some(app) = hb.ungated_router() else {
            set_error(Some("server not ready".into()));
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(BACKOFF_MAX);
            continue;
        };
        let inner = tag_relay(
            app.layer(axum::Extension(crate::http_backend::SseClients(
                CLIENTS.clone(),
            ))),
            &url,
        );
        // Dropped when this iteration ends or the whole walk is aborted.
        let mut side = Aborting::default();
        // Both WebSocket/h2 and QUIC receive this same closed router.
        let tunneled = crate::ohttp::attach_relay(inner, gw.clone(), url.clone());
        {
            side.0
                .push(tokio::spawn(gw.clone().publish_shares(url.clone())));
            side.0.push(tokio::spawn(crate::ohttp::publish_record_loop(
                gw.clone(),
                url.clone(),
            )));
            // The transient ids a QR pane needs, claimed and released on the
            // live tunnel (§5). Paired devices all route to the canonical id,
            // so this is the only thing on the relay that moves.
            side.0.push(tokio::spawn(crate::ohttp::qr_id_loop(
                gw.clone(),
                url.clone(),
            )));
        }
        let started = Instant::now();
        // The loop retries forever, so a relay that is simply not there looks
        // exactly like one that is — "serving" and silent. Keep the last
        // failure where `state()` can hand it to a UI.
        let ended = tokio::select! {
            result = connect_and_serve(&cfg, tunneled, &attachment) => result,
            error = watch_path(&attachment, gw.clone()) => Err(AppError::HttpError(error)),
        };
        match ended {
            Ok(()) => {
                info!("tunnel closed by proxy");
                set_error(None);
            }
            Err(e) => {
                warn!(%e, "tunnel failed");
                // AppError's Display says "HTTP server error:", which this is
                // not — it is a failed dial, and the string goes to a UI.
                let msg = e.to_string();
                let msg = msg
                    .strip_prefix("HTTP server error: ")
                    .unwrap_or(&msg)
                    .to_string();
                set_error(Some(msg));
            }
        }
        drop(side);
        let duration = started.elapsed();
        attachment.finish(true);
        if duration >= HEALTHY {
            backoff = BACKOFF_MIN;
        }
        // Always prefer an alternative after a drop, even if the failed
        // tunnel previously survived HEALTHY. A briefly restarting relay must
        // not recapture the herd just because it was the last saved URL.
    }
}

/// The relay's own health endpoint can stay green while forwarding is broken.
/// Verify immediately after handshake, then periodically. Retry one failed
/// probe promptly to tolerate a transient loss without waiting another period.
async fn watch_path(attachment: &Attachment, gateway: Arc<crate::ohttp::Gateway>) -> String {
    while !ATTACHMENTS.lock().unwrap().is_connected(&attachment.ticket) {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let jitter = attachment
        .cfg
        .url
        .bytes()
        .fold(std::process::id() as u64, |h, b| {
            h.wrapping_mul(31).wrapping_add(b as u64)
        })
        % 251;
    let mut record_checked: Option<Instant> = None;
    loop {
        let check_record = record_checked.is_none_or(|t| t.elapsed() >= Duration::from_secs(30));
        match crate::relay_admission::check(&attachment.cfg.url, aih_swarm::admission::Role::Relay)
            .await
        {
            Err(error) => return format!("relay admission withdrawn: {error}"),
            Ok(Some(node)) if node.drain_until.is_some() => {
                // The already verified standby supplies make-before-break.
                // A pinned or isolated herd retains its working path until the
                // relay's bounded grace ends rather than dropping it early.
                let alternative = ATTACHMENTS
                    .lock()
                    .unwrap()
                    .retire_for_drain(&attachment.ticket, attachment_now());
                if alternative {
                    return "planned relay drain; verified alternate is ready".into();
                }
            }
            _ => {}
        }
        if let Err(first) = gateway.probe_relay(&attachment.cfg.url, check_record).await {
            tokio::time::sleep(Duration::from_millis(250)).await;
            if let Err(second) = gateway.probe_relay(&attachment.cfg.url, check_record).await {
                return format!(
                    "relay path failed authentication or reachability: {first}; {second}"
                );
            }
        }
        if check_record {
            record_checked = Some(Instant::now());
        }
        if !gateway.record_ready(&gateway.id()) {
            // Keep checking the encrypted path while initial publication is
            // pending. A directory outage is not evidence this relay is bad.
            tokio::time::sleep(Duration::from_secs(3)).await;
            continue;
        }
        {
            let mut attachments = ATTACHMENTS.lock().unwrap();
            if !attachments.verified(&attachment.ticket, attachment_now()) {
                return "attachment generation superseded".into();
            }
            publish_preferred(&attachments, &attachment.cfg);
        }
        tokio::time::sleep(Duration::from_millis(5000 + jitter)).await;
    }
}

/// Record a completed transport handshake. `watch_path` owns verified
/// promotion and persistence of the primary address. Membership learned here
/// supplies candidate hints; it is not evidence those paths work.
fn on_up(attachment: &Attachment) {
    let cfg = &attachment.cfg;
    {
        let mut attachments = ATTACHMENTS.lock().unwrap();
        if !attachments.connected(&attachment.ticket, attachment_now()) {
            return;
        }
        publish_preferred(&attachments, cfg);
    }
    let mut seen = REFRESHED.lock().unwrap();
    if !seen.iter().any(|u| u == &cfg.url) {
        seen.push(cfg.url.clone());
        tokio::spawn(crate::relay_seed::refresh(cfg.url.clone(), mode()));
    }
}

/// The relay's api number as read off a handshake it completed. Absent or
/// unparseable is 0: a relay from before the header answers nothing, and the
/// only responses reaching this are ones that finished a WebSocket handshake,
/// so a captive portal or an error page never gets a say.
fn relay_api(header: Option<&str>) -> u32 {
    header.and_then(|v| v.trim().parse().ok()).unwrap_or(0)
}

/// Only an explicit response over authenticated TLS may initiate sign-in.
fn relay_requests_login(base: &str, status: u16, body: Option<&[u8]>) -> bool {
    base.starts_with("wss://")
        && status == 401
        && body
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(b).ok())
            .is_some_and(|v| v["error"] == "login_required")
}

/// Whether this build can hold a tunnel to a relay answering `api`.
fn speaks_relay_api(api: u32) -> bool {
    (MIN_RELAY_API..=MAX_RELAY_API).contains(&api)
}

/// What this process has learned about one relay's QUIC tunnel.
///
/// **In memory, on purpose.** The first dial of a process is a WebSocket
/// either way — that is where the offer is learned — so a file on disk would
/// buy one second per launch and cost a schema to migrate. A herd that
/// restarts uses the WebSocket for its first connection, exactly as it would
/// have anyway, and QUIC from the second.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum QuicNote {
    /// The relay said `x-aih-relay-quic`, and QUIC has not failed here.
    Offered,
    /// A dial failed at this network. Left alone until the instant passes.
    Blocked(Instant),
}

static QUIC: LazyLock<StdMutex<HashMap<String, QuicNote>>> =
    LazyLock::new(|| StdMutex::new(HashMap::new()));

/// `AIH_TUNNEL_QUIC=1` tries it whatever the relay said (which is what the e2e
/// wants), `=0` never does (which is what a bisect wants).
fn quic_forced() -> Option<bool> {
    match std::env::var("AIH_TUNNEL_QUIC").ok()?.as_str() {
        "1" | "true" => Some(true),
        _ => Some(false),
    }
}

/// Whether to spend [`QUIC_BUDGET`] on this relay before the WebSocket.
fn quic_wanted(url: &str) -> bool {
    if aih_swarm::selected()
        .ok()
        .flatten()
        .is_some_and(|s| s.tailnet().is_some())
    {
        return false;
    }
    if let Some(f) = quic_forced() {
        return f;
    }
    let note = QUIC.lock().unwrap().get(url).copied();
    wanted_from(note, Instant::now())
}

/// The decision itself, so it can be tested without a static or a clock.
/// `None` — never offered — is "dial the WebSocket", which is always right.
fn wanted_from(note: Option<QuicNote>, now: Instant) -> bool {
    match note {
        Some(QuicNote::Offered) => true,
        Some(QuicNote::Blocked(until)) => now >= until,
        None => false,
    }
}

/// Read off a WebSocket handshake that just succeeded. Withdrawal matters as
/// much as the offer: `--disable-quic-tunnel` on the relay has to take effect
/// on the next reconnect, not only for herds that never tried.
fn note_offer(url: &str, offered: bool) {
    let mut notes = QUIC.lock().unwrap();
    let next = offer_transition(notes.get(url).copied(), offered);
    match next {
        Some(n) => notes.insert(url.to_string(), n),
        None => notes.remove(url),
    };
}

/// What an offer (or its withdrawal) does to what we already knew. `None` means
/// forget this relay.
fn offer_transition(current: Option<QuicNote>, offered: bool) -> Option<QuicNote> {
    match (offered, current) {
        // Withdrawal wins outright, so `--disable-quic-tunnel` on the relay
        // takes effect on the next reconnect rather than only for herds that
        // never tried.
        (false, _) => None,
        // An offer does not clear a block: the relay saying yes says nothing
        // about the network in between, which is what blocked it.
        (true, Some(n)) => Some(n),
        (true, None) => Some(QuicNote::Offered),
    }
}

/// **Dial failures only.** A tunnel that came up and died young must not count:
/// a herd on a laptop that suspends produces exactly that shape — the relay's
/// own logs show 80s, 50s, 80s generations from one closing lid — and reading
/// it as evidence against QUIC would demote a working transport for a day every
/// time the machine slept.
fn note_blocked(url: &str) {
    QUIC.lock().unwrap().insert(
        url.to_string(),
        QuicNote::Blocked(Instant::now() + QUIC_RETRY),
    );
}

/// Host and port to dial QUIC at, from the `wss://` the WebSocket uses. Same
/// endpoint, same certificate — only the transport differs.
fn quic_target(url: &str) -> Option<(String, u16)> {
    let authority = crate::access_link::relay_host(url);
    let authority = authority.split('/').next()?;
    // `[::1]:443` before the bare-colon split, or the address is cut in half.
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = tail.strip_prefix(':').and_then(|p| p.parse().ok());
        return Some((host.to_string(), port.unwrap_or(443)));
    }
    match authority.rsplit_once(':') {
        Some((h, p)) => Some((h.to_string(), p.parse().ok()?)),
        None => Some((authority.to_string(), 443)),
    }
}

/// The OHTTP routing id this herd may claim, and the proof that it may. Shared
/// with the WebSocket path, which sends the same pair as headers.
fn ohttp_claim(secret: &str) -> Option<(String, String)> {
    let k = aih_ohttp::unhex(secret)?;
    if k.len() != 32 {
        return None;
    }
    let keys = aih_ohttp::Keys::derive(&k);
    let proof = aih_ohttp::hex(&aih_ohttp::attach_proof(&keys, secret.as_bytes()));
    Some((keys.id(), proof))
}

/// What the relay answers on the control stream.
#[derive(Deserialize)]
struct Welcome {
    api: u32,
}

/// One attempt at one transport.
enum Carried {
    /// Never got a tunnel. Try the other transport; the string is why.
    NoDial(String),
    /// It carried, and then ended. This is the answer [`run`] wants.
    Ended(Result<()>),
}

/// Dial QUIC where the relay offers it, and the WebSocket otherwise or after.
///
/// The first connection a herd ever makes is a WebSocket, always: the offer is
/// read off that handshake, so there is no wasted dial and no slow start
/// against a relay that would not have answered. QUIC is tried from the second.
async fn connect_and_serve(cfg: &ProxyConfig, app: Router, attachment: &Attachment) -> Result<()> {
    // Why this dial is the transport it is. "Why is my herd on WebSockets" is
    // otherwise unanswerable from the log: the three reasons are
    // indistinguishable from outside, and two of them are not the relay's fault.
    let note = QUIC.lock().unwrap().get(&cfg.url).copied();
    let trying = quic_wanted(&cfg.url);
    match note {
        // On the WebSocket *despite* an offer, because a dial failed here. The
        // surprising state, and the one worth seeing without RUST_LOG — it is
        // also the only one that clears itself, so saying when is the point.
        Some(QuicNote::Blocked(until)) if !trying => info!(
            url = %cfg.url,
            retry_in_s = until.saturating_duration_since(Instant::now()).as_secs(),
            "on the websocket: a quic dial failed here"
        ),
        // Everything else is expected: never offered, or about to be tried.
        _ => debug!(
            url = %cfg.url,
            forced = ?quic_forced(),
            ?note,
            trying_quic = trying,
            "choosing a tunnel transport"
        ),
    }
    if trying {
        match carry_quic(cfg, app.clone(), attachment).await {
            Carried::Ended(r) => return r,
            Carried::NoDial(e) => {
                warn!(url = %cfg.url, %e, "quic tunnel unreachable; the websocket it is");
                crate::connlog::failed(&cfg.url, RELAY, "quic dial", e);
            }
        }
    }
    carry_ws(cfg, app, trying, attachment).await
}

/// TLS 1.3 and one ALPN, keepalives from this side because nobody else will.
///
/// ⚠️ Ring explicitly, not the process default: this crate pins `ring` and
/// `aws-lc-rs` in the same graph builds cleanly and then panics on first use.
fn quic_client() -> std::result::Result<quinn::ClientConfig, String> {
    let mut tls = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(|e| e.to_string())?
    .with_root_certificates(crate::client::root_store())
    .with_no_client_auth();
    tls.alpn_protocols = vec![TUNNEL_ALPN.to_vec()];

    let crypto =
        quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(|e| e.to_string())?;
    let mut cc = quinn::ClientConfig::new(std::sync::Arc::new(crypto));
    let mut t = quinn::TransportConfig::default();
    t.keep_alive_interval(Some(QUIC_KEEPALIVE));
    // Two pings fit inside the window, so a healthy tunnel never idles out and
    // a relay that has gone away is noticed in thirty seconds rather than
    // whenever the next request happens to be routed into a dead tunnel. It is
    // quinn's own default; said out loud because the pairing with
    // `QUIC_KEEPALIVE` is what makes either number correct.
    t.max_idle_timeout(Some(
        Duration::from_secs(30)
            .try_into()
            .expect("30s is a valid idle timeout"),
    ));
    // Comfortably over the relay's own `--max-inflight`, which defaults to 64:
    // every forwarded request is a stream, so this is the real in-flight cap if
    // it is ever the smaller of the two.
    t.max_concurrent_bidi_streams(128u32.into());
    cc.transport_config(std::sync::Arc::new(t));
    Ok(cc)
}

/// Everything up to a tunnel that is carrying: resolve, dial, and the control
/// frame. Split out so [`carry_quic`] can treat every one of these as "try the
/// WebSocket" without deciding it twice.
async fn quic_dial(
    cfg: &ProxyConfig,
) -> std::result::Result<(quinn::Connection, Option<aih_auth::client::TunnelLogin>), String> {
    let claim = ohttp_claim(&cfg.secret);
    let login = match &claim {
        Some((id, proof)) => aih_auth::client::tunnel_login(&cfg.url, &cfg.secret, id, proof)
            .await
            .map_err(|e| e.to_string())?,
        None if aih_auth::client::configured() => {
            return Err("cannot authenticate without herd routing identity".into())
        }
        None => None,
    };
    let (host, port) = quic_target(&cfg.url).ok_or_else(|| format!("no host in {}", cfg.url))?;
    let addr = tokio::net::lookup_host((host.as_str(), port))
        .await
        .map_err(|e| e.to_string())?
        .next()
        .ok_or_else(|| format!("{host} resolves to nothing"))?;
    // Bound to match what we resolved: a client socket on 0.0.0.0 cannot reach
    // an IPv6 peer at all, and the failure is a timeout rather than an error.
    let local = if addr.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let mut endpoint =
        quinn::Endpoint::client(local.parse().unwrap()).map_err(|e| e.to_string())?;
    endpoint.set_default_client_config(quic_client()?);

    let conn = tokio::time::timeout(
        QUIC_BUDGET,
        endpoint.connect(addr, &host).map_err(|e| e.to_string())?,
    )
    .await
    .map_err(|_| format!("no answer from {host}:{port} within {QUIC_BUDGET:?}"))?
    .map_err(|e| e.to_string())?;

    // The same four values `/tunnel` reads off headers, in one frame.
    let mut hello = serde_json::json!({
        "api": MAX_RELAY_API,
        "ticket": login.as_ref().map(|l| &l.ticket),
        "secret": cfg.secret,
        "ohttp_id": claim.as_ref().map(|(id, _)| id),
        "proof": claim.as_ref().map(|(_, p)| p),
    });
    if let Some(marker) = scratch_marker() {
        hello["herd_type"] = marker.into();
    }
    let hello = serde_json::to_vec(&hello).map_err(|e| e.to_string())?;
    let welcome = quic_hello(&conn, &hello, QUIC_HELLO_BUDGET).await?;
    // Same check as the WebSocket's, and for the same reason: a relay too old to
    // speak to is a failed dial, not a tunnel that closed.
    if !speaks_relay_api(welcome.api) {
        return Err(format!(
            "relay at {} speaks api {}, this build speaks {MIN_RELAY_API}..={MAX_RELAY_API}",
            cfg.url, welcome.api
        ));
    }
    Ok((conn, login))
}

async fn quic_hello(
    conn: &quinn::Connection,
    hello: &[u8],
    budget: Duration,
) -> std::result::Result<Welcome, String> {
    let exchange = async {
        let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
        send.write_all(&(hello.len() as u32).to_be_bytes())
            .await
            .map_err(|e| e.to_string())?;
        // No flush: quinn's `write_all` queues into the stream and the connection
        // driver puts it on the wire. There is no buffering layer to push through.
        send.write_all(hello).await.map_err(|e| e.to_string())?;

        let mut len = [0u8; 4];
        recv.read_exact(&mut len).await.map_err(|e| e.to_string())?;
        let len = u32::from_be_bytes(len);
        if len > 64 * 1024 {
            return Err(format!("welcome of {len} bytes"));
        }
        let mut buf = vec![0u8; len as usize];
        recv.read_exact(&mut buf).await.map_err(|e| e.to_string())?;
        serde_json::from_slice::<Welcome>(&buf).map_err(|e| e.to_string())
    };
    tokio::time::timeout(budget, exchange)
        .await
        .map_err(|_| format!("no welcome within {budget:?}"))?
}

/// Serve this herd down a QUIC connection: one bidirectional stream per
/// forwarded request, HTTP/1.1 on each. QUIC already multiplexed, so there is
/// nothing for h2 to add — and one lost packet now stalls one request instead
/// of every request sharing a byte stream.
async fn carry_quic(cfg: &ProxyConfig, app: Router, attachment: &Attachment) -> Carried {
    let (conn, login) = match quic_dial(cfg).await {
        Ok(c) => c,
        Err(e) => return Carried::NoDial(e),
    };
    let _auth_renewal = login.map(aih_auth::client::TunnelLogin::start);
    // A failed external probe cancels this future. Close the connection then
    // too, so detached per-stream tasks cannot keep a stale tunnel alive.
    struct CloseOnDrop(quinn::Connection);
    impl Drop for CloseOnDrop {
        fn drop(&mut self) {
            self.0.close(0u32.into(), b"herd detached");
        }
    }
    let _close = CloseOnDrop(conn.clone());
    // Everything needed to tell a working QUIC path from a marginal one, at the
    // one moment it is all known. `alpn` is the load-bearing one: it is the only
    // proof the relay agreed to this transport rather than something else.
    let alpn = conn
        .handshake_data()
        .and_then(|d| d.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .and_then(|d| d.protocol)
        .map(|p| String::from_utf8_lossy(&p).into_owned());
    info!(
        url = %cfg.url,
        transport = "quic",
        peer = %conn.remote_address(),
        alpn = ?alpn,
        rtt_ms = conn.rtt().as_millis(),
        mtu = conn.stats().path.current_mtu,
        "tunnel up over quic"
    );
    let traffic = crate::traffic::register(&cfg.url);
    traffic.connected();
    crate::connlog::connected(&cfg.url, RELAY, "quic dial");
    on_up(attachment);

    // Per-stream tasks are not tracked: when the connection ends every stream
    // errors out and each one finishes on its own. A JoinSet here would only
    // duplicate what closing the connection already does.
    let ended = loop {
        match conn.accept_bi().await {
            Ok((w, r)) => {
                let io = TokioIo::new(wsio::Counted::new(
                    tokio::io::join(r, w),
                    traffic.bytes.clone(),
                ));
                let app = app.clone();
                tokio::spawn(async move {
                    if let Err(e) = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, TowerToHyperService::new(app))
                        .await
                    {
                        warn!(%e, "quic tunnel stream ended");
                    }
                });
            }
            Err(e) => break e,
        }
    };
    traffic.disconnected();
    // Read *before* the reason, because this is the whole answer to "was the
    // network the problem": losses and congestion events against what was sent,
    // plus a black hole count, which is what a middlebox eating UDP looks like
    // from in here. A clean close with these all zero is a relay restarting; a
    // timeout with losses climbing is the network.
    let st = conn.stats();
    let migrated = conn.remote_address();
    info!(
        url = %cfg.url,
        transport = "quic",
        peer = %migrated,
        rtt_ms = st.path.rtt.as_millis(),
        sent = st.path.sent_packets,
        lost = st.path.lost_packets,
        congestion = st.path.congestion_events,
        black_holes = st.path.black_holes_detected,
        udp_rx = st.udp_rx.datagrams,
        "quic tunnel ending"
    );
    // A deliberate close is how the relay says goodbye, so it is not an error
    // to report — the same distinction `hold_tunnel` makes on the other end.
    let reason = match ended {
        quinn::ConnectionError::LocallyClosed | quinn::ConnectionError::ApplicationClosed(_) => {
            None
        }
        e => Some(e.to_string()),
    };
    crate::connlog::disconnected(&cfg.url, RELAY, "quic carry", reason.clone());
    Carried::Ended(match reason {
        None => Ok(()),
        Some(e) => Err(AppError::HttpError(e)),
    })
}

async fn carry_ws(
    cfg: &ProxyConfig,
    app: Router,
    quic_failed: bool,
    attachment: &Attachment,
) -> Result<()> {
    let mut req = cfg
        .tunnel_url()
        .into_client_request()
        .map_err(|e| AppError::HttpError(e.to_string()))?;
    req.headers_mut().insert(
        AUTHORIZATION,
        format!("Bearer {}", cfg.secret)
            .parse()
            .map_err(|_| AppError::HttpError("bad secret".into()))?,
    );
    if let Some(marker) = scratch_marker() {
        req.headers_mut()
            .insert("x-aih-herd-type", marker.parse().unwrap());
    }
    // Lets the relay route /v1/q/{id} OHTTP blobs down this tunnel; the id is
    // a hash, so the relay learns nothing the bearer line didn't already say.
    // The proof signs the bearer with the id's key, so no other tunnel can
    // claim this id and blackhole its traffic.
    let claim = ohttp_claim(&cfg.secret);
    let login = match &claim {
        Some((id, proof)) => aih_auth::client::tunnel_login(&cfg.url, &cfg.secret, id, proof)
            .await
            .map_err(|e| AppError::HttpError(e.to_string()))?,
        None if aih_auth::client::configured() => {
            return Err(AppError::HttpError(
                "cannot authenticate without herd routing identity".into(),
            ))
        }
        None => None,
    };
    if let Some(login) = &login {
        req.headers_mut().insert(
            "x-aih-tunnel-ticket",
            login
                .ticket
                .parse()
                .map_err(|_| AppError::HttpError("invalid login ticket".into()))?,
        );
    }
    if let Some((id, proof)) = claim {
        if let (Ok(id), Ok(proof)) = (id.parse(), proof.parse()) {
            req.headers_mut().insert("x-aih-ohttp-id", id);
            req.headers_mut().insert("x-aih-ohttp-proof", proof);
        }
    }

    // Our own connector rather than tungstenite's default, which is the bundled
    // webpki set alone and so cannot verify an intercepting proxy's chain.
    let tls = rustls::ClientConfig::builder()
        .with_root_certificates(crate::client::root_store())
        .with_no_client_auth();
    let connector = Some(tokio_tungstenite::Connector::Rustls(std::sync::Arc::new(
        tls,
    )));
    let dial = async {
        if aih_swarm::selected()
            .map_err(std::io::Error::other)?
            .is_some_and(|s| s.tailnet().is_some())
        {
            let (host, port) = quic_target(&cfg.url)
                .ok_or_else(|| std::io::Error::other("invalid relay origin"))?;
            let tcp = crate::tailnet::connect(&host, port).await?;
            tokio_tungstenite::client_async_tls_with_config(req, tcp, None, connector).await
        } else {
            tokio_tungstenite::connect_async_tls_with_config(req, None, false, connector).await
        }
    };
    let (ws, handshake) = match tokio::time::timeout(DIAL_TIMEOUT, dial).await {
        Ok(r) => r.map_err(|e| {
            if let tokio_tungstenite::tungstenite::Error::Http(response) = &e {
                if relay_requests_login(
                    &cfg.url,
                    response.status().as_u16(),
                    response.body().as_deref(),
                ) {
                    aih_auth::client::request_login();
                }
            }
            e.to_string()
        }),
        Err(_) => Err(format!("no answer within {}s", DIAL_TIMEOUT.as_secs())),
    }
    .map_err(|e| {
        crate::connlog::failed(&cfg.url, RELAY, "ws dial", e.clone());
        AppError::HttpError(format!("dialling {}: {e}", cfg.url))
    })?;
    let _auth_renewal = login.map(aih_auth::client::TunnelLogin::start);
    // Before anything reports the tunnel up: a relay too old to speak to is a
    // failed dial, and logging a "connected" here leaves one with no matching
    // disconnect on every retry, forever.
    let api = relay_api(
        handshake
            .headers()
            .get(API_HEADER)
            .and_then(|v| v.to_str().ok()),
    );
    if !speaks_relay_api(api) {
        let side = if api > MAX_RELAY_API {
            "upgrade this herd"
        } else {
            "upgrade the relay"
        };
        let msg = format!(
            "relay at {} speaks api {api}, this build speaks {MIN_RELAY_API}..={MAX_RELAY_API} — {side}",
            cfg.url
        );
        crate::connlog::failed(&cfg.url, RELAY, "ws dial", msg.clone());
        return Err(AppError::HttpError(msg));
    }
    // Learned here rather than probed: this is a handshake that has already
    // happened, so knowing costs nothing and a herd never spends a dial finding
    // out that a relay is too old to answer QUIC.
    note_offer(&cfg.url, handshake.headers().contains_key(QUIC_HEADER));
    info!(url = %cfg.url, transport = "ws", relay_api = api, "tunnel up");
    let traffic = crate::traffic::register(&cfg.url);
    traffic.connected();
    crate::connlog::connected(&cfg.url, RELAY, "ws dial");
    on_up(attachment);
    // Only now is the quic failure evidence against quic: with no network at
    // all the quic dial times out first, and blocking on that cost a day.
    if quic_failed {
        note_blocked(&cfg.url);
    }

    let (sink, stream) = ws.split();
    let sink = sink
        .sink_map_err(io::Error::other)
        .with(|b: Vec<u8>| async move { Ok::<_, io::Error>(Message::Binary(b.into())) });
    let stream = stream.filter_map(|m| async move {
        match m {
            Ok(Message::Binary(b)) => Some(Ok(b.to_vec())),
            // Empty rather than skipped: WsIo treats an empty message as "no
            // bytes yet", but a `None` here would read as end-of-tunnel.
            Ok(_) => Some(Ok(Vec::new())),
            Err(e) => Some(Err(io::Error::other(e))),
        }
    });

    let io = TokioIo::new(wsio::WsIo::with_counters(
        Box::pin(sink),
        Box::pin(stream),
        traffic.bytes.clone(),
    ));
    // Keepalives, or a half-open tunnel (sleep, NAT drop) is never noticed:
    // the relay keeps routing sealed requests into it and they hang forever,
    // while this side sits in `serve_connection` believing it is up.
    let serve = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
        .timer(hyper_util::rt::TokioTimer::new())
        .keep_alive_interval(Duration::from_secs(30))
        .keep_alive_timeout(Duration::from_secs(20))
        .serve_connection(io, TowerToHyperService::new(app));
    // The keepalive timeout only *starts* a shutdown, and that shutdown writes
    // a GOAWAY into the same stalled socket, so a laptop back from sleep sat
    // here for twelve minutes. Dropping the future closes without writing.
    let t_up = Instant::now();
    let served = tokio::select! {
        r = serve => r.map_err(|e| err_chain(&e)),
        _ = rx_silence(traffic.bytes.clone()) => Err(format!(
            "nothing from the relay in {}s",
            RX_SILENCE.as_secs()
        )),
    };
    // The exact reason a live tunnel ended, decoded: a relay GOAWAY (its
    // keepalive gave up on us), a Reset, or an io break read differently, and
    // uptime plus bytes say whether it died busy or idle. Pairs by wall clock
    // with the relay's own "tunnel closed" line.
    let (rx, tx) = traffic.bytes.snapshot();
    if let Err(e) = &served {
        warn!(url = %cfg.url, up_s = t_up.elapsed().as_secs(), rx, tx, reason = %e,
              "ws tunnel carry ended");
    }
    traffic.disconnected();
    // Logged here rather than in `run`: this is the only scope that knows the
    // tunnel had come up, so a dropped tunnel can't be filed as a failed dial.
    crate::connlog::disconnected(&cfg.url, RELAY, "ws carry", served.clone().err());
    served.map_err(AppError::HttpError)
}

/// An error and its whole `source()` chain, ending with the deepest cause's
/// `Debug` — that is where an h2 error names its GOAWAY or RST reason code,
/// which `Display` hides behind a flat "http2 error".
fn err_chain<E: std::error::Error>(e: &E) -> String {
    let mut s = e.to_string();
    let mut cur: &dyn std::error::Error = e;
    while let Some(src) = cur.source() {
        s.push_str(" <- ");
        s.push_str(&src.to_string());
        cur = src;
    }
    s.push_str(&format!(" [{cur:?}]"));
    s
}

/// Both ends ping every 30s, the relay's while idle too, so a live tunnel
/// never goes this long without a byte arriving.
const RX_SILENCE: Duration = Duration::from_secs(90);

/// Resolves once no byte has arrived for [`RX_SILENCE`].
async fn rx_silence(bytes: Arc<wsio::Bytes>) {
    let rx = || bytes.rx.load(std::sync::atomic::Ordering::Relaxed);
    let (mut last, mut since) = (rx(), tokio::time::Instant::now());
    loop {
        tokio::time::sleep(RX_SILENCE / 3).await;
        let now = rx();
        if now != last {
            (last, since) = (now, tokio::time::Instant::now());
        } else if since.elapsed() >= RX_SILENCE {
            return;
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #[test]
    fn an_org_profile_refuses_every_relay_override() {
        let none = |_: &str| None;
        assert!(profile_locks(Some("wss://elsewhere.example"), false, false, none).is_ok());
        assert!(profile_locks(None, true, true, none).is_ok());
        assert!(profile_locks(Some("wss://elsewhere.example"), true, false, none).is_err());
        let seeds =
            |k: &str| (k == "AIHERD_SEED_CHANNELS").then(|| "https://x.example".to_string());
        assert!(profile_locks(None, true, false, seeds).is_err());
        assert!(profile_locks(None, false, false, seeds).is_ok());
        let quic = |k: &str| (k == "AIH_TUNNEL_QUIC").then(|| "1".to_string());
        assert!(
            profile_locks(None, false, true, quic).is_err(),
            "tailnet, bundled or not"
        );
        assert!(
            profile_locks(None, true, false, quic).is_ok(),
            "pinning alone keeps QUIC"
        );
    }
    #[test]
    fn isolated_socket_or_proxy_config_marks_scratch() {
        assert!(!scratch_mode("/run/aih.sock", "/run/aih.sock", false));
        assert!(scratch_mode("/tmp/test.sock", "/run/aih.sock", false));
        assert!(scratch_mode("/run/aih.sock", "/run/aih.sock", true));
    }

    use super::*;

    async fn quic_peer(answer: Option<&'static [u8]>) -> (quinn::Connection, quinn::Endpoint) {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
        let server = quinn::Endpoint::server(
            quinn::ServerConfig::with_single_cert(vec![cert.cert.der().clone()], key.into())
                .unwrap(),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(async move {
            let conn = server.accept().await.unwrap().await.unwrap();
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let mut len = [0u8; 4];
            recv.read_exact(&mut len).await.unwrap();
            let mut hello = vec![0u8; u32::from_be_bytes(len) as usize];
            recv.read_exact(&mut hello).await.unwrap();
            if let Some(welcome) = answer {
                send.write_all(&(welcome.len() as u32).to_be_bytes())
                    .await
                    .unwrap();
                send.write_all(welcome).await.unwrap();
            }
            std::future::pending::<()>().await;
        });
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client.set_default_client_config(
            quinn::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap(),
        );
        let conn = client.connect(addr, "localhost").unwrap().await.unwrap();
        (conn, client)
    }

    #[tokio::test]
    async fn quic_hello_gives_up_on_a_relay_that_never_welcomes() {
        let (conn, _client) = quic_peer(None).await;
        let start = Instant::now();
        let err = quic_hello(&conn, b"{}", Duration::from_millis(300))
            .await
            .err()
            .unwrap();
        assert!(err.contains("no welcome"), "{err}");
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[tokio::test]
    async fn quic_hello_returns_the_welcome() {
        let (conn, _client) = quic_peer(Some(br#"{"api":7}"#)).await;
        let welcome = quic_hello(&conn, b"{}", Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(welcome.api, 7);
    }

    /// Same host, same certificate, same port — only the transport differs, so
    /// the QUIC target comes off the `wss://` the WebSocket already uses.
    #[test]
    fn quic_dials_the_same_authority_as_the_websocket() {
        assert_eq!(
            quic_target("wss://oci01.aiherd.dev"),
            Some(("oci01.aiherd.dev".into(), 443))
        );
        assert_eq!(
            quic_target("wss://oci01.aiherd.dev/"),
            Some(("oci01.aiherd.dev".into(), 443))
        );
        assert_eq!(
            quic_target("ws://127.0.0.1:19901"),
            Some(("127.0.0.1".into(), 19901))
        );
        // The bracket comes off before the colon, or a v6 address is cut in
        // half at its own separator and the dial goes somewhere else entirely.
        assert_eq!(quic_target("wss://[::1]:8787"), Some(("::1".into(), 8787)));
        assert_eq!(quic_target("wss://[::1]"), Some(("::1".into(), 443)));
    }

    /// The whole fallback policy. Every arm here was chosen against a real
    /// failure: the first dial of a process must not be spent on a relay that
    /// may not answer, a withdrawn offer must take effect, and a block must not
    /// be cleared by a relay that has no idea what network we are on.
    /// The watchdog fires on a tunnel that has gone silent and never on one
    /// still delivering bytes, however slowly.
    #[tokio::test(start_paused = true)]
    async fn rx_silence_fires_only_when_nothing_arrives() {
        use std::sync::atomic::Ordering;
        let quiet = Arc::new(wsio::Bytes::default());
        let busy = Arc::new(wsio::Bytes::default());
        let feeder = busy.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(RX_SILENCE / 2).await;
                feeder.rx.fetch_add(1, Ordering::Relaxed);
            }
        });
        let horizon = RX_SILENCE * 4;
        assert!(tokio::time::timeout(horizon, rx_silence(quiet))
            .await
            .is_ok());
        assert!(tokio::time::timeout(horizon, rx_silence(busy))
            .await
            .is_err());
    }

    #[test]
    fn quic_is_tried_only_where_it_has_been_offered() {
        let now = Instant::now();

        // Never offered: the WebSocket, which is what the first dial of any
        // process gets and where the offer is learned.
        assert!(!wanted_from(None, now));
        assert!(wanted_from(Some(QuicNote::Offered), now));

        // Blocked is a fact about this network, and a laptop moves.
        let later = now + QUIC_RETRY;
        assert!(!wanted_from(Some(QuicNote::Blocked(later)), now));
        assert!(wanted_from(Some(QuicNote::Blocked(later)), later));

        assert_eq!(offer_transition(None, true), Some(QuicNote::Offered));
        // `--disable-quic-tunnel` on the relay, taking effect here.
        assert_eq!(offer_transition(Some(QuicNote::Offered), false), None);
        assert_eq!(
            offer_transition(Some(QuicNote::Blocked(later)), false),
            None
        );
        // An offer does not talk a block out of it.
        assert_eq!(
            offer_transition(Some(QuicNote::Blocked(later)), true),
            Some(QuicNote::Blocked(later))
        );
    }

    /// The QR sends a browser to the code origin and names the relay as data.
    /// The tunnel keeps dialling the relay itself, so the two URLs share a
    /// config field and nothing else.
    #[test]
    fn join_url_points_at_the_code_origin_not_the_relay() {
        let cfg = ProxyConfig {
            url: "wss://proxy.example".into(),
            secret: "the-tunnel-credential".into(),
            debug_url: None,
            debug_enabled: false,
        };
        assert_eq!(
            cfg.join_url("abc123"),
            "https://web.aiherd.dev/#s=abc123&p=proxy.example"
        );
        // What the QR carries is the pairing code it was handed, never this
        // herd's tunnel credential — which is the whole of design B.
        assert!(!cfg.join_url("abc123").contains("the-tunnel-credential"));
        assert_eq!(cfg.tunnel_url(), "wss://proxy.example/tunnel");

        // A port survives as data in the query, not as URL structure.
        let cfg = ProxyConfig {
            url: "ws://127.0.0.1:8787/".into(),
            secret: "y".into(),
            debug_url: None,
            debug_enabled: false,
        };
        assert_eq!(
            cfg.join_url("x"),
            "https://web.aiherd.dev/#s=x&p=127.0.0.1%3A8787"
        );
        assert_eq!(cfg.tunnel_url(), "ws://127.0.0.1:8787/tunnel");
    }

    #[test]
    fn secrets_are_long_and_not_repeated() {
        let a = new_secret().unwrap();
        let b = new_secret().unwrap();
        assert_eq!(a.len(), 64);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }

    /// `AIHERD_PROXY_CONFIG` is process-wide, so the tests that redirect it
    /// take turns — `relay_seed`'s included, since its cache path hangs off
    /// the same variable.
    pub(crate) use crate::relay_seed::TEST_ENV as ENV;

    #[tokio::test]
    async fn seed_discovery_starts_before_any_relay_connects() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let _g = ENV.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("aih-seed-start-{}", std::process::id()));
        aih_platform::private_dir(&dir).unwrap();
        std::env::set_var("AIHERD_PROXY_CONFIG", dir.join("proxy.json"));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        std::env::set_var(
            "AIHERD_SEED_CHANNELS",
            format!("http://{}/seed.json", listener.local_addr().unwrap()),
        );
        // No router: the walk cannot dial any relay, including production.
        // Discovery must still reach the independent seed channel.
        let task = tokio::spawn(run(
            crate::http_backend::Ctl::default(),
            ProxyConfig {
                url: "wss://unavailable.example".into(),
                secret: "test".into(),
                debug_url: None,
                debug_enabled: false,
            },
            crate::ohttp::Gateway::new(&"01".repeat(32), crate::http_backend::Ctl::default())
                .unwrap(),
            None,
        ));
        let request = tokio::time::timeout(Duration::from_secs(5), async {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0; 4096];
            let n = socket.read(&mut request).await.unwrap();
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                .await
                .unwrap();
            String::from_utf8_lossy(&request[..n]).into_owned()
        })
        .await;
        task.abort();
        let _ = task.await;
        std::env::remove_var("AIHERD_SEED_CHANNELS");
        std::env::remove_var("AIHERD_PROXY_CONFIG");
        let _ = std::fs::remove_dir_all(dir);
        assert!(request
            .expect("seed discovery waited for a live relay")
            .starts_with("GET /seed.json "));
    }

    /// The debug section, end to end on disk: it overrides the seed list while
    /// it is on, survives the dial path's own rewrite of `proxy.json`, and
    /// switching it off falls back to the seed list rather than to the relay it
    /// just used — which is the way "disable" would otherwise do nothing.
    #[test]
    fn the_debug_relay_overrides_the_seed_list_and_can_be_switched_off() {
        let _g = ENV.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("aih-tunnel-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        aih_platform::private_dir(&dir).unwrap();
        std::env::set_var("AIHERD_PROXY_CONFIG", dir.join("proxy.json"));

        // Nothing stored: the seed list answers, and it names a real relay.
        let seeds = resolve(None);
        assert!(!seeds.is_empty(), "the builtin seed list named no relay");
        assert!(seeds.iter().all(|u| u.starts_with("wss://")), "{seeds:?}");

        // Named outright: one candidate and no walk. This is what keeps a test
        // rig off the production relay the builtin list names.
        assert_eq!(
            resolve(Some("ws://127.0.0.1:19901")),
            vec!["ws://127.0.0.1:19901".to_string()]
        );

        set_debug(Some("wss://debug.example".into()), Some(true)).unwrap();
        assert_eq!(resolve(None), vec!["wss://debug.example".to_string()]);

        // Publishing in debug mode runs out of its own file, so proxy.json —
        // the settings-of-record and the real credential — is not touched at
        // all. That is what stops a debug session switching itself off, and
        // what stops the real walk inheriting a debug relay as its last-good.
        assert_eq!(
            config_path().file_name().unwrap(),
            "proxy-debug-debug.example.json"
        );
        let before = std::fs::read_to_string(base_config_path()).unwrap();
        let cfg = load_or_create("wss://debug.example").unwrap();
        assert_eq!(cfg.url, "wss://debug.example");
        assert_eq!(
            std::fs::read_to_string(base_config_path()).unwrap(),
            before,
            "a debug publish must not rewrite proxy.json"
        );
        // The credential is copied, not minted: a debug session is the same
        // herd to every paired client, only reachable somewhere else.
        assert_eq!(cfg.secret, settings().unwrap().secret);
        assert_eq!(resolve(None), vec!["wss://debug.example".to_string()]);

        // Off: back to the seed list — the debug session's own last-good was
        // never in proxy.json to be inherited — and the URL is still there to
        // switch back on.
        set_debug(None, Some(false)).unwrap();
        let cfg = settings().unwrap();
        assert_eq!(cfg.debug_url.as_deref(), Some("wss://debug.example"));
        assert!(!cfg.debug_enabled);
        assert_eq!(config_path(), base_config_path());
        assert_eq!(resolve(None), seeds);

        std::env::remove_var("AIHERD_PROXY_CONFIG");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_start_that_fails_after_the_identity_lock_stays_in_the_polled_state() {
        use std::os::unix::fs::PermissionsExt;
        let _g = ENV.lock().unwrap_or_else(|e| e.into_inner());
        let rig = tempfile::tempdir().unwrap();
        let dir = rig.path().join("writable");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o770)).unwrap();
        std::env::set_var("AIHERD_PROXY_CONFIG", dir.join("proxy.json"));
        let url = Some("ws://127.0.0.1:1");
        let refused = start(&crate::http_backend::Ctl::default(), url).await;
        let refused = refused.err().unwrap();
        let polled = state();
        stop().await;
        std::env::remove_var("AIHERD_PROXY_CONFIG");
        assert_eq!(polled.phase, "failed");
        assert_eq!(polled.error, Some(refused));
        assert_eq!(polled.url.as_deref(), Some("ws://127.0.0.1:1"));
    }

    /// The whole point of naming the lock after the relay: a herd debugging
    /// against a local relay must not be refused because the real herd holds
    /// the lock, and two debug herds pointed at different relays must not
    /// refuse each other — while two pointed at the *same* one still must.
    #[test]
    fn the_identity_lock_is_named_for_the_relay_being_debugged() {
        let _g = ENV.lock().unwrap_or_else(|e| e.into_inner());
        let rig = tempfile::tempdir().unwrap();
        let dir = rig.path().join("private");
        aih_platform::private_dir(&dir).unwrap();
        std::env::set_var("AIHERD_PROXY_CONFIG", dir.join("proxy.json"));

        let real = lock_path();
        assert_eq!(real.file_name().unwrap(), "proxy.lock");

        set_debug(Some("ws://192.168.1.26:19821".into()), Some(true)).unwrap();
        let a = lock_path();
        assert_eq!(
            a.file_name().unwrap(),
            "proxy-debug-192.168.1.26-19821.lock"
        );
        assert_ne!(a, real);

        set_debug(Some("ws://192.168.1.26:19822".into()), None).unwrap();
        let b = lock_path();
        assert_ne!(a, b);

        // Same relay, same lock — the single-holder rule still holds within a
        // debug session, which is what stops two of them fighting over one id.
        set_debug(Some("ws://192.168.1.26:19821".into()), None).unwrap();
        assert_eq!(lock_path(), a);

        // Switched off, the real lock comes back untouched.
        set_debug(None, Some(false)).unwrap();
        assert_eq!(lock_path(), real);

        // And the lock still refuses a second holder of the same name.
        let held = lock_identity_at(&a).unwrap();
        assert!(lock_identity_at(&a).is_err());
        drop(held);

        std::env::remove_var("AIHERD_PROXY_CONFIG");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_relay_address_becomes_a_filename() {
        assert_eq!(relay_slug("ws://192.168.1.26:19821"), "192.168.1.26-19821");
        assert_eq!(relay_slug("wss://relay.example/"), "relay.example");
        assert_eq!(relay_slug("wss://[::1]:8787"), "1-8787");
        // A degenerate address must still name a file rather than a bare dash
        // or nothing at all, or the lock path collapses onto its directory.
        assert_eq!(relay_slug(""), "unnamed");
        for u in ["wss://", "://:", "-"] {
            let s = relay_slug(u);
            assert!(
                !s.is_empty() && !s.contains('/') && !s.contains(':'),
                "{u} -> {s}"
            );
        }
    }

    #[test]
    fn constant_time_eq_still_compares_correctly() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
        assert!(!constant_time_eq(b"", b"x"));
        assert!(constant_time_eq(b"", b""));
    }

    #[test]
    fn identity_lock_is_exclusive_and_names_the_holder() {
        let rig = tempfile::tempdir().unwrap();
        let dir = rig.path().join("private");
        aih_platform::private_dir(&dir).unwrap();
        let path = dir.join("proxy.lock");
        let held = lock_identity_at(&path).expect("first lock");
        let refused = lock_identity_at(&path).expect_err("second lock must fail");
        #[cfg(unix)]
        {
            assert!(
                refused.contains(&format!("pid {}", std::process::id())),
                "{refused}"
            );
            assert!(refused.contains("AIHERD_PROXY_CONFIG"), "{refused}");
        }
        #[cfg(windows)]
        assert!(
            refused.contains("another herd holds this relay identity"),
            "{refused}"
        );
        drop(held);
        lock_identity_at(&path).expect("released lock must be takeable");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Anything that isn't a number a relay stamped is zero — a relay old
    /// enough to predate the header reads the same as one that sent nonsense,
    /// and zero is outside every range this build will ever accept.
    #[test]
    fn an_unreadable_relay_version_is_the_oldest_one() {
        assert_eq!(relay_api(None), 0);
        assert_eq!(relay_api(Some("")), 0);
        assert_eq!(relay_api(Some("nope")), 0);
        assert_eq!(relay_api(Some("1.0")), 0);
        assert_eq!(relay_api(Some("-1")), 0);
        assert_eq!(relay_api(Some("1")), 1);
        assert_eq!(relay_api(Some(" 2 ")), 2);
    }

    /// Both ends of the range are refusals, and each names a different fix: a
    /// relay below it needs upgrading, one above it means this herd does.
    #[test]
    fn only_a_relay_inside_the_range_is_spoken_to() {
        assert!(!speaks_relay_api(0), "a relay predating the header");
        for api in MIN_RELAY_API..=MAX_RELAY_API {
            assert!(speaks_relay_api(api), "{api}");
        }
        assert!(
            !speaks_relay_api(MAX_RELAY_API + 1),
            "a relay newer than this build"
        );
        assert!(
            MIN_RELAY_API > 0,
            "0 is reserved for a relay that said nothing"
        );
    }
    #[test]
    fn relay_state_carries_sign_in_and_account() {
        let mut s = RelayServeStateJson::off();
        with_sign_in(
            &mut s,
            aih_auth::client::SignIn {
                required: true,
                url: Some("https://auth.aiherd.dev/activate".into()),
                code: Some("12345-ABCDE".into()),
                ..Default::default()
            },
        );
        assert_eq!(s.sign_in_required, Some(true));
        assert_eq!(s.sign_in_code.as_deref(), Some("12345-ABCDE"));
        let mut s = RelayServeStateJson::off();
        with_sign_in(
            &mut s,
            aih_auth::client::SignIn {
                account: Some(aih_auth::client::Account {
                    id: "acct".into(),
                    provider: "github".into(),
                    display: "alice".into(),
                    emails: vec![],
                }),
                ..Default::default()
            },
        );
        assert_eq!(s.sign_in_required, Some(false));
        assert_eq!(s.account_name.as_deref(), Some("alice"));
        assert_eq!(s.account_provider.as_deref(), Some("github"));
        s.connected_since = Some(123);
        with_sign_in(
            &mut s,
            aih_auth::client::SignIn {
                required: true,
                error: Some("Cloud sign-in was rejected. Sign in again.".into()),
                ..Default::default()
            },
        );
        assert_eq!(s.sign_in_required, Some(true));
        assert!(s.account_id.is_none());
        assert!(s.account_name.is_none());
        assert!(s.account_provider.is_none());
        assert!(s.connected_since.is_none());
        assert_eq!(s.error, s.sign_in_error);
    }
    #[test]
    fn automatic_login_requires_an_explicit_secure_relay_rejection() {
        let body = br#"{"error":"login_required"}"#;
        assert!(relay_requests_login("wss://relay.example", 401, Some(body)));
        assert!(!relay_requests_login("ws://relay.example", 401, Some(body)));
        assert!(!relay_requests_login(
            "wss://relay.example",
            403,
            Some(body)
        ));
        assert!(!relay_requests_login("wss://relay.example", 401, None));
        assert!(!relay_requests_login(
            "wss://relay.example",
            401,
            Some(b"unauthorized")
        ));
    }
}

#[cfg(windows)]
fn lock_identity_at(path: &std::path::Path) -> std::result::Result<std::fs::File, String> {
    if let Some(p) = path.parent() {
        aih_platform::private_dir(p).map_err(|e| e.to_string())?;
    }
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map_err(|e| e.to_string())?;
    f.try_lock()
        .map_err(|e| format!("another herd holds this relay identity: {e}"))?;
    Ok(f)
}
