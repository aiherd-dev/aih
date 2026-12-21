//! Optional extra HTTP listeners on chosen interface + port pairs, started
//! and stopped from the settings UI at runtime. The default transport (unix
//! socket or `--port`) is untouched; each listener serves a clone of the same
//! router, tagged so SSE connections through it can be counted as clients.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use axum::response::IntoResponse;
use axum::{Extension, Router};
use serde::{Deserialize, Serialize};
use tokio::sync::{watch, Notify};
use tracing::{info, warn};
use typeshare::typeshare;

#[derive(Serialize, Deserialize, Clone)]
#[typeshare]
pub struct HttpListenerConfigJson {
    pub ip: String,
    pub port: u16,
    pub enabled: bool,
    /// Applied for this run only; save() strips these before writing to disk.
    #[serde(default)]
    pub ephemeral: bool,
    /// Which way out this listener is, for traffic accounting: `tailscale`. Absent means derive
    /// it from the address, which is what every hand-added row does.
    #[serde(default)]
    pub via: Option<String>,
    /// Serve this listener without pairing. False — pairing required — is the
    /// default for every listener, loopback and serve sessions included; only
    /// the unix socket is unguarded, and it is not configured here at all.
    /// `open` was the pre-rename name, honoured so a hand-edited http.json
    /// escape hatch keeps working.
    #[serde(default, alias = "open")]
    pub no_auth: bool,
}

/// Wire and disk shape alike: what the settings UI posts is what persists.
#[derive(Serialize, Deserialize, Clone, Default)]
#[typeshare]
pub struct HttpBackendConfigJson {
    pub listeners: Vec<HttpListenerConfigJson>,
}

pub fn config_path() -> PathBuf {
    // Overridable for the same reason as AIHERD_PROXY_CONFIG: a test run must
    // not leave a config the real app auto-starts listeners from.
    if let Ok(p) = std::env::var("AIHERD_HTTP_CONFIG") {
        return PathBuf::from(p);
    }
    aih_platform::root(aih_platform::Root::Config).join("http.json")
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct NotificationScope {
    pub scope: String,
    pub local_scope: Option<String>,
}

#[derive(Deserialize, Serialize)]
struct LocalNotificationScope {
    scope: String,
}

fn notification_scope_path(http_config: &std::path::Path) -> PathBuf {
    http_config.with_extension("notification-scope.json")
}

fn notification_scope_at(
    path: &std::path::Path,
    canonical: Option<String>,
) -> std::io::Result<NotificationScope> {
    let load = || -> std::io::Result<Option<LocalNotificationScope>> {
        let Some(record) = crate::private_record::json_optional::<LocalNotificationScope>(
            path,
            crate::private_record::CONFIG_LIMIT,
        )?
        else {
            return Ok(None);
        };
        if !record.scope.strip_prefix("local-").is_some_and(|id| {
            id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        }) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid local notification scope",
            ));
        }
        Ok(Some(record))
    };

    let local_scope = load()?.map(|record| record.scope);
    if let Some(scope) = canonical.or_else(|| local_scope.clone()) {
        return Ok(NotificationScope { scope, local_scope });
    }
    if let Some(parent) = path.parent().filter(|dir| !dir.exists()) {
        aih_platform::private_dir(parent)?;
    }
    let _lock = aih_platform::Lock::acquire(&path.with_extension("lock"))?;
    let record = match load()? {
        Some(record) => record,
        None => {
            let record = LocalNotificationScope {
                scope: format!("local-{}", aih_ohttp::hex(&aih_ohttp::rand_bytes::<16>())),
            };
            aih_platform::atomic_write(path, &serde_json::to_vec(&record)?)?;
            record
        }
    };
    Ok(NotificationScope {
        scope: record.scope.clone(),
        local_scope: Some(record.scope),
    })
}

pub fn load() -> HttpBackendConfigJson {
    load_at(&config_path())
}

fn load_at(path: &PathBuf) -> HttpBackendConfigJson {
    load_checked(path).unwrap_or_else(|error| {
        warn!(path = %path.display(), %error, "cannot load private HTTP configuration");
        Default::default()
    })
}

fn load_checked(path: &std::path::Path) -> std::io::Result<HttpBackendConfigJson> {
    let Some(raw) =
        crate::private_record::read_optional(path, crate::private_record::CONFIG_LIMIT)?
    else {
        return Ok(Default::default());
    };
    if let Ok(cfg) = serde_json::from_slice(&raw) {
        return Ok(cfg);
    }
    // Pre-multi-listener shape (a single {ip, port, enabled} object): a
    // listener the user enabled must survive the upgrade, not silently drop.
    #[derive(Deserialize)]
    struct Old {
        ip: String,
        port: u16,
        enabled: bool,
    }
    match serde_json::from_slice::<Old>(&raw) {
        Ok(o) => Ok(HttpBackendConfigJson {
            listeners: vec![HttpListenerConfigJson {
                ip: o.ip,
                port: o.port,
                enabled: o.enabled,
                ephemeral: false,
                no_auth: false,
                via: None,
            }],
        }),
        Err(_) => Err(std::io::Error::other("invalid private HTTP configuration")),
    }
}

pub fn save(cfg: &HttpBackendConfigJson) -> std::io::Result<()> {
    save_at(&config_path(), cfg)
}

fn save_at(path: &PathBuf, cfg: &HttpBackendConfigJson) -> std::io::Result<()> {
    let persisted = HttpBackendConfigJson {
        listeners: cfg
            .listeners
            .iter()
            .filter(|l| !l.ephemeral)
            .cloned()
            .collect(),
    };
    aih_platform::atomic_write(path, &serde_json::to_vec_pretty(&persisted)?)
}

/// IPv4 addresses of this machine's interfaces — the choices the settings UI
/// offers for where to bind. Loopback first (the secure default), the
/// catchall last: everything after 127.0.0.1 is an unauthenticated exposure.
#[cfg(unix)]
pub fn local_ips() -> Vec<String> {
    let mut out = vec!["127.0.0.1".to_string()];
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 {
            out.push("0.0.0.0".to_string());
            return out;
        }
        let mut cur = ifap;
        while !cur.is_null() {
            let ifa = &*cur;
            if !ifa.ifa_addr.is_null() && (*ifa.ifa_addr).sa_family as i32 == libc::AF_INET {
                let sin = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                let ip = std::net::Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)).to_string();
                if !out.contains(&ip) {
                    out.push(ip);
                }
            }
            cur = ifa.ifa_next;
        }
        libc::freeifaddrs(ifap);
    }
    out.push("0.0.0.0".to_string());
    out
}

/// Stands in for the tailnet address in a listener's `ip`, resolved at bind
/// time by `start()`.
pub const TAILSCALE: &str = "tailscale";

/// Where a listener's bytes get counted when it carries no label of its own.
/// One bucket per kind of address, not per port: two LAN rows are one way out.
fn via_for(ip: &str) -> String {
    match ip {
        TAILSCALE => "tailscale".into(),
        "127.0.0.1" | "::1" | "localhost" => "local".into(),
        _ => "lan".into(),
    }
}

/// Tailscale hands every node an address out of 100.64.0.0/10, the CGNAT range.
fn is_cgnat(ip: &str) -> bool {
    ip.parse::<std::net::Ipv4Addr>()
        .is_ok_and(|a| a.octets()[0] == 100 && (64..128).contains(&a.octets()[1]))
}

/// This machine's tailnet address, if it is on one — the interface walk already
/// found it, so no daemon or CLI is involved.
pub fn tailscale_ip() -> Option<String> {
    local_ips().into_iter().find(|ip| is_cgnat(ip))
}

/// One dashboard on a listener: the address it dialled from, and the paired
/// device name behind its token when there is one (an unguarded listener, or
/// the pairing screen itself, has no name to show).
#[derive(Serialize, Clone)]
#[typeshare]
pub struct HttpClientJson {
    pub ip: String,
    pub name: Option<String>,
}

/// Who is connected through one listener's router copy. Layered onto that copy
/// only, so the SSE handler can tell these clients apart from socket/tunnel
/// ones.
#[derive(Clone)]
pub struct SseClients(pub Arc<Mutex<HashMap<u64, HttpClientJson>>>);

pub struct ClientGuard(Arc<Mutex<HashMap<u64, HttpClientJson>>>, u64, String);

impl Drop for ClientGuard {
    fn drop(&mut self) {
        self.0.lock().unwrap().remove(&self.1);
        crate::connlog::disconnected("dashboard", &self.2, "SSE /api/events", None);
    }
}

pub fn client_guard(
    clients: Arc<Mutex<HashMap<u64, HttpClientJson>>>,
    ip: String,
    name: Option<String>,
) -> ClientGuard {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let id = NEXT.fetch_add(1, Ordering::Relaxed) as u64;
    let who = match &name {
        Some(n) => format!("{n} watching from {ip}"),
        None => format!("an unnamed device watching from {ip}"),
    };
    crate::connlog::connected("dashboard", &who, "SSE /api/events");
    clients
        .lock()
        .unwrap()
        .insert(id, HttpClientJson { ip, name });
    ClientGuard(clients, id, who)
}

/// Which way out a request came in on, attached to each transport's router
/// copy at the same place its traffic counters are registered — so the latency
/// histogram is keyed the same as the byte counters and the two graphs line up.
/// Absent on the unix socket, which is the local surface.
#[derive(Clone)]
pub struct ViaTag(pub String);

#[derive(Clone)]
pub struct Tunneled;

/// The address a request arrived from, attached per connection by the accept
/// loop — the hand-rolled hyper serve has no ConnectInfo of its own.
#[derive(Clone)]
pub struct PeerIp(pub String);

/// The paired device behind the presented token, attached by `check_auth`.
#[derive(Clone)]
pub struct ClientName(pub String);

/// Which device row a listener's request authenticated as. The sealed path has
/// no need of it — the gateway stamps `x-aih-device` there.
#[derive(Clone)]
pub struct DeviceId(pub String);

/// What [`Ctl::set_push`] did.
#[derive(PartialEq, Eq, Debug)]
pub enum SetPush {
    /// A new or different address, now on disk.
    Stored,
    /// The same address this row already had.
    Unchanged,
    NoSuchDevice,
    PersistenceError(String),
}

/// Where a credential came from. Internal: nothing on the wire says it, a
/// client can neither see nor influence it, and with `DeviceState` it decides
/// which routes that credential may reach (§4).
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
#[typeshare]
pub enum DeviceOrigin {
    /// A short-lived secret that was on a QR pane. It may only ever ask to
    /// pair, and one approval retires it.
    Qr,
    /// Minted by the herd and handed to a device over an already-sealed
    /// channel. Everything a paired client holds is one of these.
    Rotated,
    /// A bearer token for the listener transports (LAN, tailscale).
    /// Never a candidate at the OHTTP gateway: that path is PSK-only, and a
    /// device that wants relay access pairs from a QR like any other.
    Local,
    /// The herd's account sign-in secret: published (minus its signing key)
    /// to auth.aiherd.dev, it may only reach `/v1/oauth/pair`.
    Account,
    Invite,
    #[serde(rename = "invite_grant")]
    InviteGrant,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
#[typeshare]
pub enum DeviceState {
    Live,
    /// A QR secret that has left the screen: no new pairing requests, but the
    /// pending children it already minted stay approvable (§3).
    Retired,
    /// A QR secret a pairing has been approved from. Reaches nothing, and
    /// presenting it later is worth surfacing.
    Spent,
}

impl DeviceOrigin {
    fn ephemeral(self) -> bool {
        matches!(self, Self::Qr | Self::Invite | Self::InviteGrant)
    }
    fn pairing_code(self) -> bool {
        matches!(self, Self::Qr | Self::Account | Self::Invite)
    }
}

/// Everything the herd can honestly say about how a credential got in.
///
/// The split that matters is observed versus claimed and it is structural
/// here, not a UI convention: `AuthTokenJson.name`/`platform`/`user_agent` are
/// strings the claimant chose, and everything in this struct is something the
/// herd watched happen.
#[derive(Serialize, Deserialize, Clone, Default)]
#[typeshare]
pub struct DeviceProvenanceJson {
    #[typeshare(serialized_as = "I54")]
    pub requested_at: u64,
    #[typeshare(serialized_as = "I54")]
    pub approved_at: u64,
    /// The approver's `device_id`, or absent when the approval came off the
    /// unix socket — which is this user on this machine, not a device.
    pub approved_by: Option<String>,
    /// Its label at that moment, snapshotted: approvers get renamed and
    /// revoked, and the trail has to survive it.
    pub approved_by_name: String,
    /// The transport the approval arrived on: `socket`, `relay`, a listener.
    pub approved_via: String,
    pub failed_pin_attempts: u32,
    pub pair_id: String,
    /// Which QR secret admitted this device, and what was known about it.
    pub code_id: Option<String>,
    #[typeshare(serialized_as = "I54")]
    pub code_minted_at: u64,
    pub code_minted_by: Option<String>,
    /// How long that code had been on screen when it was scanned, ms.
    #[typeshare(serialized_as = "I54")]
    pub code_shown_for: u64,
}

/// One row of the device list. The credential itself is *not* here.
///
/// It used to be: `token` doubled as the identity, on the premise that every
/// paired device sat on the LAN and so was equally trusted. That premise is
/// gone — devices reach this list over the relay and any of them can admit
/// more — so a list carrying raw secrets would let every device read every
/// other device's credential and make revoking a thief meaningless.
#[derive(Serialize, Clone)]
#[typeshare]
pub struct AuthTokenJson {
    /// Stable for the life of the device: it survives every rotation, so it
    /// and not the bearer value is what revocation and the list key on.
    pub device_id: String,
    /// sha256 of the *current* secret, which changes on every rotation. For
    /// naming a credential in a log without printing it.
    pub secret_id: String,
    pub origin: DeviceOrigin,
    pub state: DeviceState,
    /// Claimed by the device. Render as claimed.
    pub name: String,
    /// Claimed by the device.
    pub platform: String,
    /// Claimed by the device.
    pub user_agent: String,
    /// The address the pairing request arrived from, when the herd could see
    /// one: a listener knows its peer, and the sealed relay path does not —
    /// nothing inside the envelope carries it, and the relay's word for it is
    /// not worth recording. Empty means "not observed", never "unknown host",
    /// which is most of the point of recording it at all.
    pub first_seen_ip: String,
    #[typeshare(serialized_as = "I54")]
    pub approved_at: u64,
    #[typeshare(serialized_as = "I54")]
    pub last_seen: u64,
    pub rotations: u32,
    #[typeshare(serialized_as = "I54")]
    pub last_rotated_at: u64,
    pub provenance: DeviceProvenanceJson,
}

/// A credential the herd has issued. One table, three kinds of row: `origin`
/// says which, and only this side of the process ever sees `secret`.
#[derive(Serialize, Deserialize, Clone)]
struct Device {
    device_id: String,
    secret: String,
    /// A persisted proposal, repeated until an authenticated request uses it.
    /// The current secret never expires while this handoff is unacknowledged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    next_secret: Option<String>,
    /// The secret replaced by an acknowledged rotation, accepted until
    /// `prev_until` so requests already in flight can finish the handoff.
    #[serde(default)]
    prev: Option<String>,
    #[serde(default)]
    prev_until: u64,
    origin: DeviceOrigin,
    state: DeviceState,
    /// The QR row this one was minted from, for `origin = rotated`.
    #[serde(default)]
    minted_from: Option<String>,
    name: String,
    platform: String,
    #[serde(default)]
    user_agent: String,
    #[serde(default)]
    first_seen_ip: String,
    #[serde(alias = "approved_at")]
    created_at: u64,
    #[serde(default)]
    last_seen: u64,
    #[serde(default)]
    rotations: u32,
    #[serde(default)]
    last_rotated_at: u64,
    #[serde(default)]
    prov: DeviceProvenanceJson,
    #[serde(default)]
    push: Push,
    #[serde(default)]
    oauth: Option<crate::account_admission::Binding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    inherited_enrollments: Vec<String>,
    /// The sponsored attempt applied to this account row and its device table.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    invite_attempt: Option<String>,
    /// The name chosen for an invite or applied to this herd's account row.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    herd_name: Option<String>,
}

/// One row of [`Ctl::push_targets`], which is what `crate::push` walks.
pub struct PushTarget {
    pub device_id: String,
    pub token: String,
    pub platform: String,
    pub env: String,
    /// Whether this device wants a push for a pane that *finished*, as its own
    /// Settings answer. A tray banner cannot be refused by app code once the
    /// system has drawn it, so the choice has to be made here.
    pub done: bool,
    /// How loud each kind should be on *this* device: `"alert"`, `"quiet"` or
    /// `"silent"`. Same reason as `done` — the system has drawn the banner
    /// before app code sees it, so the answer has to travel with the address.
    pub question_level: String,
    pub done_level: String,
    /// Empty for an app that cannot open the Inbox from a tap; it is also the
    /// only record of which builds can.
    pub inbox_level: String,
    pub last_seen: u64,
}

impl PushTarget {
    /// The level this device chose for one kind.
    pub fn level(&self, kind: crate::push::Kind) -> &str {
        match kind {
            crate::push::Kind::Question => &self.question_level,
            crate::push::Kind::Done => &self.done_level,
            crate::push::Kind::Inbox => &self.inbox_level,
        }
    }
}

/// Where this device's OS can reach it while the app is closed. Empty until
/// the device offers one, and re-offered on every connect because neither
/// provider lets you cache it — Apple reissues on restore, on reinstall and on
/// a new device. Nothing sends to it yet; see `docs/push.md`.
fn yes() -> bool {
    true
}

#[derive(Serialize, Deserialize, Clone, PartialEq)]
struct Push {
    /// An APNs device token or an FCM registration token.
    token: String,
    platform: String,
    /// The device's own "…and when a pane finishes" answer. Defaults to true
    /// for a row written before the field existed, which is what the apps
    /// default to as well.
    #[serde(default = "yes")]
    done: bool,
    /// Per-kind loudness, as the device's Settings answer. Empty means the
    /// sender's own default for that kind, which is what an older app leaves.
    #[serde(default)]
    question_level: String,
    #[serde(default)]
    done_level: String,
    #[serde(default)]
    inbox_level: String,
    /// iOS only, and the one field that cannot be guessed: a debug build's
    /// token is valid against APNs sandbox and nowhere else.
    env: String,
}

impl Default for Push {
    fn default() -> Self {
        Self {
            token: String::new(),
            platform: String::new(),
            done: true,
            question_level: String::new(),
            done_level: String::new(),
            inbox_level: String::new(),
            env: String::new(),
        }
    }
}

impl Device {
    fn rotation_due(&self, now: u64) -> bool {
        self.next_secret.is_none()
            && now.saturating_sub(self.last_rotated_at.max(self.created_at)) > ROTATE_AFTER_MS
    }

    fn rekey_for(&self, presented: &str) -> Option<String> {
        let target = self.next_secret.as_ref().unwrap_or(&self.secret);
        (!crate::tunnel::constant_time_eq(presented.as_bytes(), target.as_bytes()))
            .then(|| target.clone())
    }

    fn wire(&self) -> AuthTokenJson {
        AuthTokenJson {
            device_id: self.device_id.clone(),
            secret_id: secret_id(&self.secret),
            origin: self.origin,
            state: self.state,
            name: self.name.clone(),
            platform: self.platform.clone(),
            user_agent: self.user_agent.clone(),
            first_seen_ip: self.first_seen_ip.clone(),
            approved_at: self.created_at,
            last_seen: self.last_seen,
            rotations: self.rotations,
            last_rotated_at: self.last_rotated_at,
            provenance: self.prov.clone(),
        }
    }
}

pub use crate::util::secret_id;

/// One candidate credential the OHTTP gateway may try a sealed request
/// against, and what it is allowed to reach if it opens (§4).
#[derive(Clone)]
pub struct Candidate {
    pub secret: String,
    pub secret_id: String,
    pub device_id: String,
    pub origin: DeviceOrigin,
    pub state: DeviceState,
    /// Set on a pending credential: it may reach `/api/pair/wait` for this
    /// pairing and no other.
    pub pair_id: Option<String>,
}

/// A pairing attempt as the local approver sees it. The PIN is deliberately
/// absent: it lives only on the requesting device's screen, and typing it
/// here is what proves the approver is looking at that device.
#[derive(Serialize, Deserialize, Clone)]
#[typeshare]
pub struct PairRequestJson {
    pub pair_id: String,
    /// Claimed by the device. So are `platform` and `user_agent`.
    pub name: String,
    pub platform: String,
    pub user_agent: String,
    /// Observed: which transport the ask arrived on — `socket`, `relay`, a
    /// listener. A crowded pending list is only safe to act on if the approver
    /// can tell the claims from the evidence.
    pub via: String,
    /// Observed: the QR code it was sealed under, absent on the listener path.
    pub code_id: Option<String>,
    #[typeshare(serialized_as = "I54")]
    pub requested_at: u64,
}

#[derive(Clone)]
pub enum PairState {
    Pending,
    /// The word only. What used to ride here was the credential itself,
    /// because a `Set-Cookie` cannot land mid-stream; the credential now
    /// travels as a rekey directive on the *request* that started the pairing,
    /// so nothing secret goes down this stream any more.
    Approved,
    Denied(String),
}

/// A pairing awaiting a human.
///
/// ponytail: the pending credential lives here rather than as a `pending` row
/// in the device table — one store per lifetime stage, one sweep, and promotion
/// is the insert. §1's table describes the same states, split differently.
struct PendingPair {
    invite: bool,
    pin: Option<String>,
    reveal: Option<RevealState>,
    info: PairRequestJson,
    attempts: u8,
    /// Wall clock, ms. Not `Instant`: on Apple that is `CLOCK_UPTIME_RAW` and
    /// does not advance while the machine sleeps, so a laptop shut for an hour
    /// woke with every pairing request still inside its TTL.
    created: u64,
    /// The secret this device switches to, minted at request time and made
    /// live by approval. `None` for the bearer-token listener path.
    minted: Option<String>,
    /// The QR or Account row the request came through.
    minted_from: Option<String>,
    /// The peer the ask came from, when the herd could see one.
    peer_ip: String,
    binding: Option<crate::account_admission::Binding>,
    tx: watch::Sender<PairState>,
}

struct RevealState {
    secret: [u8; 32],
    commit: String,
    n_h: [u8; 32],
    revealed: bool,
}

/// What `pair_request` hands back.
pub struct PairStarted {
    pub pair_id: String,
    pub pin: Option<String>,
    pub nonce: Option<String>,
    /// The secret the device must switch to, on the sealed path. It is
    /// `pending` until a human approves: it may reach `/api/pair/wait` for this
    /// pairing and nothing else.
    pub rekey: Option<String>,
    /// Where to send it once paired — the herd's canonical id, so the transient
    /// QR id can be released.
    pub canonical_id: Option<String>,
}

const PAIR_TTL_MS: u64 = 120_000;
const MAX_PENDING: usize = 5;
/// Beneath the global cap, and per QR code: `MAX_PENDING` alone let five
/// requests from one photographed code deny the legitimate device its slot.
const MAX_PENDING_PER_CODE: usize = 3;
// Anonymous listeners cannot consume the slots reserved for QR/account pairing.
const MAX_PENDING_DIRECT: usize = 2;
const MAX_DIRECT_PER_PEER: usize = 1;
const MAX_DIRECT_ATTEMPTS_PER_PEER: usize = 3;
const MAX_DIRECT_PEERS: usize = 256;
const MAX_ATTEMPTS: u8 = 3;
/// How long a QR secret stays scannable. It rotates off the pane at this age;
/// children it already minted stay approvable for their own `PAIR_TTL_MS`.
pub const CODE_TTL_MS: u64 = 5 * 60_000;
const INVITE_TTL_MS: u64 = 600_000;
const INVITE_GRANT_TTL_MS: u64 = 120_000;
const MAX_INVITE_CODES: usize = 3;

/// Grace starts only after a request proves receipt of the proposed secret.
const REKEY_GRACE_MS: u64 = 10 * 60_000;
/// Background rotation (§"Lifetimes"). It detects a copy that is not being
/// exercised concurrently — whoever rotates first leaves the other holding a
/// spent secret — and nothing at all when the attacker is the active one.
const ROTATE_AFTER_MS: u64 = 30 * 24 * 3600 * 1000;
/// Device-name prefix the removed serve self-pair path minted under. Nothing
/// writes it any more; init_tokens still sweeps it so tokens left on disk by
/// an older build don't stay valid forever.
const TOFU_NAME: &str = "serve first client";

fn tokens_path() -> PathBuf {
    if cfg!(target_os = "macos") || std::env::var_os("AIHERD_HTTP_CONFIG").is_some() {
        config_path().with_file_name("http_tokens.json")
    } else {
        aih_platform::root(aih_platform::Root::Data).join("http_tokens.json")
    }
}

/// Legacy macOS app directories can be 0750/0755. Preserve that layout while
/// creating the replacement credential file as 0600 from the first byte.
/// Group/other-writable directories and substituted records are refused.
#[cfg(unix)]
fn write_tokens(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
    let dir = path
        .parent()
        .ok_or_else(|| std::io::Error::other("missing token directory"))?;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    let meta = std::fs::symlink_metadata(dir)?;
    if !meta.is_dir() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o022 != 0 {
        return Err(std::io::Error::other(
            "token directory must be user-owned and not writable by others",
        ));
    }
    if path.symlink_metadata().is_ok() {
        aih_platform::read_private(path)?;
    }
    let tmp = dir.join(format!(".http-tokens-{}.tmp", aih_auth::crypto::random()));
    let result = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::rename(&tmp, path)?;
        std::fs::File::open(dir)?.sync_all()
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(tmp);
    }
    result
}

#[cfg(windows)]
fn write_tokens(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    aih_platform::atomic_write(path, bytes)
}

fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

struct Running {
    /// The traffic key this listener registered under, kept so its teardown
    /// can be logged against the same way out its start was.
    via: String,
    /// This listener's way out, so stopping it can close the session it opened.
    /// Two listeners sharing a `via` share one set of counters, so stopping
    /// either clears `connected_since` while the other still serves.
    traffic: Arc<crate::traffic::Counters>,
    /// Sending true tears down the accept loop and every open connection.
    stop: watch::Sender<bool>,
    clients: Arc<Mutex<HashMap<u64, HttpClientJson>>>,
    /// What the live router was built with; apply() restarts on a change.
    no_auth: bool,
    /// What the kernel handed out, which differs from the configured port
    /// only when that was 0.
    port: u16,
}

#[derive(Clone)]
pub struct Ctl {
    /// The main router, cloned in after construction (state and handlers live
    /// in web.rs; this module only needs something to serve).
    router: Arc<OnceLock<Router>>,
    /// Live listeners, keyed "ip:port".
    running: Arc<Mutex<HashMap<String, Running>>>,
    /// Last config passed to apply() — the in-memory source of truth for GET,
    /// since ephemeral entries never round-trip through disk.
    config: Arc<Mutex<HttpBackendConfigJson>>,
    /// Last real bind failures from apply(), retained for status polling.
    bind_errors: Arc<Mutex<HashMap<String, String>>>,
    /// Every credential the herd has issued, mirrored to http_tokens.json
    /// (chmod 0600). QR secrets are rows in here too — `origin` says which.
    tokens: Arc<Mutex<Vec<Device>>>,
    token_path: PathBuf,
    /// Lock before taking a snapshot, through atomic replacement. Otherwise a
    /// slow older snapshot can overwrite a completed revocation.
    token_write: Arc<Mutex<()>>,
    /// Bumped on every mutation, so the gateway can cache derived keys per
    /// candidate and rebuild only when the table actually moved.
    generation: Arc<AtomicUsize>,
    /// Wake open responses when credentials change, including idle streams.
    credentials_changed: Arc<watch::Sender<()>>,
    /// Pairing attempts awaiting a human's PIN.
    pending: Arc<Mutex<HashMap<String, PendingPair>>>,
    direct_attempts: Arc<Mutex<HashMap<String, Vec<u64>>>>,
    /// Bearer tokens minted by an approved *listener* pairing, waiting for the
    /// requester's wait stream to collect them. Sealed clients need no such
    /// hand-off: their credential rode the rekey directive.
    local_token: Arc<Mutex<HashMap<String, String>>>,
    /// The pending list as a watch channel: local UIs get replay-on-connect
    /// and change pushes from the same subscription.
    pending_watch: Arc<watch::Sender<Vec<PairRequestJson>>>,
    /// Fired when the set of live QR codes changes — minted, spent, denied.
    /// `qr_id_loop` waits on this instead of re-reading the table on a timer:
    /// every one of those edges happens in this process. The one edge that is
    /// not an event is code expiry. The reconciler waits for its deadline
    /// using [`Ctl::next_code_ttl_ms`].
    codes_changed: Arc<Notify>,
    pub(crate) invites: crate::invite::State,
    inbox_root: Option<PathBuf>,
}

impl Default for Ctl {
    fn default() -> Self {
        Self {
            router: Default::default(),
            running: Default::default(),
            config: Default::default(),
            bind_errors: Default::default(),
            tokens: Default::default(),
            token_path: tokens_path(),
            token_write: Default::default(),
            generation: Default::default(),
            credentials_changed: Arc::new(watch::channel(()).0),
            pending: Default::default(),
            direct_attempts: Default::default(),
            local_token: Default::default(),
            pending_watch: Arc::new(watch::channel(Vec::new()).0),
            codes_changed: Default::default(),
            invites: Default::default(),
            inbox_root: None,
        }
    }
}

impl Ctl {
    pub(crate) fn inbox_root(&self) -> PathBuf {
        self.inbox_root
            .clone()
            .unwrap_or_else(|| aih_platform::root(aih_platform::Root::Data).join("inbox"))
    }

    pub(crate) fn invite_recovery_path(&self) -> PathBuf {
        self.token_path
            .with_file_name("invite-recovery")
            .join("pending.json")
    }

    pub fn paired_enrollments(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .tokens
            .lock()
            .unwrap()
            .iter()
            .filter(|d| d.origin == DeviceOrigin::Rotated && d.state == DeviceState::Live)
            .filter_map(|d| d.oauth.as_ref().map(|b| b.enrollment.clone()))
            .collect();
        out.sort();
        out.dedup();
        out
    }

    pub(crate) fn commit_invite(
        &self,
        attempt: &str,
        mut enrollments: Vec<String>,
        parent: Option<(&str, &str)>,
        herd_name: Option<String>,
    ) -> Result<(), String> {
        if enrollments.iter().any(|id| id.is_empty() || id.len() > 128) {
            return Err("invalid inherited enrollment".into());
        }
        enrollments.sort();
        enrollments.dedup();
        let device = parent
            .map(|(secret, name)| Self::invited_parent(secret, name))
            .transpose()?;
        self.account_code()?;
        let _write = self.token_write.lock().unwrap();
        let mut table = self.tokens.lock().unwrap();
        let account = table
            .iter()
            .position(|d| d.origin == DeviceOrigin::Account)
            .ok_or("account sign-in ended")?;
        if table[account].invite_attempt.as_deref() == Some(attempt) {
            return Ok(());
        }
        let existing = device
            .as_ref()
            .and_then(|device| table.iter().find(|d| d.device_id == device.device_id));
        let mut next = table.clone();
        if let Some(existing) = existing {
            // Older builds could persist the invited device and leave its journal behind.
            // The device ID survives rotation. Preserve any changes made since the invite.
            if table[account].invite_attempt.is_some()
                || existing.origin != DeviceOrigin::Rotated
                || existing.prov.approved_via != "invite"
                || existing.platform != "herd"
            {
                return Err("that device already exists".into());
            }
        } else {
            next[account].inherited_enrollments = enrollments;
            next.extend(device);
        }
        next[account].invite_attempt = Some(attempt.to_owned());
        if let Some(name) = herd_name {
            next[account].herd_name = Some(name);
        }
        self.persist_tokens(&next)?;
        *table = next;
        drop(table);
        self.bump();
        Ok(())
    }

    pub(crate) fn herd_name(&self) -> String {
        let name = self
            .tokens
            .lock()
            .unwrap()
            .iter()
            .find(|d| d.origin == DeviceOrigin::Account)
            .and_then(|d| d.herd_name.clone());
        name.unwrap_or_else(crate::hostinfo::local_host)
    }

    fn invited_parent(secret: &str, name: &str) -> Result<Device, String> {
        if secret.len() != 64 || aih_ohttp::unhex(secret).is_none() {
            return Err("invalid device secret".into());
        }
        let now = now_millis();
        let device_id = secret_id(secret)[..16].to_string();
        Ok(Device {
            device_id,
            secret: secret.to_string(),
            prev: None,
            prev_until: 0,
            next_secret: None,
            origin: DeviceOrigin::Rotated,
            state: DeviceState::Live,
            minted_from: None,
            name: name.chars().take(64).collect(),
            platform: "herd".into(),
            user_agent: "aih".into(),
            first_seen_ip: String::new(),
            created_at: now,
            last_seen: now,
            rotations: 0,
            last_rotated_at: 0,
            push: Push::default(),
            oauth: None,
            inherited_enrollments: Vec::new(),
            invite_attempt: None,
            herd_name: None,
            prov: DeviceProvenanceJson {
                requested_at: now,
                approved_at: now,
                approved_by_name: name.chars().take(64).collect(),
                approved_via: "invite".into(),
                ..Default::default()
            },
        })
    }

    pub fn set_router(&self, app: Router) {
        let _ = self.router.set(app);
    }

    /// Application routes for internal OHTTP dispatch. The tunnel must expose
    /// only `ohttp::attach_relay`, never this router itself. Direct listeners
    /// independently apply device authentication in `start`.
    pub(crate) fn ungated_router(&self) -> Option<Router> {
        self.router.get().cloned()
    }

    /// Apply the direct-listener device gate, including the CLI's --port path.
    pub(crate) fn authenticated_router(&self, app: Router) -> Router {
        app.layer(axum::middleware::from_fn_with_state(
            self.clone(),
            check_auth,
        ))
    }

    /// What apply() was last given, ephemeral entries included.
    pub fn config(&self) -> HttpBackendConfigJson {
        self.config.lock().unwrap().clone()
    }

    /// A failure remains visible until another apply retries, disables or removes it.
    pub fn bind_errors(&self) -> HashMap<String, String> {
        self.bind_errors.lock().unwrap().clone()
    }

    /// Load the device table from disk; call once at startup. Self-pair tokens
    /// are dropped: the serve listener they authenticated against never
    /// outlived the process that minted them, and the path that minted them is
    /// gone, so every one still on disk is an orphan.
    pub fn init_tokens(&self) -> std::io::Result<()> {
        // A failed second read after startup validation must not initialize an
        // empty table which a later approval would write over the saved keys.
        let stored: Vec<Device> = crate::private_record::json_optional(
            &self.token_path,
            crate::private_record::TOKEN_LIMIT,
        )?
        .unwrap_or_default();
        let found = stored.len();
        let live: Vec<Device> = stored
            .into_iter()
            // A QR secret is worth nothing across a restart: the pane it was on
            // is gone and the relay dropped its id with the tunnel.
            .filter(|t| {
                !t.origin.ephemeral()
                    && !(t.origin == DeviceOrigin::Local
                        && t.prov.approved_at == 0
                        && t.name.starts_with(TOFU_NAME))
            })
            .collect();
        let orphans = found - live.len();
        *self.tokens.lock().unwrap() = live;
        if orphans > 0 {
            info!(orphans, "dropped stale self-pair tokens and expired codes");
            let _ = self.save_tokens(); // The persistence helper logs failures.
        }
        Ok(())
    }

    /// Fail before exposing endpoints or starting helpers when persisted
    /// authority or listener policy is malformed or writable by another user.
    pub fn validate_startup_records(&self) -> std::io::Result<()> {
        let _: Option<Vec<Device>> = crate::private_record::json_optional(
            &self.token_path,
            crate::private_record::TOKEN_LIMIT,
        )?;
        load_checked(&config_path())?;
        crate::tunnel::validate_startup_records()?;
        crate::serve_restore::validate_startup_record()
    }

    /// Invalidate the gateway's derived-key cache. Every mutation of the table
    /// *or* of the pending map has to do this: a pending credential is a
    /// candidate too, and a cache that missed its arrival refuses the very
    /// request that minted it.
    fn bump(&self) {
        self.generation.fetch_add(1, Ordering::Relaxed);
        self.credentials_changed.send_replace(());
    }

    /// Drop the upstream body as soon as its device disappears. Subscribe
    /// before checking the table so revocation cannot fall between the check
    /// and the wait. Rotation keeps the same device and leaves streams alive.
    pub(crate) fn guard_body(&self, device: String, body: axum::body::Body) -> axum::body::Body {
        use http_body_util::BodyExt;
        let ctl = self.clone();
        let mut changes = self.credentials_changed.subscribe();
        let revoked = async move {
            while ctl.device_name(&device).is_some() {
                if changes.changed().await.is_err() {
                    break;
                }
            }
        };
        let frames = async_stream::stream! {
            tokio::pin!(revoked);
            let mut body = body;
            loop {
                tokio::select! {
                    biased;
                    _ = &mut revoked => {
                        drop(body);
                        yield Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "device revoked"));
                        return;
                    }
                    frame = body.frame() => match frame {
                        Some(Ok(frame)) => yield Ok(frame),
                        Some(Err(error)) => { yield Err(std::io::Error::other(error)); return; }
                        None => return,
                    }
                }
            }
        };
        axum::body::Body::new(http_body_util::StreamBody::new(frames))
    }

    fn save_tokens(&self) -> Result<(), String> {
        self.bump();
        let _write = self.token_write.lock().unwrap();
        // QR rows are per-pane and never survive a restart, so writing them
        // only puts short-lived secrets on disk for nothing.
        let tokens: Vec<Device> = self
            .tokens
            .lock()
            .unwrap()
            .iter()
            .filter(|d| !d.origin.ephemeral())
            .cloned()
            .collect();
        self.persist_tokens(&tokens)
    }

    /// Caller holds token_write, and has either a snapshot or the table lock.
    fn persist_tokens(&self, tokens: &[Device]) -> Result<(), String> {
        let persisted: Vec<_> = tokens.iter().filter(|d| !d.origin.ephemeral()).collect();
        let result = serde_json::to_vec_pretty(&persisted)
            .map_err(std::io::Error::other)
            .and_then(|json| write_tokens(&self.token_path, &json));
        result.map_err(|error| {
            tracing::error!(%error, "could not persist device credentials");
            format!("could not persist device credentials: {error}")
        })
    }

    /// The device list, credentials stripped. QR rows are left out: they are
    /// credentials, not devices anybody manages.
    pub fn devices(&self) -> Vec<AuthTokenJson> {
        self.tokens
            .lock()
            .unwrap()
            .iter()
            .filter(|d| !d.origin.ephemeral() && d.origin != DeviceOrigin::Account)
            .map(Device::wire)
            .collect()
    }

    /// Bumped on every mutation of the table, so a derived-key cache can be
    /// rebuilt on change rather than per request.
    pub fn generation(&self) -> usize {
        self.generation.load(Ordering::Relaxed)
    }

    /// The bearer token behind a named local row. In-process only, and the one
    /// caller that legitimately needs the value: `aih+…` access links carry a
    /// credential outright, which is why `AuthTokenJson` does not.
    pub fn local_token_named(&self, name: &str) -> Option<String> {
        self.tokens
            .lock()
            .unwrap()
            .iter()
            .find(|d| d.origin == DeviceOrigin::Local && d.name == name)
            .map(|d| d.secret.clone())
    }

    /// The paired device this bearer token belongs to, which doubles as the
    /// validity check: no row, no match. `Local` only — the listener transports
    /// are the ones that present a bearer, and a relay device's secret is a PSK
    /// that never travels.
    pub fn token_device(&self, presented: &str) -> Option<(String, String)> {
        self.tokens
            .lock()
            .unwrap()
            .iter()
            .find(|t| {
                t.origin == DeviceOrigin::Local
                    && crate::tunnel::constant_time_eq(t.secret.as_bytes(), presented.as_bytes())
            })
            .map(|t| (t.device_id.clone(), t.name.clone()))
    }

    pub fn account_binding(&self, device: &str) -> Option<crate::account_admission::Binding> {
        self.tokens
            .lock()
            .unwrap()
            .iter()
            .find(|d| d.device_id == device)
            .and_then(|d| d.oauth.clone())
    }
    pub fn device_name(&self, device_id: &str) -> Option<String> {
        self.tokens
            .lock()
            .unwrap()
            .iter()
            .find(|d| d.device_id == device_id)
            .map(|d| d.name.clone())
    }

    /// Revocation keys on `device_id`, never on the bearer value: rotation
    /// changes the secret and the row being revoked must not follow it.
    ///
    /// Deliberately *not* a cascade. `approved_by` records who admitted whom
    /// and the settings list shows it, but nothing in the auth path reads it —
    /// so revoking a device leaves anything it admitted running, and finding
    /// that peer is a human reading the list. The blunt answer is available:
    /// revoke everything and re-pair.
    pub fn revoke_device(&self, device_id: &str) -> Result<(), String> {
        {
            let _write = self.token_write.lock().unwrap();
            let mut table = self.tokens.lock().unwrap();
            let device = table.iter().find(|d| d.device_id == device_id);
            if device.is_some_and(|d| d.origin.ephemeral() || d.origin == DeviceOrigin::Account) {
                return Err("not a device".into());
            }
            if let Some(enrollment) = device
                .and_then(|d| d.oauth.as_ref())
                .map(|b| b.enrollment.clone())
            {
                if table
                    .iter()
                    .any(|d| d.inherited_enrollments.contains(&enrollment))
                {
                    let mut next = table.clone();
                    next.retain(|d| d.device_id != device_id);
                    for d in &mut next {
                        d.inherited_enrollments.retain(|id| id != &enrollment);
                    }
                    self.persist_tokens(&next)?;
                    *table = next;
                    drop(table);
                    self.bump();
                    return Ok(());
                }
            }
            table.retain(|d| d.device_id != device_id);
        }
        self.save_tokens()
    }

    pub fn invite_code(&self, herd_name: Option<String>) -> Result<(String, String), String> {
        self.expire_credentials();
        let now = now_millis();
        let secret = crate::tunnel::new_secret().map_err(|e| e.to_string())?;
        let device_id = secret_id(&secret)[..16].to_string();
        {
            let mut table = self.tokens.lock().unwrap();
            if table
                .iter()
                .filter(|d| d.origin == DeviceOrigin::Invite && d.state == DeviceState::Live)
                .count()
                >= MAX_INVITE_CODES
            {
                return Err("too many open invites — wait for one to expire".into());
            }
            table.push(Device {
                device_id: device_id.clone(),
                secret: secret.clone(),
                prev: None,
                prev_until: 0,
                next_secret: None,
                origin: DeviceOrigin::Invite,
                state: DeviceState::Live,
                minted_from: None,
                name: "invite code".into(),
                platform: String::new(),
                user_agent: String::new(),
                first_seen_ip: String::new(),
                created_at: now,
                last_seen: now,
                rotations: 0,
                last_rotated_at: 0,
                push: Push::default(),
                oauth: None,
                inherited_enrollments: Vec::new(),
                invite_attempt: None,
                herd_name,
                prov: DeviceProvenanceJson::default(),
            });
        }
        self.bump();
        self.codes_changed.notify_one();
        Ok((device_id, secret))
    }

    pub fn invite_claims(&self) -> Vec<String> {
        self.expire_credentials();
        self.tokens
            .lock()
            .unwrap()
            .iter()
            .filter(|d| d.origin == DeviceOrigin::Invite)
            .map(|d| d.secret.clone())
            .collect()
    }

    pub fn is_invite_grant(&self, device_id: &str) -> bool {
        self.invite_code_of(device_id).is_some()
    }

    pub fn invite_code_of(&self, device_id: &str) -> Option<String> {
        self.expire_credentials();
        self.tokens
            .lock()
            .unwrap()
            .iter()
            .find(|d| d.device_id == device_id && d.origin == DeviceOrigin::InviteGrant)
            .and_then(|d| d.minted_from.clone())
    }

    pub(crate) fn invite_name(&self, code_id: &str) -> Option<String> {
        self.tokens
            .lock()
            .unwrap()
            .iter()
            .find(|d| d.origin == DeviceOrigin::Invite && d.device_id == code_id)
            .and_then(|d| d.herd_name.clone())
    }

    /// The pending pair requests, replayed on subscribe and pushed on change.
    pub fn pending_rx(&self) -> watch::Receiver<Vec<PairRequestJson>> {
        self.pending_watch.subscribe()
    }

    fn publish_pending(&self) {
        // Only still-undecided requests are approver-facing. Resolved ones stay
        // in the map until the TTL sweeps them (so a requester that has not
        // subscribed yet can still see the answer) but must not linger as rows
        // the local user is being asked to act on again.
        let list: Vec<PairRequestJson> = self
            .pending
            .lock()
            .unwrap()
            .values()
            .filter(|p| matches!(*p.tx.borrow(), PairState::Pending))
            .map(|p| p.info.clone())
            .collect();
        // send_replace, not send: plain send drops the value when no SSE
        // client is subscribed yet, and late connectors would replay [].
        self.pending_watch.send_replace(list);
        self.bump();
    }

    fn expire_pending(&self) {
        let now = now_millis();
        let mut changed = false;
        self.pending.lock().unwrap().retain(|_, p| {
            let keep = now.saturating_sub(p.created) < PAIR_TTL_MS;
            if !keep {
                changed = true;
                // Only an undecided request expires into a denial — overwriting
                // a resolved one would hand a late subscriber "expired" for a
                // request that was actually approved.
                if matches!(*p.tx.borrow(), PairState::Pending) {
                    let _ =
                        p.tx.send_replace(PairState::Denied("request expired".into()));
                }
            }
            keep
        });
        if changed {
            self.publish_pending();
        }
    }

    /// Retire QR secrets that have left the screen, and drop the ones with
    /// nothing left to approve. A code stops being *scannable* when it rotates
    /// off the pane and stops being *approvable* when it is spent or its last
    /// child expires — two windows, one rule each (§3).
    fn expire_codes(&self) {
        let now = now_millis();
        let live_children: Vec<String> = self
            .pending
            .lock()
            .unwrap()
            .values()
            .filter(|p| matches!(*p.tx.borrow(), PairState::Pending))
            .filter_map(|p| p.minted_from.clone())
            .collect();
        let mut table = self.tokens.lock().unwrap();
        let before = table.len();
        let mut moved = false;
        for d in table.iter_mut() {
            if d.origin == DeviceOrigin::Invite
                && d.state == DeviceState::Live
                && now.saturating_sub(d.created_at) >= INVITE_TTL_MS
            {
                d.state = DeviceState::Retired;
                moved = true;
            }
            if d.origin == DeviceOrigin::Qr
                && d.state == DeviceState::Live
                && now.saturating_sub(d.created_at) >= CODE_TTL_MS
            {
                d.state = DeviceState::Retired;
                moved = true;
            }
        }
        let granting: Vec<String> = table
            .iter()
            .filter(|d| {
                d.origin == DeviceOrigin::InviteGrant
                    && now.saturating_sub(d.created_at) < INVITE_GRANT_TTL_MS
            })
            .filter_map(|d| d.minted_from.clone())
            .collect();
        table.retain(|d| match d.origin {
            DeviceOrigin::Qr => {
                d.state == DeviceState::Live
                    || live_children.contains(&d.device_id)
                    || (d.state == DeviceState::Spent
                        && now.saturating_sub(d.created_at) < REKEY_GRACE_MS)
            }
            DeviceOrigin::Invite => {
                d.state == DeviceState::Live
                    || live_children.contains(&d.device_id)
                    || granting.contains(&d.device_id)
            }
            DeviceOrigin::InviteGrant => now.saturating_sub(d.created_at) < INVITE_GRANT_TTL_MS,
            _ => true,
        });
        if table.len() != before {
            drop(table);
            self.bump(); // Only ephemeral QR rows were removed.
        } else if moved {
            drop(table);
            self.bump();
        }
    }

    /// Mint a QR secret and put it on the pane. Returns the row's id and the
    /// secret to encode. `minted_by` is the device that opened the pane —
    /// now that any trusted device can display one, that is a real question.
    ///
    /// Idempotent within `CODE_TTL_MS`: the same pane asking again gets the
    /// same code back, which is what makes rotation a property of time rather
    /// than of how often the image was fetched.
    pub fn qr_code(&self, minted_by: Option<&str>) -> Result<(String, String), String> {
        self.expire_codes();
        let now = now_millis();
        if let Some((id, secret)) = self
            .tokens
            .lock()
            .unwrap()
            .iter()
            .find(|d| d.origin == DeviceOrigin::Qr && d.state == DeviceState::Live)
            .map(|d| (d.device_id.clone(), d.secret.clone()))
        {
            return Ok((id, secret));
        }
        let secret = crate::tunnel::new_secret().map_err(|e| e.to_string())?;
        let device_id = secret_id(&secret)[..16].to_string();
        self.tokens.lock().unwrap().push(Device {
            device_id: device_id.clone(),
            secret: secret.clone(),
            prev: None,
            prev_until: 0,
            next_secret: None,
            origin: DeviceOrigin::Qr,
            state: DeviceState::Live,
            minted_from: None,
            name: "pairing code".into(),
            platform: String::new(),
            user_agent: String::new(),
            first_seen_ip: String::new(),
            created_at: now,
            last_seen: now,
            rotations: 0,
            last_rotated_at: 0,
            push: Push::default(),
            oauth: None,
            inherited_enrollments: Vec::new(),
            invite_attempt: None,
            herd_name: None,
            prov: DeviceProvenanceJson {
                code_minted_by: minted_by.map(str::to_string),
                ..Default::default()
            },
        });
        // QR rows never go to disk.
        self.bump();
        // A code nobody can reach is a code nobody can scan: the relay has to
        // route its id before the QR is worth showing.
        self.codes_changed.notify_one();
        Ok((device_id, secret))
    }

    pub fn account_code(&self) -> Result<(String, String), String> {
        let mut table = self.tokens.lock().unwrap();
        if let Some(found) = table
            .iter()
            .find(|d| d.origin == DeviceOrigin::Account)
            .map(|d| (d.device_id.clone(), d.secret.clone()))
        {
            return Ok(found);
        }
        let secret = crate::tunnel::new_secret().map_err(|e| e.to_string())?;
        let device_id = secret_id(&secret)[..16].to_string();
        let now = now_millis();
        table.push(Device {
            device_id: device_id.clone(),
            secret: secret.clone(),
            prev: None,
            prev_until: 0,
            next_secret: None,
            origin: DeviceOrigin::Account,
            state: DeviceState::Live,
            minted_from: None,
            name: "account sign-in".into(),
            platform: String::new(),
            user_agent: String::new(),
            first_seen_ip: String::new(),
            created_at: now,
            last_seen: now,
            rotations: 0,
            last_rotated_at: 0,
            push: Push::default(),
            oauth: None,
            inherited_enrollments: Vec::new(),
            invite_attempt: None,
            herd_name: None,
            prov: DeviceProvenanceJson::default(),
        });
        drop(table);
        self.save_tokens()?;
        self.codes_changed.notify_one();
        Ok((device_id, secret))
    }

    pub fn drop_account_code(&self) {
        let ids: Vec<String> = {
            let mut table = self.tokens.lock().unwrap();
            let ids = table
                .iter()
                .filter(|d| d.origin == DeviceOrigin::Account)
                .map(|d| d.device_id.clone())
                .collect();
            table.retain(|d| d.origin != DeviceOrigin::Account);
            ids
        };
        for p in self.pending.lock().unwrap().values() {
            if p.minted_from.as_ref().is_some_and(|c| ids.contains(c))
                && matches!(*p.tx.borrow(), PairState::Pending)
            {
                let _ =
                    p.tx.send_replace(PairState::Denied("account sign-in ended".into()));
            }
        }
        let _ = self.save_tokens(); // Removal remains effective; failures are logged.
        self.publish_pending();
        self.codes_changed.notify_one();
    }

    pub fn account_code_exists(&self) -> bool {
        self.tokens
            .lock()
            .unwrap()
            .iter()
            .any(|d| d.origin == DeviceOrigin::Account)
    }

    pub fn is_account_code(&self, id: &str) -> bool {
        self.tokens
            .lock()
            .unwrap()
            .iter()
            .any(|d| d.device_id == id && d.origin == DeviceOrigin::Account)
    }

    /// Wait handle for "the live QR codes changed". Minting, spending and
    /// denying all happen here, so the relay-side reconciler is woken rather
    /// than left to notice on its next sweep.
    pub fn codes_changed(&self) -> Arc<Notify> {
        self.codes_changed.clone()
    }

    /// Milliseconds until the soonest live code retires, or `None` when there
    /// is no code on a pane. The expiry is a wall clock and nothing signals it,
    /// so it is the one thing the reconciler still has to wait *for* rather
    /// than be told about.
    pub fn next_code_ttl_ms(&self) -> Option<u64> {
        let now = now_millis();
        let pending_deadline = self
            .pending
            .lock()
            .unwrap()
            .values()
            .filter(|p| p.invite && matches!(*p.tx.borrow(), PairState::Pending))
            .map(|p| (p.created + PAIR_TTL_MS).saturating_sub(now))
            .min();
        self.tokens
            .lock()
            .unwrap()
            .iter()
            .filter_map(|d| {
                let ttl = match (d.origin, d.state) {
                    (DeviceOrigin::Qr, DeviceState::Live) => CODE_TTL_MS,
                    (DeviceOrigin::Invite, DeviceState::Live) => INVITE_TTL_MS,
                    (DeviceOrigin::InviteGrant, _) => INVITE_GRANT_TTL_MS,
                    _ => return None,
                };
                Some((d.created_at + ttl).saturating_sub(now))
            })
            .chain(pending_deadline)
            .min()
    }

    /// Every credential a sealed request may be tried against, and what each
    /// one is allowed to reach. Bounded by the device table plus at most
    /// `MAX_PENDING` pending rows and the codes on screen.
    pub fn candidates(&self) -> Vec<Candidate> {
        self.expire_credentials();
        let now = now_millis();
        let mut out: Vec<Candidate> = Vec::new();
        for d in self.tokens.lock().unwrap().iter() {
            if d.origin == DeviceOrigin::Local {
                continue;
            }
            out.push(Candidate {
                secret: d.secret.clone(),
                secret_id: secret_id(&d.secret),
                device_id: d.device_id.clone(),
                origin: d.origin,
                state: d.state,
                pair_id: None,
            });
            if let Some(next) = &d.next_secret {
                out.push(Candidate {
                    secret: next.clone(),
                    secret_id: secret_id(next),
                    device_id: d.device_id.clone(),
                    origin: d.origin,
                    state: d.state,
                    pair_id: None,
                });
            }
            if let Some(prev) = d.prev.as_ref().filter(|_| now < d.prev_until) {
                out.push(Candidate {
                    secret: prev.clone(),
                    secret_id: secret_id(prev),
                    device_id: d.device_id.clone(),
                    origin: d.origin,
                    state: d.state,
                    pair_id: None,
                });
            }
        }
        for (pair_id, p) in self.pending.lock().unwrap().iter() {
            let Some(minted) = p.minted.as_ref() else {
                continue;
            };
            if !matches!(*p.tx.borrow(), PairState::Pending) {
                continue;
            }
            out.push(Candidate {
                secret: minted.clone(),
                secret_id: secret_id(minted),
                device_id: pair_id.clone(),
                origin: if p.invite {
                    DeviceOrigin::Invite
                } else {
                    DeviceOrigin::Rotated
                },
                // Pending is a pending *pairing*, which lives in the pending
                // map; the table has no row for it yet.
                state: DeviceState::Retired,
                pair_id: Some(pair_id.clone()),
            });
        }
        out
    }

    /// Time passing is also a credential mutation. Refresh before consulting
    /// a derived-key cache, even when no device has been added or removed.
    pub(crate) fn expire_credentials(&self) {
        self.expire_pending();
        self.expire_codes();
        let now = now_millis();
        let mut changed = false;
        {
            let mut table = self.tokens.lock().unwrap();
            for device in table.iter_mut() {
                if device.prev.is_some() && now >= device.prev_until {
                    device.prev = None;
                    device.prev_until = 0;
                    changed = true;
                }
            }
        }
        if changed {
            self.bump();
        }
    }

    /// The herd's own canonical routing id, so a freshly paired client can be
    /// moved off the transient QR id onto it.
    pub fn canonical_id(&self) -> Option<String> {
        let cfg = crate::tunnel::load()?;
        let k = aih_ohttp::unhex(&cfg.secret)?;
        (k.len() == 32).then(|| aih_ohttp::Keys::derive(&k).id())
    }

    pub fn notification_scope(&self) -> std::io::Result<NotificationScope> {
        notification_scope_at(
            &notification_scope_path(&config_path()),
            self.canonical_id(),
        )
    }

    /// Stream activity updates presence only: an existing response cannot
    /// deliver new headers or prove receipt of a proposed credential.
    pub fn touch(&self, device_id: &str, ip: &str) {
        let mut table = self.tokens.lock().unwrap();
        let Some(d) = table.iter_mut().find(|d| d.device_id == device_id) else {
            return;
        };
        d.last_seen = now_millis();
        if d.first_seen_ip.is_empty() && !ip.is_empty() {
            d.first_seen_ip = ip.to_string();
        }
        // ponytail: last_seen is not persisted on every request — that would
        // be a disk write per API call. It rides the next real mutation.
    }

    /// Called only after decrypting, replay-checking and authorizing a request.
    /// A proposed key acknowledges only a checked durable save; legacy clients
    /// and generic presence updates cannot retire the last committed key.
    /// Return the directive from the live table, not the pre-rotation key cache.
    pub(crate) fn credential_used(
        &self,
        device_id: &str,
        presented: &str,
        durable_ack: bool,
    ) -> Result<Option<String>, ()> {
        {
            let mut table = self.tokens.lock().unwrap();
            let Some(d) = table.iter_mut().find(|d| d.device_id == device_id) else {
                return Err(());
            };
            d.last_seen = now_millis();
            if d.origin != DeviceOrigin::Rotated {
                return Ok(None);
            }
            let presented_is_next = d.next_secret.as_deref().is_some_and(|next| {
                crate::tunnel::constant_time_eq(next.as_bytes(), presented.as_bytes())
            });
            if presented_is_next && !durable_ack {
                return Ok(None);
            }
            // Ordinary requests do not acquire the persistence lock or write.
            if !presented_is_next && !d.rotation_due(d.last_seen) {
                return Ok(d.rekey_for(presented));
            }
        }
        match self.update_rotation(device_id, Some(presented)) {
            Ok(rekey) => Ok(rekey),
            Err(error) => {
                if self.device_name(device_id).is_none() {
                    return Err(());
                }
                // Rotation is maintenance: a storage failure must not block
                // requests under an already durable, valid credential. The
                // transaction rolled back, so no new directive is published.
                // A proposed key remains valid if committing its receipt fails.
                warn!(%device_id, %error, "device rotation deferred");
                Ok(None)
            }
        }
    }

    /// Record where this device can be reached by its OS push service.
    ///
    /// The three answers are separate because a device re-offers the same
    /// address on every connect (§1) — that is deliberate and it is not news,
    /// so the caller logs `Stored` and stays quiet about `Unchanged`.
    /// Persisted, because unlike `last_seen` it is worth surviving a restart
    /// and it changes rarely. An empty token clears the row's push state,
    /// which is what a device turning the setting off sends.
    pub fn set_push(
        &self,
        device_id: &str,
        token: &str,
        platform: &str,
        env: &str,
        done: bool,
        levels: (&str, &str, &str),
    ) -> SetPush {
        {
            let mut table = self.tokens.lock().unwrap();
            let Some(d) = table.iter_mut().find(|d| d.device_id == device_id) else {
                return SetPush::NoSuchDevice;
            };
            let next = Push {
                token: token.to_string(),
                platform: platform.to_string(),
                env: env.to_string(),
                done,
                question_level: levels.0.to_string(),
                done_level: levels.1.to_string(),
                inbox_level: levels.2.to_string(),
            };
            let same = d.push == next;
            d.push = next;
            let mut moved = false;
            if !token.is_empty() {
                for other in table.iter_mut().filter(|o| {
                    o.device_id != device_id && o.push.token == token && o.push.platform == platform
                }) {
                    other.push = Push::default();
                    moved = true;
                }
            }
            if same && !moved {
                return SetPush::Unchanged;
            }
        }
        if let Err(error) = self.save_tokens() {
            return SetPush::PersistenceError(error);
        }
        SetPush::Stored
    }

    pub(crate) fn clear_push_if_current(&self, target: &PushTarget) -> SetPush {
        {
            let mut table = self.tokens.lock().unwrap();
            let Some(device) = table
                .iter_mut()
                .find(|device| device.device_id == target.device_id)
            else {
                return SetPush::NoSuchDevice;
            };
            if device.push.token != target.token
                || device.push.platform != target.platform
                || device.push.env != target.env
            {
                return SetPush::Unchanged;
            }
            device.push = Push::default();
        }
        match self.save_tokens() {
            Ok(()) => SetPush::Stored,
            Err(error) => SetPush::PersistenceError(error),
        }
    }

    /// Every device that has offered an address, with the presence the sender
    /// gates on: the tunnel only exists while the app is foreground, so a fresh
    /// `last_seen` means the user is already looking at it.
    pub fn push_targets(&self) -> Vec<PushTarget> {
        let table = self.tokens.lock().unwrap();
        let mut rows: Vec<_> = table.iter().filter(|d| !d.push.token.is_empty()).collect();
        rows.sort_by_key(|d| std::cmp::Reverse(d.last_seen));
        let mut seen = std::collections::HashSet::new();
        rows.into_iter()
            .filter(|d| seen.insert((d.push.platform.clone(), d.push.token.clone())))
            .map(|d| PushTarget {
                device_id: d.device_id.clone(),
                token: d.push.token.clone(),
                platform: d.push.platform.clone(),
                env: d.push.env.clone(),
                done: d.push.done,
                question_level: d.push.question_level.clone(),
                done_level: d.push.done_level.clone(),
                inbox_level: d.push.inbox_level.clone(),
                last_seen: d.last_seen,
            })
            .collect()
    }

    /// Propose a replacement without retiring the current key. Repeated
    /// requests share one proposal until the device acknowledges it.
    pub fn rotate_device(&self, device_id: &str) -> Result<(), String> {
        self.update_rotation(device_id, None).map(|_| ())
    }

    fn update_rotation(
        &self,
        device_id: &str,
        presented: Option<&str>,
    ) -> Result<Option<String>, String> {
        // Recheck eligibility while holding both locks through persistence.
        // No other request can replace a proposal or observe an unpersisted key.
        let _write = self.token_write.lock().unwrap();
        let mut table = self.tokens.lock().unwrap();
        let index = table
            .iter()
            .position(|d| d.device_id == device_id)
            .ok_or_else(|| "no such device".to_string())?;
        let d = &mut table[index];
        if d.origin != DeviceOrigin::Rotated {
            return Err("only a paired device rotates".into());
        }
        let now = now_millis();
        let before = d.clone();
        if presented.is_some_and(|p| {
            d.next_secret
                .as_deref()
                .is_some_and(|next| crate::tunnel::constant_time_eq(next.as_bytes(), p.as_bytes()))
        }) {
            let next = d.next_secret.take().unwrap();
            d.prev = Some(std::mem::replace(&mut d.secret, next));
            d.prev_until = now + REKEY_GRACE_MS;
            d.rotations += 1;
            d.last_rotated_at = now;
        } else if d.next_secret.is_none() && (presented.is_none() || d.rotation_due(now)) {
            d.next_secret = Some(crate::tunnel::new_secret().map_err(|e| e.to_string())?);
        } else {
            return Ok(presented.and_then(|s| d.rekey_for(s)));
        }
        if let Err(error) = self.persist_tokens(&table) {
            table[index] = before;
            return Err(error);
        }
        self.bump();
        Ok(presented.and_then(|s| table[index].rekey_for(s)))
    }

    /// A device asks to pair.
    ///
    /// Over a listener this is what it always was: a PIN, and approval mints a
    /// bearer token. Sealed under a QR secret it also mints the credential the
    /// device will actually use — returned as a rekey directive, so a lost
    /// response costs nothing and the QR secret is still live to ask again.
    /// Asking does not spend the code; the first approval does (§3).
    pub fn pair_request(
        &self,
        name: &str,
        platform: &str,
        user_agent: &str,
        via: &str,
        code_id: Option<&str>,
        peer_ip: &str,
        reveal: Option<([u8; 32], String)>,
        binding: Option<crate::account_admission::Binding>,
    ) -> Result<PairStarted, String> {
        self.expire_pending();
        self.expire_codes();
        // A code that has rotated off the pane may not serve new requests; the
        // children it already minted stay approvable.
        // A paired device's own row is not a code: spending it would lock the asker out.
        let (code_origin, herd_name) = {
            let table = self.tokens.lock().unwrap();
            let row = code_id.and_then(|id| table.iter().find(|d| d.device_id == id));
            if code_id.is_some() && row.is_none() {
                return Err("unknown code".into());
            }
            let code = row.filter(|d| d.origin.pairing_code());
            if code.is_some_and(|d| d.state != DeviceState::Live) {
                return Err("that code has expired — scan the new one".into());
            }
            let herd_name = code
                .filter(|d| d.origin == DeviceOrigin::Invite)
                .and_then(|d| d.herd_name.clone());
            (code.map(|d| d.origin), herd_name)
        };
        let code_id = code_id.filter(|_| code_origin.is_some());
        let secret = crate::tunnel::new_secret().map_err(|e| e.to_string())?;
        let pair_id = secret[..16].to_string();
        // 3 digits, like phone-login number matching. It is not a guessable
        // credential and it is not remote authentication: the binding is
        // `pair_id` plus the row the human clicked, and the PIN's whole strength
        // is that an attacker has to get the owner to act.
        let reveal = reveal.map(|(secret, commit)| RevealState {
            secret,
            commit,
            n_h: aih_ohttp::rand_bytes::<32>(),
            revealed: false,
        });
        let nonce = reveal.as_ref().map(|r| aih_ohttp::hex(&r.n_h));
        let pin = reveal.is_none().then(|| {
            let pin_num = u32::from_str_radix(&secret[16..24], 16).unwrap_or(0) % 1000;
            format!("{pin_num:03}")
        });
        let minted = match code_id {
            Some(_) => Some(crate::tunnel::new_secret().map_err(|e| e.to_string())?),
            None => None,
        };
        let account = code_origin == Some(DeviceOrigin::Account);
        let inherited = account && binding.is_some();
        let (tx, _) = watch::channel(PairState::Pending);
        {
            let mut pending = self.pending.lock().unwrap();
            // Undecided ones only: resolved entries linger here until the TTL
            // sweep so a late requester can still collect its answer, and if they
            // counted, denying a request that flooded the cap would not free it
            // for another two minutes — leaving the approver no way to recover.
            let undecided: Vec<&PendingPair> = pending
                .values()
                .filter(|p| matches!(*p.tx.borrow(), PairState::Pending))
                .collect();
            if undecided.len() >= MAX_PENDING {
                return Err("too many pending requests — approve or deny them first".into());
            }
            if code_id.is_none() {
                let direct: Vec<_> = undecided
                    .iter()
                    .filter(|p| p.minted_from.is_none())
                    .collect();
                if direct.len() >= MAX_PENDING_DIRECT {
                    return Err("too many pending direct requests — try again later".into());
                }
                if direct.iter().filter(|p| p.peer_ip == peer_ip).count() >= MAX_DIRECT_PER_PEER {
                    return Err("a request from this address is already pending".into());
                }
                // Keep the budget after denial/approval, so clearing a prompt
                // cannot immediately replace it with another one. Missing peer
                // metadata shares one bucket; never trust forwarded headers.
                let now = now_millis();
                let mut attempts = self.direct_attempts.lock().unwrap();
                attempts.retain(|_, times| {
                    times.retain(|at| now.saturating_sub(*at) < PAIR_TTL_MS);
                    !times.is_empty()
                });
                if !attempts.contains_key(peer_ip) && attempts.len() >= MAX_DIRECT_PEERS {
                    return Err("too many pairing attempts — try again later".into());
                }
                let times = attempts.entry(peer_ip.to_string()).or_default();
                if times.len() >= MAX_DIRECT_ATTEMPTS_PER_PEER {
                    return Err(
                        "too many pairing attempts from this address — try again later".into(),
                    );
                }
                times.push(now);
            }
            // Per code as well as globally: without this, five requests from one
            // photographed code fill the global cap and deny the legitimate
            // device its own slot. That is availability, not confidentiality,
            // but it is still the attack.
            if let Some(code_id) = code_id {
                // Account asks count resolved rows too, or a self-denying reveal frees its slot.
                let from_code = pending
                    .values()
                    .filter(|p| p.minted_from.as_deref() == Some(code_id))
                    .filter(|p| account || matches!(*p.tx.borrow(), PairState::Pending))
                    .count();
                if from_code >= MAX_PENDING_PER_CODE {
                    return Err("too many requests from this code".into());
                }
            }
            drop(undecided);
            pending.insert(
                pair_id.clone(),
                PendingPair {
                    invite: code_origin == Some(DeviceOrigin::Invite),
                    pin: pin.clone(),
                    reveal,
                    info: PairRequestJson {
                        pair_id: pair_id.clone(),
                        name: herd_name.unwrap_or_else(|| name.to_string()),
                        platform: platform.to_string(),
                        user_agent: user_agent.to_string(),
                        via: via.to_string(),
                        code_id: code_id.map(str::to_string),
                        requested_at: now_millis(),
                    },
                    attempts: 0,
                    created: now_millis(),
                    minted: minted.clone(),
                    minted_from: code_id.map(str::to_string),
                    peer_ip: peer_ip.to_string(),
                    binding,
                    tx,
                },
            );
        }
        if inherited {
            self.pair_approve_inner(&pair_id, None, None, "invite", "invite")?;
        }
        self.publish_pending();
        Ok(PairStarted {
            pair_id,
            pin,
            nonce,
            rekey: minted,
            canonical_id: if code_origin == Some(DeviceOrigin::Invite) {
                None
            } else {
                self.canonical_id()
            },
        })
    }

    /// The requester's wait handle; None when the id is unknown or expired.
    pub fn pair_subscribe(&self, pair_id: &str) -> Option<watch::Receiver<PairState>> {
        self.expire_pending();
        self.pending
            .lock()
            .unwrap()
            .get(pair_id)
            .map(|p| p.tx.subscribe())
    }

    pub fn pair_reveal(&self, pair_id: &str, n_p_hex: &str) -> Result<(), String> {
        self.expire_pending();
        let result = {
            let mut pending = self.pending.lock().unwrap();
            let Some(p) = pending.get_mut(pair_id) else {
                return Err("unknown or expired request".into());
            };
            if !matches!(*p.tx.borrow(), PairState::Pending) {
                return Ok(());
            }
            let Some(r) = p.reveal.as_mut() else {
                return Ok(());
            };
            let n_p = aih_ohttp::unhex(n_p_hex)
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
                .filter(|n_p| {
                    crate::tunnel::constant_time_eq(
                        aih_ohttp::pair_commit(n_p).as_bytes(),
                        r.commit.as_bytes(),
                    )
                });
            let result = match (n_p, r.revealed) {
                (Some(_), true) => return Ok(()),
                (None, true) => Err("revealed twice".to_string()),
                (Some(n_p), false) => {
                    r.revealed = true;
                    p.pin = Some(aih_ohttp::derive_pair_pin(&r.secret, &n_p, &r.n_h));
                    Ok(())
                }
                (None, false) => Err("the device's code did not match its commitment".to_string()),
            };
            if let Err(e) = &result {
                let _ = p.tx.send_replace(PairState::Denied(e.clone()));
            }
            result
        };
        self.publish_pending();
        result
    }

    /// A human typed the PIN shown on the asking device's own screen.
    ///
    /// This is the critical section of the whole design, and it is one
    /// transaction on purpose: check the row is still pending and inside its
    /// TTL, check the code it came from is still spendable, promote the minted
    /// secret, spend the code, revoke every sibling. If two approvals could
    /// both see the code spendable before either spent it, one code would
    /// promote two children — the old collision in a new shape.
    ///
    /// One approval therefore admits exactly one device, and that is a product
    /// behaviour: two real devices scanning the same displayed code cannot both
    /// get in, and approving the wrong row revokes the right one. The
    /// alternative — where a mistaken approval leaves the honest row live — is
    /// worse.
    pub fn pair_approve(
        &self,
        pair_id: &str,
        pin: &str,
        approver: Option<&str>,
        approver_name: &str,
        via: &str,
    ) -> Result<(), String> {
        self.pair_approve_inner(pair_id, Some(pin), approver, approver_name, via)
    }
    fn pair_approve_inner(
        &self,
        pair_id: &str,
        pin: Option<&str>,
        approver: Option<&str>,
        approver_name: &str,
        via: &str,
    ) -> Result<(), String> {
        self.expire_pending();
        let now = now_millis();
        let _write = self.token_write.lock().unwrap();
        // Both locks for the whole promotion. Pending and the table are the two
        // halves of one state machine and nothing may observe them apart.
        let mut pending = self.pending.lock().unwrap();
        let mut table = self.tokens.lock().unwrap();

        let Some(p) = pending.get_mut(pair_id) else {
            return Err("no such request (expired?)".into());
        };
        if !matches!(*p.tx.borrow(), PairState::Pending) {
            return Err("request already handled".into());
        }
        // Inside the transaction, not before it: a client may already hold a
        // pending secret, and that is only harmless if an expired row can never
        // later be promoted.
        if now.saturating_sub(p.created) >= PAIR_TTL_MS {
            let _ =
                p.tx.send_replace(PairState::Denied("request expired".into()));
            drop(table);
            drop(pending);
            self.publish_pending();
            return Err("no such request (expired?)".into());
        }
        if let Some(pin) = pin {
            let Some(expected) = p.pin.as_deref() else {
                return Err("the device has not confirmed yet".into());
            };
            if !crate::tunnel::constant_time_eq(expected.as_bytes(), pin.as_bytes()) {
                p.attempts += 1;
                if p.attempts >= MAX_ATTEMPTS {
                    let _ =
                        p.tx.send_replace(PairState::Denied("too many wrong codes".into()));
                    drop(table);
                    drop(pending);
                    self.publish_pending();
                    return Err("wrong code — request removed".into());
                }
                return Err("wrong code".into());
            }
        } else if !p.binding.as_ref().is_some_and(|b| {
            table.iter().any(|d| {
                Some(&d.device_id) == p.minted_from.as_ref()
                    && d.origin == DeviceOrigin::Account
                    && d.inherited_enrollments.contains(&b.enrollment)
            })
        }) {
            return Ok(());
        }
        // The code must still be spendable. `retired` counts: it left the pane
        // while a human was still reading a PIN, which is the normal case.
        if let Some(code_id) = p.minted_from.clone() {
            match table
                .iter()
                .find(|d| d.device_id == code_id && d.origin.pairing_code())
            {
                Some(d) if d.state == DeviceState::Spent => {
                    return Err("that code has already admitted a device".into())
                }
                Some(_) => {}
                None => return Err("that code is gone — scan a new one".into()),
            }
        }

        let tx = p.tx.clone();
        let attempts = p.attempts;
        let info = p.info.clone();
        let minted = p.minted.clone();
        let minted_from = p.minted_from.clone();
        let peer_ip = p.peer_ip.clone();
        let binding = p.binding.clone();
        let requested_at = info.requested_at;

        let (code_minted_at, code_minted_by) = minted_from
            .as_ref()
            .and_then(|c| {
                table
                    .iter()
                    .find(|d| &d.device_id == c && d.origin.pairing_code())
            })
            .map(|d| (d.created_at, d.prov.code_minted_by.clone()))
            .unwrap_or((0, None));
        let prov = DeviceProvenanceJson {
            requested_at,
            approved_at: now,
            approved_by: approver.map(str::to_string),
            approved_by_name: approver_name.to_string(),
            // The transport the *approval* came in on, which is not where the
            // ask came from: the requester's transport is `PairRequestJson.via`
            // and the approver reads it while deciding.
            approved_via: via.to_string(),
            failed_pin_attempts: attempts as u32,
            pair_id: pair_id.to_string(),
            code_id: minted_from.clone(),
            code_minted_at,
            code_minted_by,
            code_shown_for: requested_at.saturating_sub(code_minted_at),
        };

        // Promote. The bearer-token path has nothing minted, so it mints here
        // exactly as it always did.
        let secret = match minted {
            Some(s) => s,
            None => crate::tunnel::new_secret().map_err(|e| e.to_string())?,
        };
        let from_invite = minted_from.as_ref().is_some_and(|c| {
            table
                .iter()
                .any(|d| &d.device_id == c && d.origin == DeviceOrigin::Invite)
        });
        let origin = match (&minted_from, from_invite) {
            (Some(_), true) => DeviceOrigin::InviteGrant,
            (Some(_), false) => DeviceOrigin::Rotated,
            (None, _) => DeviceOrigin::Local,
        };
        table.push(Device {
            device_id: secret_id(&secret)[..16].to_string(),
            secret: secret.clone(),
            prev: None,
            prev_until: 0,
            next_secret: None,
            origin,
            state: DeviceState::Live,
            minted_from: minted_from.clone(),
            name: info.name.clone(),
            platform: info.platform.clone(),
            user_agent: info.user_agent.clone(),
            first_seen_ip: peer_ip,
            created_at: now,
            last_seen: now,
            rotations: 0,
            last_rotated_at: 0,
            prov,
            push: Push::default(),
            oauth: binding,
            inherited_enrollments: Vec::new(),
            invite_attempt: None,
            herd_name: None,
        });

        // Persist before publishing approval or exposing the promoted secret.
        // On failure leave the request pending so the owner can retry.
        if origin != DeviceOrigin::InviteGrant {
            if let Err(error) = self.persist_tokens(&table) {
                table.pop();
                return Err(error);
            }
        }

        // Only a QR code is spent and its siblings denied; the Account row admits many.
        if let Some(code_id) = minted_from.as_ref() {
            if let Some(d) = table.iter_mut().find(|d| {
                &d.device_id == code_id
                    && matches!(d.origin, DeviceOrigin::Qr | DeviceOrigin::Invite)
            }) {
                d.state = DeviceState::Spent;
                for (id, sib) in pending.iter() {
                    if id != pair_id
                        && sib.minted_from.as_ref() == Some(code_id)
                        && matches!(*sib.tx.borrow(), PairState::Pending)
                    {
                        let _ = sib
                            .tx
                            .send_replace(PairState::Denied("another device was approved".into()));
                    }
                }
            }
        }
        // The bearer path still needs the token handed back, because a listener
        // client has no sealed channel to receive a rekey on.
        if origin == DeviceOrigin::Local {
            self.local_token
                .lock()
                .unwrap()
                .insert(pair_id.to_string(), secret);
        }
        let _ = tx.send_replace(PairState::Approved);
        drop(table);
        drop(pending);
        self.publish_pending();
        self.codes_changed.notify_one();
        Ok(())
    }

    /// The token an approved listener pairing minted, collected once by the
    /// requester's wait stream. Sealed clients never use this: their credential
    /// arrived as a rekey directive on the request that started the pairing.
    pub fn take_local_token(&self, pair_id: &str) -> Option<String> {
        self.local_token.lock().unwrap().get(pair_id).cloned()
    }

    /// Mint and persist a bearer token, for the access links that carry a
    /// credential outright.
    pub fn mint_token(&self, name: &str, platform: &str) -> Result<String, String> {
        let token = crate::tunnel::new_secret().map_err(|e| e.to_string())?;
        let now = now_millis();
        self.tokens.lock().unwrap().push(Device {
            device_id: secret_id(&token)[..16].to_string(),
            secret: token.clone(),
            prev: None,
            prev_until: 0,
            next_secret: None,
            origin: DeviceOrigin::Local,
            state: DeviceState::Live,
            minted_from: None,
            name: name.to_string(),
            platform: platform.to_string(),
            user_agent: String::new(),
            first_seen_ip: String::new(),
            created_at: now,
            last_seen: now,
            rotations: 0,
            last_rotated_at: 0,
            push: Push::default(),
            oauth: None,
            inherited_enrollments: Vec::new(),
            invite_attempt: None,
            herd_name: None,
            prov: DeviceProvenanceJson {
                requested_at: now,
                approved_at: now,
                approved_by_name: "minted locally".into(),
                approved_via: "socket".into(),
                ..Default::default()
            },
        });
        self.save_tokens()?;
        Ok(token)
    }

    /// Left in the map for the same reason as pair_approve: a requester that has
    /// not subscribed yet should learn it was denied, not that its id is unknown.
    pub fn pair_deny(&self, pair_id: &str) {
        if let Some(p) = self.pending.lock().unwrap().get(pair_id) {
            let _ = p.tx.send_replace(PairState::Denied("denied".into()));
        }
        self.publish_pending();
    }

    /// Deny everything a given code produced and take it off the pane. One
    /// action, because a photographed code's cost is a crowded pending list and
    /// clearing it row by row is what prompt fatigue looks like.
    pub fn deny_code(&self, code_id: &str) {
        {
            let pending = self.pending.lock().unwrap();
            for p in pending.values() {
                if p.minted_from.as_deref() == Some(code_id) {
                    let _ =
                        p.tx.send_replace(PairState::Denied("denied with its code".into()));
                }
            }
        }
        self.tokens.lock().unwrap().retain(|d| {
            !matches!(d.origin, DeviceOrigin::Qr | DeviceOrigin::Invite) || d.device_id != code_id
        });
        self.bump(); // Only ephemeral QR rows were removed.
        self.publish_pending();
        self.codes_changed.notify_one();
    }

    /// (bound port, clients) for one configured listener, None when it is down.
    /// The port differs from the configured one when that was 0.
    pub fn status(&self, ip: &str, port: u16) -> Option<(u16, Vec<HttpClientJson>)> {
        let running = self.running.lock().unwrap();
        let r = running.get(&format!("{ip}:{port}"))?;
        let clients = r.clients.lock().unwrap().values().cloned().collect();
        Some((r.port, clients))
    }

    /// Bring the live set in line with the config: start what is enabled and
    /// not up, stop what is up and no longer enabled. Listeners that stay
    /// enabled are left alone — an unrelated edit must not sever clients.
    /// Returns per-key bind errors.
    pub async fn apply(&self, cfg: &HttpBackendConfigJson) -> HashMap<String, String> {
        *self.config.lock().unwrap() = cfg.clone();
        let wanted: HashMap<String, bool> = cfg
            .listeners
            .iter()
            .filter(|l| l.enabled)
            .map(|l| (format!("{}:{}", l.ip, l.port), Self::allow_unpaired(l)))
            .collect();
        // A listener whose gate changed has to go down and back up — the
        // middleware is baked into the router at start(). Everything else that
        // is still wanted is left alone, so an unrelated edit can't sever it.
        let stale: Vec<String> = {
            let running = self.running.lock().unwrap();
            running
                .iter()
                .filter(|(k, r)| wanted.get(*k) != Some(&r.no_auth))
                .map(|(k, _)| k.clone())
                .collect()
        };
        for key in stale {
            self.stop(&key);
        }
        let mut errors = HashMap::new();
        for l in cfg.listeners.iter().filter(|l| l.enabled) {
            let key = format!("{}:{}", l.ip, l.port);
            if self.running.lock().unwrap().contains_key(&key) {
                continue;
            }
            if let Err(e) = self.start(l).await {
                errors.insert(key, e);
            }
        }
        *self.bind_errors.lock().unwrap() = errors.clone();
        // Every serve-by-* mode lands here as a listener, so this is the one
        // place that knows whether anything is published at all.
        crate::awake::set_serving(!self.running.lock().unwrap().is_empty());
        errors
    }

    fn allow_unpaired(listener: &HttpListenerConfigJson) -> bool {
        // An installer desktop grant covers authenticated devices. A previous
        // open listener cannot implicitly delegate the signed-in user's access.
        listener.no_auth && !(cfg!(windows) && std::env::var_os("AIHERD_CAPTURE_ACCESS").is_some())
    }

    async fn start(&self, l: &HttpListenerConfigJson) -> Result<(), String> {
        let (ip, port) = (l.ip.as_str(), l.port);
        // The tailnet address is resolved per bind, never stored: it changes
        // when the machine moves between tailnets, and a row pinned to
        // yesterday's 100.x simply stops binding.
        let bind_ip = match ip {
            TAILSCALE => tailscale_ip().ok_or("no tailscale interface")?,
            _ => ip.to_string(),
        };
        let via = l.via.clone().unwrap_or_else(|| via_for(ip));
        let opening = format!("opening the dashboard listener on {bind_ip}:{port}");
        let addr: std::net::SocketAddr = format!("{bind_ip}:{port}")
            .parse()
            .map_err(|e| format!("bad address {bind_ip}:{port}: {e}"))?;
        let listener = tokio::net::TcpListener::bind(addr).await.map_err(|e| {
            let e = format!("cannot bind {addr}: {e}");
            crate::connlog::failed(&via, &opening, "bind(2)", e.clone());
            e
        })?;
        // Port 0 asks the kernel for a free one; the caller reads it back from
        // status(). ponytail: the running map is still keyed by the configured
        // port, so two port-0 listeners on one address would collide — nothing
        // adds more than one.
        let bound = listener.local_addr().map_or(port, |a| a.port());
        let clients: Arc<Mutex<HashMap<u64, HttpClientJson>>> = Default::default();
        let mut app = self
            .router
            .get()
            .cloned()
            .ok_or("server not ready")?
            .layer(Extension(SseClients(clients.clone())))
            .layer(Extension(ViaTag(via.clone())));
        // Unpaired devices see only the SPA and the pairing endpoints. Every
        // listener is gated unless it says otherwise: a loopback port is
        // reachable by any local account, and a serve session's is exposed on
        // the remote host's socket. The unix socket is the one unguarded
        // surface, and it never reaches here — which is what keeps approval a
        // local-only act.
        let no_auth = Self::allow_unpaired(l);
        app = if no_auth {
            unguarded(app)
        } else {
            self.authenticated_router(app)
        };
        let traffic = crate::traffic::register(&via);
        traffic.connected();
        crate::connlog::connected(&via, &opening, "bind(2) + listen(2)");
        let (tx, rx) = watch::channel(false);
        self.running.lock().unwrap().insert(
            format!("{ip}:{port}"),
            Running {
                via: via.clone(),
                traffic: traffic.clone(),
                stop: tx,
                clients,
                no_auth,
                port: bound,
            },
        );
        info!(%addr, "http backend listening");
        tokio::spawn(accept_loop(listener, app, rx, traffic, via));
        Ok(())
    }

    fn stop(&self, key: &str) {
        if let Some(r) = self.running.lock().unwrap().remove(key) {
            r.traffic.disconnected();
            crate::connlog::disconnected(
                &r.via,
                "closing the dashboard listener",
                "close(2)",
                None,
            );
            let _ = r.stop.send(true);
        }
    }
}

fn unguarded(app: Router) -> Router {
    app.layer(axum::middleware::map_request(
        |mut req: axum::extract::Request| async move {
            req.headers_mut().remove(crate::ohttp::DEVICE_HEADER);
            req
        },
    ))
}

/// Gate on guarded listeners. Cookies are host-wide, so another service on
/// the same host could collect and replay them. Accept explicit Bearer only.
async fn check_auth(
    axum::extract::State(ctl): axum::extract::State<Ctl>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let path = req.uri().path().to_string();
    let headers = req.headers();
    let bearer = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    let who = bearer.and_then(|t| ctl.token_device(t));
    let authed = who.is_some();
    let mut req = req;
    // Only the OHTTP dispatcher can assert a sealed request's device identity.
    req.headers_mut().remove(crate::ohttp::DEVICE_HEADER);
    if let Some((device_id, name)) = &who {
        req.extensions_mut().insert(ClientName(name.clone()));
        req.extensions_mut().insert(DeviceId(device_id.clone()));
    }

    // Explicit public bootstrap surface. A new API outside /api/ must not
    // silently become public just because its namespace differs.
    let public = match req.method().as_str() {
        "POST" => path == "/api/pair/request",
        "GET" | "HEAD" => {
            matches!(
                path.as_str(),
                "/" | "/index.html" | "/favicon.ico" | "/seed.json" | "/notice.json"
            ) || path.starts_with("/assets/")
                || (req.method() == axum::http::Method::GET && path == "/api/pair/wait")
        }
        _ => false,
    };
    if public {
        return next.run(req).await;
    }
    if authed {
        let response = next.run(req).await;
        let (parts, body) = response.into_parts();
        return axum::response::Response::from_parts(parts, ctl.guard_body(who.unwrap().0, body));
    }
    axum::http::StatusCode::UNAUTHORIZED.into_response()
}

// Hand-rolled instead of axum::serve so stop can sever open connections
// (SSE streams never end on their own) and free the port immediately.
async fn accept_loop(
    listener: tokio::net::TcpListener,
    app: Router,
    stop: watch::Receiver<bool>,
    traffic: Arc<crate::traffic::Counters>,
    via: String,
) {
    let slots = Arc::new(tokio::sync::Semaphore::new(256));
    loop {
        let mut stop_accept = stop.clone();
        let permit = tokio::select! {
            _ = stop_accept.changed() => break,
            permit = slots.clone().acquire_owned() => permit.unwrap(),
        };
        tokio::select! {
            _ = stop_accept.changed() => break,
            r = listener.accept() => {
                let (stream, peer) = match r {
                    Ok(v) => v,
                    // Coalesced in the log, so a listener whose accept keeps
                    // failing is one line with a count, not a flood.
                    Err(e) => {
                        crate::connlog::failed(&via, "accepting a dashboard connection",
                                               "accept(2)", e.to_string());
                        tokio::select! {
                            _ = stop_accept.changed() => break,
                            _ = accept_backoff() => {}
                        }
                        continue;
                    }
                };
                lan_keepalive(&stream);
                let app = app.clone().layer(Extension(PeerIp(peer.ip().to_canonical().to_string())));
                let mut stop_conn = stop.clone();
                let stream = WriteStall::new(crate::traffic::counted(stream, traffic.bytes.clone()), permit);
                tokio::spawn(async move {
                    let svc = hyper_util::service::TowerToHyperService::new(app);
                    let conn = lan_http1()
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), svc);
                    tokio::pin!(conn);
                    tokio::select! {
                        _ = conn.as_mut() => {}
                        _ = stop_conn.changed() => {}
                    }
                });
            }
        }
    }
    info!("http backend listener stopped");
}

pub(crate) async fn accept_backoff() {
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
}

/// The `--port` listener: device-authenticated, reachable from the LAN.
pub(crate) async fn serve_port(
    listener: tokio::net::TcpListener,
    app: Router,
) -> std::io::Result<()> {
    let slots = Arc::new(tokio::sync::Semaphore::new(256));
    loop {
        let permit = slots.clone().acquire_owned().await.unwrap();
        let (stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                warn!(%e, "accepting a --port connection");
                accept_backoff().await;
                continue;
            }
        };
        lan_keepalive(&stream);
        let app = app
            .clone()
            .layer(Extension(PeerIp(peer.ip().to_canonical().to_string())));
        tokio::spawn(async move {
            let svc = hyper_util::service::TowerToHyperService::new(app);
            let _ = lan_http1()
                .serve_connection(
                    hyper_util::rt::TokioIo::new(WriteStall::new(stream, permit)),
                    svc,
                )
                .with_upgrades()
                .await;
        });
    }
}

/// Fails a write that has made no progress for a minute: a device that
/// stopped reading would otherwise pin its stream's task and socket forever.
struct WriteStall<T> {
    _permit: tokio::sync::OwnedSemaphorePermit,
    io: T,
    stalled: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
}

impl<T> WriteStall<T> {
    const LIMIT: std::time::Duration = std::time::Duration::from_secs(60);

    fn new(io: T, permit: tokio::sync::OwnedSemaphorePermit) -> Self {
        Self {
            io,
            stalled: None,
            _permit: permit,
        }
    }
}

impl<T: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for WriteStall<T> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl<T: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for WriteStall<T> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        use std::future::Future;
        use std::task::Poll;
        match std::pin::Pin::new(&mut self.io).poll_write(cx, buf) {
            Poll::Ready(r) => {
                self.stalled = None;
                Poll::Ready(r)
            }
            Poll::Pending => {
                let timer = self
                    .stalled
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(Self::LIMIT)));
                match timer.as_mut().poll(cx) {
                    Poll::Ready(()) => Poll::Ready(Err(std::io::ErrorKind::TimedOut.into())),
                    Poll::Pending => Poll::Pending,
                }
            }
        }
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

fn lan_keepalive(stream: &tokio::net::TcpStream) {
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(std::time::Duration::from_secs(60))
        .with_interval(std::time::Duration::from_secs(10))
        .with_retries(6);
    if let Err(e) = socket2::SockRef::from(stream).set_tcp_keepalive(&keepalive) {
        warn!(%e, "tcp keepalive");
    }
}

/// Without a timer hyper silently drops its header deadline, which is also
/// what closes idle keep-alive connections.
pub(crate) fn lan_http1() -> hyper::server::conn::http1::Builder {
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(std::time::Duration::from_secs(30));
    builder
}

#[cfg(any(test, feature = "test-util"))]
pub mod test_util {
    use super::Ctl;

    pub fn isolated() -> Ctl {
        let dir = std::env::temp_dir().join(format!(
            "aih-hb-{}-{}",
            std::process::id(),
            aih_auth::crypto::random()
        ));
        aih_platform::private_dir(&dir).unwrap();
        Ctl {
            token_path: dir.join("http_tokens.json"),
            inbox_root: Some(dir.join("inbox")),
            ..Ctl::default()
        }
    }
}

#[cfg(test)]
#[path = "credential_lifecycle_tests.rs"]
mod credential_lifecycle_tests;

#[cfg(test)]
#[path = "security_regression_tests.rs"]
mod security_regression_tests;

#[cfg(test)]
pub(crate) mod tests {
    pub(crate) use super::test_util::isolated;
    use super::*;
    use std::time::Duration;

    #[test]
    fn notification_scope_survives_restart_and_routing_changes() {
        let dir = tempfile::tempdir().unwrap();
        let http = dir.path().join("http.json");
        let record = notification_scope_path(&http);
        assert_eq!(record, dir.path().join("http.notification-scope.json"));

        let canonical = "0123456789abcdef0123456789abcdef".to_string();
        let checked = notification_scope_at(&record, Some(canonical.clone())).unwrap();
        assert_eq!(checked.scope, canonical);
        assert!(checked.local_scope.is_none());
        assert!(!record.exists());

        let local = notification_scope_at(&record, None).unwrap();
        assert_eq!(local.local_scope.as_deref(), Some(local.scope.as_str()));
        assert_eq!(
            notification_scope_at(&record, None).unwrap().scope,
            local.scope
        );
        let paired = notification_scope_at(&record, Some(canonical.clone())).unwrap();
        assert_eq!(paired.scope, canonical);
        assert_eq!(paired.local_scope.as_deref(), Some(local.scope.as_str()));

        let other = notification_scope_path(&dir.path().join("scratch-http.json"));
        assert_ne!(
            notification_scope_at(&other, None).unwrap().scope,
            local.scope
        );
    }

    #[test]
    fn notification_scope_concurrent_initialization_keeps_one_identity() {
        let dir = tempfile::tempdir().unwrap();
        let record = notification_scope_path(&dir.path().join("http.json"));
        let barrier = std::sync::Barrier::new(2);
        std::thread::scope(|threads| {
            let read = || {
                barrier.wait();
                notification_scope_at(&record, None).unwrap().scope
            };
            let first = threads.spawn(read);
            assert_eq!(read(), first.join().unwrap());
        });
    }

    #[test]
    fn notification_scope_rejects_invalid_record_without_replacing_it() {
        let dir = tempfile::tempdir().unwrap();
        let record = notification_scope_path(&dir.path().join("http.json"));
        let invalid = br#"{"scope":"local-not-a-valid-id"}"#;
        aih_platform::atomic_write(&record, invalid).unwrap();
        assert!(notification_scope_at(&record, None).is_err());
        assert_eq!(aih_platform::read_private(&record).unwrap(), invalid);
    }

    fn invite_ask(hb: &Ctl, code_id: &str) -> PairStarted {
        hb.pair_request(
            "box",
            "linux",
            "aih",
            "relay",
            Some(code_id),
            "",
            None,
            None,
        )
        .unwrap()
    }

    #[test]
    fn an_invite_code_admits_one_invite_secret_and_nothing_else() {
        let hb = isolated();
        let (code_id, code) = hb.invite_code(None).unwrap();
        assert!(hb.devices().iter().all(|d| d.device_id != code_id));
        assert_eq!(hb.invite_claims(), vec![code.clone()]);

        let started = invite_ask(&hb, &code_id);
        assert!(
            started.canonical_id.is_none(),
            "the parent's id stays private"
        );
        let minted = started.rekey.clone().unwrap();
        let pin = started.pin.clone().unwrap();
        hb.pair_approve(&started.pair_id, &pin, None, "Mac", "socket")
            .unwrap();

        assert!(hb
            .next_code_ttl_ms()
            .is_some_and(|ms| ms <= INVITE_GRANT_TTL_MS));
        let grant = hb
            .candidates()
            .into_iter()
            .find(|c| c.secret == minted)
            .expect("the approved secret is a candidate");
        assert_eq!(grant.origin, DeviceOrigin::InviteGrant);
        assert_eq!(grant.state, DeviceState::Live);
        assert!(hb.is_invite_grant(&grant.device_id));
        assert_eq!(
            hb.invite_code_of(&grant.device_id).as_deref(),
            Some(code_id.as_str())
        );
        assert!(
            hb.devices().iter().all(|d| d.device_id != grant.device_id),
            "not a device"
        );
        assert_eq!(
            hb.invite_claims(),
            vec![code],
            "still claimed for the grant"
        );
        assert!(
            hb.pair_request(
                "second",
                "linux",
                "aih",
                "relay",
                Some(&code_id),
                "",
                None,
                None
            )
            .is_err(),
            "one approval spends the code"
        );
        let on_disk = std::fs::read_to_string(&hb.token_path).unwrap_or_default();
        assert!(!on_disk.contains(&minted) && !on_disk.contains("invite"));
    }

    fn binding(enrollment: &str) -> crate::account_admission::Binding {
        crate::account_admission::Binding {
            account: "acct".into(),
            enrollment: enrollment.into(),
            owner_enrollment: "owner".into(),
            renewal_required_at: None,
        }
    }

    fn account_ask_as(hb: &Ctl, id: &str, enrollment: &str) -> PairStarted {
        let secret = aih_ohttp::rand_bytes::<32>();
        let n_p = aih_ohttp::rand_bytes::<32>();
        hb.pair_request(
            "phone",
            "ios",
            "t",
            "relay",
            Some(id),
            "",
            Some((secret, aih_ohttp::pair_commit(&n_p))),
            Some(binding(enrollment)),
        )
        .unwrap()
    }

    #[test]
    fn a_trusted_enrollment_pairs_without_a_pin_and_revoking_it_untrusts_it() {
        let hb = isolated();
        let (id, _) = hb.account_code().unwrap();
        hb.commit_invite("first-invite", vec!["phone-1".into()], None, None)
            .unwrap();

        let trusted = account_ask_as(&hb, &id, "phone-1");
        let rx = hb.pair_subscribe(&trusted.pair_id).unwrap();
        assert!(matches!(*rx.borrow(), PairState::Approved));
        let device = hb
            .devices()
            .into_iter()
            .find(|d| d.name == "phone")
            .expect("promoted to a device");
        assert_eq!(hb.paired_enrollments(), vec!["phone-1".to_string()]);

        let other = account_ask_as(&hb, &id, "phone-2");
        let rx = hb.pair_subscribe(&other.pair_id).unwrap();
        assert!(
            matches!(*rx.borrow(), PairState::Pending),
            "same account, not inherited"
        );

        hb.revoke_device(&device.device_id).unwrap();
        let again = account_ask_as(&hb, &id, "phone-1");
        let rx = hb.pair_subscribe(&again.pair_id).unwrap();
        assert!(
            matches!(*rx.borrow(), PairState::Pending),
            "revocation removes the trust"
        );
    }

    #[test]
    fn a_failed_revocation_write_is_retryable_and_the_trust_stays_revoked_after_reload() {
        let hb = isolated();
        let (id, _) = hb.account_code().unwrap();
        hb.commit_invite("first-invite", vec!["phone-1".into()], None, None)
            .unwrap();
        account_ask_as(&hb, &id, "phone-1");
        let device = hb
            .devices()
            .into_iter()
            .find(|d| d.name == "phone")
            .unwrap();

        let backup = hb.token_path.with_extension("backup");
        std::fs::rename(&hb.token_path, &backup).unwrap();
        std::fs::create_dir(&hb.token_path).unwrap();
        assert!(hb.revoke_device(&device.device_id).is_err());
        assert!(
            hb.devices().iter().any(|d| d.device_id == device.device_id),
            "a failed write publishes nothing"
        );
        std::fs::remove_dir(&hb.token_path).unwrap();
        std::fs::rename(&backup, &hb.token_path).unwrap();
        hb.revoke_device(&device.device_id).unwrap();

        let loaded = Ctl {
            token_path: hb.token_path.clone(),
            ..Ctl::default()
        };
        loaded.init_tokens().unwrap();
        loaded
            .commit_invite("first-invite", vec!["phone-1".into()], None, None)
            .unwrap();
        assert!(loaded.devices().is_empty());
        let again = account_ask_as(&loaded, &id, "phone-1");
        let rx = loaded.pair_subscribe(&again.pair_id).unwrap();
        assert!(matches!(*rx.borrow(), PairState::Pending));
    }

    #[test]
    fn a_device_for_the_parent_is_live_and_listed() {
        let hb = isolated();
        let secret = crate::tunnel::new_secret().unwrap();
        hb.commit_invite("first-invite", vec![], Some((&secret, "laptop")), None)
            .unwrap();
        let id = secret_id(&secret)[..16].to_string();
        let c = hb
            .candidates()
            .into_iter()
            .find(|c| c.secret == secret)
            .unwrap();
        assert_eq!(
            (c.origin, c.state),
            (DeviceOrigin::Rotated, DeviceState::Live)
        );
        assert!(hb
            .devices()
            .iter()
            .any(|d| d.device_id == id && d.name == "laptop"));
        assert!(
            hb.commit_invite("second-invite", vec![], Some((&secret, "laptop")), None)
                .is_err(),
            "no duplicates"
        );
    }

    #[test]
    fn an_invite_from_before_journal_tracking_preserves_later_revocations() {
        let hb = isolated();
        let (id, _) = hb.account_code().unwrap();
        let secret = crate::tunnel::new_secret().unwrap();
        let parent = Some((secret.as_str(), "laptop"));
        hb.commit_invite("old-invite", vec!["phone-1".into()], parent, None)
            .unwrap();
        hb.tokens
            .lock()
            .unwrap()
            .iter_mut()
            .find(|d| d.origin == DeviceOrigin::Account)
            .unwrap()
            .invite_attempt = None;
        hb.save_tokens().unwrap();
        account_ask_as(&hb, &id, "phone-1");
        let phone = hb
            .devices()
            .into_iter()
            .find(|d| d.name == "phone")
            .unwrap();
        hb.revoke_device(&phone.device_id).unwrap();

        hb.init_tokens().unwrap();
        hb.commit_invite("old-invite", vec!["phone-1".into()], parent, None)
            .unwrap();
        assert_eq!(hb.devices().len(), 1);
        let again = account_ask_as(&hb, &id, "phone-1");
        assert!(matches!(
            *hb.pair_subscribe(&again.pair_id).unwrap().borrow(),
            PairState::Pending
        ));
    }

    async fn port_listener() -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new().route(
            "/",
            axum::routing::get(
                |axum::Extension(PeerIp(ip)): axum::Extension<PeerIp>| async move { ip },
            ),
        );
        tokio::spawn(serve_port(listener, app));
        addr
    }

    async fn until_closed(mut conn: tokio::net::TcpStream) -> (String, Duration) {
        use tokio::io::AsyncReadExt;
        let start = tokio::time::Instant::now();
        let mut out = Vec::new();
        let mut buf = [0u8; 1024];
        loop {
            match tokio::time::timeout(Duration::from_secs(1), conn.read(&mut buf)).await {
                Ok(Ok(0)) | Ok(Err(_)) => break,
                Ok(Ok(n)) => out.extend_from_slice(&buf[..n]),
                Err(_) if start.elapsed() > Duration::from_secs(1000) => {
                    panic!("connection still open after 1000s")
                }
                Err(_) => {}
            }
        }
        (String::from_utf8_lossy(&out).into_owned(), start.elapsed())
    }

    #[tokio::test(start_paused = true)]
    async fn port_listener_drops_partial_headers() {
        use tokio::io::AsyncWriteExt;
        let addr = port_listener().await;
        let mut conn = tokio::net::TcpStream::connect(addr).await.unwrap();
        conn.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n")
            .await
            .unwrap();
        let (_, elapsed) = until_closed(conn).await;
        assert!(
            elapsed >= Duration::from_secs(30) && elapsed < Duration::from_secs(60),
            "{elapsed:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn port_listener_drops_idle_keepalive_and_tags_the_peer() {
        use tokio::io::AsyncWriteExt;
        let addr = port_listener().await;
        let mut conn = tokio::net::TcpStream::connect(addr).await.unwrap();
        conn.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let (response, elapsed) = until_closed(conn).await;
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(response.ends_with("127.0.0.1"), "{response}");
        assert!(
            elapsed >= Duration::from_secs(30) && elapsed < Duration::from_secs(60),
            "{elapsed:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn port_listener_drops_a_client_that_stops_reading() {
        use tokio::io::AsyncWriteExt;
        struct Dropped(Arc<std::sync::atomic::AtomicBool>);
        impl Drop for Dropped {
            fn drop(&mut self) {
                self.0.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
        let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = dropped.clone();
        let app = Router::new().route(
            "/flood",
            axum::routing::get(move || {
                let guard = Dropped(flag.clone());
                let chunks = futures_util::stream::repeat_with(move || {
                    let _ = &guard;
                    Ok::<_, std::io::Error>(bytes::Bytes::from(vec![0u8; 64 * 1024]))
                });
                async move { axum::body::Body::from_stream(chunks) }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve_port(listener, app));
        let mut conn = tokio::net::TcpStream::connect(addr).await.unwrap();
        conn.write_all(b"GET /flood HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let start = tokio::time::Instant::now();
        while !dropped.load(std::sync::atomic::Ordering::SeqCst) {
            assert!(
                start.elapsed() < Duration::from_secs(300),
                "stream still held"
            );
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        assert!(
            start.elapsed() >= Duration::from_secs(60),
            "{:?}",
            start.elapsed()
        );
        drop(conn);
    }

    #[tokio::test]
    async fn lan_sockets_get_keepalive() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let _client = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        lan_keepalive(&server);
        let sock = socket2::SockRef::from(&server);
        assert!(sock.keepalive().unwrap());
        // socket2 exposes the configured keepalive duration only on Unix;
        // Windows still verifies that the accepted socket enables keepalive.
        #[cfg(unix)]
        assert_eq!(sock.tcp_keepalive_time().unwrap(), Duration::from_secs(60));
    }

    #[tokio::test]
    async fn unguarded_listener_strips_sealed_identity() {
        use tower::ServiceExt;
        let app = unguarded(
            Router::new().fallback(|req: axum::extract::Request| async move {
                assert!(!req.headers().contains_key(crate::ohttp::DEVICE_HEADER));
                axum::http::StatusCode::OK
            }),
        );
        let response = app
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/inbox")
                    .header(crate::ohttp::DEVICE_HEADER, "forged")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
    }

    #[tokio::test]
    async fn direct_listener_defaults_to_deny_and_strips_sealed_identity() {
        use tower::ServiceExt;
        let ctl = Ctl::default();
        let app = ctl.authenticated_router(Router::new().fallback(
            |req: axum::extract::Request| async move {
                assert!(!req.headers().contains_key(crate::ohttp::DEVICE_HEADER));
                axum::http::StatusCode::OK
            },
        ));
        for (method, path, allowed) in [
            ("GET", "/", true),
            ("GET", "/assets/app.js", true),
            ("POST", "/api/pair/request", true),
            ("GET", "/api/pair/wait", true),
            ("GET", "/api/panes", false),
            ("POST", "/api/panes", false),
            ("POST", "/api/pair/approve", false),
            ("POST", "/v1/oauth/pair", false),
            ("GET", "/v2/future-api", false),
            ("POST", "/assets/app.js", false),
            ("DELETE", "/api/pair/request", false),
            ("POST", "/api/pair/wait", false),
        ] {
            let response = app
                .clone()
                .oneshot(
                    axum::http::Request::builder()
                        .method(method)
                        .uri(path)
                        .header(crate::ohttp::DEVICE_HEADER, "forged")
                        .header(crate::tunnel::SECRET_HEADER, "relay-credential")
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                response.status().as_u16(),
                if allowed { 200 } else { 401 },
                "{method} {path}"
            );
        }
    }

    #[test]
    fn cgnat_range_is_the_tailnet_one() {
        assert!(is_cgnat("100.94.202.72"));
        assert!(is_cgnat("100.64.0.0"));
        assert!(is_cgnat("100.127.255.255"));
        // 100.0.0.0/10 neighbours that are ordinary public/LAN space.
        assert!(!is_cgnat("100.63.255.255"));
        assert!(!is_cgnat("100.128.0.0"));
        assert!(!is_cgnat("192.168.1.5"));
        assert!(!is_cgnat("127.0.0.1"));
        assert!(!is_cgnat("tailscale"));
    }

    fn listener(port: u16, ephemeral: bool) -> HttpListenerConfigJson {
        HttpListenerConfigJson {
            ip: "127.0.0.1".into(),
            port,
            enabled: false,
            ephemeral,
            no_auth: false,
            via: None,
        }
    }

    /// The rename has to keep reading configs written before it, or a listener
    /// someone deliberately opened up comes back demanding a PIN.
    #[test]
    fn open_is_read_as_no_auth() {
        let cfg: HttpBackendConfigJson = serde_json::from_str(
            r#"{"listeners":[{"ip":"127.0.0.1","port":8081,"enabled":true,"open":true}]}"#,
        )
        .unwrap();
        assert!(cfg.listeners[0].no_auth);
    }

    /// Pairing is the default everywhere now — the old rule exempted loopback.
    #[test]
    fn listeners_default_to_requiring_a_pin() {
        let cfg: HttpBackendConfigJson = serde_json::from_str(
            r#"{"listeners":[{"ip":"127.0.0.1","port":8081,"enabled":true}]}"#,
        )
        .unwrap();
        assert!(!cfg.listeners[0].no_auth);
    }

    #[tokio::test(start_paused = true)]
    async fn listener_backoff_yields_and_socket_holds_admission() {
        let start = tokio::time::Instant::now();
        accept_backoff().await;
        assert_eq!(start.elapsed(), std::time::Duration::from_millis(100));
        let slots = Arc::new(tokio::sync::Semaphore::new(1));
        let (socket, _peer) = tokio::io::duplex(32);
        let stream = WriteStall::new(socket, slots.clone().try_acquire_owned().unwrap());
        assert!(slots.try_acquire().is_err());
        drop(stream);
        assert!(slots.try_acquire().is_ok());
    }

    #[test]
    fn save_strips_ephemeral_entries() {
        let path = std::env::temp_dir().join("aiherd-http-backend-test-save.json");
        let _ = std::fs::remove_file(&path);

        let cfg = HttpBackendConfigJson {
            listeners: vec![listener(8001, false), listener(8002, true)],
        };
        save_at(&path, &cfg).unwrap();

        let reloaded = load_at(&path);
        assert_eq!(
            reloaded.listeners.len(),
            1,
            "only the non-ephemeral entry persists"
        );
        assert_eq!(reloaded.listeners[0].port, 8001);
        assert!(!reloaded.listeners[0].ephemeral);
    }

    #[tokio::test]
    async fn ctl_config_returns_what_apply_was_given() {
        let ctl = Ctl::default();
        let cfg = HttpBackendConfigJson {
            listeners: vec![listener(9001, false), listener(9002, true)],
        };
        let _ = ctl.apply(&cfg).await;

        let got = ctl.config();
        assert_eq!(got.listeners.len(), 2);
        assert!(got.listeners.iter().any(|l| l.ephemeral));
        assert!(got.listeners.iter().any(|l| !l.ephemeral));
    }

    /// Approval is one compare-and-swap, and the properties that hang off it:
    /// one code admits one device, siblings die with it, and the spent code
    /// reaches nothing.
    #[test]
    fn one_approval_admits_one_device() {
        let ctl = isolated();
        let (code, _) = ctl.qr_code(None).unwrap();
        let a = ctl
            .pair_request("a", "iOS", "ua", "relay", Some(&code), "", None, None)
            .unwrap();
        let b = ctl
            .pair_request("b", "iOS", "ua", "relay", Some(&code), "", None, None)
            .unwrap();
        // Asking is free: the code is still live and both hold a pending
        // credential of their own.
        assert!(a.rekey.is_some() && b.rekey.is_some());
        assert_ne!(a.rekey, b.rekey, "nothing is ever handed out twice");

        ctl.pair_approve(
            &a.pair_id,
            a.pin.as_deref().unwrap(),
            None,
            "this Mac",
            "socket",
        )
        .unwrap();
        assert_eq!(
            ctl.devices()
                .iter()
                .filter(|d| d.origin == DeviceOrigin::Rotated)
                .count(),
            1
        );
        // The sibling is revoked by the same transaction, not left waiting.
        assert!(matches!(
            *ctl.pending.lock().unwrap()[&b.pair_id].tx.borrow(),
            PairState::Denied(_)
        ));
        // And approving it now fails rather than promoting a second child.
        assert!(ctl
            .pair_approve(
                &b.pair_id,
                b.pin.as_deref().unwrap(),
                None,
                "this Mac",
                "socket"
            )
            .is_err());
        // A third ask under the spent code is refused outright.
        assert!(ctl
            .pair_request("c", "iOS", "ua", "relay", Some(&code), "", None, None)
            .is_err());
    }

    /// The expiry check lives *inside* the approval, or a client already
    /// holding a pending credential could have it promoted an hour later.
    #[test]
    fn an_expired_row_is_never_promoted() {
        let ctl = isolated();
        let (code, _) = ctl.qr_code(None).unwrap();
        let p = ctl
            .pair_request("a", "iOS", "ua", "relay", Some(&code), "", None, None)
            .unwrap();
        ctl.pending
            .lock()
            .unwrap()
            .get_mut(&p.pair_id)
            .unwrap()
            .created -= PAIR_TTL_MS + 1;
        assert!(ctl
            .pair_approve(
                &p.pair_id,
                p.pin.as_deref().unwrap(),
                None,
                "this Mac",
                "socket"
            )
            .is_err());
        assert!(ctl
            .devices()
            .iter()
            .all(|d| d.origin != DeviceOrigin::Rotated));
    }

    /// Per code as well as globally: five requests from one photographed code
    /// must not fill the global cap and deny the legitimate device its slot.
    #[test]
    fn pending_rows_are_capped_per_code() {
        let ctl = isolated();
        let (code, _) = ctl.qr_code(None).unwrap();
        for _ in 0..MAX_PENDING_PER_CODE {
            ctl.pair_request("x", "iOS", "ua", "relay", Some(&code), "", None, None)
                .unwrap();
        }
        assert!(ctl
            .pair_request("x", "iOS", "ua", "relay", Some(&code), "", None, None)
            .is_err());
        // Denying the whole code clears it in one action and takes the code off
        // the pane, which is the recovery the crowded list needs.
        ctl.deny_code(&code);
        let (fresh, _) = ctl.qr_code(None).unwrap();
        assert_ne!(fresh, code);
        assert!(ctl
            .pair_request("x", "iOS", "ua", "relay", Some(&fresh), "", None, None)
            .is_ok());
    }

    /// Revocation keys on `device_id`, so it survives rotation — and rotation
    /// keeps the old secret openable, because the directive rides a response.
    #[test]
    fn revocation_follows_the_device_not_the_secret() {
        let ctl = isolated();
        let (code, _) = ctl.qr_code(None).unwrap();
        let p = ctl
            .pair_request("a", "iOS", "ua", "relay", Some(&code), "", None, None)
            .unwrap();
        ctl.pair_approve(
            &p.pair_id,
            p.pin.as_deref().unwrap(),
            None,
            "this Mac",
            "socket",
        )
        .unwrap();
        let dev = ctl
            .devices()
            .into_iter()
            .find(|d| d.origin == DeviceOrigin::Rotated)
            .unwrap();
        let before = dev.secret_id;
        ctl.rotate_device(&dev.device_id).unwrap();
        assert_eq!(
            ctl.devices()
                .iter()
                .find(|d| d.device_id == dev.device_id)
                .unwrap()
                .secret_id,
            before
        );
        let next = ctl
            .credential_used(&dev.device_id, p.rekey.as_deref().unwrap(), true)
            .unwrap()
            .unwrap();
        ctl.credential_used(&dev.device_id, &next, true).unwrap();
        let after = ctl
            .devices()
            .into_iter()
            .find(|d| d.device_id == dev.device_id)
            .unwrap();
        assert_ne!(after.secret_id, before, "the bearer value moved");
        assert_eq!(after.device_id, dev.device_id, "the identity did not");
        assert_eq!(after.rotations, 1);
        // Both secrets open requests during the grace window, and the older one
        // is the one that gets told again.
        assert_eq!(
            ctl.credential_used(&dev.device_id, p.rekey.as_deref().unwrap(), true)
                .unwrap(),
            Some(next)
        );

        ctl.revoke_device(&dev.device_id).unwrap();
        assert!(ctl
            .devices()
            .iter()
            .all(|d| d.origin != DeviceOrigin::Rotated));
    }

    #[test]
    fn only_a_qr_row_can_be_spent_as_a_code() {
        let ctl = isolated();
        let (code, _) = ctl.qr_code(None).unwrap();
        let first = ctl
            .pair_request("a", "iOS", "ua", "relay", Some(&code), "", None, None)
            .unwrap();
        ctl.pair_approve(
            &first.pair_id,
            first.pin.as_deref().unwrap(),
            None,
            "this Mac",
            "socket",
        )
        .unwrap();
        let dev = ctl
            .devices()
            .into_iter()
            .find(|d| d.origin == DeviceOrigin::Rotated)
            .unwrap();

        // The paired device's own id arriving where a code id is expected.
        let again = ctl
            .pair_request(
                "a again",
                "iOS",
                "ua",
                "relay",
                Some(&dev.device_id),
                "",
                None,
                None,
            )
            .unwrap();
        assert!(again.rekey.is_none(), "no code, so no minted credential");
        ctl.pair_approve(
            &again.pair_id,
            again.pin.as_deref().unwrap(),
            None,
            "this Mac",
            "socket",
        )
        .unwrap();
        let after = ctl
            .devices()
            .into_iter()
            .find(|d| d.device_id == dev.device_id)
            .unwrap();
        assert_eq!(after.state, DeviceState::Live, "the asker is still live");
    }

    /// The list is what every device can read, so it must not be a list of
    /// keys: revoking a thief who has read it would revoke nothing.
    #[test]
    fn the_device_list_never_carries_a_credential() {
        let ctl = isolated();
        let secret = ctl.mint_token("link: tailscale", "link").unwrap();
        let json = serde_json::to_string(&ctl.devices()).unwrap();
        assert!(!json.contains(&secret));
        assert!(json.contains(&secret_id(&secret)));
    }

    /// The reconciler waits on these two and nothing else, so between them they
    /// have to cover every way the live set moves: an edge it is told about,
    /// and the deadline nobody signals.
    #[tokio::test]
    async fn a_minted_code_wakes_the_reconciler_and_dates_its_own_expiry() {
        let ctl = isolated();
        assert_eq!(ctl.next_code_ttl_ms(), None, "no code, nothing to wait for");

        let wake = ctl.codes_changed();
        let (id, _) = ctl.qr_code(None).expect("mint");
        // notify_one leaves a permit, so a wake sent while the loop was busy is
        // still there when it comes back to wait — which is the whole reason
        // this is not notify_waiters.
        tokio::time::timeout(Duration::from_millis(50), wake.notified())
            .await
            .expect("minting a code wakes the loop");

        let ttl = ctl
            .next_code_ttl_ms()
            .expect("a live code dates its expiry");
        assert!(ttl <= CODE_TTL_MS && ttl > CODE_TTL_MS - 5_000, "{ttl}");

        // Spending it is the other edge, and it must retire the deadline with
        // the code: an id left claimed for a spent code routes nothing.
        ctl.deny_code(&id);
        tokio::time::timeout(Duration::from_millis(50), ctl.codes_changed().notified())
            .await
            .expect("denying a code wakes the loop");
        assert_eq!(ctl.next_code_ttl_ms(), None);
    }

    /// Registration is per *device row*, and it survives what a device does
    /// next: rotation changes the secret and must not lose where the OS can
    /// reach it, or a phone that rekeyed overnight goes silent with the
    /// setting still showing on.
    #[test]
    fn a_dead_push_address_cannot_clear_a_new_registration() {
        let ctl = isolated();
        let (code, _) = ctl.qr_code(None).unwrap();
        let request = ctl
            .pair_request("phone", "ios", "", "relay", Some(&code), "", None, None)
            .unwrap();
        ctl.pair_approve(
            &request.pair_id,
            request.pin.as_deref().unwrap(),
            None,
            "Mac",
            "socket",
        )
        .unwrap();
        let device = ctl
            .devices()
            .into_iter()
            .find(|device| device.origin == DeviceOrigin::Rotated)
            .unwrap();
        let register = |token| {
            ctl.set_push(
                &device.device_id,
                token,
                "ios",
                "sandbox",
                true,
                ("alert", "quiet", ""),
            )
        };
        assert_eq!(register("old"), SetPush::Stored);
        let old = ctl.push_targets().pop().unwrap();
        assert_eq!(register("new"), SetPush::Stored);
        assert_eq!(ctl.clear_push_if_current(&old), SetPush::Unchanged);
        let current = ctl.push_targets().pop().unwrap();
        assert_eq!(current.token, "new");
        assert_eq!(ctl.clear_push_if_current(&current), SetPush::Stored);
        assert!(ctl.push_targets().is_empty());
    }

    #[test]
    fn a_push_token_outlives_a_rotation() {
        let ctl = isolated();
        let (code, _) = ctl.qr_code(None).unwrap();
        let p = ctl
            .pair_request("a", "iOS", "ua", "relay", Some(&code), "", None, None)
            .unwrap();
        ctl.pair_approve(
            &p.pair_id,
            p.pin.as_deref().unwrap(),
            None,
            "this Mac",
            "socket",
        )
        .unwrap();
        let id = ctl
            .devices()
            .iter()
            .find(|d| d.origin == DeviceOrigin::Rotated)
            .unwrap()
            .device_id
            .clone();

        assert_eq!(
            ctl.set_push(
                &id,
                "abc123",
                "ios",
                "sandbox",
                true,
                ("alert", "quiet", "")
            ),
            SetPush::Stored
        );
        // Re-offering the same address is what every connect does, and it must
        // be distinguishable from storing a new one or the log cries wolf.
        assert_eq!(
            ctl.set_push(
                &id,
                "abc123",
                "ios",
                "sandbox",
                true,
                ("alert", "quiet", "")
            ),
            SetPush::Unchanged
        );
        let t = ctl.push_targets();
        assert_eq!(t.len(), 1);
        assert_eq!(
            (
                t[0].device_id.as_str(),
                t[0].token.as_str(),
                t[0].platform.as_str(),
                t[0].env.as_str()
            ),
            (id.as_str(), "abc123", "ios", "sandbox")
        );

        ctl.rotate_device(&id).unwrap();
        let next = ctl
            .credential_used(&id, p.rekey.as_deref().unwrap(), true)
            .unwrap()
            .unwrap();
        ctl.credential_used(&id, &next, true).unwrap();
        assert_eq!(ctl.push_targets().len(), 1, "a rekey is not an unregister");

        // The empty token is the off switch, not a no-op: a device that turns
        // the setting off must stop being a target.
        assert_eq!(
            ctl.set_push(&id, "", "ios", "", true, ("", "", "")),
            SetPush::Stored
        );
        assert!(ctl.push_targets().is_empty());

        // And nothing may register on behalf of a row that does not exist.
        assert_eq!(
            ctl.set_push(
                "no-such-device",
                "abc123",
                "ios",
                "sandbox",
                true,
                ("", "", "")
            ),
            SetPush::NoSuchDevice
        );
    }

    #[test]
    fn a_push_address_lives_on_one_row() {
        let ctl = isolated();
        for name in ["a", "b"] {
            let (code, _) = ctl.qr_code(None).unwrap();
            let p = ctl
                .pair_request(name, "Android", "ua", "relay", Some(&code), "", None, None)
                .unwrap();
            ctl.pair_approve(
                &p.pair_id,
                p.pin.as_deref().unwrap(),
                None,
                "this Mac",
                "socket",
            )
            .unwrap();
        }
        let ids: Vec<String> = ctl
            .devices()
            .iter()
            .filter(|d| d.origin == DeviceOrigin::Rotated)
            .map(|d| d.device_id.clone())
            .collect();
        assert_eq!(ids.len(), 2);
        let reg = |id: &str| ctl.set_push(id, "fid-1", "android", "", true, ("", "", ""));
        assert_eq!(reg(&ids[0]), SetPush::Stored);
        assert_eq!(reg(&ids[1]), SetPush::Stored);
        let t = ctl.push_targets();
        assert_eq!(t.len(), 1);
        assert_eq!(t[0].device_id, ids[1], "the newest registrant holds it");
        assert_eq!(reg(&ids[1]), SetPush::Unchanged);

        // Rows written before the rule existed: one send, and the next
        // registration heals the table.
        ctl.tokens.lock().unwrap().iter_mut().for_each(|d| {
            if d.device_id == ids[0] {
                d.push = Push {
                    token: "fid-1".into(),
                    platform: "android".into(),
                    ..Push::default()
                };
            }
        });
        assert_eq!(ctl.push_targets().len(), 1);
        assert_eq!(reg(&ids[1]), SetPush::Stored);
        assert!(
            ctl.tokens
                .lock()
                .unwrap()
                .iter()
                .filter(|d| !d.push.token.is_empty())
                .count()
                == 1
        );
    }

    fn account_ask(hb: &Ctl, id: &str, name: &str) -> (PairStarted, [u8; 32], [u8; 32]) {
        let secret = aih_ohttp::rand_bytes::<32>();
        let n_p = aih_ohttp::rand_bytes::<32>();
        let started = hb
            .pair_request(
                name,
                "ios",
                "t",
                "relay",
                Some(id),
                "",
                Some((secret, aih_ohttp::pair_commit(&n_p))),
                None,
            )
            .unwrap();
        (started, secret, n_p)
    }

    fn account_pin(started: &PairStarted, secret: &[u8; 32], n_p: &[u8; 32]) -> String {
        let n_h: [u8; 32] = aih_ohttp::unhex(started.nonce.as_deref().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        aih_ohttp::derive_pair_pin(secret, n_p, &n_h)
    }

    #[test]
    fn an_account_code_persists_is_never_listed_and_is_not_spent_by_approval() {
        let hb = isolated();
        let (id, secret) = hb.account_code().unwrap();
        assert_eq!(
            hb.account_code().unwrap(),
            (id.clone(), secret),
            "idempotent"
        );
        assert!(hb.is_account_code(&id));
        assert!(
            hb.devices().iter().all(|d| d.device_id != id),
            "never on the device list"
        );
        let (a, a_secret, a_np) = account_ask(&hb, &id, "phone");
        let (b, b_secret, b_np) = account_ask(&hb, &id, "tablet");
        assert!(a.rekey.is_some(), "an account code mints like a QR code");
        hb.pair_reveal(&a.pair_id, &aih_ohttp::hex(&a_np)).unwrap();
        hb.pair_reveal(&b.pair_id, &aih_ohttp::hex(&b_np)).unwrap();
        hb.pair_approve(
            &a.pair_id,
            &account_pin(&a, &a_secret, &a_np),
            None,
            "this Mac",
            "socket",
        )
        .unwrap();
        hb.pair_approve(
            &b.pair_id,
            &account_pin(&b, &b_secret, &b_np),
            None,
            "this Mac",
            "socket",
        )
        .unwrap();
        assert!(hb.is_account_code(&id), "approval does not spend it");
        assert_eq!(
            hb.devices()
                .iter()
                .filter(|d| d.provenance.code_id.as_deref() == Some(id.as_str()))
                .count(),
            2,
            "each approval admitted its own device"
        );
        hb.drop_account_code();
        assert!(!hb.is_account_code(&id));
    }

    #[test]
    fn an_account_pair_has_no_pin_until_the_device_reveals_its_nonce() {
        let hb = isolated();
        let (id, _) = hb.account_code().unwrap();
        let (a, secret, n_p) = account_ask(&hb, &id, "phone");
        assert!(a.pin.is_none(), "the herd never knows the PIN at ask time");
        assert_eq!(a.nonce.as_deref().map(str::len), Some(64));
        let pin = account_pin(&a, &secret, &n_p);
        for _ in 0..MAX_ATTEMPTS + 1 {
            assert_eq!(
                hb.pair_approve(&a.pair_id, &pin, None, "this Mac", "socket"),
                Err("the device has not confirmed yet".into())
            );
        }
        let rx = hb.pair_subscribe(&a.pair_id).unwrap();
        assert!(
            matches!(*rx.borrow(), PairState::Pending),
            "no attempt was counted"
        );
        hb.pair_reveal(&a.pair_id, &aih_ohttp::hex(&n_p)).unwrap();
        if pin != "000000" {
            assert_eq!(
                hb.pair_approve(&a.pair_id, "000000", None, "this Mac", "socket"),
                Err("wrong code".into())
            );
        }
        hb.pair_approve(&a.pair_id, &pin, None, "this Mac", "socket")
            .unwrap();
        assert!(matches!(*rx.borrow(), PairState::Approved));
        assert_eq!(
            hb.pair_reveal(&a.pair_id, &aih_ohttp::hex(&n_p)),
            Ok(()),
            "a retried wait after approval reads the approval, not a denial"
        );
        assert!(matches!(*rx.borrow(), PairState::Approved));
        hb.drop_account_code();
    }

    #[test]
    fn a_reveal_that_misses_its_commitment_denies_the_request() {
        let hb = isolated();
        let (id, _) = hb.account_code().unwrap();
        for bad in [
            aih_ohttp::hex(&[9u8; 32]),
            "zz".repeat(32),
            "aé".repeat(16),
            "ab".into(),
            String::new(),
        ] {
            let (a, _, _) = account_ask(&hb, &id, "phone");
            assert_eq!(
                hb.pair_reveal(&a.pair_id, &bad),
                Err("the device's code did not match its commitment".into())
            );
            assert!(matches!(
                &*hb.pair_subscribe(&a.pair_id).unwrap().borrow(),
                PairState::Denied(r) if r == "the device's code did not match its commitment"
            ));
            hb.pending
                .lock()
                .unwrap()
                .get_mut(&a.pair_id)
                .unwrap()
                .created -= PAIR_TTL_MS + 1;
        }
        hb.drop_account_code();
    }

    #[test]
    fn self_denied_account_asks_hold_their_slot_until_the_ttl() {
        let hb = isolated();
        let (id, _) = hb.account_code().unwrap();
        let mut asked = vec![];
        for _ in 0..MAX_PENDING_PER_CODE {
            let (a, _, _) = account_ask(&hb, &id, "attacker");
            assert!(hb
                .pair_reveal(&a.pair_id, &aih_ohttp::hex(&[9u8; 32]))
                .is_err());
            asked.push(a.pair_id);
        }
        let fourth = hb.pair_request(
            "attacker",
            "ios",
            "t",
            "relay",
            Some(&id),
            "",
            Some(([1u8; 32], aih_ohttp::pair_commit(&[2u8; 32]))),
            None,
        );
        assert_eq!(
            fourth.err(),
            Some("too many requests from this code".to_string())
        );
        for pair_id in &asked {
            hb.pending.lock().unwrap().get_mut(pair_id).unwrap().created -= PAIR_TTL_MS + 1;
        }
        account_ask(&hb, &id, "phone");
        hb.drop_account_code();
    }

    #[test]
    fn a_repeated_reveal_is_harmless_and_a_different_one_denies() {
        let hb = isolated();
        let (id, _) = hb.account_code().unwrap();
        let (a, secret, n_p) = account_ask(&hb, &id, "phone");
        let pin = account_pin(&a, &secret, &n_p);
        hb.pair_reveal(&a.pair_id, &aih_ohttp::hex(&n_p)).unwrap();
        assert_eq!(
            hb.pair_reveal(&a.pair_id, &aih_ohttp::hex(&n_p)),
            Ok(()),
            "a reconnecting wait resends its reveal"
        );
        assert!(matches!(
            *hb.pair_subscribe(&a.pair_id).unwrap().borrow(),
            PairState::Pending
        ));
        if pin != "000000" {
            assert_eq!(
                hb.pair_approve(&a.pair_id, "000000", None, "this Mac", "socket"),
                Err("wrong code".into()),
                "the PIN is still set"
            );
        }
        assert_eq!(
            hb.pair_reveal(&a.pair_id, &aih_ohttp::hex(&[9u8; 32])),
            Err("revealed twice".into())
        );
        assert!(matches!(
            &*hb.pair_subscribe(&a.pair_id).unwrap().borrow(),
            PairState::Denied(r) if r == "revealed twice"
        ));
        assert!(hb
            .pair_approve(&a.pair_id, &pin, None, "this Mac", "socket")
            .is_err());
        hb.drop_account_code();
    }

    #[test]
    fn a_qr_pair_has_its_pin_at_creation_and_ignores_a_reveal() {
        let hb = isolated();
        let (code, _) = hb.qr_code(None).unwrap();
        let q = hb
            .pair_request("q", "iOS", "ua", "relay", Some(&code), "", None, None)
            .unwrap();
        assert!(q.nonce.is_none());
        assert_eq!(
            hb.pair_reveal(&q.pair_id, &aih_ohttp::hex(&[1u8; 32])),
            Ok(())
        );
        assert!(matches!(
            *hb.pair_subscribe(&q.pair_id).unwrap().borrow(),
            PairState::Pending
        ));
        assert_eq!(
            hb.pair_reveal("no-such-id", &aih_ohttp::hex(&[1u8; 32])),
            Err("unknown or expired request".into())
        );
        hb.pair_approve(
            &q.pair_id,
            q.pin.as_deref().unwrap(),
            None,
            "this Mac",
            "socket",
        )
        .unwrap();
    }

    #[test]
    fn dropping_the_account_code_denies_its_undecided_requests() {
        let hb = isolated();
        let (id, _) = hb.account_code().unwrap();
        let (qr, _) = hb.qr_code(None).unwrap();
        let (a, _, _) = account_ask(&hb, &id, "a");
        let q = hb
            .pair_request("q", "ios", "t", "relay", Some(&qr), "", None, None)
            .unwrap();
        let rx = hb.pair_subscribe(&a.pair_id).unwrap();
        hb.drop_account_code();
        assert!(matches!(&*rx.borrow(), PairState::Denied(r) if r == "account sign-in ended"));
        assert!(matches!(
            *hb.pair_subscribe(&q.pair_id).unwrap().borrow(),
            PairState::Pending
        ));
        let pending = hb.pending_rx().borrow().clone();
        assert_eq!(
            pending
                .iter()
                .map(|p| p.pair_id.as_str())
                .collect::<Vec<_>>(),
            vec![q.pair_id.as_str()]
        );
    }

    #[test]
    fn the_account_row_cannot_be_revoked_as_a_device() {
        let hb = isolated();
        let (id, _) = hb.account_code().unwrap();
        assert_eq!(hb.revoke_device(&id), Err("not a device".into()));
        assert!(hb.is_account_code(&id));
    }

    #[test]
    fn a_qr_request_without_a_pin_still_gets_three_digits() {
        let hb = isolated();
        let (code, _) = hb.qr_code(None).unwrap();
        let a = hb
            .pair_request("a", "iOS", "ua", "relay", Some(&code), "", None, None)
            .unwrap();
        let pin = a.pin.unwrap();
        assert_eq!(pin.len(), 3);
        assert!(pin.bytes().all(|c| c.is_ascii_digit()));
    }
}

#[cfg(windows)]
pub fn local_ips() -> Vec<String> {
    vec!["127.0.0.1".into(), "0.0.0.0".into()]
}
