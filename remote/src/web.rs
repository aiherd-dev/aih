use crate::error::{AppError, Result};
pub use crate::local_transport::default_socket_path;
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::http::{header, StatusCode};
use axum::response::sse::{Event, Sse};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{get, post};
use axum::Extension;
use axum::Router;
use futures_util::stream::Stream;
use serde::Deserialize;
use serde::Serialize;
use std::convert::Infallible;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tracing::{error, info, warn};
use tracing_subscriber::prelude::*;
use typeshare::typeshare;

/// Bind the Unix socket, replacing a stale socket file but refusing to clobber
/// a live server (another `serve` already answering on it).
#[cfg(unix)]
pub fn bind_unix(socket: &str) -> Result<tokio::net::UnixListener> {
    if socket == default_socket_path() {
        aih_platform::runtime_dir().map_err(|e| AppError::HttpError(e.to_string()))?;
    }
    let listener = aih_platform::bind_private_unix(std::path::Path::new(socket))?;
    tokio::net::UnixListener::from_std(listener).map_err(Into::into)
}

/// Keep the bound inode alive and unlink only that endpoint, never a path
/// another process has replaced while this server was running.
#[cfg(unix)]
struct SocketPathLease {
    path: std::path::PathBuf,
    device: u64,
    inode: u64,
    _listener: std::os::fd::OwnedFd,
}
#[cfg(unix)]
impl SocketPathLease {
    fn new(socket: &str, listener: &tokio::net::UnixListener) -> std::io::Result<Self> {
        use std::os::{fd::AsFd, unix::fs::MetadataExt};
        let held = listener.as_fd().try_clone_to_owned()?;
        let metadata = std::fs::symlink_metadata(socket)?;
        Ok(Self {
            path: socket.into(),
            device: metadata.dev(),
            inode: metadata.ino(),
            _listener: held,
        })
    }
}
#[cfg(unix)]
impl Drop for SocketPathLease {
    fn drop(&mut self) {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        if std::fs::symlink_metadata(&self.path).is_ok_and(|metadata| {
            metadata.file_type().is_socket()
                && metadata.dev() == self.device
                && metadata.ino() == self.inode
        }) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

static SIDECAR_SOCKET: std::sync::OnceLock<std::sync::Mutex<Option<String>>> =
    std::sync::OnceLock::new();

pub fn set_sidecar_socket(path: String) {
    *SIDECAR_SOCKET.get_or_init(Default::default).lock().unwrap() = Some(path);
}

pub fn sidecar_socket() -> Option<String> {
    SIDECAR_SOCKET.get()?.lock().unwrap().clone()
}

pub async fn sidecar_up() -> bool {
    let Some(socket) = sidecar_socket() else {
        return false;
    };
    sidecar_reachable(&socket).await
}

async fn sidecar_reachable(socket: &str) -> bool {
    // Readiness must reflect the current listener, including before the first
    // forwarded request and after a crash while nobody is watching panes.
    matches!(
        tokio::time::timeout(
            Duration::from_millis(250),
            crate::local_transport::connect(socket)
        )
        .await,
        Ok(Ok(_))
    )
}

static SUPERVISOR: std::sync::Mutex<Option<std::sync::Arc<crate::sidecar::Supervisor>>> =
    std::sync::Mutex::new(None);

pub fn set_supervisor(s: std::sync::Arc<crate::sidecar::Supervisor>) {
    *SUPERVISOR.lock().unwrap() = Some(s);
}

pub fn supervisor() -> Option<std::sync::Arc<crate::sidecar::Supervisor>> {
    SUPERVISOR.lock().unwrap().clone()
}

/// The public socket's sibling: `aiherd.sock` → `aiherd-tty.sock`.
pub fn sidecar_socket_for(public: &str) -> String {
    if public.starts_with(r"\\.\pipe\") {
        return format!("{public}-tty");
    }
    match public.rsplit_once('.') {
        Some((stem, ext)) if !stem.ends_with('/') => format!("{stem}-tty.{ext}"),
        _ => format!("{public}-tty"),
    }
}

/// Hand a request the gateway does not serve to `aih-tty` over its socket.
fn identity_headers(parts: &mut axum::http::request::Parts) {
    parts.headers.remove("x-aih-client");
    parts.headers.remove("x-aih-peer");
    if let Some(crate::http_backend::ClientName(n)) =
        parts.extensions.get::<crate::http_backend::ClientName>()
    {
        if let Ok(v) = axum::http::HeaderValue::from_str(n) {
            parts.headers.insert("x-aih-client", v);
        }
    }
    if let Some(crate::http_backend::PeerIp(p)) =
        parts.extensions.get::<crate::http_backend::PeerIp>()
    {
        if let Ok(v) = axum::http::HeaderValue::from_str(p) {
            parts.headers.insert("x-aih-peer", v);
        }
    }
}

/// Bodies stream both ways; the client's identity rides as headers.
pub async fn forward(req: axum::extract::Request) -> Response {
    if req.uri().path().starts_with("/api/internal/notification-") {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Some(sock) = sidecar_socket() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "terminal sidecar not configured",
        )
            .into_response();
    };
    let (mut parts, body) = req.into_parts();
    identity_headers(&mut parts);
    let stream = match crate::local_transport::connect(&sock).await {
        Ok(s) => s,
        Err(e) => {
            tracing::debug!(%e, sock, "forward: sidecar unreachable");
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "terminal sidecar not running",
            )
                .into_response();
        }
    };
    let io = hyper_util::rt::TokioIo::new(stream);
    let (mut tx, conn) = match hyper::client::conn::http1::handshake(io).await {
        Ok(x) => x,
        Err(e) => return (StatusCode::BAD_GATEWAY, e.to_string()).into_response(),
    };
    tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });
    let upstream = hyper::Request::from_parts(parts, body);
    match tx.send_request(upstream).await {
        Ok(resp) => {
            let (p, b) = resp.into_parts();
            Response::from_parts(p, axum::body::Body::new(b))
        }
        Err(e) => (StatusCode::BAD_GATEWAY, e.to_string()).into_response(),
    }
}

/// Where the Perfetto trace ring buffer is flushed (normal exit, SIGUSR1, bug
/// report): the cwd for dev runs launched from the repo.
const TRACE_PATH: &str = "aiherd.pftrace";

/// Flush the trace ring to [`TRACE_PATH`], falling back to `~/Library/Logs`
/// (beside aiherd-serve.log) when the cwd isn't writable — the mac app
/// launches the server with cwd `/`. Returns the bytes written and the
/// absolute path of the file.
fn flush_trace(
    ring: &crate::trace_buf::TraceRingBuffer,
) -> std::io::Result<(usize, std::path::PathBuf)> {
    let abs = |p: &str| std::fs::canonicalize(p).unwrap_or_else(|_| p.into());
    match ring.flush_to_file(TRACE_PATH) {
        Ok(n) => Ok((n, abs(TRACE_PATH))),
        Err(_) => {
            let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
            let path = format!("{home}/Library/Logs/{TRACE_PATH}");
            ring.flush_to_file(&path).map(|n| (n, abs(&path)))
        }
    }
}

/// The user's override of sleep prevention while serving: `off` drops the power
/// assertion, `on` puts it back. Stopping every serve mode resets it.
/// `/api/awake/{on|off}`.
async fn api_awake(Path(state_str): Path<String>) -> StatusCode {
    crate::awake::set_suppressed(!matches!(state_str.as_str(), "on" | "true" | "1"));
    StatusCode::NO_CONTENT
}

/// `POST /api/away` — the herd is about to be gone; leave the reason where a
/// client that cannot dial will find it (docs/mailbox.md). The body is the
/// sentence to show, and the answer waits until the box is on the relay,
/// because the caller is holding off a sleep or a quit while it runs.
async fn api_away(body: String) -> StatusCode {
    let reason = body.trim();
    let reason = if reason.is_empty() {
        "the herd went away"
    } else {
        reason
    };
    if crate::mailbox::leave(reason).await {
        StatusCode::NO_CONTENT
    } else {
        // Nothing paired, or no relay to leave it on. Not the caller's problem
        // and not worth failing a quit over.
        StatusCode::ACCEPTED
    }
}

/// Reachability probe for the phone apps: the cheapest possible round-trip.
/// The clients treat any HTTP response as "reachable", so servers without
/// this route still probe fine via the 404.
async fn api_health() -> StatusCode {
    StatusCode::NO_CONTENT
}

#[derive(Serialize)]
#[typeshare]
struct HerdJson {
    name: String,
    bundled_profile: Option<bool>,
    /// The canonical routing id (§11.4), absent when this herd is not published
    /// through a relay. A client keys its stored credential on it: one relay
    /// carries many herds and the relay's host name alone cannot tell them
    /// apart.
    id: Option<String>,
    /// The box behind the name — login, OS, model — for a client that has
    /// several herds saved and one hostname's worth of hint. Optional so a
    /// client too old to know the field, or a herd too old to send it, both
    /// keep working.
    system: Option<crate::hostinfo::SystemJson>,
    /// The wire contract this herd speaks (`src/wire.rs`). A client that ships
    /// a different one refuses the herd instead of silently dropping fields
    /// neither side can see. Optional
    /// only so an *old herd* still parses on a new client — which then refuses
    /// it, absent being as unequal as any other mismatch.
    api: Option<String>,
    /// The advisory channel (`src/notice.rs`). `None` until the herd's first
    /// background fetch lands, and on a herd that never reaches the network.
    notice: Option<crate::notice::NoticeJson>,
    tty: Option<bool>,
    paste_image: Option<crate::paste_image::LimitsJson>,
    paste_file: Option<crate::paste_image::LimitsJson>,
    inbox: Option<crate::inbox::InboxCapJson>,
}

/// Who this herd is, for a client that has just been let in. Named after
/// pairing rather than off the link, which on the relay path says only which
/// relay was dialled.
async fn api_herd(State(ctl): State<crate::http_backend::Ctl>) -> Json<HerdJson> {
    let tty = Some(sidecar_up().await);
    Json(HerdJson {
        name: ctl.herd_name(),
        bundled_profile: Some(aih_swarm::bundled()),
        id: ctl.canonical_id(),
        system: Some(crate::hostinfo::system()),
        api: Some(crate::wire::WIRE_CONTRACT.to_string()),
        notice: crate::notice::rx().borrow().clone(),
        tty,
        paste_image: Some(crate::paste_image::limits()),
        paste_file: Some(crate::paste_image::limits()),
        inbox: Some(crate::inbox::cap()),
    })
}

/// Whether this herd's screen can be reached by `aih vnc` — macOS Screen
/// Sharing's toggle state (`docs/vnc-relay.md`). Hand-written, not `#[typeshare]`d,
/// so it does not move WIRE_CONTRACT: an old client simply never asks. `enabled`
/// is null off macOS.
async fn api_vnc() -> Json<serde_json::Value> {
    Json(serde_json::json!({ "enabled": crate::hostinfo::vnc_enabled() }))
}

/// The bodies of the three owned-pane routes
/// (`docs/superpowers/specs/2026-09-04-owned-pty-pane-design.md`). Hand-written
/// in each client rather than `#[typeshare]`d: a few routes do not justify
/// moving WIRE_CONTRACT and making every installed app refuse a herd it can
/// talk to perfectly well.
#[derive(Deserialize)]
struct CreatePaneBody {
    /// What to run. Omitted means `$SHELL`.
    cmd: Option<String>,
    cwd: Option<String>,
    rows: Option<u16>,
    cols: Option<u16>,
}

#[derive(Deserialize)]
struct ResizeBody {
    rows: u16,
    cols: u16,
}

#[derive(Deserialize)]
struct InputBody {
    /// Standard base64. Raw bytes, because the point of this route is the ones
    /// JSON cannot hold as text — ctrl-C, tab, escape.
    bytes: String,
}

/// `POST /api/panes` — spawn a pane the herd owns.
async fn api_create_pane(Json(body): Json<CreatePaneBody>) -> Response {
    let (rows, cols) =
        crate::owned_pane::sane_size(body.rows.unwrap_or(24), body.cols.unwrap_or(80));
    let pane = match crate::owned_pane::OwnedPane::spawn(
        body.cmd.as_deref(),
        body.cwd.as_deref(),
        rows,
        cols,
    )
    .await
    {
        Ok(p) => p,
        Err(e) => {
            error!(%e, "create_pane: spawn failed");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": e.to_string()})),
            )
                .into_response();
        }
    };
    let full_path = pane.tty_path();
    let name = full_path.strip_prefix("/dev/").unwrap_or(full_path);
    Json(serde_json::json!({"tty": name, "device_path": crate::pane_id::device_path(full_path), "pid": pane.pid()})).into_response()
}

/// `GET /api/panes` — every pane the herd owns, for `aih ssh --attach`.
async fn api_list_panes() -> Response {
    let mut ttys = crate::owned_pane::ttys();
    ttys.sort();
    let panes: Vec<serde_json::Value> = ttys
        .iter()
        .filter_map(|tty| crate::owned_pane::get(tty))
        .map(|p| {
            let (rows, cols) = p.size();
            let tty = p.tty_path();
            serde_json::json!({
                "tty": tty.strip_prefix("/dev/").unwrap_or(tty),
                "pid": p.pid(),
                "rows": rows,
                "cols": cols,
                "title": p.first_line(),
                "shell_id": p.shell_id(),
            })
        })
        .collect();
    // `keeper`, so a client never offers to keep panes that would die anyway:
    // a herd with no keeper beside it holds nothing to hand over.
    Json(serde_json::json!({
        "panes": panes,
        "keeper": crate::owned_pane::keeper_up(),
    }))
    .into_response()
}

/// `POST /api/panes/keep` — leave the owned panes with the keeper when this
/// herd stops. This is the default; retained for older clients and to cancel
/// a previous unkeep request.
#[cfg(windows)]
async fn api_keep_panes() -> Response {
    crate::owned_pane::keep_on_exit();
    Json(serde_json::json!({"kept": crate::owned_pane::ttys().len()})).into_response()
}

#[cfg(unix)]
async fn api_keep_panes() -> Response {
    crate::owned_pane::keep_on_exit();
    let n = crate::owned_pane::ttys().len();
    info!(panes = n, "panes will be left with the keeper on exit");
    Json(serde_json::json!({"kept": n})).into_response()
}

/// `POST /api/panes/unkeep` — explicitly close owned panes on the next clean
/// stop. The choice applies only to this herd process.
async fn api_unkeep_panes() -> Response {
    crate::owned_pane::unkeep_on_exit();
    let n = crate::owned_pane::ttys().len();
    info!(panes = n, "panes will be closed on exit, as asked");
    Json(serde_json::json!({"unkept": n})).into_response()
}

async fn api_update() -> Response {
    (
        StatusCode::CONFLICT,
        "Update this source build on the host.",
    )
        .into_response()
}

/// `POST /api/tty/{name}/resize` — the phone's viewport becomes the pty's size,
/// so the child lays out at the width it will actually be read at.
async fn api_resize(Path(tty_name): Path<String>, Json(body): Json<ResizeBody>) -> Response {
    let Some(pane) = crate::owned_pane::get(&tty_name) else {
        return owned_only(&tty_name);
    };
    match pane.resize_by(None, body.rows, body.cols).await {
        Ok(true) => Json(serde_json::json!({"ok": true})).into_response(),
        Ok(false) => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error": "an ssh client controls this pane's size"})),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

/// `POST /api/tty/{name}/input` — arbitrary bytes onto the pane's input.
///
/// Owned panes only, deliberately, even though several borrowed backends could
/// fake it: raw input into a pane somebody else's window is showing is a
/// different question from input into one this client asked us to create.
async fn api_input(Path(tty_name): Path<String>, Json(body): Json<InputBody>) -> Response {
    let Some(pane) = crate::owned_pane::get(&tty_name) else {
        return owned_only(&tty_name);
    };
    let bytes = match base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        body.bytes.as_bytes(),
    ) {
        Ok(b) => b,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": format!("bytes is not base64: {e}")})),
            )
                .into_response();
        }
    };
    match pane.input(&bytes).await {
        Ok(()) => Json(serde_json::json!({"ok": true})).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

fn owned_only(tty_name: &str) -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(serde_json::json!({
            "error": format!("/dev/{tty_name} is not a pane this herd owns")
        })),
    )
        .into_response()
}

/// `GET /api/traffic` — what this herd has moved by each way out, and when.
/// Your own data, so it rides the same guard as everything else.
async fn api_traffic() -> axum::Json<Vec<crate::traffic::TrafficJson>> {
    axum::Json(crate::traffic::snapshot())
}

#[derive(serde::Deserialize)]
struct HistoryQuery {
    days: Option<u64>,
    /// Minutes instead, for a window shorter than the store's hourly grain.
    /// Traffic only — latency is kept as an hour of histogram per transport.
    mins: Option<u64>,
    /// Hours per bucket. Left out, the store's own span is divided into about
    /// as many columns as the week view draws.
    bucket: Option<u64>,
}

/// `GET /api/traffic/history?days=30&bucket=24` — the same numbers out of the
/// store rather than the ring, which only holds a week.
async fn api_traffic_history(
    Query(q): Query<HistoryQuery>,
) -> axum::Json<crate::traffic::TrafficHistoryJson> {
    // Otherwise the last minute is missing from an answer that reads complete.
    crate::traffic::flush_all();
    if let Some(m) = q.mins {
        return axum::Json(crate::traffic::history_mins(
            m.clamp(1, crate::traffic::MINS as u64),
        ));
    }
    let days = q.days.unwrap_or(7).clamp(1, 3650);
    axum::Json(crate::traffic::history(
        days,
        q.bucket.map(|b| b.clamp(1, 24 * 30)),
    ))
}

/// `GET /api/conn-log` — every connection event this herd has kept, oldest
/// first. The app gets the same list pushed on the SSE stream; a browser reads
/// it here rather than threading one more subscription through the grid.
async fn api_conn_log() -> axum::Json<Vec<crate::connlog::ConnEventJson>> {
    axum::Json(crate::connlog::snapshot())
}

/// `GET /api/latency/history?days=30&bucket=24` — how long requests took, by
/// way out, on the same columns as the traffic history.
async fn api_latency_history(
    Query(q): Query<HistoryQuery>,
) -> axum::Json<crate::latency::LatencyHistoryJson> {
    let days = q.days.unwrap_or(7).clamp(1, 3650);
    axum::Json(crate::latency::history(
        days,
        q.bucket.map(|b| b.clamp(1, 24 * 30)),
    ))
}

/// Time every request, by the way out it arrived on. Layered on the one router
/// every transport clones, so a request is measured the same however it got
/// here.
///
/// Two exclusions, both of which would otherwise be the whole graph:
/// `text/event-stream` responses, which are a subscription rather than a
/// request, and the pairing long-poll, which is *supposed* to sit for minutes.
async fn record_latency(
    via: Option<axum::Extension<crate::http_backend::ViaTag>>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    // The unix socket carries no tag; it is a way out like any other here.
    let via = via.map(|axum::Extension(v)| v.0);
    let via = via.as_deref().unwrap_or("socket");
    // The half this middleware cannot time: the client's own clock for its
    // previous request on this transport, wire included, riding the next one.
    // Client-claimed, so parsed and nothing more — bucket_index clamps
    // garbage into the overflow bucket. Read before the exclusions below so
    // a report that happens to ride the SSE dial still counts.
    if let Some(us) = req
        .headers()
        .get("x-aih-e2e")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
    {
        crate::latency::record(&format!("e2e:{via}"), us, crate::latency::Outcome::Ok);
    }
    let long_poll = req.uri().path() == "/api/pair/wait";
    let started = std::time::Instant::now();
    let res = next.run(req).await;
    let streaming = res
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("text/event-stream") || v == aih_sshwire::CONTENT_TYPE);
    if streaming || long_poll {
        return res;
    }
    let took = started.elapsed().as_micros() as u64;
    let outcome = crate::latency::classify(res.status().as_u16(), took);
    crate::latency::record(via, took, outcome);
    res
}

/// `GET /api/proxy/qr` — the join URL as an SVG, for the dashboard to `<img>`.
///
/// It used to be local-only, because the image *was* the tunnel credential and
/// serving it down the tunnel would have handed a borrowed session permanent
/// access. It now carries a code that can only ask to pair, so every trusted
/// device gets the button — which is the point: a phone can display a code and
/// approve what scans it with the Mac shut.
///
/// Fetching it is also what keeps the pane alive. The same code comes back for
/// `CODE_TTL_MS`, then a fresh one: rotation is a property of the clock, not of
/// how often this was fetched, so a photograph goes stale on its own.
async fn api_proxy_qr(
    State(ctl): State<crate::http_backend::Ctl>,
    headers: HeaderMap,
    via: Option<Extension<crate::http_backend::ViaTag>>,
) -> Response {
    let Some(cfg) = crate::tunnel::load() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let (by, _, _) = caller(&ctl, &headers, via.as_ref().map(|v| v.0 .0.as_str()));
    let code = match ctl.qr_code(by.as_deref()) {
        Ok((_, secret)) => secret,
        Err(e) => {
            warn!(%e, "cannot mint a pairing code");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    match crate::qr::svg(&cfg.join_url(&code)) {
        Ok(svg) => (
            [
                (header::CONTENT_TYPE, "image/svg+xml"),
                (header::CACHE_CONTROL, "no-store"),
            ],
            svg,
        )
            .into_response(),
        Err(e) => {
            warn!(%e, "cannot render proxy QR");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// One configured extra listener: its address plus what is live right now.
#[derive(Serialize)]
#[typeshare]
struct HttpListenerStatusJson {
    ip: String,
    port: u16,
    enabled: bool,
    ephemeral: bool,
    /// Round-tripped so an unrelated UI edit can't silently re-arm pairing on
    /// a listener the user deliberately opened up.
    no_auth: bool,
    /// Round-tripped for the same reason: a settings edit that dropped it would
    /// move a serve session's bytes to whichever way out its address implies.
    via: Option<String>,
    running: bool,
    /// What it is actually listening on: the same as `port`, except when that
    /// was 0 and the kernel picked.
    bound_port: u16,
    clients: u32,
    /// Who is connected right now, for the UI to name them.
    client_list: Vec<crate::http_backend::HttpClientJson>,
    error: Option<String>,
}

/// Extra-listener status: every configured listener plus the bind addresses
/// the settings UI can offer and the devices that completed pairing.
#[derive(Serialize)]
#[typeshare]
struct HttpBackendStatusJson {
    listeners: Vec<HttpListenerStatusJson>,
    ips: Vec<String>,
    devices: Vec<crate::http_backend::AuthTokenJson>,
    tailscale_ip: Option<String>,
    /// The https name a live `tailscale serve` publishes, for the UI to show
    /// against the loopback listener behind it.
    tailscale_serve_url: Option<String>,
}

fn http_backend_status(ctl: &crate::http_backend::Ctl) -> HttpBackendStatusJson {
    let cfg = ctl.config();
    let errors = ctl.bind_errors();
    HttpBackendStatusJson {
        listeners: cfg
            .listeners
            .iter()
            .map(|l| {
                let live = ctl.status(&l.ip, l.port);
                let clients = live.as_ref().map(|(_, c)| c.clone()).unwrap_or_default();
                HttpListenerStatusJson {
                    ip: l.ip.clone(),
                    port: l.port,
                    enabled: l.enabled,
                    ephemeral: l.ephemeral,
                    no_auth: l.no_auth,
                    via: l.via.clone(),
                    running: live.is_some(),
                    bound_port: live.as_ref().map_or(l.port, |(p, _)| *p),
                    clients: clients.len() as u32,
                    client_list: clients,
                    error: errors.get(&format!("{}:{}", l.ip, l.port)).cloned(),
                }
            })
            .collect(),
        ips: crate::http_backend::local_ips(),
        devices: ctl.devices(),
        tailscale_ip: crate::http_backend::tailscale_ip(),
        tailscale_serve_url: crate::tailscale::served_url(),
    }
}

/// Who is asking and how they got here, as the herd *observed* it — never as
/// the body claimed it. The gateway stamps the device that opened a sealed
/// request; a listener's device comes from `check_auth`; the unix socket has
/// neither, and is this user on this machine rather than a device.
fn caller(
    hb: &crate::http_backend::Ctl,
    headers: &HeaderMap,
    via: Option<&str>,
) -> (Option<String>, String, String) {
    let device = headers
        .get(crate::ohttp::DEVICE_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let sealed = device.is_some();
    let name = match &device {
        // Snapshotted by whoever records it, not looked up later: approvers get
        // renamed and revoked, and "admitted by iPhone, revoked 3 Aug" is
        // precisely the row that matters.
        Some(id) => hb
            .device_name(id)
            .unwrap_or_else(|| "a paired device".into()),
        None => "this Mac".into(),
    };
    let via = match (sealed, via) {
        (true, _) => "relay".to_string(),
        (false, Some(v)) => v.to_string(),
        (false, None) => "socket".to_string(),
    };
    (device, name, via)
}

#[derive(Deserialize)]
#[typeshare]
struct PairRequestBodyJson {
    name: String,
    platform: String,
    user_agent: String,
    commit: Option<String>,
    g: Option<String>,
}

/// The pairing handshake's opening reply. The PIN is only ever sent here, to
/// the requesting device — approvers type it, they are never shown it.
#[derive(Serialize)]
#[typeshare]
struct PairStartedJson {
    pair_id: Option<String>,
    pin: Option<String>,
    nonce: Option<String>,
    error: Option<String>,
}

#[derive(Deserialize)]
#[typeshare]
struct PairApproveJson {
    pair_id: String,
    pin: String,
}

#[derive(Deserialize)]
#[typeshare]
struct PairDenyJson {
    pair_id: String,
}

#[derive(Serialize)]
#[typeshare]
struct PairResultJson {
    ok: bool,
    error: Option<String>,
}

#[derive(Deserialize)]
#[typeshare]
struct PairRevokeJson {
    /// Stable across rotation, unlike the credential it used to be: revoking
    /// must not follow the bearer value.
    device_id: String,
}

#[derive(Deserialize)]
#[typeshare]
struct DenyCodeJson {
    code_id: String,
}

#[derive(Deserialize)]
#[typeshare]
struct MintTokenJson {
    name: String,
    platform: String,
}

#[derive(Serialize)]
#[typeshare]
struct MintedTokenJson {
    token: Option<String>,
    error: Option<String>,
}

/// The opening move. Over a listener it is what it always was. Sealed under a
/// QR code it also mints the credential the device will use from here on and
/// hands it over as a rekey directive on *this* response — the only route a
/// QR-sourced secret may reach, and asking does not spend the code.
async fn api_pair_request(
    State(hb): State<crate::http_backend::Ctl>,
    headers: HeaderMap,
    via: Option<Extension<crate::http_backend::ViaTag>>,
    // Only a listener has one: the accept loop attaches it per connection, and
    // nothing inside a sealed envelope carries an address.
    peer: Option<Extension<crate::http_backend::PeerIp>>,
    Json(req): Json<PairRequestBodyJson>,
) -> Response {
    let (_, _, via) = caller(&hb, &headers, via.as_ref().map(|v| v.0 .0.as_str()));
    if via == "relay" {
        let expected = match aih_swarm::selected() {
            Ok(swarm) => swarm.filter(|s| s.pinned()).map(|s| s.id.as_str()),
            Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
        };
        if req.g.as_deref() != expected {
            return (
                StatusCode::FORBIDDEN,
                pair_refused(
                    "update the client and scan a link with the herd's matching relay profile"
                        .into(),
                ),
            )
                .into_response();
        }
    }
    // The code that admitted the asker: whichever QR row opened this request.
    // Observed, not claimed — the gateway put it there.
    let code_id = headers
        .get(crate::ohttp::DEVICE_HEADER)
        .and_then(|v| v.to_str().ok())
        .filter(|_| via == "relay")
        .filter(|id| !hb.is_account_code(id))
        .map(str::to_string);
    match hb.pair_request(
        &req.name,
        &req.platform,
        &req.user_agent,
        &via,
        code_id.as_deref(),
        peer.as_ref().map_or("", |p| p.0 .0.as_str()),
        None,
        None,
    ) {
        Ok(started) => pair_started(started, true),
        Err(e) => pair_refused(e).into_response(),
    }
}

fn pair_refused(error: String) -> Json<PairStartedJson> {
    Json(PairStartedJson {
        pair_id: None,
        pin: None,
        nonce: None,
        error: Some(error),
    })
}

fn pair_started(started: crate::http_backend::PairStarted, show_pin: bool) -> Response {
    let body = Json(PairStartedJson {
        pair_id: Some(started.pair_id),
        pin: started.pin.filter(|_| show_pin),
        nonce: started.nonce,
        error: None,
    });
    // Inside the sealed response, so only the requester sees it. The
    // id moves the client off the transient QR id onto the herd's
    // canonical one, which is why the QR needs no `i=` parameter.
    match started.rekey {
        Some(secret) => {
            let directive = match started.canonical_id {
                Some(id) => format!("{secret}, {id}"),
                None => secret,
            };
            ([(crate::ohttp::REKEY_HEADER, directive)], body).into_response()
        }
        None => body.into_response(),
    }
}

#[derive(Serialize)]
struct InviteJson {
    link: String,
    code_id: String,
}

#[derive(Deserialize)]
struct InviteOptions {
    name: Option<String>,
}

async fn api_invite(
    State(hb): State<crate::http_backend::Ctl>,
    headers: HeaderMap,
    via: Option<Extension<crate::http_backend::ViaTag>>,
    options: Option<Json<InviteOptions>>,
) -> Response {
    if headers.contains_key(crate::ohttp::DEVICE_HEADER) || via.is_some() {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Some(cfg) = crate::tunnel::load() else {
        return (StatusCode::CONFLICT, "no relay configured").into_response();
    };
    if aih_auth::client::read(&aih_auth::client::default_dir()).is_err() {
        return (
            StatusCode::CONFLICT,
            "this herd is not signed in — run `aih login`",
        )
            .into_response();
    }
    match aih_swarm::selected() {
        Ok(Some(swarm)) if swarm.pinned() => {
            return (
                StatusCode::CONFLICT,
                "invites are not available on a private relay yet",
            )
                .into_response()
        }
        Ok(_) => {}
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
    let name = options.and_then(|Json(options)| options.name);
    let name = match name.as_deref().map(crate::invite::parse_name).transpose() {
        Ok(name) => name,
        Err(error) => return (StatusCode::BAD_REQUEST, error).into_response(),
    };
    match hb.invite_code(name) {
        Ok((code_id, secret)) => Json(InviteJson {
            link: format!(
                "aih+relay://{}?s={secret}",
                crate::access_link::relay_host(&cfg.url)
            ),
            code_id,
        })
        .into_response(),
        Err(e) => (StatusCode::TOO_MANY_REQUESTS, e).into_response(),
    }
}

async fn api_invite_grant(
    State(hb): State<crate::http_backend::Ctl>,
    grant: Option<Extension<crate::invite::GrantDevice>>,
    Json(req): Json<crate::invite::GrantRequest>,
) -> Response {
    let Some(Extension(crate::invite::GrantDevice(device))) = grant else {
        return StatusCode::FORBIDDEN.into_response();
    };
    let (user_code, jkt) = (req.user_code.clone(), req.jkt.clone());
    let approve = async move {
        aih_auth::client::approve_device(&aih_auth::client::default_dir(), &user_code, &jkt)
            .await
            .map_err(|e| e.to_string())
    };
    let save = |req: &crate::invite::GrantRequest, name: Option<&str>| {
        crate::connection::save_invited(req, name).map_err(|e| e.to_string())
    };
    match crate::invite::grant(&hb, &device, req, approve, save).await {
        Ok(reply) => Json(reply).into_response(),
        Err((status, error)) => (
            StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST),
            error,
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct InviteResultQuery {
    code_id: String,
}

async fn api_invite_result(
    State(hb): State<crate::http_backend::Ctl>,
    headers: HeaderMap,
    via: Option<Extension<crate::http_backend::ViaTag>>,
    Query(q): Query<InviteResultQuery>,
) -> Response {
    if headers.contains_key(crate::ohttp::DEVICE_HEADER) || via.is_some() {
        return StatusCode::FORBIDDEN.into_response();
    }
    Json(hb.invites.result(&q.code_id).await).into_response()
}

#[derive(Deserialize)]
struct InviteAcceptJson {
    link: String,
    name: Option<String>,
}

async fn api_invite_accept(
    State(hb): State<crate::http_backend::Ctl>,
    headers: HeaderMap,
    via: Option<Extension<crate::http_backend::ViaTag>>,
    Json(req): Json<InviteAcceptJson>,
) -> Response {
    if headers.contains_key(crate::ohttp::DEVICE_HEADER) || via.is_some() {
        return StatusCode::FORBIDDEN.into_response();
    }
    let name = match req
        .name
        .as_deref()
        .map(crate::invite::parse_name)
        .transpose()
    {
        Ok(name) => name,
        Err(error) => return (StatusCode::BAD_REQUEST, error).into_response(),
    };
    {
        let mut status = hb.invites.accept.lock().unwrap();
        if status.started && !status.done && status.error.is_none() {
            return (StatusCode::CONFLICT, "another invite is in progress").into_response();
        }
        if let Err(error) = crate::invite::resume(&hb) {
            return (StatusCode::INTERNAL_SERVER_ERROR, error).into_response();
        }
        match crate::invite::signed_in() {
            Ok(true) => return Json(serde_json::json!({"already_signed_in":true})).into_response(),
            Err(error) => return (StatusCode::INTERNAL_SERVER_ERROR, error).into_response(),
            Ok(false) => {}
        }
        if aih_swarm::selected().map_or(true, |swarm| swarm.is_some_and(|s| s.pinned())) {
            return (
                StatusCode::CONFLICT,
                "invites require the public relay profile",
            )
                .into_response();
        }
        *status = crate::invite::AcceptStatus {
            started: true,
            ..Default::default()
        };
    }
    tokio::spawn(async move {
        let result = async {
            aih_auth::client::suppress_auto_login();
            if crate::tunnel::state().phase != "serving" {
                let state = serve_relay(&hb, None).await;
                if state.phase != "serving" {
                    return Err(state.error.unwrap_or_else(|| "no relay available".into()));
                }
            }
            let progress = hb.invites.clone();
            crate::invite::accept(hb.clone(), req.link, name, move |event| {
                let mut status = progress.accept.lock().unwrap();
                match event {
                    crate::invite::Event::Pin(pin) => status.pin = Some(pin),
                    crate::invite::Event::Done {
                        connected_parent,
                        phones,
                    } => {
                        status.pin = None;
                        status.done = true;
                        status.connected_parent = connected_parent;
                        status.phones = phones;
                    }
                }
            })
            .await
        }
        .await;
        if let Err(reason) = result {
            let mut status = hb.invites.accept.lock().unwrap();
            status.pin = None;
            status.error = Some(reason);
        }
    });
    (
        StatusCode::ACCEPTED,
        Json(serde_json::json!({"already_signed_in":false})),
    )
        .into_response()
}

async fn api_invite_accept_status(
    State(hb): State<crate::http_backend::Ctl>,
    headers: HeaderMap,
    via: Option<Extension<crate::http_backend::ViaTag>>,
) -> Response {
    if headers.contains_key(crate::ohttp::DEVICE_HEADER) || via.is_some() {
        return StatusCode::FORBIDDEN.into_response();
    }
    Json(hb.invites.accept.lock().unwrap().clone()).into_response()
}

async fn api_oauth_pair(
    State(hb): State<crate::http_backend::Ctl>,
    headers: HeaderMap,
    target: Option<Extension<crate::account_admission::PairTarget>>,
    pair_secret: Option<Extension<crate::account_admission::PairSecret>>,
    Json(req): Json<PairRequestBodyJson>,
) -> Response {
    let code_id = headers
        .get(crate::ohttp::DEVICE_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let (Some(target), Some(pair_secret), Some(code_id)) = (target, pair_secret, code_id) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if !hb.is_account_code(&code_id) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Some(commit) = req.commit.filter(|c| {
        c.len() == 64
            && c.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }) else {
        let refused = pair_refused("a 64-hex commit is required".into());
        return (StatusCode::BAD_REQUEST, refused).into_response();
    };
    let binding =
        match crate::account_admission::authorize(&headers, &target.0 .0, "/v1/oauth/pair").await {
            Ok(binding) => binding,
            Err(error) => {
                tracing::warn!(%error, "account pairing refused");
                return StatusCode::UNAUTHORIZED.into_response();
            }
        };
    // Only the sealed path stamps PairSecret, so "relay" is observed, not assumed.
    match hb.pair_request(
        &req.name,
        &req.platform,
        &req.user_agent,
        "relay",
        Some(&code_id),
        "",
        Some((pair_secret.0 .0, commit)),
        Some(binding),
    ) {
        Ok(started) => pair_started(started, false),
        Err(e) => pair_refused(e).into_response(),
    }
}

/// The pairing surface, over whatever transport: ask, wait, approve, deny,
/// revoke, rotate. Split out with `Ctl` as its own state so the gateway's
/// end-to-end test can mount exactly these handlers.
pub fn pair_router(hb: crate::http_backend::Ctl) -> axum::Router {
    axum::Router::new()
        .route("/api/invite", post(api_invite))
        .route("/api/invite/grant", post(api_invite_grant))
        .route("/api/invite/result", get(api_invite_result))
        .route(
            "/api/invite/accept",
            post(api_invite_accept).get(api_invite_accept_status),
        )
        .route("/api/pair/request", post(api_pair_request))
        .route("/v1/oauth/pair", post(api_oauth_pair))
        .route("/api/pair/wait", get(api_pair_wait))
        .route("/api/pair/approve", post(api_pair_approve))
        .route("/api/pair/deny", post(api_pair_deny))
        .route("/api/pair/deny-code", post(api_pair_deny_code))
        .route("/api/pair/revoke", post(api_pair_revoke))
        .route("/api/device/rotate", post(api_device_rotate))
        .route("/api/push/register", post(api_push_register))
        .route(
            "/api/push/settings",
            get(api_push_settings).post(api_push_settings),
        )
        .route("/api/token", post(api_mint_token))
        .with_state(hb)
}

#[derive(Deserialize)]
struct PairWaitQuery {
    id: String,
    reveal: Option<String>,
}

/// The requester's side of the wait, as SSE: `pending` now, then one
/// `approved` or `denied` (data = the reason) and the stream closes.
///
/// A sealed client's credential does not travel here — it arrived as a rekey
/// directive on the request that started the pairing, and approval only makes
/// it live. A listener client has no sealed channel to receive one on, so its
/// bearer token still rides the `approved` frame, which is the one case where
/// something secret is in this stream.
async fn api_pair_wait(
    State(hb): State<crate::http_backend::Ctl>,
    pending: Option<Extension<crate::account_admission::PendingPairId>>,
    Query(q): Query<PairWaitQuery>,
) -> Sse<impl Stream<Item = std::result::Result<Event, Infallible>>> {
    let own = pending.is_some_and(|p| p.0 .0 == q.id);
    let revealed = match q.reveal.as_deref().filter(|_| own) {
        Some(n_p) => hb.pair_reveal(&q.id, n_p),
        None => Ok(()),
    };
    let rx = hb.pair_subscribe(&q.id);
    let stream = async_stream::stream! {
        if let Err(e) = revealed {
            yield Ok(Event::default().event("denied").data(e));
            return;
        }
        let Some(mut rx) = rx else {
            yield Ok(Event::default().event("denied").data("unknown or expired request"));
            return;
        };
        // Slightly past the server-side TTL, so expiry normally arrives as a
        // pushed `denied` rather than this local deadline.
        let deadline = tokio::time::sleep(Duration::from_secs(150));
        tokio::pin!(deadline);
        loop {
            let s = rx.borrow_and_update().clone();
            match s {
                crate::http_backend::PairState::Pending => {
                    yield Ok(Event::default().event("pending").data(""));
                }
                crate::http_backend::PairState::Approved => {
                    let data = hb.take_local_token(&q.id).unwrap_or_default();
                    yield Ok(Event::default().event("approved").data(data));
                    break;
                }
                crate::http_backend::PairState::Denied(reason) => {
                    yield Ok(Event::default().event("denied").data(reason));
                    break;
                }
            }
            tokio::select! {
                res = rx.changed() => { if res.is_err() { break; } }
                _ = &mut deadline => {
                    yield Ok(Event::default().event("denied").data("request expired"));
                    break;
                }
            }
        }
    };
    Sse::new(stream)
}

/// Any already-trusted device may admit the next one — the same model
/// `authorized_keys` and Matter use, and a deliberate trade: a phone can
/// display a fresh code and approve what scans it with the Mac shut. What it
/// costs is that revoking a compromised device does not revoke what that
/// device let in; `approved_by` records the shape of that, and nothing in the
/// auth path reads it.
async fn api_pair_approve(
    State(hb): State<crate::http_backend::Ctl>,
    headers: HeaderMap,
    via: Option<Extension<crate::http_backend::ViaTag>>,
    Json(req): Json<PairApproveJson>,
) -> Json<PairResultJson> {
    let (by, by_name, via) = caller(&hb, &headers, via.as_ref().map(|v| v.0 .0.as_str()));
    match hb.pair_approve(&req.pair_id, &req.pin, by.as_deref(), &by_name, &via) {
        Ok(()) => Json(PairResultJson {
            ok: true,
            error: None,
        }),
        Err(e) => Json(PairResultJson {
            ok: false,
            error: Some(e),
        }),
    }
}

async fn api_pair_deny(
    State(hb): State<crate::http_backend::Ctl>,
    Json(req): Json<PairDenyJson>,
) -> Json<PairResultJson> {
    hb.pair_deny(&req.pair_id);
    Json(PairResultJson {
        ok: true,
        error: None,
    })
}

/// Pre-mints a device token, skipping PIN pairing.
/// Gated by check_auth on TCP like every /api route; open on the unix socket.
async fn api_mint_token(
    State(hb): State<crate::http_backend::Ctl>,
    Json(req): Json<MintTokenJson>,
) -> Json<MintedTokenJson> {
    match hb.mint_token(&req.name, &req.platform) {
        Ok(token) => Json(MintedTokenJson {
            token: Some(token),
            error: None,
        }),
        Err(e) => Json(MintedTokenJson {
            token: None,
            error: Some(e),
        }),
    }
}

async fn api_pair_revoke(
    State(hb): State<crate::http_backend::Ctl>,
    Json(req): Json<PairRevokeJson>,
) -> Response {
    if let Err(e) = hb.revoke_device(&req.device_id) {
        return (StatusCode::BAD_REQUEST, e).into_response();
    }
    Json(http_backend_status(&hb)).into_response()
}

/// Deny everything one code produced and take it off the pane, in one action.
/// A photographed code's cost is a crowded pending list, and clearing it row by
/// row is what prompt fatigue looks like.
async fn api_pair_deny_code(
    State(hb): State<crate::http_backend::Ctl>,
    Json(req): Json<DenyCodeJson>,
) -> Json<PairResultJson> {
    hb.deny_code(&req.code_id);
    Json(PairResultJson {
        ok: true,
        error: None,
    })
}

/// "Rotate this device's key now" — a button rather than a re-pair. The new
/// secret is handed over on that device's next request; nothing is pushed,
/// because there is no channel to push down.
async fn api_device_rotate(
    State(hb): State<crate::http_backend::Ctl>,
    Json(req): Json<PairRevokeJson>,
) -> Json<PairResultJson> {
    match hb.rotate_device(&req.device_id) {
        Ok(()) => Json(PairResultJson {
            ok: true,
            error: None,
        }),
        Err(e) => Json(PairResultJson {
            ok: false,
            error: Some(e),
        }),
    }
}

/// `POST /api/push/register` — a device says where its OS can reach it while
/// the app is closed (`docs/push.md`). Registration only: nothing sends to
/// these yet.
///
/// Deliberately not `#[typeshare]`d. Three fields in and one out does not
/// justify moving WIRE_CONTRACT, which would make every installed app refuse a
/// herd it can otherwise talk to perfectly well — the same call the RfcDoc
/// types made. Each client hand-writes the body.
#[derive(Deserialize)]
struct PushRegisterJson {
    platform: String,
    /// Empty clears the row: it is what an app sends when the user turns the
    /// setting off, and it must not be confused with never having asked.
    token: String,
    /// iOS: "sandbox" for a debug build, "production" for TestFlight and the
    /// App Store. A token from one is `400 BadDeviceToken` against the other,
    /// so the phone reports which rather than the sender guessing.
    #[serde(default)]
    env: String,
    /// The device's "…and when a pane finishes" answer, absent on an app too
    /// old to send it — where true is right, since that is what both phones
    /// default to. A tray banner cannot be refused by app code once the system
    /// has drawn it, so a device that does not want them has to say so here.
    #[serde(default)]
    done: Option<bool>,
    /// How loud each kind should be on this device: `"alert"`, `"quiet"` or
    /// `"silent"`. Absent on an older app, where the sender's own default per
    /// kind is right — a question alerts, a finish is quiet.
    #[serde(default)]
    question_level: Option<String>,
    #[serde(default)]
    done_level: Option<String>,
    #[serde(default)]
    inbox_level: Option<String>,
}

/// `GET`/`POST /api/push/settings` — the herd's one push switch, for the
/// operator's own UI. Deliberately not `#[typeshare]`d: one boolean does not
/// justify moving WIRE_CONTRACT (`docs/push-server.md`).
async fn api_push_settings(
    method: axum::http::Method,
    body: Option<Json<serde_json::Value>>,
) -> Response {
    if method == axum::http::Method::POST {
        if let Some(Json(v)) = body {
            if let Some(on) = v.get("phones").and_then(|v| v.as_bool()) {
                crate::push::set_phones_enabled(on);
            }
        }
    }
    Json(serde_json::json!({ "phones": crate::push::phones_enabled() })).into_response()
}

async fn api_push_register(
    State(hb): State<crate::http_backend::Ctl>,
    headers: HeaderMap,
    device: Option<Extension<crate::http_backend::DeviceId>>,
    Json(req): Json<PushRegisterJson>,
) -> Response {
    // Observed, never claimed, and the authenticated extension wins: on a
    // listener `check_auth` puts the device behind the presented token there,
    // and a client on that path is free to send `x-aih-device` naming somebody
    // else's row. Only the sealed path has no extension, and there the header
    // is the gateway's own — it strips any copy the client sent. The unix
    // socket has neither: it is this user on this machine, not a device.
    let id = device.map(|Extension(d)| d.0).or_else(|| {
        headers
            .get(crate::ohttp::DEVICE_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    });
    let Some(id) = id else {
        return (StatusCode::BAD_REQUEST, "no device on this request").into_response();
    };
    match hb.set_push(
        &id,
        &req.token,
        &req.platform,
        &req.env,
        req.done.unwrap_or(true),
        (
            req.question_level.as_deref().unwrap_or_default(),
            req.done_level.as_deref().unwrap_or_default(),
            req.inbox_level.as_deref().unwrap_or_default(),
        ),
    ) {
        crate::http_backend::SetPush::NoSuchDevice => {
            return (StatusCode::NOT_FOUND, "unknown device").into_response();
        }
        crate::http_backend::SetPush::PersistenceError(error) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, error).into_response();
        }
        // A device re-offers the same address on every connect, so logging
        // every call turned a reconnect burst into eight registrations that
        // were one. Only a change is news.
        crate::http_backend::SetPush::Unchanged => {}
        crate::http_backend::SetPush::Stored => info!(
            device = %id, platform = %req.platform, env = %req.env,
            done = req.done.unwrap_or(true),
            have_token = !req.token.is_empty(), "push registration"
        ),
    }
    Json(serde_json::json!({"ok": true})).into_response()
}

async fn api_http_backend(
    State(ctl): State<crate::http_backend::Ctl>,
) -> Json<HttpBackendStatusJson> {
    Json(http_backend_status(&ctl))
}

async fn api_set_http_backend(
    State(ctl): State<crate::http_backend::Ctl>,
    Json(req): Json<crate::http_backend::HttpBackendConfigJson>,
) -> Json<HttpBackendStatusJson> {
    if let Err(e) = crate::http_backend::save(&req) {
        warn!(%e, "http backend config not saved");
    }
    ctl.apply(&req).await;
    Json(http_backend_status(&ctl))
}

#[derive(Deserialize)]
#[typeshare]
struct TailscaleServeBodyJson {
    /// Skip pairing on the listener behind the published name. Default off:
    /// the name is reachable by the whole tailnet, so approval is the safe
    /// default and this is the explicit opt-out.
    #[serde(default)]
    no_auth: bool,
}

#[derive(Serialize)]
#[typeshare]
struct TailscaleServeJson {
    url: Option<String>,
    /// The loopback port `tailscale serve` was pointed at, so the UI can name
    /// the listener it created.
    port: Option<u16>,
    error: Option<String>,
}

/// The loopback listener `tailscale serve` proxies to. Port 0: the kernel
/// picks, and the UI is told which. Ephemeral, because a serve that isn't
/// running has no use for the port it used last time.
const TS_SERVE_KEY: (&str, u16) = ("127.0.0.1", 0);

/// Publish the dashboard at the node's tailnet HTTPS name, in front of a
/// pairing-gated loopback listener. `tailscale serve` would just as happily
/// proxy the unix socket, which would hand every peer an unguarded dashboard.
async fn api_tailscale_serve(
    State(ctl): State<crate::http_backend::Ctl>,
    Json(req): Json<TailscaleServeBodyJson>,
) -> Json<TailscaleServeJson> {
    let out = start_tailscale_serve(&ctl, req.no_auth).await;
    if out.error.is_none() {
        crate::serve_restore::update(|c| {
            c.tailscale = Some(crate::serve_restore::TailscaleServeJson {
                no_auth: req.no_auth,
            })
        });
    }
    Json(out)
}

/// Split out of the route so the startup restore can publish exactly the same
/// way: the listener this serve rides is ephemeral, so unlike the configured
/// ones it is not brought back by `http_backend::load`.
async fn start_tailscale_serve(
    ctl: &crate::http_backend::Ctl,
    no_auth: bool,
) -> TailscaleServeJson {
    let (ip, port) = TS_SERVE_KEY;
    let mut cfg = ctl.config();
    if !cfg.listeners.iter().any(|l| l.ip == ip && l.port == port) {
        cfg.listeners
            .push(crate::http_backend::HttpListenerConfigJson {
                ip: ip.into(),
                port,
                enabled: true,
                ephemeral: true,
                no_auth,
                // Said, not derived: this one binds loopback for `tailscale
                // serve` to proxy, so its address reads as local.
                via: Some("tailscale".into()),
            });
        ctl.apply(&cfg).await;
    }
    let Some((bound, _)) = ctl.status(ip, port) else {
        return TailscaleServeJson {
            url: None,
            port: None,
            error: Some("could not open a local port to serve".into()),
        };
    };
    match crate::tailscale::serve(bound).await {
        Ok(url) => TailscaleServeJson {
            url: Some(url),
            port: Some(bound),
            error: None,
        },
        Err(e) => TailscaleServeJson {
            url: None,
            port: Some(bound),
            error: Some(e),
        },
    }
}

/// Re-publish whatever was being served when the server last went down. A
/// command-line flag wins over the remembered mode — it is this run's explicit
/// instruction — and a restore that fails keeps its entry, since stopping a
/// serve is the only thing that means "not any more".
async fn restore_serve(
    ctl: crate::http_backend::Ctl,
    remembered: crate::serve_restore::ServeRestoreJson,
    had_tailscale_flag: bool,
    had_proxy_flag: bool,
) {
    if !had_proxy_flag {
        // `relay.url` is the record of the last dial, not the instruction: the
        // relay is resolved again here (debug override, else the seed list), or
        // switching the debug section off would be undone by the next launch.
        if remembered.relay.is_some() {
            match crate::tunnel::start(&ctl, None).await {
                Ok(st) => info!(url = ?st.url, "relay serve restored"),
                Err(e) => warn!(%e, "relay serve not restored"),
            }
        }
    }
    if !had_tailscale_flag {
        if let Some(ts) = remembered.tailscale {
            let out = start_tailscale_serve(&ctl, ts.no_auth).await;
            match (out.url, out.error) {
                (Some(url), _) => info!(url, "tailscale serve restored"),
                (None, e) => warn!(error = ?e, "tailscale serve not restored"),
            }
        }
    }
}

/// The tailnet's other machines, for the connect picker. Shells out, so it is
/// its own route rather than a field on the polled status.
async fn api_tailscale_peers() -> Json<Vec<crate::tailscale::TailscalePeerJson>> {
    Json(crate::tailscale::peers().await.unwrap_or_default())
}

#[derive(Deserialize)]
struct AccessLinkQuery {
    /// tailscale | ts-svc | relay | web | http
    kind: String,
    /// Which listener, for the plain `http` form only.
    ip: Option<String>,
    port: Option<u16>,
}

#[derive(Serialize)]
#[typeshare]
struct AccessLinkJson {
    uri: Option<String>,
    error: Option<String>,
}

/// The same link as `/api/access-link`, as a scannable SVG — no-store for the
/// reason the proxy QR is: it carries a credential.
async fn api_access_link_qr(
    State(ctl): State<crate::http_backend::Ctl>,
    axum::extract::Query(q): axum::extract::Query<AccessLinkQuery>,
) -> Response {
    let uri = match crate::access_link::build(&q.kind, q.ip.as_deref(), q.port, &ctl).await {
        Ok(uri) => uri,
        Err(e) => return (StatusCode::CONFLICT, e).into_response(),
    };
    match crate::qr::svg(&uri) {
        Ok(svg) => (
            [
                (header::CONTENT_TYPE, "image/svg+xml"),
                (header::CACHE_CONTROL, "no-store"),
            ],
            svg,
        )
            .into_response(),
        Err(e) => {
            warn!(%e, "cannot render access-link QR");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

#[derive(Deserialize)]
struct VerifyQuery {
    host: String,
}

#[derive(Serialize)]
#[typeshare]
struct TailscaleVerifyJson {
    /// None when the link belongs to this tailnet and its machine is up.
    error: Option<String>,
}

/// Checked before a pasted `aih+tailscale://` link is dialled, so the wrong
/// tailnet reads as that rather than as a connection timeout.
async fn api_tailscale_verify(
    axum::extract::Query(q): axum::extract::Query<VerifyQuery>,
) -> Json<TailscaleVerifyJson> {
    Json(TailscaleVerifyJson {
        error: crate::tailscale::verify(&q.host).await.err(),
    })
}

/// The copyable link for one serve-by. Carries a device token, so it is exactly
/// as exposed as `/api/token`, which mints them: gated by pairing on every TCP
/// listener, open on the unix socket.
async fn api_access_link(
    State(ctl): State<crate::http_backend::Ctl>,
    axum::extract::Query(q): axum::extract::Query<AccessLinkQuery>,
) -> Json<AccessLinkJson> {
    match crate::access_link::build(&q.kind, q.ip.as_deref(), q.port, &ctl).await {
        Ok(uri) => Json(AccessLinkJson {
            uri: Some(uri),
            error: None,
        }),
        Err(e) => Json(AccessLinkJson {
            uri: None,
            error: Some(e),
        }),
    }
}

/// Publish this herd through an aih-proxy, or stop. Every field is optional
/// because the common case is one button and no dialog: the seed list
/// (docs/remote-protocol.md §12) names the relays, so nothing has to be typed.
///
/// `url` is the escape hatch — a relay named outright, dialled without a walk.
/// `debug_url`/`debug_enabled` are the folded debug section, persisted before
/// the dial so one POST can set them and serve.
#[derive(Deserialize)]
#[typeshare]
struct RelayServeBodyJson {
    url: Option<String>,
    debug_url: Option<String>,
    debug_enabled: Option<bool>,
}

async fn api_relay_serve(
    State(ctl): State<crate::http_backend::Ctl>,
    body: Option<Json<RelayServeBodyJson>>,
) -> Json<crate::tunnel::RelayServeStateJson> {
    let b = body.map(|Json(b)| b);
    if let Some(b) = &b {
        if b.debug_url.is_some() || b.debug_enabled.is_some() {
            if let Err(e) = crate::tunnel::set_debug(b.debug_url.clone(), b.debug_enabled) {
                if aih_swarm::bundled() {
                    return Json(crate::tunnel::RelayServeStateJson {
                        phase: "failed".into(),
                        error: Some(e.to_string()),
                        ..Default::default()
                    });
                }
                warn!(%e, "cannot store the debug relay");
            }
        }
    }
    let explicit = b.and_then(|b| b.url).filter(|u| !u.is_empty());
    Json(serve_relay(&ctl, explicit).await)
}

async fn serve_relay(
    hb: &crate::http_backend::Ctl,
    explicit: Option<String>,
) -> crate::tunnel::RelayServeStateJson {
    match crate::tunnel::start(hb, explicit.as_deref()).await {
        Ok(st) => {
            // A record of what this herd was publishing, so a restart publishes
            // again — the URL is re-resolved then, not replayed, or switching
            // the debug section off would be undone by the next launch.
            crate::serve_restore::update(|c| {
                c.relay = Some(crate::serve_restore::RelayServeJson {
                    url: st.url.clone().unwrap_or_default(),
                })
            });
            st
        }
        Err(e) => crate::tunnel::RelayServeStateJson {
            phase: "failed".into(),
            url: explicit,
            error: Some(e),
            ..Default::default()
        },
    }
}

async fn api_relay_serve_state() -> Json<crate::tunnel::RelayServeStateJson> {
    Json(crate::tunnel::state())
}

async fn api_relay_login(
    State(ctl): State<crate::http_backend::Ctl>,
) -> Json<crate::tunnel::RelayServeStateJson> {
    static WAITING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    aih_auth::client::start_login();
    if !WAITING.swap(true, std::sync::atomic::Ordering::SeqCst) {
        tokio::spawn(async move {
            for _ in 0..900 {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                if aih_auth::client::read(&aih_auth::client::default_dir()).is_ok()
                    && !aih_auth::client::sign_in().required
                {
                    if crate::tunnel::state().phase != "serving" {
                        serve_relay(&ctl, None).await;
                    }
                    break;
                }
                let sign_in = aih_auth::client::sign_in();
                // A browser-launch error still has a usable device code. The
                // user can open it manually and complete this same attempt.
                if sign_in.error.is_some() && sign_in.url.is_none() {
                    break;
                }
            }
            WAITING.store(false, std::sync::atomic::Ordering::SeqCst);
        });
    }
    Json(crate::tunnel::state())
}

async fn api_relay_logout(State(ctl): State<crate::http_backend::Ctl>) -> Response {
    if let Err(error) = aih_auth::client::delete_herd_entry(&aih_auth::client::default_dir()).await
    {
        tracing::warn!(%error, "herd entry delete failed; revocation still hides it");
    }
    match aih_auth::client::logout(&aih_auth::client::default_dir()).await {
        Ok(()) => {
            ctl.drop_account_code();
            crate::tunnel::stop().await;
            crate::serve_restore::update(|c| c.relay = None);
            Json(crate::tunnel::state()).into_response()
        }
        Err(error) => (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({"error":error.to_string()})),
        )
            .into_response(),
    }
}

async fn api_stop_relay_serve() -> Json<crate::tunnel::RelayServeStateJson> {
    crate::tunnel::stop().await;
    crate::serve_restore::update(|c| c.relay = None);
    Json(crate::tunnel::state())
}

/// Drops the listener too: leaving it up would keep a port open for a name
/// that no longer resolves to it.
async fn api_stop_tailscale_serve(
    State(ctl): State<crate::http_backend::Ctl>,
) -> Json<TailscaleServeJson> {
    let error = crate::tailscale::reset().await.err();
    let (ip, port) = TS_SERVE_KEY;
    let mut cfg = ctl.config();
    cfg.listeners.retain(|l| !(l.ip == ip && l.port == port));
    ctl.apply(&cfg).await;
    crate::serve_restore::update(|c| c.tailscale = None);
    Json(TailscaleServeJson {
        url: None,
        port: None,
        error,
    })
}

async fn api_kill(Path(tty_name): Path<String>, req: axum::extract::Request) -> Response {
    if let Some(owned) = crate::owned_pane::get(&tty_name) {
        return match owned.hangup() {
            Ok(()) => Json(serde_json::json!({"killed": [owned.pid()]})).into_response(),
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": e.to_string()})),
            )
                .into_response(),
        };
    }
    forward(req).await
}

fn stamped(name: &str, data: impl AsRef<str>) -> Event {
    Event::default()
        .id(now_ms().to_string())
        .event(name)
        .data(data)
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Existing TtyScreenJson keyframes for a gateway without the analytics sidecar.
/// `terminal_type: aih` tells mobile to attach its native terminal over SSH.
async fn owned_tty_list() -> String {
    #[cfg(windows)]
    if let Some(pipe) = crate::ssh_guardian::active_pipe() {
        let target = crate::client::Target::Unix(pipe.to_string());
        if let Ok((200, bytes)) = crate::client::status_request(
            &target,
            "GET",
            "/api/internal/owned/tty-list",
            "application/json",
            Vec::new(),
        )
        .await
        {
            if let Ok(snapshot) = String::from_utf8(bytes) {
                return snapshot;
            }
        }
        return "[]".into();
    }
    let mut names = crate::owned_pane::ttys();
    names.sort();
    let mut panes = Vec::new();
    for name in names {
        let Some(pane) = crate::owned_pane::get(&name) else {
            continue;
        };
        let screen = pane.screen_now();
        let preview: Vec<_> = screen
            .lines()
            .filter(|s| !s.trim().is_empty())
            .take(8)
            .collect();
        panes.push(serde_json::json!({
            "tty": pane.tty_path(), "has_terminal": true, "terminal_type": "aih",
            "screen": screen, "screen_full": true, "screen_edits": [],
            "screen_lines": screen.split('\n').count(), "title": pane.title().await,
            "cwd": "", "files": [], "nudging": false, "tracked": true, "agent": "",
            "nudge_history": [], "classify_history": [], "preview": preview,
            "last_change_at": null, "last_word_change_at": null,
        }));
    }
    serde_json::to_string(&panes).expect("owned pane snapshot")
}

/// Pane frames from the sidecar, re-dialed whenever its stream ends, so a
/// phone that stays connected across a sidecar restart gets the new keyframe.
fn pane_frames() -> tokio::sync::mpsc::Receiver<(String, String)> {
    let (tx, rx) = tokio::sync::mpsc::channel::<(String, String)>(4096);
    tokio::spawn(async move {
        let mut delay = Duration::from_secs(1);
        let mut last_owned = None;
        loop {
            if tx.is_closed() {
                return;
            }
            let Some(sock) = sidecar_socket() else {
                let snapshot = owned_tty_list().await;
                if last_owned.as_ref() != Some(&snapshot) {
                    if tx
                        .send(("tty_list".into(), snapshot.clone()))
                        .await
                        .is_err()
                    {
                        return;
                    }
                    last_owned = Some(snapshot);
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
                continue;
            };
            let target = crate::client::Target::Unix(sock);
            let tx2 = tx.clone();
            let full_hit = std::sync::Arc::new(AtomicBool::new(false));
            let full_seen = full_hit.clone();
            let mut on = move |event: &str, data: &str| match tx2
                .try_send((event.to_string(), data.to_string()))
            {
                Ok(()) => true,
                Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                    full_seen.store(true, Ordering::Relaxed);
                    false
                }
                Err(_) => false,
            };
            let started = Instant::now();
            let r = crate::client::get_sse_stream(&target, "/api/processes", &mut on).await;
            if tx.is_closed() {
                return;
            }
            if full_hit.load(Ordering::Relaxed) {
                // Screens are deltas after the keyframe: wait for room, never drop.
                let since = Instant::now();
                while tx.capacity() < tx.max_capacity() / 2
                    && since.elapsed() < Duration::from_secs(30)
                    && !tx.is_closed()
                {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
                continue;
            }
            if started.elapsed() > Duration::from_secs(60) {
                delay = Duration::from_secs(1);
            }
            tracing::debug!(?r, ?delay, "pane stream ended; re-dialing sidecar");
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(Duration::from_secs(30));
        }
    });
    rx
}

async fn sse_processes_merged(
    State(ctl): State<crate::http_backend::Ctl>,
    progress: Option<Extension<tokio::sync::watch::Receiver<crate::notice::HerdUpdateJson>>>,
    via_backend: Option<Extension<crate::http_backend::SseClients>>,
    peer: Option<Extension<crate::http_backend::PeerIp>>,
    who: Option<Extension<crate::http_backend::ClientName>>,
) -> Sse<impl Stream<Item = std::result::Result<Event, Infallible>>> {
    let client_guard = via_backend.map(|Extension(c)| {
        crate::http_backend::client_guard(
            c.0,
            peer.map_or_else(|| "?".into(), |Extension(p)| p.0),
            who.map(|Extension(w)| w.0),
        )
    });
    let mut conn_log_rx = crate::connlog::rx();
    let mut notice_rx = crate::notice::rx();
    let mut update_rx = crate::notice::ask_rx();
    let mut progress = progress.map(|Extension(rx)| rx);
    let mut awake_rx = crate::awake::state_rx();
    let mut pair_rx = ctl.pending_rx();
    let mut inbox_rx = crate::inbox::rev_rx();
    let mut panes = pane_frames();
    let stream = async_stream::stream! {
        let _client_guard = client_guard;
        let notice = notice_rx.borrow_and_update().as_ref().and_then(|n| serde_json::to_string(n).ok()).unwrap_or_default();
        yield Ok(stamped("notice", notice));
        if let Some(rx) = &mut progress {
            let state = serde_json::to_string(&*rx.borrow_and_update()).unwrap();
            yield Ok(stamped("update_status", state));
        }
        let awake = *awake_rx.borrow_and_update();
        yield Ok(stamped("awake", awake));
        let conns = serde_json::to_string(&*conn_log_rx.borrow_and_update()).unwrap();
        yield Ok(stamped("conn_log", conns));
        let pairs = serde_json::to_string(&*pair_rx.borrow_and_update()).unwrap();
        yield Ok(stamped("pair_requests", pairs));
        let rev = *inbox_rx.borrow_and_update();
        yield Ok(stamped("inbox", rev.to_string()));
        loop {
            tokio::select! {
                Some((event, data)) = panes.recv() => yield Ok(stamped(&event, data)),
                Ok(()) = conn_log_rx.changed() => {
                    let v = serde_json::to_string(&*conn_log_rx.borrow_and_update()).unwrap();
                    yield Ok(stamped("conn_log", v));
                }
                Ok(()) = notice_rx.changed() => {
                    let v = notice_rx.borrow_and_update().as_ref().and_then(|n| serde_json::to_string(n).ok()).unwrap_or_default();
                    yield Ok(stamped("notice", v));
                }
                Ok(()) = update_rx.changed() => { yield Ok(stamped("update", String::new())); }
                Some(state) = async {
                    let rx = progress.as_mut()?;
                    rx.changed().await.ok()?;
                    serde_json::to_string(&*rx.borrow_and_update()).ok()
                } => yield Ok(stamped("update_status", state)),
                Ok(()) = awake_rx.changed() => {
                    let v = *awake_rx.borrow_and_update();
                    yield Ok(stamped("awake", v));
                }
                Ok(()) = pair_rx.changed() => {
                    let v = serde_json::to_string(&*pair_rx.borrow_and_update()).unwrap();
                    yield Ok(stamped("pair_requests", v));
                }
                Ok(()) = inbox_rx.changed() => {
                    let rev = *inbox_rx.borrow_and_update();
                    yield Ok(stamped("inbox", rev.to_string()));
                }
                else => break,
            }
        }
    };
    Sse::new(stream)
}

/// Deny framing even by another port on the same site. Append a separate CSP
/// policy so file previews retain their existing sandbox restrictions.
pub(crate) fn protect_frames(response: &mut Response) {
    response.headers_mut().append(
        header::CONTENT_SECURITY_POLICY,
        axum::http::HeaderValue::from_static("frame-ancestors 'none'"),
    );
    response.headers_mut().insert(
        header::X_FRAME_OPTIONS,
        axum::http::HeaderValue::from_static("DENY"),
    );
}

async fn frame_protection(req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let mut response = next.run(req).await;
    protect_frames(&mut response);
    response
}

pub fn gateway_router(ctl: &crate::http_backend::Ctl) -> Router {
    Router::new()
        .route("/api/health", get(api_health))
        .route("/api/processes", get(sse_processes_merged))
        .route("/api/herd", get(api_herd))
        .route("/api/version", get(|| async { env!("GIT_VERSION") }))
        .route("/api/vnc", get(api_vnc))
        .route("/api/awake/{state}", post(api_awake))
        .route("/api/away", post(api_away))
        .route("/api/update", post(api_update))
        .route("/api/proxy/qr", get(api_proxy_qr))
        .route("/api/traffic", get(api_traffic))
        .route("/api/traffic/history", get(api_traffic_history))
        .route("/api/latency/history", get(api_latency_history))
        .route("/api/conn-log", get(api_conn_log))
        .route(
            "/api/http-backend",
            get(api_http_backend).post(api_set_http_backend),
        )
        .route(
            "/api/tailscale-serve",
            post(api_tailscale_serve).delete(api_stop_tailscale_serve),
        )
        .route("/api/tailscale-peers", get(api_tailscale_peers))
        .route("/api/access-link", get(api_access_link))
        .route("/api/access-link/qr", get(api_access_link_qr))
        .route("/api/tailscale-verify", get(api_tailscale_verify))
        .route(
            "/api/relay",
            get(api_relay_serve_state)
                .post(api_relay_serve)
                .delete(api_stop_relay_serve),
        )
        .route("/api/relay/login", post(api_relay_login))
        .route("/api/relay/logout", post(api_relay_logout))
        .route("/api/tty/{name}/resize", post(api_resize))
        .route("/api/tty/{name}/input", post(api_input))
        .route("/api/panes", get(api_list_panes).post(api_create_pane))
        .route("/api/panes/keep", post(api_keep_panes))
        .route("/api/panes/unkeep", post(api_unkeep_panes))
        .route("/api/tty/{name}/kill", post(api_kill))
        .with_state(ctl.clone())
        .merge(pair_router(ctl.clone()))
        .merge(crate::sshrelay::ssh_router())
        .merge(crate::paste_image::router())
        .merge(crate::inbox::router(ctl.clone()))
        .merge(crate::vncrelay::vnc_router())
        .merge(crate::rdprelay::rdp_router())
        .merge(crate::chromerelay::chrome_router())
        .fallback(forward)
        .layer(axum::middleware::from_fn(frame_protection))
}

#[derive(serde::Deserialize)]
struct PushFlip {
    kind: String,
    badge: u32,
    tty: String,
    body: String,
    #[serde(default)]
    sender: Option<String>,
    #[serde(default)]
    occurrence_id: String,
    #[serde(default)]
    scope: String,
}

type VisiblePush = (tokio::time::Instant, PushFlip, VisiblePushAttempt);

struct VisiblePushAttempt(std::sync::Arc<std::sync::atomic::AtomicUsize>);

impl Drop for VisiblePushAttempt {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

#[derive(Default)]
struct PushQueue {
    pending: std::collections::VecDeque<VisiblePush>,
    outstanding: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    coalesced: u64,
    dropped: u64,
}

impl PushQueue {
    fn enqueue(&mut self, f: PushFlip, capacity: usize) -> StatusCode {
        if f.body.len()
            + f.tty.len()
            + f.kind.len()
            + f.scope.len()
            + f.occurrence_id.len()
            + f.sender.as_ref().map_or(0, String::len)
            > 16 * 1024
        {
            self.dropped += 1;
            return StatusCode::PAYLOAD_TOO_LARGE;
        }
        // Count the replacement before dropping a coalesced or evicted alert.
        // Cleanup must wait for both queued and in-flight attempts.
        self.outstanding.fetch_add(1, Ordering::SeqCst);
        let attempt = VisiblePushAttempt(self.outstanding.clone());
        if f.kind != "inbox" {
            if let Some(i) = self
                .pending
                .iter()
                .position(|(_, p, _)| p.kind != "inbox" && p.scope == f.scope && p.tty == f.tty)
            {
                self.pending.remove(i);
                self.coalesced += 1;
            }
        }
        if self.pending.len() >= capacity {
            self.dropped += 1;
            if let Some(i) = self
                .pending
                .iter()
                .position(|(_, p, _)| f.kind == "inbox" && p.kind != "inbox")
            {
                self.pending.remove(i);
            } else {
                return StatusCode::TOO_MANY_REQUESTS;
            }
        }
        self.pending
            .push_back((tokio::time::Instant::now(), f, attempt));
        StatusCode::NO_CONTENT
    }
}

struct VisiblePushSender {
    // The worker owns the queue. If it stops, reject new work and release queued attempts.
    queue: std::sync::Weak<std::sync::Mutex<PushQueue>>,
    notify: tokio::sync::Notify,
}

impl VisiblePushSender {
    fn enqueue(&self, flip: PushFlip) -> StatusCode {
        let Some(queue) = self.queue.upgrade() else {
            return StatusCode::SERVICE_UNAVAILABLE;
        };
        let status = queue.lock().unwrap().enqueue(flip, 128);
        if status.is_success() {
            self.notify.notify_one();
        }
        status
    }
}

static PUSH_TX: std::sync::OnceLock<VisiblePushSender> = std::sync::OnceLock::new();
static CLEANUP_TX: std::sync::OnceLock<tokio::sync::mpsc::Sender<crate::notification::Occurrence>> =
    std::sync::OnceLock::new();

/// Started once inside the runtime by `run_gateway`: one Notifier, so its
/// per-device floor survives the sidecar restarting.
pub fn start_push_task(ctl: crate::http_backend::Ctl) {
    let queue = std::sync::Arc::new(std::sync::Mutex::new(PushQueue::default()));
    let pending = queue.lock().unwrap().outstanding.clone();
    if PUSH_TX
        .set(VisiblePushSender {
            queue: std::sync::Arc::downgrade(&queue),
            notify: Default::default(),
        })
        .is_err()
    {
        return;
    }
    let sender = PUSH_TX.get().unwrap();
    let (cleanup_tx, mut cleanup_rx) = tokio::sync::mpsc::channel(128);
    let _ = CLEANUP_TX.set(cleanup_tx);
    let cleanup_ctl = ctl.clone();
    tokio::spawn(async move {
        let mut pusher = crate::push::Notifier::default();
        let mut cleanup = crate::push::CleanupQueue::default();
        let mut clock = tokio::time::interval(std::time::Duration::from_secs(1));
        clock.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                retired = cleanup_rx.recv() => {
                    let Some(retired) = retired else { break };
                    cleanup.retire(retired);
                }
                _ = clock.tick() => {
                    if pending.load(std::sync::atomic::Ordering::SeqCst) == 0 {
                        pusher.cleanup(&cleanup_ctl, &mut cleanup).await;
                    }
                }
            }
        }
    });

    // A slow background provider send must never block visible alerts.
    tokio::spawn(async move {
        let mut pusher = crate::push::Notifier::default();
        loop {
            let next = queue.lock().unwrap().pending.pop_front();
            let Some((asked, f, _attempt)) = next else {
                sender.notify.notified().await;
                continue;
            };
            let kind = match f.kind.as_str() {
                "question" => crate::notification::AlertKind::Question,
                "done" => crate::notification::AlertKind::Done,
                "inbox" => {
                    pusher
                        .inbox(&ctl, f.sender.as_deref(), &f.body, asked)
                        .await;
                    continue;
                }
                _ => continue,
            };
            let occurrence = crate::notification::Occurrence {
                occurrence_id: f.occurrence_id,
                scope: f.scope,
                tty: f.tty,
                kind,
            };
            pusher
                .flip(&ctl, f.badge, &occurrence, &f.body, asked)
                .await;
        }
    });
}

async fn internal_push_cleanup(
    State(ctl): State<crate::http_backend::Ctl>,
    Json(alert): Json<crate::notification::Occurrence>,
) -> StatusCode {
    if aih_swarm::private() || ctl.canonical_id().as_deref() != Some(&alert.scope) {
        return StatusCode::NO_CONTENT;
    }
    if !crate::notification::matches_id(&alert.occurrence_id, &alert.scope, &alert.tty, alert.kind)
    {
        return StatusCode::BAD_REQUEST;
    }
    match CLEANUP_TX.get().map(|tx| tx.try_send(alert)) {
        Some(Ok(())) => StatusCode::NO_CONTENT,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    }
}

pub(crate) fn queue_inbox_push(sender: Option<String>, body: String) {
    if let Some(tx) = PUSH_TX.get() {
        tx.enqueue(PushFlip {
            kind: "inbox".into(),
            badge: 0,
            tty: "inbox".into(),
            body,
            sender,
            occurrence_id: String::new(),
            scope: String::new(),
        });
    }
}

async fn internal_push(Json(f): Json<PushFlip>) -> StatusCode {
    match PUSH_TX.get() {
        Some(tx) => tx.enqueue(f),
        None => StatusCode::SERVICE_UNAVAILABLE,
    }
}

async fn internal_notification_scope(
    State(ctl): State<crate::http_backend::Ctl>,
) -> std::result::Result<Json<crate::http_backend::NotificationScope>, StatusCode> {
    tokio::task::spawn_blocking(move || ctl.notification_scope())
        .await
        .map_err(|err| {
            warn!(%err, "notification scope task failed");
            StatusCode::SERVICE_UNAVAILABLE
        })?
        .map(Json)
        .map_err(|err| {
            warn!(%err, "cannot load notification scope");
            StatusCode::SERVICE_UNAVAILABLE
        })
}

pub fn internal_router(ctl: &crate::http_backend::Ctl) -> Router {
    let router = Router::new()
        .merge(crate::expose::control_router())
        .merge(crate::talk::control_router());
    #[cfg(unix)]
    let router = router.merge(crate::share::control_router());
    router
        .merge(
            Router::new()
                .route(
                    "/api/internal/notification-scope",
                    get(internal_notification_scope),
                )
                .route("/api/internal/push-cleanup", post(internal_push_cleanup))
                .with_state(ctl.clone()),
        )
        .route("/api/internal/push", post(internal_push))
        .route("/api/internal/owned", get(internal_owned_list))
        .route(
            "/api/internal/owned/{tty}/screen",
            get(internal_owned_screen),
        )
        .route("/api/internal/owned/{tty}/key", post(internal_owned_key))
        .route(
            "/api/internal/owned/{tty}/mouse",
            post(internal_owned_mouse),
        )
        .route(
            "/api/internal/owned/{tty}/scroll",
            post(internal_owned_scroll),
        )
}

/// The Windows SSH guardian serves only the channel and pane APIs. It never
/// publishes a relay record or accepts an internet listener.
#[cfg(windows)]
pub fn ssh_guardian_router() -> Router {
    let ctl = crate::http_backend::Ctl::default();
    Router::new()
        .route("/api/health", get(api_health))
        .route(
            "/api/guardian-info",
            get(crate::ssh_guardian::info_response),
        )
        .route("/api/tty/{name}/resize", post(api_resize))
        .route("/api/tty/{name}/input", post(api_input))
        .route("/api/tty/{name}/kill", post(api_kill))
        .route("/api/panes", get(api_list_panes).post(api_create_pane))
        .route("/api/panes/keep", post(api_keep_panes))
        .route("/api/panes/unkeep", post(api_unkeep_panes))
        .with_state(ctl)
        .route("/api/internal/owned", get(internal_owned_list))
        .route("/api/internal/owned/tty-list", get(internal_owned_tty_list))
        .route(
            "/api/internal/owned/{tty}/screen",
            get(internal_owned_screen),
        )
        .route("/api/internal/owned/{tty}/key", post(internal_owned_key))
        .route(
            "/api/internal/owned/{tty}/mouse",
            post(internal_owned_mouse),
        )
        .route(
            "/api/internal/owned/{tty}/scroll",
            post(internal_owned_scroll),
        )
        .merge(crate::sshrelay::ssh_router())
}

#[cfg(windows)]
async fn internal_owned_tty_list() -> String {
    owned_tty_list().await
}

async fn internal_owned_list() -> Json<serde_json::Value> {
    let mut panes = Vec::new();
    let mut ttys = crate::owned_pane::ttys();
    ttys.sort();
    for tty in ttys {
        let Some(p) = crate::owned_pane::get(&tty) else {
            continue;
        };
        let (rows, cols) = p.size();
        let path = p.tty_path();
        panes.push(serde_json::json!({
            "tty": path.strip_prefix("/dev/").unwrap_or(path),
            "pid": p.pid(),
            "rows": rows,
            "cols": cols,
            "title": p.title().await,
            "first_line": p.first_line(),
            "exit_code": p.exit_code(),
        }));
    }
    Json(serde_json::json!({ "panes": panes }))
}

#[derive(Deserialize)]
struct ScreenQuery {
    lines: Option<usize>,
    #[serde(default)]
    ansi: bool,
}

async fn internal_owned_screen(Path(tty): Path<String>, Query(q): Query<ScreenQuery>) -> Response {
    let Some(p) = crate::owned_pane::get(&tty) else {
        return owned_only(&tty);
    };
    let (rows, cols) = p.size();
    let mut body = serde_json::json!({
        "screen": p.screen_now(),
        "scrollback": q.lines.map(|n| p.scrollback_now(n)).unwrap_or_default(),
        "rows": rows,
        "cols": cols,
    });
    if q.ansi {
        body["screen_ansi"] = p.screen_ansi_now().into();
    }
    Json(body).into_response()
}

#[derive(Deserialize)]
struct KeyBody {
    key: String,
}

async fn internal_owned_key(Path(tty): Path<String>, Json(b): Json<KeyBody>) -> Response {
    let Some(p) = crate::owned_pane::get(&tty) else {
        return owned_only(&tty);
    };
    match p.send_key(&b.key).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => (
            if matches!(e, crate::error::AppError::Unsupported(_)) {
                StatusCode::BAD_REQUEST
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            },
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct MouseBody {
    seq: String,
}

async fn internal_owned_mouse(Path(tty): Path<String>, Json(b): Json<MouseBody>) -> Response {
    let Some(p) = crate::owned_pane::get(&tty) else {
        return owned_only(&tty);
    };
    match p.input(b.seq.as_bytes()).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct ScrollBody {
    lines: i32,
}

async fn internal_owned_scroll(Path(tty): Path<String>, Json(b): Json<ScrollBody>) -> Response {
    let Some(p) = crate::owned_pane::get(&tty) else {
        return owned_only(&tty);
    };
    p.scroll(b.lines);
    StatusCode::NO_CONTENT.into_response()
}

pub struct GatewayOpts {
    pub port: Option<u16>,
    pub socket: String,
    pub proxy: Option<String>,
    pub tailscale: Option<u16>,
}

/// Installs the global subscriber once; later calls return the same ring.
pub fn init_tracing() -> crate::trace_buf::TraceRingBuffer {
    static RING: std::sync::OnceLock<crate::trace_buf::TraceRingBuffer> =
        std::sync::OnceLock::new();
    RING.get_or_init(|| {
        let ring = crate::trace_buf::TraceRingBuffer::new(4096);
        let fmt_layer = tracing_subscriber::fmt::layer()
            .with_writer(trace_writer)
            .with_filter(tracing_subscriber::filter::LevelFilter::INFO);
        let perfetto_layer = tracing_perfetto::PerfettoLayer::new(ring.clone())
            .with_debug_annotations(true)
            .with_filter(tracing_subscriber::filter::LevelFilter::DEBUG);
        tracing_subscriber::registry()
            .with(fmt_layer)
            .with(perfetto_layer)
            .init();
        ring
    })
    .clone()
}

/// Everything `aih serve` does after the router exists: tracing, tunnel,
/// listener restore, the Unix or TCP listener, signals, keeper adoption and
/// release. `on_runtime` runs once inside the runtime before the listener
/// is served (the sidecar's supervisor tasks go there). Endpoint reservation
/// and persisted-policy validation precede every startup side effect.
pub fn run_gateway(
    opts: GatewayOpts,
    ctl: crate::http_backend::Ctl,
    on_runtime: impl FnOnce() + Send + 'static,
) -> Result<()> {
    crate::tunnel::set_herd_mode(&opts.socket)?;
    ctl.validate_startup_records().map_err(|error| {
        AppError::HttpError(format!("unsafe or invalid startup configuration: {error}"))
    })?;
    #[cfg(windows)]
    crate::ssh_guardian::validate_startup_socket(&opts.socket)?;
    let t0 = Instant::now();

    let ring = init_tracing();

    let (port, socket) = (opts.port, opts.socket.as_str());
    let rt = tokio::runtime::Runtime::new().map_err(|e| AppError::HttpError(e.to_string()))?;
    // Reserve all explicitly requested endpoints before adopting panes,
    // starting helpers, publishing a tunnel, or restoring extra listeners.
    let (listener, tcp_listener, _socket_lease) = rt.block_on(async {
        let listener = bind_unix(socket)?;
        #[cfg(unix)]
        let lease = SocketPathLease::new(socket, &listener)?;
        #[cfg(windows)]
        let lease = ();
        let tcp = match port {
            Some(port) => {
                Some(tokio::net::TcpListener::bind((std::net::Ipv4Addr::UNSPECIFIED, port)).await?)
            }
            None => None,
        };
        Ok::<_, AppError>((listener, tcp, lease))
    })?;
    // Expired QR cleanup may persist the token table, so it belongs to the
    // endpoint owner, never a duplicate startup that failed its reservation.
    ctl.init_tokens()?;
    crate::invite::resume(&ctl).map_err(AppError::Client)?;
    #[cfg(windows)]
    let mut guardian_startup = crate::ssh_guardian::ensure(socket)?;

    let app = gateway_router(&ctl).layer(axum::middleware::from_fn(record_latency));
    #[cfg(windows)]
    let app = app.layer(axum::middleware::from_fn(crate::ssh_guardian::proxy));
    ctl.set_router(app.clone());
    let unix_app = app.clone().merge(internal_router(&ctl));
    #[cfg(windows)]
    let unix_app = unix_app.layer(axum::middleware::from_fn(crate::ssh_guardian::proxy));
    let (proxy, tailscale) = (opts.proxy.as_deref(), opts.tailscale);
    let http_backend = ctl;

    info!(
        ?port,
        socket,
        elapsed_ms = t0.elapsed().as_millis() as u64,
        screen_sharing = match crate::hostinfo::vnc_enabled() {
            Some(true) => "enabled",
            Some(false) => "disabled",
            None => "n/a",
        },
        "listening"
    );

    let result = rt.block_on(async {
        start_push_task(http_backend.clone());
        // Owned panes a herd that died badly left parked with the keeper
        // (docs/superpowers/specs/2026-09-16-pty-keeper-design.md). Before
        // anything else, so nothing can spawn a pane onto a tty still held.
        crate::owned_pane::set_herd_tag(socket);
        crate::owned_pane::adopt_kept().await;
        #[cfg(unix)]
        match crate::sshrelay::restore_after_restart(socket).await {
            Ok(n) if n > 0 => info!(sessions = n, "ssh: restored restart checkpoint"),
            Ok(_) => {}
            Err(e) => return Err(AppError::HttpError(format!("SSH restart checkpoint: {e}"))),
        }
        on_runtime();
        crate::notice::start();
        crate::chromerelay::restore_parked().await;

        // Rolls every transport's hourly ring and writes it back. One task,
        // not one per transport: listeners come and go with a serve session.
        tokio::spawn(crate::traffic::sample_loop());

        // The tunnel is not a transport choice — it runs *alongside* whichever
        // local one is picked below, so the mac app keeps its socket while a
        // phone is connected through the relay. Its application router is
        // reachable only through OHTTP; the private local socket uses OS access control.
        if proxy.is_some() || matches!(aih_swarm::selected(), Ok(Some(_))) {
            // Explicit swarm selection starts discovery without pinning the
            // herd to one endpoint; --proxy remains an intentional pin.
            match crate::tunnel::start(&http_backend, proxy).await {
                Ok(relay) => {
                    // Fetch a pairing code when printing the join link.
                    match crate::access_link::build("web", None, None, &http_backend).await {
                        Ok(join) => {
                            println!("proxy:  {join}");
                            match crate::qr::terminal(&join) {
                                Ok(qr) => println!("\n{qr}"),
                                Err(e) => warn!(%e, "cannot render QR"),
                            }
                            println!(
                                "This pairing code is valid for up to {} minutes. `aih join` prints the current code.",
                                crate::http_backend::CODE_TTL_MS / 60_000,
                            );
                        }
                        Err(e) => warn!(%e, "cannot mint a pairing code"),
                    }
                    crate::serve_restore::update(|c| {
                        c.relay = Some(crate::serve_restore::RelayServeJson {
                            url: relay.url.unwrap_or_default(),
                        })
                    });
                }
                Err(e) => warn!(%e, "proxy disabled"),
            }
        }

        // The extra listeners persist across restarts: if settings left any
        // on, bring them back up.
        let mut listeners = crate::http_backend::load();
        if let Some(p) = tailscale {
            match crate::http_backend::tailscale_ip() {
                Some(ip) => {
                    listeners
                        .listeners
                        .push(crate::http_backend::HttpListenerConfigJson {
                            ip: crate::http_backend::TAILSCALE.into(),
                            port: p,
                            enabled: true,
                            ephemeral: true,
                            no_auth: false,
                            via: None,
                        });
                    println!("tailscale: http://{ip}:{p}");
                }
                None => warn!("no tailscale interface — --tailscale ignored"),
            }
        }
        for (key, e) in http_backend.apply(&listeners).await {
            warn!(key, %e, "http backend listener not restarted");
        }

        // Publish again however we were publishing. The app reaps and respawns
        // the server on every launch, so without this, quitting it dropped
        // whoever was connected. Off the startup path: tailscale shells out,
        // and the app is waiting on this process to bind its socket.
        let remembered = crate::serve_restore::load();
        if remembered != Default::default() {
            let ctl = http_backend.clone();
            let had_ts = tailscale.is_some();
            let had_proxy = proxy.is_some() || matches!(aih_swarm::selected(), Ok(Some(_)));
            tokio::spawn(restore_serve(ctl, remembered, had_ts, had_proxy));
        }

        // Always retain the private administration socket for pairing approval.
        // --port adds a device-authenticated listener; it never exposes the bare router.
        let unix_server = Some(axum::serve(listener, unix_app));
        let tcp_server = match tcp_listener {
            Some(listener) => Some(crate::http_backend::serve_port(
                listener,
                http_backend.authenticated_router(app),
            )),
            None => None,
        };
        #[cfg(windows)]
        {
            guardian_startup.commit();
            crate::windows_service::ready();
        }
        // Pending-forever futures for the transport not in use, so select! is uniform.
        let unix_server = async move {
            match unix_server {
                Some(s) => s.await,
                None => std::future::pending().await,
            }
        };
        let tcp_server = async move {
            match tcp_server {
                Some(s) => s.await,
                None => std::future::pending().await,
            }
        };
        // Checkpointing may roll back. Keep accepting administrative and LAN
        // requests while the signal handler awaits that decision.
        let mut servers = tokio::task::JoinSet::new();
        servers.spawn(unix_server);
        servers.spawn(tcp_server);

        // SIGUSR1: dump the trace ring to disk without stopping the server
        // (`kill -USR1 $(pgrep -f aih)`, then extract_trace.py).
        #[cfg(unix)]
        let usr1_ring = ring.clone();
        #[cfg(unix)]
        tokio::spawn(async move {
            let Ok(mut sigusr1) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::user_defined1())
            else {
                return;
            };
            while sigusr1.recv().await.is_some() {
                let ring = usr1_ring.clone();
                match tokio::task::spawn_blocking(move || flush_trace(&ring)).await {
                    Ok(Ok((n, p))) => {
                        info!(bytes = n, path = %p.display(), "SIGUSR1: trace dumped")
                    }
                    Ok(Err(e)) => error!(%e, "SIGUSR1: trace flush failed"),
                    Err(e) => error!(%e, "SIGUSR1: trace worker failed"),
                }
            }
        });

        // Graceful shutdown on SIGINT or SIGTERM
        let mut sigint = crate::shutdown::Signal::interrupt()?;
        let mut sigterm = crate::shutdown::Signal::terminate()?;

        let result = loop {
            let result = tokio::select! {
                Some(result) = servers.join_next() => result
                    .map_err(|e| AppError::HttpError(e.to_string()))
                    .and_then(|r| r.map_err(|e| AppError::HttpError(e.to_string()))),
                // Both shutdown paths leave a mailbox (docs/mailbox.md) — SIGTERM
                // is also how the mac app stops a server it spawned, so this is
                // the backstop for a quit whose own `/api/away` never landed.
                // Ctrl-C is a person at a terminal; SIGTERM is a script, launchd,
                // or the mac app's own `stop()`. Different stories to whoever reads
                // it later, and the signal is the only thing that knows which.
                _ = sigint.recv() => {
                    info!("received SIGINT, shutting down");
                    #[cfg(unix)]
                    if crate::owned_pane::keeps_on_exit() {
                        if let Err(e) = crate::sshrelay::park_for_restart(socket).await {
                            warn!(%e, "SSH restart checkpoint failed; keeping herd online");
                            continue;
                        }
                    }
                    if let Some(s) = supervisor() {
                        s.stop().await;
                    }
                    crate::owned_pane::release_all().await;
                    crate::mailbox::leave("the herd was stopped with Ctrl-C").await;
                    Ok(())
                },
                _ = sigterm.recv() => {
                    info!("received SIGTERM, shutting down");
                    #[cfg(unix)]
                    if crate::owned_pane::keeps_on_exit() {
                        if let Err(e) = crate::sshrelay::park_for_restart(socket).await {
                            warn!(%e, "SSH restart checkpoint failed; keeping herd online");
                            continue;
                        }
                    }
                    // Preserve panes by default; only release the keeper copies
                    // when a caller explicitly requested unkeep.
                    if let Some(s) = supervisor() {
                        s.stop().await;
                    }
                    crate::owned_pane::release_all().await;
                    crate::mailbox::leave("the herd was stopped").await;
                    Ok(())
                },
            };
            break result;
        };

        result
    });

    // Flush on normal exit too
    match flush_trace(&ring) {
        Ok((0, _)) => {}
        Ok((n, p)) => {
            let _ = crate::cli_eprintln!("Wrote {} bytes to {}", n, p.display());
        }
        Err(e) => {
            let _ = crate::cli_eprintln!("Failed to write trace: {}", e);
        }
    }

    // Not the implicit drop, which waits on the blocking pool for minutes: a
    // supervisor starts the next herd only once this process is gone.
    drop(_socket_lease);
    rt.shutdown_timeout(std::time::Duration::from_secs(2));
    result
}

#[cfg(test)]
mod tests {
    #[test]
    fn push_overload_coalesces_panes_and_preserves_queued_inbox_notifications() {
        let flip = |kind: &str| PushFlip {
            kind: kind.into(),
            tty: "pane".into(),
            sender: None,
            body: String::new(),
            badge: 1,
            occurrence_id: String::new(),
            scope: String::new(),
        };
        let mut q = PushQueue::default();
        for kind in ["question", "done", "inbox"] {
            assert_eq!(q.enqueue(flip(kind), 1), StatusCode::NO_CONTENT);
        }
        assert_eq!(q.pending[0].1.kind, "inbox");
        assert_eq!(q.enqueue(flip("inbox"), 1), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!((q.coalesced, q.dropped), (1, 2));
        assert_eq!(q.outstanding.load(Ordering::SeqCst), 1);
        let mut oversized = flip("question");
        oversized.occurrence_id = "x".repeat(16 * 1024);
        assert_eq!(q.enqueue(oversized, 1), StatusCode::PAYLOAD_TOO_LARGE);
        drop(q.pending.pop_front());
        assert_eq!(q.outstanding.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn visible_push_work_stays_pending_until_the_attempt_finishes() {
        use std::sync::atomic::Ordering;
        let queue = std::sync::Arc::new(std::sync::Mutex::new(super::PushQueue::default()));
        let pending = queue.lock().unwrap().outstanding.clone();
        let sender = super::VisiblePushSender {
            queue: std::sync::Arc::downgrade(&queue),
            notify: Default::default(),
        };
        let flip = || super::PushFlip {
            kind: "inbox".into(),
            badge: 0,
            tty: "inbox".into(),
            body: String::new(),
            sender: None,
            occurrence_id: String::new(),
            scope: String::new(),
        };
        assert_eq!(sender.enqueue(flip()), StatusCode::NO_CONTENT);
        assert_eq!(sender.enqueue(flip()), StatusCode::NO_CONTENT);
        let (_, _, in_flight) = queue.lock().unwrap().pending.pop_front().unwrap();
        assert_eq!(pending.load(Ordering::SeqCst), 2);
        drop(in_flight);
        assert_eq!(pending.load(Ordering::SeqCst), 1);
        drop(queue);
        assert_eq!(pending.load(Ordering::SeqCst), 0);
        assert_eq!(sender.enqueue(flip()), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(pending.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn configured_bind_failure_survives_status_polls_and_clears_on_retry_or_disable() {
        use crate::http_backend::{Ctl, HttpBackendConfigJson, HttpListenerConfigJson};
        // A raw occupied socket: no herd, credentials or external interface.
        let occupied = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = occupied.local_addr().unwrap().port();
        let ctl = Ctl::default();
        ctl.set_router(axum::Router::new());
        let mut cfg = HttpBackendConfigJson {
            listeners: vec![HttpListenerConfigJson {
                ip: "127.0.0.1".into(),
                port,
                enabled: true,
                ephemeral: false,
                no_auth: false,
                via: None,
            }],
        };
        let errors = ctl.apply(&cfg).await;
        let expected = errors.get(&format!("127.0.0.1:{port}")).unwrap();
        for _ in 0..3 {
            let axum::Json(status) =
                super::api_http_backend(axum::extract::State(ctl.clone())).await;
            assert!(status.listeners[0].enabled);
            assert!(!status.listeners[0].running);
            assert_eq!(status.listeners[0].error.as_ref(), Some(expected));
        }
        // A fresh controller reproduces the actual failure from persisted desired state.
        let restarted = Ctl::default();
        restarted.set_router(axum::Router::new());
        restarted.apply(&cfg).await;
        assert!(super::http_backend_status(&restarted).listeners[0]
            .error
            .is_some());
        cfg.listeners[0].enabled = false;
        restarted.apply(&cfg).await;
        assert!(super::http_backend_status(&restarted).listeners[0]
            .error
            .is_none());
        drop(occupied);
        cfg.listeners[0].enabled = true;
        assert!(ctl.apply(&cfg).await.is_empty());
        let status = super::http_backend_status(&ctl);
        assert!(status.listeners[0].running);
        assert!(status.listeners[0].error.is_none());
        cfg.listeners.clear();
        ctl.apply(&cfg).await;
        assert!(ctl.bind_errors().is_empty());
        assert!(super::http_backend_status(&ctl).listeners.is_empty());
    }

    use super::*;

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn source_build_rejects_binary_updates() {
        use axum::{body::Body, http::Request};
        use tower::ServiceExt;
        let ctl = crate::http_backend::test_util::isolated();
        let app = gateway_router(&ctl);
        let request = Request::post("/api/update").body(Body::empty()).unwrap();
        assert_eq!(
            app.oneshot(request).await.unwrap().status(),
            StatusCode::CONFLICT
        );
    }

    #[tokio::test]
    async fn gateway_responses_deny_framing_including_fallbacks() {
        use tower::ServiceExt;
        let ctl = crate::http_backend::test_util::isolated();
        assert!(ctl.inbox_root().starts_with(std::env::temp_dir()));
        let app = gateway_router(&ctl);
        for path in ["/api/health", "/", "/index.html", "/assets/missing.js"] {
            let response = app
                .clone()
                .oneshot(
                    axum::http::Request::builder()
                        .uri(path)
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.headers()[header::X_FRAME_OPTIONS], "DENY");
            assert!(response
                .headers()
                .get_all(header::CONTENT_SECURITY_POLICY)
                .iter()
                .any(|value| value == "frame-ancestors 'none'"));
        }
        let mut preview =
            ([(header::CONTENT_SECURITY_POLICY, "sandbox")], "preview").into_response();
        protect_frames(&mut preview);
        assert_eq!(
            preview
                .headers()
                .get_all(header::CONTENT_SECURITY_POLICY)
                .iter()
                .count(),
            2
        );
    }

    #[tokio::test]
    async fn oauth_pair_needs_the_account_and_a_pin_neither_side_sent() {
        let _guard = crate::account_admission::TEST_LOCK.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let (token, phone, old_dir) = crate::account_admission::test_account(dir.path()).await;
        let hb = crate::http_backend::test_util::isolated();
        const SECRET: &str = "2222222222222222222222222222222222222222222222222222222222222222";
        let gw = crate::ohttp::Gateway::new(SECRET, hb.clone()).unwrap();
        let app = crate::ohttp::attach(pair_router(hb.clone()), gw.clone());
        let (_, secret) = hb.account_code().unwrap();
        let keys = aih_ohttp::Keys::derive(&aih_ohttp::unhex(&secret).unwrap());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let herd_id = aih_ohttp::Keys::derive(&aih_ohttp::unhex(SECRET).unwrap()).id();
        let cfg = aih_ohttp::verify_record(&herd_id, &gw.record_blob().unwrap().0, now)
            .unwrap()
            .key_config;
        let uri = format!("https://aiherd.dev/herds/{}/v1/oauth/pair", keys.id());
        let send = |blob: Vec<u8>| {
            let app = app.clone();
            async move {
                tower::util::ServiceExt::oneshot(
                    app,
                    axum::http::Request::post("/ohttp")
                        .header("content-type", "message/ohttp-req")
                        .body(axum::body::Body::from(blob))
                        .unwrap(),
                )
                .await
                .unwrap()
            }
        };
        let n_p = aih_ohttp::rand_bytes::<32>();
        let body = |commit: &str| {
            format!(r#"{{"name":"phone","platform":"ios","user_agent":"t","commit":"{commit}"}}"#)
        };
        let commit = aih_ohttp::pair_commit(&n_p);
        let with_commit = body(&commit);
        let ask = |proof: String, body: String| {
            let auth = format!("DPoP {token}");
            let req = aih_ohttp::client::client_request(
                &keys,
                &cfg,
                "POST",
                "/v1/oauth/pair",
                &[
                    ("content-type", "application/json"),
                    ("authorization", &auth),
                    ("dpop", &proof),
                ],
                body.as_bytes(),
            )
            .unwrap();
            let sent = send(req.blob);
            async move {
                let wire = http_body_util::BodyExt::collect(sent.await.into_body())
                    .await
                    .unwrap()
                    .to_bytes();
                (
                    aih_ohttp::client::client_response(&req.ctx, &wire).unwrap(),
                    *req.ctx.pair_secret(),
                )
            }
        };
        let wrong_herd = phone
            .proof(
                "POST",
                "https://aiherd.dev/herds/other/v1/oauth/pair",
                Some(&token),
            )
            .unwrap();
        assert_eq!(ask(wrong_herd, with_commit.clone()).await.0.status, 401);
        let proof = phone.proof("POST", &uri, Some(&token)).unwrap();
        for bad in [
            r#"{"name":"phone","platform":"ios","user_agent":"t"}"#.to_string(),
            body(&commit.to_uppercase()),
            body(&commit[2..]),
            body(&format!("{}+", &commit[1..])),
            body(&format!("{}é", &commit[2..])),
        ] {
            let (resp, _) = ask(proof.clone(), bad).await;
            assert_eq!(resp.status, 400);
            let json: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
            assert!(json["error"].is_string());
        }
        let (resp, pair_secret) = ask(proof, with_commit).await;
        assert_eq!(
            resp.status, 200,
            "a refused commitment did not spend the proof's jti"
        );
        let json: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert!(
            json["pin"].is_null(),
            "the herd never sends the account PIN"
        );
        let n_h: [u8; 32] = aih_ohttp::unhex(json["nonce"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let pin = aih_ohttp::derive_pair_pin(&pair_secret, &n_p, &n_h);
        let pending = resp
            .headers
            .iter()
            .find(|(k, _)| k == "aih-rekey")
            .map(|(_, v)| v.split(',').next().unwrap().trim().to_string())
            .unwrap();
        let pair_id = json["pair_id"].as_str().unwrap();
        assert_eq!(
            hb.pair_approve(pair_id, &pin, None, "Mac", "socket"),
            Err("the device has not confirmed yet".into())
        );

        let waiter = aih_ohttp::Keys::derive(&aih_ohttp::unhex(&pending).unwrap());
        let wait = aih_ohttp::client::client_request(
            &waiter,
            &cfg,
            "GET",
            &format!(
                "/api/pair/wait?id={pair_id}&reveal={}",
                aih_ohttp::hex(&n_p)
            ),
            &[],
            b"",
        )
        .unwrap();
        let head = send(wait.blob).await;
        assert_eq!(head.status(), axum::http::StatusCode::OK);
        assert_eq!(
            head.headers().get("content-type").unwrap(),
            "message/ohttp-chunked-res"
        );
        drop(head);

        if pin != "000000" {
            assert!(
                hb.pair_approve(pair_id, "000000", None, "Mac", "socket")
                    .is_err(),
                "a PIN the phone never showed is refused"
            );
        }
        hb.pair_approve(pair_id, &pin, None, "Mac", "socket")
            .unwrap();
        let device = hb
            .devices()
            .into_iter()
            .find(|d| d.name == "phone")
            .unwrap();
        assert!(
            hb.account_binding(&device.device_id).is_some(),
            "the device stays tied to the account"
        );
        hb.drop_account_code();
        crate::account_admission::restore(old_dir);
    }

    #[tokio::test]
    async fn only_the_pending_credential_itself_can_reveal() {
        let hb = crate::http_backend::test_util::isolated();
        let (id, _) = hb.account_code().unwrap();
        let secret = [5u8; 32];
        let n_p = aih_ohttp::rand_bytes::<32>();
        let a = hb
            .pair_request(
                "p",
                "ios",
                "t",
                "relay",
                Some(&id),
                "",
                Some((secret, aih_ohttp::pair_commit(&n_p))),
                None,
            )
            .unwrap();
        let n_h: [u8; 32] = aih_ohttp::unhex(a.nonce.as_deref().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        for forged in [None, Some(a.pair_id.as_str())] {
            let mut req = axum::http::Request::get(format!(
                "/api/pair/wait?id={}&reveal={}",
                a.pair_id,
                aih_ohttp::hex(&n_p)
            ));
            if let Some(device) = forged {
                req = req.header(crate::ohttp::DEVICE_HEADER, device);
            }
            let resp = tower::util::ServiceExt::oneshot(
                pair_router(hb.clone()),
                req.body(axum::body::Body::empty()).unwrap(),
            )
            .await
            .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
        }
        assert_eq!(
            hb.pair_approve(
                &a.pair_id,
                &aih_ohttp::derive_pair_pin(&secret, &n_p, &n_h),
                None,
                "Mac",
                "socket"
            ),
            Err("the device has not confirmed yet".into())
        );
        assert!(matches!(
            *hb.pair_subscribe(&a.pair_id).unwrap().borrow(),
            crate::http_backend::PairState::Pending
        ));
        hb.drop_account_code();
    }

    #[tokio::test]
    async fn oauth_pair_account_code_cannot_be_borrowed_by_api_pair_request() {
        let hb = crate::http_backend::test_util::isolated();
        let (account, _) = hb.account_code().unwrap();
        let (qr, _) = hb.qr_code(None).unwrap();
        let mut asked = vec![];
        for device in [&account, &qr] {
            let resp = tower::util::ServiceExt::oneshot(
                pair_router(hb.clone()),
                axum::http::Request::post("/api/pair/request")
                    .header("content-type", "application/json")
                    .header(crate::ohttp::DEVICE_HEADER, device.as_str())
                    .body(axum::body::Body::from(
                        r#"{"name":"p","platform":"ios","user_agent":"t"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
            asked.push(resp.headers().contains_key(crate::ohttp::REKEY_HEADER));
        }
        assert_eq!(asked, [false, true], "only the QR code mints");
        let mut codes: Vec<Option<String>> = hb
            .pending_rx()
            .borrow()
            .iter()
            .map(|p| p.code_id.clone())
            .collect();
        codes.sort();
        assert_eq!(codes, [None, Some(qr)]);
        hb.drop_account_code();
    }
}

#[cfg(test)]
mod forward_tests {
    use super::*;

    #[cfg(unix)]
    #[tokio::test]
    async fn custom_administration_socket_requires_a_private_parent() {
        use std::os::unix::fs::PermissionsExt;
        let rig = tempfile::tempdir().unwrap();
        let socket = rig.path().join("admin.sock");
        std::fs::set_permissions(rig.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(bind_unix(socket.to_str().unwrap()).is_err());
        assert!(!socket.exists());
        std::fs::set_permissions(rig.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let listener = bind_unix(socket.to_str().unwrap()).unwrap();
        assert!(crate::local_transport::connect(socket.to_str().unwrap())
            .await
            .is_ok());
        drop(listener);
    }
    use axum::body::Body;
    use axum::http::Request;

    #[tokio::test]
    async fn forward_without_sidecar_is_503() {
        set_sidecar_socket("/nonexistent/aih-tty.sock".into());
        let req = Request::builder()
            .uri("/api/terminals")
            .body(Body::empty())
            .unwrap();
        let resp = forward(req).await;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(!sidecar_up().await);
    }

    #[tokio::test]
    async fn sidecar_readiness_tracks_listener_without_forwarded_requests() {
        #[cfg(unix)]
        let rig = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        let socket = rig.path().join("private/sidecar.sock");
        #[cfg(unix)]
        let socket = socket.to_str().unwrap();
        #[cfg(windows)]
        let pipe = format!(
            r"\\.\pipe\aih-sidecar-readiness-{}",
            aih_ohttp::hex(&aih_ohttp::rand_bytes::<8>())
        );
        #[cfg(windows)]
        let socket = pipe.as_str();
        assert!(!sidecar_reachable(socket).await);
        let listener = bind_unix(socket).unwrap();
        assert!(sidecar_reachable(socket).await);
        drop(listener);
        // A stale Unix socket file or a closed named-pipe listener is not a
        // running sidecar.
        assert!(!sidecar_reachable(socket).await);
    }

    #[test]
    fn sidecar_socket_derives_from_public() {
        assert_eq!(
            sidecar_socket_for(r"\\.\pipe\aiherd-test"),
            r"\\.\pipe\aiherd-test-tty"
        );
        assert_eq!(
            sidecar_socket_for("/run/u/aiherd.sock"),
            "/run/u/aiherd-tty.sock"
        );
        assert_eq!(
            sidecar_socket_for("/tmp/rig/aih.sock"),
            "/tmp/rig/aih-tty.sock"
        );
        assert_eq!(sidecar_socket_for("/tmp/rig/sock"), "/tmp/rig/sock-tty");
    }

    #[test]
    fn identity_headers_drop_client_supplied_values() {
        let req = Request::builder()
            .header("x-aih-client", "evil")
            .header("x-aih-peer", "6.6.6.6")
            .body(Body::empty())
            .unwrap();
        let (mut parts, _) = req.into_parts();
        identity_headers(&mut parts);
        assert!(parts.headers.get("x-aih-client").is_none());
        assert!(parts.headers.get("x-aih-peer").is_none());
        parts
            .extensions
            .insert(crate::http_backend::ClientName("phone".into()));
        identity_headers(&mut parts);
        assert_eq!(parts.headers.get("x-aih-client").unwrap(), "phone");
    }
}

#[cfg(windows)]
pub fn bind_unix(socket: &str) -> Result<crate::local_transport::Listener> {
    crate::local_transport::Listener::bind(socket).map_err(AppError::Io)
}

fn trace_writer() -> Box<dyn std::io::Write + Send> {
    #[cfg(windows)]
    if let Some(path) = std::env::var_os("AIHERD_SERVICE_LOG") {
        static LOG: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _guard = LOG.lock().unwrap_or_else(|e| e.into_inner());
        let path = std::path::PathBuf::from(path);
        if std::fs::metadata(&path).is_ok_and(|m| m.len() > 4 * 1024 * 1024) {
            let old = path.with_extension("log.1");
            let _ = std::fs::remove_file(&old);
            let _ = std::fs::rename(&path, old);
        }
        if let Ok(file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            return Box::new(file);
        }
    }
    Box::new(std::io::stderr())
}
