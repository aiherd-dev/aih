//! Share Chrome opens a single private clone of a selected source profile and
//! drives that clone over CDP. Routes are hand-written and off WIRE_CONTRACT.

#[cfg(target_os = "linux")]
#[path = "linux/chrome_snapshot.rs"]
mod linux_snapshot;
#[cfg(windows)]
#[path = "windows/chrome_snapshot.rs"]
mod windows_snapshot;

use std::collections::HashMap;
use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::sse::{Event, Sse};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{get, post};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::{broadcast, mpsc, oneshot, watch, Mutex as AsyncMutex};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::MaybeTlsStream;
use tracing::{debug, info, warn};

/// Source of profiles and saved tabs. CDP discovery uses only the snapshot.
pub fn profile_dir() -> PathBuf {
    #[cfg(windows)]
    match windows_snapshot::scratch_profile_dir() {
        Ok(Some(path)) => return path,
        // No ordinary profile fallback when a test override is invalid.
        Err(_) => return PathBuf::from(r"C:\__aiherd_invalid_chrome_fixture__"),
        Ok(None) => {}
    }
    if let Ok(d) = std::env::var("AIH_CHROME_PROFILE_DIR") {
        return PathBuf::from(d);
    }
    #[cfg(target_os = "macos")]
    {
        aih_platform::home()
            .expect("home directory")
            .join("Library/Application Support/Google/Chrome")
    }
    #[cfg(windows)]
    {
        return windows_snapshot::profile_dir();
    }
    #[cfg(target_os = "linux")]
    {
        linux_snapshot::profile_dir()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        aih_platform::root(aih_platform::Root::Config)
            .parent()
            .expect("configuration directory")
            .join("google-chrome")
    }
}

/// Line one the port, line two the browser websocket path.
pub fn parse_active_port(s: &str) -> Option<(u16, String)> {
    let mut lines = s.lines().map(str::trim).filter(|l| !l.is_empty());
    let port: u16 = lines.next()?.parse().ok().filter(|p| *p > 0)?;
    let path = lines.next()?;
    path.starts_with('/').then(|| (port, path.to_string()))
}

/// Where Share Chrome's snapshot of a profile lives: one at a time.
pub fn snapshot_dir() -> PathBuf {
    if let Ok(d) = std::env::var("AIH_CHROME_SNAPSHOT_DIR") {
        return PathBuf::from(d);
    }
    aih_platform::root(aih_platform::Root::Data).join("chrome-snapshot")
}

fn port_in(dir: &std::path::Path) -> Option<(u16, String)> {
    parse_active_port(&std::fs::read_to_string(dir.join("DevToolsActivePort")).ok()?)
}

/// Only discover the cloned browser, never the user's own Chrome.
fn active_port() -> Option<(u16, String)> {
    port_in(&snapshot_dir())
}

/// Frame fractions to CSS px of the emulated viewport, whole pixels.
pub fn css(fx: f64, fy: f64, w: f64, h: f64) -> (f64, f64) {
    (
        (fx.clamp(0.0, 1.0) * w).round(),
        (fy.clamp(0.0, 1.0) * h).round(),
    )
}

/// Where a fraction of the picture lands in the page's CSS coordinates, which
/// is what Chrome's input events take. A page without a `viewport` meta lays
/// out at Chrome's 980px fallback and is shown zoomed out, so the picture is
/// `client` CSS px wide, not the emulated width. Chrome measures input from
/// the visual viewport's corner, so its offset in the layout viewport stays out.
pub fn css_in_viewport(fx: f64, fy: f64, client: (f64, f64)) -> (f64, f64) {
    (
        (fx.clamp(0.0, 1.0) * client.0).round(),
        (fy.clamp(0.0, 1.0) * client.1).round(),
    )
}

/// `(windowsVirtualKeyCode, key/code, text)` for the keys a soft keyboard sends
/// as presses rather than text. Enter carries "\r" so a form submits.
pub fn key_spec(key: &str) -> Option<(u32, &'static str, Option<&'static str>)> {
    Some(match key {
        "Enter" => (13, "Enter", Some("\r")),
        "Backspace" => (8, "Backspace", None),
        "Tab" => (9, "Tab", None),
        "Escape" => (27, "Escape", None),
        _ => return None,
    })
}

fn mobile_ua(platform: &str) -> &'static str {
    if platform == "ios" {
        "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1"
    } else {
        "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Mobile Safari/537.36"
    }
}

static NEXT_CONNECTION: AtomicU64 = AtomicU64::new(1);

/// One browser websocket: `call` is request/response by id, `events` is every
/// message without one (screencast frames, visibility) with its `sessionId`.
pub struct Cdp {
    connection: String,
    tx: mpsc::Sender<(u64, tokio::time::Instant, String)>,
    pending: Arc<Mutex<HashMap<u64, oneshot::Sender<Result<Value, String>>>>>,
    pub events: broadcast::Sender<Value>,
    next: AtomicU64,
    pub closed: Arc<AtomicBool>,
    /// True once the cloned browser has answered an API request.
    pub ready: Arc<AtomicBool>,
    /// The DevTools port dialled, so a switch to the snapshot's Chrome drops it.
    pub port: std::sync::atomic::AtomicU16,
    closed_tx: watch::Sender<bool>,
    reader: Mutex<Option<tokio::task::AbortHandle>>,
    writer: Mutex<Option<tokio::task::AbortHandle>>,
    /// A second fd onto the browser socket, for `park`.
    #[cfg(unix)]
    fd: Mutex<Option<std::os::fd::OwnedFd>>,
    /// Turns true once, when the reader or the writer task ends.
    pub closed_rx: watch::Receiver<bool>,
}

impl Cdp {
    /// Dials the browser websocket and starts its reader and writer tasks.
    pub async fn connect(url: &str) -> Result<Arc<Cdp>, String> {
        debug!(%url, "chrome: websocket connect requested");
        let (ws, _) = tokio_tungstenite::connect_async(url).await.map_err(|e| {
            debug!(%url, error = %e, "chrome: websocket connect failed");
            format!("{url}: {e}")
        })?;
        Ok(Self::start(ws))
    }

    fn start(
        ws: tokio_tungstenite::WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>,
    ) -> Arc<Cdp> {
        #[cfg(unix)]
        let fd = match ws.get_ref() {
            MaybeTlsStream::Plain(t) => std::os::fd::AsFd::as_fd(t).try_clone_to_owned().ok(),
            _ => None,
        };
        let (mut sink, mut source) = ws.split();
        let (tx, mut rx) = mpsc::channel::<(u64, tokio::time::Instant, String)>(64);
        let (events, _) = broadcast::channel(1024);
        let (closed_tx, closed_rx) = watch::channel(false);
        let connection = format!(
            "{}-{}",
            std::process::id(),
            NEXT_CONNECTION.fetch_add(1, Ordering::Relaxed)
        );
        info!(%connection, "chrome: CDP transport started");
        let cdp = Arc::new(Cdp {
            connection: connection.clone(),
            tx,
            pending: Arc::new(Mutex::new(HashMap::new())),
            events: events.clone(),
            next: AtomicU64::new(1),
            closed: Arc::new(AtomicBool::new(false)),
            ready: Arc::new(AtomicBool::new(false)),
            port: std::sync::atomic::AtomicU16::new(0),
            closed_tx: closed_tx.clone(),
            reader: Mutex::new(None),
            writer: Mutex::new(None),
            #[cfg(unix)]
            fd: Mutex::new(fd),
            closed_rx,
        });
        let writer_closed = Arc::clone(&cdp.closed);
        let writer_closed_tx = closed_tx.clone();
        let writer_pending = Arc::clone(&cdp.pending);
        let writer_connection = connection.clone();
        let mut writer_stop = cdp.closed_rx.clone();
        let writer = tokio::spawn(async move {
            loop {
                let next = tokio::select! {
                    biased;
                    _ = writer_stop.wait_for(|closed| *closed) => break,
                    next = rx.recv() => next,
                };
                let Some((id, deadline, m)) = next else { break };
                if tokio::time::Instant::now() >= deadline
                    || !writer_pending.lock().unwrap().contains_key(&id)
                {
                    continue;
                }
                info!(connection = %writer_connection, id, bytes = m.len(), "chrome: CDP send");
                let sent = tokio::select! {
                    biased;
                    _ = writer_stop.wait_for(|closed| *closed) => break,
                    sent = tokio::time::timeout_at(deadline, sink.send(Message::Text(m.into()))) => match sent {
                        Ok(result) => result,
                        Err(_) => break,
                    },
                };
                if let Err(e) = sent {
                    warn!(connection = %writer_connection, id, error = %e, "chrome: CDP write failed");
                    break;
                }
                info!(connection = %writer_connection, id, "chrome: CDP sent");
            }
            writer_pending.lock().unwrap().clear();
            info!(connection = %writer_connection, "chrome: CDP writer stopped");
            writer_closed.store(true, Ordering::Relaxed);
            let _ = writer_closed_tx.send(true);
        });
        let pending = Arc::clone(&cdp.pending);
        let closed = Arc::clone(&cdp.closed);
        let mut reader_stop = cdp.closed_rx.clone();
        let born = Instant::now();
        let reader = tokio::spawn(async move {
            let mut why = String::from("stream ended");
            loop {
                let msg = tokio::select! {
                    biased;
                    _ = reader_stop.wait_for(|closed| *closed) => {
                        why = "transport stopped".into();
                        break;
                    }
                    msg = source.next() => msg,
                };
                let Some(msg) = msg else { break };
                let text = match msg {
                    Ok(Message::Text(t)) => t,
                    Ok(Message::Close(frame)) => {
                        why = format!("Chrome sent Close {frame:?}");
                        break;
                    }
                    Err(e) => {
                        why = format!("read error: {e}");
                        break;
                    }
                    Ok(_) => continue,
                };
                let Ok(v) = serde_json::from_str::<Value>(&text) else {
                    warn!(%connection, bytes = text.len(), "chrome: CDP invalid JSON");
                    continue;
                };
                match v.get("id").and_then(Value::as_u64) {
                    Some(id) => {
                        info!(%connection, id, session = v["sessionId"].as_str().unwrap_or(""), bytes = text.len(), error = %v["error"], "chrome: CDP response");
                        if let Some(tx) = pending.lock().unwrap().remove(&id) {
                            let r = match v.get("error") {
                                Some(e) => Err(e.to_string()),
                                None => Ok(v.get("result").cloned().unwrap_or(Value::Null)),
                            };
                            let _ = tx.send(r);
                        }
                    }
                    None => {
                        info!(%connection, method = v["method"].as_str().unwrap_or(""), session = v["sessionId"].as_str().unwrap_or(""), bytes = text.len(), "chrome: CDP event");
                        if matches!(
                            v["method"].as_str(),
                            Some(
                                "Target.targetCrashed"
                                    | "Inspector.targetCrashed"
                                    | "Inspector.detached"
                                    | "Target.detachedFromTarget"
                            )
                        ) {
                            warn!(%connection, event = %v, "chrome: CDP target ended");
                        }
                        // Runtime.enable replays up to 1000 per page, overflowing the channel.
                        if v["method"] != "Runtime.consoleAPICalled" {
                            let _ = events.send(v);
                        }
                    }
                }
            }
            closed.store(true, Ordering::Relaxed);
            let _ = closed_tx.send(true);
            pending.lock().unwrap().clear();
            info!(%connection, %why, age_s = born.elapsed().as_secs(), "chrome: browser socket closed");
        });
        *cdp.reader.lock().unwrap() = Some(reader.abort_handle());
        *cdp.writer.lock().unwrap() = Some(writer.abort_handle());
        cdp
    }

    /// Drops the browser socket: every stream ends, every waiting call errs,
    /// and Chrome restores the sessions' overrides itself when the socket goes.
    pub fn close(&self) {
        info!(connection = %self.connection, "chrome: CDP close requested");
        self.closed.store(true, Ordering::Relaxed);
        let _ = self.closed_tx.send(true);
        for task in [&self.reader, &self.writer] {
            if let Some(task) = task.lock().unwrap().take() {
                task.abort();
            }
        }
        self.pending.lock().unwrap().clear();
        #[cfg(unix)]
        self.fd.lock().unwrap().take();
    }

    /// Stop both tasks and hand back the socket's fd, still open: no Close
    /// frame, no FIN. Only meaningful once nothing is in flight.
    #[cfg(unix)]
    fn detach_fd(&self) -> Option<std::os::fd::OwnedFd> {
        info!(connection = %self.connection, pending = self.pending.lock().unwrap().len(), "chrome: CDP parking socket");
        for h in [&self.reader, &self.writer] {
            if let Some(h) = h.lock().unwrap().take() {
                h.abort();
            }
        }
        self.closed.store(true, Ordering::Relaxed);
        self.fd.lock().unwrap().take()
    }

    /// One request by id; `session` routes it to an attached tab. Bounded at 10s.
    pub async fn call(
        &self,
        session: Option<&str>,
        method: &str,
        params: Value,
    ) -> Result<Value, String> {
        self.call_within(session, method, params, Duration::from_secs(10))
            .await
    }

    /// `call`, waiting up to `wait` for the answer.
    pub async fn call_within(
        &self,
        session: Option<&str>,
        method: &str,
        params: Value,
        wait: Duration,
    ) -> Result<Value, String> {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let mut logged_params = params.clone();
        // Typed text may contain passwords. Preserve all command metadata and
        // emulation parameters without putting keystroke contents in the log.
        for key in ["text", "unmodifiedText"] {
            if let Some(text) = logged_params.get_mut(key) {
                *text = json!({ "redacted_bytes": text.as_str().map(str::len).unwrap_or(0) });
            }
        }
        info!(connection = %self.connection, id, session = session.unwrap_or(""), %method,
              params = %logged_params, timeout_ms = wait.as_millis() as u64, "chrome: CDP request");
        let mut request = PendingCall {
            cdp: self,
            id,
            method,
            started: Instant::now(),
            completed: false,
        };
        let result = async {
            if self.closed.load(Ordering::Relaxed) {
                return Err("chrome socket closed".into());
            }
            let (tx, rx) = oneshot::channel();
            let deadline = tokio::time::Instant::now() + wait;
            {
                let mut pending = self.pending.lock().unwrap();
                if pending.len() >= 128 {
                    return Err("too many outstanding Chrome calls".into());
                }
                pending.insert(id, tx);
            }
            let mut msg = json!({ "id": id, "method": method, "params": params });
            if let Some(s) = session {
                msg["sessionId"] = Value::String(s.to_string());
            }
            let msg = msg.to_string();
            if msg.len() > 1024 * 1024 {
                return Err("Chrome command exceeds 1 MiB".into());
            }
            self.tx.try_send((id, deadline, msg)).map_err(|e| match e {
                mpsc::error::TrySendError::Full(_) => "Chrome command queue full".to_string(),
                mpsc::error::TrySendError::Closed(_) => "chrome socket closed".to_string(),
            })?;
            match tokio::time::timeout_at(deadline, rx).await {
                Ok(Ok(r)) => {
                    self.ready.store(true, Ordering::Relaxed);
                    if method == "Browser.getVersion" {
                        if let Ok(v) = &r {
                            info!(connection = %self.connection, id, version = %v, "chrome: CDP browser version");
                        }
                    }
                    r
                }
                Ok(Err(_)) => Err("chrome socket closed".into()),
                Err(_) => Err(format!("{method}: timed out")),
            }
        }.await;
        info!(connection = %self.connection, id, %method, elapsed_ms = request.started.elapsed().as_millis() as u64,
              ok = result.is_ok(), error = result.as_ref().err().map(String::as_str).unwrap_or(""), "chrome: CDP complete");
        request.completed = true;
        result
    }
}

// Cancellation (for example a dropped SSE request) must not leave a pending
// sender forever. A late reply is still recorded by the reader above.
struct PendingCall<'a> {
    cdp: &'a Cdp,
    id: u64,
    method: &'a str,
    started: Instant,
    completed: bool,
}

impl Drop for PendingCall<'_> {
    fn drop(&mut self) {
        self.cdp.pending.lock().unwrap().remove(&self.id);
        if !self.completed {
            info!(connection = %self.cdp.connection, id = self.id, method = self.method,
                  elapsed_ms = self.started.elapsed().as_millis() as u64, "chrome: CDP cancelled");
        }
    }
}

impl Drop for Cdp {
    fn drop(&mut self) {
        self.close();
    }
}

/// A shared tab: its flatten session and the CSS size of the last frame sent,
/// which is what a fraction is a fraction of.
struct Live {
    attachment: Option<Attachment>,
    session: OnceLock<String>,
    frame: Mutex<Option<(f64, f64)>>,
    /// Desktop mode: no touch emulation, so a tap is a mouse click.
    desktop: bool,
    /// Flipped when a newer share takes the browser over; the stream ends on it.
    stop: watch::Sender<bool>,
}

#[derive(Clone)]
struct ChromeState {
    cdp: Arc<AsyncMutex<Option<Arc<Cdp>>>>,
    live: Arc<Mutex<HashMap<String, Arc<Live>>>>,
    undo: Arc<Mutex<HashMap<String, tokio::task::JoinHandle<()>>>>,
    /// Serialize share transitions across targets, including cancelled requests.
    switching: Arc<AsyncMutex<Option<ShareSelection>>>,
    snapshotting: Arc<AsyncMutex<()>>,
    /// Wakes a dial so a replacement snapshot can take over.
    preempt: Arc<tokio::sync::Notify>,
    /// Block access until the next explicit profile-open action.
    off: Arc<AtomicBool>,
    /// The last time the connection was proved with a call, and how it went.
    health: Arc<Mutex<Health>>,
    /// The hourly health check is spawned from the first request, not from
    /// `chrome_router()`: the router is built before the runtime exists.
    checking: Arc<AtomicBool>,
}

struct ShareSelection {
    id: String,
    target: String,
    attempt: u64,
}

#[derive(PartialEq, Eq)]
struct Attachment {
    share: String,
    attempt: u64,
}

impl Attachment {
    fn parse(value: &str) -> Option<Self> {
        let (share, attempt) = value.split_once('.')?;
        let attempt: u64 = attempt.parse().ok()?;
        if share.len() != 32 || !share.bytes().all(|c| c.is_ascii_hexdigit()) || attempt == 0 {
            return None;
        }
        Some(Self {
            share: share.into(),
            attempt,
        })
    }
}

fn ensure_health_loop(st: &ChromeState) {
    if !st.checking.swap(true, Ordering::Relaxed) {
        tokio::spawn(health_loop(st.clone()));
    }
}

#[derive(Default, Clone)]
struct Health {
    at: Option<std::time::SystemTime>,
    ok: Option<bool>,
    error: Option<String>,
}

/// Prove the clone connection answers without dialing a new one. Keep slow
/// sockets and tab sessions so Chrome can recover. The transport detects closure.
/// Runs hourly (`AIH_CHROME_CHECK_SECS`) and on `/check`. This is a health
/// check, not a workaround for a Chrome idle expiry.
async fn check(st: &ChromeState) -> Health {
    let held = match st.cdp.try_lock() {
        Ok(slot) => slot
            .as_ref()
            .filter(|c| !c.closed.load(Ordering::Relaxed) && c.ready.load(Ordering::Relaxed))
            .cloned(),
        Err(_) => None,
    };
    let now = Some(std::time::SystemTime::now());
    let h = match held {
        None => Health {
            at: now,
            ok: None,
            error: Some("no clone connection to check".into()),
        },
        Some(cdp) => match cdp
            .call_within(
                None,
                "Browser.getVersion",
                json!({}),
                Duration::from_secs(10),
            )
            .await
        {
            Ok(_) => Health {
                at: now,
                ok: Some(true),
                error: None,
            },
            Err(e) => {
                warn!(%e, "chrome: health check failed; preserving the held connection");
                Health {
                    at: now,
                    ok: Some(false),
                    error: Some(format!("connection stopped answering: {e}")),
                }
            }
        },
    };
    *st.health.lock().unwrap() = h.clone();
    h
}

const HEALTH_CHECK_SECS: u64 = 3600;

async fn health_loop(st: ChromeState) {
    let secs = std::env::var("AIH_CHROME_CHECK_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|secs| *secs > 0)
        .unwrap_or(HEALTH_CHECK_SECS);
    health_loop_every(st, Duration::from_secs(secs)).await;
}

async fn health_loop_every(st: ChromeState, interval: Duration) {
    loop {
        tokio::time::sleep(interval).await;
        if !st.off.load(Ordering::Relaxed) {
            check(&st).await;
        }
    }
}

async fn check_now(State(st): State<ChromeState>) -> Response {
    let h = check(&st).await;
    Json(json!({ "ok": h.ok, "error": h.error })).into_response()
}

const OFF_MSG: &str = "sharing is off on this herd — select a tab to resume";
const PENDING_MSG: &str = "Connecting to the cloned Chrome profile";

/// The browser socket, dialled from the file on first use and again after it
/// closes. A fresh dial forgets every live tab: their sessions died with it.
async fn browser(st: &ChromeState) -> Result<(Arc<Cdp>, u16), String> {
    browser_within(st, Duration::from_secs(30)).await
}

/// Connect to the cloned browser within the caller's deadline.
async fn browser_within(st: &ChromeState, wait: Duration) -> Result<(Arc<Cdp>, u16), String> {
    ensure_health_loop(st);
    if st.off.load(Ordering::Relaxed) {
        return Err(OFF_MSG.into());
    }
    let mut slot = st.cdp.lock().await;
    let preempted = st.preempt.notified();
    tokio::pin!(preempted);
    preempted.as_mut().enable();
    let dialled = tokio::select! {
        r = dial(st, &mut slot, wait) => Some(r),
        _ = &mut preempted => None,
    };
    match dialled {
        Some(r) => r,
        None => {
            if let Some(c) = slot.take() {
                c.close();
            }
            st.live.lock().unwrap().clear();
            Err("superseded by the snapshot's Chrome".into())
        }
    }
}

async fn dial(
    st: &ChromeState,
    slot: &mut Option<Arc<Cdp>>,
    wait: Duration,
) -> Result<(Arc<Cdp>, u16), String> {
    let (port, path) = active_port().ok_or("no DevToolsActivePort under the profile")?;
    if let Some(stale) = slot.take_if(|c| c.port.load(Ordering::Relaxed) != port) {
        info!(connection = %stale.connection, port, "chrome: Chrome changed, dropping the old connection");
        stale.close();
        st.live.lock().unwrap().clear();
    }
    let c = match slot.as_ref().filter(|c| !c.closed.load(Ordering::Relaxed)) {
        Some(c) => Arc::clone(c),
        None => {
            if let Some(dead) = slot.as_ref() {
                warn!(connection = %dead.connection, "chrome: the clone connection is gone, reconnecting");
            }
            let c = match adopt(port, &path).await {
                Some(c) => {
                    info!(port, "chrome: resumed the parked connection");
                    c
                }
                None => {
                    let url = format!("ws://127.0.0.1:{port}{path}");
                    let c = tokio::time::timeout(wait, Cdp::connect(&url))
                        .await
                        .map_err(|_| {
                            format!("{url}: cloned Chrome did not answer in {}s", wait.as_secs())
                        })??;
                    info!(port, "chrome: connected");
                    c
                }
            };
            c.port.store(port, Ordering::Relaxed);
            st.live.lock().unwrap().clear();
            *slot = Some(Arc::clone(&c));
            c
        }
    };
    // Prove the clone responds before reporting the connection ready.
    if !c.ready.load(Ordering::Relaxed) {
        c.call_within(None, "Browser.getVersion", json!({}), wait)
            .await
            .map_err(|e| format!("The cloned Chrome profile did not answer ({e})"))?;
        info!(port, "chrome: clone connection ready");
    }
    Ok((c, port))
}

/// Restore a parked clone connection before the keeper's orphan TTL expires.
pub async fn restore_parked() {
    let Some(st) = STATE.get() else { return };
    let mut slot = st.cdp.lock().await;
    if st.off.load(Ordering::Relaxed)
        || slot
            .as_ref()
            .is_some_and(|c| !c.closed.load(Ordering::Relaxed))
    {
        return;
    }
    let Some((port, path)) = active_port() else {
        return;
    };
    if let Some(cdp) = adopt(port, &path).await {
        cdp.port.store(port, Ordering::Relaxed);
        *slot = Some(cdp);
        info!(port, "chrome: restored the parked connection at startup");
    }
    ensure_health_loop(st);
}

#[cfg(unix)]
fn park_key(port: u16, path: &str) -> String {
    format!("cdp:{port}{path}")
}

/// Recover the clone socket parked by the previous herd, keyed by browser identity.
#[cfg(unix)]
async fn adopt(port: u16, path: &str) -> Option<Arc<Cdp>> {
    let key = park_key(port, path);
    let fd = tokio::task::spawn_blocking(move || {
        let k = crate::owned_pane::keeper_if_up()?;
        let (fd, _) = k.take(&key).ok()?;
        // Ours alone now: a copy left with the keeper would hold the
        // connection open after this herd closes it.
        let _ = k.release(&key);
        Some(fd)
    })
    .await
    .ok()??;
    // ⚠️ macOS has no MSG_CMSG_CLOEXEC, and this process spawns shells.
    unsafe {
        libc::fcntl(
            std::os::fd::AsRawFd::as_raw_fd(&fd),
            libc::F_SETFD,
            libc::FD_CLOEXEC,
        );
    }
    let tcp = std::net::TcpStream::from(fd);
    tcp.set_nonblocking(true).ok()?;
    let tcp = tokio::net::TcpStream::from_std(tcp).ok()?;
    let ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
        MaybeTlsStream::Plain(tcp),
        tokio_tungstenite::tungstenite::protocol::Role::Client,
        None,
    )
    .await;
    let cdp = Cdp::start(ws);
    // Proof the stream is still on a frame boundary; one that is not answers
    // garbage and the caller dials afresh.
    match tokio::time::timeout(
        Duration::from_secs(2),
        cdp.call(None, "Browser.getVersion", json!({})),
    )
    .await
    {
        Ok(Ok(_)) => Some(cdp),
        _ => {
            warn!("chrome: the parked connection did not answer, dialling afresh");
            cdp.close();
            None
        }
    }
}

/// Park the browser socket with the keeper for the herd that replaces this
/// one. Every shared tab is ended first, and its undo awaited, so the tab is
/// back to desktop width and nothing is subscribed: a parked socket that
/// nobody reads has nothing to send. Called from a kept shutdown only.
#[cfg(unix)]
pub async fn park() -> usize {
    let Some(st) = STATE.get() else { return 0 };
    let Some(cdp) = st
        .cdp
        .lock()
        .await
        .take()
        .filter(|c| !c.closed.load(Ordering::Relaxed))
    else {
        return 0;
    };
    let Some((port, path)) = active_port() else {
        cdp.close();
        return 0;
    };
    let lives: Vec<Arc<Live>> = st.live.lock().unwrap().values().cloned().collect();
    for l in &lives {
        let _ = l.stop.send(true);
    }
    let ended = tokio::time::timeout(Duration::from_secs(3), async {
        while !st.live.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let undo: Vec<_> = st.undo.lock().unwrap().drain().map(|(_, h)| h).collect();
        for h in undo {
            let _ = h.await;
        }
    })
    .await
    .is_ok();
    if !ended {
        warn!("chrome: a shared tab would not let go, not parking");
        cdp.close();
        return 0;
    }
    let Some(fd) = cdp.detach_fd() else { return 0 };
    let meta = format!("cdp\n{}\n", crate::owned_pane::herd_tag()).into_bytes();
    let key = park_key(port, &path);
    let kept = tokio::task::spawn_blocking(move || {
        crate::owned_pane::keeper().map(|k| k.keep_as(&key, std::os::fd::AsFd::as_fd(&fd), &meta))
    })
    .await;
    match kept {
        Ok(Some(Ok(()))) => {
            info!(port, "chrome: browser socket left with the keeper");
            1
        }
        _ => {
            warn!("chrome: the keeper would not take the browser socket");
            0
        }
    }
}

#[cfg(windows)]
async fn adopt(_port: u16, _path: &str) -> Option<Arc<Cdp>> {
    None
}

#[cfg(windows)]
pub async fn park() -> usize {
    0
}

static STATE: OnceLock<ChromeState> = OnceLock::new();

/// Passive on purpose: the file plus a TCP connect to the port. Opening a
/// DevTools session here would make every status poll a connection Chrome may
/// ask the user about; that waits for `tabs` or `frames`.
async fn status(State(st): State<ChromeState>) -> Response {
    #[cfg(windows)]
    if active_port().is_none() {
        if let Some(reason) = windows_snapshot::unavailable_reason() {
            return Json(
                json!({"available":false,"listening":false,"connected":false,"reason":reason}),
            )
            .into_response();
        }
    }
    ensure_health_loop(&st);
    if st.off.load(Ordering::Relaxed) {
        return Json(
            json!({ "listening": false, "connected": false, "disabled": true, "error": OFF_MSG }),
        )
        .into_response();
    }
    let Some((port, _)) = active_port() else {
        return Json(json!({ "listening": false, "connected": false,
                            "error": "no DevToolsActivePort under the profile" }))
        .into_response();
    };
    // A dial in progress holds the slot. Report pending without waiting.
    let live = match st.cdp.try_lock() {
        Ok(slot) => slot
            .as_ref()
            .filter(|c| !c.closed.load(Ordering::Relaxed))
            .cloned(),
        Err(_) => {
            return Json(
                json!({ "listening": true, "connected": false, "pending": true, "port": port,
                                "error": PENDING_MSG }),
            )
            .into_response();
        }
    };
    if let Some(cdp) = live {
        return match cdp
            .call_within(
                None,
                "Browser.getVersion",
                json!({}),
                Duration::from_secs(2),
            )
            .await
        {
            Ok(v) => {
                let h = st.health.lock().unwrap().clone();
                let ago = h.at.and_then(|t| t.elapsed().ok()).map(|d| d.as_secs());
                Json(json!({ "listening": true, "connected": true, "port": port, "chrome": v["product"],
                             "snapshot": true, "checked_secs_ago": ago, "check_ok": h.ok }))
                .into_response()
            }
            Err(e) => {
                let pending =
                    !cdp.ready.load(Ordering::Relaxed) && !cdp.closed.load(Ordering::Relaxed);
                Json(json!({ "listening": true, "connected": false, "pending": pending, "port": port,
                    "error": if pending { PENDING_MSG.to_string() } else { format!("Chrome connection is not responding: {e}") } }))
                    .into_response()
            }
        };
    }
    match tokio::task::spawn_blocking(move || listener_of(port))
        .await
        .unwrap_or(None)
    {
        Some((pid, path)) if is_chrome(&path) => Json(json!({
            "listening": true, "connected": false, "port": port, "pid": pid, "process": path,
            "snapshot": true,
        }))
        .into_response(),
        Some((pid, path)) => Json(json!({
            "listening": false, "connected": false, "port": port, "pid": pid, "process": path,
            "error": format!("127.0.0.1:{port} is held by {path} (pid {pid}), not Chrome"),
        }))
        .into_response(),
        None => Json(
            json!({ "listening": false, "connected": false, "port": port,
                             "error": format!("127.0.0.1:{port}: nothing listens there") }),
        )
        .into_response(),
    }
}

/// A page the herd will share or open. Chrome's own pages are refused: attaching
/// to a `chrome://` target and driving it over DevTools has crashed the browser.
pub fn shareable(url: &str) -> bool {
    ![
        "edge://",
        "chrome://",
        "devtools://",
        "chrome-extension://",
        "chrome-untrusted://",
        "view-source:",
    ]
    .iter()
    .any(|p| {
        url.get(..p.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(p))
    })
}

/// A Chromium-family executable path: Chrome and its channels, Chromium, and
/// the forks that keep Chrome's profile layout. `AIH_CHROME_PROCESS` names one
/// more substring to accept, which is how the test rig's mock passes as Chrome.
pub fn is_chrome(path: &str) -> bool {
    #[cfg(windows)]
    if std::path::Path::new(path)
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| {
            ["chrome.exe", "msedge.exe", "brave.exe", "chromium.exe"]
                .iter()
                .any(|known| name.eq_ignore_ascii_case(known))
        })
    {
        return true;
    }
    #[cfg(target_os = "linux")]
    if matches!(
        std::path::Path::new(path)
            .file_name()
            .and_then(|s| s.to_str()),
        Some("chrome" | "chromium" | "chromium-browser" | "google-chrome" | "google-chrome-stable")
    ) {
        return true;
    }
    let extra = std::env::var("AIH_CHROME_PROCESS").ok();
    [
        "Google Chrome",
        "Chromium",
        "Brave Browser",
        "Microsoft Edge",
        "Arc",
    ]
    .iter()
    .map(|s| *s)
    .chain(extra.as_deref().filter(|s| !s.is_empty()))
    .any(|n| path.contains(n))
}

/// The process listening on a TCP port, asked of the kernel through libproc —
/// the fd walk `ServerSupervisor.socketHolders` does for the herd's own socket,
/// for a TCP listener. `lsof` would answer too, at a process spawn per poll.
#[cfg(target_os = "macos")]
pub fn listener_of(port: u16) -> Option<(i32, String)> {
    use libproc::libproc::file_info::{pidfdinfo, ListFDs, ProcFDType};
    use libproc::libproc::net_info::{SocketFDInfo, SocketInfoKind, TcpSIState};
    use libproc::libproc::proc_pid::{listpidinfo, pidpath};
    use libproc::processes::{pids_by_type, ProcFilter};
    for pid in pids_by_type(ProcFilter::All)
        .ok()?
        .into_iter()
        .map(|p| p as i32)
    {
        let Ok(fds) = listpidinfo::<ListFDs>(pid, 4096) else {
            continue;
        };
        for fd in fds {
            if !matches!(ProcFDType::from(fd.proc_fdtype), ProcFDType::Socket) {
                continue;
            }
            let Ok(sock) = pidfdinfo::<SocketFDInfo>(pid, fd.proc_fd) else {
                continue;
            };
            if !matches!(SocketInfoKind::from(sock.psi.soi_kind), SocketInfoKind::Tcp) {
                continue;
            }
            let tcp = unsafe { sock.psi.soi_proto.pri_tcp };
            if tcp.tcpsi_state != TcpSIState::Listen as i32 {
                continue;
            }
            let lport = (tcp.tcpsi_ini.insi_lport as u32 & 0xffff) as u16;
            if u16::from_be(lport) != port {
                continue;
            }
            return Some((pid, pidpath(pid).unwrap_or_default()));
        }
    }
    None
}

#[cfg(target_os = "macos")]
pub fn open_files(pid: i32, suffix: &str) -> Vec<std::path::PathBuf> {
    use libproc::libproc::file_info::{ListFDs, ProcFDType};
    use libproc::libproc::proc_pid::listpidinfo;
    // sizeof(vnode_fdinfowithpath) and the offset of its path; libproc has no binding for it
    const LEN: usize = 1200;
    const PATH_AT: usize = 176;
    let mut out = Vec::new();
    for fd in listpidinfo::<ListFDs>(pid, 4096).unwrap_or_default() {
        if !matches!(ProcFDType::from(fd.proc_fdtype), ProcFDType::VNode) {
            continue;
        }
        let mut buf = [0u8; LEN];
        let n = unsafe {
            libc::proc_pidfdinfo(pid, fd.proc_fd, 2, buf.as_mut_ptr().cast(), LEN as i32)
        };
        if n != LEN as i32 {
            continue;
        }
        let raw = &buf[PATH_AT..];
        let end = raw.iter().position(|b| *b == 0).unwrap_or(0);
        let path = String::from_utf8_lossy(&raw[..end]);
        if path.ends_with(suffix) {
            out.push(std::path::PathBuf::from(path.into_owned()));
        }
    }
    out
}

#[cfg(target_os = "linux")]
pub fn open_files(pid: i32, suffix: &str) -> Vec<std::path::PathBuf> {
    std::fs::read_dir(format!("/proc/{pid}/fd"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|fd| std::fs::read_link(fd.path()).ok())
        .filter(|path| {
            path.is_absolute()
                && path
                    .as_os_str()
                    .as_encoded_bytes()
                    .ends_with(suffix.as_bytes())
        })
        .collect()
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn open_files(_pid: i32, _suffix: &str) -> Vec<std::path::PathBuf> {
    Vec::new()
}

#[cfg(target_os = "linux")]
pub fn listener_of(port: u16) -> Option<(i32, String)> {
    linux_snapshot::listener_of(port)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn listener_of(_port: u16) -> Option<(i32, String)> {
    None
}

#[cfg(windows)]
pub fn listener_of(port: u16) -> Option<(i32, String)> {
    windows_snapshot::listener_of(port)
}

/// The user's Chrome profiles, the ones a snapshot can be taken of.
async fn profiles() -> Response {
    #[cfg(target_os = "linux")]
    use linux_snapshot::unavailable_reason;
    #[cfg(windows)]
    use windows_snapshot::unavailable_reason;
    #[cfg(any(windows, target_os = "linux"))]
    if let Some(reason) = unavailable_reason() {
        return Json(json!({ "profiles": [], "reason": reason, "launch_available": false }))
            .into_response();
    }
    let list = tokio::task::spawn_blocking(|| {
        let dir = profile_dir();
        crate::chromeprofile::all_profiles(&dir)
            .into_iter()
            .map(|p| {
                let tabs: Vec<Value> = crate::chromeprofile::session_tabs(&dir.join(&p.dir))
                    .into_iter()
                    .filter(|t| shareable(&t.url))
                    .map(|t| json!({ "url": t.url, "title": t.title }))
                    .collect();
                json!({ "dir": p.dir, "name": p.name, "tabs": tabs })
            })
            .collect::<Vec<Value>>()
    })
    .await
    .unwrap_or_default();
    Json(json!({ "profiles": list })).into_response()
}

async fn snapshot_listening() -> bool {
    let Some((port, _)) = port_in(&snapshot_dir()) else {
        return false;
    };
    tokio::task::spawn_blocking(move || listener_of(port))
        .await
        .ok()
        .flatten()
        .is_some_and(|(_, path)| is_chrome(&path))
}

/// The snapshot's Chrome, live or still starting: its `SingletonLock` names the pid.
#[cfg(unix)]
fn snapshot_pid() -> Option<i32> {
    let pid = std::fs::read_link(snapshot_dir().join("SingletonLock"))
        .ok()?
        .to_string_lossy()
        .rsplit('-')
        .next()?
        .parse::<i32>()
        .ok()?;
    (pid > 1 && unsafe { libc::kill(pid, 0) } == 0).then_some(pid)
}

/// Stop the snapshot's Chrome so another profile can take the directory.
#[cfg(target_os = "macos")]
fn stop_snapshot() -> Result<(), String> {
    let Some(pid) = snapshot_pid() else {
        return Ok(());
    };
    unsafe { libc::kill(pid, libc::SIGTERM) };
    for _ in 0..100 {
        if unsafe { libc::kill(pid, 0) } != 0 {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err("the snapshot's Chrome did not stop in 10s".into())
}

/// A free loopback port for the snapshot's Chrome. Port 0 is not an option:
/// Chrome marks itself automation-controlled for it (`navigator.webdriver`
/// is true) and Google's sign-in refuses such a browser.
fn free_port() -> Result<u16, String> {
    std::net::TcpListener::bind(("127.0.0.1", 0))
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .map_err(|e| e.to_string())
}

/// Chrome writes `DevToolsActivePort` only for port 0, so the path is read
/// from `/json/version` and the file written here, which keeps the rest of
/// discovery unchanged.
fn write_active_port(snap: &std::path::Path, port: u16) -> Result<(), String> {
    use std::io::{Read, Write};
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    for _ in 0..150 {
        if let Ok(mut s) = std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(200)) {
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = s.write_all(
                b"GET /json/version HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            );
            let mut body = String::new();
            let _ = s.read_to_string(&mut body);
            let path = body
                .split("ws://")
                .nth(1)
                .and_then(|r| r.split('"').next())
                .and_then(|u| u.find('/').map(|i| u[i..].to_string()));
            if let Some(path) = path {
                std::fs::write(snap.join("DevToolsActivePort"), format!("{port}\n{path}\n"))
                    .map_err(|e| e.to_string())?;
                return Ok(());
            }
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Err("the snapshot's Chrome did not start listening in 30s".into())
}

#[cfg(target_os = "linux")]
use linux_snapshot::make_snapshot;

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn make_snapshot(_profile: &str, _url: Option<&str>) -> Result<(), String> {
    Err("Chrome sharing requires Linux, Windows, or macOS".into())
}

#[cfg(target_os = "macos")]
fn make_snapshot(profile: &str, url: Option<&str>) -> Result<(), String> {
    let src = profile_dir();
    let snap = snapshot_dir();
    let state: Value = std::fs::read_to_string(src.join("Local State"))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .ok_or("no Local State in Chrome's profile directory")?;
    let date = std::process::Command::new("date")
        .arg("+%F")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .map_err(|e| e.to_string())?;
    let state = crate::chromeprofile::snapshot_local_state(&state, profile, &date)
        .ok_or_else(|| format!("{profile:?} is not a Chrome profile"))?;
    match std::fs::remove_dir_all(&snap) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            return Err(format!("{}: {e}", snap.display()));
        }
        _ => {}
    }
    std::fs::create_dir_all(snap.join(profile)).map_err(|e| e.to_string())?;
    let entries = std::fs::read_dir(src.join(profile)).map_err(|e| e.to_string())?;
    for entry in entries.filter_map(|e| e.ok()) {
        let name = entry.file_name();
        if name == "Service Worker" {
            continue;
        }
        let cp = std::process::Command::new("cp")
            .arg("-cR")
            .arg(entry.path())
            .arg(snap.join(profile).join(&name))
            .output()
            .map_err(|e| e.to_string())?;
        if !cp.status.success() {
            return Err(format!(
                "copy failed: {}",
                String::from_utf8_lossy(&cp.stderr).trim()
            ));
        }
    }
    std::fs::write(snap.join("Local State"), state.to_string()).map_err(|e| e.to_string())?;
    let port = free_port()?;
    info!(profile, port, dir = %snap.display(), "chrome: snapshot made, launching");
    let open = std::process::Command::new("open")
        .args(["-na", "Google Chrome", "--args"])
        .arg(format!("--user-data-dir={}", snap.display()))
        .arg(format!("--profile-directory={profile}"))
        .arg(format!("--remote-debugging-port={port}"))
        .args(["--no-first-run", "--no-default-browser-check"])
        .arg("--")
        .args(url)
        .output()
        .map_err(|e| e.to_string())?;
    if !open.status.success() {
        return Err(format!(
            "could not start Chrome: {}",
            String::from_utf8_lossy(&open.stderr).trim()
        ));
    }
    write_active_port(&snap, port)
}

#[cfg(windows)]
fn make_snapshot(profile: &str, url: Option<&str>) -> Result<(), String> {
    windows_snapshot::make_snapshot(profile, url)
}

#[derive(Deserialize)]
struct OpenReq {
    profile: String,
    url: String,
}

fn select_tab(selection: &mut Option<ShareSelection>, mut tab: Value) -> Value {
    if let Some(target) = tab["id"].as_str() {
        let id = aih_ohttp::hex(&aih_ohttp::rand_bytes::<16>());
        *selection = Some(ShareSelection {
            id: id.clone(),
            target: target.into(),
            attempt: 0,
        });
        tab["share_id"] = json!(id);
    }
    tab
}

/// Reuse the clone when it already contains the selected source profile.
async fn open_in_live(st: &ChromeState, profile: &str, url: &str) -> Option<Value> {
    if !crate::chromeprofile::all_profiles(&snapshot_dir())
        .iter()
        .any(|p| p.dir == profile)
        || !snapshot_dir().join(profile).is_dir()
        || !snapshot_listening().await
    {
        return None;
    }
    let (cdp, _) = browser_within(st, Duration::from_secs(30)).await.ok()?;
    let mut selection = st.switching.lock().await;
    let tab = create_clone_tab(&cdp, url).await.ok()?;
    Some(select_tab(&mut selection, tab))
}

/// Open `url` in `profile`, snapshotting that profile into a fresh debugging
/// Chrome when the driven browser lacks it. One snapshot at a time: a
/// snapshot of another profile is stopped and replaced.
async fn open_in_profile(State(st): State<ChromeState>, body: axum::body::Bytes) -> Response {
    let Ok(req) = serde_json::from_slice::<OpenReq>(&body) else {
        return (
            StatusCode::BAD_REQUEST,
            "expected {\"profile\": dir, \"url\": url}",
        )
            .into_response();
    };
    if !crate::chromeprofile::valid_profile_name(&req.profile) {
        return (StatusCode::BAD_REQUEST, "not a profile directory").into_response();
    }
    let url = normalize_url(&req.url);
    if !shareable(&url) {
        return (
            StatusCode::BAD_REQUEST,
            "Chrome's own pages cannot be opened from here",
        )
            .into_response();
    }
    #[cfg(windows)]
    if let Err(error) = windows_snapshot::scratch_profile_dir() {
        return Json(json!({"ok": false, "error": error})).into_response();
    }
    match tokio::spawn(open_selected(st, req.profile, url)).await {
        Ok(response) => response,
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

// The client may disconnect during a slow copy. Keep the serialization guard
// with the job until its blocking work has finished.
async fn open_selected(st: ChromeState, profile: String, url: String) -> Response {
    let _one = st.snapshotting.lock().await;
    st.off.store(false, Ordering::Relaxed);
    if let Some(tab) = open_in_live(&st, &profile, &url).await {
        return Json(tab).into_response();
    }
    let launch_url = url.clone();
    let made = tokio::task::spawn_blocking(move || {
        #[cfg(target_os = "macos")]
        stop_snapshot()?;
        make_snapshot(&profile, Some(&launch_url))
    })
    .await
    .unwrap_or_else(|e| Err(e.to_string()));
    if let Err(e) = made {
        warn!(%e, "chrome: snapshot for open failed");
        return Json(json!({ "ok": false, "error": e })).into_response();
    }
    let mut listening = false;
    for _ in 0..150 {
        if snapshot_listening().await {
            listening = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    if !listening {
        return Json(
            json!({ "ok": false, "error": "the snapshot's Chrome did not start listening in 30s" }),
        )
        .into_response();
    }
    st.preempt.notify_waiters();
    let cdp = match browser_within(&st, Duration::from_secs(30)).await {
        Ok((c, _)) => c,
        Err(e) => return Json(json!({ "ok": false, "error": e })).into_response(),
    };
    for _ in 0..50 {
        if let Ok(v) = cdp.call(None, "Target.getTargets", json!({})).await {
            if let Some(t) = v["targetInfos"].as_array().into_iter().flatten().find(|t| {
                t["type"] == "page"
                    && t["url"]
                        .as_str()
                        .is_some_and(|u| u == url || u.starts_with(&url))
            }) {
                let tab = json!({ "id": t["targetId"], "title": t["title"], "url": t["url"], "profile": t["browserContextId"] });
                let mut selection = st.switching.lock().await;
                return Json(select_tab(&mut selection, tab)).into_response();
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let mut selection = st.switching.lock().await;
    match create_clone_tab(&cdp, &url).await {
        Ok(tab) => Json(select_tab(&mut selection, tab)).into_response(),
        Err(e) => Json(json!({ "ok": false, "error": e })).into_response(),
    }
}

/// Drop the herd's connection to the cloned browser.
async fn disable(State(st): State<ChromeState>) -> Response {
    st.off.store(true, Ordering::Relaxed);
    if let Some(c) = st.cdp.lock().await.take() {
        c.close();
    }
    *st.switching.lock().await = None;
    st.live.lock().unwrap().clear();
    Json(json!({ "ok": true })).into_response()
}

#[derive(Deserialize)]
struct FramesQuery {
    w: u32,
    h: u32,
    attachment: Option<String>,
    #[serde(default = "two")]
    dpr: f64,
    #[serde(default)]
    ua: String,
    /// `desktop` renders a 1280px-wide desktop page instead of a phone.
    #[serde(default)]
    mode: String,
}

/// Desktop mode's layout width: wide enough that no site serves its phone
/// build, narrow enough that text survives being fitted to a phone screen.
const DESKTOP_WIDTH: u32 = 1280;

fn two() -> f64 {
    2.0
}

/// Undoes what attaching did, when the SSE body drops. `Drop` cannot await, so
/// it spawns; the tab is forgotten synchronously, but its cleanup remains a
/// barrier before the next share can attach.
struct Detach {
    st: ChromeState,
    id: String,
    live: Arc<Live>,
    cdp: Arc<Cdp>,
    ua: String,
}

impl Drop for Detach {
    fn drop(&mut self) {
        if let Some(s) = self.live.session.get().cloned() {
            let (cdp, ua) = (Arc::clone(&self.cdp), self.ua.clone());
            let target = self.id.clone();
            let undo = tokio::spawn(async move {
                info!(connection = %cdp.connection, %target, session = %s, "chrome: tab cleanup started");
                for (m, p) in [
                    ("Emulation.clearDeviceMetricsOverride", json!({})),
                    (
                        "Emulation.setTouchEmulationEnabled",
                        json!({ "enabled": false }),
                    ),
                    ("Emulation.setUserAgentOverride", json!({ "userAgent": ua })),
                ] {
                    if let Err(e) = cdp.call(Some(&s), m, p).await {
                        warn!(connection = %cdp.connection, method = m, %e, "chrome: cleanup failed; closing connection");
                        cdp.close();
                        return;
                    }
                }
                if let Err(e) = cdp
                    .call(None, "Target.detachFromTarget", json!({ "sessionId": s }))
                    .await
                {
                    warn!(connection = %cdp.connection, %e, "chrome: detach failed; closing connection");
                    cdp.close();
                    return;
                }
                info!(connection = %cdp.connection, %target, session = %s, "chrome: tab cleanup finished");
            });
            self.st.undo.lock().unwrap().insert(self.id.clone(), undo);
        }
        let mut map = self.st.live.lock().unwrap();
        if map
            .get(&self.id)
            .is_some_and(|l| Arc::ptr_eq(l, &self.live))
        {
            map.remove(&self.id);
        }
    }
}

fn target_error(error: String) -> Response {
    let protocol_error = serde_json::from_str::<Value>(&error).ok();
    let status = match protocol_error.as_ref().and_then(|e| e["message"].as_str()) {
        Some("No target with given id found") => StatusCode::NOT_FOUND,
        Some(_) => StatusCode::BAD_GATEWAY,
        None => StatusCode::SERVICE_UNAVAILABLE,
    };
    (status, error).into_response()
}

async fn frames(
    State(st): State<ChromeState>,
    Path(id): Path<String>,
    Query(q): Query<FramesQuery>,
) -> Response {
    if !(1..=4096).contains(&q.w) || !(1..=4096).contains(&q.h) {
        return (StatusCode::BAD_REQUEST, "w and h must be 1..=4096").into_response();
    }
    if !q.dpr.is_finite() {
        return (StatusCode::BAD_REQUEST, "dpr must be a number").into_response();
    }
    let attachment = match q.attachment.as_deref() {
        Some(raw) => match Attachment::parse(raw) {
            Some(attachment) => Some(attachment),
            None => return (StatusCode::BAD_REQUEST, "invalid Chrome attachment").into_response(),
        },
        None => None,
    };
    // Check ownership under the same lock that stops capture and starts the
    // next attachment. A delayed request cannot stop a newer share or attempt.
    let mut selection = st.switching.lock().await;
    if let Some(attachment) = &attachment {
        let Some(current) = selection.as_mut().filter(|current| {
            current.id == attachment.share
                && current.target == id
                && attachment.attempt > current.attempt
        }) else {
            return (StatusCode::GONE, "Chrome share was superseded").into_response();
        };
        current.attempt = attachment.attempt;
    }
    let cdp = match socket(&st).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    match cdp
        .call(None, "Target.getTargetInfo", json!({ "targetId": id }))
        .await
    {
        Ok(v) => {
            let url = v["targetInfo"]["url"].as_str().unwrap_or("");
            if !shareable(url) {
                return (
                    StatusCode::BAD_REQUEST,
                    "Chrome's own pages cannot be shared",
                )
                    .into_response();
            }
            info!(%id, url, "chrome: sharing");
        }
        Err(e) => return target_error(e),
    }
    // A share owns the browser's emulation transition, not just a target.
    // Stop capture before clearing overrides, and finish cleanup before the
    // next target is attached. Holding the setup lock also prevents two new
    // requests from both observing an empty live map and starting together.
    if attachment.is_none() {
        // Older clients still select a share by requesting frames.
        *selection = None;
    }
    for live in st.live.lock().unwrap().values() {
        live.stop.send_replace(true);
    }
    let cleaned = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let no_live = st.live.lock().unwrap().is_empty();
            let all_done = st.undo.lock().unwrap().values().all(|h| h.is_finished());
            if no_live && all_done {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    if cleaned.is_err() {
        // Leave handles in the map: cancelling/timing out a waiter must not
        // lose the barrier while the actual cleanup is still running.
        return (
            StatusCode::CONFLICT,
            "previous Chrome share is still cleaning up",
        )
            .into_response();
    }
    let finished: Vec<_> = st.undo.lock().unwrap().drain().map(|(_, h)| h).collect();
    for h in finished {
        if h.await.is_err() {
            cdp.close();
            return (StatusCode::BAD_GATEWAY, "Chrome cleanup task failed").into_response();
        }
    }
    if cdp.closed.load(Ordering::Relaxed) {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "Chrome connection closed during cleanup",
        )
            .into_response();
    }
    let desktop = q.mode == "desktop";
    let live = Arc::new(Live {
        attachment,
        session: OnceLock::new(),
        frame: Mutex::new(None),
        desktop,
        stop: watch::channel(false).0,
    });
    st.live
        .lock()
        .unwrap()
        .insert(id.clone(), Arc::clone(&live));
    // Built the moment the slot is ours and before any await: a request the
    // client abandons while we wait below must take its reservation with it.
    let mut guard = Detach {
        st: st.clone(),
        id: id.clone(),
        live: Arc::clone(&live),
        cdp: Arc::clone(&cdp),
        ua: String::new(),
    };
    let attached = match cdp
        .call(
            None,
            "Target.attachToTarget",
            json!({ "targetId": id, "flatten": true }),
        )
        .await
    {
        Ok(v) => v,
        Err(e) => return target_error(e),
    };
    let Some(session) = attached["sessionId"].as_str().map(str::to_string) else {
        return (StatusCode::BAD_GATEWAY, "attach returned no sessionId").into_response();
    };
    let _ = live.session.set(session.clone());
    guard.ua = cdp
        .call(None, "Browser.getVersion", json!({}))
        .await
        .ok()
        .and_then(|v| v["userAgent"].as_str().map(str::to_string))
        .unwrap_or_default();

    let dsf = q.dpr.clamp(1.0, 2.0);
    let platform = if q.ua == "ios" { "iOS" } else { "Android" };
    // Desktop: a 1280px layout at the phone's aspect, scaled down so the
    // picture is the same pixel size a phone frame would be. Chrome may refuse
    // a fractional scale on a desktop viewport, in which case the client fits
    // a full-size picture instead.
    let (dw, dh) = if desktop {
        (
            DESKTOP_WIDTH,
            ((DESKTOP_WIDTH as f64 * q.h as f64 / q.w as f64).round() as u32).max(1),
        )
    } else {
        (q.w, q.h)
    };
    let mut events = cdp.events.subscribe();
    // Activation alone does not prevent the Chrome 152 crash. Keep the
    // tested activation order and bypass the native view resize in metrics;
    // renderer-side mobile layout, DPR, UA and touch emulation remain enabled.
    for method in ["Page.bringToFront", "Page.enable"] {
        if let Err(e) = cdp.call(Some(&session), method, json!({})).await {
            return (StatusCode::BAD_GATEWAY, format!("{method}: {e}")).into_response();
        }
    }
    if desktop {
        let scaled = (q.w as f64 * dsf) / DESKTOP_WIDTH as f64;
        let metrics = |scale: f64| json!({ "width": dw, "height": dh, "deviceScaleFactor": scale, "mobile": false, "dontSetVisibleSize": true });
        if cdp
            .call(
                Some(&session),
                "Emulation.setDeviceMetricsOverride",
                metrics(scaled),
            )
            .await
            .is_err()
        {
            if let Err(e) = cdp
                .call(
                    Some(&session),
                    "Emulation.setDeviceMetricsOverride",
                    metrics(1.0),
                )
                .await
            {
                drop(guard);
                return (
                    StatusCode::BAD_GATEWAY,
                    format!("Emulation.setDeviceMetricsOverride: {e}"),
                )
                    .into_response();
            }
        }
    }
    let setup: Vec<(&str, Value)> = if desktop {
        vec![]
    } else {
        vec![
            (
                "Emulation.setDeviceMetricsOverride",
                json!({ "width": q.w, "height": q.h, "deviceScaleFactor": dsf, "mobile": true, "dontSetVisibleSize": true }),
            ),
            (
                "Emulation.setTouchEmulationEnabled",
                json!({ "enabled": true, "maxTouchPoints": 1 }),
            ),
            (
                "Emulation.setUserAgentOverride",
                json!({
                    "userAgent": mobile_ua(&q.ua),
                    "userAgentMetadata": { "brands": [], "fullVersion": "", "platform": platform, "platformVersion": "",
                                           "architecture": "", "model": "", "mobile": true },
                }),
            ),
        ]
    };
    for (m, p) in setup {
        // One line per call: Chrome has died within half a second of an
        // attach, and the last method logged before the socket reset is the
        // only witness.
        info!(%id, method = m, "chrome: setup");
        if let Err(e) = cdp.call(Some(&session), m, p).await {
            drop(guard);
            return (StatusCode::BAD_GATEWAY, format!("{m}: {e}")).into_response();
        }
    }
    info!(%id, "chrome: setup done, capturing");

    *live.frame.lock().unwrap() = Some((dw as f64, dh as f64));
    let (w, h) = (dw, dh);
    let stream = async_stream::stream! {
        let _guard = guard;
        let mut closed = cdp.closed_rx.clone();
        let mut stop = live.stop.subscribe();
        let mut last: Option<u64> = None;
        let mut hidden = false;
        let mut n: u64 = 0;
        if *stop.borrow() {
            return;
        }
        if live.attachment.is_some() {
            yield Ok::<Event, Infallible>(Event::default().event("ready").data("{}"));
        }
        if let Some(nav) = nav_state(&cdp, &session).await {
            yield Ok::<Event, Infallible>(Event::default().event("nav").data(nav.to_string()));
        }
        loop {
            // A screenshot of the emulated viewport, not a screencast of the window:
            // the screencast paints the whole Chrome window with the phone-sized
            // page in a corner, so its pixels are not the page's and a tap on it
            // lands nowhere. Polled, and only a changed picture is sent.
            let ev = tokio::select! {
                ev = events.recv() => match ev {
                    Ok(v) => Some(v),
                    Err(_) => break,
                },
                // `events` never closes while Cdp holds its Sender, so a dead socket is only seen here.
                _ = closed.wait_for(|c| *c) => break,
                _ = stop.wait_for(|s| *s) => break,
                _ = tokio::time::sleep(Duration::from_millis(150)) => None,
            };
            if let Some(ev) = ev {
                let gone = match ev["method"].as_str() {
                    Some("Target.detachedFromTarget") => ev["params"]["sessionId"] == session.as_str(),
                    Some("Target.targetDestroyed") => ev["params"]["targetId"] == id.as_str(),
                    _ => false,
                };
                if gone {
                    break;
                }
                // The address bar follows the page: a navigation, a pushState,
                // and the load that finally brings the title.
                let navigated = ev["sessionId"] == session.as_str()
                    && match ev["method"].as_str() {
                        Some("Page.frameNavigated") => ev["params"]["frame"]["parentId"].is_null(),
                        Some("Page.navigatedWithinDocument") | Some("Page.loadEventFired") => true,
                        _ => false,
                    };
                if navigated {
                    if let Some(nav) = nav_state(&cdp, &session).await {
                        yield Ok::<Event, Infallible>(Event::default().event("nav").data(nav.to_string()));
                    }
                }
                continue;
            }
            let shot = cdp.call(Some(&session), "Page.captureScreenshot",
                json!({ "format": "jpeg", "quality": 80, "fromSurface": true, "captureBeyondViewport": false })).await;
            match shot {
                Ok(v) => {
                    let Some(data) = v["data"].as_str() else { continue };
                    if hidden {
                        hidden = false;
                        yield Ok::<Event, Infallible>(Event::default().event("visibility").data(json!({ "visible": true }).to_string()));
                    }
                    let mut hasher = std::collections::hash_map::DefaultHasher::new();
                    std::hash::Hash::hash(data, &mut hasher);
                    let digest = std::hash::Hasher::finish(&hasher);
                    if last == Some(digest) {
                        continue;
                    }
                    last = Some(digest);
                    n += 1;
                    let frame = json!({ "data": data, "sessionId": n,
                        "metadata": { "deviceWidth": w, "deviceHeight": h, "pageScaleFactor": 1, "offsetTop": 0,
                                      "scrollOffsetX": 0, "scrollOffsetY": 0 } });
                    yield Ok::<Event, Infallible>(Event::default().event("frame").data(frame.to_string()));
                }
                Err(_) if cdp.closed.load(Ordering::Relaxed) => break,
                // A tab Chrome is not painting (another tab in front, the window
                // minimised, the screen locked) cannot be captured.
                Err(_) => {
                    if !hidden {
                        hidden = true;
                        yield Ok::<Event, Infallible>(Event::default().event("visibility").data(json!({ "visible": false }).to_string()));
                    }
                }
            }
        }
    };
    Sse::new(stream)
        .keep_alive(axum::response::sse::KeepAlive::new().interval(Duration::from_secs(5)))
        .into_response()
}

#[derive(Deserialize)]
struct InputQuery {
    attachment: Option<String>,
}

fn shared(st: &ChromeState, id: &str, query: &InputQuery) -> Result<Arc<Live>, Response> {
    let live = st
        .live
        .lock()
        .unwrap()
        .get(id)
        .cloned()
        .ok_or_else(|| (StatusCode::NOT_FOUND, "tab not shared").into_response())?;
    let matches = match query.attachment.as_deref() {
        Some(value) => {
            Attachment::parse(value).is_some_and(|scope| live.attachment.as_ref() == Some(&scope))
        }
        None => live.attachment.is_none(),
    };
    if !matches || *live.stop.borrow() {
        return Err((StatusCode::GONE, "Chrome attachment ended").into_response());
    }
    Ok(live)
}

fn session_of(live: &Live) -> Result<&str, Response> {
    live.session
        .get()
        .map(String::as_str)
        .ok_or_else(|| (StatusCode::CONFLICT, "still attaching").into_response())
}

fn frame_size(live: &Live) -> Result<(f64, f64), Response> {
    live.frame
        .lock()
        .unwrap()
        .ok_or_else(|| (StatusCode::CONFLICT, "no frame yet").into_response())
}

/// The visual viewport's size in CSS px from `Page.getLayoutMetrics`, or the
/// emulated size when the page will not say.
async fn visual_viewport(cdp: &Cdp, session: &str, fallback: (f64, f64)) -> (f64, f64) {
    match cdp
        .call(Some(session), "Page.getLayoutMetrics", json!({}))
        .await
    {
        Ok(m) => {
            let v = &m["cssVisualViewport"];
            match (v["clientWidth"].as_f64(), v["clientHeight"].as_f64()) {
                (Some(w), Some(h)) if w > 0.0 && h > 0.0 => (w, h),
                _ => fallback,
            }
        }
        Err(_) => fallback,
    }
}

/// What the address bar shows: the current entry and whether back and
/// forward have anywhere to go.
async fn nav_state(cdp: &Cdp, session: &str) -> Option<Value> {
    let h = cdp
        .call(Some(session), "Page.getNavigationHistory", json!({}))
        .await
        .ok()?;
    let entries = h["entries"].as_array()?;
    let i = h["currentIndex"].as_u64()? as usize;
    let cur = entries.get(i)?;
    Some(json!({
        "url": cur["url"], "title": cur["title"],
        "back": i > 0, "forward": i + 1 < entries.len(),
    }))
}

/// A typed address without a scheme is a site, not a search.
pub fn normalize_url(s: &str) -> String {
    let t = s.trim();
    if t.contains("://")
        || t.starts_with("about:")
        || t.starts_with("chrome:")
        || t.starts_with("data:")
    {
        t.to_string()
    } else {
        format!("https://{t}")
    }
}

/// Create a target in the clone, which contains exactly one source profile.
async fn create_clone_tab(cdp: &Cdp, url: &str) -> Result<Value, String> {
    let v = cdp
        .call(None, "Target.createTarget", json!({ "url": url }))
        .await?;
    Ok(json!({ "id": v["targetId"], "title": "", "url": url }))
}

#[derive(Deserialize)]
struct Navigate {
    url: String,
}

async fn navigate(
    State(st): State<ChromeState>,
    Path(id): Path<String>,
    Query(query): Query<InputQuery>,
    Json(n): Json<Navigate>,
) -> Response {
    let url = normalize_url(&n.url);
    if !shareable(&url) {
        return (
            StatusCode::BAD_REQUEST,
            "Chrome's own pages cannot be opened from here",
        )
            .into_response();
    }
    let live = match shared(&st, &id, &query) {
        Ok(l) => l,
        Err(r) => return r,
    };
    let cdp = match socket(&st).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let session = match session_of(&live) {
        Ok(s) => s,
        Err(r) => return r,
    };
    match cdp
        .call(Some(session), "Page.navigate", json!({ "url": url }))
        .await
    {
        Ok(v) => match v["errorText"].as_str() {
            Some(e) if !e.is_empty() => (StatusCode::BAD_GATEWAY, e.to_string()).into_response(),
            _ => Json(json!({ "ok": true })).into_response(),
        },
        Err(e) => (StatusCode::BAD_GATEWAY, e).into_response(),
    }
}

/// Back and forward are steps through `Page.getNavigationHistory`; there is
/// no `Page.goBack`.
async fn history_step(st: &ChromeState, id: &str, query: &InputQuery, step: i64) -> Response {
    let live = match shared(st, id, query) {
        Ok(l) => l,
        Err(r) => return r,
    };
    let cdp = match socket(st).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let session = match session_of(&live) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let h = match cdp
        .call(Some(session), "Page.getNavigationHistory", json!({}))
        .await
    {
        Ok(h) => h,
        Err(e) => return (StatusCode::BAD_GATEWAY, e).into_response(),
    };
    let entries = h["entries"].as_array().cloned().unwrap_or_default();
    let target = h["currentIndex"].as_i64().unwrap_or(0) + step;
    let Some(entry) = usize::try_from(target).ok().and_then(|i| entries.get(i)) else {
        return (StatusCode::CONFLICT, "nowhere to go").into_response();
    };
    reply(
        cdp.call(
            Some(session),
            "Page.navigateToHistoryEntry",
            json!({ "entryId": entry["id"] }),
        )
        .await,
    )
}

async fn back(
    State(st): State<ChromeState>,
    Path(id): Path<String>,
    Query(query): Query<InputQuery>,
) -> Response {
    history_step(&st, &id, &query, -1).await
}

async fn forward(
    State(st): State<ChromeState>,
    Path(id): Path<String>,
    Query(query): Query<InputQuery>,
) -> Response {
    history_step(&st, &id, &query, 1).await
}

fn reply(r: Result<Value, String>) -> Response {
    match r {
        Ok(_) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::BAD_GATEWAY, e).into_response(),
    }
}

/// Tab routes can only reach the cloned browser.
async fn socket(st: &ChromeState) -> Result<Arc<Cdp>, Response> {
    browser(st)
        .await
        .map(|(c, _)| c)
        .map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e).into_response())
}

#[derive(Deserialize)]
struct Tap {
    fx: f64,
    fy: f64,
}

async fn tap(
    State(st): State<ChromeState>,
    Path(id): Path<String>,
    Query(query): Query<InputQuery>,
    Json(t): Json<Tap>,
) -> Response {
    let live = match shared(&st, &id, &query) {
        Ok(l) => l,
        Err(r) => return r,
    };
    let (w, h) = match frame_size(&live) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let cdp = match socket(&st).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let session = match session_of(&live) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let client = visual_viewport(&cdp, session, (w, h)).await;
    let (x, y) = css_in_viewport(t.fx, t.fy, client);
    let s = Some(session);
    let r = async {
        if live.desktop {
            for (t, extra) in [
                ("mouseMoved", json!({})),
                ("mousePressed", json!({ "button": "left", "clickCount": 1 })),
                (
                    "mouseReleased",
                    json!({ "button": "left", "clickCount": 1 }),
                ),
            ] {
                let mut p = json!({ "type": t, "x": x, "y": y });
                for (k, v) in extra.as_object().into_iter().flatten() {
                    p[k] = v.clone();
                }
                cdp.call(s, "Input.dispatchMouseEvent", p).await?;
            }
            return Ok(Value::Null);
        }
        cdp.call(
            s,
            "Input.dispatchTouchEvent",
            json!({ "type": "touchStart", "touchPoints": [{ "x": x, "y": y }] }),
        )
        .await?;
        cdp.call(
            s,
            "Input.dispatchTouchEvent",
            json!({ "type": "touchEnd", "touchPoints": [] }),
        )
        .await
    }
    .await;
    reply(r)
}

#[derive(Deserialize)]
struct Scroll {
    fx: f64,
    fy: f64,
    dfx: f64,
    dfy: f64,
}

async fn scroll(
    State(st): State<ChromeState>,
    Path(id): Path<String>,
    Query(query): Query<InputQuery>,
    Json(sc): Json<Scroll>,
) -> Response {
    let live = match shared(&st, &id, &query) {
        Ok(l) => l,
        Err(r) => return r,
    };
    let (w, h) = match frame_size(&live) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let cdp = match socket(&st).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let session = match session_of(&live) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let client = visual_viewport(&cdp, session, (w, h)).await;
    let (x, y) = css_in_viewport(sc.fx, sc.fy, client);
    let (dx, dy) = (-(sc.dfx * w).round(), -(sc.dfy * h).round());
    reply(
        cdp.call(
            Some(session),
            "Input.dispatchMouseEvent",
            json!({ "type": "mouseWheel", "x": x, "y": y, "deltaX": dx, "deltaY": dy }),
        )
        .await,
    )
}

#[derive(Deserialize)]
struct TypeReq {
    text: Option<String>,
    key: Option<String>,
}

async fn type_(
    State(st): State<ChromeState>,
    Path(id): Path<String>,
    Query(query): Query<InputQuery>,
    Json(t): Json<TypeReq>,
) -> Response {
    let live = match shared(&st, &id, &query) {
        Ok(l) => l,
        Err(r) => return r,
    };
    let cdp = match socket(&st).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let s = match session_of(&live) {
        Ok(s) => Some(s),
        Err(r) => return r,
    };
    if let Some(text) = t.text {
        return reply(
            cdp.call(s, "Input.insertText", json!({ "text": text }))
                .await,
        );
    }
    let Some((code, name, text)) = t.key.as_deref().and_then(key_spec) else {
        return (
            StatusCode::BAD_REQUEST,
            "text, or key: Enter|Backspace|Tab|Escape",
        )
            .into_response();
    };
    let mut down = json!({
        "type": if text.is_some() { "keyDown" } else { "rawKeyDown" },
        "key": name, "code": name, "windowsVirtualKeyCode": code, "nativeVirtualKeyCode": code,
    });
    if let Some(t) = text {
        down["text"] = t.into();
        down["unmodifiedText"] = t.into();
    }
    let r = async {
        cdp.call(s, "Input.dispatchKeyEvent", down).await?;
        cdp.call(
            s,
            "Input.dispatchKeyEvent",
            json!({ "type": "keyUp", "key": name, "code": name, "windowsVirtualKeyCode": code }),
        )
        .await
    }
    .await;
    reply(r)
}

/// The viewer left the tab on purpose: end its stream now, so the undo runs
/// this second rather than when the next write to a gone client fails — a
/// still page writes nothing, and through the relay that can be never.
async fn leave(
    State(st): State<ChromeState>,
    Path(id): Path<String>,
    Query(query): Query<InputQuery>,
) -> Response {
    let live = match shared(&st, &id, &query) {
        Ok(l) => l,
        Err(r) => return r,
    };
    live.stop.send_replace(true);
    Json(json!({ "ok": true })).into_response()
}

async fn reload(
    State(st): State<ChromeState>,
    Path(id): Path<String>,
    Query(query): Query<InputQuery>,
) -> Response {
    let live = match shared(&st, &id, &query) {
        Ok(l) => l,
        Err(r) => return r,
    };
    let cdp = match socket(&st).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let session = match session_of(&live) {
        Ok(s) => s,
        Err(r) => return r,
    };
    reply(cdp.call(Some(session), "Page.reload", json!({})).await)
}

/// `/api/chrome/*`, own state, merged next to `vnc_router`.
pub fn chrome_router() -> axum::Router {
    let st = ChromeState {
        cdp: Arc::new(AsyncMutex::new(None)),
        live: Arc::new(Mutex::new(HashMap::new())),
        undo: Arc::new(Mutex::new(HashMap::new())),
        switching: Arc::new(AsyncMutex::new(None)),
        snapshotting: Arc::new(AsyncMutex::new(())),
        preempt: Arc::new(tokio::sync::Notify::new()),
        off: Arc::new(AtomicBool::new(false)),
        health: Arc::new(Mutex::new(Health::default())),
        checking: Arc::new(AtomicBool::new(false)),
    };
    let _ = STATE.set(st.clone());
    axum::Router::new()
        .route("/api/chrome/status", get(status))
        .route("/api/chrome/disable", post(disable))
        .route("/api/chrome/check", post(check_now))
        .route("/api/chrome/profiles", get(profiles))
        .route("/api/chrome/open", post(open_in_profile))
        .route("/api/chrome/tab/{id}/frames", get(frames))
        .route("/api/chrome/tab/{id}/tap", post(tap))
        .route("/api/chrome/tab/{id}/scroll", post(scroll))
        .route("/api/chrome/tab/{id}/type", post(type_))
        .route("/api/chrome/tab/{id}/reload", post(reload))
        .route("/api/chrome/tab/{id}/leave", post(leave))
        .route("/api/chrome/tab/{id}/navigate", post(navigate))
        .route("/api/chrome/tab/{id}/back", post(back))
        .route("/api/chrome/tab/{id}/forward", post(forward))
        .with_state(st)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn open_files_finds_a_file_this_process_holds() {
        let path = std::env::temp_dir().join(format!("held-{}.aihprobe", std::process::id()));
        let _held = std::fs::File::create(&path).unwrap();
        let me = std::process::id() as i32;
        let found = open_files(me, ".aihprobe");
        let _ = std::fs::remove_file(&path);
        assert!(found.iter().any(|p| p.file_name() == path.file_name()));
        assert!(open_files(me, ".no-such-suffix").is_empty());
        assert!(open_files(-1, ".aihprobe").is_empty());
    }

    #[tokio::test]
    async fn retired_browsing_routes_are_not_registered() {
        use axum::{body::Body, http::Request};
        use tower::ServiceExt;
        let router = chrome_router();
        for path in ["approve", "enable", "snapshot", "tabs", "suggest"] {
            for method in ["GET", "POST"] {
                let response = router
                    .clone()
                    .oneshot(
                        Request::builder()
                            .method(method)
                            .uri(format!("/api/chrome/{path}"))
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::NOT_FOUND, "{method} {path}");
            }
        }
    }

    async fn mock_transport() -> (
        Arc<Cdp>,
        tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let (client, server) = tokio::join!(Cdp::connect(&url), async {
            let (tcp, _) = listener.accept().await.unwrap();
            tokio_tungstenite::accept_async(tcp).await.unwrap()
        });
        (client.unwrap(), server)
    }

    #[tokio::test]
    async fn hourly_check_proves_clone_health_without_reconnecting() {
        let (cdp, mut peer) = mock_transport().await;
        cdp.ready.store(true, Ordering::Relaxed);
        let st = ChromeState {
            cdp: Arc::new(AsyncMutex::new(Some(cdp.clone()))),
            live: Arc::new(Mutex::new(HashMap::new())),
            undo: Arc::new(Mutex::new(HashMap::new())),
            switching: Arc::new(AsyncMutex::new(None)),
            snapshotting: Arc::new(AsyncMutex::new(())),
            preempt: Arc::new(tokio::sync::Notify::new()),
            off: Arc::new(AtomicBool::new(false)),
            health: Arc::new(Mutex::new(Health::default())),
            checking: Arc::new(AtomicBool::new(false)),
        };
        tokio::time::pause();
        let timer = tokio::spawn(health_loop_every(
            st.clone(),
            Duration::from_secs(HEALTH_CHECK_SECS),
        ));
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(3599)).await;
        tokio::task::yield_now().await;
        assert!(st.health.lock().unwrap().at.is_none());
        for _ in 0..2 {
            tokio::time::advance(Duration::from_secs(1)).await;
            // Use real time for socket I/O so an idle test clock cannot
            // skip straight to the response deadline.
            tokio::time::resume();
            let message = tokio::time::timeout(Duration::from_secs(2), peer.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            let request: Value = serde_json::from_str(message.to_text().unwrap()).unwrap();
            assert_eq!(request["method"], "Browser.getVersion");
            peer.send(Message::Text(
                json!({ "id": request["id"], "result": { "product": "Chrome/test" } })
                    .to_string()
                    .into(),
            ))
            .await
            .unwrap();
            for _ in 0..100 {
                if st.health.lock().unwrap().ok == Some(true) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            assert_eq!(st.health.lock().unwrap().ok, Some(true));
            assert!(Arc::ptr_eq(st.cdp.lock().await.as_ref().unwrap(), &cdp));
            assert!(!cdp.closed.load(Ordering::Relaxed));
            tokio::time::pause();
            st.health.lock().unwrap().ok = None;
            tokio::time::advance(Duration::from_secs(3599)).await;
        }
        timer.abort();
        cdp.close();
    }

    #[tokio::test]
    async fn close_releases_socket_even_while_a_viewer_holds_cdp() {
        let (cdp, mut peer) = mock_transport().await;
        let caller = Arc::clone(&cdp);
        let pending =
            tokio::spawn(async move { caller.call(None, "Browser.getVersion", json!({})).await });
        peer.next().await.unwrap().unwrap();
        cdp.close();
        assert!(pending.await.unwrap().is_err());
        assert!(cdp.pending.lock().unwrap().is_empty());
        let ended = tokio::time::timeout(Duration::from_secs(1), peer.next())
            .await
            .expect("writer or duplicated fd kept the socket open");
        assert!(matches!(
            ended,
            None | Some(Err(_)) | Some(Ok(Message::Close(_)))
        ));
        assert!(cdp
            .call(None, "Target.getTargets", json!({}))
            .await
            .is_err());
    }

    #[tokio::test]
    async fn full_queue_and_expired_commands_never_reach_the_browser() {
        let (cdp, mut peer) = mock_transport().await;
        let reserved = cdp.tx.try_reserve_many(cdp.tx.max_capacity()).unwrap();
        assert!(cdp
            .call(None, "Browser.getVersion", json!({}))
            .await
            .unwrap_err()
            .contains("queue full"));
        drop(reserved);
        assert!(cdp
            .call_within(None, "Browser.getVersion", json!({}), Duration::ZERO)
            .await
            .is_err());
        assert!(tokio::time::timeout(Duration::from_millis(20), peer.next())
            .await
            .is_err());
        assert!(cdp.pending.lock().unwrap().is_empty());
        cdp.close();
    }

    #[tokio::test]
    async fn cancelled_and_timed_out_calls_release_pending_senders() {
        let (cdp, mut peer) = mock_transport().await;
        let caller = Arc::clone(&cdp);
        let pending =
            tokio::spawn(async move { caller.call(None, "Browser.getVersion", json!({})).await });
        peer.next().await.unwrap().unwrap();
        assert_eq!(cdp.pending.lock().unwrap().len(), 1);
        pending.abort();
        let _ = pending.await;
        assert!(cdp.pending.lock().unwrap().is_empty());
        assert!(cdp
            .call_within(
                None,
                "Target.getTargets",
                json!({}),
                Duration::from_millis(10)
            )
            .await
            .unwrap_err()
            .contains("timed out"));
        assert!(cdp.pending.lock().unwrap().is_empty());
        cdp.close();
    }

    #[test]
    fn active_port_parses_the_two_lines_and_rejects_junk() {
        assert_eq!(
            parse_active_port("9222\n/devtools/browser/abc\n"),
            Some((9222, "/devtools/browser/abc".into()))
        );
        assert_eq!(
            parse_active_port("\n 61545 \n\n/devtools/browser/x"),
            Some((61545, "/devtools/browser/x".into()))
        );
        assert_eq!(parse_active_port("9222\n"), None);
        assert_eq!(parse_active_port("0\n/devtools/browser/x"), None);
        assert_eq!(parse_active_port("nope\n/devtools/browser/x"), None);
        assert_eq!(parse_active_port("9222\ndevtools/browser/x"), None);
        assert_eq!(parse_active_port(""), None);
    }

    #[test]
    fn fractions_map_to_whole_css_pixels_and_clamp() {
        assert_eq!(css(0.5, 0.5, 390.0, 740.0), (195.0, 370.0));
        assert_eq!(css(-1.0, 2.0, 390.0, 740.0), (0.0, 740.0));
        assert_eq!(css(1.0 / 3.0, 0.0, 390.0, 740.0), (130.0, 0.0));
    }

    #[test]
    fn chrome_is_recognised_by_its_bundle_name() {
        assert!(is_chrome(
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
        ));
        assert!(is_chrome(
            "/Applications/Chromium.app/Contents/MacOS/Chromium"
        ));
        assert!(!is_chrome("/usr/bin/python3"));
    }

    #[test]
    fn typed_addresses_get_a_scheme_and_urls_keep_theirs() {
        assert_eq!(normalize_url(" example.org "), "https://example.org");
        assert_eq!(normalize_url("http://x/y"), "http://x/y");
        assert_eq!(normalize_url("about:blank"), "about:blank");
        assert_eq!(normalize_url("data:text/html,<b>"), "data:text/html,<b>");
    }

    #[test]
    fn key_table_covers_the_four_and_nothing_else() {
        assert_eq!(key_spec("Enter"), Some((13, "Enter", Some("\r"))));
        assert_eq!(key_spec("Backspace"), Some((8, "Backspace", None)));
        assert_eq!(key_spec("Tab"), Some((9, "Tab", None)));
        assert_eq!(key_spec("Escape"), Some((27, "Escape", None)));
        assert_eq!(key_spec("F1"), None);
    }
}
