//! VNC through the relay, the herd's half (`docs/vnc-relay.md`). Unlike `aih
//! vnc-tunnel` (an ssh `-L` forward that lands on Apple's own login sheet),
//! `aih vnc` carries raw RFB bytes in the sealed envelope to `aih serve`,
//! which has already logged itself into the local Screen Sharing with stored
//! credentials. So the viewer is offered security `None` and never sees a
//! password, exactly as `aih ssh` never sees one — the envelope is the whole
//! credential.
//!
//! The transport mirrors `sshrelay`: `POST /api/vnc/stream/{id}` carries
//! viewer→herd bytes, `GET /api/vnc/stream/{id}` is the chunked sealed
//! herd→viewer stream. Between the two the herd runs `vncproxy::serve_one`
//! over a `tokio::io::duplex` end, so all RFB and Apple-DH logic stays in one
//! place. `POST /api/vnc/enable` validates and stores the credentials; a
//! stream is refused until it does.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::{Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Json;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf};
use tokio::sync::Mutex as AsyncMutex;
use tracing::{info, warn, Instrument};

/// A session whose GET has been detached this long, with no reconnect, is torn
/// down — `aih vnc` reconnects within seconds of a relay flap, so this only
/// reaps a viewer that truly went away.
const IDLE: Duration = Duration::from_secs(60);

/// The inner content type of the herd→viewer stream. Recognized by
/// `ohttp::is_stream` so the gateway seals it chunk by chunk (§11.5), like
/// `sshrelay::CONTENT_TYPE`.
pub const CONTENT_TYPE: &str = "application/x-aih-vnc";

/// What `aih vnc --enable` sends and the herd stores until disabled.
#[derive(Clone)]
struct VncCreds {
    user: String,
    pass: String,
    target: String,
}

#[derive(Clone)]
enum Backend {
    Apple(VncCreds),
    #[cfg(target_os = "linux")]
    Gnome(serde_json::Value),
}

/// One viewer's bridge. The reader is locked only during a read, never while
/// yielding HTTP output: a stalled relay cannot prevent a new attachment.
#[cfg_attr(windows, allow(dead_code))]
struct VncSession {
    to_viewer: AsyncMutex<ReadHalf<DuplexStream>>,
    output: Mutex<OutputState>,
    output_changed: tokio::sync::watch::Sender<u64>,
    from_viewer: AsyncMutex<ViewerInput>,
    /// When a GET last attached (or the session was created): the reaper's
    /// clock for a viewer that never comes back.
    seen: Mutex<Instant>,
    /// A second fd onto the `screensharingd` connection, for `park_all`.
    server_fd: Arc<Mutex<Option<crate::local_transport::OwnedSocket>>>,
    /// True once the splice has stopped.
    done: tokio::sync::watch::Receiver<bool>,
    cancel: tokio::sync::watch::Sender<bool>,
}

/// A bounded reorder window lets phones send input without waiting for the
/// previous POST response. Sequence numbers also make retries idempotent.
pub(crate) struct ViewerInput {
    pub(crate) writer: WriteHalf<DuplexStream>,
    pub(crate) next: u64,
    pub(crate) pending: BTreeMap<u64, Bytes>,
}

impl ViewerInput {
    pub(crate) async fn write(&mut self, seq: Option<u64>, body: Bytes) -> Result<(), StatusCode> {
        if let Some(seq) = seq {
            if seq < self.next {
                return Ok(());
            }
            if seq.saturating_sub(self.next) >= 16 || body.len() > 4 * 1024 * 1024 {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            if seq != self.next
                && !self.pending.contains_key(&seq)
                && self.pending.values().map(Bytes::len).sum::<usize>() + body.len() > OUTPUT_LIMIT
            {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            self.pending.entry(seq).or_insert(body);
            while let Some(bytes) = self.pending.remove(&self.next) {
                self.write_bytes(&bytes).await?;
                self.next += 1;
            }
            Ok(())
        } else {
            self.write_bytes(&body).await
        }
    }

    async fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), StatusCode> {
        let result = if bytes.is_empty() {
            self.writer.shutdown().await
        } else {
            self.writer.write_all(bytes).await
        };
        result.map_err(|_| StatusCode::GONE)
    }
}

#[derive(serde::Deserialize)]
pub(crate) struct InputQuery {
    pub(crate) seq: Option<u64>,
}

#[derive(Clone)]
struct VncState {
    creds: Arc<Mutex<Option<Backend>>>,
    sessions: Arc<Mutex<HashMap<String, Arc<VncSession>>>>,
    reaping: Arc<AtomicBool>,
    /// Turns true once, when a kept shutdown parks every session.
    park: Arc<tokio::sync::watch::Sender<bool>>,
}

const OUTPUT_LIMIT: usize = 4 * 1024 * 1024;
use crate::ohttp::VNC_RESUME_HEADER as RESUME_HEADER;

#[derive(Clone, Debug, Default, PartialEq)]
struct OutputLog {
    start: u64,
    end: u64,
    chunks: VecDeque<Bytes>,
    resumable: bool,
}

impl OutputLog {
    fn valid(&self, from: u64) -> bool {
        (self.start..=self.end).contains(&from)
    }

    fn append(&mut self, bytes: Bytes) {
        self.end = self
            .end
            .checked_add(bytes.len() as u64)
            .expect("VNC byte position exhausted");
        if self.resumable {
            self.chunks.push_back(bytes);
            while self.end - self.start > OUTPUT_LIMIT as u64 {
                let chunk = self.chunks.pop_front().unwrap();
                let remove =
                    ((self.end - self.start - OUTPUT_LIMIT as u64) as usize).min(chunk.len());
                self.start += remove as u64;
                if remove < chunk.len() {
                    self.chunks.push_front(chunk.slice(remove..));
                }
            }
        } else {
            self.start = self.end;
        }
    }

    fn at(&self, from: u64) -> Option<Bytes> {
        let mut skip = from.checked_sub(self.start)?;
        for chunk in &self.chunks {
            if skip < chunk.len() as u64 {
                let start = skip as usize;
                return Some(chunk.slice(start..chunk.len().min(start + 32 * 1024)));
            }
            skip -= chunk.len() as u64;
        }
        None
    }
}

#[derive(Default)]
struct OutputState {
    log: OutputLog,
    generation: u64,
    attached: bool,
}

struct DrainGuard {
    generation: u64,
    sess: Arc<VncSession>,
}

impl Drop for DrainGuard {
    fn drop(&mut self) {
        let mut output = self.sess.output.lock().unwrap();
        if output.generation == self.generation {
            output.attached = false;
            *self.sess.seen.lock().unwrap() = Instant::now();
        }
    }
}

/// Tear down sessions whose GET has been detached past [`IDLE`]. Dropping the
/// session drops both duplex halves, so `serve_one`'s viewer end errors and it
/// closes its `screensharingd` connection. Stops when the map empties, and
/// `session` restarts it on the next session.
async fn reap(sessions: Arc<Mutex<HashMap<String, Arc<VncSession>>>>, flag: Arc<AtomicBool>) {
    loop {
        tokio::time::sleep(Duration::from_secs(15)).await;
        let empty = {
            let mut map = sessions.lock().unwrap();
            let now = Instant::now();
            map.retain(|id, s| {
                let detached = !s.output.lock().unwrap().attached;
                let idle = now.duration_since(*s.seen.lock().unwrap());
                let keep = !(detached && idle > IDLE);
                if !keep {
                    info!(%id, "vnc: reaping a viewer that did not come back");
                }
                keep
            });
            map.is_empty()
        };
        if empty {
            flag.store(false, Ordering::SeqCst);
            return;
        }
    }
}

#[derive(serde::Deserialize)]
struct EnableReq {
    #[serde(default)]
    user: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    target: Option<String>,
}

const DEFAULT_TARGET: &str = "127.0.0.1:5900";

async fn enable(State(st): State<VncState>, Json(req): Json<EnableReq>) -> Response {
    #[cfg(target_os = "linux")]
    if req.target.is_none() {
        return match crate::desktop_bridge::enable().await {
            Ok(capabilities) => {
                *st.creds.lock().unwrap() = Some(Backend::Gnome(capabilities));
                Json(serde_json::json!({"ok":true})).into_response()
            }
            Err(e) => (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({"ok":false,"error":e.to_string()})),
            )
                .into_response(),
        };
    }
    if req.user.is_empty() || req.password.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false, "error": "the Apple VNC backend requires an account and password",
            })),
        )
            .into_response();
    }
    let target = req.target.unwrap_or_else(|| DEFAULT_TARGET.to_string());
    match crate::vncproxy::check_login(&target, &req.user, &req.password).await {
        Ok(()) => {
            *st.creds.lock().unwrap() = Some(Backend::Apple(VncCreds {
                user: req.user,
                pass: req.password,
                target: target.clone(),
            }));
            info!(%target, "vnc: enabled");
            Json(serde_json::json!({ "ok": true })).into_response()
        }
        Err(e) => {
            // The wire says "rejected" for a wrong password and for an
            // account Remote Management will not authorize alike; this is the
            // only side that can tell which (`hostinfo::screen_auth_note`).
            let msg = match crate::hostinfo::screen_auth_note(&req.user) {
                Some(note) => format!("{e} \u{2014} {note}"),
                None => e.to_string(),
            };
            // The form shows this and is then closed; the herd is the only
            // place it can be read afterwards.
            warn!(%target, %msg, "vnc: enable refused");
            Json(serde_json::json!({ "ok": false, "error": msg })).into_response()
        }
    }
}

async fn disable(State(st): State<VncState>) -> Response {
    *st.creds.lock().unwrap() = None;
    let mut sessions = st.sessions.lock().unwrap();
    for session in sessions.values() {
        session.cancel.send_replace(true);
    }
    sessions.clear();
    Json(serde_json::json!({ "ok": true })).into_response()
}

/// The herd's half of the screen's latency, which neither end can see: how
/// long `screensharingd` takes to answer a request, and how long writing
/// toward the viewer blocks. Those two partition the wait — the phone can see
/// its own POST and its own decode, and nothing else.
///
/// Hand-written, deliberately not `#[typeshare]`d: a new shared struct moves
/// WIRE_CONTRACT and every installed app then refuses a herd it can talk to
/// perfectly well (CLAUDE.md, the `RfcDoc` rule).
async fn metrics() -> Response {
    let m = crate::vnclog::metrics();
    let ms = |c: &std::sync::atomic::AtomicU64| {
        c.load(std::sync::atomic::Ordering::Relaxed) as f64 / 1000.0
    };
    let updates = m.updates.load(std::sync::atomic::Ordering::Relaxed);
    let secs = m.elapsed_us() as f64 / 1_000_000.0;
    let to_viewer = m.to_viewer.load(std::sync::atomic::Ordering::Relaxed);
    Json(serde_json::json!({
        // A session that never started reads all zeroes, which is honest:
        // there is nothing to report rather than nothing happening.
        "updates": updates,
        "seconds": secs,
        // Request up to the head of the answer coming back. This is the Mac.
        "server_ms": ms(&m.server_us),
        // Rolling, and totalled. The total is the honest one: a stream that
        // blocks for a second once is invisible in an average, and that is
        // exactly what a stalled screen feels like.
        "viewer_block_ms": ms(&m.viewer_block_us),
        "viewer_block_total_ms": ms(&m.viewer_block_total_us),
        "server_block_ms": ms(&m.server_block_us),
        "to_viewer": to_viewer,
        "to_server": m.to_server.load(std::sync::atomic::Ordering::Relaxed),
        "kb_per_update": if updates > 0 { to_viewer as f64 / 1024.0 / updates as f64 } else { 0.0 },
        "to_viewer_kbps": if secs > 0.0 { to_viewer as f64 / 1024.0 / secs } else { 0.0 },
        // Empty while the RFB framing is still following the stream. Anything
        // else means the numbers above stopped moving at that point — which is
        // how the Apple encodings went unframed for as long as they did.
        "framing_stopped": *m.stopped.lock().unwrap(),
    }))
    .into_response()
}

#[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
async fn status(State(st): State<VncState>) -> Response {
    let backend = st.creds.lock().unwrap().clone();
    let armed = backend.is_some();
    let mut available = cfg!(target_os = "macos") || armed;
    let mut reason: Option<String> = None;
    let mut backend_name = "apple-vnc";
    let mut outputs = serde_json::json!([]);
    #[cfg(target_os = "linux")]
    if !matches!(&backend, Some(Backend::Apple(_))) {
        backend_name = "gnome-mutter";
        match tokio::time::timeout(Duration::from_secs(3), crate::desktop_bridge::available()).await
        {
            Ok(Ok(())) => available = true,
            Ok(Err(e)) => {
                available = false;
                reason = Some(e.to_string());
            }
            Err(_) => {
                available = false;
                reason = Some("GNOME session check timed out".into());
            }
        }
        if let Some(Backend::Gnome(c)) = &backend {
            outputs = c["outputs"].clone();
        }
    }
    Json(serde_json::json!({
        "enabled": crate::hostinfo::vnc_enabled(),
        "available": available,
        "backend": backend_name,
        "requires_credentials": backend_name == "apple-vnc",
        "reason": reason,
        "outputs": outputs,
        "active_sessions": st.sessions.lock().unwrap().len(),
        "armed": armed,
        "ordered_input": true,
        // The account the login wants, so an arming form fills it in instead
        // of asking someone to retype what this herd already knows. Not a
        // secret — `/api/herd` has carried it in `system.user` all along — and
        // this route is paired-device only either way.
        "user": crate::hostinfo::account(),
    }))
    .into_response()
}

/// Where a session's `screensharingd` side comes from: a fresh login, or a
/// connection a previous herd parked with the keeper, already past `ClientInit`.
#[cfg_attr(windows, allow(dead_code))]
enum Server {
    Login(VncCreds),
    #[cfg(target_os = "linux")]
    Gnome,
    Adopted {
        tcp: tokio::net::TcpStream,
        to_viewer: Vec<u8>,
    },
}

/// The session for `id`, spawning its splice the first time it is touched.
/// `None` when the herd is not armed and nothing was parked for `id`.
fn session(st: &VncState, id: &str, allow_new: bool) -> Option<Arc<VncSession>> {
    {
        let mut map = st.sessions.lock().unwrap();
        if let Some(s) = map.get(id) {
            return Some(Arc::clone(s));
        }
        // Under the lock, so the GET and the POST of a returning viewer cannot
        // both miss the map and one of them log in afresh.
        if let Some((server, next, pending, output)) = adopt(id) {
            let sess = open(st, id, server, next, pending, output);
            map.insert(id.to_string(), Arc::clone(&sess));
            return Some(sess);
        }
    }
    if !allow_new {
        return None;
    }
    let backend = st.creds.lock().unwrap().clone()?;
    let mut map = st.sessions.lock().unwrap();
    if let Some(existing) = map.get(id) {
        return Some(Arc::clone(existing));
    }
    #[cfg(target_os = "linux")]
    if matches!(&backend, Backend::Gnome(_))
        && map.values().filter(|s| !*s.done.borrow()).count() >= 2
    {
        return None;
    }
    let server = match backend {
        Backend::Apple(creds) => Server::Login(creds),
        #[cfg(target_os = "linux")]
        Backend::Gnome(_) => Server::Gnome,
    };
    let sess = open(st, id, server, 0, BTreeMap::new(), OutputLog::default());
    map.insert(id.to_string(), Arc::clone(&sess));
    Some(sess)
}

/// Build a session and start its splice. The caller inserts it.
fn open(
    st: &VncState,
    id: &str,
    server: Server,
    next: u64,
    pending: BTreeMap<u64, Bytes>,
    output: OutputLog,
) -> Arc<VncSession> {
    // 256 KiB each way: a framebuffer update is large, and a full buffer only
    // backpressures the splice, never drops.
    let (mut viewer_end, near) = tokio::io::duplex(256 * 1024);
    let (to_viewer, from_viewer) = tokio::io::split(near);
    let (done_tx, done) = tokio::sync::watch::channel(false);
    let server_fd = Arc::new(Mutex::new(None));
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut, unused_variables))]
    let (cancel, mut cancelled) = tokio::sync::watch::channel(false);
    let sess = Arc::new(VncSession {
        to_viewer: AsyncMutex::new(to_viewer),
        output: Mutex::new(OutputState {
            log: output,
            ..Default::default()
        }),
        output_changed: tokio::sync::watch::channel(0).0,
        from_viewer: AsyncMutex::new(ViewerInput {
            writer: from_viewer,
            next,
            pending,
        }),
        seen: Mutex::new(Instant::now()),
        server_fd: Arc::clone(&server_fd),
        done,
        cancel,
    });
    if !st.reaping.swap(true, Ordering::SeqCst) {
        tokio::spawn(reap(Arc::clone(&st.sessions), Arc::clone(&st.reaping)));
    }
    let park = st.park.subscribe();
    let id = id.to_string();
    let short = id[..id.len().min(8)].to_string();
    let who = format!("serve:{id}");
    // The task holds the fd and the far end, never the session: the reaper
    // dropping the session is what ends the splice.
    tokio::spawn(async move {
        let run = async {
            #[cfg(target_os = "linux")]
            if matches!(server, Server::Gnome) {
                let mut park = park.clone();
                return tokio::select! {
                    _ = cancelled.changed() => Ok((0,0)),
                    _ = park.changed() => Ok((0,0)),
                    result = async {
                        let mut helper = crate::desktop_bridge::spawn().await?;
                        crate::vncproxy::front_handshake(&mut viewer_end).await?;
                        let result = crate::vnclog::splice_desktop(viewer_end, helper.stream, &who).await;
                        let _ = helper.child.kill().await;
                        let _ = helper.child.wait().await;
                        result
                    } => result,
                };
            }
            let (tcp, adopted) = match server {
                #[cfg(target_os = "linux")]
                Server::Gnome => unreachable!(),
                Server::Login(creds) => {
                    info!(id = %short, target = %creds.target, "vnc: session opened");
                    let began = Instant::now();
                    let tcp = crate::vncproxy::login(&creds.target, &creds.user, &creds.pass)
                        .instrument(tracing::info_span!("vnc_startup", %id))
                        .await?;
                    let login_ms = began.elapsed().as_secs_f64() * 1000.0;
                    crate::vncproxy::front_handshake(&mut viewer_end).await?;
                    info!(%id, login_ms, front_ms = began.elapsed().as_secs_f64() * 1000.0 - login_ms, "vnc-startup: handshake_done");
                    (tcp, false)
                }
                Server::Adopted { tcp, to_viewer } => {
                    info!(id = %short, "vnc: session resumed from the keeper");
                    viewer_end
                        .write_all(&to_viewer)
                        .await
                        .map_err(|e| crate::error::AppError::Client(e.to_string()))?;
                    (tcp, true)
                }
            };
            #[cfg(unix)]
            {
                *server_fd.lock().unwrap() =
                    std::os::fd::AsFd::as_fd(&tcp).try_clone_to_owned().ok();
            }
            #[cfg(windows)]
            {
                *server_fd.lock().unwrap() = std::os::windows::io::AsSocket::as_socket(&tcp)
                    .try_clone_to_owned()
                    .ok();
            }
            crate::vnclog::splice_parkable(viewer_end, tcp, &who, Some(park.clone()), adopted).await
        };
        match run.await {
            Ok((a, b)) => {
                info!(id = %short, viewer_to_server = a, server_to_viewer = b, "vnc: session ended")
            }
            Err(e) => info!(id = %short, %e, "vnc: session ended"),
        }
        // Parked, `park_all` hands this copy to the keeper; otherwise it is the
        // last one, and dropping it is what closes the connection.
        if !*park.borrow() {
            server_fd.lock().unwrap().take();
            // Keep the replay log until the detached-session reaper expires it;
            // the last output bytes may still be buffered at a failed relay.
        }
        let _ = done_tx.send(true);
    });
    sess
}

/// A session a previous herd parked for `id`, if the keeper still holds one.
#[cfg(unix)]
fn adopt(id: &str) -> Option<(Server, u64, BTreeMap<u64, Bytes>, OutputLog)> {
    let k = crate::owned_pane::keeper_if_up()?;
    let key = format!("vnc:{id}");
    let (fd, meta) = k.take(&key).ok()?;
    // Ours alone now: a copy left with the keeper would hold the connection
    // open after this session closes it.
    let _ = k.release(&key);
    let Some(p) = Parked::decode(&meta) else {
        warn!(%key, "vnc: parked session unreadable, dropping it");
        return None;
    };
    // ⚠️ macOS has no MSG_CMSG_CLOEXEC, and this process spawns shells.
    unsafe {
        libc::fcntl(
            std::os::fd::AsRawFd::as_raw_fd(&fd),
            libc::F_SETFD,
            libc::FD_CLOEXEC,
        );
    }
    let std_tcp = std::net::TcpStream::from(fd);
    std_tcp.set_nonblocking(true).ok()?;
    let tcp = tokio::net::TcpStream::from_std(std_tcp).ok()?;
    Some((
        Server::Adopted {
            tcp,
            to_viewer: p.to_viewer,
        },
        p.next,
        p.pending,
        p.output,
    ))
}

/// What a parked session needs besides its socket: the bytes read from
/// `screensharingd` that the viewer had not pulled yet, and the viewer's input
/// position, so its sequence numbers carry on where they were.
///
/// The first two lines remain `vnc` and the herd tag for keeper discovery.
/// Version 2 adds retained output positions before the pending-input descriptor;
/// the payload carries replay, unread output, then pending input. Old metadata
/// remains readable, but has no known output cursor history.
#[derive(Debug, PartialEq)]
#[cfg_attr(windows, allow(dead_code))]
struct Parked {
    output: OutputLog,
    next: u64,
    pending: BTreeMap<u64, Bytes>,
    to_viewer: Vec<u8>,
}

#[cfg_attr(windows, allow(dead_code))]
impl Parked {
    fn encode(&self, tag: &str) -> Vec<u8> {
        let lens: Vec<String> = self
            .pending
            .iter()
            .map(|(s, b)| format!("{s}:{}", b.len()))
            .collect();
        let mut out = format!(
            "vnc\n{tag}\n{}\n{}\nv2 {} {} {} {}\n",
            self.next,
            self.to_viewer.len(),
            self.output.start,
            self.output.end,
            u8::from(self.output.resumable),
            lens.join(" ")
        )
        .into_bytes();
        for chunk in &self.output.chunks {
            out.extend_from_slice(chunk);
        }
        out.extend_from_slice(&self.to_viewer);
        for b in self.pending.values() {
            out.extend_from_slice(b);
        }
        out
    }

    fn decode(meta: &[u8]) -> Option<Self> {
        let mut rest = meta;
        let mut line = || {
            let i = rest.iter().position(|&b| b == b'\n')?;
            let l = std::str::from_utf8(&rest[..i]).ok()?;
            rest = &rest[i + 1..];
            Some(l)
        };
        (line()? == "vnc").then_some(())?;
        line()?;
        let next = line()?.parse().ok()?;
        let tv: usize = line()?.parse().ok()?;
        let descriptor = line()?;
        let mut fields = descriptor.split_whitespace();
        let mut output = OutputLog::default();
        if descriptor.starts_with("v2 ") {
            fields.next()?;
            output.start = fields.next()?.parse().ok()?;
            output.end = fields.next()?.parse().ok()?;
            output.resumable = match fields.next()? {
                "0" => false,
                "1" => true,
                _ => return None,
            };
            let len = usize::try_from(output.end.checked_sub(output.start)?).ok()?;
            if len > OUTPUT_LIMIT || (!output.resumable && len != 0) {
                return None;
            }
            if len > 0 {
                output.chunks.extend(
                    rest.get(..len)?
                        .chunks(32 * 1024)
                        .map(Bytes::copy_from_slice),
                );
            }
            rest = &rest[len..];
        }
        let lens: Vec<(u64, usize)> = fields
            .map(|p| {
                let (s, l) = p.split_once(':')?;
                Some((s.parse().ok()?, l.parse().ok()?))
            })
            .collect::<Option<_>>()?;
        let to_viewer = rest.get(..tv)?.to_vec();
        rest = &rest[tv..];
        let mut pending = BTreeMap::new();
        let mut pending_bytes = 0usize;
        for (seq, len) in lens {
            pending_bytes = pending_bytes.checked_add(len)?;
            if seq < next
                || seq.saturating_sub(next) >= 16
                || pending_bytes > OUTPUT_LIMIT
                || pending.contains_key(&seq)
            {
                return None;
            }
            pending.insert(seq, Bytes::copy_from_slice(rest.get(..len)?));
            rest = &rest[len..];
        }
        rest.is_empty().then_some(Parked {
            output,
            next,
            pending,
            to_viewer,
        })
    }
}

/// Everything `read` hands over without waiting.
#[cfg_attr(windows, allow(dead_code))]
fn drain(rd: &mut ReadHalf<DuplexStream>, out: &mut Vec<u8>) {
    use futures_util::FutureExt as _;
    let mut buf = [0u8; 32 * 1024];
    while let Some(Ok(n @ 1..)) = rd.read(&mut buf).now_or_never() {
        out.extend_from_slice(&buf[..n]);
    }
}

/// Park every live session with the keeper, so the herd that replaces this
/// one resumes each byte stream where it stopped when its viewer reconnects.
/// Called from a kept shutdown only. Returns how many were parked.
#[cfg(unix)]
pub async fn park_all() -> usize {
    let Some(st) = STATE.get() else { return 0 };
    let sessions: Vec<(String, Arc<VncSession>)> = st
        .sessions
        .lock()
        .unwrap()
        .iter()
        .map(|(id, s)| (id.clone(), Arc::clone(s)))
        .collect();
    if sessions.is_empty() {
        return 0;
    }
    // Every input lock first: a POST already writing finishes, and one that
    // arrives after sees the park and is refused, so nothing the viewer was
    // told was delivered can land after the splice stopped reading it.
    let mut inputs = Vec::new();
    for (_, sess) in &sessions {
        inputs.push(sess.from_viewer.lock().await);
    }
    let _ = st.park.send(true);
    let tag = crate::owned_pane::herd_tag();
    let mut parked = 0;
    for ((id, sess), input) in sessions.iter().zip(inputs) {
        let mut done = sess.done.clone();
        let mut to_viewer = Vec::new();
        // The GET lets go of the read half on the park; draining it is also
        // what unblocks a splice waiting to write into a full duplex.
        let settled = tokio::time::timeout(Duration::from_secs(2), async {
            let mut rd = sess.to_viewer.lock().await;
            loop {
                drain(&mut rd, &mut to_viewer);
                if *done.borrow() {
                    drain(&mut rd, &mut to_viewer);
                    return;
                }
                let _ = tokio::time::timeout(Duration::from_millis(10), done.changed()).await;
            }
        })
        .await
        .is_ok();
        let fd = sess.server_fd.lock().unwrap().take();
        let (true, Some(fd)) = (settled, fd) else {
            warn!(id = %&id[..id.len().min(8)], "vnc: session would not settle, not parked");
            continue;
        };
        let meta = Parked {
            output: sess.output.lock().unwrap().log.clone(),
            next: input.next,
            pending: input.pending.clone(),
            to_viewer,
        }
        .encode(&tag);
        let key = format!("vnc:{id}");
        let kept = tokio::task::spawn_blocking(move || {
            crate::owned_pane::keeper()
                .map(|k| k.keep_as(&key, std::os::fd::AsFd::as_fd(&fd), &meta))
        })
        .await;
        match kept {
            Ok(Some(Ok(()))) => parked += 1,
            _ => warn!(id = %&id[..id.len().min(8)], "vnc: the keeper would not take the session"),
        }
    }
    // Give legacy GETs time to flush. Cursor clients can replay lost chunks.
    tokio::time::sleep(Duration::from_millis(300)).await;
    info!(parked, "vnc: sessions left with the keeper");
    parked
}

static STATE: std::sync::OnceLock<VncState> = std::sync::OnceLock::new();

async fn post_stream(
    State(st): State<VncState>,
    Path(id): Path<String>,
    Query(query): Query<InputQuery>,
    body: Bytes,
) -> Response {
    let resume = query.seq.is_some_and(|n| n > 0);
    let Some(sess) = session(&st, &id, !resume) else {
        if resume {
            return StatusCode::GONE.into_response();
        }
        warn!("vnc: a viewer asked for a stream but this herd is not armed");
        return (StatusCode::CONFLICT, "vnc is not enabled on this herd").into_response();
    };
    let mut w = sess.from_viewer.lock().await;
    if *st.park.borrow() {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    if let Err(status) = w.write(query.seq, body).await {
        if status == StatusCode::GONE {
            st.sessions.lock().unwrap().remove(&id);
        }
        return status.into_response();
    }
    StatusCode::NO_CONTENT.into_response()
}

#[derive(serde::Deserialize)]
struct OutputQuery {
    from: Option<u64>,
}

async fn get_stream(
    State(st): State<VncState>,
    Path(id): Path<String>,
    Query(query): Query<OutputQuery>,
) -> Response {
    if *st.park.borrow() {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let resume = query.from.is_some_and(|n| n > 0);
    let Some(sess) = session(&st, &id, !resume) else {
        return if resume {
            StatusCode::GONE
        } else {
            StatusCode::CONFLICT
        }
        .into_response();
    };
    let (generation, mut cursor) = {
        let mut output = sess.output.lock().unwrap();
        if let Some(from) = query.from {
            if !output.log.valid(from) {
                return StatusCode::GONE.into_response();
            }
            output.log.resumable = true;
        } else if output.attached || output.log.resumable {
            return StatusCode::CONFLICT.into_response();
        }
        output.generation += 1;
        output.attached = true;
        sess.output_changed.send_replace(output.generation);
        (output.generation, query.from.unwrap_or(output.log.end))
    };
    *sess.seen.lock().unwrap() = Instant::now();
    let guard = DrainGuard {
        generation,
        sess: Arc::clone(&sess),
    };
    let mut changed = sess.output_changed.subscribe();
    let mut park = st.park.subscribe();
    let out = async_stream::stream! {
        // Keep attachment accounting even when the HTTP body has not been polled.
        let _guard = guard;
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            let (valid, next) = {
                let output = sess.output.lock().unwrap();
                if output.generation != generation || *park.borrow() { break; }
                (output.log.valid(cursor), output.log.at(cursor))
            };
            if !valid {
                yield Err(std::io::Error::other("VNC output cursor expired"));
                break;
            }
            if let Some(bytes) = next {
                cursor += bytes.len() as u64;
                yield Ok::<Bytes, std::io::Error>(bytes);
                continue;
            }
            let read = async {
                let mut rd = sess.to_viewer.lock().await;
                // Another GET may have superseded us while waiting for the reader.
                {
                    let output = sess.output.lock().unwrap();
                    if output.generation != generation { return Ok(Some(0)); }
                    // An older reader may have appended while we waited for its lock.
                    if output.log.end != cursor { return Ok(None); }
                }
                let n = rd.read(&mut buf).await?;
                // Save before yielding; a replacement GET may now replay these bytes.
                if n > 0 {
                    sess.output.lock().unwrap().log.append(Bytes::copy_from_slice(&buf[..n]));
                }
                Ok::<Option<usize>, std::io::Error>(Some(n))
            };
            let result = tokio::select! {
                biased;
                _ = park.wait_for(|p| *p) => break,
                _ = changed.wait_for(|g| *g != generation) => break,
                r = read => r,
            };
            match result {
                Ok(Some(0)) | Err(_) => break,
                Ok(None) => continue,
                Ok(Some(n)) => {
                    cursor += n as u64;
                    yield Ok(Bytes::copy_from_slice(&buf[..n]));
                }
            }
        }
    };
    let mut response = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, CONTENT_TYPE);
    if query.from.is_some() {
        response = response.header(RESUME_HEADER, "bytes-v1");
    }
    response.body(Body::from_stream(out)).unwrap()
}

/// `/api/vnc/{enable,disable,status,stream/{id}}`, own state, merged next to
/// `ssh_router`.
pub fn vnc_router() -> axum::Router {
    let st = VncState {
        creds: Arc::new(Mutex::new(None)),
        sessions: Arc::new(Mutex::new(HashMap::new())),
        reaping: Arc::new(AtomicBool::new(false)),
        park: Arc::new(tokio::sync::watch::channel(false).0),
    };
    let _ = STATE.set(st.clone());
    axum::Router::new()
        .route("/api/vnc/enable", post(enable))
        .route("/api/vnc/disable", post(disable))
        .route("/api/vnc/status", get(status))
        .route("/api/vnc/metrics", get(metrics))
        .route("/api/vnc/stream/{id}", get(get_stream).post(post_stream))
        .layer(axum::extract::DefaultBodyLimit::max(4 * 1024 * 1024))
        .with_state(st)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (VncState, Arc<VncSession>, DuplexStream) {
        let (peer, near) = tokio::io::duplex(256 * 1024);
        let (rd, writer) = tokio::io::split(near);
        let sess = Arc::new(VncSession {
            to_viewer: AsyncMutex::new(rd),
            output: Mutex::new(OutputState::default()),
            output_changed: tokio::sync::watch::channel(0).0,
            from_viewer: AsyncMutex::new(ViewerInput {
                writer,
                next: 0,
                pending: BTreeMap::new(),
            }),
            seen: Mutex::new(Instant::now()),
            server_fd: Arc::new(Mutex::new(None)),
            done: tokio::sync::watch::channel(false).1,
            cancel: tokio::sync::watch::channel(false).0,
        });
        let st = VncState {
            creds: Arc::new(Mutex::new(None)),
            sessions: Arc::new(Mutex::new(HashMap::from([("viewer".into(), sess.clone())]))),
            reaping: Arc::new(AtomicBool::new(false)),
            park: Arc::new(tokio::sync::watch::channel(false).0),
        };
        (st, sess, peer)
    }

    async fn attach(st: &VncState, from: Option<u64>) -> Response {
        get_stream(
            State(st.clone()),
            Path("viewer".into()),
            Query(OutputQuery { from }),
        )
        .await
    }

    async fn frame(body: &mut Body) -> Bytes {
        use http_body_util::BodyExt;
        tokio::time::timeout(Duration::from_secs(1), body.frame())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .into_data()
            .unwrap()
    }

    #[tokio::test]
    async fn output_replays_lost_and_partial_bytes_and_preempts_unpolled_body() {
        use http_body_util::BodyExt;
        let (st, sess, mut peer) = fixture();
        let response = attach(&st, Some(0)).await;
        assert_eq!(response.headers()[RESUME_HEADER], "bytes-v1");
        let mut old = response.into_body();
        peer.write_all(b"abcdef").await.unwrap();
        assert_eq!(frame(&mut old).await, "abcdef");
        // The relay accepted these bytes but the viewer only received 'ab'.
        // Leave the old body unpolled, as with a backpressured dead relay.
        let mut new = attach(&st, Some(2)).await.into_body();
        assert_eq!(frame(&mut new).await, "cdef");
        assert!(old.frame().await.is_none());
        assert!(sess.output.lock().unwrap().attached);
        peer.write_all(b"gh").await.unwrap();
        assert_eq!(frame(&mut new).await, "gh");
        drop(new);
        assert!(!sess.output.lock().unwrap().attached);
        let mut retry = attach(&st, Some(2)).await.into_body();
        assert_eq!(frame(&mut retry).await, "cdef");
        assert_eq!(frame(&mut retry).await, "gh");
    }

    #[tokio::test]
    async fn output_preempts_pending_read_and_fences_superseded_get() {
        use http_body_util::BodyExt;
        let (st, _sess, mut peer) = fixture();
        let mut old = attach(&st, Some(0)).await.into_body();
        let reader = tokio::spawn(async move { old.frame().await });
        tokio::task::yield_now().await;
        let mut superseded = attach(&st, Some(0)).await.into_body();
        let mut current = attach(&st, Some(0)).await.into_body();
        assert!(tokio::time::timeout(Duration::from_secs(1), reader)
            .await
            .unwrap()
            .unwrap()
            .is_none());
        peer.write_all(b"current").await.unwrap();
        assert!(superseded.frame().await.is_none());
        assert_eq!(frame(&mut current).await, "current");
    }

    #[tokio::test]
    async fn output_expiry_and_forward_gap_are_terminal() {
        let (st, sess, _peer) = fixture();
        {
            let mut output = sess.output.lock().unwrap();
            output.log.resumable = true;
            for _ in 0..129 {
                output.log.append(Bytes::from(vec![42; 32 * 1024]));
            }
            assert_eq!(output.log.end - output.log.start, OUTPUT_LIMIT as u64);
        }
        assert_eq!(attach(&st, Some(0)).await.status(), StatusCode::GONE);
        assert_eq!(
            attach(&st, Some(129 * 32 * 1024 + 1)).await.status(),
            StatusCode::GONE
        );
        assert_eq!(attach(&st, Some(32 * 1024)).await.status(), StatusCode::OK);
        assert_eq!(attach(&st, None).await.status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn legacy_output_keeps_exclusive_attachment_without_replay() {
        let (st, sess, mut peer) = fixture();
        let response = attach(&st, None).await;
        assert!(!response.headers().contains_key(RESUME_HEADER));
        let mut first = response.into_body();
        assert_eq!(attach(&st, None).await.status(), StatusCode::CONFLICT);
        peer.write_all(b"one").await.unwrap();
        assert_eq!(frame(&mut first).await, "one");
        drop(first);
        assert!(sess.output.lock().unwrap().log.chunks.is_empty());
        let mut second = attach(&st, None).await.into_body();
        peer.write_all(b"two").await.unwrap();
        assert_eq!(frame(&mut second).await, "two");
    }

    #[tokio::test]
    async fn missing_resumed_session_is_not_recreated() {
        let (st, _, _) = fixture();
        st.sessions.lock().unwrap().clear();
        // Armed state would otherwise start a backend connection.
        *st.creds.lock().unwrap() = Some(Backend::Apple(VncCreds {
            user: "unused".into(),
            pass: "unused".into(),
            target: "127.0.0.1:1".into(),
        }));
        assert_eq!(attach(&st, Some(1)).await.status(), StatusCode::GONE);
        let response = post_stream(
            State(st.clone()),
            Path("viewer".into()),
            Query(InputQuery { seq: Some(1) }),
            Bytes::from_static(b"key"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::GONE);
        assert!(st.sessions.lock().unwrap().is_empty());
    }

    #[test]
    fn parked_replay_and_legacy_metadata() {
        let mut output = OutputLog {
            start: 100,
            end: 100,
            resumable: true,
            ..Default::default()
        };
        output.append(Bytes::from_static(b"lost bytes"));
        let parked = Parked {
            output,
            next: 3,
            pending: BTreeMap::new(),
            to_viewer: b"unread".to_vec(),
        };
        let encoded = parked.encode("herd");
        assert_eq!(Parked::decode(&encoded), Some(parked));
        assert!(Parked::decode(&encoded[..encoded.len() - 1]).is_none());
        let old = Parked::decode(b"vnc\nherd\n3\n2\n4:1\nabc").unwrap();
        assert_eq!(old.output, OutputLog::default());
        assert_eq!(old.to_viewer, b"ab");
        assert_eq!(old.pending[&4], "c");
        for bad in [
            "vnc\nt\n0\n0\nv2 9 8 1 \n",
            "vnc\nt\n0\n0\nv2 0 4194305 1 \n",
            "vnc\nt\n0\n0\nv2 0 1 0 \nx",
            "vnc\nt\n0\n0\nv2 0 0 2 \n",
        ] {
            assert!(Parked::decode(bad.as_bytes()).is_none());
        }
    }

    #[tokio::test]
    async fn replacement_rechecks_replay_after_waiting_for_reader() {
        use http_body_util::BodyExt;
        let (st, sess, _peer) = fixture();
        let reader = sess.to_viewer.lock().await;
        let mut body = attach(&st, Some(0)).await.into_body();
        let mut waiting = Box::pin(body.frame());
        assert!(futures_util::poll!(&mut waiting).is_pending());
        // The previous attachment finishes its read while the replacement waits.
        sess.output
            .lock()
            .unwrap()
            .log
            .append(Bytes::from_static(b"in flight"));
        drop(reader);
        let bytes = tokio::time::timeout(Duration::from_secs(1), waiting)
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .into_data()
            .unwrap();
        assert_eq!(bytes, "in flight");
    }

    #[tokio::test]
    async fn parked_replay_precedes_unread_and_new_output() {
        let (st, sess, mut peer) = fixture();
        let mut output = OutputLog {
            start: 50,
            end: 50,
            resumable: true,
            ..Default::default()
        };
        output.append(Bytes::from_static(b"delivered?"));
        let parked = Parked {
            output,
            next: 0,
            pending: BTreeMap::new(),
            to_viewer: b"unread".to_vec(),
        };
        let saved = Parked::decode(&parked.encode("herd")).unwrap();
        sess.output.lock().unwrap().log = saved.output;
        peer.write_all(&saved.to_viewer).await.unwrap();
        let mut body = attach(&st, Some(53)).await.into_body();
        assert_eq!(frame(&mut body).await, "ivered?");
        assert_eq!(frame(&mut body).await, "unread");
        peer.write_all(b"new").await.unwrap();
        assert_eq!(frame(&mut body).await, "new");
    }

    #[tokio::test]
    async fn ordered_input_bounds_total_pending_bytes() {
        let (_st, sess, peer) = fixture();
        let mut input = sess.from_viewer.lock().await;
        input
            .write(Some(1), Bytes::from(vec![1; OUTPUT_LIMIT]))
            .await
            .unwrap();
        assert_eq!(
            input.write(Some(2), Bytes::from_static(b"x")).await,
            Err(StatusCode::PAYLOAD_TOO_LARGE)
        );
        // An exact duplicate neither consumes capacity nor changes pending input.
        input
            .write(Some(1), Bytes::from_static(b"duplicate"))
            .await
            .unwrap();
        assert_eq!(input.pending[&1].len(), OUTPUT_LIMIT);
        // A full out-of-order window must still accept its missing first batch.
        let drain = tokio::spawn(async move {
            let mut all = Vec::new();
            peer.take(OUTPUT_LIMIT as u64 + 1)
                .read_to_end(&mut all)
                .await
                .unwrap();
            all
        });
        tokio::time::timeout(
            Duration::from_secs(1),
            input.write(Some(0), Bytes::from_static(b"x")),
        )
        .await
        .unwrap()
        .unwrap();
        let all = drain.await.unwrap();
        assert_eq!(all[0], b'x');
        assert_eq!(all.len(), OUTPUT_LIMIT + 1);
        assert!(input.pending.is_empty());
        assert_eq!(input.next, 2);
    }

    #[test]
    fn parked_round_trips() {
        let p = Parked {
            output: OutputLog::default(),
            next: 7,
            pending: BTreeMap::from([(9, Bytes::from_static(b"\nab")), (8, Bytes::new())]),
            to_viewer: b"frame\n\x00".to_vec(),
        };
        assert_eq!(Parked::decode(&p.encode("/tmp/x.sock")), Some(p));
        assert_eq!(Parked::decode(b"vnc\nt\n1\n5\n\nab"), None);
    }

    #[tokio::test]
    async fn ordered_input_reorders_retries_and_eof() {
        let (near, mut peer) = tokio::io::duplex(1024);
        let (_, writer) = tokio::io::split(near);
        let mut input = ViewerInput {
            writer,
            next: 0,
            pending: BTreeMap::new(),
        };
        input
            .write(Some(1), Bytes::from_static(b"up"))
            .await
            .unwrap();
        input
            .write(Some(0), Bytes::from_static(b"down"))
            .await
            .unwrap();
        input
            .write(Some(0), Bytes::from_static(b"down"))
            .await
            .unwrap();
        input.write(Some(3), Bytes::new()).await.unwrap();
        input
            .write(Some(2), Bytes::from_static(b"key"))
            .await
            .unwrap();
        let mut received = Vec::new();
        peer.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"downupkey");
    }

    #[tokio::test]
    async fn ordered_input_bounds_the_reorder_buffer() {
        let (near, _peer) = tokio::io::duplex(1024);
        let (_, writer) = tokio::io::split(near);
        let mut input = ViewerInput {
            writer,
            next: 0,
            pending: BTreeMap::new(),
        };
        assert_eq!(
            input.write(Some(16), Bytes::from_static(b"x")).await,
            Err(StatusCode::PAYLOAD_TOO_LARGE)
        );
        assert_eq!(
            input
                .write(Some(0), Bytes::from(vec![0; 4 * 1024 * 1024 + 1]))
                .await,
            Err(StatusCode::PAYLOAD_TOO_LARGE)
        );
        assert!(input.pending.is_empty());
    }
}

#[cfg(windows)]
fn adopt(_: &str) -> Option<(Server, u64, BTreeMap<u64, Bytes>, OutputLog)> {
    None
}
#[cfg(windows)]
pub async fn park_all() -> usize {
    0
}
