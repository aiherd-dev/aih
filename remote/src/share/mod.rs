//! Revocable read-only shares. This registry is deliberately separate from device credentials.
mod download;
pub use download::download;
pub mod sftp;
pub mod worker;

use crate::capability::{CapabilityIdentity, CapabilityKind, CapabilityRegistry};
use aih_ohttp::{hex, rand_bytes, unhex, Keys};
use axum::{
    body::{Body, Bytes},
    extract::Path,
    http::{Response, StatusCode},
    response::IntoResponse,
    routing::get,
    Json, Router,
};
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::{atomic::Ordering, Arc, LazyLock, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::{Mutex as AsyncMutex, OwnedSemaphorePermit, Semaphore};

static SHARES: LazyLock<Mutex<HashMap<String, Arc<Share>>>> = LazyLock::new(Default::default);
static CREATION: LazyLock<AsyncMutex<()>> = LazyLock::new(|| AsyncMutex::new(()));
static SESSIONS: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(64)));
static REQUESTS: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(64)));
pub const ROUTE_HEADER: &str = "x-aih-ohttp-route";
pub const FEATURE: &str = "file-share-v1";

pub struct Share {
    identity: Arc<CapabilityIdentity>,
    url: String,
    path: String,
    name: String,
    directory: bool,
    request_id: String,
    pending: Arc<Semaphore>,
    state: AsyncMutex<State>,
}
struct State {
    worker: Option<worker::Worker>,
    sessions: HashMap<String, Session>,
}
struct Session {
    sid: [u8; 16],
    open_id: String,
    next: u64,
    last: Option<([u8; 32], Vec<u8>)>,
    touched: Instant,
    _permit: OwnedSemaphorePermit,
}
#[derive(Deserialize)]
pub struct Create {
    pub path: String,
    pub expires_in: u64,
    pub request_id: String,
}
#[derive(Serialize)]
struct Info {
    id: String,
    root: String,
    name: String,
    directory: bool,
    expires: u64,
    available: bool,
}
fn now() -> u64 {
    crate::ohttp::now()
}
fn alive(s: &Share) -> bool {
    !s.revoked.load(Ordering::SeqCst) && s.expires > now()
}
fn info(s: &Share) -> Info {
    Info {
        id: s.id.clone(),
        root: s.path.clone(),
        name: s.name.clone(),
        directory: s.directory,
        expires: s.expires,
        available: alive(s) && !s.ready.lock().unwrap().is_empty(),
    }
}
fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())
}
pub fn lookup(id: &str) -> Option<Arc<Share>> {
    SHARES.lock().unwrap().get(id).cloned()
}
fn live() -> Vec<Arc<Share>> {
    SHARES
        .lock()
        .unwrap()
        .values()
        .filter(|s| alive(s))
        .cloned()
        .collect()
}

impl std::ops::Deref for Share {
    type Target = CapabilityIdentity;
    fn deref(&self) -> &Self::Target {
        &self.identity
    }
}
pub fn derive_keys(k: &[u8]) -> Keys {
    CapabilityKind::FileShare.derive_keys(k)
}

fn error(status: StatusCode, msg: &str) -> axum::response::Response {
    (status, Json(serde_json::json!({"error":msg}))).into_response()
}
pub fn control_router() -> Router {
    Router::new()
        .route("/api/internal/shares", get(list).post(create))
        .route("/api/internal/shares/{id}", get(url).delete(revoke))
}
async fn list() -> Json<Vec<Info>> {
    Json(live().iter().map(|s| info(s)).collect())
}
async fn url(Path(id): Path<String>) -> axum::response::Response {
    match lookup(&id).filter(|s| alive(s)) {
        Some(s) => Json(serde_json::json!({"url":s.url})).into_response(),
        None => error(StatusCode::NOT_FOUND, "share unavailable"),
    }
}
async fn remove(id: &str) {
    CapabilityRegistry::remove(id);
    let share = SHARES.lock().unwrap().remove(id);
    if let Some(s) = share {
        s.revoked.store(true, Ordering::SeqCst);
        s.ready.lock().unwrap().clear();
        let mut state = s.state.lock().await;
        state.sessions.clear();
        if let Some(mut w) = state.worker.take() {
            w.stop().await;
        }
    }
}
async fn revoke(Path(id): Path<String>) -> StatusCode {
    remove(&id).await;
    StatusCode::NO_CONTENT
}
async fn create(Json(c): Json<Create>) -> axum::response::Response {
    if aih_swarm::private() {
        return error(
            StatusCode::FORBIDDEN,
            "public share links are off in a private herd",
        );
    }
    let _serial = CREATION.lock().await;
    if aih_swarm::selected().ok().flatten().is_some() {
        return error(StatusCode::SERVICE_UNAVAILABLE, "file sharing currently supports the default relay mesh; custom swarms are not supported yet");
    }
    if !valid_id(&c.request_id) || c.expires_in == 0 || c.expires_in > 7 * 86400 {
        return error(
            StatusCode::BAD_REQUEST,
            "invalid request ID or expiry (1 second to 7 days)",
        );
    }
    if let Some(s) = live().iter().find(|s| s.request_id == c.request_id) {
        if s.path != c.path {
            return error(StatusCode::CONFLICT, "creation request ID already used");
        }
        return Json(serde_json::json!({"url":s.url,"share":info(s)})).into_response();
    }
    if live().len() >= 32 {
        return error(StatusCode::TOO_MANY_REQUESTS, "share limit reached");
    }
    let relay = match crate::tunnel::state().url {
        Some(r) => r,
        None => {
            return error(
                StatusCode::SERVICE_UNAVAILABLE,
                "start the herd relay before sharing",
            )
        }
    };
    let path = std::path::PathBuf::from(&c.path);
    if !path.is_absolute() {
        return error(StatusCode::BAD_REQUEST, "share root must be absolute");
    }
    // Canonicalize once for sandbox policy, then pin the actual opened object.
    // The no-follow open below refuses replacement with a symlink.
    let path = match path.canonicalize() {
        Ok(p) => p,
        Err(_) => return error(StatusCode::BAD_REQUEST, "cannot open share root"),
    };
    let root = match sftp::Root::open(&path) {
        Ok(r) => r,
        Err(_) => {
            return error(
                StatusCode::BAD_REQUEST,
                "root must be a readable regular file or directory",
            )
        }
    };
    let worker = match worker::Worker::spawn(&root, &path).await {
        Ok(w) => w,
        Err(_) => {
            return error(
                StatusCode::SERVICE_UNAVAILABLE,
                "restricted share worker could not start on this platform",
            )
        }
    };
    let k = rand_bytes::<32>();
    let expires = now() + c.expires_in;
    let identity = CapabilityIdentity::new(CapabilityKind::FileShare, &k, expires);
    let id = identity.id.clone();
    let origin = relay
        .replacen("wss://", "https://", 1)
        .replacen("ws://", "http://", 1);
    let url = format!(
        "https://share.aiherd.dev/#v=1&i={id}&k={}&p={origin}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(k)
    );
    let share = Arc::new(Share {
        identity: identity.clone(),
        url,
        path: path.to_string_lossy().into(),
        name: root.name,
        directory: root.directory,
        request_id: c.request_id,
        pending: Arc::new(Semaphore::new(4)),
        state: AsyncMutex::new(State {
            worker: Some(worker),
            sessions: HashMap::new(),
        }),
    });
    SHARES.lock().unwrap().insert(id.clone(), share.clone());
    CapabilityRegistry::insert(identity);
    let weak = Arc::downgrade(&share);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(30)).await;
            let Some(s) = weak.upgrade().filter(|s| alive(s)) else {
                break;
            };
            let mut state = s.state.lock().await;
            let expired: Vec<_> = state
                .sessions
                .iter()
                .filter(|(_, v)| v.touched.elapsed() > Duration::from_secs(300))
                .map(|(id, v)| (id.clone(), v.sid))
                .collect();
            for (id, sid) in expired {
                state.sessions.remove(&id);
                if worker_call(&mut state, 0, &sid, &[]).await.is_err() {
                    break;
                }
            }
        }
    });
    let expiry_id = id.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(c.expires_in)).await;
        remove(&expiry_id).await;
    });
    // Cancellation of a local client does not cancel creation; expiry still owns cleanup.
    for _ in 0..100 {
        if !alive(&share) {
            break;
        }
        if !share.ready.lock().unwrap().is_empty() {
            return Json(serde_json::json!({"url":share.url,"share":info(&share)})).into_response();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    remove(&id).await;
    error(
        StatusCode::SERVICE_UNAVAILABLE,
        "relay did not publish this share; a relay with file-share-v1 support is required",
    )
}

fn field<'a>(msg: &'a bhttp::Message, name: &[u8]) -> Option<&'a [u8]> {
    msg.header()
        .iter()
        .find(|h| h.name() == name)
        .map(|h| h.value())
}
fn json(v: serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(&v).unwrap()
}

pub async fn handle(s: Arc<Share>, bytes: Bytes) -> Response<Body> {
    // A disconnected HTTP client must not interrupt IPC after a request was sent.
    // Complete/cache the operation so a fresh-envelope retry sees the same result.
    if bytes.len() > 160 * 1024 {
        return Response::builder().status(413).body(Body::empty()).unwrap();
    }
    let (Ok(global), Ok(local)) = (
        REQUESTS.clone().try_acquire_owned(),
        s.pending.clone().try_acquire_owned(),
    ) else {
        return Response::builder().status(429).body(Body::empty()).unwrap();
    };
    tokio::spawn(async move {
        let (_global, _local) = (global, local);
        handle_complete(s, bytes).await
    })
    .await
    .unwrap_or_else(|_| Response::builder().status(500).body(Body::empty()).unwrap())
}
async fn handle_complete(s: Arc<Share>, bytes: Bytes) -> Response<Body> {
    let refuse = |code| {
        Response::builder()
            .status(code)
            .body(Body::empty())
            .unwrap()
    };
    if !alive(&s) {
        return refuse(400);
    }
    let (plain, ctx) = match aih_ohttp::decapsulate_any(&[&s.keys], &[(0, &s.sk)], &bytes) {
        Ok((_, p, c)) => (p, c),
        Err(_) => return refuse(400),
    };
    let msg = match bhttp::Message::read_bhttp(&mut std::io::Cursor::new(plain)) {
        Ok(m) => m,
        Err(_) => return refuse(400),
    };
    let replay = (|| {
        let ts = std::str::from_utf8(field(&msg, b"aih-ts")?)
            .ok()?
            .parse()
            .ok()?;
        let nonce: [u8; 16] = unhex(std::str::from_utf8(field(&msg, b"aih-nonce")?).ok()?)?
            .try_into()
            .ok()?;
        Some(s.replay.lock().unwrap().check(&s.id, ts, nonce, now()))
    })();
    match replay {
        Some(Ok(())) => (),
        Some(Err(_)) => return refuse(409),
        None => return refuse(400),
    }
    let (status, content_type, body) = dispatch(&s, &msg).await;
    if !alive(&s) {
        return refuse(400);
    }
    let mut response = bhttp::Message::response(status.try_into().unwrap());
    response.put_header(b"content-type".to_vec(), content_type.as_bytes().to_vec());
    response.put_header(b"cache-control".to_vec(), b"no-store".to_vec());
    response.write_content(&body);
    let mut wire = Vec::new();
    if response
        .write_bhttp(bhttp::Mode::KnownLength, &mut wire)
        .is_err()
    {
        return refuse(500);
    }
    match aih_ohttp::encapsulate_response(&ctx, &wire) {
        Ok(out) => Response::builder()
            .header("content-type", "message/ohttp-res")
            .header("cache-control", "no-store")
            .body(Body::from(out))
            .unwrap(),
        Err(_) => refuse(500),
    }
}
async fn dispatch(s: &Share, msg: &bhttp::Message) -> (u16, &'static str, Vec<u8>) {
    const JSON: &str = "application/json";
    let err = |status, text| (status, JSON, json(serde_json::json!({"error":text})));
    let method = msg.control().method().unwrap_or_default();
    let path = match std::str::from_utf8(msg.control().path().unwrap_or_default()) {
        Ok(p) => p,
        Err(_) => return err(400, "invalid path"),
    };
    if method == b"GET" && path == "/share" {
        return (
            200,
            JSON,
            json(
                serde_json::json!({"version":1,"name":s.name,"directory":s.directory,"expires":s.expires,"max_read":sftp::MAX_READ,"max_message":sftp::LIMIT}),
            ),
        );
    }
    if path != "/share/sessions" && !path.starts_with("/share/sessions/") {
        return err(403, "share credential cannot access this route");
    }
    if msg.content().len() > sftp::LIMIT {
        return err(413, "message too large");
    }
    let mut state = s.state.lock().await;
    if !alive(s) || state.worker.is_none() {
        return err(410, "share unavailable");
    }
    let expired: Vec<_> = state
        .sessions
        .iter()
        .filter(|(_, v)| v.touched.elapsed() > Duration::from_secs(300))
        .map(|(k, v)| (k.clone(), v.sid))
        .collect();
    for (k, sid) in expired {
        state.sessions.remove(&k);
        if worker_call(&mut state, 0, &sid, &[]).await.is_err() {
            return err(410, "share worker unavailable");
        }
    }
    if method == b"POST" && path == "/share/sessions" {
        let v = serde_json::from_slice::<serde_json::Value>(msg.content()).unwrap_or_default();
        let Some(open_id) = v["open_id"].as_str().filter(|s| valid_id(s)) else {
            return err(400, "invalid open ID");
        };
        if let Some((id, _)) = state.sessions.iter().find(|(_, v)| v.open_id == open_id) {
            return (200, JSON, json(serde_json::json!({"sid":id})));
        }
        if state.sessions.len() >= 4 {
            return err(429, "session limit reached");
        }
        let Ok(permit) = SESSIONS.clone().try_acquire_owned() else {
            return err(429, "herd session limit reached");
        };
        let sid = rand_bytes::<16>();
        let id = hex(&sid);
        state.sessions.insert(
            id.clone(),
            Session {
                sid,
                open_id: open_id.into(),
                next: 0,
                last: None,
                touched: Instant::now(),
                _permit: permit,
            },
        );
        return (200, JSON, json(serde_json::json!({"sid":id})));
    }
    let Some(id) = path
        .strip_prefix("/share/sessions/")
        .filter(|s| valid_id(s))
    else {
        return err(404, "unknown session");
    };
    if method == b"DELETE" {
        if let Some(session) = state.sessions.remove(id) {
            let _ = worker_call(&mut state, 0, &session.sid, &[]).await;
        }
        return (204, JSON, Vec::new());
    }
    if method != b"POST" {
        return err(405, "unsupported method");
    }
    if field(msg, b"content-type") != Some(b"application/x-aih-sftp".as_slice()) {
        return err(415, "SFTP message required");
    }
    let Some(seq) = field(msg, b"aih-share-seq")
        .and_then(|b| std::str::from_utf8(b).ok())
        .and_then(|s| s.parse::<u64>().ok())
    else {
        return err(400, "invalid sequence");
    };
    let Some(session) = state.sessions.get_mut(id) else {
        return err(404, "unknown session");
    };
    session.touched = Instant::now();
    let digest: [u8; 32] = Sha256::digest(msg.content()).into();
    if seq.checked_add(1) == Some(session.next) {
        return match &session.last {
            Some((d, b)) if d == &digest => (200, "application/x-aih-sftp", b.clone()),
            _ => err(409, "sequence payload changed"),
        };
    }
    if seq != session.next || seq == u64::MAX {
        return err(409, "sequence out of order");
    }
    // Validate framing before forwarding or allocating worker resources.
    let b = msg.content();
    if b.len() < 5 || u32::from_be_bytes(b[..4].try_into().unwrap()) as usize != b.len() - 4 {
        return err(400, "exactly one complete SFTP message is required");
    }
    let sid = session.sid;
    let response = match worker_call(&mut state, 1, &sid, b).await {
        Ok(r) => r,
        Err(_) => return err(410, "share worker unavailable"),
    };
    let session = state.sessions.get_mut(id).unwrap();
    session.next += 1;
    session.last = Some((digest, response.clone()));
    (200, "application/x-aih-sftp", response)
}
async fn worker_call(
    state: &mut State,
    op: u8,
    sid: &[u8; 16],
    b: &[u8],
) -> std::io::Result<Vec<u8>> {
    let w = state
        .worker
        .as_mut()
        .ok_or_else(|| std::io::Error::other("worker unavailable"))?;
    match tokio::time::timeout(Duration::from_secs(5), w.call(op, sid, b)).await {
        Ok(Ok(r)) => Ok(r),
        _ => {
            if let Some(mut w) = state.worker.take() {
                w.stop().await;
            }
            state.sessions.clear();
            Err(std::io::Error::other("worker failed"))
        }
    }
}
