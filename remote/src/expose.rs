//! Capability-based HTTP reverse proxy. Management is only merged into the local router.
mod client;
use crate::{
    byte_stream::{ByteStream, Socket, CHUNK},
    capability::{CapabilityIdentity, CapabilityKind, CapabilityRegistry},
};
use aih_ohttp::{hex, rand_bytes, unhex};
use axum::{
    body::{Body, Bytes},
    extract::Path,
    http::{Response, StatusCode},
    response::IntoResponse,
    routing::get,
    Json, Router,
};
use base64::Engine;
pub use client::{browser_url, connect, CapabilityClient, LEGACY_WEB_BASE, WEB_BASE};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, LazyLock, Mutex},
    time::Duration,
};
use tokio::sync::{watch, Mutex as AsyncMutex, OwnedSemaphorePermit, Semaphore};

pub const MAX_HTTP_BODY: usize = 3 * 1024 * 1024;
const MAX_HTTP_HEADERS: usize = 64 * 1024;
const HTTP_MARKER: &str = "aih-expose-http";
const REQUEST_ID: &str = "aih-expose-id";
// Injected only by an internally owned exposure, after removing guest headers.
pub(crate) const UPSTREAM_AUTH_HEADER: &str = "aih-upstream-authorization";

static EXPOSURES: LazyLock<Mutex<HashMap<String, Arc<Exposure>>>> = LazyLock::new(Default::default);
static CREATION: LazyLock<AsyncMutex<()>> = LazyLock::new(|| AsyncMutex::new(()));
static PENDING_CREATES: Semaphore = Semaphore::const_new(64);
static CONNECTIONS: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(24)));
static REQUESTS: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(128)));
struct Exposure {
    identity: Arc<CapabilityIdentity>,
    upstream: Upstream,
    upstream_token: Option<String>,
    url: String,
    request_id: String,
    publication: watch::Sender<Publication>,
    state: Mutex<RequestState>,
    slots: Arc<Semaphore>,
    requests: Arc<Semaphore>,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Publication {
    Pending,
    Ready,
    Removed,
}

#[derive(Default)]
struct RequestState {
    // Tombstones contain no body or socket: an uncertain retry cannot execute twice.
    seen: HashMap<String, Option<u64>>, // final acknowledged FIN sequence, if any
    active: HashMap<String, watch::Sender<bool>>,
    websockets: HashMap<String, Arc<ByteStream>>,
}
struct RequestGuard {
    expose: Arc<Exposure>,
    id: String,
    driver: Option<tokio::task::AbortHandle>,
    _permits: Vec<OwnedSemaphorePermit>,
}
impl Drop for RequestGuard {
    fn drop(&mut self) {
        self.expose.state.lock().unwrap().active.remove(&self.id);
        if let Some(driver) = &self.driver {
            driver.abort();
        }
    }
}
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct Upstream {
    pub origin: String,
    pub host: String,
    pub authority: String,
    pub address: SocketAddr,
    pub tls: bool,
}
impl Upstream {
    pub fn parse(origin: &str) -> Result<Self, String> {
        let uri: hyper::Uri = origin.parse().map_err(|_| "invalid HTTP origin")?;
        let tls = match uri.scheme_str() {
            Some("https") => true,
            Some("http") => false,
            _ => return Err("expected http:// or https:// origin".into()),
        };
        if origin.contains(['#', '?', '@'])
            || uri
                .path_and_query()
                .is_some_and(|p| p.as_str() != "/" && !p.as_str().is_empty())
        {
            return Err(
                "origin must not contain credentials, path prefix, query or fragment".into(),
            );
        }
        let authority = uri
            .authority()
            .ok_or("missing authority")?
            .as_str()
            .to_string();
        let host = uri
            .host()
            .ok_or("missing host")?
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        let ip: IpAddr = if host.eq_ignore_ascii_case("localhost") {
            "127.0.0.1".parse().unwrap()
        } else {
            host.parse()
                .map_err(|_| "only localhost or loopback IP addresses are supported")?
        };
        if !ip.is_loopback() {
            return Err("upstream must be loopback".into());
        }
        let port_text = if authority.starts_with('[') {
            authority
                .split_once(']')
                .and_then(|(_, tail)| tail.strip_prefix(':'))
        } else {
            authority.split_once(':').map(|(_, port)| port)
        };
        let port = match port_text {
            Some(port) => port.parse::<u16>().map_err(|_| "invalid upstream port")?,
            None => {
                if tls {
                    443
                } else {
                    80
                }
            }
        };
        if port == 0 {
            return Err("invalid upstream port".into());
        }
        Ok(Self {
            origin: format!("{}://{authority}", if tls { "https" } else { "http" }),
            host,
            authority,
            address: SocketAddr::new(ip, port),
            tls,
        })
    }
    async fn open(&self) -> Result<Socket, String> {
        let tcp = tokio::net::TcpStream::connect(self.address)
            .await
            .map_err(|e| e.to_string())?;
        if !self.tls {
            return Ok(Box::new(tcp));
        }
        let mut config = (*crate::client::tls_config()).clone();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let name = rustls::pki_types::ServerName::try_from(self.host.clone())
            .map_err(|e| e.to_string())?;
        let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(name, tcp)
            .await
            .map_err(|e| e.to_string())?;
        Ok(Box::new(tls))
    }
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Create {
    upstream: String,
    expires_in: u64,
    request_id: String,
}
fn valid_id(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())
}
fn error(status: StatusCode, message: &str) -> Response<Body> {
    (status, Json(serde_json::json!({"error":message}))).into_response()
}
fn info(t: &Exposure) -> serde_json::Value {
    serde_json::json!({"id":t.identity.id,"upstream":t.upstream.origin,"expires":t.identity.expires,"available":t.identity.available()})
}
pub fn control_router() -> Router {
    Router::new()
        .route("/api/internal/exposures", get(list).post(create))
        .route(
            "/api/internal/exposures/{id}",
            axum::routing::delete(revoke),
        )
}
async fn list() -> Json<Vec<serde_json::Value>> {
    Json(
        EXPOSURES
            .lock()
            .unwrap()
            .values()
            .filter(|t| t.identity.alive())
            .map(|t| info(t))
            .collect(),
    )
}
pub(crate) fn remove(id: &str) {
    let t = {
        let mut map = EXPOSURES.lock().unwrap();
        let t = map.remove(id);
        CapabilityRegistry::remove(id);
        t
    };
    if let Some(t) = t {
        t.publication.send_replace(Publication::Removed);
        let mut state = t.state.lock().unwrap();
        for stop in state.active.values() {
            stop.send_replace(true);
        }
        for stream in state.websockets.values() {
            stream.abort();
        }
        state.websockets.clear();
    }
}
async fn revoke(Path(id): Path<String>) -> StatusCode {
    remove(&id);
    StatusCode::NO_CONTENT
}
async fn create(Json(c): Json<Create>) -> Response<Body> {
    // Complete creation independently of a disconnected administration client.
    let Ok(permit) = PENDING_CREATES.try_acquire() else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    tokio::spawn(async move {
        let _permit = permit;
        create_complete(c).await
    })
    .await
    .unwrap_or_else(|_| error(StatusCode::INTERNAL_SERVER_ERROR, "creation failed"))
}
/// Serializes publication with owner revocation, including while attachment is pending.
#[derive(Default)]
pub(crate) struct LocalLease(Mutex<(bool, Option<String>)>);
impl LocalLease {
    pub(crate) fn revoke(&self) {
        let mut state = self.0.lock().unwrap();
        state.0 = true;
        if let Some(id) = state.1.take() {
            remove(&id);
        }
    }
}
async fn create_complete(c: Create) -> Response<Body> {
    create_owned(c, None, None).await
}
async fn create_owned(
    c: Create,
    owner: Option<Arc<LocalLease>>,
    upstream_token: Option<String>,
) -> Response<Body> {
    if !valid_id(&c.request_id) || c.expires_in == 0 || c.expires_in > 7 * 86400 {
        return error(
            StatusCode::BAD_REQUEST,
            "invalid request ID or expiry (1s to 7d)",
        );
    }
    if aih_swarm::selected().ok().flatten().is_some() {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "custom swarms are not supported yet",
        );
    }
    let upstream = match Upstream::parse(&c.upstream) {
        Ok(u) => u,
        Err(e) => return error(StatusCode::BAD_REQUEST, &e),
    };
    let serial = CREATION.lock().await;
    let (existing, count) = {
        let map = EXPOSURES.lock().unwrap();
        (
            map.values().find(|t| t.request_id == c.request_id).cloned(),
            map.len(),
        )
    };
    if let Some(t) = existing {
        drop(serial);
        if t.upstream.origin != upstream.origin {
            return error(StatusCode::CONFLICT, "creation ID already used");
        }
        let mut publication = t.publication.subscribe();
        if publication
            .wait_for(|s| *s != Publication::Pending)
            .await
            .is_ok()
            && *publication.borrow() == Publication::Ready
            && t.identity.alive()
        {
            return Json(serde_json::json!({"url":t.url,"expose":info(&t)})).into_response();
        }
        return error(StatusCode::SERVICE_UNAVAILABLE, "relay publication failed");
    }
    if count >= 32 {
        return error(
            StatusCode::TOO_MANY_REQUESTS,
            "exposed service limit reached",
        );
    }
    let Some(relay) = crate::tunnel::state().url else {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "start the herd relay before exposing a service",
        );
    };
    let base = relay
        .replacen("wss://", "https://", 1)
        .replacen("ws://", "http://", 1);
    let k = rand_bytes::<32>();
    let identity = CapabilityIdentity::new(
        CapabilityKind::Expose,
        &k,
        crate::ohttp::now() + c.expires_in,
    );
    let url = format!(
        "aih+expose://{}#v=1&k={}&p={base}",
        identity.id,
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(k)
    );
    let t = Arc::new(Exposure {
        identity: identity.clone(),
        upstream,
        upstream_token,
        url,
        request_id: c.request_id,
        publication: watch::channel(Publication::Pending).0,
        state: Mutex::new(RequestState::default()),
        slots: Arc::new(Semaphore::new(8)),
        requests: Arc::new(Semaphore::new(16)),
    });
    {
        // No await between reserving the identity and registering the owner. Revocation
        // either prevents insertion, or observes and removes the inserted exposure.
        let mut ownership = owner.as_ref().map(|lease| lease.0.lock().unwrap());
        if ownership.as_ref().is_some_and(|state| state.0) {
            return error(StatusCode::GONE, "exposure owner stopped during creation");
        }
        if let Some(state) = &mut ownership {
            state.1 = Some(identity.id.clone());
        }
        let mut map = EXPOSURES.lock().unwrap();
        map.insert(identity.id.clone(), t.clone());
        CapabilityRegistry::insert(identity.clone());
    }
    // Internal owners can cancel the publication future. Wake duplicate
    // callers and release the registration on every unsuccessful exit.
    struct PendingRegistration(Option<String>);
    impl Drop for PendingRegistration {
        fn drop(&mut self) {
            if let Some(id) = self.0.take() {
                remove(&id);
            }
        }
    }
    let mut pending = PendingRegistration(Some(identity.id.clone()));
    drop(serial);
    let id = identity.id.clone();
    let mut lifecycle = t.publication.subscribe();
    tokio::spawn(async move {
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(c.expires_in)) => remove(&id),
            _ = lifecycle.wait_for(|s| *s == Publication::Removed) => {}
        }
    });
    for _ in 0..100 {
        if !identity.alive() {
            break;
        }
        if identity.available() {
            t.publication.send_if_modified(|s| {
                if *s != Publication::Pending {
                    return false;
                }
                *s = Publication::Ready;
                true
            });
            if *t.publication.borrow() != Publication::Ready {
                break;
            }
            pending.0.take();
            return Json(serde_json::json!({"url":t.url,"expose":info(&t)})).into_response();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    error(
        StatusCode::SERVICE_UNAVAILABLE,
        "relay publication and attachment failed",
    )
}
/// Internal publication uses precisely the same transactional path as `aih expose create`.
pub(crate) async fn publish(
    upstream: String,
    expires_in: u64,
    request_id: String,
    owner: Arc<LocalLease>,
    upstream_token: String,
) -> Result<serde_json::Value, String> {
    let response = create_owned(
        Create {
            upstream,
            expires_in,
            request_id,
        },
        Some(owner),
        Some(upstream_token),
    )
    .await;
    let status = response.status();
    let body = response
        .into_body()
        .collect()
        .await
        .map_err(|e| e.to_string())?
        .to_bytes();
    let value: serde_json::Value = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
    if !status.is_success() {
        return Err(value["error"]
            .as_str()
            .unwrap_or("exposure publication failed")
            .to_owned());
    }
    Ok(value)
}

fn field<'a>(m: &'a bhttp::Message, name: &[u8]) -> Option<&'a [u8]> {
    m.header()
        .iter()
        .find(|h| h.name() == name)
        .map(|h| h.value())
}
pub async fn handle(identity: Arc<CapabilityIdentity>, bytes: Bytes) -> Response<Body> {
    let t = EXPOSURES.lock().unwrap().get(&identity.id).cloned();
    let Some(t) = t else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if bytes.len() > 4 * 1024 * 1024 {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    let (Ok(global), Ok(local)) = (
        REQUESTS.clone().try_acquire_owned(),
        t.requests.clone().try_acquire_owned(),
    ) else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    async move {
        let _permits = (global, local);
        if !identity.alive() {
            return StatusCode::BAD_REQUEST.into_response();
        }
        let Ok((_, plain, ctx)) =
            aih_ohttp::decapsulate_any(&[&identity.keys], &[(0, &identity.sk)], &bytes)
        else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        let Ok(msg) = bhttp::Message::read_bhttp(&mut std::io::Cursor::new(plain)) else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        let replay = (|| {
            let ts = std::str::from_utf8(field(&msg, b"aih-ts")?)
                .ok()?
                .parse()
                .ok()?;
            let nonce = unhex(std::str::from_utf8(field(&msg, b"aih-nonce")?).ok()?)?
                .try_into()
                .ok()?;
            Some(identity.replay.lock().unwrap().check(
                &identity.id,
                ts,
                nonce,
                crate::ohttp::now(),
            ))
        })();
        if !matches!(replay, Some(Ok(()))) {
            return StatusCode::CONFLICT.into_response();
        }
        let application = field(&msg, HTTP_MARKER.as_bytes()) == Some(b"1");
        let detached = !application
            && msg.control().method() == Some(b"POST")
            && msg
                .control()
                .path()
                .is_some_and(|p| p.starts_with(b"/expose/websockets/"));
        let response = if detached {
            let t = t.clone();
            tokio::spawn(async move {
                let _admission = _permits;
                dispatch(&t, &msg).await
            })
            .await
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
        } else {
            dispatch(&t, &msg).await
        };
        if application || response.headers().contains_key("aih-expose-stream") {
            return crate::ohttp::stream_response(ctx, response, None, true);
        }
        use http_body_util::BodyExt;
        let status = response.status().as_u16();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let mut msg = bhttp::Message::response(status.try_into().unwrap());
        msg.write_content(&body);
        let mut wire = Vec::new();
        msg.write_bhttp(bhttp::Mode::KnownLength, &mut wire)
            .unwrap();
        match aih_ohttp::encapsulate_response(&ctx, &wire) {
            Ok(b) => Response::builder()
                .header("content-type", "message/ohttp-res")
                .header("cache-control", "no-store")
                .body(Body::from(b))
                .unwrap(),
            Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        }
    }
    .await
}
/// All application HTTP validation and forwarding happens on the herd.
async fn dispatch(t: &Arc<Exposure>, msg: &bhttp::Message) -> Response<Body> {
    if !t.identity.alive() {
        return StatusCode::GONE.into_response();
    }
    if field(msg, HTTP_MARKER.as_bytes()) == Some(b"1") {
        return execute_http(t, msg).await;
    }
    let method = msg.control().method().unwrap_or_default();
    let path = std::str::from_utf8(msg.control().path().unwrap_or_default()).unwrap_or_default();
    if method == b"GET" && path == "/expose" {
        return Json(serde_json::json!({"version":1,"upstream":t.upstream.origin,"expires":t.identity.expires,"max_request_body":MAX_HTTP_BODY,"max_headers":MAX_HTTP_HEADERS,"max_requests":8})).into_response();
    }
    if method == b"DELETE" {
        if let Some(id) = path
            .strip_prefix("/expose/requests/")
            .filter(|id| valid_id(id))
        {
            let mut state = t.state.lock().unwrap();
            if let Some(stop) = state.active.get(id) {
                stop.send_replace(true);
            }
            if let Some(ws) = state.websockets.remove(id) {
                ws.abort();
            }
            // Cancellation may race ahead of the application's envelope.
            if state.seen.len() < 4096 {
                state.seen.entry(id.to_owned()).or_default();
            }
            return StatusCode::NO_CONTENT.into_response();
        }
    }
    // Raw traffic is possible only after a validated WebSocket 101 response.
    let Some(tail) = path.strip_prefix("/expose/websockets/") else {
        return StatusCode::FORBIDDEN.into_response();
    };
    let Some((id, op)) = tail.split_once('/') else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let seq = field(msg, b"aih-expose-seq")
        .and_then(|b| std::str::from_utf8(b).ok())
        .and_then(|s| s.parse::<u64>().ok());
    let stream = {
        let state = t.state.lock().unwrap();
        if method == b"POST"
            && op == "fin"
            && msg.content().is_empty()
            && seq.is_some()
            && state.seen.get(id) == Some(&seq)
        {
            return StatusCode::NO_CONTENT.into_response();
        }
        state.websockets.get(id).cloned()
    };
    let Some(stream) = stream else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if method == b"GET" && op == "output" {
        return match stream.output().await {
            Ok(body) => Response::builder()
                .header("aih-expose-stream", "1")
                .header(crate::ohttp::STREAM_HEARTBEAT_HEADER, "5")
                .body(body)
                .unwrap(),
            Err(code) => code.into_response(),
        };
    }
    if method == b"POST" && (op == "input" || op == "fin") {
        let Some(seq) = seq else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        return match stream.input(seq, msg.content(), op == "fin").await {
            Ok(()) => StatusCode::NO_CONTENT.into_response(),
            Err(code) => code.into_response(),
        };
    }
    StatusCode::FORBIDDEN.into_response()
}

fn has_token(headers: &hyper::HeaderMap, name: &str, token: &str) -> bool {
    headers
        .get_all(name)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|v| v.split(',').any(|s| s.trim().eq_ignore_ascii_case(token)))
}
fn websocket_request(method: &hyper::Method, headers: &hyper::HeaderMap) -> bool {
    method == hyper::Method::GET
        && has_token(headers, "connection", "upgrade")
        && has_token(headers, "upgrade", "websocket")
        && headers
            .get("sec-websocket-version")
            .is_some_and(|v| v == "13")
        && headers.get("sec-websocket-key").is_some_and(|v| {
            base64::engine::general_purpose::STANDARD
                .decode(v.as_bytes())
                .is_ok_and(|k| k.len() == 16)
        })
}
fn strip_hop(headers: &mut hyper::HeaderMap, websocket: bool) {
    let nominated: Vec<_> = headers
        .get_all("connection")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|s| s.trim().to_string())
        .collect();
    for name in nominated {
        headers.remove(name);
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
    if websocket {
        headers.insert(
            "connection",
            hyper::header::HeaderValue::from_static("upgrade"),
        );
        headers.insert(
            "upgrade",
            hyper::header::HeaderValue::from_static("websocket"),
        );
    }
}
fn strip_transport(headers: &mut hyper::HeaderMap) {
    let reserved: Vec<_> = headers
        .keys()
        .filter(|k| k.as_str().starts_with("aih-"))
        .cloned()
        .collect();
    for name in reserved {
        headers.remove(name);
    }
}
fn request_from_message(
    t: &Exposure,
    msg: &bhttp::Message,
) -> Result<hyper::Request<Full<Bytes>>, StatusCode> {
    if msg.content().len() > MAX_HTTP_BODY {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let header_bytes: usize = msg
        .header()
        .iter()
        .map(|h| h.name().len() + h.value().len())
        .sum();
    if header_bytes > MAX_HTTP_HEADERS || msg.header().len() > 128 {
        return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
    }
    let method = hyper::Method::from_bytes(msg.control().method().unwrap_or_default())
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let target = std::str::from_utf8(msg.control().path().unwrap_or_default())
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let uri: hyper::Uri = target.parse().map_err(|_| StatusCode::BAD_REQUEST)?;
    if method == hyper::Method::CONNECT
        || !target.starts_with('/')
        || target.contains('#')
        || target.len() > 8192
        || uri.scheme().is_some()
        || uri.authority().is_some()
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut request = hyper::Request::builder()
        .method(method)
        .uri(uri)
        .body(Full::new(Bytes::copy_from_slice(msg.content())))
        .unwrap();
    for header in msg.header().iter() {
        let name = hyper::header::HeaderName::from_bytes(header.name())
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        let value = hyper::header::HeaderValue::from_bytes(header.value())
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        request.headers_mut().append(name, value);
    }
    let websocket = websocket_request(request.method(), request.headers());
    if request.headers().contains_key("upgrade") && !websocket {
        return Err(StatusCode::BAD_REQUEST);
    }
    strip_hop(request.headers_mut(), websocket);
    strip_transport(request.headers_mut());
    if let Some(token) = &t.upstream_token {
        request.headers_mut().insert(
            UPSTREAM_AUTH_HEADER,
            token
                .parse()
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
        );
    }
    request
        .headers_mut()
        .insert("host", t.upstream.authority.parse().unwrap());
    request
        .headers_mut()
        .insert("content-length", msg.content().len().into());
    Ok(request)
}
async fn execute_http(t: &Arc<Exposure>, msg: &bhttp::Message) -> Response<Body> {
    let mut request = match request_from_message(t, msg) {
        Ok(r) => r,
        Err(code) => return code.into_response(),
    };
    let Some(id) = field(msg, REQUEST_ID.as_bytes())
        .and_then(|b| std::str::from_utf8(b).ok())
        .filter(|s| valid_id(s))
    else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if msg
        .header()
        .iter()
        .filter(|h| h.name() == REQUEST_ID.as_bytes())
        .count()
        != 1
        || msg
            .header()
            .iter()
            .filter(|h| h.name() == HTTP_MARKER.as_bytes())
            .count()
            != 1
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let (stop, mut cancelled) = watch::channel(false);
    let permits = {
        let mut state = t.state.lock().unwrap();
        if !t.identity.alive() {
            return StatusCode::GONE.into_response();
        }
        if state.seen.contains_key(id) {
            return error(
                StatusCode::CONFLICT,
                "request already submitted; outcome may be unknown",
            );
        }
        if state.seen.len() >= 4096 {
            return StatusCode::TOO_MANY_REQUESTS.into_response();
        }
        let (Ok(global), Ok(local)) = (
            CONNECTIONS.clone().try_acquire_owned(),
            t.slots.clone().try_acquire_owned(),
        ) else {
            return StatusCode::TOO_MANY_REQUESTS.into_response();
        };
        state.seen.insert(id.to_string(), None);
        state.active.insert(id.to_string(), stop);
        vec![global, local]
    };
    let mut guard = RequestGuard {
        expose: t.clone(),
        id: id.into(),
        driver: None,
        _permits: permits,
    };
    let websocket = websocket_request(request.method(), request.headers());
    let expected_accept = request
        .headers()
        .get("sec-websocket-key")
        .map(|v| tokio_tungstenite::tungstenite::handshake::derive_accept_key(v.as_bytes()));
    let exchange = async {
        let socket = t.upstream.open().await?;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(socket))
            .await
            .map_err(|e| e.to_string())?;
        let driver = tokio::spawn(async move {
            let _ = connection.with_upgrades().await;
        });
        guard.driver = Some(driver.abort_handle());
        // Full body is already authenticated. Hyper constructs upstream framing.
        *request.version_mut() = hyper::Version::HTTP_11;
        sender
            .send_request(request)
            .await
            .map_err(|e| e.to_string())
    };
    let mut response = tokio::select! {
        _ = cancelled.changed() => return StatusCode::GONE.into_response(),
        result = tokio::time::timeout(aih_swarm::UPSTREAM_HEADERS,exchange) => match result {
            Ok(Ok(response)) => response,
            _ => return error(StatusCode::BAD_GATEWAY,"upstream HTTP request failed; not replayed"),
        }
    };
    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        let valid = websocket
            && has_token(response.headers(), "connection", "upgrade")
            && has_token(response.headers(), "upgrade", "websocket")
            && response
                .headers()
                .get("sec-websocket-accept")
                .and_then(|v| v.to_str().ok())
                == expected_accept.as_deref();
        if !valid {
            return error(
                StatusCode::BAD_GATEWAY,
                "invalid upstream WebSocket upgrade",
            );
        }
        let upgraded = tokio::select! {
            _ = cancelled.changed() => return StatusCode::GONE.into_response(),
            result = hyper::upgrade::on(&mut response) => match result {Ok(io)=>io,Err(_)=>return StatusCode::BAD_GATEWAY.into_response()},
        };
        let stream = ByteStream::new(
            Box::new(TokioIo::new(upgraded)),
            std::mem::take(&mut guard._permits),
        );
        {
            let mut state = t.state.lock().unwrap();
            if !t.identity.alive() || *cancelled.borrow() {
                stream.abort();
                return StatusCode::GONE.into_response();
            }
            state.websockets.insert(id.to_owned(), stream.clone());
        }
        let exposure = Arc::downgrade(t);
        let stream_id = id.to_owned();
        tokio::spawn(async move {
            tokio::select! {
                _ = stream.completed() => {},
                _ = tokio::time::sleep(Duration::from_secs(30)) => {
                    stream.abort_if_unclaimed().await;
                    stream.completed().await;
                }
            }
            let fin = stream.acknowledged_fin().await;
            if let Some(t) = exposure.upgrade() {
                let mut state = t.state.lock().unwrap();
                if state
                    .websockets
                    .get(&stream_id)
                    .is_some_and(|ws| Arc::ptr_eq(ws, &stream))
                {
                    state.websockets.remove(&stream_id);
                    if let Some(ack) = state.seen.get_mut(&stream_id) {
                        *ack = fin;
                    }
                }
            }
        });
        let (mut parts, _) = response.into_parts();
        strip_hop(&mut parts.headers, true);
        strip_transport(&mut parts.headers);
        parts.headers.remove("content-length");
        // BHTTP needs a final response status. Carry the verified 101 explicitly.
        parts.status = StatusCode::OK;
        parts
            .headers
            .insert("aih-expose-upgrade", id.parse().unwrap());
        return Response::from_parts(parts, Body::empty());
    }
    let (mut parts, body) = response.into_parts();
    strip_hop(&mut parts.headers, false);
    strip_transport(&mut parts.headers);
    parts
        .headers
        .insert(crate::ohttp::STREAM_HEARTBEAT_HEADER, "5".parse().unwrap());
    let body = Body::from_stream(async_stream::stream! {
        let _guard = guard;
        let mut source = body.into_data_stream();
        use futures_util::StreamExt;
        loop {
            if *cancelled.borrow() { yield Err(std::io::Error::other("request cancelled"));break; }
            let next = tokio::select! {
                _ = cancelled.changed() => { yield Err(std::io::Error::other("request cancelled"));break; },
                frame = source.next() => frame,
            };
            match next {
                Some(Ok(bytes))=>yield Ok(bytes),
                Some(Err(e))=>{yield Err(std::io::Error::other(e));break;},
                None=>break,
            }
        }
    });
    Response::from_parts(parts, body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn fixture(origin: &str) -> Arc<Exposure> {
        Arc::new(Exposure {
            identity: CapabilityIdentity::new(
                CapabilityKind::Expose,
                &[3; 32],
                crate::ohttp::now() + 60,
            ),
            upstream: Upstream::parse(origin).unwrap(),
            upstream_token: None,
            url: String::new(),
            request_id: String::new(),
            publication: watch::channel(Publication::Ready).0,
            state: Mutex::new(RequestState::default()),
            slots: Arc::new(Semaphore::new(8)),
            requests: Arc::new(Semaphore::new(16)),
        })
    }
    fn message(method: &str, path: &str, body: &[u8], id: Option<&str>) -> bhttp::Message {
        let mut m = bhttp::Message::request(
            method.as_bytes().to_vec(),
            b"https".to_vec(),
            b"aih".to_vec(),
            path.as_bytes().to_vec(),
        );
        if let Some(id) = id {
            m.put_header(HTTP_MARKER.as_bytes().to_vec(), b"1".to_vec());
            m.put_header(REQUEST_ID.as_bytes().to_vec(), id.as_bytes().to_vec());
        }
        m.write_content(body);
        m
    }
    const ID: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn upstream_credential_is_private_and_cannot_be_overridden_by_a_guest() {
        let mut exposure = fixture("http://127.0.0.1:1234");
        let mut message = message("GET", "/conversation", b"", Some(ID));
        for (name, value) in [
            (UPSTREAM_AUTH_HEADER, "forged"),
            ("Aih-Upstream-Authorization", "also-forged"),
            ("connection", UPSTREAM_AUTH_HEADER),
        ] {
            message.put_header(name.as_bytes().to_vec(), value.as_bytes().to_vec());
        }
        // Ordinary exposures cannot smuggle this credential to another room.
        let request = request_from_message(&exposure, &message).unwrap();
        assert!(!request.headers().contains_key(UPSTREAM_AUTH_HEADER));
        Arc::get_mut(&mut exposure).unwrap().upstream_token = Some("private-token".into());
        let request = request_from_message(&exposure, &message).unwrap();
        assert_eq!(request.headers()[UPSTREAM_AUTH_HEADER], "private-token");
        assert_eq!(
            request
                .headers()
                .get_all(UPSTREAM_AUTH_HEADER)
                .iter()
                .count(),
            1
        );
        assert!(!info(&exposure).to_string().contains("private-token"));
    }

    #[tokio::test]
    async fn duplicate_creation_waits_for_publication_and_wakes_on_removal() {
        let mut exposure = fixture("http://127.0.0.1:1234");
        let id = hex(&rand_bytes::<16>());
        let state = Arc::get_mut(&mut exposure).unwrap();
        state.request_id = id.clone();
        state.publication.send_replace(Publication::Pending);
        EXPOSURES
            .lock()
            .unwrap()
            .insert(exposure.identity.id.clone(), exposure.clone());
        let create = tokio::spawn(create_complete(Create {
            request_id: id,
            expires_in: 30,
            upstream: exposure.upstream.origin.clone(),
        }));
        tokio::time::timeout(Duration::from_secs(1), async {
            while exposure.publication.receiver_count() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(CREATION.try_lock().is_ok());
        remove(&exposure.identity.id);
        assert_eq!(
            create.await.unwrap().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[test]
    fn only_fixed_loopback_origins() {
        for value in [
            "http://localhost:3000",
            "https://127.0.0.1",
            "http://[::1]:8080/",
        ] {
            assert!(Upstream::parse(value).is_ok(), "{value}");
        }
        for value in [
            "ftp://localhost",
            "http://user@localhost",
            "http://localhost/foo",
            "http://localhost?x",
            "http://localhost#x",
            "http://example.com",
            "http://192.168.1.1",
            "http://localhost:0",
            "http://localhost:99999",
        ] {
            assert!(Upstream::parse(value).is_err(), "{value}");
        }
    }
    #[tokio::test]
    async fn a_completed_fin_retry_uses_only_the_replay_tombstone() {
        let exposure = fixture("http://127.0.0.1:1");
        exposure
            .state
            .lock()
            .unwrap()
            .seen
            .insert(ID.into(), Some(7));
        let mut fin = message("POST", &format!("/expose/websockets/{ID}/fin"), b"", None);
        fin.put_header(b"aih-expose-seq".to_vec(), b"7".to_vec());
        assert_eq!(
            dispatch(&exposure, &fin).await.status(),
            StatusCode::NO_CONTENT
        );
    }

    #[tokio::test]
    async fn slow_upstream_headers_fit_the_publisher_and_outer_deadlines() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let t = fixture(&format!("http://{}", listener.local_addr().unwrap()));
        let call =
            tokio::spawn(
                async move { dispatch(&t, &message("POST", "/slow", b"a", Some(ID))).await },
            );
        let (mut peer, _) = listener.accept().await.unwrap();
        let mut byte = [0u8; 1];
        peer.read_exact(&mut byte).await.unwrap();
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(25)).await;
        assert!(!call.is_finished());
        tokio::time::resume();
        peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        assert_eq!(call.await.unwrap().status(), StatusCode::OK);
        assert!(aih_swarm::UPSTREAM_HEADERS < aih_swarm::RELAY_HEADERS);
        assert!(aih_swarm::RELAY_HEADERS < aih_swarm::CLIENT_HEADERS);
    }

    #[tokio::test]
    async fn whole_http_request_is_forwarded_once_with_gateway_header_policy() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let t = fixture(&format!("http://{}", listener.local_addr().unwrap()));
        let authority = t.upstream.authority.clone();
        let count = Arc::new(AtomicUsize::new(0));
        let calls = count.clone();
        let app = Router::new().fallback(move |r: hyper::Request<Body>| {
            let calls = calls.clone();
            let authority = authority.clone();
            async move {
                calls.fetch_add(1, Ordering::SeqCst);
                assert_eq!(r.method(), "PATCH");
                assert_eq!(r.uri(), "/api/internal/exposures?x=1&x=2");
                assert_eq!(r.headers()["host"], authority);
                assert_eq!(r.headers()["cookie"], "session=app");
                assert_eq!(r.headers()["authorization"], "Bearer application");
                assert!(!r.headers().contains_key("x-remove"));
                assert!(!r.headers().contains_key(REQUEST_ID));
                assert_eq!(r.headers()["content-length"], "4");
                let body = r.into_body().collect().await.unwrap().to_bytes();
                assert_eq!(&body[..], b"\x00\xff\r\n");
                Response::builder()
                    .status(201)
                    .header("set-cookie", "one=1")
                    .header("set-cookie", "two=2")
                    .header("connection", "x-remove")
                    .header("x-remove", "no")
                    .header("aih-rekey", "forged")
                    .body(Body::from(body))
                    .unwrap()
            }
        });
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let mut request = message(
            "PATCH",
            "/api/internal/exposures?x=1&x=2",
            b"\x00\xff\r\n",
            Some(ID),
        );
        for (k, v) in [
            ("host", "evil.example"),
            ("cookie", "session=app"),
            ("authorization", "Bearer application"),
            ("connection", "x-remove"),
            ("x-remove", "no"),
            ("content-length", "999"),
        ] {
            request.put_header(k.as_bytes().to_vec(), v.as_bytes().to_vec());
        }
        let response = dispatch(&t, &request).await;
        assert_eq!(response.status(), 201);
        assert_eq!(response.headers().get_all("set-cookie").iter().count(), 2);
        assert!(!response.headers().contains_key("x-remove"));
        assert!(!response.headers().contains_key("aih-rekey"));
        assert_eq!(
            &response.into_body().collect().await.unwrap().to_bytes()[..],
            b"\x00\xff\r\n"
        );
        assert!(t.state.lock().unwrap().active.is_empty());
        assert_eq!(dispatch(&t, &request).await.status(), 409);
        let changed = message("POST", "/different", b"changed", Some(ID));
        assert_eq!(dispatch(&t, &changed).await.status(), 409);
        assert_eq!(count.load(Ordering::SeqCst), 1);
        server.abort();
    }
    #[tokio::test]
    async fn no_raw_connection_or_forward_proxy_access() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let t = fixture(&format!("http://{}", listener.local_addr().unwrap()));
        for path in [
            "/expose/connections",
            "/expose/connections/id/input",
            "/api/herd",
            "/api/internal/exposures",
            "/share",
        ] {
            assert_eq!(
                dispatch(&t, &message("POST", path, b"", None))
                    .await
                    .status(),
                403
            );
        }
        assert_eq!(
            dispatch(
                &t,
                &message("POST", "/expose/websockets/id/input", b"raw", None)
            )
            .await
            .status(),
            404
        );
        for (method, path) in [("CONNECT", "localhost:22"), ("GET", "http://evil.example/")] {
            assert_eq!(
                dispatch(&t, &message(method, path, b"", Some(ID)))
                    .await
                    .status(),
                400
            );
        }
        assert_eq!(
            dispatch(
                &t,
                &message("POST", "/", &vec![0; MAX_HTTP_BODY + 1], Some(ID))
            )
            .await
            .status(),
            413
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
    }
    #[tokio::test]
    async fn cancellation_is_scoped_and_aborts_streaming_response() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let t = fixture(&origin);
        let other = fixture(&origin);
        let app = Router::new().fallback(|| async {
            Body::from_stream(futures_util::stream::pending::<std::io::Result<Bytes>>())
        });
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let response = dispatch(&t, &message("GET", "/events", b"", Some(ID))).await;
        assert_eq!(response.status(), 200);
        let cancel = message("DELETE", &format!("/expose/requests/{ID}"), b"", None);
        dispatch(&other, &cancel).await;
        assert!(!*t.state.lock().unwrap().active[ID].borrow());
        dispatch(&t, &cancel).await;
        assert!(response.into_body().collect().await.is_err());
        assert!(t.state.lock().unwrap().active.is_empty());
        assert_eq!(
            dispatch(&t, &message("GET", "/", b"", Some(ID)))
                .await
                .status(),
            409
        );
        server.abort();
    }
    #[tokio::test]
    async fn early_cancel_and_expiry_do_not_open_upstream() {
        let t = fixture("http://127.0.0.1:1");
        dispatch(
            &t,
            &message("DELETE", &format!("/expose/requests/{ID}"), b"", None),
        )
        .await;
        assert_eq!(
            dispatch(&t, &message("POST", "/", b"change", Some(ID)))
                .await
                .status(),
            409
        );
        t.identity.revoked.store(true, Ordering::SeqCst);
        assert_eq!(
            dispatch(
                &t,
                &message(
                    "POST",
                    "/",
                    b"change",
                    Some("1123456789abcdef0123456789abcdef")
                )
            )
            .await
            .status(),
            410
        );
    }
}
