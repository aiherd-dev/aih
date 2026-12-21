//! HTTP client for the CLI subcommands that read a running server.
//!
//! The server's default transport is a Unix socket, so `ureq` (our other HTTP
//! client, used for model downloads) can't reach it. hyper can, and it already
//! ships in the binary under axum. It also dechunks for us, which the judge
//! endpoint needs: that one streams SSE rather than returning a JSON body.

use crate::error::{AppError, Result};

pub const SECRET_HEADER: &str = "x-aih-secret";
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::Request;
use hyper_util::rt::TokioIo;
use serde::de::DeserializeOwned;

/// Where the server is listening.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Unix(String),
    /// A port, either direct (`--port`) or a relay. Carries the secret
    /// because a CLI has no cookie jar — the proxy stamps the header for
    /// browsers, and here we stamp it ourselves.
    Tcp {
        addr: String,
        tls: bool,
        secret: Option<String>,
    },
}

impl Target {
    /// `https://host` goes through a proxy, `http://host:port` is direct TCP,
    /// anything else is a Unix socket path. Mirrors how the mac app resolves
    /// its base (`Api.swift: resolveBase`).
    pub fn parse(url: &str) -> Target {
        if let Some(rest) = url.strip_prefix("https://") {
            Target::Tcp {
                addr: rest.trim_end_matches('/').to_string(),
                tls: true,
                secret: None,
            }
        } else if let Some(rest) = url.strip_prefix("http://") {
            Target::Tcp {
                addr: rest.trim_end_matches('/').to_string(),
                tls: false,
                secret: None,
            }
        } else if let Some(rest) = url.strip_prefix("http+unix://") {
            Target::Unix(rest.to_string())
        } else {
            Target::Unix(url.to_string())
        }
    }

    /// Attach the proxy secret. A no-op for the Unix socket, which is already
    /// authenticated by being reachable at all.
    pub fn with_secret(self, s: Option<String>) -> Target {
        match self {
            Target::Tcp { addr, tls, .. } => Target::Tcp {
                addr,
                tls,
                secret: s,
            },
            other => other,
        }
    }

    pub fn describe(&self) -> String {
        match self {
            Target::Unix(p) => p.clone(),
            Target::Tcp { addr, tls, .. } => {
                let scheme = if *tls { "https" } else { "http" };
                format!("{scheme}://{addr}")
            }
        }
    }

    fn secret(&self) -> Option<&str> {
        match self {
            Target::Tcp { secret, .. } => secret.as_deref(),
            Target::Unix(_) => None,
        }
    }

    /// What to send as `Host`. A relay routes on the cookie or the secret
    /// header, never on this, but TLS virtual hosts care.
    fn host(&self) -> &str {
        match self {
            Target::Tcp { addr, .. } => addr,
            Target::Unix(_) => "localhost",
        }
    }
}

/// A dead socket usually means no server, not a broken install — say which.
fn unreachable(t: &Target, e: impl std::fmt::Display) -> AppError {
    AppError::Client(format!(
        "can't reach the aiherd server at {}: {e}\n\
         Start one with `aih serve`, or open AIHerd.app (it starts its own).",
        t.describe()
    ))
}

/// Handshake over an already-connected stream, request `path`, return the body.
/// Generic over the transport so the Unix and TCP paths share everything after
/// `connect`.
async fn send<I>(io: I, t: &Target, method: &str, path: &str, body: Option<Bytes>) -> Result<Bytes>
where
    I: hyper::rt::Read + hyper::rt::Write + Send + Unpin + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|e| unreachable(t, e))?;
    let _driver = RelayDriver(tokio::spawn(conn));

    let mut req = Request::builder()
        .method(method)
        .uri(path)
        .header("Host", t.host());
    if let Some(secret) = t.secret() {
        req = req.header(SECRET_HEADER, secret);
    }
    if body.is_some() {
        req = req.header("Content-Type", "application/json");
    }
    let req = req
        .body(Full::new(body.unwrap_or_default()))
        .map_err(|e| AppError::HttpError(e.to_string()))?;
    let res = sender
        .send_request(req)
        .await
        .map_err(|e| unreachable(t, e))?;
    let status = res.status();
    let bytes = res
        .into_body()
        .collect()
        .await
        .map_err(|e| AppError::HttpError(e.to_string()))?
        .to_bytes();
    if !status.is_success() {
        // A relay answers 502 both when the herd is asleep and when the secret
        // matches no tunnel at all — it keeps no record of secrets it hasn't
        // seen, so it genuinely can't tell those apart. Say both.
        if status == 502 && t.secret().is_some() {
            return Err(AppError::Client(format!(
                "{} has no herd for this secret: either the Mac isn't running \
                 `aih serve --proxy`, or the secret is wrong.\n\
                 Check it with `aih join`.",
                t.describe()
            )));
        }
        if status == 401 {
            return Err(AppError::Client(format!(
                "{} rejected the secret. Pass --secret, set $AIHERD_SECRET, or \
                 run `aih join` to see the one this machine stored.",
                t.describe()
            )));
        }
        let msg = String::from_utf8_lossy(&bytes);
        return Err(AppError::HttpError(format!(
            "{path} returned {status}: {}",
            msg.trim()
        )));
    }
    Ok(bytes)
}

/// Send one request and hand back the response body.
async fn request_bytes(t: &Target, method: &str, path: &str, body: Option<Bytes>) -> Result<Bytes> {
    match t {
        Target::Unix(sock) => {
            let s = crate::local_transport::connect(sock)
                .await
                .map_err(|e| unreachable(t, e))?;
            send(TokioIo::new(s), t, method, path, body).await
        }
        Target::Tcp {
            addr, tls: false, ..
        } => {
            let s = tokio::net::TcpStream::connect(addr)
                .await
                .map_err(|e| unreachable(t, e))?;
            send(TokioIo::new(s), t, method, path, body).await
        }
        Target::Tcp {
            addr, tls: true, ..
        } => {
            let s = tls_connect(t, addr).await?;
            send(TokioIo::new(s), t, method, path, body).await
        }
    }
}

/// A connected, handshaken HTTP/1 sender. The concrete return type is what
/// lets the three transports share one `match` — the generic IO is gone by
/// the time it returns.
async fn sender(t: &Target) -> Result<hyper::client::conn::http1::SendRequest<Full<Bytes>>> {
    async fn up<I>(
        io: I,
        t: &Target,
    ) -> Result<hyper::client::conn::http1::SendRequest<Full<Bytes>>>
    where
        I: hyper::rt::Read + hyper::rt::Write + Send + Unpin + 'static,
    {
        let (tx, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|e| unreachable(t, e))?;
        tokio::spawn(conn);
        Ok(tx)
    }
    match t {
        Target::Unix(sock) => {
            let s = crate::local_transport::connect(sock)
                .await
                .map_err(|e| unreachable(t, e))?;
            up(TokioIo::new(s), t).await
        }
        Target::Tcp {
            addr, tls: false, ..
        } => {
            let s = tokio::net::TcpStream::connect(addr)
                .await
                .map_err(|e| unreachable(t, e))?;
            up(TokioIo::new(s), t).await
        }
        Target::Tcp {
            addr, tls: true, ..
        } => {
            let s = tls_connect(t, addr).await?;
            up(TokioIo::new(s), t).await
        }
    }
}

fn head(t: &Target, method: &str, path: &str, content_type: &str) -> hyper::http::request::Builder {
    let mut req = Request::builder()
        .method(method)
        .uri(path)
        .header("Host", t.host())
        .header("Content-Type", content_type);
    if let Some(secret) = t.secret() {
        req = req.header(SECRET_HEADER, secret);
    }
    req
}

/// A bounded recovery probe. Dropping this future cancels its request, including
/// on timeout or another probe winning; multiplexed HTTPS connections are reused.
pub(crate) async fn bounded_probe_request(
    t: &Target,
    method: &str,
    path: &str,
    body: Vec<u8>,
    limit: usize,
) -> Result<(u16, Vec<u8>)> {
    let mut exchange = relay_exchange(t, method, path, body).await?;
    let status = exchange.response.status().as_u16();
    let mut bytes = Vec::new();
    while let Some(frame) = exchange.response.body_mut().frame().await {
        let frame = frame.map_err(|e| AppError::HttpError(e.to_string()))?;
        if let Some(data) = frame.data_ref() {
            if bytes.len().saturating_add(data.len()) > limit {
                return Err(AppError::HttpError(
                    "probe response exceeds byte limit".into(),
                ));
            }
            bytes.extend_from_slice(data);
        }
    }
    Ok((status, bytes))
}

struct RelayDriver(tokio::task::JoinHandle<std::result::Result<(), hyper::Error>>);
impl Drop for RelayDriver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(crate) struct RelayExchange {
    pub response: hyper::Response<http_body_util::combinators::UnsyncBoxBody<Bytes, AppError>>,
    pub(super) _driver: Box<dyn Send>,
}

struct Http1Channel {
    tx: hyper::client::conn::http1::SendRequest<Full<Bytes>>,
    driver: RelayDriver,
}

impl Http1Channel {
    async fn connect<I>(io: I, t: &Target) -> Result<Self>
    where
        I: hyper::rt::Read + hyper::rt::Write + Send + Unpin + 'static,
    {
        let (tx, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|e| unreachable(t, e))?;
        Ok(Self {
            tx,
            driver: RelayDriver(tokio::spawn(conn)),
        })
    }

    async fn send(
        &mut self,
        t: &Target,
        method: &str,
        path: &str,
        content_type: &str,
        body: Vec<u8>,
    ) -> Result<hyper::Response<hyper::body::Incoming>> {
        let req = head(t, method, path, content_type)
            .body(Full::new(Bytes::from(body)))
            .map_err(|e| AppError::HttpError(e.to_string()))?;
        self.tx
            .send_request(req)
            .await
            .map_err(|e| unreachable(t, e))
    }

    async fn exchange(
        mut self,
        t: &Target,
        method: &str,
        path: &str,
        content_type: &str,
        body: Vec<u8>,
        progress: crate::relay_client::progress::Progress,
    ) -> Result<RelayExchange> {
        let response = self.send(t, method, path, content_type, body).await?;
        progress.touch();
        Ok(RelayExchange {
            response: response.map(|body| {
                body.map_err(|e| AppError::HttpError(e.to_string()))
                    .boxed_unsync()
            }),
            _driver: Box::new(self.driver),
        })
    }
}

async fn http1_exchange<I>(
    io: I,
    t: &Target,
    method: &str,
    path: &str,
    content_type: &str,
    body: Vec<u8>,
    progress: crate::relay_client::progress::Progress,
) -> Result<RelayExchange>
where
    I: hyper::rt::Read + hyper::rt::Write + Send + Unpin + 'static,
{
    Http1Channel::connect(io, t)
        .await?
        .exchange(t, method, path, content_type, body, progress)
        .await
}

/// Prove the peer on the same HTTP/1 connection that carries the private payload.
pub(crate) async fn private_exchange(
    swarm: &aih_swarm::bootstrap::Swarm,
    origin: &str,
    method: &str,
    path: &str,
    body: Vec<u8>,
    progress: crate::relay_client::progress::Progress,
) -> Result<RelayExchange> {
    private_exchange_with_bearer(swarm, origin, method, path, body, progress, None).await
}

pub(crate) async fn private_exchange_with_bearer(
    swarm: &aih_swarm::bootstrap::Swarm,
    origin: &str,
    method: &str,
    path: &str,
    body: Vec<u8>,
    progress: crate::relay_client::progress::Progress,
    bearer: Option<&str>,
) -> Result<RelayExchange> {
    use crate::relay_admission::{pinned_node, pinned_request, CHECK_BUDGET};
    use crate::relay_client::progress::ObservedIo;
    use aih_swarm::admission::{pinned::MAX_REPLY_BYTES, Role};

    if !swarm.pinned() {
        return Err(AppError::Client(
            "private relay requires a pinned profile".into(),
        ));
    }
    let origin = swarm.endpoint(origin).map_err(AppError::Client)?;
    let uri: hyper::Uri = origin
        .parse()
        .map_err(|e| AppError::Client(format!("invalid relay origin: {e}")))?;
    let host = uri
        .host()
        .ok_or_else(|| AppError::Client("missing relay host".into()))?
        .trim_matches(['[', ']']);
    let tls = uri.scheme_str() == Some("https");
    let port = uri.port_u16().unwrap_or(if tls { 443 } else { 80 });
    let t = Target::parse(&origin);
    let channel = tokio::time::timeout(CHECK_BUDGET, async {
        let tcp = crate::tailnet::connect_for(Some(swarm), host, port).await?;
        let mut channel = if tls {
            let stream = tls_on_socket(&t, host, tcp).await?;
            Http1Channel::connect(TokioIo::new(ObservedIo::new(stream, progress.clone())), &t)
                .await?
        } else {
            Http1Channel::connect(TokioIo::new(ObservedIo::new(tcp, progress.clone())), &t).await?
        };
        let request = pinned_request(swarm, &origin, Role::Relay);
        let encoded = serde_json::to_vec(&request).map_err(|e| AppError::Client(e.to_string()))?;
        let response = channel
            .send(&t, "POST", "/v3/pinned", "application/json", encoded)
            .await?;
        let status = response.status().as_u16();
        let bytes = http_body_util::Limited::new(response.into_body(), MAX_REPLY_BYTES)
            .collect()
            .await
            .map_err(|e| AppError::Client(format!("invalid relay proof body: {e}")))?
            .to_bytes();
        pinned_node(swarm, &request, status, &bytes).map_err(AppError::Client)?;
        Ok::<_, AppError>(channel)
    })
    .await
    .map_err(|_| AppError::Client("pinned relay proof deadline exceeded".into()))??;
    // The proof itself never carries the tunnel bearer.
    let t = t.with_secret(bearer.map(str::to_owned));
    channel
        .exchange(&t, method, path, "message/ohttp-req", body, progress)
        .await
}

/// Owns request setup and body consumption. Cancellation closes a plain-HTTP
/// socket or cancels one stream on the pooled HTTP/2 or HTTP/3 connection.
pub(crate) async fn relay_exchange(
    t: &Target,
    method: &str,
    path: &str,
    body: Vec<u8>,
) -> Result<RelayExchange> {
    match t {
        Target::Tcp {
            addr, tls: true, ..
        } => crate::relay_client::http::exchange(addr, method, path, body).await,
        _ => relay_exchange_progress(t, method, path, body, Default::default()).await,
    }
}

pub(crate) async fn relay_exchange_progress(
    t: &Target,
    method: &str,
    path: &str,
    body: Vec<u8>,
    progress: crate::relay_client::progress::Progress,
) -> Result<RelayExchange> {
    match t {
        Target::Tcp {
            addr, tls: true, ..
        } => crate::relay_client::http::exchange_progress(addr, method, path, body, progress).await,
        Target::Tcp {
            addr, tls: false, ..
        } => {
            let stream = tokio::net::TcpStream::connect(addr)
                .await
                .map_err(|e| unreachable(t, e))?;
            let stream = crate::relay_client::progress::ObservedIo::new(stream, progress.clone());
            http1_exchange(
                TokioIo::new(stream),
                t,
                method,
                path,
                "message/ohttp-req",
                body,
                progress,
            )
            .await
        }
        Target::Unix(_) => Err(AppError::HttpError(
            "relay probe requires a network origin".into(),
        )),
    }
}

/// One request with the status kept rather than turned into an error; the
/// SSH bridge reads 204/400/404 as protocol, not as failure.
pub async fn status_request(
    t: &Target,
    method: &str,
    path: &str,
    content_type: &str,
    body: Vec<u8>,
) -> Result<(u16, Vec<u8>)> {
    let mut tx = sender(t).await?;
    let req = head(t, method, path, content_type)
        .body(Full::new(Bytes::from(body)))
        .map_err(|e| AppError::HttpError(e.to_string()))?;
    let res = tx.send_request(req).await.map_err(|e| unreachable(t, e))?;
    let status = res.status().as_u16();
    let bytes = res
        .into_body()
        .collect()
        .await
        .map_err(|e| AppError::HttpError(e.to_string()))?
        .to_bytes();
    Ok((status, bytes.to_vec()))
}

/// A local exchange whose socket and response progress can be monitored by the
/// caller. The owned driver closes the connection when this future is canceled.
pub(crate) async fn status_request_progress(
    t: &Target,
    method: &str,
    path: &str,
    content_type: &str,
    body: Vec<u8>,
    progress: crate::relay_client::progress::Progress,
) -> Result<(u16, Vec<u8>)> {
    use crate::relay_client::progress::ObservedIo;

    let mut exchange = match t {
        Target::Unix(sock) => {
            let stream = crate::local_transport::connect(sock)
                .await
                .map_err(|e| unreachable(t, e))?;
            http1_exchange(
                TokioIo::new(ObservedIo::new(stream, progress.clone())),
                t,
                method,
                path,
                content_type,
                body,
                progress.clone(),
            )
            .await?
        }
        Target::Tcp {
            addr, tls: false, ..
        } => {
            let stream = tokio::net::TcpStream::connect(addr)
                .await
                .map_err(|e| unreachable(t, e))?;
            http1_exchange(
                TokioIo::new(ObservedIo::new(stream, progress.clone())),
                t,
                method,
                path,
                content_type,
                body,
                progress.clone(),
            )
            .await?
        }
        Target::Tcp { tls: true, .. } => {
            return Err(AppError::Client(
                "local transfer requires a local socket or plain HTTP".into(),
            ));
        }
    };
    let status = exchange.response.status().as_u16();
    let mut bytes = Vec::new();
    while let Some(frame) = exchange.response.body_mut().frame().await {
        let frame = frame?;
        if let Some(data) = frame.data_ref() {
            if !data.is_empty() {
                progress.touch();
                bytes.extend_from_slice(data);
            }
        }
    }
    Ok((status, bytes))
}

/// A chunked GET, one callback per body frame. The frames are the framing the
/// ssh packets rely on — the herd yields one encoded packet per chunk — so
/// this hands them over whole rather than concatenating them.
pub async fn stream_frames(
    t: &Target,
    path: &str,
    on_frame: &mut (dyn FnMut(Vec<u8>) + Send),
) -> Result<u16> {
    stream_frames_on_ready(t, path, on_frame, &mut || {}).await
}

pub async fn stream_frames_on_ready(
    t: &Target,
    path: &str,
    on_frame: &mut (dyn FnMut(Vec<u8>) + Send),
    on_ready: &mut (dyn FnMut() + Send),
) -> Result<u16> {
    let mut tx = sender(t).await?;
    let req = head(t, "GET", path, "application/octet-stream")
        .body(Full::new(Bytes::new()))
        .map_err(|e| AppError::HttpError(e.to_string()))?;
    let res = tx.send_request(req).await.map_err(|e| unreachable(t, e))?;
    let status = res.status().as_u16();
    if status == 200 {
        on_ready();
    }
    let mut body = res.into_body();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|e| AppError::HttpError(e.to_string()))?;
        if let Ok(data) = frame.into_data() {
            on_frame(data.to_vec());
        }
    }
    Ok(status)
}

pub use aih_swarm::tls::{config as tls_config, root_store};

/// `ureq` with those roots and nothing else set, standing in for the bare
/// `ureq::get`/`put`/`post` free functions, which carry the default config and
/// so cannot see the machine's own CAs.
pub fn agent() -> ureq::Agent {
    static AGENT: std::sync::OnceLock<ureq::Agent> = std::sync::OnceLock::new();
    AGENT
        .get_or_init(|| ureq::AgentBuilder::new().tls_config(tls_config()).build())
        .clone()
}

/// TLS to a relay. Same roots the tunnel uses, so a herd and its CLI trust the
/// same set.
async fn tls_connect(
    t: &Target,
    host: &str,
) -> Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    let (name, port) = tls_authority(host)?;
    let tcp = crate::tailnet::connect(&name, port)
        .await
        .map_err(|e| unreachable(t, e))?;
    tls_on_socket(t, &name, tcp).await
}

async fn tls_on_socket(
    t: &Target,
    host: &str,
    tcp: tokio::net::TcpStream,
) -> Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(root_store())
        .with_no_client_auth();
    let server_name = rustls::pki_types::ServerName::try_from(host.to_owned())
        .map_err(|e| AppError::Client(format!("bad host {host}: {e}")))?;
    tokio_rustls::TlsConnector::from(std::sync::Arc::new(config))
        .connect(server_name, tcp)
        .await
        .map_err(|e| unreachable(t, e))
}

pub(super) fn tls_authority(host: &str) -> Result<(String, u16)> {
    let authority: hyper::http::uri::Authority = host
        .parse()
        .map_err(|e| AppError::Client(format!("bad TLS authority {host}: {e}")))?;
    let invalid = || AppError::Client(format!("bad TLS authority {host}"));
    let rest = host.strip_prefix(authority.host()).ok_or_else(invalid)?;
    let port = if rest.is_empty() {
        443
    } else {
        rest.strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .ok_or_else(invalid)?
    };
    Ok((authority.host().trim_matches(['[', ']']).to_owned(), port))
}

/// Send one GET and hand back the response body.
async fn get_bytes(t: &Target, path: &str) -> Result<Bytes> {
    request_bytes(t, "GET", path, None).await
}

/// POST an empty body and deserialize the JSON response.
pub async fn post_json<T: DeserializeOwned>(t: &Target, path: &str) -> Result<T> {
    let bytes = request_bytes(t, "POST", path, None).await?;
    serde_json::from_slice(&bytes)
        .map_err(|e| AppError::HttpError(format!("{path}: bad JSON: {e}")))
}

/// GET a plain-text endpoint (e.g. the stitched history doc).
pub async fn get_text(t: &Target, path: &str) -> Result<String> {
    let bytes = get_bytes(t, path).await?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// POST a JSON body and deserialize the JSON response.
pub async fn post_json_value<T: DeserializeOwned>(
    t: &Target,
    path: &str,
    body: &serde_json::Value,
) -> Result<T> {
    let bytes = request_bytes(t, "POST", path, Some(Bytes::from(body.to_string()))).await?;
    serde_json::from_slice(&bytes)
        .map_err(|e| AppError::HttpError(format!("{path}: bad JSON: {e}")))
}

/// POST a JSON body to a route that answers with no body (204).
pub async fn post_json_no_body(t: &Target, path: &str, body: &serde_json::Value) -> Result<()> {
    request_bytes(t, "POST", path, Some(Bytes::from(body.to_string())))
        .await
        .map(|_| ())
}

/// GET a JSON endpoint and deserialize it.
pub async fn get_json<T: DeserializeOwned>(t: &Target, path: &str) -> Result<T> {
    let bytes = get_bytes(t, path).await?;
    // An unknown path falls through to the SPA's index.html rather than 404ing,
    // so HTML here means the server predates this endpoint — a stale `aih serve`
    // still holding the socket. Say that instead of "expected value at line 1".
    if bytes.starts_with(b"<") {
        return Err(AppError::Client(format!(
            "the server at {} served HTML for {path} — it's an older build that \
             doesn't have this endpoint.\nRestart the herd at this address with the updated \
             executable (or reopen its AIHerd.app).",
            t.describe()
        )));
    }
    serde_json::from_slice(&bytes)
        .map_err(|e| AppError::HttpError(format!("{path}: bad JSON: {e}")))
}

/// GET an SSE endpoint, calling `on_event(event, data)` per frame. Return
/// `false` from the callback to stop reading.
///
/// Collects the whole body before parsing rather than streaming it: these
/// endpoints finish on their own (the judge ends with a `done` event), and a
/// one-shot CLI has nothing to do with the intermediate frames beyond printing
/// them. Keeps the dechunking to hyper and the parsing to six lines.
pub async fn get_sse(
    t: &Target,
    path: &str,
    mut on_event: impl FnMut(&str, &str) -> bool,
) -> Result<()> {
    let bytes = get_bytes(t, path).await?;
    let mut decoder = SseDecoder::default();
    if decoder.push(&bytes, &mut on_event)? {
        decoder.finish()?;
    }
    Ok(())
}

/// GET an SSE endpoint, delivering frames as they arrive — unlike [`get_sse`],
/// which buffers the whole body first. Required for streams that pause on
/// user input (the agent's confirm flow would deadlock the buffered variant).
/// Return `false` from the callback to stop reading.
pub async fn get_sse_stream(
    t: &Target,
    path: &str,
    on_event: &mut (dyn FnMut(&str, &str) -> bool + Send),
) -> Result<()> {
    match t {
        Target::Unix(sock) => {
            let s = crate::local_transport::connect(sock)
                .await
                .map_err(|e| unreachable(t, e))?;
            stream_sse(TokioIo::new(s), t, path, on_event).await
        }
        Target::Tcp {
            addr, tls: false, ..
        } => {
            let s = tokio::net::TcpStream::connect(addr)
                .await
                .map_err(|e| unreachable(t, e))?;
            stream_sse(TokioIo::new(s), t, path, on_event).await
        }
        Target::Tcp {
            addr, tls: true, ..
        } => {
            let s = tls_connect(t, addr).await?;
            stream_sse(TokioIo::new(s), t, path, on_event).await
        }
    }
}

async fn stream_sse<I>(
    io: I,
    t: &Target,
    path: &str,
    on_event: &mut (dyn FnMut(&str, &str) -> bool + Send),
) -> Result<()>
where
    I: hyper::rt::Read + hyper::rt::Write + Send + Unpin + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|e| unreachable(t, e))?;
    tokio::spawn(conn);

    let mut req = Request::builder()
        .method("GET")
        .uri(path)
        .header("Host", t.host());
    if let Some(secret) = t.secret() {
        req = req.header(SECRET_HEADER, secret);
    }
    let req = req
        .body(Full::new(Bytes::new()))
        .map_err(|e| AppError::HttpError(e.to_string()))?;
    let res = sender
        .send_request(req)
        .await
        .map_err(|e| unreachable(t, e))?;
    if !res.status().is_success() {
        return Err(AppError::HttpError(format!(
            "{path} returned {}",
            res.status()
        )));
    }
    let mut body = res.into_body();
    let mut decoder = SseDecoder::default();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|e| AppError::HttpError(e.to_string()))?;
        let Ok(data) = frame.into_data() else {
            continue;
        };
        if !decoder.push(&data, on_event)? {
            return Ok(());
        }
    }
    decoder.finish()
}

/// Keep bytes until a complete line arrives: an HTTP body frame may end in
/// the middle of a UTF-8 code point or a CRLF. SSE accepts LF, CRLF and CR.
pub(crate) struct SseDecoder {
    line: Vec<u8>,
    block: String,
    after_cr: bool,
    event_bytes: usize,
    max_event_bytes: usize,
}

impl Default for SseDecoder {
    fn default() -> Self {
        Self {
            line: Vec::new(),
            block: String::new(),
            after_cr: false,
            event_bytes: 0,
            max_event_bytes: 8 * 1024 * 1024,
        }
    }
}

impl SseDecoder {
    pub(crate) fn push(
        &mut self,
        bytes: &[u8],
        on_event: &mut dyn FnMut(&str, &str) -> bool,
    ) -> Result<bool> {
        for &byte in bytes {
            if self.after_cr && byte == b'\n' {
                self.after_cr = false;
                continue;
            }
            // Bound unfinished lines as well as completed blocks. CRLF counts
            // as one line ending, matching the normalized buffered contents.
            if self.event_bytes == self.max_event_bytes {
                return Err(AppError::HttpError(format!(
                    "SSE event exceeds {} bytes",
                    self.max_event_bytes
                )));
            }
            self.event_bytes += 1;
            self.after_cr = byte == b'\r';
            if byte != b'\n' && byte != b'\r' {
                self.line.push(byte);
                continue;
            }
            if self.line.is_empty() {
                self.event_bytes = 0;
                let block = std::mem::take(&mut self.block);
                if let Some((event, data)) = sse_block(&block) {
                    if !on_event(&event, &data) {
                        return Ok(false);
                    }
                }
            } else {
                let line = std::str::from_utf8(&self.line)
                    .map_err(|e| AppError::HttpError(format!("invalid SSE UTF-8: {e}")))?;
                self.block.push_str(line);
                self.block.push('\n');
                self.line.clear();
            }
        }
        Ok(true)
    }

    fn finish(self) -> Result<()> {
        if !self.line.is_empty() || !self.block.is_empty() {
            return Err(AppError::HttpError(
                "SSE stream ended inside a frame".into(),
            ));
        }
        Ok(())
    }
}

fn sse_block(head: &str) -> Option<(String, String)> {
    let mut event = None;
    let mut data = None::<String>;
    for line in head.lines() {
        if let Some(v) = line.strip_prefix("event:") {
            event = Some(v.strip_prefix(' ').unwrap_or(v));
        } else if let Some(v) = line.strip_prefix("data:") {
            match &mut data {
                Some(d) => {
                    d.push('\n');
                    d.push_str(v.strip_prefix(' ').unwrap_or(v));
                }
                None => data = Some(v.strip_prefix(' ').unwrap_or(v).to_string()),
            }
        }
    }
    if event.is_none() && data.is_none() {
        return None;
    }
    Some((
        event.unwrap_or("message").to_string(),
        data.unwrap_or_default(),
    ))
}

/// Percent-encode a query value. Only the handful of characters that actually
/// break a query string — the queries here are human search terms.
pub fn encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Lines of `screen` containing `query`, trimmed and whitespace-collapsed,
/// capped at `cap` with the overflow count second. Same rule as the dashboard's
/// `matchLines` (frontend/src/features/process-list/search.ts), so the CLI and
/// the UI agree on what counts as a hit.
pub fn match_lines(screen: &str, query: &str, cap: usize) -> (Vec<String>, usize) {
    let q = query.to_lowercase();
    let all: Vec<String> = screen
        .lines()
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|l| !l.is_empty() && l.to_lowercase().contains(&q))
        .collect();
    let extra = all.len().saturating_sub(cap);
    (all.into_iter().take(cap).collect(), extra)
}

/// "3h ago" for an epoch-ms timestamp. Cheaper than pulling in a date library
/// for output nobody parses — `--json` carries the raw `at` for that.
pub fn ago(at_ms: i64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(at_ms);
    let secs = ((now - at_ms) / 1000).max(0);
    match secs {
        s if s < 60 => format!("{s}s ago"),
        s if s < 3600 => format!("{}m ago", s / 60),
        s if s < 86_400 => format!("{}h ago", s / 3600),
        s => format!("{}d ago", s / 86_400),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn private_payload_requires_valid_proof_on_its_own_connection() {
        use aih_swarm::{admission, bootstrap::Swarm};
        use ed25519_dalek::SigningKey;
        use std::sync::{Arc, Mutex};
        use tokio::net::TcpListener;

        for valid in [false, true] {
            let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let origin = format!("http://{}", listener.local_addr().unwrap());
            let key = SigningKey::from_bytes(&[7; 32]);
            let swarm = Swarm::from_bytes(
                &serde_json::to_vec(&serde_json::json!({
                    "version":3, "name":"test", "local_only":true, "bootstrap":[origin],
                    "auth":"tailnet", "relay_keys":[admission::hex(key.verifying_key().as_bytes())]
                }))
                .unwrap(),
            )
            .unwrap();
            let seen = Arc::new(Mutex::new(Vec::new()));
            let requests = seen.clone();
            let profile = swarm.clone();
            let server = tokio::spawn(async move {
                // Accept exactly one connection. Both requests must arrive on it.
                let (tcp, _) = listener.accept().await.unwrap();
                let handler =
                    hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                        let profile = profile.clone();
                        let key = key.clone();
                        let requests = requests.clone();
                        async move {
                            let path = req.uri().path().to_owned();
                            assert_eq!(
                                req.headers()
                                    .get(SECRET_HEADER)
                                    .map(|h| h.to_str().unwrap()),
                                (path == "/payload").then_some("test bearer")
                            );
                            requests.lock().unwrap().push(path.clone());
                            let bytes = req.into_body().collect().await.unwrap().to_bytes();
                            let body = if path == "/v3/pinned" {
                                let challenge = serde_json::from_slice(&bytes).unwrap();
                                let mut proof =
                                    admission::pinned::sign(&key, &challenge, &profile).unwrap();
                                if !valid {
                                    proof.proof = "00".repeat(64);
                                }
                                serde_json::to_vec(&proof).unwrap()
                            } else {
                                assert_eq!(bytes.as_ref(), b"private payload");
                                b"received".to_vec()
                            };
                            Ok::<_, std::convert::Infallible>(hyper::Response::new(Full::new(
                                Bytes::from(body),
                            )))
                        }
                    });
                hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), handler)
                    .await
                    .unwrap();
            });
            let exchange = private_exchange_with_bearer(
                &swarm,
                &origin,
                "POST",
                "/payload",
                b"private payload".to_vec(),
                Default::default(),
                Some("test bearer"),
            )
            .await;
            if valid {
                let result = exchange.unwrap();
                assert_eq!(
                    result
                        .response
                        .into_body()
                        .collect()
                        .await
                        .unwrap()
                        .to_bytes()
                        .as_ref(),
                    b"received"
                );
                assert_eq!(*seen.lock().unwrap(), ["/v3/pinned", "/payload"]);
            } else {
                assert!(exchange.is_err());
                assert_eq!(*seen.lock().unwrap(), ["/v3/pinned"]);
            }
            tokio::time::timeout(std::time::Duration::from_secs(2), server)
                .await
                .unwrap()
                .unwrap();
        }
    }

    #[test]
    fn streamed_sse_preserves_utf8_and_line_endings_at_every_byte_boundary() {
        for newline in ["\n", "\r\n", "\r"] {
            let input = format!(
                ": keepalive{newline}{newline}event: answer{newline}data:  café 🐑  {newline}data: next{newline}{newline}event: done{newline}{newline}"
            );
            for chunk_size in 1..=input.len() {
                let mut got = Vec::new();
                let mut decoder = SseDecoder::default();
                for chunk in input.as_bytes().chunks(chunk_size) {
                    assert!(decoder
                        .push(chunk, &mut |event, data| {
                            got.push((event.to_string(), data.to_string()));
                            true
                        })
                        .unwrap());
                }
                decoder.finish().unwrap();
                assert_eq!(
                    got,
                    vec![
                        ("answer".into(), " café 🐑  \nnext".into()),
                        ("done".into(), "".into())
                    ]
                );
            }
        }
    }

    #[test]
    fn streamed_sse_rejects_malformed_or_truncated_frames_and_stops_on_request() {
        for input in [
            b"event: answer\ndata: x".as_slice(),
            b"event: answer\ndata: x\n",
        ] {
            let mut decoder = SseDecoder::default();
            decoder
                .push(input, &mut |_, _| panic!("incomplete frame"))
                .unwrap();
            assert!(decoder.finish().is_err());
        }
        let mut decoder = SseDecoder::default();
        assert!(decoder.push(b"data: \xff\n\n", &mut |_, _| true).is_err());
        let mut decoder = SseDecoder::default();
        assert!(!decoder
            .push(b"event: done\n\ndata: \xff\n\n", &mut |_, _| false)
            .unwrap());
    }

    #[test]
    fn streamed_sse_bounds_unfinished_lines_and_resets_budget_per_event() {
        let frame = b"data:1234567890\n\n";
        let mut decoder = SseDecoder {
            max_event_bytes: frame.len(),
            ..Default::default()
        };
        let mut events = 0;
        for _ in 0..2 {
            assert!(decoder
                .push(frame, &mut |_, _| {
                    events += 1;
                    true
                })
                .unwrap());
        }
        decoder.finish().unwrap();
        assert_eq!(events, 2);
        let mut decoder = SseDecoder {
            max_event_bytes: frame.len(),
            ..Default::default()
        };
        assert!(decoder
            .push(&vec![b'x'; frame.len()], &mut |_, _| true)
            .unwrap());
        assert!(decoder.push(b"x", &mut |_, _| true).is_err());
        let mut decoder = SseDecoder {
            max_event_bytes: frame.len() - 1,
            ..Default::default()
        };
        assert!(decoder.push(frame, &mut |_, _| true).is_err());
    }

    #[test]
    fn sse_blocks_deliver_empty_data_and_skip_comments() {
        let got: Vec<_> = [
            "event: a\ndata: x\n\n",
            "event: cleared\n\n",
            ": keepalive\n\n",
            "id: 5\n\n",
            "event: b\ndata: y\n\n",
            "event: c\ndata: x\ndata: y\n\n",
        ]
        .iter()
        .filter_map(|b| sse_block(b))
        .collect();
        let want: Vec<(String, String)> = [("a", "x"), ("cleared", ""), ("b", "y"), ("c", "x\ny")]
            .iter()
            .map(|(e, d)| (e.to_string(), d.to_string()))
            .collect();
        assert_eq!(got, want);
    }

    #[test]
    fn tls_authority_preserves_ipv6_and_rejects_invalid_explicit_ports() {
        for (input, host, port) in [
            ("relay.example", "relay.example", 443),
            ("relay.example:8443", "relay.example", 8443),
            ("[::1]", "::1", 443),
            ("[::1]:8443", "::1", 8443),
        ] {
            assert_eq!(tls_authority(input).unwrap(), (host.into(), port));
        }
        for input in [
            "relay.example:bad",
            "relay.example:99999",
            "user@relay.example",
        ] {
            assert!(tls_authority(input).is_err());
        }
    }

    #[test]
    fn matches_lines_like_the_ui() {
        let screen = "  Hello   WORLD  \n\nnothing\nworld again\nWorld three\n";
        let (lines, extra) = match_lines(screen, "world", 8);
        assert_eq!(lines, vec!["Hello WORLD", "world again", "World three"]);
        assert_eq!(extra, 0, "under the cap, nothing overflows");

        // Cap applies and the remainder is counted, not dropped silently.
        let (lines, extra) = match_lines(screen, "world", 2);
        assert_eq!(lines.len(), 2);
        assert_eq!(extra, 1);
    }

    fn tcp(addr: &str, tls: bool) -> Target {
        Target::Tcp {
            addr: addr.into(),
            tls,
            secret: None,
        }
    }

    #[test]
    fn parses_url_into_target() {
        assert_eq!(
            Target::parse("http://localhost:8080"),
            tcp("localhost:8080", false)
        );
        // Trailing slash would otherwise end up in the authority.
        assert_eq!(
            Target::parse("http://127.0.0.1:9/"),
            tcp("127.0.0.1:9", false)
        );
        assert_eq!(
            Target::parse("https://proxy.example"),
            tcp("proxy.example", true)
        );
        assert_eq!(
            Target::parse("/tmp/aiherd.sock"),
            Target::Unix("/tmp/aiherd.sock".into())
        );
        assert_eq!(
            Target::parse("http+unix:///tmp/a.sock"),
            Target::Unix("/tmp/a.sock".into())
        );
    }

    #[test]
    fn secret_rides_along_with_ports_but_not_the_socket() {
        let t = Target::parse("https://proxy.example").with_secret(Some("s3cret".into()));
        assert_eq!(t.secret(), Some("s3cret"));
        assert_eq!(t.describe(), "https://proxy.example");
        // Also over plain http, so a relay behind someone else's TLS works.
        let t = Target::parse("http://127.0.0.1:8787").with_secret(Some("s3cret".into()));
        assert_eq!(t.secret(), Some("s3cret"));

        // A Unix socket is authenticated by filesystem permissions; attaching
        // a secret to it would be meaningless, not merely unused.
        let t = Target::parse("/tmp/a.sock").with_secret(Some("s3cret".into()));
        assert_eq!(t.secret(), None);
    }

    #[test]
    fn encodes_query_values() {
        assert_eq!(encode("trust prompt"), "trust+prompt");
        assert_eq!(encode("a&b=c"), "a%26b%3Dc");
        assert_eq!(encode("ttys017"), "ttys017");
    }
}
