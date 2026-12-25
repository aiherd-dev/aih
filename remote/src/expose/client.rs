use super::*;
use crate::{
    error::{AppError, Result},
    relay_client::{Dial, StreamRequest},
};
use hyper::{body::Incoming, Request};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
fn err(s: impl Into<String>) -> AppError {
    AppError::Client(s.into())
}

pub const WEB_BASE: &str = "https://expose.aiherd.dev/";
pub const LEGACY_WEB_BASE: &str = "https://web.aiherd.dev/expose/";

/// Both spellings carry exactly the same authority. Keep the ID and credentials
/// in the fragment so even the static web host never receives them.
pub fn browser_url(link: &str) -> Result<String> {
    let (id, fields) = link
        .strip_prefix("aih+expose://")
        .and_then(|s| s.split_once('#'))
        .ok_or_else(|| err("invalid exposure link"))?;
    Ok(format!("{WEB_BASE}#i={id}&{fields}"))
}

#[test]
fn browser_link_round_trip() {
    let native = format!(
        "aih+expose://{}#v=1&k={}&p=https://relay.example",
        "1".repeat(32),
        "A".repeat(43)
    );
    let web = browser_url(&native).unwrap();
    assert_eq!(web.split_once('#').unwrap().0, WEB_BASE);
    assert!(web.starts_with("https://expose.aiherd.dev/#i="));
    assert!(CapabilityClient::parse(&web).is_ok());
    assert!(CapabilityClient::parse(&web.replace(WEB_BASE, LEGACY_WEB_BASE)).is_ok());
    assert!(
        CapabilityClient::parse(&web.replace(WEB_BASE, "https://expose.aiherd.dev.example/"))
            .is_err()
    );
    assert!(CapabilityClient::parse(&web.replace(WEB_BASE, "https://web.aiherd.dev/")).is_err());
    assert!(CapabilityClient::parse(&format!("{web}&i={}", "2".repeat(32))).is_err());
}

/// Capability credentials never enter the paired-device credential store.
pub struct CapabilityClient {
    dial: Arc<Dial>,
    bridges: Mutex<tokio::task::JoinSet<()>>,
    cleanup: Mutex<tokio::task::JoinSet<()>>,
}
struct Lease {
    client: Arc<CapabilityClient>,
    id: String,
    cancel: Option<tokio::sync::oneshot::Sender<()>>,
}
impl Drop for Lease {
    fn drop(&mut self) {
        // An authenticated, fully consumed HTTP response already released
        // the upstream exchange. Cancel only interrupted responses and bridges.
        if self.cancel.take().is_none() {
            return;
        }
        let mut cleanup = self.client.cleanup.lock().unwrap();
        while cleanup.try_join_next().is_some() {}
        if cleanup.len() >= 32 {
            tracing::warn!("exposure cancellation queue full");
            return;
        }
        let client = self.client.clone();
        let id = self.id.clone();
        cleanup.spawn(async move {
            let _ = client
                .request("DELETE", &format!("/expose/requests/{id}"), None, vec![])
                .await;
        });
    }
}
impl CapabilityClient {
    pub fn parse(link: &str) -> Result<Self> {
        Ok(Self {
            dial: Arc::new(Dial::from_capability_link(link, CapabilityKind::Expose)?),
            bridges: Default::default(),
            cleanup: Default::default(),
        })
    }
    async fn request(
        &self,
        method: &str,
        path: &str,
        seq: Option<u64>,
        body: Vec<u8>,
    ) -> Result<Vec<u8>> {
        let sequence = seq.map(|s| s.to_string());
        let headers: Vec<_> = sequence
            .as_deref()
            .map(|s| ("aih-expose-seq", s))
            .into_iter()
            .collect();
        for attempt in 0..3 {
            let spec = StreamRequest {
                method,
                path,
                headers: &headers,
                body: &body,
            };
            match self.dial.capability_request(spec).await {
                Ok((status, b)) if status < 300 => return Ok(b),
                Ok((status, _)) => return Err(err(format!("expose returned HTTP {status}"))),
                Err(e) if attempt == 2 => return Err(e),
                Err(_) => {}
            }
        }
        unreachable!()
    }
    async fn shutdown(&self, tasks: &mut tokio::task::JoinSet<()>) {
        tasks.shutdown().await;
        let mut bridges = std::mem::take(&mut *self.bridges.lock().unwrap());
        bridges.shutdown().await;
        let mut cleanup = std::mem::take(&mut *self.cleanup.lock().unwrap());
        let _ = tokio::time::timeout(Duration::from_secs(3), async {
            while cleanup.join_next().await.is_some() {}
        })
        .await;
        cleanup.shutdown().await;
    }
    async fn websocket_bridge(
        self: Arc<Self>,
        mut io: TokioIo<hyper::upgrade::Upgraded>,
        sid: String,
    ) -> Result<()> {
        let path = format!("/expose/websockets/{sid}");
        let (mut read, mut write) = tokio::io::split(&mut io);
        let upload = async {
            let mut seq = 0;
            loop {
                let mut buf = vec![0; CHUNK];
                let n = read.read(&mut buf).await?;
                buf.truncate(n);
                self.request(
                    "POST",
                    &format!("{path}/{}", if n == 0 { "fin" } else { "input" }),
                    Some(seq),
                    buf,
                )
                .await?;
                if n == 0 {
                    return Ok::<_, AppError>(());
                }
                seq += 1;
            }
        };
        // The blocking consumer gives the native decoder bounded backpressure.
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(2);
        let dial = self.dial.clone();
        let output = format!("{path}/output");
        let mut stream = tokio::task::JoinSet::new();
        stream.spawn(async move {
            dial.stream_remote_checked(
                &output,
                &mut |status, _| {
                    if status == 200 {
                        Ok(())
                    } else {
                        Err(err(format!("output returned HTTP {status}")))
                    }
                },
                &mut |b| {
                    tokio::task::block_in_place(|| tx.blocking_send(b))
                        .map_err(|_| err("local connection closed"))
                },
            )
            .await
        });
        let download = async {
            while let Some(b) = rx.recv().await {
                write.write_all(&b).await?;
            }
            let result = stream
                .join_next()
                .await
                .unwrap()
                .map_err(|e| err(e.to_string()))??;
            if result != 200 {
                return Err(err("output failed"));
            }
            write.shutdown().await?;
            Ok::<_, AppError>(())
        };
        let result = tokio::try_join!(upload, download).map(|_| ());
        drop(rx); // Wake the decoder on local failure.
        result
    }
    async fn exchange(
        self: &Arc<Self>,
        method: String,
        path: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
        id: String,
    ) -> Result<(
        u16,
        Vec<(String, String)>,
        tokio::sync::mpsc::Receiver<std::io::Result<Bytes>>,
        Lease,
    )> {
        let (head_tx, head_rx) = tokio::sync::oneshot::channel();
        let (tx, rx) = tokio::sync::mpsc::channel(2);
        let (cancel, cancelled) = tokio::sync::oneshot::channel();
        let lease = Lease {
            client: self.clone(),
            id,
            cancel: Some(cancel),
        };
        let dial = self.dial.clone();
        tokio::spawn(async move {
            let headers: Vec<_> = headers
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            let mut head_tx = Some(head_tx);
            let mut on_head = |status, headers: &[(String, String)]| {
                if let Some(tx) = head_tx.take() {
                    tx.send((status, headers.to_vec()))
                        .map_err(|_| err("local client disconnected"))?;
                }
                Ok(())
            };
            let mut on_frame = |bytes| {
                tokio::task::block_in_place(|| tx.blocking_send(Ok(Bytes::from(bytes))))
                    .map_err(|_| err("local response closed"))
            };
            let result = tokio::select! {
                _ = cancelled => return,
                result = dial.stream_request_checked(
                    StreamRequest {method:&method,path:&path,headers:&headers,body:&body},
                    &mut on_head, &mut on_frame,
                ) => result,
            };
            if let Err(error) = result {
                let _ = tx.send(Err(std::io::Error::other(error.to_string()))).await;
            }
        });
        let (status, headers) = head_rx
            .await
            .map_err(|_| err("HTTP exchange failed before response headers; not replayed"))?;
        Ok((status, headers, rx, lease))
    }
}

async fn read_upload(mut body: Body) -> std::result::Result<Vec<u8>, StatusCode> {
    let end = tokio::time::Instant::now() + Duration::from_secs(120);
    let mut bytes = Vec::new();
    loop {
        let idle = tokio::time::Instant::now() + Duration::from_secs(15);
        let frame = tokio::time::timeout_at(idle.min(end), body.frame())
            .await
            .map_err(|_| StatusCode::REQUEST_TIMEOUT)?;
        let Some(frame) = frame else { return Ok(bytes) };
        let frame = frame.map_err(|_| StatusCode::BAD_REQUEST)?;
        if let Ok(data) = frame.into_data() {
            if data.len() > MAX_HTTP_BODY - bytes.len() {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            bytes.extend_from_slice(&data);
        }
    }
}

#[cfg(test)]
#[tokio::test(start_paused = true)]
async fn unfinished_upload_has_an_idle_deadline() {
    let idle = futures_util::stream::pending::<std::io::Result<Bytes>>();
    assert_eq!(
        read_upload(Body::from_stream(idle)).await,
        Err(StatusCode::REQUEST_TIMEOUT)
    );
    assert_eq!(read_upload(Body::from("abc")).await.unwrap(), b"abc");
}

async fn forward(
    client: Arc<CapabilityClient>,
    slots: Arc<Semaphore>,
    mut request: Request<Incoming>,
) -> Response<Body> {
    let Ok(permit) = slots.try_acquire_owned() else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    if request.method() == hyper::Method::CONNECT
        || request.uri().scheme().is_some()
        || request.uri().authority().is_some()
        || !request.uri().path().starts_with('/')
    {
        return error(
            StatusCode::BAD_REQUEST,
            "only origin-form HTTP requests are supported",
        );
    }
    if request.headers().len() > 120
        || request
            .headers()
            .iter()
            .map(|(k, v)| k.as_str().len() + v.as_bytes().len())
            .sum::<usize>()
            > MAX_HTTP_HEADERS
    {
        return StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE.into_response();
    }
    let websocket = websocket_request(request.method(), request.headers());
    let local_upgrade = websocket.then(|| hyper::upgrade::on(&mut request));
    let method = request.method().to_string();
    let path = request
        .uri()
        .path_and_query()
        .map_or("/", |p| p.as_str())
        .to_string();
    // Transport headers belong to the connector. The herd independently strips
    // them and applies Host, hop-by-hop and destination policy.
    strip_transport(request.headers_mut());
    let mut headers = Vec::new();
    for (name, value) in request.headers() {
        let Ok(value) = std::str::from_utf8(value.as_bytes()) else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        headers.push((name.to_string(), value.to_owned()));
    }
    let body = match read_upload(Body::new(request.into_body())).await {
        Ok(bytes) => bytes,
        Err(status) => return status.into_response(),
    };
    let id = hex(&rand_bytes::<16>());
    headers.push((HTTP_MARKER.into(), "1".into()));
    headers.push((REQUEST_ID.into(), id.clone()));
    let (status, headers, mut rx, lease) = match client
        .exchange(method, path, headers, body, id.clone())
        .await
    {
        Ok(r) => r,
        Err(_) => {
            return error(
                StatusCode::BAD_GATEWAY,
                "HTTP exchange failed; request was not replayed",
            )
        }
    };
    let mut response = Response::builder()
        .status(status)
        .body(Body::empty())
        .unwrap();
    for (name, value) in headers {
        let (Ok(name), Ok(value)) = (
            hyper::header::HeaderName::from_bytes(name.as_bytes()),
            hyper::header::HeaderValue::from_str(&value),
        ) else {
            return StatusCode::BAD_GATEWAY.into_response();
        };
        response.headers_mut().append(name, value);
    }
    let upgraded = response
        .headers()
        .get("aih-expose-upgrade")
        .is_some_and(|v| v.as_bytes() == id.as_bytes());
    strip_transport(response.headers_mut());
    strip_hop(response.headers_mut(), upgraded);
    if upgraded {
        let Some(local_upgrade) = local_upgrade else {
            return StatusCode::BAD_GATEWAY.into_response();
        };
        // Authenticate completion of the handshake response before exposing 101.
        while let Some(frame) = rx.recv().await {
            if frame.is_err() {
                return StatusCode::BAD_GATEWAY.into_response();
            }
        }
        *response.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
        response.headers_mut().remove("content-length");
        let mut bridges = client.bridges.lock().unwrap();
        while bridges.try_join_next().is_some() {}
        let client = client.clone();
        bridges.spawn(async move {
            let (_lease, _permit) = (lease, permit);
            if let Ok(io) = local_upgrade.await {
                let _ = client.websocket_bridge(TokioIo::new(io), id).await;
            }
        });
        return response;
    }
    *response.body_mut() = Body::from_stream(async_stream::stream! {
        let (mut lease, _permit) = (lease, permit);
        while let Some(frame) = rx.recv().await { yield frame; }
        lease.cancel.take();
    });
    response
}
pub async fn connect(link: &str, listen: &str) -> Result<()> {
    let address: SocketAddr = if let Ok(port) = listen.parse::<u16>() {
        SocketAddr::from(([127, 0, 0, 1], port))
    } else {
        listen
            .parse()
            .map_err(|_| err("listen must be a port or explicit IP:port"))?
    };
    let client = Arc::new(CapabilityClient::parse(link)?);
    let metadata = client.request("GET", "/expose", None, vec![]).await?;
    let value: serde_json::Value =
        serde_json::from_slice(&metadata).map_err(|e| err(e.to_string()))?;
    if value["version"] != 1 {
        return Err(err(
            "this connector requires HTTP exposure protocol v1; update the publishing herd",
        ));
    }
    let listener = tokio::net::TcpListener::bind(address).await?;
    crate::cli_eprintln!("Expose listening at http://{}", listener.local_addr()?)?;
    let mut terminate = crate::shutdown::Signal::terminate()?;
    let slots = Arc::new(Semaphore::new(8));
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c()=>break,
            _ = terminate.recv()=>break,
            Some(_) = tasks.join_next(),if !tasks.is_empty()=>{},
            accepted = listener.accept(), if tasks.len() < 64 => {
                let (socket, _) = match accepted {
                    Ok(pair) => pair,
                    Err(e) => {
                        tracing::warn!(%e, "accepting an exposure connection");
                        crate::http_backend::accept_backoff().await;
                        continue;
                    }
                };
                let client = client.clone();
                let slots = slots.clone();
                tasks.spawn(async move {
                    let service=hyper::service::service_fn(move |r| {let client=client.clone();let slots=slots.clone();async move{Ok::<_,std::convert::Infallible>(forward(client,slots,r).await)}});
                    let _=crate::http_backend::lan_http1().serve_connection(TokioIo::new(socket),service).with_upgrades().await;
                });
            }
        }
    }
    client.shutdown(&mut tasks).await;
    Ok(())
}

#[cfg(test)]
#[tokio::test(start_paused = true)]
async fn shutdown_bounds_silent_cleanup_and_joins_live_bridges() {
    let key = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0; 32]);
    let client = CapabilityClient::parse(&format!(
        "aih+expose://{}#v=1&k={key}&p=http://127.0.0.1:1",
        "0".repeat(32)
    ))
    .unwrap();
    let mut connections = tokio::task::JoinSet::new();
    let local = connections.spawn(std::future::pending());
    let bridge = client.bridges.lock().unwrap().spawn(std::future::pending());
    let cleanup = client.cleanup.lock().unwrap().spawn(std::future::pending());
    let start = tokio::time::Instant::now();
    client.shutdown(&mut connections).await;
    assert_eq!(start.elapsed(), Duration::from_secs(3));
    assert!(local.is_finished() && bridge.is_finished() && cleanup.is_finished());
}
