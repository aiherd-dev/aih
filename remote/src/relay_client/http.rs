//! Multiplexed relay HTTP: try h3 first, then race h2 after a short head start.
//! Only connections race; an application request is sent exactly once. A
//! process-wide runtime keeps pooled connections alive across synchronous CLI
//! calls and the short-lived runtimes used by recovery workers.
use super::progress::{ObservedIo, Progress};
use crate::client::{tls_authority, RelayExchange};
use crate::error::{AppError, Result};
use bytes::{Buf, Bytes};
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::{body::Frame, Request};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::{
    collections::HashMap,
    sync::{Arc, LazyLock},
    time::Duration,
};
use tokio::sync::Mutex;

const H3_HEAD_START: Duration = Duration::from_millis(250);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
type H3Sender = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;
type H2Sender = hyper::client::conn::http2::SendRequest<Full<Bytes>>;
type Slot = Arc<Mutex<Option<Arc<Connection>>>>;

static RUNTIME: LazyLock<std::io::Result<tokio::runtime::Runtime>> = LazyLock::new(|| {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("aih-relay-http")
        .enable_all()
        .build()
});
static TRANSPORT: LazyLock<Arc<Transport>> =
    LazyLock::new(|| Arc::new(Transport::new(crate::client::tls_config())));

fn error(e: impl std::fmt::Display) -> AppError {
    AppError::Client(format!("relay HTTP: {e}"))
}

struct Driver(tokio::task::JoinHandle<()>);
impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}
struct CancelRequest(tokio::task::AbortHandle);
impl Drop for CancelRequest {
    fn drop(&mut self) {
        self.0.abort();
    }
}

enum Protocol {
    H3 {
        sender: H3Sender,
        connection: quinn::Connection,
        _endpoint: quinn::Endpoint,
    },
    H2(H2Sender),
}
struct Connection {
    protocol: Protocol,
    // H2 shares one socket across requests; this clock does not identify an
    // individual stream or prove that bytes have been acknowledged by the peer.
    tcp_progress: Option<Progress>,
    _driver: Driver,
}
impl Connection {
    fn closed(&self) -> bool {
        self._driver.0.is_finished()
            || match &self.protocol {
                Protocol::H3 { connection, .. } => connection.close_reason().is_some(),
                Protocol::H2(sender) => sender.is_closed(),
            }
    }
}

struct Transport {
    tls: Arc<rustls::ClientConfig>,
    connections: Mutex<HashMap<String, Slot>>,
    ping: Duration,
}
impl Transport {
    fn new(tls: Arc<rustls::ClientConfig>) -> Self {
        Self {
            tls,
            connections: Mutex::new(HashMap::new()),
            ping: Duration::from_secs(30),
        }
    }

    async fn h3(&self, authority: &str) -> Result<Connection> {
        let (host, port) = tls_authority(authority)?;
        let addresses = tokio::net::lookup_host((host.as_str(), port))
            .await
            .map_err(error)?;
        let mut last = None;
        for address in addresses {
            let mut tls = (*self.tls).clone();
            tls.alpn_protocols = vec![b"h3".to_vec()];
            tls.enable_early_data = false;
            let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(error)?;
            let mut config = quinn::ClientConfig::new(Arc::new(crypto));
            let mut transport = quinn::TransportConfig::default();
            transport.max_idle_timeout(Some(Duration::from_secs(30).try_into().unwrap()));
            config.transport_config(Arc::new(transport));
            let bind = if address.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            };
            let mut endpoint = quinn::Endpoint::client(bind.parse().unwrap()).map_err(error)?;
            endpoint.set_default_client_config(config);
            let connecting = endpoint.connect(address, &host).map_err(error)?;
            let connection = match tokio::time::timeout(Duration::from_secs(1), connecting).await {
                Ok(Ok(connection)) => connection,
                Ok(Err(e)) => {
                    last = Some(e.to_string());
                    continue;
                }
                Err(_) => {
                    last = Some("HTTP/3 handshake timed out".into());
                    continue;
                }
            };
            let (mut driver, sender) =
                h3::client::new(h3_quinn::Connection::new(connection.clone()))
                    .await
                    .map_err(error)?;
            return Ok(Connection {
                protocol: Protocol::H3 {
                    sender,
                    connection,
                    _endpoint: endpoint,
                },
                tcp_progress: None,
                _driver: Driver(tokio::spawn(async move {
                    let _ = driver.wait_idle().await;
                })),
            });
        }
        Err(error(last.unwrap_or_else(|| "no relay addresses".into())))
    }

    async fn h2(&self, authority: &str, request_progress: &Progress) -> Result<Connection> {
        let (host, port) = tls_authority(authority)?;
        let mut tls = (*self.tls).clone();
        // Remote relays must negotiate h2; h1 is retained only for local HTTP.
        tls.alpn_protocols = vec![b"h2".to_vec()];
        let server_name = rustls::pki_types::ServerName::try_from(host.clone()).map_err(error)?;
        let tcp = crate::tailnet::connect(&host, port).await.map_err(error)?;
        tcp.set_nodelay(true).map_err(error)?;
        let tcp_progress = Progress::default();
        // Observe setup as well as requests. Keep this clock separate from
        // request activity so HTTP progress cannot masquerade as socket I/O.
        request_progress.follow_tcp(tcp_progress.clone());
        let tcp = ObservedIo::new(tcp, tcp_progress.clone());
        let io = tokio_rustls::TlsConnector::from(Arc::new(tls))
            .connect(server_name, tcp)
            .await
            .map_err(error)?;
        if io.get_ref().1.alpn_protocol() != Some(b"h2") {
            return Err(error("relay did not negotiate HTTP/2"));
        }
        let (sender, driver) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
            .timer(hyper_util::rt::TokioTimer::new())
            .keep_alive_interval(self.ping)
            .keep_alive_timeout(self.ping)
            .keep_alive_while_idle(true)
            .handshake(TokioIo::new(io))
            .await
            .map_err(error)?;
        Ok(Connection {
            protocol: Protocol::H2(sender),
            tcp_progress: Some(tcp_progress),
            _driver: Driver(tokio::spawn(async move {
                let _ = driver.await;
            })),
        })
    }

    async fn connect(&self, authority: &str, progress: &Progress) -> Result<Connection> {
        if aih_swarm::selected()
            .map_err(error)?
            .is_some_and(|s| s.tailnet().is_some())
        {
            return self.h2(authority, progress).await;
        }
        let h3 = self.h3(authority);
        tokio::pin!(h3);
        // Refusal can start TCP immediately; blocked UDP adds at most 250ms
        // before TCP starts. No request bytes are sent on a losing connection.
        tokio::select! {
            result = &mut h3 => match result {
                Ok(connection) => return Ok(connection),
                Err(e) => {
                    tracing::debug!(%authority, %e, "relay HTTP/3 unavailable; trying HTTP/2");
                    return self.h2(authority, progress).await;
                }
            },
            _ = tokio::time::sleep(H3_HEAD_START) => {},
        }
        let h2 = self.h2(authority, progress);
        tokio::pin!(h2);
        tokio::select! {
            result = &mut h3 => match result {
                Ok(connection) => Ok(connection),
                Err(_) => h2.await,
            },
            result = &mut h2 => match result {
                Ok(connection) => Ok(connection),
                Err(_) => h3.await,
            },
        }
    }

    async fn exchange_progress(
        &self,
        authority: &str,
        method: &str,
        path: &str,
        body: Vec<u8>,
        progress: Progress,
    ) -> Result<RelayExchange> {
        let slot = self
            .connections
            .lock()
            .await
            .entry(authority.into())
            .or_default()
            .clone();
        let connection = {
            let mut cached = slot.lock().await;
            if cached.as_ref().is_none_or(|c| c.closed()) {
                let connection =
                    tokio::time::timeout(CONNECT_TIMEOUT, self.connect(authority, &progress))
                        .await
                        .map_err(|_| error("connection timed out"))??;
                let protocol = match &connection.protocol {
                    Protocol::H3 { .. } => "h3",
                    Protocol::H2(_) => "h2",
                };
                tracing::info!(%authority, protocol, "relay HTTP connected");
                *cached = Some(Arc::new(connection));
            }
            cached.as_ref().unwrap().clone()
        };
        if let Some(tcp_progress) = &connection.tcp_progress {
            progress.follow_tcp(tcp_progress.clone());
        }
        // The lock above protects connection setup only. An SSH output stream
        // must not serialize input POSTs or independent probes behind it.
        let request = Request::builder()
            .method(method)
            .uri(format!("https://{authority}{path}"))
            .header("content-type", "message/ohttp-req");
        let result = async {
            let response = match &connection.protocol {
                Protocol::H2(sender) => {
                    let mut sender = sender.clone();
                    sender.ready().await.map_err(error)?;
                    let response = sender
                        .send_request(request.body(Full::new(Bytes::from(body))).map_err(error)?)
                        .await
                        .map_err(error)?;
                    progress.touch();
                    response.map(|body| body.map_err(error).boxed_unsync())
                }
                Protocol::H3 { sender, .. } => {
                    let mut sender = sender.clone();
                    let mut stream = sender
                        .send_request(request.body(()).map_err(error)?)
                        .await
                        .map_err(error)?;
                    let mut body = Bytes::from(body);
                    while body.has_remaining() {
                        let chunk = body.split_to(body.remaining().min(16 * 1024));
                        let len = chunk.len();
                        stream.send_data(chunk).await.map_err(error)?;
                        // Accepted by this QUIC stream, not a TCP write or an ACK.
                        progress.record_write(len);
                    }
                    stream.finish().await.map_err(error)?;
                    let mut response = stream.recv_response().await.map_err(error)?;
                    progress.touch();
                    *response.version_mut() = hyper::Version::HTTP_3;
                    let progress = progress.clone();
                    let body = async_stream::try_stream! {
                        while let Some(mut data) = stream.recv_data().await.map_err(error)? {
                            let bytes = data.copy_to_bytes(data.remaining());
                            progress.record_read(bytes.len());
                            yield Frame::data(bytes);
                        }
                    };
                    response.map(|_| StreamBody::new(body).boxed_unsync())
                }
            };
            Ok(RelayExchange {
                response,
                _driver: Box::new(connection.clone()),
            })
        }
        .await;
        if result.is_err() {
            // Leave retries to the caller: a POST may already have executed.
            let mut cached = slot.lock().await;
            if cached.as_ref().is_some_and(|c| Arc::ptr_eq(c, &connection)) {
                *cached = None;
            }
        }
        result
    }
}

pub(crate) async fn exchange(
    authority: &str,
    method: &str,
    path: &str,
    body: Vec<u8>,
) -> Result<RelayExchange> {
    dispatch(TRANSPORT.clone(), authority, method, path, body).await
}

pub(crate) async fn exchange_progress(
    authority: &str,
    method: &str,
    path: &str,
    body: Vec<u8>,
    progress: Progress,
) -> Result<RelayExchange> {
    dispatch_progress(TRANSPORT.clone(), authority, method, path, body, progress).await
}

async fn dispatch(
    transport: Arc<Transport>,
    authority: &str,
    method: &str,
    path: &str,
    body: Vec<u8>,
) -> Result<RelayExchange> {
    dispatch_progress(
        transport,
        authority,
        method,
        path,
        body,
        Progress::default(),
    )
    .await
}

async fn dispatch_progress(
    transport: Arc<Transport>,
    authority: &str,
    method: &str,
    path: &str,
    body: Vec<u8>,
    progress: Progress,
) -> Result<RelayExchange> {
    let runtime = RUNTIME.as_ref().map_err(error)?;
    let (authority, method, path) = (authority.to_owned(), method.to_owned(), path.to_owned());
    let task = runtime.spawn(async move {
        transport
            .exchange_progress(&authority, &method, &path, body, progress)
            .await
    });
    let guard = CancelRequest(task.abort_handle());
    let result = task.await.map_err(error)?;
    drop(guard);
    result
}

#[cfg(test)]
#[path = "http_tests.rs"]
mod tests;
