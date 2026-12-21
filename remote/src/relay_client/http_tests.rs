use super::*;
use crate::relay_client::progress::{Progress, TimeoutKind, TransferPolicy};
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Default)]
struct Counts {
    h3: AtomicUsize,
    h2: AtomicUsize,
    requests: AtomicUsize,
    streams: AtomicUsize,
    waiting: AtomicUsize,
    canceled_headers: AtomicUsize,
    uploaded: AtomicUsize,
    release_headers: tokio::sync::Notify,
}
struct Fixture {
    authority: String,
    transport: Arc<Transport>,
    counts: Arc<Counts>,
    _tasks: Vec<Driver>,
    _udp: Option<quinn::Endpoint>,
}
struct Streaming(Arc<Counts>);
struct Waiting {
    counts: Arc<Counts>,
    completed: bool,
}
impl Waiting {
    fn new(counts: Arc<Counts>) -> Self {
        counts.waiting.fetch_add(1, Ordering::SeqCst);
        Self {
            counts,
            completed: false,
        }
    }
}
impl Drop for Waiting {
    fn drop(&mut self) {
        self.counts.waiting.fetch_sub(1, Ordering::SeqCst);
        if !self.completed {
            self.counts.canceled_headers.fetch_add(1, Ordering::SeqCst);
        }
    }
}
impl Streaming {
    fn new(counts: Arc<Counts>) -> Self {
        counts.streams.fetch_add(1, Ordering::SeqCst);
        Self(counts)
    }
}
impl Drop for Streaming {
    fn drop(&mut self) {
        self.0.streams.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Fixture {
    // These are HTTP protocol fixtures, not herds: no service, identity,
    // pairing state, or public relay is used.
    async fn new(h3: bool, blackhole_udp: bool) -> Self {
        Self::with_alpn(h3, blackhole_udp, b"h2").await
    }

    async fn with_alpn(h3: bool, blackhole_udp: bool, alpn: &[u8]) -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()])
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let tls = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let server = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()).into(),
            )
            .unwrap();
        let counts = Arc::new(Counts::default());
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp.local_addr().unwrap();
        let mut tcp_tls = server.clone();
        tcp_tls.alpn_protocols = vec![alpn.to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tcp_tls));
        let c = counts.clone();
        let tcp_task = tokio::spawn(async move {
            let mut tasks = tokio::task::JoinSet::new();
            loop {
                let (tcp, _) = tcp.accept().await.unwrap();
                c.h2.fetch_add(1, Ordering::SeqCst);
                let (acceptor, c) = (acceptor.clone(), c.clone());
                tasks.spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let service = hyper::service::service_fn(
                        move |req: Request<hyper::body::Incoming>| {
                            let c = c.clone();
                            async move {
                                let path = req.uri().path().to_owned();
                                let bytes = if path == "/paced-upload" {
                                    // Consume DATA gradually, releasing the HTTP/2 window as
                                    // we go. A Full request body entering hyper is not proof
                                    // that its bytes have crossed the TCP connection.
                                    let mut body = req.into_body();
                                    let mut bytes = Vec::new();
                                    while let Some(frame) = body.frame().await {
                                        if let Ok(data) = frame.map_err(error)?.into_data() {
                                            c.uploaded.fetch_add(data.len(), Ordering::SeqCst);
                                            bytes.extend_from_slice(&data);
                                            tokio::time::sleep(Duration::from_millis(15)).await;
                                        }
                                    }
                                    Bytes::from(bytes)
                                } else {
                                    req.into_body().collect().await.map_err(error)?.to_bytes()
                                };
                                c.requests.fetch_add(1, Ordering::SeqCst);
                                if path == "/reset" { return Err(error("reset after consuming POST")); }
                                if path == "/wait-head" {
                                        let mut waiting = Waiting::new(c.clone());
                                    c.release_headers.notified().await;
                                        waiting.completed = true;
                                }
                                let status = if path == "/refuse" { 403 } else { 200 };
                                let body = if path == "/truncate" {
                                    let frames = futures_util::stream::iter([
                                        Ok(Frame::data(Bytes::from_static(b"partial"))),
                                        Err(error("truncated response")),
                                    ]);
                                    StreamBody::new(frames).boxed_unsync()
                                } else if path == "/paced-response" || path == "/trickle" {
                                    let trickle = path == "/trickle";
                                    let body = async_stream::stream! {
                                        let _active = Streaming::new(c);
                                        for _ in 0..if trickle { usize::MAX } else { 16 } {
                                            yield Ok::<_, AppError>(Frame::data(if trickle {
                                                Bytes::from_static(b"x")
                                            } else {
                                                Bytes::from(vec![42; 16384])
                                            }));
                                            tokio::time::sleep(Duration::from_millis(60)).await;
                                        }
                                    };
                                    StreamBody::new(body).boxed_unsync()
                                } else if path == "/stream" {
                                    let body = async_stream::stream! {
                                        let _active = Streaming::new(c);
                                        loop {
                                            yield Ok::<_, AppError>(Frame::data(Bytes::from_static(b"tick")));
                                            tokio::time::sleep(Duration::from_millis(20)).await;
                                        }
                                    };
                                    StreamBody::new(body).boxed_unsync()
                                } else {
                                    Full::new(bytes)
                                        .map_err(|never| match never {})
                                        .boxed_unsync()
                                };
                                Ok::<_, AppError>(hyper::Response::builder().status(status).body(body).unwrap())
                            }
                        },
                    );
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .initial_stream_window_size(32 * 1024)
                        .initial_connection_window_size(64 * 1024)
                        .adaptive_window(false)
                        .serve_connection(TokioIo::new(tls), service)
                        .await;
                });
            }
        });
        let mut tasks = vec![Driver(tcp_task)];
        let udp = if h3 {
            let mut server = server;
            server.alpn_protocols = vec![b"h3".to_vec()];
            let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(server).unwrap();
            let config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
            let endpoint = quinn::Endpoint::server(config, addr).unwrap();
            let (ep, c) = (endpoint.clone(), counts.clone());
            tasks.push(Driver(tokio::spawn(async move {
                let mut tasks = tokio::task::JoinSet::new();
                while let Some(incoming) = ep.accept().await {
                    let c = c.clone();
                    tasks.spawn(async move {
                        let Ok(connection) = incoming.await else {
                            return;
                        };
                        c.h3.fetch_add(1, Ordering::SeqCst);
                        let mut server =
                            h3::server::Connection::new(h3_quinn::Connection::new(connection))
                                .await
                                .unwrap();
                        let mut requests = tokio::task::JoinSet::new();
                        while let Ok(Some(request)) = server.accept().await {
                            let c = c.clone();
                            requests.spawn(async move {
                                let (req, mut stream) = request.resolve_request().await.unwrap();
                                let mut bytes = Vec::new();
                                while let Some(mut data) = stream.recv_data().await.unwrap() {
                                    bytes.extend_from_slice(&data.copy_to_bytes(data.remaining()));
                                }
                                c.requests.fetch_add(1, Ordering::SeqCst);
                                let path = req.uri().path();
                                if path == "/reset" {
                                    stream.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
                                    return;
                                }
                                let mut waiting =
                                    (path == "/wait-head").then(|| Waiting::new(c.clone()));
                                if waiting.is_some() {
                                    c.release_headers.notified().await;
                                }
                                let status = if path == "/refuse" { 403 } else { 200 };
                                if stream
                                    .send_response(
                                        hyper::Response::builder().status(status).body(()).unwrap(),
                                    )
                                    .await
                                    .is_err()
                                {
                                    return;
                                }
                                if path == "/truncate" {
                                    let _ = stream.send_data(Bytes::from_static(b"partial")).await;
                                    stream.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
                                    return;
                                }
                                if path == "/paced-response" || path == "/trickle" {
                                    let _active = Streaming::new(c);
                                    let trickle = path == "/trickle";
                                    for _ in 0..if trickle { usize::MAX } else { 16 } {
                                        let data = if trickle {
                                            Bytes::from_static(b"x")
                                        } else {
                                            Bytes::from(vec![42; 16384])
                                        };
                                        if stream.send_data(data).await.is_err() {
                                            return;
                                        }
                                        tokio::time::sleep(Duration::from_millis(60)).await;
                                    }
                                    let _ = stream.finish().await;
                                } else if path == "/stream" {
                                    let _active = Streaming::new(c);
                                    loop {
                                        if stream
                                            .send_data(Bytes::from_static(b"tick"))
                                            .await
                                            .is_err()
                                        {
                                            return;
                                        }
                                        tokio::time::sleep(Duration::from_millis(20)).await;
                                    }
                                } else {
                                    if stream.send_data(Bytes::from(bytes)).await.is_err() {
                                        return;
                                    }
                                    if stream.finish().await.is_ok() {
                                        if let Some(waiting) = &mut waiting {
                                            waiting.completed = true;
                                        }
                                    }
                                }
                            });
                        }
                    });
                }
            })));
            Some(endpoint)
        } else {
            if blackhole_udp {
                let udp = tokio::net::UdpSocket::bind(addr).await.unwrap();
                tasks.push(Driver(tokio::spawn(async move {
                    let mut bytes = [0; 65536];
                    loop {
                        let _ = udp.recv_from(&mut bytes).await;
                    }
                })));
            }
            None
        };
        Self {
            authority: format!("127.0.0.1:{}", addr.port()),
            transport: Arc::new(Transport::new(Arc::new(tls))),
            counts,
            _tasks: tasks,
            _udp: udp,
        }
    }

    async fn request(&self, path: &str, body: &[u8]) -> RelayExchange {
        tokio::time::timeout(
            Duration::from_secs(3),
            dispatch(
                self.transport.clone(),
                &self.authority,
                "POST",
                path,
                body.to_vec(),
            ),
        )
        .await
        .unwrap()
        .unwrap()
    }
    async fn echo(&self, bytes: &[u8], version: hyper::Version) {
        let exchange = self.request("/echo", bytes).await;
        assert_eq!(exchange.response.version(), version);
        assert_eq!(
            exchange
                .response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes(),
            bytes
        );
    }
}

#[tokio::test]
async fn prefers_h3_and_reuses_one_connection_without_replaying_posts() {
    let f = Fixture::new(true, false).await;
    f.echo(b"first", hyper::Version::HTTP_3).await;
    let bytes = vec![17; 1024 * 1024];
    tokio::join!(
        f.echo(&bytes, hyper::Version::HTTP_3),
        f.echo(b"second", hyper::Version::HTTP_3)
    );
    assert_eq!(f.counts.h3.load(Ordering::SeqCst), 1);
    assert_eq!(f.counts.h2.load(Ordering::SeqCst), 0);
    assert_eq!(f.counts.requests.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn blocked_udp_falls_back_to_h2_and_reuses_it() {
    let f = Fixture::new(false, true).await;
    let start = std::time::Instant::now();
    f.echo(b"first", hyper::Version::HTTP_2).await;
    assert!(start.elapsed() < Duration::from_secs(2));
    tokio::join!(
        f.echo(b"second", hyper::Version::HTTP_2),
        f.echo(b"third", hyper::Version::HTTP_2)
    );
    assert_eq!(f.counts.h2.load(Ordering::SeqCst), 1);
    assert_eq!(f.counts.requests.load(Ordering::SeqCst), 3);
}

async fn multiplex_and_cancel(h3: bool) {
    let f = Fixture::new(h3, false).await;
    let mut stream = f.request("/stream", b"").await;
    assert!(stream.response.body_mut().frame().await.unwrap().is_ok());
    f.echo(
        b"input while output is open",
        if h3 {
            hyper::Version::HTTP_3
        } else {
            hyper::Version::HTTP_2
        },
    )
    .await;
    drop(stream);
    tokio::time::timeout(Duration::from_secs(2), async {
        while f.counts.streams.load(Ordering::SeqCst) != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("dropping output must cancel the remote stream");
    f.echo(
        b"still connected",
        if h3 {
            hyper::Version::HTTP_3
        } else {
            hyper::Version::HTTP_2
        },
    )
    .await;
    assert_eq!(
        f.counts.h3.load(Ordering::SeqCst) + f.counts.h2.load(Ordering::SeqCst),
        1
    );
}
#[tokio::test]
async fn h3_multiplexes_and_cancels_streams() {
    multiplex_and_cancel(true).await;
}
#[tokio::test]
async fn h2_multiplexes_and_cancels_streams() {
    multiplex_and_cancel(false).await;
}

async fn failed_posts_are_not_replayed(h3: bool) {
    for path in ["/reset", "/truncate", "/refuse"] {
        let f = Fixture::new(h3, false).await;
        let result = tokio::time::timeout(
            Duration::from_secs(3),
            dispatch(
                f.transport.clone(),
                &f.authority,
                "POST",
                path,
                b"operation already consumed".to_vec(),
            ),
        )
        .await
        .unwrap();
        match (path, result) {
            ("/refuse", Ok(exchange)) => {
                assert_eq!(exchange.response.status(), 403);
                exchange.response.into_body().collect().await.unwrap();
            }
            ("/truncate", Ok(exchange)) => {
                assert!(exchange.response.into_body().collect().await.is_err());
            }
            ("/reset" | "/truncate", Err(_)) => {}
            _ => panic!("unexpected transport result for {path}"),
        }
        assert_eq!(
            f.counts.requests.load(Ordering::SeqCst),
            1,
            "POST replayed after {path}"
        );
        assert_eq!(f.counts.h3.load(Ordering::SeqCst), usize::from(h3));
        assert_eq!(f.counts.h2.load(Ordering::SeqCst), usize::from(!h3));
    }
}

#[tokio::test]
async fn h3_failed_truncated_and_refused_posts_are_not_replayed() {
    failed_posts_are_not_replayed(true).await;
}

#[tokio::test]
async fn h2_failed_truncated_and_refused_posts_are_not_replayed() {
    failed_posts_are_not_replayed(false).await;
}

#[tokio::test]
async fn https_does_not_downgrade_to_http1() {
    let f = Fixture::with_alpn(false, false, b"http/1.1").await;
    assert!(tokio::time::timeout(
        Duration::from_secs(3),
        dispatch(
            f.transport.clone(),
            &f.authority,
            "POST",
            "/echo",
            b"private".to_vec(),
        )
    )
    .await
    .unwrap()
    .is_err());
    assert_eq!(f.counts.requests.load(Ordering::SeqCst), 0);
}

async fn cancel_before_headers(h3: bool) {
    let f = Fixture::new(h3, false).await;
    let mut output = f.request("/stream", b"").await;
    output.response.body_mut().frame().await.unwrap().unwrap();
    let (transport, authority) = (f.transport.clone(), f.authority.clone());
    let pending = tokio::spawn(async move {
        dispatch(
            transport,
            &authority,
            "POST",
            "/wait-head",
            b"waiting".to_vec(),
        )
        .await
    });
    tokio::time::timeout(Duration::from_secs(2), async {
        while f.counts.waiting.load(Ordering::SeqCst) != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    pending.abort();
    assert!(matches!(pending.await, Err(e) if e.is_cancelled()));
    tokio::time::timeout(Duration::from_secs(2), output.response.body_mut().frame())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    f.echo(
        b"pool survives canceled setup",
        if h3 {
            hyper::Version::HTTP_3
        } else {
            hyper::Version::HTTP_2
        },
    )
    .await;
    // The h2 server observes RST while its service is still pending. The h3
    // server observes STOP_SENDING when it next tries to send the held head.
    if h3 {
        f.counts.release_headers.notify_one();
    }
    assert_eq!(
        f.counts.h3.load(Ordering::SeqCst) + f.counts.h2.load(Ordering::SeqCst),
        1
    );
    tokio::time::timeout(Duration::from_secs(2), async {
        while f.counts.canceled_headers.load(Ordering::SeqCst) != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn h3_cancel_before_headers_preserves_other_streams() {
    cancel_before_headers(true).await;
}

#[tokio::test]
async fn h2_cancel_before_headers_preserves_other_streams() {
    cancel_before_headers(false).await;
}

#[test]
fn connections_survive_caller_runtime_teardown() {
    let runtime = RUNTIME.as_ref().unwrap();
    for h3 in [true, false] {
        // Server and transport drivers outlive both caller runtimes.
        let f = runtime.block_on(Fixture::new(h3, false));
        let first_runtime = tokio::runtime::Runtime::new().unwrap();
        let first = first_runtime.block_on(f.request("/echo", b"first runtime"));
        drop(first_runtime);
        let second_runtime = tokio::runtime::Runtime::new().unwrap();
        second_runtime.block_on(async {
            assert_eq!(
                first
                    .response
                    .into_body()
                    .collect()
                    .await
                    .unwrap()
                    .to_bytes(),
                "first runtime"
            );
            f.echo(
                b"second runtime",
                if h3 {
                    hyper::Version::HTTP_3
                } else {
                    hyper::Version::HTTP_2
                },
            )
            .await;
        });
        drop(second_runtime);
        assert_eq!(
            f.counts.h3.load(Ordering::SeqCst) + f.counts.h2.load(Ordering::SeqCst),
            1
        );
    }
}

struct Freezer {
    authority: String,
    flags: Arc<std::sync::Mutex<Vec<Arc<std::sync::atomic::AtomicBool>>>>,
    _task: Driver,
}

impl Freezer {
    async fn new(upstream: &str) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let authority = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
        let flags = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (upstream, accepted) = (upstream.to_owned(), flags.clone());
        let task = tokio::spawn(async move {
            loop {
                let (down, _) = listener.accept().await.unwrap();
                let up = tokio::net::TcpStream::connect(&upstream).await.unwrap();
                let frozen = Arc::new(std::sync::atomic::AtomicBool::new(false));
                accepted.lock().unwrap().push(frozen.clone());
                let (down_r, down_w) = down.into_split();
                let (up_r, up_w) = up.into_split();
                tokio::spawn(Self::pump(down_r, up_w, frozen.clone()));
                tokio::spawn(Self::pump(up_r, down_w, frozen));
            }
        });
        Self {
            authority,
            flags,
            _task: Driver(task),
        }
    }

    async fn pump(
        mut from: tokio::net::tcp::OwnedReadHalf,
        mut to: tokio::net::tcp::OwnedWriteHalf,
        frozen: Arc<std::sync::atomic::AtomicBool>,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut buf = [0u8; 16384];
        loop {
            let n = match from.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            if frozen.load(Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            if to.write_all(&buf[..n]).await.is_err() {
                return;
            }
        }
    }

    fn freeze_existing(&self) {
        for flag in self.flags.lock().unwrap().iter() {
            flag.store(true, Ordering::SeqCst);
        }
    }
}

#[tokio::test]
async fn a_silently_dead_h2_connection_is_replaced() {
    let f = Fixture::new(false, true).await;
    let freezer = Freezer::new(&f.authority).await;
    let mut transport = Transport::new(f.transport.tls.clone());
    transport.ping = Duration::from_millis(200);
    let transport = Arc::new(transport);
    let echo = || async {
        let exchange = tokio::time::timeout(
            Duration::from_secs(3),
            dispatch(
                transport.clone(),
                &freezer.authority,
                "POST",
                "/echo",
                b"ping".to_vec(),
            ),
        )
        .await
        .expect("request hung on a dead connection")
        .unwrap();
        exchange
            .response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
    };
    assert_eq!(echo().await.as_ref(), b"ping");
    assert_eq!(f.counts.h2.load(Ordering::SeqCst), 1);
    freezer.freeze_existing();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(echo().await.as_ref(), b"ping");
    assert_eq!(f.counts.h2.load(Ordering::SeqCst), 2);
}

async fn collect_with_progress(
    fixture: &Fixture,
    path: &str,
    body: Vec<u8>,
    progress: Progress,
) -> Result<Bytes> {
    let response = dispatch_progress(
        fixture.transport.clone(),
        &fixture.authority,
        "POST",
        path,
        body,
        progress,
    )
    .await?;
    Ok(response
        .response
        .into_body()
        .collect()
        .await
        .map_err(error)?
        .to_bytes())
}

#[tokio::test]
async fn h2_large_upload_with_tcp_progress_outlives_two_seconds() {
    let f = Fixture::new(false, false).await;
    f.echo(b"warm pooled connection", hyper::Version::HTTP_2)
        .await;
    let bytes = vec![37; 4 * 1024 * 1024];
    let progress = Progress::default();
    let policy = TransferPolicy {
        // Keep the actual size-derived total budget, but make absence of
        // transport progress observable without a thirty-second stall.
        idle: Duration::from_millis(300),
        ..TransferPolicy::for_request_size(bytes.len())
    };
    let started = tokio::time::Instant::now();
    let result = tokio::time::timeout(
        Duration::from_secs(15),
        policy.run(
            &progress,
            started,
            collect_with_progress(&f, "/paced-upload", bytes.clone(), progress.clone()),
        ),
    )
    .await
    .expect("paced upload exceeded the fixture's safety deadline")
    .expect("a progressing upload must not expire after two seconds")
    .unwrap();
    assert!(started.elapsed() > Duration::from_secs(2));
    assert_eq!(result.as_ref(), bytes);
    assert_eq!(f.counts.uploaded.load(Ordering::SeqCst), bytes.len());
    assert_eq!(f.counts.requests.load(Ordering::SeqCst), 2);
    assert_eq!(f.counts.h2.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn h2_and_h3_response_progress_refreshes_idle_deadline() {
    for h3 in [false, true] {
        let f = Fixture::new(h3, false).await;
        let version = if h3 {
            hyper::Version::HTTP_3
        } else {
            hyper::Version::HTTP_2
        };
        f.echo(b"warm pooled connection", version).await;
        let progress = Progress::default();
        let policy = TransferPolicy {
            idle: Duration::from_millis(300),
            max_elapsed: Duration::from_secs(4),
        };
        let started = tokio::time::Instant::now();
        let bytes = policy
            .run(
                &progress,
                started,
                collect_with_progress(&f, "/paced-response", Vec::new(), progress.clone()),
            )
            .await
            .expect("response DATA must refresh the idle deadline")
            .unwrap();
        assert!(started.elapsed() > policy.idle * 2);
        assert_eq!(bytes.as_ref(), vec![42; 16 * 16384]);
        f.echo(b"still pooled", version).await;
        assert_eq!(f.counts.h3.load(Ordering::SeqCst), usize::from(h3));
        assert_eq!(f.counts.h2.load(Ordering::SeqCst), usize::from(!h3));
    }
}

async fn assert_headers_canceled(f: &Fixture, h3: bool) {
    if h3 {
        f.echo(
            b"allow canceled request to reach the peer",
            hyper::Version::HTTP_3,
        )
        .await;
        // The HTTP/3 fixture observes cancellation when it tries to send the
        // withheld headers, just as in cancel_before_headers above.
        f.counts.release_headers.notify_one();
    }
    tokio::time::timeout(Duration::from_secs(2), async {
        while f.counts.canceled_headers.load(Ordering::SeqCst) != 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "timing out a request must cancel its remote stream: h3={h3}, waiting={}, canceled={}",
            f.counts.waiting.load(Ordering::SeqCst),
            f.counts.canceled_headers.load(Ordering::SeqCst)
        )
    });
}

#[tokio::test]
async fn h2_and_h3_total_stall_expires_at_idle_deadline() {
    for h3 in [false, true] {
        let f = Fixture::new(h3, false).await;
        let version = if h3 {
            hyper::Version::HTTP_3
        } else {
            hyper::Version::HTTP_2
        };
        f.echo(b"warm pooled connection", version).await;
        let progress = Progress::default();
        let policy = TransferPolicy {
            idle: Duration::from_millis(300),
            max_elapsed: Duration::from_secs(3),
        };
        let result = policy
            .run(
                &progress,
                tokio::time::Instant::now(),
                dispatch_progress(
                    f.transport.clone(),
                    &f.authority,
                    "POST",
                    "/wait-head",
                    b"accepted but unanswered".to_vec(),
                    progress.clone(),
                ),
            )
            .await;
        assert!(matches!(result, Err(TimeoutKind::Idle)));
        assert_headers_canceled(&f, h3).await;
        f.echo(b"connection survives idle cancellation", version)
            .await;
        assert_eq!(f.counts.h3.load(Ordering::SeqCst), usize::from(h3));
        assert_eq!(f.counts.h2.load(Ordering::SeqCst), usize::from(!h3));
    }
}

#[tokio::test]
async fn h2_and_h3_trickled_bytes_cannot_defeat_absolute_deadline() {
    for h3 in [false, true] {
        let f = Fixture::new(h3, false).await;
        let version = if h3 {
            hyper::Version::HTTP_3
        } else {
            hyper::Version::HTTP_2
        };
        f.echo(b"warm pooled connection", version).await;
        let progress = Progress::default();
        let policy = TransferPolicy {
            idle: Duration::from_millis(300),
            max_elapsed: Duration::from_millis(800),
        };
        let result = policy
            .run(
                &progress,
                tokio::time::Instant::now(),
                collect_with_progress(&f, "/trickle", Vec::new(), progress.clone()),
            )
            .await;
        assert!(matches!(result, Err(TimeoutKind::SizeBudget)));
        tokio::time::timeout(Duration::from_secs(2), async {
            while f.counts.streams.load(Ordering::SeqCst) != 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("trickle cancellation must release the response stream");
        f.echo(b"connection survives trickle cancellation", version)
            .await;
        assert_eq!(f.counts.h3.load(Ordering::SeqCst), usize::from(h3));
        assert_eq!(f.counts.h2.load(Ordering::SeqCst), usize::from(!h3));
    }
}

#[tokio::test]
async fn multiplexed_noise_is_bounded_and_timeout_preserves_other_streams() {
    for h3 in [false, true] {
        let f = Fixture::new(h3, false).await;
        let mut output = f.request("/stream", b"").await;
        output.response.body_mut().frame().await.unwrap().unwrap();
        let progress = Progress::default();
        let policy = TransferPolicy {
            idle: Duration::from_millis(300),
            max_elapsed: Duration::from_millis(900),
        };
        let mut noise_frames = 0;
        let result = {
            let request = policy.run(
                &progress,
                tokio::time::Instant::now(),
                dispatch_progress(
                    f.transport.clone(),
                    &f.authority,
                    "POST",
                    "/wait-head",
                    b"stalled beside a healthy stream".to_vec(),
                    progress.clone(),
                ),
            );
            tokio::pin!(request);
            loop {
                tokio::select! {
                    result = &mut request => break result,
                    frame = output.response.body_mut().frame() => {
                        frame.expect("sibling stream closed").unwrap();
                        noise_frames += 1;
                    }
                }
            }
        };
        assert!(
            noise_frames >= 3,
            "fixture did not generate overlapping traffic"
        );
        // H2 observes raw progress on a shared TCP connection, so unrelated
        // frames may extend idle but must never extend the absolute deadline.
        // H3 progress belongs to this request's stream, not its siblings.
        let expected = if h3 {
            TimeoutKind::Idle
        } else {
            TimeoutKind::SizeBudget
        };
        assert!(matches!(result, Err(kind) if kind == expected));
        assert_headers_canceled(&f, h3).await;
        tokio::time::timeout(Duration::from_secs(1), output.response.body_mut().frame())
            .await
            .expect("deadline canceled the sibling stream")
            .unwrap()
            .unwrap();
        f.echo(
            b"connection survives a timed out sibling",
            if h3 {
                hyper::Version::HTTP_3
            } else {
                hyper::Version::HTTP_2
            },
        )
        .await;
        assert_eq!(f.counts.h3.load(Ordering::SeqCst), usize::from(h3));
        assert_eq!(f.counts.h2.load(Ordering::SeqCst), usize::from(!h3));
    }
}
