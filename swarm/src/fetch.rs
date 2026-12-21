//! Native bootstrap transport; core policy remains usable without this feature.
use crate::bootstrap::{endpoint, Magnet, Swarm, MAX_GENESIS_BYTES};
use futures_util::{stream, StreamExt};
use http_body_util::{BodyExt, Full};
use hyper::{body::Bytes, Request};
use hyper_util::rt::TokioIo;
use std::{
    path::{Path, PathBuf},
    sync::LazyLock,
    time::Duration,
};

static RUNTIME: LazyLock<std::io::Result<tokio::runtime::Runtime>> = LazyLock::new(|| {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(4)
        .enable_all()
        .build()
});

pub(crate) fn load(magnet: &Magnet) -> Result<Swarm, String> {
    let dir = match std::env::var_os("AIHERD_SWARM_CACHE") {
        Some(path) => PathBuf::from(path),
        None => aih_platform::root(aih_platform::Root::Cache).join("swarm-genesis"),
    };
    load_at(magnet, &dir)
}

fn load_at(magnet: &Magnet, dir: &Path) -> Result<Swarm, String> {
    let file = dir.join(format!("{}.json", magnet.id));
    if let Ok(cached) = Swarm::load(&file) {
        if let Ok(swarm) = magnet.verify(cached.bytes()) {
            return Ok(swarm);
        }
    }
    let mut urls = Vec::new();
    for source in &magnet.sources {
        if !urls.contains(source) {
            urls.push(source.clone());
        }
    }
    for peer in &magnet.peers {
        let base = endpoint(peer, false).or_else(|_| endpoint(peer, true))?;
        let url = format!("{base}/v1/swarm/{}", magnet.id);
        if !urls.contains(&url) {
            urls.push(url);
        }
    }
    if urls.is_empty() {
        return Err("uncached swarm magnet has no metadata hints".into());
    }
    // A scoped worker supports synchronous callers inside an existing Tokio
    // runtime. The shared runtime outlives timed-out OS resolver work.
    let swarm = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let runtime = RUNTIME.as_ref().map_err(|e| e.to_string())?;
                runtime.block_on(async {
                    tokio::time::timeout(Duration::from_secs(9), async {
                        let mut downloads = stream::iter(urls.into_iter().map(|url| async move {
                            let bytes = tokio::time::timeout(Duration::from_secs(3), fetch(&url))
                                .await
                                .ok()?
                                .ok()?;
                            magnet.verify(&bytes).ok()
                        }))
                        .buffer_unordered(2);
                        while let Some(result) = downloads.next().await {
                            if let Some(swarm) = result {
                                return Ok(swarm);
                            }
                        }
                        Err("no hint supplied valid hash-pinned swarm metadata".to_string())
                    })
                    .await
                    .map_err(|_| "swarm metadata discovery deadline exceeded".to_string())?
                })
            })
            .join()
            .map_err(|_| "swarm metadata worker failed".to_string())?
    })?;
    aih_platform::private_dir(dir).map_err(|e| format!("swarm cache: {e}"))?;
    aih_platform::atomic_write(&file, swarm.bytes()).map_err(|e| format!("swarm cache: {e}"))?;
    Ok(swarm)
}

async fn fetch(raw: &str) -> Result<Vec<u8>, String> {
    let mut exchange = request(raw, "GET", Vec::new()).await?;
    if exchange.response.status() != 200 {
        return Err("metadata source did not return 200".into());
    }
    let mut bytes = Vec::new();
    while let Some(frame) = exchange.response.body_mut().frame().await {
        let frame = frame.map_err(|e| e.to_string())?;
        if let Some(data) = frame.data_ref() {
            if bytes.len().saturating_add(data.len()) > MAX_GENESIS_BYTES {
                return Err("swarm genesis is too large".into());
            }
            bytes.extend_from_slice(data);
        }
    }
    Ok(bytes)
}

pub(crate) struct Exchange {
    pub response: hyper::Response<hyper::body::Incoming>,
    driver: tokio::task::JoinHandle<Result<(), hyper::Error>>,
}
impl Drop for Exchange {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

pub(crate) async fn request(raw: &str, method: &str, body: Vec<u8>) -> Result<Exchange, String> {
    let url = url::Url::parse(raw).map_err(|e| e.to_string())?;
    let host = url
        .host_str()
        .ok_or("metadata source has no host")?
        .trim_matches(['[', ']']);
    let port = url
        .port_or_known_default()
        .ok_or("metadata source has no port")?;
    let tcp = tokio::net::TcpStream::connect((host, port))
        .await
        .map_err(|e| e.to_string())?;
    if url.scheme() == "https" {
        let name =
            rustls::pki_types::ServerName::try_from(host.to_owned()).map_err(|e| e.to_string())?;
        let tls = tokio_rustls::TlsConnector::from(crate::tls::config())
            .connect(name, tcp)
            .await
            .map_err(|e| e.to_string())?;
        request_io(TokioIo::new(tls), &url, method, body).await
    } else {
        request_io(TokioIo::new(tcp), &url, method, body).await
    }
}

async fn request_io<I>(
    io: I,
    url: &url::Url,
    method: &str,
    body: Vec<u8>,
) -> Result<Exchange, String>
where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|e| e.to_string())?;
    // Keep a guard during header I/O as well as body streaming, so timeouts
    // do not leave detached connection drivers running.
    struct Pending(Option<tokio::task::JoinHandle<Result<(), hyper::Error>>>);
    impl Drop for Pending {
        fn drop(&mut self) {
            if let Some(h) = &self.0 {
                h.abort();
            }
        }
    }
    let mut driver = Pending(Some(tokio::spawn(conn)));
    let request = Request::builder()
        .method(method)
        .uri(&url[url::Position::BeforePath..])
        .header(
            "host",
            &url[url::Position::BeforeHost..url::Position::AfterPort],
        )
        .header("accept-encoding", "identity")
        .body(Full::new(Bytes::from(body)))
        .map_err(|e| e.to_string())?;
    let response = sender
        .send_request(request)
        .await
        .map_err(|e| e.to_string())?;
    Ok(Exchange {
        response,
        driver: driver.0.take().unwrap(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    fn genesis() -> Vec<u8> {
        serde_json::to_vec(&crate::bootstrap::Genesis {
            directory: None,
            version: 1,
            name: "fetch fixture".into(),
            local_only: true,
            bootstrap: vec!["http://127.0.0.1:1".into()],
            admission_roots: vec!["01".repeat(32)],
            release_roots: vec!["02".repeat(32)],
            ..Default::default()
        })
        .unwrap()
    }

    fn cache() -> PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        std::env::temp_dir().join(format!(
            "aih-genesis-fetch-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ))
    }

    fn server(status: u16, body: Vec<u8>) -> (String, std::thread::JoinHandle<()>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let task = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(4)))
                .unwrap();
            let mut head = Vec::new();
            let mut byte = [0];
            while !head.ends_with(b"\r\n\r\n") && socket.read(&mut byte).unwrap_or(0) > 0 {
                head.push(byte[0]);
                assert!(head.len() < 4096);
            }
            if head.is_empty() {
                return;
            } // Another mirror may win before request dispatch.
            assert!(head.starts_with(b"GET /v1/swarm/"));
            if status == 0 {
                // A losing or timed-out fetch must close its connection.
                let n = socket.read(&mut byte).unwrap();
                assert_eq!(n, 0);
            } else {
                let head = format!("HTTP/1.1 {status} response\r\nContent-Length: {}\r\nLocation: http://127.0.0.1:1/\r\nConnection: close\r\n\r\n", body.len());
                let _ = socket.write_all(head.as_bytes());
                let _ = socket.write_all(&body);
            }
        });
        (origin, task)
    }

    #[test]
    fn wrong_mirror_cannot_change_identity_and_verified_cache_works_offline() {
        let bytes = genesis();
        let mut changed = bytes.clone();
        changed.push(b' ');
        let (bad, a) = server(200, changed);
        let (good, b) = server(200, bytes.clone());
        let mut magnet = Swarm::from_bytes(&bytes).unwrap().magnet();
        magnet.peers = vec![bad, good];
        let dir = cache();
        let swarm = load_at(&magnet, &dir).unwrap();
        assert_eq!(swarm.bytes(), bytes);
        a.join().unwrap();
        b.join().unwrap();
        assert_eq!(load_at(&magnet, &dir).unwrap().id, magnet.id);
        std::fs::write(dir.join(format!("{}.json", magnet.id)), b"corrupt").unwrap();
        assert!(
            load_at(&magnet, &dir).is_err(),
            "corrupt offline cache must not select any swarm"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn redirects_and_oversized_metadata_are_rejected_without_caching() {
        let bytes = genesis();
        for (status, body) in [
            (302, bytes.clone()),
            (200, vec![b' '; MAX_GENESIS_BYTES + 1]),
        ] {
            let (peer, task) = server(status, body);
            let mut magnet = Swarm::from_bytes(&bytes).unwrap().magnet();
            magnet.peers = vec![peer];
            let dir = cache();
            assert!(load_at(&magnet, &dir).is_err());
            assert!(!dir.join(format!("{}.json", magnet.id)).exists());
            task.join().unwrap();
        }
    }

    #[test]
    fn good_mirror_cancels_a_silent_mirror_without_waiting_for_its_deadline() {
        let bytes = genesis();
        let (slow, a) = server(0, vec![]);
        let (good, b) = server(200, bytes.clone());
        let mut magnet = Swarm::from_bytes(&bytes).unwrap().magnet();
        magnet.peers = vec![slow, good];
        let dir = cache();
        let start = std::time::Instant::now();
        assert_eq!(load_at(&magnet, &dir).unwrap().bytes(), bytes);
        a.join().unwrap();
        b.join().unwrap();
        assert!(start.elapsed() < Duration::from_secs(2));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
