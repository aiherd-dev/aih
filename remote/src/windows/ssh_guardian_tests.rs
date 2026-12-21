//! Native named-pipe peers and inert child processes only: no herd or relay.
use super::*;
use axum::{routing::get, Json, Router};
use std::os::windows::io::{AsHandle, AsRawHandle, OwnedHandle};
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn pipe() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    format!(
        r"\\.\pipe\aih-guardian-startup-test-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
}

fn expected() -> GuardianInfo {
    GuardianInfo {
        protocol: PROTOCOL,
        config_path: r"c:\private-fixture\proxy.json".into(),
        identity: Some("fixture-identity".into()),
    }
}

fn existing(app: Router) -> (String, tokio::task::JoinHandle<()>) {
    let pipe = pipe();
    let listener = crate::local_transport::Listener::bind(&pipe).unwrap();
    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (pipe, task)
}

/// Keep the response connection open until the probe closes it. A timeout that
/// abandons only its caller, leaving the HTTP driver alive, fails this fixture.
fn raw_peer(response: Option<Vec<u8>>) -> (String, tokio::task::JoinHandle<()>) {
    use axum::serve::Listener;
    let pipe = pipe();
    let mut listener = crate::local_transport::Listener::bind(&pipe).unwrap();
    let task = tokio::spawn(async move {
        let (mut connection, _) = listener.accept().await;
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(connection.read_u8().await.unwrap());
            assert!(request.len() < 1024);
        }
        let request = String::from_utf8(request).unwrap().to_lowercase();
        assert!(request.starts_with("get /api/"));
        for credential in ["authorization:", "cookie:", "x-aih-secret:"] {
            assert!(!request.contains(credential), "probe sent credentials");
        }
        if let Some(response) = response {
            // Rejection can close the pipe while the fixture is still writing.
            let _ = connection.write_all(&response).await;
        }
        let mut byte = [0];
        let result = tokio::time::timeout(Duration::from_secs(4), connection.read(&mut byte))
            .await
            .expect("probe left its connection driver alive");
        assert!(
            matches!(result, Ok(0) | Err(_)),
            "unexpected second request"
        );
    });
    (pipe, task)
}

#[tokio::test]
async fn stalled_existing_guardian_is_bounded_closed_and_never_replaced() {
    let (pipe, peer) = raw_peer(None);
    let mut guard = StartupGuard { child: None };
    let error = ensure_started(&pipe, &expected(), &mut guard, || {
        panic!("an existing stalled guardian must not be replaced")
    })
    .await
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(guard.child.is_none());
    peer.await.unwrap();
}

#[tokio::test]
async fn incomplete_guardian_body_times_out_and_closes_the_pipe() {
    let (pipe, peer) = raw_peer(Some(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nx".to_vec(),
    ));
    let error = probe(
        &pipe,
        "/api/guardian-info",
        INFO_LIMIT,
        Duration::from_millis(150),
    )
    .await
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    peer.await.unwrap();
}

#[tokio::test]
async fn oversized_guardian_bodies_and_headers_are_rejected_and_closed() {
    let mut chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n800\r\n".to_vec();
    chunked.extend(vec![b'x'; 2048]);
    chunked.extend_from_slice(b"\r\n0\r\n\r\n");
    let huge_header = format!("HTTP/1.1 200 OK\r\nX-Huge: {}\r\n\r\n", "x".repeat(32768));
    let many_headers = format!("HTTP/1.1 200 OK\r\n{}\r\n", "X-Test: x\r\n".repeat(40));
    for response in [
        b"HTTP/1.1 200 OK\r\nContent-Length: 999999999\r\n\r\n".to_vec(),
        chunked,
        huge_header.into_bytes(),
        many_headers.into_bytes(),
    ] {
        let (pipe, peer) = raw_peer(Some(response));
        let error = probe(&pipe, "/api/guardian-info", 1024, Duration::from_secs(2))
            .await
            .unwrap_err();
        assert_ne!(
            error.kind(),
            io::ErrorKind::TimedOut,
            "oversize was not rejected promptly"
        );
        peer.await.unwrap();
    }
}

#[tokio::test]
async fn matching_existing_guardian_is_reused_without_spawning() {
    let (pipe, peer) = existing(
        Router::new()
            .route("/api/health", get(|| async { StatusCode::NO_CONTENT }))
            .route("/api/guardian-info", get(|| async { Json(expected()) })),
    );
    let mut guard = StartupGuard { child: None };
    ensure_started(&pipe, &expected(), &mut guard, || {
        panic!("existing matching guardian must be reused")
    })
    .await
    .unwrap();
    assert!(guard.child.is_none());
    drop(guard);
    healthy(&pipe).await.unwrap();
    peer.abort();
}

#[tokio::test]
async fn incompatible_existing_guardian_is_preserved_without_spawning() {
    for mismatch in 0..3 {
        let (pipe, peer) = existing(
            Router::new()
                .route("/api/health", get(|| async { StatusCode::NO_CONTENT }))
                .route(
                    "/api/guardian-info",
                    get(move || async move {
                        let mut other = expected();
                        match mismatch {
                            0 => other.protocol += 1,
                            1 => other.config_path.push_str(".different"),
                            _ => other.identity = None,
                        }
                        Json(other)
                    }),
                ),
        );
        let mut guard = StartupGuard { child: None };
        let error = ensure_started(&pipe, &expected(), &mut guard, || {
            panic!("existing incompatible guardian must not be replaced")
        })
        .await
        .unwrap_err();
        assert!(error.to_string().contains("another herd or protocol"));
        drop(guard);
        healthy(&pipe).await.unwrap();
        peer.abort();
    }
}

#[tokio::test]
async fn malformed_existing_handshake_is_not_replaced() {
    let (pipe, peer) = existing(
        Router::new()
            .route("/api/health", get(|| async { StatusCode::NO_CONTENT }))
            .route("/api/guardian-info", get(|| async { "{" })),
    );
    let mut guard = StartupGuard { child: None };
    let error = ensure_started(&pipe, &expected(), &mut guard, || {
        panic!("existing malformed guardian must not be replaced")
    })
    .await
    .unwrap_err();
    assert!(error
        .to_string()
        .contains("invalid Windows SSH guardian handshake"));
    assert!(guard.child.is_none());
    healthy(&pipe).await.unwrap();
    peer.abort();
}

#[tokio::test]
async fn unhealthy_existing_guardian_is_not_replaced() {
    let (pipe, peer) = existing(Router::new().route(
        "/api/health",
        get(|| async { StatusCode::SERVICE_UNAVAILABLE }),
    ));
    let mut guard = StartupGuard { child: None };
    let error = ensure_started(&pipe, &expected(), &mut guard, || {
        panic!("existing unhealthy guardian must not be replaced")
    })
    .await
    .unwrap_err();
    assert!(error.to_string().contains("health check failed"));
    assert!(guard.child.is_none());
    peer.abort();
}

#[test]
fn reserved_service_namespace_requires_exact_localservice_context() {
    let base = r"\\.\pipe\aiherd-service-GuardianContextFixture";
    assert!(validate_startup_context(base, "S-1-5-21-1234", Some(base)).is_err());
    assert!(validate_startup_context(base, "S-1-5-19", None).is_err());
    assert!(validate_startup_context(base, "S-1-5-19", Some("other")).is_err());
    validate_startup_context(base, "S-1-5-19", Some(base)).unwrap();
    validate_startup_context(r"\\.\pipe\aih-foreground-fixture", "S-1-5-21-1234", None).unwrap();
    for invalid in [
        r"\\remote\pipe\fixture".to_string(),
        r"\\.\pipe\a\b".to_string(),
        format!(r"\\.\pipe\{}", "x".repeat(200)),
    ] {
        assert!(validate_startup_context(&invalid, "S-1-5-21-1234", None).is_err());
    }
}

struct ChildObservation(OwnedHandle);
impl ChildObservation {
    fn exited(&self, wait_ms: u32) -> bool {
        unsafe {
            windows_sys::Win32::System::Threading::WaitForSingleObject(
                self.0.as_raw_handle(),
                wait_ms,
            ) == windows_sys::Win32::Foundation::WAIT_OBJECT_0
        }
    }
}
impl Drop for ChildObservation {
    fn drop(&mut self) {
        // The exact retained handle is ours, even if a PID has since been reused.
        unsafe {
            windows_sys::Win32::System::Threading::TerminateProcess(self.0.as_raw_handle(), 1);
            windows_sys::Win32::System::Threading::WaitForSingleObject(
                self.0.as_raw_handle(),
                5000,
            );
        }
    }
}

fn inert_child() -> (std::process::Child, ChildObservation) {
    let module = module_path!().split_once("::").unwrap().1;
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            &format!("{module}::startup_guard_inert_child"),
            "--ignored",
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let observation = ChildObservation(child.as_handle().try_clone_to_owned().unwrap());
    (child, observation)
}

#[test]
#[ignore = "inert child used by startup guard ownership tests"]
fn startup_guard_inert_child() {
    std::thread::sleep(Duration::from_secs(30));
}

#[tokio::test]
async fn newly_spawned_child_is_reaped_after_startup_timeout() {
    let (child, observed) = inert_child();
    let mut guard = StartupGuard { child: None };
    let outcome = tokio::time::timeout(
        Duration::from_millis(250),
        ensure_started(&pipe(), &expected(), &mut guard, || Ok(child)),
    )
    .await;
    assert!(
        outcome.is_err(),
        "inert child unexpectedly completed startup"
    );
    assert!(!observed.exited(0), "fixture child exited on its own");
    drop(guard);
    assert!(
        observed.exited(1000),
        "failed startup retained its new child"
    );
}

#[test]
fn committed_guardian_is_retained_on_gateway_shutdown() {
    let (child, observed) = inert_child();
    let mut guard = StartupGuard { child: Some(child) };
    guard.commit();
    drop(guard);
    assert!(!observed.exited(100), "committed guardian was terminated");
    // ChildObservation cleans up this test's inert process after the assertion.
}
