//! No herd or network listeners: isolated credential files and in-process HTTP.
use super::*;
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use tower::ServiceExt;

fn rig() -> (tempfile::TempDir, Ctl) {
    let dir = tempfile::tempdir().unwrap();
    // tempfile's parent may inherit a shared Windows ACL. Create the actual
    // credential directory through the same private-storage boundary as the
    // application instead of relaxing that boundary for a test fixture.
    let private = dir.path().join("private");
    aih_platform::private_dir(&private).unwrap();
    let ctl = Ctl {
        token_path: private.join("http_tokens.json"),
        ..Ctl::default()
    };
    (dir, ctl)
}

fn reloaded(ctl: &Ctl) -> Ctl {
    let loaded = Ctl {
        token_path: ctl.token_path.clone(),
        ..Ctl::default()
    };
    loaded.init_tokens().unwrap();
    loaded
}

#[test]
fn concurrent_writes_cannot_restore_a_revoked_device_or_publish_partial_json() {
    use std::sync::atomic::AtomicBool;
    struct StopReading<'a>(&'a AtomicBool);
    impl Drop for StopReading<'_> {
        fn drop(&mut self) {
            self.0.store(false, Ordering::Relaxed);
        }
    }
    let (_dir, ctl) = rig();
    ctl.mint_token("reader baseline", "test").unwrap();
    let reading = AtomicBool::new(true);
    std::thread::scope(|scope| {
        let reader = scope.spawn(|| {
            while reading.load(Ordering::Relaxed) {
                let bytes = std::fs::read(&ctl.token_path).unwrap();
                let _: Vec<Device> =
                    serde_json::from_slice(&bytes).expect("atomic credential snapshot");
                std::thread::yield_now();
            }
        });
        let _stop_reading = StopReading(&reading);
        for _ in 0..8 {
            // A legal large device name extends the old snapshot's serialization
            // window. A newer revocation must win regardless of write timing.
            let token = ctl.mint_token(&"x".repeat(1_000_000), "test").unwrap();
            let id = ctl.token_device(&token).unwrap().0;
            let writer = scope.spawn(|| ctl.mint_token("concurrent mint", "test").unwrap());
            std::thread::sleep(std::time::Duration::from_millis(5));
            ctl.revoke_device(&id).unwrap();
            writer.join().unwrap();
            assert!(ctl.token_device(&token).is_none());
            assert!(
                reloaded(&ctl).token_device(&token).is_none(),
                "revocation must survive restart"
            );
        }
        reading.store(false, Ordering::Relaxed);
        reader.join().unwrap();
    });
}

#[test]
fn revocation_reports_storage_failure_and_can_be_retried() {
    let (_dir, ctl) = rig();
    let token = ctl.mint_token("victim", "test").unwrap();
    let id = ctl.token_device(&token).unwrap().0;
    let backup = ctl.token_path.with_extension("backup");
    std::fs::rename(&ctl.token_path, &backup).unwrap();
    std::fs::create_dir(&ctl.token_path).unwrap();
    assert!(ctl.revoke_device(&id).unwrap_err().contains("persist"));
    assert!(
        ctl.token_device(&token).is_none(),
        "revocation stays effective in memory"
    );
    std::fs::remove_dir(&ctl.token_path).unwrap();
    std::fs::rename(backup, &ctl.token_path).unwrap();
    ctl.revoke_device(&id).unwrap();
    assert!(reloaded(&ctl).token_device(&token).is_none());
}

#[test]
fn pairing_is_not_approved_before_credential_persistence() {
    let (_dir, ctl) = rig();
    let (code, _) = ctl.qr_code(None).unwrap();
    let start = ctl
        .pair_request("phone", "web", "", "relay", Some(&code), "", None, None)
        .unwrap();
    std::fs::create_dir(&ctl.token_path).unwrap();
    assert!(ctl
        .pair_approve(
            &start.pair_id,
            start.pin.as_deref().unwrap(),
            None,
            "owner",
            "socket"
        )
        .is_err());
    assert!(ctl.devices().is_empty());
    assert!(matches!(
        *ctl.pair_subscribe(&start.pair_id).unwrap().borrow(),
        PairState::Pending
    ));
    std::fs::remove_dir(&ctl.token_path).unwrap();
    ctl.pair_approve(
        &start.pair_id,
        start.pin.as_deref().unwrap(),
        None,
        "owner",
        "socket",
    )
    .unwrap();
    assert_eq!(reloaded(&ctl).devices().len(), 1);
}

#[test]
fn anonymous_pairing_reserves_capacity_and_limits_repeated_prompts() {
    let (_dir, ctl) = rig();
    let ask = |peer| ctl.pair_request("anonymous", "web", "", "http", None, peer, None, None);
    let first = ask("192.0.2.1").unwrap();
    for _ in 0..5 {
        assert!(ask("192.0.2.1").is_err());
    }
    ask("192.0.2.2").unwrap();
    assert!(ask("192.0.2.3").is_err());
    let (code, _) = ctl.qr_code(None).unwrap();
    ctl.pair_request(
        "real phone",
        "web",
        "",
        "relay",
        Some(&code),
        "",
        None,
        None,
    )
    .unwrap();
    let (account, _) = ctl.account_code().unwrap();
    ctl.pair_request(
        "real account",
        "web",
        "",
        "relay",
        Some(&account),
        "",
        None,
        None,
    )
    .unwrap();
    ctl.pair_deny(&first.pair_id);
    for _ in 1..MAX_DIRECT_ATTEMPTS_PER_PEER {
        let next = ask("192.0.2.1").unwrap();
        ctl.pair_deny(&next.pair_id);
    }
    assert!(
        ask("192.0.2.1").is_err(),
        "denial must not reset the rate budget"
    );
    for times in ctl.direct_attempts.lock().unwrap().values_mut() {
        for time in times {
            *time -= PAIR_TTL_MS + 1;
        }
    }
    assert!(
        ask("192.0.2.1").is_ok(),
        "rate budget recovers after its window"
    );
}

#[tokio::test]
async fn direct_listener_pairing_uses_socket_peers_not_forwarded_headers() {
    let (_dir, ctl) = rig();
    let app = ctl.authenticated_router(crate::web::pair_router(ctl.clone()));
    for (peer, should_allow) in [
        ("192.0.2.1:1000", true),
        ("192.0.2.1:1001", false),
        ("192.0.2.2:1000", true),
    ] {
        let request = Request::post("/api/pair/request")
            .header("content-type", "application/json")
            .header("x-forwarded-for", "192.0.2.99")
            .extension(crate::http_backend::PeerIp(
                peer.parse::<std::net::SocketAddr>()
                    .unwrap()
                    .ip()
                    .to_string(),
            ))
            .body(Body::from(
                r#"{"name":"test","platform":"web","user_agent":"test"}"#,
            ))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), 8192)
            .await
            .unwrap();
        let reply: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(reply["error"].is_null(), should_allow);
    }
}

/// Real encryption and dispatch, with inert handlers instead of shell creation.
/// No listener, herd, process execution or external service is involved.
#[tokio::test]
async fn sealed_bootstrap_credentials_cannot_reach_execution_routes() {
    use crate::ohttp::{attach, client_request, client_response, Gateway};
    use aih_ohttp::{unhex, Keys};
    use std::sync::{atomic::AtomicUsize, Arc};

    let (_dir, ctl) = rig();
    let tunnel_secret = "11".repeat(32);
    let gw = Gateway::new(&tunnel_secret, ctl.clone()).unwrap();
    let (qr_id, qr) = ctl.qr_code(None).unwrap();
    let (_, account) = ctl.account_code().unwrap();
    let local = ctl.mint_token("local bearer fixture", "test").unwrap();
    let pending = ctl
        .pair_request(
            "review fixture",
            "test",
            "",
            "relay",
            Some(&qr_id),
            "",
            None,
            None,
        )
        .unwrap();
    let paired = pending.rekey.clone().unwrap();
    let tunnel = Keys::derive(&unhex(&tunnel_secret).unwrap());
    let cfg = aih_ohttp::verify_record(
        &tunnel.id(),
        &gw.record_blob().unwrap().0,
        crate::ohttp::now(),
    )
    .unwrap()
    .key_config;
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = calls.clone();
    let app = attach(
        axum::Router::new().fallback(move || {
            let observed = observed.clone();
            async move {
                observed.fetch_add(1, Ordering::SeqCst);
                StatusCode::NO_CONTENT
            }
        }),
        gw,
    );

    async fn send(app: axum::Router, keys: &Keys, cfg: &[u8], method: &str, path: &str) -> u16 {
        let request = client_request(
            keys,
            cfg,
            method,
            path,
            &[
                ("x-aih-device", "forged"),
                ("X-Aih-Device", "forged-capitalized"),
                ("x-aih-client", "local"),
                ("x-http-method-override", "POST"),
                ("content-type", "application/json"),
            ],
            br#"{"command":"inert-review-marker"}"#,
        )
        .unwrap();
        let response = app
            .oneshot(
                Request::post("/ohttp")
                    .body(Body::from(request.blob))
                    .unwrap(),
            )
            .await
            .unwrap();
        let outer = response.status();
        let body = axum::body::to_bytes(response.into_body(), 65536)
            .await
            .unwrap();
        if outer != StatusCode::OK {
            return outer.as_u16();
        }
        client_response(&request.ctx, &body).unwrap().status
    }

    let mut checks = 0;
    for secret in [&qr, &account, &paired] {
        let keys = Keys::derive(&unhex(secret).unwrap());
        for endpoint in [
            "/api/panes",
            "/api/tty/probe/input",
            "/api/ssh",
            "/api/update",
            "/api/internal/owned",
            "/api/pair/approve",
            "/api/pair/wait?id=other",
        ] {
            for path in [
                endpoint.to_string(),
                format!("{endpoint}/"),
                format!("/{endpoint}"),
                endpoint.replacen("api", "%61pi", 1),
                format!("/api/pair/request/../..{endpoint}"),
                format!("http://localhost{endpoint}"),
                format!("{endpoint}?id=other"),
                format!("{endpoint}%00"),
            ] {
                for method in ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"] {
                    assert_eq!(
                        send(app.clone(), &keys, &cfg, method, &path).await,
                        401,
                        "bootstrap credential dispatched {method} {path}"
                    );
                    checks += 1;
                }
            }
        }
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    // Positive controls distinguish actual authorization from a broken router.
    for (secret, path) in [(&qr, "/api/pair/request"), (&account, "/v1/oauth/pair")] {
        let keys = Keys::derive(&unhex(secret).unwrap());
        assert_eq!(send(app.clone(), &keys, &cfg, "POST", path).await, 204);
    }
    let paired_keys = Keys::derive(&unhex(&paired).unwrap());
    assert_eq!(
        send(
            app.clone(),
            &paired_keys,
            &cfg,
            "GET",
            &format!("/api/pair/wait?id={}", pending.pair_id)
        )
        .await,
        204
    );
    ctl.pair_approve(
        &pending.pair_id,
        pending.pin.as_deref().unwrap(),
        None,
        "owner",
        "socket",
    )
    .unwrap();
    let paired_id = ctl
        .candidates()
        .into_iter()
        .find(|c| c.secret == paired)
        .unwrap()
        .device_id;
    assert_eq!(
        send(app.clone(), &paired_keys, &cfg, "POST", "/api/panes").await,
        204
    );
    assert_eq!(calls.load(Ordering::SeqCst), 4);
    for secret in [&tunnel_secret, &local, &"22".repeat(32)] {
        let keys = Keys::derive(&unhex(secret).unwrap());
        assert_eq!(
            send(app.clone(), &keys, &cfg, "POST", "/api/panes").await,
            400
        );
    }
    ctl.revoke_device(&paired_id).unwrap();
    let keys = Keys::derive(&unhex(&paired).unwrap());
    assert_eq!(send(app, &keys, &cfg, "POST", "/api/panes").await, 400);
    assert_eq!(calls.load(Ordering::SeqCst), 4);
    assert_eq!(checks, 1176);
}
