use super::*;
use crate::ohttp::{attach, client_request, client_response, Gateway, StreamFrame, StreamReader};
use axum::{body::Body, http::Request, routing::get};
use http_body_util::BodyExt;
use std::time::Duration;
use tower::ServiceExt;

const TUNNEL: &str = "1111111111111111111111111111111111111111111111111111111111111111";

fn paired() -> (Ctl, Arc<Gateway>, String, String) {
    let hb = test_util::isolated();
    let (code, _) = hb.qr_code(None).unwrap();
    let start = hb
        .pair_request(
            "fixture",
            "test",
            "test",
            "relay",
            Some(&code),
            "",
            None,
            None,
        )
        .unwrap();
    hb.pair_approve(
        &start.pair_id,
        start.pin.as_deref().unwrap(),
        None,
        "fixture",
        "socket",
    )
    .unwrap();
    let secret = start.rekey.unwrap();
    let id = hb.devices()[0].device_id.clone();
    let gw = Gateway::new(TUNNEL, hb.clone()).unwrap();
    (hb, gw, id, secret)
}

fn request(gw: &Gateway, secret: &str, path: &str) -> crate::ohttp::ClientRequest {
    let key = aih_ohttp::Keys::derive(&aih_ohttp::unhex(secret).unwrap());
    let config =
        aih_ohttp::verify_record(&gw.id(), &gw.record_blob().unwrap().0, crate::ohttp::now())
            .unwrap()
            .key_config;
    client_request(
        &key,
        &config,
        "GET",
        path,
        &[("aih-rekey-ack", "durable-v1")],
        b"",
    )
    .unwrap()
}

fn outer(blob: Vec<u8>) -> Request<Body> {
    Request::post("/ohttp").body(Body::from(blob)).unwrap()
}

fn device(hb: &Ctl, id: &str) -> Device {
    hb.tokens
        .lock()
        .unwrap()
        .iter()
        .find(|d| d.device_id == id)
        .unwrap()
        .clone()
}

fn reload(hb: &Ctl) -> Ctl {
    let loaded = Ctl {
        token_path: hb.token_path.clone(),
        ..Ctl::default()
    };
    loaded.init_tokens().unwrap();
    loaded
}

fn make_rotation_due(hb: &Ctl, id: &str) {
    let mut table = hb.tokens.lock().unwrap();
    let d = table.iter_mut().find(|d| d.device_id == id).unwrap();
    d.created_at = now_millis() - 2 * ROTATE_AFTER_MS;
}

async fn exchange(app: &Router, gw: &Gateway, secret: &str) -> (u16, Option<String>) {
    let req = request(gw, secret, "/api/ping");
    let response = app.clone().oneshot(outer(req.blob)).await.unwrap();
    assert_eq!(
        response.status(),
        200,
        "authenticated errors must also be sealed"
    );
    let wire = response.into_body().collect().await.unwrap().to_bytes();
    let opened = client_response(&req.ctx, &wire).unwrap();
    let rekey = opened
        .headers
        .iter()
        .find(|(name, _)| name == "aih-rekey")
        .map(|(_, value)| value.split(',').next().unwrap().trim().to_string());
    (opened.status, rekey)
}

#[tokio::test]
async fn rotation_waits_for_key_use_and_survives_lost_response_and_restart() {
    let (hb, gw, id, old) = paired();
    make_rotation_due(&hb, &id);
    let app = attach(
        Router::new().route("/api/ping", get(|| async { "ok" })),
        gw.clone(),
    );
    // The first request which notices the age must offer the replacement.
    // Simulate losing that response: keep using the old credential.
    let (status, offered) = exchange(&app, &gw, &old).await;
    assert_eq!(status, 200);
    let proposed = offered.unwrap();
    let waiting = device(&hb, &id);
    assert_eq!(waiting.secret, old);
    assert_eq!(waiting.rotations, 0);
    assert_eq!(waiting.last_rotated_at, 0);
    assert!(waiting.prev.is_none());
    assert_eq!(
        waiting.prev_until, 0,
        "no expiry clock before acknowledgment"
    );

    // Even a key already 60 days old remains usable with the same proposal.
    // Neither restarting nor repeated manual requests can discard it.
    let hb = reload(&hb);
    let gw = Gateway::new(TUNNEL, hb.clone()).unwrap();
    let app = attach(
        Router::new().route("/api/ping", get(|| async { "ok" })),
        gw.clone(),
    );
    for _ in 0..3 {
        hb.expire_credentials();
        hb.rotate_device(&id).unwrap();
        hb.touch(&id, "");
        assert_eq!(
            exchange(&app, &gw, &old).await,
            (200, Some(proposed.clone()))
        );
        assert_eq!(device(&hb, &id).rotations, 0);
    }
    let before_ack = now_millis();
    assert_eq!(exchange(&app, &gw, &proposed).await, (200, None));
    let committed = device(&reload(&hb), &id);
    assert_eq!(committed.secret, proposed);
    assert_eq!(committed.prev.as_deref(), Some(old.as_str()));
    assert!(committed.next_secret.is_none());
    assert_eq!(committed.rotations, 1);
    assert!(committed.last_rotated_at >= before_ack);
    assert!(committed.prev_until >= before_ack + REKEY_GRACE_MS);
    // A response under the old key still repeats the current key during grace.
    assert_eq!(exchange(&app, &gw, &old).await, (200, Some(proposed)));
    assert_eq!(device(&hb, &id).rotations, 1);
}

#[test]
fn concurrent_rotation_requests_share_one_proposal_and_one_acknowledgment() {
    let (hb, _, id, old) = paired();
    make_rotation_due(&hb, &id);
    let gate = std::sync::Barrier::new(16);
    let offers = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..16)
            .map(|n| {
                let (hb, id, old, gate) = (&hb, &id, &old, &gate);
                scope.spawn(move || {
                    gate.wait();
                    if n % 2 == 0 {
                        hb.rotate_device(id).unwrap();
                    }
                    hb.credential_used(id, old, true).unwrap().unwrap()
                })
            })
            .collect();
        workers
            .into_iter()
            .map(|w| w.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert!(offers.iter().all(|s| s == &offers[0]));
    assert_eq!(device(&hb, &id).secret, old);
    assert_eq!(device(&hb, &id).rotations, 0);
    std::thread::scope(|scope| {
        for _ in 0..16 {
            let (hb, id, proposed, gate) = (&hb, &id, &offers[0], &gate);
            scope.spawn(move || {
                gate.wait();
                assert!(hb.credential_used(id, proposed, true).unwrap().is_none());
            });
        }
    });
    let committed = device(&reload(&hb), &id);
    assert_eq!(committed.secret, offers[0]);
    assert_eq!(committed.prev.as_deref(), Some(old.as_str()));
    assert_eq!(committed.rotations, 1);
}

#[test]
fn stream_presence_does_not_propose_or_acknowledge_rotation() {
    let (hb, _, id, old) = paired();
    make_rotation_due(&hb, &id);
    hb.touch(&id, "");
    assert!(device(&hb, &id).next_secret.is_none());
    hb.rotate_device(&id).unwrap();
    hb.touch(&id, "");
    assert_eq!(device(&hb, &id).secret, old);
    assert_eq!(device(&hb, &id).rotations, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_gateway_requests_offer_one_durable_replacement() {
    let (hb, gw, id, old) = paired();
    make_rotation_due(&hb, &id);
    let app = attach(
        Router::new().route("/api/ping", get(|| async { "ok" })),
        gw.clone(),
    );
    let gate = Arc::new(tokio::sync::Barrier::new(16));
    let mut requests = Vec::new();
    for _ in 0..16 {
        let (app, gw, old, gate) = (app.clone(), gw.clone(), old.clone(), gate.clone());
        requests.push(tokio::spawn(async move {
            gate.wait().await;
            exchange(&app, &gw, &old).await
        }));
    }
    let mut offers = Vec::new();
    for request in requests {
        let (status, offer) = request.await.unwrap();
        assert_eq!(status, 200);
        offers.push(offer.unwrap());
    }
    assert!(offers.iter().all(|s| s == &offers[0]));
    assert_eq!(device(&hb, &id).rotations, 0);
    assert_eq!(
        device(&reload(&hb), &id).next_secret.as_deref(),
        Some(offers[0].as_str())
    );
    assert_eq!(exchange(&app, &gw, &offers[0]).await, (200, None));
    assert_eq!(device(&hb, &id).rotations, 1);
}

#[tokio::test]
async fn previous_key_gets_latest_proposal_but_cannot_acknowledge_it() {
    let (hb, gw, id, old) = paired();
    let app = attach(
        Router::new().route("/api/ping", get(|| async { "ok" })),
        gw.clone(),
    );
    hb.rotate_device(&id).unwrap();
    let first = exchange(&app, &gw, &old).await.1.unwrap();
    assert_eq!(exchange(&app, &gw, &first).await, (200, None));
    hb.rotate_device(&id).unwrap();
    let second = exchange(&app, &gw, &old).await.1.unwrap();
    assert_ne!(second, first);
    assert_eq!(
        exchange(&app, &gw, &first).await,
        (200, Some(second.clone()))
    );
    assert_eq!(device(&hb, &id).rotations, 1);
    assert_eq!(exchange(&app, &gw, &second).await, (200, None));
    let row = device(&hb, &id);
    assert_eq!(row.rotations, 2);
    assert_eq!(row.prev.as_deref(), Some(first.as_str()));
    let expired = request(&gw, &old, "/api/ping");
    assert_eq!(
        app.oneshot(outer(expired.blob)).await.unwrap().status(),
        400
    );
}

#[tokio::test]
async fn stream_headers_offer_rotation_and_a_new_stream_can_acknowledge_it() {
    let (hb, gw, id, old) = paired();
    make_rotation_due(&hb, &id);
    let app = attach(
        Router::new().route(
            "/api/events",
            get(|| async {
                axum::response::Sse::new(futures_util::stream::iter([Ok::<
                    _,
                    std::convert::Infallible,
                >(
                    axum::response::sse::Event::default().data("ready"),
                )]))
            }),
        ),
        gw.clone(),
    );
    let req = request(&gw, &old, "/api/events");
    let response = app.clone().oneshot(outer(req.blob)).await.unwrap();
    let wire = response.into_body().collect().await.unwrap().to_bytes();
    let mut reader = StreamReader::new(&req.ctx);
    let proposed = reader
        .push(&wire)
        .unwrap()
        .into_iter()
        .find_map(|frame| match frame {
            StreamFrame::Head { status, headers } => {
                assert_eq!(status, 200);
                headers
                    .into_iter()
                    .find(|(name, _)| name == "aih-rekey")
                    .map(|(_, value)| value.split(',').next().unwrap().to_string())
            }
            _ => None,
        })
        .unwrap();
    reader.finish().unwrap();
    assert_eq!(device(&hb, &id).rotations, 0);
    let req = request(&gw, &proposed, "/api/events");
    assert_eq!(app.oneshot(outer(req.blob)).await.unwrap().status(), 200);
    assert_eq!(device(&reload(&hb), &id).rotations, 1);
}

#[tokio::test]
async fn rotation_storage_failure_preserves_access_without_publishing_keys() {
    let (hb, gw, id, old) = paired();
    make_rotation_due(&hb, &id);
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = calls.clone();
    let app = attach(
        Router::new().route(
            "/api/ping",
            get(move || {
                counted.fetch_add(1, Ordering::SeqCst);
                async { "ok" }
            }),
        ),
        gw.clone(),
    );
    let backup = hb.token_path.with_extension("backup");
    std::fs::rename(&hb.token_path, &backup).unwrap();
    std::fs::create_dir(&hb.token_path).unwrap();
    assert_eq!(exchange(&app, &gw, &old).await, (200, None));
    assert!(device(&hb, &id).next_secret.is_none());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    std::fs::remove_dir(&hb.token_path).unwrap();
    std::fs::rename(&backup, &hb.token_path).unwrap();
    let proposed = exchange(&app, &gw, &old).await.1.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    std::fs::rename(&hb.token_path, &backup).unwrap();
    std::fs::create_dir(&hb.token_path).unwrap();
    assert_eq!(exchange(&app, &gw, &proposed).await, (200, None));
    let waiting = device(&hb, &id);
    assert_eq!(waiting.secret, old);
    assert_eq!(waiting.next_secret.as_deref(), Some(proposed.as_str()));
    assert_eq!(waiting.rotations, 0);
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    std::fs::remove_dir(&hb.token_path).unwrap();
    std::fs::rename(&backup, &hb.token_path).unwrap();
    let restarted = reload(&hb);
    assert_eq!(
        device(&restarted, &id).next_secret.as_deref(),
        Some(proposed.as_str())
    );
    assert_eq!(exchange(&app, &gw, &proposed).await, (200, None));
    assert_eq!(device(&reload(&hb), &id).rotations, 1);
    assert_eq!(calls.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn revocation_removes_both_current_and_unacknowledged_keys() {
    let (hb, gw, id, old) = paired();
    hb.rotate_device(&id).unwrap();
    let proposed = hb.credential_used(&id, &old, true).unwrap().unwrap();
    let app = attach(
        Router::new().route("/api/ping", get(|| async { "ok" })),
        gw.clone(),
    );
    assert_eq!(
        exchange(&app, &gw, &old).await,
        (200, Some(proposed.clone()))
    );
    hb.revoke_device(&id).unwrap();
    assert!(hb.credential_used(&id, &old, true).is_err());
    for secret in [&old, &proposed] {
        let req = request(&gw, secret, "/api/ping");
        assert_eq!(
            app.clone().oneshot(outer(req.blob)).await.unwrap().status(),
            400
        );
    }
    assert!(reload(&hb).devices().is_empty());
}

#[test]
fn existing_credentials_load_without_a_rotation_proposal() {
    let (hb, _, id, old) = paired();
    let mut stored: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&hb.token_path).unwrap()).unwrap();
    for row in stored.as_array_mut().unwrap() {
        row.as_object_mut().unwrap().remove("next_secret");
    }
    write_tokens(&hb.token_path, &serde_json::to_vec(&stored).unwrap()).unwrap();
    let loaded = device(&reload(&hb), &id);
    assert_eq!(loaded.secret, old);
    assert!(loaded.next_secret.is_none());
}

#[tokio::test]
async fn cached_previous_key_expires_without_another_table_mutation() {
    let (hb, gw, id, old) = paired();
    hb.rotate_device(&id).unwrap();
    let current = hb.credential_used(&id, &old, true).unwrap().unwrap();
    hb.credential_used(&id, &current, true).unwrap();
    let deadline = now_millis() + 500;
    hb.tokens
        .lock()
        .unwrap()
        .iter_mut()
        .find(|d| d.device_id == id)
        .unwrap()
        .prev_until = deadline;
    let app = attach(
        Router::new().route("/api/ping", get(|| async { "ok" })),
        gw.clone(),
    );
    let warm = request(&gw, &old, "/api/ping");
    let response = app.clone().oneshot(outer(warm.blob)).await.unwrap();
    assert_eq!(response.status(), 200);
    let wire = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(client_response(&warm.ctx, &wire).unwrap().status, 200);
    tokio::time::sleep(Duration::from_millis(
        deadline.saturating_sub(now_millis()) + 10,
    ))
    .await;
    let expired = request(&gw, &old, "/api/ping");
    assert_eq!(
        app.clone()
            .oneshot(outer(expired.blob))
            .await
            .unwrap()
            .status(),
        400
    );
    let live = request(&gw, &current, "/api/ping");
    let response = app.oneshot(outer(live.blob)).await.unwrap();
    let wire = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(client_response(&live.ctx, &wire).unwrap().body, b"ok");
}

#[tokio::test]
async fn cached_pending_key_expires_without_another_table_mutation() {
    let hb = test_util::isolated();
    let (code, _) = hb.qr_code(None).unwrap();
    let start = hb
        .pair_request(
            "pending",
            "test",
            "test",
            "relay",
            Some(&code),
            "",
            None,
            None,
        )
        .unwrap();
    let deadline = now_millis() + 500;
    hb.pending
        .lock()
        .unwrap()
        .get_mut(&start.pair_id)
        .unwrap()
        .created = deadline - PAIR_TTL_MS;
    let gw = Gateway::new(TUNNEL, hb).unwrap();
    let app = attach(
        Router::new().route("/api/ping", get(|| async { "ok" })),
        gw.clone(),
    );
    let key = start.rekey.unwrap();
    let warm = request(&gw, &key, "/api/ping");
    // Recognized but scoped to pair/wait, so the denial is sealed.
    let response = app.clone().oneshot(outer(warm.blob)).await.unwrap();
    assert_eq!(response.status(), 200);
    let wire = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(client_response(&warm.ctx, &wire).unwrap().status, 401);
    tokio::time::sleep(Duration::from_millis(
        deadline.saturating_sub(now_millis()) + 10,
    ))
    .await;
    let expired = request(&gw, &key, "/api/ping");
    assert_eq!(
        app.oneshot(outer(expired.blob)).await.unwrap().status(),
        400
    );
}

#[tokio::test]
async fn cached_qr_key_expires_after_five_minutes_without_another_table_mutation() {
    let hb = test_util::isolated();
    let (id, key) = hb.qr_code(None).unwrap();
    let deadline = now_millis() + 500;
    hb.tokens
        .lock()
        .unwrap()
        .iter_mut()
        .find(|d| d.device_id == id)
        .unwrap()
        .created_at = deadline - 5 * 60_000;
    let gw = Gateway::new(TUNNEL, hb).unwrap();
    let app = attach(Router::new(), gw.clone());
    let warm = request(&gw, &key, "/api/ping");
    let response = app.clone().oneshot(outer(warm.blob)).await.unwrap();
    assert_eq!(response.status(), 200);
    let wire = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(client_response(&warm.ctx, &wire).unwrap().status, 401);
    tokio::time::sleep(Duration::from_millis(
        deadline.saturating_sub(now_millis()) + 10,
    ))
    .await;
    let expired = request(&gw, &key, "/api/ping");
    assert_eq!(
        app.oneshot(outer(expired.blob)).await.unwrap().status(),
        400
    );
}

async fn next_event(body: &mut Body, reader: &mut StreamReader) -> String {
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let bytes = body.frame().await.unwrap().unwrap().into_data().unwrap();
            for frame in reader.push(&bytes).unwrap() {
                if let StreamFrame::Body(bytes) = frame {
                    if !bytes.is_empty() {
                        return String::from_utf8(bytes).unwrap();
                    }
                }
            }
        }
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn revocation_cancels_idle_ohttp_stream_and_drops_upstream() {
    let (hb, gw, id, secret) = paired();
    let (send, _) = tokio::sync::broadcast::channel::<&'static str>(8);
    let publisher = send.clone();
    let inner = Router::new().route("/api/events", get(move || {
        let mut receive = publisher.subscribe();
        async move {
            axum::response::Sse::new(async_stream::stream! {
                while let Ok(text) = receive.recv().await {
                    yield Ok::<_, std::convert::Infallible>(axum::response::sse::Event::default().data(text));
                }
            })
        }
    }));
    let app = attach(inner, gw.clone());
    let req = request(&gw, &secret, "/api/events");
    let mut body = app
        .clone()
        .oneshot(outer(req.blob))
        .await
        .unwrap()
        .into_body();
    let mut reader = StreamReader::new(&req.ctx);
    send.send("before revocation").unwrap();
    assert!(next_event(&mut body, &mut reader)
        .await
        .contains("before revocation"));
    // Rotation changes keys, but the device remains authorized.
    hb.rotate_device(&id).unwrap();
    send.send("after rotation").unwrap();
    assert!(next_event(&mut body, &mut reader)
        .await
        .contains("after rotation"));
    let waiting = tokio::spawn(async move { body.frame().await });
    tokio::task::yield_now().await;
    hb.revoke_device(&id).unwrap();
    assert!(tokio::time::timeout(Duration::from_secs(2), waiting)
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .is_err());
    assert!(
        reader.finish().is_err(),
        "revocation must not seal a clean EOF"
    );
    assert_eq!(send.receiver_count(), 0);
    let fresh = request(&gw, &secret, "/api/events");
    assert_eq!(app.oneshot(outer(fresh.blob)).await.unwrap().status(), 400);
}

#[tokio::test]
async fn direct_stream_revocation_is_per_device_and_checks_before_first_poll() {
    let (hb, _, id, secret) = paired();
    // A listener-issued credential uses the same device lifecycle.
    let other = {
        let mut table = hb.tokens.lock().unwrap();
        let row = table.iter_mut().find(|d| d.device_id == id).unwrap();
        row.origin = DeviceOrigin::Local;
        let mut other = row.clone();
        other.device_id = "other-device".into();
        other.secret = crate::tunnel::new_secret().unwrap();
        table.push(other.clone());
        other
    };
    let app = hb.authenticated_router(Router::new().route(
        "/api/events",
        get(|| async {
            Body::from_stream(async_stream::stream! {
                yield Ok::<_, std::io::Error>(bytes::Bytes::from_static(b"first"));
                std::future::pending::<()>().await;
            })
        }),
    ));
    let open = |token: String| {
        app.clone().oneshot(
            Request::get("/api/events")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
    };
    let mut active = open(secret.clone()).await.unwrap().into_body();
    let mut not_polled = open(secret.clone()).await.unwrap().into_body();
    let mut unaffected = open(other.secret).await.unwrap().into_body();
    let cookie = app
        .clone()
        .oneshot(
            Request::get("/api/events")
                .header("cookie", format!("aiherd={secret}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        cookie.status(),
        401,
        "host-wide cookies cannot authenticate a listener"
    );
    assert!(active.frame().await.unwrap().is_ok());
    hb.revoke_device(&id).unwrap();
    for body in [&mut active, &mut not_polled] {
        assert!(tokio::time::timeout(Duration::from_secs(2), body.frame())
            .await
            .unwrap()
            .unwrap()
            .is_err());
    }
    assert!(unaffected.frame().await.unwrap().is_ok());
    assert_eq!(open(secret).await.unwrap().status(), 401);
}

#[tokio::test]
async fn proposed_key_without_durable_ack_never_retires_the_saved_key() {
    let (hb, gw, id, old) = paired();
    hb.rotate_device(&id).unwrap();
    let proposed = device(&hb, &id).next_secret.unwrap();
    let app = attach(
        Router::new().route(
            "/api/ping",
            get(|headers: axum::http::HeaderMap| async move {
                assert!(
                    !headers.contains_key("aih-rekey-ack"),
                    "transport assertion must not reach application routes"
                );
                "ok"
            }),
        ),
        gw.clone(),
    );
    let keys = aih_ohttp::Keys::derive(&aih_ohttp::unhex(&proposed).unwrap());
    let cfg = aih_ohttp::verify_record(&gw.id(), &gw.record_blob().unwrap().0, crate::ohttp::now())
        .unwrap()
        .key_config;
    for header in [vec![], vec![("aih-rekey-ack", "unknown-version")]] {
        let req = client_request(&keys, &cfg, "GET", "/api/ping", &header, b"").unwrap();
        let response = app.clone().oneshot(outer(req.blob)).await.unwrap();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(client_response(&req.ctx, &body).unwrap().status, 200);
        let row = device(&hb, &id);
        assert_eq!(row.secret, old);
        assert_eq!(row.rotations, 0);
        assert_eq!(row.prev_until, 0);
    }
    assert_eq!(device(&reload(&hb), &id).secret, old);
    assert_eq!(exchange(&app, &gw, &old).await.0, 200);
    assert_eq!(exchange(&app, &gw, &proposed).await.0, 200);
    assert_eq!(device(&hb, &id).rotations, 1);
}

#[test]
fn failed_reload_preserves_the_existing_table_and_the_unreadable_record() {
    let (hb, _, id, old) = paired();
    write_tokens(&hb.token_path, b"{incomplete").unwrap();
    assert!(hb.init_tokens().is_err());
    assert_eq!(device(&hb, &id).secret, old);
    assert_eq!(std::fs::read(&hb.token_path).unwrap(), b"{incomplete");
}

#[test]
fn a_device_name_cannot_trigger_legacy_credential_cleanup() {
    let (hb, _, id, old) = paired();
    hb.tokens
        .lock()
        .unwrap()
        .iter_mut()
        .find(|d| d.device_id == id)
        .unwrap()
        .name = format!("{TOFU_NAME} phone");
    let local = hb
        .mint_token(&format!("{TOFU_NAME} laptop"), "test")
        .unwrap();
    let mut legacy = hb
        .tokens
        .lock()
        .unwrap()
        .iter()
        .find(|d| d.secret == local)
        .unwrap()
        .clone();
    legacy.device_id = "legacy-orphan".into();
    legacy.secret = "55".repeat(32);
    legacy.prov.approved_at = 0;
    hb.tokens.lock().unwrap().push(legacy);
    hb.save_tokens().unwrap();
    let loaded = reload(&hb);
    assert!(!loaded
        .tokens
        .lock()
        .unwrap()
        .iter()
        .any(|d| d.device_id == "legacy-orphan"));
    assert_eq!(device(&loaded, &id).secret, old);
    assert!(loaded
        .tokens
        .lock()
        .unwrap()
        .iter()
        .any(|d| d.secret == local));
}

async fn sealed(
    app: &Router,
    gw: &Gateway,
    secret: &str,
    method: &str,
    path: &str,
) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let key = aih_ohttp::Keys::derive(&aih_ohttp::unhex(secret).unwrap());
    let config =
        aih_ohttp::verify_record(&gw.id(), &gw.record_blob().unwrap().0, crate::ohttp::now())
            .unwrap()
            .key_config;
    let req = client_request(&key, &config, method, path, &[], b"").unwrap();
    let response = app.clone().oneshot(outer(req.blob)).await.unwrap();
    assert_eq!(response.status(), 200);
    let wire = response.into_body().collect().await.unwrap().to_bytes();
    let opened = client_response(&req.ctx, &wire).unwrap();
    (opened.status, opened.headers, opened.body)
}

#[tokio::test]
async fn invite_responses_never_carry_the_canonical_location() {
    use axum::routing::post;
    let (hb, gw, _, device) = paired();
    let app = attach(
        Router::new()
            .route("/api/ping", get(|| async { "ok" }))
            .route("/api/pair/request", post(|| async { "ok" }))
            .route("/api/pair/wait", get(|| async { "ok" }))
            .route("/api/invite/grant", post(|| async { "ok" })),
        gw.clone(),
    );
    let located = |headers: &[(String, String)]| headers.iter().any(|(n, _)| n == "aih-location");
    let (status, headers, _) = sealed(&app, &gw, &device, "GET", "/api/ping").await;
    assert_eq!(status, 200);
    assert!(located(&headers), "a paired device does get the record");

    let (code_id, code) = hb.invite_code(None).unwrap();
    let private =
        |step: &'static str, expected: u16, got: (u16, Vec<(String, String)>, Vec<u8>)| {
            let (status, headers, body) = got;
            assert_eq!(status, expected, "{step}");
            assert!(!located(&headers), "{step}: location header");
            let id = gw.id();
            assert!(
                headers.iter().all(|(_, v)| !v.contains(&id))
                    && !String::from_utf8_lossy(&body).contains(&id),
                "{step}: canonical id"
            );
        };
    private(
        "ask",
        200,
        sealed(&app, &gw, &code, "POST", "/api/pair/request").await,
    );
    let started = hb
        .pair_request(
            "box",
            "linux",
            "aih",
            "relay",
            Some(&code_id),
            "",
            None,
            None,
        )
        .unwrap();
    assert!(started.canonical_id.is_none());
    let minted = started.rekey.clone().unwrap();
    let wait = format!("/api/pair/wait?id={}", started.pair_id);
    private("wait", 200, sealed(&app, &gw, &minted, "GET", &wait).await);
    private(
        "pending refusal",
        401,
        sealed(&app, &gw, &minted, "GET", "/api/ping").await,
    );
    hb.pair_approve(
        &started.pair_id,
        started.pin.as_deref().unwrap(),
        None,
        "Mac",
        "socket",
    )
    .unwrap();
    private(
        "grant",
        200,
        sealed(&app, &gw, &minted, "POST", "/api/invite/grant").await,
    );
    private(
        "approved wait refusal",
        401,
        sealed(&app, &gw, &minted, "GET", &wait).await,
    );
    private(
        "grant refusal",
        401,
        sealed(&app, &gw, &minted, "GET", "/api/ping").await,
    );
    private(
        "spent code refusal",
        401,
        sealed(&app, &gw, &code, "POST", "/api/pair/request").await,
    );
}
