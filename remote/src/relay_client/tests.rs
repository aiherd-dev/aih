use super::*;

#[test]
fn local_dial_final_async_owner_shuts_down_without_panicking_or_retaining_tasks() {
    struct Dropped(std::sync::mpsc::Sender<()>);
    impl Drop for Dropped {
        fn drop(&mut self) {
            let _ = self.0.send(());
        }
    }
    let dial = Arc::new(Dial::local("http://127.0.0.1:1").unwrap());
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (dropped_tx, dropped_rx) = std::sync::mpsc::channel();
    dial.local.as_ref().unwrap().runtime().spawn(async move {
        let _guard = Dropped(dropped_tx);
        started_tx.send(()).unwrap();
        std::future::pending::<()>().await;
    });
    started_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .unwrap();
    // Matches run_connect: its async bridge owns the final local dial Arc.
    let outer = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    outer.block_on(async move { drop(dial) });
    dropped_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .unwrap();
}

#[test]
fn percent_decoding_preserves_malformed_unicode_escapes_without_panicking() {
    for input in ["%€", "%a€", "%😀", "€%", "é%a", "%", "%A", "%zz", "%é"] {
        assert_eq!(pct_decode(input), input);
    }
    assert_eq!(pct_decode("caf%C3%A9%2F%E2%82%AC"), "café/€");
    assert_eq!(pct_decode("%€%41%a😀%2f"), "%€A%a😀/");
    assert_eq!(pct_decode("%FF"), "\u{fffd}");
    assert_eq!(
        relay_base("https://web.aiherd.dev/#p=%€").as_deref(),
        Some("https://%€")
    );
}

async fn refusing_relay(
    record: Vec<u8>,
    status: u16,
    received: Arc<Mutex<Vec<Vec<u8>>>>,
) -> (String, tokio::task::JoinHandle<()>) {
    test_relay(record, status, received, None).await
}

async fn test_relay(
    record: Vec<u8>,
    status: u16,
    received: Arc<Mutex<Vec<Vec<u8>>>>,
    probe_keys: Option<(Keys, aih_ohttp::PrivateKey)>,
) -> (String, tokio::task::JoinHandle<()>) {
    use axum::{
        body::Bytes,
        routing::{get, post},
        Router,
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let probe_keys = probe_keys.map(Arc::new);
    let router = Router::new()
        .route(
            "/v1/reg/{id}",
            get(move || {
                let record = record.clone();
                async move { record }
            }),
        )
        .route(
            "/v1/q/{id}",
            post(move |body: Bytes| {
                use axum::response::IntoResponse;
                let proof = probe_keys.as_ref().and_then(|keys| {
                    let (_, plain, ctx) =
                        aih_ohttp::decapsulate_any(&[&keys.0], &[(1, &keys.1)], &body).ok()?;
                    let msg = bhttp::Message::read_bhttp(&mut std::io::Cursor::new(plain)).ok()?;
                    if msg.control().path() != Some(b"/api/health".as_slice()) {
                        return None;
                    }
                    let mut reply =
                        bhttp::Message::response(bhttp::StatusCode::try_from(200u64).unwrap());
                    reply.write_content(b"healthy");
                    let mut plaintext = Vec::new();
                    reply
                        .write_bhttp(bhttp::Mode::KnownLength, &mut plaintext)
                        .unwrap();
                    Some(aih_ohttp::encapsulate_response(&ctx, &plaintext).unwrap())
                });
                if let Some(proof) = proof {
                    return std::future::ready(proof.into_response());
                }
                received.lock().unwrap().push(body.to_vec());
                std::future::ready(
                    axum::http::StatusCode::from_u16(status)
                        .unwrap()
                        .into_response(),
                )
            }),
        );
    let task = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    (url, task)
}

fn test_record() -> (Vec<u8>, String, Vec<u8>) {
    let secret = vec![42; 32];
    let keys = Keys::derive(&secret);
    let (_, pk) = aih_ohttp::gen_kem_keypair();
    let record = aih_ohttp::sign_record(
        &keys,
        &aih_ohttp::Record {
            seq: 1,
            expiry: Dial::now() + 60,
            key_config: aih_ohttp::key_config(1, &pk),
        },
    );
    (secret, keys.id(), record)
}

#[tokio::test]
async fn pinned_directory_discovers_a_new_relay_for_cold_and_warm_clients() {
    use axum::{
        body::Bytes,
        routing::{get, post},
        Router,
    };
    for cached_key in [false, true] {
        let secret = aih_ohttp::unhex(&crate::tunnel::new_secret().unwrap()).unwrap();
        let keys = Keys::derive(&secret);
        let id = keys.id();
        let (sk, pk) = aih_ohttp::gen_kem_keypair();
        let key_config = aih_ohttp::key_config(1, &pk);
        let record = aih_ohttp::sign_record(
            &keys,
            &aih_ohttp::Record {
                seq: 1,
                expiry: Dial::now() + 60,
                key_config: key_config.clone(),
            },
        );
        let received = Arc::new(Mutex::new(Vec::new()));
        let (replacement, replacement_task) =
            test_relay(record, 409, received.clone(), Some((keys, sk))).await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let original = format!("http://{}", listener.local_addr().unwrap());
        let signing = Keys::derive(&[77; 32]);
        let mut location = aih_swarm::location::Location {
            sequence: 1,
            expiry: Dial::now() + 90,
            body: aih_swarm::location::Body {
                version: 1,
                swarm: aih_swarm::namespace(None),
                herd: id.clone(),
                issued: Dial::now(),
                min_protocol: 1,
                max_protocol: 1,
                relays: vec![original.clone()],
            },
        };
        let old = aih_swarm::location::sign(&signing.sig, &location).unwrap();
        location.sequence = 2;
        location.body.relays = vec![replacement.clone()];
        let updated = aih_swarm::location::sign(&signing.sig, &location).unwrap();
        let received_old = received.clone();
        let router = Router::new()
            // An available directory peer can still serve unusable key metadata.
            .route("/v1/reg/{id}", get(|| async { "invalid cached record" }))
            .route(
                "/v1/loc/{key}",
                get(move || {
                    let blob = updated.clone();
                    async move { blob }
                }),
            )
            .route(
                "/v1/q/{id}",
                post(move |body: Bytes| {
                    received_old.lock().unwrap().push(body.to_vec());
                    async { axum::http::StatusCode::BAD_GATEWAY }
                }),
            );
        let directory_task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        tokio::task::spawn_blocking(move || {
            let dial = Dial::new(Creds {
                profile: None,
                base: original,
                id,
                secret,
                store: None,
            });
            // Model a pin learned in a prior decrypted herd response.
            dial.authenticated_headers(&[(
                crate::ohttp::LOCATION_HEADER.into(),
                aih_ohttp::hex(&old),
            )])
            .unwrap();
            assert!(!dial.order().contains(&replacement));
            if cached_key {
                *dial.key_cfg.lock().unwrap() = Some(key_config);
            }
            assert!(dial
                .post("/mutate", &[], b"once")
                .unwrap_err()
                .to_string()
                .contains("409"));
            assert_eq!(dial.location_routes(), vec![replacement.clone()]);
            assert_eq!(
                dial.current_relay(),
                cached_key.then_some(replacement),
                "only the warm client's authenticated recovery probe promotes a route"
            );
        })
        .await
        .unwrap();
        let requests = received.lock().unwrap();
        assert_eq!(requests.len(), if cached_key { 2 } else { 1 });
        if cached_key {
            assert_eq!(
                requests[0], requests[1],
                "directory fallback resealed a mutation"
            );
        }
        directory_task.abort();
        replacement_task.abort();
    }
}

#[tokio::test]
async fn recovery_waiters_share_a_proof_and_cancel_the_losing_probe() {
    use tokio::io::AsyncReadExt;
    let secret = aih_ohttp::unhex(&crate::tunnel::new_secret().unwrap()).unwrap();
    let keys = Keys::derive(&secret);
    let id = keys.id();
    let (sk, pk) = aih_ohttp::gen_kem_keypair();
    let record = aih_ohttp::sign_record(
        &keys,
        &aih_ohttp::Record {
            seq: 1,
            expiry: Dial::now() + 60,
            key_config: aih_ohttp::key_config(1, &pk),
        },
    );
    let (good, task) = test_relay(
        record,
        409,
        Arc::new(Mutex::new(Vec::new())),
        Some((keys, sk)),
    )
    .await;
    let slow = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow_url = format!("http://{}", slow.local_addr().unwrap());
    let closed = tokio::spawn(async move {
        let (mut stream, _) = slow.accept().await.unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await.unwrap();
        assert!(bytes.starts_with(b"GET /v1/reg/"));
    });
    let failed = "http://127.0.0.1:1".to_string();
    let mut dial = Dial::new(Creds {
        profile: None,
        base: failed.clone(),
        id,
        secret,
        store: None,
    });
    dial.bases = vec![failed.clone(), slow_url, good.clone()];
    let generations: Vec<_> = (0..8)
        .map(|_| dial.health.lock().unwrap().attempt())
        .collect();
    let started = std::time::Instant::now();
    tokio::task::spawn_blocking(move || {
        let barrier = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            let threads: Vec<_> = generations
                .into_iter()
                .map(|generation| {
                    let (dial, failed, good, barrier) = (&dial, &failed, &good, &barrier);
                    scope.spawn(move || {
                        barrier.wait();
                        assert_eq!(dial.recover(failed, generation).as_ref(), Some(good));
                    })
                })
                .collect();
            for thread in threads {
                thread.join().unwrap();
            }
        });
        assert_eq!(dial.recovery_campaigns(), 1);
        assert_eq!(dial.current_relay(), Some(good));
    })
    .await
    .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(1), closed)
        .await
        .unwrap()
        .unwrap();
    assert!(
        started.elapsed() < std::time::Duration::from_millis(1500),
        "winner waited for losing probe's two-second deadline"
    );
    task.abort();
}

#[tokio::test]
async fn recovery_tries_remaining_known_candidates_without_a_directory_update() {
    let secret = aih_ohttp::unhex(&crate::tunnel::new_secret().unwrap()).unwrap();
    let keys = Keys::derive(&secret);
    let id = keys.id();
    let (sk, pk) = aih_ohttp::gen_kem_keypair();
    let record = aih_ohttp::sign_record(
        &keys,
        &aih_ohttp::Record {
            seq: 1,
            expiry: Dial::now() + 60,
            key_config: aih_ohttp::key_config(1, &pk),
        },
    );
    let received = Arc::new(Mutex::new(Vec::new()));
    let (a, ta) = refusing_relay(record.clone(), 503, received.clone()).await;
    let (b, tb) = refusing_relay(record.clone(), 503, received.clone()).await;
    let (good, tg) = test_relay(record, 409, received, Some((keys, sk))).await;
    tokio::task::spawn_blocking(move || {
        let failed = "http://127.0.0.1:1".to_string();
        let mut dial = Dial::new(Creds {
            profile: None,
            base: failed.clone(),
            id,
            secret,
            store: None,
        });
        dial.bases = vec![failed.clone(), a, b, good.clone()];
        let generation = dial.health.lock().unwrap().attempt();
        assert_eq!(dial.recover(&failed, generation), Some(good));
        assert_eq!(dial.recovery_campaigns(), 1);
    })
    .await
    .unwrap();
    ta.abort();
    tb.abort();
    tg.abort();
}

#[tokio::test]
async fn recovery_refuses_unsigned_http_and_bounds_a_silent_peer() {
    use axum::{
        routing::{get, post},
        Router,
    };
    use tokio::io::AsyncReadExt;
    let (secret, id, record) = test_record();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fake_url = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new()
        .route(
            "/v1/reg/{id}",
            get(move || {
                let r = record.clone();
                async move { r }
            }),
        )
        .route(
            "/v1/q/{id}",
            post(|| async { "healthy but not authenticated" }),
        );
    let fake = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let slow = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow_url = format!("http://{}", slow.local_addr().unwrap());
    let closed = tokio::spawn(async move {
        let (mut stream, _) = slow.accept().await.unwrap();
        stream.read_to_end(&mut Vec::new()).await.unwrap();
    });
    let start = std::time::Instant::now();
    let result = tokio::task::spawn_blocking(move || {
        crate::relay_recovery::candidates(vec![fake_url, slow_url], &secret, &id)
    })
    .await
    .unwrap();
    assert!(result.winner.is_none());
    assert_eq!(result.failed.len(), 2);
    tokio::time::timeout(std::time::Duration::from_secs(1), closed)
        .await
        .unwrap()
        .unwrap();
    assert!(start.elapsed() < std::time::Duration::from_secs(3));
    fake.abort();
}

#[tokio::test]
async fn outer_refusals_never_reseal_a_mutation_or_promote_a_route() {
    for status in [400, 409] {
        let (secret, id, record) = test_record();
        let received = Arc::new(Mutex::new(Vec::new()));
        let (base, task) = refusing_relay(record, status, received.clone()).await;
        tokio::task::spawn_blocking(move || {
            let dial = Dial::new(Creds {
                profile: None,
                base,
                id,
                secret,
                store: None,
            });
            assert!(dial.post("/mutate", &[], b"once").is_err());
            assert!(
                dial.current_relay().is_none(),
                "a signed record is not live herd proof"
            );
        })
        .await
        .unwrap();
        assert_eq!(
            received.lock().unwrap().len(),
            1,
            "status {status} resealed the mutation"
        );
        task.abort();
    }
}

#[tokio::test]
async fn retry_after_lost_response_preserves_the_envelope_and_honors_replay_refusal() {
    let (secret, id, record) = test_record();
    let received = Arc::new(Mutex::new(Vec::new()));
    let (a, ta) = refusing_relay(record.clone(), 502, received.clone()).await;
    let (b, tb) = refusing_relay(record, 409, received.clone()).await;
    tokio::task::spawn_blocking(move || {
        let mut dial = Dial::new(Creds {
            profile: None,
            base: a.clone(),
            id,
            secret,
            store: None,
        });
        dial.bases = vec![a, b];
        assert!(dial
            .post("/mutate", &[], b"once")
            .unwrap_err()
            .to_string()
            .contains("409"));
        assert!(dial.current_relay().is_none());
    })
    .await
    .unwrap();
    let requests = received.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(
        requests[0], requests[1],
        "fallback must not create a fresh nonce"
    );
    ta.abort();
    tb.abort();
}

#[tokio::test]
async fn transfer_size_budget_exhaustion_does_not_poison_unattempted_relays() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let secret = aih_ohttp::unhex(&crate::tunnel::new_secret().unwrap()).unwrap();
    let keys = Keys::derive(&secret);
    let id = keys.id();
    let (_, public_key) = aih_ohttp::gen_kem_keypair();
    let record = aih_ohttp::sign_record(
        &keys,
        &aih_ohttp::Record {
            seq: 1,
            expiry: Dial::now() + 60,
            key_config: aih_ohttp::key_config(1, &public_key),
        },
    );
    let backup_requests = Arc::new(Mutex::new(Vec::new()));
    let (backup, backup_server) =
        refusing_relay(record.clone(), 409, backup_requests.clone()).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let first = format!("http://{}", listener.local_addr().unwrap());
    let first_posts = Arc::new(AtomicUsize::new(0));
    let trickled_bytes = Arc::new(AtomicUsize::new(0));
    let posts = first_posts.clone();
    let trickles = trickled_bytes.clone();
    // This is an HTTP fixture, not a herd. An unfinished header keeps the raw
    // TCP clock advancing without setting received_head. Tricking a response
    // body instead would exercise the pre-existing no-replay-after-headers
    // branch and would not catch an expired budget poisoning backup routes.
    let first_server = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            socket.set_nodelay(true).unwrap();
            let (record, posts, trickles) = (record.clone(), posts.clone(), trickles.clone());
            connections.spawn(async move {
                let mut request = Vec::new();
                let header_end = loop {
                    let mut chunk = [0u8; 4096];
                    let count = socket.read(&mut chunk).await.unwrap();
                    assert_ne!(count, 0, "request closed before its headers");
                    request.extend_from_slice(&chunk[..count]);
                    if let Some(end) = request.windows(4).position(|s| s == b"\r\n\r\n") {
                        break end + 4;
                    }
                    assert!(request.len() < 65536);
                };
                if request.starts_with(b"GET /v1/reg/") {
                    let headers = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        record.len()
                    );
                    socket.write_all(headers.as_bytes()).await.unwrap();
                    socket.write_all(&record).await.unwrap();
                    return;
                }
                assert!(request.starts_with(b"POST /v1/q/"));
                let content_length = std::str::from_utf8(&request[..header_end])
                    .unwrap()
                    .lines()
                    .filter_map(|line| line.split_once(':'))
                    .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                    .unwrap()
                    .1
                    .trim()
                    .parse::<usize>()
                    .unwrap();
                assert!(content_length < 128 * 1024);
                while request.len() < header_end + content_length {
                    let mut chunk = [0u8; 4096];
                    let count = socket.read(&mut chunk).await.unwrap();
                    assert_ne!(count, 0, "request closed before its body");
                    request.extend_from_slice(&chunk[..count]);
                }
                posts.fetch_add(1, Ordering::SeqCst);
                socket
                    .write_all(b"HTTP/1.1 200 OK\r\nX-Progress: ")
                    .await
                    .unwrap();
                loop {
                    if socket.write_all(b"x").await.is_err() {
                        break;
                    }
                    trickles.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
            });
        }
    });
    let mut dial = Dial::new(Creds {
        profile: None,
        base: first.clone(),
        id,
        secret,
        store: None,
    });
    dial.bases = vec![first, backup.clone()];
    let (error, elapsed, backup_cooldown, recovery_campaigns) =
        tokio::task::spawn_blocking(move || {
            let started = std::time::Instant::now();
            let error = dial
                .post_transfer("/api/input", &[], b"once")
                .unwrap_err()
                .to_string();
            let cooldown = dial
                .health
                .lock()
                .unwrap()
                .remaining_ms(&backup, dial.elapsed_ms());
            (
                error,
                started.elapsed(),
                cooldown,
                dial.recovery_campaigns(),
            )
        })
        .await
        .unwrap();
    first_server.abort();
    backup_server.abort();
    assert!(error.contains("size-dependent request budget"), "{error}");
    assert!(elapsed >= std::time::Duration::from_secs(12), "{elapsed:?}");
    assert!(elapsed < std::time::Duration::from_secs(14), "{elapsed:?}");
    assert_eq!(first_posts.load(Ordering::SeqCst), 1);
    assert!(trickled_bytes.load(Ordering::SeqCst) >= 30);
    assert!(backup_requests.lock().unwrap().is_empty());
    assert_eq!(backup_cooldown, 0, "an unattempted relay was penalized");
    assert_eq!(recovery_campaigns, 0);
}

#[test]
fn exhausted_client_walk_discovers_seeds_without_restarting_the_command() {
    let _g = crate::tunnel::tests::ENV
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let dir = std::env::temp_dir().join(format!("aih-client-discovery-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::env::set_var("AIHERD_PROXY_CONFIG", dir.join("proxy.json"));
    std::env::set_var("AIHERD_SEED_CHANNELS", "");
    let members: Vec<_> = (0..16)
        .map(|i| format!("wss://retired{i}.example"))
        .collect();
    std::fs::write(
        dir.join("seeds.json"),
        serde_json::json!({
            "members": members, "doc": null,
        })
        .to_string(),
    )
    .unwrap();
    let dial = Dial::new(Creds {
        profile: None,
        base: "https://link.example".into(),
        id: "test".into(),
        secret: vec![7; 32],
        store: None,
    });
    let initial = dial.order();
    let seeds = crate::relay_seed::client_seed_candidates("https://link.example");
    assert!(!seeds.is_empty());
    assert!(
        seeds.iter().all(|s| !initial.contains(s)),
        "stale membership fills the normal walk"
    );
    let mut walk = dial.recovery_order();
    assert_eq!(
        walk.by_ref().take(initial.len()).collect::<Vec<_>>(),
        initial
    );
    assert!(
        dial.seed_attempt.lock().unwrap().is_none(),
        "discovery must be lazy"
    );
    assert_eq!(walk.collect::<Vec<_>>(), seeds);
    assert!(dial.seed_attempt.lock().unwrap().is_some());
    let attempted = *dial.seed_attempt.lock().unwrap();
    let mut expected = initial.clone();
    expected.extend(seeds.clone());
    assert_eq!(
        dial.recovery_order().collect::<Vec<_>>(),
        expected,
        "cooldown must still allow cached recovery candidates"
    );
    assert_eq!(
        *dial.seed_attempt.lock().unwrap(),
        attempted,
        "cooldown must suppress another download"
    );
    // An existing Dial also picks up membership learned after creation.
    std::fs::write(
        dir.join("seeds.json"),
        serde_json::json!({
            "members": ["wss://replacement.example"], "doc": null,
        })
        .to_string(),
    )
    .unwrap();
    assert!(dial
        .order()
        .contains(&"https://replacement.example".to_string()));
    std::env::remove_var("AIHERD_SEED_CHANNELS");
    std::env::remove_var("AIHERD_PROXY_CONFIG");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn loopback_client_never_recovers_through_production_seeds() {
    let dial = Dial::new(Creds {
        profile: None,
        base: "http://127.0.0.1:19811".into(),
        id: "test".into(),
        secret: vec![7; 32],
        store: None,
    });
    assert_eq!(
        dial.recovery_order().collect::<Vec<_>>(),
        vec!["http://127.0.0.1:19811"]
    );
    assert!(dial.seed_attempt.lock().unwrap().is_none());
}

#[test]
fn a_loopback_relay_is_dialled_plain_and_a_host_over_tls() {
    assert_eq!(
        relay_base("aih+relay://127.0.0.1:19901?s=abc").as_deref(),
        Some("http://127.0.0.1:19901")
    );
    assert_eq!(
        relay_base("aih+relay://relay.aiherd.dev:443?s=abc#t").as_deref(),
        Some("https://relay.aiherd.dev:443")
    );
    assert_eq!(relay_base("https://x"), None);
}

#[tokio::test]
async fn bounded_native_responses_preserve_metadata_and_never_replay_oversize_bodies() {
    use axum::{body::Bytes, routing::post, Router};
    use std::sync::atomic::{AtomicUsize, Ordering};
    for mode in 0..3 {
        let secret = vec![42; 32];
        let keys = Keys::derive(&secret);
        let id = keys.id();
        let (sk, pk) = aih_ohttp::gen_kem_keypair();
        let config = aih_ohttp::key_config(1, &pk);
        let count = Arc::new(AtomicUsize::new(0));
        let received = count.clone();
        let crypt = Arc::new((keys, sk));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let router = Router::new().route(
            "/v1/q/{id}",
            post(move |body: Bytes| {
                received.fetch_add(1, Ordering::SeqCst);
                let result = if mode == 0 {
                    // Oversized outer bytes must fail before decryption/collection.
                    vec![0; 256 * 1024]
                } else {
                    let (_, _, context) =
                        aih_ohttp::decapsulate_any(&[&crypt.0], &[(1, &crypt.1)], &body).unwrap();
                    let mut response =
                        bhttp::Message::response(bhttp::StatusCode::try_from(409u64).unwrap());
                    response.put_header(b"x-transcript".to_vec(), b"yes".to_vec());
                    if mode == 2 {
                        response.put_header(b"aih-rekey".to_vec(), "cd".repeat(32).into_bytes());
                    }
                    response.write_content(&vec![b'a'; if mode == 1 { 2048 } else { 16 }]);
                    let mut plain = Vec::new();
                    response
                        .write_bhttp(bhttp::Mode::KnownLength, &mut plain)
                        .unwrap();
                    aih_ohttp::encapsulate_response(&context, &plain).unwrap()
                };
                std::future::ready(result)
            }),
        );
        let server = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        let dial = Dial::new(Creds {
            profile: None,
            base,
            id,
            secret,
            store: None,
        });
        *dial.key_cfg.lock().unwrap() = Some(config);
        let result = tokio::task::spawn_blocking(move || {
            let result = dial.response_bounded(
                "POST",
                "/api/action",
                &[],
                b"once",
                std::time::Duration::from_secs(3),
                1024,
            );
            (result, dial.current())
        })
        .await
        .unwrap();
        if mode < 2 {
            assert!(result.0.err().unwrap().to_string().contains("byte limit"));
        } else {
            let response = result.0.unwrap();
            assert_eq!(response.status, 409);
            assert!(response
                .headers
                .iter()
                .any(|(key, value)| key == "x-transcript" && value == "yes"));
            assert_eq!(result.1 .0, "cd".repeat(32));
        }
        assert_eq!(
            count.load(Ordering::SeqCst),
            1,
            "a handled oversized request was replayed"
        );
        server.abort();
    }
}

#[test]
fn late_rekey_cannot_roll_back_a_newer_client_credential() {
    let a = vec![1; 32];
    let b = aih_ohttp::hex(&[2; 32]);
    let c = aih_ohttp::hex(&[3; 32]);
    let id = "ab".repeat(16);
    let dial = Dial::new(Creds {
        profile: None,
        base: "http://127.0.0.1:1".into(),
        id: id.clone(),
        secret: a.clone(),
        store: None,
    });
    let initial = (a, id);
    dial.rekey_from(&b, &initial).unwrap();
    let second = dial.creds.lock().unwrap().clone();
    dial.rekey_from(&c, &second).unwrap();
    dial.authenticated_headers_for(&[(REKEY_HEADER.into(), b)], &initial)
        .unwrap();
    assert_eq!(dial.current().0, c);
}

#[test]
fn events_stop_on_the_callback_or_the_timeout() {
    use std::io::{Read, Write};
    use std::time::Duration;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for herd in listener.incoming() {
            let mut herd = herd.unwrap();
            std::thread::spawn(move || {
                let mut request = [0u8; 2048];
                let _ = herd.read(&mut request);
                let events = "event: tty_list\ndata: []\n\nevent: pair_requests\ndata: [1]\n\n";
                write!(
                    herd,
                    "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n{:x}\r\n{events}\r\n",
                    events.len()
                )
                .unwrap();
                let _ = herd.read(&mut request);
            });
        }
    });
    let dial = Dial::local(&url).unwrap();
    let mut seen = Vec::new();
    let found = dial
        .events("/api/processes", Duration::from_secs(5), |event, data| {
            seen.push(format!("{event} {data}"));
            event != "pair_requests"
        })
        .unwrap();
    assert!(found);
    assert_eq!(seen, ["tty_list []", "pair_requests [1]"]);
    let started = std::time::Instant::now();
    let found = dial
        .events("/api/processes", Duration::from_millis(300), |_, _| true)
        .unwrap();
    assert!(!found);
    assert!(started.elapsed() < Duration::from_secs(4));
}
