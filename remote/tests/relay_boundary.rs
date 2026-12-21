//! Exercise the complete relay boundary without opening sockets or starting a herd.
use aih::{
    http_backend::Ctl,
    ohttp::{attach_relay, Gateway},
};
use axum::{
    body::Body,
    http::{Request, StatusCode},
    Router,
};
use std::collections::BTreeSet;
use tower::ServiceExt;

const SECRET: &str = "1111111111111111111111111111111111111111111111111111111111111111";

#[tokio::test]
async fn every_application_route_rejects_plaintext_even_with_relay_credentials() {
    let gateway = Gateway::new(SECRET, Ctl::default()).unwrap();
    // A catch-all proves that unknown/future application routes cannot leak
    // through either. It must never execute for an unsealed request.
    let inner = Router::new().fallback(|| async {
        panic!("plaintext reached the application router");
        #[allow(unreachable_code)]
        StatusCode::OK
    });
    let app = attach_relay(inner, gateway, "https://relay.example".into());
    let mut paths = BTreeSet::from([
        "/".to_owned(),
        "/assets/app.js".into(),
        "/future/endpoint".into(),
        "/__aih_probe".into(),
        "/api//panes".into(),
        "/%61pi/panes".into(),
    ]);
    let routes = regex::Regex::new(r#"\.route\s*\(\s*"([^"]+)""#).unwrap();
    let parameters = regex::Regex::new(r"\{[^}]+\}").unwrap();
    for source in [
        include_str!("../src/web.rs"),
        include_str!("../src/sshrelay/gateway.rs"),
        include_str!("../src/paste_image/gateway.rs"),
        include_str!("../src/inbox.rs"),
        include_str!("../src/vncrelay.rs"),
        include_str!("../src/rdprelay.rs"),
        include_str!("../src/chromerelay.rs"),
        include_str!("../src/share/mod.rs"),
        include_str!("../src/expose.rs"),
        include_str!("../src/talk/mod.rs"),
        include_str!("../src/talk/worker.rs"),
    ] {
        for route in routes.captures_iter(source) {
            paths.insert(parameters.replace_all(&route[1], "probe").into_owned());
        }
    }
    assert!(paths.len() > 100, "route inventory unexpectedly empty");
    for path in &paths {
        for method in ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(path)
                        .header("x-aih-secret", SECRET)
                        .header("authorization", format!("Bearer {SECRET}"))
                        .header("cookie", format!("aiherd={SECRET}"))
                        .header("x-aih-device", "forged-device")
                        .header("x-aih-client", "local")
                        .header("content-type", "application/json")
                        .body(Body::from("{}"))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{method} {path}");
        }
    }
    // The only outer route still demands a valid encrypted envelope.
    let response = app
        .oneshot(
            Request::post("/ohttp")
                .header("x-aih-secret", SECRET)
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}
