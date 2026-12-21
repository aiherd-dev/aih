#![cfg(windows)]

use aih::ssh_guardian::proxy_with_pipe;
use axum::{body::Body, extract::Request, middleware, Router};
use tower::ServiceExt;

#[tokio::test]
async fn console_views_reach_the_sidecar_while_owned_controls_reach_the_guardian() {
    let pipe = format!(
        "\\\\.\\pipe\\aih-guardian-routing-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let listener = aih::local_transport::Listener::bind(&pipe).unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, Router::new().fallback(|| async { "guardian" }))
            .await
            .unwrap();
    });
    let app = Router::new()
        .fallback(|| async { "sidecar" })
        .layer(middleware::from_fn(move |req, next| {
            let pipe = pipe.clone();
            async move { proxy_with_pipe(Some(&pipe), req, next).await }
        }));
    for (method, path, destination) in [
        ("GET", "/api/tty/winconsole-4-123-abcd", "sidecar"),
        ("POST", "/api/tty/winconsole-4-123-abcd/input", "sidecar"),
        ("POST", "/api/tty/winconsole-4-123-abcd/resize", "sidecar"),
        ("GET", "/api/tty/conpty-123", "sidecar"),
        ("POST", "/api/tty/conpty-123/command", "sidecar"),
        ("POST", "/api/tty/conpty-123/input", "guardian"),
        ("POST", "/api/tty/conpty-123/resize", "guardian"),
        ("POST", "/api/tty/conpty-123/kill", "guardian"),
        ("GET", "/api/ssh/session", "guardian"),
        ("GET", "/api/panes", "guardian"),
        ("GET", "/api/internal/owned/conpty-123/screen", "guardian"),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = axum::body::to_bytes(response.into_body(), 100)
            .await
            .unwrap();
        assert_eq!(body.as_ref(), destination.as_bytes(), "{method} {path}");
    }
    server.abort();
}
