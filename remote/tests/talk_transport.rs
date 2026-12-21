//! Framed control transport is shared by Unix sockets and Windows child pipes.
use aih::talk::worker::{read_frame, write_frame, Control, IPC_LIMIT};
use serde_json::{json, Value};
use tokio::io::AsyncWriteExt;

#[tokio::test]
async fn framed_control_survives_fragmentation_and_reports_eof() {
    let (mut writer, mut reader) = tokio::io::duplex(1);
    let expected = json!({"op":"next","deadline_ms":null});
    let frame = expected.clone();
    let writing = tokio::spawn(async move { write_frame(&mut writer, &frame).await.unwrap() });
    let received: Value = read_frame(&mut reader).await.unwrap();
    assert_eq!(received, expected);
    writing.await.unwrap();
    assert_eq!(
        read_frame::<Value>(&mut reader).await.unwrap_err().kind(),
        std::io::ErrorKind::UnexpectedEof
    );
}

#[tokio::test]
async fn oversized_frames_are_refused_before_reading_payload() {
    let (mut writer, mut reader) = tokio::io::duplex(4);
    writer.write_u32(IPC_LIMIT as u32 + 1).await.unwrap();
    assert!(read_frame::<Value>(&mut reader)
        .await
        .unwrap_err()
        .to_string()
        .contains("invalid talk IPC frame"));
}

#[test]
fn control_rejects_invalid_deadlines_and_reply_leases() {
    for deadline in [0, 86_400_001] {
        assert!(Control::Next {
            deadline_ms: Some(deadline)
        }
        .validate()
        .is_err());
    }
    let invalid: Control = serde_json::from_value(json!({"op":"reply","reply":{
        "request_id":"1".repeat(32),"lease":"not-a-lease","generation":1,"text":"answer"
    }}))
    .unwrap();
    assert!(invalid.validate().is_err());
}

#[cfg(windows)]
#[tokio::test]
async fn required_isolation_refuses_before_allocating_a_worker() {
    use axum::{
        body::{to_bytes, Body},
        http::{Request, StatusCode},
    };
    use tower::ServiceExt;
    let request = Request::builder()
        .method("POST")
        .uri("/api/internal/talk")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({"title":"Required isolation","expires_in":60,"sandbox":"required"}).to_string(),
        ))
        .unwrap();
    let response = aih::talk::control_router().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let bytes = to_bytes(response.into_body(), 4096).await.unwrap();
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(value["error"]
        .as_str()
        .unwrap()
        .contains("unavailable on Windows"));
}

fn reply_payload() -> Value {
    json!({"request_id":"1".repeat(32), "lease":"a".repeat(64), "generation":1,
        "text":"# שלום / مرحبا\n你好 Literal $(false) and `false`\n| שם | value |\n```mermaid\nflowchart RL\n A --> B\n```"})
}

async fn reply_case(next: bool, reply_status: u16, next_status: u16) {
    use aih::talk::{read_reply_input, reply_and_next, worker::Answer};
    use std::time::Duration;
    let directory = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    let path = directory
        .path()
        .join("control.sock")
        .to_str()
        .unwrap()
        .to_owned();
    #[cfg(windows)]
    let path = format!(
        r"\\.\pipe\aih-reply-test-{}-{}",
        std::process::id(),
        directory.path().file_name().unwrap().to_str().unwrap()
    );
    #[cfg(unix)]
    let mut listener = tokio::net::UnixListener::bind(&path).unwrap();
    #[cfg(windows)]
    let mut listener = aih::local_transport::Listener::bind(&path).unwrap();
    let payload = reply_payload();
    let expected = payload.clone();
    let (waiting_tx, waiting_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        #[cfg(unix)]
        async fn accept(listener: &mut tokio::net::UnixListener) -> tokio::net::UnixStream {
            listener.accept().await.unwrap().0
        }
        #[cfg(windows)]
        async fn accept(
            listener: &mut aih::local_transport::Listener,
        ) -> tokio::net::windows::named_pipe::NamedPipeServer {
            axum::serve::Listener::accept(listener).await.0
        }
        let mut socket = accept(&mut listener).await;
        let command: Value = read_frame(&mut socket).await.unwrap();
        assert_eq!(command, json!({"op":"reply", "reply":expected}));
        write_frame(
            &mut socket,
            &Answer {
                seq: 1,
                status: reply_status,
                value: json!({"state":"completed"}),
            },
        )
        .await
        .unwrap();
        drop(socket);
        if next && reply_status < 300 {
            let mut socket = accept(&mut listener).await;
            let command: Value = read_frame(&mut socket).await.unwrap();
            assert_eq!(command, json!({"op":"next","deadline_ms":null}));
            waiting_tx.send(()).unwrap();
            release_rx.await.unwrap();
            write_frame(
                &mut socket,
                &Answer {
                    seq: 2,
                    status: next_status,
                    value: json!({"question":{"text":"Follow up 你好"}}),
                },
            )
            .await
            .unwrap();
        }
        // No extra receive or repeat publication may follow either failure.
        assert!(
            tokio::time::timeout(Duration::from_millis(50), accept(&mut listener))
                .await
                .is_err()
        );
    });
    let bytes = read_reply_input(serde_json::to_vec(&payload).unwrap().as_slice(), false).unwrap();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let answer = {
        let command = reply_and_next(&path, &bytes, next, &mut stdout, &mut stderr);
        tokio::pin!(command);
        if next && reply_status < 300 {
            tokio::select! {
                result = &mut command => panic!("receive returned before delivery: {:?}", result.err()),
                _ = waiting_rx => {}
            }
            assert!(
                tokio::time::timeout(Duration::from_millis(50), &mut command)
                    .await
                    .is_err()
            );
            release_tx.send(()).unwrap();
            command.await.unwrap()
        } else {
            command.await.unwrap()
        }
    };
    server.await.unwrap();
    let output: Value = serde_json::from_slice(&stdout).unwrap();
    if next && reply_status < 300 {
        assert_eq!(answer.status, next_status);
        assert_eq!(output, json!({"question":{"text":"Follow up 你好"}}));
        assert_eq!(
            serde_json::from_slice::<Value>(&stderr).unwrap(),
            json!({"state":"completed"})
        );
    } else {
        assert_eq!(answer.status, reply_status);
        assert_eq!(output, json!({"state":"completed"}));
        assert!(stderr.is_empty());
    }
}

#[tokio::test]
async fn reply_only_prints_acknowledgement() {
    reply_case(false, 200, 200).await;
}
#[tokio::test]
async fn reply_next_retains_wait_and_prints_only_delivery() {
    reply_case(true, 200, 200).await;
}
#[tokio::test]
async fn failed_reply_never_starts_receive() {
    reply_case(true, 409, 200).await;
}
#[tokio::test]
async fn failed_receive_preserves_status_without_resubmitting() {
    reply_case(true, 200, 410).await;
}

#[test]
fn terminal_stdin_refused_before_read_or_control_connection() {
    struct MustNotRead;
    impl std::io::Read for MustNotRead {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            panic!("terminal input read")
        }
    }
    assert!(aih::talk::read_reply_input(MustNotRead, true)
        .unwrap_err()
        .to_string()
        .contains("piped or redirected stdin"));
}

#[test]
fn redirected_input_is_bounded() {
    let bytes = vec![b' '; IPC_LIMIT + 2];
    assert_eq!(
        aih::talk::read_reply_input(&bytes[..IPC_LIMIT], false)
            .unwrap()
            .len(),
        IPC_LIMIT
    );
    assert!(aih::talk::read_reply_input(bytes.as_slice(), false)
        .unwrap_err()
        .to_string()
        .contains("reply file too large"));
}
