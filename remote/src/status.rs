//! Probe a local socket or a paired remote herd and report its relay status.
use crate::relay_client::{self, Dial};
use http_body_util::{BodyExt, Empty};
use hyper::{body::Bytes, Request};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use std::{io, time::Duration};

const TIMEOUT: Duration = Duration::from_secs(3);
const MAX_RESPONSE: usize = 32 * 1024;

#[derive(Debug, Serialize)]
pub struct HerdStatus {
    pub socket: String,
    /// The saved herd asked through the relay, when it was not a socket.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote: Option<String>,
    /// None means the probe failed; it does not establish that the herd stopped.
    pub running: Option<bool>,
    pub connected: bool,
    pub relay: Option<String>,
    pub phase: Option<String>,
    pub connected_since: Option<u64>,
    pub signed_in: Option<bool>,
    pub sign_in_required: Option<bool>,
    pub login_pending: bool,
    pub error: Option<String>,
}

// Intentionally read only this subset: sign-in URLs, codes and unknown fields
// never enter the status output. This also works with older running herds.
#[derive(Deserialize)]
struct RelayState {
    phase: String,
    url: Option<String>,
    connected_since: Option<u64>,
    account_id: Option<String>,
    sign_in_required: Option<bool>,
    sign_in_url: Option<String>,
    sign_in_code: Option<String>,
    error: Option<String>,
    sign_in_error: Option<String>,
}

impl HerdStatus {
    fn unknown(socket: &str, error: impl ToString) -> Self {
        Self {
            socket: socket.into(),
            remote: None,
            running: None,
            connected: false,
            relay: None,
            phase: None,
            connected_since: None,
            signed_in: None,
            sign_in_required: None,
            login_pending: false,
            error: Some(error.to_string()),
        }
    }

    pub fn exit_code(&self) -> i32 {
        if self.running == Some(true) {
            0
        } else {
            1
        }
    }

    pub fn display(&self) -> String {
        let mut text = match self.running {
            Some(false) => {
                return format!(
                    "AIHerd is not running at {}.\nStart it with `aih serve` using the same --socket.\n",
                    self.socket
                )
            }
            None => {
                return format!(
                    "Could not determine AIHerd status at {}: {}\n",
                    self.remote.as_ref().unwrap_or(&self.socket),
                    self.error.as_deref().unwrap_or("probe failed")
                )
            }
            Some(true) => format!(
                "AIHerd is running.\n{}\nRelay: {}",
                match &self.remote {
                    Some(name) => format!("Herd: {name}, asked through the relay"),
                    None => format!("Socket: {}", self.socket),
                },
                if self.connected {
                    "connected"
                } else if self.phase.as_deref() == Some("off") {
                    "off"
                } else {
                    "disconnected"
                }
            ),
        };
        if let Some(relay) = &self.relay {
            text.push_str(&format!(" ({relay})"));
        }
        text.push_str("\nSign-in: ");
        text.push_str(if self.login_pending {
            "pending"
        } else if self.sign_in_required == Some(true) {
            "required"
        } else if self.signed_in == Some(true) {
            "signed in"
        } else if self.signed_in.is_none() {
            "unknown"
        } else {
            "not signed in"
        });
        text.push('\n');
        if let Some(error) = &self.error {
            text.push_str(&format!("Error: {error}\n"));
        }
        text
    }
}

struct Connection(tokio::task::JoinHandle<Result<(), hyper::Error>>);
impl Drop for Connection {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub async fn probe(socket: &str) -> HerdStatus {
    probe_with_timeout(socket, TIMEOUT).await
}

async fn probe_with_timeout(socket: &str, timeout: Duration) -> HerdStatus {
    match tokio::time::timeout(timeout, query(socket)).await {
        Ok(Ok(status)) => status,
        Ok(Err(error)) => HerdStatus::unknown(socket, error),
        Err(_) => HerdStatus::unknown(socket, "status probe timed out"),
    }
}

async fn query(socket: &str) -> io::Result<HerdStatus> {
    let stream = match crate::local_transport::connect(socket).await {
        Ok(stream) => stream,
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) =>
        {
            let mut status = HerdStatus::unknown(socket, "");
            status.running = Some(false);
            status.error = None;
            return Ok(status);
        }
        Err(error) => return Err(error),
    };
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(io::Error::other)?;
    let _connection = Connection(tokio::spawn(connection));
    let request = Request::get("/api/relay")
        .header("host", "localhost")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let response = sender
        .send_request(request)
        .await
        .map_err(io::Error::other)?;
    if response.status() != hyper::StatusCode::OK {
        return Err(io::Error::other(format!(
            "status endpoint returned HTTP {}",
            response.status()
        )));
    }
    let mut body = response.into_body();
    let mut bytes = Vec::new();
    while let Some(frame) = body.frame().await {
        if let Ok(data) = frame.map_err(io::Error::other)?.into_data() {
            if bytes.len() + data.len() > MAX_RESPONSE {
                return Err(io::Error::other("status response exceeds byte limit"));
            }
            bytes.extend_from_slice(&data);
        }
    }
    from_relay(socket, &bytes)
}

/// The same question put to a saved herd through the relay.
pub fn probe_remote(name: &str) -> HerdStatus {
    let dial = relay_client::resolve(Some(name), None, None, None).map(Dial::new);
    probe_remote_dial(name, dial)
}

fn probe_remote_dial(name: &str, dial: crate::error::Result<Dial>) -> HerdStatus {
    let answer = match dial.and_then(|dial| dial.get("/api/relay")) {
        Ok((200, body)) if body.len() <= MAX_RESPONSE => from_relay("", &body),
        Ok((200, _)) => Err(io::Error::other("status response exceeds byte limit")),
        Ok((status, _)) => Err(io::Error::other(format!(
            "status endpoint returned HTTP {status}"
        ))),
        Err(error) => Err(io::Error::other(error.to_string())),
    };
    let mut status = answer.unwrap_or_else(|error| HerdStatus::unknown("", error));
    status.remote = Some(name.into());
    status
}

fn from_relay(socket: &str, bytes: &[u8]) -> io::Result<HerdStatus> {
    let relay: RelayState = serde_json::from_slice(bytes)
        .map_err(|_| io::Error::other("invalid AIHerd status response"))?;
    if !["off", "serving", "failed"].contains(&relay.phase.as_str()) {
        return Err(io::Error::other("invalid AIHerd relay phase"));
    }
    let connected = relay.phase == "serving"
        && relay.connected_since.is_some()
        && relay.sign_in_required != Some(true);
    Ok(HerdStatus {
        socket: socket.into(),
        remote: None,
        running: Some(true),
        connected,
        relay: relay.url,
        phase: Some(relay.phase),
        connected_since: if connected {
            relay.connected_since
        } else {
            None
        },
        signed_in: relay
            .sign_in_required
            .map(|required| !required && relay.account_id.is_some()),
        sign_in_required: relay.sign_in_required,
        login_pending: relay.sign_in_url.is_some() || relay.sign_in_code.is_some(),
        error: relay.sign_in_error.or(relay.error),
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    async fn fixture(
        body: String,
        status: u16,
    ) -> (tempfile::TempDir, String, tokio::task::JoinHandle<()>) {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("herd.sock").to_str().unwrap().to_owned();
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let task = tokio::spawn(async move {
            let (mut connection, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(connection.read_u8().await.unwrap());
            }
            assert!(request.starts_with(b"GET /api/relay HTTP/1.1\r\n"));
            connection.write_all(format!("HTTP/1.1 {status} Status\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
        });
        (dir, socket, task)
    }
    #[test]
    fn a_saved_herd_answers_through_its_dial() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            let answers = [
                (
                    200,
                    r#"{"phase":"serving","url":"wss://relay","connected_since":5,"account_id":"a","sign_in_required":false,"sign_in_code":"secret"}"#,
                ),
                (500, "down"),
            ];
            for (status, body) in answers {
                let (mut herd, _) = listener.accept().unwrap();
                let mut request = [0u8; 2048];
                let n = herd.read(&mut request).unwrap();
                assert!(request[..n].starts_with(b"GET /api/relay "));
                write!(
                    herd,
                    "HTTP/1.1 {status} Status\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            }
        });
        let up = probe_remote_dial("mmic", Dial::local(&url));
        assert_eq!((up.running, up.connected), (Some(true), true));
        assert_eq!(up.signed_in, Some(true));
        assert_eq!(up.exit_code(), 0);
        assert!(up.display().contains("Herd: mmic, asked through the relay"));
        let json = serde_json::to_string(&up).unwrap();
        assert!(json.contains(r#""remote":"mmic""#) && !json.contains("secret"));
        let down = probe_remote_dial("mmic", Dial::local(&url));
        assert_eq!((down.running, down.exit_code()), (None, 1));
        assert!(down
            .display()
            .starts_with("Could not determine AIHerd status at mmic: "));
        let local = HerdStatus::unknown("/tmp/herd.sock", "x");
        assert!(!serde_json::to_string(&local).unwrap().contains("remote"));
    }

    #[tokio::test]
    async fn missing_herd_is_distinct_from_an_unhealthy_probe() {
        let dir = tempfile::tempdir().unwrap();
        let s = probe(dir.path().join("absent.sock").to_str().unwrap()).await;
        assert_eq!(s.running, Some(false));
        assert!(!s.connected);
        assert_eq!(s.exit_code(), 1);
        let (_dir, socket, task) = fixture("not JSON".into(), 200).await;
        let s = probe(&socket).await;
        task.await.unwrap();
        assert_eq!(s.running, None);
        assert!(s.error.is_some());
        assert_eq!(s.exit_code(), 1);
    }
    #[tokio::test]
    async fn status_is_current_and_does_not_print_login_credentials() {
        let (_dir, socket, task) = fixture(serde_json::json!({"phase":"serving","url":"wss://relay.test","connected_since":123,"account_id":"owner","sign_in_required":false,"secret":"must-not-appear","sign_in_url":"https://auth.test/activate?secret=must-not-appear","sign_in_code":"must-not-appear"}).to_string(),200).await;
        let s = probe(&socket).await;
        task.await.unwrap();
        assert_eq!(s.running, Some(true));
        assert!(s.connected);
        assert_eq!(s.signed_in, Some(true));
        assert!(s.login_pending);
        assert_eq!(s.exit_code(), 0);
        assert!(!serde_json::to_string(&s)
            .unwrap()
            .contains("must-not-appear"));
        assert!(!s.display().contains("must-not-appear"));
    }
    #[tokio::test]
    async fn signed_in_does_not_mean_connected() {
        for (phase, required, timestamp) in [
            ("serving", false, None),
            ("off", false, Some(123)),
            ("serving", true, Some(123)),
        ] {
            let (_dir,socket,task)=fixture(serde_json::json!({"phase":phase,"account_id":"owner","sign_in_required":required,"connected_since":timestamp}).to_string(),200).await;
            let s = probe(&socket).await;
            task.await.unwrap();
            assert_eq!(s.running, Some(true));
            assert!(!s.connected);
            assert_eq!(s.exit_code(), 0);
        }
    }
    #[tokio::test]
    async fn unknown_http_and_oversized_replies_do_not_report_a_stopped_herd() {
        for (body, code) in [
            ("private error body".into(), 403),
            ("x".repeat(MAX_RESPONSE + 1), 200),
            ("{\"phase\":\"unexpected\"}".into(), 200),
        ] {
            let (_dir, socket, task) = fixture(body, code).await;
            let s = probe(&socket).await;
            task.await.unwrap();
            assert_eq!(s.running, None);
            assert!(!s.connected);
        }
    }
    #[tokio::test]
    async fn a_timeout_closes_the_owned_probe_connection() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("herd.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let task = tokio::spawn(async move {
            let (mut connection, _) = listener.accept().await.unwrap();
            let mut b = [0; 1024];
            assert!(connection.read(&mut b).await.unwrap() > 0);
            assert_eq!(connection.read(&mut b).await.unwrap(), 0);
        });
        let s = probe_with_timeout(socket.to_str().unwrap(), Duration::from_millis(100)).await;
        assert_eq!(s.running, None);
        assert!(s.error.unwrap().contains("timed out"));
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
    }
}
