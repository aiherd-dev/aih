//! The supervised broker. Only the listener handoff and supervisor IPC carry room data.
use super::state::{self, RoomState};
use axum::{
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{header, StatusCode},
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse, Response,
    },
    routing::get,
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    io,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{watch, Semaphore},
};

pub const IPC_LIMIT: usize = 512 * 1024;
#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Control {
    Next {
        deadline_ms: Option<u64>,
    },
    Reply {
        reply: state::Reply,
    },
    Status,
    Stop,
    Say {
        text: String,
    },
    Extend {
        seconds: u64,
    },
    Suggestions,
    Resolve {
        id: String,
        state: String,
    },
    HistoryAttach {
        publisher: String,
    },
    HistoryBegin {
        publisher: String,
        upload_id: String,
        size: usize,
        base: u64,
    },
    HistoryChunk {
        publisher: String,
        upload_id: String,
        offset: usize,
        data: String,
    },
    HistoryCommit {
        publisher: String,
        upload_id: String,
    },
    HistoryHeartbeat {
        publisher: String,
        following: bool,
        error: bool,
    },
}
impl Control {
    pub fn validate(&self) -> io::Result<()> {
        match self {
            Self::Next {
                deadline_ms: Some(n),
            } if *n == 0 || *n > 86400 * 1000 => {
                Err(io::Error::other("deadline must be between 1ms and 24h"))
            }
            Self::Reply { reply }
                if !state::valid_id(&reply.request_id)
                    || reply.lease.len() != 64
                    || !reply.lease.bytes().all(|b| b.is_ascii_hexdigit())
                    || reply.text.len() > state::MAX_ANSWER =>
            {
                Err(io::Error::other("invalid reply"))
            }
            Self::Say { text } if text.len() > state::MAX_ANSWER => {
                Err(io::Error::other("message exceeds 64 KiB"))
            }
            Self::Extend { seconds } if *seconds == 0 || *seconds > state::MAX_LIFETIME => {
                Err(io::Error::other("extension must be between 1s and 7d"))
            }
            _ => Ok(()),
        }
    }
}
#[derive(Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Call { seq: u64, command: Control },
    Cancel { seq: u64 },
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Answer {
    pub seq: u64,
    pub status: u16,
    pub value: Value,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Init {
    /// Delivered over private supervisor IPC; never included in guest metadata.
    pub upstream_token: String,
    pub title: String,
    pub description: String,
    pub expires_in: u64,
    pub sandbox: String,
    #[serde(default)]
    pub watch: bool,
    #[serde(default)]
    pub suggest: bool,
    #[serde(default)]
    pub history: bool,
}

pub async fn read_frame<T: serde::de::DeserializeOwned>(
    r: &mut (impl tokio::io::AsyncRead + Unpin),
) -> io::Result<T> {
    let n = r.read_u32().await? as usize;
    if n == 0 || n > IPC_LIMIT {
        return Err(io::Error::other("invalid talk IPC frame"));
    }
    let mut b = vec![0; n];
    r.read_exact(&mut b).await?;
    serde_json::from_slice(&b).map_err(io::Error::other)
}
pub async fn write_frame<T: Serialize>(
    w: &mut (impl tokio::io::AsyncWrite + Unpin),
    value: &T,
) -> io::Result<()> {
    let b = serde_json::to_vec(value)?;
    if b.len() > IPC_LIMIT {
        return Err(io::Error::other("talk IPC frame too large"));
    }
    w.write_u32(b.len() as u32).await?;
    w.write_all(&b).await?;
    w.flush().await
}
#[derive(Clone)]
struct Broker {
    room: Arc<Mutex<RoomState>>,
    changed: watch::Sender<u64>,
    streams: Arc<Semaphore>,
}
impl Broker {
    fn wake(&self) {
        self.changed.send_modify(|v| *v = v.wrapping_add(1));
    }
}
fn response<T: Serialize>(status: u16, value: T) -> Response {
    let mut r = (StatusCode::from_u16(status).unwrap(), Json(value)).into_response();
    r.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    r
}
fn result(value: state::Result<Value>) -> Response {
    match value {
        Ok(v) => response(200, v),
        Err((code, error)) => response(code, json!({"error":error})),
    }
}
async fn session(State(b): State<Broker>) -> Response {
    result(Ok(b.room.lock().unwrap().session()))
}
async fn conversation(State(b): State<Broker>) -> Response {
    result(Ok(b.room.lock().unwrap().snapshot()))
}
async fn receipt(State(b): State<Broker>, Path(id): Path<String>) -> Response {
    result(b.room.lock().unwrap().receipt(&id))
}
async fn submit(State(b): State<Broker>, req: axum::extract::Request) -> Response {
    if req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|s| s.to_str().ok())
        .is_none_or(|s| s.split(';').next().unwrap().trim() != "application/json")
    {
        return response(415, json!({"error":"expected application/json"}));
    }
    let body = match axum::body::to_bytes(req.into_body(), 128 * 1024).await {
        Ok(b) => b,
        Err(_) => return response(413, json!({"error":"message too large"})),
    };
    let q = match serde_json::from_slice::<state::Question>(&body) {
        Ok(q) => q,
        Err(_) => return response(400, json!({"error":"invalid question"})),
    };
    let value = b.room.lock().unwrap().submit(q, crate::ohttp::now());
    b.wake();
    match value {
        Ok(v) => response(202, v),
        Err(e) => result(Err(e)),
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Cursor {
    after: u64,
}
async fn events(State(b): State<Broker>, Query(cursor): Query<Cursor>) -> Response {
    let Ok(permit) = b.streams.clone().try_acquire_owned() else {
        return response(429, json!({"error":"event stream limit reached"}));
    };
    let mut changed = b.changed.subscribe();
    if let Err(e) = b.room.lock().unwrap().replay(cursor.after) {
        return result(Err(e));
    }
    let stream = async_stream::stream! {
        let _permit = permit;
        let mut after = cursor.after;
        loop {
            let (replay, closed) = { let mut s = b.room.lock().unwrap(); (s.replay(after), s.state == "closed") };
            match replay {
                Ok(events) => for e in events {
                    after = e.id;
                    yield Ok::<_, std::convert::Infallible>(Event::default().id(e.id.to_string()).event(e.kind).json_data(e.data).unwrap());
                },
                Err(_) => { yield Ok(Event::default().event("reset_required").data("{}")); break; }
            }
            if closed { break; }
            if changed.changed().await.is_err() { break; }
        }
    };
    let mut r = Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(10)))
        .into_response();
    r.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    r
}
struct WaitGuard {
    broker: Broker,
    seq: u64,
}
impl Drop for WaitGuard {
    fn drop(&mut self) {
        self.broker.room.lock().unwrap().detach(self.seq);
        self.broker.wake();
    }
}
async fn control(b: Broker, seq: u64, command: Control) -> Answer {
    let value = match command {
        Control::HistoryAttach { publisher } => b.room.lock().unwrap().history_attach(&publisher),
        Control::HistoryBegin {
            publisher,
            upload_id,
            size,
            base,
        } => b
            .room
            .lock()
            .unwrap()
            .history_begin(&publisher, upload_id, size, base),
        Control::HistoryChunk {
            publisher,
            upload_id,
            offset,
            data,
        } => b
            .room
            .lock()
            .unwrap()
            .history_chunk(&publisher, &upload_id, offset, &data),
        Control::HistoryCommit {
            publisher,
            upload_id,
        } => {
            let value = b
                .room
                .lock()
                .unwrap()
                .history_commit(&publisher, &upload_id);
            b.wake();
            value
        }
        Control::HistoryHeartbeat {
            publisher,
            following,
            error,
        } => {
            let value = b
                .room
                .lock()
                .unwrap()
                .history_heartbeat(&publisher, following, error);
            b.wake();
            value
        }
        Control::Suggestions => Ok(json!({"suggestions": b.room.lock().unwrap().suggestions()})),
        Control::Resolve { id, state } => {
            let v = b.room.lock().unwrap().resolve(&id, &state);
            b.wake();
            v
        }
        Control::Status => Ok(b.room.lock().unwrap().session()),
        Control::Stop => {
            b.room.lock().unwrap().close("owner stopped sharing");
            b.wake();
            Ok(json!({"state":"closed"}))
        }
        Control::Say { text } => {
            let v = b.room.lock().unwrap().say(text, crate::ohttp::now());
            b.wake();
            v
        }
        Control::Extend { seconds } => {
            let v = b.room.lock().unwrap().extend(seconds);
            b.wake();
            v
        }
        Control::Reply { reply } => {
            let v = b.room.lock().unwrap().reply(reply, crate::ohttp::now());
            b.wake();
            v
        }
        Control::Next { deadline_ms } => {
            // The same subscription and guard survive the entire wait, including minutes of idle time.
            let end = deadline_ms.map(|n| Instant::now() + Duration::from_millis(n));
            let mut changed = b.changed.subscribe();
            let attached = b.room.lock().unwrap().attach(seq);
            if let Err(e) = attached {
                return Answer {
                    seq,
                    status: e.0,
                    value: json!({"error":e.1}),
                };
            }
            let _guard = WaitGuard {
                broker: b.clone(),
                seq,
            };
            b.wake();
            loop {
                // No await between deadline resolution and claiming: exactly one result wins.
                if end.is_some_and(|e| Instant::now() >= e) {
                    break Err((408, "deadline_exceeded"));
                }
                match b.room.lock().unwrap().claim(seq) {
                    Ok(Some(v)) => {
                        b.wake();
                        break Ok(v);
                    }
                    Err(e) => break Err(e),
                    Ok(None) => (),
                }
                match end {
                    Some(end) => {
                        if tokio::time::timeout_at(end.into(), changed.changed())
                            .await
                            .is_err()
                        {
                            break Err((408, "deadline_exceeded"));
                        }
                    }
                    None => {
                        if changed.changed().await.is_err() {
                            break Err((503, "supervisor disconnected"));
                        }
                    }
                }
            }
        }
    };
    match value {
        Ok(value) => Answer {
            seq,
            status: 200,
            value,
        },
        Err((status, error)) => Answer {
            seq,
            status,
            value: json!({"error":error}),
        },
    }
}

/// Runs before ordinary configuration and tracing; the runtime is created before isolation.
pub fn run() -> io::Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        #[cfg(unix)]
        let (listener, input, output) = {
            use std::os::fd::FromRawFd;
            let listener = unsafe { std::net::TcpListener::from_raw_fd(3) };
            listener.set_nonblocking(true)?;
            let ipc = unsafe { std::os::unix::net::UnixStream::from_raw_fd(4) };
            ipc.set_nonblocking(true)?;
            let ipc = tokio::net::UnixStream::from_std(ipc)?;
            let (input, output) = ipc.into_split();
            (
                listener,
                Box::new(input) as super::transport::Input,
                Box::new(output) as super::transport::Output,
            )
        };
        #[cfg(windows)]
        let (listener, input, output) = {
            let mut input: super::transport::Input = Box::new(tokio::io::stdin());
            let listener = super::transport::inherited_listener(&mut input).await?;
            (
                listener,
                input,
                Box::new(tokio::io::stdout()) as super::transport::Output,
            )
        };
        serve(tokio::net::TcpListener::from_std(listener)?, input, output).await
    })
}

async fn authenticate_upstream(
    State(token): State<Arc<String>>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let mut values = req
        .headers()
        .get_all(crate::expose::UPSTREAM_AUTH_HEADER)
        .iter();
    let valid = values
        .next()
        .is_some_and(|value| crate::tunnel::constant_time_eq(value.as_bytes(), token.as_bytes()))
        && values.next().is_none();
    if !valid {
        return response(401, json!({"error":"unauthorized"}));
    }
    next.run(req).await
}

fn router(broker: Broker, token: String) -> Router {
    Router::new()
        .route("/session", get(session))
        .route("/conversation", get(conversation))
        .route("/messages", axum::routing::post(submit))
        .route("/messages/{id}", get(receipt))
        .route("/events", get(events))
        .fallback(|| async { response(404, json!({"error":"unknown talk route"})) })
        .layer(DefaultBodyLimit::max(128 * 1024))
        .with_state(broker)
        .layer(axum::middleware::from_fn_with_state(
            Arc::new(token),
            authenticate_upstream,
        ))
}

async fn serve(
    listener: tokio::net::TcpListener,
    mut input: super::transport::Input,
    mut output: super::transport::Output,
) -> io::Result<()> {
    let init: Init = read_frame(&mut input).await?;
    if init.upstream_token.len() != 64
        || !init.upstream_token.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(io::Error::other("invalid talk upstream credential"));
    }
    let mut room = RoomState::new(
        init.title,
        init.description,
        init.expires_in,
        crate::ohttp::now(),
    )
    .map_err(|(_, e)| io::Error::other(e))?;
    room.configure(init.watch, init.history, init.suggest);
    #[cfg(unix)]
    let isolation = super::sandbox::activate(&init.sandbox, listener.local_addr()?.port());
    #[cfg(windows)]
        let isolation = match init.sandbox.as_str() {
            "auto" => Ok(("unavailable", Some("Windows broker OS isolation is unavailable; the worker is supervised by a kill-on-close job".to_owned()))),
            "required" => Err(io::Error::other("required talk sandbox is unavailable on Windows")),
            _ => Err(io::Error::other("invalid sandbox mode")),
        };
    let isolation = match isolation {
        Ok(value) => value,
        Err(error) => {
            write_frame(
                &mut output,
                &json!({"ready":false,"error":error.to_string()}),
            )
            .await?;
            return Err(error);
        }
    };
    let (changed, _) = watch::channel(0);
    let broker = Broker {
        room: Arc::new(Mutex::new(room)),
        changed,
        streams: Arc::new(Semaphore::new(4)),
    };
    write_frame(
        &mut output,
        &json!({"ready":true,"sandbox":isolation.0,"sandbox_reason":isolation.1}),
    )
    .await?;
    let app = router(broker.clone(), init.upstream_token);
    let server = tokio::spawn(async move { axum::serve(listener, app).await });
    let (answers, mut receive) = tokio::sync::mpsc::channel::<Answer>(32);
    let (frames, mut incoming) = tokio::sync::mpsc::channel(16);
    tokio::spawn(async move {
        loop {
            let frame = read_frame::<Request>(&mut input).await;
            let failed = frame.is_err();
            if frames.send(frame).await.is_err() || failed {
                break;
            }
        }
    });
    let mut tasks: HashMap<u64, tokio::task::AbortHandle> = HashMap::new();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            frame = incoming.recv() => match frame.ok_or_else(|| io::Error::other("supervisor disconnected"))?? {
                Request::Call {seq, command} => {
                    command.validate()?;
                    if tasks.len() >= 16 || tasks.contains_key(&seq) { return Err(io::Error::other("control capacity exceeded")); }
                    let b = broker.clone(); let answers = answers.clone();
                    tasks.insert(seq, tokio::spawn(async move { let answer = control(b,seq,command).await; let _ = answers.send(answer).await; }).abort_handle());
                },
                Request::Cancel {seq} => if let Some(task) = tasks.remove(&seq) { task.abort(); },
            },
            Some(answer) = receive.recv() => {
                tasks.remove(&answer.seq);
                write_frame(&mut output, &answer).await?;
            },
            _ = tick.tick() => {
                let closed = { let mut room = broker.room.lock().unwrap(); room.tick(); room.state == "closed" };
                broker.wake();
                if closed { return Ok(()); }
                if server.is_finished() { return Err(io::Error::other("HTTP listener failed")); }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tower::ServiceExt;

    #[tokio::test]
    async fn all_worker_routes_require_the_private_upstream_credential() {
        let token = "ab".repeat(32);
        let app = router(broker(), token.clone());
        for path in [
            "/session",
            "/conversation",
            "/messages",
            "/messages/id",
            "/events",
            "/unknown",
        ] {
            for method in ["GET", "POST", "OPTIONS"] {
                for supplied in [None, Some("wrong")] {
                    let mut request = axum::http::Request::builder().method(method).uri(path);
                    if let Some(value) = supplied {
                        request = request.header(crate::expose::UPSTREAM_AUTH_HEADER, value);
                    }
                    let response = app
                        .clone()
                        .oneshot(request.body(axum::body::Body::empty()).unwrap())
                        .await
                        .unwrap();
                    assert_eq!(
                        response.status(),
                        StatusCode::UNAUTHORIZED,
                        "{method} {path}"
                    );
                }
            }
        }
        for path in ["/session", "/conversation"] {
            let response = app
                .clone()
                .oneshot(
                    axum::http::Request::get(path)
                        .header(crate::expose::UPSTREAM_AUTH_HEADER, &token)
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let body = axum::body::to_bytes(response.into_body(), 128 * 1024)
                .await
                .unwrap();
            assert!(!String::from_utf8_lossy(&body).contains(&token));
        }
        let duplicate = axum::http::Request::get("/session")
            .header(crate::expose::UPSTREAM_AUTH_HEADER, &token)
            .header(crate::expose::UPSTREAM_AUTH_HEADER, "forged")
            .body(axum::body::Body::empty())
            .unwrap();
        assert_eq!(
            app.oneshot(duplicate).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
    }

    fn broker() -> Broker {
        broker_with(|_| {})
    }
    fn broker_with(f: impl FnOnce(&mut state::RoomState)) -> Broker {
        let (changed, _) = watch::channel(0);
        let mut room = RoomState::new("Topic".into(), String::new(), 3600, 1).unwrap();
        f(&mut room);
        Broker {
            room: Arc::new(Mutex::new(room)),
            changed,
            streams: Arc::new(Semaphore::new(4)),
        }
    }
    #[tokio::test]
    async fn suggestions_are_listed_and_resolved_over_control() {
        let b = broker_with(|room| room.configure(false, true, true));
        let q = state::Question {
            id: "1".repeat(32),
            text: "Why?".into(),
            display_name: "Sam".into(),
        };
        b.room.lock().unwrap().submit(q.clone(), 1).unwrap();
        let listed = control(b.clone(), 1, Control::Suggestions).await;
        assert!(listed.value.is_object());
        assert_eq!(listed.value["suggestions"][0]["text"], "Why?");
        let done = control(
            b.clone(),
            2,
            Control::Resolve {
                id: q.id,
                state: "sent".into(),
            },
        )
        .await;
        assert_eq!(done.status, 200);
        assert_eq!(
            control(b, 3, Control::Suggestions).await.value,
            json!({"suggestions": []})
        );
    }
    #[tokio::test]
    async fn deadline_and_delivery_have_one_outcome() {
        for _ in 0..8 {
            let b = broker();
            let controller = tokio::spawn(control(
                b.clone(),
                1,
                Control::Next {
                    deadline_ms: Some(10),
                },
            ));
            tokio::time::sleep(Duration::from_millis(10)).await;
            let question = state::Question {
                id: "1".repeat(32),
                text: "Question at the deadline".into(),
                display_name: String::new(),
            };
            b.room.lock().unwrap().submit(question, 2).unwrap();
            b.wake();
            let outcome = controller.await.unwrap();
            let mut room = b.room.lock().unwrap();
            match outcome.status {
                200 => {
                    assert_eq!(outcome.value["question"]["id"], "1".repeat(32));
                    assert!(room.attach(2).is_err());
                }
                408 => {
                    assert_eq!(outcome.value["error"], "deadline_exceeded");
                    room.attach(2).unwrap();
                    assert!(room.claim(2).unwrap().is_some());
                }
                code => panic!("unexpected deadline outcome: {code}"),
            }
        }
    }
    #[tokio::test]
    async fn cancellation_releases_an_empty_waiter() {
        let b = broker();
        let waiting = tokio::spawn(control(b.clone(), 1, Control::Next { deadline_ms: None }));
        tokio::task::yield_now().await;
        assert_eq!(b.room.lock().unwrap().waiter, Some(1));
        waiting.abort();
        let _ = waiting.await;
        assert_eq!(b.room.lock().unwrap().waiter, None);
        b.room.lock().unwrap().attach(2).unwrap();
    }
}
