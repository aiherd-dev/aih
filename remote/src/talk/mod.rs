//! Herd-owned, ephemeral talk rooms. No public route can reach the private control plane.
pub mod history;
#[cfg(unix)]
mod sandbox;
mod state;
mod transport;
pub mod worker;
use axum::{
    extract::Path,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    io,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, LazyLock, Mutex,
    },
    time::Duration,
};
use tokio::{
    io::AsyncReadExt,
    sync::{mpsc, oneshot, watch, Semaphore},
};
use worker::{Answer, Control, Request};
static ROOMS: LazyLock<Mutex<HashMap<String, Arc<Room>>>> = LazyLock::new(Default::default);
static CREATION: LazyLock<tokio::sync::Mutex<()>> = LazyLock::new(|| tokio::sync::Mutex::new(()));

struct Guard {
    // Drop order is explicit: revoke locally before closing the retained listener.
    exposure: Arc<crate::expose::LocalLease>,
    stopped: AtomicBool,
    _listener: std::net::TcpListener,
    directory: PathBuf,
    stop: watch::Sender<bool>,
}
impl Guard {
    fn revoke(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        self.exposure.revoke();
        self.stop.send_replace(true);
    }
}
impl Drop for Guard {
    fn drop(&mut self) {
        self.revoke();
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}
struct Room {
    id: String,
    path: PathBuf,
    guard: Arc<Guard>,
    commands: mpsc::Sender<Request>,
    pending: Arc<Mutex<HashMap<u64, oneshot::Sender<Answer>>>>,
    seq: AtomicU64,
    sandbox: String,
    sandbox_reason: Option<String>,
    sandbox_mode: String,
    slots: Arc<Semaphore>,
    deadline: watch::Sender<tokio::time::Instant>,
}
struct Pending {
    room: Arc<Room>,
    seq: u64,
    armed: bool,
}
impl Drop for Pending {
    fn drop(&mut self) {
        self.room.pending.lock().unwrap().remove(&self.seq);
        if self.armed
            && self
                .room
                .commands
                .try_send(Request::Cancel { seq: self.seq })
                .is_err()
        {
            self.room.guard.revoke();
        }
    }
}
impl Room {
    async fn call(self: &Arc<Self>, command: Control) -> io::Result<Answer> {
        command.validate()?;
        if self.guard.stopped.load(Ordering::SeqCst) {
            return Err(io::Error::other("room closed"));
        }
        let extension = match command {
            Control::Extend { seconds } => Duration::from_secs(seconds),
            _ => Duration::ZERO,
        };
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let (send, receive) = oneshot::channel();
        {
            let mut pending = self.pending.lock().unwrap();
            if pending.len() >= 16 {
                return Err(io::Error::other("talk control capacity reached"));
            }
            pending.insert(seq, send);
        }
        let mut pending = Pending {
            room: self.clone(),
            seq,
            armed: true,
        };
        self.commands
            .send(Request::Call { seq, command })
            .await
            .map_err(|_| io::Error::other("worker disconnected"))?;
        let answer = receive
            .await
            .map_err(|_| io::Error::other("worker disconnected"))?;
        pending.armed = false;
        if answer.status < 300 && !extension.is_zero() {
            self.deadline.send_modify(|d| *d += extension);
        }
        Ok(answer)
    }
    async fn status(self: &Arc<Self>) -> io::Result<Answer> {
        let mut answer = self.call(Control::Status).await?;
        answer.value["id"] = json!(self.id);
        answer.value["control_socket"] = json!(self.path);
        answer.value["sandbox"] = json!(self.sandbox);
        answer.value["sandbox_mode"] = json!(self.sandbox_mode);
        answer.value["sandbox_reason"] = json!(self.sandbox_reason);
        Ok(answer)
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Create {
    title: String,
    #[serde(default)]
    description: String,
    expires_in: u64,
    #[serde(default)]
    watch: bool,
    #[serde(default)]
    suggest: bool,
    #[serde(default)]
    history: bool,
    #[serde(default = "auto")]
    sandbox: String,
}
fn auto() -> String {
    "auto".into()
}
fn error(code: u16, message: impl ToString) -> Response {
    (
        StatusCode::from_u16(code).unwrap(),
        Json(json!({"error":message.to_string()})),
    )
        .into_response()
}
pub fn control_router() -> Router {
    Router::new()
        .route("/api/internal/talk", axum::routing::post(create))
        .route("/api/internal/talk/{id}", get(status).delete(stop))
}
fn lookup(id: &str) -> Option<Arc<Room>> {
    ROOMS.lock().unwrap().get(id).cloned()
}
async fn status(Path(id): Path<String>) -> Response {
    let Some(room) = lookup(&id) else {
        return error(404, "room not found");
    };
    match tokio::time::timeout(Duration::from_secs(5), room.status()).await {
        Ok(Ok(answer)) => Json(answer.value).into_response(),
        _ => error(503, "talk worker unavailable"),
    }
}
async fn stop(Path(id): Path<String>) -> Response {
    let Some(room) = lookup(&id) else {
        return error(404, "room not found");
    };
    let _ = tokio::time::timeout(Duration::from_secs(1), room.call(Control::Stop)).await;
    room.guard.revoke();
    ROOMS.lock().unwrap().remove(&id);
    StatusCode::NO_CONTENT.into_response()
}
async fn create(Json(c): Json<Create>) -> Response {
    if aih_swarm::private() {
        return error(403, "public Talk rooms are off in a private herd");
    }
    if let Err((code, message)) = state::metadata(&c.title, &c.description, c.expires_in) {
        return error(code, message);
    }
    if !["auto", "required"].contains(&c.sandbox.as_str()) {
        return error(400, "invalid sandbox mode");
    }
    tokio::spawn(async move {
        match create_complete(c).await {
            Ok(value) => Json(value).into_response(),
            Err(e) => error(503, e),
        }
    })
    .await
    .unwrap_or_else(|_| error(500, "talk creation failed"))
}
async fn create_complete(c: Create) -> io::Result<Value> {
    state::metadata(&c.title, &c.description, c.expires_in)
        .map_err(|(_, e)| io::Error::other(e))?;
    if !["auto", "required"].contains(&c.sandbox.as_str()) {
        return Err(io::Error::other("invalid sandbox mode"));
    }
    #[cfg(windows)]
    if c.sandbox == "required" {
        return Err(io::Error::other("required talk sandbox is unavailable on Windows; use --sandbox auto for a supervised worker without OS isolation"));
    }
    let _serial = CREATION.lock().await;
    if ROOMS.lock().unwrap().len() >= 4 {
        return Err(io::Error::other("active room limit reached"));
    }
    let id = aih_ohttp::hex(&aih_ohttp::rand_bytes::<16>());
    #[allow(unused_mut)]
    let mut directory = std::env::temp_dir().join(format!("aih-talk-{id}"));
    // Darwin's per-user temp directory can exceed sockaddr_un's path budget.
    #[cfg(unix)]
    if directory.as_os_str().len() + "/control.sock".len() >= 100 {
        directory = PathBuf::from("/tmp").join(format!("aih-talk-{id}"));
    }
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let address = listener.local_addr()?;
    let upstream_token = aih_ohttp::hex(&aih_ohttp::rand_bytes::<32>());
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(&directory)?;
    }
    #[cfg(windows)]
    aih_platform::private_dir(&directory)?;
    let (stop, mut stopping) = watch::channel(false);
    struct CreationGuard(Option<Arc<Guard>>);
    impl Drop for CreationGuard {
        fn drop(&mut self) {
            if let Some(guard) = &self.0 {
                guard.revoke();
            }
        }
    }
    let guard = Arc::new(Guard {
        exposure: Arc::new(crate::expose::LocalLease::default()),
        stopped: AtomicBool::new(false),
        _listener: listener,
        directory: directory.clone(),
        stop,
    });
    let mut creation_guard = CreationGuard(Some(guard.clone()));
    #[cfg(unix)]
    let path = directory.join("control.sock");
    #[cfg(windows)]
    let path = PathBuf::from(format!(r"\\.\pipe\aiherd-service-talk-{id}"));
    #[cfg(unix)]
    let control_listener = {
        use std::os::unix::fs::PermissionsExt;
        let listener = tokio::net::UnixListener::bind(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        listener
    };
    #[cfg(windows)]
    let mut control_listener = crate::local_transport::Listener::bind(&path.to_string_lossy())?;
    let transport::Worker {
        mut child,
        mut input,
        mut output,
        lifetime,
    } = transport::spawn(&guard._listener).await?;
    worker::write_frame(
        &mut output,
        &worker::Init {
            upstream_token: upstream_token.clone(),
            title: c.title,
            description: c.description,
            expires_in: c.expires_in,
            sandbox: c.sandbox.clone(),
            watch: c.watch,
            suggest: c.suggest,
            history: c.history,
        },
    )
    .await?;
    let ready: Value =
        tokio::time::timeout(Duration::from_secs(10), worker::read_frame(&mut input))
            .await
            .map_err(|_| io::Error::other("talk sandbox startup timed out"))??;
    if ready["ready"] != true {
        return Err(io::Error::other(
            ready["error"]
                .as_str()
                .unwrap_or("invalid talk worker readiness"),
        ));
    }
    if ![Some("active"), Some("unavailable")].contains(&ready["sandbox"].as_str()) {
        return Err(io::Error::other("invalid talk worker readiness"));
    }
    if c.sandbox == "required" && ready["sandbox"] != "active" {
        return Err(io::Error::other("required talk sandbox unavailable"));
    }
    let (commands, mut receive) = mpsc::channel::<Request>(32);
    let room = Arc::new(Room {
        id: id.clone(),
        path,
        guard: guard.clone(),
        commands,
        pending: Arc::new(Mutex::new(HashMap::new())),
        seq: AtomicU64::new(1),
        sandbox: ready["sandbox"].as_str().unwrap().into(),
        sandbox_reason: ready["sandbox_reason"].as_str().map(str::to_owned),
        sandbox_mode: c.sandbox,
        slots: Arc::new(Semaphore::new(12)),
        deadline: watch::Sender::new(
            tokio::time::Instant::now() + Duration::from_secs(c.expires_in),
        ),
    });
    let (frames, mut incoming) = mpsc::channel(16);
    let reader = tokio::spawn(async move {
        while let Ok(answer) = worker::read_frame::<Answer>(&mut input).await {
            if frames.send(answer).await.is_err() {
                break;
            }
        }
    });
    let pending = room.pending.clone();
    let monitor_guard = guard.clone();
    let monitor_id = id.clone();
    let mut deadline = room.deadline.subscribe();
    // This task is the only worker owner. Every exit revokes before killing/releasing listeners.
    tokio::spawn(async move {
        struct Revoke(Arc<Guard>);
        impl Drop for Revoke {
            fn drop(&mut self) {
                self.0.revoke();
            }
        }
        let _lifetime = lifetime;
        let _revoke = Revoke(monitor_guard.clone());
        let expiry = tokio::time::sleep_until(*deadline.borrow_and_update());
        tokio::pin!(expiry);
        loop {
            tokio::select! {
                _ = stopping.changed() => break,
                _ = &mut expiry => break,
                Ok(()) = deadline.changed() => expiry.as_mut().reset(*deadline.borrow_and_update()),
                _ = child.wait() => break,
                request = receive.recv() => match request { Some(request) => if !matches!(tokio::time::timeout(Duration::from_secs(5), worker::write_frame(&mut output,&request)).await, Ok(Ok(()))) {break;}, None => break },
                answer = incoming.recv() => match answer {
                    Some(answer) => {
                        if !(200..600).contains(&answer.status) || !answer.value.is_object() { break; }
                        if let Some(send) = pending.lock().unwrap().remove(&answer.seq) { let _ = send.send(answer); }
                    }, None => break,
                },
            }
        }
        monitor_guard.revoke();
        pending.lock().unwrap().clear();
        reader.abort();
        let _ = child.kill().await;
        let _ = child.wait().await;
        ROOMS.lock().unwrap().remove(&monitor_id);
    });
    let private_room = room.clone();
    let mut stopping = guard.stop.subscribe();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stopping.changed() => break,
                accepted = async {
                    #[cfg(unix)]
                    { control_listener.accept().await.map(|(io,_)| Box::new(io) as crate::byte_stream::Socket) }
                    #[cfg(windows)]
                    { use axum::serve::Listener; Ok::<_,io::Error>(Box::new(control_listener.accept().await.0) as crate::byte_stream::Socket) }
                } => match accepted {
                    Ok(socket) => {
                        let Ok(permit) = private_room.slots.clone().try_acquire_owned() else { continue; };
                        let room = private_room.clone(); tokio::spawn(async move { let _permit = permit; let _ = private_connection(room,socket).await; });
                    }, Err(_) => {private_room.guard.revoke();break;},
                },
            }
        }
    });
    // Probe inherited TCP accept/serve after sandbox activation, before publication.
    let probe_token = upstream_token.clone();
    tokio::task::spawn_blocking(move || {
        ureq::AgentBuilder::new()
            .redirects(0)
            .timeout(Duration::from_secs(5))
            .build()
            .get(&format!("http://{address}/session"))
            .set(crate::expose::UPSTREAM_AUTH_HEADER, &probe_token)
            .call()
            .map(|_| ())
            .map_err(|_| io::Error::other("talk sandbox HTTP probe failed"))
    })
    .await
    .map_err(io::Error::other)??;
    let publication = crate::expose::publish(
        format!("http://{address}"),
        // The room's own deadline revokes earlier; this ceiling leaves room for `aih talk extend`.
        state::MAX_LIFETIME,
        aih_ohttp::hex(&aih_ohttp::rand_bytes::<16>()),
        guard.exposure.clone(),
        upstream_token,
    )
    .await;
    let publication = match publication {
        Ok(p) => p,
        Err(e) => {
            guard.revoke();
            return Err(io::Error::other(e));
        }
    };
    let exposure_id = publication["expose"]["id"]
        .as_str()
        .ok_or_else(|| io::Error::other("missing exposure ID"))?
        .to_owned();
    let exposure_url = publication["url"]
        .as_str()
        .ok_or_else(|| io::Error::other("missing exposure URL"))?;
    let fragment = exposure_url
        .split_once('#')
        .ok_or_else(|| io::Error::other("invalid exposure URL"))?
        .1;
    let url = format!("https://talk.aiherd.dev/#i={exposure_id}&{fragment}");
    // A worker failure while status was loading must not resurrect an unavailable room.
    let status = room.status().await?;
    if guard.stopped.load(Ordering::SeqCst) {
        return Err(io::Error::other("talk worker unavailable"));
    }
    ROOMS.lock().unwrap().insert(id, room);
    creation_guard.0 = None;
    Ok(json!({"url":url,"room":status.value}))
}
async fn private_connection(
    room: Arc<Room>,
    mut socket: crate::byte_stream::Socket,
) -> io::Result<()> {
    let command: Control =
        tokio::time::timeout(Duration::from_secs(5), worker::read_frame(&mut socket))
            .await
            .map_err(|_| io::Error::other("control request timed out"))??;
    command.validate()?;
    let stop = matches!(command, Control::Stop);
    let mut closing = room.guard.stop.subscribe();
    let mut unexpected = [0];
    let answer = tokio::select! {
        answer = room.call(command) => answer?,
        _ = socket.read(&mut unexpected) => return Ok(()),
        _ = closing.changed() => return Ok(()),
    };
    worker::write_frame(&mut socket, &answer).await?;
    if stop {
        room.guard.revoke();
    }
    Ok(())
}

/// Private control commands intentionally bypass the gateway client's bounded request timeout.
pub async fn local_control(path: &str, command: Control) -> io::Result<Answer> {
    let mut socket = crate::local_transport::connect(path).await?;
    worker::write_frame(&mut socket, &command).await?;
    worker::read_frame(&mut socket).await
}

/// Read a complete redirected reply without creating a temporary file.
/// Refuse terminal input before querying or attaching to a herd.
pub fn read_reply_input(input: impl std::io::Read, is_terminal: bool) -> io::Result<Vec<u8>> {
    use std::io::Read;
    if is_terminal {
        return Err(io::Error::other("reply requires piped or redirected stdin; supply complete JSON and EOF in the same launch"));
    }
    let mut bytes = Vec::new();
    input
        .take((worker::IPC_LIMIT + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > worker::IPC_LIMIT {
        return Err(io::Error::other("reply file too large"));
    }
    Ok(bytes)
}

/// Publish once, optionally retaining this command for the next delivery.
/// The final answer determines command success; a failed receive never retries publication.
pub async fn reply_and_next(
    path: &str,
    bytes: &[u8],
    next: bool,
    stdout: &mut impl std::io::Write,
    stderr: &mut impl std::io::Write,
) -> io::Result<Answer> {
    if bytes.len() > worker::IPC_LIMIT {
        return Err(io::Error::other("reply file too large"));
    }
    let reply = serde_json::from_slice(bytes).map_err(io::Error::other)?;
    let answer = local_control(path, Control::Reply { reply }).await?;
    if next && answer.status < 300 {
        writeln!(stderr, "{}", answer.value)?;
        stderr.flush()?;
        let answer = local_control(path, Control::Next { deadline_ms: None }).await?;
        writeln!(stdout, "{}", answer.value)?;
        stdout.flush()?;
        Ok(answer)
    } else {
        writeln!(stdout, "{}", answer.value)?;
        stdout.flush()?;
        Ok(answer)
    }
}
