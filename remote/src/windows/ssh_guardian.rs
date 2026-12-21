//! A separate local process owns Windows SSH channels and ConPTY handles.
//! The relay gateway may stop and start while this process keeps the same
//! session map, children, and TCP sockets. Only the private named pipe admits
//! requests; the gateway authenticates remote callers before forwarding.

use axum::{
    body::Body,
    extract::Request,
    http::{header, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use hyper_util::rt::TokioIo;
use std::io;
use std::sync::OnceLock;
use std::time::Duration;

static PIPE: OnceLock<String> = OnceLock::new();
static IDENTITY: OnceLock<String> = OnceLock::new();
static ISOLATED_WORKER: std::sync::OnceLock<()> = std::sync::OnceLock::new();

pub(crate) fn mark_isolated_worker() {
    let _ = ISOLATED_WORKER.set(());
}
const PROTOCOL: u32 = 1;
const STARTUP_TIMEOUT: Duration = Duration::from_secs(10);
const HEALTH_TIMEOUT: Duration = Duration::from_secs(2);
const INFO_TIMEOUT: Duration = Duration::from_secs(3);
const HEALTH_LIMIT: usize = 64;
const INFO_LIMIT: usize = 16 * 1024;

#[derive(serde::Serialize, serde::Deserialize)]
pub struct GuardianInfo {
    protocol: u32,
    config_path: String,
    identity: Option<String>,
}

fn identity() -> Option<String> {
    use sha2::{Digest, Sha256};
    if let Some(saved) = IDENTITY.get() {
        return Some(saved.clone());
    }
    crate::tunnel::load().map(|cfg| {
        let hash: String = Sha256::digest(cfg.secret.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        IDENTITY.get_or_init(|| hash).clone()
    })
}

fn info() -> GuardianInfo {
    // Shell children can write worker state. It cannot carry gateway identity.
    if ISOLATED_WORKER.get().is_some() {
        return GuardianInfo {
            protocol: PROTOCOL,
            config_path: String::new(),
            identity: None,
        };
    }
    GuardianInfo {
        protocol: PROTOCOL,
        config_path: crate::tunnel::config_path()
            .to_string_lossy()
            .to_lowercase(),
        identity: identity(),
    }
}

pub async fn info_response() -> impl axum::response::IntoResponse {
    axum::Json(info())
}

pub fn pipe_for(socket: &str) -> String {
    format!("{socket}-ssh-guardian")
}

pub fn worker_pipe_for(service: &str) -> String {
    format!(r"\\.\pipe\aiherd-worker-{service}")
}

fn isolated_service<'a>(socket: &'a str, sid: &str) -> Option<&'a str> {
    let service = socket.strip_prefix(r"\\.\pipe\aiherd-service-")?;
    if !sid.starts_with("S-1-5-80-") {
        return None;
    }
    (aih_platform::virtual_service_sid(service).ok().as_deref() == Some(sid)).then_some(service)
}

/// The local transport checks each new connection against the exact running
/// Shells SCM process and its virtual account. The worker has no pairing keys.
pub fn validate_worker(service: &str) -> io::Result<()> {
    let pipe = worker_pipe_for(service);
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            healthy(&pipe).await?;
            let (status, bytes) =
                probe(&pipe, "/api/guardian-info", INFO_LIMIT, INFO_TIMEOUT).await?;
            let info: GuardianInfo = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
            if status != StatusCode::OK || info.protocol != PROTOCOL || info.identity.is_some() {
                return Err(io::Error::other("incompatible isolated shell service"));
            }
            Ok(())
        })
}

/// The gateway commits only after all of its listeners are ready. A failed
/// startup owns and reaps its new child, never a guardian retained by a prior
/// gateway. Dropping a committed guard leaves restart persistence unchanged.
#[must_use = "retain until gateway startup succeeds, then commit"]
pub struct StartupGuard {
    child: Option<std::process::Child>,
}

impl StartupGuard {
    pub fn commit(&mut self) {
        self.child.take();
    }

    fn check_child(&mut self) -> io::Result<()> {
        if let Some(child) = &mut self.child {
            if let Some(status) = child.try_wait()? {
                return Err(io::Error::other(format!(
                    "new Windows SSH guardian exited before startup completed: {status}"
                )));
            }
        }
        Ok(())
    }
}

impl Drop for StartupGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn pipe_component(path: &str) -> io::Result<&str> {
    const PREFIX: &str = r"\\.\pipe\";
    path.get(PREFIX.len()..)
        .filter(|name| {
            path.get(..PREFIX.len())
                .is_some_and(|prefix| prefix.replace('/', r"\").eq_ignore_ascii_case(PREFIX))
                && !name.is_empty()
                && name.len() <= 200
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
        })
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "a local Windows named pipe is required",
            )
        })
}

/// Validate before reserving the gateway pipe or spawning any child. Reserved
/// service names cannot work as foreground endpoints: clients require SCM
/// identity independently of the server's SID.
pub fn validate_startup_socket(socket: &str) -> crate::error::Result<()> {
    let own = aih_platform::user_sid()?;
    validate_startup_context(
        socket,
        &own,
        std::env::var("AIHERD_DESKTOP_SERVICE_PIPE").ok().as_deref(),
    )
    .map_err(crate::error::AppError::Io)
}

fn validate_startup_context(
    socket: &str,
    own_sid: &str,
    configured: Option<&str>,
) -> io::Result<()> {
    let name = pipe_component(socket)?;
    pipe_component(&pipe_for(socket))?;
    let prefix = "aiherd-service-";
    if name
        .get(..prefix.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
        && !((own_sid == "S-1-5-19" || isolated_service(socket, own_sid).is_some())
            && configured.is_some_and(|base| base.eq_ignore_ascii_case(socket)))
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "aiherd-service- pipes are reserved for the installed LocalService gateway; start it with `aih service start`, or run foreground `aih serve --socket \\\\.\\pipe\\aih-foreground` using a private pipe outside that namespace",
        ));
    }
    Ok(())
}

struct ProbeDriver(tokio::task::JoinHandle<std::result::Result<(), hyper::Error>>);
impl Drop for ProbeDriver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// No credentials are sent. Header/body allocation and the entire exchange are
/// bounded; cancellation also drops the connection driver and its pipe handle.
async fn probe(
    pipe: &str,
    path: &'static str,
    limit: usize,
    timeout: Duration,
) -> io::Result<(StatusCode, Vec<u8>)> {
    use http_body_util::{BodyExt, Empty, Limited};
    tokio::time::timeout(timeout, async {
        let stream = crate::local_transport::connect(pipe).await?;
        let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
            .max_headers(32)
            .max_buf_size(16 * 1024)
            .handshake(TokioIo::new(stream))
            .await
            .map_err(io::Error::other)?;
        let _driver = ProbeDriver(tokio::spawn(connection));
        let request = hyper::Request::get(path)
            .header(header::HOST, "localhost")
            .body(Empty::<bytes::Bytes>::new())
            .map_err(io::Error::other)?;
        let response = sender
            .send_request(request)
            .await
            .map_err(io::Error::other)?;
        let status = response.status();
        if response
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|length| length.to_str().ok()?.parse::<u64>().ok())
            .is_some_and(|length| length > limit as u64)
        {
            return Err(io::Error::other("guardian response exceeds byte limit"));
        }
        let body = Limited::new(response.into_body(), limit)
            .collect()
            .await
            .map_err(|_| io::Error::other("guardian response is invalid or exceeds byte limit"))?
            .to_bytes();
        Ok((status, body.to_vec()))
    })
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "Windows SSH guardian probe timed out",
        )
    })?
}

async fn healthy(pipe: &str) -> io::Result<()> {
    let (status, _) = probe(pipe, "/api/health", HEALTH_LIMIT, HEALTH_TIMEOUT).await?;
    if status != StatusCode::NO_CONTENT {
        return Err(io::Error::other("Windows SSH guardian health check failed"));
    }
    Ok(())
}

async fn validate_info(pipe: &str, expected: &GuardianInfo) -> io::Result<()> {
    let (status, body) = probe(pipe, "/api/guardian-info", INFO_LIMIT, INFO_TIMEOUT).await?;
    let remote: GuardianInfo = serde_json::from_slice(&body)
        .map_err(|_| io::Error::other("invalid Windows SSH guardian handshake response"))?;
    if status != StatusCode::OK
        || remote.protocol != expected.protocol
        || remote.config_path != expected.config_path
        || remote.identity != expected.identity
    {
        return Err(io::Error::other(
            "Windows SSH guardian belongs to another herd or protocol; active sessions must finish before replacement",
        ));
    }
    Ok(())
}

fn absent(error: &io::Error) -> bool {
    // Access denied, busy, malformed/stalled replies, and peer verification
    // failures are existing endpoints, not permission to spawn replacements.
    matches!(error.raw_os_error(), Some(2 | 3))
}

async fn ensure_started(
    pipe: &str,
    expected: &GuardianInfo,
    guard: &mut StartupGuard,
    spawn: impl FnOnce() -> io::Result<std::process::Child>,
) -> io::Result<()> {
    match healthy(pipe).await {
        Ok(()) => return validate_info(pipe, expected).await,
        Err(error) if absent(&error) => {}
        Err(error) => return Err(error),
    }
    guard.child = Some(spawn()?);
    loop {
        guard.check_child()?;
        match healthy(pipe).await {
            Ok(()) => break,
            Err(error) if absent(&error) => tokio::time::sleep(Duration::from_millis(100)).await,
            Err(error) => return Err(error),
        }
    }
    validate_info(pipe, expected).await?;
    guard.check_child()
}

/// Start at most one guardian for this local herd socket. An existing guardian
/// is deliberately reused across successive gateway processes.
pub fn ensure(socket: &str) -> crate::error::Result<StartupGuard> {
    use crate::error::AppError;
    use std::os::windows::process::CommandExt;
    validate_startup_socket(socket)?;
    if let Some(service) = isolated_service(socket, &aih_platform::user_sid()?) {
        validate_worker(service)?;
        PIPE.set(worker_pipe_for(service))
            .map_err(|_| io::Error::other("shell worker already selected"))?;
        return Ok(StartupGuard { child: None });
    }
    let pipe = pipe_for(socket);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(AppError::Io)?;
    let mut guard = StartupGuard { child: None };
    let spawn = || {
        let bin = std::env::current_exe()?;
        let log = std::env::var_os("AIH_SSH_GUARDIAN_LOG").and_then(|path| {
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .ok()
        });
        let stderr = log.map_or_else(std::process::Stdio::null, std::process::Stdio::from);
        std::process::Command::new(bin)
            .arg("__ssh-guardian")
            .arg(&pipe)
            // DETACHED_PROCESS already separates the guardian from the caller's
            // console. CREATE_NEW_PROCESS_GROUP also marks Ctrl+C as ignored,
            // and that attribute leaks into the PowerShell children in ConPTY.
            .creation_flags(0x00000008) // DETACHED_PROCESS
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(stderr)
            .spawn()
    };
    let expected = info();
    rt.block_on(async {
        tokio::time::timeout(
            STARTUP_TIMEOUT,
            ensure_started(&pipe, &expected, &mut guard, spawn),
        )
        .await
    })
    .map_err(|_| AppError::HttpError("Windows SSH guardian startup timed out".into()))?
    .map_err(|error| AppError::HttpError(format!("Windows SSH guardian startup: {error}")))?;
    let _ = PIPE.set(pipe);
    Ok(guard)
}

/// Check compatibility without starting or replacing a guardian.
pub fn validate_existing(socket: &str) -> crate::error::Result<()> {
    use crate::error::AppError;
    let pipe = pipe_for(socket);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(AppError::Io)?;
    let expected = info();
    rt.block_on(validate_info(&pipe, &expected))
        .map_err(|error| AppError::HttpError(format!("Windows SSH guardian handshake: {error}")))
}

/// The elevated coordinator has already selected and validated an SCM
/// LocalService gateway. Its records belong to that service, not to the
/// interactive administrator. Normal foreground/user-store reads stay strict.
pub fn validate_existing_for_service(
    socket: &str,
    root: &std::path::Path,
) -> crate::error::Result<()> {
    use crate::error::AppError;
    aih_platform::validate_private_dir_for_service(root)?;
    let read = |path: &std::path::Path| -> io::Result<Option<crate::tunnel::ProxyConfig>> {
        match std::fs::symlink_metadata(path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
            Ok(_) => {}
        }
        let bytes = aih_platform::read_private_bounded_for_service(path, 1024 * 1024)?;
        serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|_| io::Error::other("invalid service-private relay configuration"))
    };
    let base = root.join("proxy.json");
    let settings = read(&base)?;
    let effective = match settings
        .as_ref()
        .filter(|settings| settings.debug_enabled)
        .and_then(|settings| settings.debug_url.as_deref())
        .filter(|url| !url.is_empty())
    {
        Some(url) => root.join(format!(
            "proxy-debug-{}.json",
            crate::tunnel::relay_slug(url)
        )),
        None => base,
    };
    let stored = read(&effective)?;
    use sha2::{Digest, Sha256};
    let identity = stored.map(|record| {
        Sha256::digest(record.secret.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    });
    let expected = GuardianInfo {
        protocol: PROTOCOL,
        config_path: effective.to_string_lossy().to_lowercase(),
        identity,
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime
        .block_on(validate_info(&pipe_for(socket), &expected))
        .map_err(|error| AppError::HttpError(format!("Windows SSH guardian handshake: {error}")))
}

pub fn active_pipe() -> Option<&'static str> {
    PIPE.get().map(String::as_str)
}

pub async fn proxy(req: Request, next: Next) -> Response {
    proxy_with_pipe(active_pipe(), req, next).await
}

#[doc(hidden)]
pub async fn proxy_with_pipe(pipe: Option<&str>, req: Request, next: Next) -> Response {
    let Some(pipe) = pipe else {
        return next.run(req).await;
    };
    let path = req.uri().path();
    // Public screen, command and scroll routes belong to the sidecar, even
    // for guardian-owned panes. Only direct controls of an owned ConPTY go
    // to the guardian; borrowed winconsole panes must reach the sidecar.
    let owned_control = path.strip_prefix("/api/tty/").is_some_and(|tail| {
        let Some((pane, action)) = tail.split_once('/') else {
            return false;
        };
        pane.strip_prefix("conpty-")
            .is_some_and(|pid| !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()))
            && matches!(action, "input" | "resize" | "kill")
    });
    if !path.starts_with("/api/ssh/")
        && !path.starts_with("/api/panes")
        && !owned_control
        && !path.starts_with("/api/internal/owned")
    {
        return next.run(req).await;
    }
    forward(pipe, req).await
}

async fn forward(pipe: &str, req: Request) -> Response {
    let stream = match crate::local_transport::connect(pipe).await {
        Ok(stream) => stream,
        Err(_) => return StatusCode::BAD_GATEWAY.into_response(),
    };
    let (mut sender, connection) =
        match hyper::client::conn::http1::handshake(TokioIo::new(stream)).await {
            Ok(pair) => pair,
            Err(_) => return StatusCode::BAD_GATEWAY.into_response(),
        };
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let (mut parts, body) = req.into_parts();
    for name in [
        "cookie",
        "authorization",
        "x-aih-secret",
        "x-aih-client",
        "x-aih-peer",
        "proxy-authorization",
    ] {
        parts.headers.remove(name);
    }
    parts
        .headers
        .insert(header::HOST, "localhost".parse().unwrap());
    match sender
        .send_request(hyper::Request::from_parts(parts, body))
        .await
    {
        Ok(response) => {
            let (parts, body) = response.into_parts();
            Response::from_parts(parts, Body::new(body))
        }
        Err(_) => StatusCode::BAD_GATEWAY.into_response(),
    }
}

pub fn run(pipe: &str) -> crate::error::Result<()> {
    use crate::error::AppError;
    // The caller (for example Windows OpenSSH or Task Scheduler) can already
    // ignore Ctrl+C. This per-process attribute is inherited independently of
    // console attachment, including by children hosted in a new pseudoconsole.
    // Reset it before starting any shells; the guardian itself is detached.
    if unsafe { windows_sys::Win32::System::Console::SetConsoleCtrlHandler(None, 0) } == 0 {
        return Err(AppError::Io(std::io::Error::last_os_error()));
    }
    let rt = tokio::runtime::Runtime::new().map_err(AppError::Io)?;
    rt.block_on(async {
        let listener = crate::local_transport::Listener::bind(pipe).map_err(AppError::Io)?;
        let app = crate::web::ssh_guardian_router();
        axum::serve(listener, app).await.map_err(AppError::Io)
    })
}

#[cfg(test)]
#[path = "ssh_guardian_tests.rs"]
mod tests;
