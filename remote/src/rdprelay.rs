//! RDP through the relay, the herd's half (`docs/rdp-relay.md`): the VNC
//! routes' shape with `rdpproxy::serve_one` behind the duplex. `POST
//! /api/rdp/stream/{id}` carries viewer→herd bytes, `GET` is the chunked
//! sealed herd→viewer stream. Negotiated byte replay retains both RDP endpoints
//! across HTTP detach; legacy GETs still close their session on detach.

mod recovery;

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Json;
use tokio::io::{DuplexStream, ReadHalf};
use tokio::sync::Mutex as AsyncMutex;
use tracing::{info, warn};

use crate::vncrelay::{InputQuery, ViewerInput};

pub const CONTENT_TYPE: &str = "application/x-aih-rdp";

#[derive(Clone)]
struct RdpCreds {
    user: String,
    pass: String,
    target: String,
    security: crate::rdpproxy::BackendSecurity,
    desktop: Option<String>,
    mode: String,
    handovers: Arc<crate::rdpproxy::Handovers>,
}

struct RdpSession {
    to_viewer: Arc<AsyncMutex<ReadHalf<DuplexStream>>>,
    from_viewer: AsyncMutex<ViewerInput>,
    recovery: Mutex<Option<Arc<recovery::Recovery>>>,
    cancel: tokio::sync::watch::Sender<bool>,
    done: tokio::sync::watch::Receiver<Option<bool>>,
}

impl RdpSession {
    fn cancel(&self) {
        self.cancel.send_replace(true);
        if let Some(output) = self.recovery.lock().unwrap().as_ref() {
            output.stop.send_replace(true);
        }
    }
}

impl Drop for RdpSession {
    fn drop(&mut self) {
        self.cancel();
    }
}

#[derive(Clone)]
struct RdpState {
    setup: Arc<AsyncMutex<()>>,
    creds: Arc<Mutex<Option<RdpCreds>>>,
    sessions: Arc<Mutex<HashMap<String, SessionSlot>>>,
    #[cfg(target_os = "linux")]
    recovery_started: Arc<std::sync::Once>,
}

#[cfg(target_os = "linux")]
fn start_gnome_recovery(st: &RdpState) {
    st.recovery_started.call_once(|| {
        let creds = Arc::downgrade(&st.creds);
        let setup = Arc::downgrade(&st.setup);
        let sessions = Arc::downgrade(&st.sessions);
        tokio::spawn(gnome_recovery_loop(
            creds,
            setup,
            sessions,
            recover_gnome_handover,
        ));
    });
}

#[cfg(target_os = "linux")]
async fn recover_gnome_handover() -> bool {
    let diagnostics = crate::rdp_linux::diagnostics::diagnose().await;
    let attempted = !diagnostics.is_empty();
    for diagnostic in diagnostics {
        match crate::rdp_linux::diagnostics::recover(&diagnostic).await {
            Ok(true) => info!(
                code = diagnostic.code,
                "rdp: restarted stuck GNOME desktop handover"
            ),
            Ok(false) => {} // It recovered or changed during detection.
            Err(error) => {
                warn!(code = diagnostic.code, %error, "rdp: GNOME desktop handover recovery failed")
            }
        }
    }
    attempted
}

#[cfg(target_os = "linux")]
async fn gnome_recovery_loop<F, Fut>(
    creds: Weak<Mutex<Option<RdpCreds>>>,
    setup: Weak<AsyncMutex<()>>,
    sessions: Weak<Mutex<HashMap<String, SessionSlot>>>,
    mut recover: F,
) where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let mut last_attempt: Option<tokio::time::Instant> = None;
    loop {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let (Some(creds), Some(setup), Some(sessions)) =
            (creds.upgrade(), setup.upgrade(), sessions.upgrade())
        else {
            return;
        };
        // Serialize with explicit enable/disable, then inspect the current
        // configuration. Existing clients need no status polling or update.
        let _setup = setup.lock().await;
        if !creds
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|c| c.mode == "remote-login")
        {
            continue;
        }
        // An abandoned login can leave HandoverIsWaiting set indefinitely.
        // Repair it when a viewer needs a desktop, never churn an idle service.
        if !sessions
            .lock()
            .unwrap()
            .values()
            .any(|s| matches!(s, SessionSlot::Active(_)))
        {
            continue;
        }
        if last_attempt.is_some_and(|at| at.elapsed() < Duration::from_secs(60)) {
            continue;
        }
        let began = tokio::time::Instant::now();
        if recover().await {
            last_attempt = Some(began);
        }
    }
}

// Remember recently closed stream IDs so late POSTs cannot resurrect them.
// In particular, a GDM redirect closes its old stream before the viewer has
// necessarily finished uploading frame acknowledgements.
enum SessionSlot {
    Active(Arc<RdpSession>),
    Closed(Instant),
}
const CLOSED_TTL: Duration = Duration::from_secs(60);
const UNCLAIMED: Duration = Duration::from_secs(60);
const MAX_CLOSED: usize = 1024;

fn prune_closed(map: &mut HashMap<String, SessionSlot>) {
    map.retain(|_, slot| match slot {
        SessionSlot::Active(_) => true,
        SessionSlot::Closed(at) => at.elapsed() < CLOSED_TTL,
    });
    while map
        .values()
        .filter(|slot| matches!(slot, SessionSlot::Closed(_)))
        .count()
        > MAX_CLOSED
    {
        let oldest = map
            .iter()
            .filter_map(|(id, slot)| match slot {
                SessionSlot::Closed(at) => Some((id.clone(), *at)),
                _ => None,
            })
            .min_by_key(|(_, at)| *at)
            .unwrap()
            .0;
        map.remove(&oldest);
    }
}

fn close_session(
    sessions: &Mutex<HashMap<String, SessionSlot>>,
    id: &str,
    expected: &Weak<RdpSession>,
) {
    let mut map = sessions.lock().unwrap();
    if matches!(map.get(id), Some(SessionSlot::Active(current)) if expected.ptr_eq(&Arc::downgrade(current)))
    {
        if let Some(SessionSlot::Active(sess)) = map.get(id) {
            sess.cancel();
        }
        map.insert(id.to_owned(), SessionSlot::Closed(Instant::now()));
        prune_closed(&mut map);
    }
}

#[derive(serde::Deserialize)]
struct EnableReq {
    #[serde(default)]
    user: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    security: Option<String>,
    #[serde(default)]
    desktop: Option<String>,
    #[serde(default)]
    mode: Option<String>,
}

async fn desktops() -> Json<Vec<crate::rdp_desktop::Desktop>> {
    Json(crate::rdp_desktop::list().await)
}

async fn capabilities() -> Json<serde_json::Value> {
    #[cfg(target_os = "linux")]
    {
        Json(serde_json::to_value(crate::rdp_linux::capabilities().await).unwrap())
    }
    #[cfg(not(target_os = "linux"))]
    {
        Json(
            serde_json::json!({"separate_session": false, "backends": [], "desktops": crate::rdp_desktop::list().await}),
        )
    }
}

async fn enable(State(st): State<RdpState>, Json(req): Json<EnableReq>) -> Response {
    let _setup = st.setup.lock().await;
    if req
        .mode
        .as_deref()
        .is_some_and(|m| !matches!(m, "remote-login" | "virtual" | "manual"))
    {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"ok": false, "error": "mode must be remote-login, virtual, or manual"}))).into_response();
    }
    if req.mode.as_deref() == Some("manual") && req.desktop.is_some() {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"ok": false, "error": "manual mode cannot select a local desktop"}))).into_response();
    }
    #[cfg(not(target_os = "linux"))]
    if req.mode.as_deref().is_some_and(|m| m != "manual") {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"ok": false, "error": "session modes require Linux"})),
        )
            .into_response();
    }
    if req.user.is_empty() || req.password.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"ok": false, "error": "RDP needs the username and password of an account allowed to use the target RDP server"})),
        )
            .into_response();
    }
    let requested_security = match req.security.as_deref().unwrap_or("auto") {
        "auto" => None,
        "nla" => Some(crate::rdpproxy::BackendSecurity::Nla),
        "tls" => Some(crate::rdpproxy::BackendSecurity::Tls),
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "ok": false, "error": "security must be auto, nla, or tls"
                })),
            )
                .into_response()
        }
    };
    #[cfg(target_os = "linux")]
    let default_target = req.target.is_none();
    if req.desktop.is_some() && req.target.is_some() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"ok": false,
            "error": "--desktop selects a local RDP setup; do not combine it with --rdp-target"})),
        )
            .into_response();
    }
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut target = req
        .target
        .clone()
        .unwrap_or_else(|| crate::rdpproxy::DEFAULT_TARGET.to_string());
    let mut selected_desktop = None;
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut mode = "manual".to_owned();
    if req.target.is_some() && req.mode.as_deref().is_some_and(|m| m != "manual") {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"ok": false, "error": "An explicit target requires manual mode"}))).into_response();
    }
    #[cfg(target_os = "linux")]
    if default_target {
        let caps = crate::rdp_linux::capabilities().await;
        let selected =
            match crate::rdp_linux::choose_mode(&caps, req.mode.as_deref(), req.desktop.as_deref())
            {
                Ok(mode) => mode,
                Err(error) => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({"ok": false, "error": error})),
                    )
                        .into_response()
                }
            };
        mode = selected.to_owned();
        let setup: Result<(), String> = async {
            match selected {
                "remote-login" => {
                    if req.desktop.is_some() {
                        return Err(
                            "GNOME Remote Login selects the user's desktop at GDM; omit --desktop"
                                .into(),
                        );
                    }
                    if requested_security == Some(crate::rdpproxy::BackendSecurity::Tls) {
                        return Err(
                            "GNOME Remote Login requires NLA; omit --rdp-security tls".into()
                        );
                    }
                    target =
                        crate::rdp_gnome::enable_remote_login(&req.user, &req.password).await?;
                }
                "virtual" => {
                    let desktop =
                        crate::rdp_linux::choose_virtual(&caps.desktops, req.desktop.as_deref())?
                            .ok_or("Install a supported X11 desktop for xrdp")?;
                    crate::rdp_xrdp::try_enable(&desktop, &req.user).await?;
                    selected_desktop = Some(desktop.id);
                }
                "manual" => {}
                _ => unreachable!(),
            }
            Ok(())
        }
        .await;
        if let Err(error) = setup {
            return Json(serde_json::json!({"ok": false, "error": error})).into_response();
        }
        if selected != "manual" {
            for _ in 0..40 {
                if tokio::net::TcpStream::connect(&target).await.is_ok() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    if req.desktop.is_some() {
        let available = crate::rdp_desktop::list().await;
        selected_desktop = match crate::rdp_desktop::choose(&available, req.desktop.as_deref()) {
            Ok(choice) => choice.map(|d| d.id),
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({"ok": false, "error": e})),
                )
                    .into_response()
            }
        };
    }
    match crate::rdpproxy::check_login(&target, &req.user, &req.password, requested_security).await
    {
        Ok(security) => {
            let desktop_id = selected_desktop.clone();
            *st.creds.lock().unwrap() = Some(RdpCreds {
                user: req.user,
                pass: req.password,
                target: target.clone(),
                security,
                desktop: selected_desktop,
                mode: mode.clone(),
                handovers: Arc::new(crate::rdpproxy::Handovers::default()),
            });
            #[cfg(target_os = "linux")]
            if mode == "remote-login" {
                start_gnome_recovery(&st);
            }
            info!(%target, security = security.as_str(), "rdp: enabled");
            Json(
                serde_json::json!({ "ok": true, "security": security.as_str(),
                "credentials_verified": security == crate::rdpproxy::BackendSecurity::Nla,
                "desktop": desktop_id, "mode": mode, "target": target }),
            )
            .into_response()
        }
        Err(e) => {
            warn!(%target, %e, "rdp: enable refused");
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })).into_response()
        }
    }
}

async fn disable(State(st): State<RdpState>) -> Response {
    let _setup = st.setup.lock().await;
    *st.creds.lock().unwrap() = None;
    let mut sessions = st.sessions.lock().unwrap();
    for slot in sessions.values() {
        if let SessionSlot::Active(sess) = slot {
            sess.cancel();
        }
    }
    sessions.clear();
    Json(serde_json::json!({ "ok": true })).into_response()
}

async fn status(State(st): State<RdpState>) -> Response {
    let creds = st.creds.lock().unwrap().clone();
    #[allow(unused_mut)]
    let mut available = cfg!(windows) || creds.is_some();
    #[allow(unused_mut)]
    let mut reason: Option<String> = None;
    #[cfg(not(target_os = "linux"))]
    let caps = serde_json::Value::Null;
    #[allow(unused_mut)]
    let mut diagnostics = serde_json::json!([]);
    #[cfg(target_os = "linux")]
    let caps = {
        let discovered = crate::rdp_linux::capabilities().await;
        available |= discovered.backends.iter().any(|b| b.installed);
        if !available {
            reason = Some(
                "Install GNOME Remote Desktop and GDM, or xrdp + xorgxrdp and an X11 desktop"
                    .into(),
            );
        }
        if creds.as_ref().map_or_else(
            || {
                discovered
                    .backends
                    .iter()
                    .any(|b| b.mode == "remote-login" && b.running)
            },
            |c| c.mode == "remote-login",
        ) {
            diagnostics =
                serde_json::to_value(crate::rdp_linux::diagnostics::diagnose().await).unwrap();
        }
        serde_json::to_value(discovered).unwrap()
    };
    Json(serde_json::json!({
        "available": available,
        "capabilities": caps,
        "diagnostics": diagnostics,
        "mode": creds.as_ref().map(|c| &c.mode),
        "separate_session": cfg!(target_os = "linux"),
        "reason": reason,
        "armed": creds.is_some(),
        "target": creds.as_ref().map(|c| c.target.clone()),
        "security": creds.as_ref().map(|c| c.security.as_str()),
        "desktop": creds.as_ref().and_then(|c| c.desktop.clone()),
        "credentials_verified": creds.as_ref().map(|c| c.security == crate::rdpproxy::BackendSecurity::Nla),
        "active_sessions": st.sessions.lock().unwrap().values().filter(|slot| matches!(slot, SessionSlot::Active(_))).count(),
        "ordered_input": true,
        "resume": "bytes-v1",
        "user": crate::hostinfo::account(),
    }))
    .into_response()
}

/// The session for `id`, spawning its splice the first time either side
/// touches it. Closed IDs and noninitial uploads never create a backend.
fn session(st: &RdpState, id: &str, allow_create: bool) -> Result<Arc<RdpSession>, StatusCode> {
    let creds = st
        .creds
        .lock()
        .unwrap()
        .clone()
        .ok_or(StatusCode::CONFLICT)?;
    let mut map = st.sessions.lock().unwrap();
    prune_closed(&mut map);
    match map.get(id) {
        Some(SessionSlot::Active(s)) => return Ok(Arc::clone(s)),
        Some(SessionSlot::Closed(_)) => return Err(StatusCode::GONE),
        None if !allow_create => return Err(StatusCode::GONE),
        None => {}
    }
    let (viewer_end, near) = tokio::io::duplex(256 * 1024);
    let (to_viewer, from_viewer) = tokio::io::split(near);
    let (complete, done) = tokio::sync::watch::channel(None);
    let (cancel, mut cancelled) = tokio::sync::watch::channel(false);
    let sess = Arc::new(RdpSession {
        cancel,
        done,
        recovery: Mutex::new(None),
        to_viewer: Arc::new(AsyncMutex::new(to_viewer)),
        from_viewer: AsyncMutex::new(ViewerInput {
            writer: from_viewer,
            next: 0,
            pending: BTreeMap::new(),
        }),
    });
    map.insert(id.to_string(), SessionSlot::Active(Arc::clone(&sess)));
    let weak = Arc::downgrade(&sess);
    let short = id[..id.len().min(8)].to_string();
    let who = format!("serve:{short}");
    let sessions = Arc::clone(&st.sessions);
    let id = id.to_string();
    tokio::spawn(close_if_unclaimed(
        Arc::clone(&sessions),
        id.clone(),
        Arc::downgrade(&sess),
    ));
    tokio::spawn(async move {
        info!(id = %short, target = %creds.target, "rdp: session opened");
        let result = tokio::select! {
            _ = cancelled.wait_for(|v| *v) => return,
            result = crate::rdpproxy::serve_one(
            viewer_end,
            creds.security,
            &creds.target,
            &creds.user,
            &creds.pass,
            &who,
            &creds.handovers,
            ) => result,
        };
        complete.send_replace(Some(result.is_ok()));
        match result {
            Ok((a, b)) => {
                info!(id = %short, viewer_to_server = a, server_to_viewer = b, "rdp: session ended")
            }
            Err(e) => info!(id = %short, %e, "rdp: session ended"),
        }
        let resumable = weak
            .upgrade()
            .is_some_and(|s| s.recovery.lock().unwrap().is_some());
        if !resumable {
            close_session(&sessions, &id, &weak);
        }
    });
    Ok(sess)
}

async fn close_if_unclaimed(
    sessions: Arc<Mutex<HashMap<String, SessionSlot>>>,
    id: String,
    weak: Weak<RdpSession>,
) {
    tokio::time::sleep(UNCLAIMED).await;
    let Some(sess) = weak.upgrade() else { return };
    let unclaimed = sess.recovery.lock().unwrap().is_none() && sess.to_viewer.try_lock().is_ok();
    drop(sess);
    if unclaimed {
        info!(%id, "rdp: closing a session no viewer attached to");
        close_session(&sessions, &id, &weak);
    }
}

async fn post_stream(
    State(st): State<RdpState>,
    Path(id): Path<String>,
    Query(q): Query<InputQuery>,
    body: Bytes,
) -> Response {
    let sess = match session(&st, &id, q.seq.is_none_or(|seq| seq == 0)) {
        Ok(sess) => sess,
        // The downstream GET owns the final bytes/EOF. Acknowledge late
        // uploads without creating another backend or truncating that GET.
        Err(StatusCode::GONE) => return StatusCode::NO_CONTENT.into_response(),
        Err(code) => return code.into_response(),
    };
    let mut input = sess.from_viewer.lock().await;
    match input.write(q.seq, body).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(StatusCode::GONE) => StatusCode::NO_CONTENT.into_response(),
        Err(code) => code.into_response(),
    }
}

/// Removing the session is what ends its splice: the task's viewer end then
/// reads EOF from a dropped duplex.
struct Detach {
    st: RdpState,
    id: String,
    session: Weak<RdpSession>,
}

impl Drop for Detach {
    fn drop(&mut self) {
        close_session(&self.st.sessions, &self.id, &self.session);
    }
}

async fn get_stream(State(st): State<RdpState>, Path(id): Path<String>) -> Response {
    let sess = match session(&st, &id, true) {
        Ok(sess) => sess,
        Err(code) => return code.into_response(),
    };
    if sess.recovery.lock().unwrap().is_some() {
        return StatusCode::CONFLICT.into_response();
    }
    let Ok(rd) = Arc::clone(&sess.to_viewer).try_lock_owned() else {
        return StatusCode::CONFLICT.into_response();
    };
    let detach = Detach {
        st,
        id,
        session: Arc::downgrade(&sess),
    };
    let body = crate::byte_stream::read_body(rd, detach);
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, CONTENT_TYPE)
        .body(body)
        .unwrap()
}

#[derive(serde::Deserialize, Default)]
struct RecoveryQuery {
    from: Option<u64>,
    #[serde(default)]
    create: bool,
    seq: Option<u64>,
    ack: Option<u64>,
    #[serde(default)]
    close: bool,
}

async fn get_recoverable(
    State(st): State<RdpState>,
    Path(id): Path<String>,
    Query(q): Query<RecoveryQuery>,
) -> Response {
    let Some(from) = q.from else {
        return get_stream(State(st), Path(id)).await;
    };
    let sess = match session(&st, &id, q.create && from == 0) {
        Ok(s) => s,
        Err(code) => return code.into_response(),
    };
    let output = {
        let mut recovery = sess.recovery.lock().unwrap();
        recovery
            .get_or_insert_with(|| {
                let output = recovery::Recovery::new();
                output.pump(sess.to_viewer.clone(), Some(sess.done.clone()));
                let weak = Arc::downgrade(&sess);
                let sessions = st.sessions.clone();
                let id = id.clone();
                tokio::spawn(async move {
                    loop {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        let Some(sess) = weak.upgrade() else { break };
                        let expired = sess
                            .recovery
                            .lock()
                            .unwrap()
                            .as_ref()
                            .is_some_and(|o| o.expired());
                        if expired {
                            info!(%id, "rdp: recovery window expired");
                            close_session(&sessions, &id, &weak);
                            break;
                        }
                    }
                });
                output
            })
            .clone()
    };
    match output.attach(from) {
        Ok(r) => r,
        Err(code) => code.into_response(),
    }
}

async fn post_recoverable(
    State(st): State<RdpState>,
    Path(id): Path<String>,
    Query(q): Query<RecoveryQuery>,
    body: Bytes,
) -> Response {
    if q.close {
        return delete_stream(State(st), Path(id)).await;
    }
    if let Some(ack) = q.ack {
        let sess = match session(&st, &id, false) {
            Ok(s) => s,
            Err(code) => return code.into_response(),
        };
        let output = sess.recovery.lock().unwrap().clone();
        let Some(output) = output else {
            return StatusCode::CONFLICT.into_response();
        };
        if let Err(code) = output.ack(ack) {
            return code.into_response();
        }
        if q.seq.is_none() {
            return if body.is_empty() {
                StatusCode::NO_CONTENT
            } else {
                StatusCode::BAD_REQUEST
            }
            .into_response();
        }
        // An HTTP request can disappear after only part of write_all was
        // applied. Keep the ordered write alive independently of that request;
        // its retry waits on the same lock and then observes the advanced seq.
        let write =
            tokio::spawn(async move { sess.from_viewer.lock().await.write(q.seq, body).await });
        return match write.await {
            Ok(Ok(()) | Err(StatusCode::GONE)) => StatusCode::NO_CONTENT,
            Ok(Err(code)) => code,
            Err(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
        .into_response();
    }
    post_stream(State(st), Path(id), Query(InputQuery { seq: q.seq }), body).await
}

async fn delete_stream(State(st): State<RdpState>, Path(id): Path<String>) -> Response {
    let weak = match st.sessions.lock().unwrap().get(&id) {
        Some(SessionSlot::Active(sess)) => Arc::downgrade(sess),
        _ => return StatusCode::NO_CONTENT.into_response(),
    };
    close_session(&st.sessions, &id, &weak);
    StatusCode::NO_CONTENT.into_response()
}

/// `/api/rdp/{enable,disable,status,stream/{id}}`, own state, merged next
/// to `vnc_router`. Hand-written and off `WIRE_CONTRACT`, like the VNC routes.
pub fn rdp_router() -> axum::Router {
    let st = RdpState {
        setup: Arc::new(AsyncMutex::new(())),
        creds: Arc::new(Mutex::new(None)),
        sessions: Arc::new(Mutex::new(HashMap::new())),
        #[cfg(target_os = "linux")]
        recovery_started: Arc::new(std::sync::Once::new()),
    };
    axum::Router::new()
        .route("/api/rdp/enable", post(enable))
        .route("/api/rdp/disable", post(disable))
        .route("/api/rdp/status", get(status))
        .route("/api/rdp/desktops", get(desktops))
        .route("/api/rdp/capabilities", get(capabilities))
        .route(
            "/api/rdp/stream/{id}",
            get(get_recoverable)
                .post(post_recoverable)
                .delete(delete_stream),
        )
        .layer(axum::extract::DefaultBodyLimit::max(4 * 1024 * 1024))
        .with_state(st)
}

#[cfg(test)]
mod desktop_tests {
    use super::*;
    use tower::ServiceExt;

    fn stream_state() -> RdpState {
        RdpState {
            setup: Arc::new(AsyncMutex::new(())),
            creds: Arc::new(Mutex::new(Some(RdpCreds {
                user: "test".into(),
                pass: "test".into(),
                target: "127.0.0.1:0".into(),
                security: crate::rdpproxy::BackendSecurity::Tls,
                desktop: None,
                mode: "manual".into(),
                handovers: Arc::default(),
            }))),
            sessions: Arc::default(),
            #[cfg(target_os = "linux")]
            recovery_started: Arc::new(std::sync::Once::new()),
        }
    }

    fn stream_pair() -> (tokio::io::DuplexStream, Arc<RdpSession>) {
        let (backend, near) = tokio::io::duplex(256 * 1024);
        let (reader, writer) = tokio::io::split(near);
        (
            backend,
            Arc::new(RdpSession {
                cancel: tokio::sync::watch::channel(false).0,
                done: tokio::sync::watch::channel(Some(true)).1,
                recovery: Mutex::new(None),
                to_viewer: Arc::new(AsyncMutex::new(reader)),
                from_viewer: AsyncMutex::new(ViewerInput {
                    writer,
                    next: 0,
                    pending: BTreeMap::new(),
                }),
            }),
        )
    }

    #[tokio::test(start_paused = true)]
    async fn a_session_no_viewer_attaches_to_is_closed() {
        let st = stream_state();
        let response = post_stream(
            State(st.clone()),
            Path("orphan".into()),
            Query(InputQuery { seq: Some(0) }),
            Bytes::from_static(&[0x03, 0x00]),
        )
        .await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert!(matches!(
            st.sessions.lock().unwrap().get("orphan"),
            Some(SessionSlot::Active(_))
        ));
        tokio::time::sleep(UNCLAIMED + Duration::from_secs(1)).await;
        assert!(matches!(
            st.sessions.lock().unwrap().get("orphan"),
            Some(SessionSlot::Closed(_))
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn an_attached_session_outlives_the_unclaimed_check() {
        let st = stream_state();
        let response = get_stream(State(st.clone()), Path("watched".into())).await;
        assert_eq!(response.status(), StatusCode::OK);
        tokio::time::sleep(UNCLAIMED + Duration::from_secs(1)).await;
        assert!(matches!(
            st.sessions.lock().unwrap().get("watched"),
            Some(SessionSlot::Active(_))
        ));
        drop(response);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn gnome_recovery_obeys_mode_cooldown_disable_and_router_lifetime() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let st = stream_state();
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = calls.clone();
        let task = tokio::spawn(gnome_recovery_loop(
            Arc::downgrade(&st.creds),
            Arc::downgrade(&st.setup),
            Arc::downgrade(&st.sessions),
            move || {
                observed.fetch_add(1, Ordering::SeqCst);
                async { true }
            },
        ));
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(5)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "manual targets are excluded"
        );
        st.creds.lock().unwrap().as_mut().unwrap().mode = "remote-login".into();
        tokio::time::advance(Duration::from_secs(5)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "abandoned logins with no viewer are left alone"
        );
        let (_backend, session) = stream_pair();
        st.sessions
            .lock()
            .unwrap()
            .insert("live-login".into(), SessionSlot::Active(session));
        tokio::time::advance(Duration::from_secs(5)).await;
        tokio::task::yield_now().await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        tokio::time::advance(Duration::from_secs(55)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "failed repairs cannot cause a restart loop"
        );
        tokio::time::advance(Duration::from_secs(5)).await;
        tokio::task::yield_now().await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        *st.creds.lock().unwrap() = None;
        tokio::time::advance(Duration::from_secs(60)).await;
        tokio::task::yield_now().await;
        assert_eq!(calls.load(Ordering::SeqCst), 2, "disable stops recovery");
        drop(st);
        tokio::time::advance(Duration::from_secs(5)).await;
        task.await.unwrap();
    }

    #[tokio::test]
    async fn late_uploads_after_redirect_do_not_reopen_or_truncate_the_stream() {
        use tokio::io::AsyncWriteExt;
        let st = stream_state();
        let (mut backend, sess) = stream_pair();
        let id = "redirect-race".to_owned();
        st.sessions
            .lock()
            .unwrap()
            .insert(id.clone(), SessionSlot::Active(sess.clone()));
        let response = get_stream(State(st.clone()), Path(id.clone())).await;
        assert_eq!(response.status(), StatusCode::OK);
        // Simulate final server data already buffered but not consumed by GET.
        let final_bytes = vec![0xab; 80 * 1024];
        backend.write_all(&final_bytes).await.unwrap();
        drop(backend);
        close_session(&st.sessions, &id, &Arc::downgrade(&sess));
        drop(sess);
        for seq in [45, 46, 0] {
            let response = post_stream(
                State(st.clone()),
                Path(id.clone()),
                Query(InputQuery { seq: Some(seq) }),
                Bytes::from_static(b"late ack"),
            )
            .await;
            assert_eq!(response.status(), StatusCode::NO_CONTENT);
            assert!(matches!(
                st.sessions.lock().unwrap().get(&id),
                Some(SessionSlot::Closed(_))
            ));
        }
        let body = axum::body::to_bytes(response.into_body(), 128 * 1024)
            .await
            .unwrap();
        assert_eq!(body.as_ref(), final_bytes);
        assert_eq!(
            get_stream(State(st.clone()), Path(id.clone()))
                .await
                .status(),
            StatusCode::GONE
        );
        // Even after the bounded tombstone expires, a noninitial POST cannot
        // start a phantom backend at sequence zero and report 413.
        st.sessions.lock().unwrap().clear();
        let response = post_stream(
            State(st.clone()),
            Path(id),
            Query(InputQuery { seq: Some(47) }),
            Bytes::new(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert!(st.sessions.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn resume_at_zero_and_unknown_upload_never_create_a_backend() {
        let st = stream_state();
        for (from, create) in [(0, false), (1, true)] {
            let response = get_recoverable(
                State(st.clone()),
                Path("missing".into()),
                Query(RecoveryQuery {
                    from: Some(from),
                    create,
                    ..Default::default()
                }),
            )
            .await;
            assert_eq!(response.status(), StatusCode::GONE);
        }
        let response = post_recoverable(
            State(st.clone()),
            Path("missing".into()),
            Query(RecoveryQuery {
                seq: Some(0),
                ack: Some(0),
                ..Default::default()
            }),
            Bytes::from_static(b"hello"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::GONE);
        assert!(st.sessions.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn detached_session_retains_backend_and_retried_upload_is_applied_once() {
        use tokio::io::AsyncReadExt;
        let st = stream_state();
        let (mut backend, sess) = stream_pair();
        st.sessions
            .lock()
            .unwrap()
            .insert("live".into(), SessionSlot::Active(sess.clone()));
        let response = get_recoverable(
            State(st.clone()),
            Path("live".into()),
            Query(RecoveryQuery {
                from: Some(0),
                ..Default::default()
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[recovery::HEADER], "bytes-v1");
        drop(response);
        assert!(matches!(
            st.sessions.lock().unwrap().get("live"),
            Some(SessionSlot::Active(_))
        ));
        for _ in 0..2 {
            let response = post_recoverable(
                State(st.clone()),
                Path("live".into()),
                Query(RecoveryQuery {
                    seq: Some(0),
                    ack: Some(0),
                    ..Default::default()
                }),
                Bytes::from_static(b"hello"),
            )
            .await;
            assert_eq!(response.status(), StatusCode::NO_CONTENT);
        }
        let mut bytes = [0; 5];
        backend.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"hello");
        assert!(
            tokio::time::timeout(Duration::from_millis(20), backend.read(&mut bytes))
                .await
                .is_err()
        );
        assert_eq!(
            delete_stream(State(st.clone()), Path("live".into()))
                .await
                .status(),
            StatusCode::NO_CONTENT
        );
        assert!(*sess.cancel.borrow());
        let response = get_recoverable(
            State(st),
            Path("live".into()),
            Query(RecoveryQuery {
                from: Some(0),
                create: true,
                ..Default::default()
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::GONE);
    }

    #[tokio::test]
    async fn disable_cancels_backend_even_with_a_live_upload_reference() {
        let st = stream_state();
        let (_, sess) = stream_pair();
        st.sessions
            .lock()
            .unwrap()
            .insert("live".into(), SessionSlot::Active(sess.clone()));
        assert_eq!(disable(State(st.clone())).await.status(), StatusCode::OK);
        assert!(*sess.cancel.borrow());
        assert!(st.sessions.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn cancelled_http_upload_finishes_before_its_retry() {
        use tokio::io::AsyncReadExt;
        let st = stream_state();
        let (mut backend, sess) = stream_pair();
        st.sessions
            .lock()
            .unwrap()
            .insert("live".into(), SessionSlot::Active(sess));
        drop(
            get_recoverable(
                State(st.clone()),
                Path("live".into()),
                Query(RecoveryQuery {
                    from: Some(0),
                    ..Default::default()
                }),
            )
            .await,
        );
        let body = Bytes::from(vec![0x5a; 600 * 1024]);
        let request = {
            let st = st.clone();
            let body = body.clone();
            tokio::spawn(async move {
                post_recoverable(
                    State(st),
                    Path("live".into()),
                    Query(RecoveryQuery {
                        seq: Some(0),
                        ack: Some(0),
                        ..Default::default()
                    }),
                    body,
                )
                .await
            })
        };
        let mut first = [0; 32 * 1024];
        backend.read_exact(&mut first).await.unwrap();
        assert_eq!(first, [0x5a; 32 * 1024]);
        request.abort(); // Relay lost the request while the backend write was blocked.
        let mut rest = vec![0; body.len() - first.len()];
        tokio::time::timeout(Duration::from_secs(2), backend.read_exact(&mut rest))
            .await
            .unwrap()
            .unwrap();
        assert!(rest.iter().all(|b| *b == 0x5a));
        let response = post_recoverable(
            State(st.clone()),
            Path("live".into()),
            Query(RecoveryQuery {
                seq: Some(0),
                ack: Some(0),
                ..Default::default()
            }),
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), backend.read(&mut first))
                .await
                .is_err()
        );
        delete_stream(State(st), Path("live".into())).await;
    }

    #[test]
    fn closed_stream_memory_is_bounded_and_stale_cleanup_preserves_new_session() {
        let st = stream_state();
        let (_, old) = stream_pair();
        let (_, new) = stream_pair();
        st.sessions
            .lock()
            .unwrap()
            .insert("id".into(), SessionSlot::Active(new.clone()));
        close_session(&st.sessions, "id", &Arc::downgrade(&old));
        assert!(
            matches!(st.sessions.lock().unwrap().get("id"), Some(SessionSlot::Active(s)) if Arc::ptr_eq(s, &new))
        );
        let mut map = st.sessions.lock().unwrap();
        for i in 0..MAX_CLOSED + 5 {
            map.insert(i.to_string(), SessionSlot::Closed(Instant::now()));
        }
        prune_closed(&mut map);
        assert_eq!(map.len(), MAX_CLOSED + 1);
        for slot in map.values_mut() {
            if let SessionSlot::Closed(at) = slot {
                *at = Instant::now() - CLOSED_TTL;
            }
        }
        prune_closed(&mut map);
        assert_eq!(map.len(), 1);
    }

    #[tokio::test]
    async fn desktop_endpoint_and_unknown_choice() {
        let router = rdp_router();
        let response = router
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/rdp/desktops")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        let desktops: Vec<serde_json::Value> = serde_json::from_slice(&body).unwrap();
        #[cfg(target_os = "macos")]
        assert_eq!(desktops[0]["name"], "macOS Desktop (Aqua)");
        #[cfg(windows)]
        assert_eq!(desktops[0]["name"], "Windows Desktop");
        assert!(desktops
            .iter()
            .all(|desktop| desktop["id"].is_string() && desktop["name"].is_string()));

        let response = router
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/api/rdp/enable")
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(
                        r#"{"user":"test","password":"test","desktop":"missing:desktop"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn vm_xrdp_setup_and_enable() {
        if std::env::var("AIH_RDP_VM_TEST").as_deref() != Ok("1") {
            return;
        }
        let user = std::env::var("AIH_RDP_VM_USER").expect("VM user");
        let password = std::env::var("AIH_RDP_VM_PASSWORD").expect("VM password");
        let payload = serde_json::json!({"user": user, "password": password,
            "desktop": "x11:xfce", "security": "tls"});
        let router = rdp_router();
        let response = router
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/api/rdp/enable")
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["ok"], true, "{value}");
        assert_eq!(value["security"], "tls");
        assert_eq!(value["desktop"], "x11:xfce");
        let status = router
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/rdp/status")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = axum::body::to_bytes(status.into_body(), 64 * 1024)
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["desktop"], "x11:xfce");
        assert_eq!(value["credentials_verified"], false);
    }
}
