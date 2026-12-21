//! Stream setup has a deadline; an authenticated open stream does not.
use super::*;
use crate::client::{bounded_probe_request, RelayExchange, Target};
use aih_swarm::admission::Role;
use http_body_util::BodyExt;
use std::{
    collections::{HashSet, VecDeque},
    time::Duration,
};

const SETUP: Duration = Duration::from_secs(20);
const ATTEMPT: Duration = Duration::from_secs(5);
const RECORD_ATTEMPT: Duration = Duration::from_secs(5);
const MAX_OPEN_BYTES: usize = 1024 * 1024;
const STREAM_SILENCE: Duration = Duration::from_secs(crate::ohttp::STREAM_HEARTBEAT_SECS * 3);

fn resumable_path(path: &str) -> bool {
    if path.starts_with("/expose/websockets/") && path.ends_with("/output") {
        return true;
    }
    path.split_once('?').is_some_and(|(path, query)| {
        (path.starts_with("/api/ssh/")
            || path.starts_with("/api/vnc/stream/")
            || path.starts_with("/api/rdp/stream/"))
            && query.split('&').any(|p| {
                p.strip_prefix("from=")
                    .is_some_and(|v| v.parse::<u64>().is_ok())
            })
    })
}

/// One logical HTTP request with a streaming encrypted response.
/// Existing SSH/VNC callers use GET; tunnel HTTP carries its actual method,
/// headers and complete bounded body in this same envelope.
type HeadCallback<'a> = dyn FnMut(u16, &[(String, String)]) -> Result<()> + Send + 'a;

pub(crate) struct StreamRequest<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub headers: &'a [(&'a str, &'a str)],
    pub body: &'a [u8],
}
impl StreamRequest<'_> {
    fn application(&self) -> bool {
        self.headers
            .iter()
            .any(|(k, v)| *k == "aih-expose-http" && *v == "1")
    }
    fn seal(&self, keys: &Keys, key: &[u8], durable: bool) -> Result<crate::ohttp::ClientRequest> {
        let mut headers: Vec<_> = self
            .headers
            .iter()
            .copied()
            .filter(|(name, _)| !name.eq_ignore_ascii_case("aih-rekey-ack"))
            .collect();
        if durable {
            headers.push(("aih-rekey-ack", "durable-v1"));
        }
        if self.application() || resumable_path(self.path) {
            headers.push((crate::ohttp::STREAM_HEARTBEAT_HEADER, "1"));
        }
        client_request(keys, key, self.method, self.path, &headers, self.body)
            .map_err(|e| err(format!("seal: {e:?}")))
    }
}

struct Opened {
    unary: Vec<u8>,
    status: u16,
    headers: Vec<(String, String)>,
    stream: Option<OpenedStream>,
}

struct OpenedStream {
    exchange: RelayExchange,
    reader: StreamReader,
    bodies: Vec<Vec<u8>>,
    // Include bytes coalesced with the head: the decoder can retain a partial
    // following chunk from that same HTTP frame.
    opening_bytes: usize,
}

enum Attempt {
    Opened(Opened),
    Redirect(String),
    Stale,
    Refused(u16),
}

async fn open(
    dial: &Dial,
    origin: &str,
    id: &str,
    request: &crate::ohttp::ClientRequest,
    stage: &mut diagnostics::Stage,
) -> Result<Attempt> {
    *stage = diagnostics::Stage::Discovery;
    if dial.profile.is_none() {
        crate::relay_admission::check(origin, Role::Relay)
            .await
            .map_err(err)?;
        crate::relay_route::check(id, origin).map_err(err)?;
    }
    *stage = diagnostics::Stage::Relay;
    let mut exchange = dial
        .exchange(
            origin,
            "POST",
            &format!("/v1/q/{id}"),
            request.blob.clone(),
            Default::default(),
        )
        .await?;
    let status = exchange.response.status().as_u16();
    if status == 307 {
        let url = exchange
            .response
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| err("307 without a valid location"))?;
        let origin = url
            .strip_suffix(&format!("/v1/q/{id}"))
            .ok_or_else(|| err("invalid relay redirect path"))?;
        return Ok(Attempt::Redirect(origin.into()));
    }
    if status == 400 {
        return Ok(Attempt::Stale);
    }
    if status != 200 {
        return Ok(Attempt::Refused(status));
    }
    *stage = diagnostics::Stage::Response;
    let chunked = exchange
        .response
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("message/ohttp-chunked-res"));
    let mut reader = StreamReader::new(&request.ctx);
    let mut unary = Vec::new();
    let mut received = 0usize;
    while let Some(frame) = exchange.response.body_mut().frame().await {
        let frame = frame.map_err(|e| err(format!("stream setup: {e}")))?;
        let Ok(data) = frame.into_data() else {
            continue;
        };
        received = received.saturating_add(data.len());
        if received > MAX_OPEN_BYTES {
            return Err(err("stream opening response too large"));
        }
        if !chunked {
            unary.extend_from_slice(&data);
            continue;
        }
        let frames = reader
            .push(&data)
            .map_err(|e| err(format!("stream setup: {e:?}")))?;
        let mut head = None;
        let mut bodies = Vec::new();
        for frame in frames {
            match frame {
                StreamFrame::Head { status, headers } => head = Some((status, headers)),
                StreamFrame::Body(body) => bodies.push(body),
            }
        }
        if let Some((status, headers)) = head {
            return Ok(Attempt::Opened(Opened {
                unary: Vec::new(),
                status,
                headers,
                stream: Some(OpenedStream {
                    exchange,
                    reader,
                    bodies,
                    opening_bytes: received,
                }),
            }));
        }
    }
    if chunked {
        return Err(err("stream ended before its authenticated head"));
    }
    let response = client_response(&request.ctx, &unary)
        .map_err(|e| err(format!("stream response: {e:?}")))?;
    Ok(Attempt::Opened(Opened {
        unary: response.body,
        status: response.status,
        headers: response.headers,
        stream: None,
    }))
}

impl Dial {
    pub(super) async fn encryption_record(&self, id: &str, limit: usize) -> Result<Vec<u8>> {
        if let Some(profile) = &self.profile {
            if let Some(key) = self.key_cfg.lock().unwrap().clone() {
                return Ok(key);
            }
            let mut last = err("no private relay is configured");
            for origin in crate::org_relay::origins(profile, &self.link).map_err(err)? {
                let attempt = async {
                    let blob = crate::org_relay::read_metadata(
                        profile,
                        &origin,
                        &format!("/v1/reg/{id}"),
                        1024,
                    )
                    .await?;
                    aih_ohttp::verify_record(id, &blob, Self::now())
                        .map(|r| r.key_config)
                        .map_err(|e| err(e.to_string()))
                };
                match tokio::time::timeout(RECORD_ATTEMPT, attempt).await {
                    Ok(Ok(key)) => return Ok(key),
                    Ok(Err(e)) => last = e,
                    Err(_) => last = err("private relay record lookup timed out"),
                }
            }
            return Err(last);
        }
        let identity = self.creds.lock().unwrap().clone();
        if crate::relay_directory::routes_enabled() {
            let cached = crate::relay_route::cached(id).map_err(err)?;
            if cached.is_none_or(|lease| lease.body.relays.is_empty()) {
                crate::relay_route::refresh(id, &self.order())
                    .await
                    .map_err(err)?;
            }
        }
        let previous = self.key_cfg.lock().unwrap().clone();
        if let Some(key) = crate::relay_record::cached_async(id, previous, Self::now())
            .await
            .map_err(err)?
        {
            return Ok(key);
        }
        if crate::relay_directory::records_enabled() {
            let blob = crate::relay_directory::lookup_record(id, &self.order())
                .await
                .ok_or_else(|| err("no replica supplied a valid encryption record"))?;
            return crate::relay_record::verify(id, blob, Self::now())
                .await
                .map(|record| record.key_config)
                .map_err(err);
        }
        let mut tried = HashSet::new();
        let mut failures = Vec::new();
        let mut timeouts = 0;
        for round in 0..2 {
            if round == 1 && !self.stream_discovery().await {
                break;
            }
            let candidates = if round == 0 {
                self.order()
            } else {
                self.seed_order()
            };
            for origin in candidates
                .into_iter()
                .filter(|u| !tried.contains(u))
                .take(limit)
                .collect::<Vec<_>>()
            {
                tried.insert(origin.clone());
                let generation = self.health.lock().unwrap().attempt();
                let mut stage = "relay admission";
                let attempt = async {
                    crate::relay_admission::check(&origin, Role::Directory)
                        .await
                        .map_err(|e| format!("relay admission failed: {e}"))?;
                    stage = "encryption record request";
                    let (status, blob) = bounded_probe_request(
                        &Target::parse(&origin),
                        "GET",
                        &format!("/v1/reg/{id}"),
                        vec![],
                        1024,
                    )
                    .await
                    .map_err(|e| format!("encryption record request failed: {e}"))?;
                    if status != 200 {
                        return Err(format!("encryption record request returned HTTP {status}"));
                    }
                    stage = "encryption record verification";
                    crate::relay_record::verify(id, blob, Self::now())
                        .await
                        .map(|r| r.key_config)
                        .map_err(|e| format!("encryption record verification failed: {e}"))
                };
                let reason = match tokio::time::timeout(RECORD_ATTEMPT, attempt).await {
                    Ok(Ok(key)) => return Ok(key),
                    Ok(Err(reason)) => reason,
                    Err(_) => {
                        timeouts += 1;
                        format!("{stage} timed out after {}s", RECORD_ATTEMPT.as_secs())
                    }
                };
                failures.push(format!("{origin}: {reason}"));
                self.diagnostic_failure(
                    &identity,
                    generation,
                    diagnostics::Failure::new(
                        &origin,
                        diagnostics::Stage::Discovery,
                        None,
                        &reason,
                    ),
                );
                self.failed(&origin, generation);
            }
        }
        let detail = if failures.is_empty() {
            "no relay candidates available".into()
        } else {
            failures.join("; ")
        };
        let cause = if timeouts > 0 && timeouts == failures.len() {
            "relay lookup timed out while fetching the herd's encryption keys. \
             Retry the command; if this persists, check connectivity to the relay"
        } else {
            "no relay supplied a valid encryption record"
        };
        Err(err(format!("{cause} — {detail}")))
    }

    async fn stream_discovery(&self) -> bool {
        if self.profile.is_some() {
            return false;
        }
        if self.stream_locations().await {
            return true;
        }
        if crate::relay_seed::repair(&self.link, &crate::relay_seed::Mode::Seed).await {
            // Fresh directory contacts may carry a newer signed herd location.
            self.stream_locations().await;
            return true;
        }
        if self.public_seed_recovery() {
            if self.seed_fetch_due() {
                let _ =
                    tokio::task::spawn_blocking(crate::relay_seed::refresh_channels_blocking).await;
            }
            return true;
        }
        false
    }

    async fn stream_locations(&self) -> bool {
        if crate::relay_directory::routes_enabled() {
            let id = self.creds.lock().unwrap().1.clone();
            return crate::relay_route::refresh(&id, &self.order())
                .await
                .is_ok();
        }
        if let Some(Some(pin)) = self.with_location(|c| c.pin.as_ref().map(|p| p.key.clone())) {
            if crate::relay_directory::enabled() {
                let Some(blob) = crate::relay_directory::lookup(&pin, &self.order()).await else {
                    return false;
                };
                return self
                    .with_location(|c| c.update_from_directory(blob, Self::now()))
                    .is_some_and(|r| r == Ok(true));
            }
            for directory in self.order().into_iter().take(3) {
                let query = async {
                    crate::relay_admission::check(&directory, Role::Directory)
                        .await
                        .ok()?;
                    bounded_probe_request(
                        &Target::parse(&directory),
                        "GET",
                        &format!("/v1/loc/{pin}"),
                        vec![],
                        aih_swarm::location::MAX_BYTES,
                    )
                    .await
                    .ok()
                };
                if let Ok(Some((200, blob))) =
                    tokio::time::timeout(Duration::from_secs(2), query).await
                {
                    if self
                        .with_location(|c| c.update_from_directory(blob, Self::now()))
                        .is_some_and(|r| r == Ok(true))
                    {
                        return true;
                    }
                }
            }
        }
        false
    }

    async fn stream_setup(
        &self,
        spec: &StreamRequest<'_>,
    ) -> Result<(Opened, String, u64, (Vec<u8>, String), Vec<u8>)> {
        let path = spec.path;
        self.refresh_credentials()?;
        let identity = self.creds.lock().unwrap().clone();
        let keys = self.encryption_keys(&identity.0);
        let mut key = self.encryption_record(&identity.1, 4).await?;
        let mut request = spec.seal(&keys, &key, self.store.is_some())?;
        let mut pending: VecDeque<_> = self.order().into_iter().take(4).collect();
        let mut visited = HashSet::new();
        let mut refreshed = false;
        let mut rekeyed = false;
        let mut hops = 0;
        let mut last = None;
        for _ in 0..8 {
            let Some(origin) = pending.pop_front() else {
                if refreshed {
                    break;
                }
                refreshed = true;
                if self.stream_discovery().await {
                    pending.extend(
                        self.seed_order()
                            .into_iter()
                            .filter(|u| !visited.contains(u))
                            .take(4),
                    );
                }
                continue;
            };
            visited.insert(origin.clone());
            let generation = self.health.lock().unwrap().attempt();
            let attempt = if spec.application() {
                aih_swarm::CLIENT_HEADERS
            } else {
                ATTEMPT
            };
            let mut stage = diagnostics::Stage::Discovery;
            let outcome = tokio::time::timeout(
                attempt,
                open(self, &origin, &identity.1, &request, &mut stage),
            )
            .await;
            let failure = match &outcome {
                Ok(Ok(Attempt::Refused(code))) => Some(diagnostics::Failure::new(
                    &origin,
                    diagnostics::Stage::Relay,
                    Some(*code),
                    format!("relay answered {code}"),
                )),
                Ok(Err(e)) => Some(diagnostics::Failure::new(&origin, stage, None, e)),
                Err(_) => Some(diagnostics::Failure::new(
                    &origin,
                    stage,
                    None,
                    "stream setup attempt timed out",
                )),
                _ => None,
            };
            if let Some(failure) = failure {
                self.diagnostic_failure(&identity, generation, failure);
            }
            match outcome {
                Ok(Ok(Attempt::Opened(opened))) => {
                    return Ok((opened, origin, generation, identity, key))
                }
                Ok(Ok(Attempt::Redirect(_))) if self.profile.is_some() => {
                    return Err(err("private relay redirected the stream"))
                }
                Ok(Ok(Attempt::Redirect(next))) => {
                    hops += 1;
                    if hops <= 3 && !visited.contains(&next) {
                        match aih_swarm::selected().map_err(err)? {
                            Some(swarm) => {
                                swarm.endpoint(&next).map_err(err)?;
                            }
                            None => {
                                aih_swarm::bootstrap::endpoint(
                                    &next,
                                    aih_swarm::bootstrap::endpoint(&self.link, true).is_ok(),
                                )
                                .map_err(err)?;
                            }
                        }
                        pending.push_front(next);
                    }
                    last = Some("redirect loop or unusable redirect".into());
                }
                Ok(Ok(Attempt::Stale)) if !rekeyed => {
                    rekeyed = true;
                    *self.key_cfg.lock().unwrap() = None;
                    key = self.encryption_record(&identity.1, 4).await?;
                    request = spec.seal(&keys, &key, self.store.is_some())?;
                    pending.push_front(origin.clone());
                    continue;
                }
                Ok(Ok(Attempt::Refused(code))) if !matches!(code, 404 | 502 | 503 | 504) => {
                    return Err(err(format!("relay answered {code} for {path}")))
                }
                Ok(Ok(Attempt::Refused(502 | 504))) if spec.application() => {
                    self.failed(&origin, generation);
                    return Err(err("HTTP request outcome unknown; not replaying"));
                }
                Ok(Err(_)) | Err(_) if spec.application() => {
                    self.failed(&origin, generation);
                    return Err(err("HTTP request outcome unknown; not replaying"));
                }
                Ok(Ok(Attempt::Refused(code))) => {
                    last = Some(format!("relay answered {code} for stream"))
                }
                Ok(Ok(Attempt::Stale)) => {
                    last = Some("relay rejected refreshed encryption record (HTTP 400)".into())
                }
                Ok(Err(e)) => last = Some(e.to_string()),
                Err(_) => last = Some("stream setup attempt timed out".into()),
            }
            self.failed(&origin, generation);
        }
        Err(self.exhausted(last))
    }

    #[cfg(test)]
    pub(super) async fn stream_remote(
        &self,
        path: &str,
        on_frame: &mut (dyn FnMut(Vec<u8>) + Send),
    ) -> Result<u16> {
        self.stream_remote_on_ready(path, on_frame, &mut || {})
            .await
    }

    pub(super) async fn stream_remote_on_ready(
        &self,
        path: &str,
        on_frame: &mut (dyn FnMut(Vec<u8>) + Send),
        on_ready: &mut (dyn FnMut() + Send),
    ) -> Result<u16> {
        self.stream_remote_checked(
            path,
            &mut |status, _| {
                if status == 200 {
                    on_ready();
                }
                Ok(())
            },
            &mut |body| {
                on_frame(body);
                Ok(())
            },
        )
        .await
    }

    pub(crate) async fn stream_remote_checked(
        &self,
        path: &str,
        on_head: &mut HeadCallback<'_>,
        on_frame: &mut (dyn FnMut(Vec<u8>) -> Result<()> + Send),
    ) -> Result<u16> {
        self.stream_request_checked(
            StreamRequest {
                method: "GET",
                path,
                headers: &[],
                body: &[],
            },
            on_head,
            on_frame,
        )
        .await
    }

    #[cfg(feature = "gateway")]
    pub(crate) async fn capability_request(
        &self,
        spec: StreamRequest<'_>,
    ) -> Result<(u16, Vec<u8>)> {
        let (opened, _, _, _, _) = tokio::time::timeout(SETUP, self.stream_setup(&spec))
            .await
            .map_err(|_| err("capability request deadline exceeded"))??;
        if opened.stream.is_some() {
            return Err(err("expected unary capability response"));
        }
        Ok((opened.status, opened.unary))
    }

    pub(crate) async fn stream_request_checked(
        &self,
        spec: StreamRequest<'_>,
        on_head: &mut HeadCallback<'_>,
        on_frame: &mut (dyn FnMut(Vec<u8>) -> Result<()> + Send),
    ) -> Result<u16> {
        let path = spec.path;
        let setup = if spec.application() {
            Duration::from_secs(90)
        } else {
            SETUP
        };
        let (opened, origin, generation, identity, key) =
            tokio::time::timeout(setup, self.stream_setup(&spec))
                .await
                .map_err(|_| err("stream setup deadline exceeded"))??;
        if *self.creds.lock().unwrap() != identity {
            return Err(err("stream credentials changed during setup"));
        }
        let resume_header = if path.starts_with("/api/vnc/stream/") {
            Some(crate::ohttp::VNC_RESUME_HEADER)
        } else if path.starts_with("/api/rdp/stream/") {
            Some("aih-rdp-resume")
        } else {
            None
        };
        let can_resume = spec.application()
            || resume_header.is_none_or(|required| {
                opened
                    .headers
                    .iter()
                    .any(|(name, value)| name.eq_ignore_ascii_case(required) && value == "bytes-v1")
            });
        let heartbeat = (spec.application() || resumable_path(path))
            && can_resume
            && opened.headers.iter().any(|(name, value)| {
                name.eq_ignore_ascii_case(crate::ohttp::STREAM_HEARTBEAT_HEADER) && value == "5"
            });
        // Application paths can carry capability URLs, OAuth tokens or other
        // user data. Diagnostics describe transport state without recording them.
        let application = spec.application();
        info!(application, %origin, status = opened.status, heartbeat, "relay: authenticated stream opened");
        self.diagnostic_response(&identity, generation);
        if self.answered(&origin, generation) {
            *self.key_cfg.lock().unwrap() = Some(key);
            if self.capability.is_none() {
                self.authenticated_headers_for(&opened.headers, &identity)?;
            }
        }
        on_head(opened.status, &opened.headers)?;
        let Some(OpenedStream {
            mut exchange,
            mut reader,
            bodies,
            opening_bytes,
        }) = opened.stream
        else {
            return Ok(opened.status);
        };
        for body in bodies {
            if !heartbeat || !body.is_empty() {
                on_frame(body)?;
            }
        }
        let mut consumer_failed = false;
        let mut changes = self.route_change.subscribe();
        let mut deadline = tokio::time::Instant::now() + STREAM_SILENCE;
        let mut unverified = opening_bytes;
        let mut progress_at = std::time::Instant::now();
        let (mut body_chunks, mut body_bytes, mut heartbeats) = (0u64, 0u64, 0u64);
        let result = async {
            loop {
                let next = async {
                    loop {
                        if heartbeat && self.current_relay().is_some_and(|r| r != origin) {
                            return Err(err(
                                "authenticated replacement route available; resume stream",
                            ));
                        }
                        tokio::select! {
                            frame = exchange.response.body_mut().frame() => return Ok(frame),
                            _ = changes.changed(), if heartbeat => {},
                        }
                    }
                };
                let frame = if heartbeat {
                    tokio::time::timeout_at(deadline, next)
                        .await
                        .map_err(|_| err("authenticated stream heartbeat timed out"))??
                } else {
                    next.await?
                };
                // A continuously ready trickle must not win every poll of an
                // already-expired timeout. Callback time is excluded below.
                if heartbeat && tokio::time::Instant::now() >= deadline {
                    return Err(err("authenticated stream heartbeat timed out"));
                }
                let Some(frame) = frame else { break };
                let frame = frame.map_err(|e| err(format!("stream: {e}")))?;
                if let Ok(data) = frame.into_data() {
                    if heartbeat {
                        unverified = unverified.saturating_add(data.len());
                        if unverified > MAX_OPEN_BYTES {
                            return Err(err("stream authentication byte budget exceeded"));
                        }
                    }
                    for frame in reader
                        .push(&data)
                        .map_err(|e| err(format!("stream: {e:?}")))?
                    {
                        let observed = self.health.lock().unwrap().attempt();
                        self.diagnostic_response(&identity, observed);
                        // Raw/trickled ciphertext cannot extend liveness.
                        // Only a fully authenticated chunk resets this clock.
                        if let StreamFrame::Body(body) = frame {
                            if heartbeat && body.is_empty() {
                                heartbeats += 1;
                            } else {
                                body_chunks += 1;
                                body_bytes += body.len() as u64;
                            }
                            if !heartbeat || !body.is_empty() {
                                if let Err(error) = on_frame(body) {
                                    consumer_failed = true;
                                    return Err(error);
                                }
                            }
                        }
                        if heartbeat {
                            unverified = 0;
                            deadline = tokio::time::Instant::now() + STREAM_SILENCE;
                        }
                        if progress_at.elapsed() >= Duration::from_secs(30) {
                            debug!(application, %origin, body_chunks, body_bytes, heartbeats,
                                "relay: stream progress (since opening frames)");
                            progress_at = std::time::Instant::now();
                        }
                    }
                }
            }
            reader
                .finish()
                .map_err(|_| err("the herd's stream was cut short"))?;
            Ok(opened.status)
        }
        .await;
        if result.is_err() && !consumer_failed {
            // A recent unary probe on another connection cannot erase this
            // stream's fresh observation of a failed delivery path.
            let generation = if heartbeat {
                self.health.lock().unwrap().attempt()
            } else {
                generation
            };
            self.failed(&origin, generation);
            self.diagnostic_failure(
                &identity,
                generation,
                diagnostics::Failure::new(
                    &origin,
                    diagnostics::Stage::Stream,
                    None,
                    result.as_ref().err().unwrap(),
                ),
            );
        }
        result
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use axum::{
        body::{Body, Bytes},
        routing::{get, post},
        Router,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn input_and_output_outer_404_share_a_diagnosis_but_inner_404_proves_reachability() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let fixture = Fixture::new();
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", socket.local_addr().unwrap());
        let inner = Arc::new(AtomicBool::new(false));
        let reply_inner = inner.clone();
        let keys = fixture.keys.clone();
        let record = fixture.record.clone();
        let app = Router::new()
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
                    let inner = reply_inner.load(Ordering::SeqCst);
                    let keys = keys.clone();
                    async move {
                        if !inner {
                            return (axum::http::StatusCode::NOT_FOUND, vec![]);
                        }
                        let (_, _, ctx) =
                            aih_ohttp::decapsulate_any(&[&keys.0], &[(1, &keys.1)], &body).unwrap();
                        let head =
                            bhttp::Message::response(bhttp::StatusCode::try_from(404u64).unwrap());
                        let mut bytes = Vec::new();
                        head.write_bhttp(bhttp::Mode::KnownLength, &mut bytes)
                            .unwrap();
                        (
                            axum::http::StatusCode::OK,
                            aih_ohttp::encapsulate_response(&ctx, &bytes).unwrap(),
                        )
                    }
                }),
            );
        let server = tokio::spawn(async move { axum::serve(socket, app).await.unwrap() });
        let dial = Arc::new(fixture.dial(vec![origin], true));
        dial.refreshed.store(true, Ordering::SeqCst);
        let e = dial
            .stream_remote("/api/ssh/existing?from=1", &mut |_| {})
            .await
            .unwrap_err();
        assert!(e.to_string().contains("relay answered 404 for stream"));
        let reason = dial.diagnostic_snapshot().reason.unwrap();
        assert_eq!(reason, "Relay reports no route to this herd");
        let d = dial.clone();
        let e =
            tokio::task::spawn_blocking(move || d.post("/api/ssh/existing?seq=1", &[], b"input"))
                .await
                .unwrap()
                .unwrap_err();
        assert!(e.to_string().contains("relay answered 404"));
        assert_eq!(
            dial.diagnostic_snapshot().reason.as_deref(),
            Some(reason.as_str())
        );
        inner.store(true, Ordering::SeqCst);
        assert_eq!(
            dial.stream_remote("/api/ssh/existing?from=1", &mut |_| {})
                .await
                .unwrap(),
            404
        );
        assert!(dial.diagnostic_snapshot().last_response.is_some());
        assert!(!dial
            .diagnostic_snapshot()
            .reason
            .unwrap()
            .contains("no route"));
        server.abort();
    }

    #[tokio::test]
    async fn public_seed_discovery_reuses_cached_routes_during_cooldown() {
        let _g = crate::relay_seed::TEST_ENV
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir =
            std::env::temp_dir().join(format!("aih-stream-seed-recovery-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("AIHERD_PROXY_CONFIG", dir.join("proxy.json"));
        std::env::set_var("AIHERD_SEED_CHANNELS", "");
        let members: Vec<_> = (0..16)
            .map(|i| format!("wss://retired{i}.example"))
            .collect();
        std::fs::write(
            dir.join("seeds.json"),
            serde_json::json!({"members": members, "doc": null}).to_string(),
        )
        .unwrap();
        let dial = Dial::new(Creds {
            profile: None,
            base: "https://link.example".into(),
            id: format!("seed-test-{}", std::process::id()),
            secret: vec![7; 32],
            store: None,
        });
        let seeds = crate::relay_seed::client_seed_candidates(&dial.link);
        assert!(!seeds.is_empty());
        assert!(seeds.iter().all(|u| !dial.order().contains(u)));
        let attempted = std::time::Instant::now();
        *dial.seed_attempt.lock().unwrap() = Some(attempted);
        assert!(dial.stream_discovery().await);
        let recovered = dial.seed_order();
        assert!(seeds.iter().all(|u| recovered.contains(u)));
        assert_eq!(*dial.seed_attempt.lock().unwrap(), Some(attempted));
        assert_eq!(
            recovered.iter().collect::<HashSet<_>>().len(),
            recovered.len()
        );
        std::env::remove_var("AIHERD_SEED_CHANNELS");
        std::env::remove_var("AIHERD_PROXY_CONFIG");
        let _ = std::fs::remove_dir_all(dir);
    }

    pub(crate) struct Fixture {
        secret: Vec<u8>,
        id: String,
        key: Vec<u8>,
        record: Vec<u8>,
        keys: Arc<(Keys, aih_ohttp::PrivateKey)>,
        received: Arc<Mutex<Vec<Vec<u8>>>>,
    }
    impl Fixture {
        pub(crate) fn new() -> Self {
            let secret = aih_ohttp::rand_bytes::<32>().to_vec();
            let keys = Keys::derive(&secret);
            let id = keys.id();
            let (sk, pk) = aih_ohttp::gen_kem_keypair();
            let key = aih_ohttp::key_config(1, &pk);
            let record = aih_ohttp::sign_record(
                &keys,
                &aih_ohttp::Record {
                    seq: 1,
                    expiry: Dial::now() + 120,
                    key_config: key.clone(),
                },
            );
            Self {
                secret,
                id,
                key,
                record,
                keys: Arc::new((keys, sk)),
                received: Default::default(),
            }
        }
        pub(crate) fn dial(&self, origins: Vec<String>, warm: bool) -> Dial {
            let mut dial = Dial::new(Creds {
                profile: None,
                base: origins[0].clone(),
                id: self.id.clone(),
                secret: self.secret.clone(),
                store: None,
            });
            dial.bases = origins;
            if warm {
                *dial.key_cfg.lock().unwrap() = Some(self.key.clone());
            }
            dial
        }
        async fn server(
            &self,
            delay: Duration,
            truncated: bool,
        ) -> (String, tokio::task::JoinHandle<()>) {
            self.heartbeat_server(delay, truncated, 0).await
        }

        // 0: legacy, 1: heartbeats, 2: silent, 3: raw trickle,
        // 4: oversized, 5: oversized data coalesced with the authenticated head.
        async fn heartbeat_server(
            &self,
            delay: Duration,
            truncated: bool,
            mode: u8,
        ) -> (String, tokio::task::JoinHandle<()>) {
            let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", socket.local_addr().unwrap());
            let record = self.record.clone();
            let keys = self.keys.clone();
            let received = self.received.clone();
            let app = Router::new()
                .route("/v1/reg/{id}", get(move || { let r = record.clone(); async move {r} }))
                .route("/v1/q/{id}", post(move |body: Bytes| {
                    received.lock().unwrap().push(body.to_vec());
                    let (_, _, ctx) = aih_ohttp::decapsulate_any(&[&keys.0], &[(1, &keys.1)], &body).unwrap();
                    let (mut chunker, prefix) = aih_ohttp::ResponseChunker::new(&ctx).unwrap();
                    let mut head = bhttp::Message::response(bhttp::StatusCode::try_from(200u64).unwrap());
                    if mode >= 6 { head.put_header(if mode >= 8 { b"aih-rdp-resume".to_vec() } else { crate::ohttp::VNC_RESUME_HEADER.as_bytes().to_vec() }, b"bytes-v1".to_vec()); }
                    if mode != 0 { head.put_header(crate::ohttp::STREAM_HEARTBEAT_HEADER.as_bytes().to_vec(), b"5".to_vec()); }
                    let mut bytes = Vec::new();
                    head.write_bhttp(bhttp::Mode::KnownLength, &mut bytes).unwrap();
                    let sealed_head = chunker.seal_chunk(&bytes).unwrap();
                    let out = async_stream::stream! {
                        if mode == 5 {
                            let mut combined = prefix;
                            combined.extend(sealed_head);
                            combined.extend(chunker.seal_chunk(&vec![0; MAX_OPEN_BYTES+1]).unwrap());
                            yield Ok::<_, std::io::Error>(Bytes::from(combined));
                        } else {
                            yield Ok::<_, std::io::Error>(Bytes::from(prefix));
                            yield Ok(Bytes::from(sealed_head));
                        }
                        if mode == 1 || mode == 7 || mode == 9 {
                            let end = tokio::time::Instant::now()+delay;
                            while tokio::time::Instant::now() < end {
                                tokio::time::sleep_until(end.min(tokio::time::Instant::now()+Duration::from_secs(2))).await;
                                yield Ok(Bytes::from(chunker.seal_chunk(b"").unwrap()));
                            }
                        } else if mode == 3 {
                            // Valid ciphertext delivered too slowly to prove
                            // even one complete frame inside the deadline.
                            for byte in chunker.seal_chunk(b"not yet authenticated").unwrap() {
                                yield Ok(Bytes::from(vec![byte]));
                                tokio::time::sleep(Duration::from_secs(1)).await;
                            }
                        } else if mode == 4 {
                            yield Ok(Bytes::from(chunker.seal_chunk(&vec![0; MAX_OPEN_BYTES+1]).unwrap()));
                        } else { tokio::time::sleep(delay).await; }
                        yield Ok(Bytes::from(chunker.seal_chunk(b"exactly once").unwrap()));
                        if !truncated { yield Ok(Bytes::from(chunker.seal_final(b"").unwrap())); }
                    };
                    std::future::ready(axum::http::Response::builder()
                        .header("content-type", "message/ohttp-chunked-res")
                        .body(Body::from_stream(out)).unwrap())
                }));
            (
                url,
                tokio::spawn(async move {
                    axum::serve(socket, app).await.unwrap();
                }),
            )
        }
    }

    #[tokio::test]
    async fn application_envelope_preserves_whole_http_request() {
        // Capture with a global subscriber in a dedicated process so parallel
        // tests cannot affect tracing's process-wide callsite interest cache.
        const CHILD: &str = "AIH_RELAY_DIAGNOSTICS_TEST_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let result = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "relay_client::stream::tests::application_envelope_preserves_whole_http_request",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "diagnostics subprocess failed:\n{}\n{}",
                String::from_utf8_lossy(&result.stdout),
                String::from_utf8_lossy(&result.stderr),
            );
            return;
        }
        #[derive(Clone)]
        struct Capture(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Capture {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let captured = Arc::new(Mutex::new(Vec::new()));
        let writer = Capture(captured.clone());
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .without_time()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::set_global_default(subscriber).unwrap();
        let fixture = Fixture::new();
        let (origin, server) = fixture.server(Duration::ZERO, false).await;
        let dial = fixture.dial(vec![origin], true);
        let mut output = Vec::new();
        dial.stream_request_checked(
            StreamRequest {
                method: "PATCH",
                path: "/PRIVATE_PATH_MARKER?token=PRIVATE_QUERY_MARKER",
                headers: &[
                    ("aih-expose-http", "1"),
                    ("content-type", "application/octet-stream"),
                ],
                body: b"\0whole\xffbody_PRIVATE_BODY_MARKER",
            },
            &mut |status, _| {
                assert_eq!(status, 200);
                Ok(())
            },
            &mut |bytes| {
                output.extend(bytes);
                Ok(())
            },
        )
        .await
        .unwrap();
        assert_eq!(output, b"exactly once");
        let received = fixture.received.lock().unwrap();
        assert_eq!(received.len(), 1);
        let (_, plain, _) =
            aih_ohttp::decapsulate_any(&[&fixture.keys.0], &[(1, &fixture.keys.1)], &received[0])
                .unwrap();
        let msg = bhttp::Message::read_bhttp(&mut std::io::Cursor::new(plain)).unwrap();
        assert_eq!(msg.control().method(), Some(b"PATCH".as_slice()));
        assert_eq!(
            msg.control().path(),
            Some(b"/PRIVATE_PATH_MARKER?token=PRIVATE_QUERY_MARKER".as_slice())
        );
        assert_eq!(msg.content(), b"\0whole\xffbody_PRIVATE_BODY_MARKER");
        let logs = String::from_utf8(captured.lock().unwrap().clone()).unwrap();
        assert!(
            logs.contains("relay: authenticated stream opened"),
            "missing captured diagnostics"
        );
        for secret in [
            "PRIVATE_PATH_MARKER",
            "PRIVATE_QUERY_MARKER",
            "PRIVATE_BODY_MARKER",
        ] {
            assert!(
                !logs.contains(secret),
                "application content leaked into diagnostics"
            );
        }
        server.abort();
    }

    #[tokio::test]
    async fn ambiguous_application_failure_never_tries_another_relay() {
        for code in [502, 504] {
            let fixture = Fixture::new();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let bad = format!("http://{}", listener.local_addr().unwrap());
            let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let calls = count.clone();
            let app = Router::new().route(
                "/v1/q/{id}",
                post(move || {
                    calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    async move { axum::http::StatusCode::from_u16(code).unwrap() }
                }),
            );
            let failed = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            let (good, server) = fixture.server(Duration::ZERO, false).await;
            let dial = fixture.dial(vec![bad, good], true);
            let error = dial
                .stream_request_checked(
                    StreamRequest {
                        method: "POST",
                        path: "/write",
                        headers: &[("aih-expose-http", "1")],
                        body: b"once",
                    },
                    &mut |_, _| Ok(()),
                    &mut |_| Ok(()),
                )
                .await
                .unwrap_err();
            assert!(error.to_string().contains("not replaying"));
            assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1);
            assert!(fixture.received.lock().unwrap().is_empty());
            failed.abort();
            server.abort();
        }
    }

    // Reads the whole request, optionally sends only outer HTTP headers, then
    // verifies cancellation closes the connection rather than detaching a task.
    async fn stall(headers: bool) -> (String, tokio::task::JoinHandle<Vec<u8>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(socket.read_u8().await.unwrap());
            }
            let len = String::from_utf8_lossy(&head)
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            let mut body = vec![0; len];
            socket.read_exact(&mut body).await.unwrap();
            if headers {
                socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: message/ohttp-chunked-res\r\nTransfer-Encoding: chunked\r\n\r\n").await.unwrap();
            }
            let mut tail = Vec::new();
            socket.read_to_end(&mut tail).await.unwrap();
            assert!(tail.is_empty());
            body
        });
        (url, task)
    }

    #[tokio::test]
    async fn header_and_authenticated_head_stalls_cancel_and_reuse_the_envelope() {
        for headers in [false, true] {
            let fixture = Fixture::new();
            let (slow, closed) = stall(headers).await;
            let (good, server) = fixture.server(Duration::ZERO, false).await;
            let dial = fixture.dial(vec![slow, good.clone()], true);
            let begin = std::time::Instant::now();
            let mut output = Vec::new();
            let ready = std::sync::atomic::AtomicUsize::new(0);
            assert_eq!(
                dial.stream_remote_on_ready(
                    "/stream",
                    &mut |b| {
                        assert_eq!(ready.load(std::sync::atomic::Ordering::SeqCst), 1);
                        output.extend(b);
                    },
                    &mut || {
                        assert_eq!(ready.fetch_add(1, std::sync::atomic::Ordering::SeqCst), 0);
                    },
                )
                .await
                .unwrap(),
                200
            );
            assert_eq!(ready.load(std::sync::atomic::Ordering::SeqCst), 1);
            assert_eq!(output, b"exactly once");
            assert_eq!(dial.current_relay(), Some(good));
            assert!(begin.elapsed() < ATTEMPT + Duration::from_secs(2));
            let sent = tokio::time::timeout(Duration::from_secs(1), closed)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(fixture.received.lock().unwrap().as_slice(), &[sent]);
            server.abort();
        }
    }

    #[tokio::test]
    async fn authenticated_open_stream_outlives_the_setup_budget() {
        let fixture = Fixture::new();
        let (good, server) = fixture.server(SETUP + Duration::from_secs(1), false).await;
        let dial = fixture.dial(vec![good], false);
        let mut output = Vec::new();
        let begin = std::time::Instant::now();
        assert_eq!(
            dial.stream_remote("/stream", &mut |b| output.extend(b))
                .await
                .unwrap(),
            200
        );
        assert!(begin.elapsed() > SETUP);
        assert_eq!(output, b"exactly once");
        server.abort();
    }

    #[tokio::test]
    async fn truncation_after_authenticated_open_does_not_retry_or_duplicate_output() {
        let fixture = Fixture::new();
        let (bad, server) = fixture.server(Duration::ZERO, true).await;
        let (good, alternate) = fixture.server(Duration::ZERO, false).await;
        let dial = fixture.dial(vec![bad, good], false);
        let mut output = Vec::new();
        assert!(dial
            .stream_remote("/stream", &mut |b| output.extend(b))
            .await
            .unwrap_err()
            .to_string()
            .contains("cut short"));
        assert_eq!(output, b"exactly once");
        assert_eq!(fixture.received.lock().unwrap().len(), 1);
        server.abort();
        alternate.abort();
    }

    #[tokio::test]
    async fn valid_record_slower_than_two_seconds_still_connects() {
        let fixture = Fixture::new();
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", socket.local_addr().unwrap());
        let record = fixture.record.clone();
        let app = Router::new().route(
            "/v1/reg/{id}",
            get(move || {
                let record = record.clone();
                async move {
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    record
                }
            }),
        );
        let server = tokio::spawn(async move { axum::serve(socket, app).await.unwrap() });
        let dial = fixture.dial(vec![origin], false);
        let id = fixture.id.clone();
        assert_eq!(
            tokio::task::spawn_blocking(move || dial.record(&id))
                .await
                .unwrap()
                .unwrap(),
            fixture.key
        );
        server.abort();
    }

    #[tokio::test]
    async fn slow_valid_record_reports_lookup_timeout_and_retry_recovers() {
        let fixture = Fixture::new();
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", socket.local_addr().unwrap());
        let requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = requests.clone();
        let record = fixture.record.clone();
        let app = Router::new().route(
            "/v1/reg/{id}",
            get(move || {
                let record = record.clone();
                let first = seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0;
                async move {
                    if first {
                        tokio::time::sleep(RECORD_ATTEMPT + Duration::from_secs(1)).await;
                    }
                    record
                }
            }),
        );
        let server = tokio::spawn(async move { axum::serve(socket, app).await.unwrap() });
        let dial = fixture.dial(vec![origin.clone()], false);
        let error = dial
            .encryption_record(&fixture.id, 8)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.starts_with("relay lookup timed out"), "{error}");
        assert!(error.contains("Retry the command"), "{error}");
        assert!(
            error.contains(&format!(
                "{origin}: encryption record request timed out after 5s"
            )),
            "{error}"
        );
        assert!(!error.contains("verification failed"), "{error}");
        assert_eq!(
            dial.encryption_record(&fixture.id, 8).await.unwrap(),
            fixture.key
        );
        assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 2);
        server.abort();
    }

    #[tokio::test]
    async fn encryption_record_errors_report_each_relay_and_failure() {
        let fixture = Fixture::new();
        let expired = aih_ohttp::sign_record(
            &fixture.keys.0,
            &aih_ohttp::Record {
                seq: 1,
                expiry: Dial::now() - 1,
                key_config: fixture.key.clone(),
            },
        );
        let mut bad_signature = fixture.record.clone();
        bad_signature[32] ^= 1;
        let other = Fixture::new();
        let mut origins = Vec::new();
        let mut servers = Vec::new();
        for (status, body) in [
            (404, b"missing".to_vec()),
            (503, b"unavailable".to_vec()),
            (200, b"invalid record".to_vec()),
            (200, expired),
            (200, bad_signature),
            (200, other.record),
        ] {
            let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            origins.push(format!("http://{}", socket.local_addr().unwrap()));
            let app = Router::new().route(
                "/v1/reg/{id}",
                get(move || {
                    let body = body.clone();
                    async move { (axum::http::StatusCode::from_u16(status).unwrap(), body) }
                }),
            );
            servers.push(tokio::spawn(async move {
                axum::serve(socket, app).await.unwrap()
            }));
        }
        // Reserve then close a port to exercise a real connection failure.
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        origins.push(format!("http://{}", closed.local_addr().unwrap()));
        drop(closed);
        let (silent, cancelled) = stall(false).await;
        origins.push(silent);
        let dial = fixture.dial(origins.clone(), false);
        let error = dial
            .encryption_record(&fixture.id, 8)
            .await
            .unwrap_err()
            .to_string();
        for (origin, reason) in origins.iter().zip([
            "encryption record request returned HTTP 404",
            "encryption record request returned HTTP 503",
            "encryption record verification failed: Format",
            "encryption record verification failed: Expired",
            "encryption record verification failed: BadSignature",
            "encryption record verification failed: WrongId",
            "encryption record request failed:",
            "encryption record request timed out after 5s",
        ]) {
            assert!(error.contains(&format!("{origin}: {reason}")), "{error}");
        }
        assert!(!error.contains(&aih_ohttp::hex(&fixture.secret)));
        assert!(tokio::time::timeout(Duration::from_secs(1), cancelled)
            .await
            .unwrap()
            .unwrap()
            .is_empty());
        for server in servers {
            server.abort();
        }
    }

    #[tokio::test]
    async fn cold_record_stall_is_bounded_and_cancelled_before_fallback() {
        let fixture = Fixture::new();
        let (slow, closed) = stall(false).await;
        let (good, server) = fixture.server(Duration::ZERO, false).await;
        let dial = fixture.dial(vec![slow, good], false);
        let begin = std::time::Instant::now();
        assert_eq!(
            dial.stream_remote("/stream", &mut |_| {}).await.unwrap(),
            200
        );
        assert!(begin.elapsed() < RECORD_ATTEMPT + Duration::from_secs(2));
        assert!(tokio::time::timeout(Duration::from_secs(1), closed)
            .await
            .unwrap()
            .unwrap()
            .is_empty());
        server.abort();
    }

    #[tokio::test]
    async fn unary_cold_record_cancels_a_stall_and_uses_the_next_candidate() {
        let fixture = Fixture::new();
        let (slow, closed) = stall(false).await;
        let (good, server) = fixture.server(Duration::ZERO, false).await;
        let dial = fixture.dial(vec![slow, good], false);
        let id = dial.creds.lock().unwrap().1.clone();
        let begin = std::time::Instant::now();
        let key = tokio::task::spawn_blocking(move || dial.record(&id))
            .await
            .unwrap()
            .unwrap();
        assert!(!key.is_empty());
        assert!(begin.elapsed() < RECORD_ATTEMPT + Duration::from_secs(2));
        assert!(tokio::time::timeout(Duration::from_secs(1), closed)
            .await
            .unwrap()
            .unwrap()
            .is_empty());
        server.abort();
    }

    #[tokio::test]
    async fn unary_cold_record_can_reach_a_fifth_known_candidate() {
        let fixture = Fixture::new();
        let mut origins = Vec::new();
        let mut closed = Vec::new();
        // One immediate refusal and three stalled relays leave time for the
        // fifth candidate within the unchanged twenty-second total budget.
        let refused = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        origins.push(format!("http://{}", refused.local_addr().unwrap()));
        drop(refused);
        for _ in 0..3 {
            let (origin, task) = stall(false).await;
            origins.push(origin);
            closed.push(task);
        }
        let (good, server) = fixture.server(Duration::ZERO, false).await;
        origins.push(good);
        let dial = fixture.dial(origins, false);
        let id = dial.creds.lock().unwrap().1.clone();
        let begin = std::time::Instant::now();
        assert!(!tokio::task::spawn_blocking(move || dial.record(&id))
            .await
            .unwrap()
            .unwrap()
            .is_empty());
        assert!(begin.elapsed() < Duration::from_secs(18));
        for task in closed {
            assert!(tokio::time::timeout(Duration::from_secs(1), task)
                .await
                .unwrap()
                .unwrap()
                .is_empty());
        }
        server.abort();
    }

    #[tokio::test]
    async fn cold_record_candidates_share_the_twenty_second_deadline() {
        let fixture = Fixture::new();
        let mut origins = Vec::new();
        let mut tasks = Vec::new();
        for _ in 0..5 {
            let (origin, task) = stall(false).await;
            origins.push(origin);
            tasks.push(task);
        }
        let dial = fixture.dial(origins, false);
        let id = fixture.id.clone();
        let begin = std::time::Instant::now();
        let error = tokio::task::spawn_blocking(move || dial.record(&id))
            .await
            .unwrap()
            .unwrap_err()
            .to_string();
        assert!(error.contains("discovery deadline exceeded"), "{error}");
        assert!(begin.elapsed() >= SETUP);
        assert!(begin.elapsed() < SETUP + Duration::from_secs(2));
        // The final candidate was never contacted. Cancel that listener too.
        for task in tasks {
            task.abort();
        }
    }

    #[tokio::test]
    async fn all_silent_candidates_share_one_setup_deadline() {
        let fixture = Fixture::new();
        let mut origins = Vec::new();
        let mut tasks = Vec::new();
        for _ in 0..4 {
            let (url, task) = stall(false).await;
            origins.push(url);
            tasks.push(task);
        }
        let dial = fixture.dial(origins, true);
        let begin = std::time::Instant::now();
        assert!(dial
            .stream_remote("/stream", &mut |_| {})
            .await
            .unwrap_err()
            .to_string()
            .contains("setup deadline"));
        assert!(begin.elapsed() < SETUP + Duration::from_secs(2));
        for task in tasks {
            tokio::time::timeout(Duration::from_secs(1), task)
                .await
                .unwrap()
                .unwrap();
        }
    }

    #[tokio::test]
    async fn signed_directory_recovers_cold_and_warm_streams_from_stale_hints() {
        // cache_path follows AIHERD_PROXY_CONFIG, which the seed-discovery
        // fixtures change. Keep one path throughout persistence and cleanup.
        let _g = crate::relay_seed::TEST_ENV
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for warm in [false, true] {
            let fixture = Fixture::new();
            let (good, server) = fixture.server(Duration::ZERO, false).await;
            let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let original = format!("http://{}", socket.local_addr().unwrap());
            let mut location = aih_swarm::location::Location {
                sequence: 1,
                expiry: Dial::now() + 90,
                body: aih_swarm::location::Body {
                    version: 1,
                    swarm: aih_swarm::namespace(None),
                    herd: fixture.id.clone(),
                    issued: Dial::now(),
                    min_protocol: 1,
                    max_protocol: 1,
                    relays: vec![original.clone()],
                },
            };
            let old = aih_swarm::location::sign(&fixture.keys.0.sig, &location).unwrap();
            location.sequence = 2;
            location.body.relays = vec![good.clone()];
            let new = aih_swarm::location::sign(&fixture.keys.0.sig, &location).unwrap();
            let app = Router::new()
                .route("/v1/reg/{id}", get(|| async { "invalid key record" }))
                .route(
                    "/v1/q/{id}",
                    post(|| async { axum::http::StatusCode::BAD_GATEWAY }),
                )
                .route(
                    "/v1/loc/{key}",
                    get(move || {
                        let blob = new.clone();
                        async move { blob }
                    }),
                );
            let directory = tokio::spawn(async move {
                axum::serve(socket, app).await.unwrap();
            });
            let dial = fixture.dial(vec![original], warm);
            dial.authenticated_headers(&[(
                crate::ohttp::LOCATION_HEADER.into(),
                aih_ohttp::hex(&old),
            )])
            .unwrap();
            assert!(!dial.order().contains(&good));
            assert_eq!(
                dial.stream_remote("/stream", &mut |_| {}).await.unwrap(),
                200
            );
            assert_eq!(dial.current_relay(), Some(good.clone()));
            assert_eq!(dial.location_routes(), vec![good]);
            server.abort();
            directory.abort();
            let cache = crate::relay_seed::cache_path(&crate::relay_seed::Mode::Seed)
                .with_extension("locations")
                .join(format!(
                    "{}-{}.json",
                    aih_swarm::namespace(None),
                    fixture.id
                ));
            std::fs::remove_file(&cache).unwrap();
            std::fs::remove_file(cache.with_extension("lock")).unwrap();
        }
    }

    #[tokio::test]
    async fn vnc_requires_both_authenticated_capabilities_for_deadlines() {
        let fixture = Fixture::new();
        // A legacy VNC stream must not acquire a silence deadline merely because
        // the gateway knows how to emit heartbeats.
        let (legacy, task) = fixture
            .heartbeat_server(STREAM_SILENCE + Duration::from_secs(1), false, 2)
            .await;
        let dial = fixture.dial(vec![legacy], true);
        assert_eq!(
            dial.stream_remote("/api/vnc/stream/viewer?from=0", &mut |_| {})
                .await
                .unwrap(),
            200
        );
        task.abort();
        let (resumable, task) = fixture
            .heartbeat_server(Duration::from_secs(60), false, 6)
            .await;
        let dial = fixture.dial(vec![resumable], true);
        let error = dial
            .stream_remote("/api/vnc/stream/viewer?from=0", &mut |_| {})
            .await
            .unwrap_err();
        assert!(error.to_string().contains("heartbeat timed out"));
        task.abort();
    }

    #[tokio::test]
    async fn rdp_requires_its_own_capability_and_filters_heartbeats() {
        let fixture = Fixture::new();
        let (url, task) = fixture
            .heartbeat_server(Duration::from_secs(3), false, 9)
            .await;
        let dial = fixture.dial(vec![url], true);
        let mut frames = Vec::new();
        assert_eq!(
            dial.stream_remote("/api/rdp/stream/viewer?from=0", &mut |b| frames.push(b))
                .await
                .unwrap(),
            200
        );
        assert_eq!(frames, vec![b"exactly once".to_vec()]);
        task.abort();
        let (url, task) = fixture
            .heartbeat_server(Duration::from_secs(60), false, 8)
            .await;
        let dial = fixture.dial(vec![url], true);
        assert!(dial
            .stream_remote("/api/rdp/stream/viewer?from=0", &mut |_| {})
            .await
            .unwrap_err()
            .to_string()
            .contains("heartbeat timed out"));
        task.abort();
        // A VNC resume header alone cannot opt an RDP stream into deadlines.
        let (url, task) = fixture
            .heartbeat_server(STREAM_SILENCE + Duration::from_secs(1), false, 6)
            .await;
        let dial = fixture.dial(vec![url], true);
        assert_eq!(
            dial.stream_remote("/api/rdp/stream/viewer?from=0", &mut |_| {})
                .await
                .unwrap(),
            200
        );
        task.abort();
    }

    #[tokio::test]
    async fn vnc_heartbeat_is_filtered_and_head_precedes_output() {
        let fixture = Fixture::new();
        let (url, task) = fixture
            .heartbeat_server(Duration::from_secs(3), false, 7)
            .await;
        let dial = fixture.dial(vec![url], true);
        let ready = std::sync::atomic::AtomicBool::new(false);
        let mut frames = Vec::new();
        assert_eq!(
            dial.stream_remote_checked(
                "/api/vnc/stream/viewer?from=0",
                &mut |status, headers| {
                    assert_eq!(status, 200);
                    assert!(headers
                        .iter()
                        .any(|(name, value)| name == crate::ohttp::VNC_RESUME_HEADER
                            && value == "bytes-v1"));
                    ready.store(true, std::sync::atomic::Ordering::SeqCst);
                    Ok(())
                },
                &mut |body| {
                    assert!(ready.load(std::sync::atomic::Ordering::SeqCst));
                    frames.push(body);
                    Ok(())
                }
            )
            .await
            .unwrap(),
            200
        );
        assert_eq!(frames, vec![b"exactly once".to_vec()]);
        task.abort();
    }

    #[tokio::test]
    async fn local_consumer_failure_does_not_penalize_relay() {
        let fixture = Fixture::new();
        let (url, task) = fixture
            .heartbeat_server(Duration::from_millis(20), false, 6)
            .await;
        let dial = fixture.dial(vec![url.clone()], true);
        let error = dial
            .stream_remote_checked(
                "/api/vnc/stream/viewer?from=0",
                &mut |_, _| Ok(()),
                &mut |_| Err(err("viewer write failed")),
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("viewer write failed"));
        assert_eq!(dial.current_relay(), Some(url));
        task.abort();
    }

    #[tokio::test]
    async fn heartbeat_chunks_keep_ssh_live_without_becoming_application_output() {
        let fixture = Fixture::new();
        let (good, server) = fixture
            .heartbeat_server(STREAM_SILENCE + Duration::from_secs(1), false, 1)
            .await;
        let dial = fixture.dial(vec![good], true);
        let mut output = Vec::new();
        assert_eq!(
            dial.stream_remote("/api/ssh/live?from=0", &mut |b| output.push(b))
                .await
                .unwrap(),
            200
        );
        assert_eq!(output, vec![b"exactly once".to_vec()]);
        server.abort();
    }

    #[tokio::test]
    async fn silent_ssh_stream_failure_is_newer_than_concurrent_healthy_unary_probes() {
        let fixture = Fixture::new();
        let (good, server) = fixture
            .heartbeat_server(Duration::from_secs(60), false, 2)
            .await;
        let dial = fixture.dial(vec![good.clone()], true);
        let mut on_frame = |_| panic!("silent stream emitted data");
        let stream = dial.stream_remote("/api/ssh/live?from=0", &mut on_frame);
        let probes = async {
            for _ in 0..10 {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let generation = dial.health.lock().unwrap().attempt();
                assert!(dial.answered(&good, generation));
            }
        };
        let (result, _) = tokio::join!(stream, probes);
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("heartbeat timed out"));
        assert_eq!(dial.current_relay(), None);
        server.abort();
    }

    #[tokio::test]
    async fn unauthenticated_trickled_bytes_cannot_extend_the_stream_deadline() {
        let fixture = Fixture::new();
        let (good, server) = fixture.heartbeat_server(Duration::ZERO, false, 3).await;
        let dial = fixture.dial(vec![good], true);
        let begin = std::time::Instant::now();
        assert!(dial
            .stream_remote("/api/ssh/live?from=0", &mut |_| panic!(
                "trickle became output"
            ))
            .await
            .unwrap_err()
            .to_string()
            .contains("heartbeat timed out"));
        assert!(begin.elapsed() < STREAM_SILENCE + Duration::from_secs(2));
        server.abort();
    }

    #[tokio::test]
    async fn incomplete_ssh_chunks_have_a_bounded_authentication_byte_budget() {
        for mode in [4, 5] {
            let fixture = Fixture::new();
            let (good, server) = fixture.heartbeat_server(Duration::ZERO, false, mode).await;
            let dial = fixture.dial(vec![good], true);
            assert!(dial
                .stream_remote("/api/ssh/live?from=0", &mut |_| panic!(
                    "oversized chunk emitted"
                ))
                .await
                .unwrap_err()
                .to_string()
                .contains("authentication byte budget"));
            server.abort();
        }
    }

    #[tokio::test]
    async fn authenticated_route_change_wakes_and_cancels_a_resumable_stream() {
        let fixture = Fixture::new();
        let (good, server) = fixture
            .heartbeat_server(Duration::from_secs(60), false, 1)
            .await;
        let dial = Arc::new(fixture.dial(vec![good], true));
        let task = {
            let d = dial.clone();
            tokio::spawn(async move { d.stream_remote("/api/ssh/live?from=0", &mut |_| {}).await })
        };
        tokio::time::timeout(Duration::from_secs(2), async {
            while dial.current_relay().is_none() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let generation = dial.health.lock().unwrap().attempt();
        assert!(dial.answered("http://127.0.0.1:1", generation));
        assert!(tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err()
            .to_string()
            .contains("replacement route"));
        assert_eq!(dial.current_relay().as_deref(), Some("http://127.0.0.1:1"));
        server.abort();
    }
}
