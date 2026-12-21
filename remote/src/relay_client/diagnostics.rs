//! Explanations are observations, never inputs to routing or retry policy.
use super::*;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stage {
    Discovery,
    Relay,
    Response,
    Stream,
    Health,
}

#[derive(Clone, Debug)]
pub(crate) struct Failure {
    pub origin: String,
    pub stage: Stage,
    pub status: Option<u16>,
    pub detail: String,
}

impl Failure {
    pub(crate) fn new(
        origin: &str,
        stage: Stage,
        status: Option<u16>,
        detail: impl ToString,
    ) -> Self {
        Self {
            origin: origin.into(),
            stage,
            status,
            detail: detail.to_string(),
        }
    }

    fn explanation(&self) -> &'static str {
        match (self.stage, self.status) {
            (Stage::Discovery, _) => "Cannot discover a usable route or encryption record",
            (Stage::Relay, Some(404)) => "Relay reports no route to this herd",
            (Stage::Relay, Some(502)) => "Relay cannot communicate with the herd",
            (Stage::Relay, Some(504)) => "Relay timed out waiting for the herd",
            (Stage::Relay, Some(503)) => "Relay is temporarily unavailable",
            (Stage::Relay, Some(429)) => "Relay is limiting requests",
            (Stage::Relay, Some(_)) => "Relay rejected the request",
            (Stage::Relay, None) => "Cannot complete the connection to the relay",
            (Stage::Response, _) => "No authenticated response received from the herd",
            (Stage::Health, _) => "Herd health check did not succeed",
            (Stage::Stream, _) => "SSH output stream was interrupted",
        }
    }
}

#[derive(Clone, Default)]
pub(crate) struct Snapshot {
    pub reason: Option<String>,
    pub last_response: Option<u64>,
    pub relay_seen: Option<u64>,
}

#[derive(Default)]
pub(super) struct Diagnostics {
    generation: u64,
    // Invalidates metadata work on recovery/identity changes, even if its
    // HTTP replies arrive after a new outage has begun.
    epoch: u64,
    last_response: Option<u64>,
    failures: Vec<Failure>,
    metadata_started: Option<Instant>,
    metadata_running: bool,
    mailbox_seq: u64,
    mailbox_expiry: u64,
    away: Option<(u64, String)>,
    relay_seen: Option<u64>,
}

pub(super) fn clean(value: &str) -> String {
    value
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(240)
        .collect()
}

impl Diagnostics {
    fn failed(&mut self, generation: u64, failure: Failure) {
        if generation < self.generation {
            return;
        }
        // One current observation per origin. Repeated retries do
        // not grow memory or let the faster input/output loop win the headline.
        if let Some(previous) = self
            .failures
            .iter_mut()
            .find(|f| f.origin == failure.origin)
        {
            *previous = failure;
        } else {
            if self.failures.len() == 16 {
                self.failures.remove(0);
            }
            self.failures.push(failure);
        }
    }

    fn answered(&mut self, generation: u64, now: u64) {
        if generation < self.generation {
            return;
        }
        self.generation = generation;
        self.last_response = Some(now);
        self.failures.clear();
        self.away = None;
        self.relay_seen = None;
        self.epoch = self.epoch.wrapping_add(1);
        self.metadata_started = None;
        // The old worker still owns its running slot until it exits.
    }

    pub(super) fn reset(&mut self) {
        let epoch = self.epoch.wrapping_add(1);
        let running = self.metadata_running;
        *self = Self {
            epoch,
            metadata_running: running,
            ..Default::default()
        };
    }

    fn snapshot(&self) -> Snapshot {
        self.snapshot_at(Dial::now())
    }

    fn snapshot_at(&self, now: u64) -> Snapshot {
        let away = self.away.as_ref().filter(|_| self.mailbox_expiry > now);
        let reason = if let Some((at, reason)) = away {
            Some(format!(
                "Herd reported: {} ({})",
                clean(reason),
                local_time(*at)
            ))
        } else if let Some(first) = self.failures.first() {
            let reason = first.explanation();
            Some(if self.failures.iter().all(|f| f.explanation() == reason) {
                reason.into()
            } else {
                "Herd unreachable; multiple connection failures".into()
            })
        } else if self.last_response.is_some() {
            Some("Herd responded; waiting for SSH transport to recover".into())
        } else {
            None
        };
        Snapshot {
            reason,
            last_response: self.last_response,
            relay_seen: self.relay_seen,
        }
    }

    fn apply_metadata(&mut self, epoch: u64, metadata: Metadata) {
        self.metadata_running = false;
        if epoch != self.epoch {
            return;
        }
        self.relay_seen = metadata.seen;
        if let Some((seq, away)) = metadata.mailbox {
            if seq >= self.mailbox_seq {
                self.mailbox_seq = seq;
                self.mailbox_expiry = metadata.mailbox_expiry;
                // A signed message is a historical report, not proof the herd
                // remains asleep. Never revive one older than our own success.
                self.away = away.filter(|(at, _)| self.last_response.is_none_or(|last| *at > last));
            }
        }
    }
}

/// Include the date: an outage/mailbox may outlive the current day.
pub(crate) fn local_time(at: u64) -> String {
    let t = at as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    #[cfg(unix)]
    unsafe {
        libc::localtime_r(&t, &mut tm)
    };
    #[cfg(windows)]
    unsafe {
        libc::localtime_s(&mut tm, &t)
    };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} local",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    )
}

#[derive(Default)]
struct Metadata {
    // Preserve signed clears when choosing the newest copy across relays.
    mailbox: Option<(u64, Option<(u64, String)>)>,
    mailbox_expiry: u64,
    seen: Option<u64>,
}

impl Metadata {
    fn mailbox(&mut self, identity: &(Vec<u8>, String), blob: &[u8], now: u64) {
        let Ok((seq, expiry)) = aih_ohttp::verify_box(&identity.1, blob, now) else {
            return;
        };
        let Ok(away) = aih_ohttp::open_box(&Keys::derive(&identity.0), &identity.1, blob, now)
        else {
            return;
        };
        if self.mailbox.as_ref().is_none_or(|(old, _)| seq > *old) {
            self.mailbox = Some((seq, away));
            self.mailbox_expiry = expiry;
        }
    }
}

async fn metadata_at(origin: &str, id: &str) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    if !tokio::time::timeout_at(
        deadline,
        crate::relay_admission::check(origin, aih_swarm::admission::Role::Directory),
    )
    .await
    .is_ok_and(|r| r.is_ok())
    {
        return (None, None);
    }
    let target = crate::client::Target::parse(origin);
    let box_path = format!("/v1/box/{id}");
    let seen_path = format!("/v1/seen/{id}");
    async fn read(
        target: &crate::client::Target,
        path: &str,
        limit: usize,
        deadline: tokio::time::Instant,
    ) -> Option<Vec<u8>> {
        match tokio::time::timeout_at(
            deadline,
            crate::client::bounded_probe_request(target, "GET", path, vec![], limit),
        )
        .await
        {
            Ok(Ok((200, body))) => Some(body),
            _ => None,
        }
    }
    // Independent results under one shared deadline: a broken presence
    // endpoint must not discard a mailbox that was already received.
    tokio::join!(
        read(&target, &box_path, 2048, deadline),
        read(&target, &seen_path, 1024, deadline)
    )
}

impl Dial {
    pub(crate) fn diagnostic_snapshot(&self) -> Snapshot {
        self.diagnostics.lock().unwrap().snapshot()
    }

    pub(super) fn diagnostic_failure(
        &self,
        identity: &(Vec<u8>, String),
        generation: u64,
        failure: Failure,
    ) {
        let current = self.creds.lock().unwrap();
        if *current != *identity {
            return;
        }
        debug!(origin = %failure.origin, stage = ?failure.stage, status = ?failure.status,
            detail = %failure.detail, "relay diagnostic observation");
        self.diagnostics.lock().unwrap().failed(generation, failure);
    }

    pub(super) fn diagnostic_response(&self, identity: &(Vec<u8>, String), generation: u64) {
        let current = self.creds.lock().unwrap();
        if *current == *identity {
            self.diagnostics
                .lock()
                .unwrap()
                .answered(generation, Self::now());
        }
    }

    /// Called only while a banner is visible. Metadata is optional, bounded,
    /// shared by both directions, and never blocks reconnect or promotes routes.
    pub(crate) fn refresh_diagnostics(self: &Arc<Self>) {
        if self.profile.is_some() || self.local.is_some() || self.capability.is_some() {
            return;
        }
        let identity = self.creds.lock().unwrap().clone();
        let epoch = {
            let mut state = self.diagnostics.lock().unwrap();
            if state.failures.is_empty() && state.last_response.is_some() {
                return;
            }
            if state.metadata_running
                || state
                    .metadata_started
                    .is_some_and(|at| at.elapsed() < Duration::from_secs(15))
            {
                return;
            }
            state.metadata_started = Some(Instant::now());
            state.metadata_running = true;
            state.epoch
        };
        let weak = Arc::downgrade(self);
        // Discovery contacts may hold mailboxes even if no current route lease
        // lists a usable tunnel. Admission is still checked for every read.
        let mut unique = std::collections::HashSet::new();
        let origins: Vec<_> = self
            .order()
            .into_iter()
            .chain(self.seed_order())
            .filter(|origin| unique.insert(origin.clone()))
            .take(3)
            .collect();
        let work = std::thread::Builder::new()
            .name("aih-outage-info".into())
            .spawn(move || {
                let metadata = crate::relay_recovery::run(async {
                    use futures_util::{stream::FuturesUnordered, StreamExt};
                    let mut pending = FuturesUnordered::new();
                    for origin in origins {
                        let id = &identity.1;
                        pending.push(async move { metadata_at(&origin, id).await });
                    }
                    let mut metadata = Metadata::default();
                    while let Some((mailbox, seen)) = pending.next().await {
                        if let Some(blob) = mailbox {
                            metadata.mailbox(&identity, &blob, Self::now());
                        }
                        if let Some(body) = seen {
                            if let Some(at) = serde_json::from_slice::<serde_json::Value>(&body)
                                .ok()
                                .and_then(|v| v["last_seen"].as_u64())
                            {
                                if at <= Self::now() && Self::now().saturating_sub(at) <= 7 * 86400
                                {
                                    metadata.seen =
                                        Some(metadata.seen.map_or(at, |old| old.max(at)));
                                }
                            }
                        }
                    }
                    metadata
                })
                .unwrap_or_default();
                if let Some(dial) = weak.upgrade() {
                    let current = dial.creds.lock().unwrap();
                    let mut state = dial.diagnostics.lock().unwrap();
                    if *current == identity {
                        state.apply_metadata(epoch, metadata);
                    } else {
                        state.metadata_running = false;
                    }
                }
            });
        if work.is_err() {
            self.diagnostics.lock().unwrap().metadata_running = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn no_route(origin: &str) -> Failure {
        Failure::new(origin, Stage::Relay, Some(404), "relay answered 404")
    }

    #[test]
    fn no_route_is_scoped_to_relay_and_mixed_evidence_is_not_offline_proof() {
        let mut state = Diagnostics::default();
        state.failed(1, no_route("a"));
        state.failed(2, no_route("a")); // Both directions, same observation.
        assert_eq!(state.failures.len(), 1);
        assert_eq!(
            state.snapshot().reason.as_deref(),
            Some("Relay reports no route to this herd")
        );
        state.failed(
            3,
            Failure::new("b", Stage::Relay, None, "connection refused"),
        );
        assert_eq!(
            state.snapshot().reason.as_deref(),
            Some("Herd unreachable; multiple connection failures")
        );
        state.answered(4, 100);
        state.failed(3, no_route("a")); // Late result of an older attempt.
        assert!(state.failures.is_empty());
        assert_eq!(state.snapshot().last_response, Some(100));
        state.failed(
            5,
            Failure::new("a", Stage::Discovery, Some(404), "record absent"),
        );
        assert_eq!(
            state.snapshot().reason.as_deref(),
            Some("Cannot discover a usable route or encryption record")
        );
    }

    #[test]
    fn recovery_and_identity_change_invalidate_outstanding_metadata() {
        let mut state = Diagnostics::default();
        let old = state.epoch;
        state.answered(10, 100);
        state.failed(11, no_route("a"));
        state.apply_metadata(
            old,
            Metadata {
                mailbox: Some((1, Some((101, "asleep".into())))),
                seen: Some(101),
                mailbox_expiry: 2000,
            },
        );
        assert!(state.away.is_none());
        assert!(state.relay_seen.is_none());
        let old = state.epoch;
        state.reset();
        state.apply_metadata(
            old,
            Metadata {
                mailbox: Some((2, Some((102, "stopped".into())))),
                seen: None,
                mailbox_expiry: 2000,
            },
        );
        assert!(state.away.is_none());
        assert!(state.last_response.is_none());
    }

    #[test]
    fn mailbox_clear_wins_and_an_older_report_cannot_explain_a_new_outage() {
        let secret = vec![5; 32];
        let keys = Keys::derive(&secret);
        let identity = (secret, keys.id());
        let box_at = |seq, at, reason, clear| {
            aih_ohttp::seal_box(
                &keys,
                seq,
                2000,
                at,
                reason,
                &if clear { vec![] } else { vec![&keys] },
            )
            .unwrap()
        };
        let away = box_at(1, 101, "asleep", false);
        let clear = box_at(2, 102, "", true);
        let mut metadata = Metadata::default();
        metadata.mailbox(&identity, &clear, 1000);
        metadata.mailbox(&identity, &away, 1000);
        assert_eq!(metadata.mailbox, Some((2, None)));
        let mut state = Diagnostics::default();
        state.apply_metadata(state.epoch, metadata);
        let mut replay = Metadata::default();
        replay.mailbox(&identity, &away, 1000);
        state.apply_metadata(state.epoch, replay);
        assert!(state.away.is_none());
        state.answered(1, 103);
        state.apply_metadata(
            state.epoch,
            Metadata {
                mailbox: Some((3, Some((101, "asleep".into())))),
                seen: None,
                mailbox_expiry: 2000,
            },
        );
        assert!(state.away.is_none());
        state.apply_metadata(
            state.epoch,
            Metadata {
                mailbox: Some((4, Some((104, "stopped\n\x1b[2J".into())))),
                seen: None,
                mailbox_expiry: 2000,
            },
        );
        let reason = state.snapshot_at(105).reason.unwrap();
        assert!(reason.starts_with("Herd reported: stopped"));
        assert!(!reason.contains('\n') && !reason.contains('\x1b'));
        assert!(!state
            .snapshot_at(2000)
            .reason
            .unwrap()
            .contains("Herd reported"));
        let mut forged = away;
        forged[32] ^= 1;
        let mut invalid = Metadata::default();
        invalid.mailbox(&identity, &forged, 1000);
        invalid.mailbox(&identity, &clear, 2001);
        assert!(invalid.mailbox.is_none());
    }

    #[tokio::test]
    async fn slow_presence_does_not_hide_mailbox_or_extend_the_deadline() {
        use axum::{routing::get, Router};
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", socket.local_addr().unwrap());
        let app = Router::new()
            .route("/v1/box/{id}", get(|| async { b"mailbox".to_vec() }))
            .route(
                "/v1/seen/{id}",
                get(|| async {
                    tokio::time::sleep(Duration::from_secs(60)).await;
                    ""
                }),
            );
        let server = tokio::spawn(async move { axum::serve(socket, app).await.unwrap() });
        let start = Instant::now();
        let (mailbox, seen) = metadata_at(&origin, "fixture").await;
        assert_eq!(mailbox, Some(b"mailbox".to_vec()));
        assert!(seen.is_none());
        assert!(start.elapsed() < Duration::from_secs(3));
        server.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn outage_metadata_is_shared_bounded_and_does_not_promote_a_route() {
        use axum::{routing::get, Router};
        use std::sync::atomic::{AtomicUsize, Ordering};
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", socket.local_addr().unwrap());
        let secret = vec![7; 32];
        let keys = Keys::derive(&secret);
        let now = Dial::now();
        let blob =
            aih_ohttp::seal_box(&keys, 1, now + 60, now, "server stopped", &[&keys]).unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let count = calls.clone();
        let app = Router::new()
            .route(
                "/v1/box/{id}",
                get(move || {
                    let blob = blob.clone();
                    let count = count.clone();
                    async move {
                        count.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        blob
                    }
                }),
            )
            .route(
                "/v1/seen/{id}",
                get(move || async move { axum::Json(serde_json::json!({"last_seen": now - 90})) }),
            );
        let server = tokio::spawn(async move { axum::serve(socket, app).await.unwrap() });
        let dial = Arc::new(Dial::new(Creds {
            profile: None,
            base: origin.clone(),
            id: keys.id(),
            secret,
            store: None,
        }));
        let identity = dial.creds.lock().unwrap().clone();
        dial.diagnostic_failure(&identity, 1, no_route(&origin));
        for _ in 0..20 {
            dial.refresh_diagnostics();
        }
        tokio::time::timeout(Duration::from_secs(3), async {
            while dial.diagnostics.lock().unwrap().metadata_running {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert!(dial
            .diagnostic_snapshot()
            .reason
            .unwrap()
            .contains("Herd reported: server stopped"));
        assert_eq!(dial.diagnostic_snapshot().relay_seen, Some(now - 90));
        assert_eq!(dial.diagnostic_snapshot().last_response, None);
        assert!(dial.current_relay().is_none());
        dial.refresh_diagnostics();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        dial.diagnostic_response(&identity, 2);
        assert!(!dial
            .diagnostic_snapshot()
            .reason
            .unwrap()
            .contains("server stopped"));
        // A response/404 for an old identity cannot modify the new diagnosis.
        dial.rekey(&aih_ohttp::hex(&[9; 32])).unwrap();
        dial.diagnostic_failure(&identity, 3, no_route(&origin));
        dial.diagnostic_response(&identity, 4);
        assert!(dial.diagnostic_snapshot().reason.is_none());
        server.abort();
    }
}
