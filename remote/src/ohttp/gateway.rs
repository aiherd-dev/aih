//! The OHTTP gateway (docs/remote-protocol.md §11): the tunnel's `/ohttp`
//! route accepts RFC 9458 encapsulated requests, opens them with the keys
//! derived from the pairing secret, and dispatches the inner BHTTP request
//! into the same router everything else uses. Decryptability is the
//! authentication — this route mounts *outside* the secret-header guard.

use super::*;
use std::io::Cursor;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aih_ohttp::{
    decapsulate_any, encapsulate_response, gen_kem_keypair, hex, key_config, sign_record, unhex,
    Keys, PrivateKey, Record, ReplayGuard,
};
use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{header, Method, Request, Response, StatusCode, Uri};
use axum::routing::post;
use axum::Router;
use bhttp::{Message, Mode};
use tracing::{info, warn};

/// Unary responses are collected before sealing, so they cap here; a live
/// stream (SSE) takes the chunked path (§11.5) and has no such ceiling.
const MAX_RESPONSE: usize = 32 * 1024 * 1024;
const MAX_REQUEST: usize = 4 * 1024 * 1024;
const RECORD_TTL: Duration = Duration::from_secs(25 * 3600);
/// A claim that did not land — usually a tunnel that is not up yet — is retried
/// on this cadence, which is what the whole loop used to run at.
const RETRY_EVERY: Duration = Duration::from_secs(3);
/// How long a claim we believe we hold may go unverified against the relay.
const RECHECK_WHILE_CLAIMED: Duration = Duration::from_secs(10);
/// Belt and braces for a wake that never came. Nothing is claimed and no code
/// is live when this fires, so it does no work.
const IDLE_BACKSTOP: Duration = Duration::from_secs(60);
const REPUBLISH_EVERY: Duration = Duration::from_secs(600);
/// A mailbox outlives the record on purpose (docs/mailbox.md): the record is
/// refetched by clients that can reach the herd, and a box is read by one that
/// cannot — a herd away since Friday is exactly the case it exists for.
const BOX_TTL: Duration = Duration::from_secs(7 * 24 * 3600);

struct CachedLocation {
    record: aih_swarm::location::Location,
    blob: Vec<u8>,
}

#[derive(Clone)]
struct IncludeLocation;

#[derive(Clone)]
struct KnownLocation(String);
#[derive(Clone)]
struct StreamHeartbeat;

pub struct Gateway {
    location_keys: Keys,
    location: Mutex<Option<CachedLocation>>,
    // Independent of the tunnel bearer and never published or issued to a
    // device. This credential can only exercise the internal path probe.
    probe_keys: Keys,
    /// The herd's own keys, derived from the tunnel credential: they sign the
    /// canonical record and `id()` is the canonical routing id. This is *not*
    /// a credential any client holds any more.
    keys: Keys,
    /// Stamped onto dispatched inner requests, so the tunnel guard still runs
    /// (it also blocks /api/proxy/*) once the sealed layer has decided.
    secret: String,
    hb: crate::http_backend::Ctl,
    // ponytail: one static key id, no rotation yet; §11.7's 24h rotation adds
    // a (prev_id, prev_sk) slot here and a swap timer.
    key_id: u8,
    sk: PrivateKey,
    key_cfg: Vec<u8>,
    replay: Mutex<ReplayGuard>,
    /// Derived keys per candidate credential, rebuilt when the device table
    /// moves. `Keys::derive` computes an Ed25519 public key, which is a scalar
    /// multiplication — doing that per request per row would cost more than the
    /// trial decryption it is there to serve.
    cache: Mutex<(usize, Vec<(Keys, crate::http_backend::Candidate)>)>,
    record_sequence: Option<aih_platform::SequenceIssuer>,
    transient_sequence: std::sync::atomic::AtomicU64,
    route_claims: Mutex<std::collections::HashMap<String, (u64, Vec<String>)>>,
    replica_records: Mutex<std::collections::HashMap<String, u64>>,
}

/// Eight bytes of the gateway's public key, hex — enough to tell one process's
/// keypair from the next one's, and public by definition. Offset 3 because an
/// RFC 9458 key config is key_id(1) || kem_id(2) || public_key, and the *tail*
/// is the cipher-suite list, which never varies.
fn key_fingerprint(cfg: &[u8]) -> String {
    hex(cfg.get(3..11).unwrap_or_default())
}

impl Gateway {
    /// `secret_hex` is the tunnel credential; its bytes derive the herd's own
    /// identity. Client credentials come from `hb`, one row at a time.
    pub fn new(secret_hex: &str, hb: crate::http_backend::Ctl) -> Option<Arc<Gateway>> {
        Self::with_sequence(secret_hex, hb, None, None)
    }

    pub fn new_persistent(
        secret_hex: &str,
        hb: crate::http_backend::Ctl,
        path: std::path::PathBuf,
    ) -> std::io::Result<Option<Arc<Gateway>>> {
        let dir = path
            .parent()
            .ok_or_else(|| std::io::Error::other("signing directory missing"))?;
        aih_platform::private_dir(dir)?;
        let seed = {
            let _lock = aih_platform::Lock::acquire(&dir.join("location-key.lock"))?;
            let file = dir.join("location-key");
            match aih_platform::read_private(&file) {
                Ok(seed) if seed.len() == 32 => seed,
                Ok(_) => return Err(std::io::Error::other("invalid location signing key")),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    let seed = unhex(&crate::tunnel::new_secret().map_err(std::io::Error::other)?)
                        .unwrap();
                    aih_platform::atomic_write(&file, &seed)?;
                    seed
                }
                Err(e) => return Err(e),
            }
        };
        let issuer = aih_platform::SequenceIssuer::start(path)?;
        Ok(Self::with_sequence(
            secret_hex,
            hb,
            Some(issuer),
            Some(Keys::derive(&seed)),
        ))
    }

    fn with_sequence(
        secret_hex: &str,
        hb: crate::http_backend::Ctl,
        record_sequence: Option<aih_platform::SequenceIssuer>,
        location_keys: Option<Keys>,
    ) -> Option<Arc<Gateway>> {
        let k = unhex(secret_hex)?;
        if k.len() != 32 {
            return None;
        }
        let keys = Keys::derive(&k);
        let (sk, pk) = gen_kem_keypair();
        let key_id = 0;
        let key_cfg = key_config(key_id, &pk);
        // Every process start makes a new one (§11.7: "24 h or reboot"), so a
        // client's cached record goes a generation stale here and its sealed
        // requests come back Crypto until it refetches. Which generation is
        // running is therefore the first thing to know about such a streak, and
        info!(
            key_id,
            gateway_key = %key_fingerprint(&key_cfg),
            "ohttp gateway key minted"
        );
        Some(Arc::new(Gateway {
            location_keys: match location_keys {
                Some(k) => k,
                None => Keys::derive(&unhex(&crate::tunnel::new_secret().ok()?)?),
            },
            location: Mutex::new(None),
            probe_keys: Keys::derive(&unhex(&crate::tunnel::new_secret().ok()?)?),
            key_cfg,
            secret: secret_hex.to_string(),
            keys,
            hb,
            key_id,
            sk,
            replay: Mutex::new(ReplayGuard::default()),
            cache: Mutex::new((usize::MAX, Vec::new())),
            record_sequence,
            transient_sequence: std::sync::atomic::AtomicU64::new(now()),
            route_claims: Mutex::new(std::collections::HashMap::new()),
            replica_records: Mutex::new(std::collections::HashMap::new()),
        }))
    }

    pub(crate) async fn publish_shares(self: Arc<Self>, ws_url: String) {
        let base = ws_url
            .replacen("wss://", "https://", 1)
            .replacen("ws://", "http://", 1);
        crate::capability::CapabilityPublisher::run(base, self.secret.clone()).await;
    }

    pub fn id(&self) -> String {
        self.keys.id()
    }

    pub(crate) fn record_ready(&self, id: &str) -> bool {
        !crate::relay_directory::records_enabled()
            || self
                .replica_records
                .lock()
                .unwrap()
                .get(id)
                .is_some_and(|expiry| *expiry > now())
    }

    fn live_pairing_secrets(&self) -> Vec<String> {
        self.hb
            .candidates()
            .into_iter()
            .filter(|c| {
                matches!(
                    c.origin,
                    crate::http_backend::DeviceOrigin::Qr
                        | crate::http_backend::DeviceOrigin::Account
                ) && c.state == crate::http_backend::DeviceState::Live
            })
            .map(|c| c.secret)
            .chain(self.hb.invite_claims())
            .collect()
    }

    fn live_pairing_keys(&self) -> Vec<Keys> {
        self.live_pairing_secrets()
            .into_iter()
            .filter_map(|secret| {
                unhex(&secret)
                    .filter(|k| k.len() == 32)
                    .map(|k| Keys::derive(&k))
            })
            .collect()
    }

    pub fn location_blob(&self) -> Result<Vec<u8>, String> {
        let time = now();
        let relays = crate::tunnel::verified_relays();
        let mut cached = self.location.lock().unwrap();
        if let Some(c) = cached.as_ref() {
            if c.record.fresh(time)
                && time.saturating_sub(c.record.body.issued) < 30
                && c.record.body.relays == relays
            {
                return Ok(c.blob.clone());
            }
        }
        let record = aih_swarm::location::Location {
            sequence: self.next_sequence(time).map_err(|e| e.to_string())?,
            expiry: time.saturating_add(90),
            body: aih_swarm::location::Body {
                version: 1,
                swarm: aih_swarm::namespace(aih_swarm::selected()?),
                herd: self.id(),
                issued: time,
                min_protocol: 1,
                max_protocol: 1,
                relays,
            },
        };
        let blob = aih_swarm::location::sign(&self.location_keys.sig, &record)?;
        *cached = Some(CachedLocation {
            record,
            blob: blob.clone(),
        });
        Ok(blob)
    }

    fn next_sequence(&self, time: u64) -> std::io::Result<u64> {
        match &self.record_sequence {
            Some(issuer) => issuer.next(time),
            None => self
                .transient_sequence
                .try_update(
                    std::sync::atomic::Ordering::SeqCst,
                    std::sync::atomic::Ordering::SeqCst,
                    |previous| previous.checked_add(1).map(|next| next.max(time)),
                )
                .map(|previous| (previous + 1).max(time))
                .map_err(|_| std::io::Error::other("record sequence exhausted")),
        }
    }

    /// Prove a fresh round trip through exactly this relay. Redirects are not
    /// followed: a sibling being healthy says nothing about this attachment.
    pub async fn probe_relay(
        self: &Arc<Self>,
        ws_url: &str,
        check_record: bool,
    ) -> Result<(), String> {
        use std::io::Read;
        let check_record = check_record && !crate::relay_directory::records_enabled();
        let origin = ws_url
            .trim_end_matches('/')
            .replacen("wss://", "https://", 1)
            .replacen("ws://", "http://", 1);
        let request = client_request(
            &self.probe_keys,
            &self.key_cfg,
            "GET",
            "/__aih_probe",
            &[],
            b"",
        )
        .map_err(|e| e.to_string())?;
        let url = format!("{origin}/v1/q/{}", self.id());
        let record_url = format!("{origin}/v1/reg/{}", self.id());
        let id = self.id();
        let current_key = self.key_cfg.clone();
        static PROBE_AGENT: std::sync::OnceLock<ureq::Agent> = std::sync::OnceLock::new();
        let agent = PROBE_AGENT
            .get_or_init(|| {
                crate::tailnet::relay_agent()
                    .redirects(0)
                    .max_idle_connections(4)
                    .max_idle_connections_per_host(1)
                    .build()
            })
            .clone();
        let task = tokio::task::spawn_blocking(move || {
            let started = std::time::Instant::now();
            if check_record {
                let response = agent
                    .get(&record_url)
                    .timeout(Duration::from_secs(2))
                    .call()
                    .map_err(|e| e.to_string())?;
                if response.status() != 200 {
                    return Err("encryption record unavailable".into());
                }
                let mut bytes = Vec::new();
                response
                    .into_reader()
                    .take(1025)
                    .read_to_end(&mut bytes)
                    .map_err(|e| e.to_string())?;
                if bytes.len() > 1024 {
                    return Err("encryption record too large".into());
                }
                let record =
                    aih_ohttp::verify_record(&id, &bytes, now()).map_err(|e| e.to_string())?;
                if record.key_config != current_key {
                    return Err("relay has a different gateway encryption key".into());
                }
            }
            let remaining = Duration::from_secs(2)
                .checked_sub(started.elapsed())
                .filter(|d| !d.is_zero())
                .ok_or("probe deadline exceeded")?;
            let response = agent
                .post(&url)
                .timeout(remaining)
                .set("content-type", "message/ohttp-req")
                .send_bytes(&request.blob)
                .map_err(|e| e.to_string())?;
            if response.status() != 200 {
                return Err(format!("probe status {}", response.status()));
            }
            let mut body = Vec::new();
            response
                .into_reader()
                .take(16_385)
                .read_to_end(&mut body)
                .map_err(|e| e.to_string())?;
            if body.len() > 16_384 {
                return Err("probe response too large".into());
            }
            let opened = client_response(&request.ctx, &body).map_err(|e| e.to_string())?;
            if opened.status != 200 || opened.body != origin.as_bytes() {
                return Err("probe did not return through the expected attachment".into());
            }
            Ok(())
        });
        tokio::time::timeout(Duration::from_millis(2500), task)
            .await
            .map_err(|_| "probe deadline exceeded".to_string())?
            .map_err(|e| e.to_string())?
    }

    /// A fresh signed record for the herd's canonical id, and the seq stamped on
    /// it — the relay orders publishes by that alone, so a refused one has to be
    /// able to say what it offered.
    pub fn record_blob(&self) -> std::io::Result<(Vec<u8>, u64)> {
        self.record_for(&self.keys)
    }

    /// The same record under another identity's signature — one KEM key, many
    /// routing ids. A client that has only scanned reaches `ID(S)`, so it needs
    /// a record there to encapsulate to, and only `S` can sign for it.
    ///
    /// Durable sequences fence older gateway generations and concurrent
    /// publishers. In-memory gateways used by embedders/tests retain a local
    /// sequence only; production relay serving uses `new_persistent`.
    fn record_for(&self, keys: &Keys) -> std::io::Result<(Vec<u8>, u64)> {
        let t = now();
        let seq = self.next_sequence(t)?;
        let blob = sign_record(
            keys,
            &Record {
                seq,
                expiry: t + RECORD_TTL.as_secs(),
                key_config: self.key_cfg.clone(),
            },
        );
        Ok((blob, seq))
    }

    /// One sealed entry per device that may reach the API (docs/mailbox.md).
    ///
    /// Include the current, proposed and still-accepted previous keys, so a
    /// device can read the explanation at any stage of the rotation handoff.
    pub fn seal_mailbox(&self, at: u64, reason: &str) -> Option<Vec<u8>> {
        use crate::http_backend::{DeviceOrigin as O, DeviceState as S};
        // An empty reason is the *clear*: a signed box with no entries at all,
        // which supersedes on every node the way a record does.
        let cands = self.candidates();
        let devices: Vec<&Keys> = cands
            .1
            .iter()
            .filter(|_| !reason.is_empty())
            .filter(|(_, c)| matches!((c.origin, c.state, &c.pair_id), (O::Rotated, S::Live, None)))
            .map(|(k, _)| k)
            .collect();
        // seq in **milliseconds**, unlike the record's one-second clock: a
        // quit publishes and then reconnects seconds later, and a same-second
        // seq is refused by the relay as a downgrade. Nothing else reads it —
        // it is an ordering token, and the relay compares nothing but.
        let t = now();
        let ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        aih_ohttp::seal_box(&self.keys, ms, t + BOX_TTL.as_secs(), at, reason, &devices).ok()
    }

    /// Every credential a sealed request may be tried against, with its keys
    /// already derived. Expiry advances the generation just like revocation.
    fn candidates(
        &self,
    ) -> std::sync::MutexGuard<'_, (usize, Vec<(Keys, crate::http_backend::Candidate)>)> {
        self.hb.expire_credentials();
        let gen = self.hb.generation();
        let mut cache = self.cache.lock().unwrap();
        if cache.0 != gen {
            cache.1 = self
                .hb
                .candidates()
                .into_iter()
                .filter_map(|c| {
                    let k = unhex(&c.secret)?;
                    (k.len() == 32).then(|| (Keys::derive(&k), c))
                })
                .collect();
            cache.0 = gen;
        }
        cache
    }
}

/// Default-deny, keyed on `(origin, state)` and matched on method plus path
/// (§4). A block-list would rot the first time somebody added a route, and
/// `src/ohttp.rs` dispatches straight into a router that was built for one
/// credential.
fn may_reach(c: &crate::http_backend::Candidate, method: &Method, path: &str, query: &str) -> bool {
    use crate::http_backend::{DeviceOrigin as O, DeviceState as S};
    match (c.origin, c.state, &c.pair_id) {
        // A pending credential is pinned to *its own* pairing: /api/pair/wait
        // is keyed by a query id, so "may reach pair/wait" on its own would let
        // one pending credential subscribe to another's result.
        (_, _, Some(pair_id)) => {
            method == Method::GET
                && path == "/api/pair/wait"
                && query
                    .split('&')
                    .any(|kv| kv.strip_prefix("id=") == Some(pair_id.as_str()))
        }
        // A QR-sourced secret can only ever ask. One route, and asking is free
        // — the code is spent by the approval, not by the request.
        (O::Qr, S::Live, None) => method == Method::POST && path == "/api/pair/request",
        // Retired: off the pane, so no new asks; its pending children stay
        // approvable on their own credential. Spent: nothing, and presenting
        // one is worth surfacing.
        (O::Qr, _, None) => false,
        (O::Account, S::Live, None) => method == Method::POST && path == "/v1/oauth/pair",
        (O::Invite, S::Live, None) => method == Method::POST && path == "/api/pair/request",
        (O::InviteGrant, S::Live, None) => method == Method::POST && path == "/api/invite/grant",

        (O::Rotated, S::Live, None) => true,
        _ => false,
    }
}

/// The complete relay-facing router: only encrypted requests may reach `inner`.
/// Never merge application routes here; the relay knows the tunnel credential.
pub fn attach(inner: Router, gw: Arc<Gateway>) -> Router {
    attach_relay(inner, gw, String::new())
}

pub fn attach_relay(inner: Router, gw: Arc<Gateway>, ws_url: String) -> Router {
    let origin = ws_url
        .trim_end_matches('/')
        .replacen("wss://", "https://", 1)
        .replacen("ws://", "http://", 1);
    Router::new()
        .route(
            "/ohttp",
            post(handle).layer(axum::extract::DefaultBodyLimit::max(MAX_REQUEST)),
        )
        .with_state((gw, inner, origin))
}

/// What a refused sealed request is told, which is nothing at all except for a
/// replay.
///
/// Every other error here means decapsulation failed, so the caller has proved
/// nothing and which check tripped is not theirs to know — an unknown device and
/// a client one gateway generation behind must look identical or the route
/// becomes an oracle.
///
/// **A replay is different, and naming it is what stops a duplicate
/// execution.** It is detected *after* the request opened, so the caller has
/// already proved it holds a credential and learns nothing by being told: it
/// sent the blob twice and knows it. Read as the undifferentiated 400, though, a
/// client takes a replay for a stale gateway record — which is the other thing
/// 400 means — drops the record, refetches it, **re-seals with a fresh nonce**
/// and posts again. The nonce is fresh, so the guard cannot catch it a second
/// time, and an action the herd had already taken runs twice while the log
/// blames the envelope. That is the §12 walk's real exposure: a timeout at one
/// relay carries the same blob to the next, the herd refuses it as a replay, and
/// the client turns that refusal into a second delivery.
///
/// 409 breaks the chain without any client change: none of the four takes it for
/// a stale record, so none re-seals, and the request fails once and honestly.
fn refusal_status(e: &aih_ohttp::Error) -> StatusCode {
    match e {
        aih_ohttp::Error::Replay => StatusCode::CONFLICT,
        _ => StatusCode::BAD_REQUEST,
    }
}

async fn handle(
    State((gw, inner, origin)): State<(Arc<Gateway>, Router, String)>,
    headers: axum::http::HeaderMap,
    body: Bytes,
) -> Response<Body> {
    if let Some(route) = headers
        .get("x-aih-ohttp-route")
        .and_then(|h| h.to_str().ok())
    {
        if let Some(identity) = crate::capability::CapabilityRegistry::lookup(route) {
            if identity.kind == crate::capability::CapabilityKind::Expose {
                return crate::expose::handle(identity, body).await;
            }
        }
    }
    #[cfg(unix)]
    if let Some(route) = headers
        .get(crate::share::ROUTE_HEADER)
        .and_then(|h| h.to_str().ok())
    {
        if let Some(share) = crate::share::lookup(route) {
            return crate::share::handle(share, body).await;
        }
        if route != gw.id() && !gw.live_pairing_keys().iter().any(|k| k.id() == route) {
            return Response::builder().status(400).body(Body::empty()).unwrap();
        }
    }
    let (sctx, mut resp) = match open_and_dispatch(&gw, inner, &body, &origin).await {
        Ok(pair) => pair,
        // One undifferentiated answer: which check failed is nobody's business
        // on this unauthenticated route (decryption is the only gate) — with the
        // one exception `refusal_status` names.
        Err(e) => {
            // Which of the two it is decides everything and the answer is never
            // in the error: no candidate held the credential (unknown device),
            // or the request was sealed to a gateway key this process does not
            // have (a client one restart behind). The counts separate them.
            let tried = gw.candidates().1.len();
            warn!(
                %e, tried, key_id = gw.key_id,
                gateway_key = %key_fingerprint(&gw.key_cfg),
                "ohttp request refused"
            );
            return Response::builder()
                .status(refusal_status(&e))
                .body(Body::empty())
                .unwrap();
        }
    };

    // Offer or repeat the replacement until a request using it acknowledges
    // receipt. During grace, older keys receive the latest replacement too.
    if let Some(to) = resp.extensions_mut().remove::<PendingRekey>().map(|r| r.0) {
        // The canonical id spelled out rather than implied: a client that
        // derived its id from a secret it is now replacing would otherwise have
        // to guess, and the id it would guess was never claimed at the relay.
        let directive = format!("{to}, {}", gw.id());
        if let Ok(v) = axum::http::HeaderValue::from_str(&directive) {
            resp.headers_mut().insert(REKEY_HEADER, v);
        }
    }

    // This transport header is owned by the gateway, not application routes.
    resp.headers_mut().remove(LOCATION_HEADER);
    if resp.extensions().get::<IncludeLocation>().is_some() {
        if let Ok(blob) = gw.location_blob() {
            let version = format!(
                "{}:{}",
                aih_swarm::location::key_id(&blob).unwrap(),
                u64::from_be_bytes(blob[96..104].try_into().unwrap())
            );
            if resp
                .extensions()
                .get::<KnownLocation>()
                .is_none_or(|k| k.0 != version)
            {
                if let Ok(value) = axum::http::HeaderValue::from_str(&hex(&blob)) {
                    resp.headers_mut().insert(LOCATION_HEADER, value);
                }
            }
        }
    }

    // A live stream (SSE) has no length and would blow the unary buffer cap;
    // seal it chunk by chunk instead (§11.5). Everything else is unary.
    resp.headers_mut().remove(STREAM_HEARTBEAT_HEADER);
    if is_stream(resp.headers()) {
        let heartbeat = resp.extensions_mut().remove::<StreamHeartbeat>().is_some();
        if heartbeat {
            resp.headers_mut().insert(
                STREAM_HEARTBEAT_HEADER,
                axum::http::HeaderValue::from_static("5"),
            );
        }
        // The device and the table, so the stream can keep its row warm: one
        // `touch` at the start of a request is the whole of "last seen", and a
        // stream is one request that lasts minutes. A phone happily reading a
        // stream looked closed after fifteen seconds, which is how it ended up
        // being pushed to *and* posting its own banner.
        let watcher = resp
            .extensions_mut()
            .remove::<Watcher>()
            .map(|w| (gw.hb.clone(), w.0));
        stream_response(sctx, resp, watcher, heartbeat)
    } else {
        match unary_response(&sctx, resp).await {
            Ok(out) => sealed_ok("message/ohttp-res", out),
            Err(_) => Response::builder()
                .status(StatusCode::BAD_GATEWAY)
                .body(Body::empty())
                .unwrap(),
        }
    }
}

fn sealed_ok(content_type: &str, body: impl Into<Body>) -> Response<Body> {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .body(body.into())
        .unwrap()
}

fn is_stream(headers: &axum::http::HeaderMap) -> bool {
    // The only unbounded response in this app is SSE; everything else is
    // small enough to seal in one piece. Keying off the content-type (not a
    // missing length) keeps empty 404s and short JSON on the unary path.
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.starts_with("text/event-stream")
                || v.starts_with(crate::sshrelay::CONTENT_TYPE)
                || v.starts_with(crate::vncrelay::CONTENT_TYPE)
                || v.starts_with(crate::rdprelay::CONTENT_TYPE)
        })
}

/// Carried out of dispatch on the response so `handle` can put the directive
/// on the sealed answer without threading it through the router.
#[derive(Clone)]
struct PendingRekey(String);

/// Decapsulate against the device table, replay-check, decide whether this
/// credential may reach this route, dispatch. Returns the response context and
/// the live (uncollected) inner response.
async fn open_and_dispatch(
    gw: &Gateway,
    inner: Router,
    blob: &[u8],
    origin: &str,
) -> Result<(aih_ohttp::ServerCtx, Response<Body>), aih_ohttp::Error> {
    use aih_ohttp::Error;
    // One id, a whole table: which key opens the request *is* the identity, and
    // there is nothing on the wire to hint at it. The relay therefore learns no
    // per-device pseudonym, and the cost is a bounded trial decryption with the
    // KEM half hoisted out of the loop.
    // Owned, and the key cache's lock released before anything is dispatched:
    // the guard must not be alive across an await.
    let (plain, sctx, cand) = {
        let cache = gw.candidates();
        let keys: Vec<&Keys> = cache
            .1
            .iter()
            .map(|(k, _)| k)
            .chain(std::iter::once(&gw.probe_keys))
            .collect();
        let (which, plain, sctx) = decapsulate_any(&keys, &[(gw.key_id, &gw.sk)], blob)?;
        let cand = cache.1.get(which).map(|(_, c)| c.clone());
        (plain, sctx, cand)
    };
    let msg = Message::read_bhttp(&mut Cursor::new(&plain[..])).map_err(|_| Error::Format)?;

    // Replay (§11.6): timestamp and nonce ride inside the sealed request, and
    // the guard keys on the credential too — two devices are not each other's
    // replay for having drawn the same nonce.
    let ts: u64 = field(&msg, b"aih-ts")
        .and_then(|v| std::str::from_utf8(v).ok())
        .and_then(|v| v.parse().ok())
        .ok_or(Error::Replay)?;
    let nonce: [u8; 16] = field(&msg, b"aih-nonce")
        .and_then(|v| unhex(std::str::from_utf8(v).ok()?))
        .and_then(|v| v.try_into().ok())
        .ok_or(Error::Replay)?;
    gw.replay.lock().unwrap().check(
        cand.as_ref()
            .map(|c| c.secret_id.as_str())
            .unwrap_or("internal-relay-probe"),
        ts,
        nonce,
        now(),
    )?;

    let control = msg.control();
    let method =
        Method::from_bytes(control.method().ok_or(Error::Format)?).map_err(|_| Error::Format)?;
    let target = std::str::from_utf8(control.path().ok_or(Error::Format)?)
        .map_err(|_| Error::Format)?
        .to_string();
    let uri: Uri = target.parse().map_err(|_| Error::Format)?;

    if cand.is_none() {
        // The private probe credential is never an application credential.
        // Bind its response to the locally selected router, not a supplied
        // header, so forwarding the challenge through another relay cannot win.
        let allowed = method == Method::GET
            && uri.path() == "/__aih_probe"
            && uri.query().is_none()
            && !origin.is_empty();
        let response = Response::builder()
            .status(if allowed {
                StatusCode::OK
            } else {
                StatusCode::UNAUTHORIZED
            })
            .body(Body::from(if allowed {
                origin.to_string()
            } else {
                String::new()
            }))
            .unwrap();
        return Ok((sctx, response));
    }
    let cand = cand.as_ref().unwrap();
    let with_location = |mut response: Response<Body>| {
        if !matches!(
            cand.origin,
            crate::http_backend::DeviceOrigin::Invite
                | crate::http_backend::DeviceOrigin::InviteGrant
        ) {
            response.extensions_mut().insert(IncludeLocation);
        }
        response
    };

    if !may_reach(cand, &method, uri.path(), uri.query().unwrap_or("")) {
        warn!(
            secret_id = %cand.secret_id, origin = ?cand.origin, state = ?cand.state,
            %method, path = %uri.path(),
            "sealed request refused: that credential may not reach that route"
        );
        // Sealed, and 401 rather than 403: the caller *is* authenticated, and a
        // browser that scanned a code and has not paired yet is exactly the
        // case the pairing screen exists for.
        let resp = Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .body(Body::empty())
            .unwrap();
        return Ok((sctx, with_location(resp)));
    }

    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header(DEVICE_HEADER, &cand.device_id);
    for f in msg.header().iter() {
        // x-aih-device with the rest: it says which credential opened this, so a
        // client that sets it is claiming to be another device.
        if matches!(
            f.name(),
            b"aih-ts"
                | b"aih-nonce"
                | b"aih-location-version"
                | b"aih-stream-heartbeat"
                | b"aih-rekey-ack"
                | b"host"
                | b"x-aih-secret"
                | b"x-aih-device"
        ) {
            continue;
        }
        req = req.header(f.name(), f.value());
    }
    let mut req = req
        .body(Body::from(msg.content().to_vec()))
        .map_err(|_| Error::Format)?;

    req.extensions_mut()
        .insert(crate::account_admission::PairTarget(
            Keys::derive(&unhex(&cand.secret).ok_or(Error::Format)?).id(),
        ));
    if cand.origin == crate::http_backend::DeviceOrigin::InviteGrant {
        req.extensions_mut()
            .insert(crate::invite::GrantDevice(cand.device_id.clone()));
    }
    if cand.origin == crate::http_backend::DeviceOrigin::Account {
        req.extensions_mut()
            .insert(crate::account_admission::PairSecret(*sctx.pair_secret()));
    }
    if let Some(pair_id) = &cand.pair_id {
        req.extensions_mut()
            .insert(crate::account_admission::PendingPairId(pair_id.clone()));
    }
    let rekey = if cand.pair_id.is_none() {
        match gw.hb.credential_used(
            &cand.device_id,
            &cand.secret,
            msg.header().iter().any(|f| {
                f.name().eq_ignore_ascii_case(b"aih-rekey-ack") && f.value() == b"durable-v1"
            }),
        ) {
            Ok(rekey) => rekey,
            Err(()) => {
                // Revocation may race the earlier candidate snapshot. Refuse
                // the authenticated request before any application action.
                let response = Response::builder()
                    .status(StatusCode::UNAUTHORIZED)
                    .body(Body::from("device no longer authorized"))
                    .unwrap();
                return Ok((sctx, with_location(response)));
            }
        }
    } else {
        None
    };

    let mut resp = tower::util::ServiceExt::oneshot(inner, req)
        .await
        .map_err(|_| Error::Format)?;
    if field(&msg, STREAM_HEARTBEAT_HEADER.as_bytes()) == Some(b"1") {
        resp.extensions_mut().insert(StreamHeartbeat);
    }
    if let Some(version) = field(&msg, b"aih-location-version")
        .filter(|v| v.len() <= 96)
        .and_then(|v| std::str::from_utf8(v).ok())
    {
        resp.extensions_mut()
            .insert(KnownLocation(version.to_string()));
    }
    if let Some(to) = rekey {
        resp.extensions_mut().insert(PendingRekey(to));
    }
    if cand.pair_id.is_none() {
        resp.extensions_mut()
            .insert(Watcher(cand.device_id.clone()));
    }
    Ok((sctx, with_location(resp)))
}

/// Encode status + headers as a BHTTP head (the head is always the first
/// thing on the wire, chunked or not), and return it plus the response body.
fn response_head(resp: &Response<Body>) -> Result<Vec<u8>, aih_ohttp::Error> {
    use aih_ohttp::Error;
    let mut head = Message::response(
        bhttp::StatusCode::try_from(u64::from(resp.status().as_u16()))
            .map_err(|_| Error::Format)?,
    );
    for (name, value) in resp.headers().iter() {
        head.put_header(name.as_str().as_bytes().to_vec(), value.as_bytes().to_vec());
    }
    let mut out = Vec::new();
    head.write_bhttp(Mode::KnownLength, &mut out)
        .map_err(|_| Error::Format)?;
    Ok(out)
}

async fn unary_response(
    sctx: &aih_ohttp::ServerCtx,
    resp: Response<Body>,
) -> Result<Vec<u8>, aih_ohttp::Error> {
    use aih_ohttp::Error;
    let status = resp.status();
    let headers = resp.headers().clone();
    let limited = http_body_util::Limited::new(resp.into_body(), MAX_RESPONSE);
    // Over the cap, the caller is still authenticated, so answer with a
    // *sealed* 413 — never a plaintext outer error (§11.4).
    let (status, headers, body) = match http_body_util::BodyExt::collect(limited).await {
        Ok(c) => (status, headers, c.to_bytes()),
        Err(_) => (
            StatusCode::PAYLOAD_TOO_LARGE,
            Default::default(),
            Bytes::new(),
        ),
    };
    let mut msg = Message::response(
        bhttp::StatusCode::try_from(u64::from(status.as_u16())).map_err(|_| Error::Format)?,
    );
    for (name, value) in headers.iter() {
        msg.put_header(name.as_str().as_bytes().to_vec(), value.as_bytes().to_vec());
    }
    msg.write_content(&body);
    let mut resp_bytes = Vec::new();
    msg.write_bhttp(Mode::KnownLength, &mut resp_bytes)
        .map_err(|_| Error::Format)?;
    encapsulate_response(sctx, &resp_bytes)
}

/// Which device a sealed request opened under, carried out of the dispatch on
/// the response so the streaming path can keep that row's `last_seen` warm.
/// An extension rather than a return value for the same reason `PendingRekey`
/// is one: the dispatch's signature is the protocol's, not the bookkeeping's.
#[derive(Clone)]
struct Watcher(String);

/// Seal the stream chunk by chunk: response-nonce prefix, the BHTTP head as
/// the first sealed chunk, each body frame as its own chunk, an empty final
/// chunk to close. A relay that truncates is detected client-side, never
/// mistaken for a clean end (§11.5).
pub(crate) fn stream_response(
    sctx: aih_ohttp::ServerCtx,
    resp: Response<Body>,
    watcher: Option<(crate::http_backend::Ctl, String)>,
    heartbeat: bool,
) -> Response<Body> {
    use futures_util::StreamExt;
    let head = match response_head(&resp) {
        Ok(h) => h,
        Err(_) => {
            return Response::builder()
                .status(StatusCode::BAD_GATEWAY)
                .body(Body::empty())
                .unwrap()
        }
    };
    let (mut chunker, prefix) = match aih_ohttp::ResponseChunker::new(&sctx) {
        Ok(c) => c,
        Err(_) => {
            return Response::builder()
                .status(StatusCode::BAD_GATEWAY)
                .body(Body::empty())
                .unwrap()
        }
    };
    let body = resp.into_body();
    let body = match &watcher {
        Some((hb, device)) => hb.guard_body(device.clone(), body),
        None => body,
    };
    let mut body = body.into_data_stream();
    let out = async_stream::stream! {
        // A stream is one request, and `last_seen` is stamped once per request
        // — so without this a phone reading events for an hour reads as last
        // seen an hour ago in the device list. Every few seconds at most:
        // `touch` takes the device table's lock.
        let mut stamped = std::time::Instant::now();
        yield Ok::<Bytes, std::io::Error>(Bytes::from(prefix));
        // First chunk is the head, so the client learns status/headers before
        // any body byte.
        if let Ok(c) = chunker.seal_chunk(&head) {
            yield Ok(Bytes::from(c));
        }
        loop {
            let next = if heartbeat {
                match tokio::time::timeout(Duration::from_secs(STREAM_HEARTBEAT_SECS), body.next()).await {
                    Ok(frame) => frame,
                    Err(_) => {
                        // Empty *non-final* authenticated chunks are transport
                        // heartbeats, not application output or cursor entries.
                        match chunker.seal_chunk(b"") {
                            Ok(c) => yield Ok(Bytes::from(c)),
                            Err(e) => { yield Err(std::io::Error::other(format!("{e:?}"))); return; },
                        }
                        continue;
                    }
                }
            } else { body.next().await };
            let frame = match next {
                Some(Ok(frame)) => frame,
                None => break,
                Some(Err(e)) => { yield Err(std::io::Error::other(e)); return; }
            };
            if frame.is_empty() {
                continue;
            }
            if let Some((hb, device)) = &watcher {
                if stamped.elapsed() >= Duration::from_secs(5) {
                    hb.touch(device, "");
                    stamped = std::time::Instant::now();
                }
            }
            match chunker.seal_chunk(&frame) {
                Ok(c) => yield Ok(Bytes::from(c)),
                Err(e) => { yield Err(std::io::Error::other(format!("{e:?}"))); return; },
            }
        }
        if let Ok(c) = chunker.seal_final(b"") {
            yield Ok(Bytes::from(c));
        }
    };
    sealed_ok("message/ohttp-chunked-res", Body::from_stream(out))
}

fn field<'a>(msg: &'a Message, name: &[u8]) -> Option<&'a [u8]> {
    msg.header().get(name)
}

/// Keep the record fresh on the relay: proxies hold it in memory only, so a
/// proxy restart (or failover to a sibling) forgets it until the next round.
pub async fn publish_locations_loop(gw: Arc<Gateway>) {
    if crate::relay_directory::enabled() {
        crate::relay_directory::publish_loop(gw).await;
        return;
    }
    let agent = crate::tailnet::relay_agent()
        .redirects(0)
        .timeout(Duration::from_secs(3))
        .max_idle_connections(4)
        .build();
    let mut previous = Vec::<String>::new();
    let mut sent = std::collections::HashMap::<String, (u64, std::time::Instant)>::new();
    loop {
        if let Ok(blob) = gw.location_blob() {
            let key = aih_swarm::location::key_id(&blob).unwrap();
            let swarm = aih_swarm::namespace(aih_swarm::selected().ok().flatten());
            if let Ok(location) = aih_swarm::location::verify(&blob, &key, &swarm) {
                let mut targets = location.body.relays.clone();
                for old in &previous {
                    if !targets.contains(old) {
                        targets.push(old.clone());
                    }
                }
                targets.truncate(aih_swarm::location::MAX_RELAYS);
                previous = location.body.relays;
                sent.retain(|url, _| targets.contains(url));
                let mut tasks = Vec::new();
                for origin in targets {
                    if sent.get(&origin).is_some_and(|(seq, time)| {
                        *seq == location.sequence && time.elapsed() < Duration::from_secs(30)
                    }) {
                        continue;
                    }
                    let agent = agent.clone();
                    let payload = blob.clone();
                    let key = key.clone();
                    tasks.push(tokio::task::spawn_blocking(move || {
                        let admitted = crate::relay_admission::check_blocking(
                            &origin,
                            aih_swarm::admission::Role::Directory,
                        )
                        .is_ok();
                        let ok = admitted
                            && agent
                                .put(&format!("{origin}/v1/loc/{key}"))
                                .set("content-type", "application/octet-stream")
                                .send_bytes(&payload)
                                .is_ok();
                        (origin, ok)
                    }));
                }
                for task in tasks {
                    if let Ok((origin, true)) = task.await {
                        sent.insert(origin, (location.sequence, std::time::Instant::now()));
                    }
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

/// One owner per gateway, independent of attachment churn. Canonical and live
/// pairing IDs each have a bounded placement cache and identical-byte repair.
pub(crate) async fn publish_record_replicas(gw: Arc<Gateway>) {
    use aih_swarm::directory::{network::Publisher, Kind};
    use futures_util::{stream, StreamExt};
    use std::{collections::BTreeMap, time::Instant};
    struct Entry {
        publisher: Publisher,
        blob: Vec<u8>,
        minted: Instant,
        sent: Option<Instant>,
    }
    const MAX_IDENTITIES: usize = 64;
    let mut entries = BTreeMap::<String, Entry>::new();
    let changed = gw.hb.codes_changed();
    loop {
        let pairing = gw.live_pairing_keys();
        // Canonical publication always has a slot. Excess transient IDs wait
        // for a slot rather than creating unbounded repair work.
        let mut identities = vec![(gw.id(), &gw.keys)];
        identities.extend(pairing.iter().take(MAX_IDENTITIES - 1).map(|k| (k.id(), k)));
        entries.retain(|id, _| identities.iter().any(|(live, _)| live == id));
        gw.replica_records
            .lock()
            .unwrap()
            .retain(|id, expiry| *expiry > now() && identities.iter().any(|(live, _)| live == id));
        for (id, keys) in identities {
            if entries
                .get(&id)
                .is_some_and(|e| e.minted.elapsed() < REPUBLISH_EVERY)
            {
                continue;
            }
            match gw.record_for(keys) {
                Ok((blob, _)) => {
                    let publisher = entries
                        .remove(&id)
                        .map(|e| e.publisher)
                        .unwrap_or_else(|| Publisher::for_kind(Kind::EncryptionRecord, id.clone()));
                    entries.insert(
                        id,
                        Entry {
                            publisher,
                            blob,
                            minted: Instant::now(),
                            sent: None,
                        },
                    );
                }
                Err(error) => warn!(%error, "cannot mint replica encryption record"),
            }
        }
        let preferred = crate::tunnel::verified_relays();
        let seeds = crate::relay_directory::seeds(&preferred);
        let work: Vec<_> = std::mem::take(&mut entries).into_iter().collect();
        let mut pending = stream::iter(work.into_iter().map(|(id, mut entry)| {
            let seeds = seeds.clone();
            let gw = gw.clone();
            async move {
                if entry
                    .sent
                    .is_some_and(|at| at.elapsed() < Duration::from_secs(15))
                {
                    return (id, entry);
                }
                if let Ok((swarm, store)) = crate::relay_admission::directory_context() {
                    match entry
                        .publisher
                        .publish(swarm, store, entry.blob.clone(), &seeds)
                        .await
                    {
                        Ok(result) => {
                            let expiry =
                                u64::from_be_bytes(entry.blob[104..112].try_into().unwrap());
                            // Late completion cannot ready a replacement gateway.
                            gw.replica_records
                                .lock()
                                .unwrap()
                                .insert(id.clone(), expiry);
                            if result.failures.is_empty() {
                                entry.sent = Some(Instant::now());
                            }
                        }
                        Err(error) => {
                            warn!(%error, "encryption record replica publication failed; retrying")
                        }
                    }
                }
                (id, entry)
            }
        }))
        .buffer_unordered(3);
        while let Some((id, entry)) = pending.next().await {
            entries.insert(id, entry);
        }
        drop(pending);
        tokio::select! {
            _ = tokio::time::sleep(RETRY_EVERY) => {}
            _ = changed.notified() => {}
        }
    }
}

/// One bounded set of route publishers per gateway, shared by its attachments.
/// Retired pairing IDs publish withdrawals; if slots fill, their last leases
/// still expire within ninety seconds. Only successful local claims are hints.
pub(crate) async fn publish_route_replicas(gw: Arc<Gateway>) {
    use aih_swarm::{
        directory::{network::Publisher, Kind},
        route::{Body, Lease},
    };
    use futures_util::{stream, StreamExt};
    use std::{collections::BTreeMap, time::Instant};
    struct Entry {
        keys: Keys,
        publisher: Publisher,
        value: Option<(Lease, Vec<u8>)>,
        sent: Option<Instant>,
        retired: Option<Instant>,
    }
    let mut entries = BTreeMap::<String, Entry>::new();
    loop {
        let mut live = vec![Keys::derive(&unhex(&gw.secret).unwrap())];
        live.extend(gw.live_pairing_keys().into_iter().take(63));
        let live_ids: Vec<_> = live.iter().map(Keys::id).collect();
        entries.retain(|id, e| {
            if live_ids.contains(id) {
                e.retired = None;
            } else {
                e.retired.get_or_insert_with(Instant::now);
            }
            !e.retired
                .is_some_and(|at| at.elapsed() >= Duration::from_secs(90))
        });
        for keys in live {
            let id = keys.id();
            if entries.contains_key(&id) {
                continue;
            }
            if entries.len() >= 64 {
                if let Some(retired) = entries
                    .iter()
                    .find(|(_, e)| e.retired.is_some())
                    .map(|(id, _)| id.clone())
                {
                    entries.remove(&retired);
                } else {
                    break;
                }
            }
            entries.insert(
                id.clone(),
                Entry {
                    keys,
                    publisher: Publisher::for_kind(Kind::Route, id),
                    value: None,
                    sent: None,
                    retired: None,
                },
            );
        }
        let seeds = crate::relay_directory::seeds(&crate::tunnel::verified_relays());
        let work: Vec<_> = std::mem::take(&mut entries).into_iter().collect();
        let mut pending = stream::iter(work.into_iter().map(|(id, mut entry)| {
            let gw = gw.clone();
            let seeds = seeds.clone();
            async move {
                // Compute after obtaining a worker, not before a potentially
                // slow queue of publications. Signing uses the durable issuer.
                let mut relays = if entry.retired.is_some() {
                    Vec::new()
                } else {
                    crate::tunnel::verified_relays()
                };
                if id != gw.id() {
                    let claims = gw.route_claims.lock().unwrap();
                    relays.retain(|origin| {
                        claims.get(origin).is_some_and(|(_, ids)| ids.contains(&id))
                    });
                }
                relays.sort();
                let time = now();
                let renew = entry.value.as_ref().is_none_or(|(lease, _)| {
                    !lease.fresh(time)
                        || time.saturating_sub(lease.body.issued) >= 30
                        || lease.body.relays != relays
                });
                if renew {
                    let minted = (|| -> Result<_, String> {
                        let lease = Lease {
                            sequence: gw.next_sequence(time).map_err(|e| e.to_string())?,
                            expiry: time.saturating_add(90),
                            body: Body {
                                version: 1,
                                swarm: aih_swarm::namespace(aih_swarm::selected()?),
                                herd: id.clone(),
                                issued: time,
                                min_protocol: 1,
                                max_protocol: 1,
                                relays,
                            },
                        };
                        let blob = aih_swarm::route::sign(&entry.keys.sig, &lease)?;
                        Ok((lease, blob))
                    })();
                    match minted {
                        Ok(value) => {
                            entry.value = Some(value);
                            entry.sent = None;
                        }
                        Err(error) => {
                            warn!(%error, "cannot mint route lease");
                            return (id, entry);
                        }
                    }
                }
                if !entry
                    .sent
                    .is_some_and(|at| at.elapsed() < Duration::from_secs(15))
                {
                    if let Ok((swarm, store)) = crate::relay_admission::directory_context() {
                        let blob = entry.value.as_ref().unwrap().1.clone();
                        match entry.publisher.publish(swarm, store, blob, &seeds).await {
                            Ok(result) if result.failures.is_empty() => {
                                entry.sent = Some(Instant::now())
                            }
                            Ok(_) => {}
                            Err(error) => {
                                warn!(%error, "route replica publication failed; retrying")
                            }
                        }
                    }
                }
                (id, entry)
            }
        }))
        .buffer_unordered(3);
        while let Some((id, entry)) = pending.next().await {
            entries.insert(id, entry);
        }
        drop(pending);
        tokio::time::sleep(RETRY_EVERY).await;
    }
}

// Each attachment owns its claims. A cancelled old task cannot erase the
// replacement task's claims on the same origin.
struct RouteClaims {
    gateway: Arc<Gateway>,
    origin: String,
    generation: u64,
}
impl RouteClaims {
    fn new(gateway: Arc<Gateway>, origin: String) -> Self {
        let generation = u64::from_be_bytes(aih_ohttp::rand_bytes::<8>());
        gateway
            .route_claims
            .lock()
            .unwrap()
            .insert(origin.clone(), (generation, Vec::new()));
        Self {
            gateway,
            origin,
            generation,
        }
    }
    fn update(&self, claimed: &[(String, String)]) {
        let mut claims = self.gateway.route_claims.lock().unwrap();
        if let Some((generation, ids)) = claims.get_mut(&self.origin) {
            if *generation == self.generation {
                *ids = claimed.iter().map(|(id, _)| id.clone()).collect();
            }
        }
    }
}
impl Drop for RouteClaims {
    fn drop(&mut self) {
        let mut claims = self.gateway.route_claims.lock().unwrap();
        if claims
            .get(&self.origin)
            .is_some_and(|(g, _)| *g == self.generation)
        {
            claims.remove(&self.origin);
        }
    }
}

/// Publish the gateway encryption record separately from short location leases.
pub async fn publish_record_loop(gw: Arc<Gateway>, ws_url: String) {
    let traffic = crate::traffic::register(&ws_url);
    let base = ws_url
        .trim_end_matches('/')
        .replacen("wss://", "https://", 1)
        .replacen("ws://", "http://", 1);
    let url = format!("{base}/v1/reg/{}", gw.id());
    let mut failing = false;
    loop {
        if crate::relay_directory::records_enabled() {
            // Publication is shared by attachments in this mode. Mailbox
            // retirement still runs on each established/reconnected path.
            if gw.record_ready(&gw.id()) {
                crate::mailbox::clear(&gw, &ws_url).await;
            }
            tokio::select! {
                _ = tokio::time::sleep(REPUBLISH_EVERY) => {}
                _ = traffic.reconnected.notified() => {}
                _ = tokio::time::sleep(RETRY_EVERY), if !gw.record_ready(&gw.id()) => {}
            }
            continue;
        }
        let (blob, seq) = match gw.record_blob() {
            Ok(record) => record,
            Err(e) => {
                warn!(%e, %url, "cannot allocate record sequence");
                tokio::time::sleep(RETRY_EVERY).await;
                continue;
            }
        };
        let u = url.clone();
        let origin = base.clone();
        let r = tokio::task::spawn_blocking(move || {
            crate::relay_admission::check_blocking(&origin, aih_swarm::admission::Role::Directory)?;
            crate::relay_admission::agent()
                .put(&u)
                .set("content-type", "application/octet-stream")
                .timeout(Duration::from_secs(5))
                .send_bytes(&blob)
                .map_err(|e| e.to_string())
        })
        .await;
        match r {
            Ok(Ok(_)) => {
                // Said every time, not only on recovery: which record generation
                // the relay is serving is what decides whether a client's cached
                // one is stale, and a silent success left that unknowable.
                info!(seq, %url, "record published");
                failing = false;
                // Startup and every reconnect: retire a message this herd has
                // outlived (docs/mailbox.md). A no-op unless one was left.
                crate::mailbox::clear(&gw, &ws_url).await;
            }
            Ok(Err(e)) => {
                // A relay that predates /v1/reg answers 404 forever; that's
                // config, not weather, so say it once per streak.
                //
                // Concurrent publishers can arrive out of sequence. A 409
                // means this relay already has an equal or newer record;
                // durable signing generations keep an old gateway below its
                // replacement, even when its last request finishes late.
                if !failing {
                    warn!(%e, %url, seq, "record publish failed");
                }
                failing = true;
            }
            Err(_) => {}
        }
        // A relay that restarted has forgotten the record, and its tunnel
        // comes back within seconds — waiting out the timer would leave OHTTP
        // clients unable to fetch a key config for up to ten minutes.
        tokio::select! {
            _ = tokio::time::sleep(REPUBLISH_EVERY) => {}
            _ = traffic.reconnected.notified() => {}
        }
    }
}

/// Keep the relay's view of the live QR ids in step with the pane (§5).
///
/// A client that has only scanned holds `S` and derives `ID(S)`, so the herd
/// has to be reachable *there* for the pairing request to arrive at all. Paired
/// devices all share the canonical id, so the relay still sees one long-lived
/// id per herd; the only thing a dynamic claim leaks is that a code was on
/// screen, which its traffic shape gives away anyway.
pub async fn qr_id_loop(gw: Arc<Gateway>, ws_url: String) {
    let base = ws_url
        .trim_end_matches('/')
        .replacen("wss://", "https://", 1)
        .replacen("ws://", "http://", 1);
    // The node a claim is addressed to, so no other node can replay it: the
    // relay verifies against its own `--advertise`, which is by definition the
    // URL clients reach it at — the same one its 307s send them to, and so the
    // http form of the `wss://` we dial.
    let audience = base.clone();
    let route_claims = RouteClaims::new(gw.clone(), base.clone());
    // (routing id, the secret behind it) — kept rather than re-read from the
    // table, because releasing an id happens exactly when its code is gone.
    let mut claimed: Vec<(String, String)> = Vec::new();
    let changed = gw.hb.codes_changed();
    // The relay forgets every id a dying tunnel owned, and `claimed` would go
    // on saying we hold them. Read as a level rather than taken as an edge:
    // `reconnected` is `notify_waiters`, so a reconnect during a reconcile
    // leaves no permit behind and would simply be missed.
    let mut last_up: Option<u64> = None;
    loop {
        let up = crate::traffic::snapshot()
            .into_iter()
            .find(|p| p.via == ws_url)
            .and_then(|p| p.connected_since);
        // `last_up.is_some()` is the whole guard: the first pass usually runs
        // before the tunnel has finished dialling, so the very next one sees
        // None -> Some and would read the herd's *first* connection as a
        // reconnect — dropping a claim made moments earlier, which then never
        // gets released because nothing remembers holding it.
        if last_up.is_some() && up != last_up {
            claimed.clear();
            route_claims.update(&claimed);
        }
        last_up = up;
        // The table, not a diff of it: three call sites mutate the code set and
        // the wait below is woken by all of them, but reconciling the whole set
        // means a wake that arrives late, early or twice still converges.
        let live: Vec<(String, String)> = gw
            .live_pairing_secrets()
            .into_iter()
            .filter_map(|secret| {
                let k = unhex(&secret)?;
                (k.len() == 32).then(|| (Keys::derive(&k).id(), secret))
            })
            .collect();

        let mut retry = false;
        for (id, secret) in &live {
            if claimed.iter().any(|(c, _)| c == id) {
                continue;
            }
            let Some(k) = unhex(secret).map(|b| Keys::derive(&b)) else {
                continue;
            };
            // The record first: an id that routes to a herd with no record
            // there is an id no client can encapsulate to.
            let published = if crate::relay_directory::records_enabled() {
                gw.record_ready(id)
            } else {
                let blob = match gw.record_for(&k) {
                    Ok((blob, _)) => blob,
                    Err(e) => {
                        warn!(%e, "cannot allocate pairing record sequence");
                        retry = true;
                        continue;
                    }
                };
                put_bytes(&base, &format!("/v1/reg/{id}"), blob).await
            };
            if published && claim(&base, &audience, id, &k, &gw.secret, "PUT").await {
                info!(%id, "pairing code on the relay");
                claimed.push((id.clone(), secret.clone()));
            } else {
                // The tunnel may not be up yet (the relay answers 502 to a
                // claim with nowhere to point), so this is the ordinary case at
                // startup, not an error worth a line.
                retry = true;
            }
        }
        for (id, secret) in std::mem::take(&mut claimed) {
            if live.iter().any(|(l, _)| *l == id) {
                claimed.push((id, secret));
                continue;
            }
            if let Some(k) = unhex(&secret).map(|b| Keys::derive(&b)) {
                claim(&base, &audience, &id, &k, &gw.secret, "DELETE").await;
                info!(%id, "pairing code off the relay");
            }
        }

        route_claims.update(&claimed);

        // Minting, spending and denying a code all happen in this process and
        // all fire `codes_changed`, so the only thing left to wait *for* is the
        // expiry deadline. The idle loop waits without cloning the candidate table.
        let wait = if retry {
            RETRY_EVERY
        } else {
            let next = gw
                .hb
                .next_code_ttl_ms()
                .map_or(IDLE_BACKSTOP, Duration::from_millis);
            // While we believe we hold claims, bound the wait: a relay that
            // forgot them says so only by being asked, and `up` above is the
            // asking. Nothing is claimed when no code is on a pane, which is
            // almost always, so this costs nothing in the common case.
            if claimed.is_empty() {
                next
            } else {
                next.min(RECHECK_WHILE_CLAIMED)
            }
        };
        tokio::select! {
            _ = changed.notified() => {}
            _ = tokio::time::sleep(wait) => {}
        }
    }
}

pub(crate) async fn claim(
    base: &str,
    audience: &str,
    id: &str,
    keys: &Keys,
    bearer: &str,
    method: &str,
) -> bool {
    if crate::relay_admission::check(base, aih_swarm::admission::Role::Relay)
        .await
        .is_err()
    {
        return false;
    }
    let path = format!("/v1/attach/{id}");
    let exp = now() + 60;
    let Ok(proof) = aih_ohttp::attach_request_proof(keys, method, &path, audience, exp) else {
        return false;
    };
    let url = format!("{base}{path}");
    let proof = aih_ohttp::hex(&proof);
    let bearer = bearer.to_string();
    let method = method.to_string();
    tokio::task::spawn_blocking(move || {
        crate::relay_admission::agent()
            .request(&method, &url)
            .set(crate::tunnel::SECRET_HEADER, &bearer)
            .set("x-aih-ohttp-proof", &proof)
            .timeout(Duration::from_secs(5))
            .call()
            .is_ok()
    })
    .await
    .unwrap_or(false)
}

pub(crate) async fn put_bytes(base: &str, path: &str, body: Vec<u8>) -> bool {
    if crate::relay_admission::check(base, aih_swarm::admission::Role::Directory)
        .await
        .is_err()
    {
        return false;
    }
    let url = format!("{base}{path}");
    tokio::task::spawn_blocking(move || {
        match crate::relay_admission::agent()
            .put(&url)
            .set("content-type", "application/octet-stream")
            .timeout(Duration::from_secs(5))
            .send_bytes(&body)
        {
            Ok(_) => true,
            // The relay keeps the record with the higher seq and seq is a
            // one-second clock, so re-publishing inside the same second is
            // refused — while leaving exactly the record we wanted there.
            // Treating that as failure blocks the claim behind it for a second
            // at a time, which is a whole retry cycle for nothing.
            Err(ureq::Error::Status(409, _)) => true,
            Err(_) => false,
        }
    })
    .await
    .unwrap_or(false)
}

// The client half moved to `aih_ohttp::client` so the phone apps can reach
// exactly this code over FFI without dragging llama/candle along. Re-exported
// because tests and examples already import it from here.
#[cfg(test)]
mod tests {
    #[test]
    fn invite_origins_reach_one_route_each() {
        use crate::http_backend::{Candidate, DeviceOrigin as O, DeviceState as S};
        let c = |origin| Candidate {
            secret: String::new(),
            secret_id: String::new(),
            device_id: String::new(),
            origin,
            state: S::Live,
            pair_id: None,
        };
        let post = Method::POST;
        assert!(may_reach(&c(O::Invite), &post, "/api/pair/request", ""));
        assert!(!may_reach(&c(O::Invite), &post, "/api/invite/grant", ""));
        assert!(!may_reach(&c(O::Invite), &Method::GET, "/api/herd", ""));
        assert!(may_reach(
            &c(O::InviteGrant),
            &post,
            "/api/invite/grant",
            ""
        ));
        assert!(!may_reach(
            &c(O::InviteGrant),
            &post,
            "/api/pair/request",
            ""
        ));
        assert!(!may_reach(
            &c(O::InviteGrant),
            &Method::GET,
            "/api/herd",
            ""
        ));
        assert!(!may_reach(
            &c(O::InviteGrant),
            &post,
            "/api/pair/approve",
            ""
        ));
    }

    use super::*;

    #[tokio::test]
    async fn source_io_error_is_not_authenticated_eof() {
        use http_body_util::BodyExt;
        let keys = Keys::derive(&[74; 32]);
        let (sk, pk) = aih_ohttp::gen_kem_keypair();
        let request = client_request(
            &keys,
            &aih_ohttp::key_config(0, &pk),
            "GET",
            "/stream",
            &[],
            &[],
        )
        .unwrap();
        let (_, _, ctx) = aih_ohttp::decapsulate_any(&[&keys], &[(0, &sk)], &request.blob).unwrap();
        let source = futures_util::stream::iter(vec![
            Ok(Bytes::from_static(b"partial")),
            Err(std::io::Error::other("upstream reset")),
        ]);
        let response = Response::new(Body::from_stream(source));
        let mut body = stream_response(ctx, response, None, false).into_body();
        let mut reader = StreamReader::new(&request.ctx);
        let mut failed = false;
        while let Some(frame) = body.frame().await {
            match frame {
                Ok(frame) => {
                    if let Ok(bytes) = frame.into_data() {
                        reader.push(&bytes).unwrap();
                    }
                }
                Err(_) => {
                    failed = true;
                    break;
                }
            }
        }
        assert!(failed);
        assert!(reader.finish().is_err());
    }

    #[tokio::test]
    async fn negotiated_heartbeat_is_an_authenticated_nonfinal_empty_chunk() {
        use http_body_util::BodyExt;
        let keys = Keys::derive(&[73; 32]);
        let (sk, pk) = aih_ohttp::gen_kem_keypair();
        let request = client_request(
            &keys,
            &aih_ohttp::key_config(1, &pk),
            "GET",
            "/stream",
            &[],
            &[],
        )
        .unwrap();
        let (_, _, ctx) = aih_ohttp::decapsulate_any(&[&keys], &[(1, &sk)], &request.blob).unwrap();
        let idle = futures_util::stream::pending::<Result<Bytes, std::io::Error>>();
        let response = Response::builder()
            .status(200)
            .body(Body::from_stream(idle))
            .unwrap();
        let mut body = stream_response(ctx, response, None, true).into_body();
        let mut reader = StreamReader::new(&request.ctx);
        let started = std::time::Instant::now();
        let mut head = false;
        tokio::time::timeout(Duration::from_secs(STREAM_HEARTBEAT_SECS + 2), async {
            while let Some(frame) = body.frame().await {
                if let Ok(data) = frame.unwrap().into_data() {
                    for frame in reader.push(&data).unwrap() {
                        match frame {
                            StreamFrame::Head { status, .. } => {
                                assert_eq!(status, 200);
                                head = true;
                            }
                            StreamFrame::Body(bytes) => {
                                assert!(head && bytes.is_empty());
                                return;
                            }
                        }
                    }
                }
            }
            panic!("heartbeat closed the stream");
        })
        .await
        .unwrap();
        assert!(started.elapsed() >= Duration::from_secs(STREAM_HEARTBEAT_SECS));
        assert!(
            reader.finish().is_err(),
            "heartbeat must not act as authenticated EOF"
        );
    }

    #[tokio::test]
    async fn private_probe_is_replay_checked_bound_to_attachment_and_cannot_dispatch() {
        let gw = Gateway::new(&"01".repeat(32), crate::http_backend::Ctl::default()).unwrap();
        let inner = Router::new().route(
            "/mutation",
            axum::routing::post(|| async {
                panic!("a probe must never dispatch an application request");
                #[allow(unreachable_code)]
                "bad"
            }),
        );
        let request = client_request(
            &gw.probe_keys,
            &gw.key_cfg,
            "GET",
            "/__aih_probe",
            &[("x-aih-relay", "https://forged")],
            b"",
        )
        .unwrap();
        let (context, response) =
            open_and_dispatch(&gw, inner.clone(), &request.blob, "https://actual")
                .await
                .unwrap();
        let opened = client_response(
            &request.ctx,
            &unary_response(&context, response).await.unwrap(),
        )
        .unwrap();
        assert_eq!(opened.status, 200);
        assert_eq!(opened.body, b"https://actual");
        assert!(matches!(
            open_and_dispatch(&gw, inner.clone(), &request.blob, "https://actual").await,
            Err(aih_ohttp::Error::Replay)
        ));
        let mutation =
            client_request(&gw.probe_keys, &gw.key_cfg, "POST", "/mutation", &[], b"").unwrap();
        let (context, response) = open_and_dispatch(&gw, inner, &mutation.blob, "https://actual")
            .await
            .unwrap();
        let opened = client_response(
            &mutation.ctx,
            &unary_response(&context, response).await.unwrap(),
        )
        .unwrap();
        assert_eq!(opened.status, 401);
    }

    /// The one refusal that may be named, and the reason it must be. A replay
    /// answered as 400 is read as a stale gateway record, and the client's
    /// recovery for that is to re-seal with a fresh nonce and post again — which
    /// delivers a second time an action the herd had already taken.
    #[test]
    fn a_replay_is_named_and_nothing_else_is() {
        assert_eq!(
            refusal_status(&aih_ohttp::Error::Replay),
            StatusCode::CONFLICT
        );
        for e in [
            aih_ohttp::Error::Crypto,
            aih_ohttp::Error::Format,
            aih_ohttp::Error::UnknownKeyId,
            aih_ohttp::Error::WrongId,
            aih_ohttp::Error::Expired,
        ] {
            assert_eq!(
                refusal_status(&e),
                StatusCode::BAD_REQUEST,
                "{e} must not be distinguishable: the route would become an oracle"
            );
        }
    }
}
