//! Pushing to a phone whose app is closed — `docs/push-server.md`.
//!
//! The herd posts to `push.aiherd.dev` itself, so the relay never sees a device
//! token. All it lends is a voucher proving the caller holds a live tunnel,
//! **fetched only when there is something to send**: a herd with no paired
//! phone, or one whose phones are all in the foreground, never asks for one and
//! the relay never learns it had a question.

use std::collections::{HashMap, VecDeque};
use std::time::Duration;

use tracing::{info, warn};

use crate::http_backend::{Ctl, PushTarget};

/// Whether this herd pushes to phones at all — one switch for the operator,
/// beside the per-device answers the phones send themselves. Its own file
/// rather than a field on the http config, which is `#[typeshare]`d: one
/// boolean is not worth moving WIRE_CONTRACT and making every installed app
/// refuse a herd it can talk to.
fn settings_path() -> std::path::PathBuf {
    crate::http_backend::config_path().with_file_name("push.json")
}

/// Default on: a phone that took the trouble to pair and register an address
/// asked for this. The file only exists once someone says otherwise.
fn push_allowed(swarm: Option<&aih_swarm::bootstrap::Swarm>) -> bool {
    swarm.is_none_or(|s| !s.pinned() || s.genesis.push == Some(aih_swarm::bootstrap::Push::Aiherd))
}

pub fn phones_enabled() -> bool {
    match aih_swarm::selected() {
        Ok(swarm) if push_allowed(swarm) => {}
        _ => return false,
    }
    std::fs::read_to_string(settings_path())
        .ok()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        .and_then(|v| v.get("phones")?.as_bool())
        .unwrap_or(true)
}

pub fn set_phones_enabled(on: bool) {
    let path = settings_path();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = std::fs::write(&path, format!("{{\"phones\":{on}}}\n"));
    info!(phones = on, "push to phones");
}

/// Where the shipped app's push credentials live. Overridable for a test rig.
fn push_url() -> String {
    std::env::var("AIH_PUSH_URL").unwrap_or_else(|_| "https://push.aiherd.dev".into())
}

/// Which flip this is. It picks the emoji, the fallback line, and how loud the
/// push box makes it — a question is something waiting on you, a finish is
/// news, exactly as the mac app treats them.
#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    Question,
    Done,
    Inbox,
}

impl Kind {
    fn wire(self) -> &'static str {
        match self {
            Kind::Question => "question",
            Kind::Done => "done",
            Kind::Inbox => "inbox",
        }
    }

    /// The banner. The phones draw nothing of their own any more, so this is
    /// the whole notification and it says what their local one used to: the
    /// herd's name beside the pane, because a phone watches several. (The mac
    /// posts its own, and needs no name — it watches one.)
    fn banner(self, name: &str, tty: &str) -> String {
        let mark = match self {
            Kind::Question => "❓",
            Kind::Done => "✅",
            Kind::Inbox => "📥",
        };
        if name.is_empty() {
            format!("{mark} {}", short(tty))
        } else {
            format!("{mark} {name} · {}", short(tty))
        }
    }

    /// What the mac falls back to when nothing was extracted.
    pub fn fallback(self) -> &'static str {
        match self {
            Kind::Question => "waiting for input",
            Kind::Done => "no changes for a while",
            Kind::Inbox => "shared something",
        }
    }
}

const INBOX_LABEL_MAX: usize = 60;

fn inbox_label(s: &str) -> String {
    let clean: String = s
        .chars()
        .filter(|c| !c.is_control() && !crate::inbox::invisible_mark(*c))
        .collect();
    let clean = clean.trim();
    if clean.chars().count() > INBOX_LABEL_MAX {
        clean.chars().take(INBOX_LABEL_MAX - 1).collect::<String>() + "…"
    } else {
        clean.to_string()
    }
}

/// `<sender>: <filename or "text">`. The shared content never appears; both
/// names are sender-controlled, so control characters go and length is capped.
pub fn inbox_body(sender_name: &str, filename: Option<&str>) -> String {
    let who = Some(inbox_label(sender_name)).filter(|s| !s.is_empty());
    let what = filename
        .map(inbox_label)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "text".into());
    match who {
        Some(who) => format!("{who}: {what}"),
        None => format!("Shared {what}"),
    }
}

/// The most the box will take in a body. Two or three sentences of detail fit
/// easily; the cap is there so a summarizer having a bad day cannot push a
/// payload past a provider's 4 KB.
const BODY_MAX: usize = 1000;

/// The line under the title, and the paragraph under *that* when the summarizer
/// has one.
///
/// The first line is what the mac shows: the extracted question, else the
/// pane's topic, else the kind's own fallback. The detail is the 2–4 sentence
/// description the hover UIs use, and a phone is exactly where it earns its
/// keep — a lock screen is the one place the herd cannot be asked a follow-up
/// question. Separated by a blank line, so a provider that shows one line shows
/// the useful one.
pub fn body_for(kind: Kind, summary: Option<&str>, topic: &str, detail: &str) -> String {
    let head = summary
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(Some(topic.trim()).filter(|t| !t.is_empty()))
        .unwrap_or(kind.fallback());
    let detail = detail.trim();
    let mut out = head.to_string();
    // Not when it merely repeats the line above it, which a short session's
    // detail and topic often do.
    if !detail.is_empty() && detail != head {
        out.push_str("\n\n");
        out.push_str(detail);
    }
    if out.chars().count() > BODY_MAX {
        out = out.chars().take(BODY_MAX - 1).collect::<String>() + "…";
    }
    out
}

/// `/dev/ttys003` as `ttys003`, which is how every client names a pane.
fn short(tty: &str) -> &str {
    tty.rsplit('/').next().unwrap_or(tty)
}

/// A device that made a request this recently is looking at the app, which
/// posts its own banner. The tunnel only exists while the app is foreground, so
/// a fresh `last_seen` *is* presence.
/// One buzz per device per minute, so a pane flipping 0→1→0→1 does not.
const FLOOR_MS: u64 = 60_000;
/// How long a flip outlives a tunnel that is down: flaps last seconds, and a
/// banner later than this is about a pane that has likely moved on.
const TUNNEL_WAIT: Duration = Duration::from_secs(30);

async fn wait_for<T>(
    deadline: tokio::time::Instant,
    mut get: impl FnMut() -> Option<T>,
) -> Option<T> {
    loop {
        if let Some(v) = get() {
            return Some(v);
        }
        if tokio::time::Instant::now() >= deadline {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// A voucher with less than this left is not worth spending a round trip on.
const SLACK: u64 = 30;

/// Seconds, for the voucher's own expiry, which is what the relay speaks.
fn now() -> u64 {
    now_ms() / 1000
}

/// Milliseconds, because that is the unit `Device::last_seen` is in — mixing
/// the two silently made every device look foreground forever.
fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default()
}

#[derive(Default)]
pub struct Notifier {
    /// When each device was last buzzed, per pane and per kind — a question on
    /// one pane must not silence a finish on another, and the mac has no floor
    /// at all. What the floor is still for is the same pane flapping
    /// 0→1→0→1, which this covers exactly.
    last: HashMap<String, u64>,
    /// The voucher and its expiry. Fetched on the first send that needs one and
    /// then reused until it runs out.
    voucher: Option<(String, u64)>,
}

#[derive(Default)]
pub struct CleanupQueue {
    retired: VecDeque<(tokio::time::Instant, crate::notification::Occurrence)>,
    attempted: HashMap<String, String>,
    cursor: Option<String>,
    last_attempt: Option<tokio::time::Instant>,
}

impl CleanupQueue {
    pub fn retire(&mut self, alert: crate::notification::Occurrence) {
        self.retired
            .retain(|(at, _)| at.elapsed() < Duration::from_secs(7200));
        if self
            .retired
            .iter()
            .any(|(_, item)| item.occurrence_id == alert.occurrence_id)
        {
            return;
        }
        if self.retired.len() == 1024 {
            self.retired.pop_front();
        }
        self.retired.push_back((tokio::time::Instant::now(), alert));
    }

    fn next(&mut self, herd: &str, mut targets: Vec<PushTarget>) -> Option<(PushTarget, String)> {
        self.retired
            .retain(|(at, item)| at.elapsed() < Duration::from_secs(7200) && item.scope == herd);
        self.attempted
            .retain(|device, _| targets.iter().any(|target| &target.device_id == device));
        if self
            .last_attempt
            .is_some_and(|at| at.elapsed() < Duration::from_secs(100))
        {
            return None;
        }
        let (_, latest) = self.retired.back()?;
        targets.sort_unstable_by(|a, b| a.device_id.cmp(&b.device_id));
        let start =
            targets.partition_point(|t| self.cursor.as_ref().is_some_and(|c| &t.device_id <= c));
        let (index, _) = targets
            .iter()
            .enumerate()
            .skip(start)
            .chain(targets.iter().enumerate().take(start))
            .find(|(_, t)| self.attempted.get(&t.device_id) != Some(&latest.occurrence_id))?;
        let target = targets.swap_remove(index);
        let mut body = serde_json::json!({
            "type": "cleanup", "platform": target.platform, "token": target.token, "env": target.env,
            "herd": herd, "ids": [],
        });
        for (_, occurrence) in self.retired.iter().rev() {
            body["ids"]
                .as_array_mut()?
                .push(occurrence.occurrence_id.clone().into());
            if body.to_string().len() > PUSH_BODY_LIMIT {
                body["ids"].as_array_mut()?.pop();
                break;
            }
        }
        if body["ids"].as_array()?.is_empty() {
            return None;
        }
        self.last_attempt = Some(tokio::time::Instant::now());
        self.cursor = Some(target.device_id.clone());
        self.attempted
            .insert(target.device_id.clone(), latest.occurrence_id.clone());
        Some((target, body.to_string()))
    }
}

impl Notifier {
    pub async fn cleanup(&mut self, hb: &Ctl, queue: &mut CleanupQueue) {
        if aih_swarm::private() || !phones_enabled() {
            return;
        }
        let Some((relay, bearer)) = crate::tunnel::relay_now() else {
            return;
        };
        let Some(herd) = hb.canonical_id() else {
            return;
        };
        let Some((target, body)) = queue.next(&herd, hb.push_targets()) else {
            return;
        };
        match self
            .send_payload(&relay, &bearer, &body, false, false)
            .await
        {
            Ok(Some(_)) => {
                hb.clear_push_if_current(&target);
            }
            Ok(None) => {}
            Err(e) => warn!(device = %target.device_id, %e, "notification cleanup push failed"),
        }
    }

    /// A question appeared. `badge` is what the phone should show — the number
    /// of panes waiting, which the herd already has.
    /// `body` is the line under the title, and it is the mac's line for the
    /// same flip: the extracted question, else the pane's topic, else the
    /// kind's own fallback (`QuestionStatusJson.ask` in the mac app). Which
    /// means the question text now leaves this machine — deliberately, so the
    /// phone says as much as the Mac beside it.
    pub async fn flip(
        &mut self,
        hb: &Ctl,
        badge: u32,
        alert: &crate::notification::Occurrence,
        body: &str,
        asked: tokio::time::Instant,
    ) {
        if !phones_enabled() {
            return;
        }
        let kind = match alert.kind {
            crate::notification::AlertKind::Question => Kind::Question,
            crate::notification::AlertKind::Done => Kind::Done,
        };
        let due = due(hb.push_targets(), &self.last, now_ms(), kind, &alert.tty);
        self.deliver(hb, kind, badge, &alert.tty, body, asked, due, Some(alert))
            .await;
    }

    pub async fn inbox(
        &mut self,
        hb: &Ctl,
        sender: Option<&str>,
        body: &str,
        asked: tokio::time::Instant,
    ) {
        if !phones_enabled() {
            return;
        }
        let due = due_inbox(hb.push_targets(), &self.last, now_ms(), sender);
        self.deliver(hb, Kind::Inbox, 0, INBOX_TTY, body, asked, due, None)
            .await;
    }

    #[allow(clippy::too_many_arguments)]
    async fn deliver(
        &mut self,
        hb: &Ctl,
        kind: Kind,
        badge: u32,
        tty: &str,
        body: &str,
        asked: tokio::time::Instant,
        due: Vec<PushTarget>,
        alert: Option<&crate::notification::Occurrence>,
    ) {
        if due.is_empty() {
            return;
        }
        let now = now_ms();
        // Only now: a herd nobody paired a phone to never asks the relay for
        // anything, and a voucher no send needed is a voucher never minted.
        let Some((relay, bearer)) = wait_for(asked + TUNNEL_WAIT, crate::tunnel::relay_now).await
        else {
            warn!(
                kind = kind.wire(),
                tty = short(tty),
                "push dropped: no relay tunnel"
            );
            return;
        };
        // Per pane, not per herd: the title names the pane now, so two panes
        // waiting are two banners — the same thing the mac does by keying its
        // notification on the tty.
        // What a tap has to land on. `herd` is the canonical routing id, which
        // is what both apps key a saved herd on (`/api/herd`'s `id`), so the
        // banner opens the pane rather than just the app.
        let Some(herd) = hb.canonical_id() else {
            return;
        };
        let collapse = match alert {
            Some(alert)
                if alert.scope == herd
                    && crate::notification::matches_id(
                        &alert.occurrence_id,
                        &herd,
                        tty,
                        alert.kind,
                    ) =>
            {
                alert.occurrence_id.as_str()
            }
            None if kind == Kind::Inbox => "",
            _ => return,
        };
        if let Some(alert) = alert {
            let Some(socket) = crate::web::sidecar_socket() else {
                return;
            };
            if !matches!(
                tokio::time::timeout(
                    Duration::from_millis(300),
                    crate::client::post_json_value::<bool>(
                        &crate::client::Target::Unix(socket),
                        "/api/internal/notification-current",
                        &serde_json::json!(alert),
                    ),
                )
                .await,
                Ok(Ok(true))
            ) {
                return;
            }
        }
        let title = kind.banner(&crate::hostinfo::local_host(), tty);
        // The line the phones' own banners carried under the name: who runs
        // this herd, on what. iOS shows it as the subtitle; Android's tray has
        // nowhere to put it and ignores it.
        let subtitle = host_line();
        let banner = Banner {
            kind,
            badge,
            title: &title,
            subtitle: &subtitle,
            body,
            collapse,
            tty,
            herd: &herd,
        };
        for t in due {
            match self.send(&relay, &bearer, &t, &banner).await {
                Ok(None) => {
                    info!(device = %t.device_id, platform = %t.platform, kind = kind.wire(), tty = short(tty), "push sent");
                    self.last.insert(floor_key(&t.device_id, kind, tty), now);
                }
                // The one verdict that is not a failure to retry: the address is
                // dead and the row goes with it.
                Ok(Some(reason)) => {
                    info!(device = %t.device_id, %reason, "push address is gone; dropping it");
                    hb.clear_push_if_current(&t);
                }
                Err(e) => warn!(device = %t.device_id, %e, "push failed"),
            }
        }
    }

    /// `Ok(None)` delivered, `Ok(Some(reason))` the token is dead, `Err` for
    /// everything else — which is dropped, because the next flip re-triggers
    /// within seconds and an hour-late "check the herd" is a lie.
    async fn send(
        &mut self,
        relay: &str,
        bearer: &str,
        t: &PushTarget,
        b: &Banner<'_>,
    ) -> Result<Option<String>, String> {
        let private = aih_swarm::private();
        let body = b
            .payload(t, private)
            .ok_or_else(|| "push alert exceeds request size".to_owned())?;
        self.send_payload(relay, bearer, &body, private, true).await
    }

    async fn send_payload(
        &mut self,
        relay: &str,
        bearer: &str,
        body: &str,
        private: bool,
        retry_voucher: bool,
    ) -> Result<Option<String>, String> {
        let mut voucher = self.voucher(relay, bearer).await?;
        let mut answer = post(&voucher, body, private).await;
        if answer == Err(Unauthorized) {
            // Spent or expired between the fetch and the send. One refetch, one
            // retry: a second failure is the push box refusing us, not a race.
            self.voucher = None;
            if retry_voucher {
                voucher = self.voucher(relay, bearer).await?;
                answer = post(&voucher, body, private).await;
            }
        }
        match answer {
            Ok(v) => Ok(v),
            Err(Unauthorized) => Err("push refused the voucher".into()),
            Err(Failed(e)) => Err(e),
        }
    }

    async fn voucher(&mut self, relay: &str, bearer: &str) -> Result<String, String> {
        if let Some((v, exp)) = &self.voucher {
            if *exp > now() + SLACK {
                return Ok(v.clone());
            }
        }
        let got = if let Some(swarm) = aih_swarm::selected()?.filter(|s| s.pinned()) {
            use http_body_util::BodyExt;
            tokio::time::timeout(Duration::from_secs(10), async {
                let exchange = crate::client::private_exchange_with_bearer(
                    swarm,
                    relay,
                    "GET",
                    "/v1/push/voucher",
                    vec![],
                    Default::default(),
                    Some(bearer),
                )
                .await
                .map_err(|e| e.to_string())?;
                if !exchange.response.status().is_success() {
                    return Err(format!("voucher HTTP {}", exchange.response.status()));
                }
                let bytes = http_body_util::Limited::new(exchange.response.into_body(), 4096)
                    .collect()
                    .await
                    .map_err(|e| e.to_string())?
                    .to_bytes();
                serde_json::from_slice(&bytes).map_err(|e| format!("voucher body: {e}"))
            })
            .await
            .map_err(|_| "voucher fetch timed out".to_string())??
        } else {
            let url = format!("{relay}/v1/push/voucher");
            crate::relay_admission::check(relay, aih_swarm::admission::Role::Relay).await?;
            let bearer = bearer.to_string();
            tokio::task::spawn_blocking(move || {
                crate::relay_admission::agent()
                    .get(&url)
                    .set(crate::tunnel::SECRET_HEADER, &bearer)
                    .timeout(Duration::from_secs(5))
                    .call()
                    .map_err(|e| format!("voucher: {e}"))?
                    .into_string()
                    .map_err(|e| format!("voucher body: {e}"))
                    .and_then(|b| {
                        serde_json::from_str::<serde_json::Value>(&b)
                            .map_err(|e| format!("voucher body: {e}"))
                    })
            })
            .await
            .map_err(|e| e.to_string())??
        };
        let v = got
            .get("voucher")
            .and_then(|v| v.as_str())
            .ok_or("voucher answer has no voucher")?
            .to_string();
        let exp = got
            .get("exp")
            .and_then(|v| v.as_u64())
            .unwrap_or(now() + 60);
        // The one thing the relay learns from a push, so it is worth being able
        // to see how rarely it happens.
        info!(
            valid_for_s = exp.saturating_sub(now()),
            "push voucher from the relay"
        );
        self.voucher = Some((v.clone(), exp));
        Ok(v)
    }
}

/// The devices worth waking: not the one whose app is open, not one this
/// process buzzed inside the last minute, and for a finish, not one that said
/// it does not want those. Both clocks are milliseconds.
fn due(
    targets: Vec<PushTarget>,
    last: &HashMap<String, u64>,
    now: u64,
    kind: Kind,
    tty: &str,
) -> Vec<PushTarget> {
    targets
        .into_iter()
        // A tray banner is past refusing by the time app code could look, so
        // the device's own Settings answers have to be honoured here: whether
        // it wants finishes at all, and whether this kind is set to `off`.
        .filter(|t| kind == Kind::Question || t.done)
        .filter(|t| t.level(kind) != "off")
        .filter(|t| {
            last.get(&floor_key(&t.device_id, kind, tty))
                .is_none_or(|at| now.saturating_sub(*at) >= FLOOR_MS)
        })
        .collect()
}

const INBOX_TTY: &str = "inbox";

fn due_inbox(
    targets: Vec<PushTarget>,
    last: &HashMap<String, u64>,
    now: u64,
    sender: Option<&str>,
) -> Vec<PushTarget> {
    targets
        .into_iter()
        .filter(|t| Some(t.device_id.as_str()) != sender)
        .filter(|t| !t.inbox_level.is_empty() && t.inbox_level != "off")
        .filter(|t| {
            last.get(&floor_key(&t.device_id, Kind::Inbox, INBOX_TTY))
                .is_none_or(|at| now.saturating_sub(*at) >= FLOOR_MS)
        })
        .collect()
}

fn floor_key(device: &str, kind: Kind, tty: &str) -> String {
    format!("{device}|{}|{}", kind.wire(), short(tty))
}

/// The herd in one line — user, OS, model — the same three fields the phones
/// joined for the subtitle of their own banners.
fn host_line() -> String {
    let s = crate::hostinfo::system();
    [s.user, s.os, s.model]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" · ")
}

/// One banner, as the push box takes it. A struct because the fields were that
/// many parameters, and the order of five `&str`s is not something to get right
/// twice.
struct Banner<'a> {
    kind: Kind,
    badge: u32,
    title: &'a str,
    subtitle: &'a str,
    body: &'a str,
    collapse: &'a str,
    tty: &'a str,
    herd: &'a str,
}

impl Banner<'_> {
    fn payload(&self, t: &PushTarget, private: bool) -> Option<String> {
        let mut data = serde_json::json!({
            "platform": t.platform, "token": t.token, "env": t.env,
            "herd": self.herd, "level": t.level(self.kind),
        });
        if private {
            data["type"] = "herd-alert".into();
            data["kind"] = self.kind.wire().into();
            data["badge"] = self.badge.into();
        } else {
            if self.kind == Kind::Inbox {
                data["type"] = "inbox-alert".into();
            } else {
                data["type"] = "pane-alert".into();
                data["kind"] = self.kind.wire().into();
                data["badge"] = self.badge.into();
                data["tty"] = short(self.tty).into();
                data["collapse"] = self.collapse.into();
            }
            data["title"] = self.title.into();
            data["subtitle"] = self.subtitle.into();
        }
        fit_alert(data, if private { "" } else { self.body })
    }
}

const PUSH_BODY_LIMIT: usize = 1024;

fn fit_alert(mut data: serde_json::Value, body: &str) -> Option<String> {
    let formatted = data.as_object_mut()?;
    for field in ["title", "subtitle"] {
        if let Some(text) = formatted.get_mut(field) {
            let limit = text.as_str()?.char_indices().nth(100).map(|(i, _)| i);
            if let Some(limit) = limit {
                *text = text.as_str()?[..limit].into();
            }
        }
    }
    let mut envelope = data.to_string();
    if envelope.len() > PUSH_BODY_LIMIT {
        data.as_object_mut()?.remove("subtitle");
        envelope = data.to_string();
    }
    if envelope.len() > PUSH_BODY_LIMIT && data.get("title").is_some() {
        data["title"] = "Check the herd".into();
        envelope = data.to_string();
    }
    if envelope.len() > PUSH_BODY_LIMIT {
        return None;
    }
    if body.is_empty() {
        return Some(envelope);
    }
    data["body"] = body.into();
    let full = data.to_string();
    if full.len() <= PUSH_BODY_LIMIT {
        return Some(full);
    }
    let boundaries: Vec<_> = body.char_indices().map(|(i, _)| i).collect();
    let last = boundaries.partition_point(|&index| {
        data["body"] = format!("{}…", &body[..index]).into();
        data.to_string().len() <= PUSH_BODY_LIMIT
    });
    if last == 0 {
        return Some(envelope);
    }
    data["body"] = format!("{}…", &body[..boundaries[last - 1]]).into();
    Some(data.to_string())
}

#[derive(PartialEq)]
enum SendErr {
    Unauthorized,
    Failed(String),
}
use SendErr::{Failed, Unauthorized};

/// The provider's verdict, as the push box passed it back: `Some(reason)` for
/// the two statuses that mean the address is dead and must not be retried.
async fn post(voucher: &str, body: &str, private: bool) -> Result<Option<String>, SendErr> {
    let url = if private {
        "https://push.aiherd.dev/v1/push".to_owned()
    } else {
        format!("{}/v1/push", push_url())
    };
    let voucher = voucher.to_string();
    let body = body.to_owned();
    let answer = tokio::task::spawn_blocking(move || {
        let agent = if private {
            ureq::AgentBuilder::new()
                .tls_config(crate::client::tls_config())
                .redirects(0)
                .build()
        } else {
            crate::client::agent()
        };
        agent
            .post(&url)
            .set(crate::push::VOUCHER_HEADER, &voucher)
            .set("content-type", "application/json")
            .timeout(Duration::from_secs(10))
            .send_string(&body)
    })
    .await
    .map_err(|e| Failed(e.to_string()))?;
    let answer = match answer {
        Ok(a) => a,
        Err(ureq::Error::Status(401, _)) => return Err(Unauthorized),
        Err(ureq::Error::Status(400, r)) => {
            let why = r.into_string().unwrap_or_default();
            return refused(why);
        }
        Err(e) => return Err(Failed(format!("push: {e}"))),
    };
    let v: serde_json::Value = answer
        .into_string()
        .map_err(|e| Failed(format!("push body: {e}")))
        .and_then(|b| serde_json::from_str(&b).map_err(|e| Failed(format!("push body: {e}"))))?;
    Ok(dead_address(&v))
}

/// The push box's 400 names the field it refused. A token it refuses never
/// becomes valid, so that address is as dead as an APNs 410.
fn refused(why: String) -> Result<Option<String>, SendErr> {
    if why.starts_with("token:") {
        Ok(Some(why))
    } else {
        Err(Failed(format!("push refused: {why}")))
    }
}

/// Must match `VOUCHER_HEADER` in the proxy crate.
pub const VOUCHER_HEADER: &str = "x-aih-push-voucher";

/// `410 Unregistered` from APNs, `404 UNREGISTERED` from FCM. Everything else —
/// a 429, a 503, a bad payload — leaves the row alone.
fn dead_address(answer: &serde_json::Value) -> Option<String> {
    if answer.get("ok").and_then(|v| v.as_bool()) != Some(false) {
        return None;
    }
    let status = answer.get("status").and_then(|v| v.as_u64())?;
    let reason = answer
        .get("reason")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    matches!(status, 410 | 404).then(|| {
        if reason.is_empty() {
            status.to_string()
        } else {
            reason.to_string()
        }
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_pinned_swarm_pushes_only_when_its_genesis_says_so() {
        let swarm = |push: Option<&str>| {
            let mut doc = serde_json::json!({
                "version": 3, "name": "push-test", "local_only": true,
                "bootstrap": ["http://127.0.0.1:17871"], "auth": "tailnet",
                "relay_keys": ["3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29"]
            });
            if let Some(push) = push {
                doc["push"] = push.into();
            }
            aih_swarm::bootstrap::Swarm::from_bytes(&serde_json::to_vec(&doc).unwrap()).unwrap()
        };
        assert!(push_allowed(None));
        assert!(!push_allowed(Some(&swarm(None))));
        assert!(!push_allowed(Some(&swarm(Some("off")))));
        assert!(push_allowed(Some(&swarm(Some("aiherd")))));
    }
    use super::*;

    fn cleanup_alert(herd: &str, index: usize) -> crate::notification::Occurrence {
        crate::notification::Occurrence {
            scope: herd.into(),
            occurrence_id: format!("n1:PrG9Q5lH63YpmOVm:UveKYt2mOOqbM_15:{index:022}"),
            tty: "/dev/ttys004".into(),
            kind: crate::notification::AlertKind::Question,
        }
    }

    fn cleanup_targets(count: usize) -> Vec<PushTarget> {
        (0..count)
            .map(|index| PushTarget {
                device_id: index.to_string(),
                platform: "android".into(),
                env: String::new(),
                token: "t".repeat(160),
                done: true,
                question_level: "alert".into(),
                done_level: "quiet".into(),
                inbox_level: String::new(),
                last_seen: 0,
            })
            .collect()
    }

    #[tokio::test(start_paused = true)]
    async fn cleanup_paces_attempts_across_more_than_one_voucher_and_rotates_devices() {
        const HERD: &str = "0123456789abcdef0123456789abcdef";
        let mut queue = CleanupQueue::default();
        for index in 0..30 {
            queue.retire(cleanup_alert(HERD, index));
        }

        for index in 0..8 {
            let (device, wire) = queue.next(HERD, cleanup_targets(8)).unwrap();
            assert_eq!(device.device_id, index.to_string());
            let body: serde_json::Value = serde_json::from_str(&wire).unwrap();
            let ids = body["ids"].as_array().unwrap();
            assert!(wire.len() <= PUSH_BODY_LIMIT);
            assert!(ids.len() < 30);
            assert_eq!(ids[0], cleanup_alert(HERD, 29).occurrence_id);
            tokio::time::advance(Duration::from_secs(99)).await;
            assert!(queue.next(HERD, cleanup_targets(8)).is_none());
            tokio::time::advance(Duration::from_secs(1)).await;
        }
        assert!(queue.next(HERD, cleanup_targets(8)).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn cleanup_carries_forward_to_the_other_device_and_expires() {
        const HERD: &str = "0123456789abcdef0123456789abcdef";
        let mut queue = CleanupQueue::default();

        queue.retire(cleanup_alert(HERD, 1));
        assert_eq!(
            queue.next(HERD, cleanup_targets(2)).unwrap().0.device_id,
            "0"
        );
        queue.retire(cleanup_alert(HERD, 2));
        tokio::time::advance(Duration::from_secs(100)).await;
        let (device, body) = queue.next(HERD, cleanup_targets(2)).unwrap();
        assert_eq!(device.device_id, "1");
        assert!(body.contains(&cleanup_alert(HERD, 1).occurrence_id));
        assert!(body.contains(&cleanup_alert(HERD, 2).occurrence_id));
        tokio::time::advance(Duration::from_secs(7200)).await;
        assert!(queue.next(HERD, cleanup_targets(2)).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn cleanup_skips_an_unpaired_device_without_spending_a_turn() {
        const HERD: &str = "0123456789abcdef0123456789abcdef";
        let mut queue = CleanupQueue::default();
        queue.retire(cleanup_alert(HERD, 1));
        assert_eq!(
            queue.next(HERD, cleanup_targets(3)).unwrap().0.device_id,
            "0"
        );
        tokio::time::advance(Duration::from_secs(100)).await;
        let mut remaining = cleanup_targets(3);
        remaining.retain(|device| device.device_id != "1");
        assert_eq!(queue.next(HERD, remaining).unwrap().0.device_id, "2");
        assert!(queue.next(HERD, cleanup_targets(3)).is_none());
    }

    #[test]
    fn private_payload_contains_only_delivery_metadata() {
        let t = PushTarget {
            device_id: "d".into(),
            platform: "android".into(),
            env: "".into(),
            token: "phone".into(),
            done: true,
            question_level: "alert".into(),
            done_level: "quiet".into(),
            inbox_level: String::new(),
            last_seen: 0,
        };
        let banner = Banner {
            kind: Kind::Question,
            badge: 2,
            title: "host secret",
            subtitle: "user@example",
            body: "private question",
            tty: "/dev/ttys001",
            herd: "abc",
            collapse: "abc-ttys001",
        };
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&banner.payload(&t, true).unwrap()).unwrap(),
            serde_json::json!({
                "type":"herd-alert",
                "platform":"android","token":"phone","env":"","kind":"question","badge":2,
                "herd":"abc","level":"alert"
            })
        );
        let public: serde_json::Value =
            serde_json::from_str(&banner.payload(&t, false).unwrap()).unwrap();
        assert_eq!(public["type"], "pane-alert");
        assert_eq!(public["body"], "private question");
        assert_eq!(public["tty"], "ttys001");
        assert_eq!(public["collapse"], "abc-ttys001");
    }

    #[test]
    fn only_a_dead_address_costs_the_row() {
        let v = |j: &str| serde_json::from_str::<serde_json::Value>(j).unwrap();
        assert_eq!(dead_address(&v(r#"{"ok":true}"#)), None);
        assert_eq!(
            dead_address(&v(r#"{"ok":false,"status":410,"reason":"Unregistered"}"#)),
            Some("Unregistered".into())
        );
        assert_eq!(
            dead_address(&v(r#"{"ok":false,"status":404,"reason":"UNREGISTERED"}"#)),
            Some("UNREGISTERED".into())
        );
        // A phone that is merely rate-limited or a provider that is merely down
        // keeps its address.
        assert_eq!(dead_address(&v(r#"{"ok":false,"status":429}"#)), None);
        assert_eq!(dead_address(&v(r#"{"ok":false,"status":503}"#)), None);
        assert_eq!(dead_address(&v(r#"{"ok":false}"#)), None);
    }

    #[test]
    fn a_token_the_push_box_refuses_costs_the_row() {
        let why = "token: an APNs device token is an even number of hex digits, 64 to 400";
        assert!(refused(why.into()) == Ok(Some(why.into())));
        // Our own payload being wrong is no reason to forget the phone.
        assert!(
            refused("title: 100 characters at most".into())
                == Err(Failed("push refused: title: 100 characters at most".into()))
        );
    }

    /// The filter that decides which devices a flip is worth sending to. Not
    /// presence any more: the apps post no banners of their own, so a push
    /// withheld is a notification nobody gets — whether it is *shown* while the
    /// app is open is the phone's own `notifyInApp`. What is left here is the
    /// floor, per pane and per kind, and the finishes a device asked not to
    /// have.
    #[test]
    fn a_flip_is_sent_once_per_pane_per_minute() {
        let now = 1_788_420_607_048;
        let target = |id: &str, last_seen: u64| PushTarget {
            device_id: id.into(),
            token: "fid".into(),
            platform: "android".into(),
            env: String::new(),
            done: true,
            question_level: "alert".into(),
            done_level: "quiet".into(),
            inbox_level: "alert".into(),
            last_seen,
        };
        let ids =
            |v: Vec<PushTarget>| -> Vec<String> { v.into_iter().map(|t| t.device_id).collect() };

        let all = || vec![target("a", now - 3_000), target("b", now - 600_000)];
        let q = Kind::Question;
        let pane = "/dev/ttys003";
        assert_eq!(ids(due(all(), &HashMap::new(), now, q, pane)), ["a", "b"]);

        // Buzzed ten seconds ago for this pane and this kind: inside the floor.
        let mut last = HashMap::from([(floor_key("a", q, pane), now - 10_000)]);
        assert_eq!(ids(due(all(), &last, now, q, pane)), ["b"]);
        // Another pane, and the finish of this one, are different news.
        assert_eq!(ids(due(all(), &last, now, q, "ttys009")), ["a", "b"]);
        assert_eq!(ids(due(all(), &last, now, Kind::Done, pane)), ["a", "b"]);
        last.insert(floor_key("a", q, pane), now - 70_000);
        assert_eq!(ids(due(all(), &last, now, q, pane)), ["a", "b"]);

        // A kind set to `off` is not sent at all — which is what replaced the
        // old three-answer picker on every client.
        let mut silent = target("off", now - 20_000);
        silent.done_level = "off".into();
        assert!(due(vec![silent], &HashMap::new(), now, Kind::Done, pane).is_empty());
        let mut silent = target("off", now - 20_000);
        silent.question_level = "off".into();
        assert!(due(vec![silent], &HashMap::new(), now, q, pane).is_empty());

        // A device that turned finishes off still gets the questions.
        let quiet = |id: &str| {
            let mut t = target(id, now - 20_000);
            t.done = false;
            t
        };
        assert_eq!(
            ids(due(vec![quiet("no-dones")], &HashMap::new(), now, q, pane)),
            ["no-dones"]
        );
        assert!(due(
            vec![quiet("no-dones")],
            &HashMap::new(),
            now,
            Kind::Done,
            pane
        )
        .is_empty());
    }

    fn inbox_targets() -> Vec<PushTarget> {
        let t = |id: &str, level: &str| PushTarget {
            device_id: id.into(),
            token: "fid".into(),
            platform: "android".into(),
            env: String::new(),
            done: true,
            question_level: "alert".into(),
            done_level: "quiet".into(),
            inbox_level: level.into(),
            last_seen: 0,
        };
        vec![
            t("a", "alert"),
            t("b", "alert"),
            t("old", ""),
            t("muted", "off"),
        ]
    }

    #[test]
    fn inbox_push_skips_the_sender_and_apps_that_cannot_route_it() {
        let now = 1_000_000;
        let ids =
            |v: Vec<PushTarget>| -> Vec<String> { v.into_iter().map(|t| t.device_id).collect() };
        let none = HashMap::new();
        assert_eq!(
            ids(due_inbox(inbox_targets(), &none, now, Some("a"))),
            ["b"]
        );
        assert_eq!(
            ids(due_inbox(inbox_targets(), &none, now, None)),
            ["a", "b"]
        );
        let last = HashMap::from([(floor_key("b", Kind::Inbox, INBOX_TTY), now - 1_000)]);
        assert_eq!(
            ids(due_inbox(inbox_targets(), &last, now, Some("a"))),
            Vec::<String>::new()
        );
    }

    #[test]
    fn inbox_body_never_carries_content_and_sanitizes_names() {
        assert_eq!(inbox_body("Pixel", None), "Pixel: text");
        assert_eq!(inbox_body("Pixel", Some("a.pdf")), "Pixel: a.pdf");
        assert_eq!(
            inbox_body("Pi\nxel", Some("x\u{7}\u{1b}[31m.pdf")),
            "Pixel: x[31m.pdf"
        );
        let long = inbox_body("Pixel", Some(&"n".repeat(300)));
        assert_eq!(long.chars().count(), "Pixel: ".len() + INBOX_LABEL_MAX);
        assert!(long.ends_with('…'));
        assert_eq!(inbox_body("\n", Some("\t")), "Shared text");
        assert_eq!(
            inbox_body("Pi\u{200B}xel", Some("invoice\u{202E}fdp.exe\u{FEFF}")),
            "Pixel: invoicefdp.exe"
        );
    }

    #[test]
    fn inbox_payload_names_the_inbox_as_the_tap_target() {
        let t = inbox_targets().remove(0);
        let banner = Banner {
            kind: Kind::Inbox,
            badge: 0,
            title: "📥 host · inbox",
            subtitle: "",
            body: "Pixel: text",
            tty: INBOX_TTY,
            herd: "abc",
            collapse: "abc-inbox",
        };
        let p: serde_json::Value =
            serde_json::from_str(&banner.payload(&t, false).unwrap()).unwrap();
        assert_eq!(p["type"], "inbox-alert");
        assert!(p.get("tty").is_none());
        assert_eq!(p["level"], "alert");
        assert_eq!(Kind::Inbox.banner("host", "inbox"), "📥 host · inbox");
    }

    /// The body is the mac's line, plus the summarizer's paragraph when it has
    /// one — a lock screen is where the extra sentences are worth most, since
    /// it is the one place the herd cannot be asked a follow-up.
    #[test]
    fn the_body_carries_the_detail_when_there_is_one() {
        let q = Kind::Question;
        assert_eq!(
            body_for(
                q,
                Some("Overwrite notify.ts?"),
                "a topic",
                "It has local edits."
            ),
            "Overwrite notify.ts?\n\nIt has local edits."
        );
        // No extraction: the topic, then the kind's own fallback.
        assert_eq!(
            body_for(q, None, "Refactoring the pusher", ""),
            "Refactoring the pusher"
        );
        assert_eq!(body_for(q, None, "", ""), "waiting for input");
        assert_eq!(body_for(Kind::Done, None, "", ""), "no changes for a while");
        // A detail that only repeats the line above it earns nothing.
        assert_eq!(body_for(q, None, "Same thing", "Same thing"), "Same thing");
        // And the cap the box enforces is respected here rather than 400ing.
        let long = "x".repeat(2000);
        let out = body_for(q, Some("head"), "", &long);
        assert_eq!(out.chars().count(), BODY_MAX);
        assert!(out.ends_with('…'));
    }

    /// The level travels with the address, because only the phone knows it and
    /// the system has drawn the banner before app code could look.
    #[test]
    fn each_kind_gets_the_level_this_device_chose() {
        let t = PushTarget {
            device_id: "d".into(),
            token: "fid".into(),
            platform: "android".into(),
            env: String::new(),
            done: true,
            question_level: "alert".into(),
            done_level: "silent".into(),
            inbox_level: String::new(),
            last_seen: 0,
        };
        assert_eq!(t.level(Kind::Question), "alert");
        assert_eq!(t.level(Kind::Done), "silent");
    }

    /// The push is the phone's only notification now, so it carries what the
    /// app's own banner used to: the herd beside the pane.
    #[test]
    fn the_banner_names_the_herd_and_the_pane() {
        assert_eq!(
            Kind::Question.banner("work-laptop", "/dev/ttys003"),
            "❓ work-laptop · ttys003"
        );
        assert_eq!(
            Kind::Done.banner("work-laptop", "ttys003"),
            "✅ work-laptop · ttys003"
        );
        // A herd that cannot name itself still names the pane.
        assert_eq!(Kind::Question.banner("", "/dev/ttys003"), "❓ ttys003");
    }

    #[test]
    fn fits_serialized_alert_with_unicode_and_escapes() {
        let data = serde_json::json!({"title": "Alert", "collapse": "occurrence"});
        let empty = serde_json::json!({"title": "Alert", "collapse": "occurrence", "body": ""});
        let exact = "a".repeat(PUSH_BODY_LIMIT - empty.to_string().len());
        assert_eq!(
            fit_alert(data.clone(), &exact).unwrap().len(),
            PUSH_BODY_LIMIT
        );
        let extra = fit_alert(data.clone(), &format!("{exact}x")).unwrap();
        assert_eq!(extra.len(), PUSH_BODY_LIMIT);
        let parsed: serde_json::Value = serde_json::from_str(&extra).unwrap();
        assert!(parsed["body"].as_str().unwrap().ends_with('…'));
        let body = "ש🙂\"\\\n".repeat(500);
        let result = fit_alert(data, &body).unwrap();
        assert!(result.len() <= PUSH_BODY_LIMIT);
        let parsed: serde_json::Value = serde_json::from_str(&result).unwrap();
        assert_eq!(parsed["collapse"], "occurrence");
        assert!(body.starts_with(parsed["body"].as_str().unwrap().strip_suffix('…').unwrap()));
    }

    #[tokio::test(start_paused = true)]
    async fn a_flip_waits_out_a_tunnel_flap_but_not_forever() {
        let start = tokio::time::Instant::now();
        let mut calls = 0;
        let up_later = wait_for(start + TUNNEL_WAIT, || {
            calls += 1;
            (calls > 6).then_some("relay")
        })
        .await;
        assert_eq!(up_later, Some("relay"));
        assert!(start.elapsed() < TUNNEL_WAIT);

        let never = wait_for(start + TUNNEL_WAIT, || None::<()>).await;
        assert_eq!(never, None);
        assert!(start.elapsed() >= TUNNEL_WAIT);

        // A flip that already sat in the queue past its deadline gets one look.
        let mut looks = 0;
        wait_for(start, || {
            looks += 1;
            None::<()>
        })
        .await;
        assert_eq!(looks, 1);
    }
}
