//! The advisory channel (`docs/notice.md`): a signed static document that says
//! which release is current and, when there is something to say, one line of
//! advice. The herd fetches it, not the clients — it is the only party that
//! knows both its own version and the newest one, and doing it here means the
//! check exists once instead of four times.
//!
//! Nothing about this is on any request path. A thread does the fetching and
//! publishes into a `watch`; every reader — `/api/herd`, the event stream —
//! reads whatever is latched, which is `None` until the first fetch lands and
//! that is fine for advice.

use std::path::PathBuf;
use std::sync::LazyLock;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use typeshare::typeshare;

/// §12.1's channels for the same repo, and both are walked every time. The
/// seed list stops at the first document that verifies, which is right when a
/// stale-but-valid list still works; a *frozen* channel here (a lagging edge,
/// or someone holding the DNS and replaying an old validly-signed copy) would
/// instead suppress every future notice, so the notice keeps the higher `seq`
/// of the two rather than the first one it can verify.
const CHANNELS: [&str; 2] = [
    "https://web.aiherd.dev/notice.json",
    "https://raw.githubusercontent.com/aiherd-dev/web/main/notice.json",
];

/// Long enough that a slow mirror still answers, short enough that a black
/// hole does not pin the thread until the next round.
const TIMEOUT: Duration = Duration::from_secs(10);
/// Three hours, not a day: a notice published in the morning reached a herd
/// that had already fetched only the next morning, and the phones' own
/// staleness stacks on top of it (`/api/herd` is read once per session).
/// Eight rounds a day, sixteen requests, no identifiers in any of them.
const EVERY: Duration = Duration::from_secs(3 * 60 * 60);

/// What a client is told. The herd has already done the comparing: a client
/// renders `text` and, when `outdated`, points at `url`.
///
/// `outdated` is this herd's verdict on *this herd's* binary. The two Swift and
/// Kotlin apps each own one comparison it cannot make for them — the phones'
/// `buildState` against `ios`/`android`, and the mac's `AppModel.appBehind`
/// against `latest`, because an app attached to a remote (or merely rebuilt)
/// herd is not the version this flag describes.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[typeshare]
pub struct NoticeJson {
    /// Desktop release shared by the Mac cask and Linux packages.
    /// Absent from a document that is only advice.
    pub latest: Option<String>,
    pub url: Option<String>,
    /// One line, or empty when the channel has nothing to say. Shown whether
    /// or not `outdated`: advice is not always about a version.
    pub text: Option<String>,
    /// The newest build number uploaded to TestFlight / to Play. Passed
    /// through untouched: this is the one comparison the herd cannot make,
    /// because only the phone knows which build it is. Absent until a release
    /// fills it in (`release-mobile.py`), which reads as "nothing to say".
    pub ios: Option<i32>,
    pub android: Option<i32>,
    /// `latest` is newer than the version this herd is running. The herd's
    /// own conclusion — not a field of the signed body, which is why that is
    /// parsed as `Body` and this type is only ever built here.
    pub outdated: bool,
}

/// The signed body, exactly the fields the operator writes.
#[derive(Deserialize)]
struct Body {
    latest: Option<String>,
    url: Option<String>,
    text: Option<String>,
    ios: Option<i32>,
    android: Option<i32>,
}

/// The signed document's own fields. `notice` stays a string because that is
/// what was signed (`docs/remote-protocol.md` §12.1's rule: verify first,
/// parse second).
#[derive(Deserialize)]
struct Doc {
    seq: u64,
    notice: String,
    sig: String,
}

#[derive(Deserialize, Serialize)]
struct Cached {
    seq: u64,
    notice: String,
    sig: String,
}

static NOTICE: LazyLock<watch::Sender<Option<NoticeJson>>> =
    LazyLock::new(|| watch::channel(None).0);

pub fn rx() -> watch::Receiver<Option<NoticeJson>> {
    NOTICE.subscribe()
}

/// The Mac app owns its bundle and listens for an update request on the
/// stream. Each request increments the counter. A reconnecting client
/// subscribes at the current value so it never repeats an old request.
static ASK: LazyLock<watch::Sender<u64>> = LazyLock::new(|| watch::channel(0).0);

pub fn ask_update() {
    ASK.send_modify(|n| *n += 1);
}

pub fn ask_rx() -> watch::Receiver<u64> {
    ASK.subscribe()
}

/// Linux POST /api/update response and replayable update_status event.
/// Older gateways and the Mac handoff return just the asked field.
#[derive(Clone, Debug, Serialize)]
#[typeshare]
pub struct HerdUpdateJson {
    pub asked: bool,
    pub phase: Option<String>,
    pub version: Option<String>,
    pub error: Option<String>,
}

fn cache_path() -> PathBuf {
    aih_platform::root(aih_platform::Root::Config).join("notice.json")
}

/// Start the fetcher. Returns immediately; the first fetch happens on the new
/// thread, so nothing here can delay a listener coming up.
pub fn start() {
    if aih_swarm::private() {
        return;
    }
    std::thread::spawn(|| {
        // The cache first, so a herd that has been told something goes on
        // saying it while offline — and so a restart cannot be rolled back to
        // a lower seq by a mirror.
        let mut seq = match cached() {
            Some(c) => {
                publish(&c.notice);
                c.seq
            }
            None => 0,
        };
        loop {
            if let Some((s, doc)) = best() {
                if s > seq {
                    seq = s;
                    store(&doc);
                    publish(&doc.notice);
                }
            }
            std::thread::sleep(EVERY);
        }
    });
}

/// Both channels, verified, highest `seq` wins. A channel that fails — offline,
/// 404, forged — is simply not a candidate.
fn best() -> Option<(u64, Doc)> {
    let agent = ureq::AgentBuilder::new()
        .tls_config(crate::client::tls_config())
        .timeout(TIMEOUT)
        .build();
    let mut best: Option<(u64, Doc)> = None;
    for url in CHANNELS {
        let Some(doc) = agent
            .get(url)
            .call()
            .ok()
            .and_then(|r| r.into_string().ok())
            .and_then(|b| serde_json::from_str::<Doc>(&b).ok())
            .filter(verified)
        else {
            continue;
        };
        if best.as_ref().is_none_or(|(s, _)| doc.seq > *s) {
            best = Some((doc.seq, doc));
        }
    }
    best
}

fn verified(doc: &Doc) -> bool {
    aih_ohttp::unhex(&doc.sig).is_some_and(|sig| {
        aih_ohttp::seed::verify_notice(doc.seq, doc.notice.as_bytes(), &sig).is_ok()
    })
}

fn cached() -> Option<Cached> {
    let c: Cached = serde_json::from_str(&std::fs::read_to_string(cache_path()).ok()?).ok()?;
    // Re-verified on the way in: the cache is a file on disk like any other,
    // and a document that only ever verified once proves nothing now.
    let sig = aih_ohttp::unhex(&c.sig)?;
    aih_ohttp::seed::verify_notice(c.seq, c.notice.as_bytes(), &sig).ok()?;
    Some(c)
}

fn store(doc: &Doc) {
    let path = cache_path();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let body = Cached {
        seq: doc.seq,
        notice: doc.notice.clone(),
        sig: doc.sig.clone(),
    };
    if let Ok(s) = serde_json::to_string(&body) {
        let _ = std::fs::write(path, s);
    }
}

fn publish(notice: &str) {
    let Ok(b) = serde_json::from_str::<Body>(notice) else {
        return;
    };
    let outdated = b
        .latest
        .as_deref()
        .is_some_and(|latest| newer(latest, env!("GIT_VERSION")));
    // Said out loud, not only latched: a headless herd — ssh-served, or on a
    // box nobody opens the app against — has no other way to mention it, and
    // this runs at most once per new `seq`, plus once at startup off the cache.
    if outdated {
        tracing::warn!(
            latest = b.latest.as_deref().unwrap_or(""),
            ours = env!("GIT_VERSION"),
            "a newer AIHerd release is available"
        );
    }
    // send_replace, not send: `watch::channel(None).0` keeps no receiver, and
    // the first publish runs on this thread at startup, before any client has
    // subscribed — `send` returns Err and stores nothing, so the notice stayed
    // None for the life of the process.
    NOTICE.send_replace(Some(NoticeJson {
        latest: b.latest,
        url: b.url,
        text: b.text,
        ios: b.ios,
        android: b.android,
        outdated,
    }));
}

/// Is `latest` ahead of what we run? Both spellings are release tags with the
/// numbers first (`0.4.29`, `v0.4.28-3-gabc123+f0e1d2c3`), so the comparison is
/// the leading dotted numbers and nothing else — a herd built between tags
/// compares as its last tag, which is the honest answer for "is there a newer
/// release to install".
fn newer(latest: &str, ours: &str) -> bool {
    fn parts(v: &str) -> Vec<u64> {
        v.trim_start_matches('v')
            .split(['-', '+'])
            .next()
            .unwrap_or("")
            .split('.')
            .map_while(|p| p.parse().ok())
            .collect()
    }
    let (a, b) = (parts(latest), parts(ours));
    // An unparseable version on either side is not evidence of anything.
    !a.is_empty() && !b.is_empty() && a > b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_ordering() {
        assert!(newer("0.4.29", "v0.4.28-3-gabcdef+f0e1d2c3"));
        assert!(newer("0.5.0", "0.4.29"));
        assert!(newer("0.4.30", "0.4.9"));
        assert!(!newer("0.4.28", "v0.4.28+f0e1d2c3"));
        assert!(!newer("0.4.28", "0.4.29"));
        // A dirty or unversioned build is not told it is behind.
        assert!(!newer("0.4.29", "unknown"));
        assert!(!newer("", "0.4.28"));
    }

    /// The whole publish path with the network taken out: the document a fresh
    /// install would fetch goes in, and what a client is handed comes out with
    /// the comparison already done.
    #[test]
    fn publishes_what_a_client_renders() {
        // Published *before* subscribing on purpose: that is the startup order,
        // and holding a receiver across the first publish is what hid the
        // `send` bug — nothing latched and `/api/herd` said null forever.
        publish(
            r#"{"latest":"9.9.9","url":"https://aiherd.dev","text":"upgrade.","ios":842,"android":843}"#,
        );
        let mut rx = rx();
        let n = rx.borrow_and_update().clone().unwrap();
        assert_eq!(n.latest.as_deref(), Some("9.9.9"));
        // An unversioned build deliberately makes no outdated claim. Version
        // ordering is exercised independently above; this checks publishing
        // carries the comparison for the actual compiled-in build version.
        assert_eq!(n.outdated, newer("9.9.9", env!("GIT_VERSION")));
        // Passed through, never compared here — the phone owns that check.
        assert_eq!((n.ios, n.android), (Some(842), Some(843)));

        publish(r#"{"latest":"0.0.1","text":""}"#);
        let n = rx.borrow_and_update().clone().unwrap();
        assert!(!n.outdated);
        // Malformed replaces nothing: the last good notice stands.
        publish("not json");
        assert_eq!(
            rx.borrow().as_ref().unwrap().latest.as_deref(),
            Some("0.0.1")
        );
    }

    /// The shipped document is what a fresh install would fetch; parsing it
    /// through `publish`'s own path is the guard that the wire type and the
    /// signed body still agree.
    #[test]
    fn shipped_notice_parses() {
        let doc: Doc = serde_json::from_str(include_str!("../../resources/notice.json")).unwrap();
        assert!(verified(&doc));
        let b: Body = serde_json::from_str(&doc.notice).unwrap();
        assert!(b.latest.is_some());
    }
}
