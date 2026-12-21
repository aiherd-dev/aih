//! Why the herd is offline (docs/mailbox.md).
//!
//! Before a herd goes away — the app quit, the Mac asleep, the server stopped —
//! it leaves one short sentence at the relay, sealed once per paired device.
//! A client that cannot dial reads it and says why instead of spinning.
//!
//! The write has a deadline: on the sleep path the caller is holding off the
//! sleep itself while this runs. So every node is published to at once, the
//! tunnel's own relay first, under one budget for the lot — and a single node
//! accepting it is success, because the fan-out only exists to survive a node
//! restart.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tracing::info;

use crate::ohttp::Gateway;

/// The whole fan-out, not per node: the caller is standing between the user
/// and a sleeping laptop.
const BUDGET: Duration = Duration::from_secs(2);
/// A quit publishes twice — the app names itself, then `stop()`'s SIGTERM
/// reaches the server's own handler. First message wins, so the specific one
/// does, whichever order they arrive in.
const QUIET: Duration = Duration::from_secs(10);

/// The gateway that may sign a box, for as long as this herd is relay-served.
/// `None` is the ordinary state of a herd nobody paired a phone to, and
/// leaving a message is then a no-op rather than an error.
static LIVE: Mutex<Option<Arc<Gateway>>> = Mutex::new(None);
static LAST_LEFT: Mutex<Option<Instant>> = Mutex::new(None);
/// Set at startup and by every `leave`: the record loop publishes an empty box
/// on its next pass and unsets it. A herd that is up must not be explaining
/// last night's absence, and the herd itself is the only thing that can retire
/// what it wrote.
static NEEDS_CLEAR: AtomicBool = AtomicBool::new(true);

pub fn attach(gw: Option<Arc<Gateway>>) {
    *LIVE.lock().unwrap() = gw;
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Leave `reason` for every paired device. Returns whether it landed anywhere.
pub async fn leave(reason: &str) -> bool {
    let Some(gw) = LIVE.lock().unwrap().clone() else {
        return false;
    };
    {
        let mut last = LAST_LEFT.lock().unwrap();
        if last.is_some_and(|t| t.elapsed() < QUIET) {
            info!(reason, "mailbox already left; keeping the first message");
            return true;
        }
        *last = Some(Instant::now());
    }
    let Some(blob) = gw.seal_mailbox(now(), reason) else {
        return false;
    };
    NEEDS_CLEAR.store(true, Ordering::Relaxed);
    let ok = publish(&gw.id(), blob, crate::tunnel::tunnelled_url()).await;
    // The quiet window is there to keep a *second* message from overwriting a
    // better one, not to swallow a retry of one that never landed.
    if !ok {
        *LAST_LEFT.lock().unwrap() = None;
    }
    info!(reason, ok, "mailbox left");
    ok
}

/// Retire a message the herd has outlived: an empty box, signed, superseding.
/// Called from the record loop, so it runs at startup and again whenever the
/// tunnel comes back — the two moments a herd stops being away.
pub async fn clear(gw: &Arc<Gateway>, ws_url: &str) {
    if !NEEDS_CLEAR.swap(false, Ordering::Relaxed) {
        return;
    }
    let Some(blob) = gw.seal_mailbox(now(), "") else {
        return;
    };
    if !publish(&gw.id(), blob, Some(ws_url.to_string())).await {
        NEEDS_CLEAR.store(true, Ordering::Relaxed);
    }
}

/// Every node at once, `last_good` first, one budget over the lot.
async fn publish(id: &str, blob: Vec<u8>, last_good: Option<String>) -> bool {
    let started = Instant::now();
    let bases = crate::relay_seed::candidates(last_good.as_deref(), &crate::tunnel::mode());
    let mut set = tokio::task::JoinSet::new();
    for base in bases {
        let url = format!(
            "{}/v1/box/{id}",
            base.trim_end_matches('/')
                .replacen("wss://", "https://", 1)
                .replacen("ws://", "http://", 1)
        );
        let body = blob.clone();
        set.spawn_blocking(move || {
            if crate::relay_admission::check_blocking(&base, aih_swarm::admission::Role::Directory)
                .is_err()
            {
                return false;
            }
            let Some(remaining) = BUDGET
                .checked_sub(started.elapsed())
                .filter(|d| !d.is_zero())
            else {
                return false;
            };
            crate::relay_admission::agent()
                .put(&url)
                .set("content-type", "application/octet-stream")
                .timeout(remaining)
                .send_bytes(&body)
                .is_ok()
        });
    }
    let mut ok = false;
    let deadline = tokio::time::sleep(BUDGET);
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            r = set.join_next() => match r {
                Some(r) => ok |= r.unwrap_or(false),
                None => break,
            },
            _ = &mut deadline => break,
        }
    }
    ok
}
