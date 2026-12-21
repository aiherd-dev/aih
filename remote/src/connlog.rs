//! Every connection this herd makes or accepts, kept as a line.
//!
//! The status line says what is up *now*; a tunnel that dropped at 14:02 and
//! redialled at 14:03 leaves nothing behind there. This is the other half: one
//! entry per event, retained until the server exits, naming the call that
//! carried it and the reason it failed alongside the thing that was being
//! attempted — "dialling the relay" is what makes `ECONNREFUSED` legible.
//!
//! Same shape as `tty_watch`'s capture log, deliberately: bounded ring, a
//! repeat coalesces into `count` rather than appending (the ssh and relay
//! loops retry forever, and an uncoalesced log floods in minutes), and the
//! whole thing goes down the SSE stream so a client connecting late still has
//! the history.

use std::sync::LazyLock;
use tokio::sync::watch;
use tracing::{info, warn};
use typeshare::typeshare;

pub const CONNECTED: &str = "connected";
pub const DISCONNECTED: &str = "disconnected";
pub const TIMEOUT: &str = "timeout";
pub const FAILED: &str = "failed";

/// One connection event.
#[typeshare]
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct ConnEventJson {
    /// The way out it happened on, as the traffic counters name it: a relay
    /// url, `ssh`, `127.0.0.1:8081`.
    pub via: String,
    /// The high-level act that made the call, in words — without it an errno
    /// says nothing about what stopped working.
    pub action: String,
    /// connected | disconnected | timeout | failed
    pub event: String,
    /// The call that carried it: `connect(2)`, `bind(2)`, `execve
    /// /usr/bin/tailscale`. Not every one of these is a syscall —
    /// naming the operation truthfully beats inventing a syscall for a
    /// library dial.
    pub op: String,
    /// errno text, ssh's stderr, the library's message. `std::io::Error`
    /// already prints `Connection refused (os error 61)`, so it is passed
    /// through rather than translated.
    pub error: Option<String>,
    /// How many times this exact event repeated. A retry loop bumps this
    /// instead of appending.
    #[typeshare(serialized_as = "I54")]
    pub count: u64,
    #[typeshare(serialized_as = "I54")]
    pub first_at: i64,
    #[typeshare(serialized_as = "I54")]
    pub last_at: i64,
}

static LOG: LazyLock<watch::Sender<Vec<ConnEventJson>>> =
    LazyLock::new(|| watch::channel(Vec::new()).0);

/// Upper bound on retained entries; the oldest go first. A herd that has been
/// up for a week through a flapping tunnel is the case this exists for.
// ponytail: fixed cap, no persistence — the log dies with the server. Write it
// to the history store if anyone needs it across restarts.
const MAX: usize = 500;

pub fn rx() -> watch::Receiver<Vec<ConnEventJson>> {
    LOG.subscribe()
}

pub fn snapshot() -> Vec<ConnEventJson> {
    LOG.borrow().clone()
}

/// Record one event. Identical to the last entry for the same via — same
/// event, same call, same reason — ages that entry in place instead of
/// appending, so a redial loop is one line with a count rather than a
/// thousand.
pub fn record(via: &str, action: &str, event: &str, op: &str, error: Option<String>) {
    let fired = LOG.send_if_modified(|log| push(log, via, action, event, op, error, now_ms()));
    if !fired {
        return;
    }
    let e = LOG.borrow().last().cloned();
    if let Some(e) = e {
        match e.error {
            Some(err) => warn!(via = %e.via, action = %e.action, event = %e.event, op = %e.op,
                               %err, "connection"),
            None => info!(via = %e.via, action = %e.action, event = %e.event, op = %e.op,
                          "connection"),
        }
    }
}

/// The whole decision, on a plain Vec so it can be tested without the global.
/// Returns whether a new line was appended.
fn push(
    log: &mut Vec<ConnEventJson>,
    via: &str,
    action: &str,
    event: &str,
    op: &str,
    error: Option<String>,
    now: i64,
) -> bool {
    // Only the tail coalesces: a drop that keeps happening between successful
    // connects must stay a separate line each time, or the log stops showing
    // that the tunnel ever came back.
    if let Some(e) = log.last_mut() {
        if e.via == via
            && e.action == action
            && e.event == event
            && e.op == op
            && e.error.as_deref() == error.as_deref()
        {
            e.count += 1;
            e.last_at = now;
            // Deliberately not a notification: a retry loop bumps this every
            // second and the count is only read as part of the whole list.
            return false;
        }
    }
    log.push(ConnEventJson {
        via: via.to_string(),
        action: action.to_string(),
        event: event.to_string(),
        op: op.to_string(),
        error,
        count: 1,
        first_at: now,
        last_at: now,
    });
    while log.len() > MAX {
        log.remove(0);
    }
    true
}

pub fn connected(via: &str, action: &str, op: &str) {
    record(via, action, CONNECTED, op, None);
}

pub fn disconnected(via: &str, action: &str, op: &str, error: Option<String>) {
    record(via, action, DISCONNECTED, op, error);
}

pub fn failed(via: &str, action: &str, op: &str, error: impl Into<String>) {
    record(via, action, FAILED, op, Some(error.into()));
}

pub fn timeout(via: &str, action: &str, op: &str, error: impl Into<String>) {
    record(via, action, TIMEOUT, op, Some(error.into()));
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fail(log: &mut Vec<ConnEventJson>, via: &str, why: &str) -> bool {
        push(
            log,
            via,
            "dialling the relay",
            FAILED,
            "ws dial",
            Some(why.into()),
            0,
        )
    }

    /// The retry loops are the reason this log needs a cap at all: the same
    /// failure every second must age one line, not append one.
    #[test]
    fn a_repeating_failure_is_one_line_with_a_count() {
        let mut log = Vec::new();
        for _ in 0..5 {
            fail(&mut log, "wss://relay", "connection refused");
        }
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].count, 5);
    }

    /// A drop that happens again after a reconnect is a second outage, not the
    /// same one continuing — coalescing only the tail keeps both visible.
    #[test]
    fn a_repeat_around_a_reconnect_stays_two_lines() {
        let mut log = Vec::new();
        let drop = |log: &mut Vec<ConnEventJson>| {
            push(
                log,
                "wss://f",
                "relay tunnel",
                DISCONNECTED,
                "ws read",
                Some("reset".into()),
                0,
            )
        };
        drop(&mut log);
        push(
            &mut log,
            "wss://f",
            "relay tunnel",
            CONNECTED,
            "ws dial",
            None,
            0,
        );
        drop(&mut log);
        assert_eq!(log.iter().filter(|e| e.event == DISCONNECTED).count(), 2);
    }

    /// Two transports failing in lockstep must not fold into each other, which
    /// is what a "same as any recent line" rule would have done.
    #[test]
    fn different_transports_keep_their_own_lines() {
        let mut log = Vec::new();
        fail(&mut log, "wss://a", "refused");
        fail(&mut log, "wss://b", "refused");
        fail(&mut log, "wss://a", "refused");
        assert_eq!(log.len(), 3);
    }

    #[test]
    fn the_ring_is_bounded_and_drops_the_oldest() {
        let mut log = Vec::new();
        for i in 0..(MAX + 50) {
            fail(&mut log, "bounded", &format!("distinct {i}"));
        }
        assert_eq!(log.len(), MAX);
        assert_eq!(log[0].error.as_deref(), Some("distinct 50"));
    }
}
