//! What this herd moves, and by which way out (plan phase 1b).
//!
//! One set of counters per transport, keyed by how the bytes left: the relay's
//! ws url for the herd cloud, and `tailscale`, `lan` or `local` for the rest.
//! Keyed by the transport rather than the socket because a port that changes
//! every session cannot accumulate a week.
//!
//! Counted where the wire is, so every way out is measured the same and the
//! relay's own numbers stay comparable: `wsio` for the tunnel, and [`Counted`]
//! around the accepted stream for a listener. Directions
//! are from this machine's point of view: `rx` arrived, `tx` went out. The unix
//! socket is deliberately uncounted — it is the local surface, not a published
//! one.
//!
//! Persisted to `traffic.db` (SQLite, app-support dir): one row per (via,
//! hour), rewritten every minute, so a restart resumes the week instead of
//! starting the graph over. Rows are never pruned — a year is ~300 kB per
//! transport, and rollups are a `GROUP BY` away.

use std::collections::HashMap;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::Connection;
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tracing::{info, warn};
use typeshare::typeshare;

pub const HOURS: usize = 168;

/// The minute ring, in memory only and never persisted: the store's grain is
/// an hour, so a window shorter than one is a single bar there. Long enough
/// for the widest sub-day range the UIs offer (8h), and no longer — these are
/// operational views, and a restart is allowed to lose them.
pub const MINS: usize = 480;

pub(crate) fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

struct Inner {
    ring: [(u64, u64); HOURS],
    last_hour: u64,
    /// The same deltas at a minute's grain, for the sub-hour views.
    mins: [(u64, u64); MINS],
    last_min: u64,
    /// The first minute this process could have counted, so a range reaching
    /// past it is showing the ring's whole life rather than a quiet herd.
    first_min: u64,
    /// Last reading folded into the ring, so a sample adds only the delta.
    last_sample: (u64, u64),
    /// Everything that has aged out of the ring, so the cumulative total is
    /// the store's, not this process's.
    base: (u64, u64),
    connected_since: Option<u64>,
    /// Every connection after the first is a reconnect; `connected_since` is
    /// cleared on the way down, so it can't be the thing we count.
    ever_connected: bool,
    reconnects: u64,
}

pub struct Counters {
    /// Handed to `WsIo` or [`Counted`]; cumulative across every reconnect.
    pub bytes: Arc<wsio::Bytes>,
    /// Fires on every (re)connect. The relay keeps records in memory only, so
    /// whoever publishes ours needs to know the moment a tunnel comes back.
    pub reconnected: tokio::sync::Notify,
    via: String,
    inner: Mutex<Inner>,
}

impl Counters {
    fn new(via: &str) -> Counters {
        let hour = now_secs() / 3600;
        let (ring, base) = load(via, hour);
        Counters {
            bytes: Arc::new(wsio::Bytes::default()),
            reconnected: tokio::sync::Notify::new(),
            via: via.to_string(),
            inner: Mutex::new(Inner {
                ring,
                last_hour: hour,
                mins: [(0, 0); MINS],
                last_min: now_secs() / 60,
                first_min: now_secs() / 60,
                last_sample: (0, 0),
                base,
                connected_since: None,
                // Reconnects and uptime are this session's, not the store's:
                // a restart resets them on purpose.
                ever_connected: false,
                reconnects: 0,
            }),
        }
    }

    pub fn connected(&self) {
        let mut i = self.inner.lock().unwrap();
        if i.ever_connected {
            i.reconnects += 1;
        }
        i.ever_connected = true;
        i.connected_since = Some(now_secs());
        drop(i);
        self.reconnected.notify_waiters();
    }

    pub fn disconnected(&self) {
        self.inner.lock().unwrap().connected_since = None;
    }

    /// Fold the counters' movement since the last call into the current hour.
    /// `persist` writes the hour back; only the once-a-minute sampler does, so
    /// a polled API read stays a read.
    fn sample(&self, persist: bool) -> (u64, u64) {
        let (rx, tx) = self.bytes.snapshot();
        let hour = now_secs() / 3600;
        let mut i = self.inner.lock().unwrap();
        let (drx, dtx) = (
            rx.saturating_sub(i.last_sample.0),
            tx.saturating_sub(i.last_sample.1),
        );
        i.last_sample = (rx, tx);
        if hour > i.last_hour {
            let (gap, from) = ((hour - i.last_hour).min(HOURS as u64), i.last_hour);
            for n in 1..=gap {
                let slot = ((from + n) % HOURS as u64) as usize;
                // Leaving the window is not leaving the total.
                i.base.0 += i.ring[slot].0;
                i.base.1 += i.ring[slot].1;
                i.ring[slot] = (0, 0);
            }
            i.last_hour = hour;
        }
        let min = now_secs() / 60;
        if min > i.last_min {
            let (gap, from) = ((min - i.last_min).min(MINS as u64), i.last_min);
            for n in 1..=gap {
                i.mins[((from + n) % MINS as u64) as usize] = (0, 0);
            }
            i.last_min = min;
        }
        i.mins[(min % MINS as u64) as usize].0 += drx;
        i.mins[(min % MINS as u64) as usize].1 += dtx;
        let slot = (hour % HOURS as u64) as usize;
        i.ring[slot].0 += drx;
        i.ring[slot].1 += dtx;
        let hour_total = i.ring[slot];
        drop(i);
        if persist {
            flush(&self.via, hour, hour_total);
        }
        (drx, dtx)
    }
}

/// One hour that carried traffic. Unix hour index; multiply by 3600 for the
/// bucket's start. Hours that carried nothing are absent, not zero.
#[derive(Serialize)]
#[typeshare]
pub struct TrafficHourJson {
    #[typeshare(serialized_as = "I54")]
    pub hour: u64,
    #[typeshare(serialized_as = "I54")]
    pub rx: u64,
    #[typeshare(serialized_as = "I54")]
    pub tx: u64,
}

/// What one way out has carried: all-time totals, this session's uptime, and
/// the week the ring holds.
#[derive(Serialize)]
#[typeshare]
pub struct TrafficJson {
    /// The relay's ws url, or `tailscale` / `lan` / `local`.
    pub via: String,
    #[typeshare(serialized_as = "I54")]
    pub rx: u64,
    #[typeshare(serialized_as = "I54")]
    pub tx: u64,
    #[typeshare(serialized_as = "Option<I54>")]
    pub connected_since: Option<u64>,
    #[typeshare(serialized_as = "I54")]
    pub reconnects: u64,
    pub hourly: Vec<TrafficHourJson>,
}

/// One bucket of a longer view, plus what the whole store holds for this way
/// out — the table wants both, and the second is not a sum of the first.
#[derive(Serialize)]
#[typeshare]
pub struct TrafficSeriesJson {
    pub via: String,
    /// Totals over the window asked for.
    #[typeshare(serialized_as = "I54")]
    pub rx: u64,
    #[typeshare(serialized_as = "I54")]
    pub tx: u64,
    /// Totals over everything the store has ever held.
    #[typeshare(serialized_as = "I54")]
    pub total_rx: u64,
    #[typeshare(serialized_as = "I54")]
    pub total_tx: u64,
    /// First and last hour that carried anything, ever. Absent for a transport
    /// registered this session that has not moved a byte yet.
    #[typeshare(serialized_as = "Option<I54>")]
    pub first_hour: Option<u64>,
    #[typeshare(serialized_as = "Option<I54>")]
    pub last_hour: Option<u64>,
    /// Oldest to newest; `hour` is the bucket's first hour. Empty buckets are
    /// absent, as in the week view.
    pub buckets: Vec<TrafficHourJson>,
}

/// The answer to a range question, straight out of the store.
#[derive(Serialize)]
#[typeshare]
pub struct TrafficHistoryJson {
    /// Seconds per unit of `from_hour`, `bucket_hours` and each bucket's
    /// `hour`: 3600 answering out of the store, 60 out of the minute ring.
    /// `first_hour`/`last_hour` stay hours either way — they are all-time.
    #[typeshare(serialized_as = "I54")]
    pub unit_secs: u64,
    #[typeshare(serialized_as = "I54")]
    pub bucket_hours: u64,
    #[typeshare(serialized_as = "I54")]
    pub from_hour: u64,
    pub series: Vec<TrafficSeriesJson>,
}

/// `AIHERD_TRAFFIC_DB` points it elsewhere; `off` disables persistence, which
/// is also the default under `cargo test` — no test writes the real store.
fn db_path() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("AIHERD_TRAFFIC_DB") {
        return (p != "off").then(|| PathBuf::from(p));
    }
    if cfg!(test) {
        return None;
    }
    Some(aih_platform::root(aih_platform::Root::State).join("traffic.db"))
}

/// ponytail: a fresh connection per call. One read per proxy at startup and one
/// write a minute — cheaper than a cached handle, and nothing to keep alive.
pub(crate) fn db() -> Option<Connection> {
    let path = db_path()?;
    std::fs::create_dir_all(path.parent()?).ok()?;
    let c = Connection::open(&path)
        .inspect_err(|e| warn!(?path, "traffic db: {e}"))
        .ok()?;
    // WAL, because a short-lived `aih` can read this while the server writes.
    let _ = c.pragma_update(None, "journal_mode", "WAL");
    // `url` was the key when the relay was the only way out. Fails harmlessly
    // on a fresh db and on one already renamed.
    let _ = c.execute("ALTER TABLE traffic RENAME COLUMN url TO via", []);
    c.execute(
        "CREATE TABLE IF NOT EXISTS traffic (
           via  TEXT    NOT NULL,
           hour INTEGER NOT NULL,
           rx   INTEGER NOT NULL,
           tx   INTEGER NOT NULL,
           PRIMARY KEY (via, hour)
         ) WITHOUT ROWID",
        [],
    )
    .ok()?;
    Some(c)
}

/// The hours this transport still holds in the ring, plus the total of every
/// hour that has already aged out of it.
fn load(via: &str, hour: u64) -> ([(u64, u64); HOURS], (u64, u64)) {
    let mut ring = [(0u64, 0u64); HOURS];
    let Some(c) = db() else { return (ring, (0, 0)) };
    let cutoff = hour.saturating_sub(HOURS as u64 - 1);
    if let Ok(mut q) = c.prepare("SELECT hour, rx, tx FROM traffic WHERE via = ?1 AND hour >= ?2") {
        let rows = q.query_map((via, cutoff as i64), |r| {
            Ok((
                r.get::<_, i64>(0)? as u64,
                r.get::<_, i64>(1)? as u64,
                r.get::<_, i64>(2)? as u64,
            ))
        });
        if let Ok(rows) = rows {
            for (h, rx, tx) in rows.flatten() {
                ring[(h % HOURS as u64) as usize] = (rx, tx);
            }
        }
    }
    let base = c
        .query_row(
            "SELECT COALESCE(SUM(rx), 0), COALESCE(SUM(tx), 0)
               FROM traffic WHERE via = ?1 AND hour < ?2",
            (via, cutoff as i64),
            |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64)),
        )
        .unwrap_or((0, 0));
    (ring, base)
}

/// The row is the hour's running total, not a delta, so a rewrite is idempotent
/// and a missed minute costs nothing.
fn flush(via: &str, hour: u64, (rx, tx): (u64, u64)) {
    let Some(c) = db() else { return };
    if let Err(e) = c.execute(
        "INSERT INTO traffic (via, hour, rx, tx) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT (via, hour) DO UPDATE SET rx = excluded.rx, tx = excluded.tx",
        (via, hour as i64, rx as i64, tx as i64),
    ) {
        warn!(%via, "traffic db write: {e}");
    }
}

/// About as many columns as a strip draws, whatever the range — so a month and
/// a day come back the same shape.
pub const COLUMNS: u64 = 56;

/// Every way out the store has ever seen, with its all-time totals and no
/// window filled in yet. Hours, always — these fields do not follow the
/// window's unit.
fn all_time(c: &Connection) -> HashMap<String, TrafficSeriesJson> {
    let mut by_via = HashMap::new();
    let Ok(mut q) =
        c.prepare("SELECT via, MIN(hour), MAX(hour), SUM(rx), SUM(tx) FROM traffic GROUP BY via")
    else {
        return by_via;
    };
    let rows = q.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, i64>(1)? as u64,
            r.get::<_, i64>(2)? as u64,
            r.get::<_, i64>(3)? as u64,
            r.get::<_, i64>(4)? as u64,
        ))
    });
    if let Ok(rows) = rows {
        for (via, first, last, rx, tx) in rows.flatten() {
            by_via.insert(
                via.clone(),
                TrafficSeriesJson {
                    via,
                    rx: 0,
                    tx: 0,
                    total_rx: rx,
                    total_tx: tx,
                    first_hour: Some(first),
                    last_hour: Some(last),
                    buckets: Vec::new(),
                },
            );
        }
    }
    by_via
}

/// Out of the minute ring rather than the store: the store's finest row is an
/// hour, so every range shorter than a day comes from here. Same shape as
/// [`history`], indexed in minutes — `unit_secs` says which.
///
/// Memory-only, so the window is clamped to when this process started counting
/// as well as to the ring's own length.
pub fn history_mins(mins: u64) -> TrafficHistoryJson {
    let now = now_secs() / 60;
    let all: Vec<(String, Arc<Counters>)> = registry()
        .lock()
        .unwrap()
        .iter()
        .map(|(v, t)| (v.clone(), t.clone()))
        .collect();
    let started = all
        .iter()
        .map(|(_, t)| t.inner.lock().unwrap().first_min)
        .min()
        .unwrap_or(now);
    let from = now
        .saturating_sub(mins.saturating_sub(1))
        .max(now.saturating_sub(MINS as u64 - 1))
        .max(started);
    let bucket = (now - from + 1).div_ceil(COLUMNS).max(1);
    let mut out = TrafficHistoryJson {
        unit_secs: 60,
        bucket_hours: bucket,
        from_hour: from,
        series: Vec::new(),
    };
    let mut by_via = db().map(|c| all_time(&c)).unwrap_or_default();
    for (via, t) in &all {
        // Whatever moved since the last minute tick, so the newest column is
        // current to the second rather than up to a minute short.
        t.sample(false);
        let i = t.inner.lock().unwrap();
        let e = by_via
            .entry(via.clone())
            .or_insert_with(|| TrafficSeriesJson {
                via: via.clone(),
                rx: 0,
                tx: 0,
                total_rx: 0,
                total_tx: 0,
                first_hour: None,
                last_hour: None,
                buckets: Vec::new(),
            });
        for b in (from / bucket * bucket..=now).step_by(bucket as usize) {
            let (mut rx, mut tx) = (0u64, 0u64);
            for m in b.max(from)..(b + bucket).min(now + 1) {
                let (mrx, mtx) = i.mins[(m % MINS as u64) as usize];
                rx += mrx;
                tx += mtx;
            }
            if rx != 0 || tx != 0 {
                e.rx += rx;
                e.tx += tx;
                e.buckets.push(TrafficHourJson { hour: b, rx, tx });
            }
        }
    }
    out.series = by_via.into_values().collect();
    out.series
        .sort_by(|a, b| (b.total_rx + b.total_tx).cmp(&(a.total_rx + a.total_tx)));
    out
}

/// Out of the store rather than the ring, so it can answer for months the ring
/// never held. `days` back from now, in buckets aligned to an absolute multiple
/// of their own size so the columns do not shift from one call to the next.
///
/// The window is clamped to the oldest hour the store actually holds, and an
/// unspecified bucket is sized from *that* span rather than from `days`: `all`
/// on a store two days old is two days of hourly columns, not ten years folded
/// into one bar.
pub fn history(days: u64, bucket: Option<u64>) -> TrafficHistoryJson {
    let now = now_secs() / 3600;
    let asked = now.saturating_sub(days.saturating_mul(24).saturating_sub(1));
    let mut out = TrafficHistoryJson {
        unit_secs: 3600,
        bucket_hours: bucket.unwrap_or(1).max(1),
        from_hour: asked,
        series: Vec::new(),
    };
    let Some(c) = db() else { return out };

    let first: u64 = c
        .query_row("SELECT COALESCE(MIN(hour), 0) FROM traffic", [], |r| {
            Ok(r.get::<_, i64>(0)? as u64)
        })
        .unwrap_or(0);
    let from = if first == 0 { asked } else { asked.max(first) };
    let bucket = bucket
        .unwrap_or_else(|| (now - from + 1).div_ceil(COLUMNS))
        .max(1) as i64;
    out.from_hour = from;
    out.bucket_hours = bucket as u64;

    // All-time first, so a transport that carried nothing in the window still
    // has a row to explain itself.
    let mut by_via = all_time(&c);

    if let Ok(mut q) = c.prepare(
        "SELECT via, hour / ?1 * ?1 AS b, SUM(rx), SUM(tx)
           FROM traffic WHERE hour >= ?2
          GROUP BY via, b ORDER BY b",
    ) {
        let rows = q.query_map((bucket, from as i64), |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)? as u64,
                r.get::<_, i64>(2)? as u64,
                r.get::<_, i64>(3)? as u64,
            ))
        });
        if let Ok(rows) = rows {
            for (via, hour, rx, tx) in rows.flatten() {
                let e = by_via
                    .entry(via.clone())
                    .or_insert_with(|| TrafficSeriesJson {
                        via,
                        rx: 0,
                        tx: 0,
                        total_rx: 0,
                        total_tx: 0,
                        first_hour: None,
                        last_hour: None,
                        buckets: Vec::new(),
                    });
                e.rx += rx;
                e.tx += tx;
                e.buckets.push(TrafficHourJson { hour, rx, tx });
            }
        }
    }

    out.series = by_via.into_values().collect();
    out.series
        .sort_by(|a, b| (b.total_rx + b.total_tx).cmp(&(a.total_rx + a.total_tx)));
    out
}

/// Write every transport's current hour back, for a reader that goes to the
/// store: without it the last minute is missing from an answer that otherwise
/// looks complete.
pub fn flush_all() {
    let all: Vec<Arc<Counters>> = registry().lock().unwrap().values().cloned().collect();
    for t in all {
        t.sample(true);
    }
}

type Registry = Mutex<HashMap<String, Arc<Counters>>>;

fn registry() -> &'static Registry {
    static R: OnceLock<Registry> = OnceLock::new();
    R.get_or_init(|| Mutex::new(HashMap::new()))
}

/// The counters for one way out, created on first use and reused after — a
/// reconnect, or a new ephemeral port, must not reset today's total.
pub fn register(via: &str) -> Arc<Counters> {
    registry()
        .lock()
        .unwrap()
        .entry(via.to_string())
        .or_insert_with(|| Arc::new(Counters::new(via)))
        .clone()
}

pub fn snapshot() -> Vec<TrafficJson> {
    let reg = registry().lock().unwrap();
    let mut out: Vec<TrafficJson> = reg
        .iter()
        .map(|(via, t)| {
            // Fold in whatever moved since the last minute tick, so the answer
            // is current to the second and the ring is rolled before we read it.
            t.sample(false);
            let i = t.inner.lock().unwrap();
            let (rx, tx) = i
                .ring
                .iter()
                .fold(i.base, |(r, x), (hr, hx)| (r + hr, x + hx));
            let mut hourly = Vec::new();
            for back in (0..HOURS as u64).rev() {
                let Some(hour) = i.last_hour.checked_sub(back) else {
                    continue;
                };
                let (hrx, htx) = i.ring[(hour % HOURS as u64) as usize];
                if hrx != 0 || htx != 0 {
                    hourly.push(TrafficHourJson {
                        hour,
                        rx: hrx,
                        tx: htx,
                    });
                }
            }
            TrafficJson {
                via: via.clone(),
                rx,
                tx,
                connected_since: i.connected_since,
                reconnects: i.reconnects,
                hourly,
            }
        })
        .collect();
    out.sort_by(|a, b| (b.rx + b.tx).cmp(&(a.rx + a.tx)));
    out
}

/// The one sampler, over every transport registered so far: rolls the hourly
/// rings, writes them back, and says once an hour what the last hour cost, so
/// the pattern lands in the log with nothing reading the API.
pub async fn sample_loop() {
    let mut this_hour: HashMap<String, (u64, u64)> = HashMap::new();
    let mut hour = now_secs() / 3600;
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        // Cloned out: sampling takes each transport's own lock, and holding the
        // registry's across all of them would block a registration behind a db
        // write.
        let all: Vec<(String, Arc<Counters>)> = registry()
            .lock()
            .unwrap()
            .iter()
            .map(|(v, t)| (v.clone(), t.clone()))
            .collect();
        // The latency histograms ride the same minute tick: one sampler, two
        // stores, so a restart never leaves them written at different hours.
        crate::latency::flush_all();
        for (via, t) in all {
            let (drx, dtx) = t.sample(true);
            let e = this_hour.entry(via).or_insert((0, 0));
            e.0 += drx;
            e.1 += dtx;
        }
        let now = now_secs() / 3600;
        if now > hour {
            for (via, (rx, tx)) in this_hour.drain() {
                if rx != 0 || tx != 0 {
                    info!(%via, rx, tx, "traffic, last hour");
                }
            }
            hour = now;
        }
    }
}

/// A stream whose bytes land in a counter on the way past — the measurement
/// point for everything that is not the ws tunnel (which `wsio` counts itself).
/// `Unpin` rather than pin-project: every stream this wraps is a socket or a
/// pair of pipes, and all of them are.
pub struct Counted<S> {
    inner: S,
    bytes: Arc<wsio::Bytes>,
}

pub fn counted<S>(inner: S, bytes: Arc<wsio::Bytes>) -> Counted<S> {
    Counted { inner, bytes }
}

impl<S: AsyncRead + Unpin> AsyncRead for Counted<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let r = Pin::new(&mut self.inner).poll_read(cx, buf);
        if r.is_ready() {
            let n = buf.filled().len().saturating_sub(before);
            self.bytes
                .rx
                .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
        }
        r
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Counted<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let r = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &r {
            self.bytes
                .tx
                .fetch_add(*n as u64, std::sync::atomic::Ordering::Relaxed);
        }
        r
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    // Both halves, or hyper stops using the vectored path and the numbers are
    // right by accident rather than by measurement.
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let r = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        if let Poll::Ready(Ok(n)) = &r {
            self.bytes
                .tx
                .fetch_add(*n as u64, std::sync::atomic::Ordering::Relaxed);
        }
        r
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn samples_accumulate_and_survive_reconnects() {
        let t = Counters::new("wss://mem.test");
        t.connected();
        t.bytes
            .rx
            .fetch_add(100, std::sync::atomic::Ordering::Relaxed);
        t.bytes
            .tx
            .fetch_add(10, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(t.sample(true), (100, 10));
        // Second sample sees only what moved since the first.
        t.bytes
            .rx
            .fetch_add(5, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(t.sample(true), (5, 0));

        // A reconnect counts, and the cumulative total is untouched by it.
        t.disconnected();
        t.connected();
        let i = t.inner.lock().unwrap();
        assert_eq!(i.reconnects, 1);
        assert_eq!(i.ring[(i.last_hour % HOURS as u64) as usize], (105, 10));
    }

    /// `AIHERD_TRAFFIC_DB` is process-wide, so the tests that use the store
    /// take turns at one file instead of racing each other's env.
    fn with_db<T>(f: impl FnOnce() -> T) -> T {
        static LOCK: Mutex<()> = Mutex::new(());
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // A fresh name each time, not a fresh file at one name: WAL keeps
        // `-wal`/`-shm` beside the db, and a stale pair over a new inode is a
        // write that silently goes nowhere.
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp =
            std::env::temp_dir().join(format!("aih-traffic-test-{}-{n}.db", std::process::id()));
        std::env::set_var("AIHERD_TRAFFIC_DB", &tmp);
        let out = f();
        std::env::set_var("AIHERD_TRAFFIC_DB", "off");
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", tmp.display()));
        }
        out
    }

    #[test]
    fn hours_and_totals_survive_a_restart() {
        with_db(|| {
            let via = "wss://restart.test";

            let a = Counters::new(via);
            a.bytes
                .rx
                .fetch_add(400, std::sync::atomic::Ordering::Relaxed);
            a.sample(true);
            drop(a);

            // A new process starts its byte counters at zero and still knows the week.
            let b = Counters::new(via);
            let i = b.inner.lock().unwrap();
            assert_eq!(i.ring[(i.last_hour % HOURS as u64) as usize], (400, 0));
            drop(i);

            // Aged out of the ring, still in the total.
            let (ring, base) = load(via, now_secs() / 3600 + HOURS as u64);
            assert_eq!(base, (400, 0));
            assert_eq!(ring, [(0, 0); HOURS]);
        });
    }

    #[tokio::test]
    async fn counted_sees_both_directions() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (near, mut far) = tokio::io::duplex(64);
        let bytes = Arc::new(wsio::Bytes::default());
        let mut near = counted(near, bytes.clone());

        near.write_all(b"hello").await.unwrap();
        far.write_all(b"hi").await.unwrap();
        let mut buf = [0u8; 2];
        near.read_exact(&mut buf).await.unwrap();

        // rx arrived, tx went out — the tunnel's convention.
        assert_eq!(bytes.snapshot(), (2, 5));
    }

    #[test]
    fn history_buckets_and_remembers_what_fell_out_of_the_week() {
        with_db(|| {
            let now = now_secs() / 3600;

            // Two hours in the same 3-hour bucket, and one a year ago.
            flush("via1", now, (10, 1));
            flush("via1", now - 1, (20, 2));
            flush("via1", now - 24 * 365, (7, 0));

            let h = history(7, Some(3));
            let s = h.series.iter().find(|s| s.via == "via1").unwrap();
            // The window holds this week; the totals hold the year.
            assert_eq!((s.rx, s.tx), (30, 3));
            assert_eq!((s.total_rx, s.total_tx), (37, 3));
            assert_eq!(s.first_hour, Some(now - 24 * 365));
            // Both recent hours land in one bucket, aligned to a multiple of 3.
            let b: Vec<_> = s.buckets.iter().map(|b| (b.hour, b.rx)).collect();
            assert!(b.len() <= 2, "{b:?}");
            assert_eq!(b.iter().map(|(_, rx)| rx).sum::<u64>(), 30);
            assert!(b.iter().all(|(h, _)| h % 3 == 0), "{b:?}");

            // Asking for ten years of a store that holds one hour is one hour
            // of hourly columns, not ten years folded into a single bar.
            let all = history(3650, None);
            assert_eq!(all.from_hour, now - 24 * 365);
            assert_eq!(all.bucket_hours, (24 * 365 + 1u64).div_ceil(COLUMNS));
        });
    }

    /// Under an hour the answer comes out of the minute ring, indexed in
    /// minutes: the store has no row finer than an hour, and a 5m window there
    /// is one bar.
    #[test]
    fn minute_history_reads_the_ring_and_says_its_unit() {
        let via = "wss://minutes.test";
        let t = register(via);
        t.bytes
            .tx
            .fetch_add(42, std::sync::atomic::Ordering::Relaxed);
        let h = history_mins(480);
        assert_eq!(h.unit_secs, 60);
        // Clamped to when this process started counting, not to the 8h asked.
        assert!(h.from_hour * 60 >= now_secs() - 300, "{}", h.from_hour);
        let s = h.series.iter().find(|s| s.via == via).unwrap();
        assert_eq!((s.rx, s.tx), (0, 42));
        assert_eq!(s.buckets.iter().map(|b| b.tx).sum::<u64>(), 42);
    }

    #[test]
    fn registry_hands_back_the_same_counters() {
        let a = register("wss://p1.test");
        a.bytes
            .rx
            .fetch_add(7, std::sync::atomic::Ordering::Relaxed);
        let b = register("wss://p1.test");
        assert_eq!(b.bytes.snapshot(), (7, 0));
        assert!(snapshot()
            .iter()
            .any(|p| p.via == "wss://p1.test" && p.rx == 7));
    }
}
