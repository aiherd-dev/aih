//! How long requests take, by way out, kept as an hour of DDSketch per
//! transport.
//!
//! Sits beside `traffic`: same store, same hourly grain, same `via` keys, so
//! the latency graph lines up column-for-column with the bytes graph.
//!
//! **Buckets, not samples, and never a stored percentile.** Each hour holds a
//! count per log-spaced latency bucket, which is the whole trick: bucket counts
//! *add*, so a week folds into daily columns by summing them, and the
//! percentile is computed at read time from whatever range was asked for.
//! Averaging stored percentiles — the obvious alternative — is arithmetically
//! meaningless and hides exactly the tail it is asked about.
//!
//! The bucket edges, the percentile read and the outcome classes are
//! `wsio::sketch` — shared with the relay, which histograms the same requests
//! from the other side (`proxy/src/stats.rs`). A bucket index only means
//! something against one α, so there is exactly one place it is set.
//!
//! Failed and timed-out requests are counted *within* their bucket rather than
//! beside the histogram, so the graph can say not just how many failed but
//! whether the failures were the slow ones.
//!
//! A request that never completes at all is invisible here — nothing returns to
//! measure. That class of trouble is the `connlog`'s.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use serde::Serialize;
use tracing::warn;
use typeshare::typeshare;

use crate::traffic::{db, now_secs, COLUMNS};

pub use wsio::sketch::{bucket_index, classify, percentile, value_of, Outcome, ALPHA, NB, SLOW_US};

#[derive(Clone, Copy, Default)]
struct Cell {
    count: u64,
    failed: u64,
    timeout: u64,
}

/// One transport's current hour. Deliberately not a ring: reads come out of
/// the store, so the only thing memory has to hold is the hour being filled.
struct Hist {
    hour: u64,
    cells: Vec<Cell>,
}

type Registry = Mutex<HashMap<String, Arc<Mutex<Hist>>>>;

fn registry() -> &'static Registry {
    static R: OnceLock<Registry> = OnceLock::new();
    R.get_or_init(|| Mutex::new(HashMap::new()))
}

fn hist(via: &str) -> Arc<Mutex<Hist>> {
    let mut reg = registry().lock().unwrap();
    if let Some(h) = reg.get(via) {
        return h.clone();
    }
    let hour = now_secs() / 3600;
    // Loaded, not zeroed: a restart mid-hour would otherwise overwrite the
    // hour's rows with only the requests served since the restart.
    let h = Arc::new(Mutex::new(Hist {
        hour,
        cells: load(via, hour),
    }));
    reg.insert(via.to_string(), h.clone());
    h
}

/// Close the hour that just ended before opening the next one — the minute
/// tick may be up to a minute behind, and those requests belong to the hour
/// they happened in.
fn roll(via: &str, h: &mut Hist, hour: u64) {
    if hour == h.hour {
        return;
    }
    flush(via, h.hour, &h.cells);
    h.cells = vec![Cell::default(); NB];
    h.hour = hour;
}

/// Record one finished request. `us` is wall clock from the first byte of the
/// request to the response's headers.
pub fn record(via: &str, us: u64, outcome: Outcome) {
    let hour = now_secs() / 3600;
    let h = hist(via);
    let mut h = h.lock().unwrap();
    roll(via, &mut h, hour);
    let cell = &mut h.cells[bucket_index(us)];
    cell.count += 1;
    match outcome {
        Outcome::Ok => {}
        Outcome::Failed => cell.failed += 1,
        Outcome::Timeout => cell.timeout += 1,
    }
}

/// Write every transport's current hour back. Called from `traffic`'s minute
/// tick, so there is one sampler for both stores.
pub fn flush_all() {
    let hour = now_secs() / 3600;
    let all: Vec<(String, Arc<Mutex<Hist>>)> = registry()
        .lock()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    for (via, h) in all {
        let mut h = h.lock().unwrap();
        roll(&via, &mut h, hour);
        flush(&via, h.hour, &h.cells);
    }
}

/// Its own table: the bucket integer used to be an index into a hand-picked
/// 1-2-5 edge list, and reading those rows as DDSketch indices would silently
/// report nonsense. The old table is dropped rather than migrated — the two
/// mappings do not convert, and it only ever held a few hours.
fn table(c: &rusqlite::Connection) -> bool {
    let _ = c.execute("DROP TABLE IF EXISTS latency", []);
    c.execute(
        "CREATE TABLE IF NOT EXISTS latency_dd (
           via     TEXT    NOT NULL,
           hour    INTEGER NOT NULL,
           bucket  INTEGER NOT NULL,
           count   INTEGER NOT NULL,
           failed  INTEGER NOT NULL,
           timeout INTEGER NOT NULL,
           PRIMARY KEY (via, hour, bucket)
         ) WITHOUT ROWID",
        [],
    )
    .is_ok()
}

/// This hour's counts as already stored, so a restart mid-hour resumes it.
fn load(via: &str, hour: u64) -> Vec<Cell> {
    let mut cells = vec![Cell::default(); NB];
    let Some(c) = db() else { return cells };
    if !table(&c) {
        return cells;
    }
    let Ok(mut q) = c.prepare(
        "SELECT bucket, count, failed, timeout FROM latency_dd WHERE via = ?1 AND hour = ?2",
    ) else {
        return cells;
    };
    let rows = q.query_map((via, hour as i64), |r| {
        Ok((
            r.get::<_, i64>(0)? as usize,
            r.get::<_, i64>(1)? as u64,
            r.get::<_, i64>(2)? as u64,
            r.get::<_, i64>(3)? as u64,
        ))
    });
    if let Ok(rows) = rows {
        for (b, count, failed, timeout) in rows.flatten() {
            if b < NB {
                cells[b] = Cell {
                    count,
                    failed,
                    timeout,
                };
            }
        }
    }
    cells
}

/// The hour's counts, not a delta, so a rewrite is idempotent and a missed
/// minute costs nothing — same contract as the traffic rows.
fn flush(via: &str, hour: u64, cells: &[Cell]) {
    let Some(c) = db() else { return };
    if !table(&c) {
        return;
    }
    for (b, cell) in cells.iter().enumerate() {
        if cell.count == 0 {
            continue;
        }
        if let Err(e) = c.execute(
            "INSERT INTO latency_dd (via, hour, bucket, count, failed, timeout)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT (via, hour, bucket) DO UPDATE SET
               count = excluded.count, failed = excluded.failed, timeout = excluded.timeout",
            (
                via,
                hour as i64,
                b as i64,
                cell.count as i64,
                cell.failed as i64,
                cell.timeout as i64,
            ),
        ) {
            warn!(%via, "latency db write: {e}");
            return;
        }
    }
}

/// One column of the graph: what the requests in this bucket of time did, and
/// how long they took.
#[derive(Serialize, Default)]
#[typeshare]
pub struct LatencyBucketJson {
    /// The column's first hour, as in `TrafficHourJson`.
    #[typeshare(serialized_as = "I54")]
    pub hour: u64,
    #[typeshare(serialized_as = "I54")]
    pub count: u64,
    #[typeshare(serialized_as = "I54")]
    pub failed: u64,
    #[typeshare(serialized_as = "I54")]
    pub timeout: u64,
    /// Microseconds, read off the merged histogram for exactly this column,
    /// each within `alpha` of the true one.
    pub p50: f64,
    pub p90: f64,
    pub p99: f64,
}

#[derive(Serialize)]
#[typeshare]
pub struct LatencySeriesJson {
    pub via: String,
    /// Totals over the window asked for.
    #[typeshare(serialized_as = "I54")]
    pub count: u64,
    #[typeshare(serialized_as = "I54")]
    pub failed: u64,
    #[typeshare(serialized_as = "I54")]
    pub timeout: u64,
    /// Percentiles over the whole window, µs: the histogram of every column
    /// merged first, then read — so they describe the same population as
    /// `count`. A per-column percentile describes only its column, and the
    /// current hour's column can be three health pings answering in
    /// microseconds; quoting that next to the window's request count is how a
    /// relay once read "p50 10 µs".
    pub p50: f64,
    pub p90: f64,
    pub p99: f64,
    /// Oldest to newest. Columns that served nothing are absent, not zero.
    pub buckets: Vec<LatencyBucketJson>,
}

#[derive(Serialize)]
#[typeshare]
pub struct LatencyHistoryJson {
    #[typeshare(serialized_as = "I54")]
    pub bucket_hours: u64,
    #[typeshare(serialized_as = "I54")]
    pub from_hour: u64,
    /// The relative-error guarantee every number here carries: a percentile is
    /// within this fraction of the true one. A UI drawing the distribution
    /// itself gets the bucket bounds from it — bucket `i` is `(γ^(i-1), γ^i]`
    /// with `γ = (1+α)/(1-α)`.
    pub alpha: f64,
    pub series: Vec<LatencySeriesJson>,
}

/// `days` back from now, bucketed the way `traffic::history` buckets it, so the
/// two graphs share an x axis. Read out of the store rather than the ring, so
/// it can answer for months the ring never held.
pub fn history(days: u64, bucket: Option<u64>) -> LatencyHistoryJson {
    crate::traffic::flush_all();
    flush_all();
    let now = now_secs() / 3600;
    let asked = now.saturating_sub(days.saturating_mul(24).saturating_sub(1));
    let mut out = LatencyHistoryJson {
        bucket_hours: bucket.unwrap_or(1).max(1),
        from_hour: asked,
        alpha: ALPHA,
        series: Vec::new(),
    };
    let Some(c) = db() else { return out };
    if !table(&c) {
        return out;
    }
    let first: u64 = c
        .query_row("SELECT COALESCE(MIN(hour), 0) FROM latency_dd", [], |r| {
            Ok(r.get::<_, i64>(0)? as u64)
        })
        .unwrap_or(0);
    let from = if first == 0 { asked } else { asked.max(first) };
    let bucket = bucket
        .unwrap_or_else(|| (now - from + 1).div_ceil(COLUMNS))
        .max(1) as i64;
    out.from_hour = from;
    out.bucket_hours = bucket as u64;

    // Summed in SQL down to (via, column, latency bucket); the percentile is
    // taken from that sum, never from the hours individually.
    let Ok(mut q) = c.prepare(
        "SELECT via, hour / ?1 * ?1 AS b, bucket, SUM(count), SUM(failed), SUM(timeout)
           FROM latency_dd WHERE hour >= ?2
          GROUP BY via, b, bucket ORDER BY b",
    ) else {
        return out;
    };
    let rows = q.query_map((bucket, from as i64), |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, i64>(1)? as u64,
            r.get::<_, i64>(2)? as usize,
            r.get::<_, i64>(3)? as u64,
            r.get::<_, i64>(4)? as u64,
            r.get::<_, i64>(5)? as u64,
        ))
    });
    // via -> column -> (histogram, failed, timeout)
    let mut by_via: HashMap<String, Vec<(u64, [u64; NB], u64, u64)>> = HashMap::new();
    if let Ok(rows) = rows {
        for (via, hour, b, count, failed, timeout) in rows.flatten() {
            if b >= NB {
                continue;
            }
            let cols = by_via.entry(via).or_default();
            let col = match cols.iter_mut().find(|c| c.0 == hour) {
                Some(c) => c,
                None => {
                    cols.push((hour, [0; NB], 0, 0));
                    cols.last_mut().unwrap()
                }
            };
            col.1[b] += count;
            col.2 += failed;
            col.3 += timeout;
        }
    }
    out.series = by_via
        .into_iter()
        .map(|(via, cols)| {
            let mut s = LatencySeriesJson {
                via,
                count: 0,
                failed: 0,
                timeout: 0,
                p50: 0.0,
                p90: 0.0,
                p99: 0.0,
                buckets: Vec::new(),
            };
            let mut window = [0u64; NB];
            for (hour, counts, failed, timeout) in cols {
                let count: u64 = counts.iter().sum();
                s.count += count;
                s.failed += failed;
                s.timeout += timeout;
                for (w, c) in window.iter_mut().zip(counts.iter()) {
                    *w += c;
                }
                s.buckets.push(LatencyBucketJson {
                    hour,
                    count,
                    failed,
                    timeout,
                    p50: percentile(&counts, 0.50),
                    p90: percentile(&counts, 0.90),
                    p99: percentile(&counts, 0.99),
                });
            }
            s.p50 = percentile(&window, 0.50);
            s.p90 = percentile(&window, 0.90);
            s.p99 = percentile(&window, 0.99);
            s.buckets.sort_by_key(|b| b.hour);
            s
        })
        .collect();
    out.series.sort_by(|a, b| b.count.cmp(&a.count));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buckets_climb_with_the_value_and_stop_at_the_last_one() {
        assert_eq!(bucket_index(0), 0);
        assert_eq!(bucket_index(1), 0);
        assert!(bucket_index(1_000) < bucket_index(1_000_000));
        // Past the top of the range everything shares the overflow bucket.
        assert_eq!(bucket_index(u64::MAX), NB - 1);
        assert_eq!(bucket_index(1_000_000_000_000), NB - 1);
    }

    /// The reason this is DDSketch and not a hand-picked edge list: whatever
    /// value goes in, the answer that comes back is within α of it — at every
    /// magnitude, not just where the edges happened to be dense.
    #[test]
    fn every_bucket_answers_within_alpha_of_what_it_swallowed() {
        let mut v = 1u64;
        while v < 50_000_000 {
            let mut counts = vec![0u64; NB];
            counts[bucket_index(v)] = 1;
            let got = percentile(&counts, 0.5);
            let err = (got - v as f64).abs() / v as f64;
            assert!(err <= ALPHA, "{v} µs answered {got}, off by {err}");
            v = v * 7 / 5 + 1;
        }
    }

    /// The claim the whole design rests on: a percentile read off summed
    /// buckets is the answer for the merged population, so a week can be
    /// folded into daily columns before the percentile is taken.
    #[test]
    fn summing_two_hours_is_the_same_as_one_hour_of_both() {
        let mut merged = vec![0u64; NB];
        merged[bucket_index(1_000)] = 10;
        merged[bucket_index(100_000)] = 10;
        // Half fast, half slow: the median sits in the fast bucket and the p90
        // in the slow one, both within α of the values that made them.
        assert!((950.0..=1_050.0).contains(&percentile(&merged, 0.5)));
        assert!((95_000.0..=105_000.0).contains(&percentile(&merged, 0.9)));
    }

    /// One slow request in a hundred is exactly what a p99 is for.
    #[test]
    fn the_tail_survives_the_bucketing() {
        let mut counts = vec![0u64; NB];
        counts[bucket_index(1_500)] = 99;
        counts[bucket_index(3_000_000)] = 1;
        assert!((1_425.0..=1_575.0).contains(&percentile(&counts, 0.5)));
        assert!(percentile(&counts, 1.0) >= 2_850_000.0);
    }

    #[test]
    fn outcomes_come_from_the_status_first_then_the_clock() {
        assert_eq!(classify(200, 1_000), Outcome::Ok);
        // A 404 is an answer, not a failure — only the server's own errors are.
        assert_eq!(classify(404, 1_000), Outcome::Ok);
        assert_eq!(classify(500, 1_000), Outcome::Failed);
        assert_eq!(classify(504, 1_000), Outcome::Timeout);
        // Slow enough counts as timed out even though it did answer.
        assert_eq!(classify(200, SLOW_US), Outcome::Timeout);
        // A slow failure is a failure: the status is the more specific fact.
        assert_eq!(classify(500, SLOW_US * 2), Outcome::Failed);
    }

    #[test]
    fn an_empty_histogram_has_no_percentile() {
        assert_eq!(percentile(&vec![0; NB], 0.5), 0.0);
    }

    /// Zero is reserved for "no requests" — a log-scaled chart plots the rest.
    #[test]
    fn a_real_request_never_reads_as_zero() {
        let mut counts = vec![0u64; NB];
        counts[0] = 1000;
        assert!(percentile(&counts, 0.001) >= 1.0);
    }
}
