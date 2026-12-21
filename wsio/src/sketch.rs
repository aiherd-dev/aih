//! DDSketch's logarithmic mapping, shared by both ends of the tunnel.
//!
//! Lives here for the same reason the byte counters do: the herd and the relay
//! measure the same requests from opposite sides, and a number is only
//! comparable if both used the same bucket edges. `ALPHA` *is* the meaning of a
//! bucket index — two copies of this constant is two copies of the data's
//! definition, drifting apart silently.
//!
//! **Buckets, not samples, and never a stored percentile.** Bucket counts
//! *add*, so a week folds into daily columns by summing them and the percentile
//! is computed at read time from whatever range was asked for. Averaging stored
//! percentiles — the obvious alternative — is arithmetically meaningless and
//! hides exactly the tail it is asked about.
//!
//! The edges are DDSketch's (Masson, Rim, Lee, VLDB 2019): bucket `i` holds
//! `(γ^(i-1), γ^i]` with `γ = (1+α)/(1-α)`, and answers with `2γ^i/(γ+1)`,
//! which is within α of *every* value that bucket can hold. That is the reason
//! to prefer it over hand-picked decade edges (a 1-2-5 series is ~43% worst
//! case, rescued only by interpolating inside the bucket — an assumption about
//! the distribution, not a bound): at α = 5% the answer at any quantile, at any
//! magnitude, is within 5% of the true one, and that holds after merging an
//! arbitrary number of hours.
//!
//! Not taken from DDSketch: its bin-collapsing. That bounds a sketch held in
//! memory forever; both callers here hold a fixed `NB` slots and clamp, which
//! costs a known amount and loses only the tail past the last edge.

/// The relative-error guarantee, and the bucket growth factor it implies. Both
/// are part of the stored data's meaning: change α and every bucket index
/// already written means something else.
pub const ALPHA: f64 = 0.05;
const GAMMA: f64 = (1.0 + ALPHA) / (1.0 - ALPHA);

/// Enough buckets for 1 µs to ~60 s at α = 5%; anything slower clamps into the
/// last one.
pub const NB: usize = 180;

/// Which bucket a duration falls in: `ceil(log_γ(v))`, DDSketch's logarithmic
/// mapping. Sub-microsecond lands in bucket 0 with `0` itself.
pub fn bucket_index(us: u64) -> usize {
    if us == 0 {
        return 0;
    }
    let i = ((us as f64).ln() / GAMMA.ln()).ceil() as i64;
    i.clamp(0, NB as i64 - 1) as usize
}

/// What a bucket answers with: the value that is within α of everything the
/// bucket can hold. Microseconds, and deliberately not rounded to whole ones —
/// the guarantee is tight at the bucket's edges, so even ±0.5 µs of rounding
/// breaks it at small magnitudes. Never 0: a percentile landing in the first
/// bucket is still a real request, and a log-scaled chart cannot plot zero.
pub fn value_of(i: usize) -> f64 {
    (2.0 * GAMMA.powi(i as i32) / (GAMMA + 1.0)).max(1.0)
}

/// The percentile in microseconds. Merging first and reading after is the whole
/// point: `counts` may be one hour or a fortnight of them summed, and the
/// answer is within α either way — the guarantee survives the merge, which is
/// what a stored percentile could never do.
pub fn percentile(counts: &[u64], p: f64) -> f64 {
    let total: u64 = counts.iter().sum();
    if total == 0 {
        return 0.0;
    }
    let want = (total as f64 * p).ceil().max(1.0) as u64;
    let mut seen = 0u64;
    for (i, &n) in counts.iter().enumerate() {
        if n == 0 {
            continue;
        }
        if seen + n >= want {
            return value_of(i);
        }
        seen += n;
    }
    value_of(counts.len() - 1)
}

/// What one request did. Every request lands in exactly one of these, and in
/// exactly one latency bucket, so the three counts sum to the bucket's total.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Outcome {
    Ok,
    Failed,
    Timeout,
}

/// A request is slow enough to call timed out at this point. Nothing enforces
/// it — it is a line on the graph, not a deadline, and the routes that are
/// *meant* to sit (the pairing long-poll, SSE) are excluded before they get
/// here.
pub const SLOW_US: u64 = 10_000_000;

/// What a finished request counts as. Status first: a 504 that came back fast
/// is still a timeout, and a 500 is a failure however quick it was.
pub fn classify(status: u16, us: u64) -> Outcome {
    match status {
        408 | 504 => Outcome::Timeout,
        s if s >= 500 => Outcome::Failed,
        _ if us >= SLOW_US => Outcome::Timeout,
        _ => Outcome::Ok,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The guarantee itself, which is the only thing worth testing here: every
    /// value a bucket can hold is within α of what the bucket answers with.
    #[test]
    fn every_bucket_answers_within_alpha() {
        for us in [1u64, 7, 100, 999, 12_345, 1_000_000, 59_000_000] {
            let v = value_of(bucket_index(us));
            let err = (v - us as f64).abs() / us as f64;
            assert!(err <= ALPHA, "{us} µs answered {v} µs, off by {err}");
        }
    }

    #[test]
    fn percentiles_come_off_the_merged_histogram() {
        let mut counts = vec![0u64; NB];
        for us in [100u64, 200, 300, 400, 100_000] {
            counts[bucket_index(us)] += 1;
        }
        // p99 has to land in the slow bucket, not be averaged away by the four
        // fast ones.
        let p99 = percentile(&counts, 0.99);
        assert!((p99 - 100_000.0).abs() / 100_000.0 <= ALPHA, "p99 {p99}");
        let p50 = percentile(&counts, 0.50);
        assert!((p50 - 300.0).abs() / 300.0 <= ALPHA, "p50 {p50}");
    }

    #[test]
    fn nothing_measured_is_not_a_fast_request() {
        assert_eq!(percentile(&vec![0; NB], 0.5), 0.0);
    }

    #[test]
    fn status_beats_duration() {
        assert_eq!(classify(504, 1), Outcome::Timeout);
        assert_eq!(classify(500, 1), Outcome::Failed);
        assert_eq!(classify(200, SLOW_US), Outcome::Timeout);
        assert_eq!(classify(200, 1), Outcome::Ok);
    }
}
