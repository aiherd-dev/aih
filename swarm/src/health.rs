//! Local path observations, never a cluster-wide verdict about a peer.
//! Callers supply monotonic milliseconds, which also makes failure schedules
//! deterministic in tests. Request retry safety remains the caller's concern.
use std::collections::HashMap;

pub const STABLE_MS: u64 = 30_000;
const INITIAL_COOLDOWN_MS: u64 = 30_000;
const MAX_COOLDOWN_MS: u64 = 600_000;
const MAX_TRACKED: usize = 256;

#[derive(Default, Debug)]
struct Observation {
    failures: u32,
    retry_at: u64,
    success_since: Option<u64>,
    last_success: u64,
    last_event: u64,
    generation: u64,
}

#[derive(Default, Debug)]
pub struct Health {
    observations: HashMap<String, Observation>,
    preferred: Option<String>,
    next_generation: u64,
    preferred_generation: u64,
    /// Different processes should provide different salts to disperse retries.
    salt: u64,
}

impl Health {
    pub fn preferred(&self) -> Option<&str> {
        self.preferred.as_deref()
    }

    pub fn new(salt: u64) -> Self {
        Self {
            salt,
            ..Self::default()
        }
    }

    pub fn attempt(&mut self) -> u64 {
        self.next_generation = self.next_generation.saturating_add(1);
        self.next_generation
    }

    fn observation(&mut self, url: &str) -> &mut Observation {
        if !self.observations.contains_key(url) && self.observations.len() >= MAX_TRACKED {
            if let Some(oldest) = self
                .observations
                .iter()
                .min_by_key(|(_, o)| o.last_event)
                .map(|(u, _)| u.clone())
            {
                self.observations.remove(&oldest);
            }
        }
        self.observations.entry(url.to_string()).or_default()
    }

    pub fn failed(&mut self, url: &str, now: u64, generation: u64) {
        // Bounded deterministic jitter; no RNG or platform clock in the core.
        let hash = url.bytes().fold(self.salt ^ generation, |h, b| {
            h.wrapping_mul(31).wrapping_add(b as u64)
        });
        let o = self.observation(url);
        if generation < o.generation {
            return;
        }
        o.generation = generation;
        o.last_event = now;
        o.failures = o.failures.saturating_add(1);
        let backoff = INITIAL_COOLDOWN_MS
            .saturating_mul(1 << o.failures.saturating_sub(1).min(5))
            .min(MAX_COOLDOWN_MS);
        let jitter = hash % (backoff / 4 + 1);
        o.retry_at = now.saturating_add((backoff + jitter).min(MAX_COOLDOWN_MS));
        o.success_since = None;
        if self.preferred.as_deref() == Some(url) && generation >= self.preferred_generation {
            self.preferred = None;
            self.preferred_generation = generation;
        }
    }

    /// Only call after the caller's success criterion (authenticated herd
    /// response for clients, a completed tunnel handshake for servers).
    pub fn succeeded(&mut self, url: &str, now: u64, generation: u64) -> bool {
        let o = self.observation(url);
        if generation < o.generation {
            return false;
        }
        o.generation = generation;
        o.last_event = now;
        if now.saturating_sub(o.last_success) > STABLE_MS {
            o.success_since = None;
        }
        let since = *o.success_since.get_or_insert(now);
        if now.saturating_sub(since) >= STABLE_MS {
            o.failures = 0;
        }
        o.last_success = now;
        o.retry_at = 0;
        if generation >= self.preferred_generation {
            self.preferred = Some(url.to_string());
            self.preferred_generation = generation;
            true
        } else {
            false
        }
    }

    /// A continuous healthy tunnel can prove stability without per-request
    /// callbacks. It does not undo the failure that follows a dropped tunnel.
    pub fn stable_connection(&mut self, url: &str, duration_ms: u64) {
        if duration_ms >= STABLE_MS {
            self.observation(url).failures = 0;
        }
    }

    pub fn remaining_ms(&self, url: &str, now: u64) -> u64 {
        self.observations
            .get(url)
            .map_or(0, |o| o.retry_at.saturating_sub(now))
    }

    /// Keep healthy preference, then unpenalized candidates, then cooling
    /// candidates. Include the latter so all-down recovery is still possible;
    /// callers bound the whole walk and delay between exhausted walks.
    pub fn order(&self, candidates: impl IntoIterator<Item = String>, now: u64) -> Vec<String> {
        let mut urls = Vec::new();
        for url in candidates {
            if !urls.contains(&url) {
                urls.push(url);
            }
        }
        urls.sort_by_key(|url| {
            let remaining = self.remaining_ms(url, now);
            (
                remaining != 0,
                remaining,
                self.preferred.as_ref() != Some(url),
            )
        });
        urls
    }

    /// A new network invalidates reachability penalties but does not declare
    /// any request successful or erase the history of flapping relays.
    pub fn network_changed(&mut self) {
        for o in self.observations.values_mut() {
            o.retry_at = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn candidates() -> Vec<String> {
        vec!["a".into(), "b".into(), "c".into()]
    }

    #[test]
    fn leaves_a_failed_relay_and_does_not_fail_back_when_it_recovers() {
        let mut h = Health::new(1);
        let a = h.attempt();
        h.succeeded("a", 0, a);
        h.failed("a", 10, a);
        assert_eq!(h.order(candidates(), 11)[0], "b");
        let b = h.attempt();
        h.succeeded("b", 12, b);
        assert_eq!(h.order(candidates(), 1_000_000)[0], "b");
        // An old request finally answers; it cannot replace B's preference.
        h.succeeded("a", 1_000_001, a);
        assert_eq!(h.order(candidates(), 1_000_002)[0], "b");
    }

    #[test]
    fn short_success_does_not_reset_crash_loop_penalty() {
        let mut h = Health::new(5);
        let a = h.attempt();
        h.failed("a", 0, a);
        let first = h.remaining_ms("a", 0);
        let a = h.attempt();
        h.succeeded("a", 40_000, a);
        h.failed("a", 40_010, a);
        assert!(h.remaining_ms("a", 40_010) > first);
        h.stable_connection("a", STABLE_MS);
        let a = h.attempt();
        h.failed("a", 100_000, a);
        assert!(h.remaining_ms("a", 100_000) <= INITIAL_COOLDOWN_MS * 5 / 4);
    }

    #[test]
    fn all_down_still_has_candidates_and_new_network_unblocks_them() {
        let mut h = Health::new(2);
        for u in candidates() {
            let g = h.attempt();
            h.failed(&u, 0, g);
        }
        assert_eq!(h.order(candidates(), 1).len(), 3);
        for u in candidates() {
            assert!(h.remaining_ms(&u, 1) > 0);
        }
        h.network_changed();
        for u in candidates() {
            assert_eq!(h.remaining_ms(&u, 1), 0);
        }
    }

    #[test]
    fn late_failure_cannot_poison_a_new_success_on_same_relay() {
        let mut h = Health::default();
        let old = h.attempt();
        let new = h.attempt();
        h.succeeded("a", 5, new);
        h.failed("a", 6, old);
        assert_eq!(h.remaining_ms("a", 7), 0);
    }

    #[test]
    fn state_is_bounded_under_advertisement_churn() {
        let mut h = Health::default();
        for i in 0..1024 {
            let g = h.attempt();
            h.failed(&i.to_string(), i, g);
        }
        assert_eq!(h.observations.len(), MAX_TRACKED);
    }
}
