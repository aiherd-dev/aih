//! Reservations and health for one herd's concurrent outbound attachments.
//! A handshake is transport readiness; callers still need an authenticated
//! external probe before advertising a location as end-to-end ready.
use crate::health::Health;
use std::collections::HashMap;

#[derive(Clone, Debug)]
pub struct Ticket {
    pub url: String,
    pub generation: u64,
    pub cooling: bool,
}

struct Lease {
    draining: bool,
    generation: u64,
    connected_at: Option<u64>,
    verified_at: Option<u64>,
    last_verified: Option<u64>,
}

pub struct Attachments {
    capacity: usize,
    health: Health,
    leases: HashMap<String, Lease>,
    preferred: Option<String>,
    last_failed: Option<String>,
}

impl Attachments {
    pub fn new(capacity: usize, salt: u64) -> Self {
        Self {
            capacity,
            health: Health::new(salt),
            leases: HashMap::new(),
            preferred: None,
            last_failed: None,
        }
    }

    /// Reserve before dialing, including while waiting out a retry delay.
    pub fn reserve(&mut self, candidates: Vec<String>, now: u64) -> Option<Ticket> {
        if self.leases.len() >= self.capacity {
            return None;
        }
        let eligible: Vec<_> = self
            .health
            .order(candidates, now)
            .into_iter()
            .filter(|u| !self.leases.contains_key(u))
            .collect();
        // Try an alternative before repeating the path that just failed,
        // even when historical penalties leave every candidate cooling. A
        // recovered node with a longer cooldown must get a chance before a
        // fresh blackhole consumes another dial timeout. Pinned/single-node
        // operation still retries its only candidate with bounded backoff.
        let url = eligible
            .iter()
            .find(|u| self.last_failed.as_ref() != Some(u))
            .or_else(|| eligible.first())?
            .clone();
        let ticket = Ticket {
            cooling: self.health.remaining_ms(&url, now) > 0,
            generation: self.health.attempt(),
            url: url.clone(),
        };
        self.leases.insert(
            url,
            Lease {
                draining: false,
                generation: ticket.generation,
                connected_at: None,
                verified_at: None,
                last_verified: None,
            },
        );
        Some(ticket)
    }

    pub fn connected(&mut self, ticket: &Ticket, now: u64) -> bool {
        let Some(lease) = self
            .leases
            .get_mut(&ticket.url)
            .filter(|l| l.generation == ticket.generation)
        else {
            return false;
        };
        lease.connected_at.get_or_insert(now);
        true
    }

    pub fn is_connected(&self, ticket: &Ticket) -> bool {
        self.leases
            .get(&ticket.url)
            .is_some_and(|l| l.generation == ticket.generation && l.connected_at.is_some())
    }

    /// Mark withdrawal and decide under one lock. If both relays drain at
    /// once, only the first may retire against the other's ready path; the
    /// second waits until a non-draining replacement has proved forwarding.
    pub fn retire_for_drain(&mut self, ticket: &Ticket, now: u64) -> bool {
        let Some(lease) = self
            .leases
            .get_mut(&ticket.url)
            .filter(|l| l.generation == ticket.generation)
        else {
            return false;
        };
        lease.draining = true;
        self.leases.iter().any(|(url, l)| {
            url != &ticket.url
                && !l.draining
                && l.last_verified
                    .is_some_and(|t| now.saturating_sub(t) <= 12_000)
        })
    }

    /// Call only after a fresh authenticated round trip through this exact
    /// attachment. A handshake alone must not make a route preferred.
    pub fn verified(&mut self, ticket: &Ticket, now: u64) -> bool {
        let Some(lease) = self
            .leases
            .get_mut(&ticket.url)
            .filter(|l| l.generation == ticket.generation && l.connected_at.is_some())
        else {
            return false;
        };
        lease.verified_at.get_or_insert(now);
        lease.last_verified = Some(now);
        self.health.succeeded(&ticket.url, now, ticket.generation);
        if self.last_failed.as_ref() == Some(&ticket.url) {
            self.last_failed = None;
        }
        if self.preferred.is_none() {
            self.preferred = Some(ticket.url.clone());
        }
        true
    }

    /// An old completion cannot remove a newer reservation for the same URL.
    /// Cancellation releases ownership without recording a network failure.
    pub fn release(&mut self, ticket: &Ticket, now: u64, failed: bool) -> bool {
        if !self
            .leases
            .get(&ticket.url)
            .is_some_and(|l| l.generation == ticket.generation)
        {
            return false;
        }
        let lease = self.leases.remove(&ticket.url).unwrap();
        if failed {
            if let Some(up) = lease.verified_at {
                self.health
                    .stable_connection(&ticket.url, now.saturating_sub(up));
            }
            self.health.failed(&ticket.url, now, ticket.generation);
            self.last_failed = Some(ticket.url.clone());
        }
        if self.preferred.as_ref() == Some(&ticket.url) {
            self.preferred = self
                .leases
                .iter()
                .filter(|(_, l)| l.verified_at.is_some())
                .min_by_key(|(_, l)| l.generation)
                .map(|(u, _)| u.clone());
        }
        true
    }

    pub fn preferred(&self) -> Option<&str> {
        self.preferred.as_deref()
    }

    pub fn verified_routes(&self, now: u64) -> Vec<String> {
        let mut urls: Vec<_> = self
            .leases
            .iter()
            .filter(|(_, l)| {
                l.last_verified
                    .is_some_and(|t| now.saturating_sub(t) <= 12_000)
            })
            .map(|(u, _)| u.clone())
            .collect();
        urls.sort_by_key(|u| (self.preferred.as_ref() != Some(u), u.clone()));
        urls
    }

    /// A dial is a status hint only, never a successful/persistable route.
    pub fn dial_hint(&self) -> Option<&str> {
        self.leases
            .iter()
            .min_by_key(|(_, l)| l.generation)
            .map(|(u, _)| u.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn candidates() -> Vec<String> {
        ["a", "b", "c"].map(str::to_string).into()
    }

    #[test]
    fn simultaneous_drains_preserve_one_path_until_an_alternative_is_verified() {
        let mut a = Attachments::new(2, 1);
        let first = a.reserve(candidates(), 0).unwrap();
        let second = a.reserve(candidates(), 0).unwrap();
        a.connected(&first, 1);
        a.connected(&second, 1);
        a.verified(&first, 2);
        a.verified(&second, 2);
        assert!(a.retire_for_drain(&first, 3));
        assert!(!a.retire_for_drain(&second, 3));
        a.release(&first, 4, true);
        let replacement = a.reserve(candidates(), 5).unwrap();
        a.connected(&replacement, 6);
        assert!(!a.retire_for_drain(&second, 7));
        a.verified(&replacement, 8);
        assert!(a.retire_for_drain(&second, 9));
        assert!(!a.retire_for_drain(&first, 9));
    }

    #[test]
    fn distinct_reservations_and_sticky_promotion() {
        let mut a = Attachments::new(2, 1);
        let first = a.reserve(candidates(), 0).unwrap();
        let second = a.reserve(candidates(), 0).unwrap();
        assert_ne!(first.url, second.url);
        assert!(a.reserve(candidates(), 0).is_none());
        assert_eq!(a.preferred(), None);
        a.connected(&first, 1);
        a.connected(&second, 2);
        assert_eq!(a.preferred(), None);
        a.verified(&first, 3);
        a.verified(&second, 4);
        assert_eq!(a.preferred(), Some("a"));
        a.release(&first, 40_000, true);
        assert_eq!(a.preferred(), Some("b"));
        let replacement = a.reserve(candidates(), 40_001).unwrap();
        assert_eq!(replacement.url, "c");
        a.connected(&replacement, 40_002);
        a.verified(&replacement, 40_003);
        assert_eq!(a.preferred(), Some("b"));
        assert!(a.reserve(candidates(), 1_000_000).is_none());
    }

    #[test]
    fn all_cooling_paths_try_an_alternative_before_repeating_a_fresh_failure() {
        let mut a = Attachments::new(1, 1);
        // A has accumulated a longer penalty than B, but may have recovered.
        for now in [0, 10] {
            let first = a.reserve(vec!["a".into()], now).unwrap();
            a.connected(&first, now);
            a.verified(&first, now);
            a.release(&first, now + 1, true);
        }
        let next = a.reserve(vec!["a".into(), "b".into()], 20).unwrap();
        assert_eq!(next.url, "b");
        a.connected(&next, 20);
        a.verified(&next, 20);
        a.release(&next, 21, true);
        assert!(a.health.remaining_ms("a", 22) > a.health.remaining_ms("b", 22));
        let alternative = a.reserve(vec!["a".into(), "b".into()], 22).unwrap();
        assert_eq!(alternative.url, "a");
        assert!(alternative.cooling);
        // If the alternative also fails, give the other path another chance.
        a.release(&alternative, 23, true);
        assert_eq!(
            a.reserve(vec!["a".into(), "b".into()], 24).unwrap().url,
            "b"
        );
    }

    #[test]
    fn advertised_routes_require_recent_proofs_and_keep_primary_first() {
        let mut a = Attachments::new(2, 1);
        let first = a.reserve(candidates(), 0).unwrap();
        let second = a.reserve(candidates(), 0).unwrap();
        a.connected(&first, 1);
        a.connected(&second, 1);
        assert!(a.verified_routes(1).is_empty());
        a.verified(&second, 2);
        a.verified(&first, 3);
        assert_eq!(a.verified_routes(4), vec!["b", "a"]);
        assert_eq!(a.verified_routes(12_003), vec!["a"]);
        assert!(a.verified_routes(12_004).is_empty());
        a.verified(&second, 12_005);
        assert_eq!(a.verified_routes(12_005), vec!["b"]);
        a.release(&second, 12_006, false);
        assert!(a.verified_routes(12_006).is_empty());
    }

    #[test]
    fn obsolete_callbacks_cannot_remove_replacement() {
        let mut a = Attachments::new(1, 1);
        let old = a.reserve(vec!["a".into()], 0).unwrap();
        a.release(&old, 1, true);
        let new = a.reserve(vec!["a".into()], 2).unwrap();
        assert!(new.cooling);
        a.connected(&new, 3);
        a.verified(&new, 3);
        assert!(!a.connected(&old, 4));
        assert!(!a.verified(&old, 4));
        assert!(!a.release(&old, 4, true));
        assert_eq!(a.preferred(), Some("a"));
    }

    #[test]
    fn pending_standby_is_not_promoted_and_cancellation_is_not_failure() {
        let mut a = Attachments::new(2, 1);
        let first = a.reserve(candidates(), 0).unwrap();
        let second = a.reserve(candidates(), 0).unwrap();
        a.connected(&first, 1);
        a.verified(&first, 1);
        a.connected(&second, 1);
        a.release(&first, 2, true);
        assert_eq!(a.preferred(), None);
        assert_eq!(a.dial_hint(), Some("b"));
        a.release(&second, 3, false);
        let next = a.reserve(candidates(), 4).unwrap();
        assert_eq!(next.url, "b");
        assert!(!next.cooling);
    }
}
