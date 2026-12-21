use std::collections::HashMap;
use std::time::Duration;

use tokio::time::Instant;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::http_backend::NotificationScope;

const RETIREMENT_TTL: Duration = Duration::from_secs(2 * 60 * 60);

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum AlertKind {
    Question,
    Done,
}

impl AlertKind {
    pub fn from_done(done: bool) -> Self {
        if done {
            Self::Done
        } else {
            Self::Question
        }
    }

    pub fn wire(self) -> &'static str {
        match self {
            Self::Question => "question",
            Self::Done => "done",
        }
    }
}

pub async fn fetch_scope(target: &crate::client::Target) -> Option<NotificationScope> {
    tokio::time::timeout(
        Duration::from_millis(300),
        crate::client::get_json(target, "/api/internal/notification-scope"),
    )
    .await
    .ok()
    .and_then(Result::ok)
}

pub fn short_tty(tty: &str) -> &str {
    tty.rsplit('/').next().unwrap_or(tty)
}

fn digest(value: &str) -> String {
    URL_SAFE_NO_PAD.encode(&Sha256::digest(value.as_bytes())[..12])
}

fn pane_kind(tty: &str, kind: AlertKind) -> String {
    digest(&format!("{}\n{}", short_tty(tty), kind.wire()))
}

fn id(scope: &str, tty: &str, kind: AlertKind, random: [u8; 16]) -> String {
    format!(
        "n1:{}:{}:{}",
        digest(scope),
        pane_kind(tty, kind),
        URL_SAFE_NO_PAD.encode(random)
    )
}

fn id_parts(id: &str) -> Option<(&str, &str)> {
    let (scope, tail) = id.strip_prefix("n1:")?.split_once(':')?;
    let (pane_kind, random) = tail.split_once(':')?;
    (scope.len() == 16
        && pane_kind.len() == 16
        && random.len() == 22
        && [scope, pane_kind, random]
            .into_iter()
            .all(|part| URL_SAFE_NO_PAD.decode(part).is_ok()))
    .then_some((scope, pane_kind))
}

pub fn matches_id(id: &str, scope: &str, tty: &str, kind: AlertKind) -> bool {
    id_parts(id).is_some_and(|(herd, pane)| herd == digest(scope) && pane == pane_kind(tty, kind))
}

pub fn belongs_to(id: &str, scope: &str) -> bool {
    id_parts(id).is_some_and(|(herd, _)| herd == digest(scope))
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Occurrence {
    pub occurrence_id: String,
    pub scope: String,
    pub tty: String,
    pub kind: AlertKind,
}

fn mint(scope: &str, tty: &str, kind: AlertKind) -> Occurrence {
    Occurrence {
        occurrence_id: id(scope, tty, kind, aih_ohttp::rand_bytes()),
        scope: scope.into(),
        tty: tty.into(),
        kind,
    }
}

struct Entry {
    occurrence: Option<Occurrence>,
    eligible: bool,
}

#[derive(Default)]
pub struct Ledger {
    scope: Option<NotificationScope>,
    active: HashMap<AlertKind, HashMap<String, Entry>>,
    retired: HashMap<String, Instant>,
    scanned: bool,
}

impl Ledger {
    pub fn observe_scope(&mut self, scope: NotificationScope) -> Vec<Occurrence> {
        let mut replay = Vec::new();
        for (&kind, panes) in &mut self.active {
            for (tty, entry) in panes {
                if entry.occurrence.is_none() {
                    let occurrence = mint(&scope.scope, tty, kind);
                    replay.push(occurrence.clone());
                    entry.occurrence = Some(occurrence);
                }
            }
        }
        self.scope = Some(scope);
        replay
    }

    pub fn needs_scope(&self) -> bool {
        self.scope.is_none()
            || self
                .active
                .values()
                .any(|panes| panes.values().any(|entry| entry.occurrence.is_none()))
    }

    pub fn finish_scan(&mut self) {
        self.scanned = true;
        self.retired
            .retain(|_, retired| retired.elapsed() < RETIREMENT_TTL);
    }

    pub fn rise(
        &mut self,
        tty: &str,
        kind: AlertKind,
        scope_available: bool,
    ) -> Option<Occurrence> {
        let entry = self.active.entry(kind).or_default().entry(tty.into());
        entry
            .or_insert_with(|| Entry {
                occurrence: self
                    .scope
                    .as_ref()
                    .filter(|_| scope_available)
                    .map(|scope| mint(&scope.scope, tty, kind)),
                eligible: true,
            })
            .occurrence
            .clone()
    }

    pub fn current(&self, tty: &str, kind: AlertKind) -> Option<&Occurrence> {
        self.active.get(&kind)?.get(tty)?.occurrence.as_ref()
    }

    pub fn can_send(&self, occurrence: &Occurrence) -> bool {
        self.active
            .get(&occurrence.kind)
            .and_then(|panes| panes.get(&occurrence.tty))
            .is_some_and(|entry| {
                entry.eligible
                    && entry
                        .occurrence
                        .as_ref()
                        .is_some_and(|current| current.occurrence_id == occurrence.occurrence_id)
            })
    }

    pub fn retire(&mut self, tty: &str, kind: AlertKind, ended: bool) -> Option<Occurrence> {
        let panes = self.active.get_mut(&kind)?;
        let entry = panes.get_mut(tty)?;
        let retired = std::mem::replace(&mut entry.eligible, false)
            .then(|| entry.occurrence.clone())
            .flatten();
        if ended {
            panes.remove(tty);
        }
        if let Some(occurrence) = &retired {
            self.retired
                .insert(occurrence.occurrence_id.clone(), Instant::now());
        }
        retired
    }

    pub fn has_eligible(&self) -> Option<bool> {
        self.scanned.then(|| {
            self.active
                .values()
                .any(|panes| panes.values().any(|entry| entry.eligible))
        })
    }

    pub fn remove_stale(&self, ids: &[String]) -> Option<Vec<String>> {
        let scope = self.scope.as_ref().filter(|_| self.scanned)?;
        let current = digest(&scope.scope);
        let local = scope.local_scope.as_deref().map(digest);
        let mut eligible = HashMap::new();
        for (&kind, panes) in &self.active {
            for (tty, entry) in panes {
                if entry.eligible {
                    let key = pane_kind(tty, kind);
                    let exact = entry
                        .occurrence
                        .as_ref()
                        .map(|item| item.occurrence_id.as_str());
                    eligible.insert(key, exact);
                }
            }
        }
        Some(
            ids.iter()
                .filter(|id| {
                    let Some((herd, pane)) = id_parts(id) else {
                        return false;
                    };
                    if herd != current && local.as_deref() != Some(herd) {
                        return false;
                    }
                    if eligible.get(pane).copied().flatten() == Some(id.as_str()) {
                        return false;
                    }
                    self.retired
                        .get(*id)
                        .is_some_and(|at| at.elapsed() < RETIREMENT_TTL)
                        || !eligible.contains_key(pane)
                })
                .cloned()
                .collect(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HERD: &str = "0123456789abcdef0123456789abcdef";
    const LOCAL: &str = "local-000102030405060708090a0b0c0d0e0f";
    const QUESTION: AlertKind = AlertKind::Question;

    fn scope() -> NotificationScope {
        NotificationScope {
            scope: HERD.into(),
            local_scope: Some(LOCAL.into()),
        }
    }

    #[test]
    fn occurrence_ids_match_the_routing_and_local_vectors() {
        let bytes = std::array::from_fn(|i| i as u8);
        assert_eq!(
            id(HERD, "/dev/ttys004", QUESTION, bytes),
            "n1:PrG9Q5lH63YpmOVm:UveKYt2mOOqbM_15:AAECAwQFBgcICQoLDA0ODw"
        );
        assert_eq!(
            id(LOCAL, "ttys004", QUESTION, bytes),
            "n1:Aiv2PUoVmgb72Z2H:UveKYt2mOOqbM_15:AAECAwQFBgcICQoLDA0ODw"
        );
    }

    #[test]
    fn retiring_an_occurrence_cannot_clear_the_next_edge() {
        let mut ledger = Ledger::default();
        ledger.observe_scope(scope());
        let tty = "/dev/ttys004";
        let a = ledger.rise(tty, QUESTION, true).unwrap();
        assert!(ledger.can_send(&a));
        assert!(ledger.remove_stale(&[a.occurrence_id.clone()]).is_none());
        ledger.finish_scan();
        assert_eq!(
            ledger.retire(tty, QUESTION, false).unwrap().occurrence_id,
            a.occurrence_id
        );
        assert!(ledger.retire(tty, QUESTION, true).is_none());
        let b = ledger.rise(tty, QUESTION, true).unwrap();
        assert!(!ledger.can_send(&a));
        assert!(ledger.can_send(&b));
        assert_eq!(
            ledger.remove_stale(&[a.occurrence_id.clone(), b.occurrence_id]),
            Some(vec![a.occurrence_id])
        );
    }

    #[tokio::test(start_paused = true)]
    async fn expired_retirements_use_the_same_rule_as_unknown_ids() {
        let mut ledger = Ledger::default();
        ledger.observe_scope(scope());
        let tty = "/dev/ttys004";
        let previous = ledger.rise(tty, QUESTION, true).unwrap().occurrence_id;
        ledger.retire(tty, QUESTION, true);
        ledger.rise(tty, QUESTION, true);
        ledger.finish_scan();
        assert_eq!(
            ledger.remove_stale(std::slice::from_ref(&previous)),
            Some(vec![previous.clone()])
        );
        tokio::time::advance(RETIREMENT_TTL).await;
        ledger.finish_scan();
        assert_eq!(
            ledger.remove_stale(std::slice::from_ref(&previous)),
            Some(vec![])
        );
        ledger.retire(tty, QUESTION, true);
        assert_eq!(
            ledger.remove_stale(std::slice::from_ref(&previous)),
            Some(vec![previous.clone()])
        );
    }

    #[test]
    fn restart_preserves_pending_local_occurrence_and_removes_only_orphans() {
        let pending = id(LOCAL, "ttys004", QUESTION, [1; 16]);
        let orphan = id(HERD, "ttys005", QUESTION, [2; 16]);
        let other = id("another herd", "ttys005", QUESTION, [3; 16]);
        let mut ledger = Ledger::default();
        ledger.observe_scope(scope());
        ledger.rise("/dev/ttys004", QUESTION, true);
        ledger.finish_scan();
        assert_eq!(
            ledger.remove_stale(&[pending.clone(), orphan.clone(), other]),
            Some(vec![orphan])
        );
        ledger.retire("/dev/ttys004", QUESTION, true);
        assert_eq!(ledger.remove_stale(&[pending.clone()]), Some(vec![pending]));
    }
}
