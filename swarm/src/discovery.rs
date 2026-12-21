//! Bounded XOR contact selection. Contacts are root-certified hints; possession
//! and current admission must be checked before using the advertised origin.
use crate::{admission, bootstrap::Swarm};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const BUCKET_SIZE: usize = 8;
pub const MAX_CONTACTS: usize = 256 * BUCKET_SIZE;
pub const REPLY_CONTACTS: usize = 8;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Contact {
    pub node_id: String,
    pub origin: String,
    pub certificate: String,
}

/// A valid certificate binds the contact's identity and endpoint. This is not
/// a liveness receipt or permission to bypass current revocation policy.
#[derive(Clone)]
pub struct CertifiedContact {
    id: [u8; 32],
    contact: Contact,
    certificate: Vec<u8>,
}
impl CertifiedContact {
    pub fn id(&self) -> [u8; 32] {
        self.id
    }
    pub fn contact(&self) -> &Contact {
        &self.contact
    }
    pub fn certificate(&self) -> &[u8] {
        &self.certificate
    }
}

pub fn unhex(raw: &str, limit: usize) -> Result<Vec<u8>, String> {
    if raw.len() > limit * 2 || raw.len() % 2 != 0 {
        return Err("discovery hex exceeds limit".into());
    }
    raw.as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let digit = |b| match b {
                b'0'..=b'9' => Ok(b - b'0'),
                b'a'..=b'f' => Ok(b - b'a' + 10),
                _ => Err("discovery requires lowercase hex".to_string()),
            };
            Ok(digit(pair[0])? * 16 + digit(pair[1])?)
        })
        .collect()
}

impl Contact {
    pub fn validate(&self, swarm: &Swarm) -> Result<CertifiedContact, String> {
        let id = admission::decode_key(&self.node_id)?;
        if self.origin.len() > 256 || swarm.endpoint(&self.origin)? != self.origin {
            return Err("invalid discovery origin".into());
        }
        let certificate = unhex(&self.certificate, admission::MAX_CERTIFICATE_BYTES)?;
        let cert = admission::verify_certificate(&certificate, swarm)?;
        if admission::node_id(&cert.node_key)? != self.node_id
            || !cert.origins.contains(&self.origin)
            || !cert.roles.contains(&admission::Role::Directory)
        {
            return Err("discovery contact does not match directory permission".into());
        }
        Ok(CertifiedContact {
            id,
            contact: self.clone(),
            certificate,
        })
    }
}

pub fn distance(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    std::array::from_fn(|i| a[i] ^ b[i])
}
fn bucket(local: &[u8; 32], peer: &[u8; 32]) -> Option<u16> {
    distance(local, peer)
        .iter()
        .enumerate()
        .find_map(|(byte, value)| {
            (*value != 0).then(|| (byte * 8) as u16 + value.leading_zeros() as u16)
        })
}

pub struct RoutingTable {
    local: [u8; 32],
    buckets: BTreeMap<u16, Vec<CertifiedContact>>,
}
impl RoutingTable {
    pub fn new(local: [u8; 32]) -> Self {
        Self {
            local,
            buckets: BTreeMap::new(),
        }
    }
    pub fn len(&self) -> usize {
        self.buckets.values().map(Vec::len).sum()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn entries(&self) -> Vec<CertifiedContact> {
        self.iter().cloned().collect()
    }
    pub fn iter(&self) -> impl Iterator<Item = &CertifiedContact> {
        self.buckets.values().flatten()
    }
    pub fn retain(&mut self, mut keep: impl FnMut(&CertifiedContact) -> bool) {
        self.buckets.retain(|_, peers| {
            peers.retain(|p| keep(p));
            !peers.is_empty()
        });
    }
    pub fn insert(&mut self, contact: CertifiedContact) {
        self.insert_replacing(contact, |_| false);
    }
    /// Replace a locally selected stale entry only when this contact needs a
    /// new slot in a full bucket. Otherwise preserve normal XOR selection.
    pub fn insert_replacing(
        &mut self,
        contact: CertifiedContact,
        replace: impl Fn(&CertifiedContact) -> bool,
    ) -> Option<CertifiedContact> {
        let Some(bucket) = bucket(&self.local, &contact.id) else {
            return None;
        };
        let peers = self.buckets.entry(bucket).or_default();
        peers.retain(|peer| peer.id != contact.id);
        let removed = if peers.len() == BUCKET_SIZE {
            peers.iter().rposition(replace).map(|i| peers.remove(i))
        } else {
            None
        };
        peers.push(contact);
        peers.sort_by_key(|peer| distance(&self.local, &peer.id));
        peers.truncate(BUCKET_SIZE);
        removed
    }
    pub fn closest(&self, target: &[u8; 32]) -> Vec<Contact> {
        let mut peers: Vec<_> = self.buckets.values().flatten().collect();
        peers.sort_by_key(|peer| distance(target, &peer.id));
        peers
            .into_iter()
            .take(REPLY_CONTACTS)
            .map(|peer| peer.contact.clone())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn contact(id: [u8; 32]) -> CertifiedContact {
        CertifiedContact {
            id,
            certificate: vec![],
            contact: Contact {
                node_id: admission::hex(&id),
                origin: "http://fixture".into(),
                certificate: String::new(),
            },
        }
    }
    #[test]
    fn replacement_is_confined_to_a_full_bucket_and_never_removes_an_extra_slot_on_refresh() {
        let mut table = RoutingTable::new([0; 32]);
        let id = |tail| {
            let mut id = [0; 32];
            id[0] = 128;
            id[31] = tail;
            id
        };
        for tail in 0..BUCKET_SIZE as u8 {
            table.insert(contact(id(tail)));
        }
        assert!(table
            .insert_replacing(contact(id(100)), |_| false)
            .is_none());
        assert!(!table.entries().iter().any(|p| p.id == id(100)));
        let removed = table
            .insert_replacing(contact(id(100)), |p| p.id == id(2))
            .unwrap();
        assert_eq!(removed.id, id(2));
        assert!(table.entries().iter().any(|p| p.id == id(100)));
        assert_eq!(table.len(), BUCKET_SIZE);
        assert!(table.insert_replacing(contact(id(100)), |_| true).is_none());
        assert_eq!(table.len(), BUCKET_SIZE);
        let mut other = [0; 32];
        other[0] = 64;
        assert!(table.insert_replacing(contact(other), |_| true).is_none());
        assert_eq!(table.len(), BUCKET_SIZE + 1);
        assert!(table.insert_replacing(contact([0; 32]), |_| true).is_none());
        assert_eq!(table.len(), BUCKET_SIZE + 1);
    }

    #[test]
    fn buckets_and_replies_remain_bounded_and_order_independent() {
        let mut a = RoutingTable::new([0; 32]);
        let mut b = RoutingTable::new([0; 32]);
        let ids: Vec<_> = (0..256)
            .flat_map(|bit| {
                (0..32).map(move |tail| {
                    let mut id = [0u8; 32];
                    id[bit / 8] = 128 >> (bit % 8);
                    // Preserve the first differing bit, including near the end.
                    id[31] |= (tail as u8) & ((1u16 << (255 - bit).min(5)) - 1) as u8;
                    id
                })
            })
            .collect();
        for id in &ids {
            a.insert(contact(*id));
        }
        for id in ids.iter().rev() {
            b.insert(contact(*id));
        }
        assert!(a.len() <= MAX_CONTACTS);
        assert!(a.buckets.values().all(|bucket| bucket.len() <= BUCKET_SIZE));
        assert_eq!(a.len(), b.len());
        a.insert(contact([0; 32]));
        for target in [[0; 32], [255; 32], [42; 32]] {
            let peers = a.closest(&target);
            assert_eq!(peers, b.closest(&target));
            assert_eq!(peers.len(), REPLY_CONTACTS);
            let distances: Vec<_> = peers
                .iter()
                .map(|p| distance(&target, &admission::decode_key(&p.node_id).unwrap()))
                .collect();
            assert!(distances.windows(2).all(|w| w[0] < w[1]));
        }
        let before = a.entries();
        a.retain(|p| p.id[0] == 0);
        assert!(a.len() < before.len());
        assert_eq!(a.len(), before.iter().filter(|p| p.id[0] == 0).count());
        assert!(a.entries().iter().all(|p| p.id[0] == 0));
        a.retain(|_| false);
        assert!(a.is_empty());
        assert!(a.buckets.is_empty());
    }
}

pub mod join;
#[cfg(feature = "network")]
pub mod network;
