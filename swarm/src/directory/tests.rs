use super::*;
const NOW: u64 = 1_800_000_000;

fn encryption(seed: u8, sequence: u64, expiry: u64) -> (String, Vec<u8>) {
    let keys = aih_ohttp::Keys::derive(&[seed; 32]);
    let (_, public) = aih_ohttp::gen_kem_keypair();
    let blob = aih_ohttp::sign_record(
        &keys,
        &aih_ohttp::Record {
            seq: sequence,
            expiry,
            key_config: aih_ohttp::key_config(1, &public),
        },
    );
    (keys.id(), blob)
}

#[test]
fn encryption_replicas_are_bounded_monotonic_and_keep_floors_after_expiry() {
    let swarm = swarm();
    let kind = Kind::EncryptionRecord;
    let mut cache = Replicas::for_kind(kind, 1);
    let (key, blob) = encryption(3, 10, NOW + 90);
    assert_eq!(
        cache.put(&swarm, &key, blob.clone(), NOW).unwrap(),
        Status::Stored
    );
    assert_eq!(
        cache.put(&swarm, &key, blob.clone(), NOW).unwrap(),
        Status::Stored
    );
    let (_, old) = encryption(3, 9, NOW + 200);
    assert_eq!(
        cache.put(&swarm, &key, old.clone(), NOW).unwrap(),
        Status::Stale
    );
    let (_, conflict) = encryption(3, 10, NOW + 100);
    assert_eq!(
        cache.put(&swarm, &key, conflict, NOW).unwrap(),
        Status::Stale
    );
    let (other, fresh) = encryption(4, 1, NOW + 200);
    assert_eq!(cache.put(&swarm, &other, fresh, NOW).unwrap(), Status::Full);
    assert_eq!(cache.get(&key, NOW), Some(blob));
    assert!(cache.get(&key, NOW + 90).is_none());
    assert_eq!(
        cache.put(&swarm, &key, old, NOW + 100).unwrap(),
        Status::Stale
    );
    let later = NOW + 90 + MAX_RECORD_TTL + 31;
    let (_, fresh) = encryption(4, 2, later + 100);
    assert_eq!(
        cache.put(&swarm, &other, fresh.clone(), later).unwrap(),
        Status::Stored
    );
    assert_eq!(cache.len(), 1);
    assert_eq!(cache.get(&other, later), Some(fresh));
}

#[test]
fn encryption_replicas_reject_invalid_identity_signature_config_and_lifetime() {
    let swarm = swarm();
    let kind = Kind::EncryptionRecord;
    let mut cache = Replicas::for_kind(kind, 1);
    let (key, blob) = encryption(3, 1, NOW + MAX_RECORD_TTL + 30);
    let mut bad = blob.clone();
    bad[45] ^= 1;
    assert!(cache.put(&swarm, &key, bad, NOW).is_err());
    assert!(cache
        .put(&swarm, &"00".repeat(16), blob.clone(), NOW)
        .is_err());
    for expiry in [NOW, NOW - 1, NOW + MAX_RECORD_TTL + 31] {
        let (_, bad) = encryption(3, 2, expiry);
        assert!(cache.put(&swarm, &key, bad, NOW).is_err());
    }
    let keys = aih_ohttp::Keys::derive(&[3; 32]);
    let bad = aih_ohttp::sign_record(
        &keys,
        &aih_ohttp::Record {
            seq: 3,
            expiry: NOW + 100,
            key_config: vec![0; 41],
        },
    );
    assert!(cache.put(&swarm, &key, bad, NOW).is_err());
    assert!(cache
        .put(&swarm, &key, vec![0; MAX_RECORD_BYTES + 1], NOW)
        .is_err());
    assert!(cache.is_empty());
    assert_eq!(
        cache.put(&swarm, &key, blob.clone(), NOW).unwrap(),
        Status::Stored
    );
    assert!(
        cache.get(&key, NOW - 1).is_none(),
        "clock rollback cannot expose an overlong lease"
    );
    assert_eq!(cache.get(&key, NOW), Some(blob));
    assert!(kind.target(&key.to_uppercase()).is_err());
    assert!(kind.target(&"00".repeat(32)).is_err());
    assert!(Kind::Location.target(&key).is_err());
}

#[test]
fn typed_newest_rejects_encryption_conflicts_and_location_wire_stays_unchanged() {
    let swarm = swarm();
    let kind = Kind::EncryptionRecord;
    let (key, a) = encryption(3, 10, NOW + 90);
    let (_, b) = encryption(3, 10, NOW + 100);
    assert!(newest_kind(kind, &swarm, &key, vec![a.clone(), b.clone()], NOW).is_err());
    let (_, latest) = encryption(3, 11, NOW + 100);
    assert_eq!(
        newest_kind(kind, &swarm, &key, vec![a, b, latest.clone()], NOW).unwrap(),
        Some(latest)
    );
    let raw = serde_json::json!({"node": {"version":1,"swarm":swarm.id,"origin":swarm.genesis.bootstrap[0],"role":"directory","nonce":"11".repeat(32),"audience":"22".repeat(32)},"key":"33".repeat(32),"value":null});
    let old: Request = serde_json::from_value(raw.clone()).unwrap();
    assert_eq!(old.kind, Kind::Location);
    assert_eq!(serde_json::to_value(&old).unwrap(), raw);
    assert_eq!(
        old.challenge(&swarm).unwrap().purpose as u8,
        Purpose::DirectoryRead as u8
    );
    let mut record = old;
    record.kind = kind;
    record.key = key;
    assert_eq!(
        record.challenge(&swarm).unwrap().purpose as u8,
        Purpose::RecordRead as u8
    );
    record.value = Some("00".repeat(MAX_RECORD_BYTES + 1));
    assert!(record.challenge(&swarm).is_err());
}

fn swarm() -> Swarm {
    let root = SigningKey::from_bytes(&[1; 32]);
    Swarm::from_bytes(&serde_json::to_vec(&serde_json::json!({
        "version":2, "name":"directory-test", "local_only":true,
        "bootstrap":["http://127.0.0.1:17871"],
        "admission_roots":[admission::hex(root.verifying_key().as_bytes())],
        "release_roots":[admission::hex(SigningKey::from_bytes(&[2;32]).verifying_key().as_bytes())]
    })).unwrap()).unwrap()
}

fn lease(swarm: &Swarm, seed: u8, sequence: u64, issued: u64) -> (String, Vec<u8>) {
    let blob = location::sign(
        &SigningKey::from_bytes(&[seed; 32]),
        &location::Location {
            sequence,
            expiry: issued + 90,
            body: location::Body {
                version: 1,
                swarm: swarm.id.clone(),
                herd: "ab".repeat(16),
                issued,
                min_protocol: 1,
                max_protocol: 1,
                relays: swarm.genesis.bootstrap.clone(),
            },
        },
    )
    .unwrap();
    (location::key_id(&blob).unwrap(), blob)
}

#[test]
fn location_cache_preserves_issued_time_check_after_clock_rollback() {
    let swarm = swarm();
    let (key, blob) = lease(&swarm, 3, 1, NOW + 20);
    let mut cache = Replicas::new(1);
    assert_eq!(
        cache.put(&swarm, &key, blob.clone(), NOW).unwrap(),
        Status::Stored
    );
    assert_eq!(cache.get(&key, NOW), Some(blob));
    assert!(cache.get(&key, NOW - 20).is_none());
}

#[test]
fn replicas_are_bounded_idempotent_monotonic_and_expire() {
    let swarm = swarm();
    let mut store = Replicas::new(1);
    let (key, first) = lease(&swarm, 3, 10, NOW);
    assert_eq!(
        store.put(&swarm, &key, first.clone(), NOW).unwrap(),
        Status::Stored
    );
    assert_eq!(
        store.put(&swarm, &key, first.clone(), NOW).unwrap(),
        Status::Stored
    );
    let (_, older) = lease(&swarm, 3, 9, NOW);
    assert_eq!(store.put(&swarm, &key, older, NOW).unwrap(), Status::Stale);
    let (_, conflict) = lease(&swarm, 3, 10, NOW + 1);
    assert_eq!(
        store.put(&swarm, &key, conflict, NOW).unwrap(),
        Status::Stale
    );
    let (other, blob) = lease(&swarm, 4, 1, NOW);
    assert_eq!(store.put(&swarm, &other, blob, NOW).unwrap(), Status::Full);
    assert_eq!(store.get(&key, NOW), Some(first.clone()));
    assert!(store.get(&key, NOW + 90).is_none());
    assert!(store.put(&swarm, &key, first, NOW + 90).is_err());
    // The floor survives expiry through a maximum lease lifetime plus skew.
    let (_, delayed_old) = lease(&swarm, 3, 9, NOW + 100);
    assert_eq!(
        store.put(&swarm, &key, delayed_old, NOW + 100).unwrap(),
        Status::Stale
    );
    let (_, fresh) = lease(&swarm, 4, 2, NOW + 241);
    assert_eq!(
        store.put(&swarm, &other, fresh.clone(), NOW + 241).unwrap(),
        Status::Stored
    );
    assert_eq!(store.len(), 1);
    assert_eq!(store.get(&other, NOW + 241), Some(fresh));
}

#[test]
fn invalid_foreign_future_and_wrong_key_leases_do_not_consume_capacity() {
    let swarm = swarm();
    let mut store = Replicas::new(1);
    let (key, mut blob) = lease(&swarm, 3, 1, NOW);
    blob[64] ^= 1;
    assert!(store.put(&swarm, &key, blob, NOW).is_err());
    let (_, blob) = lease(&swarm, 3, 1, NOW + 31);
    assert!(store.put(&swarm, &key, blob, NOW).is_err());
    let (_, blob) = lease(&swarm, 3, 1, NOW);
    assert!(store
        .put(&swarm, &"11".repeat(32), blob.clone(), NOW)
        .is_err());
    let mut foreign = swarm.clone();
    foreign.id = "11".repeat(32);
    assert!(store.put(&foreign, &key, blob, NOW).is_err());
    assert!(store.is_empty());
}

fn contact(swarm: &Swarm, seed: u8, operator: u8, domain: &str) -> crate::discovery::Contact {
    let public = admission::hex(
        SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .as_bytes(),
    );
    let origin = format!("http://127.0.0.1:{}", 18000 + u16::from(seed));
    let certificate = admission::sign_certificate(
        &SigningKey::from_bytes(&[1; 32]),
        &admission::Certificate {
            version: 1,
            swarm: swarm.id.clone(),
            sequence: 1,
            issued: NOW,
            expires: NOW + 600,
            node_key: public.clone(),
            operator: format!("{operator:02x}").repeat(32),
            failure_domain: domain.into(),
            origins: vec![origin.clone()],
            roles: vec![Role::Directory],
        },
        swarm,
    )
    .unwrap();
    crate::discovery::Contact {
        node_id: admission::node_id(&public).unwrap(),
        origin,
        certificate: admission::hex(&certificate),
    }
}

#[test]
fn placement_requires_three_independent_operators_and_domains() {
    let swarm = swarm();
    let mut contacts: Vec<_> = (3..11)
        .map(|n| contact(&swarm, n, n, &format!("zone-{n}")))
        .collect();
    let chosen = placement(&swarm, &[0; 32], &contacts).unwrap();
    contacts.reverse();
    assert_eq!(chosen, placement(&swarm, &[0; 32], &contacts).unwrap());
    let mut expected = contacts.clone();
    expected.sort_by_key(|c| c.node_id.clone());
    expected.truncate(3);
    assert_eq!(chosen, expected);
    assert!(placement(&swarm, &[0; 32], &contacts[..2]).is_err());
    let same_operator: Vec<_> = (3..7)
        .map(|n| contact(&swarm, n, 3, &format!("zone-{n}")))
        .collect();
    assert!(placement(&swarm, &[0; 32], &same_operator).is_err());
    let same_domain: Vec<_> = (3..7).map(|n| contact(&swarm, n, n, "zone")).collect();
    assert!(placement(&swarm, &[0; 32], &same_domain).is_err());
    assert!(placement(&swarm, &[0; 32], &[contacts.clone(), contacts].concat()).is_err());
}

#[test]
fn placement_searches_past_a_greedy_operator_domain_dead_end() {
    let swarm = swarm();
    // Put the conflicting (operator A, domain X) candidate first in XOR order.
    let candidates = [(3, 3, "x"), (4, 3, "y"), (5, 4, "x"), (6, 5, "z")]
        .map(|(seed, op, domain)| contact(&swarm, seed, op, domain));
    let target = admission::decode_key(&candidates[0].node_id).unwrap();
    let chosen = placement(&swarm, &target, &candidates).unwrap();
    assert!(!chosen.contains(&candidates[0]));
    assert!(candidates[1..].iter().all(|c| chosen.contains(c)));
}

#[test]
fn reads_ignore_obsolete_conflicts_and_expired_copies_independent_of_arrival_order() {
    let swarm = swarm();
    let (key, a) = lease(&swarm, 3, 1, NOW);
    let (_, b) = lease(&swarm, 3, 1, NOW + 1);
    let (_, latest) = lease(&swarm, 3, 2, NOW + 2);
    assert!(newest(&swarm, &key, vec![a.clone(), b.clone()], NOW).is_err());
    for copies in [
        vec![a.clone(), b.clone(), latest.clone()],
        vec![latest.clone(), b.clone(), a.clone()],
    ] {
        assert_eq!(
            newest(&swarm, &key, copies, NOW).unwrap(),
            Some(latest.clone())
        );
    }
    assert_eq!(
        newest(&swarm, &key, vec![a, b, latest.clone()], NOW + 91).unwrap(),
        Some(latest.clone())
    );
    assert!(newest(&swarm, &key, vec![latest], NOW + 92)
        .unwrap()
        .is_none());
}

fn route(
    swarm: &Swarm,
    seed: u8,
    sequence: u64,
    issued: u64,
    relays: Vec<String>,
) -> (String, Vec<u8>) {
    let key = SigningKey::from_bytes(&[seed; 32]);
    let id = crate::route::id(&key);
    let blob = crate::route::sign(
        &key,
        &location::Location {
            sequence,
            expiry: issued + 90,
            body: location::Body {
                version: 1,
                swarm: swarm.id.clone(),
                herd: id.clone(),
                issued,
                min_protocol: 1,
                max_protocol: 1,
                relays,
            },
        },
    )
    .unwrap();
    (id, blob)
}

#[test]
fn route_replicas_keep_withdrawal_floors_and_reject_stale_conflicting_or_foreign_values() {
    let swarm = swarm();
    let kind = Kind::Route;
    let mut cache = Replicas::for_kind(kind, 1);
    let (key, blob) = route(&swarm, 10, 5, NOW, vec!["http://127.0.0.1:1".into()]);
    assert_eq!(
        cache.put(&swarm, &key, blob.clone(), NOW).unwrap(),
        Status::Stored
    );
    assert_eq!(
        cache.put(&swarm, &key, blob.clone(), NOW).unwrap(),
        Status::Stored
    );
    assert!(cache.get(&key, NOW - 31).is_none());
    let (_, conflicting) = route(&swarm, 10, 5, NOW, vec![]);
    assert_eq!(
        cache.put(&swarm, &key, conflicting.clone(), NOW).unwrap(),
        Status::Stale
    );
    assert!(newest_kind(kind, &swarm, &key, vec![blob.clone(), conflicting], NOW).is_err());
    let (_, withdrawn) = route(&swarm, 10, 6, NOW, vec![]);
    assert_eq!(
        cache.put(&swarm, &key, withdrawn.clone(), NOW).unwrap(),
        Status::Stored
    );
    assert_eq!(
        newest_kind(
            kind,
            &swarm,
            &key,
            vec![blob.clone(), withdrawn.clone()],
            NOW
        )
        .unwrap(),
        Some(withdrawn)
    );
    let (_, older) = route(&swarm, 10, 5, NOW + 80, vec!["http://127.0.0.1:2".into()]);
    assert!(cache.get(&key, NOW + 90).is_none());
    assert_eq!(
        cache.put(&swarm, &key, older, NOW + 91).unwrap(),
        Status::Stale
    );
    let (other, other_blob) = route(&swarm, 11, 1, NOW + 80, vec![]);
    assert_eq!(
        cache.put(&swarm, &other, other_blob, NOW + 91).unwrap(),
        Status::Full
    );
    let (_, later) = route(&swarm, 11, 2, NOW + 241, vec![]);
    assert_eq!(
        cache.put(&swarm, &other, later, NOW + 241).unwrap(),
        Status::Stored
    );
    assert_eq!(cache.len(), 1);
    assert!(kind.verified(&swarm, &other, &blob, NOW).is_err());
    let (_, public) = route(&swarm, 10, 7, NOW, vec!["https://outside.test".into()]);
    assert!(kind.verified(&swarm, &key, &public, NOW).is_err());
    let mut foreign = swarm.clone();
    foreign.id = "ab".repeat(32);
    assert!(kind.verified(&foreign, &key, &blob, NOW).is_err());
    assert_ne!(
        kind.target(&key).unwrap(),
        Kind::EncryptionRecord.target(&key).unwrap()
    );
    assert!(kind.target(&key.to_uppercase()).is_err());
    assert!(kind.verified(&swarm, &key, &blob, NOW - 31).is_err());
    assert!(kind.verified(&swarm, &key, &blob, NOW + 90).is_err());
    let mut oversized = blob;
    oversized.resize(location::MAX_BYTES + 1, 0);
    assert!(kind.verified(&swarm, &key, &oversized, NOW).is_err());
}
