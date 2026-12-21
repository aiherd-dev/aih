use super::*;

const NOW: u64 = 1_800_000_000;
const ORIGIN: &str = "http://127.0.0.1:17871";

fn setup(two_roots: bool) -> (Swarm, SigningKey, SigningKey, Certificate) {
    let root = SigningKey::from_bytes(&[1; 32]);
    let node = SigningKey::from_bytes(&[3; 32]);
    let mut roots = vec![hex(root.verifying_key().as_bytes())];
    if two_roots {
        roots.push(hex(SigningKey::from_bytes(&[4; 32])
            .verifying_key()
            .as_bytes()));
    }
    let swarm = Swarm::from_bytes(
        &serde_json::to_vec(&serde_json::json!({
            "version": 1, "name": "admission-test", "local_only": true,
            "bootstrap": [ORIGIN], "admission_roots": roots,
            "release_roots": [hex(SigningKey::from_bytes(&[2; 32]).verifying_key().as_bytes())]
        }))
        .unwrap(),
    )
    .unwrap();
    let certificate = Certificate {
        version: 1,
        swarm: swarm.id.clone(),
        sequence: 10,
        issued: NOW,
        expires: NOW + 300,
        node_key: hex(node.verifying_key().as_bytes()),
        operator: "aa".repeat(32),
        failure_domain: "test-zone".into(),
        origins: vec![ORIGIN.into()],
        roles: vec![Role::Mesh, Role::Relay],
    };
    (swarm, root, node, certificate)
}

fn revocations(swarm: &Swarm) -> Revocations {
    Revocations {
        version: 1,
        swarm: swarm.id.clone(),
        sequence: 1,
        issued: NOW,
        expires: NOW + 100,
        node_ids: vec![],
        operators: vec![],
    }
}

fn ready(swarm: &Swarm, root: &SigningKey, certificate: &Certificate) -> (Policy, Vec<u8>) {
    let mut policy = Policy::new(swarm).unwrap();
    policy
        .observe_revocations(
            sign_revocations(root, &revocations(swarm), swarm).unwrap(),
            swarm,
            NOW,
        )
        .unwrap();
    let blob = sign_certificate(root, certificate, swarm).unwrap();
    policy
        .observe_certificate(blob.clone(), swarm, NOW)
        .unwrap();
    (policy, blob)
}

#[test]
fn permission_requires_current_policies_from_every_root_and_exact_role_and_origin() {
    let (swarm, root, _, certificate) = setup(true);
    let (mut policy, blob) = ready(&swarm, &root, &certificate);
    assert!(policy
        .authorize(&blob, &swarm, Role::Mesh, ORIGIN, NOW)
        .is_err());
    let other = SigningKey::from_bytes(&[4; 32]);
    policy
        .observe_revocations(
            sign_revocations(&other, &revocations(&swarm), &swarm).unwrap(),
            &swarm,
            NOW,
        )
        .unwrap();
    assert!(policy
        .authorize(&blob, &swarm, Role::Mesh, ORIGIN, NOW)
        .is_ok());
    assert!(policy
        .authorize(&blob, &swarm, Role::Artifact, ORIGIN, NOW)
        .is_err());
    assert!(policy
        .authorize(&blob, &swarm, Role::Relay, "http://127.0.0.1:17872", NOW)
        .is_err());
    assert!(policy
        .authorize(&blob, &swarm, Role::Relay, ORIGIN, NOW + 100)
        .is_err());
    // Certificate still lives; expiry of revocation policy must not clear it.
    assert!(policy
        .authorize(&blob, &swarm, Role::Relay, ORIGIN, NOW - 31)
        .is_err());
}

#[test]
fn certificate_domains_roots_namespace_and_bounds_are_checked() {
    let (swarm, root, _, certificate) = setup(false);
    let blob = sign_certificate(&root, &certificate, &swarm).unwrap();
    assert_eq!(verify_certificate(&blob, &swarm).unwrap(), certificate);
    let release = SigningKey::from_bytes(&[2; 32]);
    assert!(sign_certificate(&release, &certificate, &swarm).is_err());
    let forged = sign(
        &release,
        &certificate,
        CERTIFICATE_DOMAIN,
        MAX_CERTIFICATE_BYTES,
    )
    .unwrap();
    assert!(verify_certificate(&forged, &swarm).is_err());
    assert!(verify_revocations(&blob, &swarm).is_err());
    let mut damaged = blob.clone();
    damaged[32] ^= 1;
    assert!(verify_certificate(&damaged, &swarm).is_err());
    assert!(verify_certificate(&vec![0; MAX_CERTIFICATE_BYTES + 1], &swarm).is_err());
    let mut bad = certificate.clone();
    bad.swarm = "ff".repeat(32);
    assert!(sign_certificate(&root, &bad, &swarm).is_err());
    bad = certificate.clone();
    bad.origins = vec!["https://production.invalid".into()];
    assert!(sign_certificate(&root, &bad, &swarm).is_err());
    bad = certificate.clone();
    bad.node_key = hex(root.verifying_key().as_bytes());
    assert!(sign_certificate(&root, &bad, &swarm).is_err());
    bad = certificate.clone();
    bad.node_key = "00".repeat(32);
    assert!(sign_certificate(&root, &bad, &swarm).is_err());
    bad = certificate.clone();
    bad.roles.push(Role::Mesh);
    assert!(sign_certificate(&root, &bad, &swarm).is_err());
    let mut body = serde_json::to_value(certificate).unwrap();
    body["roles"] = serde_json::json!(["release"]);
    let invalid = sign(&root, &body, CERTIFICATE_DOMAIN, MAX_CERTIFICATE_BYTES).unwrap();
    assert!(verify_certificate(&invalid, &swarm).is_err());
    let mut duplicate = swarm.clone();
    duplicate.genesis.release_roots = duplicate.genesis.admission_roots.clone();
    assert!(Policy::new(&duplicate).is_err());
}

#[test]
fn node_and_operator_revocations_cannot_be_rolled_back_or_erased_by_expiry() {
    let (swarm, root, _, certificate) = setup(false);
    let (mut policy, blob) = ready(&swarm, &root, &certificate);
    let old = sign_revocations(&root, &revocations(&swarm), &swarm).unwrap();
    let mut revoked = revocations(&swarm);
    revoked.sequence = 2;
    revoked.node_ids = vec![node_id(&certificate.node_key).unwrap()];
    let revoked_blob = sign_revocations(&root, &revoked, &swarm).unwrap();
    assert!(policy
        .observe_revocations(revoked_blob.clone(), &swarm, NOW)
        .unwrap());
    assert!(!policy
        .observe_revocations(revoked_blob, &swarm, NOW)
        .unwrap());
    assert!(policy
        .authorize(&blob, &swarm, Role::Mesh, ORIGIN, NOW)
        .is_err());
    assert!(policy.observe_revocations(old, &swarm, NOW).is_err());
    revoked.node_ids.clear();
    assert!(policy
        .observe_revocations(
            sign_revocations(&root, &revoked, &swarm).unwrap(),
            &swarm,
            NOW
        )
        .is_err());
    revoked.sequence = 3;
    revoked.operators = vec![certificate.operator.clone()];
    policy
        .observe_revocations(
            sign_revocations(&root, &revoked, &swarm).unwrap(),
            &swarm,
            NOW,
        )
        .unwrap();
    assert!(policy
        .authorize(&blob, &swarm, Role::Relay, ORIGIN, NOW)
        .is_err());
    let saved = serde_json::to_vec(&policy).unwrap();
    let reopened: Policy = serde_json::from_slice(&saved).unwrap();
    reopened.validate(&swarm).unwrap();
    assert!(reopened
        .authorize(&blob, &swarm, Role::Relay, ORIGIN, NOW + 101)
        .is_err());
    // Explicit reinstatement needs a newer, current signed snapshot.
    revoked.sequence = 4;
    revoked.operators.clear();
    revoked.issued = NOW + 101;
    revoked.expires = NOW + 200;
    policy
        .observe_revocations(
            sign_revocations(&root, &revoked, &swarm).unwrap(),
            &swarm,
            NOW + 101,
        )
        .unwrap();
    assert!(policy
        .authorize(&blob, &swarm, Role::Relay, ORIGIN, NOW + 101)
        .is_ok());
}

#[test]
fn permission_downgrades_fence_older_certificates_even_after_reload() {
    let (swarm, root, _, mut certificate) = setup(false);
    let (mut policy, old) = ready(&swarm, &root, &certificate);
    certificate.sequence += 1;
    certificate.roles = vec![Role::Directory];
    let new = sign_certificate(&root, &certificate, &swarm).unwrap();
    policy
        .observe_certificate(new.clone(), &swarm, NOW)
        .unwrap();
    let mut reopened: Policy =
        serde_json::from_slice(&serde_json::to_vec(&policy).unwrap()).unwrap();
    reopened.validate(&swarm).unwrap();
    assert!(reopened
        .observe_certificate(old.clone(), &swarm, NOW - 10)
        .is_err());
    assert!(reopened
        .authorize(&old, &swarm, Role::Mesh, ORIGIN, NOW)
        .is_err());
    assert!(reopened
        .authorize(&new, &swarm, Role::Relay, ORIGIN, NOW)
        .is_err());
    assert!(reopened
        .authorize(&new, &swarm, Role::Directory, ORIGIN, NOW)
        .is_ok());
    certificate.roles.push(Role::Mesh);
    assert!(reopened
        .observe_certificate(
            sign_certificate(&root, &certificate, &swarm).unwrap(),
            &swarm,
            NOW
        )
        .is_err());
}

#[test]
fn possession_binds_node_key_nonce_swarm_audience_purpose_and_exact_payload() {
    let (swarm, root, node, certificate) = setup(false);
    let (policy, blob) = ready(&swarm, &root, &certificate);
    let admitted = policy
        .authorize(&blob, &swarm, Role::Mesh, ORIGIN, NOW)
        .unwrap();
    let mut challenge = Challenge {
        swarm: swarm.id.clone(),
        audience: "bb".repeat(32),
        nonce: [7; 32],
        purpose: Purpose::GossipRequest,
    };
    let proof = prove(&node, &challenge, b"gossip bytes").unwrap();
    assert!(admitted
        .verify_proof(&challenge, b"gossip bytes", &proof)
        .is_ok());
    assert!(admitted
        .verify_proof(&challenge, b"other bytes", &proof)
        .is_err());
    assert!(admitted
        .verify_proof(
            &challenge,
            b"gossip bytes",
            &prove(&root, &challenge, b"gossip bytes").unwrap()
        )
        .is_err());
    challenge.nonce[0] ^= 1;
    assert!(admitted
        .verify_proof(&challenge, b"gossip bytes", &proof)
        .is_err());
    challenge.nonce[0] ^= 1;
    challenge.purpose = Purpose::GossipResponse;
    assert!(admitted
        .verify_proof(&challenge, b"gossip bytes", &proof)
        .is_err());
    challenge.purpose = Purpose::GossipRequest;
    challenge.audience = "cc".repeat(32);
    assert!(admitted
        .verify_proof(&challenge, b"gossip bytes", &proof)
        .is_err());
    challenge.audience = "bb".repeat(32);
    challenge.swarm = "dd".repeat(32);
    assert!(admitted
        .verify_proof(&challenge, b"gossip bytes", &proof)
        .is_err());
}

#[test]
fn future_expired_overlong_and_unbounded_authority_records_are_rejected() {
    let (swarm, root, _, mut certificate) = setup(false);
    let mut policy = Policy::new(&swarm).unwrap();
    certificate.issued = NOW + 31;
    let future = sign_certificate(&root, &certificate, &swarm).unwrap();
    assert!(policy.observe_certificate(future, &swarm, NOW).is_err());
    certificate.issued = NOW - 100;
    certificate.expires = NOW;
    let expired = sign_certificate(&root, &certificate, &swarm).unwrap();
    assert!(policy.observe_certificate(expired, &swarm, NOW).is_err());
    certificate.expires = certificate.issued + MAX_CERTIFICATE_TTL + 1;
    assert!(sign_certificate(&root, &certificate, &swarm).is_err());
    let mut rev = revocations(&swarm);
    rev.expires = rev.issued + MAX_POLICY_TTL + 1;
    assert!(sign_revocations(&root, &rev, &swarm).is_err());
    rev = revocations(&swarm);
    rev.node_ids = (0..=MAX_REVOCATIONS).map(|i| format!("{i:064x}")).collect();
    assert!(sign_revocations(&root, &rev, &swarm).is_err());
    rev.node_ids = vec!["00".repeat(32), "00".repeat(32)];
    assert!(sign_revocations(&root, &rev, &swarm).is_err());
    assert!(verify_revocations(&vec![0; MAX_REVOCATION_BYTES + 1], &swarm).is_err());
}

#[cfg(feature = "storage")]
fn temp() -> std::path::PathBuf {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
        "aih-admission-{}-{}",
        std::process::id(),
        N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    aih_platform::private_dir(&path).unwrap();
    path.join("state.json")
}

#[cfg(feature = "storage")]
#[test]
fn native_store_persists_a_downgrade_even_when_authorization_is_denied() {
    let (swarm, root, _, mut certificate) = setup(false);
    let path = temp();
    let store = store::Store::new(path.clone());
    store
        .observe_revocations(
            sign_revocations(&root, &revocations(&swarm), &swarm).unwrap(),
            &swarm,
            NOW,
        )
        .unwrap();
    let old = sign_certificate(&root, &certificate, &swarm).unwrap();
    assert!(store
        .authorize(old.clone(), &swarm, Role::Relay, ORIGIN, NOW)
        .is_ok());
    certificate.sequence += 1;
    certificate.roles = vec![Role::Directory];
    let new = sign_certificate(&root, &certificate, &swarm).unwrap();
    assert!(store
        .authorize(new.clone(), &swarm, Role::Relay, ORIGIN, NOW)
        .is_err());
    let reopened = store::Store::new(path.clone());
    assert!(reopened
        .authorize(old, &swarm, Role::Relay, ORIGIN, NOW)
        .is_err());
    assert!(reopened
        .authorize(new.clone(), &swarm, Role::Directory, ORIGIN, NOW)
        .is_ok());
    aih_platform::atomic_write(&path, b"broken").unwrap();
    assert!(reopened
        .authorize(new, &swarm, Role::Directory, ORIGIN, NOW)
        .is_err());
    assert_eq!(std::fs::read(&path).unwrap(), b"broken");
}

#[cfg(feature = "storage")]
#[test]
fn native_store_handles_merge_without_losing_the_highest_revocation() {
    let (swarm, root, _, certificate) = setup(false);
    let path = temp();
    std::thread::scope(|scope| {
        for sequence in 1..=12 {
            let mut rev = revocations(&swarm);
            rev.sequence = sequence;
            rev.operators = vec![certificate.operator.clone()];
            let blob = sign_revocations(&root, &rev, &swarm).unwrap();
            let store = store::Store::new(path.clone());
            let swarm = &swarm;
            scope.spawn(move || {
                let _ = store.observe_revocations(blob, swarm, NOW);
            });
        }
    });
    let store = store::Store::new(path);
    let mut lower = revocations(&swarm);
    lower.sequence = 11;
    assert!(store
        .observe_revocations(
            sign_revocations(&root, &lower, &swarm).unwrap(),
            &swarm,
            NOW
        )
        .is_err());
    assert!(store
        .authorize(
            sign_certificate(&root, &certificate, &swarm).unwrap(),
            &swarm,
            Role::Relay,
            ORIGIN,
            NOW
        )
        .is_err());
}

#[cfg(feature = "storage")]
#[test]
fn cached_store_observes_other_writers_and_refuses_unsafe_or_missing_state_after_errors() {
    use std::os::unix::fs::PermissionsExt;
    let (swarm, root, _, certificate) = setup(false);
    let path = temp();
    let first = store::Store::new(path.clone());
    let second = store::Store::new(path.clone());
    let mut rev = revocations(&swarm);
    let initial = sign_revocations(&root, &rev, &swarm).unwrap();
    first
        .observe_revocations(initial.clone(), &swarm, NOW)
        .unwrap();
    let cert = sign_certificate(&root, &certificate, &swarm).unwrap();
    let authorize = || first.authorize(cert.clone(), &swarm, Role::Relay, ORIGIN, NOW);
    assert!(authorize().is_ok());
    assert!(authorize().is_ok()); // Cache hit.
    rev.sequence += 1;
    rev.node_ids.push(node_id(&certificate.node_key).unwrap());
    second
        .observe_revocations(sign_revocations(&root, &rev, &swarm).unwrap(), &swarm, NOW)
        .unwrap();
    assert!(authorize().is_err()); // Another handle replaced the snapshot.
    assert!(first
        .observe_revocations(initial.clone(), &swarm, NOW)
        .is_err());
    let bytes = std::fs::read(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(first.revocation_blobs(&swarm).is_err());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(first.revocation_blobs(&swarm).is_ok());
    aih_platform::atomic_write(&path, b"corrupt").unwrap();
    assert!(first.revocation_blobs(&swarm).is_err());
    std::fs::remove_file(&path).unwrap();
    for _ in 0..2 {
        assert!(first
            .observe_revocations(initial.clone(), &swarm, NOW)
            .unwrap_err()
            .contains("disappeared"));
        assert!(!path.exists());
    }
    aih_platform::atomic_write(&path, &bytes).unwrap();
    assert!(authorize().is_err());
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[cfg(feature = "storage")]
#[test]
fn cached_permissions_expire_and_bind_role_origin_roots_and_clock_window() {
    let (swarm, root, _, certificate) = setup(true);
    let path = temp();
    let store = store::Store::new(path.clone());
    let other = SigningKey::from_bytes(&[4; 32]);
    let mut rev = revocations(&swarm);
    // The second authority narrows both ends of the valid clock window.
    store
        .observe_revocations(sign_revocations(&root, &rev, &swarm).unwrap(), &swarm, NOW)
        .unwrap();
    rev.issued += 10;
    rev.expires = NOW + 50;
    store
        .observe_revocations(sign_revocations(&other, &rev, &swarm).unwrap(), &swarm, NOW)
        .unwrap();
    let cert = sign_certificate(&root, &certificate, &swarm).unwrap();
    let authorize = |role, origin, now| store.authorize(cert.clone(), &swarm, role, origin, now);
    for _ in 0..3 {
        assert!(authorize(Role::Relay, ORIGIN, NOW).is_ok());
    }
    assert!(authorize(Role::Artifact, ORIGIN, NOW).is_err());
    assert!(authorize(Role::Relay, "http://127.0.0.1:1", NOW).is_err());
    assert!(authorize(Role::Relay, ORIGIN, NOW - 20).is_ok());
    assert!(authorize(Role::Relay, ORIGIN, NOW - 21).is_err());
    assert!(authorize(Role::Relay, ORIGIN, NOW + 49).is_ok());
    assert!(authorize(Role::Relay, ORIGIN, NOW + 50).is_err());
    for _ in 0..3 {
        assert!(authorize(Role::Relay, ORIGIN, NOW).is_ok());
    }
    let mut changed = swarm.clone();
    changed
        .genesis
        .admission_roots
        .push(hex(SigningKey::from_bytes(&[5; 32])
            .verifying_key()
            .as_bytes()));
    assert!(store
        .authorize(cert, &changed, Role::Relay, ORIGIN, NOW)
        .is_err());
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[cfg(feature = "storage")]
#[test]
fn same_handle_revocation_invalidates_warm_permission() {
    let (swarm, root, _, certificate) = setup(false);
    let path = temp();
    let store = store::Store::new(path.clone());
    let mut rev = revocations(&swarm);
    store
        .observe_revocations(sign_revocations(&root, &rev, &swarm).unwrap(), &swarm, NOW)
        .unwrap();
    let cert = sign_certificate(&root, &certificate, &swarm).unwrap();
    for _ in 0..3 {
        assert!(store
            .authorize(cert.clone(), &swarm, Role::Relay, ORIGIN, NOW)
            .is_ok());
    }
    rev.sequence += 1;
    rev.operators.push(certificate.operator);
    store
        .observe_revocations(sign_revocations(&root, &rev, &swarm).unwrap(), &swarm, NOW)
        .unwrap();
    assert!(store
        .authorize(cert, &swarm, Role::Relay, ORIGIN, NOW)
        .is_err());
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[cfg(feature = "storage")]
fn public_probe_fixture() -> (Swarm, SigningKey, SigningKey, probe::Request, probe::Reply) {
    let (old, root, node, mut cert) = setup(false);
    let mut genesis = old.genesis;
    genesis.version = 2;
    let swarm = Swarm::from_bytes(&serde_json::to_vec(&genesis).unwrap()).unwrap();
    cert.swarm = swarm.id.clone();
    let request = probe::Request {
        target: None,
        version: 1,
        swarm: swarm.id.clone(),
        origin: ORIGIN.into(),
        role: Role::Relay,
        audience: "12".repeat(32),
        nonce: "34".repeat(32),
    };
    let certificate = sign_certificate(&root, &cert, &swarm).unwrap();
    let reply = probe::Reply::sign(
        &node,
        &request,
        &certificate,
        &[sign_revocations(&root, &revocations(&swarm), &swarm).unwrap()],
        &swarm,
    )
    .unwrap();
    (swarm, root, node, request, reply)
}

#[cfg(feature = "storage")]
#[test]
fn public_probe_binds_nonce_audience_role_origin_and_signed_snapshot_bytes() {
    let (swarm, root, _, request, reply) = public_probe_fixture();
    let path = temp();
    let store = store::Store::new(path.clone());
    store.admit_probe(&request, &reply, &swarm, NOW).unwrap();
    let mut changed = request.clone();
    changed.nonce = "35".repeat(32);
    assert!(store.admit_probe(&changed, &reply, &swarm, NOW).is_err());
    changed = request.clone();
    changed.audience = "13".repeat(32);
    assert!(store.admit_probe(&changed, &reply, &swarm, NOW).is_err());
    changed = request.clone();
    changed.role = Role::Mesh; // Also granted, but not the role in this proof.
    assert!(store.admit_probe(&changed, &reply, &swarm, NOW).is_err());
    changed = request.clone();
    changed.origin = "http://127.0.0.1:17872".into();
    assert!(store.admit_probe(&changed, &reply, &swarm, NOW).is_err());
    let mut bad = reply.clone();
    bad.proof = "00".repeat(64);
    assert!(store.admit_probe(&request, &bad, &swarm, NOW).is_err());
    let mut policy = revocations(&swarm);
    policy.sequence += 1;
    bad = reply.clone();
    bad.policies = vec![hex(&sign_revocations(&root, &policy, &swarm).unwrap())];
    assert!(store.admit_probe(&request, &bad, &swarm, NOW).is_err());
    // Independently signed newer policy survives the invalid node proof.
    assert_eq!(
        store.revocation_blobs(&swarm).unwrap()[0],
        sign_revocations(&root, &policy, &swarm).unwrap()
    );
    // Older fresh mirrors can still prove possession; permission uses our newer policy.
    store.admit_probe(&request, &reply, &swarm, NOW).unwrap();
    assert!(store
        .admit_probe(&request, &reply, &swarm, NOW + 100)
        .is_err());
    for policies in [
        vec![],
        vec![reply.policies[0].clone(); 2],
        vec!["aa".repeat(MAX_REVOCATION_BYTES + 1)],
    ] {
        bad = reply.clone();
        bad.policies = policies;
        assert!(store.admit_probe(&request, &bad, &swarm, NOW).is_err());
    }
    bad = reply.clone();
    bad.certificate = "aa".repeat(MAX_CERTIFICATE_BYTES + 1);
    assert!(store.admit_probe(&request, &bad, &swarm, NOW).is_err());
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[cfg(feature = "storage")]
#[test]
fn public_probe_drain_notice_cannot_be_added_removed_or_extended() {
    let (swarm, _, node, request, reply) = public_probe_fixture();
    let path = temp();
    let store = store::Store::new(path.clone());
    let mut draining = reply.clone();
    draining.drain_until = Some(NOW + 30);
    assert!(store.admit_probe(&request, &draining, &swarm, NOW).is_err());
    draining.proof = hex(&prove(
        &node,
        &request.validate(&swarm).unwrap(),
        &draining.payload(&request).unwrap(),
    )
    .unwrap());
    store.admit_probe(&request, &draining, &swarm, NOW).unwrap();
    let mut changed = draining.clone();
    changed.drain_until = None;
    assert!(store.admit_probe(&request, &changed, &swarm, NOW).is_err());
    changed = draining;
    changed.drain_until = Some(NOW + 300);
    assert!(store.admit_probe(&request, &changed, &swarm, NOW).is_err());
    store.admit_probe(&request, &reply, &swarm, NOW).unwrap();
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[cfg(feature = "storage")]
#[test]
fn public_probe_revocation_is_durable_even_when_the_node_proof_is_invalid() {
    let (swarm, root, node, request, reply) = public_probe_fixture();
    let path = temp();
    let store = store::Store::new(path.clone());
    store.admit_probe(&request, &reply, &swarm, NOW).unwrap();
    let mut policy = revocations(&swarm);
    policy.sequence += 1;
    policy.node_ids = vec![node_id(&hex(node.verifying_key().as_bytes())).unwrap()];
    let mut revoked = reply.clone();
    revoked.policies = vec![hex(&sign_revocations(&root, &policy, &swarm).unwrap())];
    revoked.proof = "00".repeat(64);
    assert!(store.admit_probe(&request, &revoked, &swarm, NOW).is_err());
    drop(store);
    let store = store::Store::new(path.clone());
    assert!(store.admit_probe(&request, &reply, &swarm, NOW).is_err());
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[cfg(feature = "storage")]
#[test]
fn peer_lookup_proof_binds_target_contacts_and_protocol_purpose() {
    let (swarm, root, node, mut request, old) = public_probe_fixture();
    let mut cert = verify_certificate(
        &crate::discovery::unhex(&old.certificate, MAX_CERTIFICATE_BYTES).unwrap(),
        &swarm,
    )
    .unwrap();
    cert.sequence += 1;
    cert.roles.push(Role::Directory);
    let certificate = sign_certificate(&root, &cert, &swarm).unwrap();
    let mut peer_cert = cert.clone();
    peer_cert.node_key = hex(SigningKey::from_bytes(&[7; 32]).verifying_key().as_bytes());
    peer_cert.origins = vec!["http://127.0.0.1:17872".into()];
    let peer = crate::discovery::Contact {
        node_id: node_id(&peer_cert.node_key).unwrap(),
        origin: peer_cert.origins[0].clone(),
        certificate: hex(&sign_certificate(&root, &peer_cert, &swarm).unwrap()),
    };
    request.role = Role::Directory;
    request.target = Some("ab".repeat(32));
    let policies = vec![sign_revocations(&root, &revocations(&swarm), &swarm).unwrap()];
    let reply = probe::Reply::sign_with_peers(
        &node,
        &request,
        &certificate,
        &policies,
        &swarm,
        None,
        Some(vec![peer.clone()]),
    )
    .unwrap();
    let path = temp();
    let store = store::Store::new(path.clone());
    store.admit_probe(&request, &reply, &swarm, NOW).unwrap();
    for target in [None, Some("ac".repeat(32))] {
        let mut wrong = request.clone();
        wrong.target = target;
        assert!(store.admit_probe(&wrong, &reply, &swarm, NOW).is_err());
    }
    let mut wrong = request.clone();
    wrong.nonce = "00".repeat(32);
    assert!(store.admit_probe(&wrong, &reply, &swarm, NOW).is_err());
    for peers in [None, Some(vec![]), Some(vec![peer.clone(); 9])] {
        let mut wrong = reply.clone();
        wrong.peers = peers;
        assert!(store.admit_probe(&request, &wrong, &swarm, NOW).is_err());
    }
    for change in 0..3 {
        let mut wrong = reply.clone();
        let p = &mut wrong.peers.as_mut().unwrap()[0];
        match change {
            0 => p.origin = ORIGIN.into(),
            1 => p.node_id = "cc".repeat(32),
            _ => p.certificate.push_str("00"),
        }
        assert!(store.admit_probe(&request, &wrong, &swarm, NOW).is_err());
    }
    assert!(probe::Reply::sign_with_peers(
        &node,
        &request,
        &certificate,
        &policies,
        &swarm,
        None,
        Some(vec![peer.clone(), peer])
    )
    .is_err());
    request.role = Role::Relay;
    assert!(request.validate(&swarm).is_err());
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}
