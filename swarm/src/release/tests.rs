use super::*;

fn fixture() -> (Swarm, SigningKey, SigningKey, Manifest) {
    let release = SigningKey::from_bytes(&[31; 32]);
    let admission = SigningKey::from_bytes(&[32; 32]);
    let raw = serde_json::to_vec(&serde_json::json!({
        "version": 2, "name": "release-test", "local_only": true,
        "bootstrap": ["http://127.0.0.1:1234"],
        "admission_roots": [admission::hex(admission.verifying_key().as_bytes())],
        "release_roots": [admission::hex(release.verifying_key().as_bytes())]
    }))
    .unwrap();
    let swarm = Swarm::from_bytes(&raw).unwrap();
    let manifest = Manifest {
        version: 1,
        swarm: swarm.id.clone(),
        sequence: 1,
        channel: Channel::Stable,
        release: "0.1.0".into(),
        issued: 100,
        expires: 1000,
        not_before: 100,
        protocol_min: 3,
        protocol_max: 3,
        rollout_bps: 10000,
        artifacts: vec![Artifact {
            target: "x86_64-unknown-linux-gnu".into(),
            sha256: admission::hex(&Sha256::digest(b"binary")),
            length: 6,
        }],
    };
    (swarm, release, admission, manifest)
}

#[test]
fn signature_scope_and_bounds() {
    let (swarm, key, admission_key, m) = fixture();
    let blob = sign(&key, &m, &swarm).unwrap();
    assert_eq!(verify(&blob, &swarm).unwrap().manifest(), &m);
    assert!(sign(&admission_key, &m, &swarm).is_err());
    let mut forged = blob.clone();
    forged[96] ^= 1;
    assert!(verify(&forged, &swarm).is_err());
    forged = blob.clone();
    forged[..32].copy_from_slice(admission_key.verifying_key().as_bytes());
    assert!(verify(&forged, &swarm).is_err());
    assert!(verify(&vec![0; MAX_MANIFEST_BYTES + 1], &swarm).is_err());
    assert!(verify(&blob[..96], &swarm).is_err());
    let mut other = swarm.clone();
    other.id = "a".repeat(64);
    assert!(verify(&blob, &other).is_err());
    other = swarm.clone();
    other.genesis.version = 1;
    assert!(verify(&blob, &other).is_err());
    // Even a release root cannot smuggle executable commands/paths in an
    // ignored field: the signed schema rejects unknown metadata.
    let mut value = serde_json::to_value(&m).unwrap();
    value["command"] = "sh -c anything".into();
    let body = serde_json::to_vec(&value).unwrap();
    let mut msg = DOMAIN.to_vec();
    msg.extend(&body);
    let mut extra = key.verifying_key().to_bytes().to_vec();
    extra.extend(key.sign(&msg).to_bytes());
    extra.extend(body);
    assert!(verify(&extra, &swarm).is_err());
}

#[test]
fn metadata_lifetime_platform_and_artifact_limits() {
    let (swarm, key, _, m) = fixture();
    let v = verify(&sign(&key, &m, &swarm).unwrap(), &swarm).unwrap();
    let node = "4".repeat(64);
    let target = &m.artifacts[0].target;
    assert!(v.artifact(Channel::Stable, target, 3, &node, 100).is_ok());
    for (channel, target, protocol, now) in [
        (Channel::Canary, target.as_str(), 3, 100),
        (Channel::Stable, "aarch64-unknown-linux-gnu", 3, 100),
        (Channel::Stable, target, 2, 100),
        (Channel::Stable, target, 4, 100),
        (Channel::Stable, target, 3, 99),
        (Channel::Stable, target, 3, 1000),
    ] {
        assert!(v.artifact(channel, target, protocol, &node, now).is_err());
    }
    assert!(v.current(69).is_err());
    assert!(v.verify_artifact(target, &b"binary"[..]).is_ok());
    for bytes in [&b"binar"[..], &b"binary!"[..], &b"binarY"[..]] {
        assert!(v.verify_artifact(target, bytes).is_err());
    }
    struct Endless(usize);
    impl Read for Endless {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.0 += buf.len();
            buf.fill(0);
            Ok(buf.len())
        }
    }
    let mut endless = Endless(0);
    assert!(v.verify_artifact(target, &mut endless).is_err());
    assert_eq!(endless.0, 7);
    let mut bad = m.clone();
    bad.artifacts.push(bad.artifacts[0].clone());
    assert!(sign(&key, &bad, &swarm).is_err());
    bad = m.clone();
    bad.artifacts[0].length = MAX_ARTIFACT_BYTES + 1;
    assert!(sign(&key, &bad, &swarm).is_err());
    bad = m.clone();
    bad.artifacts[0].target = "../../bin/aih-proxy".into();
    assert!(sign(&key, &bad, &swarm).is_err());
    bad = m.clone();
    bad.expires = m.issued + MAX_LIFETIME + 1;
    assert!(sign(&key, &bad, &swarm).is_err());
    bad = m;
    bad.rollout_bps = 10001;
    assert!(sign(&key, &bad, &swarm).is_err());
}

#[test]
fn cohorts_do_not_shuffle_when_rollout_increases() {
    let (swarm, key, _, mut m) = fixture();
    let target = m.artifacts[0].target.clone();
    let nodes: Vec<_> = (0u32..256)
        .map(|i| admission::hex(&Sha256::digest(i.to_be_bytes())))
        .collect();
    let mut previous = BTreeSet::new();
    for percent in [0, 1000, 5000, 10000] {
        m.rollout_bps = percent;
        m.sequence += 1;
        m.issued += 1;
        m.not_before = m.issued;
        let v = verify(&sign(&key, &m, &swarm).unwrap(), &swarm).unwrap();
        let eligible: BTreeSet<_> = nodes
            .iter()
            .filter(|node| v.artifact(Channel::Stable, &target, 3, node, 200).is_ok())
            .collect();
        assert!(previous.is_subset(&eligible));
        if percent == 0 {
            assert!(eligible.is_empty());
        }
        if percent == 10000 {
            assert_eq!(eligible.len(), 256);
        }
        previous = eligible;
    }
}

#[cfg(feature = "storage")]
#[test]
fn artifacts_are_stream_verified_atomic_and_never_executable() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let (swarm, key, _, m) = fixture();
    let verified = verify(&sign(&key, &m, &swarm).unwrap(), &swarm).unwrap();
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("aih-artifact-{}-{nonce}", std::process::id()));
    let target = &m.artifacts[0].target;
    for bad in [&b"broken"[..], &b"binar"[..], &b"binary!"[..]] {
        assert!(artifacts::import(&dir, &verified, target, bad).is_err());
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
    }
    let path = artifacts::import(&dir, &verified, target, &b"binary"[..]).unwrap();
    assert_eq!(
        path.file_name().unwrap().to_str().unwrap(),
        m.artifacts[0].sha256
    );
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o400
    );
    assert!(artifacts::open(&dir, &verified, target).is_ok());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(&path, b"broken").unwrap();
    assert!(artifacts::open(&dir, &verified, target).is_err());
    artifacts::import(&dir, &verified, target, &b"binary"[..]).unwrap();
    let other = dir.join("other");
    std::fs::rename(&path, &other).unwrap();
    symlink(&other, &path).unwrap();
    assert!(artifacts::open(&dir, &verified, target).is_err());
    assert!(artifacts::import(&dir, &verified, target, &b"binary"[..]).is_err());
    assert_eq!(std::fs::read(&other).unwrap(), b"binary");
    std::fs::remove_file(&path).unwrap();
    std::fs::hard_link(&other, &path).unwrap();
    assert!(artifacts::open(&dir, &verified, target).is_err());
    std::fs::remove_dir_all(dir).unwrap();
}

#[cfg(feature = "storage")]
#[test]
fn durable_floors_conflicts_expiry_and_corruption() {
    let (swarm, key, _, mut m) = fixture();
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("aih-release-test-{}-{nonce}", std::process::id()));
    aih_platform::private_dir(&dir).unwrap();
    let path = dir.join("state.json");
    let store = store::Store::new(path.clone());
    let one = sign(&key, &m, &swarm).unwrap();
    store.observe(&one, &swarm, 100).unwrap();
    m.sequence = 2;
    m.artifacts[0].target = "aarch64-unknown-linux-gnu".into();
    let two = sign(&key, &m, &swarm).unwrap();
    store.observe(&two, &swarm, 101).unwrap();
    let reopened = store::Store::new(path.clone());
    assert!(reopened.observe(&one, &swarm, 102).is_err());
    m.release = "conflicting".into();
    assert!(reopened
        .observe(&sign(&key, &m, &swarm).unwrap(), &swarm, 102)
        .is_err());
    assert!(reopened.observe(&two, &swarm, 1000).is_err());
    assert!(reopened.observe(&two, &swarm, 900).is_err());
    // Another root cannot reset the channel sequence floor.
    let other_key = SigningKey::from_bytes(&[33; 32]);
    let mut multi = swarm.clone();
    multi
        .genesis
        .release_roots
        .push(admission::hex(other_key.verifying_key().as_bytes()));
    m.sequence = 1;
    assert!(reopened
        .observe(&sign(&other_key, &m, &multi).unwrap(), &multi, 900)
        .is_err());
    // Canary uses an independent bounded slot.
    m.channel = Channel::Canary;
    m.issued = 1000;
    m.not_before = 1000;
    m.expires = 2000;
    reopened
        .observe(&sign(&key, &m, &swarm).unwrap(), &swarm, 1000)
        .unwrap();
    aih_platform::atomic_write(&path, b"broken").unwrap();
    assert!(store.observe(&two, &swarm, 900).is_err());
    std::fs::remove_file(&path).unwrap();
    assert!(store.observe(&two, &swarm, 900).is_err());
    std::fs::remove_dir_all(dir).unwrap();
}
