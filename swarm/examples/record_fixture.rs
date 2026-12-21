//! Public signed encryption records for local replica process tests.
//! record_fixture <local genesis> <count> <sequence>
use aih_swarm::{bootstrap::Swarm, directory::MAX_RECORD_TTL};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

fn main() {
    let args: Vec<_> = std::env::args().collect();
    assert_eq!(args.len(), 4);
    let swarm = Swarm::load(std::path::Path::new(&args[1])).unwrap();
    assert!(
        swarm.genesis.local_only,
        "fixture requires local-only swarm"
    );
    let count: usize = args[2].parse().unwrap();
    assert!((1..=10_000).contains(&count));
    let sequence = args[3].parse().unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let records: Vec<_> = (0..count)
        .map(|i| {
            let seed: [u8; 32] = Sha256::digest(format!("aih-local-encryption-fixture/{i}")).into();
            let keys = aih_ohttp::Keys::derive(&seed);
            let (_, public) = aih_ohttp::gen_kem_keypair();
            let blob = aih_ohttp::sign_record(
                &keys,
                &aih_ohttp::Record {
                    seq: sequence,
                    expiry: now + MAX_RECORD_TTL,
                    key_config: aih_ohttp::key_config(1, &public),
                },
            );
            serde_json::json!({"key":keys.id(),"blob":aih_ohttp::hex(&blob)})
        })
        .collect();
    println!("{}", serde_json::to_string(&records).unwrap());
}
