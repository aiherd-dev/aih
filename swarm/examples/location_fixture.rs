//! Deterministic TEST-ONLY location/route signers for the local process benchmark.
//! Usage: location_fixture <local genesis> <records> <sequence> [route]
//! Emits one JSON array; no network or production keys are used.
use aih_swarm::{
    bootstrap::Swarm,
    location::{self, Body, Location},
};
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

fn main() {
    let args: Vec<_> = std::env::args().collect();
    assert!(
        (4..=5).contains(&args.len()),
        "usage: location_fixture <local genesis> <records> <sequence> [route]"
    );
    let route = args.get(4).is_some();
    assert!(args.get(4).is_none_or(|kind| kind == "route"));
    let swarm = Swarm::load(std::path::Path::new(&args[1])).unwrap();
    assert!(
        swarm.genesis.local_only,
        "test fixture requires a local-only swarm"
    );
    let count: usize = args[2].parse().unwrap();
    let sequence: u64 = args[3].parse().unwrap();
    assert!((1..=10_000).contains(&count));
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let records: Vec<_> = (0..count)
        .map(|i| {
            let seed: [u8; 32] =
                Sha256::digest(format!("aih-local-location-fixture/{i}").as_bytes()).into();
            let key = SigningKey::from_bytes(&seed);
            let relays = &swarm.genesis.bootstrap;
            let sign = if route { aih_swarm::route::sign } else { location::sign };
            let blob = sign(
                &key,
                &Location {
                    sequence,
                    expiry: now + 120,
                    body: Body {
                        version: 1,
                        swarm: swarm.id.clone(),
                        herd: if route { aih_swarm::route::id(&key) } else { format!("{i:032x}") },
                        issued: now,
                        min_protocol: 1,
                        max_protocol: 1,
                        relays: (0..2.min(relays.len()))
                            .map(|j| {
                                relays[(i + j + sequence as usize % relays.len()) % relays.len()]
                                    .clone()
                            })
                            .collect(),
                    },
                },
            )
            .unwrap();
            let hex: String = blob.iter().map(|b| format!("{b:02x}")).collect();
            serde_json::json!({"key": if route { aih_swarm::route::id(&key) } else { location::key_id(&blob).unwrap() }, "blob": hex})
        })
        .collect();
    println!("{}", serde_json::to_string(&records).unwrap());
}
