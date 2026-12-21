//! TEST ONLY: emulate another client process accepting an owner-signed withdrawal.
//! Local genesis and state directory are arguments; test signing secret and
//! sequence arrive on stdin, never on the command line or in fixture output.
use aih_swarm::{
    bootstrap::Swarm,
    route::{self, Body, Lease, Store},
};
use serde::Deserialize;
use std::{
    io::Read,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    secret: String,
    sequence: u64,
}
fn main() {
    let args: Vec<_> = std::env::args().collect();
    assert_eq!(
        args.len(),
        3,
        "usage: route_state <local genesis> <client state directory>"
    );
    let swarm = Swarm::load(Path::new(&args[1])).unwrap();
    assert!(swarm.genesis.local_only && swarm.replica_routes());
    let mut input = String::new();
    std::io::stdin()
        .take(4097)
        .read_to_string(&mut input)
        .unwrap();
    assert!(input.len() <= 4096);
    let input: Input = serde_json::from_str(&input).unwrap();
    let secret = aih_ohttp::unhex(&input.secret).unwrap();
    assert_eq!(secret.len(), 32);
    let keys = aih_ohttp::Keys::derive(&secret);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let lease = Lease {
        sequence: input.sequence,
        expiry: now + 90,
        body: Body {
            version: 1,
            swarm: swarm.id.clone(),
            herd: keys.id(),
            issued: now,
            min_protocol: 1,
            max_protocol: 1,
            relays: Vec::new(),
        },
    };
    Store::new(Path::new(&args[2]), &swarm.id, &keys.id())
        .unwrap()
        .accept(route::sign(&keys.sig, &lease).unwrap(), now)
        .unwrap();
}
