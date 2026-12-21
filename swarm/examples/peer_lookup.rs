//! Local fixture driver for the production bounded discovery API.
//! peer_lookup <local genesis> <private policy path> <target hex> <seed>...
#[cfg(feature = "network")]
#[tokio::main]
async fn main() {
    use aih_swarm::{admission, bootstrap::Swarm, discovery::network};
    use std::{path::Path, sync::Arc};
    let args: Vec<_> = std::env::args().collect();
    assert!(args.len() >= 5);
    let swarm = Arc::new(Swarm::load(Path::new(&args[1])).unwrap());
    assert!(
        swarm.genesis.local_only,
        "fixture requires local-only swarm"
    );
    let store = Arc::new(admission::store::Store::new(args[2].clone().into()));
    let target = admission::decode_key(&args[3]).unwrap();
    match network::discover(swarm, store, target, &args[4..]).await {
        Ok(result) => println!("{}", serde_json::to_string(&result).unwrap()),
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(1);
        }
    }
}
#[cfg(not(feature = "network"))]
fn main() {
    panic!("peer_lookup requires network feature");
}
