//! Local fixture driver for the production contact announcement API.
//! peer_join <local genesis> <private policy path> <contact JSON> <receiver>
#[cfg(feature = "network")]
#[tokio::main]
async fn main() {
    use aih_swarm::{
        admission,
        bootstrap::Swarm,
        discovery::{join::network, Contact},
    };
    use std::{path::Path, sync::Arc};
    let args: Vec<_> = std::env::args().collect();
    assert_eq!(args.len(), 5);
    let swarm = Arc::new(Swarm::load(Path::new(&args[1])).unwrap());
    assert!(
        swarm.genesis.local_only,
        "fixture requires local-only swarm"
    );
    let store = Arc::new(admission::store::Store::new(args[2].clone().into()));
    let contact: Contact = serde_json::from_slice(&std::fs::read(&args[3]).unwrap()).unwrap();
    match network::announce(swarm, store, args[4].clone(), contact).await {
        Ok(receipt) => println!(
            "{}",
            serde_json::json!({"stored": receipt.stored, "receiver": receipt.receiver})
        ),
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(1);
        }
    }
}
#[cfg(not(feature = "network"))]
fn main() {
    panic!("peer_join requires network feature");
}
