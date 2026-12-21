//! Local-only process driver for the production directory API.
#[cfg(feature = "network")]
#[tokio::main]
async fn main() {
    use aih_swarm::{
        admission::{hex, store::Store},
        bootstrap::Swarm,
        directory::{network, Kind},
        discovery::unhex,
    };
    use std::{io::Read, sync::Arc};
    let args: Vec<_> = std::env::args().collect();
    assert_eq!(
        args.len(),
        3,
        "directory_client <genesis> <private policy path>"
    );
    let swarm = Arc::new(Swarm::load(std::path::Path::new(&args[1])).unwrap());
    assert!(swarm.genesis.local_only, "test driver requires local swarm");
    let store = Arc::new(Store::new(args[2].clone().into()));
    let mut input = String::new();
    std::io::stdin()
        .take(16 * 1024)
        .read_to_string(&mut input)
        .unwrap();
    let request: serde_json::Value = serde_json::from_str(&input).unwrap();
    let kind: Kind = request
        .get("kind")
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .unwrap()
        .unwrap_or_default();
    let key = request["key"].as_str().unwrap().to_string();
    let seeds = request["seeds"]
        .as_array()
        .map(|v| {
            v.iter()
                .map(|u| u.as_str().unwrap().to_string())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let value = request["value"]
        .as_str()
        .map(|v| unhex(v, kind.max_bytes()).unwrap());
    let result = match request["operation"].as_str().unwrap() {
        "publish" => network::publish_kind(kind, swarm, store, key, value.unwrap(), &seeds).await
            .map(|r| serde_json::to_value(r).unwrap()),
        "lookup" => network::lookup_kind(kind, swarm, store, key, &seeds).await
            .map(|v| serde_json::json!({"value":v.map(|v| hex(&v))})),
        "rpc" => network::rpc_kind(kind, swarm, store, request["origin"].as_str().unwrap().into(), key, value).await
            .map(|r| serde_json::json!({"status":r.status,"value":r.value.map(|v| hex(&v)),"node_id":r.node_id})),
        _ => panic!("unknown operation"),
    };
    match result {
        Ok(value) => println!("{}", serde_json::json!({"ok":true,"result":value})),
        Err(error) => println!("{}", serde_json::json!({"ok":false,"error":error})),
    }
}

#[cfg(not(feature = "network"))]
fn main() {
    panic!("directory_client requires network feature");
}
