//! An explicit swarm is a separate discovery universe: invalid configuration
//! fails closed, and no production seeds or cached membership are inherited.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{net::IpAddr, path::Path};
use url::Url;

pub const MAX_GENESIS_BYTES: usize = 64 * 1024;
pub const MAX_HINTS: usize = 32;
const TOPIC: &str = "urn:aih:swarm:";

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Genesis {
    pub version: u32,
    /// Hash-pinned protocol choice; absent preserves legacy full-mesh leases.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directory: Option<DirectoryMode>,
    pub name: String,
    /// Local swarms cannot dial non-loopback addresses, even if a peer
    /// advertises them. Public swarms require HTTPS endpoints.
    pub local_only: bool,
    pub bootstrap: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub admission_roots: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub release_roots: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relay_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<Network>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<Auth>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub push: Option<Push>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    pub tailscale: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Auth {
    Tailnet,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Push {
    Off,
    Aiherd,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DirectoryMode {
    #[serde(rename = "replicas-v1")]
    ReplicasV1,
    /// Location and encryption records use bounded replica RPCs.
    #[serde(rename = "replicas-v2")]
    ReplicasV2,
    /// Location, encryption records and attachment routes use bounded replicas.
    #[serde(rename = "replicas-v3")]
    ReplicasV3,
}

#[derive(Clone, Debug)]
pub struct Swarm {
    pub id: String,
    pub genesis: Genesis,
    bytes: Vec<u8>,
}

/// Aiherd-specific magnet extension; deliberately not a BitTorrent infohash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Magnet {
    pub id: String,
    pub sources: Vec<String>,
    pub peers: Vec<String>,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hash_id(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn pinned_fields(genesis: &Genesis) -> Result<(), String> {
    if !genesis.admission_roots.is_empty() || !genesis.release_roots.is_empty() {
        return Err("a version 3 swarm pins relay keys and has no authority roots".into());
    }
    if genesis.auth.is_none() {
        return Err("a version 3 swarm must name its relay authentication".into());
    }
    let keys = &genesis.relay_keys;
    if keys.is_empty() || keys.len() > 16 {
        return Err("a version 3 swarm requires 1..16 relay keys".into());
    }
    for (i, key) in keys.iter().enumerate() {
        let usable = crate::admission::decode_key(key)
            .ok()
            .and_then(|raw| ed25519_dalek::VerifyingKey::from_bytes(&raw).ok())
            .is_some();
        if !usable || keys[..i].contains(key) {
            return Err("relay keys must be unique, usable Ed25519 public keys".into());
        }
    }
    let Some(network) = &genesis.network else {
        return Ok(());
    };
    let suffix = network.tailscale.as_str();
    if genesis.local_only
        || suffix.is_empty()
        || suffix.len() > 253
        || suffix.starts_with('.')
        || suffix.bytes().any(|b| b.is_ascii_uppercase())
    {
        return Err("invalid tailscale network requirement".into());
    }
    Ok(())
}

impl Swarm {
    pub fn pinned(&self) -> bool {
        self.genesis.version == 3
    }

    pub fn tailnet(&self) -> Option<&str> {
        self.genesis.network.as_ref().map(|n| n.tailscale.as_str())
    }

    pub fn load_selection(selection: &std::ffi::OsStr) -> Result<Self, String> {
        if let Some(raw) = selection.to_str().filter(|s| s.starts_with("magnet:")) {
            let magnet = Magnet::parse(raw)?;
            #[cfg(feature = "network")]
            return crate::fetch::load(&magnet);
            #[cfg(not(feature = "network"))]
            {
                let _ = magnet;
                return Err("magnet fetching requires the network feature".into());
            }
        }
        Self::load(Path::new(selection))
    }

    /// Original bytes, never JSON reserialization: these define swarm identity.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Local configuration is an explicit operator trust decision. A network
    /// fetch must instead call `Magnet::verify` against the pinned identity.
    pub fn load(path: &Path) -> Result<Self, String> {
        use std::io::Read;
        let mut bytes = Vec::new();
        std::fs::File::open(path)
            .map_err(|e| format!("{}: {e}", path.display()))?
            .take((MAX_GENESIS_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|e| e.to_string())?;
        Self::from_bytes(&bytes)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > MAX_GENESIS_BYTES {
            return Err("swarm genesis is too large".into());
        }
        let genesis: Genesis = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        if !matches!(genesis.version, 1 | 2 | 3)
            || genesis.name.is_empty()
            || genesis.name.len() > 128
        {
            return Err("unsupported swarm version or invalid name".into());
        }
        if genesis.directory.is_some() && genesis.version != 2 {
            return Err("replica directory requires an admitted v2 swarm".into());
        }
        if genesis.bootstrap.is_empty() || genesis.bootstrap.len() > MAX_HINTS {
            return Err("swarm requires 1..32 bootstrap endpoints".into());
        }
        if genesis.version == 3 {
            pinned_fields(&genesis)?;
        } else {
            if !genesis.relay_keys.is_empty()
                || genesis.network.is_some()
                || genesis.auth.is_some()
                || genesis.push.is_some()
            {
                return Err("pinned relay fields require a version 3 swarm".into());
            }
            for keys in [&genesis.admission_roots, &genesis.release_roots] {
                if keys.is_empty() || keys.len() > 16 || keys.iter().any(|k| !hash_id(k)) {
                    return Err(
                        "swarm requires 1..16 lowercase hex Ed25519 public keys per role".into(),
                    );
                }
            }
        }
        let swarm = Self {
            id: hex(&Sha256::digest(bytes)),
            genesis,
            bytes: bytes.to_vec(),
        };
        for endpoint in &swarm.genesis.bootstrap {
            swarm.endpoint(endpoint)?;
        }
        if swarm.genesis.version == 2 {
            crate::admission::validate_roots(&swarm)?;
        }
        Ok(swarm)
    }

    pub fn replica_directory(&self) -> bool {
        self.genesis.directory.is_some()
    }

    pub fn replica_records(&self) -> bool {
        matches!(
            self.genesis.directory,
            Some(DirectoryMode::ReplicasV2 | DirectoryMode::ReplicasV3)
        )
    }

    pub fn replica_routes(&self) -> bool {
        self.genesis.directory == Some(DirectoryMode::ReplicasV3)
    }

    pub fn endpoint(&self, raw: &str) -> Result<String, String> {
        let origin = endpoint(raw, self.genesis.local_only)?;
        if let Some(suffix) = self.tailnet() {
            let url = Url::parse(&origin).map_err(|e| e.to_string())?;
            let host = url.host_str().unwrap_or_default();
            if host != suffix && !host.ends_with(&format!(".{suffix}")) {
                return Err(format!("{raw} is outside the required tailscale network"));
            }
        }
        Ok(origin)
    }

    pub fn magnet(&self) -> Magnet {
        Magnet {
            id: self.id.clone(),
            sources: vec![],
            peers: self.genesis.bootstrap.clone(),
        }
    }
}

/// Normalize origins only. Reject credentials, path/query injection, and DNS
/// names in local mode: `localhost` could be reconfigured outside this process.
pub fn endpoint(raw: &str, local_only: bool) -> Result<String, String> {
    let mut u = Url::parse(raw).map_err(|e| e.to_string())?;
    let scheme = match u.scheme() {
        "ws" => "http",
        "wss" => "https",
        "http" => "http",
        "https" => "https",
        _ => return Err("relay endpoint must use HTTP(S) or WS(S)".into()),
    };
    let scheme = scheme.to_string();
    u.set_scheme(&scheme).map_err(|_| "invalid relay scheme")?;
    if !u.username().is_empty()
        || u.password().is_some()
        || u.query().is_some()
        || u.fragment().is_some()
        || u.path() != "/"
        || u.host_str().is_none()
    {
        return Err("relay endpoint must be an origin without credentials".into());
    }
    let host = u.host_str().unwrap().trim_matches(['[', ']']);
    let local = host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
    if local_only && !local {
        return Err("local swarm endpoint must be a literal loopback address".into());
    }
    if !local_only && u.scheme() != "https" {
        return Err("public swarm endpoint requires HTTPS".into());
    }
    Ok(u.to_string().trim_end_matches('/').to_string())
}

impl Magnet {
    pub fn parse(raw: &str) -> Result<Self, String> {
        if raw.len() > 16 * 1024 || !raw.starts_with("magnet:?") {
            return Err("expected a bounded magnet:? link".into());
        }
        let u = Url::parse(raw).map_err(|e| e.to_string())?;
        if u.fragment().is_some() {
            return Err("seed magnets cannot contain fragments".into());
        }
        let mut out = Self {
            id: String::new(),
            sources: vec![],
            peers: vec![],
        };
        for (key, value) in u.query_pairs() {
            match key.as_ref() {
                "xt" => {
                    if !out.id.is_empty() {
                        return Err("duplicate exact topic".into());
                    }
                    out.id = value
                        .strip_prefix(TOPIC)
                        .ok_or("not an Aiherd swarm topic")?
                        .into();
                    if !hash_id(&out.id) {
                        return Err("invalid swarm hash".into());
                    }
                }
                "xs" => {
                    let source = Url::parse(&value).map_err(|e| e.to_string())?;
                    if source.scheme() != "https"
                        || source.host_str().is_none()
                        || !source.username().is_empty()
                        || source.password().is_some()
                        || source.fragment().is_some()
                    {
                        return Err(
                            "genesis source must be an HTTPS URL without credentials".into()
                        );
                    }
                    out.sources.push(source.to_string());
                }
                "x.aih.bootstrap" => {
                    out.peers.push(value.into_owned());
                }
                "dn" => {}
                _ => return Err(format!("unknown swarm magnet field: {key}")),
            }
            if out.peers.len() + out.sources.len() > MAX_HINTS {
                return Err("too many hints".into());
            }
        }
        if out.id.is_empty() {
            return Err("missing exact topic".into());
        }
        // Hint validation cannot grant trust. Local HTTP hints are accepted
        // only when literal loopback; verified genesis supplies final policy.
        for peer in &out.peers {
            if endpoint(peer, false).is_err() {
                endpoint(peer, true)?;
            }
        }
        Ok(out)
    }

    pub fn encode(&self) -> String {
        let mut u = Url::parse("magnet:?").unwrap();
        {
            let mut q = u.query_pairs_mut();
            q.append_pair("xt", &format!("{TOPIC}{}", self.id));
            for s in &self.sources {
                q.append_pair("xs", s);
            }
            for p in &self.peers {
                q.append_pair("x.aih.bootstrap", p);
            }
        }
        u.to_string()
    }

    pub fn verify(&self, bytes: &[u8]) -> Result<Swarm, String> {
        let swarm = Swarm::from_bytes(bytes)?;
        if swarm.id != self.id {
            return Err("swarm genesis hash mismatch".into());
        }
        for p in &self.peers {
            swarm.endpoint(p)?;
        }
        Ok(swarm)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_tailnet_swarm_normalizes_no_origin_outside_it() {
        let swarm = parse(&pinned_doc()).unwrap();
        assert!(swarm.endpoint("wss://relay.tail1a2b3c.ts.net").is_ok());
        assert!(swarm.endpoint("https://tail1a2b3c.ts.net").is_ok());
        for bad in [
            "https://relay.other.ts.net",
            "https://eviltail1a2b3c.ts.net",
            "https://tail1a2b3c.ts.net.evil.example",
            "https://100.64.0.1",
        ] {
            assert!(swarm.endpoint(bad).is_err(), "{bad}");
        }
    }
    use super::*;
    fn genesis() -> Vec<u8> {
        serde_json::to_vec(&Genesis {
            directory: None,
            version: 1,
            name: "test".into(),
            local_only: true,
            bootstrap: vec!["http://127.0.0.1:17871".into(), "http://[::1]:17872".into()],
            admission_roots: vec!["01".repeat(32)],
            release_roots: vec!["02".repeat(32)],
            ..Default::default()
        })
        .unwrap()
    }

    fn pinned_doc() -> serde_json::Value {
        let key = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
        serde_json::json!({
            "version": 3, "name": "myorg", "local_only": false,
            "bootstrap": ["https://relay.tail1a2b3c.ts.net"],
            "relay_keys": [hex(key.verifying_key().as_bytes())],
            "network": {"tailscale": "tail1a2b3c.ts.net"},
            "auth": "tailnet", "push": "off"
        })
    }

    fn parse(doc: &serde_json::Value) -> Result<Swarm, String> {
        Swarm::from_bytes(&serde_json::to_vec(doc).unwrap())
    }

    #[test]
    fn pinned_genesis_parses_and_is_hash_pinned() {
        let swarm = parse(&pinned_doc()).unwrap();
        assert!(swarm.pinned());
        assert_eq!(swarm.tailnet(), Some("tail1a2b3c.ts.net"));
        assert_eq!(swarm.genesis.auth, Some(Auth::Tailnet));
        assert_eq!(swarm.genesis.push, Some(Push::Off));
        let mut other = pinned_doc();
        other["push"] = "aiherd".into();
        assert_ne!(parse(&other).unwrap().id, swarm.id);
        assert!(!Swarm::from_bytes(&genesis()).unwrap().pinned());
    }

    #[test]
    fn pinned_genesis_rejects_what_it_must() {
        let cases: [(&str, serde_json::Value); 8] = [
            ("auth", serde_json::Value::Null),
            ("auth", "oidc".into()),
            ("push", "sometimes".into()),
            ("relay_keys", serde_json::json!([])),
            ("relay_keys", serde_json::json!(["zz"])),
            ("admission_roots", serde_json::json!(["01".repeat(32)])),
            ("directory", "replicas-v1".into()),
            (
                "bootstrap",
                serde_json::json!(["https://relay.other.ts.net"]),
            ),
        ];
        for (field, value) in cases {
            let mut doc = pinned_doc();
            if value.is_null() {
                doc.as_object_mut().unwrap().remove(field);
            } else {
                doc[field] = value;
            }
            assert!(parse(&doc).is_err(), "{field}");
        }
        let mut twice = pinned_doc();
        let key = twice["relay_keys"][0].clone();
        twice["relay_keys"] = serde_json::json!([key, key]);
        assert!(parse(&twice).is_err());
        let mut lookalike = pinned_doc();
        lookalike["bootstrap"] = serde_json::json!(["https://eviltail1a2b3c.ts.net"]);
        assert!(parse(&lookalike).is_err());
    }

    #[test]
    fn older_versions_refuse_pinned_fields() {
        let mut doc: serde_json::Value = serde_json::from_slice(&genesis()).unwrap();
        doc["auth"] = "tailnet".into();
        assert!(parse(&doc).is_err());
        let mut doc: serde_json::Value = serde_json::from_slice(&genesis()).unwrap();
        doc["relay_keys"] = serde_json::json!(["03".repeat(32)]);
        assert!(parse(&doc).is_err());
    }

    #[test]
    fn pinned_local_swarm_needs_no_network() {
        let mut doc = pinned_doc();
        doc["local_only"] = true.into();
        doc["bootstrap"] = serde_json::json!(["http://127.0.0.1:17871"]);
        assert!(parse(&doc).is_err(), "network on a local swarm");
        doc.as_object_mut().unwrap().remove("network");
        let local = parse(&doc).unwrap();
        assert!(local.pinned() && local.tailnet().is_none());
    }

    #[test]
    fn replica_directory_is_an_admitted_hash_pinned_choice() {
        let bytes = genesis();
        assert!(!String::from_utf8(bytes.clone())
            .unwrap()
            .contains("directory"));
        assert!(!Swarm::from_bytes(&bytes).unwrap().replica_directory());
        let mut doc: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        doc["directory"] = "replicas-v1".into();
        assert!(Swarm::from_bytes(&serde_json::to_vec(&doc).unwrap()).is_err());
        doc["version"] = 2.into();
        for (field, seed) in [("admission_roots", 3), ("release_roots", 4)] {
            let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
            doc[field] = serde_json::json!([hex(key.verifying_key().as_bytes())]);
        }
        let enabled = Swarm::from_bytes(&serde_json::to_vec(&doc).unwrap()).unwrap();
        assert!(enabled.replica_directory());
        doc.as_object_mut().unwrap().remove("directory");
        let legacy = serde_json::to_vec(&doc).unwrap();
        assert!(!Swarm::from_bytes(&legacy).unwrap().replica_directory());
        assert!(enabled.magnet().verify(&legacy).is_err());
        doc["directory"] = "replicas-v2".into();
        let records = Swarm::from_bytes(&serde_json::to_vec(&doc).unwrap()).unwrap();
        assert!(records.replica_directory() && records.replica_records());
        assert!(!enabled.replica_records());
        assert_ne!(records.id, enabled.id);
        assert!(enabled.magnet().verify(records.bytes()).is_err());
        doc["directory"] = "replicas-v3".into();
        let routes = Swarm::from_bytes(&serde_json::to_vec(&doc).unwrap()).unwrap();
        assert!(routes.replica_routes() && routes.replica_records() && routes.replica_directory());
        assert!(!records.replica_routes());
        assert_ne!(routes.id, records.id);
        doc["directory"] = "replicas-v4".into();
        assert!(Swarm::from_bytes(&serde_json::to_vec(&doc).unwrap()).is_err());
    }

    #[test]
    fn magnet_roundtrip_and_pinned_metadata() {
        let bytes = genesis();
        let swarm = Swarm::from_bytes(&bytes).unwrap();
        let magnet = Magnet::parse(&swarm.magnet().encode()).unwrap();
        assert_eq!(magnet, swarm.magnet());
        assert_eq!(magnet.verify(&bytes).unwrap().id, swarm.id);
        let mut changed = bytes.clone();
        changed.push(b' '); // Raw-byte identity, never reserialized for hashing.
        assert!(magnet.verify(&changed).is_err());
    }

    #[test]
    fn local_swarm_cannot_escape_through_an_advertisement() {
        let swarm = Swarm::from_bytes(&genesis()).unwrap();
        for bad in [
            "https://production.example",
            "http://localhost:80",
            "http://127.0.0.1.evil/",
            "http://127.0.0.1/path",
            "http://user@127.0.0.1",
            "http://127.0.0.1?q=x",
            "http://192.168.1.1",
            "file:///tmp/x",
        ] {
            assert!(swarm.endpoint(bad).is_err(), "{bad}");
        }
        assert_eq!(
            swarm.endpoint("ws://127.0.0.2:9/").unwrap(),
            "http://127.0.0.2:9"
        );
        assert!(endpoint("http://relay.example", false).is_err());
    }

    #[test]
    fn reject_ambiguous_or_unbounded_bootstrap() {
        let good = Swarm::from_bytes(&genesis()).unwrap().magnet().encode();
        assert!(Magnet::parse(&format!("{good}&xt={TOPIC}{}", "aa".repeat(32))).is_err());
        assert!(Magnet::parse("magnet:?dn=missing").is_err());
        assert!(Magnet::parse(&format!("{good}&xs=file:///etc/passwd")).is_err());
        assert!(Magnet::parse(&format!("{good}&password=secret")).is_err());
        assert!(Swarm::from_bytes(&vec![b' '; MAX_GENESIS_BYTES + 1]).is_err());
        let poisoned = String::from_utf8(genesis())
            .unwrap()
            .replace("127.0.0.1", "relay.example");
        assert!(Swarm::from_bytes(poisoned.as_bytes()).is_err());
    }
}
