use super::*;

pub const MAX_REPLY_BYTES: usize = 512;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reply {
    pub node_key: String,
    pub proof: String,
}

fn challenge(request: &probe::Request, swarm: &Swarm) -> Result<Challenge, String> {
    if request.version != 1
        || request.swarm != swarm.id
        || !swarm.pinned()
        || request.target.is_some()
        || request.origin.len() > 256
        || swarm.endpoint(&request.origin)? != request.origin
    {
        return Err("invalid pinned node challenge".into());
    }
    decode_key(&request.audience)?;
    Ok(Challenge {
        swarm: request.swarm.clone(),
        audience: request.audience.clone(),
        nonce: decode_key(&request.nonce)?,
        purpose: Purpose::PublicNodeProbe,
    })
}

fn payload(request: &probe::Request) -> Result<Vec<u8>, String> {
    serde_json::to_vec(&(&request.origin, request.role)).map_err(|e| e.to_string())
}

pub fn sign(key: &SigningKey, request: &probe::Request, swarm: &Swarm) -> Result<Reply, String> {
    let node_key = hex(key.verifying_key().as_bytes());
    if !swarm.genesis.relay_keys.contains(&node_key) {
        return Err("node key is not pinned by this swarm".into());
    }
    let challenge = challenge(request, swarm)?;
    Ok(Reply {
        proof: hex(&prove(key, &challenge, &payload(request)?)?),
        node_key,
    })
}

pub fn verify(request: &probe::Request, reply: &Reply, swarm: &Swarm) -> Result<String, String> {
    if !swarm.genesis.relay_keys.contains(&reply.node_key) {
        return Err("relay key is not pinned by this swarm".into());
    }
    let challenge = challenge(request, swarm)?;
    let proof = crate::discovery::unhex(&reply.proof, 64)?;
    let signature = Signature::from_slice(&proof).map_err(|e| e.to_string())?;
    public_key(&reply.node_key)?
        .verify_strict(&proof_message(&challenge, &payload(request)?)?, &signature)
        .map_err(|e| e.to_string())?;
    node_id(&reply.node_key)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ORIGIN: &str = "http://127.0.0.1:17871";

    fn swarm(keys: &[&SigningKey]) -> Swarm {
        let keys: Vec<_> = keys
            .iter()
            .map(|k| hex(k.verifying_key().as_bytes()))
            .collect();
        Swarm::from_bytes(
            &serde_json::to_vec(&serde_json::json!({
                "version": 3, "name": "pinned-test", "local_only": true,
                "bootstrap": [ORIGIN], "relay_keys": keys, "auth": "tailnet"
            }))
            .unwrap(),
        )
        .unwrap()
    }

    fn request(swarm: &Swarm, nonce: u8) -> probe::Request {
        probe::Request {
            target: None,
            version: 1,
            swarm: swarm.id.clone(),
            origin: ORIGIN.into(),
            role: Role::Relay,
            audience: "aa".repeat(32),
            nonce: hex(&[nonce; 32]),
        }
    }

    #[test]
    fn a_pinned_key_proves_itself() {
        let key = SigningKey::from_bytes(&[5; 32]);
        let swarm = swarm(&[&key]);
        let request = request(&swarm, 1);
        let reply = sign(&key, &request, &swarm).unwrap();
        let id = verify(&request, &reply, &swarm).unwrap();
        assert_eq!(id, node_id(&hex(key.verifying_key().as_bytes())).unwrap());
    }

    #[test]
    fn an_unpinned_key_is_refused_on_both_sides() {
        let key = SigningKey::from_bytes(&[5; 32]);
        let stranger = SigningKey::from_bytes(&[6; 32]);
        let swarm = swarm(&[&key]);
        let request = request(&swarm, 1);
        assert!(sign(&stranger, &request, &swarm).is_err());
        let mut forged = sign(&key, &request, &swarm).unwrap();
        forged.node_key = hex(stranger.verifying_key().as_bytes());
        assert!(verify(&request, &forged, &swarm).is_err());
    }

    #[test]
    fn a_proof_does_not_transfer() {
        let key = SigningKey::from_bytes(&[5; 32]);
        let one = swarm(&[&key]);
        let first = request(&one, 1);
        let reply = sign(&key, &first, &one).unwrap();
        assert!(verify(&request(&one, 2), &reply, &one).is_err(), "nonce");
        let mut role = request(&one, 1);
        role.role = Role::Directory;
        assert!(verify(&role, &reply, &one).is_err(), "role");
        let other = SigningKey::from_bytes(&[7; 32]);
        let two = swarm(&[&key, &other]);
        assert!(verify(&first, &reply, &two).is_err(), "swarm id in request");
        assert!(verify(&request(&two, 1), &reply, &two).is_err(), "swarm");
    }

    #[test]
    fn malformed_challenges_and_proofs_are_refused() {
        let key = SigningKey::from_bytes(&[5; 32]);
        let pinned = swarm(&[&key]);
        let mut lookup = request(&pinned, 1);
        lookup.target = Some("bb".repeat(32));
        assert!(sign(&key, &lookup, &pinned).is_err());
        let mut elsewhere = request(&pinned, 1);
        elsewhere.origin = "https://relay.example".into();
        assert!(sign(&key, &elsewhere, &pinned).is_err());
        let mut bad = sign(&key, &request(&pinned, 1), &pinned).unwrap();
        bad.proof = "00".repeat(63);
        assert!(verify(&request(&pinned, 1), &bad, &pinned).is_err());
    }
}
