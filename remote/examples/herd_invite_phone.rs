//! Synthetic phone for tests/herd_invite_e2e.py. All HTTP goes to the container's loopback.
use std::{io::Read, path::PathBuf, time::Duration};

use aih::client::{self, Target};
use aih_auth::crypto::{now, ProofKey, SigningKey};
use aih_ohttp::client::{client_request, client_response, StreamFrame, StreamReader};
use aih_ohttp::{hex, unhex, Entry, Keys};
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};

const RELAY: &str = "http://127.0.0.1:8787";
const ACCOUNT: &str = "invite-acceptance-synthetic-parent";
const ISSUER: &str = aih_auth::client::ISSUER;

fn discover(phone: &ProofKey, token: &str, canonical: &str) -> Result<Entry> {
    let deadline = std::time::Instant::now() + Duration::from_secs(45);
    loop {
        let proof = phone.proof("GET", &format!("{ISSUER}/v1/herds"), Some(token))?;
        let response = ureq::get("http://127.0.0.1:8101/v1/herds")
            .set("Authorization", &format!("DPoP {token}"))
            .set("DPoP", &proof)
            .call()?;
        let body: Value = serde_json::from_reader(response.into_reader())?;
        for value in body["herds"].as_array().context("missing herd list")? {
            let blob =
                unhex(value.as_str().context("bad discovery entry")?).context("entry hex")?;
            let entry = aih_ohttp::verify_entry(&blob, now())?;
            if entry.canonical_id == canonical {
                return Ok(entry);
            }
        }
        ensure!(
            std::time::Instant::now() < deadline,
            "herd discovery timed out"
        );
        std::thread::sleep(Duration::from_secs(2));
    }
}

fn record(id: &str) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    ureq::get(&format!("{RELAY}/v1/reg/{id}"))
        .call()?
        .into_reader()
        .read_to_end(&mut bytes)?;
    Ok(aih_ohttp::verify_record(id, &bytes, now())?.key_config)
}

fn send(id: &str, blob: &[u8]) -> Result<Box<dyn Read + Send + Sync + 'static>> {
    Ok(ureq::post(&format!("{RELAY}/v1/q/{id}"))
        .set("content-type", "message/ohttp-req")
        .send_bytes(blob)?
        .into_reader())
}

fn main() -> Result<()> {
    let argv: Vec<_> = std::env::args().collect();
    ensure!(
        argv.len() == 4,
        "usage: herd_invite_phone HERD_DIR known|other manual|inherited|pending"
    );
    ensure!(
        std::env::var("AIHERD_HERD_TYPE").as_deref() == Ok("scratch"),
        "scratch rig required"
    );
    let herd = PathBuf::from(&argv[1]).canonicalize()?;
    let root = herd.parent().context("no test rig")?;
    ensure!(
        root.parent() == Some(std::path::Path::new("/tmp"))
            && root
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|s| s.starts_with("aih-invite-")),
        "expected temporary invite rig"
    );
    let (who, expected) = (argv[2].as_str(), argv[3].as_str());
    ensure!(
        matches!(who, "known" | "other") && matches!(expected, "manual" | "inherited" | "pending"),
        "invalid phone scenario"
    );
    let issuer = root.join("issuer");
    let key = ProofKey::load(&root.join(format!("{who}-phone.der")))?;
    let enrollment = format!("invite-fixture-{who}");
    let db = rusqlite::Connection::open(issuer.join("auth.sqlite3"))?;
    db.execute("INSERT OR IGNORE INTO enrollments(id,account,jkt,issued_at,client_id) VALUES(?,?,?,?,'aih-ios')",
        rusqlite::params![enrollment, ACCOUNT, key.jkt(), i64::try_from(now())?])?;
    let signer = SigningKey::load(&issuer.join("signing-key.der"))?;
    let token = signer.device_for_client(
        ISSUER,
        ACCOUNT,
        &key.jkt(),
        &enrollment,
        now(),
        None,
        "aih-ios",
    )?;
    let rt = tokio::runtime::Runtime::new()?;
    let socket = Target::parse(herd.join("aih.sock").to_str().context("socket path")?);
    let local: Value = rt.block_on(client::get_json(&socket, "/api/herd"))?;
    let entry = discover(
        &key,
        &token,
        local["id"].as_str().context("missing canonical id")?,
    )?;
    let keys = Keys::psk_only(entry.psk, entry.psk_id);
    let path = "/v1/oauth/pair";
    let proof = key.proof(
        "POST",
        &format!("https://aiherd.dev/herds/{}{path}", entry.id),
        Some(&token),
    )?;
    let nonce = aih_ohttp::rand_bytes::<32>();
    let body = json!({"name":who,"platform":"ios","user_agent":"invite-e2e","commit":aih_ohttp::pair_commit(&nonce)});
    let request = client_request(
        &keys,
        &record(&entry.id)?,
        "POST",
        path,
        &[
            ("content-type", "application/json"),
            ("authorization", &format!("DPoP {token}")),
            ("dpop", &proof),
        ],
        &serde_json::to_vec(&body)?,
    )?;
    let mut bytes = Vec::new();
    send(&entry.id, &request.blob)?.read_to_end(&mut bytes)?;
    let reply = client_response(&request.ctx, &bytes)?;
    ensure!(
        reply.status == 200,
        "phone admission returned {}",
        reply.status
    );
    let started: Value = serde_json::from_slice(&reply.body)?;
    let pair = started["pair_id"].as_str().context("missing pair id")?;
    let hn =
        unhex(started["nonce"].as_str().context("missing herd nonce")?).context("nonce hex")?;
    let pin = aih_ohttp::derive_pair_pin(
        request.ctx.pair_secret(),
        &nonce,
        &hn.try_into()
            .map_err(|_| anyhow::anyhow!("herd nonce length"))?,
    );
    let (_, directive) = reply
        .headers
        .iter()
        .find(|(h, _)| h == "aih-rekey")
        .context("missing rekey")?;
    let (secret, id) = directive
        .split_once(',')
        .context("missing canonical route")?;
    let pending = Keys::derive(&unhex(secret.trim()).context("invalid rekey")?);
    let id = id.trim();
    ensure!(id == entry.canonical_id, "wrong canonical route");
    let config = record(id)?;
    let wait = client_request(
        &pending,
        &config,
        "GET",
        &format!("/api/pair/wait?id={pair}&reveal={}", hex(&nonce)),
        &[],
        b"",
    )?;
    let mut frames = StreamReader::new(&wait.ctx);
    let mut wire = send(id, &wait.blob)?;
    let mut buf = [0; 4096];
    let mut events = String::new();
    let mut confirmed = false;
    loop {
        let n = wire.read(&mut buf)?;
        ensure!(n > 0, "phone wait ended before its verdict");
        for frame in frames.push(&buf[..n])? {
            if let StreamFrame::Body(data) = frame {
                events.push_str(std::str::from_utf8(&data)?);
            }
        }
        if events.contains("event: pending") {
            ensure!(expected != "inherited", "inherited phone asked for a PIN");
            if expected == "pending" {
                break;
            }
            if !confirmed {
                let result: Value = rt.block_on(client::post_json_value(
                    &socket,
                    "/api/pair/approve",
                    &json!({"pair_id":pair,"pin":pin}),
                ))?;
                ensure!(result["ok"] == true, "parent rejected phone's PIN");
                confirmed = true;
            }
        }
        if events.contains("event: approved") {
            ensure!(expected != "pending", "unpaired phone was admitted");
            break;
        }
        ensure!(!events.contains("event: denied"), "phone pairing denied");
    }
    let access = client_request(&pending, &config, "GET", "/api/herd", &[], b"")?;
    bytes.clear();
    send(id, &access.blob)?.read_to_end(&mut bytes)?;
    let result = client_response(&access.ctx, &bytes)?;
    if expected == "pending" {
        ensure!(result.status == 401, "pending phone could read the herd");
    } else {
        ensure!(
            result.status == 200 && serde_json::from_slice::<Value>(&result.body)?["id"] == id,
            "paired phone could not read the intended herd"
        );
    }
    Ok(())
}
