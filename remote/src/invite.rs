use crate::http_backend::Ctl;
use serde::{Deserialize, Serialize};
use std::future::Future;

#[derive(Clone)]
pub(crate) struct GrantDevice(pub String);

pub fn parse_name(value: &str) -> Result<String, String> {
    let name = value.trim();
    if name.is_empty()
        || name.starts_with('-')
        || name.chars().count() > 64
        || value.chars().any(char::is_control)
    {
        return Err(
            "use a herd name of 1–64 characters without control characters or a leading dash"
                .into(),
        );
    }
    Ok(name.to_owned())
}

#[derive(Serialize, Deserialize, Clone)]
pub struct GrantRequest {
    pub user_code: String,
    pub jkt: String,
    pub name: String,
    pub relay: String,
    pub herd_id: String,
    pub parent_secret: String,
    #[serde(default)]
    pub recover: bool,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct GrantReply {
    pub trusted_enrollments: Vec<String>,
    pub connection_saved: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_proof: Option<String>,
}

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Default)]
pub(crate) struct State {
    grants: Arc<Mutex<HashMap<String, GrantSlot>>>,
    pub(crate) accept: Arc<Mutex<AcceptStatus>>,
}

type GrantSlot = (Instant, Arc<tokio::sync::Mutex<Grant>>);

#[derive(Default)]
struct Grant {
    request_hash: Option<[u8; 32]>,
    result: Option<(GrantReply, Option<String>, Option<String>)>,
}

#[derive(Default, Clone, Serialize)]
pub(crate) struct AcceptStatus {
    pub started: bool,
    pub pin: Option<String>,
    pub done: bool,
    pub error: Option<String>,
    pub connected_parent: bool,
    pub phones: usize,
}

impl State {
    pub(crate) async fn result(&self, code: &str) -> serde_json::Value {
        let slot = self
            .grants
            .lock()
            .unwrap()
            .get(code)
            .filter(|s| s.0.elapsed() < Duration::from_secs(240))
            .map(|s| s.1.clone());
        if let Some(slot) = slot {
            if let Some((reply, name, error)) = &slot.lock().await.result {
                return serde_json::json!({"done":true, "saved":reply.connection_saved, "name":name, "error":error});
            }
        }
        serde_json::json!({"done":false})
    }
}

pub(crate) async fn grant(
    hb: &Ctl,
    device_id: &str,
    req: GrantRequest,
    approve: impl Future<Output = Result<(), String>>,
    save: impl FnOnce(&GrantRequest, Option<&str>) -> Result<SavedConnection, String>,
) -> Result<GrantReply, (u16, String)> {
    let Some(code_id) = hb.invite_code_of(device_id) else {
        return Err((403, "not an invite".into()));
    };
    let hex = |s: &str, bytes: usize| aih_ohttp::unhex(s).is_some_and(|k| k.len() == bytes);
    if !hex(&req.herd_id, 16)
        || !hex(&req.parent_secret, 32)
        || crate::connection::https_origin(&req.relay).is_err()
        || req.user_code.is_empty()
        || req.jkt.is_empty()
        || req.user_code.len() > 32
        || req.jkt.len() > 128
    {
        return Err((400, "malformed grant request".into()));
    }
    let slot = {
        let mut grants = hb.invites.grants.lock().unwrap();
        grants.retain(|_, s| s.0.elapsed() < Duration::from_secs(240));
        grants
            .entry(code_id.clone())
            .or_insert_with(|| (Instant::now(), Default::default()))
            .1
            .clone()
    };
    let mut grant = slot.lock().await;
    if hb.invite_code_of(device_id).is_none() {
        return Err((403, "the invite expired".into()));
    }
    use sha2::{Digest, Sha256};
    let hash: [u8; 32] =
        Sha256::digest(serde_json::to_vec(&req).map_err(|e| (400, e.to_string()))?).into();
    if *grant.request_hash.get_or_insert(hash) != hash {
        return Err((
            409,
            "this invite already vouched for another request".into(),
        ));
    }
    if let Some((reply, _, _)) = &grant.result {
        return Ok(reply.clone());
    }
    let name = hb.invite_name(&code_id);
    approve.await.map_err(|e| (502, e))?;
    let (saved, save_error) = match save(&req, name.as_deref()) {
        Ok(saved) => (saved, None),
        Err(error) => {
            tracing::warn!(%error, "invited herd joined, but its connection was not saved");
            (SavedConnection::default(), Some(error))
        }
    };
    let reply = GrantReply {
        trusted_enrollments: hb.paired_enrollments(),
        connection_saved: saved.name.is_some(),
        recovery_proof: saved.recovery_proof,
    };
    grant.result = Some((reply.clone(), saved.name, save_error));
    Ok(reply)
}

#[derive(Clone)]
pub enum Event {
    Pin(String),
    Done {
        connected_parent: bool,
        phones: usize,
    },
}

#[derive(Default, Debug)]
pub(crate) struct SavedConnection {
    pub name: Option<String>,
    pub recovery_proof: Option<String>,
}

pub(crate) fn recovery_proof(secret_hex: &str, challenge: &str) -> Option<String> {
    use ring::hmac;
    let secret = aih_ohttp::unhex(secret_hex)?;
    let key = hmac::Key::new(hmac::HMAC_SHA256, &secret);
    let mut mac = hmac::Context::with_key(&key);
    mac.update(b"aih-invite-recover-v1\0");
    mac.update(challenge.as_bytes());
    Some(aih_ohttp::hex(mac.sign().as_ref()))
}

#[derive(Serialize, Deserialize)]
struct PendingParent {
    relay: String,
    key: String,
    attempt: String,
    reply: Option<GrantReply>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    herd_name: Option<String>,
}

struct Recovery {
    path: std::path::PathBuf,
    entries: Vec<PendingParent>,
}

impl Recovery {
    fn load(hb: &Ctl) -> Result<Self, String> {
        let path = hb.invite_recovery_path();
        let entries =
            crate::private_record::json_optional(&path, crate::private_record::TOKEN_LIMIT)
                .map_err(|e| e.to_string())?
                .unwrap_or_default();
        Ok(Self { path, entries })
    }

    fn stage(
        hb: &Ctl,
        relay: &str,
        key: &str,
        attempt: &str,
        herd_name: Option<String>,
    ) -> Result<Self, String> {
        let mut this = Self::load(hb)?;
        this.entries.push(PendingParent {
            relay: relay.to_owned(),
            key: key.to_owned(),
            attempt: attempt.to_owned(),
            reply: None,
            herd_name,
        });
        this.persist()?;
        Ok(this)
    }

    fn ready(&mut self, attempt: &str, reply: &GrantReply) -> Result<(), String> {
        let entry = self
            .entries
            .iter_mut()
            .rev()
            .find(|e| e.attempt == attempt)
            .ok_or("missing pending invite")?;
        entry.reply = Some(reply.clone());
        self.persist()
    }

    fn persist(&self) -> Result<(), String> {
        let json = serde_json::to_vec(&self.entries).map_err(|e| e.to_string())?;
        aih_platform::atomic_write(&self.path, &json).map_err(|e| e.to_string())
    }

    fn commit(
        mut self,
        hb: &Ctl,
        attempt: &str,
        reply: GrantReply,
        relay: &str,
        proposed: &str,
    ) -> Result<bool, String> {
        let parent = if reply.connection_saved {
            Some(proposed.to_owned())
        } else {
            self.entries
                .iter()
                .find(|entry| {
                    entry.relay == relay
                        && entry.key != proposed
                        && reply.recovery_proof.as_ref().is_some_and(|proof| {
                            recovery_proof(&entry.key, proposed).as_ref() == Some(proof)
                        })
                })
                .map(|entry| entry.key.clone())
        };
        let name = relay.trim_start_matches("https://");
        let herd_name = self
            .entries
            .iter()
            .find(|entry| entry.attempt == attempt)
            .and_then(|entry| entry.herd_name.clone());
        hb.commit_invite(
            attempt,
            reply.trusted_enrollments,
            parent.as_deref().map(|secret| (secret, name)),
            herd_name,
        )?;
        self.entries.retain(|entry| entry.relay != relay);
        if let Err(error) = self.persist() {
            tracing::warn!(%error,"could not clean up completed invite recovery");
        }
        Ok(parent.is_some())
    }
}

pub(crate) fn resume(hb: &Ctl) -> Result<bool, String> {
    resume_from(hb, &aih_auth::client::default_dir())
}

fn resume_from(hb: &Ctl, auth_dir: &std::path::Path) -> Result<bool, String> {
    let journal = Recovery::load(hb)?;
    if journal.entries.is_empty() {
        return Ok(false);
    }
    let Ok(creds) = aih_auth::client::read(auth_dir) else {
        return Ok(false);
    };
    let Some(attempt) = creds.sponsored_attempt.as_deref() else {
        return Ok(false);
    };
    if let Some(entry) = journal
        .entries
        .iter()
        .find(|entry| entry.attempt == attempt)
    {
        if let Some(reply) = entry.reply.clone() {
            let relay = entry.relay.clone();
            let key = entry.key.clone();
            journal.commit(hb, attempt, reply, &relay, &key)?;
            return Ok(true);
        }
    }
    Ok(false)
}

pub fn signed_in() -> Result<bool, String> {
    match aih_auth::client::read(&aih_auth::client::default_dir()) {
        Ok(_) => Ok(true),
        Err(e)
            if e.downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
        {
            Ok(false)
        }
        Err(e) => Err(format!("could not read the herd credential: {e}")),
    }
}

pub async fn accept(
    hb: Ctl,
    link: String,
    name: Option<String>,
    emit: impl Fn(Event) + Send + Sync + 'static,
) -> Result<(), String> {
    if signed_in()? {
        return Err("this herd is already signed in".into());
    }
    aih_auth::client::suppress_auto_login();
    let cfg = crate::tunnel::load().ok_or("no relay configured")?;
    let herd_id = hb.canonical_id().ok_or("this herd has no routing id")?;
    let relay = aih_swarm::bootstrap::endpoint(&cfg.url, false)?;
    let parent_host = crate::relay_client::relay_base(&link).ok_or("that is not an invite link")?;

    let (code_tx, code_rx) = tokio::sync::oneshot::channel::<(String, String)>();
    let dir = aih_auth::client::default_dir();
    let login = async {
        aih_auth::client::login_sponsored_credential(
            aih_auth::client::ISSUER,
            &dir,
            move |user_code, jkt| {
                let _ = code_tx.send((user_code, jkt));
            },
        )
        .await
        .map_err(|e| e.to_string())
    };
    tokio::pin!(login);
    let (user_code, jkt) = tokio::select! {
        biased;
        code = code_rx => code.map_err(|_| "sign-in could not start")?,
        result = &mut login => return result.and(Err("sign-in ended before approval".into())),
    };
    let emit = std::sync::Arc::new(emit);
    let pin_emit = emit.clone();
    let parent_secret = crate::tunnel::new_secret().map_err(|e| e.to_string())?;
    let attempt = aih_auth::client::sponsored_attempt(&user_code, &jkt);
    let mut request = GrantRequest {
        user_code,
        jkt,
        name: name.clone().unwrap_or_else(crate::connection::hostname),
        relay,
        herd_id,
        parent_secret: parent_secret.clone(),
        recover: false,
    };
    let ctl = hb.clone();
    let peer = parent_host.clone();
    let retry_id = attempt.clone();
    let (reply, mut recovery) = tokio::task::spawn_blocking(move || -> Result<_, String> {
        let dial = crate::connection::invite_ask(&link, |pin| {
            pin_emit(Event::Pin(pin.to_string()));
            Ok(())
        })
        .map_err(|e| e.to_string())?;
        let recovery = Recovery::stage(&ctl, &peer, &request.parent_secret, &retry_id, name)?;
        request.recover = recovery
            .entries
            .iter()
            .any(|entry| entry.relay == peer && entry.key != request.parent_secret);
        let body = serde_json::to_vec(&request).map_err(|e| e.to_string())?;
        let mut last = String::from("the inviting herd did not answer");
        for _ in 0..3 {
            match dial.post(
                "/api/invite/grant",
                &[("content-type", "application/json")],
                &body,
            ) {
                Ok((200, bytes)) => {
                    return serde_json::from_slice::<GrantReply>(&bytes)
                        .map(|reply| (reply, recovery))
                        .map_err(|e| e.to_string())
                }
                Ok((status, bytes)) if status < 500 => {
                    return Err(format!(
                        "the inviting herd refused ({status}): {}",
                        String::from_utf8_lossy(&bytes)
                    ))
                }
                Ok((status, _)) => last = format!("the inviting herd answered {status}"),
                Err(e) => last = e.to_string(),
            }
            std::thread::sleep(std::time::Duration::from_secs(2));
        }
        Err(last)
    })
    .await
    .map_err(|e| e.to_string())??;

    recovery.ready(&attempt, &reply)?;
    let issued = login.await?;
    let phones = reply.trusted_enrollments.len();
    match recovery.commit(&hb, &attempt, reply, &parent_host, &parent_secret) {
        Ok(connected_parent) => emit(Event::Done {
            connected_parent,
            phones,
        }),
        Err(error) => {
            aih_auth::client::rollback_sponsored(&dir, &issued)
                .await
                .map_err(|e| format!("{error}; could not roll back the child sign-in: {e}"))?;
            return Err(error);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn approved_invite(hb: &Ctl, name: Option<&str>) -> String {
        let (code_id, _) = hb.invite_code(name.map(str::to_owned)).unwrap();
        let started = hb
            .pair_request(
                "box",
                "linux",
                "aih",
                "relay",
                Some(&code_id),
                "",
                None,
                None,
            )
            .unwrap();
        let pin = started.pin.clone().unwrap();
        let minted = started.rekey.clone().unwrap();
        hb.pair_approve(&started.pair_id, &pin, None, "Mac", "socket")
            .unwrap();
        hb.candidates()
            .into_iter()
            .find(|c| c.secret == minted)
            .unwrap()
            .device_id
    }

    fn request(code: &str) -> GrantRequest {
        GrantRequest {
            user_code: code.into(),
            jkt: "k".into(),
            name: "box".into(),
            relay: "https://relay.example".into(),
            herd_id: "ab".repeat(16),
            parent_secret: "11".repeat(32),
            recover: false,
        }
    }

    #[tokio::test]
    async fn a_grant_vouches_once_and_repeats_idempotently() {
        let hb = crate::http_backend::test_util::isolated();
        let device = approved_invite(&hb, Some("Build runner"));
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let go = |code: &'static str| {
            let calls = &calls;
            let hb = &hb;
            let device = device.clone();
            async move {
                grant(
                    hb,
                    &device,
                    request(code),
                    async {
                        calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        Ok(())
                    },
                    |request, name| {
                        assert_eq!(request.name, "box");
                        assert_eq!(name, Some("Build runner"));
                        Ok(SavedConnection {
                            name: name.map(str::to_owned),
                            ..Default::default()
                        })
                    },
                )
                .await
            }
        };
        let first = go("AAAAA-AAAAA").await.unwrap();
        assert!(first.connection_saved);
        assert_eq!(
            go("AAAAA-AAAAA").await.unwrap(),
            first,
            "a retry gets the same answer"
        );
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "auth is asked once"
        );
        assert_eq!(
            go("BBBBB-BBBBB").await.unwrap_err().0,
            409,
            "bound to its first code"
        );
    }

    #[tokio::test]
    async fn a_grant_needs_an_invite_secret_valid_shapes_and_auth_consent() {
        let hb = crate::http_backend::test_util::isolated();
        let ok = || async { Ok(()) };
        let saved = |_: &GrantRequest, _: Option<&str>| {
            Ok(SavedConnection {
                name: Some("box".into()),
                ..Default::default()
            })
        };
        assert_eq!(
            grant(&hb, "not-a-device", request("A"), ok(), saved)
                .await
                .unwrap_err()
                .0,
            403
        );
        let device = approved_invite(&hb, None);
        let mut bad = request("A");
        bad.herd_id = "xyz".into();
        assert_eq!(
            grant(&hb, &device, bad, ok(), saved).await.unwrap_err().0,
            400
        );
        let mut bad = request("A");
        bad.relay = "http://relay.example".into();
        assert_eq!(
            grant(&hb, &device, bad, ok(), saved).await.unwrap_err().0,
            400
        );
        let refused = grant(
            &hb,
            &device,
            request("A"),
            async { Err("no".to_string()) },
            saved,
        )
        .await;
        assert_eq!(refused.unwrap_err().0, 502);
        let after = grant(&hb, &device, request("A"), ok(), |_, _| {
            Err("disk full".to_string())
        })
        .await
        .unwrap();
        assert!(
            !after.connection_saved,
            "auth already consented: report, do not fail"
        );
    }
    fn box_saved() -> SavedConnection {
        SavedConnection {
            name: Some("box".into()),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn concurrent_different_requests_sponsor_one_enrollment() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let hb = crate::http_backend::test_util::isolated();
        let device = approved_invite(&hb, None);
        let calls = AtomicUsize::new(0);
        let go = |code: &'static str| {
            grant(
                &hb,
                &device,
                request(code),
                async {
                    calls.fetch_add(1, Ordering::SeqCst);
                    tokio::task::yield_now().await;
                    Ok(())
                },
                |_, _| Ok(box_saved()),
            )
        };
        let (a, b) = tokio::join!(go("AAAAA-AAAAA"), go("BBBBB-BBBBB"));
        assert!(a.is_ok() != b.is_ok(), "exactly one request is sponsored");
        assert_eq!(a.err().or(b.err()).unwrap().0, 409);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_lost_auth_response_is_retried_into_one_grant_and_one_connection() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let hb = crate::http_backend::test_util::isolated();
        let device = approved_invite(&hb, None);
        let saves = AtomicUsize::new(0);
        let go = |code: &'static str, lost: bool| {
            grant(
                &hb,
                &device,
                request(code),
                async move {
                    if lost {
                        Err("timed out".to_string())
                    } else {
                        Ok(())
                    }
                },
                |_, _| {
                    saves.fetch_add(1, Ordering::SeqCst);
                    Ok(box_saved())
                },
            )
        };
        assert_eq!(go("AAAAA-AAAAA", true).await.unwrap_err().0, 502);
        assert_eq!(
            go("BBBBB-BBBBB", false).await.unwrap_err().0,
            409,
            "bound before auth was asked"
        );
        let first = go("AAAAA-AAAAA", false).await.unwrap();
        assert_eq!(go("AAAAA-AAAAA", false).await.unwrap(), first);
        assert_eq!(saves.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_recovered_parent_key_needs_a_proof_made_with_that_key() {
        let relay = "https://laptop";
        let (lost, fresh) = ("11".repeat(32), "22".repeat(32));
        let commit = |proof: Option<String>| {
            let hb = crate::http_backend::test_util::isolated();
            Recovery::stage(&hb, relay, &lost, "earlier", None).unwrap();
            let reply = GrantReply {
                trusted_enrollments: vec![],
                connection_saved: false,
                recovery_proof: proof,
            };
            let connected = Recovery::stage(&hb, relay, &fresh, "retry", None)
                .unwrap()
                .commit(&hb, "retry", reply, relay, &fresh)
                .unwrap();
            let secrets: Vec<String> = hb.candidates().into_iter().map(|c| c.secret).collect();
            assert!(!secrets.contains(&fresh), "the parent never saved this key");
            assert!(Recovery::load(&hb).unwrap().entries.is_empty());
            (connected, secrets.contains(&lost))
        };
        assert_eq!(commit(recovery_proof(&lost, &fresh)), (true, true));
        assert_eq!(commit(recovery_proof(&fresh, &fresh)), (false, false));
        assert_eq!(commit(None), (false, false));
    }

    #[test]
    fn a_reply_registers_the_parent_only_when_it_saved_a_connection() {
        let hb = crate::http_backend::test_util::isolated();
        let secret = "11".repeat(32);
        let reply = GrantReply {
            trusted_enrollments: vec!["phone-1".into()],
            connection_saved: false,
            recovery_proof: None,
        };
        Recovery::stage(&hb, "https://laptop", &secret, "without-connection", None)
            .unwrap()
            .commit(
                &hb,
                "without-connection",
                reply.clone(),
                "https://laptop",
                &secret,
            )
            .unwrap();
        assert!(
            hb.candidates().iter().all(|c| c.secret != secret),
            "secret discarded"
        );

        let reply = GrantReply {
            connection_saved: true,
            ..reply
        };
        Recovery::stage(&hb, "https://laptop", &secret, "with-connection", None)
            .unwrap()
            .commit(&hb, "with-connection", reply, "https://laptop", &secret)
            .unwrap();
        assert!(hb.candidates().iter().any(|c| c.secret == secret));
        assert!(hb.devices().iter().any(|d| d.name == "laptop"));
    }

    #[test]
    fn a_restart_cleans_up_the_journal_for_an_already_committed_invite() {
        let hb = crate::http_backend::test_util::isolated();
        let auth = tempfile::tempdir().unwrap();
        let attempt = "sponsored-attempt";
        aih_platform::atomic_write(
            &auth.path().join("credentials.json"),
            &serde_json::to_vec(&serde_json::json!({
                "issuer": "https://issuer.example",
                "access_token": "fixture",
                "refresh_token": "fixture",
                "expires_at": 0,
                "sponsored_attempt": attempt,
            }))
            .unwrap(),
        )
        .unwrap();
        let mut recovery = Recovery::stage(
            &hb,
            "https://laptop",
            &"11".repeat(32),
            attempt,
            Some("Build runner".into()),
        )
        .unwrap();
        recovery
            .ready(
                attempt,
                &GrantReply {
                    trusted_enrollments: vec!["phone-1".into()],
                    connection_saved: true,
                    recovery_proof: None,
                },
            )
            .unwrap();

        assert!(resume_from(&hb, auth.path()).unwrap());
        assert_eq!(hb.devices().len(), 1);

        // Replay the state left by an interruption after the token table was saved.
        recovery.persist().unwrap();
        hb.init_tokens().unwrap();
        assert_eq!(hb.herd_name(), "Build runner");
        assert!(resume_from(&hb, auth.path()).unwrap());
        assert_eq!(hb.devices().len(), 1);
        assert!(Recovery::load(&hb).unwrap().entries.is_empty());
    }
}
