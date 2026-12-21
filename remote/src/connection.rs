//! `aih connection`: the herds this machine can reach through the relay, kept
//! in the same store the mac app reads — `remote.json` for the row, Keychain on macOS
//! for the credential pairing earned — so a herd added here is a herd the app
//! shows and `aih ssh` dials. `add` walks the pairing the app's own
//! `--add-remote` walks: seal on the code, print the PIN, wait for the yes,
//! and write nothing until the herd has answered on the earned credential.

use std::io::Read;

use aih_ohttp::Keys;
use serde_json::{json, Value};

#[cfg(target_os = "macos")]
use crate::credentials::{keychain_is_locked, prompt_keychain_unlock, UnlockReason};
use crate::credentials::{Credential, CredentialStore};
use crate::error::{AppError, Result};
use crate::relay_client::{defaults_domains, relay_base, remote_json_path, Creds, Dial};
use crate::util::terminal_label;

fn err(s: impl Into<String>) -> AppError {
    AppError::Client(s.into())
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[cfg(unix)]
pub(crate) fn hostname() -> String {
    let mut buf = [0u8; 256];
    if unsafe { libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len()) } == 0 {
        let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
        let s = String::from_utf8_lossy(&buf[..end]).trim().to_string();
        if !s.is_empty() {
            return s.trim_end_matches(".local").to_string();
        }
    }
    "this machine".into()
}

pub fn rows() -> Result<Vec<Value>> {
    let path = remote_json_path();
    match std::fs::read_to_string(&path) {
        Ok(text) => {
            serde_json::from_str(&text).map_err(|e| err(format!("{}: {e}", path.display())))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(err(format!("{}: {e}", path.display()))),
    }
}

/// Fences metadata updates and native-client credential rotations together.
pub(crate) fn lock_updates() -> Result<aih_platform::Lock> {
    let path = remote_json_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    Ok(aih_platform::Lock::acquire(
        &path.with_extension("rpc.lock"),
    )?)
}

/// Atomic connection metadata. On macOS credentials go only to Keychain.
#[cfg(unix)]
fn write_rows(rows: &[Value]) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        let mut rows = rows.to_vec();
        strip_saved_credentials(&mut rows, |base, token| {
            CredentialStore::store_token(&write_domain()?, base, token)
        })?;
        return write_rows_at(&remote_json_path(), &rows);
    }
    #[cfg(not(target_os = "macos"))]
    write_rows_at(&remote_json_path(), rows)
}

#[cfg(target_os = "macos")]
fn strip_saved_credentials(
    rows: &mut [Value],
    mut save: impl FnMut(&str, &str) -> Result<()>,
) -> Result<()> {
    for row in rows {
        let Some(link) = row["link"].as_str() else {
            continue;
        };
        let clean = if let Some(base) = relay_base(link) {
            format!("aih+relay://{}", base.split_once("://").unwrap().1)
        } else if let Some((url, token)) = link.split_once('#') {
            let Ok(uri) = url.parse::<hyper::http::Uri>() else {
                continue;
            };
            let Some(scheme @ ("http" | "https")) = uri.scheme_str() else {
                continue;
            };
            let Some(authority) = uri.authority() else {
                continue;
            };
            let base = format!("{scheme}://{authority}");
            if !token.is_empty() {
                save(&base, &crate::relay_client::pct_decode(token))?;
            }
            base
        } else {
            continue;
        };
        row["link"] = json!(clean);
    }
    Ok(())
}

#[cfg(unix)]
fn write_rows_at(path: &std::path::Path, rows: &[Value]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let bytes = serde_json::to_vec(rows).map_err(|e| err(e.to_string()))?;
    let tmp = path.with_extension(format!(
        "json.{}.{}",
        std::process::id(),
        aih_ohttp::hex(&aih_ohttp::rand_bytes::<16>())
    ));
    // A pairing link must be private from its first byte, even on macOS where
    // the app's existing support directory may be 0755. Exclusive creation
    // also prevents a stale or attacker-created temporary symlink being followed.
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp)?;
    let result = (|| {
        file.write_all(&bytes)?;
        file.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result.map_err(AppError::Io)
}

fn is_relay(row: &Value) -> bool {
    row["link"]
        .as_str()
        .is_some_and(|l| relay_base(l).is_some())
}

fn host_of(base: &str) -> &str {
    base.split("://").nth(1).unwrap_or(base)
}

/// The `s=` in either spelling of the link: the pairing code.
fn code_of(link: &str) -> Option<Vec<u8>> {
    let tail = link.split_once(['?', '#'])?.1;
    let hex = tail
        .split(['&', '#'])
        .find_map(|kv| kv.strip_prefix("s="))?;
    aih_ohttp::unhex(&crate::relay_client::pct_decode(hex)).filter(|k| k.len() == 32)
}

/// The QR device ID used by the herd to identify requests from this link.
pub fn pairing_code_id(link: &str) -> Option<String> {
    let code = aih_ohttp::hex(&code_of(link)?);
    Some(crate::util::secret_id(&code)[..16].to_owned())
}

fn credential_key(base: &str, herd_id: Option<&str>) -> String {
    match herd_id.filter(|h| !h.is_empty()) {
        Some(h) => format!("{base}|{h}"),
        None => base.to_string(),
    }
}

/// Where a paired secret is filed, or the first domain that has any — the app
/// that is actually in use — else the installed app's.
fn paired_secret(base: &str, herd_id: Option<&str>) -> Result<Option<(String, String)>> {
    let key = credential_key(base, herd_id);
    for domain in defaults_domains() {
        if let Some(record) = CredentialStore::get(&domain, &key)? {
            return Ok(Some((domain, record.secret)));
        }
    }
    Ok(None)
}

fn write_domain() -> Result<String> {
    let domains = defaults_domains();
    for domain in &domains {
        if !CredentialStore::list(domain)?.is_empty() {
            return Ok(domain.clone());
        }
    }
    Ok(domains[0].clone())
}

pub(crate) fn clipboard_command() -> std::process::Command {
    use std::process::Command;
    if cfg!(target_os = "macos") {
        Command::new("pbpaste")
    } else if cfg!(windows) {
        let mut c = Command::new("powershell.exe");
        c.args(["-NoProfile", "-Command", "Get-Clipboard -Raw"]);
        c
    } else {
        let mut c = Command::new("wl-paste");
        c.arg("--no-newline");
        c
    }
}

fn read_link(given: Option<&str>) -> Result<String> {
    let raw = match given {
        Some("-") => {
            let mut s = String::new();
            std::io::stdin().read_to_string(&mut s)?;
            s
        }
        Some(l) => l.to_string(),
        None => match clipboard_command().output() {
            Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).into_owned(),
            _ => String::new(),
        },
    };
    let link = raw.trim().to_string();
    if relay_base(&link).is_none() || code_of(&link).is_none() {
        return Err(err(if given.is_none() {
            "the clipboard does not hold a herd link (aih+relay://… or the web.aiherd.dev URL); \
             pass it as an argument, or `-` to read stdin"
                .to_string()
        } else {
            "invalid herd link or pairing code".to_string()
        }));
    }
    Ok(link)
}

fn free_name(base: &str, rows: &[Value], herd_id: &str) -> String {
    let taken = |n: &str| {
        rows.iter().any(|r| {
            r["name"]
                .as_str()
                .is_some_and(|name| name.eq_ignore_ascii_case(n))
                && r["herdId"].as_str() != Some(herd_id)
        })
    };
    if !taken(base) {
        return base.to_string();
    }
    let mut n = 2;
    while taken(&format!("{base} {n}")) {
        n += 1;
    }
    format!("{base} {n}")
}

/// Pair with the herd the link names, and keep it once it says yes.
pub fn add(link: Option<&str>, name: Option<&str>) -> Result<()> {
    add_for_command(link, name, "aih")
}

pub fn add_for_command(link: Option<&str>, name: Option<&str>, executable: &str) -> Result<()> {
    #[cfg(target_os = "macos")]
    if keychain_is_locked()? {
        prompt_keychain_unlock(UnlockReason::Pair)?;
    }
    let link = read_link(link)?;
    let base = relay_base(&link).unwrap();
    let row = pair_with_unlock(&link, name, true, |pin| {
        crate::cli_println!(
            "Pairing code {} — approve it on {} to let this machine in.",
            terminal_label(pin),
            terminal_label(host_of(&base))
        )?;
        Ok(())
    })?;
    let name = row["name"].as_str().unwrap_or("herd");
    let shared_with_app = executable == "aih";
    #[cfg(target_os = "macos")]
    let shared_with_app = shared_with_app && crate::credentials::alternate_keychain_id().is_none();
    crate::cli_println!(
        "Saved {} ({}) — `{executable} ssh {}` works now.{}",
        terminal_label(name),
        terminal_label(host_of(&base)),
        terminal_label(&shell_word(name)),
        if shared_with_app {
            " AIHerd lists it on its next launch."
        } else {
            ""
        }
    )?;
    Ok(())
}

/// Pairing core with transient progress, without CLI output or link logging.
pub fn pair(
    link: &str,
    name: Option<&str>,
    on_pin: impl FnMut(&str) -> Result<()>,
) -> Result<Value> {
    pair_with_unlock(link, name, false, on_pin)
}

fn pair_with_unlock(
    link: &str,
    name: Option<&str>,
    #[cfg_attr(not(target_os = "macos"), allow(unused_variables))] interactive: bool,
    mut on_pin: impl FnMut(&str) -> Result<()>,
) -> Result<Value> {
    let (link, dial, profile) = ask(link, &mut on_pin, false)?;
    let base = relay_base(&link).unwrap();
    // Approval authenticated the device's routing id. Persist it before any
    // optional metadata fetch: a transient /api/herd failure must not discard
    // an approved key or strand it without a saved connection row.
    let (secret_hex, herd_id) = dial.current();
    if herd_id.len() != 32 || aih_ohttp::unhex(&herd_id).is_none() {
        return Err(err("approved credential has no valid routing id"));
    }
    #[cfg(target_os = "macos")]
    let before_unlock = if interactive && keychain_is_locked()? {
        let existing = paired_row_id(&rows()?, &herd_id);
        prompt_keychain_unlock(UnlockReason::SaveApproved)?;
        Some(existing)
    } else {
        None
    };
    // Serialize final credential/metadata writes with native bridge requests.
    // A slow old request must not overwrite credentials earned by a new pair.
    let _update = lock_updates()?;
    let mut rows = rows()?;
    #[cfg(target_os = "macos")]
    if let Some(before) = before_unlock {
        if paired_row_id(&rows, &herd_id) != before {
            return Err(err("The saved connection changed while unlocking the Keychain. Retry with a fresh pairing link."));
        }
    }
    let domain = write_domain()?;
    if rows
        .iter()
        .filter(|r| r["herdId"].as_str() == Some(&herd_id))
        .any(|row| {
            row["genesisHash"]
                .as_str()
                .is_some_and(|old| Some(old) != profile.as_ref().map(|s| s.id.as_str()))
        })
    {
        return Err(err(
            "cannot replace this saved herd with a different relay profile",
        ));
    }
    for key in [
        credential_key(&base, Some(&herd_id)),
        credential_key(&base, None),
    ] {
        CredentialStore::put(
            &domain,
            &key,
            Credential {
                id: herd_id.clone(),
                secret: secret_hex.clone(),
            },
        )?;
    }

    let base_name = name
        .map(str::to_string)
        .unwrap_or_else(|| host_of(&base).to_string());
    let row_name = free_name(&base_name, &rows, &herd_id);
    rows.retain(|r| {
        r["herdId"].as_str() != Some(herd_id.as_str()) && r["link"].as_str() != Some(link.as_str())
    });
    let mut saved = json!({
        "id": uuid(),
        "name": row_name,
        "link": link,
        "herdId": herd_id,
        "customName": name.is_some(),
    });
    if let Some(profile) = &profile {
        saved["link"] = json!(format!("aih+relay://{}", host_of(&base)));
        crate::org_relay::save_pin(&mut saved, profile);
    }
    rows.push(saved.clone());
    write_rows(&rows)?;
    drop(_update);
    // Naming is best effort after the credential and connection are safe.
    if name.is_none() {
        if let Ok((200, body)) = dial.get("/api/herd") {
            if let Ok(herd) = serde_json::from_slice::<Value>(&body) {
                if let Some(label) = herd["name"].as_str().filter(|s| !s.trim().is_empty()) {
                    let _ = (|| -> Result<()> {
                        let _update = lock_updates()?;
                        let mut rows = self::rows()?;
                        let label: String = label.chars().take(128).collect();
                        let label = free_name(&label, &rows, &herd_id);
                        if let Some(row) = rows.iter_mut().find(|r| r["id"] == saved["id"]) {
                            row["name"] = json!(label);
                            write_rows(&rows)?;
                            saved["name"] = json!(label);
                        }
                        Ok(())
                    })();
                }
            }
        }
    }
    Ok(saved)
}

#[cfg(target_os = "macos")]
fn paired_row_id(rows: &[Value], herd_id: &str) -> Option<String> {
    rows.iter()
        .find(|row| row["herdId"].as_str() == Some(herd_id))
        .and_then(|row| row["id"].as_str())
        .map(str::to_owned)
}

#[cfg(feature = "gateway")]
pub(crate) fn invite_ask(link: &str, on_pin: impl FnMut(&str) -> Result<()>) -> Result<Dial> {
    Ok(ask(link, on_pin, true)?.1)
}

fn ask(
    link: &str,
    mut on_pin: impl FnMut(&str) -> Result<()>,
    invite: bool,
) -> Result<(
    String,
    Dial,
    Option<std::sync::Arc<aih_swarm::bootstrap::Swarm>>,
)> {
    let link = read_link(Some(link))?;
    let base = relay_base(&link).unwrap();
    let profile = crate::org_relay::for_link(&link, &base).map_err(err)?;
    if invite && profile.is_some() {
        return Err(err("invites are not available on a private relay"));
    }
    if profile.is_none()
        && rows()?.iter().any(|row| {
            !row["genesisHash"].is_null()
                && row["link"].as_str().and_then(relay_base).as_deref() == Some(base.as_str())
        })
    {
        return Err(err(
            "this saved private relay requires a link with its genesis hash",
        ));
    }
    let code = code_of(&link).unwrap();
    let dial = Dial::new(Creds {
        profile: profile.clone(),
        base: base.clone(),
        id: Keys::derive(&code).id(),
        secret: code,
        store: None,
    });
    let platform = crate::hostinfo::system()
        .os
        .unwrap_or_else(|| std::env::consts::OS.to_string());
    let mut ask = json!({"name": hostname(), "platform": platform, "user_agent": "aih"});
    if let Some(profile) = &profile {
        ask["g"] = json!(profile.id);
    }
    let (status, body) = dial.post(
        "/api/pair/request",
        &[("content-type", "application/json")],
        ask.to_string().as_bytes(),
    )?;
    if status == 401 || status == 400 {
        return Err(err("the herd did not accept the code — mint a fresh link"));
    }
    let started: Value = serde_json::from_slice(&body)
        .map_err(|_| err(format!("the herd answered {status} to the pairing request")))?;
    let (Some(pair_id), Some(pin)) = (started["pair_id"].as_str(), started["pin"].as_str()) else {
        return Err(err(started["error"]
            .as_str()
            .unwrap_or("pairing unavailable")
            .to_string()));
    };
    if pin.len() != 3 || !pin.bytes().all(|b| b.is_ascii_digit()) {
        return Err(err("the herd returned an invalid pairing code"));
    }
    on_pin(pin)?;

    // Network reads need not align with SSE events or even UTF-8 characters.
    let mut wait = PairWait::default();
    let status = dial.stream(
        &format!("/api/pair/wait?id={}", crate::client::encode(pair_id)),
        |frame| wait.push(&frame),
    );
    if invite && wait.verdict.is_none() && !wait.overflow && !matches!(status, Ok(400 | 403 | 404))
    {
        return Ok((link, dial, profile));
    }
    let status = status?;
    match wait.verdict {
        Some((event, _)) if event == "approved" && !wait.overflow => {}
        Some((_, reason)) => return Err(err(format!("the herd said no: {reason}"))),
        None => {
            return Err(err(format!(
                "pairing wait ended without approval (status {status})"
            )))
        }
    }

    Ok((link, dial, profile))
}

#[cfg(any(test, feature = "gateway"))]
pub(crate) fn https_origin(base: &str) -> Result<String> {
    if !base.starts_with("https://") || base.trim_end_matches('/').contains(['#', '?', '@', '\\']) {
        return Err(err("the invited herd's relay must be an HTTPS origin"));
    }
    if base["https://".len()..].trim_end_matches('/').contains('/') {
        return Err(err("the invited herd's relay must not contain a path"));
    }
    aih_swarm::bootstrap::endpoint(base, false).map_err(err)
}

#[cfg(feature = "gateway")]
pub(crate) fn save_invited(
    request: &crate::invite::GrantRequest,
    chosen_name: Option<&str>,
) -> Result<crate::invite::SavedConnection> {
    use crate::invite::SavedConnection;
    let (base, herd_id, secret_hex, name) = (
        &request.relay,
        &request.herd_id,
        &request.parent_secret,
        chosen_name.unwrap_or(&request.name),
    );
    if herd_id.len() != 32 || aih_ohttp::unhex(herd_id).is_none() {
        return Err(err("invalid herd id"));
    }
    if secret_hex.len() != 64 || aih_ohttp::unhex(secret_hex).is_none() {
        return Err(err("invalid device secret"));
    }
    let base = https_origin(base)?;
    let base = base.as_str();
    let _update = lock_updates()?;
    let mut rows = rows()?;
    let herd_id = &herd_id.to_ascii_lowercase();
    if let Some(row) = rows.iter().find(|r| {
        r["herdId"]
            .as_str()
            .is_some_and(|id| id.eq_ignore_ascii_case(herd_id))
    }) {
        let mut saved = SavedConnection::default();
        if request.recover && row["link"].as_str().and_then(relay_base).as_deref() == Some(base) {
            if let Some((_, secret)) = paired_secret(base, Some(herd_id))? {
                saved.recovery_proof = crate::invite::recovery_proof(&secret, secret_hex);
            }
        }
        return Ok(saved);
    }
    let domain = write_domain()?;
    let key = credential_key(base, Some(herd_id));
    let previous = CredentialStore::get(&domain, &key)?;
    CredentialStore::put(
        &domain,
        &key,
        Credential {
            id: herd_id.to_string(),
            secret: secret_hex.to_string(),
        },
    )?;
    let label: String = name.chars().filter(|c| !c.is_control()).take(64).collect();
    let label = if label.trim().is_empty() {
        host_of(base).to_string()
    } else {
        label
    };
    let row_name = free_name(&label, &rows, herd_id);
    rows.push(json!({
        "id": uuid(),
        "name": row_name,
        "link": format!("aih+relay://{}", host_of(base)),
        "herdId": herd_id,
        "customName": chosen_name.is_some(),
    }));
    if let Err(error) = write_rows(&rows) {
        match previous {
            Some(old) => CredentialStore::put(&domain, &key, old)?,
            None => CredentialStore::remove(&domain, &key)?,
        }
        return Err(error);
    }
    Ok(SavedConnection {
        name: Some(row_name),
        recovery_proof: None,
    })
}

#[derive(Default)]
struct PairWait {
    bytes: Vec<u8>,
    verdict: Option<(String, String)>,
    overflow: bool,
}
impl PairWait {
    fn push(&mut self, frame: &[u8]) {
        if self.overflow || self.verdict.is_some() {
            return;
        }
        if self.bytes.len().saturating_add(frame.len()) > 64 * 1024 {
            self.overflow = true;
            return;
        }
        self.bytes.extend_from_slice(frame);
        loop {
            let lf = self
                .bytes
                .windows(2)
                .position(|w| w == b"\n\n")
                .map(|at| (at, 2));
            let crlf = self
                .bytes
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .map(|at| (at, 4));
            let Some((at, delimiter)) = lf.into_iter().chain(crlf).min_by_key(|v| v.0) else {
                return;
            };
            if let Ok(event) = std::str::from_utf8(&self.bytes[..at]) {
                let mut kind = "";
                let mut data = Vec::new();
                for line in event.lines() {
                    if let Some(value) = line.strip_prefix("event:") {
                        kind = value.trim();
                    }
                    if let Some(value) = line.strip_prefix("data:") {
                        data.push(value.trim());
                    }
                }
                if matches!(kind, "approved" | "denied") {
                    self.verdict = Some((kind.to_string(), data.join("\n")));
                }
            }
            self.bytes.drain(..at + delimiter);
            if self.verdict.is_some() {
                self.bytes.clear();
                return;
            }
        }
    }
}

fn shell_word(s: &str) -> String {
    if s.chars()
        .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

fn uuid() -> String {
    crate::util::uuid_v4().to_uppercase()
}

/// One line per saved relay herd: what the relay's records say, no dial, so it
/// answers for a herd that is asleep. `--json` gives the same rows as objects.
pub fn list(json: bool) -> Result<()> {
    let rows = rows()?;
    let relays: Vec<&Value> = rows.iter().filter(|r| is_relay(r)).collect();
    if relays.is_empty() {
        if json {
            crate::cli_println!("[]")?;
        } else {
            crate::cli_println!("No relay herds saved. Add one with `aih connection add <link>`.")?;
        }
        return Ok(());
    }
    #[cfg(target_os = "macos")]
    {
        use std::io::IsTerminal;
        // Prompt once, outside the credential lock. Preserve per-row errors
        // if the Keychain is unavailable or the user declines to unlock it.
        if !json
            && std::io::stdin().is_terminal()
            && std::io::stdout().is_terminal()
            && std::io::stderr().is_terminal()
            && matches!(keychain_is_locked(), Ok(true))
        {
            if let Err(error) = prompt_keychain_unlock(UnlockReason::List) {
                crate::cli_eprintln!("{error}")?;
            }
        }
    }
    let agent = crate::tailnet::relay_agent()
        .redirects(0)
        .timeout(std::time::Duration::from_secs(10))
        .build();
    let mut out = Vec::new();
    for r in relays {
        let name = r["name"].as_str().unwrap_or("?");
        let link = r["link"].as_str().unwrap_or("");
        let base = relay_base(link).unwrap();
        let herd_id = r["herdId"].as_str();
        let mut row =
            json!({"name": name, "relay": host_of(&base), "herdId": herd_id, "paired": false});
        let paired = match paired_secret(&base, herd_id) {
            Ok(paired) => paired,
            Err(e) => {
                row["error"] = json!(e.to_string());
                out.push(row);
                continue;
            }
        };
        if let Some((_, secret_hex)) = paired {
            row["paired"] = json!(true);
            let id = herd_id
                .map(str::to_string)
                .or_else(|| aih_ohttp::unhex(&secret_hex).map(|k| Keys::derive(&k).id()));
            let keys = aih_ohttp::unhex(&secret_hex).map(|k| Keys::derive(&k));
            if let (Some(id), Some(keys)) = (id, keys) {
                match crate::org_relay::for_row(r) {
                    Err(reason) => {
                        row["error"] = json!(reason);
                        out.push(row);
                        continue;
                    }
                    Ok(Some(profile)) => {
                        let metadata = crate::relay_recovery::run(async {
                            for origin in crate::org_relay::origins(&profile, &base).ok()? {
                                let lookup = async {
                                    let blob = crate::org_relay::read_metadata(
                                        &profile,
                                        &origin,
                                        &format!("/v1/reg/{id}"),
                                        1024,
                                    )
                                    .await
                                    .ok()?;
                                    let published =
                                        aih_ohttp::verify_record(&id, &blob, now()).ok()?.seq;
                                    let away = crate::org_relay::read_metadata(
                                        &profile,
                                        &origin,
                                        &format!("/v1/box/{id}"),
                                        16384,
                                    )
                                    .await
                                    .ok()
                                    .and_then(|blob| {
                                        aih_ohttp::open_box(&keys, &id, &blob, now()).ok().flatten()
                                    });
                                    Some((published, away))
                                };
                                if let Ok(Some(record)) =
                                    tokio::time::timeout(std::time::Duration::from_secs(10), lookup)
                                        .await
                                {
                                    return Some(record);
                                }
                            }
                            None
                        })
                        .flatten();
                        if let Some((at, away)) = metadata {
                            row["publishedAt"] = json!(at);
                            row["published"] = json!(crate::client::ago(at as i64 * 1000));
                            if let Some((at, reason)) = away {
                                row["away"] = json!({"reason":reason,"at":at,"ago":crate::client::ago(at as i64 * 1000)});
                            }
                        }
                        out.push(row);
                        continue;
                    }
                    Ok(None) => {}
                }
                if crate::relay_admission::check_blocking(
                    &base,
                    aih_swarm::admission::Role::Directory,
                )
                .is_err()
                {
                    out.push(row);
                    continue;
                }
                let published = if crate::relay_directory::records_enabled() {
                    crate::relay_recovery::run(async {
                        let blob =
                            crate::relay_directory::lookup_record(&id, &[base.clone()]).await?;
                        crate::relay_record::verify(&id, blob, now())
                            .await
                            .ok()
                            .map(|r| r.seq)
                    })
                    .flatten()
                } else {
                    let mut blob = Vec::new();
                    agent
                        .get(&format!("{base}/v1/reg/{id}"))
                        .call()
                        .ok()
                        .and_then(|resp| resp.into_reader().read_to_end(&mut blob).ok())
                        .and_then(|_| aih_ohttp::verify_record(&id, &blob, now()).ok())
                        .map(|rec| rec.seq)
                };
                if let Some(at) = published {
                    row["publishedAt"] = json!(at);
                    row["published"] = json!(crate::client::ago(at as i64 * 1000));
                }
                let mut blob = Vec::new();
                let away = agent
                    .get(&format!("{base}/v1/box/{id}"))
                    .call()
                    .ok()
                    .and_then(|resp| resp.into_reader().read_to_end(&mut blob).ok())
                    .and_then(|_| aih_ohttp::open_box(&keys, &id, &blob, now()).ok().flatten());
                if let Some((at, reason)) = away {
                    row["away"] = json!({"reason": reason, "at": at, "ago": crate::client::ago(at as i64 * 1000)});
                }
            }
        }
        out.push(row);
    }
    if json {
        crate::cli_println!(
            "{}",
            serde_json::to_string_pretty(&out).map_err(|e| err(e.to_string()))?
        )?;
        return Ok(());
    }
    for row in &out {
        let mut cols = vec![
            row["name"].as_str().unwrap_or("?").to_string(),
            row["relay"].as_str().unwrap_or("?").to_string(),
        ];
        if row["paired"].as_bool() == Some(true) {
            cols.push("paired".into());
            cols.push(match row["published"].as_str() {
                Some(p) => format!("published {p}"),
                None => "no record on the relay".into(),
            });
            if let Some(a) = row.get("away") {
                cols.push(format!(
                    "away: {} ({})",
                    a["reason"].as_str().unwrap_or(""),
                    a["ago"].as_str().unwrap_or("")
                ));
            }
        } else if let Some(error) = row["error"].as_str() {
            cols.push(error.into());
        } else {
            cols.push("not paired on this Mac".into());
        }
        crate::cli_println!(
            "{}",
            cols.iter()
                .map(|col| terminal_label(col))
                .collect::<Vec<_>>()
                .join("\t")
        )?;
    }
    Ok(())
}

/// Rename a saved herd. The credential is keyed on relay and herd id, not the
/// name, so nothing else moves; `aih ssh <new>` works at once.
pub fn rename(old: &str, new: &str) -> Result<()> {
    let _update = lock_updates()?;
    let new = new.trim();
    if new.is_empty() {
        return Err(err("the new name is empty"));
    }
    let mut rows = rows()?;
    let Some(i) = rows.iter().position(|r| {
        is_relay(r)
            && r["name"]
                .as_str()
                .is_some_and(|n| n.eq_ignore_ascii_case(old))
    }) else {
        let names: Vec<&str> = rows
            .iter()
            .filter(|r| is_relay(r))
            .filter_map(|r| r["name"].as_str())
            .collect();
        return Err(err(format!(
            "no relay herd named {old:?}; saved: {names:?}"
        )));
    };
    if rows.iter().enumerate().any(|(j, r)| {
        j != i
            && r["name"]
                .as_str()
                .is_some_and(|n| n.eq_ignore_ascii_case(new))
    }) {
        return Err(err(format!("{new:?} already names another herd")));
    }
    rows[i]["name"] = json!(new);
    rows[i]["customName"] = json!(true);
    write_rows(&rows)?;
    crate::cli_println!(
        "Renamed {} to {}.",
        terminal_label(old),
        terminal_label(new)
    )?;
    Ok(())
}

/// Forget a herd here. The herd's own device list is where it is revoked.
pub fn rm(name: &str) -> Result<()> {
    let _update = lock_updates()?;
    let rows = rows()?;
    let Some(row) = rows
        .iter()
        .find(|r| {
            is_relay(r)
                && r["name"]
                    .as_str()
                    .is_some_and(|n| n.eq_ignore_ascii_case(name))
        })
        .cloned()
    else {
        let names: Vec<&str> = rows
            .iter()
            .filter(|r| is_relay(r))
            .filter_map(|r| r["name"].as_str())
            .collect();
        return Err(err(format!(
            "no relay herd named {name:?}; saved: {names:?}"
        )));
    };
    let base = relay_base(row["link"].as_str().unwrap_or("")).unwrap();
    forget_row(&rows, &row)?;
    crate::cli_println!(
        "Forgot {} ({}). It still counts as a paired device on the herd until revoked there.",
        terminal_label(row["name"].as_str().unwrap_or(name)),
        terminal_label(host_of(&base))
    )?;
    Ok(())
}

/// Forget exactly one saved native-client row without CLI output.
pub fn forget_saved(id: &str) -> Result<()> {
    let _update = lock_updates()?;
    let rows = rows()?;
    let row = rows
        .iter()
        .find(|row| is_relay(row) && row["id"].as_str() == Some(id))
        .ok_or_else(|| err("saved herd is unavailable"))?;
    forget_row(&rows, row)
}
fn forget_row(rows: &[Value], row: &Value) -> Result<()> {
    let base = relay_base(row["link"].as_str().unwrap_or("")).unwrap();
    let herd_id = row["herdId"].as_str();
    let kept: Vec<Value> = rows
        .iter()
        .filter(|r| r["id"] != row["id"])
        .cloned()
        .collect();
    write_rows(&kept)?;
    for d in defaults_domains() {
        for key in [credential_key(&base, herd_id), credential_key(&base, None)] {
            CredentialStore::remove(&d, &key)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_invited_relay_must_be_a_bare_https_origin() {
        assert_eq!(
            https_origin("https://relay.example/").unwrap(),
            https_origin("https://relay.example").unwrap()
        );
        for bad in [
            "http://relay.example",
            "aih+relay://relay.example",
            "https://user@relay.example",
            "https://user:pw@relay.example",
            "https://relay.example/path",
            "https://relay.example?s=1",
            "https://relay.example#bearer",
            "https://relay.example/#bearer",
            "https://relay.example\\@evil.example",
            "https://",
        ] {
            assert!(https_origin(bad).is_err(), "{bad}");
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn saved_mac_links_keep_routes_without_plaintext_credentials() {
        let mut rows = vec![
            json!({"link":"https://direct.example/path#bearer%2Bfixture"}),
            json!({"link":"https://web.aiherd.dev/#s=code-fixture&p=relay.example", "herdId":"herd"}),
            json!({"link":"aih+relay://other.example?s=code-fixture#other-bearer"}),
        ];
        let mut secrets = Vec::new();
        strip_saved_credentials(&mut rows, |base, token| {
            secrets.push((base.to_owned(), token.to_owned()));
            Ok(())
        })
        .unwrap();
        assert_eq!(
            secrets,
            vec![("https://direct.example".into(), "bearer+fixture".into())]
        );
        assert_eq!(rows[0]["link"], "https://direct.example");
        assert_eq!(rows[1]["link"], "aih+relay://relay.example");
        assert_eq!(rows[2]["link"], "aih+relay://other.example");
        assert_eq!(
            relay_base(rows[1]["link"].as_str().unwrap()).as_deref(),
            Some("https://relay.example")
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn failed_keychain_import_does_not_strip_the_only_copy() {
        let original = json!({"link":"https://direct.example#bearer-fixture"});
        let mut rows = vec![original.clone()];
        assert!(strip_saved_credentials(&mut rows, |_, _| Err(err("locked fixture"))).is_err());
        assert_eq!(rows, vec![original]);
    }

    #[cfg(unix)]
    #[test]
    fn connection_writes_do_not_follow_stale_temporary_symlinks() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("remote.json");
        let victim = dir.path().join("unrelated.txt");
        std::fs::write(&victim, b"untouched").unwrap();
        let stale = path.with_extension(format!("json.{}", std::process::id()));
        symlink(&victim, &stale).unwrap();
        let rows = vec![json!({"name": "herd", "link": "private pairing link"})];
        write_rows_at(&path, &rows).unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"untouched");
        assert!(stale.is_symlink());
        assert_eq!(
            serde_json::from_slice::<Vec<Value>>(&std::fs::read(&path).unwrap()).unwrap(),
            rows
        );
        write_rows_at(&path, &[]).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"[]");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 3);
    }

    #[test]
    fn the_code_is_read_from_either_spelling() {
        let hex = "ab".repeat(32);
        assert!(code_of(&format!("aih+relay://h:1?s={hex}")).is_some());
        assert!(code_of(&format!("https://web.aiherd.dev/#s={hex}&p=h:1")).is_some());
        assert!(code_of(&format!("https://web.aiherd.dev/#p=h:1&s={hex}")).is_some());
        assert!(code_of("aih+relay://h:1?s=abc").is_none());
    }

    #[test]
    fn pairing_wait_accepts_fragmented_events_and_bounds_pending_data() {
        let mut wait = PairWait::default();
        let input = "event: pending\r\ndata: {}\r\n\r\nevent: denied\r\ndata: café λ\r\n\r\n";
        for byte in input.as_bytes() {
            wait.push(&[*byte]);
        }
        assert_eq!(wait.verdict, Some(("denied".into(), "café λ".into())));
        let mut wait = PairWait::default();
        wait.push(b"event: pending\ndata: {}\n\nevent: approved\ndata: {}\n\n");
        assert_eq!(wait.verdict.as_ref().unwrap().0, "approved");
        let mut wait = PairWait::default();
        wait.push(&vec![b'a'; 65 * 1024]);
        assert!(wait.overflow);
        assert!(wait.bytes.is_empty());
    }

    #[test]
    fn a_taken_name_gets_a_number_unless_it_is_the_same_herd() {
        let rows = vec![
            json!({"name": "box", "herdId": "1"}),
            json!({"name": "box 2", "herdId": "2"}),
        ];
        assert_eq!(free_name("box", &rows, "3"), "box 3");
        assert_eq!(free_name("box", &rows, "1"), "box");
        assert_eq!(free_name("other", &rows, "3"), "other");
    }
}

#[cfg(windows)]
pub(crate) fn hostname() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Windows".into())
}
#[cfg(windows)]
fn write_rows(rows: &[Value]) -> Result<()> {
    aih_platform::atomic_write(
        &remote_json_path(),
        &serde_json::to_vec(rows).map_err(|e| err(e.to_string()))?,
    )?;
    Ok(())
}
