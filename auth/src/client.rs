//! Device-flow client. Credentials stay on the herd, never in the browser.
use crate::crypto::{now, private_write, ProofKey};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
pub const ISSUER: &str = "https://auth.aiherd.dev";
pub fn default_dir() -> PathBuf {
    std::env::var_os("AIH_AUTH_CLIENT_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            #[cfg(windows)]
            {
                return aih_platform::root(aih_platform::Root::Config).join("auth");
            }
            #[cfg(unix)]
            std::env::var_os("XDG_CONFIG_HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    PathBuf::from(std::env::var_os("HOME").expect("HOME")).join(".config")
                })
                .join("aiherd/auth")
        })
}
fn accounts_off(swarm: Option<&aih_swarm::bootstrap::Swarm>) -> bool {
    swarm.is_some_and(|s| s.genesis.auth == Some(aih_swarm::bootstrap::Auth::Tailnet))
}

fn tailnet_auth() -> bool {
    match aih_swarm::selected() {
        Ok(swarm) => accounts_off(swarm),
        Err(_) => true,
    }
}

pub fn http() -> Result<reqwest::Client> {
    if tailnet_auth() {
        bail!("accounts are off: this swarm authenticates by tailnet");
    }
    Ok(reqwest::Client::builder()
        .use_preconfigured_tls((*aih_swarm::tls::config()).clone())
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(20))
        .build()?)
}
#[derive(Serialize, Deserialize)]
pub struct Credentials {
    pub issuer: String,
    pub access_token: String,
    pub refresh_token: String,
    pub expires_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_credential: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issued_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renewal_required_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<Account>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sponsored_attempt: Option<String>,
}
/// The issuer's canonical account and the identity that signed this herd in.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Account {
    pub id: String,
    pub provider: String,
    pub display: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub emails: Vec<crate::AccountEmail>,
}
/// What a herd's UI says about relay sign-in.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SignIn {
    pub required: bool,
    pub account: Option<Account>,
    pub url: Option<String>,
    pub code: Option<String>,
    pub error: Option<String>,
}
#[derive(Default)]
struct Progress {
    refused: bool,
    url: Option<String>,
    code: Option<String>,
    error: Option<String>,
}
static PROGRESS: std::sync::Mutex<Progress> = std::sync::Mutex::new(Progress {
    refused: false,
    url: None,
    code: None,
    error: None,
});

const SIGN_IN_REJECTED: &str = "Cloud sign-in was rejected. Your account may have been deleted or access revoked. Sign in again to restore cloud access.";
const SIGN_IN_EXPIRED: &str =
    "Cloud authorization has expired. Sign in again to restore cloud access.";
const ACCOUNT_UNAVAILABLE: &str = "Saved sign-in found, but account details are unavailable. Check your connection and try again. To reset sign-in, run `aih logout` then `aih login`.";
const BROWSER_OPEN_FAILED: &str =
    "Could not open the browser. Open the sign-in URL manually to continue.";

#[derive(Serialize, Deserialize)]
struct CredentialRejection {
    credential_hash: String,
    message: String,
}

// Bound to the credential, so a delayed rejection cannot sign out a new login.
// Persist only its hash and a fixed message, never the token or server body.
fn credential_error(dir: &Path, c: &Credentials) -> Option<String> {
    if c.renewal_required_at.is_some_and(|at| at <= now()) {
        return Some(SIGN_IN_EXPIRED.into());
    }
    let rejection: CredentialRejection =
        serde_json::from_slice(&std::fs::read(dir.join("sign-in-error.json")).ok()?).ok()?;
    (rejection.credential_hash == crate::crypto::hash(c.relay_token())).then_some(rejection.message)
}

fn record_credential_rejection(dir: &Path, c: &Credentials) -> Result<()> {
    let lock = credential_lock(dir)?;
    lock.try_lock()
        .context("Authentication is being updated; retry shortly")?;
    if !read(dir).is_ok_and(|current| current.relay_token() == c.relay_token())
        || credential_error(dir, c).is_some()
    {
        return Ok(());
    }
    let rejection = CredentialRejection {
        credential_hash: crate::crypto::hash(c.relay_token()),
        message: SIGN_IN_REJECTED.into(),
    };
    let temp = dir.join(format!("sign-in-error-{}.tmp", crate::crypto::random()));
    private_write(&temp, &serde_json::to_vec(&rejection)?)?;
    std::fs::rename(temp, dir.join("sign-in-error.json"))?;
    tracing::warn!(
        "Cloud sign-in rejected; sign in again in the app, or run `aih logout` then `aih login`"
    );
    Ok(())
}

fn credential_lock(dir: &Path) -> Result<std::fs::File> {
    Ok(std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("credentials.lock"))?)
}

/// A user explicitly pressed Sign in. Forget only a confirmed rejected/expired
/// credential; an ordinary outage must never discard a working sign-in.
fn prepare_login(dir: &Path) -> Result<bool> {
    let Ok(c) = read(dir) else { return Ok(true) };
    let lock = credential_lock(dir)?;
    lock.try_lock()
        .context("Authentication is being updated; retry sign-in")?;
    let current = read(dir)?;
    if current.relay_token() != c.relay_token() || credential_error(dir, &current).is_none() {
        return Ok(false);
    }
    require_auth(dir)?;
    std::fs::remove_file(dir.join("credentials.json"))?;
    tracing::info!("Restarting cloud sign-in after rejected or expired authorization");
    Ok(true)
}
pub fn sign_in() -> SignIn {
    if tailnet_auth() {
        return SignIn::default();
    }
    sign_in_at(&default_dir())
}
fn sign_in_at(dir: &Path) -> SignIn {
    let p = PROGRESS.lock().unwrap();
    match read(dir) {
        Ok(c) => {
            let error = credential_error(dir, &c);
            let required = error.is_some();
            let error = error.or_else(|| c.account.is_none().then(|| ACCOUNT_UNAVAILABLE.into()));
            SignIn {
                required,
                account: if required { None } else { c.account },
                error,
                ..Default::default()
            }
        }
        Err(_) => SignIn {
            required: p.refused || requires_auth(dir),
            account: None,
            url: p.url.clone(),
            code: p.code.clone(),
            error: p.error.clone(),
        },
    }
}
impl Credentials {
    pub fn relay_token(&self) -> &str {
        self.device_credential
            .as_deref()
            .unwrap_or(&self.access_token)
    }
}
fn write(dir: &Path, c: &Credentials) -> Result<()> {
    require_auth(dir)?;
    let temp = dir.join(format!("credentials-{}.tmp", crate::crypto::random()));
    private_write(&temp, &serde_json::to_vec(c)?)?;
    std::fs::rename(temp, dir.join("credentials.json"))?;
    Ok(())
}
pub fn read(dir: &Path) -> Result<Credentials> {
    Ok(serde_json::from_slice(&std::fs::read(
        dir.join("credentials.json"),
    )?)?)
}
pub fn configured() -> bool {
    !tailnet_auth() && requires_auth(&default_dir())
}
fn requires_auth(dir: &Path) -> bool {
    dir.join("require-auth").exists() || dir.join("credentials.json").exists()
}
fn require_auth(dir: &Path) -> Result<()> {
    if !dir.join("require-auth").exists() {
        private_write(
            &dir.join("require-auth"),
            b"Authenticated relay access required, including after logout.\n",
        )?;
    }
    Ok(())
}
pub fn sponsored_attempt(user_code: &str, jkt: &str) -> String {
    let code: String = user_code
        .chars()
        .filter(|c| *c != '-' && !c.is_ascii_whitespace())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    crate::crypto::hash(&format!(
        "aiherd/sponsored-attempt/v1:{}:{jkt}:{code}",
        jkt.len()
    ))
}
fn credentials(issuer: &str, v: &Value, sponsored_attempt: Option<String>) -> Result<Credentials> {
    anyhow::ensure!(v["token_type"] == "DPoP", "unexpected token type");
    Ok(Credentials {
        issuer: issuer.into(),
        access_token: v["access_token"]
            .as_str()
            .context("missing access token")?
            .into(),
        refresh_token: v["refresh_token"]
            .as_str()
            .context("missing refresh token")?
            .into(),
        expires_at: now() + v["expires_in"].as_u64().context("missing expiry")?,
        device_credential: v["device_credential"].as_str().map(str::to_owned),
        issued_at: v["issued_at"].as_u64(),
        renewal_required_at: v["renewal_required_at"].as_u64(),
        account: serde_json::from_value(v["account"].clone()).ok(),
        sponsored_attempt,
    })
}
fn error(v: &Value) -> &str {
    v["error"].as_str().unwrap_or("unexpected_response")
}
struct LoginTasks {
    browser: Option<tokio::task::JoinHandle<()>>,
    requested: bool,
    suppressed: bool,
    sponsored: bool,
}

static LOGIN_TASKS: std::sync::Mutex<LoginTasks> = std::sync::Mutex::new(LoginTasks {
    browser: None,
    requested: false,
    suppressed: false,
    sponsored: false,
});

impl LoginTasks {
    fn suppress(&mut self) {
        self.suppressed = true;
        if let Some(browser) = &self.browser {
            browser.abort();
        }
        let mut p = PROGRESS.lock().unwrap();
        (p.url, p.code, p.error) = (None, None, None);
    }
}

pub fn suppress_auto_login() {
    LOGIN_TASKS.lock().unwrap().suppress();
}

/// Start at most one interactive sign-in per process after a public relay
/// explicitly refuses a new identity. Detached from reconnect/probe cancellation.
pub fn request_login() {
    start_browser_login(true, ISSUER, None);
}
/// Begin a browser sign-in for this process unless signed in or already signing in.
pub fn start_login() {
    start_browser_login(false, ISSUER, None);
}
fn start_browser_login(automatic: bool, issuer: &str, dir: Option<&Path>) {
    if tailnet_auth() {
        tracing::warn!("the relay asked for an account sign-in, but this swarm authenticates by tailnet: the relay is misconfigured");
        return;
    }
    let mut tasks = LOGIN_TASKS.lock().unwrap();
    if tasks.sponsored || (automatic && tasks.suppressed) {
        return;
    }
    let dir = dir.map(Path::to_owned).unwrap_or_else(default_dir);
    if automatic {
        PROGRESS.lock().unwrap().refused = true;
        if requires_auth(&dir) || tasks.requested {
            return;
        }
        tasks.requested = true;
    }
    if tasks
        .browser
        .as_ref()
        .is_some_and(|task| !task.is_finished())
    {
        return;
    }
    match prepare_login(&dir) {
        Ok(true) => {}
        Ok(false) => {
            // Older credentials may have no profile. Retry migration on an
            // explicit click; an issuer outage must not discard valid access.
            tasks.browser = Some(tokio::spawn(async move {
                if read(&dir).is_ok_and(|c| c.account.is_none()) {
                    if let Err(error) = access(&dir).await {
                        tracing::warn!(%error, "Could not restore cloud account details");
                    }
                }
            }));
            return;
        }
        Err(error) => {
            tracing::warn!(%error, "Could not restart cloud sign-in");
            PROGRESS.lock().unwrap().error = Some("Could not restart sign-in. Try again.".into());
            return;
        }
    }
    PROGRESS.lock().unwrap().error = None;
    let issuer = issuer.to_owned();
    tasks.browser = Some(tokio::spawn(async move {
        let result = login(&issuer, &dir).await;
        let mut p = PROGRESS.lock().unwrap();
        (p.url, p.code) = (None, None);
        if let Err(error) = result {
            tracing::warn!(%error, "Sign-in did not complete; run `aih login` to retry");
            p.error = Some(error.to_string());
        }
    }));
}

/// One line naming the sign-in in `dir`, for `aih login` and `aih-auth status`.
pub fn describe(dir: &Path) -> String {
    match read(dir) {
        Ok(c) => {
            if let Some(error) = credential_error(dir, &c) {
                return format!("{error} Run `aih logout` then `aih login`.");
            }
            let who = c
                .account
                .as_ref()
                .map(|a| {
                    let name = if a.display.is_empty() {
                        String::new()
                    } else {
                        format!(" as {}", a.display)
                    };
                    let emails = a
                        .emails
                        .iter()
                        .map(|e| {
                            if e.verified {
                                e.email.clone()
                            } else {
                                format!("{} (unverified)", e.email)
                            }
                        })
                        .collect::<Vec<_>>()
                        .join(", ");
                    let emails = if emails.is_empty() {
                        String::new()
                    } else {
                        format!(" <{emails}>")
                    };
                    format!("{name}{emails} via {} (account {})", a.provider, a.id)
                })
                .unwrap_or_default();
            let when = c
                .issued_at
                .map(|n| format!(" Issued at {}.", timestamp(n)))
                .unwrap_or_default();
            let renewal = match (c.device_credential.is_some(), c.renewal_required_at) {
                (true, Some(at)) => format!(" Renewal required at {}.", timestamp(at)),
                (true, None) => String::new(),
                (false, _) => " Access token refresh is automatic.".into(),
            };
            format!("Signed in to {}{who}.{when}{renewal}", c.issuer)
        }
        Err(_) if requires_auth(dir) => {
            "Signed out; relays require sign-in. Run `aih login`.".into()
        }
        Err(_) => "Signed out.".into(),
    }
}
pub fn timestamp(seconds: u64) -> String {
    i64::try_from(seconds)
        .ok()
        .and_then(|v| time::OffsetDateTime::from_unix_timestamp(v).ok())
        .map(|d| {
            format!(
                "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
                d.year(),
                u8::from(d.month()),
                d.day(),
                d.hour(),
                d.minute(),
                d.second()
            )
        })
        .unwrap_or_else(|| "unknown".into())
}

fn verification_url(issuer: &str, value: &str) -> Result<url::Url> {
    let issuer = url::Url::parse(issuer)?;
    let url = url::Url::parse(value)?;
    anyhow::ensure!(
        url.scheme() == "https"
            && url.origin() == issuer.origin()
            && url.username().is_empty()
            && url.password().is_none(),
        "verification URL must belong to the configured HTTPS issuer"
    );
    Ok(url)
}
pub fn open_account(issuer: &str) -> Result<()> {
    if tailnet_auth() {
        bail!("accounts are off: this swarm authenticates by tailnet");
    }
    use std::io::Write;
    let url = url::Url::parse(issuer)?.join("/account")?;
    writeln!(std::io::stdout().lock(), "Link another sign-in at {url}")?;
    open_browser(&url);
    Ok(())
}
fn open_browser(url: &url::Url) -> bool {
    #[cfg(target_os = "macos")]
    let program = "/usr/bin/open";
    #[cfg(not(target_os = "macos"))]
    let program = "xdg-open";
    // Headless machines retain the printed URL without launching a failing helper.
    #[cfg(not(target_os = "macos"))]
    if std::env::var_os("DISPLAY").is_none() && std::env::var_os("WAYLAND_DISPLAY").is_none() {
        return true;
    }
    match std::process::Command::new(program)
        .arg(url.as_str())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
    {
        Ok(status) if status.success() => true,
        _ => {
            use std::io::Write;
            let _ = writeln!(std::io::stderr().lock(), "{BROWSER_OPEN_FAILED}");
            false
        }
    }
}

pub async fn login(issuer: &str, dir: &Path) -> Result<()> {
    login_flow(issuer, dir, false, None).await.map(drop)
}
/// Refresh the same account through browser consent without signing the herd
/// out, rotating its proof key, or revoking its active relay authorization.
pub async fn relogin(issuer: &str, dir: &Path) -> Result<()> {
    login_flow(issuer, dir, true, None).await.map(drop)
}

struct SponsoredLogin;
impl Drop for SponsoredLogin {
    fn drop(&mut self) {
        let mut tasks = LOGIN_TASKS.lock().unwrap();
        tasks.sponsored = false;
        tasks.suppressed = false;
    }
}

pub async fn login_sponsored(
    issuer: &str,
    dir: &Path,
    on_code: impl FnOnce(String, String) + Send + 'static,
) -> Result<()> {
    login_sponsored_credential(issuer, dir, on_code)
        .await
        .map(drop)
}

pub async fn login_sponsored_credential(
    issuer: &str,
    dir: &Path,
    on_code: impl FnOnce(String, String) + Send + 'static,
) -> Result<Credentials> {
    let browser = {
        let mut tasks = LOGIN_TASKS.lock().unwrap();
        anyhow::ensure!(
            !tasks.sponsored,
            "Another invite sign-in is already in progress"
        );
        tasks.suppress();
        tasks.sponsored = true;
        tasks.browser.take()
    };
    let _active = SponsoredLogin;
    if let Some(task) = browser {
        let _ = task.await;
        let mut p = PROGRESS.lock().unwrap();
        (p.url, p.code, p.error) = (None, None, None);
    }
    login_flow(issuer, dir, false, Some(Box::new(on_code))).await
}

fn show_verification(
    url: &url::Url,
    code: &str,
    progress: &std::sync::Mutex<Progress>,
    open: impl FnOnce(&url::Url) -> bool,
) {
    {
        let mut p = progress.lock().unwrap();
        p.url = Some(url.to_string());
        p.code = Some(code.into());
        p.error = None;
    }
    if !open(url) {
        // Keep polling the same code: clients can display the error alongside
        // the manual URL, and manual completion must still connect the herd.
        progress.lock().unwrap().error = Some(BROWSER_OPEN_FAILED.into());
    }
}

async fn login_flow(
    issuer: &str,
    dir: &Path,
    again: bool,
    sponsored: Option<Box<dyn FnOnce(String, String) + Send>>,
) -> Result<Credentials> {
    if tailnet_auth() {
        bail!("accounts are off: this swarm authenticates by tailnet");
    }
    let u = url::Url::parse(issuer)?;
    anyhow::ensure!(u.scheme() == "https", "issuer must use HTTPS");
    #[cfg(unix)]
    std::fs::create_dir_all(dir)?;
    #[cfg(windows)]
    aih_platform::private_dir(dir)?;
    #[cfg(unix)]
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("login.lock"))?;
    lock.try_lock()
        .context("Another sign-in is already in progress")?;
    // Recheck after locking, including when another CLI just completed login.
    let previous = if again {
        let mut c = read(dir).context("Sign in first before using --again")?;
        if c.account.is_none() {
            let key = ProofKey::load(&dir.join("proof-key.der"))?;
            c.account = Some(fetch_account(&c, &key).await?);
        }
        anyhow::ensure!(
            c.issuer == issuer && c.account.is_some(),
            "Relogin needs the existing issuer and account"
        );
        Some(c)
    } else {
        anyhow::ensure!(
            !dir.join("credentials.json").exists(),
            "Already signed in; use login --again to reauthenticate without disconnecting"
        );
        None
    };
    require_auth(dir)?;
    let key = ProofKey::load(&dir.join("proof-key.der"))?;
    let http = http()?;
    let url = format!("{issuer}/oauth/device_authorization");
    let mut form = vec![("client_id", "aih-herd"), ("scope", "relay:connect")];
    if sponsored.is_some() {
        form.push(("sponsored", "1"));
    }
    let response = http
        .post(&url)
        .header("DPoP", key.proof("POST", &url, None)?)
        .form(&form)
        .send()
        .await?;
    let status = response.status();
    let v: Value = response.json().await?;
    if !status.is_success() {
        bail!("Cannot start login: {}", error(&v))
    }
    let code = v["device_code"].as_str().context("missing device code")?;
    let user_code = v["user_code"].as_str().context("missing user code")?;
    let attempt = if let Some(on_code) = sponsored {
        let jkt = key.jkt();
        let attempt = sponsored_attempt(user_code, &jkt);
        on_code(user_code.to_owned(), jkt);
        Some(attempt)
    } else {
        let url = v["verification_uri_complete"]
            .as_str()
            .context("missing verification URL")?;
        let url = verification_url(issuer, url)?;
        {
            use std::io::Write;
            writeln!(
                std::io::stdout().lock(),
                "Open {url}\nConfirm code {user_code}.\nWaiting for sign-in…"
            )?;
        }
        show_verification(&url, user_code, &PROGRESS, open_browser);
        None
    };
    let deadline = now() + v["expires_in"].as_u64().unwrap_or(600);
    let mut interval = v["interval"].as_u64().unwrap_or(5).max(5);
    let endpoint = format!("{issuer}/oauth/token");
    while now() < deadline {
        tokio::time::sleep(std::time::Duration::from_secs(interval)).await;
        let response = http
            .post(&endpoint)
            .header("DPoP", key.proof("POST", &endpoint, None)?)
            .form(&[
                ("client_id", "aih-herd"),
                ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
                ("device_code", code),
            ])
            .send()
            .await?;
        let status = response.status();
        let result: Value = response.json().await?;
        if status.is_success() {
            let next = credentials(issuer, &result, attempt)?;
            if let Err(error) = complete_login(dir, previous.as_ref(), &next, &key).await {
                // A wrong account must not replace a live relay credential.
                // Revoke only the newly issued, unused enrollment.
                let _ = revoke_credentials(&next, &key).await;
                return Err(error);
            }
            if next.sponsored_attempt.is_none() {
                use std::io::Write;
                writeln!(
                    std::io::stdout().lock(),
                    "{}\nRelay access is enabled for this herd.",
                    describe(dir)
                )?;
            }
            return Ok(next);
        }
        match error(&result) {
            "authorization_pending" => {}
            "slow_down" => interval += 5,
            "expired_token" => bail!("Sign-in code expired; start login again for a new code"),
            e => bail!("Sign-in failed: {e}"),
        }
    }
    bail!("Sign-in code expired; start again")
}
async fn complete_login(
    dir: &Path,
    previous: Option<&Credentials>,
    next: &Credentials,
    key: &ProofKey,
) -> Result<()> {
    let mut copied_entry = false;
    if let Some(previous) = previous {
        anyhow::ensure!(previous.account.as_ref().map(|a| &a.id) == next.account.as_ref().map(|a| &a.id),
            "Choose the same account for relogin; existing credentials and relay connection retained");
        let response = entry_request(previous, key, reqwest::Method::GET, Vec::new()).await?;
        // Expired/revoked old enrollments have no visible entry to hand over;
        // renewed browser consent must still be able to replace them.
        if !matches!(
            response.status(),
            reqwest::StatusCode::NOT_FOUND | reqwest::StatusCode::UNAUTHORIZED
        ) {
            let blob = response.error_for_status()?.bytes().await?;
            entry_request(next, key, reqwest::Method::PUT, blob.to_vec())
                .await?
                .error_for_status()?;
            copied_entry = true;
        }
    }
    finish_login(dir, previous, next)?;
    if copied_entry {
        // Move discovery to the new enrollment, without revoking the old
        // authorization that still carries an established relay connection.
        if let Err(error) = async {
            entry_request(previous.unwrap(), key, reqwest::Method::DELETE, Vec::new())
                .await?
                .error_for_status()?;
            anyhow::Ok(())
        }
        .await
        {
            tracing::warn!(%error, "Relogin completed; previous herd entry cleanup needs retry");
        }
    }
    Ok(())
}

fn finish_login(dir: &Path, previous: Option<&Credentials>, next: &Credentials) -> Result<()> {
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("credentials.lock"))?;
    lock.try_lock()
        .context("Authentication is being updated; retry sign-in")?;
    if let Some(previous) = previous {
        let current = read(dir).context("Existing sign-in changed during relogin")?;
        anyhow::ensure!(
            current.device_credential == previous.device_credential
                && current.refresh_token == previous.refresh_token,
            "Existing sign-in changed during relogin; credentials retained"
        );
        anyhow::ensure!(previous.account.as_ref().map(|a| &a.id) == next.account.as_ref().map(|a| &a.id),
            "Choose the same account for relogin; existing credentials and relay connection retained");
        // Do not revoke the previous enrollment: an established relay session
        // may still use it. Retain it privately for later explicit revocation.
        let backup = dir.join(format!(
            "previous-credentials-{}.json",
            crate::crypto::hash(previous.relay_token())
        ));
        if !backup.exists() {
            private_write(&backup, &serde_json::to_vec(previous)?)?;
        }
    } else {
        anyhow::ensure!(!dir.join("credentials.json").exists(), "Already signed in");
    }
    write(dir, next)
}

pub async fn access(dir: &Path) -> Result<(Credentials, ProofKey)> {
    // Serialize refreshes across the daemon, CLI and overlapping reconnects.
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("credentials.lock"))?;
    lock.try_lock()
        .context("Another process is refreshing authentication; retry shortly")?;
    let mut c = read(dir).context("Sign in first with `aih-auth login`")?;
    let key = ProofKey::load(&dir.join("proof-key.der"))?;
    if c.device_credential.is_some() {
        anyhow::ensure!(
            c.renewal_required_at.is_none_or(|at| at > now()),
            "Authorization renewal is required; run `aih login --again`"
        );
        // Profile migration is best effort: issuer outages must not interrupt
        // permanent relay credentials that are still valid.
        if c.account.is_none() {
            match fetch_account(&c, &key).await {
                Ok(account) => {
                    c.account = Some(account);
                    write(dir, &c)?;
                }
                Err(error) => {
                    tracing::warn!(%error, "Could not fetch account; retry on next connection")
                }
            }
        }
        return Ok((c, key));
    }
    if c.expires_at <= now() + 60 {
        let endpoint = format!("{}/oauth/token", c.issuer);
        let response = http()?
            .post(&endpoint)
            .header("DPoP", key.proof("POST", &endpoint, None)?)
            .form(&[
                ("client_id", "aih-herd"),
                ("grant_type", "refresh_token"),
                ("refresh_token", c.refresh_token.as_str()),
            ])
            .send()
            .await?;
        let status = response.status();
        let v: Value = response.json().await?;
        if !status.is_success() {
            if c.issuer.starts_with("https://") && error(&v) == "invalid_grant" {
                drop(lock);
                record_credential_rejection(dir, &c)?;
                bail!("{SIGN_IN_REJECTED} Run `aih logout` then `aih login`.");
            }
            bail!("Refresh failed ({}); sign in again", error(&v))
        }
        c = credentials(&c.issuer, &v, c.sponsored_attempt.take())?;
        write(dir, &c)?;
    }
    Ok((c, key))
}

async fn fetch_account(c: &Credentials, key: &ProofKey) -> Result<Account> {
    let issuer = url::Url::parse(&c.issuer)?;
    anyhow::ensure!(issuer.scheme() == "https", "issuer must use HTTPS");
    let endpoint = format!("{}/v1/account", c.issuer);
    let credential = c
        .device_credential
        .as_deref()
        .context("missing device credential")?;
    let account = http()?
        .get(&endpoint)
        .timeout(std::time::Duration::from_secs(3))
        .header("Authorization", format!("DPoP {credential}"))
        .header("DPoP", key.proof("GET", &endpoint, Some(credential))?)
        .send()
        .await?
        .error_for_status()?
        .json::<Account>()
        .await?;
    anyhow::ensure!(
        !account.id.is_empty() && !account.provider.is_empty(),
        "invalid account response"
    );
    Ok(account)
}

pub async fn put_herd_entry(dir: &Path, blob: &[u8]) -> Result<()> {
    herd_entry(dir, reqwest::Method::PUT, blob.to_vec()).await
}

pub async fn delete_herd_entry(dir: &Path) -> Result<()> {
    herd_entry(dir, reqwest::Method::DELETE, Vec::new()).await
}

pub async fn approve_device(dir: &Path, user_code: &str, jkt: &str) -> Result<()> {
    let (c, key) = access(dir).await?;
    let endpoint = format!("{}/v1/device/approve", c.issuer);
    let credential = c
        .device_credential
        .as_deref()
        .context("missing device credential")?;
    let response = http()?
        .post(&endpoint)
        .header("Authorization", format!("DPoP {credential}"))
        .header("DPoP", key.proof("POST", &endpoint, Some(credential))?)
        .form(&[("user_code", user_code), ("jkt", jkt)])
        .send()
        .await?;
    if !response.status().is_success() {
        let body = response.json().await.unwrap_or(Value::Null);
        bail!(
            "The account service refused device approval: {}",
            error(&body)
        );
    }
    Ok(())
}

async fn herd_entry(dir: &Path, method: reqwest::Method, body: Vec<u8>) -> Result<()> {
    let (c, key) = access(dir).await?;
    entry_request(&c, &key, method, body)
        .await?
        .error_for_status()?;
    Ok(())
}
async fn entry_request(
    c: &Credentials,
    key: &ProofKey,
    method: reqwest::Method,
    body: Vec<u8>,
) -> Result<reqwest::Response> {
    let endpoint = format!("{}/v1/herd-entry", c.issuer);
    let credential = c
        .device_credential
        .as_deref()
        .context("missing device credential")?;
    Ok(http()?
        .request(method.clone(), &endpoint)
        .header("Authorization", format!("DPoP {credential}"))
        .header(
            "DPoP",
            key.proof(method.as_str(), &endpoint, Some(credential))?,
        )
        .body(body)
        .send()
        .await?)
}

/// Fetch missing account information before showing CLI status.
pub async fn status(dir: &Path) -> String {
    if read(dir).is_ok_and(|c| c.account.is_none()) {
        let _ = access(dir).await;
    }
    describe(dir)
}

pub struct TunnelLogin {
    pub ticket: String,
    session: String,
    base: String,
    expires: u64,
}
pub struct Renewal(tokio::task::JoinHandle<()>);
impl Drop for Renewal {
    fn drop(&mut self) {
        self.0.abort();
    }
}
impl TunnelLogin {
    pub fn start(self) -> Renewal {
        Renewal(tokio::spawn(async move {
            let mut expires = self.expires;
            loop {
                if expires == u64::MAX {
                    std::future::pending::<()>().await;
                }
                tokio::time::sleep(std::time::Duration::from_secs(
                    expires.saturating_sub(now() + 30).max(5),
                ))
                .await;
                let attempt = async {
                    let (c, key) = access(&default_dir()).await?;
                    let url = format!(
                        "{}/v1/tunnel-sessions/{}/authorization",
                        self.base, self.session
                    );
                    let response = http()?
                        .put(&url)
                        .header("Authorization", format!("DPoP {}", c.relay_token()))
                        .header("DPoP", key.proof("PUT", &url, Some(c.relay_token()))?)
                        .send()
                        .await?;
                    let status = response.status();
                    let v: Value = response.json().await.unwrap_or(Value::Null);
                    check_tunnel_authorization(&default_dir(), &c, status, &v)?;
                    anyhow::Ok(authorization_deadline(&v)?)
                }
                .await;
                match attempt {
                    Ok(exp) => expires = exp,
                    Err(_) => {
                        tracing::warn!("Relay authorization renewal failed; retrying");
                        if now() >= expires {
                            return;
                        }
                        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                    }
                }
            }
        }))
    }
}
/// No credential file means the relay will deliver an explicit login_required
/// error. Once signed in, a failed authenticated dial never falls back anonymously.
pub async fn tunnel_login(
    base: &str,
    secret: &str,
    id: &str,
    proof: &str,
) -> Result<Option<TunnelLogin>> {
    if !configured() {
        return Ok(None);
    }
    let base = base
        .replacen("wss://", "https://", 1)
        .replacen("ws://", "http://", 1);
    anyhow::ensure!(
        base.starts_with("https://"),
        "authenticated relays require HTTPS"
    );
    let base = base.trim_end_matches('/');
    let (c, key) = access(&default_dir()).await?;
    let url = format!("{base}/v1/tunnel-sessions");
    use sha2::Digest;
    let digest = sha2::Sha256::digest(secret.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let response = http()?
        .post(&url)
        .header("Authorization", format!("DPoP {}", c.relay_token()))
        .header("DPoP", key.proof("POST", &url, Some(c.relay_token()))?)
        .json(&serde_json::json!({"tunnel_secret_sha256":digest,"ohttp_id":id,"ohttp_proof":proof}))
        .send()
        .await?;
    let status = response.status();
    let v: Value = response.json().await.unwrap_or(Value::Null);
    check_tunnel_authorization(&default_dir(), &c, status, &v)?;
    Ok(Some(TunnelLogin {
        ticket: v["ticket"].as_str().context("missing ticket")?.into(),
        session: v["session_id"].as_str().context("missing session")?.into(),
        base: base.into(),
        expires: authorization_deadline(&v)?,
    }))
}
fn check_tunnel_authorization(
    dir: &Path,
    c: &Credentials,
    status: reqwest::StatusCode,
    body: &Value,
) -> Result<()> {
    if status == reqwest::StatusCode::UNAUTHORIZED && body["error"] == "login_required" {
        record_credential_rejection(dir, c)?;
        bail!("{SIGN_IN_REJECTED} Run `aih logout` then `aih login`.");
    }
    anyhow::ensure!(
        status.is_success(),
        "Relay authentication failed ({status}); retrying"
    );
    // A successful authenticated retry is authoritative too. A stale response
    // must not remove an error recorded for a replacement credential.
    let lock = credential_lock(dir)?;
    lock.try_lock()
        .context("Authentication is being updated; retry shortly")?;
    if read(dir).is_ok_and(|current| current.relay_token() == c.relay_token()) {
        let path = dir.join("sign-in-error.json");
        if credential_error(dir, c).is_some() && path.exists() {
            std::fs::remove_file(path)?;
        }
    }
    Ok(())
}
fn authorization_deadline(v: &Value) -> Result<u64> {
    match v.get("authorization_expires_at") {
        Some(Value::Null) => Ok(u64::MAX),
        Some(v) => v.as_u64().context("invalid authorization expiry"),
        None => bail!("missing authorization expiry"),
    }
}
async fn revoke_credentials(c: &Credentials, key: &ProofKey) -> Result<()> {
    let url = format!("{}/oauth/revoke", c.issuer);
    let r = http()?
        .post(&url)
        .header("DPoP", key.proof("POST", &url, None)?)
        .form(&[
            ("client_id", "aih-herd"),
            ("token", c.refresh_token.as_str()),
        ])
        .send()
        .await?;
    anyhow::ensure!(
        r.status().is_success(),
        "Revocation failed; credentials retained for retry"
    );
    Ok(())
}
pub async fn rollback_sponsored(dir: &Path, issued: &Credentials) -> Result<()> {
    let key = ProofKey::load(&dir.join("proof-key.der"))?;
    revoke_credentials(issued, &key).await?;
    let dir = dir.to_owned();
    let issuer = issued.issuer.clone();
    let credential = issued.relay_token().to_owned();
    tokio::task::spawn_blocking(move || remove_sponsored_credentials(&dir, &issuer, &credential))
        .await?
}
fn remove_sponsored_credentials(dir: &Path, issuer: &str, credential: &str) -> Result<()> {
    let lock = credential_lock(dir)?;
    lock.lock()?;
    let path = dir.join("credentials.json");
    if path.try_exists()? {
        let current = read(dir)?;
        if current.issuer == issuer && current.relay_token() == credential {
            require_auth(dir)?;
            std::fs::remove_file(path)?;
        }
    }
    Ok(())
}
pub async fn logout(dir: &Path) -> Result<()> {
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("credentials.lock"))?;
    lock.try_lock()
        .context("Authentication is being updated; retry sign-out")?;
    let c = read(dir)?;
    let key = ProofKey::load(&dir.join("proof-key.der"))?;
    revoke_credentials(&c, &key).await?;
    require_auth(dir)?;
    std::fs::remove_file(dir.join("credentials.json"))?;
    {
        use std::io::Write;
        writeln!(std::io::stdout().lock(), "Signed out. Relay credentials have been revoked; connected relays apply revocations when they next synchronize.")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn a_sponsored_login_waits_for_the_browser_task_to_release_its_lock() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("login.lock");
        let lock = std::fs::File::create(&path).unwrap();
        lock.try_lock().unwrap();
        LOGIN_TASKS.lock().unwrap().browser = Some(tokio::spawn(async move {
            std::future::pending::<()>().await;
            drop(lock);
        }));
        saved_credential(dir.path(), "existing");
        suppress_auto_login();
        request_login();
        let error = login_sponsored("https://auth.example", dir.path(), |_, _| unreachable!())
            .await
            .unwrap_err();
        assert!(error.to_string().contains("Already signed in"), "{error}");
        assert!(std::fs::File::open(path).unwrap().try_lock().is_ok());
        std::fs::remove_file(dir.path().join("credentials.json")).unwrap();
        assert!(requires_auth(dir.path()));
        let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("https://{}", probe.local_addr().unwrap());
        start_browser_login(false, &issuer, Some(dir.path()));
        let task = LOGIN_TASKS.lock().unwrap().browser.take().unwrap();
        let (stream, _) = tokio::time::timeout(std::time::Duration::from_secs(5), probe.accept())
            .await
            .unwrap()
            .unwrap();
        drop(stream);
        task.await.unwrap();
        PROGRESS.lock().unwrap().error = None;
    }

    #[test]
    fn a_tailnet_swarm_turns_accounts_off() {
        let doc = |version: u32| {
            let mut doc = serde_json::json!({
                "version": version, "name": "auth-test", "local_only": true,
                "bootstrap": ["http://127.0.0.1:17871"],
            });
            if version == 3 {
                doc["relay_keys"] = serde_json::json!([
                    "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29"
                ]);
                doc["auth"] = "tailnet".into();
            } else {
                doc["admission_roots"] = serde_json::json!(["01".repeat(32)]);
                doc["release_roots"] = serde_json::json!(["02".repeat(32)]);
            }
            aih_swarm::bootstrap::Swarm::from_bytes(&serde_json::to_vec(&doc).unwrap()).unwrap()
        };
        assert!(accounts_off(Some(&doc(3))));
        assert!(!accounts_off(Some(&doc(1))));
        assert!(!accounts_off(None));
    }
    use super::*;

    #[test]
    fn browser_failure_keeps_verification_available_for_manual_completion() {
        let progress = std::sync::Mutex::new(Progress::default());
        let url = url::Url::parse("https://auth.aiherd.dev/activate?user_code=test-code").unwrap();
        show_verification(&url, "test-code", &progress, |requested| {
            assert_eq!(requested, &url);
            // The UI can read the URL even while the OS opener is running.
            assert_eq!(
                progress.try_lock().unwrap().code.as_deref(),
                Some("test-code")
            );
            false
        });
        let state = progress.lock().unwrap();
        assert_eq!(state.url.as_deref(), Some(url.as_str()));
        assert_eq!(state.code.as_deref(), Some("test-code"));
        assert_eq!(state.error.as_deref(), Some(BROWSER_OPEN_FAILED));
    }

    fn saved_credential(dir: &Path, token: &str) -> Credentials {
        let c: Credentials = serde_json::from_value(serde_json::json!({
            "issuer":ISSUER,"access_token":"private-access","refresh_token":"private-refresh",
            "device_credential":token,"expires_at":0,
            "account":{"id":"account","provider":"google","display":"Alice"}
        }))
        .unwrap();
        write(dir, &c).unwrap();
        c
    }
    #[test]
    fn a_sponsored_attempt_is_bound_to_the_code_and_key_and_saved_with_its_login() {
        let dir = tempfile::tempdir().unwrap();
        let legacy = saved_credential(dir.path(), "previous");
        assert!(legacy.sponsored_attempt.is_none());
        assert!(read(dir.path()).unwrap().sponsored_attempt.is_none());
        assert!(
            !std::fs::read_to_string(dir.path().join("credentials.json"))
                .unwrap()
                .contains("sponsored_attempt")
        );
        std::fs::remove_file(dir.path().join("credentials.json")).unwrap();

        let attempt = sponsored_attempt("abcde-f0123", "child-key");
        assert_eq!(attempt, sponsored_attempt(" ABCDE f0123 ", "child-key"));
        assert_ne!(attempt, sponsored_attempt("abcde-f0124", "child-key"));
        assert_ne!(attempt, sponsored_attempt("abcde-f0123", "other-key"));
        let tokens = serde_json::json!({"token_type":"DPoP","access_token":"new", "refresh_token":"refresh",
            "expires_in":600, "device_credential":"durable", "sponsored_attempt":"untrusted"});
        assert!(credentials(ISSUER, &tokens, None)
            .unwrap()
            .sponsored_attempt
            .is_none());
        let next = credentials(ISSUER, &tokens, Some(attempt.clone())).unwrap();
        finish_login(dir.path(), None, &next).unwrap();
        assert_eq!(
            read(dir.path()).unwrap().sponsored_attempt.as_deref(),
            Some(attempt.as_str())
        );
    }

    #[tokio::test]
    async fn refreshing_the_existing_enrollment_preserves_its_sponsored_attempt() {
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", server.local_addr().unwrap());
        let router = axum::Router::new().route("/oauth/token", axum::routing::post(|| async {
            axum::Json(serde_json::json!({"token_type":"DPoP", "access_token":"updated", "refresh_token":"rotated", "expires_in":600}))
        }));
        let server = tokio::spawn(async move {
            axum::serve(server, router).await.unwrap();
        });
        let dir = tempfile::tempdir().unwrap();
        let mut previous = saved_credential(dir.path(), "prior");
        previous.issuer = issuer;
        previous.device_credential = None;
        previous.sponsored_attempt = Some(sponsored_attempt("12345-ABCDE", "child-jkt"));
        write(dir.path(), &previous).unwrap();
        let (updated, _) = access(dir.path()).await.unwrap();
        assert_eq!(updated.refresh_token, "rotated");
        assert_eq!(
            read(dir.path()).unwrap().sponsored_attempt,
            previous.sponsored_attempt
        );
        server.abort();
    }

    #[test]
    fn sponsored_cleanup_removes_only_the_login_it_issued() {
        let dir = tempfile::tempdir().unwrap();
        let issued = saved_credential(dir.path(), "sponsored-device");
        let replacement = saved_credential(dir.path(), "replacement-device");
        let cleanup = || {
            remove_sponsored_credentials(dir.path(), &issued.issuer, issued.relay_token()).unwrap()
        };
        cleanup();
        assert_eq!(
            read(dir.path()).unwrap().relay_token(),
            replacement.relay_token()
        );
        write(dir.path(), &issued).unwrap();
        cleanup();
        cleanup();
        assert!(!dir.path().join("credentials.json").exists());
        assert!(prepare_login(dir.path()).unwrap());
    }

    #[test]
    fn rejected_login_persists_hides_cached_profile_and_recovers_on_explicit_sign_in() {
        let dir = tempfile::tempdir().unwrap();
        let c = saved_credential(dir.path(), "private-device-token");
        let error = check_tunnel_authorization(
            dir.path(),
            &c,
            reqwest::StatusCode::UNAUTHORIZED,
            &serde_json::json!({"error":"login_required"}),
        )
        .unwrap_err();
        assert!(error.to_string().contains("Sign in again"));
        let state = sign_in_at(dir.path());
        assert!(state.required);
        assert!(state.account.is_none());
        assert_eq!(state.error.as_deref(), Some(SIGN_IN_REJECTED));
        assert!(describe(dir.path()).contains("aih logout"));
        // Re-read durable state, without removing the credential on rejection.
        assert!(credential_error(dir.path(), &read(dir.path()).unwrap()).is_some());
        let marker = std::fs::read_to_string(dir.path().join("sign-in-error.json")).unwrap();
        for secret in [
            "private-device-token",
            "private-access",
            "private-refresh",
            "Alice",
        ] {
            assert!(!marker.contains(secret));
        }
        assert!(prepare_login(dir.path()).unwrap());
        assert!(read(dir.path()).is_err());
        assert!(requires_auth(dir.path()));
        let next = saved_credential(dir.path(), "new-device");
        assert_eq!(sign_in_at(dir.path()).account.unwrap().display, "Alice");
        assert!(credential_error(dir.path(), &next).is_none());
    }

    #[test]
    fn rejection_is_logged_once_without_credentials() {
        #[derive(Clone)]
        struct LogWriter(
            std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
            std::thread::ThreadId,
        );
        impl std::io::Write for LogWriter {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                if std::thread::current().id() == self.1 {
                    self.0.lock().unwrap().extend_from_slice(bytes);
                }
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let bytes = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let output = bytes.clone();
        let thread = std::thread::current().id();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(move || LogWriter(output.clone(), thread))
            .finish();
        // Global registration keeps callsite interest stable while the other
        // unit tests log concurrently. Capture only this test's thread.
        tracing::subscriber::set_global_default(subscriber).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let c = saved_credential(dir.path(), "private-device-token");
        record_credential_rejection(dir.path(), &c).unwrap();
        record_credential_rejection(dir.path(), &c).unwrap();
        let log = String::from_utf8(bytes.lock().unwrap().clone()).unwrap();
        assert_eq!(log.matches("Cloud sign-in rejected").count(), 1);
        assert!(log.contains("aih logout"));
        for secret in ["private-device-token", "private-access", "private-refresh"] {
            assert!(!log.contains(secret));
        }
    }

    #[test]
    fn outages_and_other_http_errors_do_not_reject_or_discard_a_sign_in() {
        let dir = tempfile::tempdir().unwrap();
        let c = saved_credential(dir.path(), "valid-device");
        for (status, body) in [
            (
                reqwest::StatusCode::SERVICE_UNAVAILABLE,
                serde_json::json!({"error":"login_required"}),
            ),
            (
                reqwest::StatusCode::FORBIDDEN,
                serde_json::json!({"error":"login_required"}),
            ),
            (
                reqwest::StatusCode::UNAUTHORIZED,
                serde_json::json!({"error":"invalid_dpop_proof"}),
            ),
            (reqwest::StatusCode::UNAUTHORIZED, Value::Null),
        ] {
            assert!(check_tunnel_authorization(dir.path(), &c, status, &body).is_err());
            assert!(!sign_in_at(dir.path()).required);
            assert!(credential_error(dir.path(), &c).is_none());
            assert!(!prepare_login(dir.path()).unwrap());
            assert_eq!(read(dir.path()).unwrap().relay_token(), "valid-device");
        }
    }

    #[test]
    fn delayed_responses_cannot_reject_or_clear_a_new_credential() {
        let dir = tempfile::tempdir().unwrap();
        let old = saved_credential(dir.path(), "old-device");
        let new = saved_credential(dir.path(), "new-device");
        record_credential_rejection(dir.path(), &old).unwrap();
        assert!(credential_error(dir.path(), &new).is_none());
        record_credential_rejection(dir.path(), &new).unwrap();
        check_tunnel_authorization(dir.path(), &old, reqwest::StatusCode::OK, &Value::Null)
            .unwrap();
        assert!(credential_error(dir.path(), &new).is_some());
        check_tunnel_authorization(dir.path(), &new, reqwest::StatusCode::OK, &Value::Null)
            .unwrap();
        assert!(credential_error(dir.path(), &new).is_none());
        assert!(!sign_in_at(dir.path()).required);
    }

    #[test]
    fn expired_authorization_is_visible_even_with_a_cached_profile() {
        let dir = tempfile::tempdir().unwrap();
        let mut c = saved_credential(dir.path(), "expired-device");
        c.renewal_required_at = Some(now() - 1);
        write(dir.path(), &c).unwrap();
        let state = sign_in_at(dir.path());
        assert!(state.required);
        assert!(state.account.is_none());
        assert_eq!(state.error.as_deref(), Some(SIGN_IN_EXPIRED));
        assert!(prepare_login(dir.path()).unwrap());
        assert!(read(dir.path()).is_err());
        assert!(requires_auth(dir.path()));
    }

    #[test]
    fn missing_account_explains_saved_login_without_discarding_credentials() {
        let dir = tempfile::tempdir().unwrap();
        let mut c = saved_credential(dir.path(), "valid-device");
        c.account = None;
        write(dir.path(), &c).unwrap();
        let original = std::fs::read(dir.path().join("credentials.json")).unwrap();
        let state = sign_in_at(dir.path());
        assert!(
            !state.required,
            "missing metadata does not revoke relay access"
        );
        assert!(state.account.is_none());
        assert_eq!(state.error.as_deref(), Some(ACCOUNT_UNAVAILABLE));
        assert!(!prepare_login(dir.path()).unwrap());
        assert_eq!(
            std::fs::read(dir.path().join("credentials.json")).unwrap(),
            original
        );

        // A later successful profile migration removes the diagnostic.
        saved_credential(dir.path(), "valid-device");
        assert!(sign_in_at(dir.path()).error.is_none());
    }

    #[test]
    fn relogin_keeps_current_credentials_until_same_account_is_approved() {
        let dir = tempfile::tempdir().unwrap();
        let old: Credentials = serde_json::from_value(serde_json::json!({
            "issuer":ISSUER,"access_token":"old","refresh_token":"old-refresh",
            "device_credential":"old-device","expires_at":0,
            "account":{"id":"first-account","provider":"google","display":"Taylor"}
        }))
        .unwrap();
        write(dir.path(), &old).unwrap();
        let original = std::fs::read(dir.path().join("credentials.json")).unwrap();
        let mut next: Credentials = serde_json::from_value(serde_json::json!({
            "issuer":ISSUER,"access_token":"new","refresh_token":"new-refresh",
            "device_credential":"new-device","expires_at":0,
            "account":{"id":"other-account","provider":"google","display":"Taylor", "emails":[{"provider":"google","email":"first@example.com","verified":true}]}
        })).unwrap();
        assert!(finish_login(dir.path(), Some(&old), &next).is_err());
        assert_eq!(
            std::fs::read(dir.path().join("credentials.json")).unwrap(),
            original
        );
        assert_eq!(read(dir.path()).unwrap().relay_token(), "old-device");
        next.account.as_mut().unwrap().id = "first-account".into();
        finish_login(dir.path(), Some(&old), &next).unwrap();
        assert_eq!(read(dir.path()).unwrap().relay_token(), "new-device");
        assert_eq!(
            read(dir.path()).unwrap().account.unwrap().emails[0].email,
            "first@example.com"
        );
        let backup = dir.path().join(format!(
            "previous-credentials-{}.json",
            crate::crypto::hash(old.relay_token())
        ));
        assert_eq!(std::fs::read(backup).unwrap(), original);
        assert!(
            finish_login(dir.path(), Some(&old), &next).is_err(),
            "overwrote a concurrent credential update"
        );
    }
    #[test]
    fn removing_credentials_does_not_restore_anonymous_relay_access() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!requires_auth(dir.path()));
        write(
            dir.path(),
            &Credentials {
                issuer: ISSUER.into(),
                access_token: "test".into(),
                refresh_token: "test".into(),
                expires_at: 0,
                device_credential: None,
                issued_at: None,
                renewal_required_at: None,
                account: None,
                sponsored_attempt: None,
            },
        )
        .unwrap();
        assert!(requires_auth(dir.path()));
        std::fs::remove_file(dir.path().join("credentials.json")).unwrap();
        assert!(requires_auth(dir.path()));
        assert!(read(dir.path()).is_err());
    }
    #[test]
    fn sign_in_state_says_required_until_signed_in_then_names_the_account() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!sign_in_at(dir.path()).required);
        require_auth(dir.path()).unwrap();
        assert!(sign_in_at(dir.path()).required);
        assert!(describe(dir.path()).starts_with("Signed out; relays require sign-in"));
        let v = serde_json::json!({"token_type":"DPoP","access_token":"a","refresh_token":"r","expires_in":600,
            "account":{"id":"acct","provider":"github","display":"alice"}});
        write(dir.path(), &credentials(ISSUER, &v, None).unwrap()).unwrap();
        assert!(describe(dir.path()).contains(" as alice via github (account acct)"));
        let s = sign_in_at(dir.path());
        assert!(!s.required);
        assert_eq!(s.account.unwrap().display, "alice");
        let old = serde_json::json!({"token_type":"DPoP","access_token":"a","refresh_token":"r","expires_in":600});
        assert!(credentials(ISSUER, &old, None).unwrap().account.is_none());
    }
    #[tokio::test]
    async fn permanent_credential_works_without_contacting_expired_access_token_issuer() {
        let dir = tempfile::tempdir().unwrap();
        ProofKey::load(&dir.path().join("proof-key.der")).unwrap();
        let mut c = Credentials {
            issuer: "https://127.0.0.1:1".into(),
            access_token: "expired".into(),
            refresh_token: "refresh".into(),
            expires_at: 0,
            device_credential: Some("saved-device".into()),
            issued_at: Some(1),
            renewal_required_at: None,
            account: None,
            sponsored_attempt: None,
        };
        write(dir.path(), &c).unwrap();
        assert_eq!(
            access(dir.path()).await.unwrap().0.relay_token(),
            "saved-device"
        );
        c.renewal_required_at = Some(now() - 1);
        write(dir.path(), &c).unwrap();
        assert!(access(dir.path()).await.is_err());
        assert_eq!(
            authorization_deadline(&serde_json::json!({"authorization_expires_at":null})).unwrap(),
            u64::MAX
        );
        assert!(authorization_deadline(&serde_json::json!({})).is_err());
    }
    #[test]
    fn browser_verification_url_must_stay_on_the_trusted_issuer() {
        assert!(verification_url(
            ISSUER,
            "https://auth.aiherd.dev/activate?user_code=12345-ABCDE"
        )
        .is_ok());
        for url in [
            "http://auth.aiherd.dev/activate",
            "https://evil.example/activate",
            "https://auth.aiherd.dev.evil.example/activate",
            "file:///tmp/login",
            "https://user:pass@auth.aiherd.dev/activate",
        ] {
            assert!(verification_url(ISSUER, url).is_err(), "{url}");
        }
    }
}
