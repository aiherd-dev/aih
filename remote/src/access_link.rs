//! One copyable string per serve-by: where the herd is, which transport
//! reaches it, and a device token that gets in without anyone approving a PIN.
//!
//! The grammar is defined here and parsed by the clients — not by a browser —
//! so a client can check it is on the right tailnet before it dials anything:
//!
//! ```text
//! aih+tailscale://<magicdns-name>:<port>#TOKEN   plain http on the tailnet
//! aih+ts-svc://<magicdns-name>#TOKEN             https, tailscale serve's cert
//! aih+relay://<relay-host>?s=<tunnel-secret>#TOKEN
//! http://<ip>:<port>#TOKEN                       any listener, nothing to set up
//! ```
//!
//! Mirrored by `ios/Sources/HerdUri.swift` and `android/.../HerdUri.kt` — keep
//! them in sync; shared vectors live in each side's tests.

#[cfg(feature = "gateway")]
use crate::http_backend::Ctl;

/// The token a link hands over. Durable per kind, so copying twice yields the
/// same string and revoking one device in settings kills exactly one link.
#[cfg(feature = "gateway")]
fn link_token(ctl: &Ctl, kind: &str) -> Result<String, String> {
    let name = format!("link: {kind}");
    if let Some(t) = ctl.local_token_named(&name) {
        return Ok(t);
    }
    ctl.mint_token(&name, "link")
}

/// Percent-encode everything outside RFC 3986 unreserved, so a socket path's
/// slashes can't be read as URI structure.
pub(crate) fn pct(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// `kind` is the serve-by: tailscale | ts-svc | relay | web | http. `ip`/`port`
/// name the listener for the plain `http` form, which the UI knows and this
/// module has no way to guess.
#[cfg(feature = "gateway")]
pub async fn build(
    kind: &str,
    ip: Option<&str>,
    port: Option<u16>,
    ctl: &Ctl,
) -> Result<String, String> {
    // Body first: minting up front left a device row behind every failed ask,
    // and "not serving" is the common answer for a serve-by that simply isn't
    // running.
    // The browser link is the exception to the token below: its fragment
    // already carries the key, and on the sealed path decryptability *is* the
    // authentication — there is nothing for a device token to add.
    if aih_swarm::selected()
        .map_err(str::to_string)?
        .is_some_and(|s| s.pinned())
    {
        return match kind {
            "web" | "relay" => web(ctl),
            _ => Err("use the private relay pairing link for this organization".into()),
        };
    }
    if kind == "web" {
        return web(ctl);
    }
    let body = match kind {
        "tailscale" => tailscale(ctl).await?,
        "ts-svc" => format!("aih+ts-svc://{}", crate::tailscale::servable_host().await?),
        "relay" => relay(ctl)?,
        "http" => {
            let (ip, port) = (
                ip.ok_or("no address for the listener")?,
                port.ok_or("no port for the listener")?,
            );
            format!("http://{ip}:{port}")
        }
        other => return Err(format!("unknown serve-by {other}")),
    };
    Ok(format!("{body}#{}", link_token(ctl, kind)?))
}

/// The relay this herd is already tunnelled through. The link carries a
/// short-lived pairing code for OHTTP, never the relay's tunnel credential.
#[cfg(feature = "gateway")]
fn relay(ctl: &Ctl) -> Result<String, String> {
    let cfg = crate::tunnel::load().ok_or("this herd is not connected to a relay")?;
    // Same as the browser link: `s=` is a pairing code now, never the tunnel
    // credential. The app that scans it pairs like any other client.
    let (_, code) = ctl.qr_code(None)?;
    let link = relay_link(&cfg.url, &code);
    if link.starts_with("aih+relay://?") {
        return Err("relay address is empty".into());
    }
    Ok(link)
}

#[cfg(feature = "gateway")]
fn relay_link(url: &str, secret: &str) -> String {
    format!("aih+relay://{}?s={}", relay_host(url), pct(secret))
}

/// The relay's bare authority, however its URL spelled the scheme.
pub(crate) fn relay_host(url: &str) -> &str {
    url.trim_end_matches('/')
        .trim_start_matches("wss://")
        .trim_start_matches("ws://")
        .trim_start_matches("https://")
        .trim_start_matches("http://")
}

/// `wss://192.168.1.26:19821` becomes `192.168.1.26-19821`. The address is the
/// whole of what makes one debug session different from another, so it is the
/// whole key; anything a filename would rather not carry becomes a dash.
#[cfg(any(test, feature = "gateway"))]
pub fn relay_slug(url: &str) -> String {
    let auth = relay_host(url);
    let auth = auth.split('/').next().unwrap_or(auth);
    let mut out = String::new();
    for c in auth.chars() {
        if c.is_ascii_alphanumeric() || c == '.' {
            out.push(c);
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    let out = out.trim_matches('-');
    if out.is_empty() {
        "unnamed".into()
    } else {
        out.to_string()
    }
}

/// Where the browser dashboard is served from. Overridable so a dev server can
/// stand in for it — the real host is static code and nothing else (§11.8).
#[cfg(feature = "gateway")]
pub(crate) fn web_base() -> String {
    std::env::var("AIHERD_WEB_BASE").unwrap_or_else(|_| "https://web.aiherd.dev".into())
}

/// The same pairing this herd hands its apps, for a browser: key in the
/// *fragment*, which no browser ever puts in a request — not to the code
/// origin and not to the relay — plus which relay to reach us through
/// (docs/remote-protocol.md §11.1). One QR serves both, since the app claims
/// the same link.
#[cfg(feature = "gateway")]
fn web(ctl: &Ctl) -> Result<String, String> {
    let cfg = crate::tunnel::load().ok_or("this herd is not connected to a relay")?;
    if relay_host(&cfg.url).is_empty() {
        return Err("relay address is empty".into());
    }
    // A pairing code, not this herd's tunnel credential: what the link carries
    // can only ask to pair, and it goes stale on the same clock as the pane's.
    let (_, code) = ctl.qr_code(None)?;
    Ok(cfg.join_url(&code))
}

#[cfg(feature = "gateway")]
async fn tailscale(ctl: &Ctl) -> Result<String, String> {
    // The MagicDNS name, never the 100.x: it is what lets the far client check
    // the link belongs to the tailnet it is on, and the only form phones are
    // allowed to reach over cleartext.
    let host = crate::tailscale::magic_dns_host().await?;
    let cfg = ctl.config();
    let l = cfg
        .listeners
        .iter()
        .find(|l| l.ip == crate::http_backend::TAILSCALE)
        .ok_or("not serving on the tailnet interface")?;
    let (bound, _) = ctl
        .status(&l.ip, l.port)
        .ok_or("the tailnet listener is not up")?;
    Ok(format!("aih+tailscale://{host}:{bound}"))
}

#[cfg(test)]
#[cfg(feature = "gateway")]
mod tests {
    use super::*;

    #[test]
    fn a_socket_path_cannot_escape_the_query() {
        let s = pct("/run/user/501/aiherd.sock");
        assert_eq!(s, "%2Frun%2Fuser%2F501%2Faiherd.sock");
        assert!(!s.contains('/'), "slashes would read as URI structure");
        // Fragment and query delimiters likewise, or the token would be cut off.
        assert_eq!(pct("a#b?c"), "a%23b%3Fc");
    }

    /// The browser link's shape is load-bearing twice over: the key must be in
    /// the fragment (a query would send it to the code origin *and* to the
    /// relay), and the relay must be named so the page knows where to go.
    /// `frontend/src/ohttp.ts` parses exactly this.
    #[test]
    fn the_web_link_keeps_the_key_in_the_fragment() {
        let link = format!(
            "{}/#s={}&p={}",
            "https://web.aiherd.dev",
            pct("7f3a"),
            pct(relay_host("wss://oci01.aiherd.dev/"))
        );
        assert_eq!(link, "https://web.aiherd.dev/#s=7f3a&p=oci01.aiherd.dev");
        let (before, fragment) = link.split_once('#').unwrap();
        assert!(
            !before.contains("7f3a"),
            "the key left the fragment: {link}"
        );
        assert!(fragment.starts_with("s="), "the SPA reads s= first: {link}");
    }

    #[test]
    fn relay_link_carries_the_secret_and_only_the_host() {
        // ws:// and a trailing slash are both normal in a stored proxy config;
        // the link is an origin, so neither may survive into it.
        let link = relay_link("ws://relay.example:8787/", "abc123");
        assert_eq!(link, "aih+relay://relay.example:8787?s=abc123");
        assert_eq!(
            relay_link("wss://oci01.aiherd.dev", "s3cret"),
            "aih+relay://oci01.aiherd.dev?s=s3cret"
        );
    }

    /// A secret is hex today, but the link must not break if that ever changes.
    #[test]
    fn relay_secret_is_percent_encoded() {
        assert_eq!(
            relay_link("wss://r.example", "a b&c"),
            "aih+relay://r.example?s=a%20b%26c"
        );
    }
}
