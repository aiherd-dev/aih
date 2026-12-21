//! `aih rdp <herd>`: listen locally and carry RDP bytes to `aih serve` over
//! the relay (`docs/rdp-relay.md`). The herd fronts the viewer with its own
//! TLS and supplies the stored backend credentials, so the viewer can use
//! placeholder credentials and ignore the front certificate. One
//! local connection is one herd session. Negotiated lossless recovery replaces
//! broken HTTP streams while retaining the local socket and backend session.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;

use super::err;
use crate::error::Result;
use crate::relay_client::{Creds, Dial};

pub fn run_rdp_enable(
    creds: Creds,
    user: &str,
    pass: &str,
    target: Option<&str>,
    security: Option<&str>,
    desktop: Option<&str>,
    mode: Option<&str>,
) -> Result<()> {
    enable(
        &Dial::new(creds),
        user,
        pass,
        target,
        security,
        desktop,
        mode,
    )
    .map(|_| ())
}

fn enable(
    dial: &Dial,
    user: &str,
    pass: &str,
    target: Option<&str>,
    security: Option<&str>,
    desktop: Option<&str>,
    mode: Option<&str>,
) -> Result<serde_json::Value> {
    let mut body = serde_json::json!({ "user": user, "password": pass });
    if let Some(t) = target {
        body["target"] = serde_json::json!(t);
    }
    if let Some(security) = security {
        body["security"] = serde_json::json!(security);
    }
    if let Some(desktop) = desktop {
        body["desktop"] = serde_json::json!(desktop);
    }
    if let Some(mode) = mode {
        body["mode"] = serde_json::json!(mode);
    }
    let (st, resp) = dial.post_timeout(
        "/api/rdp/enable",
        &[("content-type", "application/json")],
        body.to_string().as_bytes(),
        std::time::Duration::from_secs(120),
    )?;
    let v: serde_json::Value = serde_json::from_slice(&resp).unwrap_or_default();
    if st != 200 {
        return Err(err(format!(
            "could not enable RDP ({st}): {}",
            v["error"].as_str().unwrap_or("unknown error")
        )));
    }
    if v["ok"].as_bool().unwrap_or(false) {
        crate::cli_println!("RDP access enabled")?;
        if v["mode"] == "remote-login" {
            crate::cli_println!("GNOME Remote Login: enter your Linux credentials at GDM to open a separate remote desktop")?;
        }
        if let Some(desktop) = v["desktop"].as_str() {
            crate::cli_println!("desktop: {desktop}")?;
        }
        if v["credentials_verified"].as_bool() == Some(false) {
            {
                let _ = crate::cli_eprintln!(
                    "aih rdp: TLS backend credentials will be checked when a viewer connects"
                );
            };
        }
        Ok(v)
    } else {
        Err(err(format!(
            "the herd could not log into its RDP server: {}",
            v["error"].as_str().unwrap_or("unknown error")
        )))
    }
}

pub fn run_rdp_list_desktops(creds: Creds) -> Result<()> {
    let (status, body) = Dial::new(creds).get("/api/rdp/desktops")?;
    if status != 200 {
        return Err(err(format!("herd answered {status} for desktop listing; update the herd if it does not support --list-desktops")));
    }
    let desktops: Vec<serde_json::Value> =
        serde_json::from_slice(&body).map_err(|_| err("The herd does not provide a desktop list. Update AIHerd on the remote machine; older herds can return the dashboard HTML for this API."))?;
    if desktops.is_empty() {
        crate::cli_println!("No graphical desktops found on this herd")?;
    }
    for desktop in desktops {
        let id = desktop["id"].as_str().unwrap_or("?");
        let name = desktop["name"].as_str().unwrap_or(id);
        let active = if desktop["active"].as_bool() == Some(true) {
            " (active)"
        } else {
            ""
        };
        crate::cli_println!("{id}\t{name}{active}")?;
    }
    Ok(())
}

pub fn run_rdp_disable(creds: Creds) -> Result<()> {
    let dial = Dial::new(creds);
    dial.post("/api/rdp/disable", &[], &[])?;
    crate::cli_println!("rdp disabled")?;
    Ok(())
}

fn viewer_url(port: u16, mode: Option<&str>) -> String {
    let mut url = format!("rdp://full%20address=s%3A127.0.0.1%3A{port}");
    if cfg!(target_os = "macos") && mode == Some("remote-login") {
        url.push_str("&use%20redirection%20server%20name=i%3A1");
    }
    url
}

pub fn run_rdp(creds: Creds, port: Option<u16>, no_open: bool) -> Result<()> {
    let dial = Arc::new(Dial::new(creds));
    dial.start_monitor()?;
    let (st, body) = dial.get("/api/rdp/status")?;
    if st != 200 {
        return Err(err(format!("herd answered {st} for rdp status")));
    }
    let status: serde_json::Value = serde_json::from_slice(&body)
        .map_err(|e| err(format!("invalid RDP status response: {e}")))?;
    if let Some(diagnostics) = status["diagnostics"].as_array() {
        for diagnostic in diagnostics {
            if let Some(message) = diagnostic["message"].as_str() {
                {
                    let _ = crate::cli_eprintln!("aih rdp: {message}");
                };
            }
            if let Some(recovery) = diagnostic["recovery"].as_str() {
                {
                    let _ = crate::cli_eprintln!("aih rdp: on the herd, run: {recovery}");
                };
            }
        }
    }
    let resumable = status["resume"] == "bytes-v1";
    let config = if status["armed"].as_bool() == Some(true) {
        status
    } else {
        if status["available"].as_bool() == Some(false) {
            return Err(err(status["reason"]
                .as_str()
                .unwrap_or("Remote Desktop is unavailable on this herd")));
        }
        if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
            return Err(err("RDP is not enabled on this herd — run `aih rdp <herd> --enable -u <user> --password-stdin` first"));
        }
        super::require_credential_terminal()?;
        crate::cli_eprintln!("Enable Remote Desktop using the account configured on the herd.")?;
        let default_user = status["user"].as_str().unwrap_or("");
        crate::cli_eprint!("  account [{default_user}]: ")?;
        std::io::stderr().flush()?;
        let account = super::prompt_line()?;
        let account = if account.trim().is_empty() {
            default_user
        } else {
            account.trim()
        };
        let password = super::prompt_password("  password: ")?;
        if account.is_empty() || password.is_empty() {
            return Err(err("RDP setup cancelled"));
        }
        enable(&dial, account, &password, None, None, None, None)?
    };
    let port = match port {
        Some(p) => p,
        None => super::free_port()?,
    };
    let listener = std::net::TcpListener::bind(("127.0.0.1", port))?;
    let addr = format!("127.0.0.1:{port}");
    crate::cli_println!("{addr}")?;
    if !no_open {
        let url = viewer_url(port, config["mode"].as_str());
        let ok = std::process::Command::new(crate::util::url_launcher())
            .arg(&url)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok {
            {
                let _ = crate::cli_eprintln!(
                    "aih rdp: could not open {url}; point any RDP viewer at {addr}"
                );
            };
        }
    }
    {
        let _ = crate::cli_eprintln!(
            "aih rdp: the desktop is on {addr} while this runs; any account and password, ignore \
         the certificate. Ctrl-C ends it."
        );
    };
    for conn in listener.incoming() {
        let sock = conn?;
        let d = Arc::clone(&dial);
        std::thread::spawn(move || {
            if let Err(e) = if resumable {
                pipe_resumable(sock, d)
            } else {
                pipe(sock, d)
            } {
                {
                    let _ = crate::cli_eprintln!("aih rdp: session ended: {e}");
                };
            }
        });
    }
    Ok(())
}

/// One viewer connection, one herd session: a thread streams the GET into
/// the socket while this one POSTs what the socket reads, in order.
fn pipe(mut sock: TcpStream, dial: Arc<Dial>) -> Result<()> {
    let _ = sock.set_nodelay(true);
    let path = format!(
        "/api/rdp/stream/{}",
        aih_ohttp::hex(&aih_ohttp::rand_bytes::<16>())
    );
    let reader = {
        let mut w = sock.try_clone()?;
        let (dial, path) = (Arc::clone(&dial), path.clone());
        std::thread::spawn(move || {
            let r = dial.stream(&path, |frame| {
                let _ = w.write_all(&frame);
            });
            let _ = w.shutdown(std::net::Shutdown::Both);
            r
        })
    };
    let mut buf = vec![0u8; 64 * 1024];
    let mut seq = 0u64;
    let mut result = Ok(());
    loop {
        let n = match sock.read(&mut buf) {
            Ok(n) => n,
            Err(_) => 0,
        };
        let url = format!("{path}?seq={seq}");
        seq += 1;
        match dial.post(&url, &[], &buf[..n]) {
            Ok((200 | 204, _)) => {}
            Ok((st, _)) => {
                result = Err(err(format!("the herd answered {st}")));
                break;
            }
            Err(e) => {
                result = Err(e);
                break;
            }
        }
        if n == 0 {
            break;
        }
    }
    let _ = sock.shutdown(std::net::Shutdown::Both);
    let streamed = reader
        .join()
        .unwrap_or_else(|_| Err(err("stream thread panicked")));
    match (result, streamed) {
        (Err(e), _) => Err(e),
        (Ok(()), Ok(200 | 204)) => Ok(()),
        (Ok(()), Ok(409)) => Err(err("RDP is not enabled on this herd")),
        (Ok(()), Ok(st)) => Err(err(format!("stream ended ({st})"))),
        (Ok(()), Err(e)) => Err(e),
    }
}

/// Keep both TCP endpoints alive while replacing only the HTTP transport.
fn pipe_resumable(mut sock: TcpStream, dial: Arc<Dial>) -> Result<()> {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::time::{Duration, Instant};
    let _ = sock.set_nodelay(true);
    sock.set_read_timeout(Some(Duration::from_secs(1)))?;
    let path = format!(
        "/api/rdp/stream/{}",
        aih_ohttp::hex(&aih_ohttp::rand_bytes::<16>())
    );
    let received = Arc::new(AtomicU64::new(0));
    let ready = Arc::new(AtomicBool::new(false));
    let (stop, _) = tokio::sync::watch::channel(false);
    let stop = Arc::new(stop);
    let reader = {
        let mut viewer = sock.try_clone()?;
        let (dial, path, received, ready, stop) = (
            dial.clone(),
            path.clone(),
            received.clone(),
            ready.clone(),
            stop.clone(),
        );
        std::thread::spawn(move || -> Result<()> {
            let mut interrupted: Option<Instant> = None;
            let mut attempt = 0u32;
            let result = loop {
                if *stop.borrow() {
                    break Ok(());
                }
                let from = received.load(Ordering::SeqCst);
                let url = format!(
                    "{path}?from={from}&create={}",
                    !ready.load(Ordering::SeqCst)
                );
                let mut local_error = false;
                let mut incompatible = false;
                let mut on_frame = |bytes: Vec<u8>| -> Result<()> {
                    if let Err(e) = viewer.write_all(&bytes) {
                        local_error = true;
                        return Err(e.into());
                    }
                    received.fetch_add(bytes.len() as u64, Ordering::SeqCst);
                    if let Some(since) = interrupted.take() {
                        {
                            let _ = crate::cli_eprintln!(
                                "aih rdp: reattached after {:.1}s",
                                since.elapsed().as_secs_f64()
                            );
                        };
                    }
                    attempt = 0;
                    Ok(())
                };
                let mut on_head = |status, headers: &[(String, String)]| -> Result<()> {
                    if status == 200 {
                        if !headers.iter().any(|(k, v)| {
                            k.eq_ignore_ascii_case("aih-rdp-resume") && v == "bytes-v1"
                        }) {
                            incompatible = true;
                            return Err(err("herd did not confirm lossless RDP recovery"));
                        }
                        ready.store(true, Ordering::SeqCst);
                    }
                    Ok(())
                };
                let mut cancelled = stop.subscribe();
                let result = crate::relay_recovery::run(async {
                    tokio::select! {
                        biased;
                        _ = cancelled.wait_for(|v| *v) => Ok(204),
                        result = dial.stream_remote_checked(&url, &mut on_head, &mut on_frame) => result,
                    }
                }).unwrap_or_else(|| Err(err("stream runtime unavailable")));
                match result {
                    Ok(200 | 204) => break Ok(()),
                    Ok(400 | 401 | 403 | 409 | 410 | 416) => {
                        break Err(err("RDP session is no longer resumable"))
                    }
                    _ if local_error => break Err(err("RDP viewer disconnected")),
                    _ if incompatible => {
                        break Err(err("herd did not confirm lossless RDP recovery"))
                    }
                    _ => {}
                }
                let since = interrupted.get_or_insert_with(Instant::now);
                if since.elapsed() >= Duration::from_secs(120) {
                    break Err(err("RDP recovery window expired"));
                }
                if attempt == 0 {
                    {
                        let _ = crate::cli_eprintln!(
                            "aih rdp: relay interrupted; keeping desktop connection open"
                        );
                    };
                }
                attempt += 1;
                std::thread::sleep(Duration::from_millis((250 << attempt.min(3)).min(2000)));
            };
            stop.send_replace(true);
            let _ = viewer.shutdown(std::net::Shutdown::Both);
            result
        })
    };
    // ACKs must not wait behind a blocked upload: the backend may itself be
    // backpressured by our full output log while it is not reading input.
    let acknowledger = {
        let (dial, path, received, ready, stop) = (
            dial.clone(),
            path.clone(),
            received.clone(),
            ready.clone(),
            stop.clone(),
        );
        std::thread::spawn(move || {
            while !*stop.borrow() {
                if ready.load(Ordering::SeqCst) {
                    let _ = dial.post_timeout(
                        &format!("{path}?ack={}", received.load(Ordering::SeqCst)),
                        &[],
                        &[],
                        Duration::from_secs(3),
                    );
                }
                for _ in 0..10 {
                    if *stop.borrow() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        })
    };
    let mut seq = 0u64;
    let mut buf = vec![0; 64 * 1024];
    let result = (|| -> Result<()> {
        while !ready.load(Ordering::SeqCst) && !*stop.borrow() {
            std::thread::sleep(Duration::from_millis(20));
        }
        while !*stop.borrow() {
            let n = match sock.read(&mut buf) {
                Ok(n) => n,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    continue
                }
                Err(e) => return Err(e.into()),
            };
            let url = format!("{path}?seq={seq}");
            let started = Instant::now();
            let mut attempt = 0u32;
            loop {
                if *stop.borrow() {
                    return Ok(());
                }
                let url = format!("{url}&ack={}", received.load(Ordering::SeqCst));
                match dial.post(&url, &[], &buf[..n]) {
                    Ok((200 | 204, _)) => break,
                    Ok((400 | 401 | 403 | 409 | 410 | 416, _)) => {
                        return Err(err("RDP session ended during upload"))
                    }
                    _ if started.elapsed() >= Duration::from_secs(120) => {
                        return Err(err("RDP upload recovery window expired"))
                    }
                    _ => {
                        attempt += 1;
                        std::thread::sleep(Duration::from_millis(
                            (250 << attempt.min(3)).min(2000),
                        ));
                    }
                }
            }
            seq += 1;
            if n == 0 {
                break;
            }
        }
        Ok(())
    })();
    stop.send_replace(true);
    let _ = sock.shutdown(std::net::Shutdown::Both);
    let downstream = reader
        .join()
        .unwrap_or_else(|_| Err(err("RDP stream thread panicked")));
    let _ = acknowledger.join();
    // Explicit viewer teardown must not leave a retained backend for the whole grace period.
    let _ = dial.post(&format!("{path}?close=true"), &[], &[]);
    result.and(downstream)
}

#[cfg(test)]
mod tests {
    use super::viewer_url;

    #[test]
    fn viewer_url_limits_gnome_handoff_to_remote_login_on_macos() {
        let base = "rdp://full%20address=s%3A127.0.0.1%3A13389";
        for mode in [Some("manual"), Some("virtual"), Some("unknown"), None] {
            assert_eq!(viewer_url(13389, mode), base, "mode {mode:?}");
        }
        let expected = if cfg!(target_os = "macos") {
            format!("{base}&use%20redirection%20server%20name=i%3A1")
        } else {
            base.to_owned()
        };
        assert_eq!(viewer_url(13389, Some("remote-login")), expected);
    }
}
