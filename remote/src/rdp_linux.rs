//! Separate Linux remote desktops. Discovery never starts a graphical session.
pub(crate) mod diagnostics;

use crate::rdp_desktop::Desktop;
use serde::Serialize;
use std::time::Duration;

#[derive(Clone, Debug, Serialize)]
pub(crate) struct Backend {
    pub mode: &'static str,
    pub installed: bool,
    pub running: bool,
    pub requires_admin: bool,
    pub requires_redirection: bool,
}
#[derive(Serialize)]
pub(crate) struct Capabilities {
    pub separate_session: bool,
    pub backends: Vec<Backend>,
    pub desktops: Vec<Desktop>,
}

pub(crate) async fn command(
    program: &str,
    args: &[&str],
    input: Option<&str>,
) -> Result<String, String> {
    use std::process::Stdio;
    use tokio::io::AsyncWriteExt;
    let mut cmd = tokio::process::Command::new(program);
    cmd.args(args)
        .env("LC_ALL", "C")
        .kill_on_drop(true)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let operation = async {
        let mut child = cmd.spawn().map_err(|e| format!("{program}: {e}"))?;
        if let Some(input) = input {
            let mut stdin = child.stdin.take().ok_or("missing stdin")?;
            stdin
                .write_all(input.as_bytes())
                .await
                .map_err(|e| e.to_string())?;
        }
        let output = child.wait_with_output().await.map_err(|e| e.to_string())?;
        if !output.status.success() {
            return Err(format!(
                "{program}: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    };
    tokio::time::timeout(Duration::from_secs(20), operation)
        .await
        .map_err(|_| format!("{program} timed out"))?
}

pub(crate) async fn admin(
    program: &str,
    args: &[&str],
    input: Option<&str>,
) -> Result<String, String> {
    if unsafe { libc::geteuid() } == 0 {
        return command(program, args, input).await;
    }
    let mut sudo = vec!["-n", "--", program];
    sudo.extend_from_slice(args);
    command("sudo", &sudo, input)
        .await
        .map_err(|e| format!("Administrator setup required for Linux Remote Desktop: {e}"))
}

async fn unit(name: &str) -> (bool, bool) {
    let output = command(
        "systemctl",
        &["show", name, "-p", "LoadState", "-p", "ActiveState"],
        None,
    )
    .await
    .unwrap_or_default();
    (
        output.lines().any(|s| s == "LoadState=loaded"),
        output.lines().any(|s| s == "ActiveState=active"),
    )
}

pub(crate) async fn capabilities() -> Capabilities {
    let (grd, gdm, xrdp) = tokio::join!(
        unit("gnome-remote-desktop.service"),
        unit("gdm.service"),
        unit("xrdp.service")
    );
    Capabilities {
        separate_session: true,
        desktops: crate::rdp_desktop::list().await,
        backends: vec![
            Backend {
                mode: "remote-login",
                installed: grd.0 && gdm.0,
                running: grd.1 && gdm.1,
                requires_admin: true,
                requires_redirection: true,
            },
            Backend {
                mode: "virtual",
                installed: xrdp.0,
                running: xrdp.1,
                requires_admin: !xrdp.1,
                requires_redirection: false,
            },
        ],
    }
}

pub(crate) fn choose_mode(
    caps: &Capabilities,
    requested: Option<&str>,
    desktop: Option<&str>,
) -> Result<&'static str, String> {
    if requested == Some("manual") {
        return Ok("manual");
    }
    if let Some(mode) = requested {
        let backend = caps
            .backends
            .iter()
            .find(|b| b.mode == mode)
            .ok_or("mode must be remote-login, virtual, or manual")?;
        if !backend.installed {
            return Err(format!(
                "{} backend is not installed; install {}",
                mode,
                if mode == "remote-login" {
                    "GDM and GNOME Remote Desktop"
                } else {
                    "xrdp and xorgxrdp"
                }
            ));
        }
        return Ok(backend.mode);
    }
    if let Some(id) = desktop {
        let d = caps
            .desktops
            .iter()
            .find(|d| d.id == id)
            .ok_or("unknown desktop; use --list-desktops")?;
        let mode = if d.session_type == "x11" {
            "virtual"
        } else if d
            .desktop_names
            .iter()
            .any(|n| n.eq_ignore_ascii_case("GNOME"))
            || d.id.contains("gnome")
            || d.id.contains("ubuntu")
        {
            "remote-login"
        } else {
            return Err("Separate Wayland sessions need GNOME Remote Login; choose a supported X11 desktop for xrdp".into());
        };
        return choose_mode(caps, Some(mode), None);
    }
    let running: Vec<_> = caps
        .backends
        .iter()
        .filter(|b| b.installed && b.running)
        .collect();
    if running.len() == 1 {
        return Ok(running[0].mode);
    }
    if running.len() > 1 {
        return Err(
            "Multiple RDP backends are running; choose --session-mode remote-login or virtual"
                .into(),
        );
    }
    // Prefer GNOME's remote login when available; active console state is irrelevant.
    caps.backends
        .iter()
        .find(|b| b.installed)
        .map(|b| b.mode)
        .ok_or_else(|| {
            "Install GDM and GNOME Remote Desktop, or xrdp + xorgxrdp and an X11 desktop".into()
        })
}

pub(crate) fn choose_virtual(
    desktops: &[Desktop],
    requested: Option<&str>,
) -> Result<Option<Desktop>, String> {
    let mut desktops: Vec<_> = desktops
        .iter()
        .filter(|d| d.session_type == "x11")
        .cloned()
        .collect();
    // A console login must not silently choose the new remote desktop.
    for d in &mut desktops {
        d.active = false;
    }
    crate::rdp_desktop::choose(&desktops, requested)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn caps() -> Capabilities {
        Capabilities {
            separate_session: true,
            desktops: vec![],
            backends: vec![
                Backend {
                    mode: "remote-login",
                    installed: true,
                    running: false,
                    requires_admin: true,
                    requires_redirection: true,
                },
                Backend {
                    mode: "virtual",
                    installed: true,
                    running: false,
                    requires_admin: true,
                    requires_redirection: false,
                },
            ],
        }
    }
    #[test]
    fn selection_does_not_require_a_console() {
        let mut c = caps();
        assert_eq!(choose_mode(&c, None, None).unwrap(), "remote-login");
        c.backends[1].running = true;
        assert_eq!(choose_mode(&c, None, None).unwrap(), "virtual");
        c.backends[0].running = true;
        assert!(choose_mode(&c, None, None).is_err());
        assert_eq!(
            choose_mode(&c, Some("remote-login"), None).unwrap(),
            "remote-login"
        );
        assert!(choose_mode(&c, Some("typo"), None).is_err());
    }
}
