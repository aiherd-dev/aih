//! Select an installed X11 session for xrdp without replacing a user's own
//! Xsession script. xrdp is a system service, so installing it needs an admin.

use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::time::Duration;

use crate::rdp_desktop::Desktop;

const MANAGED: &str = "# Managed by AIHerd for xrdp";

fn session_command(desktop: &Desktop) -> Option<&'static str> {
    let id = desktop.id.split_once(':')?.1.to_ascii_lowercase();
    let names = desktop.desktop_names.join(":").to_ascii_lowercase();
    if id.contains("xfce") || names.contains("xfce") {
        Some("startxfce4")
    } else if id.contains("mate") || names.contains("mate") {
        Some("mate-session")
    } else if id.contains("cinnamon") || names.contains("cinnamon") {
        Some("cinnamon-session")
    } else if id.contains("lxqt") || names.contains("lxqt") {
        Some("startlxqt")
    } else if id.contains("plasma") || names.contains("kde") {
        Some("startplasma-x11")
    } else if id.contains("gnome") || id.contains("ubuntu") || names.contains("gnome") {
        Some("gnome-session")
    } else {
        None
    }
}

fn select_session(path: &std::path::Path, desktop: &Desktop) -> Result<(), String> {
    let command = session_command(desktop).ok_or_else(|| {
        format!(
            "{} has no known xrdp startup command; configure xrdp's session manually",
            desktop.name
        )
    })?;
    let script = format!("#!/bin/sh\n{MANAGED}\nexec {command}\n");
    if let Ok(existing) = std::fs::read_to_string(path) {
        if existing == script {
            return Ok(());
        }
        if existing.lines().nth(1) != Some(MANAGED) {
            return Err(format!("{} already exists and is not managed by AIHerd; select the xrdp desktop there manually", path.display()));
        }
    }
    let temporary = path.with_extension(format!(
        "aih-{}-{}.tmp",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o700)
        .open(&temporary)
        .map_err(|e| format!("{}: {e}", temporary.display()))?;
    file.write_all(script.as_bytes())
        .map_err(|e| format!("{}: {e}", temporary.display()))?;
    std::fs::rename(&temporary, path).map_err(|e| format!("{}: {e}", path.display()))
}

async fn service(args: &[&str]) -> Result<(), String> {
    let mut cmd = tokio::process::Command::new("systemctl");
    cmd.args(args).kill_on_drop(true);
    let output = tokio::time::timeout(Duration::from_secs(10), cmd.output())
        .await
        .map_err(|_| "systemctl timed out".to_owned())?
        .map_err(|e| format!("systemctl: {e}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "systemctl {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

pub(crate) async fn try_enable(desktop: &Desktop, user: &str) -> Result<(), String> {
    if desktop.session_type != "x11" {
        return Err("xrdp needs an X11 session".into());
    }
    service(&["cat", "xrdp.service"])
        .await
        .map_err(|_| "xrdp is not installed; install xrdp and xorgxrdp first".to_owned())?;
    let startwm = std::path::Path::new("/etc/xrdp/startwm.sh");
    if !startwm.is_file() {
        return Err("xrdp's /etc/xrdp/startwm.sh is missing".into());
    }
    // Debian/Ubuntu's xrdp startwm.sh uses /etc/X11/Xsession, which reads
    // ~/.xsession. Other distributions may need their own session setup.
    if !std::path::Path::new("/etc/X11/Xsession").is_file() {
        return Err("automatic xrdp desktop selection needs /etc/X11/Xsession; configure this distribution's startwm.sh manually".into());
    }
    if !std::fs::read_to_string(startwm).is_ok_and(|script| script.contains("/etc/X11/Xsession")) {
        return Err("xrdp's startwm.sh does not use /etc/X11/Xsession; configure this distribution's desktop startup manually".into());
    }
    let account = crate::rdp_linux::command("getent", &["passwd", user], None).await?;
    let fields: Vec<_> = account.trim().split(':').collect();
    let uid = fields
        .get(2)
        .and_then(|s| s.parse::<u32>().ok())
        .ok_or("Unknown xrdp login account")?;
    if uid != unsafe { libc::geteuid() } {
        return Err("Automatic xrdp desktop selection must run as the login account; configure that account's .xsession as administrator, then use an explicit RDP target".into());
    }
    let home = PathBuf::from(
        fields
            .get(5)
            .filter(|s| s.starts_with('/'))
            .ok_or("Login account has no home directory")?,
    );
    if ![
        "/usr/lib/xorg/modules/libxorgxrdp.so",
        "/usr/lib64/xorg/modules/libxorgxrdp.so",
    ]
    .iter()
    .any(|p| std::path::Path::new(p).is_file())
    {
        return Err(
            "xorgxrdp is not installed; install it before selecting a virtual desktop".into(),
        );
    }
    let config = std::fs::read_to_string("/etc/xrdp/xrdp.ini")
        .map_err(|e| format!("xrdp configuration: {e}"))?;
    let mut globals = false;
    let mut port = None;
    for line in config.lines().map(str::trim) {
        if line.starts_with('[') {
            globals = line.eq_ignore_ascii_case("[globals]");
        }
        if globals {
            if let Some(value) = line.strip_prefix("port=") {
                port = Some(value.trim());
            }
        }
    }
    if port != Some("3389") {
        return Err(
            "Automatic xrdp setup requires port=3389; use an explicit target for a custom listener"
                .into(),
        );
    }
    if service(&["is-active", "--quiet", "xrdp.service"])
        .await
        .is_err()
        && tokio::net::TcpStream::connect("127.0.0.1:3389")
            .await
            .is_ok()
    {
        return Err(
            "Port 3389 is occupied; configure xrdp on a free port and use an explicit target"
                .into(),
        );
    }
    select_session(&home.join(".xsession"), desktop)?;
    if service(&["is-active", "--quiet", "xrdp.service"])
        .await
        .is_err()
    {
        crate::rdp_linux::admin("systemctl", &["start", "xrdp.service"], None)
            .await
            .map_err(|e| format!("{e}; start xrdp as an administrator"))?;
    }
    service(&["is-active", "--quiet", "xrdp.service"]).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preserves_user_xsession_and_updates_own() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".xsession");
        let desktop = Desktop {
            id: "x11:xfce".into(),
            name: "Xfce".into(),
            session_type: "x11".into(),
            active: false,
            desktop_names: vec![],
        };
        std::fs::write(&path, "exec custom-desktop\n").unwrap();
        assert!(select_session(&path, &desktop).is_err());
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "exec custom-desktop\n"
        );
        std::fs::remove_file(&path).unwrap();
        select_session(&path, &desktop).unwrap();
        assert!(std::fs::read_to_string(&path)
            .unwrap()
            .contains("exec startxfce4"));
        let other = Desktop {
            id: "x11:mate".into(),
            name: "MATE".into(),
            session_type: "x11".into(),
            active: false,
            desktop_names: vec![],
        };
        select_session(&path, &other).unwrap();
        assert!(std::fs::read_to_string(&path)
            .unwrap()
            .contains("exec mate-session"));
    }
}
