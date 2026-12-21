//! Provision GNOME system Remote Login only during explicit RDP setup.
//! Reload the RDP gateway after credential changes, never the console display manager.

use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
#[cfg(test)]
use std::process::Stdio;
#[cfg(test)]
use std::time::Duration;

#[cfg(test)]
use tokio::io::AsyncWriteExt;
#[cfg(test)]
use tokio::process::Command;

#[cfg(test)]
async fn command(program: &str, args: &[&str], input: Option<&str>) -> Result<String, String> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = cmd.spawn().map_err(|e| format!("{program}: {e}"))?;
    if let Some(input) = input {
        let mut stdin = child.stdin.take().ok_or("cannot write grdctl stdin")?;
        stdin
            .write_all(input.as_bytes())
            .await
            .map_err(|e| format!("{program} stdin: {e}"))?;
    }
    let result = tokio::time::timeout(Duration::from_secs(15), child.wait_with_output())
        .await
        .map_err(|_| format!("{program} timed out"))?
        .map_err(|e| format!("{program}: {e}"))?;
    if !result.status.success() {
        let reason = String::from_utf8_lossy(&result.stderr);
        return Err(format!("{program} {}: {}", args.join(" "), reason.trim()));
    }
    Ok(String::from_utf8_lossy(&result.stdout).into_owned())
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    file.write_all(bytes)
        .map_err(|e| format!("{}: {e}", path.display()))
}

fn ensure_certificate_at(cert_path: &Path, key_path: &Path) -> Result<(), String> {
    match (cert_path.exists(), key_path.exists()) {
        (true, true) => return Ok(()),
        (true, false) | (false, true) => {
            return Err("GNOME RDP certificate is incomplete; remove the aih-rdp.crt and aih-rdp.key pair before retrying".into());
        }
        (false, false) => {}
    }
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])
        .map_err(|e| format!("GNOME RDP certificate: {e}"))?;
    write_private(&key_path, cert.key_pair.serialize_pem().as_bytes())?;
    write_private(&cert_path, cert.cert.pem().as_bytes())?;
    Ok(())
}

#[cfg(test)]
async fn set_credentials(prefix: &[&str], user: &str, pass: &str) -> Result<(), String> {
    // grdctl creates a fresh buffered reader for each prompt. Sending two
    // lines together lets its username reader consume and discard the
    // password; GNOME 50 then crashes on EOF. Only the non-secret username
    // belongs in argv. Feed the password to its single remaining prompt.
    let mut args = prefix.to_vec();
    args.extend(["rdp", "set-credentials", user]);
    command("grdctl", &args, Some(&format!("{pass}\n"))).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Run inside an isolated dbus-run-session/XDG tree with the real grdctl.
    /// This catches GLib's read-ahead/EOF crash, which a shell mock cannot.
    #[tokio::test]
    async fn real_grdctl_accepts_a_single_piped_password() {
        if std::env::var_os("AIH_TEST_GRDCTL").is_none() {
            return;
        }
        set_credentials(&["--headless"], "aih-regression", "test-only-password")
            .await
            .unwrap();
        let status = command(
            "grdctl",
            &["--headless", "status", "--show-credentials"],
            None,
        )
        .await
        .unwrap();
        assert!(status.contains("Username: aih-regression"));
        assert!(status.contains("Password: test-only-password"));
        set_credentials(
            &["--headless"],
            "aih-replacement",
            "replacement-test-password",
        )
        .await
        .unwrap();
        let status = command(
            "grdctl",
            &["--headless", "status", "--show-credentials"],
            None,
        )
        .await
        .unwrap();
        assert!(status.contains("Username: aih-replacement"));
        assert!(status.contains("Password: replacement-test-password"));
        assert!(!status.contains("test-only-password"));
    }

    /// Exercise the production admin/command path in a child process so PATH
    /// and fake sudo never affect concurrent tests or the installed service.
    #[cfg(target_os = "linux")]
    #[test]
    fn enabled_remote_login_replaces_credentials_without_restarting_gdm() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, script: &str| {
            let path = dir.path().join(name);
            std::fs::write(&path, script).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
        };
        write(
            "sudo",
            "#!/bin/sh\n[ \"$1\" = -n ] && shift\n[ \"$1\" = -- ] && shift\nexec \"$@\"\n",
        );
        write(
            "grdctl",
            r#"#!/bin/sh
[ "$1" = --system ] || exit 90
shift
case "$*" in
  status) printf 'RDP:\n  Status: enabled\n  Port: 3491\n';;
  'rdp set-credentials '* )
    [ "$#" = 3 ] || exit 91
    # Drain stdin before reporting a denial so the writer never races a closed pipe.
    IFS= read -r password || exit 92
    [ ! -f "$AIH_GRD_TEST_DIR/fail" ] || { echo 'credential update denied' >&2; exit 7; }
    printf '%s:%s\n' "$3" "$password" >> "$AIH_GRD_TEST_DIR/credentials"
    ;;
  *) exit 93;;
esac
"#,
        );
        write(
            "systemctl",
            r#"#!/bin/sh
printf '%s\n' "$*" >> "$AIH_GRD_TEST_DIR/services"
case "$*" in
  'start gdm.service' | 'restart gnome-remote-desktop.service') ;;
  *) exit 94;;
esac
"#,
        );
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "rdp_gnome::tests::enabled_remote_login_child",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("AIH_GRD_TEST_DIR", dir.path())
            .env("PATH", dir.path())
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}{}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(
            std::fs::read_to_string(dir.path().join("credentials")).unwrap(),
            "first-user:first-test-password\nsecond-user:second-test-password\n"
        );
        assert_eq!(
            std::fs::read_to_string(dir.path().join("services")).unwrap(),
            "start gdm.service\nrestart gnome-remote-desktop.service\n".repeat(2)
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn enabled_remote_login_child() {
        let Some(dir) = std::env::var_os("AIH_GRD_TEST_DIR") else {
            return;
        };
        assert_eq!(
            enable_remote_login("first-user", "first-test-password")
                .await
                .unwrap(),
            "127.0.0.1:3491"
        );
        assert_eq!(
            enable_remote_login("second-user", "second-test-password")
                .await
                .unwrap(),
            "127.0.0.1:3491"
        );
        std::fs::write(Path::new(&dir).join("fail"), "").unwrap();
        let error = enable_remote_login("third-user", "third-test-password")
            .await
            .unwrap_err();
        assert!(error.contains("credential update denied"));
        assert!(enable_remote_login("bad\nuser", "password").await.is_err());
    }

    #[test]
    fn certificate_pair_is_reused() {
        let dir = tempfile::tempdir().unwrap();
        let cert = dir.path().join("rdp.crt");
        let key = dir.path().join("rdp.key");
        ensure_certificate_at(&cert, &key).unwrap();
        let first = std::fs::read(&key).unwrap();
        assert!(String::from_utf8_lossy(&first).contains("BEGIN PRIVATE KEY"));
        assert!(std::fs::read_to_string(&cert)
            .unwrap()
            .contains("BEGIN CERTIFICATE"));
        ensure_certificate_at(&cert, &key).unwrap();
        assert_eq!(std::fs::read(&key).unwrap(), first);
        std::fs::remove_file(&cert).unwrap();
        assert!(ensure_certificate_at(&cert, &key).is_err());
    }
}

/// Provision the system Remote Login service, independent of the console.
#[cfg(target_os = "linux")]
pub(crate) async fn enable_remote_login(user: &str, pass: &str) -> Result<String, String> {
    use crate::rdp_linux::{admin, command};
    if user.contains(['\r', '\n']) || pass.contains(['\r', '\n']) {
        return Err("GNOME RDP credentials cannot contain line breaks".into());
    }
    // Fail before changing anything if the service cannot be administered.
    let status = admin("grdctl", &["--system", "status"], None).await?;
    let property = |name: &str| {
        status
            .lines()
            .find_map(|line| line.trim().strip_prefix(name))
            .map(str::trim)
    };
    let port: u16 = property("Port:")
        .unwrap_or("3389")
        .parse()
        .map_err(|_| "Invalid system GRD port")?;
    let target = format!("127.0.0.1:{port}");
    // Explicit enable updates the machine-wide gateway credentials, even if
    // Remote Login is already enabled. Its daemon caches credentials, so
    // restart that gateway after writing them; never restart GDM.
    if property("Status:") == Some("enabled") {
        set_system_credentials(user, pass).await?;
        start_remote_login().await?;
        return Ok(target);
    }
    if tokio::net::TcpStream::connect(&target).await.is_ok() {
        return Err(format!("Port {port} is occupied; configure a free system GRD port before enabling Remote Login"));
    }
    let cert = property("TLS certificate:").filter(|p| !p.is_empty() && *p != "(null)");
    let key = property("TLS key:").filter(|p| !p.is_empty() && *p != "(null)");
    match (cert, key) {
        (Some(_), Some(_)) => {} // preserve administrator-provided material
        (None, None) => {
            let account = command("getent", &["passwd", "gnome-remote-desktop"], None).await?;
            let fields: Vec<_> = account.trim().split(':').collect();
            let home = fields
                .get(5)
                .filter(|p| p.starts_with('/'))
                .ok_or("GNOME Remote Desktop service account has no home")?;
            use ring::rand::SecureRandom;
            let mut nonce = [0u8; 16];
            ring::rand::SystemRandom::new()
                .fill(&mut nonce)
                .map_err(|_| "Could not generate certificate directory name")?;
            let suffix: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
            let destination = format!("{home}/.local/share/gnome-remote-desktop/aih-{suffix}");
            // Generate in an owned, private directory; install as the service
            // account. Never put the key or password in command arguments.
            let temporary = tempfile::tempdir().map_err(|e| e.to_string())?;
            let cert = temporary.path().join("cert.pem");
            let key = temporary.path().join("key.pem");
            ensure_certificate_at(&cert, &key)?;
            admin(
                "install",
                &[
                    "-d",
                    "-m",
                    "700",
                    "-o",
                    "gnome-remote-desktop",
                    "-g",
                    "gnome-remote-desktop",
                    &destination,
                ],
                None,
            )
            .await?;
            for (path, name, setting) in [
                (&cert, "aih-remote-login.crt", "set-tls-cert"),
                (&key, "aih-remote-login.key", "set-tls-key"),
            ] {
                let dest = format!("{destination}/{name}");
                admin(
                    "install",
                    &[
                        "-m",
                        "600",
                        "-o",
                        "gnome-remote-desktop",
                        "-g",
                        "gnome-remote-desktop",
                        path.to_str().ok_or("invalid certificate path")?,
                        &dest,
                    ],
                    None,
                )
                .await?;
                admin("grdctl", &["--system", "rdp", setting, &dest], None).await?;
            }
        }
        _ => return Err(
            "System GRD has an incomplete certificate pair; repair it before enabling Remote Login"
                .into(),
        ),
    }
    set_system_credentials(user, pass).await?;
    admin("grdctl", &["--system", "rdp", "enable"], None).await?;
    let started = async {
        admin(
            "systemctl",
            &["enable", "gnome-remote-desktop.service"],
            None,
        )
        .await?;
        start_remote_login().await
    }
    .await;
    if let Err(error) = started {
        let _ = admin("grdctl", &["--system", "rdp", "disable"], None).await;
        return Err(error);
    }
    Ok(target)
}

/// Only explicit local Remote Login setup calls this; manual targets never do.
#[cfg(target_os = "linux")]
async fn set_system_credentials(user: &str, pass: &str) -> Result<(), String> {
    // Keep the password out of argv, and avoid grdctl's two-reader stdin trap.
    crate::rdp_linux::admin(
        "grdctl",
        &["--system", "rdp", "set-credentials", user],
        Some(&format!("{pass}\n")),
    )
    .await?;
    Ok(())
}

#[cfg(target_os = "linux")]
async fn start_remote_login() -> Result<(), String> {
    use crate::rdp_linux::admin;
    // `start` is a no-op for an active GDM and preserves console sessions.
    admin("systemctl", &["start", "gdm.service"], None).await?;
    // GRD's system credential backend caches credentials. `start` or
    // `enable --now` would leave a running daemon using the previous password.
    admin(
        "systemctl",
        &["restart", "gnome-remote-desktop.service"],
        None,
    )
    .await?;
    Ok(())
}
