//! Same-user Linux helper. Only authenticated VNC routes reach `spawn`.
use crate::error::{AppError, Result};
use std::{path::PathBuf, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
    process::{Child, Command},
};
fn error(e: impl std::fmt::Display) -> AppError {
    AppError::Client(e.to_string())
}
fn executable() -> Result<PathBuf> {
    let path = std::env::current_exe()?.with_file_name("aih-desktop");
    if !path.is_file() {
        return Err(error("aih-desktop is not installed beside aih"));
    }
    Ok(path)
}

pub async fn available() -> Result<()> {
    executable()?;
    let bus = zbus::Connection::session().await.map_err(error)?;
    let dbus = zbus::fdo::DBusProxy::new(&bus).await.map_err(error)?;
    if !dbus
        .name_has_owner("org.gnome.Mutter.RemoteDesktop".try_into().map_err(error)?)
        .await
        .map_err(error)?
    {
        return Err(error("No logged-in GNOME Wayland session is available"));
    }
    Ok(())
}

pub async fn enable() -> Result<serde_json::Value> {
    probe().await
}

pub async fn probe() -> Result<serde_json::Value> {
    let mut command = Command::new(executable()?);
    command
        .arg("--probe")
        .kill_on_drop(true)
        .stdin(Stdio::null());
    let output = tokio::time::timeout(Duration::from_secs(25), command.output())
        .await
        .map_err(|_| error("Desktop helper startup timed out"))??;
    if !output.status.success() {
        return Err(error(String::from_utf8_lossy(&output.stderr).trim()));
    }
    serde_json::from_slice(&output.stdout).map_err(error)
}

pub struct Helper {
    pub stream: UnixStream,
    pub child: Child,
}
pub async fn spawn() -> Result<Helper> {
    use std::os::fd::AsRawFd;
    let (stream, inherited) = std::os::unix::net::UnixStream::pair()?;
    stream.set_nonblocking(true)?;
    let fd = inherited.as_raw_fd();
    let mut command = Command::new(executable()?);
    command
        .args(["--gnome", "--fd", &fd.to_string()])
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn()?;
    drop(inherited);
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| error("helper diagnostics pipe missing"))?;
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let mut lines = BufReader::new(stderr).lines();
        let mut ready = Some(ready_tx);
        let mut last_error = String::new();
        while let Ok(Some(line)) = lines.next_line().await {
            if line.len() > 4096 {
                break;
            }
            if serde_json::from_str::<serde_json::Value>(&line)
                .ok()
                .is_some_and(|v| v["ready"] == true)
            {
                if let Some(ready) = ready.take() {
                    let _ = ready.send(Ok(()));
                }
            } else {
                last_error = line.clone();
                tracing::debug!(message = %line, "desktop helper");
            }
        }
        if let Some(ready) = ready {
            let _ = ready.send(Err(if last_error.is_empty() {
                "Desktop helper exited before readiness".into()
            } else {
                last_error
            }));
        }
    });
    tokio::time::timeout(Duration::from_secs(25), ready_rx)
        .await
        .map_err(|_| error("Desktop helper startup timed out"))?
        .map_err(error)?
        .map_err(error)?;
    let mut stream = UnixStream::from_std(stream)?;
    // Consume the helper's private None handshake. The existing viewer-facing
    // handshake also supports Screen Sharing.app's RFB 3.3 challenge variant.
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut version = [0; 12];
        stream.read_exact(&mut version).await?;
        if &version != b"RFB 003.008\n" {
            return Err(std::io::Error::other("invalid helper RFB version"));
        }
        stream.write_all(&version).await?;
        let mut security = [0; 2];
        stream.read_exact(&mut security).await?;
        if security != [1, 1] {
            return Err(std::io::Error::other("invalid helper security negotiation"));
        }
        stream.write_all(&[1]).await?;
        if stream.read_u32().await? != 0 {
            return Err(std::io::Error::other("helper security failed"));
        }
        Ok::<_, std::io::Error>(())
    })
    .await
    .map_err(|_| error("Desktop RFB handshake timed out"))??;
    Ok(Helper { stream, child })
}
