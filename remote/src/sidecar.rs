//! The other executables that ship beside `aih`, and `aih serve --terminal`:
//! run `aih-tty serve` beside this binary and keep it running.
use crate::error::{AppError, Result};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;
use tracing::{info, warn};

/// `name` in the directory of the real `aih` binary. `current_exe` is the
/// path as invoked, which for a brew install is a symlink in the prefix, so
/// it is canonicalized first.
pub fn sibling(name: &str) -> Result<PathBuf> {
    sibling_of(std::env::current_exe().map_err(AppError::Io)?, name)
}

fn sibling_of(exe: PathBuf, name: &str) -> Result<PathBuf> {
    let exe = std::fs::canonicalize(&exe).unwrap_or(exe);
    let bin = exe.with_file_name(format!("{name}{}", std::env::consts::EXE_SUFFIX));
    if bin.is_file() {
        Ok(bin)
    } else {
        Err(AppError::Client(format!(
            "{name} is not beside {}: install it, or build it with `cargo build`",
            exe.display()
        )))
    }
}

pub fn argv(public_socket: &str, name: &str, ttys: &[String]) -> Vec<String> {
    let mut a = vec![
        "serve".to_string(),
        "--socket".into(),
        crate::web::sidecar_socket_for(public_socket),
        "--herd".into(),
        public_socket.to_string(),
    ];
    if !name.is_empty() {
        a.push("--name".into());
        a.push(name.to_string());
    }
    if !ttys.is_empty() {
        a.push("--tty".into());
        a.push(ttys.join(","));
    }
    a
}

pub struct Supervisor {
    /// The live sidecar's pid, 0 between runs. `stop()` signals by pid so the
    /// child itself can stay owned by the supervising task.
    pid: Arc<AtomicU32>,
    stop: Arc<Notify>,
    stopped: Arc<Notify>,
}

impl Supervisor {
    /// Must run inside the tokio runtime. A sidecar that dies is restarted
    /// with 1 s doubling to 30 s backoff.
    pub fn spawn(
        bin: std::path::PathBuf,
        public_socket: &str,
        name: &str,
        ttys: &[String],
    ) -> Supervisor {
        let args = argv(public_socket, name, ttys);
        crate::web::set_sidecar_socket(crate::web::sidecar_socket_for(public_socket));
        let pid = Arc::new(AtomicU32::new(0));
        let stop = Arc::new(Notify::new());
        let stopped = Arc::new(Notify::new());
        let (pid2, stop2, stopped2) = (pid.clone(), stop.clone(), stopped.clone());
        tokio::spawn(async move {
            let mut delay = Duration::from_secs(1);
            loop {
                let started = std::time::Instant::now();
                let mut command = tokio::process::Command::new(&bin);
                command.args(&args).kill_on_drop(true);
                #[cfg(windows)]
                command.creation_flags(0x08000000); // CREATE_NO_WINDOW; attach only inside the sidecar.
                let mut child = match command.spawn() {
                    Ok(c) => c,
                    Err(e) => {
                        warn!(%e, "aih-tty: spawn failed");
                        tokio::select! {
                            _ = tokio::time::sleep(delay) => {}
                            _ = stop2.notified() => { stopped2.notify_one(); return; }
                        }
                        delay = (delay * 2).min(Duration::from_secs(30));
                        continue;
                    }
                };
                // The kernel closes this job if the gateway dies abruptly, too.
                // Attaching to another console never adds its processes to the job.
                #[cfg(windows)]
                let _job = match child
                    .raw_handle()
                    .ok_or_else(|| std::io::Error::other("missing child handle"))
                    .and_then(crate::owned_pane::Job::for_process)
                {
                    Ok(job) => job,
                    Err(e) => {
                        warn!(%e, "aih-tty: could not bind lifetime to gateway");
                        let _ = child.kill().await;
                        tokio::select! {
                            _ = tokio::time::sleep(delay) => {}
                            _ = stop2.notified() => { stopped2.notify_one(); return; }
                        }
                        delay = (delay * 2).min(Duration::from_secs(30));
                        continue;
                    }
                };
                pid2.store(child.id().unwrap_or(0), Ordering::Relaxed);
                info!(pid = child.id(), "aih-tty: started");
                tokio::select! {
                    status = child.wait() => {
                        pid2.store(0, Ordering::Relaxed);
                        if started.elapsed() > Duration::from_secs(60) {
                            delay = Duration::from_secs(1);
                        }
                        warn!(?status, ?delay, "aih-tty: exited; restarting");
                    }
                    _ = stop2.notified() => {
                        if let Some(p) = child.id() {
                            crate::shutdown::terminate(p);
                        }
                        if tokio::time::timeout(Duration::from_secs(5), child.wait()).await.is_err() {
                            let _ = child.kill().await;
                        }
                        pid2.store(0, Ordering::Relaxed);
                        stopped2.notify_one();
                        return;
                    }
                }
                tokio::select! {
                    _ = tokio::time::sleep(delay) => {}
                    _ = stop2.notified() => { stopped2.notify_one(); return; }
                }
                delay = (delay * 2).min(Duration::from_secs(30));
            }
        });
        Supervisor { pid, stop, stopped }
    }

    /// SIGTERM the sidecar and wait up to 5 s, then SIGKILL. Returns once the
    /// supervising task has reaped it.
    pub async fn stop(&self) {
        self.stop.notify_one();
        let _ = tokio::time::timeout(Duration::from_secs(6), self.stopped.notified()).await;
    }

    pub fn pid(&self) -> Option<u32> {
        match self.pid.load(Ordering::Relaxed) {
            0 => None,
            p => Some(p),
        }
    }
}

#[cfg(all(test, unix))]
mod sibling_tests {
    use super::sibling_of;

    #[test]
    fn sibling_resolves_through_a_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("bin");
        std::fs::create_dir(&real).unwrap();
        std::fs::write(real.join("aih"), b"").unwrap();
        std::fs::write(real.join("aih-tty"), b"").unwrap();
        let link = dir.path().join("aih");
        std::os::unix::fs::symlink(real.join("aih"), &link).unwrap();
        let found = sibling_of(link, "aih-tty").unwrap();
        assert_eq!(found, std::fs::canonicalize(real.join("aih-tty")).unwrap());
        assert!(sibling_of(real.join("aih"), "aih-nope").is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argv_passes_sockets_and_filters() {
        let a = argv(
            "/r/aih.sock",
            "claude",
            &["ttys004".into(), "ttys005".into()],
        );
        assert_eq!(
            a,
            vec![
                "serve",
                "--socket",
                "/r/aih-tty.sock",
                "--herd",
                "/r/aih.sock",
                "--name",
                "claude",
                "--tty",
                "ttys004,ttys005",
            ]
        );
    }

    #[test]
    fn argv_omits_empty_filters() {
        let a = argv("/r/aih.sock", "", &[]);
        assert_eq!(
            a,
            vec![
                "serve",
                "--socket",
                "/r/aih-tty.sock",
                "--herd",
                "/r/aih.sock"
            ]
        );
    }
}
