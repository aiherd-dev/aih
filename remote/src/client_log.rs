//! Private per-process relay diagnostics. Never write tracing output to a protocol stream.
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

fn create_log(dir: &Path, prefix: &str) -> std::io::Result<(PathBuf, File)> {
    let pid = std::process::id();
    let mut path = dir.join(format!("{prefix}-{pid}.log"));
    loop {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&path) {
            Ok(file) => return Ok((path, file)),
            // Preserve an earlier process's log when a PID is reused. Exclusive
            // creation also avoids following a pre-existing symlink in /tmp.
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                path = dir.join(format!(
                    "{prefix}-{pid}-{}.log",
                    aih_ohttp::hex(&aih_ohttp::rand_bytes::<8>())
                ));
            }
            Err(e) => return Err(e),
        }
    }
}

pub fn init(mode: &str) {
    let result = (|| -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let ssh = matches!(mode, "connect" | "listen" | "wrapper");
        let prefix = if ssh { "aih-ssh" } else { "aih-relay" };
        let (path, file) = create_log(&std::env::temp_dir(), prefix)?;
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_thread_ids(true)
            // Exclude SSH/HTTP library packet dumps and command-line arguments:
            // diagnostics need routing and counters, not terminal data or keys.
            .with_env_filter("off,aih=error,aih::client_log=info,aih::ssh_client=debug,aih::relay_client=debug,aih::relay_recovery=debug,aih::relay_seed=info")
            .with_writer(Mutex::new(file))
            .try_init()?;
        tracing::info!(pid = std::process::id(), ppid = parent_pid(),
            version = env!("GIT_VERSION"), mode, log = %path.display(),
            "{}", if ssh { "SSH process started" } else { "Relay client process started" });
        Ok(())
    })();
    if let Err(e) = result {
        eprintln!("aih: could not initialize temporary log: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn logs_are_private_and_pid_reuse_preserves_the_previous_file() {
        let dir = std::env::temp_dir().join(format!(
            "aih-log-test-{}",
            aih_ohttp::hex(&aih_ohttp::rand_bytes::<8>())
        ));
        std::fs::create_dir(&dir).unwrap();
        for prefix in ["aih-ssh", "aih-relay"] {
            let (first, mut file) = create_log(&dir, prefix).unwrap();
            file.write_all(b"previous session").unwrap();
            let (second, _) = create_log(&dir, prefix).unwrap();
            assert_ne!(first, second);
            assert_eq!(std::fs::read(&first).unwrap(), b"previous session");
            assert!(second
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with(&format!("{prefix}-{}-", std::process::id())));
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);
            }
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}

fn parent_pid() -> u32 {
    #[cfg(unix)]
    {
        unsafe { libc::getppid() as u32 }
    }
    #[cfg(windows)]
    {
        0
    }
}
