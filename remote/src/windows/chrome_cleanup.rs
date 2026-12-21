//! Bounded cleanup of an already-validated, stopped owned Chromium clone.
use std::path::Path;
use std::time::Duration;

/// The owned browser's main process has exited, but Chromium children may
/// still be releasing files. Retry only Windows sharing/lock violations on
/// this already-validated clone. Source-profile failures are never retried here.
pub(super) fn remove_stopped_snapshot(path: &Path, timeout: Duration) -> std::io::Result<()> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match std::fs::remove_dir_all(path) {
            Ok(()) => return Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error)
                if matches!(error.raw_os_error(), Some(32 | 33))
                    && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(
                    Duration::from_millis(50)
                        .min(deadline.saturating_duration_since(std::time::Instant::now())),
                );
            }
            Err(error) => return Err(error),
        }
    }
}

#[cfg(test)]
mod snapshot_cleanup_tests {
    use super::*;
    use std::os::windows::fs::OpenOptionsExt;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn locked_clone() -> (PathBuf, std::fs::File) {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "aih-owned-clone-lock-{}-{stamp}",
            std::process::id()
        ));
        std::fs::create_dir(&path).unwrap();
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .share_mode(3) // FILE_SHARE_READ | FILE_SHARE_WRITE, deliberately not DELETE
            .open(path.join("fixture.lock"))
            .unwrap();
        (path, file)
    }

    #[test]
    fn released_windows_file_lock_allows_owned_clone_cleanup() {
        let (path, lock) = locked_clone();
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            drop(lock);
        });
        let removed = remove_stopped_snapshot(&path, Duration::from_secs(2));
        release.join().unwrap();
        removed.unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn held_windows_file_lock_returns_bounded_failure() {
        let (path, lock) = locked_clone();
        let start = std::time::Instant::now();
        let result = remove_stopped_snapshot(&path, Duration::from_millis(120));
        let elapsed = start.elapsed();
        drop(lock);
        std::fs::remove_dir_all(&path).unwrap();
        assert!(matches!(result.unwrap_err().raw_os_error(), Some(32 | 33)));
        assert!(elapsed >= Duration::from_millis(120));
        assert!(elapsed < Duration::from_secs(2));
    }
}
