//! Linux launches a second browser under the gateway account. Only its private
//! data directory carries a debugging port. A retained Child owns its lifetime.
use std::ffi::OsString;
use std::fs;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::Duration;

static BROWSER: Mutex<Option<Child>> = Mutex::new(None);
const PROFILE_MARKER: &str = ".aih-source-profile";
const PROCESS_MARKER: &str = ".aih-browser";

fn process_identity(pid: i32) -> std::io::Result<String> {
    // Field 22 is the kernel start time in clock ticks since boot. The comm
    // field is parenthesized and may contain spaces or closing parentheses.
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    let start = stat
        .rsplit_once(')')
        .and_then(|(_, fields)| fields.split_whitespace().nth(19))
        .ok_or_else(|| std::io::Error::other("missing Chrome process start time"))?;
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    Ok(format!("{} {pid} {start}", boot.trim()))
}

pub(super) fn profile_dir() -> PathBuf {
    if let Some(path) = std::env::var_os("CHROME_USER_DATA_DIR")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
    {
        return path;
    }
    let base = ["CHROME_CONFIG_HOME", "XDG_CONFIG_HOME"]
        .into_iter()
        .filter_map(std::env::var_os)
        .map(PathBuf::from)
        .find(|p| p.is_absolute())
        .unwrap_or_else(|| {
            aih_platform::home()
                .expect("home directory")
                .join(".config")
        });
    let chrome = base.join("google-chrome");
    let chromium = base.join("chromium");
    if !chrome.join("Local State").is_file() && chromium.join("Local State").is_file() {
        chromium
    } else {
        chrome
    }
}

fn executable(source: &Path) -> Result<PathBuf, String> {
    if let Some(raw) = std::env::var_os("AIH_CHROME_EXECUTABLE") {
        let path = PathBuf::from(raw);
        return (path.is_absolute() && path.is_file())
            .then_some(path)
            .ok_or_else(|| {
                "AIH_CHROME_EXECUTABLE must name an absolute browser executable".into()
            });
    }
    let names: &[&str] = if source.ends_with("chromium") {
        &["chromium", "chromium-browser"]
    } else {
        &["google-chrome", "google-chrome-stable"]
    };
    let path = std::env::var_os("PATH").unwrap_or_default();
    names
        .iter()
        .flat_map(|name| {
            std::env::split_paths(&path)
                .filter(|p| p.is_absolute())
                .map(move |dir| dir.join(name))
        })
        .find(|path| path.is_file())
        .ok_or_else(|| {
            "Install the browser for this profile, or set AIH_CHROME_EXECUTABLE on the herd".into()
        })
}

pub(super) fn unavailable_reason() -> Option<String> {
    let source = super::profile_dir();
    if !source.join("Local State").is_file() {
        return Some(
            "No Chrome profile found. Open Chrome in the herd account, then refresh tabs.".into(),
        );
    }
    executable(&source).err()
}

pub(super) fn stop_snapshot() -> Result<(), String> {
    let mut owned = BROWSER.lock().unwrap();
    if let Some(child) = owned.as_mut() {
        if child.try_wait().map_err(|e| e.to_string())?.is_none() {
            // An unreaped child cannot have its PID recycled.
            unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
            for _ in 0..100 {
                if child.try_wait().map_err(|e| e.to_string())?.is_some() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            if child.try_wait().map_err(|e| e.to_string())?.is_none() {
                return Err("The previously shared browser is still closing. Try again.".into());
            }
        }
        *owned = None;
    }
    if let Some(pid) = super::snapshot_pid() {
        stop_restored(pid)?;
    }
    Ok(())
}

/// A clone can outlive a restarted gateway, including on a displayless host.
/// Pin the process before inspecting it so PID reuse cannot race the signal.
fn stop_restored(pid: i32) -> Result<(), String> {
    let refused = "Cannot verify the previous Chrome clone. Close it before switching profiles.";
    let snapshot = super::snapshot_dir();
    aih_platform::validate_private_dir(&snapshot).map_err(|e| e.to_string())?;
    if !snapshot.join(PROFILE_MARKER).is_file() {
        return Err(refused.into());
    }
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0u32) };
    if raw < 0 {
        let error = std::io::Error::last_os_error();
        return if error.raw_os_error() == Some(libc::ESRCH) {
            Ok(())
        } else {
            Err(format!("{refused} ({error})"))
        };
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw as i32) };
    let dir = PathBuf::from(format!("/proc/{pid}"));
    let expected = fs::read_to_string(snapshot.join(PROCESS_MARKER)).map_err(|_| refused)?;
    if process_identity(pid).map_err(|_| refused)? != expected
        || !dir
            .metadata()
            .is_ok_and(|m| m.uid() == unsafe { libc::geteuid() })
        || !fs::read_link(dir.join("exe")).is_ok_and(|p| super::is_chrome(&p.to_string_lossy()))
    {
        return Err(refused.into());
    }
    let rc = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            fd.as_raw_fd(),
            libc::SIGTERM,
            std::ptr::null::<libc::siginfo_t>(),
            0u32,
        )
    };
    if rc < 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let mut poll = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    if unsafe { libc::poll(&mut poll, 1, 10_000) } != 1 {
        return Err("The previous Chrome clone is still closing. Try again.".into());
    }
    Ok(())
}

pub(super) fn make_snapshot(profile: &str, url: Option<&str>) -> Result<(), String> {
    let source = super::profile_dir();
    let browser = executable(&source)?;
    let source = source
        .canonicalize()
        .map_err(|e| format!("Cannot read Chrome profiles: {e}"))?;
    let snapshot = super::snapshot_dir();
    aih_platform::private_dir(&snapshot).map_err(|e| e.to_string())?;
    let snapshot = snapshot.canonicalize().map_err(|e| e.to_string())?;
    if source.starts_with(&snapshot) || snapshot.starts_with(&source) {
        return Err("The Chrome source and snapshot directories must be separate".into());
    }
    if fs::read_dir(&snapshot)
        .map_err(|e| e.to_string())?
        .next()
        .is_some()
        && !snapshot.join(PROFILE_MARKER).is_file()
    {
        return Err("Choose an empty directory for the Chrome snapshot".into());
    }
    let state =
        serde_json::from_slice(&fs::read(source.join("Local State")).map_err(|e| e.to_string())?)
            .map_err(|e| format!("Cannot read Chrome Local State: {e}"))?;
    let date = Command::new("date")
        .arg("+%F")
        .output()
        .map_err(|e| e.to_string())?;
    let state = crate::chromeprofile::snapshot_local_state(
        &state,
        profile,
        String::from_utf8_lossy(&date.stdout).trim(),
    )
    .ok_or("The selected directory is not a Chrome profile")?;
    let staged = crate::chromeprofile::SnapshotStage::new(&snapshot, &source)
        .map_err(|e| format!("Could not prepare Chrome staging directory: {e}"))?;
    crate::chromeprofile::write_snapshot(&source, &staged.path, profile, &state)
        .map_err(|e| format!("Could not copy the selected Chrome profile: {e}"))?;
    fs::write(staged.path.join(PROFILE_MARKER), profile).map_err(|e| e.to_string())?;
    stop_snapshot()?;
    fs::remove_dir_all(&snapshot).map_err(|e| e.to_string())?;
    fs::rename(&staged.path, &snapshot).map_err(|e| e.to_string())?;

    let port = super::free_port()?;
    let mut command = Command::new(browser);
    if std::env::var_os("DISPLAY").is_none() && std::env::var_os("WAYLAND_DISPLAY").is_none() {
        // Chrome's headless mode handles screenshot and touch coordinates at the
        // same device scale. Selecting only Ozone headless halves touches at DPR 2.
        command.arg("--headless");
    }
    let child = command
        .arg(format!("--user-data-dir={}", snapshot.display()))
        .arg(format!("--profile-directory={profile}"))
        .arg(format!("--remote-debugging-port={port}"))
        .arg(crate::chromeprofile::CACHE_SIZE_ARG)
        .args([
            "--remote-debugging-address=127.0.0.1",
            "--no-first-run",
            "--no-default-browser-check",
            "--",
        ])
        .args(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("Could not launch the shared Chrome browser: {e}"))?;
    let pid = child.id() as i32;
    *BROWSER.lock().unwrap() = Some(child);
    let marker = process_identity(pid).and_then(|id| fs::write(snapshot.join(PROCESS_MARKER), id));
    if let Err(e) = marker
        .map_err(|e| e.to_string())
        .and_then(|_| super::write_active_port(&snapshot, port))
    {
        stop_snapshot()?;
        return Err(e);
    }
    Ok(())
}

// procfs lists socket inodes and their UIDs. Resolve the exact loopback
// listener to a process instead of claiming any reachable port is Chrome.
pub(super) fn listener_of(port: u16) -> Option<(i32, String)> {
    let addr = format!("{:08X}:{port:04X}", u32::from_ne_bytes([127, 0, 0, 1]));
    let uid = unsafe { libc::geteuid() };
    let table = fs::read_to_string("/proc/net/tcp").ok()?;
    let inode = table.lines().find_map(|row| {
        let cols: Vec<_> = row.split_whitespace().take(10).collect();
        (cols.len() == 10 && cols[1] == addr && cols[3] == "0A" && cols[7].parse() == Ok(uid))
            .then(|| cols[9])
    })?;
    let socket = OsString::from(format!("socket:[{inode}]"));
    for entry in fs::read_dir("/proc").ok()?.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<i32>() else {
            continue;
        };
        let dir = entry.path();
        if !entry.metadata().is_ok_and(|m| m.uid() == uid) {
            continue;
        }
        let Ok(fds) = fs::read_dir(dir.join("fd")) else {
            continue;
        };
        if fds
            .flatten()
            .any(|fd| fs::read_link(fd.path()).is_ok_and(|p| p.as_os_str() == socket))
        {
            return Some((
                pid,
                fs::read_link(dir.join("exe"))
                    .ok()?
                    .to_string_lossy()
                    .into(),
            ));
        }
    }
    None
}
