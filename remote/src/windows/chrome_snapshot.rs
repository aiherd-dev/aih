//! Windows-specific profile cloning. CDP, frame streaming and input remain in
//! the shared chromerelay module. Only an interactive same-user gateway launches
//! a browser; the LocalService gateway cannot borrow a desktop user's profile.
use std::path::{Component, Path, PathBuf, Prefix};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::Duration;

#[path = "chrome_cleanup.rs"]
mod cleanup;
use cleanup::remove_stopped_snapshot;

static OWNED_BROWSER: Mutex<Option<Child>> = Mutex::new(None);

/// Fixture overrides fail closed and are confined to the explicitly isolated
/// scratch configuration directory. They can never select an ordinary profile.
pub(super) fn scratch_profile_dir() -> Result<Option<PathBuf>, String> {
    let Some(raw) = std::env::var_os("AIHERD_CHROME_TEST_PROFILE_ROOT") else {
        return Ok(None);
    };
    if std::env::var("AIHERD_HERD_TYPE").as_deref() != Ok("scratch") {
        return Err("Chrome test profiles require AIHERD_HERD_TYPE=scratch".into());
    }
    fn local(path: &Path) -> bool {
        path.is_absolute()
            && matches!(path.components().next(), Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_)))
            && !path.components().any(|c| matches!(c, Component::ParentDir))
            && !path.to_string_lossy().chars().skip(2).any(|c| c == ':')
    }
    let config = std::env::var_os("AIHERD_PROXY_CONFIG")
        .map(PathBuf::from)
        .ok_or("Chrome test profiles require an isolated proxy configuration")?;
    let source = PathBuf::from(raw);
    let snapshot = std::env::var_os("AIH_CHROME_SNAPSHOT_DIR")
        .map(PathBuf::from)
        .ok_or("Chrome test profiles require an isolated snapshot directory")?;
    if !local(&config) || !local(&source) || !local(&snapshot) {
        return Err(
            "Chrome fixture paths must be absolute local drive paths without traversal or streams"
                .into(),
        );
    }
    let parent = config
        .parent()
        .ok_or("Chrome fixture configuration has no parent")?;
    // Validate before canonicalizing so junctions cannot disappear from the check.
    aih_platform::validate_private_dir(parent).map_err(|e| format!("Chrome fixture root: {e}"))?;
    let root = std::fs::canonicalize(parent).map_err(|e| e.to_string())?;
    for path in [&source, &snapshot] {
        if !path.starts_with(parent) || path == parent {
            return Err(
                "Chrome fixture directories must be inside the isolated configuration directory"
                    .into(),
            );
        }
        aih_platform::private_dir(path).map_err(|e| format!("Chrome fixture directory: {e}"))?;
        let canonical = std::fs::canonicalize(path).map_err(|e| e.to_string())?;
        if !canonical.starts_with(&root) || canonical == root {
            return Err(
                "Chrome fixture directory escaped the isolated configuration directory".into(),
            );
        }
    }
    if source.starts_with(&snapshot) || snapshot.starts_with(&source) {
        return Err("Chrome fixture source and snapshot must be separate".into());
    }
    Ok(Some(source))
}

pub(super) fn profile_dir() -> PathBuf {
    let local = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            aih_platform::home()
                .expect("user profile")
                .join("AppData/Local")
        });
    let chrome = local.join("Google/Chrome/User Data");
    let edge = local.join("Microsoft/Edge/User Data");
    if chrome.join("Local State").is_file() || !edge.join("Local State").is_file() {
        chrome
    } else {
        edge
    }
}

fn executable() -> Result<PathBuf, String> {
    if let Some(path) = std::env::var_os("AIH_CHROME_EXECUTABLE") {
        let path = PathBuf::from(path);
        return (path.is_absolute() && path.is_file())
            .then_some(path)
            .ok_or_else(|| {
                "AIH_CHROME_EXECUTABLE must name an absolute browser executable".into()
            });
    }
    let source = super::profile_dir().to_string_lossy().to_ascii_lowercase();
    let edge_first = source.contains("microsoft\\edge") || source.contains("microsoft/edge");
    let browsers = if edge_first {
        [
            "Microsoft/Edge/Application/msedge.exe",
            "Google/Chrome/Application/chrome.exe",
        ]
    } else {
        [
            "Google/Chrome/Application/chrome.exe",
            "Microsoft/Edge/Application/msedge.exe",
        ]
    };
    for relative in browsers {
        for root in ["LOCALAPPDATA", "ProgramFiles", "ProgramFiles(x86)"] {
            if let Some(path) = std::env::var_os(root)
                .map(PathBuf::from)
                .map(|p| p.join(relative))
                .filter(|p| p.is_absolute() && p.is_file())
            {
                return Ok(path);
            }
        }
    }
    Err("Install Google Chrome or Microsoft Edge in this Windows account to share a profile".into())
}

fn interactive_account() -> Result<(), String> {
    let sid = aih_platform::user_sid().map_err(|e| e.to_string())?;
    let mut session = 0;
    let found = unsafe {
        windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId(
            std::process::id(),
            &mut session,
        )
    };
    if found == 0 || session == 0 || ["S-1-5-18", "S-1-5-19", "S-1-5-20"].contains(&sid.as_str()) {
        return Err("Chrome profiles belong to the signed-in desktop account. Connect to a foreground herd running in that account's Windows desktop to share Chrome or Edge; the background service cannot open its browser".into());
    }
    Ok(())
}

pub(super) fn unavailable_reason() -> Option<String> {
    scratch_profile_dir().err().or_else(|| interactive_account().err()).or_else(|| executable().err()).or_else(|| {
        (!super::profile_dir().join("Local State").is_file())
            .then(|| "No Chrome or Edge profile exists in this account yet. Open the browser once, then refresh the profiles".into())
    })
}

pub(super) fn stop_snapshot() -> Result<(), String> {
    let mut owned = OWNED_BROWSER
        .lock()
        .map_err(|_| "browser process lock failed")?;
    if let Some(mut child) = owned.take() {
        if child.try_wait().map_err(|e| e.to_string())?.is_none() {
            child.kill().map_err(|e| e.to_string())?;
            child.wait().map_err(|e| e.to_string())?;
        }
        return Ok(());
    }
    // A restarted gateway may reuse an existing clone, but has no retained
    // process handle proving it owns that browser. Never kill a PID from disk.
    if let Some((port, _)) = super::active_port() {
        if std::net::TcpStream::connect_timeout(
            &([127, 0, 0, 1], port).into(),
            Duration::from_millis(200),
        )
        .is_ok()
        {
            return Err("Close the previously shared browser window before changing profiles after a herd restart".into());
        }
    }
    Ok(())
}

pub(super) fn make_snapshot(profile: &str, url: Option<&str>) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    if let Some(reason) = unavailable_reason() {
        return Err(reason);
    }
    if !crate::chromeprofile::valid_profile_name(profile) {
        return Err("Invalid browser profile directory".into());
    }
    let source = std::fs::canonicalize(super::profile_dir()).map_err(|e| e.to_string())?;
    let snapshot_path = super::snapshot_dir();
    aih_platform::private_dir(&snapshot_path).map_err(|e| e.to_string())?;
    let snapshot = std::fs::canonicalize(&snapshot_path).map_err(|e| e.to_string())?;
    if snapshot.starts_with(&source) || source.starts_with(&snapshot) {
        return Err("Browser source and snapshot directories must be separate".into());
    }
    // Keep Chromium command-line paths in ordinary drive form; canonicalize
    // only for the overlap check above.
    let snapshot = snapshot_path;
    let state: serde_json::Value = serde_json::from_slice(
        &std::fs::read(source.join("Local State")).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let mut now = unsafe { std::mem::zeroed::<windows_sys::Win32::Foundation::SYSTEMTIME>() };
    unsafe { windows_sys::Win32::System::SystemInformation::GetLocalTime(&mut now) };
    let date = format!("{:04}-{:02}-{:02}", now.wYear, now.wMonth, now.wDay);
    let state = crate::chromeprofile::snapshot_local_state(&state, profile, &date)
        .ok_or("The selected directory is not a browser profile")?;
    let staged = crate::chromeprofile::SnapshotStage::new(&snapshot, &source)
        .map_err(|e| format!("Could not prepare Chrome staging directory: {e}"))?;
    crate::chromeprofile::write_snapshot(&source, &staged.path, profile, &state)
        .map_err(|e| format!("Could not copy this browser profile: {e}"))?;
    stop_snapshot()?;
    remove_stopped_snapshot(&snapshot, Duration::from_secs(5))
        .map_err(|e| format!("Could not release the previously shared browser profile: {e}. Close its remaining browser windows and retry"))?;
    std::fs::rename(&staged.path, &snapshot).map_err(|e| e.to_string())?;
    let port = super::free_port()?;
    let child = Command::new(executable()?)
        .arg(format!("--user-data-dir={}", snapshot.display()))
        .arg(format!("--profile-directory={profile}"))
        .arg(format!("--remote-debugging-port={port}"))
        .arg(crate::chromeprofile::CACHE_SIZE_ARG)
        .args([
            "--remote-debugging-address=127.0.0.1",
            "--no-first-run",
            "--no-default-browser-check",
        ])
        .arg("--")
        .args(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(0x08000000) // no console; Chromium's own GUI stays visible
        .spawn()
        .map_err(|e| format!("Could not start the shared browser: {e}"))?;
    *OWNED_BROWSER
        .lock()
        .map_err(|_| "browser process lock failed")? = Some(child);
    if let Err(error) = super::write_active_port(&snapshot, port) {
        let _ = stop_snapshot();
        return Err(error);
    }
    Ok(())
}

/// Verify the loopback listener's actual process and account, rather than
/// treating any TCP listener as a Chromium process.
pub(super) fn listener_of(port: u16) -> Option<(i32, String)> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use windows_sys::Win32::NetworkManagement::IpHelper::*;
    use windows_sys::Win32::System::Threading::*;
    let mut size = 0;
    unsafe {
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            2,
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        )
    };
    if size == 0 || size > 16 * 1024 * 1024 {
        return None;
    }
    let mut storage = vec![0u64; (size as usize).div_ceil(8)];
    if unsafe {
        GetExtendedTcpTable(
            storage.as_mut_ptr().cast(),
            &mut size,
            0,
            2,
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        )
    } != 0
    {
        return None;
    }
    let table = storage.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>();
    let count = unsafe { (*table).dwNumEntries as usize };
    if 4usize.checked_add(count.checked_mul(std::mem::size_of::<MIB_TCPROW_OWNER_PID>())?)?
        > size as usize
    {
        return None;
    }
    let rows = unsafe {
        std::slice::from_raw_parts(
            std::ptr::addr_of!((*table).table).cast::<MIB_TCPROW_OWNER_PID>(),
            count,
        )
    };
    let row = rows.iter().find(|r| {
        u16::from_be(r.dwLocalPort as u16) == port
            && [0, u32::from_ne_bytes([127, 0, 0, 1])].contains(&r.dwLocalAddr)
    })?;
    let pid = row.dwOwningPid;
    if aih_platform::process_sid(pid).ok()? != aih_platform::user_sid().ok()? {
        return None;
    }
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }
    let handle = unsafe { std::fs::File::from_raw_handle(handle) };
    let mut name = vec![0u16; 32768];
    let mut length = name.len() as u32;
    if unsafe {
        QueryFullProcessImageNameW(handle.as_raw_handle(), 0, name.as_mut_ptr(), &mut length)
    } == 0
    {
        return None;
    }
    Some((
        pid as i32,
        String::from_utf16_lossy(&name[..length as usize]),
    ))
}
