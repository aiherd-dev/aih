//! What machine this herd is, past its hostname: the login it runs as and a
//! neofetch-sized card of the box, so a phone with three saved herds can tell
//! which one it just connected to. Read from native APIs and system files;
//! every field is allowed to be missing (a sandboxed `hw.model` answers EPERM,
//! a Linux container may have no `/etc/os-release`).

use serde::Serialize;
use typeshare::typeshare;

#[cfg(windows)]
mod windows;

/// This machine's name. `.local` is stripped: mDNS calls it `mbp.local` and
/// everything else calls it `mbp`, and they are one machine.
#[cfg(unix)]
pub fn local_host() -> String {
    let mut buf = [0 as libc::c_char; 256];
    if unsafe { libc::gethostname(buf.as_mut_ptr(), buf.len()) } != 0 {
        return "unnamed".into();
    }
    let s = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) }
        .to_string_lossy()
        .to_string();
    s.trim_end_matches(".local").to_string()
}

#[cfg(windows)]
pub fn local_host() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Windows".into())
}

#[derive(Serialize, Clone, Debug)]
#[typeshare]
pub struct SystemJson {
    /// The login the herd runs as, and the human behind it (GECOS) when the
    /// account carries one. `user@host` is the identity a person recognises.
    pub user: Option<String>,
    pub user_name: Option<String>,
    /// "macOS 26.4.1", the distro's PRETTY_NAME, or Windows edition and release.
    pub os: Option<String>,
    /// "Darwin 25.4.0" or "Windows NT 10.0.20348.4297" — kernel and release.
    pub kernel: Option<String>,
    pub arch: Option<String>,
    /// "Mac16,10" / the DMI product name. Absent when the sysctl is denied.
    pub model: Option<String>,
    /// "14 × Apple M4".
    pub cpu: Option<String>,
    /// "24 GB".
    pub memory: Option<String>,
}

/// Whether macOS Screen Sharing is on — the Settings toggle's own state, read
/// from `launchctl print-disabled system` (`com.apple.screensharing => enabled`)
/// rather than by probing 5900, which a launch-on-demand socket or a
/// third-party VNC server would answer regardless. `None` off macOS, which has
/// no such thing to advertise, and on a launchctl that cannot be read.
#[cfg(target_os = "macos")]
pub fn vnc_enabled() -> Option<bool> {
    let out = std::process::Command::new("/bin/launchctl")
        .args(["print-disabled", "system"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text
        .lines()
        .filter(|l| l.contains("\"com.apple.screensharing\""))
    {
        return Some(line.contains("=> enabled"));
    }
    Some(false)
}

#[cfg(not(target_os = "macos"))]
pub fn vnc_enabled() -> Option<bool> {
    None
}

#[cfg(windows)]
pub fn system() -> SystemJson {
    windows::system()
}

#[cfg(unix)]
pub fn system() -> SystemJson {
    let (user, user_name) = passwd();
    let (kernel, arch) = uname();
    // uname(2) answers the *process's* arch, so an x86_64 build on Apple
    // Silicon calls an M4 Pro "x86_64" and the card lies about the box.
    let arch = match (arch, rosetta()) {
        (Some(a), true) => Some(format!("{a} (Rosetta on arm64)")),
        (a, _) => a,
    };
    SystemJson {
        user,
        user_name,
        os: os(),
        kernel,
        arch,
        model: model(),
        cpu: cpu(),
        memory: memory()
            .map(|bytes| format!("{} GB", (bytes as f64 / (1u64 << 30) as f64).round() as u64)),
    }
}

/// The account `aih serve` runs as — which is the one its Screen Sharing
/// login wants, so every arming form can fill it in rather than asking a
/// person to retype what the herd already knows.
pub fn account() -> Option<String> {
    passwd().0
}

#[cfg(unix)]
fn passwd() -> (Option<String>, Option<String>) {
    let pw = unsafe { libc::getpwuid(libc::geteuid()) };
    if pw.is_null() {
        return (std::env::var("USER").ok(), None);
    }
    let s = |p: *const libc::c_char| -> Option<String> {
        if p.is_null() {
            return None;
        }
        let v = unsafe { std::ffi::CStr::from_ptr(p) }.to_string_lossy();
        // Linux packs GECOS as "Full Name,room,work,home"; macOS puts the
        // name alone there.
        let v = v.split(',').next().unwrap_or("").trim().to_string();
        (!v.is_empty()).then_some(v)
    };
    unsafe { (s((*pw).pw_name), s((*pw).pw_gecos)) }
}

#[cfg(unix)]
fn uname() -> (Option<String>, Option<String>) {
    let mut u: libc::utsname = unsafe { std::mem::zeroed() };
    if unsafe { libc::uname(&mut u) } != 0 {
        return (None, None);
    }
    let s = |f: &[libc::c_char]| {
        unsafe { std::ffi::CStr::from_ptr(f.as_ptr()) }
            .to_string_lossy()
            .to_string()
    };
    (
        Some(format!("{} {}", s(&u.sysname), s(&u.release))),
        Some(s(&u.machine)),
    )
}

#[cfg(target_os = "macos")]
fn os() -> Option<String> {
    sysctl_string("kern.osproductversion").map(|v| format!("macOS {}", v))
}

#[cfg(target_os = "linux")]
fn os() -> Option<String> {
    let text = std::fs::read_to_string("/etc/os-release").ok()?;
    text.lines()
        .find_map(|l| l.strip_prefix("PRETTY_NAME="))
        .map(|v| v.trim_matches('"').to_string())
}

#[cfg(target_os = "macos")]
fn model() -> Option<String> {
    sysctl_string("hw.model")
}

#[cfg(target_os = "linux")]
fn model() -> Option<String> {
    let v = std::fs::read_to_string("/sys/devices/virtual/dmi/id/product_name").ok()?;
    let v = v.trim().to_string();
    (!v.is_empty()).then_some(v)
}

#[cfg(unix)]
fn cpu() -> Option<String> {
    let n = std::thread::available_parallelism()
        .map(|n| n.get() as i64)
        .unwrap_or(0);
    let n = (n > 0).then_some(n as u64);
    match (n, cpu_brand()) {
        (Some(n), Some(b)) => Some(format!("{} × {}", n, b)),
        (Some(n), None) => Some(format!("{} cores", n)),
        (None, b) => b,
    }
}

#[cfg(target_os = "macos")]
fn cpu_brand() -> Option<String> {
    sysctl_string("machdep.cpu.brand_string")
}

#[cfg(target_os = "linux")]
fn cpu_brand() -> Option<String> {
    let text = std::fs::read_to_string("/proc/cpuinfo").ok()?;
    text.lines()
        .find_map(|l| l.split_once(':').filter(|(k, _)| k.trim() == "model name"))
        .map(|(_, v)| v.trim().to_string())
}

#[cfg(target_os = "macos")]
fn memory() -> Option<u64> {
    let mut v = 0u64;
    let mut len = std::mem::size_of::<u64>();
    let ok = unsafe {
        libc::sysctlbyname(
            c"hw.memsize".as_ptr(),
            &mut v as *mut u64 as *mut libc::c_void,
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    (ok == 0).then_some(v)
}

#[cfg(target_os = "linux")]
fn memory() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/meminfo").ok()?;
    let kb: u64 = text
        .lines()
        .find_map(|l| l.strip_prefix("MemTotal:"))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()?;
    Some(kb * 1024)
}

/// Whether this process is an x86_64 binary translated by Rosetta 2 — the one
/// fact `uname` cannot tell us, and the reason a native-arm64 feature can find
/// itself switched off on qualifying hardware. Missing sysctl (Intel Mac, older
/// macOS) is a "no".
#[cfg(target_os = "macos")]
pub fn rosetta() -> bool {
    let mut v: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>();
    let ok = unsafe {
        libc::sysctlbyname(
            c"sysctl.proc_translated".as_ptr(),
            &mut v as *mut libc::c_int as *mut libc::c_void,
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    ok == 0 && v == 1
}

#[cfg(not(target_os = "macos"))]
pub fn rosetta() -> bool {
    false
}

/// A string sysctl, in the two calls it takes: one for the length, one for the
/// bytes. EPERM is a real answer here — a sandboxed process is refused
/// `hw.model` — so every failure is None rather than a panic.
#[cfg(target_os = "macos")]
fn sysctl_string(name: &str) -> Option<String> {
    let name = std::ffi::CString::new(name).ok()?;
    let mut len = 0usize;
    let get = |buf: *mut libc::c_void, len: &mut usize| unsafe {
        libc::sysctlbyname(name.as_ptr(), buf, len, std::ptr::null_mut(), 0)
    };
    if get(std::ptr::null_mut(), &mut len) != 0 || len == 0 {
        return None;
    }
    let mut buf = vec![0u8; len];
    if get(buf.as_mut_ptr() as *mut libc::c_void, &mut len) != 0 {
        return None;
    }
    buf.truncate(len);
    let v = String::from_utf8_lossy(&buf)
        .trim_end_matches('\0')
        .trim()
        .to_string();
    (!v.is_empty()).then_some(v)
}

#[cfg(test)]
mod tests {
    #[test]
    fn describes_this_machine() {
        let s = super::system();
        // The three that no sandbox can refuse: uname and the passwd file.
        assert!(s.user.as_deref().is_some_and(|v| !v.is_empty()));
        assert!(s.kernel.as_deref().is_some_and(|v| v.contains(' ')));
        assert!(s.arch.as_deref().is_some_and(|v| !v.is_empty()));
    }
}

/// Why a login with the *right* password is still refused. Remote Management
/// (ARD) takes over 5900 when it is on, and it authorizes per account: an
/// account whose Observe and Control are off authenticates and is then turned
/// away, which reaches the herd as the same "rejected the login" a wrong
/// password does — the wire carries no reason to tell them apart. Only this
/// machine can, so `POST /api/vnc/enable` says it in the error the app shows.
///
/// `None` when there is nothing to add: Remote Management off, or off macOS.
#[cfg(target_os = "macos")]
pub fn screen_auth_note(user: &str) -> Option<String> {
    if !std::path::Path::new("/private/etc/RemoteManagement.launchd").exists() {
        // The other way an account cannot log in: nothing is listening to let
        // it. Remote Management off and the Sharing toggle off is a refused
        // connection, which reads as a network fault rather than a setting.
        return match vnc_enabled() {
            Some(false) => Some(
                "Screen Sharing is off in System Settings \u{25B8} General \u{25B8} Sharing \u{2014} turn it on, then enable again"
                    .into(),
            ),
            _ => None,
        };
    }
    let all_local = plist_number(
        "/Library/Preferences/com.apple.RemoteManagement",
        "ARD_AllLocalUsers",
    )
    .is_some_and(|v| v != 0.0);
    Some(auth_note(user, all_local, naprivs(user)))
}

#[cfg(not(target_os = "macos"))]
pub fn screen_auth_note(_user: &str) -> Option<String> {
    None
}

/// The account's ARD privileges as the local directory records them. Absent
/// means the account was never added to Remote Management's user list.
#[cfg(target_os = "macos")]
fn naprivs(user: &str) -> Option<String> {
    let out = std::process::Command::new("/usr/bin/dscl")
        .args([
            ".",
            "-read",
            &format!("/Users/{user}"),
            "dsAttrTypeNative:naprivs",
        ])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let value = text.split(':').next_back()?.trim().to_string();
    (!value.is_empty() && out.status.success()).then_some(value)
}

#[cfg(target_os = "macos")]
fn plist_number(path: &str, key: &str) -> Option<f64> {
    let out = std::process::Command::new("/usr/bin/defaults")
        .args(["read", path, key])
        .output()
        .ok()?;
    String::from_utf8_lossy(&out.stdout).trim().parse().ok()
}

/// The sentence, given what the machine says. Split out so the three cases
/// can be held to without a Mac with Remote Management on to read.
#[allow(dead_code)]
fn auth_note(user: &str, all_local: bool, privs: Option<String>) -> String {
    let where_ = "System Settings \u{25B8} General \u{25B8} Sharing \u{25B8} \
                  Remote Management \u{25B8} Options";
    match (all_local, privs) {
        (_, Some(p)) => format!(
            "Remote Management is on and {user} has privileges {p} there \u{2014} if the \
             password is right, Observe and Control are what to check in {where_}"
        ),
        (true, None) => format!(
            "Remote Management is on for all local users \u{2014} if the password is right, \
             Observe and Control are not among the privileges they are given in {where_}"
        ),
        (false, None) => format!(
            "Remote Management is on and {user} is not one of its users \u{2014} add the \
             account in {where_} and tick Observe and Control; until then it is refused \
             however right the password is"
        ),
    }
}

#[cfg(test)]
mod auth_note_tests {
    use super::auth_note;

    /// Each of the three, named by what the reader has to go and do.
    #[test]
    fn it_names_the_account_and_the_pane() {
        let missing = auth_note("ariel_h", false, None);
        assert!(
            missing.contains("ariel_h is not one of its users"),
            "{missing}"
        );
        assert!(missing.contains("Observe and Control"), "{missing}");

        let all = auth_note("ariel_h", true, None);
        assert!(all.contains("all local users"), "{all}");

        let some = auth_note("ariel_h", false, Some("-1073741569".into()));
        assert!(some.contains("-1073741569"), "{some}");
    }
}

#[cfg(windows)]
fn passwd() -> (Option<String>, Option<String>) {
    (windows::account(), None)
}
