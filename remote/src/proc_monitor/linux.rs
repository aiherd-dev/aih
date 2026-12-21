use std::fs;
use std::os::unix::fs::MetadataExt;
use std::sync::OnceLock;

#[derive(Debug, Clone)]
pub struct ProcInfo {
    pub pid: i32,
    pub ppid: i32,
    pub tty: Option<String>,
    pub command: String,
}

#[derive(Debug)]
struct Stat {
    pid: i32,
    comm: String,
    state: char,
    ppid: i32,
    tty: u32,
    cpu_ticks: u64,
    start_ticks: u64,
    rss_pages: u64,
}

fn parse_stat(raw: &str) -> Option<Stat> {
    // comm can contain spaces, parentheses and newlines. Fields after its LAST
    // closing parenthesis are numeric (apart from the one-byte state).
    let open = raw.find('(')?;
    let close = raw.rfind(')')?;
    if close <= open {
        return None;
    }
    let f: Vec<_> = raw.get(close + 1..)?.split_whitespace().collect();
    Some(Stat {
        pid: raw[..open].trim().parse().ok()?,
        comm: raw[open + 1..close].to_owned(),
        state: f.first()?.chars().next()?,
        ppid: f.get(1)?.parse().ok()?,
        tty: f.get(4)?.parse::<i32>().ok()? as u32,
        cpu_ticks: f
            .get(11)?
            .parse::<u64>()
            .ok()?
            .checked_add(f.get(12)?.parse().ok()?)?,
        start_ticks: f.get(19)?.parse().ok()?,
        rss_pages: f.get(21)?.parse::<i64>().ok()?.max(0) as u64,
    })
}

fn stat(pid: i32) -> Option<Stat> {
    if pid <= 0 {
        return None;
    }
    let path = format!("/proc/{pid}");
    if fs::metadata(&path).ok()?.uid() != unsafe { libc::geteuid() } {
        return None;
    }
    let s = parse_stat(&fs::read_to_string(format!("{path}/stat")).ok()?)?;
    (s.pid == pid).then_some(s)
}

pub fn list_all_pids() -> Vec<i32> {
    let Ok(entries) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|e| {
            let pid = e.file_name().to_str()?.parse::<i32>().ok()?;
            (pid > 0 && e.metadata().ok()?.uid() == unsafe { libc::geteuid() }).then_some(pid)
        })
        .collect()
}

pub fn list_child_pids(parent: i32) -> Vec<i32> {
    list_all_pids()
        .into_iter()
        .filter(|&pid| stat(pid).is_some_and(|s| s.ppid == parent))
        .collect()
}

fn tty_from_tdev(dev: u32) -> Option<String> {
    if dev == 0 {
        return None;
    }
    // /proc stat exposes Linux's 32-bit new_encode_dev, NOT macOS major/minor.
    let major = (dev >> 8) & 0xfff;
    let minor = (dev & 0xff) | ((dev >> 12) & 0xfff00);
    match major {
        136..=143 => Some(format!("/dev/pts/{}", (major - 136) * 256 + minor)),
        4 => Some(format!("/dev/tty{minor}")),
        _ => None,
    }
}

pub fn proc_info(pid: i32) -> Option<ProcInfo> {
    let s = stat(pid)?;
    let mut command = fs::read_link(format!("/proc/{pid}/exe"))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or(s.comm);
    let base = command.rsplit('/').next().unwrap_or(&command);
    if matches!(
        base,
        "node" | "bun" | "deno" | "python" | "python3" | "ruby" | "electron"
    ) || base.starts_with("python3.")
    {
        if let Some(target) = proc_interpreter_target(pid) {
            command = target;
        }
    }
    // Do not attach argv/exe from a recycled PID to the old identity.
    if stat(pid)?.start_ticks != s.start_ticks {
        return None;
    }
    Some(ProcInfo {
        pid,
        ppid: s.ppid,
        tty: tty_from_tdev(s.tty).map(|s| crate::pane_id::key(&s)),
        command,
    })
}

fn nul_strings(pid: i32, file: &str) -> Vec<String> {
    let Some(before) = stat(pid) else {
        return Vec::new();
    };
    let Ok(raw) = fs::read(format!("/proc/{pid}/{file}")) else {
        return Vec::new();
    };
    if !stat(pid).is_some_and(|s| s.start_ticks == before.start_ticks) {
        return Vec::new();
    }
    raw.split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect()
}

pub fn proc_argv(pid: i32) -> Vec<String> {
    nul_strings(pid, "cmdline")
}

/// General environment discovery only returns TMUX and the zellij pane number. Codex home discovery has
/// a separate targeted accessor; credentials must not escape these readers.
pub fn proc_environ(pid: i32) -> Vec<String> {
    nul_strings(pid, "environ")
        .into_iter()
        .filter(|s| s.starts_with("TMUX=") || s.starts_with("ZELLIJ_PANE_ID="))
        .collect()
}

/// Select only Codex's state directory; never return unrelated credentials.
pub fn proc_codex_home(pid: i32) -> Option<String> {
    nul_strings(pid, "environ").into_iter().find_map(|v| {
        v.strip_prefix("CODEX_HOME=")
            .filter(|v| !v.is_empty())
            .map(str::to_owned)
    })
}

pub fn proc_interpreter_target(pid: i32) -> Option<String> {
    let argv = proc_argv(pid);
    argv.iter()
        .skip(1)
        .find(|a| !a.starts_with('-'))
        .or(argv.first())
        .cloned()
}

pub fn proc_cwd(pid: i32) -> Option<String> {
    let before = stat(pid)?;
    let cwd = fs::read_link(format!("/proc/{pid}/cwd")).ok()?;
    (stat(pid)?.start_ticks == before.start_ticks).then(|| cwd.to_string_lossy().into_owned())
}

pub fn proc_ancestor(pid: i32) -> Option<(i32, String)> {
    proc_info(pid).map(|p| (p.ppid, p.command))
}

fn units() -> (u64, u64) {
    static UNITS: OnceLock<(u64, u64)> = OnceLock::new();
    *UNITS.get_or_init(|| unsafe {
        (
            libc::sysconf(libc::_SC_CLK_TCK).max(1) as u64,
            libc::sysconf(libc::_SC_PAGESIZE).max(1) as u64,
        )
    })
}

pub fn proc_task_usage(pid: i32) -> Option<(u64, u64)> {
    let s = stat(pid)?;
    let (hz, page) = units();
    Some((
        s.rss_pages.saturating_mul(page),
        ((s.cpu_ticks as u128 * 1_000_000_000) / hz as u128).min(u64::MAX as u128) as u64,
    ))
}

/// Kernel start ticks are the identity; epoch milliseconds are only for display.
pub fn proc_identity(pid: i32) -> Option<u64> {
    stat(pid).map(|s| s.start_ticks)
}

pub fn proc_start_ms(pid: i32) -> Option<i64> {
    static BOOT: OnceLock<u64> = OnceLock::new();
    let boot = match BOOT.get() {
        Some(&b) => b,
        None => {
            let raw = fs::read_to_string("/proc/stat").ok()?;
            let b = raw
                .lines()
                .find_map(|l| l.strip_prefix("btime "))?
                .parse::<u64>()
                .ok()?;
            *BOOT.get_or_init(|| b)
        }
    };
    Some((boot * 1000 + stat(pid)?.start_ticks * 1000 / units().0) as i64)
}

pub fn is_pid_suspended(pid: i32) -> bool {
    stat(pid).is_some_and(|s| matches!(s.state, 'T' | 't'))
}

pub fn procs_on_tty(tty: &str) -> Vec<ProcInfo> {
    let want = crate::pane_id::key(tty);
    let mut procs: Vec<_> = list_all_pids()
        .into_iter()
        .filter_map(proc_info)
        .filter(|p| p.tty.as_deref() == Some(&want))
        .collect();
    procs.sort_by_key(|p| p.pid);
    procs
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_parentheses_signed_device_and_units() {
        let s = parse_stat(
            "12 (a ) strange (name)) T 7 0 0 -1 0 0 0 0 0 0 15 25 0 0 0 0 0 0 12345 0 8",
        )
        .unwrap();
        assert_eq!((s.pid, s.ppid, s.state), (12, 7, 'T'));
        assert_eq!(s.comm, "a ) strange (name)");
        assert_eq!(
            (s.tty, s.cpu_ticks, s.start_ticks, s.rss_pages),
            (u32::MAX, 40, 12345, 8)
        );
        for raw in ["", "12 (x)", "12 )(", "12 (x) R 3"] {
            assert!(parse_stat(raw).is_none());
        }
        assert_eq!(tty_from_tdev(0), None);
        assert_eq!(tty_from_tdev((136 << 8) | 9), Some("/dev/pts/9".into()));
        assert_eq!(tty_from_tdev(137 << 8), Some("/dev/pts/256".into()));
        assert_eq!(
            tty_from_tdev((136 << 8) | (1 << 20)),
            Some("/dev/pts/256".into())
        );
    }
    #[test]
    fn discovers_child_and_handles_exit() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id() as i32;
        assert_eq!(proc_info(pid).unwrap().ppid, std::process::id() as i32);
        assert!(list_child_pids(std::process::id() as i32).contains(&pid));
        assert!(proc_cwd(pid).is_some());
        assert!(proc_task_usage(pid).is_some());
        assert!(proc_start_ms(pid).unwrap() > 0);
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(proc_info(pid).is_none());
        assert!(proc_argv(pid).is_empty());
        assert!(proc_info(-1).is_none());
    }
}
