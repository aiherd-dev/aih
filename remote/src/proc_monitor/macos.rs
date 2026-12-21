use crate::error::{AppError, Result};
use std::collections::HashSet;
use std::ffi::CString;
use std::mem;
use std::ptr;
use std::time::Duration;

/// Events produced by the process monitor.
#[derive(Debug)]
pub enum ProcEvent {
    /// A watched process forked. Contains child PIDs discovered via proc_listchildpids.
    Fork {
        parent_pid: i32,
        child_pids: Vec<i32>,
    },
    /// A watched process called exec.
    Exec { pid: i32 },
    /// A watched process exited.
    Exit { pid: i32 },
    /// A watched directory had a file created/deleted (used for /dev/ PTY monitoring).
    DirChanged,
}

/// Monitors processes for fork/exec/exit using kqueue EVFILT_PROC,
/// and optionally watches a directory for changes using EVFILT_VNODE.
pub struct ProcMonitor {
    kq: i32,
    watched: HashSet<i32>,
    /// fd kept open for EVFILT_VNODE directory watching
    dir_fd: Option<i32>,
}

impl ProcMonitor {
    pub fn new() -> Result<Self> {
        let kq = unsafe { libc::kqueue() };
        if kq < 0 {
            return Err(AppError::KqueueError(
                std::io::Error::last_os_error().to_string(),
            ));
        }
        Ok(Self {
            kq,
            watched: HashSet::new(),
            dir_fd: None,
        })
    }

    /// Watch a directory for file creation/deletion using EVFILT_VNODE on the same kqueue.
    pub fn watch_dir(&mut self, path: &str) -> Result<()> {
        let c_path = CString::new(path).map_err(|e| AppError::KqueueError(e.to_string()))?;
        let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_RDONLY | libc::O_EVTONLY) };
        if fd < 0 {
            return Err(AppError::KqueueError(format!(
                "open {}: {}",
                path,
                std::io::Error::last_os_error()
            )));
        }

        let change = libc::kevent {
            ident: fd as usize,
            filter: libc::EVFILT_VNODE,
            flags: libc::EV_ADD | libc::EV_ENABLE | libc::EV_CLEAR,
            fflags: libc::NOTE_WRITE,
            data: 0,
            udata: std::ptr::null_mut(),
        };

        let ret = unsafe {
            libc::kevent(
                self.kq,
                &change,
                1,
                std::ptr::null_mut(),
                0,
                std::ptr::null(),
            )
        };

        if ret < 0 {
            unsafe { libc::close(fd) };
            return Err(AppError::KqueueError(format!(
                "kevent EVFILT_VNODE on {}: {}",
                path,
                std::io::Error::last_os_error()
            )));
        }

        self.dir_fd = Some(fd);
        Ok(())
    }

    /// Register a PID for NOTE_FORK | NOTE_EXIT monitoring.
    pub fn watch_pid(&mut self, pid: i32) -> Result<()> {
        self.register(pid, libc::NOTE_FORK | libc::NOTE_EXIT)
    }

    /// Register a child PID for NOTE_EXEC | NOTE_EXIT | NOTE_FORK monitoring.
    pub fn watch_for_exec(&mut self, pid: i32) -> Result<()> {
        self.register(pid, libc::NOTE_EXEC | libc::NOTE_EXIT | libc::NOTE_FORK)
    }

    fn register(&mut self, pid: i32, fflags: u32) -> Result<()> {
        let change = libc::kevent {
            ident: pid as usize,
            filter: libc::EVFILT_PROC,
            flags: libc::EV_ADD | libc::EV_ENABLE,
            fflags,
            data: 0,
            udata: std::ptr::null_mut(),
        };

        let ret = unsafe {
            libc::kevent(
                self.kq,
                &change,
                1,
                std::ptr::null_mut(),
                0,
                std::ptr::null(),
            )
        };

        if ret < 0 {
            let err = std::io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::ESRCH) => return Ok(()),
                Some(libc::EPERM) => {
                    tracing::warn!(pid, "kevent watch: permission denied");
                    return Ok(());
                }
                _ => {
                    // Callers drop this Err (a missed watch is healed by the
                    // rescan), so the log here is the only trace of it.
                    tracing::warn!(pid, %err, "kevent register failed");
                    return Err(AppError::KqueueError(format!(
                        "kevent register PID {}: {}",
                        pid, err
                    )));
                }
            }
        }

        self.watched.insert(pid);
        Ok(())
    }

    /// Seed the monitor by watching all current processes for fork/exit events.
    pub fn seed_all(&mut self) -> Result<()> {
        for pid in list_all_pids() {
            let _ = self.watch_pid(pid);
        }
        Ok(())
    }

    pub fn unwatch(&mut self, pid: i32) {
        self.watched.remove(&pid);
    }

    /// Whether this pid is already registered (so a rescan can skip re-adding it).
    pub fn is_watched(&self, pid: i32) -> bool {
        self.watched.contains(&pid)
    }

    pub fn has_watched(&self) -> bool {
        !self.watched.is_empty()
    }

    pub fn watched_count(&self) -> usize {
        self.watched.len()
    }

    /// Poll for events with a timeout. Returns any events that occurred.
    pub fn poll(&mut self, timeout: Duration) -> Result<Vec<ProcEvent>> {
        let ts = libc::timespec {
            tv_sec: timeout.as_secs() as libc::time_t,
            tv_nsec: timeout.subsec_nanos() as libc::c_long,
        };

        let mut events: [libc::kevent; 16] = unsafe { mem::zeroed() };

        let n = unsafe {
            libc::kevent(
                self.kq,
                std::ptr::null(),
                0,
                events.as_mut_ptr(),
                events.len() as i32,
                &ts,
            )
        };

        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                return Ok(Vec::new());
            }
            return Err(AppError::KqueueError(format!("kevent poll: {}", err)));
        }

        let mut result = Vec::new();
        for ev in events.iter().take(n as usize) {
            let filter = ev.filter;

            if filter == libc::EVFILT_VNODE {
                result.push(ProcEvent::DirChanged);
                continue;
            }

            let pid = ev.ident as i32;

            // A single event can have multiple fflags set
            if ev.fflags & libc::NOTE_FORK != 0 {
                // macOS doesn't return child PID in ev.data — use proc_listchildpids
                let child_pids = list_child_pids(pid);
                result.push(ProcEvent::Fork {
                    parent_pid: pid,
                    child_pids,
                });
            }
            if ev.fflags & libc::NOTE_EXEC != 0 {
                result.push(ProcEvent::Exec { pid });
            }
            if ev.fflags & libc::NOTE_EXIT != 0 {
                result.push(ProcEvent::Exit { pid });
            }
        }

        Ok(result)
    }
}

impl Drop for ProcMonitor {
    fn drop(&mut self) {
        if let Some(fd) = self.dir_fd {
            unsafe { libc::close(fd) };
        }
        unsafe {
            libc::close(self.kq);
        }
    }
}

/// List all PIDs on the system using proc_listallpids.
pub fn list_all_pids() -> Vec<i32> {
    // First call with null to get the count
    let count = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
    if count <= 0 {
        return Vec::new();
    }
    // Allocate with some extra room for new processes
    let capacity = (count as usize) + 64;
    let mut buf: Vec<i32> = vec![0; capacity];
    let ret = unsafe {
        libc::proc_listallpids(
            buf.as_mut_ptr() as *mut libc::c_void,
            (capacity * mem::size_of::<i32>()) as libc::c_int,
        )
    };
    if ret <= 0 {
        return Vec::new();
    }
    buf.truncate(ret as usize);
    buf
}

/// List child PIDs of a process using proc_listchildpids.
pub fn list_child_pids(ppid: i32) -> Vec<i32> {
    let mut buf: [i32; 256] = [0; 256];
    let ret = unsafe {
        libc::proc_listchildpids(
            ppid,
            buf.as_mut_ptr() as *mut libc::c_void,
            (buf.len() * mem::size_of::<i32>()) as libc::c_int,
        )
    };
    if ret <= 0 {
        return Vec::new();
    }
    // ret is the count of PIDs returned
    buf[..ret as usize].to_vec()
}

/// A process's identity: pid, parent pid, controlling tty, and executable path.
#[derive(Debug, Clone)]
pub struct ProcInfo {
    pub pid: i32,
    pub ppid: i32,
    /// Controlling tty device path (e.g. `/dev/ttys003`), or None if detached.
    pub tty: Option<String>,
    /// Executable path (from proc_pidpath; falls back to the 16-char pbi_comm).
    pub command: String,
}

/// Full process info via proc_pidinfo + proc_pidpath. None if the pid is gone.
pub fn proc_info(pid: i32) -> Option<ProcInfo> {
    let mut info: libc::proc_bsdinfo = unsafe { mem::zeroed() };
    let ret = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            &mut info as *mut _ as *mut libc::c_void,
            mem::size_of::<libc::proc_bsdinfo>() as libc::c_int,
        )
    };
    if ret <= 0 {
        return None;
    }

    // proc_pidpath is more reliable than pbi_comm's 16-char limit; fall back to it.
    let mut command = get_executable_name(pid).unwrap_or_else(|| unsafe {
        let ptr = info.pbi_comm.as_ptr() as *const libc::c_char;
        std::ffi::CStr::from_ptr(ptr).to_string_lossy().into_owned()
    });

    // Interpreter-hosted CLIs (e.g. `pi` and `gemini` run on `node`) report the
    // interpreter as the exec path — the real identity lives in argv (either
    // argv[0] or the script the interpreter runs). Resolve it so the client is
    // recognized and displayed by name. ponytail: extend the interpreter set.
    if is_interpreter(&command) {
        if let Some(target) = proc_interpreter_target(pid) {
            if !target.is_empty() {
                command = target;
            }
        }
    }

    Some(ProcInfo {
        pid,
        ppid: info.pbi_ppid as i32,
        tty: tty_from_tdev(info.e_tdev),
        command,
    })
}

/// The process's current working directory. None if the pid is gone or the
/// kernel denies the query.
pub fn proc_cwd(pid: i32) -> Option<String> {
    let mut info: libc::proc_vnodepathinfo = unsafe { mem::zeroed() };
    let ret = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDVNODEPATHINFO,
            0,
            &mut info as *mut _ as *mut libc::c_void,
            mem::size_of::<libc::proc_vnodepathinfo>() as libc::c_int,
        )
    };
    if ret <= 0 {
        return None;
    }
    // vip_path is a 1024-byte buffer libc models as [[c_char; 32]; 32].
    let path =
        unsafe { std::ffi::CStr::from_ptr(info.pvi_cdir.vip_path.as_ptr() as *const libc::c_char) };
    let s = path.to_string_lossy().into_owned();
    (!s.is_empty()).then_some(s)
}

/// libc deprecated its mach bindings in favour of the `mach2` crate, which is
/// a dependency for two `u32`s in libSystem — declared here instead.
#[repr(C)]
struct MachTimebase {
    numer: u32,
    denom: u32,
}

extern "C" {
    fn mach_timebase_info(info: *mut MachTimebase) -> libc::c_int;
}

/// Nanoseconds per unit of `proc_taskinfo`'s CPU counters. They are **mach
/// absolute time**, not nanoseconds — on Apple Silicon one unit is 41.67ns, so
/// reading them as ns reports a pegged core as 2.4%.
fn mach_ns_per_tick() -> f64 {
    static RATIO: std::sync::OnceLock<f64> = std::sync::OnceLock::new();
    *RATIO.get_or_init(|| {
        let mut tb = MachTimebase { numer: 0, denom: 0 };
        if unsafe { mach_timebase_info(&mut tb) } != 0 || tb.denom == 0 {
            return 1.0;
        }
        tb.numer as f64 / tb.denom as f64
    })
}

/// Resident memory in bytes and cumulative CPU (user + system) in nanoseconds.
/// None if the pid is gone. `top`'s two columns, from the one syscall that
/// carries them.
pub fn proc_task_usage(pid: i32) -> Option<(u64, u64)> {
    let mut info: libc::proc_taskinfo = unsafe { mem::zeroed() };
    let ret = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTASKINFO,
            0,
            &mut info as *mut _ as *mut libc::c_void,
            mem::size_of::<libc::proc_taskinfo>() as libc::c_int,
        )
    };
    if ret <= 0 {
        return None;
    }
    let ticks = (info.pti_total_user + info.pti_total_system) as f64;
    Some((info.pti_resident_size, (ticks * mach_ns_per_tick()) as u64))
}

/// Process start time, epoch ms. None if the pid is gone.
pub fn proc_start_ms(pid: i32) -> Option<i64> {
    let mut info: libc::proc_bsdinfo = unsafe { mem::zeroed() };
    let ret = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            &mut info as *mut _ as *mut libc::c_void,
            mem::size_of::<libc::proc_bsdinfo>() as libc::c_int,
        )
    };
    if ret <= 0 {
        return None;
    }
    Some(info.pbi_start_tvsec as i64 * 1000 + info.pbi_start_tvusec as i64 / 1000)
}

/// proc_pidinfo flavor for the limited "short" BSD info. Unlike
/// `PROC_PIDTBSDINFO`, the kernel returns this regardless of the target's
/// owner, so it works on root-owned processes (e.g. `/usr/bin/login`).
const PROC_PIDT_SHORTBSDINFO: libc::c_int = 13;

/// `struct proc_bsdshortinfo` from `<sys/proc_info.h>` (stable kernel ABI;
/// not yet in the `libc` crate). Only the leading fields we read are named
/// meaningfully.
#[repr(C)]
#[derive(Clone, Copy)]
struct ProcBsdShortInfo {
    pbsi_pid: u32,
    pbsi_ppid: u32,
    pbsi_pgid: u32,
    pbsi_status: u32,
    pbsi_comm: [libc::c_char; 16], // MAXCOMLEN
    pbsi_flags: u32,
    pbsi_uid: u32,
    pbsi_gid: u32,
    pbsi_ruid: u32,
    pbsi_rgid: u32,
    pbsi_svuid: u32,
    pbsi_svgid: u32,
    pbsi_rfu: u32,
}

/// Parent pid and command for any process — readable even across users (uses
/// the cross-user `PROC_PIDT_SHORTBSDINFO`). The command is the full path when
/// `proc_pidpath` is permitted, else the 16-char short name. Used to walk the
/// ancestry up through root-owned `login` shims to the owning terminal app.
pub fn proc_ancestor(pid: i32) -> Option<(i32, String)> {
    let mut info: ProcBsdShortInfo = unsafe { mem::zeroed() };
    let ret = unsafe {
        libc::proc_pidinfo(
            pid,
            PROC_PIDT_SHORTBSDINFO,
            0,
            &mut info as *mut _ as *mut libc::c_void,
            mem::size_of::<ProcBsdShortInfo>() as libc::c_int,
        )
    };
    if ret <= 0 {
        return None;
    }
    let command = get_executable_name(pid).unwrap_or_else(|| unsafe {
        std::ffi::CStr::from_ptr(info.pbsi_comm.as_ptr())
            .to_string_lossy()
            .into_owned()
    });
    Some((info.pbsi_ppid as i32, command))
}

/// Map a BSD device number (`e_tdev`) to a tty path, or None for no tty.
fn tty_from_tdev(tdev: u32) -> Option<String> {
    if tdev == u32::MAX {
        return None; // NODEV (-1)
    }
    let major = (tdev >> 24) & 0xff;
    let minor = tdev & 0xffffff;
    if major == 16 {
        // macOS PTY slave devices: major 16
        Some(format!("/dev/ttys{:03}", minor))
    } else {
        Some(format!("/dev/tty({}:{})", major, minor))
    }
}

/// All processes whose controlling tty is `tty` (full `/dev/ttys003` or bare
/// `ttys003`), sorted by pid. Pure syscalls — replaces `ps -t`.
pub fn procs_on_tty(tty: &str) -> Vec<ProcInfo> {
    let want = if tty.starts_with("/dev/") {
        tty.to_string()
    } else {
        format!("/dev/{}", tty)
    };
    let mut procs: Vec<ProcInfo> = list_all_pids()
        .into_iter()
        .filter(|&pid| proc_tty(pid).as_deref() == Some(want.as_str()))
        .filter_map(proc_info)
        .filter(|p| p.tty.as_deref() == Some(want.as_str()))
        .collect();
    procs.sort_by_key(|p| p.pid);
    procs
}

fn proc_tty(pid: i32) -> Option<String> {
    let mut info: libc::proc_bsdinfo = unsafe { mem::zeroed() };
    let ret = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            &mut info as *mut _ as *mut libc::c_void,
            mem::size_of::<libc::proc_bsdinfo>() as libc::c_int,
        )
    };
    if ret <= 0 {
        return None;
    }
    tty_from_tdev(info.e_tdev)
}

/// A process's environment as `KEY=VALUE` strings, via the `KERN_PROCARGS2`
/// sysctl. Empty if the process is gone or unreadable. Replaces `ps eww`.
pub fn proc_environ(pid: i32) -> Vec<String> {
    procargs_buf(pid)
        .map(|b| parse_procargs_env(&b))
        .unwrap_or_default()
}

/// Read only a same-user Codex process's state-home setting.
pub fn proc_codex_home(pid: i32) -> Option<String> {
    let mut info: libc::proc_bsdinfo = unsafe { mem::zeroed() };
    let ret = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            &mut info as *mut _ as *mut libc::c_void,
            mem::size_of::<libc::proc_bsdinfo>() as libc::c_int,
        )
    };
    if ret <= 0 || info.pbi_uid != unsafe { libc::geteuid() } {
        return None;
    }
    proc_environ(pid).into_iter().find_map(|v| {
        v.strip_prefix("CODEX_HOME=")
            .filter(|v| !v.is_empty())
            .map(str::to_owned)
    })
}

/// A process's argv, via the same sysctl as [`proc_environ`]. Empty if the
/// process is gone. Unlike the environment, argv is readable even for
/// SIP-protected executables.
pub fn proc_argv(pid: i32) -> Vec<String> {
    procargs_buf(pid)
        .map(|b| parse_procargs_argv(&b))
        .unwrap_or_default()
}

/// The command an interpreter-hosted process is really running, derived from
/// its argv: the first non-flag argument after argv[0] (the script/binary the
/// interpreter was pointed at, e.g. `/opt/homebrew/bin/gemini` in `node --flag
/// /opt/homebrew/bin/gemini`), falling back to argv[0] when there is none (e.g.
/// `pi`, whose launcher rewrites argv[0] to its own name). None if the kernel
/// denies the query or argv is empty.
pub fn proc_interpreter_target(pid: i32) -> Option<String> {
    interpreter_target(&parse_procargs_argv(&procargs_buf(pid)?))
}

/// Pick the meaningful program from an interpreter's argv (see
/// [`proc_interpreter_target`]). Flags (`-…`) after argv[0] are skipped so
/// `node --max-old-space-size=… /path/gemini` resolves to `/path/gemini`.
fn interpreter_target(argv: &[String]) -> Option<String> {
    let first = argv.iter().find(|a| !a.is_empty())?;
    argv[1..]
        .iter()
        .find(|a| !a.is_empty() && !a.starts_with('-'))
        .or(Some(first))
        .cloned()
}

/// Fetch the raw `KERN_PROCARGS2` buffer (argc + exec_path + argv + env). None
/// on failure. The kernel writes it into a `KERN_ARGMAX`-sized buffer.
fn procargs_buf(pid: i32) -> Option<Vec<u8>> {
    let mut argmax: libc::c_int = 0;
    let mut size = mem::size_of::<libc::c_int>();
    let mut mib = [libc::CTL_KERN, libc::KERN_ARGMAX];
    let ret = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            &mut argmax as *mut _ as *mut libc::c_void,
            &mut size,
            ptr::null_mut(),
            0,
        )
    };
    if ret != 0 || argmax <= 0 {
        return None;
    }

    let mut buf: Vec<u8> = vec![0; argmax as usize];
    let mut size = argmax as usize;
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
    let ret = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            buf.as_mut_ptr() as *mut libc::c_void,
            &mut size,
            ptr::null_mut(),
            0,
        )
    };
    if ret != 0 {
        return None;
    }
    buf.truncate(size);
    Some(buf)
}

/// Extract the `argc` argv strings from a `KERN_PROCARGS2` buffer. Layout:
/// `[argc:i32][exec_path\0][\0…padding][argv0\0…argv(argc-1)\0][env…]`.
fn parse_procargs_argv(buf: &[u8]) -> Vec<String> {
    if buf.len() < 4 {
        return Vec::new();
    }
    let argc = i32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]).max(0);
    let mut i = 4usize;
    while i < buf.len() && buf[i] != 0 {
        i += 1; // skip exec_path
    }
    while i < buf.len() && buf[i] == 0 {
        i += 1; // skip null padding
    }
    let mut out = Vec::new();
    while (out.len() as i32) < argc && i < buf.len() {
        let start = i;
        while i < buf.len() && buf[i] != 0 {
            i += 1;
        }
        if let Ok(s) = std::str::from_utf8(&buf[start..i]) {
            out.push(s.to_string());
        }
        i += 1; // skip the null terminator
    }
    out
}

/// Parse the env section out of a `KERN_PROCARGS2` buffer. Layout:
/// `[argc:i32][exec_path\0][\0…padding][argv0\0…argv(argc-1)\0][env0\0 env1\0 …]`.
/// We skip the exec path and `argc` argv strings, then return the trailing
/// `KEY=VALUE` strings (callers prefix-match the keys they want).
fn parse_procargs_env(buf: &[u8]) -> Vec<String> {
    if buf.len() < 4 {
        return Vec::new();
    }
    let argc = i32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let mut i = 4usize;
    // skip the exec_path string and any trailing null padding before argv
    while i < buf.len() && buf[i] != 0 {
        i += 1;
    }
    while i < buf.len() && buf[i] == 0 {
        i += 1;
    }
    // skip argc argv strings (each null-terminated)
    let mut skipped = 0;
    while skipped < argc && i < buf.len() {
        while i < buf.len() && buf[i] != 0 {
            i += 1;
        }
        while i < buf.len() && buf[i] == 0 {
            i += 1;
        }
        skipped += 1;
    }
    // remaining null-terminated strings: env vars (plus kernel "apple" strings,
    // which callers ignore by prefix). Keep only those that look like KEY=VALUE.
    let mut out = Vec::new();
    let mut start = i;
    while i < buf.len() {
        if buf[i] == 0 {
            if i > start {
                if let Ok(s) = std::str::from_utf8(&buf[start..i]) {
                    if s.contains('=') {
                        out.push(s.to_string());
                    }
                }
            }
            start = i + 1;
        }
        i += 1;
    }
    out
}

/// macOS pbi_status value indicating the process is stopped (SIGSTOP / Ctrl+Z).
const SSTOP: u32 = 4;

/// Returns true if the process is currently stopped (SIGSTOP).
pub fn is_pid_suspended(pid: i32) -> bool {
    let mut info: libc::proc_bsdinfo = unsafe { mem::zeroed() };
    let ret = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            &mut info as *mut _ as *mut libc::c_void,
            mem::size_of::<libc::proc_bsdinfo>() as libc::c_int,
        )
    };
    ret > 0 && info.pbi_status == SSTOP
}

/// True if the exec path's basename is a language runtime that hosts other
/// CLIs, so argv[0] carries the real command name (e.g. `node` running `pi`).
fn is_interpreter(command: &str) -> bool {
    let base = command.rsplit('/').next().unwrap_or(command);
    matches!(
        base,
        "node" | "bun" | "deno" | "python" | "python3" | "ruby" | "electron"
    )
}

/// Get the executable path for a process via proc_pidpath.
fn get_executable_name(pid: i32) -> Option<String> {
    let mut buf = [0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    let ret =
        unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr() as *mut libc::c_void, buf.len() as u32) };
    if ret <= 0 {
        return None;
    }
    let path = unsafe {
        std::ffi::CStr::from_ptr(buf.as_ptr() as *const libc::c_char)
            .to_string_lossy()
            .into_owned()
    };
    Some(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a synthetic KERN_PROCARGS2 buffer and confirm the env parser skips
    /// argc/exec_path/argv and returns the trailing KEY=VALUE strings in order.
    #[test]
    fn test_parse_procargs_env() {
        let argc: i32 = 2;
        let mut buf = Vec::new();
        buf.extend_from_slice(&argc.to_ne_bytes());
        buf.extend_from_slice(b"/bin/zsh\0"); // exec_path
        buf.extend_from_slice(b"\0\0"); // alignment padding
        buf.extend_from_slice(b"/bin/zsh\0"); // argv[0]
        buf.extend_from_slice(b"-l\0"); // argv[1]
        buf.extend_from_slice(b"PATH=/usr/bin\0");
        buf.extend_from_slice(b"CMUX_SURFACE_ID=ABC-123\0");
        buf.extend_from_slice(b"HOME=/Users/x\0");

        let env = parse_procargs_env(&buf);
        assert_eq!(
            env,
            vec!["PATH=/usr/bin", "CMUX_SURFACE_ID=ABC-123", "HOME=/Users/x"]
        );
        // The prefix-match callers rely on works against the result.
        let surface = env.iter().find_map(|e| e.strip_prefix("CMUX_SURFACE_ID="));
        assert_eq!(surface, Some("ABC-123"));
    }

    #[test]
    fn test_parse_procargs_env_truncated() {
        assert!(parse_procargs_env(&[]).is_empty());
        assert!(parse_procargs_env(&[1, 2, 3]).is_empty());
    }

    /// Resolving an interpreter-hosted client: `pi` rewrites argv[0] to its own
    /// name, while `gemini` keeps argv[0]=node and puts its path in a later arg
    /// (past an interpreter flag). Both must resolve to the real command.
    #[test]
    fn test_interpreter_target_from_argv() {
        // pi: node exec, argv = ["pi", ""] — its launcher pads a trailing
        // empty arg that must not be mistaken for the target script.
        let pi = build_procargs("/opt/homebrew/Cellar/node/26.5.0/bin/node", &["pi", ""]);
        assert_eq!(
            interpreter_target(&parse_procargs_argv(&pi)).as_deref(),
            Some("pi")
        );

        // gemini: node exec, argv = [node, --max-old-space-size=…, /path/gemini]
        let gem = build_procargs(
            "/opt/homebrew/Cellar/node/26.5.0/bin/node",
            &[
                "/opt/homebrew/opt/node/bin/node",
                "--max-old-space-size=12288",
                "/opt/homebrew/bin/gemini",
            ],
        );
        assert_eq!(
            interpreter_target(&parse_procargs_argv(&gem)).as_deref(),
            Some("/opt/homebrew/bin/gemini")
        );

        assert!(parse_procargs_argv(&[]).is_empty());
        assert!(interpreter_target(&[]).is_none());
        assert!(is_interpreter("/opt/homebrew/Cellar/node/26.5.0/bin/node"));
        assert!(!is_interpreter("/opt/homebrew/bin/pip")); // pip is not a host
    }

    /// The wrapper-script regression: a watched child that execs TWICE (e.g.
    /// `pi` = bash wrapper `exec`ing a node script) must produce an Exec event
    /// for the second exec, provided the handler re-registers with
    /// `watch_for_exec` after the first (EV_ADD replaces the knote's fflags,
    /// so re-registering with `watch_pid` would silently drop NOTE_EXEC).
    #[test]
    fn test_second_exec_seen_when_rewatched_with_exec() {
        let mut monitor = ProcMonitor::new().unwrap();
        // sh execs bash, which execs sleep: two exec transitions on one pid.
        let child = std::process::Command::new("/bin/sh")
            .args(["-c", "exec /bin/bash -c 'exec /bin/sleep 0.5'"])
            .spawn()
            .unwrap();
        let pid = child.id() as i32;
        monitor.watch_for_exec(pid).unwrap();

        let mut execs = 0;
        for _ in 0..30 {
            for ev in monitor.poll(Duration::from_millis(100)).unwrap() {
                match ev {
                    ProcEvent::Exec { pid: p } if p == pid => {
                        execs += 1;
                        // What run_monitor's Exec handler does; the whole bug
                        // was doing this with watch_pid instead.
                        monitor.watch_for_exec(pid).unwrap();
                    }
                    ProcEvent::Exit { pid: p } if p == pid => {
                        assert!(execs >= 2, "second exec was not observed (got {execs})");
                        return;
                    }
                    _ => {}
                }
            }
        }
        panic!("child never exited; saw {execs} execs");
    }

    /// Build a synthetic KERN_PROCARGS2 buffer with the given exec_path and argv.
    fn build_procargs(exec_path: &str, argv: &[&str]) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&(argv.len() as i32).to_ne_bytes());
        buf.extend_from_slice(exec_path.as_bytes());
        buf.extend_from_slice(b"\0\0"); // exec_path terminator + padding
        for a in argv {
            buf.extend_from_slice(a.as_bytes());
            buf.push(0);
        }
        buf.extend_from_slice(b"HOME=/Users/x\0"); // trailing env, must be ignored
        buf
    }
}
