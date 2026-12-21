use super::sftp::{Root, Session, LIMIT};
#[cfg(target_os = "macos")]
use std::ffi::CString;
use std::{
    collections::HashMap,
    fs::File,
    io::{self, Read, Write},
    os::unix::io::{AsRawFd, FromRawFd},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::{Child, ChildStdin, ChildStdout},
};

pub struct Worker {
    child: Child,
    input: ChildStdin,
    output: ChildStdout,
}
impl Worker {
    pub async fn spawn(root: &Root, path: &std::path::Path) -> io::Result<Self> {
        let mut cmd = tokio::process::Command::new(std::env::current_exe()?);
        cmd.arg("__share-worker")
            .arg(path)
            .arg(&root.name)
            .env_clear()
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true);
        let fd = root.file.as_raw_fd();
        let max = unsafe { libc::getdtablesize() };
        unsafe {
            cmd.pre_exec(move || {
                if libc::dup2(fd, 3) < 0 || libc::fcntl(3, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                for f in 4..max {
                    libc::close(f);
                }
                Ok(())
            });
        }
        let mut child = cmd.spawn()?;
        let input = child.stdin.take().unwrap();
        let output = child.stdout.take().unwrap();
        let mut w = Self {
            child,
            input,
            output,
        };
        let ready = tokio::time::timeout(std::time::Duration::from_secs(10), w.receive())
            .await
            .map_err(|_| io::Error::other("share sandbox startup timed out"))??;
        if ready != b"ready" {
            return Err(io::Error::other("share sandbox unavailable"));
        }
        Ok(w)
    }
    async fn receive(&mut self) -> io::Result<Vec<u8>> {
        let n = self.output.read_u32().await? as usize;
        if n > LIMIT {
            return Err(io::Error::other("invalid share worker response"));
        }
        let mut data = vec![0; n];
        self.output.read_exact(&mut data).await?;
        Ok(data)
    }
    pub async fn call(&mut self, op: u8, sid: &[u8; 16], message: &[u8]) -> io::Result<Vec<u8>> {
        self.input.write_u32((17 + message.len()) as u32).await?;
        self.input.write_u8(op).await?;
        self.input.write_all(sid).await?;
        self.input.write_all(message).await?;
        self.input.flush().await?;
        self.receive().await
    }
    pub async fn stop(&mut self) {
        let _ = self.child.kill().await;
        let _ = self.child.wait().await;
    }
}

/// Invoked before normal CLI parsing, configuration, tracing, or runtime startup.
pub fn run(path: &std::path::Path, name: String) -> io::Result<()> {
    let root = Root::from_file(unsafe { File::from_raw_fd(3) }, name)?;
    sandbox(&root, path)?;
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    fn reply(w: &mut impl Write, b: &[u8]) -> io::Result<()> {
        w.write_all(&(b.len() as u32).to_be_bytes())?;
        w.write_all(b)?;
        w.flush()
    }
    reply(&mut output, b"ready")?;
    let mut sessions: HashMap<[u8; 16], Session> = HashMap::new();
    loop {
        let mut n = [0; 4];
        if input.read_exact(&mut n).is_err() {
            return Ok(());
        }
        let n = u32::from_be_bytes(n) as usize;
        if !(17..=LIMIT + 17).contains(&n) {
            return Err(io::Error::other("invalid IPC frame"));
        }
        let mut bytes = vec![0; n];
        input.read_exact(&mut bytes)?;
        let sid = bytes[1..17].try_into().unwrap();
        match bytes[0] {
            0 => {
                sessions.remove(&sid);
                reply(&mut output, b"")?;
            }
            1 => {
                if !sessions.contains_key(&sid) && sessions.len() >= 4 {
                    return Err(io::Error::other("session limit"));
                }
                let answer = sessions
                    .entry(sid)
                    .or_default()
                    .message(&root, &bytes[17..]);
                reply(&mut output, &answer)?;
            }
            _ => return Err(io::Error::other("invalid IPC command")),
        }
    }
}

#[cfg(target_os = "macos")]
fn sandbox(_root: &Root, path: &std::path::Path) -> io::Result<()> {
    unsafe extern "C" {
        fn sandbox_init(
            profile: *const libc::c_char,
            flags: u64,
            error: *mut *mut libc::c_char,
        ) -> i32;
        fn sandbox_free_error(error: *mut libc::c_char);
    }
    // JSON escaping is also valid for the SBPL quoted pathname; reject control characters.
    let p = path
        .to_str()
        .ok_or_else(|| io::Error::other("non-UTF8 share root"))?;
    if p.chars().any(char::is_control) {
        return Err(io::Error::other("invalid root name"));
    }
    let p = serde_json::to_string(p)?;
    let profile = CString::new(format!(
        "(version 1)(deny default)(allow file-read* (subpath {p}))(allow sysctl-read)"
    ))?;
    let mut error = std::ptr::null_mut();
    let code = unsafe { sandbox_init(profile.as_ptr(), 0, &mut error) };
    if !error.is_null() {
        unsafe {
            sandbox_free_error(error);
        }
    }
    if code != 0 {
        return Err(io::Error::other("macOS share sandbox unavailable"));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn sandbox(root: &Root, _path: &std::path::Path) -> io::Result<()> {
    #[repr(C)]
    struct Rules {
        fs: u64,
    }
    #[repr(C, packed)]
    struct Beneath {
        access: u64,
        fd: i32,
    }
    unsafe {
        let abi = libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<u8>(),
            0,
            1,
        );
        if abi < 3 {
            return Err(io::Error::other(
                "file sharing requires Landlock ABI 3 or newer",
            ));
        }
        let rules = Rules { fs: (1 << 15) - 1 }; // all ABI 3 filesystem rights, including truncate
        let fd = libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &rules,
            std::mem::size_of::<Rules>(),
            0,
        );
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let rules_fd = File::from_raw_fd(fd as i32);
        let rule = Beneath {
            access: (1 << 2) | if root.directory { 1 << 3 } else { 0 },
            fd: root.file.as_raw_fd(),
        };
        if libc::syscall(
            libc::SYS_landlock_add_rule,
            rules_fd.as_raw_fd(),
            1,
            &rule,
            0,
        ) != 0
            || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
            || libc::syscall(libc::SYS_landlock_restrict_self, rules_fd.as_raw_fd(), 0) != 0
        {
            return Err(io::Error::last_os_error());
        }
        // No network or child processes, independent of Landlock network ABI support.
        let arch = match std::env::consts::ARCH {
            "x86_64" => 0xc000003e,
            "aarch64" => 0xc00000b7,
            _ => return Err(io::Error::other("unsupported share sandbox architecture")),
        };
        // Reject compat ABIs and x32 syscall numbers before matching native syscalls.
        let mut filters = vec![
            libc::sock_filter {
                code: 0x20,
                jt: 0,
                jf: 0,
                k: 4,
            },
            libc::sock_filter {
                code: 0x15,
                jt: 1,
                jf: 0,
                k: arch,
            },
            libc::sock_filter {
                code: 0x06,
                jt: 0,
                jf: 0,
                k: 0x80000000,
            },
            libc::sock_filter {
                code: 0x20,
                jt: 0,
                jf: 0,
                k: 0,
            },
            libc::sock_filter {
                code: 0x35,
                jt: 0,
                jf: 1,
                k: 0x40000000,
            },
            libc::sock_filter {
                code: 0x06,
                jt: 0,
                jf: 0,
                k: 0x80000000,
            },
        ]; // load syscall number
        for nr in [
            libc::SYS_socket,
            libc::SYS_socketpair,
            libc::SYS_connect,
            libc::SYS_execve,
            libc::SYS_execveat,
            libc::SYS_clone,
            libc::SYS_clone3,
            libc::SYS_ptrace,
            libc::SYS_process_vm_readv,
            libc::SYS_process_vm_writev,
            libc::SYS_kill,
            libc::SYS_tkill,
            libc::SYS_tgkill,
            libc::SYS_pidfd_send_signal,
            libc::SYS_pidfd_getfd,
            libc::SYS_io_uring_setup,
            libc::SYS_ioctl,
            libc::SYS_fchmod,
            libc::SYS_fchmodat,
            452, // fchmodat2 on x86-64/AArch64; absent from libc on AArch64.
            libc::SYS_fchown,
            libc::SYS_fchownat,
            libc::SYS_utimensat,
            libc::SYS_setxattr,
            libc::SYS_lsetxattr,
            libc::SYS_fsetxattr,
            libc::SYS_removexattr,
            libc::SYS_lremovexattr,
            libc::SYS_fremovexattr,
            libc::SYS_mount,
            libc::SYS_umount2,
            libc::SYS_unshare,
            libc::SYS_open_by_handle_at,
            libc::SYS_bpf,
        ] {
            filters.push(libc::sock_filter {
                code: 0x15,
                jt: 0,
                jf: 1,
                k: nr as u32,
            });
            filters.push(libc::sock_filter {
                code: 0x06,
                jt: 0,
                jf: 0,
                k: 0x00050000 | libc::EPERM as u32,
            });
        }
        #[cfg(target_arch = "x86_64")]
        for nr in [
            libc::SYS_fork,
            libc::SYS_vfork,
            libc::SYS_chmod,
            libc::SYS_chown,
            libc::SYS_lchown,
            libc::SYS_utime,
            libc::SYS_utimes,
            libc::SYS_futimesat,
        ] {
            filters.push(libc::sock_filter {
                code: 0x15,
                jt: 0,
                jf: 1,
                k: nr as u32,
            });
            filters.push(libc::sock_filter {
                code: 0x06,
                jt: 0,
                jf: 0,
                k: 0x00050000 | libc::EPERM as u32,
            });
        }
        filters.push(libc::sock_filter {
            code: 0x06,
            jt: 0,
            jf: 0,
            k: 0x7fff0000,
        });
        let prog = libc::sock_fprog {
            len: filters.len() as u16,
            filter: filters.as_mut_ptr(),
        };
        if libc::prctl(libc::PR_SET_SECCOMP, 2, &prog) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn sandbox(_: &Root, _: &std::path::Path) -> io::Result<()> {
    Err(io::Error::other(
        "file sharing is not supported on this platform",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sandbox_probe() {
        let Some(path) = std::env::var_os("AIH_SHARE_SANDBOX_PROBE") else {
            return;
        };
        let path = std::path::PathBuf::from(path);
        let root = Root::open(&path).unwrap();
        sandbox(&root, &path).unwrap();
        assert_eq!(std::fs::read(path.join("readable")).unwrap(), b"readable");
        assert!(std::fs::read("/etc/passwd").is_err());
        assert!(std::fs::write(path.join("write"), b"denied").is_err());
        use std::os::unix::fs::PermissionsExt;
        assert!(std::fs::set_permissions(
            path.join("readable"),
            std::fs::Permissions::from_mode(0o777)
        )
        .is_err());
        assert!(std::net::TcpListener::bind("127.0.0.1:0").is_err());
        assert!(std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("true")
            .status()
            .is_err());
        std::process::exit(0);
    }
    #[test]
    fn operating_system_restricts_worker_access() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("readable"), b"readable").unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                &format!(
                    "{}::sandbox_probe",
                    module_path!().split_once("::").unwrap().1
                ),
                "--nocapture",
            ])
            .env(
                "AIH_SHARE_SANDBOX_PROBE",
                tmp.path().canonicalize().unwrap(),
            )
            .status()
            .unwrap();
        assert!(status.success());
    }
}
