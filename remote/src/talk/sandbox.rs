//! Dedicated talk sandbox: inherited TCP accepts and IPC, no file access or new sockets.
use std::io;

pub fn activate(mode: &str, port: u16) -> io::Result<(&'static str, Option<String>)> {
    if !["auto", "required"].contains(&mode) {
        return Err(io::Error::other("invalid sandbox mode"));
    }
    limits()?;
    match supported()? {
        Some(reason) if mode == "required" => Err(io::Error::other(reason)),
        Some(reason) => Ok(("unavailable", Some(reason))),
        None => {
            enter(port)?;
            Ok(("active", None))
        }
    }
}
fn limits() -> io::Result<()> {
    for (resource, value) in [
        (libc::RLIMIT_NOFILE, 64),
        (libc::RLIMIT_CORE, 0),
        (libc::RLIMIT_FSIZE, 0),
        // Darwin rejects finite RLIMIT_DATA limits with EINVAL. Keep its
        // Seatbelt isolation and the other limits; bound room memory in state.
        #[cfg(not(target_os = "macos"))]
        (libc::RLIMIT_DATA, 128 * 1024 * 1024),
    ] {
        let limit = libc::rlimit {
            rlim_cur: value,
            rlim_max: value,
        };
        if unsafe { libc::setrlimit(resource, &limit) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}
#[cfg(target_os = "linux")]
fn supported() -> io::Result<Option<String>> {
    if !cfg!(any(target_arch = "x86_64", target_arch = "aarch64")) {
        return Ok(Some("unsupported Linux architecture".into()));
    }
    let abi = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<u8>(),
            0,
            1,
        )
    };
    if abi >= 3 {
        return Ok(None);
    }
    if abi >= 0
        || matches!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::ENOSYS | libc::EOPNOTSUPP)
        )
    {
        return Ok(Some("Landlock ABI 3 or newer is unavailable".into()));
    }
    Err(io::Error::last_os_error())
}
#[cfg(target_os = "linux")]
fn enter(_: u16) -> io::Result<()> {
    use std::os::fd::{AsRawFd, FromRawFd};
    #[repr(C)]
    struct Rules {
        fs: u64,
    }
    unsafe {
        let rules = Rules { fs: (1 << 15) - 1 };
        let fd = libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &rules,
            std::mem::size_of::<Rules>(),
            0,
        );
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let rules_fd = std::fs::File::from_raw_fd(fd as i32);
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
            || libc::syscall(libc::SYS_landlock_restrict_self, rules_fd.as_raw_fd(), 0) != 0
        {
            return Err(io::Error::last_os_error());
        }
        // Close the ruleset before installing the allowlist. No filesystem rights are granted.
        drop(rules_fd);
        let arch = if cfg!(target_arch = "x86_64") {
            0xc000003e
        } else {
            0xc00000b7
        };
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
        ];
        // A closed syscall allowlist also denies exec/clone, bind/listen/connect, ioctl,
        // ptrace, io_uring, descriptor theft and filesystem mutation APIs.
        for nr in [
            libc::SYS_read,
            libc::SYS_write,
            libc::SYS_readv,
            libc::SYS_writev,
            libc::SYS_close,
            libc::SYS_fstat,
            libc::SYS_lseek,
            libc::SYS_mmap,
            libc::SYS_munmap,
            libc::SYS_mprotect,
            libc::SYS_madvise,
            libc::SYS_brk,
            libc::SYS_rt_sigaction,
            libc::SYS_rt_sigprocmask,
            libc::SYS_rt_sigreturn,
            libc::SYS_sigaltstack,
            libc::SYS_futex,
            libc::SYS_clock_gettime,
            libc::SYS_clock_nanosleep,
            libc::SYS_nanosleep,
            libc::SYS_sched_yield,
            libc::SYS_getpid,
            libc::SYS_gettid,
            libc::SYS_getrandom,
            libc::SYS_exit,
            libc::SYS_exit_group,
            libc::SYS_restart_syscall,
            libc::SYS_epoll_ctl,
            libc::SYS_epoll_pwait,
            libc::SYS_ppoll,
            libc::SYS_accept,
            libc::SYS_accept4,
            libc::SYS_getsockname,
            libc::SYS_getpeername,
            libc::SYS_getsockopt,
            libc::SYS_setsockopt,
            libc::SYS_recvfrom,
            libc::SYS_sendto,
            libc::SYS_recvmsg,
            libc::SYS_sendmsg,
            libc::SYS_shutdown,
            libc::SYS_fcntl,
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
                k: 0x7fff0000,
            });
        }
        #[cfg(target_arch = "x86_64")]
        for nr in [libc::SYS_epoll_wait, libc::SYS_stat, libc::SYS_newfstatat] {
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
                k: 0x7fff0000,
            });
        }
        filters.push(libc::sock_filter {
            code: 0x06,
            jt: 0,
            jf: 0,
            k: 0x00050000 | libc::EPERM as u32,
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
#[cfg(target_os = "macos")]
fn supported() -> io::Result<Option<String>> {
    Ok(None)
}
#[cfg(target_os = "macos")]
fn enter(port: u16) -> io::Result<()> {
    unsafe extern "C" {
        fn sandbox_init(
            profile: *const libc::c_char,
            flags: u64,
            error: *mut *mut libc::c_char,
        ) -> i32;
        fn sandbox_free_error(error: *mut libc::c_char);
    }
    // No file, process-exec, process-fork, network-bind or network-outbound grants.
    let profile = std::ffi::CString::new(format!("(version 1)(deny default)(allow sysctl-read)(allow network-inbound (local tcp \"localhost:{port}\"))"))?;
    let mut error = std::ptr::null_mut();
    let code = unsafe { sandbox_init(profile.as_ptr(), 0, &mut error) };
    if !error.is_null() {
        unsafe {
            sandbox_free_error(error);
        }
    }
    if code != 0 {
        return Err(io::Error::other("macOS talk sandbox activation failed"));
    }
    Ok(())
}
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn supported() -> io::Result<Option<String>> {
    Ok(Some(
        "talk worker isolation is unsupported on this platform".into(),
    ))
}
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn enter(_: u16) -> io::Result<()> {
    Err(io::Error::other("unsupported sandbox"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn denial_probe() {
        if std::env::var_os("AIH_TALK_SANDBOX_PROBE").is_none() {
            return;
        }
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let client = std::net::TcpStream::connect(address).unwrap();
        let (mut ipc1, mut ipc2) = std::os::unix::net::UnixStream::pair().unwrap();
        assert_eq!(activate("required", address.port()).unwrap().0, "active");
        assert!(std::fs::read("/etc/passwd").is_err());
        assert!(std::fs::write("/tmp/aih-talk-forbidden", b"denied").is_err());
        assert!(std::net::TcpListener::bind("127.0.0.1:0").is_err());
        assert!(std::net::TcpStream::connect(address).is_err());
        assert!(std::os::unix::net::UnixStream::connect("/tmp/unrelated.sock").is_err());
        assert!(std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("true")
            .status()
            .is_err());
        use std::io::{Read, Write};
        let (mut accepted, _) = listener.accept().unwrap();
        (&client).write_all(b"http").unwrap();
        let mut bytes = [0; 4];
        accepted.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"http");
        ipc1.write_all(b"ipc!").unwrap();
        ipc2.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"ipc!");
        std::process::exit(0);
    }
    #[test]
    fn operating_system_denies_broker_escape() {
        if let Some(reason) = supported().unwrap() {
            eprintln!("sandbox unavailable: {reason}");
            return;
        }
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "talk::sandbox::tests::denial_probe",
                "--nocapture",
            ])
            .env("AIH_TALK_SANDBOX_PROBE", "1")
            .status()
            .unwrap();
        assert!(status.success());
    }
}
