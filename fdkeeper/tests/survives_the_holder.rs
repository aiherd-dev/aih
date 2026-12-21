//! The one question the keeper exists to answer: the process that handed the
//! fd over is `SIGKILL`ed, and the pty is still there afterwards.
//!
//! ⚠️ Needs the sandbox off — `openpty` is denied inside it, and the failure
//! reads as the shell refusing to start.

use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::{Duration, Instant};

const HDR: usize = 16;

// Assertions must not leave a daemon or shell behind when a fixture fails.
struct ChildGuard(std::process::Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// `connect`, `keep` and the reply, in raw libc calls on buffers built before
/// the fork: this is a test harness, so the child of a `fork` must not malloc.
unsafe fn hold_and_pause(
    sun: &libc::sockaddr_un,
    hdr: &[u8; HDR],
    master: RawFd,
    note: RawFd,
) -> ! {
    let s = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0);
    if s < 0
        || libc::connect(
            s,
            (sun as *const libc::sockaddr_un).cast(),
            size_of_val(sun) as _,
        ) < 0
    {
        libc::_exit(1);
    }
    let mut iov = libc::iovec {
        iov_base: hdr.as_ptr() as *mut _,
        iov_len: HDR,
    };
    let mut msg: libc::msghdr = std::mem::zeroed();
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    let mut cbuf = [0u8; 64];
    msg.msg_control = cbuf.as_mut_ptr().cast();
    msg.msg_controllen = libc::CMSG_SPACE(4) as _;
    let c = libc::CMSG_FIRSTHDR(&msg);
    (*c).cmsg_level = libc::SOL_SOCKET;
    (*c).cmsg_type = libc::SCM_RIGHTS;
    (*c).cmsg_len = libc::CMSG_LEN(4) as _;
    std::ptr::write_unaligned(libc::CMSG_DATA(c).cast::<RawFd>(), master);
    if libc::sendmsg(s, &msg, 0) != HDR as isize {
        libc::_exit(1);
    }
    // Read the reply before saying we are ready: the parent kills us next, and
    // a kill that lands before the keeper's `recvmsg` would lose the fd.
    let mut reply = [0u8; HDR];
    if libc::read(s, reply.as_mut_ptr().cast(), HDR) != HDR as isize || reply[4] != 0x10 {
        libc::_exit(1);
    }
    libc::write(note, b"k".as_ptr().cast(), 1);
    loop {
        libc::pause();
    }
}

fn sockaddr(path: &str) -> libc::sockaddr_un {
    let mut sun: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    sun.sun_family = libc::AF_UNIX as _;
    assert!(path.len() < sun.sun_path.len(), "socket path too long");
    for (dst, b) in sun.sun_path.iter_mut().zip(path.bytes()) {
        *dst = b as _;
    }
    sun
}

fn read_with_timeout(fd: RawFd, want: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut seen = String::new();
    while Instant::now() < deadline {
        let mut p = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        if unsafe { libc::poll(&mut p, 1, 200) } > 0 {
            let mut buf = [0u8; 4096];
            let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                break;
            }
            seen.push_str(&String::from_utf8_lossy(&buf[..n as usize]));
            if seen.contains(want) {
                break;
            }
        }
    }
    seen
}

#[test]
fn the_pty_outlives_the_process_that_kept_it() {
    let dir = std::env::temp_dir().join(format!("fdkeeper-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("k.sock");
    std::env::set_var("AIH_FDKEEPER_SOCK", &sock);

    // Null stdio, and not for tidiness: a daemon holding the harness's stdout
    // pipe open outlives the test and hangs whatever is reading it.
    let daemon = ChildGuard(
        std::process::Command::new(env!("CARGO_BIN_EXE_aih-fdkeeper"))
            .env("AIH_FDKEEPER_SOCK", &sock)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap(),
    );
    let up = Instant::now() + Duration::from_secs(5);
    while Instant::now() < up && std::os::unix::net::UnixStream::connect(&sock).is_err() {
        std::thread::sleep(Duration::from_millis(10));
    }

    let (mut master, mut slave) = (0, 0);
    assert_eq!(
        unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        },
        0,
        "openpty (sandbox denies it — run this unsandboxed)"
    );

    // `cat` on the slave is the shell: it must still be running, and still
    // reachable, after everyone who ever held the master is dead.
    // ⚠️ `openpty` hands back two fds with no `FD_CLOEXEC`, so without this
    // `cat` inherits the *master* and holds its own pty open forever — the
    // pane then survives everything and the test proves nothing. The same
    // trap as the fd the herd takes back from the keeper.
    for fd in [master, slave] {
        unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
    }
    let slave_fd = unsafe { OwnedFd::from_raw_fd(slave) };
    // `cat` on the slave is the shell: it must still be running, and still
    // reachable, after everyone who ever held the master is dead. The Command
    // goes out of scope before anything else happens — it owns the two slave
    // dups until it is dropped, and a stray slave fd here would keep the pty
    // alive on its own and make the whole test prove nothing.
    let mut cat = ChildGuard({
        let mut c = std::process::Command::new("/bin/cat");
        c.stdin(slave_fd.try_clone().unwrap())
            .stdout(slave_fd.try_clone().unwrap())
            .stderr(std::process::Stdio::null());
        unsafe {
            use std::os::unix::process::CommandExt as _;
            // The pty has to be its *controlling* terminal, as a real shell's
            // is, or the last master closing is a quiet EOF and nothing is
            // SIGHUPed.
            c.pre_exec(|| {
                libc::setsid();
                libc::ioctl(0, libc::TIOCSCTTY.into(), 0);
                Ok(())
            });
        }
        c.spawn().unwrap()
    });
    drop(slave_fd);

    let mut note = [0; 2];
    assert_eq!(unsafe { libc::pipe(note.as_mut_ptr()) }, 0);

    let sun = sockaddr(sock.to_str().unwrap());
    let mut hdr = [0u8; HDR];
    hdr[..4].copy_from_slice(b"AIHK");
    hdr[4] = 1; // keep

    let holder = unsafe { libc::fork() };
    assert!(holder >= 0);
    if holder == 0 {
        unsafe {
            libc::close(note[0]);
            hold_and_pause(&sun, &hdr, master, note[1])
        }
    }

    // Everything of ours goes: from here the keeper's copy is the only
    // reference to the master besides the holder's, and the holder is about to
    // be killed. If the test passes with these still open it proves nothing.
    unsafe {
        libc::close(master);
        libc::close(note[1]);
    }
    let mut one = [0u8; 1];
    let mut note_r = unsafe { std::fs::File::from_raw_fd(note[0]) };
    assert!(
        note_r.read_exact(&mut one).is_ok(),
        "the holder never got its fd to the keeper"
    );

    assert_eq!(unsafe { libc::kill(holder, libc::SIGKILL) }, 0);
    let mut status = 0;
    unsafe { libc::waitpid(holder, &mut status, 0) };

    let keeper = aih_fdkeeper::Keeper::connect().unwrap();
    // waitpid proves the holder died, but the keeper's other connection
    // thread still has to observe EOF and mark the descriptor orphaned.
    let deadline = Instant::now() + Duration::from_secs(5);
    let orphans = loop {
        let orphans = keeper.orphans("").unwrap();
        if !orphans.is_empty() || Instant::now() >= deadline {
            break orphans;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(orphans.len(), 1, "expected one orphan, got {orphans:?}");

    let (fd, _meta) = keeper.take(&orphans[0]).unwrap();
    assert!(
        cat.0.try_wait().unwrap().is_none(),
        "the shell died with its holder"
    );
    let marker = "hello-from-the-other-side\n";
    assert_eq!(
        unsafe { libc::write(fd.as_raw_fd(), marker.as_ptr().cast(), marker.len()) },
        marker.len() as isize
    );
    let seen = read_with_timeout(fd.as_raw_fd(), marker.trim());
    assert!(
        seen.contains(marker.trim()),
        "nothing came back through the taken fd: {seen:?}"
    );

    // Taking does not hand the keeper's copy away, so a second death is
    // survivable too — and releasing is what finally SIGHUPs the shell.
    keeper.release(&orphans[0]).unwrap();
    drop(fd);
    let gone = Instant::now() + Duration::from_secs(5);
    while Instant::now() < gone && cat.0.try_wait().unwrap().is_none() {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        cat.0.try_wait().unwrap().is_some(),
        "the shell outlived the last reference to its pty"
    );

    drop(cat);
    drop(daemon);
    let _ = std::fs::remove_dir_all(&dir);
}
