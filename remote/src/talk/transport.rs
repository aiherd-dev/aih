//! Platform-specific worker handoff. Only the listener and framed IPC reach the child.
#[cfg(unix)]
use std::io;
use tokio::io::{AsyncRead, AsyncWrite};
pub type Input = Box<dyn AsyncRead + Unpin + Send>;
pub type Output = Box<dyn AsyncWrite + Unpin + Send>;
pub struct Worker {
    pub child: tokio::process::Child,
    pub input: Input,
    pub output: Output,
    pub lifetime: Lifetime,
}
#[cfg(unix)]
pub type Lifetime = ();
#[cfg(windows)]
pub type Lifetime = crate::owned_pane::Job;
#[cfg(unix)]
pub async fn spawn(listener: &std::net::TcpListener) -> io::Result<Worker> {
    use std::os::fd::{AsRawFd, FromRawFd};
    let (parent, child_ipc) = std::os::unix::net::UnixStream::pair()?;
    parent.set_nonblocking(true)?;
    // Duplicate above reserved descriptors before pre_exec to avoid source/destination aliasing.
    fn duplicate(fd: i32) -> io::Result<std::fs::File> {
        let n = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 10) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { std::fs::File::from_raw_fd(n) })
    }
    let http = duplicate(listener.as_raw_fd())?;
    let ipc = duplicate(child_ipc.as_raw_fd())?;
    let http_fd = http.as_raw_fd();
    let ipc_fd = ipc.as_raw_fd();
    let max_fd = unsafe { libc::getdtablesize() };
    let mut cmd = tokio::process::Command::new(std::env::current_exe()?);
    cmd.arg("__talk-worker")
        .env_clear()
        .current_dir("/")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    unsafe {
        cmd.pre_exec(move || {
            if libc::dup2(http_fd, 3) < 0
                || libc::dup2(ipc_fd, 4) < 0
                || libc::fcntl(3, libc::F_SETFD, 0) < 0
                || libc::fcntl(4, libc::F_SETFD, 0) < 0
            {
                return Err(io::Error::last_os_error());
            }
            for fd in 5..max_fd {
                libc::close(fd);
            }
            Ok(())
        });
    }
    if let Some(kind) = std::env::var_os("AIHERD_HERD_TYPE") {
        cmd.env("AIHERD_HERD_TYPE", kind);
    }
    let child = cmd.spawn()?;
    drop(http);
    drop(ipc);
    drop(child_ipc);
    let parent = tokio::net::UnixStream::from_std(parent)?;
    let (input, output) = parent.into_split();
    Ok(Worker {
        child,
        input: Box::new(input),
        output: Box::new(output),
        lifetime: (),
    })
}
#[cfg(windows)]
#[path = "windows.rs"]
mod windows;
#[cfg(windows)]
pub use windows::{inherited_listener, spawn};
