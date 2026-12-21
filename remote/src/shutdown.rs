//! Console and service shutdown share the gateway's cleanup path.
use crate::error::Result;
#[cfg(unix)]
pub struct Signal(tokio::signal::unix::Signal);
#[cfg(unix)]
impl Signal {
    pub fn interrupt() -> Result<Self> {
        Ok(Self(tokio::signal::unix::signal(
            tokio::signal::unix::SignalKind::interrupt(),
        )?))
    }
    pub fn terminate() -> Result<Self> {
        Ok(Self(tokio::signal::unix::signal(
            tokio::signal::unix::SignalKind::terminate(),
        )?))
    }
    pub async fn recv(&mut self) {
        self.0.recv().await;
    }
}
#[cfg(windows)]
pub struct Signal(bool);
#[cfg(windows)]
static STOP: std::sync::LazyLock<tokio::sync::Notify> =
    std::sync::LazyLock::new(tokio::sync::Notify::new);
#[cfg(windows)]
pub fn request_stop() {
    STOP.notify_one();
}
#[cfg(windows)]
impl Signal {
    pub fn interrupt() -> Result<Self> {
        Ok(Self(true))
    }
    pub fn terminate() -> Result<Self> {
        Ok(Self(false))
    }
    pub async fn recv(&mut self) {
        if self.0 {
            if std::env::var_os("AIHERD_SERVICE_LOG").is_some() {
                std::future::pending::<()>().await;
            }
            if tokio::signal::ctrl_c().await.is_err() {
                std::future::pending::<()>().await;
            }
        } else {
            STOP.notified().await;
        }
    }
}
pub fn terminate(pid: u32) {
    #[cfg(unix)]
    unsafe {
        libc::kill(pid as i32, libc::SIGTERM);
    }
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::{Foundation::CloseHandle, System::Threading::*};
        let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if !h.is_null() {
            TerminateProcess(h, 1);
            CloseHandle(h);
        }
    }
}
