//! Native ConPTY panes. The SSH guardian owns these across gateway restarts.
use crate::error::{AppError, Result};
use crate::terminal_replies::Replies;
use std::{
    collections::HashMap,
    io::{Read, Write},
    sync::{Arc, LazyLock, Mutex},
};
use tokio::sync::broadcast;
#[path = "../owned_pane/control.rs"]
mod control;
#[path = "../owned_pane/screen.rs"]
mod screen;
static PANES: LazyLock<Mutex<HashMap<String, Arc<OwnedPane>>>> = LazyLock::new(Default::default);
static TAG: Mutex<String> = Mutex::new(String::new());
pub fn sane_size(rows: u16, cols: u16) -> (u16, u16) {
    (
        if rows == 0 { 24 } else { rows.clamp(2, 1000) },
        if cols == 0 { 80 } else { cols.clamp(2, 1000) },
    )
}
pub fn get(tty: &str) -> Option<Arc<OwnedPane>> {
    PANES
        .lock()
        .unwrap()
        .get(tty.trim_start_matches("/dev/"))
        .cloned()
}
pub fn ttys() -> Vec<String> {
    PANES.lock().unwrap().keys().cloned().collect()
}
pub fn set_herd_tag(s: &str) {
    *TAG.lock().unwrap() = s.into();
}
pub fn keep_on_exit() {}
pub fn unkeep_on_exit() {}
pub fn keeper_up() -> bool {
    true
}
pub async fn adopt_kept() {}
pub async fn release_all() {
    let panes: Vec<_> = PANES.lock().unwrap().values().cloned().collect();
    for p in panes {
        let _ = p.hangup();
    }
}

/// One lock: an attacher's snapshot and subscription must see the same byte.
struct Emu {
    parser: vt100::Parser<Replies>,
    /// `None` once the child is gone.
    tap: Option<broadcast::Sender<Vec<u8>>>,
}

pub struct OwnedPane {
    tty: String,
    pid: i32,
    emu: Mutex<Emu>,
    write: Arc<Mutex<Box<dyn Write + Send>>>,
    master: Mutex<Option<Box<dyn portable_pty::MasterPty + Send>>>,
    job: Job,
    controllers: Mutex<control::Controllers>,
    size_change: tokio::sync::Mutex<()>,
    sizes: broadcast::Sender<(u64, u16, u16)>,
    exit: Mutex<Option<i32>>,
    shell_id: Option<String>,
}
impl OwnedPane {
    fn emu(&self) -> std::sync::MutexGuard<'_, Emu> {
        self.emu.lock().unwrap_or_else(|e| e.into_inner())
    }
    pub async fn spawn(
        cmd: Option<&str>,
        cwd: Option<&str>,
        rows: u16,
        cols: u16,
    ) -> Result<Arc<Self>> {
        Self::spawn_with(cmd, cwd, rows, cols, "xterm-256color", &[]).await
    }
    pub async fn spawn_with(
        cmd: Option<&str>,
        cwd: Option<&str>,
        rows: u16,
        cols: u16,
        term: &str,
        env: &[(String, String)],
    ) -> Result<Arc<Self>> {
        // portable-pty silently substitutes USERPROFILE when an explicit cwd
        // is missing or is a file. A rejected directory must not create a
        // shell somewhere else, so validate before allocating its ConPTY.
        if cwd.is_some_and(|directory| !std::path::Path::new(directory).is_dir()) {
            return Err(AppError::OwnedPty(
                "the requested working directory is unavailable or is not a directory".into(),
            ));
        }
        let (rows, cols) = sane_size(rows, cols);
        let pair = portable_pty::native_pty_system()
            .openpty(portable_pty::PtySize {
                rows,
                cols,
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|e| AppError::OwnedPty(e.to_string()))?;
        let mut command = portable_pty::CommandBuilder::new("powershell.exe");
        command.arg("-NoLogo");
        command.arg("-NoProfile");
        if let Some(cmd) = cmd {
            command.arg("-Command");
            command.arg(cmd);
        }
        if let Some(cwd) = cwd {
            command.cwd(cwd);
        } else if let Ok(home) = aih_platform::home() {
            command.cwd(home);
        }
        command.env("TERM", term);
        for (k, v) in env {
            command.env(k, v);
        }
        let mut child = pair
            .slave
            .spawn_command(command)
            .map_err(|e| AppError::OwnedPty(e.to_string()))?;
        drop(pair.slave);
        let pid = child.process_id().unwrap_or(0) as i32;
        let job = match Job::for_process(child.as_raw_handle().expect("Windows process handle")) {
            Ok(job) => job,
            Err(e) => {
                let _ = child.kill();
                return Err(AppError::Io(e));
            }
        };
        let tty = format!("conpty-{pid}");
        let mut read = pair
            .master
            .try_clone_reader()
            .map_err(|e| AppError::OwnedPty(e.to_string()))?;
        let write = pair
            .master
            .take_writer()
            .map_err(|e| AppError::OwnedPty(e.to_string()))?;
        let pane = Arc::new(Self {
            tty: tty.clone(),
            pid,
            emu: Mutex::new(Emu {
                parser: vt100::Parser::new_with_callbacks(rows, cols, 10000, Replies::default()),
                tap: Some(broadcast::channel(256).0),
            }),
            write: Arc::new(Mutex::new(write)),
            master: Mutex::new(Some(pair.master)),
            job,
            controllers: Mutex::new(control::Controllers::new()),
            size_change: tokio::sync::Mutex::new(()),
            sizes: broadcast::channel(16).0,
            exit: Mutex::new(None),
            shell_id: env
                .iter()
                .find(|(k, _)| k == "AIH_SHELL_ID")
                .map(|(_, v)| v.clone()),
        });
        PANES.lock().unwrap().insert(tty.clone(), pane.clone());
        let p = pane.clone();
        std::thread::spawn(move || {
            let mut buf = [0; 16384];
            loop {
                match read.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let replies = {
                            let mut emu = p.emu();
                            emu.parser.process(&buf[..n]);
                            if let Some(tap) = &emu.tap {
                                let _ = tap.send(buf[..n].to_vec());
                            }
                            std::mem::take(&mut emu.parser.callbacks_mut().0)
                        };
                        if !replies.is_empty() {
                            let _ = p.write.lock().unwrap().write_all(&replies);
                        }
                    }
                }
            }
            p.emu().tap.take();
        });
        let p = pane.clone();
        std::thread::spawn(move || {
            let code = child.wait().map(|s| s.exit_code() as i32).unwrap_or(255);
            *p.exit.lock().unwrap() = Some(code);
            PANES.lock().unwrap().remove(&tty);
            // Close ConPTY while the output reader is still draining; otherwise its
            // Arc retains the console forever, waiting for an EOF it prevents.
            let master = p.master.lock().unwrap().take();
            drop(master);
        });
        Ok(pane)
    }
    pub async fn input(&self, bytes: &[u8]) -> Result<()> {
        let write = self.write.clone();
        let bytes = bytes.to_vec();
        tokio::task::spawn_blocking(move || write.lock().unwrap().write_all(&bytes))
            .await
            .map_err(|e| AppError::OwnedPty(e.to_string()))??;
        Ok(())
    }
    /// A redraw of the screen this instant plus every byte after it, under one lock.
    pub fn attach(&self) -> (Vec<u8>, broadcast::Receiver<Vec<u8>>) {
        let emu = self.emu();
        let rx = match &emu.tap {
            Some(tap) => tap.subscribe(),
            None => broadcast::channel(1).1,
        };
        let screen = emu.parser.screen();
        let mut snap = Vec::new();
        // vt100 redraws the current grid but never says which one it is.
        if screen.alternate_screen() {
            snap.extend_from_slice(b"\x1b[?1049h");
        }
        snap.extend_from_slice(&screen.state_formatted());
        (snap, rx)
    }

    pub fn shell_id(&self) -> Option<&str> {
        self.shell_id.as_deref()
    }

    /// `(rows, cols)` of the emulator, which is the pty's size too.
    pub fn size(&self) -> (u16, u16) {
        self.emu().parser.screen().size()
    }

    /// The first non-blank line, to tell kept shells apart in a list.
    pub fn first_line(&self) -> String {
        let emu = self.emu();
        let screen = emu.parser.screen();
        let first = screen
            .rows(0, screen.size().1)
            .map(|r| r.trim_end().to_string())
            .find(|r| !r.is_empty());
        first.unwrap_or_default()
    }

    /// Resize ConPTY and its emulator together.
    pub async fn resize(&self, rows: u16, cols: u16) -> Result<()> {
        let _change = self.size_change.lock().await;
        self.resize_locked(rows, cols).await
    }

    async fn resize_locked(&self, rows: u16, cols: u16) -> Result<()> {
        let (rows, cols) = sane_size(rows, cols);
        self.master
            .lock()
            .unwrap()
            .as_ref()
            .ok_or_else(|| AppError::OwnedPty("pane has exited".into()))?
            .resize(portable_pty::PtySize {
                rows,
                cols,
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|e| AppError::OwnedPty(e.to_string()))?;
        self.emu().parser.screen_mut().set_size(rows, cols);
        Ok(())
    }

    /// Terminate the owned process; its waiter removes it from the registry.
    pub fn hangup(&self) -> Result<()> {
        self.job.terminate().map_err(AppError::Io)
    }

    pub fn scrollback_now(&self, lines: usize) -> String {
        let mut emu = self.emu();
        let screen = emu.parser.screen_mut();
        let keep = screen.scrollback();
        let (rows, cols) = screen.size();
        let rows = usize::from(rows);
        screen.set_scrollback(usize::MAX);
        let mut off = screen.scrollback();
        let mut out: Vec<String> = Vec::new();
        // vt100 shows history only through the viewport offset: one page at a time.
        loop {
            screen.set_scrollback(off);
            let take = if off == 0 { rows } else { off.min(rows) };
            out.extend(
                screen
                    .rows(0, cols)
                    .take(take)
                    .map(|r| r.trim_end().to_string()),
            );
            if off == 0 {
                break;
            }
            off -= take;
        }
        screen.set_scrollback(keep);
        drop(emu);
        crate::util::tail_lines(&out.join("\n"), lines)
    }

    /// The slave path, `/dev/ttys004`.
    pub fn tty_path(&self) -> &str {
        &self.tty
    }

    pub fn pid(&self) -> i32 {
        self.pid
    }

    pub fn exit_code(&self) -> Option<i32> {
        *self.exit.lock().unwrap()
    }
}

impl OwnedPane {
    /// The configured Windows shell.
    pub async fn title(&self) -> String {
        "PowerShell".into()
    }

    /// The bytes a named key becomes on this pane, which depends on whether
    /// its program turned on application-cursor mode.
    pub fn key_bytes_for(&self, key: &str) -> Option<Vec<u8>> {
        if !matches!(key, "up" | "down" | "right" | "left") {
            let seq = crate::util::key_bytes(key)?;
            return Some(seq.as_bytes().to_vec());
        }
        // A TUI that turned on application-cursor mode expects SS3 (`ESC O A`)
        // and reads the CSI spelling as a literal Escape plus letters.
        let app = self.emu().parser.screen().application_cursor();
        let intro: &[u8] = if app { b"\x1bO" } else { b"\x1b[" };
        let final_byte = match key {
            "up" => b'A',
            "down" => b'B',
            "right" => b'C',
            "left" => b'D',
            _ => return None,
        };
        Some([intro, &[final_byte]].concat())
    }

    pub async fn send_command(&self, command: &str) -> Result<()> {
        let mut line = command.as_bytes().to_vec();
        line.push(b'\r');
        self.input(&line).await
    }

    pub async fn send_key(&self, key: &str) -> Result<()> {
        let seq = self
            .key_bytes_for(key)
            .ok_or_else(|| AppError::Unsupported(format!("key {key}")))?;
        self.input(&seq).await
    }

    /// Move the viewport by `lines`, positive back into the scrollback.
    pub fn scroll(&self, lines: i32) {
        let mut emu = self.emu();
        let at = emu.parser.screen().scrollback() as i64;
        let want = (at + i64::from(lines)).max(0);
        emu.parser.screen_mut().set_scrollback(want as usize);
    }
}

// A job owns the entire process tree and is closed by Windows even if the gateway crashes.
pub(crate) struct Job(std::os::windows::io::OwnedHandle);
impl Job {
    pub(crate) fn for_process(process: std::os::windows::io::RawHandle) -> std::io::Result<Self> {
        use std::os::windows::io::{AsRawHandle, FromRawHandle};
        use windows_sys::Win32::System::JobObjects::*;
        unsafe {
            let h = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if h.is_null() {
                return Err(std::io::Error::last_os_error());
            }
            let job = Self(std::os::windows::io::OwnedHandle::from_raw_handle(h));
            let mut limits = std::mem::zeroed::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>();
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if SetInformationJobObject(
                h,
                JobObjectExtendedLimitInformation,
                (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of_val(&limits) as u32,
            ) == 0
            {
                return Err(std::io::Error::last_os_error());
            }
            if AssignProcessToJobObject(job.0.as_raw_handle(), process) == 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(job)
        }
    }
    fn terminate(&self) -> std::io::Result<()> {
        use std::os::windows::io::AsRawHandle;
        unsafe {
            if windows_sys::Win32::System::JobObjects::TerminateJobObject(self.0.as_raw_handle(), 1)
                == 0
            {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(())
            }
        }
    }
}
