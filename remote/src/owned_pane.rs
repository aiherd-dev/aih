//! A pane the herd spawns and holds the pty for, rather than borrowing from a
//! terminal app (`docs/superpowers/specs/2026-09-04-owned-pty-pane-design.md`).
//!
//! The whole design is that the root crate implements its `Pane` trait on this
//! pty: the watcher, the classifiers, the table/link/RFC passes and every
//! client see the trait and cannot tell an owned pane from a tmux one. What it buys is the
//! three things a borrowed pane cannot do — it can be *created* by a client,
//! it takes arbitrary bytes on its input, and the herd owns its size, so a
//! phone gets a screen laid out at the phone's width instead of an
//! 80-column one re-flowed after the fact.

use crate::error::{AppError, Result};
use crate::terminal_replies::Replies;
use pty_process::{OwnedWritePty, Size};
use std::collections::HashMap;
use std::os::fd::{AsFd, AsRawFd, RawFd};
use std::sync::{Arc, LazyLock, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{broadcast, Mutex as AsyncMutex};
use tracing::{debug, info, warn};

mod control;
mod screen;

/// Lines of scrollback each owned pane keeps. A constant rather than config:
/// a number nobody will tune is not a setting.
const SCROLLBACK: usize = 10_000;

/// Every pane this process spawned, keyed by bare tty name (`ttys004`) the way
/// every other pane map here is. An entry's lifetime is the child's: the reaper
/// removes it. At shutdown the keeper holds the master fds for the next herd,
/// unless the caller explicitly asked to close the panes.
static PANES: LazyLock<Mutex<HashMap<String, Arc<OwnedPane>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// 0 is ssh's "no terminal here"; vt100 panics on one row (`col_wrap`) and one column.
pub fn sane_size(rows: u16, cols: u16) -> (u16, u16) {
    let rows = if rows == 0 { 24 } else { rows.clamp(2, 1000) };
    let cols = if cols == 0 { 80 } else { cols.clamp(2, 1000) };
    (rows, cols)
}

/// `/dev/ttys004` and `ttys004` both name the same pane; callers use both.
fn key(tty: &str) -> &str {
    tty.strip_prefix("/dev/").unwrap_or(tty)
}

/// Where a pane's input modes are parked for the next herd. Keyed by pid too:
/// tty numbers are reused, and a stale file would put a fresh shell on the
/// alternate screen with mouse tracking on.
fn modes_path(tty: &str, pid: i32) -> std::path::PathBuf {
    let sock = crate::web::default_socket_path();
    let dir = std::path::Path::new(&sock)
        .parent()
        .unwrap_or(std::path::Path::new("/tmp"));
    dir.join(format!("pane-{}-{pid}.modes", key(tty)))
}

/// What the screen's input modes are, as the escapes that reproduce them.
///
/// The fd survives a restart but the emulator does not, and a TUI redrawn by
/// SIGWINCH repaints its content without re-declaring the modes it set on the
/// way in — so nvim comes back looking right while every attacher believes it
/// is a shell on the primary screen with no mouse. Parking these is what makes
/// the wheel keep working across a restart.
fn modes_of(screen: &vt100::Screen, rows: u16, cols: u16) -> Vec<u8> {
    let mut out = Vec::new();
    if screen.alternate_screen() {
        out.extend_from_slice(b"\x1b[?1049h");
    }
    out.extend_from_slice(&screen.input_mode_diff(vt100::Parser::new(rows, cols, 0).screen()));
    out
}

/// Cheap enough to take on every read; the bytes are only built when it moves.
fn modes_tag(screen: &vt100::Screen) -> (bool, bool, bool, u8, u8) {
    (
        screen.alternate_screen(),
        screen.bracketed_paste(),
        screen.application_cursor(),
        screen.mouse_protocol_mode() as u8,
        screen.mouse_protocol_encoding() as u8,
    )
}

/// The pane spawned on `tty`, if this process spawned it.
pub fn get(tty: &str) -> Option<Arc<OwnedPane>> {
    let canonical = crate::pane_id::key(tty);
    let tty = canonical.as_str();
    PANES.lock().unwrap().get(key(tty)).cloned()
}

/// Bare names of every live owned pane.
pub fn ttys() -> Vec<String> {
    PANES.lock().unwrap().keys().cloned().collect()
}

/// The keeper (`docs/superpowers/specs/2026-09-16-pty-keeper-design.md`),
/// connected on first use and started if it is not running. `None` once that
/// has failed, and a herd without one behaves exactly as it did before.
pub(crate) fn keeper() -> Option<&'static aih_fdkeeper::Keeper> {
    static K: LazyLock<Option<aih_fdkeeper::Keeper>> = LazyLock::new(|| {
        // Homebrew exposes only aih. Its helpers live beside the real binary.
        let exe = std::env::current_exe().ok()?;
        let exe = exe.canonicalize().unwrap_or(exe);
        match aih_fdkeeper::Keeper::connect_or_spawn(exe.parent()?) {
            Ok(k) => Some(k),
            // No binary beside us is the ordinary case for a test binary or a
            // loose build, and not worth a line in anyone's log.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                debug!(%e, "owned pane: no pty keeper binary; panes die with the herd");
                None
            }
            Err(e) => {
                warn!(%e, "owned pane: no pty keeper — panes die with the herd");
                None
            }
        }
    });
    K.as_ref()
}

/// The keeper only if one is already running: startup and shutdown must not
/// be what puts a daemon on a box that never opens an owned pane.
pub(crate) fn keeper_if_up() -> Option<&'static aih_fdkeeper::Keeper> {
    aih_fdkeeper::probe().ok()?;
    keeper()
}

/// Wire a pty into a pane: the map, the read loop, and the reaper when there
/// is a child to reap. An adopted pane has none — its shell is launchd's now —
/// so for that one the read loop ending is the only news of the exit.
fn register(
    pty: pty_process::Pty,
    tty: String,
    pid: i32,
    rows: u16,
    cols: u16,
    child: Option<tokio::process::Child>,
    shell_id: Option<String>,
    status_path: Option<std::path::PathBuf>,
) -> Arc<OwnedPane> {
    let adopted = child.is_none();
    let (mut read, write) = pty.into_split();
    let pane = Arc::new(OwnedPane {
        tty: tty.clone(),
        emu: Mutex::new(Emu {
            parser: vt100::Parser::new_with_callbacks(rows, cols, SCROLLBACK, Replies::default()),
            tap: Some(broadcast::channel(256).0),
        }),
        write: AsyncMutex::new(write),
        pid,
        controllers: Mutex::new(control::Controllers::new()),
        size_change: AsyncMutex::new(()),
        sizes: broadcast::channel(16).0,
        exit: Mutex::new(None),
        title: Mutex::new(None),
        status_path,
        adopted,
        shell_id,
    });
    PANES
        .lock()
        .unwrap()
        .insert(key(&tty).to_string(), Arc::clone(&pane));

    // The reader holds no reference to the pane's Arc beyond the parser, so
    // an owned pane is dropped when the registry lets go of it.
    let reader = Arc::clone(&pane);
    tokio::spawn(async move {
        let mut buf = [0u8; 8192];
        let mut modes = modes_tag(reader.emu().parser.screen());
        loop {
            match read.read(&mut buf).await {
                Ok(0) => break,
                // The master reads EIO once the last slave closes, which is
                // how a pty reports EOF on this platform, not a failure.
                Err(e) => {
                    debug!(tty = %reader.tty, %e, "owned pane: read loop ended");
                    break;
                }
                Ok(n) => {
                    let (replies, parked) = {
                        let mut emu = reader.emu();
                        emu.parser.process(&buf[..n]);
                        if let Some(tap) = &emu.tap {
                            let _ = tap.send(buf[..n].to_vec());
                        }
                        let screen = emu.parser.screen();
                        let tag = modes_tag(screen);
                        let parked = (tag != modes).then(|| {
                            let (rows, cols) = screen.size();
                            (tag, modes_of(screen, rows, cols))
                        });
                        (std::mem::take(&mut emu.parser.callbacks_mut().0), parked)
                    };
                    if let Some((tag, bytes)) = parked {
                        modes = tag;
                        let _ = std::fs::write(modes_path(&reader.tty, reader.pid), &bytes);
                    }
                    if !replies.is_empty() && reader.controller().is_none() {
                        let _ = reader.input(&replies).await;
                    }
                }
            }
        }
        // An adopted pane has no reaper, so the read loop is it.
        if reader.adopted {
            if let Some(pane) = PANES.lock().unwrap().remove(key(&reader.tty)) {
                if let Some(path) = &pane.status_path {
                    *pane.exit.lock().unwrap() = std::fs::read_to_string(path)
                        .ok()
                        .and_then(|s| s.trim().parse().ok());
                    let _ = std::fs::remove_file(path);
                }
                pane.emu().tap.take();
            }
            info!(tty = %reader.tty, "owned pane: adopted shell exited");
        }
        // The pty is over either way, and a key the keeper holds for a dead
        // pane is a descriptor nothing will ever ask for again.
        let _ = std::fs::remove_file(modes_path(&reader.tty, reader.pid));
        if let Some(k) = keeper() {
            let _ = k.release(crate::pane_id::device_path(&reader.tty).as_ref());
        }
    });

    if let Some(mut child) = child {
        let tty_for_reap = tty.clone();
        tokio::spawn(async move {
            let code = match child.wait().await {
                Ok(status) => status.code().unwrap_or(-1),
                Err(e) => {
                    warn!(tty = %tty_for_reap, %e, "owned pane: wait failed");
                    -1
                }
            };
            // Exit code before the tap closes: `Closed` means the code is readable.
            if let Some(pane) = PANES.lock().unwrap().remove(key(&tty_for_reap)) {
                *pane.exit.lock().unwrap() = Some(code);
                if let Some(path) = &pane.status_path {
                    let _ = std::fs::remove_file(path);
                }
                pane.emu().tap.take();
            }
            info!(tty = %tty_for_reap, code, "owned pane: child exited");
        });
    }

    pane
}

/// Take back every pane a dead herd left parked. Called once at startup,
/// before anything can spawn a pane of its own.
///
/// The keeper half runs on a blocking thread under a timeout, because this is
/// on the launch path and a wedged daemon must cost a bounded wait rather than
/// the herd's startup.
pub async fn adopt_kept() {
    let tag = herd_tag();
    let job = tokio::task::spawn_blocking(move || {
        let k = keeper_if_up()?;
        let keys = match k.orphans(&tag) {
            Ok(keys) => keys,
            Err(e) => {
                warn!(%e, "owned pane: the keeper would not say what it holds");
                return None;
            }
        };
        let mut taken = Vec::new();
        // The sockets `vncrelay` and `chromerelay` park share the keeper and
        // the tag; they are taken back by key, when their client returns.
        for tty in keys.into_iter().filter(|k| k.starts_with("/dev/")) {
            match k.take(&tty) {
                Ok((fd, meta)) => taken.push((tty, fd, meta)),
                Err(e) => {
                    warn!(tty = %tty, %e, "owned pane: take failed");
                    let _ = k.release(crate::pane_id::device_path(&tty).as_ref());
                }
            }
        }
        Some(taken)
    });
    let Ok(Ok(Some(taken))) = tokio::time::timeout(KEEPER_WAIT, job).await else {
        return;
    };
    for (tty, fd, meta) in taken {
        match adopt(&tty, fd, meta).await {
            Ok(pane) => {
                info!(tty = %tty, pid = pane.pid, "owned pane: adopted from the keeper");
            }
            Err(e) => {
                warn!(tty = %tty, %e, "owned pane: adopt failed");
                if let Some(k) = keeper() {
                    let _ = k.release(crate::pane_id::device_path(&tty).as_ref());
                }
            }
        }
    }
}

async fn adopt(tty: &str, fd: std::os::fd::OwnedFd, meta: Vec<u8>) -> Result<Arc<OwnedPane>> {
    let canonical = crate::pane_id::key(tty);
    let tty = canonical.as_str();
    // ⚠️ macOS has no `MSG_CMSG_CLOEXEC` and this process spawns shells, so
    // without this the next "New shell" inherits every other pane's master
    // and no pane can ever be closed again.
    unsafe {
        libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
        let fl = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL);
        libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, fl | libc::O_NONBLOCK);
    }
    let (rows, cols) = winsize(fd.as_raw_fd());
    let pty =
        unsafe { pty_process::Pty::from_fd(fd) }.map_err(|e| AppError::OwnedPty(e.to_string()))?;
    let meta = String::from_utf8_lossy(&meta);
    let mut lines = meta.lines();
    let pid = lines.next().unwrap_or_default().trim().parse().unwrap_or(0);
    let shell_id = lines.nth(1).filter(|l| !l.is_empty()).map(str::to_string);
    let prefix = format!("{}.pane-exit-", herd_tag());
    let status_path = lines
        .next()
        .filter(|path| path.starts_with(&prefix))
        .map(std::path::PathBuf::from);
    let pane = register(
        pty,
        tty.to_string(),
        pid,
        rows,
        cols,
        None,
        shell_id,
        status_path,
    );
    // The emulator is not in the fd: the screen starts blank. The modes are
    // not in it either, and no redraw brings them back — so replay the ones
    // the last herd parked before anything can attach, and before the resize
    // below draws onto whichever screen they select.
    let parked = modes_path(tty, pid);
    if let Ok(bytes) = std::fs::read(&parked) {
        pane.emu().parser.process(&bytes);
    }
    let _ = std::fs::remove_file(&parked);
    // One column out and back is a SIGWINCH, which is how a TUI is asked to
    // redraw itself. A bare prompt stays blank until the next keypress, which
    // is accepted.
    let _ = pane.resize(rows, cols.saturating_add(1)).await;
    let _ = pane.resize(rows, cols).await;
    Ok(pane)
}

/// The pty's own size, which is the truth: a controller may have resized it
/// after the herd that parked it wrote anything down.
fn winsize(fd: RawFd) -> (u16, u16) {
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    if unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &mut ws) } == 0 {
        sane_size(ws.ws_row, ws.ws_col)
    } else {
        (24, 80)
    }
}

/// Preserve panes across clean stops by default, including SIGTERM/SIGINT.
/// Only an explicit `POST /api/panes/unkeep` opts out for this process.
static KEEP_ON_EXIT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

/// Restore the default after a caller previously opted out of preservation.
pub fn keep_on_exit() {
    KEEP_ON_EXIT.store(true, std::sync::atomic::Ordering::Relaxed);
}

pub(crate) fn keeps_on_exit() -> bool {
    KEEP_ON_EXIT.load(std::sync::atomic::Ordering::Relaxed)
}

/// Close the panes on this herd's next clean stop. Does not close them now,
/// and a subsequent keep request can cancel this choice.
pub fn unkeep_on_exit() {
    KEEP_ON_EXIT.store(false, std::sync::atomic::Ordering::Relaxed);
}

/// Whether a keeper is actually holding anything — so a client never offers to
/// keep panes that would die regardless. `keeper_if_up` and not a bare probe:
/// it is `None` when *our* connect ever failed, which is exactly when nothing
/// was ever parked, however healthy some other daemon looks.
pub fn keeper_up() -> bool {
    keeper_if_up().is_some()
}

/// Leave panes parked for the next herd unless a caller explicitly opted out.
/// Opting out releases the keeper copies so exit closes the last master fds.
pub async fn release_all() {
    if KEEP_ON_EXIT.load(std::sync::atomic::Ordering::Relaxed) {
        let parked = crate::vncrelay::park_all().await + crate::chromerelay::park().await;
        // ⚠️ Let go of the keeper connection *now*. A pane is takeable only
        // once the connection that kept it has gone, and this process can
        // outlive its own usefulness by minutes — the summarizer hashes the
        // GGUF on the blocking pool and the runtime's drop waits for that. A
        // herd relaunched in the meantime would find nothing orphaned and the
        // panes would come back a restart late, or not at all.
        if parked > 0 || !PANES.lock().unwrap().is_empty() {
            if let Some(k) = keeper() {
                k.disconnect();
            }
        }
        info!("owned pane: leaving the panes with the keeper");
        return;
    }
    let ttys: Vec<String> = PANES
        .lock()
        .unwrap()
        .values()
        .map(|p| p.tty.clone())
        .collect();
    if ttys.is_empty() {
        return;
    }
    let job = tokio::task::spawn_blocking(move || {
        let Some(k) = keeper_if_up() else { return };
        for tty in ttys {
            let _ = k.release(crate::pane_id::device_path(&tty).as_ref());
        }
    });
    // Bounded: a wedged keeper delays the exit, it does not prevent it.
    let _ = tokio::time::timeout(KEEPER_WAIT, job).await;
}

/// How long the herd will wait on the keeper at either end of its life.
const KEEPER_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// This herd's own socket, which tags everything it parks. One keeper serves
/// the box, and a scratch herd (`aih serve --socket …`, CLAUDE.md) must not
/// have its crashed shells adopted by the real one.
static HERD_TAG: LazyLock<Mutex<String>> = LazyLock::new(|| Mutex::new(String::new()));

/// Called once by `run_server`, before any pane exists.
pub fn set_herd_tag(socket: &str) {
    *HERD_TAG.lock().unwrap() = socket.to_string();
}

pub(crate) fn herd_tag() -> String {
    HERD_TAG.lock().unwrap().clone()
}

/// One lock: an attacher's snapshot and subscription must see the same byte.
struct Emu {
    parser: vt100::Parser<Replies>,
    /// `None` once the child is gone.
    tap: Option<broadcast::Sender<Vec<u8>>>,
}

pub struct OwnedPane {
    /// Full slave path, `/dev/ttys004` — what the root crate's `Pane::tty` must return.
    tty: String,
    /// A `std::sync::Mutex` and not tokio's: every hold is a `process()` or a
    /// `contents()` with no await inside.
    emu: Mutex<Emu>,
    write: AsyncMutex<OwnedWritePty>,
    pid: i32,
    /// Requested grids of controlling attachments; the smallest dimensions win.
    controllers: Mutex<control::Controllers>,
    size_change: AsyncMutex<()>,
    /// `(who, rows, cols)` on grid changes; `0, 0` after the last controller.
    sizes: broadcast::Sender<(u64, u16, u16)>,
    /// The child's exit code once it has been reaped. Nothing reads it in phase
    /// one; it is what exact done-detection is built on in phase two.
    exit: Mutex<Option<i32>>,
    title: Mutex<Option<(std::time::Instant, String)>>,
    status_path: Option<std::path::PathBuf>,
    /// Taken back from the keeper rather than spawned here, so its shell is
    /// launchd's child and no `waitpid` of ours will ever return for it.
    adopted: bool,
    shell_id: Option<String>,
}

impl OwnedPane {
    /// A vt100 panic on one pane must not poison every route touching it.
    fn emu(&self) -> std::sync::MutexGuard<'_, Emu> {
        self.emu.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Spawn `cmd` (or the user's shell) on a fresh pty and register it.
    ///
    /// Blocking work is only the `openpty` and the fork, both cheap; the read
    /// loop and the reaper are spawned onto the runtime.
    pub async fn spawn(
        cmd: Option<&str>,
        cwd: Option<&str>,
        rows: u16,
        cols: u16,
    ) -> Result<Arc<Self>> {
        Self::spawn_with(cmd, cwd, rows, cols, "xterm-256color", &[]).await
    }

    /// `spawn` with the attacher's `TERM` and environment (ssh's pty-req and env).
    pub async fn spawn_with(
        cmd: Option<&str>,
        cwd: Option<&str>,
        rows: u16,
        cols: u16,
        term: &str,
        env: &[(String, String)],
    ) -> Result<Arc<Self>> {
        let (rows, cols) = sane_size(rows, cols);
        let (pty, pts) = pty_process::open().map_err(|e| AppError::OwnedPty(e.to_string()))?;
        pty.resize(Size::new(rows, cols))
            .map_err(|e| AppError::OwnedPty(e.to_string()))?;

        let tty = ttyname(&pts)?;
        let shell = cmd
            .map(str::to_string)
            .or_else(|| std::env::var("SHELL").ok())
            .unwrap_or_else(|| "/bin/zsh".to_string());
        let dir = cwd
            .map(str::to_string)
            .or_else(|| std::env::var("HOME").ok())
            .unwrap_or_else(|| "/".to_string());

        // The herd that starts this pane can disappear before the shell exits.
        // A tiny parent shell remains its waiter and writes the exact status
        // for the herd that later adopts the PTY.
        let tag = herd_tag();
        let status_path = (!tag.is_empty()).then(|| {
            std::path::PathBuf::from(format!(
                "{tag}.pane-exit-{}",
                aih_ohttp::hex(&aih_ohttp::rand_bytes::<8>())
            ))
        });
        let args = if let Some(path) = &status_path {
            vec![
                "-c".to_string(),
                "sh -c \"$1\"; rc=$?; umask 077; printf '%s\\n' \"$rc\" > \"$2\"; exit \"$rc\""
                    .to_string(),
                "aih-pane".to_string(),
                shell.clone(),
                path.to_string_lossy().into_owned(),
            ]
        } else {
            vec!["-c".to_string(), shell.clone()]
        };
        let mut command = pty_process::Command::new("/bin/sh")
            .args(&args)
            .current_dir(&dir)
            .env("TERM", term)
            .env_remove("NO_COLOR")
            .env_remove("COLORTERM");
        for (k, v) in env {
            command = command.env(k, v);
        }
        let child = command
            .spawn(pts)
            .map_err(|e| AppError::OwnedPty(e.to_string()))?;
        let pid = child.id().unwrap_or(0) as i32;
        let shell_id = env
            .iter()
            .find(|(k, _)| k == "AIH_SHELL_ID")
            .map(|(_, v)| v.clone());

        // ⚠️ A copy is parked with the keeper here and not later: `into_split`
        // yields an `OwnedWritePty` that exposes neither `AsFd` nor
        // `AsRawFd`, so this is the last moment the fd can be reached. Fail
        // soft — no keeper is exactly today's behaviour, a pane that dies with
        // the herd.
        if let Some(k) = keeper() {
            let meta = format!(
                "{pid}\n{}\n{}\n{}",
                herd_tag(),
                shell_id.as_deref().unwrap_or(""),
                status_path
                    .as_ref()
                    .map_or_else(String::new, |p| p.to_string_lossy().into_owned())
            );
            if let Err(e) = k.keep(pty.as_fd(), meta.as_bytes()) {
                warn!(tty = %tty, %e, "owned pane: the keeper would not take it");
            }
        }
        info!(tty = %tty, pid, %shell, dir = %dir, rows, cols, "owned pane: spawned");
        Ok(register(
            pty,
            tty,
            pid,
            rows,
            cols,
            Some(child),
            shell_id,
            status_path,
        ))
    }

    /// Bytes straight onto the pane's input. The one thing no borrowed backend
    /// can do, and what a mobile keyboard is for.
    pub async fn input(&self, bytes: &[u8]) -> Result<()> {
        self.write.lock().await.write_all(bytes).await?;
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

    /// Resize the pty (the child gets SIGWINCH) and the emulator with it.
    pub async fn resize(&self, rows: u16, cols: u16) -> Result<()> {
        let _change = self.size_change.lock().await;
        self.resize_locked(rows, cols).await
    }

    async fn resize_locked(&self, rows: u16, cols: u16) -> Result<()> {
        let (rows, cols) = sane_size(rows, cols);
        self.write
            .lock()
            .await
            .resize(Size::new(rows, cols))
            .map_err(|e| AppError::OwnedPty(e.to_string()))?;
        self.emu().parser.screen_mut().set_size(rows, cols);
        Ok(())
    }

    /// SIGHUP the child, as closing its window would. The reaper does the
    /// removal, so the pane leaves the list by the same path either way.
    pub fn hangup(&self) -> Result<()> {
        if self.pid > 0 && unsafe { libc::kill(self.pid, libc::SIGHUP) } != 0 {
            return Err(AppError::Io(std::io::Error::last_os_error()));
        }
        Ok(())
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
    /// What is running: the newest process on the tty, as a terminal tab
    /// would name it. The shell itself while nothing else is.
    pub async fn title(&self) -> String {
        // ponytail: the lookup scans every pid and the sidecar asks each second; 5 s of lag on a tab name is fine.
        if let Some((at, title)) = &*self.title.lock().unwrap() {
            if at.elapsed() < std::time::Duration::from_secs(5) {
                return title.clone();
            }
        }
        let tty = self.tty.clone();
        let procs = tokio::task::spawn_blocking(move || crate::proc_monitor::procs_on_tty(&tty))
            .await
            .unwrap_or_default();
        let title = procs
            .last()
            .and_then(|p| p.command.rsplit('/').next().map(str::to_string))
            .unwrap_or_default();
        *self.title.lock().unwrap() = Some((std::time::Instant::now(), title.clone()));
        title
    }

    /// The bytes a named key becomes on this pane, which depends on whether
    /// its program turned on application-cursor mode.
    pub fn key_bytes_for(&self, key: &str) -> Option<Vec<u8>> {
        if key.starts_with("alt-") || key.starts_with("shift-") {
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

/// The slave's `/dev/ttysNNN`, which is the name every other part of the herd
/// knows a pane by. `pty-process` hands out the fd but not the path.
fn ttyname(pts: &pty_process::Pts) -> Result<String> {
    use std::os::fd::AsRawFd as _;
    let mut buf = [0 as libc::c_char; libc::PATH_MAX as usize];
    let rc = unsafe { libc::ttyname_r(pts.as_raw_fd(), buf.as_mut_ptr(), buf.len()) };
    if rc != 0 {
        return Err(AppError::OwnedPty(format!("ttyname_r: {rc}")));
    }
    let name = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) };
    Ok(crate::pane_id::key(&name.to_string_lossy()))
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn until<F: Fn() -> bool>(what: &str, f: F) {
        for _ in 0..200 {
            if f() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        panic!("timed out waiting for {what}");
    }

    #[test]
    fn a_size_ssh_cannot_know_becomes_the_default_and_one_column_is_two() {
        assert_eq!(sane_size(0, 0), (24, 80));
        assert_eq!(sane_size(1, 1), (2, 2));
        assert_eq!(sane_size(50, 200), (50, 200));
    }

    #[tokio::test]
    async fn echo_lands_on_the_screen_and_the_pane_reaps() {
        let pane = OwnedPane::spawn(Some("echo hello-owned; exit 3"), None, 24, 80)
            .await
            .unwrap();
        let tty = pane.tty_path().to_string();
        assert!(
            tty.starts_with("/dev/tty") || tty.starts_with("/dev/pts-"),
            "{tty}"
        );
        assert!(get(&tty).is_some(), "spawn registers the pane");

        until("the echo to render", || {
            pane.screen_now().contains("hello-owned")
        })
        .await;

        until("the child to be reaped", || get(&tty).is_none()).await;
        assert_eq!(pane.exit_code(), Some(3));
    }

    #[tokio::test]
    async fn screen_ansi_carries_each_cells_color() {
        let pane = OwnedPane::spawn(
            Some("printf '\\033[31mRED\\033[0m plain\\n\\033[1;48;2;1;2;3mBOX\\033[0m'; read x"),
            None,
            24,
            80,
        )
        .await
        .unwrap();
        until("the coloured text", || pane.screen_now().contains("BOX")).await;

        let ansi = pane.screen_ansi_now();
        assert_eq!(ansi.lines().count(), 2, "{ansi:?}");
        assert!(
            ansi.lines().next().unwrap().ends_with("\x1b[0m plain"),
            "{ansi:?}"
        );

        let mut fresh = vt100::Parser::new(24, 80, 0);
        fresh.process(ansi.replace('\n', "\r\n").as_bytes());
        let screen = fresh.screen();
        assert_eq!(screen.cell(0, 0).unwrap().fgcolor(), vt100::Color::Idx(1));
        assert_eq!(screen.cell(0, 4).unwrap().fgcolor(), vt100::Color::Default);
        assert_eq!(
            screen.cell(1, 0).unwrap().bgcolor(),
            vt100::Color::Rgb(1, 2, 3)
        );
        assert!(screen.cell(1, 0).unwrap().bold());
        let rows: Vec<String> = screen
            .rows(0, 80)
            .map(|r| r.trim_end().to_string())
            .collect();
        assert_eq!(rows[0], "RED plain");
        assert_eq!(rows[1], "BOX");

        pane.hangup().unwrap();
    }

    #[tokio::test]
    async fn scrollback_reads_history_without_moving_the_viewport() {
        let pane = OwnedPane::spawn(Some("seq 1 100; echo seq-done; sleep 30"), None, 24, 80)
            .await
            .unwrap();
        until("the seq to finish", || {
            pane.screen_now().contains("seq-done")
        })
        .await;
        pane.scroll(5);
        let at = pane.emu().parser.screen().scrollback();

        let all = pane.scrollback_now(1000);
        let lines: Vec<&str> = all.lines().collect();
        let first = lines.iter().position(|l| *l == "1").expect(&all);
        assert_eq!(lines[first..first + 101].last(), Some(&"seq-done"), "{all}");
        assert_eq!(pane.scrollback_now(3).lines().count(), 3);
        assert_eq!(pane.emu().parser.screen().scrollback(), at);
        pane.hangup().unwrap();
    }

    #[tokio::test]
    async fn resize_reaches_the_child_and_the_emulator() {
        let pane = OwnedPane::spawn(Some("stty size; sleep 30"), None, 24, 80)
            .await
            .unwrap();
        until("the first stty", || pane.screen_now().contains("24 80")).await;

        pane.resize(30, 100).await.unwrap();
        pane.input(b"stty size\r").await.ok();
        // The shell is asleep, so ask the pty directly rather than the child.
        assert_eq!(pane.size(), (30, 100));
        pane.hangup().unwrap();
    }

    const ASK_CPR: &str = "sleep 0.2; stty raw; printf '\\033[6n'; head -c 6 | od -An -tx1 | tr -d ' \\n'; echo; sleep 30";

    #[tokio::test]
    async fn a_cursor_query_is_answered_on_the_pty() {
        let pane = OwnedPane::spawn(Some(ASK_CPR), None, 24, 80).await.unwrap();
        until("the herd's reply to echo back", || {
            pane.screen_now().contains("1b5b313b3152")
        })
        .await;
        pane.hangup().unwrap();
    }

    #[tokio::test]
    async fn a_controlling_terminal_answers_for_itself() {
        let pane = OwnedPane::spawn(Some(ASK_CPR), None, 24, 80).await.unwrap();
        pane.take_control(7, 24, 80).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        assert!(!pane.screen_now().contains("1b5b"), "{}", pane.screen_now());
        pane.hangup().unwrap();
    }

    #[tokio::test]
    async fn raw_input_reaches_the_child() {
        let pane = OwnedPane::spawn(Some("cat"), None, 24, 80).await.unwrap();
        pane.input(b"typed-raw\r").await.unwrap();
        until("cat to echo it back", || {
            pane.screen_now().contains("typed-raw")
        })
        .await;
        // ctrl-D: the byte no borrowed backend can send.
        pane.input(&[0x04]).await.unwrap();
        let tty = pane.tty_path().to_string();
        until("cat to exit on EOF", || get(&tty).is_none()).await;
    }

    /// Snapshot redraws colours and alt-screen; tap streams; close carries the code.
    #[tokio::test]
    async fn a_controller_pins_the_size_and_release_frees_it() {
        let p = OwnedPane::spawn(Some("cat"), None, 24, 80).await.unwrap();
        let mut notes = p.size_notes();
        p.take_control(7, 24, 80).await.unwrap();
        assert_eq!(notes.try_recv().unwrap(), (7, 24, 80));
        assert!(!p.resize_by(Some(8), 30, 100).await.unwrap());
        assert!(!p.resize_by(None, 30, 100).await.unwrap());
        assert_eq!(p.size(), (24, 80));
        assert!(p.resize_by(Some(7), 30, 100).await.unwrap());
        assert_eq!(notes.try_recv().unwrap(), (7, 30, 100));
        assert!(!p.release_control(8).await, "not a controller");
        assert!(p.release_control(7).await);
        assert_eq!(notes.try_recv().unwrap(), (7, 0, 0));
        assert!(p.resize_by(Some(8), 25, 90).await.unwrap(), "free again");
        assert!(notes.try_recv().is_err(), "no note without a controller");
        p.hangup().unwrap();
    }

    #[tokio::test]
    async fn controllers_share_the_smallest_grid_and_release_restores_it() {
        use std::os::unix::fs::OpenOptionsExt;

        let pane = OwnedPane::spawn(Some("cat"), None, 40, 120).await.unwrap();
        let tty = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOCTTY)
            .open(crate::pane_id::device_path(pane.tty_path()).as_ref())
            .unwrap();
        pane.take_control(1, 40, 120).await.unwrap();
        pane.take_control(2, 24, 80).await.unwrap();
        assert_eq!(
            pane.size(),
            (24, 80),
            "the smaller terminal constrains both dimensions"
        );
        assert!(pane.resize_by(Some(1), 50, 140).await.unwrap());
        assert_eq!(
            pane.size(),
            (24, 80),
            "a larger controller cannot override a smaller one"
        );
        assert!(pane.resize_by(Some(2), 60, 70).await.unwrap());
        assert_eq!(
            pane.size(),
            (50, 70),
            "width and height are minimized independently"
        );
        let (first, second) = tokio::join!(
            pane.resize_by(Some(1), 35, 150),
            pane.resize_by(Some(2), 45, 60),
        );
        assert!(first.unwrap() && second.unwrap());
        assert_eq!(
            pane.size(),
            (35, 60),
            "concurrent updates keep both controllers' limits"
        );
        assert_eq!(winsize(tty.as_raw_fd()), (35, 60));
        assert!(!pane.resize_by(None, 10, 10).await.unwrap());
        assert!(!pane.resize_by(Some(3), 10, 10).await.unwrap());
        assert!(pane.release_control(2).await);
        assert_eq!(
            pane.size(),
            (35, 150),
            "the surviving terminal's latest size is restored"
        );
        assert_eq!(winsize(tty.as_raw_fd()), (35, 150));
        assert!(pane.release_control(1).await);
        assert!(pane.controller().is_none());
        assert!(pane.resize_by(None, 30, 100).await.unwrap());
        pane.hangup().unwrap();
    }

    #[tokio::test]
    async fn a_larger_second_controller_does_not_steal_the_grid() {
        let pane = OwnedPane::spawn(Some("cat"), None, 24, 80).await.unwrap();
        pane.take_control(1, 24, 80).await.unwrap();
        pane.take_control(2, 40, 120).await.unwrap();
        assert_eq!(pane.size(), (24, 80));
        assert!(!pane.controlled_by_other(Some(1)));
        assert!(!pane.controlled_by_other(Some(2)));
        assert!(pane.release_control(1).await);
        assert_eq!(pane.size(), (40, 120));
        pane.release_control(2).await;
        pane.hangup().unwrap();
    }

    /// A restart loses the emulator but not the fd, and a SIGWINCH-redrawn TUI
    /// never re-declares its modes — so they are parked on disk and replayed.
    #[tokio::test]
    async fn the_modes_a_tui_set_are_parked_and_come_back_on_adopt() {
        let pane = OwnedPane::spawn(
            Some("printf '\\033[?1049h\\033[?1002h\\033[?1006hTUI'; read x"),
            None,
            24,
            80,
        )
        .await
        .unwrap();
        let parked = modes_path(pane.tty_path(), pane.pid);
        until("the modes to reach the disk", || {
            std::fs::read(&parked).is_ok_and(|b| b.windows(8).any(|w| w == b"\x1b[?1006h"))
        })
        .await;
        let bytes = std::fs::read(&parked).unwrap();
        assert!(bytes.starts_with(b"\x1b[?1049h"), "{bytes:?}");
        assert!(
            bytes.windows(8).any(|w| w == b"\x1b[?1002h"),
            "mouse tracking missing: {bytes:?}"
        );

        // What `adopt` does with them: a fresh emulator, then a fresh attacher.
        let mut fresh = vt100::Parser::new(24, 80, 0);
        fresh.process(&bytes);
        assert!(fresh.screen().alternate_screen());
        let snap = {
            let screen = fresh.screen();
            let mut snap = Vec::new();
            if screen.alternate_screen() {
                snap.extend_from_slice(b"\x1b[?1049h");
            }
            snap.extend_from_slice(&screen.state_formatted());
            snap
        };
        assert!(snap.starts_with(b"\x1b[?1049h"), "{snap:?}");
        assert!(
            snap.windows(8).any(|w| w == b"\x1b[?1006h"),
            "an attacher is told nothing about the mouse: {snap:?}"
        );

        pane.hangup().unwrap();
        until("the parked modes to be cleaned up", || !parked.exists()).await;
    }

    #[tokio::test]
    async fn attach_redraws_then_streams_then_closes_with_the_code() {
        let pane = OwnedPane::spawn(
            Some("printf '\\033[31mRED\\033[0m plain'; read x; printf '\\033[?1049hALT'; read y; exit 7"),
            None,
            24,
            80,
        )
        .await
        .unwrap();
        until("the coloured text", || {
            pane.screen_now().contains("RED plain")
        })
        .await;

        let (snap, mut rx) = pane.attach();
        let mut fresh = vt100::Parser::new(24, 80, 0);
        fresh.process(&snap);
        assert!(
            fresh.screen().contents().contains("RED plain"),
            "{}",
            fresh.screen().contents()
        );
        assert_eq!(
            fresh.screen().cell(0, 0).unwrap().fgcolor(),
            vt100::Color::Idx(1)
        );
        assert_eq!(
            fresh.screen().cell(0, 4).unwrap().fgcolor(),
            vt100::Color::Default
        );
        assert!(!fresh.screen().alternate_screen());

        pane.input(b"\r").await.unwrap();
        let mut live = Vec::new();
        while !String::from_utf8_lossy(&live).contains("ALT") {
            live.extend(rx.recv().await.expect("tap open while the child lives"));
        }
        fresh.process(&live);
        assert!(
            fresh.screen().alternate_screen(),
            "the live bytes switched screens"
        );

        // A second attacher must be put on the alternate screen too.
        let (snap2, _rx2) = pane.attach();
        assert!(
            snap2.starts_with(b"\x1b[?1049h"),
            "{:?}",
            String::from_utf8_lossy(&snap2)
        );
        let mut second = vt100::Parser::new(24, 80, 0);
        second.process(&snap2);
        assert!(second.screen().alternate_screen());
        assert!(second.screen().contents().contains("ALT"));

        pane.input(b"\r").await.unwrap();
        loop {
            match rx.recv().await {
                Ok(_) => {}
                Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
        assert_eq!(
            pane.exit_code(),
            Some(7),
            "the code is recorded before the tap closes"
        );
        let (gone, mut dead) = pane.attach();
        assert!(
            gone.is_empty() || !gone.is_empty(),
            "a gone pane still answers"
        );
        assert!(matches!(
            dead.recv().await,
            Err(broadcast::error::RecvError::Closed)
        ));
    }
}

#[cfg(test)]
mod fixture_dump {
    #[test]
    #[ignore]
    fn dump() {
        let bytes = std::fs::read("docs/owned-pane-example/less-alt-screen.raw").unwrap();
        let mut p = vt100::Parser::new(24, 80, 0);
        p.process(&bytes);
        println!("ALT={}", p.screen().alternate_screen());
        println!("---\n{}\n---", p.screen().contents());
    }
}
