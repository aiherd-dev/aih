use crate::error::Result;
use std::io::Write;
use std::os::fd::IntoRawFd;
use std::os::unix::net::UnixDatagram;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::Mutex;

pub struct Raw {
    saved: libc::termios,
    raw: libc::termios,
    alt: bool,
    paste: bool,
}

struct Live {
    cooked: libc::termios,
    guards: usize,
    actions: Vec<(i32, libc::sigaction)>,
}

impl Drop for Live {
    fn drop(&mut self) {
        for (signal, previous) in &self.actions {
            unsafe { libc::sigaction(*signal, previous, std::ptr::null_mut()) };
        }
    }
}

fn restore_input(live: &Option<Live>) -> bool {
    if let Some(state) = live {
        let _ = set_mode(&state.cooked);
    }
    live.is_some()
}

static LIVE: Mutex<Option<Live>> = Mutex::new(None);
static SIGNAL_FD: AtomicI32 = AtomicI32::new(-1);
static SIGNAL_PID: AtomicI32 = AtomicI32::new(0);
const RESET: &[u8] = b"\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1006l\x1b[?2004l\x1b[?1004l\x1b[=0u\x1b[0m\x1b[?25h\x1b[?1049l\x1b[=0u";

// The worker owns restoration so a signal on an I/O thread can't race
// tcsetattr, and a signal interrupting the terminal thread never needs its lock.
extern "C" fn killed(signal: libc::c_int) {
    let saved_errno = errno::errno();
    let byte = signal as u8;
    let fd = SIGNAL_FD.load(Ordering::Acquire);
    unsafe {
        // Between fork and exec a pager child still has our dispositions and fd.
        if libc::getpid() != SIGNAL_PID.load(Ordering::Relaxed) {
            libc::_exit(128 + signal);
        }
        libc::write(fd, (&byte as *const u8).cast(), 1);
    }
    errno::set_errno(saved_errno);
}

// Called with LIVE locked. The nonblocking sender stays open for the lifetime
// of this process, including a handler already in flight when the last guard drops.
fn start_signal_worker() -> std::io::Result<()> {
    if SIGNAL_FD.load(Ordering::Relaxed) != -1 {
        return Ok(());
    }
    let (sender, receiver) = UnixDatagram::pair()?;
    sender.set_nonblocking(true)?;
    std::thread::Builder::new()
        .name("pane-signals".into())
        .spawn(move || {
            let mut signal = [0u8];
            loop {
                match receiver.recv(&mut signal) {
                    Ok(1) => break,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    _ => return,
                }
            }
            // Restore stdin before waiting for a renderer which may be stalled on stdout.
            let was_live = restore_input(&LIVE.lock().unwrap_or_else(|e| e.into_inner()));
            let mut output = std::io::stdout().lock();
            let live = LIVE.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            if restore_input(&live) || was_live {
                let _ = output.write_all(RESET);
                let _ = output.flush();
            }
            // Hold both locks through exit: no guard can re-enter raw or repaint.
            unsafe { libc::_exit(128 + i32::from(signal[0])) };
        })?;
    SIGNAL_PID.store(unsafe { libc::getpid() }, Ordering::Relaxed);
    SIGNAL_FD.store(sender.into_raw_fd(), Ordering::Release);
    Ok(())
}

impl Raw {
    pub fn enter(alt: bool) -> Result<Raw> {
        let mut live = LIVE.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut t: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(libc::STDIN_FILENO, &mut t) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let saved = t;
        unsafe {
            libc::cfmakeraw(&mut t);
        }
        if live.is_none() {
            start_signal_worker()?;
            let mut state = Live {
                cooked: saved,
                guards: 0,
                actions: Vec::new(),
            };
            let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
            action.sa_sigaction = killed as *const () as libc::sighandler_t;
            action.sa_flags = libc::SA_RESTART;
            unsafe { libc::sigfillset(&mut action.sa_mask) };
            for signal in [libc::SIGTERM, libc::SIGHUP] {
                let mut previous = unsafe { std::mem::zeroed() };
                if unsafe { libc::sigaction(signal, &action, &mut previous) } != 0 {
                    return Err(std::io::Error::last_os_error().into());
                }
                state.actions.push((signal, previous));
            }
            *live = Some(state);
        }
        live.as_mut().unwrap().guards += 1;
        drop(live);
        // The guard must exist before any fallible output changes the display.
        let raw = Raw {
            saved,
            raw: t,
            alt,
            paste: false,
        };
        raw.raw()?;
        if alt {
            crate::cli_print!("\x1b[?1049h\x1b[?25l")?;
            std::io::stdout().flush()?;
        }
        Ok(raw)
    }

    pub fn bracketed_paste(&mut self) -> Result<()> {
        self.paste = true;
        crate::cli_print!("\x1b[?2004h")?;
        std::io::stdout().flush()?;
        Ok(())
    }

    pub fn cooked(&self) -> Result<()> {
        let _live = LIVE.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        set_mode(&self.saved)
    }

    pub fn raw(&self) -> Result<()> {
        let _live = LIVE.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        set_mode(&self.raw)
    }
}

fn set_mode(mode: &libc::termios) -> Result<()> {
    if unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, mode) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

impl Drop for Raw {
    fn drop(&mut self) {
        // Restore input before output: a hung-up display must not leave a
        // separate input terminal raw or cause a second panic during unwind.
        let _ = self.cooked();
        if self.paste {
            let _ = crate::cli_print!("\x1b[?2004l");
        }
        if self.alt {
            let _ = crate::cli_print!("\x1b[?25h\x1b[?1049l");
        }
        let _ = std::io::stdout().flush();
        let mut live = LIVE.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let state = live.as_mut().unwrap();
        state.guards -= 1;
        if state.guards == 0 {
            *live = None;
        }
    }
}

// Not std's stdin: its buffer hides input from the poll in `readable`.
pub fn read_stdin(buf: &mut [u8]) -> std::io::Result<usize> {
    loop {
        let n = unsafe { libc::read(libc::STDIN_FILENO, buf.as_mut_ptr().cast(), buf.len()) };
        if n >= 0 {
            return Ok(n as usize);
        }
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

pub fn readable(timeout_ms: i32) -> bool {
    let mut fds = libc::pollfd {
        fd: libc::STDIN_FILENO,
        events: libc::POLLIN,
        revents: 0,
    };
    unsafe { libc::poll(&mut fds, 1, timeout_ms) > 0 }
}

/// (rows, cols) of the terminal on stdout.
pub fn size() -> (u16, u16) {
    let mut w: libc::winsize = unsafe { std::mem::zeroed() };
    if unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut w) } == 0
        && w.ws_row > 0
        && w.ws_col > 0
    {
        (w.ws_row, w.ws_col)
    } else {
        (24, 80)
    }
}

pub fn fit(chars: impl Iterator<Item = char>, width: usize) -> String {
    let mut used = 0;
    chars
        .take_while(|c| {
            used += unicode_width::UnicodeWidthChar::width(*c).unwrap_or(0);
            used <= width
        })
        .collect()
}

pub fn clip(s: &str, width: usize) -> String {
    fit(crate::util::terminal_label(s).chars(), width)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, Read};

    #[test]
    fn stdin_poll_fixture() {
        if std::env::var("AIH_STDIN_TEST").is_err() {
            return;
        }
        let (mut total, mut buf) = (0, [0u8; 100]);
        while readable(300) {
            match read_stdin(&mut buf).unwrap() {
                0 => break,
                n => total += n,
            }
        }
        crate::cli_eprintln!("read {total}").unwrap();
        std::process::exit(0);
    }

    #[test]
    fn a_poll_sees_what_a_short_read_left_behind() {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "pane_cli::term::tests::stdin_poll_fixture",
                "--nocapture",
            ])
            .env("AIH_STDIN_TEST", "1")
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut keyboard = child.stdin.take().unwrap();
        keyboard.write_all(&[b'x'; 3000]).unwrap();
        let mut report = String::new();
        std::io::BufReader::new(child.stderr.take().unwrap())
            .read_line(&mut report)
            .unwrap();
        drop(keyboard);
        child.wait().unwrap();
        assert_eq!(report.trim(), "read 3000");
    }

    #[test]
    fn clip_counts_cells_and_escapes_controls() {
        assert_eq!(clip("日本語abc", 5), "日本");
        assert_eq!(clip("📄 RFC", 4), "📄 R");
        assert_eq!(clip("שלום", 3), "שלו");
        let clipped = clip("cmd \x1b]52;c;x\x07\nnext", 40);
        assert!(!clipped.chars().any(char::is_control));
        assert!(clipped.starts_with("cmd \\u{1b}]52;c;x"));
    }

    use std::os::fd::{AsRawFd, FromRawFd};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    #[test]
    fn raw_stdout_failure_fixture() {
        let Ok(mode) = std::env::var("AIH_RAW_TEST_MODE") else {
            return;
        };
        if mode == "killed" || mode == "left" {
            let raw = Raw::enter(true).unwrap();
            let _raw = (mode == "killed").then_some(raw);
            crate::cli_eprintln!("ready").unwrap();
            std::thread::sleep(Duration::from_secs(30));
        } else if mode == "reentry" {
            extern "C" fn previous(_: libc::c_int) {}
            let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
            action.sa_sigaction = previous as *const () as libc::sighandler_t;
            unsafe {
                libc::sigemptyset(&mut action.sa_mask);
                libc::sigaddset(&mut action.sa_mask, libc::SIGUSR1);
                assert_eq!(
                    libc::sigaction(libc::SIGTERM, &action, std::ptr::null_mut()),
                    0
                );
            }
            let saved = attrs(libc::STDIN_FILENO);
            let mut first = saved;
            first.c_lflag ^= libc::ECHO;
            set_mode(&first).unwrap();
            {
                let _outer = Raw::enter(false).unwrap();
                let _inner = Raw::enter(false).unwrap();
            }
            let mut restored: libc::sigaction = unsafe { std::mem::zeroed() };
            unsafe {
                assert_eq!(
                    libc::sigaction(libc::SIGTERM, std::ptr::null(), &mut restored),
                    0
                );
                assert_eq!(libc::sigismember(&restored.sa_mask, libc::SIGUSR1), 1);
            }
            assert_eq!(restored.sa_sigaction, action.sa_sigaction);
            assert_eq!(
                restored.sa_flags & libc::SA_RESTART,
                action.sa_flags & libc::SA_RESTART
            );
            set_mode(&saved).unwrap();
            let raw = Raw::enter(true).unwrap();
            raw.cooked().unwrap();
            // Deliver HUP on another thread while this one is changing the
            // mode. The queued cleanup must wait and restore the new baseline.
            let mut painting = std::io::stdout().lock();
            let changing = LIVE.lock().unwrap();
            std::thread::spawn(|| assert_eq!(unsafe { libc::raise(libc::SIGHUP) }, 0))
                .join()
                .unwrap();
            set_mode(&raw.raw).unwrap();
            crate::cli_eprintln!("ready").unwrap();
            std::io::stdin().read_exact(&mut [0u8; 1]).unwrap();
            drop(changing);
            let deadline = Instant::now() + Duration::from_secs(3);
            while attrs(libc::STDIN_FILENO).c_lflag & libc::ICANON == 0 {
                assert!(
                    Instant::now() < deadline,
                    "raw input while waiting for a renderer"
                );
                std::thread::yield_now();
            }
            painting.write_all(b"last repaint\x1b[?25l").unwrap();
            painting.flush().unwrap();
            drop(painting);
            std::thread::sleep(Duration::from_secs(30));
        } else if mode == "enter" {
            crate::cli_eprintln!("ready").unwrap();
            let mut line = String::new();
            std::io::stdin().read_line(&mut line).unwrap();
            assert!(Raw::enter(true).is_err());
        } else {
            let mut raw = Raw::enter(true).unwrap();
            raw.bracketed_paste().unwrap();
            crate::cli_eprintln!("ready").unwrap();
            std::io::stdin().read_exact(&mut [0u8; 1]).unwrap();
            assert!(crate::cli_print!("redraw")
                .and_then(|_| std::io::stdout().flush())
                .is_err());
            if mode == "unwind" {
                std::panic::set_hook(Box::new(|_| {}));
                assert!(std::panic::catch_unwind(move || {
                    let _raw = raw;
                    panic!("original failure");
                })
                .is_err());
            } else {
                drop(raw);
            }
        }
        // Do not let the test runner print its result to the hung-up output.
        std::process::exit(0);
    }

    fn pty() -> (std::fs::File, std::fs::File) {
        let (mut master, mut slave) = (-1, -1);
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
            0
        );
        for fd in [master, slave] {
            assert_eq!(
                unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) },
                0
            );
        }
        unsafe {
            (
                std::fs::File::from_raw_fd(master),
                std::fs::File::from_raw_fd(slave),
            )
        }
    }

    fn attrs(fd: i32) -> libc::termios {
        let mut term = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::tcgetattr(fd, &mut term) }, 0);
        term
    }

    struct Child(std::process::Child);
    impl Drop for Child {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    fn a_killed_pane_leaves_the_terminal_cooked() {
        killed("killed", Some(128 + libc::SIGTERM));
        killed("left", None);
        killed("reentry", Some(128 + libc::SIGHUP));
    }

    fn killed(mode: &str, code: Option<i32>) {
        let (mut input, input_slave) = pty();
        let (mut output, output_slave) = pty();
        let _open = output_slave.try_clone().unwrap();
        let flags = unsafe { libc::fcntl(output.as_raw_fd(), libc::F_GETFL) };
        unsafe { libc::fcntl(output.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) };
        let saved = attrs(input_slave.as_raw_fd());
        let mut child = Child(
            Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "pane_cli::term::tests::raw_stdout_failure_fixture",
                    "--nocapture",
                ])
                .env("AIH_RAW_TEST_MODE", mode)
                .stdin(Stdio::from(input_slave.try_clone().unwrap()))
                .stdout(Stdio::from(output_slave))
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let mut ready = String::new();
        std::io::BufReader::new(child.0.stderr.take().unwrap())
            .read_line(&mut ready)
            .unwrap();
        assert_eq!(ready.trim(), "ready");
        if code.is_some() {
            assert_ne!(attrs(input_slave.as_raw_fd()).c_lflag, saved.c_lflag);
        }
        if mode == "reentry" {
            input.write_all(b"x").unwrap();
        } else {
            assert_eq!(unsafe { libc::kill(child.0.id() as i32, libc::SIGTERM) }, 0);
        }
        assert_eq!(child.0.wait().unwrap().code(), code, "{mode}");
        let restored = attrs(input_slave.as_raw_fd());
        assert_eq!(restored.c_lflag, saved.c_lflag);
        assert_eq!(restored.c_iflag, saved.c_iflag);
        if code.is_none() {
            return;
        }
        let (mut seen, mut buf) = (Vec::new(), [0u8; 256]);
        while let Ok(n @ 1..) = output.read(&mut buf) {
            seen.extend_from_slice(&buf[..n]);
        }
        let seen = String::from_utf8_lossy(&seen);
        assert!(seen.ends_with("\x1b[?1049l\x1b[=0u"), "{seen:?}");
        if mode == "reentry" {
            assert!(seen.contains("last repaint\x1b[?25l"), "{seen:?}");
        }
    }

    #[test]
    fn stdout_hangup_restores_input_after_enter_draw_and_unwind_failure() {
        for mode in ["enter", "draw", "unwind"] {
            let (mut input, input_slave) = pty();
            let (output, output_slave) = pty();
            let saved = attrs(input_slave.as_raw_fd());
            let mut child = Child(
                Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "pane_cli::term::tests::raw_stdout_failure_fixture",
                        "--nocapture",
                    ])
                    .env("AIH_RAW_TEST_MODE", mode)
                    .stdin(Stdio::from(input_slave.try_clone().unwrap()))
                    .stdout(Stdio::from(output_slave))
                    .stderr(Stdio::piped())
                    .spawn()
                    .unwrap(),
            );
            let stderr = child.0.stderr.take().unwrap();
            let (tx, rx) = std::sync::mpsc::channel();
            let reader = std::thread::spawn(move || {
                for line in std::io::BufReader::new(stderr).lines() {
                    if let Ok(line) = line {
                        let _ = tx.send(line);
                    }
                }
            });
            assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), "ready");
            drop(output);
            input
                .write_all(if mode == "enter" { b"x\n" } else { b"x" })
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            let status = loop {
                if let Some(status) = child.0.try_wait().unwrap() {
                    break status;
                }
                assert!(Instant::now() < deadline, "{mode}: child did not exit");
                std::thread::sleep(Duration::from_millis(10));
            };
            reader.join().unwrap();
            assert!(
                status.success(),
                "{mode}: {status}; {:?}",
                rx.try_iter().collect::<Vec<_>>()
            );
            let restored = attrs(input_slave.as_raw_fd());
            assert_eq!(restored.c_iflag, saved.c_iflag, "{mode}");
            assert_eq!(restored.c_oflag, saved.c_oflag, "{mode}");
            assert_eq!(restored.c_cflag, saved.c_cflag, "{mode}");
            assert_eq!(restored.c_lflag, saved.c_lflag, "{mode}");
            assert_eq!(restored.c_cc, saved.c_cc, "{mode}");
        }
    }
}
