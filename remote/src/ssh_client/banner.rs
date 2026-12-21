//! A local terminal overlay. The wrapper owns both terminal output and banner
//! drawing; its ProxyCommand only sends status over a private Unix socket.
use std::io::{Read, Write};
use std::os::unix::{fs::DirBuilderExt, net::UnixDatagram};
use std::path::PathBuf;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex, OnceLock,
};
use std::thread::JoinHandle;
use std::time::Duration;

const SOCKET_ENV: &str = "AIH_SSH_BANNER_SOCKET";
const ROWS: usize = 5;
static LOCAL: OnceLock<Arc<Mutex<Display>>> = OnceLock::new();

struct Display {
    parser: vt100::Parser,
    message: Option<String>,
    // Never insert banner escapes into an unfinished terminal escape or UTF-8
    // character. Small partial writes are held until a complete boundary.
    pending: Vec<u8>,
    boundary: Boundary,
}

#[derive(Default)]
struct Boundary {
    escape: u8,
    utf8: u8,
}

impl Boundary {
    fn advance(&mut self, byte: u8) -> bool {
        match self.escape {
            1 => {
                self.escape = match byte {
                    b'[' => 2,
                    b']' | b'P' | b'_' | b'^' | b'X' => 3,
                    0x20..=0x2f => 5,
                    _ => 0,
                }
            }
            2 => {
                if (0x40..=0x7e).contains(&byte) || byte == 0x18 || byte == 0x1a {
                    self.escape = 0
                }
            }
            3 => match byte {
                7 | 0x18 | 0x1a => self.escape = 0,
                0x1b => self.escape = 4,
                _ => {}
            },
            4 => self.escape = if byte == b'\\' { 0 } else { 3 },
            5 => {
                if !(0x20..=0x2f).contains(&byte) {
                    self.escape = 0
                }
            }
            _ => {
                if self.utf8 > 0 && byte & 0xc0 == 0x80 {
                    self.utf8 -= 1;
                } else {
                    self.utf8 = match byte {
                        0xc2..=0xdf => 1,
                        0xe0..=0xef => 2,
                        0xf0..=0xf4 => 3,
                        _ => 0,
                    };
                    if byte == 0x1b {
                        self.escape = 1;
                    }
                }
            }
        }
        self.escape == 0 && self.utf8 == 0
    }
}

impl Display {
    fn new(rows: u16, cols: u16) -> Self {
        Self {
            parser: vt100::Parser::new(rows.max(2), cols.max(2), 0),
            message: None,
            pending: Vec::new(),
            boundary: Boundary::default(),
        }
    }

    fn resize(&mut self) {
        let (rows, cols) = terminal_size();
        if self.parser.screen().size() != (rows, cols) {
            self.parser.screen_mut().set_size(rows, cols);
        }
    }

    fn restore(&self, out: &mut Vec<u8>) {
        // DECSC/DECRC preserve the real cursor, attributes, origin mode and
        // pending wrap. Do not switch screen buffers: TUIs already use them.
        out.extend_from_slice(b"\x1b7\x1b[?6l");
        let screen = self.parser.screen();
        let (rows, cols) = screen.size();
        let mut count = ROWS.min(usize::from(rows));
        // Restore whole wrapped logical lines, including their continuation
        // below the overlay. Positioning every row separately loses wrap flags.
        while count < usize::from(rows) && screen.row_wrapped((count - 1) as u16) {
            count += 1;
        }
        for row in 0..count {
            write!(out, "\x1b[{};1H\x1b[0m\x1b[2K", row + 1).unwrap();
        }
        for (row, contents) in screen.rows_formatted(0, cols).take(count).enumerate() {
            if row == 0 || !screen.row_wrapped((row - 1) as u16) {
                write!(out, "\x1b[{};1H", row + 1).unwrap();
            }
            out.extend_from_slice(b"\x1b[0m");
            out.extend_from_slice(&contents);
        }
        out.extend_from_slice(b"\x1b8");
    }

    fn draw(&self, message: &str, out: &mut Vec<u8>) {
        let (rows, cols) = self.parser.screen().size();
        out.extend_from_slice(b"\x1b7\x1b[?6l");
        for (row, line) in message
            .lines()
            .take(ROWS.min(usize::from(rows)))
            .enumerate()
        {
            // The banner text is diagnostic prose; leave the last column free
            // so it never wraps or scrolls the underlying terminal.
            let text: String = line.chars().take(usize::from(cols - 1)).collect();
            write!(out, "\x1b[{};1H\x1b[0;1;37;41m{text}\x1b[K\x1b[0m", row + 1).unwrap();
        }
        out.extend_from_slice(b"\x1b8");
    }

    fn banner(&mut self, message: Option<&str>) -> Vec<u8> {
        let mut out = Vec::new();
        if self.message.is_some() {
            self.restore(&mut out);
        }
        self.message = message.map(str::to_owned);
        if let Some(message) = message {
            self.draw(message, &mut out);
        }
        out
    }

    fn output(&mut self, bytes: &[u8]) -> Vec<u8> {
        let mut complete = 0;
        for byte in bytes {
            self.pending.push(*byte);
            if self.boundary.advance(*byte) {
                complete = self.pending.len();
            }
        }
        if complete == 0 {
            return Vec::new();
        }
        let remaining = self.pending.split_off(complete);
        let bytes = std::mem::replace(&mut self.pending, remaining);
        let mut out = Vec::new();
        if self.message.is_some() {
            self.restore(&mut out);
        }
        self.parser.process(&bytes);
        out.extend_from_slice(&bytes);
        if let Some(message) = &self.message {
            self.draw(message, &mut out);
        }
        out
    }
}

fn terminal_size() -> (u16, u16) {
    let mut size: libc::winsize = unsafe { std::mem::zeroed() };
    if unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut size) } == 0 {
        (
            if size.ws_row == 0 {
                24
            } else {
                size.ws_row.max(2)
            },
            if size.ws_col == 0 {
                80
            } else {
                size.ws_col.max(2)
            },
        )
    } else {
        (24, 80)
    }
}

fn write_terminal(bytes: &[u8]) {
    let mut stdout = std::io::stdout().lock();
    let _ = stdout.write_all(bytes);
    let _ = stdout.flush();
}

pub(super) fn paint(message: Option<&str>) {
    if let Some(display) = LOCAL.get() {
        let mut display = display.lock().unwrap();
        display.resize();
        write_terminal(&display.banner(message));
    } else if let Some(path) = std::env::var_os(SOCKET_ENV) {
        // The proxy must never paint or mirror its stdout: that is the SSH wire.
        if let Ok(socket) = UnixDatagram::unbound() {
            let _ = socket.send_to(message.unwrap_or("").as_bytes(), path);
        }
    }
}

pub(super) struct Terminal {
    dir: PathBuf,
    socket: PathBuf,
    display: Arc<Mutex<Display>>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl Terminal {
    pub(super) fn new() -> std::io::Result<Self> {
        let dir = std::env::temp_dir().join(format!(
            "ab-{}-{}",
            std::process::id(),
            aih_ohttp::hex(&aih_ohttp::rand_bytes::<4>())
        ));
        std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let socket = dir.join("s");
        let receiver = match UnixDatagram::bind(&socket) {
            Ok(receiver) => receiver,
            Err(e) => {
                let _ = std::fs::remove_dir_all(&dir);
                return Err(e);
            }
        };
        receiver.set_read_timeout(Some(Duration::from_millis(100)))?;
        let (rows, cols) = terminal_size();
        let display = Arc::new(Mutex::new(Display::new(rows, cols)));
        let _ = LOCAL.set(Arc::clone(&display));
        let stop = Arc::new(AtomicBool::new(false));
        let worker = {
            let display = Arc::clone(&display);
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                let mut buffer = [0; 16384];
                while !stop.load(Ordering::Relaxed) {
                    if let Ok(n) = receiver.recv(&mut buffer) {
                        if let Ok(text) = std::str::from_utf8(&buffer[..n]) {
                            let mut display = display.lock().unwrap();
                            display.resize();
                            write_terminal(&display.banner(if text.is_empty() {
                                None
                            } else {
                                Some(text)
                            }));
                        }
                    }
                }
            })
        };
        Ok(Self {
            dir,
            socket,
            display,
            stop,
            worker: Some(worker),
        })
    }

    pub(super) fn configure(&self, command: &mut std::process::Command) {
        command
            .env(SOCKET_ENV, &self.socket)
            .stdout(std::process::Stdio::piped());
    }

    pub(super) fn forward(&self, mut output: std::process::ChildStdout) -> JoinHandle<()> {
        let display = Arc::clone(&self.display);
        std::thread::spawn(move || {
            let mut buffer = [0; 16384];
            while let Ok(n) = output.read(&mut buffer) {
                if n == 0 {
                    break;
                }
                let mut display = display.lock().unwrap();
                display.resize();
                write_terminal(&display.output(&buffer[..n]));
            }
        })
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        paint(None);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_screen(actual: &vt100::Parser, expected: &vt100::Parser) {
        assert_eq!(actual.screen().contents(), expected.screen().contents());
        assert_eq!(
            actual.screen().cursor_position(),
            expected.screen().cursor_position()
        );
        assert_eq!(
            actual.screen().alternate_screen(),
            expected.screen().alternate_screen()
        );
        assert_eq!(
            actual.screen().hide_cursor(),
            expected.screen().hide_cursor()
        );
        assert_eq!(
            actual.screen().attributes_formatted(),
            expected.screen().attributes_formatted()
        );
        for row in 0..12 {
            for col in 0..40 {
                let a = actual.screen().cell(row, col).unwrap();
                let e = expected.screen().cell(row, col).unwrap();
                assert_eq!(
                    (a.contents(), a.fgcolor(), a.bgcolor(), a.bold()),
                    (e.contents(), e.fgcolor(), e.bgcolor(), e.bold()),
                    "cell {row},{col}"
                );
            }
        }
    }

    #[test]
    fn banner_restores_styled_rows_and_live_output_in_both_screen_buffers() {
        for alternate in [false, true] {
            let mut display = Display::new(12, 40);
            let mut actual = vt100::Parser::new(12, 40, 0);
            let mut expected = vt100::Parser::new(12, 40, 0);
            let setup = b"\x1b[2J\x1b[H\x1b[32;1mHeader\x1b[0m\r\nsecond row\r\nthird row\r\nfourth row\r\nfifth row\r\nsixth row\x1b[10;7H";
            let mut send = |bytes: &[u8], display: &mut Display| {
                expected.process(bytes);
                actual.process(&display.output(bytes));
            };
            send(setup, &mut display);
            if alternate {
                send(
                    b"\x1b[?1049h\x1b[HAlternate screen\r\n\x1b[31mred content\x1b[0m\x1b[9;3H",
                    &mut display,
                );
            }
            actual.process(&display.banner(Some(
                "connection stalled\nlast attempt\nreason\nprevious failures\nnext attempt in 1s",
            )));
            assert!(actual.screen().contents().contains("connection stalled"));
            for _ in 0..3 {
                actual.process(&display.banner(Some("connection stalled\nlast attempt\nreason\nprevious failures\nnext attempt in 0.1s")));
            }
            let update = b"\x1b[2;1H\x1b[34mlive update\x1b[0m\x1b[10;7H";
            expected.process(update);
            actual.process(&display.output(update));
            assert!(actual.screen().contents().contains("connection stalled"));
            actual.process(&display.banner(None));
            assert_screen(&actual, &expected);
            if alternate {
                expected.process(b"\x1b[?1049l");
                actual.process(&display.output(b"\x1b[?1049l"));
                assert_screen(&actual, &expected);
            }
        }
    }

    #[test]
    fn banner_stays_at_top_with_application_origin_mode() {
        let mut display = Display::new(12, 40);
        let mut actual = vt100::Parser::new(12, 40, 0);
        let mut expected = vt100::Parser::new(12, 40, 0);
        // A TUI can make cursor coordinates relative to its bottom input
        // region. CUP 1;1 must still paint status at the physical top.
        let setup = b"\x1b[2J\x1b[HHeader\x1b[9;12r\x1b[?6h\x1b[2;3H\x1b[32mPrompt";
        expected.process(setup);
        actual.process(&display.output(setup));
        actual.process(&display.banner(Some("connection stalled")));
        assert_eq!(
            actual.screen().rows(0, 40).next().unwrap(),
            "connection stalled"
        );
        assert!(actual
            .screen()
            .rows(0, 40)
            .nth(9)
            .unwrap()
            .contains("Prompt"));
        actual.process(&display.banner(None));
        assert_screen(&actual, &expected);
        // Removing the overlay must also restore origin mode for the TUI's
        // next cursor movement, not just its visible contents and cursor.
        let update = b"\x1b[3;1Hnext input";
        expected.process(update);
        actual.process(&display.output(update));
        assert_screen(&actual, &expected);
    }

    #[test]
    fn banner_does_not_split_escape_sequences_or_unicode() {
        let mut display = Display::new(12, 40);
        let mut actual = vt100::Parser::new(12, 40, 0);
        let mut expected = vt100::Parser::new(12, 40, 0);
        for bytes in [
            b"\x1b[2J\x1b[HHello\x1b[3".as_slice(),
            b"1m red \xe7",
            b"\x95\x8c\x1b]0;title",
            b"\x1b",
            b"\\ done",
        ] {
            expected.process(bytes);
            actual.process(&display.output(bytes));
            actual.process(&display.banner(Some("stalled")));
            actual.process(&display.banner(None));
        }
        assert_screen(&actual, &expected);
    }

    #[test]
    fn banner_restores_wrapped_rows_and_pending_wrap() {
        let mut display = Display::new(12, 40);
        let mut actual = vt100::Parser::new(12, 40, 0);
        let mut expected = vt100::Parser::new(12, 40, 0);
        let bytes = format!("\x1b[2J\x1b[H{}", "x".repeat(120));
        expected.process(bytes.as_bytes());
        actual.process(&display.output(bytes.as_bytes()));
        actual.process(&display.banner(Some("stalled")));
        actual.process(&display.banner(None));
        expected.process(b"next");
        actual.process(&display.output(b"next"));
        assert_screen(&actual, &expected);
    }
}
