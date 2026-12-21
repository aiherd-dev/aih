//! Terminal backend contract shared by the Unix and Windows sidecars.
use crate::error::{AppError, Result};
use async_trait::async_trait;

/// How long typed text settles before its Enter, on every backend. codex reads
/// an Enter arriving on the heels of text as part of a paste
/// (`tui/src/bottom_pane/paste_burst.rs`) and inserts a newline instead of
/// submitting. Its window is not documented, hence the knob.
pub fn enter_delay() -> std::time::Duration {
    std::time::Duration::from_millis(
        std::env::var("AIH_ENTER_DELAY_MS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(1_000),
    )
}

/// The device's mtime as unix nanoseconds, `None` when it cannot be statted.
pub fn device_stamp(path: &str) -> Option<u64> {
    let m = std::fs::metadata(crate::pane_id::device_path(path).as_ref())
        .and_then(|m| m.modified())
        .ok()?;
    m.duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_nanos() as u64)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Color {
    #[default]
    Default,
    Idx(u8),
    Rgb(u8, u8, u8),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sgr {
    pub fg: Color,
    pub bg: Color,
    pub bold: bool,
    pub faint: bool,
    pub italic: bool,
    pub underline: bool,
    pub inverse: bool,
    pub strikethrough: bool,
}

impl Sgr {
    fn codes(&self) -> String {
        let mut out = String::from("0");
        for (on, code) in [
            (self.bold, "1"),
            (self.faint, "2"),
            (self.italic, "3"),
            (self.underline, "4"),
            (self.inverse, "7"),
            (self.strikethrough, "9"),
        ] {
            if on {
                out.push(';');
                out.push_str(code);
            }
        }
        push_color(&mut out, self.fg, 38);
        push_color(&mut out, self.bg, 48);
        out
    }
}

fn push_color(out: &mut String, color: Color, base: u8) {
    use std::fmt::Write as _;
    let _ = match color {
        Color::Default => Ok(()),
        Color::Idx(i) => write!(out, ";{base};5;{i}"),
        Color::Rgb(r, g, b) => write!(out, ";{base};2;{r};{g};{b}"),
    };
}

pub fn sgr_line<'a>(runs: impl IntoIterator<Item = (Sgr, &'a str)>) -> String {
    let mut out = String::new();
    let mut current = Sgr::default();
    for (style, text) in runs {
        if text.is_empty() {
            continue;
        }
        if style != current {
            out.push_str("\x1b[");
            out.push_str(&style.codes());
            out.push('m');
            current = style;
        }
        out.push_str(text);
    }
    if current != Sgr::default() {
        out.push_str("\x1b[0m");
    }
    out
}
pub const COLOR_SET: u32 = 1 << 24;

const XTERM16: [u32; 16] = [
    0x000000, 0xcd0000, 0x00cd00, 0xcdcd00, 0x0000ee, 0xcd00cd, 0x00cdcd, 0xe5e5e5, 0x7f7f7f,
    0xff0000, 0x00ff00, 0xffff00, 0x5c5cff, 0xff00ff, 0x00ffff, 0xffffff,
];

fn xterm_rgb(index: u8) -> u32 {
    match index {
        0..=15 => XTERM16[usize::from(index)],
        16..=231 => {
            let n = u32::from(index - 16);
            let level = |v: u32| if v == 0 { 0 } else { 55 + 40 * v };
            (level(n / 36) << 16) | (level(n / 6 % 6) << 8) | level(n % 6)
        }
        _ => {
            let gray = 8 + 10 * (u32::from(index) - 232);
            (gray << 16) | (gray << 8) | gray
        }
    }
}

fn wire_color(color: vt100::Color) -> u32 {
    match color {
        vt100::Color::Default => 0,
        vt100::Color::Idx(index) => COLOR_SET | xterm_rgb(index),
        vt100::Color::Rgb(r, g, b) => {
            COLOR_SET | (u32::from(r) << 16) | (u32::from(g) << 8) | u32::from(b)
        }
    }
}

fn line_runs(line: &str) -> Option<(String, Vec<u32>)> {
    let cols = u16::try_from(line.chars().count() * 2 + 2).ok()?;
    let mut parser = vt100::Parser::new(2, cols, 0);
    parser.process(line.as_bytes());
    let screen = parser.screen();
    let mut cells: Vec<(&str, [u32; 3])> = Vec::new();
    for col in 0..cols {
        let Some(cell) = screen.cell(0, col) else {
            break;
        };
        if cell.is_wide_continuation() {
            continue;
        }
        let flags = u32::from(cell.bold())
            | u32::from(cell.italic()) << 1
            | u32::from(cell.dim()) << 2
            | u32::from(cell.inverse()) << 4
            | u32::from(cell.underline()) << 7;
        let glyph = if cell.has_contents() {
            cell.contents()
        } else {
            " "
        };
        cells.push((
            glyph,
            [
                wire_color(cell.fgcolor()),
                wire_color(cell.bgcolor()),
                flags,
            ],
        ));
    }
    while cells
        .last()
        .is_some_and(|(glyph, style)| *glyph == " " && *style == [0, 0, 0])
    {
        cells.pop();
    }
    let mut text = String::new();
    let mut runs: Vec<u32> = Vec::new();
    for (glyph, style) in cells {
        let len = glyph.chars().count() as u32;
        match runs.len().checked_sub(4) {
            Some(at) if runs[at + 1..] == style => runs[at] += len,
            _ => {
                runs.push(len);
                runs.extend(style);
            }
        }
        text.push_str(glyph);
    }
    Some((text, runs))
}

pub fn ansi_runs(ansi: &str) -> Option<Vec<(String, Vec<u32>)>> {
    ansi.split('\n').map(line_runs).collect()
}

/// A terminal pane that can display content and receive input.
#[async_trait]
pub trait Pane: Send + Sync {
    /// Get the current visible screen content of this pane.
    async fn screen(&self) -> Result<String>;
    /// One line per visible grid row, SGR inline, no style left open at a newline; `screen()` may join wrapped rows.
    /// On demand only, never from the watcher poll: cmux wakes a hibernated agent to answer.
    async fn screen_ansi(&self) -> Result<String> {
        Err(AppError::Unsupported("screen_ansi".into()))
    }
    /// `screen_ansi()` plus the pane's own default foreground and background (`0x01RRGGBB`) when it has a theme.
    async fn screen_colors(&self) -> Result<(String, Option<(u32, u32)>)> {
        Ok((self.screen_ansi().await?, None))
    }

    /// Human-readable title of the pane's tab/session (empty if the backend
    /// doesn't expose one). Default: no title.
    async fn title(&self) -> Result<String> {
        Ok(String::new())
    }

    /// Get the TTY device path (e.g., "/dev/ttys003") for this pane.
    fn tty(&self) -> Result<String>;

    /// A cheap "did anything change?" value the watcher polls once a second,
    /// capturing the screen only when it moves. Default: the tty device's
    /// mtime, which macOS bumps on every write to the tty. A backend with no
    /// device returns its own counter.
    fn change_stamp(&self) -> Option<u64> {
        self.tty().ok().and_then(|p| device_stamp(&p))
    }

    /// The backend dropped this handle (a CDP pane whose editor went away), so a
    /// failed capture means re-resolve, not a capture error.
    fn is_gone(&self) -> bool {
        false
    }

    /// Send a command string to this pane (types the text and presses Enter).
    async fn send_command(&self, command: &str) -> Result<()>;

    /// Send just the Enter key to this pane (no leading text).
    async fn send_enter(&self) -> Result<()> {
        self.send_command("").await
    }

    /// Press a single named key ("up"|"down"|"left"|"right") with NO trailing
    /// Enter. Backends that can't type a lone key keep the default.
    async fn send_key(&self, _key: &str) -> Result<()> {
        Err(AppError::Unsupported("send_key".into()))
    }

    /// Inject a raw mouse escape sequence (SGR 1006, e.g. a wheel tick or a
    /// click) into the pane's input — bytes exactly as given, no trailing
    /// Enter. Reaches the *program*, so it only does something when that
    /// program turned mouse reporting on (agent TUIs do; a bare shell doesn't,
    /// and there the leading ESC lands as an Escape keypress). Backends that
    /// can't pass raw bytes keep the default.
    async fn send_mouse(&self, _seq: &str) -> Result<()> {
        Err(AppError::Unsupported("send_mouse".into()))
    }

    /// Scroll the pane's own viewport by `lines` — positive scrolls up/back
    /// into the scrollback, negative back down toward the live bottom.
    ///
    /// This drives the *terminal's* scrollback the way a physical wheel does;
    /// no bytes reach the program, so unlike [`Pane::send_mouse`] it can never
    /// be misread as keyboard input. The flip side: an alt-screen pane (a TUI
    /// owning the whole screen) has no scrollback to move, so this is a no-op
    /// there and `send_mouse` is the only thing that scrolls it. Backends with
    /// no viewport control keep the default.
    async fn scroll(&self, _lines: i32) -> Result<()> {
        Err(AppError::Unsupported("scroll".into()))
    }

    /// The last `lines` lines of the pane's scrollback plus its screen, read
    /// without moving the viewport.
    async fn scrollback(&self, _lines: usize) -> Result<String> {
        Err(AppError::Unsupported("scrollback".into()))
    }

    /// Bring this pane to the front (app + workspace + pane). Backends without
    /// a GUI to raise keep the default.
    async fn focus(&self) -> Result<()> {
        Err(AppError::Unsupported("focus".into()))
    }
}

/// A terminal multiplexer that manages panes.
pub trait Terminal {
    type Pane: Pane;

    /// Find the pane attached to the given TTY device path.
    fn pane_by_tty(&self, tty: &str) -> Result<Self::Pane>;

    /// Create a new pane and return a handle to it.
    fn create_pane(&self) -> Result<Self::Pane>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sgr_line_merges_equal_runs_and_closes_what_it_opens() {
        let red = Sgr {
            fg: Color::Idx(1),
            bold: true,
            ..Sgr::default()
        };
        let boxed = Sgr {
            bg: Color::Rgb(1, 2, 3),
            ..Sgr::default()
        };
        assert_eq!(
            sgr_line([
                (Sgr::default(), "a"),
                (red, "b"),
                (red, "c"),
                (Sgr::default(), "d"),
                (boxed, "e"),
            ]),
            "a\x1b[0;1;38;5;1mbc\x1b[0md\x1b[0;48;2;1;2;3me\x1b[0m"
        );
        assert_eq!(sgr_line([(Sgr::default(), "plain")]), "plain");
        assert_eq!(sgr_line([(red, "")]), "");
    }

    #[test]
    fn ansi_runs_undoes_sgr_line() {
        let red_bold = Sgr {
            fg: Color::Idx(1),
            bold: true,
            ..Sgr::default()
        };
        let boxed = Sgr {
            bg: Color::Rgb(1, 2, 3),
            inverse: true,
            ..Sgr::default()
        };
        let line = sgr_line([(red_bold, "ab"), (Sgr::default(), " c"), (boxed, "d")]);
        assert_eq!(
            ansi_runs(&line).unwrap(),
            [(
                "ab cd".to_string(),
                vec![
                    2,
                    COLOR_SET | 0xcd0000,
                    0,
                    1,
                    2,
                    0,
                    0,
                    0,
                    1,
                    0,
                    COLOR_SET | 0x010203,
                    16
                ]
            )]
        );
    }

    #[test]
    fn ansi_runs_reads_tmux_partial_resets_and_wide_cells() {
        let rows =
            ansi_runs("\x1b[1m\x1b[31mAA\x1b[0m\n\x1b[31mb\x1b[39m c\n📦x\n   \nplain  ").unwrap();
        assert_eq!(
            rows[0],
            ("AA".to_string(), vec![2, COLOR_SET | 0xcd0000, 0, 1])
        );
        assert_eq!(
            rows[1],
            (
                "b c".to_string(),
                vec![1, COLOR_SET | 0xcd0000, 0, 0, 2, 0, 0, 0]
            )
        );
        assert_eq!(rows[2], ("📦x".to_string(), vec![2, 0, 0, 0]));
        assert_eq!(rows[3], (String::new(), vec![]));
        assert_eq!(rows[4], ("plain".to_string(), vec![5, 0, 0, 0]));
    }

    #[test]
    fn the_256_color_cube_and_grays_resolve() {
        let rows = ansi_runs("\x1b[38;5;196mr\x1b[38;5;244mg\x1b[0m").unwrap();
        assert_eq!(
            rows[0].1,
            vec![1, COLOR_SET | 0xff0000, 0, 0, 1, COLOR_SET | 0x808080, 0, 0]
        );
    }

    struct Bare;

    #[async_trait]
    impl Pane for Bare {
        async fn screen(&self) -> Result<String> {
            Ok(String::new())
        }
        fn tty(&self) -> Result<String> {
            Ok(String::new())
        }
        async fn send_command(&self, _c: &str) -> Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn a_backend_without_colors_says_unsupported() {
        assert!(matches!(
            Bare.screen_ansi().await,
            Err(AppError::Unsupported(_))
        ));
    }
}
