use super::get_json;
use super::term::{clip, Raw};
use crate::access_link::pct;
use crate::relay_client::Dial;
use aih_screen::Table;
use serde_json::Value;
use std::io::Write;

pub enum Item {
    Rfc(u32, Option<String>),
    Table(Table),
    File(String, Option<u64>),
}

#[derive(Default)]
pub struct Bubbles {
    pub head: Vec<String>,
    pub links: Vec<String>,
    pub items: Vec<(String, Item)>,
    pub procs: Vec<String>,
}

pub fn gather(dial: &Dial, name: &str, screen: &str) -> Bubbles {
    let mut b = Bubbles::default();
    let dev = format!("/dev/{name}");
    let summaries = get_json(dial, "/api/summaries");
    if let Some(s) = summaries
        .as_array()
        .into_iter()
        .flatten()
        .find(|s| s["tty"].as_str() == Some(&dev))
    {
        for (label, key) in [
            ("", "topic"),
            ("", "summary"),
            ("waiting for: ", "waiting_for"),
        ] {
            if let Some(t) = s[key].as_str().filter(|t| !t.is_empty()) {
                b.head.push(format!("{label}{t}"));
            }
        }
    }
    for l in aih_screen::detect_links(screen) {
        if !b.links.contains(&l.url) {
            b.links.push(l.url);
        }
    }
    for r in aih_screen::detect_rfcs(screen) {
        let label = match &r.section {
            Some(s) => format!("📄 RFC {} §{s}", r.number),
            None => format!("📄 RFC {}", r.number),
        };
        b.items.push((label, Item::Rfc(r.number, r.section)));
    }
    for t in aih_screen::detect_tables(screen)
        .into_iter()
        .filter(|t| t.confident)
    {
        let first = if t.header.is_empty() {
            t.rows.first()
        } else {
            Some(&t.header)
        };
        let first = first.map(|r| r.join(" | ")).unwrap_or_default();
        let label = format!("💡 table: {first} ({} rows)", t.rows.len());
        b.items.push((label, Item::Table(t)));
    }
    let tty = get_json(dial, &format!("/api/tty/{name}"));
    for f in tty["files"].as_array().into_iter().flatten() {
        if f["dir"].as_bool() == Some(true) {
            continue;
        }
        let (Some(path), rel) = (f["path"].as_str(), f["rel"].as_str()) else {
            continue;
        };
        b.items.push((
            format!("📎 {}", rel.unwrap_or(path)),
            Item::File(path.to_string(), f["line"].as_u64()),
        ));
    }
    let procs = get_json(dial, &format!("/api/tty/{name}/subprocs"));
    for p in procs["procs"].as_array().into_iter().flatten() {
        let depth = p["depth"].as_u64().unwrap_or(0) as usize;
        b.procs.push(format!(
            "⚙ {}{}",
            "  ".repeat(depth),
            p["cmd"].as_str().unwrap_or("")
        ));
    }
    b
}

pub fn render(b: &Bubbles, name: &str, width: usize, height: usize) -> Vec<String> {
    let mut out = vec![format!("\x1b[1m{}\x1b[0m", clip(name, width))];
    out.extend(b.head.iter().map(|h| clip(h, width)));
    out.push(String::new());
    for (i, (label, _)) in b.items.iter().take(9).enumerate() {
        out.push(clip(&format!("{} {label}", i + 1), width));
    }
    if b.items.len() > 9 {
        out.push(format!("  +{} more", b.items.len() - 9));
    }
    let links = b.links.iter().map(|url| {
        format!(
            "\x1b]8;;{}\x1b\\{}\x1b]8;;\x1b\\",
            crate::util::terminal_label(url),
            clip(&format!("🔗 {url}"), width)
        )
    });
    let mut rest: Vec<String> = links
        .chain(b.procs.iter().map(|p| clip(p, width)))
        .collect();
    let room = height.saturating_sub(out.len() + 2).max(1);
    if rest.len() > room {
        let hidden = rest.len() + 1 - room;
        rest.truncate(room - 1);
        rest.push(format!("  +{hidden} more links and processes"));
    }
    if b.items.is_empty() && rest.is_empty() {
        rest.push("no bubbles on this screen".into());
    }
    out.extend(rest);
    out.push(String::new());
    out.push("\x1b[2m1-9 open · h history · f files · q close\x1b[0m".into());
    out
}

pub fn table_text(t: &Table) -> String {
    let all: Vec<&Vec<String>> = std::iter::once(&t.header).chain(&t.rows).collect();
    let cols = all.iter().map(|r| r.len()).max().unwrap_or(0);
    let widths: Vec<usize> = (0..cols)
        .map(|c| {
            all.iter()
                .filter_map(|r| r.get(c))
                .map(|s| s.chars().count())
                .max()
                .unwrap_or(0)
        })
        .collect();
    let mut out = String::new();
    for (n, r) in all.iter().enumerate() {
        let cells: Vec<String> = (0..cols)
            .map(|c| {
                let s = r.get(c).map(String::as_str).unwrap_or("");
                format!("{s:<w$}", w = widths[c])
            })
            .collect();
        out += cells.join(" │ ").trim_end();
        out.push('\n');
        if n == 0 {
            let rule: Vec<String> = widths.iter().map(|w| "─".repeat(*w)).collect();
            out += &rule.join("─┼─");
            out.push('\n');
        }
    }
    out
}

fn rfc_text(dial: &Dial, n: u32, section: Option<&str>) -> String {
    let q = section
        .map(|s| format!("?section={}", pct(s)))
        .unwrap_or_default();
    let v = get_json(dial, &format!("/api/rfc/{n}{q}"));
    if v.is_null() {
        return format!("RFC {n} could not be fetched\n");
    }
    let mut out = format!(
        "RFC {n}: {}\n{}\n\n{}\n",
        v["title"].as_str().unwrap_or(""),
        v["url"].as_str().unwrap_or(""),
        v["abstract"].as_str().unwrap_or("")
    );
    if let Some(t) = v["section_text"].as_str() {
        out += &format!(
            "\n§{} {}\n\n{t}\n",
            section.unwrap_or(""),
            v["section_title"].as_str().unwrap_or("")
        );
    }
    out
}

// The herd serves a 2000-line window centred on the line asked for.
pub(super) fn file_text(path: &str, mut window: impl FnMut(usize) -> Value) -> String {
    let mut lines: Vec<String> = Vec::new();
    let (mut label, mut total) = (path.to_string(), 0);
    loop {
        let v = window(lines.len() + 1001);
        let Some(text) = v["text"].as_str() else {
            break;
        };
        let first = v["first_line"].as_u64().unwrap_or(1) as usize;
        let Some(new) = (lines.len() + 1).checked_sub(first) else {
            break;
        };
        let before = lines.len();
        lines.extend(text.split('\n').skip(new).map(str::to_string));
        total = v["total_lines"].as_u64().unwrap_or(0) as usize;
        label = v["rel"].as_str().unwrap_or(path).to_string();
        if lines.len() >= total || lines.len() == before {
            break;
        }
    }
    if total == 0 {
        return format!("{}: could not be read\n", crate::util::terminal_label(path));
    }
    let count = match lines.len() {
        n if n < total => format!("lines 1-{n} of {total}, the rest could not be read"),
        _ => format!("{total} lines"),
    };
    format!(
        "{} · {count}\n\n{}",
        crate::util::terminal_label(&label),
        lines.join("\n")
    )
}

pub(super) fn file_window(dial: &Dial, endpoint: &str, path: &str, line: usize) -> Value {
    get_json(dial, &format!("{endpoint}?path={}&line={line}", pct(path)))
}

pub fn history(dial: &Dial, name: &str) -> String {
    let doc = super::history_doc(dial, name);
    if doc.is_empty() {
        return format!("no history for {name}\n");
    }
    doc
}

fn pager_command(pager: Option<String>, less: &str) -> String {
    let is_less = |p: &str| {
        let program = p.split_whitespace().next().unwrap_or("");
        program.rsplit('/').next() == Some("less")
    };
    match pager.filter(|p| !p.is_empty()) {
        Some(pager) if is_less(&pager) => format!("{pager} {less}"),
        Some(pager) => pager,
        None => format!("less -R {less}"),
    }
}

extern "C" fn interrupted(_: libc::c_int) {}

fn run_pager(pager: &str, file: &std::path::Path) -> std::io::Result<std::process::ExitStatus> {
    // A handler, never SIG_IGN: the pager would inherit an ignored ctrl-C.
    let handler = interrupted as extern "C" fn(libc::c_int) as libc::sighandler_t;
    let saved = unsafe {
        [
            libc::signal(libc::SIGINT, handler),
            libc::signal(libc::SIGQUIT, handler),
        ]
    };
    let status = std::process::Command::new("sh")
        .args(["-c", &format!("{pager} \"$1\""), "sh"])
        .arg(file)
        .status();
    unsafe {
        libc::signal(libc::SIGINT, saved[0]);
        libc::signal(libc::SIGQUIT, saved[1]);
    }
    status
}

/// Run the pager on `text` with the terminal cooked, then back to raw.
pub fn page(raw: &Raw, text: &str, less: &str) -> crate::error::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::env::temp_dir().join(format!(
        "aih-pane-{}.txt",
        aih_ohttp::hex(&aih_ohttp::rand_bytes::<6>())
    ));
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&file)?
        .write_all(text.as_bytes())?;
    let pager = pager_command(std::env::var("PAGER").ok(), less);
    let result = (|| -> crate::error::Result<()> {
        unsafe {
            libc::tcflush(libc::STDIN_FILENO, libc::TCIFLUSH);
        }
        raw.cooked()?;
        let status = run_pager(&pager, &file);
        raw.raw()?;
        if let Some(code) = status?.code().filter(|c| *c != 0) {
            notice(format!("{pager}: exit status {code}"))?;
        }
        Ok(())
    })();
    let _ = std::fs::remove_file(&file);
    result
}

// ?1049h stays: a pager or a nested picker has just left the alternate screen.
pub const CLEAR: &str = "\x1b[?1049h\x1b[0m\x1b[H\x1b[2J";

const INPUT_MODES_OFF: &str =
    "\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1006l\x1b[?1005l\x1b[?1015l\x1b[?2004l";

pub(super) fn draw(lines: &[String]) -> crate::error::Result<()> {
    crate::cli_print!("{CLEAR}{}", lines.join("\r\n"))?;
    std::io::stdout().flush()?;
    Ok(())
}

/// The bubbles overlay, modal until q / Esc / ctrl-] / b.
pub fn bubbles(dial: &Dial, raw: &Raw, name: &str, screen: &str) -> crate::error::Result<()> {
    let (rows, cols) = super::term::size();
    let width = cols.max(20) as usize - 1;
    draw(&["gathering bubbles…".to_string()])?;
    let b = gather(dial, name, screen);
    let lines = render(&b, name, width, rows as usize);
    draw(&lines)?;
    let mut buf = [0u8; 64];
    loop {
        let n = super::term::read_stdin(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        match buf[0] {
            b'q' | b'b' | 0x1d | 0x03 => return Ok(()),
            0x1b if n == 1 => return Ok(()),
            b'h' => page(raw, &history(dial, name), "+G"),
            b'f' => super::files::browse(dial, raw, name),
            d @ b'1'..=b'9' => match b.items.get((d - b'1') as usize) {
                Some((_, Item::Rfc(n, s))) => page(raw, &rfc_text(dial, *n, s.as_deref()), ""),
                Some((_, Item::Table(t))) => page(raw, &table_text(t), ""),
                Some((_, Item::File(p, _))) if super::image::is_image(p) => {
                    super::image::preview(dial, name, p)
                }
                Some((_, Item::File(p, line))) => {
                    let endpoint = format!("/api/tty/{name}/file");
                    let text = file_text(p, |at| file_window(dial, &endpoint, p, at));
                    let at = line.map(|l| format!("+{}g", l + 2)).unwrap_or_default();
                    page(raw, &text, &at)
                }
                None => continue,
            },
            _ => continue,
        }?;
        draw(&lines)?;
    }
}

/// ctrl-] b, f, h or i. The caller repaints after.
/// Some(tty) when the user picked another pane to switch to.
pub fn chord(
    dial: &Dial,
    raw: &Raw,
    name: &str,
    c: u8,
    screen: &str,
    next_image: &mut usize,
) -> crate::error::Result<Option<String>> {
    crate::cli_print!("{INPUT_MODES_OFF}\x1b[?1049h\x1b[>0u")?;
    std::io::stdout().flush()?;
    let picked = chord_on_alternate(dial, raw, name, c, screen, next_image);
    crate::cli_print!("\x1b[?1049h\x1b[<u\x1b[?1049l")?;
    picked
}

pub const CHORDS: &[u8] = b"bfhis?wnpc";

const HELP: &[(&str, &str)] = &[
    ("d", "detach"),
    ("w", "pick another pane from the list"),
    ("n", "the next pane"),
    ("p", "the previous pane"),
    ("c", "a new shell on the herd, in this pane's directory"),
    (
        "b",
        "bubbles: this screen's links, files, tables, RFCs and subprocesses",
    ),
    ("f", "browse the herd's files"),
    ("h", "the pane's history in the pager"),
    ("i", "the next image file named on this screen"),
    ("s", "search every pane's content and switch to a hit"),
    ("v", "paste the clipboard image (ctrl-v does the same)"),
    (
        "m",
        "send the wheel to the program or back to scrollback (borrowed panes)",
    ),
    ("?", "this help"),
    ("ctrl-]", "type a literal ctrl-]"),
    ("esc", "cancel the prefix"),
];

fn help() -> Vec<String> {
    let mut lines = vec!["ctrl-] then".to_string(), String::new()];
    lines.extend(HELP.iter().map(|(key, what)| format!("  {key:<7} {what}")));
    lines
}

fn help_fits(lines: &[String], (rows, cols): (u16, u16)) -> bool {
    lines.len() + 2 <= usize::from(rows)
        && lines
            .iter()
            .all(|line| unicode_width::UnicodeWidthStr::width(line.as_str()) <= usize::from(cols))
}

pub(super) fn notice(text: String) -> crate::error::Result<()> {
    draw(&[format!("{text} · any key")])?;
    any_key()
}

pub(super) fn any_key() -> crate::error::Result<()> {
    let mut buf = [0u8; 64];
    loop {
        let n = super::term::read_stdin(&mut buf)?;
        if n == 0 || !is_noise(&buf[..n]) {
            return Ok(());
        }
    }
}

fn is_noise(b: &[u8]) -> bool {
    super::prefix::kitty_key(b).is_some_and(|key| key.event == 3)
        || b == b"\x1b[I"
        || b == b"\x1b[O"
}

fn chord_on_alternate(
    dial: &Dial,
    raw: &Raw,
    name: &str,
    c: u8,
    screen: &str,
    next_image: &mut usize,
) -> crate::error::Result<Option<String>> {
    match c {
        b'b' => bubbles(dial, raw, name, screen),
        b'f' => super::files::browse(dial, raw, name),
        b'h' => page(raw, &history(dial, name), "+G"),
        b'?' => {
            let mut lines = help();
            if help_fits(&lines, super::term::size()) {
                lines.extend([String::new(), "\x1b[2many key\x1b[0m".into()]);
                draw(&lines)?;
                any_key()
            } else {
                page(raw, &lines.join("\n"), "")
            }
        }
        b'w' | b'n' | b'p' => match super::pane_rows(dial) {
            Ok(rows) if c == b'w' => {
                return Ok(super::search_pick(dial, &rows, "switch pane")?.filter(|t| t != name));
            }
            Ok(rows) => return Ok(super::neighbour(&rows, name, c == b'n')),
            Err(error) => notice(format!("cannot switch panes: {error}")),
        },
        b'c' => match super::new_shell(dial, name) {
            Ok(tty) => return Ok(Some(tty)),
            Err(why) => notice(why),
        },
        b's' => {
            let title = "search the panes' content";
            return Ok(super::search_pick(dial, &[], title)?.filter(|t| t != name));
        }
        _ => {
            debug_assert_eq!(c, b'i');
            let images = super::image::images(dial, name);
            if images.is_empty() {
                notice("no image files on this screen".into())?;
            } else {
                super::image::preview(dial, name, &images[*next_image % images.len()])?;
                *next_image += 1;
            }
            Ok(())
        }
    }?;
    Ok(None)
}

/// One line per row, the shape the herd's own capture has.
pub fn text(screen: &vt100::Screen) -> String {
    let cols = screen.size().1;
    let rows: Vec<String> = screen.rows(0, cols).collect();
    rows.join("\n").trim_end().to_string()
}

/// Bytes that hand the terminal back as the shell expects it: whatever input
/// modes the pane's program set off, out of its alternate screen.
pub fn leave(screen: &vt100::Screen) -> Vec<u8> {
    let mut out = format!(
        "{INPUT_MODES_OFF}\x1b[?1004l\x1b[?1016l\x1b[?2026l\x1b[?1l\x1b>\x1b[>4;0m\x1b[0 q\x1b[=0u\x1b[0m\x1b[?25h"
    );
    if screen.alternate_screen() {
        out += "\x1b[r\x1b[?1049l\x1b[=0u";
    }
    out.into_bytes()
}

/// Bytes that redraw the terminal to the mirror's state.
pub fn repaint(screen: &vt100::Screen) -> Vec<u8> {
    let mut out = Vec::new();
    if screen.alternate_screen() {
        out.extend_from_slice(b"\x1b[?1049h");
    }
    out.extend_from_slice(b"\x1b[0m\x1b[H\x1b[2J");
    out.extend(screen.state_formatted());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closing_an_overlay_restores_the_screen() {
        for alt in [false, true] {
            let mut pane = vt100::Parser::new(10, 40, 0);
            if alt {
                pane.process(b"\x1b[?1049h");
            }
            pane.process(b"\x1b[1;31mred\x1b[0m line\r\nsecond\x1b[5;7H");
            let mut terminal = vt100::Parser::new(10, 40, 0);
            terminal.process(&repaint(pane.screen()));
            let b = Bubbles {
                head: vec!["topic".into()],
                links: vec!["https://example.com/x".into()],
                ..Default::default()
            };
            terminal.process(CLEAR.as_bytes());
            terminal.process(render(&b, "ttys3", 39, 10).join("\r\n").as_bytes());
            terminal.process(b"\x1b[?1049l");
            terminal.process(&repaint(pane.screen()));
            let (t, p) = (terminal.screen(), pane.screen());
            assert_eq!(t.contents_formatted(), p.contents_formatted(), "alt={alt}");
            assert_eq!(t.cursor_position(), p.cursor_position());
            assert_eq!(t.alternate_screen(), p.alternate_screen());
        }
    }

    #[test]
    fn a_frame_after_a_nested_picker_spares_the_shell_screen() {
        let mut terminal = vt100::Parser::new(10, 40, 0);
        terminal.process(b"$ make\r\nok\x1b[?1049h");
        let shell = {
            let mut t = vt100::Parser::new(10, 40, 0);
            t.process(b"$ make\r\nok");
            t.screen().contents()
        };
        terminal.process(b"\x1b[?25h\x1b[?1049l");
        terminal.process(format!("{CLEAR}overlay").as_bytes());
        assert!(terminal.screen().alternate_screen());
        terminal.process(b"\x1b[?1049l");
        assert_eq!(terminal.screen().contents(), shell);
    }

    #[test]
    fn repaint_keeps_the_panes_mouse_reporting() {
        let mut pane = vt100::Parser::new(10, 40, 0);
        pane.process(b"\x1b[?1049h\x1b[?1002h\x1b[?1006hTUI");
        let mut terminal = vt100::Parser::new(10, 40, 0);
        terminal.process(&repaint(pane.screen()));
        let (t, p) = (terminal.screen(), pane.screen());
        assert_eq!(t.mouse_protocol_mode(), p.mouse_protocol_mode());
        assert_eq!(t.mouse_protocol_encoding(), p.mouse_protocol_encoding());
        assert_eq!(
            t.mouse_protocol_mode(),
            vt100::MouseProtocolMode::ButtonMotion
        );
        terminal.process(b"\x1b[?1h\x1b[?2004h");
        terminal.process(&leave(pane.screen()));
        let t = terminal.screen();
        assert_eq!(t.mouse_protocol_mode(), vt100::MouseProtocolMode::None);
        assert_eq!(
            t.mouse_protocol_encoding(),
            vt100::MouseProtocolEncoding::Default
        );
        assert!(!t.alternate_screen());
        assert!(!t.application_cursor());
        assert!(!t.bracketed_paste());
        let bytes = String::from_utf8(leave(pane.screen())).unwrap();
        assert!(bytes.contains("\x1b[?1004l"));
        assert!(bytes.ends_with("\x1b[?1049l\x1b[=0u"));
    }

    #[test]
    fn an_overlay_runs_without_the_panes_input_modes_and_gives_them_back() {
        let mut pane = vt100::Parser::new(10, 40, 0);
        pane.process(b"\x1b[?1002h\x1b[?1006h\x1b[?2004hTUI");
        let mut terminal = vt100::Parser::new(10, 40, 0);
        terminal.process(&repaint(pane.screen()));
        terminal.process(format!("{INPUT_MODES_OFF}\x1b[?1049h\x1b[>0u").as_bytes());
        let t = terminal.screen();
        assert_eq!(t.mouse_protocol_mode(), vt100::MouseProtocolMode::None);
        assert!(!t.bracketed_paste() && t.alternate_screen());
        terminal.process(b"\x1b[?1049h\x1b[<u\x1b[?1049l");
        terminal.process(&repaint(pane.screen()));
        let (t, p) = (terminal.screen(), pane.screen());
        assert_eq!(t.mouse_protocol_mode(), p.mouse_protocol_mode());
        assert_eq!(t.mouse_protocol_encoding(), p.mouse_protocol_encoding());
        assert!(t.bracketed_paste() && !t.alternate_screen());
        assert_eq!(t.contents(), p.contents());
    }

    #[test]
    fn a_key_release_is_not_any_key() {
        assert!(is_noise(b"\x1b[98;1:3u"));
        assert!(is_noise(b"\x1b[I"));
        for key in [&b"q"[..], b"\x1b", b"\x1b[A", b"\x1b[98u", b"\r"] {
            assert!(!is_noise(key), "{key:?}");
        }
    }

    #[test]
    fn the_users_less_still_opens_at_the_end_or_the_line() {
        assert_eq!(pager_command(None, "+G"), "less -R +G");
        assert_eq!(pager_command(Some(String::new()), ""), "less -R ");
        let own = Some("/usr/bin/less -FRX".to_string());
        assert_eq!(pager_command(own, "+5002g"), "/usr/bin/less -FRX +5002g");
        assert_eq!(pager_command(Some("bat -p".into()), "+G"), "bat -p");
    }

    #[test]
    fn help_names_every_chord() {
        let lines = help();
        for key in CHORDS.iter().chain(b"dvm") {
            assert!(HELP.iter().filter(|(k, _)| k.as_bytes() == [*key]).count() == 1);
            let listed = format!("  {} ", *key as char);
            assert!(
                lines.iter().any(|l| l.starts_with(&listed)),
                "{}",
                *key as char
            );
        }
        assert!(help_fits(&lines, (24, 80)));
        assert!(!help_fits(&lines, (10, 80)));
        assert!(!help_fits(&lines, (24, 40)));
    }

    #[test]
    fn pager_interrupt_fixture() {
        let Ok(pager) = std::env::var("AIH_PAGER_TEST") else {
            return;
        };
        let status = run_pager(&pager, std::path::Path::new("/dev/null")).unwrap();
        crate::cli_eprintln!("survived {:?}", status.code()).unwrap();
        std::process::exit(0);
    }

    #[test]
    fn ctrl_c_in_the_pager_does_not_kill_the_pane() {
        use std::os::unix::process::CommandExt;
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "pane_cli::overlay::tests::pager_interrupt_fixture",
                "--nocapture",
            ])
            .env("AIH_PAGER_TEST", "kill -INT 0; :")
            .process_group(0)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{:?} {stderr}", out.status);
        assert!(stderr.contains("survived None"), "{stderr}");
    }

    #[test]
    fn bubbles_never_print_the_herds_control_characters() {
        let b = Bubbles {
            head: vec!["topic\x1b[2J\nsecond".into()],
            links: vec!["https://example.com/\x1b\\\x1b]52;c;x\x07".into()],
            items: vec![("📎 a\x1bc.rs".into(), Item::File("a".into(), None))],
            procs: vec!["⚙ sh -c \x1b[31m".into()],
        };
        let known = ["\x1b[1m", "\x1b[0m", "\x1b[2m", "\x1b]8;;", "\x1b\\"];
        for mut line in render(&b, "tty\x07s3", 200, 24) {
            for seq in known {
                line = line.replace(seq, "");
            }
            assert!(!line.chars().any(char::is_control), "{line:?}");
        }
    }

    #[test]
    fn bubbles_fit_the_screen_and_keep_the_numbered_items() {
        let b = Bubbles {
            head: vec!["topic".into(), "summary".into()],
            links: (0..15)
                .map(|i| format!("https://example.com/{i}"))
                .collect(),
            items: (0..12)
                .map(|i| (format!("📎 f{i}"), Item::File("f".into(), None)))
                .collect(),
            procs: (0..20).map(|i| format!("⚙ proc {i}")).collect(),
        };
        for height in [3, 10, 24, 60] {
            let lines = render(&b, "ttys3", 80, height);
            assert!(lines.len() <= height.max(18), "{height}: {}", lines.len());
            assert!(lines.iter().any(|l| l == "9 📎 f8"));
            assert!(lines.last().unwrap().contains("q close"));
        }
        let lines = render(&b, "ttys3", 80, 24);
        assert_eq!(lines.len(), 24);
        assert!(lines.iter().any(|l| l == "  +28 more links and processes"));
        assert!(render(&b, "ttys3", 80, 60)
            .iter()
            .all(|l| !l.contains("more links")));
    }

    #[test]
    fn a_long_file_is_read_window_by_window() {
        use serde_json::json;
        let file: Vec<String> = (1..=5001).map(|n| format!("line {n}")).collect();
        let mut asked = Vec::new();
        let text = file_text("/src/big.rs", |line| {
            asked.push(line);
            let start = (line - 1).saturating_sub(1000).min(file.len() - 2000);
            json!({"rel": "big.rs", "first_line": start + 1, "total_lines": file.len(),
                "text": file[start..start + 2000].join("\n")})
        });
        assert_eq!(asked, [1001, 3001, 5001]);
        assert_eq!(text, format!("big.rs · 5001 lines\n\n{}", file.join("\n")));
        let small = file_text(
            "a",
            |_| json!({"first_line": 1, "total_lines": 2, "text": "x\ny"}),
        );
        assert_eq!(small, "a · 2 lines\n\nx\ny");
        let cut = file_text("big.rs", |line| match line {
            1001 => json!({"first_line": 1, "total_lines": 9, "text": "a\nb"}),
            _ => Value::Null,
        });
        assert_eq!(
            cut,
            "big.rs · lines 1-2 of 9, the rest could not be read\n\na\nb"
        );
        assert_eq!(
            file_text("a\x1b", |_| Value::Null),
            "a\\u{1b}: could not be read\n"
        );
    }

    #[test]
    fn renders_numbered_items_and_links() {
        let b = Bubbles {
            head: vec!["fix the relay".into()],
            links: vec!["https://example.com".into()],
            items: vec![(
                "📄 RFC 9458 §4.3".into(),
                Item::Rfc(9458, Some("4.3".into())),
            )],
            procs: vec!["⚙ cargo build".into()],
        };
        let lines = render(&b, "ttys3", 80, 24);
        assert!(lines.iter().any(|l| l == "1 📄 RFC 9458 §4.3"));
        assert!(lines.iter().any(|l| l.contains("🔗 https://example.com")));
        assert!(lines.iter().any(|l| l == "⚙ cargo build"));
        assert!(!lines.iter().any(|l| l.contains("no bubbles")));
    }

    #[test]
    fn text_keeps_a_wrapped_row_on_its_own_line() {
        let mut p = vt100::Parser::new(4, 10, 0);
        p.process(b"0123456789abc\r\nnext");
        assert_eq!(text(p.screen()), "0123456789\nabc\nnext");
    }

    #[test]
    fn tables_and_paths() {
        let t = Table {
            first_line: 0,
            last_line: 2,
            rows_seen: 2,
            rules: 1,
            header: vec!["a".into(), "bb".into()],
            rows: vec![vec!["ccc".into(), "d".into()]],
            confident: true,
        };
        assert_eq!(table_text(&t), "a   │ bb\n────┼───\nccc │ d\n");
    }
}
