use super::borrowed::{parse, unfinished, Input};
use super::term::{clip, readable};
use super::Row;
use crate::error::Result;
use std::io::{IsTerminal, Write};

pub fn interactive() -> bool {
    std::io::stdin().is_terminal()
        && std::io::stdout().is_terminal()
        && std::env::var("TERM").is_ok_and(|term| !term.is_empty() && term != "dumb")
}

pub fn filter(rows: &[Row], query: &str) -> Vec<usize> {
    let words: Vec<String> = query.split_whitespace().map(str::to_lowercase).collect();
    (0..rows.len())
        .filter(|&i| {
            let text = rows[i].text().to_lowercase();
            words.iter().all(|w| text.contains(w.as_str()))
        })
        .collect()
}

#[derive(Debug, PartialEq)]
pub enum Key {
    Char(char),
    Back,
    Clear,
    Up,
    Down,
    Enter,
    Quit,
}

pub fn keys(input: &[u8]) -> Vec<Key> {
    let key = |input| {
        Some(match input {
            Input::Text(c) => Key::Char(c),
            Input::Back => Key::Back,
            Input::Enter => Key::Enter,
            Input::Key(k) => match k.as_str() {
                "up" | "ctrl-p" => Key::Up,
                "down" | "ctrl-n" => Key::Down,
                "ctrl-u" => Key::Clear,
                "escape" | "ctrl-c" | "ctrl-g" | "ctrl-d" => Key::Quit,
                _ => return None,
            },
            Input::Wheel { .. } => return None,
        })
    };
    parse(input).into_iter().filter_map(key).collect()
}

fn size() -> (usize, usize) {
    let (rows, cols) = super::term::size();
    (rows.max(3) as usize, cols.max(20) as usize)
}

fn preview_height(context: &[String]) -> usize {
    if context.is_empty() {
        0
    } else {
        context.len() + 1
    }
}

/// Preview lines a screen can spare: one row and the rule stay above them.
fn preview_room(height: usize, header: usize) -> usize {
    height.saturating_sub(header + 2)
}

#[allow(clippy::too_many_arguments)]
fn draw(
    rows: &[Row],
    title: &str,
    query: &str,
    shown: &[usize],
    sel: usize,
    top: usize,
    searches: bool,
    context: &[String],
) -> Result<()> {
    let (height, width) = size();
    let visible = height.saturating_sub(header(title) + preview_height(context));
    let mut out = String::from(super::overlay::CLEAR);
    if !title.is_empty() {
        out += &format!("\x1b[1m{}\x1b[0m\r\n", clip(title, width));
    }
    out += &status(query, shown.len(), rows.len(), searches, width);
    let mut drawn = 0;
    for (n, &i) in shown.iter().enumerate().skip(top).take(visible) {
        let r = &rows[i];
        let line = clip(
            &format!(
                "{} {} {}",
                pad(&r.tty, 20),
                pad(&clip(&r.manager, 14), 14),
                r.what
            ),
            width,
        );
        if n == sel {
            out += &format!("\x1b[7m{line}\x1b[0m\r\n");
        } else {
            out += &format!("{line}\r\n");
        }
        drawn += 1;
    }
    if !context.is_empty() {
        out += &"\r\n".repeat(visible.saturating_sub(drawn));
        out += &format!("\x1b[2m{}\x1b[0m\r\n", "─".repeat(width));
        for l in context {
            if l.starts_with("▶ ") {
                out += &format!("\x1b[1m{}\x1b[0m\r\n", clip(l, width));
            } else {
                out += &format!("\x1b[2m{}\x1b[0m\r\n", clip(l, width));
            }
        }
    }
    crate::cli_print!("{}", out.trim_end_matches("\r\n"))?;
    std::io::stdout().flush()?;
    Ok(())
}

fn status(query: &str, shown: usize, total: usize, searches: bool, width: usize) -> String {
    let query = clip(&format!("> {query}"), width);
    let hint = format!(
        "  {shown}/{total} · ↑↓ move · enter open · esc quit{}",
        if searches {
            " · /text enter searches content"
        } else {
            ""
        }
    );
    let room = width - unicode_width::UnicodeWidthStr::width(query.as_str());
    let hint = super::term::fit(hint.chars(), room);
    format!("\x1b[1m{query}\x1b[0m\x1b[2m{hint}\x1b[0m\r\n")
}

fn picked(rows: &[Row], query: &str, sel: usize) -> Option<String> {
    let shown = filter(rows, query);
    let sel = sel.min(shown.len().saturating_sub(1));
    shown.get(sel).map(|&i| rows[i].tty.clone())
}

fn pad(s: &str, cells: usize) -> String {
    let used = unicode_width::UnicodeWidthStr::width(s);
    format!("{s}{}", " ".repeat(cells.saturating_sub(used)))
}

fn header(title: &str) -> usize {
    if title.is_empty() {
        1
    } else {
        2
    }
}

pub fn pick(rows: &[Row]) -> Result<Option<String>> {
    pick_titled(rows, "")
}

/// `pick` with a bold line above the query, for what the rows belong to.
pub fn pick_titled(rows: &[Row], title: &str) -> Result<Option<String>> {
    pick_with(rows, title, None, None)
}

pub type Search<'a> = &'a dyn Fn(&str) -> (String, Vec<Row>);
/// Lines shown under the rows for the selected search hit.
pub type Preview<'a> = &'a dyn Fn(&Row) -> Vec<String>;

/// The query to search content for: typed after `/`, or anything at all when
/// there is nothing to pick from.
fn search_query(query: &str, empty: bool) -> Option<&str> {
    let q = query.strip_prefix('/').or(empty.then_some(query))?.trim();
    (!q.is_empty()).then_some(q)
}

/// `pick_titled` where Enter on `/text` (or on any text with no rows) replaces
/// the rows and title with what `search` finds; `preview` then draws context
/// for the selected hit.
pub fn pick_with(
    rows: &[Row],
    title: &str,
    search: Option<Search>,
    preview: Option<Preview>,
) -> Result<Option<String>> {
    let _raw = super::term::Raw::enter(true)?;
    let (mut rows, mut title) = (rows.to_vec(), title.to_string());
    let mut query = String::new();
    let (mut sel, mut top) = (0usize, 0usize);
    let mut searched = false;
    let mut buf = [0u8; 256];
    loop {
        let shown = filter(&rows, &query);
        sel = sel.min(shown.len().saturating_sub(1));
        let mut context = match (preview, searched, shown.get(sel)) {
            (Some(p), true, Some(&i)) => p(&rows[i]),
            _ => Vec::new(),
        };
        context.truncate(preview_room(size().0, header(&title)));
        let visible = size()
            .0
            .saturating_sub(header(&title) + preview_height(&context))
            .max(1);
        if sel < top {
            top = sel;
        } else if sel >= top + visible {
            top = sel + 1 - visible;
        }
        draw(
            &rows,
            &title,
            &query,
            &shown,
            sel,
            top,
            search.is_some(),
            &context,
        )?;
        let mut read = Vec::new();
        while read.is_empty() || (unfinished(&read) < read.len() && readable(50)) {
            let n = super::term::read_stdin(&mut buf)?;
            if n == 0 {
                return Ok(None);
            }
            read.extend_from_slice(&buf[..n]);
        }
        for k in keys(&read) {
            match k {
                Key::Char(c) => {
                    query.push(c);
                    sel = 0;
                }
                Key::Back => {
                    query.pop();
                }
                Key::Clear => query.clear(),
                Key::Up => sel = sel.saturating_sub(1),
                Key::Down => sel += 1,
                // Keys pasted with the Enter in one read filtered nothing yet.
                Key::Enter => {
                    if let Some((f, q)) = search.zip(search_query(&query, rows.is_empty())) {
                        (title, rows) = f(q);
                        searched = true;
                        query.clear();
                        (sel, top) = (0, 0);
                        continue;
                    }
                    return Ok(picked(&rows, &query, sel));
                }
                Key::Quit => return Ok(None),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn metadata_clip_escapes_terminal_controls_before_truncating() {
        let text = "title\x1b]52;c;payload\x07\nnext";
        let clipped = super::clip(text, 30);
        assert!(!clipped.chars().any(char::is_control));
        assert_eq!(clipped.chars().count(), 30);
        assert!(clipped.starts_with("title\\u{1b}]52;c;payload"));
    }

    use super::*;

    fn row(tty: &str, manager: &str, what: &str) -> Row {
        Row {
            tty: tty.into(),
            manager: manager.into(),
            what: what.into(),
        }
    }

    #[test]
    fn every_word_must_match_somewhere_in_the_row() {
        let rows = [
            row("ttys004", "tmux", "Fix the relay"),
            row("ttys009", "aih", "build"),
            row("cursor-agent-ab12", "Cursor agent", ""),
        ];
        assert_eq!(filter(&rows, ""), [0, 1, 2]);
        assert_eq!(filter(&rows, "RELAY"), [0]);
        assert_eq!(filter(&rows, "aih build"), [1]);
        assert_eq!(filter(&rows, "tmux build"), Vec::<usize>::new());
        assert_eq!(filter(&rows, "cursor"), [2]);
    }

    #[test]
    fn a_short_terminal_still_has_a_row_above_the_preview() {
        for height in 3..14 {
            let mut context = vec![String::new(); 9];
            context.truncate(preview_room(height, 2));
            assert!(height - 2 - preview_height(&context) >= 1, "{height}");
        }
    }

    #[test]
    fn slash_or_an_empty_list_turns_enter_into_a_search() {
        assert_eq!(search_query("/relay ", false), Some("relay"));
        assert_eq!(search_query("relay", false), None);
        assert_eq!(search_query("relay", true), Some("relay"));
        assert_eq!(search_query("/", false), None);
        assert_eq!(search_query("", true), None);
    }

    #[test]
    fn the_status_line_fits_and_enter_after_down_picks_the_last_row() {
        use unicode_width::UnicodeWidthStr;
        for width in [20, 40, 80, 200] {
            let line = status("a long query 日本語 typed here", 3, 9, true, width);
            let plain = line
                .replace("\x1b[1m", "")
                .replace("\x1b[2m", "")
                .replace("\x1b[0m", "");
            assert!(plain.trim_end_matches("\r\n").width() <= width, "{width}");
        }
        assert!(status("q", 3, 9, false, 80).contains("> q\x1b[0m\x1b[2m  3/9 · ↑↓ move"));
        let rows = [row("ttys1", "", ""), row("ttys2", "", "")];
        assert_eq!(picked(&rows, "", 2).as_deref(), Some("ttys2"));
        assert_eq!(picked(&rows, "ttys1", 1).as_deref(), Some("ttys1"));
        assert_eq!(picked(&rows, "nope", 0), None);
        assert_eq!(pad("日本", 6), "日本  ");
        assert_eq!(pad("abcdefgh", 6), "abcdefgh");
    }

    #[test]
    fn decodes_picker_keys() {
        assert_eq!(keys(b"ab"), [Key::Char('a'), Key::Char('b')]);
        assert_eq!(keys(b"\x1b"), [Key::Quit]);
        assert_eq!(keys(b"\x1b[A\x1bOB"), [Key::Up, Key::Down]);
        assert_eq!(keys(b"\x1b[1;5C"), []);
        assert_eq!(
            keys(b"\x10\x0e\r\x7f\x15\x03"),
            [
                Key::Up,
                Key::Down,
                Key::Enter,
                Key::Back,
                Key::Clear,
                Key::Quit
            ]
        );
        assert_eq!(keys("é".as_bytes()), [Key::Char('é')]);
        assert_eq!(keys(b"\x1b[<64;3;4M\x1b[98;1:3u\x1b[I"), []);
        assert_eq!(unfinished(b"x\x1b"), 1);
        assert_eq!(unfinished(b"x\x1b["), 1);
        assert_eq!(unfinished(b"x\x1b[A"), 4);
    }
}
