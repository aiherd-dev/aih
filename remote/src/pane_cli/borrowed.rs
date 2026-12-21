use super::clipboard::{self, Paste};
use super::overlay;
use super::prefix::{Out, Prefix};
use super::term;
use crate::client::SseDecoder;
use crate::error::Result;
use crate::relay_client::Dial;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::Write;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;

fn sse_events(decoder: &mut SseDecoder, frame: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let pushed = decoder.push(frame, &mut |event, data| {
        out.push((event.to_string(), data.to_string()));
        true
    });
    if pushed.is_err() {
        *decoder = SseDecoder::default();
    }
    out
}

/// The screen after one `screen` event: a keyframe replaces it, a delta edits lines.
pub fn apply(screen: &str, data: &Value) -> String {
    if data["screen_full"].as_bool() != Some(false) {
        return data["screen"].as_str().unwrap_or("").to_string();
    }
    let mut lines: Vec<String> = screen.split('\n').map(str::to_string).collect();
    for e in data["screen_edits"].as_array().into_iter().flatten() {
        let i = e["i"].as_u64().unwrap_or(0) as usize;
        if lines.len() <= i {
            lines.resize(i + 1, String::new());
        }
        lines[i] = e["text"].as_str().unwrap_or("").to_string();
    }
    if let Some(n) = data["screen_lines"].as_u64() {
        lines.resize(n as usize, String::new());
    }
    lines.join("\n")
}

#[derive(Debug, PartialEq)]
pub enum Input {
    Text(char),
    Back,
    Enter,
    Key(String),
    Wheel { up: bool, row: u16, col: u16 },
}

const MOUSE_ON: &str = "\x1b[?1000h\x1b[?1006h";
const MOUSE_OFF: &str = "\x1b[?1000l\x1b[?1006l";

fn wheel(params: &str) -> Option<Input> {
    let mut it = params
        .strip_prefix('<')?
        .split(';')
        .map(|n| n.parse::<u16>().ok());
    let (b, col, row) = (it.next()??, it.next()??, it.next()??);
    (b & 64 != 0 && b & 2 == 0).then_some(Input::Wheel {
        up: b & 1 == 0,
        row,
        col,
    })
}

/// Parses what `buf` holds, keeping back a trailing escape sequence the next
/// read will finish: a 1024-byte read cuts a fast wheel burst mid-report.
pub fn inputs(buf: &mut Vec<u8>) -> Vec<Input> {
    let tail = buf.split_off(unfinished(buf));
    parse(&std::mem::replace(buf, tail))
}

pub(super) fn unfinished(b: &[u8]) -> usize {
    let Some(esc) = b.iter().rposition(|&c| c == 0x1b) else {
        return unfinished_char(b);
    };
    match &b[esc + 1..] {
        [] => esc,
        [b'[' | b'O', params @ ..] if !params.iter().any(|c| (b'@'..=b'~').contains(c)) => esc,
        _ => unfinished_char(b),
    }
}

fn unfinished_char(b: &[u8]) -> usize {
    for back in 1..=b.len().min(3) {
        let need = match b[b.len() - back] {
            0x80..=0xbf => continue,
            0xc0..=0xdf => 2,
            0xe0..=0xef => 3,
            0xf0..=0xf7 => 4,
            _ => 1,
        };
        return b.len() - if need > back { back } else { 0 };
    }
    b.len()
}

pub(super) fn parse(bytes: &[u8]) -> Vec<Input> {
    let text = String::from_utf8_lossy(bytes);
    let mut chars = text.chars().peekable();
    let mut out = Vec::new();
    while let Some(c) = chars.next() {
        out.push(match c {
            '\x1b' => match chars.peek() {
                None => Input::Key("escape".into()),
                Some('[') | Some('O') => {
                    chars.next();
                    let mut params = String::new();
                    let mut last = None;
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            last = Some(c);
                            break;
                        }
                        params.push(c);
                    }
                    if matches!(last, Some('M' | 'm')) {
                        if let Some(w) = wheel(&params) {
                            out.push(w);
                        }
                        continue;
                    }
                    let base = match last {
                        Some('A') => "up",
                        Some('B') => "down",
                        Some('C') => "right",
                        Some('D') => "left",
                        Some('Z') => {
                            out.push(Input::Key("shift-tab".into()));
                            continue;
                        }
                        _ => continue,
                    };
                    let modifier = match params.rsplit(';').next() {
                        Some("2") if params.contains(';') => "shift-",
                        Some("3") if params.contains(';') => "alt-",
                        _ => "",
                    };
                    Input::Key(format!("{modifier}{base}"))
                }
                Some(_) => Input::Key("escape".into()),
            },
            '\r' | '\n' => Input::Enter,
            '\x7f' | '\x08' => Input::Back,
            '\t' => Input::Key("tab".into()),
            c @ '\x01'..='\x1a' => Input::Key(format!("ctrl-{}", (c as u8 + b'a' - 1) as char)),
            c if c.is_control() => continue,
            c => Input::Text(c),
        });
    }
    out
}

type Colors = HashMap<usize, (String, Vec<u32>)>;

fn colored(line: &str, runs: &[u32], cols: usize, base: Option<(u32, u32)>) -> String {
    use crate::terminal::{sgr_line, Color, Sgr, COLOR_SET};
    let mut chars: Vec<char> = line.chars().take(cols).collect();
    if base.is_some() {
        chars.resize(cols, ' ');
    }
    let color = |c: u32, own: Option<u32>| match own.filter(|_| c == 0).unwrap_or(c) {
        c if c & COLOR_SET == 0 => Color::Default,
        c => Color::Rgb((c >> 16) as u8, (c >> 8) as u8, c as u8),
    };
    let (fg, bg) = (base.map(|b| b.0), base.map(|b| b.1));
    let mut pieces: Vec<(Sgr, String)> = Vec::new();
    let mut at = 0;
    for run in runs.chunks_exact(4) {
        let end = (at + run[0] as usize).min(chars.len());
        let style = Sgr {
            fg: color(run[1], fg),
            bg: color(run[2], bg),
            bold: run[3] & 1 != 0,
            italic: run[3] & 2 != 0,
            faint: run[3] & 4 != 0,
            inverse: run[3] & 16 != 0,
            underline: run[3] & 128 != 0,
            strikethrough: false,
        };
        pieces.push((style, chars[at..end].iter().collect()));
        at = end;
    }
    let rest = Sgr {
        fg: color(0, fg),
        bg: color(0, bg),
        ..Sgr::default()
    };
    pieces.push((rest, chars[at..].iter().collect()));
    sgr_line(pieces.iter().map(|(s, t)| (*s, t.as_str())))
}

fn parse_colors(body: &[u8]) -> Option<(Colors, Option<(u32, u32)>)> {
    let v: Value = serde_json::from_slice(body).ok()?;
    let mut out = Colors::new();
    for l in v["lines"].as_array()? {
        let runs = l["runs"]
            .as_array()?
            .iter()
            .map(|n| n.as_u64().map(|n| n as u32))
            .collect::<Option<Vec<u32>>>()?;
        out.insert(
            l["i"].as_u64()? as usize,
            (l["text"].as_str()?.to_string(), runs),
        );
    }
    let own = |k: &str| v[k].as_u64().map(|c| c as u32);
    Some((out, own("fg").zip(own("bg"))))
}

#[derive(Default)]
struct State {
    screen: String,
    input: String,
    note: String,
    painting: bool,
    /// Scrolled back: the scrollback fetched on the first wheel, and how many
    /// lines above its bottom the view ends.
    back: Option<(Vec<String>, usize)>,
    wheel_to_program: bool,
    scrollable: Option<bool>,
    listed: bool,
    gone: bool,
    streamed: u64,
    colors: Colors,
    base: Option<(u32, u32)>,
    output_error: Option<crate::error::AppError>,
}

struct Viewing(Arc<Mutex<State>>, Arc<Notify>);

impl Drop for Viewing {
    fn drop(&mut self) {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.painting = false;
        state.gone = true;
        state.colors.clear();
        state.base = None;
        self.1.notify_one();
        let _ = crate::cli_print!("{MOUSE_OFF}");
    }
}

/// The pane line drawn on the first row.
fn top(s: &State) -> usize {
    let rows = term::size().0.max(3) as usize;
    let lines = s.screen.trim_end_matches('\n').split('\n').count();
    lines.saturating_sub(rows - 1)
}

fn draw(s: &State) -> Result<()> {
    let (rows, cols) = term::size();
    let (rows, cols) = (rows.max(3) as usize, cols.max(10) as usize);
    let (lines, start): (Vec<&str>, usize) = match &s.back {
        Some((back, offset)) => {
            let end = back.len() - offset;
            (
                back.iter().map(String::as_str).collect(),
                end.saturating_sub(rows - 1),
            )
        }
        None => (
            s.screen.trim_end_matches('\n').split('\n').collect(),
            top(s),
        ),
    };
    let mut out = String::from("\x1b[0m\x1b[H");
    for r in 0..rows - 1 {
        let line: String = match (lines.get(start + r), &s.back) {
            (Some(l), None) => match s.colors.get(&(start + r)) {
                Some((text, runs)) if text == l => colored(l, runs, cols, s.base),
                _ if s.base.is_some() => colored(l, &[], cols, s.base),
                _ => pane_line(l, cols),
            },
            (None, None) if s.base.is_some() => colored("", &[], cols, s.base),
            (Some(l), Some(_)) => pane_line(l, cols),
            (None, _) => String::new(),
        };
        out += &format!("\x1b[{};1H\x1b[2K{line}", r + 1);
    }
    let hint = if !s.note.is_empty() {
        String::new()
    } else if let Some((_, offset)) = &s.back {
        format!("{offset} lines back · wheel down or Esc for live")
    } else if s.wheel_to_program && s.input.is_empty() {
        "wheel → program · ctrl-] m for history".into()
    } else if s.input.is_empty() {
        "type a line · enter sends · ctrl-v paste image · ctrl-] w panes · c new shell · d detach · ? help"
            .into()
    } else {
        String::new()
    };
    // A long draft must not hide an upload error or its progress report.
    if !s.note.is_empty() {
        let note = term::fit(s.note.chars().map(display_char), cols);
        out += &format!("\x1b[{};1H\x1b[2K\x1b[2m{note}\x1b[0m", rows - 1);
    }
    let input = input_tail(&s.input, cols.saturating_sub(4));
    out += &format!("\x1b[{rows};1H\x1b[2K\x1b[7m›\x1b[0m {input}");
    let used = unicode_width::UnicodeWidthStr::width(input.as_str()) + 2;
    if !hint.is_empty() && used + 3 < cols {
        let hint = term::fit(hint.chars(), cols - used - 3);
        out += &format!("\x1b7  \x1b[2m{hint}\x1b[0m\x1b8");
    }
    out += "\x1b[?25h";
    crate::cli_print!("{out}")?;
    std::io::stdout().flush()?;
    Ok(())
}

fn pane_line(line: &str, cols: usize) -> String {
    let mut out = String::new();
    for c in line.chars() {
        match c {
            '\t' => {
                let used = unicode_width::UnicodeWidthStr::width(out.as_str());
                out.extend(std::iter::repeat_n(' ', 8 - used % 8));
            }
            c if c.is_control() => out.extend(c.escape_default()),
            c => out.push(c),
        }
    }
    term::fit(out.chars(), cols)
}

fn input_tail(input: &str, width: usize) -> String {
    let tail = term::fit(input.chars().map(display_char).rev(), width);
    tail.chars().rev().collect()
}

fn redraw(s: &mut State) {
    if s.painting {
        if let Err(error) = draw(s) {
            s.output_error = Some(error);
            s.painting = false;
        }
    }
}

fn display_char(c: char) -> char {
    match c {
        '\n' | '\r' => '↵',
        '\t' => '⇥',
        '\x1b' => '␛',
        c if c.is_control() => '�',
        c => c,
    }
}

fn watch(
    dial: Arc<Dial>,
    dev: String,
    state: Arc<Mutex<State>>,
    stop: Arc<Notify>,
    wake: mpsc::Sender<()>,
) {
    let mut attempt = 0u32;
    loop {
        let mut decoder = SseDecoder::default();
        let on_frame = |frame: Vec<u8>| {
            let mut s = state.lock().unwrap();
            let mut changed = false;
            let mut text_changed = false;
            for (event, data) in sse_events(&mut decoder, &frame) {
                let Ok(v) = serde_json::from_str::<Value>(&data) else {
                    continue;
                };
                match event.as_str() {
                    "tty_list" => {
                        match v
                            .as_array()
                            .into_iter()
                            .flatten()
                            .find(|t| t["tty"] == *dev)
                        {
                            Some(t) => {
                                let screen = t["screen"].as_str().unwrap_or("");
                                text_changed |= s.screen != screen;
                                s.screen = screen.to_string();
                                s.streamed += 1;
                                s.listed = true;
                            }
                            None => s.gone |= s.listed,
                        }
                        changed = true;
                    }
                    "screen" if v["tty"] == *dev => {
                        let screen = apply(&s.screen, &v);
                        text_changed |= s.screen != screen;
                        s.screen = screen;
                        s.streamed += 1;
                        changed = true;
                    }
                    _ => {}
                }
            }
            attempt = 0;
            if text_changed {
                let _ = wake.send(());
            }
            if changed {
                redraw(&mut s);
            }
        };
        let _ = dial.stream_until("/api/processes", on_frame, &stop);
        if state.lock().unwrap().gone {
            return;
        }
        std::thread::sleep(super::backoff(attempt));
        attempt += 1;
    }
}

fn colors(dial: Arc<Dial>, name: String, state: Arc<Mutex<State>>, wake: mpsc::Receiver<()>) {
    loop {
        loop {
            match wake.recv_timeout(Duration::from_secs(1)) {
                Ok(()) => break,
                Err(RecvTimeoutError::Timeout) if !state.lock().unwrap().gone => {}
                Err(_) => return,
            }
        }
        let settle = std::time::Instant::now() + Duration::from_secs(1);
        while std::time::Instant::now() < settle
            && wake.recv_timeout(Duration::from_millis(250)).is_ok()
        {}
        let reply = dial.get(&format!("/api/tty/{name}/colors"));
        let mut s = state.lock().unwrap();
        if s.gone {
            return;
        }
        match reply {
            Ok((501, _)) => {
                s.colors.clear();
                s.base = None;
                redraw(&mut s);
                return;
            }
            Ok((200, body)) => {
                if let Some((map, base)) = parse_colors(&body) {
                    s.colors = map;
                    s.base = base;
                    redraw(&mut s);
                }
            }
            _ => {}
        }
    }
}

/// A wheel moves through the pane's scrollback inside this view, never the
/// real pane. With ctrl-] m, or no scrollback at all, the wheel report goes to
/// the program through `/mouse` instead: no backend says whether a pane is on
/// its alternate screen (tmux's scrollback includes the main screen's history
/// even then), so the user picks.
fn scroll(dial: &Dial, name: &str, state: &Mutex<State>, net: i32, row: u16, col: u16) {
    let page = term::size().0.max(3) as usize - 1;
    if state.lock().unwrap().wheel_to_program {
        return mouse(dial, name, state, net, row, col);
    }
    {
        let mut s = state.lock().unwrap();
        if let Some((lines, offset)) = &mut s.back {
            let max = lines.len().saturating_sub(page);
            *offset = (*offset as i64 + i64::from(net) * 3).clamp(0, max as i64) as usize;
            if *offset == 0 {
                s.back = None;
            }
            return;
        }
    }
    match state.lock().unwrap().scrollable.filter(|_| net < 0) {
        Some(true) => return,
        Some(false) => return mouse(dial, name, state, net, row, col),
        None => {}
    }
    let scrollback = super::get_json(dial, &format!("/api/tty/{name}/scrollback?lines=5000"));
    let history: Vec<String> = match scrollback["text"].as_str() {
        Some(text) => text.trim_end().split('\n').map(str::to_string).collect(),
        None => Vec::new(),
    };
    let mut s = state.lock().unwrap();
    let on_screen = s.screen.trim_end().split('\n').count();
    s.scrollable = Some(history.len() > on_screen.max(page));
    if s.scrollable == Some(true) {
        if net > 0 {
            let max = history.len() - page;
            s.back = Some((history, (net as usize * 3).min(max)));
        }
        return;
    }
    drop(s);
    mouse(dial, name, state, net, row, col);
}

fn mouse(dial: &Dial, name: &str, state: &Mutex<State>, net: i32, row: u16, col: u16) {
    let row = top(&state.lock().unwrap()) as u32 + u32::from(row);
    let kind = if net > 0 { "scroll_up" } else { "scroll_down" };
    let body = json!({"kind": kind, "row": row, "col": col, "count": net.unsigned_abs()});
    if let Err(e) = post_for_screen(dial, &format!("/api/tty/{name}/mouse"), body, state) {
        state.lock().unwrap().note = e;
    }
}

fn post_for_screen(
    dial: &Dial,
    path: &str,
    body: Value,
    state: &Mutex<State>,
) -> std::result::Result<(), String> {
    let before = state.lock().unwrap().streamed;
    let reply = post(dial, path, body)?;
    adopt(&mut state.lock().unwrap(), before, &reply);
    Ok(())
}

fn adopt(s: &mut State, before: u64, reply: &Value) {
    if let Some(screen) = reply["screen"].as_str().filter(|_| s.streamed == before) {
        s.screen = screen.to_string();
    }
}

fn post(dial: &Dial, path: &str, body: Value) -> std::result::Result<Value, String> {
    let headers = [("content-type", "application/json")];
    match dial.post(path, &headers, body.to_string().as_bytes()) {
        Ok((200, b)) => Ok(serde_json::from_slice(&b).unwrap_or(Value::Null)),
        Ok((s, b)) => Err(format!("{path}: HTTP {s} {}", String::from_utf8_lossy(&b))),
        Err(e) => Err(format!("{path}: {e}")),
    }
}

/// Some(tty) when the user switched to another pane with prefix s.
pub fn view(dial: Arc<Dial>, name: &str, screen: &str) -> Result<Option<String>> {
    let dev = format!("/dev/{name}");
    let state = Arc::new(Mutex::new(State {
        screen: screen.to_string(),
        painting: true,
        ..State::default()
    }));
    let stop = Arc::new(Notify::new());
    let mut raw = term::Raw::enter(true)?;
    let _viewing = Viewing(Arc::clone(&state), Arc::clone(&stop));
    raw.bracketed_paste()?;
    crate::cli_print!("\x1b[?25h{MOUSE_ON}")?;
    draw(&state.lock().unwrap())?;
    {
        let (tx, rx) = mpsc::channel();
        let _ = tx.send(());
        let (d, s) = (Arc::clone(&dial), Arc::clone(&state));
        std::thread::spawn(move || watch(d, dev, s, stop, tx));
        let (d, s, n) = (Arc::clone(&dial), Arc::clone(&state), name.to_string());
        std::thread::spawn(move || colors(d, n, s, rx));
    }
    let mut prefix = Prefix::default();
    let mut paste = Paste::default();
    let mut next_image = 0;
    let mut buf = [0u8; 1024];
    let mut held = Vec::new();
    let mut size = term::size();
    loop {
        let output_error = state.lock().unwrap().output_error.take();
        if let Some(error) = output_error {
            return Err(error);
        }
        if state.lock().unwrap().gone {
            return leave(raw, Some(format!("{name} closed")));
        }
        if term::size() != size {
            size = term::size();
            draw(&state.lock().unwrap())?;
        }
        let Some(outs) = prefix.poll(&mut buf)? else {
            break;
        };
        let outs = paste.feed(outs, &dial, name);
        if outs.is_empty() && held.is_empty() {
            continue;
        }
        let flush = outs.is_empty();
        for out in outs.into_iter().chain(flush.then(|| Out::Pane(Vec::new()))) {
            let inputs = match out {
                Out::DiscardInput => {
                    held.clear();
                    prefix.discard();
                    continue;
                }
                Out::Uploading => {
                    let mut s = state.lock().unwrap();
                    s.note = "Uploading image…".into();
                    draw(&s)?;
                    continue;
                }
                Out::Image(path) => {
                    let mut s = state.lock().unwrap();
                    s.input += &format!(" {} ", clipboard::image_text(&path));
                    s.note.clear();
                    draw(&s)?;
                    continue;
                }
                Out::Paste(bytes) => {
                    let mut s = state.lock().unwrap();
                    s.input += &String::from_utf8_lossy(&bytes);
                    s.note.clear();
                    draw(&s)?;
                    continue;
                }
                Out::Error(error) => {
                    let mut s = state.lock().unwrap();
                    s.note = error;
                    draw(&s)?;
                    continue;
                }
                Out::Clipboard(_) => unreachable!("clipboard gestures are consumed by Paste"),
                Out::Chord(b'd') => {
                    return leave(raw, Some(format!("detached from {name}")));
                }
                Out::Chord(c) if overlay::CHORDS.contains(&c) => {
                    let text = {
                        let mut s = state.lock().unwrap();
                        s.painting = false;
                        s.screen.clone()
                    };
                    if let Some(next) =
                        overlay::chord(&dial, &raw, name, c, &text, &mut next_image)?
                    {
                        drop(raw);
                        return Ok(Some(next));
                    }
                    let mut s = state.lock().unwrap();
                    s.painting = true;
                    crate::cli_print!("\x1b[?1049h\x1b[2J{MOUSE_ON}")?;
                    raw.bracketed_paste()?;
                    draw(&s)?;
                    continue;
                }
                Out::Chord(b'm') => {
                    let mut s = state.lock().unwrap();
                    s.wheel_to_program = !s.wheel_to_program;
                    s.back = None;
                    draw(&s)?;
                    continue;
                }
                Out::Chord(_) => {
                    crate::cli_print!("\x07")?;
                    continue;
                }
                Out::Pane(_) if flush => parse(&std::mem::take(&mut held)),
                Out::Pane(b) => {
                    held.extend_from_slice(&b);
                    inputs(&mut held)
                }
            };
            let (mut net, mut at) = (0i32, (1, 1));
            for input in inputs {
                if let Input::Wheel { up, row, col } = input {
                    net += if up { 1 } else { -1 };
                    at = (row, col);
                    continue;
                }
                let mut s = state.lock().unwrap();
                s.note.clear();
                if s.back.take().is_some() && input == Input::Key("escape".into()) {
                    continue;
                }
                match input {
                    Input::Text(c) => s.input.push(c),
                    Input::Back if !s.input.is_empty() => {
                        s.input.pop();
                    }

                    Input::Enter => {
                        let command = std::mem::take(&mut s.input);
                        drop(s);
                        let path = format!("/api/tty/{name}/command");
                        let body = json!({"command": command});
                        if let Err(e) = post_for_screen(&dial, &path, body, &state) {
                            let mut s = state.lock().unwrap();
                            s.note = e;
                            s.input = command;
                        }
                    }
                    Input::Back | Input::Key(_) => {
                        drop(s);
                        let key = match input {
                            Input::Key(key) => key,
                            _ => "backspace".into(),
                        };
                        let r = post(&dial, &format!("/api/tty/{name}/key"), json!({"key": key}));
                        state.lock().unwrap().note = r.err().unwrap_or_default();
                    }
                    Input::Wheel { .. } => {}
                }
            }
            if net != 0 {
                scroll(&dial, name, &state, net, at.0, at.1);
            }
            draw(&state.lock().unwrap())?;
        }
    }
    leave(raw, None)
}

fn leave(raw: term::Raw, why: Option<String>) -> Result<Option<String>> {
    crate::cli_print!("{MOUSE_OFF}")?;
    drop(raw);
    if let Some(why) = why {
        crate::cli_eprintln!("[aih pane: {why}]")?;
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn a_literal_paste_is_displayed_without_terminal_controls() {
        let input = "a\n\t\x1b\x1dשלום";
        assert_eq!(
            input.chars().map(display_char).collect::<String>(),
            "a↵⇥␛�שלום"
        );
    }

    #[test]
    fn sse_events_survive_any_frame_boundary() {
        let bytes = "event: tty_list\ndata: [1]\n\n: keepalive\n\nevent: screen\r\ndata: {\"a\":\"שלום ─\"}\r\n\r\n".as_bytes();
        for split in 0..=bytes.len() {
            let mut decoder = SseDecoder::default();
            let mut got = sse_events(&mut decoder, &bytes[..split]);
            got.extend(sse_events(&mut decoder, &bytes[split..]));
            let want = [
                ("tty_list".to_string(), "[1]".to_string()),
                ("screen".to_string(), "{\"a\":\"שלום ─\"}".to_string()),
            ];
            assert_eq!(got, want, "split {split}");
        }
    }

    #[test]
    fn a_wide_draft_keeps_to_the_input_row() {
        use unicode_width::UnicodeWidthStr;
        let tail = input_tail("abc日本語📄", 5);
        assert_eq!(tail, "語📄");
        assert!(tail.width() <= 5);
        assert_eq!(input_tail("a\nb", 10), "a↵b");
        assert_eq!(pane_line("a\tb\x1b[2J日本", 15), "a       b\\u{1b}");
        assert_eq!(pane_line("日本語", 5), "日本");
    }

    #[test]
    fn the_watch_thread_ends_with_its_view() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            let (mut herd, _) = listener.accept().unwrap();
            let mut request = [0u8; 2048];
            let _ = herd.read(&mut request);
            let event = "event: tty_list\ndata: [{\"tty\":\"/dev/ttys1\",\"screen\":\"hi\"}]\n\n";
            write!(
                herd,
                "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n{:x}\r\n{event}\r\n",
                event.len()
            )
            .unwrap();
            let _ = herd.read(&mut request);
        });
        let dial = Arc::new(Dial::local(&url).unwrap());
        let state = Arc::new(Mutex::new(State::default()));
        let stop = Arc::new(Notify::new());
        let (wake, _colors) = mpsc::channel();
        let watching = {
            let (state, stop) = (Arc::clone(&state), Arc::clone(&stop));
            std::thread::spawn(move || watch(dial, "/dev/ttys1".into(), state, stop, wake))
        };
        let wait = |done: &dyn Fn() -> bool| {
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while !done() && std::time::Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            done()
        };
        assert!(wait(&|| state.lock().unwrap().listed));
        assert_eq!(state.lock().unwrap().screen, "hi");
        drop(Viewing(Arc::clone(&state), stop));
        assert!(wait(&|| watching.is_finished()));
    }

    #[test]
    fn a_reply_older_than_the_stream_is_dropped() {
        let mut s = State {
            screen: "streamed".into(),
            streamed: 4,
            ..State::default()
        };
        adopt(&mut s, 3, &json!({"screen": "stale reply"}));
        assert_eq!(s.screen, "streamed");
        adopt(&mut s, 4, &json!({"screen": "fresh reply"}));
        assert_eq!(s.screen, "fresh reply");
        adopt(&mut s, 4, &json!({}));
        assert_eq!(s.screen, "fresh reply");
    }

    #[test]
    fn a_character_cut_by_a_read_is_typed_whole() {
        let bytes = "aש日📄\x1b[Az".as_bytes();
        let want = parse(bytes);
        assert!(!want.contains(&Input::Text('\u{fffd}')));
        for split in 0..=bytes.len() {
            let mut held = bytes[..split].to_vec();
            let mut got = inputs(&mut held);
            held.extend_from_slice(&bytes[split..]);
            got.extend(inputs(&mut held));
            assert_eq!(got, want, "split {split}");
        }
    }

    #[test]
    fn deltas_edit_lines_and_truncate() {
        let key = json!({"screen_full": true, "screen": "a\nb\nc\nd\ne\nf"});
        let s = apply("old", &key);
        assert_eq!(s, "a\nb\nc\nd\ne\nf");
        let delta = json!({"screen_full": false, "screen": "", "screen_lines": 5,
            "screen_edits": [{"i": 1, "text": "B"}, {"i": 4, "text": "E"}]});
        assert_eq!(apply(&s, &delta), "a\nB\nc\nd\nE");
    }

    #[test]
    fn wheel_reports_decode_and_clicks_are_dropped() {
        assert_eq!(
            inputs(
                &mut b"\x1b[<64;10;5M\x1b[<65;3;7M\x1b[<0;1;1M\x1b[<0;1;1m\x1b[<68;2;2Mx".to_vec()
            ),
            [
                Input::Wheel {
                    up: true,
                    row: 5,
                    col: 10
                },
                Input::Wheel {
                    up: false,
                    row: 7,
                    col: 3
                },
                Input::Wheel {
                    up: true,
                    row: 2,
                    col: 2
                },
                Input::Text('x'),
            ]
        );
    }

    #[test]
    fn a_wheel_report_split_across_reads_is_never_typed() {
        let burst: Vec<u8> = b"\x1b[<64;10;5M".repeat(100);
        let mut held = Vec::new();
        let mut got = Vec::new();
        for chunk in burst.chunks(1024) {
            held.extend_from_slice(chunk);
            got.extend(inputs(&mut held));
        }
        assert!(held.is_empty());
        assert_eq!(got.len(), 100);
        assert!(
            got.iter().all(|i| matches!(i, Input::Wheel { .. })),
            "{got:?}"
        );
        held.extend_from_slice(b"\x1b");
        assert_eq!(inputs(&mut held), []);
        assert_eq!(held, b"\x1b");
        assert_eq!(inputs(&mut Vec::new()), []);
    }

    #[test]
    fn keys_map_to_wire_names() {
        assert_eq!(
            inputs(&mut b"a\x7f\r\x1b[A\x1b[1;2B\x1b[1;3D\x1b\t\x1b[Z\x03".to_vec()),
            [
                Input::Text('a'),
                Input::Back,
                Input::Enter,
                Input::Key("up".into()),
                Input::Key("shift-down".into()),
                Input::Key("alt-left".into()),
                Input::Key("escape".into()),
                Input::Key("tab".into()),
                Input::Key("shift-tab".into()),
                Input::Key("ctrl-c".into()),
            ]
        );
    }

    const RED: u32 = crate::terminal::COLOR_SET | 0xcd0000;

    #[test]
    fn colored_lines_follow_the_runs() {
        assert_eq!(
            colored(
                "a📦bcd",
                &[2, RED, 0, 1, 1, 0, 0, 0, 1, 0, RED, 16],
                80,
                None
            ),
            "\x1b[0;1;38;2;205;0;0ma📦\x1b[0mb\x1b[0;7;48;2;205;0;0mc\x1b[0md"
        );
        assert_eq!(
            colored("abcdef", &[6, RED, 0, 0], 3, None),
            "\x1b[0;38;2;205;0;0mabc\x1b[0m"
        );
        assert_eq!(
            colored("ab", &[5, RED, 0, 0], 80, None),
            "\x1b[0;38;2;205;0;0mab\x1b[0m"
        );
        assert_eq!(colored("plain", &[], 80, None), "plain");
        assert_eq!(
            colored(
                "ab",
                &[1, RED, 0, 0],
                4,
                Some((RED, crate::terminal::COLOR_SET))
            ),
            "\x1b[0;38;2;205;0;0;48;2;0;0;0mab  \x1b[0m"
        );
    }

    #[test]
    fn colors_reply_parses_only_its_own_shape() {
        let body = br#"{"at":5,"lines":[{"i":2,"text":"hi","runs":[2,16777421,0,1]}]}"#;
        let (got, base) = parse_colors(body).unwrap();
        assert_eq!(base, None);
        assert_eq!(
            parse_colors(br#"{"at":5,"fg":16777421,"bg":16777216,"lines":[]}"#)
                .unwrap()
                .1,
            Some((16777421, 16777216))
        );
        assert_eq!(got.len(), 1);
        assert_eq!(got[&2], ("hi".to_string(), vec![2, 16777421, 0, 1]));
        assert_eq!(parse_colors(b"<!doctype html>"), None);
        assert_eq!(parse_colors(b"{}"), None);
    }
}
