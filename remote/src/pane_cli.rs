use crate::error::{AppError, Result};
use crate::relay_client::Dial;
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::Arc;

#[cfg(unix)]
mod attach;
#[cfg(unix)]
mod borrowed;
#[cfg(unix)]
mod clipboard;
#[cfg(unix)]
mod files;
#[cfg(unix)]
mod image;
#[cfg(unix)]
mod overlay;
#[cfg(unix)]
mod picker;
#[cfg(unix)]
mod prefix;
#[cfg(unix)]
mod term;

fn err(s: impl Into<String>) -> AppError {
    AppError::Client(s.into())
}

#[derive(Debug, PartialEq)]
pub enum Kind {
    Owned,
    Borrowed(String),
    Closed,
}

pub fn classify(status: u16, body: &Value, owned: bool, has_history: bool) -> Option<Kind> {
    match status {
        _ if owned => Some(Kind::Owned),
        200 => Some(match body["terminal_type"].as_str() {
            Some("aih") => Kind::Owned,
            t => Kind::Borrowed(t.unwrap_or("").to_string()),
        }),
        404 if has_history => Some(Kind::Closed),
        _ => None,
    }
}

// A Linux herd names /dev/pts/3 "pts-3"; this client may be on another OS.
fn wire_name(tty: &str) -> String {
    let name = tty.trim_start_matches("/dev/");
    match name.strip_prefix("pts/") {
        Some(n) if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => format!("pts-{n}"),
        _ => name.to_string(),
    }
}

pub fn run(dial: Arc<Dial>, tty: Option<&str>, history: bool, json: bool) -> Result<()> {
    let (mut name, history, json) = match tty {
        Some(tty) => (wire_name(tty), history, json),
        None => {
            let Some(picked) = list(&dial, json)? else {
                return Ok(());
            };
            (wire_name(&picked), false, false)
        }
    };
    while let Some(next) = show_pane(&dial, &name, history, json)? {
        name = wire_name(&next);
    }
    Ok(())
}

fn show_pane(dial: &Arc<Dial>, name: &str, history: bool, json: bool) -> Result<Option<String>> {
    let (status, body) = dial.get(&format!("/api/tty/{name}"))?;
    let screen: Value = if status == 200 {
        serde_json::from_slice(&body).map_err(|e| err(format!("/api/tty/{name}: {e}")))?
    } else {
        Value::Null
    };
    let doc = if history || status == 404 {
        history_doc(dial, name)
    } else {
        String::new()
    };
    let owned = status != 200
        && get_json(dial, "/api/panes")["panes"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|p| p["tty"].as_str() == Some(name));
    let kind =
        classify(status, &screen, owned, !doc.trim().is_empty()).ok_or_else(|| match status {
            404 => err(format!(
                "no pane {name} and no history for it — `aih pane` lists them"
            )),
            s => err(format!("GET /api/tty/{name}: {s}")),
        })?;
    #[cfg(unix)]
    if kind == Kind::Owned && !json && !history && picker::interactive() {
        return attach::attach(Arc::clone(dial), name);
    }
    #[cfg(unix)]
    if matches!(kind, Kind::Borrowed(_)) && !json && !history && picker::interactive() {
        let screen = screen["screen"].as_str().unwrap_or("");
        return borrowed::view(Arc::clone(dial), name, screen);
    }
    crate::cli_println!(
        "{}",
        pane_output(name, &kind, &screen, &doc, history, json)?
    )?;
    Ok(None)
}

fn pane_output(
    name: &str,
    kind: &Kind,
    screen: &Value,
    doc: &str,
    history: bool,
    json: bool,
) -> Result<String> {
    if history || *kind == Kind::Closed {
        if doc.trim().is_empty() {
            return Err(err(format!("no history for {name}")));
        }
        return Ok(if json {
            serde_json::json!({"tty": name, "history": doc}).to_string()
        } else {
            doc.trim_end().to_string()
        });
    }
    if json && !screen.is_null() {
        return Ok(screen.to_string());
    }
    screen["screen"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| {
            err(format!(
                "the herd has not captured {name}'s screen yet — attach from a terminal"
            ))
        })
}

#[cfg(unix)]
fn backoff(attempt: u32) -> std::time::Duration {
    std::time::Duration::from_millis(300u64 << attempt.min(5))
        .min(std::time::Duration::from_secs(10))
}

fn get_json(dial: &Dial, path: &str) -> Value {
    match dial.get(path) {
        Ok((200, body)) => serde_json::from_slice(&body).unwrap_or(Value::Null),
        _ => Value::Null,
    }
}

fn history_doc(dial: &Dial, name: &str) -> String {
    match dial.get(&format!("/api/tty/{name}/history/doc")) {
        Ok((200, doc)) => String::from_utf8_lossy(&doc).into_owned(),
        _ => String::new(),
    }
}

#[derive(Clone)]
pub struct Row {
    pub tty: String,
    pub manager: String,
    pub what: String,
}

impl Row {
    pub fn text(&self) -> String {
        format!("{} {} {}", self.tty, self.manager, self.what)
    }
}

/// stdin and stdout are a terminal, so a picker can run.
pub fn interactive() -> bool {
    #[cfg(unix)]
    return picker::interactive();
    #[cfg(not(unix))]
    false
}

/// Let the user pick a row; its `tty` field, or None when they quit.
pub fn pick(rows: &[Row]) -> Result<Option<String>> {
    #[cfg(unix)]
    return picker::pick(rows);
    #[cfg(not(unix))]
    {
        let _ = rows;
        Ok(None)
    }
}

pub fn rows(
    terminals: Option<&Value>,
    panes: Option<&Value>,
    summaries: Option<&Value>,
) -> Vec<Row> {
    let mut by_tty: BTreeMap<String, Row> = BTreeMap::new();
    for t in terminals.and_then(Value::as_array).into_iter().flatten() {
        let tty = t["tty"].as_str().unwrap_or("").trim_start_matches("/dev/");
        let mut names: Vec<&str> = Vec::new();
        for c in t["processes"].as_array().into_iter().flatten() {
            let Some(c) = c["command"]
                .as_str()
                .and_then(|c| c.split_whitespace().next())
            else {
                continue;
            };
            let c = c.rsplit('/').next().unwrap_or(c).trim_start_matches('-');
            if c.starts_with(|ch: char| ch.is_ascii_alphabetic()) && !names.contains(&c) {
                names.push(c);
            }
        }
        by_tty.insert(
            tty.to_string(),
            Row {
                tty: tty.to_string(),
                manager: t["manager"].as_str().unwrap_or("").to_string(),
                what: names.join(" "),
            },
        );
    }
    for p in panes
        .and_then(|v| v["panes"].as_array())
        .into_iter()
        .flatten()
    {
        let tty = p["tty"].as_str().unwrap_or("").trim_start_matches("/dev/");
        let row = by_tty.entry(tty.to_string()).or_insert_with(|| Row {
            tty: tty.to_string(),
            manager: String::new(),
            what: String::new(),
        });
        row.manager = "aih".into();
        if row.what.is_empty() {
            row.what = p["title"].as_str().unwrap_or("").to_string();
        }
    }
    for v in summaries.and_then(Value::as_array).into_iter().flatten() {
        let tty = v["tty"].as_str().unwrap_or("").trim_start_matches("/dev/");
        let topic = v["topic"].as_str().filter(|t| !t.is_empty());
        if let (Some(row), Some(topic)) = (by_tty.get_mut(tty), topic.or(v["summary"].as_str())) {
            row.what = topic.to_string();
        }
    }
    by_tty.into_values().filter(|r| !r.tty.is_empty()).collect()
}

/// One picker row per `/api/search-text` snippet: the pane, its title (or
/// "closed"), and the matching line.
pub fn search_rows(hits: &Value) -> Vec<Row> {
    let mut rows = Vec::new();
    for h in hits.as_array().into_iter().flatten() {
        let tty = h["tty"].as_str().unwrap_or("").to_string();
        let manager = if h["live"].as_bool() == Some(true) {
            h["title"].as_str().unwrap_or("").to_string()
        } else {
            "closed".to_string()
        };
        for s in h["snippets"].as_array().into_iter().flatten() {
            rows.push(Row {
                tty: tty.clone(),
                manager: manager.clone(),
                what: format!(
                    "{}: {}",
                    s["line"].as_u64().unwrap_or(0),
                    s["text"].as_str().unwrap_or("").trim()
                ),
            });
        }
    }
    rows
}

/// `half` lines either side of the hit, the hit marked `▶ `. The herd's line
/// numbers index the stitched doc, but the doc is re-stitched on every read, so
/// the nearest line that still holds the snippet wins over the number.
pub fn context(doc: &str, row: &Row, half: usize) -> Vec<String> {
    let (line, snippet) = row.what.split_once(": ").unwrap_or(("", ""));
    let Ok(line) = line.parse::<usize>() else {
        return Vec::new();
    };
    let lines: Vec<&str> = doc.lines().collect();
    if lines.is_empty() {
        return Vec::new();
    }
    let core = snippet.trim_matches('…').trim();
    let hit = (0..lines.len())
        .filter(|&i| !core.is_empty() && lines[i].contains(core))
        .min_by_key(|&i| i.abs_diff(line))
        .unwrap_or(line.min(lines.len() - 1));
    let (from, to) = (hit.saturating_sub(half), (hit + half + 1).min(lines.len()));
    (from..to)
        .map(|i| format!("{}{}", if i == hit { "▶ " } else { "  " }, lines[i]))
        .collect()
}

#[cfg(unix)]
fn search_context(
    dial: &Dial,
    docs: &std::cell::RefCell<BTreeMap<String, String>>,
    row: &Row,
) -> Vec<String> {
    let mut docs = docs.borrow_mut();
    let doc = docs
        .entry(row.tty.clone())
        .or_insert_with(|| history_doc(dial, &row.tty));
    context(doc, row, 4)
}

#[cfg(unix)]
fn search_pick(dial: &Dial, rows: &[Row], title: &str) -> Result<Option<String>> {
    let docs = std::cell::RefCell::new(BTreeMap::new());
    let search = |q: &str| search_content(dial, q);
    let preview = |r: &Row| search_context(dial, &docs, r);
    picker::pick_with(rows, title, Some(&search), Some(&preview))
}

#[cfg(unix)]
fn search_content(dial: &Dial, q: &str) -> (String, Vec<Row>) {
    let hits = get_json(
        dial,
        &format!("/api/search-text?q={}", crate::access_link::pct(q)),
    );
    let rows = search_rows(&hits);
    let panes = rows
        .iter()
        .map(|r| &r.tty)
        .collect::<std::collections::BTreeSet<_>>()
        .len();
    let title = match panes {
        0 if hits.is_null() => format!("/{q} · the search failed"),
        0 => format!("/{q} · nothing"),
        n => format!("/{q} · {n} panes"),
    };
    (title, rows)
}

fn pane_rows(dial: &Dial) -> Result<Vec<Row>> {
    let terminals = get_json(dial, "/api/terminals");
    let panes = get_json(dial, "/api/panes");
    if terminals.is_null() && panes.is_null() {
        return Err(err(
            "the herd answered neither /api/terminals nor /api/panes",
        ));
    }
    let summaries = get_json(dial, "/api/summaries");
    Ok(rows(Some(&terminals), Some(&panes), Some(&summaries)))
}

#[cfg(unix)]
fn neighbour(rows: &[Row], name: &str, forward: bool) -> Option<String> {
    let at = rows.iter().position(|r| r.tty == name)?;
    let step = if forward { 1 } else { rows.len() - 1 };
    let next = &rows[(at + step) % rows.len()].tty;
    (next != name).then(|| next.clone())
}

#[cfg(unix)]
fn shell_request(screen: &Value, (rows, cols): (u16, u16)) -> Value {
    let mut body = serde_json::json!({"rows": rows, "cols": cols});
    if let Some(cwd) = screen["cwd"].as_str().filter(|cwd| !cwd.is_empty()) {
        body["cwd"] = cwd.into();
    }
    body
}

#[cfg(unix)]
fn new_shell(dial: &Dial, like: &str) -> std::result::Result<String, String> {
    let screen = get_json(dial, &format!("/api/tty/{like}"));
    let body = shell_request(&screen, term::size());
    let headers = [("content-type", "application/json")];
    match dial.post("/api/panes", &headers, body.to_string().as_bytes()) {
        Ok((200, reply)) => serde_json::from_slice::<Value>(&reply)
            .ok()
            .and_then(|v| v["tty"].as_str().map(str::to_string))
            .ok_or_else(|| "the herd started a shell but did not name it".into()),
        Ok((status, _)) => Err(format!("the herd would not start a shell (HTTP {status})")),
        Err(e) => Err(format!("no new shell: {e}")),
    }
}

fn list(dial: &Dial, json: bool) -> Result<Option<String>> {
    let rows = pane_rows(dial)?;
    #[cfg(unix)]
    if !json && !rows.is_empty() && picker::interactive() {
        return search_pick(dial, &rows, "");
    }
    if json {
        let v: Vec<Value> = rows
            .iter()
            .map(|r| serde_json::json!({"tty": r.tty, "manager": r.manager, "what": r.what}))
            .collect();
        crate::cli_println!("{}", Value::Array(v))?;
        return Ok(None);
    }
    if rows.is_empty() {
        crate::cli_println!("no panes")?;
    }
    for r in rows {
        crate::cli_println!(
            "{:<24} {:<18} {}",
            crate::util::terminal_label(&r.tty),
            crate::util::terminal_label(&r.manager),
            crate::util::terminal_label(&r.what)
        )?;
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn new_shell_uses_the_herds_default_when_the_panes_directory_is_unknown() {
        use serde_json::json;
        for screen in [Value::Null, json!({}), json!({"cwd": ""})] {
            assert_eq!(
                shell_request(&screen, (8, 40)),
                json!({"rows": 8, "cols": 40})
            );
        }
        let screen = json!({"cwd": "/a project"});
        assert_eq!(shell_request(&screen, (8, 40))["cwd"], "/a project");
    }

    #[cfg(unix)]
    #[test]
    fn next_and_previous_wrap_around_the_pane_list() {
        let rows: Vec<Row> = ["ttys1", "ttys2", "ttys3"]
            .iter()
            .map(|t| Row {
                tty: t.to_string(),
                manager: String::new(),
                what: String::new(),
            })
            .collect();
        assert_eq!(neighbour(&rows, "ttys1", true).as_deref(), Some("ttys2"));
        assert_eq!(neighbour(&rows, "ttys3", true).as_deref(), Some("ttys1"));
        assert_eq!(neighbour(&rows, "ttys1", false).as_deref(), Some("ttys3"));
        assert_eq!(neighbour(&rows[..1], "ttys1", true), None);
        assert_eq!(neighbour(&rows, "gone", true), None);
    }

    #[test]
    fn a_linux_pty_path_becomes_its_wire_name() {
        assert_eq!(wire_name("/dev/pts/3"), "pts-3");
        assert_eq!(wire_name("pts/12"), "pts-12");
        assert_eq!(wire_name("/dev/ttys004"), "ttys004");
        assert_eq!(wire_name("pts-3"), "pts-3");
        assert_eq!(wire_name("pts/../x"), "pts/../x");
    }
    use serde_json::json;

    #[test]
    fn json_history_remains_machine_readable_for_live_and_closed_panes() {
        let screen = json!({"terminal_type": "aih", "screen": "current"});
        let doc = "old \"quoted\" output\nsecond line\n";
        for (kind, history) in [(Kind::Owned, true), (Kind::Closed, false)] {
            let rendered = pane_output("ttys004", &kind, &screen, doc, history, true).unwrap();
            let value: Value = serde_json::from_str(&rendered).unwrap();
            assert_eq!(value, json!({"tty": "ttys004", "history": doc}));
        }
        let live = pane_output("ttys004", &Kind::Owned, &screen, doc, false, true).unwrap();
        assert_eq!(serde_json::from_str::<Value>(&live).unwrap(), screen);
        assert!(pane_output("ttys004", &Kind::Closed, &Value::Null, "", false, true).is_err());
    }

    #[test]
    fn classifies_pane_kinds() {
        let owned = json!({"terminal_type": "aih", "screen": "$"});
        assert_eq!(classify(200, &owned, false, false), Some(Kind::Owned));
        assert_eq!(classify(404, &Value::Null, true, false), Some(Kind::Owned));
        let tmux = json!({"terminal_type": "tmux"});
        assert_eq!(
            classify(200, &tmux, false, false),
            Some(Kind::Borrowed("tmux".into()))
        );
        let cdp = json!({"terminal_type": "Cursor agent"});
        assert_eq!(
            classify(200, &cdp, false, true),
            Some(Kind::Borrowed("Cursor agent".into()))
        );
        assert_eq!(classify(404, &Value::Null, false, true), Some(Kind::Closed));
        assert_eq!(classify(404, &Value::Null, false, false), None);
        assert_eq!(classify(500, &Value::Null, false, true), None);
    }

    #[test]
    fn search_hits_become_one_row_per_snippet() {
        let hits = json!([
            {"tty": "ttys004", "title": "Fix the relay", "live": true,
             "snippets": [{"line": 12, "text": " relay died "}, {"line": 40, "text": "relay up"}]},
            {"tty": "ttys009", "title": "old", "live": false, "snippets": [{"line": 1, "text": "x"}]}
        ]);
        let got = search_rows(&hits);
        let text: Vec<String> = got.iter().map(Row::text).collect();
        assert_eq!(
            text,
            [
                "ttys004 Fix the relay 12: relay died",
                "ttys004 Fix the relay 40: relay up",
                "ttys009 closed 1: x"
            ]
        );
    }

    #[test]
    fn context_marks_the_line_holding_the_snippet_nearest_the_number() {
        let doc = "a\nrelay died\nb\nc\nd\nrelay died again\ne";
        let row = Row {
            tty: "t".into(),
            manager: "".into(),
            what: "4: …relay died…".into(),
        };
        assert_eq!(context(doc, &row, 1), ["  d", "▶ relay died again", "  e"]);
        let row = Row {
            what: "40: nowhere".into(),
            ..row
        };
        assert_eq!(context(doc, &row, 1), ["  relay died again", "▶ e"]);
        let row = Row {
            what: "claude".into(),
            ..row
        };
        assert!(context(doc, &row, 1).is_empty());
    }

    #[test]
    fn rows_merge_terminals_and_owned_panes() {
        let terminals = json!([
            {"tty": "/dev/ttys004", "manager": "tmux",
             "processes": [{"command": "-zsh"}, {"command": "2.1.318"},
                          {"command": "/opt/bin/claude --resume"}, {"command": "zsh"}]},
            {"tty": "/dev/cursor-agent-ab12", "manager": "Cursor agent", "processes": []},
            {"tty": "/dev/ttys009", "manager": null, "processes": [{"command": "zsh"}]},
        ]);
        let panes = json!({"panes": [
            {"tty": "ttys009", "title": "build"},
            {"tty": "ttys011", "title": "logs"},
        ]});
        let summaries = json!([
            {"tty": "/dev/ttys004", "topic": "fix the relay", "summary": "long"},
            {"tty": "/dev/ttys099", "topic": "gone"},
        ]);
        let r = rows(Some(&terminals), Some(&panes), Some(&summaries));
        let got: Vec<(&str, &str, &str)> = r
            .iter()
            .map(|r| (r.tty.as_str(), r.manager.as_str(), r.what.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                ("cursor-agent-ab12", "Cursor agent", ""),
                ("ttys004", "tmux", "fix the relay"),
                ("ttys009", "aih", "zsh"),
                ("ttys011", "aih", "logs"),
            ]
        );
        assert_eq!(rows(None, Some(&panes), None).len(), 2);
        let r = rows(Some(&terminals), None, None);
        assert_eq!(r[1].what, "zsh claude");
    }
}
