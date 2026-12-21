use super::get_json;
use super::overlay::{file_text, file_window, notice, page};
use super::term::Raw;
use super::{picker, Row};
use crate::access_link::pct;
use crate::relay_client::Dial;
use serde_json::Value;

/// ctrl-] f: the herd's filesystem in the picker, from the pane's directory
/// (home when unknown). A directory descends, `..` climbs, a file pages or
/// previews as an image, esc returns to the pane.
pub fn browse(dial: &Dial, raw: &Raw, name: &str) -> crate::error::Result<()> {
    let mut path = get_json(dial, &format!("/api/tty/{name}"))["cwd"]
        .as_str()
        .unwrap_or("")
        .to_string();
    loop {
        let listing = match dial.get(&format!("/api/files?path={}", pct(&path))) {
            Ok((200, body)) => serde_json::from_slice::<Value>(&body).unwrap_or(Value::Null),
            Ok((404, _)) if path.is_empty() => {
                notice("this herd has no file browser".into())?;
                return Ok(());
            }
            _ => {
                let shown = crate::util::terminal_label(&path);
                notice(format!("{shown}: not readable"))?;
                let parent = listing_parent(&path);
                if path.is_empty() || parent == path {
                    return Ok(());
                }
                path = parent;
                continue;
            }
        };
        let dir = listing["path"].as_str().unwrap_or(&path).to_string();
        let rows = rows(&listing);
        let Some(pick) = picker::pick_titled(&rows, &dir)? else {
            return Ok(());
        };
        if pick == ".." {
            path = listing["parent"].as_str().unwrap_or(&dir).to_string();
            continue;
        }
        let Some(entry) = listing["entries"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|e| label(e) == pick)
        else {
            continue;
        };
        let p = entry["path"].as_str().unwrap_or("");
        if entry["dir"].as_bool() == Some(true) {
            path = p.to_string();
        } else if super::image::is_image(p) {
            super::image::show(p, fetch_raw(dial, p))?;
        } else {
            let text = file_text(p, |at| file_window(dial, "/api/files/preview", p, at));
            page(raw, &text, "")?;
        }
    }
}

/// What the pane's own image viewer accepts; a Retina screenshot is a few
/// MiB, a 48MP phone photo under ten.
const IMAGE_MAX: usize = 16 << 20;
/// `/api/files/raw` serves at most this much per request.
const CHUNK: usize = 1 << 20;

/// The whole file, a chunk per request, until a short chunk or the cap.
fn fetch_raw(dial: &Dial, path: &str) -> crate::error::Result<(u16, Vec<u8>)> {
    let mut bytes = Vec::new();
    loop {
        let url = format!("/api/files/raw?path={}&offset={}", pct(path), bytes.len());
        let (status, chunk) = dial.get(&url)?;
        if status != 200 {
            return Ok((status, chunk));
        }
        let last = chunk.len() < CHUNK;
        bytes.extend(chunk);
        if last || bytes.len() >= IMAGE_MAX {
            return Ok((200, bytes));
        }
    }
}

fn listing_parent(path: &str) -> String {
    match path.rsplit_once('/') {
        Some(("", _)) => "/".into(),
        Some((parent, _)) => parent.into(),
        None => String::new(),
    }
}

fn label(e: &Value) -> String {
    let name = e["name"].as_str().unwrap_or("?");
    if e["dir"].as_bool() == Some(true) {
        format!("{name}/")
    } else {
        name.to_string()
    }
}

fn size(n: u64) -> String {
    match n {
        n if n < 1024 => format!("{n} B"),
        n if n < 1024 * 1024 => format!("{} K", n / 1024),
        n if n < 1024 * 1024 * 1024 => format!("{} M", n / 1024 / 1024),
        n => format!("{} G", n / 1024 / 1024 / 1024),
    }
}

/// `..` first when there is a parent, then the herd's order: directories,
/// then files, each by name.
pub fn rows(listing: &Value) -> Vec<Row> {
    let mut rows = Vec::new();
    if listing["parent"].as_str().is_some() {
        rows.push(Row {
            tty: "..".into(),
            manager: String::new(),
            what: String::new(),
        });
    }
    for e in listing["entries"].as_array().into_iter().flatten() {
        let dir = e["dir"].as_bool() == Some(true);
        rows.push(Row {
            tty: label(e),
            manager: if dir {
                String::new()
            } else {
                size(e["size"].as_u64().unwrap_or(0))
            },
            what: String::new(),
        });
    }
    if listing["truncated"].as_bool() == Some(true) {
        rows.push(Row {
            tty: String::new(),
            manager: String::new(),
            what: "… listing cut at 10000 entries".into(),
        });
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rows_climb_first_and_mark_directories() {
        let listing = json!({
            "path": "/home/u/src", "parent": "/home/u", "truncated": true,
            "entries": [
                {"name": "lib", "path": "/home/u/src/lib", "dir": true, "size": 0},
                {"name": "main.rs", "path": "/home/u/src/main.rs", "dir": false, "size": 2048},
            ]
        });
        let got = rows(&listing);
        let labels: Vec<&str> = got.iter().map(|r| r.tty.as_str()).collect();
        assert_eq!(labels, ["..", "lib/", "main.rs", ""]);
        assert_eq!(got[2].manager, "2 K");
        assert!(got[3].what.contains("10000"));
        assert!(rows(&json!({"path": "/", "entries": []})).is_empty());
        assert_eq!(listing_parent("/"), "/");
        assert_eq!(listing_parent("/a"), "/");
        assert_eq!(listing_parent("a"), "");
    }
}
