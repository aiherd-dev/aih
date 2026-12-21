use crate::access_link::pct;
use crate::relay_client::Dial;
use base64::{engine::general_purpose::STANDARD, Engine};
use std::io::Write;

#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Proto {
    Kitty,
    Iterm,
    Text,
}

pub fn detect(env: impl Fn(&str) -> Option<String>) -> Proto {
    if env("TMUX").is_some() {
        return Proto::Text;
    }
    let program = env("TERM_PROGRAM").unwrap_or_default();
    if env("TERM").as_deref() == Some("xterm-kitty")
        || env("KITTY_WINDOW_ID").is_some()
        || program.eq_ignore_ascii_case("ghostty")
        || program == "WezTerm"
    {
        return Proto::Kitty;
    }
    if program == "iTerm.app" {
        return Proto::Iterm;
    }
    Proto::Text
}

pub fn is_image(path: &str) -> bool {
    let ext = path.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase());
    matches!(
        ext.as_deref(),
        Some("png" | "jpg" | "jpeg" | "gif" | "webp")
    )
}

pub fn kitty(png: &[u8]) -> Vec<u8> {
    let b64 = STANDARD.encode(png);
    let chunks: Vec<&[u8]> = b64.as_bytes().chunks(4096).collect();
    let mut out = Vec::new();
    for (i, chunk) in chunks.iter().enumerate() {
        let more = u8::from(i + 1 < chunks.len());
        if i == 0 {
            write!(out, "\x1b_Ga=T,f=100,q=2,m={more};").unwrap();
        } else {
            write!(out, "\x1b_Gm={more};").unwrap();
        }
        out.extend_from_slice(chunk);
        out.extend_from_slice(b"\x1b\\");
    }
    out
}

pub const KITTY_CLEAR: &[u8] = b"\x1b_Ga=d,d=A,q=2\x1b\\";

pub fn iterm(bytes: &[u8], name: &str) -> Vec<u8> {
    format!(
        "\x1b]1337;File=inline=1;size={};name={}:{}\x07",
        bytes.len(),
        STANDARD.encode(name),
        STANDARD.encode(bytes)
    )
    .into_bytes()
}

/// Window size in pixels, when the terminal reports it.
fn pixels() -> Option<(u32, u32)> {
    let mut w: libc::winsize = unsafe { std::mem::zeroed() };
    let ok = unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut w) } == 0;
    (ok && w.ws_xpixel > 0 && w.ws_ypixel > 0 && w.ws_row > 2).then(|| {
        let row = u32::from(w.ws_ypixel) / u32::from(w.ws_row);
        (u32::from(w.ws_xpixel), u32::from(w.ws_ypixel) - 2 * row)
    })
}

/// PNG bytes that fit the window, with the original's dimensions.
fn fit(bytes: &[u8]) -> Option<(Vec<u8>, (u32, u32))> {
    let img = image::load_from_memory(bytes).ok()?;
    let dims = (img.width(), img.height());
    let img = match pixels() {
        Some((w, h)) if img.width() > w || img.height() > h => img.thumbnail(w, h),
        _ => img,
    };
    let mut png = std::io::Cursor::new(Vec::new());
    img.write_to(&mut png, image::ImageFormat::Png).ok()?;
    Some((png.into_inner(), dims))
}

/// Draw the image full screen until a key; the caller repaints after.
pub fn preview(dial: &Dial, name: &str, path: &str) -> crate::error::Result<()> {
    show(
        path,
        dial.get(&format!("/api/tty/{name}/file/raw?path={}", pct(path))),
    )
}

/// Show a fetched image full screen until a key, captioned with `path`'s
/// file name; the caller repaints after.
pub fn show(path: &str, fetched: crate::error::Result<(u16, Vec<u8>)>) -> crate::error::Result<()> {
    let proto = detect(|k| std::env::var(k).ok());
    let file = &crate::util::terminal_label(path.rsplit('/').next().unwrap_or(path));
    let mut out = super::overlay::CLEAR.as_bytes().to_vec();
    let status = match fetched {
        Ok((200, bytes)) => match (proto, fit(&bytes)) {
            (Proto::Kitty, Some((png, (w, h)))) => {
                out.extend(kitty(&png));
                format!("{file} · {w}×{h}")
            }
            (Proto::Iterm, Some((png, (w, h)))) => {
                out.extend(iterm(&png, file));
                format!("{file} · {w}×{h}")
            }
            (_, Some((_, (w, h)))) => {
                format!(
                    "{file} · {w}×{h} · {} bytes · this terminal shows no images",
                    bytes.len()
                )
            }
            (_, None) => format!(
                "{file} · {} bytes · not an image this can decode",
                bytes.len()
            ),
        },
        Ok((s, _)) => format!("{file}: HTTP {s}"),
        Err(e) => format!("{file}: {e}"),
    };
    write!(out, "\r\n\x1b[2m{status} · any key\x1b[0m").unwrap();
    let mut stdout = std::io::stdout().lock();
    stdout.write_all(&out)?;
    stdout.flush()?;
    drop(stdout);
    let read = super::overlay::any_key();
    if proto == Proto::Kitty {
        crate::cli_print!("{}", String::from_utf8_lossy(KITTY_CLEAR))?;
    }
    read?;
    Ok(())
}

/// Image files the pane's screen names, as the herd resolved them.
pub fn images(dial: &Dial, name: &str) -> Vec<String> {
    super::get_json(dial, &format!("/api/tty/{name}"))["files"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|f| f["path"].as_str())
        .filter(|p| is_image(p))
        .map(str::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
        move |k| {
            pairs
                .iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| v.to_string())
        }
    }

    #[test]
    fn detects_the_terminal() {
        assert_eq!(detect(env(&[("TERM", "xterm-kitty")])), Proto::Kitty);
        assert_eq!(detect(env(&[("KITTY_WINDOW_ID", "1")])), Proto::Kitty);
        assert_eq!(detect(env(&[("TERM_PROGRAM", "ghostty")])), Proto::Kitty);
        assert_eq!(detect(env(&[("TERM_PROGRAM", "WezTerm")])), Proto::Kitty);
        assert_eq!(detect(env(&[("TERM_PROGRAM", "iTerm.app")])), Proto::Iterm);
        assert_eq!(
            detect(env(&[("TERM_PROGRAM", "iTerm.app"), ("TMUX", "/tmp/x")])),
            Proto::Text
        );
        assert_eq!(detect(env(&[("TERM", "xterm-256color")])), Proto::Text);
    }

    #[test]
    fn kitty_chunks_at_4096() {
        for len in [10usize, 3072, 3073, 9000] {
            let out = String::from_utf8(kitty(&vec![7u8; len])).unwrap();
            let chunks: Vec<&str> = out.split("\x1b\\").filter(|c| !c.is_empty()).collect();
            let b64_len = len.div_ceil(3) * 4;
            assert_eq!(chunks.len(), b64_len.div_ceil(4096), "len {len}");
            for (i, c) in chunks.iter().enumerate() {
                let (head, data) = c.split_once(';').unwrap();
                assert!(data.len() <= 4096);
                let last = i + 1 == chunks.len();
                assert!(head.ends_with(if last { "m=0" } else { "m=1" }), "{head}");
                assert_eq!(i == 0, head.contains("a=T,f=100"), "{head}");
            }
        }
    }

    #[test]
    fn image_extensions() {
        assert!(is_image("/x/shot.PNG"));
        assert!(is_image("a.webp"));
        assert!(!is_image("src/main.rs"));
        assert!(!is_image("png"));
        assert!(!is_image("logo.svg") && !is_image("a.heic") && !is_image("a.bmp"));
    }
}
