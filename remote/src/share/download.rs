//! Recipient side of a single-file share. The URL fragment stays on this machine.
use super::{
    sftp::{frame, num, string, Reader, BAD, FILE_ATTRS, MAX_READ},
    valid_id,
};
use crate::{
    capability::CapabilityKind,
    error::{AppError, Result},
    relay_client::{Dial, StreamRequest},
};
use serde::Deserialize;
use std::{
    io::{self, Write},
    path::{Path, PathBuf},
    time::Duration,
};
use tempfile::NamedTempFile;
use tokio::signal::unix::{signal, SignalKind};

fn err(message: impl Into<String>) -> AppError {
    AppError::Client(message.into())
}

#[derive(Deserialize)]
struct Metadata {
    version: u32,
    name: String,
    directory: bool,
    max_read: u32,
}

fn destination(name: &str, output: Option<&Path>) -> Result<PathBuf> {
    // OPEN uses the original name, even with -o. Match the worker’s Root::path rules.
    if matches!(name, "" | "." | "..") || name.len() > 4096 || name.contains(['/', '\\', ':', '\0'])
    {
        return Err(err(
            "unsupported shared filename. Ask the sender to rename the file",
        ));
    }
    // Never let a sender silently choose a dotfile or disguise an extension
    // with invisible characters, including bidi overrides and line breaks.
    static INVISIBLE: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]").unwrap());
    if output.is_none() && (name.starts_with('.') || INVISIBLE.is_match(name)) {
        return Err(err(
            "use --output FILE to choose a name for this hidden or unusually named file",
        ));
    }
    let path = output.unwrap_or_else(|| Path::new(name));
    match path.symlink_metadata() {
        Ok(m) if m.is_dir() => Err(err(
            "destination is a directory. Choose a filename with --output FILE",
        )),
        Ok(_) => Err(err(format!(
            "{} already exists. Choose another name with --output FILE",
            crate::util::terminal_label(&path.to_string_lossy())
        ))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(path.to_owned()),
        Err(e) => Err(e.into()),
    }
}

async fn request(
    dial: &Dial,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<Vec<u8>> {
    // Retrying the same open_id or sequence number is idempotent. Never include
    // the link, relay diagnostics or an untrusted response body in an error.
    for attempt in 0..3 {
        if attempt > 0 {
            tokio::time::sleep(Duration::from_millis(100 * attempt)).await;
        }
        match dial
            .capability_request(StreamRequest {
                method,
                path,
                headers,
                body,
            })
            .await
        {
            Ok((200 | 204, bytes)) => return Ok(bytes),
            Ok((404 | 410, _)) => break,
            Ok((429, _)) => return Err(err("too many open share sessions. Try again later")),
            Ok((status, _)) => return Err(err(format!("share returned HTTP {status}"))),
            Err(_) => continue,
        }
    }
    Err(err(
        "share unavailable. Check the URL and connection. The sender may be offline or the URL may have expired or been revoked",
    ))
}

const MAX_URL: usize = 8192;

async fn clipboard(command: std::process::Command) -> Option<String> {
    use std::process::Stdio;
    use tokio::io::AsyncReadExt;
    let mut helper = tokio::process::Command::from(command)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .ok()?;
    let mut url = String::new();
    helper
        .stdout
        .take()?
        .take((MAX_URL + 1) as u64)
        .read_to_string(&mut url)
        .await
        .ok()?;
    if url.len() > MAX_URL || !helper.wait().await.ok()?.success() {
        return None;
    }
    Some(url)
}

async fn clipboard_url() -> Option<String> {
    let url = clipboard(crate::connection::clipboard_command()).await;
    #[cfg(not(target_os = "macos"))]
    if url.is_none() {
        let mut command = std::process::Command::new("xclip");
        command.args(["-selection", "clipboard", "-o"]);
        return clipboard(command).await;
    }
    url
}

async fn read_source(input: Option<&str>) -> Result<Dial> {
    let url = match input {
        None => tokio::time::timeout(Duration::from_secs(5), clipboard_url())
            .await
            .ok()
            .flatten()
            .ok_or_else(|| {
                err("cannot read the clipboard. Pass a quoted URL or use aih share -g - for stdin")
            })?,
        Some("-") => {
            use std::io::{BufRead, Read};
            let mut url = String::new();
            std::io::stdin()
                .lock()
                .take((MAX_URL + 1) as u64)
                .read_line(&mut url)?;
            url
        }
        Some(url) => url.to_owned(),
    };
    if url.len() > MAX_URL {
        return Err(err("share URL is too long"));
    }
    Dial::from_capability_link(url.trim(), CapabilityKind::FileShare).map_err(|_| {
        if input.is_none() {
            err("the clipboard does not contain a valid share URL. Copy the entire URL, including the part after #")
        } else {
            err("invalid share URL. Quote the entire URL, including the part after #")
        }
    })
}

async fn open_session(dial: &Dial) -> Result<String> {
    let open_id = aih_ohttp::hex(&aih_ohttp::rand_bytes::<16>());
    let body = serde_json::json!({"open_id": open_id}).to_string();
    let bytes = request(
        dial,
        "POST",
        "/share/sessions",
        &[("content-type", "application/json")],
        body.as_bytes(),
    )
    .await?;
    #[derive(Deserialize)]
    struct Open {
        sid: String,
    }
    let Open { sid } = serde_json::from_slice(&bytes).map_err(|_| err("invalid share session"))?;
    if !valid_id(&sid) {
        return Err(err("invalid share session"));
    }
    Ok(format!("/share/sessions/{sid}"))
}

// Respect inherited dispositions such as SIGHUP ignored by nohup. The CLI
// exits after this command, so Tokio can own the remaining handlers until exit.
async fn cancellation(kind: SignalKind) -> Result<()> {
    // SAFETY: a null action only queries the disposition. Supply a writable
    // sigaction and inspect the handler only after a successful query.
    let mut old: libc::sigaction = unsafe { std::mem::zeroed() };
    if unsafe { libc::sigaction(kind.as_raw_value(), std::ptr::null(), &mut old) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    if old.sa_sigaction == libc::SIG_IGN {
        return std::future::pending().await;
    }
    signal(kind)?.recv().await;
    Err(AppError::UserCancelled)
}

/// Download a file using just its share URL. A missing URL means the clipboard.
pub async fn download(input: Option<&str>, output: Option<&Path>) -> Result<PathBuf> {
    let dial = read_source(input).await?;
    let bytes = request(&dial, "GET", "/share", &[], &[]).await?;
    let meta: Metadata =
        serde_json::from_slice(&bytes).map_err(|_| err("invalid share metadata"))?;
    if meta.version != 1 || meta.max_read == 0 {
        return Err(err("unsupported share metadata"));
    }
    if meta.directory {
        return Err(err(
            "this URL shares a directory. Open it in a browser or ask for a single-file URL",
        ));
    }
    let path = destination(&meta.name, output)?;
    let open = open_session(&dial);
    tokio::pin!(open);
    let mut session = None;
    let result = tokio::select! {
        biased;
        signal = cancellation(SignalKind::interrupt()) => signal,
        signal = cancellation(SignalKind::terminate()) => signal,
        signal = cancellation(SignalKind::hangup()) => signal,
        result = async {
            let id = session.insert((&mut open).await?);
            save(&dial, id, &meta, &path).await
        } => result,
    };
    // On interruption let an in-flight open return its ID so we can release it.
    if session.is_none() && matches!(result, Err(AppError::UserCancelled)) {
        session = tokio::time::timeout(Duration::from_secs(2), open)
            .await
            .ok()
            .and_then(Result::ok);
    }
    // Deleting the dedicated session closes its handle even after a failed read.
    if let Some(session) = session {
        let _ = tokio::time::timeout(
            Duration::from_secs(3),
            request(&dial, "DELETE", &session, &[], &[]),
        )
        .await;
    }
    result?;
    Ok(path)
}

async fn save(dial: &Dial, session: &str, meta: &Metadata, path: &Path) -> Result<()> {
    // Stage in the destination directory so even a racing creator or a broken
    // transfer cannot replace a file or leave a partial result at the target.
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut file = NamedTempFile::new_in(parent)?;
    transfer(dial, session, meta, file.as_file_mut()).await?;
    file.as_file().sync_all()?;
    file.persist_noclobber(path).map_err(|e| e.error)?;
    Ok(())
}

enum Reply<'a> {
    Version,
    Handle(&'a [u8]),
    Size(u64),
    Data(&'a [u8]),
    Eof,
}

// The share worker speaks a fixed subset of SFTP v3. Validate the framing,
// request ID and complete payload before trusting even an EOF indication.
fn reply(bytes: &[u8], id: u32) -> std::result::Result<Reply<'_>, u32> {
    let (kind, mut r) = Reader::message(bytes)?;
    let value = if id == 0 {
        if kind != 2 || r.u32()? != 3 {
            return Err(BAD);
        }
        Reply::Version
    } else {
        if r.u32()? != id {
            return Err(BAD);
        }
        match kind {
            102 => Reply::Handle(r.string()?),
            105 if r.u32()? == FILE_ATTRS => {
                let size = r.u64()?;
                if r.u32()? & 0o170000 != 0o100000 {
                    return Err(BAD);
                }
                r.u32()?; // atime
                r.u32()?; // mtime
                Reply::Size(size)
            }
            103 => Reply::Data(r.string()?),
            101 if r.u32()? == 1 => {
                r.string()?;
                r.string()?;
                Reply::Eof
            }
            _ => return Err(BAD),
        }
    };
    r.end()?;
    Ok(value)
}

async fn transfer(
    dial: &Dial,
    session: &str,
    meta: &Metadata,
    file: &mut impl Write,
) -> Result<()> {
    let invalid = || err("unexpected response while downloading the shared file");
    let mut handle = Vec::new();
    let mut offset = 0u64;
    let mut size = 0;
    let count = meta.max_read.min(MAX_READ);
    // Only one outstanding message. Reuse its session sequence as the SFTP
    // request ID, except for INIT which has no ID.
    for id in 0..=u32::MAX {
        let mut payload = id.to_be_bytes().to_vec();
        let message = match id {
            0 => frame(1, 3u32.to_be_bytes().to_vec()), // INIT
            1 => {
                string(&mut payload, meta.name.as_bytes());
                num(&mut payload, 1); // read only
                num(&mut payload, 0); // empty attributes
                frame(3, payload) // OPEN
            }
            2 => {
                string(&mut payload, &handle);
                frame(8, payload) // FSTAT
            }
            _ => {
                string(&mut payload, &handle);
                payload.extend(offset.to_be_bytes());
                num(&mut payload, count);
                frame(5, payload) // READ
            }
        };
        let headers = [
            ("content-type", "application/x-aih-sftp"),
            ("aih-share-seq", &id.to_string()),
        ];
        let bytes = request(dial, "POST", session, &headers, &message).await?;
        match reply(&bytes, id).map_err(|_| invalid())? {
            Reply::Version if id == 0 => {}
            Reply::Handle(h) if id == 1 && h.len() == 16 => handle.extend(h),
            Reply::Size(n) if id == 2 => size = n,
            Reply::Data(data) if id >= 3 && !data.is_empty() && data.len() <= count as usize => {
                offset += data.len() as u64;
                if offset > size {
                    return Err(err("shared file grew during download"));
                }
                file.write_all(data)?;
            }
            Reply::Eof if id >= 3 && offset == size => return Ok(()),
            Reply::Eof if id >= 3 => return Err(err("shared file ended early")),
            _ => return Err(invalid()),
        }
    }
    Err(err("too many chunks in shared file"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_complete_file_share_urls_are_accepted() {
        let key = "A".repeat(43);
        let prefix = format!(
            "https://share.aiherd.dev/#v=1&i={}&k={key}&p=",
            "0".repeat(32)
        );
        let valid = format!("{prefix}http%3A%2F%2F127.0.0.1%3A4321");
        let parse = |url: &str| Dial::from_capability_link(url, CapabilityKind::FileShare);
        assert!(parse(&valid).is_ok());
        assert!(Dial::from_capability_link(&valid, CapabilityKind::Expose).is_err());
        for invalid in [
            valid.replace("share.aiherd.dev", "other.example"),
            valid.replace("v=1", "v=2"),
            valid.replace("i=", "unknown="),
            valid.replace(&key, "short"),
            format!("{valid}&v=1"),
            format!("{valid}&unknown=1"),
            format!("{prefix}http://remote.example"),
            format!("{prefix}https://user@relay.example"),
            format!("{prefix}https://relay.example/path"),
        ] {
            assert!(parse(&invalid).is_err());
        }
    }

    #[test]
    fn reject_unsafe_default_filenames() {
        for name in [
            "",
            ".",
            "..",
            "../x",
            "/etc/passwd",
            "a\\b",
            "bad\nname",
            ".profile",
            "report\u{202e}txt.sh",
            "a\u{200b}b",
        ] {
            assert!(destination(name, None).is_err());
        }
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("profile.txt");
        assert_eq!(destination(".profile", Some(&target)).unwrap(), target);
        assert!(destination("a:b", Some(&target)).is_err());
    }

    #[test]
    fn validate_eof_status_id_and_frame_boundaries() {
        let mut payload = 3u32.to_be_bytes().to_vec();
        num(&mut payload, 1);
        string(&mut payload, b"end of file");
        string(&mut payload, b"");
        let eof = frame(101, payload.clone());
        assert!(matches!(reply(&eof, 3), Ok(Reply::Eof)));
        assert!(reply(&eof, 4).is_err());
        for n in 0..eof.len() {
            assert!(reply(&eof[..n], 3).is_err());
        }
        payload.push(0);
        assert!(reply(&frame(101, payload.clone()), 3).is_err());
        payload.pop();
        payload[7] = 4; // SSH_FX_FAILURE must not be treated as EOF.
        assert!(reply(&frame(101, payload), 3).is_err());
    }
}
