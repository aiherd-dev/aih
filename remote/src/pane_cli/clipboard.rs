use super::prefix::{Out, PASTE_END, PASTE_START};
use crate::relay_client::Dial;
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::json;
use std::collections::VecDeque;
use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    mpsc, Arc,
};
use std::time::{Duration, Instant};

use crate::paste_image::{Ack, CHUNK, MAX_IMAGE as LIMIT};
type Result<T> = std::result::Result<T, String>;

// No compiler or optional clipboard app is needed on macOS. Preserve encoded
// images, including PNG-only pasteboards; convert screenshot TIFFs with AppKit.
#[cfg(target_os = "macos")]
const MAC_IMAGE: &str = r#"ObjC.import('AppKit'); (() => {
 const pb = $.NSPasteboard.generalPasteboard;
 function write(data) {
   if (data.length > 16777216) throw Error('Image exceeds 16 MiB');
   $.NSFileHandle.fileHandleWithStandardOutput.writeData(data);
 }
 for (const type of ['public.png', 'public.jpeg', 'org.webmproject.webp', 'com.compuserve.gif']) {
   const data = pb.dataForType(type);
   if (!data.isNil()) { write(data); return; }
 }
 const tiff = pb.dataForType('public.tiff');
 if (tiff.isNil()) return;
 if (tiff.length > 134217728) throw Error('Clipboard image exceeds size limit');
 const bitmap = $.NSBitmapImageRep.imageRepWithData(tiff);
 if (bitmap.isNil() || bitmap.pixelsWide > 16384 || bitmap.pixelsHigh > 16384 ||
     bitmap.pixelsWide * bitmap.pixelsHigh > 33554432) throw Error('Clipboard image exceeds size limit');
 const png = bitmap.representationUsingTypeProperties($.NSPNGFileType, $.NSDictionary.dictionary);
 if (png.isNil()) throw Error('Clipboard image could not be converted');
 write(png);
})();"#;

fn cancelled(cancel: &AtomicBool) -> Result<()> {
    if cancel.load(Ordering::Relaxed) {
        Err("Image paste cancelled.".into())
    } else {
        Ok(())
    }
}

/// Clipboard owners can be stalled or disappear. Bound bytes and time, and reap
/// only this helper when the view detaches or the clipboard exceeds its limit.
fn output(command: &mut Command, limit: usize, cancel: &AtomicBool) -> Result<Option<Vec<u8>>> {
    let mut child = match command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(child) => child,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("Could not open the local image clipboard.".into()),
    };
    let mut stdout = child.stdout.take().unwrap();
    use std::os::fd::AsRawFd;
    let fd = stdout.as_raw_fd();
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        let _ = child.kill();
        let _ = child.wait();
        return Err("Could not read the image clipboard.".into());
    }
    let until = Instant::now() + Duration::from_secs(5);
    let result = (|| {
        let mut bytes = Vec::new();
        let mut buf = [0u8; 65536];
        loop {
            cancelled(cancel)?;
            if Instant::now() >= until {
                return Err("Reading the image clipboard timed out.".into());
            }
            match stdout.read(&mut buf) {
                Ok(0) => {
                    if let Some(status) =
                        child.try_wait().map_err(|_| "Clipboard helper failed.")?
                    {
                        return if status.success() {
                            Ok(Some(bytes))
                        } else {
                            Err("Could not read the clipboard image, or it exceeds the image size limit.".into())
                        };
                    }
                }
                Ok(n) => {
                    if bytes.len() + n > limit {
                        return Err("Clipboard image exceeds the 16 MiB limit.".into());
                    }
                    bytes.extend_from_slice(&buf[..n]);
                    continue;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => return Err("Could not read the image clipboard.".into()),
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    })();
    if child.try_wait().ok().flatten().is_none() {
        let _ = child.kill();
    }
    let _ = child.wait();
    result
}

fn image(cancel: &AtomicBool) -> Result<Option<Vec<u8>>> {
    #[cfg(target_os = "macos")]
    {
        let data = output(
            Command::new("/usr/bin/osascript").args(["-l", "JavaScript", "-e", MAC_IMAGE]),
            LIMIT,
            cancel,
        )?;
        Ok(data.filter(|bytes| !bytes.is_empty()))
    }
    #[cfg(not(target_os = "macos"))]
    {
        for (program, list_args, read_args) in [
            (
                "wl-paste",
                vec!["--list-types"],
                vec!["--no-newline", "--type"],
            ),
            (
                "xclip",
                vec!["-selection", "clipboard", "-o", "-t", "TARGETS"],
                vec!["-selection", "clipboard", "-o", "-t"],
            ),
        ] {
            let types = match output(Command::new(program).args(&list_args), 16384, cancel) {
                Ok(Some(types)) => types,
                _ => {
                    cancelled(cancel)?;
                    continue;
                }
            };
            let types = String::from_utf8_lossy(&types);
            for mime in ["image/png", "image/jpeg", "image/webp", "image/gif"] {
                if types.lines().any(|line| line.trim() == mime) {
                    return output(
                        Command::new(program).args(&read_args).arg(mime),
                        LIMIT,
                        cancel,
                    )
                    .map(|data| data.filter(|bytes| !bytes.is_empty()));
                }
            }
        }
        Ok(None)
    }
}

fn mime(bytes: &[u8]) -> Result<&'static str> {
    use image::ImageFormat::{Gif, Jpeg, Png, WebP};
    match image::guess_format(bytes) {
        Ok(format @ (Png | Jpeg | Gif | WebP)) => Ok(format.to_mime_type()),
        _ => Err("Paste a PNG, JPEG, WebP or GIF image.".into()),
    }
}

fn upload(
    bytes: &[u8],
    cancel: &AtomicBool,
    mut post: impl FnMut(&[u8]) -> Result<(u16, Vec<u8>)>,
) -> Result<String> {
    if bytes.is_empty() || bytes.len() > LIMIT {
        return Err("Images must be smaller than 16 MiB.".into());
    }
    let mime = mime(bytes)?;
    let id = crate::util::uuid_v4();
    for offset in (0..bytes.len()).step_by(CHUNK) {
        cancelled(cancel)?;
        let end = (offset + CHUNK).min(bytes.len());
        let body = serde_json::to_vec(&json!({"upload_id": id, "mime": mime, "offset": offset,
            "total_bytes": bytes.len(), "data": STANDARD.encode(&bytes[offset..end])}))
        .unwrap();
        let mut reply = None;
        for attempt in 0..3 {
            cancelled(cancel)?;
            match post(&body) {
                Ok((200, data)) => {
                    reply = Some(data);
                    break;
                }
                Ok((502..=504, _)) | Err(_) if attempt < 2 => {
                    std::thread::sleep(Duration::from_millis(100))
                }
                Ok((404 | 405, _)) => {
                    return Err("The herd does not support image paste; update aih there.".into())
                }
                Ok((status, _)) => return Err(format!("Image upload failed (HTTP {status}).")),
                Err(e) => return Err(e),
            }
        }
        cancelled(cancel)?;
        let ack: Ack = serde_json::from_slice(&reply.ok_or("Image upload failed.")?)
            .map_err(|_| "Invalid image upload acknowledgement.")?;
        if ack.next_offset != end || ack.complete != (end == bytes.len()) {
            return Err("Invalid image upload acknowledgement.".into());
        }
        if ack.complete {
            return ack
                .path
                .filter(|p| !p.is_empty() && p.len() <= 8192 && !p.chars().any(char::is_control))
                .ok_or_else(|| "The herd returned an invalid image path.".into());
        }
    }
    Err("Image upload did not finish.".into())
}

pub fn image_text(path: &str) -> String {
    if path.chars().any(char::is_whitespace) {
        format!("\"{}\"", path.replace('"', "\\\""))
    } else {
        path.to_string()
    }
}

pub fn bracketed(bytes: &[u8]) -> Vec<u8> {
    [PASTE_START, bytes, PASTE_END].concat()
}

struct Pending {
    cancel: Arc<AtomicBool>,
    result: mpsc::Receiver<Result<Option<String>>>,
    fallback: Vec<u8>,
}

#[derive(Default)]
pub struct Paste {
    active: Option<Pending>,
    queued: VecDeque<Out>,
    bytes: usize,
}

impl Drop for Paste {
    fn drop(&mut self) {
        self.cancel();
    }
}

impl Paste {
    pub fn busy(&self) -> bool {
        self.active.is_some()
    }
    fn cancel(&mut self) {
        if let Some(pending) = self.active.take() {
            pending.cancel.store(true, Ordering::Relaxed);
        }
        self.queued.clear();
        self.bytes = 0;
    }
    fn start(&mut self, dial: Arc<Dial>, name: String, fallback: Vec<u8>) {
        let cancel = Arc::new(AtomicBool::new(false));
        let (send, result) = mpsc::channel();
        self.active = Some(Pending {
            cancel: Arc::clone(&cancel),
            result,
            fallback,
        });
        std::thread::spawn(move || {
            let result = image(&cancel).and_then(|image| {
                image
                    .map(|data| {
                        let until = Instant::now() + Duration::from_secs(120);
                        upload(&data, &cancel, |body| {
                            let left = until.saturating_duration_since(Instant::now());
                            if left.is_zero() {
                                return Err("Image upload timed out.".into());
                            }
                            dial.post_timeout(
                                &format!("/api/tty/{name}/paste-image"),
                                &[("content-type", "application/json")],
                                body,
                                left.min(Duration::from_secs(15)),
                            )
                            .map_err(|_| "Image upload failed.".into())
                        })
                    })
                    .transpose()
            });
            let _ = send.send(result);
        });
    }

    /// Called on each keyboard poll, including idle polls. Only this thread
    /// inserts paths; a dropped view can never receive a late worker result.
    pub fn feed(&mut self, events: Vec<Out>, dial: &Arc<Dial>, name: &str) -> Vec<Out> {
        if self.busy() {
            if let Some(chord) = events.iter().find_map(|e| match e {
                Out::Chord(c @ (b'd' | b's')) => Some(*c),
                _ => None,
            }) {
                self.cancel();
                return vec![Out::DiscardInput, Out::Chord(chord)];
            }
        }
        let mut out = Vec::new();
        let result = self
            .active
            .as_ref()
            .and_then(|p| match p.result.try_recv() {
                Ok(result) => Some(result),
                Err(mpsc::TryRecvError::Disconnected) => Some(Err("Image paste failed.".into())),
                Err(mpsc::TryRecvError::Empty) => None,
            });
        let mut events: VecDeque<_> = events.into();
        if let Some(result) = result {
            let pending = self.active.take().unwrap();
            match result {
                Ok(Some(path)) => out.push(Out::Image(path)),
                Ok(None) if !pending.fallback.is_empty() => out.push(Out::Pane(pending.fallback)),
                result => {
                    self.cancel();
                    // Discard both buffered events and bytes waiting in the tty,
                    // especially an Enter typed while the image was uploading.
                    return vec![
                        Out::DiscardInput,
                        Out::Error(format!(
                            "{} Pending input was cancelled.",
                            result
                                .err()
                                .unwrap_or_else(|| "The clipboard has no supported image.".into())
                        )),
                    ];
                }
            }
            self.bytes = 0;
            self.queued.append(&mut events);
            events = std::mem::take(&mut self.queued);
        }
        while let Some(event) = events.pop_front() {
            if matches!(event, Out::Chord(b'd' | b's')) {
                self.cancel();
                out.push(event);
                return out;
            }
            if let Out::Error(_) = event {
                self.cancel();
                out.push(event);
                return out;
            }
            if self.busy() {
                let size = match &event {
                    Out::Pane(v) | Out::Paste(v) | Out::Clipboard(v) => v.len(),
                    _ => 1,
                };
                if self.queued.len() >= 256 || size > 1024 * 1024 - self.bytes {
                    self.cancel();
                    return vec![Out::DiscardInput, Out::Error(
                        "Too much input was waiting for the image; pending input was cancelled."
                            .into(),
                    )];
                }
                self.queued.push_back(event);
                self.bytes += size;
            } else {
                match event {
                    Out::Clipboard(fallback) => {
                        self.start(Arc::clone(dial), name.into(), fallback);
                        out.push(Out::Uploading);
                    }
                    Out::Chord(b'v' | b'V') => {
                        self.start(Arc::clone(dial), name.into(), Vec::new());
                        out.push(Out::Uploading);
                    }
                    event => out.push(event),
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunks_retry_identical_bytes_and_validate_acknowledgements() {
        let bytes = [b"\x89PNG\r\n\x1a\n".as_slice(), &vec![7; CHUNK + 9]].concat();
        let mut requests = Vec::new();
        let path = upload(&bytes, &AtomicBool::new(false), |body| {
            requests.push(body.to_vec());
            if requests.len() == 1 { return Err("connection lost".into()); }
            let v: serde_json::Value = serde_json::from_slice(body).unwrap();
            let end = v["offset"].as_u64().unwrap() as usize + STANDARD.decode(v["data"].as_str().unwrap()).unwrap().len();
            Ok((200, serde_json::to_vec(&json!({"next_offset": end, "complete": end == bytes.len(), "path": "/herd/image.png"})).unwrap()))
        }).unwrap();
        assert_eq!(path, "/herd/image.png");
        assert_eq!(requests.len(), 3);
        assert_eq!(requests[0], requests[1]);
        for ack in [
            json!({"next_offset": 0, "complete": true}),
            json!({"next_offset": 8, "complete": true, "path": "bad\npath"}),
        ] {
            assert!(
                upload(b"\x89PNG\r\n\x1a\n", &AtomicBool::new(false), |_| Ok((
                    200,
                    serde_json::to_vec(&ack).unwrap()
                )))
                .is_err()
            );
        }
    }

    #[test]
    fn cancellation_limits_and_path_paste_do_not_submit() {
        assert!(upload(
            &vec![0; LIMIT + 1],
            &AtomicBool::new(false),
            |_| unreachable!()
        )
        .is_err());
        assert!(upload(
            b"\x89PNG\r\n\x1a\n",
            &AtomicBool::new(true),
            |_| unreachable!()
        )
        .is_err());
        assert_eq!(
            bracketed(image_text("/herd/my image.png").as_bytes()),
            b"\x1b[200~\"/herd/my image.png\"\x1b[201~"
        );
    }

    fn pending() -> (Paste, mpsc::Sender<Result<Option<String>>>, Arc<AtomicBool>) {
        let (send, result) = mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        (
            Paste {
                active: Some(Pending {
                    cancel: Arc::clone(&cancel),
                    result,
                    fallback: vec![0x16],
                }),
                queued: VecDeque::new(),
                bytes: 0,
            },
            send,
            cancel,
        )
    }

    #[test]
    fn image_precedes_queued_enter_and_failure_or_detach_discards_it() {
        let dial = Arc::new(Dial::local("/unused/test.sock").unwrap());
        let (mut paste, send, _) = pending();
        assert!(paste
            .feed(vec![Out::Pane(b"after\r".to_vec())], &dial, "tty")
            .is_empty());
        send.send(Ok(Some("/herd/image.png".into()))).unwrap();
        assert_eq!(
            paste.feed(vec![], &dial, "tty"),
            [
                Out::Image("/herd/image.png".into()),
                Out::Pane(b"after\r".to_vec())
            ]
        );
        let (mut paste, send, _) = pending();
        paste.feed(vec![Out::Pane(b"\r".to_vec())], &dial, "tty");
        send.send(Err("upload failed".into())).unwrap();
        assert_eq!(
            paste.feed(vec![Out::Pane(b"more\r".to_vec())], &dial, "tty"),
            [
                Out::DiscardInput,
                Out::Error("upload failed Pending input was cancelled.".into())
            ]
        );
        assert!(paste.feed(vec![], &dial, "tty").is_empty());
        let (mut paste, send, cancel) = pending();
        paste.feed(vec![Out::Pane(b"\r".to_vec())], &dial, "tty");
        assert_eq!(
            paste.feed(vec![Out::Chord(b'd')], &dial, "tty"),
            [Out::DiscardInput, Out::Chord(b'd')]
        );
        assert!(cancel.load(Ordering::Relaxed));
        assert!(send.send(Ok(Some("late".into()))).is_err());
    }

    #[test]
    fn text_fallback_queue_limit_and_switch_cancel_a_ready_result() {
        let dial = Arc::new(Dial::local("/unused/test.sock").unwrap());
        let (mut paste, send, _) = pending();
        paste.feed(vec![Out::Pane(b"after".to_vec())], &dial, "tty");
        send.send(Ok(None)).unwrap();
        assert_eq!(
            paste.feed(vec![], &dial, "tty"),
            [Out::Pane(vec![0x16]), Out::Pane(b"after".to_vec())]
        );
        let (mut paste, send, cancel) = pending();
        send.send(Ok(Some("ready but stale".into()))).unwrap();
        assert_eq!(
            paste.feed(vec![Out::Chord(b's')], &dial, "tty"),
            [Out::DiscardInput, Out::Chord(b's')]
        );
        assert!(cancel.load(Ordering::Relaxed));
        let (mut paste, _send, cancel) = pending();
        let out = paste.feed(vec![Out::Pane(vec![0; CHUNK + 1])], &dial, "tty");
        assert!(matches!(out.as_slice(), [Out::DiscardInput, Out::Error(_)]));
        assert!(cancel.load(Ordering::Relaxed));
    }
}
