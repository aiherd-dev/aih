use super::clipboard::{self, Paste};
use super::overlay;
use super::prefix::{Out, Prefix};
use super::term;
use crate::error::Result;
use crate::relay_client::Dial;
use aih_sshwire::{Attach, Event, STREAM_HEADER};
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

struct View {
    mirror: vt100::Parser,
    painting: bool,
}

struct Shared {
    attach: Mutex<Attach>,
    view: Mutex<View>,
    end: Mutex<Option<String>>,
    pinned: AtomicBool,
    output_error: Mutex<Option<std::io::Error>>,
}

impl Shared {
    fn finish(&self, why: impl Into<String>) {
        self.end.lock().unwrap().get_or_insert_with(|| why.into());
    }
    fn ended(&self) -> bool {
        self.end.lock().unwrap().is_some()
    }
}

fn sender(
    dial: Arc<Dial>,
    shared: Arc<Shared>,
    path: String,
    id: String,
    wake: mpsc::Receiver<()>,
) {
    let headers = [
        (STREAM_HEADER, id.as_str()),
        ("content-type", "application/octet-stream"),
    ];
    while wake.recv().is_ok() {
        loop {
            let (seq, body) = {
                let mut a = shared.attach.lock().unwrap();
                (a.sent_packets(), a.take_outbound())
            };
            if body.is_empty() {
                if shared.attach.lock().unwrap().is_closed() {
                    return;
                }
                break;
            }
            let url = format!("{path}?seq={seq}");
            let until = Instant::now() + Duration::from_secs(30);
            loop {
                match dial.post(&url, &headers, &body) {
                    Ok((200 | 204, _)) => break,
                    Ok((400, _)) => {
                        return shared.finish("the herd runs an older aih — update aih there")
                    }
                    Ok((404 | 502..=504, _)) | Err(_) if Instant::now() < until => {
                        std::thread::sleep(Duration::from_millis(250))
                    }
                    Ok((s, _)) => return shared.finish(format!("send failed (HTTP {s})")),
                    Err(e) => return shared.finish(format!("send failed: {e}")),
                }
            }
        }
    }
}

// The herd reports its grid to this controller too: "pinned" must not stop our own size being sent.
fn resize_plan(changed: bool, pinned: bool, was_pinned: bool) -> (bool, bool) {
    (changed, !pinned && (changed || was_pinned))
}

// 404 is retried: the stream can be asked for before the first send opens it.
fn stream_failure(status: u16, failing: Duration) -> Option<String> {
    match status {
        410 => Some("the herd's output replay expired".into()),
        401 | 403 => Some(format!(
            "the herd refused the pane's output (HTTP {status})"
        )),
        _ if failing > Duration::from_secs(30) => {
            Some(format!("the pane's output stream failed (HTTP {status})"))
        }
        _ => None,
    }
}

fn reader(dial: Arc<Dial>, shared: Arc<Shared>, path: String, wake: mpsc::Sender<()>) {
    let mut attempt = 0u32;
    let mut failing = None;
    while !shared.ended() {
        let from = {
            let mut a = shared.attach.lock().unwrap();
            a.reset_inbound_partial();
            a.received_packets()
        };
        let r = dial.stream(&format!("{path}?from={from}"), |frame| {
            let events = shared.attach.lock().unwrap().consume(&frame);
            let mut view = shared.view.lock().unwrap();
            let mut out = std::io::stdout().lock();
            for ev in events {
                match ev {
                    Event::Data(d) => {
                        view.mirror.process(&d);
                        if view.painting {
                            if let Err(error) = out.write_all(&d) {
                                *shared.output_error.lock().unwrap() = Some(error);
                                view.painting = false;
                                shared.finish("terminal output closed");
                            }
                        }
                    }
                    Event::Exit(0) => shared.finish("shell exited"),
                    Event::Exit(c) => shared.finish(format!("shell exited with {c}")),
                    Event::Refused(r) => {
                        shared.attach.lock().unwrap().close();
                        let _ = wake.send(());
                        shared.finish(r);
                    }
                    Event::Closed => shared.finish("closed"),
                    Event::Size { cols, rows } => {
                        let pinned = cols != 0 && rows != 0;
                        shared.pinned.store(pinned, Ordering::SeqCst);
                        if pinned {
                            view.mirror.screen_mut().set_size(rows, cols);
                        }
                    }
                    Event::Opened => {}
                }
            }
            if let Err(error) = out.flush() {
                shared.output_error.lock().unwrap().get_or_insert(error);
                view.painting = false;
                shared.finish("terminal output closed");
            }
        });
        match r {
            Ok(200) => {
                attempt = 0;
                failing = None;
            }
            Ok(status) => {
                let since = *failing.get_or_insert_with(Instant::now);
                if let Some(why) = stream_failure(status, since.elapsed()) {
                    shared.finish(why);
                }
            }
            Err(_) => {}
        }
        if shared.ended() {
            break;
        }
        std::thread::sleep(super::backoff(attempt));
        attempt += 1;
    }
}

fn note(screen: &vt100::Screen, (rows, cols): (u16, u16), text: &str) -> Vec<u8> {
    let text = term::clip(text, cols as usize);
    let mut out = format!("\x1b[{rows};1H\x1b[0m\x1b[2K\x1b[7m{text}\x1b[0m").into_bytes();
    out.extend(screen.cursor_state_formatted());
    out.extend(screen.attributes_formatted());
    out
}

/// Some(tty) when the user switched to another pane with prefix s.
pub fn attach(dial: Arc<Dial>, tty: &str) -> Result<Option<String>> {
    let raw = term::Raw::enter(false)?;
    let id = aih_ohttp::hex(&aih_ohttp::rand_bytes::<8>());
    let path = format!("/api/ssh/{id}");
    let mut size = term::size();
    let shared = Arc::new(Shared {
        attach: Mutex::new(Attach::new()),
        view: Mutex::new(View {
            mirror: vt100::Parser::new(size.0, size.1, 0),
            painting: true,
        }),
        end: Mutex::new(None),
        pinned: AtomicBool::new(false),
        output_error: Mutex::new(None),
    });
    let term_name = std::env::var("TERM").unwrap_or_else(|_| "xterm-256color".into());
    shared.attach.lock().unwrap().open_with(
        &term_name,
        size.1,
        size.0,
        Some(tty),
        &[("AIH_CONTROL", "1")],
    );
    let (wake, woken) = mpsc::channel();
    let send = {
        let (d, s, p) = (Arc::clone(&dial), Arc::clone(&shared), path.clone());
        std::thread::spawn(move || sender(d, s, p, id, woken))
    };
    let _ = wake.send(());
    {
        let (d, s, p, w) = (Arc::clone(&dial), Arc::clone(&shared), path, wake.clone());
        std::thread::spawn(move || reader(d, s, p, w));
    }

    let mut prefix = Prefix::default();
    let mut paste = Paste::default();
    let mut buf = [0u8; 4096];
    let mut was_pinned = false;
    let mut next_image = 0;
    let mut switch = None;
    let mut noted = false;
    let outcome = (|| -> Result<bool> {
        loop {
            if shared.ended() {
                return Ok(false);
            }
            let now = term::size();
            let pinned = shared.pinned.load(Ordering::SeqCst);
            let (send, mirror) = resize_plan(now != size, pinned, was_pinned);
            size = now;
            if send {
                shared.attach.lock().unwrap().resize(size.1, size.0);
                let _ = wake.send(());
            }
            if mirror {
                shared
                    .view
                    .lock()
                    .unwrap()
                    .mirror
                    .screen_mut()
                    .set_size(size.0, size.1);
            }
            was_pinned = pinned;
            let Some(events) = prefix.poll(&mut buf)? else {
                return Ok(true);
            };
            let mut detach = false;
            let events = paste.feed(events, &dial, tty);
            if events.is_empty() {
                continue;
            }
            for out in events {
                let text = match &out {
                    Out::Uploading => Some("aih pane: uploading image…".to_string()),
                    Out::Error(error) => Some(format!("aih pane: {error}")),
                    _ => None,
                };
                if text.is_some() || (noted && out != Out::DiscardInput) {
                    let v = shared.view.lock().unwrap();
                    let mut out = std::io::stdout().lock();
                    match &text {
                        Some(text) => {
                            out.write_all(&note(v.mirror.screen(), term::size(), text))?
                        }
                        None => out.write_all(&overlay::repaint(v.mirror.screen()))?,
                    }
                    noted = text.is_some();
                }
                match out {
                    Out::Pane(b) => shared.attach.lock().unwrap().input(&b),
                    Out::Paste(b) => shared
                        .attach
                        .lock()
                        .unwrap()
                        .input(&clipboard::bracketed(&b)),
                    Out::Image(path) => {
                        let text = clipboard::image_text(&path);
                        let bracketed = shared
                            .view
                            .lock()
                            .unwrap()
                            .mirror
                            .screen()
                            .bracketed_paste();
                        shared.attach.lock().unwrap().input(&if bracketed {
                            clipboard::bracketed(text.as_bytes())
                        } else {
                            text.into_bytes()
                        });
                    }
                    Out::Uploading | Out::Error(_) => {}
                    Out::DiscardInput => prefix.discard(),
                    Out::Clipboard(_) => unreachable!("clipboard gestures are consumed by Paste"),
                    Out::Chord(b'd') => detach = true,
                    Out::Chord(c) if overlay::CHORDS.contains(&c) => {
                        let screen = {
                            let mut v = shared.view.lock().unwrap();
                            v.painting = false;
                            overlay::text(v.mirror.screen())
                        };
                        let next = overlay::chord(&dial, &raw, tty, c, &screen, &mut next_image)?;
                        detach |= next.is_some();
                        switch = next.or(switch.take());
                        let mut v = shared.view.lock().unwrap();
                        let mut out = std::io::stdout().lock();
                        out.write_all(&overlay::repaint(v.mirror.screen()))?;
                        v.painting = true;
                    }
                    Out::Chord(_) => crate::cli_print!("\x07")?,
                }
            }
            std::io::stdout().flush()?;
            if detach {
                shared.attach.lock().unwrap().close();
                let _ = wake.send(());
                return Ok(true);
            }
            let _ = wake.send(());
        }
    })();
    // Every exit, including failed reads/draws, releases the remote controller.
    shared.attach.lock().unwrap().close();
    let _ = wake.send(());
    shared.finish("detached");
    drop(wake);
    let cleanup_output = (|| -> std::io::Result<()> {
        let mut v = shared.view.lock().unwrap();
        v.painting = false;
        let mut out = std::io::stdout().lock();
        out.write_all(&overlay::leave(v.mirror.screen()))?;
        out.flush()
    })();
    unsafe {
        libc::tcflush(libc::STDIN_FILENO, libc::TCIFLUSH);
    }
    drop(raw);
    {
        let deadline = Instant::now() + Duration::from_secs(3);
        while !send.is_finished() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    let detached = outcome?;
    if let Some(error) = shared.output_error.lock().unwrap().take() {
        return Err(error.into());
    }
    cleanup_output?;
    let why = shared.end.lock().unwrap().clone();
    match why {
        _ if switch.is_some() => {}
        Some(why) if !detached => crate::cli_eprintln!("\r\n[aih pane: {tty}: {why}]")?,
        _ => crate::cli_eprintln!("\r\n[aih pane: detached from {tty}]")?,
    }
    Ok(switch)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_window_change_reaches_the_herd_while_it_reports_a_grid() {
        assert_eq!(resize_plan(true, true, true), (true, false));
        assert_eq!(resize_plan(true, false, false), (true, true));
        assert_eq!(resize_plan(false, false, true), (false, true));
        assert_eq!(resize_plan(false, true, true), (false, false));
        assert_eq!(resize_plan(false, false, false), (false, false));
    }

    #[test]
    fn a_stream_the_herd_keeps_refusing_ends_the_attach() {
        let (soon, late) = (Duration::from_secs(1), Duration::from_secs(31));
        assert!(stream_failure(410, soon).is_some());
        assert!(stream_failure(401, soon).unwrap().contains("401"));
        assert_eq!(stream_failure(404, soon), None);
        assert_eq!(stream_failure(502, soon), None);
        assert!(stream_failure(404, late).unwrap().contains("404"));
    }

    #[test]
    fn a_note_leaves_the_cursor_and_a_repaint_removes_it() {
        let mut pane = vt100::Parser::new(24, 80, 0);
        pane.process(b"\x1b[1;31mprompt\x1b[0m\r\n> draft\x1b[2;5H\x1b[1m");
        let mut terminal = vt100::Parser::new(24, 80, 0);
        terminal.process(&overlay::repaint(pane.screen()));
        terminal.process(&note(
            pane.screen(),
            (24, 80),
            "aih pane: uploading image\x1b[2J",
        ));
        let (t, p) = (terminal.screen(), pane.screen());
        assert_eq!(t.cursor_position(), p.cursor_position());
        assert_eq!(
            t.rows(0, 80).take(23).collect::<Vec<_>>(),
            p.rows(0, 80).take(23).collect::<Vec<_>>()
        );
        assert!(t
            .rows(0, 80)
            .any(|row| row.contains("uploading image\\u{1b}[2J")));
        terminal.process(b"x");
        pane.process(b"x");
        assert_eq!(
            terminal.screen().cell(1, 4).unwrap().bold(),
            pane.screen().cell(1, 4).unwrap().bold()
        );
        terminal.process(&overlay::repaint(pane.screen()));
        assert_eq!(
            terminal.screen().contents_formatted(),
            pane.screen().contents_formatted()
        );
    }
}
