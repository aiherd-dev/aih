//! `aih vnc`'s half of one viewer. The client speaks RFB to the viewer itself
//! and to the herd as a viewer of its own, framing both streams, so a herd
//! session that is lost — reaped while the laptop slept, or past its replay
//! history — is replaced by a fresh login the viewer never notices
//! (`docs/vnc-relay.md`).

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use flate2::{Compress, Compression, Decompress, FlushCompress, FlushDecompress};
use tokio::sync::watch;

use super::err;
use crate::error::{AppError, Result};
use crate::relay_client::Dial;

/// How long a lost session is retried before the viewer is let go: a laptop
/// waking from sleep can take a while to get its network back.
const RESUME_FOR: Duration = Duration::from_secs(600);

fn be16(b: &[u8], at: usize) -> usize {
    u16::from_be_bytes([b[at], b[at + 1]]) as usize
}

fn be32(b: &[u8], at: usize) -> usize {
    u32::from_be_bytes(b[at..at + 4].try_into().unwrap()) as usize
}

/// Encodings whose rects continue one zlib stream per connection.
const ZLIB: [i32; 5] = [6, 16, 1000, 1001, 1002];

#[derive(Debug, PartialEq)]
struct ZRect {
    enc: i32,
    /// Offset of the rect's u32 length; the body follows it.
    len_at: usize,
}

#[derive(Debug, PartialEq)]
enum Framed {
    Need,
    Msg {
        len: usize,
        zrects: Vec<ZRect>,
        size: Option<(usize, usize)>,
    },
    Unknown(String),
}

/// One whole server message at the head of `b`, if it has all arrived.
// ponytail: a whole FramebufferUpdate is buffered before the viewer sees any of
// it, so a loss never strands it mid-update; forwarding rect by rect and
// padding a cut update with LastRect would let big updates paint sooner.
fn server_msg(b: &[u8], bpp: usize) -> Framed {
    let Some(&t) = b.first() else {
        return Framed::Need;
    };
    let whole = |len: usize| {
        if b.len() < len {
            Framed::Need
        } else {
            Framed::Msg {
                len,
                zrects: Vec::new(),
                size: None,
            }
        }
    };
    match t {
        0 => {
            if b.len() < 4 {
                return Framed::Need;
            }
            let mut at = 4;
            let mut zrects = Vec::new();
            let mut size = None;
            for _ in 0..be16(b, 2) {
                if b.len() < at + 12 {
                    return Framed::Need;
                }
                let (w, h) = (be16(b, at + 4), be16(b, at + 6));
                let enc = be32(b, at + 8) as i32;
                at += 12;
                let body = match enc {
                    0 => w * h * bpp,
                    1 => 4,
                    -223 => {
                        size = Some((w, h));
                        0
                    }
                    -224 => break,
                    -239 => w * h * bpp + w.div_ceil(8) * h,
                    -240 if w * h > 0 => 6 + 2 * w.div_ceil(8) * h,
                    -240 => 0,
                    6 | 16 | 1000 | 1001 | 1002 | 1011 => {
                        if b.len() < at + 4 {
                            return Framed::Need;
                        }
                        if ZLIB.contains(&enc) {
                            zrects.push(ZRect { enc, len_at: at });
                        }
                        4 + be32(b, at)
                    }
                    // Apple's info rects (display layout, keyboard, cursor…):
                    // a u16 length, measured off a live screensharingd.
                    1100..=1110 => {
                        if b.len() < at + 2 {
                            return Framed::Need;
                        }
                        2 + be16(b, at)
                    }
                    _ => return Framed::Unknown(format!("rect encoding {enc}")),
                };
                at += body;
                if b.len() < at {
                    return Framed::Need;
                }
            }
            Framed::Msg {
                len: at,
                zrects,
                size,
            }
        }
        1 if b.len() < 6 => Framed::Need,
        1 => whole(6 + be16(b, 4) * 6),
        2 => whole(1),
        3 if b.len() < 8 => Framed::Need,
        3 => whole(8 + be32(b, 4)),
        _ => Framed::Unknown(format!("server message {t}")),
    }
}

/// A lone zero-size Apple rect: the info and tables a session opens with.
fn setup_rect(m: &[u8]) -> Option<i32> {
    if m.len() < 16 || m[0] != 0 || be16(m, 2) != 1 || be16(m, 8) != 0 || be16(m, 10) != 0 {
        return None;
    }
    let enc = be32(m, 12) as i32;
    (enc == 1011 || (1100..=1110).contains(&enc)).then_some(enc)
}

/// The length of one whole viewer message at the head of `b`; `Err` is a type
/// this does not know.
fn client_msg(b: &[u8]) -> std::result::Result<Option<usize>, u8> {
    let Some(&t) = b.first() else {
        return Ok(None);
    };
    let len = match t {
        0 => 20,
        3 => 10,
        4 => 8,
        5 => 6,
        2 if b.len() < 4 => return Ok(None),
        2 => 4 + 4 * be16(b, 2),
        6 if b.len() < 8 => return Ok(None),
        6 => 8 + be32(b, 4),
        t => return Err(t),
    };
    Ok((b.len() >= len).then_some(len))
}

/// The viewer holds one inflater per zlib encoding for its whole connection.
/// Rects of a stream the viewer started on this herd session pass through;
/// a later session's are inflated and re-deflated as raw deflate continuing
/// the viewer's stream, which a sync flush leaves on a block boundary.
#[derive(Default)]
struct Zlib {
    gen: u32,
    origin: HashMap<i32, u32>,
    inflate: HashMap<i32, Decompress>,
    deflate: HashMap<i32, Compress>,
}

impl Zlib {
    fn new_session(&mut self) {
        self.gen += 1;
        self.inflate.clear();
    }

    fn fix(&mut self, msg: Vec<u8>, zrects: &[ZRect]) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut from = 0;
        for r in zrects {
            if *self.origin.entry(r.enc).or_insert(self.gen) == self.gen {
                continue;
            }
            let len = be32(&msg, r.len_at);
            let body = &msg[r.len_at + 4..r.len_at + 4 + len];
            let raw = inflate(
                self.inflate
                    .entry(r.enc)
                    .or_insert_with(|| Decompress::new(true)),
                body,
            )?;
            let z = deflate(
                self.deflate
                    .entry(r.enc)
                    .or_insert_with(|| Compress::new(Compression::fast(), false)),
                &raw,
            )?;
            out.extend_from_slice(&msg[from..r.len_at]);
            out.extend_from_slice(&(z.len() as u32).to_be_bytes());
            out.extend_from_slice(&z);
            from = r.len_at + 4 + len;
        }
        if from == 0 {
            return Ok(msg);
        }
        out.extend_from_slice(&msg[from..]);
        Ok(out)
    }
}

fn inflate(z: &mut Decompress, mut input: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 4 + 4096);
    loop {
        if out.capacity() - out.len() < 4096 {
            out.reserve(out.capacity());
        }
        let (i0, o0) = (z.total_in(), z.total_out());
        z.decompress_vec(input, &mut out, FlushDecompress::Sync)
            .map_err(|e| err(format!("inflate: {e}")))?;
        let used = (z.total_in() - i0) as usize;
        input = &input[used..];
        if input.is_empty() && out.len() < out.capacity() {
            return Ok(out);
        }
        if used == 0 && z.total_out() == o0 {
            if input.is_empty() {
                return Ok(out);
            }
            return Err(err("inflate made no progress"));
        }
    }
}

fn deflate(z: &mut Compress, mut input: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() / 2 + 4096);
    loop {
        if out.capacity() - out.len() < 4096 {
            out.reserve(out.capacity());
        }
        let i0 = z.total_in();
        z.compress_vec(input, &mut out, FlushCompress::Sync)
            .map_err(|e| err(format!("deflate: {e}")))?;
        input = &input[(z.total_in() - i0) as usize..];
        if input.is_empty() && out.len() < out.capacity() {
            return Ok(out);
        }
    }
}

/// The viewer's side of the handshake, run once: version, security, then its
/// `ClientInit` shared flag, which every herd session is opened with.
fn front(sock: &TcpStream) -> Result<u8> {
    let s = sock.try_clone()?;
    s.set_nonblocking(true)?;
    let shared = crate::relay_recovery::run(async {
        use tokio::io::AsyncReadExt;
        let mut t = tokio::net::TcpStream::from_std(s)?;
        crate::vncproxy::front_handshake(&mut t).await?;
        let mut shared = [0u8];
        t.read_exact(&mut shared).await?;
        Ok::<u8, AppError>(shared[0])
    })
    .unwrap_or_else(|| Err(err("stream runtime unavailable")));
    sock.set_nonblocking(false)?;
    shared
}

/// Where viewer input goes now. `ready` is false while a session is being
/// opened, so the input thread waits rather than racing the handshake.
struct Wire {
    gen: u32,
    path: String,
    seq: u64,
    ready: bool,
    closed: bool,
}

type Shared = Arc<(Mutex<Wire>, Condvar)>;

enum Ev {
    Data(u32, Vec<u8>),
    End(u32, Result<u16>),
    /// Viewer input to this session was refused with this status (0: no answer).
    Lost(u32, u16),
}

enum Lose {
    Viewer,
    /// The session is over on the herd (410); only a fresh one will do.
    Gone,
    /// 409: the herd is not armed — or, on a reattach, the dropped GET still
    /// holds the stream. `armed` tells the two apart.
    Conflict,
    /// The stream dropped; the session may well still be there.
    Herd(String),
}

impl Lose {
    fn from_status(st: u16, what: &str) -> Lose {
        match st {
            // 413: our seq is outside the window of a session that is not ours.
            410 | 413 => Lose::Gone,
            409 => Lose::Conflict,
            0 => Lose::Herd(format!("{what}: the herd did not answer")),
            st => Lose::Herd(format!("{what}: the herd answered {st}")),
        }
    }
}

/// What a fresh session must be told to look like the old one to the viewer.
#[derive(Default)]
struct Replay {
    pixel_format: Option<Vec<u8>>,
    encodings: Option<Vec<u8>>,
    /// The viewer sent something this cannot frame, so its stream has no
    /// boundary a new session could start at.
    opaque: bool,
}

/// POST with the herd's `?seq=` dedupe, so a retry after a lost answer is
/// safe. Transient failures retry briefly; the rest is the session's end.
fn post_seq(dial: &Dial, path: &str, seq: u64, body: &[u8]) -> std::result::Result<(), u16> {
    let url = format!("{path}?seq={seq}");
    for attempt in 0..5u32 {
        match dial.post(&url, &[], body) {
            Ok((200 | 204, _)) => return Ok(()),
            Ok((502..=504, _)) | Err(_) => {}
            Ok((st, _)) => return Err(st),
        }
        std::thread::sleep(Duration::from_millis(200 << attempt));
    }
    Err(0)
}

fn backoff(tries: u32) -> Duration {
    Duration::from_millis((250 << tries.min(4)).min(3000))
}

struct Herd {
    dial: Arc<Dial>,
    wire: Shared,
    tx: mpsc::Sender<Ev>,
    rx: mpsc::Receiver<Ev>,
    buf: Vec<u8>,
    gen: u32,
    /// Bytes this session's GETs delivered, which a reattach must match.
    received: u64,
    /// Whether the current GET delivered anything.
    got: bool,
    /// Cancels every GET this viewer started, once it is gone.
    stop: Arc<watch::Sender<bool>>,
}

impl Herd {
    fn post(&self, body: &[u8]) -> std::result::Result<(), Lose> {
        let (path, seq) = {
            let mut w = self.wire.0.lock().unwrap();
            w.seq += 1;
            (w.path.clone(), w.seq - 1)
        };
        post_seq(&self.dial, &path, seq, body).map_err(|st| Lose::from_status(st, "handshake"))
    }

    /// The next bytes of this session's stream, `Err` once it is over.
    fn event(&mut self) -> std::result::Result<Vec<u8>, Lose> {
        loop {
            if self.wire.0.lock().unwrap().closed {
                return Err(Lose::Viewer);
            }
            match self.rx.recv_timeout(Duration::from_millis(250)) {
                Ok(Ev::Data(g, d)) if g == self.gen => {
                    self.received += d.len() as u64;
                    self.got = true;
                    return Ok(d);
                }
                Ok(Ev::End(g, r)) if g == self.gen => {
                    return Err(match r {
                        Ok(st @ (409 | 410)) => Lose::from_status(st, "stream"),
                        // A splice that already ended answers with an empty stream.
                        Ok(200) if !self.got => Lose::Gone,
                        Ok(st) => Lose::Herd(format!("stream ended ({st})")),
                        Err(e) => Lose::Herd(e.to_string()),
                    });
                }
                Ok(Ev::Lost(g, st)) if g == self.gen => {
                    return Err(Lose::from_status(st, "viewer input"))
                }
                Ok(_) | Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => return Err(Lose::Viewer),
            }
        }
    }

    fn need(&mut self, n: usize) -> std::result::Result<Vec<u8>, Lose> {
        while self.buf.len() < n {
            let d = self.event()?;
            self.buf.extend_from_slice(&d);
        }
        Ok(self.buf.drain(..n).collect())
    }

    fn get(&mut self, url: String) {
        self.gen += 1;
        self.got = false;
        let gen = self.gen;
        self.wire.0.lock().unwrap().gen = gen;
        self.wire.1.notify_all();
        let (dial, tx) = (Arc::clone(&self.dial), self.tx.clone());
        let mut stop = self.stop.subscribe();
        std::thread::spawn(move || {
            let r = crate::relay_recovery::run(async {
                let mut on_head = |_: u16, _: &[(String, String)]| Ok(());
                let mut on_frame = |f: Vec<u8>| {
                    let _ = tx.send(Ev::Data(gen, f));
                    Ok(())
                };
                tokio::select! {
                    biased;
                    _ = stop.wait_for(|s| *s) => Ok(0),
                    r = dial.stream_remote_checked(&url, &mut on_head, &mut on_frame) => r,
                }
            })
            .unwrap_or_else(|| Err(err("stream runtime unavailable")));
            let _ = tx.send(Ev::End(gen, r));
        });
    }

    /// The same session again, from the byte this end has: a relay flap, or a
    /// herd restart that parked it with the keeper. The herd replays what it
    /// retained past that cursor, or answers 410 once it cannot.
    fn reattach(&mut self) {
        let path = self.wire.0.lock().unwrap().path.clone();
        self.get(format!("{path}?from={}", self.received));
    }

    /// Open a session under a new id and log in as a 3.8 `None` viewer.
    /// Returns its `ServerInit`; the wire stays not-ready for the caller.
    fn open(&mut self, shared: u8) -> std::result::Result<Vec<u8>, Lose> {
        let path = format!(
            "/api/vnc/stream/{}",
            aih_ohttp::hex(&aih_ohttp::rand_bytes::<16>())
        );
        {
            let mut w = self.wire.0.lock().unwrap();
            w.path = path.clone();
            w.seq = 0;
            w.ready = false;
        }
        self.buf.clear();
        self.received = 0;
        if crate::vnclog::verbose() {
            {
                let _ = crate::cli_eprintln!("aih vnc: opening {path}");
            };
        }
        self.get(format!("{path}?from=0"));
        if !self.need(12)?.starts_with(b"RFB ") {
            return Err(Lose::Herd("the herd did not speak RFB".into()));
        }
        self.post(b"RFB 003.008\n")?;
        let n = self.need(1)?[0] as usize;
        if !self.need(n)?.contains(&1) {
            return Err(Lose::Herd("the herd did not offer security None".into()));
        }
        self.post(&[1])?;
        if self.need(4)? != [0, 0, 0, 0] {
            return Err(Lose::Herd("the herd refused security None".into()));
        }
        self.post(&[shared])?;
        let mut si = self.need(24)?;
        let name = self.need(be32(&si, 20))?;
        si.extend_from_slice(&name);
        Ok(si)
    }

    fn ready(&self) {
        self.wire.0.lock().unwrap().ready = true;
        self.wire.1.notify_all();
    }

    /// Tell the herd a session is done, without waiting on it.
    fn abandon(&self) {
        let (path, seq) = {
            let w = self.wire.0.lock().unwrap();
            (w.path.clone(), w.seq)
        };
        let dial = Arc::clone(&self.dial);
        std::thread::spawn(move || {
            let _ = dial.post(&format!("{path}?seq={seq}"), &[], &[]);
        });
    }
}

fn armed(dial: &Dial) -> Result<serde_json::Value> {
    let (st, body) = dial.get("/api/vnc/status")?;
    if st != 200 {
        return Err(err(format!("herd answered {st} for vnc status")));
    }
    serde_json::from_slice(&body).map_err(|e| err(format!("invalid VNC status response: {e}")))
}

pub(super) fn pipe(sock: TcpStream, dial: Arc<Dial>) -> Result<()> {
    let short = aih_ohttp::hex(&aih_ohttp::rand_bytes::<4>());
    let shared = front(&sock)?;
    let (tx, rx) = mpsc::channel();
    let wire: Shared = Arc::new((
        Mutex::new(Wire {
            gen: 0,
            path: String::new(),
            seq: 0,
            ready: false,
            closed: false,
        }),
        Condvar::new(),
    ));
    let mut herd = Herd {
        dial: Arc::clone(&dial),
        wire: Arc::clone(&wire),
        tx: tx.clone(),
        rx,
        buf: Vec::new(),
        gen: 0,
        received: 0,
        got: false,
        stop: Arc::new(watch::channel(false).0),
    };
    let mut w = sock.try_clone()?;
    let bpp = Arc::new(AtomicUsize::new(4));
    let replay = Arc::new(Mutex::new(Replay::default()));
    // Running before the first session, so a viewer that leaves during setup
    // is noticed; it holds input until the wire is ready.
    let input = {
        let (wire, replay, bpp, dial) = (
            Arc::clone(&wire),
            Arc::clone(&replay),
            Arc::clone(&bpp),
            Arc::clone(&dial),
        );
        std::thread::spawn(move || viewer_input(sock, dial, wire, tx, replay, bpp))
    };
    let end = |herd: &Herd| {
        herd.stop.send_replace(true);
        wire.0.lock().unwrap().closed = true;
        wire.1.notify_all();
    };
    let si = match herd.open(shared) {
        Ok(si) => si,
        Err(e) => {
            end(&herd);
            let _ = w.shutdown(std::net::Shutdown::Both);
            let _ = input.join();
            return match e {
                Lose::Viewer => Ok(()),
                Lose::Conflict => Err(err("VNC is not enabled on this herd")),
                Lose::Gone => Err(err("the herd ended the session")),
                Lose::Herd(s) => Err(err(s)),
            };
        }
    };
    w.write_all(&si)?;
    bpp.store((si[4] as usize / 8).max(1), Ordering::Relaxed);
    herd.ready();
    {
        let _ = crate::cli_eprintln!("aih vnc: viewer connected, streaming ({short})");
    };
    let mut fb = (be16(&si, 0), be16(&si, 2));
    let first_format = si[4..20].to_vec();

    let mut zlib = Zlib::default();
    let mut opaque = false;
    let start = Instant::now();
    let mut total = 0u64;
    let mut lost_at: Option<Instant> = None;
    let mut tries = 0u32;
    let mut reattached = false;
    let mut setup: HashMap<i32, Vec<u8>> = HashMap::new();
    let outcome = 'session: loop {
        let lost = match herd.event() {
            // A herd that predates `?at=` logs a reattach in afresh under the
            // old id, and its banner would land mid-stream.
            Ok(d) if std::mem::take(&mut reattached) && d.starts_with(b"RFB 003.") => Lose::Gone,
            Ok(d) => {
                if let Some(since) = lost_at.take() {
                    {
                        let _ = crate::cli_eprintln!(
                            "aih vnc: reattached after {:.1}s",
                            since.elapsed().as_secs_f64()
                        );
                    };
                    tries = 0;
                }
                total += d.len() as u64;
                herd.buf.extend_from_slice(&d);
                if opaque {
                    let raw = std::mem::take(&mut herd.buf);
                    if w.write_all(&raw).is_err() {
                        break Ok(());
                    }
                    continue;
                }
                loop {
                    match server_msg(&herd.buf, bpp.load(Ordering::Relaxed)) {
                        Framed::Need => break,
                        Framed::Msg { len, zrects, size } => {
                            let msg: Vec<u8> = herd.buf.drain(..len).collect();
                            let msg = match zlib.fix(msg, &zrects) {
                                Ok(m) => m,
                                Err(e) => break 'session Err(e),
                            };
                            if let Some(s) = size {
                                fb = s;
                            }
                            if let Some(enc) = setup_rect(&msg) {
                                // Screen Sharing.app drops the connection on a
                                // repeat of these from a resumed session.
                                if setup.get(&enc) == Some(&msg) {
                                    continue;
                                }
                                setup.insert(enc, msg.clone());
                            }
                            if w.write_all(&msg).is_err() {
                                break 'session Ok(());
                            }
                        }
                        Framed::Unknown(why) => {
                            {
                                let _ = crate::cli_eprintln!("aih vnc: cannot frame the herd's {why}; only a lossless reattach can resume this viewer");
                            };
                            opaque = true;
                            let raw = std::mem::take(&mut herd.buf);
                            if w.write_all(&raw).is_err() {
                                break 'session Ok(());
                            }
                            break;
                        }
                    }
                }
                continue;
            }
            Err(lost) => lost,
        };
        if wire.0.lock().unwrap().closed {
            break Ok(());
        }
        let since = *lost_at.get_or_insert_with(Instant::now);
        if since.elapsed() > RESUME_FOR {
            break Err(err("gave up resuming the herd session"));
        }
        let lost = match lost {
            Lose::Viewer => break Ok(()),
            Lose::Conflict => match armed(&dial) {
                Ok(s) if s["armed"].as_bool() == Some(true) => {
                    Lose::Herd("the dropped stream is still held".into())
                }
                Ok(_) => Lose::Conflict,
                Err(e) => Lose::Herd(e.to_string()),
            },
            lost => lost,
        };
        if let Lose::Herd(why) = lost {
            if tries == 0 {
                {
                    let _ = crate::cli_eprintln!("aih vnc: herd stream lost ({why}); reattaching");
                };
            } else {
                if tries % 10 == 0 {
                    {
                        let _ = crate::cli_eprintln!("aih vnc: still reattaching ({why})");
                    };
                }
                std::thread::sleep(backoff(tries));
            }
            tries += 1;
            herd.reattach();
            reattached = true;
            continue;
        }
        if opaque || replay.lock().unwrap().opaque {
            break Err(err(
                "the herd session is gone and this viewer cannot be resumed",
            ));
        }
        {
            let _ =
                crate::cli_eprintln!("aih vnc: the herd session is gone; resuming on a fresh one");
        };
        herd.abandon();
        let mut unarmed = matches!(lost, Lose::Conflict);
        let si = loop {
            if since.elapsed() > RESUME_FOR {
                break 'session Err(err("gave up resuming the herd session"));
            }
            if unarmed {
                let rearmed = armed(&dial)
                    .and_then(|s| super::enable_vnc_from_status(&dial, &s, false, None));
                if let Err(e) = rearmed {
                    break 'session Err(e);
                }
            }
            match herd.open(shared) {
                Ok(si) => break si,
                Err(Lose::Viewer) => break 'session Ok(()),
                Err(Lose::Conflict) => unarmed = true,
                Err(Lose::Gone | Lose::Herd(_)) => {}
            }
            if wire.0.lock().unwrap().closed {
                break 'session Ok(());
            }
            tries += 1;
            if tries % 10 == 0 {
                {
                    let _ = crate::cli_eprintln!("aih vnc: still resuming");
                };
            }
            std::thread::sleep(backoff(tries));
        };
        let (pixel_format, encodings) = {
            let r = replay.lock().unwrap();
            (r.pixel_format.clone(), r.encodings.clone())
        };
        let size = (be16(&si, 0), be16(&si, 2));
        if pixel_format.is_none() && si[4..20] != first_format[..] {
            break Err(err("the herd's pixel format changed; reconnect the viewer"));
        }
        if size != fb {
            let desktop_size = encodings.as_ref().is_some_and(|e| {
                e[4..]
                    .chunks(4)
                    .any(|c| i32::from_be_bytes(c.try_into().unwrap()) == -223)
            });
            if !desktop_size {
                break Err(err("the herd's screen size changed; reconnect the viewer"));
            }
            let mut m = vec![0, 0, 0, 1, 0, 0, 0, 0];
            m.extend_from_slice(&(size.0 as u16).to_be_bytes());
            m.extend_from_slice(&(size.1 as u16).to_be_bytes());
            m.extend_from_slice(&(-223i32).to_be_bytes());
            if w.write_all(&m).is_err() {
                break Ok(());
            }
            fb = size;
        }
        if let Some(pf) = &pixel_format {
            bpp.store((pf[4] as usize / 8).max(1), Ordering::Relaxed);
        }
        let mut request = vec![3, 0, 0, 0, 0, 0];
        request.extend_from_slice(&(fb.0 as u16).to_be_bytes());
        request.extend_from_slice(&(fb.1 as u16).to_be_bytes());
        let replayed = [pixel_format, encodings, Some(request)]
            .into_iter()
            .flatten()
            .try_for_each(|m| herd.post(&m));
        if replayed.is_err() {
            let _ = herd.tx.send(Ev::Lost(herd.gen, 410));
            continue;
        }
        zlib.new_session();
        herd.ready();
        lost_at = None;
        tries = 0;
        {
            let _ = crate::cli_eprintln!(
                "aih vnc: resumed on a fresh herd session after {:.1}s",
                since.elapsed().as_secs_f64()
            );
        };
    };
    end(&herd);
    let _ = w.shutdown(std::net::Shutdown::Both);
    let _ = input.join();
    {
        let _ = crate::cli_eprintln!(
            "aih vnc: viewer {short} done after {:.0}s, {total} B",
            start.elapsed().as_secs_f64()
        );
    };
    outcome
}

/// Viewer → herd: whole messages only, so a new session never starts mid-one.
/// On a refused POST it reports the session lost and waits for the next.
fn viewer_input(
    mut sock: TcpStream,
    dial: Arc<Dial>,
    wire: Shared,
    tx: mpsc::Sender<Ev>,
    replay: Arc<Mutex<Replay>>,
    bpp: Arc<AtomicUsize>,
) {
    let mut buf = vec![0u8; 32 * 1024];
    let mut pending = Vec::new();
    let mut viewer_left = false;
    'read: loop {
        let n = match sock.read(&mut buf) {
            Ok(0) | Err(_) => {
                viewer_left = true;
                0
            }
            Ok(n) => n,
        };
        pending.extend_from_slice(&buf[..n]);
        let mut cut = 0;
        {
            let mut r = replay.lock().unwrap();
            while !r.opaque {
                match client_msg(&pending[cut..]) {
                    Ok(Some(len)) => {
                        let m = &pending[cut..cut + len];
                        match m[0] {
                            0 => {
                                bpp.store((m[4] as usize / 8).max(1), Ordering::Relaxed);
                                r.pixel_format = Some(m.to_vec());
                            }
                            2 => r.encodings = Some(m.to_vec()),
                            _ => {}
                        }
                        cut += len;
                    }
                    Ok(None) => break,
                    Err(t) => {
                        {
                            let _ = crate::cli_eprintln!("aih vnc: cannot frame the viewer's message {t}; only a lossless reattach can resume this viewer");
                        };
                        r.opaque = true;
                    }
                }
            }
            if r.opaque {
                cut = pending.len();
            }
        }
        let batch: Vec<u8> = pending.drain(..cut).collect();
        // A POST whose answer was lost keeps its seq on a reattach to the same
        // session, so the herd drops it if it did land.
        let mut sent_as: Option<(String, u64)> = None;
        while !batch.is_empty() {
            let (gen, path, seq) = {
                let (m, cv) = &*wire;
                let mut w = cv
                    .wait_while(m.lock().unwrap(), |w| !w.ready && !w.closed)
                    .unwrap();
                if w.closed {
                    break 'read;
                }
                let seq = match &sent_as {
                    Some((p, s)) if *p == w.path => *s,
                    _ => {
                        w.seq += 1;
                        w.seq - 1
                    }
                };
                (w.gen, w.path.clone(), seq)
            };
            let posted = post_seq(&dial, &path, seq, &batch);
            sent_as = Some((path, seq));
            let Err(st) = posted else { break };
            let _ = tx.send(Ev::Lost(gen, st));
            let (m, cv) = &*wire;
            let w = cv
                .wait_while(m.lock().unwrap(), |w| {
                    (w.gen == gen || !w.ready) && !w.closed
                })
                .unwrap();
            if w.closed {
                break 'read;
            }
        }
        if viewer_left {
            break;
        }
    }
    let (path, seq, ready) = {
        let mut w = wire.0.lock().unwrap();
        w.closed = true;
        w.seq += 1;
        (w.path.clone(), w.seq - 1, w.ready)
    };
    wire.1.notify_all();
    if viewer_left && ready {
        {
            let _ = crate::cli_eprintln!("aih vnc: viewer closed");
        };
        // Not waited on: a herd that is unreachable must not hold the viewer.
        std::thread::spawn(move || post_seq(&dial, &path, seq, &[]));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn closing_vnc_viewer_cancels_stalled_setup() {
        use crate::relay_client::stream::tests::Fixture;
        use std::time::Duration;
        use tokio::io::AsyncReadExt;
        let fixture = Fixture::new();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (arrived, wait) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let _ = socket.read_u8().await.unwrap();
            arrived.send(()).unwrap();
            let mut tail = Vec::new();
            socket.read_to_end(&mut tail).await.unwrap();
        });
        let dial = Arc::new(fixture.dial(vec![url], true));
        let local = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = local.local_addr().unwrap();
        // The bridge speaks RFB to the viewer before it reaches for the herd.
        let viewer = std::thread::spawn(move || {
            use std::io::{Read, Write};
            let mut viewer = std::net::TcpStream::connect(addr).unwrap();
            let mut banner = [0u8; 12];
            viewer.read_exact(&mut banner).unwrap();
            viewer.write_all(b"RFB 003.008\n").unwrap();
            let mut types = [0u8; 3];
            viewer.read_exact(&mut types).unwrap();
            viewer.write_all(&[1]).unwrap();
            let mut result = [0u8; 4];
            viewer.read_exact(&mut result).unwrap();
            viewer.write_all(&[1]).unwrap();
            viewer
        });
        let (socket, _) = local.accept().unwrap();
        let bridge = tokio::task::spawn_blocking(move || pipe(socket, dial));
        let viewer = tokio::task::spawn_blocking(move || viewer.join().unwrap())
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), wait)
            .await
            .unwrap()
            .unwrap();
        drop(viewer);
        tokio::time::timeout(Duration::from_secs(2), bridge)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap();
    }

    fn rect(x: u16, y: u16, w: u16, h: u16, enc: i32) -> Vec<u8> {
        let mut r = Vec::new();
        for v in [x, y, w, h] {
            r.extend_from_slice(&v.to_be_bytes());
        }
        r.extend_from_slice(&enc.to_be_bytes());
        r
    }

    fn zrect(enc: i32, body: &[u8]) -> Vec<u8> {
        let mut r = rect(0, 0, 4, 4, enc);
        r.extend_from_slice(&(body.len() as u32).to_be_bytes());
        r.extend_from_slice(body);
        r
    }

    fn update(rects: &[Vec<u8>]) -> Vec<u8> {
        let mut m = vec![0, 0];
        m.extend_from_slice(&(rects.len() as u16).to_be_bytes());
        for r in rects {
            m.extend_from_slice(r);
        }
        m
    }

    /// What a server's per-connection zlib stream emits for each rect.
    fn server_stream(rects: &[&[u8]]) -> Vec<Vec<u8>> {
        let mut z = Compress::new(Compression::default(), true);
        rects.iter().map(|r| deflate(&mut z, r).unwrap()).collect()
    }

    #[test]
    fn frames_a_captured_screen_sharing_session() {
        // The head of a real screensharingd answer to Screen Sharing.app.
        let mut s = update(&[{
            let mut r = rect(0, 0, 0, 0, 1105);
            r.extend_from_slice(&3u16.to_be_bytes());
            r.extend_from_slice(&[1, 2, 3]);
            r
        }]);
        let jpeg = update(&[{
            let mut r = rect(0, 0, 3440, 1440, 1011);
            r.extend_from_slice(&5u32.to_be_bytes());
            r.extend_from_slice(&[9; 5]);
            r
        }]);
        let first = s.len();
        s.extend_from_slice(&jpeg);
        s.push(2);
        let Framed::Msg { len, .. } = server_msg(&s, 4) else {
            panic!()
        };
        assert_eq!(len, first);
        assert_eq!(server_msg(&s[first..first + 10], 4), Framed::Need);
        let Framed::Msg { len, .. } = server_msg(&s[first..], 4) else {
            panic!()
        };
        assert_eq!(len, jpeg.len());
        assert!(matches!(server_msg(&[2], 4), Framed::Msg { len: 1, .. }));
        assert!(matches!(
            server_msg(&update(&[rect(0, 0, 1, 1, 7)]), 4),
            Framed::Unknown(_)
        ));
        assert_eq!(setup_rect(&s[..first]), Some(1105));
        assert_eq!(setup_rect(&jpeg), None);
        let last = update(&[rect(0, 0, 0, 0, -224), rect(0, 0, 1, 1, 0)]);
        assert!(matches!(server_msg(&last, 4), Framed::Msg { len: 16, .. }));
    }

    #[test]
    fn frames_viewer_messages() {
        let mut enc = vec![2, 0, 0, 2];
        enc.extend_from_slice(&[0, 0, 3, 243, 0, 0, 0, 16]);
        assert_eq!(client_msg(&enc), Ok(Some(12)));
        assert_eq!(client_msg(&enc[..7]), Ok(None));
        assert_eq!(client_msg(&[5, 0, 0, 1, 0, 1]), Ok(Some(6)));
        assert_eq!(client_msg(&[6, 0, 0, 0, 0, 0, 0, 2, b'h']), Ok(None));
        assert_eq!(client_msg(&[9]), Err(9));
    }

    #[test]
    fn a_resumed_zlib_stream_inflates_in_the_viewers_inflater() {
        let a: [&[u8]; 2] = [b"first session, first rect", b"first session, second rect"];
        let b: [&[u8]; 2] = [b"second session, first rect!", b"second session again"];
        let (sa, sb) = (server_stream(&a), server_stream(&b));
        let mut zlib = Zlib::default();
        let mut viewer = Decompress::new(true);
        let mut seen = Vec::new();
        for (i, body) in sa.iter().chain(sb.iter()).enumerate() {
            if i == 2 {
                zlib.new_session();
            }
            let m = update(&[zrect(16, body)]);
            let Framed::Msg { len, zrects, .. } = server_msg(&m, 4) else {
                panic!()
            };
            assert_eq!(len, m.len());
            let fixed = zlib.fix(m, &zrects).unwrap();
            let n = be32(&fixed, 16);
            seen.push(inflate(&mut viewer, &fixed[20..20 + n]).unwrap());
        }
        let want: Vec<&[u8]> = a.iter().chain(b.iter()).copied().collect();
        assert_eq!(seen, want);
    }

    #[test]
    fn an_encoding_first_seen_after_a_resume_passes_through() {
        let mut zlib = Zlib::default();
        zlib.new_session();
        let body = server_stream(&[b"fresh"]).remove(0);
        let m = update(&[zrect(1002, &body)]);
        let Framed::Msg { zrects, .. } = server_msg(&m, 4) else {
            panic!()
        };
        assert_eq!(zlib.fix(m.clone(), &zrects).unwrap(), m);
    }
}
