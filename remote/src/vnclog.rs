//! RFB message logging for the vnc splice (`docs/vnc-relay.md`). `aih serve`
//! taps the real server<->viewer splice, which starts cleanly at ServerInit,
//! so a stalled or reset session shows which RFB message was in flight. (The
//! client cannot tap the same way: the front handshake it carries varies in
//! length by RFB version and security type, so no fixed skip reaches
//! ServerInit reliably — `aih vnc` keeps byte-flow counters instead.)
//!
//! Forwarding is never the parser's job — the copy is a straight byte pump, so
//! the parser can misframe (an encoding it does not know) without ever
//! corrupting the stream: it just logs that it stopped and keeps counting
//! bytes. It logs with `eprintln!` (not `tracing`) so it shows on `aih vnc`'s
//! terminal, which has no subscriber, and still lands in `aih serve`'s log,
//! whose stdout+stderr the app captures together.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::error::{AppError, Result};

fn err(s: impl Into<String>) -> AppError {
    AppError::Client(s.into())
}

/// RFB message logging is off unless `AIH_VNC_VERBOSE` is set (or `aih vnc -v`,
/// which sets it) — a live session is thousands of pointer and framebuffer
/// messages, so this stays a debugging switch. When off, the splice is a plain
/// byte copy with no parser at all.
static VERBOSE: LazyLock<bool> = LazyLock::new(|| {
    matches!(
        std::env::var("AIH_VNC_VERBOSE").as_deref(),
        Ok("1") | Ok("true") | Ok("yes")
    )
});

pub fn verbose() -> bool {
    *VERBOSE
}

/// RFB logging, which is off unless `AIH_VNC_VERBOSE` says otherwise. The tap
/// itself now runs **always**, because the metrics below are what
/// `/api/vnc/metrics` answers with; only the printing is a debugging switch.
macro_rules! rfblog {
    ($($t:tt)*) => {
        if verbose() {
            eprintln!($($t)*)
        }
    };
}

/// Micros since the process started, which is all the timers here need: every
/// number they report is a difference between two of them.
fn now_us() -> u64 {
    static T0: LazyLock<std::time::Instant> = LazyLock::new(std::time::Instant::now);
    // Never 0: `req_at_us` spends 0 on "no request outstanding", and the very
    // first caller initialises the epoch and so reads zero elapsed — its
    // request would be stamped and then thrown away as absent.
    T0.elapsed().as_micros() as u64 + 1
}

/// What the splice can see that neither end can: how long `screensharingd`
/// takes to answer a request, and how long writing toward the viewer blocks.
/// Those two partition the wait — a blocked write means the phone or the relay
/// is behind and nothing here will help; a long answer means the Mac is the
/// floor.
///
/// ponytail: one set per process, replaced when a session starts. There is
/// one screen and one viewer of it in practice, and a map keyed by session
/// would need reaping for a number nobody reads twice.
#[derive(Default)]
pub struct Metrics {
    /// When the last `FramebufferUpdateRequest` went up, or 0.
    req_at_us: AtomicU64,
    // Startup stamps never roll or get overwritten by pipelined requests.
    first_request_us: AtomicU64,
    first_update_us: AtomicU64,
    /// Request → the head of the answer, rolling.
    pub server_us: AtomicU64,
    pub updates: AtomicU64,
    pub to_viewer: AtomicU64,
    pub to_server: AtomicU64,
    /// `write_all` toward the viewer, rolling and totalled. The total is the
    /// honest one: a stream that blocks for a second once is invisible in an
    /// average and is exactly what a stalled screen feels like.
    pub viewer_block_us: AtomicU64,
    pub viewer_block_total_us: AtomicU64,
    pub server_block_us: AtomicU64,
    pub began_us: AtomicU64,
    /// Empty while the parser is still framing; otherwise why it gave up.
    pub stopped: Mutex<String>,
}

/// An exponential average in place, weight 1/8. Racy on purpose: two pumps
/// write it and a lost sample costs nothing a reader would notice.
fn ewma(cell: &AtomicU64, sample: u64) {
    let old = cell.load(Ordering::Relaxed);
    let next = if old == 0 {
        sample
    } else {
        old - old / 8 + sample / 8
    };
    cell.store(next, Ordering::Relaxed);
}

impl Metrics {
    fn request_out(&self) {
        let now = now_us();
        self.req_at_us.store(now, Ordering::Relaxed);
        let _ =
            self.first_request_us
                .compare_exchange(0, now, Ordering::Relaxed, Ordering::Relaxed);
    }

    fn update_in(&self) {
        let _ = self.first_update_us.compare_exchange(
            0,
            now_us(),
            Ordering::Relaxed,
            Ordering::Relaxed,
        );
        self.updates.fetch_add(1, Ordering::Relaxed);
        let at = self.req_at_us.swap(0, Ordering::Relaxed);
        if at > 0 {
            ewma(&self.server_us, now_us().saturating_sub(at));
        }
    }

    pub fn elapsed_us(&self) -> u64 {
        now_us().saturating_sub(self.began_us.load(Ordering::Relaxed))
    }
}

static CURRENT: LazyLock<Mutex<Arc<Metrics>>> =
    LazyLock::new(|| Mutex::new(Arc::new(Metrics::default())));

/// The live session's counters, for `/api/vnc/metrics` to read.
pub fn metrics() -> Arc<Metrics> {
    CURRENT.lock().unwrap().clone()
}

/// A fresh set, at the start of a session.
fn begin() -> Arc<Metrics> {
    let m = Arc::new(Metrics::default());
    m.began_us.store(now_us(), Ordering::Relaxed);
    *CURRENT.lock().unwrap() = m.clone();
    m
}

/// Pixel size in bytes, shared so the client's `SetPixelFormat` reaches the
/// server-stream parser that has to size a Raw rectangle.
pub type Bpp = Arc<AtomicUsize>;

pub fn new_bpp() -> Bpp {
    Arc::new(AtomicUsize::new(4))
}

fn be16(b: &[u8]) -> usize {
    ((b[0] as usize) << 8) | b[1] as usize
}
fn be32(b: &[u8]) -> usize {
    ((b[0] as usize) << 24) | ((b[1] as usize) << 16) | ((b[2] as usize) << 8) | b[3] as usize
}
fn enc_name(e: i32) -> &'static str {
    match e {
        0 => "Raw",
        1 => "CopyRect",
        2 => "RRE",
        5 => "Hextile",
        15 => "TRLE",
        16 => "ZRLE",
        7 => "Tight",
        -223 => "DesktopSize",
        -224 => "LastRect",
        -239 => "Cursor",
        -240 => "XCursor",
        1000 => "Apple1bpp",
        1001 => "Apple4bpp",
        1002 => "Apple16bpp",
        _ => "?",
    }
}

/// The VNC server's stream: `ServerInit`, then `FramebufferUpdate` /
/// `SetColourMapEntries` / `Bell` / `ServerCutText`. Frames Raw, CopyRect and
/// ZRLE rectangles (what macOS's server sends over a `None` session) and the
/// zero-body pseudo-encodings; anything else it logs and stops framing.
pub struct ServerParser {
    who: String,
    bpp: Bpp,
    buf: Vec<u8>,
    skip: usize,
    st: SSt,
    stopped: bool,
    fb_rects: u16,
    fb_seen: u16,
    fb_body: u64,
    fb_encs: Vec<i32>,
    body_left: usize,
    updates: u64,
    bytes: u64,
    m: Arc<Metrics>,
}

enum SSt {
    Init,
    Idle,
    RectHeader,
    ZrleLen,
    Body,
}

impl ServerParser {
    pub fn new(who: impl Into<String>, bpp: Bpp) -> Self {
        ServerParser {
            who: who.into(),
            bpp,
            buf: Vec::new(),
            skip: 0,
            st: SSt::Init,
            stopped: false,
            fb_rects: 0,
            fb_seen: 0,
            fb_body: 0,
            fb_encs: Vec::new(),
            body_left: 0,
            updates: 0,
            bytes: 0,
            m: Arc::new(Metrics::default()),
        }
    }

    pub fn with_metrics(mut self, m: Arc<Metrics>) -> Self {
        self.m = m;
        self
    }

    /// Ignore `n` leading bytes before parsing — the client tap sees the front
    /// handshake (version, security, SecurityResult) the herd splice does not.
    pub fn skipping(mut self, n: usize) -> Self {
        self.skip = n;
        self
    }

    pub fn feed(&mut self, mut data: &[u8]) {
        self.bytes += data.len() as u64;
        if self.stopped {
            return;
        }
        if self.skip > 0 {
            let s = self.skip.min(data.len());
            self.skip -= s;
            data = &data[s..];
            if self.skip > 0 {
                return;
            }
        }
        self.buf.extend_from_slice(data);
        while self.step() {}
    }

    fn stop(&mut self, why: &str) {
        self.stopped = true;
        // Recorded, not just logged: the parser gave up silently on every real
        // macOS session for as long as it did not know the Apple encodings,
        // and the only way to notice was that nothing was ever printed.
        *self.m.stopped.lock().unwrap() = why.to_string();
        rfblog!(
            "rfb {} s>v: stop framing ({why}); {} bytes so far, forwarding continues",
            self.who,
            self.bytes
        );
    }

    fn step(&mut self) -> bool {
        match self.st {
            SSt::Init => {
                // ServerInit: w(2) h(2) pixel-format(16) name-len(4) name(len)
                if self.buf.len() < 24 {
                    return false;
                }
                let nlen = be32(&self.buf[20..24]);
                if self.buf.len() < 24 + nlen {
                    return false;
                }
                let w = be16(&self.buf[0..2]);
                let h = be16(&self.buf[2..4]);
                let bpp = (self.buf[4] as usize) / 8;
                if bpp > 0 {
                    self.bpp.store(bpp, Ordering::Relaxed);
                }
                let name = String::from_utf8_lossy(&self.buf[24..24 + nlen]).into_owned();
                rfblog!(
                    "rfb {} s>v: ServerInit {w}x{h} bpp={bpp} name={name:?}",
                    self.who
                );
                self.buf.drain(0..24 + nlen);
                self.st = SSt::Idle;
                true
            }
            SSt::Idle => {
                if self.buf.is_empty() {
                    return false;
                }
                match self.buf[0] {
                    0 => {
                        // FramebufferUpdate: type(1) pad(1) nrects(2)
                        if self.buf.len() < 4 {
                            return false;
                        }
                        // The head of the answer, which is what a request is
                        // waiting for — not the last byte of it, since the
                        // rest arrives at whatever rate the pipe allows.
                        self.m.update_in();
                        self.fb_rects = be16(&self.buf[2..4]) as u16;
                        self.fb_seen = 0;
                        self.fb_body = 0;
                        self.fb_encs.clear();
                        self.buf.drain(0..4);
                        if self.fb_rects == 0 {
                            self.finish_update();
                        } else {
                            self.st = SSt::RectHeader;
                        }
                        true
                    }
                    1 => {
                        // SetColourMapEntries: type(1) pad(1) first(2) n(2) then n*6
                        if self.buf.len() < 6 {
                            return false;
                        }
                        let n = be16(&self.buf[4..6]);
                        let total = 6 + n * 6;
                        if self.buf.len() < total {
                            return false;
                        }
                        rfblog!("rfb {} s>v: SetColourMapEntries n={n}", self.who);
                        self.buf.drain(0..total);
                        true
                    }
                    2 => {
                        rfblog!("rfb {} s>v: Bell", self.who);
                        self.buf.drain(0..1);
                        true
                    }
                    3 => {
                        // ServerCutText: type(1) pad(3) len(4) text(len)
                        if self.buf.len() < 8 {
                            return false;
                        }
                        let len = be32(&self.buf[4..8]);
                        if self.buf.len() < 8 + len {
                            return false;
                        }
                        rfblog!("rfb {} s>v: ServerCutText {len}B", self.who);
                        self.buf.drain(0..8 + len);
                        true
                    }
                    t => {
                        self.stop(&format!("unknown server msg {t}"));
                        false
                    }
                }
            }
            SSt::RectHeader => {
                // rect header: x(2) y(2) w(2) h(2) enc(4)
                if self.buf.len() < 12 {
                    return false;
                }
                let w = be16(&self.buf[4..6]);
                let h = be16(&self.buf[6..8]);
                let enc = be32(&self.buf[8..12]) as i32;
                self.buf.drain(0..12);
                self.fb_seen += 1;
                self.fb_encs.push(enc);
                let bpp = self.bpp.load(Ordering::Relaxed).max(1);
                match enc {
                    0 => {
                        self.body_left = w * h * bpp;
                        self.fb_body += self.body_left as u64;
                        self.st = SSt::Body;
                    }
                    1 => {
                        self.body_left = 4;
                        self.fb_body += 4;
                        self.st = SSt::Body;
                    }
                    // Apple's three take ZRLE's shape — a u32 length then
                    // that many bytes — so they frame the same way. Without
                    // them the parser stopped at the first rect of every real
                    // macOS session, silently.
                    16 | 15 | 1000 | 1001 | 1002 => self.st = SSt::ZrleLen,
                    -223 | -224 => {
                        if enc == -224 {
                            self.fb_seen = self.fb_rects; // LastRect ends the update
                        }
                        self.body_left = 0;
                        self.st = SSt::Body;
                    }
                    -239 => {
                        let mask = (w + 7) / 8 * h;
                        self.body_left = w * h * bpp + mask;
                        self.fb_body += self.body_left as u64;
                        self.st = SSt::Body;
                    }
                    _ => {
                        self.stop(&format!("rect encoding {} ({})", enc, enc_name(enc)));
                        return false;
                    }
                }
                true
            }
            SSt::ZrleLen => {
                if self.buf.len() < 4 {
                    return false;
                }
                let len = be32(&self.buf[0..4]);
                self.buf.drain(0..4);
                self.fb_body += 4 + len as u64;
                self.body_left = len;
                self.st = SSt::Body;
                true
            }
            SSt::Body => {
                if self.body_left > 0 {
                    let take = self.body_left.min(self.buf.len());
                    if take == 0 {
                        return false;
                    }
                    self.buf.drain(0..take);
                    self.body_left -= take;
                    if self.body_left > 0 {
                        return true;
                    }
                }
                // rect done
                if self.fb_seen >= self.fb_rects {
                    self.finish_update();
                    self.st = SSt::Idle;
                } else {
                    self.st = SSt::RectHeader;
                }
                true
            }
        }
    }

    fn finish_update(&mut self) {
        self.updates += 1;
        if self.updates == 1 {
            let request = self.m.first_request_us.load(Ordering::Relaxed);
            let head = self.m.first_update_us.load(Ordering::Relaxed);
            tracing::info!(id = %self.who, elapsed_ms = self.m.elapsed_us() as f64 / 1000.0,
                request_to_head_ms = head.saturating_sub(request) as f64 / 1000.0,
                head_to_complete_ms = now_us().saturating_sub(head) as f64 / 1000.0,
                viewer_block_ms = self.m.viewer_block_total_us.load(Ordering::Relaxed) as f64 / 1000.0,
                bytes = self.fb_body, rects = self.fb_rects, encodings = ?self.fb_encs,
                "vnc-startup: first_frame_forwarded");
        }
        let encs: Vec<&str> = self.fb_encs.iter().map(|e| enc_name(*e)).collect();
        rfblog!(
            "rfb {} s>v: FramebufferUpdate #{} rects={} body={}B encs={:?}",
            self.who,
            self.updates,
            self.fb_rects,
            self.fb_body,
            encs
        );
    }
}

/// The client's stream: `ClientInit`, then `SetPixelFormat` /
/// `SetEncodings` / `FramebufferUpdateRequest` / `KeyEvent` / `PointerEvent` /
/// `ClientCutText`. All fixed or length-prefixed, so this never has to guess.
pub struct ClientParser {
    who: String,
    bpp: Bpp,
    buf: Vec<u8>,
    skip: usize,
    got_init: bool,
    stopped: bool,
    keys: u64,
    pointers: u64,
    bytes: u64,
    m: Arc<Metrics>,
}

impl ClientParser {
    pub fn new(who: impl Into<String>, bpp: Bpp) -> Self {
        ClientParser {
            who: who.into(),
            bpp,
            buf: Vec::new(),
            skip: 0,
            got_init: false,
            stopped: false,
            keys: 0,
            pointers: 0,
            bytes: 0,
            m: Arc::new(Metrics::default()),
        }
    }

    pub fn with_metrics(mut self, m: Arc<Metrics>) -> Self {
        self.m = m;
        self
    }

    pub fn skipping(mut self, n: usize) -> Self {
        self.skip = n;
        self
    }

    pub fn feed(&mut self, mut data: &[u8]) {
        self.bytes += data.len() as u64;
        if self.stopped {
            return;
        }
        if self.skip > 0 {
            let s = self.skip.min(data.len());
            self.skip -= s;
            data = &data[s..];
            if self.skip > 0 {
                return;
            }
        }
        self.buf.extend_from_slice(data);
        while self.step() {}
    }

    fn step(&mut self) -> bool {
        if !self.got_init {
            if self.buf.is_empty() {
                return false;
            }
            // ClientInit: shared-flag(1)
            rfblog!("rfb {} v>s: ClientInit shared={}", self.who, self.buf[0]);
            self.buf.drain(0..1);
            self.got_init = true;
            return true;
        }
        if self.buf.is_empty() {
            return false;
        }
        match self.buf[0] {
            0 => {
                // SetPixelFormat: type(1) pad(3) pixel-format(16)
                if self.buf.len() < 20 {
                    return false;
                }
                let bpp = (self.buf[4] as usize) / 8;
                if bpp > 0 {
                    self.bpp.store(bpp, Ordering::Relaxed);
                }
                rfblog!("rfb {} v>s: SetPixelFormat bpp={bpp}", self.who);
                self.buf.drain(0..20);
                true
            }
            2 => {
                // SetEncodings: type(1) pad(1) n(2) then n*4
                if self.buf.len() < 4 {
                    return false;
                }
                let n = be16(&self.buf[2..4]);
                let total = 4 + n * 4;
                if self.buf.len() < total {
                    return false;
                }
                let encs: Vec<i32> = (0..n)
                    .map(|i| be32(&self.buf[4 + i * 4..8 + i * 4]) as i32)
                    .collect();
                let names: Vec<&str> = encs.iter().map(|e| enc_name(*e)).collect();
                rfblog!("rfb {} v>s: SetEncodings n={n} {names:?}", self.who);
                self.buf.drain(0..total);
                true
            }
            3 => {
                // FramebufferUpdateRequest: type(1) incr(1) x(2) y(2) w(2) h(2)
                if self.buf.len() < 10 {
                    return false;
                }
                let incr = self.buf[1];
                self.m.request_out();
                let w = be16(&self.buf[6..8]);
                let h = be16(&self.buf[8..10]);
                rfblog!(
                    "rfb {} v>s: FramebufferUpdateRequest incr={incr} {w}x{h}",
                    self.who
                );
                self.buf.drain(0..10);
                true
            }
            4 => {
                if self.buf.len() < 8 {
                    return false;
                }
                self.keys += 1;
                if self.keys % 50 == 1 {
                    rfblog!("rfb {} v>s: KeyEvent (#{})", self.who, self.keys);
                }
                self.buf.drain(0..8);
                true
            }
            5 => {
                if self.buf.len() < 6 {
                    return false;
                }
                self.pointers += 1;
                if self.pointers % 100 == 1 {
                    rfblog!("rfb {} v>s: PointerEvent (#{})", self.who, self.pointers);
                }
                self.buf.drain(0..6);
                true
            }
            6 => {
                // ClientCutText: type(1) pad(3) len(4) text(len)
                if self.buf.len() < 8 {
                    return false;
                }
                let len = be32(&self.buf[4..8]);
                if self.buf.len() < 8 + len {
                    return false;
                }
                rfblog!("rfb {} v>s: ClientCutText {len}B", self.who);
                self.buf.drain(0..8 + len);
                true
            }
            t => {
                self.stopped = true;
                rfblog!(
                    "rfb {} v>s: stop framing (unknown client msg {t})",
                    self.who
                );
                false
            }
        }
    }
}

/// Splice viewer<->server, framing RFB messages both ways. Returns
/// (viewer→server, server→viewer) byte totals, like `copy_bidirectional`.
///
/// Always used, not only under `AIH_VNC_VERBOSE`: the framing is what feeds
/// `Metrics`, and `/api/vnc/metrics` is the only place the herd's half of the
/// latency can be seen. Printing is still the debugging switch.
pub async fn splice_logged<A, B>(viewer: A, server: B, who: &str) -> Result<(u64, u64)>
where
    A: AsyncReadExt + AsyncWriteExt + Unpin + Send + 'static,
    B: AsyncReadExt + AsyncWriteExt + Unpin + Send + 'static,
{
    splice_parkable(viewer, server, who, None, false).await
}

/// [`splice_logged`] that stops when `park` turns true without losing a byte or
/// shutting either side: the viewer-bound pump stops reading the server (what it
/// has not read stays in the kernel), the server-bound one first writes out
/// whatever the viewer already handed it. `mid_stream` is an adopted session,
/// whose framing cannot be picked up from the middle.
pub async fn splice_parkable<A, B>(
    viewer: A,
    server: B,
    who: &str,
    park: Option<tokio::sync::watch::Receiver<bool>>,
    mid_stream: bool,
) -> Result<(u64, u64)>
where
    A: AsyncReadExt + AsyncWriteExt + Unpin + Send + 'static,
    B: AsyncReadExt + AsyncWriteExt + Unpin + Send + 'static,
{
    let (vr, vw) = tokio::io::split(viewer);
    let (sr, sw) = tokio::io::split(server);
    let bpp = new_bpp();
    let m = begin();
    let (sp, cp) = if mid_stream {
        (ParserAny::Off, ParserAny::Off)
    } else {
        (
            ParserAny::S(ServerParser::new(who, bpp.clone()).with_metrics(m.clone())),
            ParserAny::C(ClientParser::new(who, bpp).with_metrics(m.clone())),
        )
    };
    let parking = park.clone();
    let s2v = tokio::spawn(pump(sr, vw, sp, m.clone(), Dir::ToViewer, park.clone()));
    let v2s = tokio::spawn(pump(vr, sw, cp, m, Dir::ToServer, park));
    let b = s2v.await.map_err(|e| err(e.to_string()))??;
    // The server is gone, and a viewer waiting on its next frame would never
    // send the input that lets the other pump notice.
    if !parking.is_some_and(|p| *p.borrow()) {
        v2s.abort();
    }
    let a = match v2s.await {
        Err(e) if e.is_cancelled() => 0,
        r => r.map_err(|e| err(e.to_string()))??,
    };
    Ok((a, b))
}

enum ParserAny {
    S(ServerParser),
    C(ClientParser),
    Off,
}
impl ParserAny {
    fn feed(&mut self, d: &[u8]) {
        match self {
            ParserAny::S(p) => p.feed(d),
            ParserAny::C(p) => p.feed(d),
            ParserAny::Off => {}
        }
    }
}

#[derive(Clone, Copy)]
enum Dir {
    ToViewer,
    ToServer,
}

async fn pump<R, W>(
    mut r: R,
    mut w: W,
    mut p: ParserAny,
    m: Arc<Metrics>,
    dir: Dir,
    mut park: Option<tokio::sync::watch::Receiver<bool>>,
) -> Result<u64>
where
    R: AsyncReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
{
    use futures_util::FutureExt as _;
    let mut buf = vec![0u8; 65536];
    let mut total = 0u64;
    let mut parking = false;
    loop {
        let read = match park.as_mut() {
            // Reads are cancel-safe and a write is never interrupted, so
            // stopping here loses nothing in flight.
            Some(pk) if !parking => tokio::select! {
                biased;
                _ = pk.wait_for(|p| *p) => {
                    parking = true;
                    continue;
                }
                r = r.read(&mut buf) => r,
            },
            _ if parking => match dir {
                Dir::ToViewer => return Ok(total),
                Dir::ToServer => match r.read(&mut buf).now_or_never() {
                    Some(r) => r,
                    None => return Ok(total),
                },
            },
            _ => r.read(&mut buf).await,
        };
        let n = match read {
            Ok(0) | Err(_) if parking => return Ok(total),
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        // ⚠️ The number that partitions the wait. `write_all` toward the
        // viewer blocks when the sealed stream, the relay or the phone is
        // behind — so a big total here says the screen is slow because the
        // client cannot keep up, and a small one says the herd was waiting on
        // `screensharingd` and the Mac is the floor.
        let t0 = now_us();
        w.write_all(&buf[..n])
            .await
            .map_err(|e| err(e.to_string()))?;
        let blocked = now_us().saturating_sub(t0);
        match dir {
            Dir::ToViewer => {
                m.to_viewer.fetch_add(n as u64, Ordering::Relaxed);
                m.viewer_block_total_us
                    .fetch_add(blocked, Ordering::Relaxed);
                ewma(&m.viewer_block_us, blocked);
            }
            Dir::ToServer => {
                m.to_server.fetch_add(n as u64, Ordering::Relaxed);
                ewma(&m.server_block_us, blocked);
            }
        }
        total += n as u64;
        p.feed(&buf[..n]);
    }
    let _ = w.shutdown().await;
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_stamps_survive_pipelined_requests_and_later_updates() {
        let m = Metrics::default();
        m.first_request_us.store(17, Ordering::Relaxed);
        m.first_update_us.store(23, Ordering::Relaxed);
        m.request_out();
        m.request_out();
        m.update_in();
        m.update_in();
        assert_eq!(m.first_request_us.load(Ordering::Relaxed), 17);
        assert_eq!(m.first_update_us.load(Ordering::Relaxed), 23);
        assert_eq!(m.updates.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn frames_serverinit_then_raw_update_exactly() {
        let mut p = ServerParser::new("t", new_bpp());
        let mut si = Vec::new();
        si.extend_from_slice(&2u16.to_be_bytes()); // width
        si.extend_from_slice(&2u16.to_be_bytes()); // height
        let mut pf = [0u8; 16];
        pf[0] = 32; // bits-per-pixel -> 4 bytes/pixel
        si.extend_from_slice(&pf);
        si.extend_from_slice(&2u32.to_be_bytes()); // name-len
        si.extend_from_slice(b"hi");
        p.feed(&si);
        let mut fb = vec![0u8, 0u8]; // FramebufferUpdate type + pad
        fb.extend_from_slice(&1u16.to_be_bytes()); // 1 rect
        fb.extend_from_slice(&0u16.to_be_bytes()); // x
        fb.extend_from_slice(&0u16.to_be_bytes()); // y
        fb.extend_from_slice(&2u16.to_be_bytes()); // w
        fb.extend_from_slice(&2u16.to_be_bytes()); // h
        fb.extend_from_slice(&0i32.to_be_bytes()); // Raw
        fb.extend_from_slice(&[7u8; 16]); // 2*2*4 body bytes
                                          // feed byte by byte to prove partial-buffer handling
        for b in &fb {
            p.feed(std::slice::from_ref(b));
        }
        assert!(!p.stopped, "parser stopped unexpectedly");
        assert!(p.buf.is_empty(), "leftover bytes: {:?}", p.buf);
        assert_eq!(p.updates, 1);
    }

    /// The one that was silently broken: macOS sends 1000/1002 on every real
    /// session, the parser did not know them, and it gave up framing at the
    /// first rect — so the RFB log printed nothing after the handshake and
    /// `Metrics` would have counted one update for ever.
    #[test]
    fn apple_rects_frame_like_zrle_and_the_metrics_follow() {
        let m = Arc::new(Metrics::default());
        let mut p = ServerParser::new("t", new_bpp()).with_metrics(m.clone());
        let mut si = Vec::new();
        si.extend_from_slice(&2u16.to_be_bytes());
        si.extend_from_slice(&2u16.to_be_bytes());
        let mut pf = [0u8; 16];
        pf[0] = 16; // RGB565, two bytes a pixel
        si.extend_from_slice(&pf);
        si.extend_from_slice(&0u32.to_be_bytes());
        p.feed(&si);

        // A request went up a moment ago, so the head of this answer is what
        // `server_us` measures.
        let mut cp = ClientParser::new("t", new_bpp()).with_metrics(m.clone());
        cp.got_init = true;
        cp.feed(&[3, 1, 0, 0, 0, 0, 0, 2, 0, 2]); // FramebufferUpdateRequest

        assert_ne!(m.req_at_us.load(Ordering::Relaxed), 0);
        let mut first_latency = None;
        for enc in [1000i32, 1001, 1002] {
            let body = [9u8; 5];
            let mut fb = vec![0u8, 0u8];
            fb.extend_from_slice(&1u16.to_be_bytes());
            fb.extend_from_slice(&0u16.to_be_bytes());
            fb.extend_from_slice(&0u16.to_be_bytes());
            fb.extend_from_slice(&2u16.to_be_bytes());
            fb.extend_from_slice(&2u16.to_be_bytes());
            fb.extend_from_slice(&enc.to_be_bytes());
            fb.extend_from_slice(&(body.len() as u32).to_be_bytes());
            fb.extend_from_slice(&body);
            for b in &fb {
                p.feed(std::slice::from_ref(b));
            }
            assert!(!p.stopped, "gave up on encoding {enc}");
            assert!(p.buf.is_empty(), "encoding {enc} left {:?}", p.buf);
            assert_eq!(m.req_at_us.load(Ordering::Relaxed), 0);
            let latency = m.server_us.load(Ordering::Relaxed);
            if let Some(first) = first_latency {
                assert_eq!(latency, first, "no new request means no latency sample");
            } else {
                // A reply within the same clock microsecond legitimately measures zero.
                first_latency = Some(latency);
            }
        }
        assert_eq!(p.updates, 3);
        assert_eq!(m.updates.load(Ordering::Relaxed), 3);
        assert!(m.stopped.lock().unwrap().is_empty());
    }

    /// `req_at_us` spends 0 on "no request outstanding", so a real stamp may
    /// never be 0 — this is what made the Apple-rects test fail: the first
    /// `now_us()` initialises the epoch, read back zero elapsed, and the
    /// request it stamped was thrown away as absent.
    #[test]
    fn a_stamp_is_never_zero_because_zero_means_no_request() {
        assert!(now_us() > 0);
    }

    #[test]
    fn an_unknown_encoding_still_says_why_it_gave_up() {
        let m = Arc::new(Metrics::default());
        let mut p = ServerParser::new("t", new_bpp()).with_metrics(m.clone());
        let mut si = Vec::new();
        si.extend_from_slice(&2u16.to_be_bytes());
        si.extend_from_slice(&2u16.to_be_bytes());
        si.extend_from_slice(&[0u8; 16]);
        si.extend_from_slice(&0u32.to_be_bytes());
        p.feed(&si);
        let mut fb = vec![0u8, 0u8];
        fb.extend_from_slice(&1u16.to_be_bytes());
        fb.extend_from_slice(&[0u8; 8]);
        fb.extend_from_slice(&77i32.to_be_bytes());
        p.feed(&fb);
        assert!(p.stopped);
        assert!(m.stopped.lock().unwrap().contains("77"));
    }

    #[test]
    fn client_skip_lands_on_clientinit() {
        // 13 skipped (viewer version + chosen), then ClientInit shared=1,
        // then a FramebufferUpdateRequest (10 bytes).
        let mut p = ClientParser::new("t", new_bpp()).skipping(13);
        let mut data = vec![0u8; 13];
        data.push(1); // ClientInit shared flag
        data.extend_from_slice(&[3u8, 0]); // FBUpdateRequest type + incremental
        data.extend_from_slice(&[0u8; 8]); // x,y,w,h
        p.feed(&data);
        assert!(!p.stopped);
        assert!(p.got_init);
        assert!(p.buf.is_empty(), "leftover: {:?}", p.buf);
    }
}

/// Cancellation drops both pumps and their descriptors. Linux compositor
/// sessions are never parked in the keeper across a herd restart.
#[cfg(target_os = "linux")]
pub async fn splice_desktop<A, B>(viewer: A, server: B, who: &str) -> Result<(u64, u64)>
where
    A: AsyncReadExt + AsyncWriteExt + Unpin + Send + 'static,
    B: AsyncReadExt + AsyncWriteExt + Unpin + Send + 'static,
{
    let (vr, vw) = tokio::io::split(viewer);
    let (sr, sw) = tokio::io::split(server);
    let bpp = new_bpp();
    let m = begin();
    let sp = ParserAny::S(ServerParser::new(who, bpp.clone()).with_metrics(m.clone()));
    let cp = ParserAny::C(ClientParser::new(who, bpp).with_metrics(m.clone()));
    tokio::select! {
        result = pump(sr,vw,sp,m.clone(),Dir::ToViewer,None) => result.map(|n| (0,n)),
        result = pump(vr,sw,cp,m,Dir::ToServer,None) => result.map(|n| (n,0)),
    }
}
