//! ssh through the relay, the herd's half and the wire both sides share
//! (`docs/ssh-relay.md`). The user's `ssh` terminates at a russh server inside
//! `aih ssh --connect`; what crosses the relay is the decrypted SSH connection
//! protocol (RFC 4254), one packet per unit, so the OHTTP envelope is the only
//! transport security and the only authentication. The herd executes those
//! packets on a pty or on pipes; it runs no key exchange and no userauth.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{broadcast, mpsc};
use tracing::{debug, info, warn, Instrument};

// The wire — `Packet`, its codec and the request builders — lives in
// `sshwire/`, where the apps reach it too; `Attach` there is the client half.
use super::*;

const WINDOW: u32 = 0x7fff_ffff;
const MAX_PACKET: u32 = 32768;
/// Unattached this long and a session is reaped; `AIH_SSH_IDLE_MS` for a test.
fn idle() -> Duration {
    test_idle().unwrap_or(Duration::from_secs(60))
}
/// A client that resumes (`?from=`) can wait out long outages. Its undelivered
/// output piles up meanwhile, so past the cap it is reaped as usual.
fn resumable_idle() -> Duration {
    test_idle().unwrap_or(Duration::from_secs(24 * 3600))
}
fn test_idle() -> Option<Duration> {
    std::env::var("AIH_SSH_IDLE_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .map(Duration::from_millis)
}
const RESUMABLE_LOG_CAP: usize = 64 << 20;
const SESSION_CAP: usize = 128;
const CHANNEL_CAP: usize = 32;
#[cfg(unix)]
const CHECKPOINT_CAP: usize = 64 << 20;
static OUTPUT_BYTES: std::sync::LazyLock<Arc<tokio::sync::Semaphore>> =
    std::sync::LazyLock::new(|| Arc::new(tokio::sync::Semaphore::new(128 << 20)));
const OUTPUT_PACKET_CAP: usize = 65_536;
const CONNECT_FAILED: u32 = 2;
const UNKNOWN_CHANNEL_TYPE: u32 = 3;

type Sessions = Arc<Mutex<HashMap<String, Arc<Session>>>>;

/// One ssh session on the herd: its channels — a shell or command on a pty or
/// pipes, or a TCP forward — keyed by the client's channel number. `apply` is
/// serialized per session by `inner`'s lock, so packets take effect in the
/// order the client sent them.
pub struct Session {
    // Stamped at birth: the queue holds a packet for as long as nobody is
    // reading the stream, which is the half of the latency the wire cannot see.
    out: mpsc::UnboundedSender<(Instant, Packet)>,
    rx: Mutex<Option<mpsc::UnboundedReceiver<(Instant, Packet)>>>,
    /// What a resuming GET may need again: everything handed to a stream,
    /// numbered, until it is acknowledged by a later `?from=` or ages out.
    log: Mutex<OutLog>,
    /// Bumped by a resuming GET so the stream it replaces stops.
    generation: tokio::sync::watch::Sender<u64>,
    wake: tokio::sync::Notify,
    live: std::sync::atomic::AtomicUsize,
    /// Packets applied from the client, for `?seq=` to skip a resent batch.
    applied: tokio::sync::Mutex<u64>,
    inner: tokio::sync::Mutex<Inner>,
    seen: Mutex<Instant>,
    detached_at: Mutex<Option<Instant>>,
}

/// Delivered output kept for a resuming GET. ponytail: a byte cap, not a
/// window; a resume from before it is refused and the session ends.
const LOG_CAP: usize = 10 << 20;

/// The session's output once a GET has attached: every packet numbered, kept
/// from the oldest a client may still ask for to the newest.
#[derive(Default)]
struct OutLog {
    charge: Option<tokio::sync::OwnedSemaphorePermit>,
    /// Set by the first GET; from then on `send` appends here, not to `out`.
    taken: bool,
    /// A client asked with `?from=`, so delivered packets are kept for it.
    resumable: bool,
    start: u64,
    delivered: u64,
    entries: std::collections::VecDeque<(Instant, Packet, usize)>,
    bytes: usize,
    /// Bytes waiting for the first GET, before the channel moves into this log.
    pending_bytes: usize,
    failed: bool,
}

impl OutLog {
    fn next(&self) -> u64 {
        self.start + self.entries.len() as u64
    }

    fn get(&self, seq: u64) -> Option<(Instant, Packet)> {
        let i = seq.checked_sub(self.start)? as usize;
        self.entries.get(i).map(|(t, p, _)| (*t, p.clone()))
    }

    fn reserve(&mut self, n: usize) -> bool {
        let Ok(permit) = OUTPUT_BYTES.clone().try_acquire_many_owned((n + 64) as u32) else {
            return false;
        };
        if let Some(charge) = &mut self.charge {
            charge.merge(permit);
        } else {
            self.charge = Some(permit);
        }
        true
    }

    #[cfg(any(unix, test))]
    fn push(&mut self, born: Instant, p: Packet) -> std::io::Result<()> {
        let n = encode(&p).len();
        if !self.reserve(n) {
            return Err(std::io::Error::other("SSH output budget exhausted"));
        }
        self.push_sized(born, p, n);
        Ok(())
    }

    fn push_sized(&mut self, born: Instant, p: Packet, n: usize) {
        self.entries.push_back((born, p, n));
        self.bytes += n;
    }

    fn delivered(&mut self, seq: u64) {
        self.delivered = self.delivered.max(seq + 1);
        // `delivered` is the old transport's high-water mark. A resumed
        // reader may still be replaying before it: trim only through the
        // packet THIS reader has taken, never through its pending replay.
        while self.start < seq + 1 && (!self.resumable || self.bytes > LOG_CAP) {
            self.pop();
        }
    }

    fn ack(&mut self, upto: u64) {
        while self.start < upto.min(self.delivered) {
            self.pop();
        }
    }

    fn pop(&mut self) {
        let (_, _, n) = self.entries.pop_front().unwrap();
        drop(self.charge.as_mut().unwrap().split(n + 64));
        self.bytes -= n;
        self.start += 1;
    }
}

#[derive(Default)]
struct Inner {
    chans: HashMap<u32, Chan>,
    gone: bool,
}

static NEXT_CHAN_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

#[derive(Default)]
struct Chan {
    /// Process-unique, so a pane can tell its attachers apart across sessions.
    id: u64,
    pty: Option<(String, u16, u16)>,
    env: Vec<(String, String)>,
    io: Option<ChanIo>,
    writing: bool,
    pid: Option<i32>,
    reader: Option<tokio::task::JoinHandle<()>>,
    #[cfg(unix)]
    resources: Option<Resources>,
}

#[cfg(unix)]
enum Resources {
    Pty {
        master: std::os::fd::OwnedFd,
        status: Option<std::path::PathBuf>,
    },
    Pipes {
        input: Option<std::os::fd::OwnedFd>,
        output: std::os::fd::OwnedFd,
        error: std::os::fd::OwnedFd,
        status: Option<std::path::PathBuf>,
    },
    Tcp {
        socket: std::os::fd::OwnedFd,
        write_open: bool,
    },
}

enum ChanIo {
    #[cfg(unix)]
    Pty(pty_process::OwnedWritePty),
    #[cfg(unix)]
    Pipes(tokio::net::unix::pipe::Sender),
    #[cfg(windows)]
    Pipes(tokio::process::ChildStdin),
    #[cfg(windows)]
    Sftp(tokio::io::WriteHalf<tokio::io::DuplexStream>),
    Tcp(tokio::net::tcp::OwnedWriteHalf),
    /// A `shell`: an attachment to an owned pane; `pid` stays `None` so drop hangs nothing up.
    Pane(Arc<crate::owned_pane::OwnedPane>),
}

impl Chan {
    fn new() -> Self {
        Self {
            id: NEXT_CHAN_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            ..Default::default()
        }
    }

    #[cfg(any(unix, test))]
    async fn restore_control(
        &self,
        pane: &crate::owned_pane::OwnedPane,
    ) -> crate::error::Result<()> {
        let control = self
            .env
            .iter()
            .find(|(key, _)| key == "AIH_CONTROL")
            .is_some_and(|(_, value)| value == "1");
        if let Some((_, rows, cols)) = self.pty.as_ref().filter(|_| control) {
            pane.take_control(self.id, *rows, *cols).await?;
        }
        Ok(())
    }
}

fn hangup(pid: Option<i32>) {
    if let Some(pid) = pid.filter(|p| *p > 0) {
        #[cfg(unix)]
        unsafe {
            libc::kill(pid, libc::SIGHUP);
        }
        #[cfg(windows)]
        crate::shutdown::terminate(pid as u32);
    }
}

/// A dropped HTTP request can cancel a write after an unknown prefix. Close
/// that channel, even when its apply future never polls again.
struct InputWrite {
    session: Arc<Session>,
    number: u32,
    id: u64,
    finished: bool,
}
impl Drop for InputWrite {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        let (session, number, id) = (self.session.clone(), self.number, self.id);
        tokio::spawn(async move {
            let mut st = session.inner.lock().await;
            if st
                .chans
                .get(&number)
                .is_some_and(|c| c.id == id && c.writing)
            {
                drop_chan(&mut st, number).await;
                session.send(Packet::Close { recipient: number });
            }
        });
    }
}

/// Take a channel out: its child hung up, its reader stopped.
async fn drop_chan(st: &mut Inner, n: u32) -> bool {
    match st.chans.remove(&n) {
        Some(c) => {
            hangup(c.pid);
            if let Some(ChanIo::Pane(p)) = &c.io {
                p.release_control(c.id).await;
            }
            if let Some(r) = c.reader {
                r.abort();
            }
            true
        }
        None => false,
    }
}

fn is_loopback(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "localhost" | "::1" | "[::1]")
}

/// The one refusal worth explaining: a forward to this Mac's own 5900 means
/// `aih vnc`, and the usual reason it fails is a Settings toggle.
fn connect_hint(host: &str, port: u32) -> String {
    if port == 5900 && is_loopback(host) {
        format!(
            " — Screen Sharing is off on {} (System Settings → General → Sharing → Screen Sharing)",
            crate::hostinfo::local_host()
        )
    } else {
        String::new()
    }
}

impl Session {
    pub fn new() -> Arc<Session> {
        let (out, rx) = mpsc::unbounded_channel();
        Arc::new(Session {
            out,
            rx: Mutex::new(Some(rx)),
            log: Mutex::new(OutLog::default()),
            generation: tokio::sync::watch::channel(0).0,
            wake: tokio::sync::Notify::new(),
            live: Default::default(),
            applied: tokio::sync::Mutex::new(0),
            inner: tokio::sync::Mutex::new(Inner::default()),
            seen: Mutex::new(Instant::now()),
            detached_at: Mutex::new(None),
        })
    }

    fn send(self: &Arc<Self>, p: Packet) {
        self.send_bounded(p, RESUMABLE_LOG_CAP, OUTPUT_PACKET_CAP);
    }

    /// A formatted redraw can exceed a single transport frame. SSH data is a
    /// byte stream, so preserve it across ordinary-sized packets instead of
    /// asking clients to buffer a whole grid before rendering anything.
    fn send_data(self: &Arc<Self>, recipient: u32, data: &[u8]) {
        for chunk in data.chunks(MAX_PACKET as usize) {
            self.send(Packet::Data {
                recipient,
                data: chunk.to_vec(),
            });
        }
    }

    fn send_bounded(self: &Arc<Self>, p: Packet, byte_cap: usize, packet_cap: usize) {
        let mut log = self.log.lock().unwrap();
        if log.failed {
            return;
        }
        let bytes = encode(&p).len();
        let pending_packets = self.rx.lock().unwrap().as_ref().map_or(0, |rx| rx.len());
        if bytes > byte_cap.saturating_sub(log.bytes + log.pending_bytes)
            || log.entries.len() + pending_packets >= packet_cap
            || !log.reserve(bytes)
        {
            // Never evict unread packets and let a client mistake the gap for
            // successful delivery. Fail the entire session and release its
            // producers, including a blocked bidirectional channel write.
            log.failed = true;
            log.start = log.next();
            log.delivered = log.start;
            log.entries.clear();
            log.charge.take();
            log.bytes = 0;
            log.pending_bytes = 0;
            self.rx.lock().unwrap().take();
            drop(log);
            self.wake.notify_waiters();
            let session = self.clone();
            tokio::spawn(async move {
                let mut st = session.inner.lock().await;
                st.gone = true;
                let channels: Vec<_> = st.chans.keys().copied().collect();
                for channel in channels {
                    drop_chan(&mut st, channel).await;
                }
            });
            warn!("ssh: output backlog exceeded its limit; closing session");
            return;
        }
        if log.taken {
            log.push_sized(Instant::now(), p, bytes);
            self.wake.notify_waiters();
        } else {
            log.pending_bytes += bytes;
            let _ = self.out.send((Instant::now(), p));
        }
    }

    async fn output_failed(&self) {
        loop {
            let woken = self.wake.notified();
            tokio::pin!(woken);
            woken.as_mut().enable();
            if self.log.lock().unwrap().failed {
                return;
            }
            woken.await;
        }
    }

    fn queued(&self) -> u64 {
        let log = self.log.lock().unwrap();
        log.next() - log.delivered.max(log.start)
    }

    /// From the first GET on, output goes to the log; what queued before moves there.
    fn take_output(&self) {
        let mut log = self.log.lock().unwrap();
        if log.taken {
            return;
        }
        log.taken = true;
        log.pending_bytes = 0;
        if let Some(mut rx) = self.rx.lock().unwrap().take() {
            while let Ok((t, p)) = rx.try_recv() {
                let n = encode(&p).len();
                log.push_sized(t, p, n);
            }
        }
    }

    fn attached(&self) -> bool {
        self.live.load(std::sync::atomic::Ordering::SeqCst) > 0
            || (!self.log.lock().unwrap().taken && self.rx.lock().unwrap().is_none())
    }

    fn confirm(self: &Arc<Self>, n: u32) {
        self.send(Packet::OpenConfirm {
            recipient: n,
            sender: n,
            window: WINDOW,
            max_packet: MAX_PACKET,
        });
    }

    /// The §5 match.
    pub async fn apply(self: &Arc<Self>, p: Packet) {
        tokio::select! {
            biased;
            _ = self.output_failed() => {},
            _ = self.apply_inner(p) => {},
        }
    }

    async fn apply_inner(self: &Arc<Self>, p: Packet) {
        *self.seen.lock().unwrap() = Instant::now();
        let mut st = self.inner.lock().await;
        if st.gone {
            return;
        }
        match p {
            Packet::ChannelOpen { sender, .. }
                if st.chans.len() >= CHANNEL_CAP || st.chans.contains_key(&sender) =>
            {
                self.send(Packet::OpenFailure {
                    recipient: sender,
                    reason: 4,
                    desc: "SSH channel limit or duplicate channel".into(),
                });
            }
            Packet::ChannelOpen {
                kind,
                sender,
                extra,
                ..
            } => match kind.as_str() {
                "session" => {
                    st.chans.insert(sender, Chan::new());
                    self.confirm(sender);
                }
                "direct-tcpip" => match parse_direct_tcpip(&extra) {
                    Some((host, port)) => {
                        st.chans.insert(sender, Chan::new());
                        self.connect(sender, host, port);
                    }
                    None => self.send(Packet::OpenFailure {
                        recipient: sender,
                        reason: CONNECT_FAILED,
                        desc: "malformed direct-tcpip open".into(),
                    }),
                },
                other => self.send(Packet::OpenFailure {
                    recipient: sender,
                    reason: UNKNOWN_CHANNEL_TYPE,
                    desc: format!("channel type {other}"),
                }),
            },
            Packet::Request {
                recipient,
                kind,
                want_reply,
                rest,
            } => {
                let Some(c) = st.chans.get_mut(&recipient) else {
                    return;
                };
                let ok = self.request(c, recipient, &kind, &rest).await;
                if want_reply {
                    self.send(if ok {
                        Packet::Success { recipient }
                    } else {
                        Packet::Failure { recipient }
                    });
                }
            }
            Packet::Data { recipient, data } => {
                let Some(c) = st.chans.get_mut(&recipient) else {
                    return;
                };
                if c.writing {
                    return;
                }
                c.writing = true;
                let mut guard = InputWrite {
                    session: self.clone(),
                    id: c.id,
                    number: recipient,
                    finished: false,
                };
                // Pane control belongs to the channel, even if the write is
                // cancelled or the channel is closed while input is pending.
                let mut io = match &c.io {
                    Some(ChanIo::Pane(pane)) => Some(ChanIo::Pane(pane.clone())),
                    _ => c.io.take(),
                };
                drop(st);
                // Input sequence is still serialized by the applied lock. A blocked
                // writer must leave the session lock available to close and park.
                let result = tokio::time::timeout(Duration::from_secs(30), async {
                    match io.as_mut() {
                        #[cfg(unix)]
                        Some(ChanIo::Pty(w)) => w.write_all(&data).await,
                        Some(ChanIo::Pipes(w)) => w.write_all(&data).await,
                        #[cfg(windows)]
                        Some(ChanIo::Sftp(w)) => w.write_all(&data).await,
                        Some(ChanIo::Tcp(w)) => w.write_all(&data).await,
                        Some(ChanIo::Pane(p)) => p
                            .input(&data)
                            .await
                            .map_err(|e| std::io::Error::other(e.to_string())),
                        None => Ok(()),
                    }
                })
                .await;
                let mut st = self.inner.lock().await;
                guard.finished = true;
                if let Some(c) = st.chans.get_mut(&recipient).filter(|c| c.id == guard.id) {
                    c.writing = false;
                    c.io = io;
                    if !matches!(result, Ok(Ok(()))) {
                        // Some bytes may have reached the channel. Closing prevents
                        // a subsequent packet from continuing a partial command.
                        if drop_chan(&mut st, recipient).await {
                            self.send(Packet::Close { recipient });
                        }
                    }
                }
            }
            // Dropping a pipe or a TCP write half is the half-close; a pty has
            // no EOF to give, the shell reads on.
            Packet::Eof { recipient } => {
                if let Some(c) = st.chans.get_mut(&recipient) {
                    if !terminal_io(&c.io) {
                        #[cfg(windows)]
                        if let Some(ChanIo::Sftp(w)) = &mut c.io {
                            let _ = w.shutdown().await;
                        }
                        c.io = None;
                        #[cfg(unix)]
                        if let Some(Resources::Pipes { input, .. }) = &mut c.resources {
                            *input = None;
                        }
                        #[cfg(unix)]
                        if let Some(Resources::Tcp { socket, write_open }) = &mut c.resources {
                            use std::os::fd::AsRawFd as _;
                            unsafe {
                                libc::shutdown(socket.as_raw_fd(), libc::SHUT_WR);
                            }
                            *write_open = false;
                        }
                    }
                }
            }
            Packet::Close { recipient } => {
                if drop_chan(&mut st, recipient).await {
                    self.send(Packet::Close { recipient });
                }
            }
            Packet::Disconnect => {
                st.gone = true;
                let ns: Vec<u32> = st.chans.keys().copied().collect();
                for n in ns {
                    drop_chan(&mut st, n).await;
                }
                self.send(Packet::Disconnect);
            }
            Packet::OpenConfirm { .. }
            | Packet::OpenFailure { .. }
            | Packet::WindowAdjust { .. }
            | Packet::ExtendedData { .. }
            | Packet::Success { .. }
            | Packet::Failure { .. } => {}
        }
    }

    /// `direct-tcpip`: connect off the lock, confirm or refuse when known.
    fn connect(self: &Arc<Self>, n: u32, host: String, port: u32) {
        let sess = Arc::clone(self);
        tokio::spawn(async move {
            let dial = tokio::net::TcpStream::connect((host.as_str(), port as u16));
            let stream = match tokio::time::timeout(Duration::from_secs(5), dial).await {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    return sess
                        .open_failed(n, format!("{e}{}", connect_hint(&host, port)))
                        .await
                }
                Err(_) => {
                    return sess
                        .open_failed(n, format!("connect to {host}:{port} timed out"))
                        .await
                }
            };
            #[cfg(unix)]
            let held = {
                use std::os::fd::AsFd as _;
                stream
                    .as_fd()
                    .try_clone_to_owned()
                    .and_then(|fd| {
                        cloexec(&fd)?;
                        Ok(fd)
                    })
                    .ok()
            };
            let (read, write) = stream.into_split();
            let reader = sess.start_tcp_reader(n, read);
            let mut st = sess.inner.lock().await;
            match st.chans.get_mut(&n) {
                Some(c) => {
                    c.io = Some(ChanIo::Tcp(write));
                    c.reader = Some(reader);
                    #[cfg(unix)]
                    if let Some(socket) = held {
                        c.resources = Some(Resources::Tcp {
                            socket,
                            write_open: true,
                        });
                    }
                    info!(n, %host, port, "ssh: direct-tcpip open");
                    sess.confirm(n);
                }
                None => reader.abort(),
            }
        });
    }

    fn start_tcp_reader(
        self: &Arc<Self>,
        n: u32,
        mut read: tokio::net::tcp::OwnedReadHalf,
    ) -> tokio::task::JoinHandle<()> {
        let sess = Arc::clone(self);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            loop {
                match read.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(k) => sess.send(Packet::Data {
                        recipient: n,
                        data: buf[..k].to_vec(),
                    }),
                }
            }
            sess.finish_tcp(n).await;
        })
    }

    async fn open_failed(self: &Arc<Self>, n: u32, desc: String) {
        let mut st = self.inner.lock().await;
        st.chans.remove(&n);
        debug!(n, %desc, "ssh: direct-tcpip refused");
        self.send(Packet::OpenFailure {
            recipient: n,
            reason: CONNECT_FAILED,
            desc,
        });
    }

    async fn finish_tcp(self: &Arc<Self>, n: u32) {
        let mut st = self.inner.lock().await;
        if st.chans.remove(&n).is_some() {
            self.send(Packet::Eof { recipient: n });
            self.send(Packet::Close { recipient: n });
        }
    }

    async fn request(self: &Arc<Self>, c: &mut Chan, chan: u32, kind: &str, rest: &[u8]) -> bool {
        let mut r = Reader(rest);
        match kind {
            "pty-req" => {
                let Ok(term) = r.string() else { return false };
                let (Ok(cols), Ok(rows)) = (r.u32(), r.u32()) else {
                    return false;
                };
                // 0 is kept: ssh sends 0x0 with no tty of its own; the pane reads it as default.
                c.pty = Some((term, rows.min(500) as u16, cols.min(1000) as u16));
                true
            }
            "env" => match (r.string(), r.string()) {
                (Ok(k), Ok(v))
                    if c.env.len() < 128
                        && k.len()
                            + v.len()
                            + c.env.iter().map(|(k, v)| k.len() + v.len()).sum::<usize>()
                            <= 32 * 1024 =>
                {
                    c.env.push((k, v));
                    true
                }
                _ => false,
            },
            "window-change" => {
                let (Ok(cols), Ok(rows)) = (r.u32(), r.u32()) else {
                    return false;
                };
                let (rows, cols) = (rows.min(500) as u16, cols.min(1000) as u16);
                if let Some((_, saved_rows, saved_cols)) = &mut c.pty {
                    (*saved_rows, *saved_cols) = (rows, cols);
                }
                match c.io.as_mut() {
                    #[cfg(unix)]
                    Some(ChanIo::Pty(w)) => {
                        let _ = w.resize(pty_process::Size::new(rows.max(1), cols.max(1)));
                    }
                    Some(ChanIo::Pane(p)) => {
                        let _ = p.resize_by(Some(c.id), rows, cols).await;
                    }
                    _ => {}
                }
                true
            }
            "shell" => match c.pty.clone() {
                Some((term, rows, cols)) => self.shell(c, chan, &term, rows, cols, None).await,
                // `ssh -T`: no pty, nothing a pane could hold.
                None => {
                    let shell = login_shell();
                    self.spawn(
                        c,
                        chan,
                        shell,
                        if cfg!(windows) {
                            vec!["-NoLogo".into(), "-NoProfile".into()]
                        } else {
                            vec!["-l".into()]
                        },
                        false,
                    )
                    .await
                }
            },
            "exec" => match r.bytes() {
                Ok(cmd) => {
                    let cmd = String::from_utf8_lossy(cmd).into_owned();
                    #[cfg(windows)]
                    if let Some((term, rows, cols)) = c.pty.clone() {
                        return self.shell(c, chan, &term, rows, cols, Some(&cmd)).await;
                    }
                    let shell = login_shell();
                    self.spawn(
                        c,
                        chan,
                        shell,
                        if cfg!(windows) {
                            vec!["-NoProfile".into(), "-Command".into(), cmd]
                        } else {
                            vec!["-c".into(), cmd]
                        },
                        true,
                    )
                    .await
                }
                Err(_) => false,
            },
            // SFTP, also used by modern scp, carries opaque bytes on the
            // channel. Unix runs OpenSSH's sftp-server; Windows handles v3 in
            // the guardian because its bundled server needs special stdio.
            // Always use a binary stream, never a pty.
            "subsystem" => match r.string().as_deref() {
                Ok("sftp") => {
                    #[cfg(windows)]
                    {
                        self.start_sftp(c, chan).await
                    }
                    #[cfg(unix)]
                    {
                        match sftp_server() {
                            Some(bin) => self.spawn(c, chan, bin, Vec::new(), false).await,
                            None => {
                                warn!("ssh: no sftp-server binary on this machine");
                                false
                            }
                        }
                    }
                }
                other => {
                    debug!(?other, "ssh: subsystem refused");
                    false
                }
            },
            _ => false,
        }
    }

    #[cfg(windows)]
    async fn start_sftp(self: &Arc<Self>, c: &mut Chan, chan: u32) -> bool {
        if c.io.is_some() {
            return false;
        }
        let (server, client) = tokio::io::duplex(256 * 1024);
        russh_sftp::server::run(server, crate::sftp_server::Fs::default()).await;
        let (mut read, write) = tokio::io::split(client);
        c.io = Some(ChanIo::Sftp(write));
        let session = Arc::clone(self);
        c.reader = Some(tokio::spawn(async move {
            let mut buf = vec![0; 32768];
            loop {
                match read.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => session.send(Packet::Data {
                        recipient: chan,
                        data: buf[..n].to_vec(),
                    }),
                }
            }
            session.finish(chan, 0).await;
        }));
        true
    }

    /// A `shell` on a pty attaches to an owned pane: `AIH_PANE` names one, else spawn one.
    async fn shell(
        self: &Arc<Self>,
        c: &mut Chan,
        chan: u32,
        term: &str,
        rows: u16,
        cols: u16,
        command: Option<&str>,
    ) -> bool {
        use crate::owned_pane::{self, OwnedPane};
        if c.pid.is_some() || c.io.is_some() {
            return false;
        }
        let var = |name: &str| {
            c.env
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.clone())
        };
        let named = var("AIH_PANE");
        let control = var("AIH_CONTROL").as_deref() == Some("1");
        let pane = match named {
            Some(tty) => match owned_pane::get(&tty) {
                Some(p) => {
                    // Resize before the snapshot: vt100 is a fixed grid.
                    let resized = if control {
                        p.take_control(c.id, rows, cols).await.map(|()| true)
                    } else {
                        p.resize_by(Some(c.id), rows, cols).await
                    };
                    match resized {
                        Ok(true) => {}
                        Ok(false) => debug!(%tty, "ssh: attached under a controller's size"),
                        Err(e) => debug!(%e, %tty, "ssh: resize on attach failed"),
                    }
                    info!(%tty, rows, cols, control, "ssh: attached to owned pane");
                    p
                }
                None => {
                    debug!(%tty, "ssh: AIH_PANE names no owned pane");
                    return false;
                }
            },
            None => {
                let env: Vec<(String, String)> = c
                    .env
                    .iter()
                    .filter(|(k, _)| k != "AIH_PANE" && k != "AIH_CONTROL")
                    .cloned()
                    .collect();
                #[cfg(unix)]
                let cmd = Some(
                    command
                        .map(str::to_owned)
                        .unwrap_or_else(|| format!("{} -l", login_shell())),
                );
                #[cfg(windows)]
                let cmd = command.map(str::to_owned);
                match OwnedPane::spawn_with(cmd.as_deref(), None, rows, cols, term, &env).await {
                    Ok(p) => {
                        if control {
                            if let Err(e) = p.take_control(c.id, rows, cols).await {
                                debug!(%e, "ssh: controlling initial pane size failed");
                            }
                        }
                        p
                    }
                    Err(e) => {
                        warn!(%e, "ssh: spawn owned pane failed");
                        return false;
                    }
                }
            }
        };
        self.attach_pane_reader(c, chan, pane, true);
        true
    }

    fn attach_pane_reader(
        self: &Arc<Self>,
        c: &mut Chan,
        chan: u32,
        pane: Arc<crate::owned_pane::OwnedPane>,
        redraw: bool,
    ) {
        let mut sizes = pane.size_notes();
        let (snap, mut rx) = pane.attach();
        // Every attachment draws the shared grid, including SSH controllers.
        if pane.controller().is_some() {
            let (rows, cols) = pane.size();
            self.send(size_request(chan, cols, rows));
        }
        c.io = Some(ChanIo::Pane(Arc::clone(&pane)));
        let sess = Arc::clone(self);
        c.reader = Some(tokio::spawn(async move {
            if redraw && !snap.is_empty() {
                sess.send_data(chan, &snap);
            }
            drop(snap);
            loop {
                tokio::select! {
                    got = rx.recv() => match got {
                        Ok(data) => sess.send(Packet::Data {
                            recipient: chan,
                            data,
                        }),
                        // Lagged: redraw from now rather than replay, as tmux does.
                        Err(broadcast::error::RecvError::Lagged(_)) => {
                            let (snap, fresh) = pane.attach();
                            rx = fresh;
                            sess.send_data(chan, &snap);
                        }
                        Err(broadcast::error::RecvError::Closed) => break,
                    },
                    note = sizes.recv() => match note {
                        Ok((_, rows, cols)) => {
                            sess.send(size_request(chan, cols, rows))
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => {}
                        Err(broadcast::error::RecvError::Closed) => break,
                    },
                }
            }
            let code = pane.exit_code().unwrap_or(255);
            sess.finish(chan, code as u32).await;
        }));
    }

    async fn spawn(
        self: &Arc<Self>,
        c: &mut Chan,
        chan: u32,
        program: String,
        args: Vec<String>,
        may_pty: bool,
    ) -> bool {
        if c.pid.is_some() || c.io.is_some() {
            return false;
        }
        let home = aih_platform::home().unwrap_or_else(|_| std::path::PathBuf::from("."));
        if let Some((term, rows, cols)) = c.pty.clone().filter(|_| may_pty) {
            #[cfg(windows)]
            {
                let _ = (term, rows, cols);
                return false;
            }
            #[cfg(unix)]
            {
                let (pty, pts) = match pty_process::open() {
                    Ok(p) => p,
                    Err(e) => {
                        warn!(%e, "ssh: openpty failed");
                        return false;
                    }
                };
                let _ = pty.resize(pty_process::Size::new(rows.max(1), cols.max(1)));
                let tag = crate::owned_pane::herd_tag();
                let status = (!tag.is_empty()).then(|| {
                    std::path::PathBuf::from(format!(
                        "{tag}.ssh-child-exit-{}",
                        aih_ohttp::hex(&aih_ohttp::rand_bytes::<8>())
                    ))
                });
                let mut cmd = if let Some(path) = &status {
                    let mut wrapped = vec![
                        "-c".to_string(),
                        "status=$1; shift; \"$@\"; code=$?; umask 077; printf '%s\\n' \"$code\" > \"$status\"; exit \"$code\"".to_string(),
                        "aih-ssh-child".to_string(),
                        path.to_string_lossy().into_owned(),
                        program.clone(),
                    ];
                    wrapped.extend(args.iter().cloned());
                    pty_process::Command::new("/bin/sh").args(&wrapped)
                } else {
                    pty_process::Command::new(&program).args(&args)
                }
                    .current_dir(&home)
                    .env("TERM", term)
                    .env_remove("NO_COLOR")
                    .env_remove("COLORTERM");
                for (k, v) in &c.env {
                    cmd = cmd.env(k, v);
                }
                let child = match cmd.spawn(pts) {
                    Ok(ch) => ch,
                    Err(e) => {
                        warn!(%e, "ssh: spawn on pty failed");
                        return false;
                    }
                };
                c.pid = child.id().map(|p| p as i32);
                use std::os::fd::AsFd as _;
                let held = pty
                    .as_fd()
                    .try_clone_to_owned()
                    .and_then(|fd| {
                        cloexec(&fd)?;
                        Ok(fd)
                    })
                    .ok();
                let (read, write) = pty.into_split();
                c.io = Some(ChanIo::Pty(write));
                if let Some(master) = held {
                    c.resources = Some(Resources::Pty {
                        master,
                        status: status.clone(),
                    });
                }
                c.reader = Some(self.start_pty_reader(chan, read, Some(child), status));
            }
        } else {
            #[cfg(unix)]
            if !self.spawn_pipes_unix(c, chan, &program, &args, &home).await {
                return false;
            }
            #[cfg(windows)]
            {
                let sess = Arc::clone(self);
                let mut cmd = tokio::process::Command::new(&program);
                cmd.creation_flags(0x08000000); // CREATE_NO_WINDOW: pipe-based exec needs no console.
                cmd.args(&args)
                    .current_dir(&home)
                    .stdin(std::process::Stdio::piped())
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped());
                for (k, v) in &c.env {
                    cmd.env(k, v);
                }
                let mut child = match cmd.spawn() {
                    Ok(ch) => ch,
                    Err(e) => {
                        warn!(%e, "ssh: spawn failed");
                        return false;
                    }
                };
                c.pid = child.id().map(|p| p as i32);
                c.io = child.stdin.take().map(ChanIo::Pipes);
                let mut stdout = child.stdout.take().unwrap();
                let mut stderr = child.stderr.take().unwrap();
                let s2 = Arc::clone(&sess);
                let err = tokio::spawn(async move {
                    let mut buf = vec![0u8; 16384];
                    while let Ok(n) = stderr.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        s2.send(Packet::ExtendedData {
                            recipient: chan,
                            code: 1,
                            data: buf[..n].to_vec(),
                        });
                    }
                });
                c.reader = Some(tokio::spawn(async move {
                    let mut buf = vec![0u8; 16384];
                    while let Ok(n) = stdout.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        sess.send(Packet::Data {
                            recipient: chan,
                            data: buf[..n].to_vec(),
                        });
                    }
                    let _ = err.await;
                    let code = child
                        .wait()
                        .await
                        .ok()
                        .and_then(|s| s.code())
                        .unwrap_or(255);
                    sess.finish(chan, code as u32).await;
                }));
            }
        }
        info!(%program, ?args, pty = c.pty.is_some(), "ssh: spawned");
        true
    }

    #[cfg(unix)]
    fn start_pty_reader(
        self: &Arc<Self>,
        chan: u32,
        mut read: pty_process::OwnedReadPty,
        child: Option<tokio::process::Child>,
        status: Option<std::path::PathBuf>,
    ) -> tokio::task::JoinHandle<()> {
        let sess = Arc::clone(self);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 16384];
            loop {
                match read.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => sess.send(Packet::Data {
                        recipient: chan,
                        data: buf[..n].to_vec(),
                    }),
                }
            }
            let code = if let Some(mut child) = child {
                child
                    .wait()
                    .await
                    .ok()
                    .and_then(|s| s.code())
                    .unwrap_or(255)
            } else if let Some(path) = &status {
                let mut code = None;
                for _ in 0..100 {
                    code = std::fs::read_to_string(path)
                        .ok()
                        .and_then(|s| s.trim().parse().ok());
                    if code.is_some() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                code.unwrap_or(255)
            } else {
                255
            };
            if let Some(path) = &status {
                let _ = std::fs::remove_file(path);
            }
            sess.finish(chan, code as u32).await;
        })
    }

    #[cfg(unix)]
    async fn spawn_pipes_unix(
        self: &Arc<Self>,
        c: &mut Chan,
        chan: u32,
        program: &str,
        args: &[String],
        home: &std::path::Path,
    ) -> bool {
        let tag = crate::owned_pane::herd_tag();
        let status = (!tag.is_empty()).then(|| {
            std::path::PathBuf::from(format!(
                "{tag}.ssh-child-exit-{}",
                aih_ohttp::hex(&aih_ohttp::rand_bytes::<8>())
            ))
        });
        let mut cmd = if let Some(path) = &status {
            let mut command = tokio::process::Command::new("/bin/sh");
            command.arg("-c").arg(
                "status=$1; shift; \"$@\"; code=$?; umask 077; printf '%s\\n' \"$code\" > \"$status\"; exit \"$code\"",
            ).arg("aih-ssh-child").arg(path).arg(program).args(args);
            command
        } else {
            let mut command = tokio::process::Command::new(program);
            command.args(args);
            command
        };
        cmd.current_dir(home)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        for (k, v) in &c.env {
            cmd.env(k, v);
        }
        let mut child = match cmd.spawn() {
            Ok(child) => child,
            Err(e) => {
                warn!(%e, "ssh: spawn failed");
                return false;
            }
        };
        c.pid = child.id().map(|p| p as i32);
        let io = (|| -> std::io::Result<_> {
            let input = child.stdin.take().unwrap().into_owned_fd()?;
            let output = child.stdout.take().unwrap().into_owned_fd()?;
            let error = child.stderr.take().unwrap().into_owned_fd()?;
            let held_input = input.try_clone()?;
            let held_output = output.try_clone()?;
            let held_error = error.try_clone()?;
            for fd in [&held_input, &held_output, &held_error] {
                cloexec(fd)?;
            }
            Ok((
                tokio::net::unix::pipe::Sender::from_owned_fd(input)?,
                tokio::net::unix::pipe::Receiver::from_owned_fd(output)?,
                tokio::net::unix::pipe::Receiver::from_owned_fd(error)?,
                held_input,
                held_output,
                held_error,
            ))
        })();
        let (input, output, error, held_input, held_output, held_error) = match io {
            Ok(io) => io,
            Err(e) => {
                warn!(%e, "ssh: pipe setup failed");
                let _ = child.kill().await;
                return false;
            }
        };
        c.io = Some(ChanIo::Pipes(input));
        c.resources = Some(Resources::Pipes {
            input: Some(held_input),
            output: held_output,
            error: held_error,
            status: status.clone(),
        });
        c.reader = Some(self.start_pipe_reader(chan, output, error, Some(child), status));
        true
    }

    #[cfg(unix)]
    fn start_pipe_reader(
        self: &Arc<Self>,
        chan: u32,
        mut output: tokio::net::unix::pipe::Receiver,
        mut error: tokio::net::unix::pipe::Receiver,
        child: Option<tokio::process::Child>,
        status: Option<std::path::PathBuf>,
    ) -> tokio::task::JoinHandle<()> {
        let sess = Arc::clone(self);
        tokio::spawn(async move {
            let mut stdout = [0u8; 16384];
            let mut stderr = [0u8; 16384];
            let mut out_open = true;
            let mut err_open = true;
            while out_open || err_open {
                tokio::select! {
                    got = output.read(&mut stdout), if out_open => match got {
                        Ok(0) | Err(_) => out_open = false,
                        Ok(n) => sess.send(Packet::Data { recipient: chan, data: stdout[..n].to_vec() }),
                    },
                    got = error.read(&mut stderr), if err_open => match got {
                        Ok(0) | Err(_) => err_open = false,
                        Ok(n) => sess.send(Packet::ExtendedData { recipient: chan, code: 1, data: stderr[..n].to_vec() }),
                    },
                }
            }
            let code = if let Some(mut child) = child {
                child
                    .wait()
                    .await
                    .ok()
                    .and_then(|s| s.code())
                    .unwrap_or(255)
            } else if let Some(path) = &status {
                let mut code = None;
                for _ in 0..100 {
                    code = std::fs::read_to_string(path)
                        .ok()
                        .and_then(|s| s.trim().parse().ok());
                    if code.is_some() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                code.unwrap_or(255)
            } else {
                255
            };
            if let Some(path) = &status {
                let _ = std::fs::remove_file(path);
            }
            sess.finish(chan, code as u32).await;
        })
    }

    /// The child is gone: its status, then the channel, and the client's
    /// echoed Close finds nothing to answer.
    async fn finish(self: &Arc<Self>, chan: u32, code: u32) {
        let mut st = self.inner.lock().await;
        if st.chans.remove(&chan).is_some() {
            self.send(exit_status(chan, code));
            self.send(Packet::Eof { recipient: chan });
            self.send(Packet::Close { recipient: chan });
        }
    }
}

fn login_shell() -> String {
    if cfg!(windows) {
        "powershell.exe".into()
    } else {
        std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".into())
    }
}

/// OpenSSH's sftp-server, wherever this OS keeps it, then `$PATH`.
#[cfg(unix)]
fn sftp_server() -> Option<String> {
    const KNOWN: [&str; 4] = [
        "/usr/libexec/sftp-server",
        "/usr/lib/openssh/sftp-server",
        "/usr/lib/ssh/sftp-server",
        "/usr/libexec/openssh/sftp-server",
    ];
    KNOWN
        .iter()
        .map(|p| p.to_string())
        .chain(
            std::env::var("PATH")
                .unwrap_or_default()
                .split(':')
                .map(|d| format!("{d}/sftp-server")),
        )
        .find(|p| std::path::Path::new(p).is_file())
}

/// One GET attached to the session's output, for the detach log line.
struct Attached {
    sess: Arc<Session>,
    stream: String,
    via: String,
    started: Instant,
    packets: u64,
    max_queue_ms: u128,
    max_egress_ms: u128,
    in_flight: Option<Instant>,
    last_slow_log: Option<Instant>,
}

impl Drop for Attached {
    fn drop(&mut self) {
        // Log even if the body is cancelled while suspended at yield.
        *self.sess.detached_at.lock().unwrap() = Some(Instant::now());
        info!(stream = %self.stream, via = %self.via,
            attached_ms = self.started.elapsed().as_millis() as u64,
            packets = self.packets,
            queued = self.sess.queued(),
            max_queue_ms = self.max_queue_ms as u64,
            max_egress_ms = self.max_egress_ms as u64,
            pending_egress_ms = self.in_flight.map(|t| t.elapsed().as_millis() as u64),
            "ssh: output stream detached");
        self.sess
            .live
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

#[derive(serde::Deserialize)]
struct SeqQuery {
    seq: Option<u64>,
    from: Option<u64>,
}

async fn post_stream(
    State(SshState { sessions, parking }): State<SshState>,
    Path(stream): Path<String>,
    axum::extract::Query(q): axum::extract::Query<SeqQuery>,
    body: Bytes,
) -> Response {
    if parking.load(std::sync::atomic::Ordering::Acquire) {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let started = Instant::now();
    let bytes = body.len();
    let packets = match decode_batch(&body) {
        Ok(p) => p,
        Err(e) => return (StatusCode::BAD_REQUEST, e).into_response(),
    };
    let (sess, fresh) = {
        let mut map = sessions.lock().unwrap();
        if parking.load(std::sync::atomic::Ordering::Acquire) {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
        match map.get(&stream) {
            Some(s) => (Arc::clone(s), false),
            // A resend for a session this herd no longer has must not open a new one.
            None if q.seq.is_some_and(|s| s > 0) => return StatusCode::NOT_FOUND.into_response(),
            None if map.len() >= SESSION_CAP => {
                return StatusCode::TOO_MANY_REQUESTS.into_response()
            }
            None => {
                let s = Session::new();
                map.insert(stream.clone(), Arc::clone(&s));
                (s, map.len() == 1)
            }
        }
    };
    if fresh {
        tokio::spawn(reap(Arc::clone(&sessions)));
    }
    let mut applied = sess.applied.lock().await;
    if parking.load(std::sync::atomic::Ordering::Acquire) {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let skip = match q.seq {
        Some(s) if s > *applied => {
            warn!(%stream, seq = s, applied = *applied, "ssh: input batch past a gap");
            return StatusCode::GONE.into_response();
        }
        Some(s) => (*applied - s) as usize,
        None => 0,
    };
    if skip > 0 {
        info!(%stream, skip, "ssh: resent input batch, skipping what was applied");
    }
    let packet_count = packets.len();
    async {
        for p in packets.into_iter().skip(skip) {
            sess.apply(p).await;
            *applied += 1;
        }
    }
    .instrument(tracing::info_span!("ssh_input", stream = %stream))
    .await;
    let applied = *applied;
    if started.elapsed() >= Duration::from_millis(250) {
        warn!(%stream, bytes, packets = packet_count,
            elapsed_ms = started.elapsed().as_millis() as u64,
            "ssh: slow input batch (includes session lock and channel write)");
    }
    if sess.inner.lock().await.gone {
        sessions.lock().unwrap().remove(&stream);
    }
    if sess.log.lock().unwrap().failed {
        return StatusCode::GONE.into_response();
    }
    match q.seq {
        Some(_) => (StatusCode::OK, applied.to_string()).into_response(),
        None => StatusCode::NO_CONTENT.into_response(),
    }
}

async fn get_stream(
    State(SshState { sessions, parking }): State<SshState>,
    via: Option<axum::Extension<crate::http_backend::ViaTag>>,
    Path(stream): Path<String>,
    axum::extract::Query(q): axum::extract::Query<SeqQuery>,
) -> Response {
    if parking.load(std::sync::atomic::Ordering::Acquire) {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let Some(sess) = sessions.lock().unwrap().get(&stream).cloned() else {
        warn!(%stream, "ssh: output stream not found");
        return StatusCode::NOT_FOUND.into_response();
    };
    let resume = q.from;
    if sess.log.lock().unwrap().failed {
        return StatusCode::GONE.into_response();
    }
    if resume.is_none() && sess.attached() {
        warn!(%stream, "ssh: output stream already attached");
        return StatusCode::CONFLICT.into_response();
    }
    sess.take_output();
    let (cursor, queued, mut generation, mine) = {
        let mut log = sess.log.lock().unwrap();
        let cursor = match resume {
            Some(from) if from < log.start || from > log.next() => {
                warn!(%stream, from, start = log.start, next = log.next(),
                    missing_packets = log.start.saturating_sub(from),
                    "ssh: resume outside what the output log holds");
                return StatusCode::GONE.into_response();
            }
            Some(from) => {
                log.resumable = true;
                log.ack(from);
                from
            }
            None => log.delivered,
        };
        // Serialize takeover with packet lookup/eviction. An old stream must
        // not trim past the new cursor after it has been validated.
        if resume.is_some() {
            sess.generation.send_modify(|g| *g += 1);
        }
        let mut generation = sess.generation.subscribe();
        let mine = *generation.borrow_and_update();
        (cursor, log.next() - cursor, generation, mine)
    };
    let detached_ms = sess
        .detached_at
        .lock()
        .unwrap()
        .take()
        .map(|t| t.elapsed().as_millis() as u64);
    sess.live.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    // As far as this side can see a packet: born when the pty printed it, done
    // when the transport took it. The phone's own clock is the part missing.
    let via = via.map(|axum::Extension(v)| v.0).unwrap_or("socket".into());
    let (all, tx) = (format!("ssh:{via}"), format!("ssh:tx:{via}"));
    info!(%stream, %via, queued, resume, detached_ms, "ssh: output stream attached");
    let mut at = Attached {
        sess,
        stream,
        via,
        started: Instant::now(),
        packets: 0,
        max_queue_ms: 0,
        max_egress_ms: 0,
        in_flight: None,
        last_slow_log: None,
    };
    let mut cursor = cursor;
    let out = async_stream::stream! {
        loop {
            if *generation.borrow() != mine {
                break;
            }
            let woken = at.sess.wake.notified();
            tokio::pin!(woken);
            woken.as_mut().enable();
            if at.sess.log.lock().unwrap().failed {
                yield Err(std::io::Error::other("SSH output backlog exceeded its limit"));
                break;
            }
            let (entry, delivered, start, end) = {
                let mut log = at.sess.log.lock().unwrap();
                if *generation.borrow() != mine {
                    break;
                }
                let entry = log.get(cursor);
                let (delivered, start, end) = (log.delivered, log.start, log.next());
                if entry.is_some() {
                    log.delivered(cursor);
                }
                (entry, delivered, start, end)
            };
            let Some((born, p)) = entry else {
                if cursor < start || cursor > end {
                    warn!(stream = %at.stream, cursor, start, end,
                        missing_packets = start.saturating_sub(cursor),
                        "ssh: active output cursor outside replay log; closing stream");
                    yield Err(std::io::Error::other("SSH output cursor outside replay log"));
                    break;
                }
                tokio::select! {
                    _ = woken => {}
                    _ = generation.changed() => {}
                }
                continue;
            };
            let fresh = cursor >= delivered;
            cursor += 1;
            let done = matches!(p, Packet::Disconnect);
            let queue_ms = born.elapsed().as_millis();
            at.max_queue_ms = at.max_queue_ms.max(queue_ms);
            at.packets += 1;
            let bytes = Bytes::from(encode(&p));
            let size = bytes.len();
            let queued = || at.sess.queued();
            // Log before yield too: a blocked/cancelled consumer may never
            // poll again. Bound warnings to one per five seconds per stream.
            let slow_queue = queue_ms >= 250;
            let log_slow = at.last_slow_log.is_none_or(|t| t.elapsed() >= Duration::from_secs(5));
            if slow_queue && log_slow && fresh {
                warn!(stream = %at.stream, via = %at.via, queue_ms = queue_ms as u64,
                    queued = queued(), bytes = size,
                    attached_ms = at.started.elapsed().as_millis() as u64,
                    "ssh: output waited in queue");
                at.last_slow_log = Some(Instant::now());
            }
            let t = Instant::now();
            at.in_flight = Some(t);
            yield Ok::<Bytes, std::io::Error>(bytes);
            at.in_flight = None;
            let egress_ms = t.elapsed().as_millis();
            at.max_egress_ms = at.max_egress_ms.max(egress_ms);
            if egress_ms >= 250 && at.last_slow_log.is_none_or(|t| t.elapsed() >= Duration::from_secs(5)) {
                warn!(stream = %at.stream, via = %at.via, egress_ms = egress_ms as u64,
                    queued = queued(), bytes = size,
                    "ssh: output consumer stalled (time until body polled again)");
                at.last_slow_log = Some(Instant::now());
            }
            // Two readings of one packet: the whole wait, and the egress half
            // of it. Their difference is how long it sat queued.
            for (s, us) in [(&all, born.elapsed()), (&tx, t.elapsed())] {
                let us = us.as_micros() as u64;
                crate::latency::record(s, us, crate::latency::classify(200, us));
            }
            if done {
                break;
            }
        }
    };
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, CONTENT_TYPE)
        .body(Body::from_stream(out))
        .unwrap()
}

/// Runs while there are sessions; a session nobody has read for `idle` is
/// torn down, child included.
async fn reap(sessions: Sessions) {
    let idle = idle();
    let long = resumable_idle();
    loop {
        tokio::time::sleep(idle.min(Duration::from_secs(10))).await;
        let stale: Vec<(String, Arc<Session>)> = {
            let mut map = sessions.lock().unwrap();
            let now = Instant::now();
            let stale: Vec<String> = map
                .iter()
                .filter(|(_, s)| {
                    let log = s.log.lock().unwrap();
                    if log.failed {
                        return true;
                    }
                    let idle = if log.resumable && log.bytes <= RESUMABLE_LOG_CAP {
                        long
                    } else {
                        idle
                    };
                    drop(log);
                    !s.attached() && now.duration_since(*s.seen.lock().unwrap()) > idle
                })
                .map(|(k, _)| k.clone())
                .collect();
            let out = stale
                .into_iter()
                .filter_map(|k| map.remove(&k).map(|s| (k, s)))
                .collect();
            out
        };
        for (k, s) in stale {
            info!(stream = %k, "ssh: reaping idle session");
            let mut st = s.inner.lock().await;
            let ns: Vec<u32> = st.chans.keys().copied().collect();
            for n in ns {
                drop_chan(&mut st, n).await;
            }
        }
        // The last removal still owns channels (and their readers/children).
        // Do not exit until those have been closed too.
        if sessions.lock().unwrap().is_empty() {
            return;
        }
    }
}

/// `POST`/`GET /api/ssh/{stream}`, with its own state, merged next to the
/// pairing router.
pub fn ssh_router() -> axum::Router {
    let st = SshState {
        sessions: Arc::new(Mutex::new(HashMap::new())),
        parking: Arc::new(std::sync::atomic::AtomicBool::new(false)),
    };
    *ACTIVE_STATE.lock().unwrap() = Some(st.clone());
    axum::Router::new()
        .route("/api/ssh/{stream}", get(get_stream).post(post_stream))
        .layer(axum::extract::DefaultBodyLimit::max(4 * 1024 * 1024))
        .with_state(st)
}

#[derive(Clone)]
struct SshState {
    sessions: Sessions,
    parking: Arc<std::sync::atomic::AtomicBool>,
}

static ACTIVE_STATE: std::sync::LazyLock<Mutex<Option<SshState>>> =
    std::sync::LazyLock::new(|| Mutex::new(None));

/// A versioned checkpoint of the SSH protocol state for channels whose
/// resources are already held by the pane keeper. Other channel kinds must
/// gain a resource guardian before they can be included in this transaction.
#[cfg(unix)]
#[derive(serde::Serialize, serde::Deserialize)]
struct SshCheckpoint {
    version: u32,
    herd: String,
    identity: Option<String>,
    sessions: Vec<SessionCheckpoint>,
}

#[cfg(unix)]
fn checkpoint_identity() -> Option<String> {
    use sha2::{Digest, Sha256};
    crate::tunnel::load().map(|cfg| {
        Sha256::digest(cfg.secret.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    })
}

#[cfg(unix)]
fn ssh_resource_meta(socket: &str, stream: &str, identity: Option<&str>) -> Vec<u8> {
    format!("ssh\n{socket}\n{stream}\n{}", identity.unwrap_or("")).into_bytes()
}

#[cfg(unix)]
#[derive(serde::Serialize, serde::Deserialize)]
struct SessionCheckpoint {
    stream: String,
    applied: u64,
    start: u64,
    delivered: u64,
    resumable: bool,
    packets: Vec<Vec<u8>>,
    channels: Vec<PaneCheckpoint>,
    ptys: Vec<PtyCheckpoint>,
    pipes: Vec<PipeCheckpoint>,
    tcp: Vec<TcpCheckpoint>,
}

#[cfg(unix)]
#[derive(serde::Serialize, serde::Deserialize)]
struct TcpCheckpoint {
    number: u32,
    id: u64,
    key: String,
    write_open: bool,
}

#[cfg(unix)]
#[derive(serde::Serialize, serde::Deserialize)]
struct PtyCheckpoint {
    number: u32,
    id: u64,
    key: String,
    status: std::path::PathBuf,
    pty: Option<(String, u16, u16)>,
    env: Vec<(String, String)>,
}

#[cfg(unix)]
#[derive(serde::Serialize, serde::Deserialize)]
struct PipeCheckpoint {
    number: u32,
    id: u64,
    status: std::path::PathBuf,
    input: Option<String>,
    output: String,
    error: String,
    pty: Option<(String, u16, u16)>,
    env: Vec<(String, String)>,
}

#[cfg(unix)]
#[derive(serde::Serialize, serde::Deserialize)]
struct PaneCheckpoint {
    number: u32,
    id: u64,
    tty: String,
    pty: Option<(String, u16, u16)>,
    env: Vec<(String, String)>,
}

#[cfg(unix)]
fn checkpoint_path(socket: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(format!("{socket}.ssh-checkpoint.json"))
}

#[cfg(unix)]
fn cloexec(fd: &std::os::fd::OwnedFd) -> std::io::Result<()> {
    use std::os::fd::AsRawFd as _;
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
    if flags < 0
        || unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0
    {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(unix)]
fn take_ssh_resource(key: &str) -> std::io::Result<std::os::fd::OwnedFd> {
    let keeper = crate::owned_pane::keeper_if_up()
        .ok_or_else(|| std::io::Error::other("SSH keeper unavailable"))?;
    let fd = keeper.take_claimed(key)?;
    cloexec(&fd)?;
    Ok(fd)
}

#[cfg(unix)]
struct SshResourceClaim {
    keeper: &'static aih_fdkeeper::Keeper,
    keys: Vec<String>,
    active: bool,
}

#[cfg(unix)]
impl Drop for SshResourceClaim {
    fn drop(&mut self) {
        if self.active {
            let _ = self.keeper.unclaim(&self.keys);
        }
    }
}

#[cfg(unix)]
fn ssh_checkpoint_inventory(
    snapshot: &SshCheckpoint,
    socket: &str,
) -> std::io::Result<Vec<(String, Vec<u8>)>> {
    let mut inventory = Vec::new();
    let mut streams = std::collections::HashSet::new();
    for saved in &snapshot.sessions {
        if !streams.insert(&saved.stream) {
            return Err(std::io::Error::other("duplicate SSH checkpoint stream"));
        }
        let mut count = 0u64;
        for packet in &saved.packets {
            if decode_batch(packet).map_err(std::io::Error::other)?.len() != 1 {
                return Err(std::io::Error::other("bad SSH checkpoint packet"));
            }
            count += 1;
        }
        if saved
            .start
            .checked_add(count)
            .is_none_or(|next| saved.delivered < saved.start || saved.delivered > next)
        {
            return Err(std::io::Error::other("bad SSH output cursor"));
        }
        for pane in &saved.channels {
            if crate::owned_pane::get(&pane.tty).is_none() {
                return Err(std::io::Error::other(format!(
                    "missing kept pane {}",
                    pane.tty
                )));
            }
        }
        let meta = ssh_resource_meta(socket, &saved.stream, snapshot.identity.as_deref());
        let status_prefix = format!("{socket}.ssh-child-exit-");
        for pty in &saved.ptys {
            if !pty.status.to_string_lossy().starts_with(&status_prefix) {
                return Err(std::io::Error::other("bad SSH child status path"));
            }
            inventory.push((pty.key.clone(), meta.clone()));
        }
        for pipe in &saved.pipes {
            if !pipe.status.to_string_lossy().starts_with(&status_prefix) {
                return Err(std::io::Error::other("bad SSH child status path"));
            }
            if let Some(key) = &pipe.input {
                inventory.push((key.clone(), meta.clone()));
            }
            inventory.push((pipe.output.clone(), meta.clone()));
            inventory.push((pipe.error.clone(), meta.clone()));
        }
        for tcp in &saved.tcp {
            inventory.push((tcp.key.clone(), meta.clone()));
        }
    }
    Ok(inventory)
}

#[cfg(unix)]
struct CheckpointWriter<W> {
    inner: W,
    left: usize,
}
#[cfg(unix)]
impl<W: std::io::Write> std::io::Write for CheckpointWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.len() > self.left {
            return Err(std::io::Error::other("SSH checkpoint too large"));
        }
        let n = self.inner.write(buf)?;
        self.left -= n;
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Freeze accepted SSH input at packet boundaries, retain live channel
/// descriptors, and persist the replay state for the successor herd.
#[cfg(unix)]
pub async fn park_for_restart(socket: &str) -> std::io::Result<usize> {
    use std::sync::atomic::Ordering;

    let Some(state) = ACTIVE_STATE.lock().unwrap().clone() else {
        return Ok(0);
    };
    if state.parking.swap(true, Ordering::AcqRel) {
        return Err(std::io::Error::other("SSH checkpoint already in progress"));
    }
    let identity = checkpoint_identity();
    let mut parked_keys = Vec::<String>::new();
    let mut paused_sessions = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let result = async {
        let sessions: Vec<_> = state
            .sessions
            .lock()
            .unwrap()
            .iter()
            .map(|(id, sess)| (id.clone(), Arc::clone(sess)))
            .collect();
        let keeper = if sessions.is_empty() {
            None
        } else {
            crate::owned_pane::keeper()
        };
        if !sessions.is_empty() && keeper.is_none() {
            return Err(std::io::Error::other("SSH keeper unavailable"));
        }
        let packet_bytes: usize = sessions
            .iter()
            .map(|(_, sess)| {
                let log = sess.log.lock().unwrap();
                log.bytes + log.pending_bytes
            })
            .sum();
        if packet_bytes > CHECKPOINT_CAP / 2 {
            return Err(std::io::Error::other("SSH checkpoint too large"));
        }
        // Fail before touching any reader if even one resource cannot survive.
        for (_, sess) in &sessions {
            let st = tokio::time::timeout_at(deadline, sess.inner.lock())
                .await
                .map_err(|_| std::io::Error::other("SSH channel busy during checkpoint"))?;
            if st.chans.values().any(|c| {
                !matches!(c.io.as_ref(), Some(ChanIo::Pane(_)))
                    && !matches!(
                        c.resources.as_ref(),
                        Some(Resources::Pty {
                            status: Some(_),
                            ..
                        })
                    )
                    && !matches!(
                        c.resources.as_ref(),
                        Some(Resources::Pipes {
                            status: Some(_),
                            ..
                        })
                    )
                    && !matches!(c.resources.as_ref(), Some(Resources::Tcp { .. }))
            }) {
                return Err(std::io::Error::other(
                    "live SSH channel has no restart resource",
                ));
            }
        }
        let mut saved = Vec::with_capacity(sessions.len());
        for (stream, sess) in sessions {
            let applied = tokio::time::timeout_at(deadline, sess.applied.lock())
                .await
                .map_err(|_| std::io::Error::other("SSH input busy during checkpoint"))?;
            let mut st = tokio::time::timeout_at(deadline, sess.inner.lock())
                .await
                .map_err(|_| std::io::Error::other("SSH channel busy during checkpoint"))?;
            let mut readers = Vec::new();
            let mut channels = Vec::new();
            let mut ptys = Vec::new();
            let mut pipes = Vec::new();
            let mut tcp = Vec::new();
            paused_sessions.push(sess.clone());
            for (&number, c) in st.chans.iter_mut() {
                if let Some(reader) = c.reader.take() {
                    reader.abort();
                    readers.push(reader);
                }
                if let Some(ChanIo::Pane(pane)) = &c.io {
                    channels.push(PaneCheckpoint {
                        number,
                        id: c.id,
                        tty: pane.tty_path().to_string(),
                        pty: c.pty.clone(),
                        env: c.env.clone(),
                    });
                } else if let Some(Resources::Pty {
                    master,
                    status: Some(status),
                }) = &c.resources
                {
                    use std::os::fd::AsFd as _;
                    let key = format!("ssh:{stream}:{number}:pty");
                    let meta = ssh_resource_meta(socket, &stream, identity.as_deref());
                    keeper.unwrap().keep_pinned(&key, master.as_fd(), &meta)?;
                    parked_keys.push(key.clone());
                    ptys.push(PtyCheckpoint {
                        number,
                        id: c.id,
                        key,
                        status: status.clone(),
                        pty: c.pty.clone(),
                        env: c.env.clone(),
                    });
                } else if let Some(Resources::Pipes {
                    input,
                    output,
                    error,
                    status: Some(status),
                }) = &c.resources
                {
                    use std::os::fd::AsFd as _;
                    let prefix = format!("ssh:{stream}:{number}");
                    let meta = ssh_resource_meta(socket, &stream, identity.as_deref());
                    let mut keep =
                        |kind: &str, fd: std::os::fd::BorrowedFd<'_>| -> std::io::Result<String> {
                            let key = format!("{prefix}:{kind}");
                            keeper.unwrap().keep_pinned(&key, fd, &meta)?;
                            parked_keys.push(key.clone());
                            Ok(key)
                        };
                    let input = input
                        .as_ref()
                        .map(|fd| keep("input", fd.as_fd()))
                        .transpose()?;
                    let output = keep("output", output.as_fd())?;
                    let error = keep("error", error.as_fd())?;
                    pipes.push(PipeCheckpoint {
                        number,
                        id: c.id,
                        status: status.clone(),
                        input,
                        output,
                        error,
                        pty: c.pty.clone(),
                        env: c.env.clone(),
                    });
                } else if let Some(Resources::Tcp {
                    socket: fd,
                    write_open,
                }) = &c.resources
                {
                    use std::os::fd::AsFd as _;
                    let key = format!("ssh:{stream}:{number}:tcp");
                    let meta = ssh_resource_meta(socket, &stream, identity.as_deref());
                    keeper.unwrap().keep_pinned(&key, fd.as_fd(), &meta)?;
                    parked_keys.push(key.clone());
                    tcp.push(TcpCheckpoint {
                        number,
                        id: c.id,
                        key,
                        write_open: *write_open,
                    });
                }
            }
            drop(st);
            for reader in readers {
                let _ = reader.await;
            }
            sess.take_output();
            sess.generation.send_modify(|g| *g += 1);
            let log = sess.log.lock().unwrap();
            saved.push(SessionCheckpoint {
                stream,
                applied: *applied,
                start: log.start,
                delivered: log.delivered,
                resumable: log.resumable,
                packets: log.entries.iter().map(|(_, p, _)| encode(p)).collect(),
                channels,
                ptys,
                pipes,
                tcp,
            });
        }
        let count = saved.len();
        let snapshot = SshCheckpoint {
            version: 3,
            herd: socket.to_string(),
            identity,
            sessions: saved,
        };
        let inventory = ssh_checkpoint_inventory(&snapshot, socket)?;
        if inventory
            .iter()
            .map(|(key, meta)| key.len() + meta.len() + 2)
            .sum::<usize>()
            > 1 << 20
        {
            return Err(std::io::Error::other("SSH resource inventory too large"));
        }
        let path = checkpoint_path(socket);
        let tmp = path.with_extension(format!("ssh-tmp-{}", std::process::id()));
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        {
            let mut out = CheckpointWriter {
                inner: std::io::BufWriter::new(&mut file),
                left: CHECKPOINT_CAP,
            };
            serde_json::to_writer(&mut out, &snapshot).map_err(std::io::Error::other)?;
            out.flush()?;
        }
        file.sync_all()?;
        std::fs::rename(&tmp, &path)?;
        if let Some(parent) = path.parent() {
            std::fs::File::open(parent)?.sync_all()?;
        }
        Ok(count)
    }
    .await;
    if result.is_err() {
        if let Some(keeper) = crate::owned_pane::keeper_if_up() {
            for key in &parked_keys {
                let _ = keeper.release(key);
            }
        }
        let _ = std::fs::remove_file(
            checkpoint_path(socket).with_extension(format!("ssh-tmp-{}", std::process::id())),
        );
        for sess in paused_sessions {
            let mut st = sess.inner.lock().await;
            for (&number, c) in st.chans.iter_mut() {
                if c.reader.is_none() {
                    if let Some(ChanIo::Pane(pane)) = &c.io {
                        let pane = Arc::clone(pane);
                        sess.attach_pane_reader(c, number, pane, true);
                    } else if let Some(Resources::Pty { master, status }) = &c.resources {
                        use std::os::fd::AsRawFd as _;
                        let reopened = (|| -> std::io::Result<_> {
                            let fd = master.try_clone()?;
                            cloexec(&fd)?;
                            let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
                            if flags < 0
                                || unsafe {
                                    libc::fcntl(
                                        fd.as_raw_fd(),
                                        libc::F_SETFL,
                                        flags | libc::O_NONBLOCK,
                                    )
                                } < 0
                            {
                                return Err(std::io::Error::last_os_error());
                            }
                            let pty = unsafe { pty_process::Pty::from_fd(fd) }
                                .map_err(std::io::Error::other)?;
                            Ok(pty.into_split().0)
                        })();
                        if let Ok(read) = reopened {
                            c.reader =
                                Some(sess.start_pty_reader(number, read, None, status.clone()));
                        }
                    } else if let Some(Resources::Pipes {
                        output,
                        error,
                        status,
                        ..
                    }) = &c.resources
                    {
                        let reopened = (|| -> std::io::Result<_> {
                            Ok((
                                tokio::net::unix::pipe::Receiver::from_owned_fd(
                                    output.try_clone()?,
                                )?,
                                tokio::net::unix::pipe::Receiver::from_owned_fd(
                                    error.try_clone()?,
                                )?,
                            ))
                        })();
                        if let Ok((output, error)) = reopened {
                            c.reader = Some(sess.start_pipe_reader(
                                number,
                                output,
                                error,
                                None,
                                status.clone(),
                            ));
                        }
                    } else if let Some(Resources::Tcp { socket, .. }) = &c.resources {
                        let reopened = (|| -> std::io::Result<_> {
                            let fd = socket.try_clone()?;
                            cloexec(&fd)?;
                            let std = std::net::TcpStream::from(fd);
                            std.set_nonblocking(true)?;
                            let stream = tokio::net::TcpStream::from_std(std)?;
                            Ok(stream.into_split().0)
                        })();
                        if let Ok(read) = reopened {
                            c.reader = Some(sess.start_tcp_reader(number, read));
                        }
                    }
                }
            }
        }
        state.parking.store(false, Ordering::Release);
    }
    result
}

/// Why restoring a restart checkpoint failed.
#[cfg(unix)]
enum RestoreError {
    /// Another live herd is restoring this checkpoint right now; it will
    /// consume or remove the file, and a later start sees the result.
    Concurrent,
    /// A call to a live keeper failed in transit. The checkpoint and the
    /// keeper's entries are left for the next start to retry.
    Transient(std::io::Error),
    /// The checkpoint cannot be restored and the sessions it describes are
    /// lost, along with the keeper entries it names.
    Unusable(std::io::Error, Vec<String>),
}

#[cfg(unix)]
impl From<std::io::Error> for RestoreError {
    fn from(e: std::io::Error) -> Self {
        use std::io::ErrorKind::*;
        match e.kind() {
            TimedOut | WouldBlock | BrokenPipe | ConnectionReset | ConnectionAborted
            | UnexpectedEof | NotConnected => RestoreError::Transient(e),
            _ => RestoreError::Unusable(e, Vec::new()),
        }
    }
}

/// Open and parse this herd's checkpoint, refusing a file someone else could
/// have written. The open file is returned for the caller to lock.
#[cfg(unix)]
fn read_checkpoint(path: &std::path::Path) -> std::io::Result<(std::fs::File, SshCheckpoint)> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    use std::os::unix::fs::MetadataExt as _;
    let open = file.metadata()?;
    if !open.is_file() || open.uid() != unsafe { libc::geteuid() } || open.mode() & 0o077 != 0 {
        return Err(std::io::Error::other("unsafe SSH checkpoint file"));
    }
    let current = std::fs::metadata(path)?;
    if (open.dev(), open.ino()) != (current.dev(), current.ino()) {
        return Err(std::io::Error::other("SSH checkpoint was replaced"));
    }
    let len = open.len();
    if len > 64 << 20 {
        return Err(std::io::Error::other("SSH checkpoint too large"));
    }
    use std::io::Read as _;
    let reader = std::io::BufReader::new((&mut file).take(CHECKPOINT_CAP as u64));
    let snapshot: SshCheckpoint = serde_json::from_reader(reader).map_err(std::io::Error::other)?;
    if snapshot.version != 3 {
        return Err(std::io::Error::other("SSH checkpoint version mismatch"));
    }
    Ok((file, snapshot))
}

#[cfg(unix)]
fn checkpoint_is_ours(snapshot: &SshCheckpoint, socket: &str) -> bool {
    snapshot.herd == socket && snapshot.identity == checkpoint_identity()
}

/// Every keeper key the checkpoint parked.
#[cfg(unix)]
fn parked_keys(snapshot: &SshCheckpoint) -> Vec<String> {
    snapshot
        .sessions
        .iter()
        .flat_map(|s| {
            s.ptys
                .iter()
                .map(|p| p.key.clone())
                .chain(s.pipes.iter().flat_map(|p| {
                    p.input
                        .iter()
                        .chain([&p.output, &p.error])
                        .cloned()
                        .collect::<Vec<_>>()
                }))
                .chain(s.tcp.iter().map(|t| t.key.clone()))
        })
        .collect()
}

/// Restore what the previous herd parked before exiting. An unusable
/// checkpoint is dropped with a warning and the herd boots without its
/// sessions; only a live keeper failing mid-call is an error, for a retry.
#[cfg(unix)]
pub async fn restore_after_restart(socket: &str) -> std::io::Result<usize> {
    let path = checkpoint_path(socket);
    match restore_from_checkpoint(&path, socket).await {
        Ok(restored) => Ok(restored),
        Err(RestoreError::Concurrent) => {
            warn!("ssh: another herd is restoring the checkpoint; skipping");
            Ok(0)
        }
        Err(RestoreError::Transient(e)) => Err(e),
        Err(RestoreError::Unusable(e, parked)) => {
            warn!(%e, "ssh: dropping unusable restart checkpoint; sessions are lost");
            if let Some(keeper) = crate::owned_pane::keeper_if_up() {
                for key in parked {
                    let _ = keeper.release(&key);
                }
            }
            let _ = std::fs::remove_file(&path);
            Ok(0)
        }
    }
}

#[cfg(unix)]
async fn restore_from_checkpoint(
    path: &std::path::Path,
    socket: &str,
) -> Result<usize, RestoreError> {
    let (file, snapshot) = match read_checkpoint(path) {
        Ok(read) => read,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(RestoreError::Unusable(e, Vec::new())),
    };
    use std::os::fd::AsRawFd as _;
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } < 0 {
        let e = std::io::Error::last_os_error();
        return Err(if e.raw_os_error() == Some(libc::EWOULDBLOCK) {
            RestoreError::Concurrent
        } else {
            RestoreError::Unusable(e, Vec::new())
        });
    }
    let parked = parked_keys(&snapshot);
    restore_sessions(snapshot, socket)
        .await
        .map_err(|e| match RestoreError::from(e) {
            RestoreError::Unusable(e, _) => RestoreError::Unusable(e, parked),
            other => other,
        })
}

#[cfg(unix)]
async fn restore_sessions(snapshot: SshCheckpoint, socket: &str) -> std::io::Result<usize> {
    if !checkpoint_is_ours(&snapshot, socket) {
        return Err(std::io::Error::other(
            "SSH checkpoint herd or identity mismatch",
        ));
    }
    let Some(state) = ACTIVE_STATE.lock().unwrap().clone() else {
        return Err(std::io::Error::other("SSH router not initialized"));
    };
    if snapshot.sessions.len() > SESSION_CAP
        || snapshot.sessions.iter().any(|s| {
            s.channels.len() + s.pipes.len() + s.ptys.len() + s.tcp.len() > CHANNEL_CAP
                || s.packets.len() > OUTPUT_PACKET_CAP
        })
    {
        return Err(std::io::Error::other(
            "SSH checkpoint exceeds session limits",
        ));
    }
    let inventory = ssh_checkpoint_inventory(&snapshot, socket)?;
    let mut claim = if inventory.is_empty() {
        None
    } else {
        let keeper = crate::owned_pane::keeper_if_up()
            .ok_or_else(|| std::io::Error::other("SSH keeper unavailable"))?;
        keeper.claim(&inventory)?;
        Some(SshResourceClaim {
            keeper,
            keys: inventory.iter().map(|(key, _)| key.clone()).collect(),
            active: true,
        })
    };
    let mut release_keys = Vec::new();
    let mut staged = Vec::<(String, Arc<Session>)>::new();
    let build_result: std::io::Result<()> = async {
        for saved in snapshot.sessions {
            let mut decoded = Vec::with_capacity(saved.packets.len());
            for bytes in saved.packets {
                let mut batch = decode_batch(&bytes).map_err(std::io::Error::other)?;
                if batch.len() != 1 {
                    return Err(std::io::Error::other("bad SSH checkpoint packet"));
                }
                decoded.push(batch.remove(0));
            }
            if saved
                .start
                .checked_add(decoded.len() as u64)
                .is_none_or(|next| saved.delivered < saved.start || saved.delivered > next)
            {
                return Err(std::io::Error::other("bad SSH output cursor"));
            }
            let mut panes = Vec::new();
            for c in saved.channels {
                let pane = crate::owned_pane::get(&c.tty)
                    .ok_or_else(|| std::io::Error::other(format!("missing kept pane {}", c.tty)))?;
                panes.push((c, pane));
            }
            let mut ptys = Vec::new();
            for c in saved.ptys {
                let prefix = format!("{socket}.ssh-child-exit-");
                if !c.status.to_string_lossy().starts_with(&prefix) {
                    return Err(std::io::Error::other("bad SSH child status path"));
                }
                let fd = take_ssh_resource(&c.key)?;
                release_keys.push(c.key.clone());
                ptys.push((c, fd));
            }
            let mut pipes = Vec::new();
            for c in saved.pipes {
                let status_prefix = format!("{socket}.ssh-child-exit-");
                if !c.status.to_string_lossy().starts_with(&status_prefix) {
                    return Err(std::io::Error::other("bad SSH child status path"));
                }
                let mut take = |key: &str| -> std::io::Result<std::os::fd::OwnedFd> {
                    let fd = take_ssh_resource(key)?;
                    release_keys.push(key.to_string());
                    Ok(fd)
                };
                let input = c.input.as_deref().map(&mut take).transpose()?;
                let output = take(&c.output)?;
                let error = take(&c.error)?;
                pipes.push((c, input, output, error));
            }
            let mut tcp = Vec::new();
            for c in saved.tcp {
                let fd = take_ssh_resource(&c.key)?;
                release_keys.push(c.key.clone());
                tcp.push((c, fd));
            }
            let sess = Session::new();
            staged.push((saved.stream.clone(), Arc::clone(&sess)));
            *sess.applied.lock().await = saved.applied;
            {
                let mut log = sess.log.lock().unwrap();
                log.taken = true;
                log.resumable = saved.resumable;
                log.start = saved.start;
                log.delivered = saved.delivered;
                for p in decoded {
                    log.push(Instant::now(), p)?;
                }
            }
            {
                let mut st = sess.inner.lock().await;
                for (saved, pane) in panes {
                    NEXT_CHAN_ID.fetch_max(saved.id + 1, std::sync::atomic::Ordering::Relaxed);
                    let mut c = Chan {
                        id: saved.id,
                        pty: saved.pty,
                        env: saved.env,
                        ..Default::default()
                    };
                    c.restore_control(&pane)
                        .await
                        .map_err(std::io::Error::other)?;
                    sess.attach_pane_reader(&mut c, saved.number, pane, false);
                    st.chans.insert(saved.number, c);
                }
                for (saved, fd) in ptys {
                    use std::os::fd::AsRawFd as _;
                    NEXT_CHAN_ID.fetch_max(saved.id + 1, std::sync::atomic::Ordering::Relaxed);
                    let held = fd.try_clone()?;
                    cloexec(&held)?;
                    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
                    if flags < 0
                        || unsafe {
                            libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK)
                        } < 0
                    {
                        return Err(std::io::Error::last_os_error());
                    }
                    let pty =
                        unsafe { pty_process::Pty::from_fd(fd) }.map_err(std::io::Error::other)?;
                    let (read, write) = pty.into_split();
                    let mut c = Chan {
                        id: saved.id,
                        pty: saved.pty,
                        env: saved.env,
                        io: Some(ChanIo::Pty(write)),
                        resources: Some(Resources::Pty {
                            master: held,
                            status: Some(saved.status.clone()),
                        }),
                        ..Default::default()
                    };
                    c.reader =
                        Some(sess.start_pty_reader(saved.number, read, None, Some(saved.status)));
                    st.chans.insert(saved.number, c);
                }
                for (saved, input, output, error) in pipes {
                    NEXT_CHAN_ID.fetch_max(saved.id + 1, std::sync::atomic::Ordering::Relaxed);
                    let held_input = input
                        .as_ref()
                        .map(std::os::fd::OwnedFd::try_clone)
                        .transpose()?;
                    let held_output = output.try_clone()?;
                    let held_error = error.try_clone()?;
                    if let Some(fd) = &held_input {
                        cloexec(fd)?;
                    }
                    cloexec(&held_output)?;
                    cloexec(&held_error)?;
                    let mut c = Chan {
                        id: saved.id,
                        pty: saved.pty,
                        env: saved.env,
                        resources: Some(Resources::Pipes {
                            input: held_input,
                            output: held_output,
                            error: held_error,
                            status: Some(saved.status.clone()),
                        }),
                        ..Default::default()
                    };
                    if let Some(input) = input {
                        c.io = Some(ChanIo::Pipes(
                            tokio::net::unix::pipe::Sender::from_owned_fd(input)?,
                        ));
                    }
                    let output = tokio::net::unix::pipe::Receiver::from_owned_fd(output)?;
                    let error = tokio::net::unix::pipe::Receiver::from_owned_fd(error)?;
                    c.reader = Some(sess.start_pipe_reader(
                        saved.number,
                        output,
                        error,
                        None,
                        Some(saved.status),
                    ));
                    st.chans.insert(saved.number, c);
                }
                for (saved, fd) in tcp {
                    NEXT_CHAN_ID.fetch_max(saved.id + 1, std::sync::atomic::Ordering::Relaxed);
                    let held = fd.try_clone()?;
                    cloexec(&held)?;
                    let std = std::net::TcpStream::from(fd);
                    std.set_nonblocking(true)?;
                    let stream = tokio::net::TcpStream::from_std(std)?;
                    let (read, write) = stream.into_split();
                    let mut c = Chan {
                        id: saved.id,
                        resources: Some(Resources::Tcp {
                            socket: held,
                            write_open: saved.write_open,
                        }),
                        ..Default::default()
                    };
                    if saved.write_open {
                        c.io = Some(ChanIo::Tcp(write));
                    }
                    c.reader = Some(sess.start_tcp_reader(saved.number, read));
                    st.chans.insert(saved.number, c);
                }
            }
            // Readers can queue output, but routes do not see this session until
            // every channel in the checkpoint has been reconstructed.
        }
        Ok(())
    }
    .await;
    if let Err(e) = build_result {
        for (_, sess) in &staged {
            let mut inner = sess.inner.lock().await;
            for chan in inner.chans.values_mut() {
                if let Some(ChanIo::Pane(pane)) = &chan.io {
                    pane.release_control(chan.id).await;
                }
                if let Some(reader) = chan.reader.take() {
                    reader.abort();
                }
            }
        }
        return Err(e);
    }
    let restored = staged.len();
    // The claimed resources remain in the keeper until all sessions are
    // ready; release happens only after publication.
    for (stream, sess) in staged {
        state.sessions.lock().unwrap().insert(stream, sess);
    }
    if let Some(keeper) = crate::owned_pane::keeper_if_up() {
        for key in release_keys {
            let _ = keeper.release(&key);
        }
    }
    if let Some(claim) = claim.as_mut() {
        claim.active = false;
    }
    let _ = std::fs::remove_file(checkpoint_path(socket));
    if restored > 0 {
        tokio::spawn(reap(Arc::clone(&state.sessions)));
    }
    Ok(restored)
}

#[cfg(test)]
mod exec_tests {
    use super::*;

    /// The stream stamps every packet on the way out; a test wants the packet.
    async fn next(rx: &mut mpsc::UnboundedReceiver<(Instant, Packet)>) -> Option<Packet> {
        rx.recv().await.map(|(_, p)| p)
    }

    async fn drain(rx: &mut mpsc::UnboundedReceiver<(Instant, Packet)>) -> Vec<Packet> {
        let mut out = Vec::new();
        while let Some(p) = tokio::time::timeout(Duration::from_secs(5), next(rx))
            .await
            .unwrap_or_else(|_| panic!("session did not close within 5s; got {out:?}"))
        {
            let done = matches!(p, Packet::Close { .. });
            out.push(p);
            if done {
                break;
            }
        }
        out
    }

    #[tokio::test]
    async fn exec_without_a_pty_reports_the_exit_status_then_closes() {
        let s = Session::new();
        let mut rx = s.rx.lock().unwrap().take().unwrap();
        s.apply(open_session(5)).await;
        s.apply(exec_request(5, b"exit 3")).await;
        let got = drain(&mut rx).await;
        assert_eq!(
            got,
            vec![
                Packet::OpenConfirm {
                    recipient: 5,
                    sender: 5,
                    window: WINDOW,
                    max_packet: MAX_PACKET
                },
                Packet::Success { recipient: 5 },
                exit_status(5, 3),
                Packet::Eof { recipient: 5 },
                Packet::Close { recipient: 5 },
            ]
        );
    }

    #[tokio::test]
    async fn stdout_and_stderr_arrive_on_their_own_streams() {
        let s = Session::new();
        let mut rx = s.rx.lock().unwrap().take().unwrap();
        s.apply(open_session(1)).await;
        #[cfg(unix)]
        let command = b"printf hi; printf err >&2".as_slice();
        #[cfg(windows)]
        let command = b"[Console]::Out.Write('hi'); [Console]::Error.Write('err')".as_slice();
        s.apply(exec_request(1, command)).await;
        let got = drain(&mut rx).await;
        assert!(got.contains(&Packet::Data {
            recipient: 1,
            data: b"hi".to_vec()
        }));
        assert!(got.contains(&Packet::ExtendedData {
            recipient: 1,
            code: 1,
            data: b"err".to_vec()
        }));
        assert_eq!(got.last(), Some(&Packet::Close { recipient: 1 }));
    }

    #[tokio::test]
    async fn the_sftp_subsystem_answers_an_init_with_a_version() {
        let s = Session::new();
        let mut rx = s.rx.lock().unwrap().take().unwrap();
        s.apply(open_session(4)).await;
        s.apply(subsystem_request(4, "sftp")).await;
        // SSH_FXP_INIT, version 3: u32 length 5, byte 1, u32 3.
        s.apply(Packet::Data {
            recipient: 4,
            data: vec![0, 0, 0, 5, 1, 0, 0, 0, 3],
        })
        .await;
        let mut got = Vec::new();
        while let Some(p) = tokio::time::timeout(Duration::from_secs(5), next(&mut rx))
            .await
            .expect("sftp-server answers within 5s")
        {
            let is_data = matches!(p, Packet::Data { .. });
            got.push(p);
            if is_data {
                break;
            }
        }
        assert_eq!(got[1], Packet::Success { recipient: 4 }, "{got:?}");
        let Packet::Data { data, .. } = &got[2] else {
            panic!("{got:?}")
        };
        // SSH_FXP_VERSION is type 2.
        assert_eq!(data[4], 2, "{data:?}");
        s.apply(Packet::Eof { recipient: 4 }).await;
        s.apply(Packet::Close { recipient: 4 }).await;
    }

    #[tokio::test]
    async fn an_unknown_subsystem_is_refused() {
        let s = Session::new();
        let mut rx = s.rx.lock().unwrap().take().unwrap();
        s.apply(open_session(1)).await;
        s.apply(subsystem_request(1, "netconf")).await;
        next(&mut rx).await;
        assert_eq!(next(&mut rx).await, Some(Packet::Failure { recipient: 1 }));
    }

    #[tokio::test]
    async fn direct_tcpip_forwards_bytes_both_ways_and_closes_with_the_peer() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port() as u32;
        tokio::spawn(async move {
            let (mut c, _) = l.accept().await.unwrap();
            let mut b = [0u8; 5];
            c.read_exact(&mut b).await.unwrap();
            c.write_all(&b).await.unwrap();
        });
        let s = Session::new();
        let mut rx = s.rx.lock().unwrap().take().unwrap();
        s.apply(direct_tcpip(7, "127.0.0.1", port, "::1", 1)).await;
        let got = tokio::time::timeout(Duration::from_secs(5), next(&mut rx))
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(got, Packet::OpenConfirm { recipient: 7, .. }),
            "{got:?}"
        );
        s.apply(Packet::Data {
            recipient: 7,
            data: b"hello".to_vec(),
        })
        .await;
        let got = drain(&mut rx).await;
        assert_eq!(
            got,
            vec![
                Packet::Data {
                    recipient: 7,
                    data: b"hello".to_vec()
                },
                Packet::Eof { recipient: 7 },
                Packet::Close { recipient: 7 },
            ]
        );
        // The client's echoed Close finds the channel already gone: no reply,
        // so a Disconnect is the next thing on the wire.
        s.apply(Packet::Close { recipient: 7 }).await;
        s.apply(Packet::Disconnect).await;
        assert_eq!(next(&mut rx).await, Some(Packet::Disconnect));
    }

    #[tokio::test]
    async fn a_closed_port_is_an_open_failure_with_a_reason() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port() as u32;
        drop(l);
        let s = Session::new();
        let mut rx = s.rx.lock().unwrap().take().unwrap();
        s.apply(direct_tcpip(2, "127.0.0.1", port, "::1", 1)).await;
        let got = tokio::time::timeout(Duration::from_secs(5), next(&mut rx))
            .await
            .unwrap()
            .unwrap();
        let Packet::OpenFailure {
            recipient: 2,
            reason: CONNECT_FAILED,
            desc,
        } = got
        else {
            panic!("{got:?}")
        };
        assert!(desc.to_lowercase().contains("refused"), "{desc}");
        assert!(!desc.contains("Screen Sharing"), "{desc}");
        s.apply(direct_tcpip(3, "127.0.0.1", 5900, "::1", 1)).await;
        if let Some(Packet::OpenFailure { desc, .. }) = next(&mut rx).await {
            assert!(desc.contains("Screen Sharing is off"), "{desc}");
        }
    }

    #[tokio::test]
    async fn a_pty_shell_gets_term_and_input() {
        let s = Session::new();
        let mut rx = s.rx.lock().unwrap().take().unwrap();
        s.apply(open_session(2)).await;
        s.apply(pty_request(2, "vt220", 80, 24)).await;
        #[cfg(unix)]
        let command = b"echo T=$TERM; read x; echo got=$x".as_slice();
        #[cfg(windows)]
        let command =
            b"Write-Output \"T=$env:TERM\"; $x=[Console]::ReadLine(); Write-Output \"got=$x\""
                .as_slice();
        s.apply(exec_request(2, command)).await;
        s.apply(Packet::Data {
            recipient: 2,
            #[cfg(unix)]
            data: b"abc\n".to_vec(),
            #[cfg(windows)]
            data: b"abc\r".to_vec(),
        })
        .await;
        let got = drain(&mut rx).await;
        let text: Vec<u8> = got
            .iter()
            .filter_map(|p| match p {
                Packet::Data { data, .. } => Some(data.clone()),
                _ => None,
            })
            .flatten()
            .collect();
        let text = String::from_utf8_lossy(&text);
        assert!(text.contains("T=vt220"), "{text}");
        assert!(text.contains("got=abc"), "{text}");
    }

    fn shell_request(chan: u32) -> Packet {
        Packet::Request {
            recipient: chan,
            kind: "shell".into(),
            want_reply: true,
            rest: Vec::new(),
        }
    }

    async fn data_until(
        rx: &mut mpsc::UnboundedReceiver<(Instant, Packet)>,
        needle: &str,
    ) -> String {
        let mut text = Vec::new();
        loop {
            let p = tokio::time::timeout(Duration::from_secs(10), next(rx))
                .await
                .unwrap_or_else(|_| {
                    panic!(
                        "no '{needle}' within 10s; got {:?}",
                        String::from_utf8_lossy(&text)
                    )
                })
                .expect("session closed");
            if let Packet::Data { data, .. } = p {
                text.extend(data);
                if String::from_utf8_lossy(&text).contains(needle) {
                    return String::from_utf8_lossy(&text).into_owned();
                }
            }
        }
    }

    /// Shell → owned pane; Disconnect leaves it; AIH_PANE reattaches, redraws, exits.
    #[tokio::test]
    async fn a_shell_outlives_its_session_and_is_reattached_by_name() {
        let s = Session::new();
        let mut rx = s.rx.lock().unwrap().take().unwrap();
        s.apply(open_session(2)).await;
        s.apply(pty_request(2, "xterm", 80, 24)).await;
        s.apply(shell_request(2)).await;
        s.apply(Packet::Data {
            recipient: 2,
            #[cfg(unix)]
            data: b"printf 'NATIVE_%s\\n' MARK\r".to_vec(),
            #[cfg(windows)]
            data: b"Write-Output ('NATIVE_' + 'MARK')\r".to_vec(),
        })
        .await;
        data_until(&mut rx, "NATIVE_MARK").await;
        // By content: the other tests spawn panes of their own in parallel.
        let pane = crate::owned_pane::ttys()
            .into_iter()
            .filter_map(|t| crate::owned_pane::get(&t))
            .find(|p| p.screen_now().contains("NATIVE_MARK"))
            .expect("the shell registered an owned pane");
        let tty = pane.tty_path().to_string();
        assert_eq!(pane.size(), (24, 80));

        s.apply(Packet::Disconnect).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            crate::owned_pane::get(&tty).is_some(),
            "the pane survived the session"
        );
        assert_eq!(pane.exit_code(), None, "the shell has not exited");
        #[cfg(unix)]
        assert_eq!(
            unsafe { libc::kill(pane.pid(), 0) },
            0,
            "the shell is alive"
        );

        let s2 = Session::new();
        let mut rx2 = s2.rx.lock().unwrap().take().unwrap();
        s2.apply(open_session(9)).await;
        s2.apply(pty_request(9, "xterm", 100, 30)).await;
        s2.apply(env_request(9, "AIH_PANE", &tty)).await;
        s2.apply(shell_request(9)).await;
        let redraw = data_until(&mut rx2, "NATIVE_MARK").await;
        assert!(
            redraw.contains("\x1b[2J") || redraw.contains("\x1b[H"),
            "a redraw, not an echo: {redraw:?}"
        );
        assert_eq!(pane.size(), (30, 100), "the attacher's size won");

        s2.apply(Packet::Data {
            recipient: 9,
            data: b"exit 5\r".to_vec(),
        })
        .await;
        let got = drain(&mut rx2).await;
        assert!(got.contains(&exit_status(9, 5)), "{got:?}");
        assert!(matches!(got.last(), Some(Packet::Close { recipient: 9 })));
        for _ in 0..100 {
            if crate::owned_pane::get(&tty).is_none() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            crate::owned_pane::get(&tty).is_none(),
            "the pane reaped with its shell"
        );
    }

    /// Until a `Data` arrives: the requests before it, in order.
    async fn requests_before_data(
        rx: &mut mpsc::UnboundedReceiver<(Instant, Packet)>,
    ) -> Vec<Packet> {
        let mut out = Vec::new();
        loop {
            let p = tokio::time::timeout(Duration::from_secs(10), next(rx))
                .await
                .expect("timeout")
                .expect("closed");
            match p {
                Packet::Data { .. } => return out,
                Packet::Request { .. } => out.push(p),
                _ => {}
            }
        }
    }

    /// `AIH_CONTROL=1` pins the size: a viewer's window-change is ignored and it
    /// is told the pinned size on attach, on every controller resize, and `0,0`
    /// when the controller goes — after which last-wins is back.
    #[tokio::test]
    async fn an_ssh_controller_owns_the_size_until_it_leaves() {
        let a = Session::new();
        let mut rxa = a.rx.lock().unwrap().take().unwrap();
        a.apply(open_session(2)).await;
        a.apply(pty_request(2, "xterm", 80, 24)).await;
        a.apply(env_request(2, "AIH_CONTROL", "1")).await;
        a.apply(shell_request(2)).await;
        a.apply(Packet::Data {
            recipient: 2,
            #[cfg(unix)]
            data: b"printf 'CTRL_%s\n' MARK\r".to_vec(),
            #[cfg(windows)]
            data: b"Write-Output ('CTRL_' + 'MARK')\r".to_vec(),
        })
        .await;
        data_until(&mut rxa, "CTRL_MARK").await;
        let pane = crate::owned_pane::ttys()
            .into_iter()
            .filter_map(|t| crate::owned_pane::get(&t))
            .find(|p| p.screen_now().contains("CTRL_MARK"))
            .expect("the shell registered an owned pane");
        let tty = pane.tty_path().to_string();
        assert!(pane.controller().is_some(), "AIH_CONTROL took the pane");

        let b = Session::new();
        let mut rxb = b.rx.lock().unwrap().take().unwrap();
        b.apply(open_session(9)).await;
        b.apply(pty_request(9, "xterm", 100, 30)).await;
        b.apply(env_request(9, "AIH_PANE", &tty)).await;
        b.apply(shell_request(9)).await;
        let before = requests_before_data(&mut rxb).await;
        assert_eq!(
            before,
            vec![size_request(9, 80, 24)],
            "told the pinned size first"
        );
        assert_eq!(pane.size(), (24, 80), "the viewer's pty-req did not take");

        b.apply(window_change(9, 120, 40)).await;
        assert_eq!(
            pane.size(),
            (24, 80),
            "the viewer's window-change is ignored"
        );
        assert!(
            !pane.resize_by(None, 50, 50).await.unwrap(),
            "an HTTP resize is refused too"
        );

        a.apply(window_change(2, 90, 25)).await;
        assert_eq!(pane.size(), (25, 90), "the controller's change took");
        let got = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(p @ Packet::Request { .. }) = next(&mut rxb).await {
                    return p;
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(got, size_request(9, 90, 25), "the viewer was told");

        a.apply(Packet::Disconnect).await;
        let got = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(p @ Packet::Request { .. }) = next(&mut rxb).await {
                    return p;
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(got, size_request(9, 0, 0), "release is 0,0");
        assert!(pane.controller().is_none());
        b.apply(window_change(9, 100, 30)).await;
        assert_eq!(pane.size(), (30, 100), "last wins again");

        b.apply(Packet::Data {
            recipient: 9,
            data: b"exit\r".to_vec(),
        })
        .await;
        drain(&mut rxb).await;
    }

    #[tokio::test]
    async fn concurrent_ssh_controllers_use_the_smallest_terminal() {
        let a = Session::new();
        a.apply(open_session(2)).await;
        a.apply(pty_request(2, "xterm", 80, 24)).await;
        a.apply(env_request(2, "AIH_CONTROL", "1")).await;
        a.apply(shell_request(2)).await;
        let pane = {
            let st = a.inner.lock().await;
            match &st.chans[&2].io {
                Some(ChanIo::Pane(pane)) => Arc::clone(pane),
                _ => panic!("the first SSH shell should own a pane"),
            }
        };
        let tty = pane.tty_path().to_string();
        let b = Session::new();
        b.apply(open_session(9)).await;
        b.apply(pty_request(9, "xterm", 120, 40)).await;
        b.apply(env_request(9, "AIH_CONTROL", "1")).await;
        b.apply(env_request(9, "AIH_PANE", &tty)).await;
        b.apply(shell_request(9)).await;
        assert_eq!(
            pane.size(),
            (24, 80),
            "a larger second SSH terminal cannot steal the size"
        );
        b.apply(window_change(9, 140, 50)).await;
        assert_eq!(pane.size(), (24, 80));
        a.apply(window_change(2, 90, 60)).await;
        assert_eq!(
            pane.size(),
            (50, 90),
            "both SSH terminals still contribute their dimensions"
        );
        let snapshot = |c: &Chan| Chan {
            id: c.id,
            pty: c.pty.clone(),
            env: c.env.clone(),
            ..Default::default()
        };
        let saved_a = snapshot(&a.inner.lock().await.chans[&2]);
        let saved_b = snapshot(&b.inner.lock().await.chans[&9]);
        a.apply(Packet::Close { recipient: 2 }).await;
        assert_eq!(
            pane.size(),
            (50, 140),
            "closing the smaller terminal expands to the survivor"
        );
        assert!(
            pane.controller().is_some(),
            "the surviving SSH session still pins the size"
        );
        b.apply(Packet::Disconnect).await;
        assert!(
            pane.controller().is_none(),
            "disconnect releases the final controller"
        );
        // Restore the metadata retained by a herd restart, including resizes.
        saved_a.restore_control(&pane).await.unwrap();
        saved_b.restore_control(&pane).await.unwrap();
        assert_eq!(
            pane.size(),
            (50, 90),
            "a restart restores both controllers' latest dimensions"
        );
        pane.release_control(saved_a.id).await;
        assert_eq!(pane.size(), (50, 140));
        pane.release_control(saved_b.id).await;
        pane.hangup().unwrap();
    }

    /// The apps' half of the walk (`aih_sshwire::Attach`) against the herd's
    /// `Session`, in one process: the packets it queues open a shell, the
    /// bytes it consumes come back as data, and its close is a Disconnect.
    #[tokio::test]
    async fn the_client_attachment_opens_a_shell_and_reads_it_back() {
        let s = Session::new();
        let mut rx = s.rx.lock().unwrap().take().unwrap();
        let mut a = aih_sshwire::Attach::new();
        a.open("xterm", 80, 24, None);
        for p in decode_batch(&a.take_outbound()).unwrap() {
            s.apply(p).await;
        }
        #[cfg(unix)]
        a.input(b"printf 'ATTACH_%s\\n' OK\r");
        #[cfg(windows)]
        a.input(b"Write-Output ('ATTACH_' + 'OK')\r");
        for p in decode_batch(&a.take_outbound()).unwrap() {
            s.apply(p).await;
        }
        let mut seen = Vec::new();
        loop {
            let p = tokio::time::timeout(Duration::from_secs(10), next(&mut rx))
                .await
                .expect("output within 10s")
                .expect("session open");
            for ev in a.consume(&encode(&p)) {
                if let aih_sshwire::Event::Data(d) = ev {
                    seen.extend(d);
                }
            }
            if String::from_utf8_lossy(&seen).contains("ATTACH_OK") {
                break;
            }
        }
        let pane = crate::owned_pane::ttys()
            .into_iter()
            .filter_map(|t| crate::owned_pane::get(&t))
            .find(|p| p.screen_now().contains("ATTACH_OK"))
            .expect("the attachment's shell is an owned pane");
        a.close();
        for p in decode_batch(&a.take_outbound()).unwrap() {
            s.apply(p).await;
        }
        assert!(a.is_closed());
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(pane.exit_code(), None, "the shell outlived the attachment");
        #[cfg(unix)]
        assert_eq!(
            unsafe { libc::kill(pane.pid(), 0) },
            0,
            "the shell outlived the attachment"
        );
        pane.hangup().unwrap();
    }

    #[tokio::test]
    async fn naming_a_pane_that_is_not_owned_is_refused() {
        let s = Session::new();
        let mut rx = s.rx.lock().unwrap().take().unwrap();
        s.apply(open_session(4)).await;
        s.apply(pty_request(4, "xterm", 80, 24)).await;
        s.apply(env_request(4, "AIH_PANE", "ttys999")).await;
        s.apply(shell_request(4)).await;
        let mut last = None;
        while let Ok(Some(p)) = tokio::time::timeout(Duration::from_secs(2), next(&mut rx)).await {
            last = Some(p);
            if matches!(last, Some(Packet::Failure { .. })) {
                break;
            }
        }
        assert_eq!(last, Some(Packet::Failure { recipient: 4 }));
    }
}

#[cfg(test)]
mod resume_tests {
    use super::*;
    use http_body_util::BodyExt;
    use tower::util::ServiceExt;

    #[tokio::test(start_paused = true)]
    async fn reaping_the_last_session_closes_its_channels_before_exiting() {
        let session = Session::new();
        session.apply(open_session(1)).await;
        let reader = tokio::spawn(std::future::pending::<()>());
        let reader_done = reader.abort_handle();
        session.inner.lock().await.chans.get_mut(&1).unwrap().reader = Some(reader);
        *session.seen.lock().unwrap() =
            Instant::now() - idle().max(resumable_idle()) - Duration::from_secs(1);
        let sessions = Arc::new(Mutex::new(HashMap::from([(
            "expired".into(),
            session.clone(),
        )])));

        tokio::time::timeout(
            idle().min(Duration::from_secs(10)) + Duration::from_secs(1),
            reap(sessions.clone()),
        )
        .await
        .expect("the reaper exits after its last session expires");

        assert!(sessions.lock().unwrap().is_empty());
        assert!(
            session.inner.lock().await.chans.is_empty(),
            "removing the final session must still close its channels"
        );
        tokio::task::yield_now().await;
        assert!(reader_done.is_finished(), "the channel reader was aborted");
    }

    async fn post(app: &axum::Router, uri: &str, ps: &[Packet]) -> (u16, String) {
        let body: Vec<u8> = ps.iter().flat_map(encode).collect();
        let req = axum::http::Request::post(uri)
            .body(Body::from(body))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        let st = resp.status().as_u16();
        let b = resp.into_body().collect().await.unwrap().to_bytes();
        (st, String::from_utf8_lossy(&b).into())
    }

    async fn get(app: &axum::Router, uri: &str) -> (u16, Body) {
        let req = axum::http::Request::get(uri).body(Body::empty()).unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        (resp.status().as_u16(), resp.into_body())
    }

    async fn next(body: &mut Body) -> Option<Packet> {
        next_with_timeout(body, Duration::from_millis(500)).await
    }

    async fn next_with_timeout(body: &mut Body, timeout: Duration) -> Option<Packet> {
        let f = tokio::time::timeout(timeout, body.frame())
            .await
            .ok()??
            .ok()?;
        decode_batch(f.data_ref()?).ok()?.pop()
    }

    fn data(ps: &[Packet]) -> Vec<u8> {
        ps.iter()
            .filter_map(|p| match p {
                Packet::Data { data, .. } => Some(data.clone()),
                _ => None,
            })
            .flatten()
            .collect()
    }

    fn replay_fixture() -> (axum::Router, Arc<Session>) {
        let session = Session::new();
        session.take_output();
        let state = SshState {
            sessions: Arc::new(Mutex::new(HashMap::from([(
                "replay".into(),
                session.clone(),
            )]))),
            parking: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        };
        (
            axum::Router::new()
                .route(
                    "/api/ssh/{stream}",
                    axum::routing::get(get_stream).post(post_stream),
                )
                .with_state(state),
            session,
        )
    }

    #[tokio::test]
    async fn large_redraw_is_split_into_bounded_packets_without_changing_bytes() {
        for size in [64usize, 1024 * 1024 + 17] {
            let session = Session::new();
            session.take_output();
            let redraw: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            session.send_data(CHANNEL, &redraw);
            let log = session.log.lock().unwrap();
            assert_eq!(log.entries.len(), size.div_ceil(MAX_PACKET as usize));
            let mut client = Attach::new();
            let mut rendered = Vec::new();
            for (_, packet, _) in &log.entries {
                let Packet::Data { recipient, data } = packet else {
                    panic!("redraw must be data")
                };
                assert_eq!(*recipient, CHANNEL);
                assert!(data.len() <= MAX_PACKET as usize);
                for event in client.consume(&encode(packet)) {
                    if let Event::Data(bytes) = event {
                        rendered.extend(bytes);
                    }
                }
            }
            assert_eq!(rendered, redraw);
            assert!(!client.is_closed());
        }
    }

    #[tokio::test]
    async fn output_backlog_limit_covers_before_and_after_first_get() {
        for attached in [false, true] {
            let session = Session::new();
            if attached {
                session.take_output();
            }
            let packet = Packet::Data {
                recipient: 1,
                data: vec![7; 16],
            };
            let limit = encode(&packet).len() * 2;
            session.send_bounded(packet.clone(), limit, 8);
            session.send_bounded(packet.clone(), limit, 8);
            assert!(
                !session.log.lock().unwrap().failed,
                "exact byte limit is allowed"
            );
            session.send_bounded(packet.clone(), limit, 8);
            {
                let log = session.log.lock().unwrap();
                assert!(log.failed);
                assert!(log.entries.is_empty());
                assert_eq!(log.bytes + log.pending_bytes, 0);
            }
            assert!(session.rx.lock().unwrap().is_none());
            assert_eq!(session.queued(), 0);
            session.send_bounded(packet, limit, 8);
            assert!(session.log.lock().unwrap().entries.is_empty());
        }
    }

    #[tokio::test]
    async fn tiny_output_packets_also_have_a_retention_limit() {
        for attached in [false, true] {
            let session = Session::new();
            if attached {
                session.take_output();
            }
            for _ in 0..4 {
                session.send_bounded(Packet::Success { recipient: 1 }, 1024, 4);
            }
            assert!(!session.log.lock().unwrap().failed);
            session.send_bounded(Packet::Success { recipient: 1 }, 1024, 4);
            assert!(session.log.lock().unwrap().failed);
        }
    }

    #[tokio::test]
    async fn output_overflow_errors_the_stream_and_refuses_resume() {
        let (app, session) = replay_fixture();
        session.send(Packet::Success { recipient: 1 });
        let (status, mut body) = get(&app, "/api/ssh/replay?from=0").await;
        assert_eq!(status, 200);
        assert_eq!(
            next(&mut body).await,
            Some(Packet::Success { recipient: 1 })
        );
        // A stalled reader retains unread output even while still attached.
        session.send_bounded(Packet::Success { recipient: 1 }, 1024, 1);
        let frame = tokio::time::timeout(Duration::from_millis(500), body.frame())
            .await
            .expect("overflow must wake the attached body");
        assert!(
            frame.unwrap().is_err(),
            "overflow must not look like clean EOF"
        );
        assert_eq!(get(&app, "/api/ssh/replay?from=0").await.0, 410);
        assert_eq!(
            post(&app, "/api/ssh/replay?seq=0", &[open_session(2)])
                .await
                .0,
            410
        );
    }

    #[tokio::test]
    async fn cancelled_write_releases_its_channel() {
        let session = Session::new();
        session.apply(open_session(9)).await;
        let mut state = session.inner.lock().await;
        let channel = state.chans.get_mut(&9).unwrap();
        channel.writing = true;
        drop(InputWrite {
            session: session.clone(),
            number: 9,
            id: channel.id,
            finished: false,
        });
        drop(state);
        tokio::time::timeout(Duration::from_secs(1), async {
            while session.inner.lock().await.chans.contains_key(&9) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn checkpoint_writer_refuses_bytes_beyond_capacity() {
        use std::io::Write;
        let mut writer = CheckpointWriter {
            inner: Vec::new(),
            left: 4,
        };
        writer.write_all(b"1234").unwrap();
        assert!(writer.write_all(b"5").is_err());
        assert_eq!(writer.inner, b"1234");
    }

    #[tokio::test]
    async fn output_overflow_cancels_pending_input_and_closes_channel_readers() {
        let session = Session::new();
        session.apply(open_session(1)).await;
        let reader = tokio::spawn(std::future::pending::<()>());
        let reader_done = reader.abort_handle();
        let mut st = session.inner.lock().await;
        st.chans.get_mut(&1).unwrap().reader = Some(reader);
        let applying = session.clone();
        let apply =
            tokio::spawn(async move { applying.apply(Packet::Success { recipient: 1 }).await });
        tokio::task::yield_now().await;
        assert!(
            !apply.is_finished(),
            "input is waiting for the channel lock"
        );
        session.send_bounded(Packet::Success { recipient: 1 }, 0, 0);
        tokio::time::timeout(Duration::from_millis(500), apply)
            .await
            .unwrap()
            .unwrap();
        drop(st);
        tokio::time::timeout(Duration::from_millis(500), async {
            loop {
                if session.inner.lock().await.gone && reader_done.is_finished() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("overflow must close channels and stop their producers");
        assert!(session.inner.lock().await.chans.is_empty());
    }

    #[tokio::test]
    async fn replay_with_large_offline_backlog_preserves_every_packet() {
        let (app, session) = replay_fixture();
        let packets: Vec<_> = (0..1536u16)
            .map(|i| Packet::Data {
                recipient: 1,
                data: i.to_be_bytes().repeat(4096),
            })
            .collect();
        {
            let mut log = session.log.lock().unwrap();
            log.resumable = true;
            // The old transport took these, but its last 32 never reached the client.
            for (seq, packet) in packets[..96].iter().enumerate() {
                log.push(Instant::now(), packet.clone()).unwrap();
                log.delivered(seq as u64);
            }
        }
        for packet in &packets[96..] {
            session.send(packet.clone());
        }
        let (status, mut body) = get(&app, "/api/ssh/replay?from=64").await;
        assert_eq!(status, 200);
        assert!(session.log.lock().unwrap().bytes > LOG_CAP);
        for (seq, packet) in packets.iter().enumerate().skip(64) {
            assert!(
                next(&mut body).await.as_ref() == Some(packet),
                "lost or changed packet {seq}"
            );
        }
        let tail = Packet::Data {
            recipient: 1,
            data: b"live output after replay".to_vec(),
        };
        session.send(tail.clone());
        assert_eq!(next(&mut body).await, Some(tail));
        assert!(session.log.lock().unwrap().bytes <= LOG_CAP);
    }

    #[tokio::test]
    async fn a_missing_replay_cursor_ends_the_stream_instead_of_waiting_forever() {
        let (app, session) = replay_fixture();
        session.send(Packet::Data {
            recipient: 1,
            data: b"old".to_vec(),
        });
        let (status, mut body) = get(&app, "/api/ssh/replay?from=0").await;
        assert_eq!(status, 200);
        // Simulate an eviction after the GET's initial cursor validation.
        session.log.lock().unwrap().pop();
        let frame = tokio::time::timeout(Duration::from_millis(500), body.frame())
            .await
            .expect("a missing cursor must not look like an idle stream");
        assert!(frame.unwrap().is_err());
        assert_eq!(get(&app, "/api/ssh/replay?from=0").await.0, 410);
    }

    #[tokio::test]
    async fn a_resent_batch_applies_once_and_a_resumed_stream_replays() {
        let app = ssh_router();
        let u = "/api/ssh/r1";
        #[cfg(unix)]
        let echo = b"cat".as_slice();
        #[cfg(windows)]
        let echo = b"$i=[Console]::OpenStandardInput(); $o=[Console]::OpenStandardOutput(); while (($b=$i.ReadByte()) -ge 0) { $o.WriteByte([byte]$b); $o.Flush() }".as_slice();
        let open = [open_session(1), exec_request(1, echo)];
        assert_eq!(
            post(&app, &format!("{u}?seq=0"), &open).await,
            (200, "2".into())
        );
        let a = [Packet::Data {
            recipient: 1,
            data: b"a".to_vec(),
        }];
        assert_eq!(
            post(&app, &format!("{u}?seq=2"), &a).await,
            (200, "3".into())
        );
        assert_eq!(
            post(&app, &format!("{u}?seq=2"), &a).await,
            (200, "3".into())
        );
        let b = [Packet::Data {
            recipient: 1,
            data: b"b".to_vec(),
        }];
        assert_eq!(
            post(&app, &format!("{u}?seq=3"), &b).await,
            (200, "4".into())
        );
        assert_eq!(post(&app, &format!("{u}?seq=9"), &b).await.0, 410);

        let (st, mut first) = get(&app, &format!("{u}?from=0")).await;
        assert_eq!(st, 200);
        let mut seen = Vec::new();
        // Starting the platform shell (especially PowerShell) may take longer
        // than the short idle timeout used to finish reading a replay below.
        while let Some(p) = next_with_timeout(&mut first, Duration::from_secs(10)).await {
            seen.push(p);
            if data(&seen).len() >= 2 {
                break;
            }
        }
        assert_eq!(data(&seen), b"ab", "{seen:?}");

        // The first stream is still open, as one whose consumer vanished is.
        let (st, mut second) = get(&app, &format!("{u}?from=1")).await;
        assert_eq!(st, 200);
        let mut again = Vec::new();
        while let Some(p) = next(&mut second).await {
            again.push(p);
        }
        assert_eq!(again, seen[1..], "the resumed stream replays from 1");
        assert!(next(&mut first).await.is_none());

        let (st, _) = get(&app, &format!("{u}?from=0")).await;
        assert_eq!(st, 410, "acknowledged packets are gone");
        let (st, _) = get(&app, u).await;
        assert_eq!(st, 409, "a plain GET does not take over");
        post(&app, &format!("{u}?seq=4"), &[Packet::Disconnect]).await;
    }

    #[tokio::test]
    async fn a_resend_to_a_forgotten_session_is_not_a_new_one() {
        let app = ssh_router();
        let a = [Packet::Data {
            recipient: 1,
            data: b"a".to_vec(),
        }];
        assert_eq!(post(&app, "/api/ssh/r2?seq=3", &a).await.0, 404);
    }
}

#[cfg(test)]
mod codec_tests {
    use super::*;

    fn all() -> Vec<Packet> {
        vec![
            Packet::Disconnect,
            open_session(0),
            direct_tcpip(1, "127.0.0.1", 5900, "::1", 4242),
            Packet::OpenConfirm {
                recipient: 0,
                sender: 7,
                window: 1,
                max_packet: 2,
            },
            Packet::OpenFailure {
                recipient: 0,
                reason: 4,
                desc: "no".into(),
            },
            Packet::WindowAdjust {
                recipient: 0,
                add: 99,
            },
            Packet::Data {
                recipient: 0,
                data: b"hello".to_vec(),
            },
            Packet::ExtendedData {
                recipient: 0,
                code: 1,
                data: b"err".to_vec(),
            },
            Packet::Eof { recipient: 0 },
            Packet::Close { recipient: 0 },
            exec_request(0, b"ls -l"),
            pty_request(0, "xterm-256color", 80, 24),
            env_request(0, "LANG", "C"),
            window_change(0, 100, 50),
            exit_status(0, 3),
            Packet::Success { recipient: 0 },
            Packet::Failure { recipient: 0 },
        ]
    }

    #[test]
    fn every_packet_round_trips() {
        for p in all() {
            let wire = encode(&p);
            assert_eq!(decode_batch(&wire).unwrap(), vec![p.clone()], "{p:?}");
        }
    }

    #[test]
    fn a_batch_splits_back_into_its_packets() {
        let ps = all();
        let wire: Vec<u8> = ps.iter().flat_map(encode).collect();
        assert_eq!(decode_batch(&wire).unwrap(), ps);
    }

    #[test]
    fn a_cut_batch_is_an_error_not_a_shorter_one() {
        let wire = encode(&exec_request(0, b"true"));
        assert!(decode_batch(&wire[..wire.len() - 1]).is_err());
        assert!(decode_batch(&wire[..3]).is_err());
    }

    #[test]
    fn a_direct_tcpip_open_names_its_destination() {
        let Packet::ChannelOpen { kind, extra, .. } = direct_tcpip(3, "10.0.0.7", 22, "x", 1)
        else {
            panic!()
        };
        assert_eq!(kind, "direct-tcpip");
        assert_eq!(parse_direct_tcpip(&extra), Some(("10.0.0.7".into(), 22)));
        assert_eq!(parse_direct_tcpip(b"\0\0\0\x01a"), None);
    }

    #[test]
    fn exec_request_carries_the_command_in_rfc_order() {
        let Packet::Request { rest, .. } = exec_request(0, b"ab") else {
            panic!()
        };
        assert_eq!(rest, vec![0, 0, 0, 2, b'a', b'b']);
    }
}

fn terminal_io(io: &Option<ChanIo>) -> bool {
    match io {
        #[cfg(unix)]
        Some(ChanIo::Pty(_)) => true,
        Some(ChanIo::Pane(_)) => true,
        _ => false,
    }
}
