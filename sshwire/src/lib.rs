//! The ssh-over-relay wire (docs/ssh-relay.md §2): RFC 4254 connection
//! packets, each `u32 length || byte type || fields`, batched into one OHTTP
//! body. Shared by the herd (`sshrelay.rs`), the CLI (`ssh_client.rs`) and,
//! through `ohttpffi` and `ohttpwasm`, every app that opens a terminal —
//! [`Attach`] is the client half of a `shell` session, so no client
//! reimplements the channel dance.

pub const CONTENT_TYPE: &str = "application/x-aih-ssh";
pub const STREAM_HEADER: &str = "x-aih-ssh";

pub mod mux;

const DISCONNECT: u8 = 1;
const OPEN: u8 = 90;
const OPEN_CONFIRM: u8 = 91;
const OPEN_FAILURE: u8 = 92;
const WINDOW_ADJUST: u8 = 93;
const DATA: u8 = 94;
const EXTENDED_DATA: u8 = 95;
const EOF: u8 = 96;
const CLOSE: u8 = 97;
const REQUEST: u8 = 98;
const SUCCESS: u8 = 99;
const FAILURE: u8 = 100;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Packet {
    /// SSH_MSG_DISCONNECT, the one transport-layer message carried: the
    /// client's ssh went away, tear the whole session down.
    Disconnect,
    ChannelOpen {
        kind: String,
        sender: u32,
        window: u32,
        max_packet: u32,
        /// Type-specific fields as the wire carries them: empty for
        /// `session`, `string host, u32 port, string originator, u32 port`
        /// for `direct-tcpip` (RFC 4254 §7.2).
        extra: Vec<u8>,
    },
    OpenConfirm {
        recipient: u32,
        sender: u32,
        window: u32,
        max_packet: u32,
    },
    OpenFailure {
        recipient: u32,
        reason: u32,
        desc: String,
    },
    WindowAdjust {
        recipient: u32,
        add: u32,
    },
    Data {
        recipient: u32,
        data: Vec<u8>,
    },
    ExtendedData {
        recipient: u32,
        code: u32,
        data: Vec<u8>,
    },
    Eof {
        recipient: u32,
    },
    Close {
        recipient: u32,
    },
    Request {
        recipient: u32,
        kind: String,
        want_reply: bool,
        rest: Vec<u8>,
    },
    Success {
        recipient: u32,
    },
    Failure {
        recipient: u32,
    },
}

pub fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

pub fn put_string(out: &mut Vec<u8>, s: &[u8]) {
    put_u32(out, s.len() as u32);
    out.extend_from_slice(s);
}

pub fn put_bool(out: &mut Vec<u8>, b: bool) {
    out.push(b as u8);
}

pub struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    pub fn u32(&mut self) -> Result<u32, String> {
        if self.0.len() < 4 {
            return Err("short u32".into());
        }
        let (h, t) = self.0.split_at(4);
        self.0 = t;
        Ok(u32::from_be_bytes(h.try_into().unwrap()))
    }
    pub fn bool(&mut self) -> Result<bool, String> {
        let (h, t) = self.0.split_first().ok_or("short bool")?;
        self.0 = t;
        Ok(*h != 0)
    }
    pub fn bytes(&mut self) -> Result<&'a [u8], String> {
        let n = self.u32()? as usize;
        if self.0.len() < n {
            return Err("short string".into());
        }
        let (h, t) = self.0.split_at(n);
        self.0 = t;
        Ok(h)
    }
    pub fn string(&mut self) -> Result<String, String> {
        String::from_utf8(self.bytes()?.to_vec()).map_err(|e| e.to_string())
    }
    pub fn rest(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.0).to_vec()
    }
}

/// `u32 length || byte type || fields`, RFC 4254 field order.
pub fn encode(p: &Packet) -> Vec<u8> {
    let mut b = Vec::new();
    match p {
        Packet::Disconnect => {
            b.push(DISCONNECT);
            put_u32(&mut b, 11);
            put_string(&mut b, b"");
            put_string(&mut b, b"");
        }
        Packet::ChannelOpen {
            kind,
            sender,
            window,
            max_packet,
            extra,
        } => {
            b.push(OPEN);
            put_string(&mut b, kind.as_bytes());
            put_u32(&mut b, *sender);
            put_u32(&mut b, *window);
            put_u32(&mut b, *max_packet);
            b.extend_from_slice(extra);
        }
        Packet::OpenConfirm {
            recipient,
            sender,
            window,
            max_packet,
        } => {
            b.push(OPEN_CONFIRM);
            put_u32(&mut b, *recipient);
            put_u32(&mut b, *sender);
            put_u32(&mut b, *window);
            put_u32(&mut b, *max_packet);
        }
        Packet::OpenFailure {
            recipient,
            reason,
            desc,
        } => {
            b.push(OPEN_FAILURE);
            put_u32(&mut b, *recipient);
            put_u32(&mut b, *reason);
            put_string(&mut b, desc.as_bytes());
            put_string(&mut b, b"");
        }
        Packet::WindowAdjust { recipient, add } => {
            b.push(WINDOW_ADJUST);
            put_u32(&mut b, *recipient);
            put_u32(&mut b, *add);
        }
        Packet::Data { recipient, data } => {
            b.push(DATA);
            put_u32(&mut b, *recipient);
            put_string(&mut b, data);
        }
        Packet::ExtendedData {
            recipient,
            code,
            data,
        } => {
            b.push(EXTENDED_DATA);
            put_u32(&mut b, *recipient);
            put_u32(&mut b, *code);
            put_string(&mut b, data);
        }
        Packet::Eof { recipient } => {
            b.push(EOF);
            put_u32(&mut b, *recipient);
        }
        Packet::Close { recipient } => {
            b.push(CLOSE);
            put_u32(&mut b, *recipient);
        }
        Packet::Request {
            recipient,
            kind,
            want_reply,
            rest,
        } => {
            b.push(REQUEST);
            put_u32(&mut b, *recipient);
            put_string(&mut b, kind.as_bytes());
            put_bool(&mut b, *want_reply);
            b.extend_from_slice(rest);
        }
        Packet::Success { recipient } => {
            b.push(SUCCESS);
            put_u32(&mut b, *recipient);
        }
        Packet::Failure { recipient } => {
            b.push(FAILURE);
            put_u32(&mut b, *recipient);
        }
    }
    let mut out = Vec::with_capacity(b.len() + 4);
    put_string(&mut out, &b);
    out
}

fn decode_one(body: &[u8]) -> Result<Packet, String> {
    let (ty, fields) = body.split_first().ok_or("empty packet")?;
    let mut r = Reader(fields);
    Ok(match *ty {
        DISCONNECT => Packet::Disconnect,
        OPEN => Packet::ChannelOpen {
            kind: r.string()?,
            sender: r.u32()?,
            window: r.u32()?,
            max_packet: r.u32()?,
            extra: r.rest(),
        },
        OPEN_CONFIRM => Packet::OpenConfirm {
            recipient: r.u32()?,
            sender: r.u32()?,
            window: r.u32()?,
            max_packet: r.u32()?,
        },
        OPEN_FAILURE => Packet::OpenFailure {
            recipient: r.u32()?,
            reason: r.u32()?,
            desc: r.string()?,
        },
        WINDOW_ADJUST => Packet::WindowAdjust {
            recipient: r.u32()?,
            add: r.u32()?,
        },
        DATA => Packet::Data {
            recipient: r.u32()?,
            data: r.bytes()?.to_vec(),
        },
        EXTENDED_DATA => Packet::ExtendedData {
            recipient: r.u32()?,
            code: r.u32()?,
            data: r.bytes()?.to_vec(),
        },
        EOF => Packet::Eof {
            recipient: r.u32()?,
        },
        CLOSE => Packet::Close {
            recipient: r.u32()?,
        },
        REQUEST => Packet::Request {
            recipient: r.u32()?,
            kind: r.string()?,
            want_reply: r.bool()?,
            rest: r.rest(),
        },
        SUCCESS => Packet::Success {
            recipient: r.u32()?,
        },
        FAILURE => Packet::Failure {
            recipient: r.u32()?,
        },
        t => return Err(format!("message type {t}")),
    })
}

/// A body is one or more length-prefixed packets; a cut one is an error, not
/// a shorter batch.
pub fn decode_batch(buf: &[u8]) -> Result<Vec<Packet>, String> {
    let mut r = Reader(buf);
    let mut out = Vec::new();
    while !r.0.is_empty() {
        out.push(decode_one(r.bytes()?)?);
    }
    Ok(out)
}

pub fn open_session(sender: u32) -> Packet {
    Packet::ChannelOpen {
        kind: "session".into(),
        sender,
        window: 0x7fff_ffff,
        max_packet: 32768,
        extra: Vec::new(),
    }
}

pub fn direct_tcpip(sender: u32, host: &str, port: u32, orig: &str, orig_port: u32) -> Packet {
    let mut extra = Vec::new();
    put_string(&mut extra, host.as_bytes());
    put_u32(&mut extra, port);
    put_string(&mut extra, orig.as_bytes());
    put_u32(&mut extra, orig_port);
    Packet::ChannelOpen {
        kind: "direct-tcpip".into(),
        sender,
        window: 0x7fff_ffff,
        max_packet: 32768,
        extra,
    }
}

/// The destination out of a `direct-tcpip` open's extra fields.
pub fn parse_direct_tcpip(extra: &[u8]) -> Option<(String, u32)> {
    let mut r = Reader(extra);
    let host = r.string().ok()?;
    let port = r.u32().ok()?;
    (port <= 65535).then_some((host, port))
}

pub fn exec_request(recipient: u32, cmd: &[u8]) -> Packet {
    let mut rest = Vec::new();
    put_string(&mut rest, cmd);
    Packet::Request {
        recipient,
        kind: "exec".into(),
        want_reply: true,
        rest,
    }
}

pub fn pty_request(recipient: u32, term: &str, cols: u32, rows: u32) -> Packet {
    let mut rest = Vec::new();
    put_string(&mut rest, term.as_bytes());
    put_u32(&mut rest, cols);
    put_u32(&mut rest, rows);
    put_u32(&mut rest, 0);
    put_u32(&mut rest, 0);
    put_string(&mut rest, b"");
    Packet::Request {
        recipient,
        kind: "pty-req".into(),
        want_reply: true,
        rest,
    }
}

pub fn env_request(recipient: u32, name: &str, value: &str) -> Packet {
    let mut rest = Vec::new();
    put_string(&mut rest, name.as_bytes());
    put_string(&mut rest, value.as_bytes());
    Packet::Request {
        recipient,
        kind: "env".into(),
        want_reply: false,
        rest,
    }
}

pub fn size_request(recipient: u32, cols: u16, rows: u16) -> Packet {
    let mut rest = Vec::new();
    put_u32(&mut rest, cols.into());
    put_u32(&mut rest, rows.into());
    Packet::Request {
        recipient,
        kind: SIZE_REQUEST.into(),
        want_reply: false,
        rest,
    }
}

pub fn window_change(recipient: u32, cols: u32, rows: u32) -> Packet {
    let mut rest = Vec::new();
    put_u32(&mut rest, cols);
    put_u32(&mut rest, rows);
    put_u32(&mut rest, 0);
    put_u32(&mut rest, 0);
    Packet::Request {
        recipient,
        kind: "window-change".into(),
        want_reply: false,
        rest,
    }
}

pub fn subsystem_request(recipient: u32, name: &str) -> Packet {
    let mut rest = Vec::new();
    put_string(&mut rest, name.as_bytes());
    Packet::Request {
        recipient,
        kind: "subsystem".into(),
        want_reply: true,
        rest,
    }
}

pub fn exit_status(recipient: u32, code: u32) -> Packet {
    let mut rest = Vec::new();
    put_u32(&mut rest, code);
    Packet::Request {
        recipient,
        kind: "exit-status".into(),
        want_reply: false,
        rest,
    }
}

/// The channel request that tells an attacher the size a controller pinned
/// (`cols`, `rows`; `0, 0` when it let go). Stock ssh ignores it: no reply wanted.
pub const SIZE_REQUEST: &str = "aih-size@aiherd.dev";

/// What a client learns from the herd's stream, after the channel bookkeeping
/// has been done for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The channel is open — the shell is running, or [`Attach::connect`]'s
    /// TCP connection reached its destination. A SOCKS reply waits on this:
    /// answering before it hands the caller a connection that dies a moment
    /// later, which reads as a flaky peer rather than a refused port.
    Opened,
    /// Bytes for the terminal emulator.
    Data(Vec<u8>),
    /// The shell exited with this code; a `Closed` follows.
    Exit(u32),
    /// The herd refused the shell — an `AIH_PANE` that names no owned pane.
    Refused(String),
    /// Another attacher controls the pane's size and the bytes are drawn for
    /// this grid; `0, 0` when it let go and the client's own size applies again.
    Size { cols: u16, rows: u16 },
    /// The channel (or the whole session) is over.
    Closed,
}

/// The client half of one ssh `shell` session over the relay.
///
/// Every verb queues packets on an outbound batch the caller POSTs with
/// [`take_outbound`](Self::take_outbound) — one POST in flight per stream,
/// so order is by construction. Bytes off the `GET` go into
/// [`consume`](Self::consume), which buffers partial packets: the sealed path
/// delivers one packet per frame, the plain one delivers whatever `fetch`
/// happened to read.
#[derive(Debug, Default)]
pub struct Attach {
    out: Vec<u8>,
    queued_packets: u64,
    sent_packets: u64,
    inbuf: Vec<u8>,
    received_packets: u64,
    closed: bool,
}

/// The one channel a shell session uses; the herd echoes it back.
pub const CHANNEL: u32 = 0;

impl Attach {
    pub fn new() -> Self {
        Self::default()
    }

    fn push(&mut self, p: Packet) {
        self.out.extend(encode(&p));
        self.queued_packets += 1;
    }

    /// Open a shell: a new owned pane, or the one `pane` names (`ttysNNN`) —
    /// the redraw arrives as the first [`Event::Data`].
    pub fn open(&mut self, term: &str, cols: u16, rows: u16, pane: Option<&str>) {
        self.open_with(term, cols, rows, pane, &[]);
    }

    /// [`open`](Self::open) with extra environment, sent before the shell
    /// request so the herd sees it at attach (`AIH_CONTROL=1`).
    pub fn open_with(
        &mut self,
        term: &str,
        cols: u16,
        rows: u16,
        pane: Option<&str>,
        env: &[(&str, &str)],
    ) {
        self.push(open_session(CHANNEL));
        self.push(pty_request(CHANNEL, term, cols.into(), rows.into()));
        if let Some(tty) = pane {
            self.push(env_request(CHANNEL, "AIH_PANE", tty));
        }
        for (k, v) in env {
            self.push(env_request(CHANNEL, k, v));
        }
        self.push(Packet::Request {
            recipient: CHANNEL,
            kind: "shell".into(),
            want_reply: true,
            rest: Vec::new(),
        });
    }

    /// Open a TCP connection from the herd to `host:port` (RFC 4254 §7.2)
    /// instead of a shell. Everything after is the same channel: `input`
    /// writes, [`Event::Data`] reads, `close` ends it. The herd resolves the
    /// name, so a host only it can see is the point rather than a limit.
    pub fn connect(&mut self, host: &str, port: u16) {
        self.push(direct_tcpip(CHANNEL, host, port.into(), "127.0.0.1", 0));
    }

    pub fn input(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        self.push(Packet::Data {
            recipient: CHANNEL,
            data: bytes.to_vec(),
        });
    }

    pub fn resize(&mut self, cols: u16, rows: u16) {
        self.push(window_change(CHANNEL, cols.into(), rows.into()));
    }

    /// End the session. The herd keeps the pane; only the attachment goes.
    pub fn close(&mut self) {
        self.push(Packet::Disconnect);
        self.closed = true;
    }

    /// True once `close` was called or the herd closed the channel.
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Everything queued since the last take, as one POST body. Empty means
    /// nothing to send.
    pub fn take_outbound(&mut self) -> Vec<u8> {
        self.sent_packets += self.queued_packets;
        self.queued_packets = 0;
        std::mem::take(&mut self.out)
    }

    /// Sequence number for the next outbound packet. Read before taking a batch.
    pub fn sent_packets(&self) -> u64 {
        self.sent_packets
    }

    /// Number of complete input packets, including packets with no UI event.
    pub fn received_packets(&self) -> u64 {
        self.received_packets
    }

    /// A fresh GET replays whole packets, so discard any partial packet from
    /// the previous connection before consuming its first chunk.
    pub fn reset_inbound_partial(&mut self) {
        self.inbuf.clear();
    }

    /// Feed bytes off the herd's stream; complete packets become events.
    pub fn consume(&mut self, mut bytes: &[u8]) -> Vec<Event> {
        if self.closed {
            return Vec::new();
        }
        let mut events = Vec::new();
        loop {
            // Retain only one incomplete packet, not an entire coalesced
            // read that would be shifted for every decoded packet.
            if self.inbuf.len() < 4 {
                let n = (4 - self.inbuf.len()).min(bytes.len());
                self.inbuf.extend_from_slice(&bytes[..n]);
                bytes = &bytes[n..];
                if self.inbuf.len() < 4 {
                    break;
                }
            }
            let n = u32::from_be_bytes(self.inbuf[..4].try_into().unwrap()) as usize;
            // Normal data is 32 KiB, but owned-pane redraws can contain a
            // complete formatted grid. Allow the gateway's 32 MiB response
            // budget while refusing gigabyte lengths (and wasm32 overflow).
            if n == 0 || n > 32 * 1024 * 1024 {
                self.closed = true;
                events.push(Event::Closed);
                self.inbuf = Vec::new();
                break;
            }
            let take = (4 + n - self.inbuf.len()).min(bytes.len());
            self.inbuf.extend_from_slice(&bytes[..take]);
            bytes = &bytes[take..];
            if self.inbuf.len() < 4 + n {
                break;
            }
            let packet = decode_one(&self.inbuf[4..]);
            self.inbuf.clear();
            match packet {
                Ok(p) => {
                    self.received_packets += 1;
                    self.event(p, &mut events);
                }
                Err(_) => {
                    // A packet that does not decode is a stream we cannot
                    // follow any further.
                    self.closed = true;
                    events.push(Event::Closed);
                }
            }
            if self.closed {
                self.inbuf = Vec::new();
                break;
            }
        }
        events
    }

    fn event(&mut self, p: Packet, events: &mut Vec<Event>) {
        match p {
            Packet::Data { data, .. } | Packet::ExtendedData { data, .. } => {
                events.push(Event::Data(data))
            }
            Packet::Request { kind, rest, .. } if kind == "exit-status" => {
                let code = Reader(&rest).u32().unwrap_or(255);
                events.push(Event::Exit(code));
            }
            Packet::Request { kind, rest, .. } if kind == SIZE_REQUEST => {
                let mut r = Reader(&rest);
                if let (Ok(cols), Ok(rows)) = (r.u32(), r.u32()) {
                    // OwnedPane permits up to a 1000x1000 grid, including
                    // panes created outside the narrower SSH PTY API. Reject hostile
                    // sizes before native clients allocate an emulator/UI grid;
                    // 0,0 is the existing release-control notification.
                    if cols > 1000 || rows > 1000 {
                        self.closed = true;
                        events.push(Event::Refused("Terminal dimensions exceed limit".into()));
                        events.push(Event::Closed);
                        return;
                    }
                    events.push(Event::Size {
                        cols: cols as u16,
                        rows: rows as u16,
                    });
                }
            }
            Packet::OpenConfirm { .. } => events.push(Event::Opened),
            Packet::Failure { .. } => events.push(Event::Refused(
                "the herd refused the shell (no such owned pane?)".into(),
            )),
            Packet::OpenFailure { desc, .. } => events.push(Event::Refused(desc)),
            Packet::Close { .. } | Packet::Disconnect if !self.closed => {
                self.closed = true;
                events.push(Event::Closed);
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod attach_tests {
    use super::*;

    #[test]
    fn extra_environment_precedes_the_shell_request() {
        let mut a = Attach::new();
        a.open_with("xterm", 80, 24, Some("ttys3"), &[("AIH_CONTROL", "1")]);
        let kinds: Vec<String> = decode_batch(&a.take_outbound())
            .unwrap()
            .into_iter()
            .map(|p| match p {
                Packet::Request { kind, rest, .. } if kind == "env" => {
                    format!("env {}", String::from_utf8_lossy(&rest[4..]))
                }
                Packet::Request { kind, .. } => kind,
                other => format!("{other:?}")
                    .split([' ', '{'])
                    .next()
                    .unwrap()
                    .into(),
            })
            .collect();
        let env_at = |name: &str| kinds.iter().position(|k| k.contains(name)).unwrap();
        let shell = kinds.iter().position(|k| k == "shell").unwrap();
        assert!(env_at("AIH_PANE") < env_at("AIH_CONTROL"));
        assert!(env_at("AIH_CONTROL") < shell, "{kinds:?}");
    }

    #[test]
    fn terminal_size_notifications_match_the_herds_grid_limits() {
        for (cols, rows) in [(1000, 1000), (80, 501), (80, 24), (0, 0)] {
            let mut a = Attach::new();
            assert_eq!(
                a.consume(&encode(&size_request(CHANNEL, cols, rows))),
                vec![Event::Size { cols, rows }]
            );
        }
        for (cols, rows) in [(1001, 24), (80, 1001), (u16::MAX, u16::MAX)] {
            let mut a = Attach::new();
            let events = a.consume(&encode(&size_request(CHANNEL, cols, rows)));
            assert!(matches!(
                events.as_slice(),
                [Event::Refused(_), Event::Closed]
            ));
            assert!(a.is_closed());
        }
    }

    #[test]
    fn oversized_terminal_packet_closes_before_body_arrives() {
        for length in [32 * 1024 * 1024 + 1, u32::MAX] {
            let mut a = Attach::new();
            assert!(a.consume(&length.to_be_bytes()[..3]).is_empty());
            assert_eq!(a.consume(&length.to_be_bytes()[3..]), vec![Event::Closed]);
            assert!(a.inbuf.is_empty());
            assert!(a.consume(&[0; 1024]).is_empty());
            assert!(a.inbuf.is_empty());
        }
    }

    #[test]
    fn coalesced_terminal_packets_retain_only_one_frame() {
        let packet = encode(&Packet::Data {
            recipient: CHANNEL,
            data: vec![42; 64],
        });
        let mut a = Attach::new();
        let events = a.consume(&packet.repeat(4096));
        assert_eq!(events.len(), 4096);
        assert_eq!(a.received_packets(), 4096);
        assert!(a.inbuf.capacity() < 1024);
    }

    #[test]
    fn full_grid_redraw_larger_than_a_tcp_packet_is_preserved() {
        let payload = vec![b'x'; 1024 * 1024 + 1];
        let packet = encode(&Packet::Data {
            recipient: CHANNEL,
            data: payload.clone(),
        });
        let mut a = Attach::new();
        let mut events = Vec::new();
        for part in packet.chunks(32768) {
            events.extend(a.consume(part));
        }
        assert_eq!(events, vec![Event::Data(payload)]);
        assert!(!a.is_closed());
    }

    #[test]
    fn open_queues_the_shell_walk_in_order() {
        let mut a = Attach::new();
        a.open("xterm-256color", 100, 30, Some("ttys012"));
        let batch = a.take_outbound();
        let ps = decode_batch(&batch).unwrap();
        assert_eq!(ps.len(), 4);
        assert!(matches!(&ps[0], Packet::ChannelOpen { kind, .. } if kind == "session"));
        assert_eq!(ps[1], pty_request(CHANNEL, "xterm-256color", 100, 30));
        assert_eq!(ps[2], env_request(CHANNEL, "AIH_PANE", "ttys012"));
        assert!(matches!(&ps[3], Packet::Request { kind, .. } if kind == "shell"));
        assert!(a.take_outbound().is_empty(), "taken means gone");
    }

    #[test]
    fn replay_cursors_count_complete_packets_including_ignored_ones() {
        let mut a = Attach::new();
        a.open("xterm", 80, 24, None);
        assert_eq!(a.sent_packets(), 0);
        assert_eq!(decode_batch(&a.take_outbound()).unwrap().len(), 3);
        assert_eq!(a.sent_packets(), 3);
        a.input(b"hello");
        assert_eq!(decode_batch(&a.take_outbound()).unwrap().len(), 1);
        assert_eq!(a.sent_packets(), 4);

        let ignored = encode(&Packet::Success { recipient: CHANNEL });
        let data = encode(&Packet::Data {
            recipient: CHANNEL,
            data: b"once".to_vec(),
        });
        assert!(a.consume(&ignored[..3]).is_empty());
        assert_eq!(a.received_packets(), 0);
        // A new GET replays the whole first packet, not its old prefix.
        a.reset_inbound_partial();
        assert!(a.consume(&ignored).is_empty());
        assert_eq!(a.received_packets(), 1);
        assert!(a.consume(&data[..6]).is_empty());
        assert_eq!(a.received_packets(), 1);
        assert_eq!(a.consume(&data[6..]), vec![Event::Data(b"once".to_vec())]);
        assert_eq!(a.received_packets(), 2);
    }

    #[test]
    fn a_packet_cut_across_two_reads_is_reassembled() {
        let mut a = Attach::new();
        let wire = [
            encode(&Packet::Data {
                recipient: CHANNEL,
                data: b"hello".to_vec(),
            }),
            encode(&exit_status(CHANNEL, 3)),
            encode(&Packet::Close { recipient: CHANNEL }),
        ]
        .concat();
        let mut got = Vec::new();
        for chunk in wire.chunks(3) {
            got.extend(a.consume(chunk));
        }
        assert_eq!(
            got,
            vec![
                Event::Data(b"hello".to_vec()),
                Event::Exit(3),
                Event::Closed
            ]
        );
        assert!(a.is_closed());
    }

    #[test]
    fn connect_opens_a_direct_tcpip_channel_to_the_named_host() {
        let mut a = Attach::new();
        a.connect("internal.corp", 8080);
        let ps = decode_batch(&a.take_outbound()).unwrap();
        assert_eq!(ps.len(), 1, "one open, no pty and no shell");
        let Packet::ChannelOpen {
            kind,
            sender,
            extra,
            ..
        } = &ps[0]
        else {
            panic!("not a channel open: {:?}", ps[0]);
        };
        assert_eq!(kind, "direct-tcpip");
        assert_eq!(*sender, CHANNEL);
        // Verbatim: the herd resolves it, which is the whole point of asking
        // the herd rather than looking it up here.
        assert_eq!(
            parse_direct_tcpip(extra),
            Some(("internal.corp".into(), 8080))
        );
    }

    #[test]
    fn the_herds_answer_to_an_open_is_opened_or_refused() {
        let mut ok = Attach::new();
        ok.connect("127.0.0.1", 3000);
        assert_eq!(
            ok.consume(&encode(&Packet::OpenConfirm {
                recipient: CHANNEL,
                sender: CHANNEL,
                window: 0,
                max_packet: 0,
            })),
            vec![Event::Opened],
            "the SOCKS reply waits on this"
        );

        let mut no = Attach::new();
        no.connect("127.0.0.1", 3000);
        assert_eq!(
            no.consume(&encode(&Packet::OpenFailure {
                recipient: CHANNEL,
                reason: 2,
                desc: "connection refused (nothing listening?)".into(),
            })),
            vec![Event::Refused(
                "connection refused (nothing listening?)".into()
            )],
            "the herd's own desc reaches the caller"
        );
    }

    #[test]
    fn a_pinned_size_and_its_release_reach_the_client() {
        let mut a = Attach::new();
        let got = a.consume(
            &[
                encode(&size_request(CHANNEL, 81, 54)),
                encode(&size_request(CHANNEL, 0, 0)),
            ]
            .concat(),
        );
        assert_eq!(
            got,
            vec![
                Event::Size { cols: 81, rows: 54 },
                Event::Size { cols: 0, rows: 0 }
            ]
        );
    }

    #[test]
    fn a_refusal_is_named_and_close_sends_disconnect() {
        let mut a = Attach::new();
        let got = a.consume(&encode(&Packet::Failure { recipient: CHANNEL }));
        assert!(matches!(&got[0], Event::Refused(_)));
        a.close();
        let ps = decode_batch(&a.take_outbound()).unwrap();
        assert_eq!(ps, vec![Packet::Disconnect]);
    }
}
