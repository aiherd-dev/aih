//! A parked refcount for a pty master, or a socket
//! (`docs/superpowers/specs/2026-09-16-pty-keeper-design.md`).
//!
//! `SCM_RIGHTS` *duplicates* a descriptor rather than moving it, so a keeper
//! that only holds the fd — never reads it, never writes it — is enough to
//! keep a pty master open across the death of the process that made it. The
//! slave sees no EOF and no SIGHUP, `/dev/ttysNNN` keeps its name, and the
//! shell blocks on a full output buffer until someone `take`s the fd and
//! starts reading again.
//!
//! Liveness is the connection, not a pid: an fd kept over a connection becomes
//! takeable only once that connection EOFs, and a `take` re-binds the key to
//! the taker — otherwise the next herd to start would take a pane out from
//! under the one already reading it.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const OP_KEEP: u8 = 1;
const OP_TAKE: u8 = 2;
const OP_ORPHANS: u8 = 3;
const OP_RELEASE: u8 = 4;
const OP_CLAIM: u8 = 5;
const OP_TAKE_CLAIMED: u8 = 6;
const OP_UNCLAIM: u8 = 7;
const OP_KEEP_PINNED: u8 = 8;
const OP_OK: u8 = 0x10;
const OP_ERR: u8 = 0x11;

const HDR: usize = 16;
// VNC parks up to 4 MiB replay + 4 MiB reordered input + unread duplex data.
// Other entries retain the original 1 MiB bound.
const VNC_META_LIMIT: usize = 12 * 1024 * 1024;
fn meta_limit(key: &[u8]) -> usize {
    if key.starts_with(b"vnc:") {
        VNC_META_LIMIT
    } else {
        1 << 20
    }
}

const MAGIC: &[u8; 4] = b"AIHK";

/// The socket the herd dials. `AIH_FDKEEPER_SOCK` is for a test rig.
pub fn socket_path() -> String {
    if let Ok(s) = std::env::var("AIH_FDKEEPER_SOCK") {
        if !s.is_empty() {
            return s;
        }
    }
    // The pre-rename name, kept: a keeper from before an update holds the kept panes here.
    format!(
        "{}/aiherd-ptykeeper.sock",
        runtime_dir().trim_end_matches('/')
    )
}

fn runtime_dir() -> String {
    #[cfg(target_os = "linux")]
    {
        aih_platform::runtime_candidate()
            .to_string_lossy()
            .into_owned()
    }
    #[cfg(not(target_os = "linux"))]
    {
        aih_platform::runtime_dir()
            .unwrap_or_else(|e| panic!("{e}"))
            .to_string_lossy()
            .into_owned()
    }
}

pub fn validated_socket_path() -> io::Result<String> {
    if !std::env::var("AIH_FDKEEPER_SOCK").is_ok_and(|s| !s.is_empty()) {
        aih_platform::runtime_dir()?;
    }
    let socket = socket_path();
    validate_socket_path(std::path::Path::new(&socket))?;
    Ok(socket)
}

/// Overrides are administrative endpoints too: a test path must retain the
/// same private-directory boundary as the normal per-user keeper.
pub fn validate_socket_path(path: &std::path::Path) -> io::Result<()> {
    if !path.is_absolute() || path.file_name().is_none() {
        return Err(other("keeper socket must be an absolute file path"));
    }
    aih_platform::private_dir(path.parent().unwrap())
}

/// A probe must be bounded too: Linux blocks a blocking connect when a live
/// Unix listener's accept queue fills. Read/write timeouts do not cover it.
pub fn probe() -> io::Result<()> {
    connect_socket().map(drop)
}

fn connect_socket() -> io::Result<UnixStream> {
    let path = validated_socket_path()?;
    #[cfg(not(target_os = "linux"))]
    {
        UnixStream::connect(path)
    }
    #[cfg(target_os = "linux")]
    {
        let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        let bytes = path.as_bytes();
        if bytes.len() >= address.sun_path.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "keeper socket path is too long",
            ));
        }
        address.sun_family = libc::AF_UNIX as _;
        for (slot, byte) in address.sun_path.iter_mut().zip(bytes) {
            *slot = *byte as _;
        }
        let raw = unsafe {
            libc::socket(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let stream = unsafe { UnixStream::from_raw_fd(raw) };
        if unsafe {
            libc::connect(
                raw,
                (&address as *const libc::sockaddr_un).cast(),
                std::mem::size_of_val(&address) as _,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        stream.set_nonblocking(false)?;
        Ok(stream)
    }
}

fn other(msg: impl Into<String>) -> io::Error {
    io::Error::other(msg.into())
}

// ---------------------------------------------------------------- the wire

/// ⚠️ The fd rides the header's own `sendmsg` and nothing else. Ancillary data
/// attaches to the bytes that carried it, so a `recvmsg` spanning two frames
/// would land the cmsg on the wrong one; the header is a fixed size and read
/// by itself, and the variable parts follow as ordinary stream bytes.
fn send(s: &UnixStream, op: u8, key: &[u8], meta: &[u8], fd: Option<BorrowedFd>) -> io::Result<()> {
    if key.len() > 4096 || meta.len() > meta_limit(key) {
        return Err(other("frame too long"));
    }
    let mut h = [0u8; HDR];
    h[..4].copy_from_slice(MAGIC);
    h[4] = op;
    h[8..12].copy_from_slice(&(key.len() as u32).to_le_bytes());
    h[12..16].copy_from_slice(&(meta.len() as u32).to_le_bytes());

    let mut iov = libc::iovec {
        iov_base: h.as_mut_ptr().cast(),
        iov_len: HDR,
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    // cmsghdr requires native-word alignment on Linux (u8 arrays do not).
    let mut cbuf = [0usize; 64 / std::mem::size_of::<usize>()];
    if let Some(fd) = fd {
        msg.msg_control = cbuf.as_mut_ptr().cast();
        msg.msg_controllen = unsafe { libc::CMSG_SPACE(4) } as _;
        unsafe {
            let c = libc::CMSG_FIRSTHDR(&msg);
            (*c).cmsg_level = libc::SOL_SOCKET;
            (*c).cmsg_type = libc::SCM_RIGHTS;
            (*c).cmsg_len = libc::CMSG_LEN(4) as _;
            std::ptr::write_unaligned(libc::CMSG_DATA(c).cast::<RawFd>(), fd.as_raw_fd());
        }
    }
    let n = unsafe { libc::sendmsg(s.as_raw_fd(), &msg, 0) };
    if n != HDR as isize {
        // ponytail: no partial-send loop. 16 bytes on a stream socket is one
        // write unless the peer is gone, and then the retry has nowhere to go.
        return Err(io::Error::last_os_error());
    }
    let mut w = s;
    w.write_all(key)?;
    w.write_all(meta)?;
    Ok(())
}

fn recv(s: &UnixStream) -> io::Result<(u8, String, Vec<u8>, Option<OwnedFd>)> {
    let mut h = [0u8; HDR];
    // cmsghdr requires native-word alignment on Linux (u8 arrays do not).
    // Receive a whole rights batch before rejecting extra descriptors. Linux
    // allows at most 253 rights per sendmsg; this also accommodates larger
    // batches on systems whose truncated-rights behavior differs.
    let mut cbuf = [0usize; 4096 / std::mem::size_of::<usize>()];
    let mut iov = libc::iovec {
        iov_base: h.as_mut_ptr().cast(),
        iov_len: HDR,
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.as_mut_ptr().cast();
    msg.msg_controllen = std::mem::size_of_val(&cbuf) as _;

    // Set CLOEXEC atomically with descriptor installation. Restoring a pane
    // can race a shell spawn on another thread in the receiving process.
    #[cfg(target_os = "linux")]
    let flags = libc::MSG_CMSG_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let flags = 0;
    let n = unsafe { libc::recvmsg(s.as_raw_fd(), &mut msg, flags) };
    if n == 0 {
        return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
    }
    if n < 0 {
        return Err(io::Error::last_os_error());
    }

    let mut descriptors = Vec::new();
    unsafe {
        let mut c = libc::CMSG_FIRSTHDR(&msg);
        while !c.is_null() {
            if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                // Darwin can retain the original cmsg_len when truncating.
                // Never read beyond the control bytes actually supplied.
                let offset = libc::CMSG_DATA(c) as usize - cbuf.as_ptr() as usize;
                let available = (msg.msg_controllen as usize)
                    .min(std::mem::size_of_val(&cbuf))
                    .saturating_sub(offset);
                let length = ((*c).cmsg_len as usize)
                    .saturating_sub(libc::CMSG_LEN(0) as usize)
                    .min(available);
                for index in 0..length / std::mem::size_of::<RawFd>() {
                    let raw =
                        std::ptr::read_unaligned(libc::CMSG_DATA(c).cast::<RawFd>().add(index));
                    descriptors.push(OwnedFd::from_raw_fd(raw));
                }
            }
            c = libc::CMSG_NXTHDR(&msg, c);
        }
    }
    // CMSG_SPACE(sizeof(fd)) can fit two descriptors on an aligned platform.
    // Own all delivered descriptors before validating, including malformed
    // messages, so the extra fd cannot leak into the keeper or an exec child.
    #[cfg(not(target_os = "linux"))]
    for descriptor in &descriptors {
        let flags = unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_GETFD) };
        if flags < 0
            || unsafe {
                libc::fcntl(
                    descriptor.as_raw_fd(),
                    libc::F_SETFD,
                    flags | libc::FD_CLOEXEC,
                )
            } < 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    if msg.msg_flags & libc::MSG_CTRUNC != 0 {
        return Err(other("ancillary data truncated"));
    }
    if descriptors.len() > 1 {
        return Err(other("multiple descriptors in one frame"));
    }
    let fd = descriptors.pop();
    if n != HDR as isize || &h[..4] != MAGIC {
        return Err(other("bad frame"));
    }

    let klen = u32::from_le_bytes(h[8..12].try_into().unwrap()) as usize;
    let mlen = u32::from_le_bytes(h[12..16].try_into().unwrap()) as usize;
    if klen > 4096 || mlen > VNC_META_LIMIT {
        return Err(other("frame too long"));
    }
    let mut r = s;
    let mut key = vec![0u8; klen];
    r.read_exact(&mut key)?;
    if mlen > meta_limit(&key) {
        return Err(other("frame too long"));
    }
    let mut meta = vec![0u8; mlen];
    r.read_exact(&mut meta)?;
    Ok((h[4], String::from_utf8_lossy(&key).into_owned(), meta, fd))
}

// -------------------------------------------------------------- the client

/// The herd's one long-lived connection. Dropping it orphans everything kept
/// over it, which is exactly what a crash does.
pub struct Keeper {
    sock: Mutex<UnixStream>,
}

impl Keeper {
    /// Connect to a keeper that is already running, or nothing.
    pub fn connect() -> io::Result<Self> {
        let sock = connect_socket()?;
        // A wedged keeper must not hang the caller — every call is fail-soft,
        // and the write half needs the bound as much as the read half: a
        // keeper that stopped reading blocks `write_all` for good.
        sock.set_read_timeout(Some(std::time::Duration::from_secs(2)))?;
        sock.set_write_timeout(Some(std::time::Duration::from_secs(2)))?;
        Ok(Self {
            sock: Mutex::new(sock),
        })
    }

    /// Connect, or start the daemon from `exe_dir` and connect to that.
    pub fn connect_or_spawn(exe_dir: &std::path::Path) -> io::Result<Self> {
        if let Ok(k) = Self::connect() {
            return Ok(k);
        }
        let mut cmd = std::process::Command::new(exe_dir.join("aih-fdkeeper"));
        cmd.arg(validated_socket_path()?)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        unsafe {
            use std::os::unix::process::CommandExt as _;
            // setsid, so ⌘Q and any process-group kill aimed at the herd leaves
            // the one process the panes depend on alone.
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
        let mut child = cmd.spawn()?;
        // A freshly installed binary binds about a second into its first exec
        // (macOS validates it on first launch); 0.5 s here lost every park
        // right after an update.
        let mut last = None;
        for _ in 0..1000 {
            match Self::connect() {
                Ok(k) => {
                    let _ = child.try_wait();
                    return Ok(k);
                }
                Err(e) => last = Some(e),
            }
            if let Ok(Some(status)) = child.try_wait() {
                return Err(other(format!("keeper exited at startup: {status}")));
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        Err(other(format!(
            "keeper did not come up in 5s (last connect error: {})",
            last.map(|e| e.to_string()).unwrap_or_default()
        )))
    }

    fn call(
        &self,
        op: u8,
        key: &str,
        meta: &[u8],
        fd: Option<BorrowedFd>,
    ) -> io::Result<(String, Vec<u8>, Option<OwnedFd>)> {
        let sock = self.sock.lock().unwrap();
        send(&sock, op, key.as_bytes(), meta, fd)?;
        let (op, key, meta, fd) = recv(&sock)?;
        if op == OP_ERR {
            return Err(other(String::from_utf8_lossy(&meta).into_owned()));
        }
        if op != OP_OK {
            return Err(other("unexpected reply"));
        }
        Ok((key, meta, fd))
    }

    /// Park a copy of `fd`. Returns the key, which is the slave path the
    /// keeper read off the fd itself.
    pub fn keep(&self, fd: BorrowedFd, meta: &[u8]) -> io::Result<String> {
        Ok(self.call(OP_KEEP, "", meta, Some(fd))?.0)
    }

    /// Park a copy of an fd that is not a pty — a socket — under `key`. Unlike
    /// a pty, it is closed once it has sat orphaned for [`socket_ttl`]: nothing
    /// reads it while parked, and the peer would otherwise wait on it forever.
    pub fn keep_as(&self, key: &str, fd: BorrowedFd, meta: &[u8]) -> io::Result<()> {
        self.call(OP_KEEP, key, meta, Some(fd)).map(|_| ())
    }

    /// Park a copy of an fd under `key` for as long as it takes a herd to
    /// claim it back: no TTL.
    pub fn keep_pinned(&self, key: &str, fd: BorrowedFd, meta: &[u8]) -> io::Result<()> {
        self.call(OP_KEEP_PINNED, key, meta, Some(fd)).map(|_| ())
    }

    /// Take a copy back. Only an orphan — one whose keeper died — is served.
    pub fn take(&self, key: &str) -> io::Result<(OwnedFd, Vec<u8>)> {
        let (_, meta, fd) = self.call(OP_TAKE, key, &[], None)?;
        Ok((fd.ok_or_else(|| other("no fd in reply"))?, meta))
    }

    /// Atomically reserve a complete orphaned resource inventory. Metadata is
    /// compared before any owner changes, so a stale checkpoint cannot claim a
    /// subset of a newer herd's resources.
    pub fn claim(&self, entries: &[(String, Vec<u8>)]) -> io::Result<()> {
        self.call(OP_CLAIM, "", &inventory_wire(entries)?, None)
            .map(|_| ())
    }

    /// Retrieve one fd from a group reserved by this connection. The keeper
    /// retains its copy until the caller completes adoption and releases it.
    pub fn take_claimed(&self, key: &str) -> io::Result<OwnedFd> {
        self.call(OP_TAKE_CLAIMED, key, &[], None)?
            .2
            .ok_or_else(|| other("no fd in reply"))
    }

    /// Roll back a failed adoption; the entire inventory becomes orphaned again.
    pub fn unclaim(&self, keys: &[String]) -> io::Result<()> {
        let entries: Vec<_> = keys.iter().map(|key| (key.clone(), Vec::new())).collect();
        self.call(OP_UNCLAIM, "", &inventory_wire(&entries)?, None)
            .map(|_| ())
    }

    /// Keys nobody is holding a connection for, among those kept with this
    /// `tag`. One keeper serves every herd on the box, and a scratch herd's
    /// dead shells are not the real one's to adopt.
    pub fn orphans(&self, tag: &str) -> io::Result<Vec<String>> {
        let (_, meta, _) = self.call(OP_ORPHANS, tag, &[], None)?;
        Ok(String::from_utf8_lossy(&meta)
            .lines()
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect())
    }

    /// Let go of the connection, which orphans everything kept over it — the
    /// herd saying "I am going" rather than waiting to be noticed.
    pub fn disconnect(&self) {
        let _ = self.sock.lock().unwrap().shutdown(std::net::Shutdown::Both);
    }

    /// Let the pty go. The last reference closing is what SIGHUPs the child,
    /// so this is also how a clean shutdown keeps behaving like it always did.
    pub fn release(&self, key: &str) -> io::Result<()> {
        self.call(OP_RELEASE, key, &[], None).map(|_| ())
    }
}

fn inventory_wire(entries: &[(String, Vec<u8>)]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    for (key, meta) in entries {
        if key.is_empty() || key.as_bytes().contains(&0) || meta.contains(&0) {
            return Err(other("invalid resource inventory"));
        }
        out.extend_from_slice(key.as_bytes());
        out.push(0);
        out.extend_from_slice(meta);
        out.push(0);
    }
    if out.len() > 1 << 20 {
        return Err(other("resource inventory too large"));
    }
    Ok(out)
}

fn parse_inventory(bytes: &[u8]) -> io::Result<Vec<(String, Vec<u8>)>> {
    let mut result = Vec::new();
    let mut chunks = bytes.split(|b| *b == 0);
    loop {
        let Some(key) = chunks.next() else { break };
        if key.is_empty() {
            if chunks.next().is_none() {
                break;
            }
            return Err(other("empty resource key"));
        }
        let meta = chunks
            .next()
            .ok_or_else(|| other("truncated resource inventory"))?;
        result.push((
            String::from_utf8(key.to_vec()).map_err(io::Error::other)?,
            meta.to_vec(),
        ));
    }
    Ok(result)
}

// -------------------------------------------------------------- the daemon

struct Entry {
    fd: OwnedFd,
    meta: Vec<u8>,
    owner: Option<u64>,
    /// Set for an expiring entry once its owner goes; `None` means it never expires.
    expires: Option<Instant>,
    /// A socket a peer is waiting on: closed [`socket_ttl`] after its owner
    /// goes. False for ptys and pinned entries, which wait for a herd.
    expiring: bool,
}

/// How long an orphaned socket is held. `AIH_FDKEEPER_SOCKET_TTL_MS` is for a test rig.
pub fn socket_ttl() -> Duration {
    std::env::var("AIH_FDKEEPER_SOCKET_TTL_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .map(Duration::from_millis)
        .unwrap_or(Duration::from_secs(120))
}

/// Everything `id` owned is orphaned by its connection's death.
fn orphan_owned(map: &mut HashMap<String, Entry>, id: u64, ttl: Duration) {
    for e in map.values_mut() {
        if e.owner == Some(id) {
            e.owner = None;
            if e.expiring {
                e.expires = Some(Instant::now() + ttl);
            }
        }
    }
}

type State = Mutex<HashMap<String, Entry>>;

/// Serve until the listener dies. One thread per connection; the map is the
/// whole of the state and every hold is short.
pub fn serve(listener: UnixListener) -> ! {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let state: &'static State = Box::leak(Box::new(Mutex::new(HashMap::new())));
    let ttl = socket_ttl();
    std::thread::spawn(move || loop {
        std::thread::sleep((ttl / 4).clamp(Duration::from_millis(10), Duration::from_secs(5)));
        let now = Instant::now();
        state
            .lock()
            .unwrap()
            .retain(|_, e| e.expires.is_none_or(|t| t > now));
    });
    for conn in listener.incoming() {
        let Ok(conn) = conn else { continue };
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        std::thread::spawn(move || {
            serve_conn(&conn, id, state);
            orphan_owned(&mut state.lock().unwrap(), id, ttl);
        });
    }
    std::process::exit(0)
}

fn serve_conn(s: &UnixStream, id: u64, state: &State) {
    loop {
        let Ok((op, key, meta, fd)) = recv(s) else {
            return;
        };
        match handle(op, &key, meta, fd, id, state) {
            Ok((key, meta, fd)) => {
                if send(
                    s,
                    OP_OK,
                    key.as_bytes(),
                    &meta,
                    fd.as_ref().map(OwnedFd::as_fd),
                )
                .is_err()
                {
                    return;
                }
            }
            Err(e) => {
                if send(s, OP_ERR, b"", e.to_string().as_bytes(), None).is_err() {
                    return;
                }
            }
        }
    }
}

fn handle(
    op: u8,
    key: &str,
    meta: Vec<u8>,
    fd: Option<OwnedFd>,
    id: u64,
    state: &State,
) -> io::Result<(String, Vec<u8>, Option<OwnedFd>)> {
    // Held across the ptsname call on purpose: it returns a static buffer and
    // this daemon is a thread per connection.
    let mut map = state.lock().unwrap();
    match op {
        OP_KEEP | OP_KEEP_PINNED => {
            let fd = fd.ok_or_else(|| other("keep without an fd"))?;
            let keyed = !key.is_empty();
            if op == OP_KEEP_PINNED && !keyed {
                return Err(other("pinned keep needs a key"));
            }
            let expiring = keyed && op == OP_KEEP;
            let name = if keyed {
                key.to_string()
            } else {
                ptsname(fd.as_raw_fd())?
            };
            // Unreachable while only one herd spawns onto a pty, but the rule
            // is the same as `take`'s: a live connection's pane is not
            // another's to claim.
            if matches!(map.get(&name), Some(e) if e.owner.is_some() && e.owner != Some(id)) {
                return Err(other("still held"));
            }
            map.insert(
                name.clone(),
                Entry {
                    fd,
                    meta,
                    owner: Some(id),
                    expires: None,
                    expiring,
                },
            );
            Ok((name, Vec::new(), None))
        }
        OP_TAKE => {
            let e = map.get_mut(key).ok_or_else(|| other("no such key"))?;
            if e.owner.is_some() {
                return Err(other("still held"));
            }
            // The entry keeps its own fd — the keeper staying a reference is
            // the whole point — so the taker gets a dup of it.
            let copy = e.fd.try_clone()?;
            e.owner = Some(id);
            e.expires = None;
            Ok((key.to_string(), e.meta.clone(), Some(copy)))
        }
        OP_CLAIM => {
            let inventory = parse_inventory(&meta)?;
            if inventory.is_empty() {
                return Err(other("empty resource inventory"));
            }
            let mut seen = std::collections::HashSet::new();
            for (key, expected) in &inventory {
                if !seen.insert(key) {
                    return Err(other("duplicate resource key"));
                }
                let e = map
                    .get(key)
                    .ok_or_else(|| other(format!("missing resource {key}")))?;
                if e.owner.is_some() || e.meta != *expected {
                    return Err(other(format!("resource unavailable or mismatched: {key}")));
                }
            }
            for (key, _) in inventory {
                let e = map.get_mut(&key).unwrap();
                e.owner = Some(id);
                e.expires = None;
            }
            Ok((String::new(), Vec::new(), None))
        }
        OP_TAKE_CLAIMED => {
            let e = map.get(key).ok_or_else(|| other("no such key"))?;
            if e.owner != Some(id) {
                return Err(other("resource not claimed by caller"));
            }
            Ok((key.to_string(), e.meta.clone(), Some(e.fd.try_clone()?)))
        }
        OP_UNCLAIM => {
            let inventory = parse_inventory(&meta)?;
            for (key, _) in &inventory {
                if map.get(key).is_none_or(|e| e.owner != Some(id)) {
                    return Err(other(format!("resource not owned: {key}")));
                }
            }
            for (key, _) in inventory {
                let e = map.get_mut(&key).unwrap();
                e.owner = None;
                if e.expiring {
                    e.expires = Some(Instant::now() + socket_ttl());
                }
            }
            Ok((String::new(), Vec::new(), None))
        }
        OP_ORPHANS => {
            // The tag is the caller's own line in `meta`; an empty one asks
            // for everything, which is what a person debugging wants.
            let mut keys: Vec<&str> = map
                .iter()
                .filter(|(_, e)| e.owner.is_none())
                .filter(|(_, e)| key.is_empty() || tagged(&e.meta) == key)
                .map(|(k, _)| k.as_str())
                .collect();
            keys.sort_unstable();
            Ok((String::new(), keys.join("\n").into_bytes(), None))
        }
        OP_RELEASE => {
            if map.get(key).is_some_and(|e| e.owner != Some(id)) {
                return Err(other("resource not owned by caller"));
            }
            map.remove(key);
            Ok((key.to_string(), Vec::new(), None))
        }
        _ => Err(other("unknown op")),
    }
}

/// The second line of `meta`, which is whichever herd parked the pane.
fn tagged(meta: &[u8]) -> &str {
    std::str::from_utf8(meta)
        .unwrap_or_default()
        .lines()
        .nth(1)
        .unwrap_or_default()
}

fn ptsname(fd: RawFd) -> io::Result<String> {
    let p = unsafe { libc::ptsname(fd) };
    if p.is_null() {
        return Err(other("not a pty master"));
    }
    Ok(unsafe { std::ffi::CStr::from_ptr(p) }
        .to_string_lossy()
        .into_owned())
}

#[cfg(test)]
mod wire_tests {
    use super::*;

    #[test]
    fn received_descriptors_are_close_on_exec() {
        let (writer, reader) = UnixStream::pair().unwrap();
        let (passed, _peer) = UnixStream::pair().unwrap();
        send(&writer, OP_KEEP, b"fixture", &[], Some(passed.as_fd())).unwrap();
        let (_, _, _, descriptor) = recv(&reader).unwrap();
        let descriptor = descriptor.unwrap();
        let flags = unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_GETFD) };
        assert!(flags >= 0 && flags & libc::FD_CLOEXEC != 0);
    }

    #[test]
    fn unexpected_extra_descriptors_are_all_closed() {
        for count in [2usize, 20] {
            let (writer, reader) = UnixStream::pair().unwrap();
            let (passed, mut peer) = UnixStream::pair().unwrap();
            peer.set_read_timeout(Some(Duration::from_millis(200)))
                .unwrap();
            let mut header = [0u8; HDR];
            header[..4].copy_from_slice(MAGIC);
            header[4] = OP_KEEP;
            let mut iov = libc::iovec {
                iov_base: header.as_mut_ptr().cast(),
                iov_len: HDR,
            };
            let mut ancillary = [0usize; 32];
            let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
            message.msg_iov = &mut iov;
            message.msg_iovlen = 1;
            message.msg_control = ancillary.as_mut_ptr().cast();
            message.msg_controllen = unsafe { libc::CMSG_SPACE((count * 4) as _) } as _;
            unsafe {
                let control = libc::CMSG_FIRSTHDR(&message);
                (*control).cmsg_level = libc::SOL_SOCKET;
                (*control).cmsg_type = libc::SCM_RIGHTS;
                (*control).cmsg_len = libc::CMSG_LEN((count * 4) as _) as _;
                let data = libc::CMSG_DATA(control).cast::<RawFd>();
                for index in 0..count {
                    std::ptr::write_unaligned(data.add(index), passed.as_raw_fd());
                }
                assert_eq!(libc::sendmsg(writer.as_raw_fd(), &message, 0), HDR as isize);
            }
            drop(passed);
            assert!(recv(&reader).is_err());
            // EOF proves neither received duplicate remains open; checking only
            // the returned error would miss the aligned ancillary-buffer leak.
            assert_eq!(peer.read(&mut [0u8; 1]).unwrap(), 0);
        }
    }

    #[test]
    fn metadata_limits_are_specific_to_vnc() {
        let (writer, _reader) = UnixStream::pair().unwrap();
        assert!(send(
            &writer,
            OP_KEEP,
            b"sock:test",
            &vec![0; (1 << 20) + 1],
            None
        )
        .is_err());
        assert!(send(
            &writer,
            OP_KEEP,
            b"vnc:test",
            &vec![0; VNC_META_LIMIT + 1],
            None
        )
        .is_err());
    }

    #[test]
    fn pinned_keys_never_expire_when_orphaned() {
        let state = Mutex::new(HashMap::new());
        for (op, key) in [
            (OP_KEEP_PINNED, "ssh:s:0:pty"),
            (OP_KEEP_PINNED, "ssh:s:1:input"),
            (OP_KEEP, "vnc:1"),
            (OP_KEEP, "sock:x"),
        ] {
            let (fd, _peer) = UnixStream::pair().unwrap();
            handle(op, key, b"ssh-meta".to_vec(), Some(fd.into()), 1, &state).unwrap();
        }
        orphan_owned(&mut state.lock().unwrap(), 1, Duration::from_secs(0));
        let map = state.lock().unwrap();
        for key in ["ssh:s:0:pty", "ssh:s:1:input"] {
            assert!(map[key].expires.is_none(), "{key} must never expire");
        }
        for key in ["vnc:1", "sock:x"] {
            assert!(map[key].expires.is_some(), "{key} must expire");
        }
    }

    #[test]
    fn inventory_claim_is_all_or_nothing_and_can_be_retried() {
        let state = Mutex::new(HashMap::new());
        for key in ["a", "b"] {
            let (fd, _peer) = UnixStream::pair().unwrap();
            handle(
                OP_KEEP,
                key,
                b"ssh-meta".to_vec(),
                Some(fd.into()),
                1,
                &state,
            )
            .unwrap();
        }
        for entry in state.lock().unwrap().values_mut() {
            entry.owner = None;
        }
        let bad = inventory_wire(&[
            ("a".into(), b"ssh-meta".to_vec()),
            ("b".into(), b"wrong".to_vec()),
        ])
        .unwrap();
        assert!(handle(OP_CLAIM, "", bad, None, 2, &state).is_err());
        assert!(state.lock().unwrap().values().all(|e| e.owner.is_none()));

        let keys = vec!["a".to_string(), "b".to_string()];
        let good = inventory_wire(
            &keys
                .iter()
                .map(|k| (k.clone(), b"ssh-meta".to_vec()))
                .collect::<Vec<_>>(),
        )
        .unwrap();
        handle(OP_CLAIM, "", good, None, 2, &state).unwrap();
        assert!(handle(OP_TAKE_CLAIMED, "a", Vec::new(), None, 3, &state).is_err());
        assert!(handle(OP_RELEASE, "a", Vec::new(), None, 3, &state).is_err());
        assert!(handle(OP_TAKE_CLAIMED, "a", Vec::new(), None, 2, &state)
            .unwrap()
            .2
            .is_some());
        let undo = inventory_wire(
            &keys
                .iter()
                .map(|k| (k.clone(), Vec::new()))
                .collect::<Vec<_>>(),
        )
        .unwrap();
        handle(OP_UNCLAIM, "", undo, None, 2, &state).unwrap();
        assert!(state.lock().unwrap().values().all(|e| e.owner.is_none()));
    }
}
