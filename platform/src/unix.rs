//! Shared herd/keeper paths and durable private records. No desktop dependencies.
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

pub fn home() -> io::Result<PathBuf> {
    if let Some(home) = std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
    {
        return Ok(home);
    }
    // getpwuid_r: do not share libc's global passwd buffer across threads.
    let mut size = 4096;
    loop {
        let mut buf = vec![0u8; size];
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result = std::ptr::null_mut();
        let rc = unsafe {
            libc::getpwuid_r(
                libc::geteuid(),
                &mut pwd,
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE && size < 1024 * 1024 {
            size *= 2;
            continue;
        }
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
        if result.is_null() || pwd.pw_dir.is_null() {
            return Err(io::Error::other(
                "HOME is absent and account has no home directory",
            ));
        }
        use std::os::unix::ffi::OsStrExt;
        let p = PathBuf::from(std::ffi::OsStr::from_bytes(
            unsafe { std::ffi::CStr::from_ptr(pwd.pw_dir) }.to_bytes(),
        ));
        return if p.is_absolute() {
            Ok(p)
        } else {
            Err(io::Error::other("account home must be absolute"))
        };
    }
}

#[derive(Clone, Copy)]
pub enum Root {
    Config,
    Data,
    State,
    Cache,
}

pub fn root(kind: Root) -> PathBuf {
    root_result(kind).unwrap_or_else(|e| panic!("cannot resolve aiherd paths: {e}"))
}

fn root_result(kind: Root) -> io::Result<PathBuf> {
    // Isolated draft herds and test rigs must not share the user's app state.
    if let Some(value) = std::env::var_os("AIHERD_ROOT_DIR") {
        let path = PathBuf::from(value);
        if !path.is_absolute() {
            return Err(io::Error::other("AIHERD_ROOT_DIR must be an absolute path"));
        }
        private_dir(&path)?;
        return Ok(path);
    }
    #[cfg(target_os = "macos")]
    let path = {
        let _ = kind;
        home()?.join("Library/Application Support/aiherd")
    };
    #[cfg(not(target_os = "macos"))]
    let path = {
        let (var, fallback) = match kind {
            Root::Config => ("XDG_CONFIG_HOME", ".config"),
            Root::Data => ("XDG_DATA_HOME", ".local/share"),
            Root::State => ("XDG_STATE_HOME", ".local/state"),
            Root::Cache => ("XDG_CACHE_HOME", ".cache"),
        };
        std::env::var_os(var)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .unwrap_or(home()?.join(fallback))
            .join("aiherd")
    };
    #[cfg(not(target_os = "macos"))]
    private_dir(&path)?;
    Ok(path)
}

pub fn root_checked(kind: Root) -> io::Result<PathBuf> {
    root_result(kind)
}

/// Create only private directories; refuse a symlink at the security boundary.
/// Existing user-owned private directories are accepted; permissions are never
/// loosened. The caller chooses the boundary (the app directory, not HOME).
pub fn private_dir(path: &Path) -> io::Result<()> {
    if !path.is_absolute() {
        return Err(io::Error::other("private path must be absolute"));
    }
    #[cfg(target_os = "linux")]
    for ancestor in path.ancestors() {
        if let Ok(m) = fs::symlink_metadata(ancestor) {
            if m.file_type().is_symlink() {
                return Err(io::Error::other(
                    "private directory has a symlink component",
                ));
            }
        }
    }
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true).mode(0o700);
    builder.create(path)?;
    validate_private_dir(path)
}

pub fn validate_private_dir(path: &Path) -> io::Result<()> {
    let m = fs::symlink_metadata(path)?;
    #[cfg(target_os = "linux")]
    validate_private_ancestors(path)?;
    if !path.is_absolute()
        || !m.is_dir()
        || m.file_type().is_symlink()
        || m.uid() != unsafe { libc::geteuid() }
        || m.mode() & 0o077 != 0
    {
        return Err(io::Error::other(format!(
            "{} must be an absolute, user-owned directory with mode 0700, not a symlink",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn validate_private_ancestors(path: &Path) -> io::Result<()> {
    let uid = unsafe { libc::geteuid() };
    for ancestor in path.ancestors() {
        let metadata = fs::symlink_metadata(ancestor)?;
        if metadata.file_type().is_symlink() {
            return Err(io::Error::other(format!(
                "{} has a symlink component",
                path.display()
            )));
        }
        // A private leaf can still be renamed by someone who controls an
        // ancestor. A trusted sticky directory (notably /tmp) protects entries
        // owned by this user; a writable non-sticky directory does not.
        if (metadata.uid() != 0 && metadata.uid() != uid)
            || (metadata.mode() & 0o022 != 0 && metadata.mode() & libc::S_ISVTX == 0)
        {
            return Err(io::Error::other(format!(
                "{} permits replacement of the private directory",
                ancestor.display()
            )));
        }
    }
    Ok(())
}

/// Reserve an unauthenticated local endpoint without deleting other file types
/// or blocking on a live server whose connection backlog is full.
pub fn bind_private_unix(path: &Path) -> io::Result<std::os::unix::net::UnixListener> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("socket has no parent"))?;
    private_dir(parent)?;
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if !metadata.file_type().is_socket()
                || metadata.uid() != unsafe { libc::geteuid() }
                || metadata.nlink() != 1
            {
                return Err(io::Error::other(
                    "existing endpoint is not a user-owned socket",
                ));
            }
            #[cfg(target_os = "linux")]
            let flags = libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
            #[cfg(not(target_os = "linux"))]
            let flags = libc::SOCK_STREAM;
            let socket = unsafe { libc::socket(libc::AF_UNIX, flags, 0) };
            if socket < 0 {
                return Err(io::Error::last_os_error());
            }
            use std::os::fd::{FromRawFd, OwnedFd};
            let socket = unsafe { OwnedFd::from_raw_fd(socket) };
            let flags = unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_GETFL) };
            if flags < 0
                || unsafe {
                    libc::fcntl(socket.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK)
                } < 0
                || unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0
            {
                return Err(io::Error::last_os_error());
            }
            use std::os::unix::ffi::OsStrExt;
            let bytes = path.as_os_str().as_bytes();
            let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
            if bytes.len() >= address.sun_path.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "socket path is too long",
                ));
            }
            address.sun_family = libc::AF_UNIX as _;
            #[cfg(any(
                target_os = "macos",
                target_os = "ios",
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "netbsd",
                target_os = "dragonfly"
            ))]
            {
                address.sun_len = std::mem::size_of_val(&address) as _;
            }
            for (slot, byte) in address.sun_path.iter_mut().zip(bytes) {
                *slot = *byte as _;
            }
            let result = unsafe {
                libc::connect(
                    socket.as_raw_fd(),
                    (&address as *const libc::sockaddr_un).cast(),
                    std::mem::size_of_val(&address) as _,
                )
            };
            let error = io::Error::last_os_error();
            // EAGAIN/EINPROGRESS also mean a live, saturated endpoint. Only a
            // definite refused connection establishes a stale socket.
            if result == 0 || error.raw_os_error() != Some(libc::ECONNREFUSED) {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "another server owns the socket",
                ));
            }
            let current = fs::symlink_metadata(path)?;
            if current.dev() != metadata.dev() || current.ino() != metadata.ino() {
                return Err(io::Error::other(
                    "socket changed during stale endpoint check",
                ));
            }
            fs::remove_file(path)?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let listener = std::os::unix::net::UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

pub fn runtime_dir() -> io::Result<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        let mut buf = vec![0u8; 4096];
        let n = unsafe {
            libc::confstr(
                libc::_CS_DARWIN_USER_TEMP_DIR,
                buf.as_mut_ptr().cast(),
                buf.len(),
            )
        };
        if n == 0 || n > buf.len() {
            return Err(io::Error::other(
                "cannot resolve Darwin user temporary directory",
            ));
        }
        buf.truncate(n - 1);
        Ok(PathBuf::from(String::from_utf8_lossy(&buf).into_owned()))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let (path, create) = linux_runtime_path();
        prepare_runtime_dir(&path, create).map_err(|e| {
            io::Error::other(format!("unsafe/missing runtime directory {}: {e}; set XDG_RUNTIME_DIR to a private directory or use an explicit socket", path.display()))
        })?;
        Ok(path)
    }
}

/// Path selection is side-effect free so CLI help and explicit overrides work
/// without a login session. Validate with `runtime_dir` before using defaults.
#[cfg(target_os = "linux")]
pub fn runtime_candidate() -> PathBuf {
    linux_runtime_path().0
}

#[cfg(target_os = "linux")]
fn linux_runtime_path() -> (PathBuf, bool) {
    let uid = unsafe { libc::geteuid() };
    select_runtime_path(
        std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from),
        PathBuf::from(format!("/run/user/{uid}")),
        PathBuf::from(format!("/tmp/aiherd-{uid}")),
    )
}

#[cfg(target_os = "linux")]
fn select_runtime_path(
    configured: Option<PathBuf>,
    session: PathBuf,
    fallback: PathBuf,
) -> (PathBuf, bool) {
    if let Some(path) = configured.filter(|p| !p.as_os_str().is_empty()) {
        return (path, false);
    }
    match fs::symlink_metadata(&session) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => (fallback, true),
        _ => (session, false),
    }
}

#[cfg(target_os = "linux")]
fn prepare_runtime_dir(path: &Path, create: bool) -> io::Result<()> {
    if create {
        // Validate /tmp before creating the private leaf. Concurrent processes
        // can choose the same path and reuse it after validating its ownership.
        let parent = path
            .parent()
            .ok_or_else(|| io::Error::other("runtime directory has no parent"))?;
        validate_private_ancestors(parent)?;
        match fs::DirBuilder::new().mode(0o700).create(path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    validate_private_dir(path)
}

pub struct Lock(File);
impl Lock {
    pub fn acquire(path: &Path) -> io::Result<Self> {
        Self::acquire_with(path, libc::LOCK_EX)
    }

    /// Hold an identity for a process lifetime without waiting for another
    /// instance to exit. Uses the same private-file checks as blocking locks.
    pub fn try_acquire(path: &Path) -> io::Result<Self> {
        Self::acquire_with(path, libc::LOCK_EX | libc::LOCK_NB)
    }

    fn acquire_with(path: &Path, operation: libc::c_int) -> io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        check_file(&file)?;
        loop {
            if unsafe { libc::flock(file.as_raw_fd(), operation) } == 0 {
                return Ok(Self(file));
            }
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        }
    }
}
impl Drop for Lock {
    fn drop(&mut self) {
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn check_file(f: &File) -> io::Result<()> {
    let m = f.metadata()?;
    if !m.is_file()
        || m.uid() != unsafe { libc::geteuid() }
        || m.mode() & 0o077 != 0
        || m.nlink() != 1
    {
        return Err(io::Error::other(
            "private record must be a user-owned regular 0600 file with one link",
        ));
    }
    Ok(())
}

pub fn read_private(path: &Path) -> io::Result<Vec<u8>> {
    read_private_bounded(path, usize::MAX)
}

/// Preserve private-file checks while bounding allocation, including a file
/// that grows between the metadata check and the read.
pub fn read_private_bounded(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    use std::io::Read;
    let f = open_private_bounded(path, limit as u64)?;
    let mut bytes = Vec::new();
    f.take((limit as u64).saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(io::Error::other("private record exceeds byte limit"));
    }
    Ok(bytes)
}

/// Open a private regular file for bounded streaming. NONBLOCK prevents a
/// substituted FIFO from blocking before the regular-file check can reject it.
pub fn open_private_bounded(path: &Path, limit: u64) -> io::Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)?;
    check_file(&f)?;
    if f.metadata()?.len() > limit {
        return Err(io::Error::other("private record exceeds byte limit"));
    }
    Ok(f)
}

// Not private_dir: macOS state roots older than it are 0750/0755 and are kept that way.
#[cfg(target_os = "macos")]
fn record_dir(dir: &Path) -> io::Result<()> {
    if !dir.is_absolute() {
        return Err(io::Error::other("private path must be absolute"));
    }
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    let m = fs::symlink_metadata(dir)?;
    if !m.is_dir() || m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o022 != 0 {
        return Err(io::Error::other(format!(
            "{} must be a user-owned directory not writable by others, not a symlink",
            dir.display()
        )));
    }
    Ok(())
}
#[cfg(not(target_os = "macos"))]
use private_dir as record_dir;

pub fn atomic_write(path: &Path, data: &[u8]) -> io::Result<()> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SERIAL: AtomicU64 = AtomicU64::new(0);
    let dir = path
        .parent()
        .ok_or_else(|| io::Error::other("record has no parent"))?;
    record_dir(dir)?;
    if path.symlink_metadata().is_ok() {
        read_private(path)?;
    }
    let tmp = dir.join(format!(
        ".aih-{}-{}.tmp",
        std::process::id(),
        SERIAL.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        fs::rename(&tmp, path)?;
        File::open(dir)?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Credential, CredentialStore, SequenceIssuer};
    #[test]
    fn draft_state_root_is_private_and_rejects_relative_paths() {
        if std::env::var_os("AIHERD_ROOT_PROBE").is_some() {
            let expected = PathBuf::from(std::env::var_os("AIHERD_ROOT_DIR").unwrap());
            if expected.is_absolute() {
                for kind in [Root::Config, Root::Data, Root::State, Root::Cache] {
                    assert_eq!(root_result(kind).unwrap(), expected);
                }
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(
                    fs::metadata(expected).unwrap().permissions().mode() & 0o777,
                    0o700
                );
            } else {
                assert!(root_result(Root::Config).is_err());
            }
            return;
        }
        // Environment overrides are tested in child processes so concurrent
        // tests cannot accidentally read the draft directory.
        for path in [temp().join("draft"), PathBuf::from("relative-draft")] {
            let result = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "unix::tests::draft_state_root_is_private_and_rejects_relative_paths",
                ])
                .env("AIHERD_ROOT_PROBE", "1")
                .env("AIHERD_ROOT_DIR", path)
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
        }
    }
    #[test]
    fn bounded_private_reads_enforce_size_and_file_type() {
        let path = temp().join("bounded.json");
        atomic_write(&path, b"1234").unwrap();
        assert_eq!(read_private_bounded(&path, 4).unwrap(), b"1234");
        assert!(read_private_bounded(&path, 3).is_err());
        let fifo = path.with_extension("fifo");
        use std::os::unix::ffi::OsStrExt;
        let name = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        assert!(open_private_bounded(&fifo, 4).is_err());
    }
    #[test]
    fn signing_sequences_survive_restart_and_clock_rollback_and_fence_old_issuers() {
        let path = temp().join("sequence.json");
        let old = SequenceIssuer::start(path.clone()).unwrap();
        assert_eq!(old.next(100).unwrap(), 100);
        assert_eq!(old.next(99).unwrap(), 101);
        let new = SequenceIssuer::start(path.clone()).unwrap();
        assert!(old.next(1000).is_err());
        assert_eq!(new.next(1).unwrap(), 102);
        atomic_write(&path, b"broken").unwrap();
        assert!(new.next(1).is_err());
        assert!(SequenceIssuer::start(path).is_err());
    }

    #[test]
    fn parallel_signers_get_distinct_persisted_sequences() {
        let issuer =
            std::sync::Arc::new(SequenceIssuer::start(temp().join("sequence.json")).unwrap());
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let issuer = issuer.clone();
                std::thread::spawn(move || issuer.next(0).unwrap())
            })
            .collect();
        let mut sequences: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
        sequences.sort();
        assert_eq!(sequences, (1..=8).collect::<Vec<_>>());
    }

    fn temp() -> PathBuf {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!(
            "aih-platform-{}-{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        private_dir(&p).unwrap();
        p
    }
    #[test]
    fn records_survive_reopen_and_concurrent_rekeys() {
        let dir = temp();
        let path = dir.join("credentials.json");
        let threads: Vec<_> = (0..12)
            .map(|i| {
                let path = path.clone();
                std::thread::spawn(move || {
                    let s = CredentialStore::new(path);
                    for j in 0..4 {
                        s.put(
                            &i.to_string(),
                            Credential {
                                id: i.to_string(),
                                secret: j.to_string(),
                            },
                        )
                        .unwrap();
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        let s = CredentialStore::new(path);
        assert_eq!(s.list().unwrap().len(), 12);
        assert_eq!(s.get("0").unwrap().unwrap().secret, "3");
        s.remove("0").unwrap();
        assert!(s.get("0").unwrap().is_none());
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn unsafe_runtime_and_record_paths_are_rejected() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = temp();
        let link = dir.with_extension("link");
        symlink(&dir, &link).unwrap();
        assert!(validate_private_dir(&link).is_err());
        fs::remove_file(&link).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(validate_private_dir(&dir).is_err());
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.join("credentials.json");
        atomic_write(&path, b"invalid").unwrap();
        assert!(CredentialStore::new(path).get("x").is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn missing_session_runtime_uses_a_private_fallback() {
        let root = temp();
        let session = root.join("session");
        let fallback = root.join("fallback");
        let (path, create) = select_runtime_path(None, session.clone(), fallback.clone());
        assert_eq!(path, fallback);
        assert!(
            !path.exists(),
            "path selection must leave help and probes read-only"
        );
        prepare_runtime_dir(&path, create).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o700);
        prepare_runtime_dir(&path, create).unwrap();

        private_dir(&session).unwrap();
        let (path, create) = select_runtime_path(None, session.clone(), fallback);
        assert_eq!(path, session);
        assert!(!create);
        prepare_runtime_dir(&path, create).unwrap();
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn explicit_and_unsafe_runtime_paths_still_fail_validation() {
        use std::os::unix::fs::symlink;

        let root = temp();
        let configured = root.join("configured");
        let session = root.join("session");
        let fallback = root.join("fallback");
        let (path, create) =
            select_runtime_path(Some(configured.clone()), session.clone(), fallback.clone());
        assert_eq!(path, configured);
        assert!(prepare_runtime_dir(&path, create).is_err());
        assert!(!configured.exists());

        // A dangling symlink is an unsafe existing session path.
        symlink(&configured, &session).unwrap();
        let (path, create) = select_runtime_path(None, session.clone(), fallback.clone());
        assert_eq!(path, session);
        assert!(prepare_runtime_dir(&path, create).is_err());
        assert!(!fallback.exists());

        symlink(&root, &fallback).unwrap();
        assert!(prepare_runtime_dir(&fallback, true).is_err());
        fs::remove_dir_all(root).unwrap();
    }
}
