//! SFTP v3 messages, without SSH. Each call consumes and returns exactly one message.
use std::ffi::{CStr, CString};
use std::os::unix::{
    fs::{FileExt, MetadataExt, OpenOptionsExt},
    io::{AsRawFd, FromRawFd},
};
use std::{collections::HashMap, fs::File, io, time::SystemTime};

pub const LIMIT: usize = 128 * 1024;
type Result<T> = std::result::Result<T, u32>;
const DENIED: u32 = 3;
pub(super) const BAD: u32 = 5;
pub(super) const MAX_READ: u32 = 65536;
pub(super) const FILE_ATTRS: u32 = 1 | 4 | 8; // size, permissions, access/modification times

pub struct Root {
    pub file: File,
    pub name: String,
    pub directory: bool,
    device: u64,
}
impl Root {
    pub fn open(path: &std::path::Path) -> io::Result<Self> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)?;
        Self::from_file(
            file,
            path.file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("share")
                .into(),
        )
    }
    pub fn from_file(file: File, name: String) -> io::Result<Self> {
        let m = file.metadata()?;
        if !m.is_file() && !m.is_dir() {
            return Err(io::Error::other(
                "share root must be a regular file or directory",
            ));
        }
        Ok(Self {
            file,
            name,
            directory: m.is_dir(),
            device: m.dev(),
        })
    }
    fn path(&self, bytes: &[u8]) -> Result<String> {
        let s = std::str::from_utf8(bytes).map_err(|_| BAD)?;
        if s.len() > 4096 || s.contains(['\0', '\\', ':']) || s.starts_with("//") {
            return Err(DENIED);
        }
        let mut parts = Vec::new();
        for p in s.split('/') {
            match p {
                ".." => return Err(DENIED),
                "" | "." => (),
                _ => parts.push(p),
            }
        }
        Ok(parts.join("/"))
    }
    fn open_path(&self, path: &str) -> Result<File> {
        if !self.directory {
            return if path == self.name {
                self.file.try_clone().map_err(|_| 4)
            } else {
                Err(2)
            };
        }
        let relative = if path.is_empty() { "." } else { path };
        #[cfg(target_os = "linux")]
        let file = {
            #[repr(C)]
            struct How {
                flags: u64,
                mode: u64,
                resolve: u64,
            }
            let how = How {
                flags: (libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK) as u64,
                mode: 0,
                resolve: 0x08 | 0x04 | 0x01,
            }; // BENEATH, NO_SYMLINKS, NO_XDEV
            let c = CString::new(relative).map_err(|_| BAD)?;
            let fd = unsafe {
                libc::syscall(
                    libc::SYS_openat2,
                    self.file.as_raw_fd(),
                    c.as_ptr(),
                    &how,
                    std::mem::size_of::<How>(),
                )
            };
            if fd < 0 {
                return Err(DENIED);
            }
            unsafe { File::from_raw_fd(fd as i32) }
        };
        #[cfg(not(target_os = "linux"))]
        let file = {
            let mut current = self.file.try_clone().map_err(|_| 4u32)?;
            let parts: Vec<_> = relative.split('/').collect();
            for (i, part) in parts.iter().enumerate() {
                let c = CString::new(*part).map_err(|_| BAD)?;
                let flags = libc::O_RDONLY
                    | libc::O_CLOEXEC
                    | libc::O_NOFOLLOW
                    | libc::O_NONBLOCK
                    | if i + 1 < parts.len() {
                        libc::O_DIRECTORY
                    } else {
                        0
                    };
                let fd = unsafe { libc::openat(current.as_raw_fd(), c.as_ptr(), flags) };
                if fd < 0 {
                    return Err(DENIED);
                }
                current = unsafe { File::from_raw_fd(fd) };
                if current.metadata().map_err(|_| 4u32)?.dev() != self.device {
                    return Err(DENIED);
                }
            }
            current
        };
        let m = file.metadata().map_err(|_| 4u32)?;
        if m.dev() != self.device || (!m.is_file() && !m.is_dir()) {
            return Err(DENIED);
        }
        Ok(file)
    }
    fn attrs(&self, path: &str) -> Result<Vec<u8>> {
        if !self.directory && path.is_empty() {
            return Ok(virtual_dir_attrs());
        }
        attrs(&self.open_path(path)?).map_err(|_| 4)
    }
}

pub(super) struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}
impl<'a> Reader<'a> {
    pub(super) fn message(bytes: &'a [u8]) -> Result<(u8, Self)> {
        let mut r = Self { bytes, pos: 0 };
        if !(5..=LIMIT).contains(&bytes.len()) || r.u32()? as usize != bytes.len() - 4 {
            return Err(BAD);
        }
        Ok((r.take(1)?[0], r))
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or(BAD)?;
        let b = self.bytes.get(self.pos..end).ok_or(BAD)?;
        self.pos = end;
        Ok(b)
    }
    pub(super) fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    pub(super) fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
    pub(super) fn string(&mut self) -> Result<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }
    pub(super) fn end(&self) -> Result<()> {
        if self.pos == self.bytes.len() {
            Ok(())
        } else {
            Err(BAD)
        }
    }
}
pub(super) fn num(out: &mut Vec<u8>, n: u32) {
    out.extend(n.to_be_bytes());
}
pub(super) fn string(out: &mut Vec<u8>, bytes: &[u8]) {
    num(out, bytes.len() as u32);
    out.extend(bytes);
}
pub(super) fn frame(kind: u8, payload: Vec<u8>) -> Vec<u8> {
    let mut out = Vec::new();
    num(&mut out, (payload.len() + 1) as u32);
    out.push(kind);
    out.extend(payload);
    out
}
fn status(id: u32, code: u32) -> Vec<u8> {
    let mut out = id.to_be_bytes().to_vec();
    num(&mut out, code);
    string(
        &mut out,
        match code {
            0 => b"ok",
            1 => b"end of file",
            2 => b"not found",
            3 => b"permission denied",
            5 => b"invalid message",
            8 => b"unsupported operation",
            _ => b"operation failed",
        },
    );
    string(&mut out, b"");
    frame(101, out)
}
fn attrs(file: &File) -> io::Result<Vec<u8>> {
    let m = file.metadata()?;
    let mut b = Vec::new();
    num(&mut b, FILE_ATTRS);
    b.extend(m.len().to_be_bytes());
    num(&mut b, if m.is_dir() { 0o040555 } else { 0o100444 });
    let t = m
        .modified()
        .ok()
        .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
        .map(|t| t.as_secs().min(u32::MAX as u64) as u32)
        .unwrap_or(0);
    num(&mut b, t);
    num(&mut b, t);
    Ok(b)
}
fn virtual_dir_attrs() -> Vec<u8> {
    let mut b = Vec::new();
    num(&mut b, 4);
    num(&mut b, 0o040555);
    b
}
struct Directory {
    dir: *mut libc::DIR,
    file: File,
}
impl Directory {
    fn new(file: File) -> Result<Self> {
        let fd = unsafe { libc::dup(file.as_raw_fd()) };
        if fd < 0 {
            return Err(4);
        }
        let dir = unsafe { libc::fdopendir(fd) };
        if dir.is_null() {
            unsafe {
                libc::close(fd);
            }
            return Err(4);
        }
        Ok(Self { dir, file })
    }
    fn next(&mut self) -> Option<Vec<u8>> {
        loop {
            let entry = unsafe { libc::readdir(self.dir) };
            if entry.is_null() {
                return None;
            }
            let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }
                .to_bytes()
                .to_vec();
            if name != b"." && name != b".." {
                return Some(name);
            }
        }
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        unsafe {
            libc::closedir(self.dir);
        }
    }
}
enum Handle {
    File(File),
    Dir(Directory),
    Single(bool),
}
#[derive(Default)]
pub struct Session {
    initialized: bool,
    handles: HashMap<Vec<u8>, Handle>,
}
impl Session {
    pub fn message(&mut self, root: &Root, bytes: &[u8]) -> Vec<u8> {
        let id = bytes
            .get(5..9)
            .map(|b| u32::from_be_bytes(b.try_into().unwrap()))
            .unwrap_or(0);
        self.process(root, bytes).unwrap_or_else(|c| status(id, c))
    }
    fn handle(&mut self, id: u32, h: Handle) -> Result<Vec<u8>> {
        if self.handles.len() >= 32 {
            return Err(4);
        }
        let key = aih_ohttp::rand_bytes::<16>().to_vec();
        self.handles.insert(key.clone(), h);
        let mut b = id.to_be_bytes().to_vec();
        string(&mut b, &key);
        Ok(frame(102, b))
    }
    fn process(&mut self, root: &Root, bytes: &[u8]) -> Result<Vec<u8>> {
        let (kind, mut r) = Reader::message(bytes)?;
        if kind == 1 {
            if self.initialized || r.u32()? != 3 {
                return Err(BAD);
            }
            r.end()?;
            self.initialized = true;
            return Ok(frame(2, 3u32.to_be_bytes().to_vec()));
        }
        if !self.initialized {
            return Err(BAD);
        }
        let id = r.u32()?;
        match kind {
            3 => {
                // OPEN, attributes must be empty, every write-related flag refused.
                let path = root.path(r.string()?)?;
                if r.u32()? != 1 || r.u32()? != 0 {
                    return Err(DENIED);
                }
                r.end()?;
                let f = root.open_path(&path)?;
                if !f.metadata().map_err(|_| 4u32)?.is_file() {
                    return Err(DENIED);
                }
                self.handle(id, Handle::File(f))
            }
            4 => {
                let h = r.string()?;
                r.end()?;
                if self.handles.remove(h).is_none() {
                    return Err(2);
                }
                Ok(status(id, 0))
            }
            5 => {
                let h = r.string()?;
                let offset = r.u64()?;
                let n = r.u32()? as usize;
                r.end()?;
                if n == 0 || n > MAX_READ as usize || offset > i64::MAX as u64 {
                    return Err(BAD);
                }
                let Some(Handle::File(f)) = self.handles.get(h) else {
                    return Err(2);
                };
                let mut data = vec![0; n];
                let n = f.read_at(&mut data, offset).map_err(|_| 4u32)?;
                if n == 0 {
                    return Ok(status(id, 1));
                }
                let mut b = id.to_be_bytes().to_vec();
                string(&mut b, &data[..n]);
                Ok(frame(103, b))
            }
            7 | 17 => {
                let path = root.path(r.string()?)?;
                r.end()?;
                let mut b = id.to_be_bytes().to_vec();
                b.extend(root.attrs(&path)?);
                Ok(frame(105, b))
            }
            8 => {
                let h = r.string()?;
                r.end()?;
                let a = match self.handles.get(h).ok_or(2u32)? {
                    Handle::File(f) => attrs(f).map_err(|_| 4u32)?,
                    Handle::Dir(d) => attrs(&d.file).map_err(|_| 4u32)?,
                    Handle::Single(_) => virtual_dir_attrs(),
                };
                let mut b = id.to_be_bytes().to_vec();
                b.extend(a);
                Ok(frame(105, b))
            }
            11 => {
                let path = root.path(r.string()?)?;
                r.end()?;
                if !root.directory && path.is_empty() {
                    return self.handle(id, Handle::Single(false));
                }
                let f = root.open_path(&path)?;
                if !f.metadata().map_err(|_| 4u32)?.is_dir() {
                    return Err(DENIED);
                }
                self.handle(id, Handle::Dir(Directory::new(f)?))
            }
            12 => {
                let h = r.string()?;
                r.end()?;
                let handle = self.handles.get_mut(h).ok_or(2u32)?;
                let mut entries = Vec::new();
                let mut exhausted = false;
                match handle {
                    Handle::Single(done) => {
                        exhausted = *done;
                        if !*done {
                            entries.push((
                                root.name.as_bytes().to_vec(),
                                attrs(&root.file).map_err(|_| 4u32)?,
                            ));
                            *done = true;
                        }
                    }
                    Handle::Dir(dir) => {
                        // Bound scans, too: a directory full of unsupported entries cannot monopolize a worker.
                        for _ in 0..128 {
                            let Some(name) = dir.next() else {
                                exhausted = true;
                                break;
                            };
                            if std::str::from_utf8(&name).is_err() {
                                continue;
                            }
                            let c = CString::new(name.clone()).map_err(|_| BAD)?;
                            let mut st: libc::stat = unsafe { std::mem::zeroed() };
                            if unsafe {
                                libc::fstatat(
                                    dir.file.as_raw_fd(),
                                    c.as_ptr(),
                                    &mut st,
                                    libc::AT_SYMLINK_NOFOLLOW,
                                )
                            } != 0
                            {
                                continue;
                            }
                            let ty = st.st_mode & libc::S_IFMT;
                            if st.st_dev as u64 != root.device
                                || (ty != libc::S_IFDIR && ty != libc::S_IFREG)
                            {
                                continue;
                            }
                            let mut a = Vec::new();
                            num(&mut a, 1 | 4 | 8);
                            a.extend((st.st_size.max(0) as u64).to_be_bytes());
                            num(
                                &mut a,
                                if ty == libc::S_IFDIR {
                                    0o040555
                                } else {
                                    0o100444
                                },
                            );
                            let t = st.st_mtime.clamp(0, u32::MAX as i64) as u32;
                            num(&mut a, t);
                            num(&mut a, t);
                            entries.push((name, a));
                        }
                    }
                    _ => return Err(DENIED),
                }
                if entries.is_empty() && exhausted {
                    return Ok(status(id, 1));
                }
                let mut b = id.to_be_bytes().to_vec();
                num(&mut b, entries.len() as u32);
                for (name, a) in entries {
                    string(&mut b, &name);
                    string(&mut b, &name);
                    b.extend(a);
                }
                Ok(frame(104, b))
            }
            16 => {
                let path = root.path(r.string()?)?;
                r.end()?;
                let a = root.attrs(&path)?;
                let name = format!("/{path}");
                let mut b = id.to_be_bytes().to_vec();
                num(&mut b, 1);
                string(&mut b, name.as_bytes());
                string(&mut b, name.as_bytes());
                b.extend(a);
                Ok(frame(104, b))
            }
            _ => Err(8),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn request(kind: u8, path: &[u8]) -> Vec<u8> {
        let mut b = 1u32.to_be_bytes().to_vec();
        string(&mut b, path);
        frame(kind, b)
    }
    #[test]
    fn confinement_and_message_boundaries() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("hello"), b"world").unwrap();
        std::fs::write(outside.path().join("secret"), b"secret").unwrap();
        std::os::unix::fs::symlink(outside.path(), tmp.path().join("escape")).unwrap();
        let root = Root::open(tmp.path()).unwrap();
        let mut s = Session::default();
        let init = frame(1, 3u32.to_be_bytes().to_vec());
        assert_eq!(s.message(&root, &init)[4], 2);
        for path in [
            b"../secret".as_slice(),
            b"escape/secret",
            b"C:\\secret",
            b"/etc/passwd",
        ] {
            assert_eq!(s.message(&root, &request(17, path))[4], 101);
        }
        assert_eq!(s.message(&root, &request(17, b"hello"))[4], 105);
        let mut bad = request(17, b"hello");
        bad.extend(request(17, b"hello"));
        assert_eq!(s.message(&root, &bad)[4], 101);
        let file = Root::open(&tmp.path().join("hello")).unwrap();
        assert!(file.open_path("escape").is_err());
        std::fs::rename(tmp.path().join("hello"), tmp.path().join("old")).unwrap();
        std::fs::write(tmp.path().join("hello"), b"other").unwrap();
        let mut bytes = [0; 5];
        file.open_path("hello")
            .unwrap()
            .read_at(&mut bytes, 0)
            .unwrap();
        assert_eq!(&bytes, b"world");
    }
}
