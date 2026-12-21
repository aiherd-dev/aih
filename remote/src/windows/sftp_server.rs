//! SFTP v3 over an SSH channel. Windows OpenSSH's sftp-server requires its
//! own special descriptor setup and does not work with redirected stdio.
use std::{collections::HashMap, path::PathBuf};

use russh_sftp::{
    protocol::{Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, Status, StatusCode},
    server::Handler,
};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

enum OpenHandle {
    File(tokio::fs::File),
    Dir(std::vec::IntoIter<File>),
}

#[derive(Default)]
pub struct Fs {
    next: u64,
    handles: HashMap<String, OpenHandle>,
}

fn error(err: std::io::Error) -> StatusCode {
    match err.kind() {
        std::io::ErrorKind::NotFound => StatusCode::NoSuchFile,
        std::io::ErrorKind::PermissionDenied => StatusCode::PermissionDenied,
        std::io::ErrorKind::UnexpectedEof => StatusCode::Eof,
        _ => StatusCode::Failure,
    }
}

fn ok(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: String::new(),
        language_tag: String::new(),
    }
}

fn sftp_path(path: &std::path::Path) -> String {
    let path = path.to_string_lossy();
    path.strip_prefix(r"\\?\")
        .unwrap_or(&path)
        .replace('\\', "/")
}

fn win_path(path: &str) -> &str {
    let path = path.strip_prefix("//?/").unwrap_or(path);
    if path.as_bytes().get(0) == Some(&b'/')
        && path.as_bytes().get(2) == Some(&b':')
        && path.as_bytes()[1].is_ascii_alphabetic()
    {
        &path[1..]
    } else {
        path
    }
}

fn validate_attrs(attrs: &FileAttributes) -> Result<(), StatusCode> {
    if attrs.uid.is_some() || attrs.gid.is_some() || attrs.user.is_some() || attrs.group.is_some() {
        return Err(StatusCode::OpUnsupported);
    }
    Ok(())
}

fn apply_attrs(path: &str, attrs: &FileAttributes) -> Result<(), StatusCode> {
    validate_attrs(attrs)?;
    let path = win_path(path);
    if let Some(size) = attrs.size {
        std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .map_err(error)?
            .set_len(size)
            .map_err(error)?;
    }
    if let Some(mode) = attrs.permissions {
        let mut permissions = std::fs::metadata(path).map_err(error)?.permissions();
        permissions.set_readonly(mode & 0o222 == 0);
        std::fs::set_permissions(path, permissions).map_err(error)?;
    }
    if attrs.atime.is_some() || attrs.mtime.is_some() {
        use std::time::{Duration, UNIX_EPOCH};
        let mut times = std::fs::FileTimes::new();
        if let Some(t) = attrs.atime {
            times = times.set_accessed(UNIX_EPOCH + Duration::from_secs(t.into()));
        }
        if let Some(t) = attrs.mtime {
            times = times.set_modified(UNIX_EPOCH + Duration::from_secs(t.into()));
        }
        std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .map_err(error)?
            .set_times(times)
            .map_err(error)?;
    }
    Ok(())
}

impl Fs {
    fn insert(&mut self, id: u32, value: OpenHandle) -> Handle {
        self.next += 1;
        let handle = self.next.to_string();
        self.handles.insert(handle.clone(), value);
        Handle { id, handle }
    }
}

impl Handler for Fs {
    type Error = StatusCode;
    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn realpath(&mut self, id: u32, path: String) -> Result<Name, Self::Error> {
        let path = if path.is_empty() { "." } else { &path };
        let absolute = std::fs::canonicalize(win_path(path)).map_err(error)?;
        Ok(Name {
            id,
            files: vec![File::dummy(sftp_path(&absolute))],
        })
    }

    async fn stat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        let meta = tokio::fs::metadata(win_path(&path)).await.map_err(error)?;
        Ok(Attrs {
            id,
            attrs: FileAttributes::from(&meta),
        })
    }

    async fn lstat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        let meta = tokio::fs::symlink_metadata(win_path(&path))
            .await
            .map_err(error)?;
        Ok(Attrs {
            id,
            attrs: FileAttributes::from(&meta),
        })
    }

    async fn fstat(&mut self, id: u32, handle: String) -> Result<Attrs, Self::Error> {
        let Some(OpenHandle::File(file)) = self.handles.get(&handle) else {
            return Err(StatusCode::Failure);
        };
        let meta = file.metadata().await.map_err(error)?;
        Ok(Attrs {
            id,
            attrs: FileAttributes::from(&meta),
        })
    }

    async fn open(
        &mut self,
        id: u32,
        filename: String,
        flags: OpenFlags,
        attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        validate_attrs(&attrs)?;
        let options: std::fs::OpenOptions = flags.into();
        let file = tokio::fs::File::from_std(options.open(win_path(&filename)).map_err(error)?);
        if flags.contains(OpenFlags::CREATE) {
            apply_attrs(&filename, &attrs)?;
        }
        Ok(self.insert(id, OpenHandle::File(file)))
    }

    async fn setstat(
        &mut self,
        id: u32,
        path: String,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        apply_attrs(&path, &attrs)?;
        Ok(ok(id))
    }

    async fn fsetstat(
        &mut self,
        id: u32,
        handle: String,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        validate_attrs(&attrs)?;
        let Some(OpenHandle::File(file)) = self.handles.get(&handle) else {
            return Err(StatusCode::Failure);
        };
        let copy = file.try_clone().await.map_err(error)?.into_std().await;
        if let Some(size) = attrs.size {
            copy.set_len(size).map_err(error)?;
        }
        if let Some(mode) = attrs.permissions {
            let mut permissions = copy.metadata().map_err(error)?.permissions();
            permissions.set_readonly(mode & 0o222 == 0);
            copy.set_permissions(permissions).map_err(error)?;
        }
        if attrs.atime.is_some() || attrs.mtime.is_some() {
            use std::time::{Duration, UNIX_EPOCH};
            let mut times = std::fs::FileTimes::new();
            if let Some(t) = attrs.atime {
                times = times.set_accessed(UNIX_EPOCH + Duration::from_secs(t.into()));
            }
            if let Some(t) = attrs.mtime {
                times = times.set_modified(UNIX_EPOCH + Duration::from_secs(t.into()));
            }
            copy.set_times(times).map_err(error)?;
        }
        Ok(ok(id))
    }

    async fn close(&mut self, id: u32, handle: String) -> Result<Status, Self::Error> {
        self.handles.remove(&handle).ok_or(StatusCode::Failure)?;
        Ok(ok(id))
    }

    async fn read(
        &mut self,
        id: u32,
        handle: String,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        let Some(OpenHandle::File(file)) = self.handles.get_mut(&handle) else {
            return Err(StatusCode::Failure);
        };
        file.seek(std::io::SeekFrom::Start(offset))
            .await
            .map_err(error)?;
        let mut data = vec![0; len.min(256 * 1024) as usize];
        let n = file.read(&mut data).await.map_err(error)?;
        if n == 0 {
            return Err(StatusCode::Eof);
        }
        data.truncate(n);
        Ok(Data { id, data })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: String,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        let Some(OpenHandle::File(file)) = self.handles.get_mut(&handle) else {
            return Err(StatusCode::Failure);
        };
        file.seek(std::io::SeekFrom::Start(offset))
            .await
            .map_err(error)?;
        file.write_all(&data).await.map_err(error)?;
        Ok(ok(id))
    }

    async fn opendir(&mut self, id: u32, path: String) -> Result<Handle, Self::Error> {
        let mut dir = tokio::fs::read_dir(win_path(&path)).await.map_err(error)?;
        let mut files = Vec::new();
        while let Some(entry) = dir.next_entry().await.map_err(error)? {
            let meta = entry.metadata().await.map_err(error)?;
            files.push(File::new(
                entry.file_name().to_string_lossy(),
                FileAttributes::from(&meta),
            ));
        }
        Ok(self.insert(id, OpenHandle::Dir(files.into_iter())))
    }

    async fn readdir(&mut self, id: u32, handle: String) -> Result<Name, Self::Error> {
        let Some(OpenHandle::Dir(dir)) = self.handles.get_mut(&handle) else {
            return Err(StatusCode::Failure);
        };
        let files: Vec<_> = dir.take(64).collect();
        if files.is_empty() {
            return Err(StatusCode::Eof);
        }
        Ok(Name { id, files })
    }

    async fn remove(&mut self, id: u32, filename: String) -> Result<Status, Self::Error> {
        tokio::fs::remove_file(win_path(&filename))
            .await
            .map_err(error)?;
        Ok(ok(id))
    }

    async fn mkdir(
        &mut self,
        id: u32,
        path: String,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        validate_attrs(&attrs)?;
        tokio::fs::create_dir(win_path(&path))
            .await
            .map_err(error)?;
        apply_attrs(&path, &attrs)?;
        Ok(ok(id))
    }

    async fn rmdir(&mut self, id: u32, path: String) -> Result<Status, Self::Error> {
        tokio::fs::remove_dir(win_path(&path))
            .await
            .map_err(error)?;
        Ok(ok(id))
    }

    async fn rename(
        &mut self,
        id: u32,
        oldpath: String,
        newpath: String,
    ) -> Result<Status, Self::Error> {
        tokio::fs::rename(win_path(&oldpath), win_path(&newpath))
            .await
            .map_err(error)?;
        Ok(ok(id))
    }

    async fn readlink(&mut self, id: u32, path: String) -> Result<Name, Self::Error> {
        let path: PathBuf = tokio::fs::read_link(win_path(&path)).await.map_err(error)?;
        Ok(Name {
            id,
            files: vec![File::dummy(sftp_path(&path))],
        })
    }
}
