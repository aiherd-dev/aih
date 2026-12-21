//! Resumable, non-destructive legacy Linux import. Run before loading identity.
use aih_platform::{atomic_write, private_dir, Root};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

#[derive(Default, serde::Serialize, serde::Deserialize)]
struct Journal {
    complete: bool,
    files: std::collections::BTreeMap<String, String>,
}
fn digest(b: &[u8]) -> String {
    format!("{:x}", Sha256::digest(b))
}
fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

pub fn import() -> io::Result<()> {
    let source = aih_platform::home()?.join("Library/Application Support/aiherd");
    import_from(&source, &aih_platform::root(Root::State))
}

fn import_from(source: &Path, state: &Path) -> io::Result<()> {
    if !source.exists() {
        return Ok(());
    }
    let metadata = fs::symlink_metadata(source)?;
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != unsafe { libc::geteuid() }
    {
        return Err(other(
            "legacy aiherd directory must be a user-owned directory, not a symlink",
        ));
    }
    let _lock = aih_platform::Lock::acquire(&state.join("migration.lock"))?;
    let journal_path = state.join("migration.json");
    let mut journal: Journal = match aih_platform::read_private(&journal_path) {
        Ok(b) => serde_json::from_slice(&b).map_err(other)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => Journal::default(),
        Err(e) => return Err(e),
    };
    if journal.complete {
        return Ok(());
    }
    // Do not copy an active identity. No mutations in the legacy directory.
    let mut locks = Vec::new();
    for entry in fs::read_dir(source)? {
        let path = entry?.path();
        if path.extension().is_some_and(|s| s == "lock") {
            let f = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(path)?;
            if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
                return Err(other("stop the legacy herd before importing Linux state"));
            }
            locks.push(f);
        }
    }
    for socket in [
        source.join("aiherd.sock"),
        aih_platform::runtime_candidate().join("aiherd.sock"),
    ] {
        if std::os::unix::net::UnixStream::connect(socket).is_ok() {
            return Err(other("stop the running herd before importing Linux state"));
        }
    }
    let groups = [
        (
            Root::Config,
            vec![
                "http.json",
                "proxy.json",
                "notice.json",
                "remote.json",
                "serve.json",
                "push.json",
                "summarizer.json",
            ],
        ),
        (
            Root::Data,
            vec![
                "credentials.json",
                "http_tokens.json",
                "ssh_host_ed25519",
                "ssh_known_hosts",
            ],
        ),
        (Root::State, vec!["history", "traffic.db", "ask-speed.json"]),
        (Root::Cache, vec!["models", "text-index", "seeds.json"]),
    ];
    for (kind, names) in groups {
        for name in names {
            let from = source.join(name);
            if from.symlink_metadata().is_ok() {
                copy_tree(
                    &from,
                    &aih_platform::root(kind).join(name),
                    &mut journal,
                    &journal_path,
                )?;
            }
        }
    }
    for e in fs::read_dir(source)? {
        let e = e?;
        let name = e.file_name();
        let name = name.to_string_lossy();
        let kind = if name.starts_with("proxy-debug-") && name.ends_with(".json") {
            Some(Root::Config)
        } else if name.starts_with("seeds-debug-") && name.ends_with(".json") {
            Some(Root::Cache)
        } else {
            None
        };
        if let Some(kind) = kind {
            copy_tree(
                &e.path(),
                &aih_platform::root(kind).join(name.as_ref()),
                &mut journal,
                &journal_path,
            )?;
        }
    }
    let known = source.join("history/known_agents.json");
    if known.exists() {
        copy_tree(
            &known,
            &aih_platform::root(Root::Config).join("known_agents.json"),
            &mut journal,
            &journal_path,
        )?;
    }
    journal.complete = true;
    atomic_write(&journal_path, &serde_json::to_vec(&journal)?)?;
    eprintln!("Imported legacy Linux state; original files retained. Mac UserDefaults credentials require export or `aih conn add` to pair again.");
    Ok(())
}

fn copy_tree(
    source: &Path,
    dest: &Path,
    journal: &mut Journal,
    journal_path: &Path,
) -> io::Result<()> {
    let m = fs::symlink_metadata(source)?;
    if m.file_type().is_symlink() || m.uid() != unsafe { libc::geteuid() } {
        return Err(other(format!(
            "refusing legacy symlink/foreign file {}",
            source.display()
        )));
    }
    if m.is_dir() {
        private_dir(dest)?;
        for e in fs::read_dir(source)? {
            let e = e?;
            copy_tree(&e.path(), &dest.join(e.file_name()), journal, journal_path)?;
        }
        return Ok(());
    }
    if !m.is_file() {
        return Err(other(format!(
            "unsupported legacy file {}",
            source.display()
        )));
    }
    let name = source.file_name().unwrap().to_string_lossy();
    if name.ends_with("-wal") || name.ends_with("-shm") || name.ends_with(".lock") {
        return Ok(());
    }
    private_dir(dest.parent().unwrap())?;
    let key = dest.to_string_lossy().into_owned();
    if let Some(hash) = journal.files.get(&key) {
        if let Ok(bytes) = aih_platform::read_private(dest) {
            if &digest(&bytes) == hash {
                return Ok(());
            }
            return Err(other(format!(
                "migration conflict at {}; existing state was retained",
                dest.display()
            )));
        }
    }
    let bytes = if source
        .extension()
        .is_some_and(|s| s == "db" || s == "sqlite" || s == "sqlite3")
    {
        snapshot(source, dest.parent().unwrap())?
    } else {
        fs::read(source)?
    };
    if source.extension().is_some_and(|s| s == "json") {
        serde_json::from_slice::<serde_json::Value>(&bytes).map_err(other)?;
    }
    if dest.symlink_metadata().is_ok() {
        if aih_platform::read_private(dest)? != bytes {
            return Err(other(format!(
                "migration conflict at {}; existing state was retained",
                dest.display()
            )));
        }
        return Ok(());
    }
    // Journal the expected content BEFORE installing it. After interruption,
    // an existing matching destination can be recognized without overwriting it.
    journal.files.insert(key, digest(&bytes));
    atomic_write(journal_path, &serde_json::to_vec(journal)?)?;
    let tmp = dest.with_extension(format!("import-{}", std::process::id()));
    atomic_write(&tmp, &bytes)?;
    use std::os::unix::ffi::OsStrExt;
    let from = std::ffi::CString::new(tmp.as_os_str().as_bytes()).map_err(other)?;
    let to = std::ffi::CString::new(dest.as_os_str().as_bytes()).map_err(other)?;
    // Unlike hard-link + unlink, rename has no crash window leaving nlink=2.
    let rc = unsafe {
        // musl's libc bindings do not expose the GNU renameat2 wrapper.
        // The kernel syscall preserves the same atomic no-replace behavior.
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if rc != 0 {
        let e = io::Error::last_os_error();
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    File::open(dest.parent().unwrap())?.sync_all()
}

fn snapshot(source: &Path, dir: &Path) -> io::Result<Vec<u8>> {
    let tmp: PathBuf = dir.join(format!(".sqlite-import-{}", std::process::id()));
    if tmp.exists() {
        fs::remove_file(&tmp)?;
    }
    let db =
        rusqlite::Connection::open_with_flags(source, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(other)?;
    db.backup("main", &tmp, rusqlite::backup::NO_PROGRESS)
        .map_err(other)?;
    let bytes = fs::read(&tmp)?;
    fs::remove_file(tmp)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn completed_journal_skips_legacy_locks_and_files() {
        let rig = tempfile::tempdir().unwrap();
        let source = rig.path().join("legacy");
        let state = rig.path().join("state");
        private_dir(&source).unwrap();
        private_dir(&state).unwrap();
        let journal_path = state.join("migration.json");
        let complete = br#"{"complete":true,"files":{}}"#;
        atomic_write(&journal_path, complete).unwrap();
        // An incomplete import would fail on this live legacy lock and on
        // the invalid JSON. A completed import must not touch either one.
        let _legacy = aih_platform::Lock::acquire(&source.join("herd.lock")).unwrap();
        fs::write(source.join("proxy.json"), b"invalid json").unwrap();
        import_from(&source, &state).unwrap();
        assert_eq!(fs::read(&journal_path).unwrap(), complete);
        assert_eq!(
            fs::read(source.join("proxy.json")).unwrap(),
            b"invalid json"
        );
    }

    #[test]
    fn interrupted_import_is_resumable_and_conflicts_do_not_overwrite() {
        let dir = std::env::temp_dir().join(format!("aih-migration-{}", std::process::id()));
        private_dir(&dir).unwrap();
        let source = dir.join("old.json");
        let dest = dir.join("new.json");
        let journal_path = dir.join("journal.json");
        fs::write(&source, b"{\"secret\":\"original\"}").unwrap();
        let mut journal = Journal::default();
        copy_tree(&source, &dest, &mut journal, &journal_path).unwrap();
        let mut resumed = serde_json::from_slice(&fs::read(&journal_path).unwrap()).unwrap();
        copy_tree(&source, &dest, &mut resumed, &journal_path).unwrap();
        atomic_write(&dest, b"{\"secret\":\"newer\"}").unwrap();
        assert!(copy_tree(&source, &dest, &mut resumed, &journal_path).is_err());
        assert_eq!(fs::read(&source).unwrap(), b"{\"secret\":\"original\"}");
        assert_eq!(fs::read(&dest).unwrap(), b"{\"secret\":\"newer\"}");
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn sqlite_snapshot_includes_committed_wal() {
        let dir = std::env::temp_dir().join(format!("aih-wal-{}", std::process::id()));
        private_dir(&dir).unwrap();
        let source = dir.join("old.db");
        let db = rusqlite::Connection::open(&source).unwrap();
        db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; CREATE TABLE t(v); INSERT INTO t VALUES(7);").unwrap();
        let bytes = snapshot(&source, &dir).unwrap();
        let dest = dir.join("copy.db");
        fs::write(&dest, bytes).unwrap();
        let copied = rusqlite::Connection::open(dest).unwrap();
        assert_eq!(
            copied
                .query_row("SELECT v FROM t", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            7
        );
        drop(copied);
        drop(db);
        fs::remove_dir_all(dir).unwrap();
    }
}
