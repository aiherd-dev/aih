//! Private content-addressed staging. No network-selected filesystem paths,
//! executable permissions, archive extraction or installation.
use super::{Artifact, Verified};
use crate::admission;
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

pub struct Staging {
    temporary: PathBuf,
    destination: PathBuf,
    artifact: Artifact,
}

impl Drop for Staging {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.temporary);
    }
}

impl Staging {
    /// Only a signature-verified manifest supplies the target/hash/length.
    /// Eligibility and durable release floors are separate updater checks.
    pub fn new(dir: &Path, release: &Verified, target: &str) -> Result<(Self, File), String> {
        let artifact = release
            .manifest()
            .artifacts
            .iter()
            .find(|a| a.target == target)
            .ok_or("release has no matching artifact")?
            .clone();
        aih_platform::private_dir(dir).map_err(|e| e.to_string())?;
        static SERIAL: AtomicU64 = AtomicU64::new(0);
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_nanos();
        let temporary = dir.join(format!(
            ".download-{}-{}-{nonce}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        ));
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .map_err(|e| e.to_string())?;
        Ok((
            Self {
                temporary,
                destination: dir.join(&artifact.sha256),
                artifact,
            },
            file,
        ))
    }

    /// Re-read and verify the staged file before atomic publication. A crash
    /// before rename leaves only a non-addressable .download file. The caller
    /// must finish/close its writer before calling this method.
    pub fn commit(self) -> Result<PathBuf, String> {
        let file = open_checked(&self.temporary, &self.artifact)?;
        file.sync_all().map_err(|e| e.to_string())?;
        if self.destination.symlink_metadata().is_ok() {
            // Refuse links, foreign ownership and unsafe permissions even
            // when replacing a corrupt previously cached artifact.
            aih_platform::open_private_bounded(&self.destination, super::MAX_ARTIFACT_BYTES)
                .map_err(|e| e.to_string())?;
        }
        file.set_permissions(std::fs::Permissions::from_mode(0o400))
            .map_err(|e| e.to_string())?;
        std::fs::rename(&self.temporary, &self.destination).map_err(|e| e.to_string())?;
        File::open(self.destination.parent().unwrap())
            .and_then(|d| d.sync_all())
            .map_err(|e| e.to_string())?;
        Ok(self.destination.clone())
    }
}

fn open_checked(path: &Path, artifact: &Artifact) -> Result<File, String> {
    admission::decode_key(&artifact.sha256)?;
    let mut file =
        aih_platform::open_private_bounded(path, artifact.length).map_err(|e| e.to_string())?;
    let mut hash = Sha256::new();
    let mut length = 0u64;
    let mut buffer = [0; 64 * 1024];
    // Bound even a locally growing file. A private cache still needs integrity
    // verification after crashes, storage errors or operator mistakes.
    let mut reader = (&mut file).take(artifact.length + 1);
    loop {
        let n = reader.read(&mut buffer).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        length += n as u64;
        hash.update(&buffer[..n]);
    }
    if length != artifact.length || admission::hex(&hash.finalize()) != artifact.sha256 {
        return Err("cached artifact length or SHA-256 mismatch".into());
    }
    file.rewind().map_err(|e| e.to_string())?;
    Ok(file)
}

pub fn open(dir: &Path, release: &Verified, target: &str) -> Result<File, String> {
    let artifact = release
        .manifest()
        .artifacts
        .iter()
        .find(|a| a.target == target)
        .ok_or("release has no matching artifact")?;
    aih_platform::private_dir(dir).map_err(|e| e.to_string())?;
    open_checked(&dir.join(&artifact.sha256), artifact)
}

pub fn import(
    dir: &Path,
    release: &Verified,
    target: &str,
    reader: impl Read,
) -> Result<PathBuf, String> {
    let (staging, mut writer) = Staging::new(dir, release, target)?;
    let mut reader = reader.take(staging.artifact.length + 1);
    let mut buffer = [0; 64 * 1024];
    loop {
        let n = reader.read(&mut buffer).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        writer.write_all(&buffer[..n]).map_err(|e| e.to_string())?;
    }
    drop(writer);
    staging.commit()
}
