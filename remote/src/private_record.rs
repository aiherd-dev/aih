//! Persisted startup policy is trusted only after validating the opened file.
use std::{io, path::Path};

pub const CONFIG_LIMIT: usize = 1024 * 1024;
pub const TOKEN_LIMIT: usize = 16 * 1024 * 1024;

pub fn read_optional(path: &Path, limit: usize) -> io::Result<Option<Vec<u8>>> {
    // lstat distinguishes a missing record from a dangling symlink. Neither a
    // FIFO nor a symlink may be opened through an ordinary blocking read.
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
        Ok(_) => {}
    }
    aih_platform::read_private_bounded(path, limit).map(Some)
}

pub fn json_optional<T: serde::de::DeserializeOwned>(
    path: &Path,
    limit: usize,
) -> io::Result<Option<T>> {
    read_optional(path, limit)?
        .map(|bytes| {
            serde_json::from_slice(&bytes).map_err(|error| {
                io::Error::other(format!(
                    "invalid private JSON record at line {}, column {}",
                    error.line(),
                    error.column()
                ))
            })
        })
        .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_records_distinguish_absence_limits_and_invalid_data_without_disclosing_it() {
        let rig = tempfile::tempdir().unwrap();
        let path = rig.path().join("private/record.json");
        assert!(read_optional(&path, 32).unwrap().is_none());
        aih_platform::atomic_write(&path, b"{\"value\":7}").unwrap();
        let value: serde_json::Value = json_optional(&path, 32).unwrap().unwrap();
        assert_eq!(value["value"], 7);
        assert!(read_optional(&path, 2).is_err());
        aih_platform::atomic_write(&path, b"{\"value\":\"fixture-private-content\"}").unwrap();
        let error =
            json_optional::<std::collections::HashMap<String, u64>>(&path, 128).unwrap_err();
        assert!(error.to_string().contains("invalid private JSON record"));
        assert!(!error.to_string().contains("fixture-private-content"));
    }

    #[cfg(unix)]
    #[test]
    fn dangling_links_are_not_missing_records() {
        let rig = tempfile::tempdir().unwrap();
        let path = rig.path().join("record.json");
        std::os::unix::fs::symlink(rig.path().join("absent"), &path).unwrap();
        assert!(read_optional(&path, 32).is_err());
    }
}
