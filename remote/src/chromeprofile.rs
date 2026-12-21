//! Source Chrome profiles and their saved tabs, read from Local State and SNSS.
//! Profile copies get a Local State containing only the selected profile.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use serde_json::{json, Value};

pub struct Profile {
    pub dir: String,
    pub name: String,
}

/// A profile is one directory name, including on a Windows client. Never let
/// a remote profile choice become a path, drive, alternate stream or device.
pub fn valid_profile_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && !name.starts_with('.')
        && !name.ends_with(['.', ' '])
        && !name
            .chars()
            .any(|c| c.is_control() || "\\/:*?\"<>|".contains(c))
        && !matches!(
            name.split('.')
                .next()
                .unwrap_or("")
                .to_ascii_uppercase()
                .as_str(),
            "CON"
                | "PRN"
                | "AUX"
                | "NUL"
                | "COM1"
                | "COM2"
                | "COM3"
                | "COM4"
                | "COM5"
                | "COM6"
                | "COM7"
                | "COM8"
                | "COM9"
                | "LPT1"
                | "LPT2"
                | "LPT3"
                | "LPT4"
                | "LPT5"
                | "LPT6"
                | "LPT7"
                | "LPT8"
                | "LPT9"
        )
}

/// Budget profile contents by logical bytes rounded up to 4 KiB per entry.
/// This also bounds directories and tiny files. The writable browser can add
/// site data after launch; its HTTP cache has a separate size setting.
const DEFAULT_COPY_LIMIT_MIB: u64 = 512;
pub const CACHE_SIZE_ARG: &str = "--disk-cache-size=67108864";

fn copy_limit() -> std::io::Result<u64> {
    let mib = match std::env::var("AIH_CHROME_COPY_LIMIT_MIB") {
        Ok(raw) => raw.parse::<u64>().ok(),
        Err(std::env::VarError::NotPresent) => Some(DEFAULT_COPY_LIMIT_MIB),
        Err(_) => None,
    };
    mib.filter(|v| *v > 0)
        .and_then(|v| v.checked_mul(1024 * 1024))
        .ok_or_else(|| {
            std::io::Error::other("AIH_CHROME_COPY_LIMIT_MIB must be a positive MiB count")
        })
}

fn charge(remaining: &mut u64, bytes: u64) -> std::io::Result<()> {
    let bytes = bytes.max(1).checked_next_multiple_of(4096);
    *remaining = bytes.and_then(|n| remaining.checked_sub(n)).ok_or_else(||
        std::io::Error::other("Chrome profile exceeds the copy limit. Choose a smaller profile or adjust AIH_CHROME_COPY_LIMIT_MIB on the herd"))?;
    Ok(())
}

/// A fixed, locked slot bounds interrupted copies to one per snapshot. Only
/// remove a previous slot bearing our marker, never a source or unrelated dir.
pub struct SnapshotStage {
    pub path: PathBuf,
    _lock: aih_platform::Lock,
}

impl SnapshotStage {
    pub fn new(snapshot: &Path, source: &Path) -> std::io::Result<Self> {
        use std::{fs, io};
        let name = snapshot
            .file_name()
            .ok_or_else(|| io::Error::other("Invalid snapshot directory"))?;
        let mut stage_name = name.to_owned();
        stage_name.push(".aih-partial");
        let path = snapshot.with_file_name(&stage_name);
        stage_name.push(".lock");
        let lock = aih_platform::Lock::try_acquire(&snapshot.with_file_name(stage_name))?;
        aih_platform::private_dir(&path)?;
        let canonical = fs::canonicalize(&path)?;
        if canonical.starts_with(source) || source.starts_with(&canonical) {
            return Err(io::Error::other(
                "Staging and source directories must be separate",
            ));
        }
        const MARKER: &[u8] = b"aiherd Chrome staging v1";
        let marker = path.join(".aih-copy-owner");
        if fs::read_dir(&path)?.next().is_some() {
            if fs::read(&marker).ok().as_deref() != Some(MARKER) {
                return Err(io::Error::other(
                    "Chrome staging directory is already in use",
                ));
            }
            fs::remove_dir_all(&path)?;
            aih_platform::private_dir(&path)?;
        }
        fs::write(marker, MARKER)?;
        Ok(Self { path, _lock: lock })
    }
}

impl Drop for SnapshotStage {
    fn drop(&mut self) {
        // A successful rename already removed this path.
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Populate a private staging directory before replacing the old clone.
pub fn write_snapshot(
    source: &Path,
    staged: &Path,
    profile: &str,
    state: &Value,
) -> std::io::Result<()> {
    let mut remaining = copy_limit()?;
    let state = state.to_string();
    charge(&mut remaining, state.len() as u64)?;
    copy_profile(&source.join(profile), &staged.join(profile), &mut remaining)?;
    std::fs::write(staged.join("Local State"), state)
}

/// Copy profile data without following symlinks/reparse points or copying
/// transient Chromium lock/cache directories. Errors leave the source intact.
fn copy_profile(source: &Path, destination: &Path, remaining: &mut u64) -> std::io::Result<()> {
    let metadata = std::fs::symlink_metadata(source)?;
    #[cfg(windows)]
    let reparse = {
        use std::os::windows::fs::MetadataExt;
        metadata.file_attributes() & 0x400 != 0
    };
    #[cfg(not(windows))]
    let reparse = false;
    if metadata.file_type().is_symlink() || reparse {
        return Err(std::io::Error::other(
            "Profile contains a link or reparse point",
        ));
    }
    if metadata.is_file() {
        use std::io::Read;
        let len = metadata.len();
        charge(remaining, len)?;
        // A live profile file can grow while it is copied. Limit the reader
        // to its charged length, even on a filesystem without copy-on-write.
        let file = std::fs::File::open(source)?;
        let mut output = std::fs::File::create_new(destination)?;
        std::io::copy(&mut file.take(len), &mut output)?;
    } else if metadata.is_dir() {
        charge(remaining, 4096)?;
        std::fs::create_dir_all(destination)?;
        for entry in std::fs::read_dir(source)? {
            let entry = entry?;
            let name = entry.file_name();
            if matches!(
                name.to_string_lossy().as_ref(),
                "Service Worker"
                    | "Cache"
                    | "Code Cache"
                    | "GPUCache"
                    | "Media Cache"
                    | "DawnGraphiteCache"
                    | "DawnWebGPUCache"
                    | "DawnCache"
                    | "ShaderCache"
                    | "GrShaderCache"
                    | "BrowserMetrics"
                    | "Crashpad"
                    | "LOCK"
                    | "lockfile"
                    | "SingletonLock"
                    | "SingletonCookie"
                    | "SingletonSocket"
            ) {
                continue;
            }
            copy_profile(&entry.path(), &destination.join(name), remaining)?;
        }
    } else {
        return Err(std::io::Error::other("Profile contains a non-regular file"));
    }
    Ok(())
}

/// Every profile Chrome knows (`profile.info_cache`), sorted by directory.
pub fn all_profiles(user_data: &Path) -> Vec<Profile> {
    let state: Option<Value> = std::fs::read_to_string(user_data.join("Local State"))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok());
    let Some(cache) = state
        .as_ref()
        .and_then(|v| v["profile"]["info_cache"].as_object())
    else {
        return vec![];
    };
    let mut list: Vec<Profile> = cache
        .iter()
        .filter(|(dir, _)| valid_profile_name(dir))
        .map(|(dir, i)| Profile {
            dir: dir.clone(),
            name: i["name"]
                .as_str()
                .or(i["gaia_name"].as_str())
                .filter(|n| !n.is_empty())
                .unwrap_or(dir)
                .to_string(),
        })
        .collect();
    list.sort_by(|a, b| a.dir.cmp(&b.dir));
    list
}

pub struct HerdTab {
    pub url: String,
    pub title: String,
}

/// The tabs a profile has open, read from its newest `Sessions/Session_*`
/// (SNSS) rather than DevTools: Chrome appends a record about 2.5 seconds
/// after a tab changes. A file mid-write fails to parse, so the previous one
/// is tried next. Closed tabs linger as records until Chrome rewrites the
/// file, which is why the close commands below matter.
pub fn session_tabs(profile: &Path) -> Vec<HerdTab> {
    let mut files: Vec<(SystemTime, PathBuf)> = std::fs::read_dir(profile.join("Sessions"))
        .ok()
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with("Session_"))
        .filter_map(|e| Some((e.metadata().ok()?.modified().ok()?, e.path())))
        .collect();
    files.sort();
    files
        .iter()
        .rev()
        .take(2)
        .find_map(|(_, p)| parse_session(&std::fs::read(p).ok()?))
        .unwrap_or_default()
}

fn parse_session(b: &[u8]) -> Option<Vec<HerdTab>> {
    if b.len() < 8 || &b[..4] != b"SNSS" {
        return None;
    }
    let int = |p: &[u8], o: usize| -> Option<i32> {
        Some(i32::from_le_bytes(p.get(o..o + 4)?.try_into().ok()?))
    };
    let mut navs: HashMap<i32, Vec<(i32, String, String)>> = HashMap::new();
    let mut window: HashMap<i32, i32> = HashMap::new();
    let mut index: HashMap<i32, i32> = HashMap::new();
    let mut selected: HashMap<i32, i32> = HashMap::new();
    let mut closed = std::collections::HashSet::new();
    let mut dead_windows = std::collections::HashSet::new();
    let mut off = 8;
    while off + 3 <= b.len() {
        let size = u16::from_le_bytes([b[off], b[off + 1]]) as usize;
        let id = b[off + 2];
        let p = b.get(off + 3..off + 2 + size)?;
        off += 2 + size;
        match id {
            0 => {
                window.insert(int(p, 4)?, int(p, 0)?);
            }
            2 => {
                index.insert(int(p, 0)?, int(p, 4)?);
            }
            6 => {
                let (tab, idx) = (int(p, 4)?, int(p, 8)?);
                let n = int(p, 12)? as usize;
                let url = String::from_utf8_lossy(p.get(16..16 + n)?).into_owned();
                let o = 16 + ((n + 3) & !3);
                let n = int(p, o)? as usize;
                let u: Vec<u16> = p
                    .get(o + 4..o + 4 + 2 * n)?
                    .chunks(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                navs.entry(tab)
                    .or_default()
                    .push((idx, url, String::from_utf16_lossy(&u)));
            }
            7 => {
                selected.insert(int(p, 0)?, int(p, 4)?);
            }
            9 => {
                if int(p, 4)? != 0 {
                    dead_windows.insert(int(p, 0)?);
                }
            }
            3 | 16 => {
                closed.insert(int(p, 0)?);
            }
            4 | 17 => {
                dead_windows.insert(int(p, 0)?);
            }
            _ => {}
        }
    }
    let mut tabs: Vec<(i32, i32, HerdTab)> = navs
        .into_iter()
        .filter(|(t, _)| !closed.contains(t))
        .filter_map(|(t, mut entries)| {
            let w = *window.get(&t)?;
            if dead_windows.contains(&w) {
                return None;
            }
            entries.sort_by_key(|e| e.0);
            let want = selected.get(&t).copied();
            let (_, url, title) = entries
                .iter()
                .rev()
                .find(|e| want.is_none_or(|s| e.0 == s))
                .or(entries.last())?
                .clone();
            Some((
                w,
                index.get(&t).copied().unwrap_or(i32::MAX),
                HerdTab { url, title },
            ))
        })
        .collect();
    tabs.sort_by_key(|(w, i, _)| (*w, *i));
    Some(tabs.into_iter().map(|(_, _, t)| t).collect())
}

/// The snapshot's Local State: the source's, knowing only `dir`, renamed
/// `"<name> (snapshot <date>)"` and opened on start. `None` when `dir` is not
/// one of the source's profiles.
pub fn snapshot_local_state(source: &Value, dir: &str, date: &str) -> Option<Value> {
    if !valid_profile_name(dir) {
        return None;
    }
    let mut info = source["profile"]["info_cache"].get(dir)?.clone();
    let name = info["name"]
        .as_str()
        .filter(|n| !n.is_empty())
        .unwrap_or(dir)
        .to_string();
    info["name"] = json!(format!("{name} (snapshot {date})"));
    info["is_using_default_name"] = json!(false);
    let mut state = source.clone();
    state["profile"]["info_cache"] = json!({ dir: info });
    state["profile"]["last_used"] = json!(dir);
    state["profile"]["last_active_profiles"] = json!([dir]);
    state["profile"]["profiles_order"] = json!([dir]);
    Some(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn profile_names_reject_windows_paths_and_device_names() {
        for name in [
            "",
            ".",
            "..",
            "../Default",
            "..\\Default",
            "C:\\Default",
            "Default:stream",
            "CON",
            "con.txt",
            "Profile 1.",
            "Profile 1 ",
            "a\0b",
        ] {
            assert!(!valid_profile_name(name), "{name:?}");
        }
        for name in ["Default", "Profile 1", "日本語"] {
            assert!(valid_profile_name(name));
        }
    }

    #[test]
    fn profile_copy_preserves_data_and_excludes_locks_and_caches() {
        let rig = tempfile::tempdir().unwrap();
        let src = rig.path().join("source");
        let dest = rig.path().join("clone");
        std::fs::create_dir_all(src.join("Sessions")).unwrap();
        std::fs::create_dir_all(src.join("Service Worker")).unwrap();
        std::fs::write(src.join("Preferences"), b"original preferences").unwrap();
        std::fs::write(src.join("Sessions/Session_1"), b"saved tabs").unwrap();
        std::fs::write(src.join("LOCK"), b"locked").unwrap();
        copy_profile(&src, &dest, &mut (16 * 1024 * 1024)).unwrap();
        assert_eq!(
            std::fs::read(dest.join("Preferences")).unwrap(),
            b"original preferences"
        );
        assert_eq!(
            std::fs::read(dest.join("Sessions/Session_1")).unwrap(),
            b"saved tabs"
        );
        assert!(!dest.join("LOCK").exists());
        assert!(!dest.join("Service Worker").exists());
        assert!(src.join("LOCK").exists());
    }

    #[test]
    fn interrupted_copies_reuse_one_owned_slot() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("source");
        std::fs::create_dir(&source).unwrap();
        let source = std::fs::canonicalize(source).unwrap();
        let clone = root.path().join("clone");
        let stage = SnapshotStage::new(&clone, &source).unwrap();
        assert!(SnapshotStage::new(&clone, &source).is_err());
        let path = stage.path.clone();
        let marker = std::fs::read(path.join(".aih-copy-owner")).unwrap();
        drop(stage);
        aih_platform::private_dir(&path).unwrap();
        std::fs::write(path.join("data"), b"preserve").unwrap();
        assert!(SnapshotStage::new(&clone, &source).is_err());
        assert!(path.join("data").exists());
        std::fs::write(path.join(".aih-copy-owner"), marker).unwrap();
        let next = SnapshotStage::new(&clone, &source).unwrap();
        assert!(!next.path.join("data").exists());
    }

    #[test]
    fn copy_budget_accounts_for_multiple_files_and_skips_caches() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("source");
        std::fs::create_dir_all(source.join("Cache")).unwrap();
        std::fs::write(source.join("Cache/large"), vec![0; 32_768]).unwrap();
        std::fs::write(source.join("Preferences"), [1]).unwrap();
        std::fs::write(source.join("History"), [2]).unwrap();
        let error = copy_profile(&source, &root.path().join("small"), &mut 8192).unwrap_err();
        assert!(error.to_string().contains("copy limit"));
        let mut exact = 12_288;
        copy_profile(&source, &root.path().join("fits"), &mut exact).unwrap();
        assert_eq!(exact, 0);
        assert!(!root.path().join("fits/Cache").exists());
    }

    #[cfg(unix)]
    #[test]
    fn profile_copy_refuses_symlink_escape() {
        let rig = tempfile::tempdir().unwrap();
        let src = rig.path().join("source");
        std::fs::create_dir(&src).unwrap();
        std::fs::write(rig.path().join("outside"), b"private").unwrap();
        std::os::unix::fs::symlink(rig.path().join("outside"), src.join("escape")).unwrap();
        assert!(copy_profile(&src, &rig.path().join("clone"), &mut (16 * 1024 * 1024)).is_err());
        assert!(!rig.path().join("clone/escape").exists());
    }

    #[test]
    fn snapshot_state_keeps_one_renamed_profile_and_refuses_strangers() {
        let src = json!({ "profile": { "info_cache": {
            "Default": { "name": "Work", "avatar_icon": "x" },
            "Profile 1": { "name": "Home" } }, "last_used": "Default" }, "other": 1 });
        let s = snapshot_local_state(&src, "Profile 1", "2026-10-05").unwrap();
        assert_eq!(s["profile"]["info_cache"].as_object().unwrap().len(), 1);
        assert_eq!(
            s["profile"]["info_cache"]["Profile 1"]["name"],
            "Home (snapshot 2026-10-05)"
        );
        assert_eq!(s["profile"]["last_used"], "Profile 1");
        assert_eq!(s["other"], 1);
        assert!(snapshot_local_state(&src, "../Default", "d").is_none());
        assert!(snapshot_local_state(&src, "Profile 9", "d").is_none());
    }

    fn pickle_str(s: &str) -> Vec<u8> {
        let mut v = (s.len() as i32).to_le_bytes().to_vec();
        v.extend_from_slice(s.as_bytes());
        while v.len() % 4 != 0 {
            v.push(0);
        }
        v
    }
    fn pickle_str16(s: &str) -> Vec<u8> {
        let u: Vec<u16> = s.encode_utf16().collect();
        let mut v = (u.len() as i32).to_le_bytes().to_vec();
        for c in u {
            v.extend_from_slice(&c.to_le_bytes());
        }
        while v.len() % 4 != 0 {
            v.push(0);
        }
        v
    }
    fn rec(id: u8, payload: &[u8]) -> Vec<u8> {
        let mut v = ((payload.len() + 1) as u16).to_le_bytes().to_vec();
        v.push(id);
        v.extend_from_slice(payload);
        v
    }
    fn ints(a: &[i32]) -> Vec<u8> {
        a.iter().flat_map(|i| i.to_le_bytes()).collect()
    }
    fn nav(tab: i32, index: i32, url: &str, title: &str) -> Vec<u8> {
        let mut body = ints(&[tab, index]);
        body.extend(pickle_str(url));
        body.extend(pickle_str16(title));
        let mut p = (body.len() as i32).to_le_bytes().to_vec();
        p.extend(body);
        rec(6, &p)
    }

    #[test]
    fn session_file_yields_open_tabs_of_normal_windows() {
        let mut b = b"SNSS\x01\x00\x00\x00".to_vec();
        b.extend(rec(9, &ints(&[1, 0])));
        b.extend(rec(9, &ints(&[2, 1])));
        b.extend(rec(9, &ints(&[3, 0])));
        for (w, t) in [(1, 10), (1, 11), (2, 20), (3, 30), (1, 12)] {
            b.extend(rec(0, &ints(&[w, t])));
        }
        b.extend(rec(2, &ints(&[10, 1])));
        b.extend(rec(2, &ints(&[11, 0])));
        b.extend(rec(2, &ints(&[12, 2])));
        b.extend(nav(10, 0, "https://a/", "A0"));
        b.extend(nav(10, 1, "https://a/1", "A1"));
        b.extend(rec(7, &ints(&[10, 0])));
        b.extend(nav(11, 0, "https://b/", "B"));
        b.extend(nav(20, 0, "https://popup/", "P"));
        b.extend(nav(30, 0, "https://gone/", "G"));
        b.extend(nav(12, 0, "chrome://settings/", "S"));
        b.extend(nav(12, 1, "https://c/", "C"));
        b.extend(rec(16, &ints(&[11, 0, 0])));
        b.extend(rec(17, &ints(&[3, 0, 0])));
        let tabs = parse_session(&b).unwrap();
        let got: Vec<(&str, &str)> = tabs
            .iter()
            .map(|t| (t.url.as_str(), t.title.as_str()))
            .collect();
        assert_eq!(got, vec![("https://a/", "A0"), ("https://c/", "C")]);
        assert!(parse_session(b"nope").is_none());
    }

    #[test]
    fn session_tabs_reads_the_newest_file_and_falls_back() {
        let dir = std::env::temp_dir().join(format!("aih-snss-{}", std::process::id()));
        let sessions = dir.join("Sessions");
        std::fs::create_dir_all(&sessions).unwrap();
        assert!(session_tabs(&dir).is_empty());
        let mut good = b"SNSS\x01\x00\x00\x00".to_vec();
        good.extend(rec(0, &ints(&[1, 10])));
        good.extend(nav(10, 0, "https://a/", "A"));
        std::fs::write(sessions.join("Session_1"), &good).unwrap();
        std::fs::write(sessions.join("Session_2"), b"SN").unwrap();
        let t = std::fs::FileTimes::new().set_modified(SystemTime::now() + Duration::from_secs(5));
        // Windows requires FILE_WRITE_ATTRIBUTES to change the timestamp.
        std::fs::OpenOptions::new()
            .write(true)
            .open(sessions.join("Session_2"))
            .unwrap()
            .set_times(t)
            .unwrap();
        assert_eq!(session_tabs(&dir)[0].url, "https://a/");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
