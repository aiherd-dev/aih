//! Explicit public session exports. The broker never reads agent files or raw logs.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::HashSet,
    time::{Duration, Instant},
};

pub const MAX_EXPORT: usize = 4 * 1024 * 1024;
pub const CHUNK: usize = 32 * 1024;
pub type Result<T> = std::result::Result<T, (u16, &'static str)>;
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct HistoryMessage {
    pub id: String,
    pub role: String,
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<u64>,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Export {
    pub version: u32,
    pub session_id: String,
    pub revision: u64,
    pub complete: bool,
    #[serde(default = "native")]
    pub kind: String,
    pub messages: Vec<HistoryMessage>,
}
fn native() -> String {
    "native".into()
}
fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
impl Export {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_EXPORT {
            return Err((
                413,
                "session export exceeds 4 MiB; choose an explicit smaller history",
            ));
        }
        let export: Self =
            serde_json::from_slice(bytes).map_err(|_| (400, "invalid session export JSON"))?;
        if export.version != 1
            || !identifier(&export.session_id)
            || export.revision == 0
            || export.messages.len() > 4096
            || !["native", "terminal"].contains(&export.kind.as_str())
        {
            return Err((
                400,
                "invalid session export version, identity, revision or message count",
            ));
        }
        let mut ids = HashSet::new();
        for m in &export.messages {
            if !identifier(&m.id)
                || !ids.insert(&m.id)
                || !["user", "assistant"].contains(&m.role.as_str())
                || m.text.trim().is_empty()
                || m.timestamp.is_some_and(|t| t > 253402300799)
            {
                return Err((
                    400,
                    "session messages need unique IDs, user/assistant roles and nonempty text",
                ));
            }
        }
        // Encoded size, including escaping, is the actual transport budget.
        if serde_json::to_vec(&export).unwrap().len() > MAX_EXPORT {
            return Err((413, "encoded session export exceeds 4 MiB"));
        }
        Ok(export)
    }
}
struct Upload {
    id: String,
    size: usize,
    base: u64,
    data: String,
    touched: Instant,
    chunks: usize,
}
pub struct History {
    pub enabled: bool,
    pub(super) suggest: bool,
    export: Option<Export>,
    upload: Option<Upload>,
    publisher: Option<(String, Instant)>,
    source: &'static str,
    updated: u64,
}
impl Default for History {
    fn default() -> Self {
        Self {
            enabled: false,
            suggest: false,
            export: None,
            upload: None,
            publisher: None,
            source: "waiting",
            updated: 0,
        }
    }
}
impl History {
    pub fn revision(&self) -> u64 {
        self.export.as_ref().map_or(0, |e| e.revision)
    }
    pub fn attached(&self) -> bool {
        self.publisher.is_some()
    }
    pub fn tick(&mut self, now: Instant) -> bool {
        if self
            .upload
            .as_ref()
            .is_some_and(|u| now.duration_since(u.touched) >= Duration::from_secs(120))
        {
            self.upload = None;
        }
        if self
            .publisher
            .as_ref()
            .is_some_and(|(_, t)| now.duration_since(*t) >= Duration::from_secs(45))
        {
            self.publisher = None;
            self.upload = None;
            self.source = "disconnected";
            return true;
        }
        false
    }
    pub fn metadata(&self) -> Value {
        json!({"revision":self.revision(),"complete":self.export.as_ref().is_some_and(|e| e.complete),
            "source":"agent_export","kind":self.export.as_ref().map_or("native", |e| e.kind.as_str()),"source_state":self.source,"updated_at":self.updated,
            "message_count":self.export.as_ref().map_or(0, |e| e.messages.len())})
    }
    pub fn snapshot(&self) -> Value {
        let mut v = self.metadata();
        v["messages"] = self
            .export
            .as_ref()
            .map_or_else(|| json!([]), |e| json!(e.messages));
        v
    }
    pub fn attach(&mut self, publisher: &str) -> Result<()> {
        self.tick(Instant::now());
        if !super::state::valid_id(publisher) {
            return Err((400, "invalid publisher ID"));
        }
        if self.publisher.as_ref().is_some_and(|(p, _)| p != publisher) {
            return Err((409, "session publisher already attached"));
        }
        self.publisher = Some((publisher.into(), Instant::now()));
        Ok(())
    }
    fn owner(&mut self, publisher: &str) -> Result<()> {
        self.tick(Instant::now());
        if self.publisher.as_ref().is_none_or(|(p, _)| p != publisher) {
            return Err((409, "session publisher lease expired or replaced"));
        }
        self.publisher.as_mut().unwrap().1 = Instant::now();
        Ok(())
    }
    pub fn heartbeat(&mut self, publisher: &str, following: bool, error: bool) -> Result<bool> {
        self.owner(publisher)?;
        let next = if !following {
            "paused"
        } else if error {
            "error"
        } else {
            "following"
        };
        let changed = self.source != next;
        self.source = next;
        if !following {
            self.publisher = None;
            self.upload = None;
        }
        Ok(changed)
    }
    pub fn begin(&mut self, publisher: &str, id: String, size: usize, base: u64) -> Result<()> {
        self.owner(publisher)?;
        if !super::state::valid_id(&id) || size == 0 || size > MAX_EXPORT {
            return Err((413, "invalid session upload size or ID"));
        }
        if base != self.revision() {
            return Err((409, "session history changed; reload before publishing"));
        }
        if self.upload.is_some() {
            return Err((409, "session upload already in progress"));
        }
        self.upload = Some(Upload {
            id,
            size,
            base,
            data: String::new(),
            touched: Instant::now(),
            chunks: 0,
        });
        Ok(())
    }
    pub fn chunk(&mut self, publisher: &str, id: &str, offset: usize, data: &str) -> Result<()> {
        self.owner(publisher)?;
        let u = self
            .upload
            .as_mut()
            .filter(|u| u.id == id)
            .ok_or((409, "unknown session upload"))?;
        if data.is_empty()
            || data.len() > CHUNK
            || u.chunks >= 512
            || offset != u.data.len()
            || u.data.len() + data.len() > u.size
        {
            return Err((400, "invalid session chunk size, count or offset"));
        }
        u.data.push_str(data);
        u.chunks += 1;
        u.touched = Instant::now();
        Ok(())
    }
    pub fn commit(&mut self, publisher: &str, id: &str, now: u64) -> Result<bool> {
        self.owner(publisher)?;
        if self.upload.as_ref().is_none_or(|u| u.id != id) {
            return Err((409, "unknown session upload"));
        }
        let u = self.upload.take().unwrap();
        if u.data.len() != u.size || u.base != self.revision() {
            return Err((409, "incomplete or stale session upload"));
        }
        let export = Export::parse(u.data.as_bytes())?;
        if let Some(previous) = &self.export {
            if previous == &export {
                return Ok(false);
            }
            if previous.session_id != export.session_id || export.revision <= previous.revision {
                return Err((409, "session identity changed or revision is stale"));
            }
            // The dashboard follows a bounded window of JSONL in suggest rooms.
            // Explicit watch/talk exports still have to retain every previous ID.
            if export.kind != "terminal" && (!self.suggest || export.complete) {
                let ids: HashSet<_> = export.messages.iter().map(|m| &m.id).collect();
                if previous.messages.iter().any(|m| !ids.contains(&m.id)) {
                    return Err((
                        409,
                        "session export must retain previously published messages",
                    ));
                }
            }
        }
        self.export = Some(export);
        self.enabled = true;
        self.updated = now;
        // A live pane keeps following across uploads, including between
        // heartbeats. Standalone exports may be one-off snapshots.
        if !self.suggest || self.source != "following" {
            self.source = "published";
        }
        Ok(true)
    }
}

fn read_export(path: &std::path::Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(std::io::Error::other(
            "session export must be a regular file, not a symlink",
        ));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return Err(std::io::Error::other(
                "session export must not be a reparse point",
            ));
        }
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other(
            "session export is not a regular file",
        ));
    }
    let mut data = Vec::new();
    file.take((MAX_EXPORT + 1) as u64).read_to_end(&mut data)?;
    Export::parse(&data).map_err(|(_, e)| std::io::Error::other(e))?;
    Ok(data)
}
pub async fn command(path: &str, command: super::worker::Control) -> std::io::Result<Value> {
    let answer = super::local_control(path, command).await?;
    if answer.status >= 300 {
        return Err(std::io::Error::other(
            answer.value["error"]
                .as_str()
                .unwrap_or("session control failed"),
        ));
    }
    Ok(answer.value)
}
pub async fn upload(path: &str, publisher: &str, base: u64, data: &[u8]) -> std::io::Result<Value> {
    use super::worker::Control;
    let id = aih_ohttp::hex(&aih_ohttp::rand_bytes::<16>());
    command(
        path,
        Control::HistoryBegin {
            publisher: publisher.into(),
            upload_id: id.clone(),
            size: data.len(),
            base,
        },
    )
    .await?;
    let text = std::str::from_utf8(data).map_err(std::io::Error::other)?;
    let mut at = 0;
    while at < text.len() {
        let mut end = (at + CHUNK).min(text.len());
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        command(
            path,
            Control::HistoryChunk {
                publisher: publisher.into(),
                upload_id: id.clone(),
                offset: at,
                data: text[at..end].into(),
            },
        )
        .await?;
        at = end;
    }
    command(
        path,
        Control::HistoryCommit {
            publisher: publisher.into(),
            upload_id: id,
        },
    )
    .await
}
/// A retained local publisher. File paths and raw exports never reach public metadata.
pub async fn publish_file(path: &str, file: &std::path::Path, follow: bool) -> std::io::Result<()> {
    use super::worker::Control;
    let initial = read_export(file)?;
    let publisher = aih_ohttp::hex(&aih_ohttp::rand_bytes::<16>());
    let attached = command(
        path,
        Control::HistoryAttach {
            publisher: publisher.clone(),
        },
    )
    .await?;
    let result = async {
        let mut terminate = crate::shutdown::Signal::terminate()
            .map_err(std::io::Error::other)?;
        let mut accepted = upload(path,&publisher,attached["revision"].as_u64().unwrap_or(0),&initial).await?;
        crate::cli_println!("{}",accepted)?;
        if !follow { return Ok(()); }
        let mut last = initial;
        let mut heartbeat = Instant::now() - Duration::from_secs(15);
        let mut had_error = false;
        loop {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => return Ok(()),
                _ = terminate.recv() => return Ok(()),
                _ = tokio::time::sleep(Duration::from_secs(1)) => {}
            }
            let error = match read_export(file) {
                Ok(data) => {
                    if data != last {
                        accepted = upload(path,&publisher,accepted["revision"].as_u64().unwrap(),&data).await?;
                        last = data;
                        crate::cli_println!("{}",accepted)?;
                    }
                    false
                }
                Err(_) => true,
            };
            if heartbeat.elapsed() >= Duration::from_secs(15) || error != had_error {
                command(path,Control::HistoryHeartbeat {publisher:publisher.clone(),following:true,error}).await?;
                heartbeat = Instant::now();
                if error && !had_error { crate::cli_eprintln!("Session export is invalid or unavailable; retaining the last published history")?; }
                had_error = error;
            }
        }
    }.await;
    let _ = command(
        path,
        Control::HistoryHeartbeat {
            publisher,
            following: false,
            error: false,
        },
    )
    .await;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    fn export(revision: u64, text: &str) -> String {
        json!({"version":1,"session_id":"fixture","revision":revision,"complete":true,
            "messages":[{"id":"one","role":"user","text":text}]})
        .to_string()
    }
    fn put(h: &mut History, p: &str, s: &str) -> Result<bool> {
        let id = "b".repeat(32);
        h.begin(p, id.clone(), s.len(), h.revision())?;
        for (i, chunk) in s.as_bytes().chunks(CHUNK).enumerate() {
            h.chunk(p, &id, i * CHUNK, std::str::from_utf8(chunk).unwrap())?;
        }
        h.commit(p, &id, 10)
    }
    #[test]
    fn terminal_exports_slide_and_native_exports_must_retain() {
        let screen = |revision: u64, id: &str, kind: &str| {
            json!({"version":1,"session_id":"fixture","revision":revision,"complete":false,"kind":kind,
                "messages":[{"id":id,"role":"assistant","text":"$ ls"}]})
            .to_string()
        };
        let mut h = History::default();
        let p = "a".repeat(32);
        h.attach(&p).unwrap();
        assert!(put(&mut h, &p, &screen(1, "s1", "terminal")).unwrap());
        assert!(put(&mut h, &p, &screen(2, "s2", "terminal")).unwrap());
        assert_eq!(h.metadata()["kind"], "terminal");
        assert_eq!(
            Export::parse(screen(1, "s1", "video").as_bytes())
                .unwrap_err()
                .0,
            400
        );
        let mut n = History::default();
        n.attach(&p).unwrap();
        assert!(put(&mut n, &p, &screen(1, "s1", "native")).unwrap());
        assert_eq!(
            put(&mut n, &p, &screen(2, "s2", "native")).unwrap_err().0,
            409
        );
        assert_eq!(n.metadata()["kind"], "native");
        n.suggest = true;
        n.heartbeat(&p, true, false).unwrap();
        assert!(put(&mut n, &p, &screen(2, "s2", "native")).unwrap());
        assert_eq!(n.metadata()["source_state"], "following");
        assert!(put(&mut n, &p, &export(3, "complete")).is_err());
    }
    #[test]
    fn uploads_are_atomic_idempotent_and_fenced() {
        let mut h = History::default();
        let p = "a".repeat(32);
        h.attach(&p).unwrap();
        let first = export(1, "earlier owner turn");
        h.begin(&p, "c".repeat(32), first.len(), 0).unwrap();
        h.chunk(&p, &"c".repeat(32), 0, &first).unwrap();
        assert_eq!(h.snapshot()["messages"], json!([]));
        assert!(h.attach(&"d".repeat(32)).is_err());
        assert!(h.commit(&p, &"c".repeat(32), 10).unwrap());
        assert!(!put(&mut h, &p, &first).unwrap());
        assert!(put(&mut h, &p, &export(1, "conflict")).is_err());
        assert_eq!(h.snapshot()["messages"][0]["text"], "earlier owner turn");
        let missing =
            json!({"version":1,"session_id":"fixture","revision":2,"complete":true,"messages":[]})
                .to_string();
        assert!(put(&mut h, &p, &missing).is_err());
        h.heartbeat(&p, false, false).unwrap();
        h.attach(&"e".repeat(32)).unwrap();
        assert!(h.begin(&p, "f".repeat(32), 10, 1).is_err());
    }
    #[test]
    fn incomplete_invalid_and_oversized_uploads_do_not_replace_history() {
        let mut h = History::default();
        let p = "a".repeat(32);
        h.attach(&p).unwrap();
        put(&mut h, &p, &export(1, "accepted")).unwrap();
        h.begin(&p, "b".repeat(32), 20, 1).unwrap();
        h.chunk(&p, &"b".repeat(32), 0, "{}").unwrap();
        assert!(h.commit(&p, &"b".repeat(32), 10).is_err());
        assert!(put(&mut h, &p, "{invalid}").is_err());
        assert!(h.begin(&p, "c".repeat(32), MAX_EXPORT + 1, 1).is_err());
        assert_eq!(h.revision(), 1);
        assert!(
            Export::parse(export(1, "ok").replace("\"user\"", "\"system\"").as_bytes()).is_err()
        );
    }
    #[test]
    fn multi_frame_bootstrap_and_publisher_loss_preserve_snapshot() {
        let mut h = History::default();
        let p = "a".repeat(32);
        h.attach(&p).unwrap();
        let text = "x".repeat(800_000);
        put(&mut h, &p, &export(1, &text)).unwrap();
        assert_eq!(h.snapshot()["messages"][0]["text"], text);
        assert!(h.tick(Instant::now() + Duration::from_secs(46)));
        assert_eq!(h.metadata()["source_state"], "disconnected");
        assert_eq!(h.revision(), 1);
    }
}
