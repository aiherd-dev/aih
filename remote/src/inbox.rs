use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path as FsPath, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use typeshare::typeshare;

use crate::paste_image::CHUNK;

pub(crate) const MAX_ITEM: usize = 24 * CHUNK;
const CAP: u64 = 1024 * 1024 * 1024;
const PARTIAL_TTL: u64 = 24 * 60 * 60;

type Failure = (StatusCode, &'static str);
type Result<T> = std::result::Result<T, Failure>;
const IO_ERROR: Failure = (
    StatusCode::INTERNAL_SERVER_ERROR,
    "Inbox could not be written on the herd",
);
const REMOVED: Failure = (
    StatusCode::GONE,
    "This item's file was removed to save space",
);

pub(crate) fn invisible_mark(c: char) -> bool {
    matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[typeshare]
pub struct InboxItemJson {
    pub id: String,
    pub kind: String,
    pub sender_device: Option<String>,
    pub sender_name: String,
    pub via: String,
    pub size: u32,
    pub mime: String,
    pub filename: Option<String>,
    #[typeshare(serialized_as = "I54")]
    pub received_at: i64,
    pub removed: bool,
}

#[derive(Serialize)]
#[typeshare]
pub struct InboxCapJson {
    pub max_bytes: u32,
    pub chunk_bytes: u32,
}

pub fn cap() -> InboxCapJson {
    InboxCapJson {
        max_bytes: MAX_ITEM as u32,
        chunk_bytes: CHUNK as u32,
    }
}

pub(crate) struct Sender {
    pub device: Option<String>,
    pub name: String,
    pub via: String,
}

#[derive(Deserialize)]
pub(crate) struct Upload {
    upload_id: String,
    kind: String,
    filename: Option<String>,
    mime: String,
    offset: usize,
    total_bytes: usize,
    data: String,
}

#[derive(Serialize, Deserialize, Debug)]
pub(crate) struct InboxAck {
    pub complete: bool,
    pub next_offset: usize,
    pub id: Option<String>,
    #[serde(skip)]
    pub committed_now: bool,
}

pub(crate) struct Store {
    pub root: PathBuf,
    pub cap: u64,
}

fn rev() -> &'static tokio::sync::watch::Sender<u64> {
    static REV: OnceLock<tokio::sync::watch::Sender<u64>> = OnceLock::new();
    REV.get_or_init(|| tokio::sync::watch::channel(0).0)
}

pub fn rev_rx() -> tokio::sync::watch::Receiver<u64> {
    rev().subscribe()
}

fn bump() {
    rev().send_modify(|r| *r += 1);
}

fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &FsPath) -> Option<T> {
    serde_json::from_slice(&fs::read(path).ok()?).ok()
}

impl Store {
    fn inbox_alerts_clear(&self, recipient: &str) -> bool {
        let entries = match fs::read_dir(&self.root) {
            Ok(entries) => entries,
            Err(error) => return error.kind() == std::io::ErrorKind::NotFound,
        };
        entries
            .map(|entry| {
                let entry = entry.ok()?;
                if !valid_id(entry.file_name().to_str()?) {
                    return Some(true);
                }
                let data = match fs::read(entry.path().join("meta.json")) {
                    Ok(data) => data,
                    // Uploads become eligible only after their metadata commits.
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        return Some(true)
                    }
                    Err(_) => return None,
                };
                let item: InboxItemJson = serde_json::from_slice(&data).ok()?;
                // Inbox has no read marker. An item the recipient could have
                // been alerted about stays eligible until it is removed.
                Some(item.removed || item.sender_device.as_deref() == Some(recipient))
            })
            .all(|clear| clear == Some(true))
    }

    pub(crate) fn put(&self, sender: &Sender, mut up: Upload, at: i64) -> Result<InboxAck> {
        up.filename = up
            .filename
            .map(|n| n.chars().filter(|c| !invisible_mark(*c)).collect());
        let mime_ok = !up.mime.is_empty()
            && up.mime.len() <= 255
            && up.mime.bytes().all(|b| b.is_ascii_graphic() || b == b' ');
        let name_ok = match (up.kind.as_str(), &up.filename) {
            ("text", None) => true,
            ("file", Some(n)) => {
                !n.is_empty() && n.len() <= 255 && !n.chars().any(char::is_control)
            }
            _ => false,
        };
        if up.upload_id.len() != 36
            || !up
                .upload_id
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b'-')
            || !mime_ok
            || !name_ok
        {
            return Err((StatusCode::BAD_REQUEST, "Invalid inbox upload"));
        }
        if up.total_bytes > MAX_ITEM || up.data.len() > CHUNK.div_ceil(3) * 4 {
            return Err((
                StatusCode::PAYLOAD_TOO_LARGE,
                "Item exceeds the 24 MiB limit or chunk exceeds 1 MiB",
            ));
        }
        let bytes = STANDARD
            .decode(&up.data)
            .map_err(|_| (StatusCode::BAD_REQUEST, "Invalid inbox base64"))?;
        if up.offset > up.total_bytes || bytes.len() > up.total_bytes - up.offset {
            return Err((StatusCode::BAD_REQUEST, "Invalid inbox chunk bounds"));
        }
        aih_platform::private_dir(&self.root).map_err(|_| IO_ERROR)?;
        let owner = sender.device.as_deref().unwrap_or(&sender.via);
        let digest = format!(
            "{:x}",
            Sha256::digest(format!("{owner}\0{}", up.upload_id).as_bytes())
        );
        let id = digest[..32].to_string();
        let dir = self.root.join(&id);
        if dir.join("meta.json").exists() {
            return Ok(InboxAck {
                complete: true,
                next_offset: up.total_bytes,
                id: Some(id),
                committed_now: false,
            });
        }
        let pending_path = dir.join("upload.json");
        let item = match read_json::<InboxItemJson>(&pending_path) {
            Some(item) => {
                if item.size as usize != up.total_bytes
                    || item.mime != up.mime
                    || item.kind != up.kind
                    || item.filename != up.filename
                {
                    return Err((
                        StatusCode::CONFLICT,
                        "Upload ID was already used for another item",
                    ));
                }
                item
            }
            None => {
                if up.offset != 0 {
                    return Err((
                        StatusCode::CONFLICT,
                        "Restart inbox upload from offset zero",
                    ));
                }
                aih_platform::private_dir(&dir).map_err(|_| IO_ERROR)?;
                let item = InboxItemJson {
                    id: id.clone(),
                    kind: up.kind,
                    sender_device: sender.device.clone(),
                    sender_name: sender.name.clone(),
                    via: sender.via.clone(),
                    size: up.total_bytes as u32,
                    mime: up.mime,
                    filename: up.filename,
                    received_at: at,
                    removed: false,
                };
                let _ = fs::remove_file(dir.join("payload.part"));
                aih_platform::atomic_write(&pending_path, &serde_json::to_vec(&item).unwrap())
                    .map_err(|_| IO_ERROR)?;
                item
            }
        };
        let part = dir.join("payload.part");
        if !part.exists() {
            let _ = fs::rename(dir.join("payload"), &part);
        }
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(&part)
            .map_err(|_| IO_ERROR)?;
        let have = file.metadata().map_err(|_| IO_ERROR)?.len() as usize;
        if up.offset < have {
            if up.offset + bytes.len() > have {
                return Err((StatusCode::CONFLICT, "Overlapping inbox chunks"));
            }
            let mut existing = vec![0; bytes.len()];
            file.seek(SeekFrom::Start(up.offset as u64))
                .and_then(|_| file.read_exact(&mut existing))
                .map_err(|_| IO_ERROR)?;
            if existing != bytes {
                return Err((StatusCode::CONFLICT, "Retry contains different bytes"));
            }
        } else if up.offset == have {
            file.write_all(&bytes)
                .and_then(|_| file.sync_data())
                .map_err(|_| IO_ERROR)?;
        } else {
            return Err((
                StatusCode::CONFLICT,
                "Inbox chunk offset is not the next offset",
            ));
        }
        let next = file.metadata().map_err(|_| IO_ERROR)?.len() as usize;
        drop(file);
        if next < item.size as usize {
            return Ok(InboxAck {
                complete: false,
                next_offset: next,
                id: None,
                committed_now: false,
            });
        }
        fs::rename(&part, dir.join("payload")).map_err(|_| IO_ERROR)?;
        aih_platform::atomic_write(&dir.join("meta.json"), &serde_json::to_vec(&item).unwrap())
            .map_err(|_| IO_ERROR)?;
        let _ = fs::remove_file(&pending_path);
        self.evict();
        bump();
        Ok(InboxAck {
            complete: true,
            next_offset: next,
            id: Some(id),
            committed_now: true,
        })
    }

    fn committed(&self) -> Vec<InboxItemJson> {
        let Ok(dirs) = fs::read_dir(&self.root) else {
            return Vec::new();
        };
        dirs.flatten()
            .filter_map(|d| read_json::<InboxItemJson>(&d.path().join("meta.json")))
            .collect()
    }

    pub(crate) fn list(&self) -> Vec<InboxItemJson> {
        let mut items = self.committed();
        items.sort_by(|a, b| {
            b.received_at
                .cmp(&a.received_at)
                .then_with(|| b.id.cmp(&a.id))
        });
        items
    }

    pub(crate) fn get(&self, id: &str) -> Result<(InboxItemJson, PathBuf)> {
        if !valid_id(id) {
            return Err((StatusCode::BAD_REQUEST, "Invalid inbox item"));
        }
        let dir = self.root.join(id);
        let item: InboxItemJson = read_json(&dir.join("meta.json"))
            .ok_or((StatusCode::NOT_FOUND, "No such inbox item"))?;
        if item.removed {
            return Err(REMOVED);
        }
        Ok((item, dir.join("payload")))
    }

    pub(crate) fn delete(&self, id: &str) -> Result<()> {
        if !valid_id(id) {
            return Err((StatusCode::BAD_REQUEST, "Invalid inbox item"));
        }
        let dir = self.root.join(id);
        if !dir.exists() {
            return Err((StatusCode::NOT_FOUND, "No such inbox item"));
        }
        fs::remove_dir_all(dir).map_err(|_| IO_ERROR)?;
        bump();
        Ok(())
    }

    fn evict(&self) {
        let size = |p: PathBuf| fs::metadata(p).map_or(0, |m| m.len());
        let partials: u64 = fs::read_dir(&self.root)
            .into_iter()
            .flatten()
            .flatten()
            .map(|d| size(d.path().join("payload.part")))
            .sum();
        let mut live: Vec<InboxItemJson> = self
            .committed()
            .into_iter()
            .filter(|i| !i.removed)
            .collect();
        live.sort_by_key(|i| i.received_at);
        let mut total = partials + live.iter().map(|i| i.size as u64).sum::<u64>();
        for mut item in live {
            if total <= self.cap {
                break;
            }
            let dir = self.root.join(&item.id);
            item.removed = true;
            if aih_platform::atomic_write(
                &dir.join("meta.json"),
                &serde_json::to_vec(&item).unwrap(),
            )
            .is_ok()
            {
                let _ = fs::remove_file(dir.join("payload"));
                total -= item.size as u64;
            }
        }
    }

    pub(crate) fn sweep(&self, at: i64) {
        let Ok(dirs) = fs::read_dir(&self.root) else {
            return;
        };
        for d in dirs.flatten() {
            let path = d.path();
            if path.join("meta.json").exists() {
                continue;
            }
            let fresh = read_json::<InboxItemJson>(&path.join("upload.json"))
                .is_some_and(|i| at - i.received_at < PARTIAL_TTL as i64);
            if !fresh {
                let _ = fs::remove_dir_all(path);
            }
        }
    }
}

type Names = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

pub(crate) struct Inbox {
    store: Mutex<Store>,
    names: Names,
}

pub fn router(ctl: crate::http_backend::Ctl) -> Router {
    let store = Store {
        root: ctl.inbox_root(),
        cap: CAP,
    };
    store.sweep(now());
    routes(Arc::new(Inbox {
        store: Mutex::new(store),
        names: Arc::new(move |id| ctl.device_name(id)),
    }))
}

fn routes(inbox: Arc<Inbox>) -> Router {
    Router::new()
        .route("/api/inbox", get(list))
        .route("/api/notifications/private-alert", get(private_alert))
        .route("/api/inbox/upload", post(upload))
        .route("/api/inbox/{id}", get(fetch).delete(remove))
        .layer(DefaultBodyLimit::max(2 * CHUNK))
        .with_state(inbox)
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn sender(
    inbox: &Inbox,
    headers: &HeaderMap,
    device: Option<Extension<crate::http_backend::DeviceId>>,
    via: Option<Extension<crate::http_backend::ViaTag>>,
    tunneled: bool,
) -> Sender {
    let via = if tunneled {
        Some("relay".to_string())
    } else {
        via.map(|Extension(v)| v.0)
    };
    let device = device.map(|Extension(d)| d.0).or_else(|| {
        headers
            .get(crate::ohttp::DEVICE_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    });
    match (device, via) {
        (Some(d), via) => Sender {
            name: (inbox.names)(&d).unwrap_or_else(|| "a paired device".into()),
            via: via.unwrap_or_else(|| "relay".into()),
            device: Some(d),
        },
        (None, Some(via)) => Sender {
            device: None,
            name: "unauthenticated listener".into(),
            via,
        },
        (None, None) => Sender {
            device: None,
            name: "this Mac".into(),
            via: "socket".into(),
        },
    }
}

fn failure((status, error): Failure) -> Response {
    (status, Json(serde_json::json!({"error": error}))).into_response()
}

fn no_store(mut r: Response) -> Response {
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

async fn upload(
    State(inbox): State<Arc<Inbox>>,
    headers: HeaderMap,
    device: Option<Extension<crate::http_backend::DeviceId>>,
    via: Option<Extension<crate::http_backend::ViaTag>>,
    tunneled: Option<Extension<crate::http_backend::Tunneled>>,
    Json(up): Json<Upload>,
) -> Response {
    let who = sender(&inbox, &headers, device, via, tunneled.is_some());
    let shared_by = who.device.clone();
    let body = crate::push::inbox_body(&who.name, up.filename.as_deref());
    let result = tokio::task::spawn_blocking(move || {
        inbox
            .store
            .lock()
            .map_err(|_| IO_ERROR)?
            .put(&who, up, now())
    })
    .await
    .unwrap_or(Err(IO_ERROR));
    no_store(match result {
        Ok(ack) => {
            if ack.committed_now {
                crate::web::queue_inbox_push(shared_by, body);
            }
            Json(ack).into_response()
        }
        Err(f) => failure(f),
    })
}

async fn private_alert(
    State(inbox): State<Arc<Inbox>>,
    device: Option<Extension<crate::http_backend::DeviceId>>,
) -> Response {
    let Some(Extension(device)) = device else {
        return StatusCode::FORBIDDEN.into_response();
    };
    let remove = if let Some(socket) = crate::web::sidecar_socket().filter(|_| aih_swarm::private())
    {
        let target = crate::client::Target::Unix(socket);
        let pane = tokio::time::timeout(
            std::time::Duration::from_millis(300),
            crate::client::get_json::<Option<bool>>(&target, "/api/internal/notification-eligible"),
        )
        .await;
        matches!(pane, Ok(Ok(Some(false))))
            && tokio::task::spawn_blocking(move || {
                inbox
                    .store
                    .lock()
                    .is_ok_and(|store| store.inbox_alerts_clear(&device.0))
            })
            .await
            .unwrap_or(false)
    } else {
        false
    };
    no_store(Json(serde_json::json!({ "remove": remove })).into_response())
}

async fn list(State(inbox): State<Arc<Inbox>>) -> Response {
    let items = tokio::task::spawn_blocking(move || {
        inbox.store.lock().map(|s| s.list()).unwrap_or_default()
    })
    .await
    .unwrap_or_default();
    no_store(Json(items).into_response())
}

async fn fetch(State(inbox): State<Arc<Inbox>>, Path(id): Path<String>) -> Response {
    let result = tokio::task::spawn_blocking(move || {
        let (_, path) = inbox.store.lock().map_err(|_| IO_ERROR)?.get(&id)?;
        fs::read(path).map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => REMOVED,
            _ => IO_ERROR,
        })
    })
    .await
    .unwrap_or(Err(IO_ERROR));
    let mut r = match result {
        Ok(bytes) => bytes.into_response(),
        Err(f) => return no_store(failure(f)),
    };
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    h.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment"),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    no_store(r)
}

async fn remove(State(inbox): State<Arc<Inbox>>, Path(id): Path<String>) -> Response {
    let result =
        tokio::task::spawn_blocking(move || inbox.store.lock().map_err(|_| IO_ERROR)?.delete(&id))
            .await
            .unwrap_or(Err(IO_ERROR));
    no_store(match result {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(f) => failure(f),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    const UP: &str = "12345678-1234-1234-1234-123456789abc";

    fn phone() -> Sender {
        Sender {
            device: Some("dev-a".into()),
            name: "Pixel".into(),
            via: "relay".into(),
        }
    }

    fn upload(kind: &str, data: &[u8], offset: usize, total: usize) -> Upload {
        Upload {
            upload_id: UP.into(),
            kind: kind.into(),
            filename: (kind == "file").then(|| "שלום.pdf".into()),
            mime: if kind == "text" {
                "text/plain".into()
            } else {
                "application/pdf".into()
            },
            offset,
            total_bytes: total,
            data: STANDARD.encode(data),
        }
    }

    #[test]
    fn private_alert_is_kept_for_inbox_activity_or_uncertain_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store {
            root: dir.path().join("inbox"),
            cap: CAP,
        };
        assert!(store.inbox_alerts_clear("dev-b"));
        let half = store.put(&phone(), upload("text", b"a", 0, 2), 1).unwrap();
        assert!(!half.complete);
        assert!(store.inbox_alerts_clear("dev-b"));

        let item = store
            .put(&phone(), upload("text", b"b", 1, 2), 2)
            .unwrap()
            .id
            .unwrap();
        assert!(store.inbox_alerts_clear("dev-a"));
        assert!(!store.inbox_alerts_clear("dev-b"));

        let meta = store.root.join(&item).join("meta.json");
        let original = fs::read(&meta).unwrap();
        fs::write(&meta, b"{").unwrap();
        assert!(!store.inbox_alerts_clear("dev-b"));
        fs::write(&meta, original).unwrap();

        store.delete(&item).unwrap();
        assert!(store.inbox_alerts_clear("dev-b"));
    }

    #[test]
    fn commits_and_deletes_bump_the_revision() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store {
            root: dir.path().join("inbox"),
            cap: CAP,
        };
        let rx = rev_rx();
        let start = *rx.borrow();
        store.put(&phone(), upload("text", b"x", 0, 1), 1).unwrap();
        let id = store.list()[0].id.clone();
        store.delete(&id).unwrap();
        assert!(*rx.borrow() >= start + 2);
    }

    #[test]
    fn text_commits_in_one_chunk_with_sender() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store {
            root: dir.path().join("inbox"),
            cap: CAP,
        };
        let ack = store
            .put(&phone(), upload("text", b"hello", 0, 5), 100)
            .unwrap();
        assert!(ack.complete && ack.committed_now);
        let replay = store
            .put(&phone(), upload("text", b"hello", 0, 5), 101)
            .unwrap();
        assert!(replay.complete && !replay.committed_now);
        let items = store.list();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].kind, "text");
        assert_eq!(items[0].sender_name, "Pixel");
        assert_eq!(items[0].sender_device.as_deref(), Some("dev-a"));
        let (_, path) = store.get(&items[0].id).unwrap();
        assert_eq!(fs::read(path).unwrap(), b"hello");
    }

    #[test]
    fn file_resumes_and_keeps_unicode_name_out_of_paths() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store {
            root: dir.path().join("inbox"),
            cap: CAP,
        };
        let a = store
            .put(&phone(), upload("file", b"abc", 0, 6), 1)
            .unwrap();
        assert_eq!((a.complete, a.next_offset), (false, 3));
        let again = store
            .put(&phone(), upload("file", b"abc", 0, 6), 2)
            .unwrap();
        assert_eq!(again.next_offset, 3);
        let b = store
            .put(&phone(), upload("file", b"def", 3, 6), 3)
            .unwrap();
        assert!(b.complete);
        let item = &store.list()[0];
        assert_eq!(item.filename.as_deref(), Some("שלום.pdf"));
        let (_, path) = store.get(&item.id).unwrap();
        assert_eq!(path.file_name().unwrap(), "payload");
        assert_eq!(fs::read(path).unwrap(), b"abcdef");
    }

    #[test]
    fn retry_after_crash_between_rename_and_meta_commits() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store {
            root: dir.path().join("inbox"),
            cap: CAP,
        };
        store.put(&phone(), upload("file", b"ab", 0, 4), 1).unwrap();
        let item = fs::read_dir(&store.root)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        fs::remove_file(item.join("payload.part")).unwrap();
        fs::write(item.join("payload"), b"abcd").unwrap();
        let ack = store.put(&phone(), upload("file", b"cd", 2, 4), 1).unwrap();
        assert!(ack.complete);
        let (_, path) = store.get(&ack.id.unwrap()).unwrap();
        assert_eq!(fs::read(path).unwrap(), b"abcd");
    }

    #[test]
    fn rejects_bad_kind_oversize_and_gaps() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store {
            root: dir.path().join("inbox"),
            cap: CAP,
        };
        assert_eq!(
            store
                .put(&phone(), upload("url", b"x", 0, 1), 1)
                .unwrap_err()
                .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            store
                .put(&phone(), upload("file", b"x", 0, MAX_ITEM + 1), 1)
                .unwrap_err()
                .0,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        store.put(&phone(), upload("file", b"ab", 0, 4), 1).unwrap();
        assert_eq!(
            store
                .put(&phone(), upload("file", b"d", 3, 4), 1)
                .unwrap_err()
                .0,
            StatusCode::CONFLICT
        );
    }

    #[test]
    fn eviction_leaves_tombstones_oldest_first() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store {
            root: dir.path().join("inbox"),
            cap: 8,
        };
        let mut sender = phone();
        for (i, body) in [b"aaaa", b"bbbb", b"cccc"].iter().enumerate() {
            sender.device = Some(format!("dev-{i}"));
            store
                .put(&sender, upload("text", *body, 0, 4), i as i64)
                .unwrap();
        }
        let items = store.list();
        assert_eq!(items.len(), 3);
        assert!(!items[0].removed && !items[1].removed);
        assert!(items[2].removed);
        assert_eq!(store.get(&items[2].id).unwrap_err().0, StatusCode::GONE);
    }

    #[test]
    fn sweep_drops_uncommitted_and_stale_partials_only() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("inbox");
        let store = Store {
            root: root.clone(),
            cap: CAP,
        };
        store.put(&phone(), upload("file", b"ab", 0, 4), 0).unwrap();
        fs::create_dir(root.join("junk")).unwrap();
        store.sweep(10);
        assert!(!root.join("junk").exists());
        assert_eq!(fs::read_dir(&root).unwrap().count(), 1);
        store.sweep(PARTIAL_TTL as i64 + 1);
        assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
    }

    #[test]
    fn delete_removes_item() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store {
            root: dir.path().join("inbox"),
            cap: CAP,
        };
        store.put(&phone(), upload("text", b"x", 0, 1), 1).unwrap();
        let id = store.list()[0].id.clone();
        store.delete(&id).unwrap();
        assert!(store.list().is_empty());
        assert_eq!(
            store.delete("../etc").unwrap_err().0,
            StatusCode::BAD_REQUEST
        );
    }

    use axum::{body::Body, http::Request};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    fn app(dir: &FsPath) -> Router {
        routes(Arc::new(Inbox {
            store: Mutex::new(Store {
                root: dir.join("inbox"),
                cap: CAP,
            }),
            names: Arc::new(|_| Some("Pixel".into())),
        }))
    }

    type Tweak = Box<dyn FnOnce(&mut Request<Body>)>;

    fn post_text(ext: Option<Tweak>) -> Request<Body> {
        let mut r = Request::builder()
            .method("POST")
            .uri("/api/inbox/upload")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({"upload_id": UP, "kind": "text", "mime": "text/plain", "offset": 0, "total_bytes": 2, "data": "aGk="})
                    .to_string(),
            ))
            .unwrap();
        if let Some(f) = ext {
            f(&mut r)
        }
        r
    }

    async fn only_item(app: &Router) -> InboxItemJson {
        let r = app
            .clone()
            .oneshot(Request::get("/api/inbox").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let items: Vec<InboxItemJson> =
            serde_json::from_slice(&r.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(items.len(), 1);
        items.into_iter().next().unwrap()
    }

    #[tokio::test]
    async fn private_alert_reconciliation_requires_an_authenticated_device() {
        let dir = tempfile::tempdir().unwrap();
        let response = app(dir.path())
            .oneshot(
                Request::get("/api/notifications/private-alert")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn sender_comes_from_transport_not_body() {
        let cases: [(&str, Tweak, bool, &str, &str); 4] = [
            (
                "listener device",
                Box::new(|r| {
                    r.extensions_mut()
                        .insert(crate::http_backend::DeviceId("d1".into()));
                    r.extensions_mut()
                        .insert(crate::http_backend::ViaTag("tailscale".into()));
                }),
                false,
                "Pixel",
                "tailscale",
            ),
            (
                "relay",
                Box::new(|r| {
                    r.headers_mut()
                        .insert(crate::ohttp::DEVICE_HEADER, "d2".parse().unwrap());
                }),
                true,
                "Pixel",
                "relay",
            ),
            (
                "no_auth listener",
                Box::new(|r| {
                    r.extensions_mut()
                        .insert(crate::http_backend::ViaTag("port".into()));
                }),
                false,
                "unauthenticated listener",
                "port",
            ),
            ("socket", Box::new(|_| {}), false, "this Mac", "socket"),
        ];
        for (label, ext, tunneled, name, via) in cases {
            let dir = tempfile::tempdir().unwrap();
            let app = if tunneled {
                crate::tunnel::tag_relay(app(dir.path()), "wss://relay.example.com")
            } else {
                app(dir.path())
            };
            let r = app.clone().oneshot(post_text(Some(ext))).await.unwrap();
            assert_eq!(r.status(), StatusCode::OK, "{label}");
            let item = only_item(&app).await;
            assert_eq!(
                (item.sender_name.as_str(), item.via.as_str()),
                (name, via),
                "{label}"
            );
        }
    }

    #[tokio::test]
    async fn a_payload_evicted_mid_fetch_is_gone_not_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let app = app(dir.path());
        app.clone().oneshot(post_text(None)).await.unwrap();
        let id = only_item(&app).await.id;
        fs::remove_file(dir.path().join("inbox").join(&id).join("payload")).unwrap();
        let r = app
            .clone()
            .oneshot(
                Request::get(format!("/api/inbox/{id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::GONE);
    }

    #[test]
    fn filenames_lose_direction_and_zero_width_marks() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store {
            root: dir.path().join("inbox"),
            cap: CAP,
        };
        let name = |up: &mut Upload| up.filename = Some("invoice\u{202E}fdp\u{200B}.exe".into());
        let mut first = upload("file", b"ab", 0, 4);
        name(&mut first);
        assert!(!store.put(&phone(), first, 1).unwrap().complete);
        let mut second = upload("file", b"cd", 2, 4);
        name(&mut second);
        assert!(store.put(&phone(), second, 1).unwrap().complete);
        assert_eq!(store.list()[0].filename.as_deref(), Some("invoicefdp.exe"));
        let mut only_marks = upload("file", b"x", 0, 1);
        only_marks.upload_id = "22345678-1234-1234-1234-123456789abc".into();
        only_marks.filename = Some("\u{202E}\u{FEFF}".into());
        assert_eq!(
            store.put(&phone(), only_marks, 1).unwrap_err().0,
            StatusCode::BAD_REQUEST
        );
    }

    #[tokio::test]
    async fn download_is_an_opaque_attachment() {
        let dir = tempfile::tempdir().unwrap();
        let app = app(dir.path());
        app.clone().oneshot(post_text(None)).await.unwrap();
        let id = only_item(&app).await.id;
        let r = app
            .clone()
            .oneshot(
                Request::get(format!("/api/inbox/{id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let h = r.headers();
        assert_eq!(h[header::CONTENT_TYPE], "application/octet-stream");
        assert_eq!(h[header::CONTENT_DISPOSITION], "attachment");
        assert_eq!(h[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(h[header::CACHE_CONTROL], "no-store");
        assert_eq!(
            &r.into_body().collect().await.unwrap().to_bytes()[..],
            b"hi"
        );
        let r = app
            .clone()
            .oneshot(
                Request::delete(format!("/api/inbox/{id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::NO_CONTENT);
    }
}
