//! Bounded, resumable image and file staging for terminal paste. Uploading never types
//! into a pane: the initiating client owns its draft and input ordering.
use super::{Ack, CHUNK, MAX_IMAGE};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path as FsPath, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
    extract::{DefaultBodyLimit, Path, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
    Extension, Json, Router,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use image::{ImageFormat, ImageReader};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use typeshare::typeshare;

const CACHE_BYTES: usize = 256 * CHUNK;
const MAX_UPLOADS: usize = 128;
const PARTIAL_TTL: u64 = 15 * 60;
const COMPLETE_TTL: u64 = 24 * 60 * 60;

#[derive(Serialize)]
#[typeshare]
pub struct LimitsJson {
    max_bytes: u32,
    chunk_bytes: u32,
}

pub fn limits() -> LimitsJson {
    LimitsJson {
        max_bytes: MAX_IMAGE as u32,
        chunk_bytes: CHUNK as u32,
    }
}

#[derive(Deserialize)]
struct Chunk {
    upload_id: String,
    mime: String,
    offset: usize,
    total_bytes: usize,
    data: String,
}

#[derive(Deserialize)]
struct FileChunk {
    #[serde(flatten)]
    chunk: Chunk,
    filename: String,
}

#[derive(Serialize, Deserialize)]
struct Metadata {
    mime: String,
    #[serde(default)]
    filename: Option<String>,
    total: usize,
    created: u64,
}

type Failure = (StatusCode, &'static str);
type Result<T> = std::result::Result<T, Failure>;
const IO_ERROR: Failure = (
    StatusCode::INTERNAL_SERVER_ERROR,
    "Attachment could not be stored on the herd",
);

struct Store {
    root: PathBuf,
}
struct Cache {
    store: Mutex<Store>,
    cleanup_started: AtomicBool,
}

fn start_cleanup(cache: &Arc<Cache>) {
    if cache.cleanup_started.swap(true, Ordering::Relaxed) {
        return;
    }
    let weak = Arc::downgrade(cache);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        loop {
            interval.tick().await;
            let Some(cache) = weak.upgrade() else {
                break;
            };
            let _ = tokio::task::spawn_blocking(move || {
                if let Ok(store) = cache.store.lock() {
                    let _ = store.clean(now());
                }
            })
            .await;
        }
    });
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn format(mime: &str) -> Result<(ImageFormat, &'static str)> {
    match mime {
        "image/png" => Ok((ImageFormat::Png, "image.png")),
        "image/jpeg" => Ok((ImageFormat::Jpeg, "image.jpg")),
        "image/webp" => Ok((ImageFormat::WebP, "image.webp")),
        "image/gif" => Ok((ImageFormat::Gif, "image.gif")),
        _ => Err((
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Use a PNG, JPEG, WebP or GIF image",
        )),
    }
}

/// Never use a provider's name as a path. The fixed prefix also avoids
/// Windows device names, leading dots, and collisions with staging metadata.
fn safe_filename(name: &str) -> Result<String> {
    if name.is_empty() || name.len() > 255 {
        return Err((
            StatusCode::BAD_REQUEST,
            "File name must contain 1 to 255 UTF-8 bytes",
        ));
    }
    let mut safe: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    // Leave room for the fixed prefix on filesystems with 255-byte components,
    // preserving the suffix so document type detection still works.
    if safe.len() > 250 {
        safe = format!("{}{}", &safe[..210], &safe[safe.len() - 40..]);
    }
    Ok(format!("file-{}", safe.trim_matches('.')))
}

fn private_dir(path: &FsPath) -> std::io::Result<()> {
    aih_platform::private_dir(path)
}

fn new_file(path: &FsPath) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.create_new(true).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

impl Store {
    /// Both metadata and bytes live on disk, so retries also work after restart.
    #[cfg(test)]
    fn put(&self, owner: &str, tty: &str, chunk: Chunk, at: u64) -> Result<Ack> {
        self.put_attachment(owner, tty, chunk, None, at)
    }

    fn put_attachment(
        &self,
        owner: &str,
        tty: &str,
        chunk: Chunk,
        filename: Option<String>,
        at: u64,
    ) -> Result<Ack> {
        if chunk.upload_id.len() != 36
            || !chunk
                .upload_id
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b'-')
            || tty.is_empty()
            || tty.len() > 128
            || !tty
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_./".contains(&b))
        {
            return Err((
                StatusCode::BAD_REQUEST,
                "Invalid attachment upload or pane ID",
            ));
        }
        let (kind, stored_name) = match &filename {
            Some(name) => {
                if chunk.mime.is_empty()
                    || chunk.mime.len() > 255
                    || !chunk
                        .mime
                        .bytes()
                        .all(|b| b.is_ascii_graphic() || b == b' ')
                {
                    return Err((StatusCode::BAD_REQUEST, "Invalid file MIME type"));
                }
                (None, safe_filename(name)?)
            }
            None => {
                let (kind, name) = format(&chunk.mime)?;
                (Some(kind), name.to_string())
            }
        };
        if (chunk.total_bytes == 0 && kind.is_some())
            || chunk.total_bytes > MAX_IMAGE
            || chunk.data.len() > CHUNK.div_ceil(3) * 4
        {
            return Err((
                StatusCode::PAYLOAD_TOO_LARGE,
                "Attachment exceeds the 16 MiB limit or chunk exceeds 1 MiB",
            ));
        }
        let bytes = STANDARD
            .decode(&chunk.data)
            .map_err(|_| (StatusCode::BAD_REQUEST, "Invalid attachment base64"))?;
        if (bytes.is_empty() && chunk.total_bytes != 0)
            || bytes.len() > CHUNK
            || chunk.offset > chunk.total_bytes
            || bytes.len() > chunk.total_bytes - chunk.offset
        {
            return Err((StatusCode::BAD_REQUEST, "Invalid attachment chunk bounds"));
        }
        private_dir(&self.root).map_err(|_| IO_ERROR)?;
        let (reserved, count) = self.clean(at).map_err(|_| IO_ERROR)?;
        // Identity is asserted by the authenticated transport, not the payload.
        let key = format!(
            "{:x}",
            Sha256::digest(format!("{owner}\0{tty}\0{}", chunk.upload_id).as_bytes())
        );
        let dir = self.root.join(key);
        let meta_path = dir.join("metadata.json");
        let meta = if meta_path.exists() {
            let meta: Metadata =
                serde_json::from_slice(&fs::read(&meta_path).map_err(|_| IO_ERROR)?)
                    .map_err(|_| IO_ERROR)?;
            if meta.mime != chunk.mime
                || meta.total != chunk.total_bytes
                || meta.filename != filename
            {
                return Err((
                    StatusCode::CONFLICT,
                    "Upload ID was already used for another attachment",
                ));
            }
            meta
        } else {
            if chunk.offset != 0 {
                return Err((
                    StatusCode::CONFLICT,
                    "Restart attachment upload from offset zero",
                ));
            }
            if reserved + chunk.total_bytes > CACHE_BYTES || count >= MAX_UPLOADS {
                return Err((
                    StatusCode::TOO_MANY_REQUESTS,
                    "Attachment cache is full; try again after older uploads expire",
                ));
            }
            private_dir(&dir).map_err(|_| IO_ERROR)?;
            let meta = Metadata {
                mime: chunk.mime,
                filename,
                total: chunk.total_bytes,
                created: at,
            };
            // A crash before committing metadata leaves no acknowledged upload.
            // A retry at offset zero may safely restart that incomplete setup.
            let _ = fs::remove_file(dir.join("image.part"));
            let _ = fs::remove_file(dir.join("metadata.part"));
            new_file(&dir.join("image.part")).map_err(|_| IO_ERROR)?;
            new_file(&dir.join("metadata.part"))
                .and_then(|mut f| {
                    f.write_all(&serde_json::to_vec(&meta).unwrap())?;
                    f.sync_data()
                })
                .and_then(|_| fs::rename(dir.join("metadata.part"), &meta_path))
                .map_err(|_| IO_ERROR)?;
            meta
        };
        let complete_path = dir.join(stored_name);
        let complete = complete_path.exists();
        let path = if complete {
            complete_path.clone()
        } else {
            dir.join("image.part")
        };
        let mut file = OpenOptions::new()
            .read(true)
            .write(!complete)
            .open(&path)
            .map_err(|_| IO_ERROR)?;
        let offset = file.metadata().map_err(|_| IO_ERROR)?.len() as usize;
        if chunk.offset < offset {
            if chunk.offset + bytes.len() > offset {
                return Err((StatusCode::CONFLICT, "Overlapping attachment chunks"));
            }
            file.seek(SeekFrom::Start(chunk.offset as u64))
                .map_err(|_| IO_ERROR)?;
            let mut existing = vec![0; bytes.len()];
            file.read_exact(&mut existing).map_err(|_| IO_ERROR)?;
            if existing != bytes {
                return Err((
                    StatusCode::CONFLICT,
                    "Retry contains different attachment bytes",
                ));
            }
        } else if chunk.offset == offset && !complete {
            file.seek(SeekFrom::End(0))
                .and_then(|_| file.write_all(&bytes))
                .and_then(|_| file.sync_data())
                .map_err(|_| IO_ERROR)?;
        } else if !(complete && chunk.total_bytes == 0 && chunk.offset == 0 && bytes.is_empty()) {
            return Err((
                StatusCode::CONFLICT,
                "Attachment chunk offset is not the next offset",
            ));
        }
        let next = file.metadata().map_err(|_| IO_ERROR)?.len() as usize;
        drop(file);
        if next == meta.total && !complete {
            if let Some(kind) = kind {
                let invalid = || {
                    (
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "Image data is invalid or its decoded size exceeds the limit",
                    )
                };
                let checked = (|| {
                    let mut reader = ImageReader::open(&path)
                        .map_err(|_| invalid())?
                        .with_guessed_format()
                        .map_err(|_| invalid())?;
                    if reader.format() != Some(kind) {
                        return Err(invalid());
                    }
                    let mut limits = image::Limits::default();
                    limits.max_image_width = Some(16384);
                    limits.max_image_height = Some(16384);
                    limits.max_alloc = Some(128 * 1024 * 1024);
                    reader.limits(limits);
                    reader.decode().map_err(|_| invalid())?;
                    Ok(())
                })();
                if let Err(error) = checked {
                    let _ = fs::remove_dir_all(&dir);
                    return Err(error);
                }
            }
            fs::rename(&path, &complete_path).map_err(|_| IO_ERROR)?;
        }
        Ok(Ack {
            complete: next == meta.total,
            next_offset: next,
            path: (next == meta.total).then(|| complete_path.to_string_lossy().into_owned()),
        })
    }

    fn clean(&self, at: u64) -> std::io::Result<(usize, usize)> {
        let mut reserved = 0;
        let mut count = 0;
        if !self.root.exists() {
            return Ok((0, 0));
        }
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let dir = entry.path();
            let Ok(meta) = fs::read(dir.join("metadata.json")).and_then(|b| {
                serde_json::from_slice::<Metadata>(&b).map_err(std::io::Error::other)
            }) else {
                continue;
            };
            let filename = match &meta.filename {
                Some(name) => safe_filename(name)
                    .map_err(|_| std::io::Error::other("invalid file metadata"))?,
                None => format(&meta.mime)
                    .map_err(|_| std::io::Error::other("invalid image metadata"))?
                    .1
                    .to_string(),
            };
            let complete = dir.join(filename).exists();
            // Fixed lifetime bounds retries; neither an unfinished upload nor a
            // repeated acknowledgement can keep a cache reservation forever.
            if at.saturating_sub(meta.created) >= if complete { COMPLETE_TTL } else { PARTIAL_TTL }
            {
                fs::remove_dir_all(&dir)?;
            } else {
                reserved += meta.total;
                count += 1;
            }
        }
        Ok((reserved, count))
    }
}

fn cache_root() -> PathBuf {
    let path = if let Some(path) = std::env::var_os("AIH_PASTE_IMAGE_DIR") {
        PathBuf::from(path)
    } else {
        let root = std::env::var_os("XDG_CACHE_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                if cfg!(windows) {
                    if let Some(path) = std::env::var_os("LOCALAPPDATA") {
                        return PathBuf::from(path);
                    }
                }
                let home = PathBuf::from(
                    std::env::var_os("HOME")
                        .or_else(|| std::env::var_os("USERPROFILE"))
                        .unwrap_or_else(|| std::env::temp_dir().into_os_string()),
                );
                if cfg!(target_os = "macos") {
                    home.join("Library/Caches")
                } else if cfg!(windows) {
                    home.join("AppData/Local")
                } else {
                    home.join(".cache")
                }
            });
        root.join("aiherd/pasted-images")
    };
    if path.is_absolute() {
        path
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| std::env::temp_dir())
            .join(path)
    }
}

async fn upload(
    State(cache): State<Arc<Cache>>,
    Path(tty): Path<String>,
    headers: HeaderMap,
    device: Option<Extension<crate::http_backend::DeviceId>>,
    Json(chunk): Json<Chunk>,
) -> Response {
    upload_attachment(cache, tty, headers, device, chunk, None).await
}

async fn upload_file(
    State(cache): State<Arc<Cache>>,
    Path(tty): Path<String>,
    headers: HeaderMap,
    device: Option<Extension<crate::http_backend::DeviceId>>,
    Json(file): Json<FileChunk>,
) -> Response {
    upload_attachment(cache, tty, headers, device, file.chunk, Some(file.filename)).await
}

async fn upload_attachment(
    cache: Arc<Cache>,
    tty: String,
    headers: HeaderMap,
    device: Option<Extension<crate::http_backend::DeviceId>>,
    chunk: Chunk,
    filename: Option<String>,
) -> Response {
    let owner = device
        .map(|Extension(d)| d.0)
        .or_else(|| {
            headers
                .get(crate::ohttp::DEVICE_HEADER)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        })
        .unwrap_or_else(|| "local".into());
    start_cleanup(&cache);
    let result = tokio::task::spawn_blocking(move || {
        cache.store.lock().map_err(|_| IO_ERROR)?.put_attachment(
            &owner,
            &tty,
            chunk,
            filename,
            now(),
        )
    })
    .await;
    let result = result.unwrap_or(Err(IO_ERROR));
    let response = match result {
        Ok(ack) => Json(ack).into_response(),
        Err((status, error)) => (status, Json(serde_json::json!({"error": error}))).into_response(),
    };
    let (mut parts, body) = response.into_parts();
    parts.headers.insert(
        header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    Response::from_parts(parts, body)
}

pub fn router() -> Router {
    // The CLI constructs routers before entering Tokio; start the worker lazily.
    let cache = Arc::new(Cache {
        store: Mutex::new(Store { root: cache_root() }),
        cleanup_started: AtomicBool::new(false),
    });
    Router::new()
        .route("/api/tty/{name}/paste-image", post(upload))
        .route("/api/tty/{name}/paste-file", post(upload_file))
        .layer(DefaultBodyLimit::max(2 * CHUNK))
        .with_state(cache)
}

#[cfg(test)]
mod tests {
    use super::*;
    const ID: &str = "12345678-1234-1234-1234-123456789abc";
    #[test]
    fn router_can_be_built_before_the_runtime() {
        let _ = router();
    }
    fn png() -> Vec<u8> {
        let mut data = std::io::Cursor::new(Vec::new());
        image::DynamicImage::new_rgb8(2, 2)
            .write_to(&mut data, ImageFormat::Png)
            .unwrap();
        data.into_inner()
    }
    fn chunk(bytes: &[u8], offset: usize, total: usize) -> Chunk {
        Chunk {
            upload_id: ID.into(),
            mime: "image/png".into(),
            offset,
            total_bytes: total,
            data: STANDARD.encode(bytes),
        }
    }
    #[test]
    fn resumable_and_idempotent_across_restart_with_private_files() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store {
            root: dir.path().join("images"),
        };
        let bytes = png();
        let n = bytes.len() / 2;
        assert_eq!(
            store
                .put("alice", "ttys1", chunk(&bytes[..n], 0, bytes.len()), 100)
                .unwrap()
                .next_offset,
            n
        );
        assert!(
            !store
                .put("alice", "ttys1", chunk(&bytes[..n], 0, bytes.len()), 101)
                .unwrap()
                .complete
        );
        // Metadata written by image-only gateways had no filename field.
        let upload_dir = fs::read_dir(&store.root)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let metadata_path = upload_dir.join("metadata.json");
        let mut legacy: serde_json::Value =
            serde_json::from_slice(&fs::read(&metadata_path).unwrap()).unwrap();
        legacy.as_object_mut().unwrap().remove("filename");
        fs::write(metadata_path, serde_json::to_vec(&legacy).unwrap()).unwrap();
        let store = Store { root: store.root };
        let ack = store
            .put("alice", "ttys1", chunk(&bytes[n..], n, bytes.len()), 102)
            .unwrap();
        let path = ack.path.unwrap();
        assert_eq!(fs::read(&path).unwrap(), bytes);
        assert_eq!(
            store
                .put("alice", "ttys1", chunk(&bytes[n..], n, bytes.len()), 103)
                .unwrap()
                .path
                .unwrap(),
            path
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert_eq!(
            store
                .put("bob", "ttys1", chunk(&bytes[n..], n, bytes.len()), 103)
                .unwrap_err()
                .0,
            StatusCode::CONFLICT
        );
        assert_eq!(
            store
                .put("alice", "ttys2", chunk(&bytes[n..], n, bytes.len()), 103)
                .unwrap_err()
                .0,
            StatusCode::CONFLICT
        );
    }
    fn file_chunk(bytes: &[u8], offset: usize, total: usize) -> Chunk {
        Chunk {
            mime: "application/octet-stream".into(),
            ..chunk(bytes, offset, total)
        }
    }

    #[test]
    fn file_bytes_names_empty_and_restart_are_preserved() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store {
            root: dir.path().join("attachments"),
        };
        let bytes: Vec<_> = (0..CHUNK + 37).map(|i| (i % 251) as u8).collect();
        let name = Some("../../CON:\0 report.pdf".to_string());
        let first = store
            .put_attachment(
                "a",
                "pane",
                file_chunk(&bytes[..CHUNK], 0, bytes.len()),
                name.clone(),
                100,
            )
            .unwrap();
        assert!(!first.complete);
        assert!(first.path.is_none());
        let store = Store { root: store.root };
        let ack = store
            .put_attachment(
                "a",
                "pane",
                file_chunk(&bytes[CHUNK..], CHUNK, bytes.len()),
                name.clone(),
                101,
            )
            .unwrap();
        assert!(ack.complete);
        let path = PathBuf::from(ack.path.unwrap());
        assert_eq!(path.file_name().unwrap(), "file-_.._CON___report.pdf");
        assert_eq!(path.parent().unwrap().parent().unwrap(), store.root);
        assert_eq!(fs::read(&path).unwrap(), bytes);
        assert_eq!(
            store
                .put_attachment(
                    "a",
                    "pane",
                    file_chunk(&bytes[..CHUNK], 0, bytes.len()),
                    name,
                    102
                )
                .unwrap()
                .path
                .unwrap(),
            path.to_str().unwrap()
        );
        let empty = store
            .put_attachment(
                "a",
                "empty",
                file_chunk(b"", 0, 0),
                Some("empty.txt".into()),
                102,
            )
            .unwrap();
        assert!(empty.complete);
        assert_eq!(fs::read(empty.path.as_ref().unwrap()).unwrap(), b"");
        assert_eq!(
            store
                .put_attachment(
                    "a",
                    "empty",
                    file_chunk(b"", 0, 0),
                    Some("empty.txt".into()),
                    103
                )
                .unwrap()
                .path,
            empty.path
        );
        assert_eq!(store.clean(100 + COMPLETE_TTL).unwrap(), (0, 1));
        assert_eq!(store.clean(102 + COMPLETE_TTL).unwrap(), (0, 0));
    }

    #[test]
    fn files_share_image_quota_and_reject_changed_metadata_and_bad_chunks() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store {
            root: dir.path().join("attachments"),
        };
        store
            .put_attachment(
                "a",
                "pane",
                file_chunk(b"a", 0, MAX_IMAGE),
                Some("a.txt".into()),
                100,
            )
            .unwrap();
        for (mime, name) in [
            ("text/plain", "a.txt"),
            ("application/octet-stream", "b.txt"),
        ] {
            let mut request = file_chunk(b"a", 0, MAX_IMAGE);
            request.mime = mime.into();
            assert_eq!(
                store
                    .put_attachment("a", "pane", request, Some(name.into()), 100)
                    .unwrap_err()
                    .0,
                StatusCode::CONFLICT
            );
        }
        assert_eq!(
            store
                .put("a", "pane", chunk(b"a", 0, MAX_IMAGE), 100)
                .unwrap_err()
                .0,
            StatusCode::CONFLICT
        );
        assert_eq!(
            store
                .put_attachment(
                    "a",
                    "pane",
                    file_chunk(b"", 1, MAX_IMAGE),
                    Some("a.txt".into()),
                    100
                )
                .unwrap_err()
                .0,
            StatusCode::BAD_REQUEST
        );
        for n in 1..16 {
            store
                .put_attachment(
                    "a",
                    &format!("pane{n}"),
                    file_chunk(b"a", 0, MAX_IMAGE),
                    Some("a.txt".into()),
                    100,
                )
                .unwrap();
        }
        let image = png();
        assert_eq!(
            store
                .put("a", "image", chunk(&image, 0, image.len()), 100)
                .unwrap_err()
                .0,
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(store.clean(100).unwrap(), (CACHE_BYTES, 16));
        assert_eq!(store.clean(100 + PARTIAL_TTL).unwrap(), (0, 0));
        // Zero-length files consume an upload slot, even though they reserve no bytes.
        for n in 0..MAX_UPLOADS {
            store
                .put_attachment(
                    "a",
                    &format!("pane{n}"),
                    file_chunk(b"", 0, 0),
                    Some("a.txt".into()),
                    2000,
                )
                .unwrap();
        }
        assert_eq!(
            store
                .put("a", "image", chunk(&image, 0, image.len()), 2000)
                .unwrap_err()
                .0,
            StatusCode::TOO_MANY_REQUESTS
        );
    }

    #[test]
    fn file_names_are_portable_bounded_components() {
        for name in [
            "NUL",
            "CON.txt",
            "..",
            "/tmp/evil",
            "\\\\server\\file",
            "x\n\u{1b}.txt",
            "你好.png",
            "metadata.json",
            "image.part",
        ] {
            let safe = safe_filename(name).unwrap();
            assert!(safe.starts_with("file-"));
            assert!(!safe.ends_with('.'));
            assert!(safe
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c)));
        }
        let longest = format!("{}.pdf", "a".repeat(251));
        let safe = safe_filename(&longest).unwrap();
        assert_eq!(safe.len(), 255);
        assert!(safe.ends_with(".pdf"));
        assert!(safe_filename("").is_err());
        assert!(safe_filename(&"a".repeat(256)).is_err());
    }

    #[tokio::test]
    async fn file_route_acknowledges_empty_files_device_scoping_and_no_store() {
        use axum::{body::Body, http::Request};
        use http_body_util::BodyExt;
        use tower::ServiceExt;
        let dir = tempfile::tempdir().unwrap();
        let cache = Arc::new(Cache {
            store: Mutex::new(Store {
                root: dir.path().join("attachments"),
            }),
            cleanup_started: AtomicBool::new(false),
        });
        let app = Router::new()
            .route("/api/tty/{name}/paste-file", post(upload_file))
            .with_state(cache);
        let request = |owner: &str| {
            Request::builder()
            .method("POST").uri("/api/tty/pane/paste-file")
            .header("content-type", "application/json")
            .extension(crate::http_backend::DeviceId(owner.to_string()))
            .body(Body::from(serde_json::json!({"upload_id": ID, "mime": "text/plain", "filename": "a.txt", "offset": 0, "total_bytes": 0, "data": ""}).to_string())).unwrap()
        };
        let mut paths = Vec::new();
        for owner in ["a", "a", "b"] {
            let response = app.clone().oneshot(request(owner)).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            let body = response.into_body().collect().await.unwrap().to_bytes();
            let ack: Ack = serde_json::from_slice(&body).unwrap();
            assert!(ack.complete);
            assert_eq!(ack.next_offset, 0);
            paths.push(ack.path.unwrap());
        }
        assert_eq!(paths[0], paths[1]);
        assert_ne!(paths[0], paths[2]);
    }

    #[test]
    fn rejects_conflicting_retry_invalid_image_and_bounds() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store {
            root: dir.path().join("images"),
        };
        let bytes = png();
        store
            .put("a", "t", chunk(&bytes[..5], 0, bytes.len()), 100)
            .unwrap();
        assert_eq!(
            store
                .put("a", "t", chunk(b"wrong", 0, bytes.len()), 100)
                .unwrap_err()
                .0,
            StatusCode::CONFLICT
        );
        assert_eq!(
            store
                .put("a", "t", chunk(&bytes[6..], 6, bytes.len()), 100)
                .unwrap_err()
                .0,
            StatusCode::CONFLICT
        );
        assert_eq!(
            store
                .put("a", "u", chunk(b"not a png", 0, 9), 100)
                .unwrap_err()
                .0,
            StatusCode::UNPROCESSABLE_ENTITY
        );
        assert_eq!(
            store
                .put("a", "u", chunk(b"x", 0, MAX_IMAGE + 1), 100)
                .unwrap_err()
                .0,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        assert_eq!(store.clean(100 + PARTIAL_TTL).unwrap(), (0, 0));
        store
            .put("a", "t", chunk(&bytes, 0, bytes.len()), 2000)
            .unwrap();
        assert_eq!(store.clean(2000 + COMPLETE_TTL).unwrap(), (0, 0));
    }
}
