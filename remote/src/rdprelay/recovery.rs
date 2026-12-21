//! Lossless byte replay for a single, still-live RDP connection.
use super::*;
use std::collections::VecDeque;
use tokio::io::AsyncReadExt;

pub(super) const HEADER: &str = "aih-rdp-resume";
pub(super) const WINDOW: Duration = Duration::from_secs(120);
const LIMIT: usize = 4 * 1024 * 1024;

#[derive(Default)]
struct Output {
    start: u64,
    end: u64,
    chunks: VecDeque<Bytes>,
    eof: bool,
    failed: bool,
    generation: u64,
}

pub(super) struct Recovery {
    output: Mutex<Output>,
    changed: tokio::sync::watch::Sender<u64>,
    pub(super) stop: tokio::sync::watch::Sender<bool>,
    seen: Mutex<Instant>,
}

impl Recovery {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            output: Mutex::new(Output::default()),
            changed: tokio::sync::watch::channel(0).0,
            stop: tokio::sync::watch::channel(false).0,
            seen: Mutex::new(Instant::now()),
        })
    }
    fn wake(&self) {
        self.changed.send_modify(|n| *n = n.wrapping_add(1));
    }
    pub(super) fn expired(&self) -> bool {
        self.seen.lock().unwrap().elapsed() >= WINDOW
    }
    pub(super) fn ack(&self, from: u64) -> Result<(), StatusCode> {
        let mut out = self.output.lock().unwrap();
        if from > out.end {
            return Err(StatusCode::RANGE_NOT_SATISFIABLE);
        }
        while out.start < from {
            let chunk = out.chunks.pop_front().unwrap();
            let n = (from - out.start).min(chunk.len() as u64) as usize;
            out.start += n as u64;
            if n < chunk.len() {
                out.chunks.push_front(chunk.slice(n..));
            }
        }
        // Stale acknowledgements are harmless; they cannot rewind the cursor.
        *self.seen.lock().unwrap() = Instant::now();
        drop(out);
        self.wake();
        Ok(())
    }
    pub(super) fn pump(
        self: &Arc<Self>,
        reader: Arc<AsyncMutex<ReadHalf<DuplexStream>>>,
        mut done: Option<tokio::sync::watch::Receiver<Option<bool>>>,
    ) {
        let this = self.clone();
        tokio::spawn(async move {
            let mut changes = this.changed.subscribe();
            let mut stop = this.stop.subscribe();
            loop {
                let room = {
                    let out = this.output.lock().unwrap();
                    LIMIT - (out.end - out.start) as usize
                };
                let read = async {
                    if room == 0 {
                        changes.changed().await.ok();
                        return None;
                    }
                    let mut buf = vec![0; room.min(32 * 1024)];
                    let n = reader.lock().await.read(&mut buf).await;
                    Some((buf, n))
                };
                let result = tokio::select! {
                    biased;
                    _ = stop.wait_for(|v| *v) => break,
                    result = read => result,
                };
                let Some((mut buf, result)) = result else {
                    continue;
                };
                let mut backend_failed = false;
                if matches!(result, Ok(0)) {
                    if let Some(done) = done.as_mut() {
                        tokio::select! {
                            _ = stop.wait_for(|v| *v) => break,
                            _ = done.wait_for(|v| v.is_some()) => {},
                        }
                        backend_failed = *done.borrow() != Some(true);
                    }
                }
                let mut out = this.output.lock().unwrap();
                out.failed |= backend_failed;
                match result {
                    Ok(0) => out.eof = true,
                    Ok(n) => {
                        buf.truncate(n);
                        out.end += n as u64;
                        out.chunks.push_back(Bytes::from(buf));
                    }
                    Err(_) => {
                        out.eof = true;
                        out.failed = true;
                    }
                }
                let done = out.eof;
                drop(out);
                this.wake();
                if done {
                    break;
                }
            }
        });
    }
    pub(super) fn attach(self: &Arc<Self>, from: u64) -> Result<Response, StatusCode> {
        let mut changes = self.changed.subscribe();
        let generation = {
            let mut out = self.output.lock().unwrap();
            if from < out.start || from > out.end {
                return Err(StatusCode::RANGE_NOT_SATISFIABLE);
            }
            out.generation += 1;
            out.generation
        };
        self.ack(from)?;
        self.wake();
        let this = self.clone();
        let mut stop = self.stop.subscribe();
        let stream = async_stream::try_stream! {
            let mut cursor = from;
            loop {
                let next = {
                    let out = this.output.lock().unwrap();
                    if out.generation != generation || cursor < out.start {
                        Err(std::io::Error::other("RDP attachment superseded"))
                    } else {
                        let mut skip = cursor - out.start;
                        let chunk = out.chunks.iter().find_map(|chunk| {
                            if skip < chunk.len() as u64 { Some(chunk.slice(skip as usize..)) }
                            else { skip -= chunk.len() as u64; None }
                        });
                        Ok((chunk, out.eof, out.failed))
                    }
                }?;
                match next {
                    (Some(bytes), _, _) => { cursor += bytes.len() as u64; yield bytes; }
                    (None, true, true) => Err(std::io::Error::other("RDP backend failed"))?,
                    (None, true, false) => break,
                    _ => {
                        let stopped = tokio::select! {
                            _ = stop.wait_for(|v| *v) => true,
                            _ = changes.changed() => false,
                        };
                        if stopped { Err(std::io::Error::other("RDP session closed"))?; }
                    },
                }
            }
        };
        Ok(Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, CONTENT_TYPE)
            .header(HEADER, "bytes-v1")
            .body(axum::body::Body::from_stream(
                futures_util::TryStreamExt::map_err(stream, |e: std::io::Error| e),
            ))
            .unwrap())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;
    use tokio::io::AsyncWriteExt;

    async fn frame(body: &mut axum::body::Body) -> Bytes {
        tokio::time::timeout(Duration::from_secs(2), body.frame())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .into_data()
            .unwrap()
    }

    #[tokio::test]
    async fn replay_survives_detach_partial_ack_and_backend_eof() {
        let (mut backend, near) = tokio::io::duplex(64);
        let (rd, _) = tokio::io::split(near);
        let output = Recovery::new();
        output.pump(Arc::new(AsyncMutex::new(rd)), None);
        let mut first = output.attach(0).unwrap().into_body();
        backend.write_all(b"abcdef").await.unwrap();
        assert_eq!(frame(&mut first).await, "abcdef");
        drop(first); // The HTTP frame may not have reached the viewer.
        let mut second = output.attach(2).unwrap().into_body();
        assert_eq!(frame(&mut second).await, "cdef");
        backend.write_all(b"ghi").await.unwrap();
        backend.shutdown().await.unwrap();
        assert_eq!(frame(&mut second).await, "ghi");
        assert!(second.frame().await.is_none());
        drop(second);
        let replay = axum::body::to_bytes(output.attach(6).unwrap().into_body(), 64)
            .await
            .unwrap();
        assert_eq!(replay, "ghi");
        output.ack(9).unwrap();
        output.ack(2).unwrap(); // A delayed request cannot rewind acknowledgements.
        assert_eq!(output.output.lock().unwrap().start, 9);
        assert!(matches!(
            output.attach(8),
            Err(StatusCode::RANGE_NOT_SATISFIABLE)
        ));
        assert!(matches!(
            output.attach(10),
            Err(StatusCode::RANGE_NOT_SATISFIABLE)
        ));
    }

    #[tokio::test]
    async fn replacement_preempts_stalled_attachment_and_close_wakes_waiters() {
        let (_backend, near) = tokio::io::duplex(64);
        let (rd, _) = tokio::io::split(near);
        let output = Recovery::new();
        output.pump(Arc::new(AsyncMutex::new(rd)), None);
        let mut old = output.attach(0).unwrap().into_body();
        let mut new = output.attach(0).unwrap().into_body();
        assert!(old.frame().await.unwrap().is_err());
        output.stop.send_replace(true);
        assert!(new.frame().await.unwrap().is_err());
    }

    #[tokio::test]
    async fn backend_error_is_not_clean_eof_and_idle_expiry_is_bounded() {
        let (backend, near) = tokio::io::duplex(64);
        let (rd, _) = tokio::io::split(near);
        let output = Recovery::new();
        assert!(!output.expired());
        *output.seen.lock().unwrap() = Instant::now() - WINDOW;
        assert!(output.expired());
        output.ack(0).unwrap();
        assert!(!output.expired());
        let (complete, done) = tokio::sync::watch::channel(None);
        output.pump(Arc::new(AsyncMutex::new(rd)), Some(done));
        let mut body = output.attach(0).unwrap().into_body();
        drop(backend);
        complete.send_replace(Some(false));
        assert!(body.frame().await.unwrap().is_err());
    }

    #[tokio::test]
    async fn full_buffer_backpressures_without_evicting_unacknowledged_bytes() {
        let (mut backend, near) = tokio::io::duplex(64);
        let (rd, _) = tokio::io::split(near);
        let output = Recovery::new();
        output.pump(Arc::new(AsyncMutex::new(rd)), None);
        let writer = tokio::spawn(async move {
            backend.write_all(&vec![0x5a; LIMIT + 128]).await.unwrap();
            backend.shutdown().await.unwrap();
        });
        for _ in 0..500 {
            if output.output.lock().unwrap().end == LIMIT as u64 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        {
            let state = output.output.lock().unwrap();
            assert_eq!(state.end, LIMIT as u64);
            assert_eq!(state.start, 0);
        }
        assert!(!writer.is_finished());
        output.ack(LIMIT as u64).unwrap();
        tokio::time::timeout(Duration::from_secs(2), writer)
            .await
            .unwrap()
            .unwrap();
        let bytes = axum::body::to_bytes(output.attach(LIMIT as u64).unwrap().into_body(), 256)
            .await
            .unwrap();
        assert_eq!(bytes.as_ref(), &[0x5a; 128]);
    }
}
