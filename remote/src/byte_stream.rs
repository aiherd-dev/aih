//! Bounded byte bridge, independent of the application protocol.
use axum::{
    body::{Body, Bytes},
    http::StatusCode,
};
use sha2::{Digest, Sha256};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf},
    sync::{watch, Mutex, OwnedSemaphorePermit},
};

pub const CHUNK: usize = 64 * 1024;
pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}
pub type Socket = Box<dyn Io>;

pub struct ByteStream {
    input: Mutex<OrderedInput>,
    output: Mutex<Option<ReadHalf<DuplexStream>>>,
    stop: watch::Sender<bool>,
    completed: watch::Receiver<()>,
    claimed: watch::Sender<bool>,
    dead: Arc<AtomicBool>,
}
struct OrderedInput {
    writer: WriteHalf<DuplexStream>,
    next: u64,
    last: Option<([u8; 32], bool)>,
    finished: bool,
}
impl ByteStream {
    pub fn new(mut upstream: Socket, permits: Vec<OwnedSemaphorePermit>) -> Arc<Self> {
        let (near, mut far) = tokio::io::duplex(CHUNK);
        let (reader, writer) = tokio::io::split(near);
        let (stop, mut cancelled) = watch::channel(false);
        let dead = Arc::new(AtomicBool::new(false));
        let done = dead.clone();
        let (completion, completed) = watch::channel(());
        let (claimed, mut claim) = watch::channel(false);
        tokio::spawn(async move {
            let _completion = completion;
            let _permits = permits;
            tokio::select! {
                _ = cancelled.changed() => {},
                result = tokio::io::copy_bidirectional(&mut far, &mut upstream) => {
                    // A failed bridge must not become a clean downstream EOF.
                    if result.is_err() {
                        done.store(true, Ordering::SeqCst);
                    } else {
                        // The upload can finish before the connector claims
                        // already-buffered output. Keep admission and the map
                        // entry until it claims that output or its timer fires.
                        tokio::select! {
                            _ = claim.wait_for(|claimed| *claimed) => {},
                            _ = cancelled.changed() => {},
                        }
                    }
                }
            }
        });
        Arc::new(Self {
            input: Mutex::new(OrderedInput {
                writer,
                next: 0,
                last: None,
                finished: false,
            }),
            output: Mutex::new(Some(reader)),
            stop,
            completed,
            claimed,
            dead,
        })
    }
    pub async fn completed(&self) {
        let _ = self.completed.clone().changed().await;
    }

    pub async fn acknowledged_fin(&self) -> Option<u64> {
        let input = self.input.lock().await;
        if input.finished && !self.dead.load(Ordering::SeqCst) {
            return input.next.checked_sub(1);
        }
        None
    }

    pub async fn abort_if_unclaimed(&self) {
        if self.output.lock().await.is_some() {
            self.abort();
        }
    }
    pub fn abort(&self) {
        self.dead.store(true, Ordering::SeqCst);
        self.stop.send_replace(true);
    }
    pub async fn input(&self, seq: u64, bytes: &[u8], fin: bool) -> Result<(), StatusCode> {
        if bytes.len() > CHUNK || (fin && !bytes.is_empty()) {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
        let mut stop = self.stop.subscribe();
        let mut input = tokio::time::timeout_at(deadline, self.input.lock())
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if self.dead.load(Ordering::SeqCst) {
            return Err(StatusCode::GONE);
        }
        let hash: [u8; 32] = Sha256::digest(bytes).into();
        if seq.checked_add(1) == Some(input.next) {
            return if input.last == Some((hash, fin)) {
                Ok(())
            } else {
                Err(StatusCode::CONFLICT)
            };
        }
        if seq != input.next || seq == u64::MAX || input.finished {
            return Err(StatusCode::CONFLICT);
        }
        let write = async {
            if fin {
                input.writer.shutdown().await
            } else {
                input.writer.write_all(bytes).await
            }
        };
        let result = tokio::select! {
            _ = stop.changed() => Err(std::io::Error::other("aborted")),
            r = tokio::time::timeout_at(deadline, write) => r.unwrap_or_else(|_| Err(std::io::Error::other("write timeout"))),
        };
        if result.is_err() {
            self.abort();
            return Err(StatusCode::BAD_GATEWAY);
        }
        input.next += 1;
        input.last = Some((hash, fin));
        input.finished = fin;
        Ok(())
    }
    pub async fn output(self: &Arc<Self>) -> Result<Body, StatusCode> {
        let Some(mut reader) = self.output.lock().await.take() else {
            return Err(StatusCode::CONFLICT);
        };
        self.claimed.send_replace(true);
        struct Detach(Arc<ByteStream>, bool);
        impl Drop for Detach {
            fn drop(&mut self) {
                if !self.1 {
                    self.0.abort();
                }
            }
        }
        let detach = Detach(self.clone(), false);
        let mut stop = self.stop.subscribe();
        let stream = async_stream::try_stream! {
            let mut _detach = detach;
            loop {
                let mut buf = vec![0; CHUNK];
                let n = tokio::select! {
                    _ = stop.changed() => Err(std::io::Error::other("connection aborted")),
                    n = reader.read(&mut buf) => n,
                }?;
                if _detach.0.dead.load(Ordering::SeqCst) { Err(std::io::Error::other("upstream failed"))?; }
                if n == 0 { _detach.1 = true; break; }
                buf.truncate(n);
                yield Bytes::from(buf);
            }
        };
        Ok(Body::from_stream(futures_util::TryStreamExt::map_err(
            stream,
            |e: std::io::Error| e,
        )))
    }
}

/// Ordered downstream delivery shared with RDP. Dropping the body drops its
/// session guard; a read error remains an error all the way to OHTTP framing.
pub fn read_body<R, G>(mut reader: tokio::sync::OwnedMutexGuard<R>, guard: G) -> Body
where
    R: AsyncRead + Unpin + Send + 'static,
    G: Send + 'static,
{
    Body::from_stream(async_stream::stream! {
        let _guard = guard;
        loop {
            let mut bytes=vec![0;32*1024];
            match reader.read(&mut bytes).await {
                Ok(0)=>break,
                Ok(n)=>{bytes.truncate(n);yield Ok::<_,std::io::Error>(Bytes::from(bytes));},
                Err(e)=>{yield Err(e);break;}
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;
    #[tokio::test(start_paused = true)]
    async fn queued_input_expires_without_advancing_sequence() {
        let (upstream, _peer) = tokio::io::duplex(CHUNK);
        let stream = ByteStream::new(Box::new(upstream), vec![]);
        let lock = stream.input.lock().await;
        assert_eq!(
            stream.input(0, b"a", false).await,
            Err(StatusCode::SERVICE_UNAVAILABLE)
        );
        drop(lock);
        stream.input(0, b"a", false).await.unwrap();
    }

    #[tokio::test]
    async fn duplicate_uploads_and_half_close() {
        let (upstream, mut peer) = tokio::io::duplex(CHUNK);
        let stream = ByteStream::new(Box::new(upstream), vec![]);
        let body = stream.output().await.unwrap();
        stream.input(0, b"hello", false).await.unwrap();
        stream.input(0, b"hello", false).await.unwrap();
        assert_eq!(
            stream.input(0, b"other", false).await,
            Err(StatusCode::CONFLICT)
        );
        assert_eq!(
            stream.input(2, b"late", false).await,
            Err(StatusCode::CONFLICT)
        );
        stream.input(1, b"", true).await.unwrap();
        stream.input(1, b"", true).await.unwrap();
        let mut bytes = Vec::new();
        peer.read_to_end(&mut bytes).await.unwrap();
        assert_eq!(bytes, b"hello");
        peer.write_all(b"after input EOF").await.unwrap();
        peer.shutdown().await.unwrap();
        assert_eq!(
            body.collect().await.unwrap().to_bytes(),
            &b"after input EOF"[..]
        );
    }
    #[tokio::test]
    async fn finished_upload_preserves_output_until_the_connector_claims_it() {
        let (upstream, mut peer) = tokio::io::duplex(CHUNK);
        let stream = ByteStream::new(Box::new(upstream), vec![]);
        stream.input(0, b"", true).await.unwrap();
        peer.write_all(b"last reply").await.unwrap();
        peer.shutdown().await.unwrap();
        tokio::task::yield_now().await;
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(10), stream.completed())
                .await
                .is_err()
        );
        let body = stream.output().await.unwrap();
        assert_eq!(body.collect().await.unwrap().to_bytes(), &b"last reply"[..]);
        stream.completed().await;
    }

    #[tokio::test]
    async fn unclaimed_abort_releases_bridge_and_signals_completion() {
        let (socket, _peer) = tokio::io::duplex(CHUNK);
        let stream = ByteStream::new(Box::new(socket), vec![]);
        stream.abort_if_unclaimed().await;
        tokio::time::timeout(std::time::Duration::from_secs(1), stream.completed())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn downstream_half_close_keeps_input_open() {
        let (upstream, mut peer) = tokio::io::duplex(CHUNK);
        let stream = ByteStream::new(Box::new(upstream), vec![]);
        let body = stream.output().await.unwrap();
        peer.shutdown().await.unwrap();
        assert!(body.collect().await.unwrap().to_bytes().is_empty());
        stream.input(0, b"after output EOF", false).await.unwrap();
        stream.input(1, b"", true).await.unwrap();
        let mut bytes = Vec::new();
        peer.read_to_end(&mut bytes).await.unwrap();
        assert_eq!(bytes, b"after output EOF");
    }
    #[tokio::test]
    async fn revocation_errors_instead_of_clean_eof() {
        let (upstream, _peer) = tokio::io::duplex(CHUNK);
        let stream = ByteStream::new(Box::new(upstream), vec![]);
        let body = stream.output().await.unwrap();
        stream.abort();
        assert!(body.collect().await.is_err());
        assert_eq!(stream.input(0, b"no", false).await, Err(StatusCode::GONE));
    }
}
