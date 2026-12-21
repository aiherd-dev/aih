//! An `AsyncRead + AsyncWrite` view of a WebSocket.
//!
//! Both ends of the aih tunnel run HTTP/2 over a WebSocket — the aih server
//! runs hyper's h2 *server* on the connection it dialled out, the proxy runs
//! h2's *client* on the one it accepted. hyper wants a byte stream; a
//! WebSocket only offers messages. This is that shim.
//!
//! It takes the sink and stream halves separately rather than one split-able
//! socket, because that's what both callers already have: axum's `WebSocket`
//! and tokio-tungstenite's `WebSocketStream` are different types, and each
//! side maps its own message enum into `Vec<u8>` before handing it over.

pub mod sketch;

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{ready, Context, Poll};

use futures_util::{Sink, Stream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Wire bytes through one tunnel, counted where every byte of it already
/// passes. Directions are relative to whoever holds the counter: on the proxy
/// `rx` is what arrived from the herd, on the aih server `rx` is what arrived
/// from the proxy.
#[derive(Debug, Default)]
pub struct Bytes {
    pub rx: AtomicU64,
    pub tx: AtomicU64,
}

impl Bytes {
    pub fn snapshot(&self) -> (u64, u64) {
        (
            self.rx.load(Ordering::Relaxed),
            self.tx.load(Ordering::Relaxed),
        )
    }
}

/// The same tally over a byte stream that already is one — a QUIC stream, where
/// there is no WebSocket to reframe and so nothing for [`WsIo`] to do
/// (`docs/quic-tunnel.md`). It exists so both transports feed the *identical*
/// counters: `Tunnel.bytes` is what the traffic and stats numbers are built on,
/// and both ends agreeing depends on there being one place bytes are counted.
pub struct Counted<T> {
    inner: T,
    counters: Arc<Bytes>,
}

impl<T> Counted<T> {
    pub fn new(inner: T, counters: Arc<Bytes>) -> Self {
        Self { inner, counters }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Counted<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // How much `inner` produced, not how much was asked for: `buf` may
        // already hold bytes from an earlier poll of the same read.
        let before = buf.filled().len();
        let r = ready!(Pin::new(&mut self.inner).poll_read(cx, buf));
        let n = buf.filled().len() - before;
        self.counters.rx.fetch_add(n as u64, Ordering::Relaxed);
        Poll::Ready(r)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Counted<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let n = ready!(Pin::new(&mut self.inner).poll_write(cx, buf))?;
        self.counters.tx.fetch_add(n as u64, Ordering::Relaxed);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub struct WsIo<Si, St> {
    sink: Si,
    stream: St,
    /// The message we're part-way through handing to the reader.
    pending: Vec<u8>,
    read_pos: usize,
    counters: Option<Arc<Bytes>>,
}

impl<Si, St> WsIo<Si, St> {
    pub fn new(sink: Si, stream: St) -> Self {
        Self {
            sink,
            stream,
            pending: Vec::new(),
            read_pos: 0,
            counters: None,
        }
    }

    /// Same, but tallying every byte in and out. The counters are shared and
    /// cumulative, so they outlive one connection and survive reconnects.
    pub fn with_counters(sink: Si, stream: St, counters: Arc<Bytes>) -> Self {
        Self {
            counters: Some(counters),
            ..Self::new(sink, stream)
        }
    }
}

impl<Si, St> AsyncRead for WsIo<Si, St>
where
    Si: Unpin,
    St: Stream<Item = io::Result<Vec<u8>>> + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            let me = &mut *self;
            if me.read_pos < me.pending.len() {
                let n = std::cmp::min(buf.remaining(), me.pending.len() - me.read_pos);
                buf.put_slice(&me.pending[me.read_pos..me.read_pos + n]);
                me.read_pos += n;
                if let Some(c) = &me.counters {
                    c.rx.fetch_add(n as u64, Ordering::Relaxed);
                }
                return Poll::Ready(Ok(()));
            }
            // Drained. Empty messages (and keepalive frames the caller mapped
            // to empty) must not read as EOF, so loop rather than return.
            match ready!(Pin::new(&mut me.stream).poll_next(cx)) {
                Some(Ok(msg)) => {
                    me.pending = msg;
                    me.read_pos = 0;
                }
                Some(Err(e)) => return Poll::Ready(Err(e)),
                // Leaving `buf` unfilled is how tokio spells EOF.
                None => return Poll::Ready(Ok(())),
            }
        }
    }
}

impl<Si, St> AsyncWrite for WsIo<Si, St>
where
    Si: Sink<Vec<u8>, Error = io::Error> + Unpin,
    St: Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(Pin::new(&mut self.sink).poll_ready(cx))?;
        // ponytail: one WebSocket frame per write, no coalescing. h2 writes in
        // reasonable chunks already; if frame overhead ever shows up, buffer
        // here and drain in poll_flush.
        Pin::new(&mut self.sink).start_send(buf.to_vec())?;
        if let Some(c) = &self.counters {
            c.tx.fetch_add(buf.len() as u64, Ordering::Relaxed);
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.sink).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.sink).poll_close(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::stream;
    use std::collections::VecDeque;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Collects whatever gets written, so the write test can assert on frames.
    struct Collector(std::rc::Rc<std::cell::RefCell<Vec<Vec<u8>>>>);

    impl Sink<Vec<u8>> for Collector {
        type Error = io::Error;
        fn poll_ready(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn start_send(self: Pin<&mut Self>, item: Vec<u8>) -> io::Result<()> {
            self.0.borrow_mut().push(item);
            Ok(())
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn sink() -> (Collector, std::rc::Rc<std::cell::RefCell<Vec<Vec<u8>>>>) {
        let cell = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        (Collector(cell.clone()), cell)
    }

    #[tokio::test]
    async fn reassembles_messages_into_one_byte_stream() {
        let msgs: VecDeque<io::Result<Vec<u8>>> = vec![
            Ok(b"hel".to_vec()),
            Ok(b"lo wor".to_vec()),
            Ok(b"ld".to_vec()),
        ]
        .into();
        let (sk, _) = sink();
        let mut io = WsIo::new(sk, stream::iter(msgs));

        let mut out = Vec::new();
        io.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"hello world");
    }

    #[tokio::test]
    async fn empty_messages_are_not_eof() {
        // A zero-length frame mid-stream must not truncate the tunnel.
        let msgs: VecDeque<io::Result<Vec<u8>>> = vec![
            Ok(b"a".to_vec()),
            Ok(Vec::new()),
            Ok(Vec::new()),
            Ok(b"b".to_vec()),
        ]
        .into();
        let (sk, _) = sink();
        let mut io = WsIo::new(sk, stream::iter(msgs));

        let mut out = Vec::new();
        io.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"ab");
    }

    #[tokio::test]
    async fn reads_split_across_small_buffers() {
        let msgs: VecDeque<io::Result<Vec<u8>>> = vec![Ok(b"abcdef".to_vec())].into();
        let (sk, _) = sink();
        let mut io = WsIo::new(sk, stream::iter(msgs));

        let mut buf = [0u8; 4];
        let n = io.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"abcd");
        let n = io.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ef");
        assert_eq!(io.read(&mut buf).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn stream_error_surfaces_rather_than_looking_like_eof() {
        let msgs: VecDeque<io::Result<Vec<u8>>> =
            vec![Ok(b"x".to_vec()), Err(io::Error::other("tunnel died"))].into();
        let (sk, _) = sink();
        let mut io = WsIo::new(sk, stream::iter(msgs));

        let mut out = Vec::new();
        assert!(io.read_to_end(&mut out).await.is_err());
    }

    #[tokio::test]
    async fn counters_tally_both_directions() {
        let msgs: VecDeque<io::Result<Vec<u8>>> =
            vec![Ok(b"hello".to_vec()), Ok(b" world".to_vec())].into();
        let (sk, _) = sink();
        let counters = Arc::new(Bytes::default());
        let mut io = WsIo::with_counters(sk, stream::iter(msgs), counters.clone());

        io.write_all(b"abc").await.unwrap();
        io.write_all(b"de").await.unwrap();
        let mut out = Vec::new();
        io.read_to_end(&mut out).await.unwrap();

        assert_eq!(out, b"hello world");
        // Counted at the wire, so reads split across buffers still total right.
        assert_eq!(counters.snapshot(), (11, 5));
    }

    #[tokio::test]
    async fn writes_become_messages() {
        let (sk, seen) = sink();
        let empty: VecDeque<io::Result<Vec<u8>>> = VecDeque::new();
        let mut io = WsIo::new(sk, stream::iter(empty));

        io.write_all(b"one").await.unwrap();
        io.write_all(b"two").await.unwrap();
        io.flush().await.unwrap();

        assert_eq!(*seen.borrow(), vec![b"one".to_vec(), b"two".to_vec()]);
    }

    #[tokio::test]
    async fn counted_tallies_both_directions() {
        let bytes = Arc::new(Bytes::default());
        let (a, mut b) = tokio::io::duplex(64);
        let mut a = Counted::new(a, bytes.clone());
        a.write_all(b"hello").await.unwrap();
        b.write_all(b"hi").await.unwrap();
        let mut got = [0u8; 2];
        a.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hi");
        // Directions are the holder's: `tx` is what we wrote out, `rx` what
        // came back. The same pair a `WsIo` on this tunnel would have moved.
        assert_eq!(bytes.snapshot(), (2, 5));
    }
}
