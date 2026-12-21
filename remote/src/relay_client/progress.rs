//! Transport activity and bounded unary transfer deadlines.
//!
//! TCP activity is attributable to one HTTP/1 request, but a pooled HTTP/2
//! connection also carries other requests and keepalives. Its clock can extend
//! the idle deadline, never the absolute, size-dependent request budget.
use std::{
    future::Future,
    io::{self, IoSlice},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::Instant,
};

#[derive(Clone)]
pub(crate) struct Progress(Arc<Mutex<Activity>>);

struct Activity {
    last: Instant,
    tcp: Option<Progress>,
}

impl Default for Progress {
    fn default() -> Self {
        Self(Arc::new(Mutex::new(Activity {
            last: Instant::now(),
            tcp: None,
        })))
    }
}

impl Progress {
    pub(crate) fn touch(&self) {
        self.0.lock().unwrap().last = Instant::now();
    }

    pub(crate) fn record_read(&self, bytes: usize) {
        if bytes > 0 {
            self.touch();
        }
    }

    pub(crate) fn record_write(&self, bytes: usize) {
        if bytes > 0 {
            self.touch();
        }
    }

    /// Follow raw connection activity, including unrelated HTTP/2 streams.
    /// Callers must retain the finite request budget when using this clock.
    pub(crate) fn follow_tcp(&self, tcp: Progress) {
        if !Arc::ptr_eq(&self.0, &tcp.0) {
            self.0.lock().unwrap().tcp = Some(tcp);
        }
    }

    pub(crate) fn last_activity(&self) -> Instant {
        let (last, tcp) = {
            let activity = self.0.lock().unwrap();
            (activity.last, activity.tcp.clone())
        };
        // Only the connection's own clock matters. Do not recursively follow
        // request clocks or hold both locks at once.
        tcp.map_or(last, |tcp| last.max(tcp.0.lock().unwrap().last))
    }
}

pub(crate) struct ObservedIo<T> {
    inner: T,
    progress: Progress,
}

impl<T> ObservedIo<T> {
    pub(crate) fn new(inner: T, progress: Progress) -> Self {
        Self { inner, progress }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for ObservedIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let result = Pin::new(&mut this.inner).poll_read(cx, buf);
        if matches!(result, Poll::Ready(Ok(()))) {
            this.progress.record_read(buf.filled().len() - before);
        }
        result
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for ObservedIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(bytes)) = &result {
            this.progress.record_write(*bytes);
        }
        result
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        if let Poll::Ready(Ok(bytes)) = &result {
            this.progress.record_write(*bytes);
        }
        result
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct TransferPolicy {
    pub(crate) idle: Duration,
    pub(crate) max_elapsed: Duration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TimeoutKind {
    Idle,
    SizeBudget,
}

impl std::fmt::Display for TimeoutKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Idle => "relay transfer made no progress before its idle deadline",
            Self::SizeBudget => "relay transfer exceeded its size-dependent request budget",
        })
    }
}

impl TransferPolicy {
    pub(crate) fn for_request_size(actual_sealed_bytes: usize) -> Self {
        // 128 KiB/s is a conservative planning baseline: an 8 MiB/s source
        // shared across 64 slots. It is not a throughput or latency guarantee.
        // Use quotient/remainder instead of adding before division so even
        // usize::MAX cannot overflow the ceiling calculation.
        const BYTES_PER_SECOND: usize = 128 * 1024;
        let seconds = (actual_sealed_bytes / BYTES_PER_SECOND)
            .saturating_add(usize::from(actual_sealed_bytes % BYTES_PER_SECOND != 0))
            .saturating_add(2)
            .min(30) as u64;
        Self {
            idle: Duration::from_secs(seconds),
            max_elapsed: Duration::from_secs(seconds.saturating_mul(4).clamp(8, 120)),
        }
    }

    /// Observe one attempt while preserving the original request's absolute
    /// start across relay fallback. A fresh attempt gets a fresh idle baseline;
    /// neither activity nor selecting another relay renews the size budget.
    pub(crate) async fn run<F: Future>(
        &self,
        progress: &Progress,
        started: Instant,
        future: F,
    ) -> Result<F::Output, TimeoutKind> {
        let attempt_started = Instant::now();
        let poll_interval = (self.idle / 4).min(Duration::from_millis(100));
        tokio::pin!(future);
        loop {
            let now = Instant::now();
            let elapsed = now.saturating_duration_since(started);
            if elapsed >= self.max_elapsed {
                return Err(TimeoutKind::SizeBudget);
            }
            let idle = now.saturating_duration_since(attempt_started.max(progress.last_activity()));
            if idle >= self.idle {
                return Err(TimeoutKind::Idle);
            }
            let wait = poll_interval
                .min(self.max_elapsed - elapsed)
                .min(self.idle - idle);
            tokio::select! {
                result = &mut future => return Ok(result),
                _ = tokio::time::sleep(wait) => {},
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    fn policy() -> TransferPolicy {
        TransferPolicy {
            idle: Duration::from_secs(1),
            max_elapsed: Duration::from_secs(4),
        }
    }

    #[test]
    fn actual_size_scales_with_ceil_and_saturates() {
        for (bytes, idle, budget) in [
            (0, 2, 8),
            (1, 3, 12),
            (128 * 1024, 3, 12),
            (128 * 1024 + 1, 4, 16),
            (1024 * 1024, 10, 40),
            (1024 * 1024 + 1, 11, 44),
            (usize::MAX, 30, 120),
        ] {
            let p = TransferPolicy::for_request_size(bytes);
            assert_eq!(p.idle, Duration::from_secs(idle));
            assert_eq!(p.max_elapsed, Duration::from_secs(budget));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn continuing_transfer_can_outlive_idle_budget() {
        let progress = Progress::default();
        let started = Instant::now();
        let result = policy()
            .run(&progress, started, async {
                for _ in 0..6 {
                    tokio::time::sleep(Duration::from_millis(400)).await;
                    progress.record_write(1024);
                }
                42
            })
            .await;
        assert_eq!(result, Ok(42));
        assert!(started.elapsed() > policy().idle);
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_transfer_expires_at_idle_deadline() {
        let progress = Progress::default();
        let started = Instant::now();
        assert_eq!(
            policy()
                .run(&progress, started, std::future::pending::<()>())
                .await,
            Err(TimeoutKind::Idle)
        );
        assert_eq!(started.elapsed(), policy().idle);
    }

    #[tokio::test(start_paused = true)]
    async fn trickle_and_unrelated_tcp_activity_cannot_renew_absolute_budget() {
        for shared_tcp in [false, true] {
            let progress = Progress::default();
            let source = if shared_tcp {
                let tcp = Progress::default();
                progress.follow_tcp(tcp.clone());
                tcp
            } else {
                progress.clone()
            };
            let started = Instant::now();
            assert_eq!(
                policy()
                    .run(&progress, started, async {
                        loop {
                            tokio::time::sleep(Duration::from_millis(200)).await;
                            source.record_read(1);
                        }
                    })
                    .await,
                Err(TimeoutKind::SizeBudget)
            );
            assert_eq!(started.elapsed(), policy().max_elapsed);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn fallback_gets_fresh_idle_but_keeps_original_absolute_budget() {
        let progress = Progress::default();
        let started = Instant::now();
        tokio::time::advance(Duration::from_millis(3500)).await;
        assert_eq!(
            policy()
                .run(&progress, started, std::future::pending::<()>())
                .await,
            Err(TimeoutKind::SizeBudget)
        );
        assert_eq!(started.elapsed(), policy().max_elapsed);
        assert_eq!(
            policy().run(&progress, started, async {}).await,
            Err(TimeoutKind::SizeBudget)
        );
    }

    enum Step {
        Pending,
        Bytes(usize),
        Error,
    }

    struct FakeIo(VecDeque<Step>);

    impl FakeIo {
        fn next(&mut self, available: usize) -> Poll<io::Result<usize>> {
            match self.0.pop_front().unwrap() {
                Step::Pending => Poll::Pending,
                Step::Bytes(n) => Poll::Ready(Ok(n.min(available))),
                Step::Error => Poll::Ready(Err(io::Error::other("fixture error"))),
            }
        }
    }

    impl AsyncRead for FakeIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            match self.next(buf.remaining()) {
                Poll::Ready(Ok(n)) => {
                    buf.put_slice(&vec![1; n]);
                    Poll::Ready(Ok(()))
                }
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Pending => Poll::Pending,
            }
        }
    }

    impl AsyncWrite for FakeIo {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.next(buf.len())
        }
        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bufs: &[IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            self.next(bufs.iter().map(|buf| buf.len()).sum())
        }
        fn is_write_vectored(&self) -> bool {
            true
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn observed_io_records_only_actual_positive_io_including_vectored_writes() {
        for operation in 0..3 {
            let progress = Progress::default();
            let before = progress.last_activity();
            let mut io = ObservedIo::new(
                FakeIo(VecDeque::from([
                    Step::Pending,
                    Step::Bytes(0),
                    Step::Error,
                    Step::Bytes(3),
                ])),
                progress.clone(),
            );
            assert!(io.is_write_vectored());
            for step in 0..4 {
                tokio::time::advance(Duration::from_millis(10)).await;
                let mut cx = Context::from_waker(futures_util::task::noop_waker_ref());
                let result = match operation {
                    0 => {
                        let mut bytes = [0; 8];
                        let mut buf = ReadBuf::new(&mut bytes);
                        buf.put_slice(b"old");
                        Pin::new(&mut io)
                            .poll_read(&mut cx, &mut buf)
                            .map(|result| result.map(|()| buf.filled().len() - 3))
                    }
                    1 => Pin::new(&mut io).poll_write(&mut cx, b"abcde"),
                    _ => Pin::new(&mut io)
                        .poll_write_vectored(&mut cx, &[IoSlice::new(b"a"), IoSlice::new(b"bcde")]),
                };
                match step {
                    0 => assert!(result.is_pending()),
                    1 => assert!(matches!(result, Poll::Ready(Ok(0)))),
                    2 => assert!(matches!(result, Poll::Ready(Err(_)))),
                    _ => assert!(matches!(result, Poll::Ready(Ok(3)))),
                }
                assert_eq!(
                    progress.last_activity(),
                    if step < 3 { before } else { Instant::now() }
                );
            }
            let last = progress.last_activity();
            tokio::time::advance(Duration::from_millis(10)).await;
            let mut cx = Context::from_waker(futures_util::task::noop_waker_ref());
            assert!(matches!(
                Pin::new(&mut io).poll_flush(&mut cx),
                Poll::Ready(Ok(()))
            ));
            assert!(matches!(
                Pin::new(&mut io).poll_shutdown(&mut cx),
                Poll::Ready(Ok(()))
            ));
            progress.record_read(0);
            progress.record_write(0);
            assert_eq!(progress.last_activity(), last);
        }
    }
}
