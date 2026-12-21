use std::collections::VecDeque;
use std::io::{self, Write};
use std::sync::{Arc, Mutex};
use tracing_subscriber::fmt::MakeWriter;

const MAX_PACKET: usize = 256 * 1024;
const MAX_BYTES: usize = 8 * 1024 * 1024;

/// Complete Perfetto packets, newest last, bounded by count and bytes.
#[derive(Clone)]
pub struct TraceRingBuffer {
    dump: Arc<Mutex<()>>,
    inner: Arc<Mutex<RingBuf>>,
}

struct RingBuf {
    buf: VecDeque<Arc<[u8]>>,
    bytes: usize,
    capacity: usize,
}

impl RingBuf {
    fn new(capacity: usize) -> Self {
        Self {
            buf: VecDeque::new(),
            bytes: 0,
            capacity,
        }
    }

    fn push_overwrite(&mut self, item: Vec<u8>) {
        if self.capacity == 0 {
            return;
        }
        while self.buf.len() >= self.capacity || self.bytes + item.len() > MAX_BYTES {
            self.bytes -= self.buf.pop_front().unwrap().len();
        }
        self.bytes += item.len();
        self.buf.push_back(item.into());
    }
}

impl TraceRingBuffer {
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(RingBuf::new(capacity))),
            dump: Arc::new(Mutex::new(())),
        }
    }

    /// Write all buffered packets to a file, returns the number of bytes written.
    pub fn flush_to_file(&self, path: &str) -> io::Result<usize> {
        let _dump = self.dump.lock().unwrap();
        let packets = self.inner.lock().unwrap().buf.clone();
        if packets.is_empty() {
            return Ok(0);
        }
        let mut file = std::fs::File::create(path)?;
        let mut written = 0;
        for packet in &packets {
            file.write_all(packet)?;
            written += packet.len();
        }
        Ok(written)
    }
}

/// Writer guard returned by `MakeWriter` — appends one packet on drop/write.
pub struct RingWriter {
    inner: Arc<Mutex<RingBuf>>,
    buf: Vec<u8>,
    oversized: bool,
}

impl Write for RingWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.len() > MAX_PACKET - self.buf.len() {
            self.oversized = true;
            self.buf.clear();
        } else if !self.oversized {
            self.buf.extend_from_slice(data);
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for RingWriter {
    fn drop(&mut self) {
        if self.oversized || self.buf.is_empty() {
            return;
        }
        let packet = std::mem::take(&mut self.buf);
        self.inner.lock().unwrap().push_overwrite(packet);
    }
}

impl<'a> MakeWriter<'a> for TraceRingBuffer {
    type Writer = RingWriter;

    fn make_writer(&'a self) -> Self::Writer {
        RingWriter {
            inner: self.inner.clone(),
            buf: Vec::new(),
            oversized: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_only_complete_packets_within_both_limits() {
        let ring = TraceRingBuffer::new(2);
        for text in [b"a", b"b", b"c"] {
            ring.make_writer().write_all(text).unwrap();
        }
        let mut large = ring.make_writer();
        large.write_all(&vec![0; MAX_PACKET]).unwrap();
        large.write_all(b"x").unwrap();
        drop(large);
        let state = ring.inner.lock().unwrap();
        assert_eq!(state.bytes, 2);
        assert_eq!(&*state.buf[0], b"b");
        assert_eq!(&*state.buf[1], b"c");
    }
}
