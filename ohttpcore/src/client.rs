//! The client half of §11: build a sealed request, open the answer, and read
//! a chunked stream. Lives here rather than in the server crate so the phone
//! apps can reach exactly this code over FFI — one implementation of the wire
//! format for every end of it.

use std::io::Cursor;

use bhttp::{Message, Mode};

use crate::{decapsulate_response, encapsulate_request, hex, rand_bytes, ClientCtx, Error, Keys};

#[cfg(not(target_arch = "wasm32"))]
fn now() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

// std's clock panics on wasm32-unknown-unknown, and `aih-ts` (§11.6) has to
// be a real wall clock or the server's 120 s window rejects every request.
#[cfg(target_arch = "wasm32")]
fn now() -> u64 {
    (js_sys::Date::now() / 1000.0) as u64
}

pub struct ClientRequest {
    pub blob: Vec<u8>,
    pub ctx: ClientCtx,
}

pub fn client_request(
    keys: &Keys,
    key_cfg: &[u8],
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<ClientRequest, Error> {
    let mut msg = Message::request(
        method.as_bytes().to_vec(),
        b"https".to_vec(),
        b"aih".to_vec(),
        path.as_bytes().to_vec(),
    );
    msg.put_header(b"aih-ts".to_vec(), now().to_string().into_bytes());
    msg.put_header(b"aih-nonce".to_vec(), hex(&rand_bytes::<16>()).into_bytes());
    for (k, v) in headers {
        msg.put_header(k.as_bytes().to_vec(), v.as_bytes().to_vec());
    }
    msg.write_content(body);
    let mut plain = Vec::new();
    msg.write_bhttp(Mode::KnownLength, &mut plain)
        .map_err(|_| Error::Format)?;
    let (blob, ctx) = encapsulate_request(keys, key_cfg, &plain)?;
    Ok(ClientRequest { blob, ctx })
}

/// An opened response: status, the headers the herd set, and the body. The
/// headers are carried because `aih-rekey` (§2) rides in one — the transport
/// has to see it to swap the stored secret, and no layer above needs to know.
pub struct ClientResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

pub fn client_response(ctx: &ClientCtx, blob: &[u8]) -> Result<ClientResponse, Error> {
    let plain = decapsulate_response(ctx, blob)?;
    read_response(&plain)
}

fn read_response(plain: &[u8]) -> Result<ClientResponse, Error> {
    let msg = Message::read_bhttp(&mut Cursor::new(plain)).map_err(|_| Error::Format)?;
    let status = msg.control().status().ok_or(Error::Format)?;
    Ok(ClientResponse {
        status: status.code(),
        headers: msg
            .header()
            .iter()
            .filter_map(|f| {
                Some((
                    String::from_utf8(f.name().to_vec()).ok()?,
                    String::from_utf8(f.value().to_vec()).ok()?,
                ))
            })
            .collect(),
        body: msg.content().to_vec(),
    })
}

/// Reads a `message/ohttp-chunked-res` stream: feed wire bytes, take back
/// decrypted stream frames. The first frame is the BHTTP head (status +
/// headers); the rest are body frames as the server produced them. Call
/// [`finish`](StreamReader::finish) at end of stream — it returns Err if the
/// stream was cut before its authenticated close, so truncation never passes
/// for a clean end.
pub struct StreamReader {
    de: crate::ResponseDechunker,
    head_seen: bool,
}

pub enum StreamFrame {
    /// The first frame: decoded status and headers.
    Head {
        status: u16,
        headers: Vec<(String, String)>,
    },
    /// A body frame exactly as the server wrote it.
    Body(Vec<u8>),
}

impl StreamReader {
    pub fn new(ctx: &ClientCtx) -> StreamReader {
        StreamReader {
            de: crate::ResponseDechunker::new(ctx),
            head_seen: false,
        }
    }

    /// Push wire bytes; returns whatever frames they completed.
    pub fn push(&mut self, data: &[u8]) -> Result<Vec<StreamFrame>, Error> {
        let mut out = Vec::new();
        for chunk in self.de.push(data)? {
            if !self.head_seen {
                self.head_seen = true;
                let head = read_response(&chunk)?;
                out.push(StreamFrame::Head {
                    status: head.status,
                    headers: head.headers,
                });
            } else {
                out.push(StreamFrame::Body(chunk));
            }
        }
        Ok(out)
    }

    /// The empty final chunk carries no data but proves the stream wasn't cut.
    pub fn finish(self) -> Result<(), Error> {
        self.de.finish().map(|_| ())
    }
}
