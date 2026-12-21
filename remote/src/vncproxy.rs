//! A local VNC proxy that fronts macOS Screen Sharing with **no** client
//! authentication and does the real login itself (`docs/vnc-relay.md`). A
//! viewer connects and is offered RFB security type `None`; the proxy connects
//! to `screensharingd` on 5900, completes Apple's Diffie-Hellman auth (RFB
//! security type 30) with a stored `user`/`password`, and then splices the two
//! RFB streams byte for byte. So `aih vnc` through the relay lands on the
//! desktop with no password sheet — the sealed envelope is the only credential,
//! as it is for `aih ssh`.
//!
//! Type 30 is the reverse-engineered one every macOS still offers next to its
//! newer SRP types: `gen(u16) len(u16) prime(len) serverPub(len)`, all
//! big-endian; the shared secret padded to `len` bytes and MD5'd is the
//! AES-128 key; the 128-byte block `username[64] || password[64]` (each
//! null-terminated, the rest random) is AES-128-ECB sealed and sent back with
//! the client's public key.

#[cfg(feature = "gateway")]
use aes::cipher::{BlockEncrypt, KeyInit};
#[cfg(feature = "gateway")]
use num_bigint::BigUint;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(feature = "gateway")]
use tokio::net::TcpStream;
#[cfg(feature = "gateway")]
use tracing::info;

use crate::error::{AppError, Result};

#[cfg(feature = "gateway")]
const APPLE_DH: u8 = 30;
const SEC_NONE: u8 = 1;
const VNC_AUTH: u8 = 2;

fn err(s: impl Into<String>) -> AppError {
    AppError::Client(s.into())
}

async fn read_exact<S: AsyncReadExt + Unpin>(s: &mut S, n: usize) -> Result<Vec<u8>> {
    let mut b = vec![0u8; n];
    s.read_exact(&mut b)
        .await
        .map_err(|e| err(format!("short read: {e}")))?;
    Ok(b)
}

/// The viewer's side: RFB 3.8, security `None`, straight to a live channel. We
/// are the server here, so we speak first. Stops after `SecurityResult`, at the
/// `ClientInit` byte, which the splice carries to the real server. Generic over
/// the viewer stream so the same handshake fronts a local socket (`aih
/// vnc-proxy`) or a relay stream (`aih vnc` through `aih serve`).
pub(crate) async fn front_handshake<C: AsyncReadExt + AsyncWriteExt + Unpin>(
    c: &mut C,
) -> Result<()> {
    c.write_all(b"RFB 003.008\n")
        .await
        .map_err(|e| err(e.to_string()))?;
    let ver = read_exact(c, 12).await?;
    // The client answers with the version to use, and macOS's Screen Sharing.app
    // negotiates *down to 3.3*, where it refuses `None` and sits on a password
    // sheet. So offer VNC Authentication, which every version supports: `aih
    // vnc` puts a throwaway password in the vnc:// URL so the sheet never
    // shows, and we never check the response — the sealed envelope is the real
    // credential, so any password authenticates. In 3.7/3.8 we still list
    // `None` too, so a plain viewer (and the e2e) connects with no auth.
    // The type handshake itself differs by version: 3.3 has the server dictate
    // one type as a 4-byte word; 3.7/3.8 send a one-of list the client picks
    // from. Hardcoding 3.8 (the old bug) left a 3.3 viewer stalled.
    let minor = rfb_minor(&ver);
    if minor <= 3 {
        c.write_all(&[0, 0, 0, VNC_AUTH])
            .await
            .map_err(|e| err(e.to_string()))?;
        vnc_auth(c).await?;
    } else {
        c.write_all(&[2, SEC_NONE, VNC_AUTH])
            .await
            .map_err(|e| err(e.to_string()))?;
        match read_exact(c, 1).await?[0] {
            SEC_NONE => {
                // 3.8 always answers a chosen None with SecurityResult; 3.7 does not.
                if minor >= 8 {
                    c.write_all(&[0, 0, 0, 0])
                        .await
                        .map_err(|e| err(e.to_string()))?;
                }
            }
            VNC_AUTH => vnc_auth(c).await?,
            other => return Err(err(format!("viewer chose security {other}"))),
        }
    }
    Ok(())
}

/// The VNC DES challenge, answered by anyone: 16 bytes of challenge out, the
/// 16-byte response in that we do not verify, then SecurityResult OK. The point
/// is only to satisfy Screen Sharing.app's UI; the sealed envelope already
/// authenticated the caller.
async fn vnc_auth<C: AsyncReadExt + AsyncWriteExt + Unpin>(c: &mut C) -> Result<()> {
    c.write_all(&aih_ohttp::rand_bytes::<16>())
        .await
        .map_err(|e| err(e.to_string()))?;
    let _response = read_exact(c, 16).await?;
    c.write_all(&[0, 0, 0, 0])
        .await
        .map_err(|e| err(e.to_string()))?; // SecurityResult OK
    Ok(())
}

/// The minor of a `RFB 003.0mm\n` banner (bytes 8..11), 8 if it will not parse.
fn rfb_minor(ver: &[u8]) -> u32 {
    std::str::from_utf8(ver)
        .ok()
        .and_then(|s| s.get(8..11))
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(8)
}

/// Our side toward `screensharingd`: pick type 30 and log in. Stops after its
/// `SecurityResult`, at `ClientInit`.
#[cfg(feature = "gateway")]
async fn back_handshake(c: &mut TcpStream, user: &str, pass: &str) -> Result<()> {
    let began = std::time::Instant::now();
    let version = read_exact(c, 12).await?;
    if !version.starts_with(b"RFB ") {
        return Err(err("5900 did not speak RFB"));
    }
    c.write_all(b"RFB 003.008\n")
        .await
        .map_err(|e| err(e.to_string()))?;
    let n = read_exact(c, 1).await?[0] as usize;
    if n == 0 {
        let len = u32::from_be_bytes(read_exact(c, 4).await?.try_into().unwrap()) as usize;
        let reason = String::from_utf8_lossy(&read_exact(c, len).await?).into_owned();
        return Err(err(format!(
            "Screen Sharing refused the connection: {reason}"
        )));
    }
    let types = read_exact(c, n).await?;
    if !types.contains(&APPLE_DH) {
        return Err(err(format!(
            "Screen Sharing does not offer Apple DH auth (type 30); offered {types:?}"
        )));
    }
    c.write_all(&[APPLE_DH])
        .await
        .map_err(|e| err(e.to_string()))?;

    // gen(2) len(2) prime(len) serverPub(len), big-endian.
    let gen = u16::from_be_bytes(read_exact(c, 2).await?.try_into().unwrap());
    let klen = u16::from_be_bytes(read_exact(c, 2).await?.try_into().unwrap()) as usize;
    if klen == 0 || klen > 1024 {
        return Err(err(format!("implausible DH key length {klen}")));
    }
    let prime = BigUint::from_bytes_be(&read_exact(c, klen).await?);
    let server_pub = BigUint::from_bytes_be(&read_exact(c, klen).await?);
    let gen = BigUint::from(gen);

    let dh_began = std::time::Instant::now();
    let priv_key = BigUint::from_bytes_be(&aih_ohttp::rand_bytes::<32>()) % &prime;
    let our_pub = gen.modpow(&priv_key, &prime);
    let shared = server_pub.modpow(&priv_key, &prime);

    let aes_key = md5::compute(pad_be(&shared, klen)).0;
    let creds = credentials(user, pass);
    let sealed = aes_ecb_encrypt(&aes_key, &creds);

    let mut out = sealed;
    out.extend_from_slice(&pad_be(&our_pub, klen));
    c.write_all(&out).await.map_err(|e| err(e.to_string()))?;

    let dh_ms = dh_began.elapsed().as_secs_f64() * 1000.0;
    let auth_began = std::time::Instant::now();
    let result = u32::from_be_bytes(read_exact(c, 4).await?.try_into().unwrap());
    if result != 0 {
        // 3.8 carries a reason; older servers just drop.
        let reason = match read_exact(c, 4).await {
            Ok(b) => {
                let len = u32::from_be_bytes(b.try_into().unwrap()) as usize;
                String::from_utf8_lossy(&read_exact(c, len).await.unwrap_or_default()).into_owned()
            }
            Err(_) => "authentication failed".into(),
        };
        return Err(err(format!("Screen Sharing rejected the login: {reason}")));
    }
    info!(
        elapsed_ms = began.elapsed().as_secs_f64() * 1000.0,
        greeting_ms = (dh_began - began).as_secs_f64() * 1000.0,
        dh_ms,
        auth_wait_ms = auth_began.elapsed().as_secs_f64() * 1000.0,
        "vnc-startup: mac_auth"
    );
    Ok(())
}

/// A `BigUint` as exactly `n` big-endian bytes, left-padded — the DH values and
/// the shared secret are fixed width on the wire, and the MD5 is over the
/// padded secret.
#[cfg(feature = "gateway")]
fn pad_be(v: &BigUint, n: usize) -> Vec<u8> {
    let b = v.to_bytes_be();
    if b.len() >= n {
        b[b.len() - n..].to_vec()
    } else {
        let mut out = vec![0u8; n - b.len()];
        out.extend_from_slice(&b);
        out
    }
}

/// The 128-byte block: `username[64] || password[64]`, each NUL-terminated,
/// the rest random so equal credentials do not seal to equal ciphertext.
#[cfg(feature = "gateway")]
fn credentials(user: &str, pass: &str) -> [u8; 128] {
    let mut buf = [0u8; 128];
    buf.copy_from_slice(&{
        let mut r = Vec::with_capacity(128);
        r.extend_from_slice(&aih_ohttp::rand_bytes::<64>());
        r.extend_from_slice(&aih_ohttp::rand_bytes::<64>());
        r
    });
    let place = |buf: &mut [u8; 128], off: usize, s: &str| {
        let bytes = s.as_bytes();
        let len = bytes.len().min(63);
        buf[off..off + len].copy_from_slice(&bytes[..len]);
        buf[off + len] = 0;
    };
    place(&mut buf, 0, user);
    place(&mut buf, 64, pass);
    buf
}

#[cfg(feature = "gateway")]
fn aes_ecb_encrypt(key: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let cipher = aes::Aes128::new(key.into());
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks(16) {
        let mut block = [0u8; 16];
        block[..chunk.len()].copy_from_slice(chunk);
        cipher.encrypt_block((&mut block).into());
        out.extend_from_slice(&block);
    }
    out
}

/// Log in to a real VNC endpoint and drop the connection: the credential check
/// `aih vnc --enable` runs before it arms the herd, so a wrong password or an
/// unauthorized daemon is reported at enable time, not on the first viewer.
#[cfg(feature = "gateway")]
pub async fn check_login(target: &str, user: &str, pass: &str) -> Result<()> {
    login(target, user, pass).await.map(drop)
}

/// A connection to `target`, logged in and standing at `ClientInit`.
#[cfg(feature = "gateway")]
pub(crate) async fn login(target: &str, user: &str, pass: &str) -> Result<TcpStream> {
    let began = std::time::Instant::now();
    let mut server = TcpStream::connect(target)
        .await
        .map_err(|e| err(format!("{target}: {e}")))?;
    info!(
        elapsed_ms = began.elapsed().as_secs_f64() * 1000.0,
        "vnc-startup: tcp_connected"
    );
    back_handshake(&mut server, user, pass).await?;
    Ok(server)
}

/// Handle one viewer: front `None`, back Apple-DH, then splice. Consumes both
/// streams; returns when either side closes. The viewer is any duplex stream,
/// a local socket or the relay stream `aih serve` bridges from `aih vnc`.
#[cfg(feature = "gateway")]
pub async fn serve_one<V: AsyncReadExt + AsyncWriteExt + Unpin + Send + 'static>(
    mut viewer: V,
    target: &str,
    user: &str,
    pass: &str,
    who: &str,
) -> Result<()> {
    // The viewer proves nothing (that is the point); the server login must
    // finish first, or a viewer that connected would sit on a black screen if
    // the password were wrong. So back first, front second.
    let server = login(target, user, pass).await?;
    front_handshake(&mut viewer).await?;
    // The splice is **always** tapped now: the framing is what feeds
    // `vnclog::Metrics`, which is the herd's half of the latency and the only
    // place it can be seen (`GET /api/vnc/metrics`). Under `AIH_VNC_VERBOSE`
    // it also prints every RFB message (§7, docs/vnc-relay.md), so a stalled
    // session names the message in flight. Forwarding is a straight copy
    // either way — the parser cannot corrupt it.
    let (a, b) = crate::vnclog::splice_logged(viewer, server, who).await?;
    info!(
        viewer_to_server = a,
        server_to_viewer = b,
        "vnc-proxy: session ended"
    );
    Ok(())
}

/// `aih vnc-proxy`: listen, and log each viewer straight in.
#[cfg(feature = "gateway")]
pub fn run(listen: &str, target: &str, user: &str, pass: &str) -> Result<()> {
    let rt = tokio::runtime::Runtime::new()?;
    let user = user.to_string();
    let pass = pass.to_string();
    let target = target.to_string();
    rt.block_on(async move {
        let l = tokio::net::TcpListener::bind(listen)
            .await
            .map_err(|e| err(format!("{listen}: {e}")))?;
        crate::cli_println!("{}", l.local_addr().map_err(|e| err(e.to_string()))?)?;
        loop {
            let (viewer, peer) = l.accept().await.map_err(|e| err(e.to_string()))?;
            info!(%peer, "vnc-proxy: viewer connected");
            {
                let _ = crate::cli_eprintln!("vnc-proxy: viewer {peer} connected");
            };
            let (t, u, p) = (target.clone(), user.clone(), pass.clone());
            tokio::spawn(async move {
                match serve_one(viewer, &t, &u, &p, &peer.to_string()).await {
                    Ok(()) => {
                        let _ = crate::cli_eprintln!("vnc-proxy: {peer} session ended");
                    }
                    Err(e) => {
                        let _ = crate::cli_eprintln!("vnc-proxy: {peer} failed: {e}");
                    }
                }
            });
        }
    })
}

#[cfg(test)]
#[cfg(feature = "gateway")]
mod tests {
    use super::*;

    #[test]
    fn padding_is_fixed_width_and_left_zero() {
        let v = BigUint::from(0x0102u32);
        assert_eq!(pad_be(&v, 4), vec![0, 0, 1, 2]);
        // Over-long is truncated to the low bytes, as a modulus reduction would
        // already keep it within the field.
        assert_eq!(pad_be(&BigUint::from(0xAABBCCu32), 2), vec![0xBB, 0xCC]);
    }

    #[test]
    fn credentials_place_and_terminate_both_fields() {
        let c = credentials("bob", "pw");
        assert_eq!(&c[0..3], b"bob");
        assert_eq!(c[3], 0);
        assert_eq!(&c[64..66], b"pw");
        assert_eq!(c[66], 0);
    }

    #[test]
    fn aes_ecb_matches_a_known_vector() {
        // FIPS-197 AES-128 example: key 000102…0f, block 00112233…ff.
        let key: [u8; 16] = std::array::from_fn(|i| i as u8);
        let pt: [u8; 16] = std::array::from_fn(|i| (i as u8) * 0x11);
        let ct = aes_ecb_encrypt(&key, &pt);
        assert_eq!(
            ct,
            vec![
                0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
                0xc5, 0x5a
            ]
        );
    }
}
