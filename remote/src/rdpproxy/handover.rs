//! RDSTLS TLS termination and the certificate translation needed before it.
//!
//! MS-RDPBCGR 2.2.13.1 pins the redirected TLS certificate in the preceding
//! Server Redirection PDU. Replace that pin for the viewer, retain the real
//! pin locally, and forward the RDSTLS credentials as opaque bytes (5.4.5.3.1).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use base64::Engine;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;

use super::*;

const HANDOVER_TTL: Duration = Duration::from_secs(300);
const MAX_HANDOVERS: usize = 256;
const LB_LOAD_BALANCE_INFO: u32 = 0x0002;
const LB_NOREDIRECT: u32 = 0x0080;
const LB_TARGET_CERTIFICATE: u32 = 0x10000;

struct Pin {
    certificate: CertificateDer<'static>,
    expires: Instant,
    auth: Option<Vec<u8>>,
}

/// Scoped to one enable operation, so disabling/re-enabling RDP drops old pins.
/// Retains the backend certificate and opaque RDSTLS credentials for five minutes.
/// Keys are digests of the configured target plus routing token.
#[derive(Default)]
pub(crate) struct Handovers(Mutex<HashMap<[u8; 32], Pin>>);

impl Handovers {
    fn key(target: &str, token: &str) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(target.len().to_le_bytes());
        hash.update(target.as_bytes());
        hash.update(token.as_bytes());
        hash.finalize().into()
    }

    fn remember(&self, target: &str, token: &str, certificate: Vec<u8>) -> Result<()> {
        let mut pins = self.0.lock().unwrap();
        let now = Instant::now();
        pins.retain(|_, pin| pin.expires > now);
        let key = Self::key(target, token);
        if pins.len() >= MAX_HANDOVERS && !pins.contains_key(&key) {
            return Err(err("too many pending RDP handovers"));
        }
        pins.insert(
            key,
            Pin {
                certificate: certificate.into(),
                expires: now + HANDOVER_TTL,
                auth: None,
            },
        );
        Ok(())
    }

    fn set_auth(&self, target: &str, token: &str, auth: Vec<u8>) {
        if let Some(pin) = self.0.lock().unwrap().get_mut(&Self::key(target, token)) {
            pin.auth = Some(auth);
        }
    }

    fn auth(&self, target: &str, token: &str) -> Result<Vec<u8>> {
        self.certificate(target, token)?;
        self.0
            .lock()
            .unwrap()
            .get(&Self::key(target, token))
            .and_then(|p| p.auth.clone())
            .ok_or_else(|| err("RDP handover has no native authentication data"))
    }

    fn certificate(&self, target: &str, token: &str) -> Result<CertificateDer<'static>> {
        let mut pins = self.0.lock().unwrap();
        pins.retain(|_, pin| pin.expires > Instant::now());
        pins.get(&Self::key(target, token))
            .map(|pin| pin.certificate.clone())
            .ok_or_else(|| err("unknown or expired RDP handover"))
    }
}

#[derive(Debug)]
struct PinnedCertificate(CertificateDer<'static>);

impl ServerCertVerifier for PinnedCertificate {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if end_entity.as_ref() != self.0.as_ref() {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn connector(certificate: CertificateDer<'static>) -> Result<tokio_rustls::TlsConnector> {
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| err(e.to_string()))?
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(PinnedCertificate(certificate)))
    .with_no_client_auth();
    Ok(tokio_rustls::TlsConnector::from(Arc::new(cfg)))
}

pub(super) async fn serve<V: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    mut viewer: V,
    target: &str,
    who: &str,
    frame: &[u8],
    request: &nego::ConnectionRequest,
    handovers: &Handovers,
) -> Result<(u64, u64)> {
    let Some(nego::NegoRequestData::RoutingToken(token)) = &request.nego_data else {
        return Err(err("RDSTLS handover has no routing token"));
    };
    let certificate = handovers.certificate(target, &token.0)?;
    let (mut front, mut back) = tokio::time::timeout(Duration::from_secs(20), async {
        let mut tcp = TcpStream::connect(target).await?;
        tcp.set_nodelay(true)?;
        // Preserve the routing token, request flags and requested protocols.
        tcp.write_all(frame).await?;
        let confirm = read_tpkt(&mut tcp, "RDSTLS server negotiation").await?;
        let X224(response) = ironrdp_core::decode::<X224<nego::ConnectionConfirm>>(&confirm)
            .map_err(|e| err(format!("RDSTLS negotiation: {e}")))?;
        if !matches!(
            response,
            nego::ConnectionConfirm::Response {
                protocol: nego::SecurityProtocol::RDSTLS,
                ..
            }
        ) {
            return Err(err("RDP server did not select RDSTLS for handover"));
        }
        let name = ServerName::try_from("localhost").map_err(|e| err(e.to_string()))?;
        let back = connector(certificate)?
            .connect(name, tcp)
            .await
            .map_err(|e| err(format!("RDSTLS server TLS: {e}")))?;
        // The earlier redirection packet advertised this front certificate.
        viewer.write_all(&confirm).await?;
        let mut front = front_tls()?
            .accept(viewer)
            .await
            .map_err(|e| err(format!("RDSTLS viewer TLS: {e}")))?;
        let mut back = back;
        exchange(&mut front, &mut back).await?;
        Ok::<_, AppError>((front, back))
    })
    .await
    .map_err(|_| err("RDSTLS handover timed out"))??;
    info!(%who, %target, "rdp: terminated RDSTLS handover TLS on both sides");
    splice(&mut front, &mut back, target, handovers).await
}

/// RDSTLS is not TPKT framed. Read each field exactly so a coalesced first
/// MCS packet stays in the TLS stream for the ordinary RDP frame reader.
async fn exchange<F, B>(front: &mut F, back: &mut B) -> Result<()>
where
    F: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let mut capabilities = [0u8; 8];
    back.read_exact(&mut capabilities).await?;
    if capabilities[..6] != [1, 0, 1, 0, 1, 0] || capabilities[6] & 1 == 0 {
        return Err(err("unsupported RDSTLS capabilities"));
    }
    // This bridge supports version 1 password credentials and reconnect
    // cookies. Do not advertise a v2 FedAuth exchange we cannot frame.
    capabilities[6..8].copy_from_slice(&1u16.to_le_bytes());
    front.write_all(&capabilities).await?;
    let mut header = [0u8; 6];
    front.read_exact(&mut header).await?;
    if header[..4] != [1, 0, 2, 0] {
        return Err(err("unsupported RDSTLS authentication request"));
    }
    let mut auth = header.to_vec();
    match u16::from_le_bytes([header[4], header[5]]) {
        1 => {
            // Redirection GUID, username, domain, opaque password blob.
            for _ in 0..4 {
                let len = front.read_u16_le().await?;
                auth.extend_from_slice(&len.to_le_bytes());
                let start = auth.len();
                auth.resize(start + usize::from(len), 0);
                front.read_exact(&mut auth[start..]).await?;
            }
        }
        2 => {
            // Session ID, cookie length, ARC_SC_PRIVATE_PACKET (28 bytes).
            let mut data = [0u8; 34];
            front.read_exact(&mut data).await?;
            if data[4..6] != [28, 0] {
                return Err(err("invalid RDSTLS reconnect cookie"));
            }
            auth.extend_from_slice(&data);
        }
        _ => return Err(err("unsupported RDSTLS authentication type")),
    }
    back.write_all(&auth).await?;
    let mut response = [0u8; 10];
    back.read_exact(&mut response).await?;
    if response[..6] != [1, 0, 4, 0, 1, 0] {
        return Err(err("invalid RDSTLS authentication response"));
    }
    front.write_all(&response).await?;
    if response[6..] != [0; 4] {
        return Err(err("RDSTLS server rejected handover authentication"));
    }
    Ok(())
}

/// Client bytes remain opaque; inspect only complete server RDP frames so
/// redirections at either GDM handover receive the front certificate.
pub(super) async fn splice<F, B>(
    front: &mut F,
    back: &mut B,
    target: &str,
    handovers: &Handovers,
) -> Result<(u64, u64)>
where
    F: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (mut fr, mut fw) = tokio::io::split(front);
    let (mut br, mut bw) = tokio::io::split(back);
    let uploaded = AtomicU64::new(0);
    let downloaded = AtomicU64::new(0);
    let upload = async {
        let mut buffer = [0u8; 32 * 1024];
        loop {
            let n = fr.read(&mut buffer).await?;
            if n == 0 {
                break;
            }
            bw.write_all(&buffer[..n]).await?;
            uploaded.fetch_add(n as u64, Ordering::Relaxed);
        }
        bw.shutdown().await?;
        Ok::<_, AppError>(())
    };
    let download = async {
        while let Some(frame) = read_frame(&mut br).await? {
            let (frame, redirect) = rewrite_frame_with_redirect(&frame, target, handovers)?;
            fw.write_all(&frame).await?;
            downloaded.fetch_add(frame.len() as u64, Ordering::Relaxed);
            if redirect {
                break;
            }
        }
        fw.shutdown().await?;
        Ok::<_, AppError>(())
    };
    // RDP redirection ends this connection. Waiting for both half-closes
    // leaves the NLA helper/runtime alive and GNOME retains its old session,
    // sending the next handover to that abandoned system connection.
    tokio::select! {
        result = upload => result?,
        result = download => result?,
    }
    Ok((
        uploaded.load(Ordering::Relaxed),
        downloaded.load(Ordering::Relaxed),
    ))
}

async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<Vec<u8>>> {
    let mut first = [0u8; 1];
    if reader.read(&mut first).await? == 0 {
        return Ok(None);
    }
    let mut frame = vec![first[0], reader.read_u8().await?];
    let len = if frame[0] == 3 {
        let length = reader.read_u16().await?;
        frame.extend_from_slice(&length.to_be_bytes());
        usize::from(length)
    } else if frame[0] & 3 == 0 {
        if frame[1] & 0x80 != 0 {
            frame.push(reader.read_u8().await?);
            (usize::from(frame[1] & 0x7f) << 8) | usize::from(frame[2])
        } else {
            usize::from(frame[1])
        }
    } else {
        return Err(err("invalid server RDP frame"));
    };
    if len < frame.len() {
        return Err(err("invalid server RDP frame length"));
    }
    let start = frame.len();
    frame.resize(len, 0);
    reader.read_exact(&mut frame[start..]).await?;
    Ok(Some(frame))
}

fn u16_at(bytes: &[u8], at: usize) -> Result<u16> {
    let b = bytes
        .get(at..at + 2)
        .ok_or_else(|| err("truncated RDP redirection"))?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

fn u32_at(bytes: &[u8], at: usize) -> Result<u32> {
    let b = bytes
        .get(at..at + 4)
        .ok_or_else(|| err("truncated RDP redirection"))?;
    Ok(u32::from_le_bytes(b.try_into().unwrap()))
}

fn put_u16(bytes: &mut [u8], at: usize, value: usize) -> Result<()> {
    let value = u16::try_from(value).map_err(|_| err("RDP redirection too large"))?;
    bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
    Ok(())
}

#[cfg(test)]
fn rewrite_frame(frame: &[u8], target: &str, handovers: &Handovers) -> Result<Vec<u8>> {
    rewrite_frame_with_redirect(frame, target, handovers).map(|(frame, _)| frame)
}

fn rewrite_frame_with_redirect(
    frame: &[u8],
    target: &str,
    handovers: &Handovers,
) -> Result<(Vec<u8>, bool)> {
    let Ok(ctx) = mcs::decode_send_data_indication(frame) else {
        return Ok((frame.to_vec(), false));
    };
    if ctx.channel_id != 1003 {
        return Ok((frame.to_vec(), false));
    }
    let mut data = Vec::new();
    let mut remaining = ctx.user_data;
    let mut changed = false;
    let mut redirect = false;
    while !remaining.is_empty() {
        if remaining.len() < 6 {
            data.extend_from_slice(remaining);
            break;
        }
        let len = usize::from(u16_at(remaining, 0)?);
        if len < 6 || len > remaining.len() {
            data.extend_from_slice(remaining);
            break;
        }
        if u16_at(remaining, 2)? & 0xf == 0xa {
            let mut pdu = remaining[..6].to_vec();
            // Enhanced-security redirection has two padding bytes before
            // the redirection structure (MS-RDPBCGR 2.2.13.3).
            if len < 8 {
                return Err(err("truncated enhanced RDP redirection"));
            }
            pdu.extend_from_slice(&remaining[6..8]);
            pdu.extend_from_slice(&rewrite_redirection(&remaining[8..len], target, handovers)?);
            redirect |= u32_at(remaining, 16)? & LB_NOREDIRECT == 0;
            let length = pdu.len();
            put_u16(&mut pdu, 0, length)?;
            data.extend_from_slice(&pdu);
            changed = true;
        } else {
            data.extend_from_slice(&remaining[..len]);
        }
        remaining = &remaining[len..];
    }
    if !changed {
        return Ok((frame.to_vec(), false));
    }
    ironrdp_core::encode_vec(&X224(mcs::SendDataIndication {
        initiator_id: ctx.initiator_id,
        channel_id: ctx.channel_id,
        user_data: data.into(),
    }))
    .map(|frame| (frame, redirect))
    .map_err(|e| err(format!("RDP redirection framing: {e}")))
}

fn rewrite_redirection(bytes: &[u8], target: &str, handovers: &Handovers) -> Result<Vec<u8>> {
    if u16_at(bytes, 0)? != 0x0400 || usize::from(u16_at(bytes, 2)?) != bytes.len() {
        return Err(err("invalid RDP redirection header"));
    }
    let flags = u32_at(bytes, 8)?;
    if flags & LB_NOREDIRECT != 0 || flags & LB_TARGET_CERTIFICATE == 0 {
        return Ok(bytes.to_vec());
    }
    if flags & LB_LOAD_BALANCE_INFO == 0 {
        return Err(err("RDP certificate handover needs a routing token"));
    }
    let mut out = bytes[..12].to_vec();
    let mut cursor = 12;
    let mut token = None;
    let mut original_cert = None;
    let mut auth_fields = HashMap::new();
    // Fields are ordered by the protocol, rather than flag numeric value.
    for bit in [
        1, 2, 4, 8, 0x10, 0x100, 0x200, 0x1000, 0x8000, 0x10000, 0x800,
    ] {
        if flags & bit == 0 {
            continue;
        }
        let length = u32_at(bytes, cursor)? as usize;
        cursor += 4;
        let field = bytes
            .get(cursor..cursor + length)
            .ok_or_else(|| err("truncated RDP redirection field"))?;
        if matches!(bit, 4 | 8 | 0x10 | 0x8000) {
            auth_fields.insert(bit, field.to_vec());
        }
        let replacement;
        let value = if bit == LB_TARGET_CERTIFICATE {
            let (rewritten, certificate) = rewrite_certificate(field)?;
            original_cert = Some(certificate);
            replacement = rewritten;
            replacement.as_slice()
        } else {
            if bit == LB_LOAD_BALANCE_INFO {
                let raw =
                    std::str::from_utf8(field).map_err(|_| err("invalid RDP routing token"))?;
                token = Some(
                    raw.strip_prefix("Cookie: msts=")
                        .and_then(|s| s.strip_suffix("\r\n"))
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| err("invalid RDP routing token"))?
                        .to_string(),
                );
            }
            field
        };
        out.extend_from_slice(&(value.len() as u32).to_le_bytes());
        out.extend_from_slice(value);
        cursor += length;
    }
    // Preserve optional padding and all non-field flag bits.
    out.extend_from_slice(&bytes[cursor..]);
    let length = out.len();
    put_u16(&mut out, 2, length)?;
    let token = token.ok_or_else(|| err("missing RDP routing token"))?;
    handovers.remember(
        target,
        &token,
        original_cert.ok_or_else(|| err("missing RDP target certificate"))?,
    )?;
    if auth_fields.contains_key(&0x8000) && auth_fields.contains_key(&0x10) {
        let mut auth = vec![1, 0, 2, 0, 1, 0];
        for field in [0x8000, 4, 8, 0x10] {
            let value = auth_fields
                .get(&field)
                .map(Vec::as_slice)
                .unwrap_or(&[0, 0]);
            // GUID and password are opaque protocol fields. In particular,
            // GRD's GUID is binary; do not reinterpret it as base64 text.
            let len = u16::try_from(value.len())
                .map_err(|_| err("RDSTLS authentication field too large"))?;
            auth.extend_from_slice(&len.to_le_bytes());
            auth.extend_from_slice(value);
        }
        handovers.set_auth(target, &token, auth);
    }
    Ok(out)
}

/// Viewers can use TLS or protocol zero inside the paired encrypted stream.
/// The herd retains the opaque redirect credentials and performs pinned RDSTLS
/// on their behalf. A routing token never changes the configured destination.
pub(super) async fn serve_fronted<V: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    viewer: V,
    target: &str,
    request: nego::ConnectionRequest,
    handovers: &Handovers,
) -> Result<(u64, u64)> {
    let Some(nego::NegoRequestData::RoutingToken(token)) = &request.nego_data else {
        return Err(err("fronted handover requires a routing token"));
    };
    let certificate = handovers.certificate(target, &token.0)?;
    let auth = handovers.auth(target, &token.0)?;
    let (mut front, mut back) = tokio::time::timeout(Duration::from_secs(20), async {
        let mut tcp = TcpStream::connect(target).await?;
        tcp.set_nodelay(true)?;
        let backend_request = nego::ConnectionRequest {
            protocol: nego::SecurityProtocol::RDSTLS,
            ..request.clone()
        };
        tcp.write_all(
            &ironrdp_core::encode_vec(&X224(backend_request)).map_err(|e| err(e.to_string()))?,
        )
        .await?;
        let confirm = read_tpkt(&mut tcp, "native RDSTLS negotiation").await?;
        let X224(response) = ironrdp_core::decode::<X224<nego::ConnectionConfirm>>(&confirm)
            .map_err(|e| err(e.to_string()))?;
        if !matches!(
            response,
            nego::ConnectionConfirm::Response {
                protocol: nego::SecurityProtocol::RDSTLS,
                ..
            }
        ) {
            return Err(err("backend refused native RDSTLS handover"));
        }
        let mut back = connector(certificate)?
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .map_err(|e| err(format!("native RDSTLS TLS: {e}")))?;
        let mut caps = [0; 8];
        back.read_exact(&mut caps).await?;
        if caps[..6] != [1, 0, 1, 0, 1, 0] || caps[6] & 1 == 0 {
            return Err(err("unsupported RDSTLS capabilities"));
        }
        back.write_all(&auth).await?;
        let mut response = [0; 10];
        back.read_exact(&mut response).await?;
        if response != [1, 0, 4, 0, 1, 0, 0, 0, 0, 0] {
            return Err(err("native RDSTLS authentication failed"));
        }
        let (mut front, initial, requested) =
            front_handshake(viewer, nego::SecurityProtocol::RDSTLS, request).await?;
        back.write_all(&initial).await?;
        let response = read_tpkt(&mut back, "native RDSTLS Connect Response").await?;
        front
            .write_all(&patch_connect_response(&response, requested)?)
            .await?;
        Ok::<_, AppError>((front, back))
    })
    .await
    .map_err(|_| err("native RDSTLS handover timed out"))??;
    splice(&mut front, &mut back, target, handovers).await
}

fn rewrite_certificate(field: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    if field.len() % 2 != 0 {
        return Err(err("invalid RDP certificate encoding"));
    }
    let wide: Vec<u16> = field
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let text = String::from_utf16(&wide).map_err(|_| err("invalid RDP certificate encoding"))?;
    let encoded: String = text
        .trim_end_matches('\0')
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    let container = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|_| err("invalid RDP certificate base64"))?;
    let mut cursor = 0;
    let mut out = Vec::new();
    let mut original = None;
    while cursor < container.len() {
        let kind = u32_at(&container, cursor)?;
        let encoding = u32_at(&container, cursor + 4)?;
        let len = u32_at(&container, cursor + 8)? as usize;
        let value = container
            .get(cursor + 12..cursor + 12 + len)
            .ok_or_else(|| err("truncated RDP certificate element"))?;
        out.extend_from_slice(&container[cursor..cursor + 8]);
        let replacement = if kind == 32 {
            if encoding != 1 || original.is_some() || value.is_empty() {
                return Err(err("invalid RDP certificate element"));
            }
            original = Some(value.to_vec());
            front_identity()?.certificate.as_ref()
        } else {
            value
        };
        out.extend_from_slice(&(replacement.len() as u32).to_le_bytes());
        out.extend_from_slice(replacement);
        cursor += 12 + len;
    }
    let original = original.ok_or_else(|| err("missing RDP certificate element"))?;
    let text = base64::engine::general_purpose::STANDARD.encode(out);
    let mut wide = Vec::with_capacity((text.len() + 1) * 2);
    for word in text.encode_utf16().chain(std::iter::once(0)) {
        wide.extend_from_slice(&word.to_le_bytes());
    }
    Ok((wide, original))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity() -> (tokio_rustls::TlsAcceptor, CertificateDer<'static>) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into());
        let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert.der().clone()], key)
        .unwrap();
        (
            tokio_rustls::TlsAcceptor::from(Arc::new(cfg)),
            cert.cert.der().clone(),
        )
    }

    fn certificate_field(cert: &[u8]) -> Vec<u8> {
        let mut container = Vec::new();
        container.extend_from_slice(&32u32.to_le_bytes());
        container.extend_from_slice(&1u32.to_le_bytes());
        container.extend_from_slice(&(cert.len() as u32).to_le_bytes());
        container.extend_from_slice(cert);
        base64::engine::general_purpose::STANDARD
            .encode(container)
            .encode_utf16()
            .chain(std::iter::once(0))
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    fn redirection(cert: &[u8], token: &str) -> Vec<u8> {
        let mut data = vec![0, 4, 0, 0, 42, 0, 0, 0];
        data.extend_from_slice(&0x1c016u32.to_le_bytes());
        for field in [
            format!("Cookie: msts={token}\r\n").into_bytes(),
            "user\0".encode_utf16().flat_map(u16::to_le_bytes).collect(),
            b"opaque encrypted password blob".to_vec(),
            b"redirection GUID".to_vec(),
            certificate_field(cert),
        ] {
            data.extend_from_slice(&(field.len() as u32).to_le_bytes());
            data.extend_from_slice(&field);
        }
        data.extend_from_slice(&[0; 8]);
        let len = data.len();
        put_u16(&mut data, 2, len).unwrap();
        data
    }

    fn redirection_frame(data: &[u8]) -> Vec<u8> {
        let mut user_data = vec![0, 0, 0x1a, 0, 0xe9, 3, 0, 0];
        user_data.extend_from_slice(data);
        let len = user_data.len();
        put_u16(&mut user_data, 0, len).unwrap();
        ironrdp_core::encode_vec(&X224(mcs::SendDataIndication {
            initiator_id: 1001,
            channel_id: 1003,
            user_data: user_data.into(),
        }))
        .unwrap()
    }

    #[test]
    fn redirection_replaces_only_the_certificate_and_retains_the_backend_pin() {
        let (_, cert) = identity();
        let store = Handovers::default();
        let original = redirection(cert.as_ref(), "routing-token");
        let frame = redirection_frame(&original);
        let patched = rewrite_frame(&frame, "server:3389", &store).unwrap();
        let ctx = mcs::decode_send_data_indication(&patched).unwrap();
        assert_eq!(
            usize::from(u16_at(ctx.user_data, 0).unwrap()),
            ctx.user_data.len()
        );
        assert_eq!(
            usize::from(u16_at(ctx.user_data, 10).unwrap()),
            ctx.user_data.len() - 8
        );
        assert_eq!(&ctx.user_data[2..8], &[0x1a, 0, 0xe9, 3, 0, 0]);
        assert_eq!(
            store.certificate("server:3389", "routing-token").unwrap(),
            cert
        );
        // Rewriting twice is stable and proves the advertised leaf is the
        // same process certificate the viewer receives during TLS.
        let other = Handovers::default();
        assert_eq!(
            rewrite_frame(&patched, "server:3389", &other).unwrap(),
            patched
        );
        assert_eq!(
            other.certificate("server:3389", "routing-token").unwrap(),
            front_identity().unwrap().certificate
        );
        assert!(patched
            .windows(b"opaque encrypted password blob".to_vec().len())
            .any(|w| w == b"opaque encrypted password blob".to_vec()));
        assert!(patched
            .windows(b"Cookie: msts=routing-token\r\n".len())
            .any(|w| w == b"Cookie: msts=routing-token\r\n"));
    }

    #[test]
    fn native_auth_preserves_opaque_fields_and_stays_scoped_to_pin() {
        let (_, cert) = identity();
        let store = Handovers::default();
        rewrite_redirection(&redirection(cert.as_ref(), "ticket"), "target", &store).unwrap();
        let auth = store.auth("target", "ticket").unwrap();
        assert_eq!(&auth[..6], &[1, 0, 2, 0, 1, 0]);
        let mut cursor = 6;
        for expected in [
            b"redirection GUID".to_vec(),
            "user\0".encode_utf16().flat_map(u16::to_le_bytes).collect(),
            vec![0, 0],
            b"opaque encrypted password blob".to_vec(),
        ] {
            let len = u16_at(&auth, cursor).unwrap() as usize;
            cursor += 2;
            assert_eq!(&auth[cursor..cursor + len], expected);
            cursor += len;
        }
        assert_eq!(cursor, auth.len());
        assert!(store.auth("other", "ticket").is_err());
        store
            .0
            .lock()
            .unwrap()
            .get_mut(&Handovers::key("target", "ticket"))
            .unwrap()
            .expires = Instant::now();
        assert!(store.auth("target", "ticket").is_err());
    }

    #[tokio::test]
    async fn redirected_tls_and_native_viewers_keep_the_token_and_use_rdstls() {
        tokio::time::timeout(Duration::from_secs(5), async {
            for protocol in [
                nego::SecurityProtocol::empty(),
                nego::SecurityProtocol::SSL,
                nego::SecurityProtocol::SSL | nego::SecurityProtocol::HYBRID,
            ] {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let target = listener.local_addr().unwrap().to_string();
                let store = Handovers::default();
                let (_, cert) = identity();
                rewrite_redirection(&redirection(cert.as_ref(), "ticket"), &target, &store)
                    .unwrap();
                let request = ironrdp_core::encode_vec(&X224(nego::ConnectionRequest {
                    nego_data: Some(nego::NegoRequestData::routing_token("ticket".into())),
                    flags: nego::RequestFlags::empty(),
                    protocol,
                }))
                .unwrap();
                let (mut viewer, gateway) = tokio::io::duplex(8192);
                viewer.write_all(&request).await.unwrap();
                let proxy = super::super::serve_one(
                    gateway,
                    BackendSecurity::Nla,
                    &target,
                    "unused",
                    "unused",
                    "test",
                    &store,
                );
                let backend = async {
                    let (mut socket, _) = listener.accept().await.unwrap();
                    let frame = read_tpkt(&mut socket, "test redirect").await.unwrap();
                    let X224(request) =
                        ironrdp_core::decode::<X224<nego::ConnectionRequest>>(&frame).unwrap();
                    assert_eq!(request.protocol, nego::SecurityProtocol::RDSTLS);
                    assert_eq!(
                        request.nego_data,
                        Some(nego::NegoRequestData::routing_token("ticket".into()))
                    );
                    // Terminate after verifying routing; the separate real TLS
                    // tests cover pinned certificate and RDSTLS auth framing.
                };
                let (result, ()) = tokio::join!(proxy, backend);
                assert!(result.is_err());
            }
        })
        .await
        .unwrap();
    }

    #[test]
    fn malformed_redirections_and_certificate_fields_fail_without_panicking() {
        let (_, cert) = identity();
        let bytes = redirection(cert.as_ref(), "token");
        for end in 0..bytes.len() {
            assert!(rewrite_redirection(&bytes[..end], "target", &Handovers::default()).is_err());
        }
        for field in [vec![1], vec![0, 0], vec![b'!', 0], certificate_field(&[])] {
            assert!(rewrite_certificate(&field).is_err());
        }
    }

    #[test]
    fn pins_are_bounded_expire_and_are_scoped_to_the_configured_target() {
        let store = Handovers::default();
        store.remember("a", "token", vec![1]).unwrap();
        assert!(store.certificate("b", "token").is_err());
        assert!(store.certificate("a", "unknown").is_err());
        store
            .0
            .lock()
            .unwrap()
            .get_mut(&Handovers::key("a", "token"))
            .unwrap()
            .expires = Instant::now();
        assert!(store.certificate("a", "token").is_err());
        for i in 0..MAX_HANDOVERS {
            store.remember("a", &i.to_string(), vec![1]).unwrap();
        }
        assert!(store.remember("a", "overflow", vec![1]).is_err());
        assert!(store.remember("a", "0", vec![2]).is_ok());
    }

    #[tokio::test]
    async fn rdstls_terminates_two_real_tls_connections_and_preserves_authentication() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (acceptor, backend_cert) = identity();
            assert_ne!(backend_cert, front_identity().unwrap().certificate);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target = listener.local_addr().unwrap().to_string();
            let store = Arc::new(Handovers::default());
            let observed = Arc::clone(&store);
            let observed_target = target.clone();
            let (_, next_cert) = identity();
            let later_redirection =
                redirection_frame(&redirection(next_cert.as_ref(), "next-ticket"));
            rewrite_frame(
                &redirection_frame(&redirection(backend_cert.as_ref(), "ticket")),
                &target,
                &store,
            )
            .unwrap();
            let request = ironrdp_core::encode_vec(&X224(nego::ConnectionRequest {
                nego_data: Some(nego::NegoRequestData::routing_token("ticket".into())),
                flags: nego::RequestFlags::empty(),
                protocol: nego::SecurityProtocol::SSL | nego::SecurityProtocol::RDSTLS,
            }))
            .unwrap();
            let confirm = ironrdp_core::encode_vec(&X224(nego::ConnectionConfirm::Response {
                flags: nego::ResponseFlags::EXTENDED_CLIENT_DATA_SUPPORTED
                    | nego::ResponseFlags::DYNVC_GFX_PROTOCOL_SUPPORTED,
                protocol: nego::SecurityProtocol::RDSTLS,
            }))
            .unwrap();
            let mut auth = vec![1, 0, 2, 0, 1, 0];
            for field in [&b"GUID"[..], b"user", b"domain", b"opaque password blob"] {
                auth.extend_from_slice(&(field.len() as u16).to_le_bytes());
                auth.extend_from_slice(field);
            }
            let expected_request = request.clone();
            let expected_auth = auth.clone();
            let backend_confirm = confirm.clone();
            let backend = tokio::spawn(async move {
                let (mut tcp, _) = listener.accept().await.unwrap();
                assert_eq!(
                    read_tpkt(&mut tcp, "backend").await.unwrap(),
                    expected_request
                );
                tcp.write_all(&backend_confirm).await.unwrap();
                let mut tls = acceptor.accept(tcp).await.unwrap();
                for byte in [1, 0, 1, 0, 1, 0, 3, 0] {
                    tls.write_u8(byte).await.unwrap();
                }
                let mut received = vec![0; expected_auth.len()];
                tls.read_exact(&mut received).await.unwrap();
                assert_eq!(received, expected_auth);
                // Authentication response and first RDP frame can coalesce.
                tls.write_all(&[1, 0, 4, 0, 1, 0, 0, 0, 0, 0, 0, 5, 11, 12, 13])
                    .await
                    .unwrap();
                let mut input = vec![0; b"viewer RDP input".len()];
                tls.read_exact(&mut input).await.unwrap();
                assert_eq!(input, b"viewer RDP input");
                tls.write_all(&later_redirection).await.unwrap();
                tls.shutdown().await.unwrap();
            });
            let (mut viewer, proxy) = tokio::io::duplex(16384);
            let gateway = tokio::spawn(async move {
                serve_one(
                    proxy,
                    super::BackendSecurity::Nla,
                    &target,
                    "unused",
                    "unused",
                    "test",
                    &store,
                )
                .await
            });
            viewer.write_all(&request).await.unwrap();
            assert_eq!(read_tpkt(&mut viewer, "front").await.unwrap(), confirm);
            let mut tls = connector(front_identity().unwrap().certificate.clone())
                .unwrap()
                .connect(ServerName::try_from("localhost").unwrap(), viewer)
                .await
                .unwrap();
            let mut caps = [0; 8];
            tls.read_exact(&mut caps).await.unwrap();
            assert_eq!(caps, [1, 0, 1, 0, 1, 0, 1, 0]);
            for byte in auth {
                tls.write_u8(byte).await.unwrap();
            }
            let mut response = [0; 10];
            tls.read_exact(&mut response).await.unwrap();
            assert_eq!(response, [1, 0, 4, 0, 1, 0, 0, 0, 0, 0]);
            assert_eq!(
                read_frame(&mut tls).await.unwrap().unwrap(),
                [0, 5, 11, 12, 13]
            );
            tls.write_all(b"viewer RDP input").await.unwrap();
            let redirected = read_frame(&mut tls).await.unwrap().unwrap();
            let decoded = mcs::decode_send_data_indication(&redirected).unwrap();
            assert_eq!(u16_at(decoded.user_data, 2).unwrap(), 0x1a);
            assert_eq!(
                observed
                    .certificate(&observed_target, "next-ticket")
                    .unwrap(),
                next_cert
            );
            let viewer_pin = Handovers::default();
            rewrite_frame(&redirected, "viewer", &viewer_pin).unwrap();
            assert_eq!(
                viewer_pin.certificate("viewer", "next-ticket").unwrap(),
                front_identity().unwrap().certificate
            );
            // A redirection must finish the old connection even while the
            // viewer's upload half remains open.
            assert!(read_frame(&mut tls).await.unwrap().is_none());
            gateway.await.unwrap().unwrap();
            backend.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn handover_tls_rejects_a_changed_backend_certificate() {
        let (acceptor, _) = identity();
        let (_, wrong_pin) = identity();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            acceptor.accept(tcp).await
        });
        let result = connector(wrong_pin)
            .unwrap()
            .connect(
                ServerName::try_from("localhost").unwrap(),
                TcpStream::connect(address).await.unwrap(),
            )
            .await;
        assert!(result.is_err());
        assert!(server.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn authentication_failure_is_forwarded_without_entering_the_rdp_session() {
        let (mut viewer, mut front) = tokio::io::duplex(4096);
        let (mut back, mut server) = tokio::io::duplex(4096);
        let task = tokio::spawn(async move { exchange(&mut front, &mut back).await });
        server.write_all(&[1, 0, 1, 0, 1, 0, 1, 0]).await.unwrap();
        let mut caps = [0; 8];
        viewer.read_exact(&mut caps).await.unwrap();
        let auth = [1, 0, 2, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        viewer.write_all(&auth).await.unwrap();
        let mut got = [0; 14];
        server.read_exact(&mut got).await.unwrap();
        assert_eq!(got, auth);
        let rejected = [1, 0, 4, 0, 1, 0, 5, 0, 0, 0];
        server.write_all(&rejected).await.unwrap();
        let mut received = [0; 10];
        viewer.read_exact(&mut received).await.unwrap();
        assert_eq!(received, rejected);
        assert!(task.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn reconnect_cookie_authentication_is_preserved() {
        let (mut viewer, mut front) = tokio::io::duplex(4096);
        let (mut back, mut server) = tokio::io::duplex(4096);
        let task = tokio::spawn(async move { exchange(&mut front, &mut back).await });
        server.write_all(&[1, 0, 1, 0, 1, 0, 1, 0]).await.unwrap();
        let mut caps = [0; 8];
        viewer.read_exact(&mut caps).await.unwrap();
        let mut auth = vec![1, 0, 2, 0, 2, 0];
        auth.extend_from_slice(&42u32.to_le_bytes());
        auth.extend_from_slice(&28u16.to_le_bytes());
        auth.extend_from_slice(&[0x5a; 28]);
        viewer.write_all(&auth).await.unwrap();
        let mut received = vec![0; auth.len()];
        server.read_exact(&mut received).await.unwrap();
        assert_eq!(received, auth);
        let success = [1, 0, 4, 0, 1, 0, 0, 0, 0, 0];
        server.write_all(&success).await.unwrap();
        let mut response = [0; 10];
        viewer.read_exact(&mut response).await.unwrap();
        assert_eq!(response, success);
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn server_frame_reader_handles_mixed_lengths_and_rejects_truncation() {
        let data = [3, 0, 0, 7, 2, 0xf0, 0x80, 0, 3, 42, 0, 0x80, 4, 43];
        let mut stream = &data[..];
        assert_eq!(read_frame(&mut stream).await.unwrap().unwrap(), &data[..7]);
        assert_eq!(
            read_frame(&mut stream).await.unwrap().unwrap(),
            &data[7..10]
        );
        assert_eq!(read_frame(&mut stream).await.unwrap().unwrap(), &data[10..]);
        assert!(read_frame(&mut stream).await.unwrap().is_none());
        for bad in [&[3, 0, 0, 3][..], &[0, 1], &[3, 0, 0, 7, 2], &[1, 2]] {
            assert!(read_frame(&mut &bad[..]).await.is_err());
        }
    }
}
