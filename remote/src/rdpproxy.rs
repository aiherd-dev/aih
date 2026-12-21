//! The herd's RDP login and the viewer front (`docs/rdp-relay.md`). The
//! `aih-rdpauth` helper beside `aih` negotiates backend TLS, with CredSSP for
//! NLA servers, and hands plaintext RDP back on its stdio. This side fronts
//! the viewer with a self-signed TLS of its own,
//! translates the security fields in both MCS connection packets, then
//! splices. Redirected RDSTLS reconnects terminate TLS on both sides while
//! retaining the routing token and opaque handover authentication. The sealed
//! envelope authenticates the viewer on either path, as for `aih vnc`.

use std::borrow::Cow;
use std::pin::Pin;
use std::process::Stdio;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use ironrdp_pdu::rdp::client_info::{ClientInfo, ClientInfoFlags};
use ironrdp_pdu::rdp::headers::BasicSecurityHeaderFlags;
use ironrdp_pdu::x224::{X224Data, X224};
use ironrdp_pdu::{mcs, nego};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tracing::info;

use crate::error::{AppError, Result};

mod handover;
pub(crate) use handover::Handovers;

pub const DEFAULT_TARGET: &str = "127.0.0.1:3389";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackendSecurity {
    Nla,
    Tls,
}

impl BackendSecurity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Nla => "nla",
            Self::Tls => "tls",
        }
    }
}

fn err(s: impl Into<String>) -> AppError {
    AppError::Client(s.into())
}

fn helper() -> Result<std::path::PathBuf> {
    let path = std::env::current_exe()?
        .with_file_name(format!("aih-rdpauth{}", std::env::consts::EXE_SUFFIX));
    if !path.is_file() {
        return Err(err("aih-rdpauth is not installed beside aih"));
    }
    Ok(path)
}

fn spawn(
    check: bool,
    security: BackendSecurity,
    target: &str,
    user: &str,
    pass: &str,
) -> Result<Child> {
    let mut command = Command::new(helper()?);
    // This is a stdio protocol helper, never an interactive console session.
    #[cfg(windows)]
    command.creation_flags(0x08000000); // CREATE_NO_WINDOW
    if check {
        command.arg("--check");
    }
    if security == BackendSecurity::Tls {
        command.arg("--tls");
    }
    command
        .arg(target)
        .arg(user)
        .env("AIH_RDPAUTH_PASSWORD", pass)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true);
    Ok(command.spawn()?)
}

/// The helper's first line: `ok <bits>` or `err <reason>`.
async fn status_line(
    out: &mut BufReader<ChildStdout>,
    target: &str,
    timeout: Duration,
) -> Result<nego::SecurityProtocol> {
    let mut line = String::new();
    tokio::time::timeout(timeout, out.read_line(&mut line))
        .await
        .map_err(|_| err(format!("{target}: login timed out")))??;
    match line.trim_end().split_once(' ') {
        Some(("ok", bits)) => bits
            .parse()
            .ok()
            .and_then(nego::SecurityProtocol::from_bits)
            .ok_or_else(|| err(format!("{target}: helper answered {line:?}"))),
        Some(("err", reason)) => Err(err(reason.to_string())),
        _ => Err(err(format!("{target}: helper answered {line:?}"))),
    }
}

/// The helper's stdio as one stream, with the child kept alive beside it.
/// Buffered bytes the status line left behind are served first.
pub struct Back {
    io: tokio::io::Join<BufReader<ChildStdout>, ChildStdin>,
    _child: Child,
}

impl AsyncRead for Back {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for Back {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// A connection to `target` logged in and standing before the Connect
/// Initial, and the security the server chose, which the viewer's Connect
/// Initial must claim too.
pub(crate) async fn login(
    security: BackendSecurity,
    target: &str,
    user: &str,
    pass: &str,
) -> Result<(Back, nego::SecurityProtocol)> {
    let mut child = spawn(false, security, target, user, pass)?;
    let stdout = child.stdout.take().ok_or_else(|| err("helper stdout"))?;
    let stdin = child.stdin.take().ok_or_else(|| err("helper stdin"))?;
    let mut out = BufReader::new(stdout);
    let selected = status_line(&mut out, target, Duration::from_secs(20)).await?;
    let expected = match security {
        BackendSecurity::Nla => nego::SecurityProtocol::HYBRID | nego::SecurityProtocol::HYBRID_EX,
        BackendSecurity::Tls => nego::SecurityProtocol::SSL,
    };
    if !selected.intersects(expected) {
        return Err(err(format!(
            "{target}: backend selected unexpected security {selected}"
        )));
    }
    Ok((
        Back {
            io: tokio::io::join(out, stdin),
            _child: child,
        },
        selected,
    ))
}

/// Probe the backend before arming. NLA verifies the password here; TLS-only
/// verifies the security handshake and defers the password check to a viewer.
async fn check_mode(security: BackendSecurity, target: &str, user: &str, pass: &str) -> Result<()> {
    let mut child = spawn(true, security, target, user, pass)?;
    let stdout = child.stdout.take().ok_or_else(|| err("helper stdout"))?;
    let mut out = BufReader::new(stdout);
    let selected = status_line(&mut out, target, Duration::from_secs(20)).await?;
    match security {
        BackendSecurity::Nla
            if selected
                .intersects(nego::SecurityProtocol::HYBRID | nego::SecurityProtocol::HYBRID_EX) =>
        {
            Ok(())
        }
        BackendSecurity::Tls if selected == nego::SecurityProtocol::SSL => Ok(()),
        _ => Err(err(format!(
            "{target}: backend selected unexpected security {selected}"
        ))),
    }
}

pub async fn check_login(
    target: &str,
    user: &str,
    pass: &str,
    forced: Option<BackendSecurity>,
) -> Result<BackendSecurity> {
    let loopback = target
        .rsplit_once(':')
        .is_some_and(|(host, _)| matches!(host, "127.0.0.1" | "localhost" | "[::1]"));
    if let Some(security) = forced {
        if security == BackendSecurity::Tls && !loopback {
            return Err(err("TLS-only RDP requires a loopback target"));
        }
        check_mode(security, target, user, pass).await?;
        return Ok(security);
    }
    match check_mode(BackendSecurity::Nla, target, user, pass).await {
        Ok(()) => Ok(BackendSecurity::Nla),
        Err(e) => {
            let text = e.to_string();
            let nla_refused = text.contains("server selected STANDARD_RDP_SECURITY")
                || text.contains("server requires Enhanced RDP Security with TLS or CredSSP");
            if !loopback || !nla_refused {
                return Err(e);
            }
            check_mode(BackendSecurity::Tls, target, user, pass).await?;
            Ok(BackendSecurity::Tls)
        }
    }
}

struct FrontIdentity {
    acceptor: tokio_rustls::TlsAcceptor,
    certificate: rustls::pki_types::CertificateDer<'static>,
}

static FRONT_TLS: OnceLock<std::result::Result<FrontIdentity, String>> = OnceLock::new();

/// One self-signed certificate per herd process. The envelope authenticates
/// ordinary viewers; redirected viewers also match this certificate against
/// the pin translated in the preceding Server Redirection PDU.
fn front_tls() -> Result<tokio_rustls::TlsAcceptor> {
    Ok(front_identity()?.acceptor.clone())
}

fn front_identity() -> Result<&'static FrontIdentity> {
    FRONT_TLS
        .get_or_init(|| {
            let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])
                .map_err(|e| e.to_string())?;
            let key = rustls::pki_types::PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into());
            let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert.der().clone()], key)
            .map_err(|e| e.to_string())?;
            Ok(FrontIdentity {
                acceptor: tokio_rustls::TlsAcceptor::from(Arc::new(cfg)),
                certificate: cert.cert.der().clone(),
            })
        })
        .as_ref()
        .map_err(|e| err(format!("front certificate: {e}")))
}

pub type Front = Pin<Box<dyn AsyncStream>>;
pub trait AsyncStream: AsyncRead + AsyncWrite + Send {}
impl<T: AsyncRead + AsyncWrite + Send> AsyncStream for T {}

async fn read_tpkt<V: AsyncRead + Unpin>(v: &mut V, peer: &str) -> Result<Vec<u8>> {
    let mut head = [0u8; 4];
    v.read_exact(&mut head)
        .await
        .map_err(|e| err(format!("{peer}: {e}")))?;
    let len = u16::from_be_bytes([head[2], head[3]]) as usize;
    if head[0] != 3 || len < 4 {
        return Err(err(format!("{peer} did not speak RDP")));
    }
    let mut frame = head.to_vec();
    frame.resize(len, 0);
    v.read_exact(&mut frame[4..])
        .await
        .map_err(|e| err(format!("{peer}: {e}")))?;
    Ok(frame)
}

/// The viewer's Connect Initial, claiming the security the server actually
/// chose. The viewer wrote what the front told it (TLS), and the server
/// compares that field against its own negotiation.
pub fn patch_connect_initial(frame: &[u8], selected: nego::SecurityProtocol) -> Result<Vec<u8>> {
    let X224(data) = ironrdp_core::decode::<X224<X224Data<'_>>>(frame)
        .map_err(|e| err(format!("viewer Connect Initial: {e}")))?;
    let ci = ironrdp_core::decode::<mcs::ConnectInitial>(&data.data)
        .map_err(|e| err(format!("viewer Connect Initial: {e}")))?;
    let mcs::ConnectInitial {
        conference_create_request,
        calling_domain_selector,
        called_domain_selector,
        upward_flag,
        target_parameters,
        min_parameters,
        max_parameters,
    } = ci;
    let mut blocks = conference_create_request.into_gcc_blocks();
    blocks.core.optional_data.server_selected_protocol = Some(selected);
    let ci = mcs::ConnectInitial {
        conference_create_request: ironrdp_pdu::gcc::ConferenceCreateRequest::new(blocks)
            .map_err(|e| err(format!("viewer Connect Initial: {e}")))?,
        calling_domain_selector,
        called_domain_selector,
        upward_flag,
        target_parameters,
        min_parameters,
        max_parameters,
    };
    let inner = ironrdp_core::encode_vec(&ci).map_err(|e| err(e.to_string()))?;
    ironrdp_core::encode_vec(&X224(X224Data { data: inner.into() })).map_err(|e| err(e.to_string()))
}

/// Restore the viewer's original requested protocols in the server's echo.
/// The helper offered its own protocols on the back connection; Windows App
/// checks that this echo matches the request it sent to the front.
pub fn patch_connect_response(frame: &[u8], requested: nego::SecurityProtocol) -> Result<Vec<u8>> {
    let invalid = || err("invalid server Connect Response");
    let X224(data) = ironrdp_core::decode::<X224<X224Data<'_>>>(frame)
        .map_err(|e| err(format!("server Connect Response: {e}")))?;
    ironrdp_core::decode::<mcs::ConnectResponse>(&data.data)
        .map_err(|e| err(format!("server Connect Response: {e}")))?;

    // Walk the original BER/PER framing rather than re-encoding it: retain
    // the conference node ID, block order and all unrelated server data.
    fn ber<'a>(input: &mut &'a [u8], tag: &[u8]) -> Option<&'a [u8]> {
        *input = input.strip_prefix(tag)?;
        let (&first, rest) = input.split_first()?;
        *input = rest;
        let len = match first {
            0..=0x7f => usize::from(first),
            0x81 => {
                let (&len, rest) = input.split_first()?;
                *input = rest;
                usize::from(len)
            }
            0x82 => {
                let bytes = input.get(..2)?;
                let len = usize::from(u16::from_be_bytes([bytes[0], bytes[1]]));
                *input = &input[2..];
                len
            }
            _ => return None,
        };
        let value = input.get(..len)?;
        *input = &input[len..];
        Some(value)
    }
    fn per_length(input: &mut &[u8]) -> Option<usize> {
        let (&first, rest) = input.split_first()?;
        *input = rest;
        if first & 0x80 == 0 {
            Some(usize::from(first))
        } else {
            let (&second, rest) = input.split_first()?;
            *input = rest;
            Some((usize::from(first & 0x7f) << 8) | usize::from(second))
        }
    }

    let mut payload = data.data.as_ref();
    let mut response = ber(&mut payload, &[0x7f, 0x66]).ok_or_else(invalid)?;
    ber(&mut response, &[0x0a]).ok_or_else(invalid)?; // result
    ber(&mut response, &[0x02]).ok_or_else(invalid)?; // calledConnectId
    ber(&mut response, &[0x30]).ok_or_else(invalid)?; // domainParameters
    let mut conference = ber(&mut response, &[0x04]).ok_or_else(invalid)?;
    // The validated GCC response begins with the object identifier, a PER
    // length, then the 13-byte ConferenceCreateResponse header (through McDn).
    conference = conference.get(7..).ok_or_else(invalid)?;
    per_length(&mut conference).ok_or_else(invalid)?;
    conference = conference.get(13..).ok_or_else(invalid)?;
    let len = per_length(&mut conference).ok_or_else(invalid)?;
    let mut blocks = conference.get(..len).ok_or_else(invalid)?;
    let mut patched = frame.to_vec();
    while !blocks.is_empty() {
        let header = blocks.get(..4).ok_or_else(invalid)?;
        let kind = u16::from_le_bytes([header[0], header[1]]);
        let len = usize::from(u16::from_le_bytes([header[2], header[3]]));
        if len < 4 || len > blocks.len() {
            return Err(invalid());
        }
        if kind == 0x0c01 {
            // SC_CORE: header, version, clientRequestedProtocols
            if len >= 12 {
                let offset = blocks.as_ptr() as usize - frame.as_ptr() as usize + 8;
                patched[offset..offset + 4].copy_from_slice(&requested.bits().to_le_bytes());
            }
            return Ok(patched);
        }
        blocks = &blocks[len..];
    }
    Err(invalid())
}

/// Replace the only credentials that a TLS-only server will see. The security
/// header is visible here because the helper already terminated backend TLS.
fn patch_client_info(frame: &[u8], user: &str, pass: &str) -> Result<Option<Vec<u8>>> {
    let X224(message) = ironrdp_core::decode::<X224<mcs::McsMessage<'_>>>(frame)
        .map_err(|e| err(format!("viewer MCS packet: {e}")))?;
    let mcs::McsMessage::SendDataRequest(mut data) = message else {
        return Ok(None);
    };
    let bytes = data.user_data.as_ref();
    if bytes.len() < 4 {
        return Err(err("viewer MCS data has no security header"));
    }
    let flags = BasicSecurityHeaderFlags::from_bits(u16::from_le_bytes([bytes[0], bytes[1]]))
        .ok_or_else(|| err("viewer security header is invalid"))?;
    if !flags.contains(BasicSecurityHeaderFlags::INFO_PKT) {
        return Ok(None);
    }
    if flags.contains(BasicSecurityHeaderFlags::ENCRYPT) {
        return Err(err("encrypted classic RDP Client Info is unsupported"));
    }
    let mut info = ironrdp_core::decode::<ClientInfo>(&bytes[4..])
        .map_err(|e| err(format!("viewer Client Info: {e}")))?;
    if info.extra_info.optional_data.reconnect_cookie().is_some() {
        return Err(err("viewer Client Info reconnect cookie is unsupported"));
    }
    info.credentials.username = user.to_string();
    info.credentials.password = pass.to_string();
    info.credentials.domain = None;
    info.flags.insert(ClientInfoFlags::AUTOLOGON);
    info.flags
        .remove(ClientInfoFlags::USING_SAVED_CREDS | ClientInfoFlags::PASSWORD_IS_SC_PIN);
    let encoded =
        ironrdp_core::encode_vec(&info).map_err(|e| err(format!("backend Client Info: {e}")))?;
    let mut payload = bytes[..4].to_vec();
    payload.extend_from_slice(&encoded);
    data.user_data = Cow::Owned(payload);
    let frame = ironrdp_core::encode_vec(&X224(data))
        .map_err(|e| err(format!("backend Client Info frame: {e}")))?;
    Ok(Some(frame))
}

async fn splice_tls_after_connect(
    front: Front,
    back: Back,
    user: &str,
    pass: &str,
) -> Result<(u64, u64)> {
    let (mut front_read, mut front_write) = tokio::io::split(front);
    let (mut back_read, mut back_write) = tokio::io::split(back);
    let reverse =
        tokio::spawn(async move { tokio::io::copy(&mut back_read, &mut front_write).await });
    let forward = async {
        let mut sent = 0u64;
        for _ in 0..64 {
            let frame = read_tpkt(&mut front_read, "viewer").await?;
            let patched = patch_client_info(&frame, user, pass)?;
            let to_send = patched.as_deref().unwrap_or(&frame);
            back_write.write_all(to_send).await?;
            sent += to_send.len() as u64;
            if patched.is_some() {
                sent += tokio::io::copy(&mut front_read, &mut back_write).await?;
                return Ok(sent);
            }
        }
        Err(err("viewer did not send Client Info"))
    }
    .await;
    match forward {
        Ok(sent) => {
            let received = reverse.await.map_err(|e| err(e.to_string()))??;
            Ok((sent, received))
        }
        Err(e) => {
            reverse.abort();
            Err(e)
        }
    }
}

/// Answer the viewer's X.224 request with TLS (or, for a viewer that asked for
/// nothing, with nothing), take its Connect Initial, and return the front
/// stream with the bytes that must now go to the server.
pub(crate) async fn front_handshake<V>(
    mut viewer: V,
    selected: nego::SecurityProtocol,
    request: nego::ConnectionRequest,
) -> Result<(Front, Vec<u8>, nego::SecurityProtocol)>
where
    V: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let protocol = if request.protocol.is_standard_rdp_security() {
        nego::SecurityProtocol::empty()
    } else {
        nego::SecurityProtocol::SSL
    };
    let confirm = ironrdp_core::encode_vec(&X224(nego::ConnectionConfirm::Response {
        // FreeRDP sends its message-channel and monitor GCC blocks only
        // when this is advertised. GRD uses that channel for network
        // detection; omitting it fails before desktop activation.
        flags: nego::ResponseFlags::EXTENDED_CLIENT_DATA_SUPPORTED,
        protocol,
    }))
    .map_err(|e| err(e.to_string()))?;
    viewer
        .write_all(&confirm)
        .await
        .map_err(|e| err(format!("viewer: {e}")))?;
    let mut front: Front = if protocol.is_empty() {
        Box::pin(viewer)
    } else {
        Box::pin(
            front_tls()?
                .accept(viewer)
                .await
                .map_err(|e| err(format!("viewer TLS: {e}")))?,
        )
    };
    let frame = read_tpkt(&mut front, "viewer").await?;
    let patched = patch_connect_initial(&frame, selected)?;
    Ok((front, patched, request.protocol))
}

fn is_rdstls_handover(request: &nego::ConnectionRequest) -> bool {
    request.protocol.contains(nego::SecurityProtocol::RDSTLS)
        && matches!(&request.nego_data,
            Some(nego::NegoRequestData::RoutingToken(token)) if !token.0.is_empty())
}

/// Handle one viewer: terminate a redirected RDSTLS handover, otherwise log
/// in to the backend and front the viewer. Returns the bytes moved each way.
pub(crate) async fn serve_one<V>(
    mut viewer: V,
    security: BackendSecurity,
    target: &str,
    user: &str,
    pass: &str,
    who: &str,
    handovers: &Handovers,
) -> Result<(u64, u64)>
where
    V: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let frame = read_tpkt(&mut viewer, "viewer").await?;
    let X224(request) = ironrdp_core::decode::<X224<nego::ConnectionRequest>>(&frame)
        .map_err(|e| err(format!("viewer X.224: {e}")))?;
    if is_rdstls_handover(&request) {
        return handover::serve(viewer, target, who, &frame, &request, handovers).await;
    }
    // Some viewers reconnect with TLS (native viewers use protocol zero),
    // rather than performing RDSTLS themselves. Preserve the routing token:
    // the herd can authenticate the pinned RDSTLS handover on their behalf.
    if matches!(&request.nego_data, Some(nego::NegoRequestData::RoutingToken(token)) if !token.0.is_empty())
    {
        info!(%who, protocols = ?request.protocol, "rdp: bridging redirected viewer to RDSTLS");
        return handover::serve_fronted(viewer, target, request, handovers).await;
    }
    let (mut back, selected) = login(security, target, user, pass).await?;
    let (mut front, to_server, requested) = front_handshake(viewer, selected, request).await?;
    back.write_all(&to_server)
        .await
        .map_err(|e| err(format!("{target}: {e}")))?;
    back.flush().await?;
    let response = read_tpkt(&mut back, "server").await?;
    front
        .write_all(&patch_connect_response(&response, requested)?)
        .await?;
    info!(%who, %target, ?selected, "rdp: spliced");
    if security == BackendSecurity::Tls {
        return splice_tls_after_connect(front, back, user, pass).await;
    }
    // A viewer hanging up is an error here, not a clean close, so the counts
    // are only meaningful when both sides shut down in order.
    match handover::splice(&mut front, &mut back, target, handovers).await {
        Ok(moved) => Ok(moved),
        Err(e) => Err(err(format!("splice ended: {e}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ironrdp_pdu::gcc;

    #[test]
    fn tls_client_info_uses_stored_credentials() {
        use ironrdp_pdu::rdp::client_info::{
            AddressFamily, CompressionType, Credentials, ExtendedClientInfo,
            ExtendedClientOptionalInfo,
        };
        let info = ClientInfo {
            credentials: Credentials {
                username: "viewer".into(),
                password: "placeholder".into(),
                domain: None,
            },
            code_page: 0,
            flags: ClientInfoFlags::UNICODE,
            compression_type: CompressionType::K8,
            alternate_shell: String::new(),
            work_dir: String::new(),
            extra_info: ExtendedClientInfo {
                address_family: AddressFamily::INET,
                address: "127.0.0.1".into(),
                dir: String::new(),
                optional_data: ExtendedClientOptionalInfo::builder()
                    .timezone(Default::default())
                    .session_id(0)
                    .performance_flags(Default::default())
                    .build(),
            },
        };
        let mut data = vec![0x40, 0, 0, 0];
        data.extend(ironrdp_core::encode_vec(&info).unwrap());
        let frame = ironrdp_core::encode_vec(&X224(mcs::SendDataRequest {
            initiator_id: 1001,
            channel_id: 1003,
            user_data: Cow::Owned(data),
        }))
        .unwrap();
        let patched = patch_client_info(&frame, "stored-user", "stored-password")
            .unwrap()
            .unwrap();
        assert!(!patched.windows(11).any(|w| w == b"placeholder"));
        let X224(mcs::McsMessage::SendDataRequest(msg)) =
            ironrdp_core::decode::<X224<mcs::McsMessage<'_>>>(&patched).unwrap()
        else {
            panic!("not MCS data")
        };
        let out = ironrdp_core::decode::<ClientInfo>(&msg.user_data[4..]).unwrap();
        assert_eq!(out.credentials.username, "stored-user");
        assert_eq!(out.credentials.password, "stored-password");
        assert!(out.flags.contains(ClientInfoFlags::AUTOLOGON));
    }

    #[tokio::test]
    async fn front_advertises_extended_data_and_preserves_the_message_channel() {
        let (mut viewer, server) = tokio::io::duplex(8192);
        let request = nego::ConnectionRequest {
            nego_data: None,
            flags: nego::RequestFlags::empty(),
            protocol: nego::SecurityProtocol::empty(),
        };
        let front = tokio::spawn(front_handshake(
            server,
            nego::SecurityProtocol::HYBRID,
            request,
        ));
        let confirm = read_tpkt(&mut viewer, "front").await.unwrap();
        let X224(confirm) =
            ironrdp_core::decode::<X224<nego::ConnectionConfirm>>(&confirm).unwrap();
        assert!(
            matches!(confirm, nego::ConnectionConfirm::Response { flags, .. }
            if flags.contains(nego::ResponseFlags::EXTENDED_CLIENT_DATA_SUPPORTED))
        );
        viewer.write_all(&unhex(CONNECT_INITIAL_SSL)).await.unwrap();
        let (_, patched, _) = front.await.unwrap().unwrap();
        let X224(data) = ironrdp_core::decode::<X224<X224Data<'_>>>(&patched).unwrap();
        let ci = ironrdp_core::decode::<mcs::ConnectInitial>(&data.data).unwrap();
        assert!(ci
            .conference_create_request
            .gcc_blocks()
            .message_channel
            .is_some());
    }

    #[test]
    fn handover_requires_rdstls_and_a_nonempty_routing_token() {
        let rdstls = nego::SecurityProtocol::SSL | nego::SecurityProtocol::RDSTLS;
        for (protocol, data, expected) in [
            (
                rdstls,
                Some(nego::NegoRequestData::routing_token(
                    "handover-ticket".into(),
                )),
                true,
            ),
            (rdstls, None, false),
            (
                rdstls,
                Some(nego::NegoRequestData::routing_token(String::new())),
                false,
            ),
            (
                rdstls,
                Some(nego::NegoRequestData::cookie("ordinary-viewer".into())),
                false,
            ),
            (
                nego::SecurityProtocol::SSL,
                Some(nego::NegoRequestData::routing_token(
                    "handover-ticket".into(),
                )),
                false,
            ),
        ] {
            assert_eq!(
                is_rdstls_handover(&nego::ConnectionRequest {
                    nego_data: data,
                    flags: nego::RequestFlags::empty(),
                    protocol,
                }),
                expected
            );
        }
    }

    fn connect_response(echo: Option<nego::SecurityProtocol>, channels: usize) -> Vec<u8> {
        let blocks = gcc::ServerGccBlocks {
            core: gcc::ServerCoreData {
                version: gcc::RdpVersion::V10,
                optional_data: gcc::ServerCoreOptionalData {
                    client_requested_protocols: echo,
                    early_capability_flags: echo.map(|_| gcc::ServerEarlyCapabilityFlags::empty()),
                },
            },
            network: gcc::ServerNetworkData {
                io_channel: 1003,
                channel_ids: (1004..).take(channels).collect(),
            },
            security: gcc::ServerSecurityData {
                encryption_method: if channels == 0 {
                    gcc::EncryptionMethod::empty()
                } else {
                    gcc::EncryptionMethod::BIT_128
                },
                encryption_level: if channels == 0 {
                    gcc::EncryptionLevel::None
                } else {
                    gcc::EncryptionLevel::High
                },
                server_random: (channels != 0).then_some([0x37; 32]),
                server_cert: if channels == 0 {
                    Vec::new()
                } else {
                    vec![0x91; 64]
                },
            },
            message_channel: (channels != 0).then_some(gcc::ServerMessageChannelData {
                mcs_message_channel_id: 1036,
            }),
            multi_transport_channel: (channels != 0).then_some(gcc::MultiTransportChannelData {
                flags: gcc::MultiTransportFlags::TRANSPORT_TYPE_UDP_FECR,
            }),
        };
        let response = mcs::ConnectResponse {
            conference_create_response: gcc::ConferenceCreateResponse::new(1037, blocks).unwrap(),
            called_connect_id: 19,
            domain_parameters: mcs::DomainParameters::target(),
        };
        let data = ironrdp_core::encode_vec(&response).unwrap();
        ironrdp_core::encode_vec(&X224(X224Data { data: data.into() })).unwrap()
    }

    #[test]
    fn connect_response_echoes_the_viewers_protocols_and_preserves_other_bytes() {
        let back = nego::SecurityProtocol::HYBRID | nego::SecurityProtocol::HYBRID_EX;
        for channels in [0, 31] {
            // short and long PER/BER lengths
            let frame = connect_response(Some(back), channels);
            for requested in [
                back | nego::SecurityProtocol::SSL,
                nego::SecurityProtocol::SSL,
                nego::SecurityProtocol::empty(),
            ] {
                let patched = patch_connect_response(&frame, requested).unwrap();
                let X224(data) = ironrdp_core::decode::<X224<X224Data<'_>>>(&patched).unwrap();
                let response = ironrdp_core::decode::<mcs::ConnectResponse>(&data.data).unwrap();
                assert_eq!(
                    response
                        .conference_create_response
                        .gcc_blocks()
                        .core
                        .optional_data
                        .client_requested_protocols,
                    Some(requested)
                );
                // Constructing the same response with only the echo changed
                // also checks the non-default node ID and every unrelated byte.
                assert_eq!(patched, connect_response(Some(requested), channels));
            }
        }
    }

    #[test]
    fn connect_response_without_optional_echo_stays_unchanged() {
        let frame = connect_response(None, 0);
        assert_eq!(
            patch_connect_response(&frame, nego::SecurityProtocol::SSL).unwrap(),
            frame
        );
    }

    #[test]
    fn truncated_connect_responses_are_rejected() {
        let frame = connect_response(Some(nego::SecurityProtocol::HYBRID), 0);
        for len in 0..frame.len() {
            assert!(
                patch_connect_response(&frame[..len], nego::SecurityProtocol::SSL).is_err(),
                "accepted {len} bytes"
            );
        }
    }

    // A Connect Initial as ironrdp-connector 0.10 sends it after a TLS-only
    // negotiation, captured once; the helper is the only thing here that
    // links the connector now.
    const CONNECT_INITIAL_SSL: &str = "0300018702f0807f6582017b0401010401010101ff301a020122020102020100020101020100020101020300ffff0201023019020101020101020101020101020100020101020204200201023020020300ffff020300fc17020300ffff020101020100020101020300ffff02010204820115000500147c0001810a000800100001c0004475636180fe01c0ea00040008000005200301ca03aa0000000000000000610069006800000000000000000000000000000000000000000000000000000004000000000000000c0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001ca01000000000018000f00ab080000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000006000100000000000000000000000000000000000000000002c00c00000000000000000006c0080000000000";

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn connect_initial_claims_the_servers_choice() {
        let frame = unhex(CONNECT_INITIAL_SSL);
        let X224(data) = ironrdp_core::decode::<X224<X224Data<'_>>>(&frame).unwrap();
        let before = ironrdp_core::decode::<mcs::ConnectInitial>(&data.data).unwrap();
        assert_eq!(
            before
                .conference_create_request
                .gcc_blocks()
                .core
                .optional_data
                .server_selected_protocol,
            Some(nego::SecurityProtocol::SSL)
        );
        let patched = patch_connect_initial(&frame, nego::SecurityProtocol::HYBRID).unwrap();
        let X224(data) = ironrdp_core::decode::<X224<X224Data<'_>>>(&patched).unwrap();
        let ci = ironrdp_core::decode::<mcs::ConnectInitial>(&data.data).unwrap();
        assert_eq!(
            ci.conference_create_request
                .gcc_blocks()
                .core
                .optional_data
                .server_selected_protocol,
            Some(nego::SecurityProtocol::HYBRID)
        );
        assert_eq!(ci.target_parameters, before.target_parameters);
    }
}
