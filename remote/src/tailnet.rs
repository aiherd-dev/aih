use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::Arc;
use tokio::net::TcpStream;

fn in_tailnet(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.octets()[0] == 100 && v4.octets()[1] & 0xc0 == 64,
        IpAddr::V6(v6) => v6.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0],
    }
}

fn check_addrs(host: &str, addrs: &[SocketAddr]) -> io::Result<()> {
    if addrs.is_empty() {
        return Err(io::Error::other(format!("{host} does not resolve")));
    }
    if let Some(addr) = addrs.iter().find(|a| !in_tailnet(a.ip())) {
        return Err(io::Error::other(format!(
            "{host}: {addr} is outside the tailnet"
        )));
    }
    Ok(())
}

pub(crate) async fn connect(host: &str, port: u16) -> io::Result<TcpStream> {
    let swarm = aih_swarm::selected().map_err(io::Error::other)?;
    connect_for(swarm, host, port).await
}

pub(crate) async fn connect_for(
    swarm: Option<&aih_swarm::bootstrap::Swarm>,
    host: &str,
    port: u16,
) -> io::Result<TcpStream> {
    let Some((swarm, suffix)) = swarm.and_then(|s| s.tailnet().map(|suffix| (s, suffix))) else {
        return TcpStream::connect((host, port)).await;
    };
    swarm
        .endpoint(&format!("https://{host}:{port}"))
        .map_err(io::Error::other)?;
    crate::tailscale::require_suffix(suffix)
        .await
        .map_err(io::Error::other)?;
    let addresses: Vec<_> = tokio::net::lookup_host((host, port)).await?.collect();
    check_addrs(host, &addresses)?;
    let tcp = TcpStream::connect(addresses.as_slice()).await?;
    check_addrs(host, &[tcp.peer_addr()?])?;
    Ok(tcp)
}

struct PeerCheckedTls;

impl ureq::TlsConnector for PeerCheckedTls {
    fn connect(
        &self,
        name: &str,
        io: Box<dyn ureq::ReadWrite>,
    ) -> Result<Box<dyn ureq::ReadWrite>, ureq::Error> {
        let peer = io
            .socket()
            .ok_or_else(|| io::Error::other("missing relay socket"))?
            .peer_addr()?;
        check_addrs(name, &[peer])?;
        crate::client::tls_config().connect(name, io)
    }
}

pub(crate) fn relay_agent() -> ureq::AgentBuilder {
    let builder = ureq::AgentBuilder::new().tls_config(crate::client::tls_config());
    match aih_swarm::selected() {
        Ok(s) if s.and_then(|s| s.tailnet()).is_none() => builder,
        _ => builder
            .try_proxy_from_env(false)
            .resolver(|authority: &str| {
                let swarm = aih_swarm::selected()
                    .map_err(io::Error::other)?
                    .ok_or_else(|| io::Error::other("missing relay profile"))?;
                swarm
                    .endpoint(&format!("https://{authority}"))
                    .map_err(io::Error::other)?;
                let suffix = swarm
                    .tailnet()
                    .ok_or_else(|| io::Error::other("missing tailnet"))?;
                crate::relay_recovery::run(crate::tailscale::require_suffix(suffix))
                    .ok_or_else(|| io::Error::other("tailnet check unavailable"))?
                    .map_err(io::Error::other)?;
                let addresses: Vec<_> = authority.to_socket_addrs()?.collect();
                check_addrs(authority, &addresses)?;
                Ok(addresses)
            })
            .tls_connector(Arc::new(PeerCheckedTls)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocking_tls_refuses_a_connected_loopback_socket_before_the_handshake() {
        use ureq::TlsConnector;
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        let err = PeerCheckedTls
            .connect("relay.example", Box::new(client))
            .unwrap_err();
        assert!(err.to_string().contains("outside the tailnet"));
        assert_eq!(std::io::Read::read(&mut server, &mut [0; 1]).unwrap(), 0);
    }

    #[test]
    fn only_tailscale_ranges_count() {
        for ok in [
            "100.64.0.1",
            "100.127.255.254",
            "fd7a:115c:a1e0::1",
            "fd7a:115c:a1e0:ab12::7",
        ] {
            assert!(in_tailnet(ok.parse().unwrap()), "{ok}");
        }
        for bad in [
            "100.63.255.255",
            "100.128.0.1",
            "127.0.0.1",
            "10.0.0.1",
            "8.8.8.8",
            "fd7a:115c:a1e1::1",
            "::1",
        ] {
            assert!(!in_tailnet(bad.parse().unwrap()), "{bad}");
        }
    }

    #[test]
    fn one_outside_address_refuses_the_host() {
        let a = |s: &str| SocketAddr::new(s.parse().unwrap(), 443);
        assert!(check_addrs("relay", &[a("100.64.0.1"), a("fd7a:115c:a1e0::1")]).is_ok());
        assert!(check_addrs("relay", &[a("100.64.0.1"), a("203.0.113.9")]).is_err());
        assert!(check_addrs("relay", &[]).is_err());
    }
}
