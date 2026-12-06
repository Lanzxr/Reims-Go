use crate::config::ProxyConfig;
use crate::proxy::{ProxyError, TargetAddr};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

const SOCKS_VERSION: u8 = 0x05;
const AUTH_NONE: u8 = 0x00;
const AUTH_USERPASS: u8 = 0x02;
const AUTH_NO_ACCEPTABLE: u8 = 0xFF;

const CMD_CONNECT: u8 = 0x01;
const CMD_UDP_ASSOCIATE: u8 = 0x03;

const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

/// Perform SOCKS5 method negotiation, optional RFC 1929 username/password auth,
/// and `CONNECT` request for `target`.
pub async fn handshake_connect(
    stream: &mut TcpStream,
    cfg: &ProxyConfig,
    target: &TargetAddr,
) -> Result<(), ProxyError> {
    negotiate_auth(stream, cfg).await?;
    send_command(stream, CMD_CONNECT, target).await?;
    let _bound = read_reply(stream).await?;
    Ok(())
}

/// Active SOCKS5 `UDP ASSOCIATE` relay holding the mandatory TCP control connection.
pub struct Socks5UdpSession {
    /// Per RFC 1928, the UDP association stays valid only while this TCP control stream remains open.
    _control: TcpStream,
    udp: UdpSocket,
}

impl Socks5UdpSession {
    pub async fn open(cfg: &ProxyConfig) -> Result<Self, ProxyError> {
        let mut control = TcpStream::connect((cfg.host.as_str(), cfg.port)).await?;
        let _ = control.set_nodelay(true);
        negotiate_auth(&mut control, cfg).await?;

        let zero_target = TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
        send_command(&mut control, CMD_UDP_ASSOCIATE, &zero_target).await?;
        let mut relay_addr = read_reply(&mut control).await?;

        if relay_addr.ip().is_unspecified() {
            let peer_ip = control.peer_addr()?.ip();
            relay_addr.set_ip(peer_ip);
        }
        if relay_addr.port() == 0 {
            return Err(ProxyError::Protocol(
                "SOCKS5 UDP ASSOCIATE returned relay port 0".to_string(),
            ));
        }

        let bind_addr = if relay_addr.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let udp = UdpSocket::bind(bind_addr).await?;
        udp.connect(relay_addr).await?;

        Ok(Self {
            _control: control,
            udp,
        })
    }

    pub async fn send_to(&self, target: &TargetAddr, payload: &[u8]) -> Result<(), ProxyError> {
        let mut packet = Vec::with_capacity(payload.len() + 32);
        encode_udp_datagram(target, payload, &mut packet)?;
        self.udp.send(&packet).await?;
        Ok(())
    }

    pub async fn recv_from(&self, scratch: &mut [u8]) -> Result<(TargetAddr, usize), ProxyError> {
        let n = self.udp.recv(scratch).await?;
        let (src, body) = decode_udp_datagram(&scratch[..n])?;
        let body_len = body.len();
        let body_start = n - body_len;
        scratch.copy_within(body_start..n, 0);
        Ok((src, body_len))
    }
}

async fn negotiate_auth(stream: &mut TcpStream, cfg: &ProxyConfig) -> Result<(), ProxyError> {
    let has_creds = cfg.username.is_some() || cfg.password.is_some();
    if has_creds {
        stream
            .write_all(&[SOCKS_VERSION, 2, AUTH_NONE, AUTH_USERPASS])
            .await?;
    } else {
        stream.write_all(&[SOCKS_VERSION, 1, AUTH_NONE]).await?;
    }

    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await?;
    if resp[0] != SOCKS_VERSION {
        return Err(ProxyError::Protocol(format!(
            "unexpected SOCKS version {} (expected 5)",
            resp[0]
        )));
    }

    match resp[1] {
        AUTH_NONE => Ok(()),
        AUTH_USERPASS => {
            if !has_creds {
                return Err(ProxyError::AuthFailed(
                    "proxy selected username/password auth but none provided".to_string(),
                ));
            }
            let user = cfg.username.as_deref().unwrap_or_default().as_bytes();
            let pass = cfg.password.as_deref().unwrap_or_default().as_bytes();
            if user.len() > 255 || pass.len() > 255 {
                return Err(ProxyError::AuthFailed(
                    "SOCKS5 username/password exceeds 255 bytes".to_string(),
                ));
            }

            let mut msg = Vec::with_capacity(3 + user.len() + pass.len());
            msg.push(0x01); // RFC 1929 auth version
            msg.push(user.len() as u8);
            msg.extend_from_slice(user);
            msg.push(pass.len() as u8);
            msg.extend_from_slice(pass);
            stream.write_all(&msg).await?;

            let mut auth_resp = [0u8; 2];
            stream.read_exact(&mut auth_resp).await?;
            if auth_resp[0] != 0x01 || auth_resp[1] != 0x00 {
                return Err(ProxyError::AuthFailed(format!(
                    "RFC 1929 auth rejected with status {}",
                    auth_resp[1]
                )));
            }
            Ok(())
        }
        AUTH_NO_ACCEPTABLE => Err(ProxyError::AuthFailed(
            "SOCKS5 server rejected all offered authentication methods".to_string(),
        )),
        other => Err(ProxyError::Protocol(format!(
            "unsupported SOCKS5 authentication method {other:#x}"
        ))),
    }
}

async fn send_command(
    stream: &mut TcpStream,
    cmd: u8,
    target: &TargetAddr,
) -> Result<(), ProxyError> {
    let mut req = Vec::with_capacity(64);
    req.push(SOCKS_VERSION);
    req.push(cmd);
    req.push(0x00); // RSV
    encode_addr_port(target, &mut req)?;
    stream.write_all(&req).await?;
    Ok(())
}

async fn read_reply(stream: &mut TcpStream) -> Result<SocketAddr, ProxyError> {
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != SOCKS_VERSION {
        return Err(ProxyError::Protocol(format!(
            "unexpected SOCKS5 reply version {}",
            hdr[0]
        )));
    }
    if hdr[1] != 0x00 {
        return Err(ProxyError::Rejected(format!(
            "SOCKS5 reply code {} ({})",
            hdr[1],
            reply_code_desc(hdr[1])
        )));
    }

    read_atyp_addr_port(stream, hdr[3]).await
}

async fn read_atyp_addr_port(stream: &mut TcpStream, atyp: u8) -> Result<SocketAddr, ProxyError> {
    let ip = match atyp {
        ATYP_IPV4 => {
            let mut octets = [0u8; 4];
            stream.read_exact(&mut octets).await?;
            IpAddr::V4(Ipv4Addr::from(octets))
        }
        ATYP_IPV6 => {
            let mut octets = [0u8; 16];
            stream.read_exact(&mut octets).await?;
            IpAddr::V6(Ipv6Addr::from(octets))
        }
        ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut domain = vec![0u8; len[0] as usize];
            stream.read_exact(&mut domain).await?;
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        }
        other => {
            return Err(ProxyError::Protocol(format!(
                "unsupported SOCKS5 ATYP {other:#x}"
            )));
        }
    };

    let mut port_buf = [0u8; 2];
    stream.read_exact(&mut port_buf).await?;
    let port = u16::from_be_bytes(port_buf);
    Ok(SocketAddr::new(ip, port))
}

fn encode_addr_port(target: &TargetAddr, out: &mut Vec<u8>) -> Result<(), ProxyError> {
    match target {
        TargetAddr::Ip(SocketAddr::V4(v4)) => {
            out.push(ATYP_IPV4);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        TargetAddr::Ip(SocketAddr::V6(v6)) => {
            out.push(ATYP_IPV6);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
        TargetAddr::Domain(host, port) => {
            let trimmed = host.trim_end_matches('.');
            let bytes = trimmed.as_bytes();
            if bytes.is_empty() || bytes.len() > 255 {
                return Err(ProxyError::InvalidTarget(format!(
                    "domain length {} out of range 1..=255",
                    bytes.len()
                )));
            }
            out.push(ATYP_DOMAIN);
            out.push(bytes.len() as u8);
            out.extend_from_slice(bytes);
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
    Ok(())
}

/// Encode a SOCKS5 UDP relay packet: `[RSV=0x00,0x00][FRAG=0x00][ATYP][DST.ADDR][DST.PORT][DATA]`.
pub fn encode_udp_datagram(
    target: &TargetAddr,
    payload: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), ProxyError> {
    out.clear();
    out.extend_from_slice(&[0x00, 0x00, 0x00]);
    encode_addr_port(target, out)?;
    out.extend_from_slice(payload);
    Ok(())
}

/// Decode a SOCKS5 UDP relay packet into `(source_addr, payload_slice)`.
pub fn decode_udp_datagram(packet: &[u8]) -> Result<(TargetAddr, &[u8]), ProxyError> {
    if packet.len() < 4 {
        return Err(ProxyError::Protocol("SOCKS5 UDP packet shorter than 4 bytes".into()));
    }
    if packet[2] != 0x00 {
        return Err(ProxyError::Protocol(
            "fragmented SOCKS5 UDP datagrams are not supported".into(),
        ));
    }

    let (addr, header_end) = match packet[3] {
        ATYP_IPV4 => {
            if packet.len() < 10 {
                return Err(ProxyError::Protocol("truncated SOCKS5 IPv4 UDP packet".into()));
            }
            let ip = Ipv4Addr::new(packet[4], packet[5], packet[6], packet[7]);
            let port = u16::from_be_bytes([packet[8], packet[9]]);
            (TargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port)), 10)
        }
        ATYP_IPV6 => {
            if packet.len() < 22 {
                return Err(ProxyError::Protocol("truncated SOCKS5 IPv6 UDP packet".into()));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&packet[4..20]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([packet[20], packet[21]]);
            (TargetAddr::Ip(SocketAddr::new(IpAddr::V6(ip), port)), 22)
        }
        ATYP_DOMAIN => {
            if packet.len() < 5 {
                return Err(ProxyError::Protocol("truncated SOCKS5 domain UDP packet".into()));
            }
            let dlen = packet[4] as usize;
            let end = 5 + dlen + 2;
            if packet.len() < end {
                return Err(ProxyError::Protocol("truncated SOCKS5 domain UDP header".into()));
            }
            let domain = std::str::from_utf8(&packet[5..5 + dlen])
                .map_err(|_| ProxyError::Protocol("non-UTF8 SOCKS5 UDP domain".into()))?
                .to_string();
            let port = u16::from_be_bytes([packet[5 + dlen], packet[6 + dlen]]);
            (TargetAddr::Domain(domain, port), end)
        }
        other => {
            return Err(ProxyError::Protocol(format!(
                "unsupported SOCKS5 UDP ATYP {other:#x}"
            )));
        }
    };

    Ok((addr, &packet[header_end..]))
}

fn reply_code_desc(code: u8) -> &'static str {
    match code {
        0x01 => "general SOCKS server failure",
        0x02 => "connection not allowed by ruleset",
        0x03 => "network unreachable",
        0x04 => "host unreachable",
        0x05 => "connection refused",
        0x06 => "TTL expired",
        0x07 => "command not supported",
        0x08 => "address type not supported",
        _ => "unknown error",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::connect_via_proxy;
    use tokio::net::TcpListener;

    #[test]
    fn udp_datagram_roundtrip() {
        let target = TargetAddr::Domain("dns.google".to_string(), 53);
        let mut pkt = Vec::new();
        encode_udp_datagram(&target, b"hello", &mut pkt).unwrap();
        let (decoded_target, payload) = decode_udp_datagram(&pkt).unwrap();
        assert_eq!(decoded_target, target);
        assert_eq!(payload, b"hello");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn socks5_connect_with_user_pass_and_domain_target() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();

            let mut greet_hdr = [0u8; 2];
            sock.read_exact(&mut greet_hdr).await.unwrap();
            assert_eq!(greet_hdr[0], 0x05);
            let mut methods = vec![0u8; greet_hdr[1] as usize];
            sock.read_exact(&mut methods).await.unwrap();
            assert!(methods.contains(&AUTH_USERPASS));

            sock.write_all(&[0x05, AUTH_USERPASS]).await.unwrap();

            let mut auth_hdr = [0u8; 2];
            sock.read_exact(&mut auth_hdr).await.unwrap();
            assert_eq!(auth_hdr[0], 0x01);
            let mut user = vec![0u8; auth_hdr[1] as usize];
            sock.read_exact(&mut user).await.unwrap();
            let mut plen = [0u8; 1];
            sock.read_exact(&mut plen).await.unwrap();
            let mut pass = vec![0u8; plen[0] as usize];
            sock.read_exact(&mut pass).await.unwrap();
            assert_eq!(user, b"alice");
            assert_eq!(pass, b"secret");
            sock.write_all(&[0x01, 0x00]).await.unwrap();

            let mut req_hdr = [0u8; 4];
            sock.read_exact(&mut req_hdr).await.unwrap();
            assert_eq!(req_hdr, [0x05, CMD_CONNECT, 0x00, ATYP_DOMAIN]);
            let mut dlen = [0u8; 1];
            sock.read_exact(&mut dlen).await.unwrap();
            let mut domain = vec![0u8; dlen[0] as usize];
            sock.read_exact(&mut domain).await.unwrap();
            let mut port = [0u8; 2];
            sock.read_exact(&mut port).await.unwrap();
            assert_eq!(domain, b"api.example.com");
            assert_eq!(u16::from_be_bytes(port), 443);

            sock.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 1])
                .await
                .unwrap();

            let mut ping = [0u8; 4];
            sock.read_exact(&mut ping).await.unwrap();
            assert_eq!(&ping, b"ping");
            sock.write_all(b"pong").await.unwrap();
        });

        let cfg = ProxyConfig {
            host: proxy_addr.ip().to_string(),
            port: proxy_addr.port(),
            username: Some("alice".into()),
            password: Some("secret".into()),
            ..ProxyConfig::default()
        };
        let mut tunnel = connect_via_proxy(&cfg, &TargetAddr::Domain("api.example.com".into(), 443))
            .await
            .expect("socks5 connect");
        tunnel.write_all(b"ping").await.unwrap();
        let mut resp = [0u8; 4];
        tunnel.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"pong");

        server.await.unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn socks5_udp_associate_relays_datagram() {
        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = tcp_listener.local_addr().unwrap();
        let udp_relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_relay_addr = udp_relay.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut ctrl, _) = tcp_listener.accept().await.unwrap();
            let mut greet = [0u8; 3];
            ctrl.read_exact(&mut greet).await.unwrap();
            ctrl.write_all(&[0x05, AUTH_NONE]).await.unwrap();

            let mut req = [0u8; 10];
            ctrl.read_exact(&mut req).await.unwrap();
            assert_eq!(req[1], CMD_UDP_ASSOCIATE);

            // Return 0.0.0.0 + relay port to test unspecified-IP fallback handling.
            let p = udp_relay_addr.port().to_be_bytes();
            ctrl.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, p[0], p[1]])
                .await
                .unwrap();

            let mut buf = [0u8; 256];
            let (n, peer) = udp_relay.recv_from(&mut buf).await.unwrap();
            let (dst, payload) = decode_udp_datagram(&buf[..n]).unwrap();
            assert_eq!(dst, TargetAddr::Ip("1.1.1.1:53".parse().unwrap()));
            assert_eq!(payload, b"query");

            let mut reply = Vec::new();
            encode_udp_datagram(&dst, b"answer", &mut reply).unwrap();
            udp_relay.send_to(&reply, peer).await.unwrap();

            // Hold TCP control socket open briefly while client reads UDP reply.
            let mut tmp = [0u8; 1];
            let _ = ctrl.read(&mut tmp).await;
        });

        let cfg = ProxyConfig {
            host: proxy_addr.ip().to_string(),
            port: proxy_addr.port(),
            ..ProxyConfig::default()
        };
        let sess = crate::proxy::open_udp_via_proxy(&cfg)
            .await
            .expect("open udp session");
        let dst = TargetAddr::Ip("1.1.1.1:53".parse().unwrap());
        sess.send_to(&dst, b"query").await.unwrap();

        let mut buf = [0u8; 256];
        let (src, n) = sess.recv_from(&mut buf).await.unwrap();
        assert_eq!(src, dst);
        assert_eq!(&buf[..n], b"answer");
        drop(sess);

        server.await.unwrap();
    }
}
