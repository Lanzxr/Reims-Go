pub mod http;
pub mod socks5;

use crate::config::{ProxyConfig, ProxyProtocol};
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

/// Remote destination requested by the guest VM.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TargetAddr {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl TargetAddr {
    pub fn port(&self) -> u16 {
        match self {
            Self::Ip(addr) => addr.port(),
            Self::Domain(_, port) => *port,
        }
    }

    pub fn host_port_string(&self) -> String {
        match self {
            Self::Ip(SocketAddr::V4(v4)) => format!("{}:{}", v4.ip(), v4.port()),
            Self::Ip(SocketAddr::V6(v6)) => format!("[{}]:{}", v6.ip(), v6.port()),
            Self::Domain(host, port) => {
                if host.contains(':') && !host.starts_with('[') {
                    format!("[{host}]:{port}")
                } else {
                    format!("{host}:{port}")
                }
            }
        }
    }
}

impl fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.host_port_string())
    }
}

impl From<SocketAddr> for TargetAddr {
    fn from(value: SocketAddr) -> Self {
        Self::Ip(value)
    }
}

impl From<(IpAddr, u16)> for TargetAddr {
    fn from((ip, port): (IpAddr, u16)) -> Self {
        Self::Ip(SocketAddr::new(ip, port))
    }
}

#[derive(Debug)]
pub enum ProxyError {
    Timeout,
    Io(io::Error),
    Protocol(String),
    AuthFailed(String),
    Rejected(String),
    InvalidTarget(String),
    UdpUnsupported,
}

impl fmt::Display for ProxyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Timeout => f.write_str("upstream proxy connection/handshake timed out"),
            Self::Io(err) => write!(f, "proxy I/O error: {err}"),
            Self::Protocol(msg) => write!(f, "proxy protocol error: {msg}"),
            Self::AuthFailed(msg) => write!(f, "proxy authentication failed: {msg}"),
            Self::Rejected(msg) => write!(f, "proxy rejected target: {msg}"),
            Self::InvalidTarget(msg) => write!(f, "invalid target address: {msg}"),
            Self::UdpUnsupported => f.write_str("UDP forwarding is only supported with SOCKS5"),
        }
    }
}

impl std::error::Error for ProxyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for ProxyError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Connected stream through an upstream SOCKS5 or HTTP CONNECT proxy.
///
/// Any payload bytes coalesced behind the HTTP CONNECT `\r\n\r\n` header are served
/// from `preread` before polling the underlying `TcpStream`.
pub struct ProxyStream {
    inner: TcpStream,
    preread: Vec<u8>,
    preread_pos: usize,
}

impl ProxyStream {
    pub fn from_tcp(inner: TcpStream) -> Self {
        Self {
            inner,
            preread: Vec::new(),
            preread_pos: 0,
        }
    }

    pub fn with_preread(inner: TcpStream, preread: Vec<u8>) -> Self {
        Self {
            inner,
            preread,
            preread_pos: 0,
        }
    }

    pub fn into_inner(self) -> (TcpStream, Vec<u8>) {
        let rest = if self.preread_pos < self.preread.len() {
            self.preread[self.preread_pos..].to_vec()
        } else {
            Vec::new()
        };
        (self.inner, rest)
    }
}

impl AsyncRead for ProxyStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.preread_pos < self.preread.len() {
            let remaining = &self.preread[self.preread_pos..];
            let to_copy = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..to_copy]);
            self.preread_pos += to_copy;
            if self.preread_pos == self.preread.len() {
                self.preread = Vec::new();
                self.preread_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for ProxyStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Open a TCP stream to `target` through the active proxy (`socks5` by default, or `http`).
pub async fn connect_via_proxy(
    cfg: &ProxyConfig,
    target: &TargetAddr,
) -> Result<ProxyStream, ProxyError> {
    let timeout = Duration::from_millis(cfg.connect_timeout_ms.max(100));
    tokio::time::timeout(timeout, async {
        let mut stream = TcpStream::connect((cfg.host.as_str(), cfg.port)).await?;
        let _ = stream.set_nodelay(true);
        match cfg.protocol {
            ProxyProtocol::Socks5 => {
                socks5::handshake_connect(&mut stream, cfg, target).await?;
                Ok(ProxyStream::from_tcp(stream))
            }
            ProxyProtocol::Http => {
                let preread = http::handshake_connect(&mut stream, cfg, target).await?;
                Ok(ProxyStream::with_preread(stream, preread))
            }
        }
    })
    .await
    .map_err(|_| ProxyError::Timeout)?
}

/// Open a SOCKS5 `UDP ASSOCIATE` relay session (fails with `UdpUnsupported` in HTTP mode).
pub async fn open_udp_via_proxy(cfg: &ProxyConfig) -> Result<socks5::Socks5UdpSession, ProxyError> {
    if !cfg.udp_forwarding_enabled() {
        return Err(ProxyError::UdpUnsupported);
    }
    let timeout = Duration::from_millis(cfg.connect_timeout_ms.max(100));
    tokio::time::timeout(timeout, socks5::Socks5UdpSession::open(cfg))
        .await
        .map_err(|_| ProxyError::Timeout)?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddrV4};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test(flavor = "current_thread")]
    async fn proxy_stream_drains_preread_before_socket() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            sock.write_all(b"world").await.unwrap();
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut ps = ProxyStream::with_preread(tcp, b"hello ".to_vec());
        let mut out = String::new();
        ps.read_to_string(&mut out).await.unwrap();
        assert_eq!(out, "hello world");
        server.await.unwrap();
    }

    #[test]
    fn formats_target_addr_cleanly() {
        let ip = TargetAddr::Ip(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(1, 2, 3, 4), 443)));
        assert_eq!(ip.host_port_string(), "1.2.3.4:443");
        let dom = TargetAddr::Domain("example.com".to_string(), 80);
        assert_eq!(dom.host_port_string(), "example.com:80");
    }
}
