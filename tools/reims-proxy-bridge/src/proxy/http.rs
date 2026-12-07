use crate::config::ProxyConfig;
use crate::proxy::{ProxyError, TargetAddr};
use std::fmt::Write as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const MAX_HTTP_HEADER_BYTES: usize = 8192;

/// Perform an HTTP `CONNECT` handshake over `stream` and return any leftover
/// tunnel bytes read alongside the `\r\n\r\n` response header terminator.
pub async fn handshake_connect(
    stream: &mut TcpStream,
    cfg: &ProxyConfig,
    target: &TargetAddr,
) -> Result<Vec<u8>, ProxyError> {
    let target_str = target.host_port_string();
    if target_str.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(ProxyError::InvalidTarget(
            "target host contains illegal whitespace or control characters".to_string(),
        ));
    }

    let mut req = String::with_capacity(128 + target_str.len());
    let _ = write!(
        req,
        "CONNECT {target_str} HTTP/1.1\r\nHost: {target_str}\r\nProxy-Connection: keep-alive\r\n"
    );

    if cfg.username.is_some() || cfg.password.is_some() {
        let user = cfg.username.as_deref().unwrap_or_default();
        let pass = cfg.password.as_deref().unwrap_or_default();
        if user.chars().any(char::is_control) || pass.chars().any(char::is_control) {
            return Err(ProxyError::AuthFailed(
                "HTTP proxy credentials contain illegal control characters".to_string(),
            ));
        }
        let encoded = encode_base64(&format!("{user}:{pass}").into_bytes());
        let _ = write!(req, "Proxy-Authorization: Basic {encoded}\r\n");
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes()).await?;

    let mut buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 512];
    let header_end = loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(ProxyError::Protocol(
                "HTTP proxy closed connection before CONNECT response completed".to_string(),
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            return Err(ProxyError::Protocol(
                "HTTP CONNECT response header exceeded 8192 bytes".to_string(),
            ));
        }
    };

    let header_bytes = &buf[..header_end];
    let header_text = std::str::from_utf8(header_bytes)
        .map_err(|_| ProxyError::Protocol("HTTP CONNECT response is not valid UTF-8".into()))?;
    let status_line = header_text
        .lines()
        .next()
        .ok_or_else(|| ProxyError::Protocol("empty HTTP CONNECT response".into()))?;

    let status_code = parse_http_status_code(status_line)?;
    if (200..300).contains(&status_code) {
        if header_end < buf.len() {
            return Ok(buf[header_end..].to_vec());
        }
        return Ok(Vec::new());
    }
    if status_code == 407 {
        return Err(ProxyError::AuthFailed(format!(
            "HTTP proxy authentication required ({status_line})"
        )));
    }
    Err(ProxyError::Rejected(format!(
        "HTTP CONNECT failed: {status_line}"
    )))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|idx| idx + 4)
}

fn parse_http_status_code(status_line: &str) -> Result<u16, ProxyError> {
    let mut parts = status_line.split_whitespace();
    let version = parts
        .next()
        .ok_or_else(|| ProxyError::Protocol("missing HTTP version".into()))?;
    if !version.starts_with("HTTP/1.") && version != "HTTP/2" {
        return Err(ProxyError::Protocol(format!(
            "unexpected HTTP response prefix '{version}'"
        )));
    }
    let code_str = parts
        .next()
        .ok_or_else(|| ProxyError::Protocol(format!("missing HTTP status code in '{status_line}'")))?;
    code_str.parse::<u16>().map_err(|_| {
        ProxyError::Protocol(format!("invalid HTTP status code '{code_str}'"))
    })
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ProxyProtocol;
    use crate::proxy::connect_via_proxy;
    use tokio::net::TcpListener;

    #[test]
    fn base64_matches_rfc4648() {
        assert_eq!(encode_base64(b""), "");
        assert_eq!(encode_base64(b"f"), "Zg==");
        assert_eq!(encode_base64(b"fo"), "Zm8=");
        assert_eq!(encode_base64(b"foo"), "Zm9v");
        assert_eq!(encode_base64(b"alice:secret"), "YWxpY2U6c2VjcmV0");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn http_connect_with_auth_and_coalesced_payload() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req_buf = Vec::new();
            let mut tmp = [0u8; 512];
            while !req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = sock.read(&mut tmp).await.unwrap();
                req_buf.extend_from_slice(&tmp[..n]);
            }
            let req_text = std::str::from_utf8(&req_buf).unwrap();
            assert!(req_text.starts_with("CONNECT example.com:443 HTTP/1.1\r\n"));
            assert!(req_text.contains("Proxy-Authorization: Basic YWxpY2U6c2VjcmV0\r\n"));

            // Intentionally coalesce tunnel payload immediately after header terminator.
            sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nearly-bytes")
                .await
                .unwrap();

            let mut echo = [0u8; 2];
            sock.read_exact(&mut echo).await.unwrap();
            assert_eq!(&echo, b"hi");
            sock.write_all(b"!").await.unwrap();
        });

        let cfg = ProxyConfig {
            protocol: ProxyProtocol::Http,
            host: addr.ip().to_string(),
            port: addr.port(),
            username: Some("alice".into()),
            password: Some("secret".into()),
            ..ProxyConfig::default()
        };
        let mut tunnel = connect_via_proxy(&cfg, &TargetAddr::Domain("example.com".into(), 443))
            .await
            .expect("HTTP CONNECT succeeds");
        tunnel.write_all(b"hi").await.unwrap();

        let mut received = String::new();
        tunnel.read_to_string(&mut received).await.unwrap();
        assert_eq!(received, "early-bytes!");
        server.await.unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn http_connect_rejects_header_and_whitespace_injection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_cfg = ProxyConfig {
            protocol: ProxyProtocol::Http,
            host: addr.ip().to_string(),
            port: addr.port(),
            ..ProxyConfig::default()
        };

        for bad_host in ["evil.com HTTP/1.1\r\n", "evil.com\tbar", "evil.com foo"] {
            let Err(err) = connect_via_proxy(&base_cfg, &TargetAddr::Domain(bad_host.into(), 443)).await else {
                panic!("expected InvalidTarget error for {bad_host:?}");
            };
            assert!(matches!(err, ProxyError::InvalidTarget(_)));
        }

        let mut bad_auth_cfg = base_cfg.clone();
        bad_auth_cfg.username = Some("alice\r\nX-Inject: 1".into());
        let Err(err) =
            connect_via_proxy(&bad_auth_cfg, &TargetAddr::Domain("example.com".into(), 443)).await
        else {
            panic!("expected AuthFailed error");
        };
        assert!(matches!(err, ProxyError::AuthFailed(_)));
    }
}
