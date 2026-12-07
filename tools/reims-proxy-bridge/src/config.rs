use std::fmt;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;

/// Outbound proxy protocol supported by the bridge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProxyProtocol {
    #[default]
    Socks5,
    Http,
}

impl ProxyProtocol {
    /// Parse a protocol string case-insensitively.
    pub fn parse(s: &str) -> Result<Self, ConfigError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "socks5" | "socks" => Ok(Self::Socks5),
            "http" | "http-connect" | "http_connect" => Ok(Self::Http),
            other => Err(ConfigError::InvalidValue(format!(
                "unsupported proxy protocol '{other}', expected 'socks5' or 'http'"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Socks5 => "socks5",
            Self::Http => "http",
        }
    }
}

impl fmt::Display for ProxyProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Strategy for handling VM DNS queries without leaking to host OS DNS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DnsMode {
    /// Forward DNS queries over TCP through the configured proxy to `dns_upstream`
    /// and record `(ip -> domain)` in a bounded reverse cache.
    #[default]
    ProxyTcp,
    /// Return synthetic IPs in `198.18.0.0/15` immediately and pass domain names
    /// directly inside SOCKS5/HTTP CONNECT requests.
    FakeIp,
}

impl DnsMode {
    pub fn parse(s: &str) -> Result<Self, ConfigError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "proxy_tcp" | "proxy-tcp" | "proxytcp" | "tcp" => Ok(Self::ProxyTcp),
            "fake_ip" | "fake-ip" | "fakeip" => Ok(Self::FakeIp),
            other => Err(ConfigError::InvalidValue(format!(
                "unsupported dns mode '{other}', expected 'proxy_tcp' or 'fake_ip'"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::ProxyTcp => "proxy_tcp",
            Self::FakeIp => "fake_ip",
        }
    }
}

impl fmt::Display for DnsMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Upstream proxy and DNS routing settings (hot-reloadable via `watch::Sender`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyConfig {
    pub protocol: ProxyProtocol,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    /// Effective only when `protocol == ProxyProtocol::Socks5`.
    pub enable_udp: bool,
    pub dns_mode: DnsMode,
    pub dns_upstream: SocketAddr,
    pub connect_timeout_ms: u64,
    /// Whether runtime proxy updates should close active proxied connections.
    pub reset_on_switch: bool,
    /// Block RFC1918 private LAN & CGNAT ranges (10/8, 172.16/12, 192.168/16, 100.64/10)
    /// at the bridge boundary so a LAN-DIRECT proxy rule cannot probe host LANs.
    pub block_lan: bool,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            protocol: ProxyProtocol::Socks5,
            host: "127.0.0.1".to_string(),
            port: 1080,
            username: None,
            password: None,
            enable_udp: true,
            dns_mode: DnsMode::ProxyTcp,
            dns_upstream: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 53)),
            connect_timeout_ms: 10_000,
            reset_on_switch: true,
            block_lan: true,
        }
    }
}

impl ProxyConfig {
    pub fn set_proxy_addr(&mut self, addr: &str) -> Result<(), ConfigError> {
        let (host, port) = parse_host_port(addr)?;
        self.host = host;
        self.port = port;
        Ok(())
    }

    pub fn udp_forwarding_enabled(&self) -> bool {
        self.protocol == ProxyProtocol::Socks5 && self.enable_udp
    }

    /// Apply a partial JSON object update from `--control-stdin`.
    ///
    /// Example:
    /// `{"protocol":"http","host":"127.0.0.1","port":7890}`
    /// `{"protocol":"socks5","proxy":"127.0.0.1:1080","enable_udp":true}`
    pub fn apply_json_line(&mut self, line: &str) -> Result<(), ConfigError> {
        let entries = parse_flat_json_object(line)?;
        if entries.is_empty() {
            return Err(ConfigError::InvalidValue(
                "control JSON line must contain at least one field".to_string(),
            ));
        }

        let mut next = self.clone();
        for (key, val) in entries {
            match key.as_str() {
                "protocol" => {
                    next.protocol = ProxyProtocol::parse(val.as_str()?)?;
                }
                "proxy" => {
                    next.set_proxy_addr(val.as_str()?)?;
                }
                "host" | "proxy_host" => {
                    let host = val.as_str()?.trim();
                    if !is_valid_proxy_host(host) {
                        return Err(ConfigError::InvalidValue("invalid proxy host".into()));
                    }
                    next.host = host.to_string();
                }
                "port" | "proxy_port" => {
                    let port = val.as_u16()?;
                    if port == 0 {
                        return Err(ConfigError::InvalidValue("proxy port cannot be 0".into()));
                    }
                    next.port = port;
                }
                "username" => {
                    next.username = val.as_opt_string()?;
                }
                "password" => {
                    next.password = val.as_opt_string()?;
                }
                "enable_udp" => {
                    next.enable_udp = val.as_bool()?;
                }
                "dns_mode" => {
                    next.dns_mode = DnsMode::parse(val.as_str()?)?;
                }
                "dns_upstream" => {
                    next.dns_upstream = parse_dns_upstream(val.as_str()?)?;
                }
                "connect_timeout_ms" => {
                    next.connect_timeout_ms = val.as_u64()?;
                }
                "reset_connections" | "reset_on_switch" => {
                    next.reset_on_switch = val.as_bool()?;
                }
                "block_lan" => {
                    next.block_lan = val.as_bool()?;
                }
                other => {
                    return Err(ConfigError::InvalidValue(format!(
                        "unknown control field '{other}'"
                    )));
                }
            }
        }

        *self = next;
        Ok(())
    }
}

/// Virtual L2/L3 network parameters presented to the QEMU guest.
///
/// Defaults intentionally use `10.77.0.0/24` to avoid conflicting with
/// Reims-Go's `reimstools-net` management network (`10.0.2.0/24`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestNetConfig {
    pub gateway_mac: [u8; 6],
    pub gateway_ip: Ipv4Addr,
    pub subnet_mask: Ipv4Addr,
    pub prefix_len: u8,
    pub guest_ip: Ipv4Addr,
    pub dns_server_ip: Ipv4Addr,
    pub lease_seconds: u32,
    pub mtu: usize,
}

impl Default for GuestNetConfig {
    fn default() -> Self {
        Self {
            gateway_mac: [0x52, 0x54, 0x00, 0x77, 0x00, 0x01],
            gateway_ip: Ipv4Addr::new(10, 77, 0, 1),
            subnet_mask: Ipv4Addr::new(255, 255, 255, 0),
            prefix_len: 24,
            guest_ip: Ipv4Addr::new(10, 77, 0, 2),
            dns_server_ip: Ipv4Addr::new(10, 77, 0, 1),
            lease_seconds: 86_400,
            mtu: 1500,
        }
    }
}

impl GuestNetConfig {
    /// Returns true if `ip` belongs to the guest virtual subnet.
    pub fn in_same_subnet(&self, ip: Ipv4Addr) -> bool {
        let mask = u32::from(self.subnet_mask);
        (u32::from(ip) & mask) == (u32::from(self.gateway_ip) & mask)
    }

    pub fn broadcast_ip(&self) -> Ipv4Addr {
        let mask = u32::from(self.subnet_mask);
        Ipv4Addr::from((u32::from(self.gateway_ip) & mask) | !mask)
    }
}

/// Windows AF_UNIX peer verification settings aligned with Reims-Go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerAuthConfig {
    pub qemu_exe: Option<PathBuf>,
    pub vm_dir: Option<PathBuf>,
    pub allow_unauthenticated: bool,
    pub pid_timeout_ms: u64,
}

impl Default for PeerAuthConfig {
    fn default() -> Self {
        Self {
            qemu_exe: None,
            vm_dir: None,
            allow_unauthenticated: false,
            pid_timeout_ms: 5_000,
        }
    }
}

impl PeerAuthConfig {
    pub fn is_enabled(&self) -> bool {
        self.qemu_exe.is_some() || self.vm_dir.is_some()
    }

    pub fn is_configured(&self) -> bool {
        self.is_enabled() || self.allow_unauthenticated
    }
}

/// Complete bridge process configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeConfig {
    pub listen_path: Option<PathBuf>,
    pub control_stdin: bool,
    pub wait_initial_control: bool,
    pub exit_on_stdin_eof: bool,
    pub keep_socket_on_exit: bool,
    pub max_tcp_connections: usize,
    pub max_udp_sessions: usize,
    pub tcp_idle_timeout_secs: u64,
    pub proxy: ProxyConfig,
    pub guest_net: GuestNetConfig,
    pub peer_auth: PeerAuthConfig,
}

impl Default for BridgeConfig {
    fn default() -> Self {
        Self {
            listen_path: None,
            control_stdin: false,
            wait_initial_control: false,
            exit_on_stdin_eof: false,
            keep_socket_on_exit: false,
            max_tcp_connections: 256,
            max_udp_sessions: 64,
            tcp_idle_timeout_secs: 0,
            proxy: ProxyConfig::default(),
            guest_net: GuestNetConfig::default(),
            peer_auth: PeerAuthConfig::default(),
        }
    }
}

/// CLI parse result separating normal run config from `--help`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliAction {
    Run(BridgeConfig),
    Help,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    InvalidFlag(String),
    MissingValue(String),
    InvalidValue(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFlag(flag) => write!(f, "unknown argument: {flag}"),
            Self::MissingValue(flag) => write!(f, "missing value for argument: {flag}"),
            Self::InvalidValue(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for ConfigError {}

pub fn help_text() -> &'static str {
    "\
reims-proxy-bridge - Low-memory smoltcp QEMU proxy bridge (SOCKS5 / HTTP CONNECT)

USAGE:
  reims-proxy-bridge --listen <unix-socket-path> [OPTIONS]

OPTIONS:
  --listen <path>             Windows AF_UNIX socket path for QEMU -netdev stream (required)
  --protocol <socks5|http>    Upstream proxy protocol (default: socks5)
  --proxy <host:port>         Upstream proxy endpoint (default: 127.0.0.1:1080)
  --proxy-host <host>         Upstream proxy hostname or IP
  --proxy-port <port>         Upstream proxy port (1-65535)
  --username <user>           Optional proxy username
  --password <pass>           Optional proxy password
  --dns-mode <proxy_tcp|fake_ip>
                              DNS strategy inside bridge (default: proxy_tcp)
  --dns-upstream <ip[:port]>  DNS server reached through proxy (default: 1.1.1.1:53)
  --enable-udp <true|false>   Allow SOCKS5 UDP Associate (default: true; ignored in http mode)
  --block-lan <true|false>    Block RFC1918 LAN & CGNAT destinations (default: true)
  --connect-timeout-ms <ms>   Upstream proxy dial timeout in ms (default: 10000)
  --max-tcp <count>           Max concurrent guest TCP sockets (default: 256)
  --max-udp <count>           Max concurrent SOCKS5 UDP sessions (default: 64)
  --tcp-idle-timeout-secs <s> Optional idle TCP socket reap timeout in seconds (default: 0 = off)
  --qemu-exe <path>           Verify connecting peer image path matches QEMU binary
  --vm-dir <path>             Verify connecting peer PID matches <vm-dir>/qemu.pid
  --allow-unauthenticated     Allow AF_UNIX connections without peer checks (isolated testing only)
  --control-stdin             Read JSON-line ProxyConfig updates from stdin for hot-switching
  --wait-initial-control      Wait for initial JSON config line on stdin before binding socket (implies --control-stdin)
  --exit-on-stdin-eof         Exit cleanly when stdin closes (prevents orphan processes)
  --keep-socket-on-exit       Do not unlink the listening socket on exit (managed by parent)
  --no-reset-on-switch        Keep existing connections open when proxy config changes
  -h, --help                  Print this help text
"
}

/// Parse CLI arguments (excluding argv[0]).
pub fn parse_args<I, S>(args: I) -> Result<CliAction, ConfigError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut cfg = BridgeConfig::default();
    let mut iter = args.into_iter().map(|s| s.as_ref().to_string());

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(CliAction::Help),
            "--control-stdin" => cfg.control_stdin = true,
            "--wait-initial-control" => {
                cfg.wait_initial_control = true;
                cfg.control_stdin = true;
            }
            "--exit-on-stdin-eof" => cfg.exit_on_stdin_eof = true,
            "--keep-socket-on-exit" => cfg.keep_socket_on_exit = true,
            "--no-reset-on-switch" => cfg.proxy.reset_on_switch = false,
            "--listen" => {
                let val = next_val(&mut iter, &arg)?;
                cfg.listen_path = Some(PathBuf::from(val));
            }
            "--protocol" => {
                let val = next_val(&mut iter, &arg)?;
                cfg.proxy.protocol = ProxyProtocol::parse(&val)?;
            }
            "--proxy" => {
                let val = next_val(&mut iter, &arg)?;
                cfg.proxy.set_proxy_addr(&val)?;
            }
            "--proxy-host" => {
                let val = next_val(&mut iter, &arg)?;
                let trimmed = val.trim();
                if !is_valid_proxy_host(trimmed) {
                    return Err(ConfigError::InvalidValue("--proxy-host is invalid".into()));
                }
                cfg.proxy.host = trimmed.to_string();
            }
            "--proxy-port" => {
                let val = next_val(&mut iter, &arg)?;
                let port: u16 = val
                    .parse()
                    .map_err(|_| ConfigError::InvalidValue(format!("invalid port: {val}")))?;
                if port == 0 {
                    return Err(ConfigError::InvalidValue("--proxy-port cannot be 0".into()));
                }
                cfg.proxy.port = port;
            }
            "--username" => {
                cfg.proxy.username = Some(next_val(&mut iter, &arg)?);
            }
            "--password" => {
                cfg.proxy.password = Some(next_val(&mut iter, &arg)?);
            }
            "--dns-mode" => {
                let val = next_val(&mut iter, &arg)?;
                cfg.proxy.dns_mode = DnsMode::parse(&val)?;
            }
            "--dns-upstream" => {
                let val = next_val(&mut iter, &arg)?;
                cfg.proxy.dns_upstream = parse_dns_upstream(&val)?;
            }
            "--enable-udp" => {
                let val = next_val(&mut iter, &arg)?;
                cfg.proxy.enable_udp = parse_bool_str(&val)?;
            }
            "--block-lan" => {
                let val = next_val(&mut iter, &arg)?;
                cfg.proxy.block_lan = parse_bool_str(&val)?;
            }
            "--connect-timeout-ms" => {
                let val = next_val(&mut iter, &arg)?;
                cfg.proxy.connect_timeout_ms = val
                    .parse()
                    .map_err(|_| ConfigError::InvalidValue(format!("invalid timeout: {val}")))?;
            }
            "--max-tcp" => {
                let val = next_val(&mut iter, &arg)?;
                let n: usize = val
                    .parse()
                    .map_err(|_| ConfigError::InvalidValue(format!("invalid max-tcp: {val}")))?;
                if n == 0 {
                    return Err(ConfigError::InvalidValue("--max-tcp must be > 0".into()));
                }
                cfg.max_tcp_connections = n;
            }
            "--max-udp" => {
                let val = next_val(&mut iter, &arg)?;
                let n: usize = val
                    .parse()
                    .map_err(|_| ConfigError::InvalidValue(format!("invalid max-udp: {val}")))?;
                cfg.max_udp_sessions = n;
            }
            "--tcp-idle-timeout-secs" => {
                let val = next_val(&mut iter, &arg)?;
                cfg.tcp_idle_timeout_secs = val
                    .parse()
                    .map_err(|_| ConfigError::InvalidValue(format!("invalid idle timeout: {val}")))?;
            }
            "--qemu-exe" => {
                cfg.peer_auth.qemu_exe = Some(PathBuf::from(next_val(&mut iter, &arg)?));
            }
            "--vm-dir" => {
                cfg.peer_auth.vm_dir = Some(PathBuf::from(next_val(&mut iter, &arg)?));
            }
            "--allow-unauthenticated" => cfg.peer_auth.allow_unauthenticated = true,
            other => return Err(ConfigError::InvalidFlag(other.to_string())),
        }
    }

    if cfg.listen_path.is_none() {
        return Err(ConfigError::MissingValue("--listen".to_string()));
    }
    if !cfg.peer_auth.is_configured() {
        return Err(ConfigError::InvalidValue(
            "peer authentication requires --qemu-exe/--vm-dir (pass --allow-unauthenticated only for testing)"
                .into(),
        ));
    }

    Ok(CliAction::Run(cfg))
}

fn is_valid_proxy_host(host: &str) -> bool {
    !host.is_empty() && !host.chars().any(|c| c.is_control() || c.is_whitespace())
}

fn next_val<I: Iterator<Item = String>>(iter: &mut I, flag: &str) -> Result<String, ConfigError> {
    iter.next()
        .ok_or_else(|| ConfigError::MissingValue(flag.to_string()))
}

fn parse_bool_str(s: &str) -> Result<bool, ConfigError> {
    match s.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        other => Err(ConfigError::InvalidValue(format!(
            "invalid boolean '{other}', expected true/false"
        ))),
    }
}

pub fn parse_host_port(addr: &str) -> Result<(String, u16), ConfigError> {
    let trimmed = addr.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| ConfigError::InvalidValue(format!("invalid bracketed address: {addr}")))?;
        let host = &rest[..end];
        let after = &rest[end + 1..];
        let port_str = after
            .strip_prefix(':')
            .ok_or_else(|| ConfigError::InvalidValue(format!("missing :port in '{addr}'")))?;
        let port = parse_nonzero_port(port_str, addr)?;
        if host.is_empty() {
            return Err(ConfigError::InvalidValue(format!("empty host in '{addr}'")));
        }
        return Ok((host.to_string(), port));
    }

    let (host, port_str) = trimmed
        .rsplit_once(':')
        .ok_or_else(|| ConfigError::InvalidValue(format!("expected host:port, got '{addr}'")))?;
    if host.is_empty() || host.contains(':') {
        return Err(ConfigError::InvalidValue(format!(
            "invalid host in '{addr}' (wrap IPv6 in brackets)"
        )));
    }
    let port = parse_nonzero_port(port_str, addr)?;
    Ok((host.to_string(), port))
}

fn parse_nonzero_port(port_str: &str, full: &str) -> Result<u16, ConfigError> {
    let port: u16 = port_str
        .parse()
        .map_err(|_| ConfigError::InvalidValue(format!("invalid port in '{full}'")))?;
    if port == 0 {
        return Err(ConfigError::InvalidValue(format!("port cannot be 0 in '{full}'")));
    }
    Ok(port)
}

fn parse_dns_upstream(s: &str) -> Result<SocketAddr, ConfigError> {
    let trimmed = s.trim();
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        if sock.port() == 0 {
            return Err(ConfigError::InvalidValue("dns_upstream port cannot be 0".into()));
        }
        return Ok(sock);
    }
    if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
        return Ok(SocketAddr::V4(SocketAddrV4::new(ip, 53)));
    }
    Err(ConfigError::InvalidValue(format!(
        "invalid dns_upstream '{s}', expected ip or ip:port"
    )))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum JsonVal {
    Str(String),
    Num(u64),
    Bool(bool),
    Null,
}

impl JsonVal {
    fn as_str(&self) -> Result<&str, ConfigError> {
        match self {
            Self::Str(s) => Ok(s.as_str()),
            _ => Err(ConfigError::InvalidValue("expected JSON string value".into())),
        }
    }

    fn as_opt_string(&self) -> Result<Option<String>, ConfigError> {
        match self {
            Self::Null => Ok(None),
            Self::Str(s) if s.is_empty() => Ok(None),
            Self::Str(s) => Ok(Some(s.clone())),
            _ => Err(ConfigError::InvalidValue("expected JSON string or null".into())),
        }
    }

    fn as_bool(&self) -> Result<bool, ConfigError> {
        match self {
            Self::Bool(b) => Ok(*b),
            _ => Err(ConfigError::InvalidValue("expected JSON boolean".into())),
        }
    }

    fn as_u16(&self) -> Result<u16, ConfigError> {
        match self {
            Self::Num(n) if *n <= u16::MAX as u64 => Ok(*n as u16),
            _ => Err(ConfigError::InvalidValue("expected valid port number".into())),
        }
    }

    fn as_u64(&self) -> Result<u64, ConfigError> {
        match self {
            Self::Num(n) => Ok(*n),
            _ => Err(ConfigError::InvalidValue("expected non-negative integer".into())),
        }
    }
}

/// Minimal, allocation-light flat JSON object parser so `--control-stdin`
/// works without adding `serde`/`serde_json` to the binary.
fn parse_flat_json_object(input: &str) -> Result<Vec<(String, JsonVal)>, ConfigError> {
    let mut chars = input.trim().char_indices().peekable();
    let Some((_, '{')) = chars.next() else {
        return Err(ConfigError::InvalidValue("expected JSON object starting with '{'".into()));
    };

    let mut out = Vec::new();
    skip_ws(&mut chars);
    if matches!(chars.peek(), Some((_, '}'))) {
        chars.next();
        skip_ws(&mut chars);
        if chars.peek().is_some() {
            return Err(ConfigError::InvalidValue("trailing characters after '}'".into()));
        }
        return Ok(out);
    }

    loop {
        skip_ws(&mut chars);
        let key = parse_json_string(&mut chars)?;
        skip_ws(&mut chars);
        match chars.next() {
            Some((_, ':')) => {}
            _ => {
                return Err(ConfigError::InvalidValue(format!(
                    "expected ':' after key '{key}'"
                )));
            }
        }
        skip_ws(&mut chars);
        let val = parse_json_value(&mut chars)?;
        out.push((key, val));
        skip_ws(&mut chars);
        match chars.next() {
            Some((_, ',')) => continue,
            Some((_, '}')) => break,
            _ => {
                return Err(ConfigError::InvalidValue(
                    "expected ',' or '}' in JSON object".into(),
                ));
            }
        }
    }

    skip_ws(&mut chars);
    if chars.peek().is_some() {
        return Err(ConfigError::InvalidValue("trailing characters after JSON object".into()));
    }
    Ok(out)
}

fn skip_ws(chars: &mut std::iter::Peekable<std::str::CharIndices<'_>>) {
    while matches!(chars.peek(), Some((_, c)) if c.is_whitespace()) {
        chars.next();
    }
}

fn parse_json_string(
    chars: &mut std::iter::Peekable<std::str::CharIndices<'_>>,
) -> Result<String, ConfigError> {
    match chars.next() {
        Some((_, '"')) => {}
        _ => return Err(ConfigError::InvalidValue("expected '\"' starting JSON string".into())),
    }

    let mut s = String::new();
    while let Some((_, ch)) = chars.next() {
        match ch {
            '"' => return Ok(s),
            '\\' => match chars.next() {
                Some((_, '"')) => s.push('"'),
                Some((_, '\\')) => s.push('\\'),
                Some((_, '/')) => s.push('/'),
                Some((_, 'b')) => s.push('\u{0008}'),
                Some((_, 'f')) => s.push('\u{000C}'),
                Some((_, 'n')) => s.push('\n'),
                Some((_, 'r')) => s.push('\r'),
                Some((_, 't')) => s.push('\t'),
                Some((_, 'u')) => {
                    let code = parse_hex4(chars)?;
                    if (0xD800..=0xDBFF).contains(&code) {
                        if !matches!(chars.next(), Some((_, '\\')))
                            || !matches!(chars.next(), Some((_, 'u')))
                        {
                            return Err(ConfigError::InvalidValue(
                                "unpaired high UTF-16 surrogate in JSON string".into(),
                            ));
                        }
                        let low = parse_hex4(chars)?;
                        if !(0xDC00..=0xDFFF).contains(&low) {
                            return Err(ConfigError::InvalidValue(
                                "invalid low UTF-16 surrogate in JSON string".into(),
                            ));
                        }
                        let cp = 0x10000 + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                        let decoded = char::from_u32(cp).ok_or_else(|| {
                            ConfigError::InvalidValue("invalid unicode codepoint".into())
                        })?;
                        s.push(decoded);
                    } else if (0xDC00..=0xDFFF).contains(&code) {
                        return Err(ConfigError::InvalidValue(
                            "unexpected low UTF-16 surrogate in JSON string".into(),
                        ));
                    } else {
                        let decoded = char::from_u32(code as u32).ok_or_else(|| {
                            ConfigError::InvalidValue("invalid unicode codepoint".into())
                        })?;
                        s.push(decoded);
                    }
                }
                Some((_, other)) => {
                    return Err(ConfigError::InvalidValue(format!(
                        "unsupported escape '\\{other}' in JSON string"
                    )));
                }
                None => return Err(ConfigError::InvalidValue("unterminated JSON escape".into())),
            },
            c if (c as u32) < 0x20 => {
                return Err(ConfigError::InvalidValue(
                    "unescaped control character in JSON string".into(),
                ));
            }
            other => s.push(other),
        }
    }
    Err(ConfigError::InvalidValue("unterminated JSON string".into()))
}

fn parse_hex4(
    chars: &mut std::iter::Peekable<std::str::CharIndices<'_>>,
) -> Result<u16, ConfigError> {
    let mut val = 0u16;
    for _ in 0..4 {
        let Some((_, ch)) = chars.next() else {
            return Err(ConfigError::InvalidValue("truncated \\uXXXX escape".into()));
        };
        let digit = ch
            .to_digit(16)
            .ok_or_else(|| ConfigError::InvalidValue(format!("invalid hex digit '{ch}' in \\uXXXX")))?;
        val = (val << 4) | (digit as u16);
    }
    Ok(val)
}

fn parse_json_value(
    chars: &mut std::iter::Peekable<std::str::CharIndices<'_>>,
) -> Result<JsonVal, ConfigError> {
    match chars.peek() {
        Some((_, '"')) => Ok(JsonVal::Str(parse_json_string(chars)?)),
        Some((_, c)) if c.is_ascii_digit() => {
            let mut buf = String::new();
            while let Some((_, d)) = chars.peek() {
                if d.is_ascii_digit() {
                    buf.push(*d);
                    chars.next();
                } else {
                    break;
                }
            }
            let num: u64 = buf
                .parse()
                .map_err(|_| ConfigError::InvalidValue(format!("invalid integer '{buf}'")))?;
            Ok(JsonVal::Num(num))
        }
        Some((_, 't')) => {
            expect_literal(chars, "true")?;
            Ok(JsonVal::Bool(true))
        }
        Some((_, 'f')) => {
            expect_literal(chars, "false")?;
            Ok(JsonVal::Bool(false))
        }
        Some((_, 'n')) => {
            expect_literal(chars, "null")?;
            Ok(JsonVal::Null)
        }
        _ => Err(ConfigError::InvalidValue("unsupported JSON value".into())),
    }
}

fn expect_literal(
    chars: &mut std::iter::Peekable<std::str::CharIndices<'_>>,
    lit: &str,
) -> Result<(), ConfigError> {
    for expected in lit.chars() {
        match chars.next() {
            Some((_, actual)) if actual == expected => {}
            _ => {
                return Err(ConfigError::InvalidValue(format!(
                    "expected literal '{lit}'"
                )));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_defaults_use_socks5_and_safe_subnet() {
        let action =
            parse_args(["--listen", "bridge.sock", "--allow-unauthenticated"]).expect("parse should succeed");
        let CliAction::Run(cfg) = action else {
            panic!("expected Run");
        };
        assert_eq!(cfg.proxy.protocol, ProxyProtocol::Socks5);
        assert_eq!(cfg.proxy.host, "127.0.0.1");
        assert_eq!(cfg.proxy.port, 1080);
        assert!(cfg.proxy.udp_forwarding_enabled());
        assert!(cfg.proxy.block_lan);
        assert!(cfg.peer_auth.allow_unauthenticated);
        assert!(!cfg.exit_on_stdin_eof);
        assert_eq!(cfg.tcp_idle_timeout_secs, 0);
        assert_eq!(cfg.guest_net.gateway_ip, Ipv4Addr::new(10, 77, 0, 1));
        assert_eq!(cfg.guest_net.guest_ip, Ipv4Addr::new(10, 77, 0, 2));
        assert!(cfg.guest_net.in_same_subnet(Ipv4Addr::new(10, 77, 0, 42)));
        assert!(!cfg.guest_net.in_same_subnet(Ipv4Addr::new(10, 0, 2, 15)));
    }

    #[test]
    fn cli_parses_hardening_flags() {
        let action = parse_args([
            "--listen",
            "bridge.sock",
            "--vm-dir",
            "vm",
            "--block-lan",
            "false",
            "--tcp-idle-timeout-secs",
            "120",
            "--control-stdin",
            "--wait-initial-control",
            "--exit-on-stdin-eof",
        ])
        .expect("parse should succeed");
        let CliAction::Run(cfg) = action else {
            panic!("expected Run");
        };
        assert!(!cfg.proxy.block_lan);
        assert_eq!(cfg.tcp_idle_timeout_secs, 120);
        assert!(cfg.control_stdin);
        assert!(cfg.wait_initial_control);
        assert!(cfg.exit_on_stdin_eof);
        assert!(!cfg.peer_auth.allow_unauthenticated);
        assert!(cfg.peer_auth.is_enabled());
    }

    #[test]
    fn cli_parses_http_mode_and_disables_udp_effectively() {
        let action = parse_args([
            "--listen",
            "bridge.sock",
            "--qemu-exe",
            "qemu-system-x86_64.exe",
            "--protocol",
            "http",
            "--proxy",
            "127.0.0.1:7890",
            "--username",
            "alice",
            "--password",
            "secret",
            "--dns-mode",
            "fake_ip",
            "--dns-upstream",
            "8.8.8.8",
        ])
        .expect("parse should succeed");

        let CliAction::Run(cfg) = action else {
            panic!("expected Run");
        };
        assert_eq!(cfg.proxy.protocol, ProxyProtocol::Http);
        assert_eq!(cfg.proxy.host, "127.0.0.1");
        assert_eq!(cfg.proxy.port, 7890);
        assert_eq!(cfg.proxy.username.as_deref(), Some("alice"));
        assert_eq!(cfg.proxy.password.as_deref(), Some("secret"));
        assert_eq!(cfg.proxy.dns_mode, DnsMode::FakeIp);
        assert_eq!(
            cfg.proxy.dns_upstream,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 53))
        );
        assert!(!cfg.proxy.udp_forwarding_enabled());
    }

    #[test]
    fn json_control_line_hot_switches_between_socks5_and_http() {
        let mut cfg = ProxyConfig::default();
        assert_eq!(cfg.protocol, ProxyProtocol::Socks5);

        cfg.apply_json_line(
            r#"{"protocol":"http","host":"127.0.0.1","port":7890,"username":"u","password":"p"}"#,
        )
        .expect("switch to http");
        assert_eq!(cfg.protocol, ProxyProtocol::Http);
        assert_eq!(cfg.port, 7890);
        assert!(!cfg.udp_forwarding_enabled());

        cfg.apply_json_line(
            r#"{"protocol":"socks5","proxy":"127.0.0.1:10808","username":null,"password":null,"enable_udp":true}"#,
        )
        .expect("switch back to socks5");
        assert_eq!(cfg.protocol, ProxyProtocol::Socks5);
        assert_eq!(cfg.port, 10808);
        assert_eq!(cfg.username, None);
        assert_eq!(cfg.password, None);
        assert!(cfg.udp_forwarding_enabled());
    }

    #[test]
    fn rejects_zero_port_and_missing_listen_or_peer_auth() {
        assert!(parse_args(["--protocol", "socks5"]).is_err());
        assert!(parse_args(["--listen", "x.sock"]).is_err());
        assert!(parse_args([
            "--listen",
            "x.sock",
            "--allow-unauthenticated",
            "--proxy",
            "127.0.0.1:0",
        ])
        .is_err());
    }

    #[test]
    fn json_control_line_decodes_unicode_escapes_and_rejects_bad_surrogates() {
        let mut cfg = ProxyConfig::default();
        cfg.apply_json_line(
            r#"{"username":"user\u003c\u003e\u0026","password":"pw\uD83D\uDE00\b\f"}"#,
        )
        .expect("unicode escapes decode cleanly");
        assert_eq!(cfg.username.as_deref(), Some("user<>&"));
        assert_eq!(cfg.password.as_deref(), Some("pw😀\u{0008}\u{000C}"));

        assert!(cfg.apply_json_line(r#"{"password":"\uD83D"}"#).is_err());
        assert!(cfg.apply_json_line(r#"{"password":"\uZZZZ"}"#).is_err());
        assert!(cfg.apply_json_line("{\"password\":\"a\x01b\"}").is_err());
    }
}
