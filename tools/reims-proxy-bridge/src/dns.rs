use crate::config::{DnsMode, GuestNetConfig, ProxyConfig};
use crate::frame::MAX_ETH_FRAME_LEN;
use crate::proxy::{connect_via_proxy, ProxyError, TargetAddr};
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{
    EthernetAddress, EthernetFrame, EthernetProtocol, EthernetRepr, IpAddress, IpProtocol,
    Ipv4Address, Ipv4Packet, Ipv4Repr, UdpPacket, UdpRepr,
};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const DNS_PORT: u16 = 53;
pub const QTYPE_A: u16 = 1;
pub const QTYPE_AAAA: u16 = 28;
pub const QCLASS_IN: u16 = 1;
pub const DNS_RESPONSE_CACHE_CAP: usize = 512;
const MAX_TCP_DNS_MSG_LEN: usize = 16_384;
const MAX_DNS_WIRE_NAME_LEN: usize = 255;
const MAX_DNS_PRESENTATION_LEN: usize = 253;
const DNS_MAX_CACHE_TTL_SECS: u32 = 120;
const DNS_NODATA_CACHE_TTL_SECS: u32 = 30;
const DNS_NXDOMAIN_CACHE_TTL_SECS: u32 = 15;
const DNS_RESOLVE_TIMEOUT_MIN_MS: u64 = 100;
const DNS_RESOLVE_TIMEOUT_MAX_MS: u64 = 5_000;
/// Max UDP payload that fits inside an Ethernet II + IPv4 + UDP frame without exceeding `MAX_ETH_FRAME_LEN`.
pub const MAX_UDP_PAYLOAD_LEN: usize = MAX_ETH_FRAME_LEN - 14 - 20 - 8;
/// Standard unfragmented 1500-MTU Ethernet+IPv4+UDP payload limit for UDP DNS replies.
pub const MAX_UDP_DNS_REPLY_LEN: usize = 1472;
const FAKE_IP_DEFAULT_TTL: u32 = 15;

pub type DnsQueryKey = (String, u16, u16);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuestion {
    pub id: u16,
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
    pub question_end: usize,
}

/// Parse the first question from a DNS wire query packet.
pub fn parse_dns_query(packet: &[u8]) -> Option<DnsQuestion> {
    if packet.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if (flags & 0x8000) != 0 {
        // Ignore responses (QR = 1).
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount == 0 {
        return None;
    }

    let (qname, offset) = read_dns_name(packet, 12)?;
    if offset + 4 > packet.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
    let qclass = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);

    Some(DnsQuestion {
        id,
        qname,
        qtype,
        qclass,
        question_end: offset + 4,
    })
}

/// Build an IPv4 `A` response for `query` copying only its header + first question.
pub fn build_ip_reply(query: &[u8], ip: Ipv4Addr, ttl: u32) -> Option<Vec<u8>> {
    let q = parse_dns_query(query)?;
    if q.question_end > MAX_UDP_DNS_REPLY_LEN.saturating_sub(16) {
        return None;
    }
    let rd = query[2] & 0x01;
    let mut out = Vec::with_capacity(q.question_end + 16);
    out.extend_from_slice(&query[..q.question_end]);

    // Header: QR=1, Opcode preserved, AA=0, TC=0, RD preserved, RA=1, RCODE=0.
    out[2] = 0x80 | (query[2] & 0x78) | rd;
    out[3] = 0x80;
    out[4..6].copy_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    out[6..8].copy_from_slice(&1u16.to_be_bytes()); // ANCOUNT = 1
    out[8..10].copy_from_slice(&0u16.to_be_bytes());
    out[10..12].copy_from_slice(&0u16.to_be_bytes());

    // Answer RR: pointer to QNAME at offset 12 (0xC00C).
    out.extend_from_slice(&[0xC0, 0x0C]);
    out.extend_from_slice(&QTYPE_A.to_be_bytes());
    out.extend_from_slice(&QCLASS_IN.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&ip.octets());
    Some(out)
}

/// Build a NODATA (`NOERROR`, `ANCOUNT = 0`) reply, used for `AAAA` in `fake_ip` mode.
pub fn build_empty_noerror(query: &[u8]) -> Option<Vec<u8>> {
    let q = parse_dns_query(query)?;
    if q.question_end > MAX_UDP_DNS_REPLY_LEN {
        return None;
    }
    let rd = query[2] & 0x01;
    let mut out = query[..q.question_end].to_vec();
    out[2] = 0x80 | (query[2] & 0x78) | rd;
    out[3] = 0x80;
    out[4..6].copy_from_slice(&1u16.to_be_bytes());
    out[6..12].fill(0);
    Some(out)
}

/// Build a `REFUSED` (`RCODE = 5`) reply for blocked domains (e.g., `localhost` or IP literals).
pub fn build_refused(query: &[u8]) -> Option<Vec<u8>> {
    let q = parse_dns_query(query)?;
    if q.question_end > MAX_UDP_DNS_REPLY_LEN {
        return None;
    }
    let rd = query[2] & 0x01;
    let mut out = query[..q.question_end].to_vec();
    out[2] = 0x80 | (query[2] & 0x78) | rd;
    out[3] = 0x85; // RA=1, RCODE=5 (REFUSED)
    out[4..6].copy_from_slice(&1u16.to_be_bytes());
    out[6..12].fill(0);
    Some(out)
}

/// Build a `SERVFAIL` (`RCODE = 2`) reply when upstream proxy DNS fails (never leak to host DNS).
pub fn build_servfail(query: &[u8]) -> Option<Vec<u8>> {
    let q = parse_dns_query(query)?;
    if q.question_end > MAX_UDP_DNS_REPLY_LEN {
        return None;
    }
    let rd = query[2] & 0x01;
    let mut out = query[..q.question_end].to_vec();
    out[2] = 0x80 | (query[2] & 0x78) | rd;
    out[3] = 0x82; // RA=1, RCODE=2 (SERVFAIL)
    out[4..6].copy_from_slice(&1u16.to_be_bytes());
    out[6..12].fill(0);
    Some(out)
}

/// Build a minimal 12-byte `FORMERR` (`RCODE = 1`) reply for unparseable DNS queries
/// (`QR=0`, length `>= 12`), returning `None` for responses (`QR=1`) or undersized packets.
pub fn build_formerr(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 12 || (query[2] & 0x80) != 0 {
        return None;
    }
    let rd = query[2] & 0x01;
    let mut out = query[..12].to_vec();
    out[2] = 0x80 | (query[2] & 0x78) | rd;
    out[3] = 0x81; // RA=1, RCODE=1 (FORMERR)
    out[4..12].fill(0);
    Some(out)
}

/// Build a minimal `TC=1` truncated reply when a proxied TCP DNS response
/// exceeds the unfragmented UDP DNS limit so the guest retries via TCP/53.
pub fn build_truncated_reply(response: &[u8]) -> Option<Vec<u8>> {
    if response.len() < 12 {
        return None;
    }
    let mut out = if let Some((_, next)) = read_dns_name(response, 12) {
        let qend = next + 4;
        if qend <= response.len() && qend <= MAX_UDP_DNS_REPLY_LEN {
            let mut v = response[..qend].to_vec();
            v[4..6].copy_from_slice(&1u16.to_be_bytes());
            v
        } else {
            let mut v = response[..12].to_vec();
            v[4..6].fill(0);
            v
        }
    } else {
        let mut v = response[..12].to_vec();
        v[4..6].fill(0);
        v
    };
    out[2] |= 0x82; // QR=1, TC=1
    out[6..12].fill(0);
    Some(out)
}

/// Extract `(domain, ipv4)` `A` records from a DNS wire response so subsequent TCP connects
/// can still pass domain names (`ATYP 0x03` / HTTP `CONNECT host:port`) through the proxy.
pub fn extract_a_records(response: &[u8]) -> Vec<(String, Ipv4Addr)> {
    let mut records = Vec::new();
    if response.len() < 12 {
        return records;
    }
    let qdcount = u16::from_be_bytes([response[4], response[5]]) as usize;
    let ancount = u16::from_be_bytes([response[6], response[7]]) as usize;

    let mut offset = 12usize;
    let mut first_qname: Option<String> = None;
    for idx in 0..qdcount {
        let Some((name, next)) = read_dns_name(response, offset) else {
            return records;
        };
        if idx == 0 && !name.is_empty() {
            first_qname = Some(name);
        }
        if next + 4 > response.len() {
            return records;
        }
        offset = next + 4;
    }

    for _ in 0..ancount {
        let Some((rr_name, next)) = read_dns_name(response, offset) else {
            break;
        };
        if next + 10 > response.len() {
            break;
        }
        let rtype = u16::from_be_bytes([response[next], response[next + 1]]);
        let rclass = u16::from_be_bytes([response[next + 2], response[next + 3]]);
        let rdlen = u16::from_be_bytes([response[next + 8], response[next + 9]]) as usize;
        let rdata_start = next + 10;
        let rdata_end = rdata_start + rdlen;
        if rdata_end > response.len() {
            break;
        }
        if rtype == QTYPE_A && rclass == QCLASS_IN && rdlen == 4 {
            let ip = Ipv4Addr::new(
                response[rdata_start],
                response[rdata_start + 1],
                response[rdata_start + 2],
                response[rdata_start + 3],
            );
            // Prefer the original queried domain (preserving CNAME origin) if non-empty.
            let domain = first_qname.clone().unwrap_or(rr_name);
            if !domain.is_empty() {
                records.push((domain, ip));
            }
        }
        offset = rdata_end;
    }

    records
}

fn read_dns_name(packet: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut pos = start;
    let mut end_pos = None;
    let mut jumps = 0u8;
    let mut wire_octets = 0usize;

    loop {
        if pos >= packet.len() {
            return None;
        }
        let len_byte = packet[pos];
        if (len_byte & 0xC0) == 0xC0 {
            if pos + 1 >= packet.len() {
                return None;
            }
            if end_pos.is_none() {
                end_pos = Some(pos + 2);
            }
            let ptr = (((len_byte & 0x3F) as usize) << 8) | (packet[pos + 1] as usize);
            pos = ptr;
            jumps = jumps.checked_add(1)?;
            if jumps > 16 {
                return None;
            }
            continue;
        }
        if (len_byte & 0xC0) != 0 {
            return None;
        }
        if len_byte == 0 {
            if wire_octets + 1 > MAX_DNS_WIRE_NAME_LEN {
                return None;
            }
            let next = end_pos.unwrap_or(pos + 1);
            let joined = labels.join(".");
            if joined.len() > MAX_DNS_PRESENTATION_LEN {
                return None;
            }
            return Some((joined, next));
        }
        let l = len_byte as usize;
        wire_octets = wire_octets.checked_add(1 + l)?;
        if wire_octets + 1 > MAX_DNS_WIRE_NAME_LEN {
            return None;
        }
        let label_start = pos + 1;
        let label_end = label_start + l;
        if label_end > packet.len() {
            return None;
        }
        let raw_label = &packet[label_start..label_end];
        if raw_label
            .iter()
            .any(|b| *b == 0 || b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return None;
        }
        let label = std::str::from_utf8(raw_label).ok()?;
        labels.push(label.to_ascii_lowercase());
        pos = label_end;
    }
}

/// Validates that `domain` is a safe RFC 1035/1123 routable hostname (not an IP
/// literal, `localhost`, `.localhost`, or control/whitespace-smuggled string).
pub fn is_safe_routable_domain(domain: &str) -> bool {
    let trimmed = domain.trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > MAX_DNS_PRESENTATION_LEN {
        return false;
    }
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if unbracketed.parse::<IpAddr>().is_ok() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "localhost" || lower.ends_with(".localhost") {
        return false;
    }
    for label in lower.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        {
            return false;
        }
    }
    true
}

#[derive(Debug, Clone)]
struct CachedDnsEntry {
    response: Vec<u8>,
    expires_at: Instant,
}

/// Bounded FIFO forward DNS response cache for `proxy_tcp` mode.
///
/// Keyed by lowercase `(qname, qtype, qclass)` and capped at [`DNS_RESPONSE_CACHE_CAP`]
/// entries (~150–300 KiB worst case) so macOS retries and repeat lookups resolve in-memory
/// without opening new upstream proxy TCP connections.
#[derive(Debug)]
pub struct DnsResponseCache {
    cap: usize,
    map: HashMap<DnsQueryKey, CachedDnsEntry>,
    order: VecDeque<DnsQueryKey>,
}

impl DnsResponseCache {
    pub fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(16),
            map: HashMap::with_capacity(cap.min(256)),
            order: VecDeque::with_capacity(cap.min(256)),
        }
    }

    pub fn lookup(&mut self, query: &[u8], now: Instant) -> Option<Vec<u8>> {
        let q = parse_dns_query(query)?;
        let key = (q.qname, q.qtype, q.qclass);
        let expired = match self.map.get(&key) {
            Some(entry) => now >= entry.expires_at,
            None => return None,
        };
        if expired {
            self.map.remove(&key);
            self.order.retain(|k| k != &key);
            return None;
        }
        let entry = self.map.get(&key)?;
        adapt_dns_reply(query, &entry.response)
    }

    pub fn insert(&mut self, response: &[u8], now: Instant) {
        if response.len() < 12 || response.len() > MAX_UDP_DNS_REPLY_LEN {
            return;
        }
        if (response[2] & 0x80) == 0 || (response[2] & 0x02) != 0 {
            return;
        }
        if u16::from_be_bytes([response[4], response[5]]) != 1 {
            return;
        }
        let Some((qname, offset)) = read_dns_name(response, 12) else {
            return;
        };
        if offset + 4 > response.len() || !is_safe_routable_domain(&qname) {
            return;
        }
        let qtype = u16::from_be_bytes([response[offset], response[offset + 1]]);
        let qclass = u16::from_be_bytes([response[offset + 2], response[offset + 3]]);
        let Some(ttl_secs) = extract_min_ttl(response) else {
            return;
        };

        let key = (qname, qtype, qclass);
        let entry = CachedDnsEntry {
            response: response.to_vec(),
            expires_at: now + Duration::from_secs(ttl_secs as u64),
        };
        if self.map.contains_key(&key) {
            self.map.insert(key, entry);
            return;
        }
        while self.order.len() >= self.cap {
            if let Some(oldest) = self.order.pop_front() {
                self.map.remove(&oldest);
            }
        }
        self.order.push_back(key.clone());
        self.map.insert(key, entry);
    }

    pub fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
    }
}

/// Extract a cache TTL in seconds from a DNS response (`NOERROR` or `NXDOMAIN`).
/// Returns `None` for non-cacheable RCODEs (`SERVFAIL`/`REFUSED`/`FORMERR`) or `TTL == 0`.
fn extract_min_ttl(response: &[u8]) -> Option<u32> {
    if response.len() < 12 || (response[2] & 0x80) == 0 || (response[2] & 0x02) != 0 {
        return None;
    }
    let rcode = response[3] & 0x0F;
    match rcode {
        0 => {}
        3 => return Some(DNS_NXDOMAIN_CACHE_TTL_SECS),
        _ => return None,
    }
    let qdcount = u16::from_be_bytes([response[4], response[5]]) as usize;
    if qdcount != 1 {
        return None;
    }
    let (_, next) = read_dns_name(response, 12)?;
    let mut offset = next + 4;
    if offset > response.len() {
        return None;
    }
    let ancount = u16::from_be_bytes([response[6], response[7]]) as usize;
    if ancount == 0 {
        return Some(DNS_NODATA_CACHE_TTL_SECS);
    }

    let mut min_ttl: Option<u32> = None;
    for _ in 0..ancount {
        let (_, rr_next) = read_dns_name(response, offset)?;
        if rr_next + 10 > response.len() {
            return None;
        }
        let ttl = u32::from_be_bytes([
            response[rr_next + 4],
            response[rr_next + 5],
            response[rr_next + 6],
            response[rr_next + 7],
        ]);
        let rdlen = u16::from_be_bytes([response[rr_next + 8], response[rr_next + 9]]) as usize;
        let rdata_end = rr_next + 10 + rdlen;
        if rdata_end > response.len() {
            return None;
        }
        min_ttl = Some(min_ttl.map_or(ttl, |cur| cur.min(ttl)));
        offset = rdata_end;
    }
    min_ttl
        .filter(|&ttl| ttl > 0)
        .map(|ttl| ttl.min(DNS_MAX_CACHE_TTL_SECS))
}

/// Adapt an upstream or cached DNS response so its transaction ID, `RD` bit,
/// and question wire bytes match `query` cleanly (handling oversized replies with `TC=1`).
pub fn adapt_dns_reply(query: &[u8], raw_reply: &[u8]) -> Option<Vec<u8>> {
    let q = parse_dns_query(query)?;
    if raw_reply.len() > MAX_UDP_DNS_REPLY_LEN {
        let mut truncated = build_truncated_reply(raw_reply)?;
        truncated[0..2].copy_from_slice(&query[0..2]);
        truncated[2] = (truncated[2] & !0x01) | (query[2] & 0x01);
        return Some(truncated);
    }
    if raw_reply.len() < 12 || (raw_reply[2] & 0x80) == 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([raw_reply[4], raw_reply[5]]);
    if qdcount != 1 {
        return None;
    }
    let mut out = raw_reply.to_vec();
    if out.len() >= q.question_end
        && out[12..q.question_end].eq_ignore_ascii_case(&query[12..q.question_end])
    {
        out[12..q.question_end].copy_from_slice(&query[12..q.question_end]);
    } else {
        let (rname, next) = read_dns_name(&out, 12)?;
        if next + 4 > out.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([out[next], out[next + 1]]);
        let rclass = u16::from_be_bytes([out[next + 2], out[next + 3]]);
        if rname != q.qname || rtype != q.qtype || rclass != q.qclass {
            return None;
        }
    }
    out[0..2].copy_from_slice(&query[0..2]);
    out[2] = (out[2] & !0x01) | (query[2] & 0x01);
    Some(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DomainCacheEntry {
    Unique(String),
    Ambiguous,
}

/// Bounded FIFO reverse cache mapping resolved IPv4 addresses back to hostnames.
///
/// When multiple distinct domains resolve to the same shared IP (common behind CDNs),
/// the entry becomes `Ambiguous` so callers connect directly by IP rather than
/// sending the wrong SNI/Host domain through the proxy.
#[derive(Debug)]
pub struct DomainCache {
    cap: usize,
    map: HashMap<Ipv4Addr, DomainCacheEntry>,
    order: VecDeque<Ipv4Addr>,
}

impl DomainCache {
    pub fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(16),
            map: HashMap::with_capacity(cap.min(256)),
            order: VecDeque::with_capacity(cap.min(256)),
        }
    }

    pub fn insert(&mut self, ip: Ipv4Addr, domain: String) {
        if !is_safe_routable_domain(&domain) {
            return;
        }
        if let Some(existing) = self.map.get_mut(&ip) {
            match existing {
                DomainCacheEntry::Unique(prev) if prev.eq_ignore_ascii_case(&domain) => {}
                DomainCacheEntry::Unique(_) => {
                    *existing = DomainCacheEntry::Ambiguous;
                }
                DomainCacheEntry::Ambiguous => {}
            }
            return;
        }
        while self.order.len() >= self.cap {
            if let Some(oldest) = self.order.pop_front() {
                self.map.remove(&oldest);
            }
        }
        self.map.insert(ip, DomainCacheEntry::Unique(domain));
        self.order.push_back(ip);
    }

    pub fn get(&self, ip: Ipv4Addr) -> Option<&str> {
        match self.map.get(&ip) {
            Some(DomainCacheEntry::Unique(domain)) => Some(domain.as_str()),
            _ => None,
        }
    }

    pub fn record_response(&mut self, dns_response: &[u8]) {
        for (domain, ip) in extract_a_records(dns_response) {
            self.insert(ip, domain);
        }
    }

    pub fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
    }
}

/// Bounded Fake-IP pool in `198.18.0.0/15` (RFC 2544 benchmarking space).
#[derive(Debug)]
pub struct FakeIpPool {
    cap: usize,
    cursor: u32,
    by_domain: HashMap<String, Ipv4Addr>,
    by_ip: HashMap<Ipv4Addr, String>,
    order: VecDeque<Ipv4Addr>,
}

impl FakeIpPool {
    const BASE: u32 = 0xC612_0000; // 198.18.0.0
    const MASK: u32 = 0xFFFE_0000; // /15

    pub fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(32),
            cursor: Self::BASE + 2, // 198.18.0.2..
            by_domain: HashMap::with_capacity(cap.min(256)),
            by_ip: HashMap::with_capacity(cap.min(256)),
            order: VecDeque::with_capacity(cap.min(256)),
        }
    }

    pub fn is_fake_ip(ip: Ipv4Addr) -> bool {
        (u32::from(ip) & Self::MASK) == Self::BASE
    }

    pub fn allocate(&mut self, domain: &str) -> Ipv4Addr {
        let key = domain.trim_end_matches('.').to_ascii_lowercase();
        if let Some(&ip) = self.by_domain.get(&key) {
            return ip;
        }

        if self.order.len() >= self.cap {
            if let Some(evicted_ip) = self.order.pop_front() {
                if let Some(old_dom) = self.by_ip.remove(&evicted_ip) {
                    self.by_domain.remove(&old_dom);
                }
            }
        }

        let ip = loop {
            let candidate = self.cursor;
            self.cursor += 1;
            if self.cursor >= Self::BASE + 0x0001_FFFE {
                self.cursor = Self::BASE + 2;
            }
            let cand_ip = Ipv4Addr::from(candidate);
            let octets = cand_ip.octets();
            if octets[3] == 0 || octets[3] == 255 {
                continue;
            }
            if !self.by_ip.contains_key(&cand_ip) {
                break cand_ip;
            }
        };

        self.by_domain.insert(key.clone(), ip);
        self.by_ip.insert(ip, key);
        self.order.push_back(ip);
        ip
    }

    pub fn lookup(&self, ip: Ipv4Addr) -> Option<&str> {
        self.by_ip.get(&ip).map(String::as_str)
    }

    /// Answer a DNS query immediately with a synthetic IP (for `A`), empty NOERROR (for `AAAA`),
    /// `REFUSED` for blocked local/IP-literal domains, or `SERVFAIL` for unsupported query types.
    pub fn answer_query(&mut self, query: &[u8]) -> Option<Vec<u8>> {
        let q = parse_dns_query(query)?;
        if q.qclass == QCLASS_IN && matches!(q.qtype, QTYPE_A | QTYPE_AAAA) && !is_safe_routable_domain(&q.qname) {
            return build_refused(query);
        }
        match (q.qclass, q.qtype) {
            (QCLASS_IN, QTYPE_A) => {
                let ip = self.allocate(&q.qname);
                build_ip_reply(query, ip, FAKE_IP_DEFAULT_TTL)
            }
            (QCLASS_IN, QTYPE_AAAA) => build_empty_noerror(query),
            _ => build_servfail(query),
        }
    }
}

/// Resolve destination IP/port into a `TargetAddr`, substituting domain names when known
/// from Fake-IP or the ProxyTcp DNS reverse cache so the upstream proxy sees real hostnames.
pub fn resolve_target(
    dst_ip: Ipv4Addr,
    dst_port: u16,
    dns_mode: DnsMode,
    fake_pool: &FakeIpPool,
    domain_cache: &DomainCache,
) -> TargetAddr {
    if let Some(domain) = fake_pool.lookup(dst_ip) {
        if is_safe_routable_domain(domain) {
            return TargetAddr::Domain(domain.to_string(), dst_port);
        }
    }
    if dns_mode == DnsMode::ProxyTcp {
        if let Some(domain) = domain_cache.get(dst_ip) {
            if is_safe_routable_domain(domain) {
                return TargetAddr::Domain(domain.to_string(), dst_port);
            }
        }
    }
    TargetAddr::Ip(SocketAddr::new(IpAddr::V4(dst_ip), dst_port))
}

/// Forward a raw DNS wire query over TCP via the active proxy (`socks5` or `http`),
/// preventing any direct host-OS DNS leaks, with a bounded end-to-end timeout covering
/// dial, handshake, write, and response read.
pub async fn resolve_dns_via_proxy(
    query: &[u8],
    cfg: &ProxyConfig,
) -> Result<Vec<u8>, ProxyError> {
    let timeout_ms = cfg
        .connect_timeout_ms
        .clamp(DNS_RESOLVE_TIMEOUT_MIN_MS, DNS_RESOLVE_TIMEOUT_MAX_MS);
    tokio::time::timeout(
        Duration::from_millis(timeout_ms),
        resolve_dns_via_proxy_inner(query, cfg),
    )
    .await
    .map_err(|_| ProxyError::Timeout)?
}

async fn resolve_dns_via_proxy_inner(
    query: &[u8],
    cfg: &ProxyConfig,
) -> Result<Vec<u8>, ProxyError> {
    if query.len() > MAX_TCP_DNS_MSG_LEN {
        return Err(ProxyError::InvalidTarget("DNS query too large".into()));
    }
    let target = TargetAddr::Ip(cfg.dns_upstream);
    let mut stream = connect_via_proxy(cfg, &target).await?;

    let len_hdr = (query.len() as u16).to_be_bytes();
    stream.write_all(&len_hdr).await?;
    stream.write_all(query).await?;
    stream.flush().await?;

    let mut resp_len_hdr = [0u8; 2];
    stream.read_exact(&mut resp_len_hdr).await?;
    let resp_len = u16::from_be_bytes(resp_len_hdr) as usize;
    if resp_len < 12 || resp_len > MAX_TCP_DNS_MSG_LEN {
        return Err(ProxyError::Protocol(format!(
            "invalid TCP DNS response length {resp_len}"
        )));
    }
    let mut resp = vec![0u8; resp_len];
    stream.read_exact(&mut resp).await?;
    if (resp[2] & 0x80) == 0 || (query.len() >= 2 && resp[0..2] != query[0..2]) {
        return Err(ProxyError::Protocol(
            "upstream returned non-response or mismatched DNS transaction ID".into(),
        ));
    }
    Ok(resp)
}

/// Wrap a raw DNS UDP response payload into a complete Ethernet II + IPv4 + UDP frame for the guest.
pub fn build_dns_udp_reply_frame(
    guest_mac: EthernetAddress,
    net: &GuestNetConfig,
    guest_ip: Ipv4Addr,
    guest_port: u16,
    src_ip: Ipv4Addr,
    src_port: u16,
    dns_payload: &[u8],
) -> Option<Vec<u8>> {
    build_udp_reply_frame(
        net.gateway_mac,
        guest_mac,
        src_ip,
        src_port,
        guest_ip,
        guest_port,
        dns_payload,
    )
}

/// Build an arbitrary Ethernet + IPv4 + UDP frame destined for the guest, returning
/// `None` if `payload` exceeds `MAX_UDP_PAYLOAD_LEN`.
pub fn build_udp_reply_frame(
    gateway_mac: [u8; 6],
    guest_mac: EthernetAddress,
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    if payload.len() > MAX_UDP_PAYLOAD_LEN {
        return None;
    }
    let udp_repr = UdpRepr { src_port, dst_port };
    let udp_len = udp_repr.header_len() + payload.len();
    let ip_repr = Ipv4Repr {
        src_addr: src_ip,
        dst_addr: dst_ip,
        next_header: IpProtocol::Udp,
        payload_len: udp_len,
        hop_limit: 64,
    };
    let eth_repr = EthernetRepr {
        src_addr: EthernetAddress(gateway_mac),
        dst_addr: guest_mac,
        ethertype: EthernetProtocol::Ipv4,
    };

    let total_len = eth_repr.buffer_len() + ip_repr.buffer_len() + udp_len;
    if total_len > MAX_ETH_FRAME_LEN {
        return None;
    }
    let mut frame = vec![0u8; total_len];
    let caps = ChecksumCapabilities::default();
    let mut eth_pkt = EthernetFrame::new_unchecked(&mut frame);
    eth_repr.emit(&mut eth_pkt);

    let mut ip_pkt = Ipv4Packet::new_unchecked(eth_pkt.payload_mut());
    ip_repr.emit(&mut ip_pkt, &caps);

    let mut udp_pkt = UdpPacket::new_unchecked(ip_pkt.payload_mut());
    udp_repr.emit(
        &mut udp_pkt,
        &IpAddress::Ipv4(Ipv4Address::from(src_ip)),
        &IpAddress::Ipv4(Ipv4Address::from(dst_ip)),
        payload.len(),
        |buf| buf.copy_from_slice(payload),
        &caps,
    );
    Some(frame)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ProxyProtocol;
    use tokio::net::TcpListener;

    fn sample_dns_query(id: u16, domain: &str, qtype: u16) -> Vec<u8> {
        let mut q = Vec::new();
        q.extend_from_slice(&id.to_be_bytes());
        q.extend_from_slice(&[0x01, 0x00]); // RD=1
        q.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        q.extend_from_slice(&[0u8; 6]);
        for label in domain.split('.') {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&QCLASS_IN.to_be_bytes());
        q
    }

    #[test]
    fn parses_query_and_extracts_a_record() {
        let q = sample_dns_query(0xBEEF, "Example.COM", QTYPE_A);
        let parsed = parse_dns_query(&q).expect("valid query");
        assert_eq!(parsed.id, 0xBEEF);
        assert_eq!(parsed.qname, "example.com");
        assert_eq!(parsed.qtype, QTYPE_A);

        let ip = Ipv4Addr::new(93, 184, 216, 34);
        let resp = build_ip_reply(&q, ip, 60).expect("build A reply");
        let extracted = extract_a_records(&resp);
        assert_eq!(extracted, vec![("example.com".to_string(), ip)]);
    }

    #[test]
    fn fake_ip_pool_allocates_and_resolves_targets() {
        let mut pool = FakeIpPool::new(32);
        let cache = DomainCache::new(32);
        let q_a = sample_dns_query(0x1111, "github.com", QTYPE_A);
        let resp_a = pool.answer_query(&q_a).unwrap();
        let records = extract_a_records(&resp_a);
        assert_eq!(records.len(), 1);
        let fake_ip = records[0].1;
        assert!(FakeIpPool::is_fake_ip(fake_ip));

        let target = resolve_target(fake_ip, 443, DnsMode::FakeIp, &pool, &cache);
        assert_eq!(target, TargetAddr::Domain("github.com".into(), 443));

        // AAAA returns clean empty NOERROR rather than timing out.
        let q_aaaa = sample_dns_query(0x2222, "github.com", QTYPE_AAAA);
        let resp_aaaa = pool.answer_query(&q_aaaa).unwrap();
        assert_eq!(u16::from_be_bytes([resp_aaaa[6], resp_aaaa[7]]), 0);
        assert_eq!(resp_aaaa[3] & 0x0F, 0);
    }

    #[test]
    fn domain_cache_marks_shared_cdn_ips_ambiguous() {
        let mut cache = DomainCache::new(32);
        let pool = FakeIpPool::new(32);
        let cdn_ip = Ipv4Addr::new(104, 16, 1, 2);

        cache.insert(cdn_ip, "alpha.example.com".to_string());
        cache.insert(cdn_ip, "alpha.example.com".to_string());
        assert_eq!(cache.get(cdn_ip), Some("alpha.example.com"));
        assert_eq!(
            resolve_target(cdn_ip, 443, DnsMode::ProxyTcp, &pool, &cache),
            TargetAddr::Domain("alpha.example.com".into(), 443)
        );

        cache.insert(cdn_ip, "beta.example.com".to_string());
        assert_eq!(cache.get(cdn_ip), None);
        assert_eq!(
            resolve_target(cdn_ip, 443, DnsMode::ProxyTcp, &pool, &cache),
            TargetAddr::Ip(SocketAddr::new(IpAddr::V4(cdn_ip), 443))
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn resolve_dns_via_http_proxy_uses_tcp_dns_framing() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req_buf = Vec::new();
            let mut b = [0u8; 256];
            while !req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = sock.read(&mut b).await.unwrap();
                req_buf.extend_from_slice(&b[..n]);
            }
            let hdr_end = req_buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
            let hdr = std::str::from_utf8(&req_buf[..hdr_end]).unwrap();
            assert!(hdr.starts_with("CONNECT 1.1.1.1:53 HTTP/1.1\r\n"));
            sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();

            let mut tcp_dns = req_buf[hdr_end..].to_vec();
            while tcp_dns.len() < 2 {
                let n = sock.read(&mut b).await.unwrap();
                tcp_dns.extend_from_slice(&b[..n]);
            }
            let qlen = u16::from_be_bytes([tcp_dns[0], tcp_dns[1]]) as usize;
            while tcp_dns.len() < 2 + qlen {
                let n = sock.read(&mut b).await.unwrap();
                tcp_dns.extend_from_slice(&b[..n]);
            }
            let reply = build_ip_reply(&tcp_dns[2..2 + qlen], Ipv4Addr::new(104, 16, 1, 2), 120)
                .unwrap();
            sock.write_all(&(reply.len() as u16).to_be_bytes())
                .await
                .unwrap();
            sock.write_all(&reply).await.unwrap();
        });

        let cfg = ProxyConfig {
            protocol: ProxyProtocol::Http,
            host: addr.ip().to_string(),
            port: addr.port(),
            ..ProxyConfig::default()
        };
        let q = sample_dns_query(0x4242, "cloudflare.com", QTYPE_A);
        let resp = resolve_dns_via_proxy(&q, &cfg).await.unwrap();
        let records = extract_a_records(&resp);
        assert_eq!(
            records,
            vec![("cloudflare.com".to_string(), Ipv4Addr::new(104, 16, 1, 2))]
        );
        server.await.unwrap();
    }

    #[test]
    fn fake_ip_and_domain_cache_reject_ip_literals_localhost_and_overlong_names() {
        let mut pool = FakeIpPool::new(32);
        let mut cache = DomainCache::new(32);

        for blocked in [
            "127.0.0.1",
            "192.168.1.1",
            "10.0.0.1",
            "::1",
            "[::1]",
            "localhost",
            "sub.localhost",
        ] {
            let q = sample_dns_query(0x3333, blocked, QTYPE_A);
            let resp = pool.answer_query(&q).expect("returns REFUSED reply");
            assert_eq!(resp[3] & 0x0F, 5, "expected RCODE=5 (REFUSED) for {blocked}");
            assert!(
                pool.by_domain.is_empty(),
                "must not allocate Fake-IP for {blocked}"
            );

            cache.insert(Ipv4Addr::new(93, 184, 216, 34), blocked.to_string());
            assert_eq!(cache.get(Ipv4Addr::new(93, 184, 216, 34)), None);
        }

        // Overlong RFC 1035 domain (> 255 wire bytes) must fail parse cleanly.
        let long_domain = format!(
            "{}.{}.{}.{}.example.com",
            "a".repeat(60),
            "b".repeat(60),
            "c".repeat(60),
            "d".repeat(60)
        );
        assert!(long_domain.len() > MAX_DNS_PRESENTATION_LEN);
        let q_long = sample_dns_query(0x4444, &long_domain, QTYPE_A);
        assert!(parse_dns_query(&q_long).is_none());
        assert!(pool.answer_query(&q_long).is_none());
    }

    #[test]
    fn udp_reply_frame_bounds_and_truncated_dns_fallback() {
        let huge = vec![0xAA; MAX_UDP_PAYLOAD_LEN + 1];
        assert!(build_udp_reply_frame(
            [0x52, 0x54, 0x00, 0x77, 0x00, 0x01],
            EthernetAddress([0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc]),
            Ipv4Addr::new(1, 1, 1, 1),
            53,
            Ipv4Addr::new(10, 77, 0, 2),
            53535,
            &huge,
        )
        .is_none());

        let mut oversized_dns = sample_dns_query(0x5555, "big.example.com", QTYPE_A);
        oversized_dns[2] |= 0x80; // QR=1
        oversized_dns[7] = 10; // pretend many answers
        oversized_dns.resize(MAX_UDP_DNS_REPLY_LEN + 100, 0);
        let truncated = build_truncated_reply(&oversized_dns).expect("truncated DNS reply");
        assert!(truncated.len() <= MAX_UDP_DNS_REPLY_LEN);
        assert_ne!(truncated[2] & 0x02, 0, "expected TC=1 bit set");
    }

    #[test]
    fn dns_response_cache_hits_rewrites_id_respects_ttl_and_skips_servfail() {
        let mut cache = DnsResponseCache::new(16);
        let t0 = Instant::now();

        let q1 = sample_dns_query(0x1111, "api.example.com", QTYPE_A);
        let resp = build_ip_reply(&q1, Ipv4Addr::new(93, 184, 216, 34), 300).unwrap();
        cache.insert(&resp, t0);

        // Hit with different transaction ID, RD=0, and mixed-case question echoes caller casing.
        let mut q2 = sample_dns_query(0x2222, "API.Example.COM", QTYPE_A);
        q2[2] &= !0x01; // RD=0
        let hit = cache
            .lookup(&q2, t0 + Duration::from_secs(119))
            .expect("cache hit before clamped 120s TTL expires");
        assert_eq!(&hit[0..2], &0x2222u16.to_be_bytes());
        assert_eq!(hit[2] & 0x01, 0, "RD bit must match caller");
        assert_eq!(&hit[12..q2.len()], &q2[12..], "question casing preserved");

        // Clamped max TTL (120s) expires even though upstream TTL was 300s.
        assert!(cache.lookup(&q2, t0 + Duration::from_secs(120)).is_none());

        // TTL=0 answer must not be cached per RFC 2181.
        let resp_ttl0 = build_ip_reply(&q1, Ipv4Addr::new(1, 2, 3, 4), 0).unwrap();
        cache.insert(&resp_ttl0, t0);
        assert!(cache.lookup(&q1, t0).is_none());

        // SERVFAIL / REFUSED must never be cached.
        let sf = build_servfail(&q1).unwrap();
        cache.insert(&sf, t0);
        assert!(cache.lookup(&q1, t0).is_none());

        // NXDOMAIN caches for 15s and clear() drops everything.
        let mut nx = build_empty_noerror(&q1).unwrap();
        nx[3] = (nx[3] & 0xF0) | 3; // RCODE=3 (NXDOMAIN)
        cache.insert(&nx, t0);
        assert!(cache.lookup(&q1, t0 + Duration::from_secs(14)).is_some());
        cache.clear();
        assert!(cache.lookup(&q1, t0).is_none());
    }

    #[tokio::test]
    async fn resolve_dns_via_proxy_times_out_when_proxy_stalls_after_connect() {
        use crate::config::ProxyProtocol;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let _ = sock.read(&mut buf).await;
            let _ = sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await;
            // Optimistic CONNECT succeeded, now blackhole the tunneled DNS query.
            tokio::time::sleep(Duration::from_secs(2)).await;
        });

        let cfg = ProxyConfig {
            protocol: ProxyProtocol::Http,
            host: "127.0.0.1".to_string(),
            port: addr.port(),
            username: None,
            password: None,
            dns_mode: DnsMode::ProxyTcp,
            dns_upstream: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
            block_lan: true,
            enable_udp: false,
            connect_timeout_ms: 150,
            reset_on_switch: true,
        };
        let q = sample_dns_query(0x7777, "slow.example.com", QTYPE_A);
        let err = resolve_dns_via_proxy(&q, &cfg)
            .await
            .expect_err("blackholed post-CONNECT DNS query must time out");
        assert!(matches!(err, ProxyError::Timeout), "got {err:?}");
        server.abort();
    }

    #[tokio::test]
    async fn resolve_dns_via_proxy_rejects_mismatched_txid_or_non_response() {
        use crate::config::ProxyProtocol;
        use tokio::net::TcpListener;

        for bad_hdr in [[0x12, 0x34, 0x81, 0x80], [0x77, 0x77, 0x01, 0x00]] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut req_buf = Vec::new();
                let mut buf = [0u8; 256];
                while !req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = sock.read(&mut buf).await.unwrap();
                    if n == 0 {
                        return;
                    }
                    req_buf.extend_from_slice(&buf[..n]);
                }
                let hdr_end = req_buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                let _ = sock
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await;
                let mut tcp_dns = req_buf[hdr_end..].to_vec();
                while tcp_dns.len() < 2 {
                    let n = sock.read(&mut buf).await.unwrap();
                    if n == 0 {
                        return;
                    }
                    tcp_dns.extend_from_slice(&buf[..n]);
                }
                let qlen = u16::from_be_bytes([tcp_dns[0], tcp_dns[1]]) as usize;
                while tcp_dns.len() < 2 + qlen {
                    let n = sock.read(&mut buf).await.unwrap();
                    if n == 0 {
                        return;
                    }
                    tcp_dns.extend_from_slice(&buf[..n]);
                }
                let mut fake_reply = vec![0u8; 12];
                fake_reply[0..4].copy_from_slice(&bad_hdr);
                let _ = sock.write_all(&(fake_reply.len() as u16).to_be_bytes()).await;
                let _ = sock.write_all(&fake_reply).await;
            });

            let cfg = ProxyConfig {
                protocol: ProxyProtocol::Http,
                host: "127.0.0.1".to_string(),
                port: addr.port(),
                username: None,
                password: None,
                dns_mode: DnsMode::ProxyTcp,
                dns_upstream: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
                block_lan: true,
                enable_udp: false,
                connect_timeout_ms: 500,
                reset_on_switch: true,
            };
            let q = sample_dns_query(0x7777, "bad-reply.example.com", QTYPE_A);
            let err = resolve_dns_via_proxy(&q, &cfg)
                .await
                .expect_err("non-response or mismatched TX ID must fail");
            assert!(matches!(err, ProxyError::Protocol(_)), "got {err:?}");
            let _ = server.await;
        }
    }
}
