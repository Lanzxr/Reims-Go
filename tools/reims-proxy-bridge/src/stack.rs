use crate::config::{BridgeConfig, DnsMode, GuestNetConfig, ProxyConfig};
use crate::dhcp::{self, DhcpOutcome};
use crate::dns::{
    self, DnsQueryKey, DnsResponseCache, DomainCache, FakeIpPool, DNS_PORT, DNS_RESPONSE_CACHE_CAP,
};
use crate::frame::MAX_ETH_FRAME_LEN;
use crate::proxy::{connect_via_proxy, open_udp_via_proxy, TargetAddr};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, SocketBuffer, State as TcpState};
use smoltcp::time::{Duration as SmolDuration, Instant as SmolInstant};
use smoltcp::wire::{
    ArpOperation, ArpPacket, ArpRepr, EthernetAddress, EthernetFrame, EthernetProtocol,
    EthernetRepr, HardwareAddress, IpAddress, IpCidr, IpListenEndpoint, IpProtocol, Ipv4Address,
    Ipv4Cidr, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr, TcpSeqNumber, UdpPacket,
    UdpRepr,
};
use std::collections::{HashMap, VecDeque};
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, watch, Notify, Semaphore};
use tokio::task::JoinHandle;

const TCP_RX_BUF_BYTES: usize = 64 * 1024;
const TCP_TX_BUF_BYTES: usize = 64 * 1024;
const RELAY_CHUNK_BYTES: usize = 16 * 1024;
const RELAY_CHANNEL_CHUNKS: usize = 4;
const UDP_SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const STUCK_TCP_STATE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_LOCAL_TCP_DNS_BUF: usize = 16_386;
const MAX_LOCAL_TCP_DNS_TX_QUEUE: usize = 64;
const DOMAIN_CACHE_CAP: usize = 2048;
const FAKE_IP_POOL_CAP: usize = 4096;
const MAX_INFLIGHT_DNS_QUERIES: usize = 64;
const MAX_DNS_WAITERS_PER_KEY: usize = 16;
const CONTROL_QUEUE_CAP: usize = 256;
const CTRL_FLUSH_RETRY_DELAY: Duration = Duration::from_millis(25);

/// Lock-light bounded frame buffer pool shared between socket I/O and the bridge engine.
#[derive(Clone)]
pub struct FramePool {
    inner: Arc<Mutex<Vec<Vec<u8>>>>,
    max_cached: usize,
    initial_cap: usize,
}

impl FramePool {
    pub fn new(max_cached: usize, initial_cap: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Vec::with_capacity(max_cached.min(64)))),
            max_cached,
            initial_cap,
        }
    }

    pub fn take(&self) -> Vec<u8> {
        let mut guard = self.inner.lock().expect("frame pool mutex poisoned");
        let mut buf = guard
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(self.initial_cap));
        buf.clear();
        buf
    }

    pub fn recycle(&self, mut buf: Vec<u8>) {
        // Avoid pinning rare 64 KiB allocations permanently in the small-frame pool.
        if buf.capacity() > 8192 {
            return;
        }
        buf.clear();
        let mut guard = self.inner.lock().expect("frame pool mutex poisoned");
        if guard.len() < self.max_cached {
            guard.push(buf);
        }
    }
}

struct VirtualRxToken {
    buf: Vec<u8>,
    pool: FramePool,
}

impl RxToken for VirtualRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        let res = f(&self.buf);
        self.pool.recycle(self.buf);
        res
    }
}

struct VirtualTxToken<'a> {
    tx_queue: &'a mut VecDeque<Vec<u8>>,
    pool: &'a FramePool,
}

impl<'a> TxToken for VirtualTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = self.pool.take();
        buf.resize(len, 0);
        let res = f(&mut buf[..len]);
        self.tx_queue.push_back(buf);
        res
    }
}

struct VirtualDevice {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
    pool: FramePool,
}

impl VirtualDevice {
    fn new(mtu: usize, pool: FramePool) -> Self {
        Self {
            mtu,
            rx_queue: VecDeque::with_capacity(64),
            tx_queue: VecDeque::with_capacity(64),
            pool,
        }
    }
}

impl Device for VirtualDevice {
    type RxToken<'a>
        = VirtualRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = VirtualTxToken<'a>
    where
        Self: 'a;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let buf = self.rx_queue.pop_front()?;
        let rx = VirtualRxToken {
            buf,
            pool: self.pool.clone(),
        };
        let tx = VirtualTxToken {
            tx_queue: &mut self.tx_queue,
            pool: &self.pool,
        };
        Some((rx, tx))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(VirtualTxToken {
            tx_queue: &mut self.tx_queue,
            pool: &self.pool,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = 14 + self.mtu;
        caps.checksum = ChecksumCapabilities::default();
        caps
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct TcpTuple {
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
}

enum ProxyToEngine {
    Data(Vec<u8>),
    Eof,
    Abort,
}

enum TcpKind {
    Proxy {
        to_proxy_tx: Option<mpsc::Sender<Vec<u8>>>,
        from_proxy_rx: mpsc::Receiver<ProxyToEngine>,
        proxy_eof: bool,
        relay_task: JoinHandle<()>,
    },
    LocalFakeDns {
        rx_buf: Vec<u8>,
        tx_queue: VecDeque<Vec<u8>>,
        guest_eof: bool,
    },
}

struct TcpConnEntry {
    handle: SocketHandle,
    kind: TcpKind,
    pending_to_guest: Option<(Vec<u8>, usize)>,
    closed_issued: bool,
    last_state: TcpState,
    last_state_change: Instant,
    last_activity: Instant,
}

impl TcpConnEntry {
    fn shutdown_relay(&mut self) {
        if let TcpKind::Proxy {
            to_proxy_tx,
            relay_task,
            ..
        } = &mut self.kind
        {
            to_proxy_tx.take();
            relay_task.abort();
        }
    }
}

type UdpSessionKey = (Ipv4Addr, u16, Ipv4Addr);

struct DnsWaiter {
    query: Vec<u8>,
    guest_mac: EthernetAddress,
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
}

impl DnsWaiter {
    fn matches_endpoint(&self, src_ip: Ipv4Addr, src_port: u16, query: &[u8]) -> bool {
        query.len() >= 2
            && self.src_ip == src_ip
            && self.src_port == src_port
            && self.query.get(0..2) == query.get(0..2)
    }
}

struct InflightDnsEntry {
    primary: DnsWaiter,
    waiters: Vec<DnsWaiter>,
}

struct UdpSessionHandle {
    tx: mpsc::Sender<(TargetAddr, Vec<u8>)>,
    last_active: Instant,
    pinned_domain: Option<String>,
    task: JoinHandle<()>,
}

enum GatewayEvent {
    DnsReply {
        key: DnsQueryKey,
        epoch: u64,
        raw_dns: Option<Vec<u8>>,
        frame: Vec<u8>,
    },
    DnsDone {
        key: DnsQueryKey,
        epoch: u64,
    },
    GuestFrame(Vec<u8>),
    UdpSessionClosed(UdpSessionKey),
}

fn send_waiter_replies<I>(
    waiters: I,
    raw_dns: Option<&[u8]>,
    net: &GuestNetConfig,
    ctrl_tx: &mpsc::Sender<Vec<u8>>,
    pending_ctrl: &mut VecDeque<Vec<u8>>,
) where
    I: IntoIterator<Item = DnsWaiter>,
{
    for w in waiters {
        let payload = raw_dns
            .and_then(|raw| dns::adapt_dns_reply(&w.query, raw))
            .or_else(|| dns::build_servfail(&w.query));
        if let Some(payload) = payload {
            if let Some(frame) = dns::build_dns_udp_reply_frame(
                w.guest_mac,
                net,
                w.src_ip,
                w.src_port,
                w.dst_ip,
                w.dst_port,
                &payload,
            ) {
                enqueue_ctrl(frame, ctrl_tx, pending_ctrl);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_gateway_event(
    ev: GatewayEvent,
    dns_cfg_epoch: u64,
    domain_cache: &mut DomainCache,
    dns_cache: &mut DnsResponseCache,
    inflight_dns: &mut HashMap<DnsQueryKey, InflightDnsEntry>,
    udp_sessions: &mut HashMap<UdpSessionKey, UdpSessionHandle>,
    net: &GuestNetConfig,
    ctrl_tx: &mpsc::Sender<Vec<u8>>,
    pending_ctrl: &mut VecDeque<Vec<u8>>,
    guest_tx: &mpsc::Sender<Vec<u8>>,
) {
    match ev {
        GatewayEvent::DnsReply {
            key,
            epoch,
            raw_dns,
            frame,
        } => {
            if epoch != dns_cfg_epoch {
                return;
            }
            if let Some(raw) = raw_dns.as_ref() {
                domain_cache.record_response(raw);
                dns_cache.insert(raw, Instant::now());
            }
            enqueue_ctrl(frame, ctrl_tx, pending_ctrl);
            if let Some(entry) = inflight_dns.remove(&key) {
                send_waiter_replies(
                    entry.waiters,
                    raw_dns.as_deref(),
                    net,
                    ctrl_tx,
                    pending_ctrl,
                );
            }
        }
        GatewayEvent::DnsDone { key, epoch } => {
            if epoch != dns_cfg_epoch {
                return;
            }
            if let Some(entry) = inflight_dns.remove(&key) {
                send_waiter_replies(
                    std::iter::once(entry.primary).chain(entry.waiters),
                    None,
                    net,
                    ctrl_tx,
                    pending_ctrl,
                );
            }
        }
        GatewayEvent::GuestFrame(frame) => {
            let _ = guest_tx.try_send(frame);
        }
        GatewayEvent::UdpSessionClosed(key) => {
            udp_sessions.remove(&key);
        }
    }
}

fn enqueue_ctrl(
    frame: Vec<u8>,
    ctrl_tx: &mpsc::Sender<Vec<u8>>,
    pending_ctrl: &mut VecDeque<Vec<u8>>,
) {
    match ctrl_tx.try_send(frame) {
        Ok(()) => {}
        Err(mpsc::error::TrySendError::Full(frame)) => {
            if pending_ctrl.len() < CONTROL_QUEUE_CAP {
                pending_ctrl.push_back(frame);
            } else {
                eprintln!("[reims-proxy-bridge] control backlog exceeded {CONTROL_QUEUE_CAP}; dropping frame");
            }
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {}
    }
}

fn compute_engine_sleep_dur(
    delay: Option<SmolDuration>,
    has_active_flows: bool,
    has_pending_ctrl: bool,
) -> Option<Duration> {
    let base = match (delay, has_active_flows) {
        (Some(d), _) => Some(Duration::from_millis(d.total_millis().max(1))),
        (None, true) => Some(Duration::from_secs(15)),
        (None, false) => None,
    };
    if has_pending_ctrl {
        Some(base.map_or(CTRL_FLUSH_RETRY_DELAY, |d| d.min(CTRL_FLUSH_RETRY_DELAY)))
    } else {
        base
    }
}

/// Core L2/L3/smoltcp bridge engine driving one QEMU guest connection.
pub async fn run_bridge_engine(
    cfg: BridgeConfig,
    mut proxy_cfg_rx: watch::Receiver<ProxyConfig>,
    mut guest_rx: mpsc::Receiver<Vec<u8>>,
    ctrl_tx: mpsc::Sender<Vec<u8>>,
    guest_tx: mpsc::Sender<Vec<u8>>,
    pool: FramePool,
) {
    let net = cfg.guest_net.clone();
    let start_instant = Instant::now();
    let mut device = VirtualDevice::new(net.mtu, pool.clone());

    let mut iface_cfg = IfaceConfig::new(HardwareAddress::Ethernet(EthernetAddress(net.gateway_mac)));
    iface_cfg.random_seed = 0x5245_494D_5337_0001;
    let mut iface = Interface::new(iface_cfg, &mut device, smol_now(start_instant));
    // Note: ARP is intercepted before smoltcp in `dhcp::maybe_handle_arp`, so enabling
    // `any_ip` for outbound TCP termination will NOT pollute guest DAD ARP probes.
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::Ipv4(Ipv4Cidr::new(
            Ipv4Address::from(net.gateway_ip),
            net.prefix_len,
        )));
    });
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::from(net.gateway_ip));

    let mut sockets = SocketSet::new(Vec::with_capacity(64));
    let mut proxy_cfg = proxy_cfg_rx.borrow_and_update().clone();
    let mut domain_cache = DomainCache::new(DOMAIN_CACHE_CAP);
    let mut dns_cache = DnsResponseCache::new(DNS_RESPONSE_CACHE_CAP);
    let mut fake_pool = FakeIpPool::new(FAKE_IP_POOL_CAP);

    let mut tcp_conns: HashMap<TcpTuple, TcpConnEntry> = HashMap::new();
    let mut udp_sessions: HashMap<UdpSessionKey, UdpSessionHandle> = HashMap::new();
    let mut seeded_neighbors: HashMap<Ipv4Addr, (EthernetAddress, Instant)> = HashMap::new();
    let mut learned_guest_mac: Option<EthernetAddress> = None;
    let mut pending_ctrl: VecDeque<Vec<u8>> = VecDeque::with_capacity(16);
    let dns_sem = Arc::new(Semaphore::new(MAX_INFLIGHT_DNS_QUERIES));
    let mut inflight_dns: HashMap<DnsQueryKey, InflightDnsEntry> = HashMap::new();
    let mut dns_cfg_epoch: u64 = 0;

    let wake = Arc::new(Notify::new());
    let (gw_event_tx, mut gw_event_rx) = mpsc::channel::<GatewayEvent>(256);

    loop {
        // 1. Drain gateway-generated frames (DNS/UDP replies) and populate caches BEFORE
        // sending DNS frames to the guest so subsequent TCP SYNs never race DomainCache.
        while let Ok(ev) = gw_event_rx.try_recv() {
            handle_gateway_event(
                ev,
                dns_cfg_epoch,
                &mut domain_cache,
                &mut dns_cache,
                &mut inflight_dns,
                &mut udp_sessions,
                &net,
                &ctrl_tx,
                &mut pending_ctrl,
                &guest_tx,
            );
        }
        while let Some(frame) = pending_ctrl.pop_front() {
            match ctrl_tx.try_send(frame) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(frame)) => {
                    match tokio::time::timeout(Duration::from_millis(50), ctrl_tx.send(frame)).await
                    {
                        Ok(Ok(())) => {}
                        Ok(Err(_)) => {
                            pending_ctrl.clear();
                            break;
                        }
                        Err(_) => {
                            eprintln!(
                                "[reims-proxy-bridge] control channel timed out; dropping frame"
                            );
                            break;
                        }
                    }
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    pending_ctrl.clear();
                    break;
                }
            }
        }

        // 2. Drain pending frames from QEMU, handling L2 ARP, DHCPv4, DNS, UDP, and Kill Switch.
        let mut guest_eof = false;
        let mut processed_in_burst = 0usize;
        while processed_in_burst < 64 {
            match guest_rx.try_recv() {
                Ok(frame) => {
                    processed_in_burst += 1;
                    let now = smol_now(start_instant);
                    let recycle = process_guest_frame(
                        &frame,
                        &net,
                        &proxy_cfg,
                        cfg.max_tcp_connections,
                        cfg.max_udp_sessions,
                        &mut learned_guest_mac,
                        &mut device,
                        &mut iface,
                        &mut sockets,
                        &mut tcp_conns,
                        &mut udp_sessions,
                        &mut seeded_neighbors,
                        &mut fake_pool,
                        &mut domain_cache,
                        &mut dns_cache,
                        dns_cfg_epoch,
                        &dns_sem,
                        &mut inflight_dns,
                        &ctrl_tx,
                        &mut pending_ctrl,
                        &guest_tx,
                        &gw_event_tx,
                        &wake,
                        now,
                    );
                    if recycle {
                        pool.recycle(frame);
                    } else {
                        // Frame was handed to smoltcp `device.rx_queue`; poll immediately so
                        // a SYN allocates/binds its 4-tuple before another SYN arrives.
                        device.rx_queue.push_back(frame);
                        let _ = iface.poll(now, &mut device, &mut sockets);
                        flush_device_tx(&mut device, &guest_tx);
                        cleanup_tcp_connections(
                            &mut sockets,
                            &mut tcp_conns,
                            cfg.tcp_idle_timeout_secs,
                        );
                    }
                }
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    guest_eof = true;
                    break;
                }
            }
        }

        // 3. Pump active TCP sockets between smoltcp and upstream proxy relays (or Fake-IP TCP DNS).
        pump_tcp_connections(&mut sockets, &mut tcp_conns, &mut fake_pool, &wake);

        // 4. Advance smoltcp state machine and emit any queued frames (SYN-ACK, ACK, data, RST).
        let now = smol_now(start_instant);
        let _ = iface.poll(now, &mut device, &mut sockets);
        flush_device_tx(&mut device, &guest_tx);

        // 5. Reap closed/stuck TCP sockets and idle UDP sessions.
        if cleanup_tcp_connections(&mut sockets, &mut tcp_conns, cfg.tcp_idle_timeout_secs) {
            let _ = iface.poll(smol_now(start_instant), &mut device, &mut sockets);
            flush_device_tx(&mut device, &guest_tx);
            let _ = cleanup_tcp_connections(&mut sockets, &mut tcp_conns, cfg.tcp_idle_timeout_secs);
        }
        cleanup_idle_udp(&mut udp_sessions);

        if guest_eof {
            break;
        }

        // 6. Sleep cleanly on next timer (`poll_delay`) OR immediate I/O / relay / config wakeups.
        let delay = iface.poll_delay(smol_now(start_instant), &sockets);
        let has_active_flows = !tcp_conns.is_empty() || !udp_sessions.is_empty();
        let has_pending_ctrl = !pending_ctrl.is_empty() && !ctrl_tx.is_closed();
        let sleep_dur = compute_engine_sleep_dur(delay, has_active_flows, has_pending_ctrl);

        tokio::select! {
            biased;
            changed = proxy_cfg_rx.changed() => {
                if changed.is_err() {
                    break;
                }
                proxy_cfg = proxy_cfg_rx.borrow_and_update().clone();
                dns_cfg_epoch = dns_cfg_epoch.wrapping_add(1);
                dns_cache.clear();
                for (_, entry) in inflight_dns.drain() {
                    send_waiter_replies(
                        std::iter::once(entry.primary).chain(entry.waiters),
                        None,
                        &net,
                        &ctrl_tx,
                        &mut pending_ctrl,
                    );
                }
                if proxy_cfg.reset_on_switch {
                    domain_cache.clear();
                    reset_all_proxied_connections(
                        &mut device,
                        &mut iface,
                        &mut sockets,
                        &mut tcp_conns,
                        &mut udp_sessions,
                        &guest_tx,
                        smol_now(start_instant),
                    );
                }
            }
            maybe_frame = guest_rx.recv() => {
                match maybe_frame {
                    Some(frame) => {
                        let now = smol_now(start_instant);
                        let recycle = process_guest_frame(
                            &frame,
                            &net,
                            &proxy_cfg,
                            cfg.max_tcp_connections,
                            cfg.max_udp_sessions,
                            &mut learned_guest_mac,
                            &mut device,
                            &mut iface,
                            &mut sockets,
                            &mut tcp_conns,
                            &mut udp_sessions,
                            &mut seeded_neighbors,
                            &mut fake_pool,
                            &mut domain_cache,
                            &mut dns_cache,
                            dns_cfg_epoch,
                            &dns_sem,
                            &mut inflight_dns,
                            &ctrl_tx,
                            &mut pending_ctrl,
                            &guest_tx,
                            &gw_event_tx,
                            &wake,
                            now,
                        );
                        if recycle {
                            pool.recycle(frame);
                        } else {
                            device.rx_queue.push_back(frame);
                            let _ = iface.poll(now, &mut device, &mut sockets);
                            flush_device_tx(&mut device, &guest_tx);
                            cleanup_tcp_connections(
                                &mut sockets,
                                &mut tcp_conns,
                                cfg.tcp_idle_timeout_secs,
                            );
                        }
                    }
                    None => break,
                }
            }
            Some(ev) = gw_event_rx.recv() => {
                handle_gateway_event(
                    ev,
                    dns_cfg_epoch,
                    &mut domain_cache,
                    &mut dns_cache,
                    &mut inflight_dns,
                    &mut udp_sessions,
                    &net,
                    &ctrl_tx,
                    &mut pending_ctrl,
                    &guest_tx,
                );
            }
            _ = wake.notified() => {}
            _ = async {
                match sleep_dur {
                    Some(d) => tokio::time::sleep(d).await,
                    None => std::future::pending::<()>().await,
                }
            } => {}
        }
    }

    // Shutdown cleanly: cancel remaining proxy tasks on guest disconnect.
    for (_, mut entry) in tcp_conns.drain() {
        entry.shutdown_relay();
        sockets.remove(entry.handle);
    }
    for (_, sess) in udp_sessions.drain() {
        sess.task.abort();
    }
}

#[allow(clippy::too_many_arguments)]
fn process_guest_frame(
    frame_bytes: &[u8],
    net: &GuestNetConfig,
    proxy_cfg: &ProxyConfig,
    max_tcp_connections: usize,
    max_udp_sessions: usize,
    learned_guest_mac: &mut Option<EthernetAddress>,
    device: &mut VirtualDevice,
    iface: &mut Interface,
    sockets: &mut SocketSet<'_>,
    tcp_conns: &mut HashMap<TcpTuple, TcpConnEntry>,
    udp_sessions: &mut HashMap<UdpSessionKey, UdpSessionHandle>,
    seeded_neighbors: &mut HashMap<Ipv4Addr, (EthernetAddress, Instant)>,
    fake_pool: &mut FakeIpPool,
    domain_cache: &mut DomainCache,
    dns_cache: &mut DnsResponseCache,
    dns_cfg_epoch: u64,
    dns_sem: &Arc<Semaphore>,
    inflight_dns: &mut HashMap<DnsQueryKey, InflightDnsEntry>,
    ctrl_tx: &mpsc::Sender<Vec<u8>>,
    pending_ctrl: &mut VecDeque<Vec<u8>>,
    guest_tx: &mpsc::Sender<Vec<u8>>,
    gw_event_tx: &mpsc::Sender<GatewayEvent>,
    wake: &Arc<Notify>,
    now: SmolInstant,
) -> bool {
    let Ok(eth) = EthernetFrame::new_checked(frame_bytes) else {
        return true;
    };

    let src_mac = eth.src_addr();
    if src_mac.is_unicast() {
        *learned_guest_mac = Some(src_mac);
    }

    match eth.ethertype() {
        EthernetProtocol::Arp => {
            if let Ok(arp_pkt) = ArpPacket::new_checked(eth.payload()) {
                if let Ok(ArpRepr::EthernetIpv4 {
                    operation: ArpOperation::Reply,
                    source_hardware_addr,
                    source_protocol_addr,
                    ..
                }) = ArpRepr::parse(&arp_pkt)
                {
                    if net.in_same_subnet(source_protocol_addr)
                        && source_protocol_addr != net.gateway_ip
                    {
                        seeded_neighbors
                            .insert(source_protocol_addr, (source_hardware_addr, Instant::now()));
                    }
                    // Let smoltcp also ingest real ARP replies into its neighbor cache.
                    return false;
                }
            }
            if let Some(reply) = dhcp::maybe_handle_arp(frame_bytes, net) {
                enqueue_ctrl(reply, ctrl_tx, pending_ctrl);
            }
            true
        }
        EthernetProtocol::Ipv4 => {
            match dhcp::maybe_handle_dhcpv4(frame_bytes, net) {
                DhcpOutcome::Handled(Some(reply)) => {
                    enqueue_ctrl(reply, ctrl_tx, pending_ctrl);
                    return true;
                }
                DhcpOutcome::Handled(None) => return true,
                DhcpOutcome::NotDhcp => {}
            }

            let caps = ChecksumCapabilities::ignored();
            let Ok(ip_pkt) = Ipv4Packet::new_checked(eth.payload()) else {
                return true;
            };
            let Ok(ip) = Ipv4Repr::parse(&ip_pkt, &caps) else {
                return true;
            };

            match ip.next_header {
                IpProtocol::Udp => {
                    let Ok(udp_pkt) = UdpPacket::new_checked(ip_pkt.payload()) else {
                        return true;
                    };
                    let Ok(udp) = UdpRepr::parse(
                        &udp_pkt,
                        &IpAddress::Ipv4(ip.src_addr),
                        &IpAddress::Ipv4(ip.dst_addr),
                        &caps,
                    ) else {
                        return true;
                    };

                    // Intercept ALL UDP port 53 traffic cleanly to prevent DNS leaks.
                    if udp.dst_port == DNS_PORT {
                        handle_dns_udp(
                            src_mac,
                            net,
                            proxy_cfg,
                            ip.src_addr,
                            udp.src_port,
                            ip.dst_addr,
                            udp.dst_port,
                            udp_pkt.payload(),
                            fake_pool,
                            domain_cache,
                            dns_cache,
                            dns_cfg_epoch,
                            dns_sem,
                            inflight_dns,
                            ctrl_tx,
                            pending_ctrl,
                            gw_event_tx,
                        );
                        return true;
                    }

                    if is_blocked_destination(ip.dst_addr, net, proxy_cfg.block_lan) {
                        return true;
                    }

                    if proxy_cfg.udp_forwarding_enabled() {
                        handle_proxied_udp(
                            learned_guest_mac.unwrap_or(src_mac),
                            net,
                            proxy_cfg,
                            max_udp_sessions,
                            ip.src_addr,
                            udp.src_port,
                            ip.dst_addr,
                            udp.dst_port,
                            udp_pkt.payload(),
                            fake_pool,
                            domain_cache,
                            udp_sessions,
                            gw_event_tx,
                        );
                    }
                    true
                }
                IpProtocol::Tcp => {
                    let Ok(tcp_pkt) = TcpPacket::new_checked(ip_pkt.payload()) else {
                        return true;
                    };
                    let dport = tcp_pkt.dst_port();
                    if dport == 0 {
                        return true;
                    }

                    let allow_gateway_dns = ip.dst_addr == net.gateway_ip && dport == DNS_PORT;
                    if !allow_gateway_dns
                        && is_blocked_destination(ip.dst_addr, net, proxy_cfg.block_lan)
                    {
                        return true;
                    }

                    let tuple = TcpTuple {
                        src_ip: ip.src_addr,
                        src_port: tcp_pkt.src_port(),
                        dst_ip: ip.dst_addr,
                        dst_port: dport,
                    };

                    if !tcp_conns.contains_key(&tuple) {
                        if tcp_pkt.syn() && !tcp_pkt.ack() && !tcp_pkt.rst() {
                            if tcp_conns.len() >= max_tcp_connections {
                                let rst = build_tcp_rst_frame(
                                    net.gateway_mac,
                                    src_mac,
                                    tuple.dst_ip,
                                    tuple.dst_port,
                                    tuple.src_ip,
                                    tuple.src_port,
                                    tcp_pkt.seq_number(),
                                );
                                enqueue_ctrl(rst, ctrl_tx, pending_ctrl);
                                return true;
                            }
                            ensure_guest_neighbor_seeded(
                                ip.src_addr,
                                src_mac,
                                net,
                                device,
                                iface,
                                sockets,
                                seeded_neighbors,
                                guest_tx,
                                now,
                            );
                            if allow_gateway_dns && proxy_cfg.dns_mode == DnsMode::FakeIp {
                                spawn_local_fake_dns_tcp(tuple, sockets, tcp_conns);
                            } else {
                                let target = if allow_gateway_dns {
                                    TargetAddr::Ip(proxy_cfg.dns_upstream)
                                } else {
                                    dns::resolve_target(
                                        tuple.dst_ip,
                                        tuple.dst_port,
                                        proxy_cfg.dns_mode,
                                        fake_pool,
                                        domain_cache,
                                    )
                                };
                                spawn_tcp_connection(
                                    tuple,
                                    target,
                                    proxy_cfg,
                                    sockets,
                                    tcp_conns,
                                    wake,
                                );
                            }
                            // Pass SYN into smoltcp immediately (caller pushes & polls).
                            return false;
                        }
                        // Unmatched non-SYN packet for unknown/closed flow: drop silently.
                        return true;
                    }

                    // Active flow: pass into smoltcp!
                    false
                }
                // Kill Switch: drop ICMP, IGMP, GRE, etc.
                _ => true,
            }
        }
        // Kill Switch: drop IPv6 (0x86DD) and all non-IPv4/ARP frames.
        _ => true,
    }
}

/// Seed `smoltcp`'s neighbor cache with `(guest_ip -> guest_mac)` via a synthetic ARP Reply
/// so `smoltcp` never drops the initial `SYN-ACK` or `RST` waiting for ARP resolution.
#[allow(clippy::too_many_arguments)]
fn ensure_guest_neighbor_seeded(
    guest_ip: Ipv4Addr,
    guest_mac: EthernetAddress,
    net: &GuestNetConfig,
    device: &mut VirtualDevice,
    iface: &mut Interface,
    sockets: &mut SocketSet<'_>,
    seeded_neighbors: &mut HashMap<Ipv4Addr, (EthernetAddress, Instant)>,
    guest_tx: &mpsc::Sender<Vec<u8>>,
    now: SmolInstant,
) {
    if !guest_mac.is_unicast()
        || guest_ip.is_unspecified()
        || guest_ip == net.gateway_ip
        || !net.in_same_subnet(guest_ip)
    {
        return;
    }

    let now_wall = Instant::now();
    if let Some((mac, ts)) = seeded_neighbors.get(&guest_ip) {
        if *mac == guest_mac && now_wall.duration_since(*ts) < Duration::from_secs(30) {
            return;
        }
    }

    let arp = ArpRepr::EthernetIpv4 {
        operation: ArpOperation::Reply,
        source_hardware_addr: guest_mac,
        source_protocol_addr: guest_ip,
        target_hardware_addr: EthernetAddress(net.gateway_mac),
        target_protocol_addr: net.gateway_ip,
    };
    let eth = EthernetRepr {
        src_addr: guest_mac,
        dst_addr: EthernetAddress(net.gateway_mac),
        ethertype: EthernetProtocol::Arp,
    };

    let mut frame = device.pool.take();
    frame.resize(eth.buffer_len() + arp.buffer_len(), 0);
    let mut eth_pkt = EthernetFrame::new_unchecked(&mut frame);
    eth.emit(&mut eth_pkt);
    let mut arp_pkt = ArpPacket::new_unchecked(eth_pkt.payload_mut());
    arp.emit(&mut arp_pkt);

    device.rx_queue.push_back(frame);
    let _ = iface.poll(now, device, sockets);
    flush_device_tx(device, guest_tx);
    seeded_neighbors.insert(guest_ip, (guest_mac, now_wall));
}

/// Kill Switch destination policy:
/// - Always blocks `0.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`, multicast, reserved `>=240.0.0.0`,
///   and guest's own virtual subnet (`net.in_same_subnet`).
/// - When `block_lan == true`, also blocks RFC1918 (`10/8`, `172.16/12`, `192.168/16`) and
///   CGNAT (`100.64/10`), while preserving `198.18.0.0/15` Fake-IP targets.
pub fn is_blocked_destination(ip: Ipv4Addr, net: &GuestNetConfig, block_lan: bool) -> bool {
    let octets = ip.octets();
    if octets[0] == 0
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_loopback()
        || ip.is_link_local()
        || octets[0] >= 240
        || net.in_same_subnet(ip)
    {
        return true;
    }

    if block_lan && !FakeIpPool::is_fake_ip(ip) {
        let is_cgnat = octets[0] == 100 && (octets[1] & 0xC0) == 64;
        if ip.is_private() || is_cgnat {
            return true;
        }
    }

    false
}

/// Build an immediate TCP `RST+ACK` Ethernet frame (used when `--max-tcp` is saturated).
fn build_tcp_rst_frame(
    src_mac: [u8; 6],
    dst_mac: EthernetAddress,
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    guest_seq: TcpSeqNumber,
) -> Vec<u8> {
    let tcp_repr = TcpRepr {
        src_port,
        dst_port,
        control: TcpControl::Rst,
        seq_number: TcpSeqNumber(0),
        ack_number: Some(guest_seq + 1),
        window_len: 0,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None, None, None],
        timestamp: None,
        payload: &[],
    };
    let ip_repr = Ipv4Repr {
        src_addr: src_ip,
        dst_addr: dst_ip,
        next_header: IpProtocol::Tcp,
        payload_len: tcp_repr.header_len(),
        hop_limit: 64,
    };
    let eth_repr = EthernetRepr {
        src_addr: EthernetAddress(src_mac),
        dst_addr: dst_mac,
        ethertype: EthernetProtocol::Ipv4,
    };
    let mut frame = vec![0u8; eth_repr.buffer_len() + ip_repr.buffer_len() + tcp_repr.header_len()];
    let caps = ChecksumCapabilities::default();
    let mut eth_pkt = EthernetFrame::new_unchecked(&mut frame);
    eth_repr.emit(&mut eth_pkt);
    let mut ip_pkt = Ipv4Packet::new_unchecked(eth_pkt.payload_mut());
    ip_repr.emit(&mut ip_pkt, &caps);
    let mut tcp_pkt = TcpPacket::new_unchecked(ip_pkt.payload_mut());
    tcp_repr.emit(
        &mut tcp_pkt,
        &IpAddress::Ipv4(Ipv4Address::from(src_ip)),
        &IpAddress::Ipv4(Ipv4Address::from(dst_ip)),
        &caps,
    );
    frame
}

#[allow(clippy::too_many_arguments)]
fn handle_dns_udp(
    guest_mac: EthernetAddress,
    net: &GuestNetConfig,
    proxy_cfg: &ProxyConfig,
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    dns_payload: &[u8],
    fake_pool: &mut FakeIpPool,
    domain_cache: &mut DomainCache,
    dns_cache: &mut DnsResponseCache,
    dns_cfg_epoch: u64,
    dns_sem: &Arc<Semaphore>,
    inflight_dns: &mut HashMap<DnsQueryKey, InflightDnsEntry>,
    ctrl_tx: &mpsc::Sender<Vec<u8>>,
    pending_ctrl: &mut VecDeque<Vec<u8>>,
    gw_event_tx: &mpsc::Sender<GatewayEvent>,
) {
    match proxy_cfg.dns_mode {
        DnsMode::FakeIp => {
            if let Some(reply_payload) = fake_pool.answer_query(dns_payload) {
                if let Some(frame) = dns::build_dns_udp_reply_frame(
                    guest_mac,
                    net,
                    src_ip,
                    src_port,
                    dst_ip,
                    dst_port,
                    &reply_payload,
                ) {
                    enqueue_ctrl(frame, ctrl_tx, pending_ctrl);
                }
            }
        }
        DnsMode::ProxyTcp => {
            let Some(q) = dns::parse_dns_query(dns_payload) else {
                if let Some(formerr) = dns::build_formerr(dns_payload) {
                    if let Some(frame) = dns::build_dns_udp_reply_frame(
                        guest_mac, net, src_ip, src_port, dst_ip, dst_port, &formerr,
                    ) {
                        enqueue_ctrl(frame, ctrl_tx, pending_ctrl);
                    }
                }
                return;
            };
            if !dns::is_safe_routable_domain(&q.qname) {
                if let Some(refused) = dns::build_refused(dns_payload) {
                    if let Some(frame) = dns::build_dns_udp_reply_frame(
                        guest_mac, net, src_ip, src_port, dst_ip, dst_port, &refused,
                    ) {
                        enqueue_ctrl(frame, ctrl_tx, pending_ctrl);
                    }
                }
                return;
            }
            if let Some(cached) = dns_cache.lookup(dns_payload, Instant::now()) {
                // Keep DomainCache in sync even if an IP was previously evicted by DomainCache FIFO.
                domain_cache.record_response(&cached);
                if let Some(frame) = dns::build_dns_udp_reply_frame(
                    guest_mac, net, src_ip, src_port, dst_ip, dst_port, &cached,
                ) {
                    enqueue_ctrl(frame, ctrl_tx, pending_ctrl);
                }
                return;
            }
            let inflight_key: DnsQueryKey = (q.qname, q.qtype, q.qclass);
            if let Some(entry) = inflight_dns.get_mut(&inflight_key) {
                let is_dup_tx = entry.primary.matches_endpoint(src_ip, src_port, dns_payload)
                    || entry
                        .waiters
                        .iter()
                        .any(|w| w.matches_endpoint(src_ip, src_port, dns_payload));
                if !is_dup_tx && entry.waiters.len() < MAX_DNS_WAITERS_PER_KEY {
                    entry.waiters.push(DnsWaiter {
                        query: dns_payload.to_vec(),
                        guest_mac,
                        src_ip,
                        src_port,
                        dst_ip,
                        dst_port,
                    });
                }
                return;
            }
            let Ok(permit) = Arc::clone(dns_sem).try_acquire_owned() else {
                if let Some(servfail) = dns::build_servfail(dns_payload) {
                    if let Some(frame) = dns::build_dns_udp_reply_frame(
                        guest_mac, net, src_ip, src_port, dst_ip, dst_port, &servfail,
                    ) {
                        enqueue_ctrl(frame, ctrl_tx, pending_ctrl);
                    }
                }
                return;
            };
            let query = dns_payload.to_vec();
            inflight_dns.insert(
                inflight_key.clone(),
                InflightDnsEntry {
                    primary: DnsWaiter {
                        query: query.clone(),
                        guest_mac,
                        src_ip,
                        src_port,
                        dst_ip,
                        dst_port,
                    },
                    waiters: Vec::new(),
                },
            );
            let cfg = proxy_cfg.clone();
            let net_cloned = net.clone();
            let tx = gw_event_tx.clone();
            tokio::spawn(async move {
                let _permit = permit;
                match dns::resolve_dns_via_proxy(&query, &cfg).await {
                    Ok(reply) => {
                        let udp_payload = if reply.len() > dns::MAX_UDP_DNS_REPLY_LEN {
                            dns::build_truncated_reply(&reply)
                                .or_else(|| dns::build_servfail(&query))
                        } else {
                            Some(reply.clone())
                        };
                        if let Some(payload) = udp_payload {
                            if let Some(frame) = dns::build_dns_udp_reply_frame(
                                guest_mac, &net_cloned, src_ip, src_port, dst_ip, dst_port, &payload,
                            ) {
                                let _ = tx
                                    .send(GatewayEvent::DnsReply {
                                        key: inflight_key,
                                        epoch: dns_cfg_epoch,
                                        raw_dns: Some(reply),
                                        frame,
                                    })
                                    .await;
                                return;
                            }
                        }
                        let _ = tx
                            .send(GatewayEvent::DnsDone {
                                key: inflight_key,
                                epoch: dns_cfg_epoch,
                            })
                            .await;
                    }
                    Err(_) => {
                        if let Some(servfail) = dns::build_servfail(&query) {
                            if let Some(frame) = dns::build_dns_udp_reply_frame(
                                guest_mac,
                                &net_cloned,
                                src_ip,
                                src_port,
                                dst_ip,
                                dst_port,
                                &servfail,
                            ) {
                                let _ = tx
                                    .send(GatewayEvent::DnsReply {
                                        key: inflight_key,
                                        epoch: dns_cfg_epoch,
                                        raw_dns: None,
                                        frame,
                                    })
                                    .await;
                                return;
                            }
                        }
                        let _ = tx
                            .send(GatewayEvent::DnsDone {
                                key: inflight_key,
                                epoch: dns_cfg_epoch,
                            })
                            .await;
                    }
                }
            });
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_proxied_udp(
    guest_mac: EthernetAddress,
    net: &GuestNetConfig,
    proxy_cfg: &ProxyConfig,
    max_udp_sessions: usize,
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
    fake_pool: &FakeIpPool,
    domain_cache: &DomainCache,
    udp_sessions: &mut HashMap<UdpSessionKey, UdpSessionHandle>,
    gw_event_tx: &mpsc::Sender<GatewayEvent>,
) {
    if max_udp_sessions == 0 {
        return;
    }
    let key = (src_ip, src_port, dst_ip);
    let is_fake_target = FakeIpPool::is_fake_ip(dst_ip);

    if let Some(sess) = udp_sessions.get_mut(&key) {
        sess.last_active = Instant::now();
        let target = if let Some(ref dom) = sess.pinned_domain {
            TargetAddr::Domain(dom.clone(), dst_port)
        } else {
            dns::resolve_target(dst_ip, dst_port, proxy_cfg.dns_mode, fake_pool, domain_cache)
        };
        let _ = sess.tx.try_send((target, payload.to_vec()));
        return;
    }

    let target = dns::resolve_target(dst_ip, dst_port, proxy_cfg.dns_mode, fake_pool, domain_cache);
    let pinned_domain = match &target {
        TargetAddr::Domain(dom, _) => Some(dom.clone()),
        TargetAddr::Ip(_) => None,
    };

    if udp_sessions.len() >= max_udp_sessions {
        if let Some(oldest_key) = udp_sessions
            .iter()
            .min_by_key(|(_, s)| s.last_active)
            .map(|(k, _)| *k)
        {
            if let Some(removed) = udp_sessions.remove(&oldest_key) {
                removed.task.abort();
            }
        }
    }

    let (tx, mut rx) = mpsc::channel::<(TargetAddr, Vec<u8>)>(64);
    let _ = tx.try_send((target, payload.to_vec()));

    let cfg = proxy_cfg.clone();
    let gw_mac = net.gateway_mac;
    let reply_tx = gw_event_tx.clone();
    let original_dst_ip = dst_ip;

    let task = tokio::spawn(async move {
        let Ok(session) = open_udp_via_proxy(&cfg).await else {
            let _ = reply_tx.send(GatewayEvent::UdpSessionClosed(key)).await;
            return;
        };

        let mut recv_buf = vec![0u8; MAX_ETH_FRAME_LEN];
        loop {
            tokio::select! {
                biased;
                outgoing = rx.recv() => {
                    match outgoing {
                        Some((dst, data)) => {
                            if session.send_to(&dst, &data).await.is_err() {
                                break;
                            }
                        }
                        None => break,
                    }
                }
                incoming = session.recv_from(&mut recv_buf) => {
                    match incoming {
                        Ok((remote_src, len)) => {
                            let spoof_src_ip = if is_fake_target {
                                original_dst_ip
                            } else {
                                match remote_src {
                                    TargetAddr::Ip(std::net::SocketAddr::V4(v4)) => *v4.ip(),
                                    _ => original_dst_ip,
                                }
                            };
                            let remote_port = remote_src.port();
                            if let Some(frame) = dns::build_udp_reply_frame(
                                gw_mac,
                                guest_mac,
                                spoof_src_ip,
                                remote_port,
                                src_ip,
                                src_port,
                                &recv_buf[..len],
                            ) {
                                if reply_tx.send(GatewayEvent::GuestFrame(frame)).await.is_err() {
                                    break;
                                }
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
        }
        let _ = reply_tx.send(GatewayEvent::UdpSessionClosed(key)).await;
    });

    udp_sessions.insert(
        key,
        UdpSessionHandle {
            tx,
            last_active: Instant::now(),
            pinned_domain,
            task,
        },
    );
}

fn create_listening_tcp_socket<'a>(tuple: TcpTuple) -> Option<tcp::Socket<'a>> {
    let rx_buf = SocketBuffer::new(vec![0u8; TCP_RX_BUF_BYTES]);
    let tx_buf = SocketBuffer::new(vec![0u8; TCP_TX_BUF_BYTES]);
    let mut socket = tcp::Socket::new(rx_buf, tx_buf);
    socket.set_nagle_enabled(false);
    socket.set_ack_delay(None);
    socket.set_keep_alive(Some(SmolDuration::from_secs(45)));
    socket.set_timeout(Some(SmolDuration::from_secs(90)));
    socket
        .listen(IpListenEndpoint {
            addr: Some(IpAddress::Ipv4(Ipv4Address::from(tuple.dst_ip))),
            port: tuple.dst_port,
        })
        .ok()?;
    Some(socket)
}

fn spawn_local_fake_dns_tcp(
    tuple: TcpTuple,
    sockets: &mut SocketSet<'_>,
    tcp_conns: &mut HashMap<TcpTuple, TcpConnEntry>,
) {
    let Some(socket) = create_listening_tcp_socket(tuple) else {
        return;
    };
    let handle = sockets.add(socket);
    let now = Instant::now();
    tcp_conns.insert(
        tuple,
        TcpConnEntry {
            handle,
            kind: TcpKind::LocalFakeDns {
                rx_buf: Vec::with_capacity(256),
                tx_queue: VecDeque::new(),
                guest_eof: false,
            },
            pending_to_guest: None,
            closed_issued: false,
            last_state: TcpState::Listen,
            last_state_change: now,
            last_activity: now,
        },
    );
}

fn spawn_tcp_connection(
    tuple: TcpTuple,
    target: TargetAddr,
    proxy_cfg: &ProxyConfig,
    sockets: &mut SocketSet<'_>,
    tcp_conns: &mut HashMap<TcpTuple, TcpConnEntry>,
    wake: &Arc<Notify>,
) {
    let Some(socket) = create_listening_tcp_socket(tuple) else {
        return;
    };
    let handle = sockets.add(socket);
    let (to_proxy_tx, to_proxy_rx) = mpsc::channel::<Vec<u8>>(RELAY_CHANNEL_CHUNKS);
    let (from_proxy_tx, from_proxy_rx) = mpsc::channel::<ProxyToEngine>(RELAY_CHANNEL_CHUNKS);

    let cfg = proxy_cfg.clone();
    let wake_cloned = Arc::clone(wake);

    let relay_task = tokio::spawn(async move {
        run_tcp_proxy_relay(cfg, target, to_proxy_rx, from_proxy_tx, wake_cloned).await;
    });

    let now = Instant::now();
    tcp_conns.insert(
        tuple,
        TcpConnEntry {
            handle,
            kind: TcpKind::Proxy {
                to_proxy_tx: Some(to_proxy_tx),
                from_proxy_rx,
                proxy_eof: false,
                relay_task,
            },
            pending_to_guest: None,
            closed_issued: false,
            last_state: TcpState::Listen,
            last_state_change: now,
            last_activity: now,
        },
    );
}

async fn run_tcp_proxy_relay(
    cfg: ProxyConfig,
    target: TargetAddr,
    mut to_proxy_rx: mpsc::Receiver<Vec<u8>>,
    from_proxy_tx: mpsc::Sender<ProxyToEngine>,
    wake: Arc<Notify>,
) {
    let stream = match connect_via_proxy(&cfg, &target).await {
        Ok(s) => s,
        Err(_) => {
            let _ = from_proxy_tx.send(ProxyToEngine::Abort).await;
            wake.notify_one();
            return;
        }
    };

    let (mut reader, mut writer) = tokio::io::split(stream);

    let wake_read = Arc::clone(&wake);
    let up_to_guest = async move {
        let mut buf = vec![0u8; RELAY_CHUNK_BYTES];
        loop {
            match reader.read(&mut buf).await {
                Ok(0) => {
                    let _ = from_proxy_tx.send(ProxyToEngine::Eof).await;
                    wake_read.notify_one();
                    break;
                }
                Ok(n) => {
                    if from_proxy_tx
                        .send(ProxyToEngine::Data(buf[..n].to_vec()))
                        .await
                        .is_err()
                    {
                        break;
                    }
                    wake_read.notify_one();
                }
                Err(_) => {
                    let _ = from_proxy_tx.send(ProxyToEngine::Abort).await;
                    wake_read.notify_one();
                    break;
                }
            }
        }
    };

    let guest_to_up = async move {
        while let Some(chunk) = to_proxy_rx.recv().await {
            // Notify engine so it can drain more from smoltcp rx_buffer if it was backpressured.
            wake.notify_one();
            if writer.write_all(&chunk).await.is_err() {
                break;
            }
        }
        let _ = writer.shutdown().await;
    };

    let _ = tokio::join!(up_to_guest, guest_to_up);
}

fn pump_tcp_connections(
    sockets: &mut SocketSet<'_>,
    tcp_conns: &mut HashMap<TcpTuple, TcpConnEntry>,
    fake_pool: &mut FakeIpPool,
    wake: &Arc<Notify>,
) {
    let now = Instant::now();
    for entry in tcp_conns.values_mut() {
        let socket = sockets.get_mut::<tcp::Socket>(entry.handle);
        let state = socket.state();
        if state != entry.last_state {
            entry.last_state = state;
            entry.last_state_change = now;
            entry.last_activity = now;
        }

        let mut made_progress = drain_pending_to_guest(socket, &mut entry.pending_to_guest);

        match &mut entry.kind {
            TcpKind::Proxy {
                to_proxy_tx,
                from_proxy_rx,
                proxy_eof,
                relay_task,
            } => {
                let mut abort_socket = false;

                while !abort_socket
                    && !*proxy_eof
                    && entry.pending_to_guest.is_none()
                    && socket.can_send()
                {
                    match from_proxy_rx.try_recv() {
                        Ok(ProxyToEngine::Data(buf)) => {
                            made_progress = true;
                            match socket.send_slice(&buf) {
                                Ok(sent) => {
                                    if sent < buf.len() {
                                        entry.pending_to_guest = Some((buf, sent));
                                    } else {
                                        wake.notify_one();
                                    }
                                }
                                Err(_) => abort_socket = true,
                            }
                        }
                        Ok(ProxyToEngine::Eof) | Err(mpsc::error::TryRecvError::Disconnected) => {
                            *proxy_eof = true;
                            made_progress = true;
                            break;
                        }
                        Ok(ProxyToEngine::Abort) => {
                            abort_socket = true;
                            break;
                        }
                        Err(mpsc::error::TryRecvError::Empty) => break,
                    }
                }

                // Catch immediate Abort or early Eof even before handshake completes (`SynReceived`).
                if !abort_socket && !*proxy_eof && entry.pending_to_guest.is_none() {
                    if let Ok(ev) = from_proxy_rx.try_recv() {
                        made_progress = true;
                        match ev {
                            ProxyToEngine::Data(buf) => {
                                entry.pending_to_guest = Some((buf, 0));
                            }
                            ProxyToEngine::Eof => *proxy_eof = true,
                            ProxyToEngine::Abort => abort_socket = true,
                        }
                    }
                }

                if !abort_socket
                    && *proxy_eof
                    && entry.pending_to_guest.is_none()
                    && !entry.closed_issued
                    && socket.may_send()
                {
                    socket.close();
                    entry.closed_issued = true;
                    made_progress = true;
                }

                if abort_socket {
                    socket.abort();
                    to_proxy_tx.take();
                    relay_task.abort();
                    continue;
                }

                if to_proxy_tx.is_some() {
                    while socket.can_recv() {
                        let Some(tx) = to_proxy_tx.as_ref() else {
                            break;
                        };
                        if tx.capacity() == 0 {
                            // Apply TCP receive window backpressure by leaving data in smoltcp.
                            break;
                        }

                        let mut pulled: Option<Vec<u8>> = None;
                        let recv_res = socket.recv(|slice| {
                            let take = slice.len().min(RELAY_CHUNK_BYTES);
                            if take > 0 {
                                pulled = Some(slice[..take].to_vec());
                            }
                            (take, ())
                        });

                        match recv_res {
                            Ok(()) => {
                                if let Some(chunk) = pulled {
                                    made_progress = true;
                                    if let Some(tx) = to_proxy_tx.as_ref() {
                                        if tx.try_send(chunk).is_err() {
                                            to_proxy_tx.take();
                                            socket.abort();
                                            break;
                                        }
                                    }
                                } else {
                                    break;
                                }
                            }
                            Err(tcp::RecvError::Finished) => {
                                to_proxy_tx.take();
                                made_progress = true;
                                break;
                            }
                            Err(tcp::RecvError::InvalidState) => break,
                        }
                    }

                    // Propagate guest TCP FIN to upstream proxy ONLY once the guest's send half
                    // has closed (never treat pre-handshake `SynReceived` as FIN).
                    if guest_half_closed(socket.state()) && !socket.can_recv() {
                        to_proxy_tx.take();
                    }
                }
            }
            TcpKind::LocalFakeDns {
                rx_buf,
                tx_queue,
                guest_eof,
            } => {
                while socket.can_recv()
                    && rx_buf.len() < MAX_LOCAL_TCP_DNS_BUF
                    && tx_queue.len() < MAX_LOCAL_TCP_DNS_TX_QUEUE
                {
                    let room = MAX_LOCAL_TCP_DNS_BUF - rx_buf.len();
                    let recv_res = socket.recv(|slice| {
                        let take = slice.len().min(room);
                        if take > 0 {
                            rx_buf.extend_from_slice(&slice[..take]);
                        }
                        (take, ())
                    });
                    match recv_res {
                        Ok(()) => {
                            made_progress = true;
                        }
                        Err(tcp::RecvError::Finished) => {
                            *guest_eof = true;
                            made_progress = true;
                            break;
                        }
                        Err(tcp::RecvError::InvalidState) => break,
                    }
                }

                let mut protocol_error = false;
                while rx_buf.len() >= 2 && tx_queue.len() < MAX_LOCAL_TCP_DNS_TX_QUEUE {
                    let qlen = u16::from_be_bytes([rx_buf[0], rx_buf[1]]) as usize;
                    if qlen < 12 || qlen > MAX_LOCAL_TCP_DNS_BUF - 2 {
                        protocol_error = true;
                        break;
                    }
                    if rx_buf.len() < 2 + qlen {
                        break;
                    }
                    let reply = fake_pool
                        .answer_query(&rx_buf[2..2 + qlen])
                        .or_else(|| dns::build_servfail(&rx_buf[2..2 + qlen]));
                    rx_buf.drain(..2 + qlen);
                    if let Some(body) = reply {
                        if body.len() <= u16::MAX as usize {
                            let mut framed = Vec::with_capacity(2 + body.len());
                            framed.extend_from_slice(&(body.len() as u16).to_be_bytes());
                            framed.extend_from_slice(&body);
                            tx_queue.push_back(framed);
                            made_progress = true;
                        }
                    }
                }

                if protocol_error {
                    socket.abort();
                    continue;
                }

                while entry.pending_to_guest.is_none() && socket.can_send() {
                    let Some(msg) = tx_queue.pop_front() else {
                        break;
                    };
                    entry.pending_to_guest = Some((msg, 0));
                    if drain_pending_to_guest(socket, &mut entry.pending_to_guest) {
                        made_progress = true;
                    }
                }

                if guest_half_closed(socket.state()) && !socket.can_recv() {
                    *guest_eof = true;
                }
                if *guest_eof
                    && tx_queue.is_empty()
                    && entry.pending_to_guest.is_none()
                    && !entry.closed_issued
                    && socket.may_send()
                {
                    socket.close();
                    entry.closed_issued = true;
                    made_progress = true;
                }
            }
        }

        if entry.pending_to_guest.is_none() {
            // Wake downstream relay only when pending buffer drained cleanly.
            let _ = wake;
        }
        if made_progress {
            entry.last_activity = now;
        }
    }
}

fn drain_pending_to_guest(
    socket: &mut tcp::Socket<'_>,
    pending: &mut Option<(Vec<u8>, usize)>,
) -> bool {
    let Some((buf, mut offset)) = pending.take() else {
        return false;
    };
    if !socket.can_send() {
        *pending = Some((buf, offset));
        return false;
    }
    match socket.send_slice(&buf[offset..]) {
        Ok(sent) => {
            offset += sent;
            if offset < buf.len() {
                *pending = Some((buf, offset));
            }
            sent > 0
        }
        Err(_) => {
            socket.abort();
            false
        }
    }
}

#[inline]
fn guest_half_closed(state: TcpState) -> bool {
    matches!(
        state,
        TcpState::CloseWait
            | TcpState::Closing
            | TcpState::LastAck
            | TcpState::TimeWait
            | TcpState::Closed
    )
}

fn cleanup_tcp_connections(
    sockets: &mut SocketSet<'_>,
    tcp_conns: &mut HashMap<TcpTuple, TcpConnEntry>,
    idle_timeout_secs: u64,
) -> bool {
    let now = Instant::now();
    let idle_limit = (idle_timeout_secs > 0).then(|| Duration::from_secs(idle_timeout_secs));
    let mut to_remove = Vec::new();
    let mut aborted_any = false;

    for (tuple, entry) in tcp_conns.iter_mut() {
        let socket = sockets.get_mut::<tcp::Socket>(entry.handle);
        let state = socket.state();
        if state == TcpState::Closed {
            to_remove.push(*tuple);
            continue;
        }

        if state != entry.last_state {
            entry.last_state = state;
            entry.last_state_change = now;
        }

        let stuck_transitional = matches!(
            state,
            TcpState::SynReceived
                | TcpState::FinWait1
                | TcpState::FinWait2
                | TcpState::Closing
                | TcpState::LastAck
        ) && now.duration_since(entry.last_state_change)
            >= STUCK_TCP_STATE_TIMEOUT;

        let idle_expired = idle_limit
            .is_some_and(|limit| now.duration_since(entry.last_activity) >= limit);

        if stuck_transitional || idle_expired {
            socket.abort();
            entry.shutdown_relay();
            aborted_any = true;
        }
    }

    for tuple in to_remove {
        if let Some(mut entry) = tcp_conns.remove(&tuple) {
            entry.shutdown_relay();
            sockets.remove(entry.handle);
        }
    }
    aborted_any
}

fn cleanup_idle_udp(udp_sessions: &mut HashMap<UdpSessionKey, UdpSessionHandle>) {
    let now = Instant::now();
    udp_sessions.retain(|_, sess| {
        let alive = now.duration_since(sess.last_active) < UDP_SESSION_IDLE_TIMEOUT;
        if !alive {
            sess.task.abort();
        }
        alive
    });
}

#[allow(clippy::too_many_arguments)]
fn reset_all_proxied_connections(
    device: &mut VirtualDevice,
    iface: &mut Interface,
    sockets: &mut SocketSet<'_>,
    tcp_conns: &mut HashMap<TcpTuple, TcpConnEntry>,
    udp_sessions: &mut HashMap<UdpSessionKey, UdpSessionHandle>,
    guest_tx: &mpsc::Sender<Vec<u8>>,
    now: SmolInstant,
) {
    for (_, entry) in tcp_conns.iter_mut() {
        sockets.get_mut::<tcp::Socket>(entry.handle).abort();
    }
    // Emit RST frames before tearing down SocketHandles so guest fails fast.
    let _ = iface.poll(now, device, sockets);
    flush_device_tx(device, guest_tx);

    for (_, mut entry) in tcp_conns.drain() {
        entry.shutdown_relay();
        sockets.remove(entry.handle);
    }
    for (_, sess) in udp_sessions.drain() {
        sess.task.abort();
    }
}

fn flush_device_tx(device: &mut VirtualDevice, guest_tx: &mpsc::Sender<Vec<u8>>) {
    while let Some(frame) = device.tx_queue.pop_front() {
        let _ = guest_tx.try_send(frame);
    }
}

#[inline]
fn smol_now(start: Instant) -> SmolInstant {
    SmolInstant::from_millis(start.elapsed().as_millis() as i64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_pool_recycles_standard_frames_and_drops_oversized() {
        let pool = FramePool::new(4, 2048);
        let mut buf = pool.take();
        assert!(buf.capacity() >= 2048);
        buf.extend_from_slice(&[1, 2, 3]);
        pool.recycle(buf);

        let reused = pool.take();
        assert!(reused.is_empty());

        let huge = Vec::with_capacity(65_536);
        pool.recycle(huge);
        assert!(pool.inner.lock().unwrap().is_empty());
    }

    #[test]
    fn kill_switch_blocks_local_loopback_linklocal_multicast_same_subnet_and_lan() {
        let net = GuestNetConfig::default();
        for block_lan in [true, false] {
            assert!(is_blocked_destination(Ipv4Addr::UNSPECIFIED, &net, block_lan));
            assert!(is_blocked_destination(Ipv4Addr::LOCALHOST, &net, block_lan));
            assert!(is_blocked_destination(
                Ipv4Addr::new(169, 254, 169, 254),
                &net,
                block_lan
            ));
            assert!(is_blocked_destination(
                Ipv4Addr::new(224, 0, 0, 251),
                &net,
                block_lan
            ));
            assert!(is_blocked_destination(Ipv4Addr::BROADCAST, &net, block_lan));
            assert!(is_blocked_destination(Ipv4Addr::new(10, 77, 0, 1), &net, block_lan));
            assert!(is_blocked_destination(Ipv4Addr::new(10, 77, 0, 99), &net, block_lan));

            // External unicast & Fake-IP 198.18.0.0/15 remain routable.
            assert!(!is_blocked_destination(Ipv4Addr::new(1, 1, 1, 1), &net, block_lan));
            assert!(!is_blocked_destination(Ipv4Addr::new(198, 18, 0, 2), &net, block_lan));
        }

        // RFC1918 & CGNAT ranges are blocked when `block_lan == true` and allowed when false.
        for lan_ip in [
            Ipv4Addr::new(10, 0, 2, 15),
            Ipv4Addr::new(192, 168, 1, 1),
            Ipv4Addr::new(172, 16, 0, 5),
            Ipv4Addr::new(100, 64, 0, 1),
        ] {
            assert!(is_blocked_destination(lan_ip, &net, true));
            assert!(!is_blocked_destination(lan_ip, &net, false));
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn udp_session_pins_fake_ip_domain_across_pool_eviction() {
        let mut fake_pool = FakeIpPool::new(32);
        let domain_cache = DomainCache::new(32);
        let fake_ip = fake_pool.allocate("quic.example.com");

        let mut udp_sessions: HashMap<UdpSessionKey, UdpSessionHandle> = HashMap::new();
        let (gw_tx, _gw_rx) = mpsc::channel(8);
        let net = GuestNetConfig::default();
        // Force ProxyProtocol::Http so spawned task exits immediately without network I/O;
        // we inspect the channel by replacing tx with a test probe after creation.
        let mut proxy_cfg = ProxyConfig::default();
        proxy_cfg.dns_mode = DnsMode::FakeIp;

        handle_proxied_udp(
            EthernetAddress([0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc]),
            &net,
            &proxy_cfg,
            8,
            Ipv4Addr::new(10, 77, 0, 2),
            55000,
            fake_ip,
            443,
            b"hello",
            &fake_pool,
            &domain_cache,
            &mut udp_sessions,
            &gw_tx,
        );

        let key = (Ipv4Addr::new(10, 77, 0, 2), 55000, fake_ip);
        let (probe_tx, mut probe_rx) = mpsc::channel(8);
        {
            let sess = udp_sessions.get_mut(&key).expect("udp session created");
            assert_eq!(sess.pinned_domain.as_deref(), Some("quic.example.com"));
            sess.tx = probe_tx;
        }

        // Evict all entries including fake_ip from fake_pool.
        for i in 0..64 {
            fake_pool.allocate(&format!("churn-{i}.example.net"));
        }
        assert_eq!(fake_pool.lookup(fake_ip), None);

        handle_proxied_udp(
            EthernetAddress([0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc]),
            &net,
            &proxy_cfg,
            8,
            Ipv4Addr::new(10, 77, 0, 2),
            55000,
            fake_ip,
            443,
            b"packet2",
            &fake_pool,
            &domain_cache,
            &mut udp_sessions,
            &gw_tx,
        );

        let (sent_target, sent_payload) = probe_rx.recv().await.expect("pinned target sent");
        assert_eq!(
            sent_target,
            TargetAddr::Domain("quic.example.com".to_string(), 443)
        );
        assert_eq!(sent_payload, b"packet2");

        for (_, sess) in udp_sessions.drain() {
            sess.task.abort();
        }
    }

    #[test]
    fn local_fake_dns_caps_tx_queue_under_query_flood() {
        let tuple = TcpTuple {
            src_ip: Ipv4Addr::new(10, 77, 0, 2),
            src_port: 54000,
            dst_ip: Ipv4Addr::new(10, 77, 0, 1),
            dst_port: DNS_PORT,
        };
        let mut sockets = SocketSet::new(vec![]);
        let mut tcp_conns = HashMap::new();
        spawn_local_fake_dns_tcp(tuple, &mut sockets, &mut tcp_conns);

        // Build > MAX_LOCAL_TCP_DNS_TX_QUEUE minimal valid 12-byte+question queries.
        let mut query = Vec::new();
        query.extend_from_slice(&0x1234u16.to_be_bytes());
        query.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        query.extend_from_slice(&[7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0]);
        query.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);

        let mut flood = Vec::new();
        for _ in 0..(MAX_LOCAL_TCP_DNS_TX_QUEUE + 16) {
            flood.extend_from_slice(&(query.len() as u16).to_be_bytes());
            flood.extend_from_slice(&query);
        }

        if let TcpKind::LocalFakeDns { rx_buf, .. } = &mut tcp_conns.get_mut(&tuple).unwrap().kind {
            *rx_buf = flood;
        }
        let mut fake_pool = FakeIpPool::new(32);
        let wake = Arc::new(Notify::new());
        pump_tcp_connections(&mut sockets, &mut tcp_conns, &mut fake_pool, &wake);

        if let TcpKind::LocalFakeDns {
            rx_buf, tx_queue, ..
        } = &tcp_conns.get_mut(&tuple).unwrap().kind
        {
            assert_eq!(tx_queue.len(), MAX_LOCAL_TCP_DNS_TX_QUEUE);
            assert!(
                !rx_buf.is_empty(),
                "excess queries must stay buffered rather than growing tx_queue past cap"
            );
        } else {
            panic!("expected LocalFakeDns");
        }
    }

    fn build_test_dns_query(id: u16, domain: &str) -> Vec<u8> {
        let mut q = Vec::new();
        q.extend_from_slice(&id.to_be_bytes());
        q.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        for label in domain.split('.') {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&dns::QTYPE_A.to_be_bytes());
        q.extend_from_slice(&dns::QCLASS_IN.to_be_bytes());
        q
    }

    #[test]
    fn proxy_tcp_dns_refuses_blocked_domains_rejects_malformed_and_syncs_domain_cache() {
        let net = GuestNetConfig::default();
        let proxy_cfg = ProxyConfig::default();
        let guest_mac = EthernetAddress([0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc]);
        let mut fake_pool = FakeIpPool::new(32);
        let mut domain_cache = DomainCache::new(16);
        let mut dns_cache = DnsResponseCache::new(32);
        let dns_sem = Arc::new(Semaphore::new(4));
        let mut inflight_dns = HashMap::new();
        let (ctrl_tx, mut ctrl_rx) = mpsc::channel(16);
        let mut pending_ctrl = VecDeque::new();
        let (gw_tx, _gw_rx) = mpsc::channel(16);

        // 1. Blocked local name gets immediate REFUSED without consuming an upstream permit.
        let q_local = build_test_dns_query(0x1111, "localhost");
        handle_dns_udp(
            guest_mac,
            &net,
            &proxy_cfg,
            Ipv4Addr::new(10, 77, 0, 2),
            53001,
            Ipv4Addr::new(1, 1, 1, 1),
            DNS_PORT,
            &q_local,
            &mut fake_pool,
            &mut domain_cache,
            &mut dns_cache,
            0,
            &dns_sem,
            &mut inflight_dns,
            &ctrl_tx,
            &mut pending_ctrl,
            &gw_tx,
        );
        assert_eq!(dns_sem.available_permits(), 4);
        assert!(inflight_dns.is_empty());
        let refused_frame = ctrl_rx.try_recv().expect("immediate REFUSED reply");
        assert_eq!(refused_frame[14 + 20 + 8 + 3] & 0x0F, 5);

        // 2. Malformed DNS query (QDCOUNT=0) gets local FORMERR without hitting upstream proxy.
        let bad_q = [0x33u8, 0x44, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        handle_dns_udp(
            guest_mac,
            &net,
            &proxy_cfg,
            Ipv4Addr::new(10, 77, 0, 2),
            53003,
            Ipv4Addr::new(1, 1, 1, 1),
            DNS_PORT,
            &bad_q,
            &mut fake_pool,
            &mut domain_cache,
            &mut dns_cache,
            0,
            &dns_sem,
            &mut inflight_dns,
            &ctrl_tx,
            &mut pending_ctrl,
            &gw_tx,
        );
        assert_eq!(dns_sem.available_permits(), 4);
        let formerr_frame = ctrl_rx.try_recv().expect("immediate FORMERR reply");
        assert_eq!(formerr_frame[14 + 20 + 8 + 3] & 0x0F, 1);

        // 3. Cache hit answers with caller TX ID and repopulates evicted DomainCache entry.
        let seed_q = build_test_dns_query(0x9999, "cached.example.com");
        let seed_resp =
            dns::build_ip_reply(&seed_q, Ipv4Addr::new(93, 184, 216, 34), 60).unwrap();
        dns_cache.insert(&seed_resp, Instant::now());
        assert_eq!(domain_cache.get(Ipv4Addr::new(93, 184, 216, 34)), None);

        let q_cached = build_test_dns_query(0x2222, "CACHED.Example.COM");
        handle_dns_udp(
            guest_mac,
            &net,
            &proxy_cfg,
            Ipv4Addr::new(10, 77, 0, 2),
            53002,
            Ipv4Addr::new(1, 1, 1, 1),
            DNS_PORT,
            &q_cached,
            &mut fake_pool,
            &mut domain_cache,
            &mut dns_cache,
            0,
            &dns_sem,
            &mut inflight_dns,
            &ctrl_tx,
            &mut pending_ctrl,
            &gw_tx,
        );
        assert_eq!(dns_sem.available_permits(), 4);
        let hit_frame = ctrl_rx.try_recv().expect("immediate cached DNS reply");
        let dns_off = 14 + 20 + 8;
        assert_eq!(&hit_frame[dns_off..dns_off + 2], &0x2222u16.to_be_bytes());
        assert_eq!(hit_frame[dns_off + 3] & 0x0F, 0);
        assert_eq!(
            domain_cache.get(Ipv4Addr::new(93, 184, 216, 34)),
            Some("cached.example.com")
        );
    }

    #[tokio::test]
    async fn proxy_tcp_dns_coalesces_queries_dedups_primary_retry_and_isolates_epochs() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let net = GuestNetConfig::default();
        let mut proxy_cfg = ProxyConfig::default();
        proxy_cfg.host = "127.0.0.1".to_string();
        proxy_cfg.port = addr.port();
        proxy_cfg.connect_timeout_ms = 500;

        let guest_mac = EthernetAddress([0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc]);
        let mut fake_pool = FakeIpPool::new(32);
        let mut domain_cache = DomainCache::new(32);
        let mut dns_cache = DnsResponseCache::new(32);
        let dns_sem = Arc::new(Semaphore::new(4));
        let mut inflight_dns = HashMap::new();
        let mut udp_sessions = HashMap::new();
        let (ctrl_tx, mut ctrl_rx) = mpsc::channel(16);
        let mut pending_ctrl = VecDeque::new();
        let (gw_tx, _gw_rx) = mpsc::channel(16);
        let (guest_tx, _guest_rx) = mpsc::channel(16);

        let q1 = build_test_dns_query(0x1001, "coalesce.example.com");
        let q2 = build_test_dns_query(0x1002, "Coalesce.Example.COM");

        // Primary query, exact retry of primary (must dedup), and second TX ID (must coalesce).
        for (port, q) in [(53011u16, &q1), (53011u16, &q1), (53012u16, &q2)] {
            handle_dns_udp(
                guest_mac,
                &net,
                &proxy_cfg,
                Ipv4Addr::new(10, 77, 0, 2),
                port,
                Ipv4Addr::new(1, 1, 1, 1),
                DNS_PORT,
                q,
                &mut fake_pool,
                &mut domain_cache,
                &mut dns_cache,
                1,
                &dns_sem,
                &mut inflight_dns,
                &ctrl_tx,
                &mut pending_ctrl,
                &gw_tx,
            );
        }

        // Only ONE upstream DNS task should be spawned, while only q2 waits (q1 retry was deduped).
        assert_eq!(dns_sem.available_permits(), 3);
        let key: DnsQueryKey = ("coalesce.example.com".to_string(), dns::QTYPE_A, dns::QCLASS_IN);
        assert_eq!(inflight_dns.get(&key).map(|e| e.waiters.len()), Some(1));

        // Stale epoch=0 reply/done must NOT evict epoch=1 waiters or pollute caches.
        let stale_resp = dns::build_ip_reply(&q1, Ipv4Addr::new(203, 0, 113, 9), 60).unwrap();
        let stale_frame = dns::build_dns_udp_reply_frame(
            guest_mac,
            &net,
            Ipv4Addr::new(10, 77, 0, 2),
            53011,
            Ipv4Addr::new(1, 1, 1, 1),
            DNS_PORT,
            &stale_resp,
        )
        .unwrap();
        handle_gateway_event(
            GatewayEvent::DnsReply {
                key: key.clone(),
                epoch: 0,
                raw_dns: Some(stale_resp),
                frame: stale_frame,
            },
            1,
            &mut domain_cache,
            &mut dns_cache,
            &mut inflight_dns,
            &mut udp_sessions,
            &net,
            &ctrl_tx,
            &mut pending_ctrl,
            &guest_tx,
        );
        handle_gateway_event(
            GatewayEvent::DnsDone {
                key: key.clone(),
                epoch: 0,
            },
            1,
            &mut domain_cache,
            &mut dns_cache,
            &mut inflight_dns,
            &mut udp_sessions,
            &net,
            &ctrl_tx,
            &mut pending_ctrl,
            &guest_tx,
        );
        assert!(ctrl_rx.try_recv().is_err());
        assert_eq!(inflight_dns.get(&key).map(|e| e.waiters.len()), Some(1));

        let raw_resp = dns::build_ip_reply(&q1, Ipv4Addr::new(198, 51, 100, 7), 45).unwrap();
        let primary_frame = dns::build_dns_udp_reply_frame(
            guest_mac,
            &net,
            Ipv4Addr::new(10, 77, 0, 2),
            53011,
            Ipv4Addr::new(1, 1, 1, 1),
            DNS_PORT,
            &raw_resp,
        )
        .unwrap();

        handle_gateway_event(
            GatewayEvent::DnsReply {
                key: key.clone(),
                epoch: 1,
                raw_dns: Some(raw_resp),
                frame: primary_frame,
            },
            1,
            &mut domain_cache,
            &mut dns_cache,
            &mut inflight_dns,
            &mut udp_sessions,
            &net,
            &ctrl_tx,
            &mut pending_ctrl,
            &guest_tx,
        );

        assert!(!inflight_dns.contains_key(&key));
        let dns_off = 14 + 20 + 8;
        let f1 = ctrl_rx.try_recv().expect("primary DNS reply");
        let f2 = ctrl_rx.try_recv().expect("coalesced waiter DNS reply");
        assert!(ctrl_rx.try_recv().is_err(), "exact primary retry must not duplicate reply");
        assert_eq!(&f1[dns_off..dns_off + 2], &0x1001u16.to_be_bytes());
        assert_eq!(&f2[dns_off..dns_off + 2], &0x1002u16.to_be_bytes());
        assert_eq!(
            domain_cache.get(Ipv4Addr::new(198, 51, 100, 7)),
            Some("coalesce.example.com")
        );
        assert!(dns_cache.lookup(&q2, Instant::now()).is_some());
    }

    #[test]
    fn compute_engine_sleep_dur_respects_pending_ctrl_precondition() {
        assert_eq!(compute_engine_sleep_dur(None, false, false), None);
        assert_eq!(
            compute_engine_sleep_dur(None, false, true),
            Some(CTRL_FLUSH_RETRY_DELAY)
        );
        assert_eq!(
            compute_engine_sleep_dur(None, true, true),
            Some(CTRL_FLUSH_RETRY_DELAY)
        );
        assert_eq!(
            compute_engine_sleep_dur(Some(SmolDuration::from_millis(5)), true, true),
            Some(Duration::from_millis(5))
        );
        assert_eq!(
            compute_engine_sleep_dur(Some(SmolDuration::from_millis(500)), false, true),
            Some(CTRL_FLUSH_RETRY_DELAY)
        );
    }
}
