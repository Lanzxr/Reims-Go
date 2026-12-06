use reims_proxy_bridge::config::{
    BridgeConfig, DnsMode, GuestNetConfig, PeerAuthConfig, ProxyConfig, ProxyProtocol,
};
use reims_proxy_bridge::dns::{self, extract_a_records, QTYPE_A};
use reims_proxy_bridge::frame::{read_frame_async, read_frame_into, write_frame, write_frame_async};
use reims_proxy_bridge::proxy::socks5::{decode_udp_datagram, encode_udp_datagram};
use reims_proxy_bridge::proxy::TargetAddr;
use reims_proxy_bridge::transport::{
    run_async_stream_bridge, serve_unix_listener, serve_unix_listener_with_shutdown,
};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketSet};
use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, SocketBuffer, State as TcpState};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{
    ArpOperation, ArpPacket, ArpRepr, DhcpMessageType, DhcpPacket, DhcpRepr, EthernetAddress,
    EthernetFrame, EthernetProtocol, EthernetRepr, HardwareAddress, IpAddress, IpCidr,
    IpProtocol, Ipv4Address, Ipv4Cidr, Ipv4Packet, Ipv4Repr, TcpPacket, TcpRepr, UdpPacket,
    UdpRepr, DHCP_CLIENT_PORT, DHCP_SERVER_PORT,
};
use std::collections::VecDeque;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::watch;

#[cfg(windows)]
use uds_windows::UnixStream as TestUnixStream;
#[cfg(not(windows))]
use std::os::unix::net::UnixStream as TestUnixStream;

const GUEST_MAC: EthernetAddress = EthernetAddress([0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc]);

struct MemRxToken(Vec<u8>);
impl RxToken for MemRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct MemTxToken<'a>(&'a mut VecDeque<Vec<u8>>);
impl<'a> TxToken for MemTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.0.push_back(buf);
        res
    }
}

struct GuestMemDevice {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
}

impl GuestMemDevice {
    fn new() -> Self {
        Self {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
        }
    }
}

impl Device for GuestMemDevice {
    type RxToken<'a> = MemRxToken where Self: 'a;
    type TxToken<'a> = MemTxToken<'a> where Self: 'a;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx.pop_front()?;
        Some((MemRxToken(pkt), MemTxToken(&mut self.tx)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(MemTxToken(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = 1514;
        caps.checksum = ChecksumCapabilities::default();
        caps
    }
}

fn build_arp_request(sender_ip: Ipv4Addr, target_ip: Ipv4Addr) -> Vec<u8> {
    let arp = ArpRepr::EthernetIpv4 {
        operation: ArpOperation::Request,
        source_hardware_addr: GUEST_MAC,
        source_protocol_addr: sender_ip,
        target_hardware_addr: EthernetAddress([0; 6]),
        target_protocol_addr: target_ip,
    };
    let eth = EthernetRepr {
        src_addr: GUEST_MAC,
        dst_addr: EthernetAddress::BROADCAST,
        ethertype: EthernetProtocol::Arp,
    };
    let mut out = vec![0u8; eth.buffer_len() + arp.buffer_len()];
    let mut eth_pkt = EthernetFrame::new_unchecked(&mut out);
    eth.emit(&mut eth_pkt);
    let mut arp_pkt = ArpPacket::new_unchecked(eth_pkt.payload_mut());
    arp.emit(&mut arp_pkt);
    out
}

fn build_dhcp_frame(msg_type: DhcpMessageType, req_ip: Option<Ipv4Addr>, srv_id: Option<Ipv4Addr>) -> Vec<u8> {
    let dhcp = DhcpRepr {
        message_type: msg_type,
        transaction_id: 0xABCD_1234,
        secs: 0,
        client_hardware_address: GUEST_MAC,
        client_ip: Ipv4Address::UNSPECIFIED,
        your_ip: Ipv4Address::UNSPECIFIED,
        server_ip: Ipv4Address::UNSPECIFIED,
        router: None,
        subnet_mask: None,
        relay_agent_ip: Ipv4Address::UNSPECIFIED,
        broadcast: true,
        requested_ip: req_ip,
        client_identifier: None,
        server_identifier: srv_id,
        parameter_request_list: None,
        dns_servers: None,
        max_size: None,
        lease_duration: None,
        renew_duration: None,
        rebind_duration: None,
        additional_options: &[],
    };
    let payload_len = dhcp.buffer_len();
    let udp = UdpRepr {
        src_port: DHCP_CLIENT_PORT,
        dst_port: DHCP_SERVER_PORT,
    };
    let udp_len = udp.header_len() + payload_len;
    let ip = Ipv4Repr {
        src_addr: Ipv4Address::UNSPECIFIED,
        dst_addr: Ipv4Address::BROADCAST,
        next_header: IpProtocol::Udp,
        payload_len: udp_len,
        hop_limit: 64,
    };
    let eth = EthernetRepr {
        src_addr: GUEST_MAC,
        dst_addr: EthernetAddress::BROADCAST,
        ethertype: EthernetProtocol::Ipv4,
    };
    let mut out = vec![0u8; eth.buffer_len() + ip.buffer_len() + udp_len];
    let caps = ChecksumCapabilities::default();
    let mut eth_pkt = EthernetFrame::new_unchecked(&mut out);
    eth.emit(&mut eth_pkt);
    let mut ip_pkt = Ipv4Packet::new_unchecked(eth_pkt.payload_mut());
    ip.emit(&mut ip_pkt, &caps);
    let mut udp_pkt = UdpPacket::new_unchecked(ip_pkt.payload_mut());
    udp.emit(
        &mut udp_pkt,
        &IpAddress::Ipv4(Ipv4Address::UNSPECIFIED),
        &IpAddress::Ipv4(Ipv4Address::BROADCAST),
        payload_len,
        |b| {
            let mut pkt = DhcpPacket::new_unchecked(b);
            dhcp.emit(&mut pkt).unwrap();
        },
        &caps,
    );
    out
}

fn build_dns_query(id: u16, domain: &str) -> Vec<u8> {
    let mut q = Vec::new();
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in domain.split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&QTYPE_A.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    q
}

fn build_udp_frame(
    gw_mac: [u8; 6],
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp = UdpRepr { src_port, dst_port };
    let udp_len = udp.header_len() + payload.len();
    let ip = Ipv4Repr {
        src_addr: src_ip,
        dst_addr: dst_ip,
        next_header: IpProtocol::Udp,
        payload_len: udp_len,
        hop_limit: 64,
    };
    let eth = EthernetRepr {
        src_addr: GUEST_MAC,
        dst_addr: EthernetAddress(gw_mac),
        ethertype: EthernetProtocol::Ipv4,
    };
    let mut out = vec![0u8; eth.buffer_len() + ip.buffer_len() + udp_len];
    let caps = ChecksumCapabilities::default();
    let mut eth_pkt = EthernetFrame::new_unchecked(&mut out);
    eth.emit(&mut eth_pkt);
    let mut ip_pkt = Ipv4Packet::new_unchecked(eth_pkt.payload_mut());
    ip.emit(&mut ip_pkt, &caps);
    let mut udp_pkt = UdpPacket::new_unchecked(ip_pkt.payload_mut());
    udp.emit(
        &mut udp_pkt,
        &IpAddress::Ipv4(Ipv4Address::from(src_ip)),
        &IpAddress::Ipv4(Ipv4Address::from(dst_ip)),
        payload.len(),
        |b| b.copy_from_slice(payload),
        &caps,
    );
    out
}

fn build_icmp_echo_frame(gw_mac: [u8; 6], src_ip: Ipv4Addr, dst_ip: Ipv4Addr) -> Vec<u8> {
    let icmp = [8u8, 0, 0xF7, 0xFF, 0, 1, 0, 1];
    let ip = Ipv4Repr {
        src_addr: src_ip,
        dst_addr: dst_ip,
        next_header: IpProtocol::Icmp,
        payload_len: icmp.len(),
        hop_limit: 64,
    };
    let eth = EthernetRepr {
        src_addr: GUEST_MAC,
        dst_addr: EthernetAddress(gw_mac),
        ethertype: EthernetProtocol::Ipv4,
    };
    let mut out = vec![0u8; eth.buffer_len() + ip.buffer_len() + icmp.len()];
    let caps = ChecksumCapabilities::default();
    let mut eth_pkt = EthernetFrame::new_unchecked(&mut out);
    eth.emit(&mut eth_pkt);
    let mut ip_pkt = Ipv4Packet::new_unchecked(eth_pkt.payload_mut());
    ip.emit(&mut ip_pkt, &caps);
    ip_pkt.payload_mut().copy_from_slice(&icmp);
    out
}

fn build_raw_tcp_syn_frame(
    gw_mac: [u8; 6],
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
) -> Vec<u8> {
    use smoltcp::wire::{TcpControl, TcpSeqNumber};
    let tcp = TcpRepr {
        src_port,
        dst_port,
        control: TcpControl::Syn,
        seq_number: TcpSeqNumber(1000),
        ack_number: None,
        window_len: 64240,
        window_scale: None,
        max_seg_size: Some(1460),
        sack_permitted: false,
        sack_ranges: [None, None, None],
        timestamp: None,
        payload: &[],
    };
    let ip = Ipv4Repr {
        src_addr: src_ip,
        dst_addr: dst_ip,
        next_header: IpProtocol::Tcp,
        payload_len: tcp.header_len(),
        hop_limit: 64,
    };
    let eth = EthernetRepr {
        src_addr: GUEST_MAC,
        dst_addr: EthernetAddress(gw_mac),
        ethertype: EthernetProtocol::Ipv4,
    };
    let mut out = vec![0u8; eth.buffer_len() + ip.buffer_len() + tcp.header_len()];
    let caps = ChecksumCapabilities::default();
    let mut eth_pkt = EthernetFrame::new_unchecked(&mut out);
    eth.emit(&mut eth_pkt);
    let mut ip_pkt = Ipv4Packet::new_unchecked(eth_pkt.payload_mut());
    ip.emit(&mut ip_pkt, &caps);
    let mut tcp_pkt = TcpPacket::new_unchecked(ip_pkt.payload_mut());
    tcp.emit(
        &mut tcp_pkt,
        &IpAddress::Ipv4(Ipv4Address::from(src_ip)),
        &IpAddress::Ipv4(Ipv4Address::from(dst_ip)),
        &caps,
    );
    out
}

fn make_guest_iface(net: &GuestNetConfig, dev: &mut GuestMemDevice) -> Interface {
    let mut cfg = IfaceConfig::new(HardwareAddress::Ethernet(GUEST_MAC));
    cfg.random_seed = 0x1122_3344_5566_7788;
    let mut iface = Interface::new(cfg, dev, SmolInstant::from_millis(0));
    iface.update_ip_addrs(|addrs| {
        addrs
            .push(IpCidr::Ipv4(Ipv4Cidr::new(
                Ipv4Address::from(net.guest_ip),
                net.prefix_len,
            )))
            .unwrap();
    });
    iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::from(net.gateway_ip))
        .unwrap();
    iface
}

async fn pump_guest_tcp_exchange_with_tx<S>(
    guest_link: &mut S,
    net: &GuestNetConfig,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    to_send: &[u8],
) -> Vec<u8>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let start = Instant::now();
    let mut dev = GuestMemDevice::new();
    let mut iface = make_guest_iface(net, &mut dev);
    let mut sockets = SocketSet::new(vec![]);

    let rx = SocketBuffer::new(vec![0u8; 16 * 1024]);
    let tx = SocketBuffer::new(vec![0u8; 16 * 1024]);
    let mut sock = tcp::Socket::new(rx, tx);
    sock.set_ack_delay(None);
    sock.connect(
        iface.context(),
        (IpAddress::Ipv4(Ipv4Address::from(dst_ip)), dst_port),
        49153,
    )
    .unwrap();
    let handle = sockets.add(sock);

    let mut received = Vec::new();
    let mut tmp = vec![0u8; 4096];
    let mut sent_offset = 0usize;
    let mut half_closed = false;
    let mut read_buf = Vec::with_capacity(2048);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let now = SmolInstant::from_millis(start.elapsed().as_millis() as i64);
        let _ = iface.poll(now, &mut dev, &mut sockets);
        while let Some(frame) = dev.tx.pop_front() {
            write_frame_async(guest_link, &frame).await.unwrap();
        }

        let s = sockets.get_mut::<tcp::Socket>(handle);
        if sent_offset < to_send.len() && s.can_send() {
            let n = s.send_slice(&to_send[sent_offset..]).unwrap();
            sent_offset += n;
        }
        if sent_offset == to_send.len() && !half_closed && s.may_send() {
            s.close();
            half_closed = true;
        }
        while s.can_recv() {
            let n = s.recv_slice(&mut tmp).unwrap();
            if n == 0 {
                break;
            }
            received.extend_from_slice(&tmp[..n]);
        }

        let now = SmolInstant::from_millis(start.elapsed().as_millis() as i64);
        let _ = iface.poll(now, &mut dev, &mut sockets);
        while let Some(frame) = dev.tx.pop_front() {
            write_frame_async(guest_link, &frame).await.unwrap();
        }

        let s = sockets.get_mut::<tcp::Socket>(handle);
        if (s.state() == TcpState::Closed || s.state() == TcpState::TimeWait) && !received.is_empty()
        {
            break;
        }

        let frame_opt = tokio::time::timeout_at(deadline, read_frame_async(guest_link, &mut read_buf))
            .await
            .expect("timed out waiting for bridge TCP reply")
            .unwrap();
        if frame_opt.is_some() {
            dev.rx.push_back(read_buf.clone());
        } else {
            break;
        }
    }

    received
}

#[tokio::test(flavor = "current_thread")]
async fn full_dhcp_arp_dad_and_socks5_tcp_with_auth_and_dns_proxy_tcp() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();

    // Mock SOCKS5 server expecting u1:p1 auth, answering TCP DNS (:53),
    // and asserting domain forwarding (ATYP 0x03) on subsequent TCP :8080 connect.
    let proxy_task = tokio::spawn(async move {
        for expected_conn in 0..2 {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut greet = [0u8; 2];
            sock.read_exact(&mut greet).await.unwrap();
            let mut methods = vec![0u8; greet[1] as usize];
            sock.read_exact(&mut methods).await.unwrap();
            sock.write_all(&[0x05, 0x02]).await.unwrap();

            let mut ah = [0u8; 2];
            sock.read_exact(&mut ah).await.unwrap();
            let mut user = vec![0u8; ah[1] as usize];
            sock.read_exact(&mut user).await.unwrap();
            let mut plen = [0u8; 1];
            sock.read_exact(&mut plen).await.unwrap();
            let mut pass = vec![0u8; plen[0] as usize];
            sock.read_exact(&mut pass).await.unwrap();
            assert_eq!(user, b"u1");
            assert_eq!(pass, b"p1");
            sock.write_all(&[0x01, 0x00]).await.unwrap();

            let mut req = [0u8; 4];
            sock.read_exact(&mut req).await.unwrap();
            assert_eq!(req[1], 0x01);

            if expected_conn == 0 {
                // DNS-over-TCP connection to 1.1.1.1:53
                assert_eq!(req[3], 0x01);
                let mut ip = [0u8; 4];
                sock.read_exact(&mut ip).await.unwrap();
                let mut port = [0u8; 2];
                sock.read_exact(&mut port).await.unwrap();
                assert_eq!(Ipv4Addr::from(ip), Ipv4Addr::new(1, 1, 1, 1));
                assert_eq!(u16::from_be_bytes(port), 53);
                sock.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 53])
                    .await
                    .unwrap();

                let mut len_buf = [0u8; 2];
                sock.read_exact(&mut len_buf).await.unwrap();
                let qlen = u16::from_be_bytes(len_buf) as usize;
                let mut q = vec![0u8; qlen];
                sock.read_exact(&mut q).await.unwrap();
                let resp = dns::build_ip_reply(&q, Ipv4Addr::new(93, 184, 216, 34), 60).unwrap();
                sock.write_all(&(resp.len() as u16).to_be_bytes())
                    .await
                    .unwrap();
                sock.write_all(&resp).await.unwrap();
            } else {
                // App TCP connection MUST arrive as Domain ATYP=0x03 ("test.reims.local:8080")
                assert_eq!(req[3], 0x03);
                let mut dlen = [0u8; 1];
                sock.read_exact(&mut dlen).await.unwrap();
                let mut domain = vec![0u8; dlen[0] as usize];
                sock.read_exact(&mut domain).await.unwrap();
                let mut port = [0u8; 2];
                sock.read_exact(&mut port).await.unwrap();
                assert_eq!(domain, b"test.reims.local");
                assert_eq!(u16::from_be_bytes(port), 8080);
                sock.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80])
                    .await
                    .unwrap();

                let mut req_payload = vec![0u8; 18];
                sock.read_exact(&mut req_payload).await.unwrap();
                assert_eq!(&req_payload, b"GET / HTTP/1.1\r\n\r\n");
                sock.write_all(b"HTTP/1.1 200 OK\r\n\r\nhello-from-socks5")
                    .await
                    .unwrap();
                sock.shutdown().await.unwrap();
            }
        }
    });

    let cfg = BridgeConfig {
        proxy: ProxyConfig {
            protocol: ProxyProtocol::Socks5,
            host: proxy_addr.ip().to_string(),
            port: proxy_addr.port(),
            username: Some("u1".into()),
            password: Some("p1".into()),
            dns_mode: DnsMode::ProxyTcp,
            ..ProxyConfig::default()
        },
        ..BridgeConfig::default()
    };
    let net = cfg.guest_net.clone();
    let (_tx, rx) = watch::channel(cfg.proxy.clone());
    let (bridge_stream, mut guest_stream) = tokio::io::duplex(256 * 1024);
    let bridge_task = tokio::spawn(async move {
        run_async_stream_bridge(bridge_stream, cfg, rx).await.unwrap();
    });

    let mut rx_frame = Vec::with_capacity(2048);

    // 1. Guest DAD probe for 10.77.0.2 MUST receive NO reply.
    let dad = build_arp_request(Ipv4Addr::UNSPECIFIED, net.guest_ip);
    write_frame_async(&mut guest_stream, &dad).await.unwrap();
    assert!(
        tokio::time::timeout(
            Duration::from_millis(80),
            read_frame_async(&mut guest_stream, &mut rx_frame)
        )
        .await
        .is_err(),
        "bridge must never answer guest DAD probe"
    );

    // 2. DHCP Discover + Request.
    let discover = build_dhcp_frame(DhcpMessageType::Discover, None, None);
    write_frame_async(&mut guest_stream, &discover).await.unwrap();
    assert!(read_frame_async(&mut guest_stream, &mut rx_frame)
        .await
        .unwrap()
        .is_some());

    let request = build_dhcp_frame(
        DhcpMessageType::Request,
        Some(net.guest_ip),
        Some(net.gateway_ip),
    );
    write_frame_async(&mut guest_stream, &request).await.unwrap();
    assert!(read_frame_async(&mut guest_stream, &mut rx_frame)
        .await
        .unwrap()
        .is_some());
    let ack_eth = EthernetFrame::new_checked(&rx_frame).unwrap();
    let ack_ip = Ipv4Packet::new_checked(ack_eth.payload()).unwrap();
    let ack_udp = UdpPacket::new_checked(ack_ip.payload()).unwrap();
    let ack_pkt = DhcpPacket::new_checked(ack_udp.payload()).unwrap();
    let ack = DhcpRepr::parse(&ack_pkt).unwrap();
    assert_eq!(ack.message_type, DhcpMessageType::Ack);
    assert_eq!(ack.your_ip, net.guest_ip);

    // 3. Gateway ARP.
    let gw_arp = build_arp_request(net.guest_ip, net.gateway_ip);
    write_frame_async(&mut guest_stream, &gw_arp).await.unwrap();
    assert!(read_frame_async(&mut guest_stream, &mut rx_frame)
        .await
        .unwrap()
        .is_some());
    let arp = ArpRepr::parse(
        &ArpPacket::new_checked(EthernetFrame::new_checked(&rx_frame).unwrap().payload()).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        arp,
        ArpRepr::EthernetIpv4 {
            operation: ArpOperation::Reply,
            ..
        }
    ));

    // 4. DNS over proxy_tcp -> 93.184.216.34 + populates DomainCache.
    let q = build_dns_query(0x7777, "test.reims.local");
    let dns_req_frame = build_udp_frame(net.gateway_mac, net.guest_ip, 55111, net.gateway_ip, 53, &q);
    write_frame_async(&mut guest_stream, &dns_req_frame)
        .await
        .unwrap();
    tokio::time::timeout(
        Duration::from_secs(3),
        read_frame_async(&mut guest_stream, &mut rx_frame),
    )
    .await
    .expect("timed out waiting for ProxyTcp DNS reply")
    .unwrap()
    .unwrap();
    let dns_eth = EthernetFrame::new_checked(&rx_frame).unwrap();
    let dns_ip = Ipv4Packet::new_checked(dns_eth.payload()).unwrap();
    let dns_udp = UdpPacket::new_checked(dns_ip.payload()).unwrap();
    let recs = extract_a_records(dns_udp.payload());
    assert_eq!(
        recs,
        vec![("test.reims.local".into(), Ipv4Addr::new(93, 184, 216, 34))]
    );

    // 5. Guest TCP to 93.184.216.34:8080 (DomainCache supplies domain name to SOCKS5).
    let body = pump_guest_tcp_exchange_with_tx(
        &mut guest_stream,
        &net,
        Ipv4Addr::new(93, 184, 216, 34),
        8080,
        b"GET / HTTP/1.1\r\n\r\n",
    )
    .await;
    assert_eq!(&body, b"HTTP/1.1 200 OK\r\n\r\nhello-from-socks5");

    drop(guest_stream);
    proxy_task.await.unwrap();
    bridge_task.await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn hot_switch_socks5_to_http_connect_with_fake_ip_and_kill_switch() {
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();

    let http_server = tokio::spawn(async move {
        let (mut sock, _) = http_listener.accept().await.unwrap();
        let mut hdr = Vec::new();
        let mut buf = [0u8; 512];
        while !hdr.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = sock.read(&mut buf).await.unwrap();
            hdr.extend_from_slice(&buf[..n]);
        }
        let end = hdr.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        let text = std::str::from_utf8(&hdr[..end]).unwrap();
        assert!(text.starts_with("CONNECT api.switch.test:443 HTTP/1.1\r\n"));
        assert!(text.contains("Proxy-Authorization: Basic YWRtaW46cGFzczEyMw==\r\n"));

        sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();

        let mut payload = hdr[end..].to_vec();
        while payload.len() < 4 {
            let n = sock.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            payload.extend_from_slice(&buf[..n]);
        }
        assert_eq!(&payload, b"PING");
        sock.write_all(b"PONG-HTTP").await.unwrap();
        sock.shutdown().await.unwrap();
    });

    let cfg = BridgeConfig::default();
    let net = cfg.guest_net.clone();
    let (cfg_tx, cfg_rx) = watch::channel(cfg.proxy.clone());
    let (bridge_stream, mut guest_stream) = tokio::io::duplex(256 * 1024);
    let bridge_task = tokio::spawn(async move {
        run_async_stream_bridge(bridge_stream, cfg, cfg_rx).await.unwrap();
    });

    // Hot-switch runtime proxy settings from SOCKS5 -> HTTP CONNECT + Fake-IP.
    let mut updated = ProxyConfig::default();
    updated
        .apply_json_line(&format!(
            r#"{{"protocol":"http","host":"{}","port":{},"username":"admin","password":"pass123","dns_mode":"fake_ip"}}"#,
            http_addr.ip(),
            http_addr.port()
        ))
        .unwrap();
    cfg_tx.send(updated).unwrap();
    tokio::task::yield_now().await;

    // Kill Switch checks: ICMP, localhost TCP, non-53 UDP in HTTP mode must ALL be dropped cleanly.
    let icmp = build_icmp_echo_frame(net.gateway_mac, net.guest_ip, Ipv4Addr::new(8, 8, 8, 8));
    let mut ipv6_pkt = vec![0u8; 54];
    ipv6_pkt[0..6].copy_from_slice(&net.gateway_mac);
    ipv6_pkt[6..12].copy_from_slice(&GUEST_MAC.0);
    ipv6_pkt[12..14].copy_from_slice(&0x86DDu16.to_be_bytes());
    let local_syn = build_raw_tcp_syn_frame(net.gateway_mac, net.guest_ip, 50001, Ipv4Addr::LOCALHOST, 80);
    let udp_quic = build_udp_frame(
        net.gateway_mac,
        net.guest_ip,
        50002,
        Ipv4Addr::new(1, 1, 1, 1),
        443,
        b"quic-init",
    );
    write_frame_async(&mut guest_stream, &icmp).await.unwrap();
    write_frame_async(&mut guest_stream, &ipv6_pkt).await.unwrap();
    write_frame_async(&mut guest_stream, &local_syn).await.unwrap();
    write_frame_async(&mut guest_stream, &udp_quic).await.unwrap();

    let mut rx_frame = Vec::with_capacity(2048);
    assert!(
        tokio::time::timeout(
            Duration::from_millis(80),
            read_frame_async(&mut guest_stream, &mut rx_frame)
        )
        .await
        .is_err(),
        "Kill Switch blocked packets must produce no replies"
    );

    // DNS query in Fake-IP mode returns 198.18.x.x locally.
    let q = build_dns_query(0x9999, "api.switch.test");
    let dns_req = build_udp_frame(net.gateway_mac, net.guest_ip, 55222, net.gateway_ip, 53, &q);
    write_frame_async(&mut guest_stream, &dns_req).await.unwrap();
    tokio::time::timeout(
        Duration::from_secs(3),
        read_frame_async(&mut guest_stream, &mut rx_frame),
    )
    .await
    .expect("timed out waiting for Fake-IP DNS reply")
    .unwrap()
    .unwrap();
    let dns_eth = EthernetFrame::new_checked(&rx_frame).unwrap();
    let dns_ip = Ipv4Packet::new_checked(dns_eth.payload()).unwrap();
    let dns_udp = UdpPacket::new_checked(dns_ip.payload()).unwrap();
    let records = extract_a_records(dns_udp.payload());
    let fake_ip = records[0].1;
    assert_eq!(fake_ip.octets()[0], 198);
    assert!((fake_ip.octets()[1] & 0xFE) == 18);

    // TCP to Fake-IP connects via HTTP CONNECT with hostname `api.switch.test:443`.
    let resp = pump_guest_tcp_exchange_with_tx(&mut guest_stream, &net, fake_ip, 443, b"PING").await;
    assert_eq!(&resp, b"PONG-HTTP");

    drop(guest_stream);
    http_server.await.unwrap();
    bridge_task.await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn socks5_udp_associate_and_proxy_down_aborts_tcp() {
    // Part A: SOCKS5 UDP ASSOCIATE end-to-end.
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = tcp_listener.local_addr().unwrap();
    let udp_relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = udp_relay.local_addr().unwrap();

    let socks_udp_server = tokio::spawn(async move {
        let (mut ctrl, _) = tcp_listener.accept().await.unwrap();
        let mut greet_hdr = [0u8; 2];
        ctrl.read_exact(&mut greet_hdr).await.unwrap();
        let mut methods = vec![0u8; greet_hdr[1] as usize];
        ctrl.read_exact(&mut methods).await.unwrap();
        ctrl.write_all(&[0x05, 0x00]).await.unwrap();

        let mut req = [0u8; 10];
        ctrl.read_exact(&mut req).await.unwrap();
        assert_eq!(req[1], 0x03);
        let p = relay_addr.port().to_be_bytes();
        ctrl.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, p[0], p[1]])
            .await
            .unwrap();

        let mut pkt = [0u8; 256];
        let (n, peer) = udp_relay.recv_from(&mut pkt).await.unwrap();
        let (dst, body) = decode_udp_datagram(&pkt[..n]).unwrap();
        assert_eq!(dst, TargetAddr::Ip("8.8.4.4:4000".parse().unwrap()));
        assert_eq!(body, b"udp-hello");

        let mut reply = Vec::new();
        encode_udp_datagram(&dst, b"udp-world", &mut reply).unwrap();
        udp_relay.send_to(&reply, peer).await.unwrap();

        let mut hold = [0u8; 1];
        let _ = ctrl.read(&mut hold).await;
    });

    let cfg = BridgeConfig {
        proxy: ProxyConfig {
            host: proxy_addr.ip().to_string(),
            port: proxy_addr.port(),
            enable_udp: true,
            ..ProxyConfig::default()
        },
        ..BridgeConfig::default()
    };
    let net = cfg.guest_net.clone();
    let (cfg_tx, cfg_rx) = watch::channel(cfg.proxy.clone());
    let (bridge_stream, mut guest_stream) = tokio::io::duplex(256 * 1024);
    let bridge_task = tokio::spawn(async move {
        run_async_stream_bridge(bridge_stream, cfg, cfg_rx).await.unwrap();
    });

    let udp_frame = build_udp_frame(
        net.gateway_mac,
        net.guest_ip,
        51234,
        Ipv4Addr::new(8, 8, 4, 4),
        4000,
        b"udp-hello",
    );
    write_frame_async(&mut guest_stream, &udp_frame).await.unwrap();

    let mut rx_frame = Vec::with_capacity(2048);
    tokio::time::timeout(
        Duration::from_secs(3),
        read_frame_async(&mut guest_stream, &mut rx_frame),
    )
    .await
    .expect("timed out waiting for SOCKS5 UDP reply frame")
    .unwrap()
    .unwrap();
    let eth = EthernetFrame::new_checked(&rx_frame).unwrap();
    let ip = Ipv4Packet::new_checked(eth.payload()).unwrap();
    assert_eq!(ip.src_addr(), Ipv4Addr::new(8, 8, 4, 4));
    let udp = UdpPacket::new_checked(ip.payload()).unwrap();
    assert_eq!(udp.src_port(), 4000);
    assert_eq!(udp.dst_port(), 51234);
    assert_eq!(udp.payload(), b"udp-world");

    // Part B: Switch to unreachable proxy -> TCP SYN MUST abort with RST (no direct fallback!).
    let dead_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);

    cfg_tx
        .send(ProxyConfig {
            host: dead_addr.ip().to_string(),
            port: dead_addr.port(),
            connect_timeout_ms: 500,
            ..ProxyConfig::default()
        })
        .unwrap();
    tokio::task::yield_now().await;

    let syn = build_raw_tcp_syn_frame(
        net.gateway_mac,
        net.guest_ip,
        54321,
        Ipv4Addr::new(8, 8, 8, 8),
        443,
    );
    write_frame_async(&mut guest_stream, &syn).await.unwrap();

    let mut saw_rst = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Ok(Some(_))) = tokio::time::timeout(
            Duration::from_millis(500),
            read_frame_async(&mut guest_stream, &mut rx_frame),
        )
        .await
        {
            if let Ok(e) = EthernetFrame::new_checked(&rx_frame) {
                if e.ethertype() == EthernetProtocol::Ipv4 {
                    if let Ok(ip) = Ipv4Packet::new_checked(e.payload()) {
                        if ip.next_header() == IpProtocol::Tcp {
                            if let Ok(tcp) = TcpPacket::new_checked(ip.payload()) {
                                if tcp.rst() {
                                    saw_rst = true;
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    assert!(saw_rst, "expected TCP RST when upstream proxy is down");

    drop(guest_stream);
    socks_udp_server.await.unwrap();
    bridge_task.await.unwrap();
}

#[test]
fn af_unix_windows_listener_serves_framed_dhcp_exchange() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let sock_path = std::env::temp_dir().join(format!("reims_proxy_bridge_test_{nanos}.sock"));

    let cfg = BridgeConfig {
        listen_path: Some(sock_path.clone()),
        peer_auth: PeerAuthConfig {
            allow_unauthenticated: true,
            ..PeerAuthConfig::default()
        },
        ..BridgeConfig::default()
    };
    let net = cfg.guest_net.clone();
    let (_tx, rx) = watch::channel(cfg.proxy.clone());

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let server_path = sock_path.clone();
    let server_thread = std::thread::spawn(move || {
        rt.block_on(async move {
            let _ = tokio::time::timeout(Duration::from_secs(3), serve_unix_listener(cfg, rx)).await;
        });
        let _ = std::fs::remove_file(server_path);
    });

    // Wait briefly for UnixListener bind.
    let mut client = None;
    for _ in 0..50 {
        match TestUnixStream::connect(&sock_path) {
            Ok(s) => {
                client = Some(s);
                break;
            }
            Err(_) => std::thread::sleep(Duration::from_millis(20)),
        }
    }
    let mut client = client.expect("connect to temp AF_UNIX bridge socket");

    let discover = build_dhcp_frame(DhcpMessageType::Discover, None, None);
    write_frame(&mut client, &discover).unwrap();

    let mut reply = Vec::with_capacity(2048);
    read_frame_into(&mut client, &mut reply).unwrap().unwrap();
    let eth = EthernetFrame::new_checked(&reply).unwrap();
    let ip = Ipv4Packet::new_checked(eth.payload()).unwrap();
    let udp = UdpPacket::new_checked(ip.payload()).unwrap();
    let offer_pkt = DhcpPacket::new_checked(udp.payload()).unwrap();
    let offer = DhcpRepr::parse(&offer_pkt).unwrap();
    assert_eq!(offer.message_type, DhcpMessageType::Offer);
    assert_eq!(offer.your_ip, net.guest_ip);

    drop(client);
    server_thread.join().unwrap();
    let _ = std::fs::remove_file(&sock_path);
}

#[tokio::test(flavor = "current_thread")]
async fn hardening_block_lan_max_tcp_rst_fake_ip_tcp_dns_and_shutdown() {
    // Part A: block_lan drops RFC1918/CGNAT, allows once disabled; max_tcp=1 emits RST; Fake-IP TCP:53 works locally.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();

    let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel::<()>();
    let socks_server = tokio::spawn(async move {
        // Expect 1 connection to 192.168.1.1:80 AFTER block_lan is turned off!
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut g = [0u8; 3];
        sock.read_exact(&mut g).await.unwrap();
        sock.write_all(&[0x05, 0x00]).await.unwrap();

        let mut req = [0u8; 10];
        sock.read_exact(&mut req).await.unwrap();
        assert_eq!(req[1], 0x01);
        assert_eq!(req[3], 0x01);
        assert_eq!(&req[4..8], &[192, 168, 1, 1]);
        assert_eq!(u16::from_be_bytes([req[8], req[9]]), 80);
        sock.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80])
            .await
            .unwrap();
        let _ = accepted_tx.send(());

        // Keep stream open briefly until guest closes or 600ms elapses.
        let mut buf = [0u8; 64];
        let _ = tokio::time::timeout(Duration::from_millis(600), sock.read(&mut buf)).await;
    });

    let cfg = BridgeConfig {
        max_tcp_connections: 1,
        proxy: ProxyConfig {
            host: proxy_addr.ip().to_string(),
            port: proxy_addr.port(),
            dns_mode: DnsMode::FakeIp,
            block_lan: true,
            reset_on_switch: false,
            ..ProxyConfig::default()
        },
        ..BridgeConfig::default()
    };
    let net = cfg.guest_net.clone();
    let (cfg_tx, cfg_rx) = watch::channel(cfg.proxy.clone());
    let (bridge_stream, mut guest_stream) = tokio::io::duplex(256 * 1024);
    let bridge_task = tokio::spawn(async move {
        run_async_stream_bridge(bridge_stream, cfg, cfg_rx).await.unwrap();
    });

    let mut rx_frame = Vec::with_capacity(2048);

    // 1. Verify LAN & CGNAT destinations are silently blocked while `block_lan == true`.
    for blocked in [
        Ipv4Addr::new(192, 168, 1, 1),
        Ipv4Addr::new(10, 0, 2, 2),
        Ipv4Addr::new(172, 16, 10, 2),
        Ipv4Addr::new(100, 64, 0, 5),
    ] {
        let syn = build_raw_tcp_syn_frame(net.gateway_mac, net.guest_ip, 51000, blocked, 80);
        write_frame_async(&mut guest_stream, &syn).await.unwrap();
    }
    assert!(
        tokio::time::timeout(
            Duration::from_millis(80),
            read_frame_async(&mut guest_stream, &mut rx_frame)
        )
        .await
        .is_err(),
        "RFC1918/CGNAT destinations must be blocked when block_lan=true"
    );

    // 2. Verify Fake-IP TCP:53 resolves locally (without touching proxy!) in `FakeIp` mode.
    let dns_q = build_dns_query(0x5353, "tcpdns.test");
    let mut framed_q = Vec::with_capacity(2 + dns_q.len());
    framed_q.extend_from_slice(&(dns_q.len() as u16).to_be_bytes());
    framed_q.extend_from_slice(&dns_q);

    let tcp_dns_resp =
        pump_guest_tcp_exchange_with_tx(&mut guest_stream, &net, net.gateway_ip, 53, &framed_q)
            .await;
    assert!(tcp_dns_resp.len() > 14);
    let resp_len = u16::from_be_bytes([tcp_dns_resp[0], tcp_dns_resp[1]]) as usize;
    let recs = extract_a_records(&tcp_dns_resp[2..2 + resp_len]);
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].0, "tcpdns.test");
    assert_eq!(recs[0].1.octets()[0], 198);
    assert!((recs[0].1.octets()[1] & 0xFE) == 18);

    // 3. Hot-toggle `block_lan = false`, occupy max_tcp=1 with 192.168.1.1:80, then verify
    //    overflow SYN receives an immediate TCP RST frame!
    let mut allow_lan_cfg = ProxyConfig {
        host: proxy_addr.ip().to_string(),
        port: proxy_addr.port(),
        dns_mode: DnsMode::FakeIp,
        block_lan: false,
        reset_on_switch: false,
        ..ProxyConfig::default()
    };
    allow_lan_cfg.apply_json_line(r#"{"block_lan":false}"#).unwrap();
    cfg_tx.send(allow_lan_cfg).unwrap();
    tokio::task::yield_now().await;

    let syn1 = build_raw_tcp_syn_frame(
        net.gateway_mac,
        net.guest_ip,
        52001,
        Ipv4Addr::new(192, 168, 1, 1),
        80,
    );
    write_frame_async(&mut guest_stream, &syn1).await.unwrap();

    // Drain SYN-ACK for connection #1 so table slot #1 is confirmed active.
    tokio::time::timeout(
        Duration::from_secs(2),
        read_frame_async(&mut guest_stream, &mut rx_frame),
    )
    .await
    .expect("timed out waiting for SYN-ACK of connection #1")
    .unwrap()
    .unwrap();
    let eth1 = EthernetFrame::new_checked(&rx_frame).unwrap();
    let ip1 = Ipv4Packet::new_checked(eth1.payload()).unwrap();
    let tcp1 = TcpPacket::new_checked(ip1.payload()).unwrap();
    assert!(
        tcp1.syn() && tcp1.ack() && !tcp1.rst(),
        "expected SYN-ACK for connection #1 (got rst={} syn={} ack={})",
        tcp1.rst(),
        tcp1.syn(),
        tcp1.ack()
    );

    // Send SYN #2 while max_tcp_connections=1 is saturated -> MUST get immediate TCP RST+ACK!
    let syn2 = build_raw_tcp_syn_frame(
        net.gateway_mac,
        net.guest_ip,
        52002,
        Ipv4Addr::new(8, 8, 8, 8),
        443,
    );
    write_frame_async(&mut guest_stream, &syn2).await.unwrap();

    tokio::time::timeout(
        Duration::from_secs(2),
        read_frame_async(&mut guest_stream, &mut rx_frame),
    )
    .await
    .expect("timed out waiting for RST of connection #2")
    .unwrap()
    .unwrap();
    let eth = EthernetFrame::new_checked(&rx_frame).unwrap();
    let ip = Ipv4Packet::new_checked(eth.payload()).unwrap();
    assert_eq!(ip.src_addr(), Ipv4Addr::new(8, 8, 8, 8));
    let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
    assert_eq!(tcp.src_port(), 443);
    assert_eq!(tcp.dst_port(), 52002);
    assert!(tcp.rst(), "expected immediate RST when max_tcp is saturated");
    assert!(tcp.ack());

    tokio::time::timeout(Duration::from_secs(2), accepted_rx)
        .await
        .expect("timed out waiting for mock SOCKS5 to verify 192.168.1.1:80")
        .unwrap();

    drop(guest_stream);
    tokio::time::timeout(Duration::from_secs(3), socks_server)
        .await
        .expect("socks_server timed out")
        .unwrap();
    tokio::time::timeout(Duration::from_secs(3), bridge_task)
        .await
        .expect("bridge_task timed out")
        .unwrap();

    // Part B: Verify `serve_unix_listener_with_shutdown` stops cleanly and removes socket file.
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let sock_path = std::env::temp_dir().join(format!("reims_shutdown_test_{nanos}.sock"));
    let srv_cfg = BridgeConfig {
        listen_path: Some(sock_path.clone()),
        peer_auth: PeerAuthConfig {
            allow_unauthenticated: true,
            ..PeerAuthConfig::default()
        },
        ..BridgeConfig::default()
    };
    let (_px_tx, px_rx) = watch::channel(srv_cfg.proxy.clone());
    let (shut_tx, shut_rx) = watch::channel(false);

    let srv = tokio::spawn(serve_unix_listener_with_shutdown(srv_cfg, px_rx, shut_rx));
    for _ in 0..50 {
        if sock_path.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(sock_path.exists(), "socket file should exist after bind");
    shut_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(2), srv)
        .await
        .expect("shutdown listener timed out")
        .unwrap()
        .unwrap();
    assert!(!sock_path.exists(), "socket file must be cleaned up on shutdown");
}

#[tokio::test]
async fn test_wait_initial_control_delays_socket_and_preserves_buffered_hot_switch() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_port = http_listener.local_addr().unwrap().port();
    let (http_tx, http_rx) = tokio::sync::oneshot::channel::<String>();
    let http_task = tokio::spawn(async move {
        let (mut sock, _) = http_listener.accept().await.unwrap();
        let mut buf = vec![0u8; 512];
        let n = sock.read(&mut buf).await.unwrap();
        let req = String::from_utf8_lossy(&buf[..n]).to_string();
        let _ = sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await;
        let _ = http_tx.send(req);
    });

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let sock_path = std::env::temp_dir().join(format!("reims_init_ctl_test_{nanos}.sock"));
    let _ = std::fs::remove_file(&sock_path);

    let bin = env!("CARGO_BIN_EXE_reims-proxy-bridge");
    let mut child = Command::new(bin)
        .arg("--listen")
        .arg(&sock_path)
        .arg("--wait-initial-control")
        .arg("--control-stdin")
        .arg("--exit-on-stdin-eof")
        .arg("--allow-unauthenticated")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn reims-proxy-bridge binary");

    let mut stdin = child.stdin.take().expect("piped stdin");

    // Socket must NOT exist until initial JSON line is sent.
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        !sock_path.exists(),
        "bridge bound socket before receiving --wait-initial-control JSON line"
    );

    // Send two lines back-to-back in a single write_all to prove read_initial_control
    // shares std::io::Stdin's buffer and never drops a buffered second hot-switch line.
    let initial_plus_hot = format!(
        "{{\"protocol\":\"socks5\",\"host\":\"127.0.0.1\",\"port\":1,\"username\":\"u1\",\"password\":\"secret\"}}\n{{\"protocol\":\"http\",\"host\":\"127.0.0.1\",\"port\":{http_port},\"username\":null,\"password\":null}}\n"
    );
    stdin.write_all(initial_plus_hot.as_bytes()).unwrap();
    stdin.flush().unwrap();

    // Wait for socket to appear and give stdin-monitor a moment to apply line 2.
    let deadline = Instant::now() + Duration::from_secs(3);
    while !sock_path.exists() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(sock_path.exists(), "socket should be bound after initial control line");

    let mut stream = loop {
        match TestUnixStream::connect(&sock_path) {
            Ok(s) => break s,
            Err(_) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(e) => panic!("failed connecting to bridge unix socket: {e}"),
        }
    };

    // Wait briefly for the hot-switch task to publish line 2 before sending SYN.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let net = GuestNetConfig::default();
    let syn = build_raw_tcp_syn_frame(
        net.gateway_mac,
        net.guest_ip,
        52123,
        Ipv4Addr::new(93, 184, 216, 34),
        80,
    );
    write_frame(&mut stream, &syn).unwrap();

    let http_req = tokio::time::timeout(Duration::from_secs(3), http_rx)
        .await
        .expect("expected hot-switched HTTP CONNECT request to reach mock server")
        .unwrap();
    assert!(
        http_req.starts_with("CONNECT 93.184.216.34:80 HTTP/1.1"),
        "unexpected HTTP CONNECT payload: {http_req}"
    );

    drop(stream);
    drop(stdin);

    let status = tokio::task::spawn_blocking(move || child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success(), "bridge should exit 0 on stdin EOF: {status:?}");
    let _ = tokio::time::timeout(Duration::from_secs(2), http_task).await;
    assert!(!sock_path.exists(), "bridge should delete socket file on clean exit");
}

#[tokio::test(flavor = "current_thread")]
async fn fake_ip_udp_reply_preserves_fake_ip_source_when_proxy_returns_real_ip() {
    // 1. Mock SOCKS5 TCP+UDP Associate returning real server IPv4 (203.0.113.5:9000) in UDP header.
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = tcp_listener.local_addr().unwrap();
    let udp_relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = udp_relay.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let (mut ctrl, _) = tcp_listener.accept().await.unwrap();
        let mut greet = [0u8; 3];
        ctrl.read_exact(&mut greet).await.unwrap();
        ctrl.write_all(&[0x05, 0x00]).await.unwrap();

        let mut req = [0u8; 10];
        ctrl.read_exact(&mut req).await.unwrap();
        assert_eq!(req[1], 0x03); // UDP ASSOCIATE
        let p = relay_addr.port().to_be_bytes();
        ctrl.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, p[0], p[1]])
            .await
            .unwrap();

        let mut pkt = [0u8; 512];
        let (n, peer) = udp_relay.recv_from(&mut pkt).await.unwrap();
        let (dst, body) = decode_udp_datagram(&pkt[..n]).unwrap();
        assert_eq!(dst, TargetAddr::Domain("quic.fake.test".into(), 443));
        assert_eq!(body, b"quic-init");

        // Upstream SOCKS5 server replies with resolved literal IPv4 203.0.113.5:443!
        let real_src = TargetAddr::Ip("203.0.113.5:443".parse().unwrap());
        let mut reply = Vec::new();
        encode_udp_datagram(&real_src, b"quic-ack", &mut reply).unwrap();
        udp_relay.send_to(&reply, peer).await.unwrap();

        let mut hold = [0u8; 1];
        let _ = ctrl.read(&mut hold).await;
    });

    let cfg = BridgeConfig {
        proxy: ProxyConfig {
            protocol: ProxyProtocol::Socks5,
            host: proxy_addr.ip().to_string(),
            port: proxy_addr.port(),
            dns_mode: DnsMode::FakeIp,
            enable_udp: true,
            ..ProxyConfig::default()
        },
        peer_auth: PeerAuthConfig {
            allow_unauthenticated: true,
            ..PeerAuthConfig::default()
        },
        ..BridgeConfig::default()
    };
    let net = cfg.guest_net.clone();
    let (_cfg_tx, cfg_rx) = watch::channel(cfg.proxy.clone());
    let (bridge_stream, mut guest_stream) = tokio::io::duplex(256 * 1024);
    let bridge_task = tokio::spawn(async move {
        run_async_stream_bridge(bridge_stream, cfg, cfg_rx).await.unwrap();
    });

    // Allocate Fake-IP for quic.fake.test via DNS query.
    let q = build_dns_query(0x9988, "quic.fake.test");
    let dns_req = build_udp_frame(net.gateway_mac, net.guest_ip, 51001, net.gateway_ip, 53, &q);
    write_frame_async(&mut guest_stream, &dns_req).await.unwrap();

    let mut rx_frame = Vec::with_capacity(2048);
    tokio::time::timeout(
        Duration::from_secs(3),
        read_frame_async(&mut guest_stream, &mut rx_frame),
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap();
    let dns_eth = EthernetFrame::new_checked(&rx_frame).unwrap();
    let dns_ip = Ipv4Packet::new_checked(dns_eth.payload()).unwrap();
    let dns_udp = UdpPacket::new_checked(dns_ip.payload()).unwrap();
    let recs = extract_a_records(dns_udp.payload());
    let fake_ip = recs[0].1;

    // Guest sends QUIC UDP to Fake-IP -> reply frame to guest MUST spoof back `fake_ip`!
    let udp_req = build_udp_frame(net.gateway_mac, net.guest_ip, 55000, fake_ip, 443, b"quic-init");
    write_frame_async(&mut guest_stream, &udp_req).await.unwrap();

    tokio::time::timeout(
        Duration::from_secs(3),
        read_frame_async(&mut guest_stream, &mut rx_frame),
    )
    .await
    .expect("timed out waiting for Fake-IP UDP reply")
    .unwrap()
    .unwrap();
    let reply_eth = EthernetFrame::new_checked(&rx_frame).unwrap();
    let reply_ip = Ipv4Packet::new_checked(reply_eth.payload()).unwrap();
    assert_eq!(
        reply_ip.src_addr(),
        fake_ip,
        "Fake-IP UDP reply must use guest's Fake-IP so connected UDP sockets do not drop it"
    );
    let reply_udp = UdpPacket::new_checked(reply_ip.payload()).unwrap();
    assert_eq!(reply_udp.src_port(), 443);
    assert_eq!(reply_udp.dst_port(), 55000);
    assert_eq!(reply_udp.payload(), b"quic-ack");

    drop(guest_stream);
    server_task.abort();
    bridge_task.await.unwrap();
}
