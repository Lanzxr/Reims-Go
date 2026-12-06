use crate::config::GuestNetConfig;
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{
    ArpOperation, ArpPacket, ArpRepr, DhcpOption, DhcpPacket, DhcpRepr, EthernetAddress,
    EthernetFrame, EthernetProtocol, EthernetRepr, IpAddress, IpProtocol, Ipv4Address, Ipv4Packet,
    Ipv4Repr, UdpPacket, UdpRepr, DHCP_CLIENT_PORT, DHCP_SERVER_PORT,
};

/// Directly handle ARP requests at L2 **before** packets reach `smoltcp::Interface`.
///
/// Why this is critical: when `smoltcp` runs with `set_any_ip(true)` so it can accept
/// arbitrary outbound TCP destinations, `Interface::has_ip_addr` returns `true` for
/// *every* IP address. Feeding ARP into `smoltcp` would therefore answer the guest's
/// Duplicate Address Detection (DAD) probe for its own `10.77.0.2` address, causing
/// macOS/Linux guests to mark `10.77.0.2` as conflicted and drop networking.
///
/// By handling ARP here, we reply **only** when `target_protocol_addr == net.gateway_ip`.
pub fn maybe_handle_arp(frame_bytes: &[u8], net: &GuestNetConfig) -> Option<Vec<u8>> {
    let eth = EthernetFrame::new_checked(frame_bytes).ok()?;
    if eth.ethertype() != EthernetProtocol::Arp {
        return None;
    }

    let arp_pkt = ArpPacket::new_checked(eth.payload()).ok()?;
    let arp = ArpRepr::parse(&arp_pkt).ok()?;
    let ArpRepr::EthernetIpv4 {
        operation: ArpOperation::Request,
        source_hardware_addr,
        source_protocol_addr,
        target_protocol_addr,
        ..
    } = arp
    else {
        return None;
    };

    if target_protocol_addr != net.gateway_ip {
        return None;
    }

    let gw_mac = EthernetAddress(net.gateway_mac);
    let reply_arp = ArpRepr::EthernetIpv4 {
        operation: ArpOperation::Reply,
        source_hardware_addr: gw_mac,
        source_protocol_addr: net.gateway_ip,
        target_hardware_addr: source_hardware_addr,
        target_protocol_addr: source_protocol_addr,
    };
    let reply_eth = EthernetRepr {
        src_addr: gw_mac,
        dst_addr: source_hardware_addr,
        ethertype: EthernetProtocol::Arp,
    };

    let mut out = vec![0u8; reply_eth.buffer_len() + reply_arp.buffer_len()];
    let mut eth_out = EthernetFrame::new_unchecked(&mut out);
    reply_eth.emit(&mut eth_out);
    let mut arp_out = ArpPacket::new_unchecked(eth_out.payload_mut());
    reply_arp.emit(&mut arp_out);
    Some(out)
}

/// Inspect an Ethernet frame and, if it is a DHCPv4 client message (`UDP 68 -> 67`),
/// emit the corresponding DHCPv4 `OFFER`, `ACK`, or `NAK` Ethernet frame.
///
/// Returns `Some(reply_frame)` when the frame was a DHCP packet that should be consumed
/// (even if dropped without reply), wait: specifically returns `Some(Some(frame))` if a
/// reply was built, `Some(None)` if it was a DHCP frame needing no reply, or `None` if
/// the frame is not DHCP. Here we return `DhcpOutcome`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DhcpOutcome {
    NotDhcp,
    Handled(Option<Vec<u8>>),
}

pub fn maybe_handle_dhcpv4(frame_bytes: &[u8], net: &GuestNetConfig) -> DhcpOutcome {
    let Ok(eth) = EthernetFrame::new_checked(frame_bytes) else {
        return DhcpOutcome::NotDhcp;
    };
    if eth.ethertype() != EthernetProtocol::Ipv4 {
        return DhcpOutcome::NotDhcp;
    }

    let caps = ChecksumCapabilities::ignored();
    let Ok(ip_pkt) = Ipv4Packet::new_checked(eth.payload()) else {
        return DhcpOutcome::NotDhcp;
    };
    let Ok(ip) = Ipv4Repr::parse(&ip_pkt, &caps) else {
        return DhcpOutcome::NotDhcp;
    };
    if ip.next_header != IpProtocol::Udp {
        return DhcpOutcome::NotDhcp;
    }

    let Ok(udp_pkt) = UdpPacket::new_checked(ip_pkt.payload()) else {
        return DhcpOutcome::NotDhcp;
    };
    let src_addr = IpAddress::Ipv4(ip.src_addr);
    let dst_addr = IpAddress::Ipv4(ip.dst_addr);
    let Ok(udp) = UdpRepr::parse(&udp_pkt, &src_addr, &dst_addr, &caps) else {
        return DhcpOutcome::NotDhcp;
    };

    if udp.src_port != DHCP_CLIENT_PORT || udp.dst_port != DHCP_SERVER_PORT {
        return DhcpOutcome::NotDhcp;
    }

    let Ok(dhcp_pkt) = DhcpPacket::new_checked(udp_pkt.payload()) else {
        return DhcpOutcome::Handled(None);
    };
    let Ok(req) = DhcpRepr::parse(&dhcp_pkt) else {
        return DhcpOutcome::Handled(None);
    };

    use smoltcp::wire::DhcpMessageType as Msg;

    let dns_octets = net.dns_server_ip.octets();
    let dns_opt = [DhcpOption {
        kind: 6,
        data: &dns_octets,
    }];

    let reply_repr = match req.message_type {
        Msg::Discover => Some(DhcpRepr {
            message_type: Msg::Offer,
            transaction_id: req.transaction_id,
            secs: 0,
            client_hardware_address: req.client_hardware_address,
            client_ip: Ipv4Address::UNSPECIFIED,
            your_ip: net.guest_ip,
            server_ip: net.gateway_ip,
            router: Some(net.gateway_ip),
            subnet_mask: Some(net.subnet_mask),
            relay_agent_ip: req.relay_agent_ip,
            broadcast: req.broadcast,
            requested_ip: None,
            client_identifier: None,
            server_identifier: Some(net.gateway_ip),
            parameter_request_list: None,
            dns_servers: None,
            max_size: None,
            lease_duration: Some(net.lease_seconds),
            renew_duration: Some(net.lease_seconds / 2),
            rebind_duration: Some((net.lease_seconds * 7) / 8),
            additional_options: &dns_opt,
        }),
        Msg::Request => {
            if let Some(sid) = req.server_identifier {
                if sid != net.gateway_ip {
                    return DhcpOutcome::Handled(None);
                }
            }
            let wrong_requested = req
                .requested_ip
                .is_some_and(|ip_req| ip_req != net.guest_ip);
            let wrong_ciaddr = !req.client_ip.is_unspecified() && req.client_ip != net.guest_ip;

            if wrong_requested || wrong_ciaddr {
                Some(DhcpRepr {
                    message_type: Msg::Nak,
                    transaction_id: req.transaction_id,
                    secs: 0,
                    client_hardware_address: req.client_hardware_address,
                    client_ip: Ipv4Address::UNSPECIFIED,
                    your_ip: Ipv4Address::UNSPECIFIED,
                    server_ip: net.gateway_ip,
                    router: None,
                    subnet_mask: None,
                    relay_agent_ip: req.relay_agent_ip,
                    broadcast: true,
                    requested_ip: None,
                    client_identifier: None,
                    server_identifier: Some(net.gateway_ip),
                    parameter_request_list: None,
                    dns_servers: None,
                    max_size: None,
                    lease_duration: None,
                    renew_duration: None,
                    rebind_duration: None,
                    additional_options: &[],
                })
            } else {
                Some(DhcpRepr {
                    message_type: Msg::Ack,
                    transaction_id: req.transaction_id,
                    secs: 0,
                    client_hardware_address: req.client_hardware_address,
                    client_ip: req.client_ip,
                    your_ip: net.guest_ip,
                    server_ip: net.gateway_ip,
                    router: Some(net.gateway_ip),
                    subnet_mask: Some(net.subnet_mask),
                    relay_agent_ip: req.relay_agent_ip,
                    broadcast: req.broadcast,
                    requested_ip: None,
                    client_identifier: None,
                    server_identifier: Some(net.gateway_ip),
                    parameter_request_list: None,
                    dns_servers: None,
                    max_size: None,
                    lease_duration: Some(net.lease_seconds),
                    renew_duration: Some(net.lease_seconds / 2),
                    rebind_duration: Some((net.lease_seconds * 7) / 8),
                    additional_options: &dns_opt,
                })
            }
        }
        Msg::Inform => Some(DhcpRepr {
            message_type: Msg::Ack,
            transaction_id: req.transaction_id,
            secs: 0,
            client_hardware_address: req.client_hardware_address,
            client_ip: req.client_ip,
            your_ip: Ipv4Address::UNSPECIFIED,
            server_ip: net.gateway_ip,
            router: Some(net.gateway_ip),
            subnet_mask: Some(net.subnet_mask),
            relay_agent_ip: req.relay_agent_ip,
            broadcast: req.broadcast,
            requested_ip: None,
            client_identifier: None,
            server_identifier: Some(net.gateway_ip),
            parameter_request_list: None,
            dns_servers: None,
            max_size: None,
            lease_duration: None,
            renew_duration: None,
            rebind_duration: None,
            additional_options: &dns_opt,
        }),
        _ => None,
    };

    let Some(reply) = reply_repr else {
        return DhcpOutcome::Handled(None);
    };

    let dst_eth = if reply.broadcast || reply.message_type == Msg::Nak {
        EthernetAddress::BROADCAST
    } else {
        req.client_hardware_address
    };
    let dst_ip = if reply.broadcast || req.client_ip.is_unspecified() || reply.message_type == Msg::Nak
    {
        Ipv4Address::BROADCAST
    } else {
        req.client_ip
    };

    let frame = emit_dhcp_frame(net.gateway_mac, net.gateway_ip, dst_eth, dst_ip, &reply);
    DhcpOutcome::Handled(frame)
}

fn emit_dhcp_frame(
    src_mac: [u8; 6],
    src_ip: Ipv4Address,
    dst_mac: EthernetAddress,
    dst_ip: Ipv4Address,
    dhcp: &DhcpRepr<'_>,
) -> Option<Vec<u8>> {
    let dhcp_len = dhcp.buffer_len();
    let udp_repr = UdpRepr {
        src_port: DHCP_SERVER_PORT,
        dst_port: DHCP_CLIENT_PORT,
    };
    let udp_len = udp_repr.header_len() + dhcp_len;
    let ip_repr = Ipv4Repr {
        src_addr: src_ip,
        dst_addr: dst_ip,
        next_header: IpProtocol::Udp,
        payload_len: udp_len,
        hop_limit: 64,
    };
    let eth_repr = EthernetRepr {
        src_addr: EthernetAddress(src_mac),
        dst_addr: dst_mac,
        ethertype: EthernetProtocol::Ipv4,
    };

    let total_len = eth_repr.buffer_len() + ip_repr.buffer_len() + udp_len;
    let mut frame = vec![0u8; total_len];
    let tx_caps = ChecksumCapabilities::default();

    let mut eth_frame = EthernetFrame::new_unchecked(&mut frame);
    eth_repr.emit(&mut eth_frame);

    let mut ip_pkt = Ipv4Packet::new_unchecked(eth_frame.payload_mut());
    ip_repr.emit(&mut ip_pkt, &tx_caps);

    let src = IpAddress::Ipv4(src_ip);
    let dst = IpAddress::Ipv4(dst_ip);
    let mut udp_pkt = UdpPacket::new_unchecked(ip_pkt.payload_mut());
    let mut emit_ok = true;
    udp_repr.emit(
        &mut udp_pkt,
        &src,
        &dst,
        dhcp_len,
        |buf| {
            let mut pkt = DhcpPacket::new_unchecked(buf);
            if dhcp.emit(&mut pkt).is_err() {
                emit_ok = false;
            }
        },
        &tx_caps,
    );

    if emit_ok { Some(frame) } else { None }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn build_arp_request(
        sender_mac: EthernetAddress,
        sender_ip: Ipv4Addr,
        target_ip: Ipv4Addr,
    ) -> Vec<u8> {
        let arp = ArpRepr::EthernetIpv4 {
            operation: ArpOperation::Request,
            source_hardware_addr: sender_mac,
            source_protocol_addr: sender_ip,
            target_hardware_addr: EthernetAddress([0; 6]),
            target_protocol_addr: target_ip,
        };
        let eth = EthernetRepr {
            src_addr: sender_mac,
            dst_addr: EthernetAddress::BROADCAST,
            ethertype: EthernetProtocol::Arp,
        };
        let mut buf = vec![0u8; eth.buffer_len() + arp.buffer_len()];
        let mut eth_pkt = EthernetFrame::new_unchecked(&mut buf);
        eth.emit(&mut eth_pkt);
        let mut arp_pkt = ArpPacket::new_unchecked(eth_pkt.payload_mut());
        arp.emit(&mut arp_pkt);
        buf
    }

    fn build_dhcp_client_frame(
        guest_mac: EthernetAddress,
        msg_type: smoltcp::wire::DhcpMessageType,
        requested_ip: Option<Ipv4Addr>,
        server_id: Option<Ipv4Addr>,
    ) -> Vec<u8> {
        let dhcp = DhcpRepr {
            message_type: msg_type,
            transaction_id: 0x1234_5678,
            secs: 0,
            client_hardware_address: guest_mac,
            client_ip: Ipv4Address::UNSPECIFIED,
            your_ip: Ipv4Address::UNSPECIFIED,
            server_ip: Ipv4Address::UNSPECIFIED,
            router: None,
            subnet_mask: None,
            relay_agent_ip: Ipv4Address::UNSPECIFIED,
            broadcast: true,
            requested_ip,
            client_identifier: None,
            server_identifier: server_id,
            parameter_request_list: None,
            dns_servers: None,
            max_size: None,
            lease_duration: None,
            renew_duration: None,
            rebind_duration: None,
            additional_options: &[],
        };
        let dhcp_len = dhcp.buffer_len();
        let udp = UdpRepr {
            src_port: DHCP_CLIENT_PORT,
            dst_port: DHCP_SERVER_PORT,
        };
        let udp_len = udp.header_len() + dhcp_len;
        let ip = Ipv4Repr {
            src_addr: Ipv4Address::UNSPECIFIED,
            dst_addr: Ipv4Address::BROADCAST,
            next_header: IpProtocol::Udp,
            payload_len: udp_len,
            hop_limit: 64,
        };
        let eth = EthernetRepr {
            src_addr: guest_mac,
            dst_addr: EthernetAddress::BROADCAST,
            ethertype: EthernetProtocol::Ipv4,
        };
        let mut frame = vec![0u8; eth.buffer_len() + ip.buffer_len() + udp_len];
        let caps = ChecksumCapabilities::default();
        let mut eth_pkt = EthernetFrame::new_unchecked(&mut frame);
        eth.emit(&mut eth_pkt);
        let mut ip_pkt = Ipv4Packet::new_unchecked(eth_pkt.payload_mut());
        ip.emit(&mut ip_pkt, &caps);
        let mut udp_pkt = UdpPacket::new_unchecked(ip_pkt.payload_mut());
        udp.emit(
            &mut udp_pkt,
            &IpAddress::Ipv4(Ipv4Address::UNSPECIFIED),
            &IpAddress::Ipv4(Ipv4Address::BROADCAST),
            dhcp_len,
            |buf| {
                let mut pkt = DhcpPacket::new_unchecked(buf);
                dhcp.emit(&mut pkt).unwrap();
            },
            &caps,
        );
        frame
    }

    #[test]
    fn arp_replies_only_for_gateway_and_ignores_guest_dad_probe() {
        let net = GuestNetConfig::default();
        let guest_mac = EthernetAddress([0x52, 0x54, 0x00, 0x6b, 0xdd, 0xf6]);

        // Guest DAD probe for its own 10.77.0.2 MUST receive no reply.
        let dad = build_arp_request(guest_mac, Ipv4Addr::UNSPECIFIED, net.guest_ip);
        assert!(maybe_handle_arp(&dad, &net).is_none());

        // ARP query for gateway 10.77.0.1 MUST reply with gateway MAC.
        let req = build_arp_request(guest_mac, net.guest_ip, net.gateway_ip);
        let reply = maybe_handle_arp(&req, &net).expect("gateway ARP should reply");
        let eth = EthernetFrame::new_checked(&reply).unwrap();
        let arp = ArpRepr::parse(&ArpPacket::new_checked(eth.payload()).unwrap()).unwrap();
        assert_eq!(
            arp,
            ArpRepr::EthernetIpv4 {
                operation: ArpOperation::Reply,
                source_hardware_addr: EthernetAddress(net.gateway_mac),
                source_protocol_addr: net.gateway_ip,
                target_hardware_addr: guest_mac,
                target_protocol_addr: net.guest_ip,
            }
        );
    }

    #[test]
    fn dhcpv4_discover_request_and_nak_flow() {
        use smoltcp::wire::DhcpMessageType as Msg;
        let net = GuestNetConfig::default();
        let guest_mac = EthernetAddress([0x52, 0x54, 0x00, 0x6b, 0xdd, 0xf6]);

        // 1. Discover -> Offer
        let discover = build_dhcp_client_frame(guest_mac, Msg::Discover, None, None);
        let DhcpOutcome::Handled(Some(offer_raw)) = maybe_handle_dhcpv4(&discover, &net) else {
            panic!("expected DHCP Offer");
        };
        let offer_eth = EthernetFrame::new_checked(&offer_raw).unwrap();
        let offer_ip = Ipv4Packet::new_checked(offer_eth.payload()).unwrap();
        let offer_udp = UdpPacket::new_checked(offer_ip.payload()).unwrap();
        let offer_pkt = DhcpPacket::new_checked(offer_udp.payload()).unwrap();
        let offer = DhcpRepr::parse(&offer_pkt).unwrap();
        assert_eq!(offer.message_type, Msg::Offer);
        assert_eq!(offer.your_ip, net.guest_ip);
        assert_eq!(offer.router, Some(net.gateway_ip));
        assert_eq!(offer.subnet_mask, Some(net.subnet_mask));
        assert_eq!(offer.dns_servers.unwrap().as_slice(), &[net.dns_server_ip]);

        // 2. Request for 10.77.0.2 -> Ack
        let request = build_dhcp_client_frame(
            guest_mac,
            Msg::Request,
            Some(net.guest_ip),
            Some(net.gateway_ip),
        );
        let DhcpOutcome::Handled(Some(ack_raw)) = maybe_handle_dhcpv4(&request, &net) else {
            panic!("expected DHCP Ack");
        };
        let ack_eth = EthernetFrame::new_checked(&ack_raw).unwrap();
        let ack_ip = Ipv4Packet::new_checked(ack_eth.payload()).unwrap();
        let ack_udp = UdpPacket::new_checked(ack_ip.payload()).unwrap();
        let ack_pkt = DhcpPacket::new_checked(ack_udp.payload()).unwrap();
        let ack = DhcpRepr::parse(&ack_pkt).unwrap();
        assert_eq!(ack.message_type, Msg::Ack);
        assert_eq!(ack.your_ip, net.guest_ip);

        // 3. Request for wrong IP (e.g. stale 10.0.2.15) -> Nak
        let stale_req = build_dhcp_client_frame(
            guest_mac,
            Msg::Request,
            Some(Ipv4Addr::new(10, 0, 2, 15)),
            Some(net.gateway_ip),
        );
        let DhcpOutcome::Handled(Some(nak_raw)) = maybe_handle_dhcpv4(&stale_req, &net) else {
            panic!("expected DHCP Nak");
        };
        let nak_eth = EthernetFrame::new_checked(&nak_raw).unwrap();
        let nak_ip = Ipv4Packet::new_checked(nak_eth.payload()).unwrap();
        let nak_udp = UdpPacket::new_checked(nak_ip.payload()).unwrap();
        let nak_pkt = DhcpPacket::new_checked(nak_udp.payload()).unwrap();
        let nak = DhcpRepr::parse(&nak_pkt).unwrap();
        assert_eq!(nak.message_type, Msg::Nak);
    }
}
