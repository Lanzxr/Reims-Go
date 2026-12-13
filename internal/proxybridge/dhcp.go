package proxybridge

import (
	"bytes"
	"encoding/binary"
	"net/netip"
)

const (
	etherTypeARP  = 0x0806
	etherTypeIPv4 = 0x0800

	ipProtoICMP = 1
	ipProtoTCP  = 6
	ipProtoUDP  = 17

	dhcpServerPort = 67
	dhcpClientPort = 68

	dhcpMagicCookie = 0x63825363
)

const (
	dhcpMsgDiscover = 1
	dhcpMsgOffer    = 2
	dhcpMsgRequest  = 3
	dhcpMsgAck      = 5
	dhcpMsgNak      = 6
	dhcpMsgInform   = 8
)

type guestNetConfig struct {
	gatewayMAC   [6]byte
	gatewayIP    netip.Addr
	guestIP      netip.Addr
	subnetMask   [4]byte
	subnetPrefix netip.Prefix
	dnsServerIP  netip.Addr
	mtu          uint32
	leaseSeconds uint32
}

func defaultGuestNetConfig() guestNetConfig {
	return guestNetConfig{
		gatewayMAC:   [6]byte{0x52, 0x54, 0x00, 0x77, 0x00, 0x01},
		gatewayIP:    netip.AddrFrom4([4]byte{10, 77, 0, 1}),
		guestIP:      netip.AddrFrom4([4]byte{10, 77, 0, 2}),
		subnetMask:   [4]byte{255, 255, 255, 0},
		subnetPrefix: netip.MustParsePrefix("10.77.0.0/24"),
		dnsServerIP:  netip.AddrFrom4([4]byte{10, 77, 0, 1}),
		mtu:          1500,
		leaseSeconds: 86400,
	}
}

func (g guestNetConfig) inSameSubnet(ip netip.Addr) bool {
	return g.subnetPrefix.Contains(ip)
}

func isUnicastMAC(mac [6]byte) bool {
	return (mac[0]&0x01) == 0 && mac != [6]byte{}
}

func checksumSum(b []byte, init uint32) uint32 {
	sum := init
	for len(b) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(b[:2]))
		b = b[2:]
	}
	if len(b) == 1 {
		sum += uint32(b[0]) << 8
	}
	return sum
}

func checksumFold(sum uint32) uint16 {
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func buildUDPIPv4EthFrame(
	srcMAC, dstMAC [6]byte,
	srcIP, dstIP [4]byte,
	srcPort, dstPort uint16,
	payload []byte,
) ([]byte, bool) {
	if len(payload) > maxUDPPayloadLen {
		return nil, false
	}
	udpLen := 8 + len(payload)
	totalLen := 14 + 20 + udpLen
	out := make([]byte, totalLen)

	// Ethernet II header.
	copy(out[0:6], dstMAC[:])
	copy(out[6:12], srcMAC[:])
	binary.BigEndian.PutUint16(out[12:14], etherTypeIPv4)

	// IPv4 header.
	ip := out[14:34]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+udpLen))
	ip[6] = 0x40 // DF
	ip[8] = 64   // TTL
	ip[9] = ipProtoUDP
	copy(ip[12:16], srcIP[:])
	copy(ip[16:20], dstIP[:])
	binary.BigEndian.PutUint16(ip[10:12], checksumFold(checksumSum(ip, 0)))

	// UDP header + payload.
	udp := out[34:]
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(udpLen))
	copy(udp[8:], payload)

	var psum uint32
	psum = checksumSum(srcIP[:], psum)
	psum = checksumSum(dstIP[:], psum)
	psum += uint32(ipProtoUDP) + uint32(udpLen)
	psum = checksumSum(udp, psum)
	csum := checksumFold(psum)
	if csum == 0 {
		csum = 0xffff
	}
	binary.BigEndian.PutUint16(udp[6:8], csum)
	return out, true
}

// maybeHandleARP answers Ethernet IPv4 ARP Requests ONLY for netCfg.gatewayIP so guest
// Duplicate Address Detection (DAD) probes for 10.77.0.2 never false-conflict.
func maybeHandleARP(frame []byte, netCfg guestNetConfig) ([]byte, bool) {
	if len(frame) < 42 || binary.BigEndian.Uint16(frame[12:14]) != etherTypeARP {
		return nil, false
	}
	arp := frame[14:42]
	htype := binary.BigEndian.Uint16(arp[0:2])
	ptype := binary.BigEndian.Uint16(arp[2:4])
	hlen, plen := arp[4], arp[5]
	op := binary.BigEndian.Uint16(arp[6:8])
	if htype != 1 || ptype != etherTypeIPv4 || hlen != 6 || plen != 4 || op != 1 {
		return nil, false
	}
	tpa := netip.AddrFrom4([4]byte(arp[24:28]))
	if tpa != netCfg.gatewayIP {
		return nil, false
	}

	var sha [6]byte
	copy(sha[:], arp[8:14])
	spa := arp[14:18]
	gwIP := netCfg.gatewayIP.As4()

	out := make([]byte, 42)
	copy(out[0:6], sha[:])
	copy(out[6:12], netCfg.gatewayMAC[:])
	binary.BigEndian.PutUint16(out[12:14], etherTypeARP)

	rep := out[14:42]
	binary.BigEndian.PutUint16(rep[0:2], 1)
	binary.BigEndian.PutUint16(rep[2:4], etherTypeIPv4)
	rep[4] = 6
	rep[5] = 4
	binary.BigEndian.PutUint16(rep[6:8], 2) // Reply
	copy(rep[8:14], netCfg.gatewayMAC[:])
	copy(rep[14:18], gwIP[:])
	copy(rep[18:24], sha[:])
	copy(rep[24:28], spa)
	return out, true
}

func parseARPReply(frame []byte, netCfg guestNetConfig) ([6]byte, netip.Addr, bool) {
	if len(frame) < 42 || binary.BigEndian.Uint16(frame[12:14]) != etherTypeARP {
		return [6]byte{}, netip.Addr{}, false
	}
	arp := frame[14:42]
	if binary.BigEndian.Uint16(arp[0:2]) != 1 ||
		binary.BigEndian.Uint16(arp[2:4]) != etherTypeIPv4 ||
		arp[4] != 6 || arp[5] != 4 ||
		binary.BigEndian.Uint16(arp[6:8]) != 2 {
		return [6]byte{}, netip.Addr{}, false
	}
	var sha [6]byte
	copy(sha[:], arp[8:14])
	spa := netip.AddrFrom4([4]byte(arp[14:18]))
	if !isUnicastMAC(sha) || !netCfg.inSameSubnet(spa) || spa == netCfg.gatewayIP {
		return [6]byte{}, netip.Addr{}, false
	}
	return sha, spa, true
}

func parseIPv4Header(pkt []byte) (ihl int, totalLen int, proto uint8, srcIP, dstIP netip.Addr, ok bool) {
	if len(pkt) < 20 || (pkt[0]>>4) != 4 {
		return 0, 0, 0, netip.Addr{}, netip.Addr{}, false
	}
	ihl = int(pkt[0]&0x0f) * 4
	totalLen = int(binary.BigEndian.Uint16(pkt[2:4]))
	if ihl < 20 || totalLen < ihl || totalLen > len(pkt) {
		return 0, 0, 0, netip.Addr{}, netip.Addr{}, false
	}
	// Reject fragmented IPv4 packets (MF=1 or non-zero fragment offset) before L4 inspection.
	if (binary.BigEndian.Uint16(pkt[6:8]) & 0x3FFF) != 0 {
		return 0, 0, 0, netip.Addr{}, netip.Addr{}, false
	}
	return ihl, totalLen, pkt[9], netip.AddrFrom4([4]byte(pkt[12:16])), netip.AddrFrom4([4]byte(pkt[16:20])), true
}

func parseUDP(pkt []byte) (srcPort, dstPort uint16, payload []byte, ok bool) {
	if len(pkt) < 8 {
		return 0, 0, nil, false
	}
	udpLen := int(binary.BigEndian.Uint16(pkt[4:6]))
	if udpLen < 8 || udpLen > len(pkt) {
		return 0, 0, nil, false
	}
	return binary.BigEndian.Uint16(pkt[0:2]), binary.BigEndian.Uint16(pkt[2:4]), pkt[8:udpLen], true
}

type dhcpRequestInfo struct {
	msgType     byte
	xid         uint32
	flags       uint16
	ciaddr      netip.Addr
	giaddr      [4]byte
	chaddr      [16]byte
	serverID    *netip.Addr
	requestedIP *netip.Addr
}

func parseDHCPv4Request(bootp []byte) (dhcpRequestInfo, bool) {
	var info dhcpRequestInfo
	if len(bootp) < 240 || bootp[0] != 1 { // BOOTREQUEST
		return info, false
	}
	if binary.BigEndian.Uint32(bootp[236:240]) != dhcpMagicCookie {
		return info, false
	}
	info.xid = binary.BigEndian.Uint32(bootp[4:8])
	info.flags = binary.BigEndian.Uint16(bootp[10:12])
	info.ciaddr = netip.AddrFrom4([4]byte(bootp[12:16]))
	copy(info.giaddr[:], bootp[24:28])
	copy(info.chaddr[:], bootp[28:44])

	opts := bootp[240:]
	for i := 0; i < len(opts); {
		code := opts[i]
		i++
		if code == 0 {
			continue
		}
		if code == 255 {
			break
		}
		if i >= len(opts) {
			break
		}
		olen := int(opts[i])
		i++
		if i+olen > len(opts) {
			break
		}
		val := opts[i : i+olen]
		i += olen
		switch code {
		case 53:
			if olen == 1 {
				info.msgType = val[0]
			}
		case 50:
			if olen == 4 {
				ip := netip.AddrFrom4([4]byte(val))
				info.requestedIP = &ip
			}
		case 54:
			if olen == 4 {
				ip := netip.AddrFrom4([4]byte(val))
				info.serverID = &ip
			}
		}
	}
	return info, info.msgType != 0
}

// maybeHandleDHCPv4 inspects an Ethernet frame and returns (true, replyFrame) if it is a
// DHCPv4 client packet (replyFrame may be nil when ignored without reply), or (false, nil).
func maybeHandleDHCPv4(frame []byte, netCfg guestNetConfig) (bool, []byte) {
	if len(frame) < 14+20+8 || binary.BigEndian.Uint16(frame[12:14]) != etherTypeIPv4 {
		return false, nil
	}
	ihl, totalLen, proto, _, _, ok := parseIPv4Header(frame[14:])
	if !ok || proto != ipProtoUDP {
		return false, nil
	}
	srcPort, dstPort, bootp, ok := parseUDP(frame[14+ihl : 14+totalLen])
	if !ok || srcPort != dhcpClientPort || dstPort != dhcpServerPort {
		return false, nil
	}
	req, ok := parseDHCPv4Request(bootp)
	if !ok {
		return true, nil
	}

	var replyType byte
	var yourIP netip.Addr
	includeLeaseOpts := false
	broadcast := (req.flags & 0x8000) != 0

	switch req.msgType {
	case dhcpMsgDiscover:
		replyType = dhcpMsgOffer
		yourIP = netCfg.guestIP
		includeLeaseOpts = true
	case dhcpMsgRequest:
		if req.serverID != nil && *req.serverID != netCfg.gatewayIP {
			return true, nil
		}
		wrongReq := req.requestedIP != nil && *req.requestedIP != netCfg.guestIP
		wrongCi := req.ciaddr.IsValid() && !req.ciaddr.IsUnspecified() && req.ciaddr != netCfg.guestIP
		if wrongReq || wrongCi {
			replyType = dhcpMsgNak
			yourIP = netip.AddrFrom4([4]byte{})
			broadcast = true
		} else {
			replyType = dhcpMsgAck
			yourIP = netCfg.guestIP
			includeLeaseOpts = true
		}
	case dhcpMsgInform:
		replyType = dhcpMsgAck
		yourIP = netip.AddrFrom4([4]byte{})
	default:
		return true, nil
	}

	payload := encodeDHCPv4Reply(req, replyType, yourIP, includeLeaseOpts, netCfg)
	var dstMAC [6]byte
	var dstIP [4]byte
	if broadcast || replyType == dhcpMsgNak || !req.ciaddr.IsValid() || req.ciaddr.IsUnspecified() {
		dstMAC = [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
		dstIP = [4]byte{255, 255, 255, 255}
	} else {
		copy(dstMAC[:], frame[6:12])
		dstIP = yourIP.As4()
	}
	gwIP := netCfg.gatewayIP.As4()
	reply, ok := buildUDPIPv4EthFrame(netCfg.gatewayMAC, dstMAC, gwIP, dstIP, dhcpServerPort, dhcpClientPort, payload)
	if !ok {
		return true, nil
	}
	return true, reply
}

func encodeDHCPv4Reply(
	req dhcpRequestInfo,
	msgType byte,
	yourIP netip.Addr,
	includeLease bool,
	netCfg guestNetConfig,
) []byte {
	var buf bytes.Buffer
	buf.Grow(300)
	hdr := make([]byte, 240)
	hdr[0] = 2 // BOOTREPLY
	hdr[1] = 1 // Ethernet
	hdr[2] = 6
	binary.BigEndian.PutUint32(hdr[4:8], req.xid)
	binary.BigEndian.PutUint16(hdr[10:12], req.flags)
	if req.msgType != dhcpMsgDiscover && msgType != dhcpMsgNak {
		c4 := req.ciaddr.As4()
		copy(hdr[12:16], c4[:])
	}
	y4 := yourIP.As4()
	copy(hdr[16:20], y4[:])
	gw4 := netCfg.gatewayIP.As4()
	copy(hdr[20:24], gw4[:])
	copy(hdr[24:28], req.giaddr[:])
	copy(hdr[28:44], req.chaddr[:])
	binary.BigEndian.PutUint32(hdr[236:240], dhcpMagicCookie)
	buf.Write(hdr)

	buf.Write([]byte{53, 1, msgType})
	buf.Write([]byte{54, 4})
	buf.Write(gw4[:])

	if msgType != dhcpMsgNak {
		buf.Write([]byte{1, 4})
		buf.Write(netCfg.subnetMask[:])
		buf.Write([]byte{3, 4})
		buf.Write(gw4[:])
		dns4 := netCfg.dnsServerIP.As4()
		buf.Write([]byte{6, 4})
		buf.Write(dns4[:])
	}
	if includeLease {
		writeDHCPOptU32(&buf, 51, netCfg.leaseSeconds)
		writeDHCPOptU32(&buf, 58, netCfg.leaseSeconds/2)
		writeDHCPOptU32(&buf, 59, (netCfg.leaseSeconds*7)/8)
	}
	buf.WriteByte(255)
	for buf.Len() < 300 {
		buf.WriteByte(0)
	}
	return buf.Bytes()
}

func writeDHCPOptU32(buf *bytes.Buffer, code byte, val uint32) {
	var b [6]byte
	b[0] = code
	b[1] = 4
	binary.BigEndian.PutUint32(b[2:6], val)
	buf.Write(b[:])
}
