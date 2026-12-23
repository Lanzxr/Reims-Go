package proxybridge

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"strings"
)

const (
	dnsPort               = 53
	qtypeA                = 1
	qtypeAAAA             = 28
	qclassIN              = 1
	maxTCPDNSMsgLen       = 16_384
	maxDNSWireNameLen     = 255
	maxDNSPresentationLen = 253
	maxUDPPayloadLen      = maxEthFrameLen - 14 - 20 - 8
	maxUDPDNSReplyLen     = 1472
	fakeIPDefaultTTL      = 15
)

type dnsQueryKey struct {
	qname  string
	qtype  uint16
	qclass uint16
}

type dnsQuestion struct {
	id          uint16
	qname       string
	qtype       uint16
	qclass      uint16
	questionEnd int
}

func parseDNSQuery(packet []byte) (dnsQuestion, bool) {
	if len(packet) < 12 {
		return dnsQuestion{}, false
	}
	id := binary.BigEndian.Uint16(packet[0:2])
	flags := binary.BigEndian.Uint16(packet[2:4])
	if (flags & 0x8000) != 0 {
		return dnsQuestion{}, false
	}
	qdcount := binary.BigEndian.Uint16(packet[4:6])
	if qdcount == 0 {
		return dnsQuestion{}, false
	}
	qname, off, ok := readDNSName(packet, 12)
	if !ok || off+4 > len(packet) {
		return dnsQuestion{}, false
	}
	qtype := binary.BigEndian.Uint16(packet[off : off+2])
	qclass := binary.BigEndian.Uint16(packet[off+2 : off+4])
	return dnsQuestion{
		id:          id,
		qname:       qname,
		qtype:       qtype,
		qclass:      qclass,
		questionEnd: off + 4,
	}, true
}

func buildDNSHeaderReply(query []byte, rcode byte, ancount uint16, tail []byte) ([]byte, bool) {
	q, ok := parseDNSQuery(query)
	if !ok || q.questionEnd+len(tail) > maxUDPDNSReplyLen {
		return nil, false
	}
	rd := query[2] & 0x01
	out := make([]byte, q.questionEnd+len(tail))
	copy(out, query[:q.questionEnd])
	out[2] = 0x80 | (query[2] & 0x78) | rd
	out[3] = 0x80 | (rcode & 0x0F)
	binary.BigEndian.PutUint16(out[4:6], 1)
	binary.BigEndian.PutUint16(out[6:8], ancount)
	clear(out[8:12])
	if len(tail) > 0 {
		copy(out[q.questionEnd:], tail)
	}
	return out, true
}

func buildIPReply(query []byte, ip netip.Addr, ttl uint32) ([]byte, bool) {
	if !ip.Is4() {
		return nil, false
	}
	var rr [16]byte
	rr[0], rr[1] = 0xC0, 0x0C
	binary.BigEndian.PutUint16(rr[2:4], qtypeA)
	binary.BigEndian.PutUint16(rr[4:6], qclassIN)
	binary.BigEndian.PutUint32(rr[6:10], ttl)
	binary.BigEndian.PutUint16(rr[10:12], 4)
	a4 := ip.As4()
	copy(rr[12:16], a4[:])
	return buildDNSHeaderReply(query, 0, 1, rr[:])
}

func buildEmptyNOERROR(query []byte) ([]byte, bool) {
	return buildDNSHeaderReply(query, 0, 0, nil)
}

func buildNXDOMAIN(query []byte) ([]byte, bool) {
	return buildDNSHeaderReply(query, 3, 0, nil)
}

func buildRefused(query []byte) ([]byte, bool) {
	return buildDNSHeaderReply(query, 5, 0, nil)
}

func buildServfail(query []byte) ([]byte, bool) {
	return buildDNSHeaderReply(query, 2, 0, nil)
}

func buildFormerr(query []byte) ([]byte, bool) {
	if len(query) < 12 || (query[2]&0x80) != 0 {
		return nil, false
	}
	rd := query[2] & 0x01
	out := make([]byte, 12)
	copy(out, query[:12])
	out[2] = 0x80 | (query[2] & 0x78) | rd
	out[3] = 0x81 // RA=1, RCODE=1 (FORMERR)
	clear(out[4:12])
	return out, true
}

func buildTruncatedReply(response []byte) ([]byte, bool) {
	if len(response) < 12 {
		return nil, false
	}
	var out []byte
	if _, next, ok := readDNSName(response, 12); ok && next+4 <= len(response) && next+4 <= maxUDPDNSReplyLen {
		out = append([]byte(nil), response[:next+4]...)
		binary.BigEndian.PutUint16(out[4:6], 1)
	} else {
		out = append([]byte(nil), response[:12]...)
		clear(out[4:6])
	}
	out[2] |= 0x82 // QR=1, TC=1
	clear(out[6:12])
	return out, true
}

type aRecord struct {
	domain string
	ip     netip.Addr
}

func extractARecords(response []byte) []aRecord {
	if len(response) < 12 {
		return nil
	}
	qdcount := int(binary.BigEndian.Uint16(response[4:6]))
	ancount := int(binary.BigEndian.Uint16(response[6:8]))

	offset := 12
	firstQName := ""
	for i := 0; i < qdcount; i++ {
		name, next, ok := readDNSName(response, offset)
		if !ok || next+4 > len(response) {
			return nil
		}
		if i == 0 && name != "" {
			firstQName = name
		}
		offset = next + 4
	}

	var out []aRecord
	for i := 0; i < ancount; i++ {
		rrName, next, ok := readDNSName(response, offset)
		if !ok || next+10 > len(response) {
			break
		}
		rtype := binary.BigEndian.Uint16(response[next : next+2])
		rclass := binary.BigEndian.Uint16(response[next+2 : next+4])
		rdlen := int(binary.BigEndian.Uint16(response[next+8 : next+10]))
		rdataStart := next + 10
		rdataEnd := rdataStart + rdlen
		if rdataEnd > len(response) {
			break
		}
		if rtype == qtypeA && rclass == qclassIN && rdlen == 4 {
			ip := netip.AddrFrom4([4]byte(response[rdataStart:rdataEnd]))
			dom := firstQName
			if dom == "" {
				dom = rrName
			}
			if dom != "" {
				out = append(out, aRecord{domain: dom, ip: ip})
			}
		}
		offset = rdataEnd
	}
	return out
}

func readDNSName(packet []byte, start int) (string, int, bool) {
	var labels []string
	pos := start
	endPos := -1
	jumps := 0
	wireOctets := 0

	for {
		if pos >= len(packet) {
			return "", 0, false
		}
		lenByte := packet[pos]
		if (lenByte & 0xC0) == 0xC0 {
			if pos+1 >= len(packet) {
				return "", 0, false
			}
			if endPos < 0 {
				endPos = pos + 2
			}
			ptr := (int(lenByte&0x3F) << 8) | int(packet[pos+1])
			pos = ptr
			jumps++
			if jumps > 16 {
				return "", 0, false
			}
			continue
		}
		if (lenByte & 0xC0) != 0 {
			return "", 0, false
		}
		if lenByte == 0 {
			if wireOctets+1 > maxDNSWireNameLen {
				return "", 0, false
			}
			next := endPos
			if next < 0 {
				next = pos + 1
			}
			joined := strings.Join(labels, ".")
			if len(joined) > maxDNSPresentationLen {
				return "", 0, false
			}
			return joined, next, true
		}
		l := int(lenByte)
		wireOctets += 1 + l
		if wireOctets+1 > maxDNSWireNameLen {
			return "", 0, false
		}
		labelStart := pos + 1
		labelEnd := labelStart + l
		if labelEnd > len(packet) {
			return "", 0, false
		}
		rawLabel := packet[labelStart:labelEnd]
		for _, b := range rawLabel {
			if b == 0 || b < 0x20 || b == 0x7f || b == ' ' || b == '\t' || b == '\r' || b == '\n' {
				return "", 0, false
			}
		}
		labels = append(labels, strings.ToLower(string(rawLabel)))
		pos = labelEnd
	}
}

func isSafeRoutableDomain(domain string) bool {
	trimmed := strings.TrimRight(domain, ".")
	if trimmed == "" || len(trimmed) > maxDNSPresentationLen {
		return false
	}
	unbracketed := strings.TrimSuffix(strings.TrimPrefix(trimmed, "["), "]")
	if _, err := netip.ParseAddr(unbracketed); err == nil {
		return false
	}
	lower := strings.ToLower(trimmed)
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") {
		return false
	}
	for _, label := range strings.Split(lower, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		if strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for i := 0; i < len(label); i++ {
			b := label[i]
			valid := (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '-' || b == '_'
			if !valid {
				return false
			}
		}
	}
	return true
}

// isLocalNonInternetDomain detects Bonjour/DNS-SD discovery, single-label
// unqualified names, and private reverse-DNS lookups (RFC 1918 / link-local /
// CGNAT / ULA) so guest OS boot never stalls proxy DNS connections.
func isLocalNonInternetDomain(domain string) bool {
	lower := strings.ToLower(strings.TrimRight(domain, "."))
	if lower == "" {
		return false
	}
	if !strings.Contains(lower, ".") {
		return true
	}
	for _, suffix := range []string{
		"._tcp.local",
		"._udp.local",
		".local.arpa",
		".home.arpa",
		".localdomain",
	} {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
	}
	if strings.Contains(lower, "._dns-sd._udp.") {
		return true
	}
	if lower == "in-addr.arpa" || lower == "ip6.arpa" {
		return true
	}
	if strings.HasSuffix(lower, ".in-addr.arpa") {
		for _, prefix := range []string{
			".10.in-addr.arpa",
			".127.in-addr.arpa",
			".0.in-addr.arpa",
			".254.169.in-addr.arpa",
			".168.192.in-addr.arpa",
		} {
			if strings.HasSuffix(lower, prefix) || lower == strings.TrimPrefix(prefix, ".") {
				return true
			}
		}
		for b := 16; b <= 31; b++ {
			suffix := ".172.in-addr.arpa"
			mid := string(byte('0'+b/10)) + string(byte('0'+b%10))
			if strings.HasSuffix(lower, "."+mid+suffix) || lower == mid+suffix {
				return true
			}
		}
		for b := 64; b <= 127; b++ {
			suffix := ".100.in-addr.arpa"
			var digits string
			if b >= 100 {
				digits = string(byte('0'+b/100)) + string(byte('0'+(b/10)%10)) + string(byte('0'+b%10))
			} else {
				digits = string(byte('0'+b/10)) + string(byte('0'+b%10))
			}
			if strings.HasSuffix(lower, "."+digits+suffix) || lower == digits+suffix {
				return true
			}
		}
	}
	if strings.HasSuffix(lower, ".ip6.arpa") {
		for _, prefix := range []string{
			".8.e.f.ip6.arpa",
			".9.e.f.ip6.arpa",
			".a.e.f.ip6.arpa",
			".b.e.f.ip6.arpa",
			".c.f.ip6.arpa",
			".d.f.ip6.arpa",
		} {
			if strings.HasSuffix(lower, prefix) {
				return true
			}
		}
	}
	return false
}

func adaptDNSReply(query, rawReply []byte) ([]byte, bool) {
	return adaptDNSReplyMaxLen(query, rawReply, maxUDPDNSReplyLen)
}

func adaptDNSReplyMaxLen(query, rawReply []byte, maxLen int) ([]byte, bool) {
	q, ok := parseDNSQuery(query)
	if !ok {
		return nil, false
	}
	if maxLen > 0 && len(rawReply) > maxLen {
		if maxLen <= maxUDPDNSReplyLen {
			truncated, ok := buildTruncatedReply(rawReply)
			if !ok {
				return nil, false
			}
			copy(truncated[0:2], query[0:2])
			truncated[2] = (truncated[2] &^ 0x01) | (query[2] & 0x01)
			return truncated, true
		}
		return nil, false
	}
	if len(rawReply) < 12 || (rawReply[2]&0x80) == 0 {
		return nil, false
	}
	if binary.BigEndian.Uint16(rawReply[4:6]) != 1 {
		return nil, false
	}
	out := append([]byte(nil), rawReply...)
	if len(out) >= q.questionEnd && bytes.EqualFold(out[12:q.questionEnd], query[12:q.questionEnd]) {
		copy(out[12:q.questionEnd], query[12:q.questionEnd])
	} else {
		rname, next, ok := readDNSName(out, 12)
		if !ok || next+4 > len(out) {
			return nil, false
		}
		rtype := binary.BigEndian.Uint16(out[next : next+2])
		rclass := binary.BigEndian.Uint16(out[next+2 : next+4])
		if rname != q.qname || rtype != q.qtype || rclass != q.qclass {
			return nil, false
		}
	}
	copy(out[0:2], query[0:2])
	out[2] = (out[2] &^ 0x01) | (query[2] & 0x01)
	return out, true
}

func buildDNSUDPReplyFrame(
	guestMAC [6]byte,
	netCfg guestNetConfig,
	guestIP, srcIP netip.Addr,
	guestPort, srcPort uint16,
	dnsPayload []byte,
) ([]byte, bool) {
	return buildUDPIPv4EthFrame(
		netCfg.gatewayMAC,
		guestMAC,
		srcIP.As4(),
		guestIP.As4(),
		srcPort,
		guestPort,
		dnsPayload,
	)
}
