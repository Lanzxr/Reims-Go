package proxybridge

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var (
	testGuestMAC   = [6]byte{0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc}
	testGatewayMAC = [6]byte{0x52, 0x54, 0x00, 0x77, 0x00, 0x01}
	testGuestIP    = netip.AddrFrom4([4]byte{10, 77, 0, 2})
	testGatewayIP  = netip.AddrFrom4([4]byte{10, 77, 0, 1})
)

func buildTestDNSQuery(id uint16, domain string, qtype uint16) []byte {
	var q []byte
	q = binary.BigEndian.AppendUint16(q, id)
	q = append(q, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	for _, label := range strings.Split(domain, ".") {
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	q = append(q, 0)
	q = binary.BigEndian.AppendUint16(q, qtype)
	q = binary.BigEndian.AppendUint16(q, qclassIN)
	return q
}

func buildTestARPRequest(srcMAC [6]byte, srcIP, targetIP [4]byte) []byte {
	out := make([]byte, 42)
	copy(out[0:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	copy(out[6:12], srcMAC[:])
	binary.BigEndian.PutUint16(out[12:14], etherTypeARP)
	arp := out[14:42]
	binary.BigEndian.PutUint16(arp[0:2], 1)
	binary.BigEndian.PutUint16(arp[2:4], etherTypeIPv4)
	arp[4], arp[5] = 6, 4
	binary.BigEndian.PutUint16(arp[6:8], 1)
	copy(arp[8:14], srcMAC[:])
	copy(arp[14:18], srcIP[:])
	copy(arp[24:28], targetIP[:])
	return out
}

func buildTestDHCPFrame(srcMAC [6]byte, msgType byte, xid uint32, requestedIP, serverID *[4]byte) []byte {
	bootp := make([]byte, 0, 300)
	hdr := make([]byte, 240)
	hdr[0] = 1
	hdr[1] = 1
	hdr[2] = 6
	binary.BigEndian.PutUint32(hdr[4:8], xid)
	binary.BigEndian.PutUint16(hdr[10:12], 0x8000)
	copy(hdr[28:34], srcMAC[:])
	binary.BigEndian.PutUint32(hdr[236:240], dhcpMagicCookie)
	bootp = append(bootp, hdr...)
	bootp = append(bootp, 53, 1, msgType)
	if requestedIP != nil {
		bootp = append(bootp, 50, 4)
		bootp = append(bootp, requestedIP[:]...)
	}
	if serverID != nil {
		bootp = append(bootp, 54, 4)
		bootp = append(bootp, serverID[:]...)
	}
	bootp = append(bootp, 255)
	for len(bootp) < 300 {
		bootp = append(bootp, 0)
	}
	frame, _ := buildUDPIPv4EthFrame(
		srcMAC,
		[6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		[4]byte{0, 0, 0, 0},
		[4]byte{255, 255, 255, 255},
		dhcpClientPort,
		dhcpServerPort,
		bootp,
	)
	return frame
}

func TestFrameRoundtripAndBounds(t *testing.T) {
	pool := newFramePool()
	var buf strings.Builder
	sample := make([]byte, 64)
	copy(sample, "hello-ethernet")

	pr, pw := io.Pipe()
	go func() {
		defer func() { _ = pw.Close() }()
		if err := writeFrame(pw, sample, pool); err != nil {
			t.Errorf("writeFrame: %v", err)
		}
	}()
	bp, n, err := readFrameInto(pr, pool)
	if err != nil {
		t.Fatalf("readFrameInto: %v", err)
	}
	if n != len(sample) || string((*bp)[:n]) != string(sample) {
		t.Fatalf("roundtrip mismatch: n=%d", n)
	}
	pool.put(bp)

	if _, _, err := readFrameInto(pr, pool); err != io.EOF {
		t.Fatalf("expected io.EOF, got %v", err)
	}
	if err := writeFrame(&buf, []byte{1, 2, 3}, pool); err == nil {
		t.Fatal("expected error for undersized frame")
	}
	if err := writeFrame(&buf, make([]byte, maxEthFrameLen+1), pool); err == nil {
		t.Fatal("expected error for oversized frame")
	}
}

func TestARPDADAndDHCPv4(t *testing.T) {
	netCfg := defaultGuestNetConfig()
	dad := buildTestARPRequest(testGuestMAC, [4]byte{0, 0, 0, 0}, [4]byte{10, 77, 0, 2})
	if _, ok := maybeHandleARP(dad, netCfg); ok {
		t.Fatal("must ignore guest DAD probe for 10.77.0.2")
	}
	gwProbe := buildTestARPRequest(testGuestMAC, [4]byte{10, 77, 0, 2}, [4]byte{10, 77, 0, 1})
	rep, ok := maybeHandleARP(gwProbe, netCfg)
	if !ok || len(rep) != 42 || binary.BigEndian.Uint16(rep[20:22]) != 2 {
		t.Fatalf("expected ARP reply for gateway, got ok=%v len=%d", ok, len(rep))
	}

	disc := buildTestDHCPFrame(testGuestMAC, dhcpMsgDiscover, 0xCAFEBABE, nil, nil)
	handled, offer := maybeHandleDHCPv4(disc, netCfg)
	if !handled || len(offer) == 0 {
		t.Fatal("expected DHCP OFFER")
	}
	offerPayload := offer[14+20+8:]
	if offerPayload[0] != 2 || offerPayload[19] != 2 { // yiaddr 10.77.0.2
		t.Fatalf("unexpected DHCP OFFER yiaddr=%v", offerPayload[16:20])
	}

	badIP := [4]byte{192, 168, 1, 50}
	gw4 := [4]byte{10, 77, 0, 1}
	badReq := buildTestDHCPFrame(testGuestMAC, dhcpMsgRequest, 0xCAFEBABE, &badIP, &gw4)
	handled, nak := maybeHandleDHCPv4(badReq, netCfg)
	if !handled || len(nak) == 0 {
		t.Fatal("expected DHCP NAK for wrong requested IP")
	}
	if !strings.Contains(string(nak[14+20+8+240:]), string([]byte{53, 1, dhcpMsgNak})) {
		t.Fatal("expected DHCP NAK option")
	}
}

func TestKillSwitchPolicy(t *testing.T) {
	netCfg := defaultGuestNetConfig()
	for _, blockLAN := range []bool{true, false} {
		for _, ip := range []string{"0.0.0.0", "127.0.0.1", "169.254.169.254", "224.0.0.251", "255.255.255.255", "10.77.0.1", "10.77.0.99", "240.0.0.1"} {
			if !isBlockedDestination(netip.MustParseAddr(ip), netCfg, blockLAN) {
				t.Fatalf("expected %s blocked (blockLAN=%v)", ip, blockLAN)
			}
		}
		if isBlockedDestination(netip.MustParseAddr("1.1.1.1"), netCfg, blockLAN) {
			t.Fatal("public IP 1.1.1.1 should be allowed")
		}
		if isBlockedDestination(netip.MustParseAddr("198.18.0.2"), netCfg, blockLAN) {
			t.Fatal("Fake-IP 198.18.0.2 should be allowed")
		}
	}
	for _, lan := range []string{"10.0.2.15", "192.168.1.1", "172.16.0.5", "100.64.0.1"} {
		addr := netip.MustParseAddr(lan)
		if !isBlockedDestination(addr, netCfg, true) {
			t.Fatalf("expected %s blocked when blockLAN=true", lan)
		}
		if isBlockedDestination(addr, netCfg, false) {
			t.Fatalf("expected %s allowed when blockLAN=false", lan)
		}
	}
}

func TestDNSValidationFakeIPDomainCacheAndResponseCache(t *testing.T) {
	pool := newFakeIPPool(32)
	domCache := newDomainCache(32)

	for _, blocked := range []string{"localhost", "sub.localhost", "127.0.0.1", "93.184.216.34", "::1"} {
		q := buildTestDNSQuery(0x1111, blocked, qtypeA)
		resp, ok := pool.answerQuery(q)
		if !ok || (resp[3]&0x0F) != 5 {
			t.Fatalf("expected REFUSED for %q", blocked)
		}
		domCache.insert(netip.MustParseAddr("93.184.216.34"), blocked)
		if _, found := domCache.get(netip.MustParseAddr("93.184.216.34")); found {
			t.Fatalf("domainCache must reject %q", blocked)
		}
	}

	cdnIP := netip.MustParseAddr("104.16.1.2")
	domCache.insert(cdnIP, "alpha.example.com")
	if got, ok := domCache.get(cdnIP); !ok || got != "alpha.example.com" {
		t.Fatalf("expected alpha.example.com, got %q (%v)", got, ok)
	}
	domCache.insert(cdnIP, "beta.example.com")
	if _, ok := domCache.get(cdnIP); ok {
		t.Fatal("expected shared CDN IP to become ambiguous")
	}

	// Response cache: TTL clamped to 120s, casing preserved, TTL=0 & SERVFAIL skipped.
	rc := newDNSResponseCache(16)
	t0 := time.Now()
	q1 := buildTestDNSQuery(0x1111, "api.example.com", qtypeA)
	resp, ok := buildIPReply(q1, netip.MustParseAddr("93.184.216.34"), 300)
	if !ok {
		t.Fatal("buildIPReply failed")
	}
	rc.insert(resp, t0)

	q2 := buildTestDNSQuery(0x2222, "API.Example.COM", qtypeA)
	q2[2] &^= 0x01 // RD=0
	hit, ok := rc.lookup(q2, t0.Add(119*time.Second))
	if !ok || binary.BigEndian.Uint16(hit[0:2]) != 0x2222 || (hit[2]&0x01) != 0 {
		t.Fatalf("unexpected cache hit result: ok=%v", ok)
	}
	if _, expiredHit := rc.lookup(q2, t0.Add(120*time.Second)); expiredHit {
		t.Fatal("expected cache entry to expire at clamped 120s")
	}
	if ttl0, _ := buildIPReply(q1, netip.MustParseAddr("1.2.3.4"), 0); len(ttl0) > 0 {
		rc.insert(ttl0, t0)
		if _, ok := rc.lookup(q1, t0); ok {
			t.Fatal("TTL=0 must not be cached")
		}
	}
	if sf, _ := buildServfail(q1); len(sf) > 0 {
		rc.insert(sf, t0)
		if _, ok := rc.lookup(q1, t0); ok {
			t.Fatal("SERVFAIL must not be cached")
		}
	}
}

func TestResolveDNSViaProxyTimeoutAndHeaderValidation(t *testing.T) {
	// 1. Timeout when proxy stalls after HTTP 200.
	ln1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln1.Close() }()
	go func() {
		conn, err := ln1.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = bufio.NewReader(conn).ReadString('\n')
		_, _ = conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		time.Sleep(500 * time.Millisecond)
	}()

	cfg := Config{
		Protocol:    "http",
		Host:        "127.0.0.1",
		Port:        ln1.Addr().(*net.TCPAddr).Port,
		DNSMode:     "proxy_tcp",
		DNSUpstream: "1.1.1.1:53",
	}
	q := buildTestDNSQuery(0x7777, "slow.example.com", qtypeA)
	if _, err := resolveDNSViaProxy(context.Background(), q, cfg, 150*time.Millisecond); err == nil {
		t.Fatal("expected timeout on blackholed post-CONNECT DNS query")
	}

	// 2. Rejects QR=0 or mismatched TX ID from upstream.
	for _, badHdr := range [][4]byte{{0x12, 0x34, 0x81, 0x80}, {0x77, 0x77, 0x01, 0x00}} {
		ln2, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func(hdr [4]byte) {
			defer func() { _ = ln2.Close() }()
			conn, err := ln2.Accept()
			if err != nil {
				return
			}
			defer func() { _ = conn.Close() }()
			br := bufio.NewReader(conn)
			for {
				line, err := br.ReadString('\n')
				if err != nil || line == "\r\n" || line == "\n" {
					break
				}
			}
			_, _ = conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
			var qlenBuf [2]byte
			_, _ = io.ReadFull(br, qlenBuf[:])
			qlen := int(binary.BigEndian.Uint16(qlenBuf[:]))
			tmp := make([]byte, qlen)
			_, _ = io.ReadFull(br, tmp)
			rep := make([]byte, 14)
			binary.BigEndian.PutUint16(rep[:2], 12)
			copy(rep[2:6], hdr[:])
			_, _ = conn.Write(rep)
		}(badHdr)
		cfg.Port = ln2.Addr().(*net.TCPAddr).Port
		if _, err := resolveDNSViaProxy(context.Background(), q, cfg, time.Second); err == nil {
			t.Fatalf("expected error for bad upstream DNS header %v", badHdr)
		}
	}
}

func TestProxyTCPDNSRefuseFormerrCoalesceAndEpochIsolation(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	cfg := Config{
		Protocol:    "http",
		Host:        "127.0.0.1",
		Port:        ln.Addr().(*net.TCPAddr).Port,
		DNSMode:     "proxy_tcp",
		DNSUpstream: "1.1.1.1:53",
	}
	eng := newEngine(cfg, nil)
	ctrlCh := make(chan []byte, 16)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Blocked localhost -> immediate REFUSED, 0 semaphore consumed.
	qLocal := buildTestDNSQuery(0x1111, "localhost", qtypeA)
	eng.handleDNSUDP(ctx, testGuestMAC, cfg, testGuestIP, 53001, netip.MustParseAddr("1.1.1.1"), dnsPort, qLocal, ctrlCh)
	refused := <-ctrlCh
	if (refused[14+20+8+3] & 0x0F) != 5 {
		t.Fatal("expected REFUSED")
	}

	// Malformed QDCOUNT=0 -> immediate FORMERR.
	badQ := []byte{0x33, 0x44, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0}
	eng.handleDNSUDP(ctx, testGuestMAC, cfg, testGuestIP, 53002, netip.MustParseAddr("1.1.1.1"), dnsPort, badQ, ctrlCh)
	formerr := <-ctrlCh
	if (formerr[14+20+8+3] & 0x0F) != 1 {
		t.Fatal("expected FORMERR")
	}

	// Cache hit repopulates DomainCache even if DomainCache missed.
	seedQ := buildTestDNSQuery(0x9999, "cached.example.com", qtypeA)
	seedResp, _ := buildIPReply(seedQ, netip.MustParseAddr("93.184.216.34"), 60)
	eng.dnsMu.Lock()
	eng.dnsCache.insert(seedResp, time.Now())
	eng.dnsMu.Unlock()

	qCached := buildTestDNSQuery(0x2222, "CACHED.Example.COM", qtypeA)
	eng.handleDNSUDP(ctx, testGuestMAC, cfg, testGuestIP, 53003, netip.MustParseAddr("1.1.1.1"), dnsPort, qCached, ctrlCh)
	hitFrame := <-ctrlCh
	if binary.BigEndian.Uint16(hitFrame[14+20+8:14+20+10]) != 0x2222 {
		t.Fatal("expected TX ID rewrite on cache hit")
	}
	if dom, ok := eng.domainCache.get(netip.MustParseAddr("93.184.216.34")); !ok || dom != "cached.example.com" {
		t.Fatalf("expected domainCache sync, got %q (%v)", dom, ok)
	}

	// Coalesce concurrent TX IDs into 1 upstream dial + dedup primary retry + isolate epoch switch.
	eng.ctrlMu.Lock()
	eng.activeCtrl = ctrlCh
	eng.ctrlMu.Unlock()
	qCoalesce1 := buildTestDNSQuery(0x6001, "coalesce.example.com", qtypeA)
	qCoalesce2 := buildTestDNSQuery(0x6002, "Coalesce.Example.COM", qtypeA)
	eng.handleDNSUDP(ctx, testGuestMAC, cfg, testGuestIP, 53011, netip.MustParseAddr("1.1.1.1"), dnsPort, qCoalesce1, ctrlCh)
	eng.handleDNSUDP(ctx, testGuestMAC, cfg, testGuestIP, 53011, netip.MustParseAddr("1.1.1.1"), dnsPort, qCoalesce1, ctrlCh)
	eng.handleDNSUDP(ctx, testGuestMAC, cfg, testGuestIP, 53012, netip.MustParseAddr("1.1.1.1"), dnsPort, qCoalesce2, ctrlCh)
	cKey := dnsQueryKey{qname: "coalesce.example.com", qtype: qtypeA, qclass: qclassIN}
	eng.dnsMu.Lock()
	entry := eng.inflightDNS[cKey]
	eng.dnsMu.Unlock()
	if entry == nil || len(entry.waiters) != 1 {
		t.Fatalf("expected 1 coalesced waiter after primary retry dedup, got %+v", entry)
	}
	// Config switch drains primary + waiters with SERVFAIL and increments epoch cleanly.
	eng.applyConfig(cfg)
	sf1 := <-ctrlCh
	sf2 := <-ctrlCh
	if (sf1[14+20+8+3]&0x0F) != 2 || (sf2[14+20+8+3]&0x0F) != 2 {
		t.Fatal("expected immediate SERVFAIL for drained primary and waiter on epoch change")
	}

	// HTTP injection & preread checks + SOCKS5 UDP roundtrip.
	t1 := proxyTarget{isDomain: true, domain: "bad\r\nhost", port: 80}
	if hasControlOrSpace(t1.hostPort()) != true {
		t.Fatal("expected control detection")
	}
	udpTarget := proxyTarget{isDomain: true, domain: "quic.example.com", port: 443}
	dgram, err := encodeSOCKS5UDPDatagram(udpTarget, []byte("ping"))
	if err != nil {
		t.Fatal(err)
	}
	decodedTarget, body, err := decodeSOCKS5UDPDatagram(dgram)
	if err != nil || !decodedTarget.isDomain || decodedTarget.domain != "quic.example.com" || string(body) != "ping" {
		t.Fatalf("unexpected decoded SOCKS5 UDP: %+v %q %v", decodedTarget, body, err)
	}
}

func TestTCPDNSPopulatesDomainCacheAndPreservesLargeReply(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	dialCount := 0
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			dialCount++
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				r := bufio.NewReader(conn)
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					if line == "\r\n" {
						break
					}
				}
				_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
				var hdr [2]byte
				if _, err := io.ReadFull(r, hdr[:]); err != nil {
					return
				}
				qlen := int(binary.BigEndian.Uint16(hdr[:]))
				q := make([]byte, qlen)
				if _, err := io.ReadFull(r, q); err != nil {
					return
				}
				rep, _ := buildIPReply(q, netip.MustParseAddr("93.184.216.99"), 60)
				out := make([]byte, 2+len(rep))
				binary.BigEndian.PutUint16(out[:2], uint16(len(rep)))
				copy(out[2:], rep)
				_, _ = conn.Write(out)
			}(c)
		}
	}()

	cfg := Config{
		Protocol:    "http",
		Host:        "127.0.0.1",
		Port:        ln.Addr().(*net.TCPAddr).Port,
		DNSMode:     "proxy_tcp",
		DNSUpstream: "1.1.1.1:53",
	}
	eng := newEngine(cfg, nil)
	q1 := buildTestDNSQuery(0x7788, "tcpdns.example.com", qtypeA)
	rep1, ok := eng.resolveGatewayDNSTCPQuery(context.Background(), q1)
	if !ok || binary.BigEndian.Uint16(rep1[0:2]) != 0x7788 {
		t.Fatalf("unexpected TCP DNS reply ok=%v len=%d", ok, len(rep1))
	}
	dom, cachedOK := eng.domainCache.get(netip.MustParseAddr("93.184.216.99"))
	if !cachedOK || dom != "tcpdns.example.com" {
		t.Fatalf("expected domainCache populated from TCP DNS, got %q (%v)", dom, cachedOK)
	}

	// Second query hits dnsCache with rewritten TX ID and 0 additional proxy dials.
	q2 := buildTestDNSQuery(0x7799, "tcpdns.example.com", qtypeA)
	rep2, ok := eng.resolveGatewayDNSTCPQuery(context.Background(), q2)
	if !ok || binary.BigEndian.Uint16(rep2[0:2]) != 0x7799 {
		t.Fatalf("expected cached TCP DNS reply with TX 0x7799, got ok=%v", ok)
	}
	if dialCount != 1 {
		t.Fatalf("expected 1 upstream proxy dial before cache hit, got %d", dialCount)
	}

	// Oversized TCP DNS reply (> maxUDPDNSReplyLen) must NOT be truncated with TC=1 over TCP.
	largeRaw, _ := buildIPReply(q1, netip.MustParseAddr("93.184.216.99"), 60)
	largeRaw = append(largeRaw, make([]byte, maxUDPDNSReplyLen)...)
	adaptedTCP, ok := adaptDNSReplyMaxLen(q2, largeRaw, maxTCPDNSMsgLen)
	if !ok || len(adaptedTCP) != len(largeRaw) || (adaptedTCP[2]&0x02) != 0 {
		t.Fatalf("expected untruncated TCP reply, got ok=%v len=%d flags=%#x", ok, len(adaptedTCP), adaptedTCP[2])
	}
}

func TestDNSLocalShortCircuitAndFakeIPNonARecords(t *testing.T) {
	cfg := Config{
		Protocol:    "socks5",
		Host:        "127.0.0.1",
		Port:        1, // unreachable: local queries must never dial proxy
		DNSMode:     "proxy_tcp",
		DNSUpstream: "1.1.1.1:53",
	}
	eng := newEngine(cfg, nil)
	ctrlCh := make(chan []byte, 8)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	for _, dom := range []string{"_http._tcp.local", "1.0.77.10.in-addr.arpa", "_dns-sd._udp.0.77.0.10.in-addr.arpa", "wpad"} {
		q := buildTestDNSQuery(0x3131, dom, qtypeA)
		eng.handleDNSUDP(ctx, testGuestMAC, cfg, testGuestIP, 54001, testGatewayIP, dnsPort, q, ctrlCh)
		frame := <-ctrlCh
		if rcode := frame[14+20+8+3] & 0x0F; rcode != 3 {
			t.Fatalf("%s UDP rcode = %d, want 3 (NXDOMAIN)", dom, rcode)
		}
		tcpRep, ok := eng.resolveGatewayDNSTCPQuery(ctx, q)
		if !ok || (tcpRep[3]&0x0F) != 3 {
			t.Fatalf("%s TCP rcode = %d (ok=%v), want 3 (NXDOMAIN)", dom, tcpRep[3]&0x0F, ok)
		}
	}

	// Fake-IP mode: HTTPS (Type 65) / SVCB (Type 64) must return empty NOERROR instead of SERVFAIL.
	qHTTPS := buildTestDNSQuery(0x4141, "apple.com", 65)
	repHTTPS, ok := eng.fakePool.answerQuery(qHTTPS)
	if !ok || (repHTTPS[3]&0x0F) != 0 || binary.BigEndian.Uint16(repHTTPS[6:8]) != 0 {
		t.Fatalf("fake_ip HTTPS reply ok=%v rcode=%d ancount=%d, want NOERROR NODATA", ok, repHTTPS[3]&0x0F, binary.BigEndian.Uint16(repHTTPS[6:8]))
	}
	qLocal := buildTestDNSQuery(0x4242, "10.0.77.10.in-addr.arpa", 12)
	repLocal, ok := eng.fakePool.answerQuery(qLocal)
	if !ok || (repLocal[3]&0x0F) != 3 {
		t.Fatalf("fake_ip private PTR reply ok=%v rcode=%d, want NXDOMAIN", ok, repLocal[3]&0x0F)
	}
}

func TestProxyDNSHedgedFailoverAndStickyFastPath(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	var cfDials atomic.Int32
	var googleDials atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				r := bufio.NewReader(conn)
				reqLine, err := r.ReadString('\n')
				if err != nil {
					return
				}
				for {
					line, err := r.ReadString('\n')
					if err != nil || line == "\r\n" || line == "\n" {
						break
					}
				}
				if strings.Contains(reqLine, "8.8.8.8:53") {
					googleDials.Add(1)
					_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
					var hdr [2]byte
					if _, err := io.ReadFull(r, hdr[:]); err != nil {
						return
					}
					q := make([]byte, binary.BigEndian.Uint16(hdr[:]))
					if _, err := io.ReadFull(r, q); err != nil {
						return
					}
					rep, _ := buildIPReply(q, netip.MustParseAddr("93.184.216.34"), 120)
					out := make([]byte, 2+len(rep))
					binary.BigEndian.PutUint16(out[:2], uint16(len(rep)))
					copy(out[2:], rep)
					_, _ = conn.Write(out)
					return
				}
				if strings.Contains(reqLine, "1.1.1.1:53") {
					cfDials.Add(1)
				}
				_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
			}(c)
		}
	}()

	cfg := Config{
		Protocol:    "http",
		Host:        "127.0.0.1",
		Port:        ln.Addr().(*net.TCPAddr).Port,
		DNSMode:     "proxy_tcp",
		DNSUpstream: "1.1.1.1:53",
	}
	eng := newEngine(cfg, nil)
	defer eng.dnsTransport.reset()

	q1 := buildTestDNSQuery(0x5101, "first-new.example.com", qtypeA)
	rep1, err := eng.resolveUpstreamDNS(context.Background(), q1, cfg)
	if err != nil || binary.BigEndian.Uint16(rep1[0:2]) != 0x5101 {
		t.Fatalf("expected failover to 8.8.8.8:53, got err=%v", err)
	}
	if cfDials.Load() != 1 || googleDials.Load() != 1 {
		t.Fatalf("expected 1 cf dial and 1 google dial on first failover, got cf=%d google=%d", cfDials.Load(), googleDials.Load())
	}

	// Second query must use sticky fast-path (8.8.8.8:53) directly without touching 1.1.1.1:53.
	q2 := buildTestDNSQuery(0x5102, "second-new.example.com", qtypeA)
	rep2, err := eng.resolveUpstreamDNS(context.Background(), q2, cfg)
	if err != nil || binary.BigEndian.Uint16(rep2[0:2]) != 0x5102 {
		t.Fatalf("expected sticky fast-path hit, got err=%v", err)
	}
	if cfDials.Load() != 1 || googleDials.Load() != 2 {
		t.Fatalf("expected sticky fast path to skip 1.1.1.1:53, got cf=%d google=%d", cfDials.Load(), googleDials.Load())
	}
}

func TestQueryDoHViaProxyHTTP2(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/dns-message" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		q, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read err", http.StatusBadRequest)
			return
		}
		rep, ok := buildIPReply(q, netip.MustParseAddr("142.250.190.78"), 60)
		if !ok {
			http.Error(w, "bad query", http.StatusBadRequest)
			return
		}
		// Simulate DoH servers that zero TX ID on wire response; helper must restore query TX ID.
		rep[0], rep[1] = 0, 0
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(rep)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	q := buildTestDNSQuery(0x8899, "doh.example.com", qtypeA)
	rep, err := queryDoHViaProxy(context.Background(), srv.Client(), srv.URL+"/dns-query", q, 2*time.Second)
	if err != nil {
		t.Fatalf("queryDoHViaProxy: %v", err)
	}
	if binary.BigEndian.Uint16(rep[0:2]) != 0x8899 {
		t.Fatalf("expected restored TX ID 0x8899, got %#x", binary.BigEndian.Uint16(rep[0:2]))
	}
}
