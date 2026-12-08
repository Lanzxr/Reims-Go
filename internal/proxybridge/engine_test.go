package proxybridge

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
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

type testGuestStack struct {
	conn   net.Conn
	chEP   *channel.Endpoint
	stk    *stack.Stack
	cancel context.CancelFunc
	ctrlCh chan []byte
	pool   *framePool
}

func startTestGuestStack(t *testing.T, sock string) *testGuestStack {
	t.Helper()
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatalf("dial unix: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	netCfg := defaultGuestNetConfig()
	chEP := channel.New(256, netCfg.mtu, tcpip.LinkAddress(testGuestMAC[:]))
	stk := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	_ = stk.CreateNIC(1, chEP)
	_ = stk.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: netip.PrefixFrom(testGuestIP, 24),
	}, stack.AddressProperties{})
	stk.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})

	gs := &testGuestStack{
		conn:   conn,
		chEP:   chEP,
		stk:    stk,
		cancel: cancel,
		ctrlCh: make(chan []byte, 64),
		pool:   newFramePool(),
	}

	go func() {
		for {
			pkt := chEP.ReadContext(ctx)
			if pkt == nil {
				return
			}
			frame := wrapEthernetIPv4(testGuestMAC, testGatewayMAC, pkt)
			pkt.DecRef()
			if len(frame) >= minEthFrameLen {
				if err := writeFrame(conn, frame, gs.pool); err != nil {
					return
				}
			}
		}
	}()

	go func() {
		for {
			bp, n, err := readFrameInto(conn, gs.pool)
			if err != nil {
				return
			}
			frame := append([]byte(nil), (*bp)[:n]...)
			gs.pool.put(bp)
			if len(frame) < 14 {
				continue
			}
			if binary.BigEndian.Uint16(frame[12:14]) != etherTypeIPv4 {
				select {
				case gs.ctrlCh <- frame:
				default:
				}
				continue
			}
			ihl, totalLen, proto, _, _, ok := parseIPv4Header(frame[14:])
			if ok && proto == ipProtoTCP && totalLen >= ihl+20 {
				pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
					Payload: buffer.MakeWithData(frame[14 : 14+totalLen]),
				})
				chEP.InjectInbound(header.IPv4ProtocolNumber, pkt)
				pkt.DecRef()
				continue
			}
			select {
			case gs.ctrlCh <- frame:
			default:
			}
		}
	}()

	return gs
}

func (g *testGuestStack) sendRaw(t *testing.T, frame []byte) {
	t.Helper()
	if err := writeFrame(g.conn, frame, g.pool); err != nil {
		t.Fatalf("sendRaw: %v", err)
	}
}

func (g *testGuestStack) recvFrame(t *testing.T, timeout time.Duration) []byte {
	t.Helper()
	select {
	case f := <-g.ctrlCh:
		return f
	case <-time.After(timeout):
		t.Fatal("timed out waiting for guest frame")
		return nil
	}
}

func (g *testGuestStack) close() {
	g.cancel()
	_ = g.conn.Close()
	g.chEP.Close()
	g.stk.Destroy()
}

func shortTempSocket(t *testing.T, name string) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "pb-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, name)
}

func TestIntegrationDHCPARPDADAndSOCKS5WithProxyTcpDNS(t *testing.T) {
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = proxyLn.Close() }()

	go func() {
		for connIdx := 0; connIdx < 2; connIdx++ {
			sock, err := proxyLn.Accept()
			if err != nil {
				return
			}
			go func(idx int, s net.Conn) {
				defer func() { _ = s.Close() }()
				var meth [4]byte
				_, _ = io.ReadFull(s, meth[:])
				_, _ = s.Write([]byte{0x05, 0x02}) // user/pass
				var ulen [2]byte
				_, _ = io.ReadFull(s, ulen[:])
				u := make([]byte, ulen[1])
				_, _ = io.ReadFull(s, u)
				var plen [1]byte
				_, _ = io.ReadFull(s, plen[:])
				p := make([]byte, plen[0])
				_, _ = io.ReadFull(s, p)
				if string(u) != "u1" || string(p) != "p1" {
					return
				}
				_, _ = s.Write([]byte{0x01, 0x00})

				var req [4]byte
				_, _ = io.ReadFull(s, req[:])
				if req[3] == 0x01 { // IPv4 -> 1.1.1.1:53 DNS
					var addr [6]byte
					_, _ = io.ReadFull(s, addr[:])
					_, _ = s.Write([]byte{0x05, 0, 0, 1, 127, 0, 0, 1, 0, 53})
					var ql [2]byte
					_, _ = io.ReadFull(s, ql[:])
					q := make([]byte, int(binary.BigEndian.Uint16(ql[:])))
					_, _ = io.ReadFull(s, q)
					resp, _ := buildIPReply(q, netip.MustParseAddr("93.184.216.34"), 60)
					var out []byte
					out = binary.BigEndian.AppendUint16(out, uint16(len(resp)))
					out = append(out, resp...)
					_, _ = s.Write(out)
				} else if req[3] == 0x03 { // Domain -> test.reims.local:8080
					var dl [1]byte
					_, _ = io.ReadFull(s, dl[:])
					dom := make([]byte, dl[0])
					_, _ = io.ReadFull(s, dom)
					var pb [2]byte
					_, _ = io.ReadFull(s, pb[:])
					if string(dom) != "test.reims.local" || binary.BigEndian.Uint16(pb[:]) != 8080 {
						t.Errorf("unexpected SOCKS5 domain target %q:%d", dom, binary.BigEndian.Uint16(pb[:]))
						return
					}
					_, _ = s.Write([]byte{0x05, 0, 0, 1, 127, 0, 0, 1, 0, 80})
					httpReq := make([]byte, 18)
					_, _ = io.ReadFull(s, httpReq)
					if string(httpReq) == "GET / HTTP/1.1\r\n\r\n" {
						_, _ = s.Write([]byte("HTTP/1.1 200 OK\r\n\r\nhello-from-socks5"))
					}
				}
			}(connIdx, sock)
		}
	}()

	sockPath := shortTempSocket(t, "b.sock")
	b, err := Open(Config{
		Protocol:             "socks5",
		Host:                 "127.0.0.1",
		Port:                 proxyLn.Addr().(*net.TCPAddr).Port,
		Username:             "u1",
		Password:             "p1",
		DNSMode:              "proxy_tcp",
		DNSUpstream:          "1.1.1.1:53",
		BlockLAN:             true,
		ResetOnSwitch:        true,
		GuestMAC:             "52:54:00:aa:bb:cc",
		SocketPath:           sockPath,
		AllowUnauthenticated: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()

	guest := startTestGuestStack(t, sockPath)
	defer guest.close()

	// 1. ARP DAD for 10.77.0.2 must NOT receive a reply; ARP for 10.77.0.1 MUST reply.
	guest.sendRaw(t, buildTestARPRequest(testGuestMAC, [4]byte{0, 0, 0, 0}, [4]byte{10, 77, 0, 2}))
	guest.sendRaw(t, buildTestARPRequest(testGuestMAC, [4]byte{10, 77, 0, 2}, [4]byte{10, 77, 0, 1}))
	arpRep := guest.recvFrame(t, 2*time.Second)
	if binary.BigEndian.Uint16(arpRep[12:14]) != etherTypeARP || arpRep[28] != 10 || arpRep[31] != 1 {
		t.Fatalf("expected ARP reply from 10.77.0.1, got %x", arpRep[28:32])
	}

	// 2. DHCP Discover -> Offer.
	guest.sendRaw(t, buildTestDHCPFrame(testGuestMAC, dhcpMsgDiscover, 0x12345678, nil, nil))
	offer := guest.recvFrame(t, 2*time.Second)
	if offer[14+20+8+19] != 2 {
		t.Fatalf("expected DHCP OFFER for 10.77.0.2, got %v", offer[14+20+8+16:14+20+8+20])
	}

	// 3. DNS over proxy_tcp -> 93.184.216.34 + populates DomainCache.
	dnsQ := buildTestDNSQuery(0xABCD, "test.reims.local", qtypeA)
	dnsFrame, _ := buildUDPIPv4EthFrame(testGuestMAC, testGatewayMAC, [4]byte{10, 77, 0, 2}, [4]byte{10, 77, 0, 1}, 55111, 53, dnsQ)
	guest.sendRaw(t, dnsFrame)
	dnsRep := guest.recvFrame(t, 3*time.Second)
	if dnsRep[len(dnsRep)-4] != 93 || dnsRep[len(dnsRep)-1] != 34 {
		t.Fatalf("expected 93.184.216.34 in DNS answer, got %v", dnsRep[len(dnsRep)-4:])
	}

	// 4. TCP connect to 93.184.216.34:8080 must arrive at SOCKS5 proxy as test.reims.local:8080.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tc, err := gonet.DialTCP(guest.stk, tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4([4]byte{93, 184, 216, 34}),
		Port: 8080,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("gonet.DialTCP: %v", err)
	}
	defer func() { _ = tc.Close() }()
	_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := tc.Write([]byte("GET / HTTP/1.1\r\n\r\n")); err != nil {
		t.Fatalf("write HTTP: %v", err)
	}
	got, err := io.ReadAll(tc)
	if err != nil && !errors.Is(err, io.EOF) {
		t.Fatalf("read HTTP: %v", err)
	}
	if !strings.Contains(string(got), "hello-from-socks5") {
		t.Fatalf("unexpected TCP response: %q (ctx err=%v)", got, ctx.Err())
	}
}

func TestIntegrationHotSwitchFakeIPKillSwitchAndUDP(t *testing.T) {
	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = httpLn.Close() }()

	go func() {
		for {
			conn, err := httpLn.Accept()
			if err != nil {
				return
			}
			go func(s net.Conn) {
				defer func() { _ = s.Close() }()
				br := bufio.NewReader(s)
				reqLine, err := br.ReadString('\n')
				if err != nil {
					return
				}
				for {
					line, err := br.ReadString('\n')
					if err != nil || line == "\r\n" || line == "\n" {
						break
					}
				}
				if strings.HasPrefix(reqLine, "CONNECT app.fake.test:443 ") {
					_, _ = s.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
					buf := make([]byte, 4)
					_, _ = io.ReadFull(br, buf)
					if string(buf) == "PING" {
						_, _ = s.Write([]byte("PONG"))
					}
				}
			}(conn)
		}
	}()

	sockPath := shortTempSocket(t, "hs.sock")
	b, err := Open(Config{
		Protocol:             "socks5",
		Host:                 "127.0.0.1",
		Port:                 1080,
		DNSMode:              "proxy_tcp",
		BlockLAN:             true,
		ResetOnSwitch:        true,
		GuestMAC:             "52:54:00:aa:bb:cc",
		SocketPath:           sockPath,
		AllowUnauthenticated: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()

	guest := startTestGuestStack(t, sockPath)
	defer guest.close()

	// Hot-switch to HTTP CONNECT + fake_ip.
	if err := b.UpdateProxy(Config{
		Protocol:      "http",
		Host:          "127.0.0.1",
		Port:          httpLn.Addr().(*net.TCPAddr).Port,
		DNSMode:       "fake_ip",
		BlockLAN:      true,
		ResetOnSwitch: true,
	}); err != nil {
		t.Fatalf("UpdateProxy: %v", err)
	}

	// Kill Switch: non-53 UDP in HTTP mode must be dropped cleanly (never dial).
	nonDNS, _ := buildUDPIPv4EthFrame(testGuestMAC, testGatewayMAC, [4]byte{10, 77, 0, 2}, [4]byte{1, 1, 1, 1}, 50000, 443, []byte("dropme"))
	guest.sendRaw(t, nonDNS)

	// Fake-IP DNS returns 198.18.x.x locally.
	fq := buildTestDNSQuery(0x3333, "app.fake.test", qtypeA)
	ff, _ := buildUDPIPv4EthFrame(testGuestMAC, testGatewayMAC, [4]byte{10, 77, 0, 2}, [4]byte{10, 77, 0, 1}, 55222, 53, fq)
	guest.sendRaw(t, ff)
	fRep := guest.recvFrame(t, 2*time.Second)
	fakeIP := netip.AddrFrom4([4]byte(fRep[len(fRep)-4:]))
	if !isFakeIP(fakeIP) {
		t.Fatalf("expected Fake-IP in 198.18.0.0/15, got %v", fakeIP)
	}

	// TCP connect to Fake-IP reaches HTTP proxy as CONNECT app.fake.test:443.
	tc, err := gonet.DialTCP(guest.stk, tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4(fakeIP.As4()),
		Port: 443,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("DialTCP fake_ip: %v", err)
	}
	defer func() { _ = tc.Close() }()
	_ = tc.SetDeadline(time.Now().Add(4 * time.Second))
	_, _ = tc.Write([]byte("PING"))
	pong := make([]byte, 4)
	if _, err := io.ReadFull(tc, pong); err != nil || string(pong) != "PONG" {
		t.Fatalf("expected PONG, got %q err=%v", pong, err)
	}

	// Fake-IP TCP/53 to 10.77.0.1:53 resolves locally without touching proxy.
	tcpDNS, err := gonet.DialTCP(guest.stk, tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4([4]byte{10, 77, 0, 1}),
		Port: 53,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("DialTCP local fake dns: %v", err)
	}
	defer func() { _ = tcpDNS.Close() }()
	_ = tcpDNS.SetDeadline(time.Now().Add(3 * time.Second))
	tq := buildTestDNSQuery(0x4444, "local-tcp.fake.test", qtypeA)
	framed := binary.BigEndian.AppendUint16(nil, uint16(len(tq)))
	framed = append(framed, tq...)
	_, _ = tcpDNS.Write(framed)
	var rlen [2]byte
	if _, err := io.ReadFull(tcpDNS, rlen[:]); err != nil {
		t.Fatalf("read local fake tcp dns len: %v", err)
	}
	rbody := make([]byte, int(binary.BigEndian.Uint16(rlen[:])))
	if _, err := io.ReadFull(tcpDNS, rbody); err != nil {
		t.Fatalf("read local fake tcp dns body: %v", err)
	}
	if !isFakeIP(netip.AddrFrom4([4]byte(rbody[len(rbody)-4:]))) {
		t.Fatal("expected Fake-IP from local TCP/53")
	}
}

func TestIntegrationSOCKS5UDPAssociateAndFakeIPPinning(t *testing.T) {
	udpRelay, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = udpRelay.Close() }()

	ctrlLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ctrlLn.Close() }()

	relayPort := uint16(udpRelay.LocalAddr().(*net.UDPAddr).Port)
	go func() {
		conn, err := ctrlLn.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		var meth [3]byte
		_, _ = io.ReadFull(conn, meth[:])
		_, _ = conn.Write([]byte{0x05, 0x00})
		var req [10]byte
		_, _ = io.ReadFull(conn, req[:]) // UDP ASSOCIATE
		var rep [10]byte
		copy(rep[:4], []byte{0x05, 0x00, 0x00, 0x01})
		copy(rep[4:8], []byte{127, 0, 0, 1})
		binary.BigEndian.PutUint16(rep[8:10], relayPort)
		_, _ = conn.Write(rep[:])
		// Hold control connection open.
		_, _ = io.Copy(io.Discard, conn)
	}()

	go func() {
		buf := make([]byte, 2048)
		n, peer, err := udpRelay.ReadFromUDP(buf)
		if err != nil {
			return
		}
		target, body, err := decodeSOCKS5UDPDatagram(buf[:n])
		if err != nil || !target.isDomain || target.domain != "quic.fake.test" || string(body) != "QUIC-HELLO" {
			t.Errorf("unexpected UDP relay payload: target=%+v body=%q err=%v", target, body, err)
			return
		}
		// Reply claiming real server IP 203.0.113.50; bridge must spoof back to guest's Fake-IP!
		resp, _ := encodeSOCKS5UDPDatagram(proxyTarget{ip: netip.MustParseAddr("203.0.113.50"), port: 443}, []byte("QUIC-ACK"))
		_, _ = udpRelay.WriteToUDP(resp, peer)
	}()

	sockPath := shortTempSocket(t, "u.sock")
	b, err := Open(Config{
		Protocol:             "socks5",
		Host:                 "127.0.0.1",
		Port:                 ctrlLn.Addr().(*net.TCPAddr).Port,
		EnableUDP:            true,
		DNSMode:              "fake_ip",
		GuestMAC:             "52:54:00:aa:bb:cc",
		SocketPath:           sockPath,
		AllowUnauthenticated: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()

	guest := startTestGuestStack(t, sockPath)
	defer guest.close()

	fq := buildTestDNSQuery(0x5555, "quic.fake.test", qtypeA)
	ff, _ := buildUDPIPv4EthFrame(testGuestMAC, testGatewayMAC, [4]byte{10, 77, 0, 2}, [4]byte{10, 77, 0, 1}, 55333, 53, fq)
	guest.sendRaw(t, ff)
	fRep := guest.recvFrame(t, 2*time.Second)
	fakeIP4 := [4]byte(fRep[len(fRep)-4:])

	quicOut, _ := buildUDPIPv4EthFrame(testGuestMAC, testGatewayMAC, [4]byte{10, 77, 0, 2}, fakeIP4, 56000, 443, []byte("QUIC-HELLO"))
	guest.sendRaw(t, quicOut)
	quicIn := guest.recvFrame(t, 3*time.Second)
	if quicIn[14+12] != fakeIP4[0] || quicIn[14+15] != fakeIP4[3] {
		t.Fatalf("expected spoofed Fake-IP source %v, got %v", fakeIP4, quicIn[14+12:14+16])
	}
	if !strings.HasSuffix(string(quicIn), "QUIC-ACK") {
		t.Fatalf("expected QUIC-ACK payload, got %q", quicIn)
	}
	_ = fmt.Sprintf("verified")
}
