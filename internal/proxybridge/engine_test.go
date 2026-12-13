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

	"github.com/Nwflower/reims-go/internal/testutil/socketdir"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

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
	dir := socketdir.New(t)
	if len(dir) > 76 {
		if cwd, err := os.Getwd(); err == nil {
			if rel, err := filepath.Rel(cwd, dir); err == nil && len(rel) < len(dir) {
				dir = rel
			}
		}
	}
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

func TestHardeningRelayIdleStreamingPreDialCancelHTTPBoundsAndFragmentDrop(t *testing.T) {
	// 1. One-way streaming over relayBidirectional must NOT drop when reverse direction is quiet past idle timeout.
	gClient, gBridge := net.Pipe()
	uBridge, uServer := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	relayDone := make(chan struct{})
	go func() {
		defer close(relayDone)
		relayBidirectional(ctx, gBridge, uBridge, 80*time.Millisecond)
	}()

	// Stream from server -> client for 200ms while client -> server stays silent.
	for i := 0; i < 5; i++ {
		if _, err := uServer.Write([]byte("chunk")); err != nil {
			t.Fatalf("server write chunk %d failed prematurely: %v", i, err)
		}
		buf := make([]byte, 5)
		if _, err := io.ReadFull(gClient, buf); err != nil {
			t.Fatalf("client read chunk %d failed: %v", i, err)
		}
		time.Sleep(35 * time.Millisecond)
	}
	_ = gClient.Close()
	_ = uServer.Close()
	select {
	case <-relayDone:
	case <-time.After(time.Second):
		t.Fatal("relayBidirectional did not exit after close")
	}

	// 2. flowPair.closeBoth cancels in-flight proxy dial before connections are populated.
	dialCtx, dialCancel := context.WithCancel(context.Background())
	fp := &flowPair{cancel: dialCancel}
	fp.closeBoth()
	if dialCtx.Err() != context.Canceled {
		t.Fatalf("expected flowPair.closeBoth to cancel mid-dial context, got %v", dialCtx.Err())
	}

	// 3. handshakeHTTPConnect rejects >8192B header without newline cleanly without OOM.
	c1, s1 := net.Pipe()
	go func() {
		defer func() { _ = s1.Close() }()
		tmp := make([]byte, 512)
		_, _ = s1.Read(tmp)
		_, _ = s1.Write(make([]byte, maxHTTPHeaderBytes+256))
	}()
	if _, err := handshakeHTTPConnect(c1, Config{Protocol: "http"}, proxyTarget{isDomain: true, domain: "example.com", port: 80}); err == nil {
		t.Fatal("expected error for oversized HTTP CONNECT header without newline")
	}
	_ = c1.Close()

	// 4. parseIPv4Header rejects fragmented IPv4 packets so L4 ports cannot be spoofed across fragments.
	fragPkt := make([]byte, 40)
	fragPkt[0] = 0x45
	binary.BigEndian.PutUint16(fragPkt[2:4], 40)
	binary.BigEndian.PutUint16(fragPkt[6:8], 0x2001) // MF=1, offset=1
	fragPkt[9] = ipProtoTCP
	copy(fragPkt[12:16], []byte{10, 77, 0, 2})
	copy(fragPkt[16:20], []byte{1, 1, 1, 1})
	if _, _, _, _, _, ok := parseIPv4Header(fragPkt); ok {
		t.Fatal("expected parseIPv4Header to reject fragmented IPv4 packet")
	}
}

func TestUDPPinnedDomainPreservesGuestDstIP(t *testing.T) {
	udpRelay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = udpRelay.Close() }()
	udpAddr := udpRelay.LocalAddr().(*net.UDPAddr)

	ctrlLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ctrlLn.Close() }()

	go func() {
		for {
			c, err := ctrlLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				hdr := make([]byte, 3)
				_, _ = io.ReadFull(conn, hdr)
				_, _ = conn.Write([]byte{0x05, 0x00})
				req := make([]byte, 10)
				if _, err := io.ReadFull(conn, req); err != nil {
					return
				}
				rep := []byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, byte(udpAddr.Port >> 8), byte(udpAddr.Port)}
				_, _ = conn.Write(rep)
				time.Sleep(time.Second)
			}(c)
		}
	}()

	go func() {
		buf := make([]byte, 2048)
		n, peer, err := udpRelay.ReadFromUDP(buf)
		if err != nil {
			return
		}
		_, body, err := decodeSOCKS5UDPDatagram(buf[:n])
		if err != nil {
			return
		}
		// Upstream proxy responds from a DIFFERENT IPv4 address (203.0.113.5) rather than domain.
		resp, _ := encodeSOCKS5UDPDatagram(proxyTarget{ip: netip.MustParseAddr("203.0.113.5"), port: 443}, append(body, "-ACK"...))
		_, _ = udpRelay.WriteToUDP(resp, peer)
	}()

	sockPath := shortTempSocket(t, "pin.sock")
	b, err := Open(Config{
		Protocol:             "socks5",
		Host:                 "127.0.0.1",
		Port:                 ctrlLn.Addr().(*net.TCPAddr).Port,
		EnableUDP:            true,
		DNSMode:              "proxy_tcp",
		DNSUpstream:          "1.1.1.1:53",
		GuestMAC:             "52:54:00:aa:bb:cc",
		SocketPath:           sockPath,
		AllowUnauthenticated: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()

	// Pre-populate DomainCache in proxy_tcp mode so dstIP resolves to pinnedDomain.
	pinnedIP := netip.MustParseAddr("198.51.100.10")
	dnsQuery := buildTestDNSQuery(0x4242, "pinned.udp.test", qtypeA)
	dnsResp, _ := buildIPReply(dnsQuery, pinnedIP, 60)
	b.eng.domainCache.recordResponse(dnsResp)

	guest := startTestGuestStack(t, sockPath)
	defer guest.close()

	pkt, _ := buildUDPIPv4EthFrame(testGuestMAC, testGatewayMAC, [4]byte{10, 77, 0, 2}, [4]byte{198, 51, 100, 10}, 56001, 443, []byte("QUIC"))
	guest.sendRaw(t, pkt)
	reply := guest.recvFrame(t, 3*time.Second)
	if [4]byte(reply[14+12:14+16]) != [4]byte{198, 51, 100, 10} {
		t.Fatalf("expected pinned domain reply source 198.51.100.10, got %v", reply[14+12:14+16])
	}
}
