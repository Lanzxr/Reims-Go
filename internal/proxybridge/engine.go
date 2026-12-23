package proxybridge

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

const (
	defaultMaxTCPConns     = 256
	defaultMaxUDPSessions  = 64
	maxInflightDNSQueries  = 96
	maxDNSWaitersPerKey    = 16
	guestCtrlQueueCap      = 256
	guestDataQueueCap      = 512
	tcpBufferSizeBytes     = 64 * 1024
	tcpIdleTimeout         = 90 * time.Second
	udpSessionIdleTimeout  = 60 * time.Second
	bridgeNICID            = tcpip.NICID(1)
)

func isBlockedDestination(ip netip.Addr, netCfg guestNetConfig, blockLAN bool) bool {
	if !ip.Is4() {
		return true
	}
	oct := ip.As4()
	if oct[0] == 0 ||
		ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) ||
		ip.IsMulticast() ||
		ip.IsLoopback() ||
		ip.IsLinkLocalUnicast() ||
		oct[0] >= 240 ||
		netCfg.inSameSubnet(ip) {
		return true
	}
	if blockLAN && !isFakeIP(ip) {
		isCGNAT := oct[0] == 100 && (oct[1]&0xC0) == 64
		if ip.IsPrivate() || isCGNAT {
			return true
		}
	}
	return false
}

type dnsWaiter struct {
	query    []byte
	guestMAC [6]byte
	srcIP    netip.Addr
	srcPort  uint16
	dstIP    netip.Addr
	dstPort  uint16
}

func (w dnsWaiter) matchesEndpoint(srcIP netip.Addr, srcPort uint16, query []byte) bool {
	return len(query) >= 2 &&
		len(w.query) >= 2 &&
		w.srcIP == srcIP &&
		w.srcPort == srcPort &&
		w.query[0] == query[0] &&
		w.query[1] == query[1]
}

type inflightDNSEntry struct {
	primary dnsWaiter
	waiters []dnsWaiter
}

type engine struct {
	netCfg guestNetConfig
	pool   *framePool
	logFn  func(string)

	cfgMu sync.RWMutex
	cfg   Config

	maxTCPConns    int
	maxUDPSessions int

	domainCache *domainCache
	fakePool    *fakeIPPool

	dnsMu        sync.Mutex
	dnsEpoch     uint64
	dnsCache     *dnsResponseCache
	inflightDNS  map[dnsQueryKey]*inflightDNSEntry
	dnsSem       chan struct{}
	dnsTransport *proxyDNSManager

	flowMu      sync.Mutex
	activeFlows map[*flowPair]struct{}
	tcpCount    atomic.Int32

	udpMu       sync.Mutex
	udpSessions map[udpSessionKey]*udpSessionHandle

	ctrlMu     sync.RWMutex
	activeCtrl chan []byte
}

func newEngine(cfg Config, logFn func(string)) *engine {
	netCfg := defaultGuestNetConfig()
	return &engine{
		netCfg:         netCfg,
		pool:           newFramePool(),
		logFn:          logFn,
		cfg:            cfg,
		maxTCPConns:    defaultMaxTCPConns,
		maxUDPSessions: defaultMaxUDPSessions,
		domainCache:    newDomainCache(domainCacheCap),
		fakePool:       newFakeIPPool(fakeIPPoolCap),
		dnsCache:       newDNSResponseCache(dnsResponseCacheCap),
		inflightDNS:    make(map[dnsQueryKey]*inflightDNSEntry),
		dnsSem:         make(chan struct{}, maxInflightDNSQueries),
		dnsTransport:   newProxyDNSManager(),
		activeFlows:    make(map[*flowPair]struct{}),
		udpSessions:    make(map[udpSessionKey]*udpSessionHandle),
	}
}

func parseMAC(raw string) ([6]byte, bool) {
	parsed, err := net.ParseMAC(raw)
	if err != nil || len(parsed) != 6 {
		return [6]byte{}, false
	}
	var out [6]byte
	copy(out[:], parsed)
	return out, true
}

func (e *engine) currentConfig() Config {
	e.cfgMu.RLock()
	defer e.cfgMu.RUnlock()
	return e.cfg
}

func (e *engine) applyConfig(next Config) {
	e.cfgMu.Lock()
	e.cfg = next
	e.cfgMu.Unlock()

	e.dnsMu.Lock()
	e.dnsEpoch++
	e.dnsCache.clear()
	drained := e.inflightDNS
	e.inflightDNS = make(map[dnsQueryKey]*inflightDNSEntry)
	e.dnsMu.Unlock()

	for _, entry := range drained {
		e.sendWaiterReplies(entry.primary, entry.waiters, nil)
	}

	if next.ResetOnSwitch {
		e.domainCache.clear()
		e.closeAllActiveFlows()
		e.closeAllUDPSessions()
	}
	if e.dnsTransport != nil {
		e.dnsTransport.reset()
	}
}

func (e *engine) closeAllActiveFlows() {
	e.flowMu.Lock()
	snapshot := make([]*flowPair, 0, len(e.activeFlows))
	for fp := range e.activeFlows {
		snapshot = append(snapshot, fp)
	}
	e.flowMu.Unlock()
	for _, fp := range snapshot {
		fp.closeBoth()
	}
}

func (e *engine) enqueueCtrl(ctrlCh chan []byte, frame []byte) {
	if ctrlCh == nil || len(frame) == 0 {
		return
	}
	select {
	case ctrlCh <- frame:
	default:
		if e.logFn != nil {
			e.logFn("[reims-proxy-bridge] control channel full; dropping frame")
		}
	}
}

func (e *engine) serveSession(ctx context.Context, conn net.Conn) {
	sessCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	chEP := channel.New(256, e.netCfg.mtu, tcpip.LinkAddress(e.netCfg.gatewayMAC[:]))
	defer chEP.Close()

	stk := newConfiguredGVisorStack(chEP, e.netCfg)
	defer stk.Destroy()

	fwd := tcp.NewForwarder(stk, tcpBufferSizeBytes, e.maxTCPConns, func(r *tcp.ForwarderRequest) {
		e.handleTCPForward(sessCtx, r)
	})
	stk.SetTransportProtocolHandler(tcp.ProtocolNumber, fwd.HandlePacket)

	ctrlCh := make(chan []byte, guestCtrlQueueCap)
	dataCh := make(chan []byte, guestDataQueueCap)

	e.ctrlMu.Lock()
	e.activeCtrl = ctrlCh
	e.ctrlMu.Unlock()
	defer func() {
		e.ctrlMu.Lock()
		if e.activeCtrl == ctrlCh {
			e.activeCtrl = nil
		}
		e.ctrlMu.Unlock()
		e.closeAllActiveFlows()
		e.closeAllUDPSessions()
		if e.dnsTransport != nil {
			e.dnsTransport.closeIdle()
		}
	}()

	var guestMAC [6]byte
	if configured, ok := parseMAC(e.currentConfig().GuestMAC); ok {
		guestMAC = configured
	}
	var guestMACMu sync.RWMutex
	getGuestMAC := func() [6]byte {
		guestMACMu.RLock()
		m := guestMAC
		guestMACMu.RUnlock()
		return m
	}
	setGuestMAC := func(m [6]byte) {
		if !isUnicastMAC(m) {
			return
		}
		guestMACMu.Lock()
		guestMAC = m
		guestMACMu.Unlock()
	}

	var wg sync.WaitGroup
	wg.Add(3)

	// 1. Outbound socket mux writer (prioritizes ctrlCh over dataCh).
	go func() {
		defer wg.Done()
		defer cancel()
		for {
			var frame []byte
			select {
			case frame = <-ctrlCh:
			default:
				select {
				case <-sessCtx.Done():
					return
				case frame = <-ctrlCh:
				case frame = <-dataCh:
				}
			}
			if err := writeFrame(conn, frame, e.pool); err != nil {
				return
			}
		}
	}()

	// 2. gVisor egress -> Ethernet wrap -> dataCh.
	go func() {
		defer wg.Done()
		for {
			pkt := chEP.ReadContext(sessCtx)
			if pkt == nil {
				return
			}
			frame := wrapEthernetIPv4(e.netCfg.gatewayMAC, getGuestMAC(), pkt)
			pkt.DecRef()
			if len(frame) < minEthFrameLen {
				continue
			}
			select {
			case dataCh <- frame:
			case <-sessCtx.Done():
				return
			}
		}
	}()

	// 3. Periodic UDP session reaper + cancel close watcher.
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-sessCtx.Done():
				_ = conn.Close()
				return
			case <-ticker.C:
				e.cleanupIdleUDP()
			}
		}
	}()

	// 4. Blocking QEMU frame ingress loop.
	for {
		bp, n, err := readFrameInto(conn, e.pool)
		if err != nil {
			if err != io.EOF && sessCtx.Err() == nil && e.logFn != nil {
				e.logFn(fmt.Sprintf("[reims-proxy-bridge] qemu read ended: %v", err))
			}
			break
		}
		frame := (*bp)[:n]
		if len(frame) >= 14 {
			var srcMAC [6]byte
			copy(srcMAC[:], frame[6:12])
			setGuestMAC(srcMAC)
			e.processGuestFrame(sessCtx, frame, chEP, ctrlCh, dataCh)
		}
		e.pool.put(bp)
	}

	cancel()
	_ = conn.Close()
	wg.Wait()
}

func newConfiguredGVisorStack(ep stack.LinkEndpoint, netCfg guestNetConfig) *stack.Stack {
	stk := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})

	// Tightly cap TCP buffers at 64 KiB (instead of gVisor's 4 MiB default) to maintain
	// a compact, bounded memory footprint.
	snd := tcpip.TCPSendBufferSizeRangeOption{Min: 4096, Default: tcpBufferSizeBytes, Max: tcpBufferSizeBytes}
	rcv := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4096, Default: tcpBufferSizeBytes, Max: tcpBufferSizeBytes}
	_ = stk.SetTransportProtocolOption(tcp.ProtocolNumber, &snd)
	_ = stk.SetTransportProtocolOption(tcp.ProtocolNumber, &rcv)
	mod := tcpip.TCPModerateReceiveBufferOption(false)
	_ = stk.SetTransportProtocolOption(tcp.ProtocolNumber, &mod)
	sack := tcpip.TCPSACKEnabled(true)
	_ = stk.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)

	_ = stk.CreateNIC(bridgeNICID, ep)
	_ = stk.AddProtocolAddress(bridgeNICID, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: netip.PrefixFrom(netCfg.gatewayIP, 24),
	}, stack.AddressProperties{})
	_ = stk.SetPromiscuousMode(bridgeNICID, true)
	_ = stk.SetSpoofing(bridgeNICID, true)
	stk.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: bridgeNICID},
	})
	return stk
}

func wrapEthernetIPv4(srcMAC, dstMAC [6]byte, pkt *stack.PacketBuffer) []byte {
	if !isUnicastMAC(dstMAC) {
		dstMAC = [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	}
	payloadLen := pkt.Size()
	if payloadLen == 0 || 14+payloadLen > maxEthFrameLen {
		return nil
	}
	out := make([]byte, 14+payloadLen)
	copy(out[0:6], dstMAC[:])
	copy(out[6:12], srcMAC[:])
	binary.BigEndian.PutUint16(out[12:14], etherTypeIPv4)
	off := 14
	for _, sl := range pkt.AsSlices() {
		copy(out[off:], sl)
		off += len(sl)
	}
	return out
}

func (e *engine) processGuestFrame(
	ctx context.Context,
	frame []byte,
	chEP *channel.Endpoint,
	ctrlCh chan []byte,
	dataCh chan []byte,
) {
	ethType := binary.BigEndian.Uint16(frame[12:14])
	switch ethType {
	case etherTypeARP:
		if _, _, ok := parseARPReply(frame, e.netCfg); ok {
			return
		}
		if rep, ok := maybeHandleARP(frame, e.netCfg); ok {
			e.enqueueCtrl(ctrlCh, rep)
		}
	case etherTypeIPv4:
		if handled, rep := maybeHandleDHCPv4(frame, e.netCfg); handled {
			if len(rep) > 0 {
				e.enqueueCtrl(ctrlCh, rep)
			}
			return
		}
		ihl, totalLen, proto, srcIP, dstIP, ok := parseIPv4Header(frame[14:])
		if !ok {
			return
		}
		cfg := e.currentConfig()
		var guestMAC [6]byte
		copy(guestMAC[:], frame[6:12])

		switch proto {
		case ipProtoUDP:
			srcPort, dstPort, payload, ok := parseUDP(frame[14+ihl : 14+totalLen])
			if !ok {
				return
			}
			if dstPort == dnsPort {
				e.handleDNSUDP(ctx, guestMAC, cfg, srcIP, srcPort, dstIP, dstPort, payload, ctrlCh)
				return
			}
			if isBlockedDestination(dstIP, e.netCfg, cfg.BlockLAN) {
				return
			}
			if cfg.Protocol == "socks5" && cfg.EnableUDP {
				e.handleProxiedUDP(ctx, guestMAC, cfg, srcIP, srcPort, dstIP, dstPort, payload, dataCh)
			}
		case ipProtoTCP:
			l4 := frame[14+ihl : 14+totalLen]
			if len(l4) < 20 {
				return
			}
			dport := binary.BigEndian.Uint16(l4[2:4])
			if dport == 0 {
				return
			}
			allowGatewayDNS := dstIP == e.netCfg.gatewayIP && dport == dnsPort
			if !allowGatewayDNS && isBlockedDestination(dstIP, e.netCfg, cfg.BlockLAN) {
				return
			}
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithData(frame[14 : 14+totalLen]),
			})
			chEP.InjectInbound(header.IPv4ProtocolNumber, pkt)
			pkt.DecRef()
		}
	}
}

func (e *engine) handleDNSUDP(
	ctx context.Context,
	guestMAC [6]byte,
	cfg Config,
	srcIP netip.Addr,
	srcPort uint16,
	dstIP netip.Addr,
	dstPort uint16,
	payload []byte,
	ctrlCh chan []byte,
) {
	if cfg.DNSMode == "fake_ip" {
		if rep, ok := e.fakePool.answerQuery(payload); ok {
			if frame, ok := buildDNSUDPReplyFrame(guestMAC, e.netCfg, srcIP, dstIP, srcPort, dstPort, rep); ok {
				e.enqueueCtrl(ctrlCh, frame)
			}
		}
		return
	}

	q, ok := parseDNSQuery(payload)
	if !ok {
		if formerr, ok := buildFormerr(payload); ok {
			if frame, ok := buildDNSUDPReplyFrame(guestMAC, e.netCfg, srcIP, dstIP, srcPort, dstPort, formerr); ok {
				e.enqueueCtrl(ctrlCh, frame)
			}
		}
		return
	}
	if !isSafeRoutableDomain(q.qname) {
		if refused, ok := buildRefused(payload); ok {
			if frame, ok := buildDNSUDPReplyFrame(guestMAC, e.netCfg, srcIP, dstIP, srcPort, dstPort, refused); ok {
				e.enqueueCtrl(ctrlCh, frame)
			}
		}
		return
	}
	if isLocalNonInternetDomain(q.qname) {
		if nxd, ok := buildNXDOMAIN(payload); ok {
			if frame, ok := buildDNSUDPReplyFrame(guestMAC, e.netCfg, srcIP, dstIP, srcPort, dstPort, nxd); ok {
				e.enqueueCtrl(ctrlCh, frame)
			}
		}
		return
	}

	key := dnsQueryKey{qname: q.qname, qtype: q.qtype, qclass: q.qclass}
	now := time.Now()

	e.dnsMu.Lock()
	if cached, hit := e.dnsCache.lookup(payload, now); hit {
		e.dnsMu.Unlock()
		e.domainCache.recordResponse(cached)
		if frame, ok := buildDNSUDPReplyFrame(guestMAC, e.netCfg, srcIP, dstIP, srcPort, dstPort, cached); ok {
			e.enqueueCtrl(ctrlCh, frame)
		}
		return
	}
	if entry, inflight := e.inflightDNS[key]; inflight {
		dup := entry.primary.matchesEndpoint(srcIP, srcPort, payload)
		if !dup {
			for _, w := range entry.waiters {
				if w.matchesEndpoint(srcIP, srcPort, payload) {
					dup = true
					break
				}
			}
		}
		if !dup && len(entry.waiters) < maxDNSWaitersPerKey {
			entry.waiters = append(entry.waiters, dnsWaiter{
				query:    append([]byte(nil), payload...),
				guestMAC: guestMAC,
				srcIP:    srcIP,
				srcPort:  srcPort,
				dstIP:    dstIP,
				dstPort:  dstPort,
			})
		}
		e.dnsMu.Unlock()
		return
	}
	select {
	case e.dnsSem <- struct{}{}:
	default:
		e.dnsMu.Unlock()
		if sf, ok := buildServfail(payload); ok {
			if frame, ok := buildDNSUDPReplyFrame(guestMAC, e.netCfg, srcIP, dstIP, srcPort, dstPort, sf); ok {
				e.enqueueCtrl(ctrlCh, frame)
			}
		}
		return
	}

	epoch := e.dnsEpoch
	queryCopy := append([]byte(nil), payload...)
	e.inflightDNS[key] = &inflightDNSEntry{
		primary: dnsWaiter{
			query:    queryCopy,
			guestMAC: guestMAC,
			srcIP:    srcIP,
			srcPort:  srcPort,
			dstIP:    dstIP,
			dstPort:  dstPort,
		},
	}
	e.dnsMu.Unlock()

	go func() {
		defer func() { <-e.dnsSem }()
		reply, err := e.resolveUpstreamDNS(ctx, queryCopy, cfg)

		e.dnsMu.Lock()
		if e.dnsEpoch != epoch {
			e.dnsMu.Unlock()
			return
		}
		entry, exists := e.inflightDNS[key]
		if exists {
			delete(e.inflightDNS, key)
		}
		if err == nil {
			e.dnsCache.insert(reply, time.Now())
		}
		e.dnsMu.Unlock()

		if err == nil {
			e.domainCache.recordResponse(reply)
		}
		if !exists {
			return
		}
		if err == nil {
			e.sendWaiterReplies(entry.primary, entry.waiters, reply)
		} else {
			e.sendWaiterReplies(entry.primary, entry.waiters, nil)
		}
	}()
}

func (e *engine) sendWaiterReplies(primary dnsWaiter, waiters []dnsWaiter, rawDNS []byte) {
	e.ctrlMu.RLock()
	ctrlCh := e.activeCtrl
	e.ctrlMu.RUnlock()
	if ctrlCh == nil {
		return
	}
	sendOne := func(w dnsWaiter) {
		var payload []byte
		var ok bool
		if rawDNS != nil {
			payload, ok = adaptDNSReply(w.query, rawDNS)
		}
		if !ok {
			payload, ok = buildServfail(w.query)
		}
		if !ok {
			return
		}
		if frame, ok := buildDNSUDPReplyFrame(w.guestMAC, e.netCfg, w.srcIP, w.dstIP, w.srcPort, w.dstPort, payload); ok {
			e.enqueueCtrl(ctrlCh, frame)
		}
	}
	sendOne(primary)
	for _, w := range waiters {
		sendOne(w)
	}
}
