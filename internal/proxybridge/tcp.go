package proxybridge

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	relayCopyBufBytes      = 16 * 1024
	maxLocalTCPDNSBufBytes = 16_386
	maxLocalTCPDNSReplies  = 64
)

var relayBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, relayCopyBufBytes)
		return &b
	},
}

type flowPair struct {
	mu     sync.Mutex
	cancel context.CancelFunc
	guest  net.Conn
	up     net.Conn
}

func (fp *flowPair) closeBoth() {
	fp.mu.Lock()
	cancel, g, u := fp.cancel, fp.guest, fp.up
	fp.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if g != nil {
		_ = g.Close()
	}
	if u != nil {
		_ = u.Close()
	}
}

func (e *engine) registerFlow(fp *flowPair) {
	e.flowMu.Lock()
	e.activeFlows[fp] = struct{}{}
	e.flowMu.Unlock()
}

func (e *engine) unregisterFlow(fp *flowPair) {
	e.flowMu.Lock()
	delete(e.activeFlows, fp)
	e.flowMu.Unlock()
}

func (e *engine) handleTCPForward(ctx context.Context, r *tcp.ForwarderRequest) {
	if ctx.Err() != nil {
		r.Complete(true)
		return
	}
	if int(e.tcpCount.Load()) >= e.maxTCPConns {
		r.Complete(true)
		return
	}
	id := r.ID()
	dstIP := id.Local.Addr().Unmap()
	if !dstIP.Is4() {
		r.Complete(true)
		return
	}
	dstPort := id.Local.Port()

	cfg := e.currentConfig()
	allowGatewayDNS := dstIP == e.netCfg.gatewayIP && dstPort == dnsPort
	if !allowGatewayDNS && isBlockedDestination(dstIP, e.netCfg, cfg.BlockLAN) {
		r.Complete(true)
		return
	}

	e.tcpCount.Add(1)
	defer e.tcpCount.Add(-1)

	if allowGatewayDNS && cfg.DNSMode == "fake_ip" {
		var wq waiter.Queue
		ep, tcperr := r.CreateEndpoint(&wq)
		if tcperr != nil {
			r.Complete(true)
			return
		}
		r.Complete(false)
		guestConn := gonet.NewTCPConn(&wq, ep)
		fp := &flowPair{guest: guestConn}
		e.registerFlow(fp)
		defer e.unregisterFlow(fp)
		e.serveLocalFakeDNSTCP(ctx, guestConn)
		return
	}

	var target proxyTarget
	if allowGatewayDNS {
		upstream, err := netip.ParseAddrPort(cfg.DNSUpstream)
		if err != nil {
			r.Complete(true)
			return
		}
		target = proxyTarget{ip: upstream.Addr(), port: upstream.Port()}
	} else {
		target = resolveTarget(dstIP, dstPort, cfg.DNSMode, e.fakePool, e.domainCache)
	}

	dialCtx, dialCancel := context.WithCancel(ctx)
	fp := &flowPair{cancel: dialCancel}
	e.registerFlow(fp)
	defer func() {
		dialCancel()
		fp.closeBoth()
		e.unregisterFlow(fp)
	}()

	upConn, err := dialViaProxy(dialCtx, cfg, target, defaultConnectTimeout)
	if err != nil {
		r.Complete(true)
		return
	}
	fp.mu.Lock()
	fp.up = upConn
	fp.mu.Unlock()

	if ctx.Err() != nil {
		r.Complete(true)
		return
	}

	var wq waiter.Queue
	ep, tcperr := r.CreateEndpoint(&wq)
	if tcperr != nil {
		r.Complete(true)
		return
	}
	r.Complete(false)

	guestConn := gonet.NewTCPConn(&wq, ep)
	fp.mu.Lock()
	fp.guest = guestConn
	fp.mu.Unlock()

	relayBidirectional(ctx, guestConn, upConn, tcpIdleTimeout)
}

func relayBidirectional(ctx context.Context, guestConn, upConn net.Conn, idle time.Duration) {
	defer func() {
		_ = guestConn.Close()
		_ = upConn.Close()
	}()
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = guestConn.Close()
			_ = upConn.Close()
		case <-done:
		}
	}()
	defer close(done)

	var lastActivity atomic.Int64
	lastActivity.Store(time.Now().UnixNano())

	var wg sync.WaitGroup
	wg.Add(2)

	copySide := func(dst, src net.Conn) {
		defer wg.Done()
		bp := relayBufPool.Get().(*[]byte)
		defer relayBufPool.Put(bp)
		buf := *bp
		for {
			if idle > 0 {
				_ = src.SetReadDeadline(time.Now().Add(idle))
			}
			n, rerr := src.Read(buf)
			if n > 0 {
				lastActivity.Store(time.Now().UnixNano())
				if idle > 0 {
					_ = dst.SetWriteDeadline(time.Now().Add(idle))
				}
				if err := writeFull(dst, buf[:n]); err != nil {
					_ = dst.Close()
					_ = src.Close()
					return
				}
				lastActivity.Store(time.Now().UnixNano())
			}
			if rerr != nil {
				var ne net.Error
				if idle > 0 && errors.As(rerr, &ne) && ne.Timeout() {
					if time.Since(time.Unix(0, lastActivity.Load())) < idle {
						continue
					}
				}
				if rerr == io.EOF {
					if cw, ok := dst.(interface{ CloseWrite() error }); ok {
						_ = cw.CloseWrite()
					} else {
						_ = dst.Close()
					}
				} else {
					_ = dst.Close()
					_ = src.Close()
				}
				return
			}
		}
	}

	go copySide(upConn, guestConn)
	go copySide(guestConn, upConn)
	wg.Wait()
}

func (e *engine) serveLocalFakeDNSTCP(ctx context.Context, conn *gonet.TCPConn) {
	defer func() { _ = conn.Close() }()
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()
	defer close(done)

	replies := 0
	var lenHdr [2]byte
	for replies < maxLocalTCPDNSReplies {
		_ = conn.SetReadDeadline(time.Now().Add(tcpIdleTimeout))
		if _, err := io.ReadFull(conn, lenHdr[:]); err != nil {
			return
		}
		qlen := int(binary.BigEndian.Uint16(lenHdr[:]))
		if qlen < 12 || qlen > maxLocalTCPDNSBufBytes-2 {
			return
		}
		query := make([]byte, qlen)
		if _, err := io.ReadFull(conn, query); err != nil {
			return
		}
		rep, ok := e.fakePool.answerQuery(query)
		if !ok {
			rep, ok = buildServfail(query)
		}
		if !ok || len(rep) > 65535 {
			continue
		}
		framed := make([]byte, 2+len(rep))
		binary.BigEndian.PutUint16(framed[:2], uint16(len(rep)))
		copy(framed[2:], rep)
		_ = conn.SetWriteDeadline(time.Now().Add(tcpIdleTimeout))
		if err := writeFull(conn, framed); err != nil {
			return
		}
		replies++
	}
}
