package proxybridge

import (
	"context"
	"net/netip"
	"sync"
	"time"
)

type udpSessionKey struct {
	srcIP   netip.Addr
	srcPort uint16
	dstIP   netip.Addr
}

type udpOutgoing struct {
	target  proxyTarget
	payload []byte
}

type udpSessionHandle struct {
	mu           sync.Mutex
	lastActive   time.Time
	pinnedDomain string
	tx           chan udpOutgoing
	cancel       context.CancelFunc
}

func (e *engine) closeAllUDPSessions() {
	e.udpMu.Lock()
	snapshot := make([]*udpSessionHandle, 0, len(e.udpSessions))
	for k, sess := range e.udpSessions {
		snapshot = append(snapshot, sess)
		delete(e.udpSessions, k)
	}
	e.udpMu.Unlock()
	for _, sess := range snapshot {
		sess.cancel()
	}
}

func (e *engine) cleanupIdleUDP() {
	now := time.Now()
	e.udpMu.Lock()
	var expired []*udpSessionHandle
	for k, sess := range e.udpSessions {
		sess.mu.Lock()
		idle := now.Sub(sess.lastActive) >= udpSessionIdleTimeout
		sess.mu.Unlock()
		if idle {
			expired = append(expired, sess)
			delete(e.udpSessions, k)
		}
	}
	e.udpMu.Unlock()
	for _, sess := range expired {
		sess.cancel()
	}
}

func (e *engine) handleProxiedUDP(
	ctx context.Context,
	guestMAC [6]byte,
	cfg Config,
	srcIP netip.Addr,
	srcPort uint16,
	dstIP netip.Addr,
	dstPort uint16,
	payload []byte,
	dataCh chan []byte,
) {
	if e.maxUDPSessions <= 0 {
		return
	}
	key := udpSessionKey{srcIP: srcIP, srcPort: srcPort, dstIP: dstIP}
	isFake := isFakeIP(dstIP)

	e.udpMu.Lock()
	if sess, ok := e.udpSessions[key]; ok {
		sess.mu.Lock()
		sess.lastActive = time.Now()
		pinned := sess.pinnedDomain
		sess.mu.Unlock()
		e.udpMu.Unlock()

		var target proxyTarget
		if pinned != "" {
			target = proxyTarget{isDomain: true, domain: pinned, port: dstPort}
		} else {
			target = resolveTarget(dstIP, dstPort, cfg.DNSMode, e.fakePool, e.domainCache)
		}
		select {
		case sess.tx <- udpOutgoing{target: target, payload: append([]byte(nil), payload...)}:
		default:
		}
		return
	}

	if len(e.udpSessions) >= e.maxUDPSessions {
		var oldestKey udpSessionKey
		var oldestSess *udpSessionHandle
		var oldestTime time.Time
		first := true
		for k, s := range e.udpSessions {
			s.mu.Lock()
			t := s.lastActive
			s.mu.Unlock()
			if first || t.Before(oldestTime) {
				oldestKey = k
				oldestSess = s
				oldestTime = t
				first = false
			}
		}
		if oldestSess != nil {
			delete(e.udpSessions, oldestKey)
			oldestSess.cancel()
		}
	}

	target := resolveTarget(dstIP, dstPort, cfg.DNSMode, e.fakePool, e.domainCache)
	pinned := ""
	if target.isDomain {
		pinned = target.domain
	}
	sessCtx, cancel := context.WithCancel(ctx)
	tx := make(chan udpOutgoing, 64)
	tx <- udpOutgoing{target: target, payload: append([]byte(nil), payload...)}
	sess := &udpSessionHandle{
		lastActive:   time.Now(),
		pinnedDomain: pinned,
		tx:           tx,
		cancel:       cancel,
	}
	e.udpSessions[key] = sess
	e.udpMu.Unlock()

	go e.runUDPSession(sessCtx, key, sess, guestMAC, cfg, isFake, dataCh)
}

func (e *engine) runUDPSession(
	ctx context.Context,
	key udpSessionKey,
	sess *udpSessionHandle,
	guestMAC [6]byte,
	cfg Config,
	isFake bool,
	dataCh chan []byte,
) {
	defer func() {
		sess.cancel()
		e.udpMu.Lock()
		if e.udpSessions[key] == sess {
			delete(e.udpSessions, key)
		}
		e.udpMu.Unlock()
	}()

	sockSess, err := openSOCKS5UDPSession(ctx, cfg, defaultConnectTimeout)
	if err != nil {
		return
	}
	defer sockSess.close()

	var wg sync.WaitGroup
	wg.Add(2)

	// Outgoing worker.
	go func() {
		defer wg.Done()
		for {
			select {
			case <-ctx.Done():
				return
			case msg := <-sess.tx:
				if err := sockSess.sendTo(msg.target, msg.payload); err != nil {
					sess.cancel()
					return
				}
			}
		}
	}()

	// Incoming worker.
	go func() {
		defer wg.Done()
		buf := make([]byte, maxEthFrameLen)
		for {
			remoteSrc, body, err := sockSess.recvFrom(buf)
			if err != nil {
				sess.cancel()
				return
			}
			sess.mu.Lock()
			sess.lastActive = time.Now()
			sess.mu.Unlock()

			spoofSrc := key.dstIP
			if !isFake && sess.pinnedDomain == "" && !remoteSrc.isDomain && remoteSrc.ip.Is4() {
				spoofSrc = remoteSrc.ip
			}
			frame, ok := buildUDPIPv4EthFrame(
				e.netCfg.gatewayMAC,
				guestMAC,
				spoofSrc.As4(),
				key.srcIP.As4(),
				remoteSrc.port,
				key.srcPort,
				body,
			)
			if !ok {
				continue
			}
			select {
			case dataCh <- frame:
			case <-ctx.Done():
				return
			}
		}
	}()

	<-ctx.Done()
	sockSess.close()
	wg.Wait()
}
