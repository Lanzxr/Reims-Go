package proxybridge

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

const (
	dnsHedgeDelay      = 350 * time.Millisecond
	dnsFastStallDelay  = 500 * time.Millisecond
	dnsRaceTotalBudget = 4 * time.Second
	dohDialTimeout     = 3500 * time.Millisecond
)

type dnsFastCandidate int

const (
	dnsCandNone dnsFastCandidate = iota
	dnsCandPrimaryTCP
	dnsCandDoHGoogle
	dnsCandDoHCloudflare
	dnsCandAltTCP
)

type proxyTransportKey struct {
	protocol string
	host     string
	port     int
	username string
	password string
}

func makeProxyTransportKey(cfg Config) proxyTransportKey {
	return proxyTransportKey{
		protocol: cfg.Protocol,
		host:     cfg.Host,
		port:     cfg.Port,
		username: cfg.Username,
		password: cfg.Password,
	}
}

// proxyDNSManager maintains a persistent HTTP/2 DoH transport routed strictly
// through dialViaProxy and tracks a per-epoch fast DNS path so boot and new-domain
// queries avoid slow/blocked port-53 TCP handshakes.
type proxyDNSManager struct {
	mu       sync.Mutex
	key      proxyTransportKey
	fast     dnsFastCandidate
	tr       *http.Transport
	client   *http.Client
}

func newProxyDNSManager() *proxyDNSManager {
	return &proxyDNSManager{}
}

func (m *proxyDNSManager) reset() {
	m.mu.Lock()
	tr := m.tr
	m.tr = nil
	m.client = nil
	m.fast = dnsCandNone
	m.mu.Unlock()
	if tr != nil {
		tr.CloseIdleConnections()
	}
}

func (m *proxyDNSManager) closeIdle() {
	m.mu.Lock()
	tr := m.tr
	m.mu.Unlock()
	if tr != nil {
		tr.CloseIdleConnections()
	}
}

func (m *proxyDNSManager) dohClientFor(cfg Config) *http.Client {
	wantKey := makeProxyTransportKey(cfg)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.client != nil && m.key == wantKey {
		return m.client
	}
	if m.tr != nil {
		m.tr.CloseIdleConnections()
	}
	snapCfg := cfg
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			ap, err := netip.ParseAddrPort(addr)
			if err != nil {
				return nil, err
			}
			return dialViaProxy(ctx, snapCfg, proxyTarget{ip: ap.Addr(), port: ap.Port()}, dohDialTimeout)
		},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          8,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   3 * time.Second,
		ResponseHeaderTimeout: 3 * time.Second,
	}
	m.key = wantKey
	m.fast = dnsCandNone
	m.tr = tr
	m.client = &http.Client{Transport: tr}
	return m.client
}

func (m *proxyDNSManager) getFast(cfg Config) dnsFastCandidate {
	wantKey := makeProxyTransportKey(cfg)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.key != wantKey {
		return dnsCandNone
	}
	return m.fast
}

func (m *proxyDNSManager) setFast(cfg Config, cand dnsFastCandidate) {
	wantKey := makeProxyTransportKey(cfg)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.key == wantKey || m.tr == nil {
		m.key = wantKey
		m.fast = cand
	}
}

func (m *proxyDNSManager) clearFastIf(cfg Config, cand dnsFastCandidate) {
	wantKey := makeProxyTransportKey(cfg)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.key == wantKey && m.fast == cand {
		m.fast = dnsCandNone
	}
}

func supportsManagedFailover(upstream string) (isDefault bool, altTCP string) {
	switch upstream {
	case "1.1.1.1:53", "1.0.0.1:53":
		return true, "8.8.8.8:53"
	case "8.8.8.8:53", "8.8.4.4:53":
		return true, "1.1.1.1:53"
	default:
		return false, ""
	}
}

func (e *engine) resolveUpstreamDNS(ctx context.Context, query []byte, cfg Config) ([]byte, error) {
	hasFailover, altTCP := supportsManagedFailover(cfg.DNSUpstream)
	if !hasFailover || e.dnsTransport == nil {
		return resolveDNSViaProxy(ctx, query, cfg, dnsRaceTotalBudget)
	}

	// Ensure HTTP/2 DoH client matches current proxy configuration before racing.
	client := e.dnsTransport.dohClientFor(cfg)
	fast := e.dnsTransport.getFast(cfg)

	rctx, cancel := context.WithTimeout(ctx, dnsRaceTotalBudget)
	defer cancel()

	// Warm fast-path execution: query sticky winner (usually pooled H2 DoH) first,
	// falling back cleanly if it errors or stalls past dnsFastStallDelay.
	if fast == dnsCandDoHGoogle || fast == dnsCandDoHCloudflare || fast == dnsCandAltTCP {
		reply, err := e.queryCandidate(rctx, client, cfg, altTCP, fast, query, dnsFastStallDelay)
		if err == nil && !isDNSFailureRcode(reply) {
			return reply, nil
		}
		e.dnsTransport.clearFastIf(cfg, fast)
		return e.raceAllDNS(rctx, client, cfg, altTCP, query, fast)
	}

	// Cold / primary-TCP first: gives primary cfg.DNSUpstream a 350ms head start so
	// fast proxies & unit test mocks complete in 1 dial with zero extra traffic.
	type candOutcome struct {
		reply []byte
		err   error
	}
	primaryDone := make(chan candOutcome, 1)
	pctx, pcancel := context.WithCancel(rctx)
	defer pcancel()
	go func() {
		rep, err := resolveDNSViaProxy(pctx, query, cfg, dnsRaceTotalBudget)
		primaryDone <- candOutcome{reply: rep, err: err}
	}()

	timer := time.NewTimer(dnsHedgeDelay)
	defer timer.Stop()

	var fallbackReply []byte
	select {
	case res := <-primaryDone:
		if res.err == nil && !isDNSFailureRcode(res.reply) {
			return res.reply, nil
		}
		if res.err == nil {
			fallbackReply = res.reply
		}
		rep, err := e.raceAllDNS(rctx, client, cfg, altTCP, query, dnsCandPrimaryTCP)
		if err == nil {
			return rep, nil
		}
		if fallbackReply != nil {
			return fallbackReply, nil
		}
		return nil, err

	case <-timer.C:
		// Primary hasn't answered within 350ms: hedge DoH + alt TCP concurrently
		// while still letting primary finish if it wins the race.
		others := []dnsFastCandidate{dnsCandDoHGoogle, dnsCandDoHCloudflare, dnsCandAltTCP}
		type labeledRes struct {
			cand  dnsFastCandidate
			reply []byte
			err   error
		}
		ch := make(chan labeledRes, len(others)+1)
		go func() {
			res := <-primaryDone
			ch <- labeledRes{cand: dnsCandPrimaryTCP, reply: res.reply, err: res.err}
		}()
		for _, c := range others {
			cand := c
			go func() {
				rep, err := e.queryCandidate(rctx, client, cfg, altTCP, cand, query, dnsRaceTotalBudget)
				ch <- labeledRes{cand: cand, reply: rep, err: err}
			}()
		}

		total := len(others) + 1
		var lastErr error
		for i := 0; i < total; i++ {
			select {
			case <-rctx.Done():
				if fallbackReply != nil {
					return fallbackReply, nil
				}
				return nil, rctx.Err()
			case res := <-ch:
				if res.err != nil {
					lastErr = res.err
					continue
				}
				if !isDNSFailureRcode(res.reply) {
					if res.cand != dnsCandPrimaryTCP {
						e.dnsTransport.setFast(cfg, res.cand)
					}
					return res.reply, nil
				}
				if fallbackReply == nil {
					fallbackReply = res.reply
				}
			}
		}
		if fallbackReply != nil {
			return fallbackReply, nil
		}
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, errors.New("all DNS upstreams failed")
	}
}

func (e *engine) raceAllDNS(
	ctx context.Context,
	client *http.Client,
	cfg Config,
	altTCP string,
	query []byte,
	skip dnsFastCandidate,
) ([]byte, error) {
	cands := make([]dnsFastCandidate, 0, 4)
	for _, c := range []dnsFastCandidate{dnsCandDoHGoogle, dnsCandDoHCloudflare, dnsCandAltTCP, dnsCandPrimaryTCP} {
		if c != skip {
			cands = append(cands, c)
		}
	}
	type labeledRes struct {
		cand  dnsFastCandidate
		reply []byte
		err   error
	}
	ch := make(chan labeledRes, len(cands))
	for _, c := range cands {
		cand := c
		go func() {
			rep, err := e.queryCandidate(ctx, client, cfg, altTCP, cand, query, dnsRaceTotalBudget)
			ch <- labeledRes{cand: cand, reply: rep, err: err}
		}()
	}

	var fallbackReply []byte
	var lastErr error
	for i := 0; i < len(cands); i++ {
		select {
		case <-ctx.Done():
			if fallbackReply != nil {
				return fallbackReply, nil
			}
			return nil, ctx.Err()
		case res := <-ch:
			if res.err != nil {
				lastErr = res.err
				continue
			}
			if !isDNSFailureRcode(res.reply) {
				if res.cand != dnsCandPrimaryTCP {
					e.dnsTransport.setFast(cfg, res.cand)
				}
				return res.reply, nil
			}
			if fallbackReply == nil {
				fallbackReply = res.reply
			}
		}
	}
	if fallbackReply != nil {
		return fallbackReply, nil
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errors.New("all DNS upstreams failed")
}

func (e *engine) queryCandidate(
	ctx context.Context,
	client *http.Client,
	cfg Config,
	altTCP string,
	cand dnsFastCandidate,
	query []byte,
	timeout time.Duration,
) ([]byte, error) {
	switch cand {
	case dnsCandPrimaryTCP:
		return resolveDNSViaProxy(ctx, query, cfg, timeout)
	case dnsCandAltTCP:
		altCfg := cfg
		altCfg.DNSUpstream = altTCP
		return resolveDNSViaProxy(ctx, query, altCfg, timeout)
	case dnsCandDoHGoogle:
		return queryDoHViaProxy(ctx, client, "https://8.8.8.8/dns-query", query, timeout)
	case dnsCandDoHCloudflare:
		return queryDoHViaProxy(ctx, client, "https://1.1.1.1/dns-query", query, timeout)
	default:
		return nil, errors.New("unknown DNS candidate")
	}
}

func isDNSFailureRcode(reply []byte) bool {
	if len(reply) < 4 {
		return true
	}
	rcode := reply[3] & 0x0F
	return rcode == 2 || rcode == 5 // SERVFAIL or REFUSED
}

func queryDoHViaProxy(ctx context.Context, client *http.Client, endpoint string, query []byte, timeout time.Duration) ([]byte, error) {
	if client == nil {
		return nil, errors.New("nil DoH client")
	}
	if len(query) > maxTCPDNSMsgLen {
		return nil, errors.New("DNS query too large")
	}
	q, ok := parseDNSQuery(query)
	if !ok {
		return nil, errors.New("invalid DNS query")
	}

	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(rctx, http.MethodPost, endpoint, bytes.NewReader(query))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH HTTP %d from %s", resp.StatusCode, endpoint)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxTCPDNSMsgLen+1))
	if err != nil {
		return nil, err
	}
	if len(body) < 12 || len(body) > maxTCPDNSMsgLen || (body[2]&0x80) == 0 {
		return nil, fmt.Errorf("invalid DoH response from %s", endpoint)
	}
	if binary.BigEndian.Uint16(body[4:6]) != 1 {
		return nil, fmt.Errorf("unexpected DoH question count from %s", endpoint)
	}
	rname, off, ok := readDNSName(body, 12)
	if !ok || off+4 > len(body) ||
		rname != q.qname ||
		binary.BigEndian.Uint16(body[off:off+2]) != q.qtype ||
		binary.BigEndian.Uint16(body[off+2:off+4]) != q.qclass {
		return nil, fmt.Errorf("mismatched DoH answer question from %s", endpoint)
	}
	copy(body[0:2], query[0:2])
	return body, nil
}
