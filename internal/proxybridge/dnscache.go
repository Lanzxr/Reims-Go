package proxybridge

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	dnsResponseCacheCap    = 1024
	dnsMaxCacheTTL         = 120 * time.Second
	dnsNodataCacheTTL      = 30 * time.Second
	dnsNxdomainCacheTTL    = 15 * time.Second
	dnsResolveTimeoutMin   = 100 * time.Millisecond
	dnsResolveTimeoutMax   = 4 * time.Second
	domainCacheCap         = 2048
	fakeIPPoolCap          = 4096
	fakeIPBase          u32 = 0xC612_0000 // 198.18.0.0/15
	fakeIPMask          u32 = 0xFFFE_0000
)

type u32 = uint32

type cachedDNSEntry struct {
	response  []byte
	expiresAt time.Time
}

type dnsResponseCache struct {
	cap   int
	entries map[dnsQueryKey]cachedDNSEntry
	order []dnsQueryKey
}

func newDNSResponseCache(capVal int) *dnsResponseCache {
	if capVal < 16 {
		capVal = 16
	}
	return &dnsResponseCache{
		cap:     capVal,
		entries: make(map[dnsQueryKey]cachedDNSEntry, min(capVal, 256)),
		order:   make([]dnsQueryKey, 0, min(capVal, 256)),
	}
}

func (c *dnsResponseCache) lookup(query []byte, now time.Time) ([]byte, bool) {
	q, ok := parseDNSQuery(query)
	if !ok {
		return nil, false
	}
	key := dnsQueryKey{qname: q.qname, qtype: q.qtype, qclass: q.qclass}
	entry, exists := c.entries[key]
	if !exists {
		return nil, false
	}
	if !now.Before(entry.expiresAt) {
		delete(c.entries, key)
		for i, k := range c.order {
			if k == key {
				c.order = append(c.order[:i], c.order[i+1:]...)
				break
			}
		}
		return nil, false
	}
	return adaptDNSReply(query, entry.response)
}

func (c *dnsResponseCache) insert(response []byte, now time.Time) {
	if len(response) < 12 || len(response) > maxUDPDNSReplyLen {
		return
	}
	if (response[2]&0x80) == 0 || (response[2]&0x02) != 0 {
		return
	}
	if binary.BigEndian.Uint16(response[4:6]) != 1 {
		return
	}
	qname, off, ok := readDNSName(response, 12)
	if !ok || off+4 > len(response) || !isSafeRoutableDomain(qname) {
		return
	}
	ttl, ok := extractMinTTL(response)
	if !ok {
		return
	}
	key := dnsQueryKey{
		qname:  qname,
		qtype:  binary.BigEndian.Uint16(response[off : off+2]),
		qclass: binary.BigEndian.Uint16(response[off+2 : off+4]),
	}
	entry := cachedDNSEntry{
		response:  append([]byte(nil), response...),
		expiresAt: now.Add(ttl),
	}
	if _, exists := c.entries[key]; exists {
		c.entries[key] = entry
		return
	}
	for len(c.order) >= c.cap {
		oldest := c.order[0]
		c.order = c.order[1:]
		delete(c.entries, oldest)
	}
	c.order = append(c.order, key)
	c.entries[key] = entry
}

func (c *dnsResponseCache) clear() {
	clear(c.entries)
	c.order = c.order[:0]
}

func extractMinTTL(response []byte) (time.Duration, bool) {
	if len(response) < 12 || (response[2]&0x80) == 0 || (response[2]&0x02) != 0 {
		return 0, false
	}
	switch response[3] & 0x0F {
	case 0:
	case 3:
		return dnsNxdomainCacheTTL, true
	default:
		return 0, false
	}
	if binary.BigEndian.Uint16(response[4:6]) != 1 {
		return 0, false
	}
	_, next, ok := readDNSName(response, 12)
	off := next + 4
	if !ok || off > len(response) {
		return 0, false
	}
	ancount := int(binary.BigEndian.Uint16(response[6:8]))
	if ancount == 0 {
		return dnsNodataCacheTTL, true
	}
	var minTTL uint32
	hasTTL := false
	for i := 0; i < ancount; i++ {
		_, rrNext, ok := readDNSName(response, off)
		if !ok || rrNext+10 > len(response) {
			return 0, false
		}
		ttl := binary.BigEndian.Uint32(response[rrNext+4 : rrNext+8])
		rdlen := int(binary.BigEndian.Uint16(response[rrNext+8 : rrNext+10]))
		rdataEnd := rrNext + 10 + rdlen
		if rdataEnd > len(response) {
			return 0, false
		}
		if !hasTTL || ttl < minTTL {
			minTTL = ttl
			hasTTL = true
		}
		off = rdataEnd
	}
	if !hasTTL || minTTL == 0 {
		return 0, false
	}
	d := time.Duration(minTTL) * time.Second
	if d > dnsMaxCacheTTL {
		d = dnsMaxCacheTTL
	}
	return d, true
}

type domainCacheEntry struct {
	domain    string
	ambiguous bool
}

type domainCache struct {
	mu    sync.RWMutex
	cap   int
	items map[netip.Addr]domainCacheEntry
	order []netip.Addr
}

func newDomainCache(capVal int) *domainCache {
	if capVal < 16 {
		capVal = 16
	}
	return &domainCache{
		cap:   capVal,
		items: make(map[netip.Addr]domainCacheEntry, min(capVal, 256)),
		order: make([]netip.Addr, 0, min(capVal, 256)),
	}
}

func (c *domainCache) insert(ip netip.Addr, domain string) {
	if !ip.Is4() || !isSafeRoutableDomain(domain) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if existing, ok := c.items[ip]; ok {
		if !existing.ambiguous && !strings.EqualFold(existing.domain, domain) {
			c.items[ip] = domainCacheEntry{ambiguous: true}
		}
		return
	}
	for len(c.order) >= c.cap {
		oldest := c.order[0]
		c.order = c.order[1:]
		delete(c.items, oldest)
	}
	c.items[ip] = domainCacheEntry{domain: domain}
	c.order = append(c.order, ip)
}

func (c *domainCache) get(ip netip.Addr) (string, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	entry, ok := c.items[ip]
	if !ok || entry.ambiguous || entry.domain == "" {
		return "", false
	}
	return entry.domain, true
}

func (c *domainCache) recordResponse(resp []byte) {
	for _, rec := range extractARecords(resp) {
		c.insert(rec.ip, rec.domain)
	}
}

func (c *domainCache) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.items)
	c.order = c.order[:0]
}

type fakeIPPool struct {
	mu       sync.RWMutex
	cap      int
	cursor   uint32
	byDomain map[string]netip.Addr
	byIP     map[netip.Addr]string
	order    []netip.Addr
}

func newFakeIPPool(capVal int) *fakeIPPool {
	if capVal < 32 {
		capVal = 32
	}
	return &fakeIPPool{
		cap:      capVal,
		cursor:   fakeIPBase + 2,
		byDomain: make(map[string]netip.Addr, min(capVal, 256)),
		byIP:     make(map[netip.Addr]string, min(capVal, 256)),
		order:    make([]netip.Addr, 0, min(capVal, 256)),
	}
}

func isFakeIP(ip netip.Addr) bool {
	if !ip.Is4() {
		return false
	}
	a4 := ip.As4()
	v := binary.BigEndian.Uint32(a4[:])
	return (v & fakeIPMask) == fakeIPBase
}

func u32ToIPv4(v uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b)
}

func (p *fakeIPPool) allocate(domain string) netip.Addr {
	key := strings.ToLower(strings.TrimRight(domain, "."))
	p.mu.Lock()
	defer p.mu.Unlock()
	if ip, ok := p.byDomain[key]; ok {
		return ip
	}
	for len(p.order) >= p.cap {
		evicted := p.order[0]
		p.order = p.order[1:]
		if dom, ok := p.byIP[evicted]; ok {
			delete(p.byIP, evicted)
			delete(p.byDomain, dom)
		}
	}
	var ip netip.Addr
	for {
		cand := p.cursor
		p.cursor++
		if p.cursor >= fakeIPBase+0x0001_FFFE {
			p.cursor = fakeIPBase + 2
		}
		candIP := u32ToIPv4(cand)
		a4 := candIP.As4()
		if a4[3] == 0 || a4[3] == 255 {
			continue
		}
		if _, used := p.byIP[candIP]; !used {
			ip = candIP
			break
		}
	}
	p.byDomain[key] = ip
	p.byIP[ip] = key
	p.order = append(p.order, ip)
	return ip
}

func (p *fakeIPPool) lookup(ip netip.Addr) (string, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	dom, ok := p.byIP[ip]
	return dom, ok
}

func (p *fakeIPPool) answerQuery(query []byte) ([]byte, bool) {
	q, ok := parseDNSQuery(query)
	if !ok {
		return nil, false
	}
	if !isSafeRoutableDomain(q.qname) {
		return buildRefused(query)
	}
	if isLocalNonInternetDomain(q.qname) {
		return buildNXDOMAIN(query)
	}
	if q.qclass == qclassIN && q.qtype == qtypeA {
		return buildIPReply(query, p.allocate(q.qname), fakeIPDefaultTTL)
	}
	if q.qclass == qclassIN {
		// Return empty NOERROR (NODATA) for AAAA, HTTPS (65), SVCB (64), etc. so
		// macOS mDNSResponder never enters 60s SERVFAIL backoff retries.
		return buildEmptyNOERROR(query)
	}
	return buildServfail(query)
}

func resolveTarget(dstIP netip.Addr, dstPort uint16, dnsMode string, pool *fakeIPPool, cache *domainCache) proxyTarget {
	if dom, ok := pool.lookup(dstIP); ok && isSafeRoutableDomain(dom) {
		return proxyTarget{isDomain: true, domain: dom, port: dstPort}
	}
	if dnsMode == "proxy_tcp" {
		if dom, ok := cache.get(dstIP); ok && isSafeRoutableDomain(dom) {
			return proxyTarget{isDomain: true, domain: dom, port: dstPort}
		}
	}
	return proxyTarget{ip: dstIP, port: dstPort}
}

func resolveDNSViaProxy(ctx context.Context, query []byte, cfg Config, timeout time.Duration) ([]byte, error) {
	if len(query) > maxTCPDNSMsgLen {
		return nil, errors.New("DNS query too large")
	}
	if timeout < dnsResolveTimeoutMin {
		timeout = dnsResolveTimeoutMin
	} else if timeout > dnsResolveTimeoutMax {
		timeout = dnsResolveTimeoutMax
	}
	upstream, err := netip.ParseAddrPort(cfg.DNSUpstream)
	if err != nil {
		return nil, fmt.Errorf("invalid dns_upstream %q: %w", cfg.DNSUpstream, err)
	}
	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	target := proxyTarget{ip: upstream.Addr(), port: upstream.Port()}
	conn, err := dialViaProxy(rctx, cfg, target, timeout)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	if dl, ok := rctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}

	req := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(req[:2], uint16(len(query)))
	copy(req[2:], query)
	if err := writeFull(conn, req); err != nil {
		return nil, err
	}

	var lenHdr [2]byte
	if _, err := io.ReadFull(conn, lenHdr[:]); err != nil {
		return nil, err
	}
	respLen := int(binary.BigEndian.Uint16(lenHdr[:]))
	if respLen < 12 || respLen > maxTCPDNSMsgLen {
		return nil, fmt.Errorf("invalid TCP DNS response length %d", respLen)
	}
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	if (resp[2]&0x80) == 0 || (len(query) >= 2 && (resp[0] != query[0] || resp[1] != query[1])) {
		return nil, errors.New("upstream returned non-response or mismatched DNS transaction ID")
	}
	return resp, nil
}
