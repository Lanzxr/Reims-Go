package proxybridge

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const (
	defaultConnectTimeout = 10 * time.Second
	maxHTTPHeaderBytes    = 8192

	socksVersion         = 0x05
	socksAuthNone        = 0x00
	socksAuthUserPass    = 0x02
	socksAuthNoAccept    = 0xFF
	socksCmdConnect      = 0x01
	socksCmdUDPAssociate = 0x03
	socksATYPIPv4        = 0x01
	socksATYPDomain      = 0x03
	socksATYPIPv6        = 0x04
)

var (
	errProxyAuthFailed   = errors.New("proxy authentication failed")
	errProxyRejected     = errors.New("proxy rejected target")
	errUDPUnsupported    = errors.New("UDP forwarding is only supported with SOCKS5")
	errInvalidProxyInput = errors.New("invalid proxy target or credentials")
)

type proxyTarget struct {
	isDomain bool
	domain   string
	ip       netip.Addr
	port     uint16
}

func (t proxyTarget) hostPort() string {
	if t.isDomain {
		host := strings.TrimRight(t.domain, ".")
		if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
			return fmt.Sprintf("[%s]:%d", host, t.port)
		}
		return fmt.Sprintf("%s:%d", host, t.port)
	}
	if t.ip.Is6() {
		return fmt.Sprintf("[%s]:%d", t.ip.String(), t.port)
	}
	return fmt.Sprintf("%s:%d", t.ip.String(), t.port)
}

func hasControlOrSpace(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b < 0x20 || b == 0x7f || b == ' ' || b == '\t' || b == '\r' || b == '\n' {
			return true
		}
	}
	return false
}

func hasControl(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b < 0x20 || b == 0x7f {
			return true
		}
	}
	return false
}

func dialViaProxy(ctx context.Context, cfg Config, target proxyTarget, timeout time.Duration) (net.Conn, error) {
	if timeout < 100*time.Millisecond {
		timeout = 100 * time.Millisecond
	}
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	dialer := net.Dialer{}
	conn, err := dialer.DialContext(dctx, "tcp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))
	if err != nil {
		return nil, err
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	if dl, ok := dctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}

	var hsErr error
	var wrapped net.Conn
	if cfg.Protocol == "http" {
		wrapped, hsErr = handshakeHTTPConnect(conn, cfg, target)
	} else {
		hsErr = handshakeSOCKS5Connect(conn, cfg, target)
		wrapped = conn
	}
	if hsErr != nil {
		_ = conn.Close()
		return nil, hsErr
	}
	_ = conn.SetDeadline(time.Time{})
	return wrapped, nil
}

type prereadConn struct {
	net.Conn
	preread []byte
	pos     int
}

func (c *prereadConn) Read(p []byte) (int, error) {
	if c.pos < len(c.preread) {
		n := copy(p, c.preread[c.pos:])
		c.pos += n
		if c.pos == len(c.preread) {
			c.preread = nil
			c.pos = 0
		}
		return n, nil
	}
	return c.Conn.Read(p)
}

func (c *prereadConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Conn.Close()
}

func handshakeHTTPConnect(conn net.Conn, cfg Config, target proxyTarget) (net.Conn, error) {
	targetStr := target.hostPort()
	if hasControlOrSpace(targetStr) {
		return nil, fmt.Errorf("%w: illegal characters in target", errInvalidProxyInput)
	}
	var req strings.Builder
	req.WriteString("CONNECT ")
	req.WriteString(targetStr)
	req.WriteString(" HTTP/1.1\r\nHost: ")
	req.WriteString(targetStr)
	req.WriteString("\r\nProxy-Connection: keep-alive\r\n")
	if cfg.Username != "" || cfg.Password != "" {
		if hasControl(cfg.Username) || hasControl(cfg.Password) {
			return nil, fmt.Errorf("%w: control characters in credentials", errProxyAuthFailed)
		}
		cred := base64.StdEncoding.EncodeToString([]byte(cfg.Username + ":" + cfg.Password))
		req.WriteString("Proxy-Authorization: Basic ")
		req.WriteString(cred)
		req.WriteString("\r\n")
	}
	req.WriteString("\r\n")
	if err := writeFull(conn, []byte(req.String())); err != nil {
		return nil, err
	}

	var buf []byte
	var tmp [512]byte
	hdrEnd := -1
	for {
		n, err := conn.Read(tmp[:])
		if n > 0 {
			if len(buf)+n > maxHTTPHeaderBytes {
				return nil, errors.New("HTTP CONNECT response header exceeded 8192 bytes")
			}
			buf = append(buf, tmp[:n]...)
			if idx := bytes.Index(buf, []byte("\r\n\r\n")); idx >= 0 {
				hdrEnd = idx + 4
				break
			}
			if idx := bytes.Index(buf, []byte("\n\n")); idx >= 0 {
				hdrEnd = idx + 2
				break
			}
		}
		if err != nil {
			return nil, fmt.Errorf("HTTP CONNECT header read failed: %w", err)
		}
	}
	statusLine, _, _ := strings.Cut(string(buf[:hdrEnd]), "\n")
	statusLine = strings.TrimSpace(statusLine)
	code, err := parseHTTPStatusCode(statusLine)
	if err != nil {
		return nil, err
	}
	if code == 407 {
		return nil, fmt.Errorf("%w: %s", errProxyAuthFailed, statusLine)
	}
	if code < 200 || code >= 300 {
		return nil, fmt.Errorf("%w: %s", errProxyRejected, statusLine)
	}
	if hdrEnd < len(buf) {
		return &prereadConn{Conn: conn, preread: append([]byte(nil), buf[hdrEnd:]...)}, nil
	}
	return conn, nil
}

func parseHTTPStatusCode(statusLine string) (int, error) {
	fields := strings.Fields(statusLine)
	if len(fields) < 2 {
		return 0, fmt.Errorf("invalid HTTP status line %q", statusLine)
	}
	if !strings.HasPrefix(fields[0], "HTTP/1.") && fields[0] != "HTTP/2" {
		return 0, fmt.Errorf("unexpected HTTP version %q", fields[0])
	}
	code, err := strconv.Atoi(fields[1])
	if err != nil {
		return 0, fmt.Errorf("invalid HTTP status code %q", fields[1])
	}
	return code, nil
}

func handshakeSOCKS5Connect(conn net.Conn, cfg Config, target proxyTarget) error {
	if err := negotiateSOCKS5Auth(conn, cfg); err != nil {
		return err
	}
	if err := sendSOCKS5Command(conn, socksCmdConnect, target); err != nil {
		return err
	}
	_, err := readSOCKS5Reply(conn)
	return err
}

func negotiateSOCKS5Auth(conn net.Conn, cfg Config) error {
	hasCreds := cfg.Username != "" || cfg.Password != ""
	if hasCreds {
		if err := writeFull(conn, []byte{socksVersion, 2, socksAuthNone, socksAuthUserPass}); err != nil {
			return err
		}
	} else {
		if err := writeFull(conn, []byte{socksVersion, 1, socksAuthNone}); err != nil {
			return err
		}
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return err
	}
	if resp[0] != socksVersion {
		return fmt.Errorf("unexpected SOCKS version %d", resp[0])
	}
	switch resp[1] {
	case socksAuthNone:
		return nil
	case socksAuthUserPass:
		if !hasCreds {
			return fmt.Errorf("%w: proxy selected user/pass with no credentials", errProxyAuthFailed)
		}
		if len(cfg.Username) > 255 || len(cfg.Password) > 255 {
			return fmt.Errorf("%w: credentials exceed 255 bytes", errProxyAuthFailed)
		}
		msg := make([]byte, 0, 3+len(cfg.Username)+len(cfg.Password))
		msg = append(msg, 0x01, byte(len(cfg.Username)))
		msg = append(msg, cfg.Username...)
		msg = append(msg, byte(len(cfg.Password)))
		msg = append(msg, cfg.Password...)
		if err := writeFull(conn, msg); err != nil {
			return err
		}
		var aresp [2]byte
		if _, err := io.ReadFull(conn, aresp[:]); err != nil {
			return err
		}
		if aresp[0] != 0x01 || aresp[1] != 0x00 {
			return fmt.Errorf("%w: RFC1929 status %d", errProxyAuthFailed, aresp[1])
		}
		return nil
	case socksAuthNoAccept:
		return fmt.Errorf("%w: no acceptable SOCKS5 auth method", errProxyAuthFailed)
	default:
		return fmt.Errorf("unsupported SOCKS5 auth method %#x", resp[1])
	}
}

func sendSOCKS5Command(conn net.Conn, cmd byte, target proxyTarget) error {
	req := make([]byte, 0, 64)
	req = append(req, socksVersion, cmd, 0x00)
	var err error
	req, err = appendSOCKS5AddrPort(req, target)
	if err != nil {
		return err
	}
	return writeFull(conn, req)
}

func appendSOCKS5AddrPort(buf []byte, target proxyTarget) ([]byte, error) {
	if target.isDomain {
		dom := strings.TrimRight(target.domain, ".")
		if len(dom) == 0 || len(dom) > 255 {
			return nil, fmt.Errorf("%w: invalid SOCKS5 domain length %d", errInvalidProxyInput, len(dom))
		}
		buf = append(buf, socksATYPDomain, byte(len(dom)))
		buf = append(buf, dom...)
	} else if target.ip.Is4() {
		a4 := target.ip.As4()
		buf = append(buf, socksATYPIPv4)
		buf = append(buf, a4[:]...)
	} else if target.ip.Is6() {
		a16 := target.ip.As16()
		buf = append(buf, socksATYPIPv6)
		buf = append(buf, a16[:]...)
	} else {
		return nil, fmt.Errorf("%w: unspecified IP", errInvalidProxyInput)
	}
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], target.port)
	return append(buf, pb[:]...), nil
}

func readSOCKS5Reply(conn net.Conn) (netip.AddrPort, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return netip.AddrPort{}, err
	}
	if hdr[0] != socksVersion {
		return netip.AddrPort{}, fmt.Errorf("unexpected SOCKS5 reply version %d", hdr[0])
	}
	if hdr[1] != 0x00 {
		return netip.AddrPort{}, fmt.Errorf("%w: code %d", errProxyRejected, hdr[1])
	}
	var addr netip.Addr
	switch hdr[3] {
	case socksATYPIPv4:
		var a4 [4]byte
		if _, err := io.ReadFull(conn, a4[:]); err != nil {
			return netip.AddrPort{}, err
		}
		addr = netip.AddrFrom4(a4)
	case socksATYPIPv6:
		var a16 [16]byte
		if _, err := io.ReadFull(conn, a16[:]); err != nil {
			return netip.AddrPort{}, err
		}
		addr = netip.AddrFrom16(a16)
	case socksATYPDomain:
		var dlen [1]byte
		if _, err := io.ReadFull(conn, dlen[:]); err != nil {
			return netip.AddrPort{}, err
		}
		dom := make([]byte, dlen[0])
		if _, err := io.ReadFull(conn, dom); err != nil {
			return netip.AddrPort{}, err
		}
		addr = netip.IPv4Unspecified()
	default:
		return netip.AddrPort{}, fmt.Errorf("unsupported SOCKS5 ATYP %#x", hdr[3])
	}
	var pbuf [2]byte
	if _, err := io.ReadFull(conn, pbuf[:]); err != nil {
		return netip.AddrPort{}, err
	}
	return netip.AddrPortFrom(addr, binary.BigEndian.Uint16(pbuf[:])), nil
}

type socks5UDPSession struct {
	control net.Conn
	udp     *net.UDPConn
}

func openSOCKS5UDPSession(ctx context.Context, cfg Config, timeout time.Duration) (*socks5UDPSession, error) {
	if cfg.Protocol != "socks5" || !cfg.EnableUDP {
		return nil, errUDPUnsupported
	}
	if timeout < 100*time.Millisecond {
		timeout = 100 * time.Millisecond
	}
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var dialer net.Dialer
	control, err := dialer.DialContext(dctx, "tcp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))
	if err != nil {
		return nil, err
	}
	if tc, ok := control.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	if dl, ok := dctx.Deadline(); ok {
		_ = control.SetDeadline(dl)
	}
	if err := negotiateSOCKS5Auth(control, cfg); err != nil {
		_ = control.Close()
		return nil, err
	}
	zeroTarget := proxyTarget{ip: netip.IPv4Unspecified(), port: 0}
	if err := sendSOCKS5Command(control, socksCmdUDPAssociate, zeroTarget); err != nil {
		_ = control.Close()
		return nil, err
	}
	relay, err := readSOCKS5Reply(control)
	if err != nil {
		_ = control.Close()
		return nil, err
	}
	_ = control.SetDeadline(time.Time{})

	if relay.Addr().IsUnspecified() {
		if ta, ok := control.RemoteAddr().(*net.TCPAddr); ok {
			if peerIP, ok := netip.AddrFromSlice(ta.IP); ok {
				relay = netip.AddrPortFrom(peerIP.Unmap(), relay.Port())
			}
		}
	}
	if relay.Port() == 0 {
		_ = control.Close()
		return nil, errors.New("SOCKS5 UDP ASSOCIATE returned port 0")
	}
	udpConn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(relay))
	if err != nil {
		_ = control.Close()
		return nil, err
	}
	return &socks5UDPSession{control: control, udp: udpConn}, nil
}

func (s *socks5UDPSession) close() {
	_ = s.udp.Close()
	_ = s.control.Close()
}

func (s *socks5UDPSession) sendTo(target proxyTarget, payload []byte) error {
	pkt, err := encodeSOCKS5UDPDatagram(target, payload)
	if err != nil {
		return err
	}
	_, err = s.udp.Write(pkt)
	return err
}

func (s *socks5UDPSession) recvFrom(buf []byte) (proxyTarget, []byte, error) {
	n, err := s.udp.Read(buf)
	if err != nil {
		return proxyTarget{}, nil, err
	}
	return decodeSOCKS5UDPDatagram(buf[:n])
}

func encodeSOCKS5UDPDatagram(target proxyTarget, payload []byte) ([]byte, error) {
	pkt := make([]byte, 0, len(payload)+32)
	pkt = append(pkt, 0x00, 0x00, 0x00)
	pkt, err := appendSOCKS5AddrPort(pkt, target)
	if err != nil {
		return nil, err
	}
	return append(pkt, payload...), nil
}

func decodeSOCKS5UDPDatagram(pkt []byte) (proxyTarget, []byte, error) {
	if len(pkt) < 4 {
		return proxyTarget{}, nil, errors.New("SOCKS5 UDP packet shorter than 4 bytes")
	}
	if pkt[2] != 0x00 {
		return proxyTarget{}, nil, errors.New("fragmented SOCKS5 UDP datagrams unsupported")
	}
	switch pkt[3] {
	case socksATYPIPv4:
		if len(pkt) < 10 {
			return proxyTarget{}, nil, errors.New("truncated SOCKS5 IPv4 UDP packet")
		}
		ip := netip.AddrFrom4([4]byte(pkt[4:8]))
		port := binary.BigEndian.Uint16(pkt[8:10])
		return proxyTarget{ip: ip, port: port}, pkt[10:], nil
	case socksATYPIPv6:
		if len(pkt) < 22 {
			return proxyTarget{}, nil, errors.New("truncated SOCKS5 IPv6 UDP packet")
		}
		ip := netip.AddrFrom16([16]byte(pkt[4:20]))
		port := binary.BigEndian.Uint16(pkt[20:22])
		return proxyTarget{ip: ip, port: port}, pkt[22:], nil
	case socksATYPDomain:
		if len(pkt) < 5 {
			return proxyTarget{}, nil, errors.New("truncated SOCKS5 domain UDP packet")
		}
		dlen := int(pkt[4])
		end := 5 + dlen + 2
		if len(pkt) < end {
			return proxyTarget{}, nil, errors.New("truncated SOCKS5 domain UDP header")
		}
		dom := string(pkt[5 : 5+dlen])
		port := binary.BigEndian.Uint16(pkt[5+dlen : end])
		return proxyTarget{isDomain: true, domain: dom, port: port}, pkt[end:], nil
	default:
		return proxyTarget{}, nil, fmt.Errorf("unsupported SOCKS5 UDP ATYP %#x", pkt[3])
	}
}
