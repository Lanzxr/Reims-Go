// Package proxybridge runs an in-process pure-Go gVisor TCP/IP network bridge
// enforcing isolated SOCKS5 / HTTP CONNECT routing for a QEMU VM.
package proxybridge

import (
	"net"
	"strconv"
	"strings"

	"github.com/Nwflower/reims-go/internal/networkmsg"
)

const (
	DefaultProtocol    = "socks5"
	DefaultHost        = "127.0.0.1"
	DefaultPort        = 1080
	DefaultDNSMode     = "proxy_tcp"
	DefaultDNSUpstream = "1.1.1.1:53"
)

// Config holds validated upstream proxy, DNS strategy, and bridge socket paths.
type Config struct {
	Protocol             string
	Host                 string
	Port                 int
	Username             string
	Password             string
	EnableUDP            bool
	DNSMode              string
	DNSUpstream          string
	BlockLAN             bool
	ResetOnSwitch        bool
	GuestMAC             string
	SocketPath           string
	VMDir                string
	QEMUPath             string
	AllowUnauthenticated bool
	DataRoot             string
}

// Validate normalizes defaults and checks proxy/DNS parameters without leaking
// credentials into error text.
func Validate(cfg Config) (Config, error) {
	proto := strings.ToLower(strings.TrimSpace(cfg.Protocol))
	if proto == "" {
		proto = DefaultProtocol
	}
	if proto != "socks5" && proto != "http" {
		return cfg, networkmsg.Error("proxy_config", nil)
	}
	host := strings.TrimSpace(cfg.Host)
	if host == "" {
		host = DefaultHost
	}
	if strings.ContainsAny(host, " \t\r\n") {
		return cfg, networkmsg.Error("proxy_config", nil)
	}
	port := cfg.Port
	if port == 0 {
		port = DefaultPort
	}
	if port < 1 || port > 65535 {
		return cfg, networkmsg.Error("proxy_config", nil)
	}
	dnsMode := strings.ToLower(strings.TrimSpace(cfg.DNSMode))
	if dnsMode == "" {
		dnsMode = DefaultDNSMode
	}
	if dnsMode != "proxy_tcp" && dnsMode != "fake_ip" {
		return cfg, networkmsg.Error("proxy_config", nil)
	}
	dnsUpstream, err := normalizeDNSUpstream(cfg.DNSUpstream)
	if err != nil {
		return cfg, err
	}
	cfg.Protocol = proto
	cfg.Host = host
	cfg.Port = port
	cfg.DNSMode = dnsMode
	cfg.DNSUpstream = dnsUpstream
	cfg.SocketPath = strings.TrimSpace(cfg.SocketPath)
	cfg.VMDir = strings.TrimSpace(cfg.VMDir)
	cfg.QEMUPath = strings.TrimSpace(cfg.QEMUPath)
	cfg.DataRoot = strings.TrimSpace(cfg.DataRoot)
	return cfg, nil
}

func normalizeDNSUpstream(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return DefaultDNSUpstream, nil
	}
	if ip := net.ParseIP(trimmed); ip != nil && ip.To4() != nil {
		return net.JoinHostPort(ip.String(), "53"), nil
	}
	host, portStr, err := net.SplitHostPort(trimmed)
	if err != nil {
		return "", networkmsg.Error("proxy_config", nil)
	}
	ip := net.ParseIP(host)
	p, err := strconv.Atoi(portStr)
	if ip == nil || ip.To4() == nil || err != nil || p < 1 || p > 65535 {
		return "", networkmsg.Error("proxy_config", nil)
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(p)), nil
}

// SameRuntimeConfig reports whether two Config values share identical proxy,
// DNS, and kill-switch runtime behavior.
func SameRuntimeConfig(a, b Config) bool {
	return a.Protocol == b.Protocol &&
		a.Host == b.Host &&
		a.Port == b.Port &&
		a.Username == b.Username &&
		a.Password == b.Password &&
		a.EnableUDP == b.EnableUDP &&
		a.DNSMode == b.DNSMode &&
		a.DNSUpstream == b.DNSUpstream &&
		a.BlockLAN == b.BlockLAN &&
		a.ResetOnSwitch == b.ResetOnSwitch
}
