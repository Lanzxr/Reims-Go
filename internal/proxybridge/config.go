// Package proxybridge manages the lightweight Rust reims-proxy-bridge sidecar
// process that enforces isolated SOCKS5 / HTTP CONNECT routing for a QEMU VM.
package proxybridge

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"

	"github.com/Nwflower/reims-go/internal/atomicfile"
	"github.com/Nwflower/reims-go/internal/networkmsg"
)

const (
	DefaultProtocol    = "socks5"
	DefaultHost        = "127.0.0.1"
	DefaultPort        = 1080
	DefaultDNSMode     = "proxy_tcp"
	DefaultDNSUpstream = "1.1.1.1:53"
	EnvExecutable      = "REIMS_PROXY_BRIDGE_EXE"
	DefaultMemLimit    = 128 << 20 // 128 MiB Windows Job Object ceiling
)

// Config holds validated upstream proxy, DNS strategy, and sidecar paths.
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
	Executable           string
}

type controlPayload struct {
	Protocol      string  `json:"protocol"`
	Host          string  `json:"host"`
	Port          int     `json:"port"`
	Username      *string `json:"username"`
	Password      *string `json:"password"`
	EnableUDP     bool    `json:"enable_udp"`
	DNSMode       string  `json:"dns_mode"`
	DNSUpstream   string  `json:"dns_upstream"`
	ResetOnSwitch bool    `json:"reset_on_switch"`
	BlockLAN      bool    `json:"block_lan"`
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
	cfg.Executable = strings.TrimSpace(cfg.Executable)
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

func optStringPtr(v string) *string {
	if v == "" {
		return nil
	}
	s := v
	return &s
}

func marshalControlLine(cfg Config) ([]byte, error) {
	validated, err := Validate(cfg)
	if err != nil {
		return nil, err
	}
	payload := controlPayload{
		Protocol:      validated.Protocol,
		Host:          validated.Host,
		Port:          validated.Port,
		Username:      optStringPtr(validated.Username),
		Password:      optStringPtr(validated.Password),
		EnableUDP:     validated.EnableUDP,
		DNSMode:       validated.DNSMode,
		DNSUpstream:   validated.DNSUpstream,
		ResetOnSwitch: validated.ResetOnSwitch,
		BlockLAN:      validated.BlockLAN,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

func executableFileName() string {
	if runtime.GOOS == "windows" {
		return "reims-proxy-bridge.exe"
	}
	return "reims-proxy-bridge"
}

func isRegularFile(path string) bool {
	if path == "" {
		return false
	}
	st, err := os.Stat(path)
	return err == nil && !st.IsDir()
}

// ResolveExecutable locates a user-overridden binary, extracts the bundled
// compressed reims-proxy-bridge binary into the cache directory on demand, or
// falls back to PATH lookup.
func ResolveExecutable(dataRoot string) (string, error) {
	if env := strings.TrimSpace(os.Getenv(EnvExecutable)); env != "" {
		if isRegularFile(env) {
			return env, nil
		}
		return "", networkmsg.Error("proxy_bridge_missing", os.ErrNotExist)
	}
	name := executableFileName()
	var candidates []string
	if trimmed := strings.TrimSpace(dataRoot); trimmed != "" {
		candidates = append(candidates,
			filepath.Join(trimmed, "proxy-bridge", name),
			filepath.Join(trimmed, "bin", name),
			filepath.Join(trimmed, "tools", name),
		)
	}
	if self, err := os.Executable(); err == nil {
		selfDir := filepath.Dir(self)
		candidates = append(candidates,
			filepath.Join(selfDir, "proxy-bridge", name),
			filepath.Join(selfDir, name),
			filepath.Join(selfDir, "bin", name),
			filepath.Join(selfDir, "tools", name),
		)
	}
	for _, cand := range candidates {
		if isRegularFile(cand) {
			return cand, nil
		}
	}
	if extracted, ok, err := materializeEmbeddedExecutable(dataRoot); err != nil {
		return "", networkmsg.Error("proxy_bridge_missing", err)
	} else if ok {
		return extracted, nil
	}
	if found, err := exec.LookPath(name); err == nil && isRegularFile(found) {
		return found, nil
	}
	return "", networkmsg.Error("proxy_bridge_missing", os.ErrNotExist)
}

var embedExtractMu sync.Mutex

func embeddedCacheDir(dataRoot string) string {
	if trimmed := strings.TrimSpace(dataRoot); trimmed != "" {
		return filepath.Join(trimmed, "cache", "proxy-bridge")
	}
	if dir, err := os.UserCacheDir(); err == nil && strings.TrimSpace(dir) != "" {
		return filepath.Join(dir, "reims-go", "proxy-bridge")
	}
	return filepath.Join(os.TempDir(), "reims-go-proxy-bridge")
}

func gzipExpectedSize(gz []byte) (int64, bool) {
	if len(gz) < 8 {
		return 0, false
	}
	return int64(binary.LittleEndian.Uint32(gz[len(gz)-4:])), true
}

func gunzipEmbedded(gz []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil, err
	}
	defer func() { _ = zr.Close() }()
	// Cap read at 16 MiB as a sanity bound on the tiny Rust bridge binary.
	plain, err := io.ReadAll(io.LimitReader(zr, 16<<20))
	if err != nil {
		return nil, err
	}
	return plain, nil
}

func materializeEmbeddedExecutable(dataRoot string) (string, bool, error) {
	if len(embeddedBridgeGzip) == 0 {
		return "", false, nil
	}
	embedExtractMu.Lock()
	defer embedExtractMu.Unlock()

	sum := sha256.Sum256(embeddedBridgeGzip)
	tag := hex.EncodeToString(sum[:6])
	cacheDir := embeddedCacheDir(dataRoot)
	ext := filepath.Ext(executableFileName())
	target := filepath.Join(cacheDir, "reims-proxy-bridge-"+tag+ext)

	if st, err := os.Stat(target); err == nil && !st.IsDir() {
		if wantSize, ok := gzipExpectedSize(embeddedBridgeGzip); !ok || st.Size() == wantSize {
			return target, true, nil
		}
	}

	plain, err := gunzipEmbedded(embeddedBridgeGzip)
	if err != nil {
		return "", false, err
	}
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return "", false, err
	}
	if err := atomicfile.Write(target, plain, 0o755); err != nil {
		return "", false, err
	}
	// Best-effort cleanup of stale older embedded bridge versions in cacheDir.
	if entries, err := os.ReadDir(cacheDir); err == nil {
		base := filepath.Base(target)
		for _, entry := range entries {
			name := entry.Name()
			if !entry.IsDir() && strings.HasPrefix(name, "reims-proxy-bridge-") && name != base {
				_ = os.Remove(filepath.Join(cacheDir, name))
			}
		}
	}
	return target, true, nil
}
