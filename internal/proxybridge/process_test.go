package proxybridge

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestValidateAndControlLine(t *testing.T) {
	cfg, err := Validate(Config{
		Host: "127.0.0.1",
		Port: 7890,
	})
	if err != nil {
		t.Fatalf("Validate defaults: %v", err)
	}
	if cfg.Protocol != "socks5" || cfg.DNSMode != "proxy_tcp" || cfg.DNSUpstream != "1.1.1.1:53" {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}

	if _, err := Validate(Config{Protocol: "ftp", Host: "127.0.0.1", Port: 1080}); err == nil {
		t.Fatal("expected error for unsupported protocol")
	}
	if _, err := Validate(Config{Protocol: "http", Host: "127.0.0.1", Port: 70000}); err == nil {
		t.Fatal("expected error for out-of-range port")
	}
	if _, err := Validate(Config{Protocol: "socks5", Host: "127.0.0.1", Port: 1080, DNSMode: "doh"}); err == nil {
		t.Fatal("expected error for invalid dns_mode")
	}
	if _, err := Validate(Config{Protocol: "socks5", Host: "127.0.0.1", Port: 1080, DNSUpstream: "not-an-ip"}); err == nil {
		t.Fatal("expected error for invalid dns_upstream")
	}

	line, err := marshalControlLine(Config{
		Protocol:    "http",
		Host:        "127.0.0.1",
		Port:        7890,
		Username:    "",
		Password:    "",
		DNSUpstream: "8.8.8.8",
	})
	if err != nil {
		t.Fatalf("marshalControlLine: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(line, &parsed); err != nil {
		t.Fatalf("unmarshal control line: %v", err)
	}
	if parsed["username"] != nil || parsed["password"] != nil {
		t.Fatalf("empty credentials must marshal to null to clear stale auth, got %+v", parsed)
	}
	if parsed["dns_upstream"] != "8.8.8.8:53" {
		t.Fatalf("dns_upstream = %v, want 8.8.8.8:53", parsed["dns_upstream"])
	}
}

func buildSynEthernetFrame() []byte {
	// Ethernet (14B) + IPv4 (20B) + TCP SYN (20B) = 54B targeting 93.184.216.34:80
	frame := make([]byte, 54)
	copy(frame[0:6], []byte{0x52, 0x54, 0x00, 0x77, 0x00, 0x01})  // dst: gateway MAC
	copy(frame[6:12], []byte{0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc}) // src: guest MAC
	binary.BigEndian.PutUint16(frame[12:14], 0x0800)              // EtherType: IPv4

	ip := frame[14:34]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], 40) // total length
	ip[8] = 64                              // TTL
	ip[9] = 6                               // TCP
	copy(ip[12:16], []byte{10, 77, 0, 2})   // guest IP
	copy(ip[16:20], []byte{93, 184, 216, 34})
	var ipSum uint32
	for i := 0; i < 20; i += 2 {
		ipSum += uint32(binary.BigEndian.Uint16(ip[i : i+2]))
	}
	for ipSum > 0xffff {
		ipSum = (ipSum & 0xffff) + (ipSum >> 16)
	}
	binary.BigEndian.PutUint16(ip[10:12], ^uint16(ipSum))

	tcp := frame[34:54]
	binary.BigEndian.PutUint16(tcp[0:2], 52124) // src port
	binary.BigEndian.PutUint16(tcp[2:4], 80)    // dst port
	binary.BigEndian.PutUint32(tcp[4:8], 1000)  // seq
	tcp[12] = 0x50                              // data offset 20B
	tcp[13] = 0x02                              // SYN
	binary.BigEndian.PutUint16(tcp[14:16], 65535)

	var tcpSum uint32
	tcpSum += uint32(binary.BigEndian.Uint16(ip[12:14])) + uint32(binary.BigEndian.Uint16(ip[14:16]))
	tcpSum += uint32(binary.BigEndian.Uint16(ip[16:18])) + uint32(binary.BigEndian.Uint16(ip[18:20]))
	tcpSum += 6 + 20
	for i := 0; i < 20; i += 2 {
		tcpSum += uint32(binary.BigEndian.Uint16(tcp[i : i+2]))
	}
	for tcpSum > 0xffff {
		tcpSum = (tcpSum & 0xffff) + (tcpSum >> 16)
	}
	binary.BigEndian.PutUint16(tcp[16:18], ^uint16(tcpSum))
	return frame
}

func TestResolveExecutableMaterializesEmbeddedAndCleansStale(t *testing.T) {
	if len(embeddedBridgeGzip) == 0 {
		t.Skip("embedded binary not bundled on this platform")
	}
	dataRoot := t.TempDir()
	staleDir := filepath.Join(dataRoot, "cache", "proxy-bridge")
	if err := os.MkdirAll(staleDir, 0o755); err != nil {
		t.Fatal(err)
	}
	staleFile := filepath.Join(staleDir, "reims-proxy-bridge-000000000000"+filepath.Ext(executableFileName()))
	if err := os.WriteFile(staleFile, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}

	resolved, err := ResolveExecutable(dataRoot)
	if err != nil {
		t.Fatalf("ResolveExecutable(embedded): %v", err)
	}
	if !strings.HasPrefix(resolved, staleDir) || !isRegularFile(resolved) {
		t.Fatalf("expected materialized binary inside %s, got %q", staleDir, resolved)
	}
	if _, err := os.Stat(staleFile); !os.IsNotExist(err) {
		t.Fatalf("expected stale embedded binary removed, stat err=%v", err)
	}
	resolvedAgain, err := ResolveExecutable(dataRoot)
	if err != nil || resolvedAgain != resolved {
		t.Fatalf("cache hit ResolveExecutable = (%q, %v), want %q", resolvedAgain, err, resolved)
	}

	// Same-size tampering in cache must fail SHA-256 verification and restore clean binary.
	origBytes, err := os.ReadFile(resolved)
	if err != nil || len(origBytes) < 16 {
		t.Fatalf("read materialized binary: %v", err)
	}
	tampered := append([]byte(nil), origBytes...)
	tampered[len(tampered)/2] ^= 0xFF
	if err := os.WriteFile(resolved, tampered, 0o755); err != nil {
		t.Fatal(err)
	}
	restoredPath, err := ResolveExecutable(dataRoot)
	if err != nil || restoredPath != resolved {
		t.Fatalf("ResolveExecutable after tamper = (%q, %v), want %q", restoredPath, err, resolved)
	}
	restoredBytes, err := os.ReadFile(restoredPath)
	if err != nil || len(restoredBytes) != len(origBytes) || restoredBytes[len(restoredBytes)/2] != origBytes[len(origBytes)/2] {
		t.Fatal("expected ResolveExecutable to detect SHA-256 mismatch and restore embedded binary")
	}

	// Explicit broken REIMS_PROXY_BRIDGE_EXE must fail instead of silently falling back.
	t.Setenv(EnvExecutable, filepath.Join(dataRoot, "missing.exe"))
	if _, err := ResolveExecutable(dataRoot); err == nil {
		t.Fatal("expected error when REIMS_PROXY_BRIDGE_EXE points to missing path")
	}
}

func TestOpenHotSwitchAndCloseWithRealBinary(t *testing.T) {
	if len(embeddedBridgeGzip) == 0 && strings.TrimSpace(os.Getenv(EnvExecutable)) == "" {
		t.Skip("embedded reims-proxy-bridge binary not bundled on this platform")
	}
	dataRoot := t.TempDir()

	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock http: %v", err)
	}
	defer httpLn.Close()
	httpPort := httpLn.Addr().(*net.TCPAddr).Port

	reqCh := make(chan string, 1)
	go func() {
		conn, err := httpLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 512)
		n, _ := conn.Read(buf)
		_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
		reqCh <- string(buf[:n])
	}()

	sockDir, err := os.MkdirTemp("", "pb*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "p.sock")
	var logMu sync.Mutex
	var logs []string
	const secret = "super-secret-password-do-not-log"

	// Fail-closed: Open without VMDir/QEMUPath and without AllowUnauthenticated must fail.
	if _, err := Open(Config{
		Protocol:   "socks5",
		Host:       "127.0.0.1",
		Port:       1,
		SocketPath: sockPath,
		DataRoot:   dataRoot,
	}, nil); err == nil {
		t.Fatal("expected Open without VMDir/QEMUPath to fail closed")
	}

	b, err := Open(Config{
		Protocol:             "socks5",
		Host:                 "127.0.0.1",
		Port:                 1,
		Username:             "alice",
		Password:             secret,
		EnableUDP:            true,
		DNSMode:              "proxy_tcp",
		DNSUpstream:          "1.1.1.1:53",
		BlockLAN:             true,
		ResetOnSwitch:        true,
		SocketPath:           sockPath,
		AllowUnauthenticated: true,
		DataRoot:             dataRoot,
	}, func(line string) {
		logMu.Lock()
		logs = append(logs, line)
		logMu.Unlock()
	})
	if err != nil {
		logMu.Lock()
		joined := strings.Join(logs, "\n")
		logMu.Unlock()
		t.Fatalf("Open(sockPath=%q len=%d): %v (logs=%q)", sockPath, len(sockPath), err, joined)
	}
	defer b.Close()

	if _, err := os.Stat(sockPath); err != nil {
		t.Fatalf("socket missing after Open: %v", err)
	}
	waitCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := b.WaitConnected(waitCtx); err != nil {
		t.Fatalf("WaitConnected: %v", err)
	}

	// Hot-switch to mock HTTP CONNECT proxy.
	if err := b.UpdateProxy(Config{
		Protocol:      "http",
		Host:          "127.0.0.1",
		Port:          httpPort,
		EnableUDP:     false,
		DNSMode:       "proxy_tcp",
		DNSUpstream:   "1.1.1.1:53",
		BlockLAN:      true,
		ResetOnSwitch: true,
	}); err != nil {
		t.Fatalf("UpdateProxy: %v", err)
	}

	// Give stdin-monitor a moment to publish the watch update.
	time.Sleep(100 * time.Millisecond)

	conn, err := net.Dial("unix", sockPath)
	if err != nil {
		t.Fatalf("dial unix socket: %v", err)
	}
	syn := buildSynEthernetFrame()
	pkt := make([]byte, 4+len(syn))
	binary.BigEndian.PutUint32(pkt[:4], uint32(len(syn)))
	copy(pkt[4:], syn)
	if _, err := conn.Write(pkt); err != nil {
		_ = conn.Close()
		t.Fatalf("write length-prefixed SYN: %v", err)
	}

	select {
	case req := <-reqCh:
		if !strings.HasPrefix(req, "CONNECT 93.184.216.34:80 HTTP/1.1") {
			t.Fatalf("unexpected CONNECT request: %q", req)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for hot-switched HTTP CONNECT traffic")
	}
	_ = conn.Close()

	b.Close()
	if _, err := os.Stat(sockPath); !os.IsNotExist(err) {
		t.Fatalf("expected socket to be removed after Close, stat err=%v", err)
	}

	logMu.Lock()
	joined := strings.Join(logs, "\n")
	logMu.Unlock()
	if strings.Contains(joined, secret) {
		t.Fatalf("secret leaked into logs: %s", joined)
	}
}

func TestUpdateProxyFailurePreservesConfigAndUnblocksHungPipe(t *testing.T) {
	// 1. Write error on broken pipe must preserve b.cfg.
	pr, pw := io.Pipe()
	_ = pr.Close()
	b := &Bridge{
		cfg: Config{
			Protocol:    "socks5",
			Host:        "127.0.0.1",
			Port:        1080,
			DNSMode:     "proxy_tcp",
			DNSUpstream: "1.1.1.1:53",
			SocketPath:  "unused.sock",
		},
		stdin:  pw,
		ctx:    context.Background(),
		cancel: func() {},
		doneCh: make(chan struct{}),
	}
	close(b.doneCh)

	err := b.UpdateProxy(Config{Protocol: "http", Host: "127.0.0.1", Port: 7890})
	if !errors.Is(err, ErrUpdateQueued) {
		t.Fatalf("expected ErrUpdateQueued when broken pipe queues update, got: %v", err)
	}
	if got := b.Config(); got.Protocol != "socks5" || got.Port != 1080 {
		t.Fatalf("b.cfg mutated on failed UpdateProxy: %+v", got)
	}
	if desired := b.DesiredConfig(); desired.Protocol != "http" || desired.Port != 7890 {
		t.Fatalf("expected failed UpdateProxy to queue DesiredConfig for next restart, got %+v", desired)
	}

	// 2. Wedged pipe must time out without hanging and preserve config cleanly.
	_, pwHung := io.Pipe()
	if werr := writeLineWithTimeout(context.Background(), pwHung, []byte("{\"port\":7890}\n"), 40*time.Millisecond); werr == nil {
		t.Fatal("expected timeout on blocked stdin pipe")
	}
}

type hookWriteCloser struct {
	onWrite func([]byte) error
}

func (h *hookWriteCloser) Write(p []byte) (int, error) {
	if err := h.onWrite(p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (h *hookWriteCloser) Close() error { return nil }

func TestUpdateProxyRestartingAndConcurrency(t *testing.T) {
	baseCfg := Config{
		Protocol:    "socks5",
		Host:        "127.0.0.1",
		Port:        1080,
		DNSMode:     "proxy_tcp",
		DNSUpstream: "1.1.1.1:53",
		SocketPath:  "unused.sock",
	}

	// 1. While sidecar is restarting (stdin == nil), UpdateProxy must return
	// ErrUpdateQueued, leave active b.cfg unchanged, and retain DesiredConfig.
	restartingBridge := &Bridge{
		cfg:    baseCfg,
		ctx:    context.Background(),
		cancel: func() {},
		doneCh: make(chan struct{}),
	}
	close(restartingBridge.doneCh)
	err := restartingBridge.UpdateProxy(Config{Protocol: "http", Host: "127.0.0.1", Port: 7890})
	if !errors.Is(err, ErrUpdateQueued) {
		t.Fatalf("expected ErrUpdateQueued while bridge stdin is nil, got: %v", err)
	}
	if got := restartingBridge.Config(); got.Protocol != "socks5" || got.Port != 1080 {
		t.Fatalf("restarting bridge mutated active cfg on nil stdin: %+v", got)
	}
	if desired := restartingBridge.DesiredConfig(); desired.Protocol != "http" || desired.Port != 7890 {
		t.Fatalf("restarting bridge did not queue DesiredConfig: %+v", desired)
	}
	// Reverting desired config back to active before restart completes must
	// overwrite the queued update cleanly.
	err = restartingBridge.UpdateProxy(Config{Protocol: "socks5", Host: "127.0.0.1", Port: 1080})
	if !errors.Is(err, ErrUpdateQueued) {
		t.Fatalf("expected ErrUpdateQueued when reverting queued config, got: %v", err)
	}
	if desired := restartingBridge.DesiredConfig(); desired.Protocol != "socks5" || desired.Port != 1080 {
		t.Fatalf("reverted DesiredConfig did not overwrite pending update: %+v", desired)
	}

	// 2. If supervise restarts the child while UpdateProxy is writing to the old
	// pipe, UpdateProxy must return ErrUpdateQueued, keep active b.cfg unchanged,
	// and queue the update for the new child.
	var raceBridge *Bridge
	raceBridge = &Bridge{
		cfg:      baseCfg,
		childGen: 1,
		stdin: &hookWriteCloser{
			onWrite: func([]byte) error {
				raceBridge.mu.Lock()
				raceBridge.stdin = nil
				raceBridge.childGen++
				raceBridge.mu.Unlock()
				return nil
			},
		},
		ctx:    context.Background(),
		cancel: func() {},
		doneCh: make(chan struct{}),
	}
	close(raceBridge.doneCh)
	err = raceBridge.UpdateProxy(Config{Protocol: "http", Host: "127.0.0.1", Port: 7890})
	if !errors.Is(err, ErrUpdateQueued) {
		t.Fatalf("expected ErrUpdateQueued when child restarts mid-write, got: %v", err)
	}
	if got := raceBridge.Config(); got.Protocol != "socks5" || got.Port != 1080 {
		t.Fatalf("mid-write restart mutated active cfg: %+v", got)
	}
	if desired := raceBridge.DesiredConfig(); desired.Protocol != "http" || desired.Port != 7890 {
		t.Fatalf("mid-write restart did not queue DesiredConfig: %+v", desired)
	}

	// 2b. Reconcile path after child startup commits queued config and clears pending.
	var reconciledPort int
	reconcileBridge := &Bridge{
		cfg:      baseCfg,
		childGen: 2,
		stdin: &hookWriteCloser{
			onWrite: func(p []byte) error {
				var payload struct {
					Port int `json:"port"`
				}
				if err := json.Unmarshal(p, &payload); err != nil {
					return err
				}
				reconciledPort = payload.Port
				return nil
			},
		},
		pendingCfg: &Config{
			Protocol:    "http",
			Host:        "127.0.0.1",
			Port:        7899,
			DNSMode:     "proxy_tcp",
			DNSUpstream: "1.1.1.1:53",
			SocketPath:  "unused.sock",
		},
		pendingSeq: 3,
		ctx:        context.Background(),
		cancel:     func() {},
		doneCh:     make(chan struct{}),
	}
	close(reconcileBridge.doneCh)
	if ok := reconcileBridge.applyReconcileConfig(reconcileBridge.stdin, 2, *reconcileBridge.pendingCfg, 3); !ok {
		t.Fatal("expected applyReconcileConfig to succeed")
	}
	if reconciledPort != 7899 || reconcileBridge.Config().Port != 7899 || reconcileBridge.DesiredConfig().Port != 7899 {
		t.Fatalf("reconcile did not commit config: wrote=%d active=%+v desired=%+v", reconciledPort, reconcileBridge.Config(), reconcileBridge.DesiredConfig())
	}

	// 3. Concurrent UpdateProxy calls must serialize pipe writes with b.cfg
	// updates without blocking readers like Config().
	firstEntered := make(chan struct{})
	releaseFirst := make(chan struct{})
	var writtenMu sync.Mutex
	var writtenPorts []int
	var enterOnce sync.Once

	liveBridge := &Bridge{
		cfg:      baseCfg,
		childGen: 1,
		stdin: &hookWriteCloser{
			onWrite: func(p []byte) error {
				var payload struct {
					Port int `json:"port"`
				}
				if err := json.Unmarshal(p, &payload); err != nil {
					return err
				}
				if payload.Port == 7891 {
					enterOnce.Do(func() { close(firstEntered) })
					<-releaseFirst
				}
				writtenMu.Lock()
				writtenPorts = append(writtenPorts, payload.Port)
				writtenMu.Unlock()
				return nil
			},
		},
		ctx:    context.Background(),
		cancel: func() {},
		doneCh: make(chan struct{}),
	}
	close(liveBridge.doneCh)

	errCh := make(chan error, 5)
	go func() {
		errCh <- liveBridge.UpdateProxy(Config{Protocol: "http", Host: "127.0.0.1", Port: 7891})
	}()
	<-firstEntered

	// Config() must not wait for the blocked stdin write.
	cfgDone := make(chan Config, 1)
	go func() { cfgDone <- liveBridge.Config() }()
	select {
	case got := <-cfgDone:
		if got.Port != 1080 {
			t.Fatalf("unexpected cfg while first write blocked: %+v", got)
		}
	case <-time.After(200 * time.Millisecond):
		t.Fatal("Config() blocked while UpdateProxy wrote to stdin")
	}

	for port := 7892; port <= 7895; port++ {
		p := port
		go func() {
			errCh <- liveBridge.UpdateProxy(Config{Protocol: "http", Host: "127.0.0.1", Port: p})
		}()
	}
	close(releaseFirst)

	for i := 0; i < 5; i++ {
		if err := <-errCh; err != nil {
			t.Fatalf("concurrent UpdateProxy #%d failed: %v", i, err)
		}
	}
	writtenMu.Lock()
	if len(writtenPorts) != 5 || writtenPorts[0] != 7891 {
		writtenMu.Unlock()
		t.Fatalf("unexpected write order: %v", writtenPorts)
	}
	lastPort := writtenPorts[len(writtenPorts)-1]
	writesBefore := len(writtenPorts)
	writtenMu.Unlock()
	if got := liveBridge.Config().Port; got != lastPort {
		t.Fatalf("b.Config().Port = %d diverged from last stdin write port %d", got, lastPort)
	}

	// EnsureProxy must NOT write a control line when live config is unchanged.
	unchanged := liveBridge.Config()
	if err := liveBridge.EnsureProxy(unchanged); err != nil {
		t.Fatalf("EnsureProxy(unchanged): %v", err)
	}
	writtenMu.Lock()
	writesAfterUnchanged := len(writtenPorts)
	writtenMu.Unlock()
	if writesAfterUnchanged != writesBefore {
		t.Fatalf("EnsureProxy(unchanged) unexpectedly wrote control line (writes %d -> %d)", writesBefore, writesAfterUnchanged)
	}
	changed := unchanged
	changed.Port = 7899
	if err := liveBridge.EnsureProxy(changed); err != nil {
		t.Fatalf("EnsureProxy(changed): %v", err)
	}
	writtenMu.Lock()
	snapshot := append([]int(nil), writtenPorts...)
	writtenMu.Unlock()
	if len(snapshot) != writesBefore+1 || liveBridge.Config().Port != 7899 {
		t.Fatalf("EnsureProxy(changed) did not apply new port: writes=%v active=%+v", snapshot, liveBridge.Config())
	}

	var nilBridge *Bridge
	if nilBridge.IsActive() {
		t.Fatal("nil Bridge must report IsActive() == false")
	}
	if !liveBridge.IsActive() {
		t.Fatal("live non-closed Bridge with stdin must report IsActive() == true")
	}
	liveBridge.mu.Lock()
	liveBridge.closed = true
	liveBridge.mu.Unlock()
	if liveBridge.IsActive() {
		t.Fatal("closed Bridge must report IsActive() == false")
	}
}

func TestSuperviseAppliesQueuedUpdateAcrossRestartWithRealBinary(t *testing.T) {
	if len(embeddedBridgeGzip) == 0 && strings.TrimSpace(os.Getenv(EnvExecutable)) == "" {
		t.Skip("embedded reims-proxy-bridge binary not bundled on this platform")
	}
	dataRoot := t.TempDir()

	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock http: %v", err)
	}
	defer httpLn.Close()
	httpPort := httpLn.Addr().(*net.TCPAddr).Port

	reqCh := make(chan string, 1)
	go func() {
		conn, err := httpLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 512)
		n, _ := conn.Read(buf)
		_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
		reqCh <- string(buf[:n])
	}()

	sockDir, err := os.MkdirTemp("", "pbrestart*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "p.sock")

	b, err := Open(Config{
		Protocol:             "socks5",
		Host:                 "127.0.0.1",
		Port:                 1,
		DNSMode:              "proxy_tcp",
		DNSUpstream:          "1.1.1.1:53",
		SocketPath:           sockPath,
		AllowUnauthenticated: true,
		DataRoot:             dataRoot,
	}, nil)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer b.Close()

	// Force the active child to exit unexpectedly (--exit-on-stdin-eof) so
	// supervise enters its restart backoff window with b.stdin == nil.
	b.mu.Lock()
	initialStdin := b.stdin
	b.mu.Unlock()
	if initialStdin == nil {
		t.Fatal("expected active stdin pipe after Open")
	}
	_ = initialStdin.Close()

	deadline := time.Now().Add(3 * time.Second)
	for {
		b.mu.Lock()
		isRestarting := b.stdin == nil
		b.mu.Unlock()
		if isRestarting {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for supervise to enter restart backoff")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Enqueue an update while sidecar is restarting (stdin == nil).
	if err := b.UpdateProxy(Config{
		Protocol:      "http",
		Host:          "127.0.0.1",
		Port:          httpPort,
		EnableUDP:     false,
		DNSMode:       "proxy_tcp",
		DNSUpstream:   "1.1.1.1:53",
		BlockLAN:      true,
		ResetOnSwitch: true,
	}); !errors.Is(err, ErrUpdateQueued) {
		t.Fatalf("expected ErrUpdateQueued during restart backoff, got: %v", err)
	}
	if b.DesiredConfig().Port != httpPort {
		t.Fatalf("DesiredConfig().Port = %d, want %d", b.DesiredConfig().Port, httpPort)
	}

	// Wait for supervise to restart the sidecar with the queued HTTP proxy.
	waitCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for {
		b.mu.Lock()
		live := b.stdin != nil
		activePort := b.cfg.Port
		b.mu.Unlock()
		if live && activePort == httpPort {
			break
		}
		if waitCtx.Err() != nil {
			t.Fatalf("timed out waiting for restarted bridge to apply queued port %d (active=%d)", httpPort, activePort)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := b.WaitConnected(waitCtx); err != nil {
		t.Fatalf("WaitConnected after restart: %v", err)
	}

	conn, err := net.Dial("unix", sockPath)
	if err != nil {
		t.Fatalf("dial unix socket after restart: %v", err)
	}
	syn := buildSynEthernetFrame()
	pkt := make([]byte, 4+len(syn))
	binary.BigEndian.PutUint32(pkt[:4], uint32(len(syn)))
	copy(pkt[4:], syn)
	if _, err := conn.Write(pkt); err != nil {
		_ = conn.Close()
		t.Fatalf("write SYN after restart: %v", err)
	}
	select {
	case req := <-reqCh:
		if !strings.HasPrefix(req, "CONNECT 93.184.216.34:80 HTTP/1.1") {
			t.Fatalf("unexpected CONNECT request after restart: %q", req)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for restarted bridge to route via queued HTTP CONNECT")
	}
	_ = conn.Close()
}

func TestCloseSkipsUnlinkWhenNewerBridgeOwnsSocket(t *testing.T) {
	if len(embeddedBridgeGzip) == 0 && strings.TrimSpace(os.Getenv(EnvExecutable)) == "" {
		t.Skip("embedded reims-proxy-bridge binary not bundled on this platform")
	}
	dataRoot := t.TempDir()
	sockDir, err := os.MkdirTemp("", "pbown*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "p.sock")

	b1, err := Open(Config{
		Protocol:             "socks5",
		Host:                 "127.0.0.1",
		Port:                 1080,
		SocketPath:           sockPath,
		AllowUnauthenticated: true,
		DataRoot:             dataRoot,
	}, nil)
	if err != nil {
		t.Fatalf("Open b1: %v", err)
	}
	b2, err := Open(Config{
		Protocol:             "socks5",
		Host:                 "127.0.0.1",
		Port:                 1080,
		SocketPath:           sockPath,
		AllowUnauthenticated: true,
		DataRoot:             dataRoot,
	}, nil)
	if err != nil {
		b1.Close()
		t.Fatalf("Open b2: %v", err)
	}

	b1.Close()
	if _, err := os.Stat(sockPath); err != nil {
		b2.Close()
		t.Fatalf("b1.Close deleted newer bridge b2 socket: %v", err)
	}
	b2.Close()
	if _, err := os.Stat(sockPath); !os.IsNotExist(err) {
		t.Fatalf("b2.Close should unlink owned socket, got err=%v", err)
	}
}

func TestOpenCapturesStderrOnRapidChildExit(t *testing.T) {
	if len(embeddedBridgeGzip) == 0 && strings.TrimSpace(os.Getenv(EnvExecutable)) == "" {
		t.Skip("embedded reims-proxy-bridge binary not bundled on this platform")
	}
	dataRoot := t.TempDir()
	// >108-byte AF_UNIX path passes Go MkdirAll/Remove and fails inside child bind()
	// immediately, exercising rapid stderr drain via io.Pipe before cmd.Wait returns.
	overlongSock := filepath.Join(t.TempDir(), strings.Repeat("x", 160)+".sock")

	b, err := Open(Config{
		Protocol:             "socks5",
		Host:                 "127.0.0.1",
		Port:                 1080,
		SocketPath:           overlongSock,
		AllowUnauthenticated: true,
		DataRoot:             dataRoot,
	}, nil)
	if err == nil {
		b.Close()
		t.Fatal("expected Open to fail on overlong AF_UNIX socket path")
	}
	if !strings.Contains(err.Error(), "bridge exited with error") {
		t.Fatalf("expected deterministic captured stderr in error, got: %v", err)
	}
}
