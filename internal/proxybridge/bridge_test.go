package proxybridge

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestValidateAndSameRuntimeConfig(t *testing.T) {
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

	cfg2, err := Validate(Config{
		Protocol:    "HTTP",
		Host:        " 127.0.0.1 ",
		Port:        7890,
		DNSUpstream: "8.8.8.8",
	})
	if err != nil {
		t.Fatalf("Validate normalize: %v", err)
	}
	if cfg2.Protocol != "http" || cfg2.Host != "127.0.0.1" || cfg2.DNSUpstream != "8.8.8.8:53" {
		t.Fatalf("unexpected normalized config: %+v", cfg2)
	}
	if !SameRuntimeConfig(cfg2, cfg2) {
		t.Fatal("SameRuntimeConfig should be reflexive")
	}
	changedDNS := cfg2
	changedDNS.DNSUpstream = "1.1.1.1:53"
	if SameRuntimeConfig(cfg2, changedDNS) {
		t.Fatal("SameRuntimeConfig must detect dns_upstream changes")
	}
}

func TestOpenRequiresPeerAuthUnlessExplicitlyAllowed(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "unauth.sock")
	if _, err := Open(Config{
		Host:       "127.0.0.1",
		Port:       1080,
		SocketPath: sock,
	}, nil); err == nil {
		t.Fatal("Open must fail closed when neither VMDir/QEMUPath nor AllowUnauthenticated is set")
	}
	var zero *Bridge
	if zero.IsActive() {
		t.Fatal("nil Bridge must not be active")
	}
	if (&Bridge{}).IsActive() {
		t.Fatal("zero Bridge must not be active")
	}
}

func TestOpenEnsureUpdateAndClose(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "proxy.sock")
	var mu sync.Mutex
	var logs []string

	b, err := Open(Config{
		Protocol:             "socks5",
		Host:                 "127.0.0.1",
		Port:                 1080,
		EnableUDP:            true,
		BlockLAN:             true,
		ResetOnSwitch:        true,
		SocketPath:           sock,
		AllowUnauthenticated: true,
	}, func(line string) {
		mu.Lock()
		logs = append(logs, line)
		mu.Unlock()
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer b.Close()

	if !b.IsActive() {
		t.Fatal("expected active bridge after Open")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := b.WaitConnected(ctx); err != nil {
		t.Fatalf("WaitConnected: %v", err)
	}

	// EnsureProxy with identical settings must succeed cleanly.
	if err := b.EnsureProxy(b.Config()); err != nil {
		t.Fatalf("EnsureProxy no-op: %v", err)
	}

	// UpdateProxy hot-switches immediately and preserves launch fields.
	if err := b.UpdateProxy(Config{
		Protocol:    "http",
		Host:        "127.0.0.1",
		Port:        7890,
		DNSMode:     "fake_ip",
		DNSUpstream: "8.8.8.8",
	}); err != nil {
		t.Fatalf("UpdateProxy: %v", err)
	}
	got := b.Config()
	if got.Protocol != "http" || got.Port != 7890 || got.DNSMode != "fake_ip" || got.DNSUpstream != "8.8.8.8:53" || got.SocketPath != sock {
		t.Fatalf("unexpected updated config: %+v", got)
	}

	// Concurrent UpdateProxy + Config calls must remain race-free.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_ = b.UpdateProxy(Config{Protocol: "http", Host: "127.0.0.1", Port: 7890 + idx})
			_ = b.Config()
		}(i)
	}
	wg.Wait()

	// Connecting over AF_UNIX and dropping cleanly allows Close() to remove the socket.
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatalf("dial unix socket: %v", err)
	}
	_ = conn.Close()

	b.Close()
	if b.IsActive() {
		t.Fatal("bridge must report inactive after Close")
	}
	if _, err := os.Stat(sock); !os.IsNotExist(err) {
		t.Fatalf("expected owned socket %s to be removed on Close, got %v", sock, err)
	}
	if err := b.UpdateProxy(Config{Host: "127.0.0.1", Port: 1080}); err != net.ErrClosed {
		t.Fatalf("UpdateProxy after Close = %v, want net.ErrClosed", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(logs) == 0 {
		t.Fatal("expected lifecycle logs")
	}
}

func TestCloseSkipsUnlinkWhenNewerBridgeOwnsSocket(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "reused.sock")
	b1, err := Open(Config{
		Protocol:             "socks5",
		Host:                 "127.0.0.1",
		Port:                 1080,
		SocketPath:           sock,
		AllowUnauthenticated: true,
	}, nil)
	if err != nil {
		t.Fatalf("Open b1: %v", err)
	}

	b2, err := Open(Config{
		Protocol:             "socks5",
		Host:                 "127.0.0.1",
		Port:                 1081,
		SocketPath:           sock,
		AllowUnauthenticated: true,
	}, nil)
	if err != nil {
		b1.Close()
		t.Fatalf("Open b2: %v", err)
	}
	defer b2.Close()

	// Closing b1 must NOT delete b2's socket!
	b1.Close()
	if _, err := os.Stat(sock); err != nil {
		t.Fatalf("closing old bridge unlinked newer bridge socket: %v", err)
	}
}

func TestBridgeMarksInactiveOnAcceptLoopFailure(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "accept-fail.sock")
	b, err := Open(Config{
		Protocol:             "socks5",
		Host:                 "127.0.0.1",
		Port:                 1080,
		SocketPath:           sock,
		AllowUnauthenticated: true,
	}, nil)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer b.Close()

	b.mu.Lock()
	ln := b.listener
	b.mu.Unlock()
	if ln == nil {
		t.Fatal("expected non-nil listener")
	}
	// Closing the underlying listener externally simulates permanent accept failure
	// without calling Close(). acceptLoop must mark the bridge inactive & clean up.
	_ = ln.Close()

	select {
	case <-b.doneCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for acceptLoop to exit on permanent error")
	}
	if b.IsActive() {
		t.Fatal("expected IsActive() == false after acceptLoop exited on permanent error")
	}
	if _, err := os.Stat(sock); !os.IsNotExist(err) {
		t.Fatalf("expected socket %s to be cleaned up after accept failure, got %v", sock, err)
	}
}
