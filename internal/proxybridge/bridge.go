package proxybridge

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Nwflower/reims-go/internal/networkmsg"
	"github.com/Nwflower/reims-go/internal/packetbridge"
)

const (
	peerAuthTimeout  = 5 * time.Second
	maxAcceptRetries = 3
)

// Bridge owns one active in-process gVisor AF_UNIX network bridge for a single VM.
type Bridge struct {
	updateMu  sync.Mutex
	mu        sync.Mutex
	cfg       Config
	eng       *engine
	listener  net.Listener
	logFn     func(string)
	ctx       context.Context
	cancel    context.CancelFunc
	closed    bool
	active    bool
	doneCh    chan struct{}
	closeOnce sync.Once
}

var (
	socketOwnerMu      sync.Mutex
	activeSocketOwners = map[string]*Bridge{}
)

func normalizeSocketKey(p string) string {
	cleaned := filepath.Clean(filepath.FromSlash(strings.TrimSpace(p)))
	if cleaned == "" || cleaned == "." {
		return ""
	}
	return strings.ToLower(cleaned)
}

// Open validates configuration, binds the AF_UNIX socket, and starts the in-process
// gVisor proxy bridge accept loop.
func Open(cfg Config, logFn func(string)) (*Bridge, error) {
	validated, err := Validate(cfg)
	if err != nil {
		return nil, err
	}
	if validated.SocketPath == "" {
		return nil, networkmsg.Error("proxy_config", errors.New("socket path is required"))
	}
	if !validated.AllowUnauthenticated && (validated.VMDir == "" || validated.QEMUPath == "") {
		return nil, networkmsg.Error("proxy_config", errors.New("vm_dir and qemu_exe are required"))
	}

	if err := os.MkdirAll(filepath.Dir(validated.SocketPath), 0o755); err != nil {
		return nil, networkmsg.Error("proxy_bridge_start", err)
	}
	if err := os.Remove(validated.SocketPath); err != nil && !os.IsNotExist(err) {
		return nil, networkmsg.Error("proxy_bridge_start", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	eng := newEngine(validated, logFn)
	b := &Bridge{
		cfg:    validated,
		eng:    eng,
		logFn:  logFn,
		ctx:    ctx,
		cancel: cancel,
		doneCh: make(chan struct{}),
	}

	sockKey := normalizeSocketKey(validated.SocketPath)
	if sockKey != "" {
		socketOwnerMu.Lock()
		activeSocketOwners[sockKey] = b
		socketOwnerMu.Unlock()
	}

	ln, err := net.Listen("unix", validated.SocketPath)
	if err != nil {
		b.removeOwnedSocket(validated.SocketPath)
		cancel()
		close(b.doneCh)
		return nil, networkmsg.Error("proxy_bridge_start", err)
	}
	if ul, ok := ln.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}

	b.mu.Lock()
	b.listener = ln
	b.active = true
	b.mu.Unlock()

	if logFn != nil {
		logFn(fmt.Sprintf("[reims-proxy-bridge] listening on AF_UNIX %s (protocol=%s)", validated.SocketPath, validated.Protocol))
	}

	go b.acceptLoop(ln)
	return b, nil
}

func (b *Bridge) acceptLoop(ln net.Listener) {
	defer close(b.doneCh)
	retries := 0
	delay := 5 * time.Millisecond
	for {
		conn, err := ln.Accept()
		if err != nil {
			if b.ctx.Err() != nil {
				return
			}
			b.mu.Lock()
			closed := b.closed
			b.mu.Unlock()
			if closed {
				return
			}
			if retries < maxAcceptRetries {
				if retries == 0 && b.logFn != nil {
					b.logFn(fmt.Sprintf("[reims-proxy-bridge] accept error (retrying): %v", err))
				}
				retries++
				select {
				case <-b.ctx.Done():
					return
				case <-time.After(delay):
				}
				delay *= 2
				continue
			}
			if b.logFn != nil {
				b.logFn(fmt.Sprintf("[reims-proxy-bridge] accept loop failed permanently: %v", err))
			}
			b.failAcceptLoop(ln)
			return
		}
		retries = 0
		delay = 5 * time.Millisecond

		cfg := b.Config()
		if !cfg.AllowUnauthenticated {
			authCtx, authCancel := context.WithTimeout(b.ctx, peerAuthTimeout)
			err := packetbridge.AuthorizeQEMUPeer(authCtx, conn, cfg.VMDir, cfg.QEMUPath)
			authCancel()
			if err != nil {
				_ = conn.Close()
				if b.logFn != nil {
					b.logFn(fmt.Sprintf("[reims-proxy-bridge] rejected unauthorized peer: %v", err))
				}
				continue
			}
		}

		b.eng.serveSession(b.ctx, conn)
		if b.ctx.Err() != nil {
			return
		}
	}
}

func (b *Bridge) Config() Config {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.cfg
}

// failAcceptLoop marks the bridge inactive without waiting on doneCh (to avoid
// self-deadlock inside acceptLoop) and releases listener/socket ownership.
func (b *Bridge) failAcceptLoop(ln net.Listener) {
	b.mu.Lock()
	b.active = false
	b.closed = true
	sock := b.cfg.SocketPath
	cancel := b.cancel
	b.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	_ = ln.Close()
	if sock != "" {
		b.removeOwnedSocket(sock)
	}
}

// IsActive reports whether the bridge has not been closed and is currently serving.
func (b *Bridge) IsActive() bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return !b.closed && b.active
}

func (b *Bridge) SocketPath() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.cfg.SocketPath
}

// WaitConnected verifies the proxy bridge listener is active and its socket exists.
func (b *Bridge) WaitConnected(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	b.mu.Lock()
	closed := b.closed
	sock := b.cfg.SocketPath
	b.mu.Unlock()
	if closed {
		return net.ErrClosed
	}
	deadline := time.NewTicker(25 * time.Millisecond)
	defer deadline.Stop()
	for {
		if _, err := os.Stat(sock); err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-b.ctx.Done():
			return net.ErrClosed
		case <-deadline.C:
		}
	}
}

func inheritLaunchFields(base, next Config) Config {
	next.SocketPath = base.SocketPath
	next.VMDir = base.VMDir
	next.QEMUPath = base.QEMUPath
	next.AllowUnauthenticated = base.AllowUnauthenticated
	if next.GuestMAC == "" {
		next.GuestMAC = base.GuestMAC
	}
	return next
}

// EnsureProxy verifies that the running bridge matches next, skipping any
// update when identical runtime settings are already active.
func (b *Bridge) EnsureProxy(next Config) error {
	b.updateMu.Lock()
	defer b.updateMu.Unlock()

	b.mu.Lock()
	if b.closed || b.eng == nil {
		b.mu.Unlock()
		return net.ErrClosed
	}
	next = inheritLaunchFields(b.cfg, next)
	validated, err := Validate(next)
	if err != nil {
		b.mu.Unlock()
		return err
	}
	if SameRuntimeConfig(b.cfg, validated) {
		b.mu.Unlock()
		return nil
	}
	b.cfg = validated
	eng := b.eng
	b.mu.Unlock()

	eng.applyConfig(validated)
	return nil
}

// UpdateProxy hot-switches upstream proxy/DNS settings atomically in-process.
func (b *Bridge) UpdateProxy(next Config) error {
	b.updateMu.Lock()
	defer b.updateMu.Unlock()

	b.mu.Lock()
	if b.closed || b.eng == nil {
		b.mu.Unlock()
		return net.ErrClosed
	}
	next = inheritLaunchFields(b.cfg, next)
	validated, err := Validate(next)
	if err != nil {
		b.mu.Unlock()
		return err
	}
	b.cfg = validated
	eng := b.eng
	b.mu.Unlock()

	eng.applyConfig(validated)
	if b.logFn != nil {
		b.logFn(fmt.Sprintf(
			"[reims-proxy-bridge] switched upstream proxy: protocol=%s addr=%s:%d udp=%v block_lan=%v",
			validated.Protocol,
			validated.Host,
			validated.Port,
			validated.Protocol == "socks5" && validated.EnableUDP,
			validated.BlockLAN,
		))
	}
	return nil
}

// Close shuts down the listener, tears down active flows, and cleans up the owned socket.
func (b *Bridge) Close() {
	b.closeOnce.Do(func() {
		b.mu.Lock()
		b.closed = true
		b.active = false
		sock := b.cfg.SocketPath
		ln := b.listener
		done := b.doneCh
		cancel := b.cancel
		b.mu.Unlock()

		if cancel != nil {
			cancel()
		}
		if ln != nil {
			_ = ln.Close()
		}
		if done != nil {
			<-done
		}
		if sock != "" {
			b.removeOwnedSocket(sock)
		}
	})
}

func (b *Bridge) removeOwnedSocket(sock string) {
	key := normalizeSocketKey(sock)
	if key == "" {
		return
	}
	socketOwnerMu.Lock()
	owned := activeSocketOwners[key] == b
	if owned {
		delete(activeSocketOwners, key)
	}
	socketOwnerMu.Unlock()
	if owned {
		_ = os.Remove(sock)
	}
}
