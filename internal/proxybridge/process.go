package proxybridge

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Nwflower/reims-go/internal/networkmsg"
	"github.com/Nwflower/reims-go/internal/plugin/sidecarproc"
)

const (
	startupReadyTimeout = 5 * time.Second
	hotSwitchTimeout    = 2 * time.Second
	gracefulExitTimeout = 600 * time.Millisecond
	maxRestartBackoff   = 5 * time.Second
)

// ErrUpdateQueued indicates a validated proxy update could not be written
// directly because the sidecar is currently restarting and has been queued to
// apply as soon as the restarted child comes up.
var ErrUpdateQueued = errors.New("proxy bridge is restarting; update queued for restart")

// Bridge owns one running reims-proxy-bridge sidecar process for a single VM.
type Bridge struct {
	updateMu   sync.Mutex // serializes hot-switch stdin writes and state updates
	mu         sync.Mutex
	cfg        Config
	pendingCfg *Config
	pendingSeq uint64
	exe        string
	logFn      func(string)
	ctx        context.Context
	cancel     context.CancelFunc
	closed     bool
	stdin      io.WriteCloser
	job        *sidecarproc.SidecarJob
	exitCh     chan error
	childGen   uint64
	doneCh     chan struct{}
	closeOnce  sync.Once
}

type childHandle struct {
	stdin  io.WriteCloser
	job    *sidecarproc.SidecarJob
	exitCh chan error
}

// Open validates configuration, launches reims-proxy-bridge with secrets sent
// strictly over an anonymous stdin pipe, and waits until its AF_UNIX socket
// is bound and listening before returning.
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
	exe := validated.Executable
	if exe == "" {
		exe, err = ResolveExecutable(validated.DataRoot)
		if err != nil {
			return nil, err
		}
	} else if !isRegularFile(exe) {
		return nil, networkmsg.Error("proxy_bridge_missing", os.ErrNotExist)
	}

	ctx, cancel := context.WithCancel(context.Background())
	b := &Bridge{
		cfg:    validated,
		exe:    exe,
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

	child, err := b.startChildAndWaitReady(validated)
	if err != nil {
		if sockKey != "" {
			socketOwnerMu.Lock()
			if activeSocketOwners[sockKey] == b {
				delete(activeSocketOwners, sockKey)
			}
			socketOwnerMu.Unlock()
		}
		cancel()
		close(b.doneCh)
		return nil, err
	}
	b.mu.Lock()
	b.stdin = child.stdin
	b.job = child.job
	b.exitCh = child.exitCh
	b.childGen = 1
	b.mu.Unlock()

	go b.supervise(child)
	return b, nil
}

func (b *Bridge) Config() Config {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.cfg
}

// IsActive reports whether the bridge has not been closed and currently owns a
// live running sidecar child stdin pipe.
func (b *Bridge) IsActive() bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return !b.closed && b.stdin != nil
}

// DesiredConfig returns the latest queued configuration if an update is awaiting
// sidecar restart recovery, or the active Config otherwise.
func (b *Bridge) DesiredConfig() Config {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.pendingCfg != nil {
		return *b.pendingCfg
	}
	return b.cfg
}

func (b *Bridge) queuePendingLocked(cfg Config) {
	cp := cfg
	b.pendingCfg = &cp
	b.pendingSeq++
}

func (b *Bridge) SocketPath() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.cfg.SocketPath
}

// WaitConnected verifies the proxy bridge process is still active and listening.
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

// EnsureProxy verifies that the running bridge matches next, skipping any
// control-line write when a healthy live sidecar already applies the exact same
// runtime settings so connections are not reset unnecessarily.
func (b *Bridge) EnsureProxy(next Config) error {
	b.updateMu.Lock()
	defer b.updateMu.Unlock()

	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return net.ErrClosed
	}
	next = inheritLaunchFields(b.cfg, next)
	validated, err := Validate(next)
	if err != nil {
		b.mu.Unlock()
		return err
	}
	if b.stdin != nil && b.pendingCfg == nil && SameRuntimeConfig(b.cfg, validated) {
		b.mu.Unlock()
		return nil
	}
	b.mu.Unlock()
	return b.updateProxyLocked(validated)
}

func inheritLaunchFields(base, next Config) Config {
	next.SocketPath = base.SocketPath
	next.VMDir = base.VMDir
	next.QEMUPath = base.QEMUPath
	next.AllowUnauthenticated = base.AllowUnauthenticated
	next.DataRoot = base.DataRoot
	next.Executable = base.Executable
	if next.GuestMAC == "" {
		next.GuestMAC = base.GuestMAC
	}
	return next
}

// UpdateProxy hot-switches upstream proxy/DNS settings over stdin without
// restarting the sidecar or holding b.mu across pipe writes.
func (b *Bridge) UpdateProxy(next Config) error {
	b.updateMu.Lock()
	defer b.updateMu.Unlock()

	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return net.ErrClosed
	}
	next = inheritLaunchFields(b.cfg, next)
	validated, err := Validate(next)
	if err != nil {
		b.mu.Unlock()
		return err
	}
	b.mu.Unlock()
	return b.updateProxyLocked(validated)
}

func (b *Bridge) updateProxyLocked(validated Config) error {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return net.ErrClosed
	}
	line, err := marshalControlLine(validated)
	if err != nil {
		b.mu.Unlock()
		return err
	}
	stdin := b.stdin
	if stdin == nil {
		b.queuePendingLocked(validated)
		b.mu.Unlock()
		return networkmsg.Error("proxy_hotswitch", ErrUpdateQueued)
	}
	gen := b.childGen
	b.mu.Unlock()

	if err := writeLineWithTimeout(b.ctx, stdin, line, hotSwitchTimeout); err != nil {
		b.mu.Lock()
		queued := !b.closed && !errors.Is(err, net.ErrClosed)
		if queued {
			b.queuePendingLocked(validated)
		}
		b.mu.Unlock()
		if queued {
			return networkmsg.Error("proxy_hotswitch", errors.Join(ErrUpdateQueued, err))
		}
		return err
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return net.ErrClosed
	}
	if b.childGen != gen || b.stdin == nil {
		b.queuePendingLocked(validated)
		return networkmsg.Error("proxy_hotswitch", ErrUpdateQueued)
	}
	b.cfg = validated
	b.pendingCfg = nil
	b.pendingSeq++
	return nil
}

func (b *Bridge) applyReconcileConfig(stdin io.WriteCloser, expectedGen uint64, cfg Config, expectedSeq uint64) bool {
	line, err := marshalControlLine(cfg)
	if err != nil {
		return false
	}
	if err := writeLineWithTimeout(b.ctx, stdin, line, hotSwitchTimeout); err != nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed || b.childGen != expectedGen || b.stdin == nil || b.pendingSeq != expectedSeq {
		return false
	}
	b.cfg = cfg
	b.pendingCfg = nil
	b.pendingSeq++
	return true
}

func writeLineWithTimeout(ctx context.Context, stdin io.WriteCloser, line []byte, timeout time.Duration) error {
	errCh := make(chan error, 1)
	go func() {
		_, err := stdin.Write(line)
		errCh <- err
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-errCh:
		if err != nil {
			return networkmsg.Error("proxy_hotswitch", err)
		}
		return nil
	case <-ctx.Done():
		_ = stdin.Close()
		return net.ErrClosed
	case <-timer.C:
		// Close wedged pipe so wait/supervise can recover without blocking callers.
		_ = stdin.Close()
		return networkmsg.Error("proxy_hotswitch", context.DeadlineExceeded)
	}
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

// Close asks reims-proxy-bridge to exit cleanly via stdin EOF, then enforces
// termination via its Windows Job Object and removes the socket file only if
// no newer Bridge instance has claimed the same path.
func (b *Bridge) Close() {
	b.closeOnce.Do(func() {
		b.mu.Lock()
		b.closed = true
		sock := b.cfg.SocketPath
		stdin := b.stdin
		b.mu.Unlock()

		if stdin != nil {
			_ = stdin.Close()
		}
		b.cancel()
		<-b.doneCh
		b.removeOwnedSocket(sock)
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

func (b *Bridge) startChildAndWaitReady(cfg Config) (*childHandle, error) {
	if err := os.MkdirAll(filepath.Dir(cfg.SocketPath), 0o755); err != nil {
		return nil, networkmsg.Error("proxy_bridge_start", err)
	}
	if err := os.Remove(cfg.SocketPath); err != nil && !os.IsNotExist(err) {
		return nil, networkmsg.Error("proxy_bridge_start", err)
	}

	args := []string{
		"--listen", cfg.SocketPath,
		"--wait-initial-control",
		"--control-stdin",
		"--exit-on-stdin-eof",
		"--keep-socket-on-exit",
	}
	if cfg.VMDir != "" {
		args = append(args, "--vm-dir", cfg.VMDir)
	}
	if cfg.QEMUPath != "" {
		args = append(args, "--qemu-exe", cfg.QEMUPath)
	}
	if cfg.AllowUnauthenticated {
		args = append(args, "--allow-unauthenticated")
	}
	line, err := marshalControlLine(cfg)
	if err != nil {
		return nil, err
	}

	cmd := exec.Command(b.exe, args...)
	sidecarproc.ConfigureSidecarCmd(cmd)
	cmd.Stdout = io.Discard
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, networkmsg.Error("proxy_bridge_start", err)
	}
	// Use a bounded in-memory io.Writer for cmd.Stderr so os/exec guarantees all
	// stderr writes finish before cmd.Wait returns without io.Pipe backpressure.
	readyCh := make(chan struct{})
	stderrMon := &stderrLineMonitor{readyCh: readyCh, logFn: b.logFn}
	cmd.Stderr = stderrMon
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		return nil, networkmsg.Error("proxy_bridge_start", err)
	}

	job, err := assignProcessToJob(cmd)
	if err != nil {
		_ = stdin.Close()
		return nil, networkmsg.Error("proxy_bridge_start", err)
	}

	exitCh := make(chan error, 1)
	go func() {
		exitCh <- cmd.Wait()
	}()

	if _, err := stdin.Write(line); err != nil {
		gracefulShutdownChild(stdin, job, exitCh)
		return nil, networkmsg.Error("proxy_bridge_start", err)
	}
	if err := b.waitUntilReady(cfg.SocketPath, readyCh, exitCh, stderrMon); err != nil {
		gracefulShutdownChild(stdin, job, exitCh)
		return nil, err
	}
	return &childHandle{stdin: stdin, job: job, exitCh: exitCh}, nil
}

func assignProcessToJob(cmd *exec.Cmd) (*sidecarproc.SidecarJob, error) {
	job, err := sidecarproc.NewSidecarJob(DefaultMemLimit)
	if err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, err
	}
	if err := job.Assign(cmd.Process.Pid); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		job.Close()
		return nil, err
	}
	return job, nil
}

const maxStderrMonitorLineBytes = 16 << 10

type stderrLineMonitor struct {
	mu         sync.Mutex
	buf        []byte
	lastStderr string
	readyOnce  sync.Once
	readyCh    chan struct{}
	logFn      func(string)
}

func (m *stderrLineMonitor) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	var lines []string
	m.mu.Lock()
	for _, b := range p {
		if b == '\n' {
			line := strings.TrimSpace(string(m.buf))
			m.buf = m.buf[:0]
			if line != "" {
				m.lastStderr = line
				lines = append(lines, line)
			}
			continue
		}
		if len(m.buf) < maxStderrMonitorLineBytes {
			m.buf = append(m.buf, b)
		}
	}
	m.mu.Unlock()
	m.dispatchLines(lines)
	return len(p), nil
}

func (m *stderrLineMonitor) Flush() string {
	m.mu.Lock()
	var tail string
	if len(m.buf) > 0 {
		tail = strings.TrimSpace(string(m.buf))
		m.buf = m.buf[:0]
		if tail != "" {
			m.lastStderr = tail
		}
	}
	last := m.lastStderr
	m.mu.Unlock()
	if tail != "" {
		m.dispatchLines([]string{tail})
	}
	return last
}

func (m *stderrLineMonitor) dispatchLines(lines []string) {
	for _, line := range lines {
		if strings.Contains(line, "listening on AF_UNIX") {
			m.readyOnce.Do(func() { close(m.readyCh) })
		}
		if m.logFn != nil {
			m.logFn(line)
		}
	}
}

func (b *Bridge) waitUntilReady(socketPath string, readyCh <-chan struct{}, exitCh <-chan error, stderrMon *stderrLineMonitor) error {
	deadline := time.NewTimer(startupReadyTimeout)
	defer deadline.Stop()

	for {
		select {
		case <-b.ctx.Done():
			return net.ErrClosed
		case <-readyCh:
			if _, err := os.Stat(socketPath); err == nil {
				return nil
			}
			return networkmsg.Error("proxy_bridge_start", os.ErrNotExist)
		case exitErr := <-exitCh:
			msg := stderrMon.Flush()
			if msg != "" {
				return networkmsg.Error("proxy_bridge_start", fmt.Errorf("%w: %s", exitErr, msg))
			}
			return networkmsg.Error("proxy_bridge_start", exitErr)
		case <-deadline.C:
			return networkmsg.Error("proxy_bridge_start", context.DeadlineExceeded)
		}
	}
}

func (b *Bridge) supervise(child *childHandle) {
	defer close(b.doneCh)
	backoff := 200 * time.Millisecond

	for {
		var exitErr error
		select {
		case <-b.ctx.Done():
			gracefulShutdownChild(child.stdin, child.job, child.exitCh)
			return
		case exitErr = <-child.exitCh:
		}
		_ = child.stdin.Close()
		child.job.Close()

		b.mu.Lock()
		closed := b.closed
		b.stdin = nil
		b.job = nil
		b.exitCh = nil
		b.childGen++
		b.mu.Unlock()
		if closed {
			return
		}
		if b.logFn != nil {
			b.logFn(fmt.Sprintf("[reims-proxy-bridge] exited unexpectedly (%v), restarting in %s", exitErr, backoff))
		}

		for {
			timer := time.NewTimer(backoff)
			select {
			case <-b.ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			b.mu.Lock()
			closed = b.closed
			startCfg := b.cfg
			usingPending := false
			if b.pendingCfg != nil {
				startCfg = *b.pendingCfg
				usingPending = true
			}
			seqBeforeStart := b.pendingSeq
			b.mu.Unlock()
			if closed {
				return
			}
			next, err := b.startChildAndWaitReady(startCfg)
			if err == nil {
				b.updateMu.Lock()
				b.mu.Lock()
				stillClosed := b.closed
				var reconcileCfg *Config
				var reconcileSeq uint64
				var newGen uint64
				if !stillClosed {
					b.stdin = next.stdin
					b.job = next.job
					b.exitCh = next.exitCh
					b.childGen++
					newGen = b.childGen
					b.cfg = startCfg
					if b.pendingCfg != nil {
						if usingPending && b.pendingSeq == seqBeforeStart {
							b.pendingCfg = nil
							b.pendingSeq++
						} else {
							cp := *b.pendingCfg
							reconcileCfg = &cp
							reconcileSeq = b.pendingSeq
						}
					}
				}
				b.mu.Unlock()
				if stillClosed {
					b.updateMu.Unlock()
					gracefulShutdownChild(next.stdin, next.job, next.exitCh)
					return
				}
				if usingPending && b.logFn != nil && reconcileCfg == nil {
					b.logFn(fmt.Sprintf("[reims-proxy-bridge] applied queued proxy config (%s %s:%d) after restart", strings.ToUpper(startCfg.Protocol), startCfg.Host, startCfg.Port))
				}
				if reconcileCfg != nil {
					if b.applyReconcileConfig(next.stdin, newGen, *reconcileCfg, reconcileSeq) && b.logFn != nil {
						b.logFn(fmt.Sprintf("[reims-proxy-bridge] applied queued proxy config (%s %s:%d) after restart", strings.ToUpper(reconcileCfg.Protocol), reconcileCfg.Host, reconcileCfg.Port))
					}
				}
				b.updateMu.Unlock()
				child = next
				backoff = 200 * time.Millisecond
				break
			}
			if backoff < maxRestartBackoff {
				backoff = min(backoff*2, maxRestartBackoff)
			}
		}
	}
}

func gracefulShutdownChild(stdin io.WriteCloser, job *sidecarproc.SidecarJob, exitCh <-chan error) {
	if stdin != nil {
		_ = stdin.Close()
	}
	if exitCh != nil {
		timer := time.NewTimer(gracefulExitTimeout)
		select {
		case <-exitCh:
			timer.Stop()
		case <-timer.C:
		}
	}
	if job != nil {
		job.Close()
	}
}
