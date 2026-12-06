package proxybridge

import (
	"bufio"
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
	gracefulExitTimeout = 600 * time.Millisecond
	maxRestartBackoff   = 5 * time.Second
)

// Bridge owns one running reims-proxy-bridge sidecar process for a single VM.
type Bridge struct {
	mu        sync.Mutex
	cfg       Config
	exe       string
	logFn     func(string)
	ctx       context.Context
	cancel    context.CancelFunc
	closed    bool
	stdin     io.WriteCloser
	job       *sidecarproc.SidecarJob
	exitCh    chan error
	doneCh    chan struct{}
	closeOnce sync.Once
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

	child, err := b.startChildAndWaitReady(validated)
	if err != nil {
		cancel()
		close(b.doneCh)
		return nil, err
	}
	b.mu.Lock()
	b.stdin = child.stdin
	b.job = child.job
	b.exitCh = child.exitCh
	b.mu.Unlock()

	go b.supervise(child)
	return b, nil
}

func (b *Bridge) Config() Config {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.cfg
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

// UpdateProxy hot-switches upstream proxy/DNS settings over stdin without
// restarting the sidecar or dropping the QEMU AF_UNIX stream.
func (b *Bridge) UpdateProxy(next Config) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return net.ErrClosed
	}
	// Preserve immutable runtime paths and guest MAC bound at launch.
	next.SocketPath = b.cfg.SocketPath
	next.VMDir = b.cfg.VMDir
	next.QEMUPath = b.cfg.QEMUPath
	next.DataRoot = b.cfg.DataRoot
	next.Executable = b.cfg.Executable
	if next.GuestMAC == "" {
		next.GuestMAC = b.cfg.GuestMAC
	}
	validated, err := Validate(next)
	if err != nil {
		return err
	}
	line, err := marshalControlLine(validated)
	if err != nil {
		return err
	}
	b.cfg = validated
	if b.stdin == nil {
		return nil
	}
	if _, err := b.stdin.Write(line); err != nil {
		return networkmsg.Error("proxy_hotswitch", err)
	}
	return nil
}

// Close asks reims-proxy-bridge to exit cleanly via stdin EOF, then enforces
// termination via its Windows Job Object and removes any leftover socket file.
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
		if sock != "" {
			_ = os.Remove(sock)
		}
	})
}

func (b *Bridge) startChildAndWaitReady(cfg Config) (*childHandle, error) {
	if err := os.MkdirAll(filepath.Dir(cfg.SocketPath), 0o755); err != nil {
		return nil, networkmsg.Error("proxy_bridge_start", err)
	}
	_ = os.Remove(cfg.SocketPath)

	args := []string{
		"--listen", cfg.SocketPath,
		"--wait-initial-control",
		"--control-stdin",
		"--exit-on-stdin-eof",
	}
	if cfg.VMDir != "" && cfg.QEMUPath != "" {
		args = append(args, "--vm-dir", cfg.VMDir, "--qemu-exe", cfg.QEMUPath)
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
	stderr, err := cmd.StderrPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, networkmsg.Error("proxy_bridge_start", err)
	}
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		return nil, networkmsg.Error("proxy_bridge_start", err)
	}

	job, err := assignProcessToJob(cmd)
	if err != nil {
		_ = stdin.Close()
		return nil, networkmsg.Error("proxy_bridge_start", err)
	}

	readyCh := make(chan struct{})
	exitCh := make(chan error, 1)
	var errMu sync.Mutex
	var lastStderr string
	go b.pumpStderr(stderr, readyCh, &errMu, &lastStderr)
	go func() {
		exitCh <- cmd.Wait()
	}()

	if _, err := stdin.Write(line); err != nil {
		gracefulShutdownChild(stdin, job, exitCh)
		return nil, networkmsg.Error("proxy_bridge_start", err)
	}
	if err := b.waitUntilReady(cfg.SocketPath, readyCh, exitCh, &errMu, &lastStderr); err != nil {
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

func (b *Bridge) pumpStderr(stderr io.ReadCloser, readyCh chan struct{}, errMu *sync.Mutex, lastStderr *string) {
	defer func() { _ = stderr.Close() }()
	var readyOnce sync.Once
	scanner := bufio.NewScanner(stderr)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		errMu.Lock()
		*lastStderr = line
		errMu.Unlock()
		if strings.Contains(line, "listening on AF_UNIX") {
			readyOnce.Do(func() { close(readyCh) })
		}
		if b.logFn != nil {
			b.logFn(line)
		}
	}
}

func (b *Bridge) waitUntilReady(socketPath string, readyCh <-chan struct{}, exitCh <-chan error, errMu *sync.Mutex, lastStderr *string) error {
	deadline := time.NewTimer(startupReadyTimeout)
	defer deadline.Stop()
	poll := time.NewTicker(20 * time.Millisecond)
	defer poll.Stop()

	for {
		if _, err := os.Stat(socketPath); err == nil {
			return nil
		}
		select {
		case <-b.ctx.Done():
			return net.ErrClosed
		case <-readyCh:
			return nil
		case exitErr := <-exitCh:
			// Allow a tiny moment for stderr scanner to drain the fatal line.
			time.Sleep(15 * time.Millisecond)
			errMu.Lock()
			msg := *lastStderr
			errMu.Unlock()
			if msg != "" {
				return networkmsg.Error("proxy_bridge_start", fmt.Errorf("%w: %s", exitErr, msg))
			}
			return networkmsg.Error("proxy_bridge_start", exitErr)
		case <-deadline.C:
			return networkmsg.Error("proxy_bridge_start", context.DeadlineExceeded)
		case <-poll.C:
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
		cfg := b.cfg
		b.stdin = nil
		b.job = nil
		b.exitCh = nil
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
			cfg = b.cfg
			b.mu.Unlock()
			if closed {
				return
			}
			next, err := b.startChildAndWaitReady(cfg)
			if err == nil {
				b.mu.Lock()
				stillClosed := b.closed
				if !stillClosed {
					b.stdin = next.stdin
					b.job = next.job
					b.exitCh = next.exitCh
				}
				b.mu.Unlock()
				if stillClosed {
					gracefulShutdownChild(next.stdin, next.job, next.exitCh)
					return
				}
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
