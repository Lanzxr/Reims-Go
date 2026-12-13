package app

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Nwflower/reims-go/internal/config"
	"github.com/Nwflower/reims-go/internal/driver"
	"github.com/Nwflower/reims-go/internal/guesttools"
	"github.com/Nwflower/reims-go/internal/i18n"
	"github.com/Nwflower/reims-go/internal/macos/reims"
	"github.com/Nwflower/reims-go/internal/plugin"
	"github.com/Nwflower/reims-go/internal/plugin/builtin"
	"github.com/Nwflower/reims-go/internal/proxybridge"
)

func TestRunNetworkTransactionBranches(t *testing.T) {
	errPrep := errors.New("prep failed")
	errCommit := errors.New("commit failed")
	errRbHost := errors.New("rollback host failed")
	errRbCfg := errors.New("rollback config failed")

	tests := []struct {
		name         string
		tx           networkTransaction
		wantRestored bool
		wantErrCode  string
		wantErrSub   string
	}{
		{
			name: "happy path",
			tx: networkTransaction{
				prepareHost:    func() error { return nil },
				commitConfig:   func() error { return nil },
				rollbackConfig: func() error { t.Fatal("unexpected rollbackConfig"); return nil },
				rollbackHost:   func() error { t.Fatal("unexpected rollbackHost"); return nil },
			},
		},
		{
			name: "prepare fails rollback host succeeds",
			tx: networkTransaction{
				prepareHost:    func() error { return errPrep },
				commitConfig:   func() error { t.Fatal("unexpected commitConfig"); return nil },
				rollbackConfig: func() error { t.Fatal("unexpected rollbackConfig"); return nil },
				rollbackHost:   func() error { return nil },
			},
			wantRestored: true,
			wantErrCode:  "E_NETWORK_SWITCH_UNCHANGED",
		},
		{
			name: "prepare fails rollback host fails",
			tx: networkTransaction{
				prepareHost:    func() error { return errPrep },
				commitConfig:   func() error { return nil },
				rollbackConfig: func() error { return nil },
				rollbackHost:   func() error { return errRbHost },
			},
			wantRestored: false,
			wantErrCode:  "E_NETWORK_HOST_ROLLBACK",
		},
		{
			name: "commit fails both rollbacks succeed",
			tx: networkTransaction{
				prepareHost:    func() error { return nil },
				commitConfig:   func() error { return errCommit },
				rollbackConfig: func() error { return nil },
				rollbackHost:   func() error { return nil },
			},
			wantRestored: true,
			wantErrCode:  "E_NETWORK_SWITCH_ROLLED_BACK",
		},
		{
			name: "commit fails rollback fails",
			tx: networkTransaction{
				prepareHost:    func() error { return nil },
				commitConfig:   func() error { return errCommit },
				rollbackConfig: func() error { return errRbCfg },
				rollbackHost:   func() error { return errRbHost },
			},
			wantRestored: false,
			wantErrSub:   "rollback config failed",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			restored, err := runNetworkTransaction(tc.tx)
			if restored != tc.wantRestored {
				t.Fatalf("restored = %v, want %v (err=%v)", restored, tc.wantRestored, err)
			}
			if tc.wantErrCode == "" && tc.wantErrSub == "" {
				if err != nil {
					t.Fatalf("unexpected err: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			if tc.wantErrCode != "" {
				var coded *i18n.CodedError
				if !errors.As(err, &coded) || coded.Code != tc.wantErrCode {
					t.Fatalf("err = %v, want code %s", err, tc.wantErrCode)
				}
			}
			if tc.wantErrSub != "" && !strings.Contains(err.Error(), tc.wantErrSub) {
				t.Fatalf("err = %q, want substring %q", err.Error(), tc.wantErrSub)
			}
		})
	}
}

func TestClearManagedNetworkLedgerPreservesOtherFragments(t *testing.T) {
	vmDir := t.TempDir()
	ledger := &plugin.ArgLedger{
		Version: 1,
		Owners: map[string][]plugin.ArgFragment{
			builtin.IDNpcapBridge: {
				{PluginID: builtin.IDNpcapBridge, Key: "npcap-bridge", Tokens: []string{"-netdev", "stream,id=reimsbridge0"}},
			},
			builtin.IDProxyBridge: {
				{PluginID: builtin.IDProxyBridge, Key: "bridge-proxy-network", Tokens: []string{"-netdev", "stream,id=reimsproxy0"}},
			},
			builtin.IDGuestTools: {
				{PluginID: builtin.IDGuestTools, Key: "guest-tools-network", Tokens: []string{"-netdev", "user,id=reimstools-net"}},
				{PluginID: builtin.IDGuestTools, Key: "reimstools", Tokens: []string{"-drive", "id=reimstools"}},
			},
			"builtin.guest.macos": {
				{PluginID: "builtin.guest.macos", Key: "host-memory-smbios", Tokens: []string{"-smbios", "type=17,speed=4800"}},
			},
		},
	}
	if err := plugin.SaveArgLedger(vmDir, ledger); err != nil {
		t.Fatalf("SaveArgLedger: %v", err)
	}
	clearManagedNetworkLedger(vmDir)

	after, err := plugin.LoadArgLedger(vmDir)
	if err != nil {
		t.Fatalf("LoadArgLedger: %v", err)
	}
	if _, ok := after.Owners[builtin.IDNpcapBridge]; ok {
		t.Fatal("expected npcap-bridge owner removed from ledger")
	}
	if _, ok := after.Owners[builtin.IDProxyBridge]; ok {
		t.Fatal("expected proxy-bridge owner removed from ledger")
	}
	gt := after.Owners[builtin.IDGuestTools]
	if len(gt) != 1 || gt[0].Key != "reimstools" {
		t.Fatalf("guest-tools fragments = %+v, want only reimstools", gt)
	}
	if len(after.Owners["builtin.guest.macos"]) != 1 {
		t.Fatalf("unrelated macOS fragments disturbed: %+v", after.Owners["builtin.guest.macos"])
	}
}

func TestSameSocketPathNormalizesSlashesAndCase(t *testing.T) {
	if filepath.Separator == '/' {
		if sameSocketPath("/Dir/a.sock", "/dir/a.sock") || sameSocketPath("/Dir/a.sock", `/Dir\a.sock`) || !sameSocketPath("/dir/./a.sock", "/dir/a.sock") {
			t.Fatal("Unix socket identity must preserve case and backslashes")
		}
	} else if !sameSocketPath(`E:/Data/vms/mac/bridge.sock`, `e:\Data\vms\mac\bridge.sock`) {
		t.Fatal("expected forward-slash QEMU path and Windows path to match")
	}
	if sameSocketPath(`E:/Data/vms/a/bridge.sock`, `E:/Data/vms/b/bridge.sock`) {
		t.Fatal("distinct socket paths must not match")
	}
	if !sameSocketPath("", "") || sameSocketPath("", `E:\a.sock`) {
		t.Fatal("empty socket path comparison mismatch")
	}
}

func TestProxyConfigInheritanceAndHostDNSConflict(t *testing.T) {
	root := t.TempDir()
	mgr, _, err := builtin.BootstrapKernel(builtin.KernelBootstrapOptions{
		DataRoot:   root,
		DataRootFn: func() string { return root },
	})
	if err != nil {
		t.Fatalf("BootstrapKernel: %v", err)
	}
	defer mgr.Close()

	// Global defaults + encrypted password.
	if err := mgr.SetSettings(builtin.IDProxyBridge, "", map[string]any{
		"protocol":    "http",
		"proxy_host":  "127.0.0.1",
		"proxy_port":  7890,
		"username":    "global-user",
		"password":    "global-secret",
		"dns_mode":    "fake_ip",
		"block_lan":   false,
		"enable_udp":  false,
	}); err != nil {
		t.Fatalf("SetSettings global: %v", err)
	}

	// Per-VM override of port while inheriting global password & protocol.
	vmKey := vmKeyForDriver(driver.BuiltinReimsMacOSDriverID, "vm1")
	if err := mgr.SetSettings(builtin.IDProxyBridge, vmKey, map[string]any{
		"proxy_port": 10808,
	}); err != nil {
		t.Fatalf("SetSettings vm1: %v", err)
	}

	a := &App{
		cfg:       &config.Config{DataRoot: root},
		pluginMgr: mgr,
	}
	cfg, err := a.proxyBridgeConfigForVM("vm1", "", "", "proxy.sock")
	if err != nil {
		t.Fatalf("proxyBridgeConfigForVM: %v", err)
	}
	if cfg.Protocol != "http" || cfg.Host != "127.0.0.1" || cfg.Port != 10808 ||
		cfg.Username != "global-user" || cfg.Password != "global-secret" ||
		cfg.DNSMode != "fake_ip" || cfg.BlockLAN {
		t.Fatalf("unexpected merged proxy config: %+v", cfg)
	}

	// Explicit empty per-VM password override must NOT fall back to global DPAPI secret.
	if err := mgr.SetSettings(builtin.IDProxyBridge, vmKey, map[string]any{
		"password": "",
	}); err != nil {
		t.Fatalf("SetSettings empty vm1 password: %v", err)
	}
	clearedCfg, err := a.proxyBridgeConfigForVM("vm1", "", "", "proxy.sock")
	if err != nil {
		t.Fatalf("proxyBridgeConfigForVM after password clear: %v", err)
	}
	if clearedCfg.Password != "" {
		t.Fatalf("explicitly cleared per-VM password leaked global secret: %q", clearedCfg.Password)
	}

	// HostDNS conflict detection blocks proxy mode until disabled.
	vmDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(vmDir, "vm.toml"), []byte("[network]\nenabled = false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.checkProxyHostDNSConflict(vmDir); err != nil {
		t.Fatalf("expected no HostDNS conflict initially, got %v", err)
	}
	if err := guesttools.SaveVMConfig(vmDir, guesttools.VMConfig{VMName: "vm1", Token: strings.Repeat("a", 32), HostDNSEnabled: true}); err != nil {
		t.Fatal(err)
	}
	err = a.checkProxyHostDNSConflict(vmDir)
	var coded *i18n.CodedError
	if !errors.As(err, &coded) || coded.Code != "E_NETWORK_PROXY_HOST_DNS_CONFLICT" {
		t.Fatalf("expected E_NETWORK_PROXY_HOST_DNS_CONFLICT, got %v", err)
	}
}

func TestLockProxyVMBridgeSerializesCaseInsensitiveVMAndFreesEntry(t *testing.T) {
	a := &App{}
	entered := make(chan struct{})
	releaseFirst := make(chan struct{})
	secondEntered := make(chan struct{})

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		unlock := a.lockProxyVMBridge("MacOS-VM")
		close(entered)
		<-releaseFirst
		unlock()
	}()
	<-entered
	go func() {
		defer wg.Done()
		unlock := a.lockProxyVMBridge("  macos-vm ")
		close(secondEntered)
		unlock()
	}()

	select {
	case <-secondEntered:
		t.Fatal("expected lockProxyVMBridge to serialize concurrent operations on same VM")
	default:
	}

	close(releaseFirst)
	wg.Wait()

	remaining := 0
	a.net.proxyVMLocks.Range(func(_, _ any) bool { remaining++; return true })
	if remaining != 0 {
		t.Fatalf("expected proxyVMLocks refcounted cleanup, got %d remaining entries", remaining)
	}
}

func TestNormalizeCreateNetworkOpts(t *testing.T) {
	proxyOpts := normalizeCreateNetworkOpts(reims.CreateOpts{NetworkMode: "proxy", SSHPort: 2222})
	if proxyOpts.Network == nil || *proxyOpts.Network || proxyOpts.SSHPort != 0 {
		t.Fatalf("proxy create opts leaked NAT/SSHPort: network=%v ssh=%d", proxyOpts.Network, proxyOpts.SSHPort)
	}
	bridgeOpts := normalizeCreateNetworkOpts(reims.CreateOpts{NetworkMode: "bridge", SSHPort: 2222})
	if bridgeOpts.Network == nil || *bridgeOpts.Network || bridgeOpts.SSHPort != 0 {
		t.Fatalf("bridge create opts leaked NAT/SSHPort: network=%v ssh=%d", bridgeOpts.Network, bridgeOpts.SSHPort)
	}
	natOpts := normalizeCreateNetworkOpts(reims.CreateOpts{NetworkMode: "nat", SSHPort: 2222})
	if natOpts.Network == nil || !*natOpts.Network || natOpts.SSHPort != 2222 {
		t.Fatalf("nat create opts should stay enabled with SSHPort=2222: network=%v ssh=%d", natOpts.Network, natOpts.SSHPort)
	}
}

func TestHasActiveProxyBridgeChecksLiveState(t *testing.T) {
	a := &App{}
	if a.hasActiveProxyBridge("missing-vm") {
		t.Fatal("missing bridge must not be reported active")
	}
	a.net.proxyBridges = map[string]*proxybridge.Bridge{
		"stopped-vm": &proxybridge.Bridge{},
	}
	if a.hasActiveProxyBridge("stopped-vm") {
		t.Fatal("inactive bridge must not be reported active")
	}
	a.net.proxyBridgesStopped = true
	if a.hasActiveProxyBridge("stopped-vm") {
		t.Fatal("bridges must report inactive when proxyBridgesStopped is true")
	}
}

func TestValidateManagedNetworkExtraArgsRejectsCrossMode(t *testing.T) {
	proxyTokens, err := reims.ProxyBridgeUnixTokens("52:54:00:aa:bb:cc", "/tmp/reims-proxy.sock")
	if err != nil {
		t.Fatalf("ProxyBridgeUnixTokens: %v", err)
	}
	bridgeTokens, err := reims.PacketBridgeUnixTokens("52:54:00:aa:bb:cc", "/tmp/reims-bridge.sock")
	if err != nil {
		t.Fatalf("PacketBridgeUnixTokens: %v", err)
	}
	proxyExtra := strings.Join(proxyTokens, " ")
	bridgeExtra := strings.Join(bridgeTokens, " ")

	if err := validateManagedNetworkExtraArgs("proxy", proxyExtra, proxyExtra); err != nil {
		t.Fatalf("matching proxy extra args rejected: %v", err)
	}
	if err := validateManagedNetworkExtraArgs("bridge", bridgeExtra, bridgeExtra); err != nil {
		t.Fatalf("matching bridge extra args rejected: %v", err)
	}
	if err := validateManagedNetworkExtraArgs("proxy", proxyExtra, bridgeExtra); err == nil {
		t.Fatal("expected error when injecting bridge args while proxy mode is managed")
	}
	if err := validateManagedNetworkExtraArgs("bridge", bridgeExtra, proxyExtra); err == nil {
		t.Fatal("expected error when injecting proxy args while bridge mode is managed")
	}
}
