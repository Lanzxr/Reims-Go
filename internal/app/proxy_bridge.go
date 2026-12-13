package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Nwflower/reims-go/internal/driver"
	"github.com/Nwflower/reims-go/internal/guesttools"
	"github.com/Nwflower/reims-go/internal/networkmsg"
	"github.com/Nwflower/reims-go/internal/packetbridge"
	"github.com/Nwflower/reims-go/internal/plugin"
	"github.com/Nwflower/reims-go/internal/plugin/builtin"
	"github.com/Nwflower/reims-go/internal/proxybridge"
)

type VMNetworkSettings struct {
	Adapters        []NetworkAdapter `json:"adapters"`
	UplinkGUID      string           `json:"uplink_guid"`
	UplinkName      string           `json:"uplink_name"`
	Ready           bool             `json:"ready"`
	RecoveryPending bool             `json:"recovery_pending"`
	Notes           []string         `json:"notes"`
	Mode            string           `json:"mode"`
	Running         bool             `json:"running"`
}

type NetworkAdapter packetbridge.Adapter

func (a *App) ListNetworkAdapters() (result []NetworkAdapter, err error) {
	defer a.localizeNetworkError(&err)
	ctx, cancel := context.WithTimeout(a.baseCtx(), 20*time.Second)
	defer cancel()
	adapters, err := packetbridge.ListAdapters(ctx)
	if err != nil {
		return nil, err
	}
	result = make([]NetworkAdapter, 0, len(adapters))
	for _, adapter := range adapters {
		result = append(result, NetworkAdapter(adapter))
	}
	return result, nil
}

func (a *App) lockKeyedVM(locks *sync.Map, mu *sync.Mutex, name string) func() {
	key := strings.ToLower(strings.TrimSpace(name))
	mu.Lock()
	entry, _ := locks.LoadOrStore(key, &vmNetworkLock{})
	lock := entry.(*vmNetworkLock)
	// 等待者先取得引用，避免当前持有者退出时把同一 VM 拆成两把锁。
	lock.refs++
	mu.Unlock()
	lock.mu.Lock()
	return func() {
		lock.mu.Unlock()
		mu.Lock()
		lock.refs--
		if lock.refs == 0 {
			locks.Delete(key)
		}
		mu.Unlock()
	}
}

func (a *App) isBuiltinPluginEnabled(pluginID string) bool {
	a.mu.Lock()
	mgr := a.pluginMgr
	a.mu.Unlock()
	if mgr == nil {
		return true
	}
	if mgr.Registry().IsActive(pluginID) {
		return true
	}
	return mgr.DesiredFor(pluginID, true) && mgr.Registry().StateOf(pluginID) != plugin.StateFailed
}

func (a *App) npcapPluginEnabled() bool {
	return a.isBuiltinPluginEnabled(builtin.IDNpcapBridge)
}

func (a *App) proxyPluginEnabled() bool {
	return a.isBuiltinPluginEnabled(builtin.IDProxyBridge)
}

func adapterGUIDKey(guid string) string {
	return strings.ToLower(strings.Trim(strings.TrimSpace(guid), "{}"))
}

func selectPacketUplink(adapters []packetbridge.Adapter, guid string) (packetbridge.Adapter, error) {
	for _, adapter := range adapters {
		if guid != "" && adapterGUIDKey(adapter.GUID) == adapterGUIDKey(guid) && adapter.Status == "Up" {
			return adapter, nil
		}
	}
	return packetbridge.Adapter{}, networkmsg.Error("physical_uplink_select", nil)
}

func sameSocketPath(a, b string) bool {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	if a == "" || b == "" {
		return a == b
	}
	if filepath.Separator == '\\' {
		return strings.EqualFold(normalizeSocketPath(a), normalizeSocketPath(b))
	}
	return normalizeSocketPath(a) == normalizeSocketPath(b)
}

func normalizeSocketPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	return filepath.Clean(filepath.FromSlash(p))
}

func clearManagedNetworkLedger(vmDir string) {
	if strings.TrimSpace(vmDir) == "" {
		return
	}
	ledger, err := plugin.LoadArgLedger(vmDir)
	if err != nil || ledger == nil || len(ledger.Owners) == 0 {
		return
	}
	changed := false
	for _, ownerID := range []string{builtin.IDNpcapBridge, builtin.IDProxyBridge} {
		if _, ok := ledger.Owners[ownerID]; ok {
			delete(ledger.Owners, ownerID)
			changed = true
		}
	}
	if frags, ok := ledger.Owners[builtin.IDGuestTools]; ok {
		kept := frags[:0]
		for _, f := range frags {
			if f.Key == "guest-tools-network" {
				changed = true
				continue
			}
			kept = append(kept, f)
		}
		if len(kept) == 0 {
			delete(ledger.Owners, builtin.IDGuestTools)
		} else {
			ledger.Owners[builtin.IDGuestTools] = kept
		}
	}
	if changed {
		if err := plugin.SaveArgLedger(vmDir, ledger); err != nil {
			log.Printf("[app] save plugin arg ledger failed (%s): %v", vmDir, err)
		}
	}
}

func (a *App) validateProxyModeSwitch(name string) error {
	if !a.proxyPluginEnabled() {
		return networkmsg.Error("proxy_plugin_disabled", nil)
	}
	_, err := a.proxyBridgeConfigForVM(name, "", "", "")
	return err
}

func (a *App) evaluateProxyNetworkStatus(name, vmDir string, liveRunning, stableLive, transportOK, ready bool, notes []string) (bool, []string) {
	if liveRunning && stableLive && !a.hasActiveProxyBridge(name) {
		transportOK = false
		notes = append(notes, networkmsg.Text(a.locale(), "err.proxy_bridge_start"))
	}
	ready = ready && transportOK
	if !a.proxyPluginEnabled() {
		ready = false
		notes = append(notes, networkmsg.Text(a.locale(), "err.proxy_plugin_disabled"))
	}
	if err := a.checkProxyHostDNSConflict(vmDir); err != nil {
		ready = false
		notes = append(notes, networkmsg.Summary(err, a.locale()))
	}
	if _, err := a.proxyBridgeConfigForVM(name, vmDir, "", ""); err != nil {
		ready = false
		notes = append(notes, networkmsg.Summary(err, a.locale()))
	}
	return ready, notes
}

func (a *App) lockProxyVMBridge(name string) func() {
	return a.lockKeyedVM(&a.net.proxyVMLocks, &a.net.proxyVMLocksMu, name)
}

func (a *App) checkProxyHostDNSConflict(vmDir string) error {
	if strings.TrimSpace(vmDir) == "" {
		return nil
	}
	gtCfg, ok, err := guesttools.ReadVMConfigStrict(vmDir)
	if err != nil {
		return networkmsg.Error("management_channel", err)
	}
	if ok && gtCfg.HostDNSEnabled {
		return networkmsg.Error("proxy_host_dns_conflict", nil)
	}
	return nil
}

func settingInt(raw any) (int, bool) {
	switch v := raw.(type) {
	case int:
		return v, true
	case int64:
		return int(v), true
	case float64:
		return int(v), true
	case json.Number:
		n, err := v.Int64()
		return int(n), err == nil
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(v))
		return n, err == nil
	default:
		return 0, false
	}
}

func sameProxyRuntimeConfig(a, b proxybridge.Config) bool {
	return proxybridge.SameRuntimeConfig(a, b)
}

func (a *App) proxyBridgeConfigForVM(name, vmDir, mac, sockPath string) (proxybridge.Config, error) {
	a.mu.Lock()
	mgr := a.pluginMgr
	root := a.cfg.DataRoot
	a.mu.Unlock()

	cfg := proxybridge.Config{
		Protocol:      proxybridge.DefaultProtocol,
		Host:          proxybridge.DefaultHost,
		Port:          proxybridge.DefaultPort,
		EnableUDP:     true,
		DNSMode:       proxybridge.DefaultDNSMode,
		DNSUpstream:   proxybridge.DefaultDNSUpstream,
		BlockLAN:      true,
		ResetOnSwitch: true,
		GuestMAC:      mac,
		SocketPath:    sockPath,
		VMDir:         vmDir,
		QEMUPath:      a.activeQemuPath(),
		DataRoot:      root,
	}
	if mgr != nil {
		vmKey := vmKeyForDriver(driver.BuiltinReimsMacOSDriverID, name)
		vals := mgr.GetSettings(builtin.IDProxyBridge, vmKey, false)
		if s, ok := vals["protocol"].(string); ok {
			cfg.Protocol = s
		}
		if s, ok := vals["proxy_host"].(string); ok {
			cfg.Host = s
		}
		if p, ok := settingInt(vals["proxy_port"]); ok {
			cfg.Port = p
		}
		if s, ok := vals["username"].(string); ok {
			cfg.Username = s
		}
		if s, ok := vals["dns_mode"].(string); ok {
			cfg.DNSMode = s
		}
		if s, ok := vals["dns_upstream"].(string); ok {
			cfg.DNSUpstream = s
		}
		if b, ok := vals["enable_udp"].(bool); ok {
			cfg.EnableUDP = b
		}
		if b, ok := vals["block_lan"].(bool); ok {
			cfg.BlockLAN = b
		}
		if b, ok := vals["reset_on_switch"].(bool); ok {
			cfg.ResetOnSwitch = b
		}
		pw, pwErr := mgr.SecretSetting(builtin.IDProxyBridge, vmKey, "password")
		if errors.Is(pwErr, plugin.ErrSecretEmpty) && vmKey != "" && !mgr.HasSettingOverride(builtin.IDProxyBridge, vmKey, "password") {
			pw, pwErr = mgr.SecretSetting(builtin.IDProxyBridge, "", "password")
		}
		if errors.Is(pwErr, plugin.ErrSecretEmpty) {
			pw, pwErr = "", nil
		}
		if pwErr != nil {
			return cfg, networkmsg.Error("proxy_config", pwErr)
		}
		cfg.Password = pw
	}
	return proxybridge.Validate(cfg)
}

func (a *App) ensureProxyBridge(name, vmDir, mac, socketPath string) (*proxybridge.Bridge, error) {
	if !a.proxyPluginEnabled() {
		return nil, networkmsg.Error("proxy_plugin_disabled", nil)
	}
	unlockBridge := a.lockProxyVMBridge(name)
	defer unlockBridge()

	socketPath = normalizeSocketPath(socketPath)
	cfg, err := a.proxyBridgeConfigForVM(name, vmDir, mac, socketPath)
	if err != nil {
		return nil, err
	}

	a.net.proxyMu.Lock()
	if a.net.proxyBridgesStopped {
		a.net.proxyMu.Unlock()
		return nil, networkmsg.Error("proxy_plugin_disabled", nil)
	}
	existing := a.net.proxyBridges[name]
	if existing != nil {
		exCfg := existing.Config()
		if sameSocketPath(exCfg.SocketPath, cfg.SocketPath) &&
			exCfg.VMDir == cfg.VMDir &&
			exCfg.QEMUPath == cfg.QEMUPath &&
			exCfg.GuestMAC == cfg.GuestMAC {
			a.net.proxyMu.Unlock()
			if err := existing.EnsureProxy(cfg); err != nil {
				return nil, err
			}
			return existing, nil
		}
		delete(a.net.proxyBridges, name)
		a.net.proxyMu.Unlock()
		existing.Close()
	} else {
		a.net.proxyMu.Unlock()
	}

	bridge, err := proxybridge.Open(cfg, func(line string) { a.emitVMLog(name, line) })
	if err != nil {
		return nil, err
	}
	a.net.proxyMu.Lock()
	if a.net.proxyBridgesStopped {
		a.net.proxyMu.Unlock()
		bridge.Close()
		return nil, networkmsg.Error("proxy_plugin_disabled", nil)
	}
	if a.net.proxyBridges == nil {
		a.net.proxyBridges = map[string]*proxybridge.Bridge{}
	}
	a.net.proxyBridges[name] = bridge
	a.net.proxyMu.Unlock()
	return bridge, nil
}

func (a *App) stopProxyBridge(name string) {
	unlockBridge := a.lockProxyVMBridge(name)
	defer unlockBridge()

	a.net.proxyMu.Lock()
	bridge := a.net.proxyBridges[name]
	delete(a.net.proxyBridges, name)
	a.net.proxyMu.Unlock()
	if bridge != nil {
		bridge.Close()
	}
}

func (a *App) hasActiveProxyBridge(name string) bool {
	a.net.proxyMu.Lock()
	if a.net.proxyBridgesStopped {
		a.net.proxyMu.Unlock()
		return false
	}
	bridge := a.net.proxyBridges[name]
	a.net.proxyMu.Unlock()
	return bridge != nil && bridge.IsActive()
}

func (a *App) closeProxyBridges() {
	a.net.proxyMu.Lock()
	a.net.proxyBridgesStopped = true
	bridges := a.net.proxyBridges
	a.net.proxyBridges = nil
	a.net.proxyMu.Unlock()
	for _, bridge := range bridges {
		bridge.Close()
	}
}

func (a *App) startProxyBridgeRestore(parent context.Context, restore func(context.Context)) func() {
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	a.net.proxyMu.Lock()
	a.net.proxyBridgesStopped = false
	a.net.proxyMu.Unlock()
	go func() {
		defer close(done)
		restore(ctx)
	}()
	return func() {
		cancel()
		<-done
	}
}

func (a *App) syncProxyBridges(changedVMKey string) {
	a.net.proxyMu.Lock()
	snapshot := make(map[string]*proxybridge.Bridge, len(a.net.proxyBridges))
	for name, b := range a.net.proxyBridges {
		snapshot[name] = b
	}
	a.net.proxyMu.Unlock()
	if len(snapshot) == 0 {
		return
	}
	normalizedTarget := ""
	if changedVMKey != "" {
		normalizedTarget = a.normalizeVMKey(changedVMKey)
	}
	for name, b := range snapshot {
		if normalizedTarget != "" && normalizedTarget != vmKeyForDriver(driver.BuiltinReimsMacOSDriverID, name) {
			continue
		}
		cur := b.Config()
		desired := b.DesiredConfig()
		next, err := a.proxyBridgeConfigForVM(name, cur.VMDir, cur.GuestMAC, cur.SocketPath)
		if err != nil {
			a.emitVMLog(name, networkmsg.Text(a.locale(), "log.proxy_config_invalid"))
			continue
		}
		if sameProxyRuntimeConfig(desired, next) {
			continue
		}
		if err := b.UpdateProxy(next); err != nil {
			if errors.Is(err, proxybridge.ErrUpdateQueued) {
				a.emitVMLog(name, networkmsg.Text(a.locale(), "log.proxy_hotswitch_queued", "protocol", strings.ToUpper(next.Protocol), "endpoint", fmt.Sprintf("%s:%d", next.Host, next.Port)))
				continue
			}
			a.emitVMLog(name, networkmsg.Text(a.locale(), "log.proxy_hotswitch_failed")+" "+networkmsg.Localize(err, a.locale()).Error())
			continue
		}
		a.emitVMLog(name, networkmsg.Text(a.locale(), "log.proxy_hotswitched", "protocol", strings.ToUpper(next.Protocol), "endpoint", fmt.Sprintf("%s:%d", next.Host, next.Port)))
	}
}
