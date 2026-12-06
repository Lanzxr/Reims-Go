package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Nwflower/reims-go/internal/driver"
	"github.com/Nwflower/reims-go/internal/guesttools"
	"github.com/Nwflower/reims-go/internal/i18n"
	"github.com/Nwflower/reims-go/internal/macos/guest"
	"github.com/Nwflower/reims-go/internal/macos/reims"
	"github.com/Nwflower/reims-go/internal/networkmsg"
	"github.com/Nwflower/reims-go/internal/packetbridge"
	"github.com/Nwflower/reims-go/internal/plugin"
	"github.com/Nwflower/reims-go/internal/plugin/builtin"
	"github.com/Nwflower/reims-go/internal/proxybridge"
	rt "github.com/Nwflower/reims-go/internal/runtime"
)

// requireMacOSEnabled refuses native macOS flows while the user has disabled
// macOS VM Support: its VMs then show as driver_unavailable, and the native
// pages must not act on them behind the plugin's back. It reads the persisted
// choice rather than the live driver so startup work racing plugin activation
// is not refused.
func (a *App) requireMacOSEnabled() error {
	a.mu.Lock()
	mgr, loc := a.pluginMgr, a.cfg.Locale
	a.mu.Unlock()
	if mgr == nil || mgr.DesiredFor(guest.ID, true) {
		return nil
	}
	return errors.New(i18n.T(i18n.EffectiveLocale(loc), "err.macos.disabled"))
}

func (a *App) client() (*reims.Client, error) {
	if err := a.requireMacOSEnabled(); err != nil {
		return nil, err
	}
	cfg := a.runtimeConfig()
	active, err := rt.ResolveActive(&cfg)
	if err != nil {
		return nil, fmt.Errorf("%s", i18n.T(cfg.Locale, "err.runtime_not_installed"))
	}
	return reims.NewClient(&cfg, *active), nil
}

func (a *App) relocateRegisteredVMs(dataRoot, previousDataRoot string) {
	updated, err := reims.RelocateRegisteredVMs(dataRoot, previousDataRoot)
	if err != nil {
		a.emitLog("app", "Relocate VM registry paths failed: "+err.Error())
		return
	}
	if updated > 0 {
		a.emitLog("app", fmt.Sprintf("Updated %d VM registry path(s) for data folder %s", updated, dataRoot))
	}
}

func enrichMacOSVMListStates(vms []driver.VMListItem) {
	for i := range vms {
		if vms[i].State == "stopped" && reims.HasSuspendState(vms[i].Dir) {
			vms[i].State = "suspended"
		}
	}
}

type vmNetworkLock struct {
	mu   sync.Mutex
	refs int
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

func (a *App) lockVMNetwork(name string) func() {
	return a.lockKeyedVM(&a.vmNetworkLocks, &a.vmNetworkLocksMu, name)
}

func (a *App) lockProxyVMBridge(name string) func() {
	return a.lockKeyedVM(&a.proxyVMLocks, &a.proxyVMLocksMu, name)
}

func (a *App) tempDir() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cfg == nil {
		return ""
	}
	return a.cfg.TempDir()
}

func (a *App) activeQemuPath() string {
	cfg := a.runtimeConfig()
	if cfg.DataRoot == "" {
		return ""
	}
	active, err := rt.ResolveActive(&cfg)
	if err != nil || active == nil {
		return ""
	}
	return active.QemuPath()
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

// prepareManagedVMNetwork 由所属驱动在持有虚拟机操作锁时调用。
// 仅对桥接与代理 VM 准备宿主网络通道；NAT 与无网络 VM 零锁直通。
func (a *App) prepareManagedVMNetwork(ctx context.Context, name string, resume bool) (release func(), err error) {
	defer a.localizeNetworkError(&err)
	c, err := a.client()
	if err != nil {
		return nil, err
	}
	d, err := c.Show(ctx, name)
	if err != nil {
		return nil, err
	}
	record, err := reims.ReadNetworkRecord(d.Directory)
	if err != nil {
		return nil, err
	}
	if record.Corrupt {
		return nil, networkmsg.Error("record_invalid", nil)
	}
	if record.Pending {
		return nil, networkmsg.Error("packet_pending", nil)
	}
	if d.NetworkMode != "bridge" && !resume {
		a.stopPacketBridge(d.Name)
	}
	if d.NetworkMode != "proxy" && !resume {
		a.stopProxyBridge(d.Name)
	}
	if d.NetworkMode == "proxy" {
		if !a.proxyPluginEnabled() {
			return nil, networkmsg.Error("proxy_plugin_disabled", nil)
		}
		if err := a.checkProxyHostDNSConflict(d.Directory); err != nil {
			return nil, err
		}
		if resume {
			if err := a.restoreVMNetworkChannels(ctx, c, d, record); err != nil {
				return nil, err
			}
		} else {
			if err := a.prepareProxyNetwork(ctx, c, d, record, false); err != nil {
				return nil, err
			}
		}
		return func() {}, nil
	}
	if d.NetworkMode != "bridge" {
		return nil, nil
	}
	if !a.npcapPluginEnabled() {
		return nil, networkmsg.Error("plugin_disabled", nil)
	}
	releaseGuard, err := packetbridge.AcquireBridgeStart()
	if err != nil {
		return nil, err
	}
	if resume {
		err = a.restoreVMNetworkChannels(ctx, c, d, record)
	} else {
		err = a.preparePacketNetwork(ctx, c, d, record, false)
	}
	if err != nil {
		releaseGuard()
		return nil, err
	}
	return releaseGuard, nil
}

func (a *App) ensureNpcap(ctx context.Context, c networkControlClient, heldDirs ...string) error {
	if packetbridge.Available() == nil {
		return nil
	}
	release, _, err := lockNetworkVMs(ctx, c, heldDirs...)
	if err != nil {
		return err
	}
	defer release()
	checkIdle := func() error {
		running, err := a.networkRunningVMs(ctx, c)
		if err != nil {
			return err
		}
		if len(running) > 0 {
			return networkmsg.Error("all_stop_first", nil, "names", strings.Join(running, ", "))
		}
		return nil
	}
	if err := checkIdle(); err != nil {
		return err
	}
	a.mu.Lock()
	root := a.cfg.DataRoot
	a.mu.Unlock()
	return packetbridge.EnsureInstalled(ctx, filepath.Join(root, "cache"), checkIdle, func(key string) { a.emitLog("network", networkmsg.Text(a.locale(), key)) })
}

// 恢复挂起虚拟机仅重开已保存的宿主通道，不修改封存的设备参数。
func (a *App) restoreVMNetworkChannels(ctx context.Context, c *reims.Client, d reims.VMDetail, record reims.NetworkRecord) error {
	if err := requireExistingUnixNetwork(d); err != nil {
		return err
	}
	if d.NetworkMode == "proxy" {
		if err := a.prepareProxyNetwork(ctx, c, d, record, true); err != nil {
			return err
		}
	} else {
		if err := a.preparePacketNetwork(ctx, c, d, record, true); err != nil {
			return err
		}
	}
	cfg, ok := guesttools.ReadVMConfig(d.Directory)
	hasMgmt := (cfg.ManagementOutSock != "" && cfg.ManagementInSock != "") || (cfg.ManagementOutPort > 0 && cfg.ManagementInPort > 0)
	if ok && hasMgmt && a.guestToolsEnabled() {
		srv, _, err := a.ensureGuestToolsBridge()
		if err != nil {
			return err
		}
		cfg.VMDir = d.Directory
		cfg.QEMUPath = a.activeQemuPath()
		if _, err := srv.EnsureManagementNetwork(cfg); err != nil {
			return err
		}
		validated, _ := a.validatedShareConfig(cfg)
		srv.RegisterVM(validated)
	}
	return nil
}

// 旧挂起参数不能原地改写；先拒绝全部旧端点，避免只恢复了一半通道。
func requireExistingUnixNetwork(d reims.VMDetail) error {
	if err := reims.RequireUnixNetworkTransports(d.ExtraArgs); err != nil {
		return err
	}
	if d.NetworkMode == "proxy" {
		if err := packetbridge.RequireUnixEndpoint(reims.ProxyBridgeSocket(d.ExtraArgs), 0); err != nil {
			return err
		}
	} else {
		if err := packetbridge.RequireUnixEndpoint(reims.PacketBridgeSocket(d.ExtraArgs), reims.PacketBridgePort(d.ExtraArgs)); err != nil {
			return err
		}
	}
	cfg, ok, err := guesttools.ReadVMConfigStrict(d.Directory)
	if err != nil {
		return networkmsg.Error("management_channel", err)
	}
	if ok && (cfg.ManagementOutSock != "" || cfg.ManagementInSock != "" || cfg.ManagementOutPort != 0 || cfg.ManagementInPort != 0) {
		if err := packetbridge.RequireUnixEndpoint(cfg.ManagementOutSock, cfg.ManagementOutPort); err != nil {
			return err
		}
		return packetbridge.RequireUnixEndpoint(cfg.ManagementInSock, cfg.ManagementInPort)
	}
	return nil
}

// InstallNpcap 供网络设置及新建向导使用，与自动准备共享相同的关机检查。
func (a *App) InstallNpcap() (err error) {
	defer a.localizeNetworkError(&err)
	if err := a.requireWritableDataRoot(); err != nil {
		return err
	}
	c, err := a.client()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(a.baseCtx(), 20*time.Minute)
	defer cancel()
	return a.ensureNpcap(ctx, c)
}

// 整组网络操作与 GUI、CLI 共用虚拟机锁；调用方已持有的锁由调用方释放。
func lockNetworkVMs(ctx context.Context, c networkControlClient, heldDirs ...string) (func(), []string, error) {
	key := func(dir string) string { return strings.ToLower(filepath.Clean(dir)) }
	held := make(map[string]bool, len(heldDirs))
	for _, dir := range heldDirs {
		held[key(dir)] = true
	}
	var releases []func()
	release := func() {
		for i := len(releases) - 1; i >= 0; i-- {
			releases[i]()
		}
	}
	list, err := c.List(ctx)
	if err != nil {
		return nil, nil, err
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	dirs := make(map[string]string, len(list))
	lockedDirs := append([]string(nil), heldDirs...)
	for _, item := range list {
		d, err := c.Show(ctx, item.Name)
		if err == nil && strings.TrimSpace(d.Directory) == "" {
			err = networkmsg.Error("directory_missing", nil)
		}
		if err == nil && !held[key(d.Directory)] {
			var unlock func()
			unlock, err = reims.LockVMOperation(d.Directory)
			if err == nil {
				releases = append(releases, unlock)
				held[key(d.Directory)] = true
				lockedDirs = append(lockedDirs, d.Directory)
			}
		}
		if err != nil {
			release()
			return nil, nil, networkmsg.Error("vm_lock", err, "name", item.Name)
		}
		dirs[item.Name] = key(d.Directory)
	}
	// 加锁后重新核对身份，避免外部操作在初次读取与取得锁之间移动虚拟机。
	current, err := c.List(ctx)
	if err == nil && len(current) != len(list) {
		err = networkmsg.Error("vm_list_changed", nil)
	}
	if err == nil {
		for _, item := range current {
			d, readErr := c.Show(ctx, item.Name)
			if readErr != nil {
				err = readErr
				break
			}
			if dirs[item.Name] != key(d.Directory) {
				err = networkmsg.Error("vm_directory_changed", nil, "name", item.Name)
				break
			}
		}
	}
	if err != nil {
		release()
		return nil, nil, err
	}
	return release, lockedDirs, nil
}

type networkControlClient interface {
	List(context.Context) ([]reims.VMListItem, error)
	Show(context.Context, string) (reims.VMDetail, error)
	CommandText(context.Context, string) (string, error)
	Set(context.Context, reims.SetOpts, io.Writer, io.Writer) error
}

type VMNetworkPlan struct {
	NpcapInstalled bool     `json:"npcap_installed"`
	RunningVMs     []string `json:"running_vms"`
}

func adapterGUIDKey(guid string) string {
	return strings.ToLower(strings.Trim(strings.TrimSpace(guid), "{}"))
}

func networkVMRunning(item reims.VMListItem, detail reims.VMDetail, transition string) bool {
	active := func(state string) bool {
		return slices.Contains([]string{"running", "starting", "stopping", "paused", "suspended", "suspending", "resuming"}, state)
	}
	return transition != "" || active(item.State) || active(detail.State) || (item.PID != nil && *item.PID > 0) || (detail.Directory != "" && reims.HasSuspendState(detail.Directory))
}

// 安装驱动前核对所有虚拟机；切换单台网络无需中断其他虚拟机。
func (a *App) networkRunningVMs(ctx context.Context, c networkControlClient) ([]string, error) {
	a.mu.Lock()
	svc := a.lifecycleSvc
	a.mu.Unlock()
	if svc != nil {
		list, err := svc.List(ctx)
		if err != nil {
			return nil, networkmsg.Error("vm_list_check", err)
		}
		running := []string{}
		a.mu.Lock()
		for _, vm := range list {
			if networkVMRunning(reims.VMListItem{State: vm.State, PID: vm.PID}, reims.VMDetail{Directory: vm.Directory}, a.transitions[vm.Ref().Key()]) {
				running = append(running, vm.Name)
			}
		}
		a.mu.Unlock()
		sort.Strings(running)
		return running, nil
	}
	list, err := c.List(ctx)
	if err != nil {
		return nil, networkmsg.Error("vm_list_check", err)
	}
	a.mu.Lock()
	transitions := make(map[string]string, len(a.transitions))
	for name, value := range a.transitions {
		transitions[name] = value
	}
	a.mu.Unlock()
	running := make([]string, 0)
	for _, item := range list {
		detail := reims.VMDetail{Directory: item.Dir}
		if detail.Directory == "" {
			var showErr error
			detail, showErr = c.Show(ctx, item.Name)
			if showErr != nil {
				return nil, networkmsg.Error("vm_network_check", showErr, "name", item.Name)
			}
		}
		if networkVMRunning(item, detail, transitions[vmKey(item.Name)]) {
			running = append(running, item.Name)
		}
	}
	sort.Strings(running)
	return running, nil
}

func (a *App) GetVMNetworkPlan(name, mode, uplink string) (result VMNetworkPlan, err error) {
	defer a.localizeNetworkError(&err)
	if mode != "bridge" && mode != "proxy" && mode != "nat" && mode != "off" {
		return result, networkmsg.Error("mode_invalid", nil)
	}
	if name == "" {
		return result, networkmsg.Error("vm_name_missing", nil)
	}
	ctx, cancel := context.WithTimeout(a.baseCtx(), 30*time.Second)
	defer cancel()
	if mode == "bridge" {
		adapters, err := packetbridge.ListAdapters(ctx)
		if err != nil {
			return result, err
		}
		if _, err := selectPacketUplink(adapters, uplink); err != nil {
			return result, err
		}
	}
	c, err := a.client()
	if err != nil {
		return result, err
	}
	if mode == "proxy" {
		if !a.proxyPluginEnabled() {
			return result, networkmsg.Error("proxy_plugin_disabled", nil)
		}
		if _, err := proxybridge.ResolveExecutable(a.currentDataRoot()); err != nil {
			return result, err
		}
		if _, err := a.proxyBridgeConfigForVM(name, "", "", ""); err != nil {
			return result, err
		}
		if d, showErr := c.Show(ctx, name); showErr == nil && d.Directory != "" {
			if err := a.checkProxyHostDNSConflict(d.Directory); err != nil {
				return result, err
			}
		}
	}
	result.NpcapInstalled = packetbridge.Available() == nil
	result.RunningVMs = []string{}
	if mode == "bridge" && !result.NpcapInstalled {
		result.RunningVMs, err = a.networkRunningVMs(ctx, c)
	}
	return result, err
}
