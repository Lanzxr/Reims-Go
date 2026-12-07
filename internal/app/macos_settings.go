package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Nwflower/reims-go/internal/driver"
	"github.com/Nwflower/reims-go/internal/guesttools"
	"github.com/Nwflower/reims-go/internal/host"
	"github.com/Nwflower/reims-go/internal/i18n"
	"github.com/Nwflower/reims-go/internal/macos/macosdriver"
	"github.com/Nwflower/reims-go/internal/macos/reims"
	"github.com/Nwflower/reims-go/internal/macos/startprep"
	"github.com/Nwflower/reims-go/internal/networkmsg"
	"github.com/Nwflower/reims-go/internal/packetbridge"
	"github.com/Nwflower/reims-go/internal/plugin"
	"github.com/Nwflower/reims-go/internal/plugin/builtin"
	"github.com/Nwflower/reims-go/internal/proxybridge"
	"github.com/Nwflower/reims-go/internal/qmp"
	rt "github.com/Nwflower/reims-go/internal/runtime"
	"github.com/Nwflower/reims-go/internal/vmstart"
)

func (a *App) ValidateCreate(opts reims.CreateOpts) []reims.ValidationIssue {
	a.mu.Lock()
	root := a.cfg.DataRoot
	xdgDataDir := ""
	if strings.TrimSpace(root) != "" {
		xdgDataDir = a.cfg.XDGDataDir()
	}
	loc := i18n.EffectiveLocale(a.cfg.Locale)
	a.mu.Unlock()
	issues := reims.ValidateCreate(opts, host.Inspect(root), loc)
	// reims-ctl refuses a name already registered; say so before the create runs.
	var registered []reims.VMListItem
	nameTaken := false
	if vms, err := a.listVMsInternal(context.Background()); err == nil {
		for _, vm := range vms {
			registered = append(registered, reims.VMListItem{Name: vm.Name, Dir: vm.Dir})
			if !nameTaken && strings.EqualFold(vm.Name, strings.TrimSpace(opts.Name)) {
				nameTaken = true
				issues = append(issues, reims.ValidationIssue{Field: "name", Code: "name_taken", Message: i18n.T(loc, "validate.name_taken", vm.Name)})
			}
		}
	} else if regVMs, regErr := reims.ListRegisteredVMs(root); regErr == nil {
		for _, vm := range regVMs {
			registered = append(registered, reims.VMListItem{Name: vm.Name, Dir: vm.Directory})
			if !nameTaken && strings.EqualFold(vm.Name, strings.TrimSpace(opts.Name)) {
				nameTaken = true
				issues = append(issues, reims.ValidationIssue{Field: "name", Code: "name_taken", Message: i18n.T(loc, "validate.name_taken", vm.Name)})
			}
		}
	}
	if !nameTaken || strings.TrimSpace(opts.Dir) != "" {
		if issue := reims.ValidateCreateTargetDir(xdgDataDir, opts, registered, loc); issue != nil {
			issues = append(issues, *issue)
		}
	}
	return issues
}

func (a *App) PreviewCreate(opts reims.CreateOpts) (string, error) {
	if !a.dataRootUsable() {
		return reims.PreviewCreateCommandWithCapture(opts, false)
	}
	cfg := a.runtimeConfig()
	active, err := rt.ResolveActive(&cfg)
	return reims.PreviewCreateCommandWithCapture(opts, err == nil && runtimeAllowsCapture(*active))
}

func runtimeAllowsCapture(active rt.Installed) bool {
	return reims.ReimsCTLAllowsSetCapture(active.ReimsCtlPath(), nil)
}

func (a *App) CreateVM(opts reims.CreateOpts) error {
	if err := a.requireWritableDataRoot(); err != nil {
		return err
	}
	return a.createVMFlow(opts, host.ConnectedDisplays)
}

func (a *App) ValidateSet(opts reims.SetOpts) ([]reims.ValidationIssue, error) {
	cur, err := a.GetVMDetail(opts.Name)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	root := a.cfg.DataRoot
	loc := a.cfg.Locale
	a.mu.Unlock()
	return reims.ValidateSet(opts, cur, host.Inspect(root), loc), nil
}

func (a *App) ApplyVMSettings(opts reims.SetOpts) (err error) {
	defer a.localizeNetworkError(&err)
	if err := a.requireWritableDataRoot(); err != nil {
		return err
	}
	unlock := a.lockVMNetwork(opts.Name)
	defer unlock()
	cur, err := a.GetVMDetail(opts.Name)
	if err != nil {
		return err
	}
	if record, err := reims.ReadNetworkRecord(cur.Directory); err != nil {
		return err
	} else if record.Corrupt {
		return networkmsg.Error("record_invalid", nil)
	} else if record.Pending {
		return networkmsg.Error("packet_pending", nil)
	}
	if cur.NetworkMode == "bridge" || cur.NetworkMode == "proxy" {
		if opts.Network != nil {
			return networkmsg.Error("mode_managed", nil)
		}
		if opts.ExtraArgs != nil {
			nextExtra := *opts.ExtraArgs
			mismatch := reims.NetworkMode(false, nextExtra) == "custom"
			if cur.NetworkMode == "bridge" {
				mismatch = mismatch ||
					!sameSocketPath(reims.PacketBridgeSocket(nextExtra), reims.PacketBridgeSocket(cur.ExtraArgs)) ||
					reims.PacketBridgePort(nextExtra) != reims.PacketBridgePort(cur.ExtraArgs)
			} else {
				mismatch = mismatch || !sameSocketPath(reims.ProxyBridgeSocket(nextExtra), reims.ProxyBridgeSocket(cur.ExtraArgs))
			}
			if mismatch {
				return networkmsg.Error("parameters_managed", nil)
			}
		}
	}
	a.mu.Lock()
	root := a.cfg.DataRoot
	loc := a.cfg.Locale
	a.mu.Unlock()
	if issues := reims.ValidateSet(opts, cur, host.Inspect(root), loc); len(issues) > 0 {
		return fmt.Errorf("%s", issues[0].Message)
	}
	var outcome macosdriver.SettingsOutcome
	ctx := macosdriver.WithSettingsOutcome(context.Background(), &outcome)
	w := vmstart.LineWriter(func(line string) { a.emitVMLog(opts.Name, line) })
	a.mu.Lock()
	svc := a.lifecycleSvc
	a.mu.Unlock()
	if svc == nil {
		return errors.New("driver lifecycle is not initialized")
	}
	raw, merr := json.Marshal(opts)
	if merr != nil {
		return fmt.Errorf("encode VM settings: %w", merr)
	}
	var changes map[string]any
	if uerr := json.Unmarshal(raw, &changes); uerr != nil {
		return fmt.Errorf("decode VM settings: %w", uerr)
	}
	if err := svc.Set(ctx, driver.NewVMRef(driver.BuiltinReimsMacOSDriverID, opts.Name), changes, w, w); err != nil {
		a.emitVMLog(opts.Name, "Set error: "+err.Error())
		return err
	}
	if diffs := pendingVMSettingsChanges(outcome, opts); len(diffs) > 0 {
		a.mu.Lock()
		key := vmKey(opts.Name)
		a.pendingChanges[key] = mergePendingChanges(a.pendingChanges[key], diffs)
		if len(a.pendingChanges[key]) == 0 {
			delete(a.pendingChanges, key)
		}
		a.mu.Unlock()
	}
	a.emitVMLog(opts.Name, "Updated VM settings for "+opts.Name)
	a.emitStateChanged()
	return nil
}

func pendingVMSettingsChanges(outcome macosdriver.SettingsOutcome, opts reims.SetOpts) []PendingChange {
	if !outcome.Valid || !outcome.Running {
		return nil
	}
	before, after := outcome.Before, outcome.After
	candidates := []struct {
		touched bool
		change  PendingChange
	}{
		{opts.CPUs > 0, PendingChange{Field: "cpus", From: strconv.Itoa(before.CPUs), To: strconv.Itoa(after.CPUs)}},
		{opts.Memory != "", PendingChange{Field: "memory", From: before.Memory, To: after.Memory}},
		{opts.AutoResolution != nil, PendingChange{Field: "auto_resolution", From: strconv.FormatBool(before.AutoResolution), To: strconv.FormatBool(after.AutoResolution)}},
		{opts.Resolution != "", PendingChange{Field: "resolution", From: before.Resolution, To: after.Resolution}},
		{opts.GPU != "", PendingChange{Field: "gpu", From: before.GPU, To: after.GPU}},
		{opts.Displays > 0, PendingChange{Field: "displays", From: strconv.Itoa(before.Displays), To: strconv.Itoa(after.Displays)}},
		{strings.TrimSpace(opts.DiskController) != "", PendingChange{Field: "disk_controller", From: before.DiskController, To: after.DiskController}},
		{strings.TrimSpace(opts.DiskCache) != "", PendingChange{Field: "disk_cache", From: before.DiskCache, To: after.DiskCache}},
		{opts.Borderless != nil, PendingChange{Field: "borderless", From: strconv.FormatBool(before.Borderless), To: strconv.FormatBool(after.Borderless)}},
		{opts.NestedVirt != nil, PendingChange{Field: "nested_virt", From: strconv.FormatBool(before.NestedVirt), To: strconv.FormatBool(after.NestedVirt)}},
		{opts.Audio != nil, PendingChange{Field: "audio", From: strconv.FormatBool(before.Audio), To: strconv.FormatBool(after.Audio)}},
		{opts.AudioBackend != "", PendingChange{Field: "audio_backend", From: before.AudioBackend, To: after.AudioBackend}},
		{strings.TrimSpace(opts.GuestLang) != "", PendingChange{Field: "guest_lang", From: before.GuestLang, To: after.GuestLang}},
	}
	out := make([]PendingChange, 0, len(candidates))
	for _, item := range candidates {
		if item.touched || !noPendingChange(item.change) {
			out = append(out, item.change)
		}
	}
	return out
}

func mergePendingChanges(existing, incoming []PendingChange) []PendingChange {
	merged := make([]PendingChange, 0, len(existing)+len(incoming))
	for _, changes := range [2][]PendingChange{existing, incoming} {
		for _, change := range changes {
			index := slices.IndexFunc(merged, func(pending PendingChange) bool { return pending.Field == change.Field })
			if index < 0 {
				merged = append(merged, change)
			} else {
				merged[index].To = change.To
			}
		}
	}
	return slices.DeleteFunc(merged, noPendingChange)
}

func noPendingChange(change PendingChange) bool {
	if change.Field == "memory" || change.Field == "resolution" || change.Field == "disk_controller" || change.Field == "disk_cache" {
		return strings.EqualFold(change.From, change.To)
	}
	return change.From == change.To
}

func lockMacOSDisplaySettings(vmDir string) (func(), error) {
	return reims.LockVMOperation(vmDir)
}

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

func sameSocketPath(a, b string) bool {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	if a == "" || b == "" {
		return a == b
	}
	return strings.EqualFold(filepath.Clean(filepath.FromSlash(a)), filepath.Clean(filepath.FromSlash(b)))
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

func resolveVMNetworkMAC(ctx context.Context, c networkControlClient, d reims.VMDetail) (string, error) {
	if mac, err := reims.ReadVMNetworkMAC(d.Directory); err == nil {
		return mac, nil
	}
	if c == nil {
		return "", networkmsg.Error("args_mac_missing", nil)
	}
	command, err := c.CommandText(ctx, d.Name)
	if err != nil {
		return "", err
	}
	return reims.MainNetworkMAC(command)
}

func (a *App) GetVMNetworkSettings(name string) (result VMNetworkSettings, err error) {
	defer a.localizeNetworkError(&err)
	c, err := a.client()
	if err != nil {
		return result, err
	}
	ctx, cancel := context.WithTimeout(a.baseCtx(), 30*time.Second)
	defer cancel()
	d, err := c.Show(ctx, name)
	if err != nil {
		return result, err
	}
	record, err := reims.ReadNetworkRecord(d.Directory)
	if err != nil {
		return result, err
	}
	result.Adapters, err = a.ListNetworkAdapters()
	if err != nil {
		return result, err
	}
	result.Mode = d.NetworkMode
	result.UplinkGUID = record.UplinkGUID
	result.RecoveryPending = record.Pending || record.Corrupt
	result.Ready = d.NetworkMode != "custom" && !result.RecoveryPending
	if record.Corrupt {
		result.Notes = append(result.Notes, networkmsg.Text(a.locale(), "err.record_invalid"))
	}
	list, err := c.List(ctx)
	if err != nil {
		return result, err
	}
	a.mu.Lock()
	transition := a.transitions[vmKey(name)]
	a.mu.Unlock()
	result.Running = networkVMRunning(reims.VMListItem{}, d, transition)
	for _, item := range list {
		if item.Name == name {
			result.Running = networkVMRunning(item, d, transition)
		}
	}
	var selected NetworkAdapter
	var connected []NetworkAdapter
	for _, adapter := range result.Adapters {
		if adapterGUIDKey(adapter.GUID) == adapterGUIDKey(record.UplinkGUID) {
			selected = adapter
		}
		if adapter.Status == "Up" {
			connected = append(connected, adapter)
		}
	}
	result.UplinkName = selected.Name
	if result.UplinkGUID == "" && d.NetworkMode != "bridge" && len(connected) == 1 {
		result.UplinkGUID = connected[0].GUID
	}
	if d.NetworkMode == "bridge" {
		transportOK := true
		if result.Running || reims.HasSuspendState(d.Directory) {
			sock := reims.PacketBridgeSocket(d.ExtraArgs)
			transportOK = sock != "" && (record.SocketPath == "" || sameSocketPath(sock, record.SocketPath))
			if err := requireExistingUnixNetwork(d); err != nil {
				transportOK = false
				result.Notes = append(result.Notes, networkmsg.Summary(err, a.locale()))
			}
			if result.Running && transition == "" && !a.hasActiveProxyBridge(d.Name) {
				transportOK = false
				result.Notes = append(result.Notes, networkmsg.Text(a.locale(), "err.proxy_bridge_start"))
			}
		}
		result.Ready = result.Ready && transportOK && selected.GUID != "" && selected.Status == "Up"
		if !a.npcapPluginEnabled() {
			result.Ready = false
			result.Notes = append(result.Notes, networkmsg.Text(a.locale(), "err.plugin_disabled"))
		}
		if err := packetbridge.Available(); err != nil {
			result.Ready = false
			result.Notes = append(result.Notes, networkmsg.Summary(err, a.locale()))
		}
	} else if d.NetworkMode == "proxy" {
		transportOK := true
		if result.Running || reims.HasSuspendState(d.Directory) {
			sock := reims.ProxyBridgeSocket(d.ExtraArgs)
			transportOK = sock != "" && (record.SocketPath == "" || sameSocketPath(sock, record.SocketPath))
			if err := requireExistingUnixNetwork(d); err != nil {
				transportOK = false
				result.Notes = append(result.Notes, networkmsg.Summary(err, a.locale()))
			}
			if result.Running && transition == "" && !a.hasActiveProxyBridge(d.Name) {
				transportOK = false
				result.Notes = append(result.Notes, networkmsg.Text(a.locale(), "err.proxy_bridge_start"))
			}
		}
		result.Ready = result.Ready && transportOK
		if !a.proxyPluginEnabled() {
			result.Ready = false
			result.Notes = append(result.Notes, networkmsg.Text(a.locale(), "err.proxy_plugin_disabled"))
		}
		if _, err := proxybridge.ResolveExecutable(a.currentDataRoot()); err != nil {
			result.Ready = false
			result.Notes = append(result.Notes, networkmsg.Summary(err, a.locale()))
		}
		if err := a.checkProxyHostDNSConflict(d.Directory); err != nil {
			result.Ready = false
			result.Notes = append(result.Notes, networkmsg.Summary(err, a.locale()))
		}
		if _, err := a.proxyBridgeConfigForVM(d.Name, d.Directory, "", ""); err != nil {
			result.Ready = false
			result.Notes = append(result.Notes, networkmsg.Summary(err, a.locale()))
		}
	}
	return result, nil
}

func (a *App) ApplyVMNetwork(name, mode, uplink string) (result VMNetworkSettings, err error) {
	defer a.localizeNetworkError(&err)
	return a.applyVMNetwork(a.baseCtx(), name, mode, uplink)
}

func (a *App) applyVMNetwork(parent context.Context, name, mode, uplink string) (VMNetworkSettings, error) {
	if err := a.requireWritableDataRoot(); err != nil {
		return VMNetworkSettings{}, err
	}
	if mode != "off" && mode != "nat" && mode != "bridge" && mode != "proxy" {
		return VMNetworkSettings{}, networkmsg.Error("mode_invalid", nil)
	}
	if mode == "bridge" && !a.npcapPluginEnabled() {
		return VMNetworkSettings{}, networkmsg.Error("plugin_disabled", nil)
	}
	if mode == "proxy" {
		if !a.proxyPluginEnabled() {
			return VMNetworkSettings{}, networkmsg.Error("proxy_plugin_disabled", nil)
		}
		if _, err := proxybridge.ResolveExecutable(a.currentDataRoot()); err != nil {
			return VMNetworkSettings{}, err
		}
		if _, err := a.proxyBridgeConfigForVM(name, "", "", ""); err != nil {
			return VMNetworkSettings{}, err
		}
	}
	unlock := a.lockVMNetwork(name)
	defer unlock()
	ctx, cancel := context.WithTimeout(parent, 20*time.Minute)
	defer cancel()
	c, err := a.client()
	if err != nil {
		return VMNetworkSettings{}, err
	}
	d, release, err := startprep.LockMutableVM(ctx, c, name)
	if err != nil {
		return VMNetworkSettings{}, err
	}
	defer release()
	if d.Directory == "" {
		return VMNetworkSettings{}, networkmsg.Error("directory_missing", nil)
	}
	list, err := c.List(ctx)
	if err != nil {
		return VMNetworkSettings{}, err
	}
	a.mu.Lock()
	transition := a.transitions[vmKey(name)]
	a.mu.Unlock()
	running := networkVMRunning(reims.VMListItem{}, d, transition)
	for _, item := range list {
		if item.Name == name {
			running = networkVMRunning(item, d, transition)
		}
	}
	record, err := reims.ReadNetworkRecord(d.Directory)
	if err != nil {
		return VMNetworkSettings{}, err
	}
	canLiveBridge := running && d.State == "running" && transition == "" && mode == "bridge" && d.NetworkMode == "bridge" && !record.Pending && !record.Corrupt
	canLiveProxyRepair := running && d.State == "running" && transition == "" && mode == "proxy" && d.NetworkMode == "proxy" && !record.Pending && !record.Corrupt
	if running && !canLiveBridge && !canLiveProxyRepair {
		return VMNetworkSettings{}, networkmsg.Error("stop_first", nil)
	}
	if record.Corrupt {
		a.stopPacketBridge(d.Name)
		a.stopProxyBridge(d.Name)
		if err := reims.RemoveNetworkRecord(d.Directory); err != nil {
			return VMNetworkSettings{}, err
		}
		cleaned := reims.StripGuestToolsNetworkArgs(reims.StripProxyBridgeArgs(reims.StripPacketBridgeArgs(d.ExtraArgs)))
		if cleaned != d.ExtraArgs {
			if err := c.Set(ctx, reims.SetOpts{Name: d.Name, ExtraArgs: &cleaned}, io.Discard, io.Discard); err != nil {
				return VMNetworkSettings{}, networkmsg.Error("config_save", err)
			}
		}
		clearManagedNetworkLedger(d.Directory)
		d, err = c.Show(ctx, name)
		if err != nil {
			return VMNetworkSettings{}, err
		}
		record = reims.NetworkRecord{}
	} else if record.Pending {
		if err := a.recoverPacketNetwork(ctx, c, d, record); err != nil {
			return VMNetworkSettings{}, err
		}
		d, err = c.Show(ctx, name)
		if err != nil {
			return VMNetworkSettings{}, err
		}
		record, err = reims.ReadNetworkRecord(d.Directory)
		if err != nil {
			return VMNetworkSettings{}, err
		}
	}
	if d.NetworkMode == "custom" {
		return VMNetworkSettings{}, networkmsg.Error("custom_topology", nil)
	}
	if mode == "proxy" {
		if err := a.checkProxyHostDNSConflict(d.Directory); err != nil {
			return VMNetworkSettings{}, err
		}
	}
	var selected packetbridge.Adapter
	if mode == "bridge" {
		adapters, err := packetbridge.ListAdapters(ctx)
		if err != nil {
			return VMNetworkSettings{}, err
		}
		selected, err = selectPacketUplink(adapters, uplink)
		if err != nil {
			return VMNetworkSettings{}, err
		}
	}
	if running {
		if canLiveProxyRepair {
			if err := a.prepareProxyNetwork(ctx, c, d, record, true); err != nil {
				return VMNetworkSettings{}, err
			}
		} else if err := a.switchPacketUplink(ctx, c, d, selected, record); err != nil {
			return VMNetworkSettings{}, err
		}
	} else if err := a.applyPacketNetwork(ctx, c, d, mode, selected, record); err != nil {
		return VMNetworkSettings{}, err
	}
	a.emitStateChanged()
	settings, err := a.GetVMNetworkSettings(name)
	if err != nil {
		a.emitVMLog(name, networkmsg.Text(a.locale(), "log.refresh_failed"))
		return VMNetworkSettings{Mode: mode, UplinkGUID: selected.GUID, UplinkName: selected.Name, Ready: true}, nil
	}
	return settings, nil
}

// 未完成操作只恢复该虚拟机配置，不改宿主网卡。
func (a *App) recoverPacketNetwork(ctx context.Context, c networkControlClient, d reims.VMDetail, record reims.NetworkRecord) error {
	if reims.NetworkMode(record.PreviousNetwork, record.PreviousExtra) == "custom" {
		return networkmsg.Error("custom_topology", nil)
	}
	prevMode := record.PreviousMode
	if prevMode == "" {
		prevMode = reims.NetworkMode(record.PreviousNetwork, record.PreviousExtra)
		if prevMode == "off" && record.PreviousUplinkGUID != "" && !record.PreviousNetwork {
			prevMode = "bridge"
		}
		if prevMode == "off" && reims.ProxyBridgeSocket(record.PreviousExtra) != "" && !record.PreviousNetwork {
			prevMode = "proxy"
		}
	}
	return networkRollback(ctx, func(recoveryCtx context.Context) error {
		if err := c.Set(recoveryCtx, reims.SetOpts{Name: d.Name, Network: &record.PreviousNetwork, ExtraArgs: &record.PreviousExtra}, io.Discard, io.Discard); err != nil {
			return err
		}
		a.stopPacketBridge(d.Name)
		a.stopProxyBridge(d.Name)
		if prevMode == "bridge" {
			restored := reims.NetworkRecord{
				Version:    1,
				Mode:       "bridge",
				SocketPath: reims.PacketBridgeSocket(record.PreviousExtra),
				PacketPort: reims.PacketBridgePort(record.PreviousExtra),
				UplinkGUID: record.PreviousUplinkGUID,
			}
			if restored.SocketPath == "" && restored.PacketPort == 0 {
				restored.SocketPath = reims.VMUnixSocketPath(d.Directory, a.tempDir(), d.Name, "bridge.sock")
			}
			return reims.SaveNetworkRecord(d.Directory, restored)
		}
		if prevMode == "proxy" {
			sock := reims.ProxyBridgeSocket(record.PreviousExtra)
			if sock == "" {
				sock = reims.VMUnixSocketPath(d.Directory, a.tempDir(), d.Name, "proxy.sock")
			}
			return reims.SaveNetworkRecord(d.Directory, reims.NetworkRecord{
				Version:    1,
				Mode:       "proxy",
				SocketPath: sock,
			})
		}
		clearManagedNetworkLedger(d.Directory)
		return reims.RemoveNetworkRecord(d.Directory)
	})()
}

func selectPacketUplink(adapters []packetbridge.Adapter, guid string) (packetbridge.Adapter, error) {
	for _, adapter := range adapters {
		if guid != "" && adapterGUIDKey(adapter.GUID) == adapterGUIDKey(guid) && adapter.Status == "Up" {
			return adapter, nil
		}
	}
	return packetbridge.Adapter{}, networkmsg.Error("physical_uplink_select", nil)
}

func (a *App) ensurePacketBridge(d reims.VMDetail, adapter packetbridge.Adapter, mac, socketPath string, port int) (*packetbridge.Bridge, error) {
	cfgCopy := a.runtimeConfig()
	active, err := rt.ResolveActive(&cfgCopy)
	if err != nil {
		return nil, err
	}
	name := d.Name
	a.packetMu.Lock()
	defer a.packetMu.Unlock()
	if a.packetBridgesStopped {
		return nil, networkmsg.Error("plugin_disabled", nil)
	}
	if a.packetBridges == nil {
		a.packetBridges = map[string]*packetbridge.Bridge{}
	}
	socketPath = normalizeSocketPath(socketPath)
	if existing := a.packetBridges[name]; existing != nil {
		cfg := existing.Config()
		sameWireless := cfg.Wireless != nil && *cfg.Wireless == adapter.Wireless
		if adapterGUIDKey(cfg.AdapterGUID) == adapterGUIDKey(adapter.GUID) &&
			sameWireless &&
			cfg.GuestMAC == mac &&
			sameSocketPath(cfg.SocketPath, socketPath) &&
			cfg.Port == port &&
			cfg.VMDir == d.Directory &&
			cfg.QEMUPath == active.QemuPath() {
			return existing, nil
		}
		existing.Close()
		delete(a.packetBridges, name)
	}
	wireless := adapter.Wireless
	bridge, err := packetbridge.Open(packetbridge.Config{
		AdapterGUID:  adapter.GUID,
		AdapterIndex: adapter.Index,
		GuestMAC:     mac,
		Port:         port,
		SocketPath:   socketPath,
		VMDir:        d.Directory,
		QEMUPath:     active.QemuPath(),
		Wireless:     &wireless,
	})
	if err != nil {
		return nil, err
	}
	a.packetBridges[name] = bridge
	return bridge, nil
}

func (a *App) stopPacketBridge(name string) {
	a.packetMu.Lock()
	defer a.packetMu.Unlock()
	bridge := a.packetBridges[name]
	delete(a.packetBridges, name)
	if bridge != nil {
		bridge.Close()
	}
}

func (a *App) closePacketBridges() {
	a.packetMu.Lock()
	defer a.packetMu.Unlock()
	a.packetBridgesStopped = true
	bridges := a.packetBridges
	a.packetBridges = nil
	for _, bridge := range bridges {
		bridge.Close()
	}
}

// startPacketBridgeRestore 同步开放本次激活的桥接入口，返回取消并等待恢复任务的清理函数。
// 停用先等待任务退出，再由 closePacketBridges 在同一把锁下关闭入口并释放所有通道。
func (a *App) startPacketBridgeRestore(parent context.Context, restore func(context.Context)) func() {
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	a.packetMu.Lock()
	a.packetBridgesStopped = false
	a.packetMu.Unlock()
	go func() {
		defer close(done)
		restore(ctx)
	}()
	return func() {
		cancel()
		<-done
	}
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

func (a *App) ensureProxyBridge(d reims.VMDetail, mac, socketPath string) (*proxybridge.Bridge, error) {
	if !a.proxyPluginEnabled() {
		return nil, networkmsg.Error("proxy_plugin_disabled", nil)
	}
	unlockBridge := a.lockProxyVMBridge(d.Name)
	defer unlockBridge()

	socketPath = normalizeSocketPath(socketPath)
	cfg, err := a.proxyBridgeConfigForVM(d.Name, d.Directory, mac, socketPath)
	if err != nil {
		return nil, err
	}

	a.proxyMu.Lock()
	if a.proxyBridgesStopped {
		a.proxyMu.Unlock()
		return nil, networkmsg.Error("proxy_plugin_disabled", nil)
	}
	existing := a.proxyBridges[d.Name]
	if existing != nil {
		exCfg := existing.Config()
		if sameSocketPath(exCfg.SocketPath, cfg.SocketPath) &&
			exCfg.VMDir == cfg.VMDir &&
			exCfg.QEMUPath == cfg.QEMUPath &&
			exCfg.GuestMAC == cfg.GuestMAC {
			a.proxyMu.Unlock()
			if err := existing.EnsureProxy(cfg); err != nil {
				return nil, err
			}
			return existing, nil
		}
		delete(a.proxyBridges, d.Name)
		a.proxyMu.Unlock()
		existing.Close()
	} else {
		a.proxyMu.Unlock()
	}

	bridge, err := proxybridge.Open(cfg, func(line string) { a.emitVMLog(d.Name, line) })
	if err != nil {
		return nil, err
	}
	a.proxyMu.Lock()
	if a.proxyBridgesStopped {
		a.proxyMu.Unlock()
		bridge.Close()
		return nil, networkmsg.Error("proxy_plugin_disabled", nil)
	}
	if a.proxyBridges == nil {
		a.proxyBridges = map[string]*proxybridge.Bridge{}
	}
	a.proxyBridges[d.Name] = bridge
	a.proxyMu.Unlock()
	return bridge, nil
}

func (a *App) stopProxyBridge(name string) {
	unlockBridge := a.lockProxyVMBridge(name)
	defer unlockBridge()

	a.proxyMu.Lock()
	bridge := a.proxyBridges[name]
	delete(a.proxyBridges, name)
	a.proxyMu.Unlock()
	if bridge != nil {
		bridge.Close()
	}
}

func (a *App) hasActiveProxyBridge(name string) bool {
	a.proxyMu.Lock()
	if a.proxyBridgesStopped {
		a.proxyMu.Unlock()
		return false
	}
	bridge := a.proxyBridges[name]
	a.proxyMu.Unlock()
	return bridge != nil && bridge.IsActive()
}

func (a *App) closeProxyBridges() {
	a.proxyMu.Lock()
	a.proxyBridgesStopped = true
	bridges := a.proxyBridges
	a.proxyBridges = nil
	a.proxyMu.Unlock()
	for _, bridge := range bridges {
		bridge.Close()
	}
}

func (a *App) startProxyBridgeRestore(parent context.Context, restore func(context.Context)) func() {
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	a.proxyMu.Lock()
	a.proxyBridgesStopped = false
	a.proxyMu.Unlock()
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
	a.proxyMu.Lock()
	snapshot := make(map[string]*proxybridge.Bridge, len(a.proxyBridges))
	for name, b := range a.proxyBridges {
		snapshot[name] = b
	}
	a.proxyMu.Unlock()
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

func (a *App) prepareProxyNetwork(ctx context.Context, c networkControlClient, d reims.VMDetail, record reims.NetworkRecord, preserveExisting bool) error {
	if record.Corrupt {
		return networkmsg.Error("record_invalid", nil)
	}
	if record.Pending {
		return networkmsg.Error("packet_pending", nil)
	}
	if err := a.checkProxyHostDNSConflict(d.Directory); err != nil {
		return err
	}
	var sockPath string
	if preserveExisting {
		if err := requireExistingUnixNetwork(d); err != nil {
			return err
		}
		sockPath = normalizeSocketPath(reims.ProxyBridgeSocket(d.ExtraArgs))
		if sockPath == "" {
			return networkmsg.Error("packet_pending", nil)
		}
	} else {
		sockPath = normalizeSocketPath(record.SocketPath)
		if sockPath == "" {
			sockPath = reims.VMUnixSocketPath(d.Directory, a.tempDir(), d.Name, "proxy.sock")
		}
		if !sameSocketPath(record.SocketPath, sockPath) || record.Mode != "proxy" {
			updated := reims.NetworkRecord{
				Version:    1,
				Mode:       "proxy",
				SocketPath: sockPath,
			}
			if err := reims.SaveNetworkRecord(d.Directory, updated); err != nil {
				return err
			}
		}
	}
	mac, err := resolveVMNetworkMAC(ctx, c, d)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	_, err = a.ensureProxyBridge(d, mac, sockPath)
	return err
}

func (a *App) registerExistingProxyBridges(ctx context.Context) {
	if ctx.Err() != nil || !a.proxyPluginEnabled() {
		return
	}
	c, err := a.client()
	if err != nil {
		return
	}
	vms, err := c.List(ctx)
	if err != nil {
		return
	}
	checkedProxy := false
	for _, vm := range vms {
		if ctx.Err() != nil {
			return
		}
		if vm.State != "running" {
			continue
		}
		d, err := c.Show(ctx, vm.Name)
		if err != nil || reims.ProxyBridgeSocket(d.ExtraArgs) == "" {
			continue
		}
		checkedProxy = true
		record, err := reims.ReadNetworkRecord(d.Directory)
		if err == nil {
			err = a.prepareProxyNetwork(ctx, c, d, record, true)
		}
		if err != nil {
			a.emitVMLog(vm.Name, networkmsg.Text(a.locale(), "log.proxy_restore_failed")+" "+networkmsg.Localize(err, a.locale()).Error())
		}
	}
	if checkedProxy {
		a.emitStateChanged()
	}
}

func (a *App) preparePacketNetwork(ctx context.Context, c networkControlClient, d reims.VMDetail, record reims.NetworkRecord, preserveExisting bool) error {
	if record.Corrupt {
		return networkmsg.Error("record_invalid", nil)
	}
	if record.Pending {
		return networkmsg.Error("packet_pending", nil)
	}
	var (
		sockPath string
		port     int
	)
	if preserveExisting {
		if err := requireExistingUnixNetwork(d); err != nil {
			return err
		}
		sockPath = normalizeSocketPath(reims.PacketBridgeSocket(d.ExtraArgs))
		port = reims.PacketBridgePort(d.ExtraArgs)
		if sockPath == "" && port == 0 {
			return networkmsg.Error("packet_pending", nil)
		}
	} else {
		sockPath = normalizeSocketPath(record.SocketPath)
		if sockPath == "" {
			sockPath = reims.VMUnixSocketPath(d.Directory, a.tempDir(), d.Name, "bridge.sock")
		}
		if !sameSocketPath(record.SocketPath, sockPath) || record.Mode != "bridge" || record.PacketPort != 0 {
			updated := reims.NetworkRecord{
				Version:    1,
				Mode:       "bridge",
				SocketPath: sockPath,
				UplinkGUID: record.UplinkGUID,
			}
			if err := reims.SaveNetworkRecord(d.Directory, updated); err != nil {
				return err
			}
		}
	}
	adapters, err := packetbridge.ListAdapters(ctx)
	if err != nil {
		return err
	}
	adapter, err := selectPacketUplink(adapters, record.UplinkGUID)
	if err != nil {
		return err
	}
	mac, err := resolveVMNetworkMAC(ctx, c, d)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	_, err = a.ensurePacketBridge(d, adapter, mac, sockPath, port)
	return err
}

func (a *App) registerExistingPacketBridges(ctx context.Context) {
	if ctx.Err() != nil || !a.npcapPluginEnabled() {
		return
	}
	c, err := a.client()
	if err != nil {
		return
	}
	vms, err := c.List(ctx)
	if err != nil {
		return
	}
	for _, vm := range vms {
		if ctx.Err() != nil {
			return
		}
		if vm.State != "running" {
			continue
		}
		d, err := c.Show(ctx, vm.Name)
		if err != nil || (reims.PacketBridgeSocket(d.ExtraArgs) == "" && reims.PacketBridgePort(d.ExtraArgs) == 0) {
			continue
		}
		record, err := reims.ReadNetworkRecord(d.Directory)
		if err == nil {
			err = a.preparePacketNetwork(ctx, c, d, record, true)
		}
		if err != nil {
			a.emitVMLog(vm.Name, networkmsg.Text(a.locale(), "log.packet_restore_failed")+" "+networkmsg.Localize(err, a.locale()).Error())
		}
	}
}

// 运行中只重开转发通道，QEMU 按 reconnect-ms 重连，设备参数保持不变。
func (a *App) switchPacketUplink(ctx context.Context, c networkControlClient, d reims.VMDetail, selected packetbridge.Adapter, previous reims.NetworkRecord) error {
	if previous.Corrupt {
		return networkmsg.Error("record_invalid", nil)
	}
	if previous.Pending {
		return networkmsg.Error("packet_pending", nil)
	}
	if err := requireExistingUnixNetwork(d); err != nil {
		return err
	}
	sockPath := normalizeSocketPath(reims.PacketBridgeSocket(d.ExtraArgs))
	port := reims.PacketBridgePort(d.ExtraArgs)
	if sockPath == "" && port == 0 {
		sockPath = normalizeSocketPath(previous.SocketPath)
		port = previous.PacketPort
	}
	if sockPath == "" && port == 0 {
		return networkmsg.Error("packet_pending", nil)
	}
	if err := packetbridge.CheckAdapter(selected.GUID, selected.Index); err != nil {
		return err
	}
	mac, err := resolveVMNetworkMAC(ctx, c, d)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	q, err := qmp.Dial(ctx, "unix", qmp.SocketPath(d.Directory))
	if err != nil {
		return networkmsg.Error("link_refresh", err)
	}
	defer q.Close()
	record := reims.NetworkRecord{
		Version:            1,
		Mode:               "bridge",
		SocketPath:         sockPath,
		PacketPort:         port,
		UplinkGUID:         selected.GUID,
		Pending:            true,
		PreviousMode:       "bridge",
		PreviousNetwork:    d.Network,
		PreviousExtra:      d.ExtraArgs,
		PreviousUplinkGUID: previous.UplinkGUID,
	}
	if err := reims.SaveNetworkRecord(d.Directory, record); err != nil {
		return err
	}
	linkTouched := false
	restored, err := runNetworkTransaction(networkTransaction{
		prepareHost: func() error {
			bridge, err := a.ensurePacketBridge(d, selected, mac, sockPath, port)
			if err != nil {
				return err
			}
			readyCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			if err := bridge.WaitConnected(readyCtx); err != nil {
				return networkmsg.Error("packet_reconnect", err)
			}
			linkTouched = true
			if err := qmp.CycleLink(ctx, q, reims.PacketBridgeID, 2*time.Second); err != nil {
				return networkmsg.Error("link_refresh", err)
			}
			return nil
		},
		commitConfig: func() error {
			if err := ctx.Err(); err != nil {
				return err
			}
			return reims.SaveNetworkRecord(d.Directory, reims.NetworkRecord{
				Version:    1,
				Mode:       "bridge",
				SocketPath: sockPath,
				PacketPort: port,
				UplinkGUID: selected.GUID,
			})
		},
		rollbackConfig: func() error { return nil },
		rollbackHost: networkRollback(ctx, func(recoveryCtx context.Context) error {
			restoreErr := a.preparePacketNetwork(recoveryCtx, c, d, previous, true)
			if linkTouched {
				_ = q.Close()
				restoreErr = errors.Join(restoreErr, qmp.RestoreLink(recoveryCtx, d.Directory, reims.PacketBridgeID))
			}
			return restoreErr
		}),
	})
	if err != nil {
		if restored {
			return errors.Join(err, reims.SaveNetworkRecord(d.Directory, previous))
		}
		return err
	}
	a.emitVMLog(d.Name, networkmsg.Text(a.locale(), "log.uplink_switched"))
	return nil
}

// 单台网络事务只记录声明式意图并保持用户 extra_args 纯净；桥接 QEMU 参数在启动时通过参数账本注入。
func (a *App) applyPacketNetwork(ctx context.Context, c networkControlClient, d reims.VMDetail, mode string, selected packetbridge.Adapter, previous reims.NetworkRecord) error {
	record := reims.NetworkRecord{
		Version:            1,
		Mode:               mode,
		UplinkGUID:         previous.UplinkGUID,
		Pending:            true,
		PreviousMode:       d.NetworkMode,
		PreviousNetwork:    d.Network,
		PreviousExtra:      d.ExtraArgs,
		PreviousUplinkGUID: previous.UplinkGUID,
	}
	if mode == "bridge" {
		if err := a.ensureNpcap(ctx, c, d.Directory); err != nil {
			return err
		}
		if err := packetbridge.CheckAdapter(selected.GUID, selected.Index); err != nil {
			return err
		}
		if _, err := resolveVMNetworkMAC(ctx, c, d); err != nil {
			return err
		}
		record.UplinkGUID = selected.GUID
		record.SocketPath = reims.VMUnixSocketPath(d.Directory, a.tempDir(), d.Name, "bridge.sock")
	} else if mode == "proxy" {
		if err := a.checkProxyHostDNSConflict(d.Directory); err != nil {
			return err
		}
		if _, err := resolveVMNetworkMAC(ctx, c, d); err != nil {
			return err
		}
		record.UplinkGUID = ""
		record.SocketPath = reims.VMUnixSocketPath(d.Directory, a.tempDir(), d.Name, "proxy.sock")
	}
	if err := reims.SaveNetworkRecord(d.Directory, record); err != nil {
		return err
	}
	restoreRecord := func() error {
		if previous.Version == 0 {
			return reims.RemoveNetworkRecord(d.Directory)
		}
		return reims.SaveNetworkRecord(d.Directory, previous)
	}
	rollbackConfig := networkRollback(ctx, func(recoveryCtx context.Context) error {
		return c.Set(recoveryCtx, reims.SetOpts{Name: d.Name, Network: &d.Network, ExtraArgs: &d.ExtraArgs}, io.Discard, io.Discard)
	})
	extra, err := reims.BuildNetworkExtra(d.ExtraArgs, "off")
	if err != nil {
		return errors.Join(err, restoreRecord())
	}
	network := mode == "nat"
	verifyMode := mode
	if mode == "bridge" || mode == "proxy" {
		verifyMode = "off"
	}
	restored, err := runNetworkTransaction(networkTransaction{
		prepareHost: func() error {
			a.stopPacketBridge(d.Name)
			a.stopProxyBridge(d.Name)
			return nil
		},
		commitConfig: func() error {
			if d.Network != network || extra != d.ExtraArgs {
				if err := c.Set(ctx, reims.SetOpts{Name: d.Name, Network: &network, ExtraArgs: &extra}, io.Discard, io.Discard); err != nil {
					return networkmsg.Error("config_save", err)
				}
			}
			generated, err := c.CommandText(ctx, d.Name)
			if err != nil {
				return err
			}
			if err := reims.VerifyNetworkCommand(generated, verifyMode); err != nil {
				return err
			}
			clearManagedNetworkLedger(d.Directory)
			if mode == "bridge" {
				return reims.SaveNetworkRecord(d.Directory, reims.NetworkRecord{
					Version:    1,
					Mode:       "bridge",
					SocketPath: record.SocketPath,
					UplinkGUID: selected.GUID,
				})
			}
			if mode == "proxy" {
				return reims.SaveNetworkRecord(d.Directory, reims.NetworkRecord{
					Version:    1,
					Mode:       "proxy",
					SocketPath: record.SocketPath,
				})
			}
			return reims.RemoveNetworkRecord(d.Directory)
		},
		rollbackConfig: rollbackConfig,
		rollbackHost:   func() error { return nil },
	})
	if err != nil {
		if restored {
			return errors.Join(err, restoreRecord())
		}
		return err
	}
	if mode != "bridge" && mode != "proxy" {
		a.mu.Lock()
		srv := a.guestTools
		a.mu.Unlock()
		if srv != nil {
			srv.StopManagementNetwork(d.Name)
		}
	}
	a.emitVMLog(d.Name, networkmsg.Text(a.locale(), "log.mode_applied", "mode", networkmsg.Text(a.locale(), "mode."+strings.ToLower(mode))))
	return nil
}
