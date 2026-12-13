package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Nwflower/reims-go/internal/driver"
	"github.com/Nwflower/reims-go/internal/host"
	"github.com/Nwflower/reims-go/internal/i18n"
	"github.com/Nwflower/reims-go/internal/macos/macosdriver"
	"github.com/Nwflower/reims-go/internal/macos/reims"
	"github.com/Nwflower/reims-go/internal/macos/startprep"
	"github.com/Nwflower/reims-go/internal/networkmsg"
	"github.com/Nwflower/reims-go/internal/packetbridge"
	"github.com/Nwflower/reims-go/internal/qmp"
	rt "github.com/Nwflower/reims-go/internal/runtime"
	"github.com/Nwflower/reims-go/internal/vmstart"
)

func (a *App) ValidateCreate(opts reims.CreateOpts) []reims.ValidationIssue {
	return a.validateCreate(a.baseCtx(), opts)
}

func (a *App) validateCreate(ctx context.Context, opts reims.CreateOpts) []reims.ValidationIssue {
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
	if vms, err := a.listVMsInternal(ctx); err == nil {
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
			if err := validateManagedNetworkExtraArgs(cur.NetworkMode, cur.ExtraArgs, *opts.ExtraArgs); err != nil {
				return err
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
	svc, err := a.requireLifecycleService()
	if err != nil {
		return err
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
	key := vmKey(opts.Name)
	a.mu.Lock()
	_, aspectLockStarting := a.display.aspectLockStarting[key]
	nativeAspectLock := false
	// A settings save can complete after the VM starts and before the driver
	// returns its launch result. Use that result to settle the pending change.
	if outcome.Valid && outcome.Running && outcome.Before.LockAspectRatio != outcome.After.LockAspectRatio {
		if aspectLockStarting {
			a.display.aspectLockStarting[key] = &outcome.After.LockAspectRatio
		} else {
			nativeAspectLock = a.nativeAspectLockedLocked(key, cur.Directory, "running", 0, time.Now())
		}
	}
	a.mu.Unlock()
	activeAspectLocks := a.syncAspectLockTargets()
	clientSnapActive := activeAspectLocks[key]
	a.mu.Lock()
	if diffs := pendingVMSettingsChanges(outcome, opts, nativeAspectLock, aspectLockStarting, clientSnapActive); len(diffs) > 0 {
		a.vm.setPendingChanges(key, mergePendingChanges(a.vm.pendingChanges[key], diffs))
	}
	pendingCount := len(a.vm.pendingChanges[key])
	a.mu.Unlock()
	a.wakePoll()
	a.recordVMSettingsApplied(key, opts.Name, pendingCount)
	a.emitVMLog(opts.Name, "Updated VM settings for "+opts.Name)
	a.emitStateChanged()
	return nil
}

func validateManagedNetworkExtraArgs(curMode, curExtra, nextExtra string) error {
	nextMode := reims.NetworkMode(false, nextExtra)
	if nextMode == "custom" || ((nextMode == "bridge" || nextMode == "proxy") && nextMode != curMode) {
		return networkmsg.Error("parameters_managed", nil)
	}
	if curMode == "bridge" && (!sameSocketPath(reims.PacketBridgeSocket(nextExtra), reims.PacketBridgeSocket(curExtra)) ||
		reims.PacketBridgePort(nextExtra) != reims.PacketBridgePort(curExtra)) {
		return networkmsg.Error("parameters_managed", nil)
	}
	if curMode == "proxy" && !sameSocketPath(reims.ProxyBridgeSocket(nextExtra), reims.ProxyBridgeSocket(curExtra)) {
		return networkmsg.Error("parameters_managed", nil)
	}
	return nil
}

func pendingVMSettingsChanges(outcome macosdriver.SettingsOutcome, opts reims.SetOpts, nativeAspectLock, aspectLockStarting, clientSnapActive bool) []PendingChange {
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
	if !aspectLockStarting && (opts.LockAspectRatio != nil || before.LockAspectRatio != after.LockAspectRatio) {
		switch {
		case nativeAspectLock:
			out = append(out, newPendingAspectLock(after.LockAspectRatio))
		case clientSnapActive:
			out = append(out, PendingChange{Field: "lock_aspect_ratio", From: "false", To: "false"})
		default:
			out = append(out, PendingChange{Field: "lock_aspect_ratio", From: "false", To: strconv.FormatBool(after.LockAspectRatio)})
		}
	}
	return out
}

func newPendingAspectLock(enabled bool) PendingChange {
	return PendingChange{Field: "lock_aspect_ratio", From: "true", To: strconv.FormatBool(enabled)}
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
	transition := a.vm.transitions[vmKey(name)]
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
		liveCheck := result.Running || reims.HasSuspendState(d.Directory)
		if liveCheck {
			sock := reims.ProxyBridgeSocket(d.ExtraArgs)
			transportOK = sock != "" && (record.SocketPath == "" || sameSocketPath(sock, record.SocketPath))
			if err := requireExistingUnixNetwork(d); err != nil {
				transportOK = false
				result.Notes = append(result.Notes, networkmsg.Summary(err, a.locale()))
			}
		}
		result.Ready, result.Notes = a.evaluateProxyNetworkStatus(d.Name, d.Directory, result.Running, transition == "", transportOK, result.Ready, result.Notes)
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
		if err := a.validateProxyModeSwitch(name); err != nil {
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
	transition := a.vm.transitions[vmKey(name)]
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
	a.recordVMNetworkChanged(vmKey(name), name, mode, selected.Name)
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

// 运行中只重开转发通道，设备参数保持不变。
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

// 单台网络事务只记录声明式意图并保持用户额外参数纯净；桥接参数在启动时通过参数账本注入。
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
