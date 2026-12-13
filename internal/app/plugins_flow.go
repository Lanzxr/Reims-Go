package app

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Nwflower/reims-go/internal/downloader"
	"github.com/Nwflower/reims-go/internal/driver"
	"github.com/Nwflower/reims-go/internal/fetch"
	"github.com/Nwflower/reims-go/internal/guesttools"
	"github.com/Nwflower/reims-go/internal/host"
	"github.com/Nwflower/reims-go/internal/i18n"
	vmlifecycle "github.com/Nwflower/reims-go/internal/lifecycle"
	"github.com/Nwflower/reims-go/internal/macos/applevz"
	"github.com/Nwflower/reims-go/internal/macos/guest"
	"github.com/Nwflower/reims-go/internal/plugin"
	"github.com/Nwflower/reims-go/internal/plugin/builtin"
	rt "github.com/Nwflower/reims-go/internal/runtime"
	vmsvc "github.com/Nwflower/reims-go/internal/service/vm"
	"github.com/Nwflower/reims-go/internal/vmstart"
)

const pluginInitTimeout = 30 * time.Second

func (a *App) initPlugins() {
	a.shell.pluginLifecycleMu.Lock()
	defer a.shell.pluginLifecycleMu.Unlock()
	a.initPluginsLocked(nil)
}

func (a *App) initPluginsLocked(expectedRootGen *uint64) {
	// Plugins keep their state in the data folder. Before setup there is no
	// chosen folder, and a read-only folder must not be written; the app runs
	// without a plugin manager then (see startup).
	a.mu.Lock()
	if a.shell.shuttingDown || a.shell.migratingData || a.needsSetup || a.root.ReadOnly || a.cfg == nil {
		a.mu.Unlock()
		return
	}
	if expectedRootGen != nil && a.shell.dataRootGen != *expectedRootGen {
		a.mu.Unlock()
		return
	}
	dataRoot := a.cfg.DataRoot
	safeMode := a.shell.launch.SafeMode
	rootGen := a.shell.dataRootGen
	initLifeCtx, initCancel := context.WithCancel(a.baseCtx())
	a.shell.initCancel = initCancel
	a.mu.Unlock()

	var initMgr *plugin.Manager
	defer func() {
		a.mu.Lock()
		if a.shell.initPluginMgr == initMgr {
			a.shell.initPluginMgr = nil
		}
		a.shell.initCancel = nil
		a.mu.Unlock()
		initCancel()
	}()

	// Idempotent fallback for tests or embedders that construct a Manager directly;
	// normal startup already ran this as data layout v3 in dataroot.Open.
	if err := guest.MigrateFiles(dataRoot); err != nil {
		a.emitLog("plugin", "Could not migrate macOS guest state: "+err.Error())
		return
	}
	var mgr *plugin.Manager
	var drvRouter *driver.Router
	mgr, drvRouter, err := builtin.BootstrapKernel(builtin.KernelBootstrapOptions{
		DataRoot: dataRoot,
		// Pin DataRootFn to this generation's snapshot so an outgoing manager
		// can never read files from a newly published data folder.
		DataRootFn: func() string { return dataRoot },
		SafeMode:   safeMode,
		LocaleFn:   a.locale,
		Logger: func(source, line string) {
			a.emitLog(source, line)
		},
		HostHandlers: func(pluginID string) map[string]plugin.RPCRequestHandler {
			a.mu.Lock()
			current := a.pluginMgr
			a.mu.Unlock()
			if current == nil {
				current = mgr
			}
			return a.hostAPISvc().Handlers(current, pluginID)
		},
		OnSettingsChanged: func(pluginID, vmName string) {
			a.onPluginSettingsChanged(pluginID, vmName)
		},
		OnSidecarStopped: func(pluginID string) {
			// A plugin that held a key or a pointer button in a guest can no
			// longer release it, so the host lifts what it left down.
			a.releaseHeldForPlugin(pluginID)
		},
		VMInventories: guest.VMInventories(),
		Callbacks: builtin.HostCallbacks{
			GetConfig: a.runtimeConfig,
			Log: func(source, line string) {
				a.emitLog(source, line)
			},
			EnsureGuestTools: func() (*guesttools.Server, int, error) {
				srv, port, created, err := a.startGuestToolsServer()
				if err == nil && created {
					// A fresh server knows no VM tokens: at startup and when the
					// plugin is switched back on, re-register configured VMs.
					go a.registerVMsWithBridge(context.Background(), srv, port)
				}
				return srv, port, err
			},
			StopGuestTools: a.stopGuestTools,
			LoadAndRegisterGuestTools: func(srv *guesttools.Server, port int, dir, name string) (guesttools.VMConfig, error) {
				epoch := a.vmDeleteEpoch(name)
				// The start hook can receive a directory read before the VM was deleted.
				if epoch != 0 {
					vms, err := a.listVMsInternal(context.Background())
					if err != nil {
						return guesttools.VMConfig{}, err
					}
					if !slices.ContainsFunc(vms, func(vm driver.VMListItem) bool {
						return strings.EqualFold(vm.Name, name) && filepath.Clean(vm.Dir) == filepath.Clean(dir)
					}) {
						return guesttools.VMConfig{}, os.ErrNotExist
					}
				}
				return a.loadAndRegisterNetworkGuestTools(srv, port, dir, name, epoch)
			},
			OnIMEText: func(target host.IMETarget, text string) {
				go a.injectRemoteText(target.VMName, target.VMDir, text)
			},
			StartColdReboot: func(vmName, qmpAddr string) {
				a.watchWin10ColdReboot(vmName, qmpAddr)
			},
			CancelColdReboot: func(vmName string) {
				a.cancelRebootWatcher(vmName)
			},
			GuestToolsImg: func(vmName string) string {
				return a.guestToolsImagePath(vmName)
			},
			BuildGuestToolsImage: a.buildGuestToolsImage,
			OpenAppWindow:        a.openAppWindow,
			PrepareVMNetwork:     a.prepareManagedVMNetwork,
			RestorePacketBridges: func(ctx context.Context) func() {
				return a.startPacketBridgeRestore(ctx, func(ctx context.Context) {
					if a.dataRootUsable() {
						a.registerExistingPacketBridges(ctx)
					}
				})
			},
			StopPacketBridges: a.closePacketBridges,
			RestoreProxyBridges: func(ctx context.Context) func() {
				return a.startProxyBridgeRestore(ctx, func(ctx context.Context) {
					if a.dataRootUsable() {
						a.registerExistingProxyBridges(ctx)
					}
				})
			},
			StopProxyBridges: a.closeProxyBridges,
			OnInstallGuidesChanged: func() {
				a.emitStateChanged()
			},
			SyncInstallGuides: func() {
				a.wakePoll()
			},
		},
		RegisterGuest: guest.RegisterForHost,
	})
	if err != nil {
		a.emitLog("plugin", "Could not initialize plugin manager: "+err.Error())
		return
	}

	kindReg := rt.NewKindRegistry()

	// Drivers push the state of the VMs they host; the router merges the table
	// into what the drivers return. A spawned VM's exit wakes the poll at once.
	stateTable := driver.NewStateTable()
	drvRouter.SetStateTable(stateTable)
	mgr.Broker().SetVMStateHandler(func(_ string, rep plugin.ReportedVMState) error {
		if err := stateTable.Report(driver.ReportedStateFromPlugin(rep)); err != nil {
			return err
		}
		a.wakePoll()
		a.emitStateChanged()
		return nil
	})
	mgr.Broker().SetVMExitHandler(func(string, string) { a.wakePoll() })

	mgr.Broker().SetLogger(a.emitLog)
	mgr.Broker().SetNotifier(func(pluginID, title, body string) {
		a.emitLog("plugin:"+pluginID, title+": "+body)
	})

	// Sync runtime kinds, input filters, clipboard policies, and locales whenever registry state changes.
	mgr.Registry().OnChange(func() {
		active := map[string]bool{}
		for id := range mgr.Registry().GuestDrivers() {
			active[id] = true
		}
		stateTable.PruneDrivers(active)
		a.syncRuntimeKinds(kindReg, mgr.Registry())
		a.syncInputFilters()
		a.syncClipboardPolicies()
		a.syncLocales()
		a.stopAgentSessionsForInactivePlugins(mgr)
		a.wakePoll()
		a.emitStateChanged()
	})

	reconcileCtx, reconcileCancel := context.WithTimeout(initLifeCtx, pluginInitTimeout)
	defer reconcileCancel()

	a.mu.Lock()
	if reason := a.pluginInitAbortReasonLocked(rootGen, reconcileCtx.Err()); reason != "" {
		a.mu.Unlock()
		a.emitLog("plugin", "Plugin initialization aborted before reconcile ("+reason+")")
		mgr.Close()
		return
	}
	initMgr = mgr
	a.shell.initPluginMgr = mgr
	a.mu.Unlock()

	// Reconcile drivers/plugins BEFORE publishing pluginMgr and lifecycleSvc
	// so external requests never observe a half-reconciled generation.
	mgr.Registry().Reconcile(reconcileCtx)

	a.mu.Lock()
	if reason := a.pluginInitAbortReasonLocked(rootGen, reconcileCtx.Err()); reason != "" {
		a.mu.Unlock()
		a.emitLog("plugin", "Plugin initialization aborted after reconcile ("+reason+")")
		mgr.Close()
		return
	}
	a.pluginMgr = mgr
	a.driverRouter = drvRouter
	a.vmStateTable = stateTable
	a.lifecycleSvc = vmlifecycle.New(mgr.Registry(), drvRouter, a.startHookPayload)
	a.shell.runtimeKinds = kindReg
	a.bumpControlGenLocked()
	a.shell.pluginsReloading = false
	a.mu.Unlock()

	fetch.SetDefaultDownloader(a.activeDownloader)

	restoreCtx, restoreCancel := context.WithTimeout(initLifeCtx, pluginInitTimeout)
	if err := a.restoreComputerUseOwnedVMs(restoreCtx); err != nil {
		a.emitLog("plugin", "Could not restore temporary computer-use VM ownership: "+err.Error())
	}
	restoreCancel()

	a.mu.Lock()
	abortedReason := a.pluginInitAbortReasonLocked(rootGen, initLifeCtx.Err())
	if abortedReason == "" && a.pluginMgr != mgr {
		abortedReason = "superseded"
	}
	a.mu.Unlock()
	if abortedReason != "" {
		a.emitLog("plugin", "Plugin post-init skipped ("+abortedReason+")")
		return
	}
	mgr.MarkBootComplete()
	a.syncInputFilters()
	a.syncClipboardPolicies()
	a.syncLocales()
	a.startPluginControlServer()
}

func (a *App) pluginInitAbortReasonLocked(rootGen uint64, ctxErr error) string {
	switch {
	case a.shell.shuttingDown:
		return "shutting_down"
	case a.shell.migratingData:
		return "migrating"
	case a.needsSetup:
		return "setup_required"
	case a.root.ReadOnly:
		return "read_only"
	case a.shell.dataRootGen != rootGen:
		return "data_root_changed"
	case ctxErr != nil:
		return ctxErr.Error()
	default:
		return ""
	}
}

// activeDownloader returns the highest-priority active downloader plugin provider,
// or nil when all downloader plugins are disabled.
func (a *App) activeDownloader() downloader.Provider {
	a.mu.Lock()
	mgr := a.pluginMgr
	a.mu.Unlock()
	if mgr == nil {
		return nil
	}
	_, prov, ok := mgr.Registry().ActiveDownloader()
	if !ok {
		return nil
	}
	return prov
}

func (a *App) shutdownPlugins() {
	a.shell.pluginLifecycleMu.Lock()
	defer a.shell.pluginLifecycleMu.Unlock()
	a.shutdownPluginsLocked()
}

func (a *App) shutdownPluginsLocked() {
	fetch.SetDefaultDownloader(nil)
	a.mu.Lock()
	mgr := a.pluginMgr
	a.pluginMgr = nil
	a.shell.pluginMarket = nil
	a.lifecycleSvc = nil
	a.driverRouter = nil
	a.vmStateTable = nil
	a.shell.runtimeKinds = nil
	a.bumpControlGenLocked()
	a.mu.Unlock()
	// Wipe in-memory ephemeral and protected-phase grants and dismiss any
	// pending confirmation dialogs belonging to the outgoing plugin generation
	// so neither orphaned grants nor late dialog resolutions leak across reload.
	a.sessions.mu.Lock()
	a.sessions.ephemeralVMAccess = nil
	a.sessions.mu.Unlock()
	a.cancelPendingConfirmations()
	i18n.SetPluginCatalogs(nil)
	if mgr != nil {
		mgr.Close()
	}
}

// reloadPlugins tears down the existing Plugin Manager (if running) and
// re-initializes plugins and language packs against the current a.cfg.DataRoot.
// Must never be called while holding App.mu, configMu, selectionMu, or OS file locks.
func (a *App) reloadPlugins() {
	a.shell.pluginLifecycleMu.Lock()
	defer a.shell.pluginLifecycleMu.Unlock()

	a.mu.Lock()
	if a.shell.shuttingDown {
		a.mu.Unlock()
		return
	}
	hadPlugins := a.pluginMgr != nil
	hasCtx := a.ctx != nil
	ib := a.shell.imeBridge
	a.shell.imeBridge = nil
	reloadRootGen := a.shell.dataRootGen
	a.shell.pluginsReloading = true
	a.bumpControlGenLocked()
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		// Only release the reload fence if no newer data-root publication has
		// already superseded this generation and is queued behind pluginLifecycleMu.
		if a.shell.dataRootGen == reloadRootGen {
			a.shell.pluginsReloading = false
		}
		a.mu.Unlock()
	}()
	if ib != nil {
		ib.Close()
	}
	if !hadPlugins && !hasCtx {
		// Headless unit test without initialized app runtime: load static locale packs only.
		a.mu.Lock()
		dr := ""
		if a.cfg != nil {
			dr = a.cfg.DataRoot
		}
		a.mu.Unlock()
		plugin.LoadStaticLocalePacks(dr)
		return
	}
	a.shutdownPluginsLocked()
	a.initPluginsLocked(&reloadRootGen)
}

func (a *App) syncLocales() {
	a.mu.Lock()
	mgr := a.pluginMgr
	a.mu.Unlock()
	if mgr == nil {
		i18n.SetPluginCatalogs(nil)
		return
	}
	uiPacks, backendPacks := mgr.ResolvedLocalePacks()
	if len(uiPacks) > 0 {
		if backendPacks == nil {
			backendPacks = make(map[i18n.Locale]i18n.PluginCatalog)
		}
		for _, up := range uiPacks {
			if !up.HasUIMessages {
				continue
			}
			loc := i18n.Locale(up.Locale)
			if _, exists := backendPacks[loc]; !exists {
				backendPacks[loc] = i18n.PluginCatalog{
					Fallback: i18n.Locale(up.Fallback),
				}
			}
		}
	}
	i18n.SetPluginCatalogs(backendPacks)
	go mgr.NotifyLocaleChanged(mgr.CurrentLocale())
}

func (a *App) syncRuntimeKinds(kr *rt.KindRegistry, reg *plugin.Registry) {
	if kr == nil || reg == nil {
		return
	}
	contribs := reg.RuntimeKinds()
	activeOwners := make(map[string]map[string]bool, len(contribs))
	for _, rk := range contribs {
		if activeOwners[rk.Kind] == nil {
			activeOwners[rk.Kind] = make(map[string]bool)
		}
		activeOwners[rk.Kind][rk.PluginID] = true
	}
	for _, existing := range kr.List() {
		if !existing.Builtin && !activeOwners[existing.Kind][existing.PluginID] {
			kr.Unregister(existing.Kind, existing.PluginID)
		}
	}
	for _, rk := range contribs {
		if err := kr.Register(rt.KindSpec{
			Kind:              rk.Kind,
			Name:              rk.Name,
			NameZh:            rk.Name.ZhCN,
			NameEn:            rk.Name.EnUS,
			RequiredFiles:     rk.RequiredFiles,
			DefaultAPIVersion: rk.DefaultAPIVer,
			ControlExecutable: rk.ControlExecutable,
			UtilityExecutable: rk.UtilityExecutable,
			ControlQemuEnv:    rk.ControlQemuEnv,
			PluginID:          rk.PluginID,
		}); err != nil {
			a.emitLog("plugin", "Runtime kind registration skipped ("+rk.Kind+"): "+err.Error())
		}
	}
	rt.SetDefaultKindRegistry(kr)
}

func (a *App) getInputService() *host.InputService {
	a.mu.Lock()
	if a.display.inputShuttingDown {
		a.mu.Unlock()
		return nil
	}
	mgr := a.pluginMgr
	a.mu.Unlock()
	if mgr == nil {
		return nil
	}
	raw, ok := mgr.Registry().LookupService(builtin.ServiceHostInput)
	if !ok {
		return nil
	}
	svc, _ := raw.(*host.InputService)
	return svc
}

func (a *App) syncInputFilters() {
	a.mu.Lock()
	mgr := a.pluginMgr
	a.mu.Unlock()
	if mgr == nil {
		return
	}
	svc := a.getInputService()
	if svc == nil {
		return
	}
	contribs := mgr.Registry().InputFilters()
	var rules []host.InputFilterRule
	for _, flt := range contribs {
		if flt.Event != "mouse_wheel" {
			continue
		}
		settingKey := flt.SettingKey
		if settingKey == "" {
			settingKey = "enabled"
		}
		vmNames := mgr.ActiveVMNamesWithSetting(flt.PluginID, settingKey)
		if len(vmNames) == 0 {
			continue
		}
		for _, vmKey := range vmNames {
			ref, ok := driver.ParseVMRef(vmKey)
			if !ok {
				ref = driver.NewVMRef("", vmKey)
			}
			vmName := ref.Name
			vals := mgr.GetSettings(flt.PluginID, vmKey, false)
			vert := true
			if flt.VertKey != "" {
				if v, ok := vals[flt.VertKey].(bool); ok {
					vert = v
				}
			}
			horiz := false
			if flt.HorizKey != "" {
				if h, ok := vals[flt.HorizKey].(bool); ok {
					horiz = h
				}
			}
			if !vert && !horiz {
				continue
			}
			axis := flt.Axis
			if flt.VertKey != "" || flt.HorizKey != "" {
				// Explicit per-axis booleans govern; clear Axis so vertical=false is respected.
				axis = ""
			}
			rules = append(rules, host.InputFilterRule{
				ID:         flt.ID + ":" + ref.Key(),
				PluginID:   flt.PluginID,
				Event:      flt.Event,
				Axis:       axis,
				Transform:  flt.Transform,
				Scope:      flt.Scope,
				VMNames:    map[string]bool{vmName: true},
				Vertical:   vert,
				Horizontal: horiz,
			})
		}
	}
	svc.SetFilterRules(rules)
}

func (a *App) syncClipboardPolicies() {
	a.mu.Lock()
	mgr := a.pluginMgr
	gt := a.guestTools
	a.mu.Unlock()
	if mgr == nil || gt == nil {
		return
	}
	if !mgr.Registry().IsActive(builtin.IDClipboard) {
		return
	}
	globalVals := mgr.GetSettings(builtin.IDClipboard, "", false)
	gt.SetGlobalClipboardPolicy(clipboardPolicyFromMap(globalVals))
}

func (a *App) normalizeVMKey(vmRef string) string {
	vmRef = strings.TrimSpace(vmRef)
	if vmRef == "" {
		return ""
	}
	if vm, err := a.resolveComputerUseVMInfo(vmRef); err == nil {
		return vm.Ref().Key()
	}
	return driver.NormalizeVMKey(vmRef)
}

func (a *App) onPluginSettingsChanged(pluginID, vmName string) {
	a.syncInputFilters()
	if pluginID == builtin.IDClipboard {
		a.syncClipboardPolicies()
	}
	if pluginID == builtin.IDProxyBridge {
		a.syncProxyBridges(vmName)
	}
	if vmName != "" && pluginID != "" {
		a.mu.Lock()
		mgr := a.pluginMgr
		a.mu.Unlock()
		if mgr != nil {
			vmKey := a.normalizeVMKey(vmName)
			if a.hasActiveAgentSessionOwnedBy(vmKey, pluginID) && !a.computerUseVMAccessEnabled(mgr, pluginID, vmKey) {
				a.handlePluginPermissionDeniedForVM(mgr, pluginID, vmKey, "", "permission_denied")
			}
		}
	}
	if pluginID == guest.ID && vmName == "" {
		a.mu.Lock()
		mgr := a.pluginMgr
		a.mu.Unlock()
		if mgr != nil {
			wantGuide := guest.SettingOn(mgr.GetSettings(guest.ID, "", false), guest.SettingInstallGuide)
			if wantGuide != a.installGuideEnabled() {
				a.reloadPlugins()
			}
		}
	}
	a.emitStateChanged()
}

func clipboardPolicyFromMap(vals map[string]any) guesttools.ClipboardPolicy {
	p := guesttools.DefaultClipboardPolicy()
	if v, ok := vals["enabled"].(bool); ok {
		p.Enabled = v
	}
	if v, ok := vals["direction"].(string); ok && v != "" {
		p.Direction = guesttools.ClipboardDirection(v)
	}
	if v, ok := vals["sync_images"].(bool); ok {
		p.SyncImages = v
	}
	switch v := vals["max_image_mb"].(type) {
	case float64:
		if v > 0 && !math.IsNaN(v) && !math.IsInf(v, 0) {
			mb := int(math.Round(v))
			if mb < 1 {
				mb = 1
			}
			if mb > 16 {
				mb = 16
			}
			p.MaxImageBytes = mb << 20
		}
	case int:
		if v > 0 {
			if v > 16 {
				v = 16
			}
			p.MaxImageBytes = v << 20
		}
	}
	if v, ok := vals["sync_files"].(bool); ok {
		p.SyncFiles = v
	}
	var fileMB float64
	switch v := vals["max_file_mb"].(type) {
	case int:
		fileMB = float64(v)
	case float64:
		fileMB = v
	}
	if fileMB > 0 && !math.IsInf(fileMB, 0) {
		p.MaxFileBytes = int(math.Round(min(max(fileMB, guesttools.MinClipboardMaxFileMB), guesttools.MaxClipboardMaxFileMB))) << 20
	}
	return p
}

func (a *App) ListDrivers() []driver.DriverSummary {
	a.mu.Lock()
	dr := a.driverRouter
	a.mu.Unlock()
	return a.desktopDriverSummaries(dr)
}

func (a *App) desktopDriverSummaries(router *driver.Router) []driver.DriverSummary {
	list := router.Summaries()
	if !guest.UsesAppleVirtualization() {
		return list
	}
	for i := range list {
		if list[i].ID == guest.AppleDriverID() {
			list[i].Builtin = true
			if st := a.nativeVirtualizationStatus(a.baseCtx()); st != nil && st.Ready {
				list[i].CreateSchema = applevz.RecommendedSchema(st.RecommendedCPUs, st.RecommendedMemoryMiB)
			}
			list[0], list[i] = list[i], list[0]
			break
		}
	}
	return list
}

func (a *App) nativeVirtualizationStatus(ctx context.Context) *host.AppleVirtualizationStatus {
	if !guest.UsesAppleVirtualization() {
		return nil
	}
	return a.shell.appleVZProbe.Check(ctx, applevz.RunnerFile, guest.ProbeAppleVirtualization)
}

func (a *App) CreateVMWithDriver(req driver.CreateRequest) error {
	ctx, release, err := a.beginVMCreate()
	if err != nil {
		return err
	}
	defer release()
	a.mu.Lock()
	dr := a.driverRouter
	mgr := a.pluginMgr
	a.mu.Unlock()
	var reg *plugin.Registry
	if mgr != nil {
		reg = mgr.Registry()
	}
	_, err = vmsvc.CreateWithDriver(ctx, reg, dr, nil, req, vmsvc.CreateOptions{
		RunCreate: func(ctx context.Context, drv driver.Driver, req driver.CreateRequest) error {
			w := vmstart.LineWriter(func(line string) { a.emitVMLogForDriver(drv.ID(), req.Name, line) })
			if drv.ID() == guest.AppleDriverID() {
				return a.restoreAppleVM(ctx, dr, drv, req, w)
			}
			return drv.Create(ctx, req, w, w)
		},
	})
	if err != nil {
		return err
	}
	a.wakePoll()
	a.emitStateChanged()
	return nil
}

func (a *App) restoreAppleVM(ctx context.Context, router *driver.Router, drv driver.Driver, req driver.CreateRequest, w vmstart.LineWriter) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	a.selectionMu.Lock()
	a.mu.Lock()
	stillCurrent := a.driverRouter == router && !a.shell.allowQuit && a.shell.quitMode == ""
	a.mu.Unlock()
	if !stillCurrent {
		a.selectionMu.Unlock()
		return errors.New("virtual machine restore could not start because the workspace changed")
	}
	a.ensureTaskEmitter()
	id := a.tasks.mgr.start("vm-restore", req.Name, driver.NewVMRef(drv.ID(), req.Name).Key(), cancel)
	a.selectionMu.Unlock()
	defer func() {
		a.wakePoll()
		a.emitStateChanged()
	}()
	err := drv.Create(ctx, req, w, w)
	a.tasks.mgr.finish(id, req.Name, err)
	return err
}
