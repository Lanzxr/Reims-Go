package app

import (
	"context"
	"errors"
	"io"
	"maps"
	"time"

	"github.com/Nwflower/reims-go/internal/control"
	"github.com/Nwflower/reims-go/internal/dataroot"
	"github.com/Nwflower/reims-go/internal/driver"
	"github.com/Nwflower/reims-go/internal/host"
	vmlifecycle "github.com/Nwflower/reims-go/internal/lifecycle"
	"github.com/Nwflower/reims-go/internal/plugin"
	"github.com/Nwflower/reims-go/internal/plugin/builtin"
	hostsvc "github.com/Nwflower/reims-go/internal/service/host"
	vmsvc "github.com/Nwflower/reims-go/internal/service/vm"
	"github.com/Nwflower/reims-go/internal/vmstart"
)

func (a *App) emitVMLogForDriver(driverID, name, line string) {
	a.emitLog(vmKeyForDriver(driverID, name), line)
}

func (a *App) startHookPayload(_ context.Context, d driver.Driver, vm driver.VMInfo, base plugin.BeforeStartPayload) (plugin.BeforeStartPayload, error) {
	if d.ID() != builtin.IDDriverReimsMacOS {
		return base, nil
	}
	prep, err := a.prep(vm.Name)
	if err != nil {
		return base, err
	}
	caps := prep.Runtime.Manifest.EffectiveCapabilities()
	rep := host.Inspect(a.currentDataRoot())
	base.RuntimeKind = prep.Runtime.Manifest.EffectiveKind()
	base.RuntimeCaps = caps
	base.HostFacts = buildHostFacts(rep, caps)
	return base, nil
}

func (a *App) currentDataRoot() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cfg.DataRoot
}

func (a *App) evaluateOptimizations(rep host.Report) []host.Optimization {
	a.mu.Lock()
	router := a.driverRouter
	a.mu.Unlock()
	var drivers []driver.Driver
	if router != nil {
		drivers = router.Drivers()
	}
	return hostsvc.EvaluateOptimizations(context.Background(), rep, drivers)
}

func (a *App) resolveVMInfo(driverID, name string) (driver.VMInfo, error) {
	return a.resolveVMInfoContext(context.Background(), driverID, name)
}

func (a *App) resolveVMInfoContext(ctx context.Context, driverID, name string) (driver.VMInfo, error) {
	svc, err := a.requireLifecycleService()
	if err != nil {
		return driver.VMInfo{}, err
	}
	_, vm, err := svc.Resolve(ctx, driverID, name)
	return vm, err
}

func (a *App) GetVMInfo(driverID, name string) (driver.VMInfo, error) {
	svc, err := a.requireLifecycleService()
	if err != nil {
		return driver.VMInfo{}, err
	}
	d, vm, err := svc.Resolve(a.baseCtx(), driverID, name)
	if err != nil {
		return driver.VMInfo{}, err
	}
	if schema := d.SettingsSchema(); schema != nil {
		vm.DriverData = maps.Clone(vm.DriverData)
		for key, prop := range schema.Properties {
			if prop.Secret {
				delete(vm.DriverData, key)
			}
		}
	}
	return vm, nil
}

func (a *App) StartVM(driverID, name string) error {
	return a.startVMGuarded(driverID, name, nil)
}

func (a *App) startVMGuarded(driverID, name string, guard *controlResumeGuard) error {
	return a.startVMWithMode(driverID, name, false, guard)
}

func (a *App) startVMWithMode(driverID, name string, headless bool, guard *controlResumeGuard) error {
	if err := a.verifyControlResumeGuard(guard); err != nil {
		return err
	}
	release, err := a.beginVMStart()
	if err != nil {
		return err
	}
	defer release()
	if err := a.verifyControlResumeGuard(guard); err != nil {
		return err
	}
	svc, err := a.requireLifecycleService()
	if err != nil {
		return err
	}
	_, vm, err := svc.Resolve(context.Background(), driverID, name)
	if err != nil {
		return err
	}
	if guard != nil {
		if (guard.vmRef.Name != "" && vm.Ref() != guard.vmRef) || (guard.vmDir != "" && !dataroot.SamePath(vm.Directory, guard.vmDir)) {
			return control.ErrHostNotReady
		}
		if err := a.verifyControlResumeGuard(guard); err != nil {
			return err
		}
	}
	if vm.State == "suspended" {
		return a.resumeVMWithMode(vm.DriverID, vm.Name, headless, guard)
	}
	return a.withComputerUseVM(context.Background(), vm.Directory, func(ctx context.Context) error {
		if err := a.verifyControlResumeGuard(guard); err != nil {
			return err
		}
		if headless {
			ctx = vmstart.WithHeadless(ctx)
		}
		return a.startResolvedVMLocked(ctx, svc, vm)
	})
}

func (a *App) startColdRebootVM(watchCtx context.Context, watcherID uint64, name string, headless bool) (bool, error) {
	return a.startWatchedVM(watchCtx, watcherID, driver.NewVMRef(driver.BuiltinReimsMacOSDriverID, name), false, headless)
}

// Check watcher ownership under the VM operation lock so a queued restart
// cannot undo an explicit stop or deletion.
func (a *App) startWatchedVM(watchCtx context.Context, watcherID uint64, ref driver.VMRef, install, headless bool) (bool, error) {
	release, err := a.beginVMStart()
	if err != nil {
		return false, err
	}
	defer release()
	svc, err := a.requireLifecycleService()
	if err != nil {
		return false, err
	}
	_, vm, err := svc.Resolve(watchCtx, ref.DriverID, ref.Name)
	if err != nil {
		return false, err
	}
	started := false
	err = a.withComputerUseVM(watchCtx, vm.Directory, func(context.Context) error {
		key := vm.Ref().Key()
		a.mu.Lock()
		watcher, watching := a.vm.rebootWatchers[key]
		if install {
			watcher, watching = a.vm.installSupervisors[key]
		}
		transition := a.vm.transitions[key]
		valid := watchCtx.Err() == nil && watching && watcher.id == watcherID && a.vm.stoppingVMs[key] == 0 &&
			transition != "stopping" && transition != "suspending"
		a.mu.Unlock()
		if !valid {
			return nil
		}
		// Starting a new watcher can cancel the old watch context.
		startCtx := context.Background()
		if headless {
			startCtx = vmstart.WithHeadless(startCtx)
		}
		if err := a.startResolvedVMLocked(startCtx, svc, vm); err != nil {
			return err
		}
		started = true
		return nil
	})
	return started, err
}

func (a *App) startResolvedVMLocked(ctx context.Context, svc interface {
	Start(context.Context, driver.VMRef, io.Writer, io.Writer) (driver.StartResult, error)
}, vm driver.VMInfo) error {
	if svc == nil {
		return errors.New("driver lifecycle is not initialized")
	}
	ref := vm.Ref()
	key := ref.Key()
	detail := vm
	a.mu.Lock()
	a.vm.setTransition(key, "starting")
	delete(a.vm.pendingChanges, key)
	a.mu.Unlock()
	a.resetVMActivityBootWarnings(key)
	a.recordVMActivity(VMActivityEvent{
		VMKey:    key,
		Level:    "info",
		Category: "lifecycle",
		Code:     "start_requested",
		TitleKey: "vmActivityStartRequested",
		Params:   map[string]string{"name": ref.Name},
	})
	a.emitStateChanged()
	startAt := time.Now()
	if ref.DriverID == driver.BuiltinReimsMacOSDriverID {
		rep := host.Inspect(a.currentDataRoot())
		a.emitStartSummary(ref.Name, detail, rep, "")
	}
	w := vmstart.LineWriter(func(line string) { a.emitVMLogForDriver(ref.DriverID, ref.Name, line) })
	a.emitVMLogForDriver(ref.DriverID, ref.Name, "Starting "+ref.Name+"...")
	if ref.DriverID == driver.BuiltinReimsMacOSDriverID {
		a.beginAspectLockLaunch(key)
	}
	result, err := svc.Start(ctx, ref, w, w)
	if ref.DriverID == driver.BuiltinReimsMacOSDriverID {
		a.finishAspectLockLaunch(key, result, err)
	}
	if err != nil {
		a.mu.Lock()
		delete(a.vm.transitions, key)
		a.mu.Unlock()
		a.recordVMActivity(VMActivityEvent{
			VMKey:     key,
			Level:     "error",
			Category:  "lifecycle",
			Code:      "start_failed",
			TitleKey:  "vmActivityStartFailed",
			DetailKey: "vmActivityStartFailedDetail",
			Params:    map[string]string{"name": ref.Name, "error": err.Error()},
			Actions:   []string{"export_diagnostics"},
		})
		a.emitVMLogForDriver(ref.DriverID, ref.Name, "Start error: "+err.Error())
		a.emitStateChanged()
		return err
	}
	if ref.DriverID == driver.BuiltinReimsMacOSDriverID {
		for _, addr := range vmsvc.ColdRebootQMPAddrs(result) {
			a.watchWin10ColdRebootWithMode(ref.Name, addr, vmstart.Headless(ctx))
		}
		a.startVMMonitor(ref.Name, detail, startAt)
	}
	if _, ok := a.driverFor(detail).(driver.InstallSupervisor); ok {
		a.ensureInstallSupervisorWithMode(detail, vmstart.Headless(ctx))
	}
	a.wakePoll()
	if a.hasActiveAgentSession(key) {
		go a.refreshActiveAgentSessionAfterStart(key)
	}
	a.emitStateChanged()
	return nil
}

func (a *App) StopVM(driverID, name string, force bool) error {
	return a.stopVM(context.Background(), driverID, name, force)
}

func (a *App) stopVM(ctx context.Context, driverID, name string, force bool) error {
	svc, err := a.requireLifecycleService()
	if err != nil {
		return err
	}
	return a.stopVMWithService(ctx, svc, driverID, name, force)
}

func (a *App) stopVMWithService(ctx context.Context, svc *vmlifecycle.Service, driverID, name string, force bool) error {
	_, vm, err := svc.Resolve(ctx, driverID, name)
	if err != nil {
		return err
	}
	return a.withComputerUseVM(ctx, vm.Directory, func(operationCtx context.Context) error {
		ref := vm.Ref()
		key := ref.Key()
		a.cancelInstallSupervisor(key)
		a.mu.Lock()
		if a.vm.stoppingVMs == nil {
			a.vm.stoppingVMs = make(map[string]int)
		}
		a.vm.stoppingVMs[key]++
		a.vm.setTransition(key, "stopping")
		a.mu.Unlock()
		defer func() {
			a.mu.Lock()
			a.vm.stoppingVMs[key]--
			if a.vm.stoppingVMs[key] == 0 {
				delete(a.vm.stoppingVMs, key)
			}
			a.mu.Unlock()
		}()
		a.emitStateChanged()
		w := vmstart.LineWriter(func(line string) { a.emitVMLogForDriver(ref.DriverID, ref.Name, line) })
		if err := svc.Stop(operationCtx, ref, force, w, w); err != nil {
			a.mu.Lock()
			delete(a.vm.transitions, key)
			a.mu.Unlock()
			a.emitStateChanged()
			return err
		}
		if ref.DriverID == driver.BuiltinReimsMacOSDriverID {
			a.cancelRebootWatcher(ref.Name)
			a.stopVMMonitor(ref.Name)
			a.stopPacketBridge(ref.Name)
			a.stopProxyBridge(ref.Name)
			a.syncAspectLockTargets()
		}
		a.mu.Lock()
		delete(a.vm.pendingChanges, key)
		a.mu.Unlock()
		a.wakePoll()
		a.emitStateChanged()
		return nil
	})
}
func (a *App) EjectInstaller(driverID, name string) error {
	svc, err := a.requireLifecycleService()
	if err != nil {
		return err
	}
	vm, err := a.resolveVMInfo(driverID, name)
	if err != nil {
		return err
	}
	err = a.withComputerUseVM(context.Background(), vm.Directory, func(ctx context.Context) error {
		_, actionErr := svc.InvokeAction(ctx, vm.Ref(), "eject", nil)
		return actionErr
	})
	if err == nil {
		a.wakePoll()
		a.emitStateChanged()
	}
	return err
}

func (a *App) ReadVMLogs(driverID, name string, serial bool) (string, error) {
	svc, err := a.requireLifecycleService()
	if err != nil {
		return "", err
	}
	return svc.ReadLogs(context.Background(), driver.VMRef{DriverID: driverID, Name: name}, serial)
}

func (a *App) RestartVM(driverID, name string) error {
	release, err := a.beginVMStart()
	if err != nil {
		return err
	}
	defer release()

	svc, err := a.requireLifecycleService()
	if err != nil {
		return err
	}
	_, vm, err := svc.Resolve(context.Background(), driverID, name)
	if err != nil {
		return err
	}
	ref := vm.Ref()
	if ref.DriverID != driver.BuiltinReimsMacOSDriverID {
		return a.withComputerUseVM(a.baseCtx(), vm.Directory, func(ctx context.Context) error {
			if err := a.stopVM(ctx, ref.DriverID, ref.Name, false); err != nil {
				return err
			}
			return a.startResolvedVMLocked(ctx, svc, vm)
		})
	}
	_, err = a.restartMacOSVM(a.baseCtx(), ref.Name)
	return err
}

func (a *App) DeleteVM(driverID, name string, keepFiles bool) error {
	return a.deleteVMContext(context.Background(), driverID, name, keepFiles)
}

func (a *App) deleteVMContext(ctx context.Context, driverID, name string, keepFiles bool) error {
	svc, err := a.requireLifecycleService()
	if err != nil {
		return err
	}
	d, vm, err := svc.ResolveForDelete(ctx, driverID, name)
	if err != nil {
		return err
	}
	ref := vm.Ref()
	removedVM := false
	err = a.withComputerUseVM(ctx, vm.Directory, func(opCtx context.Context) error {
		key := ref.Key()
		a.cancelInstallSupervisor(key)
		if vm.State != "running" && ref.DriverID == driver.BuiltinReimsMacOSDriverID {
			a.cancelRebootWatcher(ref.Name)
			a.stopVMMonitor(ref.Name)
			a.stopPacketBridge(ref.Name)
			a.stopProxyBridge(ref.Name)
		}
		w := vmstart.LineWriter(func(line string) { a.emitVMLogForDriver(ref.DriverID, ref.Name, line) })
		var deleteErr error
		if ref.DriverID == driver.BuiltinReimsMacOSDriverID {
			removed, delErr := a.deleteVMWithGuestTools(ref.Name, func() error {
				return svc.DeleteResolved(opCtx, d, vm, keepFiles, w, w)
			}, func() (bool, error) {
				vms, lerr := a.listVMsInternal(opCtx)
				if lerr != nil {
					return false, lerr
				}
				for _, item := range vms {
					if item.Name == ref.Name && driver.CanonicalDriverID(item.DriverID) == ref.DriverID {
						return true, nil
					}
				}
				return false, nil
			})
			if !removed {
				return delErr
			}
			deleteErr = delErr
		} else if err := svc.DeleteResolved(opCtx, d, vm, keepFiles, w, w); err != nil {
			return err
		}
		removedVM = true
		if ref.DriverID == driver.BuiltinReimsMacOSDriverID {
			a.cancelRebootWatcher(ref.Name)
			a.stopVMMonitor(ref.Name)
			a.stopPacketBridge(ref.Name)
			a.stopProxyBridge(ref.Name)
		}
		_ = a.StopAgentSession(ref.DriverID, ref.Name)
		a.obs.telemetryMu.Lock()
		delete(a.obs.vmTelemetry, key)
		a.obs.telemetryMu.Unlock()
		a.clearVMActivity(key)
		a.mu.Lock()
		delete(a.vm.pendingChanges, key)
		delete(a.vm.transitions, key)
		delete(a.vm.diskPaths, key)
		delete(a.vm.procSamples, key)
		gt := a.guestTools
		a.mu.Unlock()
		a.stateTable().Delete(ref)
		a.discardMaterializedSecretsForVM(key)
		if gt != nil {
			gt.UnregisterVM(key)
		}
		a.wakePoll()
		a.emitStateChanged()
		return deleteErr
	})
	if removedVM {
		if ref.DriverID == driver.BuiltinReimsMacOSDriverID {
			a.releaseVMTyping(ref.Name)
			a.releaseVMThumbnail(ref.Name)
		} else {
			a.releaseVMTypingForDriver(ref.DriverID, ref.Name)
			a.releaseVMThumbnailForDriver(ref.DriverID, ref.Name)
		}
	}
	return err
}
