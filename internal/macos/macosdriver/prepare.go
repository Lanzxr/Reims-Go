package macosdriver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/Nwflower/reims-go/internal/config"
	"github.com/Nwflower/reims-go/internal/driver"
	"github.com/Nwflower/reims-go/internal/host"
	"github.com/Nwflower/reims-go/internal/i18n"
	"github.com/Nwflower/reims-go/internal/macos/installer"
	"github.com/Nwflower/reims-go/internal/macos/opencore"
	"github.com/Nwflower/reims-go/internal/macos/reims"
	"github.com/Nwflower/reims-go/internal/macos/startprep"
	"github.com/Nwflower/reims-go/internal/plugin"
	"github.com/Nwflower/reims-go/internal/plugin/builtin"
	"github.com/Nwflower/reims-go/internal/qmp"
	rt "github.com/Nwflower/reims-go/internal/runtime"
	"github.com/Nwflower/reims-go/internal/vmstart"
)

const (
	keyOfflineHelper    = "reimshelp"
	keyProvisionDisk    = "reimsprov"
	keyKernelIrqchip    = "kernel-irqchip"
	keyNestedVirt       = "nested-virt"
	keyWin10ColdReboot  = "win10-cold-reboot"
	keyHostMemorySMBIOS = "host-memory-smbios"
)

func optionEnabled(fn func() bool) bool { return fn == nil || fn() }

func startLog(w io.Writer, line string) {
	if w != nil && strings.TrimSpace(line) != "" {
		_, _ = fmt.Fprintln(w, line)
	}
}

func (d *ReimsMacOSDriver) Start(ctx context.Context, req driver.StartRequest) (driver.StartResult, error) {
	return d.startWithHost(ctx, req, host.Inspect)
}

func (d *ReimsMacOSDriver) startWithHost(ctx context.Context, req driver.StartRequest, inspect func(string) host.Report) (driver.StartResult, error) {
	ref := driver.NewVMRef(req.Ref.DriverID, req.Ref.Name)
	if ref.DriverID != d.ID() || ref.Name == "" || d.opts.OwnerID == "" {
		return driver.StartResult{}, fmt.Errorf("invalid macOS start request for %s:%s", ref.DriverID, ref.Name)
	}
	stdout, stderr := req.Stdout, req.Stderr
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	c, active, err := d.startClient()
	if err != nil {
		return driver.StartResult{}, err
	}
	cur, release, err := startprep.LockVM(ctx, c, ref.Name)
	if err != nil {
		return driver.StartResult{}, err
	}
	defer release()
	cfg := d.getConfig()
	suspended, err := prepareColdStart(ctx, cur, cfg.TempDir(), stdout, stderr)
	if err != nil {
		return driver.StartResult{}, err
	}
	if suspended {
		var intentEnv []string
		for _, in := range req.Intents {
			for k, v := range in.Env {
				intentEnv = append(intentEnv, k+"="+v)
			}
		}
		return d.resumeLocked(ctx, c, active, cur, intentEnv, stdout, stderr, inspect)
	}
	if cur.State == "running" {
		return driver.StartResult{}, errors.New(i18n.T(cfg.Locale, "vm.already_running", ref.Name))
	}
	releaseDevices, err := c.PrepareDevices(ctx, cur)
	if err != nil {
		return driver.StartResult{}, err
	}
	defer releaseDevices()
	headless := vmstart.Headless(ctx)
	if headless && !c.SupportsStartHeadless() {
		return driver.StartResult{}, i18n.NewCodedError(c.Locale, "E_HEADLESS_UNSUPPORTED_RUNTIME", "err.headless.unsupported_runtime", nil, nil)
	}
	if d.opts.PrepareNetwork != nil {
		releaseNet, err := d.opts.PrepareNetwork(ctx, ref.Name, false)
		if err != nil {
			return driver.StartResult{}, err
		}
		if releaseNet != nil {
			defer releaseNet()
		}
	}
	rep := inspect(cfg.DataRoot)
	prep, err := startprep.New(cfg, func(line string) { startLog(stdout, line) })
	if err != nil {
		return driver.StartResult{}, err
	}
	prep.Client, prep.Runtime = c, active
	if err := prep.CheckWHPX(rep); err != nil {
		return driver.StartResult{}, err
	}
	if err := prep.CheckMemory(cur.Memory, rep); err != nil {
		return driver.StartResult{}, err
	}

	ledger, err := plugin.LoadArgLedger(cur.Directory)
	if err != nil {
		return driver.StartResult{}, fmt.Errorf("read start argument ledger: %w", err)
	}
	if d.opts.MigrateLedger != nil {
		d.opts.MigrateLedger(ledger)
	}
	baseArgs := startBaseArgs(cur.ExtraArgs, d.opts.ManagedByDesktop, req.ActivePlugins)
	userExtraArgs := plugin.UserExtraArgs(baseArgs, ledger)
	ownerIntent, consumeProvisionStaged, err := d.prepareStart(ctx, cfg, c, active, ref.Name, cur, rep, userExtraArgs, stdout)
	if err != nil {
		return driver.StartResult{}, err
	}
	intents := append(append([]plugin.StartIntent(nil), req.Intents...), ownerIntent)
	reconciled := plugin.ReconcileStartIntentsForDriver(baseArgs, ledger, req.ActivePlugins, d.opts.OwnerID, intents)
	reconciled.Changed = strings.TrimSpace(cur.ExtraArgs) != reconciled.ExtraArgs
	for _, warning := range reconciled.Warnings {
		startLog(stderr, "[plugin] "+warning)
	}
	c.Env = append(c.Env, reconciled.Env...)
	var nativeAspectLock bool
	if !headless {
		nativeAspectLock, err = PrepareColdStartDisplay(ctx, c, &cur, rep.Displays, vmstart.LineWriter(func(line string) { startLog(stdout, line) }))
		if err != nil {
			return driver.StartResult{}, err
		}
		if d.opts.ManagedByDesktop && active.Manifest.HasCapability("client-window-close") {
			c.Env = append(c.Env, vmstart.CloseRequestEnv(ref.Name)...)
		}
	}
	if reconciled.Changed {
		if err := c.Set(ctx, reims.SetOpts{Name: ref.Name, ExtraArgs: &reconciled.ExtraArgs}, io.Discard, io.Discard); err != nil {
			return driver.StartResult{}, fmt.Errorf("apply reconciled start arguments: %w", err)
		}
	}
	if err := plugin.SaveArgLedger(cur.Directory, ledger); err != nil {
		return driver.StartResult{}, fmt.Errorf("save start argument ledger: %w", err)
	}
	if cur.State == "stopped" {
		if err := vmstart.ClearNativeAspectLockRuntime(cur.Directory); err != nil {
			return driver.StartResult{}, fmt.Errorf("clear native aspect lock record: %w", err)
		}
	}
	if err := c.StartWithCompatOptions(ctx, ref.Name, reims.StartOpts{Headless: headless}, stdout, stderr, func(msg string) { startLog(stderr, msg) }); err != nil {
		return driver.StartResult{}, err
	}
	if nativeAspectLock {
		recordNativeAspectLock(cur.Directory, stderr)
	}
	if consumeProvisionStaged {
		installer.ClearProvisionStagedMarker(cur.Directory)
	}
	return driver.StartResult{PostStart: reconciled.PostStart, NativeWindowAspectLock: nativeAspectLock}, nil
}

func recordNativeAspectLock(vmDir string, stderr io.Writer) {
	pid, err := vmstart.ReadQEMUPID(vmDir)
	if errors.Is(err, os.ErrNotExist) {
		return // The desktop can bind the PID from the next VM list.
	}
	if err != nil {
		startLog(stderr, fmt.Sprintf("Warning: read QEMU PID for native aspect lock: %v", err))
		return
	}
	createdAt, ok := host.ProcessCreateTime(uint32(pid))
	if runtime.GOOS == "windows" && (!ok || createdAt == 0) {
		startLog(stderr, fmt.Sprintf("Warning: read creation time of QEMU process %d for native aspect lock", pid))
		return
	}
	if err := vmstart.SaveNativeAspectLockRuntime(vmDir, vmstart.NativeAspectLockRuntime{PID: pid, CreatedAt: createdAt}); err != nil {
		startLog(stderr, fmt.Sprintf("Warning: save native aspect lock record: %v", err))
	}
}

// PrepareColdStartDisplay applies the monitor's recommendation before deciding
// whether the guest needs a fixed display mode.
func PrepareColdStartDisplay(ctx context.Context, c *reims.Client, cur *reims.VMDetail, displays []host.DisplayInfo, log io.Writer) (bool, error) {
	if vmstart.PrimaryDisplayOnly(ctx) {
		const key = "REIMS_VGPU_WINDOW_SCREENS"
		screens, found := reims.ReadConfiguredEnv(cur.Directory, key)
		if !found {
			screens = os.Getenv(key)
		}
		displays = vmstart.DirectStartDisplays(displays, screens)
	}
	if cur.State == "stopped" && vmstart.SupportsAutoResolution(cur.Graphics) {
		resolution, _, enabled := vmstart.ResolveAutoResolution(cur.Directory, displays, cur.Borderless, c.DisplayFixedMode)
		if enabled && resolution != "" {
			if needsAutoResolutionSync(*cur, configuredResolution(*cur), resolution) {
				if err := c.Set(ctx, reims.SetOpts{Name: cur.Name, Resolution: resolution}, log, log); err != nil {
					return false, fmt.Errorf("apply automatic display resolution: %w", err)
				}
				startLog(log, fmt.Sprintf("Auto-adjusted display resolution to %s.", resolution))
			}
			cur.Resolution = resolution
		}
	}
	if c.DisplayFixedMode && vmstart.UsesFixedGuestMode(cur.Directory, displays, cur.Borderless, cur.Resolution) {
		c.Env = append(c.Env, "REIMS_VGPU_WINDOW_FIXED_MODE=1")
	}
	return prepareWindowAspectLock(c, *cur), nil
}

func prepareWindowAspectLock(c *reims.Client, vm reims.VMDetail) bool {
	if !c.WindowAspectLock || !vmstart.SupportsAspectLock(vm.Graphics) {
		return false
	}
	const key = vmstart.WindowAspectLockEnv
	if vmstart.ReadVMDisplay(vm.Directory).LockAspectRatio {
		c.Env = append(c.Env, key+"=1")
	}
	// reims-ctl applies the VM's extra_env over the inherited process environment.
	value, configured := reims.ReadConfiguredEnv(vm.Directory, key)
	if !configured {
		for i := len(c.Env) - 1; i >= 0; i-- {
			name, v, _ := strings.Cut(c.Env[i], "=")
			if strings.EqualFold(name, key) {
				value = v
				break
			}
		}
	}
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func prepareColdStart(ctx context.Context, cur reims.VMDetail, tmpDir string, stdout, stderr io.Writer) (bool, error) {
	if cur.State != "stopped" {
		return false, nil
	}
	suspended, err := reims.InspectSuspendState(cur.Directory)
	if err != nil || suspended {
		return suspended, err
	}
	err = startprep.CleanStaleSuspendBeforeStart(ctx, cur.Directory, cur.Name, tmpDir,
		func(line string) { startLog(stdout, line) },
		func(line string) { startLog(stderr, line) })
	if errors.Is(err, reims.ErrSuspendStatePresent) {
		return true, nil
	}
	return false, err
}

func (d *ReimsMacOSDriver) prepareStart(ctx context.Context, cfg config.Config, c *reims.Client, active rt.Installed, name string, cur reims.VMDetail, rep host.Report, userExtraArgs string, log io.Writer) (plugin.StartIntent, bool, error) {
	in := plugin.StartIntent{PluginID: d.opts.OwnerID}
	consumeProvisionStaged, err := d.prepareOfflineHelper(ctx, cfg, active, cur, &in)
	if err != nil {
		return in, false, err
	}
	if err := d.prepareRecoveryBoot(ctx, cfg, active, c, name, cur.Directory, log); err != nil {
		return in, false, err
	}
	if err := d.prepareGuestLang(ctx, cfg, active, cur.Directory); err != nil {
		return in, false, err
	}
	if reims.HasGuestToolsArgs(cur.ExtraArgs) && d.opts.PrepareGuestToolsImage != nil {
		if err := d.opts.PrepareGuestToolsImage(name, cur.Directory); err != nil {
			return in, false, fmt.Errorf("build Guest Tools disk image: %w", err)
		}
	}
	d.prepareWHPXFallback(cfg, active, cur, rep, &in)
	if err := d.prepareColdReboot(cfg, name, cur.Directory, rep, &in); err != nil {
		return in, false, err
	}
	AppendNestedVirtIntent(&in, cfg.Locale, cur.Directory, userExtraArgs, rep)
	d.prepareHostMemorySMBIOS(cfg, rep, userExtraArgs, func() bool {
		return reims.ProbeQEMUSupportsSMBIOSMemoryType(active.QemuPath(), c.Env)
	}, &in)
	return in, consumeProvisionStaged, nil
}

func (d *ReimsMacOSDriver) prepareOfflineHelper(ctx context.Context, cfg config.Config, active rt.Installed, cur reims.VMDetail, in *plugin.StartIntent) (bool, error) {
	// Per-VM REIMSPROV disk stays attached while installer, active recovery mode,
	// or a freshly staged pre-boot provisioning marker is present, and is securely
	// wiped + cleared once finish_install schedules removal or the VM leaves install.
	inRecovery := startprep.IsRecoveryMarkerActive(cur.Directory)
	wipePending := installer.HasProvisionWipePending(cur.Directory)
	staged := installer.HasProvisionStagedMarker(cur.Directory)
	consumeStaged := false
	if !wipePending && installer.HasProvisionImage(cur.Directory) && (cur.HasInstaller || inRecovery || staged) {
		in.Args = append(in.Args, plugin.ArgFragment{
			PluginID: d.opts.OwnerID,
			Key:      keyProvisionDisk,
			Tokens:   qmp.SplitArgs(reims.MergeProvisionArgs("", installer.ProvisionImagePath(cur.Directory))),
			Builtin:  true,
			Priority: 84,
		})
		if !cur.HasInstaller && !inRecovery && staged {
			consumeStaged = true
		}
	} else {
		in.ClearKeys = append(in.ClearKeys, keyProvisionDisk)
		if wipePending || (!cur.HasInstaller && !inRecovery) {
			if err := installer.SecureRemoveProvisionImage(cur.Directory); err != nil {
				in.Warnings = append(in.Warnings, "could not remove offline provisioning disk (REIMSPROV): "+err.Error())
			}
		}
	}

	if !cur.HasInstaller || !reims.IsOfflineInstallerPath(cur.InstallerPath) {
		in.ClearKeys = append(in.ClearKeys, keyOfflineHelper)
		return consumeStaged, nil
	}
	blankBytes := installer.BlankDiskBytes(ctx, active.QemuImgPath(), rt.BuildChildEnv(&cfg, active), cur.DiskPath())
	helperPath, err := installer.EnsureOfflineHelperImage(cfg.XDGCacheDir(), cur.InstallerPath, blankBytes)
	if err != nil {
		return false, fmt.Errorf("prepare offline install helper disk: %w", err)
	}
	in.Args = append(in.Args, plugin.ArgFragment{PluginID: d.opts.OwnerID, Key: keyOfflineHelper,
		Tokens: qmp.SplitArgs(reims.MergeOfflineHelperArgs("", helperPath)), Builtin: true, Priority: 85})
	return consumeStaged, nil
}

func (d *ReimsMacOSDriver) prepareRecoveryBoot(ctx context.Context, cfg config.Config, active rt.Installed, c *reims.Client, name, vmDir string, log io.Writer) error {
	marker := startprep.ReadRecoveryMarker(vmDir)
	if marker != "want" && marker != "restore" {
		return nil
	}
	show, next := marker == "want", ""
	if show {
		next = "on"
	}
	if err := d.prefetchPinnedAssets(ctx, cfg, active, installer.PinnedOpenCoreAssets, log); err != nil {
		return err
	}
	w := vmstart.LineWriter(func(line string) { startLog(log, line) })
	if err := c.UpdateOpenCore(ctx, name, show, w, w); err != nil {
		return fmt.Errorf("prepare OpenCore recovery boot picker: %w", err)
	}
	startprep.WriteRecoveryMarker(vmDir, next)
	return nil
}

func (d *ReimsMacOSDriver) prepareGuestLang(ctx context.Context, cfg config.Config, active rt.Installed, vmDir string) error {
	saved := opencore.ReadSavedGuestLang(vmDir)
	if saved == "" {
		return nil
	}
	ocPath := opencore.ResolveOpenCorePath(vmDir)
	if ocPath == "" {
		return nil
	}
	env := rt.BuildChildEnv(&cfg, active)
	if _, err := opencore.PatchImagePrevLang(ctx, ocPath, saved, active.QemuImgPath(), env); err != nil {
		return fmt.Errorf("apply macOS language %s to OpenCore: %w", saved, err)
	}
	return nil
}

func (d *ReimsMacOSDriver) prepareWHPXFallback(cfg config.Config, active rt.Installed, cur reims.VMDetail, rep host.Report, in *plugin.StartIntent) {
	needed := !rep.NeedsColdRebootWorkaround && rep.WHPXCaps.KernelIrqchipAvailable && !rep.WHPXCaps.NestedVirtProperty
	if !optionEnabled(d.opts.WHPXFallbackEnabled) || !needed || active.Manifest.HasCapability("nested-virt-nonfatal") {
		in.ClearKeys = append(in.ClearKeys, keyKernelIrqchip)
		return
	}
	if reims.HasKernelIrqchipArg(cur.ExtraArgs) {
		return
	}
	in.Args = append(in.Args, plugin.ArgFragment{PluginID: d.opts.OwnerID, Key: keyKernelIrqchip,
		Tokens: []string{"-machine", "kernel-irqchip=off"}, Builtin: true, Priority: 90})
	code := rep.WHPXCaps.NestedVirtProbeError
	if code == "" {
		code = "unsupported"
	}
	in.Warnings = append(in.Warnings, i18n.M(cfg.Locale, "vmstart.compat.nested_virt", i18n.Vars{"code": code}))
}

func (d *ReimsMacOSDriver) prepareColdReboot(cfg config.Config, name, vmDir string, rep host.Report, in *plugin.StartIntent) error {
	if !d.opts.ManagedByDesktop || !rep.NeedsColdRebootWorkaround || !optionEnabled(d.opts.ColdRebootEnabled) {
		in.ClearKeys = append(in.ClearKeys, keyWin10ColdReboot)
		return nil
	}
	sockPath := qmp.RebootSocketPath(vmDir, cfg.TempDir(), name)
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o755); err != nil {
		return fmt.Errorf("prepare cold-reboot socket: %w", err)
	}
	if err := os.Remove(sockPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("replace cold-reboot socket: %w", err)
	}
	in.Args = append(in.Args, plugin.ArgFragment{PluginID: d.opts.OwnerID, Key: keyWin10ColdReboot,
		Tokens: qmp.SplitArgs(qmp.MergeWin10RebootUnixArgs("", sockPath)), Builtin: true, Priority: 95})
	in.PostStart = append(in.PostStart, plugin.PostStartAction{PluginID: d.opts.OwnerID,
		Kind: "qmp.watch_cold_reboot", Params: map[string]any{"qmp_addr": "unix:" + sockPath}})
	return nil
}

// AppendNestedVirtIntent keeps generated VMX arguments in the driver's ledger.
func AppendNestedVirtIntent(in *plugin.StartIntent, locale i18n.Locale, vmDir, userArgs string, rep host.Report) {
	in.ClearKeys = append(in.ClearKeys, keyNestedVirt)
	cfg, err := vmstart.ReadVMNestedVirt(vmDir)
	if err != nil {
		in.Warnings = append(in.Warnings, i18n.NewCodedError(locale, "E_NESTED_VMX_CONFIG", "vmstart.nested_vmx.invalid", nil, err).Error())
		return
	}
	if !cfg.Enabled {
		return
	}
	if !rep.WHPXCaps.NestedVMX || rep.NeedsColdRebootWorkaround || strings.Contains(userArgs, "kernel-irqchip=off") {
		in.Warnings = append(in.Warnings, i18n.T(locale, "vmstart.nested_vmx.unavailable"))
		return
	}
	const property = "driver=x86_64-cpu,property=vmx,value=on"
	if strings.Contains(userArgs, "-global "+property) {
		return
	}
	in.Args = append(in.Args, plugin.ArgFragment{PluginID: in.PluginID, Key: keyNestedVirt,
		Tokens: []string{"-global", property}, Builtin: true, Priority: 90})
}

// prepareHostMemorySMBIOS appends `-smbios type=17,speed=...,memory_type=...`
// by default whenever the host's RAM spec is available, overriding reims-ctl's
// hardcoded 2666 MHz DDR4 default unless the user supplies a manual type=17 arg.
func (d *ReimsMacOSDriver) prepareHostMemorySMBIOS(_ config.Config, rep host.Report, userExtraArgs string, supportsMemType func() bool, in *plugin.StartIntent) {
	if rep.MemorySpec == nil || rep.MemorySpec.SpeedMHz <= 0 {
		in.ClearKeys = append(in.ClearKeys, keyHostMemorySMBIOS)
		return
	}
	if reims.HasSMBIOSType17Arg(userExtraArgs) {
		in.ClearKeys = append(in.ClearKeys, keyHostMemorySMBIOS)
		return
	}
	incType := supportsMemType != nil && supportsMemType()
	val := reims.BuildSMBIOSType17Value(rep.MemorySpec.SpeedMHz, rep.MemorySpec.MemoryType, incType)
	if val == "" {
		in.ClearKeys = append(in.ClearKeys, keyHostMemorySMBIOS)
		return
	}
	in.Args = append(in.Args, plugin.ArgFragment{
		PluginID: d.opts.OwnerID,
		Key:      keyHostMemorySMBIOS,
		Tokens:   []string{"-smbios", val},
		Builtin:  true,
		Priority: 75,
	})
}

func startBaseArgs(extraArgs string, managedByDesktop bool, active map[string]bool) string {
	s := extraArgs
	// The CLI has no bridge callback to replace the disk it sees in the VM
	// configuration. Keep it attached if Guest Tools is still enabled.
	if managedByDesktop || (active != nil && !active[builtin.IDGuestTools]) {
		s = reims.StripGuestToolsArgs(s)
	}
	if managedByDesktop || (active != nil && !active[builtin.IDNpcapBridge]) {
		s = reims.StripPacketBridgeArgs(s)
	}
	if managedByDesktop || (active != nil && !active[builtin.IDProxyBridge]) {
		s = reims.StripProxyBridgeArgs(s)
	}
	s = reims.StripGuestToolsNetworkArgs(s)
	s = reims.StripOfflineHelperArgs(s)
	s = reims.StripProvisionArgs(s)
	s = qmp.StripLegacyWin10RebootArgs(s)
	s = reims.StripIncomingDeferArgs(s)
	return strings.TrimSpace(s)
}
