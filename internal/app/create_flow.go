package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Nwflower/reims-go/internal/driver"
	"github.com/Nwflower/reims-go/internal/guesttools"
	"github.com/Nwflower/reims-go/internal/host"
	"github.com/Nwflower/reims-go/internal/i18n"
	"github.com/Nwflower/reims-go/internal/macos/installer"
	"github.com/Nwflower/reims-go/internal/macos/opencore"
	"github.com/Nwflower/reims-go/internal/macos/reims"
	"github.com/Nwflower/reims-go/internal/networkmsg"
	"github.com/Nwflower/reims-go/internal/packetbridge"
	rt "github.com/Nwflower/reims-go/internal/runtime"
	"github.com/Nwflower/reims-go/internal/vmstart"
)

func (a *App) ListPhysicalInstallDisks() ([]host.RawDiskCandidate, error) {
	c, err := a.client()
	if err != nil {
		return nil, err
	}
	return c.PhysicalInstallDisks()
}

func (a *App) createVMFlow(opts reims.CreateOpts, connectedDisplays func() []host.DisplayInfo) (err error) {
	createCtx, releaseCreate, err := a.beginVMCreate()
	if err != nil {
		return err
	}
	defer releaseCreate()
	defer func() {
		var coded *i18n.CodedError
		if errors.As(err, &coded) && strings.HasPrefix(coded.Code, "E_NETWORK_") {
			err = networkmsg.Localize(err, a.locale())
		}
	}()
	if err := a.requireMacOSEnabled(); err != nil {
		return err
	}
	if issues := a.validateCreate(createCtx, opts); len(issues) > 0 {
		return fmt.Errorf("%s", issues[0].Message)
	}
	opts = normalizeCreateNetworkOpts(opts)
	cfgCopy := a.runtimeConfig()
	active, err := rt.ResolveActive(&cfgCopy)
	if err != nil {
		return err
	}
	if !active.Manifest.HasCapability("win32-native-aio") {
		loc := i18n.EffectiveLocale(cfgCopy.Locale)
		if dcache := strings.TrimSpace(opts.DiskCache); dcache != "" && !strings.EqualFold(dcache, "default") {
			return errors.New(i18n.T(loc, "validate.disk_cache_requires_runtime"))
		}
		if reims.IsWindowsRawDevicePath(opts.Disk) {
			return errors.New(i18n.T(loc, "validate.raw_disk_requires_runtime"))
		}
	}
	c := reims.NewClient(&cfgCopy, *active)
	physical := host.IsWindowsWholeDiskPath(opts.Disk) || opts.PhysicalDiskID != ""
	if physical {
		if err := c.VerifyInstallDisk(opts.Disk, opts.PhysicalDiskID); err != nil {
			return err
		}
	}
	autoResolution := opts.AutoResolution != nil && *opts.AutoResolution && vmstart.SupportsAutoResolution(opts.Graphics)

	// Always defer starting to StartVM so commit-memory checks, Win10 cold-reboot
	// QMP wiring, and Win11 WHPX nested-virt fallback apply uniformly.
	startAfterCreate := opts.Start
	opts.Start = false

	ctx, cancel := context.WithCancel(createCtx)
	defer cancel()
	taskID, w, finishTask := a.ctlTaskWriter("vm-create", opts.Name, cancel)
	if opts.NetworkMode == "bridge" {
		a.tasks.mgr.update(taskID, installer.Update{Kind: installer.KindStep, Message: networkmsg.Text(a.locale(), "log.create_network_prepare"), Percent: -1})
	}
	if err := a.prepareCreateNetwork(ctx, c, opts); err != nil {
		finishTask(err)
		return err
	}
	a.emitVMLog(opts.Name, "Creating VM "+opts.Name+"...")

	targetDir := reims.ResolveCreateTargetDir(cfgCopy.XDGDataDir(), opts)
	if reims.IsAbortedCreateDir(targetDir) {
		vms, err := a.listVMsInternal(ctx)
		if err != nil {
			finishTask(err)
			return err
		}
		registered := make([]reims.VMListItem, 0, len(vms))
		for _, vm := range vms {
			registered = append(registered, reims.VMListItem{Name: vm.Name, Dir: vm.Dir})
		}
		if issue := reims.ValidateCreateTargetDir(cfgCopy.XDGDataDir(), opts, registered, cfgCopy.Locale); issue != nil {
			err := errors.New(issue.Message)
			finishTask(err)
			return err
		}
		if removed, rerr := reims.CleanAbortedCreateDir(cfgCopy.XDGDataDir(), opts, registered); rerr != nil {
			a.emitVMLog(opts.Name, "Warning: could not clean unfinished VM directory: "+rerr.Error())
		} else if removed != "" {
			a.emitVMLog(opts.Name, "Removed unfinished directory from an earlier interrupted create: "+removed)
		}
	}

	// Ensure any requested macOS installer is downloaded via installer.Client
	// before invoking reims-ctl create, so the Installers page, sidebar, and
	// concurrent downloads share live byte progress, queueing and deduplication.
	// reims-ctl create checks the same shared installers directory and reuses
	// the completed image without downloading again.
	if dlKind, dlVersion := createInstallerTarget(opts); dlKind != "" {
		ic := installer.NewClient(&cfgCopy, *active)
		ic.Downloader = a.activeDownloader
		cached, _ := ic.ListCached()
		if a.tasks.installers.hasActive(dlKind, dlVersion) || !hasCompleteCachedInstaller(cached, dlKind, dlVersion) {
			res, derr := a.ensureInstallerForTask(ctx, taskID, "vm-create", opts.Name, dlKind, dlVersion, func(dlCtx context.Context, onUpdate func(installer.Update)) (*installer.Result, error) {
				if dlKind == "offline" {
					return ic.DownloadOffline(dlCtx, dlVersion, onUpdate)
				}
				return ic.DownloadOnline(dlCtx, dlVersion, onUpdate)
			})
			if derr != nil {
				if errors.Is(derr, context.Canceled) || ctx.Err() != nil {
					finishTask(context.Canceled)
					a.emitVMLog(opts.Name, "Create canceled.")
					return context.Canceled
				}
				finishTask(derr)
				a.emitVMLog(opts.Name, "Create error: "+derr.Error())
				return derr
			}
			if res != nil && res.Image != "" {
				a.emitVMLog(opts.Name, "Installer ready: "+res.Image)
			}
		}
	}

	// Pre-fetch reims-util's SHA-256 pinned boot assets (OpenCore, OcBinaryData,
	// and OVMF) via Go's netproxy client so downloads honor Windows system root
	// certificates, OS proxy settings, GitHub China mirror acceleration, and an
	// idle-read timeout instead of falling back to reims-util's webpki-roots.
	if installer.ShouldPrefetchBootAssets(active.Manifest.UtilCommit, active.Manifest.UtilVersion) {
		lastStep := ""
		perr := installer.EnsureCachedAssets(ctx, cfgCopy.XDGCacheDir(), installer.PinnedBootAssets, nil, func(u installer.Update) {
			if u.Kind == installer.KindStep && u.Message != "" && u.Message != lastStep {
				lastStep = u.Message
				a.emitVMLog(opts.Name, opts.Name+": "+u.Message)
			}
			a.tasks.mgr.update(taskID, u)
		})
		if perr != nil {
			if errors.Is(perr, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
				finishTask(context.Canceled)
				a.emitVMLog(opts.Name, "Create canceled.")
				return context.Canceled
			}
			if ctxErr := ctx.Err(); ctxErr != nil {
				finishTask(ctxErr)
				a.emitVMLog(opts.Name, "Create error: "+ctxErr.Error())
				return ctxErr
			}
			a.emitVMLog(opts.Name, "Pre-fetch boot assets skipped (reims-ctl will retry): "+perr.Error())
		}
	}

	// Convert VMDK / RAW disks into qcow2 before invoking reims-ctl create.
	var convertedTmp string
	if opts.Disk != "" && reims.NeedsDiskConversion(opts.Disk) {
		convertedTmp = filepath.Join(cfgCopy.TempDir(), fmt.Sprintf("import-%s-%d.qcow2", opts.Name, time.Now().Unix()))
		defer os.Remove(convertedTmp)
		a.emitVMLog(opts.Name, fmt.Sprintf("Converting %s to qcow2 via qemu-img...", filepath.Base(opts.Disk)))
		env := rt.BuildChildEnv(&cfgCopy, *active)
		if cerr := reims.ConvertDiskToQCOW2(ctx, active.QemuImgPath(), env, opts.Disk, convertedTmp, w, w); cerr != nil {
			if ctx.Err() != nil {
				cerr = context.Canceled
			}
			finishTask(cerr)
			if errors.Is(cerr, context.Canceled) {
				a.emitVMLog(opts.Name, "Create canceled.")
			} else {
				a.emitVMLog(opts.Name, "Disk conversion error: "+cerr.Error())
			}
			return cerr
		}
		opts.Disk = convertedTmp
		opts.DiskMode = "copy"
	}

	if autoResolution {
		opts.Resolution, _ = host.RecommendAutoResolution(host.PrimaryDisplayOf(connectedDisplays()), opts.Borderless != nil && *opts.Borderless, c.DisplayFixedMode)
	}
	err = c.Create(ctx, opts, w, w)
	if err != nil {
		if ctx.Err() != nil {
			err = context.Canceled
		}
		finishTask(err)
		if errors.Is(err, context.Canceled) {
			a.emitVMLog(opts.Name, "Create canceled.")
		} else {
			a.emitVMLog(opts.Name, "Create error: "+err.Error())
		}
		return err
	}
	createdDir := strings.TrimSpace(opts.Dir)
	if det, serr := c.Show(ctx, opts.Name); serr == nil && det.Directory != "" {
		createdDir = det.Directory
	}
	if createdDir == "" {
		createdDir = filepath.Join(cfgCopy.XDGDataDir(), "reims-ctl", "vms", opts.Name)
	}
	if err := driver.WriteOwnerDriver(createdDir, driver.BuiltinReimsMacOSDriverID); err != nil {
		finishTask(err)
		return fmt.Errorf("record VM driver ownership: %w", err)
	}
	if autoResolution {
		if _, err := vmstart.SaveVMAutoResolution(createdDir, true); err != nil {
			finishTask(err)
			return err
		}
	}
	if postSet, ok := reims.PostCreateSetOptsWithCapture(opts, c.AllowsSetCapture()); ok {
		var parts []string
		if postSet.DiskController != "" {
			parts = append(parts, "disk="+strings.ToUpper(postSet.DiskController))
		}
		if postSet.Capture != nil && !*postSet.Capture {
			parts = append(parts, "capture=off")
		}
		a.emitVMLog(opts.Name, fmt.Sprintf("Applying VM defaults for %s (%s)...", opts.Name, strings.Join(parts, ", ")))
		if serr := c.Set(ctx, postSet, w, w); serr != nil {
			a.emitVMLog(opts.Name, fmt.Sprintf("Warning: could not apply post-create defaults (%s): %v", strings.Join(parts, ", "), serr))
		}
	}
	guestLang := strings.TrimSpace(opts.GuestLang)
	if guestLang == "" && opts.SourceMode != "disk" {
		guestLang = opencore.DefaultGuestLang(cfgCopy.Locale)
	}
	release := ""
	if opts.SourceMode != "disk" {
		release = strings.TrimSpace(opts.MacOS)
	}
	vmDir := ""
	if guestLang != "" || release != "" {
		vmDir = strings.TrimSpace(opts.Dir)
		if d, serr := c.Show(ctx, opts.Name); serr == nil && d.Directory != "" {
			vmDir = d.Directory
		} else if vmDir == "" {
			vmDir = filepath.Join(cfgCopy.XDGDataDir(), "reims-ctl", "vms", opts.Name)
		}
	}
	if werr := reims.WriteReleaseRecord(vmDir, release); werr != nil {
		a.emitVMLog(opts.Name, fmt.Sprintf("Warning: could not record macOS release (%s): %v", release, werr))
	}
	if guestLang != "" {
		prep, lerr := a.prep(opts.Name)
		if lerr == nil {
			lerr = prep.ApplyGuestLang(ctx, vmDir, guestLang, false)
		}
		if lerr != nil {
			a.emitVMLog(opts.Name, fmt.Sprintf("Warning: could not apply macOS language (%s): %v", guestLang, lerr))
		}
	}
	if opts.NetworkMode == "bridge" || opts.NetworkMode == "proxy" {
		if _, networkErr := a.applyVMNetwork(ctx, opts.Name, opts.NetworkMode, opts.UplinkGUID); networkErr != nil {
			errKey, logKey := "create_bridge_pending", "log.create_bridge_failed"
			if opts.NetworkMode == "proxy" {
				errKey, logKey = "create_proxy_pending", "log.create_proxy_failed"
			}
			err = networkmsg.Error(errKey, networkErr, "name", opts.Name)
			finishTask(err)
			a.emitVMLog(opts.Name, networkmsg.Text(a.locale(), logKey)+" "+networkmsg.Localize(networkErr, a.locale()).Error())
			a.wakePoll()
			a.emitStateChanged()
			return err
		}
	}
	finishTask(nil)
	a.emitVMLog(opts.Name, "VM "+opts.Name+" ready.")
	a.wakePoll()
	a.emitStateChanged()
	if startAfterCreate && ctx.Err() == nil {
		return a.StartVM(driver.BuiltinReimsMacOSDriverID, opts.Name)
	}
	return nil
}

func normalizeCreateNetworkOpts(opts reims.CreateOpts) reims.CreateOpts {
	if opts.NetworkMode != "" {
		enabled := opts.NetworkMode == "nat"
		opts.Network = &enabled
	}
	if opts.NetworkMode == "off" || opts.NetworkMode == "bridge" || opts.NetworkMode == "proxy" {
		opts.SSHPort = 0
	}
	return opts
}

func createInstallerTarget(opts reims.CreateOpts) (kind, version string) {
	if (strings.TrimSpace(opts.Disk) != "" && !host.IsWindowsWholeDiskPath(opts.Disk)) || strings.TrimSpace(opts.Installer) != "" {
		return "", ""
	}
	if opts.SourceMode == "disk" || opts.SourceMode == "installer" {
		return "", ""
	}
	v := strings.TrimSpace(opts.MacOS)
	if v == "" {
		return "", ""
	}
	if opts.Offline || opts.SourceMode == "offline" {
		return "offline", v
	}
	return "online", v
}

// 在分配磁盘前准备依赖，真正应用时仍重新检查出口或代理组件。
func (a *App) prepareCreateNetwork(ctx context.Context, c networkControlClient, opts reims.CreateOpts) error {
	if opts.NetworkMode == "proxy" {
		if !a.proxyPluginEnabled() {
			return networkmsg.Error("proxy_plugin_disabled", nil)
		}
		_, err := a.proxyBridgeConfigForVM(opts.Name, "", "", "")
		return err
	}
	if opts.NetworkMode != "bridge" {
		return nil
	}
	if !a.npcapPluginEnabled() {
		return networkmsg.Error("plugin_disabled", nil)
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Minute)
	defer cancel()
	adapters, err := packetbridge.ListAdapters(ctx)
	if err != nil {
		return err
	}
	selected, err := selectPacketUplink(adapters, opts.UplinkGUID)
	if err != nil {
		return err
	}
	if err := a.ensureNpcap(ctx, c); err != nil {
		return err
	}
	if err := packetbridge.CheckAdapter(selected.GUID, selected.Index); err != nil {
		return err
	}
	return ctx.Err()
}

// ProvisionRequest carries user-supplied first-boot macOS provisioning options.
// Password is only used in memory to derive SALTED-SHA512-PBKDF2 ShadowHashData
// and is never written to disk, vm.toml, or logs.
type ProvisionRequest struct {
	FullName          string `json:"full_name"`
	AccountName       string `json:"account_name"`
	Password          string `json:"password"`
	Appearance        string `json:"appearance,omitempty"`
	SLAAccepted       bool   `json:"sla_accepted"`
	InstallGuestTools *bool  `json:"install_guest_tools,omitempty"`
}

// PrepareVMProvision builds the per-VM read-only REIMSPROV image inside the
// macOS VM directory so offline installation creates the local admin account
// (hash-only), skips Setup Assistant & Keyboard Setup Assistant, and optionally
// stages Guest Tools for first login.
func (a *App) PrepareVMProvision(name string, req ProvisionRequest) error {
	password := req.Password
	req.Password = ""
	defer func() { password = "" }()

	if err := a.requireMacOSEnabled(); err != nil {
		return err
	}
	c, err := a.client()
	if err != nil {
		return err
	}
	ctx := a.baseCtx()
	unlockGT := a.lockGuestToolsVM(name)
	defer unlockGT()
	unlockReg, err := c.LockDeleteRegistry(ctx)
	if err != nil {
		return err
	}
	defer unlockReg()
	det, err := c.Show(ctx, name)
	if err != nil {
		return err
	}
	if strings.TrimSpace(det.Directory) == "" {
		return fmt.Errorf("VM %q directory is unavailable", name)
	}
	if (det.State == "running" || det.State == "paused") && installer.HasProvisionImage(det.Directory) {
		return fmt.Errorf("cannot overwrite existing REIMSPROV while VM %q is %s; stop the VM first", det.Name, det.State)
	}
	req.Password = password
	return a.prepareVMProvisionForDirLocked(det.Name, det.Directory, req)
}

func (a *App) hasVMProvisionDir(vmDir string) bool {
	return installer.HasProvisionImage(vmDir)
}

func (a *App) hasProvisionReadyMarker(vmDir string) bool {
	return installer.HasProvisionReadyMarker(vmDir)
}

func (a *App) writeProvisionReadyMarker(vmDir string) {
	installer.WriteProvisionReadyMarker(vmDir)
}

func (a *App) prepareVMProvisionForDir(vmName, vmDir string, req ProvisionRequest) error {
	unlock := a.lockGuestToolsVM(vmName)
	defer unlock()
	return a.prepareVMProvisionForDirLocked(vmName, vmDir, req)
}

func (a *App) prepareVMProvisionForDirLocked(vmName, vmDir string, req ProvisionRequest) error {
	password := req.Password
	req.Password = ""
	defer func() { password = "" }()

	cfg := installer.ProvisionConfig{
		FullName:    req.FullName,
		AccountName: req.AccountName,
		Password:    password,
		Appearance:  req.Appearance,
		SLAAccepted: req.SLAAccepted,
	}
	if err := installer.ValidateProvisionConfig(&cfg); err != nil {
		return err
	}

	installTools := req.InstallGuestTools == nil || *req.InstallGuestTools
	if installTools {
		if srv, port, gerr := a.ensureGuestToolsBridge(); gerr == nil && port > 0 {
			gtCfg, cfgErr := guesttools.LoadOrCreateVMConfig(vmDir, vmName, a.vmSharedDir(vmName), port)
			if cfgErr == nil && srv != nil {
				validated, _ := a.validatedShareConfig(gtCfg)
				srv.RegisterVM(validated)
			}
			if cfgErr == nil {
				for _, pf := range guesttools.ToolsProvisionFiles(gtCfg) {
					cfg.GuestTools = append(cfg.GuestTools, installer.ProvisionGuestToolFile{
						Name: pf.Name,
						Mode: pf.Mode,
						Data: pf.Data,
					})
				}
			} else {
				a.emitVMLog(vmName, "Warning: could not stage Guest Tools in REIMSPROV: "+cfgErr.Error())
			}
		} else if gerr != nil {
			a.emitVMLog(vmName, "Warning: skipped Guest Tools in REIMSPROV because Guest Tools bridge is unavailable: "+gerr.Error())
		} else {
			a.emitVMLog(vmName, "Warning: skipped Guest Tools in REIMSPROV because Guest Tools bridge port is unavailable.")
		}
	}

	if _, err := installer.BuildProvisionDiskImage(vmDir, cfg); err != nil {
		return err
	}
	a.emitVMLog(vmName, "Prepared offline macOS provisioning disk (REIMSPROV) for "+vmName+".")
	a.emitStateChanged()
	return nil
}

// CreatePlan is the unified recommended configuration returned by App.GetCreatePlan.
type CreatePlan = reims.CreatePlan

type reimsCreatePlanInput = reims.CreatePlanInput

func buildReimsCreatePlan(in reimsCreatePlanInput) (CreatePlan, error) {
	return reims.BuildCreatePlan(in)
}

func listRegisteredReimsVMNames(dataRoot string) []string {
	if strings.TrimSpace(dataRoot) == "" {
		return nil
	}
	regVMs, err := reims.ListRegisteredVMs(dataRoot)
	if err != nil {
		return nil
	}
	names := make([]string, 0, len(regVMs))
	for _, vm := range regVMs {
		if n := strings.TrimSpace(vm.Name); n != "" {
			names = append(names, n)
		}
	}
	return names
}
