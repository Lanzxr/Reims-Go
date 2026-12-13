package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Nwflower/reims-go/internal/guesttools"
	"github.com/Nwflower/reims-go/internal/host"
	"github.com/Nwflower/reims-go/internal/i18n"
	"github.com/Nwflower/reims-go/internal/macos/installer"
	"github.com/Nwflower/reims-go/internal/macos/reims"
	"github.com/Nwflower/reims-go/internal/macos/startprep"
	"github.com/Nwflower/reims-go/internal/networkmsg"
	"github.com/Nwflower/reims-go/internal/plugin/builtin"
	"github.com/Nwflower/reims-go/internal/vmstart"
	wailsRuntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

func (a *App) stopGuestTools() {
	a.mu.Lock()
	gt := a.guestTools
	a.guestTools = nil
	a.mu.Unlock()
	if gt != nil {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = gt.Close(shutCtx)
		cancel()
	}
	a.disconnectAllGuestToolsActivity(nil)
}

func (a *App) lockGuestToolsVM(name string) func() {
	entry, _ := a.net.guestToolsConfigLocks.LoadOrStore(strings.ToLower(name), &sync.Mutex{})
	mu := entry.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

func (a *App) vmDeleteEpoch(name string) uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.vm.deleteEpochs[strings.ToLower(name)]
}

func requireGuestToolsVM(vmDir string) error {
	// reims-ctl can leave the directory and disks behind when deleting a VM.
	_, err := os.Stat(filepath.Join(vmDir, "vm.toml"))
	return err
}

// Call with the VM's config lock held.
func (a *App) registerGuestToolsConfig(srv *guesttools.Server, vmDir string, cfg guesttools.VMConfig) error {
	if err := requireGuestToolsVM(vmDir); err != nil {
		return err
	}
	validated, _ := a.validatedShareConfig(cfg)
	srv.RegisterVM(validated)
	return nil
}

func (a *App) managedModeNeedsGuestToolsNet(mode string) bool {
	switch mode {
	case "bridge":
		return a.npcapPluginEnabled()
	case "proxy":
		return a.proxyPluginEnabled()
	default:
		return false
	}
}

func (a *App) loadAndRegisterGuestTools(srv *guesttools.Server, port int, vmDir, name string, epoch uint64, networkMode ...string) (guesttools.VMConfig, error) {
	unlock := a.lockGuestToolsVM(name)
	defer unlock()
	if a.vmDeleteEpoch(name) != epoch {
		return guesttools.VMConfig{}, os.ErrNotExist
	}
	if err := requireGuestToolsVM(vmDir); err != nil {
		return guesttools.VMConfig{}, err
	}
	cfg, err := guesttools.LoadOrCreateVMConfig(vmDir, name, a.vmSharedDir(name), port)
	if err == nil && len(networkMode) > 0 {
		if a.managedModeNeedsGuestToolsNet(networkMode[0]) {
			previousOut, previousIn := cfg.ManagementOutPort, cfg.ManagementInPort
			previousOutSock, previousInSock := cfg.ManagementOutSock, cfg.ManagementInSock
			if !reims.HasSuspendState(vmDir) {
				cfg.ManagementOutSock = reims.VMUnixSocketPath(vmDir, a.tempDir(), name, "gt-out.sock")
				cfg.ManagementInSock = reims.VMUnixSocketPath(vmDir, a.tempDir(), name, "gt-in.sock")
				cfg.ManagementOutPort = 0
				cfg.ManagementInPort = 0
			}
			cfg.VMDir = vmDir
			cfg.QEMUPath = a.activeQemuPath()
			cfg, err = srv.EnsureManagementNetwork(cfg)
			if err == nil && (previousOut != cfg.ManagementOutPort || previousIn != cfg.ManagementInPort || previousOutSock != cfg.ManagementOutSock || previousInSock != cfg.ManagementInSock) {
				err = guesttools.SaveVMConfig(vmDir, cfg)
			}
		} else {
			srv.StopManagementNetwork(name)
		}
	}
	if err == nil {
		err = a.registerGuestToolsConfig(srv, vmDir, cfg)
	}
	return cfg, err
}

// 启动钩子仍通过宿主回调登记，管理通道配置与上游共享配置使用同一把锁。
func (a *App) loadAndRegisterNetworkGuestTools(srv *guesttools.Server, port int, vmDir, name string, epoch uint64) (guesttools.VMConfig, error) {
	c, err := a.client()
	if err != nil {
		return guesttools.VMConfig{}, err
	}
	d, err := c.Show(a.baseCtx(), name)
	if err != nil {
		return guesttools.VMConfig{}, err
	}
	if !strings.EqualFold(filepath.Clean(d.Directory), filepath.Clean(vmDir)) {
		return guesttools.VMConfig{}, os.ErrNotExist
	}
	return a.loadAndRegisterGuestTools(srv, port, vmDir, name, epoch, d.NetworkMode)
}

func (a *App) vmSharedDir(name string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cfg == nil {
		return ""
	}
	return filepath.Join(a.cfg.SharedDir(), name)
}

func (a *App) guestToolsImagePath(name string) string {
	a.mu.Lock()
	cacheDir := a.cfg.XDGCacheDir()
	a.mu.Unlock()
	return filepath.Join(cacheDir, "reims-go", "guest-tools", name+"-tools.img")
}

func buildToolsHFSImage(outPath string, cfg guesttools.VMConfig) error {
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return err
	}
	src := guesttools.ToolsDiskFiles(cfg)
	files := make([]installer.HFSFile, len(src))
	for i, f := range src {
		files[i] = installer.HFSFile{
			Name: f.Name,
			Mode: f.Mode,
			Size: f.Size,
			Open: f.Open,
		}
	}
	return installer.BuildHFSPlusDiskImage(outPath, guesttools.ToolsVolumeName, files)
}

// buildGuestToolsImage runs in the macOS driver after all start hooks pass.
func (a *App) buildGuestToolsImage(vmName, vmDir string) error {
	_, port, _, err := a.startGuestToolsServer()
	if err != nil {
		return err
	}
	unlock := a.lockGuestToolsVM(vmName)
	cfg, err := guesttools.LoadOrCreateVMConfig(vmDir, vmName, a.vmSharedDir(vmName), port)
	unlock()
	if err != nil {
		return err
	}
	cfg, _ = a.validatedShareConfig(cfg)
	return buildToolsHFSImage(a.guestToolsImagePath(vmName), cfg)
}

// startGuestToolsServer starts the shared localhost HTTP bridge once. Only the
// Guest Tools plugin and the no-plugin-manager fallback may call it; created
// reports whether this call made a new server.
func (a *App) startGuestToolsServer() (srv *guesttools.Server, port int, created bool, err error) {
	a.mu.Lock()
	if a.shell.shuttingDown {
		a.mu.Unlock()
		return nil, 0, false, errors.New("host is shutting down")
	}
	srv = a.guestTools
	if srv == nil {
		if a.pluginMgr != nil {
			srv = guesttools.NewTransportServer(nil)
		} else {
			srv = guesttools.NewServer(nil)
		}
		srv.SetHostDropHandler(a.handleHostDrop)
		srv.SetDropAckHandler(a.handleHostDropAck)
		srv.SetDropPasteHandler(a.handleHostDropPaste)
		srv.SetHostTextHandler(func(vmKey, vmName, text string) {
			a.mu.Lock()
			mgr := a.pluginMgr
			a.mu.Unlock()
			if mgr != nil && !mgr.Registry().IsActive(builtin.IDInput) {
				return
			}
			a.injectRemoteTextRef(vmKey, vmName, "", text)
		})
		a.guestTools = srv
		srv.SetHostDNSConfig(a.hostDNSConfigLocked())
		created = true
	}
	a.syncClipboardStagingLocked()
	a.mu.Unlock()

	port, err = srv.Start(guesttools.DefaultPort)
	if err != nil {
		return nil, 0, created, err
	}
	a.mu.Lock()
	shuttingDown := a.shell.shuttingDown
	if shuttingDown && a.guestTools == srv {
		a.guestTools = nil
	}
	a.mu.Unlock()
	if shuttingDown {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = srv.Close(shutCtx)
		cancel()
		return nil, 0, false, errors.New("host is shutting down")
	}
	return srv, port, created, nil
}

// syncClipboardStagingLocked rebinds the current bridge as the data root changes.
func (a *App) syncClipboardStagingLocked() {
	if a.guestTools == nil {
		return
	}
	dir := ""
	if a.cfg != nil && a.cfg.DataRoot != "" && !a.needsSetup && !a.root.ReadOnly {
		dir = filepath.Join(a.cfg.TempDir(), "clip-files")
	}
	a.guestTools.SetClipStagingDir(dir)
}

// ensureGuestToolsBridge returns the bridge for features built on Guest Tools.
// With the plugin system up it only hands out the server the Guest Tools
// plugin provides, so switching that plugin off really stops the localhost
// listener instead of the next caller starting it again.
func (a *App) ensureGuestToolsBridge() (*guesttools.Server, int, error) {
	a.mu.Lock()
	mgr := a.pluginMgr
	loc := a.cfg.Locale
	a.mu.Unlock()
	if mgr != nil {
		raw, _ := mgr.Registry().LookupService(builtin.ServiceGuestToolsTransport)
		srv, _ := raw.(*guesttools.Server)
		if srv == nil || srv.Port() <= 0 {
			return nil, 0, errors.New(i18n.T(loc, "err.guest_tools_disabled"))
		}
		return srv, srv.Port(), nil
	}
	srv, port, _, err := a.startGuestToolsServer()
	return srv, port, err
}

// guestToolsEnabled reports whether Guest Tools features are available right
// now: always without a plugin manager, else only while its plugin is active.
func (a *App) guestToolsEnabled() bool {
	_, _, err := a.ensureGuestToolsBridge()
	return err == nil
}

func (a *App) registerExistingGuestTools(ctx context.Context) {
	srv, port, err := a.ensureGuestToolsBridge()
	if err != nil {
		return
	}
	a.registerVMsWithBridge(ctx, srv, port)
}

// registerVMsWithBridge registers every configured VM's token with srv, so a
// guest agent that is already running reconnects after reims-go restarts or
// the Guest Tools plugin is switched back on.
func (a *App) registerVMsWithBridge(ctx context.Context, srv *guesttools.Server, port int) {
	c, err := a.client()
	if err != nil {
		return
	}
	vms, err := c.List(ctx)
	if err != nil {
		return
	}
	for _, vm := range vms {
		epoch := a.vmDeleteEpoch(vm.Name)
		det, err := c.Show(ctx, vm.Name)
		if err != nil || det.Directory == "" {
			continue
		}
		mode := ""
		if vm.State == "running" {
			mode = det.NetworkMode
		}
		a.registerSavedGuestToolsConfig(srv, port, vm.Name, det.Directory, epoch, mode)
	}
}

func (a *App) registerSavedGuestToolsConfig(srv *guesttools.Server, port int, name, vmDir string, epoch uint64, networkMode ...string) {
	unlock := a.lockGuestToolsVM(name)
	defer unlock()
	if a.vmDeleteEpoch(name) != epoch {
		return
	}
	if err := requireGuestToolsVM(vmDir); err != nil {
		a.emitVMLog(name, "Warning: could not register Guest Tools config: "+err.Error())
		return
	}
	cfg, ok, err := guesttools.ReadVMConfigStrict(vmDir)
	if err != nil {
		a.emitVMLog(name, "Warning: could not load Guest Tools config: "+err.Error())
		return
	}
	if !ok {
		return
	}
	cfg.VMName = name
	hasMgmt := (cfg.ManagementOutSock != "" && cfg.ManagementInSock != "") || (cfg.ManagementOutPort > 0 && cfg.ManagementInPort > 0)
	if len(networkMode) > 0 && a.managedModeNeedsGuestToolsNet(networkMode[0]) && hasMgmt {
		cfg.VMDir = vmDir
		cfg.QEMUPath = a.activeQemuPath()
		if _, err := srv.EnsureManagementNetwork(cfg); err != nil {
			a.emitVMLog(name, networkmsg.Text(a.locale(), "log.management_restore_failed")+" "+networkmsg.Localize(err, a.locale()).Error())
			return
		}
	} else if len(networkMode) > 0 {
		srv.StopManagementNetwork(name)
	}
	sharedDir := a.vmSharedDir(name)
	sharedDirChanged := sharedDir != "" && cfg.SharedDir != sharedDir
	if sharedDirChanged {
		cfg.SharedDir = sharedDir
	}
	if sharedDirChanged || cfg.Port != port {
		cfg.Port = port
		if err := guesttools.SaveVMConfig(vmDir, cfg); err != nil {
			a.emitVMLog(name, "Warning: could not save Guest Tools config: "+err.Error())
			return
		}
	}
	if err := a.registerGuestToolsConfig(srv, vmDir, cfg); err != nil {
		a.emitVMLog(name, "Warning: could not register Guest Tools config: "+err.Error())
	}
}

func (a *App) populateGuestToolsDetail(d *reims.VMDetail, epoch uint64) {
	if d == nil || d.Name == "" {
		return
	}
	d.GuestToolsAttached = reims.HasGuestToolsArgs(d.ExtraArgs)
	d.GuestToolsDisabled = !a.guestToolsEnabled()
	sharedDir := a.vmSharedDir(d.Name)
	d.SharedDir = sharedDir
	unlock := a.lockGuestToolsVM(d.Name)
	defer unlock()
	if a.vmDeleteEpoch(d.Name) != epoch {
		return
	}
	if err := requireGuestToolsVM(d.Directory); err != nil {
		return
	}
	cfg, ok, err := guesttools.ReadVMConfigStrict(d.Directory)
	if err != nil {
		a.emitVMLog(d.Name, "Warning: could not load Guest Tools config: "+err.Error())
		return
	}
	if ok {
		cfg.VMName = d.Name
		d.GuestToolsConfigured = true
		d.GuestToolsPreventSleep = cfg.PreventSleep
		if sharedDir != "" && cfg.SharedDir != sharedDir {
			cfg.SharedDir = sharedDir
			if err := guesttools.SaveVMConfig(d.Directory, cfg); err != nil {
				a.emitVMLog(d.Name, "Warning: could not save Guest Tools config: "+err.Error())
			}
		}
		if srv, _, err := a.ensureGuestToolsBridge(); err == nil {
			if err := a.registerGuestToolsConfig(srv, d.Directory, cfg); err != nil {
				a.emitVMLog(d.Name, "Warning: could not register Guest Tools config: "+err.Error())
				return
			}
			st := srv.Status(d.Name, 15*time.Second)
			if a.isActiveGuestToolsServer(srv) {
				d.GuestToolsConnected = st.Connected
				a.observeGuestToolsActivityFrom(srv, vmKey(d.Name), d.Name, st.Connected)
				d.GuestToolsMountMode = st.MountMode
				d.GuestToolsDropAccessDenied = st.DropMountDenied
				d.GuestToolsSleepActive = st.SleepActive
				d.GuestToolsAgentVersion = st.AgentVersion
			}
		}
	}
}

// AttachGuestTools prepares the per-VM Bearer token, ensures the shared folder
// and localhost bridge are active, builds the read-only REIMSTOOLS HFS+ disk,
// and attaches it to the VM via `reims-ctl set --extra-args`.
func (a *App) AttachGuestTools(name string) error {
	epoch := a.vmDeleteEpoch(name)
	c, err := a.client()
	if err != nil {
		return err
	}
	d, release, err := startprep.LockMutableVM(a.baseCtx(), c, name)
	if err != nil {
		return err
	}
	defer release()
	srv, port, err := a.ensureGuestToolsBridge()
	if err != nil {
		return err
	}
	sharedDir := a.vmSharedDir(name)
	if err := os.MkdirAll(sharedDir, 0o755); err != nil {
		return err
	}
	cfg, err := a.loadAndRegisterGuestTools(srv, port, d.Directory, name, epoch)
	if err != nil {
		return err
	}

	imgPath := a.guestToolsImagePath(name)
	if err := buildToolsHFSImage(imgPath, cfg); err != nil {
		return fmt.Errorf("build REIMSTOOLS disk: %w", err)
	}
	merged := reims.MergeGuestToolsArgs(d.ExtraArgs, imgPath)
	w := vmstart.LineWriter(func(line string) { a.emitVMLog(name, line) })
	ctx := context.Background()
	if merged != d.ExtraArgs {
		if err := c.Set(ctx, reims.SetOpts{Name: name, ExtraArgs: &merged}, w, w); err != nil {
			return err
		}
	}
	if c.IsRunning(ctx, d) {
		a.mu.Lock()
		a.vm.appendPendingChanges(vmKey(name), PendingChange{
			Field: "guest_tools",
			From:  "detached",
			To:    "attached",
		})
		a.mu.Unlock()
		a.emitVMLog(name, "Guest Tools disk (REIMSTOOLS) will be attached on the next start")
	} else {
		a.emitVMLog(name, fmt.Sprintf("Guest Tools disk (REIMSTOOLS) attached on 127.0.0.1:%d; shared folder: %s", port, sharedDir))
	}
	a.emitStateChanged()
	return nil
}

// DetachGuestTools removes the REIMSTOOLS installer USB disk from QEMU
// extra-args while keeping the background clipboard/shared-folder bridge active.
func (a *App) DetachGuestTools(name string) error {
	c, err := a.client()
	if err != nil {
		return err
	}
	d, release, err := startprep.LockMutableVM(a.baseCtx(), c, name)
	if err != nil {
		return err
	}
	defer release()
	stripped := reims.StripGuestToolsArgs(d.ExtraArgs)
	ctx := context.Background()
	w := vmstart.LineWriter(func(line string) { a.emitVMLog(name, line) })
	if stripped != d.ExtraArgs {
		if err := c.Set(ctx, reims.SetOpts{Name: name, ExtraArgs: &stripped}, w, w); err != nil {
			return err
		}
		if c.IsRunning(ctx, d) {
			a.mu.Lock()
			a.vm.appendPendingChanges(vmKey(name), PendingChange{
				Field: "guest_tools",
				From:  "attached",
				To:    "ejected",
			})
			a.mu.Unlock()
			a.emitVMLog(name, "Guest Tools disk (REIMSTOOLS) will be ejected on the next start")
		} else {
			a.emitVMLog(name, "Guest Tools disk (REIMSTOOLS) ejected; clipboard & shared folder bridge remains active")
		}
	}
	a.emitStateChanged()
	return nil
}

// OpenSharedFolder opens `<DataRoot>/shared/<vmName>` in Windows File Explorer.
func (a *App) OpenSharedFolder(name string) error {
	dir := a.vmSharedDir(name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	return host.OpenFolder(dir)
}

// SetGuestPreventSleep toggles the live macOS prevent-sleep guard (`caffeinate -dims`)
// for a VM and persists the preference in `.reims-go-tools.json`.
func (a *App) SetGuestPreventSleep(name string, enabled bool) error {
	epoch := a.vmDeleteEpoch(name)
	d, err := a.getVMDetail(name, epoch)
	if err != nil {
		return err
	}
	if d.Directory == "" {
		return fmt.Errorf("VM %s has no directory", name)
	}
	srv, port, err := a.ensureGuestToolsBridge()
	if err != nil {
		return err
	}
	sharedDir := a.vmSharedDir(name)
	unlock := a.lockGuestToolsVM(name)
	defer unlock()
	if a.vmDeleteEpoch(name) != epoch {
		return os.ErrNotExist
	}
	if err := requireGuestToolsVM(d.Directory); err != nil {
		return err
	}
	cfg, err := guesttools.LoadOrCreateVMConfig(d.Directory, name, sharedDir, port)
	if err != nil {
		return err
	}
	cfg.PreventSleep = enabled
	if err := guesttools.SaveVMConfig(d.Directory, cfg); err != nil {
		return err
	}
	if err := a.registerGuestToolsConfig(srv, d.Directory, cfg); err != nil {
		return err
	}
	a.emitVMLog(name, fmt.Sprintf("Guest Tools prevent-sleep guard set to %v", enabled))
	a.emitStateChanged()
	return nil
}

// DeliverFileToGuest opens a file picker and copies the selected host file into
// `<DataRoot>/shared/<vmName>` so it immediately appears inside macOS ReimsShare.
func (a *App) DeliverFileToGuest(name string) (string, error) {
	if a.ctx == nil {
		return "", fmt.Errorf("window not ready")
	}
	picked, err := wailsRuntime.OpenFileDialog(a.ctx, wailsRuntime.OpenDialogOptions{
		Title: "Select file to send to " + name,
	})
	if err != nil || picked == "" {
		return "", err
	}
	return a.deliverHostFile(name, picked)
}

// DeliverPathsToGuest copies one or more dropped host file paths into
// `<DataRoot>/shared/<vmName>`, skipping directories.
func (a *App) DeliverPathsToGuest(name string, paths []string) ([]string, error) {
	if len(paths) == 0 {
		return nil, nil
	}
	var delivered []string
	var lastErr error
	for _, p := range paths {
		if strings.TrimSpace(p) == "" {
			continue
		}
		st, err := os.Stat(p)
		if err != nil {
			lastErr = err
			continue
		}
		if st.IsDir() {
			continue
		}
		base, err := a.deliverHostFile(name, p)
		if err != nil {
			lastErr = err
			continue
		}
		delivered = append(delivered, base)
	}
	if len(delivered) == 0 && lastErr != nil {
		return nil, lastErr
	}
	return delivered, nil
}

func (a *App) deliverHostFile(name, picked string) (string, error) {
	sharedDir := a.vmSharedDir(name)
	if err := os.MkdirAll(sharedDir, 0o755); err != nil {
		return "", err
	}
	src, err := os.Open(picked)
	if err != nil {
		return "", err
	}
	defer src.Close()

	base := filepath.Base(picked)
	dstPath := filepath.Join(sharedDir, base)
	tmp, err := os.CreateTemp(sharedDir, ".reims-deliver-*")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	if _, err := io.Copy(tmp, src); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return "", err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return "", err
	}
	if err := os.Rename(tmpName, dstPath); err != nil {
		_ = os.Remove(tmpName)
		return "", err
	}
	a.emitVMLog(name, fmt.Sprintf("Delivered %s to shared folder (%s)", base, sharedDir))
	return base, nil
}

func (a *App) deleteVMWithGuestTools(name string, deleteVM func() error, isRegistered func() (bool, error)) (removed bool, err error) {
	unlock := a.lockGuestToolsVM(name)
	defer unlock()
	deleteErr := deleteVM()
	if deleteErr != nil {
		registered, err := isRegistered()
		if err != nil {
			return false, errors.Join(deleteErr, err)
		}
		if registered {
			return false, deleteErr
		}
	}
	a.mu.Lock()
	if a.vm.deleteEpochs == nil {
		a.vm.deleteEpochs = make(map[string]uint64)
	}
	a.vm.deleteEpochs[strings.ToLower(name)]++
	srv := a.guestTools
	a.mu.Unlock()
	if srv != nil {
		srv.UnregisterVM(name)
	}
	return true, deleteErr
}
