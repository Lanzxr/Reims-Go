package app

import (
	"context"
	"sync"
	"time"

	"github.com/Nwflower/reims-go/internal/cli"
	"github.com/Nwflower/reims-go/internal/control"
	"github.com/Nwflower/reims-go/internal/driver"
	"github.com/Nwflower/reims-go/internal/host"
	"github.com/Nwflower/reims-go/internal/host/sessionoverlay"
	"github.com/Nwflower/reims-go/internal/packetbridge"
	"github.com/Nwflower/reims-go/internal/plugin"
	"github.com/Nwflower/reims-go/internal/plugin/market"
	"github.com/Nwflower/reims-go/internal/proxybridge"
	rt "github.com/Nwflower/reims-go/internal/runtime"
	hostsvc "github.com/Nwflower/reims-go/internal/service/host"
	runtimesvc "github.com/Nwflower/reims-go/internal/service/runtime"
	"github.com/Nwflower/reims-go/internal/tray"
)

// taskController owns background task tracking and in-process installer
// download deduplication/queueing. Zero-value safe.
type taskController struct {
	mgr        taskManager
	installers installerCoordinator
}

// updateCacheController owns in-app update download state and short-lived
// network lookup caches (app releases, remote runtimes, QQ group invite auth).
// Zero-value safe.
type updateCacheController struct {
	ready     appUpdateReadyState
	appUpdate appUpdateCacheState
	remote    runtimesvc.Service
	qqGroup   qqGroupAuthCacheState
}

// vmInventoryController owns per-VM runtime state, polling cache, lifecycle
// transitions, reboot watchers, thumbnail capture locks, and typing queues.
// Zero-value safe (maps are initialized lazily on write).
type vmInventoryController struct {
	transitions                map[string]string
	stoppingVMs                map[string]int
	pendingChanges             map[string][]PendingChange
	rebootWatchers             map[string]rebootWatcherEntry
	installClock               func() time.Time
	installSupervisors         map[string]rebootWatcherEntry
	installSupervisedElsewhere map[string]time.Time
	nextWatcherID              uint64
	deleteEpochs               map[string]uint64
	starts                     sync.WaitGroup
	createCtx                  context.Context
	cancelCreates              context.CancelFunc
	lastVMs                    []driver.VMListItem
	lastVMsAt                  time.Time // when pollVMs last refreshed lastVMs; zero = stale
	lastVMListErr              error
	stopPoll                   context.CancelFunc
	diskPaths                  map[string]cachedDiskPath
	procSamples                map[string]host.ProcessSample
	guideRecheckVMs            map[string]bool
	pendingGuideHandoffs       map[string]string
	thumbLocks                 thumbLockStore
	typing                     typingState
}

// setTransition records a VM's in-flight transition state; caller must hold App.mu.
func (v *vmInventoryController) setTransition(key, state string) {
	if v.transitions == nil {
		v.transitions = make(map[string]string)
	}
	v.transitions[key] = state
}

// setPendingChanges replaces a VM's pending-change list; caller must hold App.mu.
func (v *vmInventoryController) setPendingChanges(key string, changes []PendingChange) {
	if len(changes) == 0 {
		delete(v.pendingChanges, key)
		return
	}
	if v.pendingChanges == nil {
		v.pendingChanges = make(map[string][]PendingChange)
	}
	v.pendingChanges[key] = changes
}

// appendPendingChanges appends pending changes for a VM; caller must hold App.mu.
func (v *vmInventoryController) appendPendingChanges(key string, changes ...PendingChange) {
	if len(changes) == 0 {
		return
	}
	if v.pendingChanges == nil {
		v.pendingChanges = make(map[string][]PendingChange)
	}
	v.pendingChanges[key] = append(v.pendingChanges[key], changes...)
}

// vmNetworkController owns per-VM packet bridges, network/guest-tools
// serialization locks, host drop publishing lock, and folder volume resolution.
// Zero-value safe.
type vmNetworkController struct {
	packetMu              sync.Mutex
	packetBridges         map[string]*packetbridge.Bridge
	packetBridgesStopped  bool
	proxyMu               sync.Mutex
	proxyBridges          map[string]*proxybridge.Bridge
	proxyBridgesStopped   bool
	proxyVMLocks          sync.Map
	proxyVMLocksMu        sync.Mutex
	vmNetworkLocks        sync.Map
	vmNetworkLocksMu      sync.Mutex
	guestToolsConfigLocks sync.Map
	hostDropPublishMu     sync.Mutex
	resolveFolderVolume   func(string) (host.DirectoryVolume, error)
}

// displayInputController owns VM display placement, fullscreen hotkey hooks,
// aspect-ratio locking, and window gating state. Zero-value safe.
type displayInputController struct {
	displayHost                 vmDisplayHost
	displayPlacements           sync.Map
	appWindowGate               sync.Mutex
	inputShuttingDown           bool
	fullscreenHotkey            host.FullscreenHotkeyService
	fullscreenSyncMu            sync.Mutex
	fullscreenTargets           fullscreenHotkeyTargetCache
	aspectLock                  host.AspectLockService
	aspectLockSyncMu            sync.Mutex
	aspectLockStarting          map[string]*bool
	nativeAspectLocks           map[string]nativeAspectLock
	aspectLockResolutions       map[string]cachedAspectLockResolution
	aspectLockProcessCreateTime func(uint32) (int64, bool)
}

// confirmController owns host confirmation prompts and protected-phase grants
// (confirm_flow.go). Zero-value safe.
type confirmController struct {
	dispatchMu             sync.Mutex
	mu                     sync.Mutex
	pending                map[string]chan ConfirmResolution
	seq                    uint64
	grantSeq               uint64
	inFlightSeq            uint64
	emit                   func(ConfirmPrompt)
	dismiss                func(id, reason string)
	protectedPhaseGrants   map[phaseGrantKey]protectedPhaseGrant
	protectedPhaseInFlight map[phaseGrantKey]uint64
	lastVMPhases           map[string]string
}

type ephemeralAccessGrant struct {
	token      uint64
	controlGen uint64
}

// agentSessionController owns active AI agent sessions, physical input takeover
// monitoring, and the Win32 session overlay (agent_session_flow.go).
// Zero-value safe.
type agentSessionController struct {
	mu                sync.Mutex
	active            map[string]*agentSession
	completedOverlays map[string]completedOverlayEntry
	nextWatchID       uint64
	ephemeralSeq      uint64
	ephemeralVMAccess map[string]map[string]ephemeralAccessGrant
	takeoverMon       *host.TakeoverMonitor
	overlay           *sessionoverlay.Manager
	shuttingDown      bool
}

// observabilityController owns read-only VM telemetry snapshots, background VM
// log/heartbeat monitors, structured activity timelines, and recent log buffers.
// Zero-value safe.
type observabilityController struct {
	telemetryMu      sync.Mutex
	vmTelemetry      map[string]*vmTelemetryState
	vmMonitors       vmMonitorStore
	activityMu       sync.Mutex
	activity         *vmActivityStore
	activityEmitHook func(string)
	recentLogs       []string
	logCaptures      map[string][]*logCapture // emitLog source → captures (window_launch.go)
}

// desktopShellController owns desktop window lifecycle, system tray, IME
// bridge, UI health watchdog, theme/close-prompt state, plugin market/control
// server handles, and host capability probes. Zero-value safe.
type desktopShellController struct {
	pluginLifecycleMu  sync.Mutex
	shuttingDown       bool
	migratingData      bool // protected by mu until the old files have been cleaned up
	pluginsReloading   bool
	dataRootGen        uint64
	controlGen         uint64
	initCancel         context.CancelFunc
	initPluginMgr      *plugin.Manager
	launch             cli.WindowArgs // flags this window was started with (window_launch.go)
	launchPrevDataRoot string
	trayIcon           []byte // embedded PNG passed in from package main
	trayMgr            *tray.Manager
	allowQuit          bool
	quitMode           string
	imeBridge          *host.IMEBridge
	uiHealth           uiHealthState
	themeMode          string
	vmClosePrompts     sync.Map
	pluginMarket       *market.MarketClient
	controlServer      *control.Server
	runtimeKinds       *rt.KindRegistry
	appleVZProbe       hostsvc.ProbeCache
}
