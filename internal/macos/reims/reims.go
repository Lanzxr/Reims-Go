package reims

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Nwflower/reims-go/internal/config"
	"github.com/Nwflower/reims-go/internal/driver"
	"github.com/Nwflower/reims-go/internal/host"
	"github.com/Nwflower/reims-go/internal/i18n"
	"github.com/Nwflower/reims-go/internal/macos/opencore"
	rt "github.com/Nwflower/reims-go/internal/runtime"
	"github.com/pelletier/go-toml/v2"
)

// Client wraps reims-ctl invocations using an isolated portable runtime.
type Client struct {
	Binary           string
	Env              []string
	Locale           i18n.Locale
	DisplayFixedMode bool

	imagesDir   string
	registryDir string
	probeGPUs   func() []host.GPUInfo
	statFile    func(string) (os.FileInfo, error)
	checkLaunch func(context.Context, io.Writer) error
}

func NewClient(cfg *config.Config, installed rt.Installed) *Client {
	c := &Client{
		Binary:           installed.ReimsCtlPath(),
		Env:              rt.BuildChildEnv(cfg, installed),
		DisplayFixedMode: installed.Manifest.HasCapability("display-fixed-mode"),
	}
	if cfg != nil {
		c.Locale = cfg.Locale
		if cfg.DataRoot != "" {
			selection := *cfg
			c.checkLaunch = func(ctx context.Context, warnings io.Writer) error {
				return rt.CheckLaunchASLR(ctx, selection, installed.QemuPath(), warnings)
			}
			c.imagesDir = cfg.ImagesDir()
			c.registryDir = filepath.Join(cfg.XDGConfigDir(), "reims-ctl")
			for _, entry := range c.Env {
				key, value, _ := strings.Cut(entry, "=")
				if strings.EqualFold(key, "REIMS_CTL_CONFIG_DIR") {
					c.registryDir = value
				}
			}
		}
	}
	return c
}

// IsWindowsRawDevicePath reports whether path targets a Windows raw disk,
// partition, or volume device path.
func IsWindowsRawDevicePath(path string) bool {
	return host.IsWindowsRawDevicePath(path)
}

// DiskPath resolves the system disk path returned by reims-ctl show.
func (d VMDetail) DiskPath() string {
	raw := strings.TrimSpace(d.Disk)
	if idx := strings.LastIndex(raw, " ("); idx > 0 && strings.HasSuffix(raw, ")") {
		raw = strings.TrimSpace(raw[:idx])
	}
	if IsWindowsRawDevicePath(raw) {
		return raw
	}
	raw = config.ExpandHomePath(raw)
	if filepath.IsAbs(raw) {
		return raw
	}
	if d.Directory == "" {
		return ""
	}
	if raw == "" {
		raw = "disk.qcow2"
	}
	return filepath.Join(d.Directory, raw)
}

type VMListItem = driver.VMListItem

type VMDetail struct {
	Name                   string `json:"name"`
	State                  string `json:"state"`
	Kind                   string `json:"kind"`
	Directory              string `json:"directory"`
	CPUs                   int    `json:"cpus"`
	Memory                 string `json:"memory"`
	Disk                   string `json:"disk"`
	DiskController         string `json:"disk_controller"`
	DiskCache              string `json:"disk_cache"`
	Graphics               string `json:"graphics"`
	Display                string `json:"display"`
	Displays               int    `json:"displays"`
	Resolution             string `json:"resolution"`
	AutoResolution         bool   `json:"auto_resolution"`
	GPU                    string `json:"gpu"`
	HasOpenCore            bool   `json:"has_opencore"`
	HasInstaller           bool   `json:"has_installer"`
	RecoveryMode           bool   `json:"recovery_mode"`
	InstallerPath          string `json:"installer_path,omitempty"`
	CPUModel               string `json:"cpu_model"`
	Audio                  bool   `json:"audio"`
	AudioBackend           string `json:"audio_backend,omitempty"`
	AudioRaw               string `json:"audio_raw"`
	Network                bool   `json:"network"`
	NetworkSummary         string `json:"network_summary"`
	NetworkMode            string `json:"network_mode"`
	SSHPort                int    `json:"ssh_port"`
	Logs                   bool   `json:"logs"`
	LogLevel               string `json:"log_level"`
	StopTimeout            int    `json:"stop_timeout"`
	Capture                bool   `json:"capture"`
	CaptureSupported       bool   `json:"capture_supported"`
	Borderless             bool   `json:"borderless"`
	ExtraArgs              string `json:"extra_args"`
	GuestToolsAttached     bool   `json:"guest_tools_attached"`
	GuestToolsConfigured   bool   `json:"guest_tools_configured"`
	GuestToolsConnected    bool   `json:"guest_tools_connected"`
	GuestToolsMountMode    string `json:"guest_tools_mount_mode,omitempty"`
	GuestToolsPreventSleep bool   `json:"guest_tools_prevent_sleep"`
	GuestToolsSleepActive  bool   `json:"guest_tools_sleep_active"`
	GuestToolsAgentVersion int    `json:"guest_tools_agent_version,omitempty"`
	// GuestToolsDropAccessDenied reflects the guest's live Network Volumes permission status.
	GuestToolsDropAccessDenied bool `json:"guest_tools_drop_access_denied"`
	// GuestToolsDisabled is set when the Guest Tools plugin is switched off.
	GuestToolsDisabled bool   `json:"guest_tools_disabled,omitempty"`
	SharedDir          string `json:"shared_dir,omitempty"`
	GuestLang          string `json:"guest_lang,omitempty"`
	// NestedVirt is the VM's nested-virtualization switch (vmstart.ReadVMNestedVirt).
	NestedVirt        bool         `json:"nested_virt"`
	NestedVirtInvalid bool         `json:"nested_virt_invalid,omitempty"`
	SuspendInfo       *SuspendInfo `json:"suspend_info,omitempty"`
}

type ValidationIssue struct {
	Field   string         `json:"field"`
	Code    string         `json:"code,omitempty"`
	Params  map[string]any `json:"params,omitempty"`
	Message string         `json:"message"`
}

type CreateOpts struct {
	Name       string `json:"name"`
	Dir        string `json:"dir,omitempty"`
	SourceMode string `json:"source_mode,omitempty"` // "apple" | "installer" | "disk"
	MacOS      string `json:"macos,omitempty"`
	// Offline makes --macos an offline installer of one release (13 to 20 GB)
	// that installs with no network; upstream advises the VM's network off then
	// (`reims-ctl create --help`, 3731afd). Network defaults to false with it.
	Offline        bool   `json:"offline,omitempty"`
	Installer      string `json:"installer,omitempty"`
	CPUs           int    `json:"cpus,omitempty"`
	Memory         string `json:"memory,omitempty"`
	DiskSize       string `json:"disk_size,omitempty"`
	Disk           string `json:"disk,omitempty"`
	DiskMode       string `json:"disk_mode,omitempty"`
	DiskController string `json:"disk_controller,omitempty"`
	DiskCache      string `json:"disk_cache,omitempty"`
	Graphics       string `json:"graphics,omitempty"`
	GPU            string `json:"gpu,omitempty"`
	Resolution     string `json:"resolution,omitempty"`
	AutoResolution *bool  `json:"auto_resolution,omitempty"`
	Displays       int    `json:"displays,omitempty"`
	Borderless     *bool  `json:"borderless,omitempty"`
	Capture        *bool  `json:"capture,omitempty"`
	Audio          *bool  `json:"audio,omitempty"`
	Network        *bool  `json:"network,omitempty"`
	NetworkMode    string `json:"network_mode,omitempty"`
	UplinkGUID     string `json:"uplink_guid,omitempty"`
	SSHPort        int    `json:"ssh_port,omitempty"`
	Logs           *bool  `json:"logs,omitempty"`
	GuestLang      string `json:"guest_lang,omitempty"`
	Start          bool   `json:"start,omitempty"`
}

type SetOpts struct {
	Name           string   `json:"name"`
	CPUs           int      `json:"cpus,omitempty"`
	Memory         string   `json:"memory,omitempty"`
	Graphics       string   `json:"graphics,omitempty"`
	Displays       int      `json:"displays,omitempty"`
	DiskController string   `json:"disk_controller,omitempty"`
	DiskCache      string   `json:"disk_cache,omitempty"`
	Resolution     string   `json:"resolution,omitempty"`
	AutoResolution *bool    `json:"auto_resolution,omitempty"`
	Borderless     *bool    `json:"borderless,omitempty"`
	Capture        *bool    `json:"capture,omitempty"`
	GPU            string   `json:"gpu,omitempty"`
	Logs           *bool    `json:"logs,omitempty"`
	LogLevel       string   `json:"log_level,omitempty"`
	Audio          *bool    `json:"audio,omitempty"`
	AudioBackend   string   `json:"audio_backend,omitempty"`
	Network        *bool    `json:"network,omitempty"`
	SSHPort        *int     `json:"ssh_port,omitempty"`
	StopTimeout    *int     `json:"stop_timeout,omitempty"`
	ExtraArgs      *string  `json:"extra_args,omitempty"`
	Env            []string `json:"env,omitempty"`
	GuestLang      string   `json:"guest_lang,omitempty"`
	// NestedVirt is Reims-Go's own switch (vmstart.SaveVMNestedVirt), not a reims-ctl option.
	NestedVirt *bool `json:"nested_virt,omitempty"`
}

var (
	reVMName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	reSizeG  = regexp.MustCompile(`(?i)^(\d+)\s*([GM])$`)
	reRes    = regexp.MustCompile(`^(\d{3,5})x(\d{3,5})$`)
	// reResIn finds a WIDTHxHEIGHT inside `show`'s display line (reRes is a
	// whole-value check and never matched there).
	reResIn = regexp.MustCompile(`\b\d{3,5}x\d{3,5}\b`)
	reMac   = regexp.MustCompile(`(?i),?\s*mac\s+[0-9a-f]{2}(:[0-9a-f]{2}){5}`)
)

// ParseSizeGB parses "16G" or "4096M" into gigabytes.
func ParseSizeGB(raw string) (float64, bool) {
	m := reSizeG.FindStringSubmatch(strings.TrimSpace(raw))
	if len(m) != 3 {
		return 0, false
	}
	v, err := strconv.ParseFloat(m[1], 64)
	if err != nil || v <= 0 {
		return 0, false
	}
	if strings.EqualFold(m[2], "M") {
		return v / 1024.0, true
	}
	return v, true
}

// ValidateCreate performs pre-save validation with localized issue messages.
func ValidateCreate(o CreateOpts, rep host.Report, loc i18n.Locale) []ValidationIssue {
	var issues []ValidationIssue
	if o.NetworkMode != "" && o.NetworkMode != "off" && o.NetworkMode != "nat" && o.NetworkMode != "bridge" && o.NetworkMode != "proxy" {
		issues = append(issues, ValidationIssue{Field: "network_mode", Code: "invalid_network_mode", Message: i18n.T(loc, "validate.invalid_network_mode")})
	}
	if o.NetworkMode == "bridge" && strings.TrimSpace(o.UplinkGUID) == "" {
		issues = append(issues, ValidationIssue{Field: "uplink_guid", Code: "bridge_uplink_required", Message: i18n.T(loc, "validate.bridge_uplink_required")})
	}
	name := strings.TrimSpace(o.Name)
	if !reVMName.MatchString(name) {
		issues = append(issues, ValidationIssue{Field: "name", Code: "invalid_name", Message: i18n.T(loc, "validate.invalid_name")})
	}
	if o.CPUs < 1 || (rep.LogicalCPUs > 0 && o.CPUs > rep.LogicalCPUs) {
		issues = append(issues, ValidationIssue{Field: "cpus", Code: "invalid_cpus", Message: i18n.T(loc, "validate.invalid_cpus", max(rep.LogicalCPUs, 1))})
	}
	if o.Memory != "" {
		memGB, ok := ParseSizeGB(o.Memory)
		if !ok || memGB < 2 {
			issues = append(issues, ValidationIssue{Field: "memory", Code: "invalid_memory", Message: i18n.T(loc, "validate.invalid_memory")})
		} else if rep.TotalRAMGB > 0 && memGB > rep.TotalRAMGB*0.85 {
			issues = append(issues, ValidationIssue{Field: "memory", Code: "memory_exceeds_host", Message: i18n.T(loc, "validate.memory_exceeds_host", memGB, rep.TotalRAMGB)})
		} else if rep.CommitLimitGB > 0 && memGB+host.StartMarginGB > rep.CommitLimitGB-2 {
			issues = append(issues, ValidationIssue{Field: "memory", Code: "memory_exceeds_commit", Message: i18n.T(loc, "validate.memory_exceeds_commit", memGB, rep.CommitLimitGB, host.RecommendedMemoryGB(rep))})
		}
	}
	if o.Offline && strings.TrimSpace(o.MacOS) == "" {
		issues = append(issues, ValidationIssue{Field: "macos", Code: "missing_release", Message: i18n.T(loc, "validate.missing_release")})
	}
	if o.Disk == "" && o.DiskSize != "" {
		diskGB, ok := ParseSizeGB(o.DiskSize)
		if !ok || diskGB < 32 {
			issues = append(issues, ValidationIssue{Field: "disk_size", Code: "invalid_disk_size", Message: i18n.T(loc, "validate.invalid_disk_size")})
		}
	}
	if o.Disk != "" {
		if IsWindowsRawDevicePath(o.Disk) {
			if mode := strings.ToLower(strings.TrimSpace(o.DiskMode)); mode != "" && mode != "in-place" && mode != "inplace" {
				issues = append(issues, ValidationIssue{Field: "disk_mode", Code: "raw_disk_in_place_only", Message: i18n.T(loc, "validate.raw_disk_in_place_only")})
			}
		} else if _, err := os.Stat(o.Disk); err != nil {
			issues = append(issues, ValidationIssue{Field: "disk", Code: "disk_not_found", Message: i18n.T(loc, "validate.disk_not_found")})
		}
	}
	if dc := strings.ToLower(strings.TrimSpace(o.DiskController)); dc != "" && dc != "nvme" && dc != "ahci" && dc != "virtio" {
		issues = append(issues, ValidationIssue{Field: "disk_controller", Code: "invalid_disk_controller", Message: i18n.T(loc, "validate.invalid_disk_controller")})
	}
	if !validDiskCache(o.DiskCache) {
		issues = append(issues, ValidationIssue{Field: "disk_cache", Code: "invalid_disk_cache", Message: i18n.T(loc, "validate.invalid_disk_cache")})
	}
	if o.Installer != "" {
		if _, err := os.Stat(o.Installer); err != nil {
			issues = append(issues, ValidationIssue{Field: "installer", Code: "installer_not_found", Message: i18n.T(loc, "validate.installer_not_found")})
		}
	}
	if o.GPU != "" && o.GPU != "auto" && strings.HasSuffix(strings.ToLower(o.GPU), ".json") {
		if _, err := os.Stat(o.GPU); err != nil {
			issues = append(issues, ValidationIssue{Field: "gpu", Code: "gpu_icd_not_found", Message: i18n.T(loc, "validate.gpu_icd_not_found")})
		}
	}
	if o.Resolution != "" && !reRes.MatchString(strings.TrimSpace(o.Resolution)) {
		issues = append(issues, ValidationIssue{Field: "resolution", Code: "invalid_resolution", Message: i18n.T(loc, "validate.invalid_resolution")})
	}
	if o.Displays != 0 && (o.Displays < 1 || o.Displays > 4) {
		issues = append(issues, ValidationIssue{Field: "displays", Code: "invalid_displays", Message: i18n.T(loc, "validate.invalid_displays")})
	}
	if o.SSHPort < 0 || o.SSHPort > 65535 {
		issues = append(issues, ValidationIssue{Field: "ssh_port", Code: "invalid_ssh_port", Message: i18n.T(loc, "validate.invalid_ssh_port")})
	}
	if strings.TrimSpace(o.GuestLang) != "" {
		if _, err := opencore.NormalizeGuestLang(o.GuestLang); err != nil {
			issues = append(issues, ValidationIssue{Field: "guest_lang", Code: "invalid_guest_lang", Message: i18n.T(loc, "validate.invalid_guest_lang")})
		}
	}
	return issues
}

// ValidateSet validates configuration edits with localized issue messages.
func ValidateSet(o SetOpts, current VMDetail, rep host.Report, loc i18n.Locale) []ValidationIssue {
	var issues []ValidationIssue
	if strings.TrimSpace(o.Name) == "" {
		issues = append(issues, ValidationIssue{Field: "name", Code: "missing_name", Message: i18n.T(loc, "validate.missing_name")})
	}
	if current.State == "suspended" {
		issues = append(issues, ValidationIssue{Field: "state", Code: "vm_suspended", Message: i18n.T(loc, "validate.vm_suspended")})
		return issues
	}
	if o.CPUs != 0 && (o.CPUs < 1 || (rep.LogicalCPUs > 0 && o.CPUs > rep.LogicalCPUs)) {
		issues = append(issues, ValidationIssue{Field: "cpus", Code: "invalid_cpus", Message: i18n.T(loc, "validate.invalid_cpus", max(rep.LogicalCPUs, 1))})
	}
	if o.Memory != "" {
		memGB, ok := ParseSizeGB(o.Memory)
		if !ok || memGB < 2 {
			issues = append(issues, ValidationIssue{Field: "memory", Code: "invalid_memory", Message: i18n.T(loc, "validate.invalid_memory")})
		} else if rep.TotalRAMGB > 0 && memGB > rep.TotalRAMGB*0.85 {
			issues = append(issues, ValidationIssue{Field: "memory", Code: "memory_exceeds_host", Message: i18n.T(loc, "validate.memory_exceeds_host", memGB, rep.TotalRAMGB)})
		} else if rep.CommitLimitGB > 0 && memGB+host.StartMarginGB > rep.CommitLimitGB-2 {
			issues = append(issues, ValidationIssue{Field: "memory", Code: "memory_exceeds_commit", Message: i18n.T(loc, "validate.memory_exceeds_commit", memGB, rep.CommitLimitGB, host.RecommendedMemoryGB(rep))})
		}
	}
	if o.Graphics != "" && current.Graphics != "" && o.Graphics != current.Graphics && current.State == "running" {
		issues = append(issues, ValidationIssue{Field: "graphics", Code: "graphics_requires_stop", Message: i18n.T(loc, "validate.graphics_requires_stop")})
	}
	if o.DiskController != "" && current.HasInstaller {
		issues = append(issues, ValidationIssue{Field: "disk_controller", Code: "eject_before_controller_change", Message: i18n.T(loc, "validate.eject_before_controller_change")})
	}
	if !validDiskCache(o.DiskCache) {
		issues = append(issues, ValidationIssue{Field: "disk_cache", Code: "invalid_disk_cache", Message: i18n.T(loc, "validate.invalid_disk_cache")})
	}
	if o.GPU != "" && o.GPU != "auto" && strings.HasSuffix(strings.ToLower(o.GPU), ".json") {
		if _, err := os.Stat(o.GPU); err != nil {
			issues = append(issues, ValidationIssue{Field: "gpu", Code: "gpu_icd_not_found", Message: i18n.T(loc, "validate.gpu_icd_not_found")})
		}
	}
	if o.Resolution != "" && !reRes.MatchString(strings.TrimSpace(o.Resolution)) {
		issues = append(issues, ValidationIssue{Field: "resolution", Code: "invalid_resolution", Message: i18n.T(loc, "validate.invalid_resolution")})
	}
	if o.Displays != 0 && (o.Displays < 1 || o.Displays > 4) {
		issues = append(issues, ValidationIssue{Field: "displays", Code: "invalid_displays", Message: i18n.T(loc, "validate.invalid_displays")})
	}
	if o.SSHPort != nil && (*o.SSHPort < 0 || *o.SSHPort > 65535) {
		issues = append(issues, ValidationIssue{Field: "ssh_port", Code: "invalid_ssh_port", Message: i18n.T(loc, "validate.invalid_ssh_port")})
	}
	if o.AudioBackend != "" {
		ab := strings.ToLower(strings.TrimSpace(o.AudioBackend))
		switch ab {
		case "auto", "dsound", "none", "wav", "dbus", "pipewire", "pa", "alsa", "sdl", "coreaudio":
		default:
			issues = append(issues, ValidationIssue{Field: "audio_backend", Code: "invalid_audio_backend", Message: i18n.T(loc, "validate.invalid_audio_backend", o.AudioBackend)})
		}
	}
	if strings.TrimSpace(o.GuestLang) != "" {
		if _, err := opencore.NormalizeGuestLang(o.GuestLang); err != nil {
			issues = append(issues, ValidationIssue{Field: "guest_lang", Code: "invalid_guest_lang", Message: i18n.T(loc, "validate.invalid_guest_lang")})
		}
	}
	return issues
}

// BuildCreateArgs converts CreateOpts into deterministic reims-ctl CLI arguments.
func BuildCreateArgs(o CreateOpts) ([]string, error) {
	if strings.TrimSpace(o.Name) == "" {
		return nil, fmt.Errorf("vm name is required")
	}
	args := []string{"create", o.Name}
	if o.Dir != "" {
		args = append(args, "--dir", o.Dir)
	}
	if o.MacOS != "" {
		args = append(args, "--macos", o.MacOS)
		if o.Offline {
			args = append(args, "--offline")
		}
	}
	if o.Installer != "" {
		args = append(args, "--installer", o.Installer)
	}
	if o.CPUs > 0 {
		args = append(args, "--cpus", strconv.Itoa(o.CPUs))
	}
	if o.Memory != "" {
		args = append(args, "--memory", o.Memory)
	}
	if o.DiskSize != "" && o.Disk == "" {
		args = append(args, "--disk-size", o.DiskSize)
	}
	if o.Disk != "" {
		args = append(args, "--disk", o.Disk)
		if o.DiskMode != "" {
			args = append(args, "--disk-mode", o.DiskMode)
		} else if IsWindowsRawDevicePath(o.Disk) {
			args = append(args, "--disk-mode", "in-place")
		}
	}
	if dcache := strings.ToLower(strings.TrimSpace(o.DiskCache)); dcache != "" && dcache != "default" {
		args = append(args, "--disk-cache", dcache)
	}
	if o.Graphics != "" {
		args = append(args, "--graphics", o.Graphics)
	}
	if o.GPU != "" {
		args = append(args, "--gpu", o.GPU)
	}
	if o.Resolution != "" {
		args = append(args, "--resolution", o.Resolution)
	}
	if o.Displays > 0 {
		args = append(args, "--displays", strconv.Itoa(o.Displays))
	}
	if o.Borderless != nil {
		args = append(args, "--borderless", strconv.FormatBool(*o.Borderless))
	}
	if o.Audio != nil {
		args = append(args, "--audio", strconv.FormatBool(*o.Audio))
	}
	if o.Network != nil {
		args = append(args, "--network", strconv.FormatBool(*o.Network))
	} else if o.Offline {
		args = append(args, "--network", "false")
	}
	if o.SSHPort > 0 {
		args = append(args, "--ssh-port", strconv.Itoa(o.SSHPort))
	}
	if o.Logs != nil {
		args = append(args, "--logs", strconv.FormatBool(*o.Logs))
	}
	if o.Start {
		args = append(args, "--start")
	}
	return args, nil
}

// EffectiveCreateDiskController returns the disk controller to apply to a newly
// created VM. Defaults to NVMe because upstream reims-ctl confirms macOS
// Recovery, installer, and installed macOS all support NVMe natively with lower
// I/O overhead and TRIM/discard (upstream 3731afd vm.rs:188-190, qemu.rs:389-394).
func EffectiveCreateDiskController(o CreateOpts) string {
	dc := strings.ToLower(strings.TrimSpace(o.DiskController))
	if dc == "" {
		return "nvme"
	}
	return dc
}

// EffectiveCreateCapture returns whether keyboard/mouse capture should be
// enabled on a newly created VM. Defaults to false (free pointer) so host
// shortcuts like Win key and Alt+Tab stay with Windows and users do not get
// trapped in the macOS window during Recovery/install; users can opt in via
// CreateOpts.Capture or VM Settings -> Keyboard & pointer.
func EffectiveCreateCapture(o CreateOpts) bool {
	if o.Capture != nil {
		return *o.Capture
	}
	return false
}

// PostCreateSetOptsWithCapture returns follow-up `reims-ctl set` options for defaults that
// `reims-ctl create` does not accept directly (upstream 3731afd defaults to
// SATA/AHCI and capture=true).
func PostCreateSetOptsWithCapture(o CreateOpts, captureSupported bool) (SetOpts, bool) {
	so := SetOpts{Name: o.Name}
	need := false
	if dc := EffectiveCreateDiskController(o); dc != "ahci" {
		so.DiskController = dc
		need = true
	}
	if captureSupported && !EffectiveCreateCapture(o) {
		off := false
		so.Capture = &off
		need = true
	}
	return so, need
}

// PreviewCreateCommandWithCapture formats the exact CLI command shown on Step 5 of the wizard.
func PreviewCreateCommandWithCapture(o CreateOpts, captureSupported bool) (string, error) {
	args, err := BuildCreateArgs(o)
	if err != nil {
		return "", err
	}
	quoteArgs := func(in []string) string {
		quoted := make([]string, 0, len(in)+1)
		quoted = append(quoted, "reims-ctl")
		for _, a := range in {
			if strings.ContainsAny(a, " \t\"") {
				quoted = append(quoted, strconv.Quote(a))
			} else {
				quoted = append(quoted, a)
			}
		}
		return strings.Join(quoted, " ")
	}
	cmd := quoteArgs(args)
	if so, ok := PostCreateSetOptsWithCapture(o, captureSupported); ok {
		if setArgs, err := BuildSetArgs(so); err == nil {
			cmd += " && " + quoteArgs(setArgs)
		}
	}
	return cmd, nil
}

// BuildSetArgs converts SetOpts into reims-ctl set CLI arguments.
func BuildSetArgs(o SetOpts) ([]string, error) {
	if strings.TrimSpace(o.Name) == "" {
		return nil, fmt.Errorf("vm name is required")
	}
	args := []string{"set", o.Name}
	if o.CPUs > 0 {
		args = append(args, "--cpus", strconv.Itoa(o.CPUs))
	}
	if o.Memory != "" {
		args = append(args, "--memory", o.Memory)
	}
	if o.Graphics != "" {
		args = append(args, "--graphics", o.Graphics)
	}
	if o.Displays > 0 {
		args = append(args, "--displays", strconv.Itoa(o.Displays))
	}
	if o.DiskController != "" {
		args = append(args, "--disk-controller", o.DiskController)
	}
	if dcache := strings.ToLower(strings.TrimSpace(o.DiskCache)); dcache != "" {
		args = append(args, "--disk-cache", dcache)
	}
	if o.Resolution != "" {
		args = append(args, "--resolution", o.Resolution)
	}
	if o.Borderless != nil {
		args = append(args, "--borderless", strconv.FormatBool(*o.Borderless))
	}
	if o.Capture != nil {
		args = append(args, "--capture", strconv.FormatBool(*o.Capture))
	}
	if o.GPU != "" {
		args = append(args, "--gpu", o.GPU)
	}
	if o.Logs != nil {
		args = append(args, "--logs", strconv.FormatBool(*o.Logs))
	}
	if o.LogLevel != "" {
		args = append(args, "--log-level", o.LogLevel)
	}
	if o.Audio != nil {
		args = append(args, "--audio", strconv.FormatBool(*o.Audio))
	}
	if o.AudioBackend != "" {
		args = append(args, "--audio-backend", o.AudioBackend)
	}
	if o.Network != nil {
		args = append(args, "--network", strconv.FormatBool(*o.Network))
	}
	if o.SSHPort != nil {
		args = append(args, "--ssh-port", strconv.Itoa(*o.SSHPort))
	}
	if o.StopTimeout != nil {
		args = append(args, "--stop-timeout", strconv.Itoa(*o.StopTimeout))
	}
	if o.ExtraArgs != nil {
		args = append(args, "--extra-args", *o.ExtraArgs)
	}
	for _, kv := range o.Env {
		if strings.TrimSpace(kv) != "" {
			args = append(args, "--env", kv)
		}
	}
	return args, nil
}

// HasCtlSetChanges reports whether SetOpts carries any fields handled by `reims-ctl set`.
func HasCtlSetChanges(o SetOpts) bool {
	args, err := BuildSetArgs(o)
	return err == nil && len(args) > 2
}

// showState keeps the leading word of `reims-ctl show`'s state line. While a
// VM runs it prints the PID too ("running (pid 22032)" from the runtime in use
// on 2026-11-28; older output had "running, pid 1234"), but `reims-ctl list`
// and every caller compare against the bare word, so a running VM would
// otherwise never read as "running".
func showState(v string) string {
	if i := strings.IndexFunc(v, func(r rune) bool { return r == ' ' || r == ',' || r == '(' || r == ':' }); i > 0 {
		return v[:i]
	}
	return v
}

// parseDisplayCount reads the count that starts `show`'s display line: a word
// ("one") or a number ("2"); 1 where there is neither.
func parseDisplayCount(v string) int {
	first := strings.ToLower(strings.TrimSpace(strings.SplitN(v, ",", 2)[0]))
	switch first {
	case "one":
		return 1
	case "two":
		return 2
	case "three":
		return 3
	case "four":
		return 4
	}
	if n, err := strconv.Atoi(first); err == nil && n >= 1 && n <= 4 {
		return n
	}
	return 1
}

func validDiskCache(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "default", "writeback", "none", "unsafe":
		return true
	default:
		return false
	}
}

// ParseShow parses the text output of `reims-ctl show <name>` while redacting MAC addresses.
// Paths under the user's home are abbreviated upstream (3731afd, cli.rs:1117,1189-1192).
func ParseShow(name, text string) VMDetail {
	d := VMDetail{
		Name:           name,
		Displays:       1,
		Resolution:     "1920x1080",
		DiskController: "ahci",
		DiskCache:      "default",
		Graphics:       "reims-vgpu",
		GPU:            "auto",
		Capture:        true,
		StopTimeout:    90,
	}
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || line == name {
			continue
		}
		// Keys are separated from values by 2+ spaces in `reims-ctl show`.
		parts := regexp.MustCompile(`\s{2,}`).Split(line, 2)
		if len(parts) != 2 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(parts[0]))
		v := strings.TrimSpace(parts[1])
		switch k {
		case "state":
			d.State = showState(v)
		case "kind":
			d.Kind = v
		case "directory":
			d.Directory = config.ExpandHomePath(v)
		case "cpus":
			d.CPUs, _ = strconv.Atoi(v)
		case "memory":
			d.Memory = v
		case "disk":
			d.Disk = v
			low := strings.ToLower(v)
			switch {
			case strings.Contains(low, "nvme"):
				d.DiskController = "nvme"
			case strings.Contains(low, "virtio"):
				d.DiskController = "virtio"
			default:
				d.DiskController = "ahci"
			}
		case "disk cache":
			if low := strings.ToLower(strings.TrimSpace(v)); low != "" {
				d.DiskCache = low
			}
		case "graphics":
			// "VMware SVGA, no GPU acceleration, in QEMU's window" (3731afd
			// cli.rs describe); older builds printed "vmware-svga".
			if low := strings.ToLower(v); strings.HasPrefix(low, "vmware svga") || strings.HasPrefix(low, "vmware-svga") {
				d.Graphics = "vmware-svga"
			} else {
				d.Graphics = "reims-vgpu"
			}
		case "display", "displays":
			// One display: "display  one, in a window opening at 1920x1080, ...";
			// more: "displays  2, in 2 windows opening at 1920x1080, ..." (3731afd).
			d.Display = v
			if m := reResIn.FindString(v); m != "" {
				d.Resolution = m
			}
			if strings.Contains(strings.ToLower(v), "borderless") {
				d.Borderless = true
			}
			d.Displays = parseDisplayCount(v)
		case "gpu":
			if strings.HasPrefix(strings.ToLower(v), "automatic") {
				d.GPU = "auto"
			} else {
				d.GPU = v
			}
		case "opencore":
			d.HasOpenCore = v != ""
		case "installer":
			d.HasInstaller = v != "" && !strings.EqualFold(v, "none")
			d.InstallerPath = config.ExpandHomePath(v)
		case "cpu model":
			d.CPUModel = v
		case "audio":
			d.AudioRaw = v
			low := strings.ToLower(strings.TrimSpace(v))
			d.Audio = low != "" && !strings.HasPrefix(low, "off")
			if d.Audio && low != "on" {
				d.AudioBackend = strings.TrimSpace(v)
			} else {
				d.AudioBackend = "auto"
			}
		case "network":
			// Redact MAC per docs/design-guidelines.md §3.
			d.NetworkSummary = strings.TrimSpace(reMac.ReplaceAllString(v, " (MAC configured)"))
			d.Network = !strings.EqualFold(v, "off") && !strings.EqualFold(v, "none")
			if d.SSHPort == 0 {
				if m := regexp.MustCompile(`ssh on [^:]+:(\d+)`).FindStringSubmatch(v); len(m) == 2 {
					d.SSHPort, _ = strconv.Atoi(m[1])
				}
			}
		case "ssh":
			if m := regexp.MustCompile(`(\d+)`).FindString(v); m != "" {
				d.SSHPort, _ = strconv.Atoi(m)
			}
		case "logs":
			d.Logs = strings.HasPrefix(strings.ToLower(v), "on")
			if m := regexp.MustCompile(`\(([^)]+)\)`).FindStringSubmatch(v); len(m) == 2 {
				d.LogLevel = m[1]
			}
		case "stop timeout":
			// "90 s", or "none: stop waits until the guest shuts down" for 0.
			if m := regexp.MustCompile(`(\d+)`).FindString(v); m != "" {
				d.StopTimeout, _ = strconv.Atoi(m)
			} else if strings.HasPrefix(strings.ToLower(v), "none") {
				d.StopTimeout = 0
			}
		case "capture":
			low := strings.ToLower(strings.TrimSpace(v))
			d.Capture = !strings.HasPrefix(low, "off") && !strings.HasPrefix(low, "false")
		case "extra args":
			d.ExtraArgs = v
		}
	}
	rec, _ := ReadNetworkRecord(d.Directory)
	d.NetworkMode = EffectiveNetworkMode(d.Network, d.ExtraArgs, rec)
	switch d.NetworkMode {
	case "bridge":
		d.NetworkSummary = "Npcap"
	case "proxy":
		d.NetworkSummary = "Proxy"
	}
	return d
}

func (c *Client) run(ctx context.Context, stdout, stderr io.Writer, args ...string) error {
	cmd := exec.CommandContext(ctx, c.Binary, args...)
	host.HideConsole(cmd)
	cmd.Env = c.Env
	if stdout != nil {
		cmd.Stdout = stdout
	}
	if stderr != nil {
		cmd.Stderr = stderr
	}
	return cmd.Run()
}

func (c *Client) List(ctx context.Context) ([]VMListItem, error) {
	var out, errBuf bytes.Buffer
	if err := c.run(ctx, &out, &errBuf, "list", "--json"); err != nil {
		return nil, fmt.Errorf("reims-ctl list: %w (%s)", err, strings.TrimSpace(errBuf.String()))
	}
	var list []VMListItem
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &list); err != nil {
		return nil, fmt.Errorf("parse list --json: %w", err)
	}
	return list, nil
}

func (c *Client) ListRaw(ctx context.Context) ([]map[string]any, error) {
	var out, errBuf bytes.Buffer
	if err := c.run(ctx, &out, &errBuf, "list", "--json"); err != nil {
		return nil, fmt.Errorf("reims-ctl list: %w (%s)", err, strings.TrimSpace(errBuf.String()))
	}
	var list []map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &list); err != nil {
		return nil, fmt.Errorf("parse list --json: %w", err)
	}
	return list, nil
}

func (c *Client) Show(ctx context.Context, name string) (VMDetail, error) {
	var out, errBuf bytes.Buffer
	if err := c.run(ctx, &out, &errBuf, "show", name); err != nil {
		return VMDetail{}, fmt.Errorf("reims-ctl show %s: %w (%s)", name, err, strings.TrimSpace(errBuf.String()))
	}
	d := ParseShow(name, out.String())
	d.CaptureSupported = c.AllowsSetCapture()
	applyBorderlessResolutionFallback(&d)
	return d, nil
}

func applyBorderlessResolutionFallback(d *VMDetail) {
	if !d.Borderless || d.Directory == "" || reResIn.FindString(d.Display) != "" {
		return
	}
	raw, _ := ReadConfiguredResolution(d.Directory)
	if res := strings.ToLower(strings.TrimSpace(raw)); reRes.MatchString(res) {
		d.Resolution = res
	}
}

// ReadConfiguredResolution reads the full display resolution, including per-display values.
func ReadConfiguredResolution(vmDir string) (raw string, found bool) {
	if vmDir == "" {
		return "", false
	}
	data, err := os.ReadFile(filepath.Join(vmDir, "vm.toml"))
	if err != nil {
		return "", false
	}
	var cfg struct {
		Display struct {
			Resolution *string
		}
	}
	if err := toml.Unmarshal(data, &cfg); err != nil || cfg.Display.Resolution == nil {
		return "", false
	}
	return *cfg.Display.Resolution, true
}

// ReadConfiguredEnv reads a per-VM environment override from reims-ctl's extra_env table.
func ReadConfiguredEnv(vmDir, key string) (string, bool) {
	if vmDir == "" {
		return "", false
	}
	data, err := os.ReadFile(filepath.Join(vmDir, "vm.toml"))
	if err != nil {
		return "", false
	}
	var cfg struct {
		ExtraEnv map[string]string `toml:"extra_env"`
	}
	if err := toml.Unmarshal(data, &cfg); err != nil {
		return "", false
	}
	value, ok := cfg.ExtraEnv[key]
	return value, ok
}

func (c *Client) ReadLogs(ctx context.Context, name string, serial bool) (string, error) {
	args := []string{"logs", name}
	if serial {
		args = append(args, "--serial")
	}
	var out, errBuf bytes.Buffer
	if err := c.run(ctx, &out, &errBuf, args...); err != nil {
		msg := strings.TrimSpace(errBuf.String())
		if msg == "" {
			msg = err.Error()
		}
		return out.String(), fmt.Errorf("%s", msg)
	}
	return out.String(), nil
}

func (c *Client) Create(ctx context.Context, o CreateOpts, stdout, stderr io.Writer) error {
	args, err := BuildCreateArgs(o)
	if err != nil {
		return err
	}
	if c.imagesDir == "" || o.Disk == "" {
		return c.run(ctx, stdout, stderr, args...)
	}
	return c.createWithDisk(ctx, o, args, stdout, stderr)
}

func (c *Client) Set(ctx context.Context, o SetOpts, stdout, stderr io.Writer) error {
	skipCapture := o.Capture != nil && !c.AllowsSetCapture()
	if skipCapture {
		o.Capture = nil
	}
	args, err := BuildSetArgs(o)
	if err != nil {
		return err
	}
	if skipCapture && len(args) == 2 {
		return nil
	}
	return c.run(ctx, stdout, stderr, args...)
}

func (c *Client) Start(ctx context.Context, name string, stdout, stderr io.Writer) error {
	release, err := c.LockDiskForWrite(ctx, name, "")
	if err != nil {
		return err
	}
	defer release()
	if c.checkLaunch != nil {
		if err := c.checkLaunch(ctx, stderr); err != nil {
			return err
		}
	}
	return c.run(ctx, stdout, stderr, "start", name)
}

func (c *Client) Stop(ctx context.Context, name string, stdout, stderr io.Writer, flags ...string) error {
	args := append([]string{"stop"}, flags...)
	return c.run(ctx, stdout, stderr, append(args, name)...)
}

func (c *Client) StopForce(ctx context.Context, name string, stdout, stderr io.Writer) error {
	return c.Stop(ctx, name, stdout, stderr, "--force")
}

func (c *Client) Eject(ctx context.Context, name string, stdout, stderr io.Writer) error {
	return c.run(ctx, stdout, stderr, "eject", name)
}

// Insert attaches an installer or recovery image for the VM's next start
// (`reims-ctl insert NAME PATH`, upstream 3731afd cli.rs:95, 694-701).
func (c *Client) Insert(ctx context.Context, name, path string, stdout, stderr io.Writer) error {
	return c.run(ctx, stdout, stderr, "insert", name, path)
}

// BuildUpdateOpenCoreArgs builds `reims-ctl update-opencore` arguments
// (upstream 3731afd cli.rs:101-108, 706-715). Uses `=` form so clap's
// optional flag value never consumes the positional VM name.
func BuildUpdateOpenCoreArgs(name string, bootSelection bool) []string {
	flag := "--boot-selection=false"
	if bootSelection {
		flag = "--boot-selection=true"
	}
	return []string{"update-opencore", name, flag}
}

func (c *Client) UpdateOpenCore(ctx context.Context, name string, bootSelection bool, stdout, stderr io.Writer) error {
	return c.run(ctx, stdout, stderr, BuildUpdateOpenCoreArgs(name, bootSelection)...)
}

// BuildDeleteArgs builds `reims-ctl delete` arguments. Always passes --yes
// because reims-ctl prompts interactively on stdin when omitted and exits 0
// with "nothing deleted" on EOF (upstream reims-vgpu 3731afd cli.rs:1089-1099).
func BuildDeleteArgs(name string, keepFiles bool) []string {
	args := []string{"delete", "--yes", name}
	if keepFiles {
		args = append(args, "--keep-files")
	}
	return args
}

func (c *Client) Delete(ctx context.Context, name string, keepFiles bool, stdout, stderr io.Writer) error {
	removeVM := func() error {
		return c.run(ctx, stdout, stderr, BuildDeleteArgs(name, keepFiles)...)
	}
	if c.imagesDir == "" && c.registryDir == "" {
		return removeVM()
	}
	return c.deleteWithCoW(ctx, name, keepFiles, stdout, removeVM)
}

// IsRunning reports whether the VM runs, either in d or in a fresh list.
func (c *Client) IsRunning(ctx context.Context, d VMDetail) bool {
	if d.State == "running" {
		return true
	}
	list, err := c.List(ctx)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(list, func(vm VMListItem) bool { return vm.Name == d.Name && vm.State == "running" })
}
