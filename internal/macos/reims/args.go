package reims

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/Nwflower/reims-go/internal/host"
	"github.com/Nwflower/reims-go/internal/i18n"
	"github.com/Nwflower/reims-go/internal/macos/opencore"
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

func validDiskCache(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "default", "writeback", "none", "unsafe":
		return true
	default:
		return false
	}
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
