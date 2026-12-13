package reims

import (
	"strconv"
	"strings"

	"github.com/Nwflower/reims-go/internal/config"
)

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
		parts := reShowCols.Split(line, 2)
		if len(parts) != 2 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(parts[0]))
		v := strings.TrimSpace(parts[1])
		switch k {
		case "state":
			d.State = showState(v)
			d.Headless = d.State == "running" && strings.Contains(strings.ToLower(v), "headless")
		case "kind":
			d.Kind = v
		case "directory":
			d.Directory = config.ExpandHomePath(v)
		case "qmp socket":
			d.QMPSocket = v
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
				if m := reShowSSHOn.FindStringSubmatch(v); len(m) == 2 {
					d.SSHPort, _ = strconv.Atoi(m[1])
				}
			}
		case "ssh":
			if m := reShowDigits.FindString(v); m != "" {
				d.SSHPort, _ = strconv.Atoi(m)
			}
		case "logs":
			d.Logs = strings.HasPrefix(strings.ToLower(v), "on")
			if m := reShowParen.FindStringSubmatch(v); len(m) == 2 {
				d.LogLevel = m[1]
			}
		case "stop timeout":
			// "90 s", or "none: stop waits until the guest shuts down" for 0.
			if m := reShowDigits.FindString(v); m != "" {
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
	doc, err := ReadVMToml(vmDir)
	if err != nil {
		return "", false
	}
	return doc.DisplayResolution()
}

// ReadConfiguredEnv reads a per-VM environment override from reims-ctl's extra_env table.
func ReadConfiguredEnv(vmDir, key string) (string, bool) {
	doc, err := ReadVMToml(vmDir)
	if err != nil {
		return "", false
	}
	return doc.ExtraEnv(key)
}
