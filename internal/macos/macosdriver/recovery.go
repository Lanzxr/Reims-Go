package macosdriver

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/Nwflower/reims-go/internal/macos/installer"
	"github.com/Nwflower/reims-go/internal/macos/reims"
	"github.com/Nwflower/reims-go/internal/macos/startprep"
)

func (d *ReimsMacOSDriver) enterRecovery(ctx context.Context, name string) (map[string]any, error) {
	c, active, err := d.startClient()
	if err != nil {
		return nil, err
	}
	det, release, err := startprep.LockMutableVM(ctx, c, name)
	if err != nil {
		return nil, err
	}
	defer release()
	running := det.State == "running"
	if running {
		scheduled := startprep.ReadRecoveryMarker(det.Directory) != "on"
		if scheduled {
			startprep.WriteRecoveryMarker(det.Directory, "want")
		}
		return map[string]any{"running": true, "scheduled": scheduled}, nil
	}
	if err := d.prefetchPinnedAssets(ctx, d.getConfig(), active, installer.PinnedOpenCoreAssets, nil); err != nil {
		return nil, err
	}
	if err := c.UpdateOpenCore(ctx, name, true, io.Discard, io.Discard); err != nil {
		return nil, err
	}
	startprep.WriteRecoveryMarker(det.Directory, "on")
	if err := d.replayGuestLang(ctx, det.Directory); err != nil {
		return nil, err
	}
	return map[string]any{"running": false}, nil
}

func (d *ReimsMacOSDriver) finishInstall(ctx context.Context, name string) (map[string]any, error) {
	c, active, err := d.startClient()
	if err != nil {
		return nil, err
	}
	det, release, err := startprep.LockMutableVM(ctx, c, name)
	if err != nil {
		return nil, err
	}
	defer release()
	if det.HasInstaller {
		if err := c.Eject(ctx, name, io.Discard, io.Discard); err != nil {
			return nil, err
		}
	}
	stripped := reims.StripProvisionArgs(reims.StripOfflineHelperArgs(det.ExtraArgs))
	setOpts := reims.SetOpts{Name: name}
	needSet, upgradedNVMe := false, false
	if shouldEnableNetworkAfterInstall(det) {
		on := true
		setOpts.Network = &on
		needSet = true
	}
	if det.HasInstaller && strings.EqualFold(det.DiskController, "ahci") {
		setOpts.DiskController = "nvme"
		needSet, upgradedNVMe = true, true
	}
	if stripped != det.ExtraArgs {
		setOpts.ExtraArgs = &stripped
		needSet = true
	}
	if needSet {
		if err := c.Set(ctx, setOpts, io.Discard, io.Discard); err != nil {
			return nil, err
		}
	}
	// Securely wipe REIMSPROV now; if VM is still running and holds a Windows
	// file handle, SecureRemoveProvisionImage records a pending-wipe marker so
	// prepareOfflineHelper finishes the wipe on the next cold start without
	// ever re-attaching the credential image.
	wipeErr := installer.SecureRemoveProvisionImage(det.Directory)
	running := det.State == "running"
	marker := startprep.ReadRecoveryMarker(det.Directory)
	recoveryPending := running && marker == "on"
	if running {
		switch marker {
		case "want":
			startprep.WriteRecoveryMarker(det.Directory, "")
		case "on":
			startprep.WriteRecoveryMarker(det.Directory, "restore")
		}
	} else {
		if marker == "on" || marker == "restore" {
			if err := d.prefetchPinnedAssets(ctx, d.getConfig(), active, installer.PinnedOpenCoreAssets, nil); err != nil {
				return nil, err
			}
			if err := c.UpdateOpenCore(ctx, name, false, io.Discard, io.Discard); err != nil {
				return nil, fmt.Errorf("restore OpenCore direct boot: %w", err)
			}
			startprep.WriteRecoveryMarker(det.Directory, "")
			if err := d.replayGuestLang(ctx, det.Directory); err != nil {
				return nil, err
			}
		} else if marker != "" {
			startprep.WriteRecoveryMarker(det.Directory, "")
		}
	}
	res := map[string]any{
		"running": running, "upgraded_nvme": upgradedNVMe,
		"installer_ejected": det.HasInstaller, "network_enabled": setOpts.Network != nil,
		"disk_controller_from": det.DiskController, "recovery_pending": recoveryPending,
		"helper_stripped": stripped != det.ExtraArgs,
		"provision_wiped": wipeErr == nil,
	}
	if wipeErr != nil {
		res["provision_wipe_error"] = wipeErr.Error()
	}
	return res, nil
}

func shouldEnableNetworkAfterInstall(det reims.VMDetail) bool {
	if det.Network {
		return false
	}
	rec, _ := reims.ReadNetworkRecord(det.Directory)
	mode := reims.EffectiveNetworkMode(det.Network, det.ExtraArgs, rec)
	return mode != "bridge" && mode != "proxy" && mode != "custom"
}

func (d *ReimsMacOSDriver) replayGuestLang(ctx context.Context, vmDir string) error {
	prep, err := startprep.New(d.getConfig(), func(string) {})
	if err != nil {
		return err
	}
	prep.ReplayGuestLang(ctx, vmDir)
	return nil
}
