package reims

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
)

// NetworkRecordFile 保存该虚拟机的声明式网络意图（模式 + 出口）与事务恢复记录，仅位于 VM 目录，不写日志。
const NetworkRecordFile = ".reims-go-network.json"

type NetworkRecord struct {
	Version            int    `json:"version"`
	Mode               string `json:"mode,omitempty"`
	PacketPort         int    `json:"packet_port,omitempty"`
	SocketPath         string `json:"socket_path,omitempty"`
	UplinkGUID         string `json:"uplink_guid,omitempty"`
	Pending            bool   `json:"pending,omitempty"`
	Corrupt            bool   `json:"-"`
	PreviousMode       string `json:"previous_mode,omitempty"`
	PreviousNetwork    bool   `json:"previous_network,omitempty"`
	PreviousExtra      string `json:"previous_extra,omitempty"`
	PreviousUplinkGUID string `json:"previous_uplink_guid,omitempty"`
}

// ReadNetworkRecord 读取 VM 目录中的网络意图与恢复记录。
// 文件缺失返回零值；JSON 损坏或版本不支持时不直接阻断读取，而是返回 Corrupt=true, Pending=true 供界面保留修复入口。
func ReadNetworkRecord(dir string) (NetworkRecord, error) {
	var record NetworkRecord
	if strings.TrimSpace(dir) == "" {
		return record, nil
	}
	raw, err := os.ReadFile(filepath.Join(dir, NetworkRecordFile))
	if errors.Is(err, os.ErrNotExist) {
		return record, nil
	}
	if err != nil {
		return record, err
	}
	if json.Unmarshal(raw, &record) != nil || record.Version != 1 {
		return NetworkRecord{Corrupt: true, Pending: true}, nil
	}
	// 兼容旧版未写入 mode 字段的桥接记录。
	if record.Mode == "" && (record.SocketPath != "" || record.PacketPort > 0 || record.UplinkGUID != "") {
		record.Mode = "bridge"
	}
	return record, nil
}

// SaveNetworkRecord 原子写入 VM 目录的网络意图与恢复记录。
func SaveNetworkRecord(dir string, record NetworkRecord) error {
	if strings.TrimSpace(dir) == "" {
		return networkError("directory_missing", nil)
	}
	if record.Version == 0 {
		record.Version = 1
	}
	raw, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(dir, NetworkRecordFile), raw, 0o600)
}

// writeFileAtomic replaces path via a same-directory temp file and rename.
// Package reims cannot import internal/atomicfile (see archtest macosHostImports).
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// RemoveNetworkRecord 删除网络记录文件（不存在视为成功）。
func RemoveNetworkRecord(dir string) error {
	if strings.TrimSpace(dir) == "" {
		return nil
	}
	err := os.Remove(filepath.Join(dir, NetworkRecordFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// EffectiveNetworkMode 结合 vm.toml 内置网络开关、extra_args 及声明式网络记录判定生效网络模式。
// 用户在 extra_args 手写的自定义主网络始终识别为 custom；采用账本贡献参数后，关机态未写入 extra_args 也能按意图识别为 bridge。
func EffectiveNetworkMode(networkEnabled bool, extraArgs string, record NetworkRecord) string {
	rawMode := NetworkMode(networkEnabled, extraArgs)
	if rawMode == "custom" || rawMode == "bridge" || rawMode == "proxy" {
		return rawMode
	}
	if !record.Corrupt && (record.Mode == "bridge" || record.Mode == "proxy") && !networkEnabled {
		return record.Mode
	}
	return rawMode
}

// ReadVMNetworkEnabled 只读解析 vm.toml 中 [network] 节的 enabled 字段（永不改写 vm.toml）。
func ReadVMNetworkEnabled(vmDir string) (bool, bool) {
	if strings.TrimSpace(vmDir) == "" {
		return false, false
	}
	raw, err := os.ReadFile(filepath.Join(vmDir, "vm.toml"))
	if err != nil {
		return false, false
	}
	inNetwork := false
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			section := strings.TrimSpace(trimmed[1 : len(trimmed)-1])
			inNetwork = strings.EqualFold(section, "network")
			continue
		}
		if !inNetwork {
			continue
		}
		key, val, ok := strings.Cut(trimmed, "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(key), "enabled") {
			continue
		}
		if idx := strings.IndexByte(val, '#'); idx >= 0 {
			val = val[:idx]
		}
		val = strings.ToLower(strings.TrimSpace(val))
		if val == "true" {
			return true, true
		}
		if val == "false" {
			return false, true
		}
		return false, false
	}
	return false, false
}

// ReadVMNetworkMAC 只读解析 vm.toml 中 [network] 节的 mac 字段（永不改写 vm.toml）。
// 即使 network.enabled=false（停机或刚从关闭切桥接），reims-ctl 仍保留该字段，避免为读 MAC 临时开关 network=on。
func ReadVMNetworkMAC(vmDir string) (string, error) {
	if strings.TrimSpace(vmDir) == "" {
		return "", networkError("directory_missing", nil)
	}
	raw, err := os.ReadFile(filepath.Join(vmDir, "vm.toml"))
	if err != nil {
		return "", networkError("args_mac_missing", err)
	}
	inNetwork := false
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			section := strings.TrimSpace(trimmed[1 : len(trimmed)-1])
			inNetwork = strings.EqualFold(section, "network")
			continue
		}
		if !inNetwork {
			continue
		}
		key, val, ok := strings.Cut(trimmed, "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(key), "mac") {
			continue
		}
		if idx := strings.IndexByte(val, '#'); idx >= 0 {
			val = val[:idx]
		}
		val = strings.Trim(strings.TrimSpace(val), `"'`)
		if hw, err := net.ParseMAC(val); err == nil && len(hw) == 6 && hw[0]&1 == 0 {
			return strings.ToLower(hw.String()), nil
		}
		return "", networkError("mac_invalid", nil)
	}
	return "", networkError("args_mac_missing", nil)
}

// VMUnixSocketPath 为桥接主通道或 Guest Tools 管理中继生成受 108 字节 sun_path 限制保护的 AF_UNIX 路径。
func VMUnixSocketPath(vmDir, tmpDir, vmName, fileName string) string {
	if vmDir != "" {
		cand := filepath.Join(vmDir, fileName)
		if len(cand) <= 100 {
			return cand
		}
	}
	sum := sha256.Sum256([]byte(strings.ToLower(vmName) + ":" + strings.ToLower(filepath.Clean(vmDir)) + ":" + fileName))
	short := hex.EncodeToString(sum[:6])
	name := "rg-" + short + ".sock"
	if tmpDir != "" {
		cand := filepath.Join(tmpDir, name)
		if len(cand) <= 100 {
			return cand
		}
	}
	if cacheDir, err := os.UserCacheDir(); err == nil && cacheDir != "" {
		cand := filepath.Join(cacheDir, "reims-go", "s", name)
		if len(cand) <= 100 {
			return cand
		}
	}
	if tmpDir != "" {
		return filepath.Join(tmpDir, name)
	}
	return filepath.Join(vmDir, name)
}

func escapeQEMUOptPath(path string) string {
	escaped := strings.ReplaceAll(path, `\`, `/`)
	return strings.ReplaceAll(escaped, ",", ",,")
}
