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

	"github.com/Nwflower/reims-go/pkg/atomicfile"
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
	return atomicfile.Write(filepath.Join(dir, NetworkRecordFile), raw, 0o600)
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
	doc, err := ReadVMToml(vmDir)
	if err != nil {
		return false, false
	}
	return doc.NetworkEnabled()
}

// ReadVMNetworkMAC 只读解析 vm.toml 中 [network] 节的 mac 字段（永不改写 vm.toml）。
// 即使 network.enabled=false（停机或刚从关闭切桥接），reims-ctl 仍保留该字段，避免为读 MAC 临时开关 network=on。
func ReadVMNetworkMAC(vmDir string) (string, error) {
	if strings.TrimSpace(vmDir) == "" {
		return "", networkError("directory_missing", nil)
	}
	doc, err := ReadVMToml(vmDir)
	if err != nil {
		return "", networkError("args_mac_missing", err)
	}
	rawMAC, ok := doc.NetworkMAC()
	if !ok {
		return "", networkError("args_mac_missing", nil)
	}
	val := strings.TrimSpace(rawMAC)
	if hw, err := net.ParseMAC(val); err == nil && len(hw) == 6 && hw[0]&1 == 0 {
		return strings.ToLower(hw.String()), nil
	}
	return "", networkError("mac_invalid", nil)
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

// EscapeQEMUOptPath normalizes Windows separators and escapes commas in QEMU option values.
func EscapeQEMUOptPath(path string) string {
	escaped := strings.ReplaceAll(path, `\`, `/`)
	return strings.ReplaceAll(escaped, ",", ",,")
}
