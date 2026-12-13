package reims

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/Nwflower/reims-go/internal/i18n"
)

// PacketBridgeID 是管理器主联网通道，区别于 Guest Tools 的专用管理通道。
const PacketBridgeID = "reimsbridge0"

// ProxyBridgeID 是管理器专属代理桥接主联网通道。
const ProxyBridgeID = "reimsproxy0"

func networkError(key string, cause error) *i18n.CodedError {
	return i18n.NewCodedError(i18n.EnUS, "E_NETWORK_"+strings.ToUpper(key), "network.err."+key, nil, cause)
}

// ShellArgs 按上游 shlex 规则拆分参数，也支持 command 输出的注释与续行。
// 完整命令可能包含 OSK，调用方不得记录输入或错误参数。
func ShellArgs(s string) ([]string, error) {
	var args []string
	var word strings.Builder
	var quote byte
	started := false
	flush := func() {
		if started {
			args = append(args, word.String())
			word.Reset()
			started = false
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote == '\'' {
			if c == '\'' {
				quote = 0
			} else {
				word.WriteByte(c)
			}
			continue
		}
		if c == '\\' && i+1 < len(s) {
			next := s[i+1]
			if next == '\n' {
				i++
				continue
			}
			if quote == 0 || strings.ContainsRune("\"\\$`", rune(next)) {
				word.WriteByte(next)
				started = true
				i++
				continue
			}
		}
		if quote == '"' {
			if c == '"' {
				quote = 0
			} else {
				word.WriteByte(c)
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			started = true
			continue
		}
		if c == '#' && !started {
			for i < len(s) && s[i] != '\n' {
				i++
			}
			continue
		}
		if strings.ContainsRune(" \t\r\n", rune(c)) {
			flush()
			continue
		}
		if c == '\\' && i == len(s)-1 {
			return nil, networkError("args_escape", nil)
		}
		word.WriteByte(c)
		started = true
	}
	if quote != 0 {
		return nil, networkError("args_quote", nil)
	}
	flush()
	return args, nil
}

func JoinShellArgs(args []string) string {
	quoted := make([]string, len(args))
	for i, arg := range args {
		if arg != "" && !strings.ContainsAny(arg, " \t\r\n'\"\\#$`;|&()<>") {
			quoted[i] = arg
		} else {
			quoted[i] = "'" + strings.ReplaceAll(arg, "'", "'\"'\"'") + "'"
		}
	}
	return strings.Join(quoted, " ")
}

func qemuFields(s string) []string {
	return strings.Split(strings.ReplaceAll(s, ",,", "\x00"), ",")
}

func qemuField(s, key string) string {
	var value string
	found := false
	for _, part := range qemuFields(s) {
		if strings.HasPrefix(part, key+"=") {
			if found {
				return "\x00duplicate"
			}
			found = true
			value = strings.ReplaceAll(strings.TrimPrefix(part, key+"="), "\x00", ",")
		}
	}
	return value
}

type mainNetwork struct {
	backend, device   string
	backends, devices int
}

func isMainNetworkID(id string) bool { return id == "net0" || id == PacketBridgeID || id == ProxyBridgeID }

func findMainNetwork(args []string) (mainNetwork, error) {
	var n mainNetwork
	for i := 0; i < len(args); i++ {
		arg := args[i]
		// 上游关闭内置网络时用 none 抑制 QEMU 默认网卡。
		if (arg == "-nic" || arg == "-net") && i+1 < len(args) && args[i+1] == "none" {
			i++
			continue
		}
		for _, option := range []string{"-nic", "-net", "-readconfig"} {
			if arg == option || strings.HasPrefix(arg, option+"=") {
				return n, networkError("args_entry", nil)
			}
		}
		if strings.HasPrefix(arg, "-netdev=") || strings.HasPrefix(arg, "-device=") {
			return n, networkError("args_separate", nil)
		}
		if arg != "-netdev" && arg != "-device" {
			continue
		}
		if i+1 >= len(args) {
			return n, networkError("args_value", nil)
		}
		value := args[i+1]
		if qemuField(value, "id") == "\x00duplicate" || qemuField(value, "netdev") == "\x00duplicate" {
			return n, networkError("args_duplicate_field", nil)
		}
		if arg == "-netdev" && isMainNetworkID(qemuField(value, "id")) {
			n.backend = value
			n.backends++
		}
		if arg == "-device" && isMainNetworkID(qemuField(value, "netdev")) {
			n.device = value
			n.devices++
		}
	}
	if n.backends > 1 || n.devices > 1 {
		return n, networkError("args_duplicate_main", nil)
	}
	return n, nil
}

func isPacketBridgeBackend(backend string) bool {
	return packetBackendSocket(backend) != "" || packetBackendPort(backend) > 0
}

func isProxyBridgeBackend(backend string) bool {
	return unixStreamSocketForID(backend, ProxyBridgeID) != ""
}

// NetworkMode 仅识别内置网络与管理器的桥接/代理通道（AF_UNIX 或兼容旧版回环 TCP），其他拓扑交由用户管理。
func NetworkMode(enabled bool, extra string) string {
	args, err := ShellArgs(extra)
	if err != nil {
		return "custom"
	}
	n, err := findMainNetwork(args)
	if err != nil || (enabled && (n.backends > 0 || n.devices > 0)) {
		return "custom"
	}
	if n.backends == 1 && n.devices == 1 && isPacketBridgeBackend(n.backend) && qemuField(n.device, "netdev") == PacketBridgeID {
		return "bridge"
	}
	if n.backends == 1 && n.devices == 1 && isProxyBridgeBackend(n.backend) && qemuField(n.device, "netdev") == ProxyBridgeID {
		return "proxy"
	}
	if n.backends > 0 || n.devices > 0 {
		return "custom"
	}
	if enabled {
		return "nat"
	}
	return "off"
}

func stripNetIDArgs(extra, netID string) string {
	args, err := ShellArgs(extra)
	if err != nil {
		return extra
	}
	clean := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		if i+1 < len(args) {
			if (args[i] == "-netdev" && qemuField(args[i+1], "id") == netID) ||
				(args[i] == "-device" && qemuField(args[i+1], "netdev") == netID) {
				i++
				continue
			}
		}
		clean = append(clean, args[i])
	}
	return JoinShellArgs(clean)
}

// StripPacketBridgeArgs 仅剥离管理器拥有的 reimsbridge0 桥接主网卡参数，不触碰用户自定义参数。
func StripPacketBridgeArgs(extra string) string {
	return stripNetIDArgs(extra, PacketBridgeID)
}

// StripProxyBridgeArgs 仅剥离管理器拥有的 reimsproxy0 代理主网卡参数，不触碰用户自定义参数。
func StripProxyBridgeArgs(extra string) string {
	return stripNetIDArgs(extra, ProxyBridgeID)
}

// BuildNetworkExtra 只替换 net0/reimsbridge0；保留其他网卡、设备与用户参数。
func BuildNetworkExtra(extra, mode string) (string, error) {
	if mode != "nat" && mode != "off" {
		return "", networkError("mode_invalid", nil)
	}
	args, err := cleanMainNetwork(StripGuestToolsNetworkArgs(extra))
	if err != nil {
		return "", err
	}
	return JoinShellArgs(args), nil
}

func cleanMainNetwork(extra string) ([]string, error) {
	args, err := ShellArgs(extra)
	if err != nil {
		return nil, err
	}
	_, err = findMainNetwork(args)
	if err != nil {
		return nil, err
	}
	clean := make([]string, 0, len(args)+4)
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if i+1 < len(args) {
			value := args[i+1]
			if (arg == "-netdev" && isMainNetworkID(qemuField(value, "id"))) || (arg == "-device" && isMainNetworkID(qemuField(value, "netdev"))) {
				i++
				continue
			}
			if arg == "-set" && strings.HasPrefix(value, "netdev.net0.") {
				if value != "netdev.net0.ipv6=on" && value != "netdev.net0.ipv6=off" {
					return nil, networkError("args_custom_override", nil)
				}
				i++
				continue
			}
		}
		clean = append(clean, arg)
	}
	return clean, nil
}

// CommandText 仅用于内存中的网络验证，禁止输出完整命令。
func (c *Client) CommandText(ctx context.Context, name string) (string, error) {
	var out, stderr bytes.Buffer
	if err := c.run(ctx, &out, &stderr, "command", name); err != nil {
		return "", networkError("args_generated_read", nil)
	}
	return out.String(), nil
}

func VerifyNetworkCommand(command, mode string) error {
	args, err := ShellArgs(command)
	if err != nil {
		return err
	}
	n, err := findMainNetwork(args)
	if err != nil {
		return err
	}
	if mode == "off" && n.backends == 0 && n.devices == 0 {
		return nil
	}
	if n.backends == 1 && n.devices == 1 {
		if mode == "bridge" && isPacketBridgeBackend(n.backend) && qemuField(n.device, "netdev") == PacketBridgeID {
			return nil
		}
		if mode == "proxy" && isProxyBridgeBackend(n.backend) && qemuField(n.device, "netdev") == ProxyBridgeID {
			return nil
		}
		if mode == "nat" && strings.HasPrefix(n.backend, "user,") {
			return nil
		}
	}
	return networkError("args_generated_mismatch", nil)
}

func packetBackendPort(backend string) int {
	if !strings.HasPrefix(backend, "stream,") || qemuField(backend, "id") != PacketBridgeID || qemuField(backend, "server") != "off" || qemuField(backend, "addr.type") != "inet" || qemuField(backend, "addr.host") != "127.0.0.1" {
		return 0
	}
	port, err := strconv.Atoi(qemuField(backend, "addr.port"))
	if err != nil || port < 1 || port > 65535 {
		return 0
	}
	return port
}

func unixStreamSocketForID(backend, expectedID string) string {
	if !strings.HasPrefix(backend, "stream,") || qemuField(backend, "id") != expectedID || qemuField(backend, "server") != "off" || qemuField(backend, "addr.type") != "unix" {
		return ""
	}
	path := strings.TrimSpace(qemuField(backend, "addr.path"))
	if path == "\x00duplicate" {
		return ""
	}
	return path
}

func packetBackendSocket(backend string) string {
	return unixStreamSocketForID(backend, PacketBridgeID)
}

func mainNetworkBackend(extra string) string {
	args, err := ShellArgs(extra)
	if err != nil {
		return ""
	}
	main, err := findMainNetwork(args)
	if err != nil {
		return ""
	}
	return main.backend
}

func PacketBridgePort(extra string) int {
	return packetBackendPort(mainNetworkBackend(extra))
}

func PacketBridgeSocket(extra string) string {
	return packetBackendSocket(mainNetworkBackend(extra))
}

// ProxyBridgeSocket 提取受控 reimsproxy0 代理通道的 AF_UNIX 套接字路径。
func ProxyBridgeSocket(extra string) string {
	return unixStreamSocketForID(mainNetworkBackend(extra), ProxyBridgeID)
}

// RequireUnixNetworkTransports 在恢复已封存参数前检查管理器拥有的全部帧通道。
func RequireUnixNetworkTransports(extra string) error {
	args, err := ShellArgs(extra)
	if err != nil {
		return err
	}
	for i := 0; i < len(args); i++ {
		option, value, inline := strings.Cut(args[i], "=")
		if option != "-netdev" && option != "-chardev" {
			continue
		}
		if !inline {
			if i+1 == len(args) {
				return networkError("legacy_transport", nil)
			}
			i++
			value = args[i]
		}
		id := qemuField(value, "id")
		for _, field := range qemuFields(value) {
			if (field == "id="+PacketBridgeID || field == "id="+ProxyBridgeID || field == "id=reimstools-out" || field == "id=reimstools-in") && id != strings.TrimPrefix(field, "id=") {
				return networkError("legacy_transport", nil)
			}
		}
		if option == "-netdev" && (id == PacketBridgeID || id == ProxyBridgeID) {
			if unixStreamSocketForID(value, id) == "" || hasQEMUField(value, "addr.host", "addr.port") {
				return networkError("legacy_transport", nil)
			}
		}
		if option == "-chardev" && (id == "reimstools-out" || id == "reimstools-in") {
			path := qemuField(value, "path")
			if !strings.HasPrefix(value, "socket,") || strings.TrimSpace(path) == "" || path == "\x00duplicate" || hasQEMUField(value, "host", "port") {
				return networkError("legacy_transport", nil)
			}
		}
	}
	return nil
}

func hasQEMUField(value string, keys ...string) bool {
	for _, field := range qemuFields(value) {
		key, _, ok := strings.Cut(field, "=")
		if ok {
			for _, expected := range keys {
				if key == expected {
					return true
				}
			}
		}
	}
	return false
}

// CheckManagedBridge preserves topology errors that NetworkMode represents as
// "custom". An unrelated custom backend can still be managed by the user.
func (r NetworkRecord) CheckManagedBridge(extra string) error {
	if r.Mode != "bridge" || !strings.Contains(extra, PacketBridgeID) {
		return nil
	}
	args, err := ShellArgs(extra)
	if err != nil {
		return err
	}
	for i, arg := range args {
		value, inline := strings.CutPrefix(arg, "-netdev=")
		if arg == "-netdev" && i+1 < len(args) {
			value = args[i+1]
		} else if !inline {
			continue
		}
		for _, field := range qemuFields(value) {
			if field == "id="+PacketBridgeID {
				_, err := findMainNetwork(args)
				return err
			}
		}
	}
	return nil
}

// SavedBridgeMAC reads the address of the device attached to reimsbridge0.
// QEMU assigns an address at runtime when the saved MAC is all zeros.
func SavedBridgeMAC(extra string) (string, error) {
	args, err := ShellArgs(extra)
	if err != nil {
		return "", err
	}
	main, err := findMainNetwork(args)
	if err != nil {
		return "", err
	}
	value := qemuField(main.device, "mac")
	if qemuField(main.device, "netdev") != PacketBridgeID || value == "\x00duplicate" {
		return "", networkError("args_mac_missing", nil)
	}
	id := qemuField(main.device, "id")
	for i := 0; i < len(args); i++ {
		option, assignment, inline := strings.Cut(args[i], "=")
		if option != "-set" && option != "--set" {
			continue
		}
		if !inline {
			i++
			if i == len(args) {
				return "", networkError("args_value", nil)
			}
			assignment = args[i]
		}
		key, mac, ok := strings.Cut(assignment, "=")
		if !strings.HasPrefix(key, "device.") || !strings.HasSuffix(key, ".mac") {
			continue
		}
		if !ok || id == "" {
			return "", networkError("args_mac_missing", nil)
		}
		if key == "device."+id+".mac" {
			value = mac
		}
	}
	if value == "" {
		return "", networkError("args_mac_missing", nil)
	}
	hw, err := net.ParseMAC(value)
	if err != nil || len(hw) != 6 || hw[0]&1 != 0 || hw.String() == "00:00:00:00:00:00" {
		return "", networkError("mac_invalid", err)
	}
	return hw.String(), nil
}

func MainNetworkMAC(command string) (string, error) {
	args, err := ShellArgs(command)
	if err != nil {
		return "", err
	}
	main, err := findMainNetwork(args)
	if err != nil {
		return "", err
	}
	value := qemuField(main.device, "mac")
	if value == "" || value == "\x00duplicate" {
		return "", networkError("args_mac_missing", nil)
	}
	return value, nil
}

func streamUnixTokens(netdevID, mac, socketPath string) ([]string, error) {
	hw, err := net.ParseMAC(strings.TrimSpace(mac))
	if err != nil || len(hw) != 6 || hw[0]&1 != 0 {
		return nil, networkError("mac_invalid", err)
	}
	socketPath = strings.TrimSpace(socketPath)
	if socketPath == "" {
		return nil, networkError("packet_loopback", nil)
	}
	netdevVal := fmt.Sprintf("stream,id=%s,server=off,addr.type=unix,addr.path=%s,reconnect-ms=1000", netdevID, EscapeQEMUOptPath(socketPath))
	if strings.ContainsAny(netdevVal, " \t") {
		netdevVal = `"` + strings.ReplaceAll(netdevVal, `"`, `\"`) + `"`
	}
	return []string{
		"-netdev", netdevVal,
		"-device", fmt.Sprintf("virtio-net-pci,netdev=%s,id=net0,mac=%s,addr=0x3", netdevID, strings.ToLower(hw.String())),
	}, nil
}

// PacketBridgeUnixTokens 为参数归属账本构造桥接主网卡的 AF_UNIX QEMU 参数片段，不再复制固化上游设备行。
func PacketBridgeUnixTokens(mac, socketPath string) ([]string, error) {
	return streamUnixTokens(PacketBridgeID, mac, socketPath)
}

// ProxyBridgeUnixTokens 为参数归属账本构造代理主网卡（reimsproxy0）的 AF_UNIX QEMU 参数片段。
func ProxyBridgeUnixTokens(mac, socketPath string) ([]string, error) {
	return streamUnixTokens(ProxyBridgeID, mac, socketPath)
}
