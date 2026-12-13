package reims

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestShellArgsAndJoin(t *testing.T) {
	in := "-cpu host -device 'virtio-net-pci,id=net0' # trailing comment\n-drive \"file=C:/a b/c.img\" \\\n-no-reboot"
	args, err := ShellArgs(in)
	if err != nil {
		t.Fatalf("ShellArgs: %v", err)
	}
	want := []string{"-cpu", "host", "-device", "virtio-net-pci,id=net0", "-drive", "file=C:/a b/c.img", "-no-reboot"}
	if len(args) != len(want) {
		t.Fatalf("ShellArgs len = %d (%v), want %d (%v)", len(args), args, len(want), want)
	}
	for i := range want {
		if args[i] != want[i] {
			t.Fatalf("arg[%d] = %q, want %q", i, args[i], want[i])
		}
	}

	joined := JoinShellArgs(args)
	roundTrip, err := ShellArgs(joined)
	if err != nil {
		t.Fatalf("round-trip ShellArgs(%q): %v", joined, err)
	}
	if len(roundTrip) != len(want) {
		t.Fatalf("round-trip len = %d, want %d", len(roundTrip), len(want))
	}

	if _, err := ShellArgs(`-cpu "unterminated`); err == nil {
		t.Fatal("expected error for unterminated quote")
	}
	if _, err := ShellArgs(`-cpu host\`); err == nil {
		t.Fatal("expected error for trailing backslash")
	}
}

func TestSavedBridgeMACUsesFinalDeviceOverride(t *testing.T) {
	const args = "-netdev stream,id=reimsbridge0,server=off,addr.type=unix,addr.path=bridge.sock -device virtio-net-pci,id=net0,netdev=reimsbridge0,mac=52:54:00:00:00:01"
	for _, tc := range []struct{ extra, want string }{
		{" -set device.net0.mac=52:54:00:aa:bb:cc", "52:54:00:aa:bb:cc"},
		{" -set device.other.mac=52:54:00:aa:bb:cc", "52:54:00:00:00:01"},
		{" -set device.net0.mac=52:54:00:aa:bb:cc -set device.net0.mac=52:54:00:11:22:33", "52:54:00:11:22:33"},
		{" -set device.net0.mac=01:00:5e:00:00:01", ""},
	} {
		got, err := SavedBridgeMAC(args + tc.extra)
		if got != tc.want || (err != nil) != (tc.want == "") {
			t.Errorf("%s: got %q, %v", tc.extra, got, err)
		}
	}
}

func TestNetworkModesAndUnixTokens(t *testing.T) {
	mac := "52:54:00:aa:bb:cc"
	sock := `E:\Data\vm\bridge.sock`
	tokens, err := PacketBridgeUnixTokens(mac, sock)
	if err != nil {
		t.Fatalf("PacketBridgeUnixTokens: %v", err)
	}
	extra := strings.Join(tokens, " ")

	if got := NetworkMode(false, extra); got != "bridge" {
		t.Fatalf("NetworkMode(unix bridge) = %q, want bridge", got)
	}
	if got := PacketBridgeSocket(extra); got != "E:/Data/vm/bridge.sock" {
		t.Fatalf("PacketBridgeSocket = %q, want E:/Data/vm/bridge.sock", got)
	}
	if got := PacketBridgePort(extra); got != 0 {
		t.Fatalf("PacketBridgePort(unix) = %d, want 0", got)
	}
	if err := VerifyNetworkCommand("qemu-system-x86_64 "+extra, "bridge"); err != nil {
		t.Fatalf("VerifyNetworkCommand(unix bridge): %v", err)
	}
	if got := StripPacketBridgeArgs("-cpu host " + extra + " -usb"); got != "-cpu host -usb" {
		t.Fatalf("StripPacketBridgeArgs = %q, want '-cpu host -usb'", got)
	}

	// Legacy TCP bridge detection still works for pre-upgrade running/suspended VMs.
	legacy := "-cpu host -netdev stream,id=" + PacketBridgeID + ",server=off,addr.type=inet,addr.host=127.0.0.1,addr.port=12363,reconnect-ms=1000" +
		" -device virtio-net-pci,netdev=" + PacketBridgeID + ",id=net0,mac=" + mac + ",addr=0x3"
	if got := NetworkMode(false, legacy); got != "bridge" {
		t.Fatalf("NetworkMode(legacy tcp) = %q, want bridge", got)
	}
	if got := PacketBridgePort(legacy); got != 12363 {
		t.Fatalf("PacketBridgePort(legacy) = %d, want 12363", got)
	}
	if got := StripPacketBridgeArgs(legacy); got != "-cpu host" {
		t.Fatalf("StripPacketBridgeArgs(legacy) = %q, want '-cpu host'", got)
	}

	// Intent-only bridge record (stopped VM without extra_args) resolves as bridge.
	rec := NetworkRecord{Version: 1, Mode: "bridge", UplinkGUID: "{1111}"}
	if got := EffectiveNetworkMode(false, "-cpu host", rec); got != "bridge" {
		t.Fatalf("EffectiveNetworkMode(intent) = %q, want bridge", got)
	}
	// Custom user netdev always overrides intent record.
	if got := EffectiveNetworkMode(false, "-netdev user,id=net0 -device virtio-net-pci,netdev=net0", rec); got != "custom" {
		t.Fatalf("EffectiveNetworkMode(custom) = %q, want custom", got)
	}
	// Corrupt record does not falsely claim bridge.
	if got := EffectiveNetworkMode(false, "", NetworkRecord{Corrupt: true, Pending: true}); got != "off" {
		t.Fatalf("EffectiveNetworkMode(corrupt) = %q, want off", got)
	}

	// Proxy mode (AF_UNIX reimsproxy0) and intent-only proxy record.
	proxySock := `E:\Data\vm\proxy.sock`
	proxyTokens, err := ProxyBridgeUnixTokens(mac, proxySock)
	if err != nil {
		t.Fatalf("ProxyBridgeUnixTokens: %v", err)
	}
	proxyExtra := strings.Join(proxyTokens, " ")
	if got := NetworkMode(false, proxyExtra); got != "proxy" {
		t.Fatalf("NetworkMode(unix proxy) = %q, want proxy", got)
	}
	if got := ProxyBridgeSocket(proxyExtra); got != "E:/Data/vm/proxy.sock" {
		t.Fatalf("ProxyBridgeSocket = %q, want E:/Data/vm/proxy.sock", got)
	}
	if err := VerifyNetworkCommand("qemu-system-x86_64 "+proxyExtra, "proxy"); err != nil {
		t.Fatalf("VerifyNetworkCommand(unix proxy): %v", err)
	}
	if got := StripProxyBridgeArgs("-cpu host " + proxyExtra + " -usb"); got != "-cpu host -usb" {
		t.Fatalf("StripProxyBridgeArgs = %q, want '-cpu host -usb'", got)
	}
	proxyRec := NetworkRecord{Version: 1, Mode: "proxy", SocketPath: proxySock}
	if got := EffectiveNetworkMode(false, "-cpu host", proxyRec); got != "proxy" {
		t.Fatalf("EffectiveNetworkMode(proxy intent) = %q, want proxy", got)
	}
}

func TestReadNetworkRecordAndVMConfig(t *testing.T) {
	dir := t.TempDir()

	// Missing record -> zero value, no error.
	rec, err := ReadNetworkRecord(dir)
	if err != nil || rec.Version != 0 || rec.Corrupt {
		t.Fatalf("missing record = (%+v, %v)", rec, err)
	}

	// Corrupt JSON -> Corrupt=true, Pending=true, NO blocking error.
	if err := os.WriteFile(filepath.Join(dir, NetworkRecordFile), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	rec, err = ReadNetworkRecord(dir)
	if err != nil || !rec.Corrupt || !rec.Pending {
		t.Fatalf("corrupt record = (%+v, %v), want Corrupt=true Pending=true err=nil", rec, err)
	}

	// Unsupported version -> Corrupt=true, Pending=true, NO blocking error.
	if err := os.WriteFile(filepath.Join(dir, NetworkRecordFile), []byte(`{"version":99}`), 0o600); err != nil {
		t.Fatal(err)
	}
	rec, err = ReadNetworkRecord(dir)
	if err != nil || !rec.Corrupt || !rec.Pending {
		t.Fatalf("bad version record = (%+v, %v), want Corrupt=true Pending=true err=nil", rec, err)
	}

	// Valid save + round-trip.
	want := NetworkRecord{Version: 1, Mode: "bridge", UplinkGUID: "{guid}", SocketPath: filepath.Join(dir, "bridge.sock")}
	if err := SaveNetworkRecord(dir, want); err != nil {
		t.Fatalf("SaveNetworkRecord: %v", err)
	}
	rec, err = ReadNetworkRecord(dir)
	if err != nil || rec.Corrupt || rec.Mode != "bridge" || rec.UplinkGUID != "{guid}" || rec.SocketPath != want.SocketPath {
		t.Fatalf("saved record = (%+v, %v)", rec, err)
	}

	// ReadVMNetworkMAC & ReadVMNetworkEnabled read vm.toml even when enabled = false.
	toml := "[vm]\nname = \"mac\"\n\n[network]\nenabled = false # bridged\nmac = \"02:00:00:00:00:01\"\n"
	if err := os.WriteFile(filepath.Join(dir, "vm.toml"), []byte(toml), 0o600); err != nil {
		t.Fatal(err)
	}
	mac, err := ReadVMNetworkMAC(dir)
	if err != nil || mac != "02:00:00:00:00:01" {
		t.Fatalf("ReadVMNetworkMAC = (%q, %v)", mac, err)
	}
	enabled, found := ReadVMNetworkEnabled(dir)
	if !found || enabled {
		t.Fatalf("ReadVMNetworkEnabled = (%v, %v), want (false, true)", enabled, found)
	}
}

func TestVMUnixSocketPathLengthGuard(t *testing.T) {
	shortDir := filepath.Join("D:", "vms", "mac")
	if got := VMUnixSocketPath(shortDir, filepath.Join("D:", "tmp"), "mac", "bridge.sock"); got != filepath.Join(shortDir, "bridge.sock") {
		t.Fatalf("short path = %q", got)
	}
	longDir := filepath.Join("D:", strings.Repeat("a", 50), strings.Repeat("b", 60))
	got := VMUnixSocketPath(longDir, filepath.Join("D:", "tmp"), "mac", "bridge.sock")
	if len(got) > 100 || !strings.HasPrefix(got, filepath.Join("D:", "tmp")) {
		t.Fatalf("fallback tmpDir path = %q (len %d)", got, len(got))
	}
	// Even when tmpDir itself is > 100 bytes, path stays <= 100 bytes.
	got2 := VMUnixSocketPath(longDir, longDir, "mac", "bridge.sock")
	if len(got2) > 100 {
		t.Fatalf("double-long fallback path = %q (len %d > 100)", got2, len(got2))
	}
}
