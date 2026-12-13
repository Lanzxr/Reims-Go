package app

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Nwflower/reims-go/internal/config"
	"github.com/Nwflower/reims-go/internal/guesttools"
	"github.com/Nwflower/reims-go/internal/i18n"
	"github.com/Nwflower/reims-go/internal/macos/reims"
	"github.com/Nwflower/reims-go/internal/packetbridge"
)

func installDummyRuntime(t *testing.T, root string) {
	t.Helper()
	rtDir := folderTestDir(t, root, "runtimes", "test-rt")
	binDir := folderTestDir(t, rtDir, "bin")
	if err := os.WriteFile(filepath.Join(rtDir, "manifest.json"), []byte(`{"id":"test-rt","version":"test-rt","channel":"stable"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, bin := range []string{"reims-ctl.exe", "qemu-system-x86_64.exe", "qemu-img.exe", "reims-util.exe"} {
		if err := os.WriteFile(filepath.Join(binDir, bin), []byte("stub"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestGuestToolsManagementPreservesSharedConfig(t *testing.T) {
	root := t.TempDir()
	installDummyRuntime(t, root)
	vm := folderTestVM(t, root)
	srv := guesttools.NewTransportServer(nil)
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	a := &App{cfg: &config.Config{DataRoot: root, ActiveRuntime: "test-rt"}}
	cfg, err := guesttools.LoadOrCreateVMConfig(vm.Directory, vm.Name, a.vmSharedDir(vm.Name), 19847)
	if err != nil {
		t.Fatal(err)
	}
	cfg.SharedFolders = []guesttools.SharedFolderConfig{{ID: "work", Name: "Work"}}
	cfg.ManagementOutPort, cfg.ManagementInPort = 12001, 12002
	if err := guesttools.SaveVMConfig(vm.Directory, cfg); err != nil {
		t.Fatal(err)
	}
	bridge, err := a.loadAndRegisterGuestTools(srv, 19847, vm.Directory, vm.Name, 0, "bridge")
	if err != nil || bridge.ManagementOutSock == "" || bridge.ManagementInSock == "" {
		t.Fatalf("AF_UNIX 管理通道未建立: %v (cfg=%+v)", err, bridge)
	}
	if bridge.ManagementOutPort != 0 || bridge.ManagementInPort != 0 {
		t.Fatal("冷启动迁移仍残留旧 TCP 端口")
	}
	saved, ok := guesttools.ReadVMConfig(vm.Directory)
	if !ok || len(saved.SharedFolders) != 1 || saved.SharedFolders[0].ID != "work" || saved.Token != cfg.Token || saved.ManagementOutSock != bridge.ManagementOutSock {
		t.Fatal("写入管理通道破坏了已有共享配置")
	}
	if _, err := a.loadAndRegisterGuestTools(srv, 19847, vm.Directory, vm.Name, 0, "nat"); err != nil {
		t.Fatal(err)
	}
	for _, sock := range []string{bridge.ManagementOutSock, bridge.ManagementInSock} {
		conn, err := net.DialTimeout("unix", sock, 100*time.Millisecond)
		if err == nil {
			conn.Close()
			t.Fatal("NAT 模式仍保留管理监听")
		}
	}

	proxyBridge, err := a.loadAndRegisterGuestTools(srv, 19847, vm.Directory, vm.Name, 0, "proxy")
	if err != nil || proxyBridge.ManagementOutSock == "" || proxyBridge.ManagementInSock == "" {
		t.Fatalf("代理模式未建立 AF_UNIX 管理通道: %v (cfg=%+v)", err, proxyBridge)
	}
}

func TestLegacyNetworkRejectedBeforeRestoreAndHotSwitch(t *testing.T) {
	dir := t.TempDir()
	d := reims.VMDetail{Name: "test", Directory: dir,
		ExtraArgs: "-netdev stream,id=reimsbridge0,server=off,addr.type=unix,addr.path=bridge.sock -device virtio-net-pci,netdev=reimsbridge0"}
	legacy := guesttools.VMConfig{VMName: d.Name, Token: strings.Repeat("a", 32), ManagementOutPort: 12001, ManagementInPort: 12002}
	if err := guesttools.SaveVMConfig(dir, legacy); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{reims.SuspendStatePath(dir), reims.SuspendMetaPath(dir)} {
		if err := os.WriteFile(path, []byte("preserve"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	a := &App{}
	for _, run := range []func() error{
		func() error { return a.restoreVMNetworkChannels(context.Background(), nil, d, reims.NetworkRecord{}) },
		func() error { return a.preparePacketNetwork(context.Background(), nil, d, reims.NetworkRecord{}, true) },
		func() error {
			return a.switchPacketUplink(context.Background(), nil, d, packetbridge.Adapter{}, reims.NetworkRecord{})
		},
	} {
		err := run()
		coded, ok := err.(*i18n.CodedError)
		if !ok || coded.Code != "E_NETWORK_LEGACY_TRANSPORT" {
			t.Fatalf("恢复或热切未在外部调用前拒绝旧管理端点: %v", err)
		}
		for _, path := range []string{reims.SuspendStatePath(dir), reims.SuspendMetaPath(dir)} {
			data, err := os.ReadFile(path)
			if err != nil || string(data) != "preserve" {
				t.Fatal("拒绝恢复后改变了挂起状态")
			}
		}
	}
	// 主通道仍为旧 TCP 时，即便管理通道不存在，也不能恢复。
	if err := os.Remove(filepath.Join(dir, guesttools.ConfigFileName)); err != nil {
		t.Fatal(err)
	}
	d.ExtraArgs = "-netdev stream,id=reimsbridge0,server=off,addr.type=inet,addr.host=127.0.0.1,addr.port=12003 -device virtio-net-pci,netdev=reimsbridge0"
	if err := requireExistingUnixNetwork(d); err == nil {
		t.Fatal("接受了旧主通道")
	}
}

func TestBridgeResumeMACLocalOnly(t *testing.T) {
	dir := t.TempDir()
	config := "[network]\nenabled = false\nmac = '52:54:00:11:22:33'\n"
	path := filepath.Join(dir, "vm.toml")
	if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{reims.SuspendStatePath(dir), reims.SuspendMetaPath(dir)} {
		if err := os.WriteFile(p, []byte("snapshot"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const backend = "-netdev stream,id=reimsbridge0,server=off,addr.type=unix,addr.path=bridge.sock -device virtio-net-pci,"
	for _, tc := range []struct{ device, code string }{
		{"netdev=reimsbridge0", "E_NETWORK_ARGS_MAC_MISSING"},
		{"netdev=net0,mac=52:54:00:11:22:33", "E_NETWORK_ARGS_MAC_MISSING"},
		{"netdev=reimsbridge0,mac=00:00:00:00:00:00", "E_NETWORK_MAC_INVALID"},
		{"netdev=reimsbridge0,mac=01:00:5e:00:00:01", "E_NETWORK_MAC_INVALID"},
		{"netdev=reimsbridge0,mac=,mac=52:54:00:11:22:33", "E_NETWORK_ARGS_MAC_MISSING"},
	} {
		d := reims.VMDetail{Name: "bridge-vm", Directory: dir, ExtraArgs: backend + tc.device}
		// A nil ctl client makes an accidental command fallback fail the test.
		err := (&App{}).preparePacketNetwork(t.Context(), nil, d, reims.NetworkRecord{}, true)
		if coded, ok := err.(*i18n.CodedError); !ok || coded.Code != tc.code {
			t.Fatalf("saved bridge %q: %v, want %s", tc.device, err, tc.code)
		}
	}
	if mac, err := reims.SavedBridgeMAC(backend + "netdev=reimsbridge0,mac=52:54:00:AA:BB:CC"); err != nil || mac != "52:54:00:aa:bb:cc" {
		t.Fatalf("saved bridge MAC %q, %v", mac, err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != config || !reims.HasSuspendState(dir) {
		t.Fatalf("failed bridge resume changed configuration or snapshot: %v", err)
	}
}
