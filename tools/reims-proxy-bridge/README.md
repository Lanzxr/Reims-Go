# reims-proxy-bridge

Lightweight Rust `smoltcp` userspace network bridge for QEMU `-netdev stream` on Windows.
It routes VM outbound traffic exclusively through SOCKS5 (default) or HTTP CONNECT proxies with an enforced Kill Switch (no fallback to host NIC, no host DNS leak, and no IPv6 leak).

## Architecture

```text
QEMU VM NIC (-netdev stream, AF_UNIX 4B-BE len + Ethernet frame)
   ├── L2 ARP Pre-Filter ──────▶ Replies ONLY for gateway 10.77.0.1 (DAD-safe)
   ├── DHCPv4 Server ──────────▶ Leases 10.77.0.2/24, GW/DNS 10.77.0.1
   ├── DNS Intercept (:53) ────▶ proxy_tcp (TCP-DNS via proxy) or fake_ip (198.18.0.0/15)
   ├── UDP Dispatch (!53) ─────▶ SOCKS5 UDP ASSOCIATE (dropped in http mode / enable_udp=false)
   ├── Kill Switch Drops ──────▶ Drops ICMP, IPv6, 127.0.0.0/8, 169.254.0.0/16, local subnet
   └── smoltcp TCP Stack ──────▶ Per-flow backpressure ──▶ SOCKS5 CONNECT / HTTP CONNECT
```

- Virtual subnet defaults to `10.77.0.0/24` (Gateway/DNS `10.77.0.1`, Guest `10.77.0.2`), isolated from Reims-Go's Guest Tools network (`10.0.2.0/24`).
- Single-threaded async engine uses a `tokio` `current_thread` runtime and `smoltcp` `poll_delay` sleep (zero busy polling while idle) with a bounded reusable frame pool.
- Kill Switch in `src/stack.rs` drops ICMP, IPv6, `0.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`, multicast/reserved ranges, same-subnet traffic (except gateway `:53`), and non-53 UDP in `http` mode; `--block-lan true` (default) also blocks RFC1918 private LAN (`10/8`, `172.16/12`, `192.168/16`) and CGNAT (`100.64/10`) while keeping Fake-IP (`198.18.0.0/15`) functional.
- Failed proxy dials or `--max-tcp` saturation return immediate `TCP RST`, and stalled transitional or idle TCP sockets are reaped cleanly.
- Process lifecycle supports `--wait-initial-control`, `--control-stdin`, and `--exit-on-stdin-eof` so Reims-Go sends upstream proxy credentials over stdin before socket bind, hot-switches proxies via JSON lines, and cleans up sockets when the parent exits.

## Build and Local Verification

Tests below use mock SOCKS5/HTTP servers and in-memory / `UnixStream::pair` mock QEMU clients inside this crate only; they do not modify host proxy settings or running VMs.

```powershell
cargo test
cargo build --release
```

## Refreshing the Embedded Go Asset

Reims-Go embeds the compiled binary at `internal/proxybridge/assets/reims-proxy-bridge_windows_amd64.exe.gz` (see [embed_windows.go](../../internal/proxybridge/embed_windows.go)).
After building `target\release\reims-proxy-bridge.exe`, regenerate the gzip asset from the repository root with PowerShell:

```powershell
cargo build --release --manifest-path tools\reims-proxy-bridge\Cargo.toml
$src = [System.IO.File]::OpenRead((Join-Path $PWD "tools\reims-proxy-bridge\target\release\reims-proxy-bridge.exe"))
$dst = [System.IO.File]::Create((Join-Path $PWD "internal\proxybridge\assets\reims-proxy-bridge_windows_amd64.exe.gz"))
$gz = New-Object System.IO.Compression.GZipStream($dst, [System.IO.Compression.CompressionLevel]::Optimal)
$src.CopyTo($gz)
$gz.Dispose(); $dst.Dispose(); $src.Dispose()
go test -v -count=1 ./internal/proxybridge
```
