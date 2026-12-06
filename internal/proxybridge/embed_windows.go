//go:build windows && amd64

package proxybridge

import _ "embed"

//go:embed assets/reims-proxy-bridge_windows_amd64.exe.gz
var embeddedBridgeGzip []byte
