<#
.SYNOPSIS
    Build the fork Windows desktop/CLI binary locally without using GitHub Actions quota.

.DESCRIPTION
    1. Resolves the fork build version (`vX.Y.Z-dev-proxy.<shortSha>`).
    2. Runs workspace hygiene and Go/frontend checks (unless `-SkipTests`).
    3. Bundles the frontend (`pnpm --dir frontend bundle`) and compiles `build/bin/reims-go.exe`
       locally via `go build -trimpath -tags desktop,production`.
    4. Packages `.zip` + `SHA256SUMS.txt` under `dist/fork-win` (when `-Package` or `-PublishRelease`),
       and optionally uploads to the `proxy-dev` GitHub Release on `Lanzxr/Reims-Go` via `gh`
       without consuming any GitHub Actions minutes.
#>
[CmdletBinding()]
param(
    [switch]$SkipTests,
    [switch]$Package,
    [switch]$PublishRelease
)

$ErrorActionPreference = 'Stop'

$npmBin = Join-Path $env:APPDATA 'npm'
$pnpmLocal = Join-Path $env:LOCALAPPDATA 'pnpm'
if ((Test-Path $npmBin) -or (Test-Path $pnpmLocal)) {
    $env:PATH = "$npmBin;$pnpmLocal;$env:PATH"
}

function Resolve-ForkVersion {
    $shortSha = (git rev-parse --short=7 HEAD).Trim()
    if ([string]::IsNullOrWhiteSpace($shortSha)) {
        throw 'Failed to resolve HEAD commit SHA'
    }
    $verFile = Get-Content -Raw -LiteralPath 'internal/version/version.go'
    if ($verFile -match 'var\s+Version\s*=\s*"(v[0-9]+\.[0-9]+\.[0-9]+)"') {
        $base = $Matches[1]
    } else {
        $base = 'v0.3.1'
    }
    return "$base-dev-proxy.$shortSha"
}

$ver = Resolve-ForkVersion
Write-Host "Building Reims-Go fork locally: $ver"

if (-not $SkipTests) {
    & node scripts/debug/check.mjs
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & pnpm --dir frontend test
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & go test -count=1 ./internal/proxybridge ./internal/archtest ./internal/app
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

& pnpm --dir frontend bundle
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

& go vet -tags desktop,production .
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$verPkg = 'github.com/Nwflower/reims-go/internal/version'
New-Item -ItemType Directory -Force -Path 'build\bin' | Out-Null
$localExe = 'build\bin\reims-go.exe'
$prevCgo = $env:CGO_ENABLED
$env:CGO_ENABLED = '0'
try {
    & go build -trimpath -tags desktop,production -ldflags "-s -w -H windowsgui -X $verPkg.Version=$ver" -o $localExe .
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
    if ($null -eq $prevCgo) {
        Remove-Item Env:CGO_ENABLED -ErrorAction SilentlyContinue
    } else {
        $env:CGO_ENABLED = $prevCgo
    }
}

$psi = [Diagnostics.ProcessStartInfo]::new((Resolve-Path $localExe).Path)
$psi.Arguments = 'version'
$psi.UseShellExecute = $false
$psi.CreateNoWindow = $true
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $true
$proc = [Diagnostics.Process]::Start($psi)
try {
    $stdout = $proc.StandardOutput.ReadToEndAsync()
    $stderr = $proc.StandardError.ReadToEndAsync()
    if (-not $proc.WaitForExit(15000)) {
        $proc.Kill()
        throw "$localExe version timed out"
    }
    $verOut = $stdout.GetAwaiter().GetResult().Trim()
    if ($proc.ExitCode -ne 0 -or $verOut -cne "reims-go $ver") {
        throw "Unexpected version output '$verOut' (exit $($proc.ExitCode)): $($stderr.GetAwaiter().GetResult())"
    }
} finally {
    $proc.Dispose()
}
Write-Host "Built local executable: $localExe ($verOut)"

if ($Package -or $PublishRelease) {
    $dist = 'dist/fork-win'
    if (Test-Path $dist) {
        Remove-Item -Recurse -Force $dist
    }
    New-Item -ItemType Directory -Force -Path $dist | Out-Null

    $pkgExeName = "reims-go-$ver-windows-amd64.exe"
    $pkgExe = Join-Path $dist $pkgExeName
    Copy-Item -LiteralPath $localExe -Destination $pkgExe
    $zipOut = [IO.Path]::ChangeExtension($pkgExe, '.zip')
    Compress-Archive -LiteralPath @($pkgExe, 'LICENSE', 'NOTICE.md') -DestinationPath $zipOut -CompressionLevel Optimal -Force

    $lines = @(Get-Item -LiteralPath $pkgExe, $zipOut | ForEach-Object {
        $h = (Get-FileHash -Algorithm SHA256 -LiteralPath $_.FullName).Hash.ToLowerInvariant()
        "$h  $($_.Name)"
    })
    [IO.File]::WriteAllText((Join-Path $dist 'SHA256SUMS.txt'), ($lines -join "`n") + "`n", [Text.UTF8Encoding]::new($false))
    if (Get-Command pwsh -ErrorAction SilentlyContinue) {
        & pwsh -NoProfile -File ./scripts/check-release-artifact.ps1 -Executable $pkgExe -Version $ver -Package
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }
}

if ($PublishRelease) {
    $releaseTag = 'proxy-dev'
    $sha = (git rev-parse HEAD).Trim()
    $files = @(Get-ChildItem -LiteralPath 'dist/fork-win' -File | Select-Object -ExpandProperty FullName)
    $keepNames = @($files | ForEach-Object { [IO.Path]::GetFileName($_) })
    $title = "Reims-Go Fork Proxy ($ver)"
    $notes = "Local Windows x64 build from feat/proxy-bridge-go ($ver)."

    & git tag -f $releaseTag $sha
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & git push --force origin "refs/tags/$releaseTag"
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    $relJson = & gh release view $releaseTag -R Lanzxr/Reims-Go --json assets 2>$null
    if ($LASTEXITCODE -eq 0 -and $relJson) {
        $existingAssets = @(($relJson | ConvertFrom-Json).assets)
        & gh release upload $releaseTag @files -R Lanzxr/Reims-Go --clobber
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        foreach ($asset in $existingAssets) {
            if ($keepNames -notcontains $asset.name) {
                & gh release delete-asset $releaseTag $asset.name -R Lanzxr/Reims-Go --yes
                if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
            }
        }
        & gh release edit $releaseTag -R Lanzxr/Reims-Go --target $sha --prerelease --title $title --notes $notes
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    } else {
        & gh release create $releaseTag @files -R Lanzxr/Reims-Go --target $sha --prerelease --title $title --notes $notes
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }
    Write-Host "Published local build to Lanzxr/Reims-Go release '$releaseTag'"
}
