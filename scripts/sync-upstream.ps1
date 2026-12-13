<#
.SYNOPSIS
    Sync upstream Nwflower/Reims-Go main into this personal fork without ever pushing upstream.

.DESCRIPTION
    1. Verifies `upstream` points to Nwflower/Reims-Go with push disabled (`DISABLED`),
       and `origin` points to your personal fork (`Lanzxr/Reims-Go`).
    2. Fetches `upstream` and `origin`.
    3. Fast-forwards local `main` to `upstream/main` and pushes `origin main`.
    4. Rebases `feat/proxy-bridge-go` onto `upstream/main` and optionally runs checks
       before force-pushing (`--force-with-lease`) to `origin feat/proxy-bridge-go`
       to trigger the independent fork build workflow.
#>
[CmdletBinding()]
param(
    [switch]$Verify,
    [switch]$NoPush,
    [string]$FeatureBranch = 'feat/proxy-bridge-go'
)

$ErrorActionPreference = 'Stop'

function Invoke-Git {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$Args)
    & git @Args
    if ($LASTEXITCODE -ne 0) {
        throw "git $($Args -join ' ') failed with exit code $LASTEXITCODE"
    }
}

$dirty = @(git status --porcelain)
if ($dirty.Count -gt 0) {
    throw "Working tree is not clean. Commit or stash changes before syncing upstream."
}

$originUrl = (git remote get-url origin).Trim()
$upstreamUrl = (git remote get-url upstream).Trim()
$upstreamPushUrl = (git remote get-url --push upstream).Trim()

if ($originUrl -match 'Nwflower/Reims-Go') {
    throw "Refusing to run: 'origin' points to upstream ($originUrl). Point 'origin' to your fork first."
}
if ($upstreamUrl -notmatch 'Nwflower/Reims-Go') {
    throw "Expected 'upstream' to point to Nwflower/Reims-Go, got: $upstreamUrl"
}
if ($upstreamPushUrl -ne 'DISABLED') {
    Write-Host "Locking 'upstream' push URL to DISABLED..."
    Invoke-Git remote set-url --push upstream DISABLED
}

$origBranch = (git branch --show-current).Trim()
Write-Host "Fetching upstream and origin..."
Invoke-Git fetch upstream
Invoke-Git fetch origin

Write-Host "Fast-forwarding main -> upstream/main..."
Invoke-Git branch -f main upstream/main
if (-not $NoPush) {
    Invoke-Git push origin main
}

Write-Host "Rebasing $FeatureBranch onto upstream/main..."
Invoke-Git checkout $FeatureBranch
& git rebase upstream/main
if ($LASTEXITCODE -ne 0) {
    Write-Error "Rebase conflict while applying $FeatureBranch onto upstream/main. Resolve conflicts and run 'git rebase --continue' (or 'git rebase --abort')."
    exit 1
}

if ($Verify) {
    Write-Host "Running repository verification suite..."
    & go run ./scripts/i18ngen
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & node scripts/debug/check.mjs
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & node scripts/changelog.mjs check
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & node scripts/docs/adr-index.mjs check
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & pnpm --dir frontend test
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & pnpm --dir frontend typecheck
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & pnpm --dir frontend build
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & go test -count=1 -vet=all ./internal/proxybridge ./internal/app ./internal/plugin/... ./internal/archtest ./internal/cli
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

if (-not $NoPush) {
    Write-Host "Pushing $FeatureBranch to origin (Lanzxr/Reims-Go)..."
    Invoke-Git push --force-with-lease origin $FeatureBranch
}

if ($origBranch -and $origBranch -ne $FeatureBranch) {
    Invoke-Git checkout $origBranch
}

Write-Host "Sync complete: main matches upstream/main, and $FeatureBranch is rebased and pushed to origin."
