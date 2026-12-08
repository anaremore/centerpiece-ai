<#
.SYNOPSIS
    Builds the web app, the release daemon and the release desktop agent, and stages both programs
    side by side in dist/desktop/.

.DESCRIPTION
    Product names come from brand.toml, never from this script. The desktop agent looks for the
    daemon next to its own executable, so the two must stay in the same folder.

    Both programs write their logs to <data_dir>/logs/ (the tray menu has "Open Logs").

    -Bundle additionally builds installers (NSIS/MSI on Windows, app/DMG on macOS, AppImage/deb on
    Linux) with the Tauri CLI. It stages the daemon as the Tauri sidecar
    apps/desktop-agent/binaries/<daemon_name>-<target-triple>[.exe] and passes
    apps/desktop-agent/tauri.bundle.conf.json, which adds it as `externalBin`; installers put it
    back next to the agent as <daemon_name>[.exe]. Needs `cargo install tauri-cli --version "^2" --locked`.

.PARAMETER Launch
    After building, start the desktop agent detached, with no console window.

.PARAMETER Bundle
    Also build installers with `cargo tauri build` (see above). The dist/desktop staging still runs.

.PARAMETER Bundles
    Comma-separated Tauri bundle types for -Bundle (default: nsis,msi / app,dmg / appimage,deb).

.PARAMETER Sqlcipher
    Build the daemon with page-level SQLCipher encryption (`--features sqlcipher`), as release
    builds do. On Windows MSVC the vendored OpenSSL needs a full Perl (e.g. Strawberry Perl).

.PARAMETER SkipWeb
    Do not rebuild apps/web (use the existing apps/web/dist).

.EXAMPLE
    pwsh scripts/build-desktop.ps1 -Launch

.EXAMPLE
    pwsh scripts/build-desktop.ps1 -Bundle -Sqlcipher
#>
[CmdletBinding()]
param(
    [switch]$Launch,
    [switch]$SkipWeb,
    [switch]$Bundle,
    [string]$Bundles,
    [switch]$Sqlcipher
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$Root = Split-Path -Parent $PSScriptRoot

function Read-BrandValue {
    param([string]$Key)
    $line = Get-Content -LiteralPath (Join-Path $Root 'brand.toml') |
        Where-Object { $_ -match "^\s*$Key\s*=\s*`"([^`"]*)`"" } |
        Select-Object -First 1
    if (-not $line) { throw "brand.toml has no '$Key'" }
    [void]($line -match "^\s*$Key\s*=\s*`"([^`"]*)`"")
    return $Matches[1]
}

function Invoke-Step {
    param([string]$Title, [scriptblock]$Action)
    Write-Host "==> $Title" -ForegroundColor Cyan
    & $Action
    if ($LASTEXITCODE -ne 0) { throw "$Title failed with exit code $LASTEXITCODE" }
}

$DaemonName = Read-BrandValue 'daemon_name'
$DisplayName = Read-BrandValue 'display_name'
$OnWindows = ((Test-Path Variable:IsWindows) -and $IsWindows) -or $env:OS -eq 'Windows_NT'
$Exe = if ($OnWindows) { '.exe' } else { '' }

Push-Location $Root
try {
    if (-not $SkipWeb) {
        Invoke-Step 'Building apps/web' {
            Push-Location (Join-Path $Root 'apps/web')
            try {
                if (-not (Test-Path 'node_modules')) { npm ci; if ($LASTEXITCODE -ne 0) { return } }
                npm run build
            } finally { Pop-Location }
        }
    }

    $DaemonFeatures = if ($Sqlcipher) { @('--features', 'sqlcipher') } else { @() }
    Invoke-Step "Building $DaemonName (release$(if ($Sqlcipher) { ', sqlcipher' }))" {
        if ($Sqlcipher -and $IsWindows -and -not $env:OPENSSL_SRC_PERL -and (Test-Path 'C:\Strawberry\perl\bin\perl.exe')) {
            $env:OPENSSL_SRC_PERL = 'C:\Strawberry\perl\bin\perl.exe'
        }
        cargo build --locked --release -p daemon @DaemonFeatures
    }
    Invoke-Step 'Building desktop-agent (release)' {
        cargo build --locked --release --manifest-path apps/desktop-agent/Cargo.toml
    }

    $Dist = Join-Path $Root 'dist/desktop'
    New-Item -ItemType Directory -Force -Path $Dist | Out-Null

    $DaemonSource = Join-Path $Root "target/release/$DaemonName$Exe"
    $AgentSource = Join-Path $Root "apps/desktop-agent/target/release/desktop-agent$Exe"
    if (-not (Test-Path $AgentSource)) {
        # A shared CARGO_TARGET_DIR puts both programs in the same folder.
        $AgentSource = Join-Path $Root "target/release/desktop-agent$Exe"
    }
    if ($env:CARGO_TARGET_DIR) {
        $DaemonSource = Join-Path $env:CARGO_TARGET_DIR "release/$DaemonName$Exe"
        $AgentSource = Join-Path $env:CARGO_TARGET_DIR "release/desktop-agent$Exe"
    }
    foreach ($source in @($DaemonSource, $AgentSource)) {
        if (-not (Test-Path $source)) { throw "missing build output: $source" }
        Copy-Item -LiteralPath $source -Destination $Dist -Force
    }

    $Agent = Join-Path $Dist "desktop-agent$Exe"
    $Daemon = Join-Path $Dist "$DaemonName$Exe"
    Write-Host ''
    Write-Host "$DisplayName desktop build staged in $Dist" -ForegroundColor Green
    Write-Host "  Silent start (tray only, no console):  Start-Process -FilePath '$Agent'"
    Write-Host "  Debug console for the daemon:          & '$Daemon' serve --verbose"
    Write-Host "  Debug logging for the tray agent:      Start-Process -FilePath '$Agent' -ArgumentList '--verbose'"
    Write-Host "  Logs: <data_dir>/logs/ (tray menu: Open Logs)"

    if ($Bundle) {
        $TauriCli = $false
        try { cargo tauri --version *> $null; $TauriCli = ($LASTEXITCODE -eq 0) } catch { $TauriCli = $false }
        if (-not $TauriCli) {
            throw 'The Tauri CLI is not installed. Run: cargo install tauri-cli --version "^2" --locked'
        }
        $HostLine = rustc -vV | Where-Object { $_ -like 'host: *' } | Select-Object -First 1
        if (-not $HostLine) { throw 'could not read the host target triple from rustc -vV' }
        $Triple = $HostLine.Substring(6).Trim()
        if (-not $Bundles) {
            $Bundles = if ($OnWindows) { 'nsis,msi' } elseif ($IsMacOS) { 'app,dmg' } else { 'appimage,deb' }
        }

        $AgentDir = Join-Path $Root 'apps/desktop-agent'
        $SidecarDir = Join-Path $AgentDir 'binaries'
        New-Item -ItemType Directory -Force -Path $SidecarDir | Out-Null
        $Sidecar = Join-Path $SidecarDir "$DaemonName-$Triple$Exe"
        Copy-Item -LiteralPath $DaemonSource -Destination $Sidecar -Force
        Write-Host "==> Staged Tauri sidecar $Sidecar" -ForegroundColor Cyan

        Invoke-Step "Bundling $DisplayName installers ($Bundles)" {
            Push-Location $AgentDir
            try {
                cargo tauri build --config tauri.bundle.conf.json --bundles $Bundles -- --locked
            } finally { Pop-Location }
        }
        $BundleRoot = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $AgentDir 'target' }
        Write-Host ''
        Write-Host "$DisplayName installers: $(Join-Path $BundleRoot 'release/bundle')" -ForegroundColor Green
    }

    if ($Launch) {
        Write-Host ''
        Write-Host "==> Launching $DisplayName desktop agent" -ForegroundColor Cyan
        # The release build uses the Windows GUI subsystem, so no console opens, and the daemon it
        # starts runs with CREATE_NO_WINDOW. (-WindowStyle Hidden is not used: Windows applies it to
        # the first window the program shows, which would hide Quick Chat.)
        Start-Process -FilePath $Agent -WorkingDirectory $Dist | Out-Null
    }
} finally {
    Pop-Location
}
