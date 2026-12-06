<#
.SYNOPSIS
    Builds the web app, the release daemon and the release desktop agent, and stages both programs
    side by side in dist/desktop/.

.DESCRIPTION
    Product names come from brand.toml, never from this script. The desktop agent looks for the
    daemon next to its own executable, so the two must stay in the same folder.

    Both programs write their logs to <data_dir>/logs/ (the tray menu has "Open Logs").

.PARAMETER Launch
    After building, start the desktop agent detached, with no console window.

.PARAMETER SkipWeb
    Do not rebuild apps/web (use the existing apps/web/dist).

.EXAMPLE
    pwsh scripts/build-desktop.ps1 -Launch
#>
[CmdletBinding()]
param(
    [switch]$Launch,
    [switch]$SkipWeb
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
$Exe = if (((Test-Path Variable:IsWindows) -and $IsWindows) -or $env:OS -eq 'Windows_NT') { '.exe' } else { '' }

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

    Invoke-Step "Building $DaemonName (release)" {
        cargo build --locked --release -p daemon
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
