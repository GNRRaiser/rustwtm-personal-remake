<#
Updates the installed Kestrel in one go: pulls the latest code, builds it,
signs it, stops the service and Kestrel, copies the new programs in and
starts again whatever was running before.

Run it from an administrator PowerShell:

    powershell -ExecutionPolicy Bypass -File C:\Users\ccare\dev\rustwtm-personal-remake\scripts\update.ps1

Options:
    -NoPull     build what is checked out now, without git pull
    -NoSign     skip scripts\sign-local.ps1
    -Install    the folder Kestrel is installed in (default C:\Program Files\Kestrel)

Nothing is stopped or replaced until the build has succeeded, so a failed
build leaves the running Kestrel as it was.
#>
[CmdletBinding()]
param(
    [switch]$NoPull,
    [switch]$NoSign,
    [string]$Install = 'C:\Program Files\Kestrel'
)
$ErrorActionPreference = 'Stop'

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this from an administrator PowerShell: the install folder and the service need it.'
}

$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$release = Join-Path $repo 'target\release'
$programs = 'kestrel.exe', 'kestrel-service.exe', 'kestrel-cli.exe'
Set-Location $repo

function Step($text) { Write-Host ''; Write-Host "== $text" -ForegroundColor Cyan }

if (-not $NoPull) {
    Step 'Getting the latest code'
    git pull --ff-only
    if ($LASTEXITCODE -ne 0) { throw 'git pull failed. Nothing was changed.' }
}

Step 'Building (this can take several minutes)'
cargo build --release
if ($LASTEXITCODE -ne 0) { throw 'The build failed. The installed Kestrel was not touched.' }

if (-not $NoSign) {
    Step 'Signing'
    & (Join-Path $PSScriptRoot 'sign-local.ps1') -Folder $release
}

Step 'Stopping Kestrel'
$service = Get-Service -Name Kestrel -ErrorAction SilentlyContinue
$serviceWasRunning = $service -and $service.Status -eq 'Running'
if ($serviceWasRunning) {
    Stop-Service -Name Kestrel
    $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
    Write-Host 'Service stopped'
}
$windows = Get-Process -Name kestrel -ErrorAction SilentlyContinue
$appWasRunning = [bool]$windows
if ($windows) {
    $windows | Stop-Process -Force
    $windows | Wait-Process -Timeout 15 -ErrorAction SilentlyContinue
    Write-Host 'Kestrel window closed'
}

Step "Copying to $Install"
if (-not (Test-Path -LiteralPath $Install)) {
    New-Item -ItemType Directory -Path $Install | Out-Null
}
foreach ($name in $programs) {
    $source = Join-Path $release $name
    if (-not (Test-Path -LiteralPath $source)) { continue }
    # A program that was just closed can hold its file for a moment.
    for ($try = 1; ; $try++) {
        try {
            Copy-Item -LiteralPath $source -Destination $Install -Force
            Write-Host "Copied $name"
            break
        } catch {
            if ($try -ge 5) { throw "Could not replace ${name}: $($_.Exception.Message)" }
            Start-Sleep -Seconds 2
        }
    }
}

Step 'Starting again'
if ($serviceWasRunning) {
    Start-Service -Name Kestrel
    Write-Host 'Service started'
}
if ($appWasRunning) {
    Start-Process -FilePath (Join-Path $Install 'kestrel.exe')
    Write-Host 'Kestrel opened'
}

$commit = git log -1 --format='%h %s'
Write-Host ''
Write-Host "Kestrel is up to date: $commit" -ForegroundColor Green
