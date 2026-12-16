<#
Updates the installed Kestrel in one go: pulls the latest code, builds it,
signs it, stops the service and Kestrel, copies the new programs in and
starts again whatever was running before.

Run it from an administrator PowerShell:

    powershell -ExecutionPolicy Bypass -File C:\Users\ccare\dev\rustwtm-personal-remake\scripts\update.ps1

Options:
    -NoPull     build what is checked out now, without git pull
    -NoSign     skip scripts\sign-local.ps1
    -NoPublish  do not publish the new version as a GitHub release
    -Install    the folder Kestrel is installed in (default C:\Program Files\Kestrel)
    -Rollback   put back the programs the last update replaced, without building
    -Clean      empty the build folder (target) first, whatever its size
    -MaxBuildGB empty the build folder first when it is bigger than this (default 20)

Nothing is stopped or replaced until the build has succeeded, so a failed
build leaves the running Kestrel as it was. The programs an update replaces
are kept in <Install>\previous; if copying fails part way they are put back,
and whatever was running is always started again. Only one previous copy
is kept, so the install folder does not grow.

Cargo never deletes old build files, so the build folder (target) in the
repository grows with every update and test run. When it is bigger than
-MaxBuildGB it is emptied before building; that build then takes longer.
#>
[CmdletBinding()]
param(
    [switch]$NoPull,
    [switch]$NoSign,
    [switch]$NoPublish,
    [switch]$Rollback,
    [switch]$Clean,
    [ValidateRange(1, 10000)][int]$MaxBuildGB = 20,
    [string]$Install = 'C:\Program Files\Kestrel'
)
$ErrorActionPreference = 'Stop'

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this from an administrator PowerShell: the install folder and the service need it.'
}

$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$release = Join-Path $repo 'target\release'
$previous = Join-Path $Install 'previous'
$programs = 'kestrel.exe', 'kestrel-service.exe', 'kestrel-cli.exe'

function Step($text) { Write-Host ''; Write-Host "== $text" -ForegroundColor Cyan }

# The version built into kestrel.exe (Cargo.toml's), or $null.
function Get-KestrelVersion($folder) {
    $exe = Join-Path $folder 'kestrel.exe'
    if (-not (Test-Path -LiteralPath $exe)) { return $null }
    $version = (Get-Item -LiteralPath $exe).VersionInfo.ProductVersion
    if ($version) { $version.Trim() } else { $null }
}
$versionBefore = Get-KestrelVersion $Install

# Copies one program, retrying: a program that was just closed can hold its
# file for a moment.
function Copy-Program($source, $destination) {
    for ($try = 1; ; $try++) {
        try {
            Copy-Item -LiteralPath $source -Destination $destination -Force
            return
        } catch {
            if ($try -ge 5) { throw }
            Start-Sleep -Seconds 2
        }
    }
}

if ($Rollback) {
    $from = $previous
    if (-not (Test-Path -LiteralPath (Join-Path $from 'kestrel.exe'))) {
        throw "There is nothing to roll back to: $from has no kestrel.exe."
    }
} else {
    foreach ($tool in 'git', 'cargo') {
        if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
            throw "$tool was not found. Open the administrator PowerShell as the same Windows user that builds Kestrel."
        }
    }
    $from = $release
    Push-Location $repo
    try {
        if (-not $NoPull) {
            Step 'Getting the latest code'
            git pull --ff-only
            if ($LASTEXITCODE -ne 0) { throw 'git pull failed. Nothing was changed.' }
        }

        $buildFolder = Join-Path $repo 'target'
        if (Test-Path -LiteralPath $buildFolder) {
            $bytes = (Get-ChildItem -LiteralPath $buildFolder -Recurse -File -Force -ErrorAction SilentlyContinue |
                Measure-Object -Property Length -Sum).Sum
            $gb = [math]::Round($bytes / 1GB, 1)
            if ($Clean -or $gb -gt $MaxBuildGB) {
                Step "Emptying the build folder ($gb GB)"
                cargo clean
                if ($LASTEXITCODE -ne 0) { throw 'cargo clean failed. The installed Kestrel was not touched.' }
                Write-Host 'Done. This build starts from scratch, so it takes longer.'
            } else {
                Write-Host "Build folder: $gb GB (emptied automatically above $MaxBuildGB GB)"
            }
        }

        # The service and the command line first: kestrel.exe carries both
        # (signed) inside it, so another PC needs only kestrel.exe.
        Step 'Building (this can take several minutes)'
        cargo build --release -p wtm-service -p wtm-cli
        if ($LASTEXITCODE -ne 0) { throw 'The build failed. The installed Kestrel was not touched.' }
        foreach ($name in 'kestrel-service.exe', 'kestrel-cli.exe') {
            if (-not (Test-Path -LiteralPath (Join-Path $release $name))) {
                throw "The build did not make $name. The installed Kestrel was not touched."
            }
        }
        if (-not $NoSign) {
            Step 'Signing the service and command line'
            & (Join-Path $PSScriptRoot 'sign-local.ps1') -Folder $release -Names 'kestrel-service.exe', 'kestrel-cli.exe' -Quiet
        }

        Step 'Building kestrel.exe with the service and command line inside'
        $env:KESTREL_EMBED_DIR = $release
        try {
            cargo build --release -p wtm-gui
        } finally {
            Remove-Item Env:KESTREL_EMBED_DIR -ErrorAction SilentlyContinue
        }
        if ($LASTEXITCODE -ne 0) { throw 'The build failed. The installed Kestrel was not touched.' }
    } finally {
        Pop-Location
    }
    foreach ($name in $programs) {
        if (-not (Test-Path -LiteralPath (Join-Path $release $name))) {
            throw "The build did not make $name. The installed Kestrel was not touched."
        }
    }

    if (-not $NoSign) {
        Step 'Signing kestrel.exe'
        & (Join-Path $PSScriptRoot 'sign-local.ps1') -Folder $release -Names 'kestrel.exe'
    }
}

# The service must run from the folder being updated, or the update would not
# reach it.
$serviceInfo = Get-CimInstance Win32_Service -Filter "Name='Kestrel'" -ErrorAction SilentlyContinue
if ($serviceInfo -and $serviceInfo.PathName -and
    $serviceInfo.PathName.Trim('"').IndexOf($Install, [StringComparison]::OrdinalIgnoreCase) -lt 0) {
    Write-Warning "The Kestrel service runs from $($serviceInfo.PathName), not from $Install. It keeps its old program."
}

Step 'Stopping Kestrel'
$service = Get-Service -Name Kestrel -ErrorAction SilentlyContinue
$serviceWasRunning = [bool]($service -and $service.Status -eq 'Running')
$appWasRunning = $false
$appArguments = @()
try {
    if ($serviceWasRunning) {
        # Not Stop-Service: it calls a stop failed when the service has not
        # yet said it is stopping, which Kestrel 0.41.4 never did.
        $service.Stop()
        $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(60))
        Write-Host 'Service stopped'
    }
    # Every kestrel.exe holds its file, so all of them close. Only the main
    # window opens again (a window that only said a program was blocked does
    # not), in the tray when it was started with --background.
    $running = @(Get-CimInstance Win32_Process -Filter "Name='kestrel.exe'" -ErrorAction SilentlyContinue)
    $main = $running | Where-Object { $_.CommandLine -notmatch '--blocked' } | Select-Object -First 1
    $appWasRunning = [bool]$main
    if ($main -and $main.CommandLine -match '--background') { $appArguments = @('--background') }
    if ($running) {
        foreach ($process in $running) {
            Stop-Process -Id $process.ProcessId -Force -ErrorAction SilentlyContinue
        }
        foreach ($process in $running) {
            Wait-Process -Id $process.ProcessId -Timeout 15 -ErrorAction SilentlyContinue
        }
        Write-Host 'Kestrel closed (settings are saved every 30 seconds while it runs)'
    }

    Step "Copying to $Install"
    # The service runs as SYSTEM from this folder: keep it one only
    # administrators can change, as install.ps1 does.
    $guard = Join-Path $from 'kestrel-service.exe'
    if (-not (Test-Path -LiteralPath $guard)) { $guard = Join-Path $Install 'kestrel-service.exe' }
    & $guard prepare-install-dir $Install
    if ($LASTEXITCODE -ne 0) { throw "Could not make $Install an administrators-only folder. Nothing was replaced." }
    $stray = Get-ChildItem -LiteralPath $Install -Filter '*.dll' -File -Force
    if ($stray) {
        throw "$Install holds DLLs Kestrel does not ship ($($stray.Name -join ', ')). Nothing was replaced."
    }
    $backedUp = $false
    if (-not $Rollback -and (Test-Path -LiteralPath (Join-Path $Install 'kestrel.exe'))) {
        if (-not (Test-Path -LiteralPath $previous)) {
            New-Item -ItemType Directory -Path $previous | Out-Null
        }
        foreach ($name in $programs) {
            $old = Join-Path $Install $name
            if (Test-Path -LiteralPath $old) { Copy-Item -LiteralPath $old -Destination $previous -Force }
        }
        $backedUp = $true
        Write-Host "Kept the programs being replaced in $previous"
    }
    try {
        foreach ($name in $programs) {
            $source = Join-Path $from $name
            if (-not (Test-Path -LiteralPath $source)) { continue }
            Copy-Program $source $Install
            Write-Host "Copied $name"
        }
    } catch {
        $failure = $_.Exception.Message
        if ($backedUp) {
            # A copy that failed part way can leave a broken file, so every
            # program goes back, not only those already replaced.
            Write-Warning "Copying failed ($failure). Putting the previous programs back."
            foreach ($name in $programs) {
                $old = Join-Path $previous $name
                if (Test-Path -LiteralPath $old) { Copy-Program $old $Install }
            }
        }
        throw "Could not replace the programs in ${Install}: $failure"
    }
} finally {
    Step 'Starting again'
    if ($serviceWasRunning) {
        try {
            Start-Service -Name Kestrel
            Write-Host 'Service started'
        } catch {
            Write-Warning "The service did not start: $($_.Exception.Message)"
        }
    }
    if ($appWasRunning) {
        $exe = Join-Path $Install 'kestrel.exe'
        if ($appArguments) {
            Start-Process -FilePath $exe -ArgumentList $appArguments
        } else {
            Start-Process -FilePath $exe
        }
        Write-Host 'Kestrel opened'
    }
}

Write-Host ''
$versionAfter = Get-KestrelVersion $Install
if ($Rollback) {
    Write-Host "Kestrel is back to version $versionAfter (the programs in $previous)" -ForegroundColor Green
} else {
    $commit = git -C $repo log -1 --format='%h %s'
    if ($versionBefore -and $versionBefore -ne $versionAfter) {
        Write-Host "Kestrel updated from version $versionBefore to $versionAfter" -ForegroundColor Green
        Write-Host "What changed is shown the next time Kestrel opens, and in CHANGES.md."
    } else {
        Write-Host "Kestrel is up to date: version $versionAfter" -ForegroundColor Green
    }
    Write-Host "Built from: $commit"

    # kestrel.exe carries all of Kestrel: one file to take to another PC.
    $carry = Join-Path $repo "target\Kestrel-$versionAfter.exe"
    Copy-Item -LiteralPath (Join-Path $release 'kestrel.exe') -Destination $carry -Force
    Write-Host ''
    Write-Host "For another PC: $carry" -ForegroundColor Green
    Write-Host 'It is the only file needed there. Open it, then Settings > Install Kestrel on this PC.'

    # Other PCs with a token update from the repository's releases
    # (Settings > Updates from GitHub). Needs GitHub CLI, signed in once.
    if (-not $NoPublish) {
        Step 'Publishing on GitHub'
        if ($NoSign) {
            Write-Host 'Skipped: unsigned builds are not published (other PCs only install signed ones).'
        } elseif (-not (Get-Command gh -ErrorAction SilentlyContinue)) {
            Write-Host 'Skipped: GitHub CLI is not installed. Once, run:  winget install GitHub.cli  then  gh auth login'
        } else {
            $tag = "v$versionAfter"
            Push-Location $repo
            try {
                $ErrorActionPreference = 'Continue'
                gh release view $tag 2>&1 | Out-Null
                if ($LASTEXITCODE -eq 0) {
                    Write-Host "GitHub already has $tag"
                } else {
                    $changes = Get-Content -Raw -LiteralPath (Join-Path $repo 'CHANGES.md')
                    $pattern = '(?ms)^## \[' + [regex]::Escape($versionAfter) + '\][^\n]*\n(.*?)(?=^## \[|\z)'
                    $notes = if ($changes -match $pattern) { $Matches[1].Trim() } else { "Kestrel $versionAfter" }
                    $notesFile = Join-Path $env:TEMP "kestrel-notes-$versionAfter.md"
                    Set-Content -LiteralPath $notesFile -Value $notes -Encoding UTF8
                    gh release create $tag $carry --title "Kestrel $versionAfter" --notes-file $notesFile --target (git rev-parse HEAD)
                    if ($LASTEXITCODE -eq 0) {
                        Write-Host "Published ${tag}: other PCs can update from Settings > Updates from GitHub" -ForegroundColor Green
                    } else {
                        Write-Host "Could not publish $tag (see above). Run  gh auth login  if GitHub CLI is not signed in." -ForegroundColor Yellow
                    }
                    Remove-Item -LiteralPath $notesFile -ErrorAction SilentlyContinue
                }
            } finally {
                $ErrorActionPreference = 'Stop'
                Pop-Location
            }
        }
    }
}
