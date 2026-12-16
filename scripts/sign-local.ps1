<#
Signs kestrel.exe, kestrel-cli.exe and kestrel-service.exe with a personal
code-signing certificate that only your own PCs trust.

The first run makes the certificate (its private key cannot be exported) and
trusts it on this PC. Run it from an administrator PowerShell in the repository
folder after each release build:

    powershell -ExecutionPolicy Bypass -File scripts\sign-local.ps1

Windows then shows "Kestrel (personal)" as the verified publisher on this PC.
Other PCs only trust the signature after you import the exported .cer there
(see the message at the end). SmartScreen warnings for files downloaded from
the internet are not removed by this: only a paid public certificate does that.
#>
[CmdletBinding()]
param(
    # Windows PowerShell 5.1 leaves $PSScriptRoot empty in defaults: set below.
    [string]$Folder,
    [string]$Subject = 'CN=Kestrel (personal)',
    # Which programs to sign; all three by default.
    [string[]]$Names = @('kestrel.exe', 'kestrel-cli.exe', 'kestrel-service.exe'),
    # Leave out the note on trusting the certificate elsewhere.
    [switch]$Quiet
)
$ErrorActionPreference = 'Stop'
if (-not $Folder) { $Folder = Join-Path $PSScriptRoot '..\target\release' }
if (-not (Test-Path -LiteralPath $Folder)) {
    throw "$Folder does not exist. Build first: cargo build --release"
}

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this from an administrator PowerShell: trusting the certificate needs it.'
}

$cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert |
    Where-Object { $_.Subject -eq $Subject -and $_.NotAfter -gt (Get-Date).AddDays(30) } |
    Sort-Object NotAfter -Descending | Select-Object -First 1
if (-not $cert) {
    Write-Host "Making the code-signing certificate '$Subject'"
    $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $Subject `
        -CertStoreLocation Cert:\CurrentUser\My -KeyExportPolicy NonExportable `
        -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 `
        -NotAfter (Get-Date).AddYears(5)
}

# Trust it on this PC: as a root (the chain is valid) and as a publisher.
$target = Join-Path $PSScriptRoot '..\target'
if (-not (Test-Path -LiteralPath $target)) { New-Item -ItemType Directory -Path $target | Out-Null }
$public = Join-Path $target 'kestrel-personal.cer'
Export-Certificate -Cert $cert -FilePath $public -Force | Out-Null
foreach ($store in 'Root', 'TrustedPublisher') {
    $known = Get-ChildItem "Cert:\LocalMachine\$store" | Where-Object Thumbprint -eq $cert.Thumbprint
    if (-not $known) {
        Import-Certificate -FilePath $public -CertStoreLocation "Cert:\LocalMachine\$store" | Out-Null
        Write-Host "Trusted on this PC ($store)"
    }
}

foreach ($name in $Names) {
    $file = Join-Path $Folder $name
    if (-not (Test-Path -LiteralPath $file)) {
        Write-Host "Skipped $name (not built)"
        continue
    }
    $result = Set-AuthenticodeSignature -LiteralPath $file -Certificate $cert -HashAlgorithm SHA256
    if ($result.Status -ne 'Valid') {
        throw "Could not sign ${name}: $($result.Status) $($result.StatusMessage)"
    }
    Write-Host "Signed $name"
}

if ($Quiet) { return }
Write-Host ''
Write-Host "To trust these signatures on another PC, copy $((Resolve-Path $public).Path) there and run,"
Write-Host 'in an administrator PowerShell:'
Write-Host '    Import-Certificate -FilePath kestrel-personal.cer -CertStoreLocation Cert:\LocalMachine\Root'
Write-Host '    Import-Certificate -FilePath kestrel-personal.cer -CertStoreLocation Cert:\LocalMachine\TrustedPublisher'
