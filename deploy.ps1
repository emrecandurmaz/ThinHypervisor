param(
    [ValidateSet("Install", "Uninstall")]
    [string]$Action = "Install"
)

$ErrorActionPreference = "Stop"
$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$sys = Join-Path $dir "ThinHypervisor.sys"
$cer = Join-Path $dir "ThinHypervisorTest.cer"

if (-not (Test-Path $sys)) {
    $sys = Join-Path $dir "driver\build\x64\Release\ThinHypervisor.sys"
    $cer = Join-Path $dir "driver\build\x64\Release\ThinHypervisorTest.cer"
}

if ($Action -eq "Install") {
    Import-Certificate -FilePath $cer -CertStoreLocation "Cert:\LocalMachine\Root" | Out-Null
    Import-Certificate -FilePath $cer -CertStoreLocation "Cert:\LocalMachine\TrustedPublisher" | Out-Null

    sc.exe stop ThinHypervisor 2>$null | Out-Null
    sc.exe delete ThinHypervisor 2>$null | Out-Null
    sc.exe create ThinHypervisor type= kernel binPath= "`"$sys`"" | Out-Null
    sc.exe start ThinHypervisor
    Write-Host "[+] ThinHypervisor Ring -1 katmaninda baslatildi." -ForegroundColor Green
}
else {
    sc.exe stop ThinHypervisor 2>$null | Out-Null
    sc.exe delete ThinHypervisor 2>$null | Out-Null
    Write-Host "[+] ThinHypervisor devirtualize edildi ve kaldirildi." -ForegroundColor Yellow
}