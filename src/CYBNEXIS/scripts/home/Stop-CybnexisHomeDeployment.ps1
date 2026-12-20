<#
.SYNOPSIS
    Gracefully stops the CYBNEXIS home-telemetry processes started by Start-CybnexisHomeDeployment.ps1.
#>
[CmdletBinding()]
param(
    [string]$DeployDir = 'C:\Tools\cybnexis-home-deploy'
)

$ErrorActionPreference = 'Stop'
$pidsPath = Join-Path $DeployDir 'pids.json'

if (-not (Test-Path $pidsPath)) {
    Write-Output "No PID file found at $pidsPath. Nothing to stop."
    exit 0
}

$pidMap = Get-Content $pidsPath -Raw | ConvertFrom-Json
$order = @('desktopPid', 'hostObserverPid', 'syslogCollectorPid', 'centralServicePid')

foreach ($key in $order) {
    $val = $pidMap.$key
    if ($null -eq $val) { continue }
    $pidInt = [int]$val
    $proc = Get-Process -Id $pidInt -ErrorAction SilentlyContinue
    if ($null -ne $proc) {
        Stop-Process -Id $pidInt -ErrorAction SilentlyContinue
        Write-Output "Stopped $key (PID $pidInt)"
    } else {
        Write-Output "$key (PID $pidInt) already stopped"
    }
}

Remove-Item $pidsPath -Force -ErrorAction SilentlyContinue
Write-Output 'CYBNEXIS home telemetry deployment shutdown complete.'
