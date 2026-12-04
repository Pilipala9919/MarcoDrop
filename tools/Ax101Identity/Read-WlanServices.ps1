# SPDX-License-Identifier: GPL-3.0-only
# Read-only inventory of service identifiers advertised by the Intel driver.
# Exit 0 for a completed query (including an empty list), 1 otherwise.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'

function Get-TargetAdapter {
    $target = 'PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11\'
    $adapters = @(Get-NetAdapter -Physical | Where-Object {
        $_.PnPDeviceID -and $_.PnPDeviceID.StartsWith($target, [StringComparison]::OrdinalIgnoreCase)
    })
    if ($adapters.Count -ne 1) { throw 'Expected exactly one physical AX101 with the target PCI identity.' }
    $adapter = $adapters[0]
    if ($adapter.DriverProvider -notin 'Intel','Intel Corporation' -or $adapter.DriverFileName -notmatch '^Netwtw\d+\.sys$') {
        throw 'The target adapter is not bound to the Intel WLAN driver.'
    }
    return $adapter
}

$report = [ordered]@{ state = 'QueryFailed'; driverVersion = $null; win32Error = $null; services = $null }
$exitCode = 1
try {
    $adapter = Get-TargetAdapter
    $report.driverVersion = [string]$adapter.DriverVersion
    if (-not ('MarcoDrop.WlanServiceInventory' -as [type])) {
        Add-Type -Path (Join-Path $PSScriptRoot 'WlanServiceInventory.cs')
    }
    $ids = [MarcoDrop.WlanServiceInventory]::Query([guid]$adapter.InterfaceGuid)
    $after = Get-TargetAdapter
    foreach ($field in 'InterfaceGuid','PnPDeviceID','DriverProvider','DriverFileName','DriverVersion') {
        if ($after.$field -ne $adapter.$field) { throw 'Adapter binding changed during inventory.' }
    }
    $report.services = @($ids | ForEach-Object { $_.ToString('D') })
    $report.state = if ($ids.Length) { 'ServicesReported' } else { 'EmptyServiceList' }
    $exitCode = 0
} catch {
    $cause = $_.Exception.GetBaseException()
    if ($cause -is [ComponentModel.Win32Exception]) {
        $report.win32Error = $cause.NativeErrorCode
        if ($cause.NativeErrorCode -eq 5) { $report.state = 'AccessDenied' }
    }
    $report.detail = $cause.Message
}
$report | ConvertTo-Json -Depth 3
exit $exitCode
