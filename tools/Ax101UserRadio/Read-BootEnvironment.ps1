# SPDX-License-Identifier: GPL-3.0-only
# Report the current Intel binding and its PnP resource declarations without
# switching drivers. No device addresses or interrupt numbers are exported.
[CmdletBinding()]
param([switch]$Json)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Read-Probe.ps1') -Json:$Json

function Get-BootEnvironmentBinding {
    $observation = Get-MarcoUserRadioProbe
    if ($observation.State -ne 'IntelDriverActive') {
        throw "An active Intel AX101 is required. Current state: $($observation.State)"
    }
    $props = Read-ProbeProperties $observation.InstanceId
    if ($props.LastArrivalDate -isnot [datetime] -or $props.Service -ne $observation.DriverService -or
        $props.DriverInfPath -ne $observation.PublishedInf) {
        throw 'Could not establish a stable Intel binding and PnP arrival time.'
    }
    [pscustomobject]@{ Instance=$observation.InstanceId; Service=$props.Service; Inf=$props.DriverInfPath; Arrival=$props.LastArrivalDate }
}

function Get-BootEnvironment {
    $before = Get-BootEnvironmentBinding
    $keys = @('DEVPKEY_Device_DriverVersion','DEVPKEY_Device_DmaRemappingPolicy',
        'DEVPKEY_PciDevice_InterruptSupport','DEVPKEY_PciDevice_InterruptMessageMaximum')
    $values = @{}
    foreach ($property in (Get-PnpDeviceProperty -InstanceId $before.Instance -KeyName $keys)) {
        if ($property.InstanceId -ne $before.Instance) { throw 'Mismatched PnP instance.' }
        if ($property.Type -ne 'Empty') { $values[$property.KeyName] = $property.Data }
    }
    $nodes = @(Get-CimInstance Win32_PnPEntity -Filter ("DeviceID='" + $before.Instance.Replace('\','\\') + "'") -OperationTimeoutSec 15)
    if ($nodes.Count -ne 1 -or $nodes[0].DeviceID -ne $before.Instance) { throw 'Could not resolve the AX101 resource owner.' }
    $irqs = @(Get-CimAssociatedInstance -InputObject $nodes[0] -Association Win32_PnPAllocatedResource -ResultClassName Win32_IRQResource -OperationTimeoutSec 15)
    $after = Get-BootEnvironmentBinding
    foreach ($key in 'Instance','Service','Inf','Arrival') {
        if ($before.$key -ne $after.$key) { throw 'Binding changed during the resource query.' }
    }
    $interrupts = $values['DEVPKEY_PciDevice_InterruptSupport']
    [pscustomobject]@{
        ObservedUtc = [datetime]::UtcNow.ToString('o')
        HardwareId = $ProbeHardwareId
        IntelService = $before.Service
        IntelInf = $before.Inf
        IntelDriverVersion = $values['DEVPKEY_Device_DriverVersion']
        CurrentBindingDmaRemappingPolicy = $values['DEVPKEY_Device_DmaRemappingPolicy']
        HardwareReportsMsiX = if ($null -ne $interrupts) { [bool]($interrupts -band 4) }
        HardwareMessageMaximum = $values['DEVPKEY_PciDevice_InterruptMessageMaximum']
        CurrentBindingReportedIrqResourceCount = $irqs.Count
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    $result = Get-BootEnvironment
    if ($Json) { $result | ConvertTo-Json } else { $result }
}
