# Windows PowerShell 5.1 or later. Exit 0 for a verified PnP observation, 1 for
# an unavailable observation, 2 when Windows could not be queried. An observation
# describes its recorded timestamps. Current D0, firmware execution, radio and
# AirDrop link state require separate live verification.
[CmdletBinding()]
param([switch]$Json)

. (Join-Path $PSScriptRoot '..\Ax101UserRadio\RegulatoryMccPolicy.ps1')

$Ax101HardwareId = 'PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'
$Ax101DriverProvider = 'MarcoDrop contributors'
$Ax101RecordKey = '{0184E21E-2431-4142-885B-289E7E86F2AD} 2'

function New-Ax101Result($State, $Service, $Reason) {
    [pscustomobject]@{
        State = $State
        HardwareId = $Ax101HardwareId
        DriverService = $Service
        Reason = $Reason
        MacHwRevision = $null
        RfId = $null
        SampledAtUtc = $null
        FirmwareObservedAtUtc = $null
        FirmwareImageState = $null
        FirmwareNtStatus = $null
        FirmwareAlive = $null
        RadioInitialization = $null
        TxAntennaConfiguration = $null
        BluetoothCoexistence = $null
        SocConfiguration = $null
        CurrentFirmwareRegulatoryProfile = $null
        RadioRuntime = $null
    }
}

function Read-Ax101Properties([string]$InstanceId) {
    $keys = @('DEVPKEY_Device_HardwareIds', 'DEVPKEY_Device_Service', 'DEVPKEY_Device_DriverProvider',
              'DEVPKEY_Device_DevNodeStatus', 'DEVPKEY_Device_ProblemCode', 'DEVPKEY_Device_LastArrivalDate',
              $Ax101RecordKey)
    $properties = @{}
    foreach ($item in (Get-PnpDeviceProperty -InstanceId $InstanceId -KeyName $keys -ErrorAction Stop)) {
        if ($item.InstanceId -ne $InstanceId) { throw 'PnP returned a different device instance.' }
        $properties[$item.KeyName] = $item
    }
    return $properties
}

function Resolve-Ax101Identity([string]$InstanceId, [hashtable]$Props, [datetime]$BootUtc, [datetime]$NowUtc) {
    $service = $Props['DEVPKEY_Device_Service'].Data
    if (-not $InstanceId.StartsWith($Ax101HardwareId + '\', [StringComparison]::OrdinalIgnoreCase) -or
        $Props['DEVPKEY_Device_HardwareIds'].Data -notcontains $Ax101HardwareId) {
        return New-Ax101Result 'HardwareMismatch' $service 'PnP instance or hardware ID does not match the target.'
    }
    $node = $Props['DEVPKEY_Device_DevNodeStatus'].Data
    $problem = $Props['DEVPKEY_Device_ProblemCode'].Data
    if ($null -eq $node -or $null -eq $problem -or ($node -band 8) -eq 0 -or $problem -ne 0) {
        return New-Ax101Result 'DeviceNotStarted' $service 'Windows does not report a healthy, started device.'
    }
    if ($service -ne 'MarcoDropAx101') {
        if ($service -match '^Netwtw\w*$' -and $Props['DEVPKEY_Device_DriverProvider'].Data -match '^Intel(?: Corporation)?$') {
            return New-Ax101Result 'IntelDriverActive' $service 'The Intel Wi-Fi driver currently owns the adapter.'
        }
        return New-Ax101Result 'OtherDriverActive' $service 'The MarcoDrop identity driver is not bound.'
    }
    $record = $Props[$Ax101RecordKey]
    if ($null -eq $record -or $record.Type -eq 'Empty') {
        return New-Ax101Result 'NoIdentitySample' $service 'No verified hardware sample is currently published.'
    }
    $bytes = $record.Data
    if ($record.Type -ne 'Binary' -or $bytes -isnot [byte[]] -or $bytes.Length -notin @(40,72,96,120,160,240,296) -or
        -not [BitConverter]::IsLittleEndian) {
        return New-Ax101Result 'InvalidSample' $service 'Unrecognized binary identity format.'
    }
    $format = switch ($bytes.Length) { 40 { 2 } 72 { 3 } 96 { 4 } 120 { 5 } 160 { 6 } 240 { 7 } 296 { 8 } }
    if ([Text.Encoding]::ASCII.GetString($bytes, 0, 4) -cne "MDA$format" -or
        [BitConverter]::ToUInt32($bytes, 4) -ne $format) {
        return New-Ax101Result 'InvalidSample' $service 'Unrecognized binary identity format.'
    }
    $mac = [BitConverter]::ToUInt32($bytes, 8)
    $radio = [BitConverter]::ToUInt32($bytes, 12)
    if ($mac -in @(0, [uint32]::MaxValue) -or $radio -in @(0, [uint32]::MaxValue)) {
        return New-Ax101Result 'InvalidSample' $service 'A hardware register contains a sentinel value.'
    }
    # The producer publishes only the So/SoF + non-CDB HR1 profiles accepted
    # by drivers/ax101/profile.h. Reject contradictory values from an old property.
    $macType = ($mac -shr 4) -band 0xfff
    $radioType = ($radio -shr 12) -band 0xfff
    if ($macType -notin @(0x37, 0x43) -or $radioType -ne 0x10c -or (($radio -shr 28) -band 1) -ne 0) {
        return New-Ax101Result 'InvalidSample' $service 'The hardware values do not match a supported AX101 profile.'
    }
    try {
        $sample = [datetime]::FromFileTimeUtc([BitConverter]::ToInt64($bytes, 16))
        $stageTime = [datetime]::FromFileTimeUtc([BitConverter]::ToInt64($bytes, 24))
    }
    catch { return New-Ax101Result 'InvalidSample' $service 'A driver timestamp is invalid.' }
    $arrival = $Props['DEVPKEY_Device_LastArrivalDate'].Data
    if ($arrival -isnot [datetime] -or $sample -lt $BootUtc -or
        $sample -lt $arrival.ToUniversalTime() -or $stageTime -lt $sample -or $stageTime -gt $NowUtc) {
        return New-Ax101Result 'UnverifiedSampleTime' $service 'The sample cannot be placed within the current boot and device arrival.'
    }
    $stageCode = [BitConverter]::ToUInt32($bytes, 32)
    $status = [BitConverter]::ToUInt32($bytes, 36)
    $statusHex = '0x{0:X8}' -f $status
    if (($format -eq 2 -and $stageCode -ge 8) -or
        ($format -ge 3 -and $stageCode -ne 11 -and ($bytes[40..([Math]::Min(159,$bytes.Length-1))] -ne 0).Count -gt 0)) {
        return New-Ax101Result 'InvalidSample' $service 'The stage and evidence do not match the record format.'
    }
    $stageName = switch ($stageCode) {
        1 { if ($status -eq 259) { 'Pending' } } # STATUS_PENDING
        2 { if ($status -eq 0) { 'ValidatedImageLayout' } }
        3 { if ($statusHex -in @('0xC0000034', '0xC000000F')) { 'FileMissing' } }
        4 { if (($status -shr 31) -eq 1) { 'ReadFailed' } }
        5 { if (($status -shr 31) -eq 1) { 'Rejected' } }
        6 { if ($status -eq 0) { 'HostBootBuffersPrepared' } }
        7 { if (($status -shr 31) -eq 1) { 'BufferPreparationFailed' } }
        8 { if (($status -shr 31) -eq 1) { 'BootResourcesUnavailable' } }
        9 { if (($status -shr 31) -eq 1) { 'DeviceStartFailed' } }
        10 { if ($statusHex -eq '0xC00000B5') { 'AliveTimedOut' } }
        11 {
            if ($status -eq 0 -and $mac -eq 0x430 -and $radio -eq 0x0010c000 -and
                $Props['DEVPKEY_Device_DriverProvider'].Data -eq $Ax101DriverProvider -and
                [BitConverter]::ToUInt32($bytes, 40) -eq 6 -and [BitConverter]::ToUInt16($bytes, 44) -eq 0xcafe) {
                'FirmwareAliveReceived'
            }
        }
        12 { if (($status -shr 31) -eq 1) { 'ReceiveFailed' } }
        13 { if (($status -shr 31) -eq 1) { 'DeviceStopUnconfirmed' } }
    }
    if ($null -eq $stageName) {
        return New-Ax101Result 'InvalidSample' $service 'The recorded firmware stage or its NTSTATUS is invalid.'
    }
    $radioInit = $null
    if ($format -ge 4) {
        $initCode = [BitConverter]::ToUInt32($bytes, 72)
        $initStatus = [BitConverter]::ToUInt32($bytes, 76)
        $nvmVersion = [BitConverter]::ToUInt32($bytes, 80)
        $channels = [BitConverter]::ToUInt32($bytes, 84)
        $txChains = [BitConverter]::ToUInt32($bytes, 88)
        $rxChains = [BitConverter]::ToUInt32($bytes, 92)
        $initName = switch ($initCode) {
            0 { if ($stageCode -ne 11) { 'NotAttempted' } }
            1 {
                if ($format -ge 7 -and ($initStatus -shr 31) -eq 1) { 'PlatformNvmHandshakeIncomplete' }
                elseif ($initStatus -eq 0xC00000BBL) { 'NeedsPlatformNvm' }
            }
            2 { if (($initStatus -shr 31) -eq 1) { 'Failed' } }
            3 {
                if ($initStatus -eq 0 -and $nvmVersion -le 65535 -and $channels -ge 1 -and $channels -le 110 -and
                    $txChains -ge 1 -and $txChains -le 7 -and $rxChains -ge 1 -and $rxChains -le 7) { 'OnboardNvmRead' }
            }
        }
        if ($null -eq $initName -or ($initCode -ne 3 -and ($bytes[80..95] -ne 0).Count -gt 0)) {
            return New-Ax101Result 'InvalidSample' $service 'Radio initialization fields contradict the recorded result.'
        }
        $radioInit = [pscustomobject]@{
            State = $initName
            NtStatus = '0x{0:X8}' -f $initStatus
        }
        if ($initCode -eq 3) {
            $radioInit | Add-Member -NotePropertyMembers @{
                NvmVersion = $nvmVersion
                ChannelCount = $channels
                TxChainMask = $txChains
                RxChainMask = $rxChains
            }
        }
    }
    $result = New-Ax101Result 'HardwareIdentityRead' $service 'Latest recorded observation for this PnP instance. Radio power and link operation require a separate live check.'
    $result.MacHwRevision = '0x{0:X8}' -f $mac
    $result.RfId = '0x{0:X8}' -f $radio
    $result.SampledAtUtc = $sample.ToString('o')
    $result.FirmwareObservedAtUtc = $stageTime.ToString('o')
    $result.FirmwareImageState = $stageName
    $result.FirmwareNtStatus = $statusHex
    $result.RadioInitialization = $radioInit
    if ($format -ge 5) {
        $mask = [BitConverter]::ToUInt32($bytes, 96)
        $antStatus = [BitConverter]::ToUInt32($bytes, 100)
        $bt = [BitConverter]::ToUInt32($bytes, 104)
        $btStatus = [BitConverter]::ToUInt32($bytes, 108)
        $xtal = [BitConverter]::ToUInt32($bytes, 112)
        $socStatus = [BitConverter]::ToUInt32($bytes, 116)
        if (($bt -eq 0 -or $btStatus -ne 0) -and ($xtal -ne 0 -or $socStatus -ne 0)) {
            return New-Ax101Result 'InvalidSample' $service 'SoC configuration requires an acknowledged coexistence command.'
        }
        if (($initCode -ne 3 -or $antStatus -ne 0) -and ($bt -ne 0 -or $btStatus -ne 0)) {
            return New-Ax101Result 'InvalidSample' $service 'Coexistence evidence requires an acknowledged antenna command.'
        }
        if ($initCode -ne 3) {
            if ($mask -ne 0 -or $antStatus -ne 0) {
                return New-Ax101Result 'InvalidSample' $service 'Antenna evidence requires a valid NVM observation.'
            }
        } else {
            $antState = if ($antStatus -eq 0 -and $mask -in @(1,2,3) -and ($mask -band $txChains) -eq $mask) {
                'FirmwareAcknowledged'
            } elseif ($mask -eq 0 -and ($antStatus -shr 31) -eq 1) { 'Failed' }
            if (-not $antState) { return New-Ax101Result 'InvalidSample' $service 'Inconsistent antenna completion.' }
            $result.TxAntennaConfiguration = [pscustomobject]@{
                State = $antState
                NtStatus = '0x{0:X8}' -f $antStatus
                AppliedTxChainMask = $mask
            }
            if ($antState -eq 'FirmwareAcknowledged') {
                $btState = if ($btStatus -eq 0 -and $bt -in @(0x14,0x15)) { 'FirmwareAcknowledged' }
                    elseif ($bt -eq 0 -and ($btStatus -shr 31) -eq 1) { 'Failed' }
                if (-not $btState) { return New-Ax101Result 'InvalidSample' $service 'Inconsistent coexistence completion.' }
                $result.BluetoothCoexistence = [pscustomobject]@{
                    State = $btState
                    NtStatus = '0x{0:X8}' -f $btStatus
                    AppliedModules = $bt
                }
                if ($btState -eq 'FirmwareAcknowledged') {
                    $socState = if ($socStatus -eq 0 -and $xtal -eq 12000) { 'FirmwareAcknowledged' }
                        elseif ($xtal -eq 0 -and ($socStatus -shr 31) -eq 1) { 'Failed' }
                    if (-not $socState) { return New-Ax101Result 'InvalidSample' $service 'Inconsistent SoC completion.' }
                    $result.SocConfiguration = [pscustomobject]@{
                        State = $socState
                        NtStatus = '0x{0:X8}' -f $socStatus
                        AppliedXtalLatencyUs = $xtal
                    }
                }
            }
        }
    }
    if ($format -ge 6) {
        $mccStatus = [BitConverter]::ToUInt32($bytes, 120)
        $hasData = ($bytes[124..159] -ne 0).Count -gt 0
        if ($xtal -eq 0 -or $socStatus -ne 0) {
            if ($mccStatus -ne 0 -or $hasData) {
                return New-Ax101Result 'InvalidSample' $service 'MCC evidence requires an acknowledged SoC configuration.'
            }
        } elseif ($mccStatus -eq 0) {
            $country = [BitConverter]::ToUInt32($bytes, 124)
            $source = [BitConverter]::ToUInt32($bytes, 128)
            $count = [BitConverter]::ToUInt32($bytes, 132)
            $fwStatus = [BitConverter]::ToUInt32($bytes, 136)
            $cap = [BitConverter]::ToUInt32($bytes, 140)
            $geo = [BitConverter]::ToUInt32($bytes, 144)
            if ($country -gt 65535) { return New-Ax101Result 'InvalidSample' $service 'Invalid firmware country field.' }
            $alpha2 = Format-MarcoPrintableMccText ([uint32]$country)
            $countryValid = ($country -eq 0x3030) -or (Test-MarcoIso3166OfficiallyAssignedAlpha2 ([uint32]$country))
            if ((-not $countryValid) -or $source -eq 6 -or
                $source -gt 9 -or $count -lt 1 -or $count -gt 110 -or $fwStatus -gt 1 -or $cap -gt 65535 -or $geo -gt 65535) {
                return New-Ax101Result 'InvalidSample' $service 'Inconsistent current firmware profile.'
            }
            $channelFlags = @()
            foreach ($entry in @(@(6,5,148),@(44,16,152),@(149,42,156))) {
                $flags = [BitConverter]::ToUInt32($bytes, $entry[2])
                $present = $count -gt $entry[1]
                if ($flags -gt 65535 -or (-not $present -and $flags -ne 0)) {
                    return New-Ax101Result 'InvalidSample' $service 'Inconsistent firmware channel flags.'
                }
                $channelFlags += [pscustomobject]@{ Channel = $entry[0]; Present = $present
                    FirmwareFlags = if ($present) { '0x{0:X4}' -f $flags } else { $null } }
            }
            $result.CurrentFirmwareRegulatoryProfile = [pscustomobject]@{ State='FirmwareProfileRead'; Country=$alpha2
                Source=$source; ChannelCount=$count; ReportStatus=$fwStatus; Capabilities=$cap; GeoInfo=$geo; Channels=$channelFlags }
        } elseif (($mccStatus -shr 31) -eq 1 -and -not $hasData) {
            $result.CurrentFirmwareRegulatoryProfile = [pscustomobject]@{ State='Unavailable'; NtStatus='0x{0:X8}' -f $mccStatus }
        } else {
            return New-Ax101Result 'InvalidSample' $service 'Inconsistent current MCC completion.'
        }
    }
    if ($format -ge 7) {
        $phase = [BitConverter]::ToUInt32($bytes,160)
        $runtimeStatus = [BitConverter]::ToUInt32($bytes,164)
        $generation = [BitConverter]::ToUInt64($bytes,168)
        $channel = [BitConverter]::ToUInt32($bytes,200)
        $mask = [BitConverter]::ToUInt32($bytes,204)
        $reason = [BitConverter]::ToUInt32($bytes,208)
        $platformStatus = [BitConverter]::ToUInt32($bytes,212)
        $powerState = [BitConverter]::ToUInt32($bytes,216)
        $temperature = [BitConverter]::ToInt32($bytes,220)
        $submitted = [BitConverter]::ToUInt32($bytes,224)
        $reclaimed = [BitConverter]::ToUInt32($bytes,228)
        $successful = [BitConverter]::ToUInt32($bytes,232)
        $discovery = [BitConverter]::ToUInt32($bytes,236)
        $phases = @('Inactive','FirmwareControlRx','ListenerMacLinkRx','RuntimeFault','ReceivePhy')
        $reasons = @('None','NoUsableChannel','PlatformPolicyUnresolved','PassiveChannelsOnly',
            'LocalAddressUnavailable','ListenerAbiUnavailable','Configuring','PhyAbiUnavailable','CurrentProfileUnavailable')
        $channelBit = switch ($channel) { 6 { 1 } 44 { 2 } 149 { 4 } default { 0 } }
        if ($phase -ge $phases.Count -or $reason -ge $reasons.Count -or $mask -gt 7 -or
            ($phase -eq 0 -and ($bytes[160..239] -ne 0).Count -gt 0) -or
            $powerState -gt 2 -or ($powerState -ne 2 -and $temperature -ne 0) -or
            $discovery -gt 3 -or $reclaimed -gt $submitted -or $successful -gt $reclaimed -or
            ($discovery -ne 0 -and ($phase -ne 2 -or $powerState -ne 2 -or $platformStatus -ne 0)) -or
            ($phase -gt 0 -and ($stageCode -notin @(11,13) -or $generation -eq 0)) -or
            ($stageCode -eq 13 -and $phase -notin @(0,3)) -or
            ($phase -in @(1,2,4) -and $runtimeStatus -ne 0) -or
            ($phase -eq 3 -and (($runtimeStatus -shr 31) -ne 1 -or $reason -ne 0 -or $mask -ne 0)) -or
            ($phase -in @(0,1,3) -and $channel -ne 0) -or
            ($phase -in @(2,4) -and (-not $channelBit -or $powerState -ne 2)) -or
            ($phase -eq 2 -and ($platformStatus -ne 0 -or -not ($mask -band $channelBit) -or $reason -ne 0))) {
            return New-Ax101Result 'InvalidSample' $service 'Inconsistent radio runtime observation.'
        }
        $result.RadioRuntime = [pscustomobject]@{
            Phase=$phases[$phase]; SetupReason=$reasons[$reason]; Generation=$generation
            NtStatus='0x{0:X8}' -f $runtimeStatus; BoardNtStatus='0x{0:X8}' -f $platformStatus
            Channel=$channel; EligibleSocialChannels=@(for ($i=0;$i -lt 3;$i++) { if ($mask -band (1 -shl $i)) { @(6,44,149)[$i] } })
            RxInterruptBatches=[BitConverter]::ToUInt32($bytes,176); RxPackets=[BitConverter]::ToUInt32($bytes,180)
            AwdlActionFrames=[BitConverter]::ToUInt32($bytes,184); AwdlIpv6Frames=[BitConverter]::ToUInt32($bytes,188)
            TxNotifications=[BitConverter]::ToUInt32($bytes,192); RegulatoryChanges=[BitConverter]::ToUInt32($bytes,196)
            PowerState=@('NotStarted','Configuring','FirmwareAcknowledged')[$powerState]
            TemperatureC=if ($powerState -eq 2) { $temperature } else { $null }
            DiscoveryState=@('Inactive','Preparing','QueueReady','AwaitingTxResult')[$discovery]
            DiscoverySubmitted=$submitted; DiscoveryReclaimed=$reclaimed; DiscoverySuccessful=$successful
        }
    }
    if ($format -eq 8) {
        $d = [ordered]@{}
        $offset=240
        foreach ($name in @('PeerRetunes','CrossBandRetunes','DataSubmitted','DataReclaimed','UnicastReported',
            'GroupReported','ConfirmedProbes','SolicitedAnswers','PortBindings','PortBound',
            'BootstrapOpens','TcpHandshakes','TcpSynAckReported','BootstrapActive')) {
            $d[$name]=[BitConverter]::ToUInt32($bytes,$offset)
            $offset+=4
        }
        if (($phase -in @(0,1,4) -and ($bytes[240..295] -ne 0).Count -gt 0) -or
            $d.CrossBandRetunes -gt $d.PeerRetunes -or $d.DataReclaimed -gt $d.DataSubmitted -or
            $d.UnicastReported -gt $d.DataReclaimed -or $d.GroupReported -gt $d.DataReclaimed -or
            ($d.DataReclaimed -ne [uint32]::MaxValue -and
                [uint64]$d.UnicastReported + $d.GroupReported -gt $d.DataReclaimed) -or
            $d.ConfirmedProbes -gt $d.UnicastReported -or $d.SolicitedAnswers -gt $d.DataSubmitted -or
            $d.TcpSynAckReported -gt $d.UnicastReported -or $d.TcpHandshakes -gt $d.TcpSynAckReported -or
            $d.PortBindings -gt $d.BootstrapOpens -or $d.TcpHandshakes -gt $d.PortBindings -or
            $d.PortBindings -gt ([uint64]$d.ConfirmedProbes + $d.TcpHandshakes) -or
            $d.PortBindings -gt ([uint64]$d.SolicitedAnswers + $d.TcpHandshakes) -or
            $d.BootstrapActive -gt 1 -or ($d.BootstrapActive -and ($phase -ne 2 -or !$d.BootstrapOpens -or $d.PortBound)) -or
            $d.PortBound -gt 1 -or ($d.PortBound -and ($phase -ne 2 -or -not $d.PortBindings))) {
            return New-Ax101Result 'InvalidSample' $service 'Inconsistent peer or IPv6 transport evidence.'
        }
        $d.PortBound=[bool]$d.PortBound
        $d.BootstrapActive=[bool]$d.BootstrapActive
        $result.RadioRuntime | Add-Member -NotePropertyName PeerTransport -NotePropertyValue ([pscustomobject]$d)
    }
    if ($stageCode -eq 11) {
        $result.FirmwareAlive = [pscustomobject]@{
            NotificationVersion = [BitConverter]::ToUInt32($bytes, 40)
            Status = '0x{0:X4}' -f [BitConverter]::ToUInt16($bytes, 44)
            Flags = '0x{0:X4}' -f [BitConverter]::ToUInt16($bytes, 46)
            UmacMajor = [BitConverter]::ToUInt32($bytes, 48)
            UmacMinor = [BitConverter]::ToUInt32($bytes, 52)
            LmacMajor = @([BitConverter]::ToUInt32($bytes, 56), [BitConverter]::ToUInt32($bytes, 60))
            LmacMinor = @([BitConverter]::ToUInt32($bytes, 64), [BitConverter]::ToUInt32($bytes, 68))
        }
    }
    return $result
}

function Get-Ax101Identity {
    try {
        $devices = @(Get-PnpDevice -PresentOnly -InstanceId ($Ax101HardwareId + '\*') -ErrorAction Stop)
    }
    catch {
        if ($_.FullyQualifiedErrorId -notlike 'CmdletizationQuery_NotFound*,Get-PnpDevice') { throw }
        $devices = @()
    }
    if ($devices.Count -eq 0) { return New-Ax101Result 'NotPresent' $null 'No matching AX101 is present.' }
    if ($devices.Count -ne 1) { return New-Ax101Result 'AmbiguousTarget' $null 'Multiple AX101 instances match.' }
    $id = $devices[0].InstanceId
    $boot = (Get-CimInstance Win32_OperatingSystem -Property LastBootUpTime -ErrorAction Stop).LastBootUpTime.ToUniversalTime()
    $props = Read-Ax101Properties $id
    $first = Resolve-Ax101Identity $id $props $boot ([datetime]::UtcNow)
    if ($first.State -ne 'HardwareIdentityRead') { return $first }
    # Capture the entire validated record now, including the version and
    # optional ALIVE fields, before a second read of the same PnP instance.
    $firstRecord = [Convert]::ToBase64String($props[$Ax101RecordKey].Data)
    $props = Read-Ax101Properties $id
    $second = Resolve-Ax101Identity $id $props $boot ([datetime]::UtcNow)
    if ($second.State -ne 'HardwareIdentityRead') { return $second }
    if ($firstRecord -cne [Convert]::ToBase64String($props[$Ax101RecordKey].Data)) {
        return New-Ax101Result 'SampleChanged' $second.DriverService 'The recorded observation changed during the query. Retry.'
    }
    return $second
}

if ($MyInvocation.InvocationName -ne '.') {
    try { $result = Get-Ax101Identity }
    catch { $result = New-Ax101Result 'ProbeFailed' $null $_.Exception.Message }
    if ($Json) { $result | ConvertTo-Json -Depth 4 } else { $result }
    if ($result.State -eq 'ProbeFailed') { exit 2 }
    if ($result.State -ne 'HardwareIdentityRead') { exit 1 }
    exit 0
}
