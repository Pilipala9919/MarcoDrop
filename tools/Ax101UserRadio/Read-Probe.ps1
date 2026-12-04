# SPDX-License-Identifier: GPL-3.0-only
# Exit 0 for a verified probe record, 1 when unavailable, 2 on a query error.
[CmdletBinding()]
param([switch]$Json)

. (Join-Path $PSScriptRoot 'RegulatoryMccPolicy.ps1')

$ProbeHardwareId = 'PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'
$ProbeRecordKey = '{1f51a62d-b0b0-4e40-a608-e97c73bfc831} 2'
$ProbeProvider = 'MarcoDrop UMDF contributors'
$ProbeInfName = 'MarcoDropAx101Identity.inf'
$FirmwareInfName = 'MarcoDropAx101Firmware.inf'
$AcpiA1ProbeInfName = 'MarcoDropAx101AcpiProbe.inf'

function New-ProbeResult($State, $Reason, $Props) {
    $arrivalUtc = $null
    $arrivalFt = $null
    if ($null -ne $Props -and $Props.LastArrivalDate -is [datetime]) {
        $u = $Props.LastArrivalDate.ToUniversalTime()
        $arrivalUtc = $u.ToString('o')
        $arrivalFt = [int64]$u.ToFileTimeUtc()
    }
    [pscustomobject]@{
        State = $State
        Reason = $Reason
        InstanceId = $Props.InstanceId
        DriverService = $Props.Service
        DriverProvider = $Props.DriverProvider
        PublishedInf = $Props.DriverInfPath
        OriginalInf = $Props.OriginalInf
        LastArrivalUtc = $arrivalUtc
        LastArrivalFileTimeUtc = $arrivalFt
        MacHwRevision = $null
        RfId = $null
        SampledAtUtc = $null
        RecordVersion = $null
        PhysicalReadiness = $null
        ColdClock = $null
        BufferCapability = $null
        FirmwareStaging = $null
        FirmwareStage = $null
        FirmwareNtStatus = $null
        FirmwareAlive = $null
        FirmwareRadio = $null
    }
}

function Get-ProbeOriginalInf([string]$PublishedName) {
    if ($PublishedName -notmatch '^oem[0-9]+\.inf$') { return $null }
    if (-not ('MarcoDrop.ProbeSetupApi' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Text;
using System.Runtime.InteropServices;
namespace MarcoDrop {
    public static class ProbeSetupApi {
        [DllImport("setupapi.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
        public static extern bool SetupGetInfDriverStoreLocationW(
            string inf, IntPtr platform, IntPtr locale, StringBuilder location, uint size, out uint required);
    }
}
'@ -ErrorAction Stop
    }
    # SetupAPI accepts the published name and documents a MAX_PATH output buffer.
    $location = [Text.StringBuilder]::new(260)
    [uint32]$required = 0
    if (-not [MarcoDrop.ProbeSetupApi]::SetupGetInfDriverStoreLocationW(
        $PublishedName, [IntPtr]::Zero, [IntPtr]::Zero, $location, $location.Capacity, [ref]$required)) {
        throw [ComponentModel.Win32Exception]::new([Runtime.InteropServices.Marshal]::GetLastWin32Error())
    }
    return [IO.Path]::GetFileName($location.ToString())
}

function Read-ProbeProperties([string]$InstanceId) {
    $names = 'HardwareIds','Service','DriverProvider','DriverVersion','DriverInfPath','DevNodeStatus','ProblemCode','LastArrivalDate','PDOName'
    $keys = @(foreach ($name in $names) { "DEVPKEY_Device_$name" }) + $ProbeRecordKey
    $props = @{ InstanceId = $InstanceId }
    foreach ($p in (Get-PnpDeviceProperty -InstanceId $InstanceId -KeyName $keys -ErrorAction Stop)) {
        if ($p.InstanceId -ne $InstanceId) { throw 'PnP returned a different device instance.' }
        if ($p.KeyName -eq $ProbeRecordKey) { $props.Record = $p }
        elseif ($p.KeyName -like 'DEVPKEY_Device_*') {
            $props[$p.KeyName.Substring('DEVPKEY_Device_'.Length)] = $p.Data
        }
    }
    if (($props.Service -eq 'WUDFRd' -and $props.DriverProvider -eq $ProbeProvider) -or
        ($props.Service -match '^Netwtw\w*$' -and $props.DriverProvider -match '^Intel(?: Corporation)?$')) {
        $props.OriginalInf = Get-ProbeOriginalInf $props.DriverInfPath
    }
    return $props
}

function Read-ColdClock([byte[]]$Data) {
    $flags = [BitConverter]::ToUInt32($Data, 32)
    $attempt = [BitConverter]::ToUInt32($Data, 36)
    $cleanup = [BitConverter]::ToUInt32($Data, 40)
    $reasons = @('None','ProfileMismatch','BaselineMismatch','DeviceUnavailable','OwnershipTimeout','OwnershipLost',
                 'ClockTimeout','MasterStopTimeout','ResetUnconfirmed','ControlsUnconfirmed','TimeUnavailable',
                 'UnexpectedControlState')
    if ($flags -gt 0x3ff -or $attempt -ge $reasons.Count -or $cleanup -ge $reasons.Count) { return $null }

    # Attempt and cleanup each set consecutive bits as work completes. A failed
    # attempt can still have a full cleanup. The passive sample predates both.
    $stages = $flags -band 0x3f
    $stopStages = $flags -shr 6
    if (($stages -band ($stages + 1)) -ne 0 -or ($stopStages -band ($stopStages + 1)) -ne 0) { return $null }
    $clockReady = [bool]($stages -band 32)
    $controlsRestored = [bool]($stopStages -band 8)
    if ($attempt -in 7,8,9 -or $cleanup -in 1,2,4,6 -or (($attempt -eq 0) -ne $clockReady)) { return $null }
    if (($attempt -in 1,2 -and $stages -ne 0) -or ($attempt -eq 4 -and $stages -ne 3) -or
        ($attempt -eq 5 -and !($stages -band 4)) -or ($attempt -eq 6 -and $stages -ne 31) -or
        ($attempt -eq 10 -and !$stages) -or ($attempt -eq 11 -and $stages -notin 0,15,31)) { return $null }
    $canStop = ($stages -band 4) -and $attempt -notin 3,5,11
    if (!$canStop -and ($stopStages -or $cleanup)) { return $null }
    if ($canStop -and (($cleanup -eq 0) -ne $controlsRestored)) { return $null }
    if (($cleanup -eq 7 -and $stopStages -ne 1) -or ($cleanup -eq 8 -and !($stopStages -band 2)) -or
        ($cleanup -eq 9 -and $stopStages -ne 7)) { return $null }

    $resetBeforeClaim = $null
    $stopDetail = $null
    if ($Data.Length -eq 48) {
        $evidence = [BitConverter]::ToUInt32($Data, 44)
        if ($evidence -gt 0x3f -or ($evidence -ne 0 -and !($evidence -band 0x20))) { return $null }
        # This sample precedes the HW_IF and baseline checks. An unavailable
        # device or baseline mismatch may therefore still have reset evidence.
        if (($stages -ne 0 -and $evidence -notin 0x20,0x30) -or
            ($attempt -eq 11 -and !$stages -and $evidence -le 0x20) -or
            ($attempt -eq 1 -and $evidence -ne 0) -or ($attempt -eq 2 -and $evidence -eq 0)) { return $null }
        if ($evidence -band 0x20) {
            $resetBeforeClaim = [pscustomobject]@{
                StopMaster = [bool]($evidence -band 1)
                MasterDisabled = [bool]($evidence -band 2)
                SoftwareReset = [bool]($evidence -band 4)
                ForceNmi = [bool]($evidence -band 8)
                NevoReset = [bool]($evidence -band 16)
            }
            if ($flags -eq 0 -and $attempt -eq 11 -and $cleanup -eq 0 -and $evidence -eq 0x30) {
                $stopDetail = 'The probe stopped before requesting ownership. Only NEVO_RESET was set among the five sampled reset indicators.'
            }
        }
    }
    [pscustomobject]@{
        Flags = $flags
        AttemptReason = $reasons[$attempt]
        CleanupReason = $reasons[$cleanup]
        ClockReadyObserved = $clockReady
        ControlsRestored = $controlsRestored
        ResetBeforeClaim = $resetBeforeClaim
        StopDetail = $stopDetail
    }
}

function Read-BufferCapability([byte[]]$Data) {
    $mask = [BitConverter]::ToUInt32($Data, 32)
    $stage = [BitConverter]::ToUInt32($Data, 36)
    $status = [BitConverter]::ToUInt32($Data, 40)
    $length = [BitConverter]::ToUInt32($Data, 44)
    $stages = @('', 'APIsUnavailable', 'EnablerFailed', 'BufferFailed', 'InvalidLength', 'BufferAllocatedReleased')
    if ($mask -gt 7 -or $stage -lt 1 -or $stage -ge $stages.Count -or
        (($mask -ne 7) -ne ($stage -eq 1))) { return $null }
    $statusHex = '0x{0:X8}' -f $status
    if ($stage -eq 5) {
        if ($status -ne 0 -or $length -ne 4096) { return $null }
        $result = 'BufferAllocatedReleased'
    } else {
        # Only a failing NTSTATUS is meaningful in a failure stage.
        if ([BitConverter]::ToInt32($Data, 40) -ge 0 -or $length -ne 0 -or
            ($stage -eq 1 -and $statusHex -ne '0xC00000BB')) { return $null }
        $result = if ($stage -eq 1) { 'APIsUnavailable' }
            elseif ($statusHex -eq '0xC0200215') { 'FrameworkPermissionOrSupportFailure' }
            else { $stages[$stage] }
    }
    [pscustomobject]@{
        AvailableMask = $mask
        Stage = $stages[$stage]
        NtStatus = $statusHex
        ObservedLength = $length
        Result = $result
    }
}

function Read-UmdfAlive([byte[]]$Data) {
    $stage = [BitConverter]::ToUInt32($Data, 32)
    $rawStatus = [BitConverter]::ToUInt32($Data, 36)
    $signedStatus = [BitConverter]::ToInt32($Data, 36)
    $aliveVer = [BitConverter]::ToUInt32($Data, 40)
    $aliveStatus = [BitConverter]::ToUInt16($Data, 44)
    $aliveFlags = [BitConverter]::ToUInt16($Data, 46)
    $umacMajor = [BitConverter]::ToUInt32($Data, 48)
    $umacMinor = [BitConverter]::ToUInt32($Data, 52)
    $lmacMajor0 = [BitConverter]::ToUInt32($Data, 56)
    $lmacMajor1 = [BitConverter]::ToUInt32($Data, 60)
    $lmacMinor0 = [BitConverter]::ToUInt32($Data, 64)
    $lmacMinor1 = [BitConverter]::ToUInt32($Data, 68)
    $stages = @('ReadyForBootRequest','RemappingActive','InterruptsNotReady','AweStagingFailed',
                'PrepareNicFailed','StartFailed','AliveWaitFailed','StopUnconfirmed','AliveSucceeded')
    if ($stage -ge $stages.Count) { return $null }
    if ($stage -eq 0) {
        if ($rawStatus -ne 0 -or $aliveVer -ne 0 -or $aliveStatus -ne 0) { return $null }
        return [pscustomobject]@{
            ProbeState = 'ReadyForAliveBoot'
            Reason = 'UMDF 2.33 entered D0 and awaits a LocalSystem boot request.'
            Stage = $stages[0]
            NtStatus = '0x00000000'
            Alive = $null
        }
    }
    if ($stage -eq 8) {
        if ($rawStatus -ne 0 -or $aliveVer -ne 6 -or $aliveStatus -ne 0xCAFE) { return $null }
        return [pscustomobject]@{
            ProbeState = 'FirmwareAliveObserved'
            Reason = 'UMDF 2.33 booted the pinned AX101 firmware, observed ALIVE v6 (0xCAFE), stopped the NIC and released AWE buffers.'
            Stage = $stages[8]
            NtStatus = '0x00000000'
            Alive = [pscustomobject]@{
                NotificationVersion = $aliveVer
                Status = '0x{0:X4}' -f $aliveStatus
                Flags = '0x{0:X4}' -f $aliveFlags
                UmacMajor = $umacMajor
                UmacMinor = '0x{0:X8}' -f $umacMinor
                LmacMajor = @($lmacMajor0, $lmacMajor1)
                LmacMinor = @(('0x{0:X8}' -f $lmacMinor0), ('0x{0:X8}' -f $lmacMinor1))
            }
        }
    }
    if ($signedStatus -ge 0) { return $null }
    $statusHex = '0x{0:X8}' -f $rawStatus
    [pscustomobject]@{
        ProbeState = 'FirmwareBootFailed'
        Reason = "UMDF 2.33 firmware boot stopped at $($stages[$stage]) ($statusHex)."
        Stage = $stages[$stage]
        NtStatus = $statusHex
        Alive = $null
    }
}

function Format-ProbeCode16([uint32]$Raw, [bool]$ZeroAsEmpty = $true) {
    if ($ZeroAsEmpty -and $Raw -eq 0) { return '' }
    $hi = ($Raw -shr 8) -band 0xff
    $lo = $Raw -band 0xff
    if ($Raw -le 0xffff -and $hi -ge 0x20 -and $hi -le 0x7e -and $lo -ge 0x20 -and $lo -le 0x7e) {
        return "{0}{1}" -f [char]$hi, [char]$lo
    }
    return '0x{0:X4}' -f $Raw
}

function Read-UmdfRadio([byte[]]$Data) {
    if ($null -eq $Data -or $Data.Length -notin @(344, 384, 388)) { return $null }
    $hdrMagic = [Text.Encoding]::ASCII.GetString($Data, 0, 4)
    $hdrVer = [BitConverter]::ToUInt32($Data, 4)
    if (($Data.Length -eq 344 -and ($hdrMagic -cne 'MDU8' -or $hdrVer -ne 8)) -or
        ($Data.Length -eq 384 -and ($hdrMagic -cne 'MDU9' -or $hdrVer -ne 9)) -or
        ($Data.Length -eq 388 -and ($hdrMagic -cne 'MDUA' -or $hdrVer -ne 10))) { return $null }
    $stage = [BitConverter]::ToUInt32($Data, 32)
    $rawStatus = [BitConverter]::ToUInt32($Data, 36)
    $signedStatus = [BitConverter]::ToInt32($Data, 36)
    $aliveVer = [BitConverter]::ToUInt32($Data, 40)
    $aliveStatus = [BitConverter]::ToUInt16($Data, 44)
    $aliveFlags = [BitConverter]::ToUInt16($Data, 46)
    $umacMajor = [BitConverter]::ToUInt32($Data, 48)
    $umacMinor = [BitConverter]::ToUInt32($Data, 52)
    $lmacMajor0 = [BitConverter]::ToUInt32($Data, 56)
    $lmacMajor1 = [BitConverter]::ToUInt32($Data, 60)
    $lmacMinor0 = [BitConverter]::ToUInt32($Data, 64)
    $lmacMinor1 = [BitConverter]::ToUInt32($Data, 68)

    $stages = @('ReadyForBootRequest','RemappingActive','InterruptsNotReady','AweStagingFailed',
                'PrepareNicFailed','StartFailed','AliveWaitFailed','StopUnconfirmed','AliveSucceeded')
    $initResults = @('NotRun','NeedsPlatformNvm','InitExchangeFailed','NvmRead')
    $phases = @('Inactive','Control','Listening','Fault','PassivePhy')
    $setupReasons = @('None','NoUsableChannel','PlatformUnresolved','PassiveChannelsOnly',
                      'AddressUnavailable','ListenerAbiUnavailable','Configuring','PhyAbiUnavailable',
                      'CurrentProfileUnavailable')

    $initResultIdx = [BitConverter]::ToUInt32($Data, 72)
    $phaseIdx = [BitConverter]::ToUInt32($Data, 208)
    $setupReasonIdx = [BitConverter]::ToUInt32($Data, 256)
    if ($stage -ge $stages.Count -or $initResultIdx -ge $initResults.Count -or
        $phaseIdx -ge $phases.Count -or $setupReasonIdx -ge $setupReasons.Count) { return $null }

    $diagObj = $null
    if ($Data.Length -in @(384, 388)) {
        $faultStages = @('None','PowerCmd','PhyCmd','MacCmd','DiscoveryStaCfg','DiscoveryQueueCfg',
                         'DiscoverySubmit','PeerSubmit','TxCompletion','RxDrain','RegOrRfKill')
        $faultReasons = @('None','FirmwareErrorNotif','MalformedReply','FirmwareFlagsOrStatus',
                          'QueueOutOfRange','QueueInUse','CommandRejected','HostQ0AckFailed',
                          'SequenceMismatch','CommandTimeout','TxCompletionRejected',
                          'TxCompletionTimeout','RegulatoryRevoked','PoweredOffOrHwError',
                          'PrepareOrSubmitError')
        $mccSources = @('None','UefiWrdd','AcpiWrdd','Conflict','Invalid','Untrusted')
        $sarStates = @('Unknown','VerifiedClear','Restricted','Error')

        $faultStageIdx = [BitConverter]::ToUInt32($Data, 344)
        $faultReasonIdx = [BitConverter]::ToUInt32($Data, 348)
        $devStopped = $Data[370]
        $mccSrcIdx = $Data[371]
        $sarIdx = $Data[372]
        $geoConflict = $Data[373]
        if ($faultStageIdx -ge $faultStages.Count -or $faultReasonIdx -ge $faultReasons.Count -or
            $mccSrcIdx -ge $mccSources.Count -or $sarIdx -ge $sarStates.Count -or
            $devStopped -gt 1 -or $geoConflict -gt 1) { return $null }

        $platMccRaw = [BitConverter]::ToUInt16($Data, 374)
        $winGeoRaw = [BitConverter]::ToUInt16($Data, 376)
        $airMpduCount = if ($Data.Length -eq 388) { [int][BitConverter]::ToUInt16($Data, 378) } else { $null }
        [uint32]$unreleasedVal = if ($Data.Length -eq 388) {
            [BitConverter]::ToUInt32($Data, 384)
        } else {
            [uint32][BitConverter]::ToUInt16($Data, 378)
        }
        $unreleasedSaturated = if ($Data.Length -eq 388) {
            ($unreleasedVal -eq [uint32]::MaxValue)
        } else {
            ($unreleasedVal -eq 65535)
        }
        $diagObj = [pscustomobject]@{
            FaultStage = $faultStages[$faultStageIdx]
            FaultReason = $faultReasons[$faultReasonIdx]
            LastFaultStatus = '0x{0:X8}' -f [BitConverter]::ToUInt32($Data, 352)
            CommandGroup = '0x{0:X2}' -f $Data[356]
            CommandOpcode = '0x{0:X2}' -f $Data[357]
            CommandSequence = '0x{0:X2}' -f $Data[358]
            GrantStageBefore = [int]$Data[359]
            ReplyPayloadBytes = [int][BitConverter]::ToUInt16($Data, 360)
            QueueNumber = [int][BitConverter]::ToUInt16($Data, 362)
            QueueFlags = '0x{0:X4}' -f [BitConverter]::ToUInt16($Data, 364)
            QueueWritePointer = [int][BitConverter]::ToUInt16($Data, 366)
            QueueReserved = '0x{0:X4}' -f [BitConverter]::ToUInt16($Data, 368)
            DeviceStopped = [bool]$devStopped
            PlatformMccSource = $mccSources[$mccSrcIdx]
            PlatformSarState = $sarStates[$sarIdx]
            WindowsGeoConflict = [bool]$geoConflict
            PlatformMccRaw = '0x{0:X4}' -f $platMccRaw
            PlatformMccTelemetryWidthBits = 16
            PlatformMccRaw32WidthStatus = if ($platMccRaw -eq 0xFFFF) { 'UnknownOrOverflowSentinel16Bit' } else { 'FitsIn16Bits' }
            PlatformMccRaw32OutOf16BitRange = if ($platMccRaw -eq 0xFFFF) { $null } else { $false }
            PlatformMcc = Format-ProbeCode16 $platMccRaw $true
            PlatformMccCodeTableClass = if ($platMccRaw -eq 0) { 'Absent' } else { Get-MarcoMccCodeTableClass ([uint32]$platMccRaw) }
            PlatformMccSourceTrusted = (($mccSources[$mccSrcIdx] -in @('UefiWrdd','AcpiWrdd')) -and (Test-MarcoBiosWrddSourceTrusted ([uint32]$platMccRaw)))
            PlatformBiosCandidateDomain = if (($mccSources[$mccSrcIdx] -in @('UefiWrdd','AcpiWrdd')) -and (Test-MarcoBiosWrddSourceTrusted ([uint32]$platMccRaw))) { Format-MarcoPrintableMccText ([uint32]$platMccRaw) } else { $null }
            PlatformEffectiveRegulatoryDomain = $null
            WindowsGeoHintRaw = '0x{0:X4}' -f $winGeoRaw
            WindowsGeoHint = Format-ProbeCode16 $winGeoRaw $true
            AirMpduPackets = $airMpduCount
            UnreleasedAwePages = [int64]$unreleasedVal
            UnreleasedAwePagesSaturated = [bool]$unreleasedSaturated
            StopCleanupStatus = '0x{0:X8}' -f [BitConverter]::ToUInt32($Data, 380)
        }
    }

    $mappedAtHeader = [BitConverter]::ToUInt32($Data, 184)
    $hasStage0CleanupDebt = ($mappedAtHeader -gt 0 -or
        ($null -ne $diagObj -and ($diagObj.UnreleasedAwePages -gt 0 -or $diagObj.StopCleanupStatus -ne '0x00000000')))
    $hasStage0StoppedEvidence = ($null -ne $diagObj -and [bool]$diagObj.DeviceStopped)
    if ($stage -eq 0) {
        if ($rawStatus -ne 0 -or $aliveVer -ne 0 -or $aliveStatus -ne 0 -or $phaseIdx -ne 0) { return $null }
        if (-not $hasStage0CleanupDebt -and -not $hasStage0StoppedEvidence) {
            return [pscustomobject]@{
                ProbeState = 'ReadyForAwdlRadio'
                Reason = 'UMDF 2.33 entered D0 and awaits a LocalSystem AWDL radio start request.'
                Stage = $stages[0]
                NtStatus = '0x00000000'
                Alive = $null
                Radio = $null
            }
        }
    }

    $aliveObj = $null
    if ($aliveVer -eq 6 -and $aliveStatus -eq 0xCAFE) {
        $aliveObj = [pscustomobject]@{
            NotificationVersion = $aliveVer
            Status = '0x{0:X4}' -f $aliveStatus
            Flags = '0x{0:X4}' -f $aliveFlags
            UmacMajor = $umacMajor
            UmacMinor = '0x{0:X8}' -f $umacMinor
            LmacMajor = @($lmacMajor0, $lmacMajor1)
            LmacMinor = @(('0x{0:X8}' -f $lmacMinor0), ('0x{0:X8}' -f $lmacMinor1))
        }
    }

    $countryRaw = [BitConverter]::ToUInt32($Data, 124)
    $countryCode = Format-ProbeCode16 $countryRaw $false

    $biosMccRaw = [BitConverter]::ToUInt16($Data, 160)
    $biosMccCode = Format-ProbeCode16 $biosMccRaw $true
    $verifiedEffRaw = [BitConverter]::ToUInt16($Data, 162)
    $verifiedEffCode = Format-ProbeCode16 $verifiedEffRaw $true

    $localMac = ($Data[188..193] | ForEach-Object { '{0:x2}' -f $_ }) -join ':'
    $peerMac = ($Data[194..199] | ForEach-Object { '{0:x2}' -f $_ }) -join ':'
    $channel = [BitConverter]::ToUInt32($Data, 248)

    $radioObj = [pscustomobject]@{
        MappedAwePages = [BitConverter]::ToUInt32($Data, 184)
        LocalMac = $localMac
        PeerMac = $peerMac
        FaultPacketHdr = @(
            ('0x{0:X8}' -f [BitConverter]::ToUInt32($Data, 200)),
            ('0x{0:X8}' -f [BitConverter]::ToUInt32($Data, 204))
        )
        Platform = [pscustomobject]@{
            UefiStatus = '0x{0:X8}' -f [BitConverter]::ToUInt32($Data, 164)
            AcpiStatus = '0x{0:X8}' -f [BitConverter]::ToUInt32($Data, 168)
            AcpiPresentMask = '0x{0:X8}' -f [BitConverter]::ToUInt32($Data, 172)
            AcpiOverrideMask = '0x{0:X8}' -f [BitConverter]::ToUInt32($Data, 176)
            DsmFunctionMask = '0x{0:X8}' -f [BitConverter]::ToUInt32($Data, 180)
        }
        Init = [pscustomobject]@{
            Result = $initResults[$initResultIdx]
            NtStatus = '0x{0:X8}' -f [BitConverter]::ToUInt32($Data, 76)
            NvmVersion = [BitConverter]::ToUInt32($Data, 80)
            Channels = [BitConverter]::ToUInt32($Data, 84)
            TxChains = [BitConverter]::ToUInt32($Data, 88)
            RxChains = [BitConverter]::ToUInt32($Data, 92)
            AppliedTxChains = [BitConverter]::ToUInt32($Data, 96)
            AntennaStatus = '0x{0:X8}' -f [BitConverter]::ToUInt32($Data, 100)
            BtModules = '0x{0:X2}' -f [BitConverter]::ToUInt32($Data, 104)
            BtStatus = '0x{0:X8}' -f [BitConverter]::ToUInt32($Data, 108)
            SocXtalUs = [BitConverter]::ToUInt32($Data, 112)
            SocStatus = '0x{0:X8}' -f [BitConverter]::ToUInt32($Data, 116)
            CurrentMccStatus = '0x{0:X8}' -f [BitConverter]::ToUInt32($Data, 120)
            BiosMccApplied = $biosMccCode
            VerifiedDeviceEffectiveDomain = $verifiedEffCode
            CurrentMcc = [pscustomobject]@{
                CountryRaw = '0x{0:X4}' -f $countryRaw
                Country = $countryCode
                CountryCodeTableClass = if ($countryRaw -eq 0) { 'Absent' } else { Get-MarcoMccCodeTableClass ([uint32]$countryRaw) }
                CountryOfficiallyAssignedIso3166Alpha2 = (Test-MarcoIso3166OfficiallyAssignedAlpha2 ([uint32]$countryRaw))
                Source = [BitConverter]::ToUInt32($Data, 128)
                ChannelCount = [BitConverter]::ToUInt32($Data, 132)
                FwStatus = [BitConverter]::ToUInt32($Data, 136)
                Capabilities = '0x{0:X8}' -f [BitConverter]::ToUInt32($Data, 140)
                Geo = [BitConverter]::ToUInt32($Data, 144)
                Flags6 = '0x{0:X8}' -f [BitConverter]::ToUInt32($Data, 148)
                Flags44 = '0x{0:X8}' -f [BitConverter]::ToUInt32($Data, 152)
                Flags149 = '0x{0:X8}' -f [BitConverter]::ToUInt32($Data, 156)
            }
        }
        Runtime = [pscustomobject]@{
            Phase = $phases[$phaseIdx]
            NtStatus = '0x{0:X8}' -f [BitConverter]::ToUInt32($Data, 212)
            Generation = [BitConverter]::ToUInt64($Data, 216)
            IrqRxBatches = [BitConverter]::ToUInt32($Data, 224)
            Packets = [BitConverter]::ToUInt32($Data, 228)
            AwdlActions = [BitConverter]::ToUInt32($Data, 232)
            AwdlIpv6 = [BitConverter]::ToUInt32($Data, 236)
            TxNotifications = [BitConverter]::ToUInt32($Data, 240)
            RegulatoryChanges = [BitConverter]::ToUInt32($Data, 244)
            Channel = $channel
            AllowedSocial20 = '0x{0:X2}' -f [BitConverter]::ToUInt32($Data, 252)
            SetupReason = $setupReasons[$setupReasonIdx]
            PlatformStatus = '0x{0:X8}' -f [BitConverter]::ToUInt32($Data, 260)
            PowerState = [BitConverter]::ToUInt32($Data, 264)
            TemperatureC = [BitConverter]::ToInt32($Data, 268)
            DiscoverySubmitted = [BitConverter]::ToUInt32($Data, 272)
            DiscoveryReclaimed = [BitConverter]::ToUInt32($Data, 276)
            DiscoverySuccessful = [BitConverter]::ToUInt32($Data, 280)
            DiscoveryState = [BitConverter]::ToUInt32($Data, 284)
            PeerRetunes = [BitConverter]::ToUInt32($Data, 288)
            CrossBandRetunes = [BitConverter]::ToUInt32($Data, 292)
            DataSubmitted = [BitConverter]::ToUInt32($Data, 296)
            DataReclaimed = [BitConverter]::ToUInt32($Data, 300)
            UnicastReported = [BitConverter]::ToUInt32($Data, 304)
            GroupReported = [BitConverter]::ToUInt32($Data, 308)
            ConfirmedProbes = [BitConverter]::ToUInt32($Data, 312)
            SolicitedAnswers = [BitConverter]::ToUInt32($Data, 316)
            PortBindings = [BitConverter]::ToUInt32($Data, 320)
            PortBound = [BitConverter]::ToUInt32($Data, 324)
            BootstrapOpens = [BitConverter]::ToUInt32($Data, 328)
            TcpHandshakes = [BitConverter]::ToUInt32($Data, 332)
            TcpSynAckReported = [BitConverter]::ToUInt32($Data, 336)
            BootstrapActive = [BitConverter]::ToUInt32($Data, 340)
        }
        Diagnostics = $diagObj
        StopOutcome = if ($null -ne $diagObj) {
            $mappedPagesCount = [int64][BitConverter]::ToUInt32($Data, 184)
            [pscustomobject]@{
                DeviceStopped = [bool]$diagObj.DeviceStopped
                StopCleanupStatus = $diagObj.StopCleanupStatus
                MappedAwePages = $mappedPagesCount
                UnreleasedAwePages = [int64]$diagObj.UnreleasedAwePages
                UnreleasedAwePagesSaturated = [bool]$diagObj.UnreleasedAwePagesSaturated
                CleanlyStopped = ([bool]$diagObj.DeviceStopped -and $phaseIdx -in @(0, 3) -and
                    $mappedPagesCount -eq 0 -and [int64]$diagObj.UnreleasedAwePages -eq 0 -and
                    $diagObj.StopCleanupStatus -eq '0x00000000')
            }
        } else { $null }
        PassiveRxCapability = [pscustomobject]@{
            PhyTuned = ($channel -gt 0)
            MacFilterBound = ($phaseIdx -eq 2)
            RawPacketsObserved = if ($Data.Length -eq 388) { [uint32][BitConverter]::ToUInt16($Data, 378) } else { [BitConverter]::ToUInt32($Data, 228) }
            TotalRxRingNotifications = [BitConverter]::ToUInt32($Data, 228)
            PeerAnnouncementsDecoded = [BitConverter]::ToUInt32($Data, 232)
            ZeroTxEnforced = ($phaseIdx -eq 4 -or [BitConverter]::ToUInt32($Data, 252) -eq 0)
            HardwareBoundaryNote = if ($phaseIdx -eq 4) {
                'PHY tuned with zero TX; RawPacketsObserved counts over-the-air RX_MPDU frames (excluding internal firmware command replies), while physical AX101 over-the-air MPDU delivery without an active MAC binding depends on firmware RX filtering.'
            } else { $null }
        }
    }

    if ($stage -eq 0) {
        if (-not $hasStage0CleanupDebt -and $hasStage0StoppedEvidence) {
            return [pscustomobject]@{
                ProbeState = 'AwdlRadioStopped'
                Reason = 'UMDF 2.33 stopped the AX101 radio and released retained AWE buffers.'
                Stage = $stages[0]
                NtStatus = '0x00000000'
                Alive = $null
                Radio = $radioObj
            }
        }
        $d0CleanupStatus = if ($null -ne $diagObj -and $diagObj.StopCleanupStatus -ne '0x00000000') {
            $diagObj.StopCleanupStatus
        } else { '0xC00000A0' }
        $d0Unreleased = if ($null -ne $diagObj) {
            if ([bool]$diagObj.UnreleasedAwePagesSaturated) { ">=$($diagObj.UnreleasedAwePages) (saturated)" }
            else { "$($diagObj.UnreleasedAwePages)" }
        } else { '0' }
        return [pscustomobject]@{
            ProbeState = 'AwdlRadioCleanupFailed'
            Reason = "UMDF 2.33 entered D0 with unreleased AWE pages from prior session (MappedAwePages=$($radioObj.MappedAwePages), UnreleasedAwePages=$d0Unreleased, StopCleanupStatus=$d0CleanupStatus)."
            Stage = $stages[0]
            NtStatus = $d0CleanupStatus
            Alive = $null
            Radio = $radioObj
        }
    }

    if ($stage -eq 7) {
        if ($signedStatus -ge 0) { return $null }
        $statusHex = '0x{0:X8}' -f $rawStatus
        return [pscustomobject]@{
            ProbeState = 'AwdlRadioStopFailed'
            Reason = "UMDF 2.33 AWDL radio NIC stop remained unconfirmed ($statusHex); DMA pages pinned for safety."
            Stage = $stages[7]
            NtStatus = $statusHex
            Alive = $aliveObj
            Radio = $radioObj
        }
    }

    if ($stage -eq 8) {
        if ($null -eq $aliveObj) { return $null }
        if ($signedStatus -lt 0) {
            $statusHex = '0x{0:X8}' -f $rawStatus
            return [pscustomobject]@{
                ProbeState = 'AwdlRadioInitFailed'
                Reason = "UMDF 2.33 booted ALIVE v6 (0xCAFE), then post-ALIVE init stopped at $($initResults[$initResultIdx]) ($statusHex)."
                Stage = $stages[8]
                NtStatus = $statusHex
                Alive = $aliveObj
                Radio = $radioObj
            }
        }
        if ($rawStatus -ne 0) { return $null }
        $cleanupFailed = ($phaseIdx -eq 0 -and (
            $radioObj.MappedAwePages -gt 0 -or
            ($null -ne $diagObj -and (
                -not [bool]$diagObj.DeviceStopped -or
                $diagObj.UnreleasedAwePages -gt 0 -or
                $diagObj.StopCleanupStatus -ne '0x00000000'
            ))
        ))
        $probeState = if ($cleanupFailed) { 'AwdlRadioCleanupFailed' } else {
            switch ($phaseIdx) {
                2 { 'AwdlRadioListening' }
                4 { 'AwdlRadioPassivePhy' }
                1 { 'AwdlRadioConfiguring' }
                0 { 'AwdlRadioStopped' }
                default { 'AwdlRadioFault' }
            }
        }
        $reason = if ($cleanupFailed) {
            $unrel = if ($null -ne $diagObj) {
                if ([bool]$diagObj.UnreleasedAwePagesSaturated) { ">=$($diagObj.UnreleasedAwePages) (saturated)" }
                else { "$($diagObj.UnreleasedAwePages)" }
            } else { '0' }
            $cStat = if ($null -ne $diagObj) { $diagObj.StopCleanupStatus } else { 'Unverified' }
            $dStop = if ($null -ne $diagObj) { $diagObj.DeviceStopped } else { $false }
            "UMDF 2.33 AWDL radio inactive with incomplete cleanup (DeviceStopped=$dStop, MappedAwePages=$($radioObj.MappedAwePages), UnreleasedAwePages=$unrel, StopCleanupStatus=$cStat)."
        } else {
            switch ($phaseIdx) {
                2 { "UMDF 2.33 AWDL radio is actively listening on channel $channel." }
                4 { "UMDF 2.33 AWDL radio tuned passive PHY on channel $channel ($($setupReasons[$setupReasonIdx]); zero TX, decodedActions=$($radioObj.Runtime.AwdlActions), over-the-air RX subject to unbound-MAC firmware filter)." }
                1 { "UMDF 2.33 AWDL radio booted ALIVE v6 and is in control setup ($($setupReasons[$setupReasonIdx]))." }
                0 { 'UMDF 2.33 AWDL radio session stopped cleanly and released AWE buffers.' }
                default {
                    if ($null -ne $diagObj -and $diagObj.FaultStage -ne 'None') {
                        "UMDF 2.33 AWDL radio entered fault state ($($radioObj.Runtime.NtStatus), stage=$($diagObj.FaultStage), reason=$($diagObj.FaultReason))."
                    } else {
                        "UMDF 2.33 AWDL radio entered fault state ($($radioObj.Runtime.NtStatus))."
                    }
                }
            }
        }
        return [pscustomobject]@{
            ProbeState = $probeState
            Reason = $reason
            Stage = $stages[8]
            NtStatus = '0x00000000'
            Alive = $aliveObj
            Radio = $radioObj
        }
    }

    if ($signedStatus -ge 0) { return $null }
    $statusHex = '0x{0:X8}' -f $rawStatus
    $bootStopSuffix = if ($null -ne $diagObj -and [bool]$diagObj.DeviceStopped -and
        $radioObj.MappedAwePages -eq 0 -and $diagObj.UnreleasedAwePages -eq 0 -and
        $diagObj.StopCleanupStatus -eq '0x00000000') {
        ' Subsequent stop confirmed NIC stopped and released all AWE buffers.'
    } elseif ($null -ne $diagObj -and $diagObj.UnreleasedAwePages -gt 0) {
        " ($($diagObj.UnreleasedAwePages) AWE pages currently unreleased.)"
    } else { '' }
    [pscustomobject]@{
        ProbeState = 'FirmwareBootFailed'
        Reason = "UMDF 2.33 radio boot stopped at $($stages[$stage]) ($statusHex).$bootStopSuffix"
        Stage = $stages[$stage]
        NtStatus = $statusHex
        Alive = $aliveObj
        Radio = $radioObj
    }
}

function Get-ProbeRecordVersion([string]$DriverVersion, [string]$OriginalInf = $ProbeInfName) {
    if ($OriginalInf -eq $FirmwareInfName -and $DriverVersion -eq '0.1.0.9') { return 6 }
    if ($OriginalInf -eq $FirmwareInfName -and $DriverVersion -in @('0.1.0.10', '0.1.0.11', '0.1.0.12', '0.1.0.13')) { return 7 }
    if ($OriginalInf -eq $FirmwareInfName -and $DriverVersion -eq '0.1.0.14') { return 8 }
    if ($OriginalInf -eq $FirmwareInfName -and $DriverVersion -eq '0.1.0.15') { return 9 }
    if ($OriginalInf -eq $FirmwareInfName -and $DriverVersion -in @('0.1.0.16', '0.1.0.17', '0.1.0.18', '0.1.0.19', '0.1.0.20', '0.1.0.21', '0.1.0.22', '0.1.0.23', '0.1.0.24', '0.1.0.25', '0.1.0.26', '0.1.0.27', '0.1.0.28', '0.1.0.29', '0.1.0.30', '0.1.0.31', '0.1.0.32', '0.1.0.33', '0.1.0.34', '0.1.0.35', '0.1.0.36', '0.1.0.37', '0.1.0.38', '0.1.0.39', '0.1.0.40', '0.1.0.41', '0.1.0.42', '0.1.0.43', '0.1.0.44', '0.1.0.45', '0.1.0.46', '0.1.0.47', '0.1.0.48', '0.1.0.49', '0.1.0.50', '0.1.0.51', '0.1.0.52', '0.1.0.53', '0.1.0.54', '0.1.0.55', '0.1.0.56', '0.1.0.57', '0.1.0.58', '0.1.0.59', '0.1.0.60', '0.1.0.61', '0.1.0.62', '0.1.0.63', '0.1.0.64', '0.1.0.65', '0.1.0.66', '0.1.0.67')) { return 10 }
    if ($OriginalInf -ne $ProbeInfName) { return }
    switch -Exact ($DriverVersion) {
        '0.1.0.1' { return 1 }
        '0.1.0.2' { return 1 }
        '0.1.0.3' { return 1 }
        '0.1.0.4' { return 2 }
        '0.1.0.5' { return 3 }
        '0.1.0.6' { return 4 }
        '0.1.0.7' { return 5 }
        '0.1.0.8' { return 5 }
    }
}

function Get-ProbeTrialRecordVersion([string]$DriverVersion, [bool]$Apply, [bool]$ColdClock, [bool]$BufferCapability) {
    $version = Get-ProbeRecordVersion $DriverVersion
    if (!$version) { throw 'The verified package has no known observation format.' }
    if (($version -eq 5) -ne $BufferCapability) {
        throw 'The buffer capability package and explicit -RunBufferCapability switch must match.'
    }
    if ($ColdClock -and !$Apply) { throw '-RunColdClock requires -RunHardwareTest.' }
    if ($Apply -and (($DriverVersion -in '0.1.0.5','0.1.0.6') -ne $ColdClock)) {
        throw 'The cold-clock package and explicit -RunColdClock switch must match.'
    }
    return $version
}

function Read-ProbeBufferFrameworkEvents([string]$InstanceId, [string]$PdoName, [datetime]$StartUtc, [datetime]$EndUtc) {
    $provider = 'Microsoft-Windows-DriverFrameworks-UserMode'
    $conditions = @{
        10117 = 'UmdfDriverCompatibilityFailure'
        10121 = 'UmdfDriverRuntimeFailure'
        10122 = 'MissingInfDirective'
        10123 = 'WindowsVersionDoesNotSupportUmdfDma'
        10124 = 'DmaRemappingOrIommuSupportMissing'
        10125 = 'DeviceResetCapabilityMissing'
    }
    if (!$InstanceId.StartsWith($ProbeHardwareId + '\', [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Expected the AX101 trial instance.'
    }
    if ($StartUtc.Kind -eq 'Unspecified' -or $EndUtc.Kind -eq 'Unspecified') { throw 'A time zone is required for each event query bound.' }
    $StartUtc = $StartUtc.ToUniversalTime()
    $EndUtc = $EndUtc.ToUniversalTime()
    if ($StartUtc -gt $EndUtc) { throw 'The event query interval is inverted.' }
    # FilterHashtable can reinterpret a DateTime in the local time zone. The
    # event XML stores SystemTime in UTC. Use that same representation on input.
    $from = $StartUtc.ToString('o', [Globalization.CultureInfo]::InvariantCulture)
    $until = $EndUtc.ToString('o', [Globalization.CultureInfo]::InvariantCulture)
    $ids = ($conditions.Keys | Sort-Object | ForEach-Object { "EventID=$_" }) -join ' or '
    $filter = "*[System[Provider[@Name='$provider'] and ($ids) and TimeCreated[@SystemTime >= '$from' and @SystemTime <= '$until']]]"
    try { $events = @(Get-WinEvent -LogName 'System' -FilterXPath $filter -ErrorAction Stop) }
    catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound,*') { throw }
        $events = @()
    }
    foreach ($event in $events) {
        if ($event.ProviderName -ne $provider -or $event.LogName -ne 'System' -or !$conditions.ContainsKey([int]$event.Id)) { continue }
        $utc = $event.TimeCreated.ToUniversalTime()
        if ($utc -lt $StartUtc -or $utc -gt $EndUtc) { continue }
        $xml = [xml]$event.ToXml()
        $fields = [ordered]@{}
        $reason = $conditions[[int]$event.Id]
        if ($event.Id -eq 10121) {
            foreach ($field in $xml.Event.UserData.UMDFVerifierFailure.ChildNodes) {
                if ($field.NodeType -eq 'Element') { $fields[$field.LocalName] = $field.InnerText }
            }
            if ($fields.Driver -ne 'MarcoDropAx101Identity.dll') { continue }
            $match = 'Driver'
            $category = 'FrameworkRuntime'
            if ($fields.Location -like '*(ReportDdiFunctionCountMismatch)') {
                $reason = 'UmdfDdiFunctionTableCompatibilityFailure'
                $category = 'FrameworkBinding'
            }
        } else {
            foreach ($field in $xml.Event.EventData.Data) { $fields[$field.GetAttribute('Name')] = $field.InnerText }
            if ($event.Id -eq 10117) {
                if ($fields.ServiceName -ne 'MarcoDropAx101Identity') { continue }
                $match = 'ServiceName'
                $category = 'FrameworkBinding'
            } else {
                if ($fields.DeviceName -eq $InstanceId) { $match = 'DeviceInstanceId' }
                elseif ($PdoName -like '\Device\*' -and $fields.DeviceName -eq $PdoName) { $match = 'DevicePdoName' }
                else { continue }
                $category = 'DmaPrerequisite'
            }
        }
        [pscustomobject]@{
            EventId = $event.Id
            RecordId = $event.RecordId
            Utc = $utc.ToString('o')
            DeviceName = $fields.DeviceName
            Category = $category
            MatchedBy = $match
            Reason = $reason
            InfDirective = $fields.InfDirective
            Fields = $fields
        }
    }
}

function Resolve-ProbeSample([hashtable]$Props, [datetime]$BootUtc, [datetime]$NowUtc) {
    if (-not ([string]$Props.InstanceId).StartsWith($ProbeHardwareId + '\', [StringComparison]::OrdinalIgnoreCase) -or
        $Props.HardwareIds -notcontains $ProbeHardwareId) {
        return New-ProbeResult 'HardwareMismatch' 'PnP instance and hardware ID must both identify the target.' $Props
    }
    if ($null -eq $Props.DevNodeStatus -or $null -eq $Props.ProblemCode -or
        ($Props.DevNodeStatus -band 8) -eq 0 -or $Props.ProblemCode -ne 0) {
        return New-ProbeResult 'DeviceNotStarted' 'Windows does not report a healthy, started device.' $Props
    }
    if ($Props.Service -match '^Netwtw\w*$' -and $Props.DriverProvider -match '^Intel(?: Corporation)?$' -and
        $Props.DriverInfPath -match '^oem[0-9]+\.inf$' -and $Props.OriginalInf -match '^netwtw\w*\.inf$') {
        return New-ProbeResult 'IntelDriverActive' 'The Intel Wi-Fi driver owns the adapter.' $Props
    }
    if ($Props.Service -ne 'WUDFRd' -or $Props.DriverProvider -ne $ProbeProvider -or
        $Props.DriverInfPath -notmatch '^oem[0-9]+\.inf$' -or $Props.OriginalInf -notin $ProbeInfName,$FirmwareInfName) {
        return New-ProbeResult 'OtherDriverActive' 'The bound package does not identify the MarcoDrop UMDF probe.' $Props
    }
    $record = $Props.Record
    if ($null -eq $record -or $record.Type -eq 'Empty') {
        return New-ProbeResult 'NoIdentitySample' 'The provider has no current identity record.' $Props
    }
    $data = $record.Data
    $recordLengths = @(24,32,44,48,48,40,72,344,384,388)
    if ($record.Type -ne 'Binary' -or $data -isnot [byte[]] -or $data.Length -notin $recordLengths -or
        -not [BitConverter]::IsLittleEndian) {
        return New-ProbeResult 'InvalidSample' 'Expected a known little-endian binary probe record.' $Props
    }
    $tag = [Text.Encoding]::ASCII.GetString($data, 0, 4)
    $version = [BitConverter]::ToUInt32($data, 4)
    $expectedTag = if ($version -eq 10) { 'MDUA' } else { "MDU$version" }
    if ($version -lt 1 -or $version -gt $recordLengths.Count -or $data.Length -ne $recordLengths[$version - 1] -or
        $tag -cne $expectedTag) {
        return New-ProbeResult 'InvalidSample' 'The record length, tag and version do not match a known probe format.' $Props
    }
    if ($version -ne (Get-ProbeRecordVersion $Props.DriverVersion $Props.OriginalInf)) {
        return New-ProbeResult 'InvalidSample' 'The sample format does not match the active UMDF package and driver version.' $Props
    }
    $mac = [BitConverter]::ToUInt32($data, 8)
    $rf = [BitConverter]::ToUInt32($data, 12)
    if ((($mac -shr 4) -band 0xfff) -notin @(0x37,0x43) -or (($rf -shr 12) -band 0xfff) -ne 0x10c -or
        (($rf -shr 28) -band 1) -ne 0) {
        return New-ProbeResult 'InvalidSample' 'The two register values do not match a supported AX101 profile.' $Props
    }
    if ($version -ge 2) {
        $flags = [BitConverter]::ToUInt32($data, 24)
        $descriptors = [BitConverter]::ToUInt32($data, 28)
        if ($mac -ne 0x430 -or $rf -ne 0x0010c000 -or $flags -gt 0x3f -or $descriptors -gt 65535) {
            return New-ProbeResult 'InvalidSample' 'The readiness record has an unexpected chip, flags or descriptor count.' $Props
        }
    }
    if ($version -in 3,4) {
        $coldClock = Read-ColdClock $data
        if ($null -eq $coldClock) {
            return New-ProbeResult 'InvalidSample' 'The cold-clock observation contains unexpected stages or reasons.' $Props
        }
    }
    if ($version -eq 5) {
        $buffer = Read-BufferCapability $data
        if ($null -eq $buffer) {
            return New-ProbeResult 'InvalidSample' 'The buffer capability record has inconsistent API availability, stage, NTSTATUS or length.' $Props
        }
    }
    if ($version -eq 6) {
        $bufferCount = [BitConverter]::ToUInt32($data, 32)
        $payloadBytes = [BitConverter]::ToUInt32($data, 36)
        if ($bufferCount -ne 51 -or $payloadBytes -ne 1494816) {
            return New-ProbeResult 'InvalidSample' 'The reported buffer and payload totals do not match the pinned AX101 firmware.' $Props
        }
    }
    if ($version -eq 7) {
        $aliveBoot = Read-UmdfAlive $data
        if ($null -eq $aliveBoot) {
            return New-ProbeResult 'InvalidSample' 'The UMDF 2.33 ALIVE boot record has inconsistent stage, status or ALIVE fields.' $Props
        }
    }
    if ($version -in 8,9,10) {
        if ((($version -eq 8) -and ($data.Length -ne 344)) -or
            (($version -eq 9) -and ($data.Length -ne 384)) -or
            (($version -eq 10) -and ($data.Length -ne 388))) {
            return New-ProbeResult 'InvalidSample' 'The UMDF radio sample size does not match its version.' $Props
        }
        $radioSample = Read-UmdfRadio $data
        if ($null -eq $radioSample) {
            return New-ProbeResult 'InvalidSample' 'The UMDF 2.33 AWDL radio record has inconsistent stage, status, init or runtime fields.' $Props
        }
    }
    try { $sample = [datetime]::FromFileTimeUtc([BitConverter]::ToInt64($data, 16)) }
    catch { return New-ProbeResult 'InvalidSample' 'The recorded FILETIME is outside the Windows date range.' $Props }
    if ($Props.LastArrivalDate -isnot [datetime] -or $sample -lt $BootUtc -or
        $sample -lt $Props.LastArrivalDate.ToUniversalTime() -or $sample -gt $NowUtc) {
        return New-ProbeResult 'UnverifiedSampleTime' 'The observation cannot be placed within this boot and device arrival.' $Props
    }
    if ($version -eq 6) {
        $r = New-ProbeResult 'HostFirmwareStaged' 'UMDF prepared the pinned firmware in Windows buffers allocated for this AX101. Firmware ALIVE requires a reply from the card.' $Props
        $r.FirmwareStaging = [pscustomobject]@{ BufferCount = $bufferCount; PayloadBytes = $payloadBytes }
    } elseif ($version -eq 7) {
        $r = New-ProbeResult $aliveBoot.ProbeState $aliveBoot.Reason $Props
        $r.FirmwareAlive = $aliveBoot.Alive
    } elseif ($version -in 8,9,10) {
        $r = New-ProbeResult $radioSample.ProbeState $radioSample.Reason $Props
        $r.FirmwareStage = $radioSample.Stage
        $r.FirmwareNtStatus = $radioSample.NtStatus
        $r.FirmwareAlive = $radioSample.Alive
        $r.FirmwareRadio = $radioSample.Radio
    } else {
        $r = New-ProbeResult 'HardwareIdentityRead' 'UMDF read the AX101 identity registers. Firmware ALIVE requires separate evidence.' $Props
    }
    $r.MacHwRevision = '0x{0:X8}' -f $mac
    $r.RfId = '0x{0:X8}' -f $rf
    $r.SampledAtUtc = $sample.ToString('o')
    $r.RecordVersion = $version
    if ($version -ge 2) {
        # A D0 snapshot reports independent signal levels. It cannot identify
        # a transition, IRQ delivery, firmware startup or transport readiness.
        $r.PhysicalReadiness = [pscustomobject]@{
            MacClockReady = [bool]($flags -band 1)
            GoingToSleep = [bool]($flags -band 2)
            ExternalSwitchAllowsRadio = [bool]($flags -band 4)
            NicReady = [bool]($flags -band 8)
            MacAccessRequested = [bool]($flags -band 16)
            InitDone = [bool]($flags -band 32)
            TranslatedMessageInterruptDescriptorCount = $descriptors
        }
    }
    if ($version -in 3,4) { $r.ColdClock = $coldClock }
    if ($version -eq 5) { $r.BufferCapability = $buffer }
    return $r
}

function Get-MarcoUserRadioProbe {
    try { $devices = @(Get-PnpDevice -PresentOnly -InstanceId ($ProbeHardwareId + '\*') -ErrorAction Stop) }
    catch {
        if ($_.FullyQualifiedErrorId -notlike 'CmdletizationQuery_NotFound*,Get-PnpDevice') { throw }
        $devices = @()
    }
    if ($devices.Count -eq 0) { return New-ProbeResult 'NotPresent' 'No matching AX101 is present.' $null }
    if ($devices.Count -gt 1) { return New-ProbeResult 'AmbiguousTarget' 'More than one matching adapter is present.' $null }
    $id = $devices[0].InstanceId
    $boot = (Get-CimInstance Win32_OperatingSystem -Property LastBootUpTime -ErrorAction Stop).LastBootUpTime.ToUniversalTime()
    $first = Read-ProbeProperties $id
    $observation = Resolve-ProbeSample $first $boot ([datetime]::UtcNow)
    $hasRecord = $null -ne $observation.RecordVersion
    if (!$hasRecord -and $observation.State -ne 'IntelDriverActive') { return $observation }
    $firstState = $observation.State
    if ($hasRecord) { $fingerprint = [Convert]::ToBase64String($first.Record.Data) }
    $second = Read-ProbeProperties $id
    $observation = Resolve-ProbeSample $second $boot ([datetime]::UtcNow)
    if ($observation.State -ne $firstState -or $first.Service -ne $second.Service -or $first.DriverVersion -ne $second.DriverVersion -or
        $first.DriverInfPath -ne $second.DriverInfPath -or $first.OriginalInf -ne $second.OriginalInf -or
        $first.LastArrivalDate -ne $second.LastArrivalDate -or
        ($hasRecord -and $fingerprint -cne [Convert]::ToBase64String($second.Record.Data))) {
        return New-ProbeResult 'SampleChanged' 'The package, arrival, or sample changed during the query. Retry.' $second
    }
    return $observation
}

if ($MyInvocation.InvocationName -ne '.') {
    try { $result = Get-MarcoUserRadioProbe }
    catch { $result = New-ProbeResult 'ProbeFailed' $_.Exception.Message $null }
    if ($Json) { $result | ConvertTo-Json -Depth 4 } else { $result }
    if ($result.State -eq 'ProbeFailed') { exit 2 }
    if ($null -eq $result.RecordVersion) { exit 1 }
    exit 0
}
