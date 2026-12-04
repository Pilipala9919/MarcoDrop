# SPDX-License-Identifier: GPL-3.0-only
# Synthetic decoder and ownership tests. No hardware or installed driver required.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Read-Probe.ps1')

$now = [datetime]::new(2026, 1, 5, 12, 0, 0, [DateTimeKind]::Utc)
$boot = $now.AddHours(-3)
$arrival = $now.AddMinutes(-10)
$readTime = $now.AddMinutes(-1)
$checks = 0

function New-Fixture([switch]$V2, [switch]$V3, [switch]$V4, [switch]$V5, [switch]$V6, [switch]$V7, [switch]$V8, [switch]$V9, [switch]$V10) {
    $version = if ($V10) { 10 } elseif ($V9) { 9 } elseif ($V8) { 8 } elseif ($V7) { 7 } elseif ($V6) { 6 } elseif ($V5) { 5 } elseif ($V4) { 4 } elseif ($V3) { 3 } elseif ($V2) { 2 } else { 1 }
    $length = @(24,32,44,48,48,40,72,344,384,388)[$version - 1]
    $data = [byte[]]::new($length)
    $tagText = if ($version -eq 10) { 'MDUA' } else { "MDU$version" }
    [Text.Encoding]::ASCII.GetBytes($tagText).CopyTo($data, 0)
    [BitConverter]::GetBytes([uint32]$version).CopyTo($data, 4)
    [BitConverter]::GetBytes([uint32]0x430).CopyTo($data, 8)
    [BitConverter]::GetBytes([uint32]0x10c000).CopyTo($data, 12)
    [BitConverter]::GetBytes($readTime.ToFileTimeUtc()).CopyTo($data, 16)
    if ($version -in 3,4) {
        $data[24] = 4
        [BitConverter]::GetBytes([uint32]0x3ff).CopyTo($data, 32)
    }
    if ($V4) { $data[44] = 0x20 }
    if ($V5) {
        $data[32] = 7
        $data[36] = 5
        [BitConverter]::GetBytes([uint32]4096).CopyTo($data, 44)
    }
    if ($V6) {
        [BitConverter]::GetBytes([uint32]51).CopyTo($data, 32)
        [BitConverter]::GetBytes([uint32]1494816).CopyTo($data, 36)
    }
    if ($V7 -or $V8 -or $V9 -or $V10) {
        $data[24] = 4
        [BitConverter]::GetBytes([uint32]2).CopyTo($data, 28)
        [BitConverter]::GetBytes([uint32]8).CopyTo($data, 32)
        [BitConverter]::GetBytes([uint32]6).CopyTo($data, 40)
        [BitConverter]::GetBytes([uint16]0xCAFE).CopyTo($data, 44)
        [BitConverter]::GetBytes([uint32]89).CopyTo($data, 48)
        [BitConverter]::GetBytes([uint32]0x6b44fa0b).CopyTo($data, 52)
        [BitConverter]::GetBytes([uint32]89).CopyTo($data, 56)
    }
    if ($V8 -or $V9 -or $V10) {
        [BitConverter]::GetBytes([uint32]3).CopyTo($data, 72)
        [BitConverter]::GetBytes([uint32]0x434e).CopyTo($data, 124)
        [BitConverter]::GetBytes([uint32]9).CopyTo($data, 128)
        [BitConverter]::GetBytes([uint16]0x434e).CopyTo($data, 160)
        [BitConverter]::GetBytes([uint32]652).CopyTo($data, 184)
        $data[188] = 0x02; $data[189] = 0x11; $data[190] = 0x22; $data[191] = 0x33; $data[192] = 0x44; $data[193] = 0x55
        [BitConverter]::GetBytes([uint32]2).CopyTo($data, 208)
        [BitConverter]::GetBytes([uint64]1).CopyTo($data, 216)
        [BitConverter]::GetBytes([uint32]44).CopyTo($data, 248)
        [BitConverter]::GetBytes([uint32]7).CopyTo($data, 252)
        [BitConverter]::GetBytes([uint32]2).CopyTo($data, 264)
        [BitConverter]::GetBytes([int32]42).CopyTo($data, 268)
        [BitConverter]::GetBytes([uint32]3).CopyTo($data, 280)
    }
    if ($V9 -or $V10) {
        [BitConverter]::GetBytes([uint32]2).CopyTo($data, 128)
        [BitConverter]::GetBytes([uint32]6).CopyTo($data, 248)
        [BitConverter]::GetBytes([uint32]1).CopyTo($data, 252)
        $data[371] = 1 # UefiWrdd
        $data[372] = 1 # VerifiedClear
        [BitConverter]::GetBytes([uint16]0x434e).CopyTo($data, 374)
    }
    @{
        InstanceId = "$ProbeHardwareId\TEST"
        HardwareIds = @($ProbeHardwareId)
        Service = 'WUDFRd'
        DriverProvider = 'MarcoDrop UMDF contributors'
        DriverVersion = @('0.1.0.3','0.1.0.4','0.1.0.5','0.1.0.6','0.1.0.7','0.1.0.9','0.1.0.10','0.1.0.14','0.1.0.15','0.1.0.16')[$version - 1]
        DriverInfPath = 'oem7.inf'
        OriginalInf = if ($V6 -or $V7 -or $V8 -or $V9 -or $V10) { 'MarcoDropAx101Firmware.inf' } else { 'MarcoDropAx101Identity.inf' }
        DevNodeStatus = 8
        ProblemCode = 0
        LastArrivalDate = $arrival
        Record = @{ Type = 'Binary'; Data = $data }
    }
}

function Expect-State($Label, $Expected, $Result) {
    if ($Result.State -ne $Expected) { throw "$Label expected $Expected, got $($Result.State)." }
    $aliveStates = @('FirmwareAliveObserved','AwdlRadioListening','AwdlRadioPassivePhy','AwdlRadioConfiguring','AwdlRadioStopped','AwdlRadioFault','AwdlRadioInitFailed','AwdlRadioCleanupFailed')
    $preAliveStage0 = ($Expected -in @('AwdlRadioCleanupFailed', 'AwdlRadioStopped') -and $Result.FirmwareStage -eq 'ReadyForBootRequest')
    if ($Expected -ne 'AwdlRadioStopFailed' -and -not $preAliveStage0 -and (($Expected -in $aliveStates) -ne ($null -ne $Result.FirmwareAlive))) {
        throw "$Label reported inconsistent firmware ALIVE evidence."
    }
    $radioStates = @('AwdlRadioListening','AwdlRadioPassivePhy','AwdlRadioConfiguring','AwdlRadioStopped','AwdlRadioFault','AwdlRadioInitFailed','AwdlRadioCleanupFailed','AwdlRadioStopFailed')
    if ($Expected -ne 'FirmwareBootFailed' -and (($Expected -in $radioStates) -ne ($null -ne $Result.FirmwareRadio))) {
        throw "$Label reported inconsistent firmware radio evidence."
    }
    if ($Expected -ne 'HostFirmwareStaged' -and $null -ne $Result.FirmwareStaging) {
        throw "$Label reported firmware staging without a verified staging record."
    }
    $verifiedStates = @('HardwareIdentityRead','HostFirmwareStaged','ReadyForAliveBoot','ReadyForAwdlRadio','FirmwareBootFailed','AwdlRadioStopFailed') + $aliveStates
    if ($Expected -notin $verifiedStates -and
        ($null -ne $Result.MacHwRevision -or $null -ne $Result.RfId -or $null -ne $Result.SampledAtUtc -or
         $null -ne $Result.PhysicalReadiness -or $null -ne $Result.ColdClock -or
         $null -ne $Result.BufferCapability -or $null -ne $Result.RecordVersion)) {
        throw "$Label leaked values from an unverified record."
    }
    $script:checks++
}

function Test-Fixture($Label, $Expected, [scriptblock]$Change, [switch]$V2, [switch]$V3, [switch]$V4, [switch]$V5, [switch]$V6, [switch]$V7, [switch]$V8, [switch]$V9, [switch]$V10) {
    $p = New-Fixture -V2:$V2 -V3:$V3 -V4:$V4 -V5:$V5 -V6:$V6 -V7:$V7 -V8:$V8 -V9:$V9 -V10:$V10
    & $Change $p
    $r = Resolve-ProbeSample $p $boot $now
    Expect-State $Label $Expected $r
}

$good = Resolve-ProbeSample (New-Fixture) $boot $now
Expect-State 'SoF sample' 'HardwareIdentityRead' $good
if ($good.MacHwRevision -cne '0x00000430' -or $good.RfId -cne '0x0010C000' -or
    $good.SampledAtUtc -cne $readTime.ToString('o') -or $null -ne $good.PhysicalReadiness -or $null -ne $good.ColdClock) {
    throw 'Unexpected legacy register, timestamp or readiness result.'
}
Test-Fixture 'So sample' 'HardwareIdentityRead' { param($p)
    [BitConverter]::GetBytes([uint32]0x371).CopyTo($p.Record.Data, 8)
}
Test-Fixture 'foreign instance' 'HardwareMismatch' { param($p) $p.InstanceId = 'PCI\VEN_FFFF\TEST' }
Test-Fixture 'foreign hardware ID' 'HardwareMismatch' { param($p) $p.HardwareIds = @('PCI\VEN_FFFF') }
Test-Fixture 'stopped node' 'DeviceNotStarted' { param($p) $p.DevNodeStatus = 0 }
Test-Fixture 'missing status' 'DeviceNotStarted' { param($p) $p.Remove('DevNodeStatus') }
Test-Fixture 'problem code' 'DeviceNotStarted' { param($p) $p.ProblemCode = 10 }
Test-Fixture 'old record after Intel rebind' 'IntelDriverActive' { param($p)
    $p.Service = 'Netwtw14'; $p.DriverProvider = 'Intel'; $p.OriginalInf = 'netwtw08.inf'
}
Test-Fixture 'Intel service with wrong original INF' 'OtherDriverActive' { param($p)
    $p.Service = 'Netwtw14'; $p.DriverProvider = 'Intel'
}
Test-Fixture 'other WUDFRd provider' 'OtherDriverActive' { param($p) $p.DriverProvider = 'Other' }
Test-Fixture 'other original INF' 'OtherDriverActive' { param($p) $p.OriginalInf = 'unrelated.inf' }
Test-Fixture 'unresolved original INF' 'OtherDriverActive' { param($p) $p.OriginalInf = $null }
Test-Fixture 'input path instead of published INF' 'OtherDriverActive' { param($p) $p.DriverInfPath = 'C:\oem7.inf' }
Test-Fixture 'no record' 'NoIdentitySample' { param($p) $p.Remove('Record') }
Test-Fixture 'empty record' 'NoIdentitySample' { param($p) $p.Record.Type = 'Empty' }
Test-Fixture 'wrong type' 'InvalidSample' { param($p) $p.Record.Type = 'String' }
Test-Fixture 'truncated' 'InvalidSample' { param($p) $p.Record.Data = [byte[]]::new(16) }
Test-Fixture 'extended' 'InvalidSample' { param($p) $p.Record.Data = [byte[]]::new(25) }
Test-Fixture 'wrong tag' 'InvalidSample' { param($p) $p.Record.Data[2] = 65 }
Test-Fixture 'wrong version' 'InvalidSample' { param($p) $p.Record.Data[4] = 2 }
Test-Fixture 'all-ones MAC revision' 'InvalidSample' { param($p)
    [BitConverter]::GetBytes([uint32]::MaxValue).CopyTo($p.Record.Data, 8)
}
Test-Fixture 'RF value zero' 'InvalidSample' { param($p) [Array]::Clear($p.Record.Data, 12, 4) }
Test-Fixture 'concurrent dual-band RF' 'InvalidSample' { param($p) $p.Record.Data[15] = 0x10 }
Test-Fixture 'invalid high FILETIME' 'InvalidSample' { param($p) $p.Record.Data[23] = 0xff }
Test-Fixture 'older than boot' 'UnverifiedSampleTime' { param($p)
    $p.LastArrivalDate = $boot.AddDays(-1)
    [BitConverter]::GetBytes($boot.AddMinutes(-1).ToFileTimeUtc()).CopyTo($p.Record.Data, 16)
}
Test-Fixture 'older than arrival' 'UnverifiedSampleTime' { param($p) $p.LastArrivalDate = $now }
Test-Fixture 'missing arrival' 'UnverifiedSampleTime' { param($p) $p.Remove('LastArrivalDate') }
Test-Fixture 'future sample' 'UnverifiedSampleTime' { param($p)
    [BitConverter]::GetBytes($now.AddDays(1).ToFileTimeUtc()).CopyTo($p.Record.Data, 16)
}

$flagNames = @('MacClockReady','GoingToSleep','ExternalSwitchAllowsRadio','NicReady','MacAccessRequested','InitDone')
foreach ($flags in 0,1,2,4,8,16,32,63) {
    $p = New-Fixture -V2
    $count = if ($flags -eq 63) { 65535 } else { 0 }
    [BitConverter]::GetBytes([uint32]$flags).CopyTo($p.Record.Data, 24)
    [BitConverter]::GetBytes([uint32]$count).CopyTo($p.Record.Data, 28)
    $r = Resolve-ProbeSample $p $boot $now
    Expect-State "v2 flags $flags" 'HardwareIdentityRead' $r
    foreach ($bit in 0..5) {
        $field = $r.PhysicalReadiness.($flagNames[$bit])
        if ($field -isnot [bool] -or $field -ne [bool]($flags -band (1 -shl $bit))) {
            throw "Incorrect readiness flag $($flagNames[$bit]) for flags $flags."
        }
    }
    if ($r.PhysicalReadiness.TranslatedMessageInterruptDescriptorCount -ne $count -or
        $r.SampledAtUtc -cne $readTime.ToString('o') -or $null -ne $r.ColdClock) {
        throw 'Incorrect passive sample fields.'
    }
}
Test-Fixture 'v2 header at v1 length' 'InvalidSample' -V2 { param($p) $p.Record.Data = [byte[]]$p.Record.Data[0..23] }
Test-Fixture 'v1 header at v2 length' 'InvalidSample' { param($p) $p.Record.Data = [byte[]]($p.Record.Data + [byte[]]::new(8)) }
Test-Fixture 'v2 with v1 tag' 'InvalidSample' -V2 { param($p) $p.Record.Data[3] = 0x31 }
Test-Fixture 'v2 with v1 version' 'InvalidSample' -V2 { param($p) $p.Record.Data[4] = 1 }
Test-Fixture 'byte-swapped v2 version' 'InvalidSample' -V2 { param($p) [array]::Reverse($p.Record.Data,4,4) }
Test-Fixture 'v2 unknown flags' 'InvalidSample' -V2 { param($p) $p.Record.Data[24] = 64 }
Test-Fixture 'byte-swapped v2 flags' 'InvalidSample' -V2 { param($p) $p.Record.Data[27] = 1 }
Test-Fixture 'v2 descriptor count beyond maximum' 'InvalidSample' -V2 { param($p) $p.Record.Data[30] = 1 }
Test-Fixture 'v2 other MAC stepping' 'InvalidSample' -V2 { param($p) $p.Record.Data[8]++ }
Test-Fixture 'v2 other RF stepping' 'InvalidSample' -V2 { param($p) $p.Record.Data[12]++ }
Test-Fixture 'v2 stale sample' 'UnverifiedSampleTime' -V2 { param($p) $p.LastArrivalDate = $now }

function Set-ColdFields($p, [uint32]$Flags, [uint32]$Attempt, [uint32]$Cleanup) {
    [BitConverter]::GetBytes($Flags).CopyTo($p.Record.Data, 32)
    [BitConverter]::GetBytes($Attempt).CopyTo($p.Record.Data, 36)
    [BitConverter]::GetBytes($Cleanup).CopyTo($p.Record.Data, 40)
}
function Test-ColdFields($Label, $Flags, $Attempt, $Cleanup, $ExpectedAttempt, $ExpectedCleanup) {
    $p = New-Fixture -V3
    Set-ColdFields $p $Flags $Attempt $Cleanup
    $r = Resolve-ProbeSample $p $boot $now
    if ($null -eq $ExpectedAttempt) {
        Expect-State $Label 'InvalidSample' $r
        return
    }
    Expect-State $Label 'HardwareIdentityRead' $r
    $c = $r.ColdClock
    if ($null -eq $c -or $null -ne $c.ResetBeforeClaim -or $null -ne $c.StopDetail -or
        $c.Flags -ne $Flags -or $c.AttemptReason -cne $ExpectedAttempt -or
        $c.CleanupReason -cne $ExpectedCleanup -or $c.ClockReadyObserved -isnot [bool] -or
        $c.ClockReadyObserved -ne [bool]($Flags -band 32) -or $c.ControlsRestored -isnot [bool] -or
        $c.ControlsRestored -ne [bool]($Flags -band 512)) { throw "Incorrect cold-clock result for $Label." }
}
Test-ColdFields 'clock ready and controls verified' 0x3ff 0 0 'None' 'None'
Test-ColdFields 'profile changed at preflight' 0 1 0 'ProfileMismatch' 'None'
Test-ColdFields 'state changed at preflight' 0 2 0 'BaselineMismatch' 'None'
Test-ColdFields 'unavailable after claim' 7 3 0 'DeviceUnavailable' 'None'
Test-ColdFields 'claim not observed' 3 4 0 'OwnershipTimeout' 'None'
Test-ColdFields 'ownership lost' 7 5 0 'OwnershipLost' 'None'
Test-ColdFields 'timeout with verified cleanup' 0x3df 6 0 'ClockTimeout' 'None'
Test-ColdFields 'clock ready with failed cleanup' 0x7f 0 7 'None' 'MasterStopTimeout'
Test-ColdFields 'clock and reset timeout' 0x1df 6 8 'ClockTimeout' 'ResetUnconfirmed'
Test-ColdFields 'controls still asserted' 0x1ff 0 9 'None' 'ControlsUnconfirmed'
Test-ColdFields 'clock unavailable for timing' 3 10 0 'TimeUnavailable' 'None'
Test-ColdFields 'unexpected preflight reset state' 0 11 0 'UnexpectedControlState' 'None'
Test-ColdFields 'unexpected control state after mailbox' 15 11 0 'UnexpectedControlState' 'None'
Test-ColdFields 'unknown flag' 0x7ff 0 0
Test-ColdFields 'unknown attempt reason' 0 12 0
Test-ColdFields 'unknown cleanup reason' 0x3f 0 12
Test-ColdFields 'clock with skipped attempt stage' 0x3ef 0 0
Test-ColdFields 'controls without reset' 0x2ff 0 0
Test-ColdFields 'stop before observed ownership' 0x43 4 7
Test-ColdFields 'cleanup error before observed ownership' 3 4 3
Test-ColdFields 'successful attempt without observed clock' 0x3df 0 0
Test-ColdFields 'observed clock with failed attempt' 0x3ff 6 0
Test-ColdFields 'success without verified cleanup' 0x1ff 0 0
Test-ColdFields 'restored with failed cleanup' 0x3ff 0 9
Test-ColdFields 'attempt-only reason in cleanup' 0x3f 0 6
Test-ColdFields 'cleanup-only reason in attempt' 31 8 0
Test-ColdFields 'no cleanup after lost ownership' 0x47 5 3
Test-ColdFields 'no clock timeout before INIT' 15 6 0
Test-ColdFields 'no claim timeout after seen owner' 7 4 0
Test-ColdFields 'time unavailable after claim, cleanup required' 7 10 0
Test-ColdFields 'early stop timeout' 0x3f 0 7
Test-Fixture 'v3 other hardware revision' 'InvalidSample' -V3 { param($p) $p.Record.Data[8]++ }
Test-Fixture 'v3 other RF revision' 'InvalidSample' -V3 { param($p) $p.Record.Data[12]++ }
Test-Fixture 'v3 snapshot and preflight sampled separately' 'HardwareIdentityRead' -V3 { param($p) $p.Record.Data[24]=0 }
Test-Fixture 'v3 bad snapshot' 'InvalidSample' -V3 { param($p) $p.Record.Data[24]=64 }
Test-Fixture 'v3 bad descriptor count' 'InvalidSample' -V3 { param($p) $p.Record.Data[30]=1 }
Test-Fixture 'v3 tag at v2 length' 'InvalidSample' -V3 { param($p) $p.Record.Data=[byte[]]$p.Record.Data[0..31] }
Test-Fixture 'v2 tag at v3 length' 'InvalidSample' -V3 { param($p) $p.Record.Data[3]=0x32; $p.Record.Data[4]=2 }
Test-Fixture 'v3 data at unknown version' 'InvalidSample' -V3 { param($p) $p.Record.Data[4]=4 }
Test-Fixture 'v3 stale observation' 'UnverifiedSampleTime' -V3 { param($p) $p.LastArrivalDate = $now }

function Test-ResetFields($Label, $Flags, $Attempt, [uint32]$Evidence, [switch]$Invalid, $ExpectedStopDetail) {
    $p = New-Fixture -V4
    Set-ColdFields $p $Flags $Attempt 0
    [BitConverter]::GetBytes($Evidence).CopyTo($p.Record.Data, 44)
    $r = Resolve-ProbeSample $p $boot $now
    if ($Invalid) {
        Expect-State $Label 'InvalidSample' $r
        return
    }
    Expect-State $Label 'HardwareIdentityRead' $r
    if ($r.ColdClock.StopDetail -cne $ExpectedStopDetail) { throw "$Label reported unexpected stop detail." }
    $reset = $r.ColdClock.ResetBeforeClaim
    if ($Evidence -eq 0) {
        if ($null -ne $reset) { throw "$Label reported unsampled reset controls." }
        return
    }
    $names = 'StopMaster','MasterDisabled','SoftwareReset','ForceNmi','NevoReset'
    if ($null -eq $reset -or @($reset.psobject.Properties).Count -ne $names.Count) {
        throw "$Label expected exactly five named reset indicators."
    }
    for ($bit = 0; $bit -lt $names.Count; $bit++) {
        $value = $reset.($names[$bit])
        if ($value -isnot [bool] -or $value -ne [bool]($Evidence -band (1 -shl $bit))) {
            throw "$Label decoded $($names[$bit]) incorrectly."
        }
    }
}
Test-ResetFields 'v4 success' 0x3ff 0 0x20
Test-ResetFields 'v4 success with pre-existing NEVO indicator' 0x3ff 0 0x30
foreach ($bits in 1..31) {
    if ($bits -eq 16) { continue }
    Test-ResetFields "v4 observed blocker combination $bits" 0 11 (0x20 -bor $bits)
}
Test-ResetFields '0.1.0.6 hardware trial stopped at the initial NEVO indicator' 0 11 0x30 -ExpectedStopDetail 'The probe stopped before requesting ownership. Only NEVO_RESET was set among the five sampled reset indicators.'
Test-ResetFields 'baseline mismatch despite the same isolated NEVO indicator' 0 2 0x30
Test-ResetFields 'device unavailable after the same isolated NEVO indicator' 0 3 0x30
Test-ResetFields 'unavailable before CSR_RESET' 0 3 0
Test-ResetFields 'unavailable after zero reset indicators' 0 3 0x20
Test-ResetFields 'unavailable after set reset indicators' 0 3 0x3f
Test-ResetFields 'baseline mismatch after valid reset read' 0 2 0x3f
Test-ResetFields 'profile mismatch before CSR_RESET' 0 1 0
Test-ResetFields 'later unexpected control after clean preflight' 15 11 0x20
Test-ResetFields 'unknown high reset bit' 0 11 0x60 -Invalid
Test-ResetFields 'unknown reset byte order' 0 3 0x20000000 -Invalid
Test-ResetFields 'bits without a valid sample' 0 11 3 -Invalid
Test-ResetFields 'preflight unexpected control without any indicators' 0 11 0x20 -Invalid
Test-ResetFields 'preflight unexpected control without a sample' 0 11 0 -Invalid
Test-ResetFields 'eligible after preflight blocker' 3 4 0x21 -Invalid
Test-ResetFields 'eligible without a reset sample' 3 4 0 -Invalid
Test-ResetFields 'preflight profile mismatch with saved controls' 0 1 0x20 -Invalid
Test-ResetFields 'baseline mismatch without saved controls' 0 2 0 -Invalid
Test-Fixture 'v4 prefix with v3 tag and version' 'InvalidSample' -V4 { param($p) $p.Record.Data[3]=0x33; $p.Record.Data[4]=3 }
Test-Fixture 'v4 prefix at v3 length' 'InvalidSample' -V4 { param($p) $p.Record.Data=[byte[]]$p.Record.Data[0..43] }
Test-Fixture 'v4 other hardware revision' 'InvalidSample' -V4 { param($p) $p.Record.Data[8]++ }
Test-Fixture 'v4 stale observation' 'UnverifiedSampleTime' -V4 { param($p) $p.LastArrivalDate = $now }

function Test-BufferFields($Mask, $Stage, [string]$Status, $Length, $Expected) {
    $p = New-Fixture -V5
    $rawStatus = [Convert]::ToUInt32($Status, 16)
    [BitConverter]::GetBytes([uint32]$Mask).CopyTo($p.Record.Data, 32)
    [BitConverter]::GetBytes([uint32]$Stage).CopyTo($p.Record.Data, 36)
    [BitConverter]::GetBytes($rawStatus).CopyTo($p.Record.Data, 40)
    [BitConverter]::GetBytes([uint32]$Length).CopyTo($p.Record.Data, 44)
    $r = Resolve-ProbeSample $p $boot $now
    $label = "v5 mask $Mask stage $Stage status $Status length $Length"
    if (!$Expected) {
        Expect-State $label 'InvalidSample' $r
        return
    }
    Expect-State $label 'HardwareIdentityRead' $r
    $cap = $r.BufferCapability
    $expectedStage = @('', 'APIsUnavailable','EnablerFailed','BufferFailed','InvalidLength','BufferAllocatedReleased')[$Stage]
    if ($r.RecordVersion -ne 5 -or !$r.PhysicalReadiness -or $null -ne $r.ColdClock -or
        $cap.Stage -cne $expectedStage -or $cap.Result -cne $Expected -or $cap.ObservedLength -ne $Length -or $cap.AvailableMask -ne $Mask -or
        $cap.NtStatus -cne ('0x{0:X8}' -f $rawStatus)) { throw "$label decoded incorrectly." }
}

foreach ($mask in 0..6) { Test-BufferFields $mask 1 C00000BB 0 'APIsUnavailable' }
Test-BufferFields 7 2 C0200215 0 'FrameworkPermissionOrSupportFailure'
Test-BufferFields 7 3 C0200215 0 'FrameworkPermissionOrSupportFailure'
Test-BufferFields 7 2 C000009A 0 'EnablerFailed'
Test-BufferFields 7 2 C00000BB 0 'EnablerFailed'
Test-BufferFields 7 3 C000009A 0 'BufferFailed'
Test-BufferFields 7 4 C0000004 0 'InvalidLength'
Test-BufferFields 7 5 00000000 4096 'BufferAllocatedReleased'
Test-BufferFields 8 2 C000009A 0 $null
Test-BufferFields 6 2 C000009A 0 $null
Test-BufferFields 7 1 C00000BB 0 $null
Test-BufferFields 6 1 C000009A 0 $null
Test-BufferFields 7 6 C000009A 0 $null
Test-BufferFields 7 0 C000009A 0 $null
Test-BufferFields 7 3 00000000 0 $null
Test-BufferFields 7 3 00000001 0 $null
Test-BufferFields 7 3 C000009A 4096 $null
Test-BufferFields 7 5 C000009A 4096 $null
Test-BufferFields 7 5 00000000 4095 $null
Test-Fixture 'v5 truncated record' 'InvalidSample' -V5 { param($p) $p.Record.Data=[byte[]]$p.Record.Data[0..43] }
Test-Fixture 'v5 tag at v4 version' 'InvalidSample' -V5 { param($p) $p.Record.Data[4]=4 }
Test-Fixture 'v5 invalid readiness' 'InvalidSample' -V5 { param($p) $p.Record.Data[24]=64 }
Test-Fixture 'v5 wrong AX101 stepping' 'InvalidSample' -V5 { param($p) $p.Record.Data[8]++ }
Test-Fixture 'v5 from reset-evidence package' 'InvalidSample' -V5 { param($p) $p.DriverVersion = '0.1.0.6' }
Test-Fixture 'v4 from buffer package' 'InvalidSample' -V4 { param($p) $p.DriverVersion = '0.1.0.7' }
Test-Fixture 'v5 from GE buffer package' 'HardwareIdentityRead' -V5 { param($p) $p.DriverVersion = '0.1.0.8' }
Test-Fixture 'v4 from GE buffer package' 'InvalidSample' -V4 { param($p) $p.DriverVersion = '0.1.0.8' }
Test-Fixture 'v5 from unrecognized package' 'InvalidSample' -V5 { param($p) $p.DriverVersion = '0.1.0.9' }
Test-Fixture 'v5 from unknown package' 'InvalidSample' -V5 { param($p) $p.Remove('DriverVersion') }
Test-Fixture 'v5 stale observation' 'UnverifiedSampleTime' -V5 { param($p) $p.LastArrivalDate = $now }
Test-Fixture 'v1 from initial package' 'HardwareIdentityRead' { param($p) $p.DriverVersion = '0.1.0.1' }
Test-Fixture 'v1 from diagnostics package' 'HardwareIdentityRead' { param($p) $p.DriverVersion = '0.1.0.2' }

$staged = Resolve-ProbeSample (New-Fixture -V6) $boot $now
Expect-State 'v6 complete host staging observation' 'HostFirmwareStaged' $staged
if ($staged.RecordVersion -ne 6 -or $staged.FirmwareStaging.BufferCount -ne 51 -or
    $staged.FirmwareStaging.PayloadBytes -ne 1494816 -or $null -eq $staged.PhysicalReadiness -or
    $staged.SampledAtUtc -ne $readTime.ToString('o') -or $null -ne $staged.BufferCapability -or $null -ne $staged.ColdClock) {
    throw 'Incomplete firmware staging observation.'
}
Test-Fixture 'v6 wrong INF' 'InvalidSample' -V6 { param($p) $p.OriginalInf = $ProbeInfName }
Test-Fixture 'v6 unknown driver version' 'InvalidSample' -V6 { param($p) $p.DriverVersion = '0.1.0.10' }
Test-Fixture 'v6 identity version' 'InvalidSample' -V6 { param($p) $p.DriverVersion = '0.1.0.8' }
Test-Fixture 'v5 record in firmware package' 'InvalidSample' -V5 {
    param($p) $p.OriginalInf = $FirmwareInfName; $p.DriverVersion = '0.1.0.9'
}
Test-Fixture 'v5 record and old version with new INF' 'InvalidSample' -V5 { param($p) $p.OriginalInf = $FirmwareInfName }
Test-Fixture 'v6 unknown device' 'HardwareMismatch' -V6 { param($p) $p.HardwareIds = @() }
Test-Fixture 'v6 unknown service' 'OtherDriverActive' -V6 { param($p) $p.Service = 'unrelated' }
Test-Fixture 'v6 foreign publisher' 'OtherDriverActive' -V6 { param($p) $p.DriverProvider = 'unrelated' }
Test-Fixture 'v6 truncated counters' 'InvalidSample' -V6 { param($p) $p.Record.Data = [byte[]]$p.Record.Data[0..38] }
Test-Fixture 'v6 truncated readiness' 'InvalidSample' -V6 { param($p) $p.Record.Data = [byte[]]$p.Record.Data[0..31] }
Test-Fixture 'v6 bad chip' 'InvalidSample' -V6 { param($p) $p.Record.Data[8]++ }
Test-Fixture 'v6 reserved flags' 'InvalidSample' -V6 { param($p) $p.Record.Data[24] = 64 }
Test-Fixture 'v6 bad tag' 'InvalidSample' -V6 { param($p) $p.Record.Data[3] = 53 }
Test-Fixture 'v6 bad record version' 'InvalidSample' -V6 { param($p) $p.Record.Data[4] = 5 }
Test-Fixture 'v6 extra buffer' 'InvalidSample' -V6 { param($p) $p.Record.Data[32]++ }
Test-Fixture 'v6 missing byte' 'InvalidSample' -V6 { param($p) $p.Record.Data[36]-- }
Test-Fixture 'v6 stale record' 'UnverifiedSampleTime' -V6 { param($p) $p.LastArrivalDate = $now }

$aliveSample = Resolve-ProbeSample (New-Fixture -V7) $boot $now
Expect-State 'v7 ALIVE v6 observed' 'FirmwareAliveObserved' $aliveSample
if ($aliveSample.RecordVersion -ne 7 -or $aliveSample.FirmwareAlive.Status -cne '0xCAFE' -or
    $aliveSample.FirmwareAlive.UmacMajor -ne 89 -or $aliveSample.PhysicalReadiness.TranslatedMessageInterruptDescriptorCount -ne 2) {
    throw 'Incomplete v7 ALIVE observation.'
}
Test-Fixture 'v7 initial D0 ready state' 'ReadyForAliveBoot' -V7 { param($p) [Array]::Clear($p.Record.Data, 32, 40) }
Test-Fixture 'v7 failure stage' 'FirmwareBootFailed' -V7 {
    param($p)
    [Array]::Clear($p.Record.Data, 32, 40)
    [BitConverter]::GetBytes([uint32]6).CopyTo($p.Record.Data, 32)
    [BitConverter]::GetBytes([Convert]::ToUInt32('C00000B5', 16)).CopyTo($p.Record.Data, 36)
}
Test-Fixture 'v7 non-CAFE status rejected' 'InvalidSample' -V7 { param($p) [BitConverter]::GetBytes([uint16]0xDEAD).CopyTo($p.Record.Data, 44) }
Test-Fixture 'v7 fixed 0.1.0.11 package' 'FirmwareAliveObserved' -V7 { param($p) $p.DriverVersion = '0.1.0.11' }
Test-Fixture 'v7 fixed 0.1.0.12 package' 'FirmwareAliveObserved' -V7 { param($p) $p.DriverVersion = '0.1.0.12' }
Test-Fixture 'v7 bitmap 0.1.0.13 package' 'FirmwareAliveObserved' -V7 { param($p) $p.DriverVersion = '0.1.0.13' }
Test-Fixture 'v7 wrong version package' 'InvalidSample' -V7 { param($p) $p.DriverVersion = '0.1.0.9' }

$radioListening = Resolve-ProbeSample (New-Fixture -V8) $boot $now
Expect-State 'v8 AWDL radio listening' 'AwdlRadioListening' $radioListening
if ($radioListening.RecordVersion -ne 8 -or $radioListening.FirmwareAlive.Status -cne '0xCAFE' -or
    $radioListening.FirmwareRadio.Init.CurrentMcc.Country -cne 'CN' -or
    $radioListening.FirmwareRadio.Init.BiosMccApplied -cne 'CN' -or
    $radioListening.FirmwareRadio.MappedAwePages -ne 652 -or
    $radioListening.FirmwareRadio.LocalMac -cne '02:11:22:33:44:55' -or
    $radioListening.FirmwareRadio.Runtime.Phase -cne 'Listening' -or
    $radioListening.FirmwareRadio.Runtime.Channel -ne 44 -or
    $radioListening.FirmwareRadio.Runtime.TemperatureC -ne 42 -or
    $radioListening.FirmwareRadio.Runtime.DiscoverySuccessful -ne 3) {
    throw 'Incomplete v8 AWDL radio observation.'
}
Test-Fixture 'v8 initial D0 ready state' 'ReadyForAwdlRadio' -V8 { param($p) [Array]::Clear($p.Record.Data, 32, 312) }
Test-Fixture 'v8 passive PHY state' 'AwdlRadioPassivePhy' -V8 {
    param($p)
    [BitConverter]::GetBytes([uint32]4).CopyTo($p.Record.Data, 208)
    [BitConverter]::GetBytes([uint32]3).CopyTo($p.Record.Data, 256)
}
Test-Fixture 'v8 stopped state' 'AwdlRadioStopped' -V8 {
    param($p)
    [BitConverter]::GetBytes([uint32]0).CopyTo($p.Record.Data, 184)
    [BitConverter]::GetBytes([uint32]0).CopyTo($p.Record.Data, 208)
}
Test-Fixture 'v8 boot failure stage' 'FirmwareBootFailed' -V8 {
    param($p)
    [Array]::Clear($p.Record.Data, 32, 312)
    [BitConverter]::GetBytes([uint32]4).CopyTo($p.Record.Data, 32)
    [BitConverter]::GetBytes([Convert]::ToUInt32('C0000185', 16)).CopyTo($p.Record.Data, 36)
}
Test-Fixture 'v8 wrong version package' 'InvalidSample' -V8 { param($p) $p.DriverVersion = '0.1.0.13' }
Test-Fixture 'v8 post-ALIVE init failure' 'AwdlRadioInitFailed' -V8 {
    param($p)
    [BitConverter]::GetBytes([Convert]::ToUInt32('C00000BB', 16)).CopyTo($p.Record.Data, 36)
    [BitConverter]::GetBytes([uint32]1).CopyTo($p.Record.Data, 72)
    [BitConverter]::GetBytes([uint32]0).CopyTo($p.Record.Data, 184)
    [BitConverter]::GetBytes([uint32]0).CopyTo($p.Record.Data, 208)
}
if ($null -ne $radioListening.FirmwareRadio.Diagnostics) {
    throw 'Legacy MDU8 (344-byte) sample should leave Diagnostics null.'
}

$v9Listening = Resolve-ProbeSample (New-Fixture -V9) $boot $now
Expect-State 'v9 AWDL radio listening with MDU9 diagnostics' 'AwdlRadioListening' $v9Listening
if ($v9Listening.RecordVersion -ne 9 -or
    $v9Listening.FirmwareRadio.Runtime.Channel -ne 6 -or
    $v9Listening.FirmwareRadio.Runtime.AllowedSocial20 -cne '0x01' -or
    $v9Listening.FirmwareRadio.Diagnostics.PlatformMccSource -cne 'UefiWrdd' -or
    $v9Listening.FirmwareRadio.Diagnostics.PlatformSarState -cne 'VerifiedClear' -or
    $v9Listening.FirmwareRadio.Diagnostics.PlatformMcc -cne 'CN') {
    throw 'Incomplete v9 MDU9 listening observation.'
}
$v9QueueFaultProps = New-Fixture -V9
[BitConverter]::GetBytes([uint32]3).CopyTo($v9QueueFaultProps.Record.Data, 208) # Fault
[BitConverter]::GetBytes([Convert]::ToUInt32('C0000186', 16)).CopyTo($v9QueueFaultProps.Record.Data, 212)
[BitConverter]::GetBytes([uint32]0x2000000C).CopyTo($v9QueueFaultProps.Record.Data, 200)
[BitConverter]::GetBytes([uint32]0x00120517).CopyTo($v9QueueFaultProps.Record.Data, 204)
[BitConverter]::GetBytes([uint32]5).CopyTo($v9QueueFaultProps.Record.Data, 344) # DiscoveryQueueCfg
[BitConverter]::GetBytes([uint32]3).CopyTo($v9QueueFaultProps.Record.Data, 348) # FirmwareFlagsOrStatus
[BitConverter]::GetBytes([Convert]::ToUInt32('C0000186', 16)).CopyTo($v9QueueFaultProps.Record.Data, 352)
$v9QueueFaultProps.Record.Data[356] = 5; $v9QueueFaultProps.Record.Data[357] = 0x17; $v9QueueFaultProps.Record.Data[358] = 0x12; $v9QueueFaultProps.Record.Data[359] = 3
[BitConverter]::GetBytes([uint16]8).CopyTo($v9QueueFaultProps.Record.Data, 360)
[BitConverter]::GetBytes([uint16]0).CopyTo($v9QueueFaultProps.Record.Data, 362)
[BitConverter]::GetBytes([uint16]1).CopyTo($v9QueueFaultProps.Record.Data, 364)
[BitConverter]::GetBytes([uint16]0).CopyTo($v9QueueFaultProps.Record.Data, 366)
$v9QueueFaultProps.Record.Data[370] = 1
$v9Fault = Resolve-ProbeSample $v9QueueFaultProps $boot $now
Expect-State 'v9 synthetic queue flags fault' 'AwdlRadioFault' $v9Fault
if ($v9Fault.FirmwareRadio.Diagnostics.FaultStage -cne 'DiscoveryQueueCfg' -or
    $v9Fault.FirmwareRadio.Diagnostics.FaultReason -cne 'FirmwareFlagsOrStatus' -or
    $v9Fault.FirmwareRadio.Diagnostics.CommandGroup -cne '0x05' -or
    $v9Fault.FirmwareRadio.Diagnostics.CommandOpcode -cne '0x17' -or
    $v9Fault.FirmwareRadio.Diagnostics.CommandSequence -cne '0x12' -or
    $v9Fault.FirmwareRadio.Diagnostics.ReplyPayloadBytes -ne 8 -or
    $v9Fault.FirmwareRadio.Diagnostics.QueueFlags -cne '0x0001' -or
    -not $v9Fault.FirmwareRadio.Diagnostics.DeviceStopped) {
    throw 'v9 queue fault diagnostics lost decisive SCD_QUEUE_CONFIG_CMD fields.'
}
Test-Fixture 'v9 passive PHY with Unknown SAR and Windows Geo conflict' 'AwdlRadioPassivePhy' -V9 {
    param($p)
    [BitConverter]::GetBytes([uint32]4).CopyTo($p.Record.Data, 208)
    [BitConverter]::GetBytes([uint32]2).CopyTo($p.Record.Data, 256) # PlatformUnresolved
    $p.Record.Data[371] = 5 # Untrusted (BIOS WRDD non-CN e.g. US)
    $p.Record.Data[372] = 0 # Unknown SAR
    $p.Record.Data[373] = 1 # WindowsGeoConflict
    [BitConverter]::GetBytes([uint16]0x5553).CopyTo($p.Record.Data, 374) # US
    [BitConverter]::GetBytes([uint16]0x434e).CopyTo($p.Record.Data, 376) # CN
}
$v10UntrustedUsProps = New-Fixture -V10
[BitConverter]::GetBytes([uint32]4).CopyTo($v10UntrustedUsProps.Record.Data, 208)
[BitConverter]::GetBytes([uint32]2).CopyTo($v10UntrustedUsProps.Record.Data, 256)
$v10UntrustedUsProps.Record.Data[371] = 5 # Untrusted
$v10UntrustedUsProps.Record.Data[372] = 1 # VerifiedClear
$v10UntrustedUsProps.Record.Data[373] = 1 # WindowsGeoConflict
[BitConverter]::GetBytes([uint16]0x5553).CopyTo($v10UntrustedUsProps.Record.Data, 374)
[BitConverter]::GetBytes([uint16]0x434e).CopyTo($v10UntrustedUsProps.Record.Data, 376)
$v10UntrustedUs = Resolve-ProbeSample $v10UntrustedUsProps $boot $now
Expect-State 'v10 untrusted BIOS WRDD US preserves diagnostic fields and stays passive' 'AwdlRadioPassivePhy' $v10UntrustedUs
if ($v10UntrustedUs.FirmwareRadio.Diagnostics.PlatformMccSource -cne 'Untrusted' -or
    $v10UntrustedUs.FirmwareRadio.Diagnostics.PlatformMcc -cne 'US' -or
    $v10UntrustedUs.FirmwareRadio.Diagnostics.PlatformMccTelemetryWidthBits -ne 16 -or
    $v10UntrustedUs.FirmwareRadio.Diagnostics.PlatformMccCodeTableClass -cne 'OfficiallyAssignedIso3166Alpha2' -or
    $v10UntrustedUs.FirmwareRadio.Diagnostics.PlatformMccSourceTrusted -ne $false -or
    $null -ne $v10UntrustedUs.FirmwareRadio.Diagnostics.PlatformBiosCandidateDomain -or
    $null -ne $v10UntrustedUs.FirmwareRadio.Diagnostics.PlatformEffectiveRegulatoryDomain) {
    throw 'MDUA v10 untrusted BIOS WRDD US diagnostic fields mismatch.'
}
$v10InvalidApProps = New-Fixture -V10
[BitConverter]::GetBytes([uint32]4).CopyTo($v10InvalidApProps.Record.Data, 208)
[BitConverter]::GetBytes([uint32]2).CopyTo($v10InvalidApProps.Record.Data, 256)
$v10InvalidApProps.Record.Data[371] = 4 # Invalid
$v10InvalidApProps.Record.Data[372] = 1 # VerifiedClear
$v10InvalidApProps.Record.Data[373] = 1 # WindowsGeoConflict
[BitConverter]::GetBytes([uint16]0x4150).CopyTo($v10InvalidApProps.Record.Data, 374) # AP
[BitConverter]::GetBytes([uint16]0x434e).CopyTo($v10InvalidApProps.Record.Data, 376) # CN
$v10InvalidAp = Resolve-ProbeSample $v10InvalidApProps $boot $now
Expect-State 'v10 invalid BIOS WRDD AP preserves AP text and stays passive' 'AwdlRadioPassivePhy' $v10InvalidAp
if ($v10InvalidAp.FirmwareRadio.Diagnostics.PlatformMccSource -cne 'Invalid' -or
    $v10InvalidAp.FirmwareRadio.Diagnostics.PlatformMcc -cne 'AP' -or
    $v10InvalidAp.FirmwareRadio.Diagnostics.PlatformMccTelemetryWidthBits -ne 16 -or
    $v10InvalidAp.FirmwareRadio.Diagnostics.PlatformMccCodeTableClass -cne 'UnassignedOrReservedAlpha2' -or
    $v10InvalidAp.FirmwareRadio.Diagnostics.PlatformMccSourceTrusted -ne $false -or
    $null -ne $v10InvalidAp.FirmwareRadio.Diagnostics.PlatformBiosCandidateDomain -or
    $null -ne $v10InvalidAp.FirmwareRadio.Diagnostics.PlatformEffectiveRegulatoryDomain) {
    throw 'MDUA v10 invalid BIOS WRDD AP diagnostic fields mismatch.'
}
Test-Fixture 'v9 normal stopped state' 'AwdlRadioStopped' -V9 {
    param($p)
    [BitConverter]::GetBytes([uint32]0).CopyTo($p.Record.Data, 184)
    [BitConverter]::GetBytes([uint32]0).CopyTo($p.Record.Data, 208)
    $p.Record.Data[370] = 1
}
Test-Fixture 'v9 inactive with 652 mapped AWE pages surfaces AwdlRadioCleanupFailed' 'AwdlRadioCleanupFailed' -V9 {
    param($p)
    [BitConverter]::GetBytes([uint32]652).CopyTo($p.Record.Data, 184)
    [BitConverter]::GetBytes([uint32]0).CopyTo($p.Record.Data, 208)
    $p.Record.Data[370] = 1
}
Test-Fixture 'v9 inactive without DeviceStopped surfaces AwdlRadioCleanupFailed' 'AwdlRadioCleanupFailed' -V9 {
    param($p)
    [BitConverter]::GetBytes([uint32]0).CopyTo($p.Record.Data, 184)
    [BitConverter]::GetBytes([uint32]0).CopyTo($p.Record.Data, 208)
    $p.Record.Data[370] = 0
}
Test-Fixture 'v9 AWE release failure surfaces AwdlRadioCleanupFailed' 'AwdlRadioCleanupFailed' -V9 {
    param($p)
    [BitConverter]::GetBytes([uint32]0).CopyTo($p.Record.Data, 208)
    [BitConverter]::GetBytes([uint16]652).CopyTo($p.Record.Data, 378)
    [BitConverter]::GetBytes([Convert]::ToUInt32('C00000A0', 16)).CopyTo($p.Record.Data, 380)
}
Test-Fixture 'v9 unconfirmed NIC stop surfaces AwdlRadioStopFailed' 'AwdlRadioStopFailed' -V9 {
    param($p)
    [BitConverter]::GetBytes([uint32]7).CopyTo($p.Record.Data, 32)
    [BitConverter]::GetBytes([Convert]::ToUInt32('C00000CF', 16)).CopyTo($p.Record.Data, 36)
}
Test-Fixture 'v9 wrong package version rejected' 'InvalidSample' -V9 { param($p) $p.DriverVersion = '0.1.0.14' }
Test-Fixture 'v9 out-of-range fault reason rejected' 'InvalidSample' -V9 { param($p) [BitConverter]::GetBytes([uint32]99).CopyTo($p.Record.Data, 348) }

# MDU9 saturated 65535 vs MDUA (v10, 388B, 0.1.0.16) exact 32-bit 86016 unreleased AWE pages + PassiveRxCapability
$v9SatProps = New-Fixture -V9
[BitConverter]::GetBytes([uint32]0).CopyTo($v9SatProps.Record.Data, 208)
$v9SatProps.Record.Data[370] = 1
[BitConverter]::GetBytes([uint16]65535).CopyTo($v9SatProps.Record.Data, 378)
[BitConverter]::GetBytes([Convert]::ToUInt32('C00000A0', 16)).CopyTo($v9SatProps.Record.Data, 380)
$v9Sat = Resolve-ProbeSample $v9SatProps $boot $now
Expect-State 'v9 65535 unreleased AWE pages flagged as 16-bit saturated' 'AwdlRadioCleanupFailed' $v9Sat
if (-not $v9Sat.FirmwareRadio.Diagnostics.UnreleasedAwePagesSaturated -or $v9Sat.Reason -notmatch '>=65535') {
    throw 'Legacy MDU9 65535 unreleased page count was not flagged as saturated.'
}

$v10Listening = Resolve-ProbeSample (New-Fixture -V10) $boot $now
Expect-State 'v10 AWDL radio listening with MDUA 388B diagnostics' 'AwdlRadioListening' $v10Listening
if ($v10Listening.RecordVersion -ne 10 -or $v10Listening.FirmwareRadio.Diagnostics.UnreleasedAwePagesSaturated) {
    throw 'MDUA v10 listening sample decoded unexpectedly.'
}

$v10ExactProps = New-Fixture -V10
[BitConverter]::GetBytes([uint32]0).CopyTo($v10ExactProps.Record.Data, 184)
[BitConverter]::GetBytes([uint32]0).CopyTo($v10ExactProps.Record.Data, 208)
$v10ExactProps.Record.Data[370] = 1
[BitConverter]::GetBytes([Convert]::ToUInt32('C00000A0', 16)).CopyTo($v10ExactProps.Record.Data, 380)
[BitConverter]::GetBytes([uint32]86016).CopyTo($v10ExactProps.Record.Data, 384)
$v10Exact = Resolve-ProbeSample $v10ExactProps $boot $now
Expect-State 'v10 exact 32-bit 86016 unreleased AWE pages without saturation' 'AwdlRadioCleanupFailed' $v10Exact
if ($v10Exact.FirmwareRadio.Diagnostics.UnreleasedAwePages -ne 86016 -or
    $v10Exact.FirmwareRadio.Diagnostics.UnreleasedAwePagesSaturated -or
    $v10Exact.Reason -notmatch '86016') {
    throw "MDUA v10 did not preserve exact 86016 unreleased AWE page count (got $($v10Exact.FirmwareRadio.Diagnostics.UnreleasedAwePages))."
}

$v10PassiveProps = New-Fixture -V10
[BitConverter]::GetBytes([uint32]3).CopyTo($v10PassiveProps.Record.Data, 72) # MarcoUmdfInitNvmRead
[BitConverter]::GetBytes([uint32]4).CopyTo($v10PassiveProps.Record.Data, 208) # MarcoUmdfRtPhy
[BitConverter]::GetBytes([uint32]2).CopyTo($v10PassiveProps.Record.Data, 256) # PlatformUnresolved
[BitConverter]::GetBytes([uint32]5).CopyTo($v10PassiveProps.Record.Data, 228) # Total RX ring notifications (includes 5 setup replies)
[BitConverter]::GetBytes([uint16]0).CopyTo($v10PassiveProps.Record.Data, 378) # Air MPDU count before first over-the-air frame = 0
$v10PassiveBeforeAir = Resolve-ProbeSample $v10PassiveProps $boot $now
Expect-State 'v10 passive PHY before first air frame excludes internal setup replies' 'AwdlRadioPassivePhy' $v10PassiveBeforeAir
if ($v10PassiveBeforeAir.FirmwareRadio.PassiveRxCapability.RawPacketsObserved -ne 0 -or
    $v10PassiveBeforeAir.FirmwareRadio.PassiveRxCapability.TotalRxRingNotifications -ne 5) {
    throw "MDUA v10 passive PHY before air frame expected RawPacketsObserved=0 and TotalRxRingNotifications=5, got $($v10PassiveBeforeAir.FirmwareRadio.PassiveRxCapability.RawPacketsObserved)."
}
[BitConverter]::GetBytes([uint32]6).CopyTo($v10PassiveProps.Record.Data, 228) # Total RX ring notifications after 1 air MIF
[BitConverter]::GetBytes([uint16]1).CopyTo($v10PassiveProps.Record.Data, 378) # Air MPDU count = 1
[BitConverter]::GetBytes([uint32]1).CopyTo($v10PassiveProps.Record.Data, 232) # Peer AWDL actions observed = 1
$v10Passive = Resolve-ProbeSample $v10PassiveProps $boot $now
Expect-State 'v10 passive PHY capability boundary exposed' 'AwdlRadioPassivePhy' $v10Passive
if ($null -eq $v10Passive.FirmwareRadio.PassiveRxCapability -or
    -not $v10Passive.FirmwareRadio.PassiveRxCapability.PhyTuned -or
    $v10Passive.FirmwareRadio.PassiveRxCapability.MacFilterBound -or
    $v10Passive.FirmwareRadio.PassiveRxCapability.RawPacketsObserved -ne 1 -or
    $v10Passive.FirmwareRadio.PassiveRxCapability.PeerAnnouncementsDecoded -ne 1) {
    throw 'MDUA v10 passive PHY sample did not report PassiveRxCapability accurately.'
}
$v10R17Props = New-Fixture -V10
$v10R17Props.DriverVersion = '0.1.0.17'
Expect-State 'v10 0.1.0.17 package accepted on MDUA' 'AwdlRadioListening' (Resolve-ProbeSample $v10R17Props $boot $now)
$v10R24Props = New-Fixture -V10
$v10R24Props.DriverVersion = '0.1.0.24'
$decodedR24 = Resolve-ProbeSample $v10R24Props $boot $now
Expect-State 'v10 0.1.0.24 package accepted on MDUA' 'AwdlRadioListening' $decodedR24
if ($decodedR24.LastArrivalFileTimeUtc -ne $arrival.ToFileTimeUtc() -or $decodedR24.LastArrivalUtc -cne $arrival.ToUniversalTime().ToString('o')) {
    throw 'Resolve-ProbeSample did not expose exact LastArrivalFileTimeUtc / LastArrivalUtc.'
}
$checks++
$v10R25Props = New-Fixture -V10
$v10R25Props.DriverVersion = '0.1.0.25'
$decodedR25 = Resolve-ProbeSample $v10R25Props $boot $now
Expect-State 'v10 0.1.0.25 package accepted on MDUA' 'AwdlRadioListening' $decodedR25
$v10R26Props = New-Fixture -V10
$v10R26Props.DriverVersion = '0.1.0.26'
$decodedR26 = Resolve-ProbeSample $v10R26Props $boot $now
Expect-State 'v10 0.1.0.26 package accepted on MDUA' 'AwdlRadioListening' $decodedR26
$v10R27Props = New-Fixture -V10
$v10R27Props.DriverVersion = '0.1.0.27'
$decodedR27 = Resolve-ProbeSample $v10R27Props $boot $now
Expect-State 'v10 0.1.0.27 package accepted on MDUA' 'AwdlRadioListening' $decodedR27
$v10R28Props = New-Fixture -V10
$v10R28Props.DriverVersion = '0.1.0.28'
$decodedR28 = Resolve-ProbeSample $v10R28Props $boot $now
Expect-State 'v10 0.1.0.28 package accepted on MDUA' 'AwdlRadioListening' $decodedR28
$v10R29Props = New-Fixture -V10
$v10R29Props.DriverVersion = '0.1.0.29'
$decodedR29 = Resolve-ProbeSample $v10R29Props $boot $now
Expect-State 'v10 0.1.0.29 package accepted on MDUA' 'AwdlRadioListening' $decodedR29
$v10R30Props = New-Fixture -V10
$v10R30Props.DriverVersion = '0.1.0.30'
$decodedR30 = Resolve-ProbeSample $v10R30Props $boot $now
Expect-State 'v10 0.1.0.30 package accepted on MDUA' 'AwdlRadioListening' $decodedR30
$v10R31Props = New-Fixture -V10
$v10R31Props.DriverVersion = '0.1.0.31'
$decodedR31 = Resolve-ProbeSample $v10R31Props $boot $now
Expect-State 'v10 0.1.0.31 package accepted on MDUA' 'AwdlRadioListening' $decodedR31
$v10R32Props = New-Fixture -V10
$v10R32Props.DriverVersion = '0.1.0.32'
$decodedR32 = Resolve-ProbeSample $v10R32Props $boot $now
Expect-State 'v10 0.1.0.32 package accepted on MDUA' 'AwdlRadioListening' $decodedR32
$v10R33Props = New-Fixture -V10
$v10R33Props.DriverVersion = '0.1.0.33'
$decodedR33 = Resolve-ProbeSample $v10R33Props $boot $now
Expect-State 'v10 0.1.0.33 package accepted on MDUA' 'AwdlRadioListening' $decodedR33
$v10R34Props = New-Fixture -V10
$v10R34Props.DriverVersion = '0.1.0.34'
$decodedR34 = Resolve-ProbeSample $v10R34Props $boot $now
Expect-State 'v10 0.1.0.34 package accepted on MDUA' 'AwdlRadioListening' $decodedR34
$v10R35Props = New-Fixture -V10
$v10R35Props.DriverVersion = '0.1.0.35'
$decodedR35 = Resolve-ProbeSample $v10R35Props $boot $now
Expect-State 'v10 0.1.0.35 package accepted on MDUA' 'AwdlRadioListening' $decodedR35
$v10R36Props = New-Fixture -V10
$v10R36Props.DriverVersion = '0.1.0.36'
$decodedR36 = Resolve-ProbeSample $v10R36Props $boot $now
Expect-State 'v10 0.1.0.36 package accepted on MDUA' 'AwdlRadioListening' $decodedR36
$v10R37Props = New-Fixture -V10
$v10R37Props.DriverVersion = '0.1.0.37'
$decodedR37 = Resolve-ProbeSample $v10R37Props $boot $now
Expect-State 'v10 0.1.0.37 package accepted on MDUA' 'AwdlRadioListening' $decodedR37
$v10R38Props = New-Fixture -V10
$v10R38Props.DriverVersion = '0.1.0.38'
$decodedR38 = Resolve-ProbeSample $v10R38Props $boot $now
Expect-State 'v10 0.1.0.38 package accepted on MDUA' 'AwdlRadioListening' $decodedR38
$v10R39Props = New-Fixture -V10
$v10R39Props.DriverVersion = '0.1.0.39'
$decodedR39 = Resolve-ProbeSample $v10R39Props $boot $now
Expect-State 'v10 0.1.0.39 package accepted on MDUA' 'AwdlRadioListening' $decodedR39
$v10R40Props = New-Fixture -V10
$v10R40Props.DriverVersion = '0.1.0.40'
$decodedR40 = Resolve-ProbeSample $v10R40Props $boot $now
Expect-State 'v10 0.1.0.40 package accepted on MDUA' 'AwdlRadioListening' $decodedR40
$v10R41Props = New-Fixture -V10
$v10R41Props.DriverVersion = '0.1.0.41'
$decodedR41 = Resolve-ProbeSample $v10R41Props $boot $now
Expect-State 'v10 0.1.0.41 package accepted on MDUA' 'AwdlRadioListening' $decodedR41
$v10R42Props = New-Fixture -V10
$v10R42Props.DriverVersion = '0.1.0.42'
$decodedR42 = Resolve-ProbeSample $v10R42Props $boot $now
Expect-State 'v10 0.1.0.42 package accepted on MDUA' 'AwdlRadioListening' $decodedR42
$v10R43Props = New-Fixture -V10
$v10R43Props.DriverVersion = '0.1.0.43'
$decodedR43 = Resolve-ProbeSample $v10R43Props $boot $now
Expect-State 'v10 0.1.0.43 package accepted on MDUA' 'AwdlRadioListening' $decodedR43
$v10R44Props = New-Fixture -V10
$v10R44Props.DriverVersion = '0.1.0.44'
$decodedR44 = Resolve-ProbeSample $v10R44Props $boot $now
Expect-State 'v10 0.1.0.44 package accepted on MDUA' 'AwdlRadioListening' $decodedR44
$v10R45Props = New-Fixture -V10
$v10R45Props.DriverVersion = '0.1.0.45'
$decodedR45 = Resolve-ProbeSample $v10R45Props $boot $now
Expect-State 'v10 0.1.0.45 package accepted on MDUA' 'AwdlRadioListening' $decodedR45
$v10R46Props = New-Fixture -V10
$v10R46Props.DriverVersion = '0.1.0.46'
$decodedR46 = Resolve-ProbeSample $v10R46Props $boot $now
Expect-State 'v10 0.1.0.46 package accepted on MDUA' 'AwdlRadioListening' $decodedR46
$v10R47Props = New-Fixture -V10
$v10R47Props.DriverVersion = '0.1.0.47'
$decodedR47 = Resolve-ProbeSample $v10R47Props $boot $now
Expect-State 'v10 0.1.0.47 package accepted on MDUA' 'AwdlRadioListening' $decodedR47
$v10R48Props = New-Fixture -V10
$v10R48Props.DriverVersion = '0.1.0.48'
$decodedR48 = Resolve-ProbeSample $v10R48Props $boot $now
Expect-State 'v10 0.1.0.48 package accepted on MDUA' 'AwdlRadioListening' $decodedR48
$v10R49Props = New-Fixture -V10
$v10R49Props.DriverVersion = '0.1.0.49'
$decodedR49 = Resolve-ProbeSample $v10R49Props $boot $now
Expect-State 'v10 0.1.0.49 package accepted on MDUA' 'AwdlRadioListening' $decodedR49
$v10R50Props = New-Fixture -V10
$v10R50Props.DriverVersion = '0.1.0.50'
$decodedR50 = Resolve-ProbeSample $v10R50Props $boot $now
Expect-State 'v10 0.1.0.50 package accepted on MDUA' 'AwdlRadioListening' $decodedR50
$v10R51Props = New-Fixture -V10
$v10R51Props.DriverVersion = '0.1.0.51'
$decodedR51 = Resolve-ProbeSample $v10R51Props $boot $now
Expect-State 'v10 0.1.0.51 package accepted on MDUA' 'AwdlRadioListening' $decodedR51
$v10R52Props = New-Fixture -V10
$v10R52Props.DriverVersion = '0.1.0.52'
$decodedR52 = Resolve-ProbeSample $v10R52Props $boot $now
Expect-State 'v10 0.1.0.52 package accepted on MDUA' 'AwdlRadioListening' $decodedR52
$v10R53Props = New-Fixture -V10
$v10R53Props.DriverVersion = '0.1.0.53'
$decodedR53 = Resolve-ProbeSample $v10R53Props $boot $now
Expect-State 'v10 0.1.0.53 package accepted on MDUA' 'AwdlRadioListening' $decodedR53
$v10R54Props = New-Fixture -V10
$v10R54Props.DriverVersion = '0.1.0.54'
$decodedR54 = Resolve-ProbeSample $v10R54Props $boot $now
Expect-State 'v10 0.1.0.54 package accepted on MDUA' 'AwdlRadioListening' $decodedR54
$v10R55Props = New-Fixture -V10
$v10R55Props.DriverVersion = '0.1.0.55'
$decodedR55 = Resolve-ProbeSample $v10R55Props $boot $now
Expect-State 'v10 0.1.0.55 package accepted on MDUA' 'AwdlRadioListening' $decodedR55
$v10R56Props = New-Fixture -V10
$v10R56Props.DriverVersion = '0.1.0.56'
$decodedR56 = Resolve-ProbeSample $v10R56Props $boot $now
Expect-State 'v10 0.1.0.56 package accepted on MDUA' 'AwdlRadioListening' $decodedR56
$v10R57Props = New-Fixture -V10
$v10R57Props.DriverVersion = '0.1.0.57'
$decodedR57 = Resolve-ProbeSample $v10R57Props $boot $now
Expect-State 'v10 0.1.0.57 package accepted on MDUA' 'AwdlRadioListening' $decodedR57
$v10R58Props = New-Fixture -V10
$v10R58Props.DriverVersion = '0.1.0.58'
$decodedR58 = Resolve-ProbeSample $v10R58Props $boot $now
Expect-State 'v10 0.1.0.58 package accepted on MDUA' 'AwdlRadioListening' $decodedR58

$v10R59Props = New-Fixture -V10
$v10R59Props.DriverVersion = '0.1.0.59'
$decodedR59 = Resolve-ProbeSample $v10R59Props $boot $now
Expect-State 'v10 0.1.0.59 package accepted on MDUA' 'AwdlRadioListening' $decodedR59

$v10R60Props = New-Fixture -V10
$v10R60Props.DriverVersion = '0.1.0.60'
$decodedR60 = Resolve-ProbeSample $v10R60Props $boot $now
Expect-State 'v10 0.1.0.60 package accepted on MDUA' 'AwdlRadioListening' $decodedR60

$v10R61Props = New-Fixture -V10
$v10R61Props.DriverVersion = '0.1.0.61'
$decodedR61 = Resolve-ProbeSample $v10R61Props $boot $now
Expect-State 'v10 0.1.0.61 package accepted on MDUA' 'AwdlRadioListening' $decodedR61

$v10R62Props = New-Fixture -V10
$v10R62Props.DriverVersion = '0.1.0.62'
$decodedR62 = Resolve-ProbeSample $v10R62Props $boot $now
Expect-State 'v10 0.1.0.62 package accepted on MDUA' 'AwdlRadioListening' $decodedR62

$v10R63Props = New-Fixture -V10
$v10R63Props.DriverVersion = '0.1.0.63'
$decodedR63 = Resolve-ProbeSample $v10R63Props $boot $now
Expect-State 'v10 0.1.0.63 package accepted on MDUA' 'AwdlRadioListening' $decodedR63

$v10R64Props = New-Fixture -V10
$v10R64Props.DriverVersion = '0.1.0.64'
$decodedR64 = Resolve-ProbeSample $v10R64Props $boot $now
Expect-State 'v10 0.1.0.64 package accepted on MDUA' 'AwdlRadioListening' $decodedR64

$v10R65Props = New-Fixture -V10
$v10R65Props.DriverVersion = '0.1.0.65'
$decodedR65 = Resolve-ProbeSample $v10R65Props $boot $now
Expect-State 'v10 0.1.0.65 package accepted on MDUA' 'AwdlRadioListening' $decodedR65

$v10R66Props = New-Fixture -V10
$v10R66Props.DriverVersion = '0.1.0.66'
$decodedR66 = Resolve-ProbeSample $v10R66Props $boot $now
Expect-State 'v10 0.1.0.66 package accepted on MDUA' 'AwdlRadioListening' $decodedR66

$v10R67Props = New-Fixture -V10
$v10R67Props.DriverVersion = '0.1.0.67'
$decodedR67 = Resolve-ProbeSample $v10R67Props $boot $now
Expect-State 'v10 0.1.0.67 package accepted on MDUA' 'AwdlRadioListening' $decodedR67
# R3 P3: Verify 16-bit PlatformMccRaw width ambiguity on 0xFFFF vs exact 16-bit codes (e.g. AP 0x4150)
$v10FfffProps = New-Fixture -V10
$v10FfffProps.DriverVersion = '0.1.0.50'
[BitConverter]::GetBytes([uint16]0xFFFF).CopyTo($v10FfffProps.Record.Data, 374)
[BitConverter]::GetBytes([uint16]0x434E).CopyTo($v10FfffProps.Record.Data, 162)
$decodedFfff = Resolve-ProbeSample $v10FfffProps $boot $now
Expect-State 'v10 0xFFFF sentinel preserves 16-bit width ambiguity' 'AwdlRadioListening' $decodedFfff
if ($decodedFfff.FirmwareRadio.Diagnostics.PlatformMccRaw -cne '0xFFFF' -or
    $decodedFfff.FirmwareRadio.Diagnostics.PlatformMccRaw32WidthStatus -cne 'UnknownOrOverflowSentinel16Bit' -or
    $null -ne $decodedFfff.FirmwareRadio.Diagnostics.PlatformMccRaw32OutOf16BitRange -or
    $decodedFfff.FirmwareRadio.Init.VerifiedDeviceEffectiveDomain -cne 'CN') {
    throw 'MDUA v10 0xFFFF must report UnknownOrOverflowSentinel16Bit with null PlatformMccRaw32OutOf16BitRange and decode VerifiedDeviceEffectiveDomain.'
}
$checks++
$v10ApProps = New-Fixture -V10
$v10ApProps.DriverVersion = '0.1.0.50'
$v10ApProps.Record.Data[371] = 4 # Invalid
[BitConverter]::GetBytes([uint16]0x4150).CopyTo($v10ApProps.Record.Data, 374)
$decodedAp = Resolve-ProbeSample $v10ApProps $boot $now
Expect-State 'v10 0x4150 AP fits in 16 bits and remains untrusted' 'AwdlRadioListening' $decodedAp
if ($decodedAp.FirmwareRadio.Diagnostics.PlatformMccRaw -cne '0x4150' -or
    $decodedAp.FirmwareRadio.Diagnostics.PlatformMcc -cne 'AP' -or
    $decodedAp.FirmwareRadio.Diagnostics.PlatformMccRaw32WidthStatus -cne 'FitsIn16Bits' -or
    $decodedAp.FirmwareRadio.Diagnostics.PlatformMccRaw32OutOf16BitRange -ne $false -or
    $decodedAp.FirmwareRadio.Diagnostics.PlatformMccCodeTableClass -cne 'UnassignedOrReservedAlpha2' -or
    $decodedAp.FirmwareRadio.Diagnostics.PlatformMccSourceTrusted -ne $false -or
    $null -ne $decodedAp.FirmwareRadio.Diagnostics.PlatformBiosCandidateDomain -or
    $decodedAp.FirmwareRadio.Init.VerifiedDeviceEffectiveDomain -cne '') {
    throw 'MDUA v10 0x4150 AP diagnostics mismatch.'
}
$checks++
$v10BootThenCleanStop = New-Fixture -V10
$v10BootThenCleanStop.DriverVersion = '0.1.0.17'
[BitConverter]::GetBytes([uint32]3).CopyTo($v10BootThenCleanStop.Record.Data, 32) # AweStagingFailed
[BitConverter]::GetBytes([Convert]::ToUInt32('C00000A0', 16)).CopyTo($v10BootThenCleanStop.Record.Data, 36)
[Array]::Clear($v10BootThenCleanStop.Record.Data, 40, 32) # Pre-ALIVE boot failure has no ALIVE notification
[BitConverter]::GetBytes([uint32]0).CopyTo($v10BootThenCleanStop.Record.Data, 72) # NotRun
[BitConverter]::GetBytes([uint32]0).CopyTo($v10BootThenCleanStop.Record.Data, 184) # MappedAwePages = 0
[BitConverter]::GetBytes([uint32]0).CopyTo($v10BootThenCleanStop.Record.Data, 208) # Inactive
$v10BootThenCleanStop.Record.Data[370] = 1 # DeviceStopped = true
[BitConverter]::GetBytes([uint32]0).CopyTo($v10BootThenCleanStop.Record.Data, 380) # StopCleanupStatus = 0
[BitConverter]::GetBytes([uint32]0).CopyTo($v10BootThenCleanStop.Record.Data, 384) # UnreleasedAwePages = 0
$decodedBootStop = Resolve-ProbeSample $v10BootThenCleanStop $boot $now
Expect-State 'v10 boot failure followed by clean STOP preserves FirmwareBootFailed and StopOutcome' 'FirmwareBootFailed' $decodedBootStop
if (-not $decodedBootStop.FirmwareRadio.StopOutcome.CleanlyStopped -or
    $decodedBootStop.FirmwareRadio.Diagnostics.UnreleasedAwePages -ne 0 -or
    $decodedBootStop.FirmwareStage -cne 'AweStagingFailed' -or
    $decodedBootStop.FirmwareNtStatus -cne '0xC00000A0') {
    throw 'MDUA v10 post-boot-failure clean stop did not expose StopOutcome.CleanlyStopped or FirmwareStage/FirmwareNtStatus.'
}
$v10R18ResumedD0 = New-Fixture -V10
$v10R18ResumedD0.DriverVersion = '0.1.0.18'
[Array]::Clear($v10R18ResumedD0.Record.Data, 32, 356)
[BitConverter]::GetBytes([Convert]::ToUInt32('C00000A0', 16)).CopyTo($v10R18ResumedD0.Record.Data, 380)
[BitConverter]::GetBytes([uint32]86016).CopyTo($v10R18ResumedD0.Record.Data, 384)
$decodedResumedD0 = Resolve-ProbeSample $v10R18ResumedD0 $boot $now
Expect-State 'v10 0.1.0.18 D0 reentry with 86016 unreleased pages reports AwdlRadioCleanupFailed' 'AwdlRadioCleanupFailed' $decodedResumedD0
if ($decodedResumedD0.FirmwareRadio.Diagnostics.UnreleasedAwePages -ne 86016 -or
    $decodedResumedD0.FirmwareStage -cne 'ReadyForBootRequest') {
    throw 'MDUA v10 D0 reentry with unreleased pages did not expose 86016 pages or ReadyForBootRequest stage.'
}
Test-Fixture 'v10 wrong package version rejected' 'InvalidSample' -V10 { param($p) $p.DriverVersion = '0.1.0.15' }
Test-Fixture 'v10 truncated at v9 length rejected' 'InvalidSample' -V10 { param($p) $p.Record.Data = [byte[]]$p.Record.Data[0..383] }

# Supply a fake PnP inventory and observations for the second-read race. Use a
# current UTC sample because the public entry point intentionally reads the clock.
function Test-SecondRead($Label, $Expected, [scriptblock]$Change, [scriptblock]$ChangeFirst = {}, [switch]$V2, [switch]$V3, [switch]$V4, [switch]$V5, [switch]$V6) {
    $now = [datetime]::UtcNow
    $boot = $now.AddHours(-3)
    $arrival = $now.AddMinutes(-10)
    $readTime = $now.AddMinutes(-1)
    $snapshots = [Collections.Queue]::new()
    $first = New-Fixture -V2:$V2 -V3:$V3 -V4:$V4 -V5:$V5 -V6:$V6
    & $ChangeFirst $first
    $snapshots.Enqueue($first)
    $second = New-Fixture -V2:$V2 -V3:$V3 -V4:$V4 -V5:$V5 -V6:$V6
    & $Change $second
    $snapshots.Enqueue($second)
    function Get-PnpDevice { [pscustomobject]@{ InstanceId = "$ProbeHardwareId\TEST" } }
    function Get-CimInstance { [pscustomobject]@{ LastBootUpTime = $boot } }
    function Read-ProbeProperties { $snapshots.Dequeue() }
    Expect-State $Label $Expected (Get-MarcoUserRadioProbe)
    if ($snapshots.Count -ne 0) { throw "$Label did not repeat the PnP read." }
}
Test-SecondRead 'stable observation' 'HardwareIdentityRead' {}
$setIntel = { param($p) $p.Service = 'Netwtw14'; $p.DriverProvider = 'Intel'; $p.OriginalInf = 'netwtw08.inf' }
Test-SecondRead 'rebind during read' 'SampleChanged' $setIntel
Test-SecondRead 'stable Intel ownership' 'IntelDriverActive' $setIntel $setIntel
Test-SecondRead 'Intel rebind to UMDF during read' 'SampleChanged' {} $setIntel
Test-SecondRead 'new published package' 'SampleChanged' { param($p) $p.DriverInfPath = 'oem8.inf' }
Test-SecondRead 'new arrival' 'SampleChanged' { param($p) $p.LastArrivalDate = $arrival.AddSeconds(1) }
Test-SecondRead 'new sample' 'SampleChanged' { param($p) $p.Record.Data[8]++ }
Test-SecondRead 'stable v2 observation' 'HardwareIdentityRead' -V2 {}
Test-SecondRead 'changed v2 flags' 'SampleChanged' -V2 { param($p) $p.Record.Data[24]++ }
Test-SecondRead 'changed v2 resource count' 'SampleChanged' -V2 { param($p) $p.Record.Data[28]++ }
Test-SecondRead 'v1 to v2 during read' 'SampleChanged' { param($p) $p.Record = (New-Fixture -V2).Record }
Test-SecondRead 'stable v3 record' 'HardwareIdentityRead' -V3 {}
Test-SecondRead 'changed v3 reason' 'SampleChanged' -V3 { param($p) Set-ColdFields $p 0x1ff 0 9 }
Test-SecondRead 'v2 to v3 during read' 'SampleChanged' -V2 { param($p) $p.Record = (New-Fixture -V3).Record }
Test-SecondRead 'stable v4 record' 'HardwareIdentityRead' -V4 {}
Test-SecondRead 'v4 reset flags changed' 'SampleChanged' -V4 {
    param($p) Set-ColdFields $p 0 11 0; $p.Record.Data[44]=0x22
} { param($p) Set-ColdFields $p 0 11 0; $p.Record.Data[44]=0x21 }
Test-SecondRead 'v3 to v4 during read' 'SampleChanged' -V3 { param($p) $p.Record = (New-Fixture -V4).Record }
Test-SecondRead 'stable v5 buffer observation' 'HardwareIdentityRead' -V5 {}
Test-SecondRead 'v4 to same length v5' 'SampleChanged' -V4 { param($p) $p.Record = (New-Fixture -V5).Record }
Test-SecondRead 'buffer status changed between reads' 'SampleChanged' -V5 {
    param($p) $p.Record.Data[36]=2; $p.Record.Data[43]=0xc0; [Array]::Clear($p.Record.Data,44,4)
}
Test-SecondRead 'stable v6 package and record' 'HostFirmwareStaged' -V6 {}
Test-SecondRead 'v6 record changed while bound' 'SampleChanged' -V6 { param($p) $p.Record.Data[24] = 4 }
Test-SecondRead 'v6 changed published INF' 'SampleChanged' -V6 { param($p) $p.DriverInfPath = 'oem8.inf' }
Test-SecondRead 'v6 package released firmware' 'SampleChanged' -V6 { param($p) $p.Remove('Record') }
Test-SecondRead 'v6 package rebound to Intel' 'SampleChanged' -V6 {
    param($p) $p.Service = 'Netwtw14'; $p.DriverProvider = 'Intel'; $p.OriginalInf = 'netwtw08.inf'
}

function Test-BufferFrameworkEvents {
    $instance = "$ProbeHardwareId\TEST"
    $pdo = '\Device\00000123'
    function New-FrameworkEvent($Id, $DeviceName, $Utc, $Directive) {
        $name = [Security.SecurityElement]::Escape($DeviceName)
        $payload = "<Data Name='DeviceName'>$name</Data>"
        if ($Directive) { $payload += "<Data Name='InfDirective'>$Directive</Data>" }
        $e = [pscustomobject]@{
            Id=$Id; RecordId=22; ProviderName='Microsoft-Windows-DriverFrameworks-UserMode'; LogName='System'
            TimeCreated=$Utc; Xml="<Event><EventData>$payload</EventData></Event>"
        }
        $e | Add-Member -MemberType ScriptMethod -Name ToXml -Value { $this.Xml }
        $e
    }
    function Get-WinEvent($LogName, $FilterXPath) {
        $interval = "TimeCreated[@SystemTime >= '$($arrival.ToString('o'))' and @SystemTime <= '$($now.ToString('o'))']"
        if ($LogName -ne 'System' -or !$FilterXPath.Contains($interval) -or
            !$FilterXPath.Contains("Provider[@Name='Microsoft-Windows-DriverFrameworks-UserMode']") -or
            !$FilterXPath.Contains('(EventID=10117 or EventID=10121 or EventID=10122 or EventID=10123 or EventID=10124 or EventID=10125)')) { throw 'Wrong UTC event query.' }
        New-FrameworkEvent 10122 $instance $readTime 'FixtureDirective'
        foreach ($id in 10123..10125) { New-FrameworkEvent $id $pdo $readTime $null }
        New-FrameworkEvent 10122 ($instance + 'OTHER') $readTime 'Unrelated'
        New-FrameworkEvent 10122 $instance ($arrival.AddSeconds(-1)) 'Stale'
        New-FrameworkEvent 10125 $pdo ($now.AddSeconds(1)) $null
        New-FrameworkEvent 10126 $instance $readTime $null
        $other = New-FrameworkEvent 10123 $instance $readTime $null
        $other.ProviderName = 'Other'
        $other
        foreach ($service in 'Other','MarcoDropAx101Identity') {
            $ev = New-FrameworkEvent 10117 $null $readTime $null
            $ev.Xml = "<Event><EventData><Data Name='ServiceName'>$service</Data><Data Name='ActualFuntionTableCount'>287</Data><Data Name='ExpectedFuntionTableCount'>287</Data></EventData></Event>"
            $ev
        }
        foreach ($driver in 'Unrelated.dll','MarcoDropAx101Identity.dll') {
            $ev = New-FrameworkEvent 10121 $null $readTime $null
            $ev.Xml = "<Event><UserData><UMDFVerifierFailure xmlns='http://www.microsoft.com/DriverFrameworks/UserMode/Event'><Driver>$driver</Driver><Location>file.cpp:261(ReportDdiFunctionCountMismatch)</Location><ErrorNumber>0x501000600000000</ErrorNumber><UMDFVersion>2.35.0</UMDFVersion></UMDFVerifierFailure></UserData></Event>"
            $ev
        }
    }
    $observed = @(Read-ProbeBufferFrameworkEvents $instance $pdo ($arrival.ToLocalTime()) ($now.ToLocalTime()))
    if ($observed.Count -ne 6 -or $observed[0].DeviceName -ne $instance -or
        $observed[0].InfDirective -ne 'FixtureDirective' -or $observed[3].DeviceName -ne $pdo -or
        $null -ne $observed[3].InfDirective -or
        $observed[0].MatchedBy -ne 'DeviceInstanceId' -or $observed[3].MatchedBy -ne 'DevicePdoName' -or
        ($observed[0..3].Category -ne 'DmaPrerequisite').Count -or
        ($observed[0..3].Reason -join ',') -cne 'MissingInfDirective,WindowsVersionDoesNotSupportUmdfDma,DmaRemappingOrIommuSupportMissing,DeviceResetCapabilityMissing') {
        throw 'Framework event source, time, device, directive or reason mismatch.'
    }
    $script:checks++
    if (($observed[4..5].Category -ne 'FrameworkBinding').Count -or $observed[4].MatchedBy -ne 'ServiceName' -or
        $observed[4].Fields.ActualFuntionTableCount -cne '287' -or $observed[4].Fields.ExpectedFuntionTableCount -cne '287' -or
        $observed[5].MatchedBy -ne 'Driver' -or $observed[5].Reason -ne 'UmdfDdiFunctionTableCompatibilityFailure' -or
        $observed[5].Fields.ErrorNumber -cne '0x501000600000000' -or $observed[5].Fields.UMDFVersion -cne '2.35.0') {
        throw 'Framework binding report lost its source, original fields or classification.'
    }
    $script:checks++
}
Test-BufferFrameworkEvents
function Test-TrialSelection($DriverVersion, $Apply, $ColdClock, $BufferCapability, $Expected) {
    try { $record = Get-ProbeTrialRecordVersion $DriverVersion $Apply $ColdClock $BufferCapability }
    catch {
        if ($Expected) { throw }
        $script:checks++
        return
    }
    if (!$Expected -or $record -ne $Expected) { throw "Incorrect trial mode for $DriverVersion." }
    $script:checks++
}
Test-TrialSelection '0.1.0.3' $true $false $false 1
Test-TrialSelection '0.1.0.4' $true $false $false 2
Test-TrialSelection '0.1.0.5' $false $false $false 3
Test-TrialSelection '0.1.0.6' $true $true $false 4
Test-TrialSelection '0.1.0.6' $false $true $false $null
Test-TrialSelection '0.1.0.6' $true $false $true $null
foreach ($release in '0.1.0.7','0.1.0.8') {
    Test-TrialSelection $release $false $false $true 5
    Test-TrialSelection $release $true $false $true 5
    Test-TrialSelection $release $false $false $false $null
    Test-TrialSelection $release $true $false $false $null
    Test-TrialSelection $release $true $true $false $null
    Test-TrialSelection $release $true $true $true $null
}
foreach ($apply in $true,$false) {
    foreach ($clock in $true,$false) {
        foreach ($buffer in $true,$false) { Test-TrialSelection '0.1.0.9' $apply $clock $buffer $null }
    }
}
Write-Output "Passed $checks UMDF identity observer checks."
