$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Read-Identity.ps1')

$boot = [datetime]::UtcNow.Date.AddDays(-2)
$arrival = $boot.AddHours(1)
$now = $boot.AddHours(2)
$issued = $arrival.AddMinutes(30)
$id = $Ax101HardwareId + '\fixture'
$infTemplate = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../../drivers/ax101/MarcoDropAx101.inf.in') -Raw
if ($infTemplate -notmatch '(?m)^Provider=%Provider%\s*$' -or
    $infTemplate -notmatch '(?m)^Provider="([^"]+)"\s*$') { throw 'Missing driver provider in INF template.' }
$installedProvider = $Matches[1]
if ($installedProvider -cne $Ax101DriverProvider) { throw 'PnP reader provider differs from the INF provider.' }

function New-TestProperty($Type, $Data) {
    [pscustomobject]@{ Type = $Type; Data = $Data }
}
function New-TestRecord([datetime]$Date, [uint32]$Mac = 0x371, [uint32]$Rf = 0x10c100,
                        [uint32]$Stage = 2, [uint32]$Status = 0, [datetime]$Observed = $Date,
                        [ValidateSet(2,3,4)][uint32]$Format = 2) {
    $length = switch ($Format) { 2 { 40 } 3 { 72 } 4 { 96 } }
    $bytes = New-Object byte[] $length
    [Text.Encoding]::ASCII.GetBytes("MDA$Format").CopyTo($bytes, 0)
    [BitConverter]::GetBytes($Format).CopyTo($bytes, 4)
    [BitConverter]::GetBytes($Mac).CopyTo($bytes, 8)
    [BitConverter]::GetBytes($Rf).CopyTo($bytes, 12)
    [BitConverter]::GetBytes($Date.ToFileTimeUtc()).CopyTo($bytes, 16)
    [BitConverter]::GetBytes($Observed.ToFileTimeUtc()).CopyTo($bytes, 24)
    [BitConverter]::GetBytes($Stage).CopyTo($bytes, 32)
    [BitConverter]::GetBytes($Status).CopyTo($bytes, 36)
    return ,$bytes
}
function New-TestAlive([uint32]$Format = 3) {
    $bytes = New-TestRecord $issued 0x430 0x10c000 -Stage 11 -Format $Format
    [BitConverter]::GetBytes([uint32]6).CopyTo($bytes, 40)
    [BitConverter]::GetBytes([uint16]0xcafe).CopyTo($bytes, 44)
    [BitConverter]::GetBytes([uint16]3).CopyTo($bytes, 46)
    for ($i = 0; $i -lt 6; $i++) {
        [BitConverter]::GetBytes([uint32](20 + $i)).CopyTo($bytes, 48 + 4 * $i)
    }
    return ,$bytes
}
function New-TestRadio([uint32]$Code, [uint32]$NtStatus, [uint32]$Version = 0,
                       [uint32]$Channels = 0, [uint32]$Tx = 0, [uint32]$Rx = 0) {
    $bytes = New-TestAlive 4
    $fields = @($Code, $NtStatus, $Version, $Channels, $Tx, $Rx)
    for ($i = 0; $i -lt $fields.Length; $i++) {
        [BitConverter]::GetBytes([uint32]$fields[$i]).CopyTo($bytes, 72 + 4 * $i)
    }
    return ,$bytes
}
function New-TestProperties {
    return @{
        DEVPKEY_Device_HardwareIds = New-TestProperty 'StringList' @($Ax101HardwareId)
        DEVPKEY_Device_Service = New-TestProperty 'String' 'MarcoDropAx101'
        DEVPKEY_Device_DriverProvider = New-TestProperty 'String' $installedProvider
        DEVPKEY_Device_DevNodeStatus = New-TestProperty 'UInt32' 8
        DEVPKEY_Device_ProblemCode = New-TestProperty 'UInt32' 0
        DEVPKEY_Device_LastArrivalDate = New-TestProperty 'FileTime' $arrival
        $Ax101RecordKey = New-TestProperty 'Binary' (New-TestRecord $issued)
    }
}
function Assert-State($Props, $Expected, $Instance = $id) {
    $result = Resolve-Ax101Identity $Instance $Props $boot $now
    if ($result.State -ne $Expected) { throw "Expected $Expected, received $($result.State)." }
    if ($Expected -ne 'HardwareIdentityRead' -and ($result.MacHwRevision -or $result.RfId -or $result.SampledAtUtc -or
        $result.FirmwareObservedAtUtc -or $result.FirmwareImageState -or $result.FirmwareNtStatus -or
        $result.FirmwareAlive -or $result.RadioInitialization)) {
        throw 'An unverified sample leaked hardware values.'
    }
    return $result
}

$props = New-TestProperties
$valid = Assert-State $props 'HardwareIdentityRead'
if ($valid.MacHwRevision -cne '0x00000371' -or $valid.RfId -cne '0x0010C100' -or
    $valid.SampledAtUtc -ne $issued.ToString('o') -or $valid.FirmwareObservedAtUtc -ne $issued.ToString('o') -or
    $valid.FirmwareImageState -ne 'ValidatedImageLayout' -or $valid.FirmwareNtStatus -ne '0x00000000' -or $valid.RadioInitialization) {
    throw 'Identity fields or firmware state were decoded incorrectly.'
}
# An obsolete second property claiming success can never override a new observation.
$oldImageKey = '{0184E21E-2431-4142-885B-289E7E86F2AD} 3'
$props[$oldImageKey] = New-TestProperty 'UInt32' ([uint32]2)
foreach ($case in @(@(1, 0x103, 'Pending'), @(3, 0xC0000034L, 'FileMissing'), @(3, 0xC000000FL, 'FileMissing'),
                    @(4, 0xC0000001L, 'ReadFailed'), @(5, 0xC000007BL, 'Rejected'),
                    @(6, 0, 'HostBootBuffersPrepared'), @(7, 0xC000009AL, 'BufferPreparationFailed'))) {
    $observed = $issued.AddMilliseconds(400)
    $props[$Ax101RecordKey].Data = New-TestRecord $issued -Stage $case[0] -Status $case[1] -Observed $observed
    $result = Assert-State $props 'HardwareIdentityRead'
    if ($result.FirmwareImageState -ne $case[2] -or $result.FirmwareNtStatus -ne ('0x{0:X8}' -f $case[1]) -or
        $result.FirmwareObservedAtUtc -ne $observed.ToString('o')) {
        throw 'The single-record firmware state or timestamp was decoded incorrectly.'
    }
}
foreach ($case in @(@(0,0), @(8,0), @(1,0), @(2,0x103), @(3,0xC0000022L), @(4,0), @(5,0), @(6,0xC000009AL), @(7,0))) {
    $props[$Ax101RecordKey].Data = New-TestRecord $issued -Stage $case[0] -Status $case[1]
    $null = Assert-State $props 'InvalidSample'
}
foreach ($case in @(@(1, 0x103, 'Pending'), @(8, 0xC000009AL, 'BootResourcesUnavailable'),
                    @(9, 0xC0000185L, 'DeviceStartFailed'), @(10, 0xC00000B5L, 'AliveTimedOut'),
                    @(12, 0xC0000186L, 'ReceiveFailed'), @(13, 0xC0000185L, 'DeviceStopUnconfirmed'))) {
    $props[$Ax101RecordKey].Data = New-TestRecord $issued -Stage $case[0] -Status $case[1] -Format 3
    $r = Assert-State $props 'HardwareIdentityRead'
    if ($r.FirmwareImageState -ne $case[2] -or $null -ne $r.FirmwareAlive) { throw 'Incorrect v3 stage.' }
    $props[$Ax101RecordKey].Data[71] = 1
    $null = Assert-State $props 'InvalidSample'
    if ($case[0] -ge 8) {
        $props[$Ax101RecordKey].Data = New-TestRecord $issued -Stage $case[0] -Status $case[1]
        $null = Assert-State $props 'InvalidSample'
    }
}
foreach ($stage in 8,9,10,12,13) {
    $props[$Ax101RecordKey].Data = New-TestRecord $issued -Stage $stage -Status 0 -Format 3
    $null = Assert-State $props 'InvalidSample'
}
$props[$Ax101RecordKey].Data = New-TestRecord $issued -Stage 10 -Status 0xC0000001L -Format 3
$null = Assert-State $props 'InvalidSample'
$props[$Ax101RecordKey].Data = New-TestAlive
$v3 = Assert-State $props 'HardwareIdentityRead'
if ($null -ne $v3.RadioInitialization) { throw 'Legacy firmware report claimed radio initialization.' }
$report = $v3.FirmwareAlive
if ($report.NotificationVersion -ne 6 -or $report.Status -cne '0xCAFE' -or $report.Flags -cne '0x0003' -or
    $report.UmacMajor -ne 20 -or $report.UmacMinor -ne 21 -or ($report.LmacMajor -join ',') -ne '22,23' -or
    ($report.LmacMinor -join ',') -ne '24,25') { throw 'Incorrect version or ALIVE ABI field offsets.' }
foreach ($offset in 0,3,4,8,12,36,40,44) {
    $props[$Ax101RecordKey].Data = New-TestAlive
    $props[$Ax101RecordKey].Data[$offset] = $props[$Ax101RecordKey].Data[$offset] -bxor 1
    $null = Assert-State $props 'InvalidSample'
}
$props[$Ax101RecordKey].Data = [byte[]]( (New-TestAlive)[0..39] )
$null = Assert-State $props 'InvalidSample'
$props[$Ax101RecordKey].Data = New-TestAlive
$props.DEVPKEY_Device_DriverProvider.Data = 'Other'
$null = Assert-State $props 'InvalidSample'
$props = New-TestProperties
$props[$Ax101RecordKey].Data = New-TestRecord $issued -Format 4
if ((Assert-State $props 'HardwareIdentityRead').RadioInitialization.State -ne 'NotAttempted') {
    throw 'The pre-ALIVE v4 stage was decoded incorrectly.'
}
foreach ($offset in 40,71,72,76,80,84,88,92,95) {
    $props[$Ax101RecordKey].Data = New-TestRecord $issued -Format 4
    $props[$Ax101RecordKey].Data[$offset] = 1
    $null = Assert-State $props 'InvalidSample'
}
foreach ($case in @(@(1,0xC00000BBL,'NeedsPlatformNvm'), @(2,0xC0000185L,'Failed'))) {
    $props[$Ax101RecordKey].Data = New-TestRadio $case[0] $case[1]
    $v4 = Assert-State $props 'HardwareIdentityRead'
    if ($v4.FirmwareAlive.Status -ne '0xCAFE' -or $v4.RadioInitialization.State -ne $case[2] -or
        $v4.RadioInitialization.NtStatus -ne ('0x{0:X8}' -f $case[1]) -or
        $null -ne $v4.RadioInitialization.NvmVersion) { throw 'Incorrect v4 radio failure evidence.' }
}
foreach ($values in @(@(3,0,0,1,1,1), @(3,0,65535,110,7,7), @(3,0,37,16,2,5))) {
    $props[$Ax101RecordKey].Data = New-TestRadio @values
    $v4 = (Assert-State $props 'HardwareIdentityRead').RadioInitialization
    if ($v4.State -ne 'OnboardNvmRead' -or $v4.NtStatus -ne '0x00000000' -or $v4.NvmVersion -ne $values[2] -or
        $v4.ChannelCount -ne $values[3] -or $v4.TxChainMask -ne $values[4] -or $v4.RxChainMask -ne $values[5]) {
        throw 'Incorrect v4 NVM field offsets or bounds.'
    }
}
foreach ($values in @(@(0,0), @(1,0), @(1,0xC0000001L), @(2,0), @(2,1), @(4,0),
                       @(3,1,1,1,1,1), @(3,0,65536,1,1,1), @(3,0,1,0,1,1), @(3,0,1,111,1,1),
                       @(3,0,1,1,0,1), @(3,0,1,1,8,1), @(3,0,1,1,1,0), @(3,0,1,1,1,8),
                       @(1,0xC00000BBL,1), @(2,0xC0000001L,0,0,0,1))) {
    $props[$Ax101RecordKey].Data = New-TestRadio @values
    $null = Assert-State $props 'InvalidSample'
}
foreach ($offset in 3,4,8,12,36,40,44) {
    $props[$Ax101RecordKey].Data = New-TestRadio 3 0 65535 110 7 7
    $props[$Ax101RecordKey].Data[$offset] = $props[$Ax101RecordKey].Data[$offset] -bxor 1
    $null = Assert-State $props 'InvalidSample'
}
$props = New-TestProperties
$props.Remove($Ax101RecordKey)
$null = Assert-State $props 'NoIdentitySample'
$oldBytes = New-Object byte[] 24
[Text.Encoding]::ASCII.GetBytes('MDA1').CopyTo($oldBytes, 0)
[BitConverter]::GetBytes([uint32]1).CopyTo($oldBytes, 4)
$props[$Ax101RecordKey] = New-TestProperty 'Binary' $oldBytes
$null = Assert-State $props 'InvalidSample'
$props = New-TestProperties
$null = Assert-State $props 'HardwareMismatch' ($id.Replace('02448086', '00948086'))
$props.DEVPKEY_Device_HardwareIds.Data = @($Ax101HardwareId.Replace('REV_11', 'REV_10'))
$null = Assert-State $props 'HardwareMismatch'
$props = New-TestProperties
$props.DEVPKEY_Device_Service.Data = 'Netwtw14'
$props.DEVPKEY_Device_DriverProvider.Data = 'Intel'
$null = Assert-State $props 'IntelDriverActive'
$props.DEVPKEY_Device_DriverProvider.Data = 'Unrecognized provider'
$null = Assert-State $props 'OtherDriverActive'
$props = New-TestProperties
$props.DEVPKEY_Device_DevNodeStatus.Data = 0
$null = Assert-State $props 'DeviceNotStarted'
$props.DEVPKEY_Device_DevNodeStatus.Data = 8
$props.DEVPKEY_Device_ProblemCode.Data = 10
$null = Assert-State $props 'DeviceNotStarted'
$props = New-TestProperties
$props.Remove($Ax101RecordKey)
$null = Assert-State $props 'NoIdentitySample'
$props[$Ax101RecordKey] = New-TestProperty 'Empty' $null
$null = Assert-State $props 'NoIdentitySample'
$props[$Ax101RecordKey] = New-TestProperty 'String' 'MDA1'
$null = Assert-State $props 'InvalidSample'
$props[$Ax101RecordKey] = New-TestProperty 'Binary' ([byte[]]@(77, 68))
$null = Assert-State $props 'InvalidSample'
foreach ($offset in @(0, 4)) {
    $props = New-TestProperties
    $props[$Ax101RecordKey].Data[$offset] = 5
    $null = Assert-State $props 'InvalidSample'
}
foreach ($sentinel in @(0, [uint32]::MaxValue)) {
    $props[$Ax101RecordKey] = New-TestProperty 'Binary' (New-TestRecord $issued $sentinel 0x10c100)
    $null = Assert-State $props 'InvalidSample'
    $props[$Ax101RecordKey].Data = New-TestRecord $issued 0x371 $sentinel
    $null = Assert-State $props 'InvalidSample'
}
$props = New-TestProperties
$props[$Ax101RecordKey].Data = New-TestRecord $issued 0x430 0x10c100
$null = Assert-State $props 'HardwareIdentityRead'
foreach ($pair in @(@(0x980, 0x10c100), @(0x430, 0x10d100), @(0x430, 0x1010c100))) {
    $props[$Ax101RecordKey].Data = New-TestRecord $issued $pair[0] $pair[1]
    $null = Assert-State $props 'InvalidSample'
}
$props = New-TestProperties
foreach ($stale in @($arrival.AddSeconds(-1), $boot.AddMinutes(-1), $now.AddSeconds(1))) {
    $props[$Ax101RecordKey].Data = New-TestRecord $stale
    $null = Assert-State $props 'UnverifiedSampleTime'
}
foreach ($badTime in @($issued.AddTicks(-1), $now.AddTicks(1))) {
    $props[$Ax101RecordKey].Data = New-TestRecord $issued -Observed $badTime
    $null = Assert-State $props 'UnverifiedSampleTime'
}
$props = New-TestProperties
$props.Remove('DEVPKEY_Device_LastArrivalDate')
$null = Assert-State $props 'UnverifiedSampleTime'

# Mock the OS for enumeration and lifetime changes, using the normal entry point.
function Get-PnpDevice { param([switch]$PresentOnly, $InstanceId, $ErrorAction); $script:fakeDevices }
function Get-CimInstance { param($ClassName, $Property, $ErrorAction); [pscustomobject]@{LastBootUpTime = $boot} }
function Read-Ax101Properties($InstanceId) { $script:reads++; return $script:fakeProperties.Dequeue() }
$fakeDevices = @()
if ((Get-Ax101Identity).State -ne 'NotPresent') { throw 'An absent card was accepted.' }
$fakeDevices = @([pscustomobject]@{InstanceId = $id}) * 2
if ((Get-Ax101Identity).State -ne 'AmbiguousTarget') { throw 'Ambiguous cards were accepted.' }
$fakeDevices = @([pscustomobject]@{InstanceId = $id})
$fakeProperties = New-Object System.Collections.Queue
$reads = 0
$fakeProperties.Enqueue((New-TestProperties))
$other = New-TestProperties
$other[$Ax101RecordKey].Data = New-TestRecord ($issued.AddSeconds(1))
$fakeProperties.Enqueue($other)
if ((Get-Ax101Identity).State -ne 'SampleChanged' -or $reads -ne 2) { throw 'A changing device was accepted.' }
$fakeProperties.Enqueue((New-TestProperties))
$fakeProperties.Enqueue((New-TestProperties))
$confirmed = Get-Ax101Identity
if ($confirmed.State -ne 'HardwareIdentityRead' -or $confirmed.FirmwareImageState -ne 'ValidatedImageLayout') {
    throw 'A stable current sample with stage 2 was rejected.'
}
$fakeProperties.Enqueue((New-TestProperties))
$changedStage = New-TestProperties
$changedStage[$Ax101RecordKey].Data = New-TestRecord $issued -Stage 1 -Status 0x103
$fakeProperties.Enqueue($changedStage)
$transition = Get-Ax101Identity
if ($transition.State -ne 'SampleChanged' -or $null -ne $transition.FirmwareImageState) { throw 'A changing firmware stage was accepted.' }
$early = New-TestProperties
$early[$Ax101RecordKey].Data = New-TestRecord $issued -Stage 4 -Status 0xC0000001L
$late = New-TestProperties
$late[$Ax101RecordKey].Data = New-TestRecord $issued -Stage 4 -Status 0xC0000022L
$fakeProperties.Enqueue($early)
$fakeProperties.Enqueue($late)
if ((Get-Ax101Identity).State -ne 'SampleChanged') { throw 'A changing NTSTATUS was accepted.' }
foreach ($offset in 46,48,52,56,60,64,68) {
    $early = New-TestProperties
    $early[$Ax101RecordKey].Data = New-TestAlive
    $late = New-TestProperties
    $late[$Ax101RecordKey].Data = New-TestAlive
    $late[$Ax101RecordKey].Data[$offset] = $late[$Ax101RecordKey].Data[$offset] -bxor 1
    $fakeProperties.Enqueue($early)
    $fakeProperties.Enqueue($late)
    $result = Get-Ax101Identity
    if ($result.State -ne 'SampleChanged' -or $result.FirmwareAlive) { throw 'Changing ALIVE evidence was accepted.' }
}
$verified = New-TestProperties
$verified[$Ax101RecordKey].Data = New-TestAlive
$fakeProperties.Enqueue($verified)
$fakeProperties.Enqueue($verified)
$stable = Get-Ax101Identity
if ($stable.FirmwareImageState -ne 'FirmwareAliveReceived' -or $null -eq $stable.FirmwareAlive) {
    throw 'Stable v3 ALIVE evidence was rejected.'
}
foreach ($values in @(@(1,0xC00000BBL), @(3,0,21,4,3,5), @(3,0,20,5,3,5), @(3,0,20,4,1,5), @(3,0,20,4,3,7))) {
    $early = New-TestProperties
    $early[$Ax101RecordKey].Data = New-TestRadio 3 0 20 4 3 5
    $late = New-TestProperties
    $late[$Ax101RecordKey].Data = New-TestRadio @values
    $fakeProperties.Enqueue($early)
    $fakeProperties.Enqueue($late)
    $result = Get-Ax101Identity
    if ($result.State -ne 'SampleChanged' -or $result.RadioInitialization) { throw 'Changing NVM evidence was accepted.' }
}
$verified[$Ax101RecordKey].Data = New-TestRadio 3 0 20 4 3 5
$fakeProperties.Enqueue($verified)
$fakeProperties.Enqueue($verified)
if ((Get-Ax101Identity).RadioInitialization.State -ne 'OnboardNvmRead') { throw 'Stable v4 NVM evidence was rejected.' }
foreach ($pair in @(@(1,0,'FirmwareAcknowledged'),@(2,0,'FirmwareAcknowledged'),
                    @(0,0xC00000B5L,'Failed'),@(3,0xC00000B5L,'InvalidSample'),
                    @(4,0,'InvalidSample'),@(0,0,'InvalidSample'))) {
    $bytes = New-Object byte[] 120
    (New-TestRadio 3 0 20 60 3 3).CopyTo($bytes,0)
    $bytes[3] = [byte][char]'5'
    $bytes[4] = 5
    [BitConverter]::GetBytes([uint32]$pair[0]).CopyTo($bytes,96)
    [BitConverter]::GetBytes([uint32]$pair[1]).CopyTo($bytes,100)
    if ($pair[2] -eq 'FirmwareAcknowledged') {
        $bytes[104] = 0x15
        [BitConverter]::GetBytes([uint32]12000).CopyTo($bytes,112)
    }
    $props = New-TestProperties
    $props[$Ax101RecordKey].Data = $bytes
    if ($pair[2] -eq 'InvalidSample') { $null = Assert-State $props 'InvalidSample'; continue }
    $data = Assert-State $props 'HardwareIdentityRead'
    if ($data.FirmwareAlive.Status -ne '0xCAFE' -or $data.RadioInitialization.State -ne 'OnboardNvmRead' -or
        $data.TxAntennaConfiguration.State -ne $pair[2] -or $data.TxAntennaConfiguration.AppliedTxChainMask -ne $pair[0] -or
        ($pair[2] -eq 'FirmwareAcknowledged' -and $data.BluetoothCoexistence.State -ne 'FirmwareAcknowledged') -or
        ($pair[2] -eq 'Failed' -and $null -ne $data.BluetoothCoexistence)) {
        throw 'Incorrect independent ALIVE, NVM or antenna evidence.'
    }
}
foreach ($btPair in @(@(0,0xC00000B5L,'Failed'),@(20,0,'FirmwareAcknowledged'),
                      @(1,0,'InvalidSample'),@(21,0xC00000B5L,'InvalidSample'))) {
    $bytes[96]=3
    [BitConverter]::GetBytes([uint32]0).CopyTo($bytes,100)
    [BitConverter]::GetBytes([uint32]$btPair[0]).CopyTo($bytes,104)
    [BitConverter]::GetBytes([uint32]$btPair[1]).CopyTo($bytes,108)
    $xtal = if ($btPair[2] -eq 'FirmwareAcknowledged') { 12000 } else { 0 }
    [BitConverter]::GetBytes([uint32]$xtal).CopyTo($bytes,112)
    $props = New-TestProperties
    $props[$Ax101RecordKey].Data = $bytes
    if ($btPair[2] -eq 'InvalidSample') { $null = Assert-State $props 'InvalidSample'; continue }
    $data = Assert-State $props 'HardwareIdentityRead'
    if ($data.RadioInitialization.State -ne 'OnboardNvmRead' -or
        $data.TxAntennaConfiguration.State -ne 'FirmwareAcknowledged' -or
        $data.BluetoothCoexistence.State -ne $btPair[2]) { throw 'Incorrect coexistence evidence.' }
}
foreach ($socPair in @(@(0,0xC00000B5L,'Failed'),@(12000,0,'FirmwareAcknowledged'),
                       @(1,0,'InvalidSample'),@(12000,0xC00000B5L,'InvalidSample'))) {
    $bytes[104] = 0x15
    [BitConverter]::GetBytes([uint32]0).CopyTo($bytes,108)
    [BitConverter]::GetBytes([uint32]$socPair[0]).CopyTo($bytes,112)
    [BitConverter]::GetBytes([uint32]$socPair[1]).CopyTo($bytes,116)
    $props = New-TestProperties
    $props[$Ax101RecordKey].Data = $bytes
    if ($socPair[2] -eq 'InvalidSample') { $null = Assert-State $props 'InvalidSample'; continue }
    $data = Assert-State $props 'HardwareIdentityRead'
    if ($data.RadioInitialization.State -ne 'OnboardNvmRead' -or
        $data.BluetoothCoexistence.State -ne 'FirmwareAcknowledged' -or
        $data.SocConfiguration.State -ne $socPair[2] -or
        $data.SocConfiguration.AppliedXtalLatencyUs -ne $socPair[0]) { throw 'Incorrect SoC evidence.' }
}
$v6 = New-Object byte[] 160
$bytes.CopyTo($v6,0)
$v6[3]=[byte][char]'6'
$v6[4]=6
[BitConverter]::GetBytes([uint32]0).CopyTo($v6,116)
foreach ($profileCase in @('Current','Short','World00','Failed','InvalidLength','InvalidSource','InvalidCountryZZ','InvalidCountryAP','InvalidCountryEU','AbsentFlags')) {
    $sample6 = [byte[]]$v6.Clone()
    $props = New-TestProperties
    $props[$Ax101RecordKey].Data = $sample6
    if ($profileCase -eq 'Failed') {
        [BitConverter]::GetBytes([uint32]0xC00000B5L).CopyTo($sample6,120)
        $result6 = Assert-State $props 'HardwareIdentityRead'
        if ($result6.CurrentFirmwareRegulatoryProfile.State -ne 'Unavailable' -or
            $result6.SocConfiguration.State -ne 'FirmwareAcknowledged') { throw 'MCC timeout discarded SoC evidence.' }
        continue
    }
    $sample6[124]=78; $sample6[125]=67; $sample6[128]=5; $sample6[132]=51
    $sample6[136]=1; $sample6[148]=9; $sample6[152]=33; $sample6[156]=17
    switch ($profileCase) {
        'Short' { $sample6[132]=6; $sample6[152]=0; $sample6[156]=0 }
        'World00' { $sample6[124]=48; $sample6[125]=48 }
        'InvalidLength' { $sample6[132]=111 }
        'InvalidSource' { $sample6[128]=6 }
        'InvalidCountryZZ' { $sample6[124]=$sample6[125]=90 }
        'InvalidCountryAP' { $sample6[124]=80; $sample6[125]=65 }
        'InvalidCountryEU' { $sample6[124]=85; $sample6[125]=69 }
        'AbsentFlags' { $sample6[132]=6 }
    }
    if ($profileCase -notin @('Current','Short','World00')) { $null=Assert-State $props 'InvalidSample'; continue }
    $current = (Assert-State $props 'HardwareIdentityRead').CurrentFirmwareRegulatoryProfile
    $expCountry = if ($profileCase -eq 'World00') { '00' } else { 'CN' }
    if ($current.State -ne 'FirmwareProfileRead' -or $current.Country -ne $expCountry -or
        $current.Channels.Count -ne 3 -or $current.Channels[0].FirmwareFlags -ne '0x0009' -or
        ($profileCase -eq 'Short' -and $current.Channels[2].Present) -or
        ($profileCase -eq 'Current' -and $current.Channels[1].FirmwareFlags -ne '0x0021')) {
        throw 'Incorrect current firmware channel evidence.'
    }
}
$v7 = New-Object byte[] 240
$v6.CopyTo($v7,0)
$v7[3]=[byte][char]'7'; $v7[4]=7
$v7[124]=78; $v7[125]=67; $v7[128]=5; $v7[132]=51; $v7[136]=1
foreach ($phase in @(0,1,2,3,4)) {
    $sample7 = [byte[]]$v7.Clone()
    $sample7[160]=$phase
    if ($phase -ne 0) {
        $sample7[168]=10; $sample7[176]=3; $sample7[180]=9
        if ($phase -eq 3) { [BitConverter]::GetBytes([uint32]0xc000009dL).CopyTo($sample7,164) }
        else { $sample7[204]=3 }
        if ($phase -in @(2,4)) { $sample7[200]=44; $sample7[216]=2; $sample7[220]=47 }
        if ($phase -eq 2) { $sample7[224]=3; $sample7[228]=2; $sample7[232]=1; $sample7[236]=3 }
    }
    $props=New-TestProperties
    $props[$Ax101RecordKey].Data=$sample7
    $data=Assert-State $props 'HardwareIdentityRead'
    if ($data.RadioRuntime.Phase -ne @('Inactive','FirmwareControlRx','ListenerMacLinkRx','RuntimeFault','ReceivePhy')[$phase]) {
        throw 'Incorrect recorded runtime phase.'
    }
    if ($phase -in @(2,4) -and ($data.RadioRuntime.Channel -ne 44 -or $data.RadioRuntime.Generation -ne 10 -or
        ($data.RadioRuntime.EligibleSocialChannels -join ',') -ne '6,44' -or $data.RadioRuntime.RxPackets -ne 9)) {
        throw 'Incorrect runtime channel, generation or counters.'
    }
    if ($phase -eq 2 -and ($data.RadioRuntime.DiscoverySubmitted -ne 3 -or $data.RadioRuntime.DiscoveryReclaimed -ne 2 -or
        $data.RadioRuntime.DiscoverySuccessful -ne 1 -or $data.RadioRuntime.TemperatureC -ne 47)) {
        throw 'Incorrect radio TX disposition or temperature.'
    }
    if ($phase -eq 2) {
        [BitConverter]::GetBytes([int32]-3).CopyTo($sample7,220)
        if ((Assert-State $props 'HardwareIdentityRead').RadioRuntime.TemperatureC -ne -3) {
            throw 'The signed firmware temperature changed during decoding.'
        }
        foreach ($offset in @(204,212,216,224)) {
            $original=$sample7[$offset]
            $sample7[$offset]=if ($offset -eq 212) { 1 } else { 0 }
            $null=Assert-State $props 'InvalidSample'
            $sample7[$offset]=$original
        }
    }
    $sample7[200]=7
    $null=Assert-State $props 'InvalidSample'
}
foreach ($pnvmStatus in @(0xc00000bbL,0xc00000b5L,0xc0000022L,0xc0000185L,0L)) {
    $pnvm=New-Object byte[] 240
    $old=New-TestRadio 1 $pnvmStatus
    $old.CopyTo($pnvm,0)
    $pnvm[3]=[byte][char]'7'; $pnvm[4]=7
    $props=New-TestProperties
    $props[$Ax101RecordKey].Data=$pnvm
    if ($pnvmStatus -eq 0) { $null=Assert-State $props 'InvalidSample'; continue }
    $r=Assert-State $props 'HardwareIdentityRead'
    if ($r.RadioInitialization.State -ne 'PlatformNvmHandshakeIncomplete' -or
        $r.RadioInitialization.NtStatus -ne ('0x{0:X8}' -f $pnvmStatus) -or $r.RadioRuntime.Phase -ne 'Inactive') {
        throw 'A failed platform-NVM handshake must preserve ALIVE and its own status.'
    }
}
$stop=New-Object byte[] 240
$base=New-TestRecord $issued -Stage 13 -Status 0xc0000185L
$base.CopyTo($stop,0)
$stop[3]=[byte][char]'7'; $stop[4]=7; $stop[160]=3; $stop[168]=1
[BitConverter]::GetBytes([uint32]0xc000009dL).CopyTo($stop,164)
$props=New-TestProperties
$props[$Ax101RecordKey].Data=$stop
$r=Assert-State $props 'HardwareIdentityRead'
if ($r.FirmwareAlive -or $r.RadioRuntime.Phase -ne 'RuntimeFault' -or $r.FirmwareImageState -ne 'DeviceStopUnconfirmed') {
    throw 'Could not distinguish an unfenced device fault from a working receiver.'
}
$sample8=New-Object byte[] 296
$v7.CopyTo($sample8,0)
$sample8[3]=[byte][char]'8'; $sample8[4]=8
foreach ($pair in @(@(160,2),@(168,10),@(200,44),@(204,2),@(216,2),
                     @(240,8),@(244,2),@(248,10),@(252,9),@(256,6),@(260,2),
                     @(264,2),@(268,3),@(272,1),@(276,1),@(280,1))) {
    $sample8[$pair[0]]=$pair[1]
}
$props=New-TestProperties
$props[$Ax101RecordKey].Data=$sample8
$d=(Assert-State $props 'HardwareIdentityRead').RadioRuntime.PeerTransport
if ($d.PeerRetunes -ne 8 -or $d.CrossBandRetunes -ne 2 -or $d.ConfirmedProbes -ne 2 -or
    $d.SolicitedAnswers -ne 3 -or $d.PortBindings -ne 1 -or -not $d.PortBound) {
    throw 'Peer discovery, unicast and IPv6 port evidence were decoded incorrectly.'
}
foreach ($pair in @(@(244,9),@(248,8),@(260,4),@(264,7),@(268,0),@(272,3),@(276,2),@(280,0),@(284,1),@(288,7),@(292,1))) {
    $old=$sample8[$pair[0]]; $sample8[$pair[0]]=$pair[1]
    $null=Assert-State $props 'InvalidSample'; $sample8[$pair[0]]=$old
}
$sample8[264]=0; $sample8[268]=0; $sample8[284]=1; $sample8[288]=1
$d=(Assert-State $props 'HardwareIdentityRead').RadioRuntime.PeerTransport
if (!$d.PortBound -or $d.TcpHandshakes -ne 1 -or $d.TcpSynAckReported -ne 1 -or $d.BootstrapActive) {
    throw 'A matched TCP handshake must work without a Neighbor Advertisement.'
}
$sample8[284]=0; $sample8[272]=0; $sample8[276]=0; $sample8[292]=1
$d=(Assert-State $props 'HardwareIdentityRead').RadioRuntime.PeerTransport
if ($d.PortBound -or $d.TcpHandshakes -or !$d.BootstrapActive) {
    throw 'Discovery-only bootstrap must stay distinct from a confirmed peer transport.'
}
'AX101 identity checks passed (synthetic v2 through v8, firmware, board, channel, peer transport and PnP lifecycle).'
