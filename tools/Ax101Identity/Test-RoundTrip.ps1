$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Watch-RoundTrip.ps1')

$start = [datetime]::UtcNow.AddMinutes(-1)
$id = $Ax101HardwareId + '\fixture'

function New-Sample($state, $seconds) {
    $service = $null
    $package = $null
    if ($state -eq 'IntelDriverActive') {
        $service = 'Netwtw14'
        $package = [pscustomobject]@{ Provider='Intel'; Inf='oem20.inf'; Version='1.2.3'; Signer='fixture signer' }
    } elseif ($state -eq 'HardwareIdentityRead') {
        $service = 'MarcoDropAx101'
        $package = [pscustomobject]@{ Provider=$Ax101DriverProvider; Inf='oem21.inf'; Version='1'; Signer='fixture signer' }
    }
    [pscustomobject]@{ AtUtc=$start.AddSeconds($seconds); SecureBoot=$true; Conflicts=@()
        InstanceId=$id; Service=$service; State=$state; Identity=$null; Package=$package }
}

# Exercise the production PnP decoder with D0 samples in both formats.
function New-Firmware([int]$sampleSeconds=1, [byte]$generation=1, [switch]$Pending, [switch]$AliveOnly,
    [switch]$StopFailed, [switch]$ReturnProperties) {
    $sampled = $start.AddSeconds($sampleSeconds)
    $length = if ($AliveOnly) { 72 } else { 240 }
    $bytes = [byte[]]::new($length)
    $format = if ($AliveOnly) { 3 } else { 7 }
    [Text.Encoding]::ASCII.GetBytes("MDA$format").CopyTo($bytes,0)
    $bytes[4] = $format
    [BitConverter]::GetBytes([uint32]0x430).CopyTo($bytes,8)
    [BitConverter]::GetBytes([uint32]0x10c000).CopyTo($bytes,12)
    [BitConverter]::GetBytes($sampled.ToFileTimeUtc()).CopyTo($bytes,16)
    [BitConverter]::GetBytes($sampled.AddMilliseconds(100).ToFileTimeUtc()).CopyTo($bytes,24)
    if ($Pending) {
        $bytes[32] = 1
        [BitConverter]::GetBytes([uint32]259).CopyTo($bytes,36)
    } elseif ($StopFailed) {
        $bytes[32] = 13
        [BitConverter]::GetBytes([uint32]0xc0000185L).CopyTo($bytes,36)
    } else {
        $bytes[32] = 11; $bytes[40] = 6
        [BitConverter]::GetBytes([uint16]0xcafe).CopyTo($bytes,44)
        if (!$AliveOnly) {
            $bytes[72] = 1
            [BitConverter]::GetBytes([uint32]0xc00000bbL).CopyTo($bytes,76)
            $bytes[160] = 1; $bytes[168] = $generation
        }
    }
    $props = @{
        DEVPKEY_Device_HardwareIds = @{ Data=@($Ax101HardwareId) }
        DEVPKEY_Device_Service = @{ Data='MarcoDropAx101' }
        DEVPKEY_Device_DriverProvider = @{ Data=$Ax101DriverProvider }
        DEVPKEY_Device_DevNodeStatus = @{ Data=8 }
        DEVPKEY_Device_ProblemCode = @{ Data=0 }
        DEVPKEY_Device_LastArrivalDate = @{ Data=$start.AddMinutes(-3) }
        $Ax101RecordKey = @{ Data=$bytes; Type='Binary' }
    }
    if ($ReturnProperties) { return $props }
    $sample = New-Sample 'HardwareIdentityRead' 8
    $sample.Identity = Resolve-Ax101Identity $id $props $start.AddMinutes(-4) $sample.AtUtc
    if ($sample.Identity.State -ne 'HardwareIdentityRead') { throw $sample.Identity.Reason }
    return $sample
}

function Assert-Sequence($samples, $expected) {
    $watch = New-Ax101Watch
    foreach ($s in $samples) { Update-Ax101Watch $watch $s }
    if ($watch.State -ne $expected) { throw "Expected $expected, got $($watch.State): $($watch.Reason)" }
    if ($expected -eq 'Verified' -and ($watch.Alive.Status -cne '0xCAFE' -or !$watch.RestoredUtc -or
        $watch.MarcoDropPackage.Inf -ne 'oem21.inf')) {
        throw 'A complete cycle must retain both firmware evidence and a restore time.'
    }
}

$baseline = New-Sample 'IntelDriverActive' 0
$restored = New-Sample 'IntelDriverActive' 10
$alive = New-Firmware
$pending = New-Firmware -Pending
$missing = New-Sample 'Missing' 4
$missing.InstanceId = $null
Assert-Sequence @($baseline,$missing,$pending,$alive,$missing,$restored) 'Verified'
$bootProbe = New-Firmware -AliveOnly
if ($bootProbe.Identity.RadioRuntime -or $bootProbe.Identity.RadioInitialization) { throw 'Unexpected radio runtime data in boot probe.' }
Assert-Sequence @($baseline,(New-Firmware -AliveOnly -Pending),$bootProbe,$restored) 'Verified'
Assert-Sequence @($baseline,(New-Firmware -AliveOnly -StopFailed),$restored) 'Unverified'
Assert-Sequence @($baseline,(New-Firmware -AliveOnly -sampleSeconds -1),$restored) 'Unverified'
Assert-Sequence @($baseline,$restored) 'AwaitingMarcoDrop'
Assert-Sequence @($alive,$restored) 'Unverified'
Assert-Sequence @($baseline,$alive,$missing) 'AwaitingIntel'
Assert-Sequence @($baseline,$pending,$restored) 'Unverified'
Assert-Sequence @($baseline,(New-Firmware -sampleSeconds -1),$restored) 'Unverified'
Assert-Sequence @($baseline,(New-Firmware -sampleSeconds 0),$restored) 'Unverified'
Assert-Sequence @($baseline,$pending,(New-Firmware -sampleSeconds 2),$restored) 'Unverified'
Assert-Sequence @($baseline,$alive,(New-Firmware -generation 2),$restored) 'Unverified'

$refresh = New-Firmware
$refresh.Identity.FirmwareObservedAtUtc = $start.AddSeconds(4).ToString('o')
Assert-Sequence @($baseline,$pending,$alive,$refresh,$restored) 'Verified'
foreach ($key in 'Inf','Version','Signer') {
    $otherPackage = New-Firmware -AliveOnly
    $otherPackage.Package.$key = 'other'
    Assert-Sequence @($baseline,(New-Firmware -AliveOnly -Pending),$otherPackage,$restored) 'Unverified'
    Assert-Sequence @($baseline,$bootProbe,$otherPackage,$restored) 'Unverified'
}
# Change one field of the validated 72-byte record, leaving the same D0 sample
# and the same firmware status. These bytes are stable across runtime updates.
foreach ($offset in 46,48,52,56,60,64,68) {
    $changed = New-Firmware -AliveOnly
    $props = New-Firmware -AliveOnly -ReturnProperties
    $props[$Ax101RecordKey].Data[$offset] = 7
    $changed.Identity = Resolve-Ax101Identity $id $props $start.AddMinutes(-4) $changed.AtUtc
    if ($changed.Identity.FirmwareImageState -ne 'FirmwareAliveReceived') { throw 'ALIVE fixture decoding failed.' }
    Assert-Sequence @($baseline,$bootProbe,$changed,$restored) 'Unverified'
}

foreach ($case in 'Unsigned','Version','Inf','Provider','Signer','OtherInstance','SecureBootOff','ThirdParty') {
    $changed = New-Sample 'IntelDriverActive' 10
    switch ($case) {
        'Unsigned' { $changed.Package=$null }
        'Version' { $changed.Package.Version='2' }
        'Inf' { $changed.Package.Inf='oem22.inf' }
        'Provider' { $changed.Package.Provider='unknown' }
        'Signer' { $changed.Package.Signer='other signer' }
        'OtherInstance' { $changed.InstanceId=$id+'2' }
        'SecureBootOff' { $changed.SecureBoot=$false }
        'ThirdParty' { $changed.Conflicts=@('awdld.exe') }
    }
    Assert-Sequence @($baseline,$alive,$changed,$restored) 'Unverified'
}
$foreign = New-Sample 'DeviceNotStarted' 5
$foreign.Service = 'WUDFRd'
Assert-Sequence @($baseline,$foreign,$alive,$restored) 'Unverified'
$badRecord = New-Sample 'InvalidSample' 5
Assert-Sequence @($baseline,$badRecord,$alive,$restored) 'Unverified'
$unsigned = New-Firmware
$unsigned.Package = $null
Assert-Sequence @($baseline,$unsigned,$restored) 'Unverified'
$fault = New-Firmware -Pending
$fault.Identity.FirmwareImageState = 'AliveTimedOut'
Assert-Sequence @($baseline,$fault,$alive,$restored) 'Unverified'

$unidentified = New-Sample 'IntelDriverActive' 11
$unidentified | Add-Member -NotePropertyName UnidentifiedProcesses -NotePropertyValue @('python.exe')
Assert-Sequence @($baseline,$alive,$unidentified) 'AwaitingCleanBaseline'
Assert-Sequence @($baseline,$alive,$unidentified,$restored) 'AwaitingMarcoDrop'
Assert-Sequence @($unidentified,$baseline,$alive,$restored) 'Verified'

& {
    function Get-ItemProperty($LiteralPath,$Name,$ErrorAction) { @{ UEFISecureBootEnabled=1 } }
    $checkedServices = [Collections.Generic.List[string]]::new()
    function Get-Ax101ServiceStatus([string]$Name) {
        $checkedServices.Add($Name)
        if ($Name -eq 'NekoDropService') { return [System.ServiceProcess.ServiceControllerStatus]::Stopped }
        return $null
    }
    function Get-CimInstance($ClassName,$Filter,$Property,$OperationTimeoutSec,$ErrorAction) {
        if ($ClassName -eq 'Win32_Process') {
            [pscustomobject]@{ Name='python.exe'; ExecutablePath=$null }
            [pscustomobject]@{ Name='python.exe'; ExecutablePath='C:\tools\python.exe' }
            [pscustomobject]@{ Name='pythonw.exe'; ExecutablePath='C:\apps\nekodrop\python\pythonw.exe' }
        }
    }
    $environment = Get-Ax101Environment
    if (($environment.Conflicts -join ',') -ne 'pythonw.exe' -or
        ($checkedServices -join ',') -ne 'NekoDropService,nekodrop-wlan' -or
        ($environment.UnidentifiedProcesses -join ',') -ne 'python.exe') { throw 'Python origin classification was incorrect.' }

    function Get-CimInstance($ClassName,$Filter,$Property,$OperationTimeoutSec,$ErrorAction) {
        if ($ClassName -eq 'Win32_Process') {
            [pscustomobject]@{ ProcessId=7001; Name='python.exe'; ExecutablePath=$null }
            [pscustomobject]@{ ProcessId=7002; Name='python.exe'; ExecutablePath=$null }
            [pscustomobject]@{ ProcessId=7003; Name='python.exe'; ExecutablePath=$null }
        }
    }
    function Get-Process($Id,$ErrorAction) {
        if ($Id -eq 7001) { return $null }
        if ($Id -eq 7002) { return [pscustomobject]@{ Id=7002; Path='C:\Users\FixtureUser\Python313\python.exe' } }
        if ($Id -eq 7003) { return [pscustomobject]@{ Id=7003; Path='C:\apps\nekodrop\python.exe' } }
        return $null
    }
    $environment = Get-Ax101Environment
    if (($environment.Conflicts -join ',') -ne 'python.exe' -or $environment.UnidentifiedProcesses.Count -ne 0) {
        throw 'Exited or Get-Process-resolved Python classification was incorrect.'
    }
    function Get-Ax101ServiceStatus([string]$Name) { [System.ServiceProcess.ServiceControllerStatus]::StopPending }
    $environment = Get-Ax101Environment
    if ($environment.Conflicts -notcontains 'NekoDropService' -or $environment.Conflicts -notcontains 'nekodrop-wlan') {
        throw 'Active or transitioning services were accepted as stopped.'
    }
    function Get-Ax101ServiceStatus([string]$Name) { throw 'SCM query failed' }
    try { $null=Get-Ax101Environment; throw 'An SCM query error was accepted.' }
    catch { if ($_.Exception.Message -ne 'SCM query failed') { throw } }
}

# Run the snapshot collector between mocked PnP observations. Intel can keep
# the identical service/provider while a new driver package is being bound.
& {
    $fixtureId = $id
    function Get-Ax101Environment { [pscustomobject]@{ SecureBoot=$true; Conflicts=@(); UnidentifiedProcesses=@() } }
    function Get-PnpDevice($InstanceId,[switch]$PresentOnly,$ErrorAction) {
        if ($InstanceId -eq $fixtureId -and $case -eq 'Gone') { return }
        [pscustomobject]@{ InstanceId=$fixtureId }
    }
    function Read-Ax101Properties($InstanceId) {
        @{ DEVPKEY_Device_HardwareIds=@{ Data=@($Ax101HardwareId) }; DEVPKEY_Device_Service=@{ Data='Netwtw14' }
           DEVPKEY_Device_DriverProvider=@{ Data='Intel' }; DEVPKEY_Device_DevNodeStatus=@{ Data=8 }; DEVPKEY_Device_ProblemCode=@{ Data=0 } }
    }
    function Get-CimInstance($ClassName,$Filter,$Property,$OperationTimeoutSec,$ErrorAction) {
        if ($ClassName -ne 'Win32_PnPSignedDriver' -or $calls.Count -ne 1) { throw 'Signed query was not bracketed by PnP package reads.' }
        $calls.Add('CIM')
        $version = if ($case -eq 'SignedVersion') { 'other' } else { '1.2.3' }
        [pscustomobject]@{ DeviceID=$fixtureId; IsSigned=$true; Signer='fixture signer'; DriverProviderName='Intel'
            InfName='oem20.inf'; DriverVersion=$version }
    }
    function Get-PnpDeviceProperty($InstanceId,[string[]]$KeyName,$ErrorAction) {
        $late = $calls.Count -gt 0
        $calls.Add('PnP')
        $values = @{ DEVPKEY_Device_Service='Netwtw14'; DEVPKEY_Device_DriverProvider='Intel'
            DEVPKEY_Device_DriverInfPath='oem20.inf'; DEVPKEY_Device_DriverVersion='1.2.3' }
        if ($late -and $case -eq 'Version') { $values.DEVPKEY_Device_DriverVersion='2.0' }
        if ($late -and $case -eq 'Inf') { $values.DEVPKEY_Device_DriverInfPath='oem27.inf' }
        foreach ($key in $KeyName) { [pscustomobject]@{ InstanceId=$fixtureId; KeyName=$key; Data=$values[$key] } }
    }
    foreach ($case in 'Stable','Inf','Version','SignedVersion','Gone') {
        $calls = [Collections.Generic.List[string]]::new()
        $sample = Get-Ax101RoundTripSnapshot $start.AddHours(-1)
        if (($calls -join '/') -ne 'PnP/CIM/PnP') { throw "Wrong package observation order for $case." }
        if ($case -eq 'Stable') {
            if ($sample.State -ne 'IntelDriverActive' -or $sample.Package.Inf -ne 'oem20.inf') { throw 'Stable signed Intel package was lost.' }
        } else {
            if ($sample.Package) { throw "Stale signed package after $case." }
            if ($case -eq 'Gone') {
                if ($sample.State -ne 'Missing' -or $sample.Identity -or $sample.Service) { throw 'Stale observation after device vanished.' }
                Assert-Sequence @($baseline,$alive,$sample) 'AwaitingIntel'
            } else {
                Assert-Sequence @($baseline,$alive,$sample,$restored) 'Unverified'
            }
        }
    }
}
# Change the firmware property between the two PnP reads of the same snapshot.
& {
    $fixtureId = $id
    function Get-Ax101Environment { [pscustomobject]@{ SecureBoot=$true; Conflicts=@(); UnidentifiedProcesses=@() } }
    function Get-PnpDevice($InstanceId,[switch]$PresentOnly,$ErrorAction) { [pscustomobject]@{ InstanceId=$fixtureId } }
    function Read-Ax101BoundPackage($InstanceId) {
        [pscustomobject]@{ Service='MarcoDropAx101'; Provider=$Ax101DriverProvider; Inf='oem21.inf'; Version='1' }
    }
    function Get-CimInstance($ClassName,$Filter,$Property,$OperationTimeoutSec,$ErrorAction) {
        [pscustomobject]@{ DeviceID=$fixtureId; IsSigned=$true; Signer='fixture signer'; DriverProviderName=$Ax101DriverProvider
            InfName='oem21.inf'; DriverVersion='1' }
    }
    function Read-Ax101Properties($InstanceId) { return $reads.Dequeue() }
    foreach ($case in 'Stable','Advancing','Changed','Lost') {
        $first = New-Firmware -AliveOnly -Pending:($case -eq 'Advancing') -ReturnProperties
        $second = New-Firmware -AliveOnly -Pending:($case -eq 'Lost') -ReturnProperties
        if ($case -eq 'Changed') { $second[$Ax101RecordKey].Data[60] = 7 }
        $reads = [Collections.Queue]::new()
        $reads.Enqueue($first)
        $reads.Enqueue($second)
        $sample = Get-Ax101RoundTripSnapshot $start.AddMinutes(-4)
        if ($case -in 'Changed','Lost') {
            if ($sample.State -ne 'ConflictingFirmwareEvidence' -or $sample.Identity -or $sample.Package) {
                throw "Contradictory firmware evidence in one observation was accepted for $case."
            }
            Assert-Sequence @($baseline,$sample,$restored) 'Unverified'
        } else {
            Assert-Sequence @($baseline,$sample,$restored) 'Verified'
        }
    }
}
'AX101 read-only round-trip checks passed (synthetic observations).'
