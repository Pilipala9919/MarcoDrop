# Passive observer. Default is one preflight sample. -Observe waits for an
# independently initiated Intel -> MarcoDrop -> Intel cycle on the same adapter.
[CmdletBinding()]
param([switch]$Observe, [ValidateRange(1,3600)][int]$TimeoutSeconds = 90, [switch]$Json)

. (Join-Path $PSScriptRoot 'Read-Identity.ps1') -Json:$Json
if (-not ('System.ServiceProcess.ServiceController' -as [type])) {
    try { Add-Type -AssemblyName System.ServiceProcess -ErrorAction Stop }
    catch { try { Add-Type -AssemblyName System.ServiceProcess.ServiceController -ErrorAction Stop } catch {} }
}

function Get-Ax101ServiceStatus([string]$Name) {
    $controller = [System.ServiceProcess.ServiceController]::new($Name, '.')
    try { return $controller.get_Status() }
    catch {
        $failure = $_.Exception.GetBaseException()
        # The SCM returns ERROR_SERVICE_DOES_NOT_EXIST for an uninstalled
        # service or kernel driver. Access failures must still stop preflight.
        if ($failure -is [ComponentModel.Win32Exception] -and $failure.NativeErrorCode -eq 1060) { return $null }
        throw
    }
    finally { $controller.Dispose() }
}

function Get-Ax101Environment {
    # Windows records the firmware Secure Boot status here at boot. Fail closed
    # if the value is absent or cannot be read by the current user.
    $enabled = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' -Name UEFISecureBootEnabled -ErrorAction Stop).UEFISecureBootEnabled
    $active = @()
    $unknown = @()
    foreach ($name in 'NekoDropService','nekodrop-wlan') {
        $status = Get-Ax101ServiceStatus $name
        if ($null -ne $status -and $status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) { $active += $name }
    }
    $processes = Get-CimInstance Win32_Process -Filter "Name LIKE 'nekodrop%' OR Name='awdld.exe' OR Name='python.exe' OR Name='pythonw.exe'" -Property ProcessId,Name,ExecutablePath -OperationTimeoutSec 8 -ErrorAction Stop
    foreach ($process in $processes) {
        $execPath = $process.ExecutablePath
        if ([string]::IsNullOrWhiteSpace($execPath) -and $process.PSObject.Properties['ProcessId'] -and $null -ne $process.ProcessId) {
            $liveProc = Get-Process -Id ([int]$process.ProcessId) -ErrorAction SilentlyContinue
            if ($null -eq $liveProc) { continue }
            try {
                if (-not [string]::IsNullOrWhiteSpace($liveProc.Path)) { $execPath = $liveProc.Path }
            } catch {}
        }
        if ($process.Name -like 'nekodrop*' -or $process.Name -eq 'awdld.exe' -or
            $execPath -match '(?i)[\\/]nekodrop[\\/]') {
            $active += $process.Name
        } elseif ([string]::IsNullOrWhiteSpace($execPath) -and $process.Name -in @('python.exe','pythonw.exe')) {
            $unknown += $process.Name
        }
    }
    [pscustomobject]@{ SecureBoot=($enabled -eq 1); Conflicts=@($active | Sort-Object -Unique)
        UnidentifiedProcesses=@($unknown | Sort-Object -Unique) }
}

function Read-Ax101BoundPackage([string]$InstanceId) {
    $items = @{}
    foreach ($item in (Get-PnpDeviceProperty -InstanceId $InstanceId -KeyName 'DEVPKEY_Device_Service','DEVPKEY_Device_DriverProvider','DEVPKEY_Device_DriverInfPath','DEVPKEY_Device_DriverVersion' -ErrorAction Stop)) {
        if ($item.InstanceId -ne $InstanceId -or $items.ContainsKey($item.KeyName)) { throw 'Ambiguous PnP package property.' }
        $items[$item.KeyName] = $item.Data
    }
    [pscustomobject]@{ Service=$items.DEVPKEY_Device_Service; Provider=$items.DEVPKEY_Device_DriverProvider
        Inf=$items.DEVPKEY_Device_DriverInfPath; Version=$items.DEVPKEY_Device_DriverVersion }
}

function Test-Ax101SamePackage($First, $Second) {
    return ($null -ne $First -and $null -ne $Second -and $First.Provider -eq $Second.Provider -and
        $First.Inf -eq $Second.Inf -and $First.Version -eq $Second.Version -and $First.Signer -eq $Second.Signer)
}

function Test-Ax101SameAlive($First, $Second) {
    # These decoded fields describe one immutable hardware notification. Later
    # stages may republish it with updated timestamps and radio runtime counters.
    return ($null -ne $First -and $null -ne $Second -and
        $First.NotificationVersion -eq $Second.NotificationVersion -and $First.Status -eq $Second.Status -and
        $First.Flags -eq $Second.Flags -and $First.UmacMajor -eq $Second.UmacMajor -and $First.UmacMinor -eq $Second.UmacMinor -and
        ($First.LmacMajor -join ',') -eq ($Second.LmacMajor -join ',') -and
        ($First.LmacMinor -join ',') -eq ($Second.LmacMinor -join ','))
}

function Get-Ax101RoundTripSnapshot([datetime]$BootUtc) {
    $environment = Get-Ax101Environment
    $s = [pscustomobject]@{ AtUtc=$null; SecureBoot=$environment.SecureBoot; Conflicts=$environment.Conflicts
        UnidentifiedProcesses=$environment.UnidentifiedProcesses
        InstanceId=$null; State='Missing'; Service=$null; Package=$null; Identity=$null }
    try {
        $devices = @(Get-PnpDevice -PresentOnly -InstanceId ($Ax101HardwareId + '\*') -ErrorAction Stop)
        if ($devices.Count -gt 1) { throw 'Multiple matching AX101 instances are present.' }
        if ($devices.Count -eq 1) {
            $s.InstanceId = $devices[0].InstanceId
            $props = Read-Ax101Properties $s.InstanceId
            $s.Identity = Resolve-Ax101Identity $s.InstanceId $props $BootUtc ([datetime]::UtcNow)
            $s.Service = $s.Identity.DriverService
            $s.State = $s.Identity.State
            if ($s.State -in @('IntelDriverActive','HardwareIdentityRead')) {
                $before = Read-Ax101BoundPackage $s.InstanceId
                $id = $s.InstanceId.Replace('\','\\').Replace("'","\'")
                $packages = @(Get-CimInstance Win32_PnPSignedDriver -Filter "DeviceID='$id'" -Property DeviceID,IsSigned,Signer,InfName,DriverVersion,DriverProviderName -OperationTimeoutSec 8 -ErrorAction Stop)
                # Recheck ownership after the separate package query. A rebind
                # can race PnP; never combine two observations across owners.
                $again = Read-Ax101Properties $s.InstanceId
                $last = Resolve-Ax101Identity $s.InstanceId $again $BootUtc ([datetime]::UtcNow)
                $after = Read-Ax101BoundPackage $s.InstanceId
                $present = @(Get-PnpDevice -PresentOnly -InstanceId $s.InstanceId -ErrorAction Stop)
                $p = $packages | Select-Object -First 1
                if ($present.Count -ne 1 -or $present[0].InstanceId -ne $s.InstanceId) { $s.State = 'Missing' }
                elseif ($last.DriverService -and $last.DriverService -notmatch '^(?:Netwtw\w*|MarcoDropAx101)$') {
                    $s.State = 'OtherDriverActive'; $s.Service = $last.DriverService
                } elseif (($before.Service -and $before.Service -notmatch '^(?:Netwtw\w*|MarcoDropAx101)$') -or
                    ($after.Service -and $after.Service -notmatch '^(?:Netwtw\w*|MarcoDropAx101)$')) {
                    $s.State = 'OtherDriverActive'
                } elseif ($before.Service -ne $s.Service -or $after.Service -ne $last.DriverService -or $before.Service -ne $after.Service) {
                    $s.State = 'ChangedDuringRead'
                } elseif ($before.Provider -ne $props['DEVPKEY_Device_DriverProvider'].Data -or $after.Provider -ne $again['DEVPKEY_Device_DriverProvider'].Data -or
                    $before.Provider -ne $after.Provider -or
                    $before.Inf -ne $after.Inf -or $before.Version -ne $after.Version) {
                    $s.State = 'PackageChangedDuringRead'
                } elseif ($last.State -eq 'HardwareIdentityRead' -and $s.State -eq 'HardwareIdentityRead' -and
                    ($last.SampledAtUtc -ne $s.Identity.SampledAtUtc -or
                    ($s.Identity.RadioRuntime.Generation -and $last.RadioRuntime.Generation -ne $s.Identity.RadioRuntime.Generation))) {
                    $s.State = 'ChangedGeneration'
                } elseif ($last.State -in @('InvalidSample','UnverifiedSampleTime','HardwareMismatch','OtherDriverActive')) {
                    $s.State = $last.State
                } elseif ($last.DriverService -ne $s.Service -or $last.State -ne $s.State) { $s.State = 'ChangedDuringRead' }
                elseif ($s.Identity.FirmwareAlive -and !(Test-Ax101SameAlive $s.Identity.FirmwareAlive $last.FirmwareAlive)) {
                    $s.State = 'ConflictingFirmwareEvidence'; $s.Identity = $null
                } elseif ($s.State -eq 'HardwareIdentityRead' -and $s.Identity.FirmwareImageState -notin @(
                    'Pending','ValidatedImageLayout','HostBootBuffersPrepared','FirmwareAliveReceived')) { $s.State = 'FirmwareFailure' }
                else {
                    $s.Identity = $last
                    if ($packages.Count -eq 1 -and $p.DeviceID -eq $s.InstanceId -and $p.IsSigned -eq $true -and
                        $p.Signer -and $p.InfName -and $p.DriverVersion -and $p.DriverProviderName -eq $after.Provider -and
                        $p.InfName -eq $after.Inf -and $p.DriverVersion -eq $after.Version) {
                        $s.Package = [pscustomobject]@{ Provider=$after.Provider; Inf=$after.Inf; Version=$after.Version; Signer=$p.Signer }
                    }
                }
            }
        }
    }
    catch {
        if ($_.FullyQualifiedErrorId -notlike 'CmdletizationQuery_NotFound*,Get-PnpDevice*') { throw }
        $s.State = 'Missing'
    }
    if ($s.State -eq 'Missing') { $s.Package = $null; $s.Identity = $null; $s.Service = $null }
    $s.AtUtc = [datetime]::UtcNow
    return $s
}

function New-Ax101Watch {
    [pscustomobject]@{ State='NeedIntelBaseline'; Reason=''; InstanceId=$null; HardwareId=$Ax101HardwareId
        IntelService=$null; IntelPackage=$null; MarcoDropPackage=$null; BaselineUtc=$null; SecureBoot=$null; Conflicts=@(); UnidentifiedProcesses=@()
        D0SampleUtc=$null; Generation=$null; AliveUtc=$null; Alive=$null; RestoredUtc=$null }
}

function Stop-Ax101Watch($Watch, [string]$Reason) {
    $Watch.State = 'Unverified'
    $Watch.Reason = $Reason
}

function Update-Ax101Watch($Watch, $Sample) {
    if ($Watch.State -in @('Verified','Unverified')) { return }
    $Watch.SecureBoot = $Sample.SecureBoot
    $Watch.Conflicts = @($Sample.Conflicts)
    $Watch.UnidentifiedProcesses = @($Sample.UnidentifiedProcesses | Where-Object { $_ })
    if (!$Sample.SecureBoot) { Stop-Ax101Watch $Watch 'Secure Boot could not be confirmed enabled.'; return }
    if ($Watch.Conflicts.Count) { Stop-Ax101Watch $Watch ('Active conflicting components: ' + ($Watch.Conflicts -join ', ')); return }
    if ($Watch.UnidentifiedProcesses.Count) {
        # A generic process with an unreadable path is not evidence of nekodrop.
        # Restart evidence collection after visibility returns and Intel owns the NIC.
        $Watch.State = 'AwaitingCleanBaseline'
        $Watch.Reason = 'Cannot identify the origin of a process whose executable path is unavailable.'
        foreach ($name in 'InstanceId','IntelService','IntelPackage','MarcoDropPackage','BaselineUtc','D0SampleUtc','Generation','AliveUtc','Alive','RestoredUtc') { $Watch.$name = $null }
        return
    }
    if ($Watch.State -eq 'AwaitingCleanBaseline') {
        if ($Sample.State -ne 'IntelDriverActive' -or !$Sample.Package) { return }
        $Watch.State = 'NeedIntelBaseline'; $Watch.Reason = ''
    }
    if ($Watch.InstanceId -and $Sample.InstanceId -and $Sample.InstanceId -ne $Watch.InstanceId) {
        Stop-Ax101Watch $Watch 'The device instance changed.'; return
    }
    if ($Watch.State -eq 'NeedIntelBaseline') {
        if ($Sample.State -ne 'IntelDriverActive' -or !$Sample.Package) { Stop-Ax101Watch $Watch 'A healthy signed Intel baseline is required.'; return }
        $Watch.InstanceId = $Sample.InstanceId
        $Watch.IntelService = $Sample.Service
        $Watch.IntelPackage = $Sample.Package
        $Watch.BaselineUtc = $Sample.AtUtc
        $Watch.State = 'AwaitingMarcoDrop'
        return
    }
    if ($Sample.Service -and $Sample.Service -notin @($Watch.IntelService,'MarcoDropAx101')) {
        Stop-Ax101Watch $Watch 'An unexpected driver owned the AX101.'; return
    }
    if ($Sample.State -in @('Missing','DeviceNotStarted','ChangedDuringRead','NoIdentitySample')) { return }
    if ($Sample.State -eq 'IntelDriverActive') {
        if (!(Test-Ax101SamePackage $Watch.IntelPackage $Sample.Package)) {
            Stop-Ax101Watch $Watch 'The signed Intel package does not match the baseline.'; return
        }
        if ($Watch.State -eq 'AwaitingIntel') {
            if ($Sample.AtUtc -le $Watch.AliveUtc) { Stop-Ax101Watch $Watch 'Intel restoration time did not follow ALIVE.'; return }
            $Watch.State = 'Verified'
            $Watch.RestoredUtc = $Sample.AtUtc
        } elseif ($Watch.D0SampleUtc) { Stop-Ax101Watch $Watch 'Intel returned before a valid ALIVE was observed.' }
        return
    }
    if ($Sample.State -ne 'HardwareIdentityRead' -or $Sample.Service -ne 'MarcoDropAx101' -or
        !$Sample.Package -or $Sample.Package.Provider -ne $Ax101DriverProvider) {
        Stop-Ax101Watch $Watch ('Unverified device observation: ' + $Sample.State); return
    }
    if (!$Watch.MarcoDropPackage) { $Watch.MarcoDropPackage = $Sample.Package }
    elseif (!(Test-Ax101SamePackage $Watch.MarcoDropPackage $Sample.Package)) {
        Stop-Ax101Watch $Watch 'The signed MarcoDrop package changed during the observation.'; return
    }
    $identity = $Sample.Identity
    $sampleTime = [datetimeoffset]::Parse($identity.SampledAtUtc).UtcDateTime
    $firmwareTime = [datetimeoffset]::Parse($identity.FirmwareObservedAtUtc).UtcDateTime
    if ($sampleTime -le $Watch.BaselineUtc -or $firmwareTime -lt $sampleTime -or $firmwareTime -gt $Sample.AtUtc -or
        ($Watch.D0SampleUtc -and $sampleTime -ne $Watch.D0SampleUtc)) {
        Stop-Ax101Watch $Watch 'Stale or changing D0 sample.'; return
    }
    $Watch.D0SampleUtc = $sampleTime
    $generation = $identity.RadioRuntime.Generation
    if ($Watch.Generation -and $generation -ne $Watch.Generation) { Stop-Ax101Watch $Watch 'Radio generation changed.'; return }
    if ($generation) { $Watch.Generation = $generation }
    if ($identity.FirmwareImageState -eq 'FirmwareAliveReceived' -and $identity.FirmwareAlive) {
        if (!$Watch.Alive) { $Watch.AliveUtc = $firmwareTime; $Watch.Alive = $identity.FirmwareAlive }
        elseif (!(Test-Ax101SameAlive $Watch.Alive $identity.FirmwareAlive)) {
            Stop-Ax101Watch $Watch 'Conflicting firmware ALIVE reports for the same D0 sample.'; return
        }
        $Watch.State = 'AwaitingIntel'
    } elseif ($Watch.Alive -or $identity.FirmwareImageState -notin @('Pending','ValidatedImageLayout','HostBootBuffersPrepared')) {
        Stop-Ax101Watch $Watch ('Firmware reported ' + $identity.FirmwareImageState)
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    $watch = New-Ax101Watch
    $deadline = [Diagnostics.Stopwatch]::StartNew()
    try {
        $boot = (Get-CimInstance Win32_OperatingSystem -Property LastBootUpTime -OperationTimeoutSec 8 -ErrorAction Stop).LastBootUpTime.ToUniversalTime()
        do {
            $sample = Get-Ax101RoundTripSnapshot $boot
            if ($Observe -and $deadline.Elapsed.TotalSeconds -gt $TimeoutSeconds) { break }
            Update-Ax101Watch $watch $sample
            if (!$Observe -or $watch.State -in @('Verified','Unverified')) { break }
            if ($deadline.Elapsed.TotalSeconds -ge $TimeoutSeconds) { break }
            Start-Sleep -Milliseconds 350
        } while ($deadline.Elapsed.TotalSeconds -lt $TimeoutSeconds)
        if ($Observe -and $watch.State -notin @('Verified','Unverified')) { $watch.Reason = 'Timed out before a complete observed round trip.' }
    } catch { Stop-Ax101Watch $watch $_.Exception.Message }
    if ($Json) { $watch | ConvertTo-Json -Depth 5 } else { $watch }
    if ($watch.State -eq 'Verified') { exit 0 }
    exit 1
}
