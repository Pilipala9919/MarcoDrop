# SPDX-License-Identifier: GPL-3.0-only
# Runs one pinned AX101 probe and restores the previous binding. The active
# cold-clock package additionally requires -RunColdClock. Buffer capability
# has its own selector; omit -RunHardwareTest for its read-only preflight.
# Exit 2 means a fresh negative buffer result with successful recovery and cleanup.
# The explicitly supplied certificate hash must come from the known release.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PackageDirectory,
    [Parameter(Mandatory)][string]$CertificateFile,
    [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$ExpectedCertificateSha256,
    [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$ExpectedCatalogSha256,
    [Parameter(Mandatory)][string]$IntelBaseline,
    [Parameter(Mandatory)][string]$ReportFile,
    [switch]$RunHardwareTest,
    [switch]$RunColdClock,
    [switch]$RunBufferCapability,
    [switch]$TraceFramework
)

$ErrorActionPreference = 'Stop'
if ($RunColdClock -and !$RunHardwareTest) { throw '-RunColdClock requires -RunHardwareTest.' }
if ($RunColdClock -and $RunBufferCapability) { throw 'Select a single probe experiment.' }
. (Join-Path $PSScriptRoot '../Ax101Identity/IntelHandback.ps1')
. (Join-Path $PSScriptRoot 'ProbePackageStore.ps1')

function Write-TrialEvent([string]$Name, $Details) {
    $entry = [ordered]@{ Utc=[datetime]::UtcNow.ToString('o'); Event=$Name; Details=$Details }
    $script:journal.WriteLine(($entry | ConvertTo-Json -Depth 6 -Compress))
    $script:journal.Flush()
}

function Confirm-OriginalIntel {
    $active = Get-HandbackDevice
    if ($active.Owner -ne 'Intel' -or !$active.Healthy) { throw 'The original Intel driver is not active and healthy.' }
    Test-HandbackBaseline $savedIntel $active
    return $active
}

function Get-StagedCopy {
    return @(Get-ProbeStagedPackages -InfPath $trialInf -ExpectedCatalogSha256 $ExpectedCatalogSha256)
}

function Get-IntelWirelessStatus {
    $adapters = @(Get-NetAdapter -Physical -ErrorAction Stop)
    $wlan = @($adapters | Where-Object PnPDeviceID -eq $savedIntel.InstanceId)
    if ($wlan.Count -ne 1) { throw 'Could not match the Wi-Fi interface to the Intel baseline.' }
    $details = @(& "$env:SystemRoot/System32/netsh.exe" wlan show drivers "interface=$($wlan[0].Name)")
    $capable = $LASTEXITCODE -eq 0 -and [bool]($details -match '802\.11ax') -and
        [bool]($details -match [regex]::Escape($savedIntel.Version))
    [pscustomobject]@{
        WlanDriverResponding = $capable
        Status = [string]$wlan[0].Status
        WiredUp = [bool]($adapters | Where-Object { $_.MediaType -eq '802.3' -and $_.Status -eq 'Up' })
    }
}

function Set-TrialTrust([string]$StoreName, [bool]$Add) {
    $store = [Security.Cryptography.X509Certificates.X509Store]::new($StoreName,'LocalMachine')
    try {
        $store.Open([Security.Cryptography.X509Certificates.OpenFlags]'ReadWrite, OpenExistingOnly')
        $matches = @($store.Certificates.Find('FindByThumbprint',$trialCert.Thumbprint,$false))
        foreach ($match in $matches) {
            if ([Convert]::ToBase64String($match.RawData) -cne [Convert]::ToBase64String($trialCert.RawData)) {
                throw 'A certificate with the same lookup thumbprint differs.'
            }
        }
        if ($Add -and !$matches.Count) {
            $store.Add($trialCert)
            $addedTrust.Add($StoreName)
        } elseif (!$Add -and $matches.Count) { $store.Remove($trialCert) }
        $present = $store.Certificates.Find('FindByThumbprint',$trialCert.Thumbprint,$false).Count -gt 0
        if ($present -ne $Add) { throw "Could not confirm requested trust state in $StoreName." }
        Write-TrialEvent 'CertificateStore' @{Store=$StoreName; Present=$present}
    } finally { $store.Close() }
}

function Test-RecoveryContext {
    $fp = Get-HandbackFingerprint $savedIntel.Inf
    foreach ($field in 'OriginalInf','InfSha256','Catalog','CatalogSha256','Certificate') {
        if ($fp.$field -ne $savedIntel.$field) { return $false }
    }
    if (@(Get-StagedCopy) -notcontains $published) { return $false }
    $nodes = @(Get-PnpDevice -PresentOnly -InstanceId ($ProbeHardwareId + '\*') -ErrorAction Stop)
    if ($nodes.Count -ne 1 -or $nodes[0].InstanceId -ne $savedIntel.InstanceId) { return $false }
    $p = Read-ProbeProperties $savedIntel.InstanceId
    if (@($p.HardwareIds) -notcontains $ProbeHardwareId) { return $false }
    if ($p.DriverInfPath -and $p.DriverInfPath -notin @($savedIntel.Inf,$published)) { return $false }
    if ($p.Service -and $p.Service -notin @($savedIntel.Service,'WUDFRd')) { return $false }
    if ($p.DriverProvider -and $p.DriverProvider -notin @($savedIntel.Provider,$ProbeProvider)) { return $false }
    return $true
}

$trialInf = (Get-Item -LiteralPath (Join-Path $PackageDirectory 'MarcoDropAx101Identity.inf')).FullName
$trialCat = Join-Path $PackageDirectory 'MarcoDropAx101Identity.cat'
$trialCert = [Security.Cryptography.X509Certificates.X509Certificate2]::new((Get-Item -LiteralPath $CertificateFile).FullName)
$savedIntel = Get-Content -LiteralPath $IntelBaseline -Raw | ConvertFrom-Json
$reportPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ReportFile)
$file = [IO.File]::Open($reportPath,'CreateNew','Write','Read')
$journal = [IO.StreamWriter]::new($file,[Text.UTF8Encoding]::new($false))
$addedTrust = [Collections.Generic.List[string]]::new()
$failures = [Collections.Generic.List[string]]::new()
$published = $null
$newPackage = $false
$stagingAttempted = $false
$bindAttempted = $false
$intelHealthy = $false
$identity = $null
$bufferOutcome = $null
$trialPdoName = $null
$before = @()
$tracing = $false
$traceSession = 'MarcoDrop-Identity-' + [guid]::NewGuid().ToString('N')
$traceFile = [IO.Path]::ChangeExtension($reportPath,'.etl')
$logman = Join-Path $env:SystemRoot 'System32/logman.exe'
try {
    Write-TrialEvent 'Starting' @{Applying=[bool]$RunHardwareTest; Instance=$savedIntel.InstanceId}
    $verified = & (Join-Path $PSScriptRoot 'Verify-Package.ps1') -PackageDirectory $PackageDirectory -CertificateFile $CertificateFile -ExpectedCertificateSha256 $ExpectedCertificateSha256 -Json
    if ($LASTEXITCODE -ne 0) { throw ($verified -join ' ') }
    if ((Get-FileHash -LiteralPath $trialCat).Hash -ne $ExpectedCatalogSha256) { throw 'The catalog differs from the approved artifact.' }
    $packageInfo = $verified | ConvertFrom-Json
    $driverVersion = $packageInfo.DriverVersion
    Write-TrialEvent 'PackageVerified' $packageInfo
    $expectedRecord = Get-ProbeTrialRecordVersion $driverVersion $RunHardwareTest $RunColdClock $RunBufferCapability
    $envState = Get-Ax101Environment
    if (!$envState.SecureBoot -or $envState.Conflicts.Count -or $envState.UnidentifiedProcesses.Count) { throw 'Secure Boot and an idle nekodrop environment could not be confirmed.' }
    Write-TrialEvent 'EnvironmentVerified' $envState
    $original = Confirm-OriginalIntel
    if (!('MarcoDrop.IntelHandback' -as [type])) { Add-Type -Path (Join-Path $PSScriptRoot '../Ax101Identity/IntelHandback.cs') }
    $selection = [MarcoDrop.IntelHandback]::SelectIntel($savedIntel.InstanceId,$savedIntel.Inf,$savedIntel.Provider,$savedIntel.Version,$savedIntel.Section,$savedIntel.Model,$false,$null)
    if ($selection -ne 'CandidateVerified') { throw 'Intel recovery candidate was not verified.' }
    $intelHealthy = $true
    Write-TrialEvent 'IntelBaseline' $original
    $before = @(Get-StagedCopy)
    Write-TrialEvent 'OriginalProbePackages' @{Published=$before}
    if ($RunColdClock -or $RunBufferCapability) {
        $beforeWireless = Get-IntelWirelessStatus
        Write-TrialEvent 'WirelessBefore' $beforeWireless
        if (!$beforeWireless.WiredUp -or !$beforeWireless.WlanDriverResponding) {
            throw 'The wired fallback and original AX101 WLAN capabilities are required for this trial.'
        }
    }
    if ($RunHardwareTest) {
        if (!([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'An elevated shell is required for the hardware test.' }
        if ($TraceFramework) {
            # Both releases use a bounded ETW session. The diagnostic release
            # reports its own callback statuses; v1 only has system UMDF events.
            if ([IO.File]::Exists($traceFile)) { throw 'The trace destination exists.' }
            $provider = if ($driverVersion -eq '0.1.0.1') { '{2e35aaeb-857f-4beb-a418-2e6c0e54d988}' } else { '{15f1f808-54aa-475d-825c-e511a40854cd}' }
            $msg = & $logman start $traceSession -ets -p $provider '0xffffffffffffffff' 5 -o $traceFile -f bincirc -max 8
            if ($LASTEXITCODE -ne 0) { throw "Could not start the identity lifecycle trace: $msg" }
            $tracing = $true
            Write-TrialEvent 'FrameworkTraceStarted' @{Session=$traceSession; Provider=$provider}
        }
        Set-TrialTrust Root $true
        Set-TrialTrust TrustedPublisher $true
        if ((Get-AuthenticodeSignature -LiteralPath $trialCat).Status -ne 'Valid') { throw 'Windows did not trust the probe catalog after certificate installation.' }
        $stagingAttempted = $true
        $package = Add-ProbePackage -InfPath $trialInf -ExpectedCatalogSha256 $ExpectedCatalogSha256
        $published = $package.PublishedInf
        $newPackage = $package.Added -and $before -notcontains $published
        Write-TrialEvent 'ProbeStaged' @{Published=$published; Added=$newPackage}
        $recheck = [Func[bool]]{ $null=Confirm-OriginalIntel; return (@(Get-StagedCopy) -contains $published) }
        if ($RunBufferCapability) {
            try {
                $pdo = Get-PnpDeviceProperty -InstanceId $savedIntel.InstanceId -KeyName DEVPKEY_Device_PDOName -ErrorAction Stop
                if ($pdo.InstanceId -eq $savedIntel.InstanceId -and $pdo.Type -eq 'String' -and $pdo.Data -like '\Device\*') {
                    $trialPdoName = $pdo.Data
                }
            } catch { Write-TrialEvent 'PdoNameUnavailable' $_.Exception.GetBaseException().Message }
        }
        $start = [datetime]::UtcNow
        $bindAttempted = $true
        $intelHealthy = $false
        Write-TrialEvent 'BindingProbe' @{Published=$published; Instance=$savedIntel.InstanceId}
        $install = [MarcoDrop.IntelHandback]::SelectIdentity($savedIntel.InstanceId,$published,$driverVersion,$true,$recheck)
        Write-TrialEvent 'BindResult' $install
        if ($TraceFramework) {
            $serviceKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\WUDF\Services\MarcoDropAx101Identity'
            $registration = Get-ItemProperty -LiteralPath $serviceKey -ErrorAction SilentlyContinue
            $where = if ($registration.ImagePath) { [Environment]::ExpandEnvironmentVariables($registration.ImagePath) }
            if ($where -like '\SystemRoot\*') { $where=Join-Path $env:SystemRoot $where.Substring(12) }
            if ($where -like 'System32\*') { $where=Join-Path $env:SystemRoot $where }
            Write-TrialEvent 'FrameworkRegistration' @{
                KeyPresent=($null -ne $registration); Major=$registration.WdfMajorVersion; Minor=$registration.WdfMinorVersion
                ImagePath=$registration.ImagePath; ResolvedPath=$where; Exists=([bool]($where -and [IO.File]::Exists($where)))
            }
        }
        if ($install -eq 'RebootRequired') { throw 'Probe binding requested a reboot.' }
        $timer = [Diagnostics.Stopwatch]::StartNew()
        do {
            try {
                $sample = Get-MarcoUserRadioProbe
                Write-TrialEvent 'HardwareSample' $sample
                if ($sample.State -eq 'HardwareIdentityRead' -and $sample.InstanceId -eq $savedIntel.InstanceId -and
                    $sample.RecordVersion -eq $expectedRecord -and
                    $sample.PublishedInf -eq $published -and [datetimeoffset]::Parse($sample.SampledAtUtc).UtcDateTime -ge $start) {
                    $identity=$sample
                    break
                }
            } catch { Write-TrialEvent 'TransientProbeRead' $_.Exception.Message }
            Start-Sleep -Milliseconds 500
        } while ($timer.Elapsed.TotalSeconds -lt 18)
        if (!$identity) { throw 'No fresh, verified identity record was observed.' }
        if ($RunBufferCapability) {
            $bufferOutcome = $identity.BufferCapability.Result
            Write-TrialEvent 'BufferCapabilityResult' $identity.BufferCapability
        }
        if ($RunColdClock) {
            Write-TrialEvent 'ColdClockResult' $identity.ColdClock
            if (!$identity.ColdClock.ClockReadyObserved -or !$identity.ColdClock.ControlsRestored -or
                $identity.ColdClock.AttemptReason -ne 'None' -or $identity.ColdClock.CleanupReason -ne 'None') {
                throw ('Cold-clock trial incomplete. Attempt={0}, cleanup={1}' -f $identity.ColdClock.AttemptReason,$identity.ColdClock.CleanupReason)
            }
        }
    }
} catch {
    $failures.Add($_.Exception.GetBaseException().Message)
    Write-TrialEvent 'TestError' @{Message=$failures[$failures.Count-1]; Where=$_.ScriptStackTrace; Code=$_.FullyQualifiedErrorId}
} finally {
    $end = [datetime]::UtcNow
    # Restore before removing a package that might still be bound. Never force an uninstall or reboot.
    if ($bindAttempted) {
        try {
            try { $post = Confirm-OriginalIntel; $intelHealthy=$true } catch { $intelHealthy=$false }
            if (!$intelHealthy) {
                $restoreCheck = [Func[bool]]{ return (Test-RecoveryContext) }
                $restored = [MarcoDrop.IntelHandback]::SelectIntelAfterProbe($savedIntel.InstanceId,$savedIntel.Inf,$savedIntel.Provider,$savedIntel.Version,$savedIntel.Section,$savedIntel.Model,$published,$restoreCheck)
                Write-TrialEvent 'RecoveryInstall' $restored
                $timer = [Diagnostics.Stopwatch]::StartNew()
                do {
                    try { $post=Confirm-OriginalIntel; $intelHealthy=$true; break } catch { $lastError=$_.Exception.Message }
                    Start-Sleep -Milliseconds 600
                } while ($timer.Elapsed.TotalSeconds -lt 25)
                if (!$intelHealthy) { throw "Original Intel binding could not be verified: $lastError" }
            }
            Write-TrialEvent 'IntelAfterTrial' $post
            if ($RunColdClock -or $RunBufferCapability) {
                $timer = [Diagnostics.Stopwatch]::StartNew()
                $wirelessReady = $false
                do {
                    try {
                        $wireless = Get-IntelWirelessStatus
                        $wirelessReady = $wireless.WlanDriverResponding -and
                            ($beforeWireless.Status -ne 'Up' -or $wireless.Status -eq 'Up')
                    } catch { $wireless = $null }
                    if (!$wirelessReady) { Start-Sleep -Milliseconds 500 }
                } while (!$wirelessReady -and $timer.Elapsed.TotalSeconds -lt 20)
                Write-TrialEvent 'WirelessAfter' $wireless
                if (!$wirelessReady) { throw 'Intel is bound but WLAN recovery could not be confirmed.' }
            }
        } catch { $failures.Add($_.Exception.GetBaseException().Message); Write-TrialEvent 'RecoveryError' $failures[$failures.Count-1] }
        finally {
            try { [MarcoDrop.IntelHandback]::FinishIdentityTrial($savedIntel.InstanceId,$published) }
            catch { $failures.Add($_.Exception.GetBaseException().Message); Write-TrialEvent 'CloseTrialError' $failures[$failures.Count-1] }
        }
    }
    if ($tracing) {
        try {
            $msg = & $logman stop $traceSession -ets
            if ($LASTEXITCODE -ne 0) { throw "ETW stop failed: $msg" }
            Write-TrialEvent 'FrameworkTraceStopped' $traceSession
        } catch { $failures.Add($_.Exception.GetBaseException().Message); Write-TrialEvent 'TraceCleanupError' $failures[$failures.Count-1] }
    }
    if ($RunBufferCapability -and $bindAttempted) {
        # Recovery takes priority. Query the existing System log only for
        # the binding interval. Each event identifies its matching device,
        # driver service or DLL in the report.
        try {
            $events = @(Read-ProbeBufferFrameworkEvents $savedIntel.InstanceId $trialPdoName $start $end)
            Write-TrialEvent 'BufferFrameworkEvents' @{StartUtc=$start.ToString('o'); EndUtc=$end.ToString('o'); MatchedEvents=$events}
        } catch { Write-TrialEvent 'BufferFrameworkEventsUnavailable' $_.Exception.GetBaseException().Message }
    }
    if ($stagingAttempted -and $intelHealthy) {
        try {
            $after = @(Get-StagedCopy)
            if (!$published -and $before.Count -eq 0 -and $after.Count -eq 1) { $published=$after[0]; $newPackage=$true }
            if ($newPackage -and $after -contains $published) {
                Remove-ProbePackage -PublishedInf $published -InfPath $trialInf -ExpectedCatalogSha256 $ExpectedCatalogSha256
            }
            $remaining = @(Get-StagedCopy)
            Write-TrialEvent 'PackageCleanup' @{Before=$before; After=$remaining}
            if (($before -join ',') -ne ($remaining -join ',')) { throw 'Probe packages did not return to their initial state.' }
        } catch { $failures.Add($_.Exception.GetBaseException().Message); Write-TrialEvent 'PackageCleanupError' $failures[$failures.Count-1] }
    }
    try {
        foreach ($storeName in 'TrustedPublisher','Root') {
            if ($addedTrust.Contains($storeName)) {
                try { Set-TrialTrust $storeName $false } catch { $failures.Add($_.Exception.GetBaseException().Message); Write-TrialEvent 'TrustCleanupError' $failures[$failures.Count-1] }
            }
        }
        Write-TrialEvent 'Completed' @{IntelHealthy=$intelHealthy; Identity=$identity; FirmwareAlive=$null; BufferCapabilityOutcome=$bufferOutcome; Errors=$failures.ToArray()}
    } finally { $journal.Dispose(); $trialCert.Dispose() }
}
if ($failures.Count) { exit 1 }
if ($RunBufferCapability -and $RunHardwareTest -and $bufferOutcome -ne 'BufferAllocatedReleased') { exit 2 }
exit 0
