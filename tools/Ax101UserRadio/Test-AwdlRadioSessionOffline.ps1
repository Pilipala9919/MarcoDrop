# SPDX-License-Identifier: GPL-3.0-only
# Offline simulation tests for Invoke-AwdlRadioSession.ps1:
# Zero hardware driver switching, zero LocalMachine certificate store touches, zero elevation.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Invoke-AwdlRadioSession.ps1')

$checks = 0
function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw "Offline session check failed: $Message" }
    $script:checks++
}

$tempRoot = Join-Path ([IO.Path]::GetTempPath()) ('marcodrop-session-offline-' + [guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory -Path $tempRoot -Force)
$outerLeaseDirEnv = $env:MARCODROP_DEVICE_LEASE_DIR
$env:MARCODROP_DEVICE_LEASE_DIR = Join-Path $tempRoot 'canonical-lease-root'

try {
    # 1. MDU8 backward compatibility + MDU9 synthetic queue fault summary & fast-recovery accounting
    $mdu8 = [byte[]]::new(344)
    [Text.Encoding]::ASCII.GetBytes('MDU8').CopyTo($mdu8, 0)
    [BitConverter]::GetBytes([uint32]8).CopyTo($mdu8, 4)
    [BitConverter]::GetBytes([uint32]0x430).CopyTo($mdu8, 8)
    [BitConverter]::GetBytes([uint32]0x10c000).CopyTo($mdu8, 12)
    [BitConverter]::GetBytes([datetime]::UtcNow.ToFileTimeUtc()).CopyTo($mdu8, 16)
    [BitConverter]::GetBytes([uint32]8).CopyTo($mdu8, 32)
    [BitConverter]::GetBytes([uint32]6).CopyTo($mdu8, 40)
    [BitConverter]::GetBytes([uint16]0xCAFE).CopyTo($mdu8, 44)
    [BitConverter]::GetBytes([uint32]3).CopyTo($mdu8, 72)
    [BitConverter]::GetBytes([uint32]0x2000000C).CopyTo($mdu8, 200)
    [BitConverter]::GetBytes([uint32]0x00120517).CopyTo($mdu8, 204)
    [BitConverter]::GetBytes([uint32]3).CopyTo($mdu8, 208) # Fault
    [BitConverter]::GetBytes([Convert]::ToUInt32('C0000186', 16)).CopyTo($mdu8, 212)

    $decoded8 = Read-UmdfRadio $mdu8
    Assert-True ($null -ne $decoded8 -and $decoded8.ProbeState -eq 'AwdlRadioFault') 'MDU8 fault decoded'
    Assert-True (Test-IsTerminalRadioFault $decoded8) 'MDU8 terminal fault detected'
    $msg8 = Format-RadioFaultSummary $decoded8
    Assert-True ($msg8.Contains('0xC0000186') -and $msg8.Contains('0x2000000C/0x00120517')) 'MDU8 fault summary preserves Run-5 header'

    # Synthetic MDU9 (384B) test input: SCD_QUEUE_CONFIG_CMD failure flags, duplicate queue, and HostQ0AckFailed
    $mdu9 = [byte[]]::new(384)
    [Array]::Copy($mdu8, $mdu9, 344)
    [Text.Encoding]::ASCII.GetBytes('MDU9').CopyTo($mdu9, 0)
    [BitConverter]::GetBytes([uint32]9).CopyTo($mdu9, 4)
    [BitConverter]::GetBytes([uint32]5).CopyTo($mdu9, 344) # DiscoveryQueueCfg
    [BitConverter]::GetBytes([uint32]7).CopyTo($mdu9, 348) # HostQ0AckFailed
    [BitConverter]::GetBytes([Convert]::ToUInt32('C0000186', 16)).CopyTo($mdu9, 352)
    $mdu9[356] = 5; $mdu9[357] = 0x17; $mdu9[358] = 0x12; $mdu9[359] = 3
    [BitConverter]::GetBytes([uint16]8).CopyTo($mdu9, 360)
    [BitConverter]::GetBytes([uint16]5).CopyTo($mdu9, 362)
    [BitConverter]::GetBytes([uint16]0).CopyTo($mdu9, 364)
    [BitConverter]::GetBytes([uint16]9).CopyTo($mdu9, 366)
    [BitConverter]::GetBytes([uint16]0x1234).CopyTo($mdu9, 368)
    $mdu9[370] = 1; $mdu9[371] = 1; $mdu9[372] = 1
    $decoded9 = Read-UmdfRadio $mdu9
    Assert-True ($decoded9.ProbeState -eq 'AwdlRadioFault' -and $decoded9.Radio.Diagnostics.FaultReason -eq 'HostQ0AckFailed') 'MDU9 HostQ0AckFailed decoded'
    $msg9 = Format-RadioFaultSummary $decoded9
    Assert-True ($msg9.Contains('Stage=DiscoveryQueueCfg') -and $msg9.Contains('Reason=HostQ0AckFailed') -and
        $msg9.Contains('Cmd=0x05:0x17') -and $msg9.Contains('Seq=0x12') -and $msg9.Contains('PayloadBytes=8') -and
        $msg9.Contains('Queue=5') -and $msg9.Contains('WritePtr=9')) 'MDU9 fault summary distinguishes stage, reason and queue fields'

    # 2. Separate SessionResult / WlanRecovery / CleanupResult accounting:
    #    (a) Desktop fault + successful Intel/WLAN recovery -> Session fails, Recovery & Cleanup succeed!
    $cleanStopBytes = [byte[]]::new(384)
    [Array]::Copy($mdu9, $cleanStopBytes, 384)
    [BitConverter]::GetBytes([uint32]0).CopyTo($cleanStopBytes, 184) # MappedAwePages = 0
    [BitConverter]::GetBytes([uint32]0).CopyTo($cleanStopBytes, 208) # Inactive
    $cleanStopSample = Read-UmdfRadio $cleanStopBytes
    Assert-True ($cleanStopSample.ProbeState -eq 'AwdlRadioStopped') 'Post-fault clean stop sample is AwdlRadioStopped'
    Assert-True ($cleanStopSample.Radio.Diagnostics.LastFaultStatus -eq '0xC0000186') 'Post-stop sample preserves prior LastFaultStatus'

    $recErrs = [System.Collections.Generic.List[string]]::new()
    $clnErrs = [System.Collections.Generic.List[string]]::new()
    $acctOk = Evaluate-StopAndRecoveryAccounting -StopSample $cleanStopSample -IntelRestored $true `
        -WirelessAfter ([pscustomobject]@{ WlanDriverResponding = $true }) -WlanWaitTimedOut $false `
        -RecoveryErrors $recErrs -CleanupErrors $clnErrs
    Assert-True ($acctOk.RadioStoppedCleanly -and $recErrs.Count -eq 0 -and $clnErrs.Count -eq 0) 'Clean recovery + stop has zero recovery/cleanup errors'

    #    (b) WLAN recovery timeout -> surfaces in RecoveryErrors!
    $recTimeoutErrs = [System.Collections.Generic.List[string]]::new()
    $clnTimeoutErrs = [System.Collections.Generic.List[string]]::new()
    [void](Evaluate-StopAndRecoveryAccounting -StopSample $cleanStopSample -IntelRestored $true `
        -WirelessAfter ([pscustomobject]@{ WlanDriverResponding = $false }) -WlanWaitTimedOut $true `
        -RecoveryErrors $recTimeoutErrs -CleanupErrors $clnTimeoutErrs)
    Assert-True ($recTimeoutErrs.Count -eq 1 -and $recTimeoutErrs[0] -match 'timed out') 'WLAN response timeout recorded as recovery error'

    #    (c) AWE page release failure -> surfaces in CleanupErrors with UnreleasedAwePages!
    $leakStopBytes = [byte[]]::new(384)
    [Array]::Copy($cleanStopBytes, $leakStopBytes, 384)
    [BitConverter]::GetBytes([uint16]652).CopyTo($leakStopBytes, 378)
    [BitConverter]::GetBytes([Convert]::ToUInt32('C00000A0', 16)).CopyTo($leakStopBytes, 380)
    $leakStopSample = Read-UmdfRadio $leakStopBytes
    $recLeakErrs = [System.Collections.Generic.List[string]]::new()
    $clnLeakErrs = [System.Collections.Generic.List[string]]::new()
    $acctLeak = Evaluate-StopAndRecoveryAccounting -StopSample $leakStopSample -IntelRestored $true `
        -WirelessAfter ([pscustomobject]@{ WlanDriverResponding = $true }) -WlanWaitTimedOut $false `
        -RecoveryErrors $recLeakErrs -CleanupErrors $clnLeakErrs
    Assert-True (-not $acctLeak.RadioStoppedCleanly -and $acctLeak.UnreleasedAwePages -eq 652 -and $clnLeakErrs.Count -eq 1) 'Unreleased AWE pages recorded in cleanup errors'

    # 3. Pre-existing certificate with identical Subject CN=MarcoDrop AX101 UMDF development preserved!
    $mockStores = @{
        Root = [ordered]@{ '1111111111111111111111111111111111111111' = 'CN=MarcoDrop AX101 UMDF development' }
        TrustedPublisher = [ordered]@{
            '1111111111111111111111111111111111111111' = 'CN=MarcoDrop AX101 UMDF development'
            '2222222222222222222222222222222222222222' = 'CN=MarcoDrop AX101 UMDF development'
        }
    }
    $storeAdapter = [pscustomobject]@{
        Contains = { param($s, $t) return $mockStores[$s].Contains($t) }
        Add = { param($s, $c) $mockStores[$s][$c.Thumbprint.ToUpperInvariant()] = $c.Subject }
        RemoveByThumbprint = {
            param($s, $t)
            if ($mockStores[$s].Contains($t)) { $mockStores[$s].Remove($t); return $true }
            return $false
        }
    }
    $fakeTrialCert = [pscustomobject]@{
        Thumbprint = '2222222222222222222222222222222222222222'
        Subject = 'CN=MarcoDrop AX101 UMDF development'
    }
    # Create a real in-memory ephemeral X509Certificate2 (never added to any OS store!)
    $rsa = [Security.Cryptography.RSA]::Create(2048)
    try {
        $req = [Security.Cryptography.X509Certificates.CertificateRequest]::new(
            'CN=MarcoDrop AX101 UMDF development', $rsa,
            [Security.Cryptography.HashAlgorithmName]::SHA256,
            [Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $ephemCert = $req.CreateSelfSigned([DateTimeOffset]::UtcNow.AddMinutes(-5), [DateTimeOffset]::UtcNow.AddDays(1))
        try {
            $thumbNew = $ephemCert.Thumbprint.ToUpperInvariant()
            # Pre-seed TrustedPublisher with $ephemCert so Root adds it while TrustedPublisher already had it!
            $mockStores['TrustedPublisher'][$thumbNew] = $ephemCert.Subject
            $addedSessionCerts = [System.Collections.Generic.List[object]]::new()
            Add-SessionCertificate -StoreName 'Root' -Cert $ephemCert -AddedList $addedSessionCerts -StoreAdapter $storeAdapter
            Add-SessionCertificate -StoreName 'TrustedPublisher' -Cert $ephemCert -AddedList $addedSessionCerts -StoreAdapter $storeAdapter
            Assert-True ($addedSessionCerts.Count -eq 1 -and $addedSessionCerts[0].StoreName -eq 'Root') 'Only newly added store/thumbprint recorded'
            $removed = @(Remove-SessionCertificates -AddedEntries $addedSessionCerts -StoreAdapter $storeAdapter)
            Assert-True ($removed.Count -eq 1 -and $removed[0] -eq "Root:$thumbNew") 'Removed only Root:newThumb'
            Assert-True ($mockStores['Root'].Contains('1111111111111111111111111111111111111111')) 'Pre-existing Root dev cert preserved'
            Assert-True ($mockStores['TrustedPublisher'].Contains('1111111111111111111111111111111111111111')) 'Pre-existing TrustedPublisher dev cert #1 preserved'
            Assert-True ($mockStores['TrustedPublisher'].Contains($thumbNew)) 'Pre-existing TrustedPublisher trial cert preserved'
        } finally { $ephemCert.Dispose() }
    } finally { $rsa.Dispose() }

    # 4. Consecutive 2-round watchdog ownership & revocation simulation
    $wdDir = Join-Path $tempRoot 'watchdog'
    $savedIntel = [pscustomobject]@{
        InstanceId = "$ProbeHardwareId\3&0A0B0C0D&0&01"
        Inf = 'oem12.inf'; Provider = 'Intel'; Version = '23.150.0.4'; Section = 'Install'; Model = 'AX101'
    }
    # Round 1 normal exit -> Stop-CrashSafetyWatchdog revokes manifest
    $wd1 = Register-SessionWatchdogState -SessionId 'round1_normal' -OwnerPid 90001 `
        -InstanceId $savedIntel.InstanceId -HardwareId $ProbeHardwareId -PublishedInf 'oem45.inf' `
        -AddedPackage $true -AddedCertificates @() -StateDirectory $wdDir
    Assert-True (Stop-CrashSafetyWatchdog $wd1) 'Round 1 normal exit revoked watchdog'
    Assert-True (-not (Test-ShouldWatchdogRecover -ManifestPath $wd1.ManifestPath -ActiveOwnerPath $wd1.ActiveOwnerPath `
        -IsPidAliveFn { return $false } -ReadDevicePropsFn {
            return @{ InstanceId = $savedIntel.InstanceId; HardwareIds = @($ProbeHardwareId); Service = 'WUDFRd'; DriverProvider = 'MarcoDrop UMDF contributors'; DriverInfPath = 'oem45.inf' }
        })) 'Revoked Round 1 watchdog never triggers'

    # Round 1 crashes (unrevoked), Round 2 immediately takes over NIC with live PID 90002 -> Round 1 delayed watchdog MUST NOT interfere!
    $wdCrash1 = Register-SessionWatchdogState -SessionId 'round1_crashed' -OwnerPid 90011 `
        -InstanceId $savedIntel.InstanceId -HardwareId $ProbeHardwareId -PublishedInf 'oem45.inf' `
        -AddedPackage $true -AddedCertificates @([pscustomobject]@{ StoreName = 'Root'; Thumbprint = '1111111111111111111111111111111111111111' }) `
        -StateDirectory $wdDir
    $wdRound2 = Register-SessionWatchdogState -SessionId 'round2_active' -OwnerPid 90022 `
        -InstanceId $savedIntel.InstanceId -HardwareId $ProbeHardwareId -PublishedInf 'oem45.inf' `
        -AddedPackage $false -AddedCertificates @() -StateDirectory $wdDir
    $restoredCalls = 0
    $r1Attempt = Invoke-WatchdogRecoveryIfOwned -ManifestPath $wdCrash1.ManifestPath -ActiveOwnerPath $wdCrash1.ActiveOwnerPath `
        -SavedIntel $savedIntel `
        -IsPidAliveFn { param($p) return ($p -eq 90022) } `
        -ReadDevicePropsFn {
            return @{ InstanceId = $savedIntel.InstanceId; HardwareIds = @($ProbeHardwareId); Service = 'WUDFRd'; DriverProvider = 'MarcoDrop UMDF contributors'; DriverInfPath = 'oem45.inf' }
        } `
        -RestoreIntelFn { $script:restoredCalls++ } `
        -CertStoreAdapter $storeAdapter
    Assert-True (-not $r1Attempt.Recovered -and $restoredCalls -eq 0) 'Stale Round 1 watchdog blocked while Round 2 owns session'
    Assert-True ($mockStores['Root'].Contains('1111111111111111111111111111111111111111')) 'Stale Round 1 watchdog did not remove certs during Round 2'

    # Also verify INF mismatch blocks stale watchdog even after Round 2 exits
    [void](Stop-CrashSafetyWatchdog $wdRound2)
    $r1WrongInf = Invoke-WatchdogRecoveryIfOwned -ManifestPath $wdCrash1.ManifestPath -ActiveOwnerPath $wdCrash1.ActiveOwnerPath `
        -SavedIntel $savedIntel `
        -IsPidAliveFn { return $false } `
        -ReadDevicePropsFn {
            return @{ InstanceId = $savedIntel.InstanceId; HardwareIds = @($ProbeHardwareId); Service = 'WUDFRd'; DriverProvider = 'MarcoDrop UMDF contributors'; DriverInfPath = 'oem99.inf' }
        } `
        -RestoreIntelFn { $script:restoredCalls++ } `
        -CertStoreAdapter $storeAdapter
    Assert-True (-not $r1WrongInf.Recovered -and $restoredCalls -eq 0) 'Watchdog rejects mismatched OEM INF'

    # Genuine crashed owner with matching InstanceId, HardwareId, PublishedInf, PackageIdentity and Arrival recovers Intel cleanly
    $mockStores['Root']['AABBCCDDEEFF00112233445566778899AABBCCDD'] = 'CN=MarcoDrop AX101 UMDF development'
    $genuinePkgId = 'NAME=marcodropax101firmware.inf;INF=' + ('A'*64) + ';CAT=' + ('B'*64) + ';DLL=' + ('C'*64)
    $genuineArrUtc = [datetime]::UtcNow.AddMinutes(-2)
    $wdGenuine = Register-SessionWatchdogState -SessionId 'round3_genuine_crash' -OwnerPid 90033 `
        -InstanceId $savedIntel.InstanceId -HardwareId $ProbeHardwareId -PublishedInf 'oem46.inf' `
        -AddedPackage $true -AddedCertificates @([pscustomobject]@{ StoreName = 'Root'; Thumbprint = 'AABBCCDDEEFF00112233445566778899AABBCCDD' }) `
        -StateDirectory $wdDir -PackageIdentity $genuinePkgId
    Update-SessionWatchdogStage $wdGenuine -BoundArrivalFileTimeUtc ($genuineArrUtc.ToUniversalTime().ToFileTimeUtc())
    $removedInfs = @()
    $script:mockBoundToIntel = $false
    $r3Recover = Invoke-WatchdogRecoveryIfOwned -ManifestPath $wdGenuine.ManifestPath -ActiveOwnerPath $wdGenuine.ActiveOwnerPath `
        -SavedIntel ([pscustomobject]@{ InstanceId = $savedIntel.InstanceId; Service = 'Netwtw14'; Inf = $savedIntel.Inf; Provider = 'Intel'; Version = '23.150.0.4' }) `
        -IsPidAliveFn { return $false } `
        -ReadDevicePropsFn {
            if ($script:mockBoundToIntel) {
                return @{ InstanceId = $savedIntel.InstanceId; HardwareIds = @($ProbeHardwareId); Service = 'Netwtw14'; DriverProvider = 'Intel'; DriverVersion = '23.150.0.4'; DriverInfPath = $savedIntel.Inf; ProblemCode = 0; DevNodeStatus = 8 }
            }
            return @{ InstanceId = $savedIntel.InstanceId; HardwareIds = @($ProbeHardwareId); Service = 'WUDFRd'; DriverProvider = 'MarcoDrop UMDF contributors'; DriverInfPath = 'oem46.inf'; LastArrivalDate = $genuineArrUtc }
        } `
        -RestoreIntelFn { $script:restoredCalls++; $script:mockBoundToIntel = $true } `
        -RemoveStoreInfFn { param($inf) $script:removedInfs += $inf } `
        -CertStoreAdapter $storeAdapter `
        -InspectStoreInfFn { $genuinePkgId }
    Assert-True ($r3Recover.Recovered -and $restoredCalls -eq 1 -and $removedInfs -contains 'oem46.inf') 'Genuine crashed owner recovered Intel and removed added INF'
    Assert-True (-not $mockStores['Root'].Contains('AABBCCDDEEFF00112233445566778899AABBCCDD') -and
        $mockStores['Root'].Contains('1111111111111111111111111111111111111111')) 'Genuine crash recovery removed only its own added thumbprint'

    # 5. Pre-existing portable MarcoDrop instance guard BEFORE switching NIC
    $fakeExe = Join-Path $tempRoot 'portable\MarcoDrop.exe'
    $blockedPreBind = $false
    try {
        Assert-NoExistingPortableDesktop -DesktopExePath $fakeExe -CheckMutexFn { return $true } -ListProcessesFn { return @(4242) }
    } catch {
        if ($_.Exception.Message -match '4242' -and $_.Exception.Message -match 'already running') { $blockedPreBind = $true }
    }
    Assert-True $blockedPreBind 'Pre-existing portable MarcoDrop instance blocked before NIC bind'
    Assert-NoExistingPortableDesktop -DesktopExePath $fakeExe -CheckMutexFn { return $false } -ListProcessesFn { return @() }
    $checks++

    # 6. Protocol-committed ReceivedFiles vs external inbox writes
    $inboxDir = Join-Path $tempRoot 'inbox'
    [void](New-Item -ItemType Directory -Path $inboxDir -Force)
    $externalPath = Join-Path $inboxDir 'copied-by-explorer.jpg'
    [IO.File]::WriteAllBytes($externalPath, [byte[]](1..32))
    $committedPath = Join-Path $inboxDir 'sample-photo.jpg'
    $committedBytes = [Text.Encoding]::UTF8.GetBytes('verified airdrop payload over bound link')
    [IO.File]::WriteAllBytes($committedPath, $committedBytes)
    $committedSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $committedPath).Hash

    $receiptsJsonl = Join-Path $tempRoot 'receipts.jsonl'
    @(
        (@{
            SessionId = 'other_session'; Origin = 'RemoteOnBoundLink'; PeerAddress = 'fe80::9%12'; PeerFingerprint = 'AA';
            SenderName = 'iPhone'; FileName = 'sample-photo.jpg'; FullPath = $committedPath; Bytes = $committedBytes.Length;
            Sha256 = $committedSha; CommittedUtc = '2026-11-24T15:00:00Z'
        } | ConvertTo-Json -Compress),
        (@{
            SessionId = 'sess_live_01'; Origin = 'Local'; PeerAddress = '::1'; PeerFingerprint = 'BB';
            SenderName = 'Loopback'; FileName = 'sample-photo.jpg'; FullPath = $committedPath; Bytes = $committedBytes.Length;
            Sha256 = $committedSha; CommittedUtc = '2026-11-24T15:00:01Z'
        } | ConvertTo-Json -Compress),
        (@{
            SessionId = 'sess_live_01'; Origin = 'RemoteOnBoundLink'; PeerAddress = 'fe80::1234%19'; PeerFingerprint = 'CCDD';
            SenderName = 'iPhone 16'; FileName = 'sample-photo.jpg'; FullPath = $committedPath; Bytes = $committedBytes.Length;
            Sha256 = $committedSha; CommittedUtc = '2026-11-24T15:00:02Z';
            ServiceAdvertisedUtc = '2026-11-24T14:59:50Z'; PeerProvenUtc = '2026-11-24T14:59:55Z';
            PayloadMbps = 4.2; WireMbps = 4.5; Timings = @{ ArchiveEncoding = 'DvZip'; WireBodyBytes = 64 }
        } | ConvertTo-Json -Compress -Depth 4)
    ) | Set-Content -LiteralPath $receiptsJsonl -Encoding UTF8

    $acceptedFiles = @(Read-SessionCommittedFiles -ReceiptsPath $receiptsJsonl -SessionId 'sess_live_01')
    Assert-True ($acceptedFiles.Count -eq 1 -and $acceptedFiles[0].FileName -eq 'sample-photo.jpg' -and
        $acceptedFiles[0].Sha256 -eq $committedSha -and $acceptedFiles[0].Bytes -eq $committedBytes.Length -and
        $acceptedFiles[0].VerifiedOnDisk -and $acceptedFiles[0].PayloadMbps -eq 4.2 -and
        $acceptedFiles[0].Timings.ArchiveEncoding -ceq 'DvZip') 'Only RemoteOnBoundLink file for matching SessionId accepted with preserved telemetry; external inbox copy & loopback excluded'

    $eventsJsonl = Join-Path $tempRoot 'receipts.events.jsonl'
    @(
        (@{ Utc = '2026-11-24T14:59:49Z'; SessionId = 'other_session'; Event = 'ServiceAdvertised'; Payload = @{ Port = 8773 } } | ConvertTo-Json -Compress),
        (@{ Utc = '2026-11-24T14:59:50Z'; SessionId = 'sess_live_01'; Event = 'ServiceAdvertised'; Payload = @{ Port = 8773 } } | ConvertTo-Json -Compress),
        (@{ Utc = '2026-11-24T14:59:55Z'; SessionId = 'sess_live_01'; Event = 'PeerProven'; Payload = @{ Binding = 1 } } | ConvertTo-Json -Compress)
    ) | Set-Content -LiteralPath $eventsJsonl -Encoding UTF8
    $sessionEvents = @(Read-SessionProtocolEvents -EventsPath $eventsJsonl -SessionId 'sess_live_01')
    Assert-True ($sessionEvents.Count -eq 2 -and $sessionEvents[0].Event -ceq 'ServiceAdvertised' -and
        $sessionEvents[1].Event -ceq 'PeerProven') 'Read-SessionProtocolEvents preserves only matching SessionId events'

    # 7. Phase A regressions:
    #    (a) Official version entry & INF section verification (0.1.0.14, 0.1.0.15, 0.1.0.16 vs unknown 0.1.0.99)
    if (!('MarcoDrop.IntelHandback' -as [type])) {
        Add-Type -Path (Join-Path $PSScriptRoot '../Ax101Identity/IntelHandback.cs')
    }
    Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.8') -ceq 'Identity') 'Legacy 0.1.0.8 resolves to Identity'
    Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.14') -ceq 'Firmware') '0.1.0.14 resolves to Firmware'
    Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.15') -ceq 'Firmware') '0.1.0.15 resolves to Firmware'
    Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.16') -ceq 'Firmware') '0.1.0.16 resolves to Firmware'
    foreach ($ver in '0.1.0.14', '0.1.0.15', '0.1.0.16') {
        $reachedDeviceCheck = $false
        try {
            [void][MarcoDrop.IntelHandback]::SelectIdentity('invalid-instance', 'oem1.inf', $ver, $false, $null)
        } catch [ArgumentException] {
            if ($_.Exception.Message -match 'Unexpected target or driver description') { $reachedDeviceCheck = $true }
        }
        Assert-True $reachedDeviceCheck "SelectIdentity($ver) reaches device identity gate"
    }
    $rejectedUnknown = $false
    try {
        [void][MarcoDrop.IntelHandback]::SelectIdentity('invalid-instance', 'oem1.inf', '0.1.0.99', $false, $null)
    } catch [ArgumentException] {
        if ($_.Exception.Message -match 'Unknown UMDF identity package version') { $rejectedUnknown = $true }
    }
    Assert-True $rejectedUnknown 'Unknown version 0.1.0.99 rejected before device/store operations'

    $synthInf = Join-Path $tempRoot 'MarcoDropAx101Firmware.inf'
    [IO.File]::WriteAllText($synthInf, @"
[Version]
Signature="`$WINDOWS NT`$"
Provider=%Provider%
DriverVer=11/25/2026,0.1.0.15

[Manufacturer]
%Provider%=Standard,NTamd64.10.0...22000

[Standard.NTamd64.10.0...22000]
%Device%=Firmware, PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11

[Firmware.NT]
"@)
    [string]$parsedVer = $null; [string]$parsedSec = $null
    [MarcoDrop.IntelHandback]::VerifyCandidateInf($synthInf, [ref]$parsedVer, [ref]$parsedSec)
    Assert-True ($parsedVer -ceq '0.1.0.15' -and $parsedSec -ceq 'Firmware') 'VerifyCandidateInf parses 0.1.0.15 and Firmware section'

    #    (b) Same OEM INF reused across two sessions, BOTH processes dead -> old watchdog permanently superseded!
    $sameInfDir = Join-Path $tempRoot 'same-inf-ledger'
    $sameInfArrUtc = [datetime]::UtcNow.AddMinutes(-1)
    $sameInfPkgId = 'NAME=marcodropax101firmware.inf;INF=' + ('D'*64) + ';CAT=' + ('E'*64) + ';DLL=' + ('F'*64)
    $wdOld = Register-SessionWatchdogState -SessionId 'old-owner' -OwnerPid 91001 `
        -InstanceId $savedIntel.InstanceId -HardwareId $ProbeHardwareId -PublishedInf 'oem31.inf' `
        -AddedPackage $false -AddedCertificates @() -StateDirectory $sameInfDir -PackageIdentity $sameInfPkgId
    Update-SessionWatchdogStage $wdOld -BoundArrivalFileTimeUtc ($sameInfArrUtc.ToUniversalTime().ToFileTimeUtc())
    $wdNew = Register-SessionWatchdogState -SessionId 'new-owner' -OwnerPid 91002 `
        -InstanceId $savedIntel.InstanceId -HardwareId $ProbeHardwareId -PublishedInf 'oem31.inf' `
        -AddedPackage $false -AddedCertificates @() -StateDirectory $sameInfDir -PackageIdentity $sameInfPkgId
    Update-SessionWatchdogStage $wdNew -BoundArrivalFileTimeUtc ($sameInfArrUtc.ToUniversalTime().ToFileTimeUtc())
    $readSameInf = {
        return @{ InstanceId = $savedIntel.InstanceId; HardwareIds = @($ProbeHardwareId); Service = 'WUDFRd'; DriverProvider = 'MarcoDrop UMDF contributors'; DriverInfPath = 'oem31.inf'; LastArrivalDate = $sameInfArrUtc }
    }
    $noneAlive = { return $false }
    Assert-True (-not (Test-ShouldWatchdogRecover $wdOld.ManifestPath $wdOld.ActiveOwnerPath $noneAlive $readSameInf -InspectStoreInfFn { $sameInfPkgId })) 'Old watchdog blocked after both PIDs exit on same OEM INF'
    Assert-True (Test-ShouldWatchdogRecover $wdNew.ManifestPath $wdNew.ActiveOwnerPath $noneAlive $readSameInf -InspectStoreInfFn { $sameInfPkgId }) 'Current generation watchdog retains recovery authority when crashed'

    #    (c) Concurrent startup refused when live owner holds device in ledger
    $liveProps = & $readSameInf
    Assert-True (-not (Test-CanRecoverOrphanDevice -InitialProps $liveProps -StateDirectory $sameInfDir -IsPidAliveFn { param($id) return $id -eq 91002 })) 'Orphan predicate refuses live owner'
    $concurrentBlocked = $false
    try {
        [void](Resolve-PriorDeviceSessionState -SavedIntel $savedIntel -InitialProps $liveProps -StateDirectory $sameInfDir -IsPidAliveFn { param($id) return $id -eq 91002 })
    } catch {
        if ($_.Exception.Message -match 'currently owned by active MarcoDrop session') { $concurrentBlocked = $true }
    }
    Assert-True $concurrentBlocked 'Concurrent session startup refused while current owner is alive'

    # Even after new-owner exits normally (Completed), old-owner STILL cannot act!
    [void](Stop-CrashSafetyWatchdog $wdNew)
    Assert-True (-not (Test-ShouldWatchdogRecover $wdOld.ManifestPath $wdOld.ActiveOwnerPath $noneAlive $readSameInf)) 'Old watchdog remains blocked after newer session completes normally'
    [void](Stop-CrashSafetyWatchdog $wdOld)

        #    (d) Crash AFTER Intel handback, BEFORE DriverStore & certificate cleanup
    $mockStores['Root']['DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD'] = 'CN=MarcoDrop AX101 UMDF development'
    $wdMidCrash = Register-SessionWatchdogState -SessionId 'crash-after-intel' -OwnerPid 91003 `
        -InstanceId $savedIntel.InstanceId -HardwareId $ProbeHardwareId -PublishedInf 'oem31.inf' `
        -AddedPackage $true -AddedCertificates @([pscustomobject]@{ StoreName = 'Root'; Thumbprint = 'DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD' }) `
        -StateDirectory $sameInfDir
    $removedMidInf = $false
    $midRes = Invoke-WatchdogRecoveryIfOwned -ManifestPath $wdMidCrash.ManifestPath -ActiveOwnerPath $wdMidCrash.ActiveOwnerPath `
        -SavedIntel ([pscustomobject]@{ InstanceId = $savedIntel.InstanceId; Service = 'Netwtw14'; Inf = $savedIntel.Inf }) -IsPidAliveFn $noneAlive `
        -ReadDevicePropsFn {
            return @{ InstanceId = $savedIntel.InstanceId; HardwareIds = @($ProbeHardwareId); Service = 'Netwtw14'; DriverProvider = 'Intel'; DriverInfPath = $savedIntel.Inf; ProblemCode = 0; DevNodeStatus = 8 }
        } `
        -RestoreIntelFn { throw 'Must not re-switch Intel when already bound' } `
        -RemoveStoreInfFn { param($inf) if ($inf -eq 'oem31.inf') { $script:removedMidInf = $true } } `
        -CertStoreAdapter $storeAdapter
    Assert-True ($midRes.Recovered -and $removedMidInf -and -not $mockStores['Root'].Contains('DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD') -and
        $mockStores['Root'].Contains('1111111111111111111111111111111111111111')) 'Post-handback crash cleaned OEM INF and session cert while preserving pre-existing cert'

    #    (e) 3-state STOP accounting: NotStarted vs MissingStopEvidence vs Inactive-with-652-pages
    $notBoundRec = [System.Collections.Generic.List[string]]::new()
    $notBoundCln = [System.Collections.Generic.List[string]]::new()
    $acctNotBound = Evaluate-StopAndRecoveryAccounting -StopSample $null -IntelRestored $false -WirelessAfter $null `
        -WlanWaitTimedOut $false -RecoveryErrors $notBoundRec -CleanupErrors $notBoundCln -SessionBound $false
    Assert-True ($acctNotBound.CleanupState -ceq 'NotStarted' -and $notBoundCln.Count -eq 0) 'Unbound session reports CleanupState=NotStarted with zero cleanup errors'

    $nullStopRec = [System.Collections.Generic.List[string]]::new()
    $nullStopCln = [System.Collections.Generic.List[string]]::new()
    $acctNullStop = Evaluate-StopAndRecoveryAccounting -StopSample $null -IntelRestored $true `
        -WirelessAfter ([pscustomobject]@{ WlanDriverResponding = $true }) -WlanWaitTimedOut $false `
        -RecoveryErrors $nullStopRec -CleanupErrors $nullStopCln
    Assert-True ($acctNullStop.CleanupState -ceq 'MissingStopEvidence' -and -not $acctNullStop.RadioStoppedCleanly -and
        $null -eq $acctNullStop.UnreleasedAwePages -and $nullStopCln.Count -eq 1) 'Missing STOP sample after bind fails cleanup without claiming zero unreleased pages'

    # 8. Phase A-supplemental & Phase B offline checks:
    #    (a) MDUA (388B) exact 86016 unreleased pages vs MDU9 (384B) 65535 saturated accounting
    $mdua86016 = [byte[]]::new(388)
    [Array]::Copy($cleanStopBytes, $mdua86016, 380)
    [Text.Encoding]::ASCII.GetBytes('MDUA').CopyTo($mdua86016, 0)
    [BitConverter]::GetBytes([uint32]10).CopyTo($mdua86016, 4)
    $mdua86016[370] = 1
    [BitConverter]::GetBytes([Convert]::ToUInt32('C00000A0', 16)).CopyTo($mdua86016, 380)
    [BitConverter]::GetBytes([uint32]86016).CopyTo($mdua86016, 384)
    $decodedMdua = Read-UmdfRadio $mdua86016
    $mduaRec = [System.Collections.Generic.List[string]]::new()
    $mduaCln = [System.Collections.Generic.List[string]]::new()
    $acctMdua = Evaluate-StopAndRecoveryAccounting -StopSample $decodedMdua -IntelRestored $true `
        -WirelessAfter ([pscustomobject]@{ WlanDriverResponding = $true }) -WlanWaitTimedOut $false `
        -RecoveryErrors $mduaRec -CleanupErrors $mduaCln
    Assert-True ($acctMdua.UnreleasedAwePages -eq 86016 -and -not $acctMdua.UnreleasedAwePagesSaturated) 'MDUA preserves exact 32-bit 86016 unreleased AWE pages'

    #    (b) Edited and removed committed receipts retain protocol commit + report CurrentDiskState
    [IO.File]::WriteAllText($committedPath, 'modified by user after commit')
    $editedFiles = @(Read-SessionCommittedFiles -ReceiptsPath $receiptsJsonl -SessionId 'sess_live_01')
    Assert-True ($editedFiles.Count -eq 1 -and -not $editedFiles[0].VerifiedOnDisk -and
        $editedFiles[0].CurrentDiskState -ceq 'ModifiedAfterCommit' -and
        $editedFiles[0].Sha256 -ceq $committedSha) 'Edited receipt retains protocol commit and sets VerifiedOnDisk=false'
    Remove-Item -LiteralPath $committedPath -Force
    $removedFiles = @(Read-SessionCommittedFiles -ReceiptsPath $receiptsJsonl -SessionId 'sess_live_01')
    Assert-True ($removedFiles.Count -eq 1 -and -not $removedFiles[0].VerifiedOnDisk -and
        $removedFiles[0].CurrentDiskState -ceq 'RemovedAfterCommit') 'Removed receipt retains protocol commit and sets RemovedAfterCommit'

    #    (c) Non-zero desktop exit codes (1 and 2) surfaced in SessionErrors unless stopped by host
    $exitErrs1 = [System.Collections.Generic.List[string]]::new()
    Evaluate-DesktopProcessExit -ExitCode 1 -StoppedByHost $false -SessionErrors $exitErrs1
    Assert-True ($exitErrs1.Count -eq 1 -and $exitErrs1[0] -match 'exit code 1') 'Unexpected MarcoDrop.exe exit code 1 recorded'
    $exitErrsHost = [System.Collections.Generic.List[string]]::new()
    Evaluate-DesktopProcessExit -ExitCode -1 -StoppedByHost $true -SessionErrors $exitErrsHost
    Assert-True ($exitErrsHost.Count -eq 0) 'Host-initiated stop does not misreport crash exit code'

    #    (d) Legacy ledger DateTime object (PowerShell 7 ConvertFrom-Json behavior) keeps live owner alive
    $liveStartTime = (Get-Process -Id $PID).StartTime.ToUniversalTime()
    Assert-True (Test-IsSessionOwnerAlive -OwnerPid $PID -OwnerStartTimeUtc $liveStartTime) 'DateTime object from PS7 ConvertFrom-Json matches live owner StartTime'
    Assert-True (-not (Test-IsSessionOwnerAlive -OwnerPid $PID -OwnerStartTimeUtc $liveStartTime.AddSeconds(-10))) 'Mismatched DateTime object detects PID reuse'

    # 9. Round 3 regressions:
    #    (a) Boot failure followed by clean STOP preserves original boot state AND VerifiedReleased cleanup
    $bootFailCleanStop = [byte[]]::new(388)
    [Array]::Copy($cleanStopBytes, $bootFailCleanStop, 380)
    [Text.Encoding]::ASCII.GetBytes('MDUA').CopyTo($bootFailCleanStop, 0)
    [BitConverter]::GetBytes([uint32]10).CopyTo($bootFailCleanStop, 4)
    [BitConverter]::GetBytes([uint32]3).CopyTo($bootFailCleanStop, 32) # AweStagingFailed
    [BitConverter]::GetBytes([Convert]::ToUInt32('C00000A0', 16)).CopyTo($bootFailCleanStop, 36)
    [BitConverter]::GetBytes([uint32]0).CopyTo($bootFailCleanStop, 184) # MappedAwePages = 0
    [BitConverter]::GetBytes([uint32]0).CopyTo($bootFailCleanStop, 208) # Inactive
    $bootFailCleanStop[370] = 1 # DeviceStopped = true
    [BitConverter]::GetBytes([uint32]0).CopyTo($bootFailCleanStop, 380) # StopCleanupStatus = 0
    [BitConverter]::GetBytes([uint32]0).CopyTo($bootFailCleanStop, 384) # UnreleasedAwePages = 0
    $decodedBootCleanStop = Read-UmdfRadio $bootFailCleanStop
    $bfRec = [System.Collections.Generic.List[string]]::new()
    $bfCln = [System.Collections.Generic.List[string]]::new()
    $acctBootClean = Evaluate-StopAndRecoveryAccounting -StopSample $decodedBootCleanStop -IntelRestored $true `
        -WirelessAfter ([pscustomobject]@{ WlanDriverResponding = $true }) -WlanWaitTimedOut $false `
        -RecoveryErrors $bfRec -CleanupErrors $bfCln
    Assert-True ($acctBootClean.CleanupState -ceq 'VerifiedReleased' -and $acctBootClean.RadioStoppedCleanly -and
        $acctBootClean.OriginalProbeState -ceq 'FirmwareBootFailed' -and
        $acctBootClean.OriginalStage -ceq 'AweStagingFailed' -and
        $acctBootClean.OriginalNtStatus -ceq '0xC00000A0' -and $bfCln.Count -eq 0) 'Post-boot-failure clean STOP separates boot fault from VerifiedReleased cleanup'

    #    (b) Dead owner with zero pending resources closes generation and unblocks next session
    $zeroResStateDir = Join-Path $tempRoot 'zero-res-lease'
    $zeroSaved = [pscustomobject]@{ InstanceId = 'PCI\VEN_8086&DEV_51F1\ZERORES'; Service = 'Netwtw14'; Inf = 'oem11.inf' }
    $zeroIntelProps = [pscustomobject]@{ InstanceId = $zeroSaved.InstanceId; HardwareIds = @($ProbeHardwareId); Service = 'Netwtw14'; DriverProvider = 'Intel'; DriverInfPath = 'oem11.inf'; ProblemCode = 0; DevNodeStatus = 8 }
    $zeroAlive = $true
    $zeroLease1 = Enter-DeviceSessionLease -SessionId 'zero_res_dead_01' -OwnerPid 99991 -SavedIntel $zeroSaved `
        -InitialProps $zeroIntelProps -StateDirectory $zeroResStateDir -IsPidAliveFn { $zeroAlive } -ReadDevicePropsFn { $zeroIntelProps }
    $zeroAlive = $false
    Assert-True (Test-ShouldWatchdogRecover -ManifestPath $zeroLease1.WatchdogHandle.ManifestPath `
        -ActiveOwnerPath $zeroLease1.WatchdogHandle.ActiveOwnerPath -IsPidAliveFn { $false } -ReadDevicePropsFn { $zeroIntelProps }) 'Dead zero-resource session is eligible for generation closure'
    $zeroLease2 = Enter-DeviceSessionLease -SessionId 'zero_res_next_02' -OwnerPid $PID -SavedIntel $zeroSaved `
        -InitialProps $zeroIntelProps -StateDirectory $zeroResStateDir -ReadDevicePropsFn { $zeroIntelProps }
    Assert-True ($zeroLease2.PriorCleanup.RecoveredViaLedger -and $zeroLease2.WatchdogHandle.Generation -eq 2) 'Subsequent session acquires lease after dead zero-resource owner'

    #    (c) Legacy preview.23 %TEMP%\MarcoDrop-AX101-ActiveSession.json blocks live takeover and recovers when dead
    $savedOldTemp = $env:TEMP; $savedOldTmp = $env:TMP; $savedLeaseEnv = $env:MARCODROP_DEVICE_LEASE_DIR
    try {
        $legacyTempDir = (New-Item -ItemType Directory -Path (Join-Path $tempRoot 'legacy-temp') -Force).FullName
        $newLeaseDir = (New-Item -ItemType Directory -Path (Join-Path $tempRoot 'new-common') -Force).FullName
        $env:TEMP = $legacyTempDir; $env:TMP = $legacyTempDir; $env:MARCODROP_DEVICE_LEASE_DIR = $newLeaseDir
        $legId = 'PCI\VEN_8086&DEV_51F1\LEGACY23'
        $legSaved = [pscustomobject]@{ InstanceId = $legId; Service = 'Netwtw14'; Inf = 'oem11.inf' }
        $legWudfProps = [pscustomobject]@{ InstanceId = $legId; HardwareIds = @($ProbeHardwareId); Service = 'WUDFRd'; DriverProvider = 'MarcoDrop UMDF contributors'; DriverInfPath = 'oem31.inf' }
        $legIntelProps = [pscustomobject]@{ InstanceId = $legId; HardwareIds = @($ProbeHardwareId); Service = 'Netwtw14'; DriverProvider = 'Intel'; DriverInfPath = 'oem11.inf'; ProblemCode = 0; DevNodeStatus = 8 }
        [ordered]@{
            SessionId = 'preview23_live'; OwnerPid = $PID; InstanceId = $legId; HardwareId = $ProbeHardwareId
            PublishedInf = 'oem31.inf'; Active = $true; UpdatedUtc = [datetime]::UtcNow.ToString('o')
        } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $legacyTempDir 'MarcoDrop-AX101-ActiveSession.json') -Encoding UTF8
        [ordered]@{
            SessionId = 'preview23_live'; OwnerPid = $PID; InstanceId = $legId; HardwareId = $ProbeHardwareId
            PublishedInf = 'oem31.inf'; AddedPackage = $true; AddedCertificates = @(); Revoked = $false; CreatedUtc = [datetime]::UtcNow.ToString('o')
        } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $legacyTempDir 'MarcoDrop-AX101-Watchdog-preview23_live.json') -Encoding UTF8
        $legPriorLive = Resolve-PriorDeviceSessionState -SavedIntel $legSaved -InitialProps $legWudfProps -ReadDevicePropsFn { $legWudfProps }
        $legOrphanLive = Test-CanRecoverOrphanDevice -InitialProps $legWudfProps
        $legRefused = $false
        try {
            [void](Enter-DeviceSessionLease -SessionId 'new25_blocked' -OwnerPid $PID -SavedIntel $legSaved -InitialProps $legWudfProps -ReadDevicePropsFn { $legWudfProps })
        } catch {
            if ($_.Exception.Message -match 'Refusing concurrent session') { $legRefused = $true }
        }
        Assert-True ($null -ne $legPriorLive -and [bool]$legPriorLive.ActiveLegacyOwner -and -not $legOrphanLive -and $legRefused) 'Live preview.23 legacy TEMP session is detected and protected from takeover'

        $legCurProps = $legWudfProps; $legPkgRemoved = $false; $legRestores = 0
        Assert-True (-not (Test-CanRecoverOrphanDevice -InitialProps $legWudfProps -IsPidAliveFn { $false })) 'Unconfirmed legacy WUDFRd binding refuses automatic orphan classification'
        $legUnconfirmedPrior = Resolve-PriorDeviceSessionState -SavedIntel $legSaved -InitialProps $legWudfProps `
            -IsPidAliveFn { $false } -ReadDevicePropsFn { $legCurProps } `
            -RestoreIntelFn { $script:legRestores++; $script:legCurProps = $legIntelProps } `
            -RemoveStoreInfFn { param($inf) if ($inf -eq 'oem31.inf') { $script:legPkgRemoved = $true } }
        Assert-True (-not $legUnconfirmedPrior.RecoveredViaLedger -and [bool]$legUnconfirmedPrior.ManualConfirmationRequired -and
            $legRestores -eq 0 -and -not $legPkgRemoved -and
            (Test-Path -LiteralPath (Join-Path $legacyTempDir 'MarcoDrop-AX101-ActiveSession.json'))) 'Unconfirmed legacy WUDFRd binding preserves binding and requires manual confirmation with zero side effects'
        $legLeaseAfterExit = Enter-DeviceSessionLease -SessionId 'new25_after_exit' -OwnerPid $PID -SavedIntel $legSaved `
            -InitialProps $legWudfProps -IsPidAliveFn { $false } `
            -ReadDevicePropsFn { $legCurProps } -RestoreIntelFn { $script:legRestores++; $script:legCurProps = $legIntelProps } `
            -RemoveStoreInfFn { param($inf) if ($inf -eq 'oem31.inf') { $script:legPkgRemoved = $true } } `
            -ConfirmLegacyDeviceOwnership
        Assert-True ($legLeaseAfterExit.PriorCleanup.RecoveredViaLedger -and $legRestores -eq 1 -and $legPkgRemoved -and
            -not (Test-Path -LiteralPath (Join-Path $legacyTempDir 'MarcoDrop-AX101-ActiveSession.json'))) 'Confirmed dead preview.23 legacy TEMP session is recovered and cleaned before new lease'
    } finally {
        $env:TEMP = $savedOldTemp; $env:TMP = $savedOldTmp; $env:MARCODROP_DEVICE_LEASE_DIR = $savedLeaseEnv
    }

    #    (d) Same-second protocol receipts in PS 5.1/7.6.9 & FileShare.None locked unchanged file
    $sameFile = Join-Path $tempRoot 'same-sec.bin'
    [IO.File]::WriteAllText($sameFile, 'payload8')
    $sameHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $sameFile).Hash
    $sameJsonl = Join-Path $tempRoot 'same-sec.jsonl'
    $r1 = [ordered]@{ SessionId = 'sess_samesec'; Origin = 'RemoteOnBoundLink'; SenderName = 'iPhone'; FileName = 'same-sec.bin'; FullPath = $sameFile; Bytes = 8; Sha256 = $sameHash; CommittedUtc = '2026-11-25T03:00:00.1000000+00:00' }
    $r2 = [ordered]@{ SessionId = 'sess_samesec'; Origin = 'RemoteOnBoundLink'; SenderName = 'iPhone'; FileName = 'same-sec.bin'; FullPath = $sameFile; Bytes = 8; Sha256 = $sameHash; CommittedUtc = '2026-11-25T03:00:00.9000000+00:00' }
    ($r1 | ConvertTo-Json -Compress) | Set-Content -LiteralPath $sameJsonl -Encoding UTF8
    ($r2 | ConvertTo-Json -Compress) | Add-Content -LiteralPath $sameJsonl -Encoding UTF8
    $lockStream = [IO.File]::Open($sameFile, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
    try {
        $lockedRes = @(Read-SessionCommittedFiles -ReceiptsPath $sameJsonl -SessionId 'sess_samesec')
    } finally {
        $lockStream.Dispose()
    }
    Assert-True ($lockedRes.Count -eq 2 -and
        $lockedRes[0].CommittedUtc -ceq '2026-11-25T03:00:00.1000000+00:00' -and
        $lockedRes[1].CommittedUtc -ceq '2026-11-25T03:00:00.9000000+00:00' -and
        $lockedRes[0].CurrentDiskState -ceq 'UnreadableOnDisk' -and
        -not $lockedRes[0].VerifiedOnDisk -and $null -eq $lockedRes[0].CurrentDiskSha256) 'Same-second receipts preserved and FileShare.None reports UnreadableOnDisk'

    # 10. Round 4 regressions (0.1.0.18, package identity/entitlement, unconfirmed WUDFRd binding & multi-record legacy order):
    Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.18') -ceq 'Firmware') '0.1.0.18 resolves to Firmware'

    #    (a) Reassigned OEM slot preserves replacement package, already-absent INF closes cleanly, missing manifest with unverified OEM blocks takeover
    $entDir = Join-Path $tempRoot 'entitlement-r4'
    $entSaved = [pscustomobject]@{ InstanceId = 'PCI\VEN_8086&DEV_51F1\ENT_R4'; Service = 'Netwtw14'; Inf = 'oem11.inf' }
    $entIntel = [pscustomobject]@{ InstanceId = $entSaved.InstanceId; HardwareIds = @($ProbeHardwareId); Service = 'Netwtw14'; DriverProvider = 'Intel'; DriverInfPath = 'oem11.inf'; ProblemCode = 0; DevNodeStatus = 8 }
    $reassignedRemoved = $false
    $reassignedLease = Enter-DeviceSessionLease -SessionId 'ent_reassigned_01' -OwnerPid 99801 -SavedIntel $entSaved `
        -InitialProps $entIntel -StateDirectory $entDir -PublishedInf 'oem40.inf' -AddedPackage $true `
        -PackageIdentity 'NAME=marcodropax101firmware.inf;INF=AAAA;CAT=BBBB;DLL=CCCC' `
        -IsPidAliveFn { $true } -ReadDevicePropsFn { $entIntel }
    $reassignedNext = Enter-DeviceSessionLease -SessionId 'ent_reassigned_02' -OwnerPid $PID -SavedIntel $entSaved `
        -InitialProps $entIntel -StateDirectory $entDir -IsPidAliveFn { param($p) $p -eq $PID } -ReadDevicePropsFn { $entIntel } `
        -InspectStoreInfFn { 'NAME=othervendor.inf;INF=9999;CAT=8888;DLL=7777' } `
        -RemoveStoreInfFn { $script:reassignedRemoved = $true }
    Assert-True ($reassignedNext.PriorCleanup.RecoveredViaLedger -and -not $reassignedRemoved -and $reassignedNext.WatchdogHandle.Generation -eq 2) 'Reassigned OEM slot preserves replacement package and closes prior generation'
    [void](Stop-CrashSafetyWatchdog $reassignedNext.WatchdogHandle)

    #    (b) Unconfirmed bound WUDFRd device (invisible TEMP) refuses orphan takeover; dead+live legacy records perform zero side effects in both orders
    $savedTmpA = $env:TEMP; $savedTmpB = $env:TMP; $savedLeaseR4 = $env:MARCODROP_DEVICE_LEASE_DIR
    try {
        $visTemp1 = (New-Item -ItemType Directory -Path (Join-Path $tempRoot 'r4-temp1') -Force).FullName
        $visTemp2 = (New-Item -ItemType Directory -Path (Join-Path $tempRoot 'r4-temp2') -Force).FullName
        $commonR4 = (New-Item -ItemType Directory -Path (Join-Path $tempRoot 'r4-common') -Force).FullName
        $env:TEMP = $visTemp1; $env:TMP = $visTemp2; $env:MARCODROP_DEVICE_LEASE_DIR = $commonR4

        $unconfId = 'PCI\VEN_8086&DEV_51F1\UNCONFIRMED_WUDF'
        $unconfSaved = [pscustomobject]@{ InstanceId = $unconfId; Service = 'Netwtw14'; Inf = 'oem11.inf' }
        $unconfMd = [pscustomobject]@{ InstanceId = $unconfId; HardwareIds = @($ProbeHardwareId); Service = 'WUDFRd'; DriverProvider = 'MarcoDrop UMDF contributors'; DriverInfPath = 'oem31.inf' }
        $unconfSideEffects = 0
        Assert-True (-not (Test-CanRecoverOrphanDevice -InitialProps $unconfMd)) 'WUDFRd device with zero visible records is NOT treated as recoverable orphan'
        $unconfPrior = Resolve-PriorDeviceSessionState -SavedIntel $unconfSaved -InitialProps $unconfMd `
            -ReadDevicePropsFn { $unconfMd } -RestoreIntelFn { $script:unconfSideEffects++ } -RemoveStoreInfFn { $script:unconfSideEffects++ }
        $unconfBlocked = $false
        try {
            [void](Enter-DeviceSessionLease -SessionId 'blocked_unconf' -OwnerPid $PID -SavedIntel $unconfSaved -InitialProps $unconfMd -ReadDevicePropsFn { $unconfMd })
        } catch {
            if ($_.Exception.Message -match 'Refusing concurrent session') { $unconfBlocked = $true }
        }
        Assert-True ([bool]$unconfPrior.UnconfirmedBoundDevice -and -not $unconfPrior.RecoveredViaLedger -and $unconfSideEffects -eq 0 -and $unconfBlocked) 'Unconfirmed WUDFRd binding preserves current binding with zero side effects'

        $multiId = 'PCI\VEN_8086&DEV_51F1\MULTI_LEGACY'
        $multiSaved = [pscustomobject]@{ InstanceId = $multiId; Service = 'Netwtw14'; Inf = 'oem11.inf' }
        $multiMd = [pscustomobject]@{ InstanceId = $multiId; HardwareIds = @($ProbeHardwareId); Service = 'WUDFRd'; DriverProvider = 'MarcoDrop UMDF contributors'; DriverInfPath = 'oem31.inf' }
        [ordered]@{ SessionId = 'dead23'; OwnerPid = 99701; InstanceId = $multiId; HardwareId = $ProbeHardwareId; PublishedInf = 'oem31.inf'; Active = $true; UpdatedUtc = [datetime]::UtcNow.ToString('o') } |
            ConvertTo-Json | Set-Content -LiteralPath (Join-Path $visTemp1 'MarcoDrop-AX101-ActiveSession.json') -Encoding UTF8
        [ordered]@{ SessionId = 'dead23'; OwnerPid = 99701; InstanceId = $multiId; HardwareId = $ProbeHardwareId; PublishedInf = 'oem31.inf'; AddedPackage = $true; AddedCertificates = @(); Revoked = $false; CreatedUtc = [datetime]::UtcNow.ToString('o') } |
            ConvertTo-Json | Set-Content -LiteralPath (Join-Path $visTemp1 'MarcoDrop-AX101-Watchdog-dead23.json') -Encoding UTF8
        [ordered]@{ SessionId = 'live23'; OwnerPid = $PID; InstanceId = $multiId; HardwareId = $ProbeHardwareId; PublishedInf = 'oem31.inf'; Active = $true; UpdatedUtc = [datetime]::UtcNow.ToString('o') } |
            ConvertTo-Json | Set-Content -LiteralPath (Join-Path $visTemp2 'MarcoDrop-AX101-ActiveSession.json') -Encoding UTF8
        $multiSideEffects = 0
        foreach ($pair in @(@($visTemp1, $visTemp2), @($visTemp2, $visTemp1))) {
            $env:TEMP = $pair[0]; $env:TMP = $pair[1]
            Assert-True (-not (Test-CanRecoverOrphanDevice -InitialProps $multiMd -IsPidAliveFn { param($p) $p -eq $PID })) 'Dead+live legacy records block orphan branch regardless of order'
            $mPrior = Resolve-PriorDeviceSessionState -SavedIntel $multiSaved -InitialProps $multiMd `
                -IsPidAliveFn { param($p) $p -eq $PID } -ReadDevicePropsFn { $multiMd } `
                -RestoreIntelFn { $script:multiSideEffects++ } -RemoveStoreInfFn { $script:multiSideEffects++ }
            Assert-True ([bool]$mPrior.ActiveLegacyOwner -and $multiSideEffects -eq 0) 'Dead+live legacy records perform zero side effects in both directory orders'
        }

        #    (c) Round 5: 0.1.0.19 section, incomplete/missing-fingerprint refusal, order-independent multi-dead recovery, and stage-0 clean stop accounting
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.19') -ceq 'Firmware') '0.1.0.19 resolves to Firmware'
        $partialPkg = Invoke-VerifiedPackageRemoval -PublishedInf 'oem37.inf' `
            -ExpectedIdentity 'NAME=marcodropax101firmware.inf;INF=AAAA;CAT=BBBB;DLL=CCCC' `
            -InspectStoreInfFn { 'NAME=marcodropax101firmware.inf;INF=AAAA;CAT=;DLL=CCCC' } `
            -RemoveStoreInfFn { throw 'unexpected removal on partial store' }
        $legacyNoPin = Invoke-VerifiedPackageRemoval -PublishedInf 'oem37.inf' -ExpectedIdentity '' `
            -InspectStoreInfFn { 'NAME=marcodropax101firmware.inf;INF=AAAA;CAT=BBBB;DLL=CCCC' } `
            -RemoveStoreInfFn { throw 'unexpected removal without expected fingerprint' }
        Assert-True (-not $partialPkg.Cleaned -and $partialPkg.Disposition -ceq 'Unconfirmed' -and
            -not $legacyNoPin.Cleaned -and $legacyNoPin.Disposition -ceq 'Unconfirmed') 'Incomplete CAT hash and missing expected fingerprint both report Unconfirmed without removing package'

        foreach ($orderIdx in @(0, 1)) {
            $ordId = "PCI\VEN_8086&DEV_51F1\ALL_DEAD_ORD_$orderIdx"
            $ordSaved = [pscustomobject]@{ InstanceId = $ordId; Service = 'Netwtw14'; Inf = 'oem11.inf' }
            $ordMd = [pscustomobject]@{ InstanceId = $ordId; HardwareIds = @($ProbeHardwareId); Service = 'WUDFRd'; DriverProvider = 'MarcoDrop UMDF contributors'; DriverInfPath = 'oem31.inf' }
            $ordIntel = [pscustomobject]@{ InstanceId = $ordId; HardwareIds = @($ProbeHardwareId); Service = 'Netwtw14'; DriverProvider = 'Intel'; DriverInfPath = 'oem11.inf'; ProblemCode = 0; DevNodeStatus = 8 }
            $d1 = (New-Item -ItemType Directory -Path (Join-Path $tempRoot "r5-d1-$orderIdx") -Force).FullName
            $d2 = (New-Item -ItemType Directory -Path (Join-Path $tempRoot "r5-d2-$orderIdx") -Force).FullName
            $inf1 = if ($orderIdx -eq 0) { 'oem31.inf' } else { 'oem29.inf' }
            $inf2 = if ($orderIdx -eq 0) { 'oem29.inf' } else { 'oem31.inf' }
            foreach ($spec in @(@{ Dir = $d1; Sid = "deadA_$orderIdx"; Inf = $inf1 }, @{ Dir = $d2; Sid = "deadB_$orderIdx"; Inf = $inf2 })) {
                [ordered]@{ SessionId = $spec.Sid; OwnerPid = 99601; InstanceId = $ordId; HardwareId = $ProbeHardwareId; PublishedInf = $spec.Inf; Active = $true; UpdatedUtc = '2026-11-25T03:00:00Z' } |
                    ConvertTo-Json | Set-Content -LiteralPath (Join-Path $spec.Dir 'MarcoDrop-AX101-ActiveSession.json') -Encoding UTF8
                [ordered]@{ SessionId = $spec.Sid; OwnerPid = 99601; InstanceId = $ordId; HardwareId = $ProbeHardwareId; PublishedInf = $spec.Inf; AddedPackage = $true; AddedCertificates = @(); Revoked = $false; CreatedUtc = '2026-11-25T03:00:00Z' } |
                    ConvertTo-Json | Set-Content -LiteralPath (Join-Path $spec.Dir "MarcoDrop-AX101-Watchdog-$($spec.Sid).json") -Encoding UTF8
            }
            $env:TEMP = $d1; $env:TMP = $d2
            $ordState = @{ Cur = $ordMd; Restores = 0; Removed = [System.Collections.Generic.List[string]]::new() }
            $unconfRes = Resolve-PriorDeviceSessionState -SavedIntel $ordSaved -InitialProps $ordMd -IsPidAliveFn { $false } `
                -ReadDevicePropsFn { $ordState.Cur } -RestoreIntelFn { $ordState.Restores++; $ordState.Cur = $ordIntel } `
                -RemoveStoreInfFn { param($pInf) $ordState.Removed.Add($pInf) } -InspectStoreInfFn { 'fixture-v23' }
            Assert-True (-not $unconfRes.RecoveredViaLedger -and [bool]$unconfRes.ManualConfirmationRequired -and
                $ordState.Restores -eq 0 -and $ordState.Removed.Count -eq 0) "Unconfirmed two-dead legacy order $orderIdx requires manual confirmation with zero side effects"
            $confRes = Resolve-PriorDeviceSessionState -SavedIntel $ordSaved -InitialProps $ordMd -IsPidAliveFn { $false } `
                -ReadDevicePropsFn { $ordState.Cur } -RestoreIntelFn { $ordState.Restores++; $ordState.Cur = $ordIntel } `
                -RemoveStoreInfFn { param($pInf) $ordState.Removed.Add($pInf) } -InspectStoreInfFn { 'fixture-v23' } `
                -ConfirmLegacyDeviceOwnership
            Assert-True ($confRes.RecoveredViaLedger -and $ordState.Restores -eq 1 -and
                ($ordState.Removed -join ',') -ceq 'oem31.inf,oem29.inf') "Confirmed two-dead legacy order $orderIdx recovers matching oem31.inf first then oem29.inf"
        }

        $resumedCleanStopBytes = New-Object byte[] 388
        [Text.Encoding]::ASCII.GetBytes('MDUA').CopyTo($resumedCleanStopBytes, 0)
        [BitConverter]::GetBytes([uint32]10).CopyTo($resumedCleanStopBytes, 4)
        [BitConverter]::GetBytes([uint32]0x430).CopyTo($resumedCleanStopBytes, 8)
        [BitConverter]::GetBytes([uint32]0x0010c000).CopyTo($resumedCleanStopBytes, 12)
        [BitConverter]::GetBytes([int64][datetime]::UtcNow.ToFileTimeUtc()).CopyTo($resumedCleanStopBytes, 16)
        $resumedCleanStopBytes[370] = 1
        $decodedStage0Stop = Read-UmdfRadio $resumedCleanStopBytes
        $rErrs5 = [System.Collections.Generic.List[string]]::new()
        $cErrs5 = [System.Collections.Generic.List[string]]::new()
        $acctStage0Stop = Evaluate-StopAndRecoveryAccounting $decodedStage0Stop $true ([pscustomobject]@{ WlanDriverResponding = $true }) $false $rErrs5 $cErrs5
        Assert-True ($decodedStage0Stop.ProbeState -ceq 'AwdlRadioStopped' -and
            $acctStage0Stop.CleanupState -ceq 'VerifiedReleased' -and $cErrs5.Count -eq 0) 'Stage-0 post-resume clean STOP decodes as AwdlRadioStopped and accounts VerifiedReleased'

        #    (d) Round 6: 0.1.0.20 section, dead canonical missing arrival / package conflict blocked, and public CLI -ConfirmLegacyDeviceOwnership + -VerifiedCleanupPackageIdentity
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.20') -ceq 'Firmware') '0.1.0.20 resolves to Firmware'
        $pubCmd = Get-Command (Join-Path $PSScriptRoot 'Invoke-AwdlRadioSession.ps1')
        Assert-True ($pubCmd.Parameters.ContainsKey('ConfirmLegacyDeviceOwnership') -and
            $pubCmd.Parameters.ContainsKey('RecoverPriorSessionOnly') -and
            $pubCmd.Parameters.ContainsKey('VerifiedCleanupPackageDirectory') -and
            $pubCmd.Parameters.ContainsKey('VerifiedCleanupPackageIdentity')) 'Public Invoke-AwdlRadioSession.ps1 declares operator recovery and verified cleanup parameters'

        $r6Id = 'PCI\VEN_8086&DEV_51F1\CANON_R6_MISSING_ARRIVAL'
        $r6Saved = [pscustomobject]@{ InstanceId = $r6Id; Service = 'Netwtw14'; Inf = 'oem11.inf' }
        $r6Md = [pscustomobject]@{ InstanceId = $r6Id; HardwareIds = @($ProbeHardwareId); Service = 'WUDFRd'; DriverProvider = 'MarcoDrop UMDF contributors'; DriverInfPath = 'oem31.inf'; LastArrivalDate = [datetime]::UtcNow }
        $r6Fp1 = 'NAME=marcodropax101firmware.inf;INF=' + ('1'*64) + ';CAT=' + ('2'*64) + ';DLL=' + ('3'*64)
        $r6Fp2 = 'NAME=marcodropax101firmware.inf;INF=' + ('A'*64) + ';CAT=' + ('B'*64) + ';DLL=' + ('C'*64)
        $r6DeadHandle = Register-SessionWatchdogState -SessionId 'dead_canon_no_arrival' -OwnerPid 99501 -InstanceId $r6Id `
            -HardwareId $ProbeHardwareId -PublishedInf 'oem31.inf' -AddedPackage $true `
            -AddedCertificates @([pscustomobject]@{ StoreName = 'Root'; Thumbprint = ('E'*40) }) `
            -PackageIdentity $r6Fp1 -IsPidAliveFn { $false } -EnforceMachineWideOwner
        $r6SideEffects = 0
        $r6Prior = Resolve-PriorDeviceSessionState -SavedIntel $r6Saved -InitialProps $r6Md `
            -IsPidAliveFn { $false } -ReadDevicePropsFn { $r6Md } `
            -RestoreIntelFn { $script:r6SideEffects++ } -RemoveStoreInfFn { $script:r6SideEffects++ } `
            -InspectStoreInfFn { $r6Fp2 } -CertStoreAdapter @{ RemoveByThumbprint = { $script:r6SideEffects++; $true } }
        Assert-True (-not $r6Prior.RecoveredViaLedger -and [bool]$r6Prior.UnconfirmedBoundDevice -and $r6SideEffects -eq 0) 'Dead canonical ledger without BoundArrivalFileTimeUtc refuses takeover with zero side effects'

        #    (e) Round 7: 0.1.0.21 section, missing current arrival / missing fingerprint / pre-restore arrival switch blocked,
        #        Intel baseline & Code 10 health gate, hermetic adapter guard, and slot-bound wrong-then-right fingerprint retry
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.21') -ceq 'Firmware') '0.1.0.21 resolves to Firmware'
        $r7Saved = [pscustomobject]@{ InstanceId = $r6Id; Service = 'Netwtw14'; Inf = 'oem11.inf' }
        $r7NoCurArr = [pscustomobject]@{ InstanceId = $r6Id; HardwareIds = @($ProbeHardwareId); Service = 'WUDFRd'; DriverProvider = 'MarcoDrop UMDF contributors'; DriverInfPath = 'oem31.inf' }
        Update-SessionWatchdogStage $r6DeadHandle -BoundArrivalFileTimeUtc ([datetime]::UtcNow.ToFileTimeUtc())
        $r7MissCurPrior = Resolve-PriorDeviceSessionState -SavedIntel $r7Saved -InitialProps $r7NoCurArr `
            -IsPidAliveFn { $false } -ReadDevicePropsFn { $r7NoCurArr } `
            -RestoreIntelFn { $script:r6SideEffects++ } -RemoveStoreInfFn { $script:r6SideEffects++ } `
            -InspectStoreInfFn { $r6Fp1 } -CertStoreAdapter @{ RemoveByThumbprint = { $script:r6SideEffects++; $true } }
        Assert-True (-not $r7MissCurPrior.RecoveredViaLedger -and $r7MissCurPrior.RecoveryBlockReason -ceq 'MissingCurrentArrivalEvidence' -and $r6SideEffects -eq 0) 'Missing current device arrival timestamp blocks automatic takeover with zero side effects'

        Assert-True (-not (Test-MatchesExpectedIntelBinding ([pscustomobject]@{ InstanceId = $r6Id; Service = 'Netwtw14'; DriverInfPath = 'oem11.inf'; ProblemCode = 10; DevNodeStatus = 0 }) $r7Saved)) 'Code 10 / unstarted Intel node rejected by Test-MatchesExpectedIntelBinding'
        Assert-True (-not (Test-MatchesExpectedIntelBinding ([pscustomobject]@{ InstanceId = $r6Id; Service = 'Netwtw14'; DriverInfPath = 'oem88.inf' }) ([pscustomobject]@{ InstanceId = $r6Id; Recovered = $false }))) 'Recovery report object rejected as Intel baseline'

        $slotRulesWrong = Resolve-VerifiedCleanupIdentities -PackageIdentities @("oem31.inf=$r6Fp2")
        $slotWrongRes = Invoke-VerifiedPackageRemoval -PublishedInf 'oem31.inf' -ExpectedIdentity '' `
            -InspectStoreInfFn { $r6Fp1 } -RemoveStoreInfFn { throw 'must not remove on wrong slot identity' } `
            -VerifiedCleanupRules $slotRulesWrong
        $slotRulesRight = Resolve-VerifiedCleanupIdentities -PackageIdentities @("oem31.inf=$r6Fp1")
        $slotRightRemoved = 0
        $slotRightRes = Invoke-VerifiedPackageRemoval -PublishedInf 'oem31.inf' -ExpectedIdentity '' `
            -InspectStoreInfFn { $r6Fp1 } -RemoveStoreInfFn { $script:slotRightRemoved++ } `
            -VerifiedCleanupRules $slotRulesRight
        Assert-True (-not $slotWrongRes.Cleaned -and $slotWrongRes.Disposition -ceq 'Unconfirmed' -and
            $slotRightRes.Cleaned -and $slotRightRemoved -eq 1) 'Wrong slot-bound fingerprint preserves pending state and corrected slot-bound fingerprint cleans once'

        #    (f) Round 8: 0.1.0.22 section, missing ProblemCode/DevNodeStatus health gate, late live owner on missing-manifest fallback,
        #        hermetic sandbox lock/TEMP isolation, and immediate post-bind BoundArrivalFileTimeUtc persistence before Ready
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.22') -ceq 'Firmware') '0.1.0.22 resolves to Firmware'
        Assert-True (-not (Test-MatchesExpectedIntelBinding ([pscustomobject]@{ InstanceId = $r6Id; Service = 'Netwtw14'; DriverInfPath = 'oem11.inf'; DevNodeStatus = 8 }) $r7Saved)) 'Missing ProblemCode rejected by Test-MatchesExpectedIntelBinding'
        Assert-True (-not (Test-MatchesExpectedIntelBinding ([pscustomobject]@{ InstanceId = $r6Id; Service = 'Netwtw14'; DriverInfPath = 'oem11.inf'; ProblemCode = 0 }) $r7Saved)) 'Missing DevNodeStatus rejected by Test-MatchesExpectedIntelBinding'
        Assert-True (Test-MatchesExpectedIntelBinding ([pscustomobject]@{ InstanceId = $r6Id; Service = 'Netwtw14'; DriverInfPath = 'oem11.inf'; ProblemCode = 0; DevNodeStatus = 8 }) $r7Saved) 'Explicit ProblemCode=0 and DevNodeStatus=8 accepted by Test-MatchesExpectedIntelBinding'

        $r8Id = 'PCI\VEN_8086&DEV_51F1\R8_LATE_FALLBACK'
        $r8Saved = [pscustomobject]@{ InstanceId = $r8Id; Service = 'Netwtw14'; Inf = 'oem11.inf' }
        $r8ArrUtc = [datetime]::UtcNow.AddMinutes(-1)
        $r8Md = [pscustomobject]@{ InstanceId = $r8Id; HardwareIds = @($ProbeHardwareId); Service = 'WUDFRd'; DriverProvider = 'MarcoDrop UMDF contributors'; DriverInfPath = 'oem31.inf'; LastArrivalDate = $r8ArrUtc }
        $r8Dead = Register-SessionWatchdogState -SessionId 'r8_dead_no_manifest' -OwnerPid 99401 -InstanceId $r8Id `
            -HardwareId $ProbeHardwareId -PublishedInf 'oem31.inf' -AddedPackage $true `
            -AddedCertificates @([pscustomobject]@{ StoreName = 'Root'; Thumbprint = ('7'*40) }) `
            -PackageIdentity $r6Fp1 -IsPidAliveFn { $false } -EnforceMachineWideOwner
        Update-SessionWatchdogStage $r8Dead -BoundArrivalFileTimeUtc ($r8ArrUtc.ToUniversalTime().ToFileTimeUtc())
        Remove-Item -LiteralPath $r8Dead.ManifestPath -Force
        $r8LateTemp = (New-Item -ItemType Directory -Path (Join-Path $tempRoot 'r8-late-temp') -Force).FullName
        $env:TEMP = $r8LateTemp; $env:TMP = $r8LateTemp
        $r8Reads = 0; $r8SideEffects = 0
        $r8FbPrior = Resolve-PriorDeviceSessionState -SavedIntel $r8Saved -InitialProps $r8Md `
            -IsPidAliveFn { param($p) $p -eq $PID } `
            -ReadDevicePropsFn {
                $script:r8Reads++
                if ($script:r8Reads -eq 2) {
                    [ordered]@{ SessionId = 'r8_late_live23'; OwnerPid = $PID; InstanceId = $r8Id; HardwareId = $ProbeHardwareId; PublishedInf = 'oem31.inf'; Active = $true; UpdatedUtc = [datetime]::UtcNow.ToString('o') } |
                        ConvertTo-Json | Set-Content -LiteralPath (Join-Path $r8LateTemp 'MarcoDrop-AX101-ActiveSession.json') -Encoding UTF8
                }
                return $r8Md
            } `
            -RestoreIntelFn { $script:r8SideEffects++ } `
            -RemoveStoreInfFn { $script:r8SideEffects++ } `
            -InspectStoreInfFn { $r6Fp1 } `
            -CertStoreAdapter @{ RemoveByThumbprint = { $script:r8SideEffects++; $true } }
        Assert-True (-not $r8FbPrior.RecoveredViaLedger -and [bool]$r8FbPrior.ActiveLegacyOwner -and $r8FbPrior.RecoveryBlockReason -ceq 'ActiveLegacyOwner' -and $r8SideEffects -eq 0) 'Missing-manifest fallback aborts before restore/cleanup when live legacy owner appears on final device read'

        $r8EarlyId = 'PCI\VEN_8086&DEV_51F1\R8_EARLY_BIND'
        $r8EarlySaved = [pscustomobject]@{ InstanceId = $r8EarlyId; Service = 'Netwtw14'; Inf = 'oem11.inf' }
        $r8EarlyIntel = [pscustomobject]@{ InstanceId = $r8EarlyId; HardwareIds = @($ProbeHardwareId); Service = 'Netwtw14'; DriverProvider = 'Intel'; DriverInfPath = 'oem11.inf'; ProblemCode = 0; DevNodeStatus = 8 }
        $r8EarlyArr = [datetime]::UtcNow
        $r8EarlyMd = [pscustomobject]@{ InstanceId = $r8EarlyId; HardwareIds = @($ProbeHardwareId); Service = 'WUDFRd'; DriverProvider = 'MarcoDrop UMDF contributors'; DriverInfPath = 'oem31.inf'; LastArrivalDate = $r8EarlyArr }
        $r8EarlyHandle = Register-SessionWatchdogState -SessionId 'r8_early_bind' -OwnerPid 99402 -InstanceId $r8EarlyId `
            -HardwareId $ProbeHardwareId -PublishedInf 'oem31.inf' -AddedPackage $true `
            -AddedCertificates @([pscustomobject]@{ StoreName = 'Root'; Thumbprint = ('9'*40) }) `
            -PackageIdentity $r6Fp1 -InitialStage 'TrustAndStoreStaged' -IsPidAliveFn { $false }
        $r8BindRes = Invoke-BindAndPersistSessionOwnership -WatchdogHandle $r8EarlyHandle -SavedIntel $r8EarlySaved `
            -PublishedInf 'oem31.inf' -DriverVersion '0.1.0.22' `
            -SelectIdentityFn { 'InstalledPendingVerification' } `
            -ReadDevicePropsFn { $r8EarlyMd } -ArrivalCaptureAttempts 2 -ArrivalCaptureDelayMs 0
        $r8Cur = $r8EarlyMd; $r8Restores = 0; $r8Removes = 0; $r8Certs = 0
        $r8WdRes = Invoke-WatchdogRecoveryIfOwned -ManifestPath $r8EarlyHandle.ManifestPath -ActiveOwnerPath $r8EarlyHandle.ActiveOwnerPath `
            -SavedIntel $r8EarlySaved -IsPidAliveFn { $false } -ReadDevicePropsFn { $r8Cur } `
            -RestoreIntelFn { $script:r8Restores++; $script:r8Cur = $r8EarlyIntel } `
            -InspectStoreInfFn { $r6Fp1 } -RemoveStoreInfFn { $script:r8Removes++ } `
            -CertStoreAdapter @{ RemoveByThumbprint = { $script:r8Certs++; $true } }
        Assert-True ($r8BindRes.ArrivalEvidencePersisted -and $r8WdRes.Recovered -and $r8Restores -eq 1 -and $r8Removes -eq 1 -and $r8Certs -eq 1) 'Immediate post-SelectIdentity arrival capture enables automatic watchdog rollback before ReadyForAwdlRadio'

        #    (g) Round 9: 0.1.0.23 section, 3-record binding arrival verification (0/3, partial 2/3, mismatched, 3/3),
        #        and unified forbidden sandbox root guard across StateDirectory & LegacyTempDirectories
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.23') -ceq 'Firmware') '0.1.0.23 resolves to Firmware'
        $r9Id = 'PCI\VEN_8086&DEV_51F1\R9_PERSIST_CHECK'
        $r9Handle = Register-SessionWatchdogState -SessionId 'r9_persist_01' -OwnerPid 99411 -InstanceId $r9Id `
            -HardwareId $ProbeHardwareId -PublishedInf 'oem31.inf' -AddedPackage $true -AddedCertificates @() `
            -PackageIdentity $r6Fp1 -InitialStage 'DeviceBound' -IsPidAliveFn { $false }
        $r9Check0 = Test-BoundArrivalEvidencePersisted -WatchdogHandle $r9Handle -ExpectedPublishedInf 'oem31.inf'
        Assert-True (-not $r9Check0.Verified -and $r9Check0.PersistedRecordCount -eq 0 -and $r9Check0.MissingItems.Count -eq 3) '0/3 persisted binding arrival records fail Test-BoundArrivalEvidencePersisted'
        $r9Ft = [datetime]::UtcNow.ToFileTimeUtc()
        Update-SessionWatchdogStage $r9Handle -BoundArrivalFileTimeUtc $r9Ft
        $r9Check3 = Test-BoundArrivalEvidencePersisted -WatchdogHandle $r9Handle -ExpectedPublishedInf 'oem31.inf'
        Assert-True ($r9Check3.Verified -and $r9Check3.PersistedRecordCount -eq 3 -and $r9Check3.BoundArrivalFileTimeUtc -eq $r9Ft) 'Consistent 3/3 persisted binding arrival records pass Test-BoundArrivalEvidencePersisted'
        $idxCorrupt = Get-Content -LiteralPath $r9Handle.DeviceIndexPath -Raw | ConvertFrom-Json
        $idxCorrupt | Add-Member -NotePropertyName BoundArrivalFileTimeUtc -NotePropertyValue ($r9Ft + 50000000L) -Force
        $idxCorrupt | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $r9Handle.DeviceIndexPath -Encoding UTF8
        $r9CheckMismatch = Test-BoundArrivalEvidencePersisted -WatchdogHandle $r9Handle -ExpectedPublishedInf 'oem31.inf'
        Assert-True (-not $r9CheckMismatch.Verified -and ($r9CheckMismatch.MissingItems -contains 'BoundArrivalFileTimeUtcMismatchAcrossRecords')) 'Mismatched BoundArrivalFileTimeUtc across Manifest/Ledger/DeviceIndex fails verification'
        [void](Stop-CrashSafetyWatchdog $r9Handle)

        $bareUserTmp = [IO.Path]::Combine([Environment]::GetFolderPath('LocalApplicationData'), 'Temp')
        $winSysTmp = [IO.Path]::Combine([Environment]::GetFolderPath('Windows'), 'Temp')
        $prodRootTmp = [IO.Path]::Combine([Environment]::GetFolderPath('CommonApplicationData'), 'MarcoDrop', 'Ax101SessionState')
        Assert-True ((Test-IsForbiddenHermeticSandboxRoot $bareUserTmp) -and
            (Test-IsForbiddenHermeticSandboxRoot $winSysTmp) -and
            (Test-IsForbiddenHermeticSandboxRoot $prodRootTmp) -and
            (-not (Test-IsForbiddenHermeticSandboxRoot (Join-Path $tempRoot 'allowed-subdir')))) 'Unified sandbox path guard rejects bare user Temp, Windows Temp, and ProgramData root while permitting dedicated test subdirectories'

        #    (h) Round 10: 0.1.0.24 section, Ready arrival vs persisted 3-record conflict (A/A/A vs B/B),
        #        non-overwrite guard, and active-session finally handback ownership refusal
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.24') -ceq 'Firmware') '0.1.0.24 resolves to Firmware'
        $r10Id = 'PCI\VEN_8086&DEV_51F1\R10_ARRIVAL_CONSISTENCY'
        $r10Saved = [pscustomobject]@{ InstanceId = $r10Id; Service = 'Netwtw14'; Inf = 'oem11.inf'; OriginalInf = 'netwtw14.inf'; Provider = 'Intel'; Version = '23.150.0.4' }
        $r10ArrA = [datetime]::UtcNow
        $r10FtA = [int64]$r10ArrA.ToUniversalTime().ToFileTimeUtc()
        $r10ArrB = $r10ArrA.AddSeconds(1)
        $r10FtB = [int64]$r10ArrB.ToUniversalTime().ToFileTimeUtc()
        $r10Handle = Register-SessionWatchdogState -SessionId 'r10_arr_01' -OwnerPid $PID -InstanceId $r10Id `
            -HardwareId $ProbeHardwareId -PublishedInf 'oem31.inf' -AddedPackage $true -AddedCertificates @() `
            -PackageIdentity $r6Fp1 -InitialStage 'DeviceBound' -IsPidAliveFn { $true }
        Update-SessionWatchdogStage $r10Handle -BoundArrivalFileTimeUtc $r10FtA
        $r10ReadyA = [pscustomobject]@{ InstanceId = $r10Id; PublishedInf = 'oem31.inf'; LastArrivalFileTimeUtc = $r10FtA }
        $r10ReadyB = [pscustomobject]@{ InstanceId = $r10Id; PublishedInf = 'oem31.inf'; LastArrivalFileTimeUtc = $r10FtB }
        $r10CheckA = Test-BoundArrivalEvidencePersisted -WatchdogHandle $r10Handle -ExpectedPublishedInf 'oem31.inf' -ReadySample $r10ReadyA -ExpectedInstanceId $r10Id
        $r10CheckB = Test-BoundArrivalEvidencePersisted -WatchdogHandle $r10Handle -ExpectedPublishedInf 'oem31.inf' -ReadySample $r10ReadyB -ExpectedInstanceId $r10Id
        Assert-True ($r10CheckA.Verified -and $r10CheckA.Reason -ceq 'Verified3Of3') 'Matching Ready arrival A vs persisted A/A/A passes Test-BoundArrivalEvidencePersisted'
        Assert-True (-not $r10CheckB.Verified -and $r10CheckB.ArrivalConflict -and $r10CheckB.Reason -ceq 'ConflictingCanonicalArrivalEvidence') 'Re-arrived Ready arrival B (A+1s) vs persisted A/A/A is rejected with ConflictingCanonicalArrivalEvidence'
        $r10PropsB = @{ InstanceId = $r10Id; HardwareIds = @($ProbeHardwareId); Service = 'WUDFRd'; DriverProvider = 'MarcoDrop UMDF contributors'; DriverInfPath = 'oem31.inf'; LastArrivalDate = $r10ArrB }
        $r10NoOverwrite = Capture-ImmediateBoundArrivalEvidence -WatchdogHandle $r10Handle -InstanceId $r10Id -PublishedInf 'oem31.inf' -ReadDevicePropsFn { $r10PropsB } -MaxAttempts 1 -RetryDelayMs 0 -ExpectedExistingArrivalFileTimeUtc $r10FtA
        $r10ManAfter = Get-Content -LiteralPath $r10Handle.ManifestPath -Raw | ConvertFrom-Json
        Assert-True ($null -eq $r10NoOverwrite -and [int64]$r10ManAfter.BoundArrivalFileTimeUtc -eq $r10FtA) 'Capture-ImmediateBoundArrivalEvidence refuses to overwrite existing A with conflicting B'
        $r10HbConflict = Test-ActiveSessionHandbackOwnership -WatchdogHandle $r10Handle -SavedIntel $r10Saved -PublishedInf 'oem31.inf' -ReadDevicePropsFn { $r10PropsB } -InspectStoreInfFn { $r6Fp1 }
        Assert-True (-not $r10HbConflict.Allowed -and $r10HbConflict.Reason -ceq 'ConflictingCanonicalArrivalEvidence') 'Active-session finally handback guard refuses STOP/handback when current arrival B conflicts with persisted A'
        $r10PropsA = @{ InstanceId = $r10Id; HardwareIds = @($ProbeHardwareId); Service = 'WUDFRd'; DriverProvider = 'MarcoDrop UMDF contributors'; DriverInfPath = 'oem31.inf'; LastArrivalDate = $r10ArrA }
        $r10HbMatch = Test-ActiveSessionHandbackOwnership -WatchdogHandle $r10Handle -SavedIntel $r10Saved -PublishedInf 'oem31.inf' -ReadDevicePropsFn { $r10PropsA } -InspectStoreInfFn { $r6Fp1 }
        Assert-True ($r10HbMatch.Allowed -and $r10HbMatch.Reason -ceq 'VerifiedActiveSessionOwnership') 'Active-session finally handback guard permits STOP/handback when current arrival A matches persisted A/A/A'

        #    (i) Round 11: 0.1.0.25 section, live current-PID self-handback authority (exact PID + start time + 3-record
        #        consistency), strict refusal for orphan/watchdog/non-self/wrong-start-time/revoked/superseded records
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.25') -ceq 'Firmware') '0.1.0.25 resolves to Firmware'
        $r11SelfAuth = Test-FinalPreHandbackAuthority -InstanceId $r10Id -ExpectedRecord $r10HbMatch.OwnershipRecord `
            -FinalProps $r10PropsA -ManifestPath $r10Handle.ManifestPath -LedgerPath $r10Handle.ActiveOwnerPath `
            -InspectStoreInfFn { $r6Fp1 } -AllowCurrentOwnerSelfHandback:$true -SelfOwnerPid $PID
        Assert-True ($r11SelfAuth.Allowed) 'Live current-PID owner is authorized for self-handback in Test-FinalPreHandbackAuthority'
        $r11OrphanBlocked = Test-FinalPreHandbackAuthority -InstanceId $r10Id -ExpectedRecord $r10HbMatch.OwnershipRecord `
            -FinalProps $r10PropsA -ManifestPath $r10Handle.ManifestPath -LedgerPath $r10Handle.ActiveOwnerPath `
            -InspectStoreInfFn { $r6Fp1 }
        Assert-True (-not $r11OrphanBlocked.Allowed -and $r11OrphanBlocked.Status -ceq 'ActiveCanonicalOwner') 'Orphan/watchdog recovery still refuses takeover while live current-PID canonical owner is running'
        $r11WrongPid = Test-FinalPreHandbackAuthority -InstanceId $r10Id -ExpectedRecord $r10HbMatch.OwnershipRecord `
            -FinalProps $r10PropsA -ManifestPath $r10Handle.ManifestPath -LedgerPath $r10Handle.ActiveOwnerPath `
            -InspectStoreInfFn { $r6Fp1 } -AllowCurrentOwnerSelfHandback:$true -SelfOwnerPid ($PID + 1)
        Assert-True (-not $r11WrongPid.Allowed -and $r11WrongPid.Status -ceq 'ActiveCanonicalOwner') 'Self-handback rejects when disk record is owned by a different live PID'
        $r11ManOrig = Get-Content -LiteralPath $r10Handle.ManifestPath -Raw
        $r11ManBadStart = $r11ManOrig | ConvertFrom-Json
        $r11ManBadStart.OwnerStartFileTimeUtc = ([int64]$r11ManBadStart.OwnerStartFileTimeUtc) - 600000000L
        $r11ManBadStart | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $r10Handle.ManifestPath -Encoding UTF8
        $r11BadStartAuth = Test-FinalPreHandbackAuthority -InstanceId $r10Id -ExpectedRecord $r10HbMatch.OwnershipRecord `
            -FinalProps $r10PropsA -ManifestPath $r10Handle.ManifestPath -LedgerPath $r10Handle.ActiveOwnerPath `
            -InspectStoreInfFn { $r6Fp1 } -AllowCurrentOwnerSelfHandback:$true -SelfOwnerPid $PID
        Assert-True (-not $r11BadStartAuth.Allowed -and $r11BadStartAuth.Status -ceq 'NotOwnedOrRevoked') 'Self-handback rejects when disk OwnerStartFileTimeUtc does not match current live process start time'
        $r11ManRevoked = $r11ManOrig | ConvertFrom-Json
        $r11ManRevoked.Revoked = $true
        $r11ManRevoked | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $r10Handle.ManifestPath -Encoding UTF8
        $r11RevokedAuth = Test-FinalPreHandbackAuthority -InstanceId $r10Id -ExpectedRecord $r10HbMatch.OwnershipRecord `
            -FinalProps $r10PropsA -ManifestPath $r10Handle.ManifestPath -LedgerPath $r10Handle.ActiveOwnerPath `
            -InspectStoreInfFn { $r6Fp1 } -AllowCurrentOwnerSelfHandback:$true -SelfOwnerPid $PID
        Assert-True (-not $r11RevokedAuth.Allowed -and $r11RevokedAuth.Status -ceq 'NotOwnedOrRevoked') 'Self-handback rejects when manifest is revoked'
        $r11ManOrig | Set-Content -LiteralPath $r10Handle.ManifestPath -Encoding UTF8

        #    (j) Round 12: 0.1.0.26 section, non-WUDFRd fault-node re-arrival B rejection (Intel Code 10 & empty Service),
        #        missing-arrival fault rejection, same-arrival A partial-fault recovery, and healthy Intel AlreadyIntel preservation
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.26') -ceq 'Firmware') '0.1.0.26 resolves to Firmware'
        $r12IntelCode10B = @{ InstanceId = $r10Id; HardwareIds = @($ProbeHardwareId); Service = 'Netwtw14'; DriverProvider = 'Intel'; DriverVersion = '23.150.0.4'; DriverInfPath = 'oem11.inf'; OriginalInf = 'netwtw14.inf'; ProblemCode = 10; DevNodeStatus = 0x400; LastArrivalDate = $r10ArrB }
        $r12PartialB = @{ InstanceId = $r10Id; HardwareIds = @($ProbeHardwareId); Service = ''; DriverProvider = ''; DriverInfPath = 'oem31.inf'; ProblemCode = 10; DevNodeStatus = 0x400; LastArrivalDate = $r10ArrB }
        $r12PartialMissing = @{ InstanceId = $r10Id; HardwareIds = @($ProbeHardwareId); Service = ''; DriverProvider = ''; DriverInfPath = 'oem31.inf'; ProblemCode = 10; DevNodeStatus = 0x400; LastArrivalDate = $null }
        $r12PartialA = @{ InstanceId = $r10Id; HardwareIds = @($ProbeHardwareId); Service = ''; DriverProvider = ''; DriverInfPath = 'oem31.inf'; ProblemCode = 10; DevNodeStatus = 0x400; LastArrivalDate = $r10ArrA }
        $r12IntelHealthyB = @{ InstanceId = $r10Id; HardwareIds = @($ProbeHardwareId); Service = 'Netwtw14'; DriverProvider = 'Intel'; DriverVersion = '23.150.0.4'; DriverInfPath = 'oem11.inf'; OriginalInf = 'netwtw14.inf'; ProblemCode = 0; DevNodeStatus = 8; LastArrivalDate = $r10ArrB }
        $r12AuthCode10B = Test-FinalPreHandbackAuthority -InstanceId $r10Id -ExpectedRecord $r10HbMatch.OwnershipRecord `
            -FinalProps $r12IntelCode10B -ManifestPath $r10Handle.ManifestPath -LedgerPath $r10Handle.ActiveOwnerPath `
            -InspectStoreInfFn { $r6Fp1 } -AllowCurrentOwnerSelfHandback:$true -SelfOwnerPid $PID -AllowPostTrialFaultNode:$true -SavedIntel $r10Saved
        Assert-True (-not $r12AuthCode10B.Allowed -and $r12AuthCode10B.Status -ceq 'ConflictingCanonicalArrivalEvidence') 'Intel Code 10 re-arrival B is rejected with ConflictingCanonicalArrivalEvidence'
        $r12AuthPartialB = Test-FinalPreHandbackAuthority -InstanceId $r10Id -ExpectedRecord $r10HbMatch.OwnershipRecord `
            -FinalProps $r12PartialB -ManifestPath $r10Handle.ManifestPath -LedgerPath $r10Handle.ActiveOwnerPath `
            -InspectStoreInfFn { $r6Fp1 } -AllowCurrentOwnerSelfHandback:$true -SelfOwnerPid $PID -AllowPostTrialFaultNode:$true -SavedIntel $r10Saved
        Assert-True (-not $r12AuthPartialB.Allowed -and $r12AuthPartialB.Status -ceq 'ConflictingCanonicalArrivalEvidence') 'Empty-Service fault node re-arrival B is rejected with ConflictingCanonicalArrivalEvidence'
        $r12AuthPartialMissing = Test-FinalPreHandbackAuthority -InstanceId $r10Id -ExpectedRecord $r10HbMatch.OwnershipRecord `
            -FinalProps $r12PartialMissing -ManifestPath $r10Handle.ManifestPath -LedgerPath $r10Handle.ActiveOwnerPath `
            -InspectStoreInfFn { $r6Fp1 } -AllowCurrentOwnerSelfHandback:$true -SelfOwnerPid $PID -AllowPostTrialFaultNode:$true -SavedIntel $r10Saved
        Assert-True (-not $r12AuthPartialMissing.Allowed -and $r12AuthPartialMissing.Status -ceq 'MissingCurrentArrivalEvidence') 'Empty-Service fault node with missing arrival date is rejected'
        $r12AuthPartialA = Test-FinalPreHandbackAuthority -InstanceId $r10Id -ExpectedRecord $r10HbMatch.OwnershipRecord `
            -FinalProps $r12PartialA -ManifestPath $r10Handle.ManifestPath -LedgerPath $r10Handle.ActiveOwnerPath `
            -InspectStoreInfFn { $r6Fp1 } -AllowCurrentOwnerSelfHandback:$true -SelfOwnerPid $PID -AllowPostTrialFaultNode:$true -SavedIntel $r10Saved
        Assert-True ($r12AuthPartialA.Allowed) 'Same-arrival A partial PnP fault node belonging to live session passes self-handback authority'
        Assert-True (Test-MatchesExpectedIntelBinding -Props $r12IntelHealthyB -SavedIntel $r10Saved) 'Healthy exact-matching Intel at B still satisfies AlreadyIntel idempotent binding check'

        #    (k) Round 13: 0.1.0.27 section, typed read-only vs write handback authorization enforced
        #        all the way to the native commit point (EvaluatePostTrialBinding + EvaluateHandbackAuthorizationCommit)
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.27') -ceq 'Firmware') '0.1.0.27 resolves to Firmware'
        $r13IntelSnap = New-Object MarcoDrop.PostTrialBindingSnapshot
        $r13IntelSnap.Service = 'Netwtw14'; $r13IntelSnap.Inf = 'oem11.inf'; $r13IntelSnap.Provider = 'Intel'
        $r13IntelSnap.Version = '23.150.0.4'; $r13IntelSnap.Section = 'Install'; $r13IntelSnap.Model = $ProbeHardwareId
        $r13IntelSnap.Healthy = $true; $r13IntelSnap.DevInst = 42; $r13IntelSnap.LastArrivalFileTimeUtc = $r10FtB

        $r13Code10SnapB = New-Object MarcoDrop.PostTrialBindingSnapshot
        $r13Code10SnapB.Service = 'Netwtw14'; $r13Code10SnapB.Inf = 'oem11.inf'; $r13Code10SnapB.Provider = 'Intel'
        $r13Code10SnapB.Version = '23.150.0.4'; $r13Code10SnapB.Section = 'Install'; $r13Code10SnapB.Model = $ProbeHardwareId
        $r13Code10SnapB.Healthy = $false; $r13Code10SnapB.DevInst = 42; $r13Code10SnapB.LastArrivalFileTimeUtc = $r10FtB

        $r13WudfSnapA = New-Object MarcoDrop.PostTrialBindingSnapshot
        $r13WudfSnapA.Service = 'WUDFRd'; $r13WudfSnapA.Inf = 'oem31.inf'; $r13WudfSnapA.Provider = 'MarcoDrop UMDF contributors'
        $r13WudfSnapA.Version = '0.1.0.27'; $r13WudfSnapA.Section = 'Firmware'; $r13WudfSnapA.Model = $ProbeHardwareId
        $r13WudfSnapA.Healthy = $true; $r13WudfSnapA.DevInst = 42; $r13WudfSnapA.LastArrivalFileTimeUtc = $r10FtA

        $r13RoDec = [MarcoDrop.HandbackDecision]::ReadOnlyAlreadyIntel('HealthyExactIntelReadOnly')
        $r13WrtDecA = [MarcoDrop.HandbackDecision]::AuthorizeInstall($r10FtA, 'ConfirmedDeadCanonicalOwner')
        $r13DenyDec = [MarcoDrop.HandbackDecision]::Deny('ConflictingCanonicalArrivalEvidence')

        $r13BindHealthyB = [MarcoDrop.IntelHandback]::EvaluatePostTrialBinding($r13IntelSnap, $r13IntelSnap, 'oem31.inf', '0.1.0.27', 42)
        $r13CommitHealthyB = [MarcoDrop.IntelHandback]::EvaluateHandbackAuthorizationCommit($r13RoDec, $r13BindHealthyB, $r10FtB, 'Final')
        Assert-True ($r13BindHealthyB -ceq 'AlreadyIntel' -and $r13CommitHealthyB -ceq 'AlreadyIntel') 'ReadOnlyAlreadyIntel + native healthy Intel B returns AlreadyIntel with zero install'

        $r13BindCode10B = [MarcoDrop.IntelHandback]::EvaluatePostTrialBinding($r13Code10SnapB, $r13IntelSnap, 'oem31.inf', '0.1.0.27', 42)
        $r13RoCode10Blocked = $false
        try {
            [void][MarcoDrop.IntelHandback]::EvaluateHandbackAuthorizationCommit($r13RoDec, $r13BindCode10B, $r10FtB, 'Final')
        } catch {
            $r13RoCode10Blocked = ($_.Exception.GetBaseException().Message -match 'read-only AlreadyIntel')
        }
        Assert-True ($null -eq $r13BindCode10B -and $r13RoCode10Blocked) 'ReadOnlyAlreadyIntel + native same-B transition to Code 10 refuses DiInstallDevice at native commit point'

        $r13InitialRoBlocked = $false
        try {
            [void][MarcoDrop.IntelHandback]::EvaluateHandbackAuthorizationCommit($r13RoDec, $null, $r10FtB, 'Initial')
        } catch {
            $r13InitialRoBlocked = ($_.Exception.GetBaseException().Message -match 'Initial authorization only permitted read-only AlreadyIntel')
        }
        Assert-True $r13InitialRoBlocked 'Initial ReadOnlyAlreadyIntel refuses proceeding when native check does not confirm healthy Intel'

        $r13BindWudfA = [MarcoDrop.IntelHandback]::EvaluatePostTrialBinding($r13WudfSnapA, $r13IntelSnap, 'oem31.inf', '0.1.0.27', 42)
        $r13CommitWudfA = [MarcoDrop.IntelHandback]::EvaluateHandbackAuthorizationCommit($r13WrtDecA, $r13BindWudfA, $r10FtA, 'Final')
        Assert-True ($null -eq $r13BindWudfA -and $null -eq $r13CommitWudfA) 'AuthorizeInstall(A) + native WUDFRd at A authorizes DiInstallDevice'

        $r13RearrivalBlocked = $false
        try {
            [void][MarcoDrop.IntelHandback]::EvaluateHandbackAuthorizationCommit($r13WrtDecA, $null, $r10FtB, 'Final')
        } catch {
            $r13RearrivalBlocked = ($_.Exception.GetBaseException().Message -match 're-arrival after write authorization')
        }
        Assert-True $r13RearrivalBlocked 'AuthorizeInstall(A) + native re-arrival B refuses DiInstallDevice at native commit point'

        $r13MissingArrBlocked = $false
        try {
            [void][MarcoDrop.IntelHandback]::EvaluateHandbackAuthorizationCommit($r13WrtDecA, $null, $null, 'Final')
        } catch {
            $r13MissingArrBlocked = ($_.Exception.GetBaseException().Message -match 'could not read device arrival timestamp')
        }
        Assert-True $r13MissingArrBlocked 'AuthorizeInstall(A) + missing native arrival timestamp refuses DiInstallDevice at native commit point'

        $r13DenyBlocked = $false
        try {
            [void][MarcoDrop.IntelHandback]::EvaluateHandbackAuthorizationCommit($r13DenyDec, 'AlreadyIntel', $r10FtB, 'Final')
        } catch {
            $r13DenyBlocked = ($_.Exception.GetBaseException().Message -match 'Device ownership or driver package changed')
        }
        Assert-True $r13DenyBlocked 'Deny decision always aborts even if completedState were present'

        # Verify Get-RadioRecoveryAuthorization distinguishes ReadOnlyAlreadyIntel vs AuthorizeInstall vs Deny
        # and boolean Test-RadioRecoveryContext never grants write true for healthy Intel B.
        $r13SavedWithFp = [pscustomobject]@{
            InstanceId = $r10Id; HardwareId = $ProbeHardwareId; Service = 'Netwtw14'; Inf = 'oem11.inf'
            OriginalInf = 'netwtw14.inf'; Provider = 'Intel'; Version = '23.150.0.4'; Section = 'Install'; Model = $ProbeHardwareId
            InfSha256 = ('A'*64); Catalog = 'netwtw14.cat'; CatalogSha256 = ('B'*64); Certificate = ('C'*40)
        }
        $r13CurMock = $r12IntelHealthyB
        function Get-HandbackFingerprint([string]$Inf) {
            return [pscustomobject]@{ OriginalInf = 'netwtw14.inf'; InfSha256 = ('A'*64); Catalog = 'netwtw14.cat'; CatalogSha256 = ('B'*64); Certificate = ('C'*40) }
        }
        function Get-PnpDevice { return @([pscustomobject]@{ InstanceId = $r10Id }) }
        function Read-ProbeProperties([string]$InstanceId) { return $r13CurMock }
        function Get-CurrentDriverStorePackageState {
            param($PublishedInf, $ExpectedIdentity = '', $InspectStoreInfFn = $null)
            return (Compare-DriverStorePackageIdentity -CurrentIdentity $r6Fp1 -ExpectedIdentity $ExpectedIdentity -FromExplicitInspector $true)
        }
        $r13DecRoB = Get-RadioRecoveryAuthorization $r13SavedWithFp 'oem31.inf' $r10HbMatch.OwnershipRecord $false $true $r10Handle.ManifestPath $r10Handle.ActiveOwnerPath $false $true $PID
        $r13BoolRoB = Test-RadioRecoveryContext $r13SavedWithFp 'oem31.inf' $r10HbMatch.OwnershipRecord $false $true $r10Handle.ManifestPath $r10Handle.ActiveOwnerPath $false $true $PID
        Assert-True ($r13DecRoB.Kind -eq [MarcoDrop.HandbackAuthorizationKind]::ReadOnlyAlreadyIntel -and $r13DecRoB.AuthorizedArrivalFileTimeUtc -eq 0L -and (-not $r13BoolRoB)) 'Healthy exact Intel B yields ReadOnlyAlreadyIntel (never AuthorizeInstall or boolean write true)'
        $r13CurMock = $r10PropsA
        $r13DecWrtA = Get-RadioRecoveryAuthorization $r13SavedWithFp 'oem31.inf' $r10HbMatch.OwnershipRecord $false $true $r10Handle.ManifestPath $r10Handle.ActiveOwnerPath $false $true $PID
        Assert-True ($r13DecWrtA.Kind -eq [MarcoDrop.HandbackAuthorizationKind]::AuthorizeInstall -and $r13DecWrtA.AuthorizedArrivalFileTimeUtc -eq $r10FtA) 'Live current-PID WUDFRd at A yields AuthorizeInstall pinned to arrival A'
        $r13CurMock = $r12IntelCode10B
        $r13DecDenyB = Get-RadioRecoveryAuthorization $r13SavedWithFp 'oem31.inf' $r10HbMatch.OwnershipRecord $false $true $r10Handle.ManifestPath $r10Handle.ActiveOwnerPath $false $true $PID
        Assert-True ($r13DecDenyB.Kind -eq [MarcoDrop.HandbackAuthorizationKind]::Deny -and $r13DecDenyB.Reason -ceq 'ConflictingCanonicalArrivalEvidence') 'Stable Code 10 at B yields Deny with ConflictingCanonicalArrivalEvidence'

        #    (l) Round 14: 0.1.0.28 section, canonical persisted arrival A pinning (zero tolerance stacking in
        #        both + and - directions), exact +-10,000-tick acceptance, and +-10,001-tick native refusal
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.28') -ceq 'Firmware') '0.1.0.28 resolves to Firmware'
        $r14PropsPlus1ms = $r10PropsA.Clone(); $r14PropsPlus1ms.LastArrivalDate = [datetime]::FromFileTimeUtc($r10FtA + 10000L)
        $r14PropsMinus1ms = $r10PropsA.Clone(); $r14PropsMinus1ms.LastArrivalDate = [datetime]::FromFileTimeUtc($r10FtA - 10000L)
        $r14PropsPlus1ms1Tick = $r10PropsA.Clone(); $r14PropsPlus1ms1Tick.LastArrivalDate = [datetime]::FromFileTimeUtc($r10FtA + 10001L)

        $r13CurMock = $r14PropsPlus1ms
        $r14DecPlus1 = Get-RadioRecoveryAuthorization $r13SavedWithFp 'oem31.inf' $r10HbMatch.OwnershipRecord $false $true $r10Handle.ManifestPath $r10Handle.ActiveOwnerPath $false $true $PID
        $r14ObsPlus1 = $script:LastRadioRecoveryObservation
        Assert-True ($r14DecPlus1.Kind -eq [MarcoDrop.HandbackAuthorizationKind]::AuthorizeInstall -and
            $r14DecPlus1.AuthorizedArrivalFileTimeUtc -eq $r10FtA -and
            $r14ObsPlus1.ObservedArrivalFileTimeUtc -eq ($r10FtA + 10000L)) 'PS read at A+1ms pins AuthorizedArrivalFileTimeUtc to canonical A while logging ObservedArrivalFileTimeUtc=A+1ms'

        $r14ExactPlusOk = [MarcoDrop.IntelHandback]::EvaluateHandbackAuthorizationCommit($r14DecPlus1, $null, ($r10FtA + 10000L), 'Final')
        Assert-True ($null -eq $r14ExactPlusOk) 'Native final read at exact A+10000 ticks passes against canonical A'

        $r14StackPosBlocked = $false
        try {
            [void][MarcoDrop.IntelHandback]::EvaluateHandbackAuthorizationCommit($r14DecPlus1, $null, ($r10FtA + 20000L), 'Final')
        } catch {
            $r14StackPosBlocked = ($_.Exception.GetBaseException().Message -match 're-arrival after write authorization')
        }
        Assert-True $r14StackPosBlocked 'Positive tolerance stacking (PS=A+1ms, Native=A+2ms) is refused at native commit point'

        $r14Plus1TickBlocked = $false
        try {
            [void][MarcoDrop.IntelHandback]::EvaluateHandbackAuthorizationCommit($r14DecPlus1, $null, ($r10FtA + 10001L), 'Final')
        } catch {
            $r14Plus1TickBlocked = ($_.Exception.GetBaseException().Message -match 're-arrival after write authorization')
        }
        Assert-True $r14Plus1TickBlocked 'Native final read at A+10001 ticks (+1 tick beyond 1ms) is refused against canonical A'

        $r13CurMock = $r14PropsMinus1ms
        $r14DecMinus1 = Get-RadioRecoveryAuthorization $r13SavedWithFp 'oem31.inf' $r10HbMatch.OwnershipRecord $false $true $r10Handle.ManifestPath $r10Handle.ActiveOwnerPath $false $true $PID
        $r14ObsMinus1 = $script:LastRadioRecoveryObservation
        Assert-True ($r14DecMinus1.Kind -eq [MarcoDrop.HandbackAuthorizationKind]::AuthorizeInstall -and
            $r14DecMinus1.AuthorizedArrivalFileTimeUtc -eq $r10FtA -and
            $r14ObsMinus1.ObservedArrivalFileTimeUtc -eq ($r10FtA - 10000L)) 'PS read at A-1ms pins AuthorizedArrivalFileTimeUtc to canonical A while logging ObservedArrivalFileTimeUtc=A-1ms'

        $r14ExactMinusOk = [MarcoDrop.IntelHandback]::EvaluateHandbackAuthorizationCommit($r14DecMinus1, $null, ($r10FtA - 10000L), 'Final')
        Assert-True ($null -eq $r14ExactMinusOk) 'Native final read at exact A-10000 ticks passes against canonical A'

        $r14StackNegBlocked = $false
        try {
            [void][MarcoDrop.IntelHandback]::EvaluateHandbackAuthorizationCommit($r14DecMinus1, $null, ($r10FtA - 20000L), 'Final')
        } catch {
            $r14StackNegBlocked = ($_.Exception.GetBaseException().Message -match 're-arrival after write authorization')
        }
        Assert-True $r14StackNegBlocked 'Negative tolerance stacking (PS=A-1ms, Native=A-2ms) is refused at native commit point'

        $r14Minus1TickBlocked = $false
        try {
            [void][MarcoDrop.IntelHandback]::EvaluateHandbackAuthorizationCommit($r14DecMinus1, $null, ($r10FtA - 10001L), 'Final')
        } catch {
            $r14Minus1TickBlocked = ($_.Exception.GetBaseException().Message -match 're-arrival after write authorization')
        }
        Assert-True $r14Minus1TickBlocked 'Native final read at A-10001 ticks (-1 tick beyond 1ms) is refused against canonical A'

        $r13CurMock = $r14PropsPlus1ms1Tick
        $r14DecPsExceed = Get-RadioRecoveryAuthorization $r13SavedWithFp 'oem31.inf' $r10HbMatch.OwnershipRecord $false $true $r10Handle.ManifestPath $r10Handle.ActiveOwnerPath $false $true $PID
        Assert-True ($r14DecPsExceed.Kind -eq [MarcoDrop.HandbackAuthorizationKind]::Deny -and $r14DecPsExceed.Reason -ceq 'ConflictingCanonicalArrivalEvidence') 'PS read at A+10001 ticks is immediately denied with ConflictingCanonicalArrivalEvidence'

        #    (m) Round 15 (P3): 0.1.0.29 section + distinguish live active self-owner handback reason
        #        ('ConfirmedActiveSelfOwner') from dead-session recovery ('ConfirmedDeadCanonicalOwner')
        #        without changing any authorization, denial, handback, or cleanup semantics.
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.29') -ceq 'Firmware') '0.1.0.29 resolves to Firmware'
        $r13CurMock = $r10PropsA
        $r15LiveSelfDec = Get-RadioRecoveryAuthorization $r13SavedWithFp 'oem31.inf' $r10HbMatch.OwnershipRecord $false $true $r10Handle.ManifestPath $r10Handle.ActiveOwnerPath $false $true $PID
        $r15LiveSelfObs = $script:LastRadioRecoveryObservation
        Assert-True ($r15LiveSelfDec.Kind -eq [MarcoDrop.HandbackAuthorizationKind]::AuthorizeInstall -and
            $r15LiveSelfDec.AuthorizedArrivalFileTimeUtc -eq $r10FtA -and
            $r15LiveSelfDec.Reason -ceq 'ConfirmedActiveSelfOwner' -and
            $r15LiveSelfObs.Reason -ceq 'ConfirmedActiveSelfOwner') 'Live active self-owner handback returns AuthorizeInstall with Reason=ConfirmedActiveSelfOwner pinned to A'

        #        Dead-session recovery fixture: real dead PID + AllowCurrentOwnerSelfHandback=$false -> ConfirmedDeadCanonicalOwner
        $r15DeadInst = 'PCI\VEN_8086&DEV_51F1\R15_DEAD_OWNER_P3'
        $r15DeadHandle = Register-SessionWatchdogState -SessionId 'r15_dead_sess' -OwnerPid 99499 `
            -InstanceId $r15DeadInst -HardwareId $ProbeHardwareId -PublishedInf 'oem31.inf' `
            -AddedPackage $true -AddedCertificates @() -PackageIdentity $r6Fp1 `
            -InitialStage 'DeviceBound' -IsPidAliveFn { $false }
        Update-SessionWatchdogStage $r15DeadHandle -BoundArrivalFileTimeUtc $r10FtA
        $r15DeadProps = @{
            InstanceId = $r15DeadInst; HardwareIds = @($ProbeHardwareId)
            Service = 'WUDFRd'; DriverProvider = 'MarcoDrop UMDF contributors'; DriverInfPath = 'oem31.inf'
            ProblemCode = 0; DevNodeStatus = [uint32]0x0180200A; LastArrivalDate = $r10ArrA; Healthy = $true
        }
        $r15DeadRec = Get-Content -LiteralPath $r15DeadHandle.ManifestPath -Raw | ConvertFrom-Json
        $r15DeadAuth = Test-FinalPreHandbackAuthority -InstanceId $r15DeadInst -ExpectedRecord $r15DeadRec `
            -FinalProps $r15DeadProps -ManifestPath $r15DeadHandle.ManifestPath -LedgerPath $r15DeadHandle.ActiveOwnerPath `
            -InspectStoreInfFn { $r6Fp1 } -AllowCurrentOwnerSelfHandback:$false
        Assert-True ($r15DeadAuth.Allowed -and $r15DeadAuth.Status -ceq 'ConfirmedDeadCanonicalOwner' -and $r15DeadAuth.CanonicalArrivalFileTimeUtc -eq $r10FtA) 'Dead canonical owner recovery preserves Status=ConfirmedDeadCanonicalOwner pinned to A'
        $r15LiveBlockedOnDeadPath = Test-FinalPreHandbackAuthority -InstanceId $r10Id -ExpectedRecord $r10HbMatch.OwnershipRecord `
            -FinalProps $r10PropsA -ManifestPath $r10Handle.ManifestPath -LedgerPath $r10Handle.ActiveOwnerPath `
            -InspectStoreInfFn { $r6Fp1 } -AllowCurrentOwnerSelfHandback:$false
        Assert-True ((-not $r15LiveBlockedOnDeadPath.Allowed) -and $r15LiveBlockedOnDeadPath.Status -ceq 'ActiveCanonicalOwner') 'Dead-session recovery path still blocks when live owner PID is running (ActiveCanonicalOwner)'
        [void](Stop-CrashSafetyWatchdog $r15DeadHandle)
        [void](Stop-CrashSafetyWatchdog $r10Handle)

        #    (n) Round 16 (P1/P2): 0.1.0.30 section + Read-PlatformRegulatoryDiag.ps1 UEFI parser parity
        #        with hardened native C umdf_platform.h (15B truncated ReducedPower, SKU count mismatches,
        #        valid empty/1-SKU, WRDD located country, WRDS unknown rev & truncated).
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.30') -ceq 'Firmware') '0.1.0.30 resolves to Firmware'
        . (Join-Path $PSScriptRoot 'Read-PlatformRegulatoryDiag.ps1') -LibraryOnly
        $r16Rp15 = New-Object byte[] 15; $r16Rp15[0] = 0; $r16Rp15[5] = 1
        $r16Res15 = ConvertFrom-UefiCnviVariablePayload -Tag 'ReducedPower' -Bytes $r16Rp15
        Assert-True ($r16Res15.ParseStatus -ceq 'ParseError' -and $r16Res15.ParseStatusCode -ceq '0xC0000186' -and (-not $r16Res15.CanAuthorizeTx)) '15B truncated ReducedPower yields ParseError (0xC0000186) matching native C'

        $r16Rp1Empty = New-Object byte[] 14; $r16Rp1Empty[0] = 1; $r16Rp1Empty[1] = 14; $r16Rp1Empty[5] = 1
        $r16Res1Empty = ConvertFrom-UefiCnviVariablePayload -Tag 'ReducedPower' -Bytes $r16Rp1Empty
        Assert-True ($r16Res1Empty.ParseStatus -ceq 'ParseError' -and $r16Res1Empty.ParseStatusCode -ceq '0xC0000186') 'ReducedPower 1 declared SKU with empty body yields ParseError (0xC0000186)'

        $r16RpValid1 = New-Object byte[] 34; $r16RpValid1[0] = 1; $r16RpValid1[1] = 34; $r16RpValid1[5] = 1
        $r16RpValid1[14] = 64; $r16RpValid1[18] = 12; $r16RpValid1[22] = 0x44; $r16RpValid1[23] = 0x33; $r16RpValid1[24] = 0x22; $r16RpValid1[25] = 0x11
        $r16ResValid1 = ConvertFrom-UefiCnviVariablePayload -Tag 'ReducedPower' -Bytes $r16RpValid1
        Assert-True ($r16ResValid1.ParseStatus -ceq 'ValidClear' -and $r16ResValid1.ParseStatusCode -ceq '0x00000000' -and $r16ResValid1.ParsedSkuCount -eq 1) 'ReducedPower valid 1-SKU 34B yields ValidClear (0x00000000, skus=1)'

        $r16Rp2vs1 = [byte[]]$r16RpValid1.Clone(); $r16Rp2vs1[5] = 2
        $r16Res2vs1 = ConvertFrom-UefiCnviVariablePayload -Tag 'ReducedPower' -Bytes $r16Rp2vs1
        Assert-True ($r16Res2vs1.ParseStatus -ceq 'ParseError' -and $r16Res2vs1.ParseStatusCode -ceq '0xC0000186') 'ReducedPower 2 declared SKUs with 1 record yields ParseError (0xC0000186)'

        $r16Rp0vs1 = [byte[]]$r16RpValid1.Clone(); $r16Rp0vs1[5] = 0
        $r16Res0vs1 = ConvertFrom-UefiCnviVariablePayload -Tag 'ReducedPower' -Bytes $r16Rp0vs1
        Assert-True ($r16Res0vs1.ParseStatus -ceq 'ParseError' -and $r16Res0vs1.ParseStatusCode -ceq '0xC0000186') 'ReducedPower 0 declared SKUs with 1 record yields ParseError (0xC0000186)'

        $r16Rp0Empty = New-Object byte[] 14; $r16Rp0Empty[0] = 1; $r16Rp0Empty[1] = 14; $r16Rp0Empty[5] = 0
        $r16Res0Empty = ConvertFrom-UefiCnviVariablePayload -Tag 'ReducedPower' -Bytes $r16Rp0Empty
        Assert-True ($r16Res0Empty.ParseStatus -ceq 'ValidClear' -and $r16Res0Empty.ParseStatusCode -ceq '0x00000000' -and $r16Res0Empty.ParsedSkuCount -eq 0) 'ReducedPower valid 0-SKU empty 14B yields ValidClear (0x00000000, skus=0)'

        $r16WrddCn = [byte[]]@(0, 0x4E, 0x43, 0, 0)
        $r16ResWrddCn = ConvertFrom-UefiCnviVariablePayload -Tag 'WRDD' -Bytes $r16WrddCn
        Assert-True ($r16ResWrddCn.ParseStatus -ceq 'ValidMcc' -and $r16ResWrddCn.ParseStatusCode -ceq '0x00000000' -and $r16ResWrddCn.WrddStructureValid -and $r16ResWrddCn.RawMccText -ceq 'CN' -and $r16ResWrddCn.CodeTableClass -ceq 'OfficiallyAssignedIso3166Alpha2' -and $r16ResWrddCn.SourceTrusted -eq $true -and $r16ResWrddCn.BiosCandidateAccepted -eq $true -and $r16ResWrddCn.BiosCandidateDomain -ceq 'CN' -and $r16ResWrddCn.DeviceEffectiveRegulatoryDomainResolved -eq $false -and $null -eq $r16ResWrddCn.DeviceEffectiveRegulatoryDomain -and $null -eq $r16ResWrddCn.EffectiveRegulatoryDomain -and (-not $r16ResWrddCn.CanAuthorizeTx)) 'WRDD CN yields ValidMcc + BiosCandidateDomain=CN + DeviceEffectiveRegulatoryDomain=null + CanAuthorizeTx=false'

        $r16WrddUs = [byte[]]@(0, 0x53, 0x55, 0, 0)
        $r16ResWrdd = ConvertFrom-UefiCnviVariablePayload -Tag 'WRDD' -Bytes $r16WrddUs
        Assert-True ($r16ResWrdd.ParseStatus -ceq 'ValidIso3166UntrustedSource' -and $r16ResWrdd.ParseStatusCode -ceq '0xC00000BB' -and $r16ResWrdd.WrddStructureValid -and $r16ResWrdd.RawMccText -ceq 'US' -and $r16ResWrdd.CodeTableClass -ceq 'OfficiallyAssignedIso3166Alpha2' -and $r16ResWrdd.SourceTrusted -eq $false -and $r16ResWrdd.BiosCandidateAccepted -eq $false -and $null -eq $r16ResWrdd.BiosCandidateDomain -and $r16ResWrdd.DeviceEffectiveRegulatoryDomainResolved -eq $false -and $null -eq $r16ResWrdd.EffectiveRegulatoryDomain -and (-not $r16ResWrdd.CanAuthorizeTx)) 'WRDD non-CN US yields ValidIso3166UntrustedSource + SourceTrusted=false + BiosCandidateDomain=null + EffectiveRegulatoryDomain=null + CanAuthorizeTx=false'

        foreach ($badUefi in @(
            @{ Label = 'AP'; Bytes = [byte[]]@(0, 0x50, 0x41, 0, 0); Text = 'AP'; Class = 'UnassignedOrReservedAlpha2'; Status = 'UnassignedOrReservedMcc' },
            @{ Label = 'EU'; Bytes = [byte[]]@(0, 0x55, 0x45, 0, 0); Text = 'EU'; Class = 'UnassignedOrReservedAlpha2'; Status = 'UnassignedOrReservedMcc' },
            @{ Label = '00'; Bytes = [byte[]]@(0, 0x30, 0x30, 0, 0); Text = '00'; Class = 'WorldDefault00'; Status = 'UnlocatedOrInvalidMcc' },
            @{ Label = 'ZZ'; Bytes = [byte[]]@(0, 0x5A, 0x5A, 0, 0); Text = 'ZZ'; Class = 'UnknownPlaceholderZZ'; Status = 'UnlocatedOrInvalidMcc' },
            @{ Label = 'High16CN'; Bytes = [byte[]]@(0, 0x4E, 0x43, 0x01, 0); Text = $null; Class = 'NonAlpha2OrOutOfRange'; Status = 'UnlocatedOrInvalidMcc' }
        )) {
            $uRes = ConvertFrom-UefiCnviVariablePayload -Tag 'WRDD' -Bytes $badUefi.Bytes
            Assert-True ($uRes.WrddStructureValid -and $uRes.ParseStatus -ceq $badUefi.Status -and $uRes.RawMccText -ceq $badUefi.Text -and $uRes.CodeTableClass -ceq $badUefi.Class -and $uRes.SourceTrusted -eq $false -and $null -eq $uRes.EffectiveRegulatoryDomain -and (-not $uRes.CanAuthorizeTx)) "WRDD $($badUefi.Label) separates structure valid, raw text, code-table class, untrusted source, and unresolved domain"
        }

        #    (o) Round 17 (P2): 0.1.0.31 section + same-batch WRDS context propagation for WGDS/SGOM
        #        (Absent / DisabledClear / EnabledRestricted) + cnvw-scope.json array slice verification.
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.31') -ceq 'Firmware') '0.1.0.31 resolves to Firmware'
        $r17WrdsClear = New-Object byte[] 49; $r17WrdsClear[0] = 2
        $r17WrdsOn = New-Object byte[] 49; $r17WrdsOn[0] = 2; $r17WrdsOn[1] = 1
        $r17Wgds = New-Object byte[] 29; $r17Wgds[0] = 3; $r17Wgds[1] = 3
        $r17Sgom = New-Object byte[] 65; $r17Sgom[0] = 0

        $r17BatchClear = ConvertFrom-UefiCnviVariableBatch -Items @(
            @{ Tag = 'WRDS'; Bytes = $r17WrdsClear },
            @{ Tag = 'WGDS'; Bytes = $r17Wgds },
            @{ Tag = 'SGOM'; Bytes = $r17Sgom }
        )
        Assert-True ($r17BatchClear.BatchWrdsContext -ceq 'DisabledClear' -and
            $r17BatchClear.Items[1].Result.StructureStatus -ceq 'Valid' -and $r17BatchClear.Items[1].Result.ParseStatus -ceq 'ValidClear' -and $r17BatchClear.Items[1].Result.ParseStatusCode -ceq '0x00000000' -and
            $r17BatchClear.Items[2].Result.StructureStatus -ceq 'Valid' -and $r17BatchClear.Items[2].Result.ParseStatus -ceq 'ValidClear' -and $r17BatchClear.Items[2].Result.ParseStatusCode -ceq '0x00000000') 'Same-batch WRDS DisabledClear clears valid WGDS & SGOM matching native C'

        $r17BatchAbsent = ConvertFrom-UefiCnviVariableBatch -Items @(
            @{ Tag = 'WGDS'; Bytes = $r17Wgds },
            @{ Tag = 'SGOM'; Bytes = $r17Sgom }
        )
        Assert-True ($r17BatchAbsent.BatchWrdsContext -ceq 'Absent' -and
            $r17BatchAbsent.Items[0].Result.StructureStatus -ceq 'Valid' -and $r17BatchAbsent.Items[0].Result.ParseStatus -ceq 'ValidRestricted' -and $r17BatchAbsent.Items[0].Result.ParseStatusCode -ceq '0xC00000BB' -and
            $r17BatchAbsent.Items[1].Result.StructureStatus -ceq 'Valid' -and $r17BatchAbsent.Items[1].Result.ParseStatus -ceq 'ValidRestricted' -and $r17BatchAbsent.Items[1].Result.ParseStatusCode -ceq '0xC00000BB') 'Missing WRDS keeps structurally valid WGDS & SGOM fail-closed ValidRestricted (0xC00000BB)'

        $r17BatchEnabled = ConvertFrom-UefiCnviVariableBatch -Items @(
            @{ Tag = 'WRDS'; Bytes = $r17WrdsOn },
            @{ Tag = 'WGDS'; Bytes = $r17Wgds },
            @{ Tag = 'SGOM'; Bytes = $r17Sgom }
        )
        Assert-True ($r17BatchEnabled.BatchWrdsContext -ceq 'EnabledRestricted' -and
            $r17BatchEnabled.Items[1].Result.ParseStatus -ceq 'ValidRestricted' -and $r17BatchEnabled.Items[2].Result.ParseStatus -ceq 'ValidRestricted') 'Enabled WRDS keeps WGDS & SGOM ValidRestricted (0xC00000BB)'

        #        Synthetic DSDT with real AML MethodOp(0x14) and If(\_SB_.PC00.CNIP) encoding:
        #        Tests pinned-verified positive, "only move WRDD to scope 0" negative, "only flip CNIP" negative, and corrupted slice negative.
        $r17Dsdt = New-Object byte[] 128
        [Text.Encoding]::ASCII.GetBytes('DSDT').CopyTo($r17Dsdt, 0)
        # Scope 0 at offset 16..36 (20 B): MethodOp(0x14), PkgLen=7, "_STA", flags=0, Return(0)
        $r17Dsdt[16] = 0x14; $r17Dsdt[17] = 7; [Text.Encoding]::ASCII.GetBytes('_STA').CopyTo($r17Dsdt, 18); $r17Dsdt[22] = 0x00; $r17Dsdt[23] = 0xA4; $r17Dsdt[24] = 0x00
        # If(\_SB_.PC00.CNIP) immediately before Scope 1 at offset 64..104:
        #   opPos = 64 - 15 - 2 = 47: 0xA0 (IfOp), PkgLen = 56 (47+1+56 = 104 >= 104), 0x5C 0x2F 0x03 "_SB_PC00CNIP"
        $r17Dsdt[47] = 0xA0; $r17Dsdt[48] = 56
        $r17Dsdt[49] = 0x5C; $r17Dsdt[50] = 0x2F; $r17Dsdt[51] = 0x03
        [Text.Encoding]::ASCII.GetBytes('_SB_PC00CNIP').CopyTo($r17Dsdt, 52)
        # Scope 1 at offset 64..104 (40 B): 3 MethodOp(0x14): WRDD, WRDS, _DSM
        $r17Dsdt[64] = 0x14; $r17Dsdt[65] = 7; [Text.Encoding]::ASCII.GetBytes('WRDD').CopyTo($r17Dsdt, 66)
        $r17Dsdt[72] = 0x14; $r17Dsdt[73] = 7; [Text.Encoding]::ASCII.GetBytes('WRDS').CopyTo($r17Dsdt, 74)
        $r17Dsdt[80] = 0x14; $r17Dsdt[81] = 7; [Text.Encoding]::ASCII.GetBytes('_DSM').CopyTo($r17Dsdt, 82)
        $r17DsdtSha = Get-BytesSha256Hex $r17Dsdt
        $r17Slice0 = New-Object byte[] 20; [Buffer]::BlockCopy($r17Dsdt, 16, $r17Slice0, 0, 20)
        $r17Slice1 = New-Object byte[] 40; [Buffer]::BlockCopy($r17Dsdt, 64, $r17Slice1, 0, 40)
        $r17ArcOk = Join-Path $tempRoot 'r17-cnvw-scope-ok.json'
        $r17ArcMoved = Join-Path $tempRoot 'r17-cnvw-scope-moved.json'
        $r17ArcFlipCnip = Join-Path $tempRoot 'r17-cnvw-scope-flipcnip.json'
        $r17ArcBad = Join-Path $tempRoot 'r17-cnvw-scope-bad.json'
        @(
            [ordered]@{ offset = 16; end = 36; size = 20; name_segments = @('_SB_','PC00','CNVW'); immediately_inside_static_if_CNIP = $false; sha256 = (Get-BytesSha256Hex $r17Slice0); listing = 's0.asl'; static_method_declarations = @('_STA') },
            [ordered]@{ offset = 64; end = 104; size = 40; name_segments = @('_SB_','PC00','CNVW'); immediately_inside_static_if_CNIP = $true; sha256 = (Get-BytesSha256Hex $r17Slice1); listing = 's1.asl'; static_method_declarations = @('WRDD','WRDS','_DSM') }
        ) | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $r17ArcOk -Encoding UTF8
        $r17ArcOkSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $r17ArcOk).Hash
        $r17AttrOk = Resolve-ArchivedCnvwScopeAttribution -ArchivePath $r17ArcOk -LiveDsdtBytes $r17Dsdt -LiveDsdtSha256 $r17DsdtSha -TemplateRefDsdtSha256 ('0' * 64) -ReviewedArchiveSha256 $r17ArcOkSha -ReviewedBaselineDsdtSha256 $r17DsdtSha
        Assert-True ($r17AttrOk.Info.LiveDsdtMatchesAllArchiveSlices -eq $true -and $r17AttrOk.Info.SemanticAttributionVerified -eq $true -and $r17AttrOk.Info.LiveAmlConditionsMatchArchive -eq $true -and $r17AttrOk.Info.LiveAmlMethodsMatchArchive -eq $true -and $r17AttrOk.MethodScopeMap.ContainsKey('WRDD') -and $r17AttrOk.MethodScopeMap['WRDD'].ImmediatelyInsideStaticIfCnip -eq $true -and $null -eq $r17AttrOk.Info.ArchiveDeclaredFullDsdtSha256) 'Pinned + live-AML verified cnvw-scope.json resolves Scope 1 CNIP methods'

        #        P2-3 Counterexample 1: Move WRDD to Scope 0 while keeping ALL AML bytes, offsets & slice hashes identical!
        @(
            [ordered]@{ offset = 16; end = 36; size = 20; name_segments = @('_SB_','PC00','CNVW'); immediately_inside_static_if_CNIP = $false; sha256 = (Get-BytesSha256Hex $r17Slice0); listing = 's0.asl'; static_method_declarations = @('_STA','WRDD') },
            [ordered]@{ offset = 64; end = 104; size = 40; name_segments = @('_SB_','PC00','CNVW'); immediately_inside_static_if_CNIP = $true; sha256 = (Get-BytesSha256Hex $r17Slice1); listing = 's1.asl'; static_method_declarations = @('WRDS','_DSM') }
        ) | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $r17ArcMoved -Encoding UTF8
        $r17AttrMoved = Resolve-ArchivedCnvwScopeAttribution -ArchivePath $r17ArcMoved -LiveDsdtBytes $r17Dsdt -LiveDsdtSha256 $r17DsdtSha -TemplateRefDsdtSha256 ('0' * 64) -ReviewedArchiveSha256 $r17ArcOkSha -ReviewedBaselineDsdtSha256 $r17DsdtSha
        Assert-True ($r17AttrMoved.Info.LiveDsdtMatchesAllArchiveSlices -eq $true -and $r17AttrMoved.Info.LiveAmlMethodsMatchArchive -eq $false -and $r17AttrMoved.Info.SemanticAttributionVerified -eq $false -and $r17AttrMoved.MethodScopeMap.Count -eq 0) 'Moving WRDD to scope 0 keeps slice match true but fails semantic & AML method verification'

        #        P2-3 Counterexample 2: Flip If(CNIP) to false while keeping ALL AML bytes, offsets, slice hashes & methods identical!
        @(
            [ordered]@{ offset = 16; end = 36; size = 20; name_segments = @('_SB_','PC00','CNVW'); immediately_inside_static_if_CNIP = $false; sha256 = (Get-BytesSha256Hex $r17Slice0); listing = 's0.asl'; static_method_declarations = @('_STA') },
            [ordered]@{ offset = 64; end = 104; size = 40; name_segments = @('_SB_','PC00','CNVW'); immediately_inside_static_if_CNIP = $false; sha256 = (Get-BytesSha256Hex $r17Slice1); listing = 's1.asl'; static_method_declarations = @('WRDD','WRDS','_DSM') }
        ) | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $r17ArcFlipCnip -Encoding UTF8
        $r17AttrFlip = Resolve-ArchivedCnvwScopeAttribution -ArchivePath $r17ArcFlipCnip -LiveDsdtBytes $r17Dsdt -LiveDsdtSha256 $r17DsdtSha -TemplateRefDsdtSha256 ('0' * 64) -ReviewedArchiveSha256 $r17ArcOkSha -ReviewedBaselineDsdtSha256 $r17DsdtSha
        Assert-True ($r17AttrFlip.Info.LiveDsdtMatchesAllArchiveSlices -eq $true -and $r17AttrFlip.Info.LiveAmlConditionsMatchArchive -eq $false -and $r17AttrFlip.Info.SemanticAttributionVerified -eq $false -and $r17AttrFlip.MethodScopeMap.Count -eq 0) 'Flipping CNIP condition keeps slice match true but fails semantic & AML condition verification'

        @(
            [ordered]@{ offset = 64; end = 104; size = 40; name_segments = @('_SB_','PC00','CNVW'); immediately_inside_static_if_CNIP = $true; sha256 = ('F' * 64); listing = 's1.asl'; static_method_declarations = @('WRDD') }
        ) | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $r17ArcBad -Encoding UTF8
        $r17AttrBad = Resolve-ArchivedCnvwScopeAttribution -ArchivePath $r17ArcBad -LiveDsdtBytes $r17Dsdt -LiveDsdtSha256 $r17DsdtSha -TemplateRefDsdtSha256 ('0' * 64) -ReviewedArchiveSha256 $r17ArcOkSha -ReviewedBaselineDsdtSha256 $r17DsdtSha
        Assert-True ($r17AttrBad.Info.LiveDsdtMatchesAllArchiveSlices -eq $false -and $r17AttrBad.Info.SemanticAttributionVerified -eq $false -and $r17AttrBad.MethodScopeMap.Count -eq 0) 'Tampered cnvw-scope.json slice hash fails closed with zero attributed methods'

        #    (p) Round 18-36: 0.1.0.32..50 production firmware & 0.2.0.1..0.2.0.18 A-1 exact section family + mixed fault-node guard
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.32') -ceq 'Firmware') '0.1.0.32 resolves to Firmware'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.33') -ceq 'Firmware') '0.1.0.33 resolves to Firmware'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.34') -ceq 'Firmware') '0.1.0.34 resolves to Firmware'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.35') -ceq 'Firmware') '0.1.0.35 resolves to Firmware'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.36') -ceq 'Firmware') '0.1.0.36 resolves to Firmware'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.37') -ceq 'Firmware') '0.1.0.37 resolves to Firmware'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.38') -ceq 'Firmware') '0.1.0.38 resolves to Firmware'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.39') -ceq 'Firmware') '0.1.0.39 resolves to Firmware'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.40') -ceq 'Firmware') '0.1.0.40 resolves to Firmware'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.41') -ceq 'Firmware') '0.1.0.41 resolves to Firmware'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.42') -ceq 'Firmware') '0.1.0.42 resolves to Firmware'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.43') -ceq 'Firmware') '0.1.0.43 resolves to Firmware'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.44') -ceq 'Firmware') '0.1.0.44 resolves to Firmware'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.45') -ceq 'Firmware') '0.1.0.45 resolves to Firmware'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.46') -ceq 'Firmware') '0.1.0.46 resolves to Firmware'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.47') -ceq 'Firmware') '0.1.0.47 resolves to Firmware'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.48') -ceq 'Firmware') '0.1.0.48 resolves to Firmware'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.49') -ceq 'Firmware') '0.1.0.49 resolves to Firmware'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.50') -ceq 'Firmware') '0.1.0.50 resolves to Firmware'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.51') -ceq 'Firmware') '0.1.0.51 resolves to Firmware'
        $unknownRejected = $false
        try { [void][MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.99') } catch [ArgumentException] { $unknownRejected = $true }
        Assert-True $unknownRejected 'Unknown version 0.1.0.99 is still rejected'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.2.0.1') -ceq 'AcpiA1Probe') '0.2.0.1 resolves to AcpiA1Probe'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.2.0.2') -ceq 'AcpiA1Probe') '0.2.0.2 resolves to AcpiA1Probe'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.2.0.3') -ceq 'AcpiA1Probe') '0.2.0.3 resolves to AcpiA1Probe'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.2.0.4') -ceq 'AcpiA1Probe') '0.2.0.4 resolves to AcpiA1Probe'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.2.0.5') -ceq 'AcpiA1Probe') '0.2.0.5 resolves to AcpiA1Probe'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.2.0.6') -ceq 'AcpiA1Probe') '0.2.0.6 resolves to AcpiA1Probe'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.2.0.7') -ceq 'AcpiA1Probe') '0.2.0.7 resolves to AcpiA1Probe'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.2.0.8') -ceq 'AcpiA1Probe') '0.2.0.8 resolves to AcpiA1Probe'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.2.0.9') -ceq 'AcpiA1Probe') '0.2.0.9 resolves to AcpiA1Probe'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.2.0.10') -ceq 'AcpiA1Probe') '0.2.0.10 resolves to AcpiA1Probe'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.2.0.11') -ceq 'AcpiA1Probe') '0.2.0.11 resolves to AcpiA1Probe'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.2.0.12') -ceq 'AcpiA1Probe') '0.2.0.12 resolves to AcpiA1Probe'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.2.0.13') -ceq 'AcpiA1Probe') '0.2.0.13 resolves to AcpiA1Probe'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.2.0.14') -ceq 'AcpiA1Probe') '0.2.0.14 resolves to AcpiA1Probe'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.2.0.15') -ceq 'AcpiA1Probe') '0.2.0.15 resolves to AcpiA1Probe'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.2.0.16') -ceq 'AcpiA1Probe') '0.2.0.16 resolves to AcpiA1Probe'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.52') -ceq 'Firmware') '0.1.0.52 resolves to Firmware'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.53') -ceq 'Firmware') '0.1.0.53 resolves to Firmware'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.54') -ceq 'Firmware') '0.1.0.54 resolves to Firmware'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.55') -ceq 'Firmware') '0.1.0.55 resolves to Firmware'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.56') -ceq 'Firmware') '0.1.0.56 resolves to Firmware'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.57') -ceq 'Firmware') '0.1.0.57 resolves to Firmware'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.58') -ceq 'Firmware') '0.1.0.58 resolves to Firmware'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.59') -ceq 'Firmware') '0.1.0.59 resolves to Firmware'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.60') -ceq 'Firmware') '0.1.0.60 resolves to Firmware'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.61') -ceq 'Firmware') '0.1.0.61 resolves to Firmware'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.62') -ceq 'Firmware') '0.1.0.62 resolves to Firmware'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.63') -ceq 'Firmware') '0.1.0.63 resolves to Firmware'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.64') -ceq 'Firmware') '0.1.0.64 resolves to Firmware'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.65') -ceq 'Firmware') '0.1.0.65 resolves to Firmware'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.66') -ceq 'Firmware') '0.1.0.66 resolves to Firmware'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.67') -ceq 'Firmware') '0.1.0.67 resolves to Firmware'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.2.0.17') -ceq 'AcpiA1Probe') '0.2.0.17 resolves to AcpiA1Probe'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.2.0.18') -ceq 'AcpiA1Probe') '0.2.0.18 resolves to AcpiA1Probe'
        Assert-True ([MarcoDrop.IntelHandback]::ResolveIdentitySection('0.1.0.1') -ceq 'Identity') '0.1.0.1 remains Identity without collision'
        $a1IntelSnap = New-Object MarcoDrop.PostTrialBindingSnapshot
        $a1IntelSnap.Service = 'Netwtw14'; $a1IntelSnap.Inf = 'oem34.inf'; $a1IntelSnap.Provider = 'Intel'
        $a1IntelSnap.Version = '23.150.0.4'; $a1IntelSnap.Section = 'Install_MPCIEX_SO_AX101'; $a1IntelSnap.Model = 'PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'
        $a1IntelSnap.Healthy = $true; $a1IntelSnap.DevInst = 77
        foreach ($validSec in @('AcpiA1Probe', 'AcpiA1Probe.NT', 'AcpiA1Probe.NTamd64')) {
            $a1OkSnap = New-Object MarcoDrop.PostTrialBindingSnapshot
            $a1OkSnap.Service = 'WUDFRd'; $a1OkSnap.Inf = 'oem91.inf'; $a1OkSnap.Provider = 'MarcoDrop UMDF contributors'
            $a1OkSnap.Version = '0.2.0.18'; $a1OkSnap.Section = $validSec; $a1OkSnap.Model = 'PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'
            $a1OkSnap.Healthy = $true; $a1OkSnap.DevInst = 77
            Assert-True ($null -eq [MarcoDrop.IntelHandback]::EvaluatePostTrialBinding($a1OkSnap, $a1IntelSnap, 'oem91.inf', '0.2.0.18', 77)) "EvaluatePostTrialBinding accepts 0.2.0.18 with valid section $validSec"
        }
        # Legitimate unset-field fault node on same DevInst -> accepted for recovery
        $a1PartialFaultOk = New-Object MarcoDrop.PostTrialBindingSnapshot
        $a1PartialFaultOk.Service = $null; $a1PartialFaultOk.Inf = 'oem91.inf'; $a1PartialFaultOk.Provider = 'MarcoDrop UMDF contributors'
        $a1PartialFaultOk.Version = '0.2.0.18'; $a1PartialFaultOk.Section = $null; $a1PartialFaultOk.Model = 'PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'
        $a1PartialFaultOk.Healthy = $false; $a1PartialFaultOk.DevInst = 77
        Assert-True ($null -eq [MarcoDrop.IntelHandback]::EvaluatePostTrialBinding($a1PartialFaultOk, $a1IntelSnap, 'oem91.inf', '0.2.0.18', 77)) 'EvaluatePostTrialBinding accepts legitimate unset-field A-1 fault node on same DevInst'

        # P1-4: Mixed/contradictory fault nodes (explicit A-1 INF + A-1 version + Intel dedicated section, or Intel service + A-1 INF) MUST throw!
        foreach ($mixedCase in @(
            @{ Svc = 'WUDFRd'; Inf = 'oem91.inf'; Prov = 'MarcoDrop UMDF contributors'; Ver = '0.2.0.18'; Sec = 'Install_MPCIEX_SO_AX101'; Healthy = $false; Label = 'Faulted A-1 INF+Version with Intel Section' },
            @{ Svc = $null;    Inf = 'oem91.inf'; Prov = 'MarcoDrop UMDF contributors'; Ver = '0.2.0.18'; Sec = 'Install_MPCIEX_SO_AX101'; Healthy = $false; Label = 'Faulted partial A-1 INF+Version with Intel Section' },
            @{ Svc = 'Netwtw14'; Inf = 'oem91.inf'; Prov = 'Intel'; Ver = '23.150.0.4'; Sec = 'Install_MPCIEX_SO_AX101'; Healthy = $false; Label = 'Faulted Intel Service+Provider with A-1 INF' },
            @{ Svc = 'WUDFRd'; Inf = 'oem91.inf'; Prov = 'MarcoDrop UMDF contributors'; Ver = '0.2.0.18'; Sec = 'Firmware.NT'; Healthy = $false; Label = 'Faulted A-1 INF+Version with Firmware.NT Section' }
        )) {
            $mSnap = New-Object MarcoDrop.PostTrialBindingSnapshot
            $mSnap.Service = $mixedCase.Svc; $mSnap.Inf = $mixedCase.Inf; $mSnap.Provider = $mixedCase.Prov
            $mSnap.Version = $mixedCase.Ver; $mSnap.Section = $mixedCase.Sec; $mSnap.Model = 'PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'
            $mSnap.Healthy = $mixedCase.Healthy; $mSnap.DevInst = 77
            $mRej = $false
            try { [void][MarcoDrop.IntelHandback]::EvaluatePostTrialBinding($mSnap, $a1IntelSnap, 'oem91.inf', '0.2.0.18', 77) } catch { $mRej = $true }
            Assert-True $mRej "EvaluatePostTrialBinding rejects contradictory fault node: $($mixedCase.Label)"
        }
        foreach ($badCase in @(
            @{ Ver = '0.2.0.1'; Sec = 'Firmware' },
            @{ Ver = '0.2.0.1'; Sec = 'Identity.NT' },
            @{ Ver = '0.2.0.2'; Sec = 'Firmware.NT' },
            @{ Ver = '0.2.0.3'; Sec = 'Firmware.NT' },
            @{ Ver = '0.2.0.4'; Sec = 'Firmware.NT' },
            @{ Ver = '0.2.0.5'; Sec = 'Firmware.NT' },
            @{ Ver = '0.2.0.6'; Sec = 'Firmware.NT' },
            @{ Ver = '0.2.0.7'; Sec = 'Firmware.NT' },
            @{ Ver = '0.2.0.8'; Sec = 'Firmware.NT' },
            @{ Ver = '0.2.0.9'; Sec = 'Firmware.NT' },
            @{ Ver = '0.2.0.10'; Sec = 'Firmware.NT' },
            @{ Ver = '0.2.0.11'; Sec = 'Firmware.NT' },
            @{ Ver = '0.2.0.12'; Sec = 'Firmware.NT' },
            @{ Ver = '0.2.0.13'; Sec = 'Firmware.NT' },
            @{ Ver = '0.2.0.14'; Sec = 'Firmware.NT' },
            @{ Ver = '0.2.0.15'; Sec = 'Firmware.NT' },
            @{ Ver = '0.2.0.16'; Sec = 'Firmware.NT' },
            @{ Ver = '0.2.0.17'; Sec = 'Firmware.NT' },
            @{ Ver = '0.2.0.18'; Sec = 'Firmware.NT' },
            @{ Ver = '0.2.0.18'; Sec = 'Identity' },
            @{ Ver = '0.2.0.18'; Sec = 'Install_MPCIEX_SO_AX101' },
            @{ Ver = '0.1.0.58'; Sec = 'AcpiA1Probe.NT' },
            @{ Ver = '0.1.0.67'; Sec = 'AcpiA1Probe.NT' },
            @{ Ver = '0.1.0.66'; Sec = 'AcpiA1Probe.NT' },
            @{ Ver = '0.1.0.65'; Sec = 'AcpiA1Probe.NT' },
            @{ Ver = '0.1.0.64'; Sec = 'AcpiA1Probe.NT' },
            @{ Ver = '0.1.0.63'; Sec = 'AcpiA1Probe.NT' },
            @{ Ver = '0.1.0.62'; Sec = 'AcpiA1Probe.NT' },
            @{ Ver = '0.1.0.61'; Sec = 'AcpiA1Probe.NT' },
            @{ Ver = '0.1.0.60'; Sec = 'AcpiA1Probe.NT' },
            @{ Ver = '0.1.0.59'; Sec = 'AcpiA1Probe.NT' },
            @{ Ver = '0.1.0.57'; Sec = 'AcpiA1Probe.NT' },
            @{ Ver = '0.1.0.56'; Sec = 'AcpiA1Probe.NT' },
            @{ Ver = '0.1.0.55'; Sec = 'AcpiA1Probe.NT' },
            @{ Ver = '0.1.0.54'; Sec = 'AcpiA1Probe.NT' },
            @{ Ver = '0.1.0.53'; Sec = 'AcpiA1Probe.NT' },
            @{ Ver = '0.1.0.52'; Sec = 'AcpiA1Probe.NT' },
            @{ Ver = '0.1.0.51'; Sec = 'AcpiA1Probe.NT' },
            @{ Ver = '0.1.0.50'; Sec = 'AcpiA1Probe.NT' },
            @{ Ver = '0.1.0.1'; Sec = 'AcpiA1Probe.NT' }
        )) {
            $badSnap = New-Object MarcoDrop.PostTrialBindingSnapshot
            $badSnap.Service = 'WUDFRd'; $badSnap.Inf = 'oem91.inf'; $badSnap.Provider = 'MarcoDrop UMDF contributors'
            $badSnap.Version = $badCase.Ver; $badSnap.Section = $badCase.Sec; $badSnap.Model = 'PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'
            $badSnap.Healthy = $true; $badSnap.DevInst = 77
            $badRejected = $false
            try { [void][MarcoDrop.IntelHandback]::EvaluatePostTrialBinding($badSnap, $a1IntelSnap, 'oem91.inf', $badCase.Ver, 77) } catch { $badRejected = $true }
            Assert-True $badRejected "EvaluatePostTrialBinding rejects wrong section family $($badCase.Ver) + $($badCase.Sec)"
        }
    } finally {
        $env:TEMP = $savedTmpA; $env:TMP = $savedTmpB; $env:MARCODROP_DEVICE_LEASE_DIR = $savedLeaseR4
    }
} finally {
    $env:MARCODROP_DEVICE_LEASE_DIR = $outerLeaseDirEnv
    Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Output "Passed $checks offline UMDF radio session, fault recovery, watchdog, certificate and receipt checks."
