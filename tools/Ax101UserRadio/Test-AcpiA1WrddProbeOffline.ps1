# SPDX-License-Identifier: GPL-3.0-only
# Comprehensive offline dual-PS (Windows PowerShell 5.1 & PowerShell 7.6.9)
# verification suite for Candidate A-1 (MarcoDropAx101AcpiProbe 0.2.0.18):
#  - P1-1: Handback-before-action gating (InFlightWaiting 0/0/0, missing record 0/0/0),
#          pre-IOCTL 3-record persistence & partial-write lock block (0 IOCTL, no-manifest fallback fail-closed),
#          6s cancel (succeeded vs failed+1460), cross-process wrong-PDO conflict & current-PDO mismatch
#          pre-handback blocking BEFORE first device write on BOTH watchdog and public -RecoverPriorSessionOnly
#          no-manifest fallback + native pre-commit callback (0/0/0, STOP=0, pending retained), normal 1/1/2
#  - P1-2: Real CLI -File subprocess read-only preflight + complete hermetic seam & CertStoreAdapter
#          sub-callback rejection BEFORE lease/state creation + fresh-process self-initializing read-only
#          A-1 drain collector (4-state ConfigMgr interface + strict fail-closed WUDFHost module enumeration)
#          driven with ONLY low-level reader doubles (no pre-baked drain object) across all 5 negatives + positive!
#  - R23 P1: Post-bind first trusted PnP read immediately verifies & persists InstanceId + concrete PDO + A
#          across all 3 canonical records before interface wait; verified automatic rollback (WRDD=0, STOP=0,
#          1/1/2 -> 0/0/0) for (1) current-host interface timeout, (2) pre-interface real child exit + watchdog,
#          (3) pre-interface real child exit + public no-manifest recovery, preserving missing/conflicting/live-owner blocks!
#  - P1-3: Wire contract + separation of LocalSetupFailed (0xC0000010, allowB=false) vs FrameworkRejected vs TargetCompleted
#  - P1-4: Target PDO mismatch on BOTH valid 40B WRDD and error replies -> TargetPdoConflict, 0/0/0, pending kept;
#          exact section-family & mixed fault-node enforcement, wrong instance / missing PDO / arrival-A conflict,
#          and IntelHandback.ps1 A-1 read-only guard
# Ordinary non-elevated user, zero hardware touch.
[CmdletBinding()]
param(
    [string]$SignedAllowNullPackageDir = '',
    [string]$SignedAllowNullCertFile = '',
    [string]$SignedDefaultPackageDir = '',
    [string]$SignedDefaultCertFile = '',
    [string]$RealArchivedBaseline = '',
    [string]$EmitSummaryJson = ''
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Invoke-AcpiA1WrddProbe.ps1')

$checks = 0
$scenarioMetrics = [System.Collections.Generic.List[object]]::new()
function Assert-A1([bool]$Cond, [string]$Msg) {
    $script:checks++
    if (-not $Cond) { throw "FAIL: $Msg" }
}

function ConvertTo-U32Low([int64]$Val) { return [uint32]($Val -band 0xFFFFFFFFL) }

function New-MockWdkWrddV1Bytes([int64]$Rev, [int64]$Domain, [int64]$Mcc, [uint16]$MccLen = 4) {
    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter($ms)
    $valSpan = if ($MccLen -lt 4) { 4 } else { [int]$MccLen }
    $pkgDataLen = [uint16](8 + 4 + $valSpan)
    $totalLen = [uint32](12 + 8 + 4 + $pkgDataLen)
    $bw.Write([uint32]0x426F6541)
    $bw.Write($totalLen)
    $bw.Write([uint32]2)
    $bw.Write([uint16]0); $bw.Write([uint16]4); $bw.Write((ConvertTo-U32Low $Rev))
    $bw.Write([uint16]3); $bw.Write($pkgDataLen)
    $bw.Write([uint16]0); $bw.Write([uint16]4); $bw.Write((ConvertTo-U32Low $Domain))
    $bw.Write([uint16]0); $bw.Write($MccLen); $bw.Write((ConvertTo-U32Low $Mcc))
    if ($valSpan -gt 4) { $bw.Write([byte[]]::new($valSpan - 4)) }
    $bw.Flush()
    return $ms.ToArray()
}

function New-MockA1ProbeRecordBytes {
    param(
        [int]$PolicyMode = 1,
        [uint32]$SeqNo = 1,
        [bool]$HwVerified = $true,
        [bool]$PdoVerified = $true,
        [bool]$Formatted = $true,
        [bool]$Submitted = $true,
        [bool]$FrameworkRejected = $false,
        [bool]$Deadline2s = $false,
        [bool]$CancelObs = $false,
        [bool]$ActualComp = $true,
        [bool]$StatusValid = $true,
        [int64]$FormatNt = 0,
        [int64]$CompNt = 0,
        [uint32]$InfoBytes = 0,
        [nullable[uint32]]$InformationBytesOverride = $null,
        [byte[]]$RawOutput = $null,
        [string]$PdoName = '\Device\NTPNP_PCI0012',
        [uint32]$PnpEpoch = 1,
        [bool]$TargetEpochVerified = $true,
        [uint64]$DeviceInstanceToken = 0xA1000001L,
        [uint64]$ArrivalEpochToken = 0xA1E00001L
    )
    $buf = [byte[]]::new(16608)
    [BitConverter]::GetBytes([uint32]0x3141444D).CopyTo($buf, 0)
    [BitConverter]::GetBytes([uint32]2).CopyTo($buf, 4)
    [BitConverter]::GetBytes([uint32]16608).CopyTo($buf, 8)
    [BitConverter]::GetBytes([uint32]$PolicyMode).CopyTo($buf, 12)
    [BitConverter]::GetBytes([uint32]1).CopyTo($buf, 16)
    [BitConverter]::GetBytes([uint32]$SeqNo).CopyTo($buf, 20)
    [Text.Encoding]::ASCII.GetBytes('WRDD').CopyTo($buf, 24)
    [BitConverter]::GetBytes([uint32]0x0032C004).CopyTo($buf, 28)
    [BitConverter]::GetBytes([uint32]8).CopyTo($buf, 32)
    [BitConverter]::GetBytes([uint32]0x42696541).CopyTo($buf, 36)
    [BitConverter]::GetBytes([uint32]16384).CopyTo($buf, 40)
    $buf[44] = if ($HwVerified) { 1 } else { 0 }
    $buf[45] = if ($Formatted) { 1 } else { 0 }
    $buf[46] = if ($Submitted) { 1 } else { 0 }
    $buf[47] = if ($Deadline2s) { 1 } else { 0 }
    $buf[48] = if ($CancelObs) { 1 } else { 0 }
    $buf[49] = if ($ActualComp) { 1 } else { 0 }
    $buf[50] = if ($StatusValid) { 1 } else { 0 }
    $buf[51] = 0; $buf[52] = 0; $buf[53] = 0
    $buf[54] = if ($FrameworkRejected) { 1 } else { 0 }
    $buf[55] = if ($PdoVerified) { 1 } else { 0 }
    [BitConverter]::GetBytes((ConvertTo-U32Low $FormatNt)).CopyTo($buf, 56)
    [BitConverter]::GetBytes((ConvertTo-U32Low $CompNt)).CopyTo($buf, 60)
    $rawLen = if ($null -ne $RawOutput) { [uint32]$RawOutput.Length } else { [uint32]0 }
    $effInfo = if ($null -ne $InformationBytesOverride) { [uint32]$InformationBytesOverride } elseif ($InfoBytes -gt 0) { $InfoBytes } else { $rawLen }
    [BitConverter]::GetBytes($effInfo).CopyTo($buf, 64)
    [BitConverter]::GetBytes($rawLen).CopyTo($buf, 68)
    $t0 = [datetime]::UtcNow.ToFileTimeUtc()
    [BitConverter]::GetBytes([int64]$t0).CopyTo($buf, 72)
    [BitConverter]::GetBytes([int64]($t0 + 20000000L)).CopyTo($buf, 80)
    [BitConverter]::GetBytes([int64]$(if ($CancelObs) { $t0 + 20050000L } else { 0L })).CopyTo($buf, 88)
    [BitConverter]::GetBytes([int64]$(if ($ActualComp) { $t0 + $(if ($Deadline2s) { 21500000L } else { 50000L }) } else { 0L })).CopyTo($buf, 96)
    if (-not [string]::IsNullOrEmpty($PdoName)) {
        $pdoBytes = [Text.Encoding]::ASCII.GetBytes($PdoName)
        [Buffer]::BlockCopy($pdoBytes, 0, $buf, 104, [Math]::Min($pdoBytes.Length, 95))
    }
    [BitConverter]::GetBytes([uint32]$PnpEpoch).CopyTo($buf, 200)
    $buf[204] = if ($TargetEpochVerified) { 1 } else { 0 }
    [BitConverter]::GetBytes([uint64]$DeviceInstanceToken).CopyTo($buf, 208)
    [BitConverter]::GetBytes([uint64]$ArrivalEpochToken).CopyTo($buf, 216)
    if ($rawLen -gt 0) { [Buffer]::BlockCopy($RawOutput, 0, $buf, 224, [int]$rawLen) }
    return $buf
}

$tempRoot = [IO.Directory]::CreateDirectory((Join-Path $env:TEMP ('ag-a1-r20-' + [guid]::NewGuid().ToString('N')))).FullName
$savedLeaseEnv = $env:MARCODROP_DEVICE_LEASE_DIR
try {
    # --- 1. Pure WRDD V1 decoder, wire parser (with frameworkRejected & pdoNameVerified), CREATE_NEW, ACL ---
    $cnBytes = New-MockWdkWrddV1Bytes -Rev 0 -Domain 7 -Mcc 0x434E -MccLen 4
    $usBytes = New-MockWdkWrddV1Bytes -Rev 0 -Domain 7 -Mcc 0x5553 -MccLen 4
    $apBytes = New-MockWdkWrddV1Bytes -Rev 0 -Domain 7 -Mcc 0x4150 -MccLen 4
    $euBytes = New-MockWdkWrddV1Bytes -Rev 0 -Domain 7 -Mcc 0x4555 -MccLen 4
    $zzBytes = New-MockWdkWrddV1Bytes -Rev 0 -Domain 7 -Mcc 0x5A5A -MccLen 4
    $num12Bytes = New-MockWdkWrddV1Bytes -Rev 0 -Domain 7 -Mcc 0x3132 -MccLen 4
    $hi16CnBytes = New-MockWdkWrddV1Bytes -Rev 0 -Domain 7 -Mcc 0x0001434E -MccLen 4
    $wrongDom6Bytes = New-MockWdkWrddV1Bytes -Rev 0 -Domain 6 -Mcc 0x434E -MccLen 4
    $rev42NonWifi = New-MockWdkWrddV1Bytes -Rev 42 -Domain 0x80000000 -Mcc 0x8000 -MccLen 4
    $badWidth = New-MockWdkWrddV1Bytes -Rev 0 -Domain 7 -Mcc 0x434E -MccLen 1
    $unloc00 = New-MockWdkWrddV1Bytes -Rev 0 -Domain 7 -Mcc 0x3030 -MccLen 4
    $trunc19 = [byte[]]$apBytes[0..18]

    $decCn = ConvertFrom-AcpiWrddOutputV1 -Bytes $cnBytes
    Assert-A1 ($decCn.WrddStructureValid -and $decCn.Disposition -ceq 'ValidLocatedMcc' -and $decCn.RawMccText -ceq 'CN' -and $decCn.CodeTableClass -ceq 'OfficiallyAssignedIso3166Alpha2' -and $decCn.SourceTrusted -eq $true -and $decCn.BiosCandidateAccepted -eq $true -and $decCn.BiosCandidateDomain -ceq 'CN' -and $decCn.DeviceEffectiveRegulatoryDomainResolved -eq $false -and $null -eq $decCn.DeviceEffectiveRegulatoryDomain -and $decCn.SingleRegulatoryDomainResolved -eq $false -and $null -eq $decCn.EffectiveRegulatoryDomain -and (-not $decCn.CanAuthorizeTx)) 'WRDD rev=0 CN accepted as BIOS candidate CN while device current effective domain remains pending and CanAuthorizeTx=false'

    # Multi-domain WRDD: valid foreign domain + Wi-Fi CN accepted as BIOS candidate; bad INTEGER width in foreign domain rejected!
    $multiGood = New-Object System.IO.MemoryStream
    $bwMg = New-Object System.IO.BinaryWriter($multiGood)
    $bwMg.Write([uint32]0x426F6541); $bwMg.Write([uint32]60); $bwMg.Write([uint32]3)
    $bwMg.Write([uint16]0); $bwMg.Write([uint16]4); $bwMg.Write([uint32]0)
    $bwMg.Write([uint16]3); $bwMg.Write([uint16]16); $bwMg.Write([uint16]0); $bwMg.Write([uint16]4); $bwMg.Write([uint32]6); $bwMg.Write([uint16]0); $bwMg.Write([uint16]4); $bwMg.Write([uint32]0x1234)
    $bwMg.Write([uint16]3); $bwMg.Write([uint16]16); $bwMg.Write([uint16]0); $bwMg.Write([uint16]4); $bwMg.Write([uint32]7); $bwMg.Write([uint16]0); $bwMg.Write([uint16]4); $bwMg.Write([uint32]0x434E)
    $bwMg.Flush()
    $decMultiGood = ConvertFrom-AcpiWrddOutputV1 -Bytes ($multiGood.ToArray())
    Assert-A1 ($decMultiGood.WrddStructureValid -and $decMultiGood.Disposition -ceq 'ValidLocatedMcc' -and $decMultiGood.BiosCandidateAccepted -eq $true -and $decMultiGood.BiosCandidateDomain -ceq 'CN' -and (-not $decMultiGood.DeviceEffectiveRegulatoryDomainResolved)) 'Multi-domain WRDD with valid 4B foreign domain + Wi-Fi CN accepted as BIOS candidate CN'

    $multiBadBytes = $multiGood.ToArray(); $multiBadBytes[34] = 1 # foreign domain INTEGER DataLength = 1 (invalid!)
    $decMultiBad = ConvertFrom-AcpiWrddOutputV1 -Bytes $multiBadBytes
    Assert-A1 ((-not $decMultiBad.WrddStructureValid) -and $decMultiBad.Disposition -ceq 'InvalidEnvelope' -and (-not $decMultiBad.BiosCandidateAccepted) -and (-not $decMultiBad.SourceTrusted)) 'Multi-domain WRDD with bad foreign-domain INTEGER width rejected as InvalidEnvelope'

    # R3 P2: Depth-bounded recursive validation for nested PACKAGE inside non-Wi-Fi WRDD subpackages
    $buildNestedForeign = {
        param([int]$Depth, [uint16]$InnerLen)
        $span = if ($InnerLen -lt 4) { 4 } else { [int]$InnerLen }
        $inner = [byte[]]::new(4 + $span)
        [BitConverter]::GetBytes([uint16]0).CopyTo($inner, 0)
        [BitConverter]::GetBytes($InnerLen).CopyTo($inner, 2)
        [BitConverter]::GetBytes([uint32]0x1234).CopyTo($inner, 4)
        for ($d = 0; $d -lt $Depth; $d++) {
            $wrap = [byte[]]::new(4 + $inner.Length)
            [BitConverter]::GetBytes([uint16]3).CopyTo($wrap, 0)
            [BitConverter]::GetBytes([uint16]$inner.Length).CopyTo($wrap, 2)
            [Array]::Copy($inner, 0, $wrap, 4, $inner.Length)
            $inner = $wrap
        }
        $sub1Len = [uint16](8 + $inner.Length)
        $tot = [uint32](12 + 8 + (4 + $sub1Len) + 20)
        $msN = New-Object System.IO.MemoryStream; $bwN = New-Object System.IO.BinaryWriter($msN)
        $bwN.Write([uint32]0x426F6541); $bwN.Write($tot); $bwN.Write([uint32]3)
        $bwN.Write([uint16]0); $bwN.Write([uint16]4); $bwN.Write([uint32]0)
        $bwN.Write([uint16]3); $bwN.Write($sub1Len)
        $bwN.Write([uint16]0); $bwN.Write([uint16]4); $bwN.Write([uint32]6)
        $bwN.Write($inner)
        $bwN.Write([uint16]3); $bwN.Write([uint16]16)
        $bwN.Write([uint16]0); $bwN.Write([uint16]4); $bwN.Write([uint32]7)
        $bwN.Write([uint16]0); $bwN.Write([uint16]4); $bwN.Write([uint32]0x434E)
        $bwN.Flush(); return $msN.ToArray()
    }
    $decNestGood1 = ConvertFrom-AcpiWrddOutputV1 -Bytes (& $buildNestedForeign 1 4)
    Assert-A1 ($decNestGood1.WrddStructureValid -and $decNestGood1.Disposition -ceq 'ValidLocatedMcc' -and $decNestGood1.BiosCandidateAccepted -eq $true -and (-not $decNestGood1.DeviceEffectiveRegulatoryDomainResolved)) 'R3 P2: Non-Wi-Fi nested PACKAGE with valid 4B INTEGER accepted'
    foreach ($badNest in @(@(1,1), @(1,8), @(2,1), @(9,4))) {
        $decNestBad = ConvertFrom-AcpiWrddOutputV1 -Bytes (& $buildNestedForeign $badNest[0] ([uint16]$badNest[1]))
        Assert-A1 ((-not $decNestBad.WrddStructureValid) -and $decNestBad.Disposition -ceq 'InvalidEnvelope' -and (-not $decNestBad.BiosCandidateAccepted) -and (-not $decNestBad.SourceTrusted)) "R3 P2: Non-Wi-Fi nested PACKAGE (depth=$($badNest[0]), len=$($badNest[1])) rejected as InvalidEnvelope"
    }

    $decUs = ConvertFrom-AcpiWrddOutputV1 -Bytes $usBytes
    Assert-A1 ($decUs.WrddStructureValid -and $decUs.Disposition -ceq 'ValidIso3166UntrustedSource' -and $decUs.RawMccText -ceq 'US' -and $decUs.CodeTableClass -ceq 'OfficiallyAssignedIso3166Alpha2' -and $decUs.SourceTrusted -eq $false -and $decUs.SingleRegulatoryDomainResolved -eq $false -and $null -eq $decUs.EffectiveRegulatoryDomain -and (-not $decUs.CanAuthorizeTx)) 'WRDD rev=0 US classified officially assigned yet untrusted under BiosWrddCnOnly_LinuxIwlwifiV6_12'

    $decAp = ConvertFrom-AcpiWrddOutputV1 -Bytes $apBytes
    Assert-A1 ($decAp.WrddStructureValid -and $decAp.Disposition -ceq 'UnassignedOrReservedMcc' -and $decAp.RawMccText -ceq 'AP' -and $decAp.CodeTableClass -ceq 'UnassignedOrReservedAlpha2' -and $decAp.SourceTrusted -eq $false -and $decAp.SingleRegulatoryDomainResolved -eq $false -and $null -eq $decAp.EffectiveRegulatoryDomain -and (-not $decAp.CanAuthorizeTx)) 'WRDD rev=0 AP preserves RawMccText=AP, structure valid, unassigned/reserved, domain unresolved'

    $decEu = ConvertFrom-AcpiWrddOutputV1 -Bytes $euBytes
    Assert-A1 ($decEu.WrddStructureValid -and $decEu.Disposition -ceq 'UnassignedOrReservedMcc' -and $decEu.RawMccText -ceq 'EU' -and $decEu.CodeTableClass -ceq 'UnassignedOrReservedAlpha2' -and $decEu.SourceTrusted -eq $false -and $decEu.SingleRegulatoryDomainResolved -eq $false) 'WRDD rev=0 EU rejected as UnassignedOrReservedAlpha2'

    $dec00 = ConvertFrom-AcpiWrddOutputV1 -Bytes $unloc00
    Assert-A1 ($dec00.WrddStructureValid -and $dec00.Disposition -ceq 'UnlocatedOrInvalidMcc' -and $dec00.RawMccText -ceq '00' -and $dec00.CodeTableClass -ceq 'WorldDefault00' -and (-not $dec00.SourceTrusted)) 'WRDD 00 world default separated accurately'

    $decZz = ConvertFrom-AcpiWrddOutputV1 -Bytes $zzBytes
    Assert-A1 ($decZz.WrddStructureValid -and $decZz.Disposition -ceq 'UnlocatedOrInvalidMcc' -and $decZz.RawMccText -ceq 'ZZ' -and $decZz.CodeTableClass -ceq 'UnknownPlaceholderZZ' -and (-not $decZz.SourceTrusted)) 'WRDD ZZ placeholder separated accurately'

    $dec12 = ConvertFrom-AcpiWrddOutputV1 -Bytes $num12Bytes
    Assert-A1 ($dec12.WrddStructureValid -and $dec12.Disposition -ceq 'UnlocatedOrInvalidMcc' -and $dec12.RawMccText -ceq '12' -and $dec12.CodeTableClass -ceq 'NonAlpha2OrOutOfRange' -and (-not $dec12.SourceTrusted)) 'WRDD non-alpha 12 rejected as NonAlpha2OrOutOfRange'

    $decHi = ConvertFrom-AcpiWrddOutputV1 -Bytes $hi16CnBytes
    Assert-A1 ($decHi.WrddStructureValid -and $decHi.Disposition -ceq 'UnlocatedOrInvalidMcc' -and $decHi.RawMccHex -ceq '0x0001434E' -and $null -eq $decHi.RawMccText -and $decHi.CodeTableClass -ceq 'NonAlpha2OrOutOfRange' -and (-not $decHi.SourceTrusted)) 'WRDD high-16-bit 0x0001434E rejected without masking to CN'

    $decDom6 = ConvertFrom-AcpiWrddOutputV1 -Bytes $wrongDom6Bytes
    Assert-A1 ($decDom6.WrddStructureValid -and (-not $decDom6.FoundWifiDomain) -and $decDom6.Disposition -ceq 'AbsentWifiDomain' -and (-not $decDom6.SingleRegulatoryDomainResolved)) 'WRDD wrong domain 6 yields AbsentWifiDomain'

    $decTrunc = ConvertFrom-AcpiWrddOutputV1 -Bytes $trunc19
    Assert-A1 ((-not $decTrunc.WrddStructureValid) -and $decTrunc.Disposition -ceq 'InvalidEnvelope') 'WRDD truncated 19B rejected as InvalidEnvelope'

    Assert-A1 ((ConvertFrom-AcpiWrddOutputV1 -Bytes $rev42NonWifi).Disposition -ceq 'UnknownRevision') 'WRDD rev=42 non-Wi-Fi rejected'
    Assert-A1 ((ConvertFrom-AcpiWrddOutputV1 -Bytes $badWidth).Disposition -ceq 'InvalidEnvelope') 'WRDD non-4B int rejected'

    $recBytes = New-MockA1ProbeRecordBytes -PolicyMode 1 -RawOutput $cnBytes
    $parsed = ConvertFrom-AcpiA1ProbeRecordBytes -Bytes $recBytes
    Assert-A1 ($parsed.PdoNameVerified -and $parsed.TargetEpochVerified -and (-not $parsed.FrameworkRejectedBeforeForward) -and (-not $parsed.TxAuthorized)) '16608B v2 record parses pdoNameVerified, targetEpochVerified & frameworkRejectedBeforeForward'

    $fwRejBytes = New-MockA1ProbeRecordBytes -PolicyMode 1 -Submitted $false -FrameworkRejected $true -ActualComp $false -StatusValid $false -FormatNt 0xC0000010
    $parsedRej = ConvertFrom-AcpiA1ProbeRecordBytes -Bytes $fwRejBytes
    Assert-A1 ($parsedRej.FrameworkRejectedBeforeForward -and (-not $parsedRej.RequestSubmitted) -and (-not $parsedRej.ActualCompletionObserved)) 'WdfRequestSend=FALSE wire format parsed accurately'

    $badTx = [byte[]]$recBytes.Clone(); $badTx[51] = 1
    $txThrew = $false; try { [void](ConvertFrom-AcpiA1ProbeRecordBytes -Bytes $badTx) } catch { $txThrew = $true }
    Assert-A1 $txThrew 'Non-zero txAuthorized throws immediately'

    $evDir = [IO.Directory]::CreateDirectory((Join-Path $tempRoot 'ev-excl')).FullName
    $ev1 = Save-AcpiA1RawEvidenceExclusive -RunDirectory $evDir -SessionId 'sR20' -PolicyMode 1 -SeqNo 1 -RawBytes $cnBytes
    $dupThrew = $false; try { [void](Save-AcpiA1RawEvidenceExclusive -RunDirectory $evDir -SessionId 'sR20' -PolicyMode 1 -SeqNo 1 -RawBytes ([byte[]](0xAA) * 40)) } catch { $dupThrew = $true }
    Assert-A1 ($dupThrew -and (Get-BytesSha256HexA1 ([IO.File]::ReadAllBytes($ev1.FullPath))) -ceq $ev1.Sha256) 'CREATE_NEW preserves original 40B file on duplicate write'
    Assert-A1 (-not (Test-RunDirectoryAclHardened -Path $evDir).Hardened) 'Ordinary temp dir rejected by ACL guard'

    # --- 2. P1-2: Incomplete hermetic test seams, forbidden sandbox root, AND incomplete CertStoreAdapter MUST fail BEFORE lease creation ---
    $partialRejected = $false
    try {
        [void](Assert-CompleteHermeticA1TestSeams -TestSeams @{ StateDirectory = $evDir; GetEnvironmentFn = { } } -RunHardwareTest:$true)
    } catch { $partialRejected = ($_.Exception.Message -like '*Incomplete hermetic A-1 test seams*') }
    Assert-A1 $partialRejected 'P1-2: Partial test seams immediately rejected before any system fallback'

    $prodRootRejected = $false
    try {
        [void](Assert-CompleteHermeticA1TestSeams -TestSeams @{ StateDirectory = (Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'MarcoDrop\Ax101SessionState') } -RunHardwareTest:$false)
    } catch { $prodRootRejected = ($_.Exception.Message -like '*forbid production or system StateDirectory*') }
    Assert-A1 $prodRootRejected 'P1-2: Production ProgramData StateDirectory forbidden in hermetic seams'

    $baseFullSeams = @{
        StateDirectory = $evDir
        AclInspectorFn = { param($p) }; GetEnvironmentFn = { }; GetHandbackDeviceFn = { }
        TestHandbackBaselineFn = { param($b, $d) }; VerifyIntelCandidateFn = { param($s) }; GetWirelessStatusFn = { param($s) }
        ReadDevicePropsFn = { param($id) }; InspectStoreInfFn = { param($inf) }; IsPidAliveFn = { param($p) }
        StagePackageFn = { param($a,$b,$c) }; RemovePackageFn = { param($a,$b) }; SelectIdentityFn = { param($a,$b,$c,$d) }
        WaitInterfaceReadyFn = { param($id) }; InvokeIoctlFn = { param($a,$b,$c) }; AuthorizeHandbackFn = { param($a,$b,$c,$d,$e) }
        SelectIntelAfterProbeFn = { param($a,$b,$c) }; FinishIdentityTrialFn = { param($a,$b) }; DiagnosticAuditFn = { param($a,$b,$c) }
    }
    foreach ($badCertCase in @(
        @{ Label = 'EmptyHashtable'; Adapter = @{} },
        @{ Label = 'EmptyPsCustomObject'; Adapter = [pscustomobject]@{} },
        @{ Label = 'MissingRemoveByThumbprint'; Adapter = [pscustomobject]@{ Contains = { $false }; Add = { } } },
        @{ Label = 'MissingContains'; Adapter = [pscustomobject]@{ Add = { }; RemoveByThumbprint = { $true } } },
        @{ Label = 'MissingAdd'; Adapter = [pscustomobject]@{ Contains = { $false }; RemoveByThumbprint = { $true } } }
    )) {
        $badSeams = $baseFullSeams.Clone()
        $badSeams['CertStoreAdapter'] = $badCertCase.Adapter
        $badCertDir = [IO.Directory]::CreateDirectory((Join-Path $tempRoot ("badcert-$($badCertCase.Label)"))).FullName
        $badSeams['StateDirectory'] = $badCertDir
        $certRej = $false
        try {
            [void](Assert-CompleteHermeticA1TestSeams -TestSeams $badSeams -RunHardwareTest:$true)
        } catch {
            $certRej = ($_.Exception.Message -like '*CertStoreAdapter.*')
        }
        $createdFiles = @(Get-ChildItem -LiteralPath $badCertDir -File -ErrorAction SilentlyContinue).Count
        Assert-A1 ($certRej -and $createdFiles -eq 0) "P1-2: CertStoreAdapter $($badCertCase.Label) rejected before lease/state creation (files=$createdFiles)"
    }

    # --- 3. P1-4: IntelHandback.ps1 rejects -Apply on A-1 (read-only restriction) ---
    $hbScriptPath = Join-Path $PSScriptRoot '..\Ax101Identity\IntelHandback.ps1'
    $hbSrc = [IO.File]::ReadAllText($hbScriptPath)
    Assert-A1 ($hbSrc -match '\$device\.OriginalInf\s*-eq\s*\$AcpiA1ProbeInfName' -and $hbSrc -match 'restricted to read-only inspection') 'P1-4: IntelHandback.ps1 restricts A-1 strictly to read-only inspection'

    # --- 4. End-to-end signed-package scenarios ---
    if (-not [string]::IsNullOrWhiteSpace($SignedAllowNullPackageDir) -and -not [string]::IsNullOrWhiteSpace($SignedAllowNullCertFile)) {
        $certShaP1 = (Get-FileHash -Algorithm SHA256 -LiteralPath $SignedAllowNullCertFile).Hash
        $catShaP1 = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $SignedAllowNullPackageDir 'MarcoDropAx101AcpiProbe.cat')).Hash
        $infPathP1 = Join-Path $SignedAllowNullPackageDir 'MarcoDropAx101AcpiProbe.inf'

        if (-not ('MarcoDrop.IntelHandback' -as [type])) { Add-Type -Path (Join-Path $PSScriptRoot '../Ax101Identity/IntelHandback.cs') }
        [string]$vOut = $null; [string]$sOut = $null
        [MarcoDrop.IntelHandback]::VerifyCandidateInf($infPathP1, [ref]$vOut, [ref]$sOut)
        Assert-A1 (($vOut -in @('0.2.0.1', '0.2.0.2', '0.2.0.3', '0.2.0.4', '0.2.0.5', '0.2.0.6', '0.2.0.7', '0.2.0.8', '0.2.0.9', '0.2.0.10', '0.2.0.11', '0.2.0.12', '0.2.0.13', '0.2.0.14', '0.2.0.15', '0.2.0.16', '0.2.0.17', '0.2.0.18')) -and $sOut -ceq 'AcpiA1Probe') "VerifyCandidateInf accepts real A-1 INF ($vOut / $sOut)"

        # P1-2: REAL CLI -File subprocess read-only preflight test (on real frozen package & archived baseline)!
        if (-not [string]::IsNullOrWhiteSpace($RealArchivedBaseline) -and (Test-Path -LiteralPath $RealArchivedBaseline -PathType Leaf)) {
            $cliRunDir = [IO.Directory]::CreateDirectory((Join-Path $tempRoot 'cli-preflight-p1')).FullName
            $curExe = (Get-Process -Id $PID).Path
            $a1ScriptPath = Join-Path $PSScriptRoot 'Invoke-AcpiA1WrddProbe.ps1'
            $cliOut = & $curExe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $a1ScriptPath `
                -PackageDirectory $SignedAllowNullPackageDir -CertificateFile $SignedAllowNullCertFile `
                -ExpectedCertificateSha256 $certShaP1 -ExpectedCatalogSha256 $catShaP1 `
                -IntelBaseline $RealArchivedBaseline -RunDirectory $cliRunDir `
                -ExpectedPolicyMode AllowNullAndUnknown 2>&1
            Assert-A1 ($LASTEXITCODE -eq 0) "P1-2: Real CLI -File preflight succeeded (exit=$LASTEXITCODE): $($cliOut -join ' ')"
            $cliJsonFile = Get-ChildItem -LiteralPath $cliRunDir -Filter 'a1-preflight-*.json' -File | Select-Object -First 1
            Assert-A1 ($null -ne $cliJsonFile) 'P1-2: Real CLI -File preflight emitted a1-preflight-*.json'
            $cliDoc = [IO.File]::ReadAllText($cliJsonFile.FullName, [Text.Encoding]::UTF8) | ConvertFrom-Json
            Assert-A1 (
                $cliDoc.Mode -ceq 'Preflight' -and
                $cliDoc.HardwareBound -eq $false -and
                $cliDoc.CanAuthorizeTx -eq $false -and
                $cliDoc.ExpectedPolicyMode -ceq 'AllowNullAndUnknown' -and
                $cliDoc.Parameters.PackageDirectory -ceq [IO.Path]::GetFullPath($SignedAllowNullPackageDir) -and
                $cliDoc.Parameters.ExpectedCertificateSha256 -ceq $certShaP1 -and
                $cliDoc.Parameters.ExpectedCatalogSha256 -ceq $catShaP1 -and
                $cliDoc.Parameters.RunDirectory -ceq $cliRunDir -and
                $cliDoc.Parameters.RunHardwareTest -eq $false
            ) 'P1-2: Real CLI -File preflight preserved all 6 mandatory params, policy mode, and read-only mode'
            $scenarioMetrics.Add([ordered]@{ Scenario = 'CLI_RealFile_Preflight'; Ioctl = 0; HandbackInstall = 0; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = 0; CertsRemoved = 0; WatchdogRevoked = 0; StopRadioCalls = 0; DiskPending = 0; Passed = $true })
        }

        $instId = 'PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11\3&0A0B0C0D&0&01'
        $otherInstId = 'PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11\3&0A0B0C0D&0&02'
        $baselinePath = Join-Path $tempRoot 'intel-baseline.json'
        [ordered]@{
            Schema = 1; InstanceId = $instId; HardwareId = 'PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'
            Service = 'Netwtw14'; Provider = 'Intel'; Inf = 'oem34.inf'; OriginalInf = 'netwtw6e.inf'
            Version = '23.150.0.4'; Signer = 'Microsoft Windows Hardware Compatibility Publisher'
            Section = 'Install_MPCIEX_SO_AX101'; Model = 'PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'
            InfSha256 = ('A' * 64); Catalog = 'netwtw6e.cat'; CatalogSha256 = ('B' * 64); Certificate = ('C' * 40)
        } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $baselinePath -Encoding UTF8

        $runScenario = {
            param(
                [string]$Name,
                [string]$PkgDir,
                [string]$CertPath,
                [string]$CertSha,
                [string]$CatSha,
                [string]$PolicyModeName = 'AllowNullAndUnknown',
                [scriptblock]$IoctlBehavior,
                [bool]$SimulateHandbackOk = $true,
                [bool]$SimulateWlanOk = $true,
                [bool]$SimulateReArrivalConflict = $false,
                [bool]$SimulateAclHardened = $true,
                [bool]$RunLive = $true,
                [bool]$DrainConfirmed = $false,
                [string]$BoundPdoOverride = '\Device\NTPNP_PCI0012',
                [string]$BoundInstanceOverride = '',
                [bool]$SimulateCrashAfterSubmit = $false,
                [string]$ProbeSectionOverride = 'AcpiA1Probe.NT',
                [scriptblock]$BeforePreSubmitPersistFn = $null,
                [scriptblock]$WaitInterfaceOverrideFn = $null
            )
            $scRoot = [IO.Directory]::CreateDirectory((Join-Path $tempRoot ("sc-$Name-" + [guid]::NewGuid().ToString('N').Substring(0, 6)))).FullName
            $scRunDir = [IO.Directory]::CreateDirectory((Join-Path $scRoot 'run')).FullName
            $scStateDir = [IO.Directory]::CreateDirectory((Join-Path $scRoot 'lease')).FullName
            $env:MARCODROP_DEVICE_LEASE_DIR = $scStateDir

            $pkgId = Get-PackageIdentityFromFiles -InfPath (Join-Path $PkgDir 'MarcoDropAx101AcpiProbe.inf')
            $arrivalA = [datetime]::new(2026, 11, 26, 1, 0, 0, [DateTimeKind]::Utc)
            $arrivalB = $arrivalA.AddSeconds(1)
            $effBoundInst = if ([string]::IsNullOrWhiteSpace($BoundInstanceOverride)) { $instId } else { $BoundInstanceOverride }
            $state = [pscustomobject]@{
                Bound = $false; Restored = $false; ReadCountAfterBind = 0
                StagedCount = 0; RemovedPkgCount = 0; AddedCerts = [System.Collections.Generic.HashSet[string]]::new()
                RemovedCertCount = 0; IoctlCallCount = 0; HandbackInstallCount = 0; AuthCallbackCount = 0
                PublishedInf = 'oem91.inf'; PkgId = $pkgId; OwnerAlive = $true; ArrivalA = $arrivalA
            }

            $certAdapter = [pscustomobject]@{
                Contains = { param($sn, $th) return $state.AddedCerts.Contains("$sn`:$th") }.GetNewClosure()
                Add = { param($sn, $c) [void]$state.AddedCerts.Add("$sn`:$($c.Thumbprint.ToUpperInvariant())") }.GetNewClosure()
                RemoveByThumbprint = {
                    param($sn, $th)
                    if ($state.AddedCerts.Remove("$sn`:$th")) { $state.RemovedCertCount++; return $true }
                    return $false
                }.GetNewClosure()
            }

            $readPropsBlock = {
                param($id)
                if (-not $state.Bound -or $state.Restored) {
                    $restoredArr = if ($state.Restored) { $arrivalA.AddSeconds(2) } else { $arrivalA.AddMinutes(-5) }
                    return @{
                        InstanceId = $instId; HardwareIds = @('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11')
                        Service = 'Netwtw14'; DriverProvider = 'Intel'; DriverVersion = '23.150.0.4'
                        DriverInfPath = 'oem34.inf'; OriginalInf = 'netwtw6e.inf'; PDOName = '\Device\NTPNP_PCI0012'
                        DevNodeStatus = [uint32]0x0180200A; ProblemCode = 0; Healthy = $true
                        LastArrivalDate = $restoredArr
                    }
                }
                $state.ReadCountAfterBind++
                $arr = if ($SimulateReArrivalConflict -and $state.ReadCountAfterBind -ge 2) { $arrivalB } else { $arrivalA }
                return @{
                    InstanceId = $effBoundInst; HardwareIds = @('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11')
                    Service = 'WUDFRd'; DriverProvider = 'MarcoDrop UMDF contributors'; DriverVersion = $vOut
                    DriverInfPath = $state.PublishedInf; OriginalInf = 'MarcoDropAx101AcpiProbe.inf'; PDOName = $BoundPdoOverride
                    DriverInfSection = $ProbeSectionOverride
                    DevNodeStatus = [uint32]0x0180200A; ProblemCode = 0; Healthy = $true
                    LastArrivalDate = $arr
                }
            }.GetNewClosure()

            $inspectStoreBlock = {
                param($inf)
                if ($state.StagedCount -gt 0 -and $state.RemovedPkgCount -eq 0 -and $inf -eq $state.PublishedInf) { return $state.PkgId }
                return $null
            }.GetNewClosure()

            $removePkgBlock = {
                param($inf, $expId)
                $state.RemovedPkgCount++
                return [pscustomobject]@{ Cleaned = $true; RemovedNow = $true; Disposition = 'ExactMatch'; Error = $null }
            }.GetNewClosure()

            $seams = @{
                SessionId = "s$Name"
                StateDirectory = $scStateDir
                IsAdminOverride = $true
                SafeRemoveOrDrainConfirmed = $DrainConfirmed
                SimulateParentCrashAfterSubmit = $SimulateCrashAfterSubmit
                BeforePreSubmitPersistFn = $BeforePreSubmitPersistFn
                AclInspectorFn = { param($p) [pscustomobject]@{ Hardened = $SimulateAclHardened; Path = $p; OwnerSid = $(if ($SimulateAclHardened) { 'S-1-5-32-544' } else { 'S-1-5-21-9999' }); Violations = $(if ($SimulateAclHardened) { @() } else { @('UnauthorizedAllowAce:S-1-5-32-545:Modify') }) } }.GetNewClosure()
                GetEnvironmentFn = { [pscustomobject]@{ SecureBoot = $true; Conflicts = @(); UnidentifiedProcesses = @() } }
                GetHandbackDeviceFn = {
                    if (-not $state.Bound -or $state.Restored) {
                        return [pscustomobject]@{ Owner = 'Intel'; Healthy = $true; InstanceId = $instId; Service = 'Netwtw14'; Provider = 'Intel'; Inf = 'oem34.inf'; OriginalInf = 'netwtw6e.inf'; Version = '23.150.0.4'; Signer = 'Microsoft Windows Hardware Compatibility Publisher'; Section = 'Install_MPCIEX_SO_AX101'; Model = 'PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11' }
                    }
                    return [pscustomobject]@{ Owner = 'MarcoDrop'; Healthy = $true; InstanceId = $effBoundInst; Service = 'WUDFRd'; Provider = 'MarcoDrop UMDF contributors'; Inf = $state.PublishedInf; OriginalInf = 'MarcoDropAx101AcpiProbe.inf'; Version = $vOut; Signer = 'CN=MarcoDrop AX101 UMDF development'; Section = $ProbeSectionOverride; Model = 'PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11' }
                }.GetNewClosure()
                TestHandbackBaselineFn = { param($b, $d) }
                VerifyIntelCandidateFn = { param($s) 'CandidateVerified' }
                GetWirelessStatusFn = {
                    param($s)
                    if (-not $state.Bound) { return [pscustomobject]@{ WlanDriverResponding = $true; Status = 'Disconnected'; WiredUp = $true } }
                    return [pscustomobject]@{ WlanDriverResponding = ($state.Restored -and $SimulateWlanOk); Status = 'Disconnected'; WiredUp = $true }
                }.GetNewClosure()
                ReadDevicePropsFn = $readPropsBlock
                InspectStoreInfFn = $inspectStoreBlock
                CertStoreAdapter = $certAdapter
                IsPidAliveFn = { param($p) return ($state.OwnerAlive -and ($p -eq $PID)) }.GetNewClosure()
                StagePackageFn = {
                    param($infP, $hashes, $wh)
                    $state.StagedCount++
                    return [pscustomobject]@{ PublishedInf = $state.PublishedInf; Added = $true; PackageIdentity = $state.PkgId }
                }.GetNewClosure()
                RemovePackageFn = $removePkgBlock
                SelectIdentityFn = { param($id, $pub, $ver, $cb) $state.Bound = $true; return 'InstalledPendingVerification' }.GetNewClosure()
                WaitInterfaceReadyFn = if ($null -ne $WaitInterfaceOverrideFn) { $WaitInterfaceOverrideFn } else { { param($id) return "\\?\PCI#VEN_8086&DEV_7A70#$Name#{7d31e0c4-54b7-43b8-9f1e-2c62b9a1a101}" }.GetNewClosure() }
                InvokeIoctlFn = { param($id, $seq, $ms) $state.IoctlCallCount++; return (& $IoctlBehavior $id $seq $ms) }.GetNewClosure()
                AuthorizeHandbackFn = { param($sv, $pub, $own, $mp, $lp) $state.AuthCallbackCount++; return [MarcoDrop.HandbackDecision]::AuthorizeInstall([int64]$arrivalA.ToFileTimeUtc(), 'ConfirmedActiveSelfOwner') }.GetNewClosure()
                SelectIntelAfterProbeFn = {
                    param($sv, $pub, $authCb)
                    $d1 = $authCb.Invoke()
                    $d2 = $authCb.Invoke()
                    if ([string]$d1.Kind -cne 'AuthorizeInstall' -or [string]$d2.Kind -cne 'AuthorizeInstall') { throw 'Handback denied' }
                    # Exercise the REAL native EvaluatePostTrialBinding exact-section check inside mocked handback!
                    $iSnap = New-Object MarcoDrop.PostTrialBindingSnapshot
                    $iSnap.Service = 'Netwtw14'; $iSnap.Inf = 'oem34.inf'; $iSnap.Provider = 'Intel'; $iSnap.Version = '23.150.0.4'; $iSnap.Section = 'Install_MPCIEX_SO_AX101'; $iSnap.Model = 'PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'; $iSnap.Healthy = $true; $iSnap.DevInst = 77
                    $nSnap = New-Object MarcoDrop.PostTrialBindingSnapshot
                    $nSnap.Service = 'WUDFRd'; $nSnap.Inf = $pub; $nSnap.Provider = 'MarcoDrop UMDF contributors'; $nSnap.Version = $vOut; $nSnap.Section = $ProbeSectionOverride; $nSnap.Model = 'PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'; $nSnap.Healthy = $true; $nSnap.DevInst = 77
                    [void][MarcoDrop.IntelHandback]::EvaluatePostTrialBinding($nSnap, $iSnap, $pub, $vOut, 77)
                    $state.HandbackInstallCount++
                    if (-not $SimulateHandbackOk) { throw 'Simulated handback failure' }
                    $state.Restored = $true
                    return 'InstalledPendingVerification'
                }.GetNewClosure()
                FinishIdentityTrialFn = { param($id, $pub) }
                DiagnosticAuditFn = { param($id, $s, $e) [pscustomobject]@{ UmdfEvents = @(); PnpAndWlanEvents = @(); NewWdfMinidumps = @(); NekoDropServiceSnapshot = [ordered]@{ Name = 'NekoDropService'; State = 'Stopped'; StartMode = 'Auto' } } }
            }

            $out = Invoke-AcpiA1WrddProbeSession -PackageDirectory $PkgDir -CertificateFile $CertPath `
                -ExpectedCertificateSha256 $CertSha -ExpectedCatalogSha256 $CatSha `
                -IntelBaseline $baselinePath -RunDirectory $scRunDir `
                -ExpectedPolicyMode $PolicyModeName -OuterSessionDeadlineSeconds 6 `
                -RunHardwareTest:$RunLive -TestSeams $seams
            return [pscustomobject]@{
                Result = $out; State = $state; StateDir = $scStateDir; RunDir = $scRunDir
                ReadPropsFn = $readPropsBlock; InspectStoreFn = $inspectStoreBlock
                CertAdapter = $certAdapter; RemovePkgFn = $removePkgBlock; BaselinePath = $baselinePath
            }
        }

        # P1-1 Case A: Normal WRDD completion -> 1/1/2, Completed, full timeline!
        $sValid = & $runScenario -Name 'NormalCN' -PkgDir $SignedAllowNullPackageDir -CertPath $SignedAllowNullCertFile -CertSha $certShaP1 -CatSha $catShaP1 -IoctlBehavior {
            $rb = New-MockA1ProbeRecordBytes -PolicyMode 1 -CompNt 0 -RawOutput $cnBytes
            return [pscustomobject]@{ InterfaceFound = $true; Completed = $true; OuterRequestCompleted = $true; OuterDeadlineReached = $false; CancelIoExAttempted = $false; CancelIoExSucceeded = $false; OuterCancelCompleted = $false; Win32Error = 0; BytesReturned = 16608; HostSendStartUtc100ns = 100; HostCancelObservedUtc100ns = 0; HostReturnUtc100ns = 200; RawRecordBytes = $rb }
        }
        Assert-A1 ($sValid.Result.Report.Decision.Classification -ceq 'TargetValidWrdd' -and $sValid.Result.Report.TargetPdoVerified -and $sValid.Result.Report.PreSubmitPersistenceVerification.Verified -eq $true -and $sValid.Result.Report.PreSubmitPersistenceVerification.PersistedRecordCount -eq 3 -and $sValid.State.HandbackInstallCount -eq 1 -and $sValid.State.RemovedPkgCount -eq 1 -and $sValid.State.RemovedCertCount -eq 2 -and $sValid.Result.Report.CleanupResult.CleanupState -ceq 'CleanedAndCompleted' -and $sValid.Result.Report.CleanupResult.WatchdogRevoked -eq $true -and $null -ne $sValid.Result.Report.Timeline.IoctlSendStartUtc -and $null -ne $sValid.Result.Report.Timeline.HandbackCompletedUtc) 'P1-1 Normal WRDD: 3/3 pre-submit verified, 1/1/2 Completed + timeline + TargetPdoVerified'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'NormalWRDD'; Ioctl = 1; HandbackInstall = $sValid.State.HandbackInstallCount; LowerComp = 1; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = $sValid.State.RemovedPkgCount; CertsRemoved = $sValid.State.RemovedCertCount; WatchdogRevoked = 1; StopRadioCalls = 0; DiskPending = 0; Passed = $true })

        # P1-1 Case A2: Real 40B AP (0x00004150) replay -> TransportCompleted=true, WrddStructureValid=true, RawMccText='AP', UnassignedOrReservedAlpha2, SourceTrusted=false, SingleRegulatoryDomainResolved=false, CanAuthorizeTx=false, raw evidence preserved with SHA-256 & RelativePath, normal 1/1/2 cleanup!
        $sRealAp = & $runScenario -Name 'Real40BAP' -PkgDir $SignedAllowNullPackageDir -CertPath $SignedAllowNullCertFile -CertSha $certShaP1 -CatSha $catShaP1 -IoctlBehavior {
            $rb = New-MockA1ProbeRecordBytes -PolicyMode 1 -CompNt 0 -RawOutput $apBytes
            return [pscustomobject]@{ InterfaceFound = $true; Completed = $true; OuterRequestCompleted = $true; OuterDeadlineReached = $false; CancelIoExAttempted = $false; CancelIoExSucceeded = $false; OuterCancelCompleted = $false; Win32Error = 0; BytesReturned = 16608; HostSendStartUtc100ns = 100; HostCancelObservedUtc100ns = 0; HostReturnUtc100ns = 200; RawRecordBytes = $rb }
        }
        $apRep = $sRealAp.Result.Report
        $apDec = $apRep.Decision
        $apExpectedSha = Get-BytesSha256HexA1 $apBytes
        Assert-A1 (
            $apDec.Classification -ceq 'CompletedUnresolvedRegulatoryDomain' -and
            $apDec.TransportCompleted -eq $true -and
            $apDec.WrddStructureValid -eq $true -and
            $apDec.RawMccHex -ceq '0x00004150' -and
            $apDec.RawMccText -ceq 'AP' -and
            $apDec.CodeTableClass -ceq 'UnassignedOrReservedAlpha2' -and
            $apDec.IsOfficiallyAssignedIso3166Alpha2 -eq $false -and
            $apDec.SourceTrusted -eq $false -and
            $apDec.SourceRejectionReason -ceq 'NotOfficiallyAssignedIso3166Alpha2(AP)' -and
            $apDec.BiosCandidateAccepted -eq $false -and
            $null -eq $apDec.BiosCandidateDomain -and
            $apDec.DeviceEffectiveRegulatoryDomainResolved -eq $false -and
            $null -eq $apDec.DeviceEffectiveRegulatoryDomain -and
            $apDec.SingleRegulatoryDomainResolved -eq $false -and
            $null -eq $apDec.EffectiveRegulatoryDomain -and
            $apDec.CanAuthorizeTx -eq $false -and
            $apRep.CanAuthorizeTx -eq $false -and
            $apRep.PolicyConformingWrddEvidence -eq $false -and
            $null -ne $apRep.RawEvidenceFile -and
            $apRep.RawEvidenceFile.BytesWritten -eq 40 -and
            $apRep.RawEvidenceFile.Sha256 -ceq $apExpectedSha -and
            (-not [string]::IsNullOrWhiteSpace($apRep.RawEvidenceFile.RelativePath)) -and
            $sRealAp.State.HandbackInstallCount -eq 1 -and
            $sRealAp.State.RemovedPkgCount -eq 1 -and
            $sRealAp.State.RemovedCertCount -eq 2 -and
            $apRep.CleanupResult.CleanupState -ceq 'CleanedAndCompleted' -and
            $apRep.CleanupResult.WatchdogRevoked -eq $true -and
            $apRep.Errors.Count -eq 0
        ) 'P1 Real 40B AP replay: preserves AP + SHA-256 + RelativePath, WrddStructureValid=true, SingleRegulatoryDomainResolved=false, CanAuthorizeTx=false, normal 1/1/2 cleanup'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'Real40B_AP_UnresolvedDomain'; Ioctl = 1; HandbackInstall = $sRealAp.State.HandbackInstallCount; LowerComp = 1; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = $sRealAp.State.RemovedPkgCount; CertsRemoved = $sRealAp.State.RemovedCertCount; WatchdogRevoked = 1; StopRadioCalls = 0; DiskPending = 0; Passed = $true })

        # P1-1 Case B: InFlightWaiting (not expired, completion unknown) -> SafeToInitiateHandback=False -> MUST BE 0/0/0 & pending kept!
        $sInFlight = & $runScenario -Name 'InFlightWait' -PkgDir $SignedAllowNullPackageDir -CertPath $SignedAllowNullCertFile -CertSha $certShaP1 -CatSha $catShaP1 -IoctlBehavior {
            $rb = New-MockA1ProbeRecordBytes -PolicyMode 1 -Submitted $true -ActualComp $false -StatusValid $false
            return [pscustomobject]@{ InterfaceFound = $true; Completed = $true; OuterRequestCompleted = $true; OuterDeadlineReached = $false; CancelIoExAttempted = $false; CancelIoExSucceeded = $false; OuterCancelCompleted = $false; Win32Error = 0; BytesReturned = 16608; HostSendStartUtc100ns = 100; HostCancelObservedUtc100ns = 0; HostReturnUtc100ns = 200; RawRecordBytes = $rb }
        }
        Assert-A1 ($sInFlight.Result.Report.PreHandbackDecision.Classification -ceq 'InFlightWaiting' -and $sInFlight.Result.Report.PreHandbackDecision.SafeToInitiateHandback -eq $false -and $sInFlight.State.HandbackInstallCount -eq 0 -and $sInFlight.State.RemovedPkgCount -eq 0 -and $sInFlight.State.RemovedCertCount -eq 0 -and $sInFlight.Result.Report.CleanupResult.WatchdogRevoked -eq $false -and $sInFlight.Result.Report.CleanupResult.CleanupState -ceq 'CleanupDeferredPendingRecovery') 'P1-1 InFlightWaiting: 0/0/0 (zero handback install, zero pkg/cert removal, pending kept)'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'InFlightWaiting'; Ioctl = 1; HandbackInstall = $sInFlight.State.HandbackInstallCount; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = $sInFlight.State.RemovedPkgCount; CertsRemoved = $sInFlight.State.RemovedCertCount; WatchdogRevoked = 0; StopRadioCalls = 0; DiskPending = 1; Passed = $true })

        # P1-1 Case C: Missing/truncated driver record before 6s -> MUST stay InFlightWaiting (NEVER FrameworkRejected!), 0/0/0 & pending kept!
        $sMissingRec = & $runScenario -Name 'MissingRecord' -PkgDir $SignedAllowNullPackageDir -CertPath $SignedAllowNullCertFile -CertSha $certShaP1 -CatSha $catShaP1 -IoctlBehavior {
            return [pscustomobject]@{ InterfaceFound = $true; Completed = $false; OuterRequestCompleted = $true; OuterDeadlineReached = $false; CancelIoExAttempted = $false; CancelIoExSucceeded = $false; OuterCancelCompleted = $false; Win32Error = 122; BytesReturned = 0; HostSendStartUtc100ns = 100; HostCancelObservedUtc100ns = 0; HostReturnUtc100ns = 200; RawRecordBytes = $null }
        }
        Assert-A1 ($sMissingRec.Result.Report.Decision.Classification -ceq 'InFlightWaiting' -and $sMissingRec.State.HandbackInstallCount -eq 0 -and $sMissingRec.State.RemovedPkgCount -eq 0 -and $sMissingRec.State.RemovedCertCount -eq 0 -and $sMissingRec.Result.Report.CleanupResult.WatchdogRevoked -eq $false) 'P1-1 Missing driver record before 6s: preserves InFlightWaiting, 0/0/0, pending kept'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'MissingRecordBefore6s'; Ioctl = 1; HandbackInstall = $sMissingRec.State.HandbackInstallCount; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = $sMissingRec.State.RemovedPkgCount; CertsRemoved = $sMissingRec.State.RemovedCertCount; WatchdogRevoked = 0; StopRadioCalls = 0; DiskPending = 1; Passed = $true })

        # P1-1 Case D1: 6s outer cancel SUCCEEDED, lower completion unknown -> 1/0/0, OuterCancelCompleted=true, pending kept!
        $s6sCancel = & $runScenario -Name 'Cancel6s' -PkgDir $SignedAllowNullPackageDir -CertPath $SignedAllowNullCertFile -CertSha $certShaP1 -CatSha $catShaP1 -DrainConfirmed $false -IoctlBehavior {
            return [pscustomobject]@{ InterfaceFound = $true; Completed = $false; OuterRequestCompleted = $true; OuterDeadlineReached = $true; CancelIoExAttempted = $true; CancelIoExSucceeded = $true; OuterCancelCompleted = $true; Win32Error = 995; BytesReturned = 0; HostSendStartUtc100ns = 100; HostCancelObservedUtc100ns = 60000100; HostReturnUtc100ns = 60010100; RawRecordBytes = $null }
        }
        Assert-A1 ($s6sCancel.Result.Report.Decision.Classification -ceq 'UnknownInFlightAtSessionDeadline' -and $s6sCancel.Result.Report.IoctlTransport.CancelIoExAttempted -eq $true -and $s6sCancel.Result.Report.IoctlTransport.OuterCancelCompleted -eq $true -and $s6sCancel.Result.Report.IoctlTransport.OuterRequestCompleted -eq $true -and $s6sCancel.State.HandbackInstallCount -eq 1 -and $s6sCancel.State.RemovedPkgCount -eq 0 -and $s6sCancel.State.RemovedCertCount -eq 0 -and $s6sCancel.Result.Report.CleanupResult.WatchdogRevoked -eq $false) 'P1-1 6s cancel unknown: 1/0/0 & pending kept with OuterCancelCompleted=true'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'Cancel6sUnknown'; Ioctl = 1; HandbackInstall = $s6sCancel.State.HandbackInstallCount; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = $s6sCancel.State.RemovedPkgCount; CertsRemoved = $s6sCancel.State.RemovedCertCount; WatchdogRevoked = 0; StopRadioCalls = 0; DiskPending = 1; Passed = $true })

        # P1-1 Case D2: 6s outer cancel FAILED (CancelIoExSucceeded=false) & final wait timed out (Win32Error=1460) -> OuterCancelAttempted=true, OuterCancelCompleted=FALSE, OuterRequestCompleted=FALSE, pkg/cert/watchdog retained!
        $s6sCancelFail = & $runScenario -Name 'Cancel6sFail1460' -PkgDir $SignedAllowNullPackageDir -CertPath $SignedAllowNullCertFile -CertSha $certShaP1 -CatSha $catShaP1 -DrainConfirmed $false -IoctlBehavior {
            return [pscustomobject]@{ InterfaceFound = $true; Completed = $false; OuterRequestCompleted = $false; OuterDeadlineReached = $true; CancelIoExAttempted = $true; CancelIoExSucceeded = $false; OuterCancelCompleted = $false; Win32Error = 1460; BytesReturned = 0; HostSendStartUtc100ns = 100; HostCancelObservedUtc100ns = 60000100; HostReturnUtc100ns = 110000100; RawRecordBytes = $null }
        }
        $cfManDoc = [IO.File]::ReadAllText($s6sCancelFail.Result.WatchdogHandle.ManifestPath, [Text.Encoding]::UTF8) | ConvertFrom-Json
        Assert-A1 ($cfManDoc.A1ProbeState.OuterCancelAttempted -eq $true -and $cfManDoc.A1ProbeState.OuterCancelCallSucceeded -eq $false -and $cfManDoc.A1ProbeState.OuterCancelCompleted -eq $false -and $cfManDoc.A1ProbeState.OuterRequestCompleted -eq $false -and $null -ne $s6sCancelFail.Result.Report.Timeline.CancelAttemptedUtc -and $null -eq $s6sCancelFail.Result.Report.Timeline.CancelCompletedUtc -and $null -eq $s6sCancelFail.Result.Report.Timeline.OuterRequestCompletedUtc -and $s6sCancelFail.State.RemovedPkgCount -eq 0 -and $s6sCancelFail.State.RemovedCertCount -eq 0 -and $s6sCancelFail.Result.Report.CleanupResult.WatchdogRevoked -eq $false) 'P1-1 6s CancelIoEx failed + wait 1460: OuterCancelCompleted=FALSE, OuterRequestCompleted=FALSE, pkg/cert/pending kept'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'Cancel6sFailedWait1460'; Ioctl = 1; HandbackInstall = $s6sCancelFail.State.HandbackInstallCount; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = 0; CertsRemoved = 0; WatchdogRevoked = 0; StopRadioCalls = 0; DiskPending = 1; Passed = $true })

        # P1-1 Case D3: Ledger & DeviceIndex locked right before pre-submit persistence -> MUST abort with 0 IOCTL, 0 pkg/cert removal, pending kept!
        $lockStreams = [System.Collections.Generic.List[IO.FileStream]]::new()
        try {
            $sPreLock = & $runScenario -Name 'PreSubmitLocked' -PkgDir $SignedAllowNullPackageDir -CertPath $SignedAllowNullCertFile -CertSha $certShaP1 -CatSha $catShaP1 `
                -BeforePreSubmitPersistFn {
                    param($wh)
                    $lockStreams.Add([IO.File]::Open($wh.ActiveOwnerPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read))
                    $lockStreams.Add([IO.File]::Open($wh.DeviceIndexPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read))
                }.GetNewClosure() `
                -IoctlBehavior { throw 'Must NOT invoke IOCTL when 3-record pre-submit persistence fails!' }
        } finally {
            foreach ($ls in $lockStreams) { try { $ls.Dispose() } catch {} }
        }
        $psVer = $sPreLock.Result.Report.PreSubmitPersistenceVerification
        Assert-A1 ($sPreLock.State.IoctlCallCount -eq 0 -and $null -ne $psVer -and $psVer.Verified -eq $false -and $psVer.PersistedRecordCount -eq 0 -and $psVer.PerRecord.Manifest.IoctlSubmitted -eq $false -and $psVer.PerRecord.Ledger.IoctlSubmitted -eq $false -and $psVer.PerRecord.DeviceIndex.IoctlSubmitted -eq $false -and $sPreLock.State.RemovedPkgCount -eq 0 -and $sPreLock.State.RemovedCertCount -eq 0 -and $sPreLock.Result.Report.CleanupResult.WatchdogRevoked -eq $false) 'P1-1 Ledger/Index locked pre-submit: 0 IOCTL, Manifest/Ledger/Index read back false/false/false, 0 pkg/cert removal, pending kept'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'PreSubmitLockedPartialWrite'; Ioctl = 0; HandbackInstall = $sPreLock.State.HandbackInstallCount; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = 0; CertsRemoved = 0; WatchdogRevoked = 0; StopRadioCalls = 0; DiskPending = 1; Passed = $true })

        # P1-1 Case D4: Direct test of partial-write (Manifest=true, Ledger=false, DeviceIndex=false) AND no-manifest fallback + missing/corrupted/single-file evidence traps!
        $sPartial = & $runScenario -Name 'PartialTrap' -PkgDir $SignedAllowNullPackageDir -CertPath $SignedAllowNullCertFile -CertSha $certShaP1 -CatSha $catShaP1 -SimulateCrashAfterSubmit $true -IoctlBehavior { throw 'never' }
        $whPart = $sPartial.Result.WatchdogHandle
        # Force Ledger & DeviceIndex back to IoctlSubmitted=false while Manifest stays true (reproducing Codex's exact true/false/false trap!)
        foreach ($rp in @($whPart.ActiveOwnerPath, $whPart.DeviceIndexPath)) {
            $pd = [IO.File]::ReadAllText($rp, [Text.Encoding]::UTF8) | ConvertFrom-Json
            $pd.A1ProbeState.IoctlSubmitted = $false
            $pd | ConvertTo-Json -Depth 9 | Set-Content -LiteralPath $rp -Encoding UTF8
        }
        $chkPart3 = Test-A1PreSubmitStatePersisted -WatchdogHandle $whPart -ExpectedInstanceId $instId -ExpectedPdoName '\Device\NTPNP_PCI0012' -ExpectedArrivalFileTimeUtc ([int64]$sPartial.State.ArrivalA.ToFileTimeUtc()) -ExpectedRequestGeneration 1
        Assert-A1 ($chkPart3.Verified -eq $false -and $chkPart3.PersistedRecordCount -eq 1 -and $chkPart3.PerRecord.Manifest.IoctlSubmitted -eq $true -and $chkPart3.PerRecord.Ledger.IoctlSubmitted -eq $false -and $chkPart3.PerRecord.DeviceIndex.IoctlSubmitted -eq $false) 'P1-1 PreSubmit read-back rejects true/false/false partial write'
        $gateWithMan = Test-A1SessionCleanupEligibility -Record $null -ManifestPath $whPart.ManifestPath -LedgerPath $whPart.ActiveOwnerPath -InstanceId $instId -OwnerConfirmedDead $true
        Assert-A1 ($gateWithMan.CanCommitCleanup -eq $false -and $gateWithMan.Reason -ceq 'A1ConflictingProbeStateAcrossRecords') 'P1-1 true/false/false WITH manifest blocks cleanup (A1ConflictingProbeStateAcrossRecords)'
        # Delete Manifest -> no-manifest fallback MUST NOT conclude A1NeverSubmittedIoctl!
        Remove-Item -LiteralPath $whPart.ManifestPath -Force
        $ledPartObj = [IO.File]::ReadAllText($whPart.ActiveOwnerPath, [Text.Encoding]::UTF8) | ConvertFrom-Json
        $gateNoMan = Test-A1SessionCleanupEligibility -Record $ledPartObj -ManifestPath '' -LedgerPath $whPart.ActiveOwnerPath -InstanceId $instId -OwnerConfirmedDead $true
        Assert-A1 ($gateNoMan.CanCommitCleanup -eq $false -and $gateNoMan.Reason -ceq 'A1MissingManifestCannotProveNeverSubmitted') 'P1-1 No-manifest fallback on bound false/false records refuses A1NeverSubmittedIoctl (A1MissingManifestCannotProveNeverSubmitted)'
        # Missing IoctlSubmitted property MUST fail closed!
        $ledMiss = [IO.File]::ReadAllText($whPart.ActiveOwnerPath, [Text.Encoding]::UTF8) | ConvertFrom-Json
        $ledMiss.A1ProbeState.PSObject.Properties.Remove('IoctlSubmitted')
        $ledMiss | ConvertTo-Json -Depth 9 | Set-Content -LiteralPath $whPart.ActiveOwnerPath -Encoding UTF8
        $gateMissSub = Test-A1SessionCleanupEligibility -Record $ledMiss -ManifestPath '' -LedgerPath $whPart.ActiveOwnerPath -InstanceId $instId -OwnerConfirmedDead $true
        Assert-A1 ($gateMissSub.CanCommitCleanup -eq $false -and $gateMissSub.Reason -ceq 'A1MissingIoctlSubmittedEvidence') 'P1-1 Missing IoctlSubmitted property fails closed'

        # P1-2 Case E: Parent process exits while IOCTL in-flight -> watchdog recovery driven by REAL production drain collector
        # using ONLY low-level ConfigMgr / WUDFHost module reader doubles (NO pre-baked InspectA1DrainEvidenceFn!) + ProductionStopRadioCalls == 0!
        $sCrash = & $runScenario -Name 'ParentExit' -PkgDir $SignedAllowNullPackageDir -CertPath $SignedAllowNullCertFile -CertSha $certShaP1 -CatSha $catShaP1 -SimulateCrashAfterSubmit $true -IoctlBehavior { throw 'never' }
        $whCrash = $sCrash.Result.WatchdogHandle
        $sCrash.State.OwnerAlive = $false
        $savedIntelObj = [IO.File]::ReadAllText($baselinePath, [Text.Encoding]::UTF8) | ConvertFrom-Json
        $wdCounters = [pscustomobject]@{ RestoreCount = 0; StopRadioCount = 0 }
        $wdRestoreFn = { param($si, $inf) $wdCounters.RestoreCount++; $sCrash.State.Restored = $true }.GetNewClosure()
        $wdRemoveFn = { param($inf) $sCrash.State.RemovedPkgCount++ }.GetNewClosure()
        $wdStopFn = { $wdCounters.StopRadioCount++ }.GetNewClosure()

        $rawIfaceAbsent = { param($id) [pscustomobject]@{ ConfigRet = 0; Paths = @() } }
        $rawIfacePresentSingle = { param($id) [pscustomobject]@{ ConfigRet = 0; Paths = @('\\?\pci#ven_8086&dev_7a70#a1#{7d31e0c4-54b7-43b8-9f1e-2c62b9a1a101}') } }
        $rawIfacePresentMulti = { param($id) [pscustomobject]@{ ConfigRet = 0; Paths = @('\\?\pci#ven_8086&dev_7a70#a1_1#{7d31e0c4-54b7-43b8-9f1e-2c62b9a1a101}', '\\?\pci#ven_8086&dev_7a70#a1_2#{7d31e0c4-54b7-43b8-9f1e-2c62b9a1a101}') } }
        $rawIfaceQueryFailed = { param($id) [pscustomobject]@{ ConfigRet = 5; Paths = @(); Error = 'SimulatedCR_FAILURE' } }
        $rawWudfLoaded = { [pscustomobject]@{ QuerySucceeded = $true; Processes = @(
            [pscustomobject]@{ Pid = 4100; Readable = $true; Modules = @('WUDFHost.exe', 'ntdll.dll', 'kernel32.dll') },
            [pscustomobject]@{ Pid = 4200; Readable = $true; Modules = @('WUDFHost.exe', 'ntdll.dll', 'MarcoDropAx101AcpiProbe.dll') }
        ) } }
        $rawWudfUnreadable = { [pscustomobject]@{ QuerySucceeded = $true; Processes = @(
            [pscustomobject]@{ Pid = 4100; Readable = $false; Modules = $null; Win32Error = 5; Error = 'AccessDenied' },
            [pscustomobject]@{ Pid = 4200; Readable = $true; Modules = @() }
        ) } }
        $rawWudfClean = { [pscustomobject]@{ QuerySucceeded = $true; Processes = @(
            [pscustomobject]@{ Pid = 4100; Readable = $true; Modules = @('WUDFHost.exe', 'ntdll.dll', 'kernel32.dll') },
            [pscustomobject]@{ Pid = 4200; Readable = $true; Modules = @('WUDFHost.exe', 'ntdll.dll', 'WUDFx02000.dll') }
        ) } }

        # Run 1: Interface PresentSingle + WUDFHost still holds A-1 DLL -> restores Intel (1), blocks cleanup (0/0), StopRadioCalls == 0!
        $wdRes1 = Invoke-WatchdogRecoveryIfOwned -ManifestPath $whCrash.ManifestPath -ActiveOwnerPath $whCrash.ActiveOwnerPath `
            -SavedIntel $savedIntelObj -IsPidAliveFn { param($p) $false } -ReadDevicePropsFn $sCrash.ReadPropsFn `
            -RestoreIntelFn $wdRestoreFn -RemoveStoreInfFn $wdRemoveFn -CertStoreAdapter $sCrash.CertAdapter `
            -InspectStoreInfFn $sCrash.InspectStoreFn -StopRadioFn $wdStopFn `
            -QueryA1InterfaceRawFn $rawIfacePresentSingle -EnumerateWudfHostProcessesFn $rawWudfLoaded
        Assert-A1 ($wdRes1.Recovered -eq $false -and $wdRes1.Reason -ceq 'A1DrainOrCompletionUnconfirmed' -and $wdRes1.DeviceRestored -eq $true -and $wdRes1.IntelBindingConfirmed -eq $true -and $wdCounters.RestoreCount -eq 1 -and $sCrash.State.RemovedPkgCount -eq 0 -and $sCrash.State.RemovedCertCount -eq 0 -and $wdCounters.StopRadioCount -eq 0 -and $wdRes1.A1DrainVerification.Evidence.InterfaceQueryStatus -ceq 'PresentSingle' -and $wdRes1.A1DrainVerification.Evidence.WudfHostUnloadState -ceq 'LoadedInWudfHost' -and $wdRes1.A1DrainVerification.Evidence.SafeRemoveOrDrainConfirmed -eq $false) 'P1-2 Watchdog initial recovery via real production collector (busy): restores Intel (1), blocks cleanup (0/0), StopRadioCalls=0'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'ParentExitWatchdog_DrainUnknown'; Ioctl = 1; HandbackInstall = 1; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = 0; CertsRemoved = 0; WatchdogRevoked = 0; StopRadioCalls = $wdCounters.StopRadioCount; DiskPending = 1; Passed = $true })

        # ALL 5 Negative Low-Level Collector Counterexamples on Watchdog -> ALL MUST produce 0/0 cleanup & keep pending!
        foreach ($negCase in @(
            @{ Label = 'InterfaceQueryFailed'; IfaceFn = $rawIfaceQueryFailed; WudfFn = $rawWudfClean; ExpIface = 'QueryFailed'; ExpWudf = 'ConfirmedNotLoaded' },
            @{ Label = 'InterfacePresentSingle'; IfaceFn = $rawIfacePresentSingle; WudfFn = $rawWudfClean; ExpIface = 'PresentSingle'; ExpWudf = 'ConfirmedNotLoaded' },
            @{ Label = 'InterfacePresentMultiple'; IfaceFn = $rawIfacePresentMulti; WudfFn = $rawWudfClean; ExpIface = 'PresentMultiple'; ExpWudf = 'ConfirmedNotLoaded' },
            @{ Label = 'WudfHostModulesUnreadable'; IfaceFn = $rawIfaceAbsent; WudfFn = $rawWudfUnreadable; ExpIface = 'Absent'; ExpWudf = 'UnknownUnreadableModules' },
            @{ Label = 'WudfHostModuleStillLoaded'; IfaceFn = $rawIfaceAbsent; WudfFn = $rawWudfLoaded; ExpIface = 'Absent'; ExpWudf = 'LoadedInWudfHost' }
        )) {
            $negWd = Invoke-WatchdogRecoveryIfOwned -ManifestPath $whCrash.ManifestPath -ActiveOwnerPath $whCrash.ActiveOwnerPath `
                -SavedIntel $savedIntelObj -IsPidAliveFn { param($p) $false } -ReadDevicePropsFn $sCrash.ReadPropsFn `
                -RestoreIntelFn $wdRestoreFn -RemoveStoreInfFn $wdRemoveFn -CertStoreAdapter $sCrash.CertAdapter `
                -InspectStoreInfFn $sCrash.InspectStoreFn -StopRadioFn $wdStopFn `
                -QueryA1InterfaceRawFn $negCase.IfaceFn -EnumerateWudfHostProcessesFn $negCase.WudfFn
            $negEv = $negWd.A1DrainVerification.Evidence
            Assert-A1 ($negWd.Recovered -eq $false -and $negEv.InterfaceQueryStatus -ceq $negCase.ExpIface -and $negEv.WudfHostUnloadState -ceq $negCase.ExpWudf -and $negEv.SafeRemoveOrDrainConfirmed -eq $false -and $sCrash.State.RemovedPkgCount -eq 0 -and $sCrash.State.RemovedCertCount -eq 0 -and $wdCounters.StopRadioCount -eq 0) "P1-2 Watchdog real collector rejects $($negCase.Label): 0/0 cleanup, pending kept"
        }

        # Direct Test-A1DrainEvidenceValid negative metadata checks (cross-request gen, wrong A, wrong PDO, stale timestamp)
        $baseExpArr = [int64]$sCrash.State.ArrivalA.ToFileTimeUtc()
        $baseSendIso = ([IO.File]::ReadAllText($whCrash.ManifestPath, [Text.Encoding]::UTF8) | ConvertFrom-Json).A1ProbeState.IoctlSendStartUtc
        foreach ($badMeta in @(
            @{ Label = 'WrongReqGen'; Ev = [pscustomobject]@{ EvidenceSource = 'LiveUmdfUnloadAndInterfaceAbsent'; SessionId = 'sParentExit'; RequestGeneration = 99; TargetInstanceId = $instId; TargetPdoName = '\Device\NTPNP_PCI0012'; BoundArrivalFileTimeUtc = $baseExpArr; ObservedUtc = [datetime]::UtcNow.ToString('o'); InterfaceQueryStatus = 'Absent'; A1InterfaceAbsent = $true; WudfHostEnumerationComplete = $true; WudfHostUnreadableProcessCount = 0; A1ModuleLoadedInWudfHostCount = 0; HealthyIntelOnSameInstanceAndPdo = $true; PostHandbackArrivalFileTimeUtc = ($baseExpArr + 20000000L); LowerCompletionObserved = $false; SafeRemoveOrDrainConfirmed = $true } },
            @{ Label = 'WrongArrivalA'; Ev = [pscustomobject]@{ EvidenceSource = 'LiveUmdfUnloadAndInterfaceAbsent'; SessionId = 'sParentExit'; RequestGeneration = 1; TargetInstanceId = $instId; TargetPdoName = '\Device\NTPNP_PCI0012'; BoundArrivalFileTimeUtc = ($baseExpArr + 10000000L); ObservedUtc = [datetime]::UtcNow.ToString('o'); InterfaceQueryStatus = 'Absent'; A1InterfaceAbsent = $true; WudfHostEnumerationComplete = $true; WudfHostUnreadableProcessCount = 0; A1ModuleLoadedInWudfHostCount = 0; HealthyIntelOnSameInstanceAndPdo = $true; PostHandbackArrivalFileTimeUtc = ($baseExpArr + 20000000L); LowerCompletionObserved = $false; SafeRemoveOrDrainConfirmed = $true } },
            @{ Label = 'WrongPdo'; Ev = [pscustomobject]@{ EvidenceSource = 'LiveUmdfUnloadAndInterfaceAbsent'; SessionId = 'sParentExit'; RequestGeneration = 1; TargetInstanceId = $instId; TargetPdoName = '\Device\NTPNP_PCI9999'; BoundArrivalFileTimeUtc = $baseExpArr; ObservedUtc = [datetime]::UtcNow.ToString('o'); InterfaceQueryStatus = 'Absent'; A1InterfaceAbsent = $true; WudfHostEnumerationComplete = $true; WudfHostUnreadableProcessCount = 0; A1ModuleLoadedInWudfHostCount = 0; HealthyIntelOnSameInstanceAndPdo = $true; PostHandbackArrivalFileTimeUtc = ($baseExpArr + 20000000L); LowerCompletionObserved = $false; SafeRemoveOrDrainConfirmed = $true } },
            @{ Label = 'StaleObservedUtc'; Ev = [pscustomobject]@{ EvidenceSource = 'LiveUmdfUnloadAndInterfaceAbsent'; SessionId = 'sParentExit'; RequestGeneration = 1; TargetInstanceId = $instId; TargetPdoName = '\Device\NTPNP_PCI0012'; BoundArrivalFileTimeUtc = $baseExpArr; ObservedUtc = [datetime]::UtcNow.AddMinutes(-10).ToString('o'); InterfaceQueryStatus = 'Absent'; A1InterfaceAbsent = $true; WudfHostEnumerationComplete = $true; WudfHostUnreadableProcessCount = 0; A1ModuleLoadedInWudfHostCount = 0; HealthyIntelOnSameInstanceAndPdo = $true; PostHandbackArrivalFileTimeUtc = ($baseExpArr + 20000000L); LowerCompletionObserved = $false; SafeRemoveOrDrainConfirmed = $true } }
        )) {
            $mChk = Test-A1DrainEvidenceValid -Evidence $badMeta.Ev -ExpectedSessionId 'sParentExit' -ExpectedRequestGeneration 1 -ExpectedInstanceId $instId -ExpectedPdoName '\Device\NTPNP_PCI0012' -ExpectedArrivalFileTimeUtc $baseExpArr -IoctlSendStartUtc $baseSendIso
            Assert-A1 (-not $mChk.Valid) "P1-2 Test-A1DrainEvidenceValid rejects invalid metadata ($($badMeta.Label))"
        }

        # Run 2: REAL production collector observes Absent (CR_SUCCESS, 0 paths) + 2 readable WUDFHost with 0 A-1 DLL + healthy same-PDO Intel -> 0/1/2 Completed, StopRadioCalls=0!
        $wdRes2 = Invoke-WatchdogRecoveryIfOwned -ManifestPath $whCrash.ManifestPath -ActiveOwnerPath $whCrash.ActiveOwnerPath `
            -SavedIntel $savedIntelObj -IsPidAliveFn { param($p) $false } -ReadDevicePropsFn $sCrash.ReadPropsFn `
            -RestoreIntelFn $wdRestoreFn -RemoveStoreInfFn $wdRemoveFn -CertStoreAdapter $sCrash.CertAdapter `
            -InspectStoreInfFn $sCrash.InspectStoreFn -StopRadioFn $wdStopFn `
            -QueryA1InterfaceRawFn $rawIfaceAbsent -EnumerateWudfHostProcessesFn $rawWudfClean
        Assert-A1 ($wdRes2.Recovered -eq $true -and $wdRes2.DeviceRestored -eq $false -and $wdCounters.RestoreCount -eq 1 -and $sCrash.State.RemovedPkgCount -eq 1 -and $sCrash.State.RemovedCertCount -eq 2 -and $wdCounters.StopRadioCount -eq 0) 'P1-2 Watchdog positive retry via real production collector (low-level doubles only): 0/1/2 Completed, StopRadioCalls=0'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'ParentExitWatchdog_AfterDrainRetry'; Ioctl = 0; HandbackInstall = 0; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = 1; CertsRemoved = 2; WatchdogRevoked = 1; StopRadioCalls = $wdCounters.StopRadioCount; DiskPending = 0; Passed = $true })

        # Run 3: Idempotent repeat retry -> 0/0/0, StopRadioCalls=0!
        $wdRes3 = Invoke-WatchdogRecoveryIfOwned -ManifestPath $whCrash.ManifestPath -ActiveOwnerPath $whCrash.ActiveOwnerPath `
            -SavedIntel $savedIntelObj -IsPidAliveFn { param($p) $false } -ReadDevicePropsFn $sCrash.ReadPropsFn `
            -RestoreIntelFn $wdRestoreFn -RemoveStoreInfFn $wdRemoveFn -CertStoreAdapter $sCrash.CertAdapter `
            -InspectStoreInfFn $sCrash.InspectStoreFn -StopRadioFn $wdStopFn `
            -QueryA1InterfaceRawFn $rawIfaceAbsent -EnumerateWudfHostProcessesFn $rawWudfClean
        Assert-A1 ($wdRes3.Recovered -eq $false -and $wdRes3.Reason -ceq 'NotOwnedOrRevoked' -and $wdCounters.RestoreCount -eq 1 -and $sCrash.State.RemovedPkgCount -eq 1 -and $sCrash.State.RemovedCertCount -eq 2 -and $wdCounters.StopRadioCount -eq 0) 'P1-2 Watchdog repeat retry after Completed is strictly idempotent (0/0/0, StopRadioCalls=0)'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'ParentExitWatchdog_RepeatIdempotent'; Ioctl = 0; HandbackInstall = 0; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = 0; CertsRemoved = 0; WatchdogRevoked = 0; StopRadioCalls = $wdCounters.StopRadioCount; DiskPending = 0; Passed = $true })

        # P1-2 Case E2: Public -RecoverPriorSessionOnly (No-Manifest LedgerFallback) driven by REAL production collector with ONLY low-level reader doubles!
        $sCrashPub = & $runScenario -Name 'ParentExitPublic' -PkgDir $SignedAllowNullPackageDir -CertPath $SignedAllowNullCertFile -CertSha $certShaP1 -CatSha $catShaP1 -SimulateCrashAfterSubmit $true -IoctlBehavior { throw 'never' }
        $whPub = $sCrashPub.Result.WatchdogHandle
        Remove-Item -LiteralPath $whPub.ManifestPath -Force
        $sCrashPub.State.OwnerAlive = $false
        $pubRecReport1 = Join-Path $sCrashPub.RunDir 'pub-rec-1.json'
        $pubRecReport2 = Join-Path $sCrashPub.RunDir 'pub-rec-2.json'
        $pubRecReport3 = Join-Path $sCrashPub.RunDir 'pub-rec-3.json'
        $pubCounters = [pscustomobject]@{ RestoreCnt = 0; StopRadioCount = 0; IfaceMode = 'PresentSingle'; WudfMode = 'Loaded' }
        $pubAdapters = @{
            StateDirectory = $sCrashPub.StateDir
            ReadDevicePropsFn = $sCrashPub.ReadPropsFn
            RestoreIntelFn = { param($si, $inf) $pubCounters.RestoreCnt++; $sCrashPub.State.Restored = $true }.GetNewClosure()
            RemoveStoreInfFn = { param($inf) $sCrashPub.State.RemovedPkgCount++ }.GetNewClosure()
            InspectStoreInfFn = $sCrashPub.InspectStoreFn
            CertStoreAdapter = $sCrashPub.CertAdapter
            IsPidAliveFn = { param($p) $false }
            StopRadioFn = { $pubCounters.StopRadioCount++ }.GetNewClosure()
            QueryA1InterfaceRawFn = {
                param($id)
                switch ($pubCounters.IfaceMode) {
                    'Absent'          { return [pscustomobject]@{ ConfigRet = 0; Paths = @() } }
                    'PresentSingle'   { return [pscustomobject]@{ ConfigRet = 0; Paths = @('\\?\pci#ven_8086&dev_7a70#a1#{7d31e0c4-54b7-43b8-9f1e-2c62b9a1a101}') } }
                    'PresentMultiple' { return [pscustomobject]@{ ConfigRet = 0; Paths = @('\\?\pci#a1_1', '\\?\pci#a1_2') } }
                    default           { return [pscustomobject]@{ ConfigRet = 5; Paths = @(); Error = 'SimulatedQueryFailed' } }
                }
            }.GetNewClosure()
            EnumerateWudfHostProcessesFn = {
                switch ($pubCounters.WudfMode) {
                    'Clean'      { return [pscustomobject]@{ QuerySucceeded = $true; Processes = @([pscustomobject]@{ Pid = 4100; Readable = $true; Modules = @('WUDFHost.exe', 'ntdll.dll') }, [pscustomobject]@{ Pid = 4200; Readable = $true; Modules = @('WUDFHost.exe', 'ntdll.dll') }) } }
                    'Unreadable' { return [pscustomobject]@{ QuerySucceeded = $true; Processes = @([pscustomobject]@{ Pid = 4100; Readable = $false; Modules = $null; Win32Error = 5 }, [pscustomobject]@{ Pid = 4200; Readable = $true; Modules = @() }) } }
                    default      { return [pscustomobject]@{ QuerySucceeded = $true; Processes = @([pscustomobject]@{ Pid = 4100; Readable = $true; Modules = @('WUDFHost.exe', 'ntdll.dll') }, [pscustomobject]@{ Pid = 4200; Readable = $true; Modules = @('WUDFHost.exe', 'MarcoDropAx101AcpiProbe.dll') }) } }
                }
            }.GetNewClosure()
        }
        $pubThrewHold = $false
        try {
            & (Join-Path $PSScriptRoot 'Invoke-AwdlRadioSession.ps1') -RecoverPriorSessionOnly `
                -IntelBaseline $sCrashPub.BaselinePath -ReportFile $pubRecReport1 -RecoveryTestAdapters $pubAdapters | Out-Null
        } catch { $pubThrewHold = ($_.Exception.Message -like '*A1DrainOrCompletionUnconfirmed*') }
        Assert-A1 ($pubThrewHold -and $sCrashPub.State.Restored -eq $true -and $pubCounters.RestoreCnt -eq 1 -and $sCrashPub.State.RemovedPkgCount -eq 0 -and $sCrashPub.State.RemovedCertCount -eq 0 -and $pubCounters.StopRadioCount -eq 0) 'P1-2 Public -RecoverPriorSessionOnly via real collector (busy): restores Intel (1), blocks cleanup (0/0), StopRadioCalls=0'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'PublicRecovery_DrainUnknown'; Ioctl = 1; HandbackInstall = 1; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = 0; CertsRemoved = 0; WatchdogRevoked = 0; StopRadioCalls = $pubCounters.StopRadioCount; DiskPending = 1; Passed = $true })

        # ALL 5 Negative Low-Level Collector Counterexamples on Public -RecoverPriorSessionOnly -> ALL MUST keep 0/0 pending!
        foreach ($pubNeg in @(
            @{ Label = 'InterfaceQueryFailed'; Iface = 'QueryFailed'; Wudf = 'Clean' },
            @{ Label = 'InterfacePresentSingle'; Iface = 'PresentSingle'; Wudf = 'Clean' },
            @{ Label = 'InterfacePresentMultiple'; Iface = 'PresentMultiple'; Wudf = 'Clean' },
            @{ Label = 'WudfHostModulesUnreadable'; Iface = 'Absent'; Wudf = 'Unreadable' },
            @{ Label = 'WudfHostModuleStillLoaded'; Iface = 'Absent'; Wudf = 'Loaded' }
        )) {
            $pubCounters.IfaceMode = $pubNeg.Iface
            $pubCounters.WudfMode = $pubNeg.Wudf
            $negRep = Join-Path $sCrashPub.RunDir ("pub-neg-$($pubNeg.Label).json")
            $negThrew = $false
            try {
                & (Join-Path $PSScriptRoot 'Invoke-AwdlRadioSession.ps1') -RecoverPriorSessionOnly `
                    -IntelBaseline $sCrashPub.BaselinePath -ReportFile $negRep -RecoveryTestAdapters $pubAdapters | Out-Null
            } catch { $negThrew = ($_.Exception.Message -like '*A1DrainOrCompletionUnconfirmed*') }
            Assert-A1 ($negThrew -and $pubCounters.RestoreCnt -eq 1 -and $sCrashPub.State.RemovedPkgCount -eq 0 -and $sCrashPub.State.RemovedCertCount -eq 0 -and $pubCounters.StopRadioCount -eq 0) "P1-2 Public -RecoverPriorSessionOnly real collector rejects $($pubNeg.Label): 0/0 cleanup, pending kept"
        }

        # Positive Public Retry: Absent + Clean readable WUDFHost -> 0/1/2 Completed, StopRadioCalls=0!
        $pubCounters.IfaceMode = 'Absent'
        $pubCounters.WudfMode = 'Clean'
        & (Join-Path $PSScriptRoot 'Invoke-AwdlRadioSession.ps1') -RecoverPriorSessionOnly `
            -IntelBaseline $sCrashPub.BaselinePath -ReportFile $pubRecReport2 -RecoveryTestAdapters $pubAdapters | Out-Null
        Assert-A1 ($sCrashPub.State.RemovedPkgCount -eq 1 -and $sCrashPub.State.RemovedCertCount -eq 2 -and $pubCounters.RestoreCnt -eq 1 -and $pubCounters.StopRadioCount -eq 0) 'P1-2 Public -RecoverPriorSessionOnly positive retry via real collector (low-level doubles only): 0/1/2 Completed, StopRadioCalls=0'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'PublicRecovery_AfterDrainRetry'; Ioctl = 0; HandbackInstall = 0; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = 1; CertsRemoved = 2; WatchdogRevoked = 1; StopRadioCalls = $pubCounters.StopRadioCount; DiskPending = 0; Passed = $true })

        # Repeat public -RecoverPriorSessionOnly -> strictly idempotent 0/0/0, StopRadioCalls=0!
        & (Join-Path $PSScriptRoot 'Invoke-AwdlRadioSession.ps1') -RecoverPriorSessionOnly `
            -IntelBaseline $sCrashPub.BaselinePath -ReportFile $pubRecReport3 -RecoveryTestAdapters $pubAdapters | Out-Null
        Assert-A1 ($sCrashPub.State.RemovedPkgCount -eq 1 -and $sCrashPub.State.RemovedCertCount -eq 2 -and $pubCounters.RestoreCnt -eq 1 -and $pubCounters.StopRadioCount -eq 0) 'P1-2 Public -RecoverPriorSessionOnly repeat call is idempotent (0/0/0, StopRadioCalls=0)'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'PublicRecovery_RepeatIdempotent'; Ioctl = 0; HandbackInstall = 0; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = 0; CertsRemoved = 0; WatchdogRevoked = 0; StopRadioCalls = $pubCounters.StopRadioCount; DiskPending = 0; Passed = $true })

        # P1-3 Case F1: Local setup failure (e.g. WdfTimerCreate 0xC0000010) -> LocalSetupFailed, LocalSetupFail=1, FrameworkRej=0, LowerComp=0, allowB=FALSE!
        $sLocalFail = & $runScenario -Name 'LocalSetupFail' -PkgDir $SignedAllowNullPackageDir -CertPath $SignedAllowNullCertFile -CertSha $certShaP1 -CatSha $catShaP1 -IoctlBehavior {
            $rb = New-MockA1ProbeRecordBytes -PolicyMode 1 -Formatted $false -Submitted $false -FrameworkRejected $false -ActualComp $false -StatusValid $false -FormatNt 0xC0000010
            return [pscustomobject]@{ InterfaceFound = $true; Completed = $true; OuterRequestCompleted = $true; OuterDeadlineReached = $false; CancelIoExAttempted = $false; CancelIoExSucceeded = $false; OuterCancelCompleted = $false; Win32Error = 0; BytesReturned = 16608; HostSendStartUtc100ns = 100; HostCancelObservedUtc100ns = 0; HostReturnUtc100ns = 200; RawRecordBytes = $rb }
        }
        Assert-A1 ($sLocalFail.Result.Report.Decision.Classification -ceq 'LocalSetupFailed' -and $sLocalFail.Result.Report.Decision.EligibleForOptionBFallbackReview -eq $false -and $sLocalFail.Result.Report.ActionCounts.LocalSetupFailed -eq 1 -and $sLocalFail.Result.Report.ActionCounts.FrameworkRejected -eq 0 -and $sLocalFail.Result.Report.ActionCounts.LowerCompletionObserved -eq 0 -and $sLocalFail.State.HandbackInstallCount -eq 1 -and $sLocalFail.State.RemovedPkgCount -eq 1 -and $sLocalFail.State.RemovedCertCount -eq 2) 'P1-3 LocalSetupFailed (0xC0000010): separated from FrameworkRejected & TargetCompleted, allowB=false, cleanly restores 1/1/2'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'P1_3_LocalSetupFailed'; Ioctl = 1; HandbackInstall = $sLocalFail.State.HandbackInstallCount; LowerComp = 0; LocalSetupFail = 1; FrameworkRej = 0; PkgRemoved = $sLocalFail.State.RemovedPkgCount; CertsRemoved = $sLocalFail.State.RemovedCertCount; WatchdogRevoked = 1; StopRadioCalls = 0; DiskPending = 0; Passed = $true })

        # P1-3 + P1-1 Case F2: WdfRequestSend=FALSE -> FrameworkRejected + verified PDO + Policy 1 + healthy handback -> allowB=true, 1/1/2
        $sFwRej = & $runScenario -Name 'FwRejected' -PkgDir $SignedAllowNullPackageDir -CertPath $SignedAllowNullCertFile -CertSha $certShaP1 -CatSha $catShaP1 -IoctlBehavior {
            $rb = New-MockA1ProbeRecordBytes -PolicyMode 1 -Formatted $true -Submitted $false -FrameworkRejected $true -ActualComp $false -StatusValid $false -FormatNt 0xC0000010
            return [pscustomobject]@{ InterfaceFound = $true; Completed = $true; OuterRequestCompleted = $true; OuterDeadlineReached = $false; CancelIoExAttempted = $false; CancelIoExSucceeded = $false; OuterCancelCompleted = $false; Win32Error = 0; BytesReturned = 16608; HostSendStartUtc100ns = 100; HostCancelObservedUtc100ns = 0; HostReturnUtc100ns = 200; RawRecordBytes = $rb }
        }
        Assert-A1 ($sFwRej.Result.Report.Decision.Classification -ceq 'FrameworkRejected' -and $sFwRej.Result.Report.Decision.EligibleForOptionBFallbackReview -eq $true -and $sFwRej.Result.Report.ActionCounts.LocalSetupFailed -eq 0 -and $sFwRej.Result.Report.ActionCounts.FrameworkRejected -eq 1 -and $sFwRej.Result.Report.ActionCounts.LowerCompletionObserved -eq 0 -and $sFwRej.State.HandbackInstallCount -eq 1 -and $sFwRej.State.RemovedPkgCount -eq 1 -and $sFwRej.State.RemovedCertCount -eq 2) 'P1-3 FrameworkRejected (WdfRequestSend=FALSE) -> allowB=true on Policy 1 + verified PDO, 1/1/2'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'P1_3_FrameworkRejected'; Ioctl = 1; HandbackInstall = $sFwRej.State.HandbackInstallCount; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 1; PkgRemoved = $sFwRej.State.RemovedPkgCount; CertsRemoved = $sFwRej.State.RemovedCertCount; WatchdogRevoked = 1; StopRadioCalls = 0; DiskPending = 0; Passed = $true })

        # P1-4 Case G: Wrong section family (0.2.0.6 + Firmware) -> native EvaluatePostTrialBinding throws, 0 install, 0 pkg, 0 cert, pending kept!
        $sWrongSec = & $runScenario -Name 'WrongFamilySec' -PkgDir $SignedAllowNullPackageDir -CertPath $SignedAllowNullCertFile -CertSha $certShaP1 -CatSha $catShaP1 -ProbeSectionOverride 'Firmware' -IoctlBehavior {
            $rb = New-MockA1ProbeRecordBytes -PolicyMode 1 -CompNt 0 -RawOutput $cnBytes
            return [pscustomobject]@{ InterfaceFound = $true; Completed = $true; OuterRequestCompleted = $true; OuterDeadlineReached = $false; CancelIoExAttempted = $false; CancelIoExSucceeded = $false; OuterCancelCompleted = $false; Win32Error = 0; BytesReturned = 16608; HostSendStartUtc100ns = 100; HostCancelObservedUtc100ns = 0; HostReturnUtc100ns = 200; RawRecordBytes = $rb }
        }
        Assert-A1 ($sWrongSec.State.HandbackInstallCount -eq 0 -and $sWrongSec.State.RemovedPkgCount -eq 0 -and $sWrongSec.State.RemovedCertCount -eq 0 -and $sWrongSec.Result.Report.CleanupResult.WatchdogRevoked -eq $false) 'P1-4 Wrong section family (Firmware on A-1): 0 install, 0 pkg/cert removal, pending kept'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'P1_4_WrongSectionFamily'; Ioctl = 1; HandbackInstall = 0; LowerComp = 1; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = 0; CertsRemoved = 0; WatchdogRevoked = 0; StopRadioCalls = 0; DiskPending = 1; Passed = $true })

        # P1-4 Case H: Another AX101 instance of same HWID -> 0 IOCTL, 0 handback install, 0 pkg/cert removal!
        $sOtherInst = & $runScenario -Name 'OtherInstance' -PkgDir $SignedAllowNullPackageDir -CertPath $SignedAllowNullCertFile -CertSha $certShaP1 -CatSha $catShaP1 -BoundInstanceOverride $otherInstId -IoctlBehavior { throw 'Must NOT invoke IOCTL on another instance!' }
        Assert-A1 ($sOtherInst.State.IoctlCallCount -eq 0 -and $sOtherInst.State.HandbackInstallCount -eq 0 -and $sOtherInst.State.RemovedPkgCount -eq 0 -and $sOtherInst.State.RemovedCertCount -eq 0 -and $sOtherInst.Result.Report.CleanupResult.WatchdogRevoked -eq $false) 'P1-4 Another AX101 instance of same HWID: 0 IOCTL, 0 install, 0 pkg/cert removal'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'P1_4_OtherInstanceSameHwid'; Ioctl = 0; HandbackInstall = 0; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = 0; CertsRemoved = 0; WatchdogRevoked = 0; StopRadioCalls = 0; DiskPending = 1; Passed = $true })

        # P1-4 Case I: Missing PDO name -> 0 IOCTL, 0 handback install, 0 pkg/cert removal, TargetPdoVerified=false, allowB=false!
        $sNoPdo = & $runScenario -Name 'MissingPdo' -PkgDir $SignedAllowNullPackageDir -CertPath $SignedAllowNullCertFile -CertSha $certShaP1 -CatSha $catShaP1 -BoundPdoOverride '' -IoctlBehavior { throw 'Must NOT invoke IOCTL when PDO missing!' }
        Assert-A1 ($sNoPdo.State.IoctlCallCount -eq 0 -and $sNoPdo.State.HandbackInstallCount -eq 0 -and $sNoPdo.State.RemovedPkgCount -eq 0 -and $sNoPdo.State.RemovedCertCount -eq 0 -and $sNoPdo.Result.Report.CleanupResult.WatchdogRevoked -eq $false -and $sNoPdo.Result.Report.TargetPdoVerified -eq $false -and $sNoPdo.Result.Report.Decision.EligibleForOptionBFallbackReview -eq $false) 'P1-4 Missing PDO: 0 IOCTL, 0 install, 0 pkg/cert removal, TargetPdoVerified=false, allowB=false'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'P1_4_MissingPdo'; Ioctl = 0; HandbackInstall = 0; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = 0; CertsRemoved = 0; WatchdogRevoked = 0; StopRadioCalls = 0; DiskPending = 1; Passed = $true })

        # P1-4 Case J1: Driver PDO mismatch on VALID 40-byte WRDD reply -> TargetPdoConflict, TargetPdoVerified=false, WrddSemanticValid=false, 0/0/0, watchdog NOT revoked, raw bytes preserved as unattributed!
        $sPdoMisValid = & $runScenario -Name 'PdoMismatchValid40B' -PkgDir $SignedAllowNullPackageDir -CertPath $SignedAllowNullCertFile -CertSha $certShaP1 -CatSha $catShaP1 -IoctlBehavior {
            $rb = New-MockA1ProbeRecordBytes -PolicyMode 1 -CompNt 0 -PdoName '\Device\NTPNP_PCI9999' -RawOutput $cnBytes
            return [pscustomobject]@{ InterfaceFound = $true; Completed = $true; OuterRequestCompleted = $true; OuterDeadlineReached = $false; CancelIoExAttempted = $false; CancelIoExSucceeded = $false; OuterCancelCompleted = $false; Win32Error = 0; BytesReturned = 16608; HostSendStartUtc100ns = 100; HostCancelObservedUtc100ns = 0; HostReturnUtc100ns = 200; RawRecordBytes = $rb }
        }
        Assert-A1 ($sPdoMisValid.Result.Report.TargetPdoVerified -eq $false -and $sPdoMisValid.Result.Report.TargetPdoConflict -eq $true -and $sPdoMisValid.Result.Report.Decision.Classification -ceq 'TargetPdoConflict' -and $sPdoMisValid.Result.Report.Decision.WrddSemanticValid -eq $false -and $sPdoMisValid.Result.Report.Decision.EligibleForOptionBFallbackReview -eq $false -and $sPdoMisValid.State.HandbackInstallCount -eq 0 -and $sPdoMisValid.State.RemovedPkgCount -eq 0 -and $sPdoMisValid.State.RemovedCertCount -eq 0 -and $sPdoMisValid.Result.Report.CleanupResult.WatchdogRevoked -eq $false -and $null -ne $sPdoMisValid.Result.Report.RawEvidenceFile -and $sPdoMisValid.Result.Report.RawEvidenceFile.AttributedToBoundTarget -eq $false) 'P1-4 PDO mismatch on valid 40B WRDD: TargetPdoConflict, WrddSemanticValid=false, 0/0/0, watchdog kept, raw unattributed'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'P1_4_PdoMismatch_Valid40B'; Ioctl = 1; HandbackInstall = 0; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = 0; CertsRemoved = 0; WatchdogRevoked = 0; StopRadioCalls = 0; DiskPending = 1; Passed = $true })

        # P1-1 (Round 22) Case J3: Owner exits after TargetPdoConflict -> BOTH standalone watchdog AND public -RecoverPriorSessionOnly
        # no-manifest fallback MUST block BEFORE first device write (0/0/0, STOP=0, pending retained) whether current PDO mismatches OR matches!
        $whConf = $sPdoMisValid.Result.WatchdogHandle
        $sPdoMisValid.State.OwnerAlive = $false
        $env:MARCODROP_DEVICE_LEASE_DIR = $sPdoMisValid.StateDir
        $confCounts = [pscustomobject]@{ WdRestore = 0; WdStop = 0; PubRestore = 0; PubStop = 0; CurPdo = '\Device\NTPNP_PCI9999' }
        $confReadFn = {
            param($id)
            $p = & $sPdoMisValid.ReadPropsFn $id
            $p.PDOName = $confCounts.CurPdo
            return $p
        }.GetNewClosure()
        $confWdResMis = Invoke-WatchdogRecoveryIfOwned -ManifestPath $whConf.ManifestPath -ActiveOwnerPath $whConf.ActiveOwnerPath `
            -SavedIntel $savedIntelObj -IsPidAliveFn { param($p) $false } -ReadDevicePropsFn $confReadFn `
            -RestoreIntelFn ({ param($si, $inf) $confCounts.WdRestore++ }.GetNewClosure()) `
            -RemoveStoreInfFn ({ param($inf) $sPdoMisValid.State.RemovedPkgCount++ }.GetNewClosure()) `
            -CertStoreAdapter $sPdoMisValid.CertAdapter -InspectStoreInfFn $sPdoMisValid.InspectStoreFn `
            -StopRadioFn ({ $confCounts.WdStop++ }.GetNewClosure()) `
            -QueryA1InterfaceRawFn $rawIfaceAbsent -EnumerateWudfHostProcessesFn $rawWudfClean
        Assert-A1 ($confWdResMis.Recovered -eq $false -and $confWdResMis.Reason -ceq 'A1TargetPdoConflictPending' -and $confWdResMis.DeviceRestored -eq $false -and $confCounts.WdRestore -eq 0 -and $sPdoMisValid.State.RemovedPkgCount -eq 0 -and $sPdoMisValid.State.RemovedCertCount -eq 0 -and $confCounts.WdStop -eq 0 -and (Test-Path -LiteralPath $whConf.ManifestPath)) 'R22 P1-1 Watchdog blocks wrong-PDO conflict BEFORE device write (0/0/0, STOP=0, pending kept)'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'R22_P1_1_Watchdog_WrongPdoConflict'; Ioctl = 0; HandbackInstall = $confCounts.WdRestore; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = $sPdoMisValid.State.RemovedPkgCount; CertsRemoved = $sPdoMisValid.State.RemovedCertCount; WatchdogRevoked = 0; StopRadioCalls = $confCounts.WdStop; DiskPending = 1; Passed = $true })

        # Even if current PDO matches recorded PDO, owner exit MUST NOT clear recorded TargetPdoConflict!
        $confCounts.CurPdo = '\Device\NTPNP_PCI0012'
        $confWdResSame = Invoke-WatchdogRecoveryIfOwned -ManifestPath $whConf.ManifestPath -ActiveOwnerPath $whConf.ActiveOwnerPath `
            -SavedIntel $savedIntelObj -IsPidAliveFn { param($p) $false } -ReadDevicePropsFn $confReadFn `
            -RestoreIntelFn ({ param($si, $inf) $confCounts.WdRestore++ }.GetNewClosure()) `
            -RemoveStoreInfFn ({ param($inf) $sPdoMisValid.State.RemovedPkgCount++ }.GetNewClosure()) `
            -CertStoreAdapter $sPdoMisValid.CertAdapter -InspectStoreInfFn $sPdoMisValid.InspectStoreFn `
            -StopRadioFn ({ $confCounts.WdStop++ }.GetNewClosure()) `
            -QueryA1InterfaceRawFn $rawIfaceAbsent -EnumerateWudfHostProcessesFn $rawWudfClean
        Assert-A1 ($confWdResSame.Recovered -eq $false -and $confWdResSame.Reason -ceq 'A1TargetPdoConflictPending' -and $confCounts.WdRestore -eq 0 -and $confCounts.WdStop -eq 0) 'R22 P1-1 Watchdog still blocks recorded TargetPdoConflict even when current PDO matches (0/0/0)'

        # Delete Manifest -> Public -RecoverPriorSessionOnly no-manifest fallback MUST ALSO block BEFORE device write (0/0/0, STOP=0, pending kept)!
        Remove-Item -LiteralPath $whConf.ManifestPath -Force
        $confCounts.CurPdo = '\Device\NTPNP_PCI9999'
        $confPubRep = Join-Path $sPdoMisValid.RunDir 'conf-pub-fallback.json'
        $confPubThrew = $false
        try {
            & (Join-Path $PSScriptRoot 'Invoke-AwdlRadioSession.ps1') -RecoverPriorSessionOnly `
                -IntelBaseline $sPdoMisValid.BaselinePath -ReportFile $confPubRep -RecoveryTestAdapters @{
                    StateDirectory = $sPdoMisValid.StateDir
                    ReadDevicePropsFn = $confReadFn
                    RestoreIntelFn = { param($si, $inf) $confCounts.PubRestore++ }.GetNewClosure()
                    RemoveStoreInfFn = { param($inf) $sPdoMisValid.State.RemovedPkgCount++ }.GetNewClosure()
                    InspectStoreInfFn = $sPdoMisValid.InspectStoreFn
                    CertStoreAdapter = $sPdoMisValid.CertAdapter
                    IsPidAliveFn = { param($p) $false }
                    StopRadioFn = { $confCounts.PubStop++ }.GetNewClosure()
                    QueryA1InterfaceRawFn = $rawIfaceAbsent
                    EnumerateWudfHostProcessesFn = $rawWudfClean
                } | Out-Null
        } catch { $confPubThrew = ($_.Exception.Message -like '*A1TargetPdoConflictPending*') }
        $confLedAfter = [IO.File]::ReadAllText($whConf.ActiveOwnerPath, [Text.Encoding]::UTF8) | ConvertFrom-Json
        Assert-A1 ($confPubThrew -and $confCounts.PubRestore -eq 0 -and $sPdoMisValid.State.RemovedPkgCount -eq 0 -and $sPdoMisValid.State.RemovedCertCount -eq 0 -and $confCounts.PubStop -eq 0 -and [string]$confLedAfter.Stage -cne 'Completed') 'R22 P1-1 Public -RecoverPriorSessionOnly no-manifest fallback blocks wrong-PDO conflict BEFORE device write (0/0/0, STOP=0, pending kept)'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'R22_P1_1_PublicFallback_WrongPdoConflict'; Ioctl = 0; HandbackInstall = $confCounts.PubRestore; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = $sPdoMisValid.State.RemovedPkgCount; CertsRemoved = $sPdoMisValid.State.RemovedCertCount; WatchdogRevoked = 0; StopRadioCalls = $confCounts.PubStop; DiskPending = 1; Passed = $true })

        # Also test non-conflict crashed A-1 pending session whose current PDO mismatches recorded PDO -> BOTH paths block BEFORE device write (A1CurrentTargetPdoMismatch, 0/0/0)!
        $sCurPdoMis = & $runScenario -Name 'CurPdoMismatch' -PkgDir $SignedAllowNullPackageDir -CertPath $SignedAllowNullCertFile -CertSha $certShaP1 -CatSha $catShaP1 -SimulateCrashAfterSubmit $true -IoctlBehavior { throw 'never' }
        $whCurMis = $sCurPdoMis.Result.WatchdogHandle
        $sCurPdoMis.State.OwnerAlive = $false
        $env:MARCODROP_DEVICE_LEASE_DIR = $sCurPdoMis.StateDir
        $curMisCnt = [pscustomobject]@{ WdRestore = 0; WdStop = 0; PubRestore = 0; PubStop = 0 }
        $curMisReadFn = { param($id) $p = & $sCurPdoMis.ReadPropsFn $id; $p.PDOName = '\Device\NTPNP_PCI8888'; return $p }.GetNewClosure()
        $wdCurMis = Invoke-WatchdogRecoveryIfOwned -ManifestPath $whCurMis.ManifestPath -ActiveOwnerPath $whCurMis.ActiveOwnerPath `
            -SavedIntel $savedIntelObj -IsPidAliveFn { param($p) $false } -ReadDevicePropsFn $curMisReadFn `
            -RestoreIntelFn ({ param($si, $inf) $curMisCnt.WdRestore++ }.GetNewClosure()) `
            -RemoveStoreInfFn ({ param($inf) $sCurPdoMis.State.RemovedPkgCount++ }.GetNewClosure()) `
            -CertStoreAdapter $sCurPdoMis.CertAdapter -InspectStoreInfFn $sCurPdoMis.InspectStoreFn `
            -StopRadioFn ({ $curMisCnt.WdStop++ }.GetNewClosure()) `
            -QueryA1InterfaceRawFn $rawIfaceAbsent -EnumerateWudfHostProcessesFn $rawWudfClean
        Assert-A1 ($wdCurMis.Recovered -eq $false -and $wdCurMis.Reason -ceq 'A1CurrentTargetPdoMismatch' -and $curMisCnt.WdRestore -eq 0 -and $sCurPdoMis.State.RemovedPkgCount -eq 0 -and $sCurPdoMis.State.RemovedCertCount -eq 0 -and $curMisCnt.WdStop -eq 0) 'R22 P1-1 Watchdog blocks current-PDO mismatch BEFORE device write (0/0/0)'
        Remove-Item -LiteralPath $whCurMis.ManifestPath -Force
        $curMisPubThrew = $false
        try {
            & (Join-Path $PSScriptRoot 'Invoke-AwdlRadioSession.ps1') -RecoverPriorSessionOnly `
                -IntelBaseline $sCurPdoMis.BaselinePath -ReportFile (Join-Path $sCurPdoMis.RunDir 'curmis-pub.json') -RecoveryTestAdapters @{
                    StateDirectory = $sCurPdoMis.StateDir; ReadDevicePropsFn = $curMisReadFn
                    RestoreIntelFn = { param($si, $inf) $curMisCnt.PubRestore++ }.GetNewClosure()
                    RemoveStoreInfFn = { param($inf) $sCurPdoMis.State.RemovedPkgCount++ }.GetNewClosure()
                    InspectStoreInfFn = $sCurPdoMis.InspectStoreFn; CertStoreAdapter = $sCurPdoMis.CertAdapter
                    IsPidAliveFn = { param($p) $false }; StopRadioFn = { $curMisCnt.PubStop++ }.GetNewClosure()
                    QueryA1InterfaceRawFn = $rawIfaceAbsent; EnumerateWudfHostProcessesFn = $rawWudfClean
                } | Out-Null
        } catch { $curMisPubThrew = ($_.Exception.Message -like '*A1CurrentTargetPdoMismatch*') }
        Assert-A1 ($curMisPubThrew -and $curMisCnt.PubRestore -eq 0 -and $sCurPdoMis.State.RemovedPkgCount -eq 0 -and $sCurPdoMis.State.RemovedCertCount -eq 0 -and $curMisCnt.PubStop -eq 0) 'R22 P1-1 Public fallback blocks current-PDO mismatch BEFORE device write (0/0/0)'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'R22_P1_1_BothPaths_CurrentPdoMismatch'; Ioctl = 0; HandbackInstall = ($curMisCnt.WdRestore + $curMisCnt.PubRestore); LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = $sCurPdoMis.State.RemovedPkgCount; CertsRemoved = $sCurPdoMis.State.RemovedCertCount; WatchdogRevoked = 0; StopRadioCalls = ($curMisCnt.WdStop + $curMisCnt.PubStop); DiskPending = 1; Passed = $true })

        # R22 P1-2 Case L: Brand-new PowerShell subprocess dot-sourcing ONLY Invoke-AwdlRadioSession.ps1 self-initializes read-only drain inspector & fails closed on non-admin unreadable WUDFHost!
        $freshSubScript = Join-Path $tempRoot 'fresh-drain-init.ps1'
        @'
param($SessionScript, $InstId)
$ErrorActionPreference = 'Stop'
. $SessionScript
$a1ClientLoaded = [bool]('MarcoDrop.AcpiA1Client' -as [type])
$arrA = [datetime]::new(2026,11,26,1,0,0,[DateTimeKind]::Utc)
$saved = [pscustomobject]@{ InstanceId=$InstId; HardwareId='PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'; Service='Netwtw14'; Provider='Intel'; Inf='oem34.inf'; OriginalInf='netwtw6e.inf'; Version='23.150.0.4' }
$props = @{ InstanceId=$InstId; HardwareIds=@('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'); Service='Netwtw14'; DriverProvider='Intel'; DriverVersion='23.150.0.4'; DriverInfPath='oem34.inf'; OriginalInf='netwtw6e.inf'; PDOName='\Device\NTPNP_PCI0012'; DevNodeStatus=[uint32]0x0180200A; ProblemCode=0; Healthy=$true; LastArrivalDate=$arrA.AddSeconds(2) }
$ev = Get-A1ProductionDrainVerification -SessionId 'sFresh' -RequestGeneration 1 -InstanceId $InstId -ExpectedPdoName '\Device\NTPNP_PCI0012' -ExpectedArrivalFileTimeUtc ([int64]$arrA.ToFileTimeUtc()) -SavedIntel $saved -CurrentDeviceProps $props
$selfMods = [MarcoDrop.A1ReadOnlyDrainInspector]::EnumerateModulesForPid($PID)
[ordered]@{
    AcpiA1ClientLoaded = $a1ClientLoaded
    InspectorTypeLoaded = $ev.InspectorTypeLoaded
    InterfaceQueryStatus = $ev.InterfaceQueryStatus
    InterfaceConfigRet = $ev.InterfaceConfigRet
    A1InterfaceAbsent = $ev.A1InterfaceAbsent
    WudfHostProcessCount = $ev.WudfHostProcessCount
    WudfHostReadableProcessCount = $ev.WudfHostReadableProcessCount
    WudfHostUnreadableProcessCount = $ev.WudfHostUnreadableProcessCount
    WudfHostEnumerationComplete = $ev.WudfHostEnumerationComplete
    WudfHostUnloadState = $ev.WudfHostUnloadState
    A1ModuleLoadedInWudfHostCount = $ev.A1ModuleLoadedInWudfHostCount
    SafeRemoveOrDrainConfirmed = $ev.SafeRemoveOrDrainConfirmed
    SelfPidReadable = $selfMods.Readable
    SelfPidModuleCount = $selfMods.ModuleCount
} | ConvertTo-Json -Compress
'@ | Set-Content -LiteralPath $freshSubScript -Encoding UTF8
        $freshExe = (Get-Process -Id $PID).Path
        $freshJson = (& $freshExe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $freshSubScript (Join-Path $PSScriptRoot 'Invoke-AwdlRadioSession.ps1') $instId) | Select-Object -Last 1
        Assert-A1 ($LASTEXITCODE -eq 0) "R22 P1-2 Fresh-process live read-only drain inspector exited cleanly"
        $freshObj = $freshJson | ConvertFrom-Json
        Assert-A1 ((-not $freshObj.AcpiA1ClientLoaded) -and $freshObj.InspectorTypeLoaded -and $freshObj.InterfaceQueryStatus -ceq 'Absent' -and $freshObj.InterfaceConfigRet -eq 0 -and $freshObj.SelfPidReadable -and $freshObj.SelfPidModuleCount -gt 5) "R22 P1-2 Fresh process self-initializes A1ReadOnlyDrainInspector cleanly without AcpiA1Client and enumerates real ConfigMgr + Toolhelp modules"
        if ($freshObj.WudfHostProcessCount -gt 0) {
            Assert-A1 ($freshObj.WudfHostUnreadableProcessCount -gt 0 -and (-not $freshObj.WudfHostEnumerationComplete) -and $freshObj.A1ModuleLoadedInWudfHostCount -eq -1 -and (-not $freshObj.SafeRemoveOrDrainConfirmed)) "R22 P1-2 Fresh process on ordinary non-admin host fails closed when WUDFHost modules are unreadable (never false-positive True!)"
        }
        $scenarioMetrics.Add([ordered]@{ Scenario = 'R22_P1_2_FreshProcess_LiveReadOnlyDrainFailClosed'; Ioctl = 0; HandbackInstall = 0; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = 0; CertsRemoved = 0; WatchdogRevoked = 0; StopRadioCalls = 0; DiskPending = 0; Passed = $true })

        # --- R23 P1 Case M1: Bound on verified target, A-1 dedicated interface NEVER ready -> current host finally rolls back cleanly (WRDD=0, STOP=0, 1/1/2, Completed) ---
        $sIfaceTimeout = & $runScenario -Name 'PreIfaceTimeout' -PkgDir $SignedAllowNullPackageDir -CertPath $SignedAllowNullCertFile -CertSha $certShaP1 -CatSha $catShaP1 `
            -WaitInterfaceOverrideFn { param($id) return $null } `
            -IoctlBehavior { throw 'Must NOT submit WRDD when interface never appeared!' }
        Assert-A1 (
            $sIfaceTimeout.State.IoctlCallCount -eq 0 -and
            $null -ne $sIfaceTimeout.Result.Report.FirstBoundPnpObservation -and
            $sIfaceTimeout.Result.Report.FirstBoundPnpObservation.PDOName -ceq '\Device\NTPNP_PCI0012' -and
            $null -ne $sIfaceTimeout.Result.Report.PreInterfaceWaitPersistenceVerification -and
            $sIfaceTimeout.Result.Report.PreInterfaceWaitPersistenceVerification.Verified -eq $true -and
            $sIfaceTimeout.Result.Report.PreInterfaceWaitPersistenceVerification.PersistedRecordCount -eq 3 -and
            $sIfaceTimeout.Result.Report.Decision.Classification -ceq 'BoundInterfaceNotReadyNeverSubmitted' -and
            $sIfaceTimeout.Result.Report.Decision.EligibleForOptionBFallbackReview -eq $false -and
            $sIfaceTimeout.State.HandbackInstallCount -eq 1 -and
            $sIfaceTimeout.State.RemovedPkgCount -eq 1 -and
            $sIfaceTimeout.State.RemovedCertCount -eq 2 -and
            $sIfaceTimeout.Result.Report.CleanupResult.WatchdogRevoked -eq $true -and
            $sIfaceTimeout.Result.Report.CleanupResult.CleanupState -ceq 'CleanedAndCompleted' -and
            $sIfaceTimeout.Result.Report.ActionCounts.ProductionStopRadioCalls -eq 0 -and
            $sIfaceTimeout.Result.Report.ActionCounts.DiskPendingRetained -eq 0
        ) 'R23 P1 Case M1: Interface never ready -> 3/3 PDO+A persisted pre-wait, current host finally rolls back WRDD=0, STOP=0, 1/1/2 Completed'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'R23_P1_InterfaceNotReady_CurrentHostFinally'; Ioctl = 0; HandbackInstall = $sIfaceTimeout.State.HandbackInstallCount; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = $sIfaceTimeout.State.RemovedPkgCount; CertsRemoved = $sIfaceTimeout.State.RemovedCertCount; WatchdogRevoked = 1; StopRadioCalls = 0; DiskPending = 0; Passed = $true })

        # --- R23 P1 Cases M2 & M3: Real child subprocess exits during WaitInterfaceReady -> (M2) Watchdog 1/1/2 -> 0/0/0 AND (M3) Public -RecoverPriorSessionOnly no-manifest 1/1/2 -> 0/0/0 ---
        $r23ChildScript = Join-Path $tempRoot 'r23-child-preiface-exit.ps1'
        @'
param($ProbeScript, $PkgDir, $CerPath, $CerSha, $CatSha, $BasePath, $RunDir, $StateDir, $SessionId, $RecordOutPath, $DrvVer)
$ErrorActionPreference = 'Stop'
. $ProbeScript
$env:MARCODROP_DEVICE_LEASE_DIR = $StateDir
$inst = 'PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11\3&0A0B0C0D&0&01'
$pkgId = Get-PackageIdentityFromFiles -InfPath (Join-Path $PkgDir 'MarcoDropAx101AcpiProbe.inf')
$arrA = [datetime]::new(2026,11,26,1,0,0,[DateTimeKind]::Utc)
$st = [pscustomobject]@{ Bound = $false; Certs = [System.Collections.Generic.HashSet[string]]::new() }
$ca = [pscustomobject]@{
    Contains = { param($s,$t) $st.Certs.Contains("$s`:$t") }.GetNewClosure()
    Add = { param($s,$c) [void]$st.Certs.Add("$s`:$($c.Thumbprint.ToUpperInvariant())") }.GetNewClosure()
    RemoveByThumbprint = { param($s,$t) return $st.Certs.Remove("$s`:$t") }.GetNewClosure()
}
Invoke-AcpiA1WrddProbeSession -PackageDirectory $PkgDir -CertificateFile $CerPath `
    -ExpectedCertificateSha256 $CerSha -ExpectedCatalogSha256 $CatSha `
    -IntelBaseline $BasePath -RunDirectory $RunDir -ExpectedPolicyMode AllowNullAndUnknown -RunHardwareTest -TestSeams @{
        SessionId = $SessionId; StateDirectory = $StateDir; IsAdminOverride = $true
        AclInspectorFn = { param($p) [pscustomobject]@{ Hardened = $true; Path = $p; OwnerSid = 'S-1-5-32-544'; Violations = @() } }
        GetEnvironmentFn = { [pscustomobject]@{ SecureBoot = $true; Conflicts = @(); UnidentifiedProcesses = @() } }
        GetHandbackDeviceFn = { if (-not $st.Bound) { [pscustomobject]@{ Owner='Intel'; Healthy=$true; InstanceId=$inst; Service='Netwtw14'; Provider='Intel'; Inf='oem34.inf'; OriginalInf='netwtw6e.inf'; Version='23.150.0.4'; Signer='S'; Section='Install_MPCIEX_SO_AX101'; Model='PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11' } } else { [pscustomobject]@{ Owner='MarcoDrop'; Healthy=$true; InstanceId=$inst; Service='WUDFRd'; Provider='MarcoDrop UMDF contributors'; Inf='oem91.inf'; OriginalInf='MarcoDropAx101AcpiProbe.inf'; Version=$DrvVer; Signer='S'; Section='AcpiA1Probe.NT'; Model='PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11' } } }.GetNewClosure()
        TestHandbackBaselineFn = { param($b,$d) }; VerifyIntelCandidateFn = { param($s) 'CandidateVerified' }
        GetWirelessStatusFn = { param($s) [pscustomobject]@{ WlanDriverResponding=$true; Status='Disconnected'; WiredUp=$true } }
        ReadDevicePropsFn = { param($id) if (-not $st.Bound) { @{ InstanceId=$inst; HardwareIds=@('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'); Service='Netwtw14'; DriverProvider='Intel'; DriverVersion='23.150.0.4'; DriverInfPath='oem34.inf'; OriginalInf='netwtw6e.inf'; PDOName='\Device\NTPNP_PCI0012'; DevNodeStatus=[uint32]0x0180200A; ProblemCode=0; Healthy=$true; LastArrivalDate=$arrA.AddMinutes(-5) } } else { @{ InstanceId=$inst; HardwareIds=@('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'); Service='WUDFRd'; DriverProvider='MarcoDrop UMDF contributors'; DriverVersion=$DrvVer; DriverInfPath='oem91.inf'; OriginalInf='MarcoDropAx101AcpiProbe.inf'; PDOName='\Device\NTPNP_PCI0012'; DriverInfSection='AcpiA1Probe.NT'; DevNodeStatus=[uint32]0x0180200A; ProblemCode=0; Healthy=$true; LastArrivalDate=$arrA } } }.GetNewClosure()
        InspectStoreInfFn = { param($inf) if ($inf -eq 'oem91.inf') { return $pkgId }; return $null }.GetNewClosure()
        CertStoreAdapter = $ca; IsPidAliveFn = { param($p) $p -eq $PID }
        StagePackageFn = { param($i,$h,$w) [pscustomobject]@{ PublishedInf='oem91.inf'; Added=$true; PackageIdentity=$pkgId } }.GetNewClosure()
        RemovePackageFn = { param($i,$e) throw 'Must not run before crash' }
        SelectIdentityFn = { param($a,$b,$c,$d) $st.Bound = $true; 'InstalledPendingVerification' }.GetNewClosure()
        WaitInterfaceReadyFn = {
            param($id)
            $manF = Join-Path $StateDir "MarcoDrop-AX101-Watchdog-$SessionId.json"
            $ledF = Get-DeviceLeaseLedgerPath -InstanceId $inst -StateDirectory $StateDir
            $idxF = Get-CanonicalDeviceIndexPath $inst
            [ordered]@{
                ChildPid = $PID; PkgId = $pkgId; CertKeys = @($st.Certs); ArrivalTicks = [int64]$arrA.ToFileTimeUtc()
                ManifestPath = $manF; LedgerPath = $ledF; IndexPath = $idxF
            } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $RecordOutPath -Encoding UTF8
            [Environment]::Exit(42)
        }.GetNewClosure()
        InvokeIoctlFn = { throw 'Must NEVER reach IOCTL before child exits during interface wait!' }
        AuthorizeHandbackFn = { throw 'Must not run before crash' }
        SelectIntelAfterProbeFn = { throw 'Must not run before crash' }
        FinishIdentityTrialFn = { param($a,$b) }; DiagnosticAuditFn = { param($a,$b,$c) [pscustomobject]@{} }
    } | Out-Null
'@ | Set-Content -LiteralPath $r23ChildScript -Encoding UTF8

        $childExe = (Get-Process -Id $PID).Path
        foreach ($r23Mode in @('Watchdog', 'PublicNoManifest')) {
            $mRoot = [IO.Directory]::CreateDirectory((Join-Path $tempRoot "r23-$r23Mode")).FullName
            $mRun = [IO.Directory]::CreateDirectory((Join-Path $mRoot 'run')).FullName
            $mState = [IO.Directory]::CreateDirectory((Join-Path $mRoot 'lease')).FullName
            $mMeta = Join-Path $mRoot 'child-meta.json'
            $mSid = "r23$r23Mode"
            & $childExe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $r23ChildScript `
                (Join-Path $PSScriptRoot 'Invoke-AcpiA1WrddProbe.ps1') $SignedAllowNullPackageDir $SignedAllowNullCertFile `
                $certShaP1 $catShaP1 $baselinePath $mRun $mState $mSid $mMeta $vOut | Out-Null
            Assert-A1 ($LASTEXITCODE -eq 42 -and (Test-Path -LiteralPath $mMeta -PathType Leaf)) "R23 P1 ($r23Mode): Real child exited during WaitInterfaceReady (exit=$LASTEXITCODE)"
            $cm = [IO.File]::ReadAllText($mMeta, [Text.Encoding]::UTF8) | ConvertFrom-Json
            $env:MARCODROP_DEVICE_LEASE_DIR = $mState
            $dMan = [IO.File]::ReadAllText($cm.ManifestPath, [Text.Encoding]::UTF8) | ConvertFrom-Json
            $dLed = [IO.File]::ReadAllText($cm.LedgerPath, [Text.Encoding]::UTF8) | ConvertFrom-Json
            $dIdx = [IO.File]::ReadAllText($cm.IndexPath, [Text.Encoding]::UTF8) | ConvertFrom-Json
            Assert-A1 (
                $dMan.TargetPdoName -ceq '\Device\NTPNP_PCI0012' -and $dLed.TargetPdoName -ceq '\Device\NTPNP_PCI0012' -and $dIdx.TargetPdoName -ceq '\Device\NTPNP_PCI0012' -and
                [int64]$dMan.BoundArrivalFileTimeUtc -eq [int64]$cm.ArrivalTicks -and [int64]$dLed.BoundArrivalFileTimeUtc -eq [int64]$cm.ArrivalTicks -and [int64]$dIdx.BoundArrivalFileTimeUtc -eq [int64]$cm.ArrivalTicks -and
                $dMan.A1ProbeState.IoctlSubmitted -eq $false -and $dLed.A1ProbeState.IoctlSubmitted -eq $false -and $dIdx.A1ProbeState.IoctlSubmitted -eq $false
            ) "R23 P1 ($r23Mode): All 3 disk records carry matching TargetPdoName + A + IoctlSubmitted=false prior to interface wait"

            $recSt = [pscustomobject]@{ Restored = $false; HbCnt = 0; PkgRm = 0; StopCnt = 0; Certs = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase); CertRm = 0 }
            foreach ($ck in @($cm.CertKeys)) { [void]$recSt.Certs.Add([string]$ck) }
            $recCa = [pscustomobject]@{
                Contains = { param($s,$t) $recSt.Certs.Contains("$s`:$t") }.GetNewClosure()
                Add = { param($s,$c) [void]$recSt.Certs.Add("$s`:$($c.Thumbprint.ToUpperInvariant())") }.GetNewClosure()
                RemoveByThumbprint = { param($s,$t) if ($recSt.Certs.Remove("$s`:$t")) { $recSt.CertRm++; return $true }; return $false }.GetNewClosure()
            }
            $recArr = [datetime]::FromFileTimeUtc([int64]$cm.ArrivalTicks)
            $recRead = { param($id) if ($recSt.Restored) { @{ InstanceId=$instId; HardwareIds=@('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'); Service='Netwtw14'; DriverProvider='Intel'; DriverVersion='23.150.0.4'; DriverInfPath='oem34.inf'; OriginalInf='netwtw6e.inf'; PDOName='\Device\NTPNP_PCI0012'; DevNodeStatus=[uint32]0x0180200A; ProblemCode=0; Healthy=$true; LastArrivalDate=$recArr.AddSeconds(2) } } else { @{ InstanceId=$instId; HardwareIds=@('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'); Service='WUDFRd'; DriverProvider='MarcoDrop UMDF contributors'; DriverVersion=$vOut; DriverInfPath='oem91.inf'; OriginalInf='MarcoDropAx101AcpiProbe.inf'; PDOName='\Device\NTPNP_PCI0012'; DriverInfSection='AcpiA1Probe.NT'; DevNodeStatus=[uint32]0x0180200A; ProblemCode=0; Healthy=$true; LastArrivalDate=$recArr } } }.GetNewClosure()
            $recInsp = { param($inf) if ($recSt.PkgRm -eq 0 -and $inf -eq 'oem91.inf') { return $cm.PkgId }; return $null }.GetNewClosure()
            $recRest = { param($si,$inf) $recSt.HbCnt++; $recSt.Restored = $true }.GetNewClosure()
            $recRem  = { param($inf) $recSt.PkgRm++ }.GetNewClosure()
            $recStop = { $recSt.StopCnt++ }.GetNewClosure()

            if ($r23Mode -ceq 'Watchdog') {
                $wdM2 = Invoke-WatchdogRecoveryIfOwned -ManifestPath $cm.ManifestPath -ActiveOwnerPath $cm.LedgerPath `
                    -SavedIntel $savedIntelObj -ReadDevicePropsFn $recRead -RestoreIntelFn $recRest `
                    -RemoveStoreInfFn $recRem -CertStoreAdapter $recCa -InspectStoreInfFn $recInsp `
                    -StopRadioFn $recStop -QueryA1InterfaceRawFn $rawIfaceAbsent -EnumerateWudfHostProcessesFn $rawWudfClean
                $wdM2Rep = Invoke-WatchdogRecoveryIfOwned -ManifestPath $cm.ManifestPath -ActiveOwnerPath $cm.LedgerPath `
                    -SavedIntel $savedIntelObj -ReadDevicePropsFn $recRead -RestoreIntelFn $recRest `
                    -RemoveStoreInfFn $recRem -CertStoreAdapter $recCa -InspectStoreInfFn $recInsp `
                    -StopRadioFn $recStop -QueryA1InterfaceRawFn $rawIfaceAbsent -EnumerateWudfHostProcessesFn $rawWudfClean
                Assert-A1 ($wdM2.Recovered -eq $true -and $recSt.HbCnt -eq 1 -and $recSt.PkgRm -eq 1 -and $recSt.CertRm -eq 2 -and $recSt.StopCnt -eq 0 -and $wdM2Rep.Recovered -eq $false -and $wdM2Rep.Reason -ceq 'NotOwnedOrRevoked') 'R23 P1 Case M2 (Watchdog after real child pre-interface exit): WRDD=0, STOP=0, 1/1/2 Completed, repeat 0/0/0'
                $scenarioMetrics.Add([ordered]@{ Scenario = 'R23_P1_PreInterfaceChildExit_Watchdog'; Ioctl = 0; HandbackInstall = $recSt.HbCnt; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = $recSt.PkgRm; CertsRemoved = $recSt.CertRm; WatchdogRevoked = 1; StopRadioCalls = $recSt.StopCnt; DiskPending = 0; Passed = $true })
            } else {
                Remove-Item -LiteralPath $cm.ManifestPath -Force
                $pubAdap = @{
                    StateDirectory = $mState; ReadDevicePropsFn = $recRead; RestoreIntelFn = $recRest
                    RemoveStoreInfFn = $recRem; InspectStoreInfFn = $recInsp; CertStoreAdapter = $recCa
                    StopRadioFn = $recStop; QueryA1InterfaceRawFn = $rawIfaceAbsent; EnumerateWudfHostProcessesFn = $rawWudfClean
                }
                & (Join-Path $PSScriptRoot 'Invoke-AwdlRadioSession.ps1') -RecoverPriorSessionOnly `
                    -IntelBaseline $baselinePath -ReportFile (Join-Path $mRoot 'pub-m3-1.json') -RecoveryTestAdapters $pubAdap | Out-Null
                & (Join-Path $PSScriptRoot 'Invoke-AwdlRadioSession.ps1') -RecoverPriorSessionOnly `
                    -IntelBaseline $baselinePath -ReportFile (Join-Path $mRoot 'pub-m3-2.json') -RecoveryTestAdapters $pubAdap | Out-Null
                $ledDoneM3 = [IO.File]::ReadAllText($cm.LedgerPath, [Text.Encoding]::UTF8) | ConvertFrom-Json
                Assert-A1 ($recSt.HbCnt -eq 1 -and $recSt.PkgRm -eq 1 -and $recSt.CertRm -eq 2 -and $recSt.StopCnt -eq 0 -and $ledDoneM3.Stage -ceq 'Completed') 'R23 P1 Case M3 (Public no-manifest fallback after real child pre-interface exit): WRDD=0, STOP=0, 1/1/2 Completed, repeat 0/0/0'
                $scenarioMetrics.Add([ordered]@{ Scenario = 'R23_P1_PreInterfaceChildExit_PublicNoManifest'; Ioctl = 0; HandbackInstall = $recSt.HbCnt; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = $recSt.PkgRm; CertsRemoved = $recSt.CertRm; WatchdogRevoked = 1; StopRadioCalls = $recSt.StopCnt; DiskPending = 0; Passed = $true })
            }
        }

        # --- R24 P1-1 & P1-2: Production 8-attempt / 50ms pinned first-read non-overwrite + strict top-level InstanceId/PublishedInf + ready actual DriverInfPath ---
        $runR24LockCase = {
            param([string]$CaseTag, [string]$LockTarget, [string]$RetryMode)
            $rRoot = [IO.Directory]::CreateDirectory((Join-Path $tempRoot "r24-$CaseTag")).FullName
            $rRun = [IO.Directory]::CreateDirectory((Join-Path $rRoot 'run')).FullName
            $rState = [IO.Directory]::CreateDirectory((Join-Path $rRoot 'lease')).FullName
            $env:MARCODROP_DEVICE_LEASE_DIR = $rState
            $pkgIdR = Get-PackageIdentityFromFiles -InfPath (Join-Path $SignedAllowNullPackageDir 'MarcoDropAx101AcpiProbe.inf')
            $arrA = [datetime]::new(2026, 11, 26, 1, 0, 0, [DateTimeKind]::Utc)
            $rSt = [pscustomobject]@{
                Bound = $false; Restored = $false; PostBindRead = 0; IoctlCalls = 0; WaitCalls = 0
                HandbackCalls = 0; PkgRm = 0; CertRm = 0; LockFs = $null
                Certs = [System.Collections.Generic.HashSet[string]]::new()
            }
            $rCa = [pscustomobject]@{
                Contains = { param($s,$t) $rSt.Certs.Contains("$s`:$t") }.GetNewClosure()
                Add = { param($s,$c) [void]$rSt.Certs.Add("$s`:$($c.Thumbprint.ToUpperInvariant())") }.GetNewClosure()
                RemoveByThumbprint = { param($s,$t) if ($rSt.Certs.Remove("$s`:$t")) { $rSt.CertRm++; return $true }; return $false }.GetNewClosure()
            }
            $sidR = "sR24$CaseTag"
            $manPathR = Join-Path $rState "MarcoDrop-AX101-Watchdog-$sidR.json"
            $ledPathR = Get-DeviceLeaseLedgerPath -InstanceId $instId -StateDirectory $rState
            $idxPathR = Get-CanonicalDeviceIndexPath $instId
            $lockPathR = if ($LockTarget -ceq 'DeviceIndex') { $idxPathR } else { $manPathR }
            $rRead = {
                param($id)
                if (-not $rSt.Bound -or $rSt.Restored) {
                    return @{
                        InstanceId = $instId; HardwareIds = @('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11')
                        Service = 'Netwtw14'; DriverProvider = 'Intel'; DriverVersion = '23.150.0.4'
                        DriverInfPath = 'oem34.inf'; OriginalInf = 'netwtw6e.inf'; PDOName = '\Device\NTPNP_PCI0012'
                        DevNodeStatus = [uint32]0x0180200A; ProblemCode = 0; Healthy = $true
                        LastArrivalDate = $(if ($rSt.Restored) { $arrA.AddSeconds(2) } else { $arrA.AddMinutes(-5) })
                    }
                }
                $rSt.PostBindRead++
                if ($rSt.PostBindRead -eq 2 -and $null -ne $rSt.LockFs) {
                    $rSt.LockFs.Dispose(); $rSt.LockFs = $null
                }
                $retArr = $arrA
                $retPdo = '\Device\NTPNP_PCI0012'
                if ($rSt.PostBindRead -ge 2) {
                    if ($RetryMode -ceq 'ArrivalB') { $retArr = $arrA.AddSeconds(1) }
                    elseif ($RetryMode -ceq 'PdoChanged') { $retPdo = '\Device\NTPNP_PCI9999' }
                    elseif ($RetryMode -ceq 'SameWithin1ms') { $retArr = [datetime]::FromFileTimeUtc(([int64]$arrA.ToFileTimeUtc()) + 5000L) }
                }
                return @{
                    InstanceId = $instId; HardwareIds = @('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11')
                    Service = 'WUDFRd'; DriverProvider = 'MarcoDrop UMDF contributors'; DriverVersion = $vOut
                    DriverInfPath = 'oem91.inf'; OriginalInf = 'MarcoDropAx101AcpiProbe.inf'; PDOName = $retPdo
                    DriverInfSection = 'AcpiA1Probe.NT'; DevNodeStatus = [uint32]0x0180200A; ProblemCode = 0; Healthy = $true
                    LastArrivalDate = $retArr
                }
            }.GetNewClosure()
            $seamsR = @{
                SessionId = $sidR; StateDirectory = $rState; IsAdminOverride = $true
                AclInspectorFn = { param($p) [pscustomobject]@{ Hardened = $true; Path = $p; OwnerSid = 'S-1-5-32-544'; Violations = @() } }
                GetEnvironmentFn = { [pscustomobject]@{ SecureBoot = $true; Conflicts = @(); UnidentifiedProcesses = @() } }
                GetHandbackDeviceFn = { if (-not $rSt.Bound -or $rSt.Restored) { [pscustomobject]@{ Owner='Intel'; Healthy=$true; InstanceId=$instId; Service='Netwtw14'; Provider='Intel'; Inf='oem34.inf'; OriginalInf='netwtw6e.inf'; Version='23.150.0.4'; Signer='Microsoft Windows Hardware Compatibility Publisher'; Section='Install_MPCIEX_SO_AX101'; Model='PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11' } } else { [pscustomobject]@{ Owner='MarcoDrop'; Healthy=$true; InstanceId=$instId; Service='WUDFRd'; Provider='MarcoDrop UMDF contributors'; Inf='oem91.inf'; OriginalInf='MarcoDropAx101AcpiProbe.inf'; Version=$vOut; Signer='CN=MarcoDrop AX101 UMDF development'; Section='AcpiA1Probe.NT'; Model='PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11' } } }.GetNewClosure()
                TestHandbackBaselineFn = { param($b,$d) }; VerifyIntelCandidateFn = { param($s) 'CandidateVerified' }
                GetWirelessStatusFn = { param($s) [pscustomobject]@{ WlanDriverResponding = (-not $rSt.Bound -or $rSt.Restored); Status = 'Disconnected'; WiredUp = $true } }.GetNewClosure()
                ReadDevicePropsFn = $rRead
                InspectStoreInfFn = { param($inf) if ($rSt.PkgRm -eq 0 -and $inf -eq 'oem91.inf') { return $pkgIdR }; return $null }.GetNewClosure()
                CertStoreAdapter = $rCa; IsPidAliveFn = { param($p) $p -eq $PID }
                StagePackageFn = { param($i,$h,$w) [pscustomobject]@{ PublishedInf = 'oem91.inf'; Added = $true; PackageIdentity = $pkgIdR } }.GetNewClosure()
                RemovePackageFn = { param($i,$e) $rSt.PkgRm++; [pscustomobject]@{ Cleaned = $true; RemovedNow = $true; Disposition = 'ExactMatch'; Error = $null } }.GetNewClosure()
                SelectIdentityFn = {
                    param($a,$b,$c,$d)
                    $rSt.Bound = $true
                    $rSt.LockFs = [IO.File]::Open($lockPathR, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
                    return 'InstalledPendingVerification'
                }.GetNewClosure()
                WaitInterfaceReadyFn = { param($id) $rSt.WaitCalls++; return "\\?\PCI#VEN_8086&DEV_7A70#$CaseTag#{7d31e0c4-54b7-43b8-9f1e-2c62b9a1a101}" }.GetNewClosure()
                InvokeIoctlFn = {
                    param($id,$seq,$ms)
                    $rSt.IoctlCalls++
                    $rb = New-MockA1ProbeRecordBytes -PolicyMode 1 -CompNt 0 -RawOutput $cnBytes
                    return [pscustomobject]@{ InterfaceFound = $true; Completed = $true; OuterRequestCompleted = $true; OuterDeadlineReached = $false; CancelIoExAttempted = $false; CancelIoExSucceeded = $false; OuterCancelCompleted = $false; Win32Error = 0; BytesReturned = 16608; HostSendStartUtc100ns = 100; HostCancelObservedUtc100ns = 0; HostReturnUtc100ns = 200; RawRecordBytes = $rb }
                }.GetNewClosure()
                AuthorizeHandbackFn = { param($sv,$pub,$own,$mp,$lp) [MarcoDrop.HandbackDecision]::AuthorizeInstall([int64]$arrA.ToFileTimeUtc(), 'ConfirmedActiveSelfOwner') }.GetNewClosure()
                SelectIntelAfterProbeFn = { param($sv,$pub,$cb) $rSt.HandbackCalls++; $rSt.Restored = $true; return 'InstalledPendingVerification' }.GetNewClosure()
                FinishIdentityTrialFn = { param($a,$b) }; DiagnosticAuditFn = { param($a,$b,$c) [pscustomobject]@{} }
            }
            try {
                $res = Invoke-AcpiA1WrddProbeSession -PackageDirectory $SignedAllowNullPackageDir -CertificateFile $SignedAllowNullCertFile `
                    -ExpectedCertificateSha256 $certShaP1 -ExpectedCatalogSha256 $catShaP1 -IntelBaseline $baselinePath `
                    -RunDirectory $rRun -ExpectedPolicyMode AllowNullAndUnknown -RunHardwareTest -TestSeams $seamsR
            } finally {
                if ($null -ne $rSt.LockFs) { try { $rSt.LockFs.Dispose() } catch {}; $rSt.LockFs = $null }
            }
            return [pscustomobject]@{
                Result = $res; State = $rSt; ArrivalTicks = [int64]$arrA.ToFileTimeUtc()
                ManifestDoc = if (Test-Path -LiteralPath $manPathR -PathType Leaf) { [IO.File]::ReadAllText($manPathR, [Text.Encoding]::UTF8) | ConvertFrom-Json } else { $null }
                LedgerDoc = if (Test-Path -LiteralPath $ledPathR -PathType Leaf) { [IO.File]::ReadAllText($ledPathR, [Text.Encoding]::UTF8) | ConvertFrom-Json } else { $null }
                IndexDoc = if (Test-Path -LiteralPath $idxPathR -PathType Leaf) { [IO.File]::ReadAllText($idxPathR, [Text.Encoding]::UTF8) | ConvertFrom-Json } else { $null }
            }
        }

        $r24Arr23 = & $runR24LockCase 'Lock2of3ArrB' 'Manifest' 'ArrivalB'
        Assert-A1 (
            $r24Arr23.State.WaitCalls -eq 0 -and $r24Arr23.State.IoctlCalls -eq 0 -and
            $r24Arr23.State.HandbackCalls -eq 0 -and $r24Arr23.State.PkgRm -eq 0 -and $r24Arr23.State.CertRm -eq 0 -and
            $r24Arr23.Result.Report.BindingPersistenceTrace.Conflict -eq $true -and
            $r24Arr23.Result.Report.BindingPersistenceTrace.ConflictReason -ceq 'RetryObservedArrivalConflict' -and
            [int64]$r24Arr23.LedgerDoc.BoundArrivalFileTimeUtc -eq $r24Arr23.ArrivalTicks -and
            [int64]$r24Arr23.IndexDoc.BoundArrivalFileTimeUtc -eq $r24Arr23.ArrivalTicks -and
            (-not (Test-HasProp $r24Arr23.ManifestDoc 'BoundArrivalFileTimeUtc') -or $null -eq $r24Arr23.ManifestDoc.BoundArrivalFileTimeUtc)
        ) 'R24 P1-1 (2/3 lock -> B=A+1s): refuses overwrite, preserves A on Ledger+Index, Wait=0, WRDD=0, 0/0/0'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'R24_P1_1_Partial2of3_ArrivalB'; Ioctl = 0; HandbackInstall = 0; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = 0; CertsRemoved = 0; WatchdogRevoked = 0; StopRadioCalls = 0; DiskPending = 1; Passed = $true })

        $r24Pdo23 = & $runR24LockCase 'Lock2of3Pdo2' 'Manifest' 'PdoChanged'
        Assert-A1 (
            $r24Pdo23.State.WaitCalls -eq 0 -and $r24Pdo23.State.IoctlCalls -eq 0 -and
            $r24Pdo23.State.HandbackCalls -eq 0 -and $r24Pdo23.State.PkgRm -eq 0 -and $r24Pdo23.State.CertRm -eq 0 -and
            $r24Pdo23.Result.Report.BindingPersistenceTrace.Conflict -eq $true -and
            $r24Pdo23.Result.Report.BindingPersistenceTrace.ConflictReason -ceq 'RetryObservedPdoConflict' -and
            $r24Pdo23.LedgerDoc.TargetPdoName -ceq '\Device\NTPNP_PCI0012' -and
            $r24Pdo23.IndexDoc.TargetPdoName -ceq '\Device\NTPNP_PCI0012' -and
            (-not (Test-HasProp $r24Pdo23.ManifestDoc 'TargetPdoName') -or [string]::IsNullOrWhiteSpace([string]$r24Pdo23.ManifestDoc.TargetPdoName))
        ) 'R24 P1-1 (2/3 lock -> PDO2): refuses overwrite, preserves original PDO on Ledger+Index, Wait=0, WRDD=0, 0/0/0'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'R24_P1_1_Partial2of3_PdoChanged'; Ioctl = 0; HandbackInstall = 0; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = 0; CertsRemoved = 0; WatchdogRevoked = 0; StopRadioCalls = 0; DiskPending = 1; Passed = $true })

        $r24Arr13 = & $runR24LockCase 'Lock1of3ArrB' 'DeviceIndex' 'ArrivalB'
        Assert-A1 (
            $r24Arr13.State.WaitCalls -eq 0 -and $r24Arr13.State.IoctlCalls -eq 0 -and
            [int64]$r24Arr13.LedgerDoc.BoundArrivalFileTimeUtc -eq $r24Arr13.ArrivalTicks -and
            (-not (Test-HasProp $r24Arr13.IndexDoc 'BoundArrivalFileTimeUtc') -or $null -eq $r24Arr13.IndexDoc.BoundArrivalFileTimeUtc) -and
            (-not (Test-HasProp $r24Arr13.ManifestDoc 'BoundArrivalFileTimeUtc') -or $null -eq $r24Arr13.ManifestDoc.BoundArrivalFileTimeUtc)
        ) 'R24 P1-1 (1/3 DeviceIndex lock -> B=A+1s): refuses overwrite, preserves A on Ledger, Wait=0, WRDD=0'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'R24_P1_1_Partial1of3_ArrivalB'; Ioctl = 0; HandbackInstall = 0; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = 0; CertsRemoved = 0; WatchdogRevoked = 0; StopRadioCalls = 0; DiskPending = 1; Passed = $true })

        $r24Ok23 = & $runR24LockCase 'Lock2of3SameA' 'Manifest' 'SameWithin1ms'
        Assert-A1 (
            $r24Ok23.State.WaitCalls -eq 1 -and $r24Ok23.State.IoctlCalls -eq 1 -and
            $r24Ok23.State.HandbackCalls -eq 1 -and $r24Ok23.State.PkgRm -eq 1 -and $r24Ok23.State.CertRm -eq 2 -and
            $r24Ok23.Result.Report.PreInterfaceWaitPersistenceVerification.Verified -eq $true -and
            [int64]$r24Ok23.Result.Report.PreInterfaceWaitPersistenceVerification.Records.Manifest.BoundArrivalFileTimeUtc -eq $r24Ok23.ArrivalTicks -and
            [int64]$r24Ok23.LedgerDoc.BoundArrivalFileTimeUtc -eq $r24Ok23.ArrivalTicks -and
            [int64]$r24Ok23.IndexDoc.BoundArrivalFileTimeUtc -eq $r24Ok23.ArrivalTicks
        ) 'R24 P1-1 (2/3 lock -> unlock with same A within 1ms + same PDO): completes 3/3 with ORIGINAL exact A, WRDD=1, 1/1/2'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'R24_P1_1_Partial2of3_SameA_Completes'; Ioctl = 1; HandbackInstall = 1; LowerComp = 1; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = 1; CertsRemoved = 2; WatchdogRevoked = 1; StopRadioCalls = 0; DiskPending = 0; Passed = $true })

        # R24 P1-2: Strict top-level PublishedInf & InstanceId per record (pre-wait AND pre-submit) + ready read missing DriverInfPath (NO fallback to $published!)
        foreach ($missingField in @('PublishedInf', 'InstanceId')) {
            $sMissPre = & $runScenario -Name ("MissLedPre$missingField") -PkgDir $SignedAllowNullPackageDir -CertPath $SignedAllowNullCertFile -CertSha $certShaP1 -CatSha $catShaP1 `
                -BeforePreSubmitPersistFn ({
                    param($wh)
                    $ld = [IO.File]::ReadAllText($wh.ActiveOwnerPath, [Text.Encoding]::UTF8) | ConvertFrom-Json
                    $ld.PSObject.Properties.Remove($missingField)
                    $ld | ConvertTo-Json -Depth 9 | Set-Content -LiteralPath $wh.ActiveOwnerPath -Encoding UTF8
                }.GetNewClosure()) `
                -IoctlBehavior { throw "Must NOT invoke WRDD when Ledger lacks top-level $missingField!" }
            $expCode = "Ledger:Missing$missingField"
            Assert-A1 (
                $sMissPre.State.IoctlCallCount -eq 0 -and
                $null -ne $sMissPre.Result.Report.PreSubmitPersistenceVerification -and
                $sMissPre.Result.Report.PreSubmitPersistenceVerification.Verified -eq $false -and
                (($sMissPre.Result.Report.PreSubmitPersistenceVerification.MissingItems -join ',') -like "*$expCode*")
            ) "R24 P1-2 Pre-submit blocks missing Ledger top-level $missingField ($expCode) with WRDD=0"
            $chkWaitMiss = Test-BoundArrivalEvidencePersisted -WatchdogHandle $sMissPre.Result.WatchdogHandle `
                -ExpectedPublishedInf 'oem91.inf' -ExpectedInstanceId $instId -ExpectedPdoName '\Device\NTPNP_PCI0012' `
                -RequireTargetPdo -RequireA1NeverSubmitted
            Assert-A1 ((-not $chkWaitMiss.Verified) -and ($chkWaitMiss.MissingItems -contains $expCode)) "R24 P1-2 Pre-interface-wait Test-BoundArrivalEvidencePersisted also rejects missing Ledger top-level $missingField ($expCode)"
            $scenarioMetrics.Add([ordered]@{ Scenario = "R24_P1_2_MissingLedger_$missingField"; Ioctl = 0; HandbackInstall = $sMissPre.State.HandbackInstallCount; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = 0; CertsRemoved = 0; WatchdogRevoked = 0; StopRadioCalls = 0; DiskPending = 1; Passed = $true })
        }

        # Ready device PnP read missing DriverInfPath key -> MUST reject with ReadyDeviceMissingDriverInfPath (NEVER fill $published!), WRDD=0!
        $r24NoInfRoot = [IO.Directory]::CreateDirectory((Join-Path $tempRoot 'r24-ready-noinf')).FullName
        $r24NoInfRun = [IO.Directory]::CreateDirectory((Join-Path $r24NoInfRoot 'run')).FullName
        $r24NoInfState = [IO.Directory]::CreateDirectory((Join-Path $r24NoInfRoot 'lease')).FullName
        $env:MARCODROP_DEVICE_LEASE_DIR = $r24NoInfState
        $pkgIdNoInf = Get-PackageIdentityFromFiles -InfPath (Join-Path $SignedAllowNullPackageDir 'MarcoDropAx101AcpiProbe.inf')
        $arrNoInf = [datetime]::new(2026, 11, 26, 1, 0, 0, [DateTimeKind]::Utc)
        $noInfSt = [pscustomobject]@{ Bound = $false; PostReads = 0; IoctlCalls = 0; HbCalls = 0; Certs = [System.Collections.Generic.HashSet[string]]::new() }
        $noInfCa = [pscustomobject]@{
            Contains = { param($s,$t) $noInfSt.Certs.Contains("$s`:$t") }.GetNewClosure()
            Add = { param($s,$c) [void]$noInfSt.Certs.Add("$s`:$($c.Thumbprint.ToUpperInvariant())") }.GetNewClosure()
            RemoveByThumbprint = { param($s,$t) return $noInfSt.Certs.Remove("$s`:$t") }.GetNewClosure()
        }
        $sReadyNoInf = Invoke-AcpiA1WrddProbeSession -PackageDirectory $SignedAllowNullPackageDir -CertificateFile $SignedAllowNullCertFile `
            -ExpectedCertificateSha256 $certShaP1 -ExpectedCatalogSha256 $catShaP1 -IntelBaseline $baselinePath `
            -RunDirectory $r24NoInfRun -ExpectedPolicyMode AllowNullAndUnknown -RunHardwareTest -TestSeams @{
                SessionId = 'sR24ReadyNoInf'; StateDirectory = $r24NoInfState; IsAdminOverride = $true
                AclInspectorFn = { param($p) [pscustomobject]@{ Hardened = $true; Path = $p; OwnerSid = 'S-1-5-32-544'; Violations = @() } }
                GetEnvironmentFn = { [pscustomobject]@{ SecureBoot = $true; Conflicts = @(); UnidentifiedProcesses = @() } }
                GetHandbackDeviceFn = { if (-not $noInfSt.Bound) { [pscustomobject]@{ Owner='Intel'; Healthy=$true; InstanceId=$instId; Service='Netwtw14'; Provider='Intel'; Inf='oem34.inf'; OriginalInf='netwtw6e.inf'; Version='23.150.0.4'; Signer='S'; Section='Install_MPCIEX_SO_AX101'; Model='PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11' } } else { [pscustomobject]@{ Owner='MarcoDrop'; Healthy=$true; InstanceId=$instId; Service='WUDFRd'; Provider='MarcoDrop UMDF contributors'; Inf='oem91.inf'; OriginalInf='MarcoDropAx101AcpiProbe.inf'; Version=$vOut; Signer='S'; Section='AcpiA1Probe.NT'; Model='PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11' } } }.GetNewClosure()
                TestHandbackBaselineFn = { param($b,$d) }; VerifyIntelCandidateFn = { param($s) 'CandidateVerified' }
                GetWirelessStatusFn = { param($s) [pscustomobject]@{ WlanDriverResponding = (-not $noInfSt.Bound); Status = 'Disconnected'; WiredUp = $true } }.GetNewClosure()
                ReadDevicePropsFn = {
                    param($id)
                    if (-not $noInfSt.Bound) {
                        return @{ InstanceId = $instId; HardwareIds = @('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'); Service = 'Netwtw14'; DriverProvider = 'Intel'; DriverVersion = '23.150.0.4'; DriverInfPath = 'oem34.inf'; OriginalInf = 'netwtw6e.inf'; PDOName = '\Device\NTPNP_PCI0012'; DevNodeStatus = [uint32]0x0180200A; ProblemCode = 0; Healthy = $true; LastArrivalDate = $arrNoInf.AddMinutes(-5) }
                    }
                    $noInfSt.PostReads++
                    if ($noInfSt.PostReads -eq 1) {
                        return @{ InstanceId = $instId; HardwareIds = @('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'); Service = 'WUDFRd'; DriverProvider = 'MarcoDrop UMDF contributors'; DriverVersion = $vOut; DriverInfPath = 'oem91.inf'; OriginalInf = 'MarcoDropAx101AcpiProbe.inf'; PDOName = '\Device\NTPNP_PCI0012'; DriverInfSection = 'AcpiA1Probe.NT'; DevNodeStatus = [uint32]0x0180200A; ProblemCode = 0; Healthy = $true; LastArrivalDate = $arrNoInf }
                    }
                    # Ready-time read omits DriverInfPath key completely!
                    return @{ InstanceId = $instId; HardwareIds = @('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'); Service = 'WUDFRd'; DriverProvider = 'MarcoDrop UMDF contributors'; DriverVersion = $vOut; OriginalInf = 'MarcoDropAx101AcpiProbe.inf'; PDOName = '\Device\NTPNP_PCI0012'; DriverInfSection = 'AcpiA1Probe.NT'; DevNodeStatus = [uint32]0x0180200A; ProblemCode = 0; Healthy = $true; LastArrivalDate = $arrNoInf }
                }.GetNewClosure()
                InspectStoreInfFn = { param($inf) if ($inf -eq 'oem91.inf') { return $pkgIdNoInf }; return $null }.GetNewClosure()
                CertStoreAdapter = $noInfCa; IsPidAliveFn = { param($p) $p -eq $PID }
                StagePackageFn = { param($i,$h,$w) [pscustomobject]@{ PublishedInf = 'oem91.inf'; Added = $true; PackageIdentity = $pkgIdNoInf } }.GetNewClosure()
                RemovePackageFn = { param($i,$e) throw 'Must not clean on ReadyDeviceMissingDriverInfPath' }
                SelectIdentityFn = { param($a,$b,$c,$d) $noInfSt.Bound = $true; return 'InstalledPendingVerification' }.GetNewClosure()
                WaitInterfaceReadyFn = { param($id) return '\\?\PCI#VEN_8086&DEV_7A70#ReadyNoInf#{7d31e0c4-54b7-43b8-9f1e-2c62b9a1a101}' }
                InvokeIoctlFn = { param($a,$b,$c) $noInfSt.IoctlCalls++; throw 'Must NEVER submit WRDD when ready PnP read lacks DriverInfPath!' }.GetNewClosure()
                AuthorizeHandbackFn = { throw 'Must not authorize handback on ReadyDeviceMissingDriverInfPath' }
                SelectIntelAfterProbeFn = { param($a,$b,$c) $noInfSt.HbCalls++; throw 'Must not restore on ReadyDeviceMissingDriverInfPath' }.GetNewClosure()
                FinishIdentityTrialFn = { param($a,$b) }; DiagnosticAuditFn = { param($a,$b,$c) [pscustomobject]@{} }
            }
        Assert-A1 (
            $noInfSt.IoctlCalls -eq 0 -and $noInfSt.HbCalls -eq 0 -and
            $sReadyNoInf.Report.PreInterfaceWaitPersistenceVerification.Verified -eq $true -and
            (($sReadyNoInf.Report.SessionErrors -join ' ') -like '*ReadyDeviceMissingDriverInfPath*') -and
            $sReadyNoInf.Report.CleanupResult.WatchdogRevoked -eq $false
        ) 'R24 P1-2 Ready device read missing DriverInfPath key: rejected with ReadyDeviceMissingDriverInfPath (no $published fallback), WRDD=0, 0/0/0'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'R24_P1_2_ReadyDevice_MissingDriverInfPath'; Ioctl = 0; HandbackInstall = 0; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = 0; CertsRemoved = 0; WatchdogRevoked = 0; StopRadioCalls = 0; DiskPending = 1; Passed = $true })

        # P1-4 Case J2: Driver PDO mismatch on ERROR reply (0xC0000010) -> TargetPdoConflict, 0/0/0, watchdog NOT revoked, allowB=false!
        $sPdoMis = & $runScenario -Name 'PdoMismatchError' -PkgDir $SignedAllowNullPackageDir -CertPath $SignedAllowNullCertFile -CertSha $certShaP1 -CatSha $catShaP1 -IoctlBehavior {
            $rb = New-MockA1ProbeRecordBytes -PolicyMode 1 -CompNt 0xC0000010 -PdoName '\Device\NTPNP_PCI9999' -RawOutput $null
            return [pscustomobject]@{ InterfaceFound = $true; Completed = $true; OuterRequestCompleted = $true; OuterDeadlineReached = $false; CancelIoExAttempted = $false; CancelIoExSucceeded = $false; OuterCancelCompleted = $false; Win32Error = 0; BytesReturned = 16608; HostSendStartUtc100ns = 100; HostCancelObservedUtc100ns = 0; HostReturnUtc100ns = 200; RawRecordBytes = $rb }
        }
        Assert-A1 ($sPdoMis.Result.Report.TargetPdoVerified -eq $false -and $sPdoMis.Result.Report.TargetPdoConflict -eq $true -and $sPdoMis.Result.Report.Decision.Classification -ceq 'TargetPdoConflict' -and $sPdoMis.Result.Report.Decision.EligibleForOptionBFallbackReview -eq $false -and $sPdoMis.State.HandbackInstallCount -eq 0 -and $sPdoMis.State.RemovedPkgCount -eq 0 -and $sPdoMis.State.RemovedCertCount -eq 0 -and $sPdoMis.Result.Report.CleanupResult.WatchdogRevoked -eq $false) 'P1-4 PDO mismatch on error reply: TargetPdoConflict, 0/0/0, watchdog kept, allowB=false'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'P1_4_PdoMismatch_ErrorReply'; Ioctl = 1; HandbackInstall = 0; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = 0; CertsRemoved = 0; WatchdogRevoked = 0; StopRadioCalls = 0; DiskPending = 1; Passed = $true })

        # P1-4 Case K: Arrival A changed (B = A + 1s) -> 0 IOCTL, 0 handback install, 0 pkg/cert removal, 3 A records kept!
        $sConflict = & $runScenario -Name 'ArrivalChangedB' -PkgDir $SignedAllowNullPackageDir -CertPath $SignedAllowNullCertFile -CertSha $certShaP1 -CatSha $catShaP1 -SimulateReArrivalConflict $true -IoctlBehavior { throw 'Must NOT invoke IOCTL after arrival conflict!' }
        Assert-A1 ($sConflict.State.IoctlCallCount -eq 0 -and $sConflict.State.HandbackInstallCount -eq 0 -and $sConflict.State.RemovedPkgCount -eq 0 -and $sConflict.State.RemovedCertCount -eq 0 -and $sConflict.Result.Report.CleanupResult.WatchdogRevoked -eq $false) 'P1-4 Arrival A changed (B=A+1s): 0 IOCTL, 0 install, 0 pkg/cert removal, pending kept'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'P1_4_ArrivalAChanged'; Ioctl = 0; HandbackInstall = 0; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = 0; CertsRemoved = 0; WatchdogRevoked = 0; StopRadioCalls = 0; DiskPending = 1; Passed = $true })

        # Retained Policy 1 0xC0000010 (allowB=true) / 0xC0000034 / Policy 0 (allowB=false)
        $s10Ok = & $runScenario -Name 'Denied10Ok' -PkgDir $SignedAllowNullPackageDir -CertPath $SignedAllowNullCertFile -CertSha $certShaP1 -CatSha $catShaP1 -IoctlBehavior {
            $rb = New-MockA1ProbeRecordBytes -PolicyMode 1 -CompNt 0xC0000010 -RawOutput $null
            return [pscustomobject]@{ InterfaceFound = $true; Completed = $true; OuterRequestCompleted = $true; OuterDeadlineReached = $false; CancelIoExAttempted = $false; CancelIoExSucceeded = $false; OuterCancelCompleted = $false; Win32Error = 0; BytesReturned = 16608; HostSendStartUtc100ns = 100; HostCancelObservedUtc100ns = 0; HostReturnUtc100ns = 200; RawRecordBytes = $rb }
        }
        Assert-A1 ($s10Ok.Result.Report.TargetPdoVerified -and $s10Ok.Result.Report.Decision.Classification -ceq 'TargetTransportDenied' -and $s10Ok.Result.Report.Decision.EligibleForOptionBFallbackReview -eq $true -and $s10Ok.State.HandbackInstallCount -eq 1 -and $s10Ok.State.RemovedPkgCount -eq 1 -and $s10Ok.State.RemovedCertCount -eq 2) 'Policy 1 0xC0000010 + verified PDO + healthy handback -> allowB=true, 1/1/2'

        $s34 = & $runScenario -Name 'NotFound34' -PkgDir $SignedAllowNullPackageDir -CertPath $SignedAllowNullCertFile -CertSha $certShaP1 -CatSha $catShaP1 -IoctlBehavior {
            $rb = New-MockA1ProbeRecordBytes -PolicyMode 1 -CompNt 0xC0000034 -RawOutput $null
            return [pscustomobject]@{ InterfaceFound = $true; Completed = $true; OuterRequestCompleted = $true; OuterDeadlineReached = $false; CancelIoExAttempted = $false; CancelIoExSucceeded = $false; OuterCancelCompleted = $false; Win32Error = 0; BytesReturned = 16608; HostSendStartUtc100ns = 100; HostCancelObservedUtc100ns = 0; HostReturnUtc100ns = 200; RawRecordBytes = $rb }
        }
        Assert-A1 ($s34.Result.Report.Decision.Classification -ceq 'MethodNotInstantiated' -and $s34.Result.Report.Decision.EligibleForOptionBFallbackReview -eq $false) '0xC0000034 -> MethodNotInstantiated, allowB=false'

        if (-not [string]::IsNullOrWhiteSpace($SignedDefaultPackageDir) -and -not [string]::IsNullOrWhiteSpace($SignedDefaultCertFile)) {
            $certShaP0 = (Get-FileHash -Algorithm SHA256 -LiteralPath $SignedDefaultCertFile).Hash
            $catShaP0 = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $SignedDefaultPackageDir 'MarcoDropAx101AcpiProbe.cat')).Hash
            $sP0 = & $runScenario -Name 'Policy0Denied10' -PkgDir $SignedDefaultPackageDir -CertPath $SignedDefaultCertFile -CertSha $certShaP0 -CatSha $catShaP0 -PolicyModeName 'Default' -IoctlBehavior {
                $rb = New-MockA1ProbeRecordBytes -PolicyMode 0 -CompNt 0xC0000010 -RawOutput $null
                return [pscustomobject]@{ InterfaceFound = $true; Completed = $true; OuterRequestCompleted = $true; OuterDeadlineReached = $false; CancelIoExAttempted = $false; CancelIoExSucceeded = $false; OuterCancelCompleted = $false; Win32Error = 0; BytesReturned = 16608; HostSendStartUtc100ns = 100; HostCancelObservedUtc100ns = 0; HostReturnUtc100ns = 200; RawRecordBytes = $rb }
            }
            Assert-A1 ($sP0.Result.Report.Decision.Classification -ceq 'TargetTransportDenied' -and $sP0.Result.Report.Decision.EligibleForOptionBFallbackReview -eq $false) 'Policy 0 0xC0000010 keeps allowB=false'
        }

        # --- R25 P1 (Layer 2: C# MarcoDrop.AcpiA1Client same-handle & epoch binding proof with injectable transport) ---
        Initialize-AcpiA1Client
        $newMockCSharpTransport = {
            param([byte[]]$ReplyBytes, [bool]$DriverRejectOnEval = $false)
            $tSt = [pscustomobject]@{
                CurrentInterfacePath = '\\?\PCI#VEN_8086&DEV_7A70#Gen1#{7d31e0c4-54b7-43b8-9f1e-2c62b9a1a101}'
                ActivePolicyMode = [uint32]1; ActivePnpEpoch = [uint32]1
                ActiveDeviceToken = [uint64]0xAA000001L; ActiveArrivalToken = [uint64]0xBB000001L
                ActivePdoName = '\Device\NTPNP_PCI0012'; LastOpenedHandle = $null
                QueryInterfaceCount = 0; OpenHandleCount = 0; CloseHandleCount = 0
                QueryIdentityCount = 0; EvalWrddCount = 0; LastEvalReqLen = 0; LastEvalHandleRef = $null
                ForceDriverReject = $DriverRejectOnEval; ReplyBytes = $ReplyBytes
            }
            $tr = New-Object MarcoDrop.DelegateAcpiA1NativeTransport
            $tr.QueryInterfaceFn = [MarcoDrop.A1QueryInterfaceDelegate]{
                param($id)
                $tSt.QueryInterfaceCount++
                $o = New-Object MarcoDrop.InterfaceQueryOutcome
                $o.Status = 'PresentSingle'; $o.ConfigRet = 0; $o.InterfaceCount = 1; $o.Paths = [string[]]@($tSt.CurrentInterfacePath)
                return $o
            }.GetNewClosure()
            $tr.OpenDeviceHandleFn = [MarcoDrop.A1OpenHandleDelegate]{
                param($p)
                $tSt.OpenHandleCount++
                $mh = [pscustomobject]@{
                    InterfacePath = $p; PolicyMode = $tSt.ActivePolicyMode; PnpEpoch = $tSt.ActivePnpEpoch
                    DeviceToken = $tSt.ActiveDeviceToken; ArrivalToken = $tSt.ActiveArrivalToken
                    PdoName = $tSt.ActivePdoName; Removed = $false; Closed = $false
                }
                $tSt.LastOpenedHandle = $mh
                return [object[]]@($mh, 0)
            }.GetNewClosure()
            $tr.CloseDeviceHandleFn = [MarcoDrop.A1CloseHandleDelegate]{
                param($h)
                $tSt.CloseHandleCount++
                if ($null -ne $h) { $h.Closed = $true }
            }.GetNewClosure()
            $tr.QueryIdentityOnHandleFn = [MarcoDrop.A1QueryIdentityDelegate]{
                param($h, $outBuf)
                $tSt.QueryIdentityCount++
                if ($null -eq $h -or $h.Closed -or $h.Removed) { return [object[]]@($false, [uint32]0, 1617) }
                [Array]::Clear($outBuf, 0, $outBuf.Length)
                [BitConverter]::GetBytes([uint32]0x3141444D).CopyTo($outBuf, 0)
                [BitConverter]::GetBytes([uint32]2).CopyTo($outBuf, 4)
                [BitConverter]::GetBytes([uint32]160).CopyTo($outBuf, 8)
                [BitConverter]::GetBytes([uint32]$h.PolicyMode).CopyTo($outBuf, 12)
                [BitConverter]::GetBytes([uint32]$h.PnpEpoch).CopyTo($outBuf, 16)
                $outBuf[20] = 1; $outBuf[21] = 1; $outBuf[22] = 0; $outBuf[23] = 0
                [BitConverter]::GetBytes([uint64]$h.DeviceToken).CopyTo($outBuf, 24)
                [BitConverter]::GetBytes([uint64]$h.ArrivalToken).CopyTo($outBuf, 32)
                [BitConverter]::GetBytes([int64][datetime]::UtcNow.ToFileTimeUtc()).CopyTo($outBuf, 40)
                $pb = [Text.Encoding]::ASCII.GetBytes([string]$h.PdoName)
                [Buffer]::BlockCopy($pb, 0, $outBuf, 64, [Math]::Min($pb.Length, 95))
                return [object[]]@($true, [uint32]160, 0)
            }.GetNewClosure()
            $tr.EvalWrddOnHandleFn = [MarcoDrop.A1EvalWrddDelegate]{
                param($h, $ip, $reqBytes, $ms)
                $tSt.EvalWrddCount++
                $tSt.LastEvalReqLen = if ($null -ne $reqBytes) { $reqBytes.Length } else { 0 }
                $tSt.LastEvalHandleRef = $h
                $r = New-Object MarcoDrop.AcpiA1IoctlResult
                $r.InterfaceFound = $true; $r.InterfacePath = $ip; $r.OuterRequestCompleted = $true
                if ($tSt.ForceDriverReject) {
                    $r.Completed = $false; $r.TargetEpochConflict = $true; $r.ConflictReason = 'DriverRejectedStaleEpochOrRemovedDevice'; $r.Win32Error = 1617
                    return $r
                }
                $r.Completed = $true; $r.Win32Error = 0
                $r.BytesReturned = [uint32]$tSt.ReplyBytes.Length; $r.RawRecordBytes = $tSt.ReplyBytes
                return $r
            }.GetNewClosure()
            return [pscustomobject]@{ Transport = $tr; State = $tSt }
        }

        # R25 Layer 2 (a): Stable generation -> Open=1, QueryInterface=1 (0 re-enum!), QueryIdentity=2 (separate!), EvalWrdd=1 on SAME handle with 136B v2 req
        $stableRec = New-MockA1ProbeRecordBytes -PolicyMode 1 -CompNt 0 -RawOutput $cnBytes `
            -PnpEpoch 1 -DeviceInstanceToken 0xAA000001L -ArrivalEpochToken 0xBB000001L -PdoName '\Device\NTPNP_PCI0012'
        $txStable = & $newMockCSharpTransport $stableRec $false
        $openStable = [MarcoDrop.AcpiA1Client]::OpenAndQueryBoundHandle($instId, $txStable.Transport)
        Assert-A1 ($openStable.Opened -and $txStable.State.QueryInterfaceCount -eq 1 -and $txStable.State.OpenHandleCount -eq 1 -and $txStable.State.QueryIdentityCount -eq 1 -and $txStable.State.EvalWrddCount -eq 0) 'R25 Layer 2 (a): OpenAndQueryBoundHandle opens once and queries read-only identity with 0 WRDD evals'
        $evalStable = [MarcoDrop.AcpiA1Client]::InvokeEvalWrddOnBoundHandle($openStable.BoundHandle, 1, 6000, '\Device\NTPNP_PCI0012', 1, 0xAA000001L, 0xBB000001L)
        $openStable.BoundHandle.Dispose()
        Assert-A1 ($evalStable.Completed -and $txStable.State.QueryInterfaceCount -eq 1 -and $txStable.State.OpenHandleCount -eq 1 -and $txStable.State.QueryIdentityCount -eq 2 -and $txStable.State.EvalWrddCount -eq 1 -and $txStable.State.LastEvalReqLen -eq 136 -and [object]::ReferenceEquals($txStable.State.LastEvalHandleRef, $txStable.State.LastOpenedHandle) -and $txStable.State.CloseHandleCount -eq 1) 'R25 Layer 2 (a): InvokeEvalWrddOnBoundHandle sends 136B v2 req on SAME open handle with 0 re-enumeration'

        # R25 Layer 2 (b): Post-Ready replacement PDO (PDO1 -> PDO2) -> NEVER re-enumerates, EvalWrddCount == 0!
        $txPdo2 = & $newMockCSharpTransport $stableRec $false
        $openPdo2 = [MarcoDrop.AcpiA1Client]::OpenAndQueryBoundHandle($instId, $txPdo2.Transport)
        $txPdo2.State.LastOpenedHandle.Removed = $true
        $txPdo2.State.CurrentInterfacePath = '\\?\PCI#VEN_8086&DEV_7A70#Gen2_PDO2#{7d31e0c4-54b7-43b8-9f1e-2c62b9a1a101}'
        $txPdo2.State.ActivePdoName = '\Device\NTPNP_PCI0099'
        $evalPdo2 = [MarcoDrop.AcpiA1Client]::InvokeEvalWrddOnBoundHandle($openPdo2.BoundHandle, 1, 6000, '\Device\NTPNP_PCI0012', 1, 0xAA000001L, 0xBB000001L)
        $openPdo2.BoundHandle.Dispose()
        Assert-A1 ((-not $evalPdo2.Completed) -and $evalPdo2.TargetEpochConflict -and $evalPdo2.IdentityReverifyFailed -and $txPdo2.State.QueryInterfaceCount -eq 1 -and $txPdo2.State.OpenHandleCount -eq 1 -and $txPdo2.State.QueryIdentityCount -eq 2 -and $txPdo2.State.EvalWrddCount -eq 0) 'R25 Layer 2 (b): Replacement PDO2 blocked on bound handle with 0 re-enumeration and 0 WRDD evals'

        # R25 Layer 2 (c): Post-Ready SAME-NAME PDO (PDO1, A -> B arrival epoch changed) -> EvalWrddCount == 0!
        $txSamePdoB = & $newMockCSharpTransport $stableRec $false
        $openSamePdoB = [MarcoDrop.AcpiA1Client]::OpenAndQueryBoundHandle($instId, $txSamePdoB.Transport)
        $txSamePdoB.State.LastOpenedHandle.PnpEpoch = [uint32]2
        $txSamePdoB.State.LastOpenedHandle.ArrivalToken = [uint64]0xBB000002L
        $evalSamePdoB = [MarcoDrop.AcpiA1Client]::InvokeEvalWrddOnBoundHandle($openSamePdoB.BoundHandle, 1, 6000, '\Device\NTPNP_PCI0012', 1, 0xAA000001L, 0xBB000001L)
        $openSamePdoB.BoundHandle.Dispose()
        Assert-A1 ((-not $evalSamePdoB.Completed) -and $evalSamePdoB.TargetEpochConflict -and $evalSamePdoB.IdentityReverifyFailed -and $txSamePdoB.State.QueryInterfaceCount -eq 1 -and $txSamePdoB.State.OpenHandleCount -eq 1 -and $txSamePdoB.State.QueryIdentityCount -eq 2 -and $txSamePdoB.State.EvalWrddCount -eq 0) 'R25 Layer 2 (c): Same-name PDO1 arrival A->B epoch change blocked on bound handle with 0 WRDD evals'

        # --- R25 P1 (Layer 1: Full Host post-Ready same-handle & arrival-epoch enforcement) ---
        $runR25HostCase = {
            param([string]$Tag, [string]$MutateWhen, [string]$MutateMode)
            $r25Root = [IO.Directory]::CreateDirectory((Join-Path $tempRoot "r25-$Tag")).FullName
            $r25Run = [IO.Directory]::CreateDirectory((Join-Path $r25Root 'run')).FullName
            $r25State = [IO.Directory]::CreateDirectory((Join-Path $r25Root 'lease')).FullName
            $env:MARCODROP_DEVICE_LEASE_DIR = $r25State
            $pkgId25 = Get-PackageIdentityFromFiles -InfPath (Join-Path $SignedAllowNullPackageDir 'MarcoDropAx101AcpiProbe.inf')
            $arrA25 = [datetime]::new(2026, 11, 26, 2, 0, 0, [DateTimeKind]::Utc)
            $arrB25 = $arrA25.AddSeconds(1)
            $st25 = [pscustomobject]@{
                Bound = $false; Restored = $false; Mutated = $false
                LivePdo = '\Device\NTPNP_PCI0012'; LiveArr = $arrA25
                HandlePnpEpoch = [uint32]1; HandleDevTok = [uint64]0xA1250001L; HandleArrTok = [uint64]0xB1250001L
                HandlePdo = '\Device\NTPNP_PCI0012'; HandleRemoved = $false; HandleClosed = $false
                ClosedBeforeHandback = $false
                OpenCount = 0; IdentityQueryCount = 0; WrddEvalCount = 0; HbCount = 0; PkgRm = 0; CertRm = 0
                Certs = [System.Collections.Generic.HashSet[string]]::new()
            }
            $ca25 = [pscustomobject]@{
                Contains = { param($s,$t) $st25.Certs.Contains("$s`:$t") }.GetNewClosure()
                Add = { param($s,$c) [void]$st25.Certs.Add("$s`:$($c.Thumbprint.ToUpperInvariant())") }.GetNewClosure()
                RemoveByThumbprint = { param($s,$t) if ($st25.Certs.Remove("$s`:$t")) { $st25.CertRm++; return $true }; return $false }.GetNewClosure()
            }
            $mutateFn = {
                $st25.Mutated = $true
                if ($MutateMode -ceq 'SamePdoArrivalB') {
                    $st25.LiveArr = $arrB25
                    $st25.HandlePnpEpoch = [uint32]2
                    $st25.HandleArrTok = [uint64]0xB1250002L
                } elseif ($MutateMode -ceq 'ChangedPdo2ArrivalB') {
                    $st25.LivePdo = '\Device\NTPNP_PCI0099'
                    $st25.LiveArr = $arrB25
                    $st25.HandleRemoved = $true
                }
            }.GetNewClosure()
            $seams25 = @{
                SessionId = "sR25$Tag"; StateDirectory = $r25State; IsAdminOverride = $true
                AclInspectorFn = { param($p) [pscustomobject]@{ Hardened = $true; Path = $p; OwnerSid = 'S-1-5-32-544'; Violations = @() } }
                GetEnvironmentFn = { [pscustomobject]@{ SecureBoot = $true; Conflicts = @(); UnidentifiedProcesses = @() } }
                GetHandbackDeviceFn = { if (-not $st25.Bound -or $st25.Restored) { [pscustomobject]@{ Owner='Intel'; Healthy=$true; InstanceId=$instId; Service='Netwtw14'; Provider='Intel'; Inf='oem34.inf'; OriginalInf='netwtw6e.inf'; Version='23.150.0.4'; Signer='Microsoft Windows Hardware Compatibility Publisher'; Section='Install_MPCIEX_SO_AX101'; Model='PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11' } } else { [pscustomobject]@{ Owner='MarcoDrop'; Healthy=$true; InstanceId=$instId; Service='WUDFRd'; Provider='MarcoDrop UMDF contributors'; Inf='oem91.inf'; OriginalInf='MarcoDropAx101AcpiProbe.inf'; Version=$vOut; Signer='CN=MarcoDrop AX101 UMDF development'; Section='AcpiA1Probe.NT'; Model='PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11' } } }.GetNewClosure()
                TestHandbackBaselineFn = { param($b,$d) }; VerifyIntelCandidateFn = { param($s) 'CandidateVerified' }
                GetWirelessStatusFn = { param($s) [pscustomobject]@{ WlanDriverResponding = (-not $st25.Bound -or $st25.Restored); Status = 'Disconnected'; WiredUp = $true } }.GetNewClosure()
                ReadDevicePropsFn = {
                    param($id)
                    if (-not $st25.Bound -or $st25.Restored) {
                        return @{ InstanceId = $instId; HardwareIds = @('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'); Service = 'Netwtw14'; DriverProvider = 'Intel'; DriverVersion = '23.150.0.4'; DriverInfPath = 'oem34.inf'; OriginalInf = 'netwtw6e.inf'; PDOName = '\Device\NTPNP_PCI0012'; DevNodeStatus = [uint32]0x0180200A; ProblemCode = 0; Healthy = $true; LastArrivalDate = $(if ($st25.Restored) { $arrA25.AddSeconds(3) } else { $arrA25.AddMinutes(-5) }) }
                    }
                    return @{ InstanceId = $instId; HardwareIds = @('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'); Service = 'WUDFRd'; DriverProvider = 'MarcoDrop UMDF contributors'; DriverVersion = $vOut; DriverInfPath = 'oem91.inf'; OriginalInf = 'MarcoDropAx101AcpiProbe.inf'; PDOName = $st25.LivePdo; DriverInfSection = 'AcpiA1Probe.NT'; DevNodeStatus = [uint32]0x0180200A; ProblemCode = 0; Healthy = $true; LastArrivalDate = $st25.LiveArr }
                }.GetNewClosure()
                InspectStoreInfFn = { param($inf) if ($st25.PkgRm -eq 0 -and $inf -eq 'oem91.inf') { return $pkgId25 }; return $null }.GetNewClosure()
                CertStoreAdapter = $ca25; IsPidAliveFn = { param($p) $p -eq $PID }
                StagePackageFn = { param($i,$h,$w) [pscustomobject]@{ PublishedInf = 'oem91.inf'; Added = $true; PackageIdentity = $pkgId25 } }.GetNewClosure()
                RemovePackageFn = { param($i,$e) $st25.PkgRm++; [pscustomobject]@{ Cleaned = $true; RemovedNow = $true; Disposition = 'ExactMatch'; Error = $null } }.GetNewClosure()
                SelectIdentityFn = { param($a,$b,$c,$d) $st25.Bound = $true; return 'InstalledPendingVerification' }.GetNewClosure()
                WaitInterfaceReadyFn = { param($id) throw 'OpenBoundHandleFn should be used directly' }
                OpenBoundHandleFn = {
                    param($id)
                    $st25.OpenCount++; $st25.IdentityQueryCount++
                    $hObj = [pscustomobject]@{ HandleId = 1; InterfacePath = "\\?\PCI#VEN_8086&DEV_7A70#R25_$Tag#{7d31e0c4-54b7-43b8-9f1e-2c62b9a1a101}" }
                    return [pscustomobject]@{
                        InterfaceFound = $true; Opened = $true; InterfacePath = $hObj.InterfacePath; BoundHandle = $hObj
                        Identity = [pscustomobject]@{
                            Succeeded = $true; Win32Error = 0; PolicyMode = [uint32]1; PnpEpoch = $st25.HandlePnpEpoch
                            TargetHardwareIdVerified = $true; PdoNameVerified = $true; ProbeExecuted = $false; Removed = $false
                            DeviceInstanceToken = $st25.HandleDevTok; ArrivalEpochToken = $st25.HandleArrTok; PdoNameAscii = $st25.HandlePdo
                        }
                    }
                }.GetNewClosure()
                RequeryBoundHandleIdentityFn = {
                    param($h)
                    $st25.IdentityQueryCount++
                    if ($st25.HandleRemoved) {
                        return [pscustomobject]@{ Succeeded = $false; Win32Error = 1617; Removed = $true; PolicyMode = [uint32]1; PnpEpoch = [uint32]0; TargetHardwareIdVerified = $false; PdoNameVerified = $false; DeviceInstanceToken = [uint64]0; ArrivalEpochToken = [uint64]0; PdoNameAscii = '' }
                    }
                    return [pscustomobject]@{
                        Succeeded = $true; Win32Error = 0; PolicyMode = [uint32]1; PnpEpoch = $st25.HandlePnpEpoch
                        TargetHardwareIdVerified = $true; PdoNameVerified = $true; ProbeExecuted = $false; Removed = $false
                        DeviceInstanceToken = $st25.HandleDevTok; ArrivalEpochToken = $st25.HandleArrTok; PdoNameAscii = $st25.HandlePdo
                    }
                }.GetNewClosure()
                CloseBoundHandleFn = { param($h) $st25.HandleClosed = $true }.GetNewClosure()
                BeforePreSubmitPersistFn = if ($MutateWhen -ceq 'BeforePreSubmit') { { param($wh) & $mutateFn }.GetNewClosure() } else { $null }
                AfterPreSubmitPersistFn = if ($MutateWhen -ceq 'AfterPreSubmit') { { param($wh) & $mutateFn }.GetNewClosure() } else { $null }
                InvokeIoctlFn = {
                    param($id, $seq, $ms, $ctx)
                    if ($MutateMode -ceq 'DriverRejectEpoch') {
                        return [pscustomobject]@{ InterfaceFound = $true; Completed = $false; OuterRequestCompleted = $true; OuterDeadlineReached = $false; CancelIoExAttempted = $false; CancelIoExSucceeded = $false; OuterCancelCompleted = $false; TargetEpochConflict = $true; IdentityReverifyFailed = $false; ConflictReason = 'DriverRejectedStaleEpochOrRemovedDevice'; Win32Error = 1617; BytesReturned = 0; HostSendStartUtc100ns = 100; HostCancelObservedUtc100ns = 0; HostReturnUtc100ns = 150; RawRecordBytes = $null }
                    }
                    $st25.WrddEvalCount++
                    $rb = New-MockA1ProbeRecordBytes -PolicyMode 1 -CompNt 0 -RawOutput $cnBytes `
                        -PnpEpoch $ctx.ExpectedPnpEpoch -DeviceInstanceToken $ctx.ExpectedDeviceToken `
                        -ArrivalEpochToken $ctx.ExpectedArrivalToken -PdoName $ctx.ExpectedPdoName
                    return [pscustomobject]@{ InterfaceFound = $true; Completed = $true; OuterRequestCompleted = $true; OuterDeadlineReached = $false; CancelIoExAttempted = $false; CancelIoExSucceeded = $false; OuterCancelCompleted = $false; Win32Error = 0; BytesReturned = 16608; HostSendStartUtc100ns = 100; HostCancelObservedUtc100ns = 0; HostReturnUtc100ns = 200; RawRecordBytes = $rb }
                }.GetNewClosure()
                AuthorizeHandbackFn = { param($sv,$pub,$own,$mp,$lp) [MarcoDrop.HandbackDecision]::AuthorizeInstall([int64]$arrA25.ToFileTimeUtc(), 'ConfirmedActiveSelfOwner') }.GetNewClosure()
                SelectIntelAfterProbeFn = { param($sv,$pub,$cb) $st25.ClosedBeforeHandback = $st25.HandleClosed; $st25.HbCount++; $st25.Restored = $true; return 'InstalledPendingVerification' }.GetNewClosure()
                FinishIdentityTrialFn = { param($a,$b) }; DiagnosticAuditFn = { param($a,$b,$c) [pscustomobject]@{} }
            }
            $res25 = Invoke-AcpiA1WrddProbeSession -PackageDirectory $SignedAllowNullPackageDir -CertificateFile $SignedAllowNullCertFile `
                -ExpectedCertificateSha256 $certShaP1 -ExpectedCatalogSha256 $catShaP1 -IntelBaseline $baselinePath `
                -RunDirectory $r25Run -ExpectedPolicyMode AllowNullAndUnknown -RunHardwareTest -TestSeams $seams25
            $ledP25 = Get-DeviceLeaseLedgerPath -InstanceId $instId -StateDirectory $r25State
            $ledD25 = if (Test-Path -LiteralPath $ledP25 -PathType Leaf) { [IO.File]::ReadAllText($ledP25, [Text.Encoding]::UTF8) | ConvertFrom-Json } else { $null }
            return [pscustomobject]@{ Result = $res25; State = $st25; ArrivalTicks = [int64]$arrA25.ToFileTimeUtc(); LedgerDoc = $ledD25 }
        }

        $r25Stable = & $runR25HostCase 'StableSameA' 'None' 'None'
        Assert-A1 (
            $r25Stable.State.OpenCount -eq 1 -and $r25Stable.State.IdentityQueryCount -ge 2 -and
            $r25Stable.State.WrddEvalCount -eq 1 -and $r25Stable.State.ClosedBeforeHandback -eq $true -and
            $r25Stable.Result.Report.ActionCounts.InterfaceReEnumerationsAfterReady -eq 0 -and
            $r25Stable.Result.Report.ActionCounts.IoctlSubmits -eq 1 -and
            $r25Stable.Result.Report.ActionCounts.LowerWrddDispatches -eq 1 -and
            $r25Stable.Result.Report.Decision.Classification -ceq 'TargetValidWrdd' -and
            $r25Stable.Result.Report.Decision.WrddSemanticValid -eq $true -and
            $r25Stable.Result.Report.AttributedToBoundTarget -eq $true -and
            $r25Stable.State.HbCount -eq 1 -and $r25Stable.State.PkgRm -eq 1 -and $r25Stable.State.CertRm -eq 2 -and
            $r25Stable.Result.Report.ActionCounts.DiskPendingRetained -eq 0
        ) 'R25 Layer 1 (a) Stable same-epoch A: single bound handle, 0 re-enum, WRDD=1, TargetValidWrdd, AttributedToBoundTarget=true, closed before handback, 1/1/2 Completed'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'R25_P1_Host_StableSameEpochA'; Ioctl = 1; HandbackInstall = 1; LowerComp = 1; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = 1; CertsRemoved = 2; WatchdogRevoked = 1; StopRadioCalls = 0; DiskPending = 0; Passed = $true })

        $r25SamePdoB = & $runR25HostCase 'PostReadySamePdoB' 'BeforePreSubmit' 'SamePdoArrivalB'
        Assert-A1 (
            $r25SamePdoB.State.WrddEvalCount -eq 0 -and
            $r25SamePdoB.Result.Report.ActionCounts.IoctlSubmits -eq 0 -and
            $r25SamePdoB.Result.Report.ActionCounts.LowerWrddDispatches -eq 0 -and
            $r25SamePdoB.Result.Report.ActionCounts.LowerCompletionObserved -eq 0 -and
            $r25SamePdoB.Result.Report.AttributedToBoundTarget -eq $false -and
            $r25SamePdoB.Result.Report.Decision.Classification -ceq 'TargetPdoConflict' -and
            $r25SamePdoB.Result.Report.Decision.WrddSemanticValid -eq $false -and
            $r25SamePdoB.State.HbCount -eq 0 -and $r25SamePdoB.State.PkgRm -eq 0 -and $r25SamePdoB.State.CertRm -eq 0 -and
            $r25SamePdoB.Result.Report.ActionCounts.DiskPendingRetained -eq 1 -and
            [int64]$r25SamePdoB.LedgerDoc.BoundArrivalFileTimeUtc -eq $r25SamePdoB.ArrivalTicks -and
            $r25SamePdoB.LedgerDoc.TargetPdoName -ceq '\Device\NTPNP_PCI0012'
        ) 'R25 Layer 1 (b) Post-Ready same-name PDO1 arrival A->B: WRDD=0, LowerComp=0, Attributed=false, TargetPdoConflict, 0/0/0, original A & DiskPending=1 preserved'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'R25_P1_Host_PostReady_SamePdo_ArrivalB'; Ioctl = 0; HandbackInstall = 0; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = 0; CertsRemoved = 0; WatchdogRevoked = 0; StopRadioCalls = 0; DiskPending = 1; Passed = $true })

        $r25Pdo2 = & $runR25HostCase 'PostReadyPdo2B' 'BeforePreSubmit' 'ChangedPdo2ArrivalB'
        Assert-A1 (
            $r25Pdo2.State.WrddEvalCount -eq 0 -and
            $r25Pdo2.Result.Report.ActionCounts.IoctlSubmits -eq 0 -and
            $r25Pdo2.Result.Report.ActionCounts.LowerWrddDispatches -eq 0 -and
            $r25Pdo2.Result.Report.ActionCounts.LowerCompletionObserved -eq 0 -and
            $r25Pdo2.Result.Report.AttributedToBoundTarget -eq $false -and
            $r25Pdo2.Result.Report.Decision.Classification -ceq 'TargetPdoConflict' -and
            $r25Pdo2.Result.Report.Decision.WrddSemanticValid -eq $false -and
            $r25Pdo2.State.HbCount -eq 0 -and $r25Pdo2.State.PkgRm -eq 0 -and $r25Pdo2.State.CertRm -eq 0 -and
            $r25Pdo2.Result.Report.ActionCounts.DiskPendingRetained -eq 1 -and
            [int64]$r25Pdo2.LedgerDoc.BoundArrivalFileTimeUtc -eq $r25Pdo2.ArrivalTicks -and
            $r25Pdo2.LedgerDoc.TargetPdoName -ceq '\Device\NTPNP_PCI0012'
        ) 'R25 Layer 1 (c) Post-Ready PDO1->PDO2 replacement: WRDD=0, LowerComp=0, Attributed=false, TargetPdoConflict, 0/0/0, original A & PDO1 & DiskPending=1 preserved'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'R25_P1_Host_PostReady_ChangedPdo2'; Ioctl = 0; HandbackInstall = 0; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = 0; CertsRemoved = 0; WatchdogRevoked = 0; StopRadioCalls = 0; DiskPending = 1; Passed = $true })

        $r25AfterPre = & $runR25HostCase 'AfterPreSubmitSamePdoB' 'AfterPreSubmit' 'SamePdoArrivalB'
        Assert-A1 (
            $r25AfterPre.State.WrddEvalCount -eq 0 -and
            $r25AfterPre.Result.Report.ActionCounts.IoctlSubmits -eq 0 -and
            $r25AfterPre.Result.Report.ActionCounts.LowerWrddDispatches -eq 0 -and
            $r25AfterPre.Result.Report.AttributedToBoundTarget -eq $false -and
            $r25AfterPre.Result.Report.Decision.Classification -ceq 'TargetPdoConflict' -and
            $r25AfterPre.State.HbCount -eq 0 -and $r25AfterPre.State.PkgRm -eq 0 -and $r25AfterPre.State.CertRm -eq 0 -and
            $r25AfterPre.Result.Report.ActionCounts.DiskPendingRetained -eq 1
        ) 'R25 Layer 1 (d) Post-PreSubmit microsecond race (same PDO1, A->B after 3/3 commit): blocked BEFORE WRDD dispatch, WRDD=0, 0/0/0, DiskPending=1'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'R25_P1_Host_AfterPreSubmit_SamePdo_ArrivalB'; Ioctl = 0; HandbackInstall = 0; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = 0; CertsRemoved = 0; WatchdogRevoked = 0; StopRadioCalls = 0; DiskPending = 1; Passed = $true })

        $r25DrvRej = & $runR25HostCase 'DriverRejectEpoch' 'None' 'DriverRejectEpoch'
        Assert-A1 (
            $r25DrvRej.State.WrddEvalCount -eq 0 -and
            $r25DrvRej.Result.Report.ActionCounts.LowerWrddDispatches -eq 0 -and
            $r25DrvRej.Result.Report.ActionCounts.LowerCompletionObserved -eq 0 -and
            $r25DrvRej.Result.Report.AttributedToBoundTarget -eq $false -and
            $r25DrvRej.Result.Report.Decision.Classification -ceq 'TargetPdoConflict' -and
            $r25DrvRej.State.HbCount -eq 0 -and $r25DrvRej.State.PkgRm -eq 0 -and $r25DrvRej.State.CertRm -eq 0 -and
            $r25DrvRej.Result.Report.ActionCounts.DiskPendingRetained -eq 1
        ) 'R25 Layer 1 (e) Driver-side STATUS_DEVICE_REMOVED/1617 rejection: LowerWrddDispatches=0, Attributed=false, TargetPdoConflict, 0/0/0, DiskPending=1'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'R25_P1_Host_DriverRejectedEpoch1617'; Ioctl = 1; HandbackInstall = 0; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = 0; CertsRemoved = 0; WatchdogRevoked = 0; StopRadioCalls = 0; DiskPending = 1; Passed = $true })

        # --- R26 P1-1: Confirmed driver epoch conflict persisted across 3/3 records blocks ALL 3 recovery entries
        #     (Watchdog, Public WITH Manifest, Public WITHOUT Manifest) + repeat idempotency across ALL 3 detection points! ---
        $pkgId26 = Get-PackageIdentityFromFiles -InfPath (Join-Path $SignedAllowNullPackageDir 'MarcoDropAx101AcpiProbe.inf')
        $arrA26 = [datetime]::new(2026, 11, 26, 4, 0, 0, [DateTimeKind]::Utc)
        $arrA26Ticks = [int64]$arrA26.ToFileTimeUtc()
        $savedIntel26 = [IO.File]::ReadAllText($baselinePath, [Text.Encoding]::UTF8) | ConvertFrom-Json

        foreach ($detectPt in @('BeforePreSubmitPersist', 'BeforeWrddDispatch', 'FinalCSharpReverify')) {
            $p1Root = [IO.Directory]::CreateDirectory((Join-Path $tempRoot "r26-p11-$detectPt")).FullName
            $p1Run = [IO.Directory]::CreateDirectory((Join-Path $p1Root 'run')).FullName
            $p1State = [IO.Directory]::CreateDirectory((Join-Path $p1Root 'lease')).FullName
            $env:MARCODROP_DEVICE_LEASE_DIR = $p1State
            $sid26 = "sR26P11_$detectPt"

            $st26 = [pscustomobject]@{
                Bound = $false; Restored = $false
                HandlePnpEpoch = [uint32]1; HandleDevTok = [uint64]0xA1260001L; HandleArrTok = [uint64]0xB1260001L
                LastHandle = $null; QIf = 0; Open = 0; QId = 0; WrddEval = 0; Hb = 0; PkgRm = 0; CertRm = 0
                Certs = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            }
            $ca26 = [pscustomobject]@{
                Contains = { param($s,$t) $st26.Certs.Contains("$s`:$t") }.GetNewClosure()
                Add = { param($s,$c) [void]$st26.Certs.Add("$s`:$($c.Thumbprint.ToUpperInvariant())") }.GetNewClosure()
                RemoveByThumbprint = { param($s,$t) if ($st26.Certs.Remove("$s`:$t")) { $st26.CertRm++; return $true }; return $false }.GetNewClosure()
            }
            $tr26 = New-Object MarcoDrop.DelegateAcpiA1NativeTransport
            $tr26.QueryInterfaceFn = [MarcoDrop.A1QueryInterfaceDelegate]{
                param($id)
                $st26.QIf++
                $o = New-Object MarcoDrop.InterfaceQueryOutcome
                $o.Status = 'PresentSingle'; $o.ConfigRet = 0; $o.InterfaceCount = 1
                $o.Paths = [string[]]@("\\?\PCI#VEN_8086&DEV_7A70#R26P11_$detectPt#{7d31e0c4-54b7-43b8-9f1e-2c62b9a1a101}")
                return $o
            }.GetNewClosure()
            $tr26.OpenDeviceHandleFn = [MarcoDrop.A1OpenHandleDelegate]{
                param($p)
                $st26.Open++
                $h = [pscustomobject]@{ Path = $p; Closed = $false }
                $st26.LastHandle = $h
                return [object[]]@($h, 0)
            }.GetNewClosure()
            $tr26.CloseDeviceHandleFn = [MarcoDrop.A1CloseHandleDelegate]{ param($h) if ($null -ne $h) { $h.Closed = $true } }.GetNewClosure()
            $tr26.QueryIdentityDetailedOnHandleFn = [MarcoDrop.A1QueryIdentityDetailedDelegate]{
                param($h, $ob)
                $st26.QId++
                # If FinalCSharpReverify: Ready=1, PreSubmit=2, PreDispatch=3, Final C# inside InvokeEvalWrddOnBoundHandle=4!
                if ($detectPt -ceq 'FinalCSharpReverify' -and $st26.QId -ge 4) {
                    $st26.HandlePnpEpoch = [uint32]2
                    $st26.HandleArrTok = [uint64]0xB1260002L
                }
                [Array]::Clear($ob, 0, $ob.Length)
                [BitConverter]::GetBytes([uint32]0x3141444D).CopyTo($ob, 0)
                [BitConverter]::GetBytes([uint32]2).CopyTo($ob, 4)
                [BitConverter]::GetBytes([uint32]160).CopyTo($ob, 8)
                [BitConverter]::GetBytes([uint32]1).CopyTo($ob, 12)
                [BitConverter]::GetBytes([uint32]$st26.HandlePnpEpoch).CopyTo($ob, 16)
                $ob[20] = 1; $ob[21] = 1; $ob[22] = 0; $ob[23] = 0
                [BitConverter]::GetBytes([uint64]$st26.HandleDevTok).CopyTo($ob, 24)
                [BitConverter]::GetBytes([uint64]$st26.HandleArrTok).CopyTo($ob, 32)
                [BitConverter]::GetBytes([int64]$arrA26Ticks).CopyTo($ob, 40)
                $pb = [Text.Encoding]::ASCII.GetBytes('\Device\NTPNP_PCI0012')
                [Buffer]::BlockCopy($pb, 0, $ob, 64, $pb.Length)
                $r = New-Object MarcoDrop.AcpiA1IdentityQueryRawResult
                $r.IoSubmitted = $true; $r.IoCompleted = $true; $r.BytesReturned = [uint32]160; $r.Win32Error = 0
                return $r
            }.GetNewClosure()
            $tr26.EvalWrddOnHandleFn = [MarcoDrop.A1EvalWrddDelegate]{
                param($h, $ip, $req, $ms)
                $st26.WrddEval++
                throw 'WRDD must NOT be sent on epoch conflict!'
            }.GetNewClosure()

            $seams26 = @{
                SessionId = $sid26; StateDirectory = $p1State; IsAdminOverride = $true
                AcpiA1NativeTransport = $tr26
                AclInspectorFn = { param($p) [pscustomobject]@{ Hardened = $true; Path = $p; OwnerSid = 'S-1-5-32-544'; Violations = @() } }
                GetEnvironmentFn = { [pscustomobject]@{ SecureBoot = $true; Conflicts = @(); UnidentifiedProcesses = @() } }
                GetHandbackDeviceFn = { if (-not $st26.Bound -or $st26.Restored) { [pscustomobject]@{ Owner='Intel'; Healthy=$true; InstanceId=$instId; Service='Netwtw14'; Provider='Intel'; Inf='oem34.inf'; OriginalInf='netwtw6e.inf'; Version='23.150.0.4'; Signer='Microsoft Windows Hardware Compatibility Publisher'; Section='Install_MPCIEX_SO_AX101'; Model='PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11' } } else { [pscustomobject]@{ Owner='MarcoDrop'; Healthy=$true; InstanceId=$instId; Service='WUDFRd'; Provider='MarcoDrop UMDF contributors'; Inf='oem91.inf'; OriginalInf='MarcoDropAx101AcpiProbe.inf'; Version=$vOut; Signer='CN=MarcoDrop AX101 UMDF development'; Section='AcpiA1Probe.NT'; Model='PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11' } } }.GetNewClosure()
                TestHandbackBaselineFn = { param($b,$d) }; VerifyIntelCandidateFn = { param($s) 'CandidateVerified' }
                GetWirelessStatusFn = { param($s) [pscustomobject]@{ WlanDriverResponding = (-not $st26.Bound -or $st26.Restored); Status = 'Disconnected'; WiredUp = $true } }.GetNewClosure()
                ReadDevicePropsFn = {
                    param($id)
                    if (-not $st26.Bound -or $st26.Restored) {
                        return @{ InstanceId = $instId; HardwareIds = @('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'); Service = 'Netwtw14'; DriverProvider = 'Intel'; DriverVersion = '23.150.0.4'; DriverInfPath = 'oem34.inf'; OriginalInf = 'netwtw6e.inf'; PDOName = '\Device\NTPNP_PCI0012'; DevNodeStatus = [uint32]0x0180200A; ProblemCode = 0; Healthy = $true; LastArrivalDate = $arrA26.AddMinutes(-5) }
                    }
                    # Keep InstanceId, PublishedInf, PDOName, AND Arrival A IDENTICAL! Only driver PnpEpoch + ArrivalEpochToken changed!
                    return @{ InstanceId = $instId; HardwareIds = @('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'); Service = 'WUDFRd'; DriverProvider = 'MarcoDrop UMDF contributors'; DriverVersion = $vOut; DriverInfPath = 'oem91.inf'; OriginalInf = 'MarcoDropAx101AcpiProbe.inf'; PDOName = '\Device\NTPNP_PCI0012'; DriverInfSection = 'AcpiA1Probe.NT'; DevNodeStatus = [uint32]0x0180200A; ProblemCode = 0; Healthy = $true; LastArrivalDate = $arrA26 }
                }.GetNewClosure()
                InspectStoreInfFn = { param($inf) if ($st26.PkgRm -eq 0 -and $inf -eq 'oem91.inf') { return $pkgId26 }; return $null }.GetNewClosure()
                CertStoreAdapter = $ca26; IsPidAliveFn = { param($p) $p -eq $PID }
                StagePackageFn = { param($i,$h,$w) [pscustomobject]@{ PublishedInf = 'oem91.inf'; Added = $true; PackageIdentity = $pkgId26 } }.GetNewClosure()
                RemovePackageFn = { param($i,$e) $st26.PkgRm++; [pscustomobject]@{ Cleaned = $true; RemovedNow = $true; Disposition = 'ExactMatch'; Error = $null } }.GetNewClosure()
                SelectIdentityFn = { param($a,$b,$c,$d) $st26.Bound = $true; return 'InstalledPendingVerification' }.GetNewClosure()
                WaitInterfaceReadyFn = { param($id) throw 'AcpiA1NativeTransport should be used' }
                BeforePreSubmitPersistFn = if ($detectPt -ceq 'BeforePreSubmitPersist') { { param($wh) $st26.HandlePnpEpoch = [uint32]2; $st26.HandleArrTok = [uint64]0xB1260002L }.GetNewClosure() } else { $null }
                AfterPreSubmitPersistFn = if ($detectPt -ceq 'BeforeWrddDispatch') { { param($wh) $st26.HandlePnpEpoch = [uint32]2; $st26.HandleArrTok = [uint64]0xB1260002L }.GetNewClosure() } else { $null }
                InvokeIoctlFn = { param($a,$b,$c,$d) throw 'AcpiA1NativeTransport should be used' }
                AuthorizeHandbackFn = { param($sv,$pub,$own,$mp,$lp) [MarcoDrop.HandbackDecision]::AuthorizeInstall($arrA26Ticks, 'ConfirmedActiveSelfOwner') }.GetNewClosure()
                SelectIntelAfterProbeFn = { param($sv,$pub,$cb) $st26.Hb++; $st26.Restored = $true; return 'InstalledPendingVerification' }.GetNewClosure()
                FinishIdentityTrialFn = { param($a,$b) }; DiagnosticAuditFn = { param($a,$b,$c) [pscustomobject]@{} }
            }
            $res26 = Invoke-AcpiA1WrddProbeSession -PackageDirectory $SignedAllowNullPackageDir -CertificateFile $SignedAllowNullCertFile `
                -ExpectedCertificateSha256 $certShaP1 -ExpectedCatalogSha256 $catShaP1 -IntelBaseline $baselinePath `
                -RunDirectory $p1Run -ExpectedPolicyMode AllowNullAndUnknown -RunHardwareTest -TestSeams $seams26
            $manP26 = Join-Path $p1State "MarcoDrop-AX101-Watchdog-$sid26.json"
            $ledP26 = Get-DeviceLeaseLedgerPath -InstanceId $instId -StateDirectory $p1State
            $idxP26 = Get-CanonicalDeviceIndexPath $instId
            $manD26 = [IO.File]::ReadAllText($manP26, [Text.Encoding]::UTF8) | ConvertFrom-Json
            $ledD26 = [IO.File]::ReadAllText($ledP26, [Text.Encoding]::UTF8) | ConvertFrom-Json
            $idxD26 = [IO.File]::ReadAllText($idxP26, [Text.Encoding]::UTF8) | ConvertFrom-Json
            $expPreIntents = if ($detectPt -ceq 'BeforePreSubmitPersist') { 0 } else { 1 }
            Assert-A1 (
                $st26.WrddEval -eq 0 -and
                $res26.Report.ActionCounts.HostPreSubmitIntents -eq $expPreIntents -and
                $res26.Report.ActionCounts.WrddUpperIoctlSent -eq 0 -and
                $res26.Report.ActionCounts.IoctlSubmits -eq 0 -and
                $res26.Report.ActionCounts.LowerWrddDispatches -eq 0 -and
                $res26.Report.Decision.Classification -ceq 'TargetPdoConflict' -and
                $st26.Hb -eq 0 -and $st26.PkgRm -eq 0 -and $st26.CertRm -eq 0 -and
                $res26.Report.ActionCounts.DiskPendingRetained -eq 1 -and
                [bool]$manD26.A1ProbeState.TargetPdoConflict -and [bool]$ledD26.A1ProbeState.TargetPdoConflict -and [bool]$idxD26.A1ProbeState.TargetPdoConflict -and
                [int64]$manD26.BoundArrivalFileTimeUtc -eq $arrA26Ticks -and [int64]$ledD26.BoundArrivalFileTimeUtc -eq $arrA26Ticks -and [int64]$idxD26.BoundArrivalFileTimeUtc -eq $arrA26Ticks
            ) "R26 P1-1 ($detectPt): host blocked WRDD/handback (0/0/0), persisted TargetPdoConflict=true across 3/3 records, and distinguished HostPreSubmitIntents=$expPreIntents vs WrddUpperIoctlSent=0"

            # Now simulate original owner exit (IsPidAliveFn = $false) and test ALL 3 recovery entries:
            # (1) Independent Watchdog, (2) Public WITH Manifest, (3) Public WITHOUT Manifest + Repeat call!
            $recSt = [pscustomobject]@{ Hb = 0; Pkg = 0; Cert = 0; Stop = 0 }
            $recRead = { param($id) @{ InstanceId = $instId; HardwareIds = @('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'); Service = 'WUDFRd'; DriverProvider = 'MarcoDrop UMDF contributors'; DriverVersion = $vOut; DriverInfPath = 'oem91.inf'; OriginalInf = 'MarcoDropAx101AcpiProbe.inf'; PDOName = '\Device\NTPNP_PCI0012'; DriverInfSection = 'AcpiA1Probe.NT'; DevNodeStatus = [uint32]0x0180200A; ProblemCode = 0; Healthy = $true; LastArrivalDate = $arrA26 } }.GetNewClosure()
            $recHb = { param($sv, $inf) $recSt.Hb++ }.GetNewClosure()
            $recRm = { param($inf) $recSt.Pkg++ }.GetNewClosure()
            $recStop = { $recSt.Stop++ }.GetNewClosure()
            $recInsp = { param($inf) if ($inf -eq 'oem91.inf') { return $pkgId26 }; return $null }.GetNewClosure()
            $recCa = [pscustomobject]@{ Contains = { param($s,$t) $true }; Add = { param($s,$c) }; RemoveByThumbprint = { param($s,$t) $recSt.Cert++; $true }.GetNewClosure() }

            $wdRes26 = Invoke-WatchdogRecoveryIfOwned -ManifestPath $manP26 -ActiveOwnerPath $ledP26 -SavedIntel $savedIntel26 `
                -IsPidAliveFn { param($p) $false } -ReadDevicePropsFn $recRead -RestoreIntelFn $recHb `
                -RemoveStoreInfFn $recRm -CertStoreAdapter $recCa -InspectStoreInfFn $recInsp -StopRadioFn $recStop
            $pubManRes26 = Resolve-PriorDeviceSessionState -SavedIntel $savedIntel26 -InitialProps (& $recRead $instId) -StateDirectory $p1State `
                -IsPidAliveFn { param($p) $false } -ReadDevicePropsFn $recRead -RestoreIntelFn $recHb `
                -RemoveStoreInfFn $recRm -CertStoreAdapter $recCa -InspectStoreInfFn $recInsp -StopRadioFn $recStop
            Remove-Item -LiteralPath $manP26 -Force
            $pubNoMan1 = Resolve-PriorDeviceSessionState -SavedIntel $savedIntel26 -InitialProps (& $recRead $instId) -StateDirectory $p1State `
                -IsPidAliveFn { param($p) $false } -ReadDevicePropsFn $recRead -RestoreIntelFn $recHb `
                -RemoveStoreInfFn $recRm -CertStoreAdapter $recCa -InspectStoreInfFn $recInsp -StopRadioFn $recStop
            $pubNoMan2 = Resolve-PriorDeviceSessionState -SavedIntel $savedIntel26 -InitialProps (& $recRead $instId) -StateDirectory $p1State `
                -IsPidAliveFn { param($p) $false } -ReadDevicePropsFn $recRead -RestoreIntelFn $recHb `
                -RemoveStoreInfFn $recRm -CertStoreAdapter $recCa -InspectStoreInfFn $recInsp -StopRadioFn $recStop
            Assert-A1 (
                (-not [bool]$wdRes26.Recovered) -and $wdRes26.Reason -ceq 'A1TargetPdoConflictPending' -and
                (-not [bool]$pubManRes26.RecoveredViaLedger) -and $pubManRes26.RecoveryBlockReason -ceq 'A1TargetPdoConflictPending' -and
                (-not [bool]$pubNoMan1.RecoveredViaLedger) -and $pubNoMan1.RecoveryBlockReason -ceq 'A1TargetPdoConflictPending' -and
                (-not [bool]$pubNoMan2.RecoveredViaLedger) -and $pubNoMan2.RecoveryBlockReason -ceq 'A1TargetPdoConflictPending' -and
                $recSt.Hb -eq 0 -and $recSt.Pkg -eq 0 -and $recSt.Cert -eq 0 -and $recSt.Stop -eq 0
            ) "R26 P1-1 ($detectPt): Watchdog, Public-With-Manifest, Public-No-Manifest, and Repeat ALL blocked with A1TargetPdoConflictPending (0/0/0, STOP=0, pending retained)"
            $scenarioMetrics.Add([ordered]@{ Scenario = "R26_P1_1_$detectPt"; Ioctl = 0; HandbackInstall = 0; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = 0; CertsRemoved = 0; WatchdogRevoked = 0; StopRadioCalls = 0; DiskPending = 1; Passed = $true })
        }

        # --- R26 P1-2: Real Ready polling loop + AcpiA1NativeTransport:
        #     (a) Absent interface (0/0 -> 1/1/2), (b) Completed 159B short reply (Open=1, Query=1, Bytes=159, IdentityQueryFormatInvalid),
        #     (c) Cancel-unconfirmed QUERY timeout 1460 (Open=1, Query=1, Cancel=1, UnknownInFlight=true -> Pkg=0, Cert=0, DiskPending=1 -> drain -> 0/1/2 -> repeat 0/0/0),
        #     (d) Owner exit mid-QUERY (pre-query 3/3 persistence -> Watchdog without drain keeps pending -> with drain cleans 1/1/2 -> repeat 0/0/0) ---
        $runR26P12Case = {
            param([string]$CaseMode)
            $p2Root = [IO.Directory]::CreateDirectory((Join-Path $tempRoot "r26-p12-$CaseMode")).FullName
            $p2Run = [IO.Directory]::CreateDirectory((Join-Path $p2Root 'run')).FullName
            $p2State = [IO.Directory]::CreateDirectory((Join-Path $p2Root 'lease')).FullName
            $env:MARCODROP_DEVICE_LEASE_DIR = $p2State
            $sidP2 = "sR26P12_$CaseMode"
            $stP2 = [pscustomobject]@{
                Bound = $false; Restored = $false; QIf = 0; Open = 0; Close = 0; QId = 0; WrddEval = 0
                Hb = 0; PkgRm = 0; CertRm = 0; Certs = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            }
            $caP2 = [pscustomobject]@{
                Contains = { param($s,$t) $stP2.Certs.Contains("$s`:$t") }.GetNewClosure()
                Add = { param($s,$c) [void]$stP2.Certs.Add("$s`:$($c.Thumbprint.ToUpperInvariant())") }.GetNewClosure()
                RemoveByThumbprint = { param($s,$t) if ($stP2.Certs.Remove("$s`:$t")) { $stP2.CertRm++; return $true }; return $false }.GetNewClosure()
            }
            $trP2 = New-Object MarcoDrop.DelegateAcpiA1NativeTransport
            $trP2.QueryInterfaceFn = [MarcoDrop.A1QueryInterfaceDelegate]{
                param($id)
                $stP2.QIf++
                $o = New-Object MarcoDrop.InterfaceQueryOutcome
                if ($CaseMode -ceq 'AbsentInterface') {
                    $o.Status = 'Absent'; $o.ConfigRet = 0; $o.InterfaceCount = 0; $o.Paths = [string[]]@()
                } else {
                    $o.Status = 'PresentSingle'; $o.ConfigRet = 0; $o.InterfaceCount = 1
                    $o.Paths = [string[]]@("\\?\PCI#VEN_8086&DEV_7A70#R26P12_$CaseMode#{7d31e0c4-54b7-43b8-9f1e-2c62b9a1a101}")
                }
                return $o
            }.GetNewClosure()
            $trP2.OpenDeviceHandleFn = [MarcoDrop.A1OpenHandleDelegate]{
                param($p) $stP2.Open++; return [object[]]@([pscustomobject]@{ Path = $p; Closed = $false }, 0)
            }.GetNewClosure()
            $trP2.CloseDeviceHandleFn = [MarcoDrop.A1CloseHandleDelegate]{ param($h) $stP2.Close++; if ($null -ne $h) { $h.Closed = $true } }.GetNewClosure()
            $trP2.QueryIdentityDetailedOnHandleFn = [MarcoDrop.A1QueryIdentityDetailedDelegate]{
                param($h, $ob)
                $stP2.QId++
                $r = New-Object MarcoDrop.AcpiA1IdentityQueryRawResult
                if ($CaseMode -ceq 'Short159') {
                    $r.IoSubmitted = $true; $r.IoCompleted = $true; $r.BytesReturned = [uint32]159; $r.Win32Error = 0
                    return $r
                }
                # TimeoutUnconfirmed1460
                $r.IoSubmitted = $true; $r.IoCompleted = $false; $r.CancelAttempted = $true; $r.CancelSucceeded = $true
                $r.CancelCompleted = $false; $r.UnknownInFlight = $true; $r.BytesReturned = [uint32]0; $r.Win32Error = 1460
                return $r
            }.GetNewClosure()
            $trP2.EvalWrddOnHandleFn = [MarcoDrop.A1EvalWrddDelegate]{ param($h,$ip,$req,$ms) $stP2.WrddEval++; throw 'WRDD must not be called!' }.GetNewClosure()

            $seamsP2 = @{
                SessionId = $sidP2; StateDirectory = $p2State; IsAdminOverride = $true
                AcpiA1NativeTransport = $trP2; EnableReadyPollingInSeams = $true
                ReadyPollDeadlineSeconds = 0.25; ReadyPollIntervalMs = 20
                AclInspectorFn = { param($p) [pscustomobject]@{ Hardened = $true; Path = $p; OwnerSid = 'S-1-5-32-544'; Violations = @() } }
                GetEnvironmentFn = { [pscustomobject]@{ SecureBoot = $true; Conflicts = @(); UnidentifiedProcesses = @() } }
                GetHandbackDeviceFn = { if (-not $stP2.Bound -or $stP2.Restored) { [pscustomobject]@{ Owner='Intel'; Healthy=$true; InstanceId=$instId; Service='Netwtw14'; Provider='Intel'; Inf='oem34.inf'; OriginalInf='netwtw6e.inf'; Version='23.150.0.4'; Signer='Microsoft Windows Hardware Compatibility Publisher'; Section='Install_MPCIEX_SO_AX101'; Model='PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11' } } else { [pscustomobject]@{ Owner='MarcoDrop'; Healthy=$true; InstanceId=$instId; Service='WUDFRd'; Provider='MarcoDrop UMDF contributors'; Inf='oem91.inf'; OriginalInf='MarcoDropAx101AcpiProbe.inf'; Version=$vOut; Signer='CN=MarcoDrop AX101 UMDF development'; Section='AcpiA1Probe.NT'; Model='PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11' } } }.GetNewClosure()
                TestHandbackBaselineFn = { param($b,$d) }; VerifyIntelCandidateFn = { param($s) 'CandidateVerified' }
                GetWirelessStatusFn = { param($s) [pscustomobject]@{ WlanDriverResponding = (-not $stP2.Bound -or $stP2.Restored); Status = 'Disconnected'; WiredUp = $true } }.GetNewClosure()
                ReadDevicePropsFn = {
                    param($id)
                    if (-not $stP2.Bound -or $stP2.Restored) {
                        return @{ InstanceId = $instId; HardwareIds = @('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'); Service = 'Netwtw14'; DriverProvider = 'Intel'; DriverVersion = '23.150.0.4'; DriverInfPath = 'oem34.inf'; OriginalInf = 'netwtw6e.inf'; PDOName = '\Device\NTPNP_PCI0012'; DevNodeStatus = [uint32]0x0180200A; ProblemCode = 0; Healthy = $true; LastArrivalDate = $(if ($stP2.Restored) { $arrA26.AddSeconds(2) } else { $arrA26.AddMinutes(-5) }) }
                    }
                    return @{ InstanceId = $instId; HardwareIds = @('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'); Service = 'WUDFRd'; DriverProvider = 'MarcoDrop UMDF contributors'; DriverVersion = $vOut; DriverInfPath = 'oem91.inf'; OriginalInf = 'MarcoDropAx101AcpiProbe.inf'; PDOName = '\Device\NTPNP_PCI0012'; DriverInfSection = 'AcpiA1Probe.NT'; DevNodeStatus = [uint32]0x0180200A; ProblemCode = 0; Healthy = $true; LastArrivalDate = $arrA26 }
                }.GetNewClosure()
                InspectStoreInfFn = { param($inf) if ($stP2.PkgRm -eq 0 -and $inf -eq 'oem91.inf') { return $pkgId26 }; return $null }.GetNewClosure()
                CertStoreAdapter = $caP2; IsPidAliveFn = { param($p) $p -eq $PID }
                StagePackageFn = { param($i,$h,$w) [pscustomobject]@{ PublishedInf = 'oem91.inf'; Added = $true; PackageIdentity = $pkgId26 } }.GetNewClosure()
                RemovePackageFn = { param($i,$e) $stP2.PkgRm++; [pscustomobject]@{ Cleaned = $true; RemovedNow = $true; Disposition = 'ExactMatch'; Error = $null } }.GetNewClosure()
                SelectIdentityFn = { param($a,$b,$c,$d) $stP2.Bound = $true; return 'InstalledPendingVerification' }.GetNewClosure()
                WaitInterfaceReadyFn = { param($id) throw 'AcpiA1NativeTransport should be used' }
                InvokeIoctlFn = { param($a,$b,$c,$d) throw 'AcpiA1NativeTransport should be used' }
                AuthorizeHandbackFn = { param($sv,$pub,$own,$mp,$lp) [MarcoDrop.HandbackDecision]::AuthorizeInstall($arrA26Ticks, 'ConfirmedActiveSelfOwner') }.GetNewClosure()
                SelectIntelAfterProbeFn = { param($sv,$pub,$cb) $stP2.Hb++; $stP2.Restored = $true; return 'InstalledPendingVerification' }.GetNewClosure()
                FinishIdentityTrialFn = { param($a,$b) }; DiagnosticAuditFn = { param($a,$b,$c) [pscustomobject]@{} }
            }
            $resP2 = Invoke-AcpiA1WrddProbeSession -PackageDirectory $SignedAllowNullPackageDir -CertificateFile $SignedAllowNullCertFile `
                -ExpectedCertificateSha256 $certShaP1 -ExpectedCatalogSha256 $catShaP1 -IntelBaseline $baselinePath `
                -RunDirectory $p2Run -ExpectedPolicyMode AllowNullAndUnknown -RunHardwareTest -TestSeams $seamsP2
            return [pscustomobject]@{
                Result = $resP2; State = $stP2; CertAdapter = $caP2; StateDir = $p2State; SessionId = $sidP2
                ManifestPath = (Join-Path $p2State "MarcoDrop-AX101-Watchdog-$sidP2.json")
                LedgerPath = (Get-DeviceLeaseLedgerPath -InstanceId $instId -StateDirectory $p2State)
            }
        }

        $p12Abs = & $runR26P12Case 'AbsentInterface'
        Assert-A1 (
            $p12Abs.State.Open -eq 0 -and $p12Abs.State.QId -eq 0 -and $p12Abs.State.WrddEval -eq 0 -and
            $p12Abs.Result.Report.ActionCounts.BoundHandlesOpened -eq 0 -and
            $p12Abs.Result.Report.ActionCounts.IdentityQueryCalls -eq 0 -and
            $p12Abs.Result.Report.Decision.Classification -ceq 'BoundInterfaceNotReadyNeverSubmitted' -and
            $p12Abs.State.Hb -eq 1 -and $p12Abs.State.PkgRm -eq 1 -and $p12Abs.State.CertRm -eq 2 -and
            $p12Abs.Result.Report.ActionCounts.DiskPendingRetained -eq 0
        ) 'R26 P1-2 (a) Truly absent interface: Open=0, Query=0, WRDD=0, BoundInterfaceNotReadyNeverSubmitted, 1/1/2, DiskPending=0'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'R26_P1_2_AbsentInterface'; Ioctl = 0; HandbackInstall = 1; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = 1; CertsRemoved = 2; WatchdogRevoked = 1; StopRadioCalls = 0; DiskPending = 0; Passed = $true })

        $p12Short = & $runR26P12Case 'Short159'
        Assert-A1 (
            $p12Short.State.Open -eq 1 -and $p12Short.State.QId -eq 1 -and $p12Short.State.WrddEval -eq 0 -and
            $p12Short.Result.Report.ActionCounts.BoundHandlesOpened -eq 1 -and
            $p12Short.Result.Report.ActionCounts.IdentityQueryCalls -eq 1 -and
            $p12Short.Result.Report.ActionCounts.IdentityQueryCompleted -eq 1 -and
            $p12Short.Result.Report.IdentityQueryTelemetry.LastBytesReturned -eq 159 -and
            $p12Short.Result.Report.IdentityQueryTelemetry.FormatInvalid -eq $true -and
            $p12Short.Result.Report.Decision.Classification -ceq 'IdentityQueryFormatInvalid' -and
            $p12Short.State.Hb -eq 1 -and $p12Short.State.PkgRm -eq 1 -and $p12Short.State.CertRm -eq 2 -and
            $p12Short.Result.Report.ActionCounts.DiskPendingRetained -eq 0
        ) 'R26 P1-2 (b) Completed 159B short identity reply: truthful Open=1/Query=1/Completed=1/Bytes=159, IdentityQueryFormatInvalid, WRDD=0, 1/1/2'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'R26_P1_2_CompletedShort159B'; Ioctl = 0; HandbackInstall = 1; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = 1; CertsRemoved = 2; WatchdogRevoked = 1; StopRadioCalls = 0; DiskPending = 0; Passed = $true })

        $p12Unk = & $runR26P12Case 'TimeoutUnconfirmed1460'
        $gateUnk = Test-A1SessionCleanupEligibility -Record $null -ManifestPath $p12Unk.ManifestPath -LedgerPath $p12Unk.LedgerPath -InstanceId $instId -OwnerConfirmedDead $false
        Assert-A1 (
            $p12Unk.State.Open -eq 1 -and $p12Unk.State.QId -eq 1 -and $p12Unk.State.WrddEval -eq 0 -and
            $p12Unk.Result.Report.ActionCounts.BoundHandlesOpened -eq 1 -and
            $p12Unk.Result.Report.ActionCounts.IdentityQueryCalls -eq 1 -and
            $p12Unk.Result.Report.ActionCounts.IdentityQueryCompleted -eq 0 -and
            $p12Unk.Result.Report.ActionCounts.IdentityQueryCancelAttempts -eq 1 -and
            $p12Unk.Result.Report.ActionCounts.IdentityQueryCancelConfirmed -eq 0 -and
            $p12Unk.Result.Report.ActionCounts.IdentityQueryUnknownInFlight -eq 1 -and
            $p12Unk.Result.Report.Decision.Classification -ceq 'IdentityQueryUnknownInFlight' -and
            $p12Unk.State.Hb -eq 1 -and $p12Unk.State.PkgRm -eq 0 -and $p12Unk.State.CertRm -eq 0 -and
            $p12Unk.Result.Report.ActionCounts.WatchdogRevoked -eq 0 -and
            $p12Unk.Result.Report.ActionCounts.DiskPendingRetained -eq 1 -and
            $gateUnk.Reason -ceq 'A1IdentityQueryInFlightDrainUnconfirmed' -and (-not $gateUnk.DrainConfirmed) -and (-not $gateUnk.CanCommitCleanup)
        ) 'R26 P1-2 (c1) Cancel-unconfirmed QUERY 1460: stopped after 1 open/1 query/1 cancel, retained pkg/certs/watchdog/pending, shared guard returns A1IdentityQueryInFlightDrainUnconfirmed/DrainConfirmed=false/CanCommitCleanup=false'

        # R29 P1-1: Recovery WITHOUT drain OR WITH drain-only evidence MUST keep 0/0/0 (A1TargetVerdictUnavailable) because Query #1 never confirmed same-target!
        $readIntelP2 = { param($id) @{ InstanceId = $instId; HardwareIds = @('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'); Service = 'Netwtw14'; DriverProvider = 'Intel'; DriverVersion = '23.150.0.4'; DriverInfPath = 'oem34.inf'; OriginalInf = 'netwtw6e.inf'; PDOName = '\Device\NTPNP_PCI0012'; DevNodeStatus = [uint32]0x0180200A; ProblemCode = 0; Healthy = $true; LastArrivalDate = $arrA26.AddSeconds(5) } }.GetNewClosure()
        $wdNoDrain = Invoke-WatchdogRecoveryIfOwned -ManifestPath $p12Unk.ManifestPath -ActiveOwnerPath $p12Unk.LedgerPath -SavedIntel $savedIntel26 `
            -IsPidAliveFn { param($p) $false } -ReadDevicePropsFn $readIntelP2 `
            -RestoreIntelFn { param($s,$p) throw 'Already Intel' } `
            -RemoveStoreInfFn { param($inf) $p12Unk.State.PkgRm++ }.GetNewClosure() `
            -CertStoreAdapter $p12Unk.CertAdapter -InspectStoreInfFn { param($inf) if ($p12Unk.State.PkgRm -eq 0 -and $inf -eq 'oem91.inf') { return $pkgId26 }; return $null }.GetNewClosure() `
            -QueryA1InterfaceRawFn { param($id) [pscustomobject]@{ Status = 'PresentSingle'; ConfigRet = 0; Paths = @('\\?\a1') } } `
            -EnumerateWudfHostProcessesFn { @([pscustomobject]@{ Pid = 4001; Modules = @('WUDFHost.exe', 'MarcoDropAx101AcpiProbe.dll') }) }
        Assert-A1 ((-not $wdNoDrain.Recovered) -and $wdNoDrain.Reason -ceq 'A1TargetVerdictUnavailable' -and $p12Unk.State.PkgRm -eq 0 -and $p12Unk.State.CertRm -eq 0) 'R26/R29 P1-1 (c2) Unjudged QUERY 1460 without drain blocks cleanup (A1TargetVerdictUnavailable, 0/0)'

        $wdWithDrain = Invoke-WatchdogRecoveryIfOwned -ManifestPath $p12Unk.ManifestPath -ActiveOwnerPath $p12Unk.LedgerPath -SavedIntel $savedIntel26 `
            -IsPidAliveFn { param($p) $false } -ReadDevicePropsFn $readIntelP2 `
            -RestoreIntelFn { param($s,$p) throw 'Already Intel' } `
            -RemoveStoreInfFn { param($inf) $p12Unk.State.PkgRm++ }.GetNewClosure() `
            -CertStoreAdapter $p12Unk.CertAdapter -InspectStoreInfFn { param($inf) if ($p12Unk.State.PkgRm -eq 0 -and $inf -eq 'oem91.inf') { return $pkgId26 }; return $null }.GetNewClosure() `
            -QueryA1InterfaceRawFn { param($id) [pscustomobject]@{ Status = 'Absent'; ConfigRet = 0; Paths = @() } } `
            -EnumerateWudfHostProcessesFn { @([pscustomobject]@{ Pid = 4001; Modules = @('WUDFHost.exe', 'ntdll.dll') }) }
        $wdRepeat = Invoke-WatchdogRecoveryIfOwned -ManifestPath $p12Unk.ManifestPath -ActiveOwnerPath $p12Unk.LedgerPath -SavedIntel $savedIntel26 `
            -IsPidAliveFn { param($p) $false } -ReadDevicePropsFn $readIntelP2 `
            -RestoreIntelFn { param($s,$p) throw 'Must not restore on repeat' } `
            -RemoveStoreInfFn { param($inf,$e) throw 'Must not remove pkg on repeat' } `
            -CertStoreAdapter $p12Unk.CertAdapter -InspectStoreInfFn { param($inf) $null }
        Assert-A1 (
            (-not $wdWithDrain.Recovered) -and $wdWithDrain.Reason -ceq 'A1TargetVerdictUnavailable' -and $p12Unk.State.PkgRm -eq 0 -and $p12Unk.State.CertRm -eq 0 -and
            (-not $wdRepeat.Recovered) -and $wdRepeat.Reason -ceq 'A1TargetVerdictUnavailable'
        ) 'R26/R29 P1-1 (c3) Drain-only evidence NEVER clears unjudged QUERY 1460 target verdict (0/0/0, A1TargetVerdictUnavailable, repeat 0/0/0)'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'R26_P1_2_QueryTimeout1460_HoldVerdictUnavailable'; Ioctl = 0; HandbackInstall = 1; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = 0; CertsRemoved = 0; WatchdogRevoked = 0; StopRadioCalls = 0; DiskPending = 1; Passed = $true })

        # --- R27 P1-2: Reply target conflict persisted BEFORE raw archive (collision must NOT drop conflict!) ---
        $r27ColRoot = [IO.Directory]::CreateDirectory((Join-Path $tempRoot 'r27-p12-collision')).FullName
        $r27ColRun = [IO.Directory]::CreateDirectory((Join-Path $r27ColRoot 'run')).FullName
        $r27ColState = [IO.Directory]::CreateDirectory((Join-Path $r27ColRoot 'lease')).FullName
        $env:MARCODROP_DEVICE_LEASE_DIR = $r27ColState
        $sid27Col = 'sR27Col'
        $preExistRawPath = Join-Path $r27ColRun "raw-acpi-s$sid27Col-p1-seq001-WRDD-rev0-fn0.bin"
        $preExistBytes = [Text.Encoding]::ASCII.GetBytes('PRE-EXISTING-ARCHIVE-MUST-SURVIVE')
        [IO.File]::WriteAllBytes($preExistRawPath, $preExistBytes)
        $preExistSha = Get-BytesSha256HexA1 $preExistBytes
        $st27Col = [pscustomobject]@{ Bound = $false; Restored = $false; Hb = 0; Pkg = 0; Cert = 0; Certs = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase) }
        $ca27Col = [pscustomobject]@{
            Contains = { param($s,$t) $st27Col.Certs.Contains("$s`:$t") }.GetNewClosure()
            Add = { param($s,$c) [void]$st27Col.Certs.Add("$s`:$($c.Thumbprint.ToUpperInvariant())") }.GetNewClosure()
            RemoveByThumbprint = { param($s,$t) if ($st27Col.Certs.Remove("$s`:$t")) { $st27Col.Cert++; return $true }; return $false }.GetNewClosure()
        }
        $res27Col = Invoke-AcpiA1WrddProbeSession -PackageDirectory $SignedAllowNullPackageDir -CertificateFile $SignedAllowNullCertFile `
            -ExpectedCertificateSha256 $certShaP1 -ExpectedCatalogSha256 $catShaP1 -IntelBaseline $baselinePath `
            -RunDirectory $r27ColRun -ExpectedPolicyMode AllowNullAndUnknown -RunHardwareTest -TestSeams @{
                SessionId = $sid27Col; StateDirectory = $r27ColState; IsAdminOverride = $true
                AclInspectorFn = { param($p) [pscustomobject]@{ Hardened = $true; Path = $p; OwnerSid = 'S-1-5-32-544'; Violations = @() } }
                GetEnvironmentFn = { [pscustomobject]@{ SecureBoot = $true; Conflicts = @(); UnidentifiedProcesses = @() } }
                GetHandbackDeviceFn = { if (-not $st27Col.Bound) { [pscustomobject]@{ Owner='Intel'; Healthy=$true; InstanceId=$instId; Service='Netwtw14'; Provider='Intel'; Inf='oem34.inf'; OriginalInf='netwtw6e.inf'; Version='23.150.0.4'; Signer='S'; Section='Install_MPCIEX_SO_AX101'; Model='PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11' } } else { [pscustomobject]@{ Owner='MarcoDrop'; Healthy=$true; InstanceId=$instId; Service='WUDFRd'; Provider='MarcoDrop UMDF contributors'; Inf='oem91.inf'; OriginalInf='MarcoDropAx101AcpiProbe.inf'; Version=$vOut; Signer='S'; Section='AcpiA1Probe.NT'; Model='PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11' } } }.GetNewClosure()
                TestHandbackBaselineFn = { param($b,$d) }; VerifyIntelCandidateFn = { param($s) 'CandidateVerified' }
                GetWirelessStatusFn = { param($s) [pscustomobject]@{ WlanDriverResponding = (-not $st27Col.Bound); Status = 'Disconnected'; WiredUp = $true } }.GetNewClosure()
                ReadDevicePropsFn = {
                    param($id)
                    if (-not $st27Col.Bound) { return @{ InstanceId = $instId; HardwareIds = @('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'); Service = 'Netwtw14'; DriverProvider = 'Intel'; DriverVersion = '23.150.0.4'; DriverInfPath = 'oem34.inf'; OriginalInf = 'netwtw6e.inf'; PDOName = '\Device\NTPNP_PCI0012'; DevNodeStatus = [uint32]0x0180200A; ProblemCode = 0; Healthy = $true; LastArrivalDate = $arrA26.AddMinutes(-5) } }
                    return @{ InstanceId = $instId; HardwareIds = @('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'); Service = 'WUDFRd'; DriverProvider = 'MarcoDrop UMDF contributors'; DriverVersion = $vOut; DriverInfPath = 'oem91.inf'; OriginalInf = 'MarcoDropAx101AcpiProbe.inf'; PDOName = '\Device\NTPNP_PCI0012'; DriverInfSection = 'AcpiA1Probe.NT'; DevNodeStatus = [uint32]0x0180200A; ProblemCode = 0; Healthy = $true; LastArrivalDate = $arrA26 }
                }.GetNewClosure()
                InspectStoreInfFn = { param($inf) if ($inf -eq 'oem91.inf') { return $pkgId26 }; return $null }.GetNewClosure()
                CertStoreAdapter = $ca27Col; IsPidAliveFn = { param($p) $p -eq $PID }
                StagePackageFn = { param($i,$h,$w) [pscustomobject]@{ PublishedInf = 'oem91.inf'; Added = $true; PackageIdentity = $pkgId26 } }.GetNewClosure()
                RemovePackageFn = { param($i,$e) $st27Col.Pkg++; throw 'Must not remove pkg on conflict' }
                SelectIdentityFn = { param($a,$b,$c,$d) $st27Col.Bound = $true; return 'InstalledPendingVerification' }.GetNewClosure()
                WaitInterfaceReadyFn = { param($id) return '\\?\PCI#VEN_8086&DEV_7A70#R27Col#{7d31e0c4-54b7-43b8-9f1e-2c62b9a1a101}' }
                InvokeIoctlFn = {
                    param($id, $seq, $ms, $ctx)
                    $rb = New-MockA1ProbeRecordBytes -PolicyMode 1 -CompNt 0 -RawOutput $cnBytes -PdoName '\Device\NTPNP_PCI9999'
                    return [pscustomobject]@{ InterfaceFound = $true; Completed = $true; OuterRequestCompleted = $true; OuterDeadlineReached = $false; CancelIoExAttempted = $false; CancelIoExSucceeded = $false; OuterCancelCompleted = $false; Win32Error = 0; BytesReturned = 16608; HostSendStartUtc100ns = 100; HostCancelObservedUtc100ns = 0; HostReturnUtc100ns = 200; RawRecordBytes = $rb }
                }.GetNewClosure()
                AuthorizeHandbackFn = { throw 'Must not authorize handback on conflict' }
                SelectIntelAfterProbeFn = { param($sv,$pub,$cb) $st27Col.Hb++; throw 'Must not restore on conflict' }
                FinishIdentityTrialFn = { param($a,$b) }; DiagnosticAuditFn = { param($a,$b,$c) [pscustomobject]@{} }
            }
        $man27Col = [IO.File]::ReadAllText((Join-Path $r27ColState "MarcoDrop-AX101-Watchdog-$sid27Col.json"), [Text.Encoding]::UTF8) | ConvertFrom-Json
        $led27Col = [IO.File]::ReadAllText((Get-DeviceLeaseLedgerPath -InstanceId $instId -StateDirectory $r27ColState), [Text.Encoding]::UTF8) | ConvertFrom-Json
        $idx27Col = [IO.File]::ReadAllText((Get-CanonicalDeviceIndexPath $instId), [Text.Encoding]::UTF8) | ConvertFrom-Json
        Assert-A1 (
            $res27Col.Report.Decision.Classification -ceq 'TargetPdoConflict' -and
            (-not [string]::IsNullOrWhiteSpace([string]$res27Col.Report.RawEvidenceArchiveError)) -and
            (Get-BytesSha256HexA1 ([IO.File]::ReadAllBytes($preExistRawPath))) -ceq $preExistSha -and
            [bool]$man27Col.A1ProbeState.TargetPdoConflict -and [bool]$led27Col.A1ProbeState.TargetPdoConflict -and [bool]$idx27Col.A1ProbeState.TargetPdoConflict -and
            $st27Col.Hb -eq 0 -and $st27Col.Pkg -eq 0 -and $st27Col.Cert -eq 0
        ) 'R27 P1-2: Reply PDO mismatch + archive CREATE_NEW collision preserves pre-existing file, records RawEvidenceArchiveError, AND persists TargetPdoConflict=true across 3/3 records (0/0/0)'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'R27_P1_2_ReplyPdoConflict_ArchiveCollision'; Ioctl = 1; HandbackInstall = 0; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = 0; CertsRemoved = 0; WatchdogRevoked = 0; StopRadioCalls = 0; DiskPending = 1; Passed = $true })

        # --- R27 P2: Ready missing DriverInfPath does NOT latch TargetPdoConflict; later complete same-target read recovers 1/1/2 -> 0/0/0 ---
        $env:MARCODROP_DEVICE_LEASE_DIR = $r24NoInfState
        $manNoInf = [IO.File]::ReadAllText((Join-Path $r24NoInfState 'MarcoDrop-AX101-Watchdog-sR24ReadyNoInf.json'), [Text.Encoding]::UTF8) | ConvertFrom-Json
        $ledNoInf = [IO.File]::ReadAllText((Get-DeviceLeaseLedgerPath -InstanceId $instId -StateDirectory $r24NoInfState), [Text.Encoding]::UTF8) | ConvertFrom-Json
        $idxNoInf = [IO.File]::ReadAllText((Get-CanonicalDeviceIndexPath $instId), [Text.Encoding]::UTF8) | ConvertFrom-Json
        Assert-A1 (
            (-not [bool]$manNoInf.A1ProbeState.TargetPdoConflict) -and (-not [bool]$ledNoInf.A1ProbeState.TargetPdoConflict) -and (-not [bool]$idxNoInf.A1ProbeState.TargetPdoConflict) -and
            $manNoInf.LastRecoveryReason -ceq 'ReadyDeviceMissingDriverInfPath'
        ) 'R27 P2: ReadyDeviceMissingDriverInfPath leaves TargetPdoConflict=false across 3/3 records so subsequent complete-evidence recovery can proceed'
        $p2RecSt = [pscustomobject]@{ Restored = $false; Hb = 0; Pkg = 0; Cert = 0 }
        $p2ReadFull = {
            param($id)
            if ($p2RecSt.Restored) { return @{ InstanceId = $instId; HardwareIds = @('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'); Service = 'Netwtw14'; DriverProvider = 'Intel'; DriverVersion = '23.150.0.4'; DriverInfPath = 'oem34.inf'; OriginalInf = 'netwtw6e.inf'; PDOName = '\Device\NTPNP_PCI0012'; DevNodeStatus = [uint32]0x0180200A; ProblemCode = 0; Healthy = $true; LastArrivalDate = $arrNoInf.AddSeconds(4) } }
            return @{ InstanceId = $instId; HardwareIds = @('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'); Service = 'WUDFRd'; DriverProvider = 'MarcoDrop UMDF contributors'; DriverVersion = $vOut; DriverInfPath = 'oem91.inf'; OriginalInf = 'MarcoDropAx101AcpiProbe.inf'; PDOName = '\Device\NTPNP_PCI0012'; DriverInfSection = 'AcpiA1Probe.NT'; DevNodeStatus = [uint32]0x0180200A; ProblemCode = 0; Healthy = $true; LastArrivalDate = $arrNoInf }
        }.GetNewClosure()
        $p2Ca = [pscustomobject]@{ Contains = { param($s,$t) $true }; Add = { param($s,$c) }; RemoveByThumbprint = { param($s,$t) $p2RecSt.Cert++; $true }.GetNewClosure() }
        $p2Wd = Invoke-WatchdogRecoveryIfOwned -ManifestPath (Join-Path $r24NoInfState 'MarcoDrop-AX101-Watchdog-sR24ReadyNoInf.json') `
            -ActiveOwnerPath (Get-DeviceLeaseLedgerPath -InstanceId $instId -StateDirectory $r24NoInfState) -SavedIntel $savedIntel26 `
            -IsPidAliveFn { param($p) $false } -ReadDevicePropsFn $p2ReadFull `
            -RestoreIntelFn { param($s,$p) $p2RecSt.Hb++; $p2RecSt.Restored = $true }.GetNewClosure() `
            -RemoveStoreInfFn { param($inf) $p2RecSt.Pkg++ }.GetNewClosure() -CertStoreAdapter $p2Ca `
            -InspectStoreInfFn { param($inf) if ($p2RecSt.Pkg -eq 0 -and $inf -eq 'oem91.inf') { return $pkgIdNoInf }; return $null }.GetNewClosure()
        Assert-A1 ($p2Wd.Recovered -and $p2RecSt.Hb -eq 1 -and $p2RecSt.Pkg -eq 1 -and $p2RecSt.Cert -eq 2) 'R27 P2: Subsequent complete same-target recovery after ReadyDeviceMissingDriverInfPath succeeds (1/1/2 Completed)'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'R27_P2_ReadyMissingInf_ThenCompleteRecovery'; Ioctl = 0; HandbackInstall = 1; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = 1; CertsRemoved = 2; WatchdogRevoked = 1; StopRadioCalls = 0; DiskPending = 0; Passed = $true })

        # --- R28 P1-3: Ready missing DriverInfPath + conflicting PDO -> explicit contradiction wins (TargetPdoConflict=true, 0/0/0) ---
        $r28MixRoot = [IO.Directory]::CreateDirectory((Join-Path $tempRoot 'r28-ready-missinginf-badpdo')).FullName
        $r28MixRun = [IO.Directory]::CreateDirectory((Join-Path $r28MixRoot 'run')).FullName
        $r28MixState = [IO.Directory]::CreateDirectory((Join-Path $r28MixRoot 'lease')).FullName
        $env:MARCODROP_DEVICE_LEASE_DIR = $r28MixState
        $arrR28Mix = [datetime]::new(2026, 11, 26, 4, 0, 0, [DateTimeKind]::Utc)
        $mixSt = [pscustomobject]@{ Bound = $false; PostReads = 0; IoctlCalls = 0; HbCalls = 0; Certs = [System.Collections.Generic.HashSet[string]]::new() }
        $mixCa = [pscustomobject]@{
            Contains = { param($s,$t) $mixSt.Certs.Contains("$s`:$t") }.GetNewClosure()
            Add = { param($s,$c) [void]$mixSt.Certs.Add("$s`:$($c.Thumbprint.ToUpperInvariant())") }.GetNewClosure()
            RemoveByThumbprint = { param($s,$t) return $mixSt.Certs.Remove("$s`:$t") }.GetNewClosure()
        }
        $resR28Mix = Invoke-AcpiA1WrddProbeSession -PackageDirectory $SignedAllowNullPackageDir -CertificateFile $SignedAllowNullCertFile `
            -ExpectedCertificateSha256 $certShaP1 -ExpectedCatalogSha256 $catShaP1 -IntelBaseline $baselinePath `
            -RunDirectory $r28MixRun -ExpectedPolicyMode AllowNullAndUnknown -RunHardwareTest -TestSeams @{
                SessionId = 'sR28ReadyMixPdo'; StateDirectory = $r28MixState; IsAdminOverride = $true
                AclInspectorFn = { param($p) [pscustomobject]@{ Hardened = $true; Path = $p; OwnerSid = 'S-1-5-32-544'; Violations = @() } }
                GetEnvironmentFn = { [pscustomobject]@{ SecureBoot = $true; Conflicts = @(); UnidentifiedProcesses = @() } }
                GetHandbackDeviceFn = { if (-not $mixSt.Bound) { [pscustomobject]@{ Owner='Intel'; Healthy=$true; InstanceId=$instId; Service='Netwtw14'; Provider='Intel'; Inf='oem34.inf'; OriginalInf='netwtw6e.inf'; Version='23.150.0.4'; Signer='S'; Section='Install_MPCIEX_SO_AX101'; Model='PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11' } } else { [pscustomobject]@{ Owner='MarcoDrop'; Healthy=$true; InstanceId=$instId; Service='WUDFRd'; Provider='MarcoDrop UMDF contributors'; Inf='oem91.inf'; OriginalInf='MarcoDropAx101AcpiProbe.inf'; Version=$vOut; Signer='S'; Section='AcpiA1Probe.NT'; Model='PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11' } } }.GetNewClosure()
                TestHandbackBaselineFn = { param($b,$d) }; VerifyIntelCandidateFn = { param($s) 'CandidateVerified' }
                GetWirelessStatusFn = { param($s) [pscustomobject]@{ WlanDriverResponding = (-not $mixSt.Bound); Status = 'Disconnected'; WiredUp = $true } }.GetNewClosure()
                ReadDevicePropsFn = {
                    param($id)
                    if (-not $mixSt.Bound) { return @{ InstanceId = $instId; HardwareIds = @('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'); Service = 'Netwtw14'; DriverProvider = 'Intel'; DriverVersion = '23.150.0.4'; DriverInfPath = 'oem34.inf'; OriginalInf = 'netwtw6e.inf'; PDOName = '\Device\NTPNP_PCI0012'; DevNodeStatus = [uint32]0x0180200A; ProblemCode = 0; Healthy = $true; LastArrivalDate = $arrR28Mix.AddMinutes(-5) } }
                    $mixSt.PostReads++
                    if ($mixSt.PostReads -eq 1) { return @{ InstanceId = $instId; HardwareIds = @('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'); Service = 'WUDFRd'; DriverProvider = 'MarcoDrop UMDF contributors'; DriverVersion = $vOut; DriverInfPath = 'oem91.inf'; OriginalInf = 'MarcoDropAx101AcpiProbe.inf'; PDOName = '\Device\NTPNP_PCI0012'; DriverInfSection = 'AcpiA1Probe.NT'; DevNodeStatus = [uint32]0x0180200A; ProblemCode = 0; Healthy = $true; LastArrivalDate = $arrR28Mix } }
                    # Ready read omits DriverInfPath AND reports explicit different PDO!
                    return @{ InstanceId = $instId; HardwareIds = @('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'); Service = 'WUDFRd'; DriverProvider = 'MarcoDrop UMDF contributors'; DriverVersion = $vOut; OriginalInf = 'MarcoDropAx101AcpiProbe.inf'; PDOName = '\Device\NTPNP_PCI0099'; DriverInfSection = 'AcpiA1Probe.NT'; DevNodeStatus = [uint32]0x0180200A; ProblemCode = 0; Healthy = $true; LastArrivalDate = $arrR28Mix }
                }.GetNewClosure()
                InspectStoreInfFn = { param($inf) if ($inf -eq 'oem91.inf') { return $pkgIdNoInf }; return $null }.GetNewClosure()
                CertStoreAdapter = $mixCa; IsPidAliveFn = { param($p) $p -eq $PID }
                StagePackageFn = { param($i,$h,$w) [pscustomobject]@{ PublishedInf = 'oem91.inf'; Added = $true; PackageIdentity = $pkgIdNoInf } }.GetNewClosure()
                RemovePackageFn = { param($i,$e) throw 'Must not clean on compound missing INF + bad PDO' }
                SelectIdentityFn = { param($a,$b,$c,$d) $mixSt.Bound = $true; return 'InstalledPendingVerification' }.GetNewClosure()
                WaitInterfaceReadyFn = { param($id) return '\\?\PCI#VEN_8086&DEV_7A70#R28Mix#{7d31e0c4-54b7-43b8-9f1e-2c62b9a1a101}' }
                InvokeIoctlFn = { param($a,$b,$c) $mixSt.IoctlCalls++; throw 'WRDD must not run on compound contradiction' }.GetNewClosure()
                AuthorizeHandbackFn = { throw 'Must not authorize handback on compound contradiction' }
                SelectIntelAfterProbeFn = { param($a,$b,$c) $mixSt.HbCalls++; throw 'Must not restore on compound contradiction' }.GetNewClosure()
                FinishIdentityTrialFn = { param($a,$b) }; DiagnosticAuditFn = { param($a,$b,$c) [pscustomobject]@{} }
            }
        $manR28Mix = [IO.File]::ReadAllText((Join-Path $r28MixState 'MarcoDrop-AX101-Watchdog-sR28ReadyMixPdo.json'), [Text.Encoding]::UTF8) | ConvertFrom-Json
        $ledR28Mix = [IO.File]::ReadAllText((Get-DeviceLeaseLedgerPath -InstanceId $instId -StateDirectory $r28MixState), [Text.Encoding]::UTF8) | ConvertFrom-Json
        $idxR28Mix = [IO.File]::ReadAllText((Get-CanonicalDeviceIndexPath $instId), [Text.Encoding]::UTF8) | ConvertFrom-Json
        Assert-A1 (
            $mixSt.IoctlCalls -eq 0 -and $mixSt.HbCalls -eq 0 -and
            $resR28Mix.Report.Decision.Classification -ceq 'TargetPdoConflict' -and
            [bool]$manR28Mix.A1ProbeState.TargetPdoConflict -and [bool]$ledR28Mix.A1ProbeState.TargetPdoConflict -and [bool]$idxR28Mix.A1ProbeState.TargetPdoConflict
        ) 'R28 P1-3: Ready missing DriverInfPath + conflicting PDO latches TargetPdoConflict=true across 3/3 records (WRDD=0, 0/0/0)'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'R28_P1_3_ReadyMissingInf_PlusBadPdo'; Ioctl = 0; HandbackInstall = 0; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = 0; CertsRemoved = 0; WatchdogRevoked = 0; StopRadioCalls = 0; DiskPending = 1; Passed = $true })

        # --- R28 P1-3: Complete driver reply with PolicyMode=0 (expected 1) AND conflicting PDO -> locks TargetPdoConflict=true ---
        $r28PolRoot = [IO.Directory]::CreateDirectory((Join-Path $tempRoot 'r28-reply-pol0-badpdo')).FullName
        $r28PolRun = [IO.Directory]::CreateDirectory((Join-Path $r28PolRoot 'run')).FullName
        $r28PolState = [IO.Directory]::CreateDirectory((Join-Path $r28PolRoot 'lease')).FullName
        $env:MARCODROP_DEVICE_LEASE_DIR = $r28PolState
        $arrR28Pol = [datetime]::new(2026, 11, 26, 4, 10, 0, [DateTimeKind]::Utc)
        $polSt = [pscustomobject]@{ Bound = $false; Hb = 0; Pkg = 0; Cert = 0; Certs = [System.Collections.Generic.HashSet[string]]::new() }
        $polCa = [pscustomobject]@{
            Contains = { param($s,$t) $polSt.Certs.Contains("$s`:$t") }.GetNewClosure()
            Add = { param($s,$c) [void]$polSt.Certs.Add("$s`:$($c.Thumbprint.ToUpperInvariant())") }.GetNewClosure()
            RemoveByThumbprint = { param($s,$t) if ($polSt.Certs.Remove("$s`:$t")) { $polSt.Cert++; return $true }; return $false }.GetNewClosure()
        }
        $mockPol0BadPdoBytes = New-MockA1ProbeRecordBytes -PolicyMode 0 -CompNt 0 -RawOutput $cnBytes -PdoName '\Device\NTPNP_PCI9999'
        $resR28Pol = Invoke-AcpiA1WrddProbeSession -PackageDirectory $SignedAllowNullPackageDir -CertificateFile $SignedAllowNullCertFile `
            -ExpectedCertificateSha256 $certShaP1 -ExpectedCatalogSha256 $catShaP1 -IntelBaseline $baselinePath `
            -RunDirectory $r28PolRun -ExpectedPolicyMode AllowNullAndUnknown -RunHardwareTest -TestSeams @{
                SessionId = 'sR28Pol0BadPdo'; StateDirectory = $r28PolState; IsAdminOverride = $true
                AclInspectorFn = { param($p) [pscustomobject]@{ Hardened = $true; Path = $p; OwnerSid = 'S-1-5-32-544'; Violations = @() } }
                GetEnvironmentFn = { [pscustomobject]@{ SecureBoot = $true; Conflicts = @(); UnidentifiedProcesses = @() } }
                GetHandbackDeviceFn = { if (-not $polSt.Bound) { [pscustomobject]@{ Owner='Intel'; Healthy=$true; InstanceId=$instId; Service='Netwtw14'; Provider='Intel'; Inf='oem34.inf'; OriginalInf='netwtw6e.inf'; Version='23.150.0.4'; Signer='S'; Section='Install_MPCIEX_SO_AX101'; Model='PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11' } } else { [pscustomobject]@{ Owner='MarcoDrop'; Healthy=$true; InstanceId=$instId; Service='WUDFRd'; Provider='MarcoDrop UMDF contributors'; Inf='oem91.inf'; OriginalInf='MarcoDropAx101AcpiProbe.inf'; Version=$vOut; Signer='S'; Section='AcpiA1Probe.NT'; Model='PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11' } } }.GetNewClosure()
                TestHandbackBaselineFn = { param($b,$d) }; VerifyIntelCandidateFn = { param($s) 'CandidateVerified' }
                GetWirelessStatusFn = { param($s) [pscustomobject]@{ WlanDriverResponding = (-not $polSt.Bound); Status = 'Disconnected'; WiredUp = $true } }.GetNewClosure()
                ReadDevicePropsFn = {
                    param($id)
                    if (-not $polSt.Bound) { return @{ InstanceId = $instId; HardwareIds = @('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'); Service = 'Netwtw14'; DriverProvider = 'Intel'; DriverVersion = '23.150.0.4'; DriverInfPath = 'oem34.inf'; OriginalInf = 'netwtw6e.inf'; PDOName = '\Device\NTPNP_PCI0012'; DevNodeStatus = [uint32]0x0180200A; ProblemCode = 0; Healthy = $true; LastArrivalDate = $arrR28Pol.AddMinutes(-5) } }
                    return @{ InstanceId = $instId; HardwareIds = @('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'); Service = 'WUDFRd'; DriverProvider = 'MarcoDrop UMDF contributors'; DriverVersion = $vOut; DriverInfPath = 'oem91.inf'; OriginalInf = 'MarcoDropAx101AcpiProbe.inf'; PDOName = '\Device\NTPNP_PCI0012'; DriverInfSection = 'AcpiA1Probe.NT'; DevNodeStatus = [uint32]0x0180200A; ProblemCode = 0; Healthy = $true; LastArrivalDate = $arrR28Pol }
                }.GetNewClosure()
                InspectStoreInfFn = { param($inf) if ($inf -eq 'oem91.inf') { return $pkgIdNoInf }; return $null }.GetNewClosure()
                CertStoreAdapter = $polCa; IsPidAliveFn = { param($p) $p -eq $PID }
                StagePackageFn = { param($i,$h,$w) [pscustomobject]@{ PublishedInf = 'oem91.inf'; Added = $true; PackageIdentity = $pkgIdNoInf } }.GetNewClosure()
                RemovePackageFn = { param($i,$e) $polSt.Pkg++; throw 'Must not clean on PolicyMode+PDO conflict' }.GetNewClosure()
                SelectIdentityFn = { param($a,$b,$c,$d) $polSt.Bound = $true; return 'InstalledPendingVerification' }.GetNewClosure()
                WaitInterfaceReadyFn = { param($id) return '\\?\PCI#VEN_8086&DEV_7A70#R28Pol#{7d31e0c4-54b7-43b8-9f1e-2c62b9a1a101}' }
                InvokeIoctlFn = { param($a,$b,$c,$d) return [pscustomobject]@{ InterfaceFound = $true; Completed = $true; OuterRequestCompleted = $true; OuterDeadlineReached = $false; CancelIoExAttempted = $false; CancelIoExSucceeded = $false; OuterCancelCompleted = $false; Win32Error = 0; BytesReturned = 16608; HostSendStartUtc100ns = 100; HostCancelObservedUtc100ns = 0; HostReturnUtc100ns = 200; RawRecordBytes = $mockPol0BadPdoBytes } }.GetNewClosure()
                AuthorizeHandbackFn = { throw 'Must not authorize handback on compound reply conflict' }
                SelectIntelAfterProbeFn = { param($a,$b,$c) $polSt.Hb++; throw 'Must not restore on compound reply conflict' }.GetNewClosure()
                FinishIdentityTrialFn = { param($a,$b) }; DiagnosticAuditFn = { param($a,$b,$c) [pscustomobject]@{} }
            }
        $manR28Pol = [IO.File]::ReadAllText((Join-Path $r28PolState 'MarcoDrop-AX101-Watchdog-sR28Pol0BadPdo.json'), [Text.Encoding]::UTF8) | ConvertFrom-Json
        $ledR28Pol = [IO.File]::ReadAllText((Get-DeviceLeaseLedgerPath -InstanceId $instId -StateDirectory $r28PolState), [Text.Encoding]::UTF8) | ConvertFrom-Json
        $idxR28Pol = [IO.File]::ReadAllText((Get-CanonicalDeviceIndexPath $instId), [Text.Encoding]::UTF8) | ConvertFrom-Json
        Assert-A1 (
            $polSt.Hb -eq 0 -and $polSt.Pkg -eq 0 -and $polSt.Cert -eq 0 -and
            $resR28Pol.Report.Decision.Classification -ceq 'TargetPdoConflict' -and
            [bool]$manR28Pol.A1ProbeState.TargetPdoConflict -and [bool]$ledR28Pol.A1ProbeState.TargetPdoConflict -and [bool]$idxR28Pol.A1ProbeState.TargetPdoConflict -and
            (($resR28Pol.Report.SessionErrors -join ' ') -like '*PolicyMode*')
        ) 'R28 P1-3: Driver reply with PolicyMode=0 + conflicting PDO latches TargetPdoConflict=true across 3/3 records and reports both errors'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'R28_P1_3_ReplyPolicy0_PlusBadPdo'; Ioctl = 1; HandbackInstall = 0; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = 0; CertsRemoved = 0; WatchdogRevoked = 0; StopRadioCalls = 0; DiskPending = 1; Passed = $true })

        # --- R29 P1-2: Live DriverVersion contradicts verified INF version -> WRDD=0, TargetPdoConflict=true, 0/0/0 ---
        $r29VerRoot = [IO.Directory]::CreateDirectory((Join-Path $tempRoot 'r29-drvver-mismatch')).FullName
        $r29VerRun = [IO.Directory]::CreateDirectory((Join-Path $r29VerRoot 'run')).FullName
        $r29VerState = [IO.Directory]::CreateDirectory((Join-Path $r29VerRoot 'lease')).FullName
        $env:MARCODROP_DEVICE_LEASE_DIR = $r29VerState
        $arrR29Ver = [datetime]::new(2026, 11, 26, 5, 0, 0, [DateTimeKind]::Utc)
        $verSt = [pscustomobject]@{ Bound = $false; PostReads = 0; IoctlCalls = 0; HbCalls = 0; Certs = [System.Collections.Generic.HashSet[string]]::new() }
        $verCa = [pscustomobject]@{
            Contains = { param($s,$t) $verSt.Certs.Contains("$s`:$t") }.GetNewClosure()
            Add = { param($s,$c) [void]$verSt.Certs.Add("$s`:$($c.Thumbprint.ToUpperInvariant())") }.GetNewClosure()
            RemoveByThumbprint = { param($s,$t) return $verSt.Certs.Remove("$s`:$t") }.GetNewClosure()
        }
        $resR29Ver = Invoke-AcpiA1WrddProbeSession -PackageDirectory $SignedAllowNullPackageDir -CertificateFile $SignedAllowNullCertFile `
            -ExpectedCertificateSha256 $certShaP1 -ExpectedCatalogSha256 $catShaP1 -IntelBaseline $baselinePath `
            -RunDirectory $r29VerRun -ExpectedPolicyMode AllowNullAndUnknown -RunHardwareTest -TestSeams @{
                SessionId = 'sR29DrvVerMismatch'; StateDirectory = $r29VerState; IsAdminOverride = $true
                AclInspectorFn = { param($p) [pscustomobject]@{ Hardened = $true; Path = $p; OwnerSid = 'S-1-5-32-544'; Violations = @() } }
                GetEnvironmentFn = { [pscustomobject]@{ SecureBoot = $true; Conflicts = @(); UnidentifiedProcesses = @() } }
                GetHandbackDeviceFn = { if (-not $verSt.Bound) { [pscustomobject]@{ Owner='Intel'; Healthy=$true; InstanceId=$instId; Service='Netwtw14'; Provider='Intel'; Inf='oem34.inf'; OriginalInf='netwtw6e.inf'; Version='23.150.0.4'; Signer='S'; Section='Install_MPCIEX_SO_AX101'; Model='PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11' } } else { [pscustomobject]@{ Owner='MarcoDrop'; Healthy=$true; InstanceId=$instId; Service='WUDFRd'; Provider='MarcoDrop UMDF contributors'; Inf='oem91.inf'; OriginalInf='MarcoDropAx101AcpiProbe.inf'; Version=$vOut; Signer='S'; Section='AcpiA1Probe.NT'; Model='PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11' } } }.GetNewClosure()
                TestHandbackBaselineFn = { param($b,$d) }; VerifyIntelCandidateFn = { param($s) 'CandidateVerified' }
                GetWirelessStatusFn = { param($s) [pscustomobject]@{ WlanDriverResponding = (-not $verSt.Bound); Status = 'Disconnected'; WiredUp = $true } }.GetNewClosure()
                ReadDevicePropsFn = {
                    param($id)
                    if (-not $verSt.Bound) { return @{ InstanceId = $instId; HardwareIds = @('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'); Service = 'Netwtw14'; DriverProvider = 'Intel'; DriverVersion = '23.150.0.4'; DriverInfPath = 'oem34.inf'; OriginalInf = 'netwtw6e.inf'; PDOName = '\Device\NTPNP_PCI0012'; DevNodeStatus = [uint32]0x0180200A; ProblemCode = 0; Healthy = $true; LastArrivalDate = $arrR29Ver.AddMinutes(-5) } }
                    $verSt.PostReads++
                    if ($verSt.PostReads -eq 1) { return @{ InstanceId = $instId; HardwareIds = @('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'); Service = 'WUDFRd'; DriverProvider = 'MarcoDrop UMDF contributors'; DriverVersion = $vOut; DriverInfPath = 'oem91.inf'; OriginalInf = 'MarcoDropAx101AcpiProbe.inf'; PDOName = '\Device\NTPNP_PCI0012'; DriverInfSection = 'AcpiA1Probe.NT'; DevNodeStatus = [uint32]0x0180200A; ProblemCode = 0; Healthy = $true; LastArrivalDate = $arrR29Ver } }
                    # Ready read reports mismatched older DriverVersion 0.2.0.9 while all other fields match!
                    return @{ InstanceId = $instId; HardwareIds = @('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'); Service = 'WUDFRd'; DriverProvider = 'MarcoDrop UMDF contributors'; DriverVersion = '0.2.0.9'; DriverInfPath = 'oem91.inf'; OriginalInf = 'MarcoDropAx101AcpiProbe.inf'; PDOName = '\Device\NTPNP_PCI0012'; DriverInfSection = 'AcpiA1Probe.NT'; DevNodeStatus = [uint32]0x0180200A; ProblemCode = 0; Healthy = $true; LastArrivalDate = $arrR29Ver }
                }.GetNewClosure()
                InspectStoreInfFn = { param($inf) if ($inf -eq 'oem91.inf') { return $pkgIdNoInf }; return $null }.GetNewClosure()
                CertStoreAdapter = $verCa; IsPidAliveFn = { param($p) $p -eq $PID }
                StagePackageFn = { param($i,$h,$w) [pscustomobject]@{ PublishedInf = 'oem91.inf'; Added = $true; PackageIdentity = $pkgIdNoInf } }.GetNewClosure()
                RemovePackageFn = { param($i,$e) throw 'Must not clean on DriverVersion mismatch' }
                SelectIdentityFn = { param($a,$b,$c,$d) $verSt.Bound = $true; return 'InstalledPendingVerification' }.GetNewClosure()
                WaitInterfaceReadyFn = { param($id) return '\\?\PCI#VEN_8086&DEV_7A70#R29Ver#{7d31e0c4-54b7-43b8-9f1e-2c62b9a1a101}' }
                InvokeIoctlFn = { param($a,$b,$c,$d) $verSt.IoctlCalls++; throw 'WRDD must not run on DriverVersion mismatch' }.GetNewClosure()
                AuthorizeHandbackFn = { throw 'Must not authorize handback on DriverVersion mismatch' }
                SelectIntelAfterProbeFn = { param($a,$b,$c) $verSt.HbCalls++; throw 'Must not restore on DriverVersion mismatch' }.GetNewClosure()
                FinishIdentityTrialFn = { param($a,$b) }; DiagnosticAuditFn = { param($a,$b,$c) [pscustomobject]@{} }
            }
        Assert-A1 (
            $verSt.IoctlCalls -eq 0 -and $verSt.HbCalls -eq 0 -and
            $resR29Ver.Report.Decision.Classification -ceq 'TargetPdoConflict' -and
            $resR29Ver.Report.TargetConflictReason -ceq 'ReadyDeviceDriverVersionMismatch' -and
            $resR29Ver.Report.ObservedDriverVersion -ceq '0.2.0.9' -and
            $resR29Ver.Report.ExpectedDriverVersion -ceq $vOut
        ) 'R29 P1-2: Live DriverVersion 0.2.0.9 contradicting verified INF version blocks WRDD (0) and latches TargetPdoConflict (0/0/0)'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'R29_P1_2_LiveDriverVersionMismatch'; Ioctl = 0; HandbackInstall = 0; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = 0; CertsRemoved = 0; WatchdogRevoked = 0; StopRadioCalls = 0; DiskPending = 1; Passed = $true })

        # --- R29 P1-1: Unreadable/locked ConflictTombstone fails closed + isolation across other sessions + unlock heals & read-back verifies 3/3 ---
        $r29TmbRoot = [IO.Directory]::CreateDirectory((Join-Path $tempRoot 'r29-locked-tombstone')).FullName
        $env:MARCODROP_DEVICE_LEASE_DIR = $r29TmbRoot
        $tmbInstHash = Get-DeviceInstanceHash $instId
        $tmbLeaf = Get-A1ConflictTombstoneFileName -InstanceId $instId -SessionId 'sR29Tmb' -Generation 1
        $tmbPath = Join-Path $r29TmbRoot $tmbLeaf
        $otherTmbPath = Join-Path $r29TmbRoot (Get-A1ConflictTombstoneFileName -InstanceId $instId -SessionId 'sR29Other' -Generation 1)
        $tmbPayload = ([ordered]@{ Schema = 1; Kind = 'A1ConflictTombstone'; SessionId = 'sR29Tmb'; Generation = 1; InstanceId = $instId; TargetPdoName = '\Device\NTPNP_PCI0012'; BoundArrivalFileTimeUtc = 134401536000000000L; TargetPdoConflict = $true; TargetEpochConflict = $true; TargetConflictPhase = 'DriverReplyVerify'; TargetConflictReason = 'TargetPdoMismatchConflict' } | ConvertTo-Json -Depth 5)
        [IO.File]::WriteAllText($tmbPath, $tmbPayload, [Text.Encoding]::UTF8)
        [IO.File]::WriteAllText($otherTmbPath, $tmbPayload.Replace('sR29Tmb', 'sR29Other'), [Text.Encoding]::UTF8)
        $lockOtherFs = [IO.File]::Open($otherTmbPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
        try {
            # Isolation check: locked tombstone of OTHER session MUST NOT block a different clean session!
            $isoChk = Find-A1ConflictTombstone -InstanceId $instId -SessionId 'sR29CleanDiff' -Generation 1 -LedgerPath (Join-Path $r29TmbRoot 'dummy.json')
            Assert-A1 ($isoChk.Status -ceq 'ConfirmedAbsent') 'R29 P1-1 Isolation: locked tombstone of other session returns ConfirmedAbsent for unrelated session'
            # Lock target tombstone exclusively -> MUST return UnreadableOrUnverifiable!
            $lockTmbFs = [IO.File]::Open($tmbPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
            try {
                $lkChk = Find-A1ConflictTombstone -InstanceId $instId -SessionId 'sR29Tmb' -Generation 1 -LedgerPath (Join-Path $r29TmbRoot 'dummy.json')
                Assert-A1 ($lkChk.Status -ceq 'UnreadableOrUnverifiable' -and @($lkChk.UnreadablePaths).Count -ge 1) 'R29 P1-1 Locked sole tombstone returns UnreadableOrUnverifiable (NEVER ConfirmedAbsent)'
            } finally { $lockTmbFs.Dispose() }
            $unlkChk = Find-A1ConflictTombstone -InstanceId $instId -SessionId 'sR29Tmb' -Generation 1 -LedgerPath (Join-Path $r29TmbRoot 'dummy.json')
            Assert-A1 ($unlkChk.Status -ceq 'ConfirmedConflict' -and $unlkChk.ConflictDoc.SessionId -ceq 'sR29Tmb') 'R29 P1-1 Unlocked tombstone returns ConfirmedConflict'
        } finally { $lockOtherFs.Dispose() }
        $scenarioMetrics.Add([ordered]@{ Scenario = 'R29_P1_1_LockedTombstoneAndIsolation'; Ioctl = 0; HandbackInstall = 0; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = 0; CertsRemoved = 0; WatchdogRevoked = 0; StopRadioCalls = 0; DiskPending = 1; Passed = $true })

        # --- R29 P2: Query #4 succeeds then all 3 canonical files lock -> stops BEFORE entering WRDD transport (WRDD=0) ---
        $r29P2Root = [IO.Directory]::CreateDirectory((Join-Path $tempRoot 'r29-p2-q4-alllocked')).FullName
        $r29P2Run = [IO.Directory]::CreateDirectory((Join-Path $r29P2Root 'run')).FullName
        $r29P2State = [IO.Directory]::CreateDirectory((Join-Path $r29P2Root 'lease')).FullName
        $env:MARCODROP_DEVICE_LEASE_DIR = $r29P2State
        $sidP2Lock = 'sR29P2Lock'
        $arrP2Lock = [datetime]::new(2026, 11, 26, 5, 10, 0, [DateTimeKind]::Utc)
        $arrP2LockTicks = [int64]$arrP2Lock.ToFileTimeUtc()
        $stP2Lock = [pscustomobject]@{ Bound = $false; QId = 0; WrddEval = 0; Hb = 0; Locks = [System.Collections.Generic.List[IO.FileStream]]::new(); Certs = [System.Collections.Generic.HashSet[string]]::new() }
        $caP2Lock = [pscustomobject]@{
            Contains = { param($s,$t) $stP2Lock.Certs.Contains("$s`:$t") }.GetNewClosure()
            Add = { param($s,$c) [void]$stP2Lock.Certs.Add("$s`:$($c.Thumbprint.ToUpperInvariant())") }.GetNewClosure()
            RemoveByThumbprint = { param($s,$t) return $stP2Lock.Certs.Remove("$s`:$t") }.GetNewClosure()
        }
        $trP2Lock = New-Object MarcoDrop.DelegateAcpiA1NativeTransport
        $trP2Lock.QueryInterfaceFn = [MarcoDrop.A1QueryInterfaceDelegate]{ param($id) $o = New-Object MarcoDrop.InterfaceQueryOutcome; $o.Status = 'PresentSingle'; $o.ConfigRet = 0; $o.InterfaceCount = 1; $o.Paths = [string[]]@('\\?\PCI#VEN_8086&DEV_7A70#R29P2#{7d31e0c4-54b7-43b8-9f1e-2c62b9a1a101}'); return $o }
        $trP2Lock.OpenDeviceHandleFn = [MarcoDrop.A1OpenHandleDelegate]{ param($p) return [object[]]@([pscustomobject]@{ Path = $p; Closed = $false }, 0) }
        $trP2Lock.CloseDeviceHandleFn = [MarcoDrop.A1CloseHandleDelegate]{ param($h) if ($null -ne $h) { $h.Closed = $true } }
        $trP2Lock.QueryIdentityDetailedOnHandleFn = [MarcoDrop.A1QueryIdentityDetailedDelegate]{
            param($h, $ob)
            $stP2Lock.QId++
            [Array]::Clear($ob, 0, $ob.Length)
            [BitConverter]::GetBytes([uint32]0x3141444D).CopyTo($ob, 0); [BitConverter]::GetBytes([uint32]2).CopyTo($ob, 4); [BitConverter]::GetBytes([uint32]160).CopyTo($ob, 8)
            [BitConverter]::GetBytes([uint32]1).CopyTo($ob, 12); [BitConverter]::GetBytes([uint32]1).CopyTo($ob, 16)
            $ob[20] = 1; $ob[21] = 1; $ob[22] = 0; $ob[23] = 0
            [BitConverter]::GetBytes([uint64]0xA1290001L).CopyTo($ob, 24); [BitConverter]::GetBytes([uint64]0xB1290001L).CopyTo($ob, 32); [BitConverter]::GetBytes([int64]$arrP2LockTicks).CopyTo($ob, 40)
            $pb = [Text.Encoding]::ASCII.GetBytes('\Device\NTPNP_PCI0012'); [Buffer]::BlockCopy($pb, 0, $ob, 64, $pb.Length)
            if ($stP2Lock.QId -eq 4) {
                # Lock ALL 3 canonical files right as Query #4 completes, BEFORE beforeWrddTransport commits!
                foreach ($lp in @((Join-Path $r29P2State "MarcoDrop-AX101-Watchdog-$sidP2Lock.json"), (Get-DeviceLeaseLedgerPath -InstanceId $instId -StateDirectory $r29P2State), (Get-CanonicalDeviceIndexPath $instId))) {
                    $stP2Lock.Locks.Add([IO.File]::Open($lp, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None))
                }
            }
            $r = New-Object MarcoDrop.AcpiA1IdentityQueryRawResult
            $r.IoSubmitted = $true; $r.IoCompleted = $true; $r.BytesReturned = [uint32]160; $r.Win32Error = 0
            return $r
        }.GetNewClosure()
        $trP2Lock.EvalWrddOnHandleFn = [MarcoDrop.A1EvalWrddDelegate]{ param($h,$ip,$req,$ms) $stP2Lock.WrddEval++; throw 'WRDD MUST NOT BE CALLED when pre-transport state commit fails!' }.GetNewClosure()
        try {
            $resR29P2 = Invoke-AcpiA1WrddProbeSession -PackageDirectory $SignedAllowNullPackageDir -CertificateFile $SignedAllowNullCertFile `
                -ExpectedCertificateSha256 $certShaP1 -ExpectedCatalogSha256 $catShaP1 -IntelBaseline $baselinePath `
                -RunDirectory $r29P2Run -ExpectedPolicyMode AllowNullAndUnknown -RunHardwareTest -TestSeams @{
                    SessionId = $sidP2Lock; StateDirectory = $r29P2State; IsAdminOverride = $true
                    AcpiA1NativeTransport = $trP2Lock
                    AclInspectorFn = { param($p) [pscustomobject]@{ Hardened = $true; Path = $p; OwnerSid = 'S-1-5-32-544'; Violations = @() } }
                    GetEnvironmentFn = { [pscustomobject]@{ SecureBoot = $true; Conflicts = @(); UnidentifiedProcesses = @() } }
                    GetHandbackDeviceFn = { if (-not $stP2Lock.Bound) { [pscustomobject]@{ Owner='Intel'; Healthy=$true; InstanceId=$instId; Service='Netwtw14'; Provider='Intel'; Inf='oem34.inf'; OriginalInf='netwtw6e.inf'; Version='23.150.0.4'; Signer='S'; Section='Install_MPCIEX_SO_AX101'; Model='PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11' } } else { [pscustomobject]@{ Owner='MarcoDrop'; Healthy=$true; InstanceId=$instId; Service='WUDFRd'; Provider='MarcoDrop UMDF contributors'; Inf='oem91.inf'; OriginalInf='MarcoDropAx101AcpiProbe.inf'; Version=$vOut; Signer='S'; Section='AcpiA1Probe.NT'; Model='PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11' } } }.GetNewClosure()
                    TestHandbackBaselineFn = { param($b,$d) }; VerifyIntelCandidateFn = { param($s) 'CandidateVerified' }
                    GetWirelessStatusFn = { param($s) [pscustomobject]@{ WlanDriverResponding = (-not $stP2Lock.Bound); Status = 'Disconnected'; WiredUp = $true } }.GetNewClosure()
                    ReadDevicePropsFn = {
                        param($id)
                        if (-not $stP2Lock.Bound) { return @{ InstanceId = $instId; HardwareIds = @('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'); Service = 'Netwtw14'; DriverProvider = 'Intel'; DriverVersion = '23.150.0.4'; DriverInfPath = 'oem34.inf'; OriginalInf = 'netwtw6e.inf'; PDOName = '\Device\NTPNP_PCI0012'; DevNodeStatus = [uint32]0x0180200A; ProblemCode = 0; Healthy = $true; LastArrivalDate = $arrP2Lock.AddMinutes(-5) } }
                        return @{ InstanceId = $instId; HardwareIds = @('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'); Service = 'WUDFRd'; DriverProvider = 'MarcoDrop UMDF contributors'; DriverVersion = $vOut; DriverInfPath = 'oem91.inf'; OriginalInf = 'MarcoDropAx101AcpiProbe.inf'; PDOName = '\Device\NTPNP_PCI0012'; DriverInfSection = 'AcpiA1Probe.NT'; DevNodeStatus = [uint32]0x0180200A; ProblemCode = 0; Healthy = $true; LastArrivalDate = $arrP2Lock }
                    }.GetNewClosure()
                    InspectStoreInfFn = { param($inf) if ($inf -eq 'oem91.inf') { return $pkgIdNoInf }; return $null }.GetNewClosure()
                    CertStoreAdapter = $caP2Lock; IsPidAliveFn = { param($p) $p -eq $PID }
                    StagePackageFn = { param($i,$h,$w) [pscustomobject]@{ PublishedInf = 'oem91.inf'; Added = $true; PackageIdentity = $pkgIdNoInf } }.GetNewClosure()
                    RemovePackageFn = { param($i,$e) throw 'Must not clean on P2 pre-transport lock' }
                    SelectIdentityFn = { param($a,$b,$c,$d) $stP2Lock.Bound = $true; return 'InstalledPendingVerification' }.GetNewClosure()
                    WaitInterfaceReadyFn = { param($id) throw 'Native transport used' }
                    InvokeIoctlFn = { param($a,$b,$c,$d) throw 'Native transport used' }
                    AuthorizeHandbackFn = { throw 'Must not authorize handback on P2 pre-transport lock' }
                    SelectIntelAfterProbeFn = { param($a,$b,$c) $stP2Lock.Hb++; throw 'Must not restore on P2 pre-transport lock' }.GetNewClosure()
                    FinishIdentityTrialFn = { param($a,$b) }; DiagnosticAuditFn = { param($a,$b,$c) [pscustomobject]@{} }
                }
        } finally {
            foreach ($fsL in $stP2Lock.Locks) { try { $fsL.Dispose() } catch {} }
        }
        Assert-A1 (
            $stP2Lock.QId -eq 4 -and $stP2Lock.WrddEval -eq 0 -and $stP2Lock.Hb -eq 0 -and
            $resR29P2.Report.PreTransportCommitFailed -eq $true -and
            $resR29P2.Report.ActionCounts.WrddUpperIoctlSent -eq 0 -and
            $resR29P2.Report.Decision.Classification -ceq 'PreTransportCommitFailed'
        ) 'R29 P2: Query #4 succeeded then all 3 canonical files locked -> stopped BEFORE entering WRDD transport (WRDD=0, PreTransportCommitFailed=true, 0/0/0)'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'R29_P2_Query4SuccessThenAllLocked_StopsBeforeWrdd'; Ioctl = 0; HandbackInstall = 0; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = 0; CertsRemoved = 0; WatchdogRevoked = 0; StopRadioCalls = 0; DiskPending = 1; Passed = $true })

        # --- R30 P1-2A: Final same-handle Query #4 returns PolicyMode=0 (expected 1) -> C# rejects BEFORE WRDD transport (WRDD=0) ---
        $r30Q4Root = [IO.Directory]::CreateDirectory((Join-Path $tempRoot 'r30-q4-pol0')).FullName
        $r30Q4Run = [IO.Directory]::CreateDirectory((Join-Path $r30Q4Root 'run')).FullName
        $r30Q4State = [IO.Directory]::CreateDirectory((Join-Path $r30Q4Root 'lease')).FullName
        $env:MARCODROP_DEVICE_LEASE_DIR = $r30Q4State
        $sidR30Q4 = 'sR30Q4Pol0'
        $arrR30Q4 = [datetime]::new(2026, 11, 26, 6, 0, 0, [DateTimeKind]::Utc)
        $arrR30Q4Ticks = [int64]$arrR30Q4.ToFileTimeUtc()
        $stR30Q4 = [pscustomobject]@{ Bound = $false; QId = 0; WrddEval = 0; Hb = 0; Certs = [System.Collections.Generic.HashSet[string]]::new() }
        $caR30Q4 = [pscustomobject]@{
            Contains = { param($s,$t) $stR30Q4.Certs.Contains("$s`:$t") }.GetNewClosure()
            Add = { param($s,$c) [void]$stR30Q4.Certs.Add("$s`:$($c.Thumbprint.ToUpperInvariant())") }.GetNewClosure()
            RemoveByThumbprint = { param($s,$t) return $stR30Q4.Certs.Remove("$s`:$t") }.GetNewClosure()
        }
        $trR30Q4 = New-Object MarcoDrop.DelegateAcpiA1NativeTransport
        $trR30Q4.QueryInterfaceFn = [MarcoDrop.A1QueryInterfaceDelegate]{ param($id) $o = New-Object MarcoDrop.InterfaceQueryOutcome; $o.Status = 'PresentSingle'; $o.ConfigRet = 0; $o.InterfaceCount = 1; $o.Paths = [string[]]@('\\?\PCI#VEN_8086&DEV_7A70#R30Q4#{7d31e0c4-54b7-43b8-9f1e-2c62b9a1a101}'); return $o }
        $trR30Q4.OpenDeviceHandleFn = [MarcoDrop.A1OpenHandleDelegate]{ param($p) return [object[]]@([pscustomobject]@{ Path = $p; Closed = $false }, 0) }
        $trR30Q4.CloseDeviceHandleFn = [MarcoDrop.A1CloseHandleDelegate]{ param($h) if ($null -ne $h) { $h.Closed = $true } }
        $trR30Q4.QueryIdentityDetailedOnHandleFn = [MarcoDrop.A1QueryIdentityDetailedDelegate]{
            param($h, $ob)
            $stR30Q4.QId++
            $polVal = if ($stR30Q4.QId -eq 4) { [uint32]0 } else { [uint32]1 }
            [Array]::Clear($ob, 0, $ob.Length)
            [BitConverter]::GetBytes([uint32]0x3141444D).CopyTo($ob, 0); [BitConverter]::GetBytes([uint32]2).CopyTo($ob, 4); [BitConverter]::GetBytes([uint32]160).CopyTo($ob, 8)
            [BitConverter]::GetBytes($polVal).CopyTo($ob, 12); [BitConverter]::GetBytes([uint32]1).CopyTo($ob, 16)
            $ob[20] = 1; $ob[21] = 1; $ob[22] = 0; $ob[23] = 0
            [BitConverter]::GetBytes([uint64]0xA1300001L).CopyTo($ob, 24); [BitConverter]::GetBytes([uint64]0xB1300001L).CopyTo($ob, 32); [BitConverter]::GetBytes([int64]$arrR30Q4Ticks).CopyTo($ob, 40)
            $pb = [Text.Encoding]::ASCII.GetBytes('\Device\NTPNP_PCI0012'); [Buffer]::BlockCopy($pb, 0, $ob, 64, $pb.Length)
            $r = New-Object MarcoDrop.AcpiA1IdentityQueryRawResult
            $r.IoSubmitted = $true; $r.IoCompleted = $true; $r.BytesReturned = [uint32]160; $r.Win32Error = 0
            return $r
        }.GetNewClosure()
        $trR30Q4.EvalWrddOnHandleFn = [MarcoDrop.A1EvalWrddDelegate]{ param($h,$ip,$req,$ms) $stR30Q4.WrddEval++; throw 'WRDD MUST NOT BE CALLED when Q4 returns Policy 0!' }.GetNewClosure()
        $resR30Q4 = Invoke-AcpiA1WrddProbeSession -PackageDirectory $SignedAllowNullPackageDir -CertificateFile $SignedAllowNullCertFile `
            -ExpectedCertificateSha256 $certShaP1 -ExpectedCatalogSha256 $catShaP1 -IntelBaseline $baselinePath `
            -RunDirectory $r30Q4Run -ExpectedPolicyMode AllowNullAndUnknown -RunHardwareTest -TestSeams @{
                SessionId = $sidR30Q4; StateDirectory = $r30Q4State; IsAdminOverride = $true
                AcpiA1NativeTransport = $trR30Q4
                AclInspectorFn = { param($p) [pscustomobject]@{ Hardened = $true; Path = $p; OwnerSid = 'S-1-5-32-544'; Violations = @() } }
                GetEnvironmentFn = { [pscustomobject]@{ SecureBoot = $true; Conflicts = @(); UnidentifiedProcesses = @() } }
                GetHandbackDeviceFn = { if (-not $stR30Q4.Bound) { [pscustomobject]@{ Owner='Intel'; Healthy=$true; InstanceId=$instId; Service='Netwtw14'; Provider='Intel'; Inf='oem34.inf'; OriginalInf='netwtw6e.inf'; Version='23.150.0.4'; Signer='S'; Section='Install_MPCIEX_SO_AX101'; Model='PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11' } } else { [pscustomobject]@{ Owner='MarcoDrop'; Healthy=$true; InstanceId=$instId; Service='WUDFRd'; Provider='MarcoDrop UMDF contributors'; Inf='oem91.inf'; OriginalInf='MarcoDropAx101AcpiProbe.inf'; Version=$vOut; Signer='S'; Section='AcpiA1Probe.NT'; Model='PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11' } } }.GetNewClosure()
                TestHandbackBaselineFn = { param($b,$d) }; VerifyIntelCandidateFn = { param($s) 'CandidateVerified' }
                GetWirelessStatusFn = { param($s) [pscustomobject]@{ WlanDriverResponding = (-not $stR30Q4.Bound); Status = 'Disconnected'; WiredUp = $true } }.GetNewClosure()
                ReadDevicePropsFn = {
                    param($id)
                    if (-not $stR30Q4.Bound) { return @{ InstanceId = $instId; HardwareIds = @('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'); Service = 'Netwtw14'; DriverProvider = 'Intel'; DriverVersion = '23.150.0.4'; DriverInfPath = 'oem34.inf'; OriginalInf = 'netwtw6e.inf'; PDOName = '\Device\NTPNP_PCI0012'; DevNodeStatus = [uint32]0x0180200A; ProblemCode = 0; Healthy = $true; LastArrivalDate = $arrR30Q4.AddMinutes(-5) } }
                    return @{ InstanceId = $instId; HardwareIds = @('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'); Service = 'WUDFRd'; DriverProvider = 'MarcoDrop UMDF contributors'; DriverVersion = $vOut; DriverInfPath = 'oem91.inf'; OriginalInf = 'MarcoDropAx101AcpiProbe.inf'; PDOName = '\Device\NTPNP_PCI0012'; DriverInfSection = 'AcpiA1Probe.NT'; DevNodeStatus = [uint32]0x0180200A; ProblemCode = 0; Healthy = $true; LastArrivalDate = $arrR30Q4 }
                }.GetNewClosure()
                InspectStoreInfFn = { param($inf) if ($inf -eq 'oem91.inf') { return $pkgIdNoInf }; return $null }.GetNewClosure()
                CertStoreAdapter = $caR30Q4; IsPidAliveFn = { param($p) $p -eq $PID }
                StagePackageFn = { param($i,$h,$w) [pscustomobject]@{ PublishedInf = 'oem91.inf'; Added = $true; PackageIdentity = $pkgIdNoInf } }.GetNewClosure()
                RemovePackageFn = { param($i,$e) throw 'Must not clean on Q4 PolicyMode conflict' }
                SelectIdentityFn = { param($a,$b,$c,$d) $stR30Q4.Bound = $true; return 'InstalledPendingVerification' }.GetNewClosure()
                WaitInterfaceReadyFn = { param($id) throw 'Native transport used' }
                InvokeIoctlFn = { param($a,$b,$c,$d) throw 'Native transport used' }
                AuthorizeHandbackFn = { throw 'Must not authorize handback on Q4 PolicyMode conflict' }
                SelectIntelAfterProbeFn = { param($a,$b,$c) $stR30Q4.Hb++; throw 'Must not restore on Q4 PolicyMode conflict' }.GetNewClosure()
                FinishIdentityTrialFn = { param($a,$b) }; DiagnosticAuditFn = { param($a,$b,$c) [pscustomobject]@{} }
            }
        Assert-A1 (
            $stR30Q4.QId -eq 4 -and $stR30Q4.WrddEval -eq 0 -and $stR30Q4.Hb -eq 0 -and
            $resR30Q4.Report.PolicyModeMismatch -eq $true -and $resR30Q4.Report.ObservedPolicyMode -eq 0 -and
            $resR30Q4.Report.TargetConflictReason -ceq 'SameHandlePolicyModeChangedBeforeWrddDispatch' -and
            $resR30Q4.Report.Decision.Classification -ceq 'TargetPdoConflict'
        ) 'R30 P1-2A: Query #4 PolicyMode=0 (expected 1) rejected in C# BEFORE WRDD transport (WRDD=0, PolicyModeMismatch=true, ObservedPolicyMode=0)'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'R30_P1_2A_Query4Policy0_BlockedBeforeWrdd'; Ioctl = 0; HandbackInstall = 0; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = 0; CertsRemoved = 0; WatchdogRevoked = 0; StopRadioCalls = 0; DiskPending = 1; Passed = $true })

        # --- R30 P1-2B: Complete WRDD reply has PolicyMode=0 (all 4 queries Policy 1, PDO/tokens valid) -> PolicyModeMismatch, WrddSemanticValid=false, independent safe 1/1/2 ---
        $r30RepRoot = [IO.Directory]::CreateDirectory((Join-Path $tempRoot 'r30-reply-pol0-goodpdo')).FullName
        $r30RepRun = [IO.Directory]::CreateDirectory((Join-Path $r30RepRoot 'run')).FullName
        $r30RepState = [IO.Directory]::CreateDirectory((Join-Path $r30RepRoot 'lease')).FullName
        $env:MARCODROP_DEVICE_LEASE_DIR = $r30RepState
        $arrR30Rep = [datetime]::new(2026, 11, 26, 6, 10, 0, [DateTimeKind]::Utc)
        $stR30Rep = [pscustomobject]@{ Bound = $false; Restored = $false; Hb = 0; Pkg = 0; Cert = 0; Certs = [System.Collections.Generic.HashSet[string]]::new() }
        $caR30Rep = [pscustomobject]@{
            Contains = { param($s,$t) $stR30Rep.Certs.Contains("$s`:$t") }.GetNewClosure()
            Add = { param($s,$c) [void]$stR30Rep.Certs.Add("$s`:$($c.Thumbprint.ToUpperInvariant())") }.GetNewClosure()
            RemoveByThumbprint = { param($s,$t) if ($stR30Rep.Certs.Remove("$s`:$t")) { $stR30Rep.Cert++; return $true }; return $false }.GetNewClosure()
        }
        $mockPol0GoodPdoBytes = New-MockA1ProbeRecordBytes -PolicyMode 0 -CompNt 0 -RawOutput $cnBytes -PdoName '\Device\NTPNP_PCI0012'
        $resR30Rep = Invoke-AcpiA1WrddProbeSession -PackageDirectory $SignedAllowNullPackageDir -CertificateFile $SignedAllowNullCertFile `
            -ExpectedCertificateSha256 $certShaP1 -ExpectedCatalogSha256 $catShaP1 -IntelBaseline $baselinePath `
            -RunDirectory $r30RepRun -ExpectedPolicyMode AllowNullAndUnknown -RunHardwareTest -TestSeams @{
                SessionId = 'sR30RepPol0'; StateDirectory = $r30RepState; IsAdminOverride = $true
                AclInspectorFn = { param($p) [pscustomobject]@{ Hardened = $true; Path = $p; OwnerSid = 'S-1-5-32-544'; Violations = @() } }
                GetEnvironmentFn = { [pscustomobject]@{ SecureBoot = $true; Conflicts = @(); UnidentifiedProcesses = @() } }
                GetHandbackDeviceFn = { if (-not $stR30Rep.Bound -or $stR30Rep.Restored) { [pscustomobject]@{ Owner='Intel'; Healthy=$true; InstanceId=$instId; Service='Netwtw14'; Provider='Intel'; Inf='oem34.inf'; OriginalInf='netwtw6e.inf'; Version='23.150.0.4'; Signer='S'; Section='Install_MPCIEX_SO_AX101'; Model='PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11' } } else { [pscustomobject]@{ Owner='MarcoDrop'; Healthy=$true; InstanceId=$instId; Service='WUDFRd'; Provider='MarcoDrop UMDF contributors'; Inf='oem91.inf'; OriginalInf='MarcoDropAx101AcpiProbe.inf'; Version=$vOut; Signer='S'; Section='AcpiA1Probe.NT'; Model='PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11' } } }.GetNewClosure()
                TestHandbackBaselineFn = { param($b,$d) }; VerifyIntelCandidateFn = { param($s) 'CandidateVerified' }
                GetWirelessStatusFn = { param($s) [pscustomobject]@{ WlanDriverResponding = (-not $stR30Rep.Bound -or $stR30Rep.Restored); Status = 'Disconnected'; WiredUp = $true } }.GetNewClosure()
                ReadDevicePropsFn = {
                    param($id)
                    if (-not $stR30Rep.Bound -or $stR30Rep.Restored) { return @{ InstanceId = $instId; HardwareIds = @('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'); Service = 'Netwtw14'; DriverProvider = 'Intel'; DriverVersion = '23.150.0.4'; DriverInfPath = 'oem34.inf'; OriginalInf = 'netwtw6e.inf'; PDOName = '\Device\NTPNP_PCI0012'; DevNodeStatus = [uint32]0x0180200A; ProblemCode = 0; Healthy = $true; LastArrivalDate = $arrR30Rep.AddMinutes(-5) } }
                    return @{ InstanceId = $instId; HardwareIds = @('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'); Service = 'WUDFRd'; DriverProvider = 'MarcoDrop UMDF contributors'; DriverVersion = $vOut; DriverInfPath = 'oem91.inf'; OriginalInf = 'MarcoDropAx101AcpiProbe.inf'; PDOName = '\Device\NTPNP_PCI0012'; DriverInfSection = 'AcpiA1Probe.NT'; DevNodeStatus = [uint32]0x0180200A; ProblemCode = 0; Healthy = $true; LastArrivalDate = $arrR30Rep }
                }.GetNewClosure()
                InspectStoreInfFn = { param($inf) if ($inf -eq 'oem91.inf') { return $pkgIdNoInf }; return $null }.GetNewClosure()
                CertStoreAdapter = $caR30Rep; IsPidAliveFn = { param($p) $p -eq $PID }
                StagePackageFn = { param($i,$h,$w) [pscustomobject]@{ PublishedInf = 'oem91.inf'; Added = $true; PackageIdentity = $pkgIdNoInf } }.GetNewClosure()
                RemovePackageFn = { param($i,$e) $stR30Rep.Pkg++; [pscustomobject]@{ Cleaned = $true; RemovedNow = $true; Disposition = 'Removed' } }.GetNewClosure()
                SelectIdentityFn = { param($a,$b,$c,$d) $stR30Rep.Bound = $true; return 'InstalledPendingVerification' }.GetNewClosure()
                WaitInterfaceReadyFn = { param($id) return '\\?\PCI#VEN_8086&DEV_7A70#R30Rep#{7d31e0c4-54b7-43b8-9f1e-2c62b9a1a101}' }
                InvokeIoctlFn = { param($a,$b,$c,$d) return [pscustomobject]@{ InterfaceFound = $true; Completed = $true; OuterRequestCompleted = $true; OuterDeadlineReached = $false; CancelIoExAttempted = $false; CancelIoExSucceeded = $false; OuterCancelCompleted = $false; Win32Error = 0; BytesReturned = 16608; HostSendStartUtc100ns = 100; HostCancelObservedUtc100ns = 0; HostReturnUtc100ns = 200; RawRecordBytes = $mockPol0GoodPdoBytes } }.GetNewClosure()
                AuthorizeHandbackFn = { param($a,$b,$c,$d,$e) [MarcoDrop.HandbackDecision]::AuthorizeInstall([int64]$arrR30Rep.ToFileTimeUtc(), 'ConfirmedActiveSelfOwner') }.GetNewClosure()
                SelectIntelAfterProbeFn = { param($a,$b,$c) $stR30Rep.Hb++; $stR30Rep.Restored = $true; return 'InstalledPendingVerification' }.GetNewClosure()
                FinishIdentityTrialFn = { param($a,$b) }; DiagnosticAuditFn = { param($a,$b,$c) [pscustomobject]@{} }
            }
        Assert-A1 (
            $resR30Rep.Report.Decision.Classification -ceq 'PolicyModeMismatch' -and
            $resR30Rep.Report.Decision.WrddSemanticValid -eq $false -and
            $resR30Rep.Report.PolicyConformingWrddEvidence -eq $false -and
            $resR30Rep.Report.PolicyModeMismatch -eq $true -and
            $resR30Rep.Report.ObservedPolicyMode -eq 0 -and
            $null -eq $resR30Rep.Report.RawEvidenceFile -and
            $resR30Rep.Report.RawEvidenceArchiveError -ceq 'SkippedRawArchiveBecausePolicyModeMismatch' -and
            $resR30Rep.Report.ActionCounts.WrddUpperDispatchState -ceq 'ConfirmedSent' -and
            $resR30Rep.Report.ActionCounts.WrddUpperTransportEntryObserved -eq $true -and
            $resR30Rep.Report.ActionCounts.WrddLowerDispatchState -ceq 'ConfirmedForwardedAndLowerCompleted' -and
            $stR30Rep.Hb -eq 1 -and $stR30Rep.Pkg -eq 1 -and $stR30Rep.Cert -eq 2
        ) 'R30 P1-2B & P2: Reply-only PolicyMode=0 classifies as PolicyModeMismatch (WrddSemanticValid=false, no raw archive) while independent target/completion allows safe 1/1/2 and records ConfirmedSent/ConfirmedForwardedAndLowerCompleted'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'R30_P1_2B_ReplyOnlyPolicy0_PolicyModeMismatch'; Ioctl = 1; HandbackInstall = $stR30Rep.Hb; LowerComp = 1; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = $stR30Rep.Pkg; CertsRemoved = $stR30Rep.Cert; WatchdogRevoked = 1; StopRadioCalls = 0; DiskPending = 0; Passed = $true })

        # --- R31 P1-1: Monotonic outer session budget (expired before dispatch -> WRDD=0 & 1/1/2; remaining budget -> passed timeout strictly < total) ---
        $r31ExpRoot = [IO.Directory]::CreateDirectory((Join-Path $tempRoot 'r31-budget-exp')).FullName
        $r31ExpRun = [IO.Directory]::CreateDirectory((Join-Path $r31ExpRoot 'run')).FullName
        $r31ExpState = [IO.Directory]::CreateDirectory((Join-Path $r31ExpRoot 'lease')).FullName
        $env:MARCODROP_DEVICE_LEASE_DIR = $r31ExpState
        $arrR31 = [datetime]::new(2026, 11, 27, 1, 0, 0, [DateTimeKind]::Utc)
        $arrR31Ticks = [int64]$arrR31.ToFileTimeUtc()
        $stR31Exp = [pscustomobject]@{ Bound = $false; Restored = $false; PnpReads = 0; Wrdd = 0; Hb = 0; Pkg = 0; Cert = 0; Certs = [System.Collections.Generic.HashSet[string]]::new() }
        $caR31Exp = [pscustomobject]@{
            Contains = { param($s,$t) $stR31Exp.Certs.Contains("$s`:$t") }.GetNewClosure()
            Add = { param($s,$c) [void]$stR31Exp.Certs.Add("$s`:$($c.Thumbprint.ToUpperInvariant())") }.GetNewClosure()
            RemoveByThumbprint = { param($s,$t) if ($stR31Exp.Certs.Remove("$s`:$t")) { $stR31Exp.Cert++; return $true }; return $false }.GetNewClosure()
        }
        $trR31Exp = New-Object MarcoDrop.DelegateAcpiA1NativeTransport
        $trR31Exp.QueryInterfaceFn = [MarcoDrop.A1QueryInterfaceDelegate]{ param($id) $o = New-Object MarcoDrop.InterfaceQueryOutcome; $o.Status = 'PresentSingle'; $o.ConfigRet = 0; $o.InterfaceCount = 1; $o.Paths = [string[]]@('\\?\PCI#VEN_8086&DEV_7A70#R31EXP#{7d31e0c4-54b7-43b8-9f1e-2c62b9a1a101}'); return $o }
        $trR31Exp.OpenDeviceHandleFn = [MarcoDrop.A1OpenHandleDelegate]{ param($p) return [object[]]@([pscustomobject]@{ Path = $p; Closed = $false }, 0) }
        $trR31Exp.CloseDeviceHandleFn = [MarcoDrop.A1CloseHandleDelegate]{ param($h) if ($null -ne $h) { $h.Closed = $true } }
        $trR31Exp.QueryIdentityDetailedOnHandleFn = [MarcoDrop.A1QueryIdentityDetailedDelegate]{
            param($h, $ob)
            [Array]::Clear($ob, 0, $ob.Length)
            [BitConverter]::GetBytes([uint32]0x3141444D).CopyTo($ob, 0); [BitConverter]::GetBytes([uint32]2).CopyTo($ob, 4); [BitConverter]::GetBytes([uint32]160).CopyTo($ob, 8)
            [BitConverter]::GetBytes([uint32]1).CopyTo($ob, 12); [BitConverter]::GetBytes([uint32]1).CopyTo($ob, 16)
            $ob[20] = 1; $ob[21] = 1; $ob[22] = 0; $ob[23] = 0
            [BitConverter]::GetBytes([uint64]0xA1310001L).CopyTo($ob, 24); [BitConverter]::GetBytes([uint64]0xB1310001L).CopyTo($ob, 32); [BitConverter]::GetBytes([int64]$arrR31Ticks).CopyTo($ob, 40)
            $pb = [Text.Encoding]::ASCII.GetBytes('\Device\NTPNP_PCI0012'); [Buffer]::BlockCopy($pb, 0, $ob, 64, $pb.Length)
            $r = New-Object MarcoDrop.AcpiA1IdentityQueryRawResult
            $r.IoSubmitted = $true; $r.IoCompleted = $true; $r.BytesReturned = [uint32]160; $r.Win32Error = 0
            return $r
        }.GetNewClosure()
        $trR31Exp.EvalWrddOnHandleFn = [MarcoDrop.A1EvalWrddDelegate]{ param($h,$ip,$req,$ms) $stR31Exp.Wrdd++; throw 'WRDD MUST NOT BE CALLED after monotonic outer budget expired!' }.GetNewClosure()
        $resR31Exp = Invoke-AcpiA1WrddProbeSession -PackageDirectory $SignedAllowNullPackageDir -CertificateFile $SignedAllowNullCertFile `
            -ExpectedCertificateSha256 $certShaP1 -ExpectedCatalogSha256 $catShaP1 -IntelBaseline $baselinePath `
            -RunDirectory $r31ExpRun -ExpectedPolicyMode AllowNullAndUnknown -OuterSessionDeadlineSeconds 1 -RunHardwareTest -TestSeams @{
                SessionId = 'sR31BudgetExp'; StateDirectory = $r31ExpState; IsAdminOverride = $true
                AcpiA1NativeTransport = $trR31Exp
                AclInspectorFn = { param($p) [pscustomobject]@{ Hardened = $true; Path = $p; OwnerSid = 'S-1-5-32-544'; Violations = @() } }
                GetEnvironmentFn = { [pscustomobject]@{ SecureBoot = $true; Conflicts = @(); UnidentifiedProcesses = @() } }
                GetHandbackDeviceFn = { if (-not $stR31Exp.Bound -or $stR31Exp.Restored) { [pscustomobject]@{ Owner='Intel'; Healthy=$true; InstanceId=$instId; Service='Netwtw14'; Provider='Intel'; Inf='oem34.inf'; OriginalInf='netwtw6e.inf'; Version='23.150.0.4'; Signer='S'; Section='Install_MPCIEX_SO_AX101'; Model='PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11' } } else { [pscustomobject]@{ Owner='MarcoDrop'; Healthy=$true; InstanceId=$instId; Service='WUDFRd'; Provider='MarcoDrop UMDF contributors'; Inf='oem91.inf'; OriginalInf='MarcoDropAx101AcpiProbe.inf'; Version=$vOut; Signer='S'; Section='AcpiA1Probe.NT'; Model='PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11' } } }.GetNewClosure()
                TestHandbackBaselineFn = { param($b,$d) }; VerifyIntelCandidateFn = { param($s) 'CandidateVerified' }
                GetWirelessStatusFn = { param($s) [pscustomobject]@{ WlanDriverResponding = (-not $stR31Exp.Bound -or $stR31Exp.Restored); Status = 'Disconnected'; WiredUp = $true } }.GetNewClosure()
                ReadDevicePropsFn = {
                    param($id)
                    if (-not $stR31Exp.Bound -or $stR31Exp.Restored) { return @{ InstanceId = $instId; HardwareIds = @('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'); Service = 'Netwtw14'; DriverProvider = 'Intel'; DriverVersion = '23.150.0.4'; DriverInfPath = 'oem34.inf'; OriginalInf = 'netwtw6e.inf'; PDOName = '\Device\NTPNP_PCI0012'; DevNodeStatus = [uint32]0x0180200A; ProblemCode = 0; Healthy = $true; LastArrivalDate = $arrR31.AddMinutes(-5) } }
                    $stR31Exp.PnpReads++
                    if ($stR31Exp.PnpReads -eq 3) { Start-Sleep -Milliseconds 1250 }
                    return @{ InstanceId = $instId; HardwareIds = @('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'); Service = 'WUDFRd'; DriverProvider = 'MarcoDrop UMDF contributors'; DriverVersion = $vOut; DriverInfPath = 'oem91.inf'; OriginalInf = 'MarcoDropAx101AcpiProbe.inf'; PDOName = '\Device\NTPNP_PCI0012'; DriverInfSection = 'AcpiA1Probe.NT'; DevNodeStatus = [uint32]0x0180200A; ProblemCode = 0; Healthy = $true; LastArrivalDate = $arrR31 }
                }.GetNewClosure()
                InspectStoreInfFn = { param($inf) if ($inf -eq 'oem91.inf') { return $pkgIdNoInf }; return $null }.GetNewClosure()
                CertStoreAdapter = $caR31Exp; IsPidAliveFn = { param($p) $p -eq $PID }
                StagePackageFn = { param($i,$h,$w) [pscustomobject]@{ PublishedInf = 'oem91.inf'; Added = $true; PackageIdentity = $pkgIdNoInf } }.GetNewClosure()
                RemovePackageFn = { param($i,$e) $stR31Exp.Pkg++; [pscustomobject]@{ Cleaned = $true; RemovedNow = $true; Disposition = 'Removed' } }.GetNewClosure()
                SelectIdentityFn = { param($a,$b,$c,$d) $stR31Exp.Bound = $true; return 'InstalledPendingVerification' }.GetNewClosure()
                WaitInterfaceReadyFn = { param($id) throw 'Native transport used' }
                InvokeIoctlFn = { param($a,$b,$c,$d) throw 'Native transport used' }
                AuthorizeHandbackFn = { param($a,$b,$c,$d,$e) [MarcoDrop.HandbackDecision]::AuthorizeInstall([int64]$arrR31Ticks, 'ConfirmedActiveSelfOwner') }.GetNewClosure()
                SelectIntelAfterProbeFn = { param($a,$b,$c) $stR31Exp.Hb++; $stR31Exp.Restored = $true; return 'InstalledPendingVerification' }.GetNewClosure()
                FinishIdentityTrialFn = { param($a,$b) }; DiagnosticAuditFn = { param($a,$b,$c) [pscustomobject]@{} }
            }
        Assert-A1 (
            $stR31Exp.Wrdd -eq 0 -and $resR31Exp.Report.OuterBudgetExpiredBeforeDispatch -eq $true -and
            $resR31Exp.Report.Decision.Classification -ceq 'OuterSessionBudgetExpiredBeforeWrddDispatch' -and
            $resR31Exp.Report.Timeline.OuterBudgetElapsedBeforeDispatchMs -ge 1000 -and
            $resR31Exp.Report.Timeline.OuterBudgetRemainingBeforeDispatchMs -eq 0 -and
            $resR31Exp.Report.Timeline.DriverDeadline2sMs -eq 2000 -and
            $resR31Exp.Report.Timeline.HostCleanupDurationMs -ge 0 -and
            $stR31Exp.Hb -eq 1 -and $stR31Exp.Pkg -eq 1 -and $stR31Exp.Cert -eq 2
        ) 'R31 P1-1: Monotonic outer session budget expired before dispatch refuses WRDD (0) and completes safe 1/1/2 cleanup'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'R31_P1_1_MonotonicBudgetExpiredBeforeDispatch'; Ioctl = 0; HandbackInstall = $stR31Exp.Hb; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = $stR31Exp.Pkg; CertsRemoved = $stR31Exp.Cert; WatchdogRevoked = 1; StopRadioCalls = 0; DiskPending = 0; Passed = $true })

        # --- R31 P1-2: Unattributed seq=2 reply + IoctlCode=0 + CompletionStatusValid=false ---
        $r31SeqRoot = [IO.Directory]::CreateDirectory((Join-Path $tempRoot 'r31-seq2')).FullName
        $r31SeqRun = [IO.Directory]::CreateDirectory((Join-Path $r31SeqRoot 'run')).FullName
        $r31SeqState = [IO.Directory]::CreateDirectory((Join-Path $r31SeqRoot 'lease')).FullName
        $env:MARCODROP_DEVICE_LEASE_DIR = $r31SeqState
        $stR31Seq = [pscustomobject]@{ Bound = $false; Hb = 0; Pkg = 0; Cert = 0; Certs = [System.Collections.Generic.HashSet[string]]::new() }
        $caR31Seq = [pscustomobject]@{
            Contains = { param($s,$t) $stR31Seq.Certs.Contains("$s`:$t") }.GetNewClosure()
            Add = { param($s,$c) [void]$stR31Seq.Certs.Add("$s`:$($c.Thumbprint.ToUpperInvariant())") }.GetNewClosure()
            RemoveByThumbprint = { param($s,$t) if ($stR31Seq.Certs.Remove("$s`:$t")) { $stR31Seq.Cert++; return $true }; return $false }.GetNewClosure()
        }
        $mockSeq2Bytes = New-MockA1ProbeRecordBytes -PolicyMode 1 -SeqNo 2 -CompNt 0 -RawOutput $cnBytes -PdoName '\Device\NTPNP_PCI0012'
        $resR31Seq = Invoke-AcpiA1WrddProbeSession -PackageDirectory $SignedAllowNullPackageDir -CertificateFile $SignedAllowNullCertFile `
            -ExpectedCertificateSha256 $certShaP1 -ExpectedCatalogSha256 $catShaP1 -IntelBaseline $baselinePath `
            -RunDirectory $r31SeqRun -ExpectedPolicyMode AllowNullAndUnknown -RunHardwareTest -TestSeams @{
                SessionId = 'sR31Seq2'; StateDirectory = $r31SeqState; IsAdminOverride = $true
                AclInspectorFn = { param($p) [pscustomobject]@{ Hardened = $true; Path = $p; OwnerSid = 'S-1-5-32-544'; Violations = @() } }
                GetEnvironmentFn = { [pscustomobject]@{ SecureBoot = $true; Conflicts = @(); UnidentifiedProcesses = @() } }
                GetHandbackDeviceFn = { if (-not $stR31Seq.Bound) { [pscustomobject]@{ Owner='Intel'; Healthy=$true; InstanceId=$instId; Service='Netwtw14'; Provider='Intel'; Inf='oem34.inf'; OriginalInf='netwtw6e.inf'; Version='23.150.0.4'; Signer='S'; Section='Install_MPCIEX_SO_AX101'; Model='PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11' } } else { [pscustomobject]@{ Owner='MarcoDrop'; Healthy=$true; InstanceId=$instId; Service='WUDFRd'; Provider='MarcoDrop UMDF contributors'; Inf='oem91.inf'; OriginalInf='MarcoDropAx101AcpiProbe.inf'; Version=$vOut; Signer='S'; Section='AcpiA1Probe.NT'; Model='PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11' } } }.GetNewClosure()
                TestHandbackBaselineFn = { param($b,$d) }; VerifyIntelCandidateFn = { param($s) 'CandidateVerified' }
                GetWirelessStatusFn = { param($s) [pscustomobject]@{ WlanDriverResponding = (-not $stR31Seq.Bound); Status = 'Disconnected'; WiredUp = $true } }.GetNewClosure()
                ReadDevicePropsFn = {
                    param($id)
                    if (-not $stR31Seq.Bound) { return @{ InstanceId = $instId; HardwareIds = @('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'); Service = 'Netwtw14'; DriverProvider = 'Intel'; DriverVersion = '23.150.0.4'; DriverInfPath = 'oem34.inf'; OriginalInf = 'netwtw6e.inf'; PDOName = '\Device\NTPNP_PCI0012'; DevNodeStatus = [uint32]0x0180200A; ProblemCode = 0; Healthy = $true; LastArrivalDate = $arrR31.AddMinutes(-5) } }
                    return @{ InstanceId = $instId; HardwareIds = @('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'); Service = 'WUDFRd'; DriverProvider = 'MarcoDrop UMDF contributors'; DriverVersion = $vOut; DriverInfPath = 'oem91.inf'; OriginalInf = 'MarcoDropAx101AcpiProbe.inf'; PDOName = '\Device\NTPNP_PCI0012'; DriverInfSection = 'AcpiA1Probe.NT'; DevNodeStatus = [uint32]0x0180200A; ProblemCode = 0; Healthy = $true; LastArrivalDate = $arrR31 }
                }.GetNewClosure()
                InspectStoreInfFn = { param($inf) if ($inf -eq 'oem91.inf') { return $pkgIdNoInf }; return $null }.GetNewClosure()
                CertStoreAdapter = $caR31Seq; IsPidAliveFn = { param($p) $p -eq $PID }
                StagePackageFn = { param($i,$h,$w) [pscustomobject]@{ PublishedInf = 'oem91.inf'; Added = $true; PackageIdentity = $pkgIdNoInf } }.GetNewClosure()
                RemovePackageFn = { param($i,$e) $stR31Seq.Pkg++; [pscustomobject]@{ Cleaned = $true; RemovedNow = $true; Disposition = 'Removed' } }.GetNewClosure()
                SelectIdentityFn = { param($a,$b,$c,$d) $stR31Seq.Bound = $true; return 'InstalledPendingVerification' }.GetNewClosure()
                WaitInterfaceReadyFn = { param($id) return '\\?\PCI#VEN_8086&DEV_7A70#R31SEQ2#{7d31e0c4-54b7-43b8-9f1e-2c62b9a1a101}' }
                InvokeIoctlFn = { param($a,$b,$c,$d) return [pscustomobject]@{ InterfaceFound = $true; Completed = $true; OuterRequestCompleted = $true; OuterDeadlineReached = $false; CancelIoExAttempted = $false; CancelIoExSucceeded = $false; OuterCancelCompleted = $false; Win32Error = 0; BytesReturned = 16608; HostSendStartUtc100ns = 100; HostCancelObservedUtc100ns = 0; HostReturnUtc100ns = 200; RawRecordBytes = $mockSeq2Bytes } }.GetNewClosure()
                AuthorizeHandbackFn = { throw 'Must not authorize handback in host finally for unattributed seq=2 reply' }
                SelectIntelAfterProbeFn = { param($a,$b,$c) $stR31Seq.Hb++; throw 'Must not restore in host finally for unattributed seq=2 reply' }.GetNewClosure()
                FinishIdentityTrialFn = { param($a,$b) }; DiagnosticAuditFn = { param($a,$b,$c) [pscustomobject]@{} }
            }
        $eligSeq2Dead = Test-A1SessionCleanupEligibility -Record $null -ManifestPath $resR31Seq.WatchdogHandle.ManifestPath -LedgerPath $resR31Seq.WatchdogHandle.ActiveOwnerPath -InstanceId $instId -OwnerConfirmedDead $true
        Assert-A1 (
            $resR31Seq.Report.Decision.Classification -ceq 'UnattributedReplyOperationMismatch' -and
            $resR31Seq.Report.WrddReplyOperationMatched -eq $false -and
            $null -eq $resR31Seq.Report.RawEvidenceFile -and
            $null -ne $resR31Seq.Report.QuarantinedEvidenceFile -and
            $resR31Seq.Report.ActionCounts.LowerCompletionObserved -eq 0 -and
            $stR31Seq.Hb -eq 0 -and $stR31Seq.Pkg -eq 0 -and $stR31Seq.Cert -eq 0 -and
            $eligSeq2Dead.CanInitiateHandback -eq $true -and $eligSeq2Dead.CanCommitCleanup -eq $false -and $eligSeq2Dead.Reason -ceq 'A1DrainOrCompletionUnconfirmed'
        ) 'R31 P1-2: Wrong-seq=2 reply is quarantined, never credits seq=1 completion, defers host 0/0/0, and requires independent drain before cleanup'
        $decStatInvalid = Resolve-AcpiA1RunDecision -Observation @{
            PolicyMode = 1; ExpectedPolicyMode = 1; TargetPdoVerified = $true; RequestFormatted = $true; RequestSubmitted = $true
            FrameworkRejectedBeforeForward = $false; RequestDeadline2sReached = $false; CancelRequestedOrObserved = $false
            ActualCompletionObserved = $true; CompletionStatusValid = $false; SessionDeadline6sReached = $false
            HostOrDriverExited = $false; SafeRemoveOrDrainConfirmed = $true; HandbackRestoredHealthyIntel = $true
            CompletionNtStatus = 0; RawOutputBytes = $cnBytes
        }
        Assert-A1 ($decStatInvalid.Classification -ceq 'CompletedStatusInvalid' -and (-not $decStatInvalid.WrddSemanticValid) -and (-not $decStatInvalid.CompletionStatusValid)) 'R31 P1-2: CompletionStatusValid=false refuses TargetValidWrdd even when CompletionNtStatus=0'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'R31_P1_2_Seq2AndStatusInvalid_Unattributed'; Ioctl = 1; HandbackInstall = 0; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = 0; CertsRemoved = 0; WatchdogRevoked = 0; StopRadioCalls = 0; DiskPending = 1; Passed = $true })

        # --- R31 P1-3A: 160B identity reply with Policy 0 + wrong PDO PCI9999 + buf[48]=1 decodes ALL fields without FormatInvalid masking ---
        $combIdBuf = [byte[]]::new(160)
        [BitConverter]::GetBytes([uint32]0x3141444D).CopyTo($combIdBuf, 0); [BitConverter]::GetBytes([uint32]2).CopyTo($combIdBuf, 4); [BitConverter]::GetBytes([uint32]160).CopyTo($combIdBuf, 8)
        [BitConverter]::GetBytes([uint32]0).CopyTo($combIdBuf, 12); [BitConverter]::GetBytes([uint32]1).CopyTo($combIdBuf, 16)
        $combIdBuf[20] = 1; $combIdBuf[21] = 1; $combIdBuf[48] = 1
        [BitConverter]::GetBytes([uint64]0xA1310001L).CopyTo($combIdBuf, 24); [BitConverter]::GetBytes([uint64]0xB1310001L).CopyTo($combIdBuf, 32); [BitConverter]::GetBytes([int64]$arrR31Ticks).CopyTo($combIdBuf, 40)
        $badPdoB = [Text.Encoding]::ASCII.GetBytes('\Device\NTPNP_PCI9999'); [Buffer]::BlockCopy($badPdoB, 0, $combIdBuf, 64, $badPdoB.Length)
        $parsedCombId = [MarcoDrop.AcpiA1Client]::ParseIdentityResponseBytes($combIdBuf, [uint32]160, '\\?\TEST#COMB')
        Assert-A1 (
            $parsedCombId.HeaderAndSizeValid -eq $true -and $parsedCombId.FormatInvalid -eq $false -and
            $parsedCombId.Succeeded -eq $false -and $parsedCombId.PolicyMode -eq 0 -and
            $parsedCombId.PdoNameAscii -ceq '\Device\NTPNP_PCI9999' -and $parsedCombId.ZeroTxInvariantViolated -eq $true
        ) 'R31 P1-3A: 160B valid-header identity reply decodes Policy 0, wrong PDO, and ZeroTx flag without setting FormatInvalid'
        $short159 = [byte[]]::new(159); [Buffer]::BlockCopy($combIdBuf, 0, $short159, 0, 159)
        $parsedShort159 = [MarcoDrop.AcpiA1Client]::ParseIdentityResponseBytes($short159, [uint32]159, '\\?\TEST#159')
        Assert-A1 ($parsedShort159.HeaderAndSizeValid -eq $false -and $parsedShort159.FormatInvalid -eq $true) 'R31 P1-3A: Genuine 159B short packet stays FormatInvalid=true'

        # --- R31 P2-1: Win32AcpiA1NativeTransport invalid handle returns TransportMethodEntered=true, WrddUpperIoctlSent=false, Win32Error=6 ---
        $w32Tx = New-Object MarcoDrop.Win32AcpiA1NativeTransport
        $badSafeH = New-Object Microsoft.Win32.SafeHandles.SafeFileHandle ([IntPtr](-1)), $false
        $req136 = [MarcoDrop.AcpiA1Client]::BuildEvalWrddRequestBytes([uint32]1, [uint32]1, [uint64]0xA1310001L, [uint64]0xB1310001L, '\Device\NTPNP_PCI0012')
        $w32BadRes = $w32Tx.EvalWrddOverlappedOnHandle($badSafeH, '\\?\TEST#BADH', $req136, 6000)
        $badSafeH.Dispose()
        Assert-A1 ($w32BadRes.TransportMethodEntered -eq $true -and $w32BadRes.WrddUpperIoctlSent -eq $false -and $w32BadRes.Win32Error -eq 6) 'R31 P2-1: Win32 transport invalid handle reports TransportMethodEntered=true, WrddUpperIoctlSent=false, Win32Error=6'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'R31_P1_3A_And_P2_1_IdentityDecodeAndInvalidHandle'; Ioctl = 0; HandbackInstall = 0; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = 0; CertsRemoved = 0; WatchdogRevoked = 0; StopRadioCalls = 0; DiskPending = 0; Passed = $true })

        # --- R32 P1-1: Win32 shared monotonic deadline (250ms remaining + 450ms submit delay) & WAIT_FAILED safe bounded cancel ---
        $w32R32SubmitDelay = New-Object MarcoDrop.Win32AcpiA1NativeTransport
        $w32DelayBox = [pscustomobject]@{ LastErr = 0; WaitCalls = [System.Collections.Generic.List[uint32]]::new(); CancelCalls = 0; OvlCalls = 0; BlockingWaitSeen = $false }
        $w32R32SubmitDelay.DeviceIoControlHook = [MarcoDrop.Win32DeviceIoControlHook]{
            param($dev, $code, $inBuf, $inLen, $outBuf, $outLen, $retBox, $ovl)
            Start-Sleep -Milliseconds 450
            $retBox[0] = [uint32]0
            $w32DelayBox.LastErr = 997
            return $false
        }.GetNewClosure()
        $w32R32SubmitDelay.WaitForSingleObjectHook = [MarcoDrop.Win32WaitForSingleObjectHook]{
            param($hEv, $ms)
            $w32DelayBox.WaitCalls.Add([uint32]$ms)
            return [uint32]258 # WAIT_TIMEOUT on cancel wait -> stays in-flight
        }.GetNewClosure()
        $w32R32SubmitDelay.CancelIoExHook = [MarcoDrop.Win32CancelIoExHook]{
            param($dev, $ovl)
            $w32DelayBox.CancelCalls++
            return $true
        }.GetNewClosure()
        $w32R32SubmitDelay.GetOverlappedResultHook = [MarcoDrop.Win32GetOverlappedResultHook]{
            param($dev, $ovl, $retBox, $wait)
            $w32DelayBox.OvlCalls++
            if ($wait) { $w32DelayBox.BlockingWaitSeen = $true }
            $retBox[0] = [uint32]0
            return $false
        }.GetNewClosure()
        $w32R32SubmitDelay.GetLastWin32ErrorHook = [MarcoDrop.Win32GetLastErrorHook]{ return [int]$w32DelayBox.LastErr }.GetNewClosure()
        $dummyValidH = New-Object Microsoft.Win32.SafeHandles.SafeFileHandle ([IntPtr]0x1234), $false
        $swR32Delay = [Diagnostics.Stopwatch]::StartNew()
        $resR32Delay = $w32R32SubmitDelay.EvalWrddOverlappedOnHandle($dummyValidH, '\\?\TEST#R32DELAY', $req136, $swR32Delay, 250)
        $swR32Delay.Stop()
        Assert-A1 (
            $resR32Delay.FirstWaitSkippedExpiredAfterSubmit -eq $true -and
            $resR32Delay.FirstWaitTimeoutMs -eq 0 -and
            $resR32Delay.OuterDeadlineReached -eq $true -and
            $resR32Delay.CancelIoExAttempted -eq $true -and
            $w32DelayBox.CancelCalls -eq 1 -and
            $w32DelayBox.WaitCalls.Count -eq 1 -and $w32DelayBox.WaitCalls[0] -eq 5000 -and
            $w32DelayBox.OvlCalls -eq 0 -and (-not $w32DelayBox.BlockingWaitSeen) -and
            $resR32Delay.CancelTriggerElapsedMs -lt 650 -and
            $resR32Delay.PinnedResourcesHeldInFlight -eq $true -and
            (-not $resR32Delay.OuterRequestCompleted) -and $resR32Delay.Win32Error -eq 1460
        ) 'R32 P1-1: Win32 transport skips first wait when submit exceeds remaining 250ms budget and cancels immediately'

        $w32R32WaitFail = New-Object MarcoDrop.Win32AcpiA1NativeTransport
        $w32WfBox = [pscustomobject]@{ LastErr = 0; WaitCalls = [System.Collections.Generic.List[uint32]]::new(); CancelCalls = 0; OvlCalls = 0; BlockingWaitSeen = $false }
        $w32R32WaitFail.DeviceIoControlHook = [MarcoDrop.Win32DeviceIoControlHook]{
            param($dev, $code, $inBuf, $inLen, $outBuf, $outLen, $retBox, $ovl)
            $retBox[0] = [uint32]0
            $w32WfBox.LastErr = 997
            return $false
        }.GetNewClosure()
        $w32R32WaitFail.WaitForSingleObjectHook = [MarcoDrop.Win32WaitForSingleObjectHook]{
            param($hEv, $ms)
            $w32WfBox.WaitCalls.Add([uint32]$ms)
            $w32WfBox.LastErr = 6
            return [uint32]::MaxValue
        }.GetNewClosure()
        $w32R32WaitFail.CancelIoExHook = [MarcoDrop.Win32CancelIoExHook]{
            param($dev, $ovl)
            $w32WfBox.CancelCalls++
            return $true
        }.GetNewClosure()
        $w32R32WaitFail.GetOverlappedResultHook = [MarcoDrop.Win32GetOverlappedResultHook]{
            param($dev, $ovl, $retBox, $wait)
            $w32WfBox.OvlCalls++
            if ($wait) { $w32WfBox.BlockingWaitSeen = $true }
            $retBox[0] = [uint32]0
            return $false
        }.GetNewClosure()
        $w32R32WaitFail.GetLastWin32ErrorHook = [MarcoDrop.Win32GetLastErrorHook]{ return [int]$w32WfBox.LastErr }.GetNewClosure()
        $resR32Wf = $w32R32WaitFail.EvalWrddOverlappedOnHandle($dummyValidH, '\\?\TEST#R32WF', $req136, 250)
        $dummyValidH.Dispose()
        Assert-A1 (
            $resR32Wf.FirstWaitFailed -eq $true -and $resR32Wf.FirstWaitWin32Error -eq 6 -and
            $resR32Wf.CancelIoExAttempted -eq $true -and $w32WfBox.CancelCalls -eq 1 -and
            $w32WfBox.OvlCalls -eq 0 -and (-not $w32WfBox.BlockingWaitSeen) -and
            (-not $resR32Wf.BlockingGetOverlappedWaitUsed) -and
            (-not $resR32Wf.Completed) -and (-not $resR32Wf.OuterRequestCompleted) -and
            $resR32Wf.PinnedResourcesHeldInFlight -eq $true
        ) 'R32 P1-1: Win32 transport handles WAIT_FAILED via bounded cancel without blocking GetOverlappedResult(wait=true)'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'R32_P1_1_Win32MonotonicDeadlineAndWaitFailed'; Ioctl = 2; HandbackInstall = 0; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = 0; CertsRemoved = 0; WatchdogRevoked = 0; StopRadioCalls = 0; DiskPending = 1; Passed = $true })

        # --- R32 P1-2: Contradictory reply flags (Submitted=1, ActualComp=0, FwRej=1) blocked in BOTH host and recovery ---
        $r32CfRoot = [IO.Directory]::CreateDirectory((Join-Path $tempRoot 'r32-contraflags')).FullName
        $r32CfRun = [IO.Directory]::CreateDirectory((Join-Path $r32CfRoot 'run')).FullName
        $r32CfState = [IO.Directory]::CreateDirectory((Join-Path $r32CfRoot 'lease')).FullName
        $env:MARCODROP_DEVICE_LEASE_DIR = $r32CfState
        $stR32Cf = [pscustomobject]@{ Bound = $false; Hb = 0; Pkg = 0; Cert = 0; Certs = [System.Collections.Generic.HashSet[string]]::new() }
        $caR32Cf = [pscustomobject]@{
            Contains = { param($s,$t) $stR32Cf.Certs.Contains("$s`:$t") }.GetNewClosure()
            Add = { param($s,$c) [void]$stR32Cf.Certs.Add("$s`:$($c.Thumbprint.ToUpperInvariant())") }.GetNewClosure()
            RemoveByThumbprint = { param($s,$t) if ($stR32Cf.Certs.Remove("$s`:$t")) { $stR32Cf.Cert++; return $true }; return $false }.GetNewClosure()
        }
        $mockContraBytes = New-MockA1ProbeRecordBytes -PolicyMode 1 -SeqNo 1 -Formatted $true -Submitted $true -FrameworkRejected $true -ActualComp $false -StatusValid $false -PdoName '\Device\NTPNP_PCI0012'
        $resR32Cf = Invoke-AcpiA1WrddProbeSession -PackageDirectory $SignedAllowNullPackageDir -CertificateFile $SignedAllowNullCertFile `
            -ExpectedCertificateSha256 $certShaP1 -ExpectedCatalogSha256 $catShaP1 -IntelBaseline $baselinePath `
            -RunDirectory $r32CfRun -ExpectedPolicyMode AllowNullAndUnknown -RunHardwareTest -TestSeams @{
                SessionId = 'sR32Contra'; StateDirectory = $r32CfState; IsAdminOverride = $true
                AclInspectorFn = { param($p) [pscustomobject]@{ Hardened = $true; Path = $p; OwnerSid = 'S-1-5-32-544'; Violations = @() } }
                GetEnvironmentFn = { [pscustomobject]@{ SecureBoot = $true; Conflicts = @(); UnidentifiedProcesses = @() } }
                GetHandbackDeviceFn = { if (-not $stR32Cf.Bound) { [pscustomobject]@{ Owner='Intel'; Healthy=$true; InstanceId=$instId; Service='Netwtw14'; Provider='Intel'; Inf='oem34.inf'; OriginalInf='netwtw6e.inf'; Version='23.150.0.4'; Signer='S'; Section='Install_MPCIEX_SO_AX101'; Model='PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11' } } else { [pscustomobject]@{ Owner='MarcoDrop'; Healthy=$true; InstanceId=$instId; Service='WUDFRd'; Provider='MarcoDrop UMDF contributors'; Inf='oem91.inf'; OriginalInf='MarcoDropAx101AcpiProbe.inf'; Version=$vOut; Signer='S'; Section='AcpiA1Probe.NT'; Model='PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11' } } }.GetNewClosure()
                TestHandbackBaselineFn = { param($b,$d) }; VerifyIntelCandidateFn = { param($s) 'CandidateVerified' }
                GetWirelessStatusFn = { param($s) [pscustomobject]@{ WlanDriverResponding = (-not $stR32Cf.Bound); Status = 'Disconnected'; WiredUp = $true } }.GetNewClosure()
                ReadDevicePropsFn = {
                    param($id)
                    if (-not $stR32Cf.Bound) { return @{ InstanceId = $instId; HardwareIds = @('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'); Service = 'Netwtw14'; DriverProvider = 'Intel'; DriverVersion = '23.150.0.4'; DriverInfPath = 'oem34.inf'; OriginalInf = 'netwtw6e.inf'; PDOName = '\Device\NTPNP_PCI0012'; DevNodeStatus = [uint32]0x0180200A; ProblemCode = 0; LastArrivalDate = $arrR31.AddMinutes(-5) } }
                    # R32 P2-1: Also verify production ProblemCode=10 + DevNodeStatus=0x01802400 WITHOUT synthetic Healthy key!
                    return @{ InstanceId = $instId; HardwareIds = @('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'); Service = 'WUDFRd'; DriverProvider = 'MarcoDrop UMDF contributors'; DriverVersion = $vOut; DriverInfPath = 'oem91.inf'; OriginalInf = 'MarcoDropAx101AcpiProbe.inf'; PDOName = '\Device\NTPNP_PCI0012'; DriverInfSection = 'AcpiA1Probe.NT'; DevNodeStatus = [uint32]0x01802400; ProblemCode = [uint32]10; LastArrivalDate = $arrR31 }
                }.GetNewClosure()
                InspectStoreInfFn = { param($inf) if ($inf -eq 'oem91.inf') { return $pkgIdNoInf }; return $null }.GetNewClosure()
                CertStoreAdapter = $caR32Cf; IsPidAliveFn = { param($p) $p -eq $PID }
                StagePackageFn = { param($i,$h,$w) [pscustomobject]@{ PublishedInf = 'oem91.inf'; Added = $true; PackageIdentity = $pkgIdNoInf } }.GetNewClosure()
                RemovePackageFn = { param($i,$e) $stR32Cf.Pkg++; [pscustomobject]@{ Cleaned = $true; RemovedNow = $true; Disposition = 'Removed' } }.GetNewClosure()
                SelectIdentityFn = { param($a,$b,$c,$d) $stR32Cf.Bound = $true; return 'InstalledPendingVerification' }.GetNewClosure()
                WaitInterfaceReadyFn = { param($id) return '\\?\PCI#VEN_8086&DEV_7A70#R32CF#{7d31e0c4-54b7-43b8-9f1e-2c62b9a1a101}' }
                InvokeIoctlFn = { param($a,$b,$c,$d) return [pscustomobject]@{ InterfaceFound = $true; Completed = $true; OuterRequestCompleted = $true; OuterDeadlineReached = $false; CancelIoExAttempted = $false; CancelIoExSucceeded = $false; OuterCancelCompleted = $false; Win32Error = 0; BytesReturned = 16608; HostSendStartUtc100ns = 100; HostCancelObservedUtc100ns = 0; HostReturnUtc100ns = 200; RawRecordBytes = $mockContraBytes } }.GetNewClosure()
                AuthorizeHandbackFn = { throw 'Must not authorize handback in host finally for contradictory flags' }
                SelectIntelAfterProbeFn = { param($a,$b,$c) $stR32Cf.Hb++; throw 'Must not restore in host finally for contradictory flags' }.GetNewClosure()
                FinishIdentityTrialFn = { param($a,$b) }; DiagnosticAuditFn = { param($a,$b,$c) [pscustomobject]@{} }
            }
        $eligCfDead = Test-A1SessionCleanupEligibility -Record $null -ManifestPath $resR32Cf.WatchdogHandle.ManifestPath -LedgerPath $resR32Cf.WatchdogHandle.ActiveOwnerPath -InstanceId $instId -OwnerConfirmedDead $true
        Assert-A1 (
            $resR32Cf.Report.Decision.Classification -ceq 'ContradictoryReplyFlags' -and
            $resR32Cf.Report.WrddReplyFlagsConsistent -eq $false -and
            $resR32Cf.Report.ActionCounts.FrameworkRejected -eq 0 -and
            $resR32Cf.Report.ActionCounts.LowerCompletionObserved -eq 0 -and
            $stR32Cf.Hb -eq 0 -and $stR32Cf.Pkg -eq 0 -and $stR32Cf.Cert -eq 0 -and
            $eligCfDead.CanInitiateHandback -eq $true -and $eligCfDead.CanCommitCleanup -eq $false -and $eligCfDead.Reason -ceq 'A1DrainOrCompletionUnconfirmed' -and
            $resR32Cf.Report.ObservedHealthy -eq $false -and
            $resR32Cf.Report.ObservedHealthSource -ceq 'DerivedFromDevNodeAndProblemCode' -and
            $resR32Cf.Report.ObservedProblemCode -eq 10 -and
            $resR32Cf.Report.ObservedDevNodeStatusHex -ceq '0x01802400' -and
            @($resR32Cf.Report.ObservedPnpDiagnostics).Count -ge 1 -and
            $resR32Cf.Report.TargetPdoConflict -eq $false
        ) 'R32 P1-2 & P2-1: Contradictory flags defer cleanup until independent drain, AND production ProblemCode=10/DevNodeStatus=0x01802400 derives ObservedHealthy=false without TargetPdoConflict'

        # --- R32 P2-2: InformationBytes=0 + RawOutputLength=40 refuses TargetValidWrdd and normal raw archive ---
        $mockInfo0Raw40 = New-MockA1ProbeRecordBytes -PolicyMode 1 -SeqNo 1 -CompNt 0 -InformationBytesOverride ([uint32]0) -RawOutput $cnBytes -PdoName '\Device\NTPNP_PCI0012'
        $parsedI0R40 = ConvertFrom-AcpiA1ProbeRecordBytes -Bytes $mockInfo0Raw40
        $decI0R40 = Resolve-AcpiA1RunDecision -Observation @{
            PolicyMode = 1; ExpectedPolicyMode = 1; TargetPdoVerified = $true; RequestFormatted = $true; RequestSubmitted = $true
            FrameworkRejectedBeforeForward = $false; RequestDeadline2sReached = $false; CancelRequestedOrObserved = $false
            ActualCompletionObserved = $true; CompletionStatusValid = $true; SessionDeadline6sReached = $false
            HostOrDriverExited = $false; SafeRemoveOrDrainConfirmed = $true; HandbackRestoredHealthyIntel = $true
            CompletionNtStatus = 0; InformationBytes = $parsedI0R40.InformationBytes; RawOutputLength = $parsedI0R40.RawOutputLength; RawOutputBytes = $parsedI0R40.RawOutputBytes
        }
        Assert-A1 (
            $parsedI0R40.InformationBytes -eq 0 -and $parsedI0R40.RawOutputLength -eq 40 -and
            $decI0R40.Classification -ceq 'CompletedPayloadLengthMismatch' -and
            $decI0R40.TransportCompleted -eq $true -and $decI0R40.WrddSemanticValid -eq $false -and
            $decI0R40.CompletionStatusValid -eq $true -and $decI0R40.SafeToInitiateHandback -eq $true
        ) 'R32 P2-2: InformationBytes=0 with RawOutputLength=40 is classified as CompletedPayloadLengthMismatch (WrddSemanticValid=false, safe handback independent)'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'R32_P1_2_P2_1_P2_2_ContraFlagsDevNodeHealthAndPayloadLength'; Ioctl = 1; HandbackInstall = 0; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = 0; CertsRemoved = 0; WatchdogRevoked = 0; StopRadioCalls = 0; DiskPending = 1; Passed = $true })

        # --- R33 P1-1: Legal FrameworkRejected with ONLY byte 50 (CompletionStatusValid=1) flipped -> ContradictoryReplyFlags, 16608B quarantined, 0/0/0 host, dead-owner requires independent drain (NOT 1/1/2)! ---
        $r33CsvRoot = [IO.Directory]::CreateDirectory((Join-Path $tempRoot 'r33-fwrej-csv1')).FullName
        $r33CsvRun = [IO.Directory]::CreateDirectory((Join-Path $r33CsvRoot 'run')).FullName
        $r33CsvState = [IO.Directory]::CreateDirectory((Join-Path $r33CsvRoot 'lease')).FullName
        $env:MARCODROP_DEVICE_LEASE_DIR = $r33CsvState
        $stR33Csv = [pscustomobject]@{ Bound = $false; Hb = 0; Pkg = 0; Cert = 0; Certs = [System.Collections.Generic.HashSet[string]]::new() }
        $caR33Csv = [pscustomobject]@{
            Contains = { param($s,$t) $stR33Csv.Certs.Contains("$s`:$t") }.GetNewClosure()
            Add = { param($s,$c) [void]$stR33Csv.Certs.Add("$s`:$($c.Thumbprint.ToUpperInvariant())") }.GetNewClosure()
            RemoveByThumbprint = { param($s,$t) if ($stR33Csv.Certs.Remove("$s`:$t")) { $stR33Csv.Cert++; return $true }; return $false }.GetNewClosure()
        }
        $tamperedFwRejBytes = New-MockA1ProbeRecordBytes -PolicyMode 1 -SeqNo 1 -Formatted $true -Submitted $false -FrameworkRejected $true -ActualComp $false -StatusValid $false -FormatNt 0xC0000010 -PdoName '\Device\NTPNP_PCI0012'
        $tamperedFwRejBytes[50] = [byte]1 # ONLY byte 50 (completionStatusValid) flipped from 0 to 1!
        $resR33Csv = Invoke-AcpiA1WrddProbeSession -PackageDirectory $SignedAllowNullPackageDir -CertificateFile $SignedAllowNullCertFile `
            -ExpectedCertificateSha256 $certShaP1 -ExpectedCatalogSha256 $catShaP1 -IntelBaseline $baselinePath `
            -RunDirectory $r33CsvRun -ExpectedPolicyMode AllowNullAndUnknown -RunHardwareTest -TestSeams @{
                SessionId = 'sR33FwRejCsv1'; StateDirectory = $r33CsvState; IsAdminOverride = $true
                AclInspectorFn = { param($p) [pscustomobject]@{ Hardened = $true; Path = $p; OwnerSid = 'S-1-5-32-544'; Violations = @() } }
                GetEnvironmentFn = { [pscustomobject]@{ SecureBoot = $true; Conflicts = @(); UnidentifiedProcesses = @() } }
                GetHandbackDeviceFn = { if (-not $stR33Csv.Bound) { [pscustomobject]@{ Owner='Intel'; Healthy=$true; InstanceId=$instId; Service='Netwtw14'; Provider='Intel'; Inf='oem34.inf'; OriginalInf='netwtw6e.inf'; Version='23.150.0.4'; Signer='S'; Section='Install_MPCIEX_SO_AX101'; Model='PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11' } } else { [pscustomobject]@{ Owner='MarcoDrop'; Healthy=$true; InstanceId=$instId; Service='WUDFRd'; Provider='MarcoDrop UMDF contributors'; Inf='oem91.inf'; OriginalInf='MarcoDropAx101AcpiProbe.inf'; Version=$vOut; Signer='S'; Section='AcpiA1Probe.NT'; Model='PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11' } } }.GetNewClosure()
                TestHandbackBaselineFn = { param($b,$d) }; VerifyIntelCandidateFn = { param($s) 'CandidateVerified' }
                GetWirelessStatusFn = { param($s) [pscustomobject]@{ WlanDriverResponding = (-not $stR33Csv.Bound); Status = 'Disconnected'; WiredUp = $true } }.GetNewClosure()
                ReadDevicePropsFn = {
                    param($id)
                    if (-not $stR33Csv.Bound) { return @{ InstanceId = $instId; HardwareIds = @('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'); Service = 'Netwtw14'; DriverProvider = 'Intel'; DriverVersion = '23.150.0.4'; DriverInfPath = 'oem34.inf'; OriginalInf = 'netwtw6e.inf'; PDOName = '\Device\NTPNP_PCI0012'; DevNodeStatus = [uint32]0x0180200A; ProblemCode = 0; LastArrivalDate = $arrR31.AddMinutes(-5) } }
                    return @{ InstanceId = $instId; HardwareIds = @('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'); Service = 'WUDFRd'; DriverProvider = 'MarcoDrop UMDF contributors'; DriverVersion = $vOut; DriverInfPath = 'oem91.inf'; OriginalInf = 'MarcoDropAx101AcpiProbe.inf'; PDOName = '\Device\NTPNP_PCI0012'; DriverInfSection = 'AcpiA1Probe.NT'; DevNodeStatus = [uint32]0x0180200A; ProblemCode = 0; LastArrivalDate = $arrR31 }
                }.GetNewClosure()
                InspectStoreInfFn = { param($inf) if ($inf -eq 'oem91.inf') { return $pkgIdNoInf }; return $null }.GetNewClosure()
                CertStoreAdapter = $caR33Csv; IsPidAliveFn = { param($p) $p -eq $PID }
                StagePackageFn = { param($i,$h,$w) [pscustomobject]@{ PublishedInf = 'oem91.inf'; Added = $true; PackageIdentity = $pkgIdNoInf } }.GetNewClosure()
                RemovePackageFn = { param($i,$e) $stR33Csv.Pkg++; throw 'Must not clean on FwRej+CompletionStatusValid=1' }.GetNewClosure()
                SelectIdentityFn = { param($a,$b,$c,$d) $stR33Csv.Bound = $true; return 'InstalledPendingVerification' }.GetNewClosure()
                WaitInterfaceReadyFn = { param($id) return '\\?\PCI#VEN_8086&DEV_7A70#R33CSV#{7d31e0c4-54b7-43b8-9f1e-2c62b9a1a101}' }
                InvokeIoctlFn = { param($a,$b,$c,$d) return [pscustomobject]@{ InterfaceFound = $true; Completed = $true; OuterRequestCompleted = $true; OuterDeadlineReached = $false; CancelIoExAttempted = $false; CancelIoExSucceeded = $false; OuterCancelCompleted = $false; Win32Error = 0; BytesReturned = 16608; HostSendStartUtc100ns = 100; HostCancelObservedUtc100ns = 0; HostReturnUtc100ns = 200; RawRecordBytes = $tamperedFwRejBytes } }.GetNewClosure()
                AuthorizeHandbackFn = { throw 'Must not authorize handback in host finally for FwRej+CompletionStatusValid=1' }
                SelectIntelAfterProbeFn = { param($a,$b,$c) $stR33Csv.Hb++; throw 'Must not restore in host finally for FwRej+CompletionStatusValid=1' }.GetNewClosure()
                FinishIdentityTrialFn = { param($a,$b) }; DiagnosticAuditFn = { param($a,$b,$c) [pscustomobject]@{} }
            }
        $eligR33CsvDead = Test-A1SessionCleanupEligibility -Record $null -ManifestPath $resR33Csv.WatchdogHandle.ManifestPath -LedgerPath $resR33Csv.WatchdogHandle.ActiveOwnerPath -InstanceId $instId -OwnerConfirmedDead $true
        $manR33Csv = [IO.File]::ReadAllText($resR33Csv.WatchdogHandle.ManifestPath, [Text.Encoding]::UTF8) | ConvertFrom-Json
        Assert-A1 (
            $resR33Csv.Report.Decision.Classification -ceq 'ContradictoryReplyFlags' -and
            $resR33Csv.Report.Decision.EligibleForOptionBFallbackReview -eq $false -and
            $resR33Csv.Report.WrddReplyFlagsConsistent -eq $false -and
            $null -ne $resR33Csv.Report.QuarantinedEvidenceFile -and
            $resR33Csv.Report.QuarantinedEvidenceFile.BytesWritten -eq 16608 -and
            $resR33Csv.Report.QuarantinedEvidenceFile.PayloadScope -ceq 'FullProbeRecord16608B' -and
            $stR33Csv.Hb -eq 0 -and $stR33Csv.Pkg -eq 0 -and $stR33Csv.Cert -eq 0 -and
            [bool]$manR33Csv.A1ProbeState.ReplyCompletionStatusValid -eq $true -and
            [bool]$manR33Csv.A1ProbeState.ReplyActualCompletionObserved -eq $false -and
            [bool]$manR33Csv.A1ProbeState.LowerFrameworkRejected -eq $false -and
            [bool]$manR33Csv.A1ProbeState.SafeRemoveOrDrainConfirmed -eq $false -and
            $eligR33CsvDead.CanInitiateHandback -eq $true -and $eligR33CsvDead.CanCommitCleanup -eq $false -and
            $eligR33CsvDead.Reason -ceq 'A1DrainOrCompletionUnconfirmed'
        ) 'R33 P1-1: FrameworkRejected with byte 50 (CompletionStatusValid=1) is rejected as ContradictoryReplyFlags (allowB=false), quarantines 16608B original, persists 5 raw reply flags, and blocks dead-owner cleanup until independent drain'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'R33_P1_1_FwRejCompletionStatusValid1_BlockedAndQuarantined'; Ioctl = 1; HandbackInstall = 0; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = 0; CertsRemoved = 0; WatchdogRevoked = 0; StopRadioCalls = 0; DiskPending = 1; Passed = $true })

        # --- R33 P1-2 & P2-2: Independent deadline monitor cancels DURING blocking DeviceIoControl + AcpiA1InFlightIoLease ownership/reclaim + CancelFailed(1168)+NormalSuccess separation ---
        if (-not ('MarcoDropR33Win32HookProbe' -as [type])) {
            Add-Type -TypeDefinition @"
using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Win32.SafeHandles;

public sealed class MarcoDropR33Win32HookProbe {
    public Stopwatch Sw;
    public int SubmitSleepBeforeSampleMs;
    public int SubmitSleepAfterSampleMs;
    public bool SubmitImmediateSuccess;
    public uint SubmitReturnBytes;
    public int SubmitErrorCode = 997;
    public bool CancelReturnsOk = true;
    public int CancelErrorCode = 0;
    public uint Wait1Result = 0u;
    public uint CancelWaitResult = 258u;
    public bool OvlReturnsOk = false;
    public uint OvlReturnBytes = 0u;
    public int OvlErrorCode = 996;
    public byte[] OutPayload;

    public int CancelCalls = 0;
    public int CancelCallsAtMidSubmitSample = -1;
    public long FirstCancelElapsedMs = -1;
    public long SubmitReturnElapsedMs = -1;
    public int WaitCalls = 0;
    public int OvlCalls = 0;
    public int LastErr = 0;
    private int _waitStep = 0;

    public bool OnDeviceIoControl(SafeFileHandle dev, uint code, IntPtr inBuf, uint inLen, IntPtr outBuf, uint outLen, uint[] retBox, IntPtr ovl) {
        if (SubmitSleepBeforeSampleMs > 0) Thread.Sleep(SubmitSleepBeforeSampleMs);
        CancelCallsAtMidSubmitSample = Volatile.Read(ref CancelCalls);
        if (SubmitSleepAfterSampleMs > 0) Thread.Sleep(SubmitSleepAfterSampleMs);
        SubmitReturnElapsedMs = Sw != null ? Sw.ElapsedMilliseconds : 0L;
        if (SubmitImmediateSuccess) {
            if (OutPayload != null && OutPayload.Length > 0 && outBuf != IntPtr.Zero) {
                int copyLen = (int)Math.Min((long)OutPayload.Length, (long)outLen);
                Marshal.Copy(OutPayload, 0, outBuf, copyLen);
                retBox[0] = (uint)copyLen;
            } else {
                retBox[0] = SubmitReturnBytes;
            }
            LastErr = 0;
            return true;
        }
        retBox[0] = 0u;
        LastErr = SubmitErrorCode;
        return false;
    }

    public bool OnCancelIoEx(SafeFileHandle dev, IntPtr ovl) {
        int c = Interlocked.Increment(ref CancelCalls);
        if (c == 1 && Sw != null) {
            Interlocked.CompareExchange(ref FirstCancelElapsedMs, Sw.ElapsedMilliseconds, -1L);
        }
        if (!CancelReturnsOk) LastErr = CancelErrorCode;
        return CancelReturnsOk;
    }

    public uint OnWaitForSingleObject(IntPtr handle, uint ms) {
        int step = Interlocked.Increment(ref _waitStep);
        Interlocked.Increment(ref WaitCalls);
        return step == 1 ? Wait1Result : CancelWaitResult;
    }

    public bool OnGetOverlappedResult(SafeFileHandle dev, IntPtr ovl, uint[] retBox, bool wait) {
        Interlocked.Increment(ref OvlCalls);
        if (OvlReturnsOk) {
            if (OutPayload != null && OutPayload.Length > 0) {
                retBox[0] = (uint)OutPayload.Length;
            } else {
                retBox[0] = OvlReturnBytes;
            }
            LastErr = 0;
            return true;
        }
        retBox[0] = OvlReturnBytes;
        LastErr = OvlErrorCode;
        return false;
    }

    public int OnGetLastError() { return LastErr; }
}
"@
        }
        $bindProbeToTransport = {
            param($Tx, $Probe)
            $Tx.DeviceIoControlHook = [Delegate]::CreateDelegate([MarcoDrop.Win32DeviceIoControlHook], $Probe, 'OnDeviceIoControl')
            $Tx.CancelIoExHook = [Delegate]::CreateDelegate([MarcoDrop.Win32CancelIoExHook], $Probe, 'OnCancelIoEx')
            $Tx.WaitForSingleObjectHook = [Delegate]::CreateDelegate([MarcoDrop.Win32WaitForSingleObjectHook], $Probe, 'OnWaitForSingleObject')
            $Tx.GetOverlappedResultHook = [Delegate]::CreateDelegate([MarcoDrop.Win32GetOverlappedResultHook], $Probe, 'OnGetOverlappedResult')
            $Tx.GetLastWin32ErrorHook = [Delegate]::CreateDelegate([MarcoDrop.Win32GetLastErrorHook], $Probe, 'OnGetLastError')
        }
        $dummyValidHR33 = New-Object Microsoft.Win32.SafeHandles.SafeFileHandle ([IntPtr]0x5678), $false
        try {
            # (a) Blocking DeviceIoControl past 250ms budget -> monitor cancels AT ~250ms BEFORE submit returns at ~500ms; returns pending + lease retained until reclaimed!
            $txBlkPend = New-Object MarcoDrop.Win32AcpiA1NativeTransport
            $prBlkPend = New-Object MarcoDropR33Win32HookProbe
            $prBlkPend.SubmitSleepBeforeSampleMs = 360
            $prBlkPend.SubmitSleepAfterSampleMs = 140
            $prBlkPend.SubmitImmediateSuccess = $false
            $prBlkPend.SubmitErrorCode = 997
            $prBlkPend.Wait1Result = [uint32]258 # cancel wait times out -> stays in-flight
            & $bindProbeToTransport $txBlkPend $prBlkPend
            $swBlkPend = [Diagnostics.Stopwatch]::StartNew()
            $prBlkPend.Sw = $swBlkPend
            $resBlkPend = $txBlkPend.EvalWrddOverlappedOnHandle($dummyValidHR33, '\\?\TEST#R33BLKPEND', $req136, $swBlkPend, 250)
            $swBlkPend.Stop()
            $leaseBlk = $resBlkPend.InFlightIoLease
            Assert-A1 (
                $resBlkPend.DeadlineMonitorArmed -eq $true -and
                $resBlkPend.DeadlineMonitorTriggered -eq $true -and
                $resBlkPend.CancelInitiatedDuringSubmit -eq $true -and
                $prBlkPend.CancelCallsAtMidSubmitSample -eq 1 -and
                $prBlkPend.FirstCancelElapsedMs -ge 230 -and $prBlkPend.FirstCancelElapsedMs -lt $prBlkPend.SubmitReturnElapsedMs -and
                $resBlkPend.OuterDeadlineReached -eq $true -and
                $resBlkPend.EventHandleRetainedInFlight -eq $true -and
                $resBlkPend.PinnedResourcesHeldInFlight -eq $true -and
                $null -ne $leaseBlk -and $leaseBlk.EventHandleStillOpen -eq $true -and $leaseBlk.PinnedBuffersHeld -eq $true -and (-not $leaseBlk.IsReleased)
            ) 'R33 P1-2 & P2-2: Monitor triggers CancelIoEx DURING blocking DeviceIoControl before submit returns, and retains EventHandle + pinned buffers in AcpiA1InFlightIoLease while in-flight'
            # Simulate late completion (995) and verify lease reclaims cleanly!
            $prBlkPend.OvlReturnsOk = $false; $prBlkPend.OvlErrorCode = 995
            $reclaimedOk = $leaseBlk.TryReclaimCompleted()
            Assert-A1 ($reclaimedOk -and $leaseBlk.IsReleased -and (-not $leaseBlk.EventHandleStillOpen) -and (-not $leaseBlk.PinnedBuffersHeld) -and $leaseBlk.LateCompletionObserved -and $leaseBlk.LateWin32Error -eq 995) 'R33 P2-2: AcpiA1InFlightIoLease reclaims event handle & pinned buffers once late completion arrives'

            # (b) Blocking DeviceIoControl past 250ms budget returning LATE SYNCHRONOUS SUCCESS -> monitor cancelled during submit, OuterDeadlineReached=true, LateSynchronousCompletionAfterDeadline=true, OuterCancelCompleted=false!
            $txBlkSync = New-Object MarcoDrop.Win32AcpiA1NativeTransport
            $prBlkSync = New-Object MarcoDropR33Win32HookProbe
            $prBlkSync.SubmitSleepBeforeSampleMs = 360
            $prBlkSync.SubmitSleepAfterSampleMs = 140
            $prBlkSync.SubmitImmediateSuccess = $true
            $prBlkSync.SubmitReturnBytes = [uint32]0
            & $bindProbeToTransport $txBlkSync $prBlkSync
            $swBlkSync = [Diagnostics.Stopwatch]::StartNew()
            $prBlkSync.Sw = $swBlkSync
            $resBlkSync = $txBlkSync.EvalWrddOverlappedOnHandle($dummyValidHR33, '\\?\TEST#R33BLKSYNC', $req136, $swBlkSync, 250)
            $swBlkSync.Stop()
            Assert-A1 (
                $resBlkSync.DeadlineMonitorTriggered -eq $true -and
                $resBlkSync.CancelInitiatedDuringSubmit -eq $true -and
                $prBlkSync.CancelCallsAtMidSubmitSample -eq 1 -and
                $resBlkSync.OuterDeadlineReached -eq $true -and
                $resBlkSync.LateSynchronousCompletionAfterDeadline -eq $true -and
                $resBlkSync.Completed -eq $true -and $resBlkSync.OuterRequestCompleted -eq $true -and
                $resBlkSync.OuterCancelCompleted -eq $false -and
                $resBlkSync.OuterRequestOutcome -ceq 'CompletedZeroBytes' -and
                (-not $resBlkSync.PinnedResourcesHeldInFlight) -and (-not $resBlkSync.EventHandleRetainedInFlight)
            ) 'R33 P1-2 & P2-2: Blocking submit returning late synchronous success triggers monitor cancel during submit, marks OuterDeadlineReached=true & OuterCancelCompleted=false, and releases lease'

            # (c) P2-2: CancelIoEx returns false / 1168 (ERROR_NOT_FOUND) while request completes normally -> OuterCancelCompleted=false, CancelOutcome separated from OuterRequestOutcome!
            $txC1168 = New-Object MarcoDrop.Win32AcpiA1NativeTransport
            $prC1168 = New-Object MarcoDropR33Win32HookProbe
            $prC1168.SubmitImmediateSuccess = $false; $prC1168.SubmitErrorCode = 997
            $prC1168.Wait1Result = [uint32]258; $prC1168.CancelWaitResult = [uint32]0
            $prC1168.CancelReturnsOk = $false; $prC1168.CancelErrorCode = 1168
            $prC1168.OvlReturnsOk = $true; $prC1168.OutPayload = (New-MockA1ProbeRecordBytes -PolicyMode 1 -CompNt 0 -RawOutput $cnBytes)
            & $bindProbeToTransport $txC1168 $prC1168
            $resC1168 = $txC1168.EvalWrddOverlappedOnHandle($dummyValidHR33, '\\?\TEST#R33C1168', $req136, 250)
            Assert-A1 (
                $resC1168.CancelIoExAttempted -eq $true -and $resC1168.CancelIoExSucceeded -eq $false -and
                $resC1168.CancelIoExWin32Error -eq 1168 -and
                $resC1168.OuterCancelCompleted -eq $false -and
                $resC1168.CancelOutcome -ceq 'CancelFailedOrNotFoundRequestCompleted' -and
                $resC1168.OuterRequestOutcome -ceq 'CompletedWithPayload' -and
                $resC1168.Completed -eq $true -and $resC1168.OuterRequestCompleted -eq $true
            ) 'R33 P2-2: CancelIoEx returning false/1168 while request succeeds normally keeps OuterCancelCompleted=false and separates CancelOutcome vs OuterRequestOutcome'
        } finally {
            $dummyValidHR33.Dispose()
        }
        $scenarioMetrics.Add([ordered]@{ Scenario = 'R33_P1_2_P2_2_SubmitMonitorLeaseAndCancelSeparation'; Ioctl = 3; HandbackInstall = 0; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = 0; CertsRemoved = 0; WatchdogRevoked = 0; StopRadioCalls = 0; DiskPending = 0; Passed = $true })

        # --- R33 P1-3 & P2-1: External 995 abort (no host cancel) + P2-1 mixed-phase PnP health snapshot ---
        $r33A995Root = [IO.Directory]::CreateDirectory((Join-Path $tempRoot 'r33-abort995-p21')).FullName
        $r33A995Run = [IO.Directory]::CreateDirectory((Join-Path $r33A995Root 'run')).FullName
        $r33A995State = [IO.Directory]::CreateDirectory((Join-Path $r33A995Root 'lease')).FullName
        $env:MARCODROP_DEVICE_LEASE_DIR = $r33A995State
        $stR33A995 = [pscustomobject]@{ Bound = $false; PostReads = 0; Hb = 0; Pkg = 0; Cert = 0; Certs = [System.Collections.Generic.HashSet[string]]::new() }
        $caR33A995 = [pscustomobject]@{
            Contains = { param($s,$t) $stR33A995.Certs.Contains("$s`:$t") }.GetNewClosure()
            Add = { param($s,$c) [void]$stR33A995.Certs.Add("$s`:$($c.Thumbprint.ToUpperInvariant())") }.GetNewClosure()
            RemoveByThumbprint = { param($s,$t) if ($stR33A995.Certs.Remove("$s`:$t")) { $stR33A995.Cert++; return $true }; return $false }.GetNewClosure()
        }
        $resR33A995 = Invoke-AcpiA1WrddProbeSession -PackageDirectory $SignedAllowNullPackageDir -CertificateFile $SignedAllowNullCertFile `
            -ExpectedCertificateSha256 $certShaP1 -ExpectedCatalogSha256 $catShaP1 -IntelBaseline $baselinePath `
            -RunDirectory $r33A995Run -ExpectedPolicyMode AllowNullAndUnknown -RunHardwareTest -TestSeams @{
                SessionId = 'sR33Abort995'; StateDirectory = $r33A995State; IsAdminOverride = $true
                AclInspectorFn = { param($p) [pscustomobject]@{ Hardened = $true; Path = $p; OwnerSid = 'S-1-5-32-544'; Violations = @() } }
                GetEnvironmentFn = { [pscustomobject]@{ SecureBoot = $true; Conflicts = @(); UnidentifiedProcesses = @() } }
                GetHandbackDeviceFn = { if (-not $stR33A995.Bound) { [pscustomobject]@{ Owner='Intel'; Healthy=$true; InstanceId=$instId; Service='Netwtw14'; Provider='Intel'; Inf='oem34.inf'; OriginalInf='netwtw6e.inf'; Version='23.150.0.4'; Signer='S'; Section='Install_MPCIEX_SO_AX101'; Model='PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11' } } else { [pscustomobject]@{ Owner='MarcoDrop'; Healthy=$true; InstanceId=$instId; Service='WUDFRd'; Provider='MarcoDrop UMDF contributors'; Inf='oem91.inf'; OriginalInf='MarcoDropAx101AcpiProbe.inf'; Version=$vOut; Signer='S'; Section='AcpiA1Probe.NT'; Model='PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11' } } }.GetNewClosure()
                TestHandbackBaselineFn = { param($b,$d) }; VerifyIntelCandidateFn = { param($s) 'CandidateVerified' }
                GetWirelessStatusFn = { param($s) [pscustomobject]@{ WlanDriverResponding = (-not $stR33A995.Bound); Status = 'Disconnected'; WiredUp = $true } }.GetNewClosure()
                ReadDevicePropsFn = {
                    param($id)
                    if (-not $stR33A995.Bound) { return @{ InstanceId = $instId; HardwareIds = @('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'); Service = 'Netwtw14'; DriverProvider = 'Intel'; DriverVersion = '23.150.0.4'; DriverInfPath = 'oem34.inf'; OriginalInf = 'netwtw6e.inf'; PDOName = '\Device\NTPNP_PCI0012'; DevNodeStatus = [uint32]0x0180200A; ProblemCode = 0; LastArrivalDate = $arrR31.AddMinutes(-5) } }
                    $stR33A995.PostReads++
                    # P2-1: Ready & BeforePreSubmit have healthy DevNodeStatus+ProblemCode=0; BeforeWrddDispatch (#4 post-bind read) reports ONLY ProblemCode=10 (no DevNodeStatus, no Healthy)!
                    if ($stR33A995.PostReads -ge 4) {
                        return @{ InstanceId = $instId; HardwareIds = @('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'); Service = 'WUDFRd'; DriverProvider = 'MarcoDrop UMDF contributors'; DriverVersion = $vOut; DriverInfPath = 'oem91.inf'; OriginalInf = 'MarcoDropAx101AcpiProbe.inf'; PDOName = '\Device\NTPNP_PCI0012'; DriverInfSection = 'AcpiA1Probe.NT'; ProblemCode = [uint32]10; LastArrivalDate = $arrR31 }
                    }
                    return @{ InstanceId = $instId; HardwareIds = @('PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11'); Service = 'WUDFRd'; DriverProvider = 'MarcoDrop UMDF contributors'; DriverVersion = $vOut; DriverInfPath = 'oem91.inf'; OriginalInf = 'MarcoDropAx101AcpiProbe.inf'; PDOName = '\Device\NTPNP_PCI0012'; DriverInfSection = 'AcpiA1Probe.NT'; DevNodeStatus = [uint32]0x0180200A; ProblemCode = [uint32]0; LastArrivalDate = $arrR31 }
                }.GetNewClosure()
                InspectStoreInfFn = { param($inf) if ($inf -eq 'oem91.inf') { return $pkgIdNoInf }; return $null }.GetNewClosure()
                CertStoreAdapter = $caR33A995; IsPidAliveFn = { param($p) $p -eq $PID }
                StagePackageFn = { param($i,$h,$w) [pscustomobject]@{ PublishedInf = 'oem91.inf'; Added = $true; PackageIdentity = $pkgIdNoInf } }.GetNewClosure()
                RemovePackageFn = { param($i,$e) $stR33A995.Pkg++; throw 'Host must retain package on external 995' }.GetNewClosure()
                SelectIdentityFn = { param($a,$b,$c,$d) $stR33A995.Bound = $true; return 'InstalledPendingVerification' }.GetNewClosure()
                WaitInterfaceReadyFn = { param($id) return '\\?\PCI#VEN_8086&DEV_7A70#R33A995#{7d31e0c4-54b7-43b8-9f1e-2c62b9a1a101}' }
                InvokeIoctlFn = { param($a,$b,$c,$d) return [pscustomobject]@{ InterfaceFound = $true; TransportMethodEntered = $true; WrddUpperIoctlSent = $true; Completed = $false; OuterRequestCompleted = $true; OuterDeadlineReached = $false; CancelIoExAttempted = $false; CancelIoExSucceeded = $false; OuterCancelCompleted = $false; CancelOutcome = 'NotRequested'; OuterRequestOutcome = 'Aborted995'; Win32Error = 995; BytesReturned = 0; HostSendStartUtc100ns = 100; HostCancelObservedUtc100ns = 0; HostReturnUtc100ns = 200; RawRecordBytes = $null } }.GetNewClosure()
                AuthorizeHandbackFn = { throw 'Host must defer handback on external 995' }
                SelectIntelAfterProbeFn = { param($a,$b,$c) $stR33A995.Hb++; throw 'Host must defer handback on external 995' }.GetNewClosure()
                FinishIdentityTrialFn = { param($a,$b) }; DiagnosticAuditFn = { param($a,$b,$c) [pscustomobject]@{} }
            }
        $eligR33A995Dead = Test-A1SessionCleanupEligibility -Record $null -ManifestPath $resR33A995.WatchdogHandle.ManifestPath -LedgerPath $resR33A995.WatchdogHandle.ActiveOwnerPath -InstanceId $instId -OwnerConfirmedDead $true
        $eligR33A995Live = Test-A1SessionCleanupEligibility -Record $null -ManifestPath $resR33A995.WatchdogHandle.ManifestPath -LedgerPath $resR33A995.WatchdogHandle.ActiveOwnerPath -InstanceId $instId -OwnerConfirmedDead $false
        $manR33A995 = [IO.File]::ReadAllText($resR33A995.WatchdogHandle.ManifestPath, [Text.Encoding]::UTF8) | ConvertFrom-Json
        Assert-A1 (
            $resR33A995.Report.Decision.Classification -ceq 'OuterRequestAbortedLowerDrainUnconfirmed' -and
            $resR33A995.Report.IoctlTransport.WrddUpperTerminalState -ceq 'OuterAborted995' -and
            $resR33A995.Report.IoctlTransport.WrddLowerDispatchState -ceq 'UnknownPendingDriverReply' -and
            $resR33A995.Report.TargetOwnershipVerdict -ceq 'ConfirmedSameTarget' -and
            $manR33A995.A1ProbeState.TargetOwnershipVerdict -ceq 'ConfirmedSameTarget' -and
            $manR33A995.A1ProbeState.WrddUpperTerminalState -ceq 'OuterAborted995' -and
            $stR33A995.Hb -eq 0 -and $stR33A995.Pkg -eq 0 -and $stR33A995.Cert -eq 0 -and
            $eligR33A995Live.CanInitiateHandback -eq $false -and $eligR33A995Live.CanCommitCleanup -eq $false -and
            $eligR33A995Dead.CanInitiateHandback -eq $true -and $eligR33A995Dead.CanCommitCleanup -eq $false -and
            $eligR33A995Dead.Reason -ceq 'A1DrainOrCompletionUnconfirmed' -and
            $resR33A995.Report.ObservedHealthPhase -ceq 'BeforeWrddDispatch' -and
            $null -eq $resR33A995.Report.ObservedHealthy -and
            $resR33A995.Report.ObservedHealthSource -ceq 'UnknownInsufficientKeys' -and
            $resR33A995.Report.ObservedProblemCode -eq 10 -and
            $null -eq $resR33A995.Report.ObservedDevNodeStatusHex -and
            @($resR33A995.Report.ObservedHealthHistory).Count -eq 3 -and
            $resR33A995.Report.ObservedHealthHistory[0].Healthy -eq $true -and
            $resR33A995.Report.ObservedHealthHistory[2].Phase -ceq 'BeforeWrddDispatch' -and
            $null -eq $resR33A995.Report.ObservedHealthHistory[2].Healthy
        ) 'R33 P1-3 & P2-1: External 995 records OuterAborted995 + UnknownPendingDriverReply + ConfirmedSameTarget (dead-owner eligible for 1/0/0 then drain->0/1/2, live-owner refused), AND P2-1 overwrites top-level health atomically without cross-phase stitching'
        $scenarioMetrics.Add([ordered]@{ Scenario = 'R33_P1_3_P2_1_ExternalAbort995AndAtomicHealthSummary'; Ioctl = 1; HandbackInstall = 0; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = 0; CertsRemoved = 0; WatchdogRevoked = 0; StopRadioCalls = 0; DiskPending = 1; Passed = $true })

        # --- R34 P1 + P2-1 + P2-2: Atomic dispatch-permit vs deadline arbitration + CancelFailed(1168)+995 attribution + Bounded late 996 auto-retry & closed-handle unknown status ---
        if (-not ('MarcoDropR34Win32Helper' -as [type])) {
            Add-Type -TypeDefinition @"
using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Win32.SafeHandles;

public sealed class MarcoDropR34Win32Helper {
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool SetEvent(IntPtr hEvent);

    public Stopwatch Sw;
    public int PauseBeforePermitMs = 0;
    public int SubmitCalls = 0;
    public int CancelCalls = 0;
    public int OvlCalls = 0;
    public int Ovl996BeforeSuccess = 0;
    public bool SubmitImmediateSuccess = false;
    public int SubmitErrorCode = 997;
    public bool CancelReturnsOk = true;
    public int CancelErrorCode = 0;
    public uint Wait1Result = 258u;
    public uint CancelWaitResult = 258u;
    public bool OvlReturnsOk = false;
    public int OvlErrorCode = 995;
    public byte[] OutPayload;
    public IntPtr CapturedOutBuf = IntPtr.Zero;
    public int LastErr = 0;
    private int _waitStep = 0;

    public void OnBeforeDispatchPermit() {
        if (PauseBeforePermitMs > 0) Thread.Sleep(PauseBeforePermitMs);
    }

    public bool OnDeviceIoControl(SafeFileHandle dev, uint code, IntPtr inBuf, uint inLen, IntPtr outBuf, uint outLen, uint[] retBox, IntPtr ovl) {
        Interlocked.Increment(ref SubmitCalls);
        CapturedOutBuf = outBuf;
        if (SubmitImmediateSuccess) {
            retBox[0] = 0u;
            LastErr = 0;
            return true;
        }
        retBox[0] = 0u;
        LastErr = SubmitErrorCode;
        return false;
    }

    public bool OnCancelIoEx(SafeFileHandle dev, IntPtr ovl) {
        Interlocked.Increment(ref CancelCalls);
        if (!CancelReturnsOk) LastErr = CancelErrorCode;
        return CancelReturnsOk;
    }

    public uint OnWaitForSingleObject(IntPtr handle, uint ms) {
        int s = Interlocked.Increment(ref _waitStep);
        return s == 1 ? Wait1Result : CancelWaitResult;
    }

    public bool OnGetOverlappedResult(SafeFileHandle dev, IntPtr ovl, uint[] retBox, bool wait) {
        int call = Interlocked.Increment(ref OvlCalls);
        if (call <= Ovl996BeforeSuccess) {
            retBox[0] = 0u;
            LastErr = 996;
            return false;
        }
        if (OvlReturnsOk) {
            if (OutPayload != null && OutPayload.Length > 0 && CapturedOutBuf != IntPtr.Zero) {
                Marshal.Copy(OutPayload, 0, CapturedOutBuf, OutPayload.Length);
                retBox[0] = (uint)OutPayload.Length;
            } else {
                retBox[0] = 0u;
            }
            LastErr = 0;
            return true;
        }
        retBox[0] = 0u;
        LastErr = OvlErrorCode;
        return false;
    }

    public int OnGetLastError() { return LastErr; }
}
"@
        }
        $bindR34 = {
            param($Tx, $H)
            $Tx.DeviceIoControlHook = [Delegate]::CreateDelegate([MarcoDrop.Win32DeviceIoControlHook], $H, 'OnDeviceIoControl')
            $Tx.CancelIoExHook = [Delegate]::CreateDelegate([MarcoDrop.Win32CancelIoExHook], $H, 'OnCancelIoEx')
            $Tx.WaitForSingleObjectHook = [Delegate]::CreateDelegate([MarcoDrop.Win32WaitForSingleObjectHook], $H, 'OnWaitForSingleObject')
            $Tx.GetOverlappedResultHook = [Delegate]::CreateDelegate([MarcoDrop.Win32GetOverlappedResultHook], $H, 'OnGetOverlappedResult')
            $Tx.GetLastWin32ErrorHook = [Delegate]::CreateDelegate([MarcoDrop.Win32GetLastErrorHook], $H, 'OnGetLastError')
            $Tx.BeforeDispatchPermitCheckHook = [Delegate]::CreateDelegate([Action], $H, 'OnBeforeDispatchPermit')
        }
        $dummyHR34 = New-Object Microsoft.Win32.SafeHandles.SafeFileHandle ([IntPtr]0x6789), $false
        try {
            # (1) R34 P1: Deadline wins BEFORE dispatch permit -> WRDD=0, Cancel=0, WrddUpperIoctlSent=false, OuterBudgetExpiredBeforeDispatch=true!
            $txR34Dl = New-Object MarcoDrop.Win32AcpiA1NativeTransport
            $hR34Dl = New-Object MarcoDropR34Win32Helper
            $hR34Dl.PauseBeforePermitMs = 280
            & $bindR34 $txR34Dl $hR34Dl
            $swR34Dl = [Diagnostics.Stopwatch]::StartNew()
            $hR34Dl.Sw = $swR34Dl
            $resR34Dl = $txR34Dl.EvalWrddOverlappedOnHandle($dummyHR34, '\\?\TEST#R34DLFIRST', $req136, $swR34Dl, 150)
            $swR34Dl.Stop()
            Assert-A1 (
                $hR34Dl.SubmitCalls -eq 0 -and $hR34Dl.CancelCalls -eq 0 -and
                $resR34Dl.WrddUpperIoctlSent -eq $false -and
                $resR34Dl.OuterBudgetExpiredBeforeDispatch -eq $true -and
                $resR34Dl.OuterDeadlineReached -eq $true -and
                $resR34Dl.DispatchPermitGranted -eq $false -and
                $resR34Dl.DispatchDecisionOrder -ceq 'DeadlineMonitorAbortedBeforeDispatch' -and
                (-not $resR34Dl.PinnedResourcesHeldInFlight) -and (-not $resR34Dl.EventHandleRetainedInFlight)
            ) 'R34 P1: When deadline expires before dispatch permit is claimed, WRDD calls=0, Cancel=0, WrddUpperIoctlSent=false, OuterBudgetExpiredBeforeDispatch=true'

            # (2) R34 P2-1: CancelIoEx returns false/1168 then request ends with 995 -> OuterCancelCompleted=false, CancelOutcome=CancelFailedWin32_1168_RequestAborted995, OuterRequestOutcome=Aborted995!
            $txR34C995 = New-Object MarcoDrop.Win32AcpiA1NativeTransport
            $hR34C995 = New-Object MarcoDropR34Win32Helper
            $hR34C995.Wait1Result = [uint32]258; $hR34C995.CancelWaitResult = [uint32]0
            $hR34C995.CancelReturnsOk = $false; $hR34C995.CancelErrorCode = 1168
            $hR34C995.OvlReturnsOk = $false; $hR34C995.OvlErrorCode = 995
            & $bindR34 $txR34C995 $hR34C995
            $resR34C995 = $txR34C995.EvalWrddOverlappedOnHandle($dummyHR34, '\\?\TEST#R34C1168_995', $req136, 200)
            Assert-A1 (
                $resR34C995.CancelIoExAttempted -eq $true -and $resR34C995.CancelIoExSucceeded -eq $false -and
                $resR34C995.CancelIoExWin32Error -eq 1168 -and
                $resR34C995.OuterCancelCompleted -eq $false -and
                $resR34C995.CancelOutcome -ceq 'CancelFailedWin32_1168_RequestAborted995' -and
                $resR34C995.OuterRequestCompleted -eq $true -and
                $resR34C995.OuterRequestOutcome -ceq 'Aborted995' -and
                $resR34C995.Win32Error -eq 995
            ) 'R34 P2-1: CancelIoEx=false/1168 followed by 995 keeps OuterCancelCompleted=false and separates CancelFailedWin32_1168_RequestAborted995 vs Aborted995'

            # (3) R34 P2-2A: Background watcher sees 996 twice then succeeds -> bounded auto-retry reclaims payload & releases lease automatically!
            $txR34Ret = New-Object MarcoDrop.Win32AcpiA1NativeTransport
            $hR34Ret = New-Object MarcoDropR34Win32Helper
            $hR34Ret.Wait1Result = [uint32]258; $hR34Ret.CancelWaitResult = [uint32]258
            $hR34Ret.Ovl996BeforeSuccess = 2
            $hR34Ret.OvlReturnsOk = $true
            $hR34Ret.OutPayload = (New-MockA1ProbeRecordBytes -PolicyMode 1 -CompNt 0 -RawOutput $cnBytes)
            & $bindR34 $txR34Ret $hR34Ret
            $resR34Ret = $txR34Ret.EvalWrddOverlappedOnHandle($dummyHR34, '\\?\TEST#R34LATERETRY', $req136, 200)
            $leaseRet = $resR34Ret.InFlightIoLease
            $leaseRet.LateReclaimBaseDelayMs = 15
            [void][MarcoDropR34Win32Helper]::SetEvent($leaseRet.EventHandlePtr)
            $waitSw = [Diagnostics.Stopwatch]::StartNew()
            while (-not $leaseRet.IsReleased -and $waitSw.ElapsedMilliseconds -lt 2000) { Start-Sleep -Milliseconds 15 }
            Assert-A1 (
                $leaseRet.IsReleased -eq $true -and
                $leaseRet.LateCompletionObserved -eq $true -and
                $leaseRet.LateResultAvailable -eq $true -and
                $leaseRet.LateResultStatus -ceq 'CompletedOk' -and
                $leaseRet.LateIoIncomplete996Count -eq 2 -and
                $leaseRet.LateReclaimRetryCount -ge 2 -and
                $leaseRet.LateBytesReturnedKnown -eq 16608 -and
                $leaseRet.LateWin32ErrorKnown -eq 0 -and
                $null -ne $leaseRet.LateRawRecordBytes -and $leaseRet.LateRawRecordBytes.Length -eq 16608
            ) 'R34 P2-2A: Background lease watcher automatically performs bounded retries after 996 and reclaims payload & resources'

            # (4) R34 P2-2B: Original handle closed BEFORE late event signals -> zero GetOverlappedResult reads, status explicitly ResultUnknownHandleClosed & Known fields null!
            $txR34Cls = New-Object MarcoDrop.Win32AcpiA1NativeTransport
            $hR34Cls = New-Object MarcoDropR34Win32Helper
            $hR34Cls.Wait1Result = [uint32]258; $hR34Cls.CancelWaitResult = [uint32]258
            & $bindR34 $txR34Cls $hR34Cls
            $clsHandle = New-Object Microsoft.Win32.SafeHandles.SafeFileHandle ([IntPtr]0x6790), $false
            $resR34Cls = $txR34Cls.EvalWrddOverlappedOnHandle($clsHandle, '\\?\TEST#R34CLOSEDH', $req136, 200)
            $leaseCls = $resR34Cls.InFlightIoLease
            $ovlBeforeClose = $hR34Cls.OvlCalls
            $clsHandle.Dispose()
            [void][MarcoDropR34Win32Helper]::SetEvent($leaseCls.EventHandlePtr)
            $waitSw2 = [Diagnostics.Stopwatch]::StartNew()
            while (-not $leaseCls.IsReleased -and $waitSw2.ElapsedMilliseconds -lt 2000) { Start-Sleep -Milliseconds 15 }
            Assert-A1 (
                $leaseCls.IsReleased -eq $true -and
                $leaseCls.ReclaimReleaseCount -eq 1 -and
                $hR34Cls.OvlCalls -eq $ovlBeforeClose -and
                $leaseCls.LateCompletionObserved -eq $true -and
                $leaseCls.LateResultAvailable -eq $false -and
                $leaseCls.LateResultUnavailableHandleClosed -eq $true -and
                $leaseCls.LateResultStatus -ceq 'ResultUnknownHandleClosed' -and
                $null -eq $leaseCls.LateBytesReturnedKnown -and
                $null -eq $leaseCls.LateWin32ErrorKnown
            ) 'R34 P2-2B: Closed original handle during late reclaim makes 0 GetOverlappedResult reads and marks ResultUnknownHandleClosed with null Known status/bytes'

            # (5) R35 P1: Single signal -> 996 (StillInFlight996) -> Close original handle -> NO new terminal state:
            # MUST NOT auto-release lease, pinned buffers, OVERLAPPED, or event handle! Stops retry timer cleanly without spinning.
            $txR35C996 = New-Object MarcoDrop.Win32AcpiA1NativeTransport
            $hR35C996 = New-Object MarcoDropR34Win32Helper
            $hR35C996.Wait1Result = [uint32]258; $hR35C996.CancelWaitResult = [uint32]258
            $hR35C996.Ovl996BeforeSuccess = 99
            & $bindR34 $txR35C996 $hR35C996
            $hAfter996 = New-Object Microsoft.Win32.SafeHandles.SafeFileHandle ([IntPtr]0x6791), $false
            $resR35C996 = $txR35C996.EvalWrddOverlappedOnHandle($hAfter996, '\\?\TEST#R35CLOSEDAFTER996', $req136, 200)
            $lease996Cls = $resR35C996.InFlightIoLease
            $lease996Cls.LateReclaimBaseDelayMs = 45
            [void][MarcoDropR34Win32Helper]::SetEvent($lease996Cls.EventHandlePtr)
            $sw996 = [Diagnostics.Stopwatch]::StartNew()
            while ($lease996Cls.LateIoIncomplete996Count -lt 1 -and $sw996.ElapsedMilliseconds -lt 1500) { Start-Sleep -Milliseconds 1 }
            $ovlAt996 = $hR35C996.OvlCalls
            $hAfter996.Dispose()
            Start-Sleep -Milliseconds 180
            $ovlAfterWait1 = $hR35C996.OvlCalls
            $manualRet996 = $lease996Cls.TryReclaimCompleted()
            $ovlAfterManual = $hR35C996.OvlCalls
            $r35RetainOk = (
                $lease996Cls.IsReleased -eq $false -and
                $lease996Cls.ReclaimReleaseCount -eq 0 -and
                $lease996Cls.PinnedBuffersHeld -eq $true -and
                $lease996Cls.EventHandleStillOpen -eq $true -and
                $lease996Cls.OverlappedPtr -ne [IntPtr]::Zero -and
                $lease996Cls.LateCompletionObserved -eq $false -and
                $lease996Cls.LateResultAvailable -eq $false -and
                $lease996Cls.LateResultUnavailableHandleClosed -eq $true -and
                $lease996Cls.LateHandleClosedAfter996Retained -eq $true -and
                $lease996Cls.LateResultStatus -ceq 'StillInFlight996HandleClosedRetained' -and
                $null -eq $lease996Cls.LateBytesReturnedKnown -and
                $null -eq $lease996Cls.LateWin32ErrorKnown -and
                $manualRet996 -eq $false -and
                $ovlAt996 -eq 1 -and $ovlAfterWait1 -eq 1 -and $ovlAfterManual -eq 1 -and
                [MarcoDrop.Win32AcpiA1NativeTransport]::GetActiveInFlightLeases().Length -ge 1
            )
            $lease996Cls.ReleaseNow()
            Assert-A1 $r35RetainOk 'R35 P1: Handle closed AFTER 996 does NOT treat the refuted signal as completion; retains lease, pinned buffers, OVERLAPPED, and event with zero further queries'

            # (6) R36 P1: Foreground 996 handoff on BOTH FirstWait & CancelWait -> close original handle before background watcher runs -> retain lease & all resources!
            foreach ($fwMode in @('FirstWait', 'CancelWait')) {
                $txR36 = New-Object MarcoDrop.Win32AcpiA1NativeTransport
                $hR36 = New-Object MarcoDropR34Win32Helper
                if ($fwMode -ceq 'FirstWait') {
                    $hR36.Wait1Result = [uint32]0; $hR36.CancelWaitResult = [uint32]0
                } else {
                    $hR36.Wait1Result = [uint32]258; $hR36.CancelWaitResult = [uint32]0
                }
                $hR36.Ovl996BeforeSuccess = 99
                & $bindR34 $txR36 $hR36
                $fhR36 = New-Object Microsoft.Win32.SafeHandles.SafeFileHandle ([IntPtr]0x6792), $false
                $resR36 = $txR36.EvalWrddOverlappedOnHandle($fhR36, "\\?\TEST#R36FG996_$fwMode", $req136, 200)
                $lR36 = $resR36.InFlightIoLease
                $atRetFg = ($lR36.ForegroundIoIncomplete996Observed -eq $true -and $lR36.ForegroundIoIncomplete996Count -eq 1 -and $lR36.LateIoIncomplete996Count -eq 0 -and $lR36.LateResultStatus -ceq 'StillInFlight996')
                $fhR36.Dispose()
                [void][MarcoDropR34Win32Helper]::SetEvent($lR36.EventHandlePtr)
                Start-Sleep -Milliseconds 140
                $manR36 = $lR36.TryReclaimCompleted()
                $okR36 = (
                    $atRetFg -and
                    $resR36.OuterIoIncomplete996 -eq $true -and
                    $resR36.OuterRequestOutcome -ceq 'IoIncomplete996StillInFlight' -and
                    $hR36.OvlCalls -eq 1 -and
                    $lR36.IsReleased -eq $false -and
                    $lR36.ReclaimReleaseCount -eq 0 -and
                    $lR36.PinnedBuffersHeld -eq $true -and
                    $lR36.EventHandleStillOpen -eq $true -and
                    $lR36.OverlappedPtr -ne [IntPtr]::Zero -and
                    $lR36.LateCompletionObserved -eq $false -and
                    $lR36.LateResultAvailable -eq $false -and
                    $lR36.LateResultUnavailableHandleClosed -eq $true -and
                    $lR36.LateHandleClosedAfter996Retained -eq $true -and
                    $lR36.LateResultStatus -ceq 'StillInFlight996HandleClosedRetained' -and
                    $null -eq $lR36.LateBytesReturnedKnown -and
                    $null -eq $lR36.LateWin32ErrorKnown -and
                    $manR36 -eq $false -and
                    [MarcoDrop.Win32AcpiA1NativeTransport]::GetActiveInFlightLeases().Length -ge 1
                )
                $lR36.ReleaseNow()
                Assert-A1 $okR36 "R36 P1 ($fwMode): Foreground 996 handed off synchronously before ArmLateReclaimWatcher preserves lease, pinned buffers, OVERLAPPED, and event when handle closes before watcher runs"
            }
        } finally {
            $dummyHR34.Dispose()
        }
        $scenarioMetrics.Add([ordered]@{ Scenario = 'R34_R36_DispatchPermitGateCancel1168AndForegroundBackground996LeaseRetain'; Ioctl = 6; HandbackInstall = 0; LowerComp = 0; LocalSetupFail = 0; FrameworkRej = 0; PkgRemoved = 0; CertsRemoved = 0; WatchdogRevoked = 0; StopRadioCalls = 0; DiskPending = 0; Passed = $true })
    }

    if (-not [string]::IsNullOrWhiteSpace($EmitSummaryJson)) {
        [ordered]@{
            Engine = $PSVersionTable.PSVersion.ToString()
            Edition = $PSVersionTable.PSEdition
            ChecksPassed = $checks
            Scenarios = $scenarioMetrics.ToArray()
        } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $EmitSummaryJson -Encoding UTF8
    }
} finally {
    $env:MARCODROP_DEVICE_LEASE_DIR = $savedLeaseEnv
    Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Output "Passed $checks offline Candidate A-1 WRDD host orchestrator, CLI preflight, handback-gating, shared-recovery, and target/family checks."
