[CmdletBinding()]
param(
    [string]$ReportFile,
    [switch]$Json,
    [switch]$LibraryOnly,
    [string]$PayloadDirectory = '',
    [string]$ExpectedInstancePrefix = 'PCI\VEN_8086&DEV_7A70&SUBSYS_02448086&REV_11\',
    [string]$ArchivedCnvwScopeJson = ''
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'RegulatoryMccPolicy.ps1')

# Strictly read-only regulatory & platform diagnostic inventory for Intel AX101 CNVi.
# Does NOT install drivers, switch device bindings, modify BIOS/UEFI/registry/certificates,
# execute AML methods, or authorize wireless transmission.

if (-not ('MarcoDrop.RegDiag.NativeProbe' -as [type])) {
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

namespace MarcoDrop.RegDiag {
    public static class NativeProbe {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern uint GetFirmwareEnvironmentVariableW(
            string lpName, string lpGuid, byte[] pBuffer, uint nSize);

        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern bool LookupPrivilegeValueW(string lpSystemName, string lpName, out long lpLuid);

        [StructLayout(LayoutKind.Sequential, Pack = 1)]
        private struct TOKEN_PRIVILEGES_1 {
            public uint PrivilegeCount;
            public long Luid;
            public uint Attributes;
        }

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool AdjustTokenPrivileges(
            IntPtr TokenHandle, bool DisableAllPrivileges, ref TOKEN_PRIVILEGES_1 NewState,
            uint BufferLength, IntPtr PreviousState, IntPtr ReturnLength);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool CloseHandle(IntPtr hObject);

        [DllImport("kernel32.dll")]
        public static extern IntPtr GetCurrentProcess();

        public static int TryEnableSystemEnvironmentPrivilege() {
            IntPtr token;
            if (!OpenProcessToken(GetCurrentProcess(), 0x0028u, out token)) {
                return Marshal.GetLastWin32Error();
            }
            try {
                long luid;
                if (!LookupPrivilegeValueW(null, "SeSystemEnvironmentPrivilege", out luid)) {
                    return Marshal.GetLastWin32Error();
                }
                var tp = new TOKEN_PRIVILEGES_1 { PrivilegeCount = 1u, Luid = luid, Attributes = 0x00000002u };
                AdjustTokenPrivileges(token, false, ref tp, (uint)Marshal.SizeOf(typeof(TOKEN_PRIVILEGES_1)), IntPtr.Zero, IntPtr.Zero);
                return Marshal.GetLastWin32Error();
            } finally {
                CloseHandle(token);
            }
        }

        public static object ReadUefiVariable(string name, string guid) {
            byte[] buf = new byte[65536];
            uint len = GetFirmwareEnvironmentVariableW(name, guid, buf, (uint)buf.Length);
            int err = len > 0 ? 0 : Marshal.GetLastWin32Error();
            byte[] slice = null;
            if (len > 0) {
                slice = new byte[len];
                Buffer.BlockCopy(buf, 0, slice, 0, (int)len);
            }
            return new object[] { (int)len, err, slice };
        }

        [DllImport("wlanapi.dll")]
        private static extern uint WlanOpenHandle(uint dwClientVersion, IntPtr pReserved, out uint pdwNegotiatedVersion, out IntPtr phClientHandle);
        [DllImport("wlanapi.dll")]
        private static extern uint WlanCloseHandle(IntPtr hClientHandle, IntPtr pReserved);
        [DllImport("wlanapi.dll")]
        private static extern void WlanFreeMemory(IntPtr pMemory);
        [DllImport("wlanapi.dll")]
        private static extern uint WlanEnumInterfaces(IntPtr hClientHandle, IntPtr pReserved, out IntPtr ppInterfaceList);
        [DllImport("wlanapi.dll")]
        private static extern uint WlanQueryInterface(IntPtr hClientHandle, ref Guid pInterfaceGuid, int OpCode, IntPtr pReserved, out uint pdwDataSize, out IntPtr ppData, out int pWlanOpcodeValueType);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WLAN_INTERFACE_INFO {
            public Guid InterfaceGuid;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
            public string strInterfaceDescription;
            public int isState;
        }

        public static string QueryWlanOpCodeSummary(string matchDescription) {
            uint ver; IntPtr h;
            uint rc = WlanOpenHandle(2, IntPtr.Zero, out ver, out h);
            if (rc != 0) return "WlanOpenHandleError:" + rc;
            try {
                IntPtr listPtr;
                rc = WlanEnumInterfaces(h, IntPtr.Zero, out listPtr);
                if (rc != 0) return "WlanEnumInterfacesError:" + rc;
                try {
                    int count = Marshal.ReadInt32(listPtr, 0);
                    int itemSize = Marshal.SizeOf(typeof(WLAN_INTERFACE_INFO));
                    for (int i = 0; i < count; i++) {
                        IntPtr itemPtr = IntPtr.Add(listPtr, 8 + i * itemSize);
                        var info = (WLAN_INTERFACE_INFO)Marshal.PtrToStructure(itemPtr, typeof(WLAN_INTERFACE_INFO));
                        if (!string.IsNullOrEmpty(matchDescription) &&
                            info.strInterfaceDescription.IndexOf(matchDescription, StringComparison.OrdinalIgnoreCase) < 0) {
                            continue;
                        }
                        Guid g = info.InterfaceGuid;
                        uint sz4; IntPtr d4; int vt4;
                        uint rc4 = WlanQueryInterface(h, ref g, 4, IntPtr.Zero, out sz4, out d4, out vt4);
                        if (rc4 == 0 && d4 != IntPtr.Zero) WlanFreeMemory(d4);
                        uint sz11; IntPtr d11; int vt11;
                        uint rc11 = WlanQueryInterface(h, ref g, 11, IntPtr.Zero, out sz11, out d11, out vt11);
                        if (rc11 == 0 && d11 != IntPtr.Zero) WlanFreeMemory(d11);
                        return string.Format("Interface={0};State={1};Op4RadioStateRc={2}(Bytes={3});Op11CountryListRc={4}(Bytes={5})",
                            info.InterfaceGuid, info.isState, rc4, sz4, rc11, sz11);
                    }
                    return "NoMatchingInterface";
                } finally { WlanFreeMemory(listPtr); }
            } finally { WlanCloseHandle(h, IntPtr.Zero); }
        }
    }
}
"@
}

function Test-Alpha2Country([uint32]$Raw) {
    return (Test-MarcoIso3166OfficiallyAssignedAlpha2 $Raw)
}

function Get-BytesSha256Hex([byte[]]$Bytes) {
    if ($null -eq $Bytes) { return $null }
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-', '')) }
    finally { $sha.Dispose() }
}

function Write-NewExclusiveBytes([string]$Path, [byte[]]$Bytes) {
    $fs = [IO.FileStream]::new($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $fs.Write($Bytes, 0, $Bytes.Length) }
    finally { $fs.Dispose() }
}

# Mirrors drivers/ax101-umdf/umdf_platform.h MarcoUefiCheckRegulatoryPayloadEx &
# MarcoUefiParseReducedPowerSkus exactly (status codes 0x00000000 / 0xC00000BB / 0xC0000186).
# Separates per-variable StructureStatus from cross-variable WRDS batch context for WGDS/SGOM.
function ConvertFrom-UefiCnviVariablePayload(
    [string]$Tag,
    [byte[]]$Bytes,
    [ValidateSet('Unknown', 'Absent', 'DisabledClear', 'EnabledRestricted', 'InvalidOrError')]
    [string]$WrdsContext = 'Unknown'
) {
    $mk = {
        param(
            [string]$ParseStatus,
            [string]$ParseCode,
            $StructVer,
            [string]$Constraint,
            $SkuCount = $null,
            [string]$StructureStatus = 'Valid',
            [string]$ContextDependency = 'None'
        )
        return [ordered]@{
            StructureStatus = $StructureStatus
            ContextDependency = $ContextDependency
            WrdsContextUsed = $WrdsContext
            ParseStatus = $ParseStatus
            ParseStatusCode = $ParseCode
            StructureVersion = $StructVer
            ParsedSkuCount = $SkuCount
            EffectiveConstraint = $Constraint
            CanAuthorizeTx = $false
        }
    }
    if ($null -eq $Bytes -or $Bytes.Length -eq 0) {
        return (& $mk 'ParseError' '0xC0000186' $null 'EmptyPayload_FailClosed' $null 'ParseError')
    }
    $rev = [int]$Bytes[0]
    $len = $Bytes.Length
    $le32 = {
        param([int]$off)
        [uint32]$Bytes[$off] -bor ([uint32]$Bytes[$off+1] -shl 8) -bor ([uint32]$Bytes[$off+2] -shl 16) -bor ([uint32]$Bytes[$off+3] -shl 24)
    }
    switch -Exact ($Tag) {
        'WRDD' {
            if ($rev -ne 0) {
                $rUnk = & $mk 'UnsupportedFormat' '0xC00000BB' $rev "UnknownRevision($rev)_FailClosed" $null 'UnsupportedFormat'
                $rUnk['WrddStructureValid'] = $false
                return $rUnk
            }
            if ($len -lt 5) {
                $rTrunc = & $mk 'ParseError' '0xC0000186' $rev "TruncatedPayload($len<5)_FailClosed" $null 'ParseError'
                $rTrunc['WrddStructureValid'] = $false
                return $rTrunc
            }
            $mcc = & $le32 1
            $ev = Resolve-MarcoBiosWrddMccEvaluation $mcc
            $resObj = if ($ev.BiosCandidateAccepted) {
                & $mk 'ValidMcc' '0x00000000' $rev "BiosWrddCandidateAccepted=$($ev.RawMccText)($($ev.RawMccHex))_DeviceEffectiveDomainPending" $null 'Valid'
            } elseif ($ev.IsOfficiallyAssignedIso3166Alpha2) {
                & $mk 'ValidIso3166UntrustedSource' '0xC00000BB' $rev "OfficialIso3166UntrustedBiosSource=$($ev.RawMccText)($($ev.RawMccHex))_FailClosed" $null 'Valid'
            } elseif ($ev.CodeTableClass -ceq 'UnassignedOrReservedAlpha2') {
                & $mk 'UnassignedOrReservedMcc' '0xC00000BB' $rev "UnassignedOrReservedAlpha2=$($ev.RawMccText)($($ev.RawMccHex))_FailClosed" $null 'Valid'
            } else {
                & $mk 'UnlocatedOrInvalidMcc' '0xC00000BB' $rev "UnlocatedOrInvalidMcc($($ev.RawMccHex),text='$($ev.RawMccText)')_FailClosed" $null 'Valid'
            }
            $resObj['WrddStructureValid'] = $true
            $resObj['RawMccU32'] = $ev.RawMccU32
            $resObj['RawMccHex'] = $ev.RawMccHex
            $resObj['RawMccText'] = $ev.RawMccText
            $resObj['CodeTableId'] = $ev.CodeTableId
            $resObj['CodeTableClass'] = $ev.CodeTableClass
            $resObj['IsOfficiallyAssignedIso3166Alpha2'] = $ev.IsOfficiallyAssignedIso3166Alpha2
            $resObj['SourcePolicyId'] = $ev.SourcePolicyId
            $resObj['SourceTrusted'] = $ev.SourceTrusted
            $resObj['SourceRejectionReason'] = $ev.SourceRejectionReason
            $resObj['BiosCandidateAccepted'] = $ev.BiosCandidateAccepted
            $resObj['BiosCandidateDomain'] = $ev.BiosCandidateDomain
            $resObj['DeviceEffectiveRegulatoryDomainResolved'] = $false
            $resObj['DeviceEffectiveRegulatoryDomain'] = $null
            $resObj['DeviceEffectiveRegulatoryDomainStatus'] = 'PendingRuntimeVerification'
            $resObj['SingleRegulatoryDomainResolved'] = $false
            $resObj['EffectiveRegulatoryDomain'] = $null
            return $resObj
        }
        'WRDS' {
            if ($rev -ne 2) { return (& $mk 'UnsupportedFormat' '0xC00000BB' $rev "UnknownRevision($rev)_FailClosed" $null 'UnsupportedFormat') }
            if ($len -lt 49) { return (& $mk 'ParseError' '0xC0000186' $rev "TruncatedPayload($len<49)_FailClosed" $null 'ParseError') }
            $mode = & $le32 1
            if ($mode -ne 0) { return (& $mk 'ValidRestricted' '0xC00000BB' $rev "SarRestricted(mode=0x$($mode.ToString('X8')))") }
            return (& $mk 'ValidClear' '0x00000000' $rev 'SarDisabled(mode=0)')
        }
        'EWRD' {
            if ($rev -ne 2) { return (& $mk 'UnsupportedFormat' '0xC00000BB' $rev "UnknownRevision($rev)_FailClosed" $null 'UnsupportedFormat') }
            if ($len -lt 141) { return (& $mk 'ParseError' '0xC0000186' $rev "TruncatedPayload($len<141)_FailClosed" $null 'ParseError') }
            $mode = & $le32 1; $profs = & $le32 5
            if ($mode -ne 0) { return (& $mk 'ValidRestricted' '0xC00000BB' $rev "DynamicSarRestricted(mode=0x$($mode.ToString('X8')),profiles=$profs)") }
            return (& $mk 'ValidClear' '0x00000000' $rev "DynamicSarDisabled(profiles=$profs)")
        }
        'WGDS' {
            if ($rev -ne 3) { return (& $mk 'UnsupportedFormat' '0xC00000BB' $rev "UnknownRevision($rev)_FailClosed" $null 'UnsupportedFormat' 'RequiresBatchWrdsVerifiedDisabled') }
            if ($len -lt 29) { return (& $mk 'ParseError' '0xC0000186' $rev "TruncatedPayload($len<29)_FailClosed" $null 'ParseError' 'RequiresBatchWrdsVerifiedDisabled') }
            $n = [int]$Bytes[1]
            if ($n -lt 3 -or $n -gt 8 -or $len -lt (2 + $n * 9)) {
                return (& $mk 'ParseError' '0xC0000186' $rev "InvalidGeoProfileLayout(count=$n,len=$len)_FailClosed" $null 'ParseError' 'RequiresBatchWrdsVerifiedDisabled')
            }
            if ($WrdsContext -ceq 'DisabledClear') {
                return (& $mk 'ValidClear' '0x00000000' $rev "GeoDeltaTableValid_ClearedByBatchWrdsDisabled(profiles=$n)" $null 'Valid' 'RequiresBatchWrdsVerifiedDisabled')
            }
            return (& $mk 'ValidRestricted' '0xC00000BB' $rev "GeoDeltaTableStructurallyValid_ConstraintPendingOrRestrictedByWrdsContext(profiles=$n,wrdsContext=$WrdsContext)" $null 'Valid' 'RequiresBatchWrdsVerifiedDisabled')
        }
        'SGOM' {
            if ($rev -ne 0) { return (& $mk 'UnsupportedFormat' '0xC00000BB' $rev "UnknownRevision($rev)_FailClosed" $null 'UnsupportedFormat' 'RequiresBatchWrdsVerifiedDisabled') }
            if ($len -lt 65) { return (& $mk 'ParseError' '0xC0000186' $rev "TruncatedPayload($len<65)_FailClosed" $null 'ParseError' 'RequiresBatchWrdsVerifiedDisabled') }
            if ($WrdsContext -ceq 'DisabledClear') {
                return (& $mk 'ValidClear' '0x00000000' $rev 'SarGeoOffsetMappingValid_ClearedByBatchWrdsDisabled' $null 'Valid' 'RequiresBatchWrdsVerifiedDisabled')
            }
            return (& $mk 'ValidRestricted' '0xC00000BB' $rev "SarGeoOffsetMappingStructurallyValid_ConstraintPendingOrRestrictedByWrdsContext(wrdsContext=$WrdsContext)" $null 'Valid' 'RequiresBatchWrdsVerifiedDisabled')
        }
        'PPAG' {
            if ($rev -lt 1 -or $rev -gt 4) { return (& $mk 'UnsupportedFormat' '0xC00000BB' $rev "UnknownRevision($rev)_FailClosed" $null 'UnsupportedFormat') }
            $minLen = if ($rev -ge 4) { 29 } else { 27 }
            if ($len -lt $minLen) { return (& $mk 'ParseError' '0xC0000186' $rev "TruncatedPayload($len<$minLen)_FailClosed" $null 'ParseError') }
            $modes = & $le32 1
            if ($modes -ne 0) { return (& $mk 'ValidRestricted' '0xC00000BB' $rev "PpagRestricted(modes=0x$($modes.ToString('X8')))") }
            return (& $mk 'ValidClear' '0x00000000' $rev 'PpagDisabled(modes=0)')
        }
        'WTAS' {
            if ($rev -lt 1 -or $rev -gt 2) { return (& $mk 'UnsupportedFormat' '0xC00000BB' $rev "UnknownRevision($rev)_FailClosed" $null 'UnsupportedFormat') }
            if ($len -lt 22) { return (& $mk 'ParseError' '0xC0000186' $rev "TruncatedPayload($len<22)_FailClosed" $null 'ParseError') }
            $sel = & $le32 1; $bl = [int]$Bytes[5]
            if ($bl -gt 16) { return (& $mk 'ParseError' '0xC0000186' $rev "InvalidBlocklistCount($bl)_FailClosed" $null 'ParseError') }
            if ($sel -ne 0) { return (& $mk 'ValidRestricted' '0xC00000BB' $rev "TasRestricted(sel=0x$($sel.ToString('X8')),blocklist=$bl)") }
            return (& $mk 'ValidClear' '0x00000000' $rev "TasDisabled(blocklist=$bl)")
        }
        'SPLC' {
            if ($rev -ne 0) { return (& $mk 'UnsupportedFormat' '0xC00000BB' $rev "UnknownRevision($rev)_FailClosed" $null 'UnsupportedFormat') }
            if ($len -lt 9) { return (& $mk 'ParseError' '0xC0000186' $rev "TruncatedPayload($len<9)_FailClosed" $null 'ParseError') }
            $lim = & $le32 1
            if ($lim -ne 0) { return (& $mk 'ValidRestricted' '0xC00000BB' $rev "SplcRestricted(limit=0x$($lim.ToString('X8')))") }
            return (& $mk 'ValidClear' '0x00000000' $rev 'SplcDisabled(limit=0)')
        }
        'ECKV' {
            if ($rev -ne 0) { return (& $mk 'UnsupportedFormat' '0xC00000BB' $rev "UnknownRevision($rev)_FailClosed" $null 'UnsupportedFormat') }
            if ($len -lt 5) { return (& $mk 'ParseError' '0xC0000186' $rev "TruncatedPayload($len<5)_FailClosed" $null 'ParseError') }
            $val = & $le32 1
            if ($val -ne 0) { return (& $mk 'ValidRestricted' '0xC00000BB' $rev "EckvActive(0x$($val.ToString('X8')))") }
            return (& $mk 'ValidClear' '0x00000000' $rev 'EckvDisabled(0)')
        }
        'DSM' {
            if ($rev -ne 0 -and $rev -ne 4) { return (& $mk 'UnsupportedFormat' '0xC00000BB' $rev "UnknownRevision($rev)_FailClosed" $null 'UnsupportedFormat') }
            if ($len -lt 5 -or (($len - 1) % 4) -ne 0) { return (& $mk 'ParseError' '0xC0000186' $rev "InvalidGeneralCfgLength($len)_FailClosed" $null 'ParseError') }
            $nonZero = 0
            for ($o = 1; $o + 4 -le $len; $o += 4) { if ((& $le32 $o) -ne 0) { $nonZero++ } }
            if ($nonZero -gt 0) { return (& $mk 'ValidRestricted' '0xC00000BB' $rev "GeneralCfgActive($nonZero non-zero words)_Restricted") }
            return (& $mk 'ValidClear' '0x00000000' $rev 'GeneralCfgAllZero')
        }
        'UATS' {
            if ($rev -ne 0) { return (& $mk 'UnsupportedFormat' '0xC00000BB' $rev "UnknownRevision($rev)_FailClosed" $null 'UnsupportedFormat') }
            if ($len -lt 2) { return (& $mk 'ParseError' '0xC0000186' $rev "TruncatedPayload($len<2)_FailClosed" $null 'ParseError') }
            return (& $mk 'ValidRestricted' '0xC00000BB' $rev 'UatsPresent_UnprogrammedRestriction')
        }
        'STEP' {
            if ($rev -ne 1 -or $len -lt 6) { return (& $mk 'UnsupportedFormat' '0xC00000BB' $rev "UnexpectedStepLayout(rev=$rev,len=$len)" $null 'UnsupportedFormat') }
            return (& $mk 'ValidClear' '0x00000000' $rev 'StepMetadataOnly')
        }
        'OemSignedPnvm' {
            return (& $mk 'ValidRestricted' '0xC00000BB' $rev "OemSignedPnvmPresent(bytes=$len)_BlocksEmptyPnvm")
        }
        'ReducedPower' {
            if ($len -lt 14) { return (& $mk 'ParseError' '0xC0000186' $rev "TruncatedReducedPowerHeader($len<14)_FailClosed" 0 'ParseError' 'RequiresDeviceSkuMatch') }
            if ($rev -gt 1) { return (& $mk 'UnsupportedFormat' '0xC00000BB' $rev "UnknownReducedPowerRevision($rev)_FailClosed" 0 'UnsupportedFormat' 'RequiresDeviceSkuMatch') }
            $totalSize = & $le32 1
            if ($totalSize -ne 0 -and $totalSize -gt [uint32]$len) {
                return (& $mk 'ParseError' '0xC0000186' $rev "ReducedPowerTotalSizeExceedsBuffer($totalSize>$len)_FailClosed" 0 'ParseError' 'RequiresDeviceSkuMatch')
            }
            $declaredSkus = [int]$Bytes[5]
            if ($declaredSkus -gt 32) {
                return (& $mk 'UnsupportedFormat' '0xC00000BB' $rev "ReducedPowerDeclaredSkusExceedLimit($declaredSkus>32)_FailClosed" 0 'UnsupportedFormat' 'RequiresDeviceSkuMatch')
            }
            $offset = 14
            $parsedSkus = 0
            $totalTlvs = 0
            while ($offset -lt $len) {
                if (($len - $offset) -lt 8) {
                    return (& $mk 'ParseError' '0xC0000186' $rev "TruncatedReducedPowerTlvHeader(offset=$offset,len=$len)_FailClosed" 0 'ParseError' 'RequiresDeviceSkuMatch')
                }
                $tlvType = & $le32 $offset
                $tlvLen = [int64](& $le32 ($offset + 4))
                $padded = ($tlvLen + 3L) -band (-bnot 3L)
                $offset += 8
                $rem = [int64]($len - $offset)
                if ($tlvLen -gt $rem -or $padded -lt $tlvLen -or $padded -gt $rem) {
                    return (& $mk 'ParseError' '0xC0000186' $rev "TruncatedReducedPowerTlvBody(tlvLen=$tlvLen,rem=$rem)_FailClosed" 0 'ParseError' 'RequiresDeviceSkuMatch')
                }
                $totalTlvs++
                if ($tlvType -eq 64) {
                    if ($tlvLen -lt 12) {
                        return (& $mk 'ParseError' '0xC0000186' $rev "TruncatedReducedPowerSkuRecord(tlvLen=$tlvLen<12)_FailClosed" 0 'ParseError' 'RequiresDeviceSkuMatch')
                    }
                    if ($parsedSkus -ge 32) {
                        return (& $mk 'UnsupportedFormat' '0xC00000BB' $rev 'ReducedPowerSkuCountExceeds32_FailClosed' 0 'UnsupportedFormat' 'RequiresDeviceSkuMatch')
                    }
                    $parsedSkus++
                }
                $offset += [int]$padded
            }
            if ($parsedSkus -ne $declaredSkus -or ($declaredSkus -eq 0 -and $totalTlvs -ne 0)) {
                return (& $mk 'ParseError' '0xC0000186' $rev "ReducedPowerSkuCountMismatch(declared=$declaredSkus,parsed=$parsedSkus,tlvs=$totalTlvs)_FailClosed" 0 'ParseError' 'RequiresDeviceSkuMatch')
            }
            return (& $mk 'ValidClear' '0x00000000' $rev "ReducedPowerTableValid(rev=$rev,skus=$parsedSkus,requiresSkuMatchCheck)" $parsedSkus 'Valid' 'RequiresDeviceSkuMatch')
        }
        default {
            return (& $mk 'UnsupportedFormat' '0xC00000BB' $rev 'UnhandledTag_FailClosed' $null 'UnsupportedFormat')
        }
    }
}

# Evaluates a batch of UEFI variable items ({ Tag, Bytes, Optional ReadStatus })
# propagating same-batch WRDS state into WGDS and SGOM to match native C MarcoCollectPlatformSnapshot.
function ConvertFrom-UefiCnviVariableBatch([object[]]$Items) {
    $wrdsContext = 'Absent'
    $wrdsFound = $false
    foreach ($it in @($Items)) {
        if ($it.Tag -ceq 'WRDS') {
            $wrdsFound = $true
            $hasRs = if ($it -is [System.Collections.IDictionary]) { $it.Contains('ReadStatus') } else { [bool]$it.PSObject.Properties['ReadStatus'] }
            $rs = if ($hasRs) { [string]$it.ReadStatus } elseif ($null -ne $it.Bytes -and $it.Bytes.Length -gt 0) { 'Succeeded' } else { 'Absent' }
            if ($rs -ceq 'Succeeded' -and $null -ne $it.Bytes) {
                $wr = ConvertFrom-UefiCnviVariablePayload -Tag 'WRDS' -Bytes $it.Bytes
                if ($wr.ParseStatus -ceq 'ValidClear') { $wrdsContext = 'DisabledClear' }
                elseif ($wr.ParseStatus -ceq 'ValidRestricted') { $wrdsContext = 'EnabledRestricted' }
                else { $wrdsContext = 'InvalidOrError' }
            } elseif ($rs -ceq 'Absent') {
                $wrdsContext = 'Absent'
            } else {
                $wrdsContext = 'Unknown'
            }
            break
        }
    }
    if (-not $wrdsFound) { $wrdsContext = 'Absent' }
    $out = [System.Collections.Generic.List[object]]::new()
    foreach ($it in @($Items)) {
        $parsed = ConvertFrom-UefiCnviVariablePayload -Tag $it.Tag -Bytes $it.Bytes -WrdsContext $wrdsContext
        $out.Add([ordered]@{
            Tag = $it.Tag
            ByteLength = if ($null -ne $it.Bytes) { $it.Bytes.Length } else { 0 }
            BatchWrdsContext = $wrdsContext
            Result = $parsed
        })
    }
    return [ordered]@{
        BatchWrdsContext = $wrdsContext
        Items = $out.ToArray()
    }
}

# Pure deterministic AML PkgLength + static If(\_SB_.PC00.CNIP) + MethodOp(0x14)
# derivation directly from cached DSDT bytes (strictly static byte inspection;
# ZERO AML evaluation or OS ACPI IOCTL invocation).
function Read-AmlPkgLength([byte[]]$Bytes, [int]$Pos) {
    if ($null -eq $Bytes -or $Pos -lt 0 -or $Pos -ge $Bytes.Length) { return $null }
    $first = [int]$Bytes[$Pos]
    $rest = $first -shr 6
    if (($Pos + $rest) -ge $Bytes.Length) { return $null }
    $size = if ($rest -gt 0) { $first -band 15 } else { $first -band 63 }
    for ($i = 0; $i -lt $rest; $i++) {
        $size = $size -bor ([int]$Bytes[$Pos + 1 + $i] -shl (4 + 8 * $i))
    }
    return @((1 + $rest), ($Pos + $size))
}

function Test-LiveAmlScopeImmediatelyInsideIfCnip([byte[]]$DsdtBytes, [int]$ScopeOffset, [int]$ScopeEnd) {
    if ($null -eq $DsdtBytes -or $ScopeOffset -lt 17 -or $ScopeEnd -gt $DsdtBytes.Length) { return $false }
    # Exact ACPI AML encoding of \_SB_.PC00.CNIP: '\' (0x5C), MultiNamePrefix (0x2F), SegCount (0x03), "_SB_PC00CNIP"
    $pred = [byte[]](0x5C, 0x2F, 0x03) + [Text.Encoding]::ASCII.GetBytes('_SB_PC00CNIP')
    $predStart = $ScopeOffset - $pred.Length
    if ($predStart -lt 2) { return $false }
    for ($k = 0; $k -lt $pred.Length; $k++) {
        if ($DsdtBytes[$predStart + $k] -ne $pred[$k]) { return $false }
    }
    for ($plen = 1; $plen -le 4; $plen++) {
        $opPos = $predStart - $plen - 1
        if ($opPos -ge 0 -and $DsdtBytes[$opPos] -eq 0xA0) {
            $pl = Read-AmlPkgLength -Bytes $DsdtBytes -Pos ($opPos + 1)
            if ($null -ne $pl -and $pl[0] -eq $plen -and $pl[1] -ge $ScopeEnd) {
                return $true
            }
        }
    }
    return $false
}

function Get-LiveAmlScopeMethodDeclarations([byte[]]$DsdtBytes, [int]$ScopeOffset, [int]$ScopeEnd) {
    $methods = [System.Collections.Generic.List[string]]::new()
    if ($null -eq $DsdtBytes -or $ScopeOffset -lt 0 -or $ScopeEnd -gt $DsdtBytes.Length -or $ScopeOffset -ge $ScopeEnd) {
        return $methods.ToArray()
    }
    $p = $ScopeOffset
    while ($p -lt ($ScopeEnd - 6)) {
        if ($DsdtBytes[$p] -eq 0x14) {
            $pl = Read-AmlPkgLength -Bytes $DsdtBytes -Pos ($p + 1)
            if ($null -ne $pl -and $pl[1] -le $ScopeEnd -and ($p + 1 + $pl[0] + 4) -le $pl[1]) {
                $nameStart = $p + 1 + $pl[0]
                $b0 = $DsdtBytes[$nameStart]; $b1 = $DsdtBytes[$nameStart + 1]
                $b2 = $DsdtBytes[$nameStart + 2]; $b3 = $DsdtBytes[$nameStart + 3]
                $ok0 = (($b0 -ge 0x41 -and $b0 -le 0x5A) -or $b0 -eq 0x5F)
                $okRest = ($b1 -eq 0x5F -or ($b1 -ge 0x30 -and $b1 -le 0x39) -or ($b1 -ge 0x41 -and $b1 -le 0x5A)) -and
                          ($b2 -eq 0x5F -or ($b2 -ge 0x30 -and $b2 -le 0x39) -or ($b2 -ge 0x41 -and $b2 -le 0x5A)) -and
                          ($b3 -eq 0x5F -or ($b3 -ge 0x30 -and $b3 -le 0x39) -or ($b3 -ge 0x41 -and $b3 -le 0x5A))
                if ($ok0 -and $okRest) {
                    $mn = [Text.Encoding]::ASCII.GetString($DsdtBytes, $nameStart, 4)
                    if (-not $methods.Contains($mn)) { $methods.Add($mn) }
                    $p = $pl[1]
                    continue
                }
            }
        }
        $p++
    }
    return $methods.ToArray()
}

# Verifies an archived cnvw-scope.json (array of scope objects with offset/end/sha256/
# static_method_declarations) with BOTH:
#   (1) cryptographic slice hash verification against live cached DSDT bytes, AND
#   (2) independent semantic verification: pinned reviewed archive + baseline DSDT
#       SHA-256 AND direct live-AML derivation of If(\_SB_.PC00.CNIP) and MethodOp(0x14).
# Cleanly separates slice-byte match from semantic method/condition attribution so
# tampering only JSON method declarations or CNIP flags while keeping identical slices
# NEVER yields SemanticAttributionVerified = $true.
function Resolve-ArchivedCnvwScopeAttribution(
    [string]$ArchivePath,
    [byte[]]$LiveDsdtBytes,
    [string]$LiveDsdtSha256,
    [string]$TemplateRefDsdtSha256,
    [string]$ReviewedArchiveSha256 = '1A460D397DAD28E57FBE1C42095907C8A18AA441FFE3CCE9C231D5F752E31CE4',
    [string]$ReviewedBaselineDsdtSha256 = '016F8F9FA5643747530C146B2D44CBADD6F73421E812C361D02298CA3F32B062'
) {
    $methodMap = @{}
    $info = [ordered]@{
        Provided = $false
        AttributionStatus = 'NoArchiveProvided_BuiltInTemplateOnly'
        SourceKind = 'BuiltInBoardTemplate_NotParsedFromLiveDsdt'
        ArchivePath = $null
        ArchiveSha256 = $null
        ArchiveSchema = $null
        ArchiveDeclaredFullDsdtSha256 = $null
        ReviewedArchiveExpectedSha256 = $ReviewedArchiveSha256
        ArchiveMatchesReviewedPin = $null
        ReviewedBaselineDsdtSha256 = $ReviewedBaselineDsdtSha256
        LiveCachedDsdtSha256 = $LiveDsdtSha256
        LiveDsdtMatchesReviewedBaseline = ($LiveDsdtSha256 -ceq $ReviewedBaselineDsdtSha256)
        LiveDsdtMatchesAllArchiveSlices = $null
        LiveAmlConditionsMatchArchive = $null
        LiveAmlMethodsMatchArchive = $null
        SemanticAttributionVerified = $false
        TemplateReferenceDsdtSha256 = $TemplateRefDsdtSha256
        LiveDsdtMatchesTemplateReferenceSha256 = ($LiveDsdtSha256 -ceq $TemplateRefDsdtSha256)
        ArchivedScopes = @()
    }
    if ([string]::IsNullOrWhiteSpace($ArchivePath)) {
        return [ordered]@{ Info = $info; MethodScopeMap = $methodMap }
    }
    if (-not (Test-Path -LiteralPath $ArchivePath -PathType Leaf)) {
        throw "ArchivedCnvwScopeJson not found: $ArchivePath"
    }
    $arcBytes = [IO.File]::ReadAllBytes($ArchivePath)
    $arcSha = Get-BytesSha256Hex $arcBytes
    $arcText = [Text.Encoding]::UTF8.GetString($arcBytes)
    if ($arcText.Length -gt 0 -and $arcText[0] -eq [char]0xFEFF) { $arcText = $arcText.Substring(1) }
    $parsed = $arcText | ConvertFrom-Json

    $scopeCandidates = @()
    if ($null -ne $parsed) {
        if ($parsed -is [System.Array]) {
            $scopeCandidates = @($parsed)
        } elseif ($parsed.PSObject.Properties['scopes'] -and $null -ne $parsed.scopes) {
            $scopeCandidates = @($parsed.scopes)
        } elseif ($parsed.PSObject.Properties['static_method_declarations'] -and $parsed.PSObject.Properties['sha256']) {
            $scopeCandidates = @($parsed)
        }
    }

    $isScopeArray = ($scopeCandidates.Count -gt 0)
    foreach ($sc in $scopeCandidates) {
        if ($null -eq $sc -or
            -not $sc.PSObject.Properties['offset'] -or
            -not $sc.PSObject.Properties['sha256'] -or
            -not $sc.PSObject.Properties['static_method_declarations']) {
            $isScopeArray = $false
            break
        }
    }

    $arcMatchesPin = ($arcSha -ceq $ReviewedArchiveSha256)
    $liveMatchesBaseline = ($LiveDsdtSha256 -ceq $ReviewedBaselineDsdtSha256)

    if (-not $isScopeArray) {
        $info.Provided = $true
        $info.ArchivePath = $ArchivePath
        $info.ArchiveSha256 = $arcSha
        $info.ArchiveSchema = 'Unrecognized'
        $info.ArchiveMatchesReviewedPin = $arcMatchesPin
        $info.AttributionStatus = 'UnrecognizedArchiveSchema_FailClosed'
        $info.SourceKind = 'Unknown'
        $info.LiveDsdtMatchesAllArchiveSlices = $false
        $info.LiveAmlConditionsMatchArchive = $false
        $info.LiveAmlMethodsMatchArchive = $false
        $info.SemanticAttributionVerified = $false
        return [ordered]@{ Info = $info; MethodScopeMap = $methodMap }
    }

    $scopeRecords = [System.Collections.Generic.List[object]]::new()
    $allSlicesMatched = ($null -ne $LiveDsdtBytes -and $LiveDsdtBytes.Length -ge 36)
    $allCondsMatched = $allSlicesMatched
    $allMethodsMatched = $allSlicesMatched
    for ($idx = 0; $idx -lt $scopeCandidates.Count; $idx++) {
        $sc = $scopeCandidates[$idx]
        $off = [int]$sc.offset
        $sz = if ($sc.PSObject.Properties['size'] -and $null -ne $sc.size) { [int]$sc.size } elseif ($sc.PSObject.Properties['end'] -and $null -ne $sc.end) { ([int]$sc.end) - $off } else { -1 }
        $end = if ($sc.PSObject.Properties['end'] -and $null -ne $sc.end) { [int]$sc.end } else { $off + $sz }
        $declSha = ([string]$sc.sha256).Trim().ToUpperInvariant()
        $hasCnipProp = [bool]$sc.PSObject.Properties['immediately_inside_static_if_CNIP']
        $ifCnip = if ($hasCnipProp) { [bool]$sc.immediately_inside_static_if_CNIP } else { $null }
        $listing = if ($sc.PSObject.Properties['listing']) { [string]$sc.listing } else { $null }
        $segs = if ($sc.PSObject.Properties['name_segments'] -and $null -ne $sc.name_segments) { @($sc.name_segments | ForEach-Object { [string]$_ }) } else { @() }
        $decls = @($sc.static_method_declarations | ForEach-Object { [string]$_ })

        $actualSha = $null
        $sliceMatch = $false
        $amlIfCnip = $null
        $condMatch = $false
        $amlMethods = @()
        $methodsMatch = $false
        if ($null -ne $LiveDsdtBytes -and $off -ge 0 -and $sz -gt 0 -and ($off + $sz) -eq $end -and $end -le $LiveDsdtBytes.Length -and $declSha -match '^[0-9A-F]{64}$') {
            $slice = New-Object byte[] $sz
            [Buffer]::BlockCopy($LiveDsdtBytes, $off, $slice, 0, $sz)
            $actualSha = Get-BytesSha256Hex $slice
            $sliceMatch = ($actualSha -ceq $declSha)
            $amlIfCnip = Test-LiveAmlScopeImmediatelyInsideIfCnip -DsdtBytes $LiveDsdtBytes -ScopeOffset $off -ScopeEnd $end
            $condMatch = ($hasCnipProp -and ($ifCnip -eq $amlIfCnip))
            $amlMethods = @(Get-LiveAmlScopeMethodDeclarations -DsdtBytes $LiveDsdtBytes -ScopeOffset $off -ScopeEnd $end)
            $jsonSet = @($decls | Sort-Object -Unique)
            $amlSet = @($amlMethods | Sort-Object -Unique)
            $methodsMatch = (($jsonSet -join ',') -ceq ($amlSet -join ','))
        }
        if (-not $sliceMatch) { $allSlicesMatched = $false }
        if (-not $condMatch) { $allCondsMatched = $false }
        if (-not $methodsMatch) { $allMethodsMatched = $false }
        $rec = [ordered]@{
            ScopeIndex = $idx
            Offset = $off
            End = $end
            Size = $sz
            NameSegments = $segs
            DeclaredImmediatelyInsideStaticIfCnip = $ifCnip
            LiveAmlDerivedIfCnip = $amlIfCnip
            ConditionMatchesLiveAml = $condMatch
            Listing = $listing
            DeclaredSliceSha256 = $declSha
            LiveDsdtSliceSha256 = $actualSha
            SliceMatchesLiveDsdt = $sliceMatch
            StaticMethodDeclarations = $decls
            LiveAmlDerivedMethods = $amlMethods
            MethodsMatchLiveAml = $methodsMatch
            ImmediatelyInsideStaticIfCnip = if ($condMatch) { $amlIfCnip } else { $null }
        }
        $scopeRecords.Add($rec)
    }

    # Semantic attribution requires BOTH:
    #  - Cryptographic slice match against live DSDT, AND
    #  - Pinned reviewed archive + baseline DSDT SHA-256 match, AND
    #  - Direct live-AML If(CNIP) condition and MethodOp(0x14) declaration agreement.
    $semanticVerified = ($allSlicesMatched -and $arcMatchesPin -and $liveMatchesBaseline -and $allCondsMatched -and $allMethodsMatched)
    if ($semanticVerified) {
        foreach ($rec in $scopeRecords) {
            foreach ($dm in $rec.StaticMethodDeclarations) {
                if (-not $methodMap.ContainsKey($dm)) {
                    $methodMap[$dm] = $rec
                }
            }
        }
    }

    $info.Provided = $true
    $info.ArchivePath = $ArchivePath
    $info.ArchiveSha256 = $arcSha
    $info.ArchiveSchema = 'CnvwScopeArray.v1'
    $info.ArchiveMatchesReviewedPin = $arcMatchesPin
    $info.LiveDsdtMatchesAllArchiveSlices = $allSlicesMatched
    $info.LiveAmlConditionsMatchArchive = $allCondsMatched
    $info.LiveAmlMethodsMatchArchive = $allMethodsMatched
    $info.SemanticAttributionVerified = $semanticVerified
    $info.ArchivedScopes = $scopeRecords.ToArray()
    if ($semanticVerified) {
        $info.AttributionStatus = 'ReviewedArchivePinnedAndLiveDsdtAmlVerified'
        $info.SourceKind = 'ReviewedArchivedCnvwScopeJson_PinnedAndLiveAmlVerified'
    } elseif ($allSlicesMatched) {
        $info.AttributionStatus = 'SlicesMatchedLiveDsdt_ButArchiveAnnotationsUnverifiedOrContradicted'
        $info.SourceKind = 'SliceMatchedOnly_ArchiveAnnotationsUnverified'
    } else {
        $info.AttributionStatus = 'ArchiveSliceMismatchWithLiveDsdt_FailClosed'
        $info.SourceKind = 'ArchivedCnvwScopeJson_UnverifiedMismatch'
    }
    return [ordered]@{ Info = $info; MethodScopeMap = $methodMap }
}

if ($LibraryOnly) {
    return
}

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
$isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

# 1. Host, Baseboard, BIOS & Target AX101 Instance Stack
$bb = Get-CimInstance Win32_BaseBoard -ErrorAction SilentlyContinue | Select-Object -First 1
$bios = Get-CimInstance Win32_BIOS -ErrorAction SilentlyContinue | Select-Object -First 1
$cs = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue | Select-Object -First 1
$sbReg = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' -Name UEFISecureBootEnabled -ErrorAction SilentlyContinue).UEFISecureBootEnabled

$axList = @(Get-PnpDevice -PresentOnly -InstanceId ($ExpectedInstancePrefix + '*') -ErrorAction SilentlyContinue)
$axNode = $null
if ($axList.Count -eq 1) {
    $instId = $axList[0].InstanceId
    $keys = @(
        'DEVPKEY_Device_Service','DEVPKEY_Device_DriverProvider','DEVPKEY_Device_DriverInfPath',
        'DEVPKEY_Device_DriverInfSection','DEVPKEY_Device_DriverVersion','DEVPKEY_Device_ProblemCode',
        'DEVPKEY_Device_DevNodeStatus','DEVPKEY_Device_PDOName','DEVPKEY_Device_BiosDeviceName',
        'DEVPKEY_Device_LocationPaths','DEVPKEY_Device_Stack','DEVPKEY_Device_Parent',
        'DEVPKEY_Device_HardwareIds','DEVPKEY_Device_LastArrivalDate'
    )
    $pm = @{}
    foreach ($pr in @(Get-PnpDeviceProperty -InstanceId $instId -KeyName $keys -ErrorAction SilentlyContinue)) {
        $pm[$pr.KeyName] = if ($pr.Data -is [datetime]) { $pr.Data.ToUniversalTime().ToString('o') } else { $pr.Data }
    }
    $axNode = [ordered]@{
        InstanceId = $instId
        Status = [string]$axList[0].Status
        FriendlyName = [string]$axList[0].FriendlyName
        Service = $pm['DEVPKEY_Device_Service']
        DriverProvider = $pm['DEVPKEY_Device_DriverProvider']
        DriverInfPath = $pm['DEVPKEY_Device_DriverInfPath']
        DriverInfSection = $pm['DEVPKEY_Device_DriverInfSection']
        DriverVersion = $pm['DEVPKEY_Device_DriverVersion']
        ProblemCode = $pm['DEVPKEY_Device_ProblemCode']
        DevNodeStatus = $pm['DEVPKEY_Device_DevNodeStatus']
        PdoName = $pm['DEVPKEY_Device_PDOName']
        BiosDeviceName = $pm['DEVPKEY_Device_BiosDeviceName']
        LocationPaths = @($pm['DEVPKEY_Device_LocationPaths'])
        DeviceStack = @($pm['DEVPKEY_Device_Stack'])
        ParentInstanceId = $pm['DEVPKEY_Device_Parent']
        HardwareIds = @($pm['DEVPKEY_Device_HardwareIds'])
        LastArrivalUtc = $pm['DEVPKEY_Device_LastArrivalDate']
    }
}

# 2. Documented Source A: Intel CNVi UEFI NVRAM Variables (Separated ReadStatus / Existence / StructureStatus / ParseStatus / Batch WRDS Context)
$intelUefiGuid = '{92daaf2f-c02b-455b-b2ec-f5a3594f4aea}'
$privRc = [MarcoDrop.RegDiag.NativeProbe]::TryEnableSystemEnvironmentPrivilege()
$payloadDirFull = $null
if (-not [string]::IsNullOrWhiteSpace($PayloadDirectory)) {
    $payloadDirFull = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($PayloadDirectory)
    New-Item -ItemType Directory -Path $payloadDirFull -Force | Out-Null
}

$uefiSpecs = @(
    @{ Name = 'UefiCnvCommonSTEP'; Tag = 'STEP' },
    @{ Name = 'UefiCnvWlanOemSignedPnvm'; Tag = 'OemSignedPnvm' },
    @{ Name = 'UefiCnvWlanReducedPower'; Tag = 'ReducedPower' },
    @{ Name = 'UefiCnvWlanWRDD'; Tag = 'WRDD' },
    @{ Name = 'UefiCnvWlanWRDS'; Tag = 'WRDS' },
    @{ Name = 'UefiCnvWlanEWRD'; Tag = 'EWRD' },
    @{ Name = 'UefiCnvWlanWGDS'; Tag = 'WGDS' },
    @{ Name = 'UefiCnvWlanSarGeoOffsetMapping'; Tag = 'SGOM' },
    @{ Name = 'UefiCnvWlanPPAG'; Tag = 'PPAG' },
    @{ Name = 'UefiCnvWlanWTAS'; Tag = 'WTAS' },
    @{ Name = 'UefiCnvWlanSPLC'; Tag = 'SPLC' },
    @{ Name = 'UefiCnvWlanECKV'; Tag = 'ECKV' },
    @{ Name = 'UefiCnvWlanGeneralCfg'; Tag = 'DSM' },
    @{ Name = 'CnvUefiWlanUATS'; Tag = 'UATS' }
)
$uefiResults = [System.Collections.Generic.List[object]]::new()
$batchWrdsContext = 'Unknown'
foreach ($spec in $uefiSpecs) {
    $res = [MarcoDrop.RegDiag.NativeProbe]::ReadUefiVariable($spec.Name, $intelUefiGuid)
    $len = [int]$res[0]
    $err = [int]$res[1]
    $raw = [byte[]]$res[2]

    $readStatus = 'ReadError'
    $existence = 'Unknown'
    $structureStatus = 'NotParsed'
    $contextDep = 'None'
    $wrdsUsed = $batchWrdsContext
    $parseStatus = 'NotParsed'
    $parseCode = $null
    $structVer = $null
    $parsedSkuCount = $null
    $payloadSha = $null
    $savedFile = $null
    $savedFileRel = $null
    $constraint = ''
    $rawMccU32 = $null
    $rawMccHex = $null
    $rawMccText = $null
    $codeTableId = $null
    $codeTableClass = $null
    $sourcePolicyId = $null
    $sourceTrusted = $null
    $biosCandidateAccepted = $null
    $biosCandidateDomain = $null
    $deviceEffectiveDomainResolved = $null
    $deviceEffectiveDomain = $null
    $deviceEffectiveDomainStatus = $null
    $singleDomainResolved = $null
    $effectiveDomain = $null

    if ($len -gt 0 -and $null -ne $raw -and $err -eq 0) {
        $readStatus = 'Succeeded'
        $existence = 'Present'
        $payloadSha = Get-BytesSha256Hex $raw
        if ($null -ne $payloadDirFull) {
            $savedFileRel = $spec.Name + '.bin'
            $savedFile = Join-Path $payloadDirFull $savedFileRel
            Write-NewExclusiveBytes -Path $savedFile -Bytes $raw
        }
        $parsed = ConvertFrom-UefiCnviVariablePayload -Tag $spec.Tag -Bytes $raw -WrdsContext $batchWrdsContext
        $structureStatus = $parsed.StructureStatus
        $contextDep = $parsed.ContextDependency
        $wrdsUsed = $parsed.WrdsContextUsed
        $parseStatus = $parsed.ParseStatus
        $parseCode = $parsed.ParseStatusCode
        $structVer = $parsed.StructureVersion
        $parsedSkuCount = $parsed.ParsedSkuCount
        $constraint = $parsed.EffectiveConstraint
        if ($parsed.Contains('RawMccU32')) {
            $rawMccU32 = $parsed['RawMccU32']
            $rawMccHex = $parsed['RawMccHex']
            $rawMccText = $parsed['RawMccText']
            $codeTableId = $parsed['CodeTableId']
            $codeTableClass = $parsed['CodeTableClass']
            $sourcePolicyId = $parsed['SourcePolicyId']
            $sourceTrusted = $parsed['SourceTrusted']
            $biosCandidateAccepted = $parsed['BiosCandidateAccepted']
            $biosCandidateDomain = $parsed['BiosCandidateDomain']
            $deviceEffectiveDomainResolved = $parsed['DeviceEffectiveRegulatoryDomainResolved']
            $deviceEffectiveDomain = $parsed['DeviceEffectiveRegulatoryDomain']
            $deviceEffectiveDomainStatus = $parsed['DeviceEffectiveRegulatoryDomainStatus']
            $singleDomainResolved = $parsed['SingleRegulatoryDomainResolved']
            $effectiveDomain = $parsed['EffectiveRegulatoryDomain']
        }
    } elseif ($err -eq 203) {
        $readStatus = 'Absent'
        $existence = 'Absent'
        $constraint = 'VariableNotPresentInUefiNvram(ERROR_ENVVAR_NOT_FOUND)'
    } elseif ($err -eq 1314) {
        $readStatus = 'PrivilegeNotHeld'
        $existence = 'Unreachable'
        $constraint = 'RequiresSeSystemEnvironmentPrivilege(ERROR_PRIVILEGE_NOT_HELD)'
    } elseif ($err -eq 122) {
        $readStatus = 'BufferTooSmall'
        $existence = 'IncompleteBufferTooSmall'
        $constraint = 'Exceeds64KBReadBuffer(ERROR_INSUFFICIENT_BUFFER)_IncompleteRead_FailClosed'
    } else {
        $readStatus = 'ReadError'
        $existence = 'Unknown'
        $constraint = "Win32Error($err)"
    }

    if ($spec.Tag -ceq 'WRDS') {
        if ($readStatus -ceq 'Succeeded' -and $parseStatus -ceq 'ValidClear') { $batchWrdsContext = 'DisabledClear' }
        elseif ($readStatus -ceq 'Succeeded' -and $parseStatus -ceq 'ValidRestricted') { $batchWrdsContext = 'EnabledRestricted' }
        elseif ($readStatus -ceq 'Absent') { $batchWrdsContext = 'Absent' }
        elseif ($readStatus -ceq 'Succeeded') { $batchWrdsContext = 'InvalidOrError' }
        else { $batchWrdsContext = 'Unknown' }
    }

    $uefiResults.Add([ordered]@{
        Source = 'UEFI_NVRAM'
        Guid = $intelUefiGuid
        VariableName = $spec.Name
        Path = "$intelUefiGuid\$($spec.Name)"
        Tag = $spec.Tag
        Invoked = $true
        PrivilegeAdjustWin32Error = $privRc
        ReadStatus = $readStatus
        Existence = $existence
        Win32Error = $err
        ByteLength = $len
        PayloadSha256 = $payloadSha
        SavedPayloadFile = $savedFile
        SavedPayloadRelativePath = $savedFileRel
        StructureStatus = $structureStatus
        ContextDependency = $contextDep
        WrdsContextUsed = $wrdsUsed
        ParseStatus = $parseStatus
        ParseStatusCode = $parseCode
        StructureVersion = $structVer
        ParsedSkuCount = $parsedSkuCount
        RawMccU32 = $rawMccU32
        RawMccHex = $rawMccHex
        RawMccText = $rawMccText
        CodeTableId = $codeTableId
        CodeTableClass = $codeTableClass
        SourcePolicyId = $sourcePolicyId
        SourceTrusted = $sourceTrusted
        BiosCandidateAccepted = $biosCandidateAccepted
        BiosCandidateDomain = $biosCandidateDomain
        DeviceEffectiveRegulatoryDomainResolved = $deviceEffectiveDomainResolved
        DeviceEffectiveRegulatoryDomain = $deviceEffectiveDomain
        DeviceEffectiveRegulatoryDomainStatus = $deviceEffectiveDomainStatus
        SingleRegulatoryDomainResolved = $singleDomainResolved
        EffectiveRegulatoryDomain = $effectiveDomain
        EffectiveConstraint = $constraint
        CanAuthorizeTx = $false
    })
}

# 3. Documented Source B: Cached ACPI DSDT Static Structural Audit (NO AML execution!)
$dsdtKeyPath = 'HKLM:\HARDWARE\ACPI\DSDT'
$dsdtEntry = $null
$dsdtBytes = $null
if (Test-Path -LiteralPath $dsdtKeyPath) {
    $stack = New-Object System.Collections.Stack
    $stack.Push((Get-Item -LiteralPath $dsdtKeyPath))
    while ($stack.Count -gt 0 -and $null -eq $dsdtEntry) {
        $cur = $stack.Pop()
        $val = (Get-ItemProperty -LiteralPath $cur.PSPath -Name '00000000' -ErrorAction SilentlyContinue).'00000000'
        if ($val -is [byte[]] -and $val.Length -ge 36 -and [Text.Encoding]::ASCII.GetString($val, 0, 4) -ceq 'DSDT') {
            $dsdtBytes = $val
            $sha = Get-BytesSha256Hex $val
            $sum = 0; foreach ($b in $val) { $sum = ($sum + $b) -band 0xFF }
            $dsdtEntry = [ordered]@{
                RegistryPath = $cur.Name
                ByteLength = $val.Length
                Sha256 = $sha
                ChecksumValid = ($sum -eq 0)
                ContainsCnvwTag = ([Text.Encoding]::ASCII.GetString($val).IndexOf('CNVW', [StringComparison]::Ordinal) -ge 0)
                ContainsCnipTag = ([Text.Encoding]::ASCII.GetString($val).IndexOf('CNIP', [StringComparison]::Ordinal) -ge 0)
                Note = 'StaticCachedAmlOnly_NoRuntimeAmlExecutionPerformed'
            }
            break
        }
        foreach ($sub in @(Get-ChildItem -LiteralPath $cur.PSPath -ErrorAction SilentlyContinue)) { $stack.Push($sub) }
    }
}

$templateRefDsdtSha = '016F8F9FA5643747530C146B2D44CBADD6F73421E812C361D02298CA3F32B062'
$liveDsdtSha = if ($dsdtEntry) { [string]$dsdtEntry.Sha256 } else { $null }
$arcFull = if (-not [string]::IsNullOrWhiteSpace($ArchivedCnvwScopeJson)) {
    $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ArchivedCnvwScopeJson)
} else { '' }
$resolvedScope = Resolve-ArchivedCnvwScopeAttribution -ArchivePath $arcFull -LiveDsdtBytes $dsdtBytes `
    -LiveDsdtSha256 $liveDsdtSha -TemplateRefDsdtSha256 $templateRefDsdtSha
$archivedScopeInfo = $resolvedScope.Info
$archivedMethodMap = $resolvedScope.MethodScopeMap

$declaredCnvwMethods = @(
    @{ Method = 'WRDD'; DeclaredRev = 0; DeclaredSubPkgElements = 2;  Fields = 'WDM1(domain), CID1(mcc)' },
    @{ Method = 'WRDS'; DeclaredRev = 2; DeclaredSubPkgElements = 46; Fields = '0x07, STXE(enable), 44 SAR bytes (ST10..CD2A)' },
    @{ Method = 'EWRD'; DeclaredRev = 2; DeclaredSubPkgElements = 135; Fields = '0x07, STDE(enable), STRS(profiles), 132 SAR bytes (ST20..CD71)' },
    @{ Method = 'WGDS'; DeclaredRev = 3; DeclaredSubPkgElements = 74; Fields = '0x07, SDGN(profiles), 72 geo-delta bytes (SD11..SD89)' },
    @{ Method = 'PPAG'; DeclaredRev = 1; DeclaredSubPkgElements = 24; Fields = '0x07, WAGE(mode), 22 gain bytes (AGA1..AGBB)' },
    @{ Method = 'WTAS'; DeclaredRev = 1; DeclaredSubPkgElements = 19; Fields = '0x07, WTSV(selection), WTLE(blocklistLen), BL01..BL16' },
    @{ Method = 'SPLC'; DeclaredRev = 0; DeclaredSubPkgElements = 3;  Fields = 'DOM1(domain), LIM1(limit), TIM1(window)' },
    @{ Method = 'ECKV'; DeclaredRev = 0; DeclaredSubPkgElements = 2;  Fields = '0x07, CECV(32kHz ext clock)' },
    @{ Method = '_DSM'; DeclaredRev = 0; DeclaredSubPkgElements = $null; Fields = 'EDSM {f21202bf-...} funcs 0..8 (0x01FF) or 0..12 (0x1FFF if WGAS==1); IDSM {7266172c-...}' }
)
$acpiMethodAudit = [System.Collections.Generic.List[object]]::new()
foreach ($m in $declaredCnvwMethods) {
    $presentInArchive = $null
    $matchedScope = $null
    if ($archivedScopeInfo.Provided -and $archivedScopeInfo.SemanticAttributionVerified -eq $true) {
        if ($archivedMethodMap.ContainsKey($m.Method)) {
            $presentInArchive = $true
            $matchedScope = $archivedMethodMap[$m.Method]
        } else {
            $presentInArchive = $false
        }
    }
    $acpiMethodAudit.Add([ordered]@{
        Source = 'ACPI_PDO_METHOD'
        Path = "\_SB_.PC00.CNVW.$($m.Method)"
        Invoked = $false
        Disposition = 'NotInvoked'
        ReturnStatus = 'NotEvaluatedInReadOnlyUserMode'
        MethodDeclarationSource = $archivedScopeInfo.SourceKind
        LiveDsdtMatchesAllArchiveSlices = $archivedScopeInfo.LiveDsdtMatchesAllArchiveSlices
        SemanticAttributionVerified = $archivedScopeInfo.SemanticAttributionVerified
        PresentInArchivedScope = $presentInArchive
        ArchivedScopeIndex = if ($matchedScope) { $matchedScope.ScopeIndex } else { $null }
        ArchivedScopeOffset = if ($matchedScope) { $matchedScope.Offset } else { $null }
        ArchivedScopeEnd = if ($matchedScope) { $matchedScope.End } else { $null }
        ArchivedScopeSliceSha256 = if ($matchedScope) { $matchedScope.DeclaredSliceSha256 } else { $null }
        ArchivedScopeSliceMatchesLiveDsdt = if ($matchedScope) { $matchedScope.SliceMatchesLiveDsdt } else { $null }
        ArchivedScopeImmediatelyInsideStaticIfCnip = if ($matchedScope) { $matchedScope.ImmediatelyInsideStaticIfCnip } else { $null }
        ArchivedScopeListing = if ($matchedScope) { $matchedScope.Listing } else { $null }
        StaticLayoutMetadataSource = 'BuiltInBoardTemplate_NotParsedFromArchiveOrLiveDsdt'
        TemplateReferenceDsdtSha256 = $archivedScopeInfo.TemplateReferenceDsdtSha256
        LiveDsdtMatchesTemplateReferenceSha256 = $archivedScopeInfo.LiveDsdtMatchesTemplateReferenceSha256
        StaticDeclaredRevision = $m.DeclaredRev
        StaticDeclaredSubPkgElements = $m.DeclaredSubPkgElements
        StaticDeclaredFields = $m.Fields
        EffectiveConstraint = if ($matchedScope -and $matchedScope.ImmediatelyInsideStaticIfCnip -eq $true) {
            'RuntimeValueUnknown_StaticDeclarationOnlyInsideConditionalIfCnipScope_NotInvoked'
        } else {
            'RuntimeValueUnknown_MustBeEvaluatedAgainstPdoAcpiStack'
        }
        CanAuthorizeTx = $false
    })
}

# 4. UMDF 2 PDO ACPI Reachability Evidence (Raw System EventLog Audit Separated from Non-Authoritative Notes)
$umdfFailures = @()
try {
    $evts = @(Get-WinEvent -FilterHashtable @{ LogName='System'; ProviderName='Microsoft-Windows-DriverFrameworks-UserMode'; Id=10121 } -MaxEvents 10 -ErrorAction SilentlyContinue)
    foreach ($ev in $evts) {
        $xml = [xml]$ev.ToXml()
        $uf = $xml.Event.UserData.UMDFVerifierFailure
        if ($null -ne $uf -and $uf.Driver -like '*marcodrop*') {
            $umdfFailures += [ordered]@{
                RecordId = $ev.RecordId
                Utc = $ev.TimeCreated.ToUniversalTime().ToString('o')
                Driver = [string]$uf.Driver
                Category = [string]$uf.Category
                ErrorNumber = [string]$uf.ErrorNumber
                Location = [string]$uf.Location
                UmdfVersion = [string]$uf.UMDFVersion
            }
        }
    }
} catch {}

# 5. Corroborating Windows Runtime Telemetry (Strictly Non-Authorizing)
$wlanDiagSummary = [MarcoDrop.RegDiag.NativeProbe]::QueryWlanOpCodeSummary('AX101')
$winGeo = (Get-ItemProperty -LiteralPath 'Registry::HKEY_USERS\.DEFAULT\Control Panel\International\Geo' -Name 'Name' -ErrorAction SilentlyContinue).Name
$netwtwEvents = @()
try {
    $ne = @(Get-WinEvent -FilterHashtable @{ LogName='System'; ProviderName='Netwtw14' } -MaxEvents 8 -ErrorAction SilentlyContinue)
    foreach ($ev in $ne) {
        $xml = [xml]$ev.ToXml()
        $binHex = [string]$xml.Event.EventData.Binary
        $tailHex = if ($binHex.Length -ge 80) { $binHex.Substring(80) } else { $binHex }
        $netwtwEvents += [ordered]@{
            RecordId = $ev.RecordId
            Utc = $ev.TimeCreated.ToUniversalTime().ToString('o')
            EventId = $ev.Id
            Message = ($ev.Message -replace '\s+', ' ').Trim()
            DumpDataTailHex = $tailHex
            CanAuthorizeTx = $false
        }
    }
} catch {}

# 6. Operational Handoff & Cleanliness Check
$nekoSvc = Get-CimInstance Win32_Service -Filter "Name='NekoDropService'" -ErrorAction SilentlyContinue
$progDir = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'MarcoDrop\Ax101SessionState'
$progFiles = if (Test-Path -LiteralPath $progDir) { @(Get-ChildItem -LiteralPath $progDir -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.Name }) } else { @() }

$report = [ordered]@{
    Schema = 'MarcoDrop.PlatformRegulatoryDiag.v3'
    Utc = [datetime]::UtcNow.ToString('o')
    ReadOnlyConfirmed = $true
    ProcessContext = [ordered]@{
        Is64BitProcess = [Environment]::Is64BitProcess
        IsAdministrator = $isAdmin
        PowerShellVersion = $PSVersionTable.PSVersion.ToString()
        SeSystemEnvironmentPrivilegeAdjustWin32Error = $privRc
        PayloadDirectory = $payloadDirFull
    }
    PlatformIdentity = [ordered]@{
        ComputerName = $env:COMPUTERNAME
        BaseBoardManufacturer = if ($bb) { $bb.Manufacturer } else { $null }
        BaseBoardProduct = if ($bb) { $bb.Product } else { $null }
        BiosVersion = if ($bios) { $bios.SMBIOSBIOSVersion } else { $null }
        BiosReleaseDate = if ($bios) { $bios.ReleaseDate } else { $null }
        SystemModel = if ($cs) { $cs.Model } else { $null }
        SecureBootEnabled = ($sbReg -eq 1)
        Ax101 = $axNode
    }
    OemRegulatoryReconciliation = [ordered]@{
        IntelGuidanceReference = 'Intel Article 000005687 (Regulatory Information Regarding Wireless Hardware Installation or Upgrade)'
        BoardModuleProfile = 'Colorful BATTLE-AX B760M-GHA WIFI D5 (BIOS 1004) factory CNVi Intel Wi-Fi 6 AX101 (1x1, non-160MHz, non-6E, Install_GEN_SLR_HrP1_101_AX_no_160_1x1_WinT_non_6e)'
        Policy = 'Board/antenna/country regulatory limits must be verified from runtime platform/firmware data; Intel 000005687 confers no TX permission to a custom driver; Windows Geo, static DSDT presence, Netwtw14 event logs, or single Flags6 bits NEVER authorize active TX.'
    }
    Sources = [ordered]@{
        UefiBatchWrdsContext = $batchWrdsContext
        UefiCnviVariables = $uefiResults.ToArray()
        AcpiCachedDsdtStatic = $dsdtEntry
        AcpiStaticScopeAttribution = $archivedScopeInfo
        AcpiCnvwRuntimeMethods = $acpiMethodAudit.ToArray()
        UmdfPdoAcpiReachability = [ordered]@{
            ObservedLiveDeviceStack = if ($axNode) { $axNode.DeviceStack } else { @() }
            PdoName = if ($axNode) { $axNode.PdoName } else { $null }
            BiosDeviceName = if ($axNode) { $axNode.BiosDeviceName } else { $null }
            HistoricalUmdfVerifierEventsRaw = $umdfFailures
            RawEventScopeNote = 'Single EventID 10121 record locates WUDFHost!CWudfDeviceStack::Forward (wudfdevstack.cpp:2885) only; it does not by itself identify the IOCTL code, failing NTSTATUS, or root cause and is retained strictly as corroborating historical context.'
            PriorPreview36And37BackendBehavior = 'MarcoWdfEvalDeviceAcpiMethod returned MarcoAcpiEvalUnreadableInUmdf without issuing IOCTL_ACPI_EVAL_METHOD; collector mapped that to PlatformSarState=Unknown and AcpiStatus=0xC00000BB (not a BIOS evaluation refusal).'
            EngineeringNotesNonAuthoritative = 'UmdfFileObjectPolicy=AllowNullAndUnknownFileObjects only configures null/unknown file-object forwarding policy in UMDF 2; real PDO reachability of IOCTL_ACPI_EVAL_METHOD on \Device\NTPNP_PCI0005 remains unverified until a separately reviewed zero-TX Option A-1 WRDD probe runs.'
        }
        CorroboratingNonAuthorizingTelemetry = [ordered]@{
            WindowsDefaultGeoName = $winGeo
            WindowsGeoCanAuthorizeTx = $false
            WlanApiSummary = $wlanDiagSummary
            RecentNetwtw14SystemEvents = $netwtwEvents
            Note = 'Strictly observational/corroborating; NEVER substitutes for runtime WRDD/WRDS/EWRD/WGDS/PPAG/WTAS/SPLC/_DSM verification.'
        }
    }
    OperationalHandoff = [ordered]@{
        NekoDropServiceState = if ($nekoSvc) { $nekoSvc.State } else { 'NotInstalled' }
        NekoDropServiceStartMode = if ($nekoSvc) { $nekoSvc.StartMode } else { $null }
        NekoDropServiceOperatorNote = 'Left untouched in Stopped / Automatic state per operational handoff; operator decides restoration timing.'
        ProgramDataSessionStateFiles = $progFiles
    }
    RegulatoryDecision = [ordered]@{
        TxAuthorized = $false
        Channel6Authorized = $false
        Mode = 'ZeroTxPassiveOnly'
        Reason = 'Runtime country code and ACPI/UEFI SAR/power constraints have not yet been read and verified clear from an authoritative runtime source for \_SB_.PC00.CNVW.'
    }
}

$jsonText = $report | ConvertTo-Json -Depth 8
if (-not [string]::IsNullOrWhiteSpace($ReportFile)) {
    $outFull = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ReportFile)
    $parent = Split-Path -Parent $outFull
    if ($parent -and -not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [IO.File]::WriteAllText($outFull, $jsonText, $utf8NoBom)
}
if ($Json -or [string]::IsNullOrWhiteSpace($ReportFile)) {
    $jsonText
}
