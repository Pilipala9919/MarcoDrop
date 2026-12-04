# SPDX-License-Identifier: GPL-3.0-only
# Preflight or execute a UMDF 2.33 + AWE independent AWDL radio session on the
# physical AX101 (automated smoke test or interactive MarcoDrop.exe AirDrop session)
# and deterministically restore the original Intel Netwtw14 binding.
# Omit -RunHardwareTest for read-only preflight verification; dot-source this script
# in offline tests to exercise session, fault, watchdog, cert and receipt logic.
[CmdletBinding()]
param(
    [string]$PackageDirectory = '',
    [string]$CertificateFile = '',
    [string]$ExpectedCertificateSha256 = '',
    [string]$ExpectedCatalogSha256 = '',
    [string]$IntelBaseline = '',
    [string]$ReportFile = '',
    [switch]$RunHardwareTest,
    [ValidateRange(1, 300)][int]$SmokeTestSeconds = 6,
    [string]$DesktopExe = '',
    [string[]]$DesktopSendFiles = @(),
    [switch]$DailyDesktop,
    [switch]$RecoverPriorSessionOnly,
    [switch]$ConfirmLegacyDeviceOwnership,
    [string[]]$VerifiedCleanupPackageDirectory = @(),
    [string[]]$VerifiedCleanupPackageIdentity = @(),
    [hashtable]$RecoveryTestAdapters = $null
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../Ax101Identity/IntelHandback.ps1')
. (Join-Path $PSScriptRoot 'ProbePackageStore.ps1')

function Initialize-RadioControlClient {
    if ($script:HermeticTestBackendActive) {
        throw 'Hermetic test mode forbids initializing native RadioControlClient.'
    }
    if ('MarcoDrop.RadioControlClient' -as [type]) { return }
    Add-Type -TypeDefinition @"
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace MarcoDrop {
    public static class RadioControlClient {
        private static Guid ControlGuid = new Guid("7c8a6641-6b44-4a37-9a4e-52f8c94f1010");
        private static Guid DiscoveryGuid = new Guid("7ff1c64e-227a-4f6f-98b1-4478534bf0e1");
        private const uint IOCTL_QUERY_RADIO = 0x0022604C;
        private const uint IOCTL_STOP_RADIO  = 0x0022A050;
        private const uint IOCTL_READ_DIAG_LOG = 0x00226054;
        private const uint IOCTL_RENEW_DISCOVERY = 0x0022A028;
        private const uint IOCTL_PORT_QUERY  = 0x0022A02C;
        private const int MAX_SAMPLE_BYTES = 388;
        private const int AIR_DIAG_BYTES = 6176;

        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
        private static extern int CM_Get_Device_Interface_List_SizeW(out uint len, ref Guid cls, string id, uint flags);
        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
        private static extern int CM_Get_Device_Interface_ListW(ref Guid cls, string id, char[] buf, uint len, uint flags);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr sec, uint disp, uint attr, IntPtr tpl);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool DeviceIoControl(SafeFileHandle dev, uint code, IntPtr inBuf, uint inLen, byte[] outBuf, uint outLen, out uint ret, IntPtr ovl);

        private static string FindInterfacePath(Guid cls) {
            uint len = 0;
            if (CM_Get_Device_Interface_List_SizeW(out len, ref cls, null, 0) != 0 || len < 2)
                return null;
            char[] chars = new char[len];
            if (CM_Get_Device_Interface_ListW(ref cls, null, chars, len, 0) != 0)
                return null;
            string[] parts = new string(chars).Split(new[] { '\0' }, StringSplitOptions.RemoveEmptyEntries);
            return parts.Length > 0 ? parts[0] : null;
        }

        private static byte[] TrimSample(byte[] buf, uint ret) {
            if (ret != 344u && ret != 384u && ret != 388u)
                throw new InvalidOperationException("Unexpected radio sample byte length: " + ret);
            if (ret == (uint)buf.Length) return buf;
            byte[] trimmed = new byte[ret];
            Buffer.BlockCopy(buf, 0, trimmed, 0, (int)ret);
            return trimmed;
        }

        public static byte[] QueryRadio() {
            string path = FindInterfacePath(ControlGuid);
            if (string.IsNullOrEmpty(path)) throw new InvalidOperationException("Radio control interface is not present.");
            using (SafeFileHandle h = CreateFileW(path, 0xC0000000u, 3u, IntPtr.Zero, 3u, 0u, IntPtr.Zero)) {
                if (h.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateFileW(control) failed.");
                byte[] output = new byte[MAX_SAMPLE_BYTES];
                uint ret = 0;
                if (!DeviceIoControl(h, IOCTL_QUERY_RADIO, IntPtr.Zero, 0u, output, (uint)output.Length, out ret, IntPtr.Zero))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "IOCTL_QUERY_RADIO failed.");
                return TrimSample(output, ret);
            }
        }

        public static byte[] QueryAirDiag() {
            string path = FindInterfacePath(ControlGuid);
            if (string.IsNullOrEmpty(path)) return null;
            using (SafeFileHandle h = CreateFileW(path, 0xC0000000u, 3u, IntPtr.Zero, 3u, 0u, IntPtr.Zero)) {
                if (h.IsInvalid) return null;
                byte[] output = new byte[AIR_DIAG_BYTES];
                uint ret = 0;
                if (!DeviceIoControl(h, IOCTL_READ_DIAG_LOG, IntPtr.Zero, 0u, output, (uint)output.Length, out ret, IntPtr.Zero))
                    return null;
                return ret == (uint)AIR_DIAG_BYTES ? output : null;
            }
        }

        public static byte[] StopRadio() {
            string path = FindInterfacePath(ControlGuid);
            if (string.IsNullOrEmpty(path)) return null;
            using (SafeFileHandle h = CreateFileW(path, 0xC0000000u, 3u, IntPtr.Zero, 3u, 0u, IntPtr.Zero)) {
                if (h.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateFileW(control) failed.");
                byte[] output = new byte[MAX_SAMPLE_BYTES];
                uint ret = 0;
                if (!DeviceIoControl(h, IOCTL_STOP_RADIO, IntPtr.Zero, 0u, output, (uint)output.Length, out ret, IntPtr.Zero))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "IOCTL_STOP_RADIO failed.");
                return TrimSample(output, ret);
            }
        }

        public static SafeFileHandle OpenDiscovery() {
            string path = FindInterfacePath(DiscoveryGuid);
            if (string.IsNullOrEmpty(path)) throw new InvalidOperationException("DiscoveryInterface is not present.");
            SafeFileHandle h = CreateFileW(path, 0x40000000u, 3u, IntPtr.Zero, 3u, 0u, IntPtr.Zero);
            if (h.IsInvalid) {
                int err = Marshal.GetLastWin32Error();
                h.Dispose();
                throw new Win32Exception(err, "CreateFileW(DiscoveryInterface) failed.");
            }
            return h;
        }

        public static void RenewDiscovery(SafeFileHandle h) {
            uint ret = 0;
            if (!DeviceIoControl(h, IOCTL_RENEW_DISCOVERY, IntPtr.Zero, 0u, null, 0u, out ret, IntPtr.Zero) || ret != 0u)
                throw new Win32Exception(Marshal.GetLastWin32Error(), "IOCTL_RENEW_DISCOVERY failed.");
        }

        public static uint QueryPort(SafeFileHandle h, out byte[] portState) {
            portState = new byte[32];
            uint ret = 0;
            if (!DeviceIoControl(h, IOCTL_PORT_QUERY, IntPtr.Zero, 0u, portState, (uint)portState.Length, out ret, IntPtr.Zero))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "IOCTL_PORT_QUERY failed.");
            return ret;
        }
    }
}
"@ -ErrorAction Stop
}

function ConvertFrom-UmdfAirDiagLog([byte[]]$Data) {
    if ($null -eq $Data -or $Data.Length -ne 6176) { return $null }
    $magic = [BitConverter]::ToUInt32($Data, 0)
    $ver = [BitConverter]::ToUInt32($Data, 4)
    if ($magic -ne 0x4744444D -or $ver -ne 1) { return $null }
    $appliedRaw = [BitConverter]::ToUInt16($Data, 12)
    $peerCount = [int][BitConverter]::ToUInt16($Data, 14)
    $totalPkts = [BitConverter]::ToUInt32($Data, 16)
    $writeIdx = [int][BitConverter]::ToUInt32($Data, 20)
    $retriesTotal = [BitConverter]::ToUInt32($Data, 24)
    $autoNaTotal = [BitConverter]::ToUInt32($Data, 28)
    $peers = [System.Collections.Generic.List[object]]::new()
    for ($pi = 0; $pi -lt 16; $pi++) {
        $off = 32 + ($pi * 96)
        if ($Data[$off] -eq 0) { continue }
        $mac = ($Data[($off + 1)..($off + 6)] | ForEach-Object { '{0:x2}' -f $_ }) -join ':'
        $topMaster = ($Data[($off + 56)..($off + 61)] | ForEach-Object { '{0:x2}' -f $_ }) -join ':'
        $ccRaw = [BitConverter]::ToUInt16($Data, $off + 12)
        $slots = [System.Collections.Generic.List[string]]::new()
        for ($si = 0; $si -lt 16; $si++) {
            $slots.Add(('{0}/{1}' -f $Data[$off + 64 + $si], $Data[$off + 80 + $si]))
        }
        $peers.Add([ordered]@{
            Mac = $mac
            LastChannel = [int]$Data[$off + 7]
            LastClass = [int]$Data[$off + 8]
            DirectMaster = ($Data[$off + 9] -ne 0)
            PeerHeight = [int]$Data[$off + 10]
            Country = Format-ProbeCode16 $ccRaw $true
            SocialBitmap = '0x{0:X4}' -f [BitConverter]::ToUInt16($Data, $off + 14)
            Sui = [int][BitConverter]::ToUInt16($Data, $off + 16)
            AwCounter = [int][BitConverter]::ToUInt16($Data, $off + 18)
            ServiceBitmask = '0x{0:X8}' -f [BitConverter]::ToUInt32($Data, $off + 20)
            MasterMetric = [BitConverter]::ToUInt32($Data, $off + 24)
            RxActions = [BitConverter]::ToUInt32($Data, $off + 28)
            RxIpv6 = [BitConverter]::ToUInt32($Data, $off + 32)
            TxUnicastAcked = [BitConverter]::ToUInt32($Data, $off + 36)
            TxUnicastFailed = [BitConverter]::ToUInt32($Data, $off + 40)
            RxTcpSegments = [BitConverter]::ToUInt32($Data, $off + 44)
            LastSeen100ns = [BitConverter]::ToUInt64($Data, $off + 48)
            TopMaster = $topMaster
            ScheduleSlots = $slots.ToArray()
        })
    }
    $packets = [System.Collections.Generic.List[object]]::new()
    $dirs = @('RX', 'TX_GROUP', 'TX_ACK', 'TX_NOACK')
    $kinds = @('None', 'Action', 'ICMPv6', 'UDP_mDNS', 'TCP', 'IPv6_Other', 'DropUnicast')
    $storedCount = if ($totalPkts -lt 64) { [int]$totalPkts } else { 64 }
    $startIdx = if ($totalPkts -lt 64) { 0 } else { $writeIdx % 64 }
    for ($ki = 0; $ki -lt $storedCount; $ki++) {
        $idx = ($startIdx + $ki) % 64
        $poff = 1568 + ($idx * 72)
        $dirIdx = [int]$Data[$poff + 8]
        $kindIdx = [int]$Data[$poff + 11]
        $pmac = ($Data[($poff + 16)..($poff + 21)] | ForEach-Object { '{0:x2}' -f $_ }) -join ':'
        $headHex = ($Data[($poff + 24)..($poff + 47)] | ForEach-Object { '{0:x2}' -f $_ }) -join ''
        $packets.Add([ordered]@{
            Timestamp100ns = [BitConverter]::ToUInt64($Data, $poff)
            Direction = if ($dirIdx -lt $dirs.Count) { $dirs[$dirIdx] } else { "$dirIdx" }
            Channel = [int]$Data[$poff + 9]
            OperatingClass = [int]$Data[$poff + 10]
            Kind = if ($kindIdx -lt $kinds.Count) { $kinds[$kindIdx] } else { "$kindIdx" }
            Length = [int][BitConverter]::ToUInt16($Data, $poff + 12)
            Detail = [int][BitConverter]::ToUInt16($Data, $poff + 14)
            PeerMac = $pmac
            Aux = '0x{0:X4}' -f [BitConverter]::ToUInt16($Data, $poff + 22)
            PayloadHeadHex = $headHex
        })
    }
    return [ordered]@{
        TxPolicy = [int]$Data[8]
        MultiPeerMode = ($Data[9] -ne 0)
        CurrentChannel = [int]$Data[10]
        CurrentClass = [int]$Data[11]
        AppliedCountry = Format-ProbeCode16 $appliedRaw $true
        PeerCount = $peerCount
        TotalDiagPackets = $totalPkts
        UnicastRetriesTotal = $retriesTotal
        AutoNaQueuedTotal = $autoNaTotal
        Peers = $peers.ToArray()
        RecentPackets = $packets.ToArray()
    }
}

function Get-IntelWirelessStatus([pscustomobject]$Saved) {
    $adapters = @(Get-NetAdapter -Physical -ErrorAction Stop)
    $wlan = @($adapters | Where-Object PnPDeviceID -eq $Saved.InstanceId)
    if ($wlan.Count -ne 1) { throw 'Could not match the Wi-Fi interface to the Intel baseline.' }
    $details = @(& "$env:SystemRoot/System32/netsh.exe" wlan show drivers "interface=$($wlan[0].Name)")
    $capable = $LASTEXITCODE -eq 0 -and [bool]($details -match '802\.11ax') -and
        [bool]($details -match [regex]::Escape($Saved.Version))
    [pscustomobject]@{
        WlanDriverResponding = $capable
        Status = [string]$wlan[0].Status
        WiredUp = [bool]($adapters | Where-Object { $_.MediaType -eq '802.3' -and $_.Status -eq 'Up' })
    }
}

function Add-SessionCertificate([string]$StoreName, [Security.Cryptography.X509Certificates.X509Certificate2]$Cert,
    [System.Collections.IList]$AddedList, $StoreAdapter = $null) {
    $thumb = $Cert.Thumbprint.ToUpperInvariant()
    if ($null -ne $StoreAdapter) {
        $already = & $StoreAdapter.Contains $StoreName $thumb
        if (-not $already) {
            & $StoreAdapter.Add $StoreName $Cert
            [void]$AddedList.Add([pscustomobject]@{ StoreName = $StoreName; Thumbprint = $thumb })
        }
        return
    }
    if ($script:HermeticTestBackendActive) {
        throw 'Hermetic test mode forbids fallback to LocalMachine X509Store.'
    }
    $store = [Security.Cryptography.X509Certificates.X509Store]::new($StoreName, 'LocalMachine')
    try {
        $store.Open([Security.Cryptography.X509Certificates.OpenFlags]'ReadWrite, OpenExistingOnly')
        $matches = @($store.Certificates.Find('FindByThumbprint', $thumb, $false))
        if ($matches.Count -eq 0) {
            $store.Add($Cert)
            [void]$AddedList.Add([pscustomobject]@{ StoreName = $StoreName; Thumbprint = $thumb })
        }
    } finally { $store.Close() }
}

function Format-Win32Argument([AllowEmptyString()][string]$Value) {
    if ($null -eq $Value -or $Value.Length -eq 0) { return '""' }
    if ($Value -notmatch '[\s"]') { return $Value }
    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.Append('"')
    $backslashes = 0
    foreach ($ch in $Value.ToCharArray()) {
        if ($ch -eq '\') {
            $backslashes++
        } elseif ($ch -eq '"') {
            [void]$sb.Append('\', ($backslashes * 2) + 1)
            [void]$sb.Append('"')
            $backslashes = 0
        } else {
            if ($backslashes -gt 0) {
                [void]$sb.Append('\', $backslashes)
                $backslashes = 0
            }
            [void]$sb.Append($ch)
        }
    }
    if ($backslashes -gt 0) {
        [void]$sb.Append('\', ($backslashes * 2))
    }
    [void]$sb.Append('"')
    return $sb.ToString()
}

function Format-Win32ArgumentArray([string[]]$Values) {
    return @($Values | ForEach-Object { Format-Win32Argument $_ })
}

function Remove-SessionCertificates([object[]]$AddedEntries, $StoreAdapter = $null) {
    $removed = [System.Collections.Generic.List[string]]::new()
    foreach ($entry in @($AddedEntries)) {
        if ($null -eq $entry -or [string]::IsNullOrWhiteSpace($entry.StoreName) -or [string]::IsNullOrWhiteSpace($entry.Thumbprint)) { continue }
        $storeName = [string]$entry.StoreName
        $thumb = ([string]$entry.Thumbprint).ToUpperInvariant()
        if ($null -ne $StoreAdapter) {
            if (& $StoreAdapter.RemoveByThumbprint $storeName $thumb) {
                $removed.Add("$storeName`:$thumb")
            }
            continue
        }
        if ($script:HermeticTestBackendActive) {
            throw 'Hermetic test mode forbids fallback to LocalMachine X509Store.'
        }
        $store = [Security.Cryptography.X509Certificates.X509Store]::new($storeName, 'LocalMachine')
        try {
            $store.Open([Security.Cryptography.X509Certificates.OpenFlags]'ReadWrite, OpenExistingOnly')
            $matches = @($store.Certificates.Find('FindByThumbprint', $thumb, $false))
            foreach ($m in $matches) {
                $store.Remove($m)
                $removed.Add("$storeName`:$thumb")
            }
        } finally { $store.Close() }
    }
    return $removed.ToArray()
}

function Get-PortableDesktopMutexName([string]$DesktopExePath, [string]$UserSid = '', [int]$WinSessionId = -1, [switch]$Installed) {
    $fullExe = [IO.Path]::GetFullPath($DesktopExePath)
    $baseDir = [IO.Path]::GetDirectoryName($fullExe)
    if (-not $baseDir.EndsWith([IO.Path]::DirectorySeparatorChar)) {
        $baseDir += [IO.Path]::DirectorySeparatorChar
    }
    if ([string]::IsNullOrWhiteSpace($UserSid)) {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        try { $UserSid = $id.User.Value } finally { $id.Dispose() }
    }
    if ($WinSessionId -lt 0) {
        $proc = [Diagnostics.Process]::GetCurrentProcess()
        try { $WinSessionId = $proc.SessionId } finally { $proc.Dispose() }
    }
    $scopeKey = if ($Installed) { 'installed-daily' } else { $baseDir.ToUpperInvariant() }
    $scope = "$UserSid|$WinSessionId|$scopeKey"
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes($scope)
        $hashHex = ([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-', '')
    } finally { $sha.Dispose() }
    return "Local\MarcoDrop.Desktop." + $hashHex.Substring(0, 24)
}

function Assert-NoExistingPortableDesktop([string]$DesktopExePath, [scriptblock]$CheckMutexFn = $null, [scriptblock]$ListProcessesFn = $null, [switch]$Installed) {
    if ([string]::IsNullOrWhiteSpace($DesktopExePath)) { return }
    $fullExe = [IO.Path]::GetFullPath($DesktopExePath)
    $mutexName = Get-PortableDesktopMutexName $fullExe -Installed:$Installed
    $mutexExists = $false
    if ($null -ne $CheckMutexFn) {
        $mutexExists = [bool](& $CheckMutexFn $mutexName)
    } else {
        [Threading.Mutex]$existing = $null
        if ([Threading.Mutex]::TryOpenExisting($mutexName, [ref]$existing)) {
            $existing.Dispose()
            $mutexExists = $true
        }
    }
    $matchingPids = @()
    if ($null -ne $ListProcessesFn) {
        $matchingPids = @(& $ListProcessesFn $fullExe)
    } elseif ($Installed) {
        # The optional ordinary tray uses the same installed exe but a different mutex.
        # Keep the process fallback for a radio owner which has not acquired its daily mutex yet.
        $matchingPids = @(Get-CimInstance Win32_Process -Filter "Name='MarcoDrop.exe'" -ErrorAction Stop |
            Where-Object { $_.ExecutablePath -ieq $fullExe -and
                (!$_.CommandLine -or ($_.CommandLine -match '(?:^|\s)"?--session-id"?(?:\s|$)' -and
                    $_.CommandLine -match '(?:^|\s)"?--wait-ax101"?(?:\s|$)')) } |
            ForEach-Object { $_.ProcessId })
    } else {
        foreach ($p in @(Get-Process -Name 'MarcoDrop' -ErrorAction SilentlyContinue)) {
            try {
                if ($p.Path -and [string]::Equals([IO.Path]::GetFullPath($p.Path), $fullExe, [StringComparison]::OrdinalIgnoreCase)) {
                    $matchingPids += $p.Id
                }
            } catch {}
        }
    }
    if ($mutexExists -or $matchingPids.Count -gt 0) {
        $pidDesc = if ($matchingPids.Count -gt 0) { " (PID: $($matchingPids -join ', '))" } else { '' }
        throw "A portable MarcoDrop instance for '$fullExe' is already running$pidDesc. Close the existing instance before starting an AX101 radio session so the session tracks the true owner process rather than a forwarding stub."
    }
}

function Assert-NotHermeticProductionBackend([string]$BackendName) {
    if ($script:HermeticTestBackendActive) {
        throw "Hermetic test mode forbids fallback to production backend: $BackendName."
    }
}

function Test-HasProp($Obj, [string]$Name) {
    if ($null -eq $Obj) { return $false }
    if ($Obj -is [System.Collections.IDictionary]) { return $Obj.Contains($Name) }
    return ($null -ne $Obj.PSObject.Properties[$Name])
}

function Test-ProbeStoreApiIsPureTestDouble {
    $t = 'MarcoDrop.ProbeStoreApi' -as [type]
    if ($null -eq $t) { return $false }
    if ($null -eq $t.GetMethod('GetPackageIdentity', [type[]]@([string])) -or
        $null -eq $t.GetMethod('RemoveUnused', [type[]]@([string]))) {
        return $false
    }
    $pinvokes = @($t.GetMethods([Reflection.BindingFlags]'Public,NonPublic,Static') |
        Where-Object { ($_.Attributes -band [Reflection.MethodAttributes]::PInvokeImpl) -ne 0 })
    return ($pinvokes.Count -eq 0)
}

function Invoke-RecoveryStopRadio([scriptblock]$StopRadioFn = $null, [bool]$UsingMockRestore = $false) {
    $effectiveStop = if ($null -ne $StopRadioFn) { $StopRadioFn } else { $script:HermeticStopRadioFn }
    if ($null -ne $effectiveStop) {
        try { [void](& $effectiveStop) } catch {}
        return
    }
    if ($UsingMockRestore) {
        return
    }
    Assert-NotHermeticProductionBackend 'StopRadio'
    try { [void][MarcoDrop.RadioControlClient]::StopRadio() } catch {}
}

function Get-RadioRecoveryAuthorization(
    [pscustomobject]$Saved,
    [string]$PublishedProbeInf,
    $ExpectedOwnershipRecord = $null,
    [bool]$ConfirmLegacyDeviceOwnership = $false,
    [bool]$RequirePriorSessionOwnership = $false,
    [string]$ManifestPath = '',
    [string]$LedgerPath = '',
    [bool]$IsLegacyRecord = $false,
    [bool]$AllowCurrentOwnerSelfHandback = $false,
    [int]$SelfOwnerPid = $PID
) {
    Assert-NotHermeticProductionBackend 'Get-RadioRecoveryAuthorization'
    $p = $null
    $observedArrivalFt = $null
    $observedHealthy = $false
    $recordAndReturn = {
        param([string]$Kind, [int64]$AuthorizedFt, [string]$Reason)
        $script:LastRadioRecoveryObservation = [ordered]@{
            ObservedService = if ($null -ne $p -and (Test-HasProp $p 'Service')) { [string]$p.Service } else { $null }
            ObservedInf = if ($null -ne $p -and (Test-HasProp $p 'DriverInfPath')) { [string]$p.DriverInfPath } else { $null }
            ObservedProblemCode = if ($null -ne $p -and (Test-HasProp $p 'ProblemCode')) { $p.ProblemCode } else { $null }
            ObservedDevNodeStatus = if ($null -ne $p -and (Test-HasProp $p 'DevNodeStatus')) { $p.DevNodeStatus } else { $null }
            ObservedHealthy = $observedHealthy
            ObservedArrivalFileTimeUtc = $observedArrivalFt
            AuthorizationKind = $Kind
            AuthorizedArrivalFileTimeUtc = $AuthorizedFt
            Reason = $Reason
        }
        if ('MarcoDrop.HandbackDecision' -as [type]) {
            if ($Kind -ceq 'AuthorizeInstall') { return [MarcoDrop.HandbackDecision]::AuthorizeInstall($AuthorizedFt, $Reason) }
            if ($Kind -ceq 'ReadOnlyAlreadyIntel') { return [MarcoDrop.HandbackDecision]::ReadOnlyAlreadyIntel($Reason) }
            return [MarcoDrop.HandbackDecision]::Deny($Reason)
        }
        return [pscustomobject]@{
            Kind = $Kind
            AuthorizedArrivalFileTimeUtc = $AuthorizedFt
            Reason = $Reason
        }
    }

    $fp = Get-HandbackFingerprint $Saved.Inf
    foreach ($field in 'OriginalInf','InfSha256','Catalog','CatalogSha256','Certificate') {
        if ($fp.$field -ne $Saved.$field) { return (& $recordAndReturn 'Deny' 0L "IntelBaselineFingerprintMismatch:$field") }
    }
    $nodes = @(Get-PnpDevice -PresentOnly -InstanceId ($ProbeHardwareId + '\*') -ErrorAction Stop)
    if ($nodes.Count -ne 1 -or $nodes[0].InstanceId -ne $Saved.InstanceId) { return (& $recordAndReturn 'Deny' 0L 'DeviceInstanceMismatch') }
    $p = Read-ProbeProperties $Saved.InstanceId
    if ((Test-HasProp $p 'LastArrivalDate') -and $p.LastArrivalDate -is [datetime]) {
        try {
            $ftVal = [int64]$p.LastArrivalDate.ToUniversalTime().ToFileTimeUtc()
            if ($ftVal -gt 0L) { $observedArrivalFt = $ftVal }
        } catch {}
    }
    $observedHealthy = ((Test-HasProp $p 'ProblemCode') -and $null -ne $p.ProblemCode -and [int]$p.ProblemCode -eq 0 -and
        (Test-HasProp $p 'DevNodeStatus') -and $null -ne $p.DevNodeStatus -and
        (([uint32]$p.DevNodeStatus -band 8) -ne 0) -and (([uint32]$p.DevNodeStatus -band 0x400) -eq 0))
    if (Test-HasProp $p 'Healthy') {
        $observedHealthy = $observedHealthy -and [bool]$p.Healthy
    }
    if (@($p.HardwareIds) -notcontains $ProbeHardwareId) { return (& $recordAndReturn 'Deny' 0L 'HardwareIdMismatch') }
    if ($p.DriverInfPath -and $p.DriverInfPath -notin @($Saved.Inf, $PublishedProbeInf)) { return (& $recordAndReturn 'Deny' 0L 'UnexpectedDriverInfPath') }
    if ($p.Service -and $p.Service -notin @($Saved.Service, 'WUDFRd')) { return (& $recordAndReturn 'Deny' 0L 'UnexpectedDriverService') }
    if ($p.DriverProvider -and $p.DriverProvider -notin @($Saved.Provider, $ProbeProvider)) { return (& $recordAndReturn 'Deny' 0L 'UnexpectedDriverProvider') }
    if ($RequirePriorSessionOwnership -or $null -ne $ExpectedOwnershipRecord) {
        if ($null -eq $ExpectedOwnershipRecord) { return (& $recordAndReturn 'Deny' 0L 'MissingExpectedOwnershipRecord') }
        # Healthy exact-matching Intel receives ONLY ReadOnlyAlreadyIntel (never AuthorizeInstall).
        # Native IntelHandback may return "AlreadyIntel" (0 writes) ONLY if its final CurrentBinding read
        # still confirms healthy exact-matching Intel; if health degrades (e.g., Code 10) or any install
        # is needed, native EvaluateHandbackAuthorizationCommit refuses DiInstallDevice and retains pending state.
        if (Test-MatchesExpectedIntelBinding -Props $p -SavedIntel $Saved) {
            return (& $recordAndReturn 'ReadOnlyAlreadyIntel' 0L 'HealthyExactIntelReadOnly')
        }
        $auth = Test-FinalPreHandbackAuthority -InstanceId ([string]$Saved.InstanceId) `
            -ExpectedRecord $ExpectedOwnershipRecord -FinalProps $p `
            -ManifestPath $ManifestPath -LedgerPath $LedgerPath `
            -IsLegacyRecord:$IsLegacyRecord `
            -ConfirmLegacyDeviceOwnership:$ConfirmLegacyDeviceOwnership `
            -AllowCurrentOwnerSelfHandback:$AllowCurrentOwnerSelfHandback `
            -SelfOwnerPid $SelfOwnerPid `
            -AllowPostTrialFaultNode:$AllowCurrentOwnerSelfHandback `
            -SavedIntel $Saved
        if (-not $auth.Allowed) { return (& $recordAndReturn 'Deny' 0L ([string]$auth.Status)) }
        $a1PreHbAuth = Test-A1PreHandbackAuthorization -Record $ExpectedOwnershipRecord -CurrentProps $p `
            -ManifestPath $ManifestPath -LedgerPath $LedgerPath `
            -InstanceId ([string]$Saved.InstanceId) -OwnerConfirmedDead (-not $AllowCurrentOwnerSelfHandback)
        if ($a1PreHbAuth.IsA1 -and -not $a1PreHbAuth.Allowed) {
            return (& $recordAndReturn 'Deny' 0L ([string]$a1PreHbAuth.Reason))
        }
        # Pin write authorization strictly to the canonical persisted arrival A verified from disk records
        # so PowerShell and native C# both evaluate their +-10,000-tick (1 ms) window against the exact same A
        # without tolerance stacking. The live PowerShell read stays in ObservedArrivalFileTimeUtc.
        $canonicalArrivalFt = if ((Test-HasProp $auth 'CanonicalArrivalFileTimeUtc') -and
            $null -ne $auth.CanonicalArrivalFileTimeUtc -and [int64]$auth.CanonicalArrivalFileTimeUtc -gt 0L) {
            [int64]$auth.CanonicalArrivalFileTimeUtc
        } else { 0L }
        if ($canonicalArrivalFt -gt 0L) {
            $writeArrivalFt = $canonicalArrivalFt
        } elseif ($ConfirmLegacyDeviceOwnership) {
            $writeArrivalFt = if ($null -ne $observedArrivalFt -and [int64]$observedArrivalFt -gt 0L) { [int64]$observedArrivalFt } else { 0L }
        } else {
            return (& $recordAndReturn 'Deny' 0L 'MissingCanonicalArrivalEvidence')
        }
        return (& $recordAndReturn 'AuthorizeInstall' $writeArrivalFt ([string]$auth.Status))
    }
    if (Test-MatchesExpectedIntelBinding -Props $p -SavedIntel $Saved) {
        return (& $recordAndReturn 'ReadOnlyAlreadyIntel' 0L 'HealthyExactIntelReadOnly')
    }
    $fallbackFt = if ($null -ne $observedArrivalFt -and [int64]$observedArrivalFt -gt 0L) { [int64]$observedArrivalFt } else { 0L }
    return (& $recordAndReturn 'AuthorizeInstall' $fallbackFt 'VerifiedRecoveryContext')
}

function Test-RadioRecoveryContext(
    [pscustomobject]$Saved,
    [string]$PublishedProbeInf,
    $ExpectedOwnershipRecord = $null,
    [bool]$ConfirmLegacyDeviceOwnership = $false,
    [bool]$RequirePriorSessionOwnership = $false,
    [string]$ManifestPath = '',
    [string]$LedgerPath = '',
    [bool]$IsLegacyRecord = $false,
    [bool]$AllowCurrentOwnerSelfHandback = $false,
    [int]$SelfOwnerPid = $PID
) {
    $decision = Get-RadioRecoveryAuthorization $Saved $PublishedProbeInf $ExpectedOwnershipRecord `
        $ConfirmLegacyDeviceOwnership $RequirePriorSessionOwnership $ManifestPath $LedgerPath `
        $IsLegacyRecord $AllowCurrentOwnerSelfHandback $SelfOwnerPid
    return ($null -ne $decision -and ([string]$decision.Kind -ceq 'AuthorizeInstall'))
}

$script:HeldDeviceLocks = @{}
$script:LastRegisteredWatchdogHandle = $null
$script:HermeticTestBackendActive = $false
$script:HermeticSandboxStateDirectory = ''
$script:HermeticAllowedLegacyDirs = $null
$script:HermeticStopRadioFn = $null
$script:LastWatchdogRejectionReason = $null
$script:LastRadioRecoveryObservation = $null

function Get-PackageIdentityFromFiles([string]$InfPath, [hashtable]$ExpectedHashes = $null) {
    $origName = ''
    $infHash = ''
    $catHash = ''
    $dllHash = ''
    if (-not [string]::IsNullOrWhiteSpace($InfPath) -and (Test-Path -LiteralPath $InfPath -PathType Leaf)) {
        try {
            $fi = Get-Item -LiteralPath $InfPath -ErrorAction Stop
            $origName = $fi.Name.ToLowerInvariant()
            $baseStem = [IO.Path]::GetFileNameWithoutExtension($fi.Name)
            $infHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $fi.FullName -ErrorAction Stop).Hash.ToUpperInvariant()
            $catCandidate = Join-Path $fi.DirectoryName ($baseStem + '.cat')
            $dllCandidate = Join-Path $fi.DirectoryName ($baseStem + '.dll')
            if (Test-Path -LiteralPath $catCandidate -PathType Leaf) {
                $catHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $catCandidate -ErrorAction Stop).Hash.ToUpperInvariant()
            }
            if (Test-Path -LiteralPath $dllCandidate -PathType Leaf) {
                $dllHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $dllCandidate -ErrorAction Stop).Hash.ToUpperInvariant()
            }
        } catch {}
    }
    if ($null -ne $ExpectedHashes -and $ExpectedHashes.Count -gt 0) {
        foreach ($k in $ExpectedHashes.Keys) {
            $kStr = [string]$k
            $valStr = ([string]$ExpectedHashes[$k]).ToUpperInvariant()
            if ($kStr -match '\.inf\z') {
                if ([string]::IsNullOrWhiteSpace($origName)) { $origName = $kStr.ToLowerInvariant() }
                if ([string]::IsNullOrWhiteSpace($infHash)) { $infHash = $valStr }
            } elseif ($kStr -match '\.cat\z' -and [string]::IsNullOrWhiteSpace($catHash)) {
                $catHash = $valStr
            } elseif ($kStr -match '\.dll\z' -and [string]::IsNullOrWhiteSpace($dllHash)) {
                $dllHash = $valStr
            }
        }
    }
    if ([string]::IsNullOrWhiteSpace($infHash) -and [string]::IsNullOrWhiteSpace($catHash) -and [string]::IsNullOrWhiteSpace($dllHash)) {
        return ''
    }
    return "NAME=$origName;INF=$infHash;CAT=$catHash;DLL=$dllHash"
}

function Test-IsMissingStoreFileException($ErrorObject) {
    $cur = if ($ErrorObject -is [System.Management.Automation.ErrorRecord]) { $ErrorObject.Exception } else { $ErrorObject }
    while ($null -ne $cur) {
        if ($cur -is [System.ComponentModel.Win32Exception]) {
            if ($cur.NativeErrorCode -in @(2, 3, 1168, -536870142)) { return $true }
        }
        if ($cur -is [System.IO.FileNotFoundException] -or $cur -is [System.IO.DirectoryNotFoundException]) {
            return $true
        }
        $cur = $cur.InnerException
    }
    return $false
}

function ConvertFrom-StructuredPackageIdentity([string]$Identity) {
    if ([string]::IsNullOrWhiteSpace($Identity)) {
        return [pscustomobject]@{ IsStructured = $false; Name = ''; Inf = ''; Cat = ''; Dll = ''; IsComplete = $false }
    }
    $m = [regex]::Match($Identity, '\ANAME=([^;]*);INF=([^;]*);CAT=([^;]*);DLL=([^;]*)\z')
    if ($m.Success) {
        $nm = $m.Groups[1].Value.Trim().ToLowerInvariant()
        $ih = $m.Groups[2].Value.Trim().ToUpperInvariant()
        $ch = $m.Groups[3].Value.Trim().ToUpperInvariant()
        $dh = $m.Groups[4].Value.Trim().ToUpperInvariant()
        $complete = (-not [string]::IsNullOrWhiteSpace($nm) -and
            $ih -match '\A[0-9A-F]{4,}\z' -and
            $ch -match '\A[0-9A-F]{4,}\z' -and
            $dh -match '\A[0-9A-F]{4,}\z')
        return [pscustomobject]@{ IsStructured = $true; Name = $nm; Inf = $ih; Cat = $ch; Dll = $dh; IsComplete = $complete }
    }
    return [pscustomobject]@{ IsStructured = $false; Name = ''; Inf = ''; Cat = ''; Dll = ''; IsComplete = $true }
}

function Compare-DriverStorePackageIdentity(
    [string]$CurrentIdentity,
    [string]$ExpectedIdentity = '',
    [bool]$FromExplicitInspector = $false
) {
    if ([string]::IsNullOrWhiteSpace($CurrentIdentity)) {
        return [pscustomobject]@{ Disposition = 'ConfirmedAbsent'; Identity = $null; Error = $null }
    }
    $cur = ConvertFrom-StructuredPackageIdentity $CurrentIdentity
    $exp = ConvertFrom-StructuredPackageIdentity $ExpectedIdentity
    if ($cur.IsStructured) {
        if (-not $cur.IsComplete) {
            return [pscustomobject]@{
                Disposition = 'Unconfirmed'
                Identity = $CurrentIdentity
                Error = "DriverStore package identity is incomplete ($CurrentIdentity)."
            }
        }
        if ([string]::IsNullOrWhiteSpace($ExpectedIdentity) -or -not $exp.IsComplete) {
            return [pscustomobject]@{
                Disposition = 'Unconfirmed'
                Identity = $CurrentIdentity
                Error = "Session record lacks a complete expected package content fingerprint for '$($cur.Name)'; refusing unverified removal."
            }
        }
        if ($CurrentIdentity -ceq $ExpectedIdentity) {
            return [pscustomobject]@{ Disposition = 'ExactMatch'; Identity = $CurrentIdentity; Error = $null }
        }
        return [pscustomobject]@{ Disposition = 'ConfirmedReplaced'; Identity = $CurrentIdentity; Error = $null }
    }
    if (-not [string]::IsNullOrWhiteSpace($ExpectedIdentity)) {
        if (-not $exp.IsComplete) {
            return [pscustomobject]@{
                Disposition = 'Unconfirmed'
                Identity = $CurrentIdentity
                Error = "Expected package fingerprint is incomplete ($ExpectedIdentity)."
            }
        }
        if ($CurrentIdentity -ceq $ExpectedIdentity) {
            return [pscustomobject]@{ Disposition = 'ExactMatch'; Identity = $CurrentIdentity; Error = $null }
        }
        return [pscustomobject]@{ Disposition = 'ConfirmedReplaced'; Identity = $CurrentIdentity; Error = $null }
    }
    if ($FromExplicitInspector) {
        return [pscustomobject]@{ Disposition = 'ExactMatch'; Identity = $CurrentIdentity; Error = $null }
    }
    return [pscustomobject]@{
        Disposition = 'Unconfirmed'
        Identity = $CurrentIdentity
        Error = 'Expected package identity was not recorded; refusing unverified removal.'
    }
}

function Test-PublishedOemInfExistsInWindowsInf([string]$PublishedInf) {
    if ([string]::IsNullOrWhiteSpace($PublishedInf)) { return $false }
    try {
        $winDir = [Environment]::GetFolderPath([Environment+SpecialFolder]::Windows)
        if ([string]::IsNullOrWhiteSpace($winDir)) { return $false }
        $cand = Join-Path (Join-Path $winDir 'INF') ([IO.Path]::GetFileName($PublishedInf))
        return (Test-Path -LiteralPath $cand -PathType Leaf)
    } catch {
        return $false
    }
}

function Get-CurrentDriverStorePackageState(
    [string]$PublishedInf,
    [string]$ExpectedIdentity = '',
    [scriptblock]$InspectStoreInfFn = $null
) {
    if ([string]::IsNullOrWhiteSpace($PublishedInf) -or $PublishedInf -notmatch '\Aoem[0-9]+\.inf\z') {
        return [pscustomobject]@{ Disposition = 'ConfirmedAbsent'; Identity = $null; Error = $null }
    }
    if ($null -ne $InspectStoreInfFn) {
        try {
            $inspected = & $InspectStoreInfFn $PublishedInf
            if ($null -eq $inspected -or [string]::IsNullOrWhiteSpace([string]$inspected)) {
                return [pscustomobject]@{ Disposition = 'ConfirmedAbsent'; Identity = $null; Error = $null }
            }
            return (Compare-DriverStorePackageIdentity -CurrentIdentity ([string]$inspected) -ExpectedIdentity $ExpectedIdentity -FromExplicitInspector $true)
        } catch {
            if ((Test-IsMissingStoreFileException $_) -and -not (Test-PublishedOemInfExistsInWindowsInf $PublishedInf)) {
                return [pscustomobject]@{ Disposition = 'ConfirmedAbsent'; Identity = $null; Error = $null }
            }
            return [pscustomobject]@{ Disposition = 'Unconfirmed'; Identity = $null; Error = $_.Exception.GetBaseException().Message }
        }
    }
    if ($script:HermeticTestBackendActive -and -not (Test-ProbeStoreApiIsPureTestDouble)) {
        throw 'Hermetic test mode forbids fallback to native SetupAPI ProbeStoreApi.'
    }
    Initialize-ProbeStoreApi
    if ([MarcoDrop.ProbeStoreApi].GetMethod('GetPackageIdentity', [type[]]@([string])) -ne $null) {
        try {
            $idStr = [MarcoDrop.ProbeStoreApi]::GetPackageIdentity($PublishedInf)
            if ($null -eq $idStr -or [string]::IsNullOrWhiteSpace([string]$idStr)) {
                return [pscustomobject]@{ Disposition = 'ConfirmedAbsent'; Identity = $null; Error = $null }
            }
            return (Compare-DriverStorePackageIdentity -CurrentIdentity ([string]$idStr) -ExpectedIdentity $ExpectedIdentity -FromExplicitInspector $false)
        } catch {
            # ProbeStoreApi.GetPackageIdentity already returns $null when the published INF is genuinely absent.
            # Any exception here (including Win32 error 2 while Windows\INF\oemNN.inf still exists) means Unconfirmed!
            return [pscustomobject]@{ Disposition = 'Unconfirmed'; Identity = $null; Error = $_.Exception.GetBaseException().Message }
        }
    }
    if ([MarcoDrop.ProbeStoreApi].GetMethod('StoreLocation', [type[]]@([string])) -ne $null) {
        try {
            $loc = [MarcoDrop.ProbeStoreApi]::StoreLocation($PublishedInf)
            if ([string]::IsNullOrWhiteSpace($loc) -or -not (Test-Path -LiteralPath $loc -PathType Leaf)) {
                if (-not (Test-PublishedOemInfExistsInWindowsInf $PublishedInf)) {
                    return [pscustomobject]@{ Disposition = 'ConfirmedAbsent'; Identity = $null; Error = $null }
                }
                return [pscustomobject]@{ Disposition = 'Unconfirmed'; Identity = $null; Error = "DriverStore location missing while $PublishedInf still exists." }
            }
            $idStr = Get-PackageIdentityFromFiles -InfPath $loc
            return (Compare-DriverStorePackageIdentity -CurrentIdentity $idStr -ExpectedIdentity $ExpectedIdentity -FromExplicitInspector $false)
        } catch {
            if ((Test-IsMissingStoreFileException $_) -and -not (Test-PublishedOemInfExistsInWindowsInf $PublishedInf)) {
                return [pscustomobject]@{ Disposition = 'ConfirmedAbsent'; Identity = $null; Error = $null }
            }
            return [pscustomobject]@{ Disposition = 'Unconfirmed'; Identity = $null; Error = $_.Exception.GetBaseException().Message }
        }
    }
    return [pscustomobject]@{ Disposition = 'Unconfirmed'; Identity = $null; Error = 'No DriverStore inspection API is available.' }
}

function Resolve-VerifiedCleanupIdentities(
    [string[]]$PackageDirectories = @(),
    [string[]]$PackageIdentities = @()
) {
    $exactSet = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $slotMap = @{}
    foreach ($dir in @($PackageDirectories)) {
        if ([string]::IsNullOrWhiteSpace($dir)) { continue }
        $resolvedDir = (Get-Item -LiteralPath $dir -ErrorAction Stop).FullName
        $infCandidates = @(Get-ChildItem -LiteralPath $resolvedDir -Filter '*.inf' -File -ErrorAction Stop)
        if ($infCandidates.Count -ne 1) {
            throw "VerifiedCleanupPackageDirectory '$dir' must contain exactly one INF file."
        }
        $idStr = Get-PackageIdentityFromFiles -InfPath $infCandidates[0].FullName
        $parsed = ConvertFrom-StructuredPackageIdentity $idStr
        if (-not ($parsed.IsStructured -and $parsed.IsComplete -and
            $parsed.Inf.Length -eq 64 -and $parsed.Cat.Length -eq 64 -and $parsed.Dll.Length -eq 64)) {
            throw "VerifiedCleanupPackageDirectory '$dir' is missing required INF, CAT, or DLL SHA-256 members ($idStr)."
        }
        [void]$exactSet.Add("NAME=$($parsed.Name);INF=$($parsed.Inf);CAT=$($parsed.Cat);DLL=$($parsed.Dll)")
    }
    foreach ($rawEntry in @($PackageIdentities)) {
        if ([string]::IsNullOrWhiteSpace($rawEntry)) { continue }
        $slotName = ''
        $idPart = $rawEntry.Trim()
        $mSlot = [regex]::Match($idPart, '\A(oem[0-9]+\.inf)=(.+)\z', [Text.RegularExpressions.RegexOptions]::IgnoreCase)
        if ($mSlot.Success) {
            $slotName = $mSlot.Groups[1].Value.ToLowerInvariant()
            $idPart = $mSlot.Groups[2].Value.Trim()
        }
        $parsed = ConvertFrom-StructuredPackageIdentity $idPart
        if (-not ($parsed.IsStructured -and $parsed.IsComplete -and
            $parsed.Inf.Length -eq 64 -and $parsed.Cat.Length -eq 64 -and $parsed.Dll.Length -eq 64)) {
            throw "VerifiedCleanupPackageIdentity '$rawEntry' must be a complete NAME=...;INF=<64hex>;CAT=<64hex>;DLL=<64hex> fingerprint."
        }
        $canonicalId = "NAME=$($parsed.Name);INF=$($parsed.Inf);CAT=$($parsed.Cat);DLL=$($parsed.Dll)"
        if ($slotName) {
            $slotMap[$slotName] = $canonicalId
        } else {
            [void]$exactSet.Add($canonicalId)
        }
    }
    return [pscustomobject]@{
        ExactIdentities = @($exactSet)
        SlotIdentities = $slotMap
    }
}

function Invoke-VerifiedPackageRemoval(
    [string]$PublishedInf,
    [string]$ExpectedIdentity = '',
    [scriptblock]$RemoveStoreInfFn = $null,
    [scriptblock]$InspectStoreInfFn = $null,
    $VerifiedCleanupRules = $null
) {
    if ([string]::IsNullOrWhiteSpace($PublishedInf) -or $PublishedInf -notmatch '\Aoem[0-9]+\.inf\z') {
        return [pscustomobject]@{ Cleaned = $true; RemovedNow = $false; Disposition = 'ConfirmedAbsent'; Error = $null }
    }
    $operatorCandidatePool = @()
    if ([string]::IsNullOrWhiteSpace($ExpectedIdentity) -and $null -ne $VerifiedCleanupRules) {
        $normSlot = $PublishedInf.ToLowerInvariant()
        if ($null -ne $VerifiedCleanupRules.SlotIdentities -and $VerifiedCleanupRules.SlotIdentities.ContainsKey($normSlot)) {
            $operatorCandidatePool = @([string]$VerifiedCleanupRules.SlotIdentities[$normSlot])
        } elseif ($null -ne $VerifiedCleanupRules.ExactIdentities -and @($VerifiedCleanupRules.ExactIdentities).Count -gt 0) {
            $operatorCandidatePool = @($VerifiedCleanupRules.ExactIdentities)
        }
    }
    if ($script:HermeticTestBackendActive -and $null -eq $InspectStoreInfFn -and $null -eq $RemoveStoreInfFn -and -not (Test-ProbeStoreApiIsPureTestDouble)) {
        throw 'Hermetic test mode forbids fallback to native SetupAPI ProbeStoreApi.'
    }
    $hasNativeIdentityApi = ($null -eq $InspectStoreInfFn) -and ($null -eq $RemoveStoreInfFn) -and
        (('MarcoDrop.ProbeStoreApi' -as [type]) -ne $null -or (-not $script:HermeticTestBackendActive)) -and
        $(try { if (-not $script:HermeticTestBackendActive) { Initialize-ProbeStoreApi }; ([MarcoDrop.ProbeStoreApi].GetMethod('GetPackageIdentity', [type[]]@([string])) -ne $null) } catch { $false })
    if ($null -eq $RemoveStoreInfFn -or $null -ne $InspectStoreInfFn) {
        if ($operatorCandidatePool.Count -gt 0) {
            $probeState = Get-CurrentDriverStorePackageState -PublishedInf $PublishedInf -ExpectedIdentity ([string]$operatorCandidatePool[0]) -InspectStoreInfFn $InspectStoreInfFn
            if ($probeState.Disposition -eq 'ConfirmedAbsent') {
                return [pscustomobject]@{ Cleaned = $true; RemovedNow = $false; Disposition = 'ConfirmedAbsent'; Error = $null }
            }
            if ($probeState.Disposition -eq 'Unconfirmed') {
                return [pscustomobject]@{ Cleaned = $false; RemovedNow = $false; Disposition = 'Unconfirmed'; Error = $probeState.Error }
            }
            if ([string]::IsNullOrWhiteSpace($probeState.Identity) -or ($operatorCandidatePool -cnotcontains [string]$probeState.Identity)) {
                return [pscustomobject]@{
                    Cleaned = $false
                    RemovedNow = $false
                    Disposition = 'Unconfirmed'
                    Error = "DriverStore package at '$PublishedInf' ($($probeState.Identity)) does not match any supplied VerifiedCleanupPackage fingerprint; preserving package and pending record."
                }
            }
        } else {
            $state = Get-CurrentDriverStorePackageState -PublishedInf $PublishedInf -ExpectedIdentity $ExpectedIdentity -InspectStoreInfFn $InspectStoreInfFn
            if ($state.Disposition -eq 'ConfirmedAbsent') {
                return [pscustomobject]@{ Cleaned = $true; RemovedNow = $false; Disposition = 'ConfirmedAbsent'; Error = $null }
            }
            if ($state.Disposition -eq 'ConfirmedReplaced') {
                return [pscustomobject]@{ Cleaned = $true; RemovedNow = $false; Disposition = 'ConfirmedReplaced'; Error = $null }
            }
            if ($state.Disposition -eq 'Unconfirmed' -and ($hasNativeIdentityApi -or $null -ne $InspectStoreInfFn -or -not [string]::IsNullOrWhiteSpace($ExpectedIdentity))) {
                return [pscustomobject]@{ Cleaned = $false; RemovedNow = $false; Disposition = 'Unconfirmed'; Error = $state.Error }
            }
        }
    }
    try {
        if ($null -ne $RemoveStoreInfFn) {
            & $RemoveStoreInfFn $PublishedInf
        } else {
            if ($script:HermeticTestBackendActive -and -not (Test-ProbeStoreApiIsPureTestDouble)) {
                throw 'Hermetic test mode forbids fallback to native SetupAPI RemoveUnused.'
            }
            Initialize-ProbeStoreApi
            [MarcoDrop.ProbeStoreApi]::RemoveUnused($PublishedInf)
        }
        return [pscustomobject]@{ Cleaned = $true; RemovedNow = $true; Disposition = 'ExactMatch'; Error = $null }
    } catch {
        if (-not $hasNativeIdentityApi -and (Test-IsMissingStoreFileException $_) -and -not (Test-PublishedOemInfExistsInWindowsInf $PublishedInf)) {
            return [pscustomobject]@{ Cleaned = $true; RemovedNow = $false; Disposition = 'ConfirmedAbsent'; Error = $null }
        }
        throw
    }
}

function Set-FirmwareStoreStage(
    [string]$InfPath,
    [hashtable]$ExpectedHashes,
    $WatchdogHandle = $script:LastRegisteredWatchdogHandle,
    [scriptblock]$InspectStoreInfFn = $null,
    [string]$ExpectedInfFileName = 'MarcoDropAx101Firmware.inf'
) {
    Initialize-ProbeStoreApi
    $expectedPkgIdentity = Get-PackageIdentityFromFiles -InfPath $InfPath -ExpectedHashes $ExpectedHashes
    [bool]$added = $false
    $destination = [MarcoDrop.ProbeStoreApi]::Stage($InfPath, [ref]$added)
    $name = [IO.Path]::GetFileName($destination)
    if ($name -notmatch '\Aoem[0-9]+\.inf\z') { throw "SetupAPI returned an unexpected OEM INF name: $destination" }
    if ([string]::IsNullOrWhiteSpace($expectedPkgIdentity)) {
        $postStageState = Get-CurrentDriverStorePackageState -PublishedInf $name -InspectStoreInfFn $InspectStoreInfFn
        if (-not [string]::IsNullOrWhiteSpace($postStageState.Identity)) {
            $expectedPkgIdentity = [string]$postStageState.Identity
        }
    }
    # Immediately record the staged OEM INF AND its package identity in the durable crash manifest + ledger
    # BEFORE post-stage verification so an error or power loss in StoreLocation/hash checks never strands it.
    if ($null -ne $WatchdogHandle) {
        Update-SessionWatchdogStage $WatchdogHandle -PublishedInf $name -AddedPackage $added -PackageIdentity $expectedPkgIdentity
    }
    try {
        $store = [MarcoDrop.ProbeStoreApi]::StoreLocation($name)
        if ([IO.Path]::GetFileName($store) -ne $ExpectedInfFileName) {
            throw "Driver store location does not match ${ExpectedInfFileName}: $store"
        }
        $storeDir = [IO.Path]::GetDirectoryName($store)
        foreach ($fileName in $ExpectedHashes.Keys) {
            $candidate = Join-Path $storeDir $fileName
            if (!(Test-Path -LiteralPath $candidate -PathType Leaf -ErrorAction Stop) -or
                (Get-FileHash -Algorithm SHA256 -LiteralPath $candidate -ErrorAction Stop).Hash -ne $ExpectedHashes[$fileName]) {
                throw "Driver store file $fileName did not match the verified package hash."
            }
        }
        if ([string]::IsNullOrWhiteSpace($expectedPkgIdentity)) {
            $expectedPkgIdentity = Get-PackageIdentityFromFiles -InfPath $store -ExpectedHashes $ExpectedHashes
            if ($null -ne $WatchdogHandle -and -not [string]::IsNullOrWhiteSpace($expectedPkgIdentity)) {
                Update-SessionWatchdogStage $WatchdogHandle -PackageIdentity $expectedPkgIdentity
            }
        }
    } catch {
        if ($added -and ([MarcoDrop.ProbeStoreApi].GetMethod('RemoveUnused', [type[]]@([string])) -ne $null)) {
            try {
                $rb = Invoke-VerifiedPackageRemoval -PublishedInf $name -ExpectedIdentity $expectedPkgIdentity -InspectStoreInfFn $InspectStoreInfFn
                if ($rb.Cleaned -and $null -ne $WatchdogHandle) {
                    Update-SessionWatchdogStage $WatchdogHandle -PackageCleaned $true
                }
            } catch {}
        }
        throw
    }
    [pscustomobject]@{ PublishedInf = $name; Added = $added; PackageIdentity = $expectedPkgIdentity }
}

function Get-DeviceInstanceHash([string]$InstanceId) {
    $norm = ([string]$InstanceId).Trim().ToUpperInvariant()
    $bytes = [Text.Encoding]::UTF8.GetBytes($norm)
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        return ([BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '').Substring(0, 16))
    } finally {
        $sha.Dispose()
    }
}

function Get-DefaultDeviceLeaseDirectory {
    if ($script:HermeticTestBackendActive -and -not [string]::IsNullOrWhiteSpace($script:HermeticSandboxStateDirectory)) {
        $dir = $script:HermeticSandboxStateDirectory
    } elseif (-not [string]::IsNullOrWhiteSpace($env:MARCODROP_DEVICE_LEASE_DIR)) {
        $dir = $env:MARCODROP_DEVICE_LEASE_DIR
    } else {
        $common = [Environment]::GetFolderPath('CommonApplicationData')
        if ([string]::IsNullOrWhiteSpace($common)) { $common = $env:ProgramData }
        if ([string]::IsNullOrWhiteSpace($common)) { $common = [IO.Path]::GetTempPath() }
        $dir = Join-Path $common 'MarcoDrop\Ax101SessionState'
    }
    if (-not (Test-Path -LiteralPath $dir)) {
        [void](New-Item -ItemType Directory -Path $dir -Force)
    }
    return $dir
}

function Get-DeviceLeaseLedgerPath([string]$InstanceId, [string]$StateDirectory = '') {
    if ([string]::IsNullOrWhiteSpace($StateDirectory)) { $StateDirectory = Get-DefaultDeviceLeaseDirectory }
    $hash = Get-DeviceInstanceHash $InstanceId
    return (Join-Path $StateDirectory "MarcoDrop-AX101-DeviceLease-$hash.json")
}

function Get-CanonicalDeviceIndexPath([string]$InstanceId) {
    $root = Get-DefaultDeviceLeaseDirectory
    $hash = Get-DeviceInstanceHash $InstanceId
    return (Join-Path $root "MarcoDrop-AX101-DeviceIndex-$hash.json")
}

function Get-A1ConflictTombstoneFileName([string]$InstanceId, [string]$SessionId, [uint64]$Generation = 0) {
    $hash = Get-DeviceInstanceHash $InstanceId
    $safeSess = ($SessionId -replace '[^A-Za-z0-9_-]', '')
    if ([string]::IsNullOrWhiteSpace($safeSess)) { $safeSess = 'unknown' }
    return "MarcoDrop-AX101-ConflictTombstone-$hash-$safeSess-g$Generation.json"
}

function Write-A1ConflictTombstone(
    $WatchdogHandle,
    [string]$InstanceId,
    [string]$TargetPdoName = '',
    [int64]$BoundArrivalFileTimeUtc = 0L,
    [string]$ConflictPhase = '',
    [string]$ConflictReason = '',
    [string]$Detail = '',
    [string]$ReplyPdoName = '',
    [string[]]$FailedCanonicalRoles = @()
) {
    $effInst = if (-not [string]::IsNullOrWhiteSpace($InstanceId)) { $InstanceId }
               elseif ($null -ne $WatchdogHandle -and (Test-HasProp $WatchdogHandle 'InstanceId')) { [string]$WatchdogHandle.InstanceId } else { '' }
    $sessId = if ($null -ne $WatchdogHandle -and (Test-HasProp $WatchdogHandle 'SessionId')) { [string]$WatchdogHandle.SessionId } else { '' }
    $genVal = if ($null -ne $WatchdogHandle -and (Test-HasProp $WatchdogHandle 'Generation') -and $null -ne $WatchdogHandle.Generation) { [uint64]$WatchdogHandle.Generation } else { [uint64]0 }
    if ([string]::IsNullOrWhiteSpace($effInst) -or [string]::IsNullOrWhiteSpace($sessId)) {
        return [pscustomobject]@{ Persisted = $false; Paths = @(); Error = 'MissingInstanceOrSessionId' }
    }
    $leaf = Get-A1ConflictTombstoneFileName -InstanceId $effInst -SessionId $sessId -Generation $genVal
    $dirs = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($candPath in @(
        $(if ($null -ne $WatchdogHandle -and (Test-HasProp $WatchdogHandle 'ActiveOwnerPath')) { [string]$WatchdogHandle.ActiveOwnerPath } else { '' }),
        $(if ($null -ne $WatchdogHandle -and (Test-HasProp $WatchdogHandle 'ManifestPath')) { [string]$WatchdogHandle.ManifestPath } else { '' }),
        $(if ($null -ne $WatchdogHandle -and (Test-HasProp $WatchdogHandle 'DeviceIndexPath')) { [string]$WatchdogHandle.DeviceIndexPath } else { '' })
    )) {
        if (-not [string]::IsNullOrWhiteSpace($candPath)) {
            try {
                $parent = [IO.Path]::GetDirectoryName($candPath)
                if (-not [string]::IsNullOrWhiteSpace($parent) -and (Test-Path -LiteralPath $parent -PathType Container)) {
                    [void]$dirs.Add([IO.Path]::GetFullPath($parent).TrimEnd('\', '/'))
                }
            } catch {}
        }
    }
    try {
        $defDir = Get-DefaultDeviceLeaseDirectory
        if (-not [string]::IsNullOrWhiteSpace($defDir) -and (Test-Path -LiteralPath $defDir -PathType Container)) {
            [void]$dirs.Add([IO.Path]::GetFullPath($defDir).TrimEnd('\', '/'))
        }
    } catch {}
    $payload = [ordered]@{
        Schema = 1
        Kind = 'A1ConflictTombstone'
        Utc = [datetime]::UtcNow.ToString('o')
        SessionId = $sessId
        Generation = $genVal
        InstanceId = $effInst
        TargetPdoName = $TargetPdoName
        BoundArrivalFileTimeUtc = $BoundArrivalFileTimeUtc
        TargetPdoConflict = $true
        TargetEpochConflict = $true
        TargetConflictPhase = $ConflictPhase
        TargetConflictReason = $ConflictReason
        ReplyPdoName = $ReplyPdoName
        Detail = $Detail
        FailedCanonicalRoles = @($FailedCanonicalRoles)
    }
    $jsonOut = $payload | ConvertTo-Json -Depth 6
    $written = [System.Collections.Generic.List[string]]::new()
    $lastErr = $null
    foreach ($d in $dirs) {
        $tp = Join-Path $d $leaf
        try {
            [IO.File]::WriteAllText($tp, $jsonOut, [Text.Encoding]::UTF8)
            $written.Add($tp)
        } catch {
            $lastErr = $_.Exception.GetBaseException().Message
        }
    }
    return [pscustomobject]@{
        Persisted = ($written.Count -gt 0)
        Paths = $written.ToArray()
        Error = $lastErr
    }
}

function Find-A1ConflictTombstone(
    [string]$InstanceId,
    [string]$SessionId = '',
    [uint64]$Generation = 0,
    [string]$ManifestPath = '',
    [string]$LedgerPath = ''
) {
    if ([string]::IsNullOrWhiteSpace($InstanceId)) {
        return [pscustomobject]@{
            Status = 'ConfirmedAbsent'
            ConflictDoc = $null
            MatchedPaths = @()
            UnreadablePaths = @()
            Error = $null
        }
    }
    $hash = Get-DeviceInstanceHash $InstanceId
    $safeSess = if (-not [string]::IsNullOrWhiteSpace($SessionId)) { ($SessionId -replace '[^A-Za-z0-9_-]', '') } else { '' }
    $exactLeaf = if (-not [string]::IsNullOrWhiteSpace($safeSess) -and $Generation -gt 0) {
        "MarcoDrop-AX101-ConflictTombstone-$hash-$safeSess-g$Generation.json"
    } else { '' }
    $sessPrefix = if (-not [string]::IsNullOrWhiteSpace($safeSess)) {
        "MarcoDrop-AX101-ConflictTombstone-$hash-$safeSess-g"
    } else { '' }

    $dirs = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $unreadablePaths = [System.Collections.Generic.List[string]]::new()
    $matchedPaths = [System.Collections.Generic.List[string]]::new()
    $matchedDoc = $null
    $lastErr = $null

    foreach ($candPath in @($ManifestPath, $LedgerPath)) {
        if (-not [string]::IsNullOrWhiteSpace($candPath)) {
            try {
                $parent = [IO.Path]::GetDirectoryName($candPath)
                if (-not [string]::IsNullOrWhiteSpace($parent) -and (Test-Path -LiteralPath $parent -PathType Container)) {
                    [void]$dirs.Add([IO.Path]::GetFullPath($parent).TrimEnd('\', '/'))
                }
            } catch {
                $unreadablePaths.Add($candPath)
                $lastErr = $_.Exception.GetBaseException().Message
            }
        }
    }
    try {
        $defDir = Get-DefaultDeviceLeaseDirectory
        if (-not [string]::IsNullOrWhiteSpace($defDir) -and (Test-Path -LiteralPath $defDir -PathType Container)) {
            [void]$dirs.Add([IO.Path]::GetFullPath($defDir).TrimEnd('\', '/'))
        }
    } catch {
        $unreadablePaths.Add('DefaultDeviceLeaseDirectory')
        $lastErr = $_.Exception.GetBaseException().Message
    }

    $pattern = "MarcoDrop-AX101-ConflictTombstone-$hash-*.json"
    foreach ($d in $dirs) {
        if (-not [string]::IsNullOrWhiteSpace($exactLeaf)) {
            $exactCandidate = Join-Path $d $exactLeaf
            if ([IO.Directory]::Exists($exactCandidate)) {
                $unreadablePaths.Add($exactCandidate)
                $lastErr = "ConflictTombstonePathIsDirectory:$exactCandidate"
            }
        }
        $entries = @()
        try {
            # Enumerate WITHOUT -File so directory/reparse collisions on tombstone names are also caught!
            $entries = @(Get-ChildItem -LiteralPath $d -Filter $pattern -Force -ErrorAction Stop)
        } catch {
            $unreadablePaths.Add($d)
            $lastErr = $_.Exception.GetBaseException().Message
            continue
        }
        foreach ($f in $entries) {
            # Strict isolation across other sessions and generations using the deterministic filename!
            $nameMatchesTarget = $false
            if (-not [string]::IsNullOrWhiteSpace($exactLeaf)) {
                $nameMatchesTarget = [string]::Equals($f.Name, $exactLeaf, [StringComparison]::OrdinalIgnoreCase)
            } elseif (-not [string]::IsNullOrWhiteSpace($sessPrefix)) {
                $nameMatchesTarget = $f.Name.StartsWith($sessPrefix, [StringComparison]::OrdinalIgnoreCase) -and $f.Name.EndsWith('.json', [StringComparison]::OrdinalIgnoreCase)
            } else {
                $nameMatchesTarget = $true
            }
            if (-not $nameMatchesTarget) { continue }

            if ($f.PSIsContainer -or (($f.Attributes -band [IO.FileAttributes]::Directory) -ne 0)) {
                $unreadablePaths.Add($f.FullName)
                $lastErr = "ConflictTombstonePathIsDirectory:$($f.FullName)"
                continue
            }
            try {
                $rawText = [IO.File]::ReadAllText($f.FullName, [Text.Encoding]::UTF8)
                $doc = $rawText | ConvertFrom-Json
                if ($null -eq $doc) {
                    $unreadablePaths.Add($f.FullName)
                    $lastErr = "ConflictTombstoneEmptyJson:$($f.FullName)"
                    continue
                }
                $docInst = if (Test-HasProp $doc 'InstanceId') { [string]$doc.InstanceId } else { '' }
                if (-not [string]::Equals($docInst, $InstanceId, [StringComparison]::OrdinalIgnoreCase)) {
                    if (-not [string]::IsNullOrWhiteSpace($exactLeaf)) {
                        $unreadablePaths.Add($f.FullName)
                        $lastErr = "ConflictTombstoneInstanceMismatch:$($f.FullName)"
                    }
                    continue
                }
                $docSess = if (Test-HasProp $doc 'SessionId') { [string]$doc.SessionId } else { '' }
                if (-not [string]::IsNullOrWhiteSpace($SessionId) -and $docSess -cne $SessionId) {
                    if (-not [string]::IsNullOrWhiteSpace($exactLeaf)) {
                        $unreadablePaths.Add($f.FullName)
                        $lastErr = "ConflictTombstoneSessionMismatch:$($f.FullName)"
                    }
                    continue
                }
                $docGen = if ((Test-HasProp $doc 'Generation') -and $null -ne $doc.Generation) { [uint64]$doc.Generation } else { [uint64]0 }
                if ($Generation -ne 0 -and $docGen -ne 0 -and $docGen -ne $Generation) {
                    if (-not [string]::IsNullOrWhiteSpace($exactLeaf)) {
                        $unreadablePaths.Add($f.FullName)
                        $lastErr = "ConflictTombstoneGenerationMismatch:$($f.FullName)"
                    }
                    continue
                }
                if (((Test-HasProp $doc 'TargetPdoConflict') -and [bool]$doc.TargetPdoConflict) -or
                    ((Test-HasProp $doc 'TargetEpochConflict') -and [bool]$doc.TargetEpochConflict)) {
                    if ($null -eq $matchedDoc) { $matchedDoc = $doc }
                    $matchedPaths.Add($f.FullName)
                } elseif (-not [string]::IsNullOrWhiteSpace($exactLeaf)) {
                    $unreadablePaths.Add($f.FullName)
                    $lastErr = "ConflictTombstoneInvalidSchema:$($f.FullName)"
                }
            } catch {
                $unreadablePaths.Add($f.FullName)
                $lastErr = $_.Exception.GetBaseException().Message
            }
        }
    }

    if ($null -ne $matchedDoc) {
        return [pscustomobject]@{
            Status = 'ConfirmedConflict'
            ConflictDoc = $matchedDoc
            MatchedPaths = $matchedPaths.ToArray()
            UnreadablePaths = $unreadablePaths.ToArray()
            Error = $lastErr
        }
    }
    if ($unreadablePaths.Count -gt 0) {
        return [pscustomobject]@{
            Status = 'UnreadableOrUnverifiable'
            ConflictDoc = $null
            MatchedPaths = @()
            UnreadablePaths = $unreadablePaths.ToArray()
            Error = $lastErr
        }
    }
    return [pscustomobject]@{
        Status = 'ConfirmedAbsent'
        ConflictDoc = $null
        MatchedPaths = @()
        UnreadablePaths = @()
        Error = $null
    }
}

function Sync-A1ConflictMarkerToUnlockedRecords(
    [string]$InstanceId,
    [string]$SessionId,
    [uint64]$Generation = 0,
    [string]$ManifestPath = '',
    [string]$LedgerPath = '',
    $ConflictInfo = $null
) {
    if ([string]::IsNullOrWhiteSpace($InstanceId) -or [string]::IsNullOrWhiteSpace($SessionId)) {
        return [pscustomobject]@{ PresentCount = 0; VerifiedCount = 0; AllPresentVerified = $true; PerRole = [ordered]@{} }
    }
    $idxPath = Get-CanonicalDeviceIndexPath $InstanceId
    $nowIso = [datetime]::UtcNow.ToString('o')
    $cPhase = if ($null -ne $ConflictInfo -and (Test-HasProp $ConflictInfo 'TargetConflictPhase') -and -not [string]::IsNullOrWhiteSpace([string]$ConflictInfo.TargetConflictPhase)) { [string]$ConflictInfo.TargetConflictPhase } else { 'RecoveredFromConflictTombstone' }
    $cReas = if ($null -ne $ConflictInfo -and (Test-HasProp $ConflictInfo 'TargetConflictReason') -and -not [string]::IsNullOrWhiteSpace([string]$ConflictInfo.TargetConflictReason)) { [string]$ConflictInfo.TargetConflictReason } else { 'TargetPdoMismatchConflict' }
    $cReply = if ($null -ne $ConflictInfo -and (Test-HasProp $ConflictInfo 'ReplyPdoName') -and -not [string]::IsNullOrWhiteSpace([string]$ConflictInfo.ReplyPdoName)) { [string]$ConflictInfo.ReplyPdoName } else { $null }
    $roleTargets = @(
        @{ Role = 'Manifest'; Path = $ManifestPath },
        @{ Role = 'Ledger'; Path = $LedgerPath },
        @{ Role = 'DeviceIndex'; Path = $idxPath }
    )
    foreach ($rt in $roleTargets) {
        $p = $rt.Path
        if ([string]::IsNullOrWhiteSpace($p) -or -not (Test-Path -LiteralPath $p -PathType Leaf)) { continue }
        try {
            $doc = [IO.File]::ReadAllText($p, [Text.Encoding]::UTF8) | ConvertFrom-Json
            if ($null -eq $doc -or [string]$doc.SessionId -cne $SessionId) { continue }
            $dGen = if ((Test-HasProp $doc 'Generation') -and $null -ne $doc.Generation) { [uint64]$doc.Generation }
                    elseif ((Test-HasProp $doc 'LastGeneration') -and $null -ne $doc.LastGeneration) { [uint64]$doc.LastGeneration } else { [uint64]0 }
            if ($Generation -ne 0 -and $dGen -ne 0 -and $dGen -ne $Generation) { continue }
            $alreadyMarked = (
                (Test-HasProp $doc 'TargetPdoConflict') -and [bool]$doc.TargetPdoConflict -and
                (Test-HasProp $doc 'TargetEpochConflict') -and [bool]$doc.TargetEpochConflict -and
                (Test-HasProp $doc 'TargetOwnershipVerdict') -and [string]$doc.TargetOwnershipVerdict -ceq 'ConfirmedConflict' -and
                (Test-HasProp $doc 'A1ProbeState') -and $null -ne $doc.A1ProbeState -and
                (Test-HasProp $doc.A1ProbeState 'TargetPdoConflict') -and [bool]$doc.A1ProbeState.TargetPdoConflict -and
                (Test-HasProp $doc.A1ProbeState 'TargetEpochConflict') -and [bool]$doc.A1ProbeState.TargetEpochConflict -and
                (Test-HasProp $doc.A1ProbeState 'TargetOwnershipVerdict') -and [string]$doc.A1ProbeState.TargetOwnershipVerdict -ceq 'ConfirmedConflict'
            )
            if ($alreadyMarked) { continue }
            $doc | Add-Member -NotePropertyName TargetPdoConflict -NotePropertyValue $true -Force
            $doc | Add-Member -NotePropertyName TargetEpochConflict -NotePropertyValue $true -Force
            $doc | Add-Member -NotePropertyName TargetOwnershipVerdict -NotePropertyValue 'ConfirmedConflict' -Force
            $doc | Add-Member -NotePropertyName LastRecoveryReason -NotePropertyValue 'A1TargetPdoConflictPending' -Force
            if ((Test-HasProp $doc 'A1ProbeState') -and $null -ne $doc.A1ProbeState) {
                $doc.A1ProbeState | Add-Member -NotePropertyName TargetPdoConflict -NotePropertyValue $true -Force
                $doc.A1ProbeState | Add-Member -NotePropertyName TargetEpochConflict -NotePropertyValue $true -Force
                $doc.A1ProbeState | Add-Member -NotePropertyName TargetOwnershipVerdict -NotePropertyValue 'ConfirmedConflict' -Force
                $doc.A1ProbeState | Add-Member -NotePropertyName TargetPdoVerified -NotePropertyValue $false -Force
                $doc.A1ProbeState | Add-Member -NotePropertyName SafeRemoveOrDrainConfirmed -NotePropertyValue $false -Force
                $doc.A1ProbeState | Add-Member -NotePropertyName TargetConflictPhase -NotePropertyValue $cPhase -Force
                $doc.A1ProbeState | Add-Member -NotePropertyName TargetConflictReason -NotePropertyValue $cReas -Force
                if ($null -ne $cReply) { $doc.A1ProbeState | Add-Member -NotePropertyName ReplyPdoName -NotePropertyValue $cReply -Force }
            }
            if (Test-HasProp $doc 'UpdatedUtc') {
                $doc | Add-Member -NotePropertyName UpdatedUtc -NotePropertyValue $nowIso -Force
            }
            [IO.File]::WriteAllText($p, ($doc | ConvertTo-Json -Depth 9), [Text.Encoding]::UTF8)
        } catch {}
    }

    # R29 P1-1: Immediately read back ALL present canonical copies (including Manifest) to verify conflict persistence!
    $presentCount = 0
    $verifiedCount = 0
    $perRole = [ordered]@{}
    foreach ($rt in $roleTargets) {
        $p = $rt.Path
        if ([string]::IsNullOrWhiteSpace($p) -or -not (Test-Path -LiteralPath $p -PathType Leaf)) {
            $perRole[$rt.Role] = [ordered]@{ Present = $false; Verified = $false }
            continue
        }
        $presentCount++
        try {
            $rb = [IO.File]::ReadAllText($p, [Text.Encoding]::UTF8) | ConvertFrom-Json
            $topOk = ($null -ne $rb -and [string]$rb.SessionId -ceq $SessionId -and
                (Test-HasProp $rb 'TargetPdoConflict') -and [bool]$rb.TargetPdoConflict -and
                (Test-HasProp $rb 'TargetEpochConflict') -and [bool]$rb.TargetEpochConflict -and
                (Test-HasProp $rb 'TargetOwnershipVerdict') -and [string]$rb.TargetOwnershipVerdict -ceq 'ConfirmedConflict')
            $stOk = ($null -ne $rb -and (Test-HasProp $rb 'A1ProbeState') -and $null -ne $rb.A1ProbeState -and
                (Test-HasProp $rb.A1ProbeState 'TargetPdoConflict') -and [bool]$rb.A1ProbeState.TargetPdoConflict -and
                (Test-HasProp $rb.A1ProbeState 'TargetEpochConflict') -and [bool]$rb.A1ProbeState.TargetEpochConflict -and
                (Test-HasProp $rb.A1ProbeState 'TargetOwnershipVerdict') -and [string]$rb.A1ProbeState.TargetOwnershipVerdict -ceq 'ConfirmedConflict')
            $ok = ($topOk -and $stOk)
            if ($ok) { $verifiedCount++ }
            $perRole[$rt.Role] = [ordered]@{
                Present = $true
                Verified = $ok
                TopConflict = $topOk
                StateConflict = $stOk
                BoundArrivalFileTimeUtc = if (Test-HasProp $rb 'BoundArrivalFileTimeUtc') { $rb.BoundArrivalFileTimeUtc } else { $null }
                TargetPdoName = if (Test-HasProp $rb 'TargetPdoName') { [string]$rb.TargetPdoName } else { $null }
            }
        } catch {
            $perRole[$rt.Role] = [ordered]@{ Present = $true; Verified = $false; Error = $_.Exception.GetBaseException().Message }
        }
    }
    return [pscustomobject]@{
        PresentCount = $presentCount
        VerifiedCount = $verifiedCount
        AllPresentVerified = ($presentCount -gt 0 -and $verifiedCount -eq $presentCount)
        PerRole = $perRole
    }
}

function Invoke-WithDeviceLeaseMutex([string]$InstanceId, [scriptblock]$Action) {
    $hash = Get-DeviceInstanceHash $InstanceId
    $reentryKey = "$PID`:$([Threading.Thread]::CurrentThread.ManagedThreadId):$hash"
    if ($script:HeldDeviceLocks.ContainsKey($reentryKey) -and [int]$script:HeldDeviceLocks[$reentryKey] -gt 0) {
        $script:HeldDeviceLocks[$reentryKey] = ([int]$script:HeldDeviceLocks[$reentryKey]) + 1
        try {
            return (& $Action)
        } finally {
            $script:HeldDeviceLocks[$reentryKey] = ([int]$script:HeldDeviceLocks[$reentryKey]) - 1
            if ([int]$script:HeldDeviceLocks[$reentryKey] -le 0) {
                $script:HeldDeviceLocks.Remove($reentryKey)
            }
        }
    }

    $lockDir = Get-DefaultDeviceLeaseDirectory
    $lockFilePath = Join-Path $lockDir "MarcoDrop-AX101-DeviceLock-$hash.lock"
    $mutex = $null
    try {
        $mutex = [Threading.Mutex]::new($false, "Global\MarcoDrop.Ax101.DeviceLease.$hash")
    } catch {
        $mutex = [Threading.Mutex]::new($false, "Local\MarcoDrop.Ax101.DeviceLease.$hash")
    }
    $mutexAcquired = $false
    [IO.FileStream]$fileLock = $null
    try {
        $sw = [Diagnostics.Stopwatch]::StartNew()
        try {
            $mutexAcquired = $mutex.WaitOne(15000)
        } catch [Threading.AbandonedMutexException] {
            $mutexAcquired = $true
        }
        if (-not $mutexAcquired) {
            throw "Timed out waiting for MarcoDrop AX101 device lease mutex ($InstanceId)."
        }
        while ($null -eq $fileLock) {
            try {
                $fileLock = [IO.File]::Open($lockFilePath, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
            } catch [IO.IOException] {
                if ($sw.ElapsedMilliseconds -ge 15000) {
                    throw "Timed out waiting for machine-wide MarcoDrop AX101 device lock ($InstanceId)."
                }
                Start-Sleep -Milliseconds 15
            }
        }
        $script:HeldDeviceLocks[$reentryKey] = 1
        return (& $Action)
    } finally {
        $script:HeldDeviceLocks.Remove($reentryKey)
        if ($null -ne $fileLock) {
            try { $fileLock.Dispose() } catch {}
        }
        if ($mutexAcquired) {
            try { $mutex.ReleaseMutex() } catch {}
        }
        if ($null -ne $mutex) {
            $mutex.Dispose()
        }
    }
}

function ConvertTo-UtcFileTime($Value) {
    if ($null -eq $Value) { return $null }
    if ($Value -is [int64] -or $Value -is [uint64] -or $Value -is [int]) {
        return [int64]$Value
    }
    if ($Value -is [DateTimeOffset]) {
        return [int64]$Value.UtcDateTime.ToFileTimeUtc()
    }
    if ($Value -is [DateTime]) {
        $dt = if ($Value.Kind -eq [DateTimeKind]::Local) {
            $Value.ToUniversalTime()
        } elseif ($Value.Kind -eq [DateTimeKind]::Unspecified) {
            [DateTime]::SpecifyKind($Value, [DateTimeKind]::Utc)
        } else {
            $Value
        }
        return [int64]$dt.ToFileTimeUtc()
    }
    $str = [string]$Value
    if ([string]::IsNullOrWhiteSpace($str)) { return $null }
    [DateTimeOffset]$dto = [DateTimeOffset]::MinValue
    if ([DateTimeOffset]::TryParse($str, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind, [ref]$dto)) {
        return [int64]$dto.UtcDateTime.ToFileTimeUtc()
    }
    if ([DateTimeOffset]::TryParse($str, [Globalization.CultureInfo]::CurrentCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$dto)) {
        return [int64]$dto.UtcDateTime.ToFileTimeUtc()
    }
    return $null
}

function Get-OwnerProcessSnapshot([int]$OwnerPid) {
    $proc = Get-Process -Id $OwnerPid -ErrorAction SilentlyContinue
    if ($null -eq $proc) { return $null }
    try {
        try {
            if ($proc.HasExited) { return $null }
        } catch {}
        $iso = $null
        $ft = $null
        try {
            $utc = $proc.StartTime.ToUniversalTime()
            $iso = $utc.ToString('o')
            $ft = [int64]$utc.ToFileTimeUtc()
        } catch {}
        return [pscustomobject]@{
            Alive = $true
            StartTimeUtc = $iso
            StartFileTimeUtc = $ft
        }
    } finally {
        try { $proc.Dispose() } catch {}
    }
}

function Get-OwnerProcessStartTimeUtc([int]$OwnerPid) {
    $snap = Get-OwnerProcessSnapshot $OwnerPid
    if ($null -eq $snap) { return $null }
    return $snap.StartTimeUtc
}

function Test-IsSessionOwnerAlive(
    [int]$OwnerPid,
    $OwnerStartTimeUtc = $null,
    $OwnerStartFileTimeUtc = $null,
    [scriptblock]$IsPidAliveFn = $null
) {
    if ($null -ne $IsPidAliveFn) {
        return [bool](& $IsPidAliveFn $OwnerPid)
    }
    $snap = Get-OwnerProcessSnapshot $OwnerPid
    if ($null -eq $snap -or -not $snap.Alive) { return $false }
    if ($null -ne $snap.StartFileTimeUtc) {
        if ($null -ne $OwnerStartFileTimeUtc -and "$OwnerStartFileTimeUtc" -ne '') {
            try {
                $expectedFt = [int64]$OwnerStartFileTimeUtc
                if ([Math]::Abs($snap.StartFileTimeUtc - $expectedFt) -gt 10000L) { return $false }
                return $true
            } catch {}
        }
        $parsedFt = ConvertTo-UtcFileTime $OwnerStartTimeUtc
        if ($null -ne $parsedFt) {
            # Allow <= 1ms (10,000 ticks) tolerance across PS 5.1 string and PS 7 DateTime JSON deserialization.
            if ([Math]::Abs($snap.StartFileTimeUtc - [int64]$parsedFt) -gt 10000L) { return $false }
        }
    }
    return $true
}

function Test-IsLedgerRecordOwnerAlive($Record, [scriptblock]$IsPidAliveFn = $null) {
    if ($null -eq $Record -or $null -eq $Record.OwnerPid) { return $false }
    $startObj = if ($Record.PSObject.Properties['OwnerStartTimeUtc']) { $Record.OwnerStartTimeUtc } else { $null }
    $startFt = if ($Record.PSObject.Properties['OwnerStartFileTimeUtc']) { $Record.OwnerStartFileTimeUtc } else { $null }
    return (Test-IsSessionOwnerAlive -OwnerPid ([int]$Record.OwnerPid) -OwnerStartTimeUtc $startObj -OwnerStartFileTimeUtc $startFt -IsPidAliveFn $IsPidAliveFn)
}

function Test-RecordMatchesCurrentLiveOwnerProcess(
    $Record,
    [int]$CurrentPid = $PID,
    $CurrentStartFileTimeUtc = $null,
    [scriptblock]$IsPidAliveFn = $null
) {
    if ($null -eq $Record -or -not (Test-HasProp $Record 'OwnerPid') -or $null -eq $Record.OwnerPid) { return $false }
    if ([int]$Record.OwnerPid -ne $CurrentPid) { return $false }
    if ($null -ne $IsPidAliveFn) {
        if (-not [bool](& $IsPidAliveFn $CurrentPid)) { return $false }
    }
    $snap = Get-OwnerProcessSnapshot $CurrentPid
    if ($null -eq $snap -or -not $snap.Alive) { return $false }
    $curStartFt = if ($null -ne $CurrentStartFileTimeUtc -and "$CurrentStartFileTimeUtc" -ne '') {
        try { [int64]$CurrentStartFileTimeUtc } catch { $null }
    } else {
        $snap.StartFileTimeUtc
    }
    if ($null -eq $curStartFt) { return $false }

    $recStartFt = $null
    if ((Test-HasProp $Record 'OwnerStartFileTimeUtc') -and $null -ne $Record.OwnerStartFileTimeUtc -and "$($Record.OwnerStartFileTimeUtc)" -ne '') {
        try { $recStartFt = [int64]$Record.OwnerStartFileTimeUtc } catch {}
    }
    if ($null -eq $recStartFt -and (Test-HasProp $Record 'OwnerStartTimeUtc') -and $null -ne $Record.OwnerStartTimeUtc) {
        $recStartFt = ConvertTo-UtcFileTime $Record.OwnerStartTimeUtc
    }
    if ($null -eq $recStartFt) { return $false }
    return ([Math]::Abs([int64]$curStartFt - [int64]$recStartFt) -le 10000L)
}

function Get-LegacyTempCandidateDirectories([string]$ExcludeDirectory = '') {
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $dirs = [System.Collections.Generic.List[string]]::new()
    if ($script:HermeticTestBackendActive) {
        $sandboxCands = [System.Collections.Generic.List[string]]::new()
        if (-not [string]::IsNullOrWhiteSpace($script:HermeticSandboxStateDirectory)) {
            $sandboxCands.Add($script:HermeticSandboxStateDirectory)
        }
        if ($null -ne $script:HermeticAllowedLegacyDirs) {
            foreach ($d in @($script:HermeticAllowedLegacyDirs)) {
                if (-not [string]::IsNullOrWhiteSpace([string]$d)) {
                    $sandboxCands.Add([string]$d)
                }
            }
        }
        foreach ($cand in $sandboxCands) {
            try {
                $full = [IO.Path]::GetFullPath($cand).TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar)
                if ([string]::IsNullOrWhiteSpace($full)) { continue }
                if ((Test-Path -LiteralPath $full -PathType Container) -and $seen.Add($full)) {
                    $dirs.Add($full)
                }
            } catch {}
        }
        return $dirs.ToArray()
    }
    $excludedNorm = ''
    if (-not [string]::IsNullOrWhiteSpace($ExcludeDirectory)) {
        try {
            $excludedNorm = [IO.Path]::GetFullPath($ExcludeDirectory).TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar)
        } catch {}
    }
    foreach ($cand in @([IO.Path]::GetTempPath(), $env:TEMP, $env:TMP)) {
        if ([string]::IsNullOrWhiteSpace($cand)) { continue }
        try {
            $full = [IO.Path]::GetFullPath($cand).TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar)
            if ([string]::IsNullOrWhiteSpace($full)) { continue }
            if ($excludedNorm -and [string]::Equals($full, $excludedNorm, [StringComparison]::OrdinalIgnoreCase)) { continue }
            if ((Test-Path -LiteralPath $full -PathType Container) -and $seen.Add($full)) {
                $dirs.Add($full)
            }
        } catch {}
    }
    return $dirs.ToArray()
}

function Test-IsLegacyActiveSessionOwnerAlive($Record, $CompanionManifest = $null, [scriptblock]$IsPidAliveFn = $null) {
    if ($null -eq $Record -or $null -eq $Record.OwnerPid) { return $false }
    $ownerPid = [int]$Record.OwnerPid
    if ($null -ne $IsPidAliveFn) {
        return [bool](& $IsPidAliveFn $ownerPid)
    }
    if ($Record.PSObject.Properties['OwnerStartTimeUtc'] -or $Record.PSObject.Properties['OwnerStartFileTimeUtc']) {
        return (Test-IsLedgerRecordOwnerAlive -Record $Record -IsPidAliveFn $IsPidAliveFn)
    }
    if ($null -ne $CompanionManifest -and ($CompanionManifest.PSObject.Properties['OwnerStartTimeUtc'] -or $CompanionManifest.PSObject.Properties['OwnerStartFileTimeUtc'])) {
        return (Test-IsLedgerRecordOwnerAlive -Record $CompanionManifest -IsPidAliveFn $IsPidAliveFn)
    }
    $snap = Get-OwnerProcessSnapshot $ownerPid
    if ($null -eq $snap -or -not $snap.Alive) { return $false }
    if ($null -ne $snap.StartFileTimeUtc) {
        $refRaw = if ($null -ne $CompanionManifest -and $CompanionManifest.PSObject.Properties['CreatedUtc'] -and $CompanionManifest.CreatedUtc) {
            $CompanionManifest.CreatedUtc
        } elseif ($Record.PSObject.Properties['UpdatedUtc']) {
            $Record.UpdatedUtc
        } else { $null }
        $refFt = ConvertTo-UtcFileTime $refRaw
        if ($null -ne $refFt -and $snap.StartFileTimeUtc -gt ([int64]$refFt + 50000000L)) {
            return $false
        }
    }
    return $true
}

function Find-LegacyActiveSessionRecords([string]$InstanceId, [string]$ExcludeDirectory = '') {
    $found = [System.Collections.Generic.List[object]]::new()
    if ([string]::IsNullOrWhiteSpace($InstanceId)) { return $found.ToArray() }
    $seenSessions = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($dir in @(Get-LegacyTempCandidateDirectories -ExcludeDirectory $ExcludeDirectory)) {
        $actPath = Join-Path $dir 'MarcoDrop-AX101-ActiveSession.json'
        if (Test-Path -LiteralPath $actPath -PathType Leaf) {
            $act = $null
            try { $act = Get-Content -LiteralPath $actPath -Raw | ConvertFrom-Json } catch {}
            if ($null -ne $act -and (-not $act.PSObject.Properties['Active'] -or [bool]$act.Active) -and [string]$act.InstanceId -eq $InstanceId) {
                $mPath = if (-not [string]::IsNullOrWhiteSpace([string]$act.SessionId)) {
                    Join-Path $dir "MarcoDrop-AX101-Watchdog-$($act.SessionId).json"
                } else { '' }
                $companion = $null
                if ($mPath -and (Test-Path -LiteralPath $mPath -PathType Leaf)) {
                    try { $companion = Get-Content -LiteralPath $mPath -Raw | ConvertFrom-Json } catch {}
                }
                $isRevoked = ($null -ne $companion -and $companion.PSObject.Properties['Revoked'] -and [bool]$companion.Revoked)
                if (-not $isRevoked) {
                    if (-not [string]::IsNullOrWhiteSpace([string]$act.SessionId)) {
                        [void]$seenSessions.Add("$dir|$($act.SessionId)")
                    }
                    $found.Add([pscustomobject]@{
                        Directory = $dir
                        ActiveSessionPath = $actPath
                        Record = $act
                        ManifestPath = $mPath
                        Manifest = $companion
                    })
                }
            }
        }
        foreach ($wf in @(Get-ChildItem -LiteralPath $dir -Filter 'MarcoDrop-AX101-Watchdog-*.json' -File -ErrorAction SilentlyContinue)) {
            $wm = $null
            try { $wm = Get-Content -LiteralPath $wf.FullName -Raw | ConvertFrom-Json } catch { continue }
            if ($null -eq $wm) { continue }
            if ($wm.PSObject.Properties['Generation'] -and $null -ne $wm.Generation) { continue }
            if ($wm.PSObject.Properties['Revoked'] -and [bool]$wm.Revoked) { continue }
            if ([string]$wm.InstanceId -ne $InstanceId) { continue }
            $sessKey = "$dir|$($wm.SessionId)"
            if (-not $seenSessions.Add($sessKey)) { continue }
            $found.Add([pscustomobject]@{
                Directory = $dir
                ActiveSessionPath = ''
                Record = $wm
                ManifestPath = $wf.FullName
                Manifest = $wm
            })
        }
    }
    return $found.ToArray()
}

function Get-OrderedDeadLegacyRecords([object[]]$DeadLegacy, [string]$ActiveDriverInf = '') {
    $matching = [System.Collections.Generic.List[object]]::new()
    $others = [System.Collections.Generic.List[object]]::new()
    $sortedInput = @($DeadLegacy | Sort-Object -Property @{
        Expression = {
            if ($null -ne $_.Manifest -and $_.Manifest.PSObject.Properties['CreatedUtc']) { [string]$_.Manifest.CreatedUtc }
            elseif ($null -ne $_.Record -and $_.Record.PSObject.Properties['UpdatedUtc']) { [string]$_.Record.UpdatedUtc }
            else { '' }
        }
    }, @{
        Expression = { [string]$_.Record.SessionId }
    })
    foreach ($entry in $sortedInput) {
        $inf = if ($null -ne $entry.Manifest -and -not [string]::IsNullOrWhiteSpace([string]$entry.Manifest.PublishedInf)) {
            [string]$entry.Manifest.PublishedInf
        } else {
            [string]$entry.Record.PublishedInf
        }
        if (-not [string]::IsNullOrWhiteSpace($ActiveDriverInf) -and
            [string]::Equals($inf, $ActiveDriverInf, [StringComparison]::OrdinalIgnoreCase)) {
            $matching.Add($entry)
        } else {
            $others.Add($entry)
        }
    }
    return @($matching.ToArray() + $others.ToArray())
}

function Test-CanonicalBoundDeviceOwnership(
    $Record,
    $Props,
    [scriptblock]$InspectStoreInfFn = $null,
    [bool]$BypassStoreCheck = $false,
    [switch]$ConfirmLegacyDeviceOwnership,
    [bool]$IsLegacyRecord = $false,
    [bool]$AllowPostTrialFaultNode = $false,
    $SavedIntel = $null,
    [bool]$IsActiveSelfOwner = $false
) {
    if ($null -eq $Record -or $null -eq $Props) {
        return [pscustomobject]@{ Owned = $false; Status = 'MissingDeviceOrRecord'; HardContradiction = $false; ManualConfirmationRequired = $false }
    }
    if ([string]$Props.InstanceId -ne [string]$Record.InstanceId) {
        return [pscustomobject]@{ Owned = $false; Status = 'DeviceInstanceMismatch'; HardContradiction = $true; ManualConfirmationRequired = $false }
    }
    $recHw = if (Test-HasProp $Record 'HardwareId') { [string]$Record.HardwareId } else { '' }
    if (-not [string]::IsNullOrWhiteSpace($recHw) -and (@($Props.HardwareIds) -notcontains $recHw)) {
        return [pscustomobject]@{ Owned = $false; Status = 'HardwareIdMismatch'; HardContradiction = $true; ManualConfirmationRequired = $false }
    }
    $recInf = if (Test-HasProp $Record 'PublishedInf') { [string]$Record.PublishedInf } else { '' }
    if ([string]::IsNullOrWhiteSpace($recInf) -or $recInf -notmatch '\Aoem[0-9]+\.inf\z') {
        return [pscustomobject]@{ Owned = $false; Status = 'PublishedInfMismatch'; HardContradiction = $false; ManualConfirmationRequired = $false }
    }
    $isBoundMarcoDrop = ($Props.Service -eq 'WUDFRd' -and $Props.DriverProvider -eq 'MarcoDrop UMDF contributors')
    if ($isBoundMarcoDrop) {
        $activeInf = [string]$Props.DriverInfPath
        if ([string]::IsNullOrWhiteSpace($activeInf) -or
            -not [string]::Equals($recInf, $activeInf, [StringComparison]::OrdinalIgnoreCase)) {
            return [pscustomobject]@{ Owned = $false; Status = 'PublishedInfMismatch'; HardContradiction = $false; ManualConfirmationRequired = $false }
        }
    } elseif ($AllowPostTrialFaultNode -and $null -ne $SavedIntel) {
        $nodeHealthy = ((Test-HasProp $Props 'ProblemCode') -and $null -ne $Props.ProblemCode -and [int]$Props.ProblemCode -eq 0 -and
            (Test-HasProp $Props 'DevNodeStatus') -and $null -ne $Props.DevNodeStatus -and
            (([uint32]$Props.DevNodeStatus -band 8) -ne 0) -and (([uint32]$Props.DevNodeStatus -band 0x400) -eq 0))
        if ($nodeHealthy) {
            return [pscustomobject]@{ Owned = $false; Status = 'NotBoundToMarcoDrop'; HardContradiction = $false; ManualConfirmationRequired = $false }
        }
        $svcVal = if ((Test-HasProp $Props 'Service') -and $null -ne $Props.Service) { [string]$Props.Service } else { '' }
        $infVal = if ((Test-HasProp $Props 'DriverInfPath') -and $null -ne $Props.DriverInfPath) { [string]$Props.DriverInfPath } else { '' }
        $provVal = if ((Test-HasProp $Props 'DriverProvider') -and $null -ne $Props.DriverProvider) { [string]$Props.DriverProvider } else { '' }
        $verVal = if ((Test-HasProp $Props 'DriverVersion') -and $null -ne $Props.DriverVersion) { [string]$Props.DriverVersion } else { '' }
        $secVal = if ((Test-HasProp $Props 'DriverInfSection') -and $null -ne $Props.DriverInfSection) { [string]$Props.DriverInfSection } else { '' }
        $savedSvc = if (Test-HasProp $SavedIntel 'Service') { [string]$SavedIntel.Service } else { '' }
        $savedInf = if (Test-HasProp $SavedIntel 'Inf') { [string]$SavedIntel.Inf } else { '' }
        $savedProv = if (Test-HasProp $SavedIntel 'Provider') { [string]$SavedIntel.Provider } else { '' }
        $savedVer = if (Test-HasProp $SavedIntel 'Version') { [string]$SavedIntel.Version } else { '' }
        $savedSec = if (Test-HasProp $SavedIntel 'Section') { [string]$SavedIntel.Section } else { '' }
        $recPkgForSec = if ((Test-HasProp $Record 'PackageIdentity') -and -not [string]::IsNullOrWhiteSpace([string]$Record.PackageIdentity)) { [string]$Record.PackageIdentity } else { '' }
        $isA1Rec = (((Test-HasProp $Record 'SessionKind') -and [string]$Record.SessionKind -ceq 'AcpiA1Probe') -or ($recPkgForSec -like '*marcodropax101acpiprobe.inf*'))
        $probeSecOk = if ([string]::IsNullOrWhiteSpace($secVal)) {
            $true
        } elseif ($isA1Rec) {
            ($secVal -match '\AAcpiA1Probe(?:\.NT(?:amd64(?:\.[0-9]+(?:\.[0-9]+)*)?)?)?\z')
        } else {
            ($secVal -match '\A(?:Firmware|Identity)(?:\.NT(?:amd64(?:\.[0-9]+(?:\.[0-9]+)*)?)?)?\z')
        }
        $matchesPartialIntel = (
            ([string]::IsNullOrWhiteSpace($svcVal) -or $svcVal -eq $savedSvc) -and
            ([string]::IsNullOrWhiteSpace($infVal) -or $infVal -eq $savedInf) -and
            ([string]::IsNullOrWhiteSpace($provVal) -or $provVal -eq $savedProv) -and
            ([string]::IsNullOrWhiteSpace($verVal) -or [string]::IsNullOrWhiteSpace($savedVer) -or $verVal -eq $savedVer) -and
            ([string]::IsNullOrWhiteSpace($secVal) -or [string]::IsNullOrWhiteSpace($savedSec) -or $secVal -eq $savedSec)
        )
        $matchesPartialProbe = (
            ([string]::IsNullOrWhiteSpace($svcVal) -or $svcVal -eq 'WUDFRd') -and
            ([string]::IsNullOrWhiteSpace($infVal) -or $infVal -eq $recInf) -and
            ([string]::IsNullOrWhiteSpace($provVal) -or $provVal -eq 'MarcoDrop UMDF contributors') -and
            $probeSecOk
        )
        if (-not $matchesPartialIntel -and -not $matchesPartialProbe) {
            return [pscustomobject]@{ Owned = $false; Status = 'NotBoundToMarcoDrop'; HardContradiction = $false; ManualConfirmationRequired = $false }
        }
    } else {
        return [pscustomobject]@{ Owned = $false; Status = 'NotBoundToMarcoDrop'; HardContradiction = $false; ManualConfirmationRequired = $false }
    }

    # 1. Verify complete bound DriverStore package fingerprint BEFORE any side effect
    $recPkgId = if ((Test-HasProp $Record 'PackageIdentity') -and -not [string]::IsNullOrWhiteSpace([string]$Record.PackageIdentity)) {
        [string]$Record.PackageIdentity
    } else { '' }
    $parsedRecPkg = ConvertFrom-StructuredPackageIdentity $recPkgId
    $hasCompletePkgId = (-not [string]::IsNullOrWhiteSpace($recPkgId)) -and $parsedRecPkg.IsComplete
    if ($hasCompletePkgId) {
        if (-not $BypassStoreCheck -or $null -ne $InspectStoreInfFn) {
            $boundState = Get-CurrentDriverStorePackageState -PublishedInf $recInf -ExpectedIdentity $recPkgId -InspectStoreInfFn $InspectStoreInfFn
            if ($boundState.Disposition -cne 'ExactMatch') {
                return [pscustomobject]@{ Owned = $false; Status = 'ConflictingBoundPackageIdentity'; HardContradiction = $true; ManualConfirmationRequired = $false }
            }
        }
    } else {
        if (-not $ConfirmLegacyDeviceOwnership) {
            $missingPkgStatus = if ($IsLegacyRecord) { 'UnconfirmedLegacyDeviceOwnership' } else { 'MissingCanonicalPackageIdentity' }
            return [pscustomobject]@{ Owned = $false; Status = $missingPkgStatus; HardContradiction = $false; ManualConfirmationRequired = $true }
        }
    }

    # 2. Symmetric arrival-time verification BEFORE any side effect:
    #    Default automatic takeover requires BOTH current device AND record to present matching arrival timestamps.
    $currentArrivalKnown = ($Props.LastArrivalDate -is [datetime])
    $hasRecordedArrival = ((Test-HasProp $Record 'BoundArrivalFileTimeUtc') -and
        $null -ne $Record.BoundArrivalFileTimeUtc -and "$($Record.BoundArrivalFileTimeUtc)" -ne '')
    $verifiedCanonicalArrivalFt = $null
    if ($currentArrivalKnown -and $hasRecordedArrival) {
        $recordedArrFt = [int64]$Record.BoundArrivalFileTimeUtc
        if ($recordedArrFt -le 0L) {
            return [pscustomobject]@{ Owned = $false; Status = 'MissingCanonicalArrivalEvidence'; HardContradiction = $false; ManualConfirmationRequired = $true; CanonicalArrivalFileTimeUtc = $null }
        }
        $curArrFt = $Props.LastArrivalDate.ToUniversalTime().ToFileTimeUtc()
        if ([Math]::Abs($curArrFt - $recordedArrFt) -gt 10000L) {
            return [pscustomobject]@{ Owned = $false; Status = 'ConflictingCanonicalArrivalEvidence'; HardContradiction = $true; ManualConfirmationRequired = $false; CanonicalArrivalFileTimeUtc = $null }
        }
        $verifiedCanonicalArrivalFt = $recordedArrFt
    } else {
        if (-not $ConfirmLegacyDeviceOwnership) {
            $missingArrStatus = if ($IsLegacyRecord) {
                'UnconfirmedLegacyDeviceOwnership'
            } elseif (-not $currentArrivalKnown) {
                'MissingCurrentArrivalEvidence'
            } else {
                'MissingCanonicalArrivalEvidence'
            }
            return [pscustomobject]@{ Owned = $false; Status = $missingArrStatus; HardContradiction = $false; ManualConfirmationRequired = $true; CanonicalArrivalFileTimeUtc = $null }
        }
        if ($hasRecordedArrival) {
            try {
                $parsedLegacyArr = [int64]$Record.BoundArrivalFileTimeUtc
                if ($parsedLegacyArr -gt 0L) { $verifiedCanonicalArrivalFt = $parsedLegacyArr }
            } catch {}
        }
    }

    $okStatus = if ($IsActiveSelfOwner) {
        'ConfirmedActiveSelfOwner'
    } elseif ($IsLegacyRecord) {
        'ConfirmedDeadLegacyOwner'
    } else {
        'ConfirmedDeadCanonicalOwner'
    }
    return [pscustomobject]@{ Owned = $true; Status = $okStatus; HardContradiction = $false; ManualConfirmationRequired = $false; CanonicalArrivalFileTimeUtc = $verifiedCanonicalArrivalFt }
}

function Get-DeviceOwnershipInspection(
    [string]$InstanceId,
    $CurrentProps = $null,
    [string]$StateDirectory = '',
    [scriptblock]$IsPidAliveFn = $null,
    [scriptblock]$ReadDevicePropsFn = $null,
    [switch]$EnforceMachineWide,
    [switch]$ConfirmLegacyDeviceOwnership,
    [scriptblock]$InspectStoreInfFn = $null,
    [bool]$BypassStoreCheck = $false
) {
    $explicitStateDir = -not [string]::IsNullOrWhiteSpace($StateDirectory)
    if (-not $explicitStateDir) { $StateDirectory = Get-DefaultDeviceLeaseDirectory }
    $canonicalPaths = [System.Collections.Generic.List[string]]::new()
    $localLedgerPath = Get-DeviceLeaseLedgerPath -InstanceId $InstanceId -StateDirectory $StateDirectory
    $canonicalPaths.Add($localLedgerPath)
    if (-not $explicitStateDir -or $EnforceMachineWide) {
        $idxPath = Get-CanonicalDeviceIndexPath -InstanceId $InstanceId
        if (-not $canonicalPaths.Contains($idxPath)) { $canonicalPaths.Add($idxPath) }
        if (Test-Path -LiteralPath $idxPath -PathType Leaf) {
            try {
                $idxDoc = Get-Content -LiteralPath $idxPath -Raw | ConvertFrom-Json
                if ($null -ne $idxDoc -and -not [string]::IsNullOrWhiteSpace([string]$idxDoc.ActiveOwnerPath) -and
                    -not $canonicalPaths.Contains([string]$idxDoc.ActiveOwnerPath)) {
                    $canonicalPaths.Add([string]$idxDoc.ActiveOwnerPath)
                }
            } catch {}
        }
    }

    $liveCanonical = $null
    $deadCanonical = [System.Collections.Generic.List[object]]::new()
    $seenCanonSessions = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($cp in $canonicalPaths) {
        if (-not $cp -or -not (Test-Path -LiteralPath $cp -PathType Leaf)) { continue }
        $led = $null
        try { $led = Get-Content -LiteralPath $cp -Raw | ConvertFrom-Json } catch { continue }
        if ($null -eq $led -or [string]$led.Stage -eq 'Completed') { continue }
        if ([string]$led.InstanceId -ne $InstanceId) { continue }
        if (Test-IsLedgerRecordOwnerAlive -Record $led -IsPidAliveFn $IsPidAliveFn) {
            if ($null -eq $liveCanonical) { $liveCanonical = $led }
        } else {
            $cKey = "$($led.SessionId)|$($led.LastGeneration)"
            if ($seenCanonSessions.Add($cKey)) {
                $deadCanonical.Add([pscustomobject]@{ LedgerPath = $cp; Record = $led })
            }
        }
    }

    $legacyEntries = @()
    $liveLegacy = $null
    $deadLegacy = [System.Collections.Generic.List[object]]::new()
    if (-not $explicitStateDir -or $EnforceMachineWide -or $script:HermeticTestBackendActive) {
        $legacyEntries = @(Find-LegacyActiveSessionRecords -InstanceId $InstanceId -ExcludeDirectory $StateDirectory)
        foreach ($leg in $legacyEntries) {
            if (Test-IsLegacyActiveSessionOwnerAlive -Record $leg.Record -CompanionManifest $leg.Manifest -IsPidAliveFn $IsPidAliveFn) {
                if ($null -eq $liveLegacy) { $liveLegacy = $leg }
            } else {
                $deadLegacy.Add($leg)
            }
        }
    }

    $props = $CurrentProps
    if ($null -eq $props -and $null -ne $ReadDevicePropsFn) {
        try { $props = & $ReadDevicePropsFn $InstanceId } catch {}
    }
    $boundToMarcoDrop = ($null -ne $props -and $props.Service -eq 'WUDFRd' -and $props.DriverProvider -eq 'MarcoDrop UMDF contributors')
    $activeDriverInf = if ($null -ne $props) { [string]$props.DriverInfPath } else { '' }
    $orderedDeadLegacy = @(Get-OrderedDeadLegacyRecords -DeadLegacy $deadLegacy.ToArray() -ActiveDriverInf $activeDriverInf)

    $boundInfAccountedByDeadOwner = $false
    $manualConfirmationRequired = $false
    $ownershipStatus = 'Clear'
    if ($boundToMarcoDrop -and $null -eq $liveCanonical -and $null -eq $liveLegacy) {
        $sawManualConfirmable = $false
        $missingEvidenceStatus = ''
        $sawHardContradiction = $false
        $contradictionStatus = ''
        foreach ($dc in $deadCanonical) {
            $recInf = [string]$dc.Record.PublishedInf
            if ([string]::IsNullOrWhiteSpace($recInf) -or
                (-not [string]::IsNullOrWhiteSpace($activeDriverInf) -and
                 -not [string]::Equals($recInf, $activeDriverInf, [StringComparison]::OrdinalIgnoreCase))) {
                continue
            }
            $ownCheck = Test-CanonicalBoundDeviceOwnership -Record $dc.Record -Props $props `
                -InspectStoreInfFn $InspectStoreInfFn -BypassStoreCheck $BypassStoreCheck `
                -ConfirmLegacyDeviceOwnership:$ConfirmLegacyDeviceOwnership
            if ($ownCheck.Owned) {
                $boundInfAccountedByDeadOwner = $true
                $ownershipStatus = $ownCheck.Status
                break
            }
            if ($ownCheck.HardContradiction) {
                $sawHardContradiction = $true
                $contradictionStatus = $ownCheck.Status
            } elseif ($ownCheck.ManualConfirmationRequired) {
                $sawManualConfirmable = $true
                $missingEvidenceStatus = $ownCheck.Status
            }
        }
        if (-not $boundInfAccountedByDeadOwner) {
            if ($sawHardContradiction) {
                $manualConfirmationRequired = $false
                $ownershipStatus = $contradictionStatus
            } elseif ($sawManualConfirmable) {
                $manualConfirmationRequired = $true
                $ownershipStatus = $missingEvidenceStatus
            } elseif ($orderedDeadLegacy.Count -gt 0) {
                # Legacy preview.23 records in per-process %TEMP% have no machine-wide generation index or arrival stamp;
                # require explicit operator -ConfirmLegacyDeviceOwnership before unbinding WUDFRd.
                foreach ($dl in $orderedDeadLegacy) {
                    $legRec = if ($null -ne $dl.Manifest) { $dl.Manifest } else { $dl.Record }
                    $legCheck = Test-CanonicalBoundDeviceOwnership -Record $legRec -Props $props `
                        -InspectStoreInfFn $InspectStoreInfFn -BypassStoreCheck $BypassStoreCheck `
                        -ConfirmLegacyDeviceOwnership:$ConfirmLegacyDeviceOwnership -IsLegacyRecord $true
                    if ($legCheck.Owned) {
                        $boundInfAccountedByDeadOwner = $true
                        $ownershipStatus = $legCheck.Status
                        break
                    }
                    if ($legCheck.HardContradiction) {
                        $sawHardContradiction = $true
                        $contradictionStatus = $legCheck.Status
                    }
                }
                if (-not $boundInfAccountedByDeadOwner) {
                    if ($sawHardContradiction) {
                        $manualConfirmationRequired = $false
                        $ownershipStatus = $contradictionStatus
                    } else {
                        $manualConfirmationRequired = $true
                        $ownershipStatus = 'UnconfirmedLegacyDeviceOwnership'
                    }
                }
            } else {
                $ownershipStatus = 'UnconfirmedBoundDevice'
            }
        }
    }

    return [pscustomobject]@{
        LocalLedgerPath = $localLedgerPath
        LiveCanonical = $liveCanonical
        DeadCanonical = $deadCanonical.ToArray()
        LegacyEntries = $legacyEntries
        LiveLegacy = $liveLegacy
        DeadLegacy = $orderedDeadLegacy
        BoundToMarcoDrop = $boundToMarcoDrop
        BoundInfAccountedByDeadOwner = $boundInfAccountedByDeadOwner
        ManualConfirmationRequired = $manualConfirmationRequired
        OwnershipStatus = $ownershipStatus
        UnconfirmedBoundDevice = ($boundToMarcoDrop -and $null -eq $liveCanonical -and $null -eq $liveLegacy -and -not $boundInfAccountedByDeadOwner)
    }
}

function Register-SessionWatchdogState(
    [string]$SessionId,
    [int]$OwnerPid,
    [string]$InstanceId,
    [string]$HardwareId,
    [string]$PublishedInf,
    [bool]$AddedPackage,
    [object[]]$AddedCertificates,
    [string]$StateDirectory = '',
    [string]$InitialStage = 'DeviceBound',
    [scriptblock]$IsPidAliveFn = $null,
    [switch]$EnforceMachineWideOwner,
    [string]$PackageIdentity = ''
) {
    $explicitStateDir = -not [string]::IsNullOrWhiteSpace($StateDirectory)
    if (-not $explicitStateDir) { $StateDirectory = Get-DefaultDeviceLeaseDirectory }
    if (-not (Test-Path -LiteralPath $StateDirectory)) {
        [void](New-Item -ItemType Directory -Path $StateDirectory -Force)
    }
    return (Invoke-WithDeviceLeaseMutex -InstanceId $InstanceId -Action {
        $manifestPath = Join-Path $StateDirectory "MarcoDrop-AX101-Watchdog-$SessionId.json"
        $activeOwnerPath = Get-DeviceLeaseLedgerPath -InstanceId $InstanceId -StateDirectory $StateDirectory
        $deviceIndexPath = Get-CanonicalDeviceIndexPath -InstanceId $InstanceId

        $existing = $null
        if (Test-Path -LiteralPath $activeOwnerPath) {
            try { $existing = Get-Content -LiteralPath $activeOwnerPath -Raw | ConvertFrom-Json } catch {}
        }
        $globalIdx = $null
        if (Test-Path -LiteralPath $deviceIndexPath) {
            try { $globalIdx = Get-Content -LiteralPath $deviceIndexPath -Raw | ConvertFrom-Json } catch {}
        }

        $insp = Get-DeviceOwnershipInspection -InstanceId $InstanceId -StateDirectory $(if ($explicitStateDir) { $StateDirectory } else { '' }) `
            -IsPidAliveFn $IsPidAliveFn -EnforceMachineWide:($EnforceMachineWideOwner -or -not $explicitStateDir)
        if ($null -ne $insp.LiveCanonical) {
            $lc = $insp.LiveCanonical
            throw "Device $InstanceId is currently owned by active MarcoDrop session '$($lc.SessionId)' (PID $($lc.OwnerPid), generation $($lc.LastGeneration), stage $($lc.Stage)). Refusing concurrent session."
        }
        if ($null -ne $insp.LiveLegacy) {
            $ll = $insp.LiveLegacy
            throw "Device $InstanceId is currently owned by active legacy MarcoDrop session '$($ll.Record.SessionId)' (PID $($ll.Record.OwnerPid), file '$($ll.ActiveSessionPath)'). Refusing concurrent session."
        }

        [uint64]$nextGen = 1
        if ($null -ne $existing -and $null -ne $existing.LastGeneration) {
            $cand = ([uint64]$existing.LastGeneration) + 1
            if ($cand -gt $nextGen) { $nextGen = $cand }
        }
        if ($null -ne $globalIdx -and $null -ne $globalIdx.LastGeneration) {
            $candGlobal = ([uint64]$globalIdx.LastGeneration) + 1
            if ($candGlobal -gt $nextGen) { $nextGen = $candGlobal }
        }

        $snap = Get-OwnerProcessSnapshot $OwnerPid
        $ownerStart = if ($null -ne $snap) { $snap.StartTimeUtc } else { $null }
        $ownerStartFt = if ($null -ne $snap) { $snap.StartFileTimeUtc } else { $null }
        $certsArr = @($AddedCertificates)
        $nowIso = [datetime]::UtcNow.ToString('o')
        $manifest = [ordered]@{
            SessionId = $SessionId
            Generation = $nextGen
            GlobalGenerationLinked = $true
            OwnerPid = $OwnerPid
            OwnerStartTimeUtc = $ownerStart
            OwnerStartFileTimeUtc = $ownerStartFt
            InstanceId = $InstanceId
            HardwareId = $HardwareId
            PublishedInf = $PublishedInf
            PackageIdentity = $PackageIdentity
            AddedPackage = $AddedPackage
            PackageCleaned = (-not $AddedPackage)
            AddedCertificates = $certsArr
            CleanedCertificateKeys = @()
            CertificatesCleaned = ($certsArr.Count -eq 0)
            Stage = $InitialStage
            Revoked = $false
            CreatedUtc = $nowIso
        }
        $ledger = [ordered]@{
            LastGeneration = $nextGen
            SessionId = $SessionId
            OwnerPid = $OwnerPid
            OwnerStartTimeUtc = $ownerStart
            OwnerStartFileTimeUtc = $ownerStartFt
            InstanceId = $InstanceId
            HardwareId = $HardwareId
            PublishedInf = $PublishedInf
            PackageIdentity = $PackageIdentity
            AddedPackage = $AddedPackage
            PackageCleaned = (-not $AddedPackage)
            AddedCertificates = $certsArr
            CleanedCertificateKeys = @()
            CertificatesCleaned = ($certsArr.Count -eq 0)
            Stage = $InitialStage
            Active = ($InitialStage -ne 'Completed')
            UpdatedUtc = $nowIso
        }
        $indexDoc = [ordered]@{
            LastGeneration = $nextGen
            SessionId = $SessionId
            OwnerPid = $OwnerPid
            OwnerStartTimeUtc = $ownerStart
            OwnerStartFileTimeUtc = $ownerStartFt
            InstanceId = $InstanceId
            HardwareId = $HardwareId
            PublishedInf = $PublishedInf
            PackageIdentity = $PackageIdentity
            AddedPackage = $AddedPackage
            PackageCleaned = (-not $AddedPackage)
            AddedCertificates = $certsArr
            CleanedCertificateKeys = @()
            CertificatesCleaned = ($certsArr.Count -eq 0)
            Stage = $InitialStage
            Active = ($InitialStage -ne 'Completed')
            ActiveOwnerPath = $activeOwnerPath
            ManifestPath = $manifestPath
            UpdatedUtc = $nowIso
        }
        $manifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $manifestPath -Encoding UTF8
        $ledger | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $activeOwnerPath -Encoding UTF8
        $indexDoc | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $deviceIndexPath -Encoding UTF8
        $handle = [pscustomobject]@{
            SessionId = $SessionId
            Generation = $nextGen
            InstanceId = $InstanceId
            ManifestPath = $manifestPath
            ActiveOwnerPath = $activeOwnerPath
            DeviceIndexPath = $deviceIndexPath
            WatchdogProcess = $null
            WatchdogScriptPath = $null
        }
        $script:LastRegisteredWatchdogHandle = $handle
        return $handle
    })
}

function Enter-DeviceSessionLease(
    [string]$SessionId,
    [int]$OwnerPid,
    [pscustomobject]$SavedIntel,
    $InitialProps = $null,
    [string]$HardwareId = $ProbeHardwareId,
    [string]$PublishedInf = '',
    [bool]$AddedPackage = $false,
    [object[]]$AddedCertificates = @(),
    [string]$StateDirectory = '',
    [string]$InitialStage = 'TrustAndStoreStaged',
    [scriptblock]$IsPidAliveFn = $null,
    [scriptblock]$ReadDevicePropsFn = $null,
    [scriptblock]$RestoreIntelFn = $null,
    [scriptblock]$RemoveStoreInfFn = $null,
    $CertStoreAdapter = $null,
    [string]$PackageIdentity = '',
    [scriptblock]$InspectStoreInfFn = $null,
    [switch]$ConfirmLegacyDeviceOwnership,
    $VerifiedCleanupRules = $null
) {
    return (Invoke-WithDeviceLeaseMutex -InstanceId ([string]$SavedIntel.InstanceId) -Action {
        $prior = Resolve-PriorDeviceSessionState -SavedIntel $SavedIntel -InitialProps $InitialProps `
            -StateDirectory $StateDirectory -IsPidAliveFn $IsPidAliveFn -ReadDevicePropsFn $ReadDevicePropsFn `
            -RestoreIntelFn $RestoreIntelFn -RemoveStoreInfFn $RemoveStoreInfFn -CertStoreAdapter $CertStoreAdapter `
            -InspectStoreInfFn $InspectStoreInfFn -ConfirmLegacyDeviceOwnership:$ConfirmLegacyDeviceOwnership `
            -VerifiedCleanupRules $VerifiedCleanupRules
        if ($null -ne $prior -and -not [bool]$prior.RecoveredViaLedger) {
            if ($prior.PSObject.Properties['ActiveLegacyOwner'] -and [bool]$prior.ActiveLegacyOwner) {
                throw "Device $($SavedIntel.InstanceId) is currently owned by active legacy MarcoDrop session '$($prior.PriorLedgerSession)' (PID $($prior.OwnerPid), file '$($prior.LegacyActiveFile)'). Refusing concurrent session."
            }
            if ($prior.PSObject.Properties['ManualConfirmationRequired'] -and [bool]$prior.ManualConfirmationRequired) {
                throw "Device $($SavedIntel.InstanceId) is currently bound to MarcoDrop UMDF with session record(s) lacking exclusive ownership proof ($($prior.RecoveryBlockReason)); manual confirmation required and could not complete recovery safely. Refusing concurrent session."
            }
            if ($prior.PSObject.Properties['UnconfirmedBoundDevice'] -and [bool]$prior.UnconfirmedBoundDevice) {
                throw "Device $($SavedIntel.InstanceId) is currently bound to MarcoDrop UMDF without a verified dead owner record ($($prior.RecoveryBlockReason)); preserving current binding and could not complete recovery safely. Refusing concurrent session."
            }
            throw "Prior crashed MarcoDrop session '$($prior.PriorLedgerSession)' (generation $($prior.PriorGeneration)) could not complete recovery; refusing to overwrite device lease."
        }
        $handle = Register-SessionWatchdogState -SessionId $SessionId -OwnerPid $OwnerPid `
            -InstanceId ([string]$SavedIntel.InstanceId) -HardwareId $HardwareId `
            -PublishedInf $PublishedInf -AddedPackage $AddedPackage -AddedCertificates $AddedCertificates `
            -StateDirectory $StateDirectory -InitialStage $InitialStage -PackageIdentity $PackageIdentity `
            -IsPidAliveFn $IsPidAliveFn -EnforceMachineWideOwner
        return [pscustomobject]@{
            PriorCleanup = $prior
            WatchdogHandle = $handle
        }
    })
}

function Get-TrustedWatchdogGenerationState($WatchdogHandle) {
    if ($null -eq $WatchdogHandle) { return $null }
    $instId = if ($WatchdogHandle.PSObject.Properties['InstanceId'] -and $WatchdogHandle.InstanceId) {
        [string]$WatchdogHandle.InstanceId
    } else { '' }
    $expectedGen = if ($WatchdogHandle.PSObject.Properties['Generation'] -and $null -ne $WatchdogHandle.Generation) {
        [uint64]$WatchdogHandle.Generation
    } else { [uint64]0 }
    $expectedSess = [string]$WatchdogHandle.SessionId
    $idxPath = if ($WatchdogHandle.PSObject.Properties['DeviceIndexPath'] -and $WatchdogHandle.DeviceIndexPath) {
        [string]$WatchdogHandle.DeviceIndexPath
    } elseif (-not [string]::IsNullOrWhiteSpace($instId)) {
        Get-CanonicalDeviceIndexPath $instId
    } else { '' }

    $docs = [System.Collections.Generic.List[object]]::new()
    foreach ($p in @($WatchdogHandle.ManifestPath, $WatchdogHandle.ActiveOwnerPath, $idxPath)) {
        if ([string]::IsNullOrWhiteSpace($p) -or -not (Test-Path -LiteralPath $p -PathType Leaf)) { continue }
        try {
            $d = Get-Content -LiteralPath $p -Raw | ConvertFrom-Json
            if ($null -eq $d) { continue }
            if (-not [string]::IsNullOrWhiteSpace($expectedSess) -and [string]$d.SessionId -cne $expectedSess) { continue }
            $docGen = if ($d.PSObject.Properties['Generation'] -and $null -ne $d.Generation) {
                [uint64]$d.Generation
            } elseif ($d.PSObject.Properties['LastGeneration'] -and $null -ne $d.LastGeneration) {
                [uint64]$d.LastGeneration
            } else { [uint64]0 }
            if ($expectedGen -ne 0 -and $docGen -ne 0 -and $docGen -ne $expectedGen) { continue }
            $docs.Add($d)
        } catch {}
    }
    if ($docs.Count -eq 0) { return $null }

    $identities = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $pubInf = ''
    $addedPkg = $false
    $pkgCleanedAll = $true
    $hasPkgRecord = $false
    $certs = @()
    $certCleanedAll = $true
    $hasCertRecord = $false
    foreach ($d in $docs) {
        if ($d.PSObject.Properties['PackageIdentity'] -and -not [string]::IsNullOrWhiteSpace([string]$d.PackageIdentity)) {
            [void]$identities.Add([string]$d.PackageIdentity)
        }
        if ([string]::IsNullOrWhiteSpace($pubInf) -and $d.PSObject.Properties['PublishedInf'] -and -not [string]::IsNullOrWhiteSpace([string]$d.PublishedInf)) {
            $pubInf = [string]$d.PublishedInf
        }
        if ($d.PSObject.Properties['AddedPackage']) {
            $hasPkgRecord = $true
            if ([bool]$d.AddedPackage) {
                $addedPkg = $true
                if (-not ($d.PSObject.Properties['PackageCleaned'] -and [bool]$d.PackageCleaned)) {
                    $pkgCleanedAll = $false
                }
            }
        }
        if ($d.PSObject.Properties['AddedCertificates'] -and $null -ne $d.AddedCertificates) {
            $arr = @($d.AddedCertificates)
            if ($arr.Count -gt 0) {
                $hasCertRecord = $true
                if ($certs.Count -eq 0) { $certs = $arr }
                if (-not ($d.PSObject.Properties['CertificatesCleaned'] -and [bool]$d.CertificatesCleaned)) {
                    $certCleanedAll = $false
                }
            }
        }
    }
    $idArr = @($identities)
    return [pscustomobject]@{
        RecordsFound = $docs.Count
        PublishedInf = $pubInf
        AddedPackage = $addedPkg
        HasAddedPackageRecord = $hasPkgRecord
        PackagePending = ($addedPkg -and -not $pkgCleanedAll)
        PackageIdentity = if ($idArr.Count -eq 1) { [string]$idArr[0] } else { '' }
        IdentityConflict = ($idArr.Count -gt 1)
        AddedCertificates = $certs
        CertificatesPending = ($hasCertRecord -and -not $certCleanedAll)
    }
}

function Test-IsA1SessionRecord(
    $Record,
    [string]$ManifestPath = '',
    [string]$LedgerPath = '',
    [string]$InstanceId = ''
) {
    $docs = [System.Collections.Generic.List[object]]::new()
    if ($null -ne $Record) { $docs.Add($Record) }
    $idxPath = if (-not [string]::IsNullOrWhiteSpace($InstanceId)) {
        Get-CanonicalDeviceIndexPath $InstanceId
    } elseif ($null -ne $Record -and (Test-HasProp $Record 'InstanceId') -and -not [string]::IsNullOrWhiteSpace([string]$Record.InstanceId)) {
        Get-CanonicalDeviceIndexPath ([string]$Record.InstanceId)
    } else { '' }
    foreach ($p in @($ManifestPath, $LedgerPath, $idxPath)) {
        if ([string]::IsNullOrWhiteSpace($p) -or -not (Test-Path -LiteralPath $p -PathType Leaf)) { continue }
        try {
            $d = [IO.File]::ReadAllText($p, [Text.Encoding]::UTF8) | ConvertFrom-Json
            if ($null -ne $d) {
                if ($null -eq $Record -or -not (Test-HasProp $Record 'SessionId') -or [string]$d.SessionId -ceq [string]$Record.SessionId) {
                    $docs.Add($d)
                }
            }
        } catch {}
    }
    foreach ($d in $docs) {
        if ((Test-HasProp $d 'SessionKind') -and [string]$d.SessionKind -ceq 'AcpiA1Probe') { return $true }
        if ((Test-HasProp $d 'PackageIdentity') -and [string]$d.PackageIdentity -like '*marcodropax101acpiprobe.inf*') { return $true }
        if ((Test-HasProp $d 'A1ProbeState') -and $null -ne $d.A1ProbeState) { return $true }
    }
    return $false
}

function Test-A1PreSubmitStatePersisted(
    $WatchdogHandle,
    [string]$ExpectedInstanceId,
    [string]$ExpectedPdoName,
    [int64]$ExpectedArrivalFileTimeUtc,
    [uint64]$ExpectedRequestGeneration = 1,
    [string]$ExpectedPublishedInf = ''
) {
    $expectedSess = if ($null -ne $WatchdogHandle -and (Test-HasProp $WatchdogHandle 'SessionId')) { [string]$WatchdogHandle.SessionId } else { '' }
    $expectedGen = if ($null -ne $WatchdogHandle -and (Test-HasProp $WatchdogHandle 'Generation') -and $null -ne $WatchdogHandle.Generation) { [uint64]$WatchdogHandle.Generation } else { [uint64]0 }
    $recordPaths = [ordered]@{
        Manifest = if ($null -ne $WatchdogHandle -and (Test-HasProp $WatchdogHandle 'ManifestPath')) { [string]$WatchdogHandle.ManifestPath } else { '' }
        Ledger = if ($null -ne $WatchdogHandle -and (Test-HasProp $WatchdogHandle 'ActiveOwnerPath')) { [string]$WatchdogHandle.ActiveOwnerPath } else { '' }
        DeviceIndex = if ($null -ne $WatchdogHandle -and (Test-HasProp $WatchdogHandle 'DeviceIndexPath') -and -not [string]::IsNullOrWhiteSpace([string]$WatchdogHandle.DeviceIndexPath)) {
            [string]$WatchdogHandle.DeviceIndexPath
        } elseif (-not [string]::IsNullOrWhiteSpace($ExpectedInstanceId)) {
            Get-CanonicalDeviceIndexPath $ExpectedInstanceId
        } else { '' }
    }
    $missing = [System.Collections.Generic.List[string]]::new()
    $perRecord = [ordered]@{}
    $validCount = 0
    foreach ($role in @('Manifest', 'Ledger', 'DeviceIndex')) {
        $p = $recordPaths[$role]
        if ([string]::IsNullOrWhiteSpace($p) -or -not (Test-Path -LiteralPath $p -PathType Leaf)) {
            $missing.Add("${role}:MissingFile")
            $perRecord[$role] = [ordered]@{ Present = $false; Valid = $false; Reason = 'MissingFile'; InstanceId = $null; PublishedInf = $null; Stage = $null; IoctlSubmitted = $null; RequestGeneration = $null; TargetInstanceId = $null; TargetPdoName = $null; BoundArrivalFileTimeUtc = $null }
            continue
        }
        $doc = $null
        try { $doc = [IO.File]::ReadAllText($p, [Text.Encoding]::UTF8) | ConvertFrom-Json } catch {
            $missing.Add("${role}:UnreadableJson")
            $perRecord[$role] = [ordered]@{ Present = $true; Valid = $false; Reason = 'UnreadableJson'; InstanceId = $null; PublishedInf = $null; Stage = $null; IoctlSubmitted = $null; RequestGeneration = $null; TargetInstanceId = $null; TargetPdoName = $null; BoundArrivalFileTimeUtc = $null }
            continue
        }
        if ($null -eq $doc) {
            $missing.Add("${role}:EmptyDocument")
            $perRecord[$role] = [ordered]@{ Present = $true; Valid = $false; Reason = 'EmptyDocument'; InstanceId = $null; PublishedInf = $null; Stage = $null; IoctlSubmitted = $null; RequestGeneration = $null; TargetInstanceId = $null; TargetPdoName = $null; BoundArrivalFileTimeUtc = $null }
            continue
        }
        $docSess = if (Test-HasProp $doc 'SessionId') { [string]$doc.SessionId } else { '' }
        $docGen = if ((Test-HasProp $doc 'Generation') -and $null -ne $doc.Generation) { [uint64]$doc.Generation }
                  elseif ((Test-HasProp $doc 'LastGeneration') -and $null -ne $doc.LastGeneration) { [uint64]$doc.LastGeneration } else { [uint64]0 }
        $docKind = if (Test-HasProp $doc 'SessionKind') { [string]$doc.SessionKind } else { '' }
        $hasDocInst = ((Test-HasProp $doc 'InstanceId') -and $null -ne $doc.InstanceId -and -not [string]::IsNullOrWhiteSpace([string]$doc.InstanceId))
        $docInst = if ($hasDocInst) { ([string]$doc.InstanceId).Trim() } else { '' }
        $hasDocPubInf = ((Test-HasProp $doc 'PublishedInf') -and $null -ne $doc.PublishedInf -and -not [string]::IsNullOrWhiteSpace([string]$doc.PublishedInf))
        $docPubInf = if ($hasDocPubInf) { ([string]$doc.PublishedInf).Trim() } else { '' }
        $docStage = if ((Test-HasProp $doc 'Stage') -and $null -ne $doc.Stage) { ([string]$doc.Stage).Trim() } else { '' }
        $docPdo = if ((Test-HasProp $doc 'TargetPdoName') -and $null -ne $doc.TargetPdoName) { ([string]$doc.TargetPdoName).Trim() } else { '' }
        $docFt = $null
        if ((Test-HasProp $doc 'BoundArrivalFileTimeUtc') -and $null -ne $doc.BoundArrivalFileTimeUtc -and "$($doc.BoundArrivalFileTimeUtc)" -ne '') {
            try { $docFt = [int64]$doc.BoundArrivalFileTimeUtc } catch {}
        }
        $st = if ((Test-HasProp $doc 'A1ProbeState') -and $null -ne $doc.A1ProbeState) { $doc.A1ProbeState } else { $null }
        $stSub = if ($null -ne $st -and (Test-HasProp $st 'IoctlSubmitted') -and $null -ne $st.IoctlSubmitted) { [bool]$st.IoctlSubmitted } else { $null }
        $stReqGen = if ($null -ne $st -and (Test-HasProp $st 'RequestGeneration') -and $null -ne $st.RequestGeneration) { [uint64]$st.RequestGeneration } else { [uint64]0 }
        $stSess = if ($null -ne $st -and (Test-HasProp $st 'SessionId')) { [string]$st.SessionId } else { '' }
        $stInst = if ($null -ne $st -and (Test-HasProp $st 'TargetInstanceId')) { [string]$st.TargetInstanceId } else { '' }
        $stPubInf = if ($null -ne $st -and (Test-HasProp $st 'PublishedInf') -and $null -ne $st.PublishedInf) { ([string]$st.PublishedInf).Trim() } else { '' }
        $stPdo = if ($null -ne $st -and (Test-HasProp $st 'TargetPdoName')) { [string]$st.TargetPdoName } else { '' }
        $stFt = $null
        if ($null -ne $st -and (Test-HasProp $st 'BoundArrivalFileTimeUtc') -and $null -ne $st.BoundArrivalFileTimeUtc -and "$($st.BoundArrivalFileTimeUtc)" -ne '') {
            try { $stFt = [int64]$st.BoundArrivalFileTimeUtc } catch {}
        }
        $errs = [System.Collections.Generic.List[string]]::new()
        if ([string]::IsNullOrWhiteSpace($expectedSess) -or $docSess -cne $expectedSess) { $errs.Add('SessionIdMismatch') }
        if ($expectedGen -eq 0 -or $docGen -ne $expectedGen) { $errs.Add('GenerationMismatch') }
        if ($docKind -cne 'AcpiA1Probe') { $errs.Add('SessionKindMismatch') }
        if ($docStage -cne 'DeviceBound') { $errs.Add('StageNotDeviceBound') }
        if (-not $hasDocInst) {
            $errs.Add('MissingInstanceId')
        } elseif (-not [string]::Equals($docInst, $ExpectedInstanceId, [StringComparison]::OrdinalIgnoreCase)) {
            $errs.Add('InstanceIdMismatch')
        }
        if (-not $hasDocPubInf) {
            $errs.Add('MissingPublishedInf')
        } elseif (-not [string]::IsNullOrWhiteSpace($ExpectedPublishedInf) -and
            -not [string]::Equals($docPubInf, $ExpectedPublishedInf, [StringComparison]::OrdinalIgnoreCase)) {
            $errs.Add('PublishedInfMismatch')
        }
        if ([string]::IsNullOrWhiteSpace($docPdo) -or $docPdo -notmatch '\A\\Device\\[^\s]+\z') {
            $errs.Add('MissingTargetPdoName')
        } elseif (-not [string]::Equals($docPdo, $ExpectedPdoName, [StringComparison]::OrdinalIgnoreCase)) {
            $errs.Add('TopPdoMismatch')
        }
        if ($null -eq $docFt -or $docFt -ne $ExpectedArrivalFileTimeUtc) { $errs.Add('TopArrivalMismatch') }
        if ($null -eq $st) {
            $errs.Add('MissingA1ProbeState')
        } else {
            if ($stSess -cne $expectedSess) { $errs.Add('StateSessionIdMismatch') }
            if ($stReqGen -ne $ExpectedRequestGeneration) { $errs.Add('RequestGenerationMismatch') }
            if (-not [string]::Equals($stInst, $ExpectedInstanceId, [StringComparison]::OrdinalIgnoreCase)) { $errs.Add('StateInstanceIdMismatch') }
            if (-not [string]::IsNullOrWhiteSpace($ExpectedPublishedInf) -and (Test-HasProp $st 'PublishedInf') -and
                -not [string]::Equals($stPubInf, $ExpectedPublishedInf, [StringComparison]::OrdinalIgnoreCase)) {
                $errs.Add('StatePublishedInfMismatch')
            }
            if (-not [string]::Equals($stPdo, $ExpectedPdoName, [StringComparison]::OrdinalIgnoreCase)) { $errs.Add('StatePdoMismatch') }
            if ($null -eq $stFt -or $stFt -ne $ExpectedArrivalFileTimeUtc) { $errs.Add('StateArrivalMismatch') }
            if ($stSub -ne $true) { $errs.Add('IoctlSubmittedNotTrue') }
        }
        if ($errs.Count -eq 0) {
            $validCount++
            $perRecord[$role] = [ordered]@{ Present = $true; Valid = $true; Reason = 'Verified'; InstanceId = $docInst; PublishedInf = $docPubInf; Stage = $docStage; IoctlSubmitted = $stSub; RequestGeneration = $stReqGen; TargetInstanceId = $stInst; TargetPdoName = $stPdo; BoundArrivalFileTimeUtc = $stFt }
        } else {
            $reasonStr = ($errs -join '+')
            $missing.Add("${role}:$reasonStr")
            $perRecord[$role] = [ordered]@{ Present = $true; Valid = $false; Reason = $reasonStr; InstanceId = if ($hasDocInst) { $docInst } else { $null }; PublishedInf = if ($hasDocPubInf) { $docPubInf } else { $null }; Stage = $docStage; IoctlSubmitted = $stSub; RequestGeneration = $stReqGen; TargetInstanceId = $stInst; TargetPdoName = $stPdo; BoundArrivalFileTimeUtc = $stFt }
        }
    }
    return [pscustomobject]@{
        Verified = ($missing.Count -eq 0 -and $validCount -eq 3)
        PersistedRecordCount = $validCount
        MissingItems = $missing.ToArray()
        PerRecord = $perRecord
    }
}

function Test-A1IdentityQueryInFlightPersisted(
    $WatchdogHandle,
    [string]$ExpectedInstanceId,
    [string]$ExpectedPdoName,
    [int64]$ExpectedArrivalFileTimeUtc,
    [int]$ExpectedQuerySequence,
    [string]$ExpectedPublishedInf = '',
    [bool]$ExpectedIoctlSubmitted = $false
) {
    $expectedSess = if ($null -ne $WatchdogHandle -and (Test-HasProp $WatchdogHandle 'SessionId')) { [string]$WatchdogHandle.SessionId } else { '' }
    $expectedGen = if ($null -ne $WatchdogHandle -and (Test-HasProp $WatchdogHandle 'Generation') -and $null -ne $WatchdogHandle.Generation) { [uint64]$WatchdogHandle.Generation } else { [uint64]0 }
    $recordPaths = [ordered]@{
        Manifest = if ($null -ne $WatchdogHandle -and (Test-HasProp $WatchdogHandle 'ManifestPath')) { [string]$WatchdogHandle.ManifestPath } else { '' }
        Ledger = if ($null -ne $WatchdogHandle -and (Test-HasProp $WatchdogHandle 'ActiveOwnerPath')) { [string]$WatchdogHandle.ActiveOwnerPath } else { '' }
        DeviceIndex = if ($null -ne $WatchdogHandle -and (Test-HasProp $WatchdogHandle 'DeviceIndexPath') -and -not [string]::IsNullOrWhiteSpace([string]$WatchdogHandle.DeviceIndexPath)) {
            [string]$WatchdogHandle.DeviceIndexPath
        } elseif (-not [string]::IsNullOrWhiteSpace($ExpectedInstanceId)) {
            Get-CanonicalDeviceIndexPath $ExpectedInstanceId
        } else { '' }
    }
    $missing = [System.Collections.Generic.List[string]]::new()
    $perRecord = [ordered]@{}
    $validCount = 0
    foreach ($role in @('Manifest', 'Ledger', 'DeviceIndex')) {
        $p = $recordPaths[$role]
        if ([string]::IsNullOrWhiteSpace($p) -or -not (Test-Path -LiteralPath $p -PathType Leaf)) {
            $missing.Add("${role}:MissingFile")
            $perRecord[$role] = [ordered]@{ Present = $false; Valid = $false; Reason = 'MissingFile' }
            continue
        }
        $doc = $null
        try { $doc = [IO.File]::ReadAllText($p, [Text.Encoding]::UTF8) | ConvertFrom-Json } catch {
            $missing.Add("${role}:UnreadableJson")
            $perRecord[$role] = [ordered]@{ Present = $true; Valid = $false; Reason = 'UnreadableJson' }
            continue
        }
        if ($null -eq $doc) {
            $missing.Add("${role}:EmptyDocument")
            $perRecord[$role] = [ordered]@{ Present = $true; Valid = $false; Reason = 'EmptyDocument' }
            continue
        }
        $docSess = if (Test-HasProp $doc 'SessionId') { [string]$doc.SessionId } else { '' }
        $docGen = if ((Test-HasProp $doc 'Generation') -and $null -ne $doc.Generation) { [uint64]$doc.Generation }
                  elseif ((Test-HasProp $doc 'LastGeneration') -and $null -ne $doc.LastGeneration) { [uint64]$doc.LastGeneration } else { [uint64]0 }
        $docKind = if (Test-HasProp $doc 'SessionKind') { [string]$doc.SessionKind } else { '' }
        $docInst = if ((Test-HasProp $doc 'InstanceId') -and $null -ne $doc.InstanceId) { ([string]$doc.InstanceId).Trim() } else { '' }
        $docPubInf = if ((Test-HasProp $doc 'PublishedInf') -and $null -ne $doc.PublishedInf) { ([string]$doc.PublishedInf).Trim() } else { '' }
        $docStage = if ((Test-HasProp $doc 'Stage') -and $null -ne $doc.Stage) { ([string]$doc.Stage).Trim() } else { '' }
        $docPdo = if ((Test-HasProp $doc 'TargetPdoName') -and $null -ne $doc.TargetPdoName) { ([string]$doc.TargetPdoName).Trim() } else { '' }
        $docFt = $null
        if ((Test-HasProp $doc 'BoundArrivalFileTimeUtc') -and $null -ne $doc.BoundArrivalFileTimeUtc -and "$($doc.BoundArrivalFileTimeUtc)" -ne '') {
            try { $docFt = [int64]$doc.BoundArrivalFileTimeUtc } catch {}
        }
        $st = if ((Test-HasProp $doc 'A1ProbeState') -and $null -ne $doc.A1ProbeState) { $doc.A1ProbeState } else { $null }
        $errs = [System.Collections.Generic.List[string]]::new()
        if ([string]::IsNullOrWhiteSpace($expectedSess) -or $docSess -cne $expectedSess) { $errs.Add('SessionIdMismatch') }
        if ($expectedGen -eq 0 -or $docGen -ne $expectedGen) { $errs.Add('GenerationMismatch') }
        if ($docKind -cne 'AcpiA1Probe') { $errs.Add('SessionKindMismatch') }
        if ($docStage -cne 'DeviceBound') { $errs.Add('StageNotDeviceBound') }
        if ([string]::IsNullOrWhiteSpace($docInst)) { $errs.Add('MissingInstanceId') }
        elseif (-not [string]::Equals($docInst, $ExpectedInstanceId, [StringComparison]::OrdinalIgnoreCase)) { $errs.Add('InstanceIdMismatch') }
        if ([string]::IsNullOrWhiteSpace($docPubInf)) { $errs.Add('MissingPublishedInf') }
        elseif (-not [string]::IsNullOrWhiteSpace($ExpectedPublishedInf) -and -not [string]::Equals($docPubInf, $ExpectedPublishedInf, [StringComparison]::OrdinalIgnoreCase)) { $errs.Add('PublishedInfMismatch') }
        if ([string]::IsNullOrWhiteSpace($docPdo) -or $docPdo -notmatch '\A\\Device\\[^\s]+\z') { $errs.Add('MissingTargetPdoName') }
        elseif (-not [string]::Equals($docPdo, $ExpectedPdoName, [StringComparison]::OrdinalIgnoreCase)) { $errs.Add('TopPdoMismatch') }
        if ($null -eq $docFt -or $docFt -ne $ExpectedArrivalFileTimeUtc) { $errs.Add('TopArrivalMismatch') }
        $stSeq = 0; $stInFl = 0; $stCompSeq = 0; $stUnk = $false; $stComp = $false; $stSubQ = $false; $stIoctlSub = $false
        if ($null -eq $st) {
            $errs.Add('MissingA1ProbeState')
        } else {
            $stSubQ = ((Test-HasProp $st 'IdentityQuerySubmitted') -and [bool]$st.IdentityQuerySubmitted)
            $stComp = ((Test-HasProp $st 'IdentityQueryCompleted') -and [bool]$st.IdentityQueryCompleted)
            $stUnk = ((Test-HasProp $st 'IdentityQueryUnknownInFlight') -and [bool]$st.IdentityQueryUnknownInFlight)
            $stSeq = if ((Test-HasProp $st 'IdentityQuerySequence') -and $null -ne $st.IdentityQuerySequence) { [int]$st.IdentityQuerySequence } else { 0 }
            $stInFl = if ((Test-HasProp $st 'IdentityQueryInFlightSequence') -and $null -ne $st.IdentityQueryInFlightSequence) { [int]$st.IdentityQueryInFlightSequence } else { 0 }
            $stCompSeq = if ((Test-HasProp $st 'IdentityQueryCompletedSequence') -and $null -ne $st.IdentityQueryCompletedSequence) { [int]$st.IdentityQueryCompletedSequence } else { 0 }
            $stIoctlSub = ((Test-HasProp $st 'IoctlSubmitted') -and [bool]$st.IoctlSubmitted)
            $stVerdict = if ((Test-HasProp $st 'TargetOwnershipVerdict') -and $null -ne $st.TargetOwnershipVerdict) { [string]$st.TargetOwnershipVerdict } else { '' }
            $stPendKind = if ((Test-HasProp $st 'PendingVerdictOperationKind') -and $null -ne $st.PendingVerdictOperationKind) { [string]$st.PendingVerdictOperationKind } else { '' }
            $stPendSeq = if ((Test-HasProp $st 'PendingVerdictOperationSequence') -and $null -ne $st.PendingVerdictOperationSequence) { [int]$st.PendingVerdictOperationSequence } else { 0 }
            if (-not $stSubQ) { $errs.Add('IdentityQuerySubmittedNotTrue') }
            if ($stSeq -ne $ExpectedQuerySequence) { $errs.Add("IdentityQuerySequenceMismatch($stSeq!=$ExpectedQuerySequence)") }
            if ($stInFl -ne $ExpectedQuerySequence) { $errs.Add("IdentityQueryInFlightSequenceMismatch($stInFl!=$ExpectedQuerySequence)") }
            if ($stCompSeq -ge $ExpectedQuerySequence) { $errs.Add("IdentityQueryCompletedSequenceNotLess($stCompSeq>=$ExpectedQuerySequence)") }
            if ($stComp) { $errs.Add('IdentityQueryCompletedNotFalse') }
            if (-not $stUnk) { $errs.Add('IdentityQueryUnknownInFlightNotTrue') }
            if ($stVerdict -cne 'PendingVerdict') { $errs.Add("TargetOwnershipVerdictNotPending($stVerdict)") }
            if ($stPendKind -cne 'IdentityQuery') { $errs.Add("PendingVerdictOperationKindMismatch($stPendKind)") }
            if ($stPendSeq -ne $ExpectedQuerySequence) { $errs.Add("PendingVerdictOperationSequenceMismatch($stPendSeq!=$ExpectedQuerySequence)") }
            if ($ExpectedIoctlSubmitted -and (-not $stIoctlSub)) { $errs.Add('IoctlSubmittedNotTrue') }
        }
        if ($errs.Count -eq 0) {
            $validCount++
            $perRecord[$role] = [ordered]@{ Present = $true; Valid = $true; Reason = 'Verified'; IdentityQuerySequence = $stSeq; IdentityQueryInFlightSequence = $stInFl; IdentityQueryCompletedSequence = $stCompSeq; IdentityQueryUnknownInFlight = $stUnk; IoctlSubmitted = $stIoctlSub; TargetOwnershipVerdict = $stVerdict; PendingVerdictOperationKind = $stPendKind; PendingVerdictOperationSequence = $stPendSeq }
        } else {
            $reasonStr = ($errs -join '+')
            $missing.Add("${role}:$reasonStr")
            $perRecord[$role] = [ordered]@{ Present = $true; Valid = $false; Reason = $reasonStr; IdentityQuerySequence = $stSeq; IdentityQueryInFlightSequence = $stInFl; IdentityQueryCompletedSequence = $stCompSeq; IdentityQueryUnknownInFlight = $stUnk; IoctlSubmitted = $stIoctlSub; TargetOwnershipVerdict = $stVerdict; PendingVerdictOperationKind = $stPendKind; PendingVerdictOperationSequence = $stPendSeq }
        }
    }
    return [pscustomobject]@{
        Verified = ($missing.Count -eq 0 -and $validCount -eq 3)
        ExpectedQuerySequence = $ExpectedQuerySequence
        PersistedRecordCount = $validCount
        MissingItems = $missing.ToArray()
        PerRecord = $perRecord
    }
}

function Test-A1WrddPreTransportStatePersisted(
    $WatchdogHandle,
    [string]$ExpectedInstanceId,
    [string]$ExpectedPdoName,
    [int64]$ExpectedArrivalFileTimeUtc,
    [string]$ExpectedPublishedInf = '',
    [int]$ExpectedCompletedQuerySequence = 0
) {
    $expectedSess = if ($null -ne $WatchdogHandle -and (Test-HasProp $WatchdogHandle 'SessionId')) { [string]$WatchdogHandle.SessionId } else { '' }
    $expectedGen = if ($null -ne $WatchdogHandle -and (Test-HasProp $WatchdogHandle 'Generation') -and $null -ne $WatchdogHandle.Generation) { [uint64]$WatchdogHandle.Generation } else { [uint64]0 }
    $recordPaths = [ordered]@{
        Manifest = if ($null -ne $WatchdogHandle -and (Test-HasProp $WatchdogHandle 'ManifestPath')) { [string]$WatchdogHandle.ManifestPath } else { '' }
        Ledger = if ($null -ne $WatchdogHandle -and (Test-HasProp $WatchdogHandle 'ActiveOwnerPath')) { [string]$WatchdogHandle.ActiveOwnerPath } else { '' }
        DeviceIndex = if ($null -ne $WatchdogHandle -and (Test-HasProp $WatchdogHandle 'DeviceIndexPath') -and -not [string]::IsNullOrWhiteSpace([string]$WatchdogHandle.DeviceIndexPath)) {
            [string]$WatchdogHandle.DeviceIndexPath
        } elseif (-not [string]::IsNullOrWhiteSpace($ExpectedInstanceId)) {
            Get-CanonicalDeviceIndexPath $ExpectedInstanceId
        } else { '' }
    }
    $missing = [System.Collections.Generic.List[string]]::new()
    $perRecord = [ordered]@{}
    $validCount = 0
    foreach ($role in @('Manifest', 'Ledger', 'DeviceIndex')) {
        $p = $recordPaths[$role]
        if ([string]::IsNullOrWhiteSpace($p) -or -not (Test-Path -LiteralPath $p -PathType Leaf)) {
            $missing.Add("${role}:MissingFile")
            $perRecord[$role] = [ordered]@{ Present = $false; Valid = $false; Reason = 'MissingFile' }
            continue
        }
        $doc = $null
        try { $doc = [IO.File]::ReadAllText($p, [Text.Encoding]::UTF8) | ConvertFrom-Json } catch {
            $missing.Add("${role}:UnreadableJson")
            $perRecord[$role] = [ordered]@{ Present = $true; Valid = $false; Reason = 'UnreadableJson' }
            continue
        }
        if ($null -eq $doc) {
            $missing.Add("${role}:EmptyDocument")
            $perRecord[$role] = [ordered]@{ Present = $true; Valid = $false; Reason = 'EmptyDocument' }
            continue
        }
        $docSess = if (Test-HasProp $doc 'SessionId') { [string]$doc.SessionId } else { '' }
        $docGen = if ((Test-HasProp $doc 'Generation') -and $null -ne $doc.Generation) { [uint64]$doc.Generation }
                  elseif ((Test-HasProp $doc 'LastGeneration') -and $null -ne $doc.LastGeneration) { [uint64]$doc.LastGeneration } else { [uint64]0 }
        $docKind = if (Test-HasProp $doc 'SessionKind') { [string]$doc.SessionKind } else { '' }
        $docInst = if ((Test-HasProp $doc 'InstanceId') -and $null -ne $doc.InstanceId) { ([string]$doc.InstanceId).Trim() } else { '' }
        $docPubInf = if ((Test-HasProp $doc 'PublishedInf') -and $null -ne $doc.PublishedInf) { ([string]$doc.PublishedInf).Trim() } else { '' }
        $docStage = if ((Test-HasProp $doc 'Stage') -and $null -ne $doc.Stage) { ([string]$doc.Stage).Trim() } else { '' }
        $docPdo = if ((Test-HasProp $doc 'TargetPdoName') -and $null -ne $doc.TargetPdoName) { ([string]$doc.TargetPdoName).Trim() } else { '' }
        $docFt = $null
        if ((Test-HasProp $doc 'BoundArrivalFileTimeUtc') -and $null -ne $doc.BoundArrivalFileTimeUtc -and "$($doc.BoundArrivalFileTimeUtc)" -ne '') {
            try { $docFt = [int64]$doc.BoundArrivalFileTimeUtc } catch {}
        }
        $st = if ((Test-HasProp $doc 'A1ProbeState') -and $null -ne $doc.A1ProbeState) { $doc.A1ProbeState } else { $null }
        $errs = [System.Collections.Generic.List[string]]::new()
        if ([string]::IsNullOrWhiteSpace($expectedSess) -or $docSess -cne $expectedSess) { $errs.Add('SessionIdMismatch') }
        if ($expectedGen -eq 0 -or $docGen -ne $expectedGen) { $errs.Add('GenerationMismatch') }
        if ($docKind -cne 'AcpiA1Probe') { $errs.Add('SessionKindMismatch') }
        if ($docStage -cne 'DeviceBound') { $errs.Add('StageNotDeviceBound') }
        if (-not [string]::Equals($docInst, $ExpectedInstanceId, [StringComparison]::OrdinalIgnoreCase)) { $errs.Add('InstanceIdMismatch') }
        if (-not [string]::IsNullOrWhiteSpace($ExpectedPublishedInf) -and -not [string]::Equals($docPubInf, $ExpectedPublishedInf, [StringComparison]::OrdinalIgnoreCase)) { $errs.Add('PublishedInfMismatch') }
        if (-not [string]::Equals($docPdo, $ExpectedPdoName, [StringComparison]::OrdinalIgnoreCase)) { $errs.Add('TopPdoMismatch') }
        if ($null -eq $docFt -or $docFt -ne $ExpectedArrivalFileTimeUtc) { $errs.Add('TopArrivalMismatch') }
        $stUpper = ''; $stLower = ''; $stVerdict = ''; $stPendKind = ''; $stPendSeq = 0; $stCompSeq = 0; $stInFl = 0; $stQVerd = ''
        if ($null -eq $st) {
            $errs.Add('MissingA1ProbeState')
        } else {
            if (-not ((Test-HasProp $st 'IoctlSubmitted') -and [bool]$st.IoctlSubmitted)) { $errs.Add('IoctlSubmittedNotTrue') }
            $stUpper = if (Test-HasProp $st 'WrddUpperDispatchState') { [string]$st.WrddUpperDispatchState } else { '' }
            $stLower = if (Test-HasProp $st 'WrddLowerDispatchState') { [string]$st.WrddLowerDispatchState } else { '' }
            $stVerdict = if (Test-HasProp $st 'TargetOwnershipVerdict') { [string]$st.TargetOwnershipVerdict } else { '' }
            $stPendKind = if (Test-HasProp $st 'PendingVerdictOperationKind') { [string]$st.PendingVerdictOperationKind } else { '' }
            $stPendSeq = if ((Test-HasProp $st 'PendingVerdictOperationSequence') -and $null -ne $st.PendingVerdictOperationSequence) { [int]$st.PendingVerdictOperationSequence } else { 0 }
            $stCompSeq = if ((Test-HasProp $st 'IdentityQueryCompletedSequence') -and $null -ne $st.IdentityQueryCompletedSequence) { [int]$st.IdentityQueryCompletedSequence } else { 0 }
            $stInFl = if ((Test-HasProp $st 'IdentityQueryInFlightSequence') -and $null -ne $st.IdentityQueryInFlightSequence) { [int]$st.IdentityQueryInFlightSequence } else { 0 }
            $stQVerd = if (Test-HasProp $st 'IdentityQueryVerdict') { [string]$st.IdentityQueryVerdict } else { '' }
            if ($stUpper -cne 'PreTransportCommittedUpperEntryUnconfirmed') { $errs.Add("WrddUpperDispatchStateMismatch($stUpper)") }
            if ((Test-HasProp $st 'WrddUpperTransportEntryObserved') -and [bool]$st.WrddUpperTransportEntryObserved) { $errs.Add('WrddUpperTransportEntryObservedNotFalse') }
            if ($stLower -cne 'UnknownPendingDriverReply') { $errs.Add("WrddLowerDispatchStateMismatch($stLower)") }
            if ($stVerdict -cne 'PendingVerdict') { $errs.Add("TargetOwnershipVerdictNotPending($stVerdict)") }
            if ($stPendKind -cne 'WrddEval') { $errs.Add("PendingVerdictOperationKindMismatch($stPendKind)") }
            if ($stPendSeq -ne 1) { $errs.Add("PendingVerdictOperationSequenceMismatch($stPendSeq)") }
            if ($ExpectedCompletedQuerySequence -gt 0) {
                if ($stCompSeq -ne $ExpectedCompletedQuerySequence) { $errs.Add("IdentityQueryCompletedSequenceMismatch($stCompSeq!=$ExpectedCompletedQuerySequence)") }
                if ($stInFl -ne 0) { $errs.Add("IdentityQueryInFlightNotZero($stInFl)") }
                if ($stQVerd -cne 'VerifiedSameTarget') { $errs.Add("IdentityQueryVerdictNotVerified($stQVerd)") }
            }
        }
        if ($errs.Count -eq 0) {
            $validCount++
            $perRecord[$role] = [ordered]@{ Present = $true; Valid = $true; Reason = 'Verified'; WrddUpperDispatchState = $stUpper; WrddLowerDispatchState = $stLower; TargetOwnershipVerdict = $stVerdict; PendingVerdictOperationKind = $stPendKind; PendingVerdictOperationSequence = $stPendSeq; IdentityQueryCompletedSequence = $stCompSeq; IdentityQueryInFlightSequence = $stInFl; IdentityQueryVerdict = $stQVerd }
        } else {
            $reasonStr = ($errs -join '+')
            $missing.Add("${role}:$reasonStr")
            $perRecord[$role] = [ordered]@{ Present = $true; Valid = $false; Reason = $reasonStr; WrddUpperDispatchState = $stUpper; WrddLowerDispatchState = $stLower; TargetOwnershipVerdict = $stVerdict; PendingVerdictOperationKind = $stPendKind; PendingVerdictOperationSequence = $stPendSeq; IdentityQueryCompletedSequence = $stCompSeq; IdentityQueryInFlightSequence = $stInFl; IdentityQueryVerdict = $stQVerd }
        }
    }
    return [pscustomobject]@{
        Verified = ($missing.Count -eq 0 -and $validCount -eq 3)
        PersistedRecordCount = $validCount
        MissingItems = $missing.ToArray()
        PerRecord = $perRecord
    }
}

function Test-A1LivePnpReadPendingPersisted(
    $WatchdogHandle,
    [string]$ExpectedInstanceId,
    [string]$ExpectedPdoName,
    [int64]$ExpectedArrivalFileTimeUtc,
    [int]$ExpectedPnpSequence,
    [string]$ExpectedPhase,
    [string]$ExpectedPublishedInf = '',
    [bool]$ExpectedIoctlSubmitted = $false
) {
    $expectedSess = if ($null -ne $WatchdogHandle -and (Test-HasProp $WatchdogHandle 'SessionId')) { [string]$WatchdogHandle.SessionId } else { '' }
    $expectedGen = if ($null -ne $WatchdogHandle -and (Test-HasProp $WatchdogHandle 'Generation') -and $null -ne $WatchdogHandle.Generation) { [uint64]$WatchdogHandle.Generation } else { [uint64]0 }
    $recordPaths = [ordered]@{
        Manifest = if ($null -ne $WatchdogHandle -and (Test-HasProp $WatchdogHandle 'ManifestPath')) { [string]$WatchdogHandle.ManifestPath } else { '' }
        Ledger = if ($null -ne $WatchdogHandle -and (Test-HasProp $WatchdogHandle 'ActiveOwnerPath')) { [string]$WatchdogHandle.ActiveOwnerPath } else { '' }
        DeviceIndex = if ($null -ne $WatchdogHandle -and (Test-HasProp $WatchdogHandle 'DeviceIndexPath') -and -not [string]::IsNullOrWhiteSpace([string]$WatchdogHandle.DeviceIndexPath)) {
            [string]$WatchdogHandle.DeviceIndexPath
        } elseif (-not [string]::IsNullOrWhiteSpace($ExpectedInstanceId)) {
            Get-CanonicalDeviceIndexPath $ExpectedInstanceId
        } else { '' }
    }
    $missing = [System.Collections.Generic.List[string]]::new()
    $perRecord = [ordered]@{}
    $validCount = 0
    foreach ($role in @('Manifest', 'Ledger', 'DeviceIndex')) {
        $p = $recordPaths[$role]
        if ([string]::IsNullOrWhiteSpace($p) -or -not (Test-Path -LiteralPath $p -PathType Leaf)) {
            $missing.Add("${role}:MissingFile")
            $perRecord[$role] = [ordered]@{ Present = $false; Valid = $false; Reason = 'MissingFile' }
            continue
        }
        $doc = $null
        try { $doc = [IO.File]::ReadAllText($p, [Text.Encoding]::UTF8) | ConvertFrom-Json } catch {
            $missing.Add("${role}:UnreadableJson")
            $perRecord[$role] = [ordered]@{ Present = $true; Valid = $false; Reason = 'UnreadableJson' }
            continue
        }
        if ($null -eq $doc) {
            $missing.Add("${role}:EmptyDocument")
            $perRecord[$role] = [ordered]@{ Present = $true; Valid = $false; Reason = 'EmptyDocument' }
            continue
        }
        $docSess = if (Test-HasProp $doc 'SessionId') { [string]$doc.SessionId } else { '' }
        $docGen = if ((Test-HasProp $doc 'Generation') -and $null -ne $doc.Generation) { [uint64]$doc.Generation }
                  elseif ((Test-HasProp $doc 'LastGeneration') -and $null -ne $doc.LastGeneration) { [uint64]$doc.LastGeneration } else { [uint64]0 }
        $docKind = if (Test-HasProp $doc 'SessionKind') { [string]$doc.SessionKind } else { '' }
        $docInst = if ((Test-HasProp $doc 'InstanceId') -and $null -ne $doc.InstanceId) { ([string]$doc.InstanceId).Trim() } else { '' }
        $docPubInf = if ((Test-HasProp $doc 'PublishedInf') -and $null -ne $doc.PublishedInf) { ([string]$doc.PublishedInf).Trim() } else { '' }
        $docStage = if ((Test-HasProp $doc 'Stage') -and $null -ne $doc.Stage) { ([string]$doc.Stage).Trim() } else { '' }
        $docPdo = if ((Test-HasProp $doc 'TargetPdoName') -and $null -ne $doc.TargetPdoName) { ([string]$doc.TargetPdoName).Trim() } else { '' }
        $docFt = $null
        if ((Test-HasProp $doc 'BoundArrivalFileTimeUtc') -and $null -ne $doc.BoundArrivalFileTimeUtc -and "$($doc.BoundArrivalFileTimeUtc)" -ne '') {
            try { $docFt = [int64]$doc.BoundArrivalFileTimeUtc } catch {}
        }
        $st = if ((Test-HasProp $doc 'A1ProbeState') -and $null -ne $doc.A1ProbeState) { $doc.A1ProbeState } else { $null }
        $errs = [System.Collections.Generic.List[string]]::new()
        if ([string]::IsNullOrWhiteSpace($expectedSess) -or $docSess -cne $expectedSess) { $errs.Add('SessionIdMismatch') }
        if ($expectedGen -eq 0 -or $docGen -ne $expectedGen) { $errs.Add('GenerationMismatch') }
        if ($docKind -cne 'AcpiA1Probe') { $errs.Add('SessionKindMismatch') }
        if ($docStage -cne 'DeviceBound') { $errs.Add('StageNotDeviceBound') }
        if (-not [string]::Equals($docInst, $ExpectedInstanceId, [StringComparison]::OrdinalIgnoreCase)) { $errs.Add('InstanceIdMismatch') }
        if (-not [string]::IsNullOrWhiteSpace($ExpectedPublishedInf) -and -not [string]::Equals($docPubInf, $ExpectedPublishedInf, [StringComparison]::OrdinalIgnoreCase)) { $errs.Add('PublishedInfMismatch') }
        if (-not [string]::Equals($docPdo, $ExpectedPdoName, [StringComparison]::OrdinalIgnoreCase)) { $errs.Add('TopPdoMismatch') }
        if ($null -eq $docFt -or $docFt -ne $ExpectedArrivalFileTimeUtc) { $errs.Add('TopArrivalMismatch') }
        $stVerdict = ''; $stPendKind = ''; $stPendSeq = 0; $stPendPhase = ''; $stPnpSeq = 0; $stPnpPhase = ''; $stSub = $false
        if ($null -eq $st) {
            $errs.Add('MissingA1ProbeState')
        } else {
            $stSub = ((Test-HasProp $st 'IoctlSubmitted') -and [bool]$st.IoctlSubmitted)
            if ($stSub -ne $ExpectedIoctlSubmitted) { $errs.Add("IoctlSubmittedMismatch($stSub!=$ExpectedIoctlSubmitted)") }
            $stVerdict = if (Test-HasProp $st 'TargetOwnershipVerdict') { [string]$st.TargetOwnershipVerdict } else { '' }
            $stPendKind = if (Test-HasProp $st 'PendingVerdictOperationKind') { [string]$st.PendingVerdictOperationKind } else { '' }
            $stPendSeq = if ((Test-HasProp $st 'PendingVerdictOperationSequence') -and $null -ne $st.PendingVerdictOperationSequence) { [int]$st.PendingVerdictOperationSequence } else { 0 }
            $stPendPhase = if ((Test-HasProp $st 'PendingVerdictOperationPhase') -and $null -ne $st.PendingVerdictOperationPhase) { [string]$st.PendingVerdictOperationPhase } else { '' }
            $stPnpSeq = if ((Test-HasProp $st 'LivePnpReadSequence') -and $null -ne $st.LivePnpReadSequence) { [int]$st.LivePnpReadSequence } else { 0 }
            $stPnpPhase = if ((Test-HasProp $st 'LivePnpReadPhase') -and $null -ne $st.LivePnpReadPhase) { [string]$st.LivePnpReadPhase } else { '' }
            if ($stVerdict -cne 'PendingVerdict') { $errs.Add("TargetOwnershipVerdictNotPending($stVerdict)") }
            if ($stPendKind -cne 'LivePnpRead') { $errs.Add("PendingVerdictOperationKindMismatch($stPendKind)") }
            if ($stPendSeq -ne $ExpectedPnpSequence) { $errs.Add("PendingVerdictOperationSequenceMismatch($stPendSeq!=$ExpectedPnpSequence)") }
            if ($stPendPhase -cne $ExpectedPhase) { $errs.Add("PendingVerdictOperationPhaseMismatch($stPendPhase!=$ExpectedPhase)") }
            if ($stPnpSeq -ne $ExpectedPnpSequence) { $errs.Add("LivePnpReadSequenceMismatch($stPnpSeq!=$ExpectedPnpSequence)") }
            if ($stPnpPhase -cne $ExpectedPhase) { $errs.Add("LivePnpReadPhaseMismatch($stPnpPhase!=$ExpectedPhase)") }
        }
        if ($errs.Count -eq 0) {
            $validCount++
            $perRecord[$role] = [ordered]@{ Present = $true; Valid = $true; Reason = 'Verified'; TargetOwnershipVerdict = $stVerdict; PendingVerdictOperationKind = $stPendKind; PendingVerdictOperationSequence = $stPendSeq; PendingVerdictOperationPhase = $stPendPhase; LivePnpReadSequence = $stPnpSeq; LivePnpReadPhase = $stPnpPhase; IoctlSubmitted = $stSub }
        } else {
            $reasonStr = ($errs -join '+')
            $missing.Add("${role}:$reasonStr")
            $perRecord[$role] = [ordered]@{ Present = $true; Valid = $false; Reason = $reasonStr; TargetOwnershipVerdict = $stVerdict; PendingVerdictOperationKind = $stPendKind; PendingVerdictOperationSequence = $stPendSeq; PendingVerdictOperationPhase = $stPendPhase; LivePnpReadSequence = $stPnpSeq; LivePnpReadPhase = $stPnpPhase; IoctlSubmitted = $stSub }
        }
    }
    return [pscustomobject]@{
        Verified = ($missing.Count -eq 0 -and $validCount -eq 3)
        PersistedRecordCount = $validCount
        MissingItems = $missing.ToArray()
        PerRecord = $perRecord
    }
}

function Initialize-A1ReadOnlyDrainInspector {
    if ('MarcoDrop.A1ReadOnlyDrainInspector' -as [type]) { return }
    Add-Type -TypeDefinition @"
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace MarcoDrop {
    public sealed class A1InterfaceQueryResult {
        public string Status;
        public int ConfigRet;
        public int InterfaceCount;
        public string[] Paths;
        public string Error;
    }

    public sealed class A1WudfHostProcessModules {
        public int Pid;
        public bool Readable;
        public int ModuleCount;
        public string[] Modules;
        public int Win32Error;
        public string Error;
    }

    public sealed class A1WudfHostEnumerationSnapshot {
        public bool QuerySucceeded;
        public string Error;
        public A1WudfHostProcessModules[] Processes;
    }

    public static class A1ReadOnlyDrainInspector {
        private static readonly Guid A1InterfaceGuid = new Guid("7d31e0c4-54b7-43b8-9f1e-2c62b9a1a101");
        private const int CR_SUCCESS = 0;
        private const int CR_BUFFER_SMALL = 26;
        private const uint TH32CS_SNAPMODULE = 0x00000008u;
        private const uint TH32CS_SNAPMODULE32 = 0x00000010u;
        private const int ERROR_NO_MORE_FILES = 18;
        private const int ERROR_BAD_LENGTH = 24;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct MODULEENTRY32W {
            public uint dwSize;
            public uint th32ModuleID;
            public uint th32ProcessID;
            public uint GlblcntUsage;
            public uint ProccntUsage;
            public IntPtr modBaseAddr;
            public uint modBaseSize;
            public IntPtr hModule;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
            public string szModule;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string szExePath;
        }

        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
        private static extern int CM_Get_Device_Interface_List_SizeW(out uint len, ref Guid cls, string deviceInstanceId, uint flags);

        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
        private static extern int CM_Get_Device_Interface_ListW(ref Guid cls, string deviceInstanceId, char[] buf, uint len, uint flags);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool Module32FirstW(IntPtr hSnapshot, ref MODULEENTRY32W lpme);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool Module32NextW(IntPtr hSnapshot, ref MODULEENTRY32W lpme);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        public static A1InterfaceQueryResult QueryInterfaceForInstance(string deviceInstanceId) {
            if (string.IsNullOrWhiteSpace(deviceInstanceId)) {
                return new A1InterfaceQueryResult {
                    Status = "QueryFailed",
                    ConfigRet = -1,
                    InterfaceCount = -1,
                    Paths = new string[0],
                    Error = "EmptyDeviceInstanceId"
                };
            }
            for (int attempt = 0; attempt < 3; attempt++) {
                Guid g = A1InterfaceGuid;
                uint len = 0;
                int crSize = CM_Get_Device_Interface_List_SizeW(out len, ref g, deviceInstanceId, 0u);
                if (crSize != CR_SUCCESS) {
                    return new A1InterfaceQueryResult {
                        Status = "QueryFailed",
                        ConfigRet = crSize,
                        InterfaceCount = -1,
                        Paths = new string[0],
                        Error = "CM_Get_Device_Interface_List_SizeW failed with CONFIGRET=" + crSize
                    };
                }
                if (len <= 1u) {
                    return new A1InterfaceQueryResult {
                        Status = "Absent",
                        ConfigRet = CR_SUCCESS,
                        InterfaceCount = 0,
                        Paths = new string[0],
                        Error = null
                    };
                }
                char[] buf = new char[len];
                g = A1InterfaceGuid;
                int crList = CM_Get_Device_Interface_ListW(ref g, deviceInstanceId, buf, len, 0u);
                if (crList == CR_BUFFER_SMALL && attempt < 2) {
                    continue;
                }
                if (crList != CR_SUCCESS) {
                    return new A1InterfaceQueryResult {
                        Status = "QueryFailed",
                        ConfigRet = crList,
                        InterfaceCount = -1,
                        Paths = new string[0],
                        Error = "CM_Get_Device_Interface_ListW failed with CONFIGRET=" + crList
                    };
                }
                var paths = new List<string>();
                int start = 0;
                while (start < buf.Length) {
                    int end = Array.IndexOf(buf, '\0', start);
                    if (end < 0) end = buf.Length;
                    if (end == start) break;
                    string item = new string(buf, start, end - start);
                    if (!string.IsNullOrWhiteSpace(item)) paths.Add(item);
                    start = end + 1;
                }
                string st = paths.Count == 0 ? "Absent" : (paths.Count == 1 ? "PresentSingle" : "PresentMultiple");
                return new A1InterfaceQueryResult {
                    Status = st,
                    ConfigRet = CR_SUCCESS,
                    InterfaceCount = paths.Count,
                    Paths = paths.ToArray(),
                    Error = null
                };
            }
            return new A1InterfaceQueryResult {
                Status = "QueryFailed",
                ConfigRet = CR_BUFFER_SMALL,
                InterfaceCount = -1,
                Paths = new string[0],
                Error = "CM_Get_Device_Interface_ListW buffer changed repeatedly"
            };
        }

        public static A1WudfHostProcessModules EnumerateModulesForPid(int pid) {
            IntPtr invalid = new IntPtr(-1);
            IntPtr snap = invalid;
            int lastErr = 0;
            for (int attempt = 0; attempt < 3; attempt++) {
                snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, (uint)pid);
                if (snap != invalid && snap != IntPtr.Zero) break;
                lastErr = Marshal.GetLastWin32Error();
                if (lastErr != ERROR_BAD_LENGTH) break;
            }
            if (snap == invalid || snap == IntPtr.Zero) {
                return new A1WudfHostProcessModules {
                    Pid = pid,
                    Readable = false,
                    ModuleCount = 0,
                    Modules = new string[0],
                    Win32Error = lastErr,
                    Error = "CreateToolhelp32Snapshot failed with Win32Error=" + lastErr
                };
            }
            try {
                var mods = new List<string>();
                var me = new MODULEENTRY32W { dwSize = (uint)Marshal.SizeOf(typeof(MODULEENTRY32W)) };
                if (!Module32FirstW(snap, ref me)) {
                    int err = Marshal.GetLastWin32Error();
                    return new A1WudfHostProcessModules {
                        Pid = pid,
                        Readable = false,
                        ModuleCount = 0,
                        Modules = new string[0],
                        Win32Error = err,
                        Error = "Module32FirstW failed with Win32Error=" + err
                    };
                }
                do {
                    if (!string.IsNullOrWhiteSpace(me.szModule)) mods.Add(me.szModule);
                    me.dwSize = (uint)Marshal.SizeOf(typeof(MODULEENTRY32W));
                } while (Module32NextW(snap, ref me));
                int endErr = Marshal.GetLastWin32Error();
                if (endErr != ERROR_NO_MORE_FILES && endErr != 0) {
                    return new A1WudfHostProcessModules {
                        Pid = pid,
                        Readable = false,
                        ModuleCount = 0,
                        Modules = new string[0],
                        Win32Error = endErr,
                        Error = "Module32NextW failed with Win32Error=" + endErr
                    };
                }
                if (mods.Count == 0) {
                    return new A1WudfHostProcessModules {
                        Pid = pid,
                        Readable = false,
                        ModuleCount = 0,
                        Modules = new string[0],
                        Win32Error = 0,
                        Error = "Module enumeration returned zero modules for live process"
                    };
                }
                return new A1WudfHostProcessModules {
                    Pid = pid,
                    Readable = true,
                    ModuleCount = mods.Count,
                    Modules = mods.ToArray(),
                    Win32Error = 0,
                    Error = null
                };
            } finally {
                CloseHandle(snap);
            }
        }

        public static A1WudfHostEnumerationSnapshot EnumerateWudfHostProcesses() {
            Process[] procs = null;
            try {
                procs = Process.GetProcessesByName("WUDFHost");
                var entries = new List<A1WudfHostProcessModules>(procs.Length);
                for (int i = 0; i < procs.Length; i++) {
                    int pid = -1;
                    try { pid = procs[i].Id; } catch {}
                    if (pid <= 0) {
                        entries.Add(new A1WudfHostProcessModules {
                            Pid = pid, Readable = false, ModuleCount = 0, Modules = new string[0],
                            Win32Error = -1, Error = "Failed to read WUDFHost PID"
                        });
                    } else {
                        entries.Add(EnumerateModulesForPid(pid));
                    }
                }
                return new A1WudfHostEnumerationSnapshot {
                    QuerySucceeded = true,
                    Error = null,
                    Processes = entries.ToArray()
                };
            } catch (Exception ex) {
                return new A1WudfHostEnumerationSnapshot {
                    QuerySucceeded = false,
                    Error = ex.Message,
                    Processes = new A1WudfHostProcessModules[0]
                };
            } finally {
                if (procs != null) {
                    for (int i = 0; i < procs.Length; i++) {
                        try { procs[i].Dispose(); } catch {}
                    }
                }
            }
        }
    }
}
"@ -ErrorAction Stop
}

function Test-A1DrainEvidenceValid(
    $Evidence,
    [string]$ExpectedSessionId,
    [uint64]$ExpectedRequestGeneration,
    [string]$ExpectedInstanceId,
    [string]$ExpectedPdoName,
    [int64]$ExpectedArrivalFileTimeUtc,
    [string]$IoctlSendStartUtc = ''
) {
    if ($null -eq $Evidence) { return [pscustomobject]@{ Valid = $false; Reason = 'MissingProductionDrainEvidence' } }
    $evSrc = if (Test-HasProp $Evidence 'EvidenceSource') { [string]$Evidence.EvidenceSource } else { '' }
    if ([string]::IsNullOrWhiteSpace($evSrc)) { return [pscustomobject]@{ Valid = $false; Reason = 'A1DrainEvidenceMissingSource' } }
    $evSess = if (Test-HasProp $Evidence 'SessionId') { [string]$Evidence.SessionId } else { '' }
    if ([string]::IsNullOrWhiteSpace($ExpectedSessionId) -or $evSess -cne $ExpectedSessionId) {
        return [pscustomobject]@{ Valid = $false; Reason = 'A1DrainEvidenceSessionMismatch' }
    }
    $evGen = if ((Test-HasProp $Evidence 'RequestGeneration') -and $null -ne $Evidence.RequestGeneration) { [uint64]$Evidence.RequestGeneration } else { [uint64]0 }
    if ($ExpectedRequestGeneration -eq 0 -or $evGen -ne $ExpectedRequestGeneration) {
        return [pscustomobject]@{ Valid = $false; Reason = 'A1DrainEvidenceGenerationMismatch' }
    }
    $evInst = if (Test-HasProp $Evidence 'TargetInstanceId') { [string]$Evidence.TargetInstanceId } else { '' }
    if ([string]::IsNullOrWhiteSpace($ExpectedInstanceId) -or -not [string]::Equals($evInst, $ExpectedInstanceId, [StringComparison]::OrdinalIgnoreCase)) {
        return [pscustomobject]@{ Valid = $false; Reason = 'A1DrainEvidenceInstanceMismatch' }
    }
    $evPdo = if (Test-HasProp $Evidence 'TargetPdoName') { [string]$Evidence.TargetPdoName } else { '' }
    if ([string]::IsNullOrWhiteSpace($ExpectedPdoName) -or $ExpectedPdoName -notmatch '\A\\Device\\[^\s]+\z' -or
        -not [string]::Equals($evPdo, $ExpectedPdoName, [StringComparison]::OrdinalIgnoreCase)) {
        return [pscustomobject]@{ Valid = $false; Reason = 'A1DrainEvidencePdoMismatch' }
    }
    $evArr = $null
    if ((Test-HasProp $Evidence 'BoundArrivalFileTimeUtc') -and $null -ne $Evidence.BoundArrivalFileTimeUtc -and "$($Evidence.BoundArrivalFileTimeUtc)" -ne '') {
        try { $evArr = [int64]$Evidence.BoundArrivalFileTimeUtc } catch {}
    }
    if ($ExpectedArrivalFileTimeUtc -le 0L -or $null -eq $evArr -or $evArr -ne $ExpectedArrivalFileTimeUtc) {
        return [pscustomobject]@{ Valid = $false; Reason = 'A1DrainEvidenceArrivalMismatch' }
    }
    $evObsStr = if (Test-HasProp $Evidence 'ObservedUtc') { [string]$Evidence.ObservedUtc } else { '' }
    if ([string]::IsNullOrWhiteSpace($evObsStr)) {
        return [pscustomobject]@{ Valid = $false; Reason = 'A1DrainEvidenceMissingTimestamp' }
    }
    $evObsUtc = [datetime]::MinValue
    try {
        $evObsUtc = [datetime]::Parse($evObsStr, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal')
    } catch {
        return [pscustomobject]@{ Valid = $false; Reason = 'A1DrainEvidenceInvalidTimestamp' }
    }
    if (-not [string]::IsNullOrWhiteSpace($IoctlSendStartUtc)) {
        try {
            $sendUtc = [datetime]::Parse($IoctlSendStartUtc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal')
            if ($evObsUtc -lt $sendUtc) {
                return [pscustomobject]@{ Valid = $false; Reason = 'A1DrainEvidenceStaleOrExpired' }
            }
        } catch {}
    }
    if ((Test-HasProp $Evidence 'TargetPdoConflict') -and [bool]$Evidence.TargetPdoConflict) {
        return [pscustomobject]@{ Valid = $false; Reason = 'A1DrainEvidenceTargetConflict' }
    }
    $evLowerComp = ((Test-HasProp $Evidence 'LowerCompletionObserved') -and [bool]$Evidence.LowerCompletionObserved)
    $evPdoVer = ((Test-HasProp $Evidence 'TargetPdoVerified') -and [bool]$Evidence.TargetPdoVerified)
    if ($evLowerComp -and $evPdoVer) {
        return [pscustomobject]@{ Valid = $true; Reason = 'VerifiedProductionCompletionEvidence'; ProvesLowerCompletion = $true }
    }
    $ifaceStatus = if (Test-HasProp $Evidence 'InterfaceQueryStatus') { [string]$Evidence.InterfaceQueryStatus } else { '' }
    $ifaceAbsent = ((Test-HasProp $Evidence 'A1InterfaceAbsent') -and [bool]$Evidence.A1InterfaceAbsent)
    $wudfEnumComplete = ((Test-HasProp $Evidence 'WudfHostEnumerationComplete') -and [bool]$Evidence.WudfHostEnumerationComplete)
    $wudfUnreadable = if ((Test-HasProp $Evidence 'WudfHostUnreadableProcessCount') -and $null -ne $Evidence.WudfHostUnreadableProcessCount) { [int]$Evidence.WudfHostUnreadableProcessCount } else { -1 }
    $loadedCnt = if ((Test-HasProp $Evidence 'A1ModuleLoadedInWudfHostCount') -and $null -ne $Evidence.A1ModuleLoadedInWudfHostCount) { [int]$Evidence.A1ModuleLoadedInWudfHostCount } else { -1 }
    $intelSame = ((Test-HasProp $Evidence 'HealthyIntelOnSameInstanceAndPdo') -and [bool]$Evidence.HealthyIntelOnSameInstanceAndPdo)
    $postArr = $null
    if ((Test-HasProp $Evidence 'PostHandbackArrivalFileTimeUtc') -and $null -ne $Evidence.PostHandbackArrivalFileTimeUtc -and "$($Evidence.PostHandbackArrivalFileTimeUtc)" -ne '') {
        try { $postArr = [int64]$Evidence.PostHandbackArrivalFileTimeUtc } catch {}
    }
    $drainFlag = ((Test-HasProp $Evidence 'SafeRemoveOrDrainConfirmed') -and [bool]$Evidence.SafeRemoveOrDrainConfirmed)
    if ($ifaceStatus -cne 'Absent' -or -not $ifaceAbsent) {
        return [pscustomobject]@{ Valid = $false; Reason = 'A1DrainInterfaceNotConfirmedAbsent'; ProvesLowerCompletion = $false }
    }
    if (-not $wudfEnumComplete -or $wudfUnreadable -ne 0) {
        return [pscustomobject]@{ Valid = $false; Reason = 'A1DrainWudfHostEnumerationIncomplete'; ProvesLowerCompletion = $false }
    }
    if ($loadedCnt -ne 0) {
        return [pscustomobject]@{ Valid = $false; Reason = 'A1DrainWudfHostModuleStillLoaded'; ProvesLowerCompletion = $false }
    }
    if ($drainFlag -and $intelSame -and $null -ne $postArr -and $postArr -ge $ExpectedArrivalFileTimeUtc) {
        return [pscustomobject]@{ Valid = $true; Reason = 'VerifiedProductionSafeDrainEvidence'; ProvesLowerCompletion = $false }
    }
    return [pscustomobject]@{ Valid = $false; Reason = 'A1DrainEvidenceUnconfirmed'; ProvesLowerCompletion = $false }
}

function Get-A1ProductionDrainVerification(
    [string]$SessionId,
    [uint64]$RequestGeneration,
    [string]$InstanceId,
    [string]$ExpectedPdoName,
    [int64]$ExpectedArrivalFileTimeUtc,
    [string]$IoctlSendStartUtc = '',
    $SavedIntel = $null,
    $CurrentDeviceProps = $null,
    [scriptblock]$InspectA1DrainEvidenceFn = $null,
    [scriptblock]$QueryA1InterfaceRawFn = $null,
    [scriptblock]$EnumerateWudfHostProcessesFn = $null
) {
    if ($null -ne $InspectA1DrainEvidenceFn) {
        return (& $InspectA1DrainEvidenceFn ([ordered]@{
            SessionId = $SessionId
            RequestGeneration = $RequestGeneration
            InstanceId = $InstanceId
            ExpectedPdoName = $ExpectedPdoName
            ExpectedArrivalFileTimeUtc = $ExpectedArrivalFileTimeUtc
            IoctlSendStartUtc = $IoctlSendStartUtc
            SavedIntel = $SavedIntel
            CurrentDeviceProps = $CurrentDeviceProps
        }))
    }
    if ($script:HermeticTestBackendActive -and ($null -eq $QueryA1InterfaceRawFn -or $null -eq $EnumerateWudfHostProcessesFn)) {
        return [pscustomobject]@{
            EvidenceSource = 'HermeticFailClosed'
            InspectorTypeLoaded = [bool]('MarcoDrop.A1ReadOnlyDrainInspector' -as [type])
            SessionId = $SessionId
            RequestGeneration = $RequestGeneration
            TargetInstanceId = $InstanceId
            TargetPdoName = $ExpectedPdoName
            BoundArrivalFileTimeUtc = $ExpectedArrivalFileTimeUtc
            ObservedUtc = [datetime]::UtcNow.ToString('o')
            InterfaceQueryStatus = 'QueryFailed'
            InterfaceConfigRet = -1
            InterfaceCount = -1
            InterfacePaths = @()
            A1InterfaceAbsent = $false
            WudfHostQuerySucceeded = $false
            WudfHostProcessCount = -1
            WudfHostReadableProcessCount = 0
            WudfHostUnreadableProcessCount = -1
            WudfHostUnreadablePids = @()
            WudfHostEnumerationComplete = $false
            WudfHostUnloadState = 'UnknownHermeticFailClosed'
            A1ModuleLoadedInWudfHostCount = -1
            HealthyIntelOnSameInstanceAndPdo = $false
            PostHandbackArrivalFileTimeUtc = 0L
            LowerCompletionObserved = $false
            SafeRemoveOrDrainConfirmed = $false
        }
    }

    if ($null -eq $QueryA1InterfaceRawFn -or $null -eq $EnumerateWudfHostProcessesFn) {
        Initialize-A1ReadOnlyDrainInspector
    }

    # 1. Typed 4-state A-1 interface query: Absent | PresentSingle | PresentMultiple | QueryFailed
    $ifaceStatus = 'QueryFailed'
    $ifaceCr = -1
    $ifaceCount = -1
    $ifacePaths = @()
    $ifaceErr = $null
    try {
        $rawIface = if ($null -ne $QueryA1InterfaceRawFn) {
            & $QueryA1InterfaceRawFn $InstanceId
        } else {
            [MarcoDrop.A1ReadOnlyDrainInspector]::QueryInterfaceForInstance($InstanceId)
        }
        if ($null -eq $rawIface) {
            $ifaceStatus = 'QueryFailed'
            $ifaceErr = 'NullInterfaceQueryResponse'
        } else {
            $declStatus = if (Test-HasProp $rawIface 'Status') { [string]$rawIface.Status } else { '' }
            $ifaceCr = if ((Test-HasProp $rawIface 'ConfigRet') -and $null -ne $rawIface.ConfigRet) { [int]$rawIface.ConfigRet } else { -1 }
            $ifaceErr = if (Test-HasProp $rawIface 'Error') { [string]$rawIface.Error } else { $null }
            $rawPaths = @()
            if ((Test-HasProp $rawIface 'Paths') -and $null -ne $rawIface.Paths) {
                $rawPaths = @($rawIface.Paths | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } | ForEach-Object { [string]$_ })
            }
            $ifacePaths = $rawPaths
            if ($ifaceCr -ne 0 -or $declStatus -ceq 'QueryFailed') {
                $ifaceStatus = 'QueryFailed'
                $ifaceCount = -1
            } elseif ($rawPaths.Count -eq 0 -and ([string]::IsNullOrWhiteSpace($declStatus) -or $declStatus -ceq 'Absent')) {
                $ifaceStatus = 'Absent'
                $ifaceCount = 0
            } elseif ($rawPaths.Count -eq 1 -and ([string]::IsNullOrWhiteSpace($declStatus) -or $declStatus -ceq 'PresentSingle')) {
                $ifaceStatus = 'PresentSingle'
                $ifaceCount = 1
            } elseif ($rawPaths.Count -gt 1 -or $declStatus -ceq 'PresentMultiple') {
                $ifaceStatus = 'PresentMultiple'
                $ifaceCount = [Math]::Max($rawPaths.Count, 2)
            } else {
                $ifaceStatus = 'QueryFailed'
                $ifaceCount = -1
                $ifaceErr = "InconsistentInterfaceQueryStatus($declStatus,count=$($rawPaths.Count))"
            }
        }
    } catch {
        $ifaceStatus = 'QueryFailed'
        $ifaceCr = -1
        $ifaceCount = -1
        $ifacePaths = @()
        $ifaceErr = $_.Exception.GetBaseException().Message
    }
    $a1IfaceAbsent = ($ifaceStatus -ceq 'Absent' -and $ifaceCr -eq 0 -and $ifaceCount -eq 0)

    # 2. Strict fail-closed WUDFHost module enumeration: ANY unreadable/null/empty module list -> Unknown!
    $wudfQuerySucceeded = $false
    $wudfProcCount = -1
    $wudfReadableCount = 0
    $wudfUnreadableCount = 0
    $wudfUnreadablePids = [System.Collections.Generic.List[int]]::new()
    $wudfEnumComplete = $false
    $wudfUnloadState = 'UnknownQueryFailed'
    $loadedCount = -1
    $wudfErr = $null
    try {
        $rawWudf = if ($null -ne $EnumerateWudfHostProcessesFn) {
            & $EnumerateWudfHostProcessesFn
        } else {
            [MarcoDrop.A1ReadOnlyDrainInspector]::EnumerateWudfHostProcesses()
        }
        if ($null -eq $rawWudf) {
            $wudfQuerySucceeded = $false
            $wudfErr = 'NullWudfHostEnumerationResponse'
        } elseif ((Test-HasProp $rawWudf 'QuerySucceeded') -and -not [bool]$rawWudf.QuerySucceeded) {
            $wudfQuerySucceeded = $false
            $wudfErr = if (Test-HasProp $rawWudf 'Error') { [string]$rawWudf.Error } else { 'WudfHostQueryFailed' }
        } else {
            $wudfQuerySucceeded = $true
            $procEntries = if (Test-HasProp $rawWudf 'Processes') {
                if ($null -eq $rawWudf.Processes) { @() } else { @($rawWudf.Processes) }
            } else {
                @($rawWudf)
            }
            $wudfProcCount = $procEntries.Count
            $hitCount = 0
            foreach ($pEntry in $procEntries) {
                if ($null -eq $pEntry) {
                    $wudfUnreadableCount++
                    $wudfUnreadablePids.Add(-1)
                    continue
                }
                $pidVal = if ((Test-HasProp $pEntry 'Pid') -and $null -ne $pEntry.Pid) { [int]$pEntry.Pid }
                          elseif ((Test-HasProp $pEntry 'Id') -and $null -ne $pEntry.Id) { [int]$pEntry.Id } else { -1 }
                $readableExplicit = if (Test-HasProp $pEntry 'Readable') { [bool]$pEntry.Readable } else { $true }
                $modsRaw = if (Test-HasProp $pEntry 'Modules') { $pEntry.Modules } else { $null }
                if (-not $readableExplicit -or $null -eq $modsRaw) {
                    $wudfUnreadableCount++
                    $wudfUnreadablePids.Add($pidVal)
                    continue
                }
                $modNames = [System.Collections.Generic.List[string]]::new()
                foreach ($m in @($modsRaw)) {
                    if ($null -eq $m) { continue }
                    $mn = if ($m -is [string]) {
                        $m
                    } elseif ((Test-HasProp $m 'ModuleName') -and -not [string]::IsNullOrWhiteSpace([string]$m.ModuleName)) {
                        [string]$m.ModuleName
                    } elseif ((Test-HasProp $m 'FileName') -and -not [string]::IsNullOrWhiteSpace([string]$m.FileName)) {
                        [IO.Path]::GetFileName([string]$m.FileName)
                    } else { '' }
                    if (-not [string]::IsNullOrWhiteSpace($mn)) {
                        $modNames.Add([IO.Path]::GetFileName($mn.Trim()))
                    }
                }
                if ($modNames.Count -eq 0) {
                    # A live WUDFHost process cannot legitimately have 0 modules; empty list indicates unreadable/restricted access!
                    $wudfUnreadableCount++
                    $wudfUnreadablePids.Add($pidVal)
                    continue
                }
                $wudfReadableCount++
                foreach ($mnItem in $modNames) {
                    if ($mnItem -ieq 'MarcoDropAx101AcpiProbe.dll') { $hitCount++ }
                }
            }
            $wudfEnumComplete = ($wudfQuerySucceeded -and $wudfUnreadableCount -eq 0)
            if (-not $wudfEnumComplete) {
                $loadedCount = -1
                $wudfUnloadState = 'UnknownUnreadableModules'
            } elseif ($hitCount -gt 0) {
                $loadedCount = $hitCount
                $wudfUnloadState = 'LoadedInWudfHost'
            } else {
                $loadedCount = 0
                $wudfUnloadState = 'ConfirmedNotLoaded'
            }
        }
    } catch {
        $wudfQuerySucceeded = $false
        $wudfEnumComplete = $false
        $wudfUnreadableCount = -1
        $loadedCount = -1
        $wudfUnloadState = 'UnknownQueryFailed'
        $wudfErr = $_.Exception.GetBaseException().Message
    }

    $intelOk = ($null -ne $CurrentDeviceProps -and $null -ne $SavedIntel -and (Test-MatchesExpectedIntelBinding -Props $CurrentDeviceProps -SavedIntel $SavedIntel))
    $curPdo = if ($null -ne $CurrentDeviceProps -and (Test-HasProp $CurrentDeviceProps 'PDOName')) { [string]$CurrentDeviceProps.PDOName } else { '' }
    $samePdo = (-not [string]::IsNullOrWhiteSpace($ExpectedPdoName) -and $ExpectedPdoName -match '\A\\Device\\[^\s]+\z' -and [string]::Equals($curPdo, $ExpectedPdoName, [StringComparison]::OrdinalIgnoreCase))
    $postArrFt = if ($null -ne $CurrentDeviceProps -and (Test-HasProp $CurrentDeviceProps 'LastArrivalDate') -and $CurrentDeviceProps.LastArrivalDate -is [datetime]) {
        [int64]$CurrentDeviceProps.LastArrivalDate.ToUniversalTime().ToFileTimeUtc()
    } else { 0L }
    $confirmed = ($a1IfaceAbsent -and $wudfEnumComplete -and $wudfUnreadableCount -eq 0 -and $loadedCount -eq 0 -and $intelOk -and $samePdo -and $postArrFt -ge $ExpectedArrivalFileTimeUtc -and $ExpectedArrivalFileTimeUtc -gt 0L)
    return [pscustomobject]@{
        EvidenceSource = 'LiveUmdfUnloadAndInterfaceAbsent'
        InspectorTypeLoaded = [bool]('MarcoDrop.A1ReadOnlyDrainInspector' -as [type])
        SessionId = $SessionId
        RequestGeneration = $RequestGeneration
        TargetInstanceId = $InstanceId
        TargetPdoName = $ExpectedPdoName
        BoundArrivalFileTimeUtc = $ExpectedArrivalFileTimeUtc
        ObservedUtc = [datetime]::UtcNow.ToString('o')
        InterfaceQueryStatus = $ifaceStatus
        InterfaceConfigRet = $ifaceCr
        InterfaceCount = $ifaceCount
        InterfacePaths = $ifacePaths
        InterfaceQueryError = $ifaceErr
        A1InterfaceAbsent = $a1IfaceAbsent
        WudfHostQuerySucceeded = $wudfQuerySucceeded
        WudfHostProcessCount = $wudfProcCount
        WudfHostReadableProcessCount = $wudfReadableCount
        WudfHostUnreadableProcessCount = $wudfUnreadableCount
        WudfHostUnreadablePids = $wudfUnreadablePids.ToArray()
        WudfHostEnumerationComplete = $wudfEnumComplete
        WudfHostUnloadState = $wudfUnloadState
        WudfHostQueryError = $wudfErr
        A1ModuleLoadedInWudfHostCount = $loadedCount
        HealthyIntelOnSameInstanceAndPdo = ($intelOk -and $samePdo)
        PostHandbackArrivalFileTimeUtc = $postArrFt
        LowerCompletionObserved = $false
        SafeRemoveOrDrainConfirmed = $confirmed
    }
}

function Confirm-A1ProductionCompletionOrDrain(
    $Record,
    [string]$ManifestPath = '',
    [string]$LedgerPath = '',
    [string]$InstanceId = '',
    $SavedIntel = $null,
    $CurrentDeviceProps = $null,
    [scriptblock]$InspectA1DrainEvidenceFn = $null,
    [scriptblock]$QueryA1InterfaceRawFn = $null,
    [scriptblock]$EnumerateWudfHostProcessesFn = $null
) {
    $effInst = if (-not [string]::IsNullOrWhiteSpace($InstanceId)) { $InstanceId } elseif ($null -ne $Record -and (Test-HasProp $Record 'InstanceId')) { [string]$Record.InstanceId } else { '' }
    $idxPath = if (-not [string]::IsNullOrWhiteSpace($effInst)) { Get-CanonicalDeviceIndexPath $effInst } else { '' }
    $sessId = if ($null -ne $Record -and (Test-HasProp $Record 'SessionId')) { [string]$Record.SessionId } else { '' }
    $genVal = if ($null -ne $Record -and (Test-HasProp $Record 'Generation') -and $null -ne $Record.Generation) { [uint64]$Record.Generation }
              elseif ($null -ne $Record -and (Test-HasProp $Record 'LastGeneration') -and $null -ne $Record.LastGeneration) { [uint64]$Record.LastGeneration } else { [uint64]0 }

    $st = if ($null -ne $Record -and (Test-HasProp $Record 'A1ProbeState') -and $null -ne $Record.A1ProbeState) { $Record.A1ProbeState } else { $null }
    $tombDrain = Find-A1ConflictTombstone -InstanceId $effInst -SessionId $sessId -Generation $genVal -ManifestPath $ManifestPath -LedgerPath $LedgerPath
    if ($tombDrain.Status -ceq 'ConfirmedConflict') {
        $healDrain = Sync-A1ConflictMarkerToUnlockedRecords -InstanceId $effInst -SessionId $sessId -Generation $genVal -ManifestPath $ManifestPath -LedgerPath $LedgerPath -ConflictInfo $tombDrain.ConflictDoc
        return [pscustomobject]@{ Confirmed = $false; Reason = 'A1TargetPdoConflictPending'; ConflictHealVerification = $healDrain }
    }
    if ($tombDrain.Status -ceq 'UnreadableOrUnverifiable') {
        return [pscustomobject]@{ Confirmed = $false; Reason = 'A1ConflictTombstoneUnreadableOrUnverifiable'; TombstoneCheck = $tombDrain }
    }
    if (((Test-HasProp $Record 'TargetPdoConflict') -and [bool]$Record.TargetPdoConflict) -or
        ((Test-HasProp $Record 'TargetEpochConflict') -and [bool]$Record.TargetEpochConflict) -or
        ((Test-HasProp $Record 'TargetOwnershipVerdict') -and [string]$Record.TargetOwnershipVerdict -ceq 'ConfirmedConflict') -or
        ($null -ne $st -and (Test-HasProp $st 'TargetPdoConflict') -and [bool]$st.TargetPdoConflict) -or
        ($null -ne $st -and (Test-HasProp $st 'TargetEpochConflict') -and [bool]$st.TargetEpochConflict) -or
        ($null -ne $st -and (Test-HasProp $st 'TargetOwnershipVerdict') -and [string]$st.TargetOwnershipVerdict -ceq 'ConfirmedConflict')) {
        return [pscustomobject]@{ Confirmed = $false; Reason = 'A1TargetPdoConflictPending' }
    }
    $maxSeqForDrain = 0
    $scanDocsByRole = [ordered]@{}
    $anyScanVerdictPending = $false
    $unreadableDrainCanonRoles = [System.Collections.Generic.List[string]]::new()
    foreach ($scanPair in @(@{ Role = 'Manifest'; Path = $ManifestPath }, @{ Role = 'Ledger'; Path = $LedgerPath }, @{ Role = 'DeviceIndex'; Path = $idxPath })) {
        $pScan = $scanPair.Path
        if ([string]::IsNullOrWhiteSpace($pScan) -or -not (Test-Path -LiteralPath $pScan -PathType Leaf)) { continue }
        try {
            $dScan = [IO.File]::ReadAllText($pScan, [Text.Encoding]::UTF8) | ConvertFrom-Json
            if ($null -eq $dScan) { $unreadableDrainCanonRoles.Add($scanPair.Role); continue }
            if ([string]$dScan.SessionId -cne $sessId) { continue }
            $sScan = if ((Test-HasProp $dScan 'A1ProbeState') -and $null -ne $dScan.A1ProbeState) { $dScan.A1ProbeState } else { $null }
            $scanDocsByRole[$scanPair.Role] = [pscustomobject]@{ Doc = $dScan; State = $sScan }
            if (((Test-HasProp $dScan 'TargetPdoConflict') -and [bool]$dScan.TargetPdoConflict) -or
                ((Test-HasProp $dScan 'TargetEpochConflict') -and [bool]$dScan.TargetEpochConflict) -or
                ((Test-HasProp $dScan 'TargetOwnershipVerdict') -and [string]$dScan.TargetOwnershipVerdict -ceq 'ConfirmedConflict') -or
                ($null -ne $sScan -and (Test-HasProp $sScan 'TargetPdoConflict') -and [bool]$sScan.TargetPdoConflict) -or
                ($null -ne $sScan -and (Test-HasProp $sScan 'TargetEpochConflict') -and [bool]$sScan.TargetEpochConflict) -or
                ($null -ne $sScan -and (Test-HasProp $sScan 'TargetOwnershipVerdict') -and [string]$sScan.TargetOwnershipVerdict -ceq 'ConfirmedConflict') -or
                ($null -ne $sScan -and (Test-HasProp $sScan 'IdentityQueryVerdict') -and [string]$sScan.IdentityQueryVerdict -ceq 'TargetConflict')) {
                $healScan = Sync-A1ConflictMarkerToUnlockedRecords -InstanceId $effInst -SessionId $sessId -Generation $genVal -ManifestPath $ManifestPath -LedgerPath $LedgerPath -ConflictInfo $sScan
                return [pscustomobject]@{ Confirmed = $false; Reason = 'A1TargetPdoConflictPending'; ConflictHealVerification = $healScan }
            }
            if ($null -ne $sScan) {
                if ((Test-HasProp $sScan 'IdentityQuerySequence') -and $null -ne $sScan.IdentityQuerySequence) {
                    $sv = [int]$sScan.IdentityQuerySequence
                    if ($sv -gt $maxSeqForDrain) { $maxSeqForDrain = $sv }
                }
                $sVerd = if ((Test-HasProp $sScan 'TargetOwnershipVerdict') -and $null -ne $sScan.TargetOwnershipVerdict) { [string]$sScan.TargetOwnershipVerdict } else { '' }
                $sPendSeq = if ((Test-HasProp $sScan 'PendingVerdictOperationSequence') -and $null -ne $sScan.PendingVerdictOperationSequence) { [int]$sScan.PendingVerdictOperationSequence } else { 0 }
                $sQVerd = if ((Test-HasProp $sScan 'IdentityQueryVerdict') -and $null -ne $sScan.IdentityQueryVerdict) { [string]$sScan.IdentityQueryVerdict } else { '' }
                $sInFl = if ((Test-HasProp $sScan 'IdentityQueryInFlightSequence') -and $null -ne $sScan.IdentityQueryInFlightSequence) { [int]$sScan.IdentityQueryInFlightSequence } else { 0 }
                $sUpper = if ((Test-HasProp $sScan 'WrddUpperDispatchState') -and $null -ne $sScan.WrddUpperDispatchState) { [string]$sScan.WrddUpperDispatchState } else { '' }
                $sPdoVer = ((Test-HasProp $sScan 'TargetPdoVerified') -and [bool]$sScan.TargetPdoVerified)
                if ($sVerd -in @('PendingVerdict', 'VerdictUnavailable') -or $sPendSeq -gt 0 -or
                    $sQVerd -in @('InFlight', 'PendingEvaluation', 'UnknownInFlight') -or $sInFl -gt 0 -or
                    ((Test-HasProp $sScan 'IdentityQueryUnknownInFlight') -and [bool]$sScan.IdentityQueryUnknownInFlight) -or
                    ((Test-HasProp $sScan 'IoctlSubmitted') -and [bool]$sScan.IoctlSubmitted -and $sUpper -in @('PreTransportCommittedUpperEntryUnconfirmed', 'TransportEnteredPendingReturn', 'ConfirmedSent') -and (-not $sPdoVer) -and $sVerd -cne 'ConfirmedSameTarget')) {
                    $anyScanVerdictPending = $true
                }
            }
        } catch {
            $unreadableDrainCanonRoles.Add($scanPair.Role)
        }
    }
    if ($unreadableDrainCanonRoles.Count -gt 0) {
        return [pscustomobject]@{ Confirmed = $false; Reason = 'A1CanonicalRecordUnreadable'; UnreadableRoles = $unreadableDrainCanonRoles.ToArray() }
    }
    # R31 P2-2: Unified strict bounded pre-PnP-read refusal verifier across ReadyDeviceVerify (p=1),
    # BeforePreSubmitPersist (p=2), and BeforeWrddDispatch (p=3). ONLY returns true when ALL THREE canonical
    # records (including Manifest!) are present, zero conflict exists, at least one record stayed at p-1
    # (proving 3/3 arming failed before live PnP read), and every record at p carries explicit host refusal
    # evidence (PreReadRefusalAbortedBeforeObservation=true, WrddUpperDispatchState=ConfirmedNotSent,
    # WrddLowerDispatchState=ConfirmedNotForwarded) — never satisfied by post-read crashes or PublicNoManifest!
    $testBoundedPrePnpRefusalLocal = {
        param($StateMap)
        if ($null -eq $StateMap -or (-not $StateMap.Contains('Manifest')) -or (-not $StateMap.Contains('Ledger')) -or (-not $StateMap.Contains('DeviceIndex'))) {
            return $false
        }
        $mS = $StateMap['Manifest']; $lS = $StateMap['Ledger']; $iS = $StateMap['DeviceIndex']
        if ($null -eq $mS -or $null -eq $lS -or $null -eq $iS) { return $false }
        $all3 = @($mS, $lS, $iS)
        $pnpVals = @(foreach ($x in $all3) {
            if ((Test-HasProp $x 'LivePnpReadSequence') -and $null -ne $x.LivePnpReadSequence) { [int]$x.LivePnpReadSequence } else { 0 }
        })
        $maxP = ($pnpVals | Measure-Object -Maximum).Maximum
        if ($maxP -lt 1) { return $false }
        $countPrev = 0; $countCur = 0; $allCurExplicitRefusal = $true
        $unsafeUpper = @('PreTransportCommittedUpperEntryUnconfirmed', 'TransportEnteredPendingReturn', 'ConfirmedSent')
        foreach ($x in $all3) {
            $xp = if ((Test-HasProp $x 'LivePnpReadSequence') -and $null -ne $x.LivePnpReadSequence) { [int]$x.LivePnpReadSequence } else { 0 }
            $xUp = if ((Test-HasProp $x 'WrddUpperDispatchState') -and $null -ne $x.WrddUpperDispatchState) { [string]$x.WrddUpperDispatchState } else { '' }
            if ($xUp -in $unsafeUpper) { return $false }
            if ($xp -eq $maxP) {
                $countCur++
                $xKind = if ((Test-HasProp $x 'PendingVerdictOperationKind') -and $null -ne $x.PendingVerdictOperationKind) { [string]$x.PendingVerdictOperationKind } else { '' }
                $xInFl = if ((Test-HasProp $x 'IdentityQueryInFlightSequence') -and $null -ne $x.IdentityQueryInFlightSequence) { [int]$x.IdentityQueryInFlightSequence } else { 0 }
                if ($xKind -cne 'LivePnpRead' -or $xInFl -ne 0) { return $false }
                $xRef = ((Test-HasProp $x 'PreReadRefusalAbortedBeforeObservation') -and [bool]$x.PreReadRefusalAbortedBeforeObservation)
                $xRefSeq = if ((Test-HasProp $x 'PreReadRefusalSequence') -and $null -ne $x.PreReadRefusalSequence) { [int]$x.PreReadRefusalSequence } else { 0 }
                $xLow = if ((Test-HasProp $x 'WrddLowerDispatchState') -and $null -ne $x.WrddLowerDispatchState) { [string]$x.WrddLowerDispatchState } else { '' }
                if ($xRef) {
                    if ($xRefSeq -ne $maxP -or $xUp -cne 'ConfirmedNotSent' -or $xLow -cne 'ConfirmedNotForwarded') { return $false }
                } else {
                    $allCurExplicitRefusal = $false
                }
            } elseif ($xp -eq ($maxP - 1)) {
                $countPrev++
            } else {
                return $false
            }
        }
        if ($countPrev -lt 1 -or $countCur -lt 1) { return $false }
        # Check every record at maxP-1: must either be ConfirmedSameTarget (InFl=0), OR Ready Q1-armed on Manifest (maxP=1, InFl=1, not submitted) with explicit refusal & Q1 VerifiedSameTarget on all maxP records!
        $allCurHaveExplicitAndQ1Ok = $allCurExplicitRefusal
        foreach ($x in $all3) {
            $xp = if ((Test-HasProp $x 'LivePnpReadSequence') -and $null -ne $x.LivePnpReadSequence) { [int]$x.LivePnpReadSequence } else { 0 }
            if ($xp -eq $maxP) {
                $xComp = if ((Test-HasProp $x 'IdentityQueryCompletedSequence') -and $null -ne $x.IdentityQueryCompletedSequence) { [int]$x.IdentityQueryCompletedSequence } else { 0 }
                $xQv = if ((Test-HasProp $x 'IdentityQueryVerdict') -and $null -ne $x.IdentityQueryVerdict) { [string]$x.IdentityQueryVerdict } else { '' }
                if (-not ($xComp -ge 1 -and $xQv -ceq 'VerifiedSameTarget')) { $allCurHaveExplicitAndQ1Ok = $false }
            }
        }
        foreach ($x in $all3) {
            $xp = if ((Test-HasProp $x 'LivePnpReadSequence') -and $null -ne $x.LivePnpReadSequence) { [int]$x.LivePnpReadSequence } else { 0 }
            if ($xp -eq ($maxP - 1)) {
                $xV = if ((Test-HasProp $x 'TargetOwnershipVerdict') -and $null -ne $x.TargetOwnershipVerdict) { [string]$x.TargetOwnershipVerdict } else { 'ConfirmedSameTarget' }
                $xInFl = if ((Test-HasProp $x 'IdentityQueryInFlightSequence') -and $null -ne $x.IdentityQueryInFlightSequence) { [int]$x.IdentityQueryInFlightSequence } else { 0 }
                $xSeq = if ((Test-HasProp $x 'IdentityQuerySequence') -and $null -ne $x.IdentityQuerySequence) { [int]$x.IdentityQuerySequence } else { 0 }
                $xSub = ((Test-HasProp $x 'IoctlSubmitted') -and [bool]$x.IoctlSubmitted)
                $prevOk = ($xV -ceq 'ConfirmedSameTarget' -and $xInFl -eq 0)
                if (-not $prevOk) {
                    if ($maxP -eq 1 -and (-not $xSub) -and $xSeq -eq 1 -and $xInFl -eq 1 -and $allCurHaveExplicitAndQ1Ok) {
                        $prevOk = $true
                    }
                }
                if (-not $prevOk) { return $false }
                # For BeforeWrddDispatch (IoctlSubmitted=true) or non-Manifest prev, REQUIRE explicit host refusal evidence on EVERY maxP record!
                if ($xSub -and (-not $allCurExplicitRefusal)) { return $false }
            }
        }
        # If any record at maxP did NOT carry explicit refusal, allow ONLY the narrow R30 legacy Manifest=prev & IoctlSubmitted=false shape
        if (-not $allCurExplicitRefusal) {
            $mP = if ((Test-HasProp $mS 'LivePnpReadSequence') -and $null -ne $mS.LivePnpReadSequence) { [int]$mS.LivePnpReadSequence } else { 0 }
            if ($mP -ne ($maxP - 1) -or [bool]$mS.IoctlSubmitted -or [bool]$lS.IoctlSubmitted -or [bool]$iS.IoctlSubmitted) { return $false }
        }
        return $true
    }

    # Check bounded pre-observation refusal exception: ONLY when ALL 3 canonical records (including Manifest!) are present
    # and prove prior ConfirmedSameTarget / Ready Q1 + explicit pre-read/pre-query refusal before transport/read!
    $isBoundedPreQueryRefusal = $false
    if ($anyScanVerdictPending -and $scanDocsByRole.Contains('Manifest') -and $scanDocsByRole.Contains('Ledger') -and $scanDocsByRole.Contains('DeviceIndex')) {
        $mS = $scanDocsByRole['Manifest'].State; $lS = $scanDocsByRole['Ledger'].State; $iS = $scanDocsByRole['DeviceIndex'].State
        if ($null -ne $mS -and $null -ne $lS -and $null -ne $iS) {
            if ((-not [bool]$mS.IoctlSubmitted) -and (-not [bool]$lS.IoctlSubmitted) -and (-not [bool]$iS.IoctlSubmitted)) {
                $mSeq = [int]$mS.IdentityQuerySequence; $mInFl = [int]$mS.IdentityQueryInFlightSequence; $mComp = [int]$mS.IdentityQueryCompletedSequence
                $lSeq = [int]$lS.IdentityQuerySequence; $lInFl = [int]$lS.IdentityQueryInFlightSequence; $lComp = [int]$lS.IdentityQueryCompletedSequence
                $iSeq = [int]$iS.IdentityQuerySequence; $iInFl = [int]$iS.IdentityQueryInFlightSequence; $iComp = [int]$iS.IdentityQueryCompletedSequence
                $mVerd = if ((Test-HasProp $mS 'TargetOwnershipVerdict') -and $null -ne $mS.TargetOwnershipVerdict) { [string]$mS.TargetOwnershipVerdict } else { 'ConfirmedSameTarget' }
                if ($mInFl -eq 0 -and $mComp -eq $mSeq -and $mVerd -ceq 'ConfirmedSameTarget' -and
                    $lSeq -eq ($mSeq + 1) -and $lInFl -eq $lSeq -and $lComp -eq $mSeq -and
                    $iSeq -eq ($mSeq + 1) -and $iInFl -eq $iSeq -and $iComp -eq $mSeq) {
                    $isBoundedPreQueryRefusal = $true
                }
            }
            if (-not $isBoundedPreQueryRefusal) {
                $scanStateMap = [ordered]@{ Manifest = $mS; Ledger = $lS; DeviceIndex = $iS }
                if (& $testBoundedPrePnpRefusalLocal $scanStateMap) {
                    $isBoundedPreQueryRefusal = $true
                }
            }
        }
    }
    $reqGen = if ($null -ne $st -and (Test-HasProp $st 'RequestGeneration') -and $null -ne $st.RequestGeneration) { [uint64]$st.RequestGeneration } else { [uint64]1 }
    $expPdo = if ($null -ne $st -and (Test-HasProp $st 'TargetPdoName') -and -not [string]::IsNullOrWhiteSpace([string]$st.TargetPdoName)) {
        [string]$st.TargetPdoName
    } elseif ($null -ne $Record -and (Test-HasProp $Record 'TargetPdoName') -and -not [string]::IsNullOrWhiteSpace([string]$Record.TargetPdoName)) {
        [string]$Record.TargetPdoName
    } else { '' }
    $expArr = 0L
    if ($null -ne $st -and (Test-HasProp $st 'BoundArrivalFileTimeUtc') -and $null -ne $st.BoundArrivalFileTimeUtc -and "$($st.BoundArrivalFileTimeUtc)" -ne '') {
        try { $expArr = [int64]$st.BoundArrivalFileTimeUtc } catch {}
    }
    if ($expArr -le 0L -and $null -ne $Record -and (Test-HasProp $Record 'BoundArrivalFileTimeUtc') -and $null -ne $Record.BoundArrivalFileTimeUtc -and "$($Record.BoundArrivalFileTimeUtc)" -ne '') {
        try { $expArr = [int64]$Record.BoundArrivalFileTimeUtc } catch {}
    }
    $sendStartUtc = if ($null -ne $st -and (Test-HasProp $st 'IoctlSendStartUtc') -and -not [string]::IsNullOrWhiteSpace([string]$st.IoctlSendStartUtc)) {
        [string]$st.IoctlSendStartUtc
    } elseif ($null -ne $st -and (Test-HasProp $st 'IdentityQueryStartUtc') -and -not [string]::IsNullOrWhiteSpace([string]$st.IdentityQueryStartUtc)) {
        [string]$st.IdentityQueryStartUtc
    } elseif ($null -ne $st -and (Test-HasProp $st 'Timeline') -and $null -ne $st.Timeline -and (Test-HasProp $st.Timeline 'IoctlSendStartUtc')) {
        [string]$st.Timeline.IoctlSendStartUtc
    } else { '' }

    if ([string]::IsNullOrWhiteSpace($sessId) -or [string]::IsNullOrWhiteSpace($effInst) -or
        $expPdo -notmatch '\A\\Device\\[^\s]+\z' -or $expArr -le 0L) {
        return [pscustomobject]@{ Confirmed = $false; Reason = 'A1MissingCanonicalTargetEvidenceForDrain' }
    }

    $ev = Get-A1ProductionDrainVerification -SessionId $sessId -RequestGeneration $reqGen `
        -InstanceId $effInst -ExpectedPdoName $expPdo -ExpectedArrivalFileTimeUtc $expArr `
        -IoctlSendStartUtc $sendStartUtc -SavedIntel $SavedIntel -CurrentDeviceProps $CurrentDeviceProps `
        -InspectA1DrainEvidenceFn $InspectA1DrainEvidenceFn `
        -QueryA1InterfaceRawFn $QueryA1InterfaceRawFn `
        -EnumerateWudfHostProcessesFn $EnumerateWudfHostProcessesFn
    $check = Test-A1DrainEvidenceValid -Evidence $ev -ExpectedSessionId $sessId -ExpectedRequestGeneration $reqGen `
        -ExpectedInstanceId $effInst -ExpectedPdoName $expPdo -ExpectedArrivalFileTimeUtc $expArr `
        -IoctlSendStartUtc $sendStartUtc
    if (-not $check.Valid) {
        return [pscustomobject]@{ Confirmed = $false; Reason = [string]$check.Reason; Evidence = $ev }
    }
    # R29 P1-1: Drain-only evidence proves transport ended, NEVER that target ownership was confirmed!
    # When an operation entered transport with PendingVerdict (and NOT bounded pre-query refusal proven by Manifest),
    # ONLY evidence proving lower completion with verified same-target PDO can clear the pending verdict!
    if ($anyScanVerdictPending -and (-not $isBoundedPreQueryRefusal) -and (-not [bool]$check.ProvesLowerCompletion)) {
        return [pscustomobject]@{ Confirmed = $false; Reason = 'A1TargetVerdictUnavailable'; Evidence = $ev }
    }

    # Production code itself persists the verified evidence uniformly across ALL present canonical records!
    $nowIso = [datetime]::UtcNow.ToString('o')
    $persistedPaths = 0
    foreach ($p in @($ManifestPath, $LedgerPath, $idxPath)) {
        if ([string]::IsNullOrWhiteSpace($p) -or -not (Test-Path -LiteralPath $p -PathType Leaf)) { continue }
        try {
            $doc = [IO.File]::ReadAllText($p, [Text.Encoding]::UTF8) | ConvertFrom-Json
            if ($null -eq $doc -or [string]$doc.SessionId -cne $sessId) { continue }
            $dGen = if ((Test-HasProp $doc 'Generation') -and $null -ne $doc.Generation) { [uint64]$doc.Generation }
                    elseif ((Test-HasProp $doc 'LastGeneration') -and $null -ne $doc.LastGeneration) { [uint64]$doc.LastGeneration } else { [uint64]0 }
            if ($genVal -ne 0 -and $dGen -ne 0 -and $dGen -ne $genVal) { continue }
            if (-not (Test-HasProp $doc 'A1ProbeState') -or $null -eq $doc.A1ProbeState) { continue }
            $doc.A1ProbeState | Add-Member -NotePropertyName SafeRemoveOrDrainConfirmed -NotePropertyValue $true -Force
            $doc.A1ProbeState | Add-Member -NotePropertyName IdentityQueryUnknownInFlight -NotePropertyValue $false -Force
            $doc.A1ProbeState | Add-Member -NotePropertyName IdentityQueryInFlightSequence -NotePropertyValue 0 -Force
            $doc.A1ProbeState | Add-Member -NotePropertyName IdentityQueryCompleted -NotePropertyValue $true -Force
            $doc.A1ProbeState | Add-Member -NotePropertyName TargetOwnershipVerdict -NotePropertyValue 'ConfirmedSameTarget' -Force
            $doc.A1ProbeState | Add-Member -NotePropertyName PendingVerdictOperationKind -NotePropertyValue $null -Force
            $doc.A1ProbeState | Add-Member -NotePropertyName PendingVerdictOperationSequence -NotePropertyValue 0 -Force
            $doc.A1ProbeState | Add-Member -NotePropertyName PendingVerdictOperationPhase -NotePropertyValue $null -Force
            $doc.A1ProbeState | Add-Member -NotePropertyName PreReadRefusalAbortedBeforeObservation -NotePropertyValue $false -Force
            $doc | Add-Member -NotePropertyName TargetOwnershipVerdict -NotePropertyValue 'ConfirmedSameTarget' -Force
            if ($maxSeqForDrain -gt 0) {
                $doc.A1ProbeState | Add-Member -NotePropertyName IdentityQuerySubmitted -NotePropertyValue $true -Force
                $doc.A1ProbeState | Add-Member -NotePropertyName IdentityQuerySequence -NotePropertyValue $maxSeqForDrain -Force
                $doc.A1ProbeState | Add-Member -NotePropertyName IdentityQueryCompletedSequence -NotePropertyValue $maxSeqForDrain -Force
                $doc.A1ProbeState | Add-Member -NotePropertyName IdentityQueryVerdict -NotePropertyValue 'ConvergedAfterVerifiedDrain' -Force
            }
            if ([bool]$check.ProvesLowerCompletion) {
                $doc.A1ProbeState | Add-Member -NotePropertyName LowerCompletionObserved -NotePropertyValue $true -Force
                $doc.A1ProbeState | Add-Member -NotePropertyName TargetPdoVerified -NotePropertyValue $true -Force
            }
            $doc.A1ProbeState | Add-Member -NotePropertyName ProductionDrainEvidence -NotePropertyValue $ev -Force
            $doc | Add-Member -NotePropertyName UpdatedUtc -NotePropertyValue $nowIso -Force
            $doc | ConvertTo-Json -Depth 9 | Set-Content -LiteralPath $p -Encoding UTF8
            $persistedPaths++
        } catch {
            return [pscustomobject]@{ Confirmed = $false; Reason = 'A1DrainEvidencePersistenceFailed'; Evidence = $ev }
        }
    }
    if ($persistedPaths -eq 0) {
        return [pscustomobject]@{ Confirmed = $false; Reason = 'A1DrainEvidencePersistenceFailed'; Evidence = $ev }
    }
    return [pscustomobject]@{ Confirmed = $true; Reason = [string]$check.Reason; Evidence = $ev; PersistedCount = $persistedPaths }
}

function Test-A1SessionCleanupEligibility(
    $Record,
    [string]$ManifestPath = '',
    [string]$LedgerPath = '',
    [string]$InstanceId = '',
    [bool]$OwnerConfirmedDead = $false
) {
    $effInst = if (-not [string]::IsNullOrWhiteSpace($InstanceId)) {
        $InstanceId
    } elseif ($null -ne $Record -and (Test-HasProp $Record 'InstanceId') -and -not [string]::IsNullOrWhiteSpace([string]$Record.InstanceId)) {
        [string]$Record.InstanceId
    } else { '' }
    $idxPath = if (-not [string]::IsNullOrWhiteSpace($effInst)) { Get-CanonicalDeviceIndexPath $effInst } else { '' }

    $expectedSess = if ($null -ne $Record -and (Test-HasProp $Record 'SessionId')) { [string]$Record.SessionId } else { '' }
    $expectedGen = if ($null -ne $Record -and (Test-HasProp $Record 'Generation') -and $null -ne $Record.Generation) { [uint64]$Record.Generation }
                   elseif ($null -ne $Record -and (Test-HasProp $Record 'LastGeneration') -and $null -ne $Record.LastGeneration) { [uint64]$Record.LastGeneration } else { [uint64]0 }
    $diskDocs = [System.Collections.Generic.List[object]]::new()
    $presentRoles = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $unreadableCanonRoles = [System.Collections.Generic.List[string]]::new()
    $roleMap = [ordered]@{ Manifest = $ManifestPath; Ledger = $LedgerPath; DeviceIndex = $idxPath }
    foreach ($role in @('Manifest', 'Ledger', 'DeviceIndex')) {
        $p = $roleMap[$role]
        if ([string]::IsNullOrWhiteSpace($p) -or -not (Test-Path -LiteralPath $p -PathType Leaf)) { continue }
        try {
            $d = [IO.File]::ReadAllText($p, [Text.Encoding]::UTF8) | ConvertFrom-Json
            if ($null -ne $d) {
                if ([string]::IsNullOrWhiteSpace($expectedSess) -and (Test-HasProp $d 'SessionId')) {
                    $expectedSess = [string]$d.SessionId
                }
                if ($expectedGen -eq 0) {
                    if ((Test-HasProp $d 'Generation') -and $null -ne $d.Generation) { $expectedGen = [uint64]$d.Generation }
                    elseif ((Test-HasProp $d 'LastGeneration') -and $null -ne $d.LastGeneration) { $expectedGen = [uint64]$d.LastGeneration }
                }
                if ([string]::IsNullOrWhiteSpace($expectedSess) -or [string]$d.SessionId -ceq $expectedSess) {
                    $diskDocs.Add([pscustomobject]@{ Role = $role; Doc = $d })
                    [void]$presentRoles.Add($role)
                }
            } else {
                $unreadableCanonRoles.Add($role)
            }
        } catch {
            $unreadableCanonRoles.Add($role)
        }
    }

    $allDocs = [System.Collections.Generic.List[object]]::new()
    $docsByRole = [ordered]@{}
    foreach ($entry in $diskDocs) {
        $allDocs.Add($entry.Doc)
        $docsByRole[$entry.Role] = $entry.Doc
    }
    if ($allDocs.Count -eq 0 -and $null -ne $Record) { $allDocs.Add($Record) }

    $tombHit = Find-A1ConflictTombstone -InstanceId $effInst -SessionId $expectedSess -Generation $expectedGen -ManifestPath $ManifestPath -LedgerPath $LedgerPath
    $isA1 = ($tombHit.Status -cne 'ConfirmedAbsent')
    foreach ($d in $allDocs) {
        if ((Test-HasProp $d 'SessionKind') -and [string]$d.SessionKind -ceq 'AcpiA1Probe') { $isA1 = $true }
        if ((Test-HasProp $d 'PackageIdentity') -and [string]$d.PackageIdentity -like '*marcodropax101acpiprobe.inf*') { $isA1 = $true }
        if ((Test-HasProp $d 'A1ProbeState') -and $null -ne $d.A1ProbeState) { $isA1 = $true }
    }
    if (-not $isA1) {
        return [pscustomobject]@{
            IsA1 = $false; CanInitiateHandback = $true; CanCommitCleanup = $true
            IoctlSubmitted = $false; LowerCompleted = $false; DrainConfirmed = $false; Reason = 'NotA1Session'
        }
    }
    if ($tombHit.Status -ceq 'ConfirmedConflict') {
        $healRes = Sync-A1ConflictMarkerToUnlockedRecords -InstanceId $effInst -SessionId $expectedSess -Generation $expectedGen -ManifestPath $ManifestPath -LedgerPath $LedgerPath -ConflictInfo $tombHit.ConflictDoc
        return [pscustomobject]@{
            IsA1 = $true; CanInitiateHandback = $false; CanCommitCleanup = $false
            IoctlSubmitted = $true; LowerCompleted = $false; DrainConfirmed = $false
            Reason = 'A1TargetPdoConflictPending'; TombstoneCheck = $tombHit; ConflictHealVerification = $healRes
        }
    }
    if ($tombHit.Status -ceq 'UnreadableOrUnverifiable') {
        return [pscustomobject]@{
            IsA1 = $true; CanInitiateHandback = $false; CanCommitCleanup = $false
            IoctlSubmitted = $true; LowerCompleted = $false; DrainConfirmed = $false
            Reason = 'A1ConflictTombstoneUnreadableOrUnverifiable'; TombstoneCheck = $tombHit
        }
    }

    $states = [System.Collections.Generic.List[object]]::new()
    $anyHasBoundOrStagedState = $false
    foreach ($d in $allDocs) {
        if (((Test-HasProp $d 'PublishedInf') -and -not [string]::IsNullOrWhiteSpace([string]$d.PublishedInf)) -or
            ((Test-HasProp $d 'BoundArrivalFileTimeUtc') -and $null -ne $d.BoundArrivalFileTimeUtc -and "$($d.BoundArrivalFileTimeUtc)" -ne '') -or
            ((Test-HasProp $d 'AddedPackage') -and [bool]$d.AddedPackage) -or
            ((Test-HasProp $d 'AddedCertificates') -and @($d.AddedCertificates).Count -gt 0)) {
            $anyHasBoundOrStagedState = $true
        }
        if (-not (Test-HasProp $d 'A1ProbeState') -or $null -eq $d.A1ProbeState) {
            return [pscustomobject]@{
                IsA1 = $true; CanInitiateHandback = $OwnerConfirmedDead; CanCommitCleanup = $false
                IoctlSubmitted = $true; LowerCompleted = $false; DrainConfirmed = $false; Reason = 'A1MissingProbeStateEvidence'
            }
        }
        $states.Add([pscustomobject]@{ Doc = $d; State = $d.A1ProbeState })
    }
    if ($states.Count -eq 0) {
        return [pscustomobject]@{
            IsA1 = $true; CanInitiateHandback = $OwnerConfirmedDead; CanCommitCleanup = $false
            IoctlSubmitted = $true; LowerCompleted = $false; DrainConfirmed = $false; Reason = 'A1MissingProbeStateEvidence'
        }
    }

    $subValues = [System.Collections.Generic.HashSet[bool]]::new()
    $idQuerySubValues = [System.Collections.Generic.HashSet[bool]]::new()
    $idQuerySeqSet = [System.Collections.Generic.HashSet[int]]::new()
    $idQueryInFlightSeqSet = [System.Collections.Generic.HashSet[int]]::new()
    $idQueryCompSeqSet = [System.Collections.Generic.HashSet[int]]::new()
    $reqGens = [System.Collections.Generic.HashSet[uint64]]::new()
    $instSet = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $pdoSet = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $arrSet = [System.Collections.Generic.HashSet[int64]]::new()
    $lowerCompAll = $true; $fwRejAll = $true; $localSetupAll = $true; $drainFlagAll = $true
    $anyContradictoryReplyFlags = $false; $rawReplyFlagsCompleteAll = $true
    $pdoVerifiedAll = $true; $anyPdoConflict = $false; $conflictSourceState = $null
    $anyOwnershipEvalPending = $false; $anyTargetVerdictPending = $false; $outerCancel = $false
    $idQueryCompAll = $true; $anyIdQueryUnknown = $false; $anyIdQueryCancelAttempted = $false; $anyIdQueryHandlesOpened = $false
    $validProdDrainCount = 0; $sendStartUtc = ''
    $perStateIdqTuples = [System.Collections.Generic.List[object]]::new()

    foreach ($pair in $states) {
        $d = $pair.Doc
        $s = $pair.State
        if (-not (Test-HasProp $s 'IoctlSubmitted') -or $null -eq $s.IoctlSubmitted) {
            return [pscustomobject]@{
                IsA1 = $true; CanInitiateHandback = $OwnerConfirmedDead; CanCommitCleanup = $false
                IoctlSubmitted = $true; LowerCompleted = $false; DrainConfirmed = $false; Reason = 'A1MissingIoctlSubmittedEvidence'
            }
        }
        [void]$subValues.Add([bool]$s.IoctlSubmitted)
        $recVerdict = if ((Test-HasProp $s 'IdentityQueryVerdict') -and $null -ne $s.IdentityQueryVerdict) { [string]$s.IdentityQueryVerdict } else { '' }
        $recTargetVerd = if ((Test-HasProp $s 'TargetOwnershipVerdict') -and $null -ne $s.TargetOwnershipVerdict) { [string]$s.TargetOwnershipVerdict }
                         elseif ((Test-HasProp $d 'TargetOwnershipVerdict') -and $null -ne $d.TargetOwnershipVerdict) { [string]$d.TargetOwnershipVerdict } else { '' }
        $recPendOpSeq = if ((Test-HasProp $s 'PendingVerdictOperationSequence') -and $null -ne $s.PendingVerdictOperationSequence) { [int]$s.PendingVerdictOperationSequence } else { 0 }
        $recUpperState = if ((Test-HasProp $s 'WrddUpperDispatchState') -and $null -ne $s.WrddUpperDispatchState) { [string]$s.WrddUpperDispatchState } else { '' }
        if (((Test-HasProp $d 'TargetPdoConflict') -and [bool]$d.TargetPdoConflict) -or
            ((Test-HasProp $d 'TargetEpochConflict') -and [bool]$d.TargetEpochConflict) -or
            ((Test-HasProp $s 'TargetPdoConflict') -and [bool]$s.TargetPdoConflict) -or
            ((Test-HasProp $s 'TargetEpochConflict') -and [bool]$s.TargetEpochConflict) -or
            $recVerdict -ceq 'TargetConflict' -or
            $recTargetVerd -ceq 'ConfirmedConflict') {
            $anyPdoConflict = $true
            if ($null -eq $conflictSourceState) { $conflictSourceState = $s }
        }
        $recIdQSub = ((Test-HasProp $s 'IdentityQuerySubmitted') -and [bool]$s.IdentityQuerySubmitted)
        $recIdQAtt = if ((Test-HasProp $s 'IdentityQueryAttempts') -and $null -ne $s.IdentityQueryAttempts) { [int]$s.IdentityQueryAttempts } else { 0 }
        $recIdQOpen = if ((Test-HasProp $s 'IdentityQueryHandlesOpened') -and $null -ne $s.IdentityQueryHandlesOpened) { [int]$s.IdentityQueryHandlesOpened } else { 0 }
        $recIdQSeq = if ((Test-HasProp $s 'IdentityQuerySequence') -and $null -ne $s.IdentityQuerySequence) { [int]$s.IdentityQuerySequence } else { 0 }
        $recIdQInFl = if ((Test-HasProp $s 'IdentityQueryInFlightSequence') -and $null -ne $s.IdentityQueryInFlightSequence) { [int]$s.IdentityQueryInFlightSequence } else { 0 }
        $recIdQCompSeq = if ((Test-HasProp $s 'IdentityQueryCompletedSequence') -and $null -ne $s.IdentityQueryCompletedSequence) { [int]$s.IdentityQueryCompletedSequence } else { 0 }
        $recIdQCompFlag = ((Test-HasProp $s 'IdentityQueryCompleted') -and [bool]$s.IdentityQueryCompleted)
        [void]$idQuerySeqSet.Add($recIdQSeq)
        [void]$idQueryInFlightSeqSet.Add($recIdQInFl)
        [void]$idQueryCompSeqSet.Add($recIdQCompSeq)
        $perStateIdqTuples.Add([pscustomobject]@{ Seq = $recIdQSeq; InFl = $recIdQInFl; Comp = $recIdQCompSeq; TargetVerdict = $recTargetVerd })
        if ($recVerdict -ceq 'PendingEvaluation' -and ($recIdQCompFlag -or ($recIdQSeq -gt 0 -and $recIdQInFl -eq 0))) {
            $anyOwnershipEvalPending = $true
        }
        if ($recIdQSub -or $recIdQAtt -gt 0 -or $recIdQOpen -gt 0 -or $recIdQSeq -gt 0 -or $recIdQInFl -gt 0) {
            [void]$idQuerySubValues.Add($true)
            $anyIdQueryHandlesOpened = $true
        } else {
            [void]$idQuerySubValues.Add($false)
        }
        $recSeqUnsettled = ($recIdQInFl -gt 0 -or ($recIdQSeq -gt 0 -and $recIdQCompSeq -lt $recIdQSeq))
        if (((Test-HasProp $s 'IdentityQueryUnknownInFlight') -and [bool]$s.IdentityQueryUnknownInFlight) -or $recSeqUnsettled) {
            $anyIdQueryUnknown = $true
            $idQueryCompAll = $false
        }
        $recPdoVer = ((Test-HasProp $s 'TargetPdoVerified') -and [bool]$s.TargetPdoVerified)
        if ($recTargetVerd -in @('PendingVerdict', 'VerdictUnavailable') -or
            $recPendOpSeq -gt 0 -or
            $recVerdict -in @('InFlight', 'PendingEvaluation', 'UnknownInFlight') -or
            $recSeqUnsettled -or
            ((Test-HasProp $s 'IdentityQueryUnknownInFlight') -and [bool]$s.IdentityQueryUnknownInFlight) -or
            ([bool]$s.IoctlSubmitted -and $recUpperState -in @('PreTransportCommittedUpperEntryUnconfirmed', 'TransportEnteredPendingReturn', 'ConfirmedSent') -and (-not $recPdoVer) -and $recTargetVerd -cne 'ConfirmedSameTarget')) {
            $anyTargetVerdictPending = $true
        }
        if ((Test-HasProp $s 'IdentityQueryCancelAttempted') -and [bool]$s.IdentityQueryCancelAttempted) { $anyIdQueryCancelAttempted = $true }
        if (-not $recIdQCompFlag) { $idQueryCompAll = $false }
        if ((Test-HasProp $s 'OuterCancelAttempted') -and [bool]$s.OuterCancelAttempted) { $outerCancel = $true }
        if ((Test-HasProp $s 'RequestGeneration') -and $null -ne $s.RequestGeneration) { [void]$reqGens.Add([uint64]$s.RequestGeneration) }
        if ((Test-HasProp $s 'TargetInstanceId') -and -not [string]::IsNullOrWhiteSpace([string]$s.TargetInstanceId)) { [void]$instSet.Add([string]$s.TargetInstanceId) }
        if ((Test-HasProp $s 'TargetPdoName') -and -not [string]::IsNullOrWhiteSpace([string]$s.TargetPdoName)) { [void]$pdoSet.Add([string]$s.TargetPdoName) }
        if ((Test-HasProp $s 'BoundArrivalFileTimeUtc') -and $null -ne $s.BoundArrivalFileTimeUtc -and "$($s.BoundArrivalFileTimeUtc)" -ne '') {
            try { $vFt = [int64]$s.BoundArrivalFileTimeUtc; if ($vFt -gt 0L) { [void]$arrSet.Add($vFt) } } catch {}
        }
        if ((Test-HasProp $d 'BoundArrivalFileTimeUtc') -and $null -ne $d.BoundArrivalFileTimeUtc -and "$($d.BoundArrivalFileTimeUtc)" -ne '') {
            try { $topFt = [int64]$d.BoundArrivalFileTimeUtc; if ($topFt -gt 0L) { [void]$arrSet.Add($topFt) } } catch {}
        }
        if ([string]::IsNullOrWhiteSpace($sendStartUtc)) {
            if ((Test-HasProp $s 'IoctlSendStartUtc') -and -not [string]::IsNullOrWhiteSpace([string]$s.IoctlSendStartUtc)) {
                $sendStartUtc = [string]$s.IoctlSendStartUtc
            } elseif ((Test-HasProp $s 'IdentityQueryStartUtc') -and -not [string]::IsNullOrWhiteSpace([string]$s.IdentityQueryStartUtc)) {
                $sendStartUtc = [string]$s.IdentityQueryStartUtc
            } elseif ((Test-HasProp $s 'Timeline') -and $null -ne $s.Timeline -and (Test-HasProp $s.Timeline 'IoctlSendStartUtc')) {
                $sendStartUtc = [string]$s.Timeline.IoctlSendStartUtc
            }
        }
        $recLowerComp = ((Test-HasProp $s 'LowerCompletionObserved') -and [bool]$s.LowerCompletionObserved)
        $recFwRej = ((Test-HasProp $s 'LowerFrameworkRejected') -and [bool]$s.LowerFrameworkRejected)
        $recLocalFail = ((Test-HasProp $s 'LocalSetupFailed') -and [bool]$s.LocalSetupFailed)
        $recLowerState = if ((Test-HasProp $s 'WrddLowerDispatchState') -and $null -ne $s.WrddLowerDispatchState) { [string]$s.WrddLowerDispatchState } else { '' }
        $recFlagsExplicitBad = ((Test-HasProp $s 'WrddReplyFlagsConsistent') -and $null -ne $s.WrddReplyFlagsConsistent -and (-not [bool]$s.WrddReplyFlagsConsistent))
        $recOpExplicitBad = ((Test-HasProp $s 'WrddReplyOperationMatched') -and $null -ne $s.WrddReplyOperationMatched -and (-not [bool]$s.WrddReplyOperationMatched))
        # R32 P1-2 & R33 P1-1: Validate BOTH derived flags AND persisted 5-bit raw ABI reply flags
        # (including ReplyCompletionStatusValid == true && ReplyActualCompletionObserved == false -> contradictory!)
        # on EVERY on-disk record BEFORE trusting LowerFrameworkRejected, LowerCompletionObserved, or LocalSetupFailed!
        $hasRawFmt = ((Test-HasProp $s 'ReplyRequestFormatted') -and $null -ne $s.ReplyRequestFormatted)
        $hasRawSub = ((Test-HasProp $s 'ReplyRequestSubmitted') -and $null -ne $s.ReplyRequestSubmitted)
        $hasRawFw  = ((Test-HasProp $s 'ReplyFrameworkRejectedBeforeForward') -and $null -ne $s.ReplyFrameworkRejectedBeforeForward)
        $hasRawAct = ((Test-HasProp $s 'ReplyActualCompletionObserved') -and $null -ne $s.ReplyActualCompletionObserved)
        $hasRawCsv = ((Test-HasProp $s 'ReplyCompletionStatusValid') -and $null -ne $s.ReplyCompletionStatusValid)
        if ($hasRawFmt -and $hasRawSub -and $hasRawFw -and $hasRawAct -and $hasRawCsv) {
            $rf = [bool]$s.ReplyRequestFormatted
            $rs = [bool]$s.ReplyRequestSubmitted
            $rfw = [bool]$s.ReplyFrameworkRejectedBeforeForward
            $rac = [bool]$s.ReplyActualCompletionObserved
            $rcsv = [bool]$s.ReplyCompletionStatusValid
            $raw5Valid = $false
            if ($rcsv -and (-not $rac)) {
                $raw5Valid = $false
            } elseif ((-not $rf) -and (-not $rs) -and (-not $rfw) -and (-not $rac) -and (-not $rcsv)) {
                $raw5Valid = $true # LocalSetupFailed
            } elseif ($rf -and (-not $rs) -and $rfw -and (-not $rac) -and (-not $rcsv)) {
                $raw5Valid = $true # FrameworkRejectedBeforeForward
            } elseif ($rf -and $rs -and (-not $rfw) -and (-not $rac) -and (-not $rcsv)) {
                $raw5Valid = $true # SubmittedInFlight
            } elseif ($rf -and $rs -and (-not $rfw) -and $rac) {
                $raw5Valid = $true # SubmittedLowerCompleted (CompletionStatusValid may be true or false)
            }
            if ((-not $raw5Valid) -or
                ($recLowerComp -and (-not ($rf -and $rs -and (-not $rfw) -and $rac))) -or
                ($recFwRej -and (-not ($rf -and (-not $rs) -and $rfw -and (-not $rac) -and (-not $rcsv)))) -or
                ($recLocalFail -and (-not ((-not $rf) -and (-not $rs) -and (-not $rfw) -and (-not $rac) -and (-not $rcsv))))) {
                $anyContradictoryReplyFlags = $true
            }
        } else {
            # Legacy disk (e.g. .54) or pre-reply state lacking complete 5-bit raw reply flags:
            # NEVER trust derived LowerFrameworkRejected/LowerCompletionObserved/LocalSetupFailed without independent drain!
            $rawReplyFlagsCompleteAll = $false
            if ($hasRawCsv -and [bool]$s.ReplyCompletionStatusValid) {
                if (($hasRawAct -and (-not [bool]$s.ReplyActualCompletionObserved)) -or (-not $recLowerComp)) {
                    $anyContradictoryReplyFlags = $true
                }
            }
        }
        if ($recFlagsExplicitBad -or
            $recOpExplicitBad -or
            ($recLowerState -in @('UnknownContradictoryReplyFlags', 'UnknownUnattributedReply')) -or
            ($recLowerComp -and $recFwRej) -or
            ($recLowerComp -and $recLocalFail) -or
            ($recFwRej -and $recLocalFail) -or
            ($recFwRej -and $recLowerState -in @('ConfirmedForwardedLowerPending', 'ConfirmedForwardedAndLowerCompleted', 'UnknownPendingDriverReply')) -or
            ($recLocalFail -and $recLowerState -in @('ConfirmedForwardedLowerPending', 'ConfirmedForwardedAndLowerCompleted', 'UnknownPendingDriverReply')) -or
            ($recLowerComp -and $recLowerState -in @('ConfirmedNotForwarded', 'ConfirmedForwardedLowerPending', 'UnknownPendingDriverReply'))) {
            $anyContradictoryReplyFlags = $true
        }
        if (-not $recLowerComp) { $lowerCompAll = $false }
        if (-not $recFwRej) { $fwRejAll = $false }
        if (-not $recLocalFail) { $localSetupAll = $false }
        if (-not ((Test-HasProp $s 'SafeRemoveOrDrainConfirmed') -and [bool]$s.SafeRemoveOrDrainConfirmed)) { $drainFlagAll = $false }
        if (-not $recPdoVer) { $pdoVerifiedAll = $false }
    }

    if ($anyPdoConflict) {
        $healSib = Sync-A1ConflictMarkerToUnlockedRecords -InstanceId $effInst -SessionId $expectedSess -Generation $expectedGen -ManifestPath $ManifestPath -LedgerPath $LedgerPath -ConflictInfo $conflictSourceState
        return [pscustomobject]@{
            IsA1 = $true; CanInitiateHandback = $false; CanCommitCleanup = $false
            IoctlSubmitted = $true; LowerCompleted = $false; DrainConfirmed = $false
            Reason = 'A1TargetPdoConflictPending'; ConflictHealVerification = $healSib
        }
    }
    if ($unreadableCanonRoles.Count -gt 0) {
        return [pscustomobject]@{
            IsA1 = $true; CanInitiateHandback = $false; CanCommitCleanup = $false
            IoctlSubmitted = $true; LowerCompleted = $false; DrainConfirmed = $false
            Reason = 'A1CanonicalRecordUnreadable'; UnreadableRoles = $unreadableCanonRoles.ToArray()
        }
    }
    if ($anyOwnershipEvalPending) {
        return [pscustomobject]@{
            IsA1 = $true; CanInitiateHandback = $false; CanCommitCleanup = $false
            IoctlSubmitted = $true; LowerCompleted = $false; DrainConfirmed = $false; Reason = 'A1IdentityQueryOwnershipEvaluationPending'
        }
    }
    if ($subValues.Count -gt 1 -or $reqGens.Count -gt 1 -or $instSet.Count -gt 1 -or $pdoSet.Count -gt 1 -or $arrSet.Count -gt 1) {
        return [pscustomobject]@{
            IsA1 = $true; CanInitiateHandback = $OwnerConfirmedDead; CanCommitCleanup = $false
            IoctlSubmitted = $true; LowerCompleted = $false; DrainConfirmed = $false; Reason = 'A1ConflictingProbeStateAcrossRecords'
        }
    }
    $singleReqGen = if ($reqGens.Count -eq 1) { @($reqGens)[0] } else { [uint64]0 }
    $singleInst = if ($instSet.Count -eq 1) { @($instSet)[0] } else { $effInst }
    $singlePdo = if ($pdoSet.Count -eq 1) { @($pdoSet)[0] } else { '' }
    $singleArr = if ($arrSet.Count -eq 1) { @($arrSet)[0] } else { 0L }

    # Validate ProductionDrainEvidence on EVERY present record when present
    if ($drainFlagAll) {
        foreach ($pair in $states) {
            $s = $pair.State
            if ((Test-HasProp $s 'ProductionDrainEvidence') -and $null -ne $s.ProductionDrainEvidence) {
                $evChk = Test-A1DrainEvidenceValid -Evidence $s.ProductionDrainEvidence `
                    -ExpectedSessionId $expectedSess -ExpectedRequestGeneration $singleReqGen `
                    -ExpectedInstanceId $singleInst -ExpectedPdoName $singlePdo `
                    -ExpectedArrivalFileTimeUtc $singleArr -IoctlSendStartUtc $sendStartUtc
                if ($evChk.Valid) { $validProdDrainCount++ }
            }
        }
    }
    $prodDrainUnanimous = ($drainFlagAll -and $validProdDrainCount -eq $states.Count -and $states.Count -gt 0)

    # Shared bounded pre-PnP-read refusal evaluator for Test-A1SessionCleanupEligibility (Ready p=1, BeforePreSubmit p=2, BeforeWrddDispatch p=3)
    $isBoundedPrePnpRefusalElig = $false
    if ($presentRoles.Contains('Manifest') -and $presentRoles.Contains('Ledger') -and $presentRoles.Contains('DeviceIndex')) {
        $mSP = $docsByRole['Manifest'].A1ProbeState; $lSP = $docsByRole['Ledger'].A1ProbeState; $iSP = $docsByRole['DeviceIndex'].A1ProbeState
        if ($null -ne $mSP -and $null -ne $lSP -and $null -ne $iSP) {
            $all3Elig = @($mSP, $lSP, $iSP)
            $pnpValsE = @(foreach ($x in $all3Elig) { if ((Test-HasProp $x 'LivePnpReadSequence') -and $null -ne $x.LivePnpReadSequence) { [int]$x.LivePnpReadSequence } else { 0 } })
            $maxPE = ($pnpValsE | Measure-Object -Maximum).Maximum
            if ($maxPE -ge 1) {
                $cPrevE = 0; $cCurE = 0; $allCurRefE = $true; $okE = $true
                $unsafeUpE = @('PreTransportCommittedUpperEntryUnconfirmed', 'TransportEnteredPendingReturn', 'ConfirmedSent')
                foreach ($x in $all3Elig) {
                    $xp = if ((Test-HasProp $x 'LivePnpReadSequence') -and $null -ne $x.LivePnpReadSequence) { [int]$x.LivePnpReadSequence } else { 0 }
                    $xUp = if ((Test-HasProp $x 'WrddUpperDispatchState') -and $null -ne $x.WrddUpperDispatchState) { [string]$x.WrddUpperDispatchState } else { '' }
                    if ($xUp -in $unsafeUpE) { $okE = $false; break }
                    if ($xp -eq $maxPE) {
                        $cCurE++
                        $xKind = if ((Test-HasProp $x 'PendingVerdictOperationKind') -and $null -ne $x.PendingVerdictOperationKind) { [string]$x.PendingVerdictOperationKind } else { '' }
                        $xInFl = if ((Test-HasProp $x 'IdentityQueryInFlightSequence') -and $null -ne $x.IdentityQueryInFlightSequence) { [int]$x.IdentityQueryInFlightSequence } else { 0 }
                        if ($xKind -cne 'LivePnpRead' -or $xInFl -ne 0) { $okE = $false; break }
                        $xRef = ((Test-HasProp $x 'PreReadRefusalAbortedBeforeObservation') -and [bool]$x.PreReadRefusalAbortedBeforeObservation)
                        $xRefSeq = if ((Test-HasProp $x 'PreReadRefusalSequence') -and $null -ne $x.PreReadRefusalSequence) { [int]$x.PreReadRefusalSequence } else { 0 }
                        $xLow = if ((Test-HasProp $x 'WrddLowerDispatchState') -and $null -ne $x.WrddLowerDispatchState) { [string]$x.WrddLowerDispatchState } else { '' }
                        if ($xRef) {
                            if ($xRefSeq -ne $maxPE -or $xUp -cne 'ConfirmedNotSent' -or $xLow -cne 'ConfirmedNotForwarded') { $okE = $false; break }
                        } else {
                            $allCurRefE = $false
                        }
                    } elseif ($xp -eq ($maxPE - 1)) {
                        $cPrevE++
                    } else { $okE = $false; break }
                }
                if ($okE -and $cPrevE -ge 1 -and $cCurE -ge 1) {
                    $allCurRefQ1 = $allCurRefE
                    foreach ($x in $all3Elig) {
                        $xp = if ((Test-HasProp $x 'LivePnpReadSequence') -and $null -ne $x.LivePnpReadSequence) { [int]$x.LivePnpReadSequence } else { 0 }
                        if ($xp -eq $maxPE) {
                            $xComp = if ((Test-HasProp $x 'IdentityQueryCompletedSequence') -and $null -ne $x.IdentityQueryCompletedSequence) { [int]$x.IdentityQueryCompletedSequence } else { 0 }
                            $xQv = if ((Test-HasProp $x 'IdentityQueryVerdict') -and $null -ne $x.IdentityQueryVerdict) { [string]$x.IdentityQueryVerdict } else { '' }
                            if (-not ($xComp -ge 1 -and $xQv -ceq 'VerifiedSameTarget')) { $allCurRefQ1 = $false }
                        }
                    }
                    foreach ($x in $all3Elig) {
                        $xp = if ((Test-HasProp $x 'LivePnpReadSequence') -and $null -ne $x.LivePnpReadSequence) { [int]$x.LivePnpReadSequence } else { 0 }
                        if ($xp -eq ($maxPE - 1)) {
                            $xV = if ((Test-HasProp $x 'TargetOwnershipVerdict') -and $null -ne $x.TargetOwnershipVerdict) { [string]$x.TargetOwnershipVerdict } else { 'ConfirmedSameTarget' }
                            $xInFl = if ((Test-HasProp $x 'IdentityQueryInFlightSequence') -and $null -ne $x.IdentityQueryInFlightSequence) { [int]$x.IdentityQueryInFlightSequence } else { 0 }
                            $xSeq = if ((Test-HasProp $x 'IdentityQuerySequence') -and $null -ne $x.IdentityQuerySequence) { [int]$x.IdentityQuerySequence } else { 0 }
                            $xSub = ((Test-HasProp $x 'IoctlSubmitted') -and [bool]$x.IoctlSubmitted)
                            $pOk = ($xV -ceq 'ConfirmedSameTarget' -and $xInFl -eq 0)
                            if (-not $pOk -and $maxPE -eq 1 -and (-not $xSub) -and $xSeq -eq 1 -and $xInFl -eq 1 -and $allCurRefQ1) { $pOk = $true }
                            if (-not $pOk) { $okE = $false; break }
                            if ($xSub -and (-not $allCurRefE)) { $okE = $false; break }
                        }
                    }
                    if ($okE -and (-not $allCurRefE)) {
                        $mPE = if ((Test-HasProp $mSP 'LivePnpReadSequence') -and $null -ne $mSP.LivePnpReadSequence) { [int]$mSP.LivePnpReadSequence } else { 0 }
                        if ($mPE -ne ($maxPE - 1) -or [bool]$mSP.IoctlSubmitted -or [bool]$lSP.IoctlSubmitted -or [bool]$iSP.IoctlSubmitted) { $okE = $false }
                    }
                    if ($okE) { $isBoundedPrePnpRefusalElig = $true }
                }
            }
        }
    }

    if ($idQuerySubValues.Count -gt 1 -or $idQuerySeqSet.Count -gt 1 -or $idQueryInFlightSeqSet.Count -gt 1 -or $idQueryCompSeqSet.Count -gt 1) {
        # R28/R29/R31: Allow bounded safe convergence ONLY when ALL 3 canonical records (including Manifest!) are present,
        # zero conflict exists, AND either (a) pre-query refusal proven by Manifest at Seq=k-1 ConfirmedSameTarget with
        # IoctlSubmitted=false, OR (b) Ready pre-PnP-read refusal proven by explicit PreReadRefusalAbortedBeforeObservation!
        $isSafePartialPreQuery = $false
        if ($presentRoles.Contains('Manifest') -and $presentRoles.Contains('Ledger') -and $presentRoles.Contains('DeviceIndex') -and (-not $subValues.Contains($true))) {
            $mS = $docsByRole['Manifest'].A1ProbeState; $lS = $docsByRole['Ledger'].A1ProbeState; $iS = $docsByRole['DeviceIndex'].A1ProbeState
            if ($null -ne $mS -and $null -ne $lS -and $null -ne $iS) {
                $mSeq = [int]$mS.IdentityQuerySequence; $mInFl = [int]$mS.IdentityQueryInFlightSequence; $mComp = [int]$mS.IdentityQueryCompletedSequence
                $lSeq = [int]$lS.IdentityQuerySequence; $lInFl = [int]$lS.IdentityQueryInFlightSequence; $lComp = [int]$lS.IdentityQueryCompletedSequence
                $iSeq = [int]$iS.IdentityQuerySequence; $iInFl = [int]$iS.IdentityQueryInFlightSequence; $iComp = [int]$iS.IdentityQueryCompletedSequence
                $mVerd = if ((Test-HasProp $mS 'TargetOwnershipVerdict') -and $null -ne $mS.TargetOwnershipVerdict) { [string]$mS.TargetOwnershipVerdict } else { 'ConfirmedSameTarget' }
                if ($mInFl -eq 0 -and $mComp -eq $mSeq -and $mVerd -ceq 'ConfirmedSameTarget' -and
                    $lSeq -eq ($mSeq + 1) -and $lInFl -eq $lSeq -and $lComp -eq $mSeq -and
                    $iSeq -eq ($mSeq + 1) -and $iInFl -eq $iSeq -and $iComp -eq $mSeq) {
                    $isSafePartialPreQuery = $true
                }
            }
        }
        if ($isSafePartialPreQuery -or $isBoundedPrePnpRefusalElig) {
            if ($prodDrainUnanimous) {
                return [pscustomobject]@{
                    IsA1 = $true; CanInitiateHandback = $true; CanCommitCleanup = $true
                    IoctlSubmitted = $false; IdentityQuerySubmitted = $true; IdentityQueryCompleted = $false
                    IdentityQueryUnknownInFlight = $false; LowerCompleted = $false; DrainConfirmed = $true
                    Reason = 'A1CompletionOrDrainConfirmed'
                }
            }
            $partReason = if ($isBoundedPrePnpRefusalElig) { 'A1PreReadRefusalDrainUnconfirmed' } else { 'A1PartialPreQuerySequenceDrainUnconfirmed' }
            return [pscustomobject]@{
                IsA1 = $true; CanInitiateHandback = $OwnerConfirmedDead; CanCommitCleanup = $false
                IoctlSubmitted = $false; IdentityQuerySubmitted = $true; IdentityQueryCompleted = $false
                IdentityQueryUnknownInFlight = (-not $isBoundedPrePnpRefusalElig); LowerCompleted = $false; DrainConfirmed = $false
                Reason = $partReason
            }
        }
        return [pscustomobject]@{
            IsA1 = $true; CanInitiateHandback = $false; CanCommitCleanup = $false
            IoctlSubmitted = $true; LowerCompleted = $false; DrainConfirmed = $false; Reason = 'A1ConflictingProbeStateAcrossRecords'
        }
    }

    $submitted = $subValues.Contains($true)
    $idQuerySubmitted = ($idQuerySubValues.Contains($true) -or $anyIdQueryUnknown -or $anyIdQueryHandlesOpened)
    $localNeverForwarded = ((-not $anyContradictoryReplyFlags) -and $rawReplyFlagsCompleteAll -and $localSetupAll -and $pdoVerifiedAll -and $presentRoles.Contains('Manifest') -and (-not $anyIdQueryUnknown))
    $lowerDone = ((-not $anyContradictoryReplyFlags) -and $rawReplyFlagsCompleteAll -and ($lowerCompAll -or $fwRejAll) -and $pdoVerifiedAll -and (-not $anyIdQueryUnknown))

    # R29/R30/R31 P1-1 & P2-2: Strict Target Ownership Verdict gate for cross-process recovery!
    # Whenever a LivePnpRead, QUERY, or WRDD entered with TargetOwnershipVerdict='PendingVerdict' (and NO confirmed
    # same-target lower completion was persisted), cross-process recovery CANNOT infer target safety from drain alone!
    # Exception: bounded partial pre-PnP-read refusal ONLY when ALL 3 canonical files (including Manifest) prove
    # PnP read #p never armed 3/3 and host recorded PreReadRefusalAbortedBeforeObservation before reading/sending.
    if ($anyTargetVerdictPending -and (-not $lowerDone) -and (-not $localNeverForwarded)) {
        if ($isBoundedPrePnpRefusalElig) {
            if ($prodDrainUnanimous) {
                return [pscustomobject]@{
                    IsA1 = $true; CanInitiateHandback = $true; CanCommitCleanup = $true
                    IoctlSubmitted = $false; IdentityQuerySubmitted = $idQuerySubmitted; IdentityQueryCompleted = $idQueryCompAll
                    IdentityQueryUnknownInFlight = $false; LowerCompleted = $false; DrainConfirmed = $true
                    Reason = 'A1CompletionOrDrainConfirmed'
                }
            }
            return [pscustomobject]@{
                IsA1 = $true; CanInitiateHandback = $OwnerConfirmedDead; CanCommitCleanup = $false
                IoctlSubmitted = $false; IdentityQuerySubmitted = $idQuerySubmitted; IdentityQueryCompleted = $idQueryCompAll
                IdentityQueryUnknownInFlight = $false; LowerCompleted = $false; DrainConfirmed = $false
                Reason = 'A1PreReadRefusalDrainUnconfirmed'
            }
        }
        if ($OwnerConfirmedDead) {
            return [pscustomobject]@{
                IsA1 = $true; CanInitiateHandback = $false; CanCommitCleanup = $false
                IoctlSubmitted = $submitted; IdentityQuerySubmitted = $idQuerySubmitted
                IdentityQueryCompleted = ($idQuerySubmitted -and $idQueryCompAll -and (-not $anyIdQueryUnknown))
                IdentityQueryUnknownInFlight = $anyIdQueryUnknown
                LowerCompleted = $false; DrainConfirmed = $false
                Reason = 'A1TargetVerdictUnavailable'
            }
        }
        $canSelfHb = ($outerCancel -or $anyIdQueryCancelAttempted)
        $selfPendReason = if ($anyIdQueryUnknown) {
            if ($canSelfHb) { 'A1IdentityQueryInFlightDrainUnconfirmed' } else { 'A1IdentityQueryInFlightUnsafeToHandback' }
        } else {
            if ($canSelfHb) { 'A1DrainOrCompletionUnconfirmed' } else { 'A1InFlightUnsafeToHandback' }
        }
        return [pscustomobject]@{
            IsA1 = $true; CanInitiateHandback = $canSelfHb; CanCommitCleanup = $false
            IoctlSubmitted = $submitted; IdentityQuerySubmitted = $idQuerySubmitted
            IdentityQueryCompleted = ($idQuerySubmitted -and $idQueryCompAll -and (-not $anyIdQueryUnknown))
            IdentityQueryUnknownInFlight = $anyIdQueryUnknown
            LowerCompleted = $false; DrainConfirmed = $false
            Reason = $selfPendReason
        }
    }

    if ((-not $submitted) -and (-not $anyContradictoryReplyFlags)) {
        $idQueryConfirmedDone = ($idQuerySubmitted -and $idQueryCompAll -and (-not $anyIdQueryUnknown))
        $hasAllThree = ($presentRoles.Contains('Manifest') -and $presentRoles.Contains('Ledger') -and $presentRoles.Contains('DeviceIndex'))
        if ($hasAllThree) {
            $cleanPreReason = if ($idQuerySubmitted) { 'A1IdentityQueryCompletedWrddNeverSubmitted' } else { 'A1NeverSubmittedIoctl' }
            return [pscustomobject]@{
                IsA1 = $true; CanInitiateHandback = $true; CanCommitCleanup = $true
                IoctlSubmitted = $false; IdentityQuerySubmitted = $idQuerySubmitted; IdentityQueryCompleted = $idQueryConfirmedDone
                IdentityQueryUnknownInFlight = $false; LowerCompleted = $false; DrainConfirmed = $true; Reason = $cleanPreReason
            }
        }
        if ($prodDrainUnanimous) {
            return [pscustomobject]@{
                IsA1 = $true; CanInitiateHandback = $true; CanCommitCleanup = $true
                IoctlSubmitted = $false; IdentityQuerySubmitted = $idQuerySubmitted; IdentityQueryCompleted = $idQueryConfirmedDone
                IdentityQueryUnknownInFlight = $false; LowerCompleted = $false; DrainConfirmed = $true; Reason = 'A1CompletionOrDrainConfirmed'
            }
        }
        if ($anyHasBoundOrStagedState) {
            return [pscustomobject]@{
                IsA1 = $true; CanInitiateHandback = $OwnerConfirmedDead; CanCommitCleanup = $false
                IoctlSubmitted = $true; IdentityQuerySubmitted = $idQuerySubmitted; IdentityQueryCompleted = $idQueryConfirmedDone
                IdentityQueryUnknownInFlight = $false; LowerCompleted = $false; DrainConfirmed = $false; Reason = 'A1MissingManifestCannotProveNeverSubmitted'
            }
        }
        return [pscustomobject]@{
            IsA1 = $true; CanInitiateHandback = $true; CanCommitCleanup = $true
            IoctlSubmitted = $false; IdentityQuerySubmitted = $false; IdentityQueryCompleted = $false
            IdentityQueryUnknownInFlight = $false; LowerCompleted = $false; DrainConfirmed = $true; Reason = 'A1NeverSubmittedIoctl'
        }
    }

    $canHandback = ($lowerDone -or $localNeverForwarded -or $prodDrainUnanimous -or $outerCancel -or $anyIdQueryCancelAttempted -or $OwnerConfirmedDead)
    $canCleanup = ($lowerDone -or $localNeverForwarded -or $prodDrainUnanimous)
    $reason = if ($localNeverForwarded) {
        'A1LocalSetupNeverForwarded'
    } elseif ($canCleanup) {
        'A1CompletionOrDrainConfirmed'
    } elseif ($anyIdQueryUnknown) {
        if ($canHandback) { 'A1IdentityQueryInFlightDrainUnconfirmed' } else { 'A1IdentityQueryInFlightUnsafeToHandback' }
    } elseif (($lowerCompAll -or $fwRejAll) -and -not $pdoVerifiedAll) {
        'A1UnverifiedPdoCannotConfirmCompletion'
    } elseif ($canHandback) {
        'A1DrainOrCompletionUnconfirmed'
    } else {
        'A1InFlightUnsafeToHandback'
    }
    return [pscustomobject]@{
        IsA1 = $true
        CanInitiateHandback = $canHandback
        CanCommitCleanup = $canCleanup
        IoctlSubmitted = $true
        IdentityQuerySubmitted = $idQuerySubmitted
        IdentityQueryCompleted = ($idQuerySubmitted -and $idQueryCompAll -and (-not $anyIdQueryUnknown))
        IdentityQueryUnknownInFlight = $anyIdQueryUnknown
        LowerCompleted = $lowerDone
        DrainConfirmed = ($lowerDone -or $localNeverForwarded -or $prodDrainUnanimous)
        Reason = $reason
    }
}

function Test-A1PreHandbackAuthorization(
    $Record,
    $CurrentProps,
    [string]$ManifestPath = '',
    [string]$LedgerPath = '',
    [string]$InstanceId = '',
    [bool]$OwnerConfirmedDead = $false
) {
    $effInst = if (-not [string]::IsNullOrWhiteSpace($InstanceId)) {
        $InstanceId
    } elseif ($null -ne $Record -and (Test-HasProp $Record 'InstanceId') -and -not [string]::IsNullOrWhiteSpace([string]$Record.InstanceId)) {
        [string]$Record.InstanceId
    } else { '' }
    $curPdo = if ($null -ne $CurrentProps -and (Test-HasProp $CurrentProps 'PDOName') -and $null -ne $CurrentProps.PDOName) {
        ([string]$CurrentProps.PDOName).Trim()
    } else { '' }

    $gate = Test-A1SessionCleanupEligibility -Record $Record -ManifestPath $ManifestPath `
        -LedgerPath $LedgerPath -InstanceId $effInst -OwnerConfirmedDead $OwnerConfirmedDead
    if (-not $gate.IsA1) {
        return [pscustomobject]@{
            IsA1 = $false
            Allowed = $true
            Reason = 'NotA1Session'
            RecordedTargetPdoName = $null
            CurrentPdoName = $curPdo
            CleanupEligibility = $gate
        }
    }
    if (-not $gate.CanInitiateHandback) {
        return [pscustomobject]@{
            IsA1 = $true
            Allowed = $false
            Reason = [string]$gate.Reason
            RecordedTargetPdoName = $null
            CurrentPdoName = $curPdo
            CleanupEligibility = $gate
        }
    }

    $idxPath = if (-not [string]::IsNullOrWhiteSpace($effInst)) { Get-CanonicalDeviceIndexPath $effInst } else { '' }
    $expectedSess = if ($null -ne $Record -and (Test-HasProp $Record 'SessionId')) { [string]$Record.SessionId } else { '' }
    $pdoSet = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $checkedDocs = [System.Collections.Generic.List[object]]::new()
    foreach ($p in @($ManifestPath, $LedgerPath, $idxPath)) {
        if ([string]::IsNullOrWhiteSpace($p) -or -not (Test-Path -LiteralPath $p -PathType Leaf)) { continue }
        try {
            $d = [IO.File]::ReadAllText($p, [Text.Encoding]::UTF8) | ConvertFrom-Json
            if ($null -ne $d) {
                if ([string]::IsNullOrWhiteSpace($expectedSess) -and (Test-HasProp $d 'SessionId')) {
                    $expectedSess = [string]$d.SessionId
                }
                if ([string]::IsNullOrWhiteSpace($expectedSess) -or [string]$d.SessionId -ceq $expectedSess) {
                    $checkedDocs.Add($d)
                }
            }
        } catch {}
    }
    if ($checkedDocs.Count -eq 0 -and $null -ne $Record) { $checkedDocs.Add($Record) }
    foreach ($d in $checkedDocs) {
        if ((Test-HasProp $d 'TargetPdoName') -and -not [string]::IsNullOrWhiteSpace([string]$d.TargetPdoName)) {
            [void]$pdoSet.Add(([string]$d.TargetPdoName).Trim())
        }
        if ((Test-HasProp $d 'A1ProbeState') -and $null -ne $d.A1ProbeState -and
            (Test-HasProp $d.A1ProbeState 'TargetPdoName') -and -not [string]::IsNullOrWhiteSpace([string]$d.A1ProbeState.TargetPdoName)) {
            [void]$pdoSet.Add(([string]$d.A1ProbeState.TargetPdoName).Trim())
        }
    }
    if ($pdoSet.Count -gt 1) {
        return [pscustomobject]@{
            IsA1 = $true
            Allowed = $false
            Reason = 'A1ConflictingTargetPdoAcrossRecords'
            RecordedTargetPdoName = (@($pdoSet) -join ';')
            CurrentPdoName = $curPdo
            CleanupEligibility = $gate
        }
    }
    if ($pdoSet.Count -eq 0) {
        return [pscustomobject]@{
            IsA1 = $true
            Allowed = $false
            Reason = 'A1MissingRecordedTargetPdo'
            RecordedTargetPdoName = ''
            CurrentPdoName = $curPdo
            CleanupEligibility = $gate
        }
    }
    $recordedPdo = @($pdoSet)[0]
    if ($recordedPdo -notmatch '\A\\Device\\[^\s]+\z') {
        return [pscustomobject]@{
            IsA1 = $true
            Allowed = $false
            Reason = 'A1InvalidRecordedTargetPdo'
            RecordedTargetPdoName = $recordedPdo
            CurrentPdoName = $curPdo
            CleanupEligibility = $gate
        }
    }
    if ([string]::IsNullOrWhiteSpace($curPdo) -or $curPdo -notmatch '\A\\Device\\[^\s]+\z' -or
        -not [string]::Equals($curPdo, $recordedPdo, [StringComparison]::OrdinalIgnoreCase)) {
        return [pscustomobject]@{
            IsA1 = $true
            Allowed = $false
            Reason = 'A1CurrentTargetPdoMismatch'
            RecordedTargetPdoName = $recordedPdo
            CurrentPdoName = $curPdo
            CleanupEligibility = $gate
        }
    }
    return [pscustomobject]@{
        IsA1 = $true
        Allowed = $true
        Reason = [string]$gate.Reason
        RecordedTargetPdoName = $recordedPdo
        CurrentPdoName = $curPdo
        CleanupEligibility = $gate
    }
}

function Update-SessionWatchdogStage(
    $WatchdogHandle,
    [string]$Stage = '',
    [string]$PublishedInf = '',
    [string]$PackageIdentity = '',
    [nullable[bool]]$AddedPackage = $null,
    [object[]]$AddedCertificates = $null,
    [nullable[bool]]$PackageCleaned = $null,
    [nullable[bool]]$CertificatesCleaned = $null,
    [nullable[int64]]$BoundArrivalFileTimeUtc = $null,
    [string]$LastRecoveryReason = '',
    [string]$LastRecoveryDetail = '',
    [string]$SessionKind = '',
    [string]$TargetPdoName = '',
    $A1ProbeState = $null,
    [switch]$RequireAllThreeRecords
) {
    if ($null -eq $WatchdogHandle) { return }
    $instId = if ($WatchdogHandle.PSObject.Properties['InstanceId'] -and $WatchdogHandle.InstanceId) {
        [string]$WatchdogHandle.InstanceId
    } else { '' }
    if ([string]::IsNullOrWhiteSpace($instId)) { return }
    $isConflictWrite = $false
    if ($null -ne $A1ProbeState) {
        if ($A1ProbeState -is [System.Collections.IDictionary]) {
            if (($A1ProbeState.Contains('TargetPdoConflict') -and [bool]$A1ProbeState['TargetPdoConflict']) -or
                ($A1ProbeState.Contains('TargetEpochConflict') -and [bool]$A1ProbeState['TargetEpochConflict'])) {
                $isConflictWrite = $true
            }
        } elseif (((Test-HasProp $A1ProbeState 'TargetPdoConflict') -and [bool]$A1ProbeState.TargetPdoConflict) -or
                  ((Test-HasProp $A1ProbeState 'TargetEpochConflict') -and [bool]$A1ProbeState.TargetEpochConflict)) {
            $isConflictWrite = $true
        }
    }
    $isStrictPreSubmit = [bool]$RequireAllThreeRecords
    if (-not $isStrictPreSubmit -and (-not $isConflictWrite) -and $null -ne $A1ProbeState) {
        if ($A1ProbeState -is [System.Collections.IDictionary]) {
            if ($A1ProbeState.Contains('IoctlSubmitted') -and [bool]$A1ProbeState['IoctlSubmitted']) { $isStrictPreSubmit = $true }
        } elseif ((Test-HasProp $A1ProbeState 'IoctlSubmitted') -and [bool]$A1ProbeState.IoctlSubmitted) {
            $isStrictPreSubmit = $true
        }
    }
    Invoke-WithDeviceLeaseMutex -InstanceId $instId -Action {
        $expectedGen = if ($WatchdogHandle.PSObject.Properties['Generation'] -and $null -ne $WatchdogHandle.Generation) {
            [uint64]$WatchdogHandle.Generation
        } else { [uint64]0 }
        $expectedSess = [string]$WatchdogHandle.SessionId
        $nowIso = [datetime]::UtcNow.ToString('o')
        $idxPath = if ($WatchdogHandle.PSObject.Properties['DeviceIndexPath'] -and $WatchdogHandle.DeviceIndexPath) {
            [string]$WatchdogHandle.DeviceIndexPath
        } else {
            Get-CanonicalDeviceIndexPath $instId
        }

        $applyProps = {
            param($Doc, [bool]$IsManifest)
            if (-not [string]::IsNullOrWhiteSpace($Stage)) {
                $Doc | Add-Member -NotePropertyName Stage -NotePropertyValue $Stage -Force
                if (-not $IsManifest) { $Doc | Add-Member -NotePropertyName Active -NotePropertyValue ($Stage -ne 'Completed') -Force }
            }
            if (-not [string]::IsNullOrWhiteSpace($PublishedInf)) {
                $Doc | Add-Member -NotePropertyName PublishedInf -NotePropertyValue $PublishedInf -Force
            }
            if (-not [string]::IsNullOrWhiteSpace($PackageIdentity)) {
                $Doc | Add-Member -NotePropertyName PackageIdentity -NotePropertyValue $PackageIdentity -Force
            }
            if ($null -ne $AddedPackage) {
                $Doc | Add-Member -NotePropertyName AddedPackage -NotePropertyValue ([bool]$AddedPackage) -Force
                $Doc | Add-Member -NotePropertyName PackageCleaned -NotePropertyValue (-not [bool]$AddedPackage) -Force
            }
            if ($null -ne $AddedCertificates) {
                $arr = @($AddedCertificates)
                $Doc | Add-Member -NotePropertyName AddedCertificates -NotePropertyValue $arr -Force
                $Doc | Add-Member -NotePropertyName CertificatesCleaned -NotePropertyValue ($arr.Count -eq 0) -Force
            }
            if ($null -ne $PackageCleaned) {
                $Doc | Add-Member -NotePropertyName PackageCleaned -NotePropertyValue ([bool]$PackageCleaned) -Force
            }
            if ($null -ne $CertificatesCleaned) {
                $Doc | Add-Member -NotePropertyName CertificatesCleaned -NotePropertyValue ([bool]$CertificatesCleaned) -Force
            }
            if ($null -ne $BoundArrivalFileTimeUtc) {
                if ((Test-HasProp $Doc 'BoundArrivalFileTimeUtc') -and $null -ne $Doc.BoundArrivalFileTimeUtc -and "$($Doc.BoundArrivalFileTimeUtc)" -ne '') {
                    $exFt = 0L
                    try { $exFt = [int64]$Doc.BoundArrivalFileTimeUtc } catch {}
                    if ($exFt -gt 0L -and $exFt -ne [int64]$BoundArrivalFileTimeUtc) {
                        throw "CanonicalBindingEvidenceOverwriteBlocked: refusing to overwrite persisted BoundArrivalFileTimeUtc ($exFt) with ($BoundArrivalFileTimeUtc) in same session/generation."
                    }
                }
                $Doc | Add-Member -NotePropertyName BoundArrivalFileTimeUtc -NotePropertyValue ([int64]$BoundArrivalFileTimeUtc) -Force
            }
            if (-not [string]::IsNullOrWhiteSpace($LastRecoveryReason)) {
                $Doc | Add-Member -NotePropertyName LastRecoveryReason -NotePropertyValue $LastRecoveryReason -Force
            }
            if (-not [string]::IsNullOrWhiteSpace($LastRecoveryDetail)) {
                $Doc | Add-Member -NotePropertyName LastRecoveryDetail -NotePropertyValue $LastRecoveryDetail -Force
            }
            if (-not [string]::IsNullOrWhiteSpace($SessionKind)) {
                $Doc | Add-Member -NotePropertyName SessionKind -NotePropertyValue $SessionKind -Force
            }
            if (-not [string]::IsNullOrWhiteSpace($TargetPdoName)) {
                if ((Test-HasProp $Doc 'TargetPdoName') -and $null -ne $Doc.TargetPdoName) {
                    $exPdo = ([string]$Doc.TargetPdoName).Trim()
                    if ($exPdo -match '\A\\Device\\[^\s]+\z' -and -not [string]::Equals($exPdo, $TargetPdoName.Trim(), [StringComparison]::OrdinalIgnoreCase)) {
                        throw "CanonicalBindingEvidenceOverwriteBlocked: refusing to overwrite persisted TargetPdoName ('$exPdo') with ('$TargetPdoName') in same session/generation."
                    }
                }
                $Doc | Add-Member -NotePropertyName TargetPdoName -NotePropertyValue $TargetPdoName -Force
            }
            if ($null -ne $A1ProbeState) {
                $existingA1 = if ((Test-HasProp $Doc 'A1ProbeState') -and $null -ne $Doc.A1ProbeState) { $Doc.A1ProbeState } else { $null }
                $prevConflict = (
                    ((Test-HasProp $Doc 'TargetPdoConflict') -and [bool]$Doc.TargetPdoConflict) -or
                    ((Test-HasProp $Doc 'TargetEpochConflict') -and [bool]$Doc.TargetEpochConflict) -or
                    ($null -ne $existingA1 -and (Test-HasProp $existingA1 'TargetPdoConflict') -and [bool]$existingA1.TargetPdoConflict) -or
                    ($null -ne $existingA1 -and (Test-HasProp $existingA1 'TargetEpochConflict') -and [bool]$existingA1.TargetEpochConflict)
                )
                $prevConflictReason = if ($null -ne $existingA1 -and (Test-HasProp $existingA1 'TargetConflictReason') -and -not [string]::IsNullOrWhiteSpace([string]$existingA1.TargetConflictReason)) { [string]$existingA1.TargetConflictReason } else { '' }
                $prevConflictPhase = if ($null -ne $existingA1 -and (Test-HasProp $existingA1 'TargetConflictPhase') -and -not [string]::IsNullOrWhiteSpace([string]$existingA1.TargetConflictPhase)) { [string]$existingA1.TargetConflictPhase } else { '' }
                $prevIdQSub = ($null -ne $existingA1 -and (Test-HasProp $existingA1 'IdentityQuerySubmitted') -and [bool]$existingA1.IdentityQuerySubmitted)
                $stateToWrite = if ($A1ProbeState -is [System.Collections.IDictionary]) {
                    $copyA1 = [ordered]@{}
                    foreach ($kA1 in $A1ProbeState.Keys) { $copyA1[$kA1] = $A1ProbeState[$kA1] }
                    $copyA1
                } else { $A1ProbeState }
                $newConflict = $false
                if ($stateToWrite -is [System.Collections.IDictionary]) {
                    if (($stateToWrite.Contains('TargetPdoConflict') -and [bool]$stateToWrite['TargetPdoConflict']) -or
                        ($stateToWrite.Contains('TargetEpochConflict') -and [bool]$stateToWrite['TargetEpochConflict']) -or
                        ($stateToWrite.Contains('TargetOwnershipVerdict') -and [string]$stateToWrite['TargetOwnershipVerdict'] -ceq 'ConfirmedConflict')) { $newConflict = $true }
                    if ($prevConflict -and -not $newConflict) {
                        $stateToWrite['TargetPdoConflict'] = $true
                        $stateToWrite['TargetEpochConflict'] = $true
                        $stateToWrite['TargetOwnershipVerdict'] = 'ConfirmedConflict'
                        $stateToWrite['TargetPdoVerified'] = $false
                        $stateToWrite['SafeRemoveOrDrainConfirmed'] = $false
                        if ((-not $stateToWrite.Contains('TargetConflictReason') -or [string]::IsNullOrWhiteSpace([string]$stateToWrite['TargetConflictReason'])) -and -not [string]::IsNullOrWhiteSpace($prevConflictReason)) {
                            $stateToWrite['TargetConflictReason'] = $prevConflictReason
                        }
                        if ((-not $stateToWrite.Contains('TargetConflictPhase') -or [string]::IsNullOrWhiteSpace([string]$stateToWrite['TargetConflictPhase'])) -and -not [string]::IsNullOrWhiteSpace($prevConflictPhase)) {
                            $stateToWrite['TargetConflictPhase'] = $prevConflictPhase
                        }
                        $newConflict = $true
                    }
                    if ($prevIdQSub -and (-not $stateToWrite.Contains('IdentityQuerySubmitted') -or -not [bool]$stateToWrite['IdentityQuerySubmitted'])) {
                        $stateToWrite['IdentityQuerySubmitted'] = $true
                    }
                    if ($stateToWrite.Contains('TargetOwnershipVerdict') -and -not [string]::IsNullOrWhiteSpace([string]$stateToWrite['TargetOwnershipVerdict'])) {
                        $Doc | Add-Member -NotePropertyName TargetOwnershipVerdict -NotePropertyValue ([string]$stateToWrite['TargetOwnershipVerdict']) -Force
                    }
                } elseif ($null -ne $stateToWrite) {
                    if (((Test-HasProp $stateToWrite 'TargetPdoConflict') -and [bool]$stateToWrite.TargetPdoConflict) -or
                        ((Test-HasProp $stateToWrite 'TargetEpochConflict') -and [bool]$stateToWrite.TargetEpochConflict) -or
                        ((Test-HasProp $stateToWrite 'TargetOwnershipVerdict') -and [string]$stateToWrite.TargetOwnershipVerdict -ceq 'ConfirmedConflict')) { $newConflict = $true }
                    if ($prevConflict -and -not $newConflict) {
                        $stateToWrite | Add-Member -NotePropertyName TargetPdoConflict -NotePropertyValue $true -Force
                        $stateToWrite | Add-Member -NotePropertyName TargetEpochConflict -NotePropertyValue $true -Force
                        $stateToWrite | Add-Member -NotePropertyName TargetOwnershipVerdict -NotePropertyValue 'ConfirmedConflict' -Force
                        $stateToWrite | Add-Member -NotePropertyName TargetPdoVerified -NotePropertyValue $false -Force
                        $stateToWrite | Add-Member -NotePropertyName SafeRemoveOrDrainConfirmed -NotePropertyValue $false -Force
                        if (-not [string]::IsNullOrWhiteSpace($prevConflictReason)) { $stateToWrite | Add-Member -NotePropertyName TargetConflictReason -NotePropertyValue $prevConflictReason -Force }
                        if (-not [string]::IsNullOrWhiteSpace($prevConflictPhase)) { $stateToWrite | Add-Member -NotePropertyName TargetConflictPhase -NotePropertyValue $prevConflictPhase -Force }
                        $newConflict = $true
                    }
                    if ($prevIdQSub -and (-not (Test-HasProp $stateToWrite 'IdentityQuerySubmitted') -or -not [bool]$stateToWrite.IdentityQuerySubmitted)) {
                        $stateToWrite | Add-Member -NotePropertyName IdentityQuerySubmitted -NotePropertyValue $true -Force
                    }
                    if ((Test-HasProp $stateToWrite 'TargetOwnershipVerdict') -and -not [string]::IsNullOrWhiteSpace([string]$stateToWrite.TargetOwnershipVerdict)) {
                        $Doc | Add-Member -NotePropertyName TargetOwnershipVerdict -NotePropertyValue ([string]$stateToWrite.TargetOwnershipVerdict) -Force
                    }
                }
                if ($newConflict) {
                    $Doc | Add-Member -NotePropertyName TargetPdoConflict -NotePropertyValue $true -Force
                    $Doc | Add-Member -NotePropertyName TargetEpochConflict -NotePropertyValue $true -Force
                    $Doc | Add-Member -NotePropertyName TargetOwnershipVerdict -NotePropertyValue 'ConfirmedConflict' -Force
                }
                $Doc | Add-Member -NotePropertyName A1ProbeState -NotePropertyValue $stateToWrite -Force
            }
            if (-not $IsManifest) {
                $Doc | Add-Member -NotePropertyName UpdatedUtc -NotePropertyValue $nowIso -Force
            }
        }

        if ($isStrictPreSubmit) {
            # Write Ledger and DeviceIndex FIRST, then Manifest LAST; NEVER silently swallow a partial write!
            # R28 P1-2: When persisting a confirmed TargetPdoConflict/TargetEpochConflict, NEVER skip a writable
            # Manifest simply because Ledger or DeviceIndex was locked — always write conflict to EVERY writable record!
            $writeErrors = [System.Collections.Generic.List[string]]::new()
            $writeTargets = @(
                @{ Role = 'Ledger'; Path = [string]$WatchdogHandle.ActiveOwnerPath; IsManifest = $false },
                @{ Role = 'DeviceIndex'; Path = $idxPath; IsManifest = $false },
                @{ Role = 'Manifest'; Path = [string]$WatchdogHandle.ManifestPath; IsManifest = $true }
            )
            foreach ($wt in $writeTargets) {
                if ($wt.IsManifest -and (-not $isConflictWrite) -and $writeErrors.Count -gt 0) {
                    $writeErrors.Add('Manifest:SkippedDueToPriorCanonicalWriteFailure')
                    break
                }
                $tp = $wt.Path
                if ([string]::IsNullOrWhiteSpace($tp) -or -not (Test-Path -LiteralPath $tp -PathType Leaf)) {
                    $writeErrors.Add("$($wt.Role):MissingFile")
                    continue
                }
                try {
                    $doc = [IO.File]::ReadAllText($tp, [Text.Encoding]::UTF8) | ConvertFrom-Json
                    if ($null -eq $doc) {
                        $writeErrors.Add("$($wt.Role):EmptyDocument")
                        continue
                    }
                    $dGen = if ($wt.IsManifest -and (Test-HasProp $doc 'Generation') -and $null -ne $doc.Generation) { [uint64]$doc.Generation }
                            elseif ((Test-HasProp $doc 'LastGeneration') -and $null -ne $doc.LastGeneration) { [uint64]$doc.LastGeneration } else { [uint64]0 }
                    if (($expectedGen -ne 0 -and $dGen -ne $expectedGen) -or [string]$doc.SessionId -cne $expectedSess) {
                        $writeErrors.Add("$($wt.Role):SessionOrGenerationMismatch")
                        continue
                    }
                    & $applyProps $doc $wt.IsManifest
                    $jsonOut = $doc | ConvertTo-Json -Depth 9
                    [IO.File]::WriteAllText($tp, $jsonOut, [Text.Encoding]::UTF8)
                } catch {
                    $writeErrors.Add("$($wt.Role):$($_.Exception.GetBaseException().Message)")
                }
            }
            if ($writeErrors.Count -gt 0) {
                throw ("PartialCanonicalRecordWriteFailure: failed to persist all 3 canonical records (" + ($writeErrors -join ' | ') + ").")
            }
            return
        }

        if ($WatchdogHandle.ManifestPath -and (Test-Path -LiteralPath $WatchdogHandle.ManifestPath)) {
            try {
                $m = Get-Content -LiteralPath $WatchdogHandle.ManifestPath -Raw | ConvertFrom-Json
                if ($null -ne $m) {
                    if ($null -ne $m.Generation) { $expectedGen = [uint64]$m.Generation }
                    if (-not [string]::IsNullOrWhiteSpace([string]$m.SessionId)) { $expectedSess = [string]$m.SessionId }
                    & $applyProps $m $true
                    $m | ConvertTo-Json -Depth 9 | Set-Content -LiteralPath $WatchdogHandle.ManifestPath -Encoding UTF8
                }
            } catch {
                if ($_.Exception.GetBaseException().Message -like 'CanonicalBindingEvidenceOverwriteBlocked:*') {
                    throw
                }
            }
        }
        foreach ($pathToUpdate in @($WatchdogHandle.ActiveOwnerPath, $idxPath)) {
            if ($pathToUpdate -and (Test-Path -LiteralPath $pathToUpdate)) {
                try {
                    $led = Get-Content -LiteralPath $pathToUpdate -Raw | ConvertFrom-Json
                    if ($null -ne $led -and ($expectedGen -eq 0 -or [uint64]$led.LastGeneration -eq $expectedGen) -and $led.SessionId -eq $expectedSess) {
                        & $applyProps $led $false
                        $led | ConvertTo-Json -Depth 9 | Set-Content -LiteralPath $pathToUpdate -Encoding UTF8
                    }
                } catch {
                    if ($_.Exception.GetBaseException().Message -like 'CanonicalBindingEvidenceOverwriteBlocked:*') {
                        throw
                    }
                }
            }
        }
    } | Out-Null
}

function Stop-CrashSafetyWatchdog($WatchdogHandle) {
    if ($null -eq $WatchdogHandle) { return $false }
    if ($null -ne $script:LastRegisteredWatchdogHandle -and
        $script:LastRegisteredWatchdogHandle.ManifestPath -eq $WatchdogHandle.ManifestPath) {
        $script:LastRegisteredWatchdogHandle = $null
    }
    $instId = if ($WatchdogHandle.PSObject.Properties['InstanceId'] -and $WatchdogHandle.InstanceId) {
        [string]$WatchdogHandle.InstanceId
    } else { 'default-ax101' }
    $revoked = Invoke-WithDeviceLeaseMutex -InstanceId $instId -Action {
        $didRevoke = $false
        $gen = if ($WatchdogHandle.PSObject.Properties['Generation'] -and $null -ne $WatchdogHandle.Generation) {
            [uint64]$WatchdogHandle.Generation
        } else { [uint64]0 }
        if ($WatchdogHandle.ManifestPath -and (Test-Path -LiteralPath $WatchdogHandle.ManifestPath)) {
            try {
                $m = Get-Content -LiteralPath $WatchdogHandle.ManifestPath -Raw | ConvertFrom-Json
                if ($null -ne $m.Generation) { $gen = [uint64]$m.Generation }
                $m | Add-Member -NotePropertyName Revoked -NotePropertyValue $true -Force
                $m | Add-Member -NotePropertyName Stage -NotePropertyValue 'Completed' -Force
                $m | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $WatchdogHandle.ManifestPath -Encoding UTF8
                $didRevoke = $true
            } catch {}
        } else {
            $didRevoke = $true
        }
        # Persist LastGeneration on disk (NEVER delete the per-device lease ledger or device index!)
        # so an older sleeping watchdog can never regain authority even after this newer session exits.
        $nowIso = [datetime]::UtcNow.ToString('o')
        foreach ($pathToUpdate in @($WatchdogHandle.ActiveOwnerPath, (Get-CanonicalDeviceIndexPath $instId))) {
            if ($pathToUpdate -and (Test-Path -LiteralPath $pathToUpdate)) {
                try {
                    $led = Get-Content -LiteralPath $pathToUpdate -Raw | ConvertFrom-Json
                    if ($null -ne $led -and $led.SessionId -eq $WatchdogHandle.SessionId -and
                        ($gen -eq 0 -or [uint64]$led.LastGeneration -eq $gen)) {
                        $led | Add-Member -NotePropertyName Active -NotePropertyValue $false -Force
                        $led | Add-Member -NotePropertyName Stage -NotePropertyValue 'Completed' -Force
                        $led | Add-Member -NotePropertyName UpdatedUtc -NotePropertyValue $nowIso -Force
                        $led | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $pathToUpdate -Encoding UTF8
                    }
                } catch {}
            }
        }
        return $didRevoke
    }
    if ($null -ne $WatchdogHandle.WatchdogProcess) {
        try {
            if (-not $WatchdogHandle.WatchdogProcess.HasExited) {
                $WatchdogHandle.WatchdogProcess.Kill()
                [void]$WatchdogHandle.WatchdogProcess.WaitForExit(2000)
            }
        } catch {}
    }
    if ($WatchdogHandle.ManifestPath -and (Test-Path -LiteralPath $WatchdogHandle.ManifestPath)) {
        Remove-Item -LiteralPath $WatchdogHandle.ManifestPath -Force -ErrorAction SilentlyContinue
    }
    if ($WatchdogHandle.WatchdogScriptPath -and (Test-Path -LiteralPath $WatchdogHandle.WatchdogScriptPath)) {
        Remove-Item -LiteralPath $WatchdogHandle.WatchdogScriptPath -Force -ErrorAction SilentlyContinue
    }
    return [bool]$revoked
}

function Test-ShouldWatchdogRecoverCore(
    $Manifest,
    [string]$ActiveOwnerPath,
    [scriptblock]$IsPidAliveFn = $null,
    [scriptblock]$ReadDevicePropsFn = $null,
    [switch]$ConfirmLegacyDeviceOwnership,
    [scriptblock]$InspectStoreInfFn = $null,
    [bool]$BypassStoreCheck = $false
) {
    $script:LastWatchdogRejectionReason = 'NotOwnedOrRevoked'
    if ($null -eq $Manifest -or [bool]$Manifest.Revoked) { return $false }
    if ([string]::IsNullOrWhiteSpace($ActiveOwnerPath) -or -not (Test-Path -LiteralPath $ActiveOwnerPath)) { return $false }

    $ledger = $null
    try { $ledger = Get-Content -LiteralPath $ActiveOwnerPath -Raw | ConvertFrom-Json } catch { return $false }
    if ($null -eq $ledger) { return $false }

    # Monotonic generation check against both state ledger and canonical per-device index (across TEMP/session namespaces).
    if ($null -eq $Manifest.Generation -or $null -eq $ledger.LastGeneration) { return $false }
    if ([uint64]$Manifest.Generation -ne [uint64]$ledger.LastGeneration) { return $false }
    if ([string]$Manifest.SessionId -cne [string]$ledger.SessionId) { return $false }
    if ([string]$ledger.Stage -eq 'Completed') { return $false }

    if ($Manifest.PSObject.Properties['GlobalGenerationLinked'] -and [bool]$Manifest.GlobalGenerationLinked) {
        $idxPath = Get-CanonicalDeviceIndexPath ([string]$Manifest.InstanceId)
        if (Test-Path -LiteralPath $idxPath) {
            try {
                $idx = Get-Content -LiteralPath $idxPath -Raw | ConvertFrom-Json
                if ($null -ne $idx -and $null -ne $idx.LastGeneration) {
                    if ([uint64]$Manifest.Generation -ne [uint64]$idx.LastGeneration -or
                        [string]$Manifest.SessionId -cne [string]$idx.SessionId -or
                        [string]$idx.Stage -eq 'Completed') {
                        return $false
                    }
                }
            } catch { return $false }
        }
    }

    if (Test-IsLedgerRecordOwnerAlive -Record $Manifest -IsPidAliveFn $IsPidAliveFn) {
        $script:LastWatchdogRejectionReason = 'ActiveCanonicalOwner'
        return $false
    }
    if (Test-IsLedgerRecordOwnerAlive -Record $ledger -IsPidAliveFn $IsPidAliveFn) {
        $script:LastWatchdogRejectionReason = 'ActiveCanonicalOwner'
        return $false
    }
    foreach ($leg in @(Find-LegacyActiveSessionRecords -InstanceId ([string]$Manifest.InstanceId))) {
        if (Test-IsLegacyActiveSessionOwnerAlive -Record $leg.Record -CompanionManifest $leg.Manifest -IsPidAliveFn $IsPidAliveFn) {
            $script:LastWatchdogRejectionReason = 'ActiveLegacyOwner'
            return $false
        }
    }

    $props = if ($null -ne $ReadDevicePropsFn) { & $ReadDevicePropsFn ([string]$Manifest.InstanceId) }
             else { Assert-NotHermeticProductionBackend 'Read-ProbeProperties'; Read-ProbeProperties ([string]$Manifest.InstanceId) }
    if ($null -eq $props) { return $false }
    if ($props.InstanceId -ne $Manifest.InstanceId) { return $false }
    if (@($props.HardwareIds) -notcontains [string]$Manifest.HardwareId) { return $false }

    if ($props.Service -eq 'WUDFRd') {
        $own = Test-CanonicalBoundDeviceOwnership -Record $Manifest -Props $props `
            -InspectStoreInfFn $InspectStoreInfFn -BypassStoreCheck $BypassStoreCheck `
            -ConfirmLegacyDeviceOwnership:$ConfirmLegacyDeviceOwnership
        if (-not $own.Owned) {
            $script:LastWatchdogRejectionReason = [string]$own.Status
            return $false
        }
        return $true
    }

    # Owner process has exited while this generation is still uncompleted and device is not on WUDFRd:
    # allow Invoke-WatchdogRecoveryIfOwned to verify expected Intel binding, clean any pending package/certs
    # (including zero-resource interrupted registrations), and close the generation as Completed.
    return $true
}

function Test-ShouldWatchdogRecover(
    [string]$ManifestPath,
    [string]$ActiveOwnerPath,
    [scriptblock]$IsPidAliveFn = $null,
    [scriptblock]$ReadDevicePropsFn = $null,
    [switch]$ConfirmLegacyDeviceOwnership,
    [scriptblock]$InspectStoreInfFn = $null
) {
    if ([string]::IsNullOrWhiteSpace($ManifestPath) -or -not (Test-Path -LiteralPath $ManifestPath)) { return $false }
    $manifest = $null
    try { $manifest = Get-Content -LiteralPath $ManifestPath -Raw | ConvertFrom-Json } catch { return $false }
    if ($null -eq $manifest) { return $false }
    return (Invoke-WithDeviceLeaseMutex -InstanceId ([string]$manifest.InstanceId) -Action {
        return (Test-ShouldWatchdogRecoverCore -Manifest $manifest -ActiveOwnerPath $ActiveOwnerPath `
            -IsPidAliveFn $IsPidAliveFn -ReadDevicePropsFn $ReadDevicePropsFn `
            -ConfirmLegacyDeviceOwnership:$ConfirmLegacyDeviceOwnership `
            -InspectStoreInfFn $InspectStoreInfFn)
    })
}

function Test-MatchesExpectedIntelBinding($Props, $SavedIntel) {
    if ($null -eq $Props -or $null -eq $SavedIntel) { return $false }
    $expectedId = if (Test-HasProp $SavedIntel 'InstanceId') { [string]$SavedIntel.InstanceId } else { '' }
    $expectedInf = if (Test-HasProp $SavedIntel 'Inf') { [string]$SavedIntel.Inf } else { '' }
    $expectedSvc = if (Test-HasProp $SavedIntel 'Service') { [string]$SavedIntel.Service } else { '' }
    if ([string]::IsNullOrWhiteSpace($expectedId) -or
        $expectedInf -notmatch '\Aoem[0-9]+\.inf\z' -or
        $expectedSvc -notmatch '\ANetwtw[0-9]+\z') {
        return $false
    }
    if ([string]$Props.InstanceId -ne $expectedId) { return $false }
    if ([string]$Props.Service -ne $expectedSvc) { return $false }
    if ([string]$Props.DriverInfPath -ne $expectedInf) { return $false }

    $expectedProv = if (Test-HasProp $SavedIntel 'Provider') { [string]$SavedIntel.Provider } else { '' }
    $actualProv = if (Test-HasProp $Props 'DriverProvider') { [string]$Props.DriverProvider } elseif (Test-HasProp $Props 'Provider') { [string]$Props.Provider } else { '' }
    if (-not [string]::IsNullOrWhiteSpace($expectedProv) -and ([string]::IsNullOrWhiteSpace($actualProv) -or $actualProv -ne $expectedProv)) {
        return $false
    }
    $expectedVer = if (Test-HasProp $SavedIntel 'Version') { [string]$SavedIntel.Version } else { '' }
    $actualVer = if (Test-HasProp $Props 'DriverVersion') { [string]$Props.DriverVersion } elseif (Test-HasProp $Props 'Version') { [string]$Props.Version } else { '' }
    if (-not [string]::IsNullOrWhiteSpace($expectedVer) -and ([string]::IsNullOrWhiteSpace($actualVer) -or $actualVer -ne $expectedVer)) {
        return $false
    }
    $expectedOrig = if (Test-HasProp $SavedIntel 'OriginalInf') { [string]$SavedIntel.OriginalInf } else { '' }
    $actualOrig = if (Test-HasProp $Props 'OriginalInf') { [string]$Props.OriginalInf } else { '' }
    if (-not [string]::IsNullOrWhiteSpace($expectedOrig) -and ([string]::IsNullOrWhiteSpace($actualOrig) -or $actualOrig -ne $expectedOrig)) {
        return $false
    }
    $expectedSec = if (Test-HasProp $SavedIntel 'Section') { [string]$SavedIntel.Section } else { '' }
    $actualSec = if (Test-HasProp $Props 'DriverInfSection') { [string]$Props.DriverInfSection } elseif (Test-HasProp $Props 'Section') { [string]$Props.Section } else { '' }
    if (-not [string]::IsNullOrWhiteSpace($expectedSec) -and -not [string]::IsNullOrWhiteSpace($actualSec) -and $actualSec -ne $expectedSec) {
        return $false
    }
    $expectedModel = if (Test-HasProp $SavedIntel 'Model') { [string]$SavedIntel.Model } else { '' }
    $actualModel = if (Test-HasProp $Props 'MatchingDeviceId') { [string]$Props.MatchingDeviceId } elseif (Test-HasProp $Props 'Model') { [string]$Props.Model } else { '' }
    if (-not [string]::IsNullOrWhiteSpace($expectedModel) -and -not [string]::IsNullOrWhiteSpace($actualModel) -and $actualModel -ne $expectedModel) {
        return $false
    }

    if (Test-HasProp $Props 'Healthy') {
        if (-not [bool]$Props.Healthy) { return $false }
    }
    if (-not (Test-HasProp $Props 'ProblemCode') -or $null -eq $Props.ProblemCode -or [int]$Props.ProblemCode -ne 0) {
        return $false
    }
    if (-not (Test-HasProp $Props 'DevNodeStatus') -or $null -eq $Props.DevNodeStatus -or
        ([uint32]$Props.DevNodeStatus -band 8) -eq 0 -or ([uint32]$Props.DevNodeStatus -band 0x400) -ne 0) {
        return $false
    }
    return $true
}

function Test-FinalPreHandbackAuthority(
    [string]$InstanceId,
    $ExpectedRecord,
    $FinalProps,
    [string]$ManifestPath = '',
    [string]$LedgerPath = '',
    [string]$StateDirectory = '',
    [scriptblock]$IsPidAliveFn = $null,
    [scriptblock]$InspectStoreInfFn = $null,
    [bool]$BypassStoreCheck = $false,
    [bool]$IsLegacyRecord = $false,
    [switch]$ConfirmLegacyDeviceOwnership,
    [bool]$AllowCurrentOwnerSelfHandback = $false,
    [int]$SelfOwnerPid = $PID,
    [bool]$AllowPostTrialFaultNode = $false,
    $SavedIntel = $null
) {
    if ([string]::IsNullOrWhiteSpace($InstanceId) -or $null -eq $ExpectedRecord -or $null -eq $FinalProps) {
        return [pscustomobject]@{ Allowed = $false; Status = 'MissingDeviceOrRecord'; ActiveLegacyEntry = $null; ManualConfirmationRequired = $false }
    }
    $expectedSess = if (Test-HasProp $ExpectedRecord 'SessionId') { [string]$ExpectedRecord.SessionId } else { '' }
    $expectedGen = [uint64]0
    $hasExpectedGen = $false
    if ((Test-HasProp $ExpectedRecord 'Generation') -and $null -ne $ExpectedRecord.Generation) {
        $expectedGen = [uint64]$ExpectedRecord.Generation
        $hasExpectedGen = $true
    } elseif ((Test-HasProp $ExpectedRecord 'LastGeneration') -and $null -ne $ExpectedRecord.LastGeneration) {
        $expectedGen = [uint64]$ExpectedRecord.LastGeneration
        $hasExpectedGen = $true
    }
    if ($AllowCurrentOwnerSelfHandback) {
        if ($IsLegacyRecord -or [string]::IsNullOrWhiteSpace($expectedSess) -or -not $hasExpectedGen -or
            [string]::IsNullOrWhiteSpace($ManifestPath) -or [string]::IsNullOrWhiteSpace($LedgerPath)) {
            return [pscustomobject]@{ Allowed = $false; Status = 'NotOwnedOrRevoked'; ActiveLegacyEntry = $null; ManualConfirmationRequired = $false }
        }
    }

    $effectiveRecord = $ExpectedRecord
    $freshManifest = $null
    $freshLedger = $null
    if (-not [string]::IsNullOrWhiteSpace($ManifestPath)) {
        if (-not (Test-Path -LiteralPath $ManifestPath -PathType Leaf)) {
            return [pscustomobject]@{ Allowed = $false; Status = 'NotOwnedOrRevoked'; ActiveLegacyEntry = $null; ManualConfirmationRequired = $false }
        }
        try { $freshManifest = Get-Content -LiteralPath $ManifestPath -Raw | ConvertFrom-Json } catch {
            return [pscustomobject]@{ Allowed = $false; Status = 'NotOwnedOrRevoked'; ActiveLegacyEntry = $null; ManualConfirmationRequired = $false }
        }
        if ($null -eq $freshManifest -or
            ((Test-HasProp $freshManifest 'Revoked') -and [bool]$freshManifest.Revoked) -or
            ((Test-HasProp $freshManifest 'Stage') -and [string]$freshManifest.Stage -eq 'Completed') -or
            (-not [string]::IsNullOrWhiteSpace($expectedSess) -and [string]$freshManifest.SessionId -cne $expectedSess)) {
            return [pscustomobject]@{ Allowed = $false; Status = 'NotOwnedOrRevoked'; ActiveLegacyEntry = $null; ManualConfirmationRequired = $false }
        }
        if ($hasExpectedGen -and (Test-HasProp $freshManifest 'Generation') -and $null -ne $freshManifest.Generation -and
            [uint64]$freshManifest.Generation -ne $expectedGen) {
            return [pscustomobject]@{ Allowed = $false; Status = 'NotOwnedOrRevoked'; ActiveLegacyEntry = $null; ManualConfirmationRequired = $false }
        }
        if ($IsLegacyRecord) {
            if (Test-IsLegacyActiveSessionOwnerAlive -Record $freshManifest -CompanionManifest $freshManifest -IsPidAliveFn $IsPidAliveFn) {
                return [pscustomobject]@{ Allowed = $false; Status = 'ActiveLegacyOwner'; ActiveLegacyEntry = $null; ManualConfirmationRequired = $false }
            }
        } elseif ($AllowCurrentOwnerSelfHandback) {
            if (-not (Test-RecordMatchesCurrentLiveOwnerProcess -Record $freshManifest -CurrentPid $SelfOwnerPid -IsPidAliveFn $IsPidAliveFn)) {
                $selfManReason = if (Test-IsLedgerRecordOwnerAlive -Record $freshManifest -IsPidAliveFn $IsPidAliveFn) { 'ActiveCanonicalOwner' } else { 'NotOwnedOrRevoked' }
                return [pscustomobject]@{ Allowed = $false; Status = $selfManReason; ActiveLegacyEntry = $null; ManualConfirmationRequired = $false }
            }
        } elseif (Test-IsLedgerRecordOwnerAlive -Record $freshManifest -IsPidAliveFn $IsPidAliveFn) {
            return [pscustomobject]@{ Allowed = $false; Status = 'ActiveCanonicalOwner'; ActiveLegacyEntry = $null; ManualConfirmationRequired = $false }
        }
        $effectiveRecord = $freshManifest
    }

    if (-not [string]::IsNullOrWhiteSpace($LedgerPath)) {
        if (-not (Test-Path -LiteralPath $LedgerPath -PathType Leaf)) {
            return [pscustomobject]@{ Allowed = $false; Status = 'NotOwnedOrRevoked'; ActiveLegacyEntry = $null; ManualConfirmationRequired = $false }
        }
        try { $freshLedger = Get-Content -LiteralPath $LedgerPath -Raw | ConvertFrom-Json } catch {
            return [pscustomobject]@{ Allowed = $false; Status = 'NotOwnedOrRevoked'; ActiveLegacyEntry = $null; ManualConfirmationRequired = $false }
        }
        if ($null -eq $freshLedger -or
            (-not [string]::IsNullOrWhiteSpace($expectedSess) -and [string]$freshLedger.SessionId -cne $expectedSess)) {
            return [pscustomobject]@{ Allowed = $false; Status = 'NotOwnedOrRevoked'; ActiveLegacyEntry = $null; ManualConfirmationRequired = $false }
        }
        if ($IsLegacyRecord) {
            if ((Test-HasProp $freshLedger 'Active') -and -not [bool]$freshLedger.Active) {
                return [pscustomobject]@{ Allowed = $false; Status = 'NotOwnedOrRevoked'; ActiveLegacyEntry = $null; ManualConfirmationRequired = $false }
            }
            if (Test-IsLegacyActiveSessionOwnerAlive -Record $freshLedger -CompanionManifest $(if (-not [string]::IsNullOrWhiteSpace($ManifestPath)) { $effectiveRecord } else { $null }) -IsPidAliveFn $IsPidAliveFn) {
                return [pscustomobject]@{ Allowed = $false; Status = 'ActiveLegacyOwner'; ActiveLegacyEntry = $null; ManualConfirmationRequired = $false }
            }
        } else {
            if ((Test-HasProp $freshLedger 'Stage') -and [string]$freshLedger.Stage -eq 'Completed') {
                return [pscustomobject]@{ Allowed = $false; Status = 'NotOwnedOrRevoked'; ActiveLegacyEntry = $null; ManualConfirmationRequired = $false }
            }
            if ($hasExpectedGen -and (Test-HasProp $freshLedger 'LastGeneration') -and $null -ne $freshLedger.LastGeneration -and
                [uint64]$freshLedger.LastGeneration -ne $expectedGen) {
                return [pscustomobject]@{ Allowed = $false; Status = 'NotOwnedOrRevoked'; ActiveLegacyEntry = $null; ManualConfirmationRequired = $false }
            }
            if ($AllowCurrentOwnerSelfHandback) {
                if (-not (Test-RecordMatchesCurrentLiveOwnerProcess -Record $freshLedger -CurrentPid $SelfOwnerPid -IsPidAliveFn $IsPidAliveFn)) {
                    $selfLedReason = if (Test-IsLedgerRecordOwnerAlive -Record $freshLedger -IsPidAliveFn $IsPidAliveFn) { 'ActiveCanonicalOwner' } else { 'NotOwnedOrRevoked' }
                    return [pscustomobject]@{ Allowed = $false; Status = $selfLedReason; ActiveLegacyEntry = $null; ManualConfirmationRequired = $false }
                }
            } elseif (Test-IsLedgerRecordOwnerAlive -Record $freshLedger -IsPidAliveFn $IsPidAliveFn) {
                return [pscustomobject]@{ Allowed = $false; Status = 'ActiveCanonicalOwner'; ActiveLegacyEntry = $null; ManualConfirmationRequired = $false }
            }
            if ([string]::IsNullOrWhiteSpace($ManifestPath)) {
                $effectiveRecord = $freshLedger
            }
        }
    }

    $checkMachineIdx = (-not $IsLegacyRecord) -and (
        $AllowCurrentOwnerSelfHandback -or
        (-not ((Test-HasProp $effectiveRecord 'GlobalGenerationLinked')) -and [string]::IsNullOrWhiteSpace($StateDirectory)) -or
        ((Test-HasProp $effectiveRecord 'GlobalGenerationLinked') -and [bool]$effectiveRecord.GlobalGenerationLinked)
    )
    $idxPath = Get-CanonicalDeviceIndexPath -InstanceId $InstanceId
    $idxDoc = $null
    if (Test-Path -LiteralPath $idxPath -PathType Leaf) {
        try { $idxDoc = Get-Content -LiteralPath $idxPath -Raw | ConvertFrom-Json } catch {
            if ($checkMachineIdx) {
                return [pscustomobject]@{ Allowed = $false; Status = 'NotOwnedOrRevoked'; ActiveLegacyEntry = $null; ManualConfirmationRequired = $false }
            }
        }
    } elseif ($AllowCurrentOwnerSelfHandback) {
        return [pscustomobject]@{ Allowed = $false; Status = 'NotOwnedOrRevoked'; ActiveLegacyEntry = $null; ManualConfirmationRequired = $false }
    }
    if ($AllowCurrentOwnerSelfHandback) {
        if ($null -eq $idxDoc -or [string]$idxDoc.InstanceId -ne $InstanceId) {
            return [pscustomobject]@{ Allowed = $false; Status = 'NotOwnedOrRevoked'; ActiveLegacyEntry = $null; ManualConfirmationRequired = $false }
        }
        $idxMatchesSelf = ([string]$idxDoc.Stage -ne 'Completed' -and
            [string]$idxDoc.SessionId -ceq $expectedSess -and
            $null -ne $idxDoc.LastGeneration -and [uint64]$idxDoc.LastGeneration -eq $expectedGen -and
            (Test-RecordMatchesCurrentLiveOwnerProcess -Record $idxDoc -CurrentPid $SelfOwnerPid -IsPidAliveFn $IsPidAliveFn))
        if (-not $idxMatchesSelf) {
            $selfIdxReason = if ([string]$idxDoc.Stage -ne 'Completed' -and (Test-IsLedgerRecordOwnerAlive -Record $idxDoc -IsPidAliveFn $IsPidAliveFn)) {
                'ActiveCanonicalOwner'
            } else { 'NotOwnedOrRevoked' }
            return [pscustomobject]@{ Allowed = $false; Status = $selfIdxReason; ActiveLegacyEntry = $null; ManualConfirmationRequired = $false }
        }
        if ($null -ne $idxDoc.ActiveOwnerPath -and -not [string]::IsNullOrWhiteSpace([string]$idxDoc.ActiveOwnerPath) -and
            (Test-Path -LiteralPath ([string]$idxDoc.ActiveOwnerPath) -PathType Leaf)) {
            $otherLed = $null
            try { $otherLed = Get-Content -LiteralPath ([string]$idxDoc.ActiveOwnerPath) -Raw | ConvertFrom-Json } catch {
                return [pscustomobject]@{ Allowed = $false; Status = 'NotOwnedOrRevoked'; ActiveLegacyEntry = $null; ManualConfirmationRequired = $false }
            }
            $otherMatchesSelf = ($null -ne $otherLed -and [string]$otherLed.InstanceId -eq $InstanceId -and
                [string]$otherLed.Stage -ne 'Completed' -and
                [string]$otherLed.SessionId -ceq $expectedSess -and
                $null -ne $otherLed.LastGeneration -and [uint64]$otherLed.LastGeneration -eq $expectedGen -and
                (Test-RecordMatchesCurrentLiveOwnerProcess -Record $otherLed -CurrentPid $SelfOwnerPid -IsPidAliveFn $IsPidAliveFn))
            if (-not $otherMatchesSelf) {
                $selfOtherReason = if ($null -ne $otherLed -and [string]$otherLed.InstanceId -eq $InstanceId -and
                    [string]$otherLed.Stage -ne 'Completed' -and (Test-IsLedgerRecordOwnerAlive -Record $otherLed -IsPidAliveFn $IsPidAliveFn)) {
                    'ActiveCanonicalOwner'
                } else { 'NotOwnedOrRevoked' }
                return [pscustomobject]@{ Allowed = $false; Status = $selfOtherReason; ActiveLegacyEntry = $null; ManualConfirmationRequired = $false }
            }
        }
        # Cross-verify 3-record consistency (BoundArrivalFileTimeUtc, PublishedInf, PackageIdentity) for live self-handback.
        $selfArrivals = [System.Collections.Generic.HashSet[int64]]::new()
        $selfInfs = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $selfPkgIds = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($docRec in @($freshManifest, $freshLedger, $idxDoc)) {
            if ($null -eq $docRec) {
                return [pscustomobject]@{ Allowed = $false; Status = 'NotOwnedOrRevoked'; ActiveLegacyEntry = $null; ManualConfirmationRequired = $false }
            }
            $recArr = $null
            if ((Test-HasProp $docRec 'BoundArrivalFileTimeUtc') -and $null -ne $docRec.BoundArrivalFileTimeUtc -and "$($docRec.BoundArrivalFileTimeUtc)" -ne '') {
                try {
                    $parsedArr = [int64]$docRec.BoundArrivalFileTimeUtc
                    if ($parsedArr -gt 0L) { $recArr = $parsedArr }
                } catch {}
            }
            if ($null -eq $recArr) {
                return [pscustomobject]@{ Allowed = $false; Status = 'MissingCanonicalArrivalEvidence'; ActiveLegacyEntry = $null; ManualConfirmationRequired = $false }
            }
            [void]$selfArrivals.Add($recArr)
            if ((Test-HasProp $docRec 'PublishedInf') -and -not [string]::IsNullOrWhiteSpace([string]$docRec.PublishedInf)) {
                [void]$selfInfs.Add(([string]$docRec.PublishedInf).Trim())
            }
            if ((Test-HasProp $docRec 'PackageIdentity') -and -not [string]::IsNullOrWhiteSpace([string]$docRec.PackageIdentity)) {
                [void]$selfPkgIds.Add([string]$docRec.PackageIdentity)
            }
        }
        if ($selfArrivals.Count -ne 1) {
            return [pscustomobject]@{ Allowed = $false; Status = 'ConflictingCanonicalArrivalEvidence'; ActiveLegacyEntry = $null; ManualConfirmationRequired = $false }
        }
        if ($selfInfs.Count -gt 1) {
            return [pscustomobject]@{ Allowed = $false; Status = 'NotOwnedOrRevoked'; ActiveLegacyEntry = $null; ManualConfirmationRequired = $false }
        }
        if ($selfPkgIds.Count -gt 1) {
            return [pscustomobject]@{ Allowed = $false; Status = 'ConflictingBoundPackageIdentity'; ActiveLegacyEntry = $null; ManualConfirmationRequired = $false }
        }
    } elseif ($null -ne $idxDoc) {
        if ([string]$idxDoc.InstanceId -eq $InstanceId -and [string]$idxDoc.Stage -ne 'Completed' -and
            (Test-IsLedgerRecordOwnerAlive -Record $idxDoc -IsPidAliveFn $IsPidAliveFn)) {
            return [pscustomobject]@{ Allowed = $false; Status = 'ActiveCanonicalOwner'; ActiveLegacyEntry = $null; ManualConfirmationRequired = $false }
        }
        if ($checkMachineIdx -and $hasExpectedGen -and $null -ne $idxDoc.LastGeneration) {
            if ([uint64]$idxDoc.LastGeneration -ne $expectedGen -or
                (-not [string]::IsNullOrWhiteSpace($expectedSess) -and [string]$idxDoc.SessionId -cne $expectedSess) -or
                [string]$idxDoc.Stage -eq 'Completed') {
                return [pscustomobject]@{ Allowed = $false; Status = 'NotOwnedOrRevoked'; ActiveLegacyEntry = $null; ManualConfirmationRequired = $false }
            }
        }
        if ($null -ne $idxDoc.ActiveOwnerPath -and -not [string]::IsNullOrWhiteSpace([string]$idxDoc.ActiveOwnerPath) -and
            (Test-Path -LiteralPath ([string]$idxDoc.ActiveOwnerPath) -PathType Leaf)) {
            try {
                $otherLed = Get-Content -LiteralPath ([string]$idxDoc.ActiveOwnerPath) -Raw | ConvertFrom-Json
                if ($null -ne $otherLed -and [string]$otherLed.InstanceId -eq $InstanceId -and [string]$otherLed.Stage -ne 'Completed' -and
                    (Test-IsLedgerRecordOwnerAlive -Record $otherLed -IsPidAliveFn $IsPidAliveFn)) {
                    return [pscustomobject]@{ Allowed = $false; Status = 'ActiveCanonicalOwner'; ActiveLegacyEntry = $null; ManualConfirmationRequired = $false }
                }
            } catch {}
        }
    }

    $defLedgerPath = Get-DeviceLeaseLedgerPath -InstanceId $InstanceId -StateDirectory $StateDirectory
    if ($defLedgerPath -and (Test-Path -LiteralPath $defLedgerPath -PathType Leaf)) {
        try {
            $defLed = Get-Content -LiteralPath $defLedgerPath -Raw | ConvertFrom-Json
            if ($null -ne $defLed -and [string]$defLed.InstanceId -eq $InstanceId -and [string]$defLed.Stage -ne 'Completed') {
                if ($AllowCurrentOwnerSelfHandback) {
                    $defMatchesSelf = ([string]$defLed.SessionId -ceq $expectedSess -and
                        $null -ne $defLed.LastGeneration -and [uint64]$defLed.LastGeneration -eq $expectedGen -and
                        (Test-RecordMatchesCurrentLiveOwnerProcess -Record $defLed -CurrentPid $SelfOwnerPid -IsPidAliveFn $IsPidAliveFn))
                    if (-not $defMatchesSelf) {
                        $selfDefReason = if (Test-IsLedgerRecordOwnerAlive -Record $defLed -IsPidAliveFn $IsPidAliveFn) { 'ActiveCanonicalOwner' } else { 'NotOwnedOrRevoked' }
                        return [pscustomobject]@{ Allowed = $false; Status = $selfDefReason; ActiveLegacyEntry = $null; ManualConfirmationRequired = $false }
                    }
                } elseif (Test-IsLedgerRecordOwnerAlive -Record $defLed -IsPidAliveFn $IsPidAliveFn) {
                    return [pscustomobject]@{ Allowed = $false; Status = 'ActiveCanonicalOwner'; ActiveLegacyEntry = $null; ManualConfirmationRequired = $false }
                }
            }
        } catch {}
    }

    foreach ($leg in @(Find-LegacyActiveSessionRecords -InstanceId $InstanceId -ExcludeDirectory $StateDirectory)) {
        if (Test-IsLegacyActiveSessionOwnerAlive -Record $leg.Record -CompanionManifest $leg.Manifest -IsPidAliveFn $IsPidAliveFn) {
            return [pscustomobject]@{ Allowed = $false; Status = 'ActiveLegacyOwner'; ActiveLegacyEntry = $leg; ManualConfirmationRequired = $false }
        }
    }

    $own = Test-CanonicalBoundDeviceOwnership -Record $effectiveRecord -Props $FinalProps `
        -InspectStoreInfFn $InspectStoreInfFn -BypassStoreCheck $BypassStoreCheck `
        -ConfirmLegacyDeviceOwnership:$ConfirmLegacyDeviceOwnership -IsLegacyRecord $IsLegacyRecord `
        -AllowPostTrialFaultNode:$AllowPostTrialFaultNode -SavedIntel $SavedIntel `
        -IsActiveSelfOwner:$AllowCurrentOwnerSelfHandback
    if (-not $own.Owned) {
        return [pscustomobject]@{
            Allowed = $false
            Status = [string]$own.Status
            ActiveLegacyEntry = $null
            ManualConfirmationRequired = [bool]$own.ManualConfirmationRequired
            CanonicalArrivalFileTimeUtc = $null
        }
    }
    $verifiedCanonicalFt = if ((Test-HasProp $own 'CanonicalArrivalFileTimeUtc') -and $null -ne $own.CanonicalArrivalFileTimeUtc) {
        [int64]$own.CanonicalArrivalFileTimeUtc
    } else { $null }
    if ($AllowCurrentOwnerSelfHandback) {
        $selfArrArr = @($selfArrivals)
        if ($selfArrArr.Count -ne 1 -or $null -eq $verifiedCanonicalFt -or [int64]$verifiedCanonicalFt -ne [int64]$selfArrArr[0]) {
            return [pscustomobject]@{
                Allowed = $false
                Status = 'ConflictingCanonicalArrivalEvidence'
                ActiveLegacyEntry = $null
                ManualConfirmationRequired = $false
                CanonicalArrivalFileTimeUtc = $null
            }
        }
    }
    return [pscustomobject]@{
        Allowed = $true
        Status = [string]$own.Status
        ActiveLegacyEntry = $null
        ManualConfirmationRequired = $false
        CanonicalArrivalFileTimeUtc = $verifiedCanonicalFt
    }
}

function Invoke-WatchdogRecoveryIfOwned(
    [string]$ManifestPath,
    [string]$ActiveOwnerPath,
    [pscustomobject]$SavedIntel,
    [scriptblock]$IsPidAliveFn = $null,
    [scriptblock]$ReadDevicePropsFn = $null,
    [scriptblock]$RestoreIntelFn = $null,
    [scriptblock]$RemoveStoreInfFn = $null,
    $CertStoreAdapter = $null,
    [scriptblock]$InspectStoreInfFn = $null,
    [switch]$ConfirmLegacyDeviceOwnership,
    $VerifiedCleanupRules = $null,
    [scriptblock]$InspectA1DrainEvidenceFn = $null,
    [scriptblock]$StopRadioFn = $null,
    [scriptblock]$QueryA1InterfaceRawFn = $null,
    [scriptblock]$EnumerateWudfHostProcessesFn = $null
) {
    if ([string]::IsNullOrWhiteSpace($ManifestPath) -or -not (Test-Path -LiteralPath $ManifestPath)) {
        return [pscustomobject]@{ Recovered = $false; Reason = 'NotOwnedOrRevoked'; RemovedPackage = $false; RemovedCertificates = @() }
    }
    $initialManifest = Get-Content -LiteralPath $ManifestPath -Raw | ConvertFrom-Json
    if ($null -eq $initialManifest) {
        return [pscustomobject]@{ Recovered = $false; Reason = 'NotOwnedOrRevoked'; RemovedPackage = $false; RemovedCertificates = @() }
    }
    return (Invoke-WithDeviceLeaseMutex -InstanceId ([string]$initialManifest.InstanceId) -Action {
        $manifest = Get-Content -LiteralPath $ManifestPath -Raw | ConvertFrom-Json
        $bypassStore = ($null -ne $RemoveStoreInfFn -and $null -eq $InspectStoreInfFn)
        $shouldRecover = $false
        try {
            $shouldRecover = Test-ShouldWatchdogRecoverCore -Manifest $manifest -ActiveOwnerPath $ActiveOwnerPath `
                -IsPidAliveFn $IsPidAliveFn -ReadDevicePropsFn $ReadDevicePropsFn `
                -ConfirmLegacyDeviceOwnership:$ConfirmLegacyDeviceOwnership `
                -InspectStoreInfFn $InspectStoreInfFn -BypassStoreCheck $bypassStore
        } catch {
            $readErr = $_.Exception.GetBaseException().Message
            try {
                $manifest | Add-Member -NotePropertyName LastRecoveryReason -NotePropertyValue 'DevicePropertyReadError' -Force
                $manifest | Add-Member -NotePropertyName LastRecoveryDetail -NotePropertyValue $readErr -Force
                $manifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $ManifestPath -Encoding UTF8
            } catch {}
            return [pscustomobject]@{
                Recovered = $false
                Reason = 'DevicePropertyReadError'
                Stage = 'WatchdogPreflightDeviceRead'
                Error = $readErr
                DeviceRestored = $false
                IntelBindingConfirmed = $false
                RemovedPackage = $false
                RemovedCertificates = @()
            }
        }
        if (-not $shouldRecover) {
            $rejReason = if ($script:LastWatchdogRejectionReason) { [string]$script:LastWatchdogRejectionReason } else { 'NotOwnedOrRevoked' }
            return [pscustomobject]@{ Recovered = $false; Reason = $rejReason; DeviceRestored = $false; IntelBindingConfirmed = $false; RemovedPackage = $false; RemovedCertificates = @() }
        }

        $wdDeviceProps = $null
        try {
            $wdDeviceProps = if ($null -ne $ReadDevicePropsFn) { & $ReadDevicePropsFn ([string]$manifest.InstanceId) }
                             else { Assert-NotHermeticProductionBackend 'Read-ProbeProperties'; Read-ProbeProperties ([string]$manifest.InstanceId) }
        } catch {
            $readErr = $_.Exception.GetBaseException().Message
            try {
                $manifest | Add-Member -NotePropertyName LastRecoveryReason -NotePropertyValue 'DevicePropertyReadError' -Force
                $manifest | Add-Member -NotePropertyName LastRecoveryDetail -NotePropertyValue $readErr -Force
                $manifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $ManifestPath -Encoding UTF8
            } catch {}
            return [pscustomobject]@{
                Recovered = $false
                Reason = 'DevicePropertyReadError'
                Stage = 'WatchdogDeviceRead'
                Error = $readErr
                DeviceRestored = $false
                IntelBindingConfirmed = $false
                RemovedPackage = $false
                RemovedCertificates = @()
            }
        }
        $alreadyIntel = Test-MatchesExpectedIntelBinding -Props $wdDeviceProps -SavedIntel $SavedIntel
        $onMarcoDrop = ($null -ne $wdDeviceProps -and $wdDeviceProps.Service -eq 'WUDFRd')
        $isA1WdSession = Test-IsA1SessionRecord -Record $manifest -ManifestPath $ManifestPath -LedgerPath $ActiveOwnerPath -InstanceId ([string]$manifest.InstanceId)
        $didRestoreDevice = $false

        if ($onMarcoDrop -and -not $alreadyIntel) {
            # Unified final pre-handback authority check on the final device read strictly BEFORE StopRadio or RestoreIntel!
            $auth = Test-FinalPreHandbackAuthority -InstanceId ([string]$manifest.InstanceId) `
                -ExpectedRecord $manifest -FinalProps $wdDeviceProps `
                -ManifestPath $ManifestPath -LedgerPath $ActiveOwnerPath `
                -IsPidAliveFn $IsPidAliveFn -InspectStoreInfFn $InspectStoreInfFn `
                -BypassStoreCheck $bypassStore -ConfirmLegacyDeviceOwnership:$ConfirmLegacyDeviceOwnership
            if (-not $auth.Allowed) {
                if ($auth.Status -notin @('ActiveCanonicalOwner', 'ActiveLegacyOwner', 'NotOwnedOrRevoked')) {
                    try {
                        $manifest | Add-Member -NotePropertyName LastRecoveryReason -NotePropertyValue ([string]$auth.Status) -Force
                        $manifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $ManifestPath -Encoding UTF8
                    } catch {}
                }
                return [pscustomobject]@{
                    Recovered = $false
                    Reason = [string]$auth.Status
                    ActiveLegacyOwner = ($auth.Status -eq 'ActiveLegacyOwner')
                    OwnerPid = if ($null -ne $auth.ActiveLegacyEntry) { [int]$auth.ActiveLegacyEntry.Record.OwnerPid } else { $null }
                    LegacyActiveFile = if ($null -ne $auth.ActiveLegacyEntry) { [string]$auth.ActiveLegacyEntry.ActiveSessionPath } else { $null }
                    ManualConfirmationRequired = [bool]$auth.ManualConfirmationRequired
                    DeviceRestored = $false
                    IntelBindingConfirmed = $false
                    RemovedPackage = $false
                    RemovedCertificates = @()
                }
            }
            # P1-1: Enforce A-1 handback permission & current target PDO strictly BEFORE first device write!
            $a1WdPreHb = Test-A1PreHandbackAuthorization -Record $manifest -CurrentProps $wdDeviceProps `
                -ManifestPath $ManifestPath -LedgerPath $ActiveOwnerPath `
                -InstanceId ([string]$manifest.InstanceId) -OwnerConfirmedDead $true
            if ($a1WdPreHb.IsA1 -and -not $a1WdPreHb.Allowed) {
                $preBlockIso = [datetime]::UtcNow.ToString('o')
                try {
                    # R29 P1-1: Reload Manifest from disk BEFORE updating LastRecoveryReason so any conflict
                    # markers just synced by Sync-A1ConflictMarkerToUnlockedRecords are NEVER overwritten!
                    if (Test-Path -LiteralPath $ManifestPath -PathType Leaf) {
                        $freshManPreBlk = [IO.File]::ReadAllText($ManifestPath, [Text.Encoding]::UTF8) | ConvertFrom-Json
                        if ($null -ne $freshManPreBlk -and [string]$freshManPreBlk.SessionId -ceq [string]$manifest.SessionId) {
                            $manifest = $freshManPreBlk
                        }
                    }
                    $manifest | Add-Member -NotePropertyName LastRecoveryReason -NotePropertyValue ([string]$a1WdPreHb.Reason) -Force
                    $manifest | Add-Member -NotePropertyName LastRecoveryDetail -NotePropertyValue "Watchdog blocked A-1 handback before device write ($($a1WdPreHb.Reason); recordedPDO=$($a1WdPreHb.RecordedTargetPdoName); currentPDO=$($a1WdPreHb.CurrentPdoName))." -Force
                    $manifest | ConvertTo-Json -Depth 9 | Set-Content -LiteralPath $ManifestPath -Encoding UTF8
                } catch {}
                foreach ($pathToUpdate in @($ActiveOwnerPath, (Get-CanonicalDeviceIndexPath ([string]$manifest.InstanceId)))) {
                    if ($pathToUpdate -and (Test-Path -LiteralPath $pathToUpdate)) {
                        try {
                            $ledPreBlk = Get-Content -LiteralPath $pathToUpdate -Raw | ConvertFrom-Json
                            if ($null -ne $ledPreBlk -and [uint64]$ledPreBlk.LastGeneration -eq [uint64]$manifest.Generation -and $ledPreBlk.SessionId -eq $manifest.SessionId) {
                                $ledPreBlk | Add-Member -NotePropertyName LastRecoveryReason -NotePropertyValue ([string]$a1WdPreHb.Reason) -Force
                                $ledPreBlk | Add-Member -NotePropertyName UpdatedUtc -NotePropertyValue $preBlockIso -Force
                                $ledPreBlk | ConvertTo-Json -Depth 9 | Set-Content -LiteralPath $pathToUpdate -Encoding UTF8
                            }
                        } catch {}
                    }
                }
                return [pscustomobject]@{
                    Recovered = $false
                    Reason = [string]$a1WdPreHb.Reason
                    DeviceRestored = $false
                    IntelBindingConfirmed = $false
                    RemovedPackage = $false
                    RemovedCertificates = @()
                    A1PreHandbackCheck = $a1WdPreHb
                }
            }
            if ($null -ne $RestoreIntelFn) {
                # A-1 is strictly zero-TX ACPI-only: NEVER call production wireless StopRadio for A-1 recovery!
                if (-not $isA1WdSession) { Invoke-RecoveryStopRadio -StopRadioFn $StopRadioFn -UsingMockRestore $true }
                & $RestoreIntelFn $SavedIntel $manifest.PublishedInf
            } else {
                Assert-NotHermeticProductionBackend 'RestoreIntel'
                if (-not $isA1WdSession) { Invoke-RecoveryStopRadio -StopRadioFn $StopRadioFn -UsingMockRestore $false }
                $chk = [Func[MarcoDrop.HandbackDecision]]{ return (Get-RadioRecoveryAuthorization $SavedIntel ([string]$manifest.PublishedInf) $manifest ([bool]$ConfirmLegacyDeviceOwnership) $true $ManifestPath $ActiveOwnerPath $false) }
                [void][MarcoDrop.IntelHandback]::SelectIntelAuthorized(
                    $SavedIntel.InstanceId, $SavedIntel.Inf, $SavedIntel.Provider,
                    $SavedIntel.Version, $SavedIntel.Section, $SavedIntel.Model, $true, $chk)
                Start-Sleep -Seconds 3
            }
            $didRestoreDevice = $true
            try {
                $postProps = if ($null -ne $ReadDevicePropsFn) { & $ReadDevicePropsFn ([string]$manifest.InstanceId) }
                             else { Assert-NotHermeticProductionBackend 'Read-ProbeProperties'; Read-ProbeProperties ([string]$manifest.InstanceId) }
                $alreadyIntel = Test-MatchesExpectedIntelBinding -Props $postProps -SavedIntel $SavedIntel
            } catch {
                $readErr = $_.Exception.GetBaseException().Message
                try {
                    $manifest | Add-Member -NotePropertyName LastRecoveryReason -NotePropertyValue 'DevicePropertyReadError' -Force
                    $manifest | Add-Member -NotePropertyName LastRecoveryDetail -NotePropertyValue $readErr -Force
                    $manifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $ManifestPath -Encoding UTF8
                } catch {}
                return [pscustomobject]@{
                    Recovered = $false
                    Reason = 'DevicePropertyReadError'
                    Stage = 'PostRestoreDeviceRead'
                    Error = $readErr
                    DeviceRestored = $true
                    IntelBindingConfirmed = $false
                    RemovedPackage = $false
                    RemovedCertificates = @()
                }
            }
        }

        if ($alreadyIntel) {
            # Pre-commit health re-read strictly BEFORE deleting certificates/packages or closing pending records
            try {
                $preCommitProps = if ($null -ne $ReadDevicePropsFn) { & $ReadDevicePropsFn ([string]$manifest.InstanceId) }
                                  else { Assert-NotHermeticProductionBackend 'Read-ProbeProperties'; Read-ProbeProperties ([string]$manifest.InstanceId) }
                $alreadyIntel = Test-MatchesExpectedIntelBinding -Props $preCommitProps -SavedIntel $SavedIntel
            } catch {
                $readErr = $_.Exception.GetBaseException().Message
                try {
                    $manifest | Add-Member -NotePropertyName LastRecoveryReason -NotePropertyValue 'DevicePropertyReadError' -Force
                    $manifest | Add-Member -NotePropertyName LastRecoveryDetail -NotePropertyValue $readErr -Force
                    $manifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $ManifestPath -Encoding UTF8
                } catch {}
                return [pscustomobject]@{
                    Recovered = $false
                    Reason = 'DevicePropertyReadError'
                    Stage = 'PreCommitDeviceRead'
                    Error = $readErr
                    DeviceRestored = $didRestoreDevice
                    IntelBindingConfirmed = $false
                    RemovedPackage = $false
                    RemovedCertificates = @()
                }
            }
        }

        if (-not $alreadyIntel) {
            $manifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $ManifestPath -Encoding UTF8
            return [pscustomobject]@{
                Recovered = $false
                Reason = 'ExpectedIntelBindingNotConfirmed'
                DeviceRestored = $didRestoreDevice
                IntelBindingConfirmed = $false
                RemovedPackage = $false
                RemovedCertificates = @()
            }
        }

        $nowIso = [datetime]::UtcNow.ToString('o')
        foreach ($pathToUpdate in @($ActiveOwnerPath, (Get-CanonicalDeviceIndexPath ([string]$manifest.InstanceId)))) {
            if ($pathToUpdate -and (Test-Path -LiteralPath $pathToUpdate)) {
                try {
                    $ledMid = Get-Content -LiteralPath $pathToUpdate -Raw | ConvertFrom-Json
                    if ($null -ne $ledMid -and [uint64]$ledMid.LastGeneration -eq [uint64]$manifest.Generation -and $ledMid.SessionId -eq $manifest.SessionId) {
                        $ledMid | Add-Member -NotePropertyName Stage -NotePropertyValue 'IntelRestoredPendingCleanup' -Force
                        $ledMid | Add-Member -NotePropertyName UpdatedUtc -NotePropertyValue $nowIso -Force
                        $ledMid | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $pathToUpdate -Encoding UTF8
                    }
                } catch {}
            }
        }

        # Shared A-1 drain/completion gate: NEVER remove DriverStore package, remove certs, or close
        # an A-1 session when IOCTL was submitted and lower completion/drain remains unconfirmed!
        # First check persisted state; if unconfirmed (and NOT a TargetPdoConflict), attempt to
        # verify & persist fresh production completion/safe-drain evidence directly!
        $wdDrainTry = $null
        $a1WdGate = Test-A1SessionCleanupEligibility -Record $manifest -ManifestPath $ManifestPath `
            -LedgerPath $ActiveOwnerPath -InstanceId ([string]$manifest.InstanceId) -OwnerConfirmedDead $true
        if ($a1WdGate.IsA1 -and -not $a1WdGate.CanCommitCleanup -and
            $a1WdGate.Reason -in @('A1DrainOrCompletionUnconfirmed', 'A1MissingManifestCannotProveNeverSubmitted', 'A1IdentityQueryInFlightDrainUnconfirmed', 'A1PartialPreQuerySequenceDrainUnconfirmed', 'A1PreReadRefusalDrainUnconfirmed')) {
            $wdDrainTry = Confirm-A1ProductionCompletionOrDrain -Record $manifest -ManifestPath $ManifestPath `
                -LedgerPath $ActiveOwnerPath -InstanceId ([string]$manifest.InstanceId) `
                -SavedIntel $SavedIntel -CurrentDeviceProps $preCommitProps `
                -InspectA1DrainEvidenceFn $InspectA1DrainEvidenceFn `
                -QueryA1InterfaceRawFn $QueryA1InterfaceRawFn `
                -EnumerateWudfHostProcessesFn $EnumerateWudfHostProcessesFn
            if ($wdDrainTry.Confirmed) {
                $manifest = [IO.File]::ReadAllText($ManifestPath, [Text.Encoding]::UTF8) | ConvertFrom-Json
                $a1WdGate = Test-A1SessionCleanupEligibility -Record $manifest -ManifestPath $ManifestPath `
                    -LedgerPath $ActiveOwnerPath -InstanceId ([string]$manifest.InstanceId) -OwnerConfirmedDead $true
            }
        }
        if ($a1WdGate.IsA1 -and -not $a1WdGate.CanCommitCleanup) {
            try {
                # R29 P1-1: Reload Manifest from disk BEFORE updating Stage/LastRecoveryReason so synced conflict fields are preserved!
                if (Test-Path -LiteralPath $ManifestPath -PathType Leaf) {
                    $freshManHold = [IO.File]::ReadAllText($ManifestPath, [Text.Encoding]::UTF8) | ConvertFrom-Json
                    if ($null -ne $freshManHold -and [string]$freshManHold.SessionId -ceq [string]$manifest.SessionId) {
                        $manifest = $freshManHold
                    }
                }
                $manifest | Add-Member -NotePropertyName Stage -NotePropertyValue 'IntelRestoredPendingCleanup' -Force
                $manifest | Add-Member -NotePropertyName LastRecoveryReason -NotePropertyValue ([string]$a1WdGate.Reason) -Force
                $manifest | Add-Member -NotePropertyName LastRecoveryDetail -NotePropertyValue 'Intel binding confirmed, but A-1 lower completion or safe drain is still unconfirmed; retaining DriverStore package, certificates, and pending records.' -Force
                $manifest | ConvertTo-Json -Depth 9 | Set-Content -LiteralPath $ManifestPath -Encoding UTF8
            } catch {}
            foreach ($pathToUpdate in @($ActiveOwnerPath, (Get-CanonicalDeviceIndexPath ([string]$manifest.InstanceId)))) {
                if ($pathToUpdate -and (Test-Path -LiteralPath $pathToUpdate)) {
                    try {
                        $ledA1Hold = Get-Content -LiteralPath $pathToUpdate -Raw | ConvertFrom-Json
                        if ($null -ne $ledA1Hold -and [uint64]$ledA1Hold.LastGeneration -eq [uint64]$manifest.Generation -and $ledA1Hold.SessionId -eq $manifest.SessionId) {
                            $ledA1Hold | Add-Member -NotePropertyName LastRecoveryReason -NotePropertyValue ([string]$a1WdGate.Reason) -Force
                            $ledA1Hold | ConvertTo-Json -Depth 9 | Set-Content -LiteralPath $pathToUpdate -Encoding UTF8
                        }
                    } catch {}
                }
            }
            return [pscustomobject]@{
                Recovered = $false
                Reason = [string]$a1WdGate.Reason
                DeviceRestored = $didRestoreDevice
                IntelBindingConfirmed = $alreadyIntel
                RemovedPackage = $false
                RemovedCertificates = @()
                A1DrainVerification = $wdDrainTry
            }
        }

        $removedPkg = $false
        $pkgPending = ([bool]$manifest.AddedPackage -and (-not $manifest.PSObject.Properties['PackageCleaned'] -or -not [bool]$manifest.PackageCleaned))
        if ($pkgPending -and $manifest.PublishedInf -match '\Aoem[0-9]+\.inf\z') {
            $trustedGen = Get-TrustedWatchdogGenerationState ([pscustomobject]@{
                SessionId = [string]$manifest.SessionId
                Generation = if ($null -ne $manifest.Generation) { [uint64]$manifest.Generation } else { [uint64]0 }
                InstanceId = [string]$manifest.InstanceId
                ManifestPath = $ManifestPath
                ActiveOwnerPath = $ActiveOwnerPath
                DeviceIndexPath = Get-CanonicalDeviceIndexPath ([string]$manifest.InstanceId)
            })
            if ($null -ne $trustedGen -and [bool]$trustedGen.IdentityConflict) {
                try {
                    $manifest | Add-Member -NotePropertyName LastRecoveryReason -NotePropertyValue 'Unconfirmed' -Force
                    $manifest | Add-Member -NotePropertyName LastRecoveryDetail -NotePropertyValue 'Conflicting PackageIdentity across manifest and lease ledger.' -Force
                    $manifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $ManifestPath -Encoding UTF8
                } catch {}
                return [pscustomobject]@{
                    Recovered = $false
                    Reason = 'Unconfirmed'
                    DeviceRestored = $didRestoreDevice
                    IntelBindingConfirmed = $alreadyIntel
                    RemovedPackage = $false
                    RemovedCertificates = @()
                }
            }
            $expectedPkgId = if ($null -ne $trustedGen -and -not [string]::IsNullOrWhiteSpace([string]$trustedGen.PackageIdentity)) {
                [string]$trustedGen.PackageIdentity
            } elseif ($manifest.PSObject.Properties['PackageIdentity'] -and -not [string]::IsNullOrWhiteSpace([string]$manifest.PackageIdentity)) {
                [string]$manifest.PackageIdentity
            } else { '' }
            $pkgRes = Invoke-VerifiedPackageRemoval -PublishedInf ([string]$manifest.PublishedInf) `
                -ExpectedIdentity $expectedPkgId -RemoveStoreInfFn $RemoveStoreInfFn `
                -InspectStoreInfFn $InspectStoreInfFn -VerifiedCleanupRules $VerifiedCleanupRules
            if (-not $pkgRes.Cleaned) {
                $errDetail = [string]$pkgRes.Error
                try {
                    $manifest | Add-Member -NotePropertyName LastRecoveryReason -NotePropertyValue ([string]$pkgRes.Disposition) -Force
                    $manifest | Add-Member -NotePropertyName LastRecoveryDetail -NotePropertyValue $errDetail -Force
                    $manifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $ManifestPath -Encoding UTF8
                } catch {}
                foreach ($pathToUpdate in @($ActiveOwnerPath, (Get-CanonicalDeviceIndexPath ([string]$manifest.InstanceId)))) {
                    if ($pathToUpdate -and (Test-Path -LiteralPath $pathToUpdate)) {
                        try {
                            $ledUnv = Get-Content -LiteralPath $pathToUpdate -Raw | ConvertFrom-Json
                            if ($null -ne $ledUnv -and [uint64]$ledUnv.LastGeneration -eq [uint64]$manifest.Generation -and $ledUnv.SessionId -eq $manifest.SessionId) {
                                $ledUnv | Add-Member -NotePropertyName LastRecoveryReason -NotePropertyValue ([string]$pkgRes.Disposition) -Force
                                $ledUnv | Add-Member -NotePropertyName LastRecoveryDetail -NotePropertyValue $errDetail -Force
                                $ledUnv | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $pathToUpdate -Encoding UTF8
                            }
                        } catch {}
                    }
                }
                return [pscustomobject]@{
                    Recovered = $false
                    Reason = [string]$pkgRes.Disposition
                    Error = $errDetail
                    DeviceRestored = $didRestoreDevice
                    IntelBindingConfirmed = $alreadyIntel
                    RemovedPackage = $false
                    RemovedCertificates = @()
                }
            }
            $removedPkg = [bool]$pkgRes.RemovedNow
            # Write manifest checkpoint FIRST (throws if manifest file is unwritable so caller sees checkpoint error);
            # on subsequent retry, Invoke-VerifiedPackageRemoval detects ConfirmedAbsent/ConfirmedReplaced cleanly.
            $manifest | Add-Member -NotePropertyName PackageCleaned -NotePropertyValue $true -Force
            $manifest | Add-Member -NotePropertyName PackageCleanupDisposition -NotePropertyValue ([string]$pkgRes.Disposition) -Force
            $manifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $ManifestPath -Encoding UTF8
            foreach ($pathToUpdate in @($ActiveOwnerPath, (Get-CanonicalDeviceIndexPath ([string]$manifest.InstanceId)))) {
                if ($pathToUpdate -and (Test-Path -LiteralPath $pathToUpdate)) {
                    try {
                        $ledPkg = Get-Content -LiteralPath $pathToUpdate -Raw | ConvertFrom-Json
                        if ($null -ne $ledPkg -and [uint64]$ledPkg.LastGeneration -eq [uint64]$manifest.Generation -and $ledPkg.SessionId -eq $manifest.SessionId) {
                            $ledPkg | Add-Member -NotePropertyName PackageCleaned -NotePropertyValue $true -Force
                            $ledPkg | Add-Member -NotePropertyName PackageCleanupDisposition -NotePropertyValue ([string]$pkgRes.Disposition) -Force
                            $ledPkg | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $pathToUpdate -Encoding UTF8
                        }
                    } catch {}
                }
            }
        }

        $removedCertsList = [System.Collections.Generic.List[string]]::new()
        $cleanedKeys = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        if ($manifest.PSObject.Properties['CleanedCertificateKeys'] -and $null -ne $manifest.CleanedCertificateKeys) {
            foreach ($k in @($manifest.CleanedCertificateKeys)) {
                if (-not [string]::IsNullOrWhiteSpace([string]$k)) { [void]$cleanedKeys.Add([string]$k) }
            }
        }
        $certPending = (@($manifest.AddedCertificates).Count -gt 0 -and (-not $manifest.PSObject.Properties['CertificatesCleaned'] -or -not [bool]$manifest.CertificatesCleaned))
        if ($certPending) {
            try {
                foreach ($entry in @($manifest.AddedCertificates)) {
                    if ($null -eq $entry -or [string]::IsNullOrWhiteSpace($entry.StoreName) -or [string]::IsNullOrWhiteSpace($entry.Thumbprint)) { continue }
                    $key = "$($entry.StoreName):$( ([string]$entry.Thumbprint).ToUpperInvariant() )"
                    if ($cleanedKeys.Contains($key)) { continue }
                    $stepRemoved = @(Remove-SessionCertificates -AddedEntries @($entry) -StoreAdapter $CertStoreAdapter)
                    foreach ($rItem in $stepRemoved) { $removedCertsList.Add([string]$rItem) }
                    [void]$cleanedKeys.Add($key)
                    $manifest | Add-Member -NotePropertyName CleanedCertificateKeys -NotePropertyValue @($cleanedKeys) -Force
                    $manifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $ManifestPath -Encoding UTF8
                }
                $manifest | Add-Member -NotePropertyName CertificatesCleaned -NotePropertyValue $true -Force
                $manifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $ManifestPath -Encoding UTF8
            } catch {
                $manifest | Add-Member -NotePropertyName CleanedCertificateKeys -NotePropertyValue @($cleanedKeys) -Force
                $manifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $ManifestPath -Encoding UTF8
                throw
            }
        }

        $allPkgDone = (-not [bool]$manifest.AddedPackage) -or [bool]$manifest.PackageCleaned
        $allCertDone = (@($manifest.AddedCertificates).Count -eq 0) -or [bool]$manifest.CertificatesCleaned
        if ($alreadyIntel -and $allPkgDone -and $allCertDone) {
            $manifest | Add-Member -NotePropertyName Stage -NotePropertyValue 'Completed' -Force
            $manifest | Add-Member -NotePropertyName Revoked -NotePropertyValue $true -Force
            $manifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $ManifestPath -Encoding UTF8
            $doneIso = [datetime]::UtcNow.ToString('o')
            foreach ($pathToUpdate in @($ActiveOwnerPath, (Get-CanonicalDeviceIndexPath ([string]$manifest.InstanceId)))) {
                if ($pathToUpdate -and (Test-Path -LiteralPath $pathToUpdate)) {
                    try {
                        $ledDone = Get-Content -LiteralPath $pathToUpdate -Raw | ConvertFrom-Json
                        if ($null -ne $ledDone -and [uint64]$ledDone.LastGeneration -eq [uint64]$manifest.Generation -and $ledDone.SessionId -eq $manifest.SessionId) {
                            $ledDone | Add-Member -NotePropertyName Active -NotePropertyValue $false -Force
                            $ledDone | Add-Member -NotePropertyName Stage -NotePropertyValue 'Completed' -Force
                            $ledDone | Add-Member -NotePropertyName PackageCleaned -NotePropertyValue $true -Force
                            $ledDone | Add-Member -NotePropertyName CertificatesCleaned -NotePropertyValue $true -Force
                            $ledDone | Add-Member -NotePropertyName UpdatedUtc -NotePropertyValue $doneIso -Force
                            $ledDone | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $pathToUpdate -Encoding UTF8
                        }
                    } catch {}
                }
            }
            return [pscustomobject]@{
                Recovered = $true
                Reason = 'RecoveredCrashedOwnerSession'
                DeviceRestored = $didRestoreDevice
                IntelBindingConfirmed = $alreadyIntel
                RemovedPackage = $removedPkg
                RemovedCertificates = $removedCertsList.ToArray()
            }
        }

        $manifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $ManifestPath -Encoding UTF8
        return [pscustomobject]@{
            Recovered = $false
            Reason = 'CleanupIncomplete'
            DeviceRestored = $didRestoreDevice
            IntelBindingConfirmed = $alreadyIntel
            RemovedPackage = $removedPkg
            RemovedCertificates = $removedCertsList.ToArray()
        }
    })
}

function Test-CanRecoverOrphanDevice(
    $InitialProps,
    [string]$StateDirectory = '',
    [scriptblock]$IsPidAliveFn = $null,
    [switch]$ConfirmLegacyDeviceOwnership,
    [scriptblock]$InspectStoreInfFn = $null
) {
    if ($null -eq $InitialProps) { return $false }
    if ($InitialProps.Service -ne 'WUDFRd' -or $InitialProps.DriverProvider -ne 'MarcoDrop UMDF contributors') {
        return $false
    }
    $explicitStateDir = -not [string]::IsNullOrWhiteSpace($StateDirectory)
    $insp = Get-DeviceOwnershipInspection -InstanceId ([string]$InitialProps.InstanceId) -CurrentProps $InitialProps `
        -StateDirectory $(if ($explicitStateDir) { $StateDirectory } else { '' }) `
        -IsPidAliveFn $IsPidAliveFn -EnforceMachineWide:(-not $explicitStateDir) `
        -ConfirmLegacyDeviceOwnership:$ConfirmLegacyDeviceOwnership -InspectStoreInfFn $InspectStoreInfFn
    if ($null -ne $insp.LiveCanonical -or $null -ne $insp.LiveLegacy) {
        return $false
    }
    if (-not $insp.BoundInfAccountedByDeadOwner) {
        return $false
    }
    return $true
}

function Invoke-LegacySessionRecovery(
    $LegacyEntry,
    [pscustomobject]$SavedIntel,
    [scriptblock]$ReadDevicePropsFn = $null,
    [scriptblock]$RestoreIntelFn = $null,
    [scriptblock]$RemoveStoreInfFn = $null,
    $CertStoreAdapter = $null,
    [scriptblock]$InspectStoreInfFn = $null,
    $VerifiedCleanupRules = $null,
    [scriptblock]$IsPidAliveFn = $null,
    [switch]$ConfirmLegacyDeviceOwnership
) {
    $act = $LegacyEntry.Record
    $manifest = $LegacyEntry.Manifest
    $manifestPath = $LegacyEntry.ManifestPath
    $pubInf = if ($null -ne $manifest -and -not [string]::IsNullOrWhiteSpace([string]$manifest.PublishedInf)) {
        [string]$manifest.PublishedInf
    } else {
        [string]$act.PublishedInf
    }
    $bypassStore = ($null -ne $RemoveStoreInfFn -and $null -eq $InspectStoreInfFn)
    $legDeviceProps = $null
    try {
        $legDeviceProps = if ($null -ne $ReadDevicePropsFn) { & $ReadDevicePropsFn ([string]$SavedIntel.InstanceId) }
                          else { Assert-NotHermeticProductionBackend 'Read-ProbeProperties'; Read-ProbeProperties ([string]$SavedIntel.InstanceId) }
    } catch {
        $readErr = $_.Exception.GetBaseException().Message
        return [pscustomobject]@{
            PriorLedgerSession = [string]$act.SessionId
            PriorGeneration = 0
            ActiveLegacyOwner = $false
            DeviceRestored = $false
            IntelBindingConfirmed = $false
            RecoveredViaLedger = $false
            RecoveryBlockReason = 'DevicePropertyReadError'
            Stage = 'LegacySessionDeviceRead'
            Error = $readErr
            RemovedPackage = $false
            RemovedCertificates = @()
        }
    }
    $alreadyIntel = Test-MatchesExpectedIntelBinding -Props $legDeviceProps -SavedIntel $SavedIntel
    $onMarcoDrop = ($null -ne $legDeviceProps -and $legDeviceProps.Service -eq 'WUDFRd')
    $didRestoreDevice = $false

    if ($onMarcoDrop -and -not $alreadyIntel) {
        $legRef = if ($null -ne $manifest) { $manifest } else { $act }
        $legAuth = Test-FinalPreHandbackAuthority -InstanceId ([string]$SavedIntel.InstanceId) `
            -ExpectedRecord $legRef -FinalProps $legDeviceProps `
            -ManifestPath $manifestPath -LedgerPath $LegacyEntry.ActiveSessionPath `
            -IsPidAliveFn $IsPidAliveFn -InspectStoreInfFn $InspectStoreInfFn `
            -BypassStoreCheck $bypassStore -IsLegacyRecord $true `
            -ConfirmLegacyDeviceOwnership:$ConfirmLegacyDeviceOwnership
        if (-not $legAuth.Allowed) {
            $isLiveLeg = ($legAuth.Status -eq 'ActiveLegacyOwner')
            $liveLegEntry = if ($null -ne $legAuth.ActiveLegacyEntry) { $legAuth.ActiveLegacyEntry } elseif ($isLiveLeg) { $LegacyEntry } else { $null }
            return [pscustomobject]@{
                PriorLedgerSession = if ($null -ne $liveLegEntry) { [string]$liveLegEntry.Record.SessionId } else { [string]$act.SessionId }
                PriorGeneration = 0
                OwnerPid = if ($null -ne $liveLegEntry) { [int]$liveLegEntry.Record.OwnerPid } else { $null }
                LegacyActiveFile = if ($null -ne $liveLegEntry) { [string]$liveLegEntry.ActiveSessionPath } else { $null }
                ActiveLegacyOwner = $isLiveLeg
                ManualConfirmationRequired = [bool]$legAuth.ManualConfirmationRequired
                DeviceRestored = $false
                IntelBindingConfirmed = $false
                RecoveredViaLedger = $false
                RecoveryBlockReason = [string]$legAuth.Status
                RemovedPackage = $false
                RemovedCertificates = @()
            }
        }
        if ($null -ne $RestoreIntelFn) {
            Invoke-RecoveryStopRadio -UsingMockRestore $true
            & $RestoreIntelFn $SavedIntel $pubInf
        } else {
            Assert-NotHermeticProductionBackend 'RestoreIntel'
            Invoke-RecoveryStopRadio -UsingMockRestore $false
            $chk = [Func[MarcoDrop.HandbackDecision]]{ return (Get-RadioRecoveryAuthorization $SavedIntel $pubInf $legRef ([bool]$ConfirmLegacyDeviceOwnership) $true $manifestPath $LegacyEntry.ActiveSessionPath $true) }
            [void][MarcoDrop.IntelHandback]::SelectIntelAuthorized(
                $SavedIntel.InstanceId, $SavedIntel.Inf, $SavedIntel.Provider,
                $SavedIntel.Version, $SavedIntel.Section, $SavedIntel.Model, $true, $chk)
            Start-Sleep -Seconds 3
        }
        $didRestoreDevice = $true
        try {
            $postProps = if ($null -ne $ReadDevicePropsFn) { & $ReadDevicePropsFn ([string]$SavedIntel.InstanceId) }
                         else { Assert-NotHermeticProductionBackend 'Read-ProbeProperties'; Read-ProbeProperties ([string]$SavedIntel.InstanceId) }
            $alreadyIntel = Test-MatchesExpectedIntelBinding -Props $postProps -SavedIntel $SavedIntel
        } catch {
            $readErr = $_.Exception.GetBaseException().Message
            return [pscustomobject]@{
                PriorLedgerSession = [string]$act.SessionId
                PriorGeneration = 0
                ActiveLegacyOwner = $false
                DeviceRestored = $true
                IntelBindingConfirmed = $false
                RecoveredViaLedger = $false
                RecoveryBlockReason = 'DevicePropertyReadError'
                Stage = 'PostRestoreDeviceRead'
                Error = $readErr
                RemovedPackage = $false
                RemovedCertificates = @()
            }
        }
    }

    if ($alreadyIntel) {
        # Pre-commit health re-read strictly BEFORE deleting certificates/packages or removing pending .23 records
        try {
            $preCommitProps = if ($null -ne $ReadDevicePropsFn) { & $ReadDevicePropsFn ([string]$SavedIntel.InstanceId) }
                              else { Assert-NotHermeticProductionBackend 'Read-ProbeProperties'; Read-ProbeProperties ([string]$SavedIntel.InstanceId) }
            $alreadyIntel = Test-MatchesExpectedIntelBinding -Props $preCommitProps -SavedIntel $SavedIntel
        } catch {
            $readErr = $_.Exception.GetBaseException().Message
            return [pscustomobject]@{
                PriorLedgerSession = [string]$act.SessionId
                PriorGeneration = 0
                ActiveLegacyOwner = $false
                DeviceRestored = $didRestoreDevice
                IntelBindingConfirmed = $false
                RecoveredViaLedger = $false
                RecoveryBlockReason = 'DevicePropertyReadError'
                Stage = 'PreCommitDeviceRead'
                Error = $readErr
                RemovedPackage = $false
                RemovedCertificates = @()
            }
        }
    }

    if (-not $alreadyIntel) {
        return [pscustomobject]@{
            PriorLedgerSession = [string]$act.SessionId
            PriorGeneration = 0
            ActiveLegacyOwner = $false
            DeviceRestored = $didRestoreDevice
            IntelBindingConfirmed = $false
            RecoveredViaLedger = $false
            RecoveryBlockReason = 'ExpectedIntelBindingNotConfirmed'
            RemovedPackage = $false
            RemovedCertificates = @()
        }
    }

    $removedPkg = $false
    $removedCertsList = [System.Collections.Generic.List[string]]::new()
    if ($null -ne $manifest) {
        # Clean thumbprint-pinned certificates once Intel is confirmed restored, independent of DriverStore package verification.
        $certPending = (@($manifest.AddedCertificates).Count -gt 0 -and (-not $manifest.PSObject.Properties['CertificatesCleaned'] -or -not [bool]$manifest.CertificatesCleaned))
        if ($certPending) {
            $stepRemoved = @(Remove-SessionCertificates -AddedEntries @($manifest.AddedCertificates) -StoreAdapter $CertStoreAdapter)
            foreach ($rItem in $stepRemoved) { $removedCertsList.Add([string]$rItem) }
            if ($manifestPath -and (Test-Path -LiteralPath $manifestPath)) {
                $manifest | Add-Member -NotePropertyName CertificatesCleaned -NotePropertyValue $true -Force
                $manifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $manifestPath -Encoding UTF8
            }
        }
        $pkgPending = ([bool]$manifest.AddedPackage -and (-not $manifest.PSObject.Properties['PackageCleaned'] -or -not [bool]$manifest.PackageCleaned))
        if ($pkgPending -and $pubInf -match '\Aoem[0-9]+\.inf\z') {
            $expectedPkgId = if ($manifest.PSObject.Properties['PackageIdentity'] -and -not [string]::IsNullOrWhiteSpace([string]$manifest.PackageIdentity)) {
                [string]$manifest.PackageIdentity
            } else { '' }
            $pkgRes = Invoke-VerifiedPackageRemoval -PublishedInf $pubInf -ExpectedIdentity $expectedPkgId `
                -RemoveStoreInfFn $RemoveStoreInfFn -InspectStoreInfFn $InspectStoreInfFn `
                -VerifiedCleanupRules $VerifiedCleanupRules
            if (-not $pkgRes.Cleaned) {
                if ($manifestPath -and (Test-Path -LiteralPath $manifestPath)) {
                    try {
                        $manifest | Add-Member -NotePropertyName LastRecoveryReason -NotePropertyValue ([string]$pkgRes.Disposition) -Force
                        $manifest | Add-Member -NotePropertyName LastRecoveryDetail -NotePropertyValue ([string]$pkgRes.Error) -Force
                        $manifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $manifestPath -Encoding UTF8
                    } catch {}
                }
                return [pscustomobject]@{
                    PriorLedgerSession = [string]$act.SessionId
                    PriorGeneration = 0
                    ActiveLegacyOwner = $false
                    DeviceRestored = $didRestoreDevice
                    IntelBindingConfirmed = $alreadyIntel
                    RecoveredViaLedger = $false
                    RecoveryBlockReason = [string]$pkgRes.Disposition
                    RemovedPackage = $false
                    RemovedCertificates = $removedCertsList.ToArray()
                }
            }
            $removedPkg = [bool]$pkgRes.RemovedNow
            if ($manifestPath -and (Test-Path -LiteralPath $manifestPath)) {
                $manifest | Add-Member -NotePropertyName PackageCleaned -NotePropertyValue $true -Force
                $manifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $manifestPath -Encoding UTF8
            }
        }
        if ($manifestPath -and (Test-Path -LiteralPath $manifestPath)) {
            Remove-Item -LiteralPath $manifestPath -Force -ErrorAction SilentlyContinue
        }
    }
    if ($LegacyEntry.ActiveSessionPath -and (Test-Path -LiteralPath $LegacyEntry.ActiveSessionPath)) {
        Remove-Item -LiteralPath $LegacyEntry.ActiveSessionPath -Force -ErrorAction SilentlyContinue
    }
    return [pscustomobject]@{
        PriorLedgerSession = [string]$act.SessionId
        PriorGeneration = 0
        ActiveLegacyOwner = $false
        DeviceRestored = $didRestoreDevice
        IntelBindingConfirmed = $alreadyIntel
        RecoveredViaLedger = $true
        RemovedPackage = $removedPkg
        RemovedCertificates = $removedCertsList.ToArray()
    }
}

function Invoke-LedgerFallbackRecovery(
    [string]$LedgerPath,
    $LedgerRecord,
    [pscustomobject]$SavedIntel,
    [scriptblock]$ReadDevicePropsFn = $null,
    [scriptblock]$RestoreIntelFn = $null,
    [scriptblock]$RemoveStoreInfFn = $null,
    $CertStoreAdapter = $null,
    [scriptblock]$InspectStoreInfFn = $null,
    $VerifiedCleanupRules = $null,
    [scriptblock]$IsPidAliveFn = $null,
    [switch]$ConfirmLegacyDeviceOwnership,
    [scriptblock]$InspectA1DrainEvidenceFn = $null,
    [scriptblock]$StopRadioFn = $null,
    [scriptblock]$QueryA1InterfaceRawFn = $null,
    [scriptblock]$EnumerateWudfHostProcessesFn = $null
) {
    $hasAddedPkgProp = ($null -ne $LedgerRecord.PSObject.Properties['AddedPackage'])
    $pubInf = [string]$LedgerRecord.PublishedInf
    $pkgPending = if ($hasAddedPkgProp) {
        ([bool]$LedgerRecord.AddedPackage -and (-not $LedgerRecord.PSObject.Properties['PackageCleaned'] -or -not [bool]$LedgerRecord.PackageCleaned))
    } else {
        (-not [string]::IsNullOrWhiteSpace($pubInf))
    }
    $certPending = ($LedgerRecord.PSObject.Properties['AddedCertificates'] -and @($LedgerRecord.AddedCertificates).Count -gt 0 -and
        (-not $LedgerRecord.PSObject.Properties['CertificatesCleaned'] -or -not [bool]$LedgerRecord.CertificatesCleaned))
    $provablyEmptyLease = ([string]::IsNullOrWhiteSpace($pubInf) -and -not $pkgPending -and -not $certPending)

    $bypassStore = ($null -ne $RemoveStoreInfFn -and $null -eq $InspectStoreInfFn)
    $idxPath = Get-CanonicalDeviceIndexPath ([string]$SavedIntel.InstanceId)
    if (Test-Path -LiteralPath $idxPath -PathType Leaf) {
        try {
            $idxDoc = Get-Content -LiteralPath $idxPath -Raw | ConvertFrom-Json
            if ($null -ne $idxDoc -and $null -ne $idxDoc.LastGeneration -and $null -ne $LedgerRecord.LastGeneration) {
                if ([uint64]$LedgerRecord.LastGeneration -ne [uint64]$idxDoc.LastGeneration -or
                    [string]$LedgerRecord.SessionId -cne [string]$idxDoc.SessionId -or
                    [string]$idxDoc.Stage -eq 'Completed') {
                    return [pscustomobject]@{
                        PriorLedgerSession = $LedgerRecord.SessionId; PriorGeneration = $LedgerRecord.LastGeneration
                        RecoveredViaLedger = $false; RecoveryBlockReason = 'NotOwnedOrRevoked'; RemovedPackage = $false; RemovedCertificates = @()
                    }
                }
            }
        } catch {
            return [pscustomobject]@{
                PriorLedgerSession = $LedgerRecord.SessionId; PriorGeneration = $LedgerRecord.LastGeneration
                RecoveredViaLedger = $false; RecoveryBlockReason = 'NotOwnedOrRevoked'; RemovedPackage = $false; RemovedCertificates = @()
            }
        }
    }
    if (Test-IsLedgerRecordOwnerAlive -Record $LedgerRecord -IsPidAliveFn $IsPidAliveFn) {
        return [pscustomobject]@{
            PriorLedgerSession = $LedgerRecord.SessionId; PriorGeneration = $LedgerRecord.LastGeneration
            RecoveredViaLedger = $false; RecoveryBlockReason = 'ActiveCanonicalOwner'; RemovedPackage = $false; RemovedCertificates = @()
        }
    }
    foreach ($leg in @(Find-LegacyActiveSessionRecords -InstanceId ([string]$SavedIntel.InstanceId))) {
        if (Test-IsLegacyActiveSessionOwnerAlive -Record $leg.Record -CompanionManifest $leg.Manifest -IsPidAliveFn $IsPidAliveFn) {
            return [pscustomobject]@{
                PriorLedgerSession = $LedgerRecord.SessionId; PriorGeneration = $LedgerRecord.LastGeneration
                RecoveredViaLedger = $false; RecoveryBlockReason = 'ActiveLegacyOwner'; RemovedPackage = $false; RemovedCertificates = @()
            }
        }
    }

    $fbCurDeviceProps = $null
    try {
        $fbCurDeviceProps = if ($null -ne $ReadDevicePropsFn) { & $ReadDevicePropsFn ([string]$SavedIntel.InstanceId) }
                            else { Assert-NotHermeticProductionBackend 'Read-ProbeProperties'; Read-ProbeProperties ([string]$SavedIntel.InstanceId) }
    } catch {
        $readErr = $_.Exception.GetBaseException().Message
        return [pscustomobject]@{
            PriorLedgerSession = $LedgerRecord.SessionId
            PriorGeneration = $LedgerRecord.LastGeneration
            DeviceRestored = $false
            IntelBindingConfirmed = $false
            RecoveredViaLedger = $false
            RecoveryBlockReason = 'DevicePropertyReadError'
            Stage = 'LedgerFallbackDeviceRead'
            Error = $readErr
            RemovedPackage = $false
            RemovedCertificates = @()
        }
    }
    $alreadyIntel = Test-MatchesExpectedIntelBinding -Props $fbCurDeviceProps -SavedIntel $SavedIntel
    $onMarcoDrop = ($null -ne $fbCurDeviceProps -and $fbCurDeviceProps.Service -eq 'WUDFRd')
    $didRestoreDevice = $false

    if (-not $provablyEmptyLease -and -not $hasAddedPkgProp) {
        return [pscustomobject]@{
            PriorLedgerSession = $LedgerRecord.SessionId
            PriorGeneration = $LedgerRecord.LastGeneration
            DeviceRestored = $false
            IntelBindingConfirmed = $alreadyIntel
            RecoveredViaLedger = $false
            RecoveryBlockReason = 'UnconfirmedMissingManifestEntitlement'
            RemovedPackage = $false
            RemovedCertificates = @()
        }
    }

    if ($onMarcoDrop -and -not $alreadyIntel) {
        $own1 = Test-CanonicalBoundDeviceOwnership -Record $LedgerRecord -Props $fbCurDeviceProps `
            -InspectStoreInfFn $InspectStoreInfFn -BypassStoreCheck $bypassStore `
            -ConfirmLegacyDeviceOwnership:$ConfirmLegacyDeviceOwnership
        if (-not $own1.Owned) {
            return [pscustomobject]@{
                PriorLedgerSession = $LedgerRecord.SessionId
                PriorGeneration = $LedgerRecord.LastGeneration
                DeviceRestored = $false
                IntelBindingConfirmed = $false
                RecoveredViaLedger = $false
                RecoveryBlockReason = [string]$own1.Status
                RemovedPackage = $false
                RemovedCertificates = @()
            }
        }
        $fbFinalDeviceProps = $null
        try {
            $fbFinalDeviceProps = if ($null -ne $ReadDevicePropsFn) { & $ReadDevicePropsFn ([string]$SavedIntel.InstanceId) }
                                  else { Assert-NotHermeticProductionBackend 'Read-ProbeProperties'; Read-ProbeProperties ([string]$SavedIntel.InstanceId) }
        } catch {
            $readErr = $_.Exception.GetBaseException().Message
            return [pscustomobject]@{
                PriorLedgerSession = $LedgerRecord.SessionId
                PriorGeneration = $LedgerRecord.LastGeneration
                DeviceRestored = $false
                IntelBindingConfirmed = $false
                RecoveredViaLedger = $false
                RecoveryBlockReason = 'DevicePropertyReadError'
                Stage = 'LedgerFallbackFinalDeviceRead'
                Error = $readErr
                RemovedPackage = $false
                RemovedCertificates = @()
            }
        }
        # Unified final pre-handback authority check on the final device read strictly BEFORE StopRadio or RestoreIntel!
        $fbAuth = Test-FinalPreHandbackAuthority -InstanceId ([string]$SavedIntel.InstanceId) `
            -ExpectedRecord $LedgerRecord -FinalProps $fbFinalDeviceProps `
            -ManifestPath '' -LedgerPath $LedgerPath `
            -IsPidAliveFn $IsPidAliveFn -InspectStoreInfFn $InspectStoreInfFn `
            -BypassStoreCheck $bypassStore -ConfirmLegacyDeviceOwnership:$ConfirmLegacyDeviceOwnership
        if (-not $fbAuth.Allowed) {
            $isLiveLeg = ($fbAuth.Status -eq 'ActiveLegacyOwner')
            $liveLegEntry = $fbAuth.ActiveLegacyEntry
            return [pscustomobject]@{
                PriorLedgerSession = if ($isLiveLeg -and $null -ne $liveLegEntry) { [string]$liveLegEntry.Record.SessionId } else { $LedgerRecord.SessionId }
                PriorGeneration = $LedgerRecord.LastGeneration
                OwnerPid = if ($isLiveLeg -and $null -ne $liveLegEntry) { [int]$liveLegEntry.Record.OwnerPid } else { $null }
                LegacyActiveFile = if ($isLiveLeg -and $null -ne $liveLegEntry) { [string]$liveLegEntry.ActiveSessionPath } else { $null }
                ActiveLegacyOwner = $isLiveLeg
                ManualConfirmationRequired = [bool]$fbAuth.ManualConfirmationRequired
                DeviceRestored = $false
                IntelBindingConfirmed = $false
                RecoveredViaLedger = $false
                RecoveryBlockReason = [string]$fbAuth.Status
                RemovedPackage = $false
                RemovedCertificates = @()
            }
        }
        $isA1FbSession = Test-IsA1SessionRecord -Record $LedgerRecord -ManifestPath '' -LedgerPath $LedgerPath -InstanceId ([string]$SavedIntel.InstanceId)
        # P1-1: Enforce A-1 handback permission & current target PDO strictly BEFORE first device write!
        $a1FbPreHb = Test-A1PreHandbackAuthorization -Record $LedgerRecord -CurrentProps $fbFinalDeviceProps `
            -ManifestPath '' -LedgerPath $LedgerPath `
            -InstanceId ([string]$SavedIntel.InstanceId) -OwnerConfirmedDead $true
        if ($a1FbPreHb.IsA1 -and -not $a1FbPreHb.Allowed) {
            $preFbIso = [datetime]::UtcNow.ToString('o')
            foreach ($pathToUpdate in @($LedgerPath, (Get-CanonicalDeviceIndexPath ([string]$SavedIntel.InstanceId)))) {
                if ($pathToUpdate -and (Test-Path -LiteralPath $pathToUpdate)) {
                    try {
                        $ledPreFb = Get-Content -LiteralPath $pathToUpdate -Raw | ConvertFrom-Json
                        if ($null -ne $ledPreFb -and [uint64]$ledPreFb.LastGeneration -eq [uint64]$LedgerRecord.LastGeneration -and $ledPreFb.SessionId -eq $LedgerRecord.SessionId) {
                            $ledPreFb | Add-Member -NotePropertyName LastRecoveryReason -NotePropertyValue ([string]$a1FbPreHb.Reason) -Force
                            $ledPreFb | Add-Member -NotePropertyName UpdatedUtc -NotePropertyValue $preFbIso -Force
                            $ledPreFb | ConvertTo-Json -Depth 9 | Set-Content -LiteralPath $pathToUpdate -Encoding UTF8
                        }
                    } catch {}
                }
            }
            return [pscustomobject]@{
                PriorLedgerSession = $LedgerRecord.SessionId
                PriorGeneration = $LedgerRecord.LastGeneration
                DeviceRestored = $false
                IntelBindingConfirmed = $false
                RecoveredViaLedger = $false
                RecoveryBlockReason = [string]$a1FbPreHb.Reason
                RemovedPackage = $false
                RemovedCertificates = @()
                A1PreHandbackCheck = $a1FbPreHb
            }
        }
        if ($null -ne $RestoreIntelFn) {
            # A-1 is strictly zero-TX ACPI-only: NEVER call production wireless StopRadio for A-1 recovery!
            if (-not $isA1FbSession) { Invoke-RecoveryStopRadio -StopRadioFn $StopRadioFn -UsingMockRestore $true }
            & $RestoreIntelFn $SavedIntel $pubInf
        } else {
            Assert-NotHermeticProductionBackend 'RestoreIntel'
            if (-not $isA1FbSession) { Invoke-RecoveryStopRadio -StopRadioFn $StopRadioFn -UsingMockRestore $false }
            $chk = [Func[MarcoDrop.HandbackDecision]]{ return (Get-RadioRecoveryAuthorization $SavedIntel $pubInf $LedgerRecord ([bool]$ConfirmLegacyDeviceOwnership) $true '' $LedgerPath $false) }
            [void][MarcoDrop.IntelHandback]::SelectIntelAuthorized(
                $SavedIntel.InstanceId, $SavedIntel.Inf, $SavedIntel.Provider,
                $SavedIntel.Version, $SavedIntel.Section, $SavedIntel.Model, $true, $chk)
            Start-Sleep -Seconds 3
        }
        $didRestoreDevice = $true
        try {
            $postProps = if ($null -ne $ReadDevicePropsFn) { & $ReadDevicePropsFn ([string]$SavedIntel.InstanceId) }
                         else { Assert-NotHermeticProductionBackend 'Read-ProbeProperties'; Read-ProbeProperties ([string]$SavedIntel.InstanceId) }
            $alreadyIntel = Test-MatchesExpectedIntelBinding -Props $postProps -SavedIntel $SavedIntel
        } catch {
            $readErr = $_.Exception.GetBaseException().Message
            return [pscustomobject]@{
                PriorLedgerSession = $LedgerRecord.SessionId
                PriorGeneration = $LedgerRecord.LastGeneration
                DeviceRestored = $true
                IntelBindingConfirmed = $false
                RecoveredViaLedger = $false
                RecoveryBlockReason = 'DevicePropertyReadError'
                Stage = 'PostRestoreDeviceRead'
                Error = $readErr
                RemovedPackage = $false
                RemovedCertificates = @()
            }
        }
    }

    if ($alreadyIntel) {
        # Pre-commit health re-read strictly BEFORE deleting certificates/packages or closing pending ledger records
        try {
            $preCommitProps = if ($null -ne $ReadDevicePropsFn) { & $ReadDevicePropsFn ([string]$SavedIntel.InstanceId) }
                              else { Assert-NotHermeticProductionBackend 'Read-ProbeProperties'; Read-ProbeProperties ([string]$SavedIntel.InstanceId) }
            $alreadyIntel = Test-MatchesExpectedIntelBinding -Props $preCommitProps -SavedIntel $SavedIntel
        } catch {
            $readErr = $_.Exception.GetBaseException().Message
            return [pscustomobject]@{
                PriorLedgerSession = $LedgerRecord.SessionId
                PriorGeneration = $LedgerRecord.LastGeneration
                DeviceRestored = $didRestoreDevice
                IntelBindingConfirmed = $false
                RecoveredViaLedger = $false
                RecoveryBlockReason = 'DevicePropertyReadError'
                Stage = 'PreCommitDeviceRead'
                Error = $readErr
                RemovedPackage = $false
                RemovedCertificates = @()
            }
        }
    }

    if (-not $alreadyIntel) {
        return [pscustomobject]@{
            PriorLedgerSession = $LedgerRecord.SessionId
            PriorGeneration = $LedgerRecord.LastGeneration
            DeviceRestored = $didRestoreDevice
            IntelBindingConfirmed = $false
            RecoveredViaLedger = $false
            RecoveryBlockReason = 'ExpectedIntelBindingNotConfirmed'
            RemovedPackage = $false
            RemovedCertificates = @()
        }
    }

    # Shared A-1 drain/completion gate for ledger fallback recovery (-RecoverPriorSessionOnly):
    $fbDrainTry = $null
    $a1FbGate = Test-A1SessionCleanupEligibility -Record $LedgerRecord -ManifestPath '' `
        -LedgerPath $LedgerPath -InstanceId ([string]$SavedIntel.InstanceId) -OwnerConfirmedDead $true
    if ($a1FbGate.IsA1 -and -not $a1FbGate.CanCommitCleanup -and
        $a1FbGate.Reason -in @('A1DrainOrCompletionUnconfirmed', 'A1MissingManifestCannotProveNeverSubmitted', 'A1IdentityQueryInFlightDrainUnconfirmed', 'A1PartialPreQuerySequenceDrainUnconfirmed', 'A1PreReadRefusalDrainUnconfirmed')) {
        $fbDrainTry = Confirm-A1ProductionCompletionOrDrain -Record $LedgerRecord -ManifestPath '' `
            -LedgerPath $LedgerPath -InstanceId ([string]$SavedIntel.InstanceId) `
            -SavedIntel $SavedIntel -CurrentDeviceProps $preCommitProps `
            -InspectA1DrainEvidenceFn $InspectA1DrainEvidenceFn `
            -QueryA1InterfaceRawFn $QueryA1InterfaceRawFn `
            -EnumerateWudfHostProcessesFn $EnumerateWudfHostProcessesFn
        if ($fbDrainTry.Confirmed) {
            $LedgerRecord = [IO.File]::ReadAllText($LedgerPath, [Text.Encoding]::UTF8) | ConvertFrom-Json
            $a1FbGate = Test-A1SessionCleanupEligibility -Record $LedgerRecord -ManifestPath '' `
                -LedgerPath $LedgerPath -InstanceId ([string]$SavedIntel.InstanceId) -OwnerConfirmedDead $true
        }
    }
    if ($a1FbGate.IsA1 -and -not $a1FbGate.CanCommitCleanup) {
        $holdIso = [datetime]::UtcNow.ToString('o')
        foreach ($pathToUpdate in @($LedgerPath, (Get-CanonicalDeviceIndexPath ([string]$SavedIntel.InstanceId)))) {
            if ($pathToUpdate -and (Test-Path -LiteralPath $pathToUpdate)) {
                try {
                    $ledHold = Get-Content -LiteralPath $pathToUpdate -Raw | ConvertFrom-Json
                    if ($null -ne $ledHold -and [uint64]$ledHold.LastGeneration -eq [uint64]$LedgerRecord.LastGeneration -and $ledHold.SessionId -eq $LedgerRecord.SessionId) {
                        $ledHold | Add-Member -NotePropertyName Stage -NotePropertyValue 'IntelRestoredPendingCleanup' -Force
                        $ledHold | Add-Member -NotePropertyName LastRecoveryReason -NotePropertyValue ([string]$a1FbGate.Reason) -Force
                        $ledHold | Add-Member -NotePropertyName UpdatedUtc -NotePropertyValue $holdIso -Force
                        $ledHold | ConvertTo-Json -Depth 9 | Set-Content -LiteralPath $pathToUpdate -Encoding UTF8
                    }
                } catch {}
            }
        }
        return [pscustomobject]@{
            PriorLedgerSession = $LedgerRecord.SessionId
            PriorGeneration = $LedgerRecord.LastGeneration
            DeviceRestored = $didRestoreDevice
            IntelBindingConfirmed = $alreadyIntel
            RecoveredViaLedger = $false
            RecoveryBlockReason = [string]$a1FbGate.Reason
            RemovedPackage = $false
            RemovedCertificates = @()
            A1DrainVerification = $fbDrainTry
        }
    }

    $removedPkg = $false
    if ($pkgPending) {
        $trustedLed = Get-TrustedWatchdogGenerationState ([pscustomobject]@{
            SessionId = [string]$LedgerRecord.SessionId
            Generation = if ($null -ne $LedgerRecord.LastGeneration) { [uint64]$LedgerRecord.LastGeneration } else { [uint64]0 }
            InstanceId = [string]$SavedIntel.InstanceId
            ManifestPath = ''
            ActiveOwnerPath = $LedgerPath
            DeviceIndexPath = Get-CanonicalDeviceIndexPath ([string]$SavedIntel.InstanceId)
        })
        if ($null -ne $trustedLed -and [bool]$trustedLed.IdentityConflict) {
            return [pscustomobject]@{
                PriorLedgerSession = $LedgerRecord.SessionId
                PriorGeneration = $LedgerRecord.LastGeneration
                DeviceRestored = $didRestoreDevice
                IntelBindingConfirmed = $alreadyIntel
                RecoveredViaLedger = $false
                RecoveryBlockReason = 'Unconfirmed'
                RemovedPackage = $false
                RemovedCertificates = @()
            }
        }
        $expectedPkgId = if ($null -ne $trustedLed -and -not [string]::IsNullOrWhiteSpace([string]$trustedLed.PackageIdentity)) {
            [string]$trustedLed.PackageIdentity
        } elseif ($LedgerRecord.PSObject.Properties['PackageIdentity'] -and -not [string]::IsNullOrWhiteSpace([string]$LedgerRecord.PackageIdentity)) {
            [string]$LedgerRecord.PackageIdentity
        } else { '' }
        $canVerifyWithoutManifest = (-not [string]::IsNullOrWhiteSpace($expectedPkgId)) -or ($null -ne $VerifiedCleanupRules) -or
            ($null -ne $InspectStoreInfFn) -or ($null -ne $RemoveStoreInfFn) -or
            (('MarcoDrop.ProbeStoreApi' -as [type]) -and [MarcoDrop.ProbeStoreApi].GetMethod('GetPackageIdentity', [type[]]@([string])) -ne $null)
        if (-not $canVerifyWithoutManifest) {
            return [pscustomobject]@{
                PriorLedgerSession = $LedgerRecord.SessionId
                PriorGeneration = $LedgerRecord.LastGeneration
                DeviceRestored = $didRestoreDevice
                IntelBindingConfirmed = $alreadyIntel
                RecoveredViaLedger = $false
                RecoveryBlockReason = 'Unconfirmed'
                RemovedPackage = $false
                RemovedCertificates = @()
            }
        }
        $pkgRes = Invoke-VerifiedPackageRemoval -PublishedInf $pubInf -ExpectedIdentity $expectedPkgId `
            -RemoveStoreInfFn $RemoveStoreInfFn -InspectStoreInfFn $InspectStoreInfFn `
            -VerifiedCleanupRules $VerifiedCleanupRules
        if (-not $pkgRes.Cleaned) {
            foreach ($pathToUpdate in @($LedgerPath, (Get-CanonicalDeviceIndexPath ([string]$SavedIntel.InstanceId)))) {
                if ($pathToUpdate -and (Test-Path -LiteralPath $pathToUpdate)) {
                    try {
                        $ledErr = Get-Content -LiteralPath $pathToUpdate -Raw | ConvertFrom-Json
                        if ($null -ne $ledErr -and [uint64]$ledErr.LastGeneration -eq [uint64]$LedgerRecord.LastGeneration -and $ledErr.SessionId -eq $LedgerRecord.SessionId) {
                            $ledErr | Add-Member -NotePropertyName LastRecoveryReason -NotePropertyValue ([string]$pkgRes.Disposition) -Force
                            $ledErr | Add-Member -NotePropertyName LastRecoveryDetail -NotePropertyValue ([string]$pkgRes.Error) -Force
                            $ledErr | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $pathToUpdate -Encoding UTF8
                        }
                    } catch {}
                }
            }
            return [pscustomobject]@{
                PriorLedgerSession = $LedgerRecord.SessionId
                PriorGeneration = $LedgerRecord.LastGeneration
                DeviceRestored = $didRestoreDevice
                IntelBindingConfirmed = $alreadyIntel
                RecoveredViaLedger = $false
                RecoveryBlockReason = [string]$pkgRes.Disposition
                RemovedPackage = $false
                RemovedCertificates = @()
            }
        }
        $removedPkg = [bool]$pkgRes.RemovedNow
    }

    $removedCertsList = [System.Collections.Generic.List[string]]::new()
    $cleanedKeys = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    if ($LedgerRecord.PSObject.Properties['CleanedCertificateKeys'] -and $null -ne $LedgerRecord.CleanedCertificateKeys) {
        foreach ($k in @($LedgerRecord.CleanedCertificateKeys)) {
            if (-not [string]::IsNullOrWhiteSpace([string]$k)) { [void]$cleanedKeys.Add([string]$k) }
        }
    }
    if ($certPending) {
        try {
            foreach ($entry in @($LedgerRecord.AddedCertificates)) {
                if ($null -eq $entry -or [string]::IsNullOrWhiteSpace($entry.StoreName) -or [string]::IsNullOrWhiteSpace($entry.Thumbprint)) { continue }
                $key = "$($entry.StoreName):$( ([string]$entry.Thumbprint).ToUpperInvariant() )"
                if ($cleanedKeys.Contains($key)) { continue }
                $stepRemoved = @(Remove-SessionCertificates -AddedEntries @($entry) -StoreAdapter $CertStoreAdapter)
                foreach ($rItem in $stepRemoved) { $removedCertsList.Add([string]$rItem) }
                [void]$cleanedKeys.Add($key)
                foreach ($pathToUpdate in @($LedgerPath, (Get-CanonicalDeviceIndexPath ([string]$SavedIntel.InstanceId)))) {
                    if ($pathToUpdate -and (Test-Path -LiteralPath $pathToUpdate)) {
                        try {
                            $ledCert = Get-Content -LiteralPath $pathToUpdate -Raw | ConvertFrom-Json
                            if ($null -ne $ledCert -and [uint64]$ledCert.LastGeneration -eq [uint64]$LedgerRecord.LastGeneration -and $ledCert.SessionId -eq $LedgerRecord.SessionId) {
                                $ledCert | Add-Member -NotePropertyName CleanedCertificateKeys -NotePropertyValue @($cleanedKeys) -Force
                                $ledCert | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $pathToUpdate -Encoding UTF8
                            }
                        } catch {}
                    }
                }
            }
        } catch {
            throw
        }
    }
    $removedCerts = $removedCertsList.ToArray()

    $doneIso = [datetime]::UtcNow.ToString('o')
    foreach ($pathToUpdate in @($LedgerPath, (Get-CanonicalDeviceIndexPath ([string]$SavedIntel.InstanceId)))) {
        if ($pathToUpdate -and (Test-Path -LiteralPath $pathToUpdate)) {
            try {
                $ledDone = Get-Content -LiteralPath $pathToUpdate -Raw | ConvertFrom-Json
                if ($null -ne $ledDone -and [uint64]$ledDone.LastGeneration -eq [uint64]$LedgerRecord.LastGeneration -and $ledDone.SessionId -eq $LedgerRecord.SessionId) {
                    $ledDone | Add-Member -NotePropertyName Active -NotePropertyValue $false -Force
                    $ledDone | Add-Member -NotePropertyName Stage -NotePropertyValue 'Completed' -Force
                    $ledDone | Add-Member -NotePropertyName PackageCleaned -NotePropertyValue $true -Force
                    $ledDone | Add-Member -NotePropertyName CertificatesCleaned -NotePropertyValue $true -Force
                    $ledDone | Add-Member -NotePropertyName UpdatedUtc -NotePropertyValue $doneIso -Force
                    $ledDone | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $pathToUpdate -Encoding UTF8
                }
            } catch {}
        }
    }
    return [pscustomobject]@{
        PriorLedgerSession = $LedgerRecord.SessionId
        PriorGeneration = $LedgerRecord.LastGeneration
        DeviceRestored = $didRestoreDevice
        IntelBindingConfirmed = $alreadyIntel
        RecoveredViaLedger = $true
        RemovedPackage = $removedPkg
        RemovedCertificates = $removedCerts
    }
}

function Resolve-PriorDeviceSessionState(
    [pscustomobject]$SavedIntel,
    $InitialProps,
    [string]$StateDirectory = '',
    [scriptblock]$IsPidAliveFn = $null,
    [scriptblock]$ReadDevicePropsFn = $null,
    [scriptblock]$RestoreIntelFn = $null,
    [scriptblock]$RemoveStoreInfFn = $null,
    $CertStoreAdapter = $null,
    [scriptblock]$InspectStoreInfFn = $null,
    [switch]$ConfirmLegacyDeviceOwnership,
    $VerifiedCleanupRules = $null,
    [scriptblock]$InspectA1DrainEvidenceFn = $null,
    [scriptblock]$StopRadioFn = $null,
    [scriptblock]$QueryA1InterfaceRawFn = $null,
    [scriptblock]$EnumerateWudfHostProcessesFn = $null
) {
    $explicitStateDir = -not [string]::IsNullOrWhiteSpace($StateDirectory)
    if (-not $explicitStateDir) { $StateDirectory = Get-DefaultDeviceLeaseDirectory }
    return (Invoke-WithDeviceLeaseMutex -InstanceId ([string]$SavedIntel.InstanceId) -Action {
        $bypassStore = ($null -ne $RemoveStoreInfFn -and $null -eq $InspectStoreInfFn)
        # Phase 1: Inspect ALL canonical and legacy owners + exclusive device/package ownership BEFORE performing ANY side effect!
        $insp = Get-DeviceOwnershipInspection -InstanceId ([string]$SavedIntel.InstanceId) `
            -CurrentProps $InitialProps -StateDirectory $(if ($explicitStateDir) { $StateDirectory } else { '' }) `
            -IsPidAliveFn $IsPidAliveFn -ReadDevicePropsFn $ReadDevicePropsFn -EnforceMachineWide:(-not $explicitStateDir) `
            -ConfirmLegacyDeviceOwnership:$ConfirmLegacyDeviceOwnership -InspectStoreInfFn $InspectStoreInfFn `
            -BypassStoreCheck $bypassStore

        if ($null -ne $insp.LiveCanonical) {
            $lc = $insp.LiveCanonical
            throw "Device $($SavedIntel.InstanceId) is currently owned by active MarcoDrop session '$($lc.SessionId)' (PID $($lc.OwnerPid), generation $($lc.LastGeneration), stage $($lc.Stage)). Refusing concurrent session."
        }
        if ($null -ne $insp.LiveLegacy) {
            $ll = $insp.LiveLegacy
            return [pscustomobject]@{
                PriorLedgerSession = [string]$ll.Record.SessionId
                PriorGeneration = 0
                OwnerPid = [int]$ll.Record.OwnerPid
                LegacyActiveFile = $ll.ActiveSessionPath
                ActiveLegacyOwner = $true
                UnconfirmedBoundDevice = $false
                ManualConfirmationRequired = $false
                RecoveryBlockReason = 'ActiveLegacyOwner'
                RecoveredViaLedger = $false
                RemovedPackage = $false
                RemovedCertificates = @()
            }
        }
        if ($insp.UnconfirmedBoundDevice) {
            $priorSess = if ($insp.DeadCanonical.Count -gt 0) {
                [string]$insp.DeadCanonical[0].Record.SessionId
            } elseif ($insp.DeadLegacy.Count -gt 0) {
                [string]$insp.DeadLegacy[0].Record.SessionId
            } else { $null }
            $priorGen = if ($insp.DeadCanonical.Count -gt 0 -and $null -ne $insp.DeadCanonical[0].Record.LastGeneration) {
                [uint64]$insp.DeadCanonical[0].Record.LastGeneration
            } else { 0 }
            return [pscustomobject]@{
                PriorLedgerSession = $priorSess
                PriorGeneration = $priorGen
                ActiveLegacyOwner = $false
                UnconfirmedBoundDevice = $true
                ManualConfirmationRequired = [bool]$insp.ManualConfirmationRequired
                RecoveryBlockReason = [string]$insp.OwnershipStatus
                RecoveredViaLedger = $false
                RemovedPackage = $false
                RemovedCertificates = @()
            }
        }

        # Phase 2: Zero live owners exist and any bound device has verified dead ownership.
        $lastResult = $null
        $sessionOutcomes = [System.Collections.Generic.List[object]]::new()
        $aggRemovedPkg = $false
        $aggRestoredDev = $false
        $aggRemovedCerts = [System.Collections.Generic.List[string]]::new()
        $completedCount = 0
        $ledgerPath = $insp.LocalLedgerPath
        if (Test-Path -LiteralPath $ledgerPath) {
            $led = Get-Content -LiteralPath $ledgerPath -Raw | ConvertFrom-Json
            if ($null -ne $led -and [string]$led.Stage -ne 'Completed') {
                $staleManifestPath = Join-Path $StateDirectory "MarcoDrop-AX101-Watchdog-$($led.SessionId).json"
                if (Test-Path -LiteralPath $staleManifestPath) {
                    $rec = Invoke-WatchdogRecoveryIfOwned -ManifestPath $staleManifestPath -ActiveOwnerPath $ledgerPath `
                        -SavedIntel $SavedIntel -IsPidAliveFn $IsPidAliveFn -ReadDevicePropsFn $ReadDevicePropsFn `
                        -RestoreIntelFn $RestoreIntelFn -RemoveStoreInfFn $RemoveStoreInfFn -CertStoreAdapter $CertStoreAdapter `
                        -InspectStoreInfFn $InspectStoreInfFn -ConfirmLegacyDeviceOwnership:$ConfirmLegacyDeviceOwnership `
                        -VerifiedCleanupRules $VerifiedCleanupRules `
                        -InspectA1DrainEvidenceFn $InspectA1DrainEvidenceFn -StopRadioFn $StopRadioFn `
                        -QueryA1InterfaceRawFn $QueryA1InterfaceRawFn -EnumerateWudfHostProcessesFn $EnumerateWudfHostProcessesFn
                    if ($rec.Recovered) {
                        Remove-Item -LiteralPath $staleManifestPath -Force -ErrorAction SilentlyContinue
                    }
                    $cRestored = [bool]($rec.PSObject.Properties['DeviceRestored'] -and $rec.DeviceRestored)
                    $cIntelOk = [bool]($rec.PSObject.Properties['IntelBindingConfirmed'] -and $rec.IntelBindingConfirmed)
                    $cStage = if ($rec.PSObject.Properties['Stage']) { $rec.Stage } else { $null }
                    $cErr = if ($rec.PSObject.Properties['Error']) { $rec.Error } else { $null }
                    if ($cRestored) { $aggRestoredDev = $true }
                    if ([bool]$rec.RemovedPackage) { $aggRemovedPkg = $true }
                    foreach ($rc in @($rec.RemovedCertificates)) { $aggRemovedCerts.Add([string]$rc) }
                    if ([bool]$rec.Recovered) { $completedCount++ }
                    $sessionOutcomes.Add([ordered]@{
                        SessionKind = 'CanonicalWatchdog'
                        SessionId = [string]$led.SessionId
                        Generation = if ($null -ne $led.LastGeneration) { [uint64]$led.LastGeneration } else { [uint64]0 }
                        PublishedInf = [string]$led.PublishedInf
                        Status = if ([bool]$rec.Recovered) { 'Completed' } else { 'Blocked' }
                        Recovered = [bool]$rec.Recovered
                        DeviceRestoreInvoked = $cRestored
                        IntelBindingConfirmed = $cIntelOk
                        RemovedPackage = [bool]$rec.RemovedPackage
                        RemovedCertificates = @($rec.RemovedCertificates)
                        PendingRetained = (-not [bool]$rec.Recovered)
                        BlockReason = if ([bool]$rec.Recovered) { $null } else { [string]$rec.Reason }
                        Stage = $cStage
                        Error = $cErr
                    })
                    $lastResult = [pscustomobject]@{
                        PriorLedgerSession = $led.SessionId
                        PriorGeneration = $led.LastGeneration
                        OwnerPid = if ($rec.PSObject.Properties['OwnerPid']) { $rec.OwnerPid } else { $null }
                        LegacyActiveFile = if ($rec.PSObject.Properties['LegacyActiveFile']) { $rec.LegacyActiveFile } else { $null }
                        ActiveLegacyOwner = [bool]($rec.PSObject.Properties['ActiveLegacyOwner'] -and $rec.ActiveLegacyOwner)
                        ManualConfirmationRequired = [bool]($rec.PSObject.Properties['ManualConfirmationRequired'] -and $rec.ManualConfirmationRequired)
                        DeviceRestored = $aggRestoredDev
                        DeviceRestoreInvoked = $aggRestoredDev
                        IntelBindingConfirmed = $cIntelOk
                        RecoveredViaLedger = [bool]$rec.Recovered
                        RecoveryBlockReason = if ($rec.Recovered) { $null } else { [string]$rec.Reason }
                        Stage = $cStage
                        Error = $cErr
                        RemovedPackage = $aggRemovedPkg
                        RemovedCertificates = $aggRemovedCerts.ToArray()
                        IdentifiedSessionCount = $sessionOutcomes.Count
                        CompletedSessionCount = $completedCount
                        RemainingSessionCount = @($sessionOutcomes | Where-Object { $_.PendingRetained }).Count
                        PartialCleanupCommitted = $false
                        Sessions = $sessionOutcomes.ToArray()
                    }
                    if (-not $rec.Recovered) { return $lastResult }
                } else {
                    $fbRes = Invoke-LedgerFallbackRecovery -LedgerPath $ledgerPath -LedgerRecord $led `
                        -SavedIntel $SavedIntel -ReadDevicePropsFn $ReadDevicePropsFn -RestoreIntelFn $RestoreIntelFn `
                        -RemoveStoreInfFn $RemoveStoreInfFn -CertStoreAdapter $CertStoreAdapter -InspectStoreInfFn $InspectStoreInfFn `
                        -VerifiedCleanupRules $VerifiedCleanupRules -IsPidAliveFn $IsPidAliveFn `
                        -ConfirmLegacyDeviceOwnership:$ConfirmLegacyDeviceOwnership `
                        -InspectA1DrainEvidenceFn $InspectA1DrainEvidenceFn -StopRadioFn $StopRadioFn `
                        -QueryA1InterfaceRawFn $QueryA1InterfaceRawFn -EnumerateWudfHostProcessesFn $EnumerateWudfHostProcessesFn
                    $fRestored = [bool]($fbRes.PSObject.Properties['DeviceRestored'] -and $fbRes.DeviceRestored)
                    $fIntelOk = [bool]($fbRes.PSObject.Properties['IntelBindingConfirmed'] -and $fbRes.IntelBindingConfirmed)
                    $fStage = if ($fbRes.PSObject.Properties['Stage']) { $fbRes.Stage } else { $null }
                    $fErr = if ($fbRes.PSObject.Properties['Error']) { $fbRes.Error } else { $null }
                    if ($fRestored) { $aggRestoredDev = $true }
                    if ([bool]$fbRes.RemovedPackage) { $aggRemovedPkg = $true }
                    foreach ($rc in @($fbRes.RemovedCertificates)) { $aggRemovedCerts.Add([string]$rc) }
                    if ([bool]$fbRes.RecoveredViaLedger) { $completedCount++ }
                    $sessionOutcomes.Add([ordered]@{
                        SessionKind = 'CanonicalLedgerFallback'
                        SessionId = [string]$led.SessionId
                        Generation = if ($null -ne $led.LastGeneration) { [uint64]$led.LastGeneration } else { [uint64]0 }
                        PublishedInf = [string]$led.PublishedInf
                        Status = if ([bool]$fbRes.RecoveredViaLedger) { 'Completed' } else { 'Blocked' }
                        Recovered = [bool]$fbRes.RecoveredViaLedger
                        DeviceRestoreInvoked = $fRestored
                        IntelBindingConfirmed = $fIntelOk
                        RemovedPackage = [bool]$fbRes.RemovedPackage
                        RemovedCertificates = @($fbRes.RemovedCertificates)
                        PendingRetained = (-not [bool]$fbRes.RecoveredViaLedger)
                        BlockReason = if ([bool]$fbRes.RecoveredViaLedger) { $null } else { [string]$fbRes.RecoveryBlockReason }
                        Stage = $fStage
                        Error = $fErr
                    })
                    $lastResult = [pscustomobject]@{
                        PriorLedgerSession = $fbRes.PriorLedgerSession
                        PriorGeneration = $fbRes.PriorGeneration
                        OwnerPid = if ($fbRes.PSObject.Properties['OwnerPid']) { $fbRes.OwnerPid } else { $null }
                        LegacyActiveFile = if ($fbRes.PSObject.Properties['LegacyActiveFile']) { $fbRes.LegacyActiveFile } else { $null }
                        ActiveLegacyOwner = [bool]($fbRes.PSObject.Properties['ActiveLegacyOwner'] -and $fbRes.ActiveLegacyOwner)
                        ManualConfirmationRequired = [bool]($fbRes.PSObject.Properties['ManualConfirmationRequired'] -and $fbRes.ManualConfirmationRequired)
                        DeviceRestored = $aggRestoredDev
                        DeviceRestoreInvoked = $aggRestoredDev
                        IntelBindingConfirmed = $fIntelOk
                        RecoveredViaLedger = [bool]$fbRes.RecoveredViaLedger
                        RecoveryBlockReason = if ([bool]$fbRes.RecoveredViaLedger) { $null } else { [string]$fbRes.RecoveryBlockReason }
                        Stage = $fStage
                        Error = $fErr
                        RemovedPackage = $aggRemovedPkg
                        RemovedCertificates = $aggRemovedCerts.ToArray()
                        IdentifiedSessionCount = $sessionOutcomes.Count
                        CompletedSessionCount = $completedCount
                        RemainingSessionCount = @($sessionOutcomes | Where-Object { $_.PendingRetained }).Count
                        PartialCleanupCommitted = $false
                        Sessions = $sessionOutcomes.ToArray()
                    }
                    if (-not $lastResult.RecoveredViaLedger) { return $lastResult }
                }
            }
        }
        $deadLegacyList = @($insp.DeadLegacy)
        if ((-not $explicitStateDir -or $script:HermeticTestBackendActive) -and $deadLegacyList.Count -gt 0) {
            $allLegacyRecovered = $true
            $firstBlockedSession = $null
            $firstBlockedReason = $null
            $firstBlockedStage = $null
            $firstBlockedError = $null
            $lastLegacySession = $null
            $lastIntelOk = $true
            for ($li = 0; $li -lt $deadLegacyList.Count; $li++) {
                $leg = $deadLegacyList[$li]
                $legPubInf = if ($null -ne $leg.Manifest -and -not [string]::IsNullOrWhiteSpace([string]$leg.Manifest.PublishedInf)) {
                    [string]$leg.Manifest.PublishedInf
                } else {
                    [string]$leg.Record.PublishedInf
                }
                $legRes = $null
                try {
                    $legRes = Invoke-LegacySessionRecovery -LegacyEntry $leg -SavedIntel $SavedIntel `
                        -ReadDevicePropsFn $ReadDevicePropsFn -RestoreIntelFn $RestoreIntelFn `
                        -RemoveStoreInfFn $RemoveStoreInfFn -CertStoreAdapter $CertStoreAdapter `
                        -InspectStoreInfFn $InspectStoreInfFn -VerifiedCleanupRules $VerifiedCleanupRules `
                        -IsPidAliveFn $IsPidAliveFn -ConfirmLegacyDeviceOwnership:$ConfirmLegacyDeviceOwnership
                } catch {
                    $unexpErr = $_.Exception.GetBaseException().Message
                    $legRes = [pscustomobject]@{
                        PriorLedgerSession = [string]$leg.Record.SessionId
                        PriorGeneration = 0
                        ActiveLegacyOwner = $false
                        DeviceRestored = $false
                        IntelBindingConfirmed = $false
                        RecoveredViaLedger = $false
                        RecoveryBlockReason = 'LegacyRecoveryException'
                        Stage = 'LegacySessionRecovery'
                        Error = $unexpErr
                        RemovedPackage = $false
                        RemovedCertificates = @()
                    }
                }
                $lastLegacySession = $legRes.PriorLedgerSession
                $lRestored = [bool]($legRes.PSObject.Properties['DeviceRestored'] -and $legRes.DeviceRestored)
                $lIntelOk = [bool]($legRes.PSObject.Properties['IntelBindingConfirmed'] -and $legRes.IntelBindingConfirmed)
                $lStage = if ($legRes.PSObject.Properties['Stage']) { $legRes.Stage } else { $null }
                $lErr = if ($legRes.PSObject.Properties['Error']) { $legRes.Error } else { $null }
                if ([bool]$legRes.RemovedPackage) { $aggRemovedPkg = $true }
                if ($lRestored) { $aggRestoredDev = $true }
                foreach ($rc in @($legRes.RemovedCertificates)) { $aggRemovedCerts.Add([string]$rc) }
                if ([bool]$legRes.RecoveredViaLedger) { $completedCount++ } else { $lastIntelOk = $lIntelOk }
                $sessionOutcomes.Add([ordered]@{
                    SessionKind = 'Legacy'
                    SessionId = [string]$leg.Record.SessionId
                    Generation = 0
                    PublishedInf = $legPubInf
                    ActiveSessionPath = [string]$leg.ActiveSessionPath
                    ManifestPath = [string]$leg.ManifestPath
                    Status = if ([bool]$legRes.RecoveredViaLedger) { 'Completed' } else { 'Blocked' }
                    Recovered = [bool]$legRes.RecoveredViaLedger
                    DeviceRestoreInvoked = $lRestored
                    IntelBindingConfirmed = $lIntelOk
                    RemovedPackage = [bool]$legRes.RemovedPackage
                    RemovedCertificates = @($legRes.RemovedCertificates)
                    PendingRetained = (-not [bool]$legRes.RecoveredViaLedger)
                    BlockReason = if ([bool]$legRes.RecoveredViaLedger) { $null } else { [string]$legRes.RecoveryBlockReason }
                    Stage = $lStage
                    Error = $lErr
                })
                if (-not [bool]$legRes.RecoveredViaLedger) {
                    $allLegacyRecovered = $false
                    if ($null -eq $firstBlockedSession) {
                        $firstBlockedSession = $legRes.PriorLedgerSession
                        $firstBlockedReason = $legRes.RecoveryBlockReason
                        $firstBlockedStage = $lStage
                        $firstBlockedError = $lErr
                    }
                    if ($legRes.RecoveryBlockReason -in @('ExpectedIntelBindingNotConfirmed', 'DevicePropertyReadError', 'LegacyRecoveryException')) {
                        for ($lj = $li + 1; $lj -lt $deadLegacyList.Count; $lj++) {
                            $remLeg = $deadLegacyList[$lj]
                            $remPub = if ($null -ne $remLeg.Manifest -and -not [string]::IsNullOrWhiteSpace([string]$remLeg.Manifest.PublishedInf)) {
                                [string]$remLeg.Manifest.PublishedInf
                            } else {
                                [string]$remLeg.Record.PublishedInf
                            }
                            $sessionOutcomes.Add([ordered]@{
                                SessionKind = 'Legacy'
                                SessionId = [string]$remLeg.Record.SessionId
                                Generation = 0
                                PublishedInf = $remPub
                                ActiveSessionPath = [string]$remLeg.ActiveSessionPath
                                ManifestPath = [string]$remLeg.ManifestPath
                                Status = 'PendingDeferredAfterError'
                                Recovered = $false
                                DeviceRestoreInvoked = $false
                                IntelBindingConfirmed = $false
                                RemovedPackage = $false
                                RemovedCertificates = @()
                                PendingRetained = $true
                                BlockReason = 'DeferredAfterPriorSessionError'
                                Stage = $null
                                Error = $null
                            })
                        }
                        break
                    }
                }
            }
            $remCount = @($sessionOutcomes | Where-Object { $_.PendingRetained }).Count
            $lastResult = [pscustomobject]@{
                PriorLedgerSession = if ($allLegacyRecovered) { $lastLegacySession } else { $firstBlockedSession }
                PriorGeneration = 0
                ActiveLegacyOwner = $false
                DeviceRestored = $aggRestoredDev
                DeviceRestoreInvoked = $aggRestoredDev
                IntelBindingConfirmed = ($allLegacyRecovered -and $lastIntelOk)
                RecoveredViaLedger = $allLegacyRecovered
                RecoveryBlockReason = if ($allLegacyRecovered) { $null } else { $firstBlockedReason }
                Stage = if ($allLegacyRecovered) { $null } else { $firstBlockedStage }
                Error = if ($allLegacyRecovered) { $null } else { $firstBlockedError }
                RemovedPackage = $aggRemovedPkg
                RemovedCertificates = $aggRemovedCerts.ToArray()
                IdentifiedSessionCount = $sessionOutcomes.Count
                CompletedSessionCount = $completedCount
                RemainingSessionCount = $remCount
                PartialCleanupCommitted = ($completedCount -gt 0 -and $remCount -gt 0)
                Sessions = $sessionOutcomes.ToArray()
            }
        }
        return $lastResult
    })
}

function Start-CrashSafetyWatchdog(
    [string]$SessionId,
    [int]$OwnerPid,
    [pscustomobject]$SavedIntel,
    [string]$BaselineFile,
    [string]$PublishedInf,
    [bool]$AddedPackage,
    [object[]]$AddedCertificates,
    [string]$StateDirectory = '',
    [string]$InitialStage = 'TrustAndStoreStaged',
    $ExistingHandle = $null
) {
    $handle = if ($null -ne $ExistingHandle) {
        $ExistingHandle
    } else {
        Register-SessionWatchdogState -SessionId $SessionId -OwnerPid $OwnerPid `
            -InstanceId $SavedIntel.InstanceId -HardwareId $ProbeHardwareId -PublishedInf $PublishedInf `
            -AddedPackage $AddedPackage -AddedCertificates $AddedCertificates `
            -StateDirectory $StateDirectory -InitialStage $InitialStage
    }
    $watchdogPath = Join-Path ([IO.Path]::GetDirectoryName($handle.ManifestPath)) "MarcoDrop-AX101-Watchdog-$SessionId.ps1"
    $thisScriptEscaped = $PSCommandPath.Replace("'", "''")
    $handbackCsEscaped = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../Ax101Identity/IntelHandback.cs')).Path.Replace("'", "''")
    $code = @"
param([int]`$ParentPid, [string]`$ManifestPath, [string]`$ActiveOwnerPath, [string]`$BaselinePath, [string]`$SelfPath)
`$ErrorActionPreference = 'SilentlyContinue'
try {
    `$proc = Get-Process -Id `$ParentPid -ErrorAction SilentlyContinue
    if (`$proc) { `$proc.WaitForExit() }
    Start-Sleep -Seconds 5
    if (-not (Test-Path -LiteralPath `$ManifestPath)) { return }
    . '$thisScriptEscaped'
    if (!('MarcoDrop.IntelHandback' -as [type])) { Add-Type -Path '$handbackCsEscaped' }
    Initialize-ProbeStoreApi
    Initialize-RadioControlClient
    Initialize-A1ReadOnlyDrainInspector
    `$saved = Get-Content -LiteralPath `$BaselinePath -Raw | ConvertFrom-Json
    [void](Invoke-WatchdogRecoveryIfOwned -ManifestPath `$ManifestPath -ActiveOwnerPath `$ActiveOwnerPath -SavedIntel `$saved)
} finally {
    if (Test-Path -LiteralPath `$ManifestPath) {
        try {
            `$mEnd = Get-Content -LiteralPath `$ManifestPath -Raw | ConvertFrom-Json
            `$superseded = `$false
            if (Test-Path -LiteralPath `$ActiveOwnerPath) {
                `$lEnd = Get-Content -LiteralPath `$ActiveOwnerPath -Raw | ConvertFrom-Json
                if (`$null -ne `$lEnd -and [uint64]`$lEnd.LastGeneration -gt [uint64]`$mEnd.Generation) { `$superseded = `$true }
            }
            if ([bool]`$mEnd.Revoked -or `$superseded) {
                Remove-Item -LiteralPath `$ManifestPath -Force -ErrorAction SilentlyContinue
            }
        } catch {}
    }
    Remove-Item -LiteralPath `$SelfPath -Force -ErrorAction SilentlyContinue
}
"@
    [IO.File]::WriteAllText($watchdogPath, $code, [Text.Encoding]::UTF8)
    $handle.WatchdogScriptPath = $watchdogPath
    $wdArgList = Format-Win32ArgumentArray @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $watchdogPath,
        '-ParentPid', "$OwnerPid",
        '-ManifestPath', $handle.ManifestPath,
        '-ActiveOwnerPath', $handle.ActiveOwnerPath,
        '-BaselinePath', $BaselineFile,
        '-SelfPath', $watchdogPath
    )
    $handle.WatchdogProcess = Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" `
        -WindowStyle Hidden -PassThru -ArgumentList $wdArgList
    if ($null -eq $handle.WatchdogProcess) {
        throw 'Failed to start MarcoDrop crash-safety watchdog process.'
    }
    return $handle
}

function Test-IsTerminalRadioFault($DecodedSample) {
    if ($null -eq $DecodedSample) { return $true }
    if ($DecodedSample.ProbeState -in @('AwdlRadioFault', 'AwdlRadioStopFailed', 'AwdlRadioCleanupFailed', 'FirmwareBootFailed', 'AwdlRadioInitFailed')) {
        return $true
    }
    if ($null -ne $DecodedSample.Radio -and $null -ne $DecodedSample.Radio.Runtime -and
        $DecodedSample.Radio.Runtime.Phase -eq 'Fault') {
        return $true
    }
    return $false
}

function Format-RadioFaultSummary($DecodedSample) {
    if ($null -eq $DecodedSample) { return 'Radio query returned an unreadable sample.' }
    if ($null -eq $DecodedSample.Radio -or $null -eq $DecodedSample.Radio.Runtime) {
        return "$($DecodedSample.ProbeState): $($DecodedSample.Reason)"
    }
    $rt = $DecodedSample.Radio.Runtime
    $hdr = ($DecodedSample.Radio.FaultPacketHdr -join '/')
    $d = $DecodedSample.Radio.Diagnostics
    if ($null -ne $d -and ($d.FaultStage -ne 'None' -or $d.FaultReason -ne 'None')) {
        return ("{0}: NtStatus={1} Stage={2} Reason={3} Cmd={4}:{5} Seq={6} GrantStage={7} PayloadBytes={8} Queue={9} Flags={10} WritePtr={11} Reserved={12} Hdr={13}" -f `
            $DecodedSample.ProbeState, $rt.NtStatus, $d.FaultStage, $d.FaultReason, `
            $d.CommandGroup, $d.CommandOpcode, $d.CommandSequence, $d.GrantStageBefore, `
            $d.ReplyPayloadBytes, $d.QueueNumber, $d.QueueFlags, $d.QueueWritePointer, $d.QueueReserved, $hdr)
    }
    return ("{0}: NtStatus={1} Hdr={2}" -f $DecodedSample.ProbeState, $rt.NtStatus, $hdr)
}

function Read-SessionCommittedFiles([string]$ReceiptsPath, [string]$SessionId) {
    $committed = [System.Collections.Generic.List[object]]::new()
    if ([string]::IsNullOrWhiteSpace($ReceiptsPath) -or -not (Test-Path -LiteralPath $ReceiptsPath -PathType Leaf)) {
        return $committed.ToArray()
    }
    $seen = @{}
    foreach ($line in @(Get-Content -LiteralPath $ReceiptsPath -Encoding UTF8 -ErrorAction SilentlyContinue)) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        $rawCommittedUtc = $null
        $mUtc = [regex]::Match($line, '"CommittedUtc"\s*:\s*"((?:\\.|[^"\\])*)"')
        if ($mUtc.Success) {
            $rawCommittedUtc = [regex]::Unescape($mUtc.Groups[1].Value)
        }
        try { $rec = $line | ConvertFrom-Json } catch { continue }
        if ($null -eq $rec) { continue }
        if ([string]$rec.SessionId -cne $SessionId) { continue }
        if ([string]$rec.Origin -cne 'RemoteOnBoundLink') { continue }
        $sha = ([string]$rec.Sha256).ToUpperInvariant()
        if ($sha -notmatch '\A[0-9A-F]{64}\z') { continue }
        $fullPath = [string]$rec.FullPath
        $bytes = [int64]$rec.Bytes
        if ([string]::IsNullOrWhiteSpace($fullPath) -or $bytes -lt 0) { continue }
        if ([string]::IsNullOrWhiteSpace($rawCommittedUtc)) {
            if ($rec.CommittedUtc -is [DateTimeOffset]) {
                $rawCommittedUtc = ([DateTimeOffset]$rec.CommittedUtc).ToString('o')
            } elseif ($rec.CommittedUtc -is [DateTime]) {
                $rawCommittedUtc = ([DateTime]$rec.CommittedUtc).ToUniversalTime().ToString('o')
            } else {
                $rawCommittedUtc = [string]$rec.CommittedUtc
            }
        }
        $commitId = if ($rec.PSObject.Properties['CommitId'] -and -not [string]::IsNullOrWhiteSpace([string]$rec.CommitId)) {
            [string]$rec.CommitId
        } else { $null }
        $verifiedOnDisk = $false
        $currentDiskState = 'RemovedAfterCommit'
        $currentDiskBytes = $null
        $currentDiskSha256 = $null
        if (Test-Path -LiteralPath $fullPath -PathType Leaf) {
            $fi = Get-Item -LiteralPath $fullPath -ErrorAction SilentlyContinue
            if ($null -eq $fi) {
                $verifiedOnDisk = $false
                $currentDiskState = 'UnreadableOnDisk'
            } else {
                $currentDiskBytes = [int64]$fi.Length
                $hashReadError = $false
                try {
                    $currentDiskSha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $fullPath -ErrorAction Stop).Hash.ToUpperInvariant()
                } catch {
                    $hashReadError = $true
                    $currentDiskSha256 = $null
                }
                if ($hashReadError) {
                    $verifiedOnDisk = $false
                    $currentDiskState = 'UnreadableOnDisk'
                } elseif ($currentDiskBytes -eq $bytes -and $currentDiskSha256 -eq $sha) {
                    $verifiedOnDisk = $true
                    $currentDiskState = 'Unchanged'
                } else {
                    $verifiedOnDisk = $false
                    $currentDiskState = 'ModifiedAfterCommit'
                }
            }
        }
        $dedupKey = if ($null -ne $commitId) { "id:$commitId" } else { "$fullPath|$sha|$rawCommittedUtc" }
        if (-not $seen.ContainsKey($dedupKey)) {
            $seen[$dedupKey] = $true
            $entryObj = [ordered]@{
                SessionId = $SessionId
                Origin = [string]$rec.Origin
                PeerAddress = [string]$rec.PeerAddress
                PeerFingerprint = [string]$rec.PeerFingerprint
                SenderName = [string]$rec.SenderName
                FileName = [string]$rec.FileName
                FullPath = $fullPath
                Bytes = $bytes
                Sha256 = $sha
                CommittedUtc = $rawCommittedUtc
                VerifiedOnDisk = $verifiedOnDisk
                CurrentDiskState = $currentDiskState
                CurrentDiskBytes = $currentDiskBytes
                CurrentDiskSha256 = $currentDiskSha256
            }
            if ($null -ne $commitId) { $entryObj['CommitId'] = $commitId }
            foreach ($optProp in @('ServiceAdvertisedUtc', 'PeerProvenUtc', 'PayloadMbps', 'WireMbps', 'Timings')) {
                if ($rec.PSObject.Properties[$optProp] -and $null -ne $rec.$optProp) {
                    $entryObj[$optProp] = $rec.$optProp
                }
            }
            $committed.Add([pscustomobject]$entryObj)
        }
    }
    return $committed.ToArray()
}

function Read-SessionProtocolEvents([string]$EventsPath, [string]$SessionId) {
    $events = [System.Collections.Generic.List[object]]::new()
    if ([string]::IsNullOrWhiteSpace($EventsPath) -or -not (Test-Path -LiteralPath $EventsPath -PathType Leaf)) {
        return $events.ToArray()
    }
    foreach ($line in @(Get-Content -LiteralPath $EventsPath -Encoding UTF8 -ErrorAction SilentlyContinue)) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        try { $ev = $line | ConvertFrom-Json } catch { continue }
        if ($null -eq $ev) { continue }
        if ([string]$ev.SessionId -cne $SessionId) { continue }
        $events.Add($ev)
    }
    return $events.ToArray()
}

function Invoke-SystemStartRadioIoctl([string]$ResultPath) {
    $taskName = 'MarcoDrop-AX101-StartRadio-' + [guid]::NewGuid().ToString('N')
    $helperPath = [IO.Path]::ChangeExtension($ResultPath, '.trigger.ps1')
    $helperCode = @'
param([string]$OutFile)
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @"
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class MarcoRadioStartTrigger {
    private static Guid InterfaceGuid = new Guid("7c8a6641-6b44-4a37-9a4e-52f8c94f1010");
    private const uint IOCTL_MARCODROP_AX101_START_RADIO = 0x0022A048;
    private const uint SECURITY_SQOS_IMPERSONATION = 0x00120000;
    private const int MAX_SAMPLE_BYTES = 388;

    [StructLayout(LayoutKind.Sequential)]
    private struct LUID { public uint LowPart; public int HighPart; }
    [StructLayout(LayoutKind.Sequential)]
    private struct TOKEN_PRIVILEGES { public uint PrivilegeCount; public LUID Luid; public uint Attributes; }

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr proc, uint access, out SafeFileHandle token);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool LookupPrivilegeValueW(string sys, string name, out LUID luid);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool AdjustTokenPrivileges(SafeFileHandle token, bool disableAll, ref TOKEN_PRIVILEGES newState, uint bufLen, IntPtr prev, IntPtr retLen);
    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
    private static extern int CM_Get_Device_Interface_List_SizeW(out uint len, ref Guid cls, string id, uint flags);
    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
    private static extern int CM_Get_Device_Interface_ListW(ref Guid cls, string id, char[] buf, uint len, uint flags);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr sec, uint disp, uint attr, IntPtr tpl);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(SafeFileHandle dev, uint code, IntPtr inBuf, uint inLen, byte[] outBuf, uint outLen, out uint ret, IntPtr ovl);

    private static void EnablePrivilege(SafeFileHandle tok, string name, bool required) {
        LUID luid;
        if (!LookupPrivilegeValueW(null, name, out luid)) {
            if (required) throw new Win32Exception(Marshal.GetLastWin32Error(), "LookupPrivilegeValueW failed for " + name);
            return;
        }
        TOKEN_PRIVILEGES tp = new TOKEN_PRIVILEGES { PrivilegeCount = 1, Luid = luid, Attributes = 2u };
        if (!AdjustTokenPrivileges(tok, false, ref tp, (uint)Marshal.SizeOf(typeof(TOKEN_PRIVILEGES)), IntPtr.Zero, IntPtr.Zero)) {
            if (required) throw new Win32Exception(Marshal.GetLastWin32Error(), "AdjustTokenPrivileges failed for " + name);
            return;
        }
        int err = Marshal.GetLastWin32Error();
        if (err != 0 && required) throw new Win32Exception(err, name + " not assigned to SYSTEM token.");
    }

    public static byte[] Trigger() {
        SafeFileHandle tok;
        if (!OpenProcessToken(GetCurrentProcess(), 0x28u, out tok))
            throw new Win32Exception(Marshal.GetLastWin32Error(), "OpenProcessToken failed.");
        using (tok) {
            EnablePrivilege(tok, "SeLockMemoryPrivilege", true);
            EnablePrivilege(tok, "SeSystemEnvironmentPrivilege", true);
        }
        uint len = 0;
        if (CM_Get_Device_Interface_List_SizeW(out len, ref InterfaceGuid, null, 0) != 0 || len < 2)
            throw new InvalidOperationException("Radio control interface is not present.");
        char[] chars = new char[len];
        if (CM_Get_Device_Interface_ListW(ref InterfaceGuid, null, chars, len, 0) != 0)
            throw new InvalidOperationException("Cannot query radio control interface.");
        string symbolicLink = new string(chars).Split(new[] { '\0' }, StringSplitOptions.RemoveEmptyEntries)[0];
        using (SafeFileHandle handle = CreateFileW(symbolicLink, 0xC0000000u, 3u, IntPtr.Zero, 3u, SECURITY_SQOS_IMPERSONATION, IntPtr.Zero)) {
            if (handle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateFileW(control) failed.");
            byte[] output = new byte[MAX_SAMPLE_BYTES];
            uint returned = 0;
            if (!DeviceIoControl(handle, IOCTL_MARCODROP_AX101_START_RADIO, IntPtr.Zero, 0u, output, (uint)output.Length, out returned, IntPtr.Zero))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "IOCTL_START_RADIO failed.");
            if (returned != 344u && returned != 384u && returned != 388u)
                throw new InvalidOperationException("Unexpected START_RADIO sample byte length: " + returned);
            if (returned == (uint)output.Length) return output;
            byte[] trimmed = new byte[returned];
            Buffer.BlockCopy(output, 0, trimmed, 0, (int)returned);
            return trimmed;
        }
    }
}
"@
try {
    $bytes = [MarcoRadioStartTrigger]::Trigger()
    @{ Ok = $true; Base64 = [Convert]::ToBase64String($bytes) } | ConvertTo-Json -Compress | Set-Content -LiteralPath $OutFile -Encoding UTF8
} catch {
    @{ Ok = $false; Error = $_.Exception.GetBaseException().Message } | ConvertTo-Json -Compress | Set-Content -LiteralPath $OutFile -Encoding UTF8
}
'@
    [IO.File]::WriteAllText($helperPath, $helperCode, [Text.Encoding]::UTF8)
    try {
        $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" `
            -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$helperPath`" -OutFile `"$ResultPath`""
        $principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        Register-ScheduledTask -TaskName $taskName -Action $action -Principal $principal -Force | Out-Null
        try {
            Start-ScheduledTask -TaskName $taskName
            $sw = [Diagnostics.Stopwatch]::StartNew()
            while (-not (Test-Path -LiteralPath $ResultPath) -and $sw.Elapsed.TotalSeconds -lt 35) {
                Start-Sleep -Milliseconds 100
            }
            Start-Sleep -Milliseconds 150
        } finally {
            Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
        }
    } finally {
        Remove-Item -LiteralPath $helperPath -Force -ErrorAction SilentlyContinue
    }
}

function Evaluate-DesktopProcessExit(
    [nullable[int]]$ExitCode,
    [bool]$StoppedByHost,
    [System.Collections.Generic.List[string]]$SessionErrors
) {
    if ($null -eq $ExitCode) { return }
    $code = [int]$ExitCode
    if ($code -eq 0) { return }
    if ($code -eq 2) {
        $SessionErrors.Add('MarcoDrop.exe exited with code 2 because another instance already owned the desktop session mutex.')
    } elseif (-not $StoppedByHost) {
        $SessionErrors.Add("MarcoDrop.exe exited unexpectedly with non-zero exit code $code.")
    }
}

function Evaluate-StopAndRecoveryAccounting(
    $StopSample,
    [bool]$IntelRestored,
    $WirelessAfter,
    [bool]$WlanWaitTimedOut,
    [System.Collections.Generic.List[string]]$RecoveryErrors,
    [System.Collections.Generic.List[string]]$CleanupErrors,
    [bool]$SessionBound = $true
) {
    if (-not $SessionBound) {
        return [pscustomobject]@{
            CleanupState = 'NotStarted'
            RadioStoppedCleanly = $null
            MappedAwePages = 0
            UnreleasedAwePages = 0
            UnreleasedAwePagesSaturated = $false
            StopCleanupStatus = 'NotApplicable'
            OriginalProbeState = $null
            OriginalStage = $null
            OriginalNtStatus = $null
        }
    }

    if (-not $IntelRestored) {
        $RecoveryErrors.Add('Original Intel Netwtw14 binding could not be verified after session.')
    } elseif ($WlanWaitTimedOut -or $null -eq $WirelessAfter -or -not [bool]$WirelessAfter.WlanDriverResponding) {
        $RecoveryErrors.Add('Intel Netwtw14 bound, but WLAN driver response timed out after session.')
    }

    if ($null -eq $StopSample) {
        $CleanupErrors.Add('Missing post-stop UMDF radio sample after binding AX101; DMA stop and AWE page release could not be verified.')
        return [pscustomobject]@{
            CleanupState = 'MissingStopEvidence'
            RadioStoppedCleanly = $false
            MappedAwePages = $null
            UnreleasedAwePages = $null
            UnreleasedAwePagesSaturated = $false
            StopCleanupStatus = 'UnverifiedMissingStopSample'
            OriginalProbeState = $null
            OriginalStage = $null
            OriginalNtStatus = $null
        }
    }

    $originalProbeState = [string]$StopSample.ProbeState
    $originalStage = if ($StopSample.PSObject.Properties['Stage']) { [string]$StopSample.Stage } else { $null }
    $originalNtStatus = if ($StopSample.PSObject.Properties['NtStatus']) { [string]$StopSample.NtStatus } else { $null }

    $mappedPages = if ($null -ne $StopSample.Radio -and $null -ne $StopSample.Radio.MappedAwePages) {
        [int64]$StopSample.Radio.MappedAwePages
    } else { 0L }
    $unreleasedPages = 0L
    $unreleasedSaturated = $false
    $stopCleanupStatus = '0x00000000'
    $hasDiag = ($null -ne $StopSample.Radio -and $null -ne $StopSample.Radio.Diagnostics)
    $deviceStopped = ($originalProbeState -eq 'AwdlRadioStopped')
    if ($hasDiag) {
        $deviceStopped = [bool]$StopSample.Radio.Diagnostics.DeviceStopped
        $unreleasedPages = [int64]$StopSample.Radio.Diagnostics.UnreleasedAwePages
        if ($StopSample.Radio.Diagnostics.PSObject.Properties['UnreleasedAwePagesSaturated']) {
            $unreleasedSaturated = [bool]$StopSample.Radio.Diagnostics.UnreleasedAwePagesSaturated
        }
        $stopCleanupStatus = [string]$StopSample.Radio.Diagnostics.StopCleanupStatus
    }

    if ($originalProbeState -eq 'ReadyForAwdlRadio' -and $mappedPages -eq 0 -and $unreleasedPages -eq 0 -and $stopCleanupStatus -eq '0x00000000') {
        return [pscustomobject]@{
            CleanupState = 'NotStarted'
            RadioStoppedCleanly = $true
            MappedAwePages = 0
            UnreleasedAwePages = 0
            UnreleasedAwePagesSaturated = $false
            StopCleanupStatus = '0x00000000'
            OriginalProbeState = $originalProbeState
            OriginalStage = $originalStage
            OriginalNtStatus = $originalNtStatus
        }
    }

    $radioStoppedCleanly = $false
    $cleanupState = 'IncompleteOrFailed'
    if ($originalProbeState -in @('AwdlRadioStopFailed', 'AwdlRadioListening', 'AwdlRadioConfiguring', 'AwdlRadioPassivePhy')) {
        $CleanupErrors.Add("Post-stop radio state remained '$originalProbeState' instead of stopped ($($StopSample.Reason)).")
    } elseif (-not $deviceStopped) {
        $CleanupErrors.Add("Post-stop radio state '$originalProbeState' did not confirm DeviceStopped ($($StopSample.Reason)).")
    } elseif ($mappedPages -ne 0 -or $unreleasedPages -ne 0 -or $stopCleanupStatus -ne '0x00000000') {
        $unreleasedDesc = if ($unreleasedSaturated) { ">=$unreleasedPages (16-bit saturated)" } else { "$unreleasedPages" }
        $CleanupErrors.Add("Post-stop AWE cleanup reported MappedAwePages=$mappedPages, UnreleasedAwePages=$unreleasedDesc, StopCleanupStatus=$stopCleanupStatus (initialProbeState=$originalProbeState).")
    } else {
        $radioStoppedCleanly = $true
        $cleanupState = 'VerifiedReleased'
    }

    return [pscustomobject]@{
        CleanupState = $cleanupState
        RadioStoppedCleanly = $radioStoppedCleanly
        MappedAwePages = $mappedPages
        UnreleasedAwePages = $unreleasedPages
        UnreleasedAwePagesSaturated = $unreleasedSaturated
        StopCleanupStatus = $stopCleanupStatus
        OriginalProbeState = $originalProbeState
        OriginalStage = $originalStage
        OriginalNtStatus = $originalNtStatus
    }
}

function Test-ValidRecoveryIntelBaseline($Baseline, [bool]$RequireFullProductionSchema) {
    if ($null -eq $Baseline) {
        return [pscustomobject]@{ Valid = $false; Error = 'Baseline JSON object is null.' }
    }
    foreach ($forbiddenReportField in @('Recovered', 'PriorCleanup', 'IntelBindingConfirmed', 'SessionResult', 'CleanupResult', 'WlanRecovery')) {
        if (Test-HasProp $Baseline $forbiddenReportField) {
            return [pscustomobject]@{ Valid = $false; Error = "Supplied file contains session/recovery report field '$forbiddenReportField' rather than an Intel baseline." }
        }
    }
    $instId = if (Test-HasProp $Baseline 'InstanceId') { [string]$Baseline.InstanceId } else { '' }
    $inf = if (Test-HasProp $Baseline 'Inf') { [string]$Baseline.Inf } else { '' }
    $svc = if (Test-HasProp $Baseline 'Service') { [string]$Baseline.Service } else { '' }
    if ([string]::IsNullOrWhiteSpace($instId) -or $inf -notmatch '\Aoem[0-9]+\.inf\z' -or $svc -notmatch '\ANetwtw[0-9]+\z') {
        return [pscustomobject]@{ Valid = $false; Error = 'Baseline must specify non-empty InstanceId, published Intel Inf (oemNN.inf), and NetwtwNN Service.' }
    }
    if ($RequireFullProductionSchema -or (Test-HasProp $Baseline 'Schema')) {
        if ($Baseline.Schema -ne 1) { return [pscustomobject]@{ Valid = $false; Error = 'Baseline Schema must equal 1.' } }
    }
    if ($RequireFullProductionSchema -or (Test-HasProp $Baseline 'Provider')) {
        if ([string]$Baseline.Provider -notin @('Intel', 'Intel Corporation')) {
            return [pscustomobject]@{ Valid = $false; Error = 'Baseline Provider must identify Intel.' }
        }
    }
    if ($RequireFullProductionSchema -or (Test-HasProp $Baseline 'Version')) {
        if ([string]::IsNullOrWhiteSpace([string]$Baseline.Version)) {
            return [pscustomobject]@{ Valid = $false; Error = 'Baseline Version must be non-empty.' }
        }
    }
    if ($RequireFullProductionSchema -or (Test-HasProp $Baseline 'OriginalInf')) {
        if ([string]$Baseline.OriginalInf -notmatch '\Anetwtw\w*\.inf\z') {
            return [pscustomobject]@{ Valid = $false; Error = 'Baseline OriginalInf must match netwtw*.inf.' }
        }
    }
    if ($RequireFullProductionSchema -or (Test-HasProp $Baseline 'InfSha256')) {
        if ([string]$Baseline.InfSha256 -notmatch '\A[A-Fa-f0-9]{64}\z') {
            return [pscustomobject]@{ Valid = $false; Error = 'Baseline InfSha256 must be a 64-character hex digest.' }
        }
    }
    if ($RequireFullProductionSchema -or (Test-HasProp $Baseline 'CatalogSha256')) {
        if ([string]$Baseline.CatalogSha256 -notmatch '\A[A-Fa-f0-9]{64}\z') {
            return [pscustomobject]@{ Valid = $false; Error = 'Baseline CatalogSha256 must be a 64-character hex digest.' }
        }
    }
    if ($RequireFullProductionSchema -or (Test-HasProp $Baseline 'Certificate')) {
        if ([string]$Baseline.Certificate -notmatch '\A[A-Fa-f0-9]{40}\z') {
            return [pscustomobject]@{ Valid = $false; Error = 'Baseline Certificate thumbprint must be a 40-character hex digest.' }
        }
    }
    if ($RequireFullProductionSchema) {
        if ([string]$Baseline.HardwareId -ne $ProbeHardwareId -or
            [string]::IsNullOrWhiteSpace([string]$Baseline.Section) -or
            [string]::IsNullOrWhiteSpace([string]$Baseline.Signer) -or
            [string]::IsNullOrWhiteSpace([string]$Baseline.Catalog) -or
            [string]::IsNullOrWhiteSpace([string]$Baseline.Model)) {
            return [pscustomobject]@{ Valid = $false; Error = 'Production Intel baseline is missing required hardware, signer, catalog, section, or model fields.' }
        }
    }
    return [pscustomobject]@{ Valid = $true; Error = $null }
}

function Capture-ImmediateBoundArrivalEvidence(
    $WatchdogHandle,
    [string]$InstanceId,
    [string]$PublishedInf = '',
    [scriptblock]$ReadDevicePropsFn = $null,
    [int]$MaxAttempts = 8,
    [int]$RetryDelayMs = 50,
    [nullable[int64]]$ExpectedExistingArrivalFileTimeUtc = $null,
    [switch]$RequireTargetPdo,
    [scriptblock]$BuildA1StateFn = $null,
    [switch]$RequireAllThreeRecords,
    [hashtable]$CapturedPropsBox = $null
) {
    if ($null -eq $WatchdogHandle -or [string]::IsNullOrWhiteSpace($InstanceId)) { return $null }
    $attempts = [Math]::Max(1, $MaxAttempts)
    $expectedSess = if (Test-HasProp $WatchdogHandle 'SessionId') { [string]$WatchdogHandle.SessionId } else { '' }
    $expectedGen = if ((Test-HasProp $WatchdogHandle 'Generation') -and $null -ne $WatchdogHandle.Generation) { [uint64]$WatchdogHandle.Generation } else { [uint64]0 }
    $idxPath = if ((Test-HasProp $WatchdogHandle 'DeviceIndexPath') -and -not [string]::IsNullOrWhiteSpace([string]$WatchdogHandle.DeviceIndexPath)) {
        [string]$WatchdogHandle.DeviceIndexPath
    } else {
        Get-CanonicalDeviceIndexPath $InstanceId
    }
    $scanPaths = @(
        @{ Role = 'Ledger'; Path = if (Test-HasProp $WatchdogHandle 'ActiveOwnerPath') { [string]$WatchdogHandle.ActiveOwnerPath } else { '' } },
        @{ Role = 'DeviceIndex'; Path = $idxPath },
        @{ Role = 'Manifest'; Path = if (Test-HasProp $WatchdogHandle 'ManifestPath') { [string]$WatchdogHandle.ManifestPath } else { '' } }
    )

    $inspectExistingDiskBinding = {
        $foundArrivals = [System.Collections.Generic.HashSet[int64]]::new()
        $foundPdos = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($sp in $scanPaths) {
            if ([string]::IsNullOrWhiteSpace($sp.Path) -or -not (Test-Path -LiteralPath $sp.Path -PathType Leaf)) { continue }
            try {
                $doc = [IO.File]::ReadAllText($sp.Path, [Text.Encoding]::UTF8) | ConvertFrom-Json
                if ($null -eq $doc) { continue }
                $dSess = if (Test-HasProp $doc 'SessionId') { [string]$doc.SessionId } else { '' }
                $dGen = if ((Test-HasProp $doc 'Generation') -and $null -ne $doc.Generation) { [uint64]$doc.Generation }
                        elseif ((Test-HasProp $doc 'LastGeneration') -and $null -ne $doc.LastGeneration) { [uint64]$doc.LastGeneration } else { [uint64]0 }
                if (-not [string]::IsNullOrWhiteSpace($expectedSess) -and $dSess -cne $expectedSess) { continue }
                if ($expectedGen -ne 0 -and $dGen -ne 0 -and $dGen -ne $expectedGen) { continue }
                if ((Test-HasProp $doc 'BoundArrivalFileTimeUtc') -and $null -ne $doc.BoundArrivalFileTimeUtc -and "$($doc.BoundArrivalFileTimeUtc)" -ne '') {
                    $pFt = 0L
                    try { $pFt = [int64]$doc.BoundArrivalFileTimeUtc } catch {}
                    if ($pFt -gt 0L) { [void]$foundArrivals.Add($pFt) }
                }
                if ((Test-HasProp $doc 'TargetPdoName') -and $null -ne $doc.TargetPdoName) {
                    $pPdo = ([string]$doc.TargetPdoName).Trim()
                    if ($pPdo -match '\A\\Device\\[^\s]+\z') { [void]$foundPdos.Add($pPdo) }
                }
            } catch {}
        }
        return [pscustomobject]@{
            ArrivalConflict = ($foundArrivals.Count -gt 1)
            PdoConflict = ($foundPdos.Count -gt 1)
            ArrivalFt = if ($foundArrivals.Count -eq 1) { [int64](@($foundArrivals)[0]) } else { $null }
            TargetPdoName = if ($foundPdos.Count -eq 1) { [string](@($foundPdos)[0]) } else { '' }
        }
    }

    $subsequentSamples = [System.Collections.Generic.List[object]]::new()
    $writeFailures = [System.Collections.Generic.List[object]]::new()
    $pinned = $null
    $pinnedProps = $null
    $pinnedA1State = $null
    $conflict = $false
    $conflictReason = $null
    $attemptsUsed = 0

    $publishBox = {
        param([bool]$Succeeded = $false)
        if ($null -ne $CapturedPropsBox) {
            if ($null -ne $pinnedProps) { $CapturedPropsBox['Props'] = $pinnedProps }
            $CapturedPropsBox['Succeeded'] = $Succeeded
            $CapturedPropsBox['Conflict'] = $conflict
            $CapturedPropsBox['ConflictReason'] = $conflictReason
            $CapturedPropsBox['Trace'] = [ordered]@{
                MaxAttempts = $attempts
                RetryDelayMs = $RetryDelayMs
                AttemptsUsed = $attemptsUsed
                Succeeded = $Succeeded
                Conflict = $conflict
                ConflictReason = $conflictReason
                PinnedEvidence = if ($null -ne $pinned) {
                    [ordered]@{
                        InstanceId = $pinned.InstanceId
                        PublishedInf = $pinned.PublishedInf
                        TargetPdoName = $pinned.TargetPdoName
                        BoundArrivalFileTimeUtc = $pinned.BoundArrivalFileTimeUtc
                    }
                } else { $null }
                SubsequentSamples = $subsequentSamples.ToArray()
                WriteFailures = $writeFailures.ToArray()
            }
        }
    }

    # R24 P1-1: Seed from any already-persisted canonical disk evidence for this session/generation
    # and refuse to overwrite existing conflicting records.
    $diskSeed = & $inspectExistingDiskBinding
    if ($diskSeed.ArrivalConflict -or $diskSeed.PdoConflict) {
        $conflict = $true
        $conflictReason = if ($diskSeed.PdoConflict) { 'ExistingDiskPdoConflict' } else { 'ExistingDiskArrivalConflict' }
        & $publishBox $false
        return $null
    }
    if ($null -ne $ExpectedExistingArrivalFileTimeUtc -and $null -ne $diskSeed.ArrivalFt -and
        [Math]::Abs([int64]$diskSeed.ArrivalFt - [int64]$ExpectedExistingArrivalFileTimeUtc) -gt 10000L) {
        $conflict = $true
        $conflictReason = 'ExpectedExistingArrivalConflictsWithDisk'
        & $publishBox $false
        return $null
    }

    for ($attempt = 1; $attempt -le $attempts; $attempt++) {
        $attemptsUsed = $attempt
        $boundProps = $null
        try {
            $boundProps = if ($null -ne $ReadDevicePropsFn) {
                & $ReadDevicePropsFn $InstanceId
            } else {
                Assert-NotHermeticProductionBackend 'Read-ProbeProperties'
                Read-ProbeProperties $InstanceId
            }
        } catch {
            $writeFailures.Add([ordered]@{ Attempt = $attempt; Phase = 'ReadDeviceProps'; Error = $_.Exception.GetBaseException().Message })
            if ($attempt -lt $attempts -and $RetryDelayMs -gt 0) { Start-Sleep -Milliseconds $RetryDelayMs }
            continue
        }

        $obsSvc = if ($null -ne $boundProps -and (Test-HasProp $boundProps 'Service') -and $null -ne $boundProps.Service) { ([string]$boundProps.Service).Trim() } else { '' }
        $obsInf = if ($null -ne $boundProps -and (Test-HasProp $boundProps 'DriverInfPath') -and $null -ne $boundProps.DriverInfPath) { ([string]$boundProps.DriverInfPath).Trim() } else { '' }
        $obsInst = if ($null -ne $boundProps -and (Test-HasProp $boundProps 'InstanceId') -and $null -ne $boundProps.InstanceId) { ([string]$boundProps.InstanceId).Trim() } else { '' }
        $obsPdo = if ($null -ne $boundProps -and (Test-HasProp $boundProps 'PDOName') -and $null -ne $boundProps.PDOName) { ([string]$boundProps.PDOName).Trim() } else { '' }
        $pdoValid = ($obsPdo -match '\A\\Device\\[^\s]+\z')
        $ft = $null
        if ($null -ne $boundProps -and (Test-HasProp $boundProps 'LastArrivalDate') -and $boundProps.LastArrivalDate -is [datetime]) {
            $parsedFt = [int64]$boundProps.LastArrivalDate.ToUniversalTime().ToFileTimeUtc()
            if ($parsedFt -gt 0L) { $ft = $parsedFt }
        }

        if ($null -eq $pinned) {
            # Phase 1: Pin InstanceId, PublishedInf, concrete PDOName, and exact arrival A on FIRST trusted read.
            $infMatchOk = if (-not [string]::IsNullOrWhiteSpace($PublishedInf)) {
                (-not [string]::IsNullOrWhiteSpace($obsInf)) -and [string]::Equals($obsInf, $PublishedInf, [StringComparison]::OrdinalIgnoreCase)
            } elseif ($RequireTargetPdo) {
                (-not [string]::IsNullOrWhiteSpace($obsInf))
            } else { $true }
            $instMatchOk = if (-not [string]::IsNullOrWhiteSpace($obsInst)) {
                [string]::Equals($obsInst, $InstanceId, [StringComparison]::OrdinalIgnoreCase)
            } else {
                (-not $RequireTargetPdo)
            }
            $pdoMatchOk = ((-not $RequireTargetPdo) -or $pdoValid)
            if ($null -ne $boundProps -and $obsSvc -ceq 'WUDFRd' -and $infMatchOk -and $instMatchOk -and $pdoMatchOk -and $null -ne $ft) {
                if ($null -ne $ExpectedExistingArrivalFileTimeUtc -and
                    [Math]::Abs([int64]$ft - [int64]$ExpectedExistingArrivalFileTimeUtc) -gt 10000L) {
                    $conflict = $true
                    $conflictReason = 'PinnedArrivalConflictsWithExpectedExisting'
                    & $publishBox $false
                    return $null
                }
                if ($null -ne $diskSeed.ArrivalFt -and
                    [Math]::Abs([int64]$ft - [int64]$diskSeed.ArrivalFt) -gt 10000L) {
                    $conflict = $true
                    $conflictReason = 'PinnedArrivalConflictsWithDiskRecord'
                    & $publishBox $false
                    return $null
                }
                if (-not [string]::IsNullOrWhiteSpace($diskSeed.TargetPdoName) -and
                    (-not $pdoValid -or -not [string]::Equals($obsPdo, $diskSeed.TargetPdoName, [StringComparison]::OrdinalIgnoreCase))) {
                    $conflict = $true
                    $conflictReason = 'PinnedPdoConflictsWithDiskRecord'
                    & $publishBox $false
                    return $null
                }
                $exactPinnedFt = if ($null -ne $diskSeed.ArrivalFt) { [int64]$diskSeed.ArrivalFt } else { [int64]$ft }
                $exactPinnedPdo = if ($pdoValid) { $obsPdo } else { $diskSeed.TargetPdoName }
                $exactPinnedInst = if (-not [string]::IsNullOrWhiteSpace($obsInst)) { $obsInst } else { $InstanceId }
                $exactPinnedInf = if (-not [string]::IsNullOrWhiteSpace($obsInf)) { $obsInf } else { $PublishedInf }
                $pinned = [pscustomobject]@{
                    InstanceId = $exactPinnedInst
                    PublishedInf = $exactPinnedInf
                    TargetPdoName = $exactPinnedPdo
                    BoundArrivalFileTimeUtc = $exactPinnedFt
                }
                $pinnedProps = $boundProps
                $pinnedA1State = if ($null -ne $BuildA1StateFn) { & $BuildA1StateFn $exactPinnedFt $exactPinnedPdo $pinnedProps } else { $null }
                & $publishBox $false
            } else {
                if ($attempt -lt $attempts -and $RetryDelayMs -gt 0) { Start-Sleep -Milliseconds $RetryDelayMs }
                continue
            }
        } else {
            # Phase 2 (Retry after partial/failed persistence): Re-read is ONLY for comparison against pinned first read!
            # NEVER replace pinned InstanceId, PublishedInf, TargetPdoName, or exact arrival A.
            $cmpReason = 'MatchedPinnedTarget'
            if ($null -eq $boundProps) {
                $cmpReason = 'RetryDeviceReadNull'
                $subsequentSamples.Add([ordered]@{ Attempt = $attempt; InstanceId = $null; Service = $null; DriverInfPath = $null; PDOName = $null; LastArrivalFileTimeUtc = $null; Comparison = $cmpReason })
                if ($attempt -lt $attempts -and $RetryDelayMs -gt 0) { Start-Sleep -Milliseconds $RetryDelayMs }
                continue
            }
            if ($obsSvc -cne 'WUDFRd') {
                $conflict = $true; $conflictReason = 'RetryObservedServiceConflict'; $cmpReason = $conflictReason
            } elseif (-not [string]::Equals($obsInst, $pinned.InstanceId, [StringComparison]::OrdinalIgnoreCase)) {
                $conflict = $true; $conflictReason = 'RetryObservedInstanceConflict'; $cmpReason = $conflictReason
            } elseif (-not [string]::IsNullOrWhiteSpace($pinned.PublishedInf) -and
                -not [string]::Equals($obsInf, $pinned.PublishedInf, [StringComparison]::OrdinalIgnoreCase)) {
                $conflict = $true; $conflictReason = 'RetryObservedPublishedInfConflict'; $cmpReason = $conflictReason
            } elseif (($RequireTargetPdo -or -not [string]::IsNullOrWhiteSpace($pinned.TargetPdoName)) -and
                ((-not $pdoValid) -or -not [string]::Equals($obsPdo, $pinned.TargetPdoName, [StringComparison]::OrdinalIgnoreCase))) {
                $conflict = $true; $conflictReason = 'RetryObservedPdoConflict'; $cmpReason = $conflictReason
            } elseif ($null -eq $ft -or [Math]::Abs([int64]$ft - [int64]$pinned.BoundArrivalFileTimeUtc) -gt 10000L) {
                $conflict = $true; $conflictReason = 'RetryObservedArrivalConflict'; $cmpReason = $conflictReason
            }
            $subsequentSamples.Add([ordered]@{
                Attempt = $attempt
                InstanceId = if (-not [string]::IsNullOrWhiteSpace($obsInst)) { $obsInst } else { $null }
                Service = if (-not [string]::IsNullOrWhiteSpace($obsSvc)) { $obsSvc } else { $null }
                DriverInfPath = if (-not [string]::IsNullOrWhiteSpace($obsInf)) { $obsInf } else { $null }
                PDOName = if (-not [string]::IsNullOrWhiteSpace($obsPdo)) { $obsPdo } else { $null }
                LastArrivalFileTimeUtc = $ft
                Comparison = $cmpReason
            })
            if ($conflict) {
                & $publishBox $false
                return $null
            }
        }

        # Re-check readable disk records immediately prior to write to ensure zero conflict with pinned values.
        $preWriteDisk = & $inspectExistingDiskBinding
        if ($preWriteDisk.ArrivalConflict -or $preWriteDisk.PdoConflict -or
            ($null -ne $preWriteDisk.ArrivalFt -and [int64]$preWriteDisk.ArrivalFt -ne [int64]$pinned.BoundArrivalFileTimeUtc) -or
            (-not [string]::IsNullOrWhiteSpace($preWriteDisk.TargetPdoName) -and -not [string]::Equals($preWriteDisk.TargetPdoName, $pinned.TargetPdoName, [StringComparison]::OrdinalIgnoreCase))) {
            $conflict = $true
            $conflictReason = 'PreWriteDiskRecordConflictsWithPinnedTarget'
            & $publishBox $false
            return $null
        }

        try {
            Update-SessionWatchdogStage $WatchdogHandle -Stage 'DeviceBound' `
                -BoundArrivalFileTimeUtc $pinned.BoundArrivalFileTimeUtc `
                -TargetPdoName $pinned.TargetPdoName `
                -A1ProbeState $pinnedA1State -RequireAllThreeRecords:$RequireAllThreeRecords
            & $publishBox $true
            return $pinned.BoundArrivalFileTimeUtc
        } catch {
            $wErr = $_.Exception.GetBaseException().Message
            $writeFailures.Add([ordered]@{ Attempt = $attempt; Phase = 'PersistCanonicalRecords'; Error = $wErr })
            if ($wErr -like 'CanonicalBindingEvidenceOverwriteBlocked:*') {
                $conflict = $true
                $conflictReason = 'CanonicalBindingEvidenceOverwriteBlocked'
                & $publishBox $false
                return $null
            }
        }
        if ($attempt -lt $attempts -and $RetryDelayMs -gt 0) {
            Start-Sleep -Milliseconds $RetryDelayMs
        }
    }
    & $publishBox $false
    return $null
}

function Invoke-BindAndPersistSessionOwnership(
    $WatchdogHandle,
    [pscustomobject]$SavedIntel,
    [string]$PublishedInf,
    [string]$DriverVersion,
    [Func[bool]]$RecheckCallback = $null,
    [scriptblock]$SelectIdentityFn = $null,
    [scriptblock]$ReadDevicePropsFn = $null,
    [int]$ArrivalCaptureAttempts = 8,
    [int]$ArrivalCaptureDelayMs = 50,
    [switch]$RequireTargetPdo,
    [scriptblock]$BuildA1StateFn = $null,
    [switch]$RequireAllThreeRecords
) {
    if ($null -ne $WatchdogHandle) {
        Update-SessionWatchdogStage $WatchdogHandle -Stage 'BindingInProgress'
    }
    $bindStatus = if ($null -ne $SelectIdentityFn) {
        & $SelectIdentityFn $SavedIntel.InstanceId $PublishedInf $DriverVersion $RecheckCallback
    } else {
        Assert-NotHermeticProductionBackend 'SelectIdentity'
        [MarcoDrop.IntelHandback]::SelectIdentity($SavedIntel.InstanceId, $PublishedInf, $DriverVersion, $true, $RecheckCallback)
    }
    $firstBoundBox = @{ Props = $null; Succeeded = $false; Conflict = $false; ConflictReason = $null; Trace = $null }
    $capturedFt = Capture-ImmediateBoundArrivalEvidence -WatchdogHandle $WatchdogHandle `
        -InstanceId ([string]$SavedIntel.InstanceId) -PublishedInf $PublishedInf `
        -ReadDevicePropsFn $ReadDevicePropsFn -MaxAttempts $ArrivalCaptureAttempts -RetryDelayMs $ArrivalCaptureDelayMs `
        -RequireTargetPdo:$RequireTargetPdo -BuildA1StateFn $BuildA1StateFn `
        -RequireAllThreeRecords:$RequireAllThreeRecords -CapturedPropsBox $firstBoundBox
    $firstBoundProps = $firstBoundBox['Props']
    $persistConflict = [bool]$firstBoundBox['Conflict']
    $persistConflictReason = $firstBoundBox['ConflictReason']
    if ($null -eq $capturedFt -and $null -ne $WatchdogHandle -and (-not $persistConflict) -and (-not $RequireAllThreeRecords)) {
        Update-SessionWatchdogStage $WatchdogHandle -Stage 'DeviceBound'
    }
    if ($bindStatus -eq 'RebootRequired') {
        throw 'Binding requested a reboot.'
    }
    $capturedPdo = if ($null -ne $firstBoundProps -and (Test-HasProp $firstBoundProps 'PDOName') -and $null -ne $firstBoundProps.PDOName) {
        ([string]$firstBoundProps.PDOName).Trim()
    } else { '' }
    return [pscustomobject]@{
        BindStatus = $bindStatus
        BoundArrivalFileTimeUtc = $capturedFt
        ArrivalEvidencePersisted = ($null -ne $capturedFt)
        PersistenceConflict = $persistConflict
        PersistenceConflictReason = $persistConflictReason
        PersistenceTrace = $firstBoundBox['Trace']
        TargetPdoName = $capturedPdo
        FirstBoundProps = $firstBoundProps
    }
}

function Test-BoundArrivalEvidencePersisted(
    $WatchdogHandle,
    [string]$ExpectedPublishedInf = '',
    $ReadySample = $null,
    [string]$ExpectedInstanceId = '',
    [switch]$RequireTargetPdo,
    [string]$ExpectedPdoName = '',
    [switch]$RequireA1NeverSubmitted
) {
    $effectiveInstId = if (-not [string]::IsNullOrWhiteSpace($ExpectedInstanceId)) {
        $ExpectedInstanceId
    } elseif ($null -ne $WatchdogHandle -and (Test-HasProp $WatchdogHandle 'InstanceId') -and -not [string]::IsNullOrWhiteSpace([string]$WatchdogHandle.InstanceId)) {
        [string]$WatchdogHandle.InstanceId
    } else { '' }
    $recordPaths = [ordered]@{
        Manifest = if ($null -ne $WatchdogHandle -and (Test-HasProp $WatchdogHandle 'ManifestPath')) { [string]$WatchdogHandle.ManifestPath } else { '' }
        Ledger = if ($null -ne $WatchdogHandle -and (Test-HasProp $WatchdogHandle 'ActiveOwnerPath')) { [string]$WatchdogHandle.ActiveOwnerPath } else { '' }
        DeviceIndex = if ($null -ne $WatchdogHandle -and (Test-HasProp $WatchdogHandle 'DeviceIndexPath') -and -not [string]::IsNullOrWhiteSpace([string]$WatchdogHandle.DeviceIndexPath)) {
            [string]$WatchdogHandle.DeviceIndexPath
        } elseif (-not [string]::IsNullOrWhiteSpace($effectiveInstId)) {
            Get-CanonicalDeviceIndexPath $effectiveInstId
        } else { '' }
    }
    $expectedSess = if ($null -ne $WatchdogHandle -and (Test-HasProp $WatchdogHandle 'SessionId')) { [string]$WatchdogHandle.SessionId } else { '' }
    $expectedGen = if ($null -ne $WatchdogHandle -and (Test-HasProp $WatchdogHandle 'Generation') -and $null -ne $WatchdogHandle.Generation) { [uint64]$WatchdogHandle.Generation } else { [uint64]0 }

    $missing = [System.Collections.Generic.List[string]]::new()
    if ($RequireTargetPdo -and [string]::IsNullOrWhiteSpace($effectiveInstId)) {
        $missing.Add('MissingExpectedInstanceId')
    }
    if ($RequireTargetPdo -and [string]::IsNullOrWhiteSpace($ExpectedPublishedInf)) {
        $missing.Add('MissingExpectedPublishedInf')
    }
    $arrivals = [System.Collections.Generic.HashSet[int64]]::new()
    $pdos = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $validCount = 0
    $perRecord = [ordered]@{}
    foreach ($role in @('Manifest', 'Ledger', 'DeviceIndex')) {
        $p = $recordPaths[$role]
        if ([string]::IsNullOrWhiteSpace($p) -or -not (Test-Path -LiteralPath $p -PathType Leaf)) {
            $missing.Add("${role}:MissingFile")
            $perRecord[$role] = [ordered]@{ Present = $false; Valid = $false; Reason = 'MissingFile'; InstanceId = $null; PublishedInf = $null; BoundArrivalFileTimeUtc = $null; TargetPdoName = $null; IoctlSubmitted = $null; Stage = $null }
            continue
        }
        $doc = $null
        try { $doc = Get-Content -LiteralPath $p -Raw | ConvertFrom-Json } catch {
            $missing.Add("${role}:UnreadableJson")
            $perRecord[$role] = [ordered]@{ Present = $true; Valid = $false; Reason = 'UnreadableJson'; InstanceId = $null; PublishedInf = $null; BoundArrivalFileTimeUtc = $null; TargetPdoName = $null; IoctlSubmitted = $null; Stage = $null }
            continue
        }
        if ($null -eq $doc) {
            $missing.Add("${role}:EmptyDocument")
            $perRecord[$role] = [ordered]@{ Present = $true; Valid = $false; Reason = 'EmptyDocument'; InstanceId = $null; PublishedInf = $null; BoundArrivalFileTimeUtc = $null; TargetPdoName = $null; IoctlSubmitted = $null; Stage = $null }
            continue
        }
        $hasDocInst = ((Test-HasProp $doc 'InstanceId') -and $null -ne $doc.InstanceId -and -not [string]::IsNullOrWhiteSpace([string]$doc.InstanceId))
        $docInst = if ($hasDocInst) { ([string]$doc.InstanceId).Trim() } else { '' }
        $hasDocPubInf = ((Test-HasProp $doc 'PublishedInf') -and $null -ne $doc.PublishedInf -and -not [string]::IsNullOrWhiteSpace([string]$doc.PublishedInf))
        $docPubInf = if ($hasDocPubInf) { ([string]$doc.PublishedInf).Trim() } else { '' }
        $docPdo = if ((Test-HasProp $doc 'TargetPdoName') -and $null -ne $doc.TargetPdoName) { ([string]$doc.TargetPdoName).Trim() } else { '' }
        $docStage = if (Test-HasProp $doc 'Stage') { [string]$doc.Stage } else { $null }
        $docA1 = if ((Test-HasProp $doc 'A1ProbeState') -and $null -ne $doc.A1ProbeState) { $doc.A1ProbeState } else { $null }
        $docSub = if ($null -ne $docA1 -and (Test-HasProp $docA1 'IoctlSubmitted') -and $null -ne $docA1.IoctlSubmitted) { [bool]$docA1.IoctlSubmitted } else { $null }
        $recInstOut = if ($hasDocInst) { $docInst } else { $null }
        $recInfOut = if ($hasDocPubInf) { $docPubInf } else { $null }

        # R24 P1-2: Strictly require top-level InstanceId (never bypass when key is deleted!)
        if (-not [string]::IsNullOrWhiteSpace($effectiveInstId)) {
            if (-not $hasDocInst) {
                $missing.Add("${role}:MissingInstanceId")
                $perRecord[$role] = [ordered]@{ Present = $true; Valid = $false; Reason = 'MissingInstanceId'; InstanceId = $null; PublishedInf = $recInfOut; BoundArrivalFileTimeUtc = $null; TargetPdoName = $docPdo; IoctlSubmitted = $docSub; Stage = $docStage }
                continue
            }
            if (-not [string]::Equals($docInst, $effectiveInstId.Trim(), [StringComparison]::OrdinalIgnoreCase)) {
                $missing.Add("${role}:InstanceIdMismatch")
                $perRecord[$role] = [ordered]@{ Present = $true; Valid = $false; Reason = 'InstanceIdMismatch'; InstanceId = $recInstOut; PublishedInf = $recInfOut; BoundArrivalFileTimeUtc = $null; TargetPdoName = $docPdo; IoctlSubmitted = $docSub; Stage = $docStage }
                continue
            }
        }
        $docSess = if (Test-HasProp $doc 'SessionId') { [string]$doc.SessionId } else { '' }
        $docGen = if ((Test-HasProp $doc 'Generation') -and $null -ne $doc.Generation) {
            [uint64]$doc.Generation
        } elseif ((Test-HasProp $doc 'LastGeneration') -and $null -ne $doc.LastGeneration) {
            [uint64]$doc.LastGeneration
        } else { [uint64]0 }
        if ([string]::IsNullOrWhiteSpace($expectedSess) -or $docSess -cne $expectedSess) {
            $missing.Add("${role}:SessionIdMismatch")
            $perRecord[$role] = [ordered]@{ Present = $true; Valid = $false; Reason = 'SessionIdMismatch'; InstanceId = $recInstOut; PublishedInf = $recInfOut; BoundArrivalFileTimeUtc = $null; TargetPdoName = $docPdo; IoctlSubmitted = $docSub; Stage = $docStage }
            continue
        }
        if ($expectedGen -eq 0 -or $docGen -ne $expectedGen) {
            $missing.Add("${role}:GenerationMismatch")
            $perRecord[$role] = [ordered]@{ Present = $true; Valid = $false; Reason = 'GenerationMismatch'; InstanceId = $recInstOut; PublishedInf = $recInfOut; BoundArrivalFileTimeUtc = $null; TargetPdoName = $docPdo; IoctlSubmitted = $docSub; Stage = $docStage }
            continue
        }
        # R24 P1-2: Strictly require top-level PublishedInf (never bypass when key is deleted!)
        if (-not [string]::IsNullOrWhiteSpace($ExpectedPublishedInf)) {
            if (-not $hasDocPubInf) {
                $missing.Add("${role}:MissingPublishedInf")
                $perRecord[$role] = [ordered]@{ Present = $true; Valid = $false; Reason = 'MissingPublishedInf'; InstanceId = $recInstOut; PublishedInf = $null; BoundArrivalFileTimeUtc = $null; TargetPdoName = $docPdo; IoctlSubmitted = $docSub; Stage = $docStage }
                continue
            }
            if (-not [string]::Equals($docPubInf, $ExpectedPublishedInf.Trim(), [StringComparison]::OrdinalIgnoreCase)) {
                $missing.Add("${role}:PublishedInfMismatch")
                $perRecord[$role] = [ordered]@{ Present = $true; Valid = $false; Reason = 'PublishedInfMismatch'; InstanceId = $recInstOut; PublishedInf = $recInfOut; BoundArrivalFileTimeUtc = $null; TargetPdoName = $docPdo; IoctlSubmitted = $docSub; Stage = $docStage }
                continue
            }
        }
        $rawFt = if (Test-HasProp $doc 'BoundArrivalFileTimeUtc') { $doc.BoundArrivalFileTimeUtc } else { $null }
        $ftVal = $null
        if ($null -ne $rawFt -and "$rawFt" -ne '') {
            try {
                $parsedFt = [int64]$rawFt
                if ($parsedFt -gt 0L) { $ftVal = $parsedFt }
            } catch {}
        }
        if ($null -eq $ftVal) {
            $missing.Add("${role}:MissingBoundArrivalFileTimeUtc")
            $perRecord[$role] = [ordered]@{ Present = $true; Valid = $false; Reason = 'MissingBoundArrivalFileTimeUtc'; InstanceId = $recInstOut; PublishedInf = $recInfOut; BoundArrivalFileTimeUtc = $null; TargetPdoName = $docPdo; IoctlSubmitted = $docSub; Stage = $docStage }
            continue
        }
        if ($RequireTargetPdo) {
            if ($docPdo -notmatch '\A\\Device\\[^\s]+\z') {
                $missing.Add("${role}:MissingTargetPdoName")
                $perRecord[$role] = [ordered]@{ Present = $true; Valid = $false; Reason = 'MissingTargetPdoName'; InstanceId = $recInstOut; PublishedInf = $recInfOut; BoundArrivalFileTimeUtc = $ftVal; TargetPdoName = $docPdo; IoctlSubmitted = $docSub; Stage = $docStage }
                continue
            }
            if (-not [string]::IsNullOrWhiteSpace($ExpectedPdoName) -and
                -not [string]::Equals($docPdo, $ExpectedPdoName, [StringComparison]::OrdinalIgnoreCase)) {
                $missing.Add("${role}:TargetPdoMismatch")
                $perRecord[$role] = [ordered]@{ Present = $true; Valid = $false; Reason = 'TargetPdoMismatch'; InstanceId = $recInstOut; PublishedInf = $recInfOut; BoundArrivalFileTimeUtc = $ftVal; TargetPdoName = $docPdo; IoctlSubmitted = $docSub; Stage = $docStage }
                continue
            }
            if ($RequireA1NeverSubmitted -and $docStage -cne 'DeviceBound') {
                $missing.Add("${role}:StageNotDeviceBound")
                $perRecord[$role] = [ordered]@{ Present = $true; Valid = $false; Reason = 'StageNotDeviceBound'; InstanceId = $recInstOut; PublishedInf = $recInfOut; BoundArrivalFileTimeUtc = $ftVal; TargetPdoName = $docPdo; IoctlSubmitted = $docSub; Stage = $docStage }
                continue
            }
            if ($null -eq $docA1) {
                $missing.Add("${role}:MissingA1ProbeState")
                $perRecord[$role] = [ordered]@{ Present = $true; Valid = $false; Reason = 'MissingA1ProbeState'; InstanceId = $recInstOut; PublishedInf = $recInfOut; BoundArrivalFileTimeUtc = $ftVal; TargetPdoName = $docPdo; IoctlSubmitted = $docSub; Stage = $docStage }
                continue
            }
            $stPdo = if ((Test-HasProp $docA1 'TargetPdoName') -and $null -ne $docA1.TargetPdoName) { ([string]$docA1.TargetPdoName).Trim() } else { '' }
            $stInst = if ((Test-HasProp $docA1 'TargetInstanceId') -and $null -ne $docA1.TargetInstanceId) { ([string]$docA1.TargetInstanceId).Trim() } else { '' }
            $stInf = if ((Test-HasProp $docA1 'PublishedInf') -and $null -ne $docA1.PublishedInf) { ([string]$docA1.PublishedInf).Trim() } else { '' }
            $stArr = $null
            if ((Test-HasProp $docA1 'BoundArrivalFileTimeUtc') -and $null -ne $docA1.BoundArrivalFileTimeUtc -and "$($docA1.BoundArrivalFileTimeUtc)" -ne '') {
                try { $stArr = [int64]$docA1.BoundArrivalFileTimeUtc } catch {}
            }
            if (-not [string]::Equals($stPdo, $docPdo, [StringComparison]::OrdinalIgnoreCase) -or
                -not [string]::Equals($stInst, $effectiveInstId, [StringComparison]::OrdinalIgnoreCase) -or
                ($null -eq $stArr -or $stArr -ne $ftVal) -or
                ((Test-HasProp $docA1 'PublishedInf') -and -not [string]::IsNullOrWhiteSpace($ExpectedPublishedInf) -and -not [string]::Equals($stInf, $ExpectedPublishedInf.Trim(), [StringComparison]::OrdinalIgnoreCase))) {
                $missing.Add("${role}:A1StateTargetMismatch")
                $perRecord[$role] = [ordered]@{ Present = $true; Valid = $false; Reason = 'A1StateTargetMismatch'; InstanceId = $recInstOut; PublishedInf = $recInfOut; BoundArrivalFileTimeUtc = $ftVal; TargetPdoName = $docPdo; IoctlSubmitted = $docSub; Stage = $docStage }
                continue
            }
            if ($RequireA1NeverSubmitted -and $docSub -ne $false) {
                $missing.Add("${role}:IoctlSubmittedNotFalse")
                $perRecord[$role] = [ordered]@{ Present = $true; Valid = $false; Reason = 'IoctlSubmittedNotFalse'; InstanceId = $recInstOut; PublishedInf = $recInfOut; BoundArrivalFileTimeUtc = $ftVal; TargetPdoName = $docPdo; IoctlSubmitted = $docSub; Stage = $docStage }
                continue
            }
            [void]$pdos.Add($docPdo)
        } elseif ($docPdo -match '\A\\Device\\[^\s]+\z') {
            [void]$pdos.Add($docPdo)
        }
        [void]$arrivals.Add($ftVal)
        $validCount++
        $perRecord[$role] = [ordered]@{ Present = $true; Valid = $true; Reason = 'Verified'; InstanceId = $recInstOut; PublishedInf = $recInfOut; BoundArrivalFileTimeUtc = $ftVal; TargetPdoName = $docPdo; IoctlSubmitted = $docSub; Stage = $docStage }
    }
    $recordTimeMismatch = ($arrivals.Count -gt 1)
    if ($recordTimeMismatch) {
        $missing.Add('BoundArrivalFileTimeUtcMismatchAcrossRecords')
    }
    $recordPdoMismatch = ($RequireTargetPdo -and $pdos.Count -ne 1)
    if ($recordPdoMismatch) {
        $missing.Add('TargetPdoNameMismatchAcrossRecords')
    }

    $obsArrivalFt = $null
    $arrivalConflict = $false
    $pdoConflict = $false
    if ($null -ne $ReadySample) {
        $obsInst = if ((Test-HasProp $ReadySample 'InstanceId') -and $null -ne $ReadySample.InstanceId) { ([string]$ReadySample.InstanceId).Trim() } else { '' }
        if (-not [string]::IsNullOrWhiteSpace($effectiveInstId)) {
            if ([string]::IsNullOrWhiteSpace($obsInst)) {
                $missing.Add('ReadySampleMissingInstanceId')
            } elseif (-not [string]::Equals($obsInst, $effectiveInstId.Trim(), [StringComparison]::OrdinalIgnoreCase)) {
                $missing.Add('ReadySampleInstanceIdMismatch')
            }
        }
        $obsInf = if ((Test-HasProp $ReadySample 'PublishedInf') -and $null -ne $ReadySample.PublishedInf) { ([string]$ReadySample.PublishedInf).Trim() } else { '' }
        if (-not [string]::IsNullOrWhiteSpace($ExpectedPublishedInf)) {
            if ([string]::IsNullOrWhiteSpace($obsInf)) {
                $missing.Add('ReadySampleMissingPublishedInf')
            } elseif (-not [string]::Equals($obsInf, $ExpectedPublishedInf.Trim(), [StringComparison]::OrdinalIgnoreCase)) {
                $missing.Add('ReadySamplePublishedInfMismatch')
            }
        }
        if ($RequireTargetPdo) {
            $obsReadyPdo = if ((Test-HasProp $ReadySample 'PDOName') -and $null -ne $ReadySample.PDOName) { ([string]$ReadySample.PDOName).Trim() } else { '' }
            if ($obsReadyPdo -notmatch '\A\\Device\\[^\s]+\z') {
                $pdoConflict = $true
                $missing.Add('ReadySampleMissingTargetPdoName')
            } elseif ($pdos.Count -eq 1 -and -not [string]::Equals($obsReadyPdo, (@($pdos)[0]), [StringComparison]::OrdinalIgnoreCase)) {
                $pdoConflict = $true
                $missing.Add('ReadySampleTargetPdoConflict')
            }
        }
        if ((Test-HasProp $ReadySample 'LastArrivalFileTimeUtc') -and $null -ne $ReadySample.LastArrivalFileTimeUtc -and "$($ReadySample.LastArrivalFileTimeUtc)" -ne '') {
            try {
                $pObs = [int64]$ReadySample.LastArrivalFileTimeUtc
                if ($pObs -gt 0L) { $obsArrivalFt = $pObs }
            } catch {}
        } elseif ((Test-HasProp $ReadySample 'LastArrivalDate') -and $ReadySample.LastArrivalDate -is [datetime]) {
            $obsArrivalFt = [int64]$ReadySample.LastArrivalDate.ToUniversalTime().ToFileTimeUtc()
        }
        if ($null -eq $obsArrivalFt) {
            $missing.Add('ReadySampleMissingArrivalFileTimeUtc')
        } elseif ($arrivals.Count -gt 0) {
            # Exact same 1ms (10000L ticks) arrival-time comparison rule as Test-CanonicalBoundDeviceOwnership / Watchdog!
            foreach ($recFt in $arrivals) {
                if ([Math]::Abs($obsArrivalFt - $recFt) -gt 10000L) {
                    $arrivalConflict = $true
                    break
                }
            }
            if ($arrivalConflict) {
                $missing.Add('ConflictingCanonicalArrivalEvidence')
            }
        }
    }

    $hasArrivalConflict = ($arrivalConflict -or $recordTimeMismatch)
    $consistent = ($validCount -eq 3 -and $arrivals.Count -eq 1 -and (-not $RequireTargetPdo -or $pdos.Count -eq 1) -and $missing.Count -eq 0)
    $recordedFt = if ($arrivals.Count -eq 1) { @($arrivals)[0] } else { $null }
    $recordedPdo = if ($pdos.Count -eq 1) { @($pdos)[0] } else { $null }
    $reason = if ($consistent) {
        'Verified3Of3'
    } elseif ($pdoConflict) {
        'TargetPdoConflict'
    } elseif ($arrivalConflict) {
        'ConflictingCanonicalArrivalEvidence'
    } else {
        'IncompleteBoundArrivalEvidence:' + ($missing -join ',')
    }
    return [pscustomobject]@{
        Verified = $consistent
        PersistedRecordCount = $validCount
        RequiredRecordCount = 3
        BoundArrivalFileTimeUtc = $recordedFt
        TargetPdoName = $recordedPdo
        ObservedArrivalFileTimeUtc = $obsArrivalFt
        ArrivalConflict = $arrivalConflict
        PdoConflict = $pdoConflict
        RecordTimeMismatch = $recordTimeMismatch
        HasArrivalConflict = $hasArrivalConflict
        MissingItems = $missing.ToArray()
        Records = $perRecord
        Reason = $reason
    }
}

function Test-ActiveSessionHandbackOwnership(
    $WatchdogHandle,
    [pscustomobject]$SavedIntel,
    [string]$PublishedInf,
    [bool]$HadBindingOwnershipConflict = $false,
    [scriptblock]$ReadDevicePropsFn = $null,
    [scriptblock]$InspectStoreInfFn = $null,
    [bool]$BypassStoreCheck = $false,
    [scriptblock]$IsPidAliveFn = $null,
    [int]$ExpectedOwnerPid = $PID
) {
    $hbDeviceProps = $null
    try {
        $hbDeviceProps = if ($null -ne $ReadDevicePropsFn) {
            & $ReadDevicePropsFn ([string]$SavedIntel.InstanceId)
        } else {
            Assert-NotHermeticProductionBackend 'Read-ProbeProperties'
            Read-ProbeProperties ([string]$SavedIntel.InstanceId)
        }
    } catch {
        $readErr = $_.Exception.GetBaseException().Message
        return [pscustomobject]@{
            Allowed = $false
            AlreadyIntel = $false
            Reason = 'PreHandbackDeviceReadError'
            Detail = "Failed to read current device properties before STOP/handback: $readErr"
            OwnershipRecord = $null
            ObservedArrivalFileTimeUtc = $null
            PersistedArrivalFileTimeUtc = $null
        }
    }
    if ($null -eq $hbDeviceProps) {
        return [pscustomobject]@{
            Allowed = $false
            AlreadyIntel = $false
            Reason = 'PreHandbackDeviceUnavailable'
            Detail = 'Device properties were unavailable before STOP/handback.'
            OwnershipRecord = $null
            ObservedArrivalFileTimeUtc = $null
            PersistedArrivalFileTimeUtc = $null
        }
    }
    $obsFt = if ($hbDeviceProps.LastArrivalDate -is [datetime]) { [int64]$hbDeviceProps.LastArrivalDate.ToUniversalTime().ToFileTimeUtc() } else { $null }
    if (Test-MatchesExpectedIntelBinding -Props $hbDeviceProps -SavedIntel $SavedIntel) {
        return [pscustomobject]@{
            Allowed = $false
            AlreadyIntel = $true
            Reason = 'AlreadyExpectedIntelBinding'
            Detail = 'Device is already bound to expected healthy Intel driver.'
            OwnershipRecord = $null
            ObservedArrivalFileTimeUtc = $obsFt
            PersistedArrivalFileTimeUtc = $null
        }
    }
    if ($HadBindingOwnershipConflict) {
        $evSnap = if ($null -ne $WatchdogHandle) {
            Test-BoundArrivalEvidencePersisted -WatchdogHandle $WatchdogHandle -ExpectedPublishedInf $PublishedInf -ExpectedInstanceId ([string]$SavedIntel.InstanceId)
        } else { $null }
        return [pscustomobject]@{
            Allowed = $false
            AlreadyIntel = $false
            Reason = 'ConflictingCanonicalArrivalEvidence'
            Detail = 'Bound arrival-time conflict was detected before START_RADIO; refusing STOP_RADIO and Intel handback on conflicting node.'
            OwnershipRecord = $null
            ObservedArrivalFileTimeUtc = $obsFt
            PersistedArrivalFileTimeUtc = if ($null -ne $evSnap) { $evSnap.BoundArrivalFileTimeUtc } else { $null }
        }
    }
    if ($null -eq $WatchdogHandle -or [string]::IsNullOrWhiteSpace([string]$WatchdogHandle.ManifestPath) -or -not (Test-Path -LiteralPath $WatchdogHandle.ManifestPath -PathType Leaf)) {
        return [pscustomobject]@{
            Allowed = $false
            AlreadyIntel = $false
            Reason = 'NotOwnedOrRevoked'
            Detail = 'Active session manifest is missing before STOP/handback.'
            OwnershipRecord = $null
            ObservedArrivalFileTimeUtc = $obsFt
            PersistedArrivalFileTimeUtc = $null
        }
    }
    $evCheck = Test-BoundArrivalEvidencePersisted -WatchdogHandle $WatchdogHandle -ExpectedPublishedInf $PublishedInf -ExpectedInstanceId ([string]$SavedIntel.InstanceId)
    if (-not $evCheck.Verified) {
        $evReason = if ($evCheck.HasArrivalConflict) { 'ConflictingCanonicalArrivalEvidence' } else { 'MissingCanonicalArrivalEvidence' }
        return [pscustomobject]@{
            Allowed = $false
            AlreadyIntel = $false
            Reason = $evReason
            Detail = "Persisted 3-record binding arrival evidence is incomplete or inconsistent ($($evCheck.Reason)); refusing STOP_RADIO and Intel handback."
            OwnershipRecord = $null
            ObservedArrivalFileTimeUtc = $obsFt
            PersistedArrivalFileTimeUtc = $evCheck.BoundArrivalFileTimeUtc
        }
    }
    $manifestDoc = $null
    try { $manifestDoc = Get-Content -LiteralPath $WatchdogHandle.ManifestPath -Raw | ConvertFrom-Json } catch {}
    if ($null -eq $manifestDoc -or ((Test-HasProp $manifestDoc 'Revoked') -and [bool]$manifestDoc.Revoked) -or
        [string]$manifestDoc.SessionId -cne [string]$WatchdogHandle.SessionId -or
        [uint64]$manifestDoc.Generation -ne [uint64]$WatchdogHandle.Generation) {
        return [pscustomobject]@{
            Allowed = $false
            AlreadyIntel = $false
            Reason = 'NotOwnedOrRevoked'
            Detail = 'Active session manifest was revoked or superseded before STOP/handback.'
            OwnershipRecord = $null
            ObservedArrivalFileTimeUtc = $obsFt
            PersistedArrivalFileTimeUtc = $evCheck.BoundArrivalFileTimeUtc
        }
    }
    $selfAuth = Test-FinalPreHandbackAuthority -InstanceId ([string]$SavedIntel.InstanceId) `
        -ExpectedRecord $manifestDoc -FinalProps $hbDeviceProps `
        -ManifestPath ([string]$WatchdogHandle.ManifestPath) `
        -LedgerPath ([string]$WatchdogHandle.ActiveOwnerPath) `
        -IsPidAliveFn $IsPidAliveFn -InspectStoreInfFn $InspectStoreInfFn `
        -BypassStoreCheck $BypassStoreCheck `
        -AllowCurrentOwnerSelfHandback:$true -SelfOwnerPid $ExpectedOwnerPid
    if (-not $selfAuth.Allowed) {
        return [pscustomobject]@{
            Allowed = $false
            AlreadyIntel = $false
            Reason = [string]$selfAuth.Status
            Detail = "Current active session failed pre-handback ownership authority check ($($selfAuth.Status)); refusing STOP_RADIO and Intel handback."
            OwnershipRecord = $null
            ObservedArrivalFileTimeUtc = $obsFt
            PersistedArrivalFileTimeUtc = $evCheck.BoundArrivalFileTimeUtc
        }
    }
    $a1SelfPreHb = Test-A1PreHandbackAuthorization -Record $manifestDoc -CurrentProps $hbDeviceProps `
        -ManifestPath ([string]$WatchdogHandle.ManifestPath) `
        -LedgerPath ([string]$WatchdogHandle.ActiveOwnerPath) `
        -InstanceId ([string]$SavedIntel.InstanceId) -OwnerConfirmedDead $false
    if ($a1SelfPreHb.IsA1 -and -not $a1SelfPreHb.Allowed) {
        return [pscustomobject]@{
            Allowed = $false
            AlreadyIntel = $false
            Reason = [string]$a1SelfPreHb.Reason
            Detail = "Current active A-1 session failed pre-handback target/permission check ($($a1SelfPreHb.Reason); recordedPDO=$($a1SelfPreHb.RecordedTargetPdoName); currentPDO=$($a1SelfPreHb.CurrentPdoName)); refusing Intel handback."
            OwnershipRecord = $null
            ObservedArrivalFileTimeUtc = $obsFt
            PersistedArrivalFileTimeUtc = $evCheck.BoundArrivalFileTimeUtc
        }
    }
    return [pscustomobject]@{
        Allowed = $true
        AlreadyIntel = $false
        Reason = 'VerifiedActiveSessionOwnership'
        Detail = 'Verified current bound device arrival time, OEM slot, package identity, and live owner process match this active session.'
        OwnershipRecord = $manifestDoc
        ObservedArrivalFileTimeUtc = $obsFt
        PersistedArrivalFileTimeUtc = $evCheck.BoundArrivalFileTimeUtc
    }
}

function Test-IsForbiddenHermeticSandboxRoot([string]$CandidatePath) {
    if ([string]::IsNullOrWhiteSpace($CandidatePath)) { return $true }
    try {
        $norm = [IO.Path]::GetFullPath($CandidatePath).TrimEnd('\', '/')
    } catch {
        return $true
    }
    if ([string]::IsNullOrWhiteSpace($norm)) { return $true }
    # Reject bare drive roots (e.g. C:, D:)
    if ($norm -match '\A[A-Za-z]:\z') { return $true }

    $prodRoots = [System.Collections.Generic.List[string]]::new()
    foreach ($commonBase in @([Environment]::GetFolderPath('CommonApplicationData'), $env:ProgramData)) {
        if ([string]::IsNullOrWhiteSpace($commonBase)) { continue }
        try {
            $prodRoots.Add([IO.Path]::GetFullPath((Join-Path $commonBase 'MarcoDrop\Ax101SessionState')).TrimEnd('\', '/'))
        } catch {}
    }
    foreach ($pr in $prodRoots) {
        if ([string]::Equals($norm, $pr, [StringComparison]::OrdinalIgnoreCase) -or
            $norm.StartsWith($pr + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
            return $true
        }
    }

    $exactForbidden = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $rawExact = [System.Collections.Generic.List[string]]::new()
    foreach ($commonBase in @([Environment]::GetFolderPath('CommonApplicationData'), $env:ProgramData)) {
        if (-not [string]::IsNullOrWhiteSpace($commonBase)) { $rawExact.Add($commonBase) }
    }
    $localAppData = [Environment]::GetFolderPath('LocalApplicationData')
    if (-not [string]::IsNullOrWhiteSpace($localAppData)) {
        $rawExact.Add($localAppData)
        $rawExact.Add([IO.Path]::Combine($localAppData, 'Temp'))
    }
    $winDir = [Environment]::GetFolderPath('Windows')
    if (-not [string]::IsNullOrWhiteSpace($winDir)) {
        $rawExact.Add($winDir)
        $rawExact.Add([IO.Path]::Combine($winDir, 'Temp'))
    }
    if (-not [string]::IsNullOrWhiteSpace($env:SystemRoot)) {
        $rawExact.Add($env:SystemRoot)
        $rawExact.Add([IO.Path]::Combine($env:SystemRoot, 'Temp'))
    }
    $userProfile = [Environment]::GetFolderPath('UserProfile')
    if (-not [string]::IsNullOrWhiteSpace($userProfile)) { $rawExact.Add($userProfile) }
    foreach ($scope in @([EnvironmentVariableTarget]::User, [EnvironmentVariableTarget]::Machine)) {
        foreach ($envName in @('TEMP', 'TMP')) {
            try {
                $val = [Environment]::GetEnvironmentVariable($envName, $scope)
                if (-not [string]::IsNullOrWhiteSpace($val)) { $rawExact.Add($val) }
            } catch {}
        }
    }
    foreach ($fPath in $rawExact) {
        try {
            $nf = [IO.Path]::GetFullPath($fPath).TrimEnd('\', '/')
            if (-not [string]::IsNullOrWhiteSpace($nf)) { [void]$exactForbidden.Add($nf) }
        } catch {}
    }
    if ($exactForbidden.Contains($norm)) { return $true }
    return $false
}

function Assert-CompleteHermeticRecoveryTestAdapters([hashtable]$Adapters) {
    $allowedKeys = @('ReadDevicePropsFn', 'RestoreIntelFn', 'RemoveStoreInfFn', 'InspectStoreInfFn', 'CertStoreAdapter', 'IsPidAliveFn', 'StateDirectory', 'InitialProps', 'LegacyTempDirectories', 'StopRadioFn', 'InspectA1DrainEvidenceFn', 'QueryA1InterfaceRawFn', 'EnumerateWudfHostProcessesFn')
    foreach ($k in $Adapters.Keys) {
        if ($allowedKeys -notcontains [string]$k) {
            throw "Hermetic -RecoveryTestAdapters contains unsupported key '$k'."
        }
    }
    $missing = [System.Collections.Generic.List[string]]::new()
    if (-not ($Adapters.ContainsKey('ReadDevicePropsFn') -and $Adapters['ReadDevicePropsFn'] -is [scriptblock])) {
        $missing.Add('ReadDevicePropsFn')
    }
    if (-not ($Adapters.ContainsKey('RestoreIntelFn') -and $Adapters['RestoreIntelFn'] -is [scriptblock])) {
        $missing.Add('RestoreIntelFn')
    }
    if ($Adapters.ContainsKey('StopRadioFn') -and $null -ne $Adapters['StopRadioFn'] -and -not ($Adapters['StopRadioFn'] -is [scriptblock])) {
        $missing.Add('valid StopRadioFn scriptblock')
    }
    if ($Adapters.ContainsKey('InspectA1DrainEvidenceFn') -and $null -ne $Adapters['InspectA1DrainEvidenceFn'] -and -not ($Adapters['InspectA1DrainEvidenceFn'] -is [scriptblock])) {
        $missing.Add('valid InspectA1DrainEvidenceFn scriptblock')
    }
    if ($Adapters.ContainsKey('QueryA1InterfaceRawFn') -and $null -ne $Adapters['QueryA1InterfaceRawFn'] -and -not ($Adapters['QueryA1InterfaceRawFn'] -is [scriptblock])) {
        $missing.Add('valid QueryA1InterfaceRawFn scriptblock')
    }
    if ($Adapters.ContainsKey('EnumerateWudfHostProcessesFn') -and $null -ne $Adapters['EnumerateWudfHostProcessesFn'] -and -not ($Adapters['EnumerateWudfHostProcessesFn'] -is [scriptblock])) {
        $missing.Add('valid EnumerateWudfHostProcessesFn scriptblock')
    }
    $certObj = if ($Adapters.ContainsKey('CertStoreAdapter')) { $Adapters['CertStoreAdapter'] } else { $null }
    $certFn = if ($null -eq $certObj) { $null } elseif ($certObj -is [System.Collections.IDictionary]) { $certObj['RemoveByThumbprint'] } else { $certObj.RemoveByThumbprint }
    if (-not ($certFn -is [scriptblock])) {
        $missing.Add('CertStoreAdapter.RemoveByThumbprint')
    }
    $hasBothStoreScriptblocks = ($Adapters.ContainsKey('InspectStoreInfFn') -and $Adapters['InspectStoreInfFn'] -is [scriptblock] -and
        $Adapters.ContainsKey('RemoveStoreInfFn') -and $Adapters['RemoveStoreInfFn'] -is [scriptblock])
    $hasPartialStoreScriptblock = (($Adapters.ContainsKey('InspectStoreInfFn') -and $null -ne $Adapters['InspectStoreInfFn']) -xor
        ($Adapters.ContainsKey('RemoveStoreInfFn') -and $null -ne $Adapters['RemoveStoreInfFn']))
    if ($hasPartialStoreScriptblock -or (-not $hasBothStoreScriptblocks -and -not (Test-ProbeStoreApiIsPureTestDouble))) {
        $missing.Add('InspectStoreInfFn+RemoveStoreInfFn (or P/Invoke-free MarcoDrop.ProbeStoreApi test double)')
    }
    $explicitState = if ($Adapters.ContainsKey('StateDirectory') -and -not [string]::IsNullOrWhiteSpace([string]$Adapters['StateDirectory'])) {
        [string]$Adapters['StateDirectory']
    } else {
        [string]$env:MARCODROP_DEVICE_LEASE_DIR
    }
    if ([string]::IsNullOrWhiteSpace($explicitState)) {
        $missing.Add('StateDirectory or isolated MARCODROP_DEVICE_LEASE_DIR')
    } elseif (Test-IsForbiddenHermeticSandboxRoot $explicitState) {
        $missing.Add('isolated non-system StateDirectory')
    }
    if ($Adapters.ContainsKey('LegacyTempDirectories') -and $null -ne $Adapters['LegacyTempDirectories']) {
        foreach ($legDir in @($Adapters['LegacyTempDirectories'])) {
            if ([string]::IsNullOrWhiteSpace([string]$legDir)) {
                $missing.Add('non-empty LegacyTempDirectories entry')
                break
            }
            if (Test-IsForbiddenHermeticSandboxRoot ([string]$legDir)) {
                $missing.Add('isolated non-system LegacyTempDirectories')
                break
            }
        }
    }
    if ($missing.Count -gt 0) {
        throw ("Hermetic -RecoveryTestAdapters requires an isolated state directory and a complete set of device, DriverStore, and certificate test doubles (missing: " + ($missing -join ', ') + ").")
    }
}

function Invoke-MarcoAwdlRadioSessionMain {
    if ($RecoverPriorSessionOnly -and $RunHardwareTest) {
        throw '-RecoverPriorSessionOnly cannot be combined with -RunHardwareTest.'
    }
    if ($null -ne $RecoveryTestAdapters -and -not $RecoverPriorSessionOnly) {
        throw '-RecoveryTestAdapters is only valid with -RecoverPriorSessionOnly.'
    }

    $verifiedCleanupRules = $null
    if (@($VerifiedCleanupPackageDirectory).Count -gt 0 -or @($VerifiedCleanupPackageIdentity).Count -gt 0) {
        $verifiedCleanupRules = Resolve-VerifiedCleanupIdentities `
            -PackageDirectories $VerifiedCleanupPackageDirectory `
            -PackageIdentities $VerifiedCleanupPackageIdentity
    }

    if ($RecoverPriorSessionOnly) {
        foreach ($reqName in @('IntelBaseline', 'ReportFile')) {
            $val = Get-Variable -Name $reqName -ValueOnly
            if ([string]::IsNullOrWhiteSpace($val)) {
                throw "Mandatory parameter -$reqName is required with -RecoverPriorSessionOnly."
            }
        }
        $isHermeticTest = ($null -ne $RecoveryTestAdapters)
        if ($isHermeticTest) {
            Assert-CompleteHermeticRecoveryTestAdapters $RecoveryTestAdapters
        } else {
            if (!([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
                throw 'An elevated Administrator shell is required for -RecoverPriorSessionOnly.'
            }
        }

        $reportPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ReportFile)
        $baselineFullPath = $IntelBaseline
        $savedIntel = $null
        $baselineCheck = $null
        try {
            $baselineFullPath = (Get-Item -LiteralPath $IntelBaseline -ErrorAction Stop).FullName
            $savedIntel = Get-Content -LiteralPath $baselineFullPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
            $baselineCheck = Test-ValidRecoveryIntelBaseline -Baseline $savedIntel -RequireFullProductionSchema:(-not $isHermeticTest)
        } catch {
            $baselineCheck = [pscustomobject]@{
                Valid = $false
                Error = "Failed to parse IntelBaseline JSON: $($_.Exception.GetBaseException().Message)"
            }
        }
        if (-not $baselineCheck.Valid) {
            $badBaselineReport = [ordered]@{
                Scope = 'Prior MarcoDrop AX101 session recovery'
                Utc = [datetime]::UtcNow.ToString('o')
                InstanceId = if ($null -ne $savedIntel -and (Test-HasProp $savedIntel 'InstanceId')) { [string]$savedIntel.InstanceId } else { $null }
                ConfirmLegacyDeviceOwnership = [bool]$ConfirmLegacyDeviceOwnership
                VerifiedCleanupIdentitiesCount = if ($null -ne $verifiedCleanupRules) {
                    @($verifiedCleanupRules.ExactIdentities).Count + $verifiedCleanupRules.SlotIdentities.Count
                } else { 0 }
                IntelBindingConfirmed = $false
                PriorSessionFound = $false
                PriorCleanupCommitted = $false
                PostCleanupDeviceFault = $false
                Recovered = $false
                PriorCleanup = [ordered]@{
                    RecoveredViaLedger = $false
                    RecoveryBlockReason = 'InvalidIntelBaseline'
                    Error = $baselineCheck.Error
                }
            }
            $badBaselineReport | ConvertTo-Json -Depth 7 | Set-Content -LiteralPath $reportPath -Encoding UTF8
            throw "Invalid IntelBaseline '$baselineFullPath': $($baselineCheck.Error)"
        }

        $readPropsFn = $null
        $restoreFn = $null
        $removeInfFn = $null
        $inspectInfFn = $null
        $certAdapter = $null
        $isAliveFn = $null
        $stateDirOverride = ''
        $initialProps = $null
        $hermeticSandboxRoot = ''
        $hermeticLegacyDirs = $null
        $hermeticStopFn = $null
        $hermeticA1DrainFn = $null
        $hermeticQueryA1IfaceFn = $null
        $hermeticEnumWudfFn = $null
        if ($isHermeticTest) {
            $readPropsFn = $RecoveryTestAdapters['ReadDevicePropsFn']
            $restoreFn = $RecoveryTestAdapters['RestoreIntelFn']
            if ($RecoveryTestAdapters.ContainsKey('RemoveStoreInfFn')) { $removeInfFn = $RecoveryTestAdapters['RemoveStoreInfFn'] }
            if ($RecoveryTestAdapters.ContainsKey('InspectStoreInfFn')) { $inspectInfFn = $RecoveryTestAdapters['InspectStoreInfFn'] }
            $certAdapter = $RecoveryTestAdapters['CertStoreAdapter']
            if ($RecoveryTestAdapters.ContainsKey('IsPidAliveFn')) { $isAliveFn = $RecoveryTestAdapters['IsPidAliveFn'] }
            if ($RecoveryTestAdapters.ContainsKey('StateDirectory') -and -not [string]::IsNullOrWhiteSpace([string]$RecoveryTestAdapters['StateDirectory'])) {
                $stateDirOverride = [IO.Path]::GetFullPath([string]$RecoveryTestAdapters['StateDirectory']).TrimEnd('\', '/')
                $hermeticSandboxRoot = $stateDirOverride
            } else {
                $hermeticSandboxRoot = [IO.Path]::GetFullPath([string]$env:MARCODROP_DEVICE_LEASE_DIR).TrimEnd('\', '/')
                $stateDirOverride = $hermeticSandboxRoot
            }
            if ($RecoveryTestAdapters.ContainsKey('LegacyTempDirectories') -and $null -ne $RecoveryTestAdapters['LegacyTempDirectories']) {
                $hermeticLegacyDirs = @($RecoveryTestAdapters['LegacyTempDirectories'] | ForEach-Object { [IO.Path]::GetFullPath([string]$_).TrimEnd('\', '/') })
            }
            if ($RecoveryTestAdapters.ContainsKey('StopRadioFn') -and $RecoveryTestAdapters['StopRadioFn'] -is [scriptblock]) {
                $hermeticStopFn = $RecoveryTestAdapters['StopRadioFn']
            }
            if ($RecoveryTestAdapters.ContainsKey('InspectA1DrainEvidenceFn') -and $RecoveryTestAdapters['InspectA1DrainEvidenceFn'] -is [scriptblock]) {
                $hermeticA1DrainFn = $RecoveryTestAdapters['InspectA1DrainEvidenceFn']
            }
            if ($RecoveryTestAdapters.ContainsKey('QueryA1InterfaceRawFn') -and $RecoveryTestAdapters['QueryA1InterfaceRawFn'] -is [scriptblock]) {
                $hermeticQueryA1IfaceFn = $RecoveryTestAdapters['QueryA1InterfaceRawFn']
            }
            if ($RecoveryTestAdapters.ContainsKey('EnumerateWudfHostProcessesFn') -and $RecoveryTestAdapters['EnumerateWudfHostProcessesFn'] -is [scriptblock]) {
                $hermeticEnumWudfFn = $RecoveryTestAdapters['EnumerateWudfHostProcessesFn']
            }
            if ($RecoveryTestAdapters.ContainsKey('InitialProps')) { $initialProps = $RecoveryTestAdapters['InitialProps'] }
        } else {
            if (!('MarcoDrop.IntelHandback' -as [type])) { Add-Type -Path (Join-Path $PSScriptRoot '../Ax101Identity/IntelHandback.cs') }
            Initialize-ProbeStoreApi
            Initialize-RadioControlClient
            Initialize-A1ReadOnlyDrainInspector
            $liveBefore = Get-HandbackDevice
            Test-HandbackBaseline $savedIntel $liveBefore
        }

        $prevHermetic = $script:HermeticTestBackendActive
        $prevSandboxDir = $script:HermeticSandboxStateDirectory
        $prevLegacyDirs = $script:HermeticAllowedLegacyDirs
        $prevStopFn = $script:HermeticStopRadioFn
        if ($isHermeticTest) {
            $script:HermeticTestBackendActive = $true
            $script:HermeticSandboxStateDirectory = $hermeticSandboxRoot
            $script:HermeticAllowedLegacyDirs = $hermeticLegacyDirs
            $script:HermeticStopRadioFn = $hermeticStopFn
        }
        $priorCleanup = $null
        $postProps = $null
        $intelNow = $false
        $recoveryStage = 'InitialDeviceRead'
        $caughtException = $null
        $caughtStage = $null
        try {
            if ($null -eq $initialProps) {
                $initialProps = if ($null -ne $readPropsFn) { & $readPropsFn ([string]$savedIntel.InstanceId) }
                                else { Read-ProbeProperties ([string]$savedIntel.InstanceId) }
            }

            $recoveryStage = 'PriorSessionResolution'
            $priorCleanup = Resolve-PriorDeviceSessionState -SavedIntel $savedIntel -InitialProps $initialProps `
                -StateDirectory $stateDirOverride -IsPidAliveFn $isAliveFn -ReadDevicePropsFn $readPropsFn `
                -RestoreIntelFn $restoreFn -RemoveStoreInfFn $removeInfFn -CertStoreAdapter $certAdapter `
                -InspectStoreInfFn $inspectInfFn -ConfirmLegacyDeviceOwnership:$ConfirmLegacyDeviceOwnership `
                -VerifiedCleanupRules $verifiedCleanupRules -InspectA1DrainEvidenceFn $hermeticA1DrainFn `
                -StopRadioFn $hermeticStopFn `
                -QueryA1InterfaceRawFn $hermeticQueryA1IfaceFn -EnumerateWudfHostProcessesFn $hermeticEnumWudfFn
            if ($null -ne $priorCleanup -and -not [bool]$priorCleanup.RecoveredViaLedger -and
                [string]$priorCleanup.RecoveryBlockReason -ceq 'DevicePropertyReadError') {
                $intelNow = $false
            } else {
                $recoveryStage = 'PostCleanupDeviceRead'
                $postProps = if ($null -ne $readPropsFn) { & $readPropsFn ([string]$savedIntel.InstanceId) }
                             else { Read-ProbeProperties ([string]$savedIntel.InstanceId) }
                $intelNow = Test-MatchesExpectedIntelBinding -Props $postProps -SavedIntel $savedIntel
                if ($intelNow -and -not $isHermeticTest) {
                    try {
                        $liveAfter = Get-HandbackDevice
                        Test-HandbackBaseline $savedIntel $liveAfter
                        if ($liveAfter.Owner -ne 'Intel' -or -not $liveAfter.Healthy) { $intelNow = $false }
                    } catch {
                        $intelNow = $false
                    }
                }
            }
        } catch {
            $caughtException = $_.Exception.GetBaseException().Message
            $caughtStage = $recoveryStage
            $intelNow = $false
        } finally {
            $script:HermeticTestBackendActive = $prevHermetic
            $script:HermeticSandboxStateDirectory = $prevSandboxDir
            $script:HermeticAllowedLegacyDirs = $prevLegacyDirs
            $script:HermeticStopRadioFn = $prevStopFn
        }
        $hadCaughtError = (-not [string]::IsNullOrWhiteSpace($caughtException))
        $allResolved = (-not $hadCaughtError) -and (($null -eq $priorCleanup) -or [bool]$priorCleanup.RecoveredViaLedger)
        $cleanupCommitted = ($null -ne $priorCleanup -and [bool]$priorCleanup.RecoveredViaLedger)
        $partialCleanupCommitted = ($null -ne $priorCleanup -and (Test-HasProp $priorCleanup 'PartialCleanupCommitted') -and [bool]$priorCleanup.PartialCleanupCommitted)
        $deviceRestoreInvoked = ($null -ne $priorCleanup -and (
            ((Test-HasProp $priorCleanup 'DeviceRestoreInvoked') -and [bool]$priorCleanup.DeviceRestoreInvoked) -or
            ((Test-HasProp $priorCleanup 'DeviceRestored') -and [bool]$priorCleanup.DeviceRestored)
        ))
        $postCleanupDeviceFault = [bool]($cleanupCommitted -and (-not $intelNow -or $hadCaughtError))
        $postCleanupFaultDetail = if ($postCleanupDeviceFault) {
            if ($hadCaughtError) {
                [ordered]@{
                    OccurredAfterCleanupCommit = $true
                    Stage = $caughtStage
                    Service = $null
                    ProblemCode = $null
                    DevNodeStatus = $null
                    Reason = 'PostCleanupDeviceReadError'
                    Error = $caughtException
                }
            } else {
                [ordered]@{
                    OccurredAfterCleanupCommit = $true
                    Stage = 'PostCleanupDeviceRead'
                    Service = if ($null -ne $postProps -and (Test-HasProp $postProps 'Service')) { [string]$postProps.Service } else { $null }
                    ProblemCode = if ($null -ne $postProps -and (Test-HasProp $postProps 'ProblemCode')) { $postProps.ProblemCode } else { $null }
                    DevNodeStatus = if ($null -ne $postProps -and (Test-HasProp $postProps 'DevNodeStatus')) { $postProps.DevNodeStatus } else { $null }
                    Reason = 'PostCleanupIntelHealthCheckFailed'
                    Error = $null
                }
            }
        } else { $null }
        $reportPriorCleanup = if ($null -ne $priorCleanup) {
            $priorCleanup
        } elseif ($hadCaughtError) {
            [ordered]@{
                RecoveredViaLedger = $false
                RecoveryBlockReason = 'DevicePropertyReadError'
                Stage = $caughtStage
                Error = $caughtException
                DeviceRestored = $false
                DeviceRestoreInvoked = $false
                IntelBindingConfirmed = $false
                RemovedPackage = $false
                RemovedCertificates = @()
                IdentifiedSessionCount = 0
                CompletedSessionCount = 0
                RemainingSessionCount = 0
                PartialCleanupCommitted = $false
                Sessions = @()
            }
        } else { $null }
        $cleanupActionsCommitted = if ($null -ne $priorCleanup) {
            $idSessCnt = if (Test-HasProp $priorCleanup 'IdentifiedSessionCount') { [int]$priorCleanup.IdentifiedSessionCount } else { 1 }
            $doneSessCnt = if (Test-HasProp $priorCleanup 'CompletedSessionCount') { [int]$priorCleanup.CompletedSessionCount } elseif ($cleanupCommitted) { 1 } else { 0 }
            $remSessCnt = if (Test-HasProp $priorCleanup 'RemainingSessionCount') { [int]$priorCleanup.RemainingSessionCount } elseif ($cleanupCommitted) { 0 } else { 1 }
            [ordered]@{
                CompletedCleanup = $cleanupCommitted
                PartialCleanupCommitted = $partialCleanupCommitted
                DeviceRestored = $deviceRestoreInvoked
                DeviceRestoreInvoked = $deviceRestoreInvoked
                IntelHealthConfirmed = [bool]$intelNow
                RemovedPackage = [bool]((Test-HasProp $priorCleanup 'RemovedPackage') -and $priorCleanup.RemovedPackage)
                RemovedCertificates = if (Test-HasProp $priorCleanup 'RemovedCertificates') { @($priorCleanup.RemovedCertificates) } else { @() }
                IdentifiedSessionCount = $idSessCnt
                CompletedSessionCount = $doneSessCnt
                RemainingSessionCount = $remSessCnt
            }
        } else { $null }
        $recReport = [ordered]@{
            Scope = 'Prior MarcoDrop AX101 session recovery'
            Utc = [datetime]::UtcNow.ToString('o')
            InstanceId = [string]$savedIntel.InstanceId
            ConfirmLegacyDeviceOwnership = [bool]$ConfirmLegacyDeviceOwnership
            VerifiedCleanupIdentitiesCount = if ($null -ne $verifiedCleanupRules) {
                @($verifiedCleanupRules.ExactIdentities).Count + $verifiedCleanupRules.SlotIdentities.Count
            } else { 0 }
            IntelBindingConfirmed = [bool]$intelNow
            DeviceRestoreInvoked = $deviceRestoreInvoked
            PriorSessionFound = ($null -ne $priorCleanup)
            PriorCleanupCommitted = [bool]$cleanupCommitted
            PartialCleanupCommitted = $partialCleanupCommitted
            CleanupActionsCommitted = $cleanupActionsCommitted
            PostCleanupDeviceFault = $postCleanupDeviceFault
            PostCleanupDeviceFaultDetail = $postCleanupFaultDetail
            Recovered = [bool]($allResolved -and $intelNow)
            PriorCleanup = $reportPriorCleanup
        }
        $recReport | ConvertTo-Json -Depth 7 | Set-Content -LiteralPath $reportPath -Encoding UTF8
        if (-not $allResolved -or -not $intelNow) {
            if ($postCleanupDeviceFault) {
                if ($hadCaughtError) {
                    throw "Prior MarcoDrop session cleanup committed, but post-cleanup device property read failed (PostCleanupDeviceReadError: $caughtException); report saved to $reportPath."
                }
                throw "Prior MarcoDrop session cleanup committed, but post-cleanup device health check failed (PostCleanupIntelHealthCheckFailed); report saved to $reportPath."
            }
            $reasonMsg = if ($null -ne $reportPriorCleanup -and (Test-HasProp $reportPriorCleanup 'RecoveryBlockReason') -and $reportPriorCleanup.RecoveryBlockReason) {
                $rCode = [string]$reportPriorCleanup.RecoveryBlockReason
                $rErr = if ((Test-HasProp $reportPriorCleanup 'Error') -and -not [string]::IsNullOrWhiteSpace([string]$reportPriorCleanup.Error)) { ": $($reportPriorCleanup.Error)" } else { '' }
                "$rCode$rErr"
            } elseif ($hadCaughtError) {
                "DevicePropertyReadError: $caughtException"
            } elseif (-not $intelNow) {
                'ExpectedIntelBindingNotConfirmed'
            } else { 'IncompleteRecovery' }
            throw "Prior MarcoDrop session recovery incomplete ($reasonMsg); report saved to $reportPath."
        }
        return
    }

    foreach ($reqName in @('PackageDirectory','CertificateFile','ExpectedCertificateSha256','ExpectedCatalogSha256','IntelBaseline','ReportFile')) {
        $val = Get-Variable -Name $reqName -ValueOnly
        if ([string]::IsNullOrWhiteSpace($val)) {
            throw "Mandatory parameter -$reqName is required."
        }
    }
    if ($ExpectedCertificateSha256 -notmatch '\A[a-fA-F0-9]{64}\z' -or $ExpectedCatalogSha256 -notmatch '\A[a-fA-F0-9]{64}\z') {
        throw 'ExpectedCertificateSha256 and ExpectedCatalogSha256 must be 64-character hex SHA-256 digests.'
    }

    $trialInf = (Get-Item -LiteralPath (Join-Path $PackageDirectory 'MarcoDropAx101Firmware.inf')).FullName
    $trialCat = (Get-Item -LiteralPath (Join-Path $PackageDirectory 'MarcoDropAx101Firmware.cat')).FullName
    $trialCert = [Security.Cryptography.X509Certificates.X509Certificate2]::new((Get-Item -LiteralPath $CertificateFile).FullName)
    $baselineFullPath = (Get-Item -LiteralPath $IntelBaseline).FullName
    $savedIntel = Get-Content -LiteralPath $baselineFullPath -Raw | ConvertFrom-Json
    $reportPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ReportFile)

    $desktopFullPath = $null
    $sendPaths = @()
    if ($DesktopSendFiles.Count -gt 0) {
        if (!$DesktopExe -or $DesktopSendFiles.Count -gt 64) { throw 'DesktopSendFiles requires a desktop executable and at most 64 files.' }
        $sendPaths = @(foreach ($file in $DesktopSendFiles) {
            if ($DailyDesktop) {
                if ($file -notmatch '^(?:[a-z]:[\\/]|\\\\[^\\]+\\[^\\]+)' -or $file -match '^\\\\[?.]\\|["<>|*?]|[\\/]$') {
                    throw '请输入完整文件路径。'
                }
                [IO.Path]::GetFullPath($file)
            } else {
                $item = Get-Item -LiteralPath $file -ErrorAction Stop
                if ($item -isnot [IO.FileInfo]) { throw "Expected a regular file for the send window: $file" }
                $item.FullName
            }
        })
    }
    if (![string]::IsNullOrWhiteSpace($DesktopExe)) {
        $desktopFullPath = (Get-Item -LiteralPath $DesktopExe -ErrorAction Stop).FullName
        $wintunBeside = Join-Path (Split-Path -LiteralPath $desktopFullPath) 'wintun.dll'
        if (!(Test-Path -LiteralPath $wintunBeside -PathType Leaf)) {
            $trialCert.Dispose()
            throw "wintun.dll is required next to MarcoDrop.exe ($wintunBeside)."
        }
    }

    $verifiedRaw = & (Join-Path $PSScriptRoot 'Verify-Package.ps1') -PackageDirectory $PackageDirectory -CertificateFile $CertificateFile -ExpectedCertificateSha256 $ExpectedCertificateSha256 -FirmwareStaging -Json
    if ($LASTEXITCODE -ne 0) { $trialCert.Dispose(); throw ($verifiedRaw -join ' ') }
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $trialCat).Hash -ne $ExpectedCatalogSha256) {
        $trialCert.Dispose()
        throw 'Catalog SHA-256 differs from ExpectedCatalogSha256.'
    }
    $packageInfo = $verifiedRaw | ConvertFrom-Json
    $driverVersion = $packageInfo.DriverVersion
    if (!('MarcoDrop.IntelHandback' -as [type])) { Add-Type -Path (Join-Path $PSScriptRoot '../Ax101Identity/IntelHandback.cs') }
    try {
        [string]$infVersion = $null
        [string]$infSection = $null
        [MarcoDrop.IntelHandback]::VerifyCandidateInf($trialInf, [ref]$infVersion, [ref]$infSection)
        if ($infVersion -cne $driverVersion -or $infSection -cne 'Firmware' -or $driverVersion -notin @('0.1.0.14', '0.1.0.15', '0.1.0.16', '0.1.0.17', '0.1.0.18', '0.1.0.19', '0.1.0.20', '0.1.0.21', '0.1.0.22', '0.1.0.23', '0.1.0.24', '0.1.0.25', '0.1.0.26', '0.1.0.27', '0.1.0.28', '0.1.0.29', '0.1.0.30', '0.1.0.31', '0.1.0.32', '0.1.0.33', '0.1.0.34', '0.1.0.35', '0.1.0.36', '0.1.0.37', '0.1.0.38', '0.1.0.39', '0.1.0.40', '0.1.0.41', '0.1.0.42', '0.1.0.43', '0.1.0.44', '0.1.0.45', '0.1.0.46', '0.1.0.47', '0.1.0.48', '0.1.0.49', '0.1.0.50', '0.1.0.51', '0.1.0.52', '0.1.0.53', '0.1.0.54', '0.1.0.55', '0.1.0.56', '0.1.0.57', '0.1.0.58', '0.1.0.59', '0.1.0.60', '0.1.0.61', '0.1.0.62', '0.1.0.63', '0.1.0.64', '0.1.0.65', '0.1.0.66', '0.1.0.67')) {
            throw "Expected Firmware-section UMDF 2.33 AWDL radio package 0.1.0.14..0.1.0.67, got version=$driverVersion (INF=$infVersion, section=$infSection)."
        }
    } catch {
        $trialCert.Dispose()
        throw
    }
    $expectedHashes = @{}
    foreach ($entry in (Get-ChildItem -LiteralPath (Split-Path -LiteralPath $trialInf) -File -ErrorAction Stop)) {
        $expectedHashes[$entry.Name] = (Get-FileHash -Algorithm SHA256 -LiteralPath $entry.FullName -ErrorAction Stop).Hash
    }

    $envState = Get-Ax101Environment
    for ($envRetry = 0; $envRetry -lt 3 -and $envState.SecureBoot -and $envState.Conflicts.Count -eq 0 -and $envState.UnidentifiedProcesses.Count -gt 0; $envRetry++) {
        Start-Sleep -Milliseconds 250
        $envState = Get-Ax101Environment
    }
    if (!$envState.SecureBoot -or $envState.Conflicts.Count -or $envState.UnidentifiedProcesses.Count) {
        $trialCert.Dispose()
        throw ("Secure Boot and an idle nekodrop environment are required (SecureBoot=$($envState.SecureBoot), Conflicts=[$($envState.Conflicts -join ', ')], UnidentifiedProcesses=[$($envState.UnidentifiedProcesses -join ', ')]).")
    }
    Initialize-ProbeStoreApi
    Initialize-RadioControlClient

    $priorCleanup = $null
    $initialProps = Read-ProbeProperties $savedIntel.InstanceId
    if (-not $RunHardwareTest -and $initialProps.Service -eq 'WUDFRd' -and $initialProps.DriverProvider -eq $ProbeProvider) {
        $preflight = [ordered]@{
            Scope = "Read-only preflight for UMDF 2.33 + AWE independent AWDL radio ($driverVersion)"
            Utc = [datetime]::UtcNow.ToString('o')
            Package = $packageInfo
            CatalogSha256 = $ExpectedCatalogSha256
            Environment = $envState
            PriorMarcoDropBinding = [ordered]@{
                PublishedInf = $initialProps.DriverInfPath
                DriverVersion = $initialProps.DriverVersion
                OriginalInf = $initialProps.OriginalInf
            }
            IntelCandidateVerified = ([MarcoDrop.IntelHandback]::SelectIntel($savedIntel.InstanceId, $savedIntel.Inf, $savedIntel.Provider, $savedIntel.Version, $savedIntel.Section, $savedIntel.Model, $false, $null) -eq 'CandidateVerified')
            HardwareBound = $false
        }
        $preflight | ConvertTo-Json -Depth 7 | Set-Content -LiteralPath $reportPath -Encoding UTF8
        $trialCert.Dispose()
        return
    }

    if ($RunHardwareTest) {
        if (!([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            $trialCert.Dispose()
            throw 'An elevated Administrator shell is required for -RunHardwareTest.'
        }
        # Resolve portable desktop instance ownership BEFORE touching NIC drivers or certificates!
        if ($desktopFullPath) {
            try { Assert-NoExistingPortableDesktop $desktopFullPath -Installed:$DailyDesktop }
            catch { $trialCert.Dispose(); throw }
        }
        try {
            $priorCleanup = Resolve-PriorDeviceSessionState -SavedIntel $savedIntel -InitialProps $initialProps `
                -ConfirmLegacyDeviceOwnership:$ConfirmLegacyDeviceOwnership -VerifiedCleanupRules $verifiedCleanupRules
            if ($null -ne $priorCleanup) {
                if ($priorCleanup.PSObject.Properties['ActiveLegacyOwner'] -and [bool]$priorCleanup.ActiveLegacyOwner) {
                    throw "Device $($savedIntel.InstanceId) is currently owned by active legacy MarcoDrop session '$($priorCleanup.PriorLedgerSession)' (PID $($priorCleanup.OwnerPid), file '$($priorCleanup.LegacyActiveFile)'). Refusing concurrent session."
                }
                if ($priorCleanup.PSObject.Properties['ManualConfirmationRequired'] -and [bool]$priorCleanup.ManualConfirmationRequired) {
                    throw "Device $($savedIntel.InstanceId) is currently bound to MarcoDrop UMDF with legacy session record(s) lacking exclusive ownership proof; manual confirmation required and could not complete recovery safely. Refusing concurrent session."
                }
                if ($priorCleanup.PSObject.Properties['UnconfirmedBoundDevice'] -and [bool]$priorCleanup.UnconfirmedBoundDevice) {
                    throw "Device $($savedIntel.InstanceId) is currently bound to MarcoDrop UMDF without a verified dead owner record; preserving current binding and could not complete recovery safely. Refusing concurrent session."
                }
                if (-not [bool]$priorCleanup.RecoveredViaLedger) {
                    throw "Prior crashed MarcoDrop session '$($priorCleanup.PriorLedgerSession)' could not complete recovery; refusing concurrent session."
                }
                $initialProps = Read-ProbeProperties $savedIntel.InstanceId
            }
        } catch {
            $trialCert.Dispose()
            throw
        }
        if (Test-CanRecoverOrphanDevice -InitialProps $initialProps -ConfirmLegacyDeviceOwnership:$ConfirmLegacyDeviceOwnership) {
            $orphanInfo = Invoke-WithDeviceLeaseMutex -InstanceId $savedIntel.InstanceId -Action {
                $inspPre = Get-DeviceOwnershipInspection -InstanceId $savedIntel.InstanceId -CurrentProps $initialProps `
                    -EnforceMachineWide -ConfirmLegacyDeviceOwnership:$ConfirmLegacyDeviceOwnership
                $matchedDeadRec = $null
                $matchedManifestPath = ''
                $matchedLedgerPath = ''
                $matchedIsLegacy = $false
                if ($inspPre.DeadCanonical.Count -gt 0) {
                    $matchedDeadRec = $inspPre.DeadCanonical[0].Record
                    $matchedLedgerPath = [string]$inspPre.DeadCanonical[0].LedgerPath
                } elseif ($inspPre.DeadLegacy.Count -gt 0) {
                    $matchedIsLegacy = $true
                    $matchedManifestPath = [string]$inspPre.DeadLegacy[0].ManifestPath
                    $matchedLedgerPath = [string]$inspPre.DeadLegacy[0].ActiveSessionPath
                    $matchedDeadRec = if ($null -ne $inspPre.DeadLegacy[0].Manifest) { $inspPre.DeadLegacy[0].Manifest } else { $inspPre.DeadLegacy[0].Record }
                }
                if ($null -eq $matchedDeadRec) {
                    return [pscustomobject]@{ Allowed = $false; Status = 'UnconfirmedBoundDevice'; Record = $null }
                }
                $finalOrphanProps = Read-ProbeProperties $savedIntel.InstanceId
                $orphanAuth = Test-FinalPreHandbackAuthority -InstanceId $savedIntel.InstanceId `
                    -ExpectedRecord $matchedDeadRec -FinalProps $finalOrphanProps `
                    -ManifestPath $matchedManifestPath -LedgerPath $matchedLedgerPath `
                    -IsLegacyRecord:$matchedIsLegacy `
                    -ConfirmLegacyDeviceOwnership:$ConfirmLegacyDeviceOwnership
                $orphanA1PreHb = Test-A1PreHandbackAuthorization -Record $matchedDeadRec -CurrentProps $finalOrphanProps `
                    -ManifestPath $matchedManifestPath -LedgerPath $matchedLedgerPath `
                    -InstanceId ([string]$savedIntel.InstanceId) -OwnerConfirmedDead $true
                $orphanAllowed = ([bool]$orphanAuth.Allowed) -and (-not $orphanA1PreHb.IsA1 -or [bool]$orphanA1PreHb.Allowed)
                $orphanStatus = if (-not $orphanAuth.Allowed) { [string]$orphanAuth.Status } elseif ($orphanA1PreHb.IsA1 -and -not $orphanA1PreHb.Allowed) { [string]$orphanA1PreHb.Reason } else { [string]$orphanAuth.Status }
                return [pscustomobject]@{
                    Allowed = $orphanAllowed
                    Status = $orphanStatus
                    Record = $matchedDeadRec
                    ManifestPath = $matchedManifestPath
                    LedgerPath = $matchedLedgerPath
                    IsLegacy = $matchedIsLegacy
                    IsA1 = [bool]$orphanA1PreHb.IsA1
                }
            }
            if (-not $orphanInfo.Allowed -or $null -eq $orphanInfo.Record) {
                $trialCert.Dispose()
                throw "Device $($savedIntel.InstanceId) cannot be unbound safely ($($orphanInfo.Status)); refusing concurrent session."
            }
            $matchedDeadRec = $orphanInfo.Record
            if (-not [bool]$orphanInfo.IsA1) { Invoke-RecoveryStopRadio -UsingMockRestore $false }
            $staleInf = $initialProps.DriverInfPath
            $preCheck = [Func[MarcoDrop.HandbackDecision]]{ return (Get-RadioRecoveryAuthorization $savedIntel $staleInf $matchedDeadRec ([bool]$ConfirmLegacyDeviceOwnership) $true $orphanInfo.ManifestPath $orphanInfo.LedgerPath ([bool]$orphanInfo.IsLegacy)) }
            [void][MarcoDrop.IntelHandback]::SelectIntelAuthorized(
                $savedIntel.InstanceId, $savedIntel.Inf, $savedIntel.Provider,
                $savedIntel.Version, $savedIntel.Section, $savedIntel.Model, $true, $preCheck)
            $preTimer = [Diagnostics.Stopwatch]::StartNew()
            $restoredPre = $false
            do {
                try {
                    $cur = Get-HandbackDevice
                    if ($cur.Owner -eq 'Intel' -and $cur.Healthy) {
                        Test-HandbackBaseline $savedIntel $cur
                        $w = Get-IntelWirelessStatus $savedIntel
                        if ($w.WlanDriverResponding) { $restoredPre = $true; break }
                    }
                } catch {}
                Start-Sleep -Milliseconds 500
            } while ($preTimer.Elapsed.TotalSeconds -lt 25)
            if (!$restoredPre) {
                $trialCert.Dispose()
                throw "Could not restore Intel Netwtw14 from prior $staleInf binding."
            }
            $expectedStalePkgId = if (Test-HasProp $matchedDeadRec 'PackageIdentity') { [string]$matchedDeadRec.PackageIdentity } else { '' }
            $removedStaleInf = $false
            if ($staleInf -match '\Aoem[0-9]+\.inf\z') {
                $stalePkgRes = Invoke-VerifiedPackageRemoval -PublishedInf $staleInf -ExpectedIdentity $expectedStalePkgId -VerifiedCleanupRules $verifiedCleanupRules
                $removedStaleInf = [bool]$stalePkgRes.RemovedNow
            }
            $priorCleanup = [ordered]@{
                RestoredFromInf = $staleInf
                RemovedStaleInf = $removedStaleInf
            }
        }
    }

    $activeIntel = Get-HandbackDevice
    if ($activeIntel.Owner -ne 'Intel' -or !$activeIntel.Healthy) {
        $trialCert.Dispose()
        throw 'Intel Netwtw14 is not active and healthy.'
    }
    Test-HandbackBaseline $savedIntel $activeIntel
    if ([MarcoDrop.IntelHandback]::SelectIntel($savedIntel.InstanceId, $savedIntel.Inf, $savedIntel.Provider, $savedIntel.Version, $savedIntel.Section, $savedIntel.Model, $false, $null) -ne 'CandidateVerified') {
        $trialCert.Dispose()
        throw 'Intel recovery candidate could not be verified.'
    }
    $wirelessBefore = Get-IntelWirelessStatus $savedIntel

    if (-not $RunHardwareTest) {
        $preflight = [ordered]@{
            Scope = "Read-only preflight for UMDF 2.33 + AWE independent AWDL radio ($driverVersion)"
            Utc = [datetime]::UtcNow.ToString('o')
            Package = $packageInfo
            CatalogSha256 = $ExpectedCatalogSha256
            Environment = $envState
            IntelBefore = $activeIntel
            WirelessBefore = $wirelessBefore
            DesktopExe = $desktopFullPath
            HardwareBound = $false
        }
        $preflight | ConvertTo-Json -Depth 7 | Set-Content -LiteralPath $reportPath -Encoding UTF8
        $trialCert.Dispose()
        return
    }

    if (!$wirelessBefore.WiredUp -or !$wirelessBefore.WlanDriverResponding) {
        $trialCert.Dispose()
        throw 'Wired Ethernet fallback and healthy WLAN response are required before binding AX101.'
    }

    $sessionId = [guid]::NewGuid().ToString('N')
    $addedCertificates = [System.Collections.Generic.List[object]]::new()
    $removedCertificates = @()
    $sessionErrors = [System.Collections.Generic.List[string]]::new()
    $recoveryErrors = [System.Collections.Generic.List[string]]::new()
    $cleanupErrors = [System.Collections.Generic.List[string]]::new()
    $timeline = [System.Collections.Generic.List[object]]::new()
    $published = $null
    $addedPackage = $false
    $removedDriverStorePackage = $false
    $packageCleanupResolved = $false
    $watchdogHandle = $null
    $watchdogRevoked = $false
    $bindAttempted = $false
    $intelRestored = $false
    $wlanTimedOut = $false
    $wirelessAfter = $null
    $intelAfter = $null
    $bindingEvidenceCheck = $null
    $bindingOwnershipConflict = $false
    $handbackAuth = $null
    $handbackNativeResult = $null
    $handbackInstallApplied = $false
    $postHandbackError = $null
    $handbackAuthorizationLog = [System.Collections.Generic.List[object]]::new()
    $preCleanupIntelConfirmed = $null
    $preCleanupHealthReason = $null
    $preCleanupWlanResponding = $null
    $readySample = $null
    $firstReadyFault = $null
    $firstReadyFaultSnapshot = $null
    $readyFailureMsg = $null
    $startIoctlResult = $null
    $startSample = $null
    $finalActiveSample = $null
    $airDiagnostics = $null
    $terminalFaultObserved = $false
    $faultSnapshot = $null
    $stopSample = $null
    $discoverySmoke = $null
    $desktopSession = $null
    $desktopProc = $null
    $zeroNekoDropThroughout = $true
    $sessionFirewallRuleName = "MarcoDrop-AX101-Session-$sessionId"
    $sessionFirewallAdded = $false
    $ioctlOutPath = [IO.Path]::ChangeExtension($reportPath, ".start-$sessionId.json")
    $receiptsPath = [IO.Path]::ChangeExtension($reportPath, ".receipts-$sessionId.jsonl")
    $eventsPath = [IO.Path]::ChangeExtension($receiptsPath, '.events.jsonl')

    try {
        if ($desktopFullPath) { Assert-NoExistingPortableDesktop $desktopFullPath -Installed:$DailyDesktop }

        # Atomically verify/recover any prior session state and register this session's generation under a single device lock.
        $leaseEntry = Enter-DeviceSessionLease -SessionId $sessionId -OwnerPid $PID `
            -SavedIntel $savedIntel -InitialProps $initialProps -HardwareId $ProbeHardwareId `
            -PublishedInf '' -AddedPackage $false -AddedCertificates @() `
            -InitialStage 'TrustAndStoreStaged' `
            -ConfirmLegacyDeviceOwnership:$ConfirmLegacyDeviceOwnership `
            -VerifiedCleanupRules $verifiedCleanupRules
        if ($null -ne $leaseEntry.PriorCleanup -and $null -eq $priorCleanup) {
            $priorCleanup = $leaseEntry.PriorCleanup
        }
        $watchdogHandle = Start-CrashSafetyWatchdog -SessionId $sessionId -OwnerPid $PID `
            -SavedIntel $savedIntel -BaselineFile $baselineFullPath -PublishedInf '' `
            -AddedPackage $false -AddedCertificates @() -InitialStage 'TrustAndStoreStaged' `
            -ExistingHandle $leaseEntry.WatchdogHandle

        Add-SessionCertificate 'Root' $trialCert $addedCertificates
        Update-SessionWatchdogStage $watchdogHandle -AddedCertificates @($addedCertificates)
        Add-SessionCertificate 'TrustedPublisher' $trialCert $addedCertificates
        Update-SessionWatchdogStage $watchdogHandle -AddedCertificates @($addedCertificates)
        if ((Get-AuthenticodeSignature -LiteralPath $trialCat).Status -ne 'Valid') {
            throw 'Catalog signature was not trusted after temporary store installation.'
        }
        $staged = Set-FirmwareStoreStage -InfPath $trialInf -ExpectedHashes $expectedHashes -WatchdogHandle $watchdogHandle
        $published = $staged.PublishedInf
        $addedPackage = [bool]$staged.Added
        Update-SessionWatchdogStage $watchdogHandle -PublishedInf $published -AddedPackage $addedPackage

        $recheck = [Func[bool]]{
            $cur = Get-HandbackDevice
            Test-HandbackBaseline $savedIntel $cur
            return ($cur.Owner -eq 'Intel' -and $cur.Healthy)
        }
        $bindAttempted = $true
        Write-Host "[1/4] 正在将 AX101 切换至 MarcoDrop UMDF 2.33 AWDL 射频驱动 ($published, $driverVersion, session=$sessionId)..." -ForegroundColor Cyan
        $boundOwnership = Invoke-BindAndPersistSessionOwnership -WatchdogHandle $watchdogHandle `
            -SavedIntel $savedIntel -PublishedInf $published -DriverVersion $driverVersion `
            -RecheckCallback $recheck

        $sw = [Diagnostics.Stopwatch]::StartNew()
        do {
            try {
                $sample = Get-MarcoUserRadioProbe
                if ($null -eq $readyFailureMsg) {
                    $readyFailureMsg = 'UMDF 2.33 did not publish ReadyForAwdlRadio within 12 seconds.'
                }
                if ($sample.State -eq 'ReadyForAwdlRadio' -and $sample.PublishedInf -eq $published) {
                    $readySample = $sample
                    break
                }
                if ($null -eq $firstReadyFault -and $null -ne $sample -and $sample.PublishedInf -eq $published -and
                    $sample.State -in @('AwdlRadioCleanupFailed', 'AwdlRadioStopFailed', 'FirmwareBootFailed', 'AwdlRadioInitFailed', 'AwdlRadioFault')) {
                    $firstReadyFault = $sample
                    $readyFailureMsg = "$($sample.State): $($sample.Reason)"
                    $firstReadyFaultSnapshot = if ($null -ne $sample.FirmwareRadio) {
                        [pscustomobject]@{
                            ProbeState = $sample.State
                            Reason = $sample.Reason
                            Stage = $sample.FirmwareStage
                            NtStatus = $sample.FirmwareNtStatus
                            Alive = $sample.FirmwareAlive
                            Radio = $sample.FirmwareRadio
                        }
                    } else { $null }
                }
            } catch {
                if ($null -eq $readyFailureMsg) {
                    $readyFailureMsg = 'UMDF 2.33 did not publish ReadyForAwdlRadio within 12 seconds.'
                }
            }
            Start-Sleep -Milliseconds 150
        } while ($sw.Elapsed.TotalSeconds -lt 12)
        if (!$readySample) { throw (($readySample = $firstReadyFault), ($terminalFaultObserved = ($null -ne $firstReadyFault)), ($faultSnapshot = $firstReadyFaultSnapshot), $readyFailureMsg)[3] }
        $bindingEvidenceCheck = Test-BoundArrivalEvidencePersisted -WatchdogHandle $watchdogHandle `
            -ExpectedPublishedInf $published -ReadySample $readySample `
            -ExpectedInstanceId ([string]$savedIntel.InstanceId)
        if (-not $bindingEvidenceCheck.Verified -and -not $bindingEvidenceCheck.HasArrivalConflict -and $bindingEvidenceCheck.PersistedRecordCount -lt 3) {
            [void](Capture-ImmediateBoundArrivalEvidence -WatchdogHandle $watchdogHandle `
                -InstanceId $savedIntel.InstanceId -PublishedInf $published `
                -MaxAttempts 2 -RetryDelayMs 50 `
                -ExpectedExistingArrivalFileTimeUtc $bindingEvidenceCheck.BoundArrivalFileTimeUtc)
            $bindingEvidenceCheck = Test-BoundArrivalEvidencePersisted -WatchdogHandle $watchdogHandle `
                -ExpectedPublishedInf $published -ReadySample $readySample `
                -ExpectedInstanceId ([string]$savedIntel.InstanceId)
        }
        if (-not $bindingEvidenceCheck.Verified) {
            $missingDesc = ($bindingEvidenceCheck.MissingItems -join ', ')
            if ($bindingEvidenceCheck.ArrivalConflict) {
                $bindingOwnershipConflict = $true
                Update-SessionWatchdogStage $watchdogHandle -LastRecoveryReason 'ConflictingCanonicalArrivalEvidence' `
                    -LastRecoveryDetail "Refused START_RADIO due to conflicting arrival evidence: persisted=$($bindingEvidenceCheck.BoundArrivalFileTimeUtc), observedReady=$($bindingEvidenceCheck.ObservedArrivalFileTimeUtc) ($missingDesc)."
                throw "Refusing START_RADIO due to ConflictingCanonicalArrivalEvidence: persisted bound arrival ($($bindingEvidenceCheck.BoundArrivalFileTimeUtc)) conflicts with stable Ready arrival ($($bindingEvidenceCheck.ObservedArrivalFileTimeUtc)) across Manifest, Ledger, and DeviceIndex ($missingDesc)."
            }
            Update-SessionWatchdogStage $watchdogHandle -LastRecoveryReason 'MissingCanonicalArrivalEvidence' `
                -LastRecoveryDetail "Refused START_RADIO before persisting 3/3 binding arrival evidence ($($bindingEvidenceCheck.PersistedRecordCount)/3): $missingDesc"
            throw "Refusing START_RADIO because verifiable bound arrival evidence was not persisted consistently across Manifest, Ledger, and DeviceIndex ($($bindingEvidenceCheck.PersistedRecordCount)/3; missing: $missingDesc)."
        }

        Write-Host "[2/4] 正在通过 SYSTEM AWE 通道启动 AX101 固件 (ALIVE v6) 与 AWDL 射频状态机..." -ForegroundColor Cyan
        Invoke-SystemStartRadioIoctl $ioctlOutPath
        if (Test-Path -LiteralPath $ioctlOutPath) {
            $startIoctlResult = Get-Content -LiteralPath $ioctlOutPath -Raw | ConvertFrom-Json
            Remove-Item -LiteralPath $ioctlOutPath -Force -ErrorAction SilentlyContinue
            if ($startIoctlResult.Ok -and $startIoctlResult.Base64) {
                $rawStart = [Convert]::FromBase64String($startIoctlResult.Base64)
                $startSample = Read-UmdfRadio $rawStart
            }
        }
        if (!$startIoctlResult -or !$startIoctlResult.Ok -or !$startSample) {
            $errMsg = if ($startIoctlResult -and $startIoctlResult.Error) { $startIoctlResult.Error } else { 'No valid MDU8/MDU9/MDUA radio sample returned.' }
            throw "START_RADIO failed: $errMsg"
        }
        if ($startSample.ProbeState -in @('FirmwareBootFailed', 'AwdlRadioInitFailed', 'AwdlRadioFault', 'AwdlRadioStopFailed')) {
            $terminalFaultObserved = $true
            $faultSnapshot = $startSample
            throw (Format-RadioFaultSummary $startSample)
        }
        if ($startSample.ProbeState -eq 'AwdlRadioConfiguring') {
            for ($w = 0; $w -lt 20 -and $startSample.ProbeState -eq 'AwdlRadioConfiguring'; $w++) {
                Start-Sleep -Milliseconds 100
                $startSample = Read-UmdfRadio ([MarcoDrop.RadioControlClient]::QueryRadio())
            }
            if (Test-IsTerminalRadioFault $startSample) {
                $terminalFaultObserved = $true
                $faultSnapshot = $startSample
                throw (Format-RadioFaultSummary $startSample)
            }
        }

        $rt0 = $startSample.Radio.Runtime
        $in0 = $startSample.Radio.Init
        Write-Host ("      -> 状态: {0} | 国家码: {1} (src={2}, bios={3}) | 信道: {4} (socialMask={5}) | 温度: {6}C | 本地MAC: {7}" -f `
            $startSample.ProbeState, $in0.CurrentMcc.Country, $in0.CurrentMcc.Source, $in0.BiosMccApplied, `
            $rt0.Channel, $rt0.AllowedSocial20, $rt0.TemperatureC, $startSample.Radio.LocalMac) -ForegroundColor Green

        if ([string]::IsNullOrWhiteSpace($desktopFullPath)) {
            Write-Host "[3/4] 正在执行 ${SmokeTestSeconds}s DiscoveryInterface 租约续期与空中 AWDL MIF 广播自检..." -ForegroundColor Cyan
            $discHandle = $null
            $renewCount = 0
            $portQueries = 0
            $maxPortBytes = 0
            try {
                $discHandle = [MarcoDrop.RadioControlClient]::OpenDiscovery()
                for ($sec = 1; $sec -le $SmokeTestSeconds; $sec++) {
                    [MarcoDrop.RadioControlClient]::RenewDiscovery($discHandle)
                    $renewCount++
                    [byte[]]$portBuf = $null
                    $pBytes = [MarcoDrop.RadioControlClient]::QueryPort($discHandle, [ref]$portBuf)
                    $portQueries++
                    if ($pBytes -gt $maxPortBytes) { $maxPortBytes = $pBytes }

                    Start-Sleep -Seconds 1
                    $liveRaw = [MarcoDrop.RadioControlClient]::QueryRadio()
                    $liveDecoded = Read-UmdfRadio $liveRaw
                    $finalActiveSample = $liveDecoded
                    $rt = $liveDecoded.Radio.Runtime
                    $timeline.Add([ordered]@{
                        Second = $sec
                        Phase = $rt.Phase
                        NtStatus = $rt.NtStatus
                        Channel = $rt.Channel
                        AllowedSocial20 = $rt.AllowedSocial20
                        TemperatureC = $rt.TemperatureC
                        DiscoverySubmitted = $rt.DiscoverySubmitted
                        DiscoveryReclaimed = $rt.DiscoveryReclaimed
                        DiscoverySuccessful = $rt.DiscoverySuccessful
                        AwdlActions = $rt.AwdlActions
                        AwdlIpv6 = $rt.AwdlIpv6
                        Packets = $rt.Packets
                        IrqRxBatches = $rt.IrqRxBatches
                        PortBound = $rt.PortBound
                        FaultPacketHdr = $liveDecoded.Radio.FaultPacketHdr
                        Diagnostics = $liveDecoded.Radio.Diagnostics
                    })
                    Write-Host ("      [{0}s/{1}s] Phase={2} Ch={3} MIF_TX={4}/{5} AWDL_RX={6} IPv6_RX={7} Packets={8} IrqBatches={9}" -f `
                        $sec, $SmokeTestSeconds, $rt.Phase, $rt.Channel, $rt.DiscoverySuccessful, $rt.DiscoverySubmitted, `
                        $rt.AwdlActions, $rt.AwdlIpv6, $rt.Packets, $rt.IrqRxBatches)
                    if (Test-IsTerminalRadioFault $liveDecoded) {
                        $terminalFaultObserved = $true
                        $faultSnapshot = $liveDecoded
                        $sessionErrors.Add((Format-RadioFaultSummary $liveDecoded))
                        break
                    }
                    $chkEnv = Get-Ax101Environment
                    if ($chkEnv.Conflicts.Count -gt 0) { $zeroNekoDropThroughout = $false }
                }
            } finally {
                if ($null -ne $discHandle) { $discHandle.Dispose() }
            }
            $discoverySmoke = [ordered]@{
                DiscoveryInterfaceOpened = $true
                RenewalsSucceeded = $renewCount
                PortQueriesSucceeded = $portQueries
                MaxPortQueryBytes = $maxPortBytes
                AbortedOnFault = $terminalFaultObserved
            }
        } else {
            if ($startSample.ProbeState -ne 'AwdlRadioListening') {
                throw "AX101 radio is in '$($startSample.ProbeState)' ($($startSample.Reason)) instead of AwdlRadioListening; aborting desktop launch."
            }
            $desktopDir = Split-Path -LiteralPath $desktopFullPath
            if (Test-Path -LiteralPath $receiptsPath) {
                Remove-Item -LiteralPath $receiptsPath -Force -ErrorAction SilentlyContinue
            }
            if (Test-Path -LiteralPath $eventsPath) {
                Remove-Item -LiteralPath $eventsPath -Force -ErrorAction SilentlyContinue
            }
            Write-Host "[3/4] 正在启动 MarcoDrop 桌面端（会话 $sessionId）..." -ForegroundColor Cyan

            $sessionFirewallAdded = $true
            & "$env:SystemRoot\System32\netsh.exe" advfirewall firewall add rule name="$sessionFirewallRuleName" dir=in action=allow program="$desktopFullPath" profile=any enable=yes 2>&1 | Out-Null
            & "$env:SystemRoot\System32\netsh.exe" advfirewall firewall add rule name="$sessionFirewallRuleName-mDNS" dir=in action=allow protocol=UDP localport=5353 profile=any enable=yes 2>&1 | Out-Null
            & "$env:SystemRoot\System32\netsh.exe" advfirewall firewall add rule name="$sessionFirewallRuleName-TCP" dir=in action=allow protocol=TCP localport=8770,8773 remoteip=localsubnet profile=any enable=yes 2>&1 | Out-Null
            & "$env:SystemRoot\System32\netsh.exe" advfirewall firewall add rule name="$sessionFirewallRuleName-ICMPv6" dir=in action=allow protocol=icmpv6 remoteip=localsubnet profile=any enable=yes 2>&1 | Out-Null

            $desktopStartedUtc = [datetime]::UtcNow
            $desktopStoppedByHost = $false
            $desktopArgs = @('--wait-ax101', '--session-id', $sessionId, '--session-receipts', $receiptsPath)
            if (!$DailyDesktop) { $desktopArgs = @('--portable') + $desktopArgs }
            if ($sendPaths.Count -gt 0) { $desktopArgs += @('--send') + $sendPaths }
            $desktopProc = Start-Process -FilePath $desktopFullPath `
                -ArgumentList (Format-Win32ArgumentArray $desktopArgs) `
                -WorkingDirectory $desktopDir -PassThru
            $lastLine = ''
            $seenEventLines = 0
            $pollIndex = 0
            while (!$desktopProc.HasExited) {
                Start-Sleep -Milliseconds 1000
                $pollIndex++
                $liveDecoded = $null
                try {
                    $liveRaw = [MarcoDrop.RadioControlClient]::QueryRadio()
                    $liveDecoded = Read-UmdfRadio $liveRaw
                } catch {
                    $sessionErrors.Add("QueryRadio error during desktop session: $($_.Exception.GetBaseException().Message)")
                    break
                }
                $finalActiveSample = $liveDecoded
                $rt = $liveDecoded.Radio.Runtime
                $faultNote = if ($rt.Phase -eq 'Fault') {
                    " NtStatus=$($rt.NtStatus) Hdr=$($liveDecoded.Radio.FaultPacketHdr -join '/')"
                } else { '' }
                $line = ("Phase={0} Ch={1} MIF_TX={2} AWDL_RX={3} IPv6_RX={4} Peer={5} PortBound={6} TCP_3WHS={7} DataTX={8}{9}" -f `
                    $rt.Phase, $rt.Channel, $rt.DiscoverySuccessful, $rt.AwdlActions, $rt.AwdlIpv6, `
                    $liveDecoded.Radio.PeerMac, $rt.PortBound, $rt.TcpHandshakes, $rt.DataReclaimed, $faultNote)
                if ($line -cne $lastLine) {
                    $lastLine = $line
                    Write-Host ("  [实时射频] " + $line) -ForegroundColor Gray
                    $timeline.Add([ordered]@{
                        Utc = [datetime]::UtcNow.ToString('o')
                        Phase = $rt.Phase
                        NtStatus = $rt.NtStatus
                        Channel = $rt.Channel
                        PeerMac = $liveDecoded.Radio.PeerMac
                        DiscoverySubmitted = $rt.DiscoverySubmitted
                        DiscoverySuccessful = $rt.DiscoverySuccessful
                        AwdlActions = $rt.AwdlActions
                        AwdlIpv6 = $rt.AwdlIpv6
                        PortBound = $rt.PortBound
                        TcpHandshakes = $rt.TcpHandshakes
                        UnicastReported = $rt.UnicastReported
                        DataSubmitted = $rt.DataSubmitted
                        DataReclaimed = $rt.DataReclaimed
                        FaultPacketHdr = $liveDecoded.Radio.FaultPacketHdr
                        Diagnostics = $liveDecoded.Radio.Diagnostics
                    })
                }
                if (Test-Path -LiteralPath $eventsPath) {
                    try {
                        $curEventLines = @(Get-Content -LiteralPath $eventsPath -Encoding UTF8 -ErrorAction SilentlyContinue)
                        while ($seenEventLines -lt $curEventLines.Count) {
                            $evJson = $curEventLines[$seenEventLines]
                            $seenEventLines++
                            if ([string]::IsNullOrWhiteSpace($evJson)) { continue }
                            $evObj = $evJson | ConvertFrom-Json -ErrorAction SilentlyContinue
                            $evDetail = if ($null -ne $evObj -and $null -ne $evObj.Payload) { [string]$evObj.Payload.Detail } else { '' }
                            if ($evDetail -like '*已回复设备发现请求（Discover）*') {
                                Write-Host '  [隔空投送] iPhone 已搜到本机 (Discover 200 OK)！请在手机上点击 MarcoDrop 发送照片或视频...' -ForegroundColor Cyan
                            } elseif ($evDetail -like '*收件请求已解析，开始请求用户确认*') {
                                Write-Host ("  [隔空投送] >>> $evDetail — 请在屏幕最前端弹出的「接收请求」窗口中点击【接收文件】！ <<<") -ForegroundColor Yellow
                            } elseif ($evDetail -like '*已同意此连接上的收件请求（Ask）*') {
                                Write-Host '  [隔空投送] 已确认接收 (Ask 200 OK)，正在高速传输数据...' -ForegroundColor Cyan
                            } elseif ($evDetail -like '上传进度：*') {
                                Write-Host ("  [高速传输] " + $evDetail) -ForegroundColor Cyan
                            } elseif ($evDetail -like '*已接收 * 个文件*') {
                                Write-Host ("  [隔空投送] >>> $evDetail！传输与校验已完成，现在可直接关闭 MarcoDrop 窗口结束测速！ <<<") -ForegroundColor Green
                            } elseif ($evDetail -like '*已收到 TCP 连接（链路对端*' -or $evDetail -like '*Wintun *TCP*' -or $evDetail -like '*未完成*') {
                                Write-Host ("  [协议跟踪] " + $evDetail) -ForegroundColor DarkCyan
                            }
                        }
                    } catch {}
                }
                if (Test-IsTerminalRadioFault $liveDecoded) {
                    $terminalFaultObserved = $true
                    $faultSnapshot = $liveDecoded
                    $faultMsg = Format-RadioFaultSummary $liveDecoded
                    Write-Host ("  [射频终止故障] $faultMsg -> 立即结束本轮联调并恢复 Intel 网卡！") -ForegroundColor Red
                    $sessionErrors.Add($faultMsg)
                    break
                }
                if (($pollIndex % 4) -eq 0) {
                    $chkEnv = Get-Ax101Environment
                    if ($chkEnv.Conflicts.Count -gt 0) { $zeroNekoDropThroughout = $false }
                }
            }

            if ($null -ne $desktopProc -and !$desktopProc.HasExited) {
                $desktopStoppedByHost = $true
                try {
                    [void]$desktopProc.CloseMainWindow()
                    if (!$desktopProc.WaitForExit(3000)) {
                        $desktopProc.Kill()
                        [void]$desktopProc.WaitForExit(2000)
                    }
                } catch {}
            }
            if ($null -ne $desktopProc -and $desktopProc.HasExited) {
                Evaluate-DesktopProcessExit -ExitCode $desktopProc.ExitCode -StoppedByHost $desktopStoppedByHost -SessionErrors $sessionErrors
            }

            $receivedArtifacts = @(Read-SessionCommittedFiles -ReceiptsPath $receiptsPath -SessionId $sessionId)
            $protocolEvents = @(Read-SessionProtocolEvents -EventsPath $eventsPath -SessionId $sessionId)
            Remove-Item -LiteralPath $receiptsPath -Force -ErrorAction SilentlyContinue
            Remove-Item -LiteralPath $eventsPath -Force -ErrorAction SilentlyContinue
            $desktopSession = [ordered]@{
                SessionId = $sessionId
                DesktopExe = $desktopFullPath
                StartedUtc = $desktopStartedUtc.ToString('o')
                EndedUtc = [datetime]::UtcNow.ToString('o')
                ExitCode = if ($desktopProc.HasExited) { $desktopProc.ExitCode } else { $null }
                AbortedOnFault = $terminalFaultObserved
                ProtocolEvents = $protocolEvents
                ReceivedFiles = $receivedArtifacts
            }
        }
    } catch {
        $sessionErrors.Add($_.Exception.GetBaseException().Message)
    } finally {
        if ($sessionFirewallAdded) {
            & "$env:SystemRoot\System32\netsh.exe" advfirewall firewall delete rule name="$sessionFirewallRuleName" 2>&1 | Out-Null
            & "$env:SystemRoot\System32\netsh.exe" advfirewall firewall delete rule name="$sessionFirewallRuleName-mDNS" 2>&1 | Out-Null
            & "$env:SystemRoot\System32\netsh.exe" advfirewall firewall delete rule name="$sessionFirewallRuleName-TCP" 2>&1 | Out-Null
            & "$env:SystemRoot\System32\netsh.exe" advfirewall firewall delete rule name="$sessionFirewallRuleName-ICMPv6" 2>&1 | Out-Null
        }
        if ($null -ne $desktopProc -and !$desktopProc.HasExited) {
            try {
                [void]$desktopProc.CloseMainWindow()
                if (!$desktopProc.WaitForExit(3000)) { $desktopProc.Kill() }
            } catch {}
        }
        Remove-Item -LiteralPath $receiptsPath -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $eventsPath -Force -ErrorAction SilentlyContinue
        if ($bindAttempted) {
            $handbackNativeResult = $null
            $handbackInstallApplied = $false
            $postHandbackError = $null
            $handbackAuthorizationLog = [System.Collections.Generic.List[object]]::new()
            $handbackAuth = Test-ActiveSessionHandbackOwnership -WatchdogHandle $watchdogHandle `
                -SavedIntel $savedIntel -PublishedInf $published `
                -HadBindingOwnershipConflict $bindingOwnershipConflict
            if ($handbackAuth.AlreadyIntel) {
                $handbackNativeResult = 'AlreadyIntelBeforeHandback'
                $handbackInstallApplied = $false
                $intelRestored = $true
            } elseif (-not $handbackAuth.Allowed) {
                $handbackNativeResult = 'SkippedBeforeStop'
                $handbackInstallApplied = $false
                $recoveryErrors.Add("Skipping STOP_RADIO and Intel handback because bound device ownership could not be confirmed ($($handbackAuth.Reason)): $($handbackAuth.Detail)")
                try {
                    Update-SessionWatchdogStage $watchdogHandle -LastRecoveryReason ([string]$handbackAuth.Reason) -LastRecoveryDetail ([string]$handbackAuth.Detail)
                } catch {
                    $cleanupErrors.Add("Failed to persist handback skip state: $($_.Exception.GetBaseException().Message)")
                }
            } else {
                Write-Host "[4/4] 正在停止 AX101 AWDL 射频、释放 AWE 物理页并恢复原厂 Intel Netwtw14 Wi-Fi..." -ForegroundColor Cyan
                try {
                    $rawAirDiag = [MarcoDrop.RadioControlClient]::QueryAirDiag()
                    if ($null -ne $rawAirDiag) { $airDiagnostics = ConvertFrom-UmdfAirDiagLog $rawAirDiag }
                } catch {}
                try {
                    $rawStop = [MarcoDrop.RadioControlClient]::StopRadio()
                    if ($null -ne $rawStop) { $stopSample = Read-UmdfRadio $rawStop }
                } catch {
                    $cleanupErrors.Add("StopRadio error: $($_.Exception.GetBaseException().Message)")
                    try {
                        $fallbackProbe = Get-MarcoUserRadioProbe
                        if ($null -ne $fallbackProbe -and $null -ne $fallbackProbe.FirmwareRadio) {
                            $stopSample = [pscustomobject]@{
                                ProbeState = $fallbackProbe.State
                                Reason = $fallbackProbe.Reason
                                Stage = $fallbackProbe.FirmwareStage
                                NtStatus = $fallbackProbe.FirmwareNtStatus
                                Alive = $fallbackProbe.FirmwareAlive
                                Radio = $fallbackProbe.FirmwareRadio
                            }
                        }
                    } catch {}
                }
                $nativeHandbackCompleted = $false
                try {
                    $restoreOwnRec = $handbackAuth.OwnershipRecord
                    $restoreManPath = if ($null -ne $watchdogHandle) { [string]$watchdogHandle.ManifestPath } else { '' }
                    $restoreLedPath = if ($null -ne $watchdogHandle) { [string]$watchdogHandle.ActiveOwnerPath } else { '' }
                    $restoreAuthorize = [Func[MarcoDrop.HandbackDecision]]{
                        $dec = Get-RadioRecoveryAuthorization $savedIntel $published $restoreOwnRec $false $true $restoreManPath $restoreLedPath $false $true $PID
                        $obs = $script:LastRadioRecoveryObservation
                        $handbackAuthorizationLog.Add([ordered]@{
                            CallIndex = $handbackAuthorizationLog.Count + 1
                            ObservedService = if ($null -ne $obs) { $obs.ObservedService } else { $null }
                            ObservedInf = if ($null -ne $obs) { $obs.ObservedInf } else { $null }
                            ObservedProblemCode = if ($null -ne $obs) { $obs.ObservedProblemCode } else { $null }
                            ObservedDevNodeStatus = if ($null -ne $obs) { $obs.ObservedDevNodeStatus } else { $null }
                            ObservedHealthy = if ($null -ne $obs) { [bool]$obs.ObservedHealthy } else { $false }
                            ObservedArrivalFileTimeUtc = if ($null -ne $obs) { $obs.ObservedArrivalFileTimeUtc } else { $null }
                            AuthorizationKind = [string]$dec.Kind
                            AuthorizedArrivalFileTimeUtc = [int64]$dec.AuthorizedArrivalFileTimeUtc
                            Reason = [string]$dec.Reason
                        })
                        return $dec
                    }
                    $handbackNativeResult = [MarcoDrop.IntelHandback]::SelectIntelAfterProbeAuthorized(
                        $savedIntel.InstanceId, $savedIntel.Inf, $savedIntel.Provider,
                        $savedIntel.Version, $savedIntel.Section, $savedIntel.Model,
                        $published, $restoreAuthorize)
                    $nativeHandbackCompleted = $true
                    $handbackInstallApplied = ($handbackNativeResult -in @('InstalledPendingVerification', 'RebootRequired'))
                } catch {
                    $hbErrMsg = $_.Exception.GetBaseException().Message
                    $handbackNativeResult = 'AbortedWithoutInstall'
                    $handbackInstallApplied = $false
                    $recoveryErrors.Add("Handback error (driver installation not applied): $hbErrMsg")
                    try {
                        Update-SessionWatchdogStage $watchdogHandle -LastRecoveryReason 'HandbackInstallRefused' -LastRecoveryDetail $hbErrMsg
                    } catch {
                        $cleanupErrors.Add("Failed to persist handback refusal state: $($_.Exception.GetBaseException().Message)")
                    }
                } finally {
                    try { [MarcoDrop.IntelHandback]::FinishIdentityTrial($savedIntel.InstanceId, $published) } catch {}
                }
                if ($nativeHandbackCompleted) {
                    $postHandbackStage = 'PostInstallIntelVerification'
                    try {
                        $restoreTimer = [Diagnostics.Stopwatch]::StartNew()
                        do {
                            try {
                                $cur = Get-HandbackDevice
                                if ($cur.Owner -eq 'Intel' -and $cur.Healthy) {
                                    Test-HandbackBaseline $savedIntel $cur
                                    $intelAfter = $cur
                                    $intelRestored = $true
                                    break
                                }
                            } catch {}
                            Start-Sleep -Milliseconds 500
                        } while ($restoreTimer.Elapsed.TotalSeconds -lt 25)
                        if ($intelRestored) {
                            $postHandbackStage = 'PersistIntelRestoredStage'
                            try {
                                Update-SessionWatchdogStage $watchdogHandle -Stage 'IntelRestoredPendingCleanup'
                            } catch {
                                $stageErrMsg = $_.Exception.GetBaseException().Message
                                $postHandbackError = [ordered]@{
                                    Stage = 'PersistIntelRestoredStage'
                                    Error = $stageErrMsg
                                }
                                $cleanupErrors.Add("Post-handback state persistence error at PersistIntelRestoredStage after native '$handbackNativeResult' (installApplied=$handbackInstallApplied): $stageErrMsg")
                            }
                            $postHandbackStage = 'PostInstallWlanVerification'
                            $wlanTimer = [Diagnostics.Stopwatch]::StartNew()
                            do {
                                try {
                                    $wirelessAfter = Get-IntelWirelessStatus $savedIntel
                                    if ($wirelessAfter.WlanDriverResponding) { break }
                                } catch {}
                                Start-Sleep -Milliseconds 500
                            } while ($wlanTimer.Elapsed.TotalSeconds -lt 20)
                            if (-not ($wirelessAfter -and $wirelessAfter.WlanDriverResponding)) {
                                $wlanTimedOut = $true
                            }
                        }
                    } catch {
                        $postErrMsg = $_.Exception.GetBaseException().Message
                        $postHandbackError = [ordered]@{
                            Stage = $postHandbackStage
                            Error = $postErrMsg
                        }
                        $cleanupErrors.Add("Post-handback error at $($postHandbackStage) after native '$handbackNativeResult' (installApplied=$handbackInstallApplied): $postErrMsg")
                    }
                }
            }
        }
        $preCleanupIntelConfirmed = $false
        $preCleanupDeviceProps = $null
        $preCleanupHealthReason = 'NotApplicableNeverBound'
        $preCleanupWlanResponding = [bool]($wirelessAfter -and $wirelessAfter.WlanDriverResponding)
        if (-not $bindAttempted) {
            $preCleanupIntelConfirmed = $true
        } else {
            try {
                $preCleanupDeviceProps = Read-ProbeProperties ([string]$savedIntel.InstanceId)
                if (Test-MatchesExpectedIntelBinding -Props $preCleanupDeviceProps -SavedIntel $savedIntel) {
                    $preCleanupIntelConfirmed = $true
                    $preCleanupHealthReason = 'VerifiedFreshIntelBinding'
                } else {
                    $intelRestored = $false
                    $preCleanupHealthReason = 'PreCleanupIntelHealthCheckFailed'
                    $pcNow = if ($null -ne $preCleanupDeviceProps -and (Test-HasProp $preCleanupDeviceProps 'ProblemCode')) { $preCleanupDeviceProps.ProblemCode } else { 'missing' }
                    $dsNow = if ($null -ne $preCleanupDeviceProps -and (Test-HasProp $preCleanupDeviceProps 'DevNodeStatus')) { $preCleanupDeviceProps.DevNodeStatus } else { 'missing' }
                    $svcNow = if ($null -ne $preCleanupDeviceProps -and (Test-HasProp $preCleanupDeviceProps 'Service')) { [string]$preCleanupDeviceProps.Service } else { 'missing' }
                    $cleanupErrors.Add("Pre-cleanup Intel health re-verification failed before committing cleanup (Service=$svcNow, ProblemCode=$pcNow, DevNodeStatus=$dsNow, WlanResponding=$preCleanupWlanResponding); retaining package, certificates, and watchdog for safe retry.")
                    try {
                        Update-SessionWatchdogStage $watchdogHandle -LastRecoveryReason 'ExpectedIntelBindingNotConfirmed' -LastRecoveryDetail "Pre-cleanup re-read failed (Service=$svcNow, ProblemCode=$pcNow, DevNodeStatus=$dsNow, WlanResponding=$preCleanupWlanResponding)."
                    } catch {}
                }
            } catch {
                $intelRestored = $false
                $preCleanupHealthReason = 'PreCleanupDeviceReadError'
                $readErrMsg = $_.Exception.GetBaseException().Message
                $cleanupErrors.Add("Pre-cleanup device property read error ($readErrMsg); retaining package, certificates, and watchdog for safe retry.")
                try {
                    Update-SessionWatchdogStage $watchdogHandle -LastRecoveryReason 'PreCleanupDeviceReadError' -LastRecoveryDetail $readErrMsg
                } catch {}
            }
        }
        $canCommitSessionCleanup = (-not $bindAttempted) -or ($preCleanupIntelConfirmed -and $recoveryErrors.Count -eq 0 -and $null -eq $postHandbackError)
        if ($published -and $addedPackage -and $canCommitSessionCleanup) {
            $packageCleanupResolved = $false
            try {
                $trustedPre = Get-TrustedWatchdogGenerationState $watchdogHandle
                if ($null -ne $trustedPre -and [bool]$trustedPre.IdentityConflict) {
                    $cleanupErrors.Add("DriverStore cleanup refused for ${published}: conflicting PackageIdentity across session records.")
                    Update-SessionWatchdogStage $watchdogHandle -LastRecoveryReason 'Unconfirmed' -LastRecoveryDetail 'Conflicting PackageIdentity across session records.'
                } else {
                    $expectedFinallyId = if ($null -ne $trustedPre -and -not [string]::IsNullOrWhiteSpace([string]$trustedPre.PackageIdentity)) {
                        [string]$trustedPre.PackageIdentity
                    } else { '' }
                    $rmRes = Invoke-VerifiedPackageRemoval -PublishedInf $published -ExpectedIdentity $expectedFinallyId
                    if ($rmRes.Cleaned) {
                        $removedDriverStorePackage = [bool]$rmRes.RemovedNow
                        $packageCleanupResolved = $true
                        Update-SessionWatchdogStage $watchdogHandle -PackageCleaned $true
                    } else {
                        $cleanupErrors.Add("DriverStore cleanup could not verify package identity for ${published} ($($rmRes.Disposition)): $($rmRes.Error)")
                        Update-SessionWatchdogStage $watchdogHandle -LastRecoveryReason ([string]$rmRes.Disposition) -LastRecoveryDetail ([string]$rmRes.Error)
                    }
                }
            } catch {
                $cleanupErrors.Add("DriverStore cleanup error: $($_.Exception.GetBaseException().Message)")
            }
        } else {
            $packageCleanupResolved = $false
        }
        $manifestPkgPending = $false
        $manifestCertPending = $false
        if ($null -ne $watchdogHandle) {
            try {
                $trustedMid = Get-TrustedWatchdogGenerationState $watchdogHandle
                if ($null -ne $trustedMid) {
                    $manifestPkgPending = [bool]$trustedMid.PackagePending
                    if ($manifestPkgPending) {
                        $addedPackage = $true
                        if ([string]::IsNullOrWhiteSpace($published) -and -not [string]::IsNullOrWhiteSpace([string]$trustedMid.PublishedInf)) {
                            $published = [string]$trustedMid.PublishedInf
                        }
                        if ([bool]$trustedMid.IdentityConflict) {
                            $cleanupErrors.Add("DriverStore cleanup refused for ${published}: conflicting PackageIdentity across session records.")
                        } elseif ($canCommitSessionCleanup -and -not $packageCleanupResolved -and $cleanupErrors.Count -eq 0 -and $published -match '\Aoem[0-9]+\.inf\z') {
                            try {
                                $retryRes = Invoke-VerifiedPackageRemoval -PublishedInf $published -ExpectedIdentity ([string]$trustedMid.PackageIdentity)
                                if ($retryRes.Cleaned) {
                                    $removedDriverStorePackage = [bool]$retryRes.RemovedNow
                                    $packageCleanupResolved = $true
                                    $manifestPkgPending = $false
                                    Update-SessionWatchdogStage $watchdogHandle -PackageCleaned $true
                                } else {
                                    $cleanupErrors.Add("DriverStore cleanup could not verify package identity for ${published} ($($retryRes.Disposition)): $($retryRes.Error)")
                                    Update-SessionWatchdogStage $watchdogHandle -LastRecoveryReason ([string]$retryRes.Disposition) -LastRecoveryDetail ([string]$retryRes.Error)
                                }
                            } catch {
                                $cleanupErrors.Add("DriverStore cleanup error for ${published}: $($_.Exception.GetBaseException().Message)")
                            }
                        } elseif ($bindAttempted -and -not $canCommitSessionCleanup) {
                            $pendingPkgCause = if ($null -ne $postHandbackError) { "post-handback error at $($postHandbackError.Stage)" } else { 'current healthy Intel binding was not confirmed' }
                            $cleanupErrors.Add("DriverStore package $published remains pending cleanup because $pendingPkgCause.")
                        }
                    }
                } elseif ($watchdogHandle.ManifestPath -and (Test-Path -LiteralPath $watchdogHandle.ManifestPath)) {
                    $manifestPkgPending = $true
                }
            } catch {
                $cleanupErrors.Add("Watchdog manifest inspection error: $($_.Exception.GetBaseException().Message)")
                $manifestPkgPending = $true
            }
        }
        if ($canCommitSessionCleanup) {
            try {
                $removedCertificates = @(Remove-SessionCertificates -AddedEntries $addedCertificates)
                Update-SessionWatchdogStage $watchdogHandle -CertificatesCleaned $true
            } catch {
                $cleanupErrors.Add("Certificate cleanup error: $($_.Exception.GetBaseException().Message)")
            }
        } elseif (@($addedCertificates).Count -gt 0) {
            $manifestCertPending = $true
            $pendingCertCause = if ($null -ne $postHandbackError) { "post-handback error at $($postHandbackError.Stage)" } else { 'current healthy Intel binding was not confirmed' }
            $cleanupErrors.Add("Session certificates remain pending cleanup because $pendingCertCause.")
        }
        if ($null -ne $watchdogHandle) {
            try {
                $trustedPost = Get-TrustedWatchdogGenerationState $watchdogHandle
                if ($null -ne $trustedPost) {
                    $manifestPkgPending = [bool]$trustedPost.PackagePending
                    $manifestCertPending = [bool]$trustedPost.CertificatesPending
                }
            } catch {
                $manifestPkgPending = $true
            }
        }
        $canRevokeWatchdog = ($canCommitSessionCleanup -and
            (-not $addedPackage -or $packageCleanupResolved) -and
            (-not $manifestPkgPending) -and
            (-not $manifestCertPending) -and
            $cleanupErrors.Count -eq 0)
        if ($null -ne $watchdogHandle -and $canRevokeWatchdog) {
            $watchdogRevoked = Stop-CrashSafetyWatchdog $watchdogHandle
        }
        $trialCert.Dispose()
    }

    $accounting = Evaluate-StopAndRecoveryAccounting -StopSample $stopSample -IntelRestored $intelRestored `
        -WirelessAfter $wirelessAfter -WlanWaitTimedOut $wlanTimedOut `
        -RecoveryErrors $recoveryErrors -CleanupErrors $cleanupErrors -SessionBound $bindAttempted

    $allErrors = @($sessionErrors) + @($recoveryErrors) + @($cleanupErrors)
    $report = [ordered]@{
        Scope = if ($desktopFullPath) { "Physical AX101 UMDF 2.33 + AWE live AirDrop desktop session ($driverVersion)" } else { "Physical AX101 UMDF 2.33 + AWE AWDL radio smoke test ($driverVersion)" }
        TxRegulatoryPolicy = if ($driverVersion -in @('0.1.0.60', '0.1.0.61', '0.1.0.62', '0.1.0.63', '0.1.0.64', '0.1.0.65', '0.1.0.66', '0.1.0.67')) { 'FirmwareLarAuto' } elseif ($driverVersion -in @('0.1.0.51', '0.1.0.52', '0.1.0.53', '0.1.0.54', '0.1.0.55', '0.1.0.56', '0.1.0.57', '0.1.0.58', '0.1.0.59')) { 'FirmwareLarCh6' } else { 'VerifiedDomain' }
        SessionId = $sessionId
        Utc = [datetime]::UtcNow.ToString('o')
        Package = $packageInfo
        CatalogSha256 = $ExpectedCatalogSha256
        PriorBindingCleanup = $priorCleanup
        EnvironmentBefore = $envState
        ZeroNekoDropVerifiedThroughout = $zeroNekoDropThroughout
        WirelessBefore = $wirelessBefore
        ReadyObservation = $readySample
        TransientReadinessFault = if ($null -ne $readySample -and $readySample.State -eq 'ReadyForAwdlRadio') { $firstReadyFault } else { $null }
        BindingEvidenceVerification = $bindingEvidenceCheck
        HandbackOwnershipVerification = $handbackAuth
        StartIoctlCompleted = if ($startIoctlResult) { [bool]$startIoctlResult.Ok } else { $false }
        StartSample = $startSample
        DiscoverySmoke = $discoverySmoke
        DesktopSession = $desktopSession
        Timeline = $timeline.ToArray()
        AirDiagnostics = $airDiagnostics
        FinalActiveSample = $finalActiveSample
        StopSample = $stopSample
        SessionResult = [ordered]@{
            Succeeded = ($sessionErrors.Count -eq 0)
            TerminalFaultObserved = $terminalFaultObserved
            FaultDiagnostics = if ($faultSnapshot -and $faultSnapshot.Radio) { $faultSnapshot.Radio.Diagnostics } else { $null }
            FaultPacketHdr = if ($faultSnapshot -and $faultSnapshot.Radio) { $faultSnapshot.Radio.FaultPacketHdr } else { $null }
            Errors = $sessionErrors.ToArray()
        }
        WlanRecovery = [ordered]@{
            Succeeded = ($recoveryErrors.Count -eq 0 -and $null -eq $postHandbackError -and $intelRestored -and $null -ne $wirelessAfter -and [bool]$wirelessAfter.WlanDriverResponding)
            IntelBindingRestored = $intelRestored
            NativeHandbackOutcome = $handbackNativeResult
            HandbackInstallApplied = [bool]$handbackInstallApplied
            PostHandbackError = $postHandbackError
            HandbackAuthorizationTrace = if ($null -ne $handbackAuthorizationLog) { $handbackAuthorizationLog.ToArray() } else { @() }
            WlanDriverResponding = [bool]($wirelessAfter -and $wirelessAfter.WlanDriverResponding)
            WlanResponseTimedOut = $wlanTimedOut
            IntelAfter = $intelAfter
            WirelessAfter = $wirelessAfter
            Errors = $recoveryErrors.ToArray()
        }
        CleanupResult = [ordered]@{
            Succeeded = ($cleanupErrors.Count -eq 0)
            CleanupState = $accounting.CleanupState
            RadioStoppedCleanly = $accounting.RadioStoppedCleanly
            MappedAwePages = $accounting.MappedAwePages
            UnreleasedAwePages = $accounting.UnreleasedAwePages
            UnreleasedAwePagesSaturated = $accounting.UnreleasedAwePagesSaturated
            StopCleanupStatus = $accounting.StopCleanupStatus
            OriginalProbeState = $accounting.OriginalProbeState
            OriginalStage = $accounting.OriginalStage
            OriginalNtStatus = $accounting.OriginalNtStatus
            WatchdogRevoked = $watchdogRevoked
            PreCleanupIntelHealthConfirmed = $preCleanupIntelConfirmed
            PreCleanupHealthReason = $preCleanupHealthReason
            PreCleanupWlanDriverResponding = $preCleanupWlanResponding
            AddedDriverStoreRemoved = if ($addedPackage) { $removedDriverStorePackage } else { $null }
            RemovedAddedCertificates = $removedCertificates
            Errors = $cleanupErrors.ToArray()
        }
        IntelRestoration = $intelAfter
        WirelessAfter = $wirelessAfter
        Errors = $allErrors
    }
    $report | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $reportPath -Encoding UTF8
    if ($intelRestored -and $wirelessAfter -and $wirelessAfter.WlanDriverResponding) {
        Write-Host "      -> 原厂 Intel Netwtw14 ($($intelAfter.Version)) 已完整恢复并正常响应！报告已保存至: $reportPath" -ForegroundColor Green
    }
    if ($allErrors.Count -gt 0) {
        throw ("Session completed with errors (report saved to $reportPath): " + ($allErrors -join ' | '))
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    Invoke-MarcoAwdlRadioSessionMain
}
