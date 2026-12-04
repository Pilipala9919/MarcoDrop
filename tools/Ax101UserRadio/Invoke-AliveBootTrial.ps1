# SPDX-License-Identifier: GPL-3.0-only
# Preflight or execute a single UMDF 2.33 + AWE independent ALIVE boot trial
# on the physical AX101 and restore the original Intel Netwtw14 binding.
# Omit -RunHardwareTest for read-only preflight verification.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PackageDirectory,
    [Parameter(Mandatory)][string]$CertificateFile,
    [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$ExpectedCertificateSha256,
    [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$ExpectedCatalogSha256,
    [Parameter(Mandatory)][string]$IntelBaseline,
    [Parameter(Mandatory)][string]$ReportFile,
    [switch]$RunHardwareTest
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../Ax101Identity/IntelHandback.ps1')
. (Join-Path $PSScriptRoot 'ProbePackageStore.ps1')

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

function Set-TrialTrust([string]$StoreName, [bool]$Add, [Security.Cryptography.X509Certificates.X509Certificate2]$Cert, $AddedList) {
    $store = [Security.Cryptography.X509Certificates.X509Store]::new($StoreName, 'LocalMachine')
    try {
        $store.Open([Security.Cryptography.X509Certificates.OpenFlags]'ReadWrite, OpenExistingOnly')
        $matches = @($store.Certificates.Find('FindByThumbprint', $Cert.Thumbprint, $false))
        if ($Add -and !$matches.Count) {
            $store.Add($Cert)
            if ($null -ne $AddedList -and $AddedList -notcontains $StoreName) {
                [void]$AddedList.Add($StoreName)
            }
        } elseif (!$Add -and $matches.Count) {
            foreach ($m in $matches) { $store.Remove($m) }
        }
    } finally { $store.Close() }
}

function Remove-StaleDevCertificates([string]$KeepThumbprint) {
    $removed = @()
    foreach ($storeName in @('TrustedPublisher', 'Root')) {
        $store = [Security.Cryptography.X509Certificates.X509Store]::new($storeName, 'LocalMachine')
        try {
            $store.Open([Security.Cryptography.X509Certificates.OpenFlags]'ReadWrite, OpenExistingOnly')
            foreach ($cert in @($store.Certificates)) {
                if ($cert.Subject -eq 'CN=MarcoDrop AX101 UMDF development' -and $cert.Thumbprint -ne $KeepThumbprint) {
                    $store.Remove($cert)
                    $removed += "$storeName`:$($cert.Thumbprint)"
                }
            }
        } finally { $store.Close() }
    }
    return $removed
}

function Test-AliveRecoveryContext([pscustomobject]$Saved, [string]$PublishedProbeInf) {
    $fp = Get-HandbackFingerprint $Saved.Inf
    foreach ($field in 'OriginalInf','InfSha256','Catalog','CatalogSha256','Certificate') {
        if ($fp.$field -ne $Saved.$field) { return $false }
    }
    $nodes = @(Get-PnpDevice -PresentOnly -InstanceId ($ProbeHardwareId + '\*') -ErrorAction Stop)
    if ($nodes.Count -ne 1 -or $nodes[0].InstanceId -ne $Saved.InstanceId) { return $false }
    $p = Read-ProbeProperties $Saved.InstanceId
    if (@($p.HardwareIds) -notcontains $ProbeHardwareId) { return $false }
    if ($p.DriverInfPath -and $p.DriverInfPath -notin @($Saved.Inf, $PublishedProbeInf)) { return $false }
    if ($p.Service -and $p.Service -notin @($Saved.Service, 'WUDFRd')) { return $false }
    if ($p.DriverProvider -and $p.DriverProvider -notin @($Saved.Provider, $ProbeProvider)) { return $false }
    return $true
}

function Set-FirmwareStoreStage([string]$InfPath, [hashtable]$ExpectedHashes) {
    Initialize-ProbeStoreApi
    [bool]$added = $false
    $destination = [MarcoDrop.ProbeStoreApi]::Stage($InfPath, [ref]$added)
    $name = [IO.Path]::GetFileName($destination)
    if ($name -notmatch '\Aoem[0-9]+\.inf\z') { throw "SetupAPI returned an unexpected OEM INF name: $destination" }
    $store = [MarcoDrop.ProbeStoreApi]::StoreLocation($name)
    if ([IO.Path]::GetFileName($store) -ne 'MarcoDropAx101Firmware.inf') {
        throw "Driver store location does not match MarcoDropAx101Firmware.inf: $store"
    }
    $storeDir = [IO.Path]::GetDirectoryName($store)
    foreach ($fileName in $ExpectedHashes.Keys) {
        $candidate = Join-Path $storeDir $fileName
        if (!(Test-Path -LiteralPath $candidate -PathType Leaf -ErrorAction Stop) -or
            (Get-FileHash -Algorithm SHA256 -LiteralPath $candidate -ErrorAction Stop).Hash -ne $ExpectedHashes[$fileName]) {
            throw "Driver store file $fileName did not match the verified package hash."
        }
    }
    [pscustomobject]@{ PublishedInf = $name; Added = $added }
}

function Invoke-SystemAliveIoctl([string]$ResultPath) {
    $taskName = 'MarcoDrop-AX101-AliveBoot-' + [guid]::NewGuid().ToString('N')
    $helperPath = [IO.Path]::ChangeExtension($ResultPath, '.trigger.ps1')
    $helperCode = @'
param([string]$OutFile)
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @"
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class MarcoBootTrigger {
    private static Guid InterfaceGuid = new Guid("7c8a6641-6b44-4a37-9a4e-52f8c94f1010");
    private const uint IOCTL_MARCODROP_AX101_BOOT_ALIVE = 0x0022A040;
    private const uint SECURITY_SQOS_IMPERSONATION = 0x00120000;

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

    private static void EnableLockMemoryPrivilege() {
        SafeFileHandle tok;
        if (!OpenProcessToken(GetCurrentProcess(), 0x28u, out tok))
            throw new Win32Exception(Marshal.GetLastWin32Error(), "OpenProcessToken failed.");
        using (tok) {
            LUID luid;
            if (!LookupPrivilegeValueW(null, "SeLockMemoryPrivilege", out luid))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "LookupPrivilegeValueW failed.");
            TOKEN_PRIVILEGES tp = new TOKEN_PRIVILEGES { PrivilegeCount = 1, Luid = luid, Attributes = 2u };
            if (!AdjustTokenPrivileges(tok, false, ref tp, (uint)Marshal.SizeOf(typeof(TOKEN_PRIVILEGES)), IntPtr.Zero, IntPtr.Zero))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "AdjustTokenPrivileges failed.");
            int err = Marshal.GetLastWin32Error();
            if (err != 0) throw new Win32Exception(err, "SeLockMemoryPrivilege not assigned to SYSTEM token.");
        }
    }

    public static byte[] Trigger() {
        EnableLockMemoryPrivilege();
        uint len = 0;
        if (CM_Get_Device_Interface_List_SizeW(out len, ref InterfaceGuid, null, 0) != 0 || len < 2)
            throw new InvalidOperationException("Boot device interface is not present.");
        char[] chars = new char[len];
        if (CM_Get_Device_Interface_ListW(ref InterfaceGuid, null, chars, len, 0) != 0)
            throw new InvalidOperationException("Cannot query boot device interface.");
        string symbolicLink = new string(chars).Split(new[] { '\0' }, StringSplitOptions.RemoveEmptyEntries)[0];
        using (SafeFileHandle handle = CreateFileW(symbolicLink, 0x40000000u, 0, IntPtr.Zero, 3, SECURITY_SQOS_IMPERSONATION, IntPtr.Zero)) {
            if (handle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateFileW failed.");
            byte[] output = new byte[72];
            uint returned = 0;
            if (!DeviceIoControl(handle, IOCTL_MARCODROP_AX101_BOOT_ALIVE, IntPtr.Zero, 0, output, (uint)output.Length, out returned, IntPtr.Zero))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "DeviceIoControl failed.");
            return output;
        }
    }
}
"@
try {
    $bytes = [MarcoBootTrigger]::Trigger()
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
            while (-not (Test-Path -LiteralPath $ResultPath) -and $sw.Elapsed.TotalSeconds -lt 30) {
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

$trialInf = (Get-Item -LiteralPath (Join-Path $PackageDirectory 'MarcoDropAx101Firmware.inf')).FullName
$trialCat = (Get-Item -LiteralPath (Join-Path $PackageDirectory 'MarcoDropAx101Firmware.cat')).FullName
$trialCert = [Security.Cryptography.X509Certificates.X509Certificate2]::new((Get-Item -LiteralPath $CertificateFile).FullName)
$savedIntel = Get-Content -LiteralPath $IntelBaseline -Raw | ConvertFrom-Json
$reportPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ReportFile)

$verifiedRaw = & (Join-Path $PSScriptRoot 'Verify-Package.ps1') -PackageDirectory $PackageDirectory -CertificateFile $CertificateFile -ExpectedCertificateSha256 $ExpectedCertificateSha256 -FirmwareStaging -Json
if ($LASTEXITCODE -ne 0) { throw ($verifiedRaw -join ' ') }
if ((Get-FileHash -Algorithm SHA256 -LiteralPath $trialCat).Hash -ne $ExpectedCatalogSha256) {
    throw 'Catalog SHA-256 differs from ExpectedCatalogSha256.'
}
$packageInfo = $verifiedRaw | ConvertFrom-Json
$driverVersion = $packageInfo.DriverVersion
if ($driverVersion -notin @('0.1.0.10', '0.1.0.11', '0.1.0.12', '0.1.0.13')) {
    throw "Expected UMDF 2.33 ALIVE boot package 0.1.0.10..0.1.0.13, got $driverVersion."
}
$expectedHashes = @{}
foreach ($entry in (Get-ChildItem -LiteralPath (Split-Path -LiteralPath $trialInf) -File -ErrorAction Stop)) {
    $expectedHashes[$entry.Name] = (Get-FileHash -Algorithm SHA256 -LiteralPath $entry.FullName -ErrorAction Stop).Hash
}

$envState = Get-Ax101Environment
if (!$envState.SecureBoot -or $envState.Conflicts.Count -or $envState.UnidentifiedProcesses.Count) {
    throw 'Secure Boot and an idle nekodrop environment are required.'
}
if (!('MarcoDrop.IntelHandback' -as [type])) { Add-Type -Path (Join-Path $PSScriptRoot '../Ax101Identity/IntelHandback.cs') }
Initialize-ProbeStoreApi

$priorCleanup = $null
$initialProps = Read-ProbeProperties $savedIntel.InstanceId
if (-not $RunHardwareTest -and $initialProps.Service -eq 'WUDFRd' -and $initialProps.DriverProvider -eq $ProbeProvider) {
    $preflight = [ordered]@{
        Scope = "Read-only preflight for UMDF 2.33 + AWE independent ALIVE boot ($driverVersion)"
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
        FirmwareAliveObserved = $false
    }
    $preflight | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $reportPath -Encoding UTF8
    $trialCert.Dispose()
    return
}

if ($RunHardwareTest) {
    if (!([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'An elevated Administrator shell is required for -RunHardwareTest.'
    }
    if ($initialProps.Service -eq 'WUDFRd' -and $initialProps.DriverProvider -eq $ProbeProvider) {
        $staleInf = $initialProps.DriverInfPath
        $preCheck = [Func[bool]]{ return (Test-AliveRecoveryContext $savedIntel $staleInf) }
        [void][MarcoDrop.IntelHandback]::SelectIntel(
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
        if (!$restoredPre) { throw "Could not restore Intel Netwtw14 from prior $staleInf binding." }
        $removedStaleInf = $false
        if ($staleInf -match '\Aoem[0-9]+\.inf\z') {
            try { [MarcoDrop.ProbeStoreApi]::RemoveUnused($staleInf); $removedStaleInf = $true } catch {}
        }
        $removedCerts = @(Remove-StaleDevCertificates $trialCert.Thumbprint)
        $priorCleanup = [ordered]@{
            RestoredFromInf = $staleInf
            RemovedStaleInf = $removedStaleInf
            RemovedStaleCerts = $removedCerts
        }
    }
}

$activeIntel = Get-HandbackDevice
if ($activeIntel.Owner -ne 'Intel' -or !$activeIntel.Healthy) { throw 'Intel Netwtw14 is not active and healthy.' }
Test-HandbackBaseline $savedIntel $activeIntel
if ([MarcoDrop.IntelHandback]::SelectIntel($savedIntel.InstanceId, $savedIntel.Inf, $savedIntel.Provider, $savedIntel.Version, $savedIntel.Section, $savedIntel.Model, $false, $null) -ne 'CandidateVerified') {
    throw 'Intel recovery candidate could not be verified.'
}
$wirelessBefore = Get-IntelWirelessStatus $savedIntel

if (-not $RunHardwareTest) {
    $preflight = [ordered]@{
        Scope = "Read-only preflight for UMDF 2.33 + AWE independent ALIVE boot ($driverVersion)"
        Utc = [datetime]::UtcNow.ToString('o')
        Package = $packageInfo
        CatalogSha256 = $ExpectedCatalogSha256
        Environment = $envState
        IntelBefore = $activeIntel
        WirelessBefore = $wirelessBefore
        HardwareBound = $false
        FirmwareAliveObserved = $false
    }
    $preflight | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $reportPath -Encoding UTF8
    $trialCert.Dispose()
    return
}

if (!$wirelessBefore.WiredUp -or !$wirelessBefore.WlanDriverResponding) {
    throw 'Wired Ethernet fallback and healthy WLAN response are required before binding AX101.'
}

$addedTrust = [Collections.Generic.List[string]]::new()
$failures = [Collections.Generic.List[string]]::new()
$published = $null
$addedPackage = $false
$bindAttempted = $false
$intelRestored = $false
$wirelessAfter = $null
$intelAfter = $null
$readySample = $null
$observation = $null
$ioctlResult = $null
$directDecoded = $null
$ioctlOutPath = [IO.Path]::ChangeExtension($reportPath, '.ioctl.json')

try {
    Set-TrialTrust 'Root' $true $trialCert $addedTrust
    Set-TrialTrust 'TrustedPublisher' $true $trialCert $addedTrust
    if ((Get-AuthenticodeSignature -LiteralPath $trialCat).Status -ne 'Valid') {
        throw 'Catalog signature was not trusted after temporary store installation.'
    }
    $staged = Set-FirmwareStoreStage -InfPath $trialInf -ExpectedHashes $expectedHashes
    $published = $staged.PublishedInf
    $addedPackage = [bool]$staged.Added
    $recheck = [Func[bool]]{
        $cur = Get-HandbackDevice
        Test-HandbackBaseline $savedIntel $cur
        return ($cur.Owner -eq 'Intel' -and $cur.Healthy)
    }
    $bindAttempted = $true
    $bindStatus = [MarcoDrop.IntelHandback]::SelectIdentity($savedIntel.InstanceId, $published, $driverVersion, $true, $recheck)
    if ($bindStatus -eq 'RebootRequired') { throw 'Binding requested a reboot.' }

    $sw = [Diagnostics.Stopwatch]::StartNew()
    do {
        try {
            $sample = Get-MarcoUserRadioProbe
            if ($sample.State -eq 'ReadyForAliveBoot' -and $sample.PublishedInf -eq $published) {
                $readySample = $sample
                break
            }
        } catch {}
        Start-Sleep -Milliseconds 150
    } while ($sw.Elapsed.TotalSeconds -lt 12)
    if (!$readySample) { throw 'UMDF 2.33 did not publish ReadyForAliveBoot within 12 seconds.' }

    Invoke-SystemAliveIoctl $ioctlOutPath
    if (Test-Path -LiteralPath $ioctlOutPath) {
        $ioctlResult = Get-Content -LiteralPath $ioctlOutPath -Raw | ConvertFrom-Json
        Remove-Item -LiteralPath $ioctlOutPath -Force -ErrorAction SilentlyContinue
        if ($ioctlResult.Ok -and $ioctlResult.Base64) {
            $rawBytes = [Convert]::FromBase64String($ioctlResult.Base64)
            $directDecoded = Read-UmdfAlive $rawBytes
        }
    }
    $observation = Get-MarcoUserRadioProbe
} catch {
    $failures.Add($_.Exception.GetBaseException().Message)
} finally {
    if ($bindAttempted) {
        try {
            $restoreCheck = [Func[bool]]{ return (Test-AliveRecoveryContext $savedIntel $published) }
            [void][MarcoDrop.IntelHandback]::SelectIntelAfterProbe(
                $savedIntel.InstanceId, $savedIntel.Inf, $savedIntel.Provider,
                $savedIntel.Version, $savedIntel.Section, $savedIntel.Model,
                $published, $restoreCheck)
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
            if (!$intelRestored) { $failures.Add('Original Intel Netwtw14 binding could not be verified after trial.') }
            else {
                $wlanTimer = [Diagnostics.Stopwatch]::StartNew()
                do {
                    try {
                        $wirelessAfter = Get-IntelWirelessStatus $savedIntel
                        if ($wirelessAfter.WlanDriverResponding) { break }
                    } catch {}
                    Start-Sleep -Milliseconds 500
                } while ($wlanTimer.Elapsed.TotalSeconds -lt 20)
            }
        } catch {
            $failures.Add("Handback error: $($_.Exception.GetBaseException().Message)")
        } finally {
            try { [MarcoDrop.IntelHandback]::FinishIdentityTrial($savedIntel.InstanceId, $published) } catch {}
        }
    }
    if ($published -and $addedPackage -and $intelRestored) {
        try { [MarcoDrop.ProbeStoreApi]::RemoveUnused($published) }
        catch { $failures.Add("DriverStore cleanup error: $($_.Exception.GetBaseException().Message)") }
    }
    foreach ($storeName in @('TrustedPublisher', 'Root')) {
        if ($addedTrust -contains $storeName) {
            try { Set-TrialTrust $storeName $false $trialCert $null }
            catch { $failures.Add("Cert cleanup error ($storeName): $($_.Exception.GetBaseException().Message)") }
        }
    }
    try { [void](Remove-StaleDevCertificates '') } catch {}
    $trialCert.Dispose()
}

$report = [ordered]@{
    Scope = "Physical AX101 UMDF 2.33 + AWE independent ALIVE boot trial ($driverVersion)"
    Utc = [datetime]::UtcNow.ToString('o')
    Package = $packageInfo
    CatalogSha256 = $ExpectedCatalogSha256
    PriorBindingCleanup = $priorCleanup
    EnvironmentBefore = $envState
    WirelessBefore = $wirelessBefore
    ReadyObservation = $readySample
    IoctlCompleted = if ($ioctlResult) { [bool]$ioctlResult.Ok } else { $false }
    IoctlError = if ($ioctlResult -and !$ioctlResult.Ok) { $ioctlResult.Error } else { $null }
    DirectSample = $directDecoded
    Observation = $observation
    IntelRestoration = $intelAfter
    WirelessAfter = $wirelessAfter
    Errors = $failures.ToArray()
}
$report | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $reportPath -Encoding UTF8
if ($failures.Count -gt 0) {
    throw ("Trial completed with errors (report saved to $reportPath): " + ($failures -join ' | '))
}
