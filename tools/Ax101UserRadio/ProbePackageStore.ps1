# SPDX-License-Identifier: GPL-3.0-only
# Fixed AX101 identity probe only. This module does not bind any device.
# The calling transaction owns the "Added" receipt and certificate lifetime.
function Initialize-ProbeStoreApi {
    if ('MarcoDrop.ProbeStoreApi' -as [type]) { return }
    Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
namespace MarcoDrop {
    public static class ProbeStoreApi {
        [DllImport("setupapi.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
        private static extern bool SetupCopyOEMInfW(string source, IntPtr mediaLocation,
            uint mediaType, uint style, StringBuilder destination, uint capacity,
            out uint required, IntPtr component);
        [DllImport("setupapi.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
        private static extern bool SetupGetInfDriverStoreLocationW(string source, IntPtr platform,
            IntPtr locale, StringBuilder result, uint capacity, out uint required);
        [DllImport("setupapi.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
        private static extern bool SetupUninstallOEMInfW(string published, uint flags, IntPtr reserved);
        private static string ComputeSha256Hex(string filePath) {
            using (var stream = File.Open(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            using (var sha = SHA256.Create()) {
                return BitConverter.ToString(sha.ComputeHash(stream)).Replace("-", "");
            }
        }
        public static string Stage(string path, out bool added) {
            var name = new StringBuilder(260);
            uint required;
            // SPOST_PATH, SP_COPY_NOOVERWRITE: ERROR_FILE_EXISTS also returns the existing name.
            added = SetupCopyOEMInfW(path, IntPtr.Zero, 1, 8, name, (uint)name.Capacity,
                out required, IntPtr.Zero);
            int error = Marshal.GetLastWin32Error();
            if (!added && error != 80) throw new Win32Exception(error);
            return name.ToString();
        }
        public static string StoreLocation(string published) {
            var path = new StringBuilder(260);
            uint required;
            if (!SetupGetInfDriverStoreLocationW(published, IntPtr.Zero, IntPtr.Zero,
                    path, (uint)path.Capacity, out required))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            return path.ToString();
        }
        public static string GetPackageIdentity(string published) {
            string infLeaf = Path.GetFileName(published ?? "");
            string winInf = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "INF", infLeaf);
            bool winInfExists = !String.IsNullOrWhiteSpace(infLeaf) && File.Exists(winInf);
            var path = new StringBuilder(260);
            uint required;
            if (!SetupGetInfDriverStoreLocationW(published, IntPtr.Zero, IntPtr.Zero,
                    path, (uint)path.Capacity, out required)) {
                int err = Marshal.GetLastWin32Error();
                if (!winInfExists && (err == 2 || err == 3 || err == 1168 || err == unchecked((int)0xE0000302))) {
                    return null;
                }
                throw new Win32Exception(err);
            }
            string storeInf = path.ToString();
            if (String.IsNullOrWhiteSpace(storeInf) || !File.Exists(storeInf)) {
                if (!winInfExists) return null;
                throw new InvalidDataException("DriverStore INF file missing while published OEM INF still exists: " + published);
            }
            string origName = Path.GetFileName(storeInf);
            string dir = Path.GetDirectoryName(storeInf) ?? "";
            string baseStem = Path.GetFileNameWithoutExtension(origName);
            string infHash = ComputeSha256Hex(storeInf);
            string catPath = Path.Combine(dir, baseStem + ".cat");
            string dllPath = Path.Combine(dir, baseStem + ".dll");
            string catHash = File.Exists(catPath) ? ComputeSha256Hex(catPath) : "";
            string dllHash = File.Exists(dllPath) ? ComputeSha256Hex(dllPath) : "";
            return "NAME=" + origName.ToLowerInvariant() + ";INF=" + infHash + ";CAT=" + catHash + ";DLL=" + dllHash;
        }
        public static void RemoveUnused(string published) {
            // With flags = 0, SetupAPI also refuses use by a non-present device.
            if (!SetupUninstallOEMInfW(published, 0, IntPtr.Zero))
                throw new Win32Exception(Marshal.GetLastWin32Error());
        }
    }
}
'@
}

function Get-ProbeFilePins([string]$ExpectedCatalogSha256, [string]$InfPath) {
    if ($ExpectedCatalogSha256 -notmatch '\A[0-9a-f]{64}\z') { throw 'Expected a SHA-256 catalog fingerprint.' }
    $infHash = (Get-FileHash -LiteralPath $InfPath -ErrorAction Stop).Hash
    switch ($infHash) {
        '38C33360DB869C2DB1BA1C0632F463991D6F04990CFE9ECBDEFC5C22C3969BA3' { $dllHash='1FD621058B05BF2977E350A8E1253835D1BF67B951ECEA6F5D1634B70F6DC93C' }
        '1403DF9E06C5C3BF458AA4738827A986CC287DBCC6B6C903D1E22698FDEBCCF6' { $dllHash='4E1DE029893C01056C206268AE1A2DA6314C3DE1090DD041D4BBD473889935FB' }
        '0DFC3EB877FAB2D2671A931684350E2D0564622CA947CE65F8B41D169A5346E8' { $dllHash='D146ED96C42C98C129ACB54A0855105F002E2D51647AC6B14A1E78CE215D4FC9' }
        'F8C476CAF09ED1534EC1BA2B893EDD05C056BDC692521C0E9D04F50F585E7A56' { $dllHash='9BDAFB035336DC1706412DBD040B7D88B103DA922C29C8F93FB21EC0431DC196' }
        '1ADF65BFB07A03276D11B1C5017D0DD0E39D7468BCC08A270B088655647C9396' { $dllHash='C51E8D705BA961BB0D5E593FE9521F6F03DD94ED74F37BAFC4D4C2611FC06EB4' }
        'EB291A90379923FE78C905D1B649710E8B6F90DD8F56A500985C4646B68A2BB5' { $dllHash='DFCA6A2739E65637ABAE344030050DE46A1205DCCC63B550CA34386C0891D1E8' }
        'ECF088BFA3E6E183CC7CF056C7EE81620E7DC73FBCDACE0E00766CA9A6B55E48' { $dllHash='2BDDD8C00EA14570864EF6F42DA8115A2961BF840A133DBA10794091530948A7' }
        '1C5D92786BD7AB80ECA89877DECD4D27AECFEF73737D4338DAD00F25308A427A' { $dllHash='AB8A7BC6BEFD039CBC93E9E98709304930B3475F052FC3919475AE211D852EA6' }
        default { throw 'This INF is not a recognized build of the AX101 probe.' }
    }
    [ordered]@{
        'MarcoDropAx101Identity.inf' = $infHash
        'MarcoDropAx101Identity.dll' = $dllHash
        'MarcoDropAx101Identity.cat' = $ExpectedCatalogSha256
    }
}

function Get-ProbeSourceInf([string]$InfPath, $Pins) {
    $inf = Get-Item -LiteralPath $InfPath -ErrorAction Stop
    if ($inf -isnot [IO.FileInfo] -or $inf.Name -ne 'MarcoDropAx101Identity.inf' -or
        $inf.FullName -notmatch '\A[a-z]:\\' -or ($inf.Directory.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Expected the local MarcoDrop AX101 identity INF.'
    }
    $entries = @(Get-ChildItem -LiteralPath $inf.DirectoryName -Force -ErrorAction Stop)
    if ($entries.Count -ne $Pins.Count) { throw 'Unexpected contents in probe package directory.' }
    foreach ($entry in $entries) {
        if ($entry -isnot [IO.FileInfo] -or ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            !$Pins.Contains($entry.Name) -or (Get-FileHash -LiteralPath $entry.FullName -ErrorAction Stop).Hash -ne $Pins[$entry.Name]) {
            throw 'The probe package differs from the expected files.'
        }
    }
    return $inf
}

function Get-ProbeWindowsInfDirectory {
    Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::Windows)) 'INF'
}

function Test-ProbePublishedFile([string]$PublishedInf, $Pins) {
    if ($PublishedInf -notmatch '\Aoem[0-9]+\.inf\z') { throw 'Invalid OEM INF name.' }
    $copy = Join-Path (Get-ProbeWindowsInfDirectory) $PublishedInf
    if (!(Test-Path -LiteralPath $copy -PathType Leaf -ErrorAction Stop)) { return $false }
    if ((Get-FileHash -LiteralPath $copy -ErrorAction Stop).Hash -ne $Pins['MarcoDropAx101Identity.inf']) { return $false }
    Initialize-ProbeStoreApi
    $store = [MarcoDrop.ProbeStoreApi]::StoreLocation($PublishedInf)
    if ([IO.Path]::GetFileName($store) -ne 'MarcoDropAx101Identity.inf') { return $false }
    foreach ($name in $Pins.Keys) {
        $file = Join-Path ([IO.Path]::GetDirectoryName($store)) $name
        if (!(Test-Path -LiteralPath $file -PathType Leaf -ErrorAction Stop) -or
            (Get-FileHash -LiteralPath $file -ErrorAction Stop).Hash -ne $Pins[$name]) { return $false }
    }
    return $true
}

function Get-ProbeStagedPackages {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$InfPath, [Parameter(Mandatory)][string]$ExpectedCatalogSha256)
    $pins = Get-ProbeFilePins $ExpectedCatalogSha256 $InfPath
    $source = Get-ProbeSourceInf $InfPath $pins
    foreach ($candidate in (Get-ChildItem -LiteralPath (Get-ProbeWindowsInfDirectory) -Filter 'oem*.inf' -File -ErrorAction Stop)) {
        if ($candidate.Name -match '\Aoem[0-9]+\.inf\z' -and $candidate.Length -eq $source.Length -and
            (Test-ProbePublishedFile $candidate.Name $pins)) { $candidate.Name }
    }
}

function Add-ProbePackage {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$InfPath, [Parameter(Mandatory)][string]$ExpectedCatalogSha256)
    $pins = Get-ProbeFilePins $ExpectedCatalogSha256 $InfPath
    $source = Get-ProbeSourceInf $InfPath $pins
    $locks = [Collections.Generic.List[IO.FileStream]]::new()
    try {
        foreach ($name in $pins.Keys) {
            $locks.Add([IO.File]::Open((Join-Path $source.DirectoryName $name), 'Open', 'Read', 'Read'))
        }
        $source = Get-ProbeSourceInf $source.FullName $pins
        Initialize-ProbeStoreApi
        [bool]$added = $false
        $destination = [MarcoDrop.ProbeStoreApi]::Stage($source.FullName, [ref]$added)
        $name = [IO.Path]::GetFileName($destination)
        if ($name -notmatch '\Aoem[0-9]+\.inf\z' -or
            $destination -ne (Join-Path (Get-ProbeWindowsInfDirectory) $name) -or !(Test-ProbePublishedFile $name $pins)) {
            $errorRecord = [IO.InvalidDataException]::new("SetupAPI returned an unverified package: $destination (Added=$added).")
            $errorRecord.Data['Added'] = $added
            $errorRecord.Data['PublishedInf'] = $name
            throw $errorRecord
        }
        [pscustomobject]@{ PublishedInf=$name; Added=$added }
    } finally {
        foreach ($stream in $locks) { $stream.Dispose() }
    }
}

function Remove-ProbePackage {
    [CmdletBinding()]
    param([Parameter(Mandatory)][ValidatePattern('\Aoem[0-9]+\.inf\z')][string]$PublishedInf,
          [Parameter(Mandatory)][string]$InfPath, [Parameter(Mandatory)][string]$ExpectedCatalogSha256)
    $pins = Get-ProbeFilePins $ExpectedCatalogSha256 $InfPath
    $null = Get-ProbeSourceInf $InfPath $pins
    if (!(Test-ProbePublishedFile $PublishedInf $pins)) { throw 'Published package differs from the expected probe.' }
    $users = @(Get-CimInstance -ClassName Win32_PnPSignedDriver -Filter "InfName='$PublishedInf'" -Property InfName,DeviceID -OperationTimeoutSec 12 -ErrorAction Stop)
    if ($users.Count -gt 0) { throw 'The probe package still has a bound device.' }
    [MarcoDrop.ProbeStoreApi]::RemoveUnused($PublishedInf)
    if (Test-Path -LiteralPath (Join-Path (Get-ProbeWindowsInfDirectory) $PublishedInf) -ErrorAction Stop) {
        throw 'Removal has not been verified: the OEM INF name is still present.'
    }
}
