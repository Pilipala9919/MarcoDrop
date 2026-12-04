# SPDX-License-Identifier: GPL-3.0-only
# Read-only verification. Exit 0 for a matching signature and catalog payload.
# Supply a SHA-256 fingerprint from an independent source to pin the publisher.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PackageDirectory,
    [Parameter(Mandatory)][string]$CertificateFile,
    [ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ExpectedCertificateSha256,
    [switch]$FirmwareStaging,
    [switch]$AcpiA1Probe,
    [switch]$Json
)

$ErrorActionPreference = 'Stop'

function Test-MachineStore([string]$Name, [System.Security.Cryptography.X509Certificates.X509Certificate2]$Signer) {
    $store = [System.Security.Cryptography.X509Certificates.X509Store]::new($Name, 'LocalMachine')
    try {
        # OpenExistingOnly prevents a read on a clean system from creating a store.
        try { $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]'ReadOnly, OpenExistingOnly') }
        catch [System.Security.Cryptography.CryptographicException] {
            if ($_.Exception.HResult -eq -2146885628) { return $false } # CRYPT_E_NOT_FOUND
            throw
        }
        foreach ($item in $store.Certificates.Find('FindByThumbprint', $Signer.Thumbprint, $false)) {
            if ([Convert]::ToBase64String($item.RawData) -ceq [Convert]::ToBase64String($Signer.RawData)) { return $true }
        }
        return $false
    }
    finally { $store.Close() }
}

$locks = [Collections.Generic.List[IO.FileStream]]::new()
$certificate = $null
try {
    $dir = Get-Item -LiteralPath $PackageDirectory
    if (!$dir.PSIsContainer -or ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Expected a local package directory.'
    }
    if ($FirmwareStaging -and $AcpiA1Probe) { throw 'Specify at most one of -FirmwareStaging or -AcpiA1Probe.' }
    $baseName = if ($FirmwareStaging) { 'MarcoDropAx101Firmware' } elseif ($AcpiA1Probe) { 'MarcoDropAx101AcpiProbe' } else { 'MarcoDropAx101Identity' }
    $names = @("$baseName.cat", "$baseName.inf", "$baseName.dll")
    if ($FirmwareStaging) { $names += 'iwlwifi-so-a0-hr-b0-89.ucode','LICENCE.iwlwifi_firmware' }
    $entries = @(Get-ChildItem -LiteralPath $dir.FullName -Force)
    if ($entries.Count -ne $names.Count) { throw "Expected only the following package files: $($names -join ', ')." }
    foreach ($entry in $entries) {
        if ($entry.PSIsContainer -or ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $entry.Name -notin $names) {
            throw 'Unexpected file, directory or reparse point in the package.'
        }
        $locks.Add([IO.File]::Open($entry.FullName, 'Open', 'Read', 'Read'))
    }
    $catalog = Join-Path $dir.FullName $names[0]
    $raw = [IO.File]::ReadAllBytes((Get-Item -LiteralPath $CertificateFile).FullName)
    if ([System.Security.Cryptography.X509Certificates.X509Certificate2]::GetCertContentType($raw) -ne 'Cert') {
        throw 'Provide a public DER certificate (.cer).'
    }
    $certificate = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($raw)
    if ([Convert]::ToBase64String($certificate.RawData) -cne [Convert]::ToBase64String($raw)) { throw 'Expected a single DER certificate.' }
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $fingerprint = [BitConverter]::ToString($sha.ComputeHash($raw)).Replace('-', '') }
    finally { $sha.Dispose() }
    if ($ExpectedCertificateSha256 -and $ExpectedCertificateSha256 -ne $fingerprint) {
        throw 'The provided certificate differs from the expected SHA-256 fingerprint.'
    }
    if ($PSVersionTable.PSEdition -eq 'Desktop') { Add-Type -AssemblyName System.Security }
    else { Add-Type -AssemblyName System.Security.Cryptography.Pkcs }
    $cms = [System.Security.Cryptography.Pkcs.SignedCms]::new()
    $cms.Decode([IO.File]::ReadAllBytes($catalog))
    if ($cms.ContentInfo.ContentType.Value -ne '1.3.6.1.4.1.311.10.1' -or $cms.SignerInfos.Count -ne 1) {
        throw 'Expected one signer on an embedded Windows catalog.'
    }
    $signer = $cms.SignerInfos[0]
    $expectedDer = [Convert]::ToBase64String($raw)
    $embedded = @($cms.Certificates | Where-Object { [Convert]::ToBase64String($_.RawData) -ceq $expectedDer })
    if ($embedded.Count -ne 1 -or !$signer.Certificate -or
        [Convert]::ToBase64String($signer.Certificate.RawData) -cne $expectedDer -or
        $signer.DigestAlgorithm.Value -ne '2.16.840.1.101.3.4.2.1') {
        throw 'The catalog must be signed with SHA-256 by the supplied certificate.'
    }
    # Mathematical signature only: trust-store membership is reported separately.
    $cms.CheckSignature($true)
    $now = [datetime]::UtcNow
    $usages = $certificate.Extensions['2.5.29.37']
    $keyUsage = $certificate.Extensions['2.5.29.15']
    $constraints = $certificate.Extensions['2.5.29.19']
    if ($now -lt $certificate.NotBefore.ToUniversalTime() -or $now -gt $certificate.NotAfter.ToUniversalTime() -or
        !$usages -or @($usages.EnhancedKeyUsages | ForEach-Object { $_.Value }) -notcontains '1.3.6.1.5.5.7.3.3' -or
        ($keyUsage -and !($keyUsage.KeyUsages -band [Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature)) -or
        ($constraints -and $constraints.CertificateAuthority)) { throw 'The certificate is not currently valid for signing this driver package.' }
    if (!('MarcoDrop.IdentityCatalog' -as [type])) { Add-Type -Path (Join-Path $PSScriptRoot 'PackageCatalog.cs') }
    if ($FirmwareStaging) {
        [MarcoDrop.IdentityCatalog]::CheckFirmwareFiles($catalog, $dir.FullName)
        $versionPattern = '^DriverVer=[^,]+,(0\.1\.0\.(?:9|10|11|12|13|14|15|16|17|18|20|19|21|22|23|24|25|26|27|28|29|30|31|32|33|34|35|36|37|38|39|40|41|42|43|44|45|46|47|48|49|50|51|52|53|54|55|56|57|58|59|60|61|62|63|64|65|66|67))$'
    } elseif ($AcpiA1Probe) {
        [MarcoDrop.IdentityCatalog]::CheckAcpiA1ProbeFiles($catalog, $dir.FullName)
        $versionPattern = '^DriverVer=[^,]+,(0\.2\.0\.(?:1|2|3|4|5|6|7|8|9|10|11|12|13|14|15|16|17|18))$'
    } else {
        [MarcoDrop.IdentityCatalog]::CheckFiles($catalog, $dir.FullName)
        $versionPattern = '^DriverVer=[^,]+,(0\.1\.0\.[1-8])$'
    }
    # Read the version from the catalog-covered INF while the package is locked.
    $driverVer = @(Select-String -LiteralPath (Join-Path $dir.FullName $names[1]) -Pattern '^\s*DriverVer\s*=')
    if ($driverVer.Count -ne 1 -or $driverVer[0].Line -notmatch $versionPattern) {
        throw 'The probe INF has an unrecognized or ambiguous DriverVer.'
    }
    $driverVersion = $Matches[1]
    $result = [pscustomobject]@{
        State = 'VerifiedPackageIntegrity'
        DriverVersion = $driverVersion
        CatalogSigner = $certificate.Subject
        CertificateSha256 = $fingerprint
        ExpectedFingerprintChecked = [bool]$ExpectedCertificateSha256
        CatalogSignatureValid = $true
        CatalogMembersVerified = @($names[1..($names.Count-1)])
        LocalMachineRootContainsSigner = Test-MachineStore 'Root' $certificate
        LocalMachineTrustedPublisherContainsSigner = Test-MachineStore 'TrustedPublisher' $certificate
    }
    $rc = 0
}
catch {
    $result = [pscustomobject]@{ State='PackageVerificationFailed'; Reason=$_.Exception.GetBaseException().Message }
    $rc = 1
}
finally {
    foreach ($stream in $locks) { $stream.Dispose() }
    if ($certificate) { $certificate.Dispose() }
}
if ($Json) { $result | ConvertTo-Json -Depth 3 } else { $result }
exit $rc
