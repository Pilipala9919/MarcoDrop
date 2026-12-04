# SPDX-License-Identifier: GPL-3.0-only
# Package the outputs of the two Release|x64 WDK projects. Never installs a driver.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Build33,
    [Parameter(Mandatory)][string]$Build35,
    [Parameter(Mandatory)][string]$WdkRoot,
    [Parameter(Mandatory)][string]$OutputDirectory
)

$ErrorActionPreference = 'Stop'
$kit = '10.0.26100.0'
$sdk = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows Kits\Installed Roots').KitsRoot10
$signTool = Join-Path $sdk "bin/$kit/x64/signtool.exe"
$infVerif = Join-Path $WdkRoot "tools/$kit/x64/InfVerif.exe"
$inf2cat = Join-Path $WdkRoot "bin/$kit/x86/Inf2Cat.exe"
$devcon = Join-Path $WdkRoot "tools/$kit/x64/devcon.exe"
$auth = Get-AuthenticodeSignature -LiteralPath $devcon
if ($auth.Status -ne 'Valid' -or $auth.SignerCertificate.Subject -notmatch '(^|, )O=Microsoft Corporation(,|$)') {
    throw 'Expected a Microsoft-signed WDK copy of DevCon.'
}
if (Test-Path -LiteralPath $OutputDirectory) { throw 'Select a new bundle directory.' }
$out = (New-Item -ItemType Directory -Path $OutputDirectory).FullName
$variants = @()
foreach ($minor in 33,35) {
    $source = if ($minor -eq 33) { $Build33 } else { $Build35 }
    $baseName = "MarcoDropLoadControl$minor"
    $dest = (New-Item -ItemType Directory -Path (Join-Path $out "$minor")).FullName
    foreach ($ext in 'dll','inf') {
        $inputPath = Join-Path $source "$baseName.$ext"
        [IO.File]::Copy((Get-Item -LiteralPath $inputPath).FullName, (Join-Path $dest "$baseName.$ext"))
    }
    $inf = Join-Path $dest "$baseName.inf"
    $contents = [IO.File]::ReadAllText($inf)
    $hardwareIds = @([regex]::Matches($contents,'(?im)^\s*%Device%\s*=\s*Control\s*,\s*([^\r\n;]+)'))
    if ($hardwareIds.Count -ne 1 -or $hardwareIds[0].Groups[1].Value.Trim() -cne "ROOT\MARCODROPLOADCONTROL$minor" -or
        $contents -match '(?i)PCI\\' -or $contents -notmatch "(?im)^\s*UmdfLibraryVersion\s*=\s*2\.$minor\.0\s*$") {
        throw "Unexpected device or framework target in $baseName.inf."
    }
    foreach ($mode in '/w','/h') {
        & $infVerif $mode $inf
        if ($LASTEXITCODE) { throw "InfVerif $mode failed for the 2.$minor control." }
    }
    & $inf2cat "/driver:$dest" '/os:10_GE_X64'
    if ($LASTEXITCODE) { throw "Inf2Cat failed for the 2.$minor control." }
}

$toolHashes = [ordered]@{}
foreach ($tool in 'Invoke-GuestComparison.ps1','GuestPackages.cs') {
    $path = Join-Path $out $tool
    [IO.File]::Copy((Join-Path $PSScriptRoot $tool), $path)
    $toolHashes[$tool] = (Get-FileHash -LiteralPath $path).Hash
}
Copy-Item -LiteralPath $devcon -Destination (Join-Path $out 'devcon.exe')
$certOptions = @{
    Subject = 'CN=MarcoDrop disposable software load controls'
    Type = 'CodeSigningCert'; CertStoreLocation = 'Cert:\CurrentUser\My'
    Provider = 'Microsoft Software Key Storage Provider'; KeyAlgorithm = 'RSA'
    KeyLength = 3072; HashAlgorithm = 'SHA256'; KeyExportPolicy = 'NonExportable'
    NotAfter = (Get-Date).AddDays(30)
}
$cert = New-SelfSignedCertificate @certOptions
try {
    [IO.File]::WriteAllBytes((Join-Path $out 'ControlSigner.cer'), $cert.RawData)
    foreach ($minor in 33,35) {
        $prefix = Join-Path (Join-Path $out "$minor") "MarcoDropLoadControl$minor"
        & $signTool sign /fd SHA256 /s My /sha1 $cert.Thumbprint "$prefix.cat"
        if ($LASTEXITCODE) { throw "Could not sign the 2.$minor catalog." }
        $hashes = [ordered]@{}
        foreach ($ext in 'inf','cat','dll') { $hashes[$ext] = (Get-FileHash -LiteralPath "$prefix.$ext").Hash }
        $variants += [ordered]@{ minor=$minor; files=$hashes }
    }
} finally {
    Remove-Item -LiteralPath (Join-Path 'Cert:\CurrentUser\My' $cert.Thumbprint) -DeleteKey -Force
}
$os = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$manifest = [ordered]@{
    schemaVersion=1; hostComputer=$env:COMPUTERNAME; hostBuild=('{0}.{1}' -f $os.CurrentBuildNumber,$os.UBR)
    certificateSha256=(Get-FileHash -LiteralPath (Join-Path $out 'ControlSigner.cer')).Hash
    devconSha256=(Get-FileHash -LiteralPath (Join-Path $out 'devcon.exe')).Hash
    variants=$variants; toolSha256=$toolHashes
}
$manifestPath = Join-Path $out 'manifest.json'
[IO.File]::WriteAllText($manifestPath, ($manifest | ConvertTo-Json -Depth 5), [Text.UTF8Encoding]::new($false))
Write-Output "Comparison bundle: $out"
Write-Output ('Manifest SHA-256: ' + (Get-FileHash -LiteralPath $manifestPath).Hash)
