# Build the complete offline Windows delivery using the verified .67 AX101 package.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Preview78Bundle,
    [Parameter(Mandatory)][string]$WintunArchive,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [ValidateSet('Full','Lite')][string]$Edition = 'Full'
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$version = ([xml](Get-Content -Raw -LiteralPath (Join-Path $root 'Directory.Build.props'))).Project.PropertyGroup.Version
if ($version -notmatch '^\d+\.\d+\.\d+$') { throw "Expected a three-part desktop release version, found $version" }
$baseline = (Get-Item -LiteralPath $Preview78Bundle).FullName
$destination = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
if (Test-Path -LiteralPath $destination) { throw "Choose a new output directory: $destination" }
$parent = [IO.Directory]::CreateDirectory((Split-Path -Parent $destination)).FullName
$stage = [IO.Directory]::CreateDirectory((Join-Path $parent ('.preview-' + [guid]::NewGuid().ToString('N')))).FullName
try {
    $lite = $Edition -eq 'Lite'
    $Edition = if ($lite) { 'Lite' } else { 'Full' }
    & (Join-Path $PSScriptRoot 'package.ps1') -OutputDirectory $stage -WintunArchive $WintunArchive -SelfContained:(!$lite) -DistributionEdition $Edition | Out-Host
    $desktopType = if ($lite) { 'win-x64-lite' } else { 'win-x64' }
    $driverDir = 'MarcoDrop-AX101-UMDF233-AWDL-Radio-0.1.0.67'
    $driver = [IO.Directory]::CreateDirectory((Join-Path $stage $driverDir)).FullName
    $driverPackage = [IO.Directory]::CreateDirectory((Join-Path $driver 'package')).FullName
    $inputs = Join-Path $baseline $driverDir
    Copy-Item -LiteralPath (Join-Path $inputs 'MarcoDropAx101Firmware-0.1.0.67-ephemeral.cer') -Destination $driver
    foreach ($file in 'marcodropax101firmware.cat','MarcoDropAx101Firmware.dll','MarcoDropAx101Firmware.inf',
        'iwlwifi-so-a0-hr-b0-89.ucode','LICENCE.iwlwifi_firmware') {
        Copy-Item -LiteralPath (Join-Path $inputs "package/$file") -Destination $driverPackage
    }
    $radioTools = Join-Path $root 'tools/Ax101UserRadio'
    foreach ($file in 'Test-AirDropMediaAcceptance.ps1','Preview78-expected-media.json') {
        Copy-Item -LiteralPath (Join-Path $radioTools $file) -Destination $stage
    }
    $template = [IO.File]::ReadAllText((Join-Path $radioTools 'Run-Preview78-LiveAirDrop.ps1'))
    # The source snapshot contains the template. Pin the finished ZIPs in the external launcher.
    $launcher = $template.Replace('0.1.0-preview.78', $version).Replace('-preview78.json', "-$version.json").Replace('__DISTRIBUTION_EDITION__',$Edition)
    foreach ($package in @(
        @{ Type = 'source'; OldSha = '6C733F87D941A489A0B3C83066FA2A4112C2B69DCDCECE48A341518142BFA3CB' }
        @{ Type = $desktopType; OldSha = 'FE10E44ADBFC6A86E591DC2A004FDF07F50AE8FD35B41C50B686E0294D973F8D' }
    )) {
        if (!$launcher.Contains($package.OldSha)) { throw "Missing template hash for $($package.Type)" }
        $newSha = (Get-FileHash -LiteralPath (Join-Path $stage "MarcoDrop-$version-$($package.Type).zip")).Hash
        $launcher = $launcher.Replace($package.OldSha, $newSha)
    }
    $entryName = 'Run-MarcoDrop.ps1'
    $entry = Join-Path $stage $entryName
    [IO.File]::WriteAllText($entry, $launcher, [Text.UTF8Encoding]::new($true))
    $bootstrap = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'Start-VerifiedRelease.ps1'))
    $entryHash = (Get-FileHash -LiteralPath $entry).Hash
    $cmd = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'Start-MarcoDrop.cmd')).Replace('__ENTRY_SHA256__',$entryHash) -replace '\r?\n', "`r`n"
    foreach ($shortcut in @(@('启动 MarcoDrop.cmd','Daily'),@('Start-SendTest.cmd','Send'),@('收件样本验收.cmd','Receive'))) {
        $body = $bootstrap.Replace('__RELEASE_SHA256__',$entryHash).Replace('__MODE__',$shortcut[1])
        $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($body))
        [IO.File]::WriteAllText((Join-Path $stage $shortcut[0]),$cmd.Replace('__BOOTSTRAP__',$encoded),[Text.UTF8Encoding]::new($false))
    }
    $zip = [IO.Compression.ZipFile]::OpenRead((Join-Path $stage "MarcoDrop-$version-$desktopType.zip"))
    try { [IO.Compression.ZipFileExtensions]::ExtractToFile($zip.GetEntry('README.md'),(Join-Path $stage 'README.md')) }
    finally { $zip.Dispose() }
    [void][IO.Directory]::CreateDirectory((Join-Path $stage 'docs'))
    Copy-Item -LiteralPath (Join-Path $root 'docs/AX101-development.md') -Destination (Join-Path $stage 'docs/AX101-development.md')
    $verified = & $entry -VerifyBundleOnly
    if (!$verified.ArchiveDependenciesPresent -or $verified.Edition -cne $Edition) { throw 'Bundle dependency verification failed.' }
    [IO.Directory]::Move($stage, $destination)
    Get-Item -LiteralPath $destination
} finally {
    if ((Test-Path -LiteralPath $stage) -and (Split-Path -Parent $stage) -eq $parent -and
        (Split-Path -Leaf $stage) -match '^\.preview-[0-9a-f]{32}$') {
        Remove-Item -LiteralPath $stage -Recurse -Force
    }
}
