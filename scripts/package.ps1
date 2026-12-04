[CmdletBinding()]
param([string]$OutputDirectory, [string]$WintunArchive, [switch]$SelfContained,
    [ValidateSet('Full','Lite')][string]$DistributionEdition)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if (-not $OutputDirectory) { $OutputDirectory = Join-Path $root 'artifacts' }
$outDir = [IO.Directory]::CreateDirectory($OutputDirectory).FullName
$version = ([xml](Get-Content -Raw -LiteralPath (Join-Path $root 'Directory.Build.props'))).Project.PropertyGroup.Version
$name = "MarcoDrop-$version"
$desktopType = if ($DistributionEdition -ceq 'Lite') { 'win-x64-lite' } else { 'win-x64' }
if ($DistributionEdition -and ($SelfContained.IsPresent -ne ($DistributionEdition -ceq 'Full'))) { throw 'Distribution/runtime mismatch.' }
foreach ($kind in 'source',$desktopType) {
    if (Test-Path -LiteralPath (Join-Path $outDir "$name-$kind.zip")) { throw "Output already exists: $name-$kind.zip" }
}
$staging = [IO.Directory]::CreateDirectory((Join-Path $outDir ('.pack-' + [guid]::NewGuid().ToString('N')))).FullName
$source = [IO.Directory]::CreateDirectory((Join-Path $staging 'source')).FullName
$binary = [IO.Directory]::CreateDirectory((Join-Path $staging 'windows-x64')).FullName
try {
    foreach ($file in '.gitignore','Directory.Build.props','MarcoDrop.sln','README.md','LICENSE','THIRD-PARTY-NOTICES.txt') {
        Copy-Item -LiteralPath (Join-Path $root $file) -Destination $source
    }
    $developmentDoc = 'docs/AX101-development.md'
    [void][IO.Directory]::CreateDirectory((Join-Path $source 'docs'))
    Copy-Item -LiteralPath (Join-Path $root $developmentDoc) -Destination (Join-Path $source $developmentDoc)
    foreach ($folder in 'src','tests','scripts','tools','drivers') {
        Get-ChildItem -LiteralPath (Join-Path $root $folder) -File -Recurse | ForEach-Object {
            $relative = $_.FullName.Substring($root.Length + 1)
            if ($relative -match '(^|[\\/])(bin|obj|__pycache__)([\\/]|$)') { return }
            $pathInArchive = $relative -replace '\\','/'
            if ($pathInArchive.StartsWith('tests/AwdlReceiverChecks/smoltcp/target/')) { return }
            $nativeSource = ($pathInArchive -match '^(drivers/ax101|drivers/ax101-umdf|drivers/ax101-acpi-probe|tests/Ax101Profile)/[^/]+\.(c|h)$') -or
                ($pathInArchive -in 'drivers/ax101/MarcoDropAx101.inf.in',
                    'drivers/ax101-umdf/MarcoDropAx101Identity.inf.in','drivers/ax101-umdf/MarcoDropAx101Firmware.inf.in',
                    'drivers/ax101-acpi-probe/MarcoDropAx101AcpiProbe.inf.in',
                    'drivers/umdf-load-control/load_control.c','drivers/umdf-load-control/MarcoDropLoadControl.inx',
                    'drivers/umdf-load-control/MarcoDropLoadControl.vcxproj')
            if ($_.Extension -notin '.cs','.csproj','.xaml','.ico','.py','.ps1','.cmd' -and -not $nativeSource -and
                $pathInArchive -notin 'tools/Ax101UserRadio/Preview78-expected-media.json','tools/Ax101UserRadio/.gitattributes',
                    'tests/SendMedia/MarcoDrop-photo.png','tests/SendMedia/MarcoDrop-video.mp4',
                    'tests/DeviceReceiver/app.manifest','tests/AwdlReceiverChecks/smoltcp/Cargo.toml',
                    'tests/AwdlReceiverChecks/smoltcp/Cargo.lock','tests/AwdlReceiverChecks/smoltcp/src/main.rs') {
                throw "Unexpected source file. Review before packaging: $relative"
            }
            $target = Join-Path $source $relative
            [IO.Directory]::CreateDirectory((Split-Path -Parent $target)) | Out-Null
            Copy-Item -LiteralPath $_.FullName -Destination $target
        }
    }

    # Archive before building. Publish from this same snapshot.
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $sourceZip = Join-Path $staging "$name-source.zip"
    [IO.Compression.ZipFile]::CreateFromDirectory($source, $sourceZip)
    $includeRuntime = $SelfContained.IsPresent.ToString().ToLowerInvariant()
    & dotnet publish (Join-Path $source 'src/MarcoDrop.Desktop/MarcoDrop.Desktop.csproj') -c Release -r win-x64 --self-contained $includeRuntime -warnaserror -o $binary
    if ($LASTEXITCODE -ne 0) { throw 'Desktop publish failed' }
    if ($SelfContained) {
        $runtime = (Get-Content -Raw -LiteralPath (Join-Path $binary 'MarcoDrop.runtimeconfig.json') | ConvertFrom-Json).runtimeOptions
        $assets = Get-Content -Raw -LiteralPath (Join-Path $source 'src/MarcoDrop.Desktop/obj/project.assets.json') | ConvertFrom-Json
        $licenses = [IO.Directory]::CreateDirectory((Join-Path $binary 'licenses')).FullName
        foreach ($frameworkName in 'Microsoft.NETCore.App','Microsoft.WindowsDesktop.App') {
            $framework = @($runtime.includedFrameworks | Where-Object name -CEQ $frameworkName)
            if ($framework.Count -ne 1) { throw "Publish did not include $frameworkName." }
            $relative = "$($frameworkName.ToLowerInvariant()).runtime.win-x64/$($framework[0].version)"
            $pack = @($assets.packageFolders.PSObject.Properties.Name | ForEach-Object { Join-Path $_ $relative } |
                Where-Object { Test-Path -LiteralPath $_ -PathType Container } | Select-Object -First 1)
            if (!$pack.Count) { throw "Cannot locate the published runtime pack $relative for its license." }
            $licenseName = if ($frameworkName -eq 'Microsoft.NETCore.App') { 'LICENSE.TXT' } else { 'LICENSE' }
            Copy-Item -LiteralPath (Join-Path $pack[0] $licenseName) -Destination (Join-Path $licenses "$frameworkName-LICENSE.txt")
            if ($frameworkName -eq 'Microsoft.NETCore.App') {
                Copy-Item -LiteralPath (Join-Path $pack[0] 'THIRD-PARTY-NOTICES.TXT') -Destination (Join-Path $licenses "$frameworkName-THIRD-PARTY-NOTICES.txt")
            }
        }
    }
    foreach ($file in 'LICENSE','README.md','THIRD-PARTY-NOTICES.txt') {
        Copy-Item -LiteralPath (Join-Path $source $file) -Destination $binary
    }
    if ($DistributionEdition) {
        $editionNote = if ($SelfContained) { '完整离线版（Full，Windows x64）。已包含 .NET 8 Windows 桌面运行时、AX101 驱动和 Wintun。' }
        else { '精简版（Lite，Windows x64）。已包含 AX101 驱动和 Wintun。请先安装微软 [.NET 8 Windows Desktop Runtime（x64）](https://dotnet.microsoft.com/download/dotnet/8.0)，再启动 MarcoDrop。' }
        $readmePath = Join-Path $binary 'README.md'
        $readme = [IO.File]::ReadAllText($readmePath)
        $titleEnd = $readme.IndexOf([char]10)
        if ($titleEnd -lt 0) { throw 'Missing README title.' }
        [IO.File]::WriteAllText($readmePath,$readme.Insert($titleEnd+1,"`r`n$editionNote`r`n"),[Text.UTF8Encoding]::new($false))
        if (!$SelfContained) {
            $notice = Join-Path $binary 'THIRD-PARTY-NOTICES.txt'
            $preface = "Lite distribution: .NET 8 Windows Desktop Runtime (x64) is installed separately by the user. No Microsoft.NETCore.App or Microsoft.WindowsDesktop.App runtime pack is redistributed in this archive.`r`n`r`n"
            [IO.File]::WriteAllText($notice,$preface + [IO.File]::ReadAllText($notice),[Text.UTF8Encoding]::new($false))
        }
    }
    [void][IO.Directory]::CreateDirectory((Join-Path $binary 'docs'))
    Copy-Item -LiteralPath (Join-Path $source $developmentDoc) -Destination (Join-Path $binary $developmentDoc)
    if ($WintunArchive) {
        $archivePath=(Resolve-Path -LiteralPath $WintunArchive).ProviderPath
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $archivePath).Hash -ne
            '07C256185D6EE3652E09FA55C0B673E2624B565E02C4B9091C79CA7D2F24EF51') {
            throw 'Expected the original Wintun 0.14.1 archive.'
        }
        $zip=[IO.Compression.ZipFile]::OpenRead($archivePath)
        try {
            foreach ($pair in @(@('wintun/bin/amd64/wintun.dll','wintun.dll'),@('wintun/LICENSE.txt','Wintun-LICENSE.txt'))) {
                $entry=$zip.GetEntry($pair[0])
                [IO.Compression.ZipFileExtensions]::ExtractToFile($entry,(Join-Path $binary $pair[1]))
            }
        } finally { $zip.Dispose() }
    }
    Copy-Item -LiteralPath $sourceZip -Destination $binary
    $binaryZip = Join-Path $staging "$name-$desktopType.zip"
    [IO.Compression.ZipFile]::CreateFromDirectory($binary, $binaryZip)
    foreach ($archive in $sourceZip, $binaryZip) {
        $destination = Join-Path $outDir (Split-Path -Leaf $archive)
        [IO.File]::Copy($archive, $destination, $false)
        Get-FileHash -Algorithm SHA256 -LiteralPath $destination
    }
}
finally {
    $resolvedStage = [IO.Path]::GetFullPath($staging)
    if ((Split-Path -Parent $resolvedStage) -eq $outDir -and
        (Split-Path -Leaf $resolvedStage) -match '^\.pack-[0-9a-f]{32}$') {
        Remove-Item -LiteralPath $resolvedStage -Force -Recurse
    }
}
