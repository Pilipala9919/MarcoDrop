[CmdletBinding(DefaultParameterSetName = 'Hardware')]
param(
    [Parameter(ParameterSetName = 'Bundle', Mandatory = $true)]
    [switch]$VerifyBundleOnly,
    [Parameter(ParameterSetName = 'Runtime', Mandatory = $true)]
    [switch]$CheckRuntimeOnly,
    [Parameter(ParameterSetName = 'Hardware')]
    [switch]$PreflightOnly,
    [Parameter(ParameterSetName = 'Hardware')]
    [switch]$SendPhotoVideo,
    [Parameter(ParameterSetName = 'Hardware')]
    [switch]$ReceiveAcceptance,
    [Parameter(ParameterSetName = 'Hardware')]
    [string]$SendFile,
    [Parameter(ParameterSetName = 'Hardware')]
    [string]$SendFilesBase64,
    [Parameter(ParameterSetName = 'Hardware')]
    [switch]$StopNekoDropService,
    [Parameter(ParameterSetName = 'Hardware')]
    [string]$ExpectedMediaManifest
)

$ErrorActionPreference = 'Stop'
if (-not $ExpectedMediaManifest) {
    $ExpectedMediaManifest = Join-Path $PSScriptRoot 'Preview78-expected-media.json'
}
if ($PSCmdlet.ParameterSetName -eq 'Bundle' -and -not $VerifyBundleOnly) {
    throw 'Use -VerifyBundleOnly to check the delivery files offline.'
}
if ($PSCmdlet.ParameterSetName -eq 'Runtime' -and !$CheckRuntimeOnly) { throw 'Use -CheckRuntimeOnly to check prerequisites.' }

$edition = if ('__DISTRIBUTION_EDITION__' -ceq 'Lite') { 'Lite' } else { 'Full' }
function Test-X64RuntimeImage([string]$Path) {
    if (!(Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
    $reader = [IO.BinaryReader]::new([IO.File]::OpenRead($Path))
    try {
        if ($reader.BaseStream.Length -lt 64 -or $reader.ReadUInt16() -ne 0x5A4D) { return $false }
        $reader.BaseStream.Position = 60
        $header = $reader.ReadInt32()
        if ($header -lt 0 -or $header -gt $reader.BaseStream.Length-6) { return $false }
        $reader.BaseStream.Position = $header
        return ($reader.ReadUInt32() -eq 0x4550 -and $reader.ReadUInt16() -eq 0x8664)
    } finally { $reader.Dispose() }
}
function Get-X64DesktopRuntime([string]$Root) {
    $coreDir = Join-Path $Root 'shared/Microsoft.NETCore.App'
    $wpfDir = Join-Path $Root 'shared/Microsoft.WindowsDesktop.App'
    $fxrDir = Join-Path $Root 'host/fxr'
    $core = Get-ChildItem -LiteralPath $coreDir -Directory -ErrorAction SilentlyContinue |
        Where-Object Name -Match '^8\.0\.[0-9]+$' | Sort-Object { [version]$_.Name } -Descending | Select-Object -First 1
    $desktop = Get-ChildItem -LiteralPath $wpfDir -Directory -ErrorAction SilentlyContinue |
        Where-Object Name -Match '^8\.0\.[0-9]+$' | Sort-Object { [version]$_.Name } -Descending | Select-Object -First 1
    $fxr = Get-ChildItem -LiteralPath $fxrDir -Directory -ErrorAction SilentlyContinue |
        Where-Object Name -Match '^\d+\.\d+\.\d+$' | Sort-Object { [version]$_.Name } -Descending | Select-Object -First 1
    if (!$core -or !$desktop -or !$fxr -or [version]$fxr.Name -lt [version]'8.0.0' -or
        !(Test-X64RuntimeImage (Join-Path $core.FullName 'coreclr.dll')) -or
        !(Test-X64RuntimeImage (Join-Path $fxr.FullName 'hostfxr.dll')) -or
        !(Test-Path -LiteralPath (Join-Path $desktop.FullName 'PresentationFramework.dll') -PathType Leaf)) { return }
    $config = Join-Path $desktop.FullName 'Microsoft.WindowsDesktop.App.runtimeconfig.json'
    if (!(Test-Path -LiteralPath $config -PathType Leaf)) { return }
    $need = (Get-Content -Raw -LiteralPath $config | ConvertFrom-Json).runtimeOptions.framework
    if ($need.name -cne 'Microsoft.NETCore.App' -or $need.version -notmatch '^8\.0\.[0-9]+$' -or
        [version]$core.Name -lt [version]$need.version) { return }
    [pscustomobject]@{ Root=$Root; Version=$desktop.Name; Core=$core.FullName; Desktop=$desktop.FullName; HostFxr=$fxr.FullName }
}
function Get-DailyRuntimeStatus([string]$Edition) {
    $url = 'https://dotnet.microsoft.com/download/dotnet/8.0'
    if ($Edition -ceq 'Full') {
        return [pscustomobject]@{ Edition='Full'; Ready=$true; Message='完整离线版已自带 .NET 桌面运行时。'; Runtime=$null; DownloadPage=$null }
    }
    $programFiles = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
    $candidates = @()
    foreach ($key in 'HKLM:/SOFTWARE/WOW6432Node/dotnet/Setup/InstalledVersions/x64','HKLM:/SOFTWARE/dotnet/Setup/InstalledVersions/x64') {
        $registered = (Get-ItemProperty -LiteralPath $key -Name InstallLocation -ErrorAction SilentlyContinue).InstallLocation
        if ($registered) { $candidates += $registered }
    }
    $candidates += Join-Path $programFiles 'dotnet'
    foreach ($candidate in ($candidates | Select-Object -Unique)) {
        $root = [IO.Path]::GetFullPath($candidate).TrimEnd('\')
        if (!$root.StartsWith($programFiles.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase)) { continue }
        try { $runtime = Get-X64DesktopRuntime $root } catch { $runtime = $null }
        if ($runtime) { return [pscustomobject]@{ Edition='Lite'; Ready=$true; Runtime=$runtime; DownloadPage=$url
            Message="精简版已检测到 Microsoft Windows Desktop Runtime $($runtime.Version) (x64)。" } }
    }
    [pscustomobject]@{ Edition='Lite'; Ready=$false; Runtime=$null; DownloadPage=$url
        Message="精简版需要 .NET 8 Windows 桌面运行时 (x64)。请前往微软官方下载页 $url ，选择 Windows Desktop Runtime 8.0.x 的 x64 安装程序，安装到默认系统目录后重试。也可以改用完整离线版。" }
}
$runtimeStatus = $null
if ($CheckRuntimeOnly -or (!$VerifyBundleOnly -and $edition -ceq 'Lite')) {
    $runtimeStatus = Get-DailyRuntimeStatus $edition
    if ($CheckRuntimeOnly) { return $runtimeStatus }
    if (!$runtimeStatus.Ready) { throw $runtimeStatus.Message }
}

# =============================================================================
# 0. Strict 64-bit Administrator Check (Zero Privilege Bypass)
# =============================================================================
if (-not $VerifyBundleOnly -and -not [Environment]::Is64BitProcess) {
    throw 'Must run inside a 64-bit PowerShell process.'
}
if (-not $VerifyBundleOnly) {
    $principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Must run inside an elevated 64-bit Administrator PowerShell window.'
    }
}

$releaseVersion = '0.1.0-preview.78'
$stableRelease = $releaseVersion -match '^\d+\.\d+\.\d+$'
$supportsSendTest = $stableRelease -or [int]($releaseVersion.Split('.')[-1]) -ge 79
$dailyUse = $stableRelease -and !$SendPhotoVideo -and !$ReceiveAcceptance
if ($SendPhotoVideo -and !$supportsSendTest) {
    throw 'SendPhotoVideo requires the desktop sender evidence in preview.79 or newer.'
}
if ($SendPhotoVideo -and $ReceiveAcceptance) { throw '发送和接收样本验收请分两次启动。' }
if ($PSBoundParameters.ContainsKey('ExpectedMediaManifest') -and ($dailyUse -or $SendPhotoVideo)) {
    throw '收件样本清单仅用于 -ReceiveAcceptance。'
}
function Get-DailySendPaths([string]$Single, [string]$Encoded) {
    if ($Single -and $Encoded) { throw '请选择一种发件参数。' }
    $paths = @()
    if ($Encoded) {
        $json = [Text.UTF8Encoding]::new($false,$true).GetString([Convert]::FromBase64String($Encoded))
        if (!$json.TrimStart().StartsWith('[')) { throw '发件参数必须为文件列表。' }
        $decoded = ConvertFrom-Json -InputObject $json
        $paths = @($decoded)
        if ($paths.Count -lt 1 -or $paths.Count -gt 64) { throw '一次可选择 1 至 64 个文件。' }
    } elseif ($Single) { $paths = @($Single) }
    foreach ($path in $paths) {
        if ($path -isnot [string] -or $path -notmatch '^(?:[a-z]:[\\/]|\\\\[^\\]+\\[^\\]+)' -or
            $path -match '^\\\\[?.]\\|["<>|*?]|[\\/]$') { throw '请选择带完整路径的文件。' }
        # The desktop checks existence, type and access using the ordinary user's token.
        [IO.Path]::GetFullPath($path)
    }
}
$dailySendPaths = @()
if ($PSBoundParameters.ContainsKey('SendFile') -or $PSBoundParameters.ContainsKey('SendFilesBase64')) {
    if (!$dailyUse -or (!$SendFile -and !$SendFilesBase64)) { throw '请从日用入口选择要发送的文件。' }
    $dailySendPaths = @(Get-DailySendPaths $SendFile $SendFilesBase64)
}
$frozenCandRoot = $PSScriptRoot
$frozenSrcZip   = Join-Path $frozenCandRoot 'MarcoDrop-0.1.0-preview.78-source.zip'
$frozenDeskZip  = Join-Path $frozenCandRoot 'MarcoDrop-0.1.0-preview.78-win-x64.zip'
if ($edition -ceq 'Lite') { $frozenDeskZip = Join-Path $frozenCandRoot "MarcoDrop-$releaseVersion-win-x64-lite.zip" }
$frozenUmdfRoot = Join-Path $frozenCandRoot 'MarcoDrop-AX101-UMDF233-AWDL-Radio-0.1.0.67'
$frozenPkgSrc   = Join-Path $frozenUmdfRoot 'package'
$frozenCerSrc   = Join-Path $frozenUmdfRoot 'MarcoDropAx101Firmware-0.1.0.67-ephemeral.cer'

$expectedDigests = [ordered]@{
    SourceZip     = @{ Path = $frozenSrcZip; Expected = '6C733F87D941A489A0B3C83066FA2A4112C2B69DCDCECE48A341518142BFA3CB' }
    DesktopWinX64 = @{ Path = $frozenDeskZip; Expected = 'FE10E44ADBFC6A86E591DC2A004FDF07F50AE8FD35B41C50B686E0294D973F8D' }
    Cer           = @{ Path = $frozenCerSrc; Expected = 'DDC0F537ED0E3B4963C2BDA4F60C700FD5CA7AC191F12565561D8D901BEC5D4E' }
    Cat           = @{ Path = (Join-Path $frozenPkgSrc 'marcodropax101firmware.cat'); Expected = '820A57F9443BE9F73A661E6328652938AEB9A8B0827BE40BCA8C0DCA45E47C7B' }
    Dll           = @{ Path = (Join-Path $frozenPkgSrc 'MarcoDropAx101Firmware.dll'); Expected = '43A79DB107FD0F3083D934D43F0A889271B5B30E3B1F2D1399D66E2805EEA7EF' }
    Inf           = @{ Path = (Join-Path $frozenPkgSrc 'MarcoDropAx101Firmware.inf'); Expected = '2D46388AF4BFC4393495C08365F2C320F562053CD4E0951BC708606A543B89E9' }
    Firmware      = @{ Path = (Join-Path $frozenPkgSrc 'iwlwifi-so-a0-hr-b0-89.ucode'); Expected = 'AC8744414535EDA690ADEC05EA812DE15DEAAEB9AED575506A9268419A0E0158' }
    FirmwareLicense = @{ Path = (Join-Path $frozenPkgSrc 'LICENCE.iwlwifi_firmware'); Expected = '16D5040C7CF851FC693B7542E20870935B99802533EA1BFD231C377A2305E5C5' }
    MediaVerifier = @{ Path = (Join-Path $frozenCandRoot 'Test-AirDropMediaAcceptance.ps1'); Expected = 'DEF44FF8A5149882D121577B3E0A08DA60ECA9F6DF034B33665A74CE7F4032F6' }
    ReferenceMedia = @{ Path = (Join-Path $frozenCandRoot 'Preview78-expected-media.json'); Expected = '2EC84823AAA224E45C1BBA57F55E6D3B2C86FB94D98B347AB5E80E429615C763' }
}
$expectedWintunSha256 = 'E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE'

# Verify the same frozen inputs for a live run and a read-only bundle check.
$lockedInputs = @{}
$runtimeEnvironment = @{}
try {
Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
$digestAudit = [ordered]@{}
foreach ($k in $expectedDigests.Keys) {
    $entry = $expectedDigests[$k]
    if (-not (Test-Path -LiteralPath $entry.Path -PathType Leaf)) {
        throw "Frozen input missing ($k): $($entry.Path)"
    }
    $stream = [IO.File]::Open($entry.Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    $lockedInputs[$k] = $stream
    $actual = (Get-FileHash -Algorithm SHA256 -InputStream $stream).Hash.ToUpperInvariant()
    $stream.Position = 0
    if ($actual -cne $entry.Expected) {
        throw "Frozen input SHA-256 mismatch ($k): got $actual, expected $($entry.Expected)"
    }
    $digestAudit[$k] = [ordered]@{ Path = $entry.Path; Sha256 = $actual; Verified = $true }
}

if ($VerifyBundleOnly) {
    $archiveDependencies = [ordered]@{
        $frozenSrcZip = @('tools/Ax101Identity/IntelHandback.ps1', 'tools/Ax101Identity/IntelHandback.cs',
            'tools/Ax101Identity/Watch-RoundTrip.ps1', 'tools/Ax101UserRadio/Invoke-AwdlRadioSession.ps1',
            'tools/Ax101UserRadio/Read-Probe.ps1', 'tools/Ax101UserRadio/Verify-Package.ps1',
            'tools/Ax101UserRadio/PackageCatalog.cs', 'tools/Ax101UserRadio/ProbePackageStore.ps1')
        $frozenDeskZip = @('MarcoDrop.exe', 'MarcoDrop.runtimeconfig.json', 'wintun.dll')
    }
    if ($supportsSendTest) {
        $archiveDependencies[$frozenSrcZip] += @('tools/Ax101UserRadio/Test-AirDropSendAcceptance.ps1',
            'tests/SendMedia/MarcoDrop-photo.png', 'tests/SendMedia/MarcoDrop-video.mp4')
    }
    if ($stableRelease) {
        $runtimeFiles = @('hostfxr.dll','hostpolicy.dll','coreclr.dll','PresentationFramework.dll','System.Private.CoreLib.dll')
        $runtimeLicenses = @('licenses/Microsoft.NETCore.App-LICENSE.txt','licenses/Microsoft.NETCore.App-THIRD-PARTY-NOTICES.txt',
            'licenses/Microsoft.WindowsDesktop.App-LICENSE.txt')
        $archiveDependencies[$frozenDeskZip] += @('Wintun-LICENSE.txt','THIRD-PARTY-NOTICES.txt','docs/AX101-development.md')
        if ($edition -ceq 'Full') { $archiveDependencies[$frozenDeskZip] += $runtimeFiles + $runtimeLicenses }
        $archiveDependencies[$frozenSrcZip] += @('docs/AX101-development.md','tools/Ax101UserRadio/Install-DailyDesktop.ps1','tests/SendMedia/New-ReceiveSamples.ps1')
    }
    foreach ($archivePath in $archiveDependencies.Keys) {
        $zip = [IO.Compression.ZipFile]::OpenRead($archivePath)
        try {
            $entries = @($zip.Entries | ForEach-Object { $_.FullName.Replace('\', '/') })
            foreach ($dependency in $archiveDependencies[$archivePath]) {
                if ($dependency -cnotin $entries) { throw "Missing $dependency in $archivePath" }
            }
            if ($stableRelease -and $archivePath -ceq $frozenDeskZip) {
                $reader = [IO.StreamReader]::new($zip.GetEntry('MarcoDrop.runtimeconfig.json').Open())
                try { $runtime = ($reader.ReadToEnd() | ConvertFrom-Json).runtimeOptions } finally { $reader.Dispose() }
                if ($edition -ceq 'Lite') {
                    $frameworks = @($runtime.frameworks)
                    if ($runtime.includedFrameworks -or @($runtimeFiles + $runtimeLicenses | Where-Object { $_ -cin $entries }).Count) {
                        throw 'Lite archive contains a bundled runtime or runtime-pack license.'
                    }
                } else {
                    $frameworks = @($runtime.includedFrameworks)
                    if ($runtime.frameworks -or $runtime.framework) { throw 'Full archive unexpectedly requires an installed runtime.' }
                }
                $names = @($frameworks | Where-Object { $_.version -match '^8\.0\.[0-9]+$' } | ForEach-Object name)
                if ('Microsoft.WindowsDesktop.App' -cnotin $names -or 'Microsoft.NETCore.App' -cnotin $names) {
                    throw "Invalid runtimeconfig for $edition. Expected both .NET 8 Windows x64 frameworks."
                }
                $wintun = $zip.GetEntry('wintun.dll').Open()
                $sha = [Security.Cryptography.SHA256]::Create()
                try { $wintunHash = [BitConverter]::ToString($sha.ComputeHash($wintun)).Replace('-','') } finally { $sha.Dispose(); $wintun.Dispose() }
                if ($wintunHash -cne $expectedWintunSha256) { throw 'Wintun DLL SHA-256 mismatch.' }
            }
        } finally { $zip.Dispose() }
    }
    [pscustomobject]@{ BundleDirectory = $frozenCandRoot; VerifiedInputs = $digestAudit.Count; ArchiveDependenciesPresent = $true; Edition=$edition; Release=$releaseVersion }
    return
}

# Only the verified source archive supplies the installer; the working copy lives in memory.
if ($stableRelease -and (!$PreflightOnly -or $edition -ceq 'Lite')) {
    $archive = [IO.Compression.ZipArchive]::new($lockedInputs.SourceZip,[IO.Compression.ZipArchiveMode]::Read,$true)
    try {
        $member = $archive.Entries | Where-Object { $_.FullName.Replace('\','/') -ceq 'tools/Ax101UserRadio/Install-DailyDesktop.ps1' }
        $reader = [IO.StreamReader]::new($member.Open())
        try { . ([scriptblock]::Create($reader.ReadToEnd())) } finally { $reader.Dispose() }
    } finally { $archive.Dispose() }
}
if ($edition -ceq 'Lite') {
    $systemRuntime = $runtimeStatus.Runtime
    $programFiles = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
    foreach ($selected in $systemRuntime.Core,$systemRuntime.Desktop,$systemRuntime.HostFxr) {
        $dir = Get-Item -LiteralPath $selected
        while ($dir.FullName -ine $programFiles) {
            Assert-DailyInstallItem $dir
            $dir = $dir.Parent
            if (!$dir) { throw '无法验证 .NET 系统安装路径。' }
        }
        Assert-DailyInstallItem $dir
        Get-DailyInstallTree $selected | Out-Null
    }
    # The elevated apphost must use the trusted system runtime checked above.
    foreach ($setting in @{
        DOTNET_ROOT_X64=$systemRuntime.Root; DOTNET_ROOT=$systemRuntime.Root; DOTNET_MULTILEVEL_LOOKUP='0';
        DOTNET_ROLL_FORWARD='LatestPatch'; DOTNET_ROLL_FORWARD_TO_PRERELEASE='0'; DOTNET_STARTUP_HOOKS=$null;
        DOTNET_ADDITIONAL_DEPS=$null; DOTNET_SHARED_STORE=$null; CORECLR_ENABLE_PROFILING='0'; COR_ENABLE_PROFILING='0'
    }.GetEnumerator()) {
        $runtimeEnvironment[$setting.Key] = [Environment]::GetEnvironmentVariable($setting.Key,'Process')
        [Environment]::SetEnvironmentVariable($setting.Key,$setting.Value,'Process')
    }
}
if ($stableRelease -and !$PreflightOnly) {
    $installedDirectory = Install-DailyDesktop -BundleRoot $frozenCandRoot -Launcher $PSCommandPath -Digests $expectedDigests -Version $releaseVersion -Edition $edition
    $installedEntry = Join-Path $installedDirectory 'Run-MarcoDrop.ps1'
    if (![string]::Equals($PSCommandPath, $installedEntry, [StringComparison]::OrdinalIgnoreCase)) {
        & $installedEntry @PSBoundParameters
        exit $LASTEXITCODE
    }
}

$dailyMutex = $null
try {
if ($stableRelease) {
    $created = $false
    $dailyMutex = [Threading.Mutex]::new($true, 'Global\MarcoDrop.AX101.ManagedLifecycle', [ref]$created)
    if (!$created) {
        if ($dailyUse -and !$PreflightOnly) {
            $forward = @('--forward-daily')
            if ($dailySendPaths.Count) { $forward += @('--send') + $dailySendPaths }
            # The validated Windows file paths cannot contain quotes or end in a directory separator.
            $arguments = ($forward | ForEach-Object { '"' + $_ + '"' }) -join ' '
            $process = Start-Process -FilePath (Join-Path $installedDirectory 'app/MarcoDrop.exe') -ArgumentList $arguments -PassThru -Wait
            if ($process.ExitCode -eq 0) { exit 0 }
        }
        throw '已有一个 MarcoDrop 无线会话正在启动、运行或恢复。请稍后在现有工作区中重试。'
    }
}

# Pre-check NekoDropService and user-mode nekodrop*/awdld processes before creating run artifacts
$nekoSvc = Get-Service -Name 'NekoDropService' -ErrorAction SilentlyContinue
if ($null -ne $nekoSvc -and $nekoSvc.Status -ne 'Stopped') {
    if ($StopNekoDropService) {
        Write-Host '[Prep] Stopping conflicting NekoDropService as explicitly requested via -StopNekoDropService...' -ForegroundColor Yellow
        Stop-Service -Name 'NekoDropService' -Force -ErrorAction Stop
        $nekoSvc.WaitForStatus('Stopped', [timespan]::FromSeconds(15))
    } else {
        throw "Preflight blocker: NekoDropService is currently '$($nekoSvc.Status)'. Stop it first ('Stop-Service NekoDropService') or re-run with -StopNekoDropService."
    }
}
if ($StopNekoDropService) {
    $staleNeko = @(Get-CimInstance Win32_Process -Filter "Name LIKE 'nekodrop%' OR Name='awdld.exe'" -Property ProcessId,Name,ExecutablePath -ErrorAction SilentlyContinue)
    foreach ($np in $staleNeko) {
        Write-Host "[Prep] Stopping conflicting process $($np.Name) (PID=$($np.ProcessId))..." -ForegroundColor Yellow
        Stop-Process -Id ([int]$np.ProcessId) -Force -ErrorAction SilentlyContinue
    }
    $runningMd = @(Get-Process -Name 'MarcoDrop' -ErrorAction SilentlyContinue)
    if ($runningMd.Count -eq 0) {
        foreach ($staleFw in @(Get-NetFirewallRule -DisplayName 'MarcoDrop-AX101-Session-*-ICMPv6' -ErrorAction SilentlyContinue)) {
            Write-Host "[Prep] Cleaning stale prior-session ICMPv6 firewall rule $($staleFw.DisplayName)..." -ForegroundColor Yellow
            Remove-NetFirewallRule -Name $staleFw.Name -ErrorAction SilentlyContinue
        }
    }
    $runningMd = @(Get-Process -Name 'MarcoDrop' -ErrorAction SilentlyContinue)
    if ($runningMd.Count -eq 0) {
        foreach ($staleFw in @(Get-NetFirewallRule -DisplayName 'MarcoDrop-AX101-Session-*-ICMPv6' -ErrorAction SilentlyContinue)) {
            Write-Host "[Prep] Cleaning stale prior-session ICMPv6 firewall rule $($staleFw.DisplayName)..." -ForegroundColor Yellow
            Remove-NetFirewallRule -Name $staleFw.Name -ErrorAction SilentlyContinue
        }
    }
}

# Create dedicated ACL-protected working directory
$runStamp = [datetime]::Now.ToString('yyyyMMdd-HHmmss')
$runRoot = Join-Path $frozenCandRoot "run-$runStamp"
New-Item -ItemType Directory -Path $runRoot -ErrorAction Stop | Out-Null

$acl = Get-Acl -LiteralPath $runRoot
$acl.SetAccessRuleProtection($true, $false)
foreach ($existingRule in @($acl.Access)) { [void]$acl.RemoveAccessRule($existingRule) }
$inheritFlags = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
$propFlags    = [Security.AccessControl.PropagationFlags]::None
$allowType    = [Security.AccessControl.AccessControlType]::Allow
$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]'S-1-5-18', 'FullControl', $inheritFlags, $propFlags, $allowType))
$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]'S-1-5-32-544', 'FullControl', $inheritFlags, $propFlags, $allowType))
$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]'S-1-5-32-545', 'ReadAndExecute', $inheritFlags, $propFlags, $allowType))
Set-Acl -LiteralPath $runRoot -AclObject $acl

$transcriptPath = Join-Path $runRoot 'execution-transcript.log'
Start-Transcript -LiteralPath $transcriptPath -Force | Out-Null

function Get-ProgramDataSessionStateSummary([string]$ProgDir) {
    $progItems = @()
    $pendingWatchdogs = [System.Collections.Generic.List[string]]::new()
    $activeOrNonCompleted = [System.Collections.Generic.List[string]]::new()
    if (-not [string]::IsNullOrWhiteSpace($ProgDir) -and (Test-Path -LiteralPath $ProgDir -PathType Container)) {
        $progItems = @(Get-ChildItem -LiteralPath $ProgDir -Force -ErrorAction SilentlyContinue | Sort-Object Name | ForEach-Object {
            $parsed = $null
            if ($_.Name -like 'MarcoDrop-AX101-Watchdog-*') {
                $pendingWatchdogs.Add($_.Name)
            }
            if ($_.Extension -eq '.json') {
                try {
                    $parsed = Get-Content -LiteralPath $_.FullName -Raw | ConvertFrom-Json
                    $isActive = ($null -ne $parsed.PSObject.Properties['Active'] -and [bool]$parsed.Active)
                    $stageVal = if ($null -ne $parsed.PSObject.Properties['Stage']) { [string]$parsed.Stage } else { '' }
                    if ($isActive -or ($stageVal -cne 'Completed')) {
                        $activeOrNonCompleted.Add("$($_.Name)(Active=$isActive,Stage=$stageVal)")
                    }
                } catch {
                    $activeOrNonCompleted.Add("$($_.Name)(ParseError)")
                }
            }
            [ordered]@{ Name = $_.Name; Length = $_.Length; LastWriteTimeUtc = $_.LastWriteTimeUtc.ToString('o'); Content = $parsed }
        })
    }
    return [ordered]@{
        Files = $progItems
        WatchdogManifests = $pendingWatchdogs.ToArray()
        ActiveOrNonCompleted = $activeOrNonCompleted.ToArray()
    }
}

function Get-HostInventorySnapshot([string]$Label, [string]$ProgDirOverride = '') {
    $ax = @(Get-PnpDevice -PresentOnly -InstanceId 'PCI\VEN_8086&DEV_7A70*' -ErrorAction SilentlyContinue)
    $axDetail = $null
    if ($ax.Count -eq 1) {
        $pMap = @{}
        foreach ($prop in @(Get-PnpDeviceProperty -InstanceId $ax[0].InstanceId -KeyName 'DEVPKEY_Device_Service','DEVPKEY_Device_DriverProvider','DEVPKEY_Device_DriverInfPath','DEVPKEY_Device_DriverVersion','DEVPKEY_Device_ProblemCode','DEVPKEY_Device_DevNodeStatus','DEVPKEY_Device_LastArrivalDate' -ErrorAction SilentlyContinue)) {
            $pMap[$prop.KeyName] = if ($prop.Data -is [datetime]) { $prop.Data.ToUniversalTime().ToString('o') } else { $prop.Data }
        }
        $axDetail = [ordered]@{
            InstanceId = $ax[0].InstanceId
            Status = [string]$ax[0].Status
            FriendlyName = [string]$ax[0].FriendlyName
            Service = $pMap['DEVPKEY_Device_Service']
            DriverProvider = $pMap['DEVPKEY_Device_DriverProvider']
            DriverInfPath = $pMap['DEVPKEY_Device_DriverInfPath']
            DriverVersion = $pMap['DEVPKEY_Device_DriverVersion']
            ProblemCode = $pMap['DEVPKEY_Device_ProblemCode']
            DevNodeStatus = $pMap['DEVPKEY_Device_DevNodeStatus']
            LastArrivalUtc = $pMap['DEVPKEY_Device_LastArrivalDate']
        }
    }
    $physAdapters = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | ForEach-Object {
        [ordered]@{ Name = $_.Name; Description = $_.InterfaceDescription; PnPDeviceID = $_.PnPDeviceID; MediaType = $_.MediaType; Status = [string]$_.Status; LinkSpeed = [string]$_.LinkSpeed }
    })
    $wlanOut = @(& "$env:SystemRoot\System32\netsh.exe" wlan show drivers 2>&1 | ForEach-Object { "$_" })
    $wlanRc = $LASTEXITCODE
    $pnpRaw = @(& "$env:SystemRoot\System32\pnputil.exe" /enum-drivers 2>&1 | ForEach-Object { "$_" })
    $oemBlocks = [System.Collections.Generic.List[object]]::new()
    $curPub = $null; $curOrig = $null; $curProv = $null; $curVer = $null
    foreach ($ln in $pnpRaw) {
        if ($ln -match '^\s*(?:Published Name|发布名称)\s*:\s*(oem[0-9]+\.inf)\s*$') {
            if ($curPub) { $oemBlocks.Add([ordered]@{ PublishedName = $curPub; OriginalName = $curOrig; Provider = $curProv; Version = $curVer }) }
            $curPub = $Matches[1].ToLowerInvariant(); $curOrig = $null; $curProv = $null; $curVer = $null
        } elseif ($ln -match '^\s*(?:Original Name|原始名称)\s*:\s*(.+?)\s*$') { $curOrig = $Matches[1] }
        elseif ($ln -match '^\s*(?:Provider Name|提供程序名称)\s*:\s*(.+?)\s*$') { $curProv = $Matches[1] }
        elseif ($ln -match '^\s*(?:Driver Version|驱动程序版本)\s*:\s*(.+?)\s*$') { $curVer = $Matches[1] }
    }
    if ($curPub) { $oemBlocks.Add([ordered]@{ PublishedName = $curPub; OriginalName = $curOrig; Provider = $curProv; Version = $curVer }) }
    $mdDriverHits = @($oemBlocks | Where-Object {
        ($_.OriginalName -match 'marcodrop') -or ($_.Provider -match 'MarcoDrop')
    })

    $certList = {
        param([string]$StorePath)
        @(Get-ChildItem -Path $StorePath -ErrorAction SilentlyContinue |
            Where-Object { $_.Subject -match 'MarcoDrop' } |
            ForEach-Object { [ordered]@{ Thumbprint = $_.Thumbprint; Subject = $_.Subject } })
    }
    $certsRoot = & $certList 'Cert:\LocalMachine\Root'
    $certsPub  = & $certList 'Cert:\LocalMachine\TrustedPublisher'
    $certsCu   = & $certList 'Cert:\CurrentUser\My'

    $progDir = if (-not [string]::IsNullOrWhiteSpace($ProgDirOverride)) { $ProgDirOverride } else { Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'MarcoDrop\Ax101SessionState' }
    $progSummary = Get-ProgramDataSessionStateSummary $progDir
    $tempLegacy = @(Get-ChildItem -LiteralPath $env:TEMP -Filter 'MarcoDrop-AX101-*' -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
    $residualFw = @(Get-NetFirewallRule -DisplayName 'MarcoDrop-AX101-Session-*' -ErrorAction SilentlyContinue | ForEach-Object { $_.DisplayName })
    $sb = $null
    try { $sb = [bool](Confirm-SecureBootUEFI) } catch { $sb = ((Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' -Name UEFISecureBootEnabled -ErrorAction SilentlyContinue).UEFISecureBootEnabled -eq 1) }

    return [ordered]@{
        Label = $Label
        Utc = [datetime]::UtcNow.ToString('o')
        Is64BitProcess = [Environment]::Is64BitProcess
        ElevatedAdmin = $true
        PowerShellVersion = $PSVersionTable.PSVersion.ToString()
        SecureBoot = $sb
        Ax101Count = $ax.Count
        Ax101 = $axDetail
        PhysicalAdapters = $physAdapters
        WlanShowDriversExitCode = $wlanRc
        WlanShowDriversHas80211ax = [bool]($wlanOut -match '802\.11ax')
        DriverStoreOemCount = $oemBlocks.Count
        DriverStoreOemPublishedNames = @($oemBlocks | ForEach-Object { $_.PublishedName } | Sort-Object)
        DriverStoreMarcoDropHits = $mdDriverHits
        CertsLocalMachineRoot = $certsRoot
        CertsLocalMachineTrustedPublisher = $certsPub
        CertsCurrentUserMy = $certsCu
        ProgramDataSessionStateDir = $progDir
        ProgramDataSessionStateFiles = $progSummary.Files
        ProgramDataWatchdogManifests = $progSummary.WatchdogManifests
        ProgramDataActiveOrNonCompleted = $progSummary.ActiveOrNonCompleted
        TempLegacyFiles = $tempLegacy
        ResidualSessionFirewallRules = $residualFw
    }
}

function Test-HostIntelBaseline($Adapter, $VerifiedBaseline) {
    return ($null -ne $Adapter -and $null -ne $VerifiedBaseline -and
        -not [string]::IsNullOrWhiteSpace($VerifiedBaseline.InstanceId) -and
        $VerifiedBaseline.Provider -in @('Intel', 'Intel Corporation') -and
        $VerifiedBaseline.Service -ieq 'Netwtw14' -and
        $VerifiedBaseline.Inf -match '^oem[0-9]+\.inf$' -and
        -not [string]::IsNullOrWhiteSpace($VerifiedBaseline.Version) -and
        $Adapter.InstanceId -ieq $VerifiedBaseline.InstanceId -and
        $Adapter.DriverProvider -ieq $VerifiedBaseline.Provider -and
        $Adapter.Service -ieq $VerifiedBaseline.Service -and
        $Adapter.DriverInfPath -ieq $VerifiedBaseline.Inf -and
        $Adapter.DriverVersion -ceq $VerifiedBaseline.Version -and
        $Adapter.Status -ieq 'OK' -and $null -ne $Adapter.ProblemCode -and $Adapter.ProblemCode -eq 0)
}

try {
    Write-Host "========================================================================" -ForegroundColor Cyan
    Write-Host "MarcoDrop $releaseVersion / AX101 0.1.0.67" -ForegroundColor Cyan
    Write-Host "TxPolicy: FirmwareLarAuto (5 GHz Ch 149 + 256-Slot Ring + Pure TCP ACK Coalescing + Non-Blocking Backpressure)" -ForegroundColor Cyan
    Write-Host "Run Directory (Admin/SYSTEM Write-Only): $runRoot" -ForegroundColor Cyan
    Write-Host "========================================================================" -ForegroundColor Cyan

    # Stage the verified source, win-x64 desktop and driver package.
    $stagedSrc     = Join-Path $runRoot 'src'
    $stagedDesktop = Join-Path $runRoot 'desktop'
    $stagedPkg     = Join-Path $runRoot 'package-0.1.0.67'
    $stagedCer     = Join-Path $runRoot 'MarcoDropAx101Firmware-0.1.0.67-ephemeral.cer'
    function Expand-PinnedArchive([IO.Stream]$Stream,[string]$Destination) {
        $Stream.Position = 0
        $zip = [IO.Compression.ZipArchive]::new($Stream,[IO.Compression.ZipArchiveMode]::Read,$true)
        try { [IO.Compression.ZipFileExtensions]::ExtractToDirectory($zip,$Destination) } finally { $zip.Dispose() }
    }
    Expand-PinnedArchive $lockedInputs.SourceZip $stagedSrc
    if ($dailyUse -and !$PreflightOnly) { $stagedDesktop = Join-Path $installedDirectory 'app' }
    else { Expand-PinnedArchive $lockedInputs.DesktopWinX64 $stagedDesktop }
    New-Item -ItemType Directory -Path $stagedPkg -Force | Out-Null
    foreach ($pkgMember in @('marcodropax101firmware.cat', 'MarcoDropAx101Firmware.dll', 'MarcoDropAx101Firmware.inf', 'iwlwifi-so-a0-hr-b0-89.ucode', 'LICENCE.iwlwifi_firmware')) {
        Copy-Item -LiteralPath (Join-Path $frozenPkgSrc $pkgMember) -Destination $stagedPkg -Force
    }
    Copy-Item -LiteralPath $frozenCerSrc -Destination $stagedCer -Force

    $stagedDesktopExe = Join-Path $stagedDesktop 'MarcoDrop.exe'
    $stagedWintun     = Join-Path $stagedDesktop 'wintun.dll'
    if (-not (Test-Path -LiteralPath $stagedDesktopExe -PathType Leaf)) { throw "Missing MarcoDrop.exe in $stagedDesktop" }
    if (-not (Test-Path -LiteralPath $stagedWintun -PathType Leaf)) { throw "Missing wintun.dll in $stagedDesktop" }
    $actualWintunSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $stagedWintun).Hash.ToUpperInvariant()
    if ($actualWintunSha -cne $expectedWintunSha256) { throw "Staged wintun.dll SHA-256 mismatch: $actualWintunSha" }

    $stagedCerSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $stagedCer).Hash.ToUpperInvariant()
    $stagedCatSha = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $stagedPkg 'marcodropax101firmware.cat')).Hash.ToUpperInvariant()
    if ($stagedCerSha -cne $expectedDigests.Cer.Expected -or $stagedCatSha -cne $expectedDigests.Cat.Expected) {
        throw 'Staged CER or CAT hash mismatch after staging!'
    }

    $handbackScript = Join-Path $stagedSrc 'tools\Ax101Identity\IntelHandback.ps1'
    $sessionScript  = Join-Path $stagedSrc 'tools\Ax101UserRadio\Invoke-AwdlRadioSession.ps1'
    $baselinePath   = Join-Path $runRoot 'intel-baseline-preview78.json'
    $hbCheckPath    = Join-Path $runRoot 'handback-baseline-check.json'
    $preflightPath  = Join-Path $runRoot 'preflight-preview78.json'
    $liveReportPath = Join-Path $runRoot 'live-airdrop-preview78.json'
    $beforePath     = Join-Path $runRoot 'host-before.json'
    $afterPath      = Join-Path $runRoot 'host-after.json'
    $diffPath       = Join-Path $runRoot 'before-after-diff.json'
    $acceptPath     = Join-Path $runRoot 'acceptance-summary.json'

    $digestAudit | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $runRoot 'frozen-inputs-verified.json') -Encoding UTF8
    $mediaCheck = Join-Path $PSScriptRoot 'Test-AirDropMediaAcceptance.ps1'
    $runMediaManifest = Join-Path $runRoot 'expected-media.json'
    $sessionExtras = @{}
    if ($SendPhotoVideo) {
        $outbox = [IO.Directory]::CreateDirectory((Join-Path $runRoot 'outbox')).FullName
        $sendMedia = @(foreach ($sample in 'photo.png','video.mp4') {
            $source = Join-Path $stagedSrc "tests/SendMedia/MarcoDrop-$sample"
            $file = Copy-Item -LiteralPath $source -Destination (Join-Path $outbox "MarcoDrop-$runStamp-$sample") -PassThru
            [pscustomobject]@{ FileName = $file.Name; FullPath = $file.FullName
                Bytes = $file.Length; Sha256 = (Get-FileHash -LiteralPath $file.FullName).Hash }
        })
        $sendMedia | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $runRoot 'expected-send-media.json') -Encoding UTF8
        $sessionExtras['DesktopSendFiles'] = @($sendMedia | ForEach-Object { $_.FullPath })
    } elseif (!$dailyUse) {
        $expectedMedia = & $mediaCheck -ValidateManifestOnly -ExpectedMediaManifest $ExpectedMediaManifest
        $expectedMedia | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $runMediaManifest -Encoding UTF8
    } elseif ($dailySendPaths.Count) {
        $sessionExtras['DesktopSendFiles'] = $dailySendPaths
    }

    Write-Host '[Step 0/3] Capturing host BEFORE snapshot...' -ForegroundColor Cyan
    $hostBefore = Get-HostInventorySnapshot 'Before'
    $hostBefore | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $beforePath -Encoding UTF8
    $preHostBlockers = [System.Collections.Generic.List[string]]::new()
    if ($hostBefore.DriverStoreMarcoDropHits.Count -ne 0) { $preHostBlockers.Add("PreExistingMarcoDropPackages=$($hostBefore.DriverStoreMarcoDropHits.Count)") }
    if ($hostBefore.CertsLocalMachineRoot.Count -ne 0) { $preHostBlockers.Add("PreExistingRootCerts=$($hostBefore.CertsLocalMachineRoot.Count)") }
    if ($hostBefore.CertsLocalMachineTrustedPublisher.Count -ne 0) { $preHostBlockers.Add("PreExistingTrustedPubCerts=$($hostBefore.CertsLocalMachineTrustedPublisher.Count)") }
    if ($hostBefore.CertsCurrentUserMy.Count -ne 0) { $preHostBlockers.Add("PreExistingCurrentUserCerts=$($hostBefore.CertsCurrentUserMy.Count)") }
    if ($hostBefore.ProgramDataWatchdogManifests.Count -ne 0) { $preHostBlockers.Add("PendingWatchdogs=$($hostBefore.ProgramDataWatchdogManifests -join ',')") }
    if ($hostBefore.ProgramDataActiveOrNonCompleted.Count -ne 0) { $preHostBlockers.Add("ActiveOrPendingProgramData=$($hostBefore.ProgramDataActiveOrNonCompleted -join ',')") }
    if ($hostBefore.TempLegacyFiles.Count -ne 0) { $preHostBlockers.Add("TempLegacyFiles=$($hostBefore.TempLegacyFiles -join ',')") }
    if ($hostBefore.ResidualSessionFirewallRules.Count -ne 0) { $preHostBlockers.Add("ResidualSessionFirewallRules=$($hostBefore.ResidualSessionFirewallRules -join ',')") }
    if ($preHostBlockers.Count -gt 0) {
        throw ("Pre-existing MarcoDrop package, certificate, firewall rule, or pending session state detected ($($preHostBlockers -join '; '))! Stopping at preflight. Inspect $beforePath.")
    }

    # =========================================================================
    # Step 1: Read-Only Baseline Capture & Preflight (with DesktopExe)
    # =========================================================================
    Write-Host '[Step 1/3] Capturing Intel baseline (AlreadyIntelNoHandoff) and running read-only preflight...' -ForegroundColor Cyan
    $hbRaw = & $handbackScript -SaveBaseline $baselinePath -Json
    $hbRc = $LASTEXITCODE
    ($hbRaw -join "`n") | Set-Content -LiteralPath $hbCheckPath -Encoding UTF8
    if ($hbRc -ne 0) { throw "IntelHandback.ps1 -SaveBaseline failed ($hbRc): $($hbRaw -join ' ')" }
    $hbObj = ($hbRaw -join "`n") | ConvertFrom-Json
    Write-Host ("  -> IntelHandback: State={0}, CandidateVerified={1}, Service={2}, Inf={3}, Version={4}" -f `
        $hbObj.State, $hbObj.CandidateVerified, $hbObj.IntelService, $hbObj.IntelInf, $hbObj.IntelVersion) -ForegroundColor Green
    if ($hbObj.State -cne 'AlreadyIntelNoHandoff' -or -not [bool]$hbObj.CandidateVerified) {
        throw "Expected AlreadyIntelNoHandoff + CandidateVerified=true, got State=$($hbObj.State), CandidateVerified=$($hbObj.CandidateVerified)."
    }
    $verifiedIntelBaseline = Get-Content -Raw -LiteralPath $baselinePath | ConvertFrom-Json
    if (-not (Test-HostIntelBaseline $hostBefore.Ax101 $verifiedIntelBaseline)) {
        throw 'The checked Intel baseline does not match the original host snapshot; stopping before hardware bind.'
    }

    & $sessionScript `
        -PackageDirectory $stagedPkg `
        -CertificateFile $stagedCer `
        -ExpectedCertificateSha256 $stagedCerSha `
        -ExpectedCatalogSha256 $stagedCatSha `
        -IntelBaseline $baselinePath `
        -DesktopExe $stagedDesktopExe `
        -DailyDesktop:$dailyUse `
        -ReportFile $preflightPath

    if (-not (Test-Path -LiteralPath $preflightPath -PathType Leaf)) {
        throw "Read-only preflight did not produce $preflightPath."
    }
    $preObj = Get-Content -LiteralPath $preflightPath -Raw | ConvertFrom-Json
    $preChecks = [ordered]@{
        DriverVersionIs01067     = ($preObj.Package.DriverVersion -ceq '0.1.0.67')
        CatalogSignatureValid    = [bool]$preObj.Package.CatalogSignatureValid
        DesktopExePinned         = ($preObj.DesktopExe -ceq $stagedDesktopExe)
        HardwareBoundFalse       = (-not [bool]$preObj.HardwareBound)
        NoPriorMarcoDropBinding  = (-not ($preObj.PSObject.Properties['PriorMarcoDropBinding']))
        IntelBeforeHealthy       = ($null -ne $preObj.IntelBefore -and $preObj.IntelBefore.Owner -ceq 'Intel' -and [bool]$preObj.IntelBefore.Healthy -and $preObj.IntelBefore.Service -ceq 'Netwtw14')
        WiredUp                  = [bool]$preObj.WirelessBefore.WiredUp
        WlanDriverResponding     = [bool]$preObj.WirelessBefore.WlanDriverResponding
        SecureBootEnabled        = [bool]$preObj.Environment.SecureBoot
        ZeroConflicts            = (@($preObj.Environment.Conflicts).Count -eq 0)
        ZeroUnidentifiedProcs    = (@($preObj.Environment.UnidentifiedProcesses).Count -eq 0)
    }
    Write-Host '  -> Preflight Gate Summary:' -ForegroundColor Green
    $preChecks.GetEnumerator() | ForEach-Object { Write-Host ("     {0,-28}: {1}" -f $_.Key, $_.Value) }
    $failedPre = @($preChecks.GetEnumerator() | Where-Object { -not $_.Value } | ForEach-Object { $_.Key })
    if ($failedPre.Count -gt 0) {
        throw "Read-only preflight gate failed ($($failedPre -join ', ')); stopping BEFORE hardware bind. Inspect $preflightPath."
    }

    if ($PreflightOnly) {
        Write-Host '[PreflightOnly] All read-only preflight gates PASSED. Stopping before -RunHardwareTest as requested.' -ForegroundColor Green
        exit 0
    }

    # =========================================================================
    # Step 2: Live Interactive Desktop AirDrop Session (H2 + H3)
    # =========================================================================
    Write-Host ''
    Write-Host '========================================================================' -ForegroundColor Yellow
    Write-Host '正在启动隔空投送工作区。' -ForegroundColor Yellow
    if ($SendPhotoVideo) {
        Write-Host 'Windows → iPhone：请解锁目标 iPhone 并启用「所有人，10 分钟」。' -ForegroundColor Yellow
        Write-Host '发件窗口会自动查找附近的设备，测试照片和视频已选好。请核对列表中的目标 iPhone，选中后点「发送」。' -ForegroundColor Yellow
        Write-Host '在 iPhone 点接受，打开新收到的照片并播放视频。接着关闭电脑端主窗口以恢复 Wi-Fi。' -ForegroundColor Yellow
    } elseif ($dailyUse) {
        Write-Host '可以在 iPhone 上向本机投送，也可以在工作区点「发送文件」选择自己的文件。退出无线会话后将恢复 Intel Wi-Fi。' -ForegroundColor Yellow
    } else {
        Write-Host '操作指引（同一轮会话完成 H2 + H3）：' -ForegroundColor Yellow
        Write-Host '  1. 确认 iPhone Wi-Fi 与蓝牙已开启，进入「照片 -> 分享 -> 隔空投送」，开启「所有人，10 分钟」；' -ForegroundColor Yellow
        Write-Host ("  2. 从 iPhone 分两次向 MarcoDrop 发出清单指定的照片 {0} 和大视频 {1}，每次只选一个文件。" -f $expectedMedia.Photo.FileName, $expectedMedia.Video.FileName) -ForegroundColor Yellow
        Write-Host '  3. [H2] 在电脑最前端自动弹出的「接收请求」窗口点击【接收文件】确认落盘；' -ForegroundColor Yellow
        Write-Host '  4. [H3] 两个文件均完成后关闭 MarcoDrop 主窗口，系统将恢复原厂 Intel Wi-Fi 并分别校验两项收件和测速。' -ForegroundColor Yellow
    }
    Write-Host '========================================================================' -ForegroundColor Yellow

    $liveStartUtc = [datetime]::UtcNow.ToString('o')
    $liveErr = $null
    try {
        & $sessionScript `
            -PackageDirectory $stagedPkg `
            -CertificateFile $stagedCer `
            -ExpectedCertificateSha256 $stagedCerSha `
            -ExpectedCatalogSha256 $stagedCatSha `
            -IntelBaseline $baselinePath `
            -DesktopExe $stagedDesktopExe `
            -DailyDesktop:$dailyUse `
            @sessionExtras -ReportFile $liveReportPath `
            -RunHardwareTest
    } catch {
        $liveErr = $_.Exception.GetBaseException().Message
        Write-Host "[WARNING] Live session reported an error (preserving scene without retrying or force-cleaning): $liveErr" -ForegroundColor Red
    }
    $liveEndUtc = [datetime]::UtcNow.ToString('o')

    # =========================================================================
    # Step 3: Post-Test Snapshot, Before/After Diff, AirDiagnostics & Audit
    # =========================================================================
    Write-Host '[Step 3/3] Capturing host AFTER snapshot, before/after diff, AirDiagnostics, and H2/H3 audit...' -ForegroundColor Cyan
    $hostAfter = Get-HostInventorySnapshot 'After'
    $hostAfter | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $afterPath -Encoding UTF8

    $addedOem = @($hostAfter.DriverStoreOemPublishedNames | Where-Object { $_ -notin $hostBefore.DriverStoreOemPublishedNames })
    $removedOem = @($hostBefore.DriverStoreOemPublishedNames | Where-Object { $_ -notin $hostAfter.DriverStoreOemPublishedNames })
    $diffObj = [ordered]@{
        SessionStartUtc = $liveStartUtc
        SessionEndUtc = $liveEndUtc
        InvocationError = $liveErr
        Ax101Before = $hostBefore.Ax101
        Ax101After = $hostAfter.Ax101
        Ax101ServiceMatchesBaseline = ($hostBefore.Ax101.Service -ceq $hostAfter.Ax101.Service)
        Ax101InfMatchesBaseline = ($hostBefore.Ax101.DriverInfPath -ceq $hostAfter.Ax101.DriverInfPath)
        Ax101VersionMatchesBaseline = ($hostBefore.Ax101.DriverVersion -ceq $hostAfter.Ax101.DriverVersion)
        Ax101HealthyAfter = ($hostAfter.Ax101.Status -ceq 'OK' -and $hostAfter.Ax101.ProblemCode -eq 0)
        WlanShowDrivers80211axAfter = $hostAfter.WlanShowDriversHas80211ax
        DriverStoreAddedOemInfs = $addedOem
        DriverStoreRemovedOemInfs = $removedOem
        DriverStoreMarcoDropHitsBefore = $hostBefore.DriverStoreMarcoDropHits.Count
        DriverStoreMarcoDropHitsAfter = $hostAfter.DriverStoreMarcoDropHits.Count
        CertsRootBeforeAfter = @($hostBefore.CertsLocalMachineRoot.Count, $hostAfter.CertsLocalMachineRoot.Count)
        CertsTrustedPubBeforeAfter = @($hostBefore.CertsLocalMachineTrustedPublisher.Count, $hostAfter.CertsLocalMachineTrustedPublisher.Count)
        CertsCurrentUserMyBeforeAfter = @($hostBefore.CertsCurrentUserMy.Count, $hostAfter.CertsCurrentUserMy.Count)
        ProgramDataWatchdogManifestsAfter = $hostAfter.ProgramDataWatchdogManifests
        ProgramDataActiveOrNonCompletedAfter = $hostAfter.ProgramDataActiveOrNonCompleted
        ProgramDataFilesAfter = @($hostAfter.ProgramDataSessionStateFiles | ForEach-Object {
            [ordered]@{
                Name = $_.Name
                Stage = if ($null -ne $_.Content -and $_.Content.PSObject.Properties['Stage']) { $_.Content.Stage } else { $null }
                Active = if ($null -ne $_.Content -and $_.Content.PSObject.Properties['Active']) { $_.Content.Active } else { $null }
                SessionId = if ($null -ne $_.Content -and $_.Content.PSObject.Properties['SessionId']) { $_.Content.SessionId } else { $null }
                PackageCleaned = if ($null -ne $_.Content -and $_.Content.PSObject.Properties['PackageCleaned']) { $_.Content.PackageCleaned } else { $null }
                CertificatesCleaned = if ($null -ne $_.Content -and $_.Content.PSObject.Properties['CertificatesCleaned']) { $_.Content.CertificatesCleaned } else { $null }
            }
        })
        TempLegacyFilesAfter = $hostAfter.TempLegacyFiles
        ResidualSessionFirewallRulesAfter = $hostAfter.ResidualSessionFirewallRules
    }
    $diffObj | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $diffPath -Encoding UTF8

    $liveObj = if (Test-Path -LiteralPath $liveReportPath -PathType Leaf) { Get-Content -LiteralPath $liveReportPath -Raw | ConvertFrom-Json } else { $null }
    $acceptance = [ordered]@{
        RunDirectory = $runRoot
        LiveReportExists = ($null -ne $liveObj)
        InvocationSucceeded = ($null -eq $liveErr)
        SessionId = if ($liveObj) { $liveObj.SessionId } else { $null }
        TxRegulatoryPolicy = if ($liveObj) { $liveObj.TxRegulatoryPolicy } else { $null }
        SafetyChecks = [ordered]@{}
        H2H3Checks = [ordered]@{}
        RadioTelemetry = [ordered]@{}
        AirDiagnostics = if ($liveObj -and $liveObj.PSObject.Properties['AirDiagnostics']) { $liveObj.AirDiagnostics } else { $null }
        ProtocolEvents = @()
        ReceivedFiles = @()
    }
    if ($null -ne $liveObj) {
        $ledgerFiles = @($diffObj.ProgramDataFilesAfter | Where-Object { $_.Name -like '*.json' })
        $currentSessionClosed = ($ledgerFiles.Count -ge 2) -and
            (@($ledgerFiles | Where-Object { $_.SessionId -ceq $liveObj.SessionId -and $_.Stage -ceq 'Completed' -and (-not [bool]$_.Active) }).Count -ge 2)
        $noPendingProgramData = ($hostAfter.ProgramDataWatchdogManifests.Count -eq 0 -and $hostAfter.ProgramDataActiveOrNonCompleted.Count -eq 0)
        $intelExpectedAfter = Test-HostIntelBaseline $hostAfter.Ax101 $verifiedIntelBaseline

        $lastSample = if ($null -ne $liveObj.FinalActiveSample) { $liveObj.FinalActiveSample } else { $liveObj.StartSample }
        $stopSample = $liveObj.StopSample
        $airMpdu = if ($stopSample -and $stopSample.Radio -and $stopSample.Radio.Diagnostics) {
            $stopSample.Radio.Diagnostics.AirMpduPackets
        } elseif ($lastSample -and $lastSample.Radio -and $lastSample.Radio.Diagnostics) {
            $lastSample.Radio.Diagnostics.AirMpduPackets
        } else { $null }

        $rtTelemetrySrc = if ($stopSample -and $stopSample.Radio) { $stopSample.Radio.Runtime } elseif ($lastSample -and $lastSample.Radio) { $lastSample.Radio.Runtime } else { $null }
        $acceptance.RadioTelemetry = [ordered]@{
            StartChannel        = if ($liveObj.StartSample -and $liveObj.StartSample.Radio) { $liveObj.StartSample.Radio.Runtime.Channel } else { $null }
            AllowedSocial20     = if ($liveObj.StartSample -and $liveObj.StartSample.Radio) { $liveObj.StartSample.Radio.Runtime.AllowedSocial20 } else { $null }
            DiscoverySubmitted  = if ($rtTelemetrySrc) { $rtTelemetrySrc.DiscoverySubmitted } else { $null }
            DiscoverySuccessful = if ($rtTelemetrySrc) { $rtTelemetrySrc.DiscoverySuccessful } else { $null }
            PeerRetunes         = if ($rtTelemetrySrc) { $rtTelemetrySrc.PeerRetunes } else { $null }
            CrossBandRetunes    = if ($rtTelemetrySrc) { $rtTelemetrySrc.CrossBandRetunes } else { $null }
            AwdlActions         = if ($rtTelemetrySrc) { $rtTelemetrySrc.AwdlActions } else { $null }
            AwdlIpv6            = if ($rtTelemetrySrc) { $rtTelemetrySrc.AwdlIpv6 } else { $null }
            AirMpduPackets      = $airMpdu
            BootstrapOpens      = if ($rtTelemetrySrc) { $rtTelemetrySrc.BootstrapOpens } else { $null }
            TcpHandshakes       = if ($rtTelemetrySrc) { $rtTelemetrySrc.TcpHandshakes } else { $null }
            PortBindings        = if ($rtTelemetrySrc) { $rtTelemetrySrc.PortBindings } else { $null }
            ConfirmedProbes     = if ($rtTelemetrySrc) { $rtTelemetrySrc.ConfirmedProbes } else { $null }
            SolicitedAnswers    = if ($rtTelemetrySrc) { $rtTelemetrySrc.SolicitedAnswers } else { $null }
            DataSubmitted       = if ($rtTelemetrySrc) { $rtTelemetrySrc.DataSubmitted } else { $null }
            DataReclaimed       = if ($rtTelemetrySrc) { $rtTelemetrySrc.DataReclaimed } else { $null }
            UnicastReported     = if ($rtTelemetrySrc) { $rtTelemetrySrc.UnicastReported } else { $null }
            GroupReported       = if ($rtTelemetrySrc) { $rtTelemetrySrc.GroupReported } else { $null }
        }

        $protoEvents = if ($liveObj.DesktopSession -and $liveObj.DesktopSession.PSObject.Properties['ProtocolEvents']) {
            @($liveObj.DesktopSession.ProtocolEvents)
        } else { @() }
        $recvFiles = if ($liveObj.DesktopSession -and $liveObj.DesktopSession.PSObject.Properties['ReceivedFiles']) {
            @($liveObj.DesktopSession.ReceivedFiles)
        } else { @() }
        if (-not $SendPhotoVideo -and !$dailyUse) {
            try {
                $media = & $mediaCheck -LiveReport $liveObj -InboxPath (Join-Path $runRoot 'desktop\inbox') -ExpectedMediaManifest $runMediaManifest
            } catch {
                $invalid = [pscustomobject]@{ Passed = $false; Reason = $_.Exception.Message }
                $media = [pscustomobject]@{ Photo = $invalid; Video = $invalid; Passed = $false }
            }
            $acceptance['MediaAcceptance'] = $media
        }

        $acceptance.ProtocolEvents = $protoEvents
        $acceptance.ReceivedFiles = $recvFiles

        $startSocial20Mask = 0
        try { $startSocial20Mask = [int]$liveObj.StartSample.Radio.Runtime.AllowedSocial20 } catch { $startSocial20Mask = 0 }

        $acceptance.SafetyChecks = [ordered]@{
            BindingEvidenceVerified3Of3          = ([bool]$liveObj.BindingEvidenceVerification.Verified -and [int]$liveObj.BindingEvidenceVerification.PersistedRecordCount -eq 3)
            ReadyForAwdlRadio                    = ($null -ne $liveObj.ReadyObservation -and $liveObj.ReadyObservation.State -ceq 'ReadyForAwdlRadio')
            StartIoctlCompleted                  = [bool]$liveObj.StartIoctlCompleted
            TxRegulatoryPolicyIsFirmwareLarAuto  = ($liveObj.TxRegulatoryPolicy -ceq 'FirmwareLarAuto')
            PhaseIsListening                     = ($liveObj.StartSample.ProbeState -ceq 'AwdlRadioListening')
            ChannelIsNonDfsSocial                = ([int]$liveObj.StartSample.Radio.Runtime.Channel -in @(6, 36, 40, 44, 48, 149, 153, 157, 161))
            AllowedSocial20NonZero               = (($startSocial20Mask -band 7) -ne 0)
            ZeroNekoDropVerifiedThroughout       = [bool]$liveObj.ZeroNekoDropVerifiedThroughout
            SessionNoTerminalFault               = ([bool]$liveObj.SessionResult.Succeeded -and -not [bool]$liveObj.SessionResult.TerminalFaultObserved)
            DesktopExitedCleanly                 = ($null -ne $liveObj.DesktopSession -and $liveObj.DesktopSession.ExitCode -eq 0 -and -not [bool]$liveObj.DesktopSession.AbortedOnFault)
            RadioStoppedCleanly                  = [bool]$liveObj.CleanupResult.RadioStoppedCleanly
            CleanupStateVerifiedReleased         = ($liveObj.CleanupResult.CleanupState -ceq 'VerifiedReleased')
            MappedAwePagesZero                   = ([int]$liveObj.CleanupResult.MappedAwePages -eq 0)
            UnreleasedAwePagesZero               = ([int]$liveObj.CleanupResult.UnreleasedAwePages -eq 0)
            WlanRecoverySucceeded                = ([bool]$liveObj.WlanRecovery.Succeeded -and [bool]$liveObj.WlanRecovery.IntelBindingRestored -and [bool]$liveObj.WlanRecovery.WlanDriverResponding -and $null -eq $liveObj.WlanRecovery.PostHandbackError)
            PreCleanupIntelHealthConfirmed       = [bool]$liveObj.CleanupResult.PreCleanupIntelHealthConfirmed
            WatchdogRevoked                      = [bool]$liveObj.CleanupResult.WatchdogRevoked
            CleanupResultSucceeded               = [bool]$liveObj.CleanupResult.Succeeded
            ZeroTopLevelErrors                   = (@($liveObj.Errors).Count -eq 0)
            HostAx101RestoredToBaseline          = ($intelExpectedAfter -and $diffObj.Ax101ServiceMatchesBaseline -and $diffObj.Ax101InfMatchesBaseline -and $diffObj.Ax101VersionMatchesBaseline -and $diffObj.Ax101HealthyAfter -and $diffObj.WlanShowDrivers80211axAfter)
            ZeroResidualDriverStorePkg           = ($diffObj.DriverStoreMarcoDropHitsAfter -eq 0 -and $diffObj.DriverStoreAddedOemInfs.Count -eq 0)
            ZeroResidualCertificates             = ($hostAfter.CertsLocalMachineRoot.Count -eq 0 -and $hostAfter.CertsLocalMachineTrustedPublisher.Count -eq 0 -and $hostAfter.CertsCurrentUserMy.Count -eq 0)
            ZeroResidualFirewallRules            = ($hostAfter.ResidualSessionFirewallRules.Count -eq 0)
            AllProgramDataLedgersCompleted       = ($currentSessionClosed -and $noPendingProgramData)
        }
        if (-not $SendPhotoVideo -and !$dailyUse) {
            $acceptance.H2H3Checks = [ordered]@{
                DiscoveryTxSucceeded          = ([int]$acceptance.RadioTelemetry.DiscoverySuccessful -ge 1)
                ApplePeerActionsHeard         = ([int]$acceptance.RadioTelemetry.AwdlActions -ge 1)
                PortBoundAtLeastOnce          = ([int]$acceptance.RadioTelemetry.PortBindings -ge 1)
                ServiceAdvertisedLogged       = (@($protoEvents | Where-Object { $_.Event -ceq 'ServiceAdvertised' }).Count -ge 1)
                ExpectedPhotoVerifiedWithTimings = $media.Photo.Passed
                ExpectedLargeVideoVerifiedWithTimings = $media.Video.Passed
            }
        }
        $acceptance['AllSafetyChecksPassed'] = (@($acceptance.SafetyChecks.GetEnumerator() | Where-Object { -not $_.Value }).Count -eq 0) -and ($null -eq $liveErr)
        $acceptance['AllH2H3ChecksPassed']   = (@($acceptance.H2H3Checks.GetEnumerator() | Where-Object { -not $_.Value }).Count -eq 0)
        $acceptance['AllChecksPassed']       = ($acceptance.AllSafetyChecksPassed -and $acceptance.AllH2H3ChecksPassed)
    } else {
        $acceptance['AllSafetyChecksPassed'] = $false
        $acceptance['AllH2H3ChecksPassed']   = $false
        $acceptance['AllChecksPassed']       = $false
    }
    $acceptance['Scenario'] = if ($dailyUse) { 'DailyUse' } elseif ($SendPhotoVideo) { 'WindowsToIPhone' } else { 'IPhoneToWindows' }
    if ($dailyUse) {
        $acceptance['AllH2H3ChecksPassed'] = $null
        $acceptance['AllChecksPassed'] = [bool]$acceptance.AllSafetyChecksPassed
        if ($acceptance.AllSafetyChecksPassed) { Write-Host '无线会话已结束，已恢复 Intel Wi-Fi。' -ForegroundColor Green }
        else { Write-Warning "无线会话或恢复检查未通过，请核对 $acceptPath。" }
    }
    if ($SendPhotoVideo) {
        $acceptance['AllH2H3ChecksPassed'] = $null
        $acceptance['AllChecksPassed'] = $false
        $sendResult = $null
        if ($liveObj -and $liveObj.SessionId) {
            $sendCheck = Join-Path $stagedSrc 'tools/Ax101UserRadio/Test-AirDropSendAcceptance.ps1'
            $sendResult = & $sendCheck -SessionId $liveObj.SessionId -ProtocolEvents @($acceptance.ProtocolEvents) -ExpectedFiles $sendMedia
        }
        $acceptance['SendAcceptance'] = $sendResult
        $acceptance['PhoneObservation'] = [ordered]@{ Status = 'Pending'; Source = $null; RecordedUtc = $null }
        # Save protocol and handback evidence even if the operator closes the console at the prompt.
        $acceptance | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $acceptPath -Encoding UTF8
        if ($acceptance.AllSafetyChecksPassed -and $sendResult.BothFilesAcknowledgedByOnePeer) {
            $peer = @($sendResult.Peers | Where-Object { @($_.Files).Count -eq 2 })[0]
            Write-Host ("Windows 收到 {0} 的回执，样本：{1}" -f $peer.ReceiverName, ($sendMedia.FileName -join '、'))
            $answer = Read-Host '确认这两份本轮文件已保存在目标 iPhone，照片能打开、视频能播放后，输入 OPENED。回车保留待确认状态'
            if ($answer -ceq 'OPENED') {
                $acceptance['PhoneObservation'] = [ordered]@{ Status = 'BothSavedAndOpened'; Source = 'OperatorObservation'; RecordedUtc = [datetime]::UtcNow.ToString('o') }
                $acceptance['AllChecksPassed'] = $true
            }
        }
    }
    $acceptance | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $acceptPath -Encoding UTF8

    Write-Host '========================================================================' -ForegroundColor Cyan
    Write-Host ("LIVE SESSION SUMMARY: Scenario={0} | Safety={1} | AllChecksPassed={2}" -f `
        $acceptance.Scenario, $acceptance.AllSafetyChecksPassed, $acceptance.AllChecksPassed) -ForegroundColor $(if ($acceptance.AllChecksPassed) { 'Green' } elseif ($acceptance.AllSafetyChecksPassed) { 'Yellow' } else { 'Red' })
    if ($acceptance.SafetyChecks.Count -gt 0) {
        Write-Host '--- Safety & Handback Checks ---' -ForegroundColor Cyan
        $acceptance.SafetyChecks.GetEnumerator() | ForEach-Object { Write-Host ("  {0,-36}: {1}" -f $_.Key, $_.Value) }
    }
    if ($acceptance.H2H3Checks.Count -gt 0) {
        Write-Host '--- H2/H3 Discovery, Photo and Large Video Checks ---' -ForegroundColor Cyan
        $acceptance.H2H3Checks.GetEnumerator() | ForEach-Object { Write-Host ("  {0,-36}: {1}" -f $_.Key, $_.Value) }
        foreach ($role in 'Photo','Video') {
            Write-Host ("  {0}: {1}" -f $role, $media.$role.Reason)
        }
    }
    if ($acceptance.RadioTelemetry.Count -gt 0) {
        Write-Host '--- RF & AWDL Telemetry ---' -ForegroundColor Cyan
        $acceptance.RadioTelemetry.GetEnumerator() | ForEach-Object { Write-Host ("  {0,-36}: {1}" -f $_.Key, $_.Value) }
    }
    if ($null -ne $acceptance.AirDiagnostics) {
        $ad = $acceptance.AirDiagnostics
        Write-Host ("--- Air Diagnostics (Country={0} MultiPeer={1} Peers={2} AutoNA={3} Retries={4} DiagPkts={5}) ---" -f `
            $ad.AppliedCountry, $ad.MultiPeerMode, $ad.PeerCount, $ad.AutoNaQueuedTotal, $ad.UnicastRetriesTotal, $ad.TotalDiagPackets) -ForegroundColor Cyan
        foreach ($p in @($ad.Peers)) {
            $uniqCh = @($p.ScheduleSlots | ForEach-Object { ($_ -split '/')[0] } | Select-Object -Unique) -join ','
            Write-Host ("  Peer={0} Ch={1}(Seq:{2}) Country={3}({4}) SUI={5} Actions={6} IPv6={7} Acked={8} TCP={9}" -f `
                $p.Mac, $p.LastChannel, $uniqCh, $p.Country, $p.SocialBitmap, $p.Sui, $p.RxActions, $p.RxIpv6, $p.TxUnicastAcked, $p.RxTcpSegments)
        }
    }
    if ($acceptance.ReceivedFiles.Count -gt 0) {
        Write-Host '--- Received Files & Four-Segment Timings ---' -ForegroundColor Green
        foreach ($rf in $acceptance.ReceivedFiles) {
            Write-Host ("  File={0} Bytes={1} Verified={2} Sha256={3}" -f $rf.FileName, $rf.Bytes, $rf.VerifiedOnDisk, $rf.Sha256)
            if ($rf.PSObject.Properties['Timings'] -and $null -ne $rf.Timings) {
                $t = $rf.Timings
                Write-Host ("    Encoding={0} WireBytes={1} AskToPromptMs={2} UserConfirmMs={3} DecisionToFlushMs={4} AskReplyToUploadHdrMs={5} UploadHdrToCommitMs={6} TotalAcceptToCommitMs={7} PayloadMbps={8} WireMbps={9}" -f `
                    $t.ArchiveEncoding, $t.WireBodyBytes, $t.AskToPromptMs, $t.UserConfirmMs, $t.DecisionToAskReplyFlushMs, $t.AskReplyToUploadHeadersMs, $t.UploadHeadersToCommitMs, $t.TotalAcceptToCommitMs, $rf.PayloadMbps, $rf.WireMbps)
            }
        }
    }
    Write-Host "Artifacts saved under: $runRoot" -ForegroundColor Cyan
    Write-Host '========================================================================' -ForegroundColor Cyan
    if (-not $acceptance.AllChecksPassed) { exit 1 }
    exit 0
} finally {
    try { Stop-Transcript | Out-Null } catch {}
}
} finally {
    if ($dailyMutex) { $dailyMutex.Dispose() }
}
} finally {
    foreach ($stream in $lockedInputs.Values) { $stream.Dispose() }
    foreach ($key in $runtimeEnvironment.Keys) { [Environment]::SetEnvironmentVariable($key,$runtimeEnvironment[$key],'Process') }
}
