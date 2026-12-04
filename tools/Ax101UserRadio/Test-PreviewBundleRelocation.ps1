[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Launcher,
    [string]$TemporaryParent = [IO.Path]::GetTempPath()
)

$ErrorActionPreference = 'Stop'
$entry = Get-Item -LiteralPath $Launcher
$parent = (Get-Item -LiteralPath $TemporaryParent).FullName
$destination = Join-Path $parent ("MarcoDrop 迁移验证 " + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $destination -ErrorAction Stop | Out-Null
try {
    $members = @(Get-ChildItem -LiteralPath $entry.DirectoryName | Where-Object {
        $_.Name -ceq $entry.Name -or $_.Name -ceq 'Test-AirDropMediaAcceptance.ps1' -or
            $_.Name -match '^Preview[0-9]+-expected-media\.json$' -or
            $_.Name -match '^MarcoDrop-[0-9]+\.[0-9]+\.[0-9]+(?:-preview\.[0-9]+)?-(source|win-x64(?:-lite)?)\.zip$' -or
            ($_.PSIsContainer -and $_.Name -match '^MarcoDrop-AX101-UMDF233-AWDL-Radio-[0-9.]+$')
    })
    foreach ($member in $members) { Copy-Item -LiteralPath $member.FullName -Destination $destination -Recurse }
    $movedEntry = Join-Path $destination $entry.Name
    $result = & $movedEntry -VerifyBundleOnly
    if ($result.BundleDirectory -cne $destination -or $result.VerifiedInputs -lt 10 -or
        $result.ArchiveDependenciesPresent -ne $true) { throw 'Relocated delivery failed the file-only check.' }

    # The originally accepted machine can have different Windows-assigned INF names and versions.
    $parseErrors = $null
    $tokens = $null
    $tree = [Management.Automation.Language.Parser]::ParseFile($movedEntry, [ref]$tokens, [ref]$parseErrors)
    if ($parseErrors.Count) { throw $parseErrors[0].Message }
    $function = $tree.Find({ param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Test-HostIntelBaseline'
    }, $false)
    . ([scriptblock]::Create($function.Extent.Text))
    $baseline = [pscustomobject]@{ InstanceId='test-adapter'; Provider='Intel'; Service='Netwtw14'; Inf='oem97.inf'; Version='23.99.1.2' }
    $adapter = [pscustomobject]@{ InstanceId='test-adapter'; DriverProvider='Intel'; Service='Netwtw14'; DriverInfPath='oem97.inf'; DriverVersion='23.99.1.2'; Status='OK'; ProblemCode=0 }
    if (-not (Test-HostIntelBaseline $adapter $baseline)) { throw 'A matching per-machine Intel baseline was rejected.' }
    foreach ($pair in @(@('InstanceId','other'), @('DriverProvider','other'), @('Service','other'), @('DriverInfPath','oem98.inf'), @('DriverVersion','23.0'), @('Status','Error'), @('ProblemCode',1))) {
        $field = $pair[0]
        $saved = $adapter.$field
        $adapter.$field = $pair[1]
        if (Test-HostIntelBaseline $adapter $baseline) { throw "Baseline accepted a mismatched $field." }
        $adapter.$field = $saved
    }

    $driverDirectory = $members | Where-Object PSIsContainer | Select-Object -First 1
    $firmware = Join-Path (Join-Path $destination $driverDirectory.Name) 'package\iwlwifi-so-a0-hr-b0-89.ucode'
    [IO.File]::WriteAllBytes($firmware, [byte[]](0,1))
    $rejection = ''
    try { & $movedEntry -VerifyBundleOnly | Out-Null } catch { $rejection = $_.Exception.Message }
    if ($rejection -notlike '*SHA-256 mismatch (Firmware)*') { throw "Altered firmware was not rejected: $rejection" }
    Remove-Item -LiteralPath $firmware
    $rejection = ''
    try { & $movedEntry -VerifyBundleOnly | Out-Null } catch { $rejection = $_.Exception.Message }
    if ($rejection -notlike '*input missing (Firmware)*') { throw "Missing firmware was not rejected: $rejection" }
    if (@(Get-ChildItem -LiteralPath $destination -Directory -Filter 'run-*').Count) {
        throw 'The file-only check created a live run.'
    }
    [pscustomobject]@{ RelocatedFrom = $entry.DirectoryName; TestedUnder = $parent; FrozenInputs = $result.VerifiedInputs
        MissingAndAlteredFirmwareRejected = $true; MachineRelativeBaselineChecked = $true; HardwareAccessed = $false }
} finally {
    $actual = (Get-Item -LiteralPath $destination).FullName
    if ([IO.Path]::GetDirectoryName($actual) -ine $parent.TrimEnd('\') -or
        [IO.Path]::GetFileName($actual) -notmatch '^MarcoDrop 迁移验证 [a-f0-9]{32}$') {
        throw "Unexpected temporary directory: $actual"
    }
    Remove-Item -LiteralPath $actual -Recurse -Force
}
