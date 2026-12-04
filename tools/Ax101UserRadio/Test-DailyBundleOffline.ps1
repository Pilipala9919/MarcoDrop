[CmdletBinding()]
param([Parameter(Mandatory)][string]$Launcher,[ValidateSet('Full','Lite')][string]$ExpectedEdition)

$ErrorActionPreference = 'Stop'
$entry = Get-Item -LiteralPath $Launcher
if ($entry.Name -cne 'Run-MarcoDrop.ps1') { throw 'Expected the Windows release launcher.' }
$bundle = $entry.DirectoryName
$result = & $entry.FullName -VerifyBundleOnly
if ($result.VerifiedInputs -ne 10 -or !$result.ArchiveDependenciesPresent) { throw 'Bundle verification failed.' }
if ($ExpectedEdition -and $ExpectedEdition -ine $result.Edition) { throw "Expected $ExpectedEdition; actual $($result.Edition)." }
$status = & $entry.FullName -CheckRuntimeOnly
if ($status.Edition -cne $result.Edition -or ($result.Edition -ceq 'Full' -and !$status.Ready)) { throw 'Runtime check does not match archive metadata.' }
$hash = (Get-FileHash -LiteralPath $entry.FullName).Hash
$encoding = [Text.Encoding]::Unicode
foreach ($pair in @(@('启动 MarcoDrop.cmd','Daily'),@('Start-SendTest.cmd','Send'),@('收件样本验收.cmd','Receive'))) {
    $cmd = [IO.File]::ReadAllText((Join-Path $bundle $pair[0]))
    if (!$cmd.Contains("MARCO_ENTRY_SHA=$hash") -or $cmd.IndexOf('-CheckRuntimeOnly') -lt 0 -or
        $cmd.IndexOf('-CheckRuntimeOnly') -gt $cmd.IndexOf('-Verb RunAs')) { throw 'Runtime precheck is missing before UAC.' }
    $match = [regex]::Match($cmd,'(?m)^set "MARCO_BOOTSTRAP=([A-Za-z0-9+/=]+)"\r?$')
    if (!$match.Success) { throw "Missing elevated entry: $($pair[0])" }
    $body = $encoding.GetString([Convert]::FromBase64String($match.Groups[1].Value))
    if (!$body.Contains($hash) -or !$body.Contains(('$mode = ''{0}''' -f $pair[1])) -or
        !$body.Contains('[IO.FileShare]::Read') -or !$body.Contains('Get-FileHash -Algorithm SHA256 -InputStream $file')) {
        throw "Entry does not identify the pinned release and mode: $($pair[0])"
    }
    $tokens = $null; $parseErrors = $null
    [void][Management.Automation.Language.Parser]::ParseInput($body,[ref]$tokens,[ref]$parseErrors)
    if ($parseErrors) { throw $parseErrors[0].Message }
}
$tokens = $null; $parseErrors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($entry.FullName,[ref]$tokens,[ref]$parseErrors)
if ($parseErrors) { throw $parseErrors[0].Message }
$parser = $ast.Find({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Get-DailySendPaths' },$false)
. ([scriptblock]::Create($parser.Extent.Text))
$files = @($entry.FullName, (Join-Path $bundle '启动 MarcoDrop.cmd'))
$batch = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -Compress -InputObject $files)))
$parsed = @(Get-DailySendPaths '' $batch)
if ($parsed.Count -ne 2 -or $parsed[0] -cne $files[0] -or $parsed[1] -cne $files[1]) { throw 'Batch file paths were changed.' }
if ((Get-DailySendPaths $files[0] '') -cne $files[0]) { throw 'Single file path was changed.' }
$rejected = $false
try { Get-DailySendPaths $files[0] $batch | Out-Null } catch { $rejected = $true }
if (!$rejected) { throw 'Ambiguous batch was accepted.' }
$moved = & (Join-Path $PSScriptRoot 'Test-PreviewBundleRelocation.ps1') -Launcher $entry.FullName
if (!$moved.MissingAndAlteredFirmwareRejected) { throw 'Relocation or tamper check failed.' }
$release = $result.Release
if (!$release -and (Test-Path -LiteralPath (Join-Path $bundle 'MarcoDrop-1.0.1-source.zip'))) { $release = '1.0.1' }
if (!$release) { throw 'Could not identify the verified release.' }
[pscustomobject]@{ Release = $release; Edition=$result.Edition; VerifiedInputs = 10; EmbeddedEntryHashes = 3; FileSelectionCases = 3
    RuntimeConfigChecked = $true; RuntimeReadyOnThisPC=$status.Ready; Relocated = $true; HardwareAccessed = $false }
