#requires -Version 5.1
[CmdletBinding()]
param([string]$Preview77Run, [string]$Preview78Run, [string]$Preview77Manifest, [string]$Preview78Manifest)
$ErrorActionPreference = 'Stop'
$helper = Join-Path $PSScriptRoot '..\tools\Ax101UserRadio\Test-AirDropMediaAcceptance.ps1'
$temp = Join-Path ([IO.Path]::GetTempPath()) ('marcodrop-media-' + [guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($temp)
$manifestPath = Join-Path $temp 'expected-media.json'
$photoPath = Join-Path $temp 'test.jpg'
$videoPath = Join-Path $temp 'test.mov'

# Keep independent private originals outside the public repository. A receipt
# or the received file itself must never be used to manufacture its reference.
function Get-ArchivedReference([string]$Run, [string]$Explicit, [string]$Version) {
    if ($Explicit) { return (Get-Item -LiteralPath $Explicit -ErrorAction Stop).FullName }
    foreach ($path in (Join-Path $Run 'expected-media.json'), (Join-Path (Split-Path -Parent $Run) "Preview$Version-expected-media.json")) {
        if (Test-Path -LiteralPath $path -PathType Leaf) { return $path }
    }
    throw "Supply -Preview${Version}Manifest with an independently retained manifest for this historical run."
}
function Assert-Roles($Result, [bool]$Photo, [bool]$Video, [string]$Label) {
    if ($Result.Photo.Passed -ne $Photo -or $Result.Video.Passed -ne $Video -or $Result.Passed -ne ($Photo -and $Video)) {
        throw "$Label failed: photo=$($Result.Photo.Reason); video=$($Result.Video.Reason)"
    }
    Write-Output "PASS $Label (photo=$Photo, video=$Video)"
}
function New-Receipt([IO.FileInfo]$Item, [int]$Minute) {
    $sha = (Get-FileHash -LiteralPath $Item.FullName).Hash
    $start = [datetimeoffset]::new(2026,1,1,0,$Minute,0,[timespan]::Zero)
    $timings = [pscustomobject]@{
        AskHeadersUtc = $start; PromptShownUtc = $start.AddMilliseconds(1); PromptAcceptedUtc = $start.AddMilliseconds(2)
        AskReplyFlushedUtc = $start.AddMilliseconds(3); UploadHeadersUtc = $start.AddMilliseconds(4); CommittedUtc = $start.AddMilliseconds(1004)
        WireBodyBytes = $Item.Length; AskToPromptMs = 1; UserConfirmMs = 1; DecisionToAskReplyFlushMs = 1
        AskReplyToUploadHeadersMs = 1; UploadHeadersToCommitMs = 1000; TotalAcceptToCommitMs = 1002
    }
    $rate = [math]::Round($Item.Length * 8.0 / 1000000.0, 3)
    return [pscustomobject]@{
        SessionId = 'sample'; Origin = 'RemoteOnBoundLink'; CommitId = [guid]::NewGuid().ToString('N')
        FileName = $Item.Name; FullPath = ('X:\old-machine\desktop\inbox\' + $Item.Name)
        Bytes = $Item.Length; Sha256 = $sha; VerifiedOnDisk = $true; CurrentDiskState = 'Unchanged'
        CurrentDiskBytes = $Item.Length; CurrentDiskSha256 = $sha; Timings = $timings; PayloadMbps = $rate; WireMbps = $rate
    }
}
function Test-Fixture($Files) {
    $report = [pscustomobject]@{ SessionId = 'sample'; DesktopSession = [pscustomobject]@{ SessionId = 'sample'; ReceivedFiles = @($Files) } }
    return (& $helper -LiveReport $report -InboxPath $temp -ExpectedMediaManifest $manifestPath)
}
try {
    [IO.File]::WriteAllBytes($photoPath,[byte[]](0..255))
    $stream = [IO.File]::Create($videoPath)
    try { $stream.SetLength(256MB + 1) } finally { $stream.Dispose() }
    $photo = New-Receipt (Get-Item -LiteralPath $photoPath) 1
    $video = New-Receipt (Get-Item -LiteralPath $videoPath) 2
    $manifest = [ordered]@{
        Reference = 'Synthetic offline vectors'
        Photo = $photo | Select-Object FileName,Bytes,Sha256
        Video = $video | Select-Object FileName,Bytes,Sha256
    }
    $manifest | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath $manifestPath -Encoding UTF8
    Assert-Roles (Test-Fixture @($photo,$video)) $true $true 'independent uploads and relocated inbox'
    Assert-Roles (Test-Fixture @($photo)) $true $false 'missing video'
    Assert-Roles (Test-Fixture @($video)) $false $true 'missing photo'
    Assert-Roles (Test-Fixture @()) $false $false 'no files'
    $bad = $video.PSObject.Copy(); $bad.Sha256 = ('0' * 64)
    Assert-Roles (Test-Fixture @($photo,$bad)) $true $false 'wrong payload digest'
    $bad = $video.PSObject.Copy(); $bad.Bytes--
    Assert-Roles (Test-Fixture @($photo,$bad)) $true $false 'wrong payload size'
    $bad = $video.PSObject.Copy(); $bad.Timings = $video.Timings.PSObject.Copy(); $bad.Timings.UserConfirmMs = $null
    Assert-Roles (Test-Fixture @($photo,$bad)) $true $false 'missing timing field'
    $bad = $video.PSObject.Copy(); $bad.Timings = $video.Timings.PSObject.Copy(); $bad.Timings.UploadHeadersUtc = $photo.Timings.UploadHeadersUtc
    Assert-Roles (Test-Fixture @($photo,$bad)) $false $false 'shared upload clock'
    $bad = $video.PSObject.Copy(); $bad.PayloadMbps = -1
    Assert-Roles (Test-Fixture @($photo,$bad)) $true $false 'invalid measured throughput'
    $bad = $video.PSObject.Copy(); $bad.SessionId = 'another'
    Assert-Roles (Test-Fixture @($photo,$bad)) $true $false 'previous session'
    $bad = $video.PSObject.Copy(); $bad.Origin = 'Loopback'
    Assert-Roles (Test-Fixture @($photo,$bad)) $true $false 'local origin'
    $bad = $video.PSObject.Copy(); $bad.VerifiedOnDisk = 'false'
    Assert-Roles (Test-Fixture @($photo,$bad)) $true $false 'unverified disk receipt'
    $stream = [IO.File]::OpenWrite($videoPath)
    try { $stream.WriteByte(1) } finally { $stream.Dispose() }
    Assert-Roles (Test-Fixture @($photo,$video)) $true $false 'changed on-disk payload of the same size'
    $manifest.Video.Bytes = 256MB
    $manifest | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath $manifestPath -Encoding UTF8
    $rejected = $false
    try { & $helper -ValidateManifestOnly -ExpectedMediaManifest $manifestPath | Out-Null } catch { $rejected = $true }
    if (-not $rejected) { throw 'Video reference below regression size was accepted' }
    Write-Output 'PASS small video reference rejected'

    if ($Preview77Run) {
        $reference = Get-ArchivedReference $Preview77Run $Preview77Manifest '77'
        Assert-Roles (& $helper -RunDirectory $Preview77Run -ExpectedMediaManifest $reference) $true $false 'preview.77 archive'
    }
    if ($Preview78Run) {
        $reference = Get-ArchivedReference $Preview78Run $Preview78Manifest '78'
        Assert-Roles (& $helper -RunDirectory $Preview78Run -ExpectedMediaManifest $reference) $true $true 'preview.78 archive'
    }
} finally {
    foreach ($path in $photoPath,$videoPath,$manifestPath) { if ([IO.File]::Exists($path)) { [IO.File]::Delete($path) } }
    [IO.Directory]::Delete($temp)
}
