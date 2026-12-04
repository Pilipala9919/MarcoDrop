#requires -Version 5.1
[CmdletBinding(DefaultParameterSetName = 'Archive')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Archive')][string]$RunDirectory,
    [Parameter(Mandatory, ParameterSetName = 'Live')][psobject]$LiveReport,
    [Parameter(Mandatory, ParameterSetName = 'Live')][string]$InboxPath,
    [Parameter(Mandatory, ParameterSetName = 'Validate')][switch]$ValidateManifestOnly,
    [string]$ExpectedMediaManifest
)

$ErrorActionPreference = 'Stop'
$extensions = @{
    Photo = '.jpg', '.jpeg', '.png', '.heic', '.heif', '.tif', '.tiff', '.dng', '.gif', '.webp', '.avif', '.bmp'
    Video = '.mp4', '.mov', '.m4v'
}

function Test-WholeNumber($Value) {
    return ($Value -is [int] -or $Value -is [long])
}

function Test-LeafName([string]$Name) {
    return (-not [string]::IsNullOrWhiteSpace($Name) -and $Name -ne '.' -and $Name -ne '..' -and
        $Name.IndexOfAny([IO.Path]::GetInvalidFileNameChars()) -lt 0)
}

function Test-ReceiptTimings($Receipt) {
    $t = $Receipt.Timings
    $previous = [datetimeoffset]::MinValue
    foreach ($field in 'AskHeadersUtc','PromptShownUtc','PromptAcceptedUtc','AskReplyFlushedUtc','UploadHeadersUtc','CommittedUtc') {
        if ($null -eq $t.$field) { return $false }
        try { $instant = [datetimeoffset]$t.$field } catch { return $false }
        if ($instant -lt $previous) { return $false }
        $previous = $instant
    }
    foreach ($field in 'AskToPromptMs','UserConfirmMs','DecisionToAskReplyFlushMs','AskReplyToUploadHeadersMs','UploadHeadersToCommitMs','TotalAcceptToCommitMs','WireBodyBytes') {
        if (-not (Test-WholeNumber $t.$field) -or $t.$field -lt 0) { return $false }
    }
    $totalMs = $t.DecisionToAskReplyFlushMs + $t.AskReplyToUploadHeadersMs + $t.UploadHeadersToCommitMs
    if ($t.UploadHeadersToCommitMs -le 0 -or $t.WireBodyBytes -le 0 -or $t.TotalAcceptToCommitMs -ne $totalMs) { return $false }
    # Use the same three-decimal calculation as the Desktop receipt writer.
    $payloadMbps = [math]::Round($Receipt.Bytes * 8.0 / (1000.0 * $t.UploadHeadersToCommitMs), 3)
    $wireMbps = [math]::Round($t.WireBodyBytes * 8.0 / (1000.0 * $t.UploadHeadersToCommitMs), 3)
    foreach ($field in 'PayloadMbps','WireMbps') {
        $rate = $Receipt.$field
        if ($rate -isnot [double] -and $rate -isnot [decimal] -and -not (Test-WholeNumber $rate)) { return $false }
    }
    return ($Receipt.PayloadMbps -eq $payloadMbps -and $Receipt.WireMbps -eq $wireMbps)
}

function Test-ExpectedFile([string]$Role) {
    $sample = $manifest.$Role
    $result = [ordered]@{
        Passed = $false; Reason = 'No matching committed remote file in this session'
        ExpectedFileName = $sample.FileName; ExpectedBytes = $sample.Bytes; ExpectedSha256 = $sample.Sha256
        FileName = $null; Bytes = $null; Sha256 = $null; Timings = $null; PayloadMbps = $null; WireMbps = $null
    }
    foreach ($receipt in $LiveReport.DesktopSession.ReceivedFiles) {
        if ($receipt.SessionId -cne $LiveReport.SessionId -or $receipt.Origin -cne 'RemoteOnBoundLink' -or
            -not (Test-LeafName $receipt.FileName) -or [IO.Path]::GetExtension($receipt.FileName) -notin $extensions[$Role] -or
            -not (Test-WholeNumber $receipt.Bytes) -or $receipt.Bytes -ne $sample.Bytes -or $receipt.Sha256 -ine $sample.Sha256) { continue }
        $result.Reason = 'Receipt lacks matching on-disk verification'
        if ($receipt.VerifiedOnDisk -isnot [bool] -or -not $receipt.VerifiedOnDisk -or $receipt.CurrentDiskState -cne 'Unchanged' -or
            -not (Test-WholeNumber $receipt.CurrentDiskBytes) -or $receipt.CurrentDiskBytes -ne $sample.Bytes -or
            $receipt.CurrentDiskSha256 -ine $sample.Sha256 -or [string]::IsNullOrWhiteSpace($receipt.CommitId)) { continue }
        $result.Reason = 'Missing or inconsistent transfer timings'
        if (-not (Test-ReceiptTimings $receipt)) { continue }
        # A multi-file POST records the same upload clock for every file in the batch.
        $batchFiles = @($LiveReport.DesktopSession.ReceivedFiles | Where-Object {
            $_.SessionId -ceq $receipt.SessionId -and $_.Origin -ceq $receipt.Origin -and
            $_.PeerAddress -ceq $receipt.PeerAddress -and $_.Timings.UploadHeadersUtc -eq $receipt.Timings.UploadHeadersUtc
        })
        $result.Reason = 'A shared upload has no independent per-file transfer timing'
        if ($batchFiles.Count -ne 1) { continue }
        # The original absolute path may belong to another PC. Only open the saved leaf in this run's inbox.
        $result.Reason = 'Inbox file is missing, unreadable, or differs from the reference'
        try {
            $leaf = [IO.Path]::GetFileName([string]$receipt.FullPath)
            if (-not (Test-LeafName $leaf)) { continue }
            $path = Join-Path $InboxPath $leaf
            $item = Get-Item -LiteralPath $path -ErrorAction Stop
            if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -ne $sample.Bytes) { continue }
            $digest = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256 -ErrorAction Stop).Hash
            if ($digest -ine $sample.Sha256) { continue }
        } catch { continue }
        $result.Passed = $true
        $result.Reason = 'Verified receipt, timings and inbox bytes match reference'
        $result.FileName = $leaf
        $result.Bytes = $item.Length
        $result.Sha256 = $digest
        $result.Timings = $receipt.Timings
        $result.PayloadMbps = $receipt.PayloadMbps
        $result.WireMbps = $receipt.WireMbps
        break
    }
    return [pscustomobject]$result
}

if ($PSCmdlet.ParameterSetName -eq 'Archive') {
    $reports = @(Get-ChildItem -LiteralPath $RunDirectory -File -Filter 'live-airdrop-preview*.json')
    if ($reports.Count -ne 1) { throw 'Expected one live-airdrop-preview*.json in the run directory.' }
    $LiveReport = Get-Content -LiteralPath $reports[0].FullName -Encoding UTF8 -Raw | ConvertFrom-Json
    $InboxPath = Join-Path $RunDirectory 'desktop\inbox'
    $runManifest = Join-Path $RunDirectory 'expected-media.json'
    if (-not $ExpectedMediaManifest -and (Test-Path -LiteralPath $runManifest -PathType Leaf)) { $ExpectedMediaManifest = $runManifest }
}
if (-not $ExpectedMediaManifest) { $ExpectedMediaManifest = Join-Path $PSScriptRoot 'Preview78-expected-media.json' }
$manifest = Get-Content -LiteralPath $ExpectedMediaManifest -Encoding UTF8 -Raw | ConvertFrom-Json
foreach ($role in 'Photo','Video') {
    $sample = $manifest.$role
    if (-not (Test-LeafName $sample.FileName) -or [IO.Path]::GetExtension($sample.FileName) -notin $extensions[$role] -or
        -not (Test-WholeNumber $sample.Bytes) -or $sample.Bytes -le 0 -or [string]$sample.Sha256 -notmatch '\A[0-9a-fA-F]{64}\z') {
        throw "Expected $role must include a supported file name, positive byte count and 64-hex SHA-256."
    }
}
if ($manifest.Video.Bytes -le 256MB -or $manifest.Photo.Sha256 -ieq $manifest.Video.Sha256) {
    throw 'The video reference must exceed the former 256 MiB limit and differ from the photo.'
}
if ($ValidateManifestOnly) { return $manifest }
if ([string]::IsNullOrWhiteSpace($LiveReport.SessionId) -or $LiveReport.DesktopSession.SessionId -cne $LiveReport.SessionId) {
    throw 'Live report and desktop receipts must identify the same session.'
}
$photo = Test-ExpectedFile 'Photo'
$video = Test-ExpectedFile 'Video'
[pscustomobject][ordered]@{
    SessionId = $LiveReport.SessionId; Reference = $manifest.Reference
    Photo = $photo; Video = $video; Passed = ($photo.Passed -and $video.Passed)
}
