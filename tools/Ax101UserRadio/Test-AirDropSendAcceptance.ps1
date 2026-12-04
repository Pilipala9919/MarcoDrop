# SPDX-License-Identifier: GPL-3.0-only
# Check the receipts for the two local media files selected before opening the send window.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$SessionId,
    [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$ProtocolEvents,
    [Parameter(Mandatory)][object[]]$ExpectedFiles
)
$ErrorActionPreference = 'Stop'
function Test-ByteCount($Value) {
    return (($Value -is [int] -or $Value -is [long]) -and $Value -gt 0 -and $Value -le 4GB)
}
function Test-FileEvidence($File) {
    if ($null -eq $File -or -not (Test-ByteCount $File.Bytes) -or
        [string]$File.Sha256 -notmatch '\A[0-9A-Fa-f]{64}\z' -or
        [string]::IsNullOrWhiteSpace($File.FileName) -or [string]::IsNullOrWhiteSpace($File.FullPath)) { return $false }
    try {
        return ([IO.Path]::IsPathRooted($File.FullPath) -and [IO.Path]::GetFileName($File.FullPath) -ceq $File.FileName)
    } catch { return $false }
}
if ($ExpectedFiles.Count -ne 2 -or $ExpectedFiles[0].FileName -eq $ExpectedFiles[1].FileName) {
    throw 'Expected one photo and one video, with distinct filenames.'
}
foreach ($expected in $ExpectedFiles) {
    if (-not (Test-FileEvidence $expected)) { throw 'Expected files require full paths, positive lengths, and SHA-256 digests.' }
}
$ext = @($ExpectedFiles | ForEach-Object { [IO.Path]::GetExtension($_.FileName) })
if (@($ext | Where-Object { $_ -in '.jpg','.jpeg','.png','.heic','.heif','.tif','.tiff','.dng','.gif','.webp','.avif','.bmp' }).Count -ne 1 -or
    @($ext | Where-Object { $_ -in '.mp4','.mov','.m4v' }).Count -ne 1 -or $ExpectedFiles[0].Sha256 -ieq $ExpectedFiles[1].Sha256) {
    throw 'Expected distinct reference content for one photo and one video.'
}

$peers = @{}
$seenTransfers = @{}
foreach ($event in $ProtocolEvents) {
    if ($event.SessionId -cne $SessionId -or $event.Event -cne 'SenderReceipt') { continue }
    $p = $event.Payload
    $bindingToken = [uint64]0
    if ($null -eq $p -or $p.Origin -cne 'RemoteOnBoundLink' -or -not (Test-ByteCount $p.UploadStatus) -or $p.UploadStatus -ne 200 -or
        -not (Test-ByteCount $p.BytesSent) -or -not (Test-ByteCount $p.PeerPort) -or $p.PeerPort -gt 65535 -or
        [string]$p.PeerFingerprint -notmatch '\A[A-Fa-f0-9]{64}\z' -or
        -not [uint64]::TryParse([string]$p.BindingToken, [ref]$bindingToken) -or $bindingToken -eq 0 -or
        [string]::IsNullOrWhiteSpace($p.ReceiverName) -or $null -eq $p.UploadStartedUtc -or $null -eq $p.AcknowledgedUtc) { continue }
    try {
        $started = [datetimeoffset]$p.UploadStartedUtc
        $acknowledged = [datetimeoffset]$p.AcknowledgedUtc
    } catch { continue }
    if ($started -le [datetimeoffset]::MinValue -or $acknowledged -lt $started) { continue }

    $peerAddress = $null
    $localAddress = $null
    $transferId = [guid]::Empty
    if (-not [guid]::TryParse([string]$p.TransferId, [ref]$transferId) -or $transferId -eq [guid]::Empty -or
        -not [Net.IPAddress]::TryParse([string]$p.PeerAddress, [ref]$peerAddress) -or
        -not [Net.IPAddress]::TryParse([string]$p.LocalAddress, [ref]$localAddress)) { continue }
    if (-not $peerAddress.IsIPv6LinkLocal -or -not $localAddress.IsIPv6LinkLocal -or
        $peerAddress.Equals($localAddress) -or $peerAddress.ScopeId -le 0 -or $peerAddress.ScopeId -ne $localAddress.ScopeId) { continue }

    # The sender writes a single acknowledgement event per transfer. Never join fragments of one ID.
    if ($seenTransfers.ContainsKey($transferId)) { continue }
    $seenTransfers[$transferId] = $true
    $files = @($p.Files)
    if ($files.Count -lt 1 -or $files.Count -gt 64 -or @($files | Where-Object { -not (Test-FileEvidence $_) }).Count -gt 0) { continue }
    $sum = ($files | Measure-Object -Property Bytes -Sum).Sum
    if ($sum -ne $p.BytesSent) { continue }

    $peerKey = "$bindingToken/$localAddress/$peerAddress/$($p.PeerFingerprint)"
    if (-not $peers.ContainsKey($peerKey)) {
        $peers[$peerKey] = [ordered]@{ ReceiverName = $p.ReceiverName; PeerAddress = $p.PeerAddress
            PeerFingerprint = $p.PeerFingerprint; Files = @{} }
    }
    foreach ($f in $files) {
        foreach ($expected in $ExpectedFiles) {
            if ($f.FileName -ceq $expected.FileName -and $f.FullPath -ieq $expected.FullPath -and
                $f.Bytes -eq $expected.Bytes -and $f.Sha256 -ieq $expected.Sha256) {
                $peers[$peerKey].Files[$expected.FileName] = [ordered]@{ FileName = $f.FileName
                    Bytes = $f.Bytes; Sha256 = $f.Sha256; TransferId = $p.TransferId; AcknowledgedUtc = $p.AcknowledgedUtc }
            }
        }
    }
}
$complete = @($peers.Values | Where-Object { $_.Files.Count -eq $ExpectedFiles.Count })
[pscustomobject]@{
    SessionId = $SessionId
    BothFilesAcknowledgedByOnePeer = ($complete.Count -eq 1)
    Peers = @($peers.Values | ForEach-Object {
        [pscustomobject]@{ ReceiverName = $_.ReceiverName; PeerAddress = $_.PeerAddress
            PeerFingerprint = $_.PeerFingerprint; Files = @($_.Files.Values) }
    })
}
