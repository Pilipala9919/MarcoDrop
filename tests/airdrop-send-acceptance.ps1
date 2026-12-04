#requires -Version 5.1
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$gate = Join-Path $PSScriptRoot '..\tools\Ax101UserRadio\Test-AirDropSendAcceptance.ps1'
$photo = [pscustomobject]@{ FileName = 'picture.png'; FullPath = 'D:\sample\picture.png'; Bytes = 4321; Sha256 = 'a' * 64 }
$video = [pscustomobject]@{ FileName = 'video.mp4'; FullPath = 'D:\sample\video.mp4'; Bytes = 279664863; Sha256 = 'b' * 64 }
$expected = @($photo,$video)
$sessionId = [guid]::NewGuid().ToString('N')

function New-SenderEvent($Files) {
    return [pscustomobject]@{
        SessionId = $sessionId; Event = 'SenderReceipt'
        Payload = [pscustomobject]@{
            Origin = 'RemoteOnBoundLink'; TransferId = [guid]::NewGuid().ToString(); BindingToken = '280'
            PeerAddress = 'fe80::2%4'; LocalAddress = 'fe80::1%4'; PeerPort = 8770; PeerFingerprint = 'c' * 64
            ReceiverName = 'iPhone'; UploadStatus = 200; BytesSent = [long](($Files | Measure-Object -Property Bytes -Sum).Sum)
            UploadStartedUtc = '2026-12-03T18:15:00+08:00'; AcknowledgedUtc = '2026-12-03T18:15:13+08:00'
            Files = @($Files)
        }
    }
}
function Assert-Send([array]$Events,[bool]$Pass,[string]$Label) {
    $result = & $gate -SessionId $sessionId -ProtocolEvents $Events -ExpectedFiles $expected
    if ($result.BothFilesAcknowledgedByOnePeer -ne $Pass) { throw "Failed $Label (wanted $Pass)" }
    Write-Output "PASS $Label"
}

$p = New-SenderEvent @($photo)
$v = New-SenderEvent @($video)
Assert-Send @($p,$v) $true 'two uploads acknowledged by the same peer in one session'
Assert-Send @((New-SenderEvent $expected)) $true 'one acknowledged upload containing both expected files'
Assert-Send @($p) $false 'missing video'
Assert-Send @($v) $false 'missing photo'
Assert-Send @() $false 'no receipt'

$v = New-SenderEvent @($video); $v.SessionId = [guid]::NewGuid().ToString('N')
Assert-Send @($p,$v) $false 'different sessions'
$v = New-SenderEvent @($video); $v.Payload.PeerAddress = 'fe80::3%4'
Assert-Send @($p,$v) $false 'different destination addresses'
$v = New-SenderEvent @($video); $v.Payload.PeerFingerprint = 'd' * 64
Assert-Send @($p,$v) $false 'different receiving TLS identities'
$v = New-SenderEvent @($video); $v.Payload.BindingToken = '281'
Assert-Send @($p,$v) $false 'different device bindings'
$v = New-SenderEvent @($video); $v.Payload.LocalAddress = 'fe80::1%3'
Assert-Send @($p,$v) $false 'wrong interface scope'
$v = New-SenderEvent @($video); $v.Payload.PeerAddress = '::1'
Assert-Send @($p,$v) $false 'loopback destination labelled as remote'
$v = New-SenderEvent @($video); $v.Payload.Origin = 'Loopback'
Assert-Send @($p,$v) $false 'loopback origin'
$v = New-SenderEvent @($video); $v.Payload.PeerAddress = $v.Payload.LocalAddress
Assert-Send @($p,$v) $false 'local link address used as peer'
$v = New-SenderEvent @($video); $v.Payload.TransferId = $p.Payload.TransferId
Assert-Send @($p,$v) $false 'two fragments reusing one transfer ID'
$bad = $video.PSObject.Copy(); $bad.Sha256 = '0' * 64
Assert-Send @($p,(New-SenderEvent @($bad))) $false 'different digest'
$bad = $video.PSObject.Copy(); $bad.FullPath = 'D:\other\video.mp4'
Assert-Send @($p,(New-SenderEvent @($bad))) $false 'different source with the same basename'
$bad = $video.PSObject.Copy(); $bad.Bytes--
Assert-Send @($p,(New-SenderEvent @($bad))) $false 'different source length'
$v = New-SenderEvent @($video); $v.Payload.BytesSent--
Assert-Send @($p,$v) $false 'reported payload shorter than the manifest'
$v = New-SenderEvent @($video); $v.Payload.UploadStatus = 403
Assert-Send @($p,$v) $false 'rejected upload'
$v = New-SenderEvent @($video); $v.Payload.UploadStatus = $true
Assert-Send @($p,$v) $false 'Boolean masquerading as HTTP 200'
$v = New-SenderEvent @($video); $v.Payload.AcknowledgedUtc = $null
Assert-Send @($p,$v) $false 'missing upload acknowledgement time'
$v = New-SenderEvent @($video); $v.Payload.AcknowledgedUtc = '2026-12-03T17:00:00+08:00'
Assert-Send @($p,$v) $false 'acknowledged before upload'
$v = New-SenderEvent @($video); $v.Event = 'ReceiverLog'
Assert-Send @($p,$v) $false 'progress log pretending to be a receipt'
$invalid = $photo.PSObject.Copy(); $invalid.FileName = 'another.png'; $invalid.FullPath = 'D:\sample\another.png'; $invalid.Sha256 = 'e' * 64
$rejected = $false
try { & $gate -SessionId $sessionId -ProtocolEvents @($p) -ExpectedFiles @($photo,$invalid) | Out-Null } catch { $rejected = $true }
if (-not $rejected) { throw 'Accepted two photo references without a video' }
Write-Output 'PASS invalid reference roles rejected'
