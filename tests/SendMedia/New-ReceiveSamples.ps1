#requires -Version 5.1
[CmdletBinding()]
param([Parameter(Mandatory)][string]$OutputDirectory)

$ErrorActionPreference = 'Stop'
# A valid ISO BMFF 'free' box pads the existing playable sample past the former
# transfer limit without requiring a 256 MiB binary in the source repository.
$root = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
New-Item -ItemType Directory -Path $root -ErrorAction Stop | Out-Null
$manifestPath = Join-Path $PSScriptRoot '../../tools/Ax101UserRadio/Preview78-expected-media.json'
$manifest = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
$photo = Join-Path $root $manifest.Photo.FileName
$video = Join-Path $root $manifest.Video.FileName
[IO.File]::Copy((Join-Path $PSScriptRoot 'MarcoDrop-photo.png'), $photo, $false)
$stream = [IO.File]::Open($video, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
try {
    $source = [IO.File]::OpenRead((Join-Path $PSScriptRoot 'MarcoDrop-video.mp4'))
    try { $source.CopyTo($stream) } finally { $source.Dispose() }
    $freeBoxLength = 256MB
    $end = $stream.Position + $freeBoxLength
    # The 32-bit box length is big-endian and includes its eight-byte header.
    $header = [byte[]](0x10, 0, 0, 0, 0x66, 0x72, 0x65, 0x65)
    $stream.Write($header, 0, $header.Length)
    $stream.SetLength($end)
} finally { $stream.Dispose() }
foreach ($sample in $manifest.Photo, $manifest.Video) {
    $item = Get-Item -LiteralPath (Join-Path $root $sample.FileName)
    if ($item.Length -ne $sample.Bytes -or (Get-FileHash -LiteralPath $item.FullName).Hash -cne $sample.Sha256) {
        throw "Generated sample differs from the public reference: $($sample.FileName)"
    }
}
Write-Output "Verified receive samples: $root"
