# Embedded in the double-click entries by the packager. Replace tokens before use.
$ErrorActionPreference = 'Stop'
$entry = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('__ENTRY_PATH__'))
$file = [IO.File]::Open($entry,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
try {
    if ((Get-FileHash -Algorithm SHA256 -InputStream $file).Hash -cne '__RELEASE_SHA256__') {
        throw 'MarcoDrop 启动器校验失败。请重新解压完整的原始包。'
    }
    $params = @{}
    $mode = '__MODE__'
    if ($mode -eq 'Send') { $params['SendPhotoVideo'] = $true }
    if ($mode -eq 'Receive') { $params['ReceiveAcceptance'] = $true }
    & $entry @params
    exit $LASTEXITCODE
} catch {
    Write-Host $_.Exception.GetBaseException().Message -ForegroundColor Red
    [void](Read-Host '按回车关闭')
    exit 1
} finally { $file.Dispose() }
