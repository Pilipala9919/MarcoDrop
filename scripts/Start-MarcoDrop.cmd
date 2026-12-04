@echo off
setlocal DisableDelayedExpansion
chcp 65001 >nul
set "MARCO_DAILY_ENTRY=%~dp0Run-MarcoDrop.ps1"
if not exist "%MARCO_DAILY_ENTRY%" (
    echo 请先解压完整的 MarcoDrop 文件夹，再双击启动。
    pause
    exit /b 1
)
set "MARCO_PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if exist "%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe" set "MARCO_PS=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
set "PSModulePath=%SystemRoot%\System32\WindowsPowerShell\v1.0\Modules"
set "MARCO_ENTRY_SHA=__ENTRY_SHA256__"
"%MARCO_PS%" -NoProfile -ExecutionPolicy RemoteSigned -Command "$ErrorActionPreference='Stop'; $file=[IO.File]::Open($env:MARCO_DAILY_ENTRY,'Open','Read','Read'); try { if ((Get-FileHash -Algorithm SHA256 -InputStream $file).Hash -cne $env:MARCO_ENTRY_SHA) { throw '启动器校验失败，请重新解压原始发行包。' }; $status = & $env:MARCO_DAILY_ENTRY -CheckRuntimeOnly; Write-Host $status.Message; if (!$status.Ready) { exit 1 } } finally { $file.Dispose() }"
if errorlevel 1 (
    pause
    exit /b 1
)
echo 正在准备隔空投送。请允许 Windows 管理员提示，并保留无线会话窗口直到退出。
set "MARCO_BOOTSTRAP=__BOOTSTRAP__"
"%MARCO_PS%" -NoProfile -Command "$ErrorActionPreference='Stop'; $enc=[Text.Encoding]::Unicode; $body=$enc.GetString([Convert]::FromBase64String($env:MARCO_BOOTSTRAP)).Replace('__ENTRY_PATH__',[Convert]::ToBase64String($enc.GetBytes($env:MARCO_DAILY_ENTRY))); $encoded=[Convert]::ToBase64String($enc.GetBytes($body)); $p=Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -Verb RunAs -ArgumentList ('-NoProfile -NoLogo -ExecutionPolicy RemoteSigned -EncodedCommand '+$encoded) -PassThru -Wait; exit $p.ExitCode"
if errorlevel 1 (
    echo 本次未正常结束。请查看会话窗口中的提示和最近一次 run 记录。
    pause
    exit /b 1
)
