@echo off
setlocal
set "MARCO_SEND_ENTRY=%~dp0Run-Preview80-LiveAirDrop.ps1"
if not exist "%MARCO_SEND_ENTRY%" (
    echo Run this entry from the complete preview.80 delivery directory.
    pause
    exit /b 1
)
powershell.exe -NoProfile -Command "$ErrorActionPreference = 'Stop'; $p = Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -Verb RunAs -ArgumentList ('-NoLogo -NoProfile -ExecutionPolicy RemoteSigned -File ' + [char]34 + $env:MARCO_SEND_ENTRY + [char]34 + ' -SendPhotoVideo') -PassThru -Wait; exit $p.ExitCode"
if errorlevel 1 (
    echo The send test did not complete. Review the run directory or the Windows prompt.
    pause
    exit /b 1
)
