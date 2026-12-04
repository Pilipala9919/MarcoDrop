@echo off
setlocal
cd /d "%~dp0"
echo MarcoDrop direct receive - device test
echo On your iPhone, open Photos - Share - AirDrop.
echo Wait for READY, then select the device ending in -MarcoTest.
echo A Windows dialog asks whether to receive the files. Choose Yes within 15 seconds to accept.
echo No, closing the dialog, or letting it time out declines. To stop, type quit here.
echo Files go to "%~dp0inbox".
echo.
"%~dp0DeviceReceiver.exe" --confirm-window --inbox "%~dp0inbox" --port 8770 --wait-seconds 240 --active-seconds 300
echo.
pause
