@echo off
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0Check-Updates.ps1"
set "result=%errorlevel%"
pause
exit /b %result%
