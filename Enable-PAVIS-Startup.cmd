@echo off
setlocal
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy RemoteSigned -File "%~dp0PavisStartup.ps1" -Method StartupFolder -Action Install -Launcher
if errorlevel 1 (
    echo PAVIS startup could not be enabled.
    pause
    exit /b 1
)
echo PAVIS startup shortcut installed for this Windows account.
pause
