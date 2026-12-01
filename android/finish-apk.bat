@echo off
rem QsCrypt for Android: finishes the APKs downloaded from GitHub
rem (writes the activation pepper and signs them with the release key).
chcp 65001 >nul
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "tools\finish-apk.ps1" %*
echo.
pause
