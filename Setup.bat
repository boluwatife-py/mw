@echo off
cd /d "%~dp0"

if not exist SystemLauncher.exe (
  echo SystemLauncher.exe is missing from this folder.
  pause
  exit /b 1
)

powershell -NoProfile -Command "Unblock-File -LiteralPath 'SystemLauncher.exe'"
start "" "SystemLauncher.exe"