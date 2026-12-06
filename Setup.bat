@echo off
if not exist "%~dp0DemoProxy.exe" (
  echo DemoProxy.exe is missing from this folder.
  pause
  exit /b 1
)
powershell -NoProfile -Command "Unblock-File -LiteralPath '%~dp0DemoProxy.exe'"
start "" "%~dp0DemoProxy.exe"
