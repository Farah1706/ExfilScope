@echo off
rem Starts ExfilScope and opens it in the browser. The first start installs it (see README.md).
rem Double-click it, or use the desktop shortcut made by scripts\create-desktop-shortcut.ps1.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\start-exfilscope.ps1" %*
if errorlevel 1 (
  echo.
  echo ExfilScope could not start. Read the message above, then press any key to close this window.
  pause >nul
)
