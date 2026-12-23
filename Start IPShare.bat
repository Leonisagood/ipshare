@echo off
cd /d "%~dp0"
if not exist "%~dp0Setup IPShare.ps1" (
  echo The file "Setup IPShare.ps1" is missing.
  echo Keep all IPShare files in the same folder.
  pause
  exit /b 1
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Setup IPShare.ps1"
if errorlevel 1 pause
