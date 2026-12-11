@echo off
setlocal EnableDelayedExpansion
title PlainMap Automated Terminal Scanner & Security Analyzer

:: Ensure working directory is the script directory
cd /d "%~dp0"

echo ========================================================
echo     PlainMap Scanner ^& Plain-English Security Analyzer
echo ========================================================
echo.

:: 1. Self-Elevate to Administrator if not already running as Admin
net session >nul 2>&1
if not %errorLevel% == 0 (
    echo [*] Elevating to Administrator...
    powershell -Command "Start-Process cmd.exe -ArgumentList '/k \"\"%~f0\"\"' -Verb RunAs"
    exit /b
)

:ScanLoop
cls
echo ========================================================
echo     PlainMap Scanner ^& Plain-English Security Analyzer
echo ========================================================
echo.
echo [OK] Running with full Administrator privileges.
echo.

set TARGET=192.168.1.0/24
set /p TARGET="Enter IP or Subnet to scan [Default: 192.168.1.0/24, or 'q' to quit]: "
if /i "%TARGET%"=="q" goto End
if /i "%TARGET%"=="exit" goto End
if "%TARGET%"=="" set TARGET=192.168.1.0/24

echo.
echo Select scan mode:
echo   1. Device ^& OS Inventory (Detects Android, Windows, Mac, Router, and open ports)
echo   2. Quick Ping Sweep (Finds who is awake on Wi-Fi without port scanning)
echo   3. Full Security ^& Vulnerability Audit (Ports, OS, Scripts, UDP, Traceroute)
echo.
set /p CHOICE="Choose an option (1-3) [Default: 1, or 'q' to quit]: "
if /i "%CHOICE%"=="q" goto End
if /i "%CHOICE%"=="exit" goto End
if "%CHOICE%"=="" set CHOICE=1

set PROFILE=devices
if "%CHOICE%"=="2" set PROFILE=quick
if "%CHOICE%"=="3" set PROFILE=full

echo.
set DECOY=
set /p DECOY="Optional: Enter decoy IP(s) to cloak scan (e.g. 192.168.1.99, or RND:5, or press Enter to skip): "
if /i "%DECOY%"=="q" goto End
if /i "%DECOY%"=="exit" goto End

if not "%DECOY%"=="" (
    powershell.exe -ExecutionPolicy Bypass -NoProfile -File "%~dp0run_scan.ps1" -Target "%TARGET%" -Profile "%PROFILE%" -Decoy "%DECOY%"
) else (
    powershell.exe -ExecutionPolicy Bypass -NoProfile -File "%~dp0run_scan.ps1" -Target "%TARGET%" -Profile "%PROFILE%"
)

set SCAN_STATUS=%ERRORLEVEL%
if %SCAN_STATUS% EQU 2 (
    goto ScanLoop
)

:End
echo.
echo [*] PlainMap finished. Exiting...
exit /b
