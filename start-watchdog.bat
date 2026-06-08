@echo off
chcp 65001 >nul
title Claude Code Auto-Continue Watchdog
cd /d "%~dp0"
echo Starting Claude Code rate-limit watchdog...
echo.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0claude-watchdog.ps1"
echo.
echo ============================================================
echo  Watchdog stopped. Press any key to close this window.
echo ============================================================
pause >nul
