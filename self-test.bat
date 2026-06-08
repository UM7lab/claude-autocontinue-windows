@echo off
chcp 65001 >nul
title Claude Watchdog Self-Test
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0claude-watchdog.ps1" -SelfTest
echo.
pause
