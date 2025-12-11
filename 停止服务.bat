@echo off
chcp 65001 >nul
title Stop Phishing Sentinel
PowerShell -ExecutionPolicy Bypass -File "%~dp0stop.ps1"
pause
