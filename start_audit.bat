
@echo off
title AWS Security Audit System
cd /d "%~dp0"

echo ========================================
echo       AWS SECURITY AUDIT SYSTEM
echo ========================================
echo Python - Boto3 - Ollama AI
echo.

if not exist ".venv\Scripts\python.exe" (
    echo ERROR: Python environment not found.
    pause
    exit /b 1
)

if not exist "main.py" (
    echo ERROR: main.py not found.
    pause
    exit /b 1
)

".venv\Scripts\python.exe" main.py

echo.
pause
