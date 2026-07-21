@echo off
setlocal
title NIDS API - Startup Script

echo ==================================================
echo      NIDS API AUTOMATED STARTUP SCRIPT
echo ==================================================

:: 1. Check Python installation
python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Python is not installed or not in PATH.
    echo Please install Python 3.8+ and try again.
    pause
    exit /b 1
)

:: 2. Check Virtual Environment
if not exist venv (
    echo [INFO] Virtual environment not found. Creating one...
    python -m venv venv
)

:: 3. Activate Environment
echo [INFO] Activating virtual environment...
call venv\Scripts\activate
if %errorlevel% neq 0 (
    echo [ERROR] Failed to activate environment. Recreating...
    rmdir /s /q venv
    python -m venv venv
    call venv\Scripts\activate
)

:: 4. Verify venv integrity (handles moved project folders)
python -c "import sys; print(sys.executable)" > venv_check.tmp
set /p VENV_PATH=<venv_check.tmp
del venv_check.tmp
echo %VENV_PATH% | findstr /i "venv" >nul
if %errorlevel% neq 0 (
    echo [WARNING] Environment appears broken/moved. Recreating...
    deactivate >nul 2>&1
    rmdir /s /q venv
    python -m venv venv
    call venv\Scripts\activate
)

:: 5. Install Dependencies
echo [INFO] Checking dependencies...
python -m pip install --upgrade pip >nul
pip install -r requirements_api.txt

:: 6. Run Execution
echo [SUCCESS] Environment ready. Starting server...
echo Access API at: http://127.0.0.1:8000/docs
echo.
uvicorn api.main:app --reload --port 8000

if %errorlevel% neq 0 (
    echo.
    echo [ERROR] Server crashed or failed to start.
    echo Possible cause: Missing model files or port 8000 in use.
)

pause
