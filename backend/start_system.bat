@echo off
setlocal
set "ROOT_DIR=%~dp0"
set "EXE=%ROOT_DIR%dist\SentraIQ_SOC_Launcher.exe"
set "PYTHON_EXE=C:\Users\dell\AppData\Local\Microsoft\WindowsApps\PythonSoftwareFoundation.Python.3.11_qbz5n2kfra8p0\python.exe"

set "CMD_ARGS=%*"
if "%CMD_ARGS%"=="" set "CMD_ARGS=start --open-browser"

if exist "%EXE%" (
    "%EXE%" %CMD_ARGS%
) else (
    "%PYTHON_EXE%" "%ROOT_DIR%system_launcher.py" %CMD_ARGS%
)
