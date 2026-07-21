@echo off
setlocal
set "ROOT_DIR=%~dp0"
set "EXE=%ROOT_DIR%dist\SentraIQ_SOC_Launcher.exe"
set "PYTHON_EXE=C:\Users\dell\AppData\Local\Microsoft\WindowsApps\PythonSoftwareFoundation.Python.3.11_qbz5n2kfra8p0\python.exe"

if exist "%EXE%" (
    "%EXE%" stop %*
) else (
    "%PYTHON_EXE%" "%ROOT_DIR%system_launcher.py" stop %*
)
