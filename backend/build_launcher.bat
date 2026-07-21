@echo off
setlocal
set "ROOT_DIR=%~dp0"
set "PYTHON_EXE=C:\Users\dell\AppData\Local\Microsoft\WindowsApps\PythonSoftwareFoundation.Python.3.11_qbz5n2kfra8p0\python.exe"

pushd "%ROOT_DIR%"
"%PYTHON_EXE%" -m PyInstaller --noconfirm --clean --onefile --name SentraIQ_SOC_Launcher system_launcher.py
popd
