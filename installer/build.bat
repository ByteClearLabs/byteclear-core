@echo off
REM Local packaging: python -m PyInstaller ... (see build.py)
cd /d "%~dp0.."
python build.py
pause
