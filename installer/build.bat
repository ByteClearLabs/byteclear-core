@echo off
REM 本地打包：python -m PyInstaller ...（见 build.py）
cd /d "%~dp0.."
python build.py
pause
