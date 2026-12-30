@echo off
REM ByteClear Ledger v0.1 - Windows installer (run as Administrator)
setlocal
if not "%~1"=="" goto :args
net session >nul 2>&1
if errorlevel 1 (
  echo [ERROR] Right-click install.bat and run as Administrator (admin-mode kernel event capture, no driver signing required)
  pause
  exit /b 1
)
set "DEST=%LOCALAPPDATA%\ByteClear"
if not exist "%DEST%" mkdir "%DEST%"
copy /Y "%~dp0byteclear.exe" "%DEST%\byteclear.exe" >nul
if errorlevel 1 (
  echo [ERROR] byteclear.exe not found; run build.bat first
  pause
  exit /b 1
)
REM Logon auto-start (current user, highest run level): serve daemon, restarts capture window every 300s
set "TASK=ByteClearLedger"
schtasks /Delete /TN "%TASK%" /F >nul 2>&1
schtasks /Create /TN "%TASK%" /SC ONLOGON /RL HIGHEST /TR "\"%DEST%\byteclear.exe\" serve" /F >nul
echo [OK] Installed to %DEST%\byteclear.exe
echo [OK] Registered logon auto-start task %TASK% (local ledger: %DEST%\ledger.db)
echo.
echo Common commands:
echo   "%DEST%\byteclear.exe" status
echo   "%DEST%\byteclear.exe" timeline --n 20
echo   "%DEST%\byteclear.exe" receipt
echo   "%DEST%\byteclear.exe" gate
echo.
echo Live activity board (screen share / team discussion): open http://127.0.0.1:8765 in your browser (loopback only)
echo.
echo Uninstall: run uninstall.bat in this folder
pause
exit /b 0
:args
echo ByteClear install.bat - right-click and run as Administrator
endlocal
