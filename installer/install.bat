@echo off
REM ByteClear Ledger v0.1.6 - Windows installer (run as Administrator)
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
REM Desktop shortcut: opens the live activity board in your browser
powershell -NoProfile -Command "$w=New-Object -ComObject WScript.Shell; $s=$w.CreateShortcut([Environment]::GetFolderPath('Desktop')+'\ByteClear Live.lnk'); $s.TargetPath='%DEST%\byteclear.exe'; $s.Arguments='live'; $s.WorkingDirectory='%DEST%'; $s.Save()" >nul 2>&1
echo.
echo ============================================================
echo  ByteClear Ledger installed successfully
echo ============================================================
echo  Program      : %DEST%\byteclear.exe
echo  Local ledger : %DEST%\ledger.db
echo  Desktop      : "ByteClear Live" shortcut created - double-click
echo                 to open the live activity board in your browser
echo  Auto-start   : task %TASK% runs the capture daemon at logon
echo.
echo  Open the board any time: http://127.0.0.1:8765
echo  Uninstall: run uninstall.bat in this folder
echo ============================================================
echo.
pause
exit /b 0
:args
echo ByteClear install.bat - right-click and run as Administrator
endlocal
