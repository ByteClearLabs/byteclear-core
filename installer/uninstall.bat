@echo off
REM ByteClear Ledger v0.1 - uninstall (removes installed copy and scheduled task only; keeps local ledger and receipts)
setlocal
set "DEST=%LOCALAPPDATA%\ByteClear"
schtasks /Delete /TN "ByteClearLedger" /F >nul 2>&1
if exist "%DEST%\byteclear.exe" del /Q "%DEST%\byteclear.exe" >nul
echo [OK] Stopped auto-start and removed the program copy
echo [NOTE] Local ledger and receipts are kept in %DEST% (local data sovereignty): %DEST%\ledger.db
pause
endlocal
