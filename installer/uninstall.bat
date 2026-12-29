@echo off
REM ByteClear Ledger v0.1 — 卸载（只删安装副本与计划任务，保留本地账本与回执）
setlocal
set "DEST=%LOCALAPPDATA%\ByteClear"
schtasks /Delete /TN "ByteClearLedger" /F >nul 2>&1
if exist "%DEST%\byteclear.exe" del /Q "%DEST%\byteclear.exe" >nul
echo [OK] 已停止自启并移除程序副本
echo [NOTE] 本地账本与回执保留在 %DEST%（本地数据主权）：%DEST%\ledger.db
pause
endlocal
