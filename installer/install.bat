@echo off
REM ByteClear Ledger v0.1 — Windows 安装脚本（需管理员权限运行）
setlocal
if not "%~1"=="" goto :args
net session >nul 2>&1
if errorlevel 1 (
  echo [ERROR] 请右键以管理员身份运行 install.bat（管理员态内核事件采集，免驱动签名）
  pause
  exit /b 1
)
set "DEST=%LOCALAPPDATA%\ByteClear"
if not exist "%DEST%" mkdir "%DEST%"
copy /Y "%~dp0byteclear.exe" "%DEST%\byteclear.exe" >nul
if errorlevel 1 (
  echo [ERROR] 未找到 byteclear.exe，请先执行 build.bat 打包
  pause
  exit /b 1
)
REM 开机自启（当前用户，运行级最高权限）：serve 连续守护，每 300 秒重启捕获窗口
set "TASK=ByteClearLedger"
schtasks /Delete /TN "%TASK%" /F >nul 2>&1
schtasks /Create /TN "%TASK%" /SC ONLOGON /RL HIGHEST /TR "\"%DEST%\byteclear.exe\" serve" /F >nul
echo [OK] 已安装到 %DEST%\byteclear.exe
echo [OK] 已注册开机自启计划任务 %TASK%（本地账本：%DEST%\ledger.db）
echo.
echo 常用命令：
echo   "%DEST%\byteclear.exe" status
echo   "%DEST%\byteclear.exe" timeline --n 20
echo   "%DEST%\byteclear.exe" receipt
echo   "%DEST%\byteclear.exe" gate
echo.
echo 实时看板（投屏/团队讨论）：浏览器打开 http://127.0.0.1:8765 （仅本机可访问）
echo.
echo 卸载：运行同目录 uninstall.bat
pause
exit /b 0
:args
echo ByteClear install.bat — 请右键以管理员身份运行
endlocal
