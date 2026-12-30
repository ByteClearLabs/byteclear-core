@echo off
rem ByteClear installer: the main program self-installs (%%LOCALAPPDATA%%\ByteClear,
rem desktop shortcut) and opens its window on first launch. Nothing else to click.
start "" "%~dp0byteclear.exe"
