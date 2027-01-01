"""ByteClear Ledger packaging script (local build, outputs dist/byteclear.exe)."""
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
cmd = [
    sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean",
    "--onefile", "--noconsole", "--name", "byteclear",
    "--icon", os.path.join(ROOT, "assets", "byteclear.ico"),
    "--splash", os.path.join(ROOT, "assets", "splash.png"),
    "--hidden-import", "pyi_splash",
    "--paths", os.path.join(ROOT, "agent"),
    "--hidden-import", "bc_agent",
    "--hidden-import", "bc_cdp",
    "--hidden-import", "bc_inner_observer",
    "--hidden-import", "bc_live",
    "--hidden-import", "win32clipboard",
    "--hidden-import", "win32file",
    "--hidden-import", "win32con",
    "--hidden-import", "wmi",
    "--hidden-import", "pythoncom",
    "--hidden-import", "websocket",
    "--hidden-import", "webview",
    "--collect-submodules", "webview",
    "--distpath", os.path.join(ROOT, "dist"),
    "--workpath", os.path.join(ROOT, "build"),
    "--specpath", os.path.join(ROOT, "build"),
    os.path.join(ROOT, "byteclear.py"),
]
sys.exit(subprocess.call(cmd, cwd=ROOT))
