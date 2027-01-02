"""ByteClear Ledger client unified entry point v0.1 (installable build).

From source: python byteclear.py status
Installed:   byteclear.exe status
Local data sovereignty: ledger, receipts and install_id all live under %LOCALAPPDATA%\\ByteClear
(in source mode, agent/data for development).
"""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime, timezone

VERSION = "0.2.14"
UPDATE_ENDPOINT = "https://byteclear.dev/api/v1/version"

HERE = os.path.dirname(os.path.abspath(sys.executable if getattr(sys, "frozen", False) else __file__))
sys.path.insert(0, os.path.join(HERE, "agent"))

import bc_agent
import bc_cdp
import bc_inner_observer
import bc_live

# Single version source: the board title/badge/footer read CLIENT_VERSION.
bc_live.CLIENT_VERSION = VERSION

try:  # Reconciliation engine is closed-source and only present in internal builds; the public Ledger client runs standalone.
    import bc_reconcile
except ImportError:
    bc_reconcile = None

FROZEN = getattr(sys, "frozen", False)
if FROZEN:
    DATA_DIR = os.path.join(os.environ.get("LOCALAPPDATA", HERE), "ByteClear")
else:
    DATA_DIR = bc_agent.DATA_DIR
bc_agent.DATA_DIR = DATA_DIR
bc_agent.LEDGER_DB = os.path.join(DATA_DIR, "ledger.db")
INSTALL_ID_FILE = os.path.join(DATA_DIR, "install_id.json")


def install_id():
    os.makedirs(DATA_DIR, exist_ok=True)
    if os.path.exists(INSTALL_ID_FILE):
        with open(INSTALL_ID_FILE, encoding="utf-8") as f:
            return json.load(f)
    obj = {"install_id": str(uuid.uuid4()),
           "created_at": datetime.now(timezone.utc).isoformat(),
           "client": "byteclear-ledger/0.1",
           "protocol": "action-event/0.1"}
    with open(INSTALL_ID_FILE, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2)
    return obj


def status():
    ident = install_id()
    con = bc_agent.open_ledger()
    n, = con.execute("SELECT COUNT(*) FROM events").fetchone()
    ok, msg = bc_agent.verify_chain(con)
    receipts = 0
    rdir = os.path.join(DATA_DIR, "receipts")
    if os.path.isdir(rdir):
        receipts = len([f for f in os.listdir(rdir) if f.startswith("receipt-")])
    print(json.dumps({
        "version": VERSION,
        "install_id": ident["install_id"][:8],
        "client": ident["client"],
        "events": n,
        "receipts_shared": receipts,
        "chain": "OK" if ok else msg,
        "license_key": "set" if bc_live.load_license_key() else "none",
        "data_dir": DATA_DIR,
    }, ensure_ascii=False, indent=2))


GATE_ENDPOINT = "https://byteclear.dev/api/v1/gate"


def gate(share=False):
    """Local observability of installs and usage; --share is explicit opt-in and uploads only an anonymous fingerprint and counts."""
    import urllib.request
    ident = install_id()
    con = bc_agent.open_ledger()
    by_type = dict(con.execute("SELECT type, COUNT(*) FROM events GROUP BY type"))
    agents = set()
    for (d,) in con.execute("SELECT detail FROM events WHERE type='sdk.self_report'"):
        a = json.loads(d).get("agent")
        if a:
            agents.add(a)
    rdir = os.path.join(DATA_DIR, "receipts")
    receipts = len([f for f in os.listdir(rdir) if f.startswith("receipt-")]) if os.path.isdir(rdir) else 0
    ok, msg = bc_agent.verify_chain(con)
    out = {
        "install_id": ident["install_id"],
        "local_installs": 1,
        "receipts_generated": receipts,
        "sdk_agents_observed": sorted(agents),
        "events_by_type": by_type,
        "chain": "OK" if ok else msg,
        "gate_12w": {"installs": ">=1000", "shared_receipts": ">=50",
                     "third_party_sdk_teams": ">=10", "enterprise_inquiries": ">=3 (manual)"},
    }
    if share:
        payload = {
            "install_fingerprint": hashlib.sha256(ident["install_id"].encode()).hexdigest(),
            "client": ident["client"],
            "receipts_generated": receipts,
            "sdk_agents_observed": sorted(agents),
            "events_by_type": by_type,
            "chain": "OK" if ok else "BROKEN",
        }
        req = urllib.request.Request(
            GATE_ENDPOINT, data=json.dumps(payload).encode("utf-8"), method="POST",
            headers={"Content-Type": "application/json", "User-Agent": ident["client"]})
        try:
            with urllib.request.urlopen(req, timeout=8) as resp:
                out["shared"] = json.loads(resp.read().decode())
        except Exception as e:
            out["shared_error"] = str(e)
    print(json.dumps(out, ensure_ascii=False, indent=2))


SPLASH_SHOWN_AT = time.monotonic()
SPLASH_GUI_DWELL = 2.5  # keep the brand splash readable on GUI launches


def close_splash(min_dwell=0.0):
    """Dismiss the PyInstaller bootloader splash when the board is ready.

    GUI launches pass SPLASH_GUI_DWELL so the splash stays up long enough to
    read; text CLI commands close it immediately.
    """
    try:
        import pyi_splash
        if not pyi_splash.is_alive():
            return
        if min_dwell > 0:
            wait = min_dwell - (time.monotonic() - SPLASH_SHOWN_AT)
            if wait > 0:
                time.sleep(wait)
        pyi_splash.close()
    except Exception:
        pass


def _capture_loop(tag="serve"):
    """Background kernel/clipboard/file capture with 300s subscription rotation
    (avoids silent long-lived WMI subscription expiry)."""
    threading.Thread(target=bc_cdp.background_loop, daemon=True).start()
    threading.Thread(target=bc_inner_observer.background_loop, daemon=True).start()
    while True:
        try:
            bc_agent.capture(300)
        except Exception as e:
            print(f"[{tag}] Capture window error: {e}", flush=True)
        time.sleep(1)


def serve(port=bc_live.DEFAULT_PORT, expose=False, token=""):
    """Continuous daemon: local live board + background capture."""
    bc_live.start(port, expose=expose, token=token)
    close_splash(SPLASH_GUI_DWELL)
    _capture_loop("serve")


def sensor(port=bc_live.DEFAULT_PORT, token="", pair_code="", name="", capture=True):
    """LAN sensor daemon: capture this machine's activity and expose a read-only,
    token-gated API to the LAN so another machine's ByteClear board can watch it.
    The raw ledger stays here; the watcher only pulls event lines. The token is
    granted through pair-code authorization (HMAC over a server-issued nonce);
    the sensor also answers LAN discovery probes with name/port only.
    capture=False serves the existing ledger only — used by Share on LAN on the
    dashboard machine, which already runs the capture loop (cross-process appends
    would race the hash chain)."""
    bc_live.start(port, expose=True, token=token, pair_code=pair_code, name=name)
    close_splash(SPLASH_GUI_DWELL)
    if not capture:
        while True:
            time.sleep(3600)
    threading.Thread(target=bc_cdp.background_loop, daemon=True).start()
    threading.Thread(target=bc_inner_observer.background_loop, daemon=True).start()
    while True:
        try:
            bc_agent.capture(300)
        except Exception as e:
            print(f"[sensor] Capture window error: {e}", flush=True)
        time.sleep(1)


def _console_is_fresh():
    """True when this process owns its console alone (i.e. launched by double-click,
    not from an existing terminal) — hiding it then is safe."""
    try:
        import ctypes
        arr = (ctypes.c_ulong * 64)()
        n = ctypes.windll.kernel32.GetConsoleProcessList(arr, 64)
        return n <= 1
    except Exception:
        return False


def hide_fresh_console():
    """Hide the console window for GUI paths when launched by double-click.
    No-op in windowed (--noconsole) builds, which never own a console."""
    if not _console_is_fresh():
        return
    try:
        import ctypes
        hwnd = ctypes.windll.user32.GetConsoleWindow()
        if hwnd:
            ctypes.windll.user32.ShowWindow(hwnd, 0)
    except Exception:
        pass


def attach_parent_console():
    """Windowed (--noconsole) build: reattach to the caller's terminal so CLI
    subcommands print normally. No-op when already attached (console build or
    direct terminal run)."""
    if not FROZEN:
        return
    try:
        import ctypes
        k = ctypes.windll.kernel32
        if k.GetConsoleWindow():
            return
        if not k.AttachConsole(-1):  # ATTACH_PARENT_PROCESS
            return
        out = open("CONOUT$", "w", buffering=1, encoding="utf-8", closefd=False)
        sys.stdout = out
        sys.stderr = out
    except Exception:
        pass


def cleanup_old_exe():
    """Remove the previous binary left behind by a self-update swap."""
    try:
        old = sys.executable + ".old"
        if os.path.exists(old):
            os.remove(old)
    except Exception:
        pass


def _version_tuple(v):
    return tuple(int(x) for x in str(v).strip().lstrip("v").split(".") if x.isdigit())


def _fetch(url, timeout, current=None):
    """GET bytes with one retry; raises on double failure."""
    import urllib.request
    last = None
    for _ in range(2):
        try:
            req = urllib.request.Request(url, headers={
                "User-Agent": "byteclear-ledger/" + (current or VERSION)})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read()
        except Exception as e:
            last = e
            time.sleep(1)
    raise last


def check_update(current):
    """Return release info dict when the server offers a newer version; None otherwise
    (any network/parse failure is silent)."""
    try:
        info = json.loads(_fetch(UPDATE_ENDPOINT, 15, current).decode("utf-8"))
        remote = str(info.get("version") or "")
        if remote and _version_tuple(remote) > _version_tuple(current) and info.get("url"):
            return info
    except Exception:
        pass
    return None


def _update_state_write(**kv):
    """Best-effort update progress record; the board surfaces it via /api/meta."""
    try:
        p = os.path.join(DATA_DIR, "update-state.json")
        with open(p, "w", encoding="utf-8") as f:
            json.dump(dict(kv, at=datetime.now(timezone.utc).isoformat()), f)
    except Exception:
        pass


def auto_update(current):
    """Startup self-update — fully non-blocking. The version check AND the 21 MB
    download both run in a daemon thread while the live board opens (the check
    gets a generous timeout for long network paths). When the zip is verified
    the running exe is swapped in place (rename-then-copy, allowed while
    running on Windows); it applies on the NEXT launch and the board shows an
    'update ready' badge via /api/meta. Progress and failures are recorded to
    update-state.json so the board can show what happened. Closing the app
    mid-download just means the next launch tries again."""
    if not FROZEN:
        return

    def work():
        info = check_update(current)
        if not info:
            # Distinguish "already latest" from "could not reach the update endpoint".
            try:
                raw = _fetch(UPDATE_ENDPOINT, 15, current)
                remote = str((json.loads(raw.decode("utf-8")) or {}).get("version") or "")
                _update_state_write(result="up-to-date", remote=remote)
            except Exception as e:
                _update_state_write(result="check failed", error=str(e)[:200])
            return
        _update_state_write(result="downloading", version=info["version"])
        _download_and_swap(sys.executable, info)

    threading.Thread(target=work, daemon=True).start()


def _download_and_swap(current, info):
    import zipfile
    old = current + ".old"
    tmpd = os.path.join(DATA_DIR, "update")
    try:
        os.makedirs(tmpd, exist_ok=True)
        zpath = os.path.join(tmpd, "byteclear-%s.zip" % info["version"])
        with open(zpath, "wb") as f:
            f.write(_fetch(info["url"], 300, current))
        want = str(info.get("sha256") or "").lower()
        if want:
            h = hashlib.sha256()
            with open(zpath, "rb") as f:
                for chunk in iter(lambda: f.read(1024 * 256), b""):
                    h.update(chunk)
            if h.hexdigest() != want:
                os.remove(zpath)
                _update_state_write(result="failed", version=info["version"],
                                    error="sha256 mismatch")
                return
        with zipfile.ZipFile(zpath) as z:
            name = next(n for n in z.namelist() if n.endswith("/byteclear.exe")
                        or n == "byteclear.exe")
            staged = os.path.join(tmpd, "byteclear.new.exe")
            with open(staged, "wb") as f:
                f.write(z.read(name))
        # Swap in place while this process keeps running (no forced restart).
        if os.path.exists(old):
            os.remove(old)
        os.rename(current, old)           # renaming a running exe is allowed on Windows
        shutil.copyfile(staged, current)  # new binary takes the original path
        os.remove(staged)
        with open(os.path.join(DATA_DIR, "update-pending.json"), "w",
                  encoding="utf-8") as f:
            json.dump({"version": info["version"],
                       "at": datetime.now(timezone.utc).isoformat()}, f)
        _update_state_write(result="ready", version=info["version"])
    except Exception as e:
        _update_state_write(result="failed", version=info["version"],
                            error=str(e)[:200])
        if os.environ.get("BC_UPDATE_DEBUG"):
            import traceback
            traceback.print_exc()
        try:  # half-done swap: restore the original name
            if not os.path.exists(current) and os.path.exists(old):
                os.rename(old, current)
        except Exception:
            pass


INSTALL_LNK_PS = (
    "$w=New-Object -ComObject WScript.Shell;"
    "$s=$w.CreateShortcut([Environment]::GetFolderPath('Desktop')+'\\ByteClear.lnk');"
    "$s.TargetPath='%s';$s.WorkingDirectory='%s';$s.Save()"
)


def ensure_installed():
    """First-launch self-install: when running from outside the install dir
    (e.g. straight from the downloaded zip), copy ourselves into
    %%LOCALAPPDATA%%\\ByteClear, create a desktop shortcut, and relaunch the
    installed copy with the GUI. Returns True when ready to run in place."""
    if not FROZEN:
        return True
    target_dir = os.path.join(os.environ.get("LOCALAPPDATA", HERE), "ByteClear")
    if os.path.abspath(HERE) == os.path.abspath(target_dir):
        return True
    try:
        os.makedirs(target_dir, exist_ok=True)
        target = os.path.join(target_dir, "byteclear.exe")
        same = os.path.abspath(sys.executable) == os.path.abspath(target)
        launched_from = sys.executable
        if not same:
            try:
                shutil.copy2(sys.executable, target)
                launched_from = target
            except Exception:
                # Target busy (previous instance running) or protected — keep
                # running in place; the copy succeeds on a later clean launch.
                launched_from = sys.executable
        # Desktop icon: proper .lnk via PowerShell COM, fallback to a .cmd launcher.
        desktops = [os.path.join(os.environ.get("USERPROFILE", target_dir), "Desktop"),
                    os.path.join(os.environ.get("USERPROFILE", target_dir),
                                 "OneDrive", "Desktop")]
        lnk = next((os.path.join(d, "ByteClear.lnk") for d in desktops
                    if os.path.exists(os.path.join(d, "ByteClear.lnk"))), None)
        if lnk is None:
            subprocess.run(
                ["powershell", "-NoProfile", "-Command",
                 INSTALL_LNK_PS % (target, target_dir)],
                timeout=20, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            lnk = next((os.path.join(d, "ByteClear.lnk") for d in desktops
                        if os.path.exists(os.path.join(d, "ByteClear.lnk"))), None)
        if lnk is None and desktops[0]:
            try:
                with open(os.path.join(desktops[0], "ByteClear.cmd"), "w",
                          encoding="ascii") as f:
                    f.write('@echo off\r\nstart "" /min "%s"\r\n' % target)
            except Exception:
                pass  # best effort; the GUI still opens
        if launched_from == target:
            # DETACHED_PROCESS: the relaunched GUI gets no console window at all
            # (a fresh console would flash and print() would draw into it behind the
            # native window). print() is a silent no-op without a console.
            detached = 0x00000008
            subprocess.Popen([target], cwd=target_dir, close_fds=True,
                             creationflags=detached)
            return False
        return True  # continue in place (GUI still opens)
    except Exception:
        return True  # fall through to in-place GUI


def live(port=bc_live.DEFAULT_PORT):
    """Start the local live activity board, background capture and present it in a
    native client window (pywebview / WebView2); falls back to the default browser
    when unavailable. Blocks until the window is closed."""
    hide_fresh_console()
    srv = bc_live.start(port)
    threading.Thread(target=_capture_loop, args=("live",), daemon=True).start()
    close_splash(SPLASH_GUI_DWELL)
    url, native = bc_live.present(srv)
    if native:
        print(f"[live] board at {url} (native window) — closed", flush=True)
        srv.shutdown()
        return
    print(f"[live] board at {url} (browser) — press Ctrl+C to stop", flush=True)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        srv.shutdown()


WELCOME = """
============================================================
 ByteClear Ledger v{version}
============================================================
 Installed to : {dest}
 Local ledger : {ledger}
 Live board   : http://127.0.0.1:8765 (loopback only)

 Run these from a terminal (or use the desktop shortcut):
   byteclear.exe live              open the live board (native window)
   byteclear.exe status            install id, events, chain state
   byteclear.exe timeline --n 20   deterministic rules timeline
   byteclear.exe receipt           export a shareable receipt
   byteclear.exe import-receipts receipts.jsonl   ingest signed SDK self-reports
   byteclear.exe activate --key KEY  organization license (extended replay/export)
   byteclear.exe sensor --token SECRET  LAN sensor daemon (read-only API for another
                                machine's board; raw evidence stays on this machine)
   byteclear.exe gate --share      opt-in anonymous usage metrics

 Replay/export window: 30 minutes free; extended windows are free during the
 beta — email hello@byteclear.dev for a license key.
 Raw evidence never leaves this machine. Full guide: README.md
============================================================
"""


# ---------- Self-certification: data-driven evidence for the certify pipeline ----------
# API-first: this CLI is one front-end; the same evidence report can be submitted by the
# Python SDK (byteclear_sdk.submit_evidence), a CI agent or a vendor cloud integration.
CERT_API = "https://byteclear.dev"


def _exe_sha256(path):
    if not path:
        return ""
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError as e:
        print(f"[certify] cannot read exe ({e}); fingerprint omitted")
        return ""


def _observed_permissions(rows, agent_exe=""):
    """Map a capture window's ledger events onto the permission catalog.

    Observable today: files, clipboard, child processes, browser (CDP), credentials on
    disk, autostart/installer traces. Network egress is not observable from the endpoint
    and stays on the developer's attestation + protocol v0.1 receipts.
    """
    obs = set()
    agent_names = {os.path.basename(agent_exe).lower()} if agent_exe else set()
    for typ, subj, det in rows:
        try:
            d = json.loads(det) if det else {}
        except Exception:
            d = {}
        path = str(d.get("path", "")) + " " + str(d.get("dir", ""))
        low = (str(subj) + " " + path + " " + str(d.get("cmdline", ""))).lower()
        if typ == "clipboard.write":
            obs.add("clipboard")
        elif typ == "process.start":
            exe = str(subj).lower()
            if exe and exe not in agent_names:
                if exe in ("msiexec.exe",) or "setup" in exe or "installer" in exe:
                    obs.add("install")
                if "schtasks" in low or "startup" in low:
                    obs.add("autostart")
                if "reg add" in low or "regedit" in low:
                    obs.add("sys_settings")
                if not any(x in exe for x in ("python", "node", "conhost", "cmd", "powershell",
                                              "cmd.exe", "dllhost", "runtime", "werfault")):
                    obs.add("proc_exec")
        elif typ == "file.change":
            if any(s in low for s in ("microsoft/outlook", "thunderbird", "/mail/", ".pst", ".ost")):
                obs.add("mail")
            if any(s in low for s in ("chrome/user data", "edge/user data", "firefox/profile",
                                      "history", "cookies", "login data", "places.sqlite")):
                obs.add("browser_data")
            if any(s in low for s in (":/windows", ":/program files", "windows/system32")):
                obs.add("fs.system")
            if any(s in low for s in ("desktop", "documents", "downloads")):
                obs.add("fs.userdocs")
                if low.endswith((".doc", ".docx", ".pdf", ".txt", ".md", ".xlsx", ".pptx")) or \
                   any(low.endswith(x) for x in (".doc", ".docx", ".pdf", ".txt", ".md", ".xlsx", ".pptx")):
                    obs.add("private_docs")
            if any(s in low for s in ("id_rsa", "id_ed25519", ".ssh", ".aws", ".kube",
                                      "credential", "token", "apikey", "api_key", ".netrc")):
                obs.add("credentials")
        elif typ.startswith("browser."):
            obs.add("browser_data")
    return obs


def _cert_slugify(s):
    import re
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")[:40] or "agent"


def _http_json(url, body=None, method=None):
    import urllib.request
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method or ("POST" if data else "GET"),
                                 headers={"Content-Type": "application/json",
                                          "User-Agent": "byteclear-certify/" + VERSION})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read().decode())


def cmd_certify(a):
    import getpass
    import hmac as hm
    api = a.api.rstrip("/")
    agent_exe = os.path.abspath(a.exe) if a.exe else ""
    declared = {}
    if a.permissions:
        declared = {k: bool(v) for k, v in json.loads(a.permissions).items()}

    print(f"[certify] evidence window: exercise your agent NOW ({a.seconds}s) — "
          f"files, clipboard and child processes are recorded into the local ledger")
    con = bc_agent.open_ledger()
    since, = con.execute("SELECT COALESCE(MAX(seq),0) FROM events").fetchone()
    con.close()
    bc_agent.capture(a.seconds)
    con = bc_agent.open_ledger()
    rows = con.execute("SELECT type, subject, detail FROM events WHERE seq > ? ORDER BY seq",
                       (since,)).fetchall()
    con.close()

    observed = _observed_permissions(rows, agent_exe)
    report = {
        "agent": a.agent, "vendor": a.vendor, "url": a.url, "marker": a.marker or "",
        "version": a.version,
        "exe_sha256": _exe_sha256(agent_exe),
        "observed_permissions": sorted(observed),
        "unobservable_permissions": ["net_upload", "net_download", "telemetry"],
        "declared_permissions": declared,
        "declares": a.declare or [],
        "capture": {"seconds": a.seconds, "events": len(rows)},
        "tool": f"byteclear-certify/{VERSION}",
        "install_id": install_id()["install_id"][:8],
    }

    print("\n[certify] permission matrix (declared vs observed):")
    for k in sorted(set(declared) | observed):
        dec = "true" if declared.get(k) else "not declared"
        ob = "OBSERVED" if k in observed else "not observed"
        warn = "  <-- VIOLATION" if (k in observed and not declared.get(k)) else ""
        print(f"  {k:<14} declared={dec:<12} observed={ob}{warn}")

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    out = os.path.join(DATA_DIR, f"certify-report-{stamp}.json")
    os.makedirs(DATA_DIR, exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=1)
    print(f"[certify] report saved: {out}")

    if not a.submit:
        print("[certify] dry run — re-run with --submit to send this report "
              "(--token TOKEN, or omit --token to apply first)")
        return

    token = a.token or getpass.getpass("Certification token (leave empty to apply first): ").strip()
    slug = _cert_slugify(a.agent)
    if not token:
        resp = _http_json(api + "/api/v1/certify/apply", {
            "agent": a.agent, "vendor": a.vendor, "url": a.url, "contact": a.contact,
            "marker": a.marker or "", "permissions": declared, "declares": a.declare or [],
        })
        token = str(resp.get("token") or "")
        slug = str(resp.get("slug") or slug)
        print(f"[certify] applied: slug={slug} no={resp.get('certification_no')} "
              f"plan={resp.get('plan')}")
        print("[certify] TOKEN (store it now, shown once): " + token)

    canonical = json.dumps(report, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    sig = hm.new(token.encode(), canonical.encode(), hashlib.sha256).hexdigest()
    resp = _http_json(api + "/api/v1/certify/evidence",
                      {"slug": slug, "token": token, "report": report, "sig": sig})
    print(f"[certify] server decision: status={resp.get('status')} "
          f"violations={resp.get('violations')}")
    print("[certify] " + str(resp.get("note") or ""))
    if resp.get("status") == "certified":
        print(f"[certify] listed at {api}/certified — the client badge appears automatically.")


def welcome():
    print(WELCOME.format(dest=DATA_DIR, ledger=bc_agent.LEDGER_DB, version=VERSION))
    try:
        input("Press Enter to close this window...")
    except EOFError:
        pass



def main():
    if FROZEN and len(sys.argv) > 1:
        attach_parent_console()
    ap = argparse.ArgumentParser(description="ByteClear Ledger v" + VERSION)
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("status")
    a = sub.add_parser("activate")
    a.add_argument("--key", required=True,
                   help="Organization license key (enables extended replay/export windows)")
    g = sub.add_parser("gate"); g.add_argument("--share", action="store_true",
        help="Explicit opt-in: upload only an anonymous install fingerprint and counts to the anonymous metrics endpoint")
    s = sub.add_parser("serve"); s.add_argument("--port", type=int, default=bc_live.DEFAULT_PORT)
    sn = sub.add_parser("sensor",
                        help="LAN sensor daemon: token-gated read-only API for another machine's board")
    sn.add_argument("--token", required=True, help="Shared secret for LAN viewers (min 8 chars)")
    sn.add_argument("--pair-code", default="",
                    help="Pair code viewers must prove to receive the token (default: auto-generate and print)")
    sn.add_argument("--name", default="", help="Name shown to LAN viewers (default: hostname)")
    sn.add_argument("--no-capture", action="store_true",
                    help="Serve the existing ledger only (used by Share on LAN on the dashboard machine)")
    sn.add_argument("--port", type=int, default=bc_live.DEFAULT_PORT)
    l = sub.add_parser("live"); l.add_argument("--port", type=int, default=bc_live.DEFAULT_PORT)
    c = sub.add_parser("capture"); c.add_argument("--seconds", type=int, default=15)
    t = sub.add_parser("timeline"); t.add_argument("--n", type=int, default=50)
    r = sub.add_parser("receipt"); r.add_argument("--out", default=None)
    sub.add_parser("verify")
    sub.add_parser("stats")
    if bc_reconcile is not None:
        sub.add_parser("reconcile-demo")
        b = sub.add_parser("browser"); b.add_argument("--seconds", type=int, default=10)
        b.add_argument("--url", default="https://example.com")
    bc = sub.add_parser("browser-connect")
    bc.add_argument("--seconds", type=int, default=15)
    bc.add_argument("--port", type=int, default=None)
    bc.add_argument("--url", default=None)
    bc.add_argument("--ledger", action="store_true", help="Append observed events to the local hash-chain ledger")
    bc.add_argument("--guide", action="store_true", help="Print local Chrome attach instructions")
    ir = sub.add_parser("import-receipts",
                        help="Ingest a signed SDK receipts JSONL file into the ledger")
    ir.add_argument("file", help="Path to receipts JSONL (ReceiptEmitter output)")
    ce = sub.add_parser("certify",
                        help="Self-certification: capture evidence while you exercise your agent, "
                             "then submit a signed report (data-driven, automated)")
    ce.add_argument("--agent", required=True, help="Agent display name")
    ce.add_argument("--vendor", required=True, help="Vendor / developer name")
    ce.add_argument("--url", required=True, help="Agent homepage or repository URL")
    ce.add_argument("--contact", default="", help="Contact email (required when applying)")
    ce.add_argument("--marker", default="", help="Process-name keyword customers can match")
    ce.add_argument("--version", default="", help="Agent version string")
    ce.add_argument("--exe", default="", help="Path to the agent binary (SHA-256 fingerprint)")
    ce.add_argument("--seconds", type=int, default=120, help="Evidence capture window")
    ce.add_argument("--permissions", default="",
                    help='Declared permission matrix JSON, e.g. \'{"fs.workspace": true}\'')
    ce.add_argument("--declare", action="append", default=[],
                    help="Free-text behavior contract line (repeatable)")
    ce.add_argument("--submit", action="store_true", help="Submit the signed report to the server")
    ce.add_argument("--token", default="", help="Certification token (empty = apply first)")
    ce.add_argument("--api", default=CERT_API, help="ByteClear API base URL")
    args = ap.parse_args()
    if args.cmd not in ("live", "serve", "sensor"):
        close_splash()
    if args.cmd == "sensor":
        if len(args.token) < 8:
            print("Sensor token must be at least 8 characters.")
            return
        pair_code = args.pair_code or bc_live.new_pair_code()
        print(f"[sensor] Pair code: {pair_code} — enter this on the watching "
              f"machine's dashboard to connect. Raw evidence stays on this machine.")
        print(f"[sensor] LAN sensor running on 0.0.0.0:{args.port} — add it from another "
              f"machine's board with this URL and token. Raw evidence stays on this machine.")
        sensor(args.port, token=args.token, pair_code=pair_code, name=args.name,
               capture=not args.no_capture)
        return
    if not args.cmd:
        # Bare launch (double-click): self-update, then GUI first, no text console.
        if FROZEN:
            cleanup_old_exe()
            auto_update(VERSION)
            if not ensure_installed():
                return  # relaunched from the installed copy
        live(getattr(args, "port", bc_live.DEFAULT_PORT))
        return
    if args.cmd == "status":
        status()
    elif args.cmd == "activate":
        st = bc_live.save_license_key(args.key.strip())
        if st.get("licensed"):
            print(f"License activated: plan={st.get('plan')} org={st.get('org') or '-'} "
                  f"expires={st.get('expires') or '-'}")
            print("Extended replay/export windows are now enabled (up to 24 h).")
        else:
            os.makedirs(DATA_DIR, exist_ok=True)
            if os.path.exists(bc_live.license_path()):
                os.remove(bc_live.license_path())
            print("License NOT valid: " + str(st.get("error") or
                  "key not recognized or expired"))
            print("Request a free beta key at hello@byteclear.dev, then retry with your key.")
    elif args.cmd == "gate":
        gate(args.share)
    elif args.cmd == "serve":
        serve(args.port)
    elif args.cmd == "live":
        live(args.port)
    elif args.cmd == "capture":
        bc_agent.capture(args.seconds)
    elif args.cmd == "certify":
        cmd_certify(args)
    elif args.cmd == "timeline":
        con = bc_agent.open_ledger()
        for line in bc_agent.render_timeline(con, args.n):
            print(line)
    elif args.cmd == "receipt":
        con = bc_agent.open_ledger()
        out = args.out or os.path.join(DATA_DIR, "receipts",
            "receipt-" + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S") + ".txt")
        _, text = bc_agent.make_receipt(con, out)
        print(text)
    elif args.cmd == "verify":
        con = bc_agent.open_ledger()
        ok, msg = bc_agent.verify_chain(con)
        print(("OK  " if ok else "FAIL") + " " + msg)
    elif args.cmd == "stats":
        con = bc_agent.open_ledger()
        n, = con.execute("SELECT COUNT(*) FROM events").fetchone()
        by = dict(con.execute("SELECT type, COUNT(*) FROM events GROUP BY type"))
        ok, msg = bc_agent.verify_chain(con)
        print(f"events={n} by_type={by} chain={'OK' if ok else 'BROKEN: ' + msg}")
    elif args.cmd == "reconcile-demo":
        bc_reconcile.demo()
    elif args.cmd == "browser":
        acts = bc_reconcile.browser_capture(args.seconds, args.url)
        print(f"[cdp] Captured {len(acts)} browser actions")
        for a in acts[:20]:
            print(f"  {a['type']:<9} {a['subject']}")
    elif args.cmd == "browser-connect":
        if args.guide:
            bc_cdp.guide()
        else:
            acts = bc_cdp.capture(args.seconds, port=args.port, ledger=args.ledger, url=args.url)
            print(f"[cdp] Observed {len(acts)} local Chrome events")
            for a in acts[:20]:
                print(f"  {a['type']:<9} {a['subject']}")
    elif args.cmd == "import-receipts":
        con = bc_agent.open_ledger()
        try:
            imported, skipped = bc_live.ingest_receipts(con, args.file)
        finally:
            con.close()
        print(f"Imported {imported} signed self-reports ({skipped} skipped) into the ledger.")
        print("The live board now reconciles them against observed events (dual-mode flags).")


if __name__ == "__main__":
    main()
