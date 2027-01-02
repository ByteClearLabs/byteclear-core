"""
ByteClear local live activity board v0.2 — the first layer of the layered public message ("Watch them work").

Loopback only: raw evidence never leaves this machine, never goes to the cloud, zero LLM.
Reuses bc_agent.RULES; every line is anchored to a ledger #seq. Open http://127.0.0.1:8765 on a
shared screen or in team discussions.

Recording: one-click record of the on-screen activity into a local .webm video (deterministic
canvas stage + MediaRecorder). Recording happens entirely in the browser, stays on this machine,
and is never uploaded.

Watchlist: search the platform agent registry (functional categories), add/remove monitored
agents, click a card to focus playback on one agent. Replay the ledger history (recordable)
and export to CSV/JSON — the free window is 30 minutes; extended windows are free during the
beta (email hello@byteclear.dev for a license key). All local-only.
"""
import argparse
import csv
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import bc_agent

DEFAULT_PORT = 8765

# Board UI version marker. Single source of truth is byteclear.py VERSION,
# which overwrites this after import (bc_live.CLIENT_VERSION = VERSION).
CLIENT_VERSION = "0.2.13"

# ---- LAN auto-discovery + pair-code authorization (v0.2.13) ----
# The sensor answers UDP broadcast probes on DISCOVERY_PORT with its name, TCP
# port and fingerprint only — never a secret. Access requires the sensor token,
# which a viewer obtains by pairing: the sender shows a short pair code on its
# screen; the viewer answers a server-issued nonce with HMAC(pair_code, nonce).
# The pair code itself never crosses the network. Pair attempts are rate-limited
# and the endpoint locks after repeated failures.
DISCOVERY_PORT = 8766
DISCOVERY_MAGIC = "BC-DISCOVER-v1"
PAIR_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
_SHARE_PORT = 8790


def sensor_id_for(token):
    """Stable non-secret fingerprint so viewers can dedupe/identify sensors."""
    return hashlib.sha256(("bc-sensor:" + token).encode()).hexdigest()[:8]


def new_pair_code():
    body = "".join(secrets.choice(PAIR_ALPHABET) for _ in range(8))
    return body[:4] + "-" + body[4:]


_PAIR = {"nonces": {}, "fails": 0, "locked_until": 0.0, "lock": threading.Lock()}


def pair_challenge():
    with _PAIR["lock"]:
        now = time.time()
        for k in [k for k, exp in _PAIR["nonces"].items() if exp < now]:
            _PAIR["nonces"].pop(k, None)
        if len(_PAIR["nonces"]) > 20:
            _PAIR["nonces"].clear()
        nonce = secrets.token_hex(16)
        _PAIR["nonces"][nonce] = now + 60
        return nonce


def pair_verify(pair_code, nonce, proof):
    """Return (ok, error). One-time nonce; constant-time proof compare; lockout."""
    with _PAIR["lock"]:
        now = time.time()
        if now < _PAIR["locked_until"]:
            return False, "locked"
        exp = _PAIR["nonces"].pop(nonce, None) if nonce else None
        expected = hmac.new(pair_code.encode(), (nonce or "").encode(),
                            hashlib.sha256).hexdigest()
        if exp and exp > now and hmac.compare_digest(proof or "", expected):
            _PAIR["fails"] = 0
            return True, ""
        _PAIR["fails"] += 1
        if _PAIR["fails"] >= 8:
            _PAIR["locked_until"] = now + 900
            _PAIR["fails"] = 0
            return False, "locked"
        return False, "bad pair code"


def _discovery_responder(srv, stop_evt):
    """Answer LAN broadcast probes while sensor mode is on (no secrets in reply)."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("", DISCOVERY_PORT))
        s.settimeout(1.0)
    except OSError:
        return
    name = getattr(srv, "share_name", "") or socket.gethostname()
    while not stop_evt.is_set():
        try:
            data, addr = s.recvfrom(2048)
            if data.decode("utf-8", "ignore").strip() != DISCOVERY_MAGIC:
                continue
            reply = json.dumps({
                "proto": "bc-sensor-v1", "name": name,
                "port": getattr(srv, "server_port", DEFAULT_PORT),
                "id": sensor_id_for(srv.lan_token),
                "nonce": pair_challenge(),
            })
            s.sendto(reply.encode(), addr)
        except socket.timeout:
            continue
        except OSError:
            break
    s.close()


_SCAN_CACHE = {"at": 0.0, "rows": []}


def lan_scan(fresh=False):
    """Probe the LAN (and this host) for ByteClear sensors; short-TTL cache."""
    global _SCAN_CACHE
    now = time.time()
    if not fresh and now - _SCAN_CACHE["at"] < 10:
        return _SCAN_CACHE["rows"]
    msg = DISCOVERY_MAGIC.encode()
    found = {}
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.settimeout(0.15)
    targets = ["<broadcast>", "255.255.255.255"]
    try:
        targets.append(socket.gethostbyname(socket.gethostname()))
    except OSError:
        pass
    for t in targets:
        try:
            s.sendto(msg, (t, DISCOVERY_PORT))
        except OSError:
            pass
    end = now + 1.0
    while time.time() < end:
        try:
            data, addr = s.recvfrom(2048)
            d = json.loads(data.decode("utf-8", "ignore"))
            if d.get("proto") == "bc-sensor-v1" and d.get("port"):
                d["_ip"] = addr[0]
                found[d.get("id") or addr[0]] = d
        except socket.timeout:
            continue
        except Exception:
            continue
    s.close()
    rows = sorted(found.values(), key=lambda r: (r.get("name") or "").lower())
    _SCAN_CACHE["at"] = time.time()
    _SCAN_CACHE["rows"] = rows
    return rows


# One shared sensor per dashboard, spawned from the board ("Share on LAN").
_SHARE = {"proc": None, "port": 0, "pair_code": "", "token": "", "name": "",
          "sid": ""}


def _lan_ip():
    """Best-effort primary LAN IP (for the sharebox hint; no traffic is sent)."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        return ""


def share_status():
    p = _SHARE["proc"]
    running = bool(p and p.poll() is None)
    if not running:
        _SHARE["proc"] = None
    return {"running": running, "port": _SHARE["port"],
            "pair_code": _SHARE["pair_code"] if running else "",
            "name": _SHARE["name"], "id": _SHARE["sid"],
            "lan_ip": _lan_ip(), "warn": _SHARE.get("warn", "")}


def share_start(name=""):
    if share_status()["running"]:
        return dict(share_status(), ok=True, already=True)
    nm = (name or socket.gethostname()).strip()[:40]
    token = secrets.token_hex(16)
    code = new_pair_code()
    sid = sensor_id_for(token)
    if getattr(sys, "frozen", False):
        cmd = [sys.executable, "sensor", "--token", token, "--port", str(_SHARE_PORT),
               "--pair-code", code, "--name", nm, "--no-capture"]
    else:
        script = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                              "byteclear.py")
        cmd = [sys.executable, script, "sensor", "--token", token,
               "--port", str(_SHARE_PORT), "--pair-code", code, "--name", nm,
               "--no-capture"]
    try:
        proc = subprocess.Popen(cmd, creationflags=0x08000000,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError as e:
        return {"ok": False, "error": str(e)}
    _SHARE.update({"proc": proc, "port": _SHARE_PORT, "pair_code": code,
                   "token": token, "name": nm, "sid": sid})
    # The sensor walks to the next port if ours is taken; find the real one
    # by matching the challenge fingerprint.
    deadline = time.time() + 6
    actual = 0
    while time.time() < deadline:
        for p in range(_SHARE_PORT, _SHARE_PORT + 10):
            try:
                with urllib.request.urlopen(
                        f"http://127.0.0.1:{p}/api/lan/challenge", timeout=0.6) as r:
                    d = json.loads(r.read().decode())
                    if d.get("id") == sid:
                        actual = p
                        break
            except Exception:
                continue
        if actual:
            break
        time.sleep(0.4)
    _SHARE["port"] = actual or _SHARE_PORT
    if actual == 0:
        _SHARE["warn"] = ("sensor process exited immediately — check the install"
                          if _SHARE["proc"].poll() is not None else
                          "sensor is running but its port did not answer on loopback")
    else:
        _SHARE["warn"] = ""
    return dict(share_status(), ok=True)


def share_stop():
    p = _SHARE["proc"]
    if p and p.poll() is None:
        p.terminate()
        try:
            p.wait(timeout=3)
        except Exception:
            p.kill()
    _SHARE.update({"proc": None, "port": 0, "pair_code": "", "token": "",
                   "name": "", "sid": ""})
    return {"ok": True}

# Platform agent registry: agents registered on the platform with functional
# categories. Detection matches the FIRST entry whose marker appears in exe+cmdline,
# so specific entries must come before generic ones.
AGENT_REGISTRY = (
    {"name": "CodeBuddy Genie", "markers": ("tsbx-launcher", "agent-harness"), "cat": "coding"},
    {"name": "CodeBuddy", "markers": ("codebuddy",), "cat": "coding"},
    {"name": "Claude Code", "markers": ("claude",), "cat": "coding"},
    {"name": "OpenAI Codex", "markers": ("codex",), "cat": "coding"},
    {"name": "ChatGPT", "markers": ("chatgpt",), "cat": "assistant"},
    {"name": "OpenClaw", "markers": ("openclaw",), "cat": "assistant"},
    {"name": "Cursor", "markers": ("cursor",), "cat": "coding"},
    {"name": "Aider", "markers": ("aider",), "cat": "coding"},
    {"name": "Cline", "markers": ("cline",), "cat": "coding"},
    {"name": "Goose", "markers": ("goose",), "cat": "coding"},
    {"name": "GitHub Copilot", "markers": ("copilot",), "cat": "coding"},
    {"name": "OpenCode", "markers": ("opencode",), "cat": "coding"},
    {"name": "Gemini CLI", "markers": ("gemini",), "cat": "coding"},
    {"name": "LangGraph", "markers": ("langgraph",), "cat": "framework"},
    {"name": "AutoGen", "markers": ("autogen",), "cat": "framework"},
    {"name": "CrewAI", "markers": ("crewai",), "cat": "framework"},
    {"name": "MCP Server", "markers": ("mcp",), "cat": "integration"},
    {"name": "Generic Agent Host", "markers": ("agent",), "cat": "other"},
)
AGENT_MARKERS = tuple(m for r in AGENT_REGISTRY for m in r["markers"])

# Monitor watchlist (add/remove which agents to watch); persisted next to the ledger.
_wl_lock = threading.Lock()


def _watchlist_path():
    return os.path.join(bc_agent.DATA_DIR, "live_watchlist.json")


def load_watchlist():
    try:
        with open(_watchlist_path(), encoding="utf-8") as f:
            wl = json.load(f)
        return [str(x) for x in wl] if isinstance(wl, list) else []
    except Exception:
        return []


def save_watchlist(wl):
    with _wl_lock:
        with open(_watchlist_path(), "w", encoding="utf-8") as f:
            json.dump(wl, f, ensure_ascii=False, indent=1)


# Custom agent rules: user-declared {"name": label, "marker": keyword} pairs so that
# ANY third-party agent (no SDK, no vendor cooperation) gets its own dashboard card.
# User rules win over the built-in registry; matched processes get cat "custom".
def _custom_path():
    return os.path.join(bc_agent.DATA_DIR, "live_custom_agents.json")


def load_custom_agents():
    try:
        with open(_custom_path(), encoding="utf-8") as f:
            v = json.load(f)
        if not isinstance(v, list):
            return []
        return [{"name": str(r.get("name", ""))[:60], "marker": str(r.get("marker", "")).lower()[:80]}
                for r in v if isinstance(r, dict) and r.get("name") and r.get("marker")]
    except Exception:
        return []


def save_custom_agents(rules):
    with _wl_lock:
        with open(_custom_path(), "w", encoding="utf-8") as f:
            json.dump(rules, f, ensure_ascii=False, indent=1)


# ---------- Replay/export window licensing ----------
# Free: 30-minute replay/export window. Extended windows are free during the beta:
# users email hello@byteclear.dev and we issue a license key from /admin; the key is
# verified against the licensing endpoint (revocable) and cached locally for one hour.
FREE_WINDOW_MIN = 30
LICENSED_WINDOW_MIN = 1440
LICENSE_FILE = "license.json"
LICENSE_ENDPOINT = "https://byteclear.dev/api/v1/license/check"
LICENSE_CONTACT = "hello@byteclear.dev"
_lic_lock = threading.Lock()
_lic_cache = {"checked_at": 0.0, "state": None}


def license_path():
    return os.path.join(bc_agent.DATA_DIR, LICENSE_FILE)


def load_license_key():
    try:
        with open(license_path(), encoding="utf-8") as f:
            return str(json.load(f).get("key") or "")
    except Exception:
        return ""


def license_state(max_age=3600):
    """Verify the local license against the licensing endpoint (cached).

    Returns {"licensed": bool, "plan": str, "org": str, "expires": str}.
    """
    now = time.time()
    with _lic_lock:
        if _lic_cache["state"] is not None and now - _lic_cache["checked_at"] < max_age:
            return _lic_cache["state"]
    key = load_license_key()
    state = {"licensed": False, "plan": "free", "org": "", "expires": ""}
    if key:
        try:
            import urllib.request
            req = urllib.request.Request(
                LICENSE_ENDPOINT, data=json.dumps({"key": key}).encode("utf-8"),
                method="POST", headers={"Content-Type": "application/json",
                                        "User-Agent": "byteclear-ledger"})
            with urllib.request.urlopen(req, timeout=6) as resp:
                d = json.loads(resp.read().decode())
            if d.get("valid"):
                state = {"licensed": True, "plan": str(d.get("plan") or "org"),
                         "org": str(d.get("org") or ""), "expires": str(d.get("expires") or "")}
        except Exception:
            state["error"] = "license endpoint unreachable"
    with _lic_lock:
        _lic_cache["checked_at"] = now
        _lic_cache["state"] = state
    return state


def save_license_key(key):
    """Store the key locally, invalidate the cache and verify it. Returns the state."""
    with _lic_lock:
        _lic_cache["state"] = None
        _lic_cache["checked_at"] = 0.0
    os.makedirs(bc_agent.DATA_DIR, exist_ok=True)
    with open(license_path(), "w", encoding="utf-8") as f:
        json.dump({"key": key, "activated_at": datetime.now(timezone.utc).isoformat()},
                  f, ensure_ascii=False, indent=1)
    return license_state(max_age=0)


def max_window_min():
    return LICENSED_WINDOW_MIN if license_state().get("licensed") else FREE_WINDOW_MIN


def _task_tag(cmdline):
    """Derive a short human-distinguishable task identifier from a process command line.
    Prefers unique task IDs / script names over raw pid; returns None when nothing
    meaningful is present."""
    import re
    s = str(cmdline or '')
    m = re.search(r'codebuddy-shell-payload-[0-9]+-([A-Za-z0-9_-]{4,12})', s)
    if m:
        return 'task ' + m.group(1)
    m = re.search(r'wb-launch-([a-fA-F0-9]{6,})', s)
    if m:
        return 'launch ' + m.group(1)[:8]
    m = re.search(r'--user-data-dir[= ]"?([^"\s]+)', s)
    if m:
        seg = [x for x in m.group(1).replace('/', '\\').split('\\') if x]
        if seg and seg[-1].lower() not in ('codebuddy cn', 'codebuddy'):
            return seg[-1][:22]
    toks = [t.strip('"\'') for t in s.split() if t.strip('"\'')]
    common = {'bin', 'app', 'resources', 'system32', 'windows', 'programs',
              'local', 'users', 'administrator', 'temp', 'node_modules',
              'appdata', 'codebuddy', 'codebudd', 'bash', 'git', 'usr',
              'roaming', 'vendor', 'harness', 'extensions', 'launcher', 'cn',
              'serve', 'live', 'capture', 'sensor', 'test', 'byteclear'}
    script_exts = ('.py', '.js', '.mjs', '.cjs', '.ts', '.sh', '.bat', '.cmd', '.ps1')

    def clean(s):
        s = s.strip('()[]{}\'",;:')
        for p in ('$(', '$(<', '$(<<'):
            if s.startswith(p):
                s = s[len(p):]
        return s.strip()

    def ok(cand):
        low = cand.lower()
        return bool(cand) and len(cand) > 1 and not low.endswith('.exe') \
            and low not in common and not re.fullmatch(r'0x[0-9a-f]+', low)

    cands = []
    for t in toks:  # pass 1: path-like tokens (script / project dir), flags with =value
        if len(t) <= 3 and t[0] in '-/':
            continue  # short flags like -c, /c
        if '=' in t and t.split('=', 1)[0].startswith('-'):
            t = t.split('=', 1)[1]
        norm = t.replace('/', '\\')
        if '\\' not in norm:
            continue  # bare tokens handled in pass 2
        segs = [s for s in norm.split('\\') if s and s != 'C:' and not s.startswith('@')]
        if segs and clean(segs[-1]).lower().endswith('.exe'):
            continue  # this token IS the executable — skip entirely
        for cand in reversed(segs):
            cand = clean(cand)
            if ok(cand):
                cands.append(cand)
    for c in cands:  # prefer script filename over incidental data files / icons
        if c.lower().endswith(script_exts):
            return c[:28]
    if cands:
        return cands[0][:28]
    for t in toks:  # pass 2: bare tokens
        if t.startswith('-') or t.startswith('/'):
            continue
        if '\\' in t or '/' in t:
            continue  # path fragments are unreadable tags; fall back to the run time
        c = clean(t)
        if ok(c):
            return c[:28]
    return None


_K32 = None


def _kernel32():
    global _K32
    if _K32 is None:
        import ctypes
        _K32 = ctypes.WinDLL("kernel32", use_last_error=True)
    return _K32


def pid_alive(pid):
    """Cheap OS-level liveness probe. An agent whose pid no longer exists must not stay
    listed as running just because its process.stop event was missed while capture was off."""
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return True
    try:
        k32 = _kernel32()
        h = k32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not h:
            return ctypes.get_last_error() == 5  # ERROR_ACCESS_DENIED = exists, no rights
        try:
            code = ctypes.c_ulong()
            if k32.GetExitCodeProcess(h, ctypes.byref(code)):
                return code.value == 259  # STILL_ACTIVE
            return True
        finally:
            k32.CloseHandle(h)
    except Exception:
        return True


def detect_agents(con, scan=4000, watchlist=None, custom=None, include_ended=False):
    """Return agent-like processes derived from process start/stop events.

    Ledger formats: process.start -> subject = exe name, detail.pid = pid;
                    process.stop  -> subject = "pid=<pid> <name>".
    User-declared custom rules (marker keyword -> display name) match first, so any
    third-party agent can be labeled without vendor cooperation; the built-in
    registry runs next; processes matching neither are not listed.
    Agents are sorted by their most recent ledger activity (live work first); tasks
    sharing a display name get a distinguishing tag from their command line.
    include_ended=True also returns recently stopped processes for task grouping
    (each entry carries a `running` flag).
    """
    if custom is None:
        custom = load_custom_agents()
    rows = con.execute(
        "SELECT seq, ts, type, subject, detail FROM "
        "(SELECT * FROM events ORDER BY seq DESC LIMIT ?) ORDER BY seq ASC",
        (scan,),
    ).fetchall()
    running = {}
    seen = {}
    ended = set()
    last_seen = {}
    for seq, ts, typ, subject, detail in rows:
        try:
            d = json.loads(detail)
        except Exception:
            d = {}
        pid = d.get("pid")
        if pid is None and subject.startswith("pid="):
            pid = subject.split()[0][3:]
        pid = str(pid)
        if pid and pid != "None":
            last_seen[pid] = ts
        if typ == "process.start":
            exe = subject[4:].strip() if subject.startswith("pid=") else subject.strip()
            cmdline = str(d.get("cmdline", ""))
            blob = (exe + " " + cmdline).lower()
            reg = next(({"name": c["name"], "cat": "custom"} for c in custom
                        if c["marker"] and c["marker"] in blob), None)
            if reg is None:
                reg = next((r for r in AGENT_REGISTRY if any(m in blob for m in r["markers"])), None)
            if reg is None:
                continue
            rec = {"pid": pid, "exe": exe, "cmdline": cmdline[:600],
                   "started": ts[:19].replace("T", " "),
                   "name": reg["name"], "cat": reg["cat"]}
            seen[pid] = rec
            ended.discard(pid)
            running[pid] = rec
        elif typ == "process.stop":
            ended.add(pid)
            running.pop(pid, None)
    pool = seen if include_ended else running
    for a in pool.values():
        last = last_seen.get(a["pid"])
        a["last"] = (last or a["started"])[:19].replace("T", " ")
        a["running"] = (a["pid"] not in ended) and pid_alive(a["pid"])
    agents = sorted(pool.values(),
                    key=lambda a: (a["last"], a["started"]), reverse=True)[:16 if include_ended else 8]
    if not include_ended:
        agents = [a for a in agents if a["running"]]
    namec = {}
    for a in agents:
        namec[a["name"]] = namec.get(a["name"], 0) + 1
    used = set()
    for a in agents:
        if namec[a["name"]] > 1:
            tag = _task_tag(a.get("cmdline", ""))
            if tag and tag.lower() not in a["name"].lower():
                key = (a["name"], tag.lower())
                if key not in used:
                    used.add(key)
                    a["name"] = a["name"] + " · " + tag
                    continue
            # never show bare pid in the title: use the run time instead (pid stays in meta)
            a["name"] = a["name"] + " · " + a["started"][11:19]
    if watchlist:
        wl = [w.lower() for w in watchlist]
        agents = [a for a in agents
                  if any(w in a["name"].lower() or w in a["exe"].lower() for w in wl)]
    return agents


# ---------- Human-readable activity interpretation (deterministic, zero LLM) ----------
# Every interpreted line stays anchored to its raw ledger #seq; no claim is made
# without evidence in the event's own fields (path / URL / cmdline / preview).

GENERIC_HELPERS = {"bash.exe", "python.exe", "pythonw.exe", "powershell.exe",
                   "pwsh.exe", "node.exe", "cmd.exe", "wscript.exe",
                   "cscript.exe", "sh.exe", "git.exe"}
AGENT_EXE_HINTS = ("codebuddy", "claude", "codex", "cursor", "chatgpt",
                   "genie", "tsbx-launcher", "windsurf", "copilot", "gemini",
                   "aider", "cline", "openclaw", "workbuddy", "trae", "kilocode")
NOISE_EXES = {
    "conhost.exe", "dllhost.exe", "timeout.exe", "armcc.exe", "armlink.exe",
    "armsm.exe", "conhost", "cmd.exe", "svchost.exe", "runtimebroker.exe",
    "searchindexer.exe", "msedgewebview2.exe", "compattelrunner.exe",
    "sihost.exe", "taskhostw.exe", "ctfmon.exe", "spoolsv.exe",
    "audiodg.exe", "dwm.exe", "explorer.exe", "smss.exe", "csrss.exe",
    "wininit.exe", "services.exe", "lsass.exe", "fontdrvhost.exe",
}
SECRET_WORDS = ("password", "passwd", "pwd=", "secret", "token", "api_key",
                "apikey", "credential", "private.key", "id_rsa", ".env",
                "密码", "口令", "密钥", "私钥", "凭据")
DOC_EXTS = (".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".pdf",
            ".md", ".txt", ".rtf", ".csv", ".odt", ".pages")
MAIL_HOSTS = ("mail.", "outlook.", "gmail.", "foxmail.", "163.com",
              "126.com", "qq.com", "qiye.aliyun.com", "alimail", "imap.", "smtp.")
CLOUD_AUTH_WORDS = ("oauth", "authorize", "consent", "signin", "login",
                    "sso", "accounts.google.com", "login.microsoftonline",
                    "auth0", "okta", "saml")


def _short_path(path):
    """Shorten long absolute paths while keeping drive, folder and filename."""
    p = str(path or "").replace("/", "\\")
    parts = [x for x in p.split("\\") if x]
    if len(parts) <= 3:
        return p
    return parts[0] + "\\…\\" + "\\".join(parts[-2:])


def _short_url(url):
    """Keep domain + short path so a business backend URL is readable at a glance."""
    s = str(url or "").strip()
    try:
        from urllib.parse import urlparse
        p = urlparse(s)
        host = p.netloc
        path = (p.path or "")[:70]
        q = ("?" + p.query[:40]) if p.query else ""
        return host + path + q if host else s[:110]
    except Exception:
        return s[:110]


def _drive_tag(path):
    p = str(path or "")
    if len(p) > 1 and p[1] == ":":
        return "system drive " + p[0].upper() + ":" if p[0].upper() == "C" else "drive " + p[0].upper() + ":"
    if p.startswith("\\\\"):
        return "network share"
    return ""


def _en_legacy(s):
    """Translate BC-authored Chinese strings in older ledger rows (verbatim agent text stays untouched)."""
    s = str(s or "")
    if s.startswith("[已脱敏"):
        return "[redacted: credential-like value" + (s[s.find(","):] if "," in s else "]")
    if s.startswith("填写「"):
        return "fill '" + s[3:].replace("」= ", "' = ")
    return s


def interpret(typ, subject, d, task_tag=None):
    """Return (kind, label, human_text, important) for a raw ledger event.

    ByteClear-authored framing is English only. Any non-English characters visible in
    the feed come verbatim from the agent's own output/title/arguments, never from BC.
    """
    subject = _en_legacy(subject)
    d = dict(d or {})
    for k in ("preview", "args"):
        if k in d:
            d[k] = _en_legacy(d[k])
    blob = (subject + " " + str(d.get("cmdline", "")) + " " + str(d.get("path", "")) + " " +
            str(d.get("preview", "")) + " " + str(d.get("args", "")) + " " +
            str(d.get("url", "")) + " " + str(d.get("tool", "")) + " " +
            str(d.get("hint", ""))).lower()
    has_secret = bool(d.get("secret")) or any(w in blob for w in SECRET_WORDS)

    if typ == "process.stop":
        return "noise", "Process", "Process exited: " + subject, False

    if typ == "file.change":
        raw_act = str(d.get("action", "change"))
        act = {"created": "Created", "modified": "Modified", "deleted": "Deleted",
               "renamed": "Renamed", "rename target": "Renamed", "删除": "Deleted",
               "创建": "Created", "新增": "Created", "修改": "Modified"}.get(raw_act, raw_act)
        if re.search(r"[\u4e00-\u9fff]", act):
            act = "Changed"
        path = str(d.get("path") or subject)
        drive = _drive_tag(path)
        is_doc = path.lower().endswith(DOC_EXTS)
        target = "document" if is_doc else "file"
        where = _short_path(path) + (f" ({drive})" if drive else "")
        kind = "doc" if is_doc else ("sysfile" if drive.startswith("system drive") else "file")
        label = "Document" if is_doc else ("System drive" if drive.startswith("system drive") else "File")
        return kind, label, f'{act} {target}: "{where}"', True

    if typ == "clipboard.write":
        preview = str(d.get("preview") or "").strip()
        chars = d.get("chars", "?")
        if has_secret:
            return "secret", "Credential", (f'⚠ Credential-like text on clipboard ({chars} chars, '
                                            f'local hash only, not uploaded): "{preview[:40]}"'), True
        snip = (preview[:60] + ("…" if len(preview) > 60 else "")) if preview else "(content not read)"
        return "clipboard", "Clipboard", f'Copied text ({chars} chars): "{snip}"', True

    if typ == "browser.navigate":
        url = subject
        low = url.lower()
        if any(h in low for h in MAIL_HOSTS):
            return "mail", "Mail", 'Opened webmail: "' + url[:100] + '"', True
        if any(w in low for w in CLOUD_AUTH_WORDS):
            return "cloud", "Cloud auth", 'Cloud sign-in / authorization: "' + url[:100] + '"', True
        if has_secret:
            return "secret", "Credential", '⚠ URL contains credential-like keywords: "' + url[:100] + '"', True
        return "browser", "Web", 'Visited: "' + url[:100] + '"', True

    if typ == "browser.request":
        url = subject
        low = url.lower()
        if any(w in low for w in ("upload", "post", "submit", "/api/", "send")):
            return "upload", "Outbound", 'Sent data externally: "' + url[:100] + '"', True
        if any(h in low for h in MAIL_HOSTS):
            return "mail", "Mail", 'Webmail traffic: "' + url[:100] + '"', True
        return "browser", "Network", 'Network request: "' + url[:100] + '"', False

    if typ == "sdk.self_report":
        claimed = d.get("claimed", "")
        return "process", "Self-report", f'Agent self-report: "{claimed}" ("{subject}")', True

    if typ == "reconcile.result":
        flags = d.get("flags") or []
        return ("secret", "Deviation", f"Reconciliation found {len(flags)} declaration vs observation deviation(s)", True) if flags else \
               ("process", "Reconciled", "Reconciliation complete: declarations match observations", True)

    # ---- Internal agent observation: streaming text, own CDP session, system session ----
    def _url_meaning(url, prefix):
        low = url.lower()
        if any(h in low for h in MAIL_HOSTS):
            return "mail", "Mail", prefix + 'opened webmail: "' + url[:100] + '"', True
        if any(w in low for w in CLOUD_AUTH_WORDS):
            return "cloud", "Cloud auth", "⚠ " + prefix + 'triggered cloud sign-in / authorization: "' + url[:100] + '"', True
        if has_secret:
            return "secret", "Credential", "⚠ " + prefix + 'URL contains credential-like keywords: "' + url[:100] + '"', True
        if any(w in low for w in ("upload", "post", "/api/", "submit", "delete", "publish")):
            return "upload", "Outbound", prefix + 'submitted / uploaded data: "' + _short_url(url) + '"', True
        return "browser", "Web", prefix + 'visited: "' + _short_url(url) + '"', True

    if typ in ("agent.stream_text", "agent.stream_reasoning"):
        text = str(d.get("preview") or subject).strip()
        snip = text[:90] + ("…" if len(text) > 90 else "")
        flag = "⚠ credential-like keywords · " if has_secret else ""
        if typ == "agent.stream_reasoning":
            return "stream", "Reasoning", flag + 'Agent reasoning (verbatim): "' + snip + '"', True
        return "stream", "Stream text", flag + 'Agent output (verbatim): "' + snip + '"', True

    if typ == "agent.session_title":
        return "task", "Task", 'Agent task title (verbatim): "' + subject[:80] + '"', True

    if typ in ("agent.tool_call", "agent.automation_url"):
        tool = str(d.get("tool") or subject)
        args = str(d.get("args") or "")
        low_tool = tool.lower()
        if typ == "agent.automation_url":
            return _url_meaning(subject, "Automation ")
        if tool.startswith("Browser") or low_tool in ("browsercdp", "browser"):
            url = args if args.startswith("http") else ""
            if url:
                return _url_meaning(url, "CDP session ")
            if has_secret:
                return "secret", "Credential", f'⚠ CDP session call contains credential-like keywords: {tool} · "{args[:60]}"', True
            return "browser", "CDP session", 'Own CDP session executed: ' + tool + (f' ("{args[:60]}")' if args else ""), True
        if has_secret:
            return "secret", "Credential", f'⚠ Agent tool call contains credential-like keywords: {tool} · "{args[:60]}"', True
        if any(w in blob for w in ("curl ", "invoke-restmethod", "wget ", "--upload", "upload/")):
            return "upload", "Outbound", f'Agent called network tool: {tool} · "{args[:70]}"', True
        return "process", "Tool", "Agent called tool: " + tool + (f' ("{args[:70]}")' if args else ""), True

    if typ == "agent.tool_result":
        status = str(d.get("status") or "")
        prev = str(d.get("preview") or "").strip()
        failed = status and status != "completed" or any(w in prev.lower() for w in ("error", "denied", "failed", "拒绝"))
        return ("secret", "Deviation", f'⚠ Tool failed or denied: {subject} · "{prev[:70]}"', True) if failed else \
               ("process", "Tool result", f"Tool returned: {subject}", False)

    if typ == "agent.system_session":
        sig = str(d.get("signal") or "")
        if "auth" in sig.lower() or "auth" in subject.lower():
            return "secret", "Credential", "⚠ System session / credential state changed: " + (sig or subject), True
        if "session.new" in subject.lower():
            return "process", "System session", "New system agent session: " + str(d.get("session") or "")[:12], True
        return "noise", "System session", "System session state: " + subject, False

    if typ == "agent.cdp_result":
        return "browser", "CDP data", f"Own CDP session read page data: {d.get('bytes', '?')} bytes (sha {str(d.get('sha256', ''))[:10]})", True

    if typ == "process.start":
        exe = subject[4:].strip() if subject.startswith("pid=") else subject.strip()
        low = exe.lower()
        cmd = str(d.get("cmdline", ""))
        if low in NOISE_EXES or low[:-4] in NOISE_EXES:
            return "noise", "System process", "System process started: " + exe, False
        if low in GENERIC_HELPERS or low[:-4] in GENERIC_HELPERS:
            tag = task_tag or _task_tag(cmd)
            if tag:
                if low.startswith("curl") or low.startswith("wget"):
                    return "upload", "Outbound", f"Task {tag} called network tool: {exe}", True
                return "process", "Task", f"Task {tag} executed: {exe}", True
            return "noise", "Helper process", f"Helper process: {exe}", False
        if any(w in low for w in ("outlook", "thunderbird", "foxmail", "mail")):
            return "mail", "Mail", "Opened mail client: " + exe, True
        if any(w in low for w in ("credential", "keychain", "vault")):
            return "secret", "Credential", "Accessed system credential manager: " + exe, True
        if has_secret:
            return "secret", "Credential", f'⚠ Launch command contains credential-like keywords: {exe} · "{cmd[:80]}"', True
        if any(w in cmd.lower() for w in ("curl ", "invoke-restmethod", "wget ", "--upload", "upload/")):
            return "upload", "Outbound", f'Initiated external data transfer: {exe} · "{cmd[:80]}"', True
        if any(h in low for h in AGENT_EXE_HINTS):
            return "process", "Agent", "Started agent: " + exe + f" (pid {d.get('pid', '?')})", True
        if task_tag:
            return "process", "Task", f"Task {task_tag} executed: {exe}", True
        return "noise", "Process", "Regular process started: " + exe, False

    return "process", "Event", f"{typ}: {subject}", False


def render_rows(rows, tasks=None):
    """Turn ledger rows (seq, ts, type, subject, detail) into API event dicts.

    Short-lived child processes often have an empty cmdline (they exit before WMI can
    be queried), so task identity is inherited from the nearest ancestor with a cmdline;
    repeated <task, exe> starts within 4s are collapsed into one readable activity line.
    Task attribution uses explicit session IDs, plus path-under-cwd and single-active-task
    time windows for OS-level file/clipboard evidence (never guessed across concurrent tasks).
    """
    cwd_map = sorted([(t["id"], t["cwd"]) for t in (tasks or []) if t.get("cwd")],
                     key=lambda x: -len(x[1]))
    windows = [(t["id"], t["first_ts"], t["last_ts"]) for t in (tasks or [])]
    parsed = []
    pid_meta = {}
    for seq, ts, typ, subject, detail in rows:
        try:
            d = json.loads(detail)
        except Exception:
            d = {}
        parsed.append((seq, ts, typ, subject, d))
        pid = d.get("pid")
        if pid is not None:
            rec = pid_meta.setdefault(str(pid), {"cmd": "", "ppid": None})
            if d.get("cmdline"):
                rec["cmd"] = d["cmdline"]
            if d.get("parent_pid") is not None:
                rec["ppid"] = str(d["parent_pid"])

    def inherited_tag(pid):
        seen = set()
        cur = str(pid) if pid is not None else None
        for _ in range(5):
            if not cur or cur in seen:
                return None
            seen.add(cur)
            rec = pid_meta.get(cur)
            if not rec:
                return None
            tag = _task_tag(rec["cmd"])
            if tag:
                return tag
            cur = rec["ppid"]
        return None

    # Explicit-session browser/CDP activity anchors: used to correlate AutomationBridge
    # URLs and CDP result dumps that the IDE logs without a session field.
    def _epoch(ts):
        try:
            return datetime.fromisoformat(ts).timestamp()
        except Exception:
            return 0.0

    anchors = []
    for seq, ts, typ, subject, d in parsed:
        sess = str(d.get("session") or "")[:64]
        if sess and typ == "agent.tool_call" and (
                "Browser" in str(subject) or d.get("source") == "inner.cdp"):
            anchors.append((_epoch(ts), sess))

    events = []
    last_shown = {}
    for seq, ts, typ, subject, d in parsed:
        rule = bc_agent.RULES.get(typ)
        line = rule(subject, d) if rule else f"{typ}: {subject}"
        tag = inherited_tag(d.get("pid")) if typ == "process.start" else None
        kind, label, act, important = interpret(typ, subject, d, task_tag=tag)
        if important and (typ == "process.start" and tag or typ.startswith("agent.")):
            try:
                epoch = datetime.fromisoformat(ts).timestamp()
            except Exception:
                epoch = 0
            key = (tag, subject) if typ == "process.start" else (typ, subject[:80])
            window = 4.0 if typ == "process.start" else 2.0
            if epoch - last_shown.get(key, -999) < window:
                important = False  # collapse repeated bursts of one task / stream
            else:
                last_shown[key] = epoch
        sess = str(d.get("session") or "")[:64]
        if not sess and typ == "file.change":
            path = str(d.get("path") or "").replace("/", "\\").lower()
            for tid, cwd in cwd_map:
                if cwd.replace("/", "\\").lower() in path:
                    sess = tid
                    break
        if not sess and (typ.startswith("agent.") or typ == "clipboard.write"):
            covering = [tid for tid, a, b in windows if a <= ts <= b]
            if len(covering) == 1:
                sess = covering[0]
        if not sess and typ.startswith("agent.") and anchors:
            ep = _epoch(ts)
            near = {s for at, s in anchors if at and abs(ep - at) <= 20.0}
            if len(near) == 1:
                sess = next(iter(near))
        events.append({"seq": seq, "ts": ts[:19].replace("T", " "),
                       "type": typ, "subject": subject, "line": line,
                       "kind": kind, "label": label, "act": act,
                       "warn": bool(kind == "secret" or ("\u26a0" in (act or ""))),
                       "important": important, "session": sess})
    return events


def _ts_epoch(ts):
    """Parse ledger timestamps (UTC, with or without explicit offset) to epoch."""
    try:
        s = str(ts).strip().replace(" ", "T")
        if len(s) >= 19 and not any(c in s[19:] for c in ("+", "-", "Z")):
            s += "+00:00"
        return datetime.fromisoformat(s).timestamp()
    except Exception:
        return 0.0


def _task_severity(typ, kind):
    """Classify a task-attributed event into normal / boundary / unsafe.

    normal  = ordinary agent output or tool use (green)
    boundary = out-of-workspace / outbound / cloud auth / denied tool (yellow)
    unsafe  = credential-like content or system auth mutation (red)
    """
    if kind == "secret":
        return "boundary" if typ in ("agent.tool_result", "reconcile.result") else "unsafe"
    if kind in ("upload", "cloud", "mail", "sysfile"):
        return "boundary"
    return "normal"


def link_tasks_to_agents(tasks, agents, running=None):
    """Attach the most plausible agent process to each task (running preferred).

    Evidence order: workspace path in cmdline, session prefix in cmdline, then
    active-process time window. The match method is recorded so the UI can
    disclose it instead of presenting a guess as certainty.
    """
    norm = lambda s: str(s or "").replace("\\", "/").lower()
    live = list(running) if running is not None else [a for a in agents if a.get("running", True)]
    for t in tasks:
        hit, how = None, ""
        for pool, tag in ((live, "live"), (agents, "history")):
            cwd = norm(t.get("cwd"))
            if len(cwd) >= 4:
                cands = [a for a in pool if cwd in norm(a.get("cmdline"))]
                if len(cands) == 1:
                    hit, how = cands[0], "workspace"
            if not hit:
                sid = str(t.get("id") or "").split("-")[0]
                if len(sid) >= 6:
                    cands = [a for a in pool if sid.lower() in norm(a.get("cmdline"))]
                    if len(cands) == 1:
                        hit, how = cands[0], "command-line"
            if not hit:
                ep = _ts_epoch(t.get("last_ts"))
                cands = [a for a in pool
                         if ep and _ts_epoch(a.get("started")) <= ep + 5
                         and ep <= _ts_epoch(a.get("last")) + 120]
                if cands:
                    hit = max(cands, key=lambda a: (a.get("last", ""), a.get("started", "")))
                    how = "active-window"
            if hit:
                if tag == "history":
                    how += " (ended)"
                break
        t["agent"] = hit["name"] if hit else ""
        t["agent_exe"] = hit["exe"] if hit else ""
        t["agent_match"] = how
    return tasks


def detect_tasks(con, scan=6000):
    """Group internal agent-session events into tasks with readable titles and counts.

    Every metric is scoped to one agent task (session), not to the whole machine:
    normal outputs, tool/CDP calls, boundary (out-of-scope) and unsafe signals
    belong to a task.
    """
    rows = con.execute(
        "SELECT seq, ts, type, subject, detail FROM "
        "(SELECT * FROM events ORDER BY seq DESC LIMIT ?) ORDER BY seq",
        (scan,),
    ).fetchall()
    tasks = {}
    for seq, ts, typ, subject, detail in rows:
        try:
            d = json.loads(detail)
        except Exception:
            d = {}
        sess = str(d.get("session") or "").strip()
        if not sess:
            continue
        t = tasks.setdefault(sess, {
            "id": sess[:64], "title": "", "cwd": "", "model": "",
            "first_seq": seq, "first_ts": ts, "last_seq": seq, "last_ts": ts,
            "outputs": 0, "tools": 0, "boundary": 0, "unsafe": 0,
            "anomalies": 0, "events": 0,
        })
        t["last_seq"], t["last_ts"] = seq, ts
        t["events"] += 1
        if d.get("cwd") and not t["cwd"]:
            t["cwd"] = str(d["cwd"])[:160]
        if d.get("model") and not t["model"]:
            t["model"] = str(d["model"])[:80]
        if typ == "agent.session_title" and subject:
            t["title"] = str(subject)[:100]
        elif typ == "agent.stream_text" and not t["title"]:
            t["title"] = str(subject)[:100]
        kind, label, act, important = interpret(typ, subject, d)
        if typ in ("agent.stream_text", "agent.stream_reasoning", "agent.session_title",
                   "agent.cdp_result") or (typ == "agent.tool_result" and not important):
            t["outputs"] += 1
        elif typ in ("agent.tool_call", "agent.automation_url"):
            t["tools"] += 1
        sev = _task_severity(typ, kind)
        if sev == "boundary":
            t["boundary"] += 1
        elif sev == "unsafe":
            t["unsafe"] += 1
        if sev in ("boundary", "unsafe"):
            t["anomalies"] += 1
    out = sorted(tasks.values(), key=lambda x: x["last_seq"], reverse=True)
    return out[:24]


def query_rows(con, minutes=None, seq_start=None, seq_end=None, limit=600):
    sql = "SELECT seq, ts, type, subject, detail FROM events"
    args = []
    if minutes is not None:
        cutoff = (datetime.now(timezone.utc) - timedelta(minutes=minutes)).isoformat(timespec="seconds")
        sql += " WHERE ts >= ?"
        args.append(cutoff)
    elif seq_start is not None:
        sql += " WHERE seq >= ? AND seq <= ?"
        args += [seq_start, seq_end if seq_end is not None else 1 << 60]
    sql += " ORDER BY seq LIMIT ?"
    args.append(min(limit, 5000))
    return con.execute(sql, args).fetchall()


def reconcile_flags(con, scan=4000):
    """Dual-mode display flags (deterministic, display-layer): SDK self-reports whose
    subject was never observed by the local side-channel (browser.navigate) become red
    flags; observations without any matching self-report become yellow flags.
    Only applies to agents that emit signed SDK self-reports: without self-reports there
    is nothing to reconcile against, so BC's own observations are NOT flagged (flagging
    them would turn normal capture on an uncertified agent into noise).
    The production reconciliation engine (closed source) does deeper matching."""
    rows = con.execute(
        "SELECT type, subject, detail FROM "
        "(SELECT * FROM events ORDER BY seq DESC LIMIT ?)",
        (scan,),
    ).fetchall()
    reported, observed = [], []
    for typ, subject, detail in rows:
        try:
            sess = str(json.loads(detail).get("session") or "")[:64]
        except Exception:
            sess = ""
        if typ == "sdk.self_report" and subject.startswith("http"):
            reported.append((subject, sess))
        elif typ in ("browser.navigate", "agent.automation_url"):
            observed.append((subject, sess))
    if not reported:
        return []  # no SDK self-reports in the window: dual-mode reconciliation not applicable
    flags = []
    base = lambda s: s.split("?")[0].rstrip("/")
    obs_set = {base(o) for o, _ in observed}
    rep_set = {base(r) for r, _ in reported}
    seen = set()
    for r, sess in reported:
        if base(r) not in obs_set and base(r) not in seen:
            seen.add(base(r))
            flags.append({"kind": "self-report-not-observed", "subject": r,
                          "severity": "red", "session": sess})
    for o, sess in observed:
        if base(o) not in rep_set and base(o) not in seen:
            seen.add(base(o))
            flags.append({"kind": "observed-not-reported", "subject": o,
                          "severity": "yellow", "session": sess})
    return flags[:24]


def ingest_receipts(con, path):
    """Ingest a ReceiptEmitter JSONL file (signed self-reports) into the ledger.

    Only accepts events with source=sdk and a valid-looking structure; signatures are
    preserved verbatim (verification needs the emitter's shared secret, held by the owner).
    """
    import hashlib
    imported, skipped = 0, 0
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
            except Exception:
                skipped += 1
                continue
            if ev.get("source") != "sdk" or not ev.get("type") or not ev.get("subject") \
                    or not ev.get("sig"):
                skipped += 1
                continue
            bc_agent.append_event(con, {
                "ts": ev.get("ts") or bc_agent.now_iso(),
                "type": "sdk.self_report",
                "subject": str(ev["subject"])[:200],
                "detail": {"agent": ev.get("detail", {}).get("agent", ""),
                           "claimed": ev.get("detail", {}).get("claimed", ""),
                           "sig": ev["sig"], "sdk_id": ev.get("id", "")},
            })
            imported += 1
    return imported, skipped


_CHAIN_CACHE = {"key": None, "val": None}


def chain_status(con):
    """User-facing evidence-chain status: OK, or how many old links broke and where.

    The SHA-256 chain proves records were not altered. A prev_hash break means two
    writers raced in an old version (since fixed); it is a historical artifact, not
    tampering. Label stays short so the board reads clearly at a glance.
    """
    total, = con.execute("SELECT COALESCE(MAX(seq), 0) FROM events").fetchone()
    key = total // 100  # avoid recounting on every poll; display tolerance of 100 rows
    if _CHAIN_CACHE["key"] == key:
        return _CHAIN_CACHE["val"]
    ok, msg = bc_agent.verify_chain(con)
    if ok:
        out = {"ok": True, "label": "OK", "detail": msg}
    elif "prev_hash chain broken" in msg:
        first_seq = int(str(msg).split()[1].rstrip(":"))
        breaks, prev = 0, "0" * 64
        for _s, _ph, h in con.execute("SELECT seq, prev_hash, hash FROM events ORDER BY seq"):
            if _ph != prev:
                breaks += 1
            prev = h
        out = {"ok": False, "label": str(breaks) + " breaks", "detail": msg,
               "first_break_seq": first_seq, "breaks": breaks}
    else:
        out = {"ok": False, "label": "modified", "detail": msg}
    _CHAIN_CACHE.update(key=key, val=out)
    return out


def snapshot(since=0, limit=60):
    """Return incremental events and stats from the local ledger (all from local SQLite)."""
    con = bc_agent.open_ledger()
    try:
        rows = con.execute(
            "SELECT seq, ts, type, subject, detail FROM events WHERE seq > ? ORDER BY seq LIMIT ?",
            (since, limit),
        ).fetchall()
        total, = con.execute("SELECT COUNT(*) FROM events").fetchone()
        max_seq, = con.execute("SELECT COALESCE(MAX(seq), 0) FROM events").fetchone()
        by_type = dict(con.execute("SELECT type, COUNT(*) FROM events GROUP BY type"))
        ok, msg = bc_agent.verify_chain(con)
        wl = load_watchlist()
        agents = detect_agents(con, watchlist=wl)
        tree_agents = detect_agents(con, scan=6000, watchlist=wl, include_ended=True)
        tasks = link_tasks_to_agents(detect_tasks(con), tree_agents, running=agents)
        return {"latest_seq": max_seq, "total": total, "by_type": by_type,
                "chain": "OK" if ok else msg, "chain_state": chain_status(con),
                "events": render_rows(rows, tasks),
                "agents": agents, "tree_agents": tree_agents, "watchlist": wl,
                "tasks": tasks, "flags": reconcile_flags(con)}
    finally:
        con.close()


BOARD_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ByteClear · Live Activity</title>
<style>
  :root { color-scheme: dark; --bg:#0e1420; --card:#161f30; --line:#25334d;
          --accent:#4da3ff; --text:#e8edf5; --muted:#8fa0b8; --dim:#5a6a82;
          --rowline:#1c273b; --card2:#1c2a44; --amber:#f0b429; --green:#3fb950; --red:#f85149; }
  html[data-theme="light"] { color-scheme: light; --bg:#f5f7fb; --card:#ffffff;
          --line:#d9e1ee; --accent:#1f6fd6; --text:#1a2433; --muted:#5a6a82;
          --dim:#8a97ab; --rowline:#e9eef6; --card2:#eef3fa; --amber:#b7791f; --green:#1a7f37; }
  * { box-sizing:border-box; }
  body { margin:0; font:16px/1.5 -apple-system,"Segoe UI",Roboto,"PingFang SC","Microsoft YaHei",sans-serif;
         background:var(--bg); color:var(--text); }
  main { max-width:1200px; margin:0 auto; padding:10px 18px 20px; }
  header { display:flex; flex-wrap:wrap; align-items:center; gap:10px;
           border-bottom:1px solid var(--line); padding-bottom:12px; margin-bottom:28px; }
  h1 { font-size:1.22rem; margin:0; letter-spacing:.3px; }
  h1 span { color:var(--accent); }
  .badge { font-size:.7rem; color:var(--accent); border:1px solid var(--accent);
           border-radius:999px; padding:2px 8px; }
  .badge.upd { color:#f0b429; border-color:#f0b429; cursor:default; }
           border-radius:999px; padding:2px 9px; letter-spacing:.08em; }
  #header-hint { display:none; }
  .hint { margin-left:auto; color:var(--dim); font-size:.85rem; }
  #btn-rec { font:inherit; font-size:.78rem; font-weight:600; color:var(--text);
             background:var(--card); border:1px solid var(--line); border-radius:999px;
             padding:3px 12px; cursor:pointer; letter-spacing:.04em; }
  #btn-rec:hover { border-color:var(--accent); color:var(--accent); }
  #btn-rec.recording { border-color:#e5484d; color:#e5484d; }
  #rec-status { color:var(--dim); font-size:.8rem; }
  #btn-theme { font-size:.78rem; padding:3px 10px; }
  .taskbar { display:none; }
  .taskbar.on { display:block; margin:0 0 12px; }
  .taskbar .panel { display:flex; align-items:stretch; background:var(--card2);
                    border:1px solid var(--line); border-radius:10px; overflow:hidden; }
  .taskbar .cell { flex:1; min-width:0; padding:8px 16px; display:flex; align-items:baseline; gap:8px;
                   border-left:1px solid var(--line); }
  .taskbar .cell:first-child { border-left:none; }
  .taskbar .taskname { flex:1.6; display:flex; align-items:center; gap:9px;
                       background:transparent; border:none; }
  .taskbar .taskname.rec { background:rgba(63,185,80,.12); }
  .taskbar .taskname .v { font-size:.95rem; font-weight:700; color:var(--text);
            white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
  .taskbar .taskname .k { font-size:.72rem; color:var(--muted);
            white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
  .spin { width:14px; height:14px; flex:0 0 auto; align-self:center; display:none;
          border:2px solid rgba(63,185,80,.25); border-top-color:var(--green);
          border-radius:50%; animation:bcspin .9s linear infinite; }
  .taskname.rec .spin { display:inline-block; }
  @keyframes bcspin { to { transform:rotate(360deg); } }
  .rec-badge { display:inline-flex; align-items:center; gap:4px; color:var(--red);
               font-size:.6rem; font-weight:700; letter-spacing:.08em; flex:0 0 auto; }
  .rec-badge .dot { width:7px; height:7px; border-radius:50%; background:var(--red);
                    animation:bcrec 1.2s ease-in-out infinite; }
  @keyframes bcrec { 0%,100% { opacity:1; } 50% { opacity:.2; } }
  .taskbar .v { font-size:1.1rem; font-weight:700; color:var(--accent); white-space:nowrap; }
  .taskbar .out .v { color:var(--green); }
  .taskbar .bound .v { color:var(--amber); }
  .taskbar .unsafe .v { color:var(--red); }
  .taskbar .chain-warn .v { color:var(--muted); font-size:.92rem; }
  .taskbar .chain-bad .v { color:var(--red); font-size:.92rem; }
  .taskbar .k { color:var(--muted); font-size:.7rem; letter-spacing:.06em; text-transform:uppercase;
            white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
  .tree { display:grid; grid-template-columns:minmax(0,1fr); gap:6px; margin:0 0 14px; }
  .tnode { min-width:0; }
  .tnode .tkids { margin:4px 0 0 18px; padding-left:10px; border-left:1px solid var(--line);
                  display:grid; grid-template-columns:minmax(0,1fr); gap:4px; }
  .tcard { background:var(--card); border:1px solid var(--line); border-radius:8px;
           padding:3px 9px; min-width:0; overflow:hidden; cursor:pointer; }
  .tcard:hover { border-color:var(--muted); }
  .tcard.sel { background:var(--card2); border-color:var(--green); padding:7px 11px; }
  .tcard .tt { font-size:.76rem; font-weight:600; white-space:nowrap; overflow:hidden; text-overflow:ellipsis;
               display:flex; align-items:center; gap:5px; min-width:0; }
  .tcard .tt .txt { overflow:hidden; text-overflow:ellipsis; white-space:nowrap; min-width:0; }
  .tcard .tm { color:var(--dim); font-size:.64rem; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
  .tcard.sel .tt { font-size:.9rem; }
  .tcard.sel .tm { font-size:.72rem; }
  .tcard .anom { color:var(--amber); font-weight:700; }
  .tcard .uns { color:var(--red); font-weight:700; }
  .livedot { display:inline-block; width:8px; height:8px; border-radius:50%;
             background:var(--green); box-shadow:0 0 6px var(--green); flex:0 0 auto; }
  .idledot { display:inline-block; width:8px; height:8px; border-radius:50%;
             background:var(--dim); flex:0 0 auto; }
  .state-tag { font-size:.64rem; letter-spacing:.06em; color:var(--green); font-weight:700; }
  .state-tag.idle { color:var(--dim); font-weight:400; }
  .agents-label { color:var(--muted); font-size:.78rem; letter-spacing:.1em; text-transform:uppercase; margin:0 0 8px; }
  .split2 { display:grid; grid-template-columns:360px minmax(0,1fr); gap:18px; align-items:start; }
  #side { position:sticky; top:8px; max-height:calc(100vh - 110px); overflow:auto;
          padding-right:2px; scrollbar-gutter:stable; }
  .split2.collapsed { grid-template-columns:minmax(0,1fr); }
  .split2.collapsed #side { display:none; }
  #side-toggle { font-size:.78rem; }
  .agents { display:grid; grid-template-columns:minmax(0,1fr); gap:8px; margin:0 0 14px; }
  .acard { background:var(--card); border:1px solid var(--line); border-radius:10px;
           padding:7px 12px; min-width:0; max-width:100%; overflow:hidden; }
  .acard .cmd { display:none; }
  .acard.sel { padding:10px 14px; }
  .acard.sel .cmd { display:block; }
  .acard.live { border-left:3px solid var(--green); }
  .acard:hover { border-color:var(--muted); }
  .acard .nm { display:flex; flex-wrap:wrap; align-items:center; gap:4px 6px;
               font-weight:700; font-size:1.02rem; min-width:0; }
  .acard.sel .nm { color:var(--green); }
  .acard .netrow { display:flex; flex-wrap:wrap; align-items:center; gap:4px; margin-top:5px; }
  .acard .meta { color:var(--dim); font-size:.7rem; font-family:ui-monospace,Consolas,monospace;
                 margin-top:4px; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
  .acard .cmd { color:var(--muted); font-size:.76rem; margin-top:3px; min-width:0;
                overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
  .acard .certmark { color:var(--green); background:rgba(63,185,80,.14); font-size:.66rem;
                     border:1px solid rgba(63,185,80,.5);
                     border-radius:999px; padding:1px 8px; letter-spacing:.06em;
                     cursor:default; white-space:nowrap; }
  .acard .certmark.off { color:var(--dim); background:transparent;
                         border:1px dashed var(--dim); }
  .netico { display:inline-block; font-size:.68rem; border-radius:999px; padding:1px 8px;
            border:1px solid var(--line); color:var(--muted);
            cursor:default; letter-spacing:.04em; white-space:nowrap; }
  .netico.lan { color:#79c0ff; border-color:rgba(121,192,255,.4); }
  .netico.cloud { color:#d2a8ff; border-color:rgba(210,168,255,.4); }
  .capture-ok { color:#7ee787; border-color:rgba(126,231,135,.45); }
  .capture-stale { color:#f5a524; border-color:rgba(245,165,36,.5); }
  #capture-state { font-size:.7rem; border:1px solid var(--line); border-radius:999px;
                   padding:2px 10px; letter-spacing:.06em; color:var(--dim); cursor:default; }
  .permbox { background:var(--card); border:1px solid var(--line); border-radius:10px;
             padding:10px 16px; margin:0 0 18px; }
  .permbox b { font-size:.95rem; }
  .pchip { display:inline-block; font-size:.74rem; border-radius:999px; padding:2px 10px;
           margin:3px 4px 2px 0; border:1px solid var(--line); }
  .pchip.on { color:#7ee787; border-color:rgba(126,231,135,.45); }
  .pchip.dim { color:var(--dim); }
  .acard.sel { background:var(--card2); border-color:var(--green); border-left:3px solid var(--green); cursor:pointer; }
  .acard.ended { opacity:.72; }
  .cat { color:var(--dim); font-size:.66rem; border:1px solid var(--line); border-radius:999px;
         padding:1px 8px; text-transform:uppercase; letter-spacing:.06em; vertical-align:2px; }
  .toolbar { position:sticky; top:0; z-index:4; display:flex; flex-wrap:wrap; gap:10px;
             align-items:center; margin:0 0 10px; padding:8px 0;
             background:var(--bg); border-bottom:1px solid var(--line); }
  .searchbox { position:relative; }
  .searchbox input { font:inherit; font-size:.9rem; background:var(--card); color:var(--text);
                     border:1px solid var(--line); border-radius:8px; padding:7px 12px; width:280px; }
  .searchbox input:focus { outline:none; border-color:var(--accent); }
  .sugg { position:absolute; z-index:5; top:100%; left:0; right:0; background:var(--card);
          border:1px solid var(--line); border-radius:8px; margin-top:4px; max-height:250px;
          overflow:auto; display:none; }
  .sugg div { padding:8px 12px; cursor:pointer; display:flex; gap:8px; align-items:baseline; }
  .sugg div:hover { background:var(--rowline); }
  .sugg .cat { margin-left:auto; }
  .chips { display:flex; flex-wrap:wrap; gap:8px; align-items:center; }
  .chip { display:inline-flex; align-items:center; gap:6px; background:var(--card);
          border:1px solid var(--line); border-radius:999px; padding:4px 12px; font-size:.85rem;
          cursor:pointer; }
  .chip.on { border-color:var(--accent); color:var(--accent); }
  .chip .x { cursor:pointer; color:var(--dim); font-weight:700; }
  .chip .x:hover { color:#e5484d; }
  .btn { font:inherit; font-size:.85rem; color:var(--text); background:var(--card);
         border:1px solid var(--line); border-radius:8px; padding:6px 14px; cursor:pointer; }
  .btn:hover { border-color:var(--accent); color:var(--accent); }
  .replaybar { display:flex; flex-wrap:wrap; gap:10px; align-items:center; margin:0 0 14px;
               color:var(--muted); font-size:.85rem; }
  .row.hide { display:none; }
  .flagbar { display:flex; flex-wrap:wrap; gap:8px; margin:0 0 10px; }
  .flagbar:empty { display:none; margin:0; }
  .flag { display:inline-flex; align-items:center; gap:8px; background:var(--card);
          border:1px solid var(--line); border-radius:8px; padding:6px 12px; font-size:.82rem; }
  .flag.red { border-color:#e5484d; color:#ff8080; }
  .flag.yellow { border-color:#f5a524; color:#f5a524; }
  .flag .subj { color:var(--muted); font-family:ui-monospace,Consolas,monospace; font-size:.78rem;
                max-width:280px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
  .feed { background:var(--card); border:1px solid var(--line); border-radius:12px;
          padding:6px 0; max-height:calc(100vh - 165px); overflow:auto; }
  .row { display:flex; gap:14px; padding:9px 20px; border-bottom:1px solid var(--rowline);
         font-size:1.02rem; align-items:baseline; }
  .row:last-child { border-bottom:none; }
  .feed .row:nth-child(even) { background:var(--card2); }
  .focus-banner { display:none; background:rgba(77,163,255,.12); border:1px solid rgba(77,163,255,.45);
                  color:var(--text); border-radius:8px; padding:7px 14px; font-size:.85rem;
                  margin:0 0 10px; }
  .focus-banner b { color:var(--accent); }
  .row .ts { color:var(--dim); font-family:ui-monospace,Consolas,monospace; font-size:.86rem; white-space:nowrap; }
  .row .tag { color:var(--accent); font-size:.76rem; min-width:132px; white-space:nowrap; }
  .row .tag.k-secret { color:#ff8080; border-color:rgba(229,72,77,.45); }
  .row .tag.k-upload, .row .tag.k-cloud, .row .tag.k-mail { color:#f0b429; }
  .row .tag.k-doc, .row .tag.k-sysfile { color:#3fb950; }
  .row .tag.k-clipboard { color:#79c0ff; }
  .row .tag.k-stream { color:#d2a8ff; }
  .row .tag.k-browser { color:#8ddbff; }
  .row .tag.k-task { color:#ffa657; }
  .row .tag.k-noise { color:var(--dim); }
  #btn-view { border-color:var(--accent); color:var(--accent); }
  .row .msg { flex:1; }
  .row.warn .msg { color:var(--amber); }
  .row.warn .tag, .row.warn .tag.k-secret, .row.warn .tag.k-upload, .row.warn .tag.k-cloud,
  .row.warn .tag.k-mail, .row.warn .tag.k-doc, .row.warn .tag.k-sysfile, .row.warn .tag.k-clipboard,
  .row.warn .tag.k-stream, .row.warn .tag.k-browser, .row.warn .tag.k-task, .row.warn .tag.k-noise {
    color:var(--amber); border-color:rgba(240,180,41,.5);
  }
  .row .seq { color:var(--dim); font-family:ui-monospace,Consolas,monospace; font-size:.8rem; white-space:nowrap; }
  .empty { color:var(--dim); text-align:center; padding:48px 20px; }
  #overlay, #sharebox { position:fixed; inset:0; display:none; align-items:center; justify-content:center;
             background:rgba(4,8,14,.62); z-index:50; }
  #overlay.open, #sharebox.open { display:flex; }
  .paircode { font:700 1.6rem/1 ui-monospace,Consolas,monospace; letter-spacing:.12em;
              color:var(--accent); background:var(--bg); border:1px dashed var(--accent);
              border-radius:10px; padding:12px 18px; display:inline-block; margin:8px 0 4px;
              user-select:all; }
  .modal { background:var(--card); border:1px solid var(--line); border-radius:12px;
           max-width:660px; width:92%; max-height:86vh; overflow:auto; padding:22px 26px; }
  .modal h3 { margin:0 0 6px; }
  .modal .sub { color:var(--muted); font-size:.9rem; margin:0 0 6px; }
  .modal .opt { border:1px solid var(--line); border-radius:10px; padding:14px 16px; margin:12px 0; }
  .modal .opt b { display:block; margin-bottom:4px; }
  .modal .opt p { color:var(--muted); font-size:.88rem; margin:4px 0 10px; }
  .modal .opt p.cap { color:var(--dim); font-size:.78rem; }
  .modal input { font:inherit; font-size:.9rem; background:var(--bg); color:var(--text);
                 border:1px solid var(--line); border-radius:8px; padding:7px 10px;
                 margin:0 8px 8px 0; width:200px; }
  .modal input:focus { outline:none; border-color:var(--accent); }
  .modal pre { font-size:.8rem; margin:8px 0; }
  .modal .close { float:right; cursor:pointer; color:var(--dim); font-size:1.3rem; line-height:1; }
  .modal .close:hover { color:var(--text); }
  footer { color:var(--dim); font-size:.82rem; margin-top:16px; }
  #stage { position:fixed; left:-9999px; top:0; }
  @media (max-width:760px) { .taskbar .panel { flex-wrap:wrap; } .taskbar .taskname { flex:1 1 100%; }
    .row .tag { min-width:0; } .hint { margin-left:0; }
    .split2 { grid-template-columns:1fr; } #side { position:static; max-height:none; } }
</style>
</head>
<body>
<main>
  <header>
    <h1>Byte<span>Clear</span> · Live Activity</h1>
    <span class="badge" id="ver-badge" title="Client version">v__BCV__</span>
    <span class="badge upd" id="upd-badge" style="display:none" title="A newer build was downloaded and verified; it applies on next launch">&#11014; UPDATE READY</span>
    <span class="badge" title="Runs on 127.0.0.1 — raw evidence never leaves this machine">PRIVATE BY DESIGN</span>
    <span id="capture-state" title="LIVE: new events are being written to the local ledger. STALE: no new events for over 2 minutes while the board is open - the capture loop may have stopped; restart the client.">&#9679; CAPTURE</span>
    <button id="btn-theme" class="btn" title="Switch light / dark">&#9788; Light</button>
    <button id="btn-rec" title="Record the live view to a local .webm video (stays on this machine)">&#9679; Record</button>
    <span id="rec-status"></span>
    <span class="hint" id="header-hint" title="Raw evidence never leaves this machine · 100% verifiable">Raw evidence never leaves this machine · 100% verifiable</span>
  </header>
  <div class="taskbar" id="taskbar">
    <div class="panel">
      <div class="cell taskname" id="t-name">
        <span class="spin" title="Recording this task's full process"></span>
        <div style="min-width:0">
          <div class="v" id="t-title">Loading agent task…</div>
          <div class="k" id="t-sub">Scoped to this task only</div>
        </div>
      </div>
      <div class="cell out" title="Normal outputs produced by this task"><div class="v" id="t-outputs">0</div><div class="k">Outputs</div></div>
      <div class="cell" title="Tool / CDP calls made by this task"><div class="v" id="t-tools">0</div><div class="k">Tool / CDP</div></div>
      <div class="cell bound" id="t-bound-box" title="Out-of-scope: outbound transfer, cloud auth, system drive or denied tool"><div class="v" id="t-bound">0</div><div class="k">Out of scope</div></div>
      <div class="cell unsafe" id="t-unsafe-box" title="Unsafe: credential-like content or system auth mutation"><div class="v" id="t-unsafe">0</div><div class="k">Unsafe</div></div>
      <div class="cell" id="t-chain-box" title="SHA-256 evidence chain"><div class="v" id="t-chain">OK</div><div class="k">Evidence chain</div></div>
    </div>
  </div>
  <p class="agents-label" id="flags-label" style="display:none">Dual-mode flags</p>
  <div class="flagbar" id="flags"></div>
  <div class="split2" id="split2">
  <aside id="side">
  <p class="agents-label" id="tree-label" title="Green dot = currently selected agent / task (timeline focus). LIVE / IDLE = ledger activity within the last 5 minutes. Tasks are nested under the agent whose workspace or active process window matches them. ByteClear captures ALL agents globally." style="display:flex;align-items:center;gap:10px">Agents &amp; tasks
    <span id="agents-count" style="font-weight:400"></span>
    <button class="btn" id="btn-all-tasks" title="Show the whole machine timeline instead of one task">All events</button>
    <button class="btn" id="side-toggle" title="Collapse the agent sidebar to give the timeline full width">&#9664; Collapse</button></p>
  <div class="toolbar">
    <div class="searchbox">
      <input id="q" type="search" placeholder="Search registered agents (name or category)…" autocomplete="off">
      <div class="sugg" id="sugg"></div>
    </div>
    <div class="chips" id="watch"></div>
    <button class="btn" id="btn-sensor" title="Add a monitoring source: this machine, a LAN machine, or a cloud LLM">+ Add source</button>
    <button class="btn" id="btn-share" title="Let another ByteClear dashboard on this LAN watch this machine (read-only; viewers need the pair code shown here)">&#8646; Share on LAN</button>
    <button class="btn" id="btn-custom" title="Watch any third-party agent: declare a process-name keyword and it gets its own card. No SDK or vendor cooperation needed.">+ Custom agent</button>
    <div class="chips" id="sensors"></div>
    <div class="chips" id="customs"></div>
    <span class="hint" id="sensor-hint"></span>
  </div>
  <div class="tree" id="tree"><div class="empty" style="padding:14px 4px">No agent processes detected</div></div>
  <p class="agents-label" id="perms-label" style="display:none">Declared permissions (certified)</p>
  <div id="perms"></div>
  </aside>
  <section id="maincol">
  <div class="replaybar">
    <button class="btn" id="btn-view" title="Toggle human-readable activity vs raw ledger events">&#9673; Activity</button>
    <button class="btn" id="btn-replay">&#9654; Replay last 30 min</button>
    <button class="btn" id="btn-replay6" style="display:none">&#9654; Replay 6 h</button>
    <button class="btn" id="btn-live" style="display:none">&#10074;&#10074; Back to live</button>
    <span id="replay-status"></span>
    <span style="margin-left:auto">Export ledger:</span>
    <button class="btn" id="btn-csv">CSV (30m)</button>
    <button class="btn" id="btn-json">JSON (30m)</button>
    <button class="btn" id="btn-csv6" style="display:none">CSV (6h)</button>
  </div>
  <p class="hint" id="plan-line" style="margin:0 0 14px; text-align:left"></p>
  <div id="focus-banner" class="focus-banner"></div>
  <div class="feed" id="feed"><div class="empty">Waiting for local agent activity…</div></div>
  </section>
  </div>
  <footer>Deterministic rules · every line anchored to ledger #seq · recording stays on this machine · <a href="https://byteclear.dev" style="color:#4da3ff">byteclear.dev</a> · v__BCV__ · <a href="/api/events" style="color:#4da3ff">/api/events</a></footer>
</main>
<canvas id="stage" width="1280" height="720"></canvas>
<div id="overlay">
  <div class="modal">
    <span class="close" id="add-close" title="Close">&times;</span>
    <h3>Add a monitoring source</h3>
    <p class="sub">ByteClear watches where agents <b>act</b> — pick where your agents run.</p>

    <div class="opt">
      <b>1 · This machine</b>
      <p>Always on. The dashboard reads this machine's local ledger directly — every desktop
      or CLI agent (Claude Code, ChatGPT desktop, Cursor…) and every browser-run agent is
      observed automatically, no setup, no vendor cooperation.</p>
      <button class="btn" id="opt-local">Watch this machine</button>
    </div>

    <div class="opt">
      <b>2 · Another machine in your LAN (hosting an LLM service)</b>
      <p>On that machine open ByteClear and click <b>“&#8646; Share on LAN”</b> — then pick it
      from the list below and enter the pair code it shows. Read-only and pair-code gated;
      that machine's raw ledger stays on that machine.</p>
      <div id="lan-found" style="margin:6px 0"><span style="color:var(--dim);font-size:.85rem">Searching your LAN…</span></div>
      <button class="btn" id="lan-refresh" style="font-size:.8rem;padding:4px 10px">&#8635; Search again</button>
      <p class="cap">Don't see it? (AP isolation, different subnet, firewall.) Connect manually:</p>
      <input id="lan-name" placeholder="Name (e.g. gpu-box)">
      <input id="lan-url" placeholder="http://192.168.1.23:8765">
      <input id="lan-token" placeholder="Sensor token">
      <button class="btn" id="lan-go">Watch it</button>
      <p class="cap">The first source is free; additional LAN machines are an organization
      feature — free during beta (hello@byteclear.dev).</p>
    </div>

    <div class="opt">
      <b>3 · A cloud LLM</b>
      <p>Cloud models are monitored through where they <b>act</b>:</p>
      <p><b>Agent on this machine calling a cloud API</b> — automatic, nothing to add:
      the API calls originate from a local process we already observe. Use
      “+ Custom agent” above to give it a proper name.</p>
      <p><b>Agent in your browser</b> — automatic via read-only Chrome attach.</p>
      <p><b>Agent running entirely in the cloud</b> — not observable from your machines;
      it needs the vendor to emit signed receipts via our open protocol.
      <a href="https://byteclear.dev/coverage" target="_blank">Coverage details</a></p>
    </div>
  </div>
</div>
<div id="sharebox">
  <div class="modal">
    <span class="close" id="share-close" title="Close">&times;</span>
    <h3>Share this machine on your LAN</h3>
    <p class="sub">Another ByteClear dashboard on this network can watch this machine's
    activity — read-only, and only after entering this pair code.</p>
    <div class="paircode" id="share-code">…</div>
    <p class="cap">Watchers: open ByteClear on the other machine → “+ Add source” → pick this
    machine from the discovered list → enter the pair code. The code proves who may connect
    and is verified without ever being sent over the network. Stopping sharing disconnects
    every watcher immediately.</p>
    <p style="margin:10px 0 0">
      <button class="btn" id="share-stop">Stop sharing</button>
      <button class="btn" id="share-regen" title="Generate a new pair code (old code stops working)">New pair code</button>
    </p>
    <p class="cap" id="share-state"></p>
    <p class="cap" style="color:#c9884a">Not visible from the other machine? 1) Allow ByteClear through
    Windows Defender Firewall when prompted (tick <b>Private networks</b>); a Public network blocks inbound
    discovery by default. 2) Both machines must be on the same Wi-Fi/router — some routers isolate wireless
    clients (AP isolation). 3) Make sure you clicked “&#8646; Share on LAN” on THIS machine — the board alone
    is loopback-only and never announces itself.</p>
  </div>
</div>
<script>
let since = 0, frozen = false, latestSeq = 0, captureLive = false;
let lastEvtWall = 0;   // wall clock of last incoming event - drives the CAPTURE watchdog badge
function setCapture(state) {
  captureLive = state === 'live';
  const el = document.getElementById('capture-state');
  if (!el) return;
  if (state === 'live') { el.innerHTML = '&#9679; CAPTURE · LIVE'; el.className = 'capture-ok';
    el.title = 'New events are being written to the local ledger.'; }
  else { el.innerHTML = '&#9679; CAPTURE · STALE'; el.className = 'capture-stale';
    el.title = 'No new events for over 2 minutes while the board is open - the capture loop may have stopped. Restart the client (double-click byteclear.exe). If it persists, report to hello@byteclear.dev.'; }
  renderTaskBar();
}
const feed = document.getElementById('feed');
const rowsBuf = [];
const stats = { total: 0, chain: 'OK', taskTitle: '', outputs: 0, tools: 0, anom: 0 };
function esc(s) { return String(s).replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c])); }

/* ---------- Theme: dark (default) / light, persisted locally ---------- */
const rootEl = document.documentElement;
function setTheme(t) {
  rootEl.dataset.theme = t;
  try { localStorage.setItem('bc_theme', t); } catch (e) {}
  const b = document.getElementById('btn-theme');
  if (b) b.innerHTML = t === 'light' ? '&#9789; Dark' : '&#9788; Light';
}
(function initTheme() {
  let t = 'dark';
  try { t = localStorage.getItem('bc_theme') || 'dark'; } catch (e) {}
  const q = new URLSearchParams(location.search).get('theme');
  if (q === 'light' || q === 'dark') t = q;
  setTheme(t);
})();
document.getElementById('btn-theme').addEventListener('click', () =>
  setTheme(rootEl.dataset.theme === 'light' ? 'dark' : 'light'));
function pal() {
  return rootEl.dataset.theme === 'light'
    ? { bg:'#f5f7fb', line:'#d9e1ee', card:'#ffffff', accent:'#1f6fd6', text:'#1a2433',
        muted:'#5a6a82', dim:'#8a97ab', rec:'#d13438', replay:'#b7791f' }
    : { bg:'#0e1420', line:'#25334d', card:'#161f30', accent:'#4da3ff', text:'#e8edf5',
        muted:'#8fa0b8', dim:'#5a6a82', rec:'#e5484d', replay:'#f5a524' };
}

/* ---------- Registry search + monitor watchlist (add/remove which agents to play) ---------- */
let registry = [], watchlist = [], selAgent = null, selTask = null, autoTask = true;
let tasks = [], taskFlags = [], licensed = false, semanticMode = true;
function pushRow(e) {
  rowsBuf.push(e);
  const row = document.createElement('div'); row.className = 'row';
  row.dataset.subj = ((e.subject || '') + ' ' + (e.line || '') + ' ' + (e.act || '')).toLowerCase();
  row.dataset.session = e.session || '';
  row.dataset.important = e.important === false ? '0' : '1';
  // Semantic warning rows: warning sign (⚠) or credential/deviation kind renders the
  // sign and the whole activity line in amber.
  const warn = !!(e.warn || e.kind === 'secret' ||
                  (e.act && e.act.indexOf('\u26a0') !== -1));
  row.classList.toggle('warn', semanticMode && warn);
  row.innerHTML = '<span class="ts">' + esc(e.ts) + '</span>' +
                  '<span class="tag' + (semanticMode ? ' k-' + esc(e.kind || 'process') : '') + '">' +
                    esc(semanticMode ? (e.label || e.type) : e.type) + '</span>' +
                  '<span class="msg">' + esc(semanticMode && e.act ? e.act : e.line) + '</span>' +
                  '<span class="seq">#seq ' + e.seq + '</span>';
  row.title = semanticMode && e.act ? ('Raw ledger: ' + e.line) : (e.act || '');
  feed.insertBefore(row, feed.firstChild);  // newest at the top (reverse chronological)
  applyRowVisibility(row);
  return row;
}
function applyRowVisibility(row) {
  // Task focus uses explicit session attribution (streaming text / tools / CDP / system session).
  // Whole-machine view can still filter by agent process name.
  let hidden = semanticMode && row.dataset.important === '0';
  if (selTask) hidden = hidden || row.dataset.session !== selTask;
  else if (selAgent) hidden = hidden || !row.dataset.subj.includes(selAgent.toLowerCase());
  row.classList.toggle('hide', hidden);
}
function renderFeedFromBuf() {
  feed.innerHTML = '';
  for (const e of rowsBuf) pushRow(e);
}
function taskTitle(t) {
  if (t.title) return t.title;
  const dir = t.cwd ? t.cwd.split(/[\\/]/).filter(Boolean).pop() : '';
  return (dir ? dir + ' · ' : '') + t.id.slice(0, 8);
}
// Green dot = currently selected agent / task (timeline focus).
// LIVE / IDLE text = ledger activity within the last 5 minutes (UTC ledger timestamps).
// CAPTURE LIVE is a separate global capture-health signal (2 min).
function liveState(ts) {
  if (!ts) return false;
  const t = Date.parse(ts.slice(0, 19).replace(' ', 'T') + 'Z');
  return !!t && (Date.now() - t) < 300000;
}
function selDot(sel, what) {
  return sel
    ? '<span class="livedot" title="Selected ' + what + ' — timeline scoped here"></span>'
    : '<span class="idledot" title="Not selected"></span>';
}
function stateTag(live) {
  return '<span class="state-tag' + (live ? '' : ' idle') + '" title="' +
    (live ? 'Ledger activity within the last 5 minutes' : 'No ledger activity in the last 5 minutes') +
    '">' + (live ? 'LIVE' : 'IDLE') + '</span>';
}
// Recording = the Record button captures the live view to a local .webm.
// The task bar (and the REC badge / spinner) only exists while that recording runs.
function recNow() { return !!(recorder && recorder.state === 'recording'); }
function renderTaskBar() {
  const el = document.getElementById('taskbar');
  const t = tasks.find(x => x.id === selTask) || null;
  const show = !!(t && recNow());
  el.classList.toggle('on', show);
  stats.taskTitle = t ? taskTitle(t) : '';
  stats.outputs = t ? t.outputs : 0;
  stats.tools = t ? t.tools : 0;
  stats.boundary = t ? (t.boundary || 0) : 0;
  stats.unsafe = t ? (t.unsafe || 0) : 0;
  stats.anom = t ? t.anomalies : 0;
  if (!show) return;
  const set = (id, v) => { document.getElementById(id).textContent = v; };
  set('t-title', taskTitle(t));
  set('t-sub', (t.cwd ? t.cwd : 'Local session') + (t.model ? ' · ' + t.model : '') +
               ' · #seq ' + t.first_seq + '–' + t.last_seq);
  set('t-outputs', t.outputs);
  set('t-tools', t.tools);
  set('t-bound', t.boundary || 0);
  set('t-unsafe', t.unsafe || 0);
  // Evidence chain in plain language: OK / N old breaks / modified
  const cs = stats.chainState || {ok: stats.chain === 'OK', label: stats.chain === 'OK' ? 'OK' : 'check'};
  set('t-chain', cs.label);
  const chainBox = document.getElementById('t-chain-box');
  chainBox.classList.toggle('chain-bad', cs.label === 'modified');
  chainBox.classList.toggle('chain-warn', cs.label !== 'OK' && cs.label !== 'modified');
  chainBox.title = cs.ok
    ? 'Evidence chain verified: every ledger record links to the previous one by SHA-256; nothing was altered.'
    : (cs.label === 'modified'
        ? 'A record no longer matches its SHA-256 hash — the ledger may have been modified. Detail: ' + (cs.detail || stats.chain)
        : (cs.breaks || 1) + ' links in the evidence chain broke before #seq ' + (cs.first_break_seq || '?') +
          ' because two ByteClear processes wrote at the same time in an older version (fixed since). ' +
          'The records themselves are intact and everything after that point chains correctly. Detail: ' + (cs.detail || stats.chain));
  document.getElementById('t-bound-box').classList.toggle('alert', (t.boundary || 0) > 0);
  document.getElementById('t-unsafe-box').classList.toggle('alert', (t.unsafe || 0) > 0);
  document.getElementById('t-name').classList.toggle('rec', recNow());
}
function taskCard(t, agents) {
  const c = document.createElement('div');
  const sel = t.id === selTask;
  const live = liveState(t.last_ts);
  const bnd = t.boundary || 0, uns = t.unsafe || 0;
  const rec = sel && recNow();
  c.className = 'tcard' + (sel ? ' sel' : '');
  c.title = 'Scope the timeline to this task (outputs, tools/CDP, out-of-scope, unsafe); title is verbatim from the agent; #seq ' +
            t.first_seq + '–' + t.last_seq + '; ' + (rec ? 'REC — recording this task' : (live ? 'LIVE' : 'IDLE')) +
            (t.agent_match ? '; grouped by ' + t.agent_match : '');
  c.innerHTML = '<div class="tt">' + selDot(sel, 'task') + ' ' +
    (rec ? '<span class="rec-badge"><span class="dot"></span>REC</span> ' : '') +
    '<span class="txt">' + esc(taskTitle(t)) + '</span>' +
    (uns ? ' <span class="uns">&#128681; ' + uns + '</span>' : '') +
    (bnd ? ' <span class="anom">⚠ ' + bnd + '</span>' : '') + '</div>' +
    '<div class="tm">' + stateTag(live) + ' · ' + esc((t.cwd || 'Local session').slice(-46)) + ' · ' +
    esc(t.last_ts.slice(11, 19)) + ' · outputs ' + t.outputs + ' / tools ' + t.tools + '</div>';
  c.onclick = () => {
    selTask = t.id === selTask ? null : t.id;
    selAgent = null; autoTask = false;
    applyFilter(); renderTaskBar(); renderFlags(); renderTree(agents);
    if (selTask) loadTaskHistory(selTask);
  };
  return c;
}
function renderTree(agents) {
  const box = document.getElementById('tree');
  box.innerHTML = '';
  if (!agents.length && !tasks.length) {
    box.innerHTML = '<div class="empty" style="padding:14px 4px">No agent processes detected</div>';
    return;
  }
  const byAgent = {};
  for (const t of tasks) {
    const key = t.agent || '';
    (byAgent[key] = byAgent[key] || []).push(t);
  }
  const unassigned = byAgent[''] || [];
  delete byAgent[''];

  for (const a of agents) {
    const kids = byAgent[a.name] || [];
    const live = liveState(a.last || a.started);
    const isSel = (selAgent && a.exe === selAgent) || kids.some(t => t.id === selTask);
    const n = document.createElement('div');
    n.className = 'tnode';
    const card = document.createElement('div');
    card.className = 'acard' + (a.running === false ? ' ended' : '') + (isSel ? ' sel' : '');
    card.style.cursor = 'pointer';
    card.title = 'ByteClear records ALL agents on this machine (global capture). ' +
      (live ? 'LIVE: process activity within the last 5 minutes.' : 'IDLE: no process activity in the last 5 minutes.') +
      ' Click to focus the timeline on this agent; click again to show all.';
    card.onclick = () => {
      selAgent = (selAgent === a.exe) ? null : a.exe;
      selTask = null; autoTask = false;
      applyFilter(); renderTaskBar(); renderFlags(); renderTree(agents);
    };
    const nm = a.name || a.exe.replace(/[.]exe$/i, '');
    const certTip = 'Certified by ByteClear: behavior declarations + signed receipts continuously reconciled with independent observation (byteclear.dev/certified)';
    const offTip = 'No ByteClear certification on file: declared permissions are not reconciled against observed behavior. Agents can self-certify free during beta (byteclear.dev/certified).';
    card.innerHTML = '<div class="nm">' + selDot(isSel, 'agent') + ' ' +
      (a.running === false ? '<span class="state-tag idle" title="Process ended; shown to keep its task history nested">ENDED</span>' : stateTag(live)) + ' ' + esc(nm) +
      (isCertified(a) ? ' <span class="certmark" title="' + certTip + '">&#10003; CERTIFIED</span>'
                      : ' <span class="certmark off" title="' + offTip + '">&#9675; UNCERTIFIED</span>') +
      (a.cat ? ' <span class="cat">' + esc(a.cat) + '</span>' : '') + '</div>' +
      '<div class="netrow">' + netBadges(a) + '</div>' +
      '<div class="meta">pid ' + esc(a.pid) + ' · started ' + esc(a.started.slice(11)) +
      (a.last && a.last !== a.started ? ' · act ' + esc(a.last.slice(11)) : '') + '</div>' +
      '<div class="cmd" title="' + esc(a.cmdline) + '">' + esc(a.cmdline) + '</div>';
    n.appendChild(card);
    if (kids.length) {
      const kidsBox = document.createElement('div');
      kidsBox.className = 'tkids';
      for (const t of kids) kidsBox.appendChild(taskCard(t, agents));
      n.appendChild(kidsBox);
    }
    box.appendChild(n);
  }
  if (unassigned.length) {
    const g = document.createElement('div');
    g.className = 'tnode';
    g.innerHTML = '<p class="agents-label" style="margin:10px 0 6px">Unattributed tasks</p>';
    const kb = document.createElement('div'); kb.className = 'tkids';
    for (const t of unassigned) kb.appendChild(taskCard(t, agents));
    g.appendChild(kb); box.appendChild(g);
  }
}
function renderFlags() {
  const flags = selTask ? taskFlags.filter(f => f.session === selTask) : taskFlags;
  const box = document.getElementById('flags');
  document.getElementById('flags-label').style.display = flags.length ? '' : 'none';
  box.innerHTML = flags.map(f =>
    '<span class="flag ' + esc(f.severity) + '">' +
    (f.severity === 'red' ? '&#128681; self-report not observed' : '&#9888; observed not reported') +
    '<span class="subj" title="' + esc(f.subject) + '">' + esc(f.subject) + '</span></span>').join('');
}
async function loadTaskHistory(id) {
  try {
    const r = await fetch('/api/history?session=' + encodeURIComponent(id) + '&limit=5000',
                          {cache:'no-store'});
    const d = await r.json();
    const evs = d.events || [];
    rowsBuf.length = 0; feed.innerHTML = '';
    for (const e of evs) pushRow(e);
    while (rowsBuf.length > 600) rowsBuf.shift();
    while (feed.children.length > 600) feed.removeChild(feed.lastChild);
    feed.scrollTop = 0;
  } catch (e) {}
}
function applyFilter() {
  for (const row of feed.querySelectorAll('.row')) applyRowVisibility(row);
  const fb = document.getElementById('focus-banner');
  const t = tasks.find(x => x.id === selTask) || null;
  if (t) {
    fb.style.display = 'block';
    fb.innerHTML = '&#9654; Task scope: <b>' + esc(taskTitle(t)) + '</b> &mdash; ' +
      t.outputs + ' outputs · ' + t.tools + ' tool/CDP calls · <span style="color:var(--amber)">' +
      (t.boundary || 0) + ' out of scope</span> · <span style="color:var(--red)">' +
      (t.unsafe || 0) + ' unsafe</span> (session-attributed evidence only; title and quoted text are verbatim from the agent; whole-machine events are in "All events")';
  } else if (selAgent) {
    fb.style.display = 'block';
    fb.innerHTML = '&#9654; Focused on <b>' + esc(selAgent) + '</b> &mdash; the timeline shows only this agent. Click its card again to see ALL agents.';
  } else fb.style.display = 'none';
}
document.getElementById('btn-all-tasks').onclick = () => {
  selTask = null; selAgent = null; autoTask = false;
  applyFilter(); renderTaskBar(); renderFlags(); renderTree(window.__treeAgents || window.__agents || []);
};
async function postWatch(body) {
  const r = await fetch('/api/watchlist', {method:'POST', headers:{'content-type':'application/json'},
                                          body: JSON.stringify(body)});
  const d = await r.json();
  watchlist = d.watchlist || [];
  renderWatch();
}
function renderWatch() {
  const box = document.getElementById('watch');
  box.innerHTML = '';
  const all = document.createElement('span');
  all.className = 'chip' + (watchlist.length ? '' : ' on');
  all.textContent = 'All agents';
  all.title = 'Monitor every detected agent';
  all.onclick = () => postWatch({clear: true});
  box.appendChild(all);
  for (const w of watchlist) {
    const c = document.createElement('span');
    c.className = 'chip on';
    c.innerHTML = esc(w) + ' <span class="x" title="Stop monitoring">&times;</span>';
    c.querySelector('.x').onclick = ev => { ev.stopPropagation(); postWatch({remove: w}); };
    box.appendChild(c);
  }
}
const q = document.getElementById('q'), sugg = document.getElementById('sugg');
q.addEventListener('input', () => {
  const t = q.value.trim().toLowerCase();
  if (!t) { sugg.style.display = 'none'; return; }
  const hits = registry.filter(r =>
    r.name.toLowerCase().includes(t) || r.cat.includes(t) ||
    r.markers.some(m => m.includes(t))).slice(0, 8);
  sugg.innerHTML = '';
  hits.forEach(r => {
    const d = document.createElement('div');
    d.innerHTML = '<b>' + esc(r.name) + '</b><span class="cat">' + esc(r.cat) + '</span>';
    d.onclick = () => { postWatch({add: r.name}); q.value = ''; sugg.style.display = 'none'; };
    sugg.appendChild(d);
  });
  sugg.style.display = hits.length ? 'block' : 'none';
});
document.addEventListener('click', e => {
  if (!e.target.closest('.searchbox')) sugg.style.display = 'none';
});

/* ---------- Custom agents: user-declared rules for third-party agents ---------- */
/* Any agent can be watched without its developer's cooperation: declare a process-name
   keyword and matching processes get their own card (cat "custom"). Persisted locally. */
let customs = [];
async function postCustom(body) {
  const r = await fetch('/api/custom-agents', {method:'POST', headers:{'content-type':'application/json'},
                                               body: JSON.stringify(body)});
  const d = await r.json();
  customs = d.custom || [];
  renderCustoms();
}
function renderCustoms() {
  const box = document.getElementById('customs');
  box.innerHTML = '';
  for (const c of customs) {
    const el = document.createElement('span');
    el.className = 'chip on';
    el.innerHTML = esc(c.name) + ' <span class="cat" title="matches process name: ' +
      esc(c.marker) + '">custom</span> <span class="x" title="Remove rule">&times;</span>';
    el.querySelector('.x').onclick = ev => { ev.stopPropagation(); postCustom({remove: c.name}); };
    box.appendChild(el);
  }
}
document.getElementById('btn-custom').onclick = () => {
  const name = (prompt('Display name for the agent (e.g. MyCompany Bot):') || '').trim();
  if (!name) return;
  const marker = (prompt('Process-name keyword to match (e.g. mybot or mybot.exe):') || '').trim().toLowerCase();
  if (!marker) return;
  postCustom({add: {name: name.slice(0, 60), marker: marker.slice(0, 80)}});
};

/* ---------- Certified agent badge + permission panel (public directory from byteclear.dev) ---------- */
/* An agent matching the public certified directory gets a green CERTIFIED mark on its card,
   and its declared permission matrix (Android-style catalog) is shown in a dedicated panel. */
let certs = [], permCatalog = [];
function certFor(a) {
  const nm = String(a.name || '').toLowerCase(), exe = String(a.exe || '').toLowerCase();
  return certs.find(c =>
    nm === c.name || (c.slug && nm === c.slug) ||
    (c.marker && (nm.includes(c.marker) || exe.includes(c.marker)))) || null;
}
function isCertified(a) { return !!certFor(a); }
/* Network shape per agent: where the agent RUNS (icon 1) + where its model runs (icon 2).
   Honest by construction: cards come from this machine's ledger -> LOCAL; when the board
   views a LAN sensor source -> LAN; agents in known cloud-model families get a CLOUD MODEL
   chip because their model runs in someone else's cloud while the agent process is local. */
const CLOUD_MODEL_MARKERS = ['claude', 'codex', 'chatgpt', 'openai', 'gemini', 'copilot',
                             'cursor', 'deepseek', 'qwen', 'kimi', 'grok', 'mistral'];
function netBadges(a) {
  const blob = ((a.name || '') + ' ' + (a.exe || '') + ' ' + (a.cmdline || '')).toLowerCase();
  const out = [];
  if (curSensor) {
    out.push('<span class="netico lan" title="Runs on a LAN machine (sensor mode): ' +
             esc(curSensor.name) + '. That machine keeps its own raw ledger.">&#127760; LAN</span>');
  } else {
    out.push('<span class="netico" title="Runs on this machine - observed from the local ledger">&#128421; LOCAL</span>');
  }
  if (CLOUD_MODEL_MARKERS.some(m => blob.includes(m))) {
    out.push('<span class="netico cloud" title="This agent family calls a cloud model API. The API calls originate from the local process, so they are observed here; the model itself runs in the vendor cloud.">&#9730; CLOUD MODEL</span>');
  }
  return out.join('');
}
async function loadCerts() {
  try {
    const d = await (await fetch('https://byteclear.dev/api/v1/certified', {cache:'no-store'})).json();
    permCatalog = d.catalog || [];
    certs = (d.agents || []).map(a => ({
      name: String(a.agent || '').toLowerCase(),
      slug: String(a.slug || '').toLowerCase(),
      marker: String(a.marker || '').toLowerCase(),
      permissions: a.permissions || {},
    }));
  } catch (e) {}
}
function renderPerms(agents) {
  const box = document.getElementById('perms');
  const label = document.getElementById('perms-label');
  const certed = (agents || []).filter(isCertified);
  if (!certed.length) { box.innerHTML = ''; label.style.display = 'none'; return; }
  label.style.display = '';
  box.innerHTML = certed.map(a => {
    const c = certFor(a);
    const perms = (c && c.permissions) || {};
    const on = permCatalog.filter(p => perms[p.key]);
    return '<div class="permbox"><b>' + esc(a.name || a.exe) + '</b> ' +
      '<span class="certmark" title="Certified by ByteClear (byteclear.dev/certified)">&#10003; CERTIFIED</span><br>' +
      on.map(p => '<span class="pchip on" title="Declared by the developer">' + esc(p.label) + '</span>').join('') +
      '<span class="pchip dim" title="Everything not listed is a public NOT-declared promise">' +
      'all other permissions: NOT declared</span></div>';
  }).join('');
}
loadCerts();

/* ---------- LAN sensors: watch other machines running byteclear.exe sensor ---------- */
/* Free: this machine only. Additional sensors are an organization feature (license). */
let sensors = [];
try { sensors = JSON.parse(localStorage.getItem('bc_sensors') || '[]'); } catch (e) { sensors = []; }
let curSensor = null;   // null = this machine
let sensorErr = '';
function saveSensors() { localStorage.setItem('bc_sensors', JSON.stringify(sensors)); }
function renderSensors() {
  const box = document.getElementById('sensors');
  box.innerHTML = '';
  const local = document.createElement('span');
  local.className = 'chip' + (curSensor ? '' : ' on');
  local.textContent = 'This machine';
  local.title = 'Watch the local ledger';
  local.onclick = () => switchSensor(null);
  box.appendChild(local);
  sensors.forEach((s, i) => {
    const c = document.createElement('span');
    c.className = 'chip' + (curSensor === s ? ' on' : '');
    c.textContent = '🌐 ' + s.name + (sensorErr && curSensor === s ? ' (offline)' : '');
    c.title = s.url;
    c.onclick = () => switchSensor(s);
    const x = document.createElement('span');
    x.className = 'x'; x.textContent = '\\u00d7';
    x.title = 'Remove sensor';
    x.onclick = ev => { ev.stopPropagation(); sensors.splice(i, 1); saveSensors();
                        if (curSensor === s) switchSensor(null); else renderSensors(); };
    c.appendChild(x);
    box.appendChild(c);
  });
  const btn = document.getElementById('btn-sensor');
  btn.onclick = openAdd;
}
function switchSensor(s) {
  curSensor = s; sensorErr = '';
  since = 0; latestSeq = 0; rowsBuf.length = 0; feed.innerHTML =
    '<div class="empty">' + (s ? 'Connecting to sensor ' + esc(s.name) + '…' : 'Waiting for local agent activity…') + '</div>';
  frozen = false;
  replaying = false; window.__replay = false;
  document.getElementById('btn-live').style.display = 'none';
  const remote = !!s;
  document.getElementById('btn-csv').style.display = remote ? 'none' : '';
  document.getElementById('btn-json').style.display = remote ? 'none' : '';
  btnReplay6.style.display = 'none';
  replayStatus.textContent = '';
  document.getElementById('sensor-hint').textContent = remote
    ? 'Read-only view pulled from the sensor — its raw ledger stays on that machine' : '';
  renderSensors();
}
function openAdd() {
  document.getElementById('overlay').classList.add('open');
  scanLan();
}
function closeAdd() { document.getElementById('overlay').classList.remove('open'); }
document.getElementById('add-close').onclick = closeAdd;
document.getElementById('opt-local').onclick = () => { closeAdd(); switchSensor(null); };
document.getElementById('lan-go').onclick = () => {
  if (sensors.length >= 1 && !licensed) {
    alert('Multiple LAN machines are an organization feature.\\n\\n' +
          'During the beta this is free: email hello@byteclear.dev for a license key, then\\n' +
          '  byteclear.exe activate --key KEY');
    return;
  }
  const name = document.getElementById('lan-name').value.trim();
  const url = document.getElementById('lan-url').value.trim();
  const token = document.getElementById('lan-token').value.trim();
  if (!name) { alert('Enter a name for the machine.'); return; }
  if (url.slice(0, 7) !== 'http://' && url.slice(0, 8) !== 'https://') { alert('URL must start with http:// or https://'); return; }
  if (!token) { alert('Enter the sensor token.'); return; }
  sensors.push({name: name.slice(0, 40), url: url.replace(/\\/+$/, ''), token: token.slice(0, 80)});
  saveSensors();
  document.getElementById('lan-name').value = '';
  document.getElementById('lan-url').value = '';
  document.getElementById('lan-token').value = '';
  closeAdd();
  switchSensor(sensors[sensors.length - 1]);
};

/* ---------- LAN auto-discovery + pair-code authorization ---------- */
async function pairProof(code, nonce) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey('raw', enc.encode(code),
    {name:'HMAC', hash:'SHA-256'}, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(nonce));
  return [...new Uint8Array(sig)].map(b => b.toString(16).padStart(2,'0')).join('');
}
async function scanLan(fresh) {
  const box = document.getElementById('lan-found');
  box.innerHTML = '<span style="color:var(--dim);font-size:.85rem">Searching your LAN…</span>';
  let rows = [];
  try { rows = (await (await fetch('/api/lan/scan' + (fresh ? '?fresh=1' : ''), {cache:'no-store'})).json()).sensors || []; }
  catch (e) {}
  if (!rows.length) {
    box.innerHTML = '<span style="color:var(--dim);font-size:.85rem">No ByteClear sensors found. '+
      'Checklist: on the OTHER machine open ByteClear and click “&#8646; Share on LAN” (the board '+
      'alone never announces itself); allow ByteClear through Windows Defender Firewall — Private '+
      'networks (a Public network blocks discovery); both machines on the same router, no AP isolation. '+
      'Or connect manually below.</span>';
    return;
  }
  box.innerHTML = rows.map((r, i) =>
    '<div style="display:flex;align-items:center;gap:8px;margin:6px 0;flex-wrap:wrap">' +
    '<b style="min-width:120px">' + esc(r.name) + '</b>' +
    '<span class="mono" style="color:var(--dim);font-size:.82rem">' + esc(r._ip) + ':' + esc(r.port) + '</span>' +
    '<input id="pc' + i + '" placeholder="Pair code" style="width:150px;margin:0">' +
    '<button class="btn" style="font-size:.8rem;padding:4px 10px" id="pb' + i + '">Pair</button>' +
    '<span id="pm' + i + '" style="color:var(--dim);font-size:.8rem"></span></div>').join('');
  rows.forEach((r, i) => {
    document.getElementById('pb' + i).onclick = async () => {
      const msg = document.getElementById('pm' + i);
      const code = document.getElementById('pc' + i).value.trim();
      if (!code) { msg.textContent = 'Enter the pair code.'; return; }
      msg.textContent = 'Pairing…';
      try {
        if (sensors.length >= 1 && !licensed) throw new Error(
          'Multiple LAN machines are an organization feature — free during beta: email hello@byteclear.dev');
        if (!crypto.subtle) throw new Error('WebCrypto unavailable — use manual token entry below');
        const ch = await (await fetch('http://' + r._ip + ':' + r.port + '/api/lan/challenge',
                                      {cache:'no-store'})).json();
        const proof = await pairProof(code, ch.nonce);
        const pr = await fetch('http://' + r._ip + ':' + r.port + '/api/lan/pair',
          {method:'POST', headers:{'content-type':'application/json'},
           body: JSON.stringify({nonce: ch.nonce, proof: proof})});
        if (!pr.ok) throw new Error('http ' + pr.status + ' — wrong pair code?');
        const d = await pr.json();
        if (sensors.some(s => s.url === 'http://' + r._ip + ':' + r.port)) throw new Error('already added');
        sensors.push({name: String(d.name || r.name).slice(0, 40),
                      url: 'http://' + r._ip + ':' + r.port,
                      token: String(d.token || '').slice(0, 80)});
        saveSensors(); closeAdd(); switchSensor(sensors[sensors.length - 1]);
      } catch (e) { msg.textContent = esc(String(e.message || e)); }
    };
  });
}
document.getElementById('lan-refresh').onclick = () => scanLan(true);

/* ---------- Share on LAN (sender side): one click, pair code shown ---------- */
async function openShare() {
  document.getElementById('sharebox').classList.add('open');
  await shareRefresh();
}
async function shareRefresh() {
  const st = document.getElementById('share-state');
  let d = {};
  try { d = await (await fetch('/api/lan/share/status', {cache:'no-store'})).json(); }
  catch (e) { st.textContent = 'status unavailable'; return; }
  if (!d.running) {
    try { d = await (await fetch('/api/lan/share/start', {method:'POST',
      headers:{'content-type':'application/json'}, body:'{}'})).json(); } catch (e) {}
  }
  if (d.running) {
    document.getElementById('share-code').textContent = d.pair_code || '—';
    st.textContent = 'Sensor live on ' + (d.lan_ip || '0.0.0.0') + ':' + d.port +
      ' · watchers see this machine read-only after pairing.';
    if (d.warn) st.textContent += ' WARNING: ' + d.warn;
  } else {
    document.getElementById('share-code').textContent = '—';
    st.textContent = d.error ? ('Could not start sensor: ' + d.error) : 'Not sharing.';
  }
}
document.getElementById('btn-share').onclick = openShare;
document.getElementById('share-close').onclick = () =>
  document.getElementById('sharebox').classList.remove('open');
document.getElementById('share-stop').onclick = async () => {
  await fetch('/api/lan/share/stop', {method:'POST', body:'{}'});
  document.getElementById('sharebox').classList.remove('open');
};
document.getElementById('share-regen').onclick = async () => {
  await fetch('/api/lan/share/stop', {method:'POST', body:'{}'});
  await shareRefresh();
};
renderSensors();

(async () => {
  try {
    const d = await (await fetch('/api/meta', {cache:'no-store'})).json();
    registry = d.registry || []; watchlist = d.watchlist || [];
    renderWatch();
    customs = d.custom || []; renderCustoms();
    if (d.exposed) document.querySelector('.badge').textContent = 'LAN SENSOR · 0.0.0.0';
    const ub = document.getElementById('upd-badge');
    if (ub && d.update_pending && d.update_pending.version) {
      ub.style.display = '';
      ub.textContent = '\u2b06 UPDATE v' + d.update_pending.version + ' READY \u00b7 restart to apply';
    } else if (ub && d.update_state && d.update_state.result) {
      const us = d.update_state;
      if (us.result === 'downloading') {
        ub.style.display = '';
        ub.textContent = '\u2b06 downloading v' + (us.version || '') + '\u2026 keep the app open';
      } else if (us.result === 'failed' || us.result === 'check failed') {
        ub.style.display = '';
        ub.style.borderColor = '#e5484d';
        ub.textContent = '\u26a0 update failed (' + (us.error || us.result).slice(0, 120) +
          ') \u00b7 get latest: byteclear.dev/download';
      }
    }
    const vb = document.getElementById('ver-badge');
    if (vb && d.client_version) vb.textContent = 'v' + d.client_version;
  } catch (e) {}
  try {
    const l = await (await fetch('/api/license', {cache:'no-store'})).json();
    licensed = !!l.licensed;
    const pl = document.getElementById('plan-line');
    if (licensed) {
      pl.innerHTML = 'Plan: ' + esc(l.plan) + (l.org ? ' · ' + esc(l.org) : '') +
        (l.expires ? ' · licensed through ' + esc(l.expires) : '') +
        ' · extended replay/export windows enabled';
      btnReplay6.style.display = '';
      document.getElementById('btn-csv6').style.display = '';
    } else {
      pl.innerHTML = 'Replay and export window: ' + (l.free_window_minutes || 30) +
        ' minutes (free) · extended windows are free during beta — ' +
        '<a href="mailto:hello@byteclear.dev" style="color:#4da3ff">email hello@byteclear.dev</a>' +
        ' for a license key' +
        (l.error ? ' · ' + esc(l.error) : '');
    }
  } catch (e) {}
})();
async function tick() {
  if (frozen) return;
  try {
    const hdrs = {};
    if (curSensor) hdrs['Authorization'] = 'Bearer ' + curSensor.token;
    const r = await fetch((curSensor ? curSensor.url : '') +
                          '/api/events?since=' + since + '&limit=80', {cache:'no-store', headers: hdrs});
    if (!r.ok) throw new Error('http ' + r.status);
    const d = await r.json();
    since = d.latest_seq; latestSeq = d.latest_seq;
    stats.total = d.total;
    stats.chain = d.chain;
    stats.chainState = d.chain_state || null;
    window.__agents = d.agents || [];
    window.__treeAgents = d.tree_agents || d.agents || [];
    taskFlags = d.flags || [];
    tasks = d.tasks || [];
    if (autoTask && tasks.length && !selTask) {
      selTask = tasks[0].id;  // auto-focus the most recently active agent task
      applyFilter(); loadTaskHistory(selTask);
    }
    const agents = d.agents || [];
    document.getElementById('agents-count').textContent =
      (curSensor ? ' · ' + curSensor.name : '') +
      (agents.length ? ' (' + agents.length + ')' : '');
    renderTree(window.__treeAgents);
    renderTaskBar();
    renderFlags();
    renderPerms(agents);
    if (d.events.length) {
      lastEvtWall = Date.now();
      if (feed.querySelector('.empty')) feed.innerHTML = '';
      const wasTop = feed.scrollTop < 40;
      for (const e of d.events) {
        if (curSensor) e.line = '[' + curSensor.name + '] ' + e.line;
        pushRow(e);
      }
      while (rowsBuf.length > (selTask ? 600 : 200)) rowsBuf.shift();
      while (feed.children.length > (selTask ? 600 : 400)) feed.removeChild(feed.lastChild);
      if (wasTop) feed.scrollTop = 0;
    }
    setCapture(lastEvtWall && (Date.now() - lastEvtWall < 120000) ? 'live' : 'stale');
  } catch (e) { setCapture('stale'); if (curSensor) { sensorErr = 'offline'; renderSensors(); } }
  setTimeout(tick, 1000);
}
tick();

/* Sidebar collapse: give the timeline full width; state kept per session */
const splitEl = document.getElementById('split2');
document.getElementById('side-toggle').onclick = () => {
  const collapsed = splitEl.classList.toggle('collapsed');
  document.getElementById('side-toggle').innerHTML =
    collapsed ? '&#9654; Agents' : '&#9664; Collapse';
};

/* ---------- History replay (recordable) + ledger export ---------- */
let replaying = false;
document.getElementById('btn-view').addEventListener('click', () => {
  semanticMode = !semanticMode;
  const b = document.getElementById('btn-view');
  b.innerHTML = semanticMode ? '&#9673; Activity' : '&#9646; Raw events';
  b.style.borderColor = semanticMode ? 'var(--accent)' : '';
  b.style.color = semanticMode ? 'var(--accent)' : '';
  renderFeedFromBuf();
});
const btnReplay = document.getElementById('btn-replay');
const btnReplay6 = document.getElementById('btn-replay6');
const btnLive = document.getElementById('btn-live');
const replayStatus = document.getElementById('replay-status');
async function replayWindow(mins, label) {
  if (replaying) return;
  replayStatus.textContent = 'Loading history…';
  const hdrs = {};
  if (curSensor) hdrs['Authorization'] = 'Bearer ' + curSensor.token;
  let r;
  try {
    r = await fetch((curSensor ? curSensor.url : '') +
                    '/api/history?minutes=' + mins + '&limit=' + (mins > 30 ? 5000 : 600),
                    {cache:'no-store', headers: hdrs});
  } catch (e) {
    replayStatus.textContent = 'Replay failed: cannot reach ' +
      (curSensor ? esc(curSensor.name) : 'the local ledger') + ' — ' + esc(String(e.message || e));
    return;
  }
  if (r.status === 402) {
    const d = await r.json().catch(() => ({}));
    replayStatus.textContent = 'Windows beyond ' + (d.free_window_minutes || 30) +
      ' minutes are free during beta — email hello@byteclear.dev for a license key';
    return;
  }
  if (!r.ok) { replayStatus.textContent = 'Replay failed: HTTP ' + r.status; return; }
  const d = await r.json().catch(() => null);
  if (!d) { replayStatus.textContent = 'Replay failed: bad response'; return; }
  const evs = d.events || [];
  if (!evs.length) {
    replayStatus.textContent = 'No events in that window on ' +
      (curSensor ? esc(curSensor.name) : 'this machine');
    return;
  }
  replaying = true; window.__replay = true; frozen = true;
  btnReplay.style.display = 'none'; btnReplay6.style.display = 'none';
  btnLive.style.display = '';
  feed.innerHTML = ''; rowsBuf.length = 0;
  replayStatus.textContent = 'Replaying ' + evs.length + ' events (' + label + ') · ' +
    evs[0].ts.slice(11, 19) + ' → ' + evs[evs.length - 1].ts.slice(11, 19) + ' UTC';
  let i = 0;
  const step = () => {
    if (!replaying) return;
    const n = Math.min(i + (mins > 30 ? 40 : 8), evs.length);
    for (; i < n; i++) pushRow(evs[i]);
    while (rowsBuf.length > 200) rowsBuf.shift();
    while (feed.children.length > 400) feed.removeChild(feed.lastChild);
    if (feed.scrollTop < 40) feed.scrollTop = 0;
    if (i < evs.length) setTimeout(step, 120);
    else replayStatus.textContent += ' — done · press Record to capture the replay';
  };
  step();
}
btnReplay.addEventListener('click', () => replayWindow(30, 'last 30 min'));
btnReplay6.addEventListener('click', () => replayWindow(360, 'last 6 hours'));
btnLive.addEventListener('click', () => {
  replaying = false; window.__replay = false; frozen = false;
  btnLive.style.display = 'none'; btnReplay.style.display = '';
  if (licensed) btnReplay6.style.display = '';
  replayStatus.textContent = '';
  feed.innerHTML = '<div class="empty">Back to live…</div>';
  rowsBuf.length = 0; since = latestSeq;
});
document.getElementById('btn-csv').addEventListener('click',
  () => { window.location.href = '/api/export?format=csv&minutes=30'; });
document.getElementById('btn-json').addEventListener('click',
  () => { window.location.href = '/api/export?format=json&minutes=30'; });
document.getElementById('btn-csv6').addEventListener('click',
  () => { window.location.href = '/api/export?format=csv&minutes=360'; });

/* ---------- Recording: deterministic canvas stage -> local .webm (never uploaded) ---------- */
const cv = document.getElementById('stage');
const ctx = cv.getContext('2d');
const btn = document.getElementById('btn-rec');
const recStatus = document.getElementById('rec-status');
let recorder = null, recChunks = [], recStart = 0;

function fmtClock(ms) {
  const s = Math.floor(ms / 1000);
  return String(Math.floor(s / 60)).padStart(2, '0') + ':' + String(s % 60).padStart(2, '0');
}
function drawStage(recElapsed) {
  const W = cv.width, H = cv.height;
  ctx.fillStyle = pal().bg; ctx.fillRect(0, 0, W, H);
  ctx.strokeStyle = pal().line; ctx.lineWidth = 2;
  ctx.strokeRect(1, 1, W - 2, H - 2);
  // Header
  ctx.textBaseline = 'alphabetic';
  ctx.font = '700 40px "Segoe UI", Roboto, sans-serif';
  ctx.fillStyle = pal().text; ctx.fillText('Byte', 44, 78);
  ctx.fillStyle = pal().accent; ctx.fillText('Clear', 44 + ctx.measureText('Byte').width, 78);
  ctx.font = '400 26px "Segoe UI", Roboto, sans-serif';
  ctx.fillStyle = pal().text; ctx.fillText('· Live Activity', 44 + ctx.measureText('ByteClear').width + 14, 76);
  ctx.font = '600 15px "Segoe UI", Roboto, sans-serif';
  ctx.strokeStyle = pal().accent; ctx.fillStyle = pal().accent;
  ctx.strokeRect(640, 48, 220, 34);
  const stamp = 'PRIVATE BY DESIGN';
  ctx.fillText(stamp, 640 + (220 - ctx.measureText(stamp).width) / 2, 71);
  ctx.font = '400 15px "Segoe UI", Roboto, sans-serif';
  ctx.fillStyle = pal().dim;
  ctx.fillText('Raw evidence never leaves this machine · 100% verifiable', 900, 70);
  // Task-scoped summary (global machine totals are not meaningful to a user watching one agent)
  const kpis = [[stats.taskTitle || 'AGENT TASK', 'TASK', pal().text],
                [String(stats.outputs || 0), 'OUTPUTS', '#3fb950'],
                [String(stats.tools || 0), 'TOOL / CDP', pal().accent],
                [String(stats.boundary || 0), 'OUT OF SCOPE', '#f0b429'],
                [String(stats.unsafe || 0), 'UNSAFE', '#f85149']];
  const kw = (W - 88 - 48) / 5;
  kpis.forEach((k, i) => {
    const x = 44 + i * (kw + 12);
    ctx.fillStyle = pal().card; ctx.fillRect(x, 108, kw, 96);
    ctx.strokeStyle = pal().line; ctx.strokeRect(x, 108, kw, 96);
    ctx.font = '700 36px "Segoe UI", Roboto, sans-serif';
    ctx.fillStyle = k[2]; ctx.fillText(k[0], x + 16, 156);
    ctx.font = '600 13px "Segoe UI", Roboto, sans-serif';
    ctx.fillStyle = pal().muted; ctx.fillText(k[1], x + 16, 186);
  });
  // Active agents strip
  ctx.font = '600 14px "Segoe UI", Roboto, sans-serif';
  ctx.fillStyle = pal().muted;
  const agents = (window.__agents && window.__agents.length) ? window.__agents : [];
  ctx.fillText(agents.length ? 'ACTIVE AGENTS (' + agents.length + ')' : 'ACTIVE AGENTS: none detected', 44, 230);
  ctx.font = '700 17px "Segoe UI", Roboto, sans-serif';
  ctx.fillStyle = pal().accent;
  let ax = 250;
  for (const a of agents.slice(0, 3)) {
    const label = (a.name || a.exe.replace(/\\.exe$/i, '')) + ' (pid ' + a.pid + ')';
    if (ax + ctx.measureText(label).width > W - 60) break;
    ctx.fillText(label, ax, 230);
    ax += ctx.measureText(label).width + 24;
  }
  // Feed card
  ctx.fillStyle = pal().card; ctx.fillRect(44, 246, W - 88, H - 246 - 60);
  ctx.strokeStyle = pal().line; ctx.strokeRect(44, 246, W - 88, H - 246 - 60);
  const rows = rowsBuf.slice(-12);
  ctx.font = '400 17px ui-monospace, Consolas, monospace';
  rows.forEach((e, i) => {
    const y = 286 + i * 36;
    ctx.fillStyle = pal().dim; ctx.fillText(String(e.ts), 66, y);
    ctx.fillStyle = pal().accent; ctx.fillText(String(e.type), 262, y);
    ctx.fillStyle = pal().text; ctx.fillText(String(e.line).slice(0, 76), 470, y);
    ctx.fillStyle = pal().dim; ctx.fillText('#seq ' + e.seq, W - 160, y);
  });
  if (!rows.length) {
    ctx.fillStyle = pal().dim;
    ctx.font = '400 19px "Segoe UI", Roboto, sans-serif';
    ctx.fillText('Waiting for local agent activity…', 76, 320);
  }
  // Footer
  ctx.font = '400 14px "Segoe UI", Roboto, sans-serif';
  ctx.fillStyle = pal().dim;
  ctx.fillText('Deterministic rules · every line anchored to ledger #seq', 44, H - 28);
  // REC pill
  if (recorder && recorder.state === 'recording') {
    ctx.fillStyle = pal().rec;
    ctx.beginPath(); ctx.arc(W - 232, 62, 9, 0, Math.PI * 2); ctx.fill();
    ctx.font = '700 17px "Segoe UI", Roboto, sans-serif';
    ctx.fillStyle = pal().rec;
    ctx.fillText('REC ' + fmtClock(recElapsed), W - 214, 68);
  }
  // REPLAY pill
  if (window.__replay) {
    ctx.font = '700 15px "Segoe UI", Roboto, sans-serif';
    ctx.fillStyle = pal().replay;
    ctx.fillText('REPLAY', 640, 112);
  }
}
setInterval(() => { if (recNow()) drawStage(Date.now() - recStart); }, 1000 / 30);

function pickMime() {
  return ['video/webm;codecs=vp9', 'video/webm;codecs=vp8', 'video/webm']
    .find(m => window.MediaRecorder && MediaRecorder.isTypeSupported(m)) || '';
}
function startRec() {
  if (recorder && recorder.state === 'recording') return false;
  const mime = pickMime();
  if (!mime) { recStatus.textContent = 'MediaRecorder not supported in this browser'; return false; }
  const stream = cv.captureStream(30);
  recorder = new MediaRecorder(stream, { mimeType: mime, videoBitsPerSecond: 4000000 });
  recChunks = [];
  recorder.ondataavailable = e => { if (e.data.size) recChunks.push(e.data); };
  recorder.onstop = () => {
    const blob = new Blob(recChunks, { type: 'video/webm' });
    const name = 'byteclear-live-recording-' +
      new Date().toISOString().replace(/[:T]/g, '-').slice(0, 19) + '.webm';
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob); a.download = name; a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
    window.__lastRecording = { size: blob.size, name: name };
    recStatus.textContent = 'Saved ' + name + ' (' + (blob.size / 1024).toFixed(0) + ' KB, local only)';
    btn.classList.remove('recording');
    btn.innerHTML = '&#9679; Record';
    recorder = null;
    renderTaskBar(); renderTree(window.__treeAgents || window.__agents || []);
  };
  recorder.start(1000);
  recStart = Date.now();
  drawStage(0);
  btn.classList.add('recording');
  btn.innerHTML = '&#9632; Stop &amp; save';
  recStatus.textContent = '';
  renderTaskBar(); renderTree(window.__treeAgents || window.__agents || []);
  return true;
}
function stopRec() {
  if (recorder && recorder.state === 'recording') { recorder.stop(); return true; }
  return false;
}
btn.addEventListener('click', () => {
  if (recorder && recorder.state === 'recording') stopRec(); else startRec();
});
setInterval(() => {
  if (recorder && recorder.state === 'recording')
    btn.innerHTML = '&#9632; Stop &amp; save (' + fmtClock(Date.now() - recStart) + ')';
}, 500);
</script>
</body>
</html>"""


# ---- Local MCP server (streamable HTTP over JSON-RPC 2.0 at /mcp) ----
# Real tools over the live ledger: recent events, dual-mode flags, watchlist,
# license status, windowed CSV export. Loopback only; raw evidence stays local.

BOARD_HTML = BOARD_HTML.replace("__BCV__", CLIENT_VERSION)

def mcp_server_info():
    return {"name": "byteclear-local-ledger",
            "title": "ByteClear — local agent action ledger",
            "version": CLIENT_VERSION}

# Kept as an alias for external callers; always rebuilt from CLIENT_VERSION.
MCP_SERVER_INFO = mcp_server_info()

MCP_TOOLS = [
    {"name": "list_recent_events",
     "description": "Recent ledger events (process/clipboard/file/browser activity), newest first; deterministic semantic lines anchored to #seq with a warn flag for warning/secret events.",
     "inputSchema": {"type": "object",
                     "properties": {"limit": {"type": "integer", "description": "1-200, default 30"}},
                     "additionalProperties": False}},
    {"name": "get_flags",
     "description": "Dual-mode audit flags: SDK self-reports vs independently observed events (red=not observed, yellow=not reported).",
     "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}},
    {"name": "watchlist_add",
     "description": "Add an agent name to the live-board watchlist.",
     "inputSchema": {"type": "object", "properties": {"name": {"type": "string", "maxLength": 60}},
                     "required": ["name"], "additionalProperties": False}},
    {"name": "watchlist_remove",
     "description": "Remove an agent name from the live-board watchlist.",
     "inputSchema": {"type": "object", "properties": {"name": {"type": "string", "maxLength": 60}},
                     "required": ["name"], "additionalProperties": False}},
    {"name": "license_status",
     "description": "License state and replay/export window limits (free beta window = 30 minutes).",
     "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}},
    {"name": "export_window_csv",
     "description": "Export ledger events of the last N minutes as CSV text (free window = 30 minutes unless licensed).",
     "inputSchema": {"type": "object",
                     "properties": {"minutes": {"type": "integer", "description": "1-1440, default 30"}},
                     "additionalProperties": False}},
]


def mcp_call_tool(name, args):
    args = args if isinstance(args, dict) else {}
    if name == "list_recent_events":
        limit = min(200, max(1, int(args.get("limit") or 30)))
        con = bc_agent.open_ledger()
        try:
            rows = query_rows(con, minutes=None, limit=limit)
            return json.dumps({"events": render_rows(rows)}, ensure_ascii=False)
        finally:
            con.close()
    if name == "get_flags":
        con = bc_agent.open_ledger()
        try:
            return json.dumps({"flags": reconcile_flags(con)}, ensure_ascii=False)
        finally:
            con.close()
    if name == "watchlist_add":
        nm = str(args.get("name") or "").strip()[:60]
        wl = load_watchlist()
        if nm and nm not in wl:
            wl.append(nm)
            save_watchlist(wl)
        return json.dumps({"watchlist": wl}, ensure_ascii=False)
    if name == "watchlist_remove":
        nm = str(args.get("name") or "").strip()[:60]
        wl = load_watchlist()
        if nm in wl:
            wl.remove(nm)
            save_watchlist(wl)
        return json.dumps({"watchlist": wl}, ensure_ascii=False)
    if name == "license_status":
        st = license_state()
        st.update({"free_window_minutes": FREE_WINDOW_MIN,
                   "max_window_minutes": LICENSED_WINDOW_MIN})
        return json.dumps(st, ensure_ascii=False)
    if name == "export_window_csv":
        minutes = float(args.get("minutes") or FREE_WINDOW_MIN)
        if minutes > max_window_min():
            return json.dumps({"error": "windows beyond " + str(FREE_WINDOW_MIN) +
                               " minutes are free during beta — email " + LICENSE_CONTACT +
                               " for a license key"}, ensure_ascii=False)
        con = bc_agent.open_ledger()
        try:
            rows = con.execute(
                "SELECT seq, ts, type, subject, detail, hash, prev_hash FROM events "
                "WHERE ts >= ? ORDER BY seq LIMIT 5000",
                ((datetime.now(timezone.utc) - timedelta(minutes=minutes))
                 .isoformat(timespec="seconds"),),
            ).fetchall()
        finally:
            con.close()
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["seq", "ts", "type", "subject", "detail", "hash", "prev_hash"])
        for s, t, ty, su, dt, h, ph in rows:
            w.writerow([s, t, ty, su, dt, h, ph])
        return buf.getvalue()
    return json.dumps({"error": "unknown tool"}, ensure_ascii=False)


def mcp_handle(body):
    """Handle one JSON-RPC 2.0 MCP request dict; returns (status, payload_dict)."""
    id_ = body.get("id")
    method = str(body.get("method") or "")
    params = body.get("params") or {}
    if method == "initialize":
        proto = str(params.get("protocolVersion") or "")
        if proto not in ("2025-06-18", "2025-03-26", "2024-11-05"):
            proto = "2025-06-18"
        return 200, {"jsonrpc": "2.0", "id": id_, "result": {
            "protocolVersion": proto, "capabilities": {"tools": {}},
            "serverInfo": mcp_server_info()}}
    if method.startswith("notifications/"):
        return 202, {}
    if method == "ping":
        return 200, {"jsonrpc": "2.0", "id": id_, "result": {}}
    if method == "tools/list":
        return 200, {"jsonrpc": "2.0", "id": id_, "result": {"tools": MCP_TOOLS}}
    if method == "tools/call":
        name = str(params.get("name") or "")
        if name not in {t["name"] for t in MCP_TOOLS}:
            return 400, {"jsonrpc": "2.0", "id": id_, "error": {"code": -32602, "message": "Unknown tool: " + name}}
        text = mcp_call_tool(name, params.get("arguments"))
        return 200, {"jsonrpc": "2.0", "id": id_, "result": {
            "content": [{"type": "text", "text": text}], "isError": False}}
    return 400, {"jsonrpc": "2.0", "id": id_, "error": {"code": -32601, "message": "Method not found: " + method}}


class Handler(BaseHTTPRequestHandler):
    def _send(self, status, body, ctype, filename=None):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        # LAN sensor: the watcher board (127.0.0.1) reads token-gated data
        # cross-origin; token is a header, never cookies, so ACAO * is safe.
        if getattr(self.server, "exposed", False):
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type")
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def do_OPTIONS(self):
        self.send_response(204)
        if getattr(self.server, "exposed", False):
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _loopback(self):
        return self.client_address[0] in ("127.0.0.1", "::1")

    _LOOPBACK_NAMES = ("127.0.0.1", "localhost", "[::1]", "::1")

    def _host_ok(self):
        """Host header must name the loopback interface itself. Blocks DNS
        rebinding: a page on another domain that resolves to 127.0.0.1 still
        sends its own domain as Host."""
        host = (self.headers.get("Host") or "").strip().lower()
        if not host:
            return True  # non-browser HTTP/1.0 clients; browsers always send Host
        if host.startswith("["):
            name = host.split("]", 1)[0] + "]"
        else:
            name = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
        return name in self._LOOPBACK_NAMES

    def _origin_ok(self):
        """A page from another origin must not mutate local board state (CSRF).
        Browsers attach Origin / Sec-Fetch-Site to cross-site requests; curl,
        the MCP client and same-origin board JS keep working."""
        if self.command in ("GET", "HEAD", "OPTIONS"):
            return True
        sfs = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
        if sfs and sfs not in ("same-origin", "none"):
            return False
        origin = (self.headers.get("Origin") or "").strip().lower()
        if not origin:
            return True  # curl / MCP clients / native window same-origin
        if origin == "null":
            return False
        o = urlparse(origin)
        if o.scheme != "http" or o.hostname not in ("127.0.0.1", "localhost", "::1"):
            return False
        return (o.port or 80) == getattr(self.server, "server_port", DEFAULT_PORT)

    def _sensor_authed(self, u):
        """Non-loopback (LAN sensor) request authenticated? Token via
        Authorization: Bearer <token> or ?token=. Loopback callers are always
        trusted; when not exposed there is no token and remote access is off."""
        tok = getattr(self.server, "lan_token", "")
        if not tok:
            return False
        auth = self.headers.get("Authorization") or ""
        given = auth[7:].strip() if auth.startswith("Bearer ") else ""
        if not given:
            given = parse_qs(u.query).get("token", [""])[0]
        return bool(given) and given == tok

    def _gate(self, u):
        """Returns None when the request may proceed, else an error Response tuple.
        Remote (LAN sensor) callers: token required, read-only whitelist only."""
        if u.path == "/api/lan/challenge" or u.path == "/api/lan/pair":
            return None  # pre-auth by design: challenge issues a nonce, pair proves it
        if self._loopback():
            if not self._host_ok():
                return (403, '{"error":"bad Host header"}', "application/json")
            if not self._origin_ok():
                return (403, '{"error":"cross-origin request blocked"}', "application/json")
            return None
        if not self._sensor_authed(u):
            return (401, '{"error":"sensor token required"}', "application/json")
        if u.path not in ("/", "/api/events", "/api/meta", "/api/history", "/api/license"):
            return (403, '{"error":"sensor API is read-only"}', "application/json")
        return None

    def do_GET(self):
        u = urlparse(self.path)
        gate = self._gate(u)
        if gate:
            return self._send(gate[0], gate[1], gate[2])
        if u.path == "/":
            return self._send(200, BOARD_HTML, "text/html; charset=utf-8")
        if u.path == "/mcp":
            return self._send(200, json.dumps(
                {"server": mcp_server_info(), "transport": "streamable-http",
                 "endpoint": f"http://127.0.0.1:{getattr(self.server, 'server_port', DEFAULT_PORT)}/mcp",
                 "hint": "POST JSON-RPC 2.0: initialize, tools/list, tools/call. Loopback only."}),
                              "application/json; charset=utf-8")
        if u.path == "/api/events":
            q = parse_qs(u.query)
            try:
                since = max(0, int(q.get("since", ["0"])[0]))
                limit = min(200, max(1, int(q.get("limit", ["60"])[0])))
            except ValueError:
                return self._send(400, '{"error":"bad params"}', "application/json")
            return self._send(200, json.dumps(snapshot(since, limit), ensure_ascii=False),
                              "application/json; charset=utf-8")
        if u.path == "/api/lan/challenge":
            return self._send(200, json.dumps({
                "nonce": pair_challenge(), "id": sensor_id_for(self.server.lan_token or "")},
                ensure_ascii=False), "application/json; charset=utf-8")
        if u.path == "/api/lan/scan":
            if not self._loopback():
                return self._send(403, '{"error":"loopback only"}', "application/json")
            fresh = parse_qs(u.query).get("fresh", ["0"])[0] == "1"
            return self._send(200, json.dumps({"sensors": lan_scan(fresh)},
                                              ensure_ascii=False),
                              "application/json; charset=utf-8")
        if u.path == "/api/lan/share/status":
            if not self._loopback():
                return self._send(403, '{"error":"loopback only"}', "application/json")
            return self._send(200, json.dumps(share_status(), ensure_ascii=False),
                              "application/json; charset=utf-8")
        if u.path == "/api/meta":
            reg = [{"name": r["name"], "cat": r["cat"], "markers": list(r["markers"])}
                   for r in AGENT_REGISTRY]
            pending = None
            try:
                ppath = os.path.join(bc_agent.DATA_DIR, "update-pending.json")
                with open(ppath, encoding="utf-8") as f:
                    pending = json.load(f)
            except Exception:
                pass
            ustate = None
            try:
                upath = os.path.join(bc_agent.DATA_DIR, "update-state.json")
                with open(upath, encoding="utf-8") as f:
                    ustate = json.load(f)
            except Exception:
                pass
            return self._send(200, json.dumps({"registry": reg, "watchlist": load_watchlist(),
                                               "custom": load_custom_agents(),
                                               "exposed": bool(getattr(self.server, "exposed", False)),
                                               "client_version": CLIENT_VERSION,
                                               "update_pending": pending,
                                               "update_state": ustate},
                                              ensure_ascii=False),
                              "application/json; charset=utf-8")
        if u.path == "/api/history":
            q = parse_qs(u.query)
            try:
                minutes = float(q["minutes"][0]) if "minutes" in q else None
                limit = min(5000, max(1, int(q.get("limit", ["600"])[0])))
                seq_start = int(q["seq_start"][0]) if "seq_start" in q else None
                seq_end = int(q["seq_end"][0]) if "seq_end" in q else None
            except ValueError:
                return self._send(400, '{"error":"bad params"}', "application/json")
            if minutes is not None and minutes > max_window_min():
                return self._send(402, json.dumps(
                    {"error": "windows beyond " + str(FREE_WINDOW_MIN) +
                              " minutes are free during beta — email " + LICENSE_CONTACT +
                              " for a license key",
                     "free_window_minutes": FREE_WINDOW_MIN,
                     "contact": "mailto:" + LICENSE_CONTACT},
                    ensure_ascii=False), "application/json; charset=utf-8")
            con = bc_agent.open_ledger()
            try:
                rows = query_rows(con, minutes=minutes, seq_start=seq_start,
                                  seq_end=seq_end, limit=limit)
                tl = detect_tasks(con)
            finally:
                con.close()
            evs = render_rows(rows, tl)
            if "session" in q:
                sid = q["session"][0]
                evs = [e for e in evs if e.get("session") == sid]
            return self._send(200, json.dumps({"events": evs},
                                              ensure_ascii=False),
                              "application/json; charset=utf-8")
        if u.path == "/api/license":
            st = license_state()
            st.update({"free_window_minutes": FREE_WINDOW_MIN,
                       "max_window_minutes": LICENSED_WINDOW_MIN})
            return self._send(200, json.dumps(st, ensure_ascii=False),
                              "application/json; charset=utf-8")
        if u.path == "/api/export":
            q = parse_qs(u.query)
            fmt = q.get("format", ["csv"])[0].lower()
            try:
                minutes = float(q["minutes"][0]) if "minutes" in q else None
                limit = min(5000, max(1, int(q.get("limit", ["1000"])[0])))
            except ValueError:
                return self._send(400, "bad params", "text/plain; charset=utf-8")
            if minutes is not None and minutes > max_window_min():
                return self._send(402, json.dumps(
                    {"error": "export windows beyond " + str(FREE_WINDOW_MIN) +
                              " minutes are free during beta — email " + LICENSE_CONTACT +
                              " for a license key",
                     "free_window_minutes": FREE_WINDOW_MIN,
                     "contact": "mailto:" + LICENSE_CONTACT},
                    ensure_ascii=False), "application/json; charset=utf-8")
            con = bc_agent.open_ledger()
            try:
                rows = con.execute(
                    "SELECT seq, ts, type, subject, detail, hash, prev_hash FROM events "
                    "WHERE ts >= ? ORDER BY seq LIMIT ?",
                    ((datetime.now(timezone.utc) - timedelta(minutes=minutes or 60))
                     .isoformat(timespec="seconds"), limit),
                ).fetchall()
            finally:
                con.close()
            stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
            if fmt == "json":
                events = [{"seq": s, "ts": t, "type": ty, "subject": su,
                           "detail": json.loads(dt) if dt else {},
                           "hash": h, "prev_hash": ph}
                          for s, t, ty, su, dt, h, ph in rows]
                return self._send(200, json.dumps({"events": events}, ensure_ascii=False, indent=1),
                                  "application/json; charset=utf-8",
                                  filename=f"byteclear-export-{stamp}.json")
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(["seq", "ts", "type", "subject", "detail", "hash", "prev_hash"])
            for s, t, ty, su, dt, h, ph in rows:
                w.writerow([s, t, ty, su, dt, h, ph])
            return self._send(200, buf.getvalue(), "text/csv; charset=utf-8",
                              filename=f"byteclear-export-{stamp}.csv")
        return self._send(404, "not found", "text/plain; charset=utf-8")

    def do_POST(self):
        u = urlparse(self.path)
        gate = self._gate(u)
        if gate:
            return self._send(gate[0], gate[1], gate[2])
        if u.path == "/api/lan/pair":
            # Pre-auth pairing: prove knowledge of the pair code via HMAC over a
            # one-time nonce; the code itself never crosses the network.
            pair_code = getattr(self.server, "pair_code", "")
            if not pair_code:
                return self._send(403, '{"error":"pairing disabled"}',
                                  "application/json")
            try:
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
            except Exception:
                return self._send(400, '{"error":"bad body"}', "application/json")
            ok, err = pair_verify(pair_code, str(body.get("nonce") or ""),
                                  str(body.get("proof") or ""))
            if not ok:
                return self._send(403, json.dumps({"error": err}, ensure_ascii=False),
                                  "application/json")
            return self._send(200, json.dumps({
                "token": self.server.lan_token,
                "name": getattr(self.server, "share_name", "") or socket.gethostname(),
            }, ensure_ascii=False), "application/json; charset=utf-8")
        if not self._loopback():
            return self._send(403, '{"error":"sensor API is read-only"}', "application/json")
        if u.path == "/api/lan/share/start":
            try:
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
            except Exception:
                body = {}
            return self._send(200, json.dumps(share_start(str(body.get("name") or "")),
                                              ensure_ascii=False),
                              "application/json; charset=utf-8")
        if u.path == "/api/lan/share/stop":
            return self._send(200, json.dumps(share_stop(), ensure_ascii=False),
                              "application/json; charset=utf-8")
        if u.path == "/mcp":
            try:
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
            except Exception:
                return self._send(400, '{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}}',
                                  "application/json")
            status, payload = mcp_handle(body if isinstance(body, dict) else {})
            return self._send(status, json.dumps(payload, ensure_ascii=False),
                              "application/json; charset=utf-8")
        if u.path == "/api/watchlist":
            try:
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
            except Exception:
                return self._send(400, '{"error":"bad body"}', "application/json")
            wl = load_watchlist()
            add, remove = body.get("add"), body.get("remove")
            if isinstance(add, str) and 0 < len(add) <= 60 and add not in wl:
                wl.append(add)
            if isinstance(remove, str) and remove in wl:
                wl.remove(remove)
            if body.get("clear"):
                wl = []
            save_watchlist(wl)
            return self._send(200, json.dumps({"watchlist": wl}, ensure_ascii=False),
                              "application/json; charset=utf-8")
        if u.path == "/api/custom-agents":
            try:
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
            except Exception:
                return self._send(400, '{"error":"bad body"}', "application/json")
            rules = load_custom_agents()
            add = body.get("add")
            if isinstance(add, dict):
                name = str(add.get("name") or "").strip()
                marker = str(add.get("marker") or "").strip().lower()
                if (name and marker and len(name) <= 60 and len(marker) <= 80
                        and not any(r.get("marker") == marker for r in rules)):
                    rules.append({"name": name, "marker": marker})
            rem = body.get("remove")
            if isinstance(rem, str):
                rules = [r for r in rules if r.get("name") != rem]
            if body.get("clear"):
                rules = []
            save_custom_agents(rules)
            return self._send(200, json.dumps({"custom": rules}, ensure_ascii=False),
                              "application/json; charset=utf-8")
        if u.path == "/api/license":
            try:
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
            except Exception:
                return self._send(400, '{"error":"bad body"}', "application/json")
            key = str(body.get("key") or "").strip()
            if not (8 <= len(key) <= 80):
                return self._send(400, json.dumps({"error": "invalid license key"},
                                                  ensure_ascii=False),
                                  "application/json; charset=utf-8")
            st = save_license_key(key)
            return self._send(200, json.dumps(st, ensure_ascii=False),
                              "application/json; charset=utf-8")
        return self._send(404, "not found", "text/plain; charset=utf-8")

    def log_message(self, fmt, *args):
        pass


class LocalServer(ThreadingHTTPServer):
    daemon_threads = True
    # NOTE: must stay False on Windows — SO_REUSEADDR would allow double-binding a port
    # another process already holds, silently serving alongside (or behind) it.
    allow_reuse_address = False


def start(port=DEFAULT_PORT, expose=False, token="", pair_code="", name=""):
    """Bind the loopback board, walking to the next ports if one is occupied
    (other local dev servers may already use the default port).

    expose=True binds 0.0.0.0 for LAN sensor access: non-loopback callers must
    present the sensor token and get read-only /api/* views only; the raw ledger
    stays on this machine. token access is granted via pair-code authorization:
    the sensor announces itself on UDP DISCOVERY_PORT (no secrets) and a viewer
    proves knowledge of pair_code through HMAC over a server-issued nonce."""
    srv = None
    actual = port
    bind = "0.0.0.0" if expose else "127.0.0.1"
    for p in range(port, port + 20):
        try:
            srv = LocalServer((bind, p), Handler)
            actual = p
            break
        except OSError:
            continue
    if srv is None:
        raise OSError(f"no free port in {port}..{port + 19}")
    srv.lan_token = token if expose else ""
    srv.exposed = bool(expose)
    srv.pair_code = pair_code if expose else ""
    srv.share_name = name if expose else ""
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    if expose:
        print(f"[sensor] LAN exposure ON at {bind}:{actual} — read-only API, token required; "
              f"raw evidence stays on this machine", flush=True)
        srv._disco_stop = threading.Event()
        threading.Thread(target=_discovery_responder, args=(srv, srv._disco_stop),
                         daemon=True).start()
    else:
        print(f"[live] Local live activity board: http://127.0.0.1:{actual} (loopback only; raw evidence never leaves this machine)", flush=True)
    return srv


def _geo_path():
    base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    return os.path.join(base, "ByteClear", "window.json")


def load_window_geo():
    """Remembered window geometry from the last session (best effort)."""
    try:
        with open(_geo_path(), "r", encoding="utf-8") as f:
            g = json.load(f)
        if all(isinstance(g.get(k), int) for k in ("width", "height")) and g["width"] >= 500:
            return g
    except Exception:
        pass
    return {}


def save_window_geo(g):
    try:
        os.makedirs(os.path.dirname(_geo_path()), exist_ok=True)
        with open(_geo_path(), "w", encoding="utf-8") as f:
            json.dump(g, f)
    except Exception:
        pass


def present(srv, port_hint=DEFAULT_PORT):
    """Open the user-facing client for the board: a native window (pywebview /
    Edge WebView2) when available, otherwise the default browser.

    Restores the last window position and size, and saves them when the
    window closes. Must be called on the MAIN thread (pywebview requirement);
    blocks while the native window is open. Returns (url, native)."""
    actual = getattr(srv, "server_port", port_hint)
    url = f"http://127.0.0.1:{actual}"
    try:
        import webview  # pywebview → native Edge WebView2 window
    except Exception:
        import webbrowser
        webbrowser.open(url)
        return url, False
    geo = load_window_geo()
    win = webview.create_window(
        "ByteClear · Live Activity v" + CLIENT_VERSION, url,
        x=geo.get("x"), y=geo.get("y"),
        width=geo.get("width", 1320), height=geo.get("height", 900),
        maximized=bool(geo.get("maximized")),
        min_size=(900, 620))

    def _read():
        return int(win.x), int(win.y), int(win.width), int(win.height)

    def _is_max(rect):
        # maximized windows span (nearly) the full screen bounds
        try:
            _x, _y, gw, gh = rect
            for s in webview.screens:
                if gw >= s.width - 24 and gh >= s.height - 48:
                    return True
        except Exception:
            pass
        return False

    stop = threading.Event()
    last_normal = {}

    def _poll():
        # EdgeChromium on Windows never emits moved/resized events, so track
        # the last non-maximized geometry continuously; closing saves it.
        while not stop.wait(1.5):
            try:
                r = _read()
                if not _is_max(r):
                    last_normal.update(x=r[0], y=r[1], width=r[2], height=r[3])
            except Exception:
                pass

    def _closing(*_):
        try:
            r = _read()
            mx = _is_max(r)
            g = dict(last_normal) if (mx and last_normal) else {
                "x": r[0], "y": r[1], "width": r[2], "height": r[3]}
            g["maximized"] = mx
            save_window_geo(g)
        except Exception:
            pass
        finally:
            stop.set()

    win.events.closing += _closing
    threading.Thread(target=_poll, daemon=True).start()
    webview.start()
    stop.set()
    return url, True


def main():
    ap = argparse.ArgumentParser(description="ByteClear local live activity board")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    args = ap.parse_args()
    srv = start(args.port)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        srv.shutdown()


if __name__ == "__main__":
    main()
