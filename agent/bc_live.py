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
import io
import json
import os
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import bc_agent

DEFAULT_PORT = 8765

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
        c = clean(t)
        if ok(c):
            return c[:28]
    return None


def detect_agents(con, scan=4000, watchlist=None, custom=None):
    """Return currently-running agent-like processes derived from process start/stop events.

    Ledger formats: process.start -> subject = exe name, detail.pid = pid;
                    process.stop  -> subject = "pid=<pid> <name>".
    User-declared custom rules (marker keyword -> display name) match first, so any
    third-party agent can be labeled without vendor cooperation; the built-in
    registry runs next; processes matching neither are not listed.
    Agents are sorted by their most recent ledger activity (live work first); tasks
    sharing a display name get a distinguishing tag from their command line.
    """
    if custom is None:
        custom = load_custom_agents()
    rows = con.execute(
        "SELECT seq, ts, type, subject, detail FROM "
        "(SELECT * FROM events ORDER BY seq DESC LIMIT ?) ORDER BY seq ASC",
        (scan,),
    ).fetchall()
    running = {}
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
            running[pid] = {"pid": pid, "exe": exe, "cmdline": cmdline[:600],
                            "started": ts[:19].replace("T", " "),
                            "name": reg["name"], "cat": reg["cat"]}
        elif typ == "process.stop":
            running.pop(pid, None)
    for a in running.values():
        last = last_seen.get(a["pid"])
        a["last"] = (last or a["started"])[:19].replace("T", " ")
    agents = sorted(running.values(),
                    key=lambda a: (a["last"], a["started"]), reverse=True)[:8]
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
                "密码", "口令", "密钥", "私钥")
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


def _drive_tag(path):
    p = str(path or "")
    if len(p) > 1 and p[1] == ":":
        return "系统盘 " + p[0].upper() + ":" if p[0].upper() == "C" else p[0].upper() + " 盘"
    if p.startswith("\\\\"):
        return "网络共享"
    return ""


def interpret(typ, subject, d, task_tag=None):
    """Return (kind, label, human_text, important) for a raw ledger event."""
    subject = str(subject or "")
    d = d or {}
    blob = (subject + " " + str(d.get("cmdline", "")) + " " + str(d.get("path", "")) + " " +
            str(d.get("preview", ""))).lower()
    has_secret = any(w in blob for w in SECRET_WORDS)

    if typ == "process.stop":
        return "noise", "进程", "进程结束：" + subject, False

    if typ == "file.change":
        raw_act = str(d.get("action", "变更"))
        act = {"created": "新建", "modified": "修改", "deleted": "删除",
               "renamed": "重命名", "rename target": "重命名", "删除": "删除",
               "创建": "新建", "修改": "修改"}.get(raw_act, raw_act)
        path = str(d.get("path") or subject)
        drive = _drive_tag(path)
        is_doc = path.lower().endswith(DOC_EXTS)
        target = "文档" if is_doc else "文件"
        where = _short_path(path) + (f"（{drive}）" if drive else "")
        kind = "doc" if is_doc else ("sysfile" if drive.startswith("系统盘") else "file")
        label = "文档" if is_doc else ("系统盘" if drive.startswith("系统盘") else "文件")
        return kind, label, f"{act}了{target}：{where}", True

    if typ == "clipboard.write":
        preview = str(d.get("preview") or "").strip()
        chars = d.get("chars", "?")
        if has_secret:
            return "secret", "凭据", (f"⚠ 剪贴板出现疑似密码/密钥文本（{chars} 字，仅本地记录哈希，"
                                     f"未上传）：{preview[:40]}"), True
        snip = (preview[:60] + ("…" if len(preview) > 60 else "")) if preview else "（内容未读取）"
        return "clipboard", "剪贴板", f"复制了文本（{chars} 字）：{snip}", True

    if typ == "browser.navigate":
        url = subject
        low = url.lower()
        if any(h in low for h in MAIL_HOSTS):
            return "mail", "邮件", "打开了邮箱网页：" + url[:100], True
        if any(w in low for w in CLOUD_AUTH_WORDS):
            return "cloud", "云端授权", "云端登录/授权：" + url[:100], True
        if has_secret:
            return "secret", "凭据", "⚠ 网页地址含凭据关键词：" + url[:100], True
        return "browser", "网页", "访问了网页：" + url[:100], True

    if typ == "browser.request":
        url = subject
        low = url.lower()
        if any(w in low for w in ("upload", "post", "submit", "/api/", "send")):
            return "upload", "外发", "向外部发送数据：" + url[:100], True
        if any(h in low for h in MAIL_HOSTS):
            return "mail", "邮件", "邮箱网页通信：" + url[:100], True
        return "browser", "网络", "发出了网络请求：" + url[:100], False

    if typ == "sdk.self_report":
        claimed = d.get("claimed", "")
        return "process", "自述", f"Agent 自述：{claimed}（{subject}）", True

    if typ == "reconcile.result":
        flags = d.get("flags") or []
        return ("secret", "偏离", f"对账发现 {len(flags)} 项声明与实测偏离", True) if flags else \
               ("process", "对账", "对账完成：声明与实测一致", True)

    if typ == "process.start":
        exe = subject[4:].strip() if subject.startswith("pid=") else subject.strip()
        low = exe.lower()
        cmd = str(d.get("cmdline", ""))
        if low in NOISE_EXES or low[:-4] in NOISE_EXES:
            return "noise", "系统进程", "系统进程启动：" + exe, False
        if low in GENERIC_HELPERS or low[:-4] in GENERIC_HELPERS:
            tag = task_tag or _task_tag(cmd)
            if tag:
                if low.startswith("curl") or low.startswith("wget"):
                    return "upload", "外发", f"任务 {tag} 调用网络工具：{exe}", True
                return "process", "任务", f"任务 {tag} 执行：{exe}", True
            return "noise", "辅助进程", f"辅助进程：{exe}", False
        if any(w in low for w in ("outlook", "thunderbird", "foxmail", "mail")):
            return "mail", "邮件", "打开了邮件客户端：" + exe, True
        if any(w in low for w in ("credential", "keychain", "vault")):
            return "secret", "凭据", "访问了系统凭据管理器：" + exe, True
        if has_secret:
            return "secret", "凭据", "⚠ 启动命令含密码/密钥关键词：" + exe + " · " + cmd[:80], True
        if any(w in cmd.lower() for w in ("curl ", "invoke-restmethod", "wget ", "--upload", "upload/")):
            return "upload", "外发", "发起外部数据传输：" + exe + " · " + cmd[:80], True
        if any(h in low for h in AGENT_EXE_HINTS):
            return "process", "Agent", "启动了 Agent：" + exe + f"（pid {d.get('pid', '?')}）", True
        if task_tag:
            return "process", "任务", f"任务 {task_tag} 执行：{exe}", True
        return "noise", "进程", "普通进程启动：" + exe, False

    return "process", "事件", f"{typ}：{subject}", False


def render_rows(rows):
    """Turn ledger rows (seq, ts, type, subject, detail) into API event dicts.

    Short-lived child processes often have an empty cmdline (they exit before WMI can
    be queried), so task identity is inherited from the nearest ancestor with a cmdline;
    repeated <task, exe> starts within 4s are collapsed into one readable activity line.
    """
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

    events = []
    last_shown = {}
    for seq, ts, typ, subject, d in parsed:
        rule = bc_agent.RULES.get(typ)
        line = rule(subject, d) if rule else f"{typ}: {subject}"
        tag = inherited_tag(d.get("pid")) if typ == "process.start" else None
        kind, label, act, important = interpret(typ, subject, d, task_tag=tag)
        if important and typ == "process.start" and tag:
            try:
                epoch = datetime.fromisoformat(ts).timestamp()
            except Exception:
                epoch = 0
            key = (tag, subject)
            if epoch - last_shown.get(key, -999) < 4.0:
                important = False  # collapse the burst of subprocesses of one task
            else:
                last_shown[key] = epoch
        events.append({"seq": seq, "ts": ts[:19].replace("T", " "),
                       "type": typ, "subject": subject, "line": line,
                       "kind": kind, "label": label, "act": act,
                       "important": important})
    return events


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
    The production reconciliation engine (closed source) does deeper matching."""
    rows = con.execute(
        "SELECT type, subject FROM "
        "(SELECT * FROM events ORDER BY seq DESC LIMIT ?)",
        (scan,),
    ).fetchall()
    reported, observed = [], []
    for typ, subject in rows:
        if typ == "sdk.self_report" and subject.startswith("http"):
            reported.append(subject)
        elif typ == "browser.navigate":
            observed.append(subject)
    flags = []
    base = lambda s: s.split("?")[0].rstrip("/")
    obs_set = {base(o) for o in observed}
    rep_set = {base(r) for r in reported}
    seen = set()
    for r in reported:
        if base(r) not in obs_set and base(r) not in seen:
            seen.add(base(r))
            flags.append({"kind": "self-report-not-observed", "subject": r, "severity": "red"})
    for o in observed:
        if base(o) not in rep_set and base(o) not in seen:
            seen.add(base(o))
            flags.append({"kind": "observed-not-reported", "subject": o, "severity": "yellow"})
    return flags[:12]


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
        return {"latest_seq": max_seq, "total": total, "by_type": by_type,
                "chain": "OK" if ok else msg, "events": render_rows(rows),
                "agents": detect_agents(con, watchlist=wl), "watchlist": wl,
                "flags": reconcile_flags(con)}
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
          --rowline:#1c273b; --card2:#1c2a44; --amber:#f0b429; --green:#3fb950; }
  html[data-theme="light"] { color-scheme: light; --bg:#f5f7fb; --card:#ffffff;
          --line:#d9e1ee; --accent:#1f6fd6; --text:#1a2433; --muted:#5a6a82;
          --dim:#8a97ab; --rowline:#e9eef6; --card2:#eef3fa; --amber:#b7791f; --green:#1a7f37; }
  * { box-sizing:border-box; }
  body { margin:0; font:16px/1.5 -apple-system,"Segoe UI",Roboto,"PingFang SC","Microsoft YaHei",sans-serif;
         background:var(--bg); color:var(--text); }
  main { max-width:1200px; margin:0 auto; padding:10px 18px 20px; }
  header { display:flex; flex-wrap:wrap; align-items:center; gap:10px;
           border-bottom:1px solid var(--line); padding-bottom:8px; }
  h1 { font-size:1.22rem; margin:0; letter-spacing:.3px; }
  h1 span { color:var(--accent); }
  .badge { font-size:.7rem; color:var(--accent); border:1px solid var(--accent);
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
  .kpis { display:flex; gap:8px; margin:10px 0 12px; }
  .kpi { flex:1; min-width:0; background:var(--card); border:1px solid var(--line);
         border-radius:8px; padding:6px 12px; display:flex; align-items:baseline; gap:8px; }
  .kpi .v { font-size:1.15rem; font-weight:700; color:var(--accent); white-space:nowrap; }
  .kpi .k { color:var(--muted); font-size:.7rem; letter-spacing:.06em; text-transform:uppercase;
            white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
  .agents-label { color:var(--muted); font-size:.78rem; letter-spacing:.1em; text-transform:uppercase; margin:0 0 8px; }
  .split2 { display:grid; grid-template-columns:360px minmax(0,1fr); gap:18px; align-items:start; }
  #side { position:sticky; top:8px; max-height:calc(100vh - 110px); overflow:auto;
          padding-right:2px; scrollbar-gutter:stable; }
  .split2.collapsed { grid-template-columns:minmax(0,1fr); }
  .split2.collapsed #side { display:none; }
  #side-toggle { font-size:.78rem; }
  .agents { display:grid; grid-template-columns:minmax(0,1fr); gap:8px; margin:0 0 14px; }
  .acard { background:var(--card); border:1px solid var(--line); border-radius:10px;
           padding:10px 14px; min-width:0; max-width:100%; overflow:hidden; }
  .acard.live { border-left:3px solid var(--green); }
  .acard .livedot { display:inline-block; width:8px; height:8px; border-radius:50%;
                    background:var(--green); box-shadow:0 0 6px var(--green);
                    flex:0 0 auto; }
  .acard:hover { border-color:var(--muted); }
  .acard .nm { display:flex; flex-wrap:wrap; align-items:center; gap:4px 6px;
               font-weight:700; font-size:1.02rem; min-width:0; }
  .acard.live .nm { color:var(--accent); }
  .acard .netrow { display:flex; flex-wrap:wrap; align-items:center; gap:4px; margin-top:5px; }
  .acard .meta { color:var(--dim); font-size:.78rem; font-family:ui-monospace,Consolas,monospace;
                 margin-top:4px; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
  .acard .cmd { color:var(--muted); font-size:.76rem; margin-top:3px; min-width:0;
                overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
  .acard .certmark { color:var(--green); background:rgba(63,185,80,.14); font-size:.66rem;
                     border:1px solid rgba(63,185,80,.5);
                     border-radius:999px; padding:1px 8px; letter-spacing:.06em;
                     cursor:default; white-space:nowrap; }
  .acard .certmark.off { color:var(--amber); background:rgba(240,180,41,.1);
                         border:1px dashed rgba(240,180,41,.55); }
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
  .acard.sel { background:var(--card2); border-color:var(--accent); cursor:pointer; }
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
  .row .tag.k-noise { color:var(--dim); }
  #btn-view { border-color:var(--accent); color:var(--accent); }
  .row .msg { flex:1; }
  .row .seq { color:var(--dim); font-family:ui-monospace,Consolas,monospace; font-size:.8rem; white-space:nowrap; }
  .empty { color:var(--dim); text-align:center; padding:48px 20px; }
  #overlay { position:fixed; inset:0; display:none; align-items:center; justify-content:center;
             background:rgba(4,8,14,.62); z-index:50; }
  #overlay.open { display:flex; }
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
  @media (max-width:760px) { .kpis { grid-template-columns:repeat(2,minmax(0,1fr)); }
    .row .tag { min-width:0; } .hint { margin-left:0; }
    .split2 { grid-template-columns:1fr; } #side { position:static; max-height:none; } }
</style>
</head>
<body>
<main>
  <header>
    <h1>Byte<span>Clear</span> · Live Activity</h1>
    <span class="badge">LOCAL ONLY · 127.0.0.1</span>
    <span id="capture-state" title="LIVE: new events are being written to the local ledger. STALE: no new events for over 2 minutes while the board is open - the capture loop may have stopped; restart the client.">&#9679; CAPTURE</span>
    <button id="btn-theme" class="btn" title="Switch light / dark">&#9788; Light</button>
    <button id="btn-rec" title="Record the live view to a local .webm video (stays on this machine)">&#9679; Record</button>
    <span id="rec-status"></span>
    <span class="hint" id="header-hint" title="Raw evidence never leaves this machine · 100% verifiable">Raw evidence never leaves this machine · 100% verifiable</span>
  </header>
  <div class="kpis">
    <div class="kpi"><div class="v" id="k-total">0</div><div class="k">Events</div></div>
    <div class="kpi"><div class="v" id="k-proc">0</div><div class="k">Process starts</div></div>
    <div class="kpi"><div class="v" id="k-clip">0</div><div class="k">Clipboard writes</div></div>
    <div class="kpi"><div class="v" id="k-chain">OK</div><div class="k">SHA-256 chain</div></div>
  </div>
  <p class="agents-label" id="flags-label" style="display:none">Dual-mode flags</p>
  <div class="flagbar" id="flags"></div>
  <div class="split2" id="split2">
  <aside id="side">
  <p class="agents-label" id="agents-label" title="ByteClear records ALL agent processes on this machine — capture is global, not per-card. Sorted by most recent activity (green dot = working right now). Tasks with the same name get a distinguishing tag. Click any card to focus the timeline on it." style="display:flex;align-items:center;gap:10px">Active agents
    <span id="agents-count" style="font-weight:400"></span>
    <button class="btn" id="side-toggle" title="Collapse the agent sidebar to give the timeline full width">&#9664; Collapse</button></p>
  <div class="toolbar">
    <div class="searchbox">
      <input id="q" type="search" placeholder="Search registered agents (name or category)…" autocomplete="off">
      <div class="sugg" id="sugg"></div>
    </div>
    <div class="chips" id="watch"></div>
    <button class="btn" id="btn-sensor" title="Add a monitoring source: this machine, a LAN machine, or a cloud LLM">+ Add source</button>
    <button class="btn" id="btn-custom" title="Watch any third-party agent: declare a process-name keyword and it gets its own card. No SDK or vendor cooperation needed.">+ Custom agent</button>
    <div class="chips" id="sensors"></div>
    <div class="chips" id="customs"></div>
    <span class="hint" id="sensor-hint"></span>
  </div>
  <div class="agents" id="agents"><div class="empty" style="padding:14px 4px">No agent processes detected</div></div>
  <p class="agents-label" id="perms-label" style="display:none">Declared permissions (certified)</p>
  <div id="perms"></div>
  </aside>
  <section id="maincol">
  <div class="replaybar">
    <button class="btn" id="btn-view" title="Toggle human-readable activity vs raw ledger events">&#9673; 活动解读</button>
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
  <footer>Deterministic rules · every line anchored to ledger #seq · recording stays on this machine · <a href="https://byteclear.dev" style="color:#4da3ff">byteclear.dev</a> · <a href="/api/events" style="color:#4da3ff">/api/events</a></footer>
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
      <p>For Ollama / vLLM or any agent stack on a second box: run ByteClear in sensor mode
      on that machine, then connect here. Read-only and token-gated; that machine's raw
      ledger stays on that machine.</p>
      <pre>byteclear.exe sensor --token choose-a-long-secret</pre>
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
<script>
let since = 0, frozen = false, latestSeq = 0;
let lastEvtWall = 0;   // wall clock of last incoming event - drives the CAPTURE watchdog badge
function setCapture(state) {
  const el = document.getElementById('capture-state');
  if (!el) return;
  if (state === 'live') { el.innerHTML = '&#9679; CAPTURE · LIVE'; el.className = 'capture-ok';
    el.title = 'New events are being written to the local ledger.'; }
  else { el.innerHTML = '&#9679; CAPTURE · STALE'; el.className = 'capture-stale';
    el.title = 'No new events for over 2 minutes while the board is open - the capture loop may have stopped. Restart the client (double-click byteclear.exe). If it persists, report to hello@byteclear.dev.'; }
}
const feed = document.getElementById('feed');
const rowsBuf = [];
const stats = { total: 0, proc: 0, clip: 0, chain: 'OK' };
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
let registry = [], watchlist = [], selAgent = null, licensed = false, semanticMode = true;
function pushRow(e) {
  rowsBuf.push(e);
  const row = document.createElement('div'); row.className = 'row';
  row.dataset.subj = ((e.subject || '') + ' ' + (e.line || '') + ' ' + (e.act || '')).toLowerCase();
  row.dataset.important = e.important === false ? '0' : '1';
  row.innerHTML = '<span class="ts">' + esc(e.ts) + '</span>' +
                  '<span class="tag' + (semanticMode ? ' k-' + esc(e.kind || 'process') : '') + '">' +
                    esc(semanticMode ? (e.label || e.type) : e.type) + '</span>' +
                  '<span class="msg">' + esc(semanticMode && e.act ? e.act : e.line) + '</span>' +
                  '<span class="seq">#seq ' + e.seq + '</span>';
  row.title = semanticMode && e.act ? ('原始账本：' + e.line) : (e.act || '');
  feed.appendChild(row);
  applyRowVisibility(row);
  return row;
}
function applyRowVisibility(row) {
  const t = selAgent ? selAgent.toLowerCase() : null;
  const hidden = (semanticMode && row.dataset.important === '0') ||
                 (!!t && !row.dataset.subj.includes(t));
  row.classList.toggle('hide', hidden);
}
function renderFeedFromBuf() {
  feed.innerHTML = '';
  for (const e of rowsBuf) pushRow(e);
}
function applyFilter() {
  for (const row of feed.querySelectorAll('.row')) applyRowVisibility(row);
  const fb = document.getElementById('focus-banner');
  if (selAgent) {
    fb.style.display = 'block';
    fb.innerHTML = '&#9654; Focused on <b>' + esc(selAgent) + '</b> &mdash; the timeline shows only this agent. Click its card again to see ALL agents.';
  } else fb.style.display = 'none';
}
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
  const remote = !!s;
  btnReplay.style.display = remote ? 'none' : '';
  document.getElementById('btn-csv').style.display = remote ? 'none' : '';
  document.getElementById('btn-json').style.display = remote ? 'none' : '';
  btnReplay6.style.display = 'none';
  document.getElementById('sensor-hint').textContent = remote
    ? 'Read-only view pulled from the sensor — its raw ledger stays on that machine' : '';
  renderSensors();
}
function openAdd() { document.getElementById('overlay').classList.add('open'); }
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
renderSensors();

(async () => {
  try {
    const d = await (await fetch('/api/meta', {cache:'no-store'})).json();
    registry = d.registry || []; watchlist = d.watchlist || [];
    renderWatch();
    customs = d.custom || []; renderCustoms();
    if (d.exposed) document.querySelector('.badge').textContent = 'LAN SENSOR · 0.0.0.0';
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
    stats.proc = d.by_type['process.start'] || 0;
    stats.clip = d.by_type['clipboard.write'] || 0;
    stats.chain = d.chain;
    window.__agents = d.agents || [];
    const flags = d.flags || [];
    const flagBox = document.getElementById('flags');
    document.getElementById('flags-label').style.display = flags.length ? '' : 'none';
    flagBox.innerHTML = flags.map(f =>
      '<span class="flag ' + esc(f.severity) + '">' +
      (f.severity === 'red' ? '&#128681; self-report not observed' : '&#9888; observed not reported') +
      '<span class="subj" title="' + esc(f.subject) + '">' + esc(f.subject) + '</span></span>').join('');
    document.getElementById('k-total').textContent = d.total;
    document.getElementById('k-proc').textContent = stats.proc;
    document.getElementById('k-clip').textContent = stats.clip;
    document.getElementById('k-chain').textContent = d.chain;
    const agents = d.agents || [];
    const box = document.getElementById('agents');
    document.getElementById('agents-count').textContent =
      (curSensor ? ' · ' + curSensor.name : '') +
      (agents.length ? ' (' + agents.length + ')' : '');
    box.innerHTML = agents.length ? '' : '<div class="empty" style="padding:14px 4px">No agent processes detected</div>';
    agents.forEach((a, i) => {
      const card = document.createElement('div');
      const active = selAgent && a.exe === selAgent;
      card.className = 'acard' + (i === 0 ? ' live' : '') + (active ? ' sel' : '');
      card.style.cursor = 'pointer';
      card.title = 'ByteClear records ALL agents on this machine (global capture). Click to focus the timeline on this one; click again to show all.';
      card.onclick = () => { selAgent = active ? null : a.exe; applyFilter(); };
      const nm = a.name || a.exe.replace(/\\.exe$/i, '');
      const certTip = 'Certified by ByteClear: behavior declarations + signed receipts continuously reconciled with independent observation (byteclear.dev/certified)';
      const offTip = 'No ByteClear certification on file: declared permissions are not reconciled against observed behavior. Agents can self-certify free during beta (byteclear.dev/certified).';
      card.innerHTML = '<div class="nm">' + (i === 0 ? '<span class="livedot" title="Most recently active agent"></span>' : '') + esc(nm) +
        (isCertified(a) ? ' <span class="certmark" title="' + certTip + '">&#10003; CERTIFIED</span>'
                        : ' <span class="certmark off" title="' + offTip + '">&#9675; UNCERTIFIED</span>') +
        (a.cat ? ' <span class="cat">' + esc(a.cat) + '</span>' : '') + '</div>' +
        '<div class="netrow">' + netBadges(a) + '</div>' +
        '<div class="meta">pid ' + esc(a.pid) + ' · started ' + esc(a.started.slice(11)) +
        (a.last && a.last !== a.started ? ' · act ' + esc(a.last.slice(11)) : '') + '</div>' +
        '<div class="cmd" title="' + esc(a.cmdline) + '">' + esc(a.cmdline) + '</div>';
      box.appendChild(card);
    });
    renderPerms(agents);
    if (d.events.length) {
      lastEvtWall = Date.now();
      if (feed.querySelector('.empty')) feed.innerHTML = '';
      for (const e of d.events) {
        if (curSensor) e.line = '[' + curSensor.name + '] ' + e.line;
        const row = pushRow(e);
      }
      while (rowsBuf.length > 200) rowsBuf.shift();
      while (feed.children.length > 400) feed.removeChild(feed.firstChild);
      feed.scrollTop = feed.scrollHeight;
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
  b.innerHTML = semanticMode ? '&#9673; 活动解读' : '&#9646; 原始事件';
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
  let r = await fetch('/api/history?minutes=' + mins + '&limit=' + (mins > 30 ? 5000 : 600),
                      {cache:'no-store'});
  if (r.status === 402) {
    const d = await r.json().catch(() => ({}));
    replayStatus.textContent = 'Windows beyond ' + (d.free_window_minutes || 30) +
      ' minutes are free during beta — email hello@byteclear.dev for a license key';
    return;
  }
  const d = await r.json();
  const evs = d.events || [];
  if (!evs.length) { replayStatus.textContent = 'No events in that window'; return; }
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
    while (feed.children.length > 400) feed.removeChild(feed.firstChild);
    feed.scrollTop = feed.scrollHeight;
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
  ctx.fillText('LOCAL ONLY · 127.0.0.1', 664, 71);
  ctx.font = '400 15px "Segoe UI", Roboto, sans-serif';
  ctx.fillStyle = pal().dim;
  ctx.fillText('Raw evidence never leaves this machine · 100% verifiable', 900, 70);
  // KPI cards
  const kpis = [[String(stats.total), 'EVENTS'], [String(stats.proc), 'PROCESS STARTS'],
                [String(stats.clip), 'CLIPBOARD WRITES'], [stats.chain, 'SHA-256 CHAIN']];
  const kw = (W - 88 - 36) / 4;
  kpis.forEach((k, i) => {
    const x = 44 + i * (kw + 12);
    ctx.fillStyle = pal().card; ctx.fillRect(x, 108, kw, 96);
    ctx.strokeStyle = pal().line; ctx.strokeRect(x, 108, kw, 96);
    ctx.font = '700 40px "Segoe UI", Roboto, sans-serif';
    ctx.fillStyle = pal().accent; ctx.fillText(k[0], x + 20, 156);
    ctx.font = '600 13px "Segoe UI", Roboto, sans-serif';
    ctx.fillStyle = pal().muted; ctx.fillText(k[1], x + 20, 186);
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
setInterval(() => drawStage(recorder && recorder.state === 'recording' ? Date.now() - recStart : 0), 1000 / 30);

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
  };
  recorder.start(1000);
  recStart = Date.now();
  btn.classList.add('recording');
  btn.innerHTML = '&#9632; Stop &amp; save';
  recStatus.textContent = '';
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

MCP_SERVER_INFO = {
    "name": "byteclear-local-ledger",
    "title": "ByteClear — local agent action ledger",
    "version": "0.2.2",
}

MCP_TOOLS = [
    {"name": "list_recent_events",
     "description": "Recent ledger events (process/clipboard/file/browser activity), newest first.",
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
            "serverInfo": MCP_SERVER_INFO}}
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
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def _loopback(self):
        return self.client_address[0] in ("127.0.0.1", "::1")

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
        if self._loopback():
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
                {"server": MCP_SERVER_INFO, "transport": "streamable-http",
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
        if u.path == "/api/meta":
            reg = [{"name": r["name"], "cat": r["cat"], "markers": list(r["markers"])}
                   for r in AGENT_REGISTRY]
            return self._send(200, json.dumps({"registry": reg, "watchlist": load_watchlist(),
                                               "custom": load_custom_agents(),
                                               "exposed": bool(getattr(self.server, "exposed", False))},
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
            finally:
                con.close()
            return self._send(200, json.dumps({"events": render_rows(rows)},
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
        if not self._loopback():
            return self._send(403, '{"error":"sensor API is read-only"}', "application/json")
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


def start(port=DEFAULT_PORT, expose=False, token=""):
    """Bind the loopback board, walking to the next ports if one is occupied
    (other local dev servers may already use the default port).

    expose=True binds 0.0.0.0 for LAN sensor access: non-loopback callers must
    present the sensor token and get read-only /api/* views only; the raw ledger
    stays on this machine."""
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
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    if expose:
        print(f"[sensor] LAN exposure ON at {bind}:{actual} — read-only API, token required; "
              f"raw evidence stays on this machine", flush=True)
    else:
        print(f"[live] Local live activity board: http://127.0.0.1:{actual} (loopback only; raw evidence never leaves this machine)", flush=True)
    return srv


def present(srv, port_hint=DEFAULT_PORT):
    """Open the user-facing client for the board: a native window (pywebview /
    Edge WebView2) when available, otherwise the default browser.

    Must be called on the MAIN thread (pywebview requirement); blocks while the
    native window is open. Returns (url, native)."""
    actual = getattr(srv, "server_port", port_hint)
    url = f"http://127.0.0.1:{actual}"
    try:
        import webview  # pywebview → native Edge WebView2 window
    except Exception:
        import webbrowser
        webbrowser.open(url)
        return url, False
    webview.create_window("ByteClear · Live Activity", url, width=1320, height=900,
                          min_size=(900, 620))
    webview.start()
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
