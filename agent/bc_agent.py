"""
ByteClear Ledger side-channel capture and local action ledger v0.1
Side-channel capture: Windows administrator-mode kernel events (Win32_ProcessStartTrace /
StopTrace, WMI consumer of the ETW channel; no driver signature, no agent cooperation).
Action ledger: local SQLite + SHA-256 hash chain.

Usage:
  python agent/bc_agent.py capture --seconds 15      # capture N seconds into local ledger
  python agent/bc_agent.py verify                    # verify full chain hashes
  python agent/bc_agent.py tail --n 10               # show recent events
  python agent/bc_agent.py stats                     # ledger statistics
"""
import argparse
import ctypes
import hashlib
import json
import os
import queue
import sqlite3
import sys
import threading
import time
from datetime import datetime, timezone

import pythoncom
import wmi as wmi_lib

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
LEDGER_DB = os.path.join(DATA_DIR, "ledger.db")


def require_admin():
    if not ctypes.windll.shell32.IsUserAnAdmin():
        sys.exit("[ERROR] Administrator privileges required (admin-mode kernel event "
                 "consumer; no driver signature needed).")


# ---------- Action ledger (hash chain) ----------

def open_ledger():
    os.makedirs(DATA_DIR, exist_ok=True)
    con = sqlite3.connect(LEDGER_DB)
    con.execute(
        """CREATE TABLE IF NOT EXISTS events (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL,
            type TEXT NOT NULL,
            subject TEXT NOT NULL,
            detail TEXT NOT NULL,
            prev_hash TEXT NOT NULL,
            hash TEXT NOT NULL)"""
    )
    return con


def tail_hash(con):
    row = con.execute("SELECT hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
    return row[0] if row else "0" * 64


def append_event(con, ev):
    ts = ev["ts"]
    typ = ev["type"]
    subject = ev["subject"]
    detail = json.dumps(ev.get("detail", {}), ensure_ascii=False, sort_keys=True)
    # Serialize writers: multiple ByteClear processes (client + sensor + test)
    # may append to the same ledger; a read-then-insert without IMMEDIATE lock
    # breaks the prev_hash chain under concurrency.
    con.execute("BEGIN IMMEDIATE")
    try:
        prev = tail_hash(con)
        payload = f"{ts}|{typ}|{subject}|{detail}|{prev}"
        h = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        con.execute(
            "INSERT INTO events (ts, type, subject, detail, prev_hash, hash) VALUES (?,?,?,?,?,?)",
            (ts, typ, subject, detail, prev, h),
        )
        con.commit()
    except Exception:
        con.rollback()
        raise
    return h


def verify_chain(con):
    prev = "0" * 64
    n = 0
    for seq, ts, typ, subject, detail, prev_hash, h in con.execute(
        "SELECT * FROM events ORDER BY seq"
    ):
        if prev_hash != prev:
            return False, f"seq {seq}: prev_hash chain broken"
        want = hashlib.sha256(f"{ts}|{typ}|{subject}|{detail}|{prev_hash}".encode("utf-8")).hexdigest()
        if h != want:
            return False, f"seq {seq}: hash mismatch (event tampered or DB modified)"
        prev = h
        n += 1
    return True, f"{n} events, chain intact"


# ---------- Rules-based timeline (zero LLM, every line anchored to raw evidence seq) ----------

RULES = {
    "process.start": lambda subject, d: f"Started {subject} (pid {d.get('pid', '?')}"
        + (f", cmdline {d['cmdline'][:120]}" if d.get("cmdline") else "") + ")",
    "process.stop": lambda subject, d: f"Exited {subject} (pid {d.get('pid', '?')})",
    "clipboard.write": lambda subject, d: f"Clipboard write ({d.get('chars', '?')} chars, sha {str(d.get('sha256', ''))[:12]}...)",
    "file.change": lambda subject, d: f"File {d.get('action', '?')}: {subject}",
    "sdk.self_report": lambda subject, d: f"SDK self-report '{d.get('claimed', '?')}: {subject}'",
    "browser.navigate": lambda subject, d: f"Browser navigation {subject}",
    "browser.request": lambda subject, d: f"Network request {subject}",
    "reconcile.result": lambda subject, d: f"Reconciliation completed ({subject})"
        + (": " + ", ".join(f"{f['severity']} flag: {f['kind'].replace('-', ' ')}" for f in d.get("flags", [])[:3])
           if d.get("flags") else ": no deviations"),
    "agent.stream_text": lambda subject, d: f"Agent output: {str(d.get('preview', ''))[:120]}",
    "agent.stream_reasoning": lambda subject, d: f"Agent reasoning: {str(d.get('preview', ''))[:120]}",
    "agent.tool_call": lambda subject, d: f"Tool call {subject}"
        + (f" · {str(d.get('args', ''))[:100]}" if d.get("args") else ""),
    "agent.tool_result": lambda subject, d: f"Tool result {subject} ({d.get('status', '')}): {str(d.get('preview', ''))[:100]}",
    "agent.automation_url": lambda subject, d: f"Automation URL {subject}",
    "agent.session_title": lambda subject, d: f"Agent session title: {subject}",
    "agent.system_session": lambda subject, d: f"System session {subject}"
        + (f": {d.get('from', '')} → {d.get('to', '')}" if d.get("to") else ""),
    "agent.cdp_result": lambda subject, d: f"CDP evaluation {subject} ({d.get('bytes', '?')} bytes)",
}


def render_timeline(con, last_n=50):
    rows = con.execute(
        "SELECT seq, ts, type, subject, detail FROM events ORDER BY seq DESC LIMIT ?",
        (last_n,),
    ).fetchall()
    lines = []
    for seq, ts, typ, subject, detail in reversed(rows):
        rule = RULES.get(typ)
        if not rule:
            continue
        d = json.loads(detail)
        local = ts[:19].replace("T", " ")
        lines.append(f"{local}  {rule(subject, d)}  [#seq {seq}]")
    return lines


def make_receipt(con, path):
    n, = con.execute("SELECT COUNT(*) FROM events").fetchone()
    starts, = con.execute("SELECT COUNT(*) FROM events WHERE type='process.start'").fetchone()
    first_row = con.execute("SELECT ts FROM events ORDER BY seq LIMIT 1").fetchone()
    last_row = con.execute("SELECT ts, hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
    top = con.execute(
        "SELECT subject, COUNT(*) c FROM events WHERE type='process.start' GROUP BY subject ORDER BY c DESC LIMIT 5"
    ).fetchall()
    ok, msg = verify_chain(con)
    window = f"{first_row[0][:19]} to {last_row[0][:19]}" if first_row and last_row else "no events"
    tail = f"SHA-256 chain tail {last_row[1][:16]}... ({msg})" if last_row else f"empty chain ({msg})"
    text = (
        "═══ ByteClear Action Receipt ═══\n"
        f"Observation window: {window}\n"
        f"Total events: {n} ({starts} process starts)\n"
        "Most started:\n"
        + ("".join(f"  {i+1}. {s} x {c}\n" for i, (s, c) in enumerate(top)) if top else "  (none)\n")
        + f"Integrity: {tail}\n"
        f"Anchors: every line traces back to {LEDGER_DB} seq; raw evidence stays on this machine.\n"
        f"—— ByteClear · byteclear.dev · {datetime.now(timezone.utc).isoformat()[:19]}"
    )
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    return path, text


# ---------- Side-channel capture (WMI consumer of kernel ETW channel) ----------

def now_iso():
    return datetime.now(timezone.utc).isoformat()


def enrich_cmdline(cx, pid):
    for _ in range(3):
        try:
            p = cx.Win32_Process(ProcessId=pid)[0]
            if p.CommandLine:
                return (p.CommandLine or "")[:512]
        except Exception:
            pass
        time.sleep(0.04)  # short-lived child may not be queryable on the first tick
    return ""


def wmi_watch(q, kind, wmi_class, rotate=300):
    """Long-lived watcher thread; reconnects the WMI subscription every `rotate`
    seconds so a silently expired subscription cannot stop capture for good.
    Started once per process (see capture()), so rotating does not leak threads."""
    pythoncom.CoInitialize()
    while True:
        try:
            cx = wmi_lib.WMI()
            w = cx.watch_for(notification_type="Creation", wmi_class=wmi_class, delay_secs=1)
            deadline = time.time() + rotate
            while time.time() < deadline:
                try:
                    ev = w(1000)  # timeout in ms so the rotation check stays responsive
                except wmi_lib.x_wmi_timed_out:
                    continue
                except Exception:
                    time.sleep(1)
                    continue
                pid = int(ev.ProcessID)
                name = ev.ProcessName
                if kind == "stop":
                    q.put({"ts": now_iso(), "type": "process.stop",
                           "subject": f"pid={pid} {name}",
                           "detail": {"pid": pid, "exit_status": getattr(ev, "ExitStatus", "")}})
                else:
                    q.put({"ts": now_iso(), "type": "process.start",
                           "subject": name,
                           "detail": {"pid": pid,
                                      "parent_pid": int(getattr(ev, "ParentProcessID", 0)),
                                      "cmdline": enrich_cmdline(cx, pid)}})
        except Exception:
            time.sleep(2)


def clipboard_watch(q):
    import win32clipboard
    last = ctypes.windll.user32.GetClipboardSequenceNumber()
    while True:
        time.sleep(0.5)
        cur = ctypes.windll.user32.GetClipboardSequenceNumber()
        if cur == last:
            continue
        last = cur
        content = ""
        opened = False
        for _ in range(5):  # the foreground app may hold the clipboard briefly
            try:
                win32clipboard.OpenClipboard()
                opened = True
                break
            except Exception:
                time.sleep(0.05)
        if not opened:
            continue
        try:
            if win32clipboard.IsClipboardFormatAvailable(win32clipboard.CF_UNICODETEXT):
                content = str(win32clipboard.GetClipboardData(win32clipboard.CF_UNICODETEXT) or "")
        except Exception:
            content = ""
        finally:
            try:
                win32clipboard.CloseClipboard()
            except Exception:
                pass
        if not content:
            continue
        q.put({"ts": now_iso(), "type": "clipboard.write", "subject": "clipboard",
               "detail": {"chars": len(content),
                          "sha256": hashlib.sha256(content.encode("utf-8", errors="replace")).hexdigest(),
                          "preview": content[:80].replace("\n", " ")}})


FILE_ACTIONS = {1: "created", 2: "deleted", 3: "modified", 4: "renamed", 5: "rename target"}
IGNORE_SEGMENTS = ("~$", ".tmp", ".crdownload", ".part", "Temp", "tmp")


def file_watch(q, root):
    import win32con
    import win32file
    try:
        h = win32file.CreateFile(root, 0x0001, 7, None, 3,
                                  win32file.FILE_FLAG_BACKUP_SEMANTICS, None)
    except Exception:
        return
    recent = {}
    while True:
        try:
            results = win32file.ReadDirectoryChangesW(
                h, 4096, True,
                win32con.FILE_NOTIFY_CHANGE_FILE_NAME | win32con.FILE_NOTIFY_CHANGE_LAST_WRITE,
                None, None)
        except Exception:
            time.sleep(1)
            continue
        now = time.time()
        for action, name in results:
            name = str(name).replace("\\", "/")
            if any(seg in name for seg in IGNORE_SEGMENTS):
                continue
            key = (action, name)
            if now - recent.get(key, 0) < 2.0:
                continue
            recent[key] = now
            q.put({"ts": now_iso(), "type": "file.change",
                   "subject": os.path.basename(name),
                   "detail": {"action": FILE_ACTIONS.get(action, str(action)),
                              "dir": root,
                              "path": os.path.join(root, name)[:400]}})


HOT_DIRS = ("Desktop", "Documents", "Downloads")

_CAP_Q = None
_CAP_WATCHED = []
_CAP_LOCK = threading.Lock()


def _watchers():
    """Start the long-lived capture watchers exactly once per process.

    capture(seconds) is called in a rotation loop by the live client; starting
    fresh WMI/clipboard/file watcher threads on every rotation leaked threads
    and WMI subscriptions (dozens of clipboard pollers racing OpenClipboard on
    the shared clipboard). Threads now live for the process lifetime; the queue
    keeps buffering events while a capture window is not being drained."""
    global _CAP_Q
    with _CAP_LOCK:
        if _CAP_Q is not None:
            return _CAP_Q
        q = queue.Queue()
        threading.Thread(target=wmi_watch, args=(q, "start", "Win32_ProcessStartTrace"), daemon=True).start()
        threading.Thread(target=wmi_watch, args=(q, "stop", "Win32_ProcessStopTrace"), daemon=True).start()
        threading.Thread(target=clipboard_watch, args=(q,), daemon=True).start()
        home = os.environ.get("USERPROFILE", "")
        watched = []
        for d in HOT_DIRS:
            root = os.path.join(home, d)
            if os.path.isdir(root):
                threading.Thread(target=file_watch, args=(q, root), daemon=True).start()
                watched.append(d)
        _CAP_WATCHED[:] = watched
        _CAP_Q = q
        return q


def capture(seconds):
    require_admin()
    con = open_ledger()
    q = _watchers()

    print(f"[cap] Kernel event subscriptions active (admin mode, no driver signature) + clipboard + hot folders ({', '.join(_CAP_WATCHED)})")
    print(f"[cap] Capturing {seconds}s, ledger={LEDGER_DB} (raw events stay on this machine)")
    deadline = time.time() + seconds
    n = 0
    try:
        while time.time() < deadline:
            try:
                record = q.get(timeout=0.5)
            except queue.Empty:
                continue
            h = append_event(con, record)
            n += 1
            print(f"[led] {n:3d} {record['type']:<13} {record['subject']} hash={h[:12]}...")
    except KeyboardInterrupt:
        pass
    ok, msg = verify_chain(con)
    print(f"[cap] Done: {n} events this window; {msg}")
    con.close()


def main():
    ap = argparse.ArgumentParser(description="ByteClear Agent MVP")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("capture")
    c.add_argument("--seconds", type=int, default=15)
    sub.add_parser("verify")
    t = sub.add_parser("tail")
    t.add_argument("--n", type=int, default=10)
    t2 = sub.add_parser("timeline")
    t2.add_argument("--n", type=int, default=50)
    r = sub.add_parser("receipt")
    r.add_argument("--out", default=None)
    sub.add_parser("stats")
    args = ap.parse_args()

    if args.cmd == "capture":
        capture(args.seconds)
    else:
        con = open_ledger()
        if args.cmd == "verify":
            ok, msg = verify_chain(con)
            print(("OK  " if ok else "FAIL") + " " + msg)
        elif args.cmd == "tail":
            for seq, ts, typ, subject, detail in con.execute(
                "SELECT seq, ts, type, subject, detail FROM events ORDER BY seq DESC LIMIT ?", (args.n,)
            ):
                print(f"{seq:5d} {ts[:19]} {typ:<13} {subject} {detail[:80]}")
        elif args.cmd == "timeline":
            for line in render_timeline(con, args.n):
                print(line)
        elif args.cmd == "receipt":
            out = args.out or os.path.join(DATA_DIR, "receipts",
                f"receipt-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}.txt")
            _, text = make_receipt(con, out)
            print(text)
            print(f"\n[saved] {out}")
        elif args.cmd == "stats":
            n, = con.execute("SELECT COUNT(*) FROM events").fetchone()
            by = dict(con.execute("SELECT type, COUNT(*) FROM events GROUP BY type"))
            ok, msg = verify_chain(con)
            print(f"events={n} by_type={by} chain={'OK' if ok else 'BROKEN: ' + msg}")


if __name__ == "__main__":
    main()
