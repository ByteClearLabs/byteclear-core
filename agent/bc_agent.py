"""
ByteClear Ledger 旁路捕获与本地行动账本 v0.1
旁路捕获：Windows 管理员态内核事件（Win32_ProcessStartTrace/StopTrace，内核 ETW 通道的 WMI 消费，免驱动签名、不依赖 agent 配合）
行动账本：本地 SQLite + SHA-256 哈希链

用法：
  python agent/bc_agent.py capture --seconds 15      # 实时捕获 N 秒，写本地账本
  python agent/bc_agent.py verify                    # 校验全链哈希
  python agent/bc_agent.py tail --n 10               # 看最近事件
  python agent/bc_agent.py stats                     # 账本统计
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
        sys.exit("[ERROR] 需要管理员权限运行（管理员态内核事件消费，免驱动签名，见 docs/04）")


# ---------- 行动账本（哈希链） ----------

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
    prev = tail_hash(con)
    payload = f"{ts}|{typ}|{subject}|{detail}|{prev}"
    h = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    con.execute(
        "INSERT INTO events (ts, type, subject, detail, prev_hash, hash) VALUES (?,?,?,?,?,?)",
        (ts, typ, subject, detail, prev, h),
    )
    con.commit()
    return h


def verify_chain(con):
    prev = "0" * 64
    n = 0
    for seq, ts, typ, subject, detail, prev_hash, h in con.execute(
        "SELECT * FROM events ORDER BY seq"
    ):
        if prev_hash != prev:
            return False, f"seq {seq}: prev_hash 断链"
        want = hashlib.sha256(f"{ts}|{typ}|{subject}|{detail}|{prev_hash}".encode("utf-8")).hexdigest()
        if h != want:
            return False, f"seq {seq}: hash 不匹配（事件被篡改或库被改动）"
        prev = h
        n += 1
    return True, f"共 {n} 条事件，链完整"


# ---------- 规则引擎时间线（零 LLM，每句锚定原始证据 seq） ----------

RULES = {
    "process.start": lambda subject, d: f"启动 {subject}（pid {d.get('pid', '?')}"
        + (f"，命令行 {d['cmdline'][:120]}" if d.get("cmdline") else "") + "）",
    "process.stop": lambda subject, d: f"退出 {subject}（pid {d.get('pid', '?')}）",
    "clipboard.write": lambda subject, d: f"写入剪贴板（{d.get('chars', '?')} 字符，sha {str(d.get('sha256', ''))[:12]}…）",
    "file.change": lambda subject, d: f"文件{d.get('action', '?')}：{subject}",
    "sdk.self_report": lambda subject, d: f"SDK 自报「{d.get('claimed', '?')}：{subject}」",
    "browser.navigate": lambda subject, d: f"浏览器导航 {subject}",
    "browser.request": lambda subject, d: f"网络请求 {subject}",
    "reconcile.result": lambda subject, d: f"对账完成（{subject}）"
        + (f"：{'; '.join(f['detail'][:60] for f in d.get('flags', [])[:3])}" if d.get("flags") else "：无偏差"),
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
    window = f"{first_row[0][:19]} 至 {last_row[0][:19]}" if first_row and last_row else "暂无事件"
    tail = f"SHA-256 链尾 {last_row[1][:16]}…（{msg}）" if last_row else f"空链（{msg}）"
    text = (
        "═══ ByteClear 行动回执 ═══\n"
        f"观测窗口：{window}\n"
        f"事件总数：{n}（启动 {starts} 次）\n"
        "最常启动：\n"
        + ("".join(f"  {i+1}. {s} × {c}\n" for i, (s, c) in enumerate(top)) if top else "  （无）\n")
        + f"完整性：{tail}\n"
        f"锚点：每句可回溯 {LEDGER_DB} seq；原始证据不出本机。\n"
        f"—— ByteClear · byteclear.dev · {datetime.now(timezone.utc).isoformat()[:19]}"
    )
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    return path, text


# ---------- 旁路捕获（内核 ETW 通道的 WMI 消费） ----------

def now_iso():
    return datetime.now(timezone.utc).isoformat()


def enrich_cmdline(cx, pid):
    try:
        p = cx.Win32_Process(ProcessId=pid)[0]
        return (p.CommandLine or "")[:512]
    except Exception:
        return ""


def wmi_watch(q, kind, wmi_class):
    pythoncom.CoInitialize()
    cx = wmi_lib.WMI()
    w = cx.watch_for(notification_type="Creation", wmi_class=wmi_class, delay_secs=1)
    while True:
        try:
            ev = w()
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
        try:
            win32clipboard.OpenClipboard()
            if win32clipboard.IsClipboardFormatAvailable(win32clipboard.CF_UNICODETEXT):
                content = str(win32clipboard.GetClipboardData(win32clipboard.CF_UNICODETEXT) or "")
            win32clipboard.CloseClipboard()
        except Exception:
            try:
                win32clipboard.CloseClipboard()
            except Exception:
                pass
            continue
        if not content:
            continue
        q.put({"ts": now_iso(), "type": "clipboard.write", "subject": "clipboard",
               "detail": {"chars": len(content),
                          "sha256": hashlib.sha256(content.encode("utf-8", errors="replace")).hexdigest(),
                          "preview": content[:80].replace("\n", " ")}})


FILE_ACTIONS = {1: "新增", 2: "删除", 3: "修改", 4: "改名", 5: "改名落点"}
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


def capture(seconds):
    require_admin()
    con = open_ledger()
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

    print(f"[cap] 内核事件订阅成功（管理员态，免驱动签名）+ 剪贴板 + 文件热点目录（{', '.join(watched)}）")
    print(f"[cap] 捕获 {seconds}s，账本={LEDGER_DB}（原始事件不出本机）")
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
            print(f"[led] {n:3d} {record['type']:<13} {record['subject']} hash={h[:12]}…")
    except KeyboardInterrupt:
        pass
    ok, msg = verify_chain(con)
    print(f"[cap] 结束：本次 {n} 条事件；{msg}")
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
