"""
ByteClear read-only internal observer (no agent cooperation, no injection, no credentials).

Tail-incremental observation of three evidence layers on this machine:
  1) Agent internal streaming text / reasoning / tool calls / session titles
     from ~/.codebuddy/projects/<encoded-cwd>/<session>.jsonl
  2) Agent's own CDP & browser automation sessions
     from %APPDATA%/CodeBuddy CN/logs/**/codebuddyNativeChatWorker.log,
          %APPDATA%/CodeBuddy CN/logs/**/codebuddy.log,
          %APPDATA%/CodeBuddy CN/browser-automation/Runtime.evaluate-*.json
  3) System session / lifecycle / auth state
     from ~/.codebuddy/logs/YYYY-MM-DD/*.log and
          %APPDATA%/CodeBuddy CN/logs/**/agent-harness/*.jsonl

Everything is read-only, append-only into the local SHA-256 hash-chain ledger;
sensitive values are hashed/redacted before a short preview is written.
"""
import glob
import hashlib
import json
import os
import re
import sys
import time
from datetime import datetime, timezone

HOME = os.path.expanduser("~")
APPDATA = os.environ.get("APPDATA", os.path.join(HOME, "AppData", "Roaming"))


def _offset_file():
    """Persist read offsets outside the PyInstaller onefile temp dir when frozen."""
    if getattr(sys, "frozen", False):
        return os.path.join(os.environ.get("LOCALAPPDATA", HOME), "ByteClear", "inner_offsets.json")
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "inner_offsets.json")

MAX_LINES_PER_FILE = 4000
MAX_EVENTS_PER_POLL = 100
COLLAPSE_SEC = 3.0
PREVIEW = 150

SECRET_WORDS = ("password", "passwd", "pwd", "secret", "token", "api_key", "apikey",
                "credential", "private.key", "id_rsa", "密码", "口令", "密钥", "私钥")

RE_BUILTIN_CALL = re.compile(
    r"builtinToolCall name=(\S+) lease=\S+ session=(\S+) ok=(\w+) durationMs=(\d+)")
RE_AUTOMATION_URL = re.compile(r"\[AutomationBridge\] \[Miora\] toggleMioraComponent url=(\S+)")
RE_STATE = re.compile(r"\[SessionRunStateMachine\] transition \| sessionId=(\S+) \| event=(\S+) \| from=(\S+) \| to=(\S+)")
RE_JSON_PAYLOAD = re.compile(r"(\{.*\})\s*$")


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def _sha(text):
    return hashlib.sha256(str(text).encode("utf-8", errors="replace")).hexdigest()


def _safe_preview(text, limit=PREVIEW):
    """Keep a short, single-line preview; redact credential-like values."""
    s = " ".join(str(text or "").split())
    if any(w in s.lower() for w in SECRET_WORDS):
        return "[redacted: credential-like value, sha256=" + _sha(s)[:12] + "]"
    return s[:limit] + ("…" if len(s) > limit else "")


def _load_offsets():
    try:
        with open(_offset_file(), "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def _save_offsets(offsets):
    try:
        path = _offset_file()
        data = json.dumps(offsets)
        try:  # skip the write entirely when nothing changed (poll runs every 2s)
            with open(path, "r", encoding="utf-8") as f:
                if f.read() == data:
                    return
        except OSError:
            pass
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(data)
        os.replace(tmp, path)
    except Exception:
        pass


def _read_lines(path, offsets, replay_bytes=0):
    """Yield (line_text, new_byte_offset) for complete new lines; update offsets."""
    key = os.path.normcase(os.path.abspath(path))
    try:
        size = os.path.getsize(path)
    except OSError:
        return
    state = offsets.get(key)
    if not isinstance(state, dict):
        start = max(0, size - replay_bytes) if replay_bytes else size
    else:
        start = int(state.get("offset", 0))
        if start > size:
            start = 0  # rotated / truncated
    if start >= size:
        offsets[key] = {"offset": size, "mtime": os.path.getmtime(path)}
        return
    try:
        with open(path, "rb") as f:
            f.seek(start)
            data = f.read(max(0, min(size - start, 8 * 1024 * 1024)))
    except OSError:
        return
    pos = start
    count = 0
    parts = data.split(b"\n")
    # Last element is an incomplete line (or empty after a trailing newline); do not consume it.
    for raw in parts[:-1]:
        if count >= MAX_LINES_PER_FILE:
            break
        pos += len(raw) + 1
        if not raw.strip():
            continue
        count += 1
        yield raw.decode("utf-8", errors="replace").rstrip("\r"), pos
    offsets[key] = {"offset": min(pos, size), "mtime": os.path.getmtime(path)}


def _ev(typ, subject, detail, event_ts=None):
    return {
        "ts": now_iso(),
        "type": typ,
        "subject": subject[:280],
        "detail": dict(detail, source=detail.get("source", "inner.observer"),
                       observed_at=now_iso(), event_ts=event_ts),
    }


def _text_of(rec, keys):
    out = []
    for item in rec.get("content") or []:
        if isinstance(item, dict) and item.get("type") in keys and item.get("text"):
            out.append(str(item["text"]))
    return "\n".join(out)


def _tool_args(rec):
    """Resolve tool name and meaningful params (including DeferExecuteTool inner CDP calls)."""
    try:
        args = json.loads(rec.get("arguments") or "{}")
    except Exception:
        args = {}
    if not isinstance(args, dict):
        args = {}
    inner = str(args.get("toolName") or "")
    name = inner or str(rec.get("name") or "")
    params = args.get("params") if isinstance(args.get("params"), dict) else args
    hint = ""
    for k in ("url", "path", "file_path", "command", "expression", "element", "tool", "subject", "query"):
        if k in params and params[k]:
            hint = _safe_preview(params[k], 120)
            break
    if inner == "BrowserFill" and "value" in params:
        hint = "fill '" + _safe_preview(params.get("element"), 40) + "' = " + _safe_preview(params.get("value"), 60)
    return name, hint, params


def parse_project_jsonl(line):
    """Internal streaming text / reasoning / tool calls / session titles."""
    try:
        rec = json.loads(line)
    except Exception:
        return []
    if not isinstance(rec, dict):
        return []
    typ = rec.get("type")
    ts = rec.get("timestamp")
    event_ts = datetime.fromtimestamp(ts / 1000, timezone.utc).isoformat() if isinstance(ts, (int, float)) else None
    sess = str(rec.get("sessionId") or "")
    cwd = str(rec.get("cwd") or "")
    prov = rec.get("providerData") or {}
    model = str(prov.get("model") or prov.get("requestModelName") or "")
    base = {"session": sess[:64], "cwd": cwd[:200], "model": model, "source": "inner.stream"}
    out = []

    if typ in ("ai-title", "custom-title"):
        title = str(rec.get("aiTitle") or rec.get("customTitle") or "").strip()
        if title:
            out.append(_ev("agent.session_title", title, dict(base), event_ts))
        return out

    if typ == "message" and rec.get("role") == "assistant":
        text = _text_of(rec, ("output_text", "text"))
        if text.strip():
            first = " ".join(text.split())[:100]
            out.append(_ev("agent.stream_text", first, dict(
                base, role="assistant", chars=len(text),
                sha256=_sha(text), preview=_safe_preview(text)), event_ts))
        return out

    if typ == "reasoning":
        text = _text_of(rec, ("reasoning_text", "text"))
        if text.strip():
            first = " ".join(text.split())[:100]
            out.append(_ev("agent.stream_reasoning", first, dict(
                base, chars=len(text), sha256=_sha(text),
                preview=_safe_preview(text)), event_ts))
        return out

    if typ == "function_call":
        name, hint, params = _tool_args(rec)
        if name:
            secret = any(w in json.dumps(params, ensure_ascii=False).lower() for w in SECRET_WORDS)
            out.append(_ev("agent.tool_call", name, dict(
                base, tool=name, args=hint, status="called",
                secret=secret, call_id=str(rec.get("callId") or "")[:64],
                step=prov.get("stepSeq")), event_ts))
        return out

    if typ == "function_call_result":
        status = str(rec.get("status") or "")
        output = rec.get("output") or {}
        text = str(output.get("text") or "") if isinstance(output, dict) else str(output)
        if status and status != "completed" or any(w in text.lower() for w in ("error", "denied", "failed", "拒绝")):
            out.append(_ev("agent.tool_result", str(rec.get("name") or ""), dict(
                base, tool=str(rec.get("name") or ""), status=status or "error",
                preview=_safe_preview(text[:400]), sha256=_sha(text[:400])), event_ts))
        return out
    return out


def parse_worker_log(line):
    """CodeBuddy's own builtin CDP / browser automation session calls."""
    m = RE_BUILTIN_CALL.search(line)
    if not m:
        return []
    name, sess, ok, ms = m.group(1), m.group(2), m.group(3), int(m.group(4))
    return [_ev("agent.tool_call", name, {
        "tool": name, "session": sess[:64], "ok": ok == "true",
        "duration_ms": ms, "source": "inner.cdp", "channel": "builtin-mcp"})]


def parse_automation_log(line):
    """AutomationBridge URL observed in the IDE main process."""
    m = RE_AUTOMATION_URL.search(line)
    if not m:
        return []
    return [_ev("agent.automation_url", m.group(1), {
        "url": m.group(1)[:280], "source": "inner.cdp", "channel": "automation-bridge"})]


def parse_system_log(line):
    """System session state transitions + structured tool.call.completed events."""
    out = []
    m = RE_STATE.search(line)
    if m and m.group(2) in ("TOOL_STARTED", "TOOL_ENDED", "TURN_STARTED", "TURN_ENDED"):
        out.append(_ev("agent.system_session", m.group(2), {
            "session": m.group(1)[:64], "from": m.group(3), "to": m.group(4),
            "source": "inner.system"}))
        return out
    jm = RE_JSON_PAYLOAD.search(line)
    if jm:
        try:
            d = json.loads(jm.group(1))
        except Exception:
            return out
        if isinstance(d, dict) and d.get("event_name", "").startswith("tool.call."):
            tool = str(d.get("tool_name") or "")
            if tool:
                out.append(_ev("agent.tool_call", tool, {
                    "tool": tool, "status": str(d.get("result") or ""),
                    "duration_ms": d.get("duration_ms"),
                    "mcp_server": str(d.get("mcp_server") or ""),
                    "service": str(d.get("service") or ""),
                    "source": "inner.system"}))
    return out


def parse_harness_jsonl(line):
    """Harness auth / session lifecycle mutations (skip high-volume telemetry)."""
    try:
        d = json.loads(line)
    except Exception:
        return []
    en = str(d.get("eventName") or "")
    sig = str(d.get("signal") or "")
    if sig == "harness.auth.mutation" or en in ("harness.session.new.completed", "harness.rpc.completed"):
        ann = d.get("annotations") if isinstance(d.get("annotations"), dict) else {}
        return [_ev("agent.system_session", sig or en, {
            "event": en, "signal": sig, "level": d.get("level"),
            "component": ann.get("component"), "operation": ann.get("operation"),
            "outcome": ann.get("outcome"), "source": "inner.system"})]
    return []


def parse_runtime_evaluate(path):
    """CDP Runtime.evaluate result file (new file only; hash + short preview)."""
    try:
        size = os.path.getsize(path)
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            d = json.load(f)
        val = ((d.get("result") or {}).get("value") or "")
        text = str(val)
        return [_ev("agent.cdp_result", os.path.basename(path), {
            "bytes": size, "sha256": _sha(text), "preview": _safe_preview(text, 100),
            "source": "inner.cdp", "channel": "Runtime.evaluate"})]
    except Exception:
        return []


def _sources():
    """Return (glob_pattern, parser, is_file_once) for each evidence layer."""
    src = []
    # 1) internal streaming text / reasoning / tool calls
    for root in (os.path.join(HOME, ".codebuddy"), os.path.join(HOME, ".workbuddy")):
        src.append((os.path.join(root, "projects", "*", "*.jsonl"), parse_project_jsonl, False))
        src.append((os.path.join(root, "logs", "20??-??-??", "*.log"), parse_system_log, False))
    # 2) own CDP / browser automation sessions
    for root in (os.path.join(APPDATA, "CodeBuddy CN"), os.path.join(APPDATA, "WorkBuddy")):
        src.append((os.path.join(root, "logs", "*", "window*", "codebuddyNativeChatWorker.log"), parse_worker_log, False))
        src.append((os.path.join(root, "logs", "*", "codebuddy.log"), parse_automation_log, False))
        src.append((os.path.join(root, "logs", "*", "agent-harness", "*.jsonl"), parse_harness_jsonl, False))
        src.append((os.path.join(root, "browser-automation", "Runtime.evaluate-*.json"), parse_runtime_evaluate, True))
    return src


def poll(replay_bytes=0, dry=False):
    """One incremental pass. Returns list of events (and writes them to the ledger unless dry)."""
    offsets = _load_offsets()
    events = []
    recent = {}
    seen_files = set()

    tasks = []
    for pattern, parser, once in _sources():
        for path in glob.glob(pattern):
            try:
                mtime = os.path.getmtime(path)
            except OSError:
                continue
            tasks.append((mtime, path, parser, once))
    # Active sessions first so the per-poll cap always carries live evidence.
    tasks.sort(key=lambda x: x[0], reverse=True)

    for _, path, parser, once in tasks:
        key = os.path.normcase(os.path.abspath(path))
        if once:
            if key in offsets:
                continue
            try:
                found = parser(path)
                offsets[key] = {"offset": os.path.getsize(path), "mtime": os.path.getmtime(path)}
            except Exception:
                continue
        else:
            found = []
            for line, new_pos in _read_lines(path, offsets, replay_bytes=replay_bytes):
                try:
                    found.extend(parser(line))
                except Exception:
                    continue
        for ev in found:
            if len(events) >= MAX_EVENTS_PER_POLL:
                break
            dk = (ev["type"], ev["subject"], str(ev["detail"].get("session") or ""),
                  str(ev["detail"].get("tool") or ""))
            now = time.time()
            if now - recent.get(dk, -999) < COLLAPSE_SEC:
                continue
            recent[dk] = now
            events.append(ev)
        seen_files.add(key)
        if len(events) >= MAX_EVENTS_PER_POLL:
            break

    # prune stale keys so deleted/rotated files are re-registered cleanly
    for k in list(offsets):
        if k not in seen_files and not os.path.exists(k):
            offsets.pop(k, None)
    if not dry:
        _save_offsets(offsets)
        if events:
            import bc_agent
            con = bc_agent.open_ledger()
            try:
                for ev in events:
                    bc_agent.append_event(con, ev)
            finally:
                con.close()
    return events


def background_loop(interval=2.0):
    """Silent daemon used by both serve() and live()."""
    while True:
        try:
            poll()
        except Exception as e:
            print(f"[inner] observer tick skipped: {e}", flush=True)
        time.sleep(interval)


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="ByteClear read-only internal observer")
    ap.add_argument("--replay", type=int, default=0, help="bytes to replay from tail on first sight")
    ap.add_argument("--dry", action="store_true", help="print events without writing ledger")
    a = ap.parse_args()
    evs = poll(replay_bytes=a.replay, dry=a.dry)
    print(f"[inner] {len(evs)} event(s) source_count={len(_sources())} dry={a.dry}")
    for e in evs[:25]:
        d = e["detail"]
        print(f"  {e['type']:<22} {e['subject'][:70]:<70} src={d.get('source')} "
              f"tool={d.get('tool','')} hint={d.get('args','')[:60]}")
