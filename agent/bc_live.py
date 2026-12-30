"""
ByteClear local live activity board v0.1 — the first layer of the layered public message ("Watch them work").

Loopback only: raw evidence never leaves this machine, never goes to the cloud, zero LLM.
Reuses bc_agent.RULES; every line is anchored to a ledger #seq. Open http://127.0.0.1:8765 on a
shared screen or in team discussions.
"""
import argparse
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import bc_agent

DEFAULT_PORT = 8765


def snapshot(since=0, limit=60):
    """Return incremental events and stats from the local ledger (all from local SQLite)."""
    con = bc_agent.open_ledger()
    try:
        rows = con.execute(
            "SELECT seq, ts, type, subject, detail FROM events WHERE seq > ? ORDER BY seq LIMIT ?",
            (since, limit),
        ).fetchall()
        events = []
        for seq, ts, typ, subject, detail in rows:
            d = json.loads(detail)
            rule = bc_agent.RULES.get(typ)
            line = rule(subject, d) if rule else f"{typ}: {subject}"
            events.append({"seq": seq, "ts": ts[:19].replace("T", " "),
                           "type": typ, "subject": subject, "line": line})
        total, = con.execute("SELECT COUNT(*) FROM events").fetchone()
        max_seq, = con.execute("SELECT COALESCE(MAX(seq), 0) FROM events").fetchone()
        by_type = dict(con.execute("SELECT type, COUNT(*) FROM events GROUP BY type"))
        ok, msg = bc_agent.verify_chain(con)
        return {"latest_seq": max_seq, "total": total, "by_type": by_type,
                "chain": "OK" if ok else msg, "events": events}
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
          --accent:#4da3ff; --text:#e8edf5; --muted:#8fa0b8; --dim:#5a6a82; }
  * { box-sizing:border-box; }
  body { margin:0; font:16px/1.5 -apple-system,"Segoe UI",Roboto,"PingFang SC","Microsoft YaHei",sans-serif;
         background:var(--bg); color:var(--text); }
  main { max-width:1200px; margin:0 auto; padding:28px 24px 40px; }
  header { display:flex; flex-wrap:wrap; align-items:baseline; gap:14px;
           border-bottom:1px solid var(--line); padding-bottom:18px; }
  h1 { font-size:1.9rem; margin:0; letter-spacing:.3px; }
  h1 span { color:var(--accent); }
  .badge { font-size:.78rem; color:var(--accent); border:1px solid var(--accent);
           border-radius:999px; padding:3px 12px; letter-spacing:.08em; }
  .hint { margin-left:auto; color:var(--dim); font-size:.85rem; }
  .kpis { display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:12px; margin:20px 0 24px; }
  .kpi { background:var(--card); border:1px solid var(--line); border-radius:10px; padding:14px 18px; }
  .kpi .v { font-size:1.7rem; font-weight:700; color:var(--accent); }
  .kpi .k { color:var(--muted); font-size:.82rem; letter-spacing:.06em; text-transform:uppercase; }
  .feed { background:var(--card); border:1px solid var(--line); border-radius:12px;
          padding:10px 0; max-height:calc(100vh - 260px); overflow:auto; }
  .row { display:flex; gap:14px; padding:9px 20px; border-bottom:1px solid #1c273b;
         font-size:1.02rem; align-items:baseline; }
  .row:last-child { border-bottom:none; }
  .row .ts { color:var(--dim); font-family:ui-monospace,Consolas,monospace; font-size:.86rem; white-space:nowrap; }
  .row .tag { color:var(--accent); font-size:.76rem; min-width:132px; white-space:nowrap; }
  .row .msg { flex:1; }
  .row .seq { color:var(--dim); font-family:ui-monospace,Consolas,monospace; font-size:.8rem; white-space:nowrap; }
  .empty { color:var(--dim); text-align:center; padding:48px 20px; }
  footer { color:var(--dim); font-size:.82rem; margin-top:16px; }
  @media (max-width:760px) { .kpis { grid-template-columns:repeat(2,minmax(0,1fr)); }
    .row .tag { min-width:0; } .hint { margin-left:0; } }
</style>
</head>
<body>
<main>
  <header>
    <h1>Byte<span>Clear</span> · Live Activity</h1>
    <span class="badge">LOCAL ONLY · 127.0.0.1</span>
    <span class="hint">Raw evidence never leaves this machine · Zero LLM</span>
  </header>
  <div class="kpis">
    <div class="kpi"><div class="v" id="k-total">0</div><div class="k">Events</div></div>
    <div class="kpi"><div class="v" id="k-proc">0</div><div class="k">Process starts</div></div>
    <div class="kpi"><div class="v" id="k-clip">0</div><div class="k">Clipboard writes</div></div>
    <div class="kpi"><div class="v" id="k-chain">OK</div><div class="k">SHA-256 chain</div></div>
  </div>
  <div class="feed" id="feed"><div class="empty">Waiting for local agent activity…</div></div>
  <footer>Deterministic rules · every line anchored to ledger #seq · <a href="/api/events" style="color:#4da3ff">/api/events</a></footer>
</main>
<script>
let since = 0, frozen = false;
const feed = document.getElementById('feed');
function esc(s) { return String(s).replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c])); }
async function tick() {
  if (frozen) return;
  try {
    const r = await fetch('/api/events?since=' + since + '&limit=80', {cache:'no-store'});
    const d = await r.json();
    since = d.latest_seq;
    document.getElementById('k-total').textContent = d.total;
    document.getElementById('k-proc').textContent = d.by_type['process.start'] || 0;
    document.getElementById('k-clip').textContent = d.by_type['clipboard.write'] || 0;
    document.getElementById('k-chain').textContent = d.chain;
    if (d.events.length) {
      if (feed.querySelector('.empty')) feed.innerHTML = '';
      for (const e of d.events) {
        const row = document.createElement('div'); row.className = 'row';
        row.innerHTML = '<span class="ts">' + esc(e.ts) + '</span>' +
                        '<span class="tag">' + esc(e.type) + '</span>' +
                        '<span class="msg">' + esc(e.line) + '</span>' +
                        '<span class="seq">#seq ' + e.seq + '</span>';
        feed.appendChild(row);
      }
      while (feed.children.length > 200) feed.removeChild(feed.firstChild);
      feed.scrollTop = feed.scrollHeight;
    }
  } catch (e) { frozen = true; }
  setTimeout(tick, 1000);
}
tick();
</script>
</body>
</html>"""


class Handler(BaseHTTPRequestHandler):
    def _send(self, status, body, ctype):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.client_address[0] not in ("127.0.0.1", "::1"):
            return self._send(403, "loopback only", "text/plain; charset=utf-8")
        u = urlparse(self.path)
        if u.path == "/":
            return self._send(200, BOARD_HTML, "text/html; charset=utf-8")
        if u.path == "/api/events":
            q = parse_qs(u.query)
            try:
                since = max(0, int(q.get("since", ["0"])[0]))
                limit = min(200, max(1, int(q.get("limit", ["60"])[0])))
            except ValueError:
                return self._send(400, '{"error":"bad params"}', "application/json")
            return self._send(200, json.dumps(snapshot(since, limit), ensure_ascii=False),
                              "application/json; charset=utf-8")
        return self._send(404, "not found", "text/plain; charset=utf-8")

    def log_message(self, fmt, *args):
        pass


class LocalServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def start(port=DEFAULT_PORT):
    srv = LocalServer(("127.0.0.1", port), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    print(f"[live] Local live activity board: http://127.0.0.1:{port} (loopback only; raw evidence never leaves this machine)", flush=True)
    return srv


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
