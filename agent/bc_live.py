"""
ByteClear local live activity board v0.2 — the first layer of the layered public message ("Watch them work").

Loopback only: raw evidence never leaves this machine, never goes to the cloud, zero LLM.
Reuses bc_agent.RULES; every line is anchored to a ledger #seq. Open http://127.0.0.1:8765 on a
shared screen or in team discussions.

Recording: one-click record of the on-screen activity into a local .webm video (deterministic
canvas stage + MediaRecorder). Recording happens entirely in the browser, stays on this machine,
and is never uploaded.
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
  #btn-rec { font:inherit; font-size:.85rem; font-weight:600; color:var(--text);
             background:var(--card); border:1px solid var(--line); border-radius:999px;
             padding:5px 16px; cursor:pointer; letter-spacing:.04em; }
  #btn-rec:hover { border-color:var(--accent); color:var(--accent); }
  #btn-rec.recording { border-color:#e5484d; color:#e5484d; }
  #rec-status { color:var(--dim); font-size:.8rem; }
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
  #stage { position:fixed; left:-9999px; top:0; }
  @media (max-width:760px) { .kpis { grid-template-columns:repeat(2,minmax(0,1fr)); }
    .row .tag { min-width:0; } .hint { margin-left:0; } }
</style>
</head>
<body>
<main>
  <header>
    <h1>Byte<span>Clear</span> · Live Activity</h1>
    <span class="badge">LOCAL ONLY · 127.0.0.1</span>
    <button id="btn-rec" title="Record the live view to a local .webm video (stays on this machine)">&#9679; Record</button>
    <span id="rec-status"></span>
    <span class="hint">Raw evidence never leaves this machine · Zero LLM</span>
  </header>
  <div class="kpis">
    <div class="kpi"><div class="v" id="k-total">0</div><div class="k">Events</div></div>
    <div class="kpi"><div class="v" id="k-proc">0</div><div class="k">Process starts</div></div>
    <div class="kpi"><div class="v" id="k-clip">0</div><div class="k">Clipboard writes</div></div>
    <div class="kpi"><div class="v" id="k-chain">OK</div><div class="k">SHA-256 chain</div></div>
  </div>
  <div class="feed" id="feed"><div class="empty">Waiting for local agent activity…</div></div>
  <footer>Deterministic rules · every line anchored to ledger #seq · recording stays on this machine · <a href="/api/events" style="color:#4da3ff">/api/events</a></footer>
</main>
<canvas id="stage" width="1280" height="720"></canvas>
<script>
let since = 0, frozen = false;
const feed = document.getElementById('feed');
const rowsBuf = [];
const stats = { total: 0, proc: 0, clip: 0, chain: 'OK' };
function esc(s) { return String(s).replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c])); }
async function tick() {
  if (frozen) return;
  try {
    const r = await fetch('/api/events?since=' + since + '&limit=80', {cache:'no-store'});
    const d = await r.json();
    since = d.latest_seq;
    stats.total = d.total;
    stats.proc = d.by_type['process.start'] || 0;
    stats.clip = d.by_type['clipboard.write'] || 0;
    stats.chain = d.chain;
    document.getElementById('k-total').textContent = d.total;
    document.getElementById('k-proc').textContent = stats.proc;
    document.getElementById('k-clip').textContent = stats.clip;
    document.getElementById('k-chain').textContent = d.chain;
    if (d.events.length) {
      if (feed.querySelector('.empty')) feed.innerHTML = '';
      for (const e of d.events) {
        rowsBuf.push(e);
        const row = document.createElement('div'); row.className = 'row';
        row.innerHTML = '<span class="ts">' + esc(e.ts) + '</span>' +
                        '<span class="tag">' + esc(e.type) + '</span>' +
                        '<span class="msg">' + esc(e.line) + '</span>' +
                        '<span class="seq">#seq ' + e.seq + '</span>';
        feed.appendChild(row);
      }
      while (rowsBuf.length > 40) rowsBuf.shift();
      while (feed.children.length > 200) feed.removeChild(feed.firstChild);
      feed.scrollTop = feed.scrollHeight;
    }
  } catch (e) { frozen = true; }
  setTimeout(tick, 1000);
}
tick();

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
  ctx.fillStyle = '#0e1420'; ctx.fillRect(0, 0, W, H);
  ctx.strokeStyle = '#25334d'; ctx.lineWidth = 2;
  ctx.strokeRect(1, 1, W - 2, H - 2);
  // Header
  ctx.textBaseline = 'alphabetic';
  ctx.font = '700 40px "Segoe UI", Roboto, sans-serif';
  ctx.fillStyle = '#e8edf5'; ctx.fillText('Byte', 44, 78);
  ctx.fillStyle = '#4da3ff'; ctx.fillText('Clear', 44 + ctx.measureText('Byte').width, 78);
  ctx.font = '400 26px "Segoe UI", Roboto, sans-serif';
  ctx.fillStyle = '#e8edf5'; ctx.fillText('· Live Activity', 44 + ctx.measureText('ByteClear').width + 14, 76);
  ctx.font = '600 15px "Segoe UI", Roboto, sans-serif';
  ctx.strokeStyle = '#4da3ff'; ctx.fillStyle = '#4da3ff';
  ctx.strokeRect(640, 48, 220, 34);
  ctx.fillText('LOCAL ONLY · 127.0.0.1', 664, 71);
  ctx.font = '400 15px "Segoe UI", Roboto, sans-serif';
  ctx.fillStyle = '#5a6a82';
  ctx.fillText('Raw evidence never leaves this machine · Zero LLM', 900, 70);
  // KPI cards
  const kpis = [[String(stats.total), 'EVENTS'], [String(stats.proc), 'PROCESS STARTS'],
                [String(stats.clip), 'CLIPBOARD WRITES'], [stats.chain, 'SHA-256 CHAIN']];
  const kw = (W - 88 - 36) / 4;
  kpis.forEach((k, i) => {
    const x = 44 + i * (kw + 12);
    ctx.fillStyle = '#161f30'; ctx.fillRect(x, 108, kw, 96);
    ctx.strokeStyle = '#25334d'; ctx.strokeRect(x, 108, kw, 96);
    ctx.font = '700 40px "Segoe UI", Roboto, sans-serif';
    ctx.fillStyle = '#4da3ff'; ctx.fillText(k[0], x + 20, 156);
    ctx.font = '600 13px "Segoe UI", Roboto, sans-serif';
    ctx.fillStyle = '#8fa0b8'; ctx.fillText(k[1], x + 20, 186);
  });
  // Feed card
  ctx.fillStyle = '#161f30'; ctx.fillRect(44, 226, W - 88, H - 226 - 60);
  ctx.strokeStyle = '#25334d'; ctx.strokeRect(44, 226, W - 88, H - 226 - 60);
  const rows = rowsBuf.slice(-12);
  ctx.font = '400 17px ui-monospace, Consolas, monospace';
  rows.forEach((e, i) => {
    const y = 266 + i * 36;
    ctx.fillStyle = '#5a6a82'; ctx.fillText(String(e.ts), 66, y);
    ctx.fillStyle = '#4da3ff'; ctx.fillText(String(e.type), 262, y);
    ctx.fillStyle = '#e8edf5'; ctx.fillText(String(e.line).slice(0, 76), 470, y);
    ctx.fillStyle = '#5a6a82'; ctx.fillText('#seq ' + e.seq, W - 160, y);
  });
  if (!rows.length) {
    ctx.fillStyle = '#5a6a82';
    ctx.font = '400 19px "Segoe UI", Roboto, sans-serif';
    ctx.fillText('Waiting for local agent activity…', 76, 320);
  }
  // Footer
  ctx.font = '400 14px "Segoe UI", Roboto, sans-serif';
  ctx.fillStyle = '#5a6a82';
  ctx.fillText('Deterministic rules · every line anchored to ledger #seq', 44, H - 28);
  // REC pill
  if (recorder && recorder.state === 'recording') {
    ctx.fillStyle = '#e5484d';
    ctx.beginPath(); ctx.arc(W - 232, 62, 9, 0, Math.PI * 2); ctx.fill();
    ctx.font = '700 17px "Segoe UI", Roboto, sans-serif';
    ctx.fillStyle = '#e5484d';
    ctx.fillText('REC ' + fmtClock(recElapsed), W - 214, 68);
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
