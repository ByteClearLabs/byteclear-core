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
import sys
import threading
import time
import uuid
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(sys.executable if getattr(sys, "frozen", False) else __file__))
sys.path.insert(0, os.path.join(HERE, "agent"))

import bc_agent
import bc_cdp
import bc_live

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


def serve(port=bc_live.DEFAULT_PORT):
    """Continuous daemon: local live board + restart the capture window every 300s (avoids silent long-lived WMI subscription expiry)."""
    print("[serve] ByteClear Ledger daemon started (raw evidence never leaves this machine)", flush=True)
    bc_live.start(port)
    threading.Thread(target=bc_cdp.background_loop, daemon=True).start()
    while True:
        try:
            bc_agent.capture(300)
        except Exception as e:
            print(f"[serve] Capture window error: {e}", flush=True)
        time.sleep(1)


def live(port=bc_live.DEFAULT_PORT):
    """Start the local live activity board and present it in a native client window
    (pywebview / WebView2); falls back to the default browser when unavailable.
    Reads the existing ledger; no capture. Blocks until the window is closed."""
    srv = bc_live.start(port)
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
 ByteClear Ledger v0.1.9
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
   byteclear.exe gate --share      opt-in anonymous usage metrics

 Replay/export window: 30 minutes free; extended windows are free during the
 beta — email hello@byteclear.dev for a license key.
 Raw evidence never leaves this machine. Full guide: README.md
============================================================
"""


def welcome():
    print(WELCOME.format(dest=DATA_DIR, ledger=bc_agent.LEDGER_DB))
    try:
        input("Press Enter to close this window...")
    except EOFError:
        pass



def main():
    ap = argparse.ArgumentParser(description="ByteClear Ledger v0.1.9")
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("status")
    a = sub.add_parser("activate")
    a.add_argument("--key", required=True,
                   help="Organization license key (enables extended replay/export windows)")
    g = sub.add_parser("gate"); g.add_argument("--share", action="store_true",
        help="Explicit opt-in: upload only an anonymous install fingerprint and counts to the anonymous metrics endpoint")
    s = sub.add_parser("serve"); s.add_argument("--port", type=int, default=bc_live.DEFAULT_PORT)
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
    args = ap.parse_args()
    if not args.cmd:
        welcome()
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
