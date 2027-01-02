"""
ByteClear local Chrome CDP out-of-band capture v0.1 (read-only subscription; no script injection, no agent cooperation required).

This module attaches to the user's *already running local Chrome*, records actual navigations and network
requests read-only, and can append them to the local hash-chain ledger (no separate headless browser).

Chrome 136+ constraint: the default user-data-dir forbids --remote-debugging-port; a dedicated
--user-data-dir is required.
"""
import json
import os
import threading
import time
import urllib.request

CANDIDATE_PORTS = (9222, 9223, 9224, 9333, 9229)
CHROME_WIN = r"C:\Program Files\Google\Chrome\Application\chrome.exe"


def probe(port):
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/version", timeout=0.6) as r:
            d = json.loads(r.read().decode())
            return "Browser" in d
    except Exception:
        return False


def discover():
    """Find local debugging ports with CDP enabled."""
    return [p for p in CANDIDATE_PORTS if probe(p)]


def targets(port):
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/list", timeout=3) as r:
        return [t for t in json.loads(r.read().decode())
                if t.get("type") == "page" and t.get("webSocketDebuggerUrl")]


def guide():
    profile = os.path.join(os.environ.get("LOCALAPPDATA", os.path.expanduser("~")), "ByteClear", "chrome-profile")
    print("[cdp] No local Chrome debugging port found. To attach to your running Chrome:")
    print("  1) Quit Chrome completely (all windows)")
    print(f'  2) Launch with a dedicated profile: "{CHROME_WIN}" --remote-debugging-port=9222 --user-data-dir="{profile}"')
    print("     (Chrome 136+ forbids debugging on the default profile; a separate profile keeps extensions and sessions)")
    print("  3) Run byteclear.exe browser-connect --seconds 30 --ledger")
    print("  4) Open byteclear.exe live or http://127.0.0.1:8765 for the live view")
    print("  Note: read-only CDP subscription only; raw URLs are written to the local ledger and never leave this machine.")
    return False


class _Pump:
    """Single CDP receive pump per target (prevents rpc and event collector from competing on ws.recv)."""

    def __init__(self, ws_url):
        import websocket
        self.ws = websocket.create_connection(ws_url, timeout=5)
        self.ws.settimeout(0.4)
        self.mid = 0
        self.responses = {}
        self.events = []
        self.alive = True

    def rpc(self, method, params=None, timeout=5):
        import websocket
        self.mid += 1
        i = self.mid
        self.ws.settimeout(3)
        self.ws.send(json.dumps({"id": i, "method": method, "params": params or {}}))
        deadline = time.time() + timeout
        while time.time() < deadline:
            if i in self.responses:
                return self.responses.pop(i)
            try:
                msg = json.loads(self.ws.recv())
            except websocket.WebSocketTimeoutException:
                continue
            if msg.get("id") == i:
                return msg
            if "method" in msg:
                self.events.append(msg)
            elif "id" in msg:
                self.responses[msg["id"]] = msg
        self.ws.settimeout(0.4)
        raise TimeoutError(method)

    def pump(self, seconds):
        import websocket
        self.ws.settimeout(0.4)
        deadline = time.time() + seconds
        while time.time() < deadline and self.alive:
            try:
                msg = json.loads(self.ws.recv())
            except websocket.WebSocketTimeoutException:
                continue
            except Exception:
                break
            if "method" in msg:
                self.events.append(msg)
            elif "id" in msg:
                self.responses[msg["id"]] = msg
        self.alive = False
        try:
            self.ws.close()
        except Exception:
            pass


def capture(seconds=15, port=None, ledger=False, url=None):
    """Attach to local Chrome, read-only capture of navigations/network requests; ledger=True writes to the local hash-chain ledger."""
    ports = [port] if port else discover()
    if not ports:
        guide()
        return []
    port = ports[0]
    tabs = targets(port)
    if not tabs:
        print("[cdp] Debug port available, but no open tabs")
        return []
    pumps = []
    for t in tabs:
        try:
            p = _Pump(t["webSocketDebuggerUrl"])
            p.rpc("Page.enable")
            p.rpc("Network.enable")
            pumps.append(p)
        except Exception:
            continue
    if not pumps:
        print("[cdp] Unable to subscribe to any tab")
        return []
    if url:
        try:
            pumps[0].rpc("Page.navigate", {"url": url})
        except Exception:
            pass
    print(f"[cdp] Attached to local Chrome :{port} ({len(pumps)} tabs, read-only subscription {seconds}s)")
    threads = [threading.Thread(target=p.pump, args=(seconds,), daemon=True) for p in pumps]
    for th in threads:
        th.start()
    for th in threads:
        th.join(timeout=seconds + 5)

    acts = []
    seen = set()
    for p in pumps:
        for m in p.events:
            if m["method"] == "Page.frameNavigated":
                u = m["params"]["frame"].get("url", "")
                if u.startswith("http") and (u, "navigate") not in seen:
                    seen.add((u, "navigate"))
                    acts.append({"type": "navigate", "subject": u[:200]})
            elif m["method"] == "Network.requestWillBeSent":
                u = m["params"]["request"].get("url", "")
                if u.startswith("http") and (u, "request") not in seen:
                    seen.add((u, "request"))
                    acts.append({"type": "request", "subject": u[:200]})
    if ledger and acts:
        import bc_agent
        con = bc_agent.open_ledger()
        try:
            for a in acts:
                ev = {
                    "ts": bc_agent.now_iso(),
                    "type": "browser.navigate" if a["type"] == "navigate" else "browser.request",
                    "subject": a["subject"],
                    "detail": {"source": "observer.cdp", "confidence": "observed", "port": port},
                }
                bc_agent.append_event(con, ev)
            ok, msg = bc_agent.verify_chain(con)
            print(f"[cdp] Appended {len(acts)} events to local ledger ({msg})")
        finally:
            con.close()
    return acts


def background_loop(interval=60):
    """Silent daemon used by serve: periodically attach read-only when a local CDP port is discovered."""
    while True:
        ports = discover()
        if ports:
            try:
                capture(40, port=ports[0], ledger=True)
            except Exception as e:
                print(f"[cdp] Background attach skipped: {e}", flush=True)
        time.sleep(interval)
