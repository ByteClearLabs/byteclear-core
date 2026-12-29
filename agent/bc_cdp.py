"""
ByteClear 本机 Chrome CDP 旁路接入 v0.1（只读订阅，不注入脚本，不依赖 agent 配合）

本模块 attach 到用户**本机已运行的 Chrome**，只读实录真实导航与网络请求，可写入本地哈希链账本（不启动独立 headless 浏览器）。

Chrome 136+ 约束：默认用户数据目录禁止 --remote-debugging-port，必须使用独立 --user-data-dir。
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
    """发现本机已开启 CDP 的调试端口"""
    return [p for p in CANDIDATE_PORTS if probe(p)]


def targets(port):
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/list", timeout=3) as r:
        return [t for t in json.loads(r.read().decode())
                if t.get("type") == "page" and t.get("webSocketDebuggerUrl")]


def guide():
    profile = os.path.join(os.environ.get("LOCALAPPDATA", os.path.expanduser("~")), "ByteClear", "chrome-profile")
    print("[cdp] 未发现本机 Chrome 调试端口。要接入你正在用的 Chrome：")
    print("  1) 完全退出 Chrome（所有窗口）")
    print(f'  2) 用独立 profile 启动："{CHROME_WIN}" --remote-debugging-port=9222 --user-data-dir="{profile}"')
    print("     （Chrome 136+ 禁止默认 profile 带调试端口；独立 profile 可保留扩展与登录态）")
    print("  3) 运行 byteclear.exe browser-connect --seconds 30 --ledger")
    print("  4) 打开 byteclear.exe live 或 http://127.0.0.1:8765 实时查看")
    print("  说明：仅只读订阅 CDP 事件，原始 URL 只写本机账本，不出本机。")
    return False


class _Pump:
    """单 target 的 CDP 单一接收泵（避免 rpc 与事件 collector 抢 ws.recv）"""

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
    """attach 本机 Chrome，只读采集导航/网络请求；ledger=True 时写本地哈希链账本"""
    ports = [port] if port else discover()
    if not ports:
        guide()
        return []
    port = ports[0]
    tabs = targets(port)
    if not tabs:
        print("[cdp] 调试端口可用，但没有打开的标签页")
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
        print("[cdp] 无法订阅任何标签页")
        return []
    if url:
        try:
            pumps[0].rpc("Page.navigate", {"url": url})
        except Exception:
            pass
    print(f"[cdp] attach 本机 Chrome :{port}（{len(pumps)} 个标签页，只读订阅 {seconds}s）")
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
            print(f"[cdp] 写入本地账本 {len(acts)} 条（{msg}）")
        finally:
            con.close()
    return acts


def background_loop(interval=60):
    """供 serve 调用的静默守护：发现本机 CDP 端口则周期性只读 attach"""
    while True:
        ports = discover()
        if ports:
            try:
                capture(40, port=ports[0], ledger=True)
            except Exception as e:
                print(f"[cdp] 后台 attach 跳过：{e}", flush=True)
        time.sleep(interval)
