"""ByteClear SDK v0.1 — 签名回执（开源，MIT）

第三方 agent 接入即用：
    from byteclear_sdk import ReceiptEmitter
    em = ReceiptEmitter(agent="my-agent", signing_key="shared-secret")
    em.emit("browser.navigate", "https://example.com", claimed="opened page")

发出的 JSONL 可被 ByteClear 对账引擎与本地账本交叉验证。
自报永远标记 source="sdk" / confidence="self-reported"——不构成信任，只是可验证承诺。
"""
import hashlib
import hmac
import json
import os
import uuid
from datetime import datetime, timezone

SCHEMA_VERSION = "0.1"


def canonical(ev):
    """签名覆盖的规范字段（不含 sig 自身；detail 排序保证稳定）。"""
    base = {k: ev[k] for k in ("v", "id", "ts", "source", "confidence", "type", "subject")}
    base["detail"] = ev.get("detail", {})
    return json.dumps(base, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign(ev, key):
    return hmac.new(key.encode("utf-8"), canonical(ev), hashlib.sha256).hexdigest()


def verify(ev, key):
    expected = sign(ev, key)
    return hmac.compare_digest(expected, ev.get("sig", ""))


class ReceiptEmitter:
    def __init__(self, agent, signing_key, out=None):
        self.agent = agent
        self.key = signing_key
        self.out = out
        if out:
            os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)

    def emit(self, action_type, subject, claimed="", detail=None, ts=None):
        ev = {
            "v": SCHEMA_VERSION,
            "id": str(uuid.uuid4()),
            "ts": ts or datetime.now(timezone.utc).isoformat(),
            "source": "sdk",
            "confidence": "self-reported",
            "type": action_type,
            "subject": subject,
            "detail": {"agent": self.agent, "claimed": claimed, **(detail or {})},
        }
        ev["sig"] = sign(ev, self.key)
        line = json.dumps(ev, ensure_ascii=False)
        if self.out:
            with open(self.out, "a", encoding="utf-8") as f:
                f.write(line + "\n")
        return ev


def read_jsonl(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]
