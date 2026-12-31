"""ByteClear SDK v0.1 — signed receipts (open source, MIT).

Drop-in for third-party agents:
    from byteclear_sdk import ReceiptEmitter
    em = ReceiptEmitter(agent="my-agent", signing_key="shared-secret")
    em.emit("browser.navigate", "https://example.com", claimed="opened page")

Events follow the open Action Event Protocol v0.1 (protocol/ in byteclear-core), so any
ledger-compatible tool can ingest the JSONL. The demo reconciliation engine (byteclear.py
reconcile-demo) shows how self-reports are cross-checked against observed side-channel events;
production cross-checks run server-side and are closed-source.
Self-reports are always tagged source="sdk" / confidence="self-reported" — not proof,
only verifiable promises.
"""
import hashlib
import hmac
import json
import os
import uuid
from datetime import datetime, timezone

SCHEMA_VERSION = "0.1"


def canonical(ev):
    """Canonical field set covered by the signature (excludes sig itself; detail sorted for stability)."""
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


def _cert_slugify(s):
    import re
    return re.sub(r"[^a-z0-9]+", "-", str(s).lower()).strip("-")[:40] or "agent"


def apply_certification(agent, vendor, url, contact, marker="", permissions=None,
                        declares=None, api="https://byteclear.dev"):
    """Step 1 — apply for certification. Returns the server response with the
    certification token (shown once; store it). Beta: the first 100 agents are free."""
    import urllib.request
    body = json.dumps({"agent": agent, "vendor": vendor, "url": url, "contact": contact,
                       "marker": marker or "", "permissions": permissions or {},
                       "declares": declares or []}).encode("utf-8")
    req = urllib.request.Request(api.rstrip("/") + "/api/v1/certify/apply", data=body,
                                 method="POST",
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read().decode())


def submit_evidence(token, report, api="https://byteclear.dev"):
    """Step 2 — submit a signed certification evidence report (API-first: usable from
    CI, another agent, or a vendor cloud integration). The report carries agent version,
    exe fingerprint (signature stamp), observed permission scope and the capture window.
    Server auto-decision: observed scope within the declared matrix -> CERTIFIED.
    Returns the server decision."""
    import urllib.request
    report = dict(report or {})
    report.setdefault("slug", _cert_slugify(report.get("agent", "")))
    canonical = json.dumps(report, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    sig = hmac.new(token.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()
    body = json.dumps({"slug": report["slug"], "token": token,
                       "report": report, "sig": sig}).encode("utf-8")
    req = urllib.request.Request(api.rstrip("/") + "/api/v1/certify/evidence", data=body,
                                 method="POST",
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read().decode())
