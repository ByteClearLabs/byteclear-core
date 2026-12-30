"""ByteClear open-call quickstart v0.1 (zero external dependencies; run directly).

Demonstrates:
  1) A third-party agent emits HMAC-SHA256 signed self-reports via the Python SDK (receipts.jsonl)
  2) Signature verification and tamper rejection
  3) Canonical serialized fields aligned with protocol v0.1

Run: python examples/quickstart.py
"""
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "sdk", "python"))

from byteclear_sdk import ReceiptEmitter, read_jsonl, verify  # noqa: E402

KEY = "shared-secret"


def main():
    tmp = os.path.join(tempfile.gettempdir(), "byteclear-quickstart-receipts.jsonl")
    if os.path.exists(tmp):
        os.remove(tmp)

    # Agent side: emit signed self-reports (source=sdk, confidence=self-reported)
    em = ReceiptEmitter(agent="my-agent", signing_key=KEY, out=tmp)
    em.emit("browser.navigate", "https://example.com", claimed="opened page")
    em.emit("browser.navigate", "https://example.org/features", claimed="opened page")
    em.emit("file.download", "report.pdf", claimed="downloaded file")

    receipts = read_jsonl(tmp)
    assert all(verify(ev, KEY) for ev in receipts), "signature check failed"
    tampered = dict(receipts[0])
    tampered["subject"] = "https://evil.example"
    assert not verify(tampered, KEY), "tamper must be rejected"

    print("=== ByteClear Open-Call Quickstart ===")
    print(f"SDK signed receipts: {len(receipts)} (signature OK, tamper rejected OK) -> {tmp}")
    for ev in receipts:
        print(f"  {ev['source']:<4} {ev['confidence']:<14} {ev['type']:<18} {ev['subject']}")
    print("\nNote: self-reports are not proof, only verifiable promises; raw evidence never leaves this machine.")
    print("For local out-of-band capture + hash-chain ledger, see byteclear.py; the production reconciliation engine is closed-source.")


if __name__ == "__main__":
    main()
