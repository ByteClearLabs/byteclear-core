# ByteClear Action Event Protocol v0.1

> The observer must be independent of the observed. An agent's self-report is not proof, only a **verifiable promise**.

## Files

- `action-event-v0.1.schema.json` — JSON Schema (self-reports and observations share one minimal fact format)
- `../sdk/python/byteclear_sdk.py` — Python SDK v0.1 (HMAC-SHA256 signed receipts, zero external dependencies)
- `../byteclear.py` — Ledger client core (local OS/CDP out-of-band capture + hash-chain local ledger, MIT)

## Invariants (must never be broken)

1. `source` is restricted to `sdk` / `observer.local` / `observer.app` / `observer.cdp`; **self-reports must never use `observer.*`** — that is forgery.
2. `confidence` is strictly bound to `source`: `sdk` → `self-reported`; `observer.*` → `observed`; verified remote signed receipts → `verifiable`.
3. `sig` covers the canonical serialization of `v/id/ts/source/confidence/type/subject/detail`; any modified field invalidates the signature.
4. Local first: raw evidence never leaves this machine; only hashes and metadata reach the cloud.
5. Cost red line: zero LLM in the capture layer; the protocol and SDK are pure computation with no tokens.

## Open call (5 lines to integrate, MIT, zero dependencies)

```python
from byteclear_sdk import ReceiptEmitter, verify
em = ReceiptEmitter(agent="my-agent", signing_key="shared-secret", out="receipts.jsonl")
ev = em.emit("browser.navigate", "https://example.com", claimed="opened page")
assert verify(ev, "shared-secret")
```

- Install: copy `sdk/python/byteclear_sdk.py` into your project (no third-party dependencies; also available as `pip install byteclear-sdk`).
- Output: one JSON object per line in `receipts.jsonl`, conforming to `action-event-v0.1.schema.json`; `sig = HMAC_SHA256(signing_key, canonical(v|id|ts|source|confidence|type|subject|detail))`, any modified field invalidates the signature.
- Full runnable example: `python examples/quickstart.py` (emit → verify → tamper rejected).
- Web-visible example: the `Open call, in 5 lines` block on `https://byteclear.dev/`.

Semantics when comparing `receipts.jsonl` against independent local OS/CDP observations:
- Self-reported with no observation → 🚩 red flag (trust alert)
- Observed with no self-report → ⚠️ yellow flag (unreported action)
- Deviation = audit lead, never a verdict on intent; the production reconciliation engine and compliance attestations are closed-source paid components.

## Version

v0.1 (2026-12-29) — protocol released first as open source to claim the standard slot; compatible with any upstream fact standard, with an audit/compliance cloud as the fallback path.
