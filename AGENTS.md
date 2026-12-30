# AGENTS.md — ByteClear Open

Instructions for coding agents working in this repository or integrating the ByteClear SDK.

## Product boundary (read first)
- **Observer must be independent of the observed.** An agent's own report is testimony, not evidence.
- `sdk/python/byteclear_sdk.py` emits HMAC-SHA256 signed self-reports (`source="sdk"`, `confidence="self-reported"`). It does **not** render a live view, does **not** capture OS/browser activity, and does **not** add "visualization" to an agent.
- Live activity (`agent/bc_live.py`, `http://127.0.0.1:8765`), OS/browser side-channel capture (`agent/bc_agent.py`, `agent/bc_cdp.py`) and the SHA-256 hash-chained ledger come from the standalone **ByteClear Ledger** client (`byteclear.py`). Visualizing what an agent does requires no SDK integration at all.
- Production reconciliation engine, evidence cloud and compliance components are closed-source and intentionally absent from this repo. Do not attempt to implement or reference closed-source modules (`bc_reconcile`) as dependencies.

## Install
- `pip install byteclear-sdk` (v0.1.1, MIT, zero dependencies) or copy `sdk/python/byteclear_sdk.py` directly.

## Conventions
- Protocol v0.1 schema: `protocol/action-event-v0.1.schema.json`. `source` and `confidence` are strictly bound; never emit `observer.*` from SDK code.
- Signature covers canonical `v|id|ts|source|confidence|type|subject|detail` with `HMAC_SHA256(signing_key, ...)`. Never change canonicalization in a backwards-incompatible way.
- Zero external dependencies on the capture path and in the SDK; capture layer uses **zero LLM**; timeline is deterministic rules with every line anchored to `#seq`.
- Local-first: raw evidence, receipts and `install_id` stay under `%LOCALAPPDATA%\ByteClear` (or `agent/data` in source mode). Never upload raw events, URLs, paths or clipboard contents.
- License: MIT (`LICENSE`).

## Verification
```bash
python examples/quickstart.py      # emits 3 signed receipts, verifies, rejects tampering
python byteclear.py status         # install_id, event count, chain integrity
python byteclear.py verify         # verify full SHA-256 hash chain
python byteclear.py timeline       # deterministic rules timeline
python byteclear.py receipt        # export shareable receipt (stats + chain-tail hash only)
```

## External docs
- https://byteclear.dev/llms.txt — concise canonical facts
- https://byteclear.dev/llms-full.txt — full SDK source + example + protocol context
- https://byteclear.dev/examples — runnable example with expected output
- https://byteclear.dev/protocol — protocol v0.1
- Contact: hello@byteclear.dev
