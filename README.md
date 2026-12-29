# ByteClear Open

**See what your AI agents actually do.**

ByteClear is a local-first action ledger for AI agents. It observes real process, clipboard, file and browser activity on your own machine, writes an append-only SHA-256 hash-chained ledger, and renders a live activity view. Agents can also emit signed self-reports through the open protocol and Python SDK — self-reports are verifiable claims, never proof.

> Observer must be independent of the observed. Raw evidence never leaves your machine.

## What's open here (MIT)

| Component | Path | Description |
|---|---|---|
| Action Event Protocol v0.1 | `protocol/action-event-v0.1.schema.json`, `protocol/README.md` | Minimal shared fact format; `source`/`confidence` binding |
| Python SDK | `sdk/python/byteclear_sdk.py` | HMAC-SHA256 signed receipts, zero dependencies |
| Ledger client | `byteclear.py`, `agent/` | Windows side-channel capture + hash-chained SQLite ledger + rules-based timeline + local live view |
| Runnable example | `examples/quickstart.py` | 5-line open call, signature verification, tamper rejection |
| Windows installer | `installer/` | `install.bat` registers `serve` as a logon task |

Production reconciliation engine, evidence cloud and compliance components are closed-source and not part of this repository.

## Quick start

```bash
# 1. Emit signed receipts from your agent (no dependencies)
python examples/quickstart.py

# 2. Copy the SDK into your project
cp sdk/python/byteclear_sdk.py your_project/

# 3. Run the local Ledger client (Windows, administrator privileges for OS capture)
python byteclear.py status
python byteclear.py serve        # starts live view at http://127.0.0.1:8765
python byteclear.py timeline
python byteclear.py receipt
python byteclear.py verify
```

Ready-to-run Windows x64 build: [https://byteclear.dev/download](https://byteclear.dev/download)

```bat
installer\install.bat
```

### Chrome CDP (read-only attach to your own browser)

```bat
"C:\Program Files\Google\Chrome\Application\chrome.exe" --remote-debugging-port=9222 --user-data-dir="%LOCALAPPDATA%\ByteClear\chrome-profile"
byteclear.exe browser-connect --guide
byteclear.exe browser-connect --seconds 30 --ledger
```

## Open call (5 lines)

```python
from byteclear_sdk import ReceiptEmitter, verify
em = ReceiptEmitter(agent="my-agent", signing_key="shared-secret", out="receipts.jsonl")
ev = em.emit("browser.navigate", "https://example.com", claimed="opened page")
assert verify(ev, "shared-secret")
```

`source` is bound to `confidence`: `sdk` → `self-reported`, `observer.*` → `observed`. A self-report must never claim `observer.*`.

## Cost & privacy discipline

- Capture layer uses **zero LLM**; timeline is rules-based.
- Live view listens on `127.0.0.1` only.
- Ledger, receipts and `install_id` live in `%LOCALAPPDATA%\ByteClear` (or `agent/data` in source mode).
- No raw events, URLs, paths or clipboard contents are uploaded.

## Links

- Site & protocol overview: [https://byteclear.dev](https://byteclear.dev)
- Contact: [hello@byteclear.dev](mailto:hello@byteclear.dev)

## License

MIT — see `LICENSE`.
