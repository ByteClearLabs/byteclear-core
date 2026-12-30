# ByteClear Ledger v0.1.6 — Windows Installation

> The observer must be independent of the observed. Local out-of-band capture; raw evidence never leaves this machine.

## Where it installs

Everything lives under `%LOCALAPPDATA%\ByteClear` (type that path into Explorer's address bar, or run `%LOCALAPPDATA%\ByteClear\byteclear.exe status`):

- `byteclear.exe` — the program
- `ledger.db` — your local ledger
- `receipts\` — exported receipts
- Desktop: the installer creates a **ByteClear Live** shortcut

Note: double-clicking `byteclear.exe` directly shows a welcome screen with install paths and quick commands (it is a console program, not a double-click GUI).

## Install

1. Extract `byteclear-ledger-0.1.6-win64.zip` (contains `byteclear.exe`, `install.bat`, `uninstall.bat`).
2. Right-click `install.bat` → **Run as administrator**.
   - Admin privileges are used to consume Windows kernel ETW process events (no driver signing required); no kernel driver is installed.
   - The installer copies `byteclear.exe` to `%LOCALAPPDATA%\ByteClear`, creates a **ByteClear Live** desktop shortcut (opens the live board in your browser), and registers the `ByteClearLedger` logon auto-start task (`serve` daemon, restarts the capture window every 300s).

## Live activity board (screen share / team discussion)

When the `serve` daemon starts, it also opens a local live activity board: open **http://127.0.0.1:8765** in your browser to project it. It refreshes incrementally every second with current agent activity and the rules timeline, every line anchored to `#seq`. Reads only the local ledger, zero LLM, no cloud; loopback only, unreachable from LAN or the public internet. To start only the board (without capture): `byteclear.exe live --port 8765`.

**Recording**: click **● Record** on the board to record the live view into a local `.webm` video (deterministic canvas stage, `video/webm` via MediaRecorder). Click **■ Stop & save** to save `byteclear-live-recording-<timestamp>.webm` through the browser download dialog. Recording happens entirely in the browser and never leaves this machine — no upload, no cloud, no LLM.

## Attach to your running Chrome (browser-layer out-of-band capture)

`serve` automatically discovers local Chrome instances with a CDP debugging port and silently attaches read-only; if none is found, run `byteclear.exe browser-connect --guide` for instructions. Chrome 136+ forbids `--remote-debugging-port` on the default user-data-dir, so a dedicated profile is required:

```bat
"C:\Program Files\Google\Chrome\Application\chrome.exe" --remote-debugging-port=9222 --user-data-dir="%LOCALAPPDATA%\ByteClear\chrome-profile"
byteclear.exe browser-connect --seconds 30 --ledger
```

Read-only subscription to `Page.frameNavigated` / `Network.requestWillBeSent`, no script injection; observed events are appended to the local hash-chain ledger and raw URLs never leave this machine.

## Common commands

Run from `%LOCALAPPDATA%\ByteClear` (or add that folder to PATH):

```bat
byteclear.exe status
byteclear.exe live
byteclear.exe browser-connect --guide
byteclear.exe timeline --n 20
byteclear.exe receipt
byteclear.exe gate
byteclear.exe gate --share
byteclear.exe verify
```

`gate --share` is **explicit opt-in** anonymous usage metrics: it sends only SHA-256(install_id), receipt counts and event-type counts — no raw events, URLs, previews or paths. Public aggregate: `https://byteclear.dev/api/v1/gate`.

- `status`: install_id, event count, receipt count, chain integrity, local data directory.
- `timeline`: human-readable rules-engine timeline, every line anchored to `#seq`, zero LLM.
- `receipt`: export a shareable action receipt (statistics and chain-tail hash only, no raw evidence).
- `gate`: print local install and usage metrics as JSON.
- `verify`: recompute the SHA-256 hash chain event by event.

## Capture scope and privacy

- Process start/stop: `Win32_ProcessStartTrace` / `StopTrace` (WMI consumption of kernel ETW channels).
- Clipboard: SHA-256, length and 80-char preview only; full text is never stored.
- Hot folders: created/modified/deleted in Desktop / Documents / Downloads; temporary files filtered, 2s debounce.
- Ledger and receipts live in `%LOCALAPPDATA%\ByteClear`; the cloud never receives raw events.

## Uninstall

Right-click `uninstall.bat` → **Run as administrator**. Removes only the scheduled task and EXE copy; keeps the local ledger and receipts.

## Open source and protocol

- Open action-event protocol: `protocol/action-event-v0.1.schema.json`
- Python SDK (HMAC-SHA256 signed receipts): `sdk/python/byteclear_sdk.py`
- License: MIT · Site: https://byteclear.dev · Contact: hello@byteclear.dev
