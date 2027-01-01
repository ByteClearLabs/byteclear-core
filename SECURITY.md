# Security Policy

## Reporting a vulnerability

Please report security issues **privately** to **hello@byteclear.dev**.
Do not open a public GitHub issue for anything that could expose user data
or allow another process or web page to manipulate the local board.

Include the affected component (desktop client, local board / MCP endpoint,
SDK, or website), the repository revision you read or tested, and a short
reproduction. We aim to acknowledge within a few days and will credit
reporters who want credit.

## Scope

- `agent/bc_live.py` local board and MCP endpoint (`127.0.0.1:8765`)
- Windows desktop client (`byteclear.py`, capture, ledger, exports)
- `byteclear_sdk.py` Action Event Protocol SDK
- `byteclear.dev` website endpoints

Out of scope: findings that require an attacker to already have local
administrator rights, or issues solely in third-party dependencies without a
demonstrated impact on ByteClear.
