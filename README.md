# ByteClear Workspace

> Independent third-party "AI action-receipt inbox / trust layer", not affiliated with any agent vendor.
> First principle: **the observer must be independent of the observed** (an agent's self-report is not proof).

## Project snapshot (2026-12-29)

| Item | Status |
|---|---|
| Brand | ByteClear (byte = machine layer + clear = transparent / legible / in the clear) |
| Primary domain | byteclear.dev ✅ registered ($8.20 first year / $12.20 renewal) |
| GitHub org | ByteClearLabs ✅ (`byteclear` slug taken; npm scope `@byteclearlabs`) |
| Open-source split | ✅ public repo `ByteClearLabs/byteclear-core` (19 MIT files: protocol / SDK / Ledger client); internal repo `ByteClearLabs/ByteClear` stays private (reconciliation engine / evidence cloud / compliance components / docs / src / ops) |
| Backend | ✅ Worker `byteclear-api` live (landing page + /healthz on byteclear.dev and www custom domains); CF free tier + external Postgres (Neon/Supabase) |
| Deploy | Local build + `wrangler login` + `wrangler deploy` (no CF Git build) |
| Email | ✅ Zoho hosts hello@byteclear.dev (alias on the speedcite.com org; DNS all green, send/receive loop verified); admin at mailadmin.zoho.com |
| Client | ✅ Ledger v0.2.13 installable EXE with one-click LAN sensor sharing (⇄ Share on LAN button + UDP auto-discovery + pair-code authorization proven via HMAC nonce, no CLI needed), `serve` daemon + local live activity board `http://127.0.0.1:8765` (PRIVATE BY DESIGN loopback Host/Origin guard, semantic activity layer, newest-first feed, amber warning rows, window geometry memory, one-click local `.webm` recording) + read-only local Chrome CDP attach; hash chain verified end-to-end |
| Gate observability | ✅ Worker KV endpoint `GET/POST /api/v1/gate` (anonymous fingerprint + counts only, client `gate --share` explicit opt-in, raw fields rejected) |
| Ops dashboard | ✅ `https://byteclear.dev/admin` (token-protected, D1 anonymous aggregates: visits/download conversion/four demand categories/sources + gate progress); token at `D:\X-Space\byteclear-账号\byteclear_admin_token.txt` |
| Strategy | Five-point final v2 (including open-source inversion), see docs/01 |
| Competitive window | "Trust inbox + local out-of-band capture + reconciliation" — three empty slots, 12–24 months |
| Gate | 12 weeks: >=1,000 installs, >=50 shared receipts, >=10 teams integrating SDK, >=3 enterprise inquiries — otherwise archive |

## Gate step 2 completeness (2026-12-29)

- ✅ Three out-of-band capture sources (process / clipboard / hot folders, `agent/bc_agent.py`)
- ✅ Hash-chain ledger + verify/tail/stats
- ✅ Rules timeline + shareable receipt (zero LLM, every line anchored to `#seq`)
- ✅ Dual-mode reconciliation v0 (CDP browser capture + SDK self-report simulation + red/yellow flag engine, `agent/bc_reconcile.py`, results chained)
- ✅ Protocol/SDK open source (carrier for gate metric 3), installable Ledger client & installer, local live activity board (live view / screen share)
- ✅ Browser layer attaches to the user's running Chrome (read-only CDP attach + ledger append), centralized install/receipt/SDK observability endpoint (KV + explicit opt-in)
- ✅ Ops dashboard `/admin` + anonymous visit/demand telemetry (D1 daily aggregates, token + HttpOnly session protection)
- ✅ Open-call example `examples/quickstart.py` + `Open call, in 5 lines` landing block; developer cold-email ammo pipeline `ops/coldmail_ammo.py` (modeled on gamariver, gateway autorun.trade, Webhook verification and suppression persistence closed loop); **2026-12-29 real small-batch trial of 12 emails** (clean 12/24 passed, queued=12 skipped=0, Webhook collected sent/open/click)
- ✅ SEO/GEO minimum set: `/robots.txt`, `/sitemap.xml`, `/llms.txt`, `/llms-full.txt` (full SDK source), `/protocol` (protocol v0.1 on own domain), `/examples` (full source + real expected output + Ledger quick start), `/assets/live-view.png` (same real local live board screenshot on the homepage) + `Organization`/`SoftwareApplication` JSON-LD; GCS sitemap submitted (2026-12-29)
- ✅ Coding-agent discoverability: public repo root `llms.txt` + `AGENTS.md` + GitHub topics; PyPI `byteclear-sdk` v0.1.2 published
- Remaining: real gate distribution and 12-week data review (engineering side is ready)

## Download and install (Ledger v0.2.13, Windows x64)

- Package: `byteclear-ledger-0.2.13-win64.zip` — primary channel `https://byteclear.dev/download/v0.2.13` (`/download` is an alias) (Cloudflare edge direct from KV key `download-v0.2.13`; GitHub Release is a backup, some networks return 404 on `github.com/releases`)
- Extract and right-click `install.bat` → **Run as administrator** (admin-mode kernel event consumption, no driver signing), auto-registers `ByteClearLedger` logon `serve` daemon.
- **Live board**: open `http://127.0.0.1:8765` in your browser (loopback only with Host/Origin guard, projectable for team discussions, incremental 1s refresh, zero LLM, no cloud).
- **Browser layer**: `browser-connect --guide` shows local Chrome CDP read-only attach steps; `serve` auto-attaches Chrome instances with a debug port and appends to the local ledger.
- Common commands: `byteclear.exe status | live | browser-connect | timeline --n 20 | receipt | gate [--share] | verify`
- Local data sovereignty: ledger / receipts / install_id all under `%LOCALAPPDATA%\ByteClear`; raw evidence never leaves this machine. See [installer/README.md](installer/README.md).

## Protocol and SDK (v0.1, MIT)

Public repo [`ByteClearLabs/byteclear-core`](https://github.com/ByteClearLabs/byteclear-core) (19 files; all landing-page GitHub links point here):
- `protocol/action-event-v0.1.schema.json` + `protocol/README.md` — open action-event protocol v0.1 (self-reports and observations share one fact format; source/confidence strictly bound)
- `sdk/python/byteclear_sdk.py` — Python SDK v0.1 (HMAC-SHA256 signed receipts, zero external dependencies; signature verification, tamper rejection and Schema all verified); also `pip install byteclear-sdk` (PyPI v0.1.2 published; v0.1.2 fixes the module docstring to state the ingest/reconciliation story accurately)
- `byteclear.py` / `agent/bc_agent.py` / `agent/bc_cdp.py` / `agent/bc_live.py` / `build.py` / `installer/` / `assets/` — installable Ledger client core (out-of-band capture + hash-chain ledger + live board + Windows installer)
- `examples/quickstart.py` — 5-line open-call example (SDK receipt signing and verification only; no closed-source reconciliation dependency)

Internal private repo `ByteClearLabs/ByteClear` (not public): `agent/bc_reconcile.py` (dual-mode reconciliation engine), `src/*` (Worker / dashboard / telemetry), `ops/coldmail_ammo.py`, `docs/01–05`, `wrangler.jsonc`.
`byteclear.py` uses an optional import for `bc_reconcile` so the public build runs standalone; official release packages never bundle closed-source modules.

## Document index

- [docs/01-核心战略-五点定稿.md](docs/01-核心战略-五点定稿.md) — product / technology / business model / moat / cold start (v2, includes open-source inversion)
- [docs/02-品牌与资产决策.md](docs/02-品牌与资产决策.md) — naming chain, domain decisions, GitHub org, email stack, infrastructure discipline
- [docs/03-竞争格局与威胁应对.md](docs/03-竞争格局与威胁应对.md) — three-ring competitor map, three empty slots, open-source inversion, competitor sentinel
- [docs/04-技术架构与基础设施.md](docs/04-技术架构与基础设施.md) — four-layer dual-mode architecture, $0 Cloudflare stack, wrangler skeleton, email config
- [docs/05-商业模式与冷启动.md](docs/05-商业模式与冷启动.md) — four revenue pillars, four GTM stages, 12-week gate

## Next steps (back-scheduled from the gate)

1. ✅ Landing page live (2026-12-29: Worker `byteclear-api`, `npx wrangler deploy`, byteclear.dev 200) + email stack complete ✅
2. ✅ Windows out-of-band capture MVP running (2026-12-29: `agent/bc_agent.py`, three admin-mode sources — process Win32_ProcessStart/StopTrace (ETW via WMI, no driver signing) + clipboard + hot folders via ReadDirectoryChangesW, 63 events captured, chain OK) + ✅ rules timeline & shareable receipt (timeline/receipt, zero LLM, anchored to `#seq`) + ✅ browser CDP capture → dual-mode reconciliation v0
3. ✅ Open action-event protocol + SDK (open source first to claim the standard slot) + ✅ installable Ledger client and Release package
4. ✅ Centralized install/receipt observability, browser layer attached to the user's main Chrome, open/closed split and clean public repo; next = real gate distribution and 12-week data collection
5. Deferred (trigger = heavy traffic or revenue > $50,000): byteclear.com acquisition (HugeDomains fixed $3,695), trademark registration (classes 9/42)

## Red-line discipline

- Infrastructure discipline: on any ByteClear touchpoint, components with visible DNS or holding user data use international infrastructure; Chinese carrier components are restricted to invisible internal tools.
- Platform UI never shows ads; "seeing" is never charged for; revenue lives in hosted backend and compliance layers.
- The whole project targets a global audience; no domestic ICP filing applies.
