# ByteClear 动作事件协议 v0.1

> 观察者必须独立于被观察者。agent 自报不构成信任，只是**可验证承诺**。

## 文件

- `action-event-v0.1.schema.json` — JSON Schema（自报与实录共用同一最小事实格式）
- `../sdk/python/byteclear_sdk.py` — Python SDK v0.1（HMAC-SHA256 签名回执，零外部依赖）
- `../byteclear.py` — Ledger 客户端核心（本机 OS/CDP 旁路实录 + 哈希链本地账本，MIT）

## 约定（不可破坏）

1. `source` 只允许 `sdk` / `observer.local` / `observer.app` / `observer.cdp`；**自报不得写 `observer.*`**，否则视为伪造。
2. `confidence` 与 `source` 强绑定：`sdk` → `self-reported`；`observer.*` → `observed`；远端签名回执经验证后为 `verifiable`。
3. `sig` 覆盖 `v/id/ts/source/confidence/type/subject/detail` 的规范序列化；任何字段被改即验签失败。
4. 本地优先：原始证据不出本机；云上只有哈希与元数据。
5. 成本红线：捕获层零 LLM，协议/SDK 纯计算无 token。

## 开放调用（5 行接入，MIT，零外部依赖）

```python
from byteclear_sdk import ReceiptEmitter, verify
em = ReceiptEmitter(agent="my-agent", signing_key="shared-secret", out="receipts.jsonl")
ev = em.emit("browser.navigate", "https://example.com", claimed="opened page")
assert verify(ev, "shared-secret")
```

- 安装：把 `sdk/python/byteclear_sdk.py` 拷入项目即可（无第三方依赖；后续提供 `@byteclearlabs` 包）。
- 输出：每行一个 JSON 对象写入 `receipts.jsonl`，字段遵循 `action-event-v0.1.schema.json`；`sig = HMAC_SHA256(signing_key, canonical(v|id|ts|source|confidence|type|subject|detail))`，任何字段被改即验签失败。
- 完整可运行示例：`python examples/quickstart.py`（发回执 → 验签 → 篡改拒收）。
- 网页可见示例：`https://byteclear.dev/` 的 `Open call, in 5 lines` 区块。

接入方发出 `receipts.jsonl`，与本机 OS/CDP 独立实录比对时的语义约定：
- 自报有、实录无 → 🚩红旗（信任警报）
- 实录有、自报无 → ⚠️黄旗（未自报动作）
- 偏差 = 审计线索，不判定意图；生产级对账引擎与合规出证属闭源收费组件。

## 版本

v0.1（2026-12-29）——协议先发开源，占标准位；兼容任何上游事实标准，退路是审计合规云。
