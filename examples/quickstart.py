"""ByteClear 开放调用示例 v0.1（零外部依赖，直接运行）

演示：
  1) 第三方 agent 用 Python SDK 发出 HMAC-SHA256 签名自报（receipts.jsonl）
  2) 验签 + 防篡改验证
  3) 规范化序列化字段与协议 v0.1 对齐

运行：python examples/quickstart.py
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

    # agent 侧发签名回执（自报，source=sdk / confidence=self-reported）
    em = ReceiptEmitter(agent="my-agent", signing_key=KEY, out=tmp)
    em.emit("browser.navigate", "https://example.com", claimed="opened page")
    em.emit("browser.navigate", "https://example.org/features", claimed="opened page")
    em.emit("file.download", "report.pdf", claimed="downloaded file")

    receipts = read_jsonl(tmp)
    assert all(verify(ev, KEY) for ev in receipts), "signature check failed"
    tampered = dict(receipts[0])
    tampered["subject"] = "https://evil.example"
    assert not verify(tampered, KEY), "tamper must be rejected"

    print("═══ ByteClear 开放调用示例 ═══")
    print(f"SDK 签名回执：{len(receipts)} 条（验签 OK，篡改拒收 OK）→ {tmp}")
    for ev in receipts:
        print(f"  {ev['source']:<4} {ev['confidence']:<14} {ev['type']:<18} {ev['subject']}")
    print("\n口径：自报不构成信任，只是可验证承诺；原始证据不出本机。")
    print("本机旁路实录 + 哈希链账本见 byteclear.py；生产级对账引擎属闭源组件。")


if __name__ == "__main__":
    main()
