# ByteClear Ledger v0.1 — Windows 安装说明

> 观察者必须独立于被观察者。本地旁路实录，原始证据不出本机。

## 安装

1. 解压 `byteclear-ledger-0.1-win64.zip`（含 `byteclear.exe`、`install.bat`、`uninstall.bat`）。
2. 右键 `install.bat` → **以管理员身份运行**。
   - 管理员态用于消费 Windows 内核 ETW 进程事件（免驱动签名），不需要安装内核驱动。
   - 安装器把 `byteclear.exe` 复制到 `%LOCALAPPDATA%\ByteClear`，并注册 `ByteClearLedger` 开机自启计划任务（`serve` 连续守护，每 300 秒重启捕获窗口）。

## 实时看板（大屏 / 团队讨论）

`serve` 守护启动时会同时开启本地实时活动看板：浏览器打开 **http://127.0.0.1:8765** 即可投屏，每秒增量刷新当前 agent 活动与规则时间线，每句锚定 `#seq`。只看本机账本、零 LLM、不上云；仅监听 loopback，局域网与公网不可访问。单独启动（不开始捕获）：`byteclear.exe live --port 8765`。

## 接入你正在用的 Chrome（浏览器段旁路实录）

`serve` 会自动发现本机已开启 CDP 调试端口的 Chrome 并静默只读 attach；没有端口时运行 `byteclear.exe browser-connect --guide` 查看步骤。Chrome 136+ 禁止默认用户数据目录带 `--remote-debugging-port`，需要使用独立 profile：

```bat
"C:\Program Files\Google\Chrome\Application\chrome.exe" --remote-debugging-port=9222 --user-data-dir="%LOCALAPPDATA%\ByteClear\chrome-profile"
byteclear.exe browser-connect --seconds 30 --ledger
```

只读订阅 `Page.frameNavigated` / `Network.requestWillBeSent`，不注入脚本；实录写入本机哈希链账本，原始 URL 不出本机。

## 常用命令

在 `%LOCALAPPDATA%\ByteClear` 下运行（或把该目录加入 PATH）：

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

`gate --share` 是**显式 opt-in** 的匿名使用指标上报：只发送 SHA-256(install_id)、回执数与事件类型计数，不发送任何原始事件/URL/预览/路径；公开汇总见 `https://byteclear.dev/api/v1/gate`。

- `status`：install_id、事件数、回执数、链完整性、本地数据目录。
- `timeline`：规则引擎生成的人类可读时间线，每句锚定 `#seq`，零 LLM。
- `receipt`：导出可分享行动回执（只含统计与链尾哈希，不含原始证据）。
- `gate`：输出本地安装与使用指标 JSON。
- `verify`：逐条重算 SHA-256 哈希链。

## 捕获范围与隐私

- 进程启动/退出：`Win32_ProcessStartTrace` / `StopTrace`（内核 ETW 通道的 WMI 消费）。
- 剪贴板：仅存 SHA-256、长度与 80 字预览，不存全文。
- 文件热点目录：Desktop / Documents / Downloads 的新增、修改、删除；过滤临时文件并去抖 2 秒。
- 账本与回执存于本机 `%LOCALAPPDATA%\ByteClear`；云上不接收原始事件。

## 卸载

右键 `uninstall.bat` → **以管理员身份运行**。只删除计划任务与 EXE 副本，保留本地账本与回执。

## 开源与协议

- 动作事件开放协议：`protocol/action-event-v0.1.schema.json`
- Python SDK（HMAC-SHA256 签名回执）：`sdk/python/byteclear_sdk.py`
- 许可：MIT · 站点：https://byteclear.dev · 联系：hello@byteclear.dev
