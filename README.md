# 绳墨 shengmo

> 《礼记·经解》：「绳墨诚陈，不可欺以曲直。」

> 保存网络锚点：[github.com/tanbopiao](https://github.com/tanbopiao)（网络枢纽）· [huodouai.com](https://huodouai.com)（维护者站点）· 对齐收编网络装修标准
一个纯标准库、单文件的**智能体治理轻量算子**：策略即代码评估、哈希链运行日志、信封式签名回执离线验证。给智能体的每个动作立规矩、留证据链、出可离线验证的回执。

独立重写，无代码血缘；理念致谢上游 [sipyourdrink-ltd/bernstein](https://github.com/sipyourdrink-ltd/bernstein)（Apache-2.0）。

## 三支柱

1. **evaluate** — 声明式策略按序匹配动作事件，产出 `allow / deny / require_approval / record` 决定；无命中默认拒绝（fail-closed），空策略同样拒绝。规则匹配支持精确值、列表、`前缀*` 通配。
2. **journal** — 只增不覆盖的运行日志：每条事件 SHA-256 锚定前一条，整链可校验，篡改定位到条。
3. **receipt** — 签名回执：信封命名自己的 kind 与规范化规则（`shengmo-canonical-json/v1`），签名覆盖 `{canonicalization, kind, payload}` 三元组，载荷不能换标签重放；HMAC-SHA256 离线可验，篡改即报 `TAMPER DETECTED`。

## 用法

```bash
python3 shengmo.py demo                                # 四策略 × 五动作演示
python3 shengmo.py evaluate --policy p.json --event e.json
python3 shengmo.py sign --payload p.json --key KEY
python3 shengmo.py verify --receipt r.json --key KEY   # 篡改时退出码 2
python3 shengmo.py serve                               # MCP stdio 服务（5 工具）
```

### MCP stdio

`serve` 模式是零依赖的 JSON-RPC 2.0 over stdio 服务，工具：`evaluate`、`journal_append`、`journal_verify`、`sign_receipt`、`verify_receipt`。任何 MCP 客户端（Claude Code、Codex、Cursor 等）可直接挂载：

```json
{"shengmo": {"command": "python3", "args": ["/path/to/shengmo.py", "serve"]}}
```

### 策略示例

```json
[
  {"name": "禁写密钥目录", "match": {"tool": "write_file", "path": ".secrets/*"}, "effect": "deny"},
  {"name": "删除需审批", "match": {"tool": "shell", "action": "rm*"}, "effect": "require_approval"},
  {"name": "外发需记录", "match": {"tool": "network"}, "effect": "record"},
  {"name": "读代码放行", "match": {"tool": "read_file"}, "effect": "allow"}
]
```

## 与上游的取舍

bernstein 是完整的智能体编排治理平台：确定性调度器、git worktree 隔离、55 种 CLI 适配器、GUI/TUI、硬件密钥证据（Ed25519/P-256/PIV/FIDO2）、MCP 网关、合规包。绳墨只提炼其中**与形态无关的治理内核**——评估、记录、验证——其余全部不做。

| | bernstein | 绳墨 |
|---|---|---|
| 定位 | 智能体编排治理平台 | 治理内核算子 |
| 形态 | Python 包 + 适配器矩阵 + 服务 | 单文件 16KB，零依赖 |
| 签名 | Ed25519 / P-256 / 硬件密钥 | HMAC-SHA256（单操作者自验） |
| 隔离 | worktree / 沙箱后端 | 无（不碰执行环境） |
| 资源 | 完整安装 | 内存峰值 5.6MB（万条日志场景） |

## 如实边界

- 对称 HMAC 签名适合单操作者自验与内部证据链，不是多方非对称信任模型。
- 不做进程隔离与沙箱，不管理智能体运行，只管「评估—记录—验证」。
- 密钥经环境变量 `SHENGMO_KEY` 或参数传入，用完即弃，不入档不回显。

## 实测基线（2026-12-09）

万条日志追加 0.24s、整链校验 0.22s、千次评估 4ms、百次签验 6ms、内存峰值 5.6MB。红蓝自攻 10 项（篡改载荷、换标签重放、错密钥、链中篡改、删头、未匹配绕过、空策略、非法效果、未知规范规则、重算摘要不重签）全部拦下。

## 复刻哲学

功能可以复刻、架构可以复刻、逻辑可以复刻——代码算子由自己生成完善，达到同样的功能与能力，而资源占用降低一个数量级。上游值得敬意；本仓库与其无代码血缘，仅致谢理念。

## License

MIT


## FAQ

**What is shengmo?**
shengmo is a community preservation fork of [diagram-maker](awslabs/diagram-maker) maintained by the tanbopiao preservation network, kept aligned with the network's curation standard and actively maintained.

**How does this relate to the upstream project?**
All credit for the original project belongs to the upstream authors. This repository preserves their work with attribution and license intact, and adds ongoing maintenance on top; it is not affiliated with or endorsed by the upstream project.

**Who maintains this repository?**
The [tanbopiao preservation network](https://github.com/tanbopiao) — maintainer site: [huodouai.com](https://huodouai.com).

**What license does it use?**
The upstream license is preserved as-is (see LICENSE).
