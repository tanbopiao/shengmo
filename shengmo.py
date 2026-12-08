#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""绳墨 shengmo —— 智能体治理轻量算子（独立重写，无代码血缘）。

铭文：《礼记·经解》「绳墨诚陈，不可欺以曲直」。
上游取舍：提炼 sipyourdrink-ltd/bernstein（Apache-2.0）的核心治理逻辑——
策略即代码评估、哈希链运行日志、信封式签名回执离线验证——独立重写为
纯标准库单文件。外围全砍：调度器、worktree 隔离、GUI/TUI、适配器矩阵、
硬件密钥证据、MCP 网关等均不复刻。

三条支柱：
  1. evaluate   —— 策略即代码：声明式规则匹配动作事件，产出
                   allow / deny / require_approval / record 决定；未匹配
                   默认拒绝（fail-closed）。
  2. journal    —— 只增不覆盖的运行日志：每条事件哈希锚定前一条，
                   SHA-256 链式封缄，事后可整链校验。
  3. receipt    —— 签名回执：信封命名自己的 kind 与规范化规则，
                   签名覆盖 {canonicalization, kind, payload} 三元组，
                   载荷不能换标签重放；HMAC-SHA256 离线可验，篡改即报。

边界（如实）：不做进程隔离与沙箱；签名密钥为对称 HMAC（单操作者
自验场景）；不连网络、不读时钟以外的隐藏状态，同一回执任何人验得
同一结论。
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sys
import time
from typing import Any

CANONICALIZATION_V1 = "shengmo-canonical-json/v1"
KNOWN_CANONICALIZATION_RULES = frozenset({CANONICALIZATION_V1})
RUN_KIND = "shengmo.run"
JOURNAL_KIND = "shengmo.journal"

EFFECTS = ("allow", "deny", "require_approval", "record")


# ---------------------------------------------------------------- 规范化 ----

def canonical_bytes(obj: Any) -> bytes:
    """规范化字节：递归排序键、紧凑分隔符、UTF-8、不转义 ASCII。

    规则一旦发布不再变更；旧回执永远可按同一规则复现字节。
    """
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False, allow_nan=False,
    ).encode("utf-8")


def payload_digest(payload: Any) -> str:
    return hashlib.sha256(canonical_bytes(payload)).hexdigest()


# ---------------------------------------------------------------- 策略评估 ----

def _rule_matches(rule: dict, event: dict) -> bool:
    """规则匹配：列出的键全部命中才算命中；未列出的键不约束。"""
    match = rule.get("match") or {}
    for key, expected in match.items():
        actual = event.get(key)
        if isinstance(expected, (list, tuple)):
            if actual not in expected:
                return False
        elif isinstance(expected, str) and expected.endswith("*"):
            if not isinstance(actual, str) or not actual.startswith(expected[:-1]):
                return False
        elif actual != expected:
            return False
    return True


def evaluate(policy: list[dict], event: dict) -> dict:
    """按序评估策略，返回第一条命中规则的决定；无命中默认拒绝。

    返回 {effect, rule, reason}；policy 为空时同样拒绝——
    没立规矩就不放行，这是 fail-closed 的本意。
    """
    if not isinstance(event, dict):
        return {"effect": "deny", "rule": None, "reason": "event 必须是对象"}
    for rule in policy or []:
        if not isinstance(rule, dict):
            continue
        if _rule_matches(rule, event):
            effect = rule.get("effect")
            if effect not in EFFECTS:
                return {"effect": "deny", "rule": rule.get("name"),
                        "reason": f"规则效果非法：{effect!r}（按拒绝处理）"}
            return {"effect": effect, "rule": rule.get("name"),
                    "reason": f"命中规则 {rule.get('name')!r}"}
    return {"effect": "deny", "rule": None, "reason": "无规则命中，默认拒绝（fail-closed）"}


# ---------------------------------------------------------------- 运行日志 ----

def _entry_hash(entry: dict) -> str:
    body = {k: entry[k] for k in ("seq", "ts", "event", "prev")}
    return hashlib.sha256(canonical_bytes(body)).hexdigest()


def journal_append(journal: list[dict], event: dict, ts: float | None = None) -> dict:
    """追加一条事件：seq 递增、prev 锚定前条哈希、本条封缄。只增不覆盖。"""
    if journal:
        prev = journal[-1].get("hash", "")
        seq = journal[-1].get("seq", 0) + 1
    else:
        prev = "0" * 64
        seq = 1
    entry = {"seq": seq, "ts": ts if ts is not None else time.time(),
             "event": event, "prev": prev}
    entry["hash"] = _entry_hash(entry)
    journal.append(entry)
    return entry


def journal_verify(journal: list[dict]) -> dict:
    """整链校验：逐条重算哈希并核对前链锚点。返回 {ok, broken_at, reason}。"""
    prev = "0" * 64
    for i, entry in enumerate(journal):
        if entry.get("seq") != i + 1:
            return {"ok": False, "broken_at": i, "reason": f"序号断裂：第 {i} 条 seq={entry.get('seq')!r}"}
        if entry.get("prev") != prev:
            return {"ok": False, "broken_at": i, "reason": f"前链锚点不符：第 {i} 条"}
        body = {k: entry.get(k) for k in ("seq", "ts", "event", "prev")}
        if not hmac.compare_digest(_entry_hash(body), entry.get("hash", "")):
            return {"ok": False, "broken_at": i, "reason": f"哈希不符：第 {i} 条被篡改"}
        prev = entry["hash"]
    return {"ok": True, "broken_at": None, "reason": f"整链 {len(journal)} 条校验通过"}


# ---------------------------------------------------------------- 签名回执 ----

def sign_receipt(kind: str, payload: Any, key: str) -> dict:
    """签名回执：签名覆盖 {canonicalization, kind, payload}，载荷不能换标签。"""
    if not kind:
        raise ValueError("回执 kind 必须是非空字符串")
    envelope = {
        "canonicalization": CANONICALIZATION_V1,
        "kind": kind,
        "payload": payload,
        "payload_digest": payload_digest(payload),
    }
    sig = hmac.new(key.encode("utf-8"),
                   canonical_bytes({"canonicalization": envelope["canonicalization"],
                                    "kind": kind, "payload": payload}),
                   hashlib.sha256).hexdigest()
    envelope["signature"] = sig
    return envelope


def verify_receipt(receipt: dict, key: str) -> dict:
    """离线验证：不读时钟、不连网络，结论只取决于回执字节与密钥。

    返回 {verified, reason}；verified 取值 pass / fail / tamper。
    """
    if not isinstance(receipt, dict):
        return {"verified": "fail", "reason": "回执必须是对象"}
    rule = receipt.get("canonicalization")
    if rule not in KNOWN_CANONICALIZATION_RULES:
        return {"verified": "fail", "reason": f"未知规范化规则 {rule!r}，拒绝在错误规则下验证"}
    kind = receipt.get("kind")
    if not kind:
        return {"verified": "fail", "reason": "回执缺少 kind"}
    payload = receipt.get("payload")
    if not hmac.compare_digest(receipt.get("payload_digest", ""), payload_digest(payload)):
        return {"verified": "tamper", "reason": "载荷摘要不符：payload 被篡改（TAMPER DETECTED）"}
    expected = hmac.new(key.encode("utf-8"),
                        canonical_bytes({"canonicalization": rule, "kind": kind, "payload": payload}),
                        hashlib.sha256).hexdigest()
    if not hmac.compare_digest(receipt.get("signature", ""), expected):
        return {"verified": "tamper", "reason": "签名不符：kind 或 payload 被篡改（TAMPER DETECTED）"}
    return {"verified": "pass", "reason": f"回执 {kind!r} 验证通过"}


# ---------------------------------------------------------------- 演示 ----

DEFAULT_POLICY = [
    {"name": "禁写密钥目录", "match": {"tool": "write_file", "path": ".secrets/*"}, "effect": "deny"},
    {"name": "删除需审批", "match": {"tool": "shell", "action": "rm*"}, "effect": "require_approval"},
    {"name": "外发需记录", "match": {"tool": "network"}, "effect": "record"},
    {"name": "读代码放行", "match": {"tool": "read_file"}, "effect": "allow"},
]


def demo() -> str:
    events = [
        {"tool": "read_file", "path": "src/main.py"},
        {"tool": "write_file", "path": ".secrets/token"},
        {"tool": "shell", "action": "rm -rf build"},
        {"tool": "network", "url": "https://example.com"},
        {"tool": "shell", "action": "curl evil.example"},
    ]
    journal: list[dict] = []
    lines = ["绳墨 demo：四条策略 × 五个动作"]
    for ev in events:
        d = evaluate(DEFAULT_POLICY, ev)
        journal_append(journal, {"event": ev, "decision": d})
        lines.append(f"  {ev} -> {d['effect']} ({d['reason']})")
    v = journal_verify(journal)
    lines.append(f"日志链校验：{v['reason']}")
    receipt = sign_receipt(RUN_KIND, {"run": "demo", "events": len(events),
                                      "journal_head": journal[-1]["hash"]}, "demo-key")
    lines.append(f"回执签名：{receipt['signature'][:16]}…")
    tampered = json.loads(json.dumps(receipt))
    tampered["payload"]["events"] = 99
    tv = verify_receipt(tampered, "demo-key")
    lines.append(f"篡改检测：{tv['reason']}")
    ok = verify_receipt(receipt, "demo-key")
    lines.append(f"原件复验：{ok['reason']}")
    return "\n".join(lines)


# ---------------------------------------------------------------- MCP stdio ----

def _mcp_reply(req: dict, result: dict | None = None, error: dict | None = None) -> dict:
    resp = {"jsonrpc": "2.0", "id": req.get("id")}
    if error:
        resp["error"] = error
    else:
        resp["result"] = result
    return resp


def mcp_serve() -> None:  # pragma: no cover - 交互回路
    """JSON-RPC 2.0 over stdio，零依赖。工具：evaluate / journal_append /
    journal_verify / sign_receipt / verify_receipt。"""
    tools = [
        {"name": "evaluate", "description": "按策略评估一个动作事件",
         "inputSchema": {"type": "object", "properties": {
             "policy": {"type": "array"}, "event": {"type": "object"}},
             "required": ["policy", "event"]}},
        {"name": "journal_append", "description": "向运行日志追加一条事件",
         "inputSchema": {"type": "object", "properties": {
             "journal": {"type": "array"}, "event": {"type": "object"}},
             "required": ["journal", "event"]}},
        {"name": "journal_verify", "description": "整链校验运行日志",
         "inputSchema": {"type": "object", "properties": {
             "journal": {"type": "array"}}, "required": ["journal"]}},
        {"name": "sign_receipt", "description": "为载荷签发回执",
         "inputSchema": {"type": "object", "properties": {
             "kind": {"type": "string"}, "payload": {}, "key": {"type": "string"}},
             "required": ["kind", "payload", "key"]}},
        {"name": "verify_receipt", "description": "离线验证回执",
         "inputSchema": {"type": "object", "properties": {
             "receipt": {"type": "object"}, "key": {"type": "string"}},
             "required": ["receipt", "key"]}},
    ]
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            print(json.dumps(_mcp_reply({"id": None}, error={"code": -32700, "message": "parse error"})),
                  flush=True)
            continue
        method = req.get("method", "")
        if method == "initialize":
            print(json.dumps(_mcp_reply(req, result={
                "protocolVersion": req.get("params", {}).get("protocolVersion", "2024-11-05"),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "shengmo", "version": "0.1.0"}})), flush=True)
        elif method == "tools/list":
            print(json.dumps(_mcp_reply(req, result={"tools": tools})), flush=True)
        elif method == "tools/call":
            name = req.get("params", {}).get("name")
            a = req.get("params", {}).get("arguments", {})
            try:
                if name == "evaluate":
                    out = evaluate(a["policy"], a["event"])
                elif name == "journal_append":
                    out = journal_append(a["journal"], a["event"])
                elif name == "journal_verify":
                    out = journal_verify(a["journal"])
                elif name == "sign_receipt":
                    out = sign_receipt(a["kind"], a["payload"], a["key"])
                elif name == "verify_receipt":
                    out = verify_receipt(a["receipt"], a["key"])
                else:
                    print(json.dumps(_mcp_reply(req, error={"code": -32601, "message": "unknown tool"})),
                          flush=True)
                    continue
                print(json.dumps(_mcp_reply(req, result={
                    "content": [{"type": "text", "text": json.dumps(out, ensure_ascii=False)}]})), flush=True)
            except Exception as exc:  # noqa: BLE001 - 单工具失败不拖垮服务
                print(json.dumps(_mcp_reply(req, error={"code": -32000, "message": str(exc)})),
                      flush=True)
        elif method == "notifications/initialized":
            continue
        else:
            if "id" in req:
                print(json.dumps(_mcp_reply(req, error={"code": -32601, "message": "method not found"})),
                      flush=True)


# ---------------------------------------------------------------- CLI ----

def main() -> int:  # pragma: no cover
    p = argparse.ArgumentParser(prog="shengmo", description="绳墨：智能体治理轻量算子")
    p.add_argument("command", choices=["demo", "evaluate", "sign", "verify", "serve"],
                   help="demo=演示；evaluate=评估事件；sign=签回执；verify=验回执；serve=MCP stdio 服务")
    p.add_argument("--policy", help="策略 JSON 文件")
    p.add_argument("--event", help="事件 JSON 文件或 '-' 读 stdin")
    p.add_argument("--kind", default=RUN_KIND, help="回执 kind")
    p.add_argument("--payload", help="载荷 JSON 文件")
    p.add_argument("--receipt", help="回执 JSON 文件")
    p.add_argument("--key", default=os.environ.get("SHENGMO_KEY"), help="HMAC 密钥（或环境变量 SHENGMO_KEY）")
    args = p.parse_args()

    if args.command == "demo":
        print(demo())
        return 0
    if args.command == "serve":
        mcp_serve()
        return 0
    if args.command == "evaluate":
        if not (args.policy and args.event):
            p.error("evaluate 需要 --policy 与 --event")
        with open(args.policy, encoding="utf-8") as f:
            policy = json.load(f)
        raw = sys.stdin.read() if args.event == "-" else open(args.event, encoding="utf-8").read()
        print(json.dumps(evaluate(policy, json.loads(raw)), ensure_ascii=False))
        return 0
    if args.command == "sign":
        if not (args.payload and args.key):
            p.error("sign 需要 --payload 与 --key")
        with open(args.payload, encoding="utf-8") as f:
            payload = json.load(f)
        print(json.dumps(sign_receipt(args.kind, payload, args.key), ensure_ascii=False, indent=2))
        return 0
    if args.command == "verify":
        if not (args.receipt and args.key):
            p.error("verify 需要 --receipt 与 --key")
        with open(args.receipt, encoding="utf-8") as f:
            receipt = json.load(f)
        out = verify_receipt(receipt, args.key)
        print(out["reason"])
        return 0 if out["verified"] == "pass" else 2
    return 1


if __name__ == "__main__":
    sys.exit(main())
