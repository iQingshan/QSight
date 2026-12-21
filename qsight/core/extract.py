"""从工具输出里提取候选事实（docs/119 P0-A）。

为什么需要
----------
实测：每 **7–18 次**工具调用才产出 1 条事实 —— 85–93% 的调用没有沉淀成结论。
根因不是模型懒，而是"从原始响应里提炼结论"成本太高：它要读完 → 理解 → 再组织语言写进
`record_fact`，而这些动作还要占步数预算。于是它选择"先做完再说"，然后就不说了。

这里把**能直接读出来的线索**先提出来，模型只需勾选/改写 —— 把"创作"降级成"编辑"。

三条纪律
--------
1. **只提取客观可见的东西**：状态码、字段名、错误原文、路径、令牌形态。**不做推断**。
2. **输出必须短**（≤6 行）：否则只是把"读原文"换成"读摘要"，没有省任何东西。
3. 一律标 `[候选]`：没经过独立复核不能当结论用（防止摘要污染知识图）。
"""

from __future__ import annotations

import re

#: 敏感字段名（出现就提示"这里可能有凭据/入口"）。
#: 前缀允许 `_`/行首：`db_password = "x"` 这种 snake_case 写法很常见，
#: 第一版只允许 `["' \s,{]` 前缀，于是 `db_password` 一个都匹配不到（review 发现）。
_SENSITIVE = re.compile(
    r"(?:^|[\"'\s,{_/])((?:access_?|refresh_?|id_?)?token|secret|api_?key|password|passwd|pwd|"
    r"session_?id|auth(?:orization)?|jwt|private_?key|credential)s?\b",
    re.I)
#: HTTP 包装层字段（不是业务信息，列出来只是噪音）
_HTTP_NOISE = {"status", "headers", "body", "content-type", "content-length", "url",
               "method", "elapsed_ms", "ok", "text", "json", "encoding", "reason"}
#: 错误/异常里常见的路径暴露
_PATH = re.compile(r"(?:File\s+\"|at\s+(?:[\w.$]+/)?|open\s+['\"])(/(?:[\w.\-]+/)*[\w.\-]+\.\w{1,6})")
#: 通用绝对路径（看起来像源码/配置）
_ABSPATH = re.compile(r"(?:^|[\s'\"=:(])(/(?:app|srv|opt|usr|var|etc|home|root|tmp)/[\w./\-]{3,80})")
#: URL / host:port
_URI = re.compile(r"https?://[^\s'\"<>|;)\]]{6,120}")
#: 疑似令牌：JWT 三段、长 hex、base64 长串
_JWT = re.compile(r"\beyJ[\w\-]{8,}\.[\w\-]{8,}\.[\w\-]{8,}")
_HEX = re.compile(r"\b[0-9a-f]{32,64}\b")
#: JSON 顶层键（只取第一层，避免展开成噪音）
_JSON_KV = re.compile(r"\"([A-Za-z_][\w\-]{1,28})\"\s*:")

#: 单条摘要最多几行（超过就砍，摘要本身不能变成新负担）
MAX_LINES = 5


def _json_keys(text: str) -> list[str]:
    """粗略取 JSON 里的键名（去重、限量）。只用于"这响应里有什么字段"的判断。"""
    seen: list[str] = []
    for m in _JSON_KV.finditer(text or ""):
        k = m.group(1)
        if k.lower() in _HTTP_NOISE:      # 包装层字段（status/headers/body…）不是业务信息
            continue
        if k not in seen:
            seen.append(k)
        if len(seen) >= 12:
            break
    return seen


def harvest(tool: str, args: dict, text: str) -> str:
    """返回给模型看的候选事实块。没有可提取的就返回空串（不要输出"无"占位）。"""
    body = str(text or "")
    if len(body) < 40:
        return ""
    name = str(tool or "")
    facts: list[str] = []

    # ---- HTTP 类：状态 + 类型 + 结构 ----
    if name in {"http_request", "probe_many", "http_scan", "probe_variants"}:
        m = re.search(r"->\s*(\d{3})", body) or re.search(r'"status"\s*:\s*(\d{3})', body)
        code = m.group(1) if m else ""
        ct = ""
        mct = re.search(r"content-type[\"']?\s*[:=]\s*[\"']?([\w/+.\-]{3,40})", body, re.I)
        if mct:
            ct = mct.group(1)
        keys = _json_keys(body)
        line = f"HTTP {code}".strip()
        if ct:
            line += f" {ct}"
        if keys:
            line += f" keys=[{','.join(keys[:8])}]"
        if line.strip() and line != "HTTP":
            facts.append(line)

    # ---- 通用：敏感字段 / 路径 / 令牌 / URI ----
    sens: list[str] = []
    for m in _SENSITIVE.finditer(body):
        k = m.group(1).lower()
        if k not in sens:
            sens.append(k)
        if len(sens) >= 4:
            break
    if sens:
        facts.append("含敏感字段名：" + "、".join(sens))

    if _JWT.search(body):
        facts.append("输出里出现 JWT 形态串（疑似令牌，可拿去 decode/复用）")
    elif _HEX.search(body):               # 32–64 位 hex：密钥/哈希/ID 的常见形态
        facts.append("输出里出现 32–64 位十六进制串（疑似密钥/哈希，值得试作校验值或凭据）")

    paths: list[str] = []
    for pat in (_PATH, _ABSPATH):
        for m in pat.finditer(body):
            p = m.group(1)
            if p and p not in paths:
                paths.append(p)
            if len(paths) >= 3:
                break
    if paths:
        facts.append("暴露路径：" + "、".join(paths[:3]))

    uris: list[str] = []
    for m in _URI.finditer(body):
        u = m.group(0).rstrip(".,)")
        if u not in uris:
            uris.append(u)
        if len(uris) >= 3:
            break
    if uris and name not in {"http_request", "probe_many", "http_scan", "probe_variants"}:
        facts.append("涉及地址：" + "、".join(u[:60] for u in uris[:3]))

    if not facts:
        return ""
    facts = facts[:MAX_LINES]
    return ("【候选事实｜仅客观可见，需 verify 才能当结论】\n"
            + "\n".join(f"- {f}" for f in facts))
