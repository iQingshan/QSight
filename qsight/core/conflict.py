"""事实冲突检测（docs/183 P1-3）。

实测 bctf2026-09：
```
#198 本机真实 IP 是 10.254.1.52；10.254.1.89 不可达
#209 目标看到的"你"是 10.254.1.89 —— 回调应指向 .89 而非 .52
```
两条事实**互相矛盾**，但都留在库里；之后 14 条意图跟着未验证的那条走。
系统没有任何"新事实与旧事实冲突"的检查 —— 这里补上（纯函数 + 一层薄接线）。
"""

from __future__ import annotations

import re

_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b")
_POS = re.compile(r"((?<!不)可达|(?<!不)可访问|(?<!无)有服务|监听中|响应正常|正常响应|"
                  r"(?<!不)正常|已连通|reachable|alive|open)", re.I)
_NEG = re.compile(r"(不可达|不可用|无服务|未监听|超时|拒绝连接|unreachable|dead|closed)", re.I)


def polarity(text: str) -> int:
    """+1 可达 / -1 不可达 / 0 无判断。"""
    s = str(text or "")
    if _NEG.search(s) and not _POS.search(s):
        return -1
    if _POS.search(s) and not _NEG.search(s):
        return 1
    return 0


_URLENT = re.compile(r"https?://[^\s'\"<>)]+", re.I)


def entities(text: str) -> set[str]:
    """冲突判定用的"实体"：IP:port + URL 的 host/path。

    只认 IP 会漏掉"域名/路径"型目标（`http://a/admin` 里没有 IP），
    于是同一端点的一正一反结论判不出冲突。
    """
    s = str(text or "")
    out = {m.group(0) for m in _IP.finditer(s)}
    for m in _URLENT.finditer(s):
        u = m.group(0).rstrip("/,.;)")
        tail = u.split("//", 1)[-1].lower()
        if len(tail) >= 3:
            out.add(tail)
    return out


def find_conflict(new_text: str, facts: list[dict]) -> tuple[str, dict] | None:
    """新事实与已有事实冲突时返回 (实体, 旧事实)，否则 None。

    只认最明确的一种冲突：**同一个 IP/host 一个说可达、一个说不可达**。
    """
    p_new = polarity(new_text)
    if not p_new:
        return None
    _ln = layer_of(new_text)
    for ent in entities(new_text):
        for f in facts or []:
            blob = f"{f.get('summary') or ''} {f.get('detail') or ''}"
            if ent not in blob:
                continue
            # 不同探测层不构成矛盾（docs/191 P2）：TCP 直连可达 ≠ HTTP 经代理可达
            if not layers_compatible(_ln, layer_of(blob)):
                continue
            p_old = polarity(blob)
            if p_old and p_old != p_new:
                return ent, f
    return None

#: 数值断言：字段 + 比较符 + 值（field 归一后比较）
_NUM = re.compile(r"(callvalue|value|balance|amount|gas|nonce|price|fee|port)\s*"
                  r"(?:==|=|!=|>=|<=|>|<|应为|必须为|必须是|是)\s*"
                  r"([\d.]+)\s*(ether|eth|wei|gwei)?", re.I)
#: 字段归一：CALLVALUE 就是 tx.value，两者必须能对上
_FIELD_ALIAS = {"callvalue": "value"}


def numeric_claims(text: str) -> dict[str, str]:
    """抽出"字段 → 值"断言（同一字段取第一条）。"""
    out: dict[str, str] = {}
    for f, v, unit in _NUM.findall(str(text or "")):
        key = _FIELD_ALIAS.get(f.lower(), f.lower())
        if key not in out:
            # 只比数值：`0.1 ether` 与 `0.1` 是同一个数（单位不参与比较）
            with __import__("contextlib").suppress(Exception):
                v = str(float(v))
            out[key] = str(v)
    return out


def find_numeric_conflict(new_text: str, facts: list[dict]) -> tuple[str, str, dict] | None:
    """同一字段出现互斥数值 → 返回 (字段, 新值, 旧事实)。"""
    new = numeric_claims(new_text)
    if not new:
        return None
    _ln2 = layer_of(new_text)
    for f in (facts or [])[:60]:
        blob = f"{f.get('summary') or ''} {f.get('detail') or ''}"
        if not layers_compatible(_ln2, layer_of(blob)):
            continue
        old = numeric_claims(blob)
        for k, v in new.items():
            if k in old and old[k] != v:
                return k, v, f
    return None

#: 探测层级（docs/191 P2）：不同层之间不构成矛盾
_LAYER_PAT = (
    ("egress", re.compile(r"(egress|出网|代理|proxy|上游|网关放行|被拦截)", re.I)),
    ("tcp", re.compile(r"(tcp_probe|端口.*(可达|开放)|connect.*succeed|banner)", re.I)),
    ("dns", re.compile(r"(dns|解析|nxdomain|a 记录|aaaa)", re.I)),
    ("http", re.compile(r"(http|状态码|\b[1-5]\d\d\b|响应头|content-type)", re.I)),
)


def layer_of(text: str) -> str:
    """这条观察是在哪一层得到的：egress / tcp / dns / http / app。"""
    s = str(text or "")
    for name, pat in _LAYER_PAT:
        if pat.search(s):
            return name
    return "app"


def layers_compatible(a: str, b: str) -> bool:
    """两层是否可比（同层可比；http 与 tcp 不可比；egress 与任何其他层不可比）。"""
    if a == b:
        return True
    if "egress" in (a, b):
        return False
    return False
