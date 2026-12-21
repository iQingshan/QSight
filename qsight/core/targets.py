"""目标物定位（flag hunt）+ 地址迁移（docs/197 P0-2 / P0-3）。

P0-2：**有漏洞 ≠ 有 flag**。本轮 16 条 finding（9 条 verified）只换来 1 个 flag 候选，
因为"拿到了可读介质"之后没有任何系统动作去**在里面找目标物**。
这里提供两个原语：

* `scan_text(text)`：在一段文本里找 flag / 密钥 / 凭据 / 配置线索；
* `readable_media(facts)`：从事实里判断"手上有没有可读介质"（源码/配置/DB/文件系统/上传目录）。

P0-3：容器换号后旧地址作废，但 recall 仍会喂旧 URL。这里维护 host 映射，
由 `recall` 注入时替换、由 `tools.http_request` 出网前纠正。
"""

from __future__ import annotations

import json
import re
from typing import Any

#: flag 形态（CTF 通用，不针对某题）
FLAG_PATTERNS = (
    re.compile(r"\bflag\{[^}\n]{4,200}\}", re.I),
    re.compile(r"\bctf\{[^}\n]{4,200}\}", re.I),
    # `FLAG_XXX` 形态**必须带非词表特征**（docs/212 P0-1）：纯大写标识符会被
    # Android/Java/C 的常量名大量误命中（实测 5/5 候选是 FLAG_GRANT_* / FLAG_ADAPTER_*）。
    re.compile(r"\bFLAG_[A-Z0-9_]*[0-9][A-Z0-9_]{2,60}\b"),
    re.compile(r"\b[a-f0-9]{32}\b(?=[^\n]{0,20}(flag|key))", re.I),
)

#: 常量前缀黑名单（语言/框架层通用，不是题型）——命中的 `FLAG_*` 一律不当候选
_CONST_PREFIX = (
    "FLAG_ACTIVITY_", "FLAG_GRANT_", "FLAG_ADAPTER_", "FLAG_DEBUG", "FLAG_APPEAR",
    "FLAG_VERBOSE", "FLAG_EMPTY", "FLAG_INVALID", "FLAG_VALID", "FLAG_SET",
    "FLAG_UNSET", "FLAG_SHIFT", "FLAG_MASK", "FLAG_ENABLE", "FLAG_DISABLE",
    "FLAG_RECEIVER_", "FLAG_EXCLUDE", "FLAG_IGNORE", "FLAG_KEEP", "FLAG_ALLOW",
    "FLAG_DENY", "FLAG_UPDATE", "FLAG_REPLACE", "FLAG_REORDER", "FLAG_CLEAR",
)


def looks_like_const(value: str) -> bool:
    """这个 `FLAG_*` 值是不是代码常量（枚举/位标志），而不是比赛 flag。"""
    v = str(value or "").strip()
    if not v.upper().startswith("FLAG_"):
        return False
    up = v.upper()
    if any(up.startswith(p) for p in _CONST_PREFIX):
        return True
    # 全大写 + 下划线 + 不含数字 + 段数 ≥2 → 标识符风格，不是 flag 值
    if re.fullmatch(r"FLAG_[A-Z_]{3,60}", up) and up.count("_") >= 2:
        return True
    return False
#: 凭据/密钥线索（找到了不代表是 flag，但值得写成事实）
SECRET_PATTERNS = (
    re.compile(r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|"
               r"security[_-]?token|private[_-]?key)\s*[:=]\s*['\"]?([^\s'\"]{6,120})"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)
#: "手上有可读介质"的信号
_MEDIA = re.compile(
    r"(源码|源代码|\.go\b|\.py\b|\.php\b|\.java\b|\.jar\b|\.zip\b|\.tar\b|\.git/|备份|backup|"
    r"heapdump|actuator/env|配置|config|\.env\b|\.sql\b|\.db\b|sqlite|数据库|"
    r"挂载|mount|/proc/|文件系统|读取到|可读)", re.I)


def scan_text(text: str, *, limit: int = 20) -> dict[str, list[str]]:
    """在一段文本里找目标物与凭据线索。返回 {"flags": [...], "secrets": [...]}。"""
    blob = str(text or "")
    flags: list[str] = []
    seen: set[str] = set()
    for pat in FLAG_PATTERNS:
        for m in pat.finditer(blob):
            val = m.group(0)
            if looks_like_const(val):        # 代码常量不是 flag（docs/212 P0-1）
                continue
            if val.lower() not in seen:
                seen.add(val.lower())
                flags.append(val)
            if len(flags) >= limit:
                break
    secrets: list[str] = []
    for pat in SECRET_PATTERNS:
        for m in pat.finditer(blob):
            val = m.group(1) if m.groups() else m.group(0)
            if val and val not in secrets:
                secrets.append(val[:120])
            if len(secrets) >= limit:
                break
    return {"flags": flags, "secrets": secrets}


def readable_media(facts: list[dict[str, Any]] | list[str]) -> list[str]:
    """从事实里挑出"可读介质"的线索（用于提醒：现在该在里面找 flag）。"""
    out: list[str] = []
    for f in facts or []:
        s = (f if isinstance(f, str) else f"{f.get('summary') or ''} {f.get('detail') or ''}")
        if _MEDIA.search(s) and len(s) > 8:
            out.append(str(s)[:120])
        if len(out) >= 5:
            break
    return out


#: 内容长得像源码/配置（docs/200 P1-1 修）：**看内容，不看描述**。
#: 旧判据只认"源码/配置/zip"这些词，而真实响应体里写的是 `package main`、`<?php`，
#: 于是自动目标物一次都没触发（实测 0 次）。
_CODE = re.compile(
    r"(?m)^\s*(?:package\s+\w+|func\s+\w+\s*\(|def\s+\w+\s*\(|class\s+\w+[:({]|"
    r"import\s+(?:java|os|sys|json)|#include\s*<|using\s+System|"
    r"<\?php|SELECT\s+[\w*,\s]+\s+FROM\s+\w+|INSERT\s+INTO\s+\w+|CREATE\s+TABLE\s+\w+|"
    r"[\w.\-]+\.(?:go|py|php|java|js|ts|sql|env|ya?ml|conf|ini|sh)\b|"
    r"[A-Z][A-Z0-9_]{2,}\s*=\s*\S+)")
_CONFIG_LINE = re.compile(r"(?m)^\s*[A-Za-z_][\w.\-]{2,40}\s*[:=]\s*\S{2,}\s*$")


def looks_like_source(text: str, *, min_hits: int = 1) -> bool:
    """这段内容像不像"源码/配置/数据库导出"（纯内容启发，与题型无关）。"""
    blob = str(text or "")
    if len(blob) < 16:
        return False
    hits = len(_CODE.findall(blob)) + (1 if len(_CONFIG_LINE.findall(blob)) >= 3 else 0)
    return hits >= int(min_hits or 1)


# --------------------------------------------------------------------------- #
# 地址迁移（P0-3）
# --------------------------------------------------------------------------- #
_ADDR_KEY = "addr_map"


#: 环境类结论的有效期（秒）：docs/204 P1-1。容器换号/端口重启后，"不可达"会立刻过期。
ENV_TTL_S = 600

_AUTH_KEY = "authority_addr"


async def set_authority(store: Any, task_id: str, addrs: list[str]) -> None:
    """记下本题**当前权威地址**（arena 每次拿到容器时调用）。"""
    vals = [str(a).strip() for a in (addrs or []) if str(a).strip()]
    if not vals:
        return
    with __import__("contextlib").suppress(Exception):     # noqa: SIM105
        await store.set_setting(f"{task_id}:{_AUTH_KEY}", json.dumps(vals, ensure_ascii=False))


async def authority(store: Any, task_id: str) -> list[str]:
    with __import__("contextlib").suppress(Exception):     # noqa: SIM105
        raw = await store.get_setting(f"{task_id}:{_AUTH_KEY}", "")
        for _ in range(3):
            if isinstance(raw, list):
                return [str(x) for x in raw]
            if isinstance(raw, str) and raw.strip():
                raw = json.loads(raw)
                continue
            break
    return []


def is_env_conclusion(text: str) -> bool:
    """这条结论是不是"环境类"（会过期，不该永久压制重试）。"""
    t = str(text or "")
    return any(k in t for k in ("不可达", "连接被拒", "refused", "超时", "timeout",
                               "502", "503", "连接失败", "容器", "换号", "DNS", "unreachable"))


async def record_move(store: Any, task_id: str, old: list[str], new: list[str]) -> dict[str, str]:
    """记下 old→new 的 host 映射（只在同位置替换，不做模糊匹配）。"""
    mapping: dict[str, str] = {}
    for o, n in zip(old or [], new or []):
        o, n = str(o or "").strip(), str(n or "").strip()
        if o and n and o != n:
            mapping[o] = n
    if not mapping:
        return {}
    key = f"{task_id}:{_ADDR_KEY}"
    merged: dict[str, str] = {}
    with __import__("contextlib").suppress(Exception):     # noqa: SIM105
        raw = await store.get_setting(key, "")
        if raw:
            merged = json.loads(raw) if isinstance(raw, str) else dict(raw)
    merged.update(mapping)
    with __import__("contextlib").suppress(Exception):     # noqa: SIM105
        await store.set_setting(key, json.dumps(merged, ensure_ascii=False))
    return mapping


async def load_map(store: Any, task_id: str) -> dict[str, str]:
    with __import__("contextlib").suppress(Exception):     # noqa: SIM105
        raw = await store.get_setting(f"{task_id}:{_ADDR_KEY}", "")
        if raw:
            got = json.loads(raw) if isinstance(raw, str) else dict(raw)
            if isinstance(got, dict):
                return {str(k): str(v) for k, v in got.items()}
    return {}


def remap(url: str, mapping: dict[str, str]) -> str:
    """把 URL/`host:port` 里的旧地址换掉；没有映射就原样返回。"""
    u = str(url or "")
    if not u or not mapping:
        return u
    for old, new in mapping.items():
        if old and old in u:
            u = u.replace(old, new)
    return u


async def remap_text(store: Any, task_id: str, text: str) -> str:
    mapping = await load_map(store, task_id)
    return remap(text, mapping)


# --------------------------------------------------------------------------- #
# 目标世代（TargetEpoch）与 artifact 授权
# --------------------------------------------------------------------------- #
_EPOCH_KEY = "target_epoch"
_GRANT_KEY = "artifact_grants"


async def bump_target_epoch(store: Any, task_id: str, addrs: list[str],
                            *, source: str = "", old: list[str] | None = None) -> dict[str, Any]:
    """容器换号/重绑时推进目标世代；旧地址从此视为 stale。

    目标地址不是一条可变的 scope 字符串，而是有世代的权威状态：
    迁移后的 planner、guard、工具和 flag 都必须知道“现在用的是哪一代”。
    """
    prev: dict[str, Any] = {}
    with __import__("contextlib").suppress(Exception):
        raw = await store.get_setting(f"{task_id}:{_EPOCH_KEY}", "")
        prev = json.loads(raw) if isinstance(raw, str) and raw else (raw if isinstance(raw, dict) else {})
    epoch = int(prev.get("epoch") or 0) + 1
    vals = [str(a).strip() for a in (addrs or []) if str(a).strip()]
    old_vals = [str(a).strip() for a in (old or []) if str(a).strip()]
    doc = {
        "epoch": epoch,
        "addrs": vals,
        "old": old_vals,
        "source": str(source or "")[:80],
        "updated_at": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
    }
    with __import__("contextlib").suppress(Exception):
        await store.set_setting(f"{task_id}:{_EPOCH_KEY}", json.dumps(doc, ensure_ascii=False))
    return doc


async def current_target_epoch(store: Any, task_id: str) -> dict[str, Any]:
    with __import__("contextlib").suppress(Exception):
        raw = await store.get_setting(f"{task_id}:{_EPOCH_KEY}", "")
        if isinstance(raw, str) and raw:
            raw = json.loads(raw)
        if isinstance(raw, dict):
            return raw
    return {}


async def add_artifact_grant(store: Any, task_id: str, url: str, *,
                             provenance: str = "", method: str = "GET",
                             ttl_s: int = 3600) -> dict[str, Any]:
    """登记目标响应里给出的签名 artifact URL（例如 BOS signed fileUrl）。

    只授精确 host/port + path 前缀；不放宽整个私网。它是任务内的临时
    artifact grant，epoch/任务结束后失效。
    """
    from urllib.parse import urlsplit
    import time

    u = str(url or "").strip()
    try:
        p = urlsplit(u)
        host = (p.hostname or "").lower()
        port = int(p.port or (443 if p.scheme == "https" else 80))
    except Exception:
        return {}
    if not host:
        return {}
    path = p.path or "/"
    # 有多个文件时按目录授权，单文件按精确 path 授权；不扩大到 /。
    prefix = path if path.endswith("/") else path.rsplit("/", 1)[0] + "/"
    if prefix == "/" and path != "/":
        prefix = path
    rec = {
        "host": host, "port": port, "prefix": prefix,
        "method": str(method or "GET").upper(),
        "provenance": str(provenance or "")[:300],
        "expires_at": time.time() + max(60, int(ttl_s or 3600)),
    }
    key = f"{task_id}:{_GRANT_KEY}"
    rows: list[dict[str, Any]] = []
    with __import__("contextlib").suppress(Exception):
        raw = await store.get_setting(key, "")
        if isinstance(raw, str) and raw:
            rows = json.loads(raw)
        elif isinstance(raw, list):
            rows = raw
    now = time.time()
    rows = [r for r in rows if isinstance(r, dict) and float(r.get("expires_at") or 0) > now]
    # 相同 host/prefix 合并
    rows = [r for r in rows if not (
        str(r.get("host") or "") == rec["host"]
        and str(r.get("prefix") or "") == rec["prefix"]
        and int(r.get("port") or 0) == rec["port"])]
    rows.append(rec)
    with __import__("contextlib").suppress(Exception):
        await store.set_setting(key, json.dumps(rows[-80:], ensure_ascii=False))
    return rec


async def load_artifact_grants(store: Any, task_id: str) -> list[dict[str, Any]]:
    import time
    out: list[dict[str, Any]] = []
    with __import__("contextlib").suppress(Exception):
        raw = await store.get_setting(f"{task_id}:{_GRANT_KEY}", "")
        if isinstance(raw, str) and raw:
            raw = json.loads(raw)
        if isinstance(raw, list):
            out = [r for r in raw if isinstance(r, dict)
                   and float(r.get("expires_at") or 0) > time.time()]
    return out


async def grant_artifacts_from_text(store: Any, task_id: str, text: str, *,
                                    source: str = "") -> list[dict[str, Any]]:
    """从目标响应中登记带签名/带授权参数的 URL。

    仅对明显带签名字段的 URL 自动授权；普通 URL 不会因此放宽 scope。
    """
    import re as _re
    from urllib.parse import urlsplit
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for m in _re.finditer(r"https?://[^\s'\"<>)\]}]+", str(text or "")):
        u = m.group(0).rstrip(".,;")
        if u in seen:
            continue
        seen.add(u)
        low = u.lower()
        if not any(k in low for k in ("authorization=", "signature=", "x-amz-signature=",
                                      "x-goog-signature=", "sig=", "token=")):
            continue
        rec = await add_artifact_grant(store, task_id, u, provenance=f"{source}::{u[:160]}",
                                       method="GET", ttl_s=3600)
        if rec:
            out.append(rec)
    return out
