"""变体熔断（docs/114 D1，docs/134 拆出）：同一端点换写法硬轰时的止损。

实测用 6 种写法（`%2f` / `%69` / `..//` / `;` …）轰同一个端点全部 403/404，
而去重按 `method + url + body` 全等 —— 改一个字节就绕过，于是熔断永远不触发。
这里把"同一个端点的不同写法"按**语义**归一成一个键，4xx 累计到阈值就冷却，
并在给模型的文本里给出**出路**（换端点/换方法/换身份/换数据来源），不是禁止。

放这里而不是 `core/hints.py`：hints 是接线层（有 525 行棘轮），
这个域有自己的状态机与判定逻辑，独立成模块才好继续长。
"""

from __future__ import annotations

import re
import time
from typing import Any

#: 同 host + 同规范化路径 连续几次 4xx 就熔断
VARIANT_AFTER = 3
#: 熔断冷却（比通道死亡的 1800 短：可能只是参数不对，换参数仍该允许）
VARIANT_TTL = 600


def host_of(url: str) -> str:
    """取 host:port（纯字符串处理，避免 `urlsplit().netloc` 在极端 URL 上返回 bytes）。"""
    from urllib.parse import urlsplit

    try:
        sp = urlsplit(str(url))
        host = (sp.hostname or "").strip().lower()
        port = sp.port
    except Exception:
        return ""
    if not host:
        return ""
    return f"{host}:{port}" if port else host


def norm_path(url: str) -> str:
    """把"同一个端点的不同写法"折叠成一个键。

    实测用 6 种变体轰同一个端点全部 403/404（%2f / %69 / ..// / ; …），
    而去重按 method+url+body 全等 —— 改一个字节就绕过。这里按语义归一。
    """
    from urllib.parse import unquote, urlsplit

    raw = str(url or "")
    try:
        path = urlsplit(raw).path
    except Exception:
        path = raw
    if not path:
        path = raw
    for _ in range(2):                        # 双重解码：%252f -> %2f -> /
        prev = path
        path = unquote(path)
        if path == prev:
            break
    path = re.sub(r"/+", "/", path)
    # `../` 要**抵消前一段**而不是删掉自己：`/baike/../baike/x` == `/baike/x`。
    # （第一版写成 `re.sub(r"/\.\.?/", "/")` 得到 `/baike/baike/x`，把 6 种变体
    #   拆成了两个键，熔断永远不触发 —— 见 docs/114 的 review 记录。）
    for _ in range(4):
        prev = path
        path = re.sub(r"/[^/]+/\.\.(?=/|$)", "", path)
        if path == prev:
            break
    path = re.sub(r"/\.{1,2}(?=/|$)", "", path)      # 残留的 `/./`、`/..`
    path = re.sub(r"/+", "/", path)
    path = path.replace(";", "").replace("\x00", "")
    return (path.lower().rstrip("/") or "/")[:160]


def variant_key(method: str, url: str) -> str:
    """熔断键：方法 + 主机 + 规范化路径（**不含状态码**，前置检查时还不知道结果）。"""
    return f"{str(method or 'GET').upper()} {host_of(url)} {norm_path(url)}"


def status_of(text: str) -> int:
    """从工具输出里取状态码（`-> 403` / `"status": 403` / `HTTP/1.1 403`）。"""
    for pat in (r"->\s*(\d{3})", r'"status":\s*(\d{3})',
                r"HTTP/[\d.]+\s+(\d{3})", r"\bstatus[=:]\s*(\d{3})"):
        m = re.search(pat, str(text or ""))
        if m:
            return int(m.group(1))
    return 0


def _variants(ctx: Any) -> dict[str, Any]:
    memo = getattr(ctx, "task_memo", None)
    if isinstance(memo, dict):
        return memo.setdefault("variants", {})
    extra = getattr(ctx, "extra", None)
    if isinstance(extra, dict):
        return extra.setdefault("_variants", {})
    return {}


def variant_note(ctx: Any, method: str, url: str, text: str) -> None:
    """记一次"打这个端点"的结果：4xx 累计，2xx/3xx 清账。"""
    book = _variants(ctx)
    if not book and not isinstance(getattr(ctx, "task_memo", None), dict) \
            and not isinstance(getattr(ctx, "extra", None), dict):
        return
    status = status_of(text)
    if not status or not (400 <= status < 500):
        if status:                             # 通了就清账（3xx/2xx）
            book.pop(variant_key(method, url), None)
        return
    key = variant_key(method, url)
    ent = book.setdefault(key, {"n": 0, "until": 0.0, "code": 0, "urls": []})
    ent["n"] = int(ent.get("n") or 0) + 1
    ent["code"] = status
    ent["urls"] = (list(ent.get("urls") or []) + [str(url)[:90]])[-6:]
    if ent["n"] >= VARIANT_AFTER:
        ent["until"] = time.time() + VARIANT_TTL
    if len(book) > 200:                        # 别把 memo 撑爆
        for k in list(book)[:100]:
            book.pop(k, None)


def variant_block(ctx: Any, method: str, url: str) -> str | None:
    """该端点是否已被判"换写法无效"。命中返回给模型看的事实（不禁止，只给结论和出路）。"""
    ent = _variants(ctx).get(variant_key(method, url)) or {}
    if float(ent.get("until") or 0) <= time.time():
        return None
    n = int(ent.get("n") or 0)
    code = int(ent.get("code") or 0)
    tries = "、".join(f"`{u}`" for u in (ent.get("urls") or [])[-4:])
    return (f"[熔断] `{variant_key(method, url)}` 已经用 {n} 种写法试过，全部 {code}。"
            f"换个编码再打也不会有新结果（已试：{tries}）。\n"
            f"冷却约 {VARIANT_TTL // 60} 分钟。现在换维度：换端点 / 换方法 / 换身份 / "
            f"换数据来源（已抓到的响应、JS、备份、配置文件）。"
            "思路仍然是「这个端点存在但参数不对」时，先 `discover_endpoints` / "
            "`harvest_frontend` 把真实路径清单拿到，别再猜相邻路径。")
