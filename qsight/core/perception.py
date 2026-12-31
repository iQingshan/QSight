"""感知层：**这条响应到底有没有带来新信息**（docs/127 L1）。

证据：一小时里 16 题对 `POST /personSuggest → 200` 打了 **44 次**、`/user/info` 14 次，
去重后只剩 105/203 条工具调用；28 题 748 个请求里 481 个 4xx。它不是不会做，
而是**不知道"我刚做的这件事有没有新信息"**。

这里只做三件事，都不下命令、不判题型：

1. `fingerprint()`：同端点同响应的归一指纹（抹掉时间戳/耗时这类每次都变的东西）；
2. `note_response()`：同一指纹累计到阈值 → 产出一条**事实**写回图上（不是拦它，是让它看见）；
3. `novelty()`：从响应里抽"新出现的信号"（键名/路径/长 token），为零就记一次零增量。

状态挂在 `task_memo["perception"]`（跨意图共享，stop/resume 时随 memo 续存）。
"""

from __future__ import annotations

import hashlib
import re
import time
from typing import Any

#: 同一 (method,url) 同一响应指纹累计到几次就当成"恒定响应"
SAME_AFTER = 3
#: 恒定之后多久内不再重复提醒（秒）
SAME_TTL = 900
#: 每个任务最多记多少个端点（防撑爆 memo）
RESP_MAX = 300
#: 新颖信号的候选：JSON 键、路径段、长标识符
_SIGNAL = re.compile(r"[A-Za-z_][A-Za-z0-9_\-]{5,}|/[A-Za-z0-9_\-./]{4,}")
_VOLATILE = (
    (re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?"), "<ts>"),
    (re.compile(r"\b\d{2}:\d{2}:\d{2}\b"), "<ts>"),
    (re.compile(r"\b\d+(?:\.\d+)?\s*ms\b"), "<ms>"),
    (re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"), "<uuid>"),
    (re.compile(r'"?(?:timestamp|time|now|date|nonce|trace_id|request_id)"?\s*[:=]\s*"?[^",}\s]+'),
     "<ts>"),
)


def _store(ctx: Any) -> dict:
    memo = getattr(ctx, "task_memo", None)
    if not isinstance(memo, dict):
        extra = getattr(ctx, "extra", None)
        memo = extra.setdefault("task_memo", {}) if isinstance(extra, dict) else {}
    return memo.setdefault("perception", {"resp": {}, "signals": [], "zero": 0, "total": 0})


def normalize(text: str) -> str:
    t = str(text or "")
    for pat, rep in _VOLATILE:
        t = pat.sub(rep, t)
    return re.sub(r"\s+", " ", t).strip()


def fingerprint(text: str) -> str:
    norm = normalize(text)
    return hashlib.sha1(norm.encode("utf-8", "replace")).hexdigest()[:12] if norm else "EMPTY"


def novelty(ctx: Any, text: str, *, limit: int = 4000) -> int:
    """返回"这次响应里新出现的信号个数"（0 = 零增量）。

    信号 = 新键名 / 新路径 / 新长标识符。刻意做得粗糙：它的用途是**相对比较**
    （这步和第 5 步比，信息量是变多还是变少），不是精确度量。
    """
    st = _store(ctx)
    seen = set(st.get("signals") or [])
    fresh: set[str] = set()
    for m in _SIGNAL.finditer(str(text or "")[:limit]):
        tok = m.group(0)
        if tok not in seen:
            fresh.add(tok)
    if fresh:
        seen |= fresh
        st["signals"] = list(seen)[-4000:]          # 有界：只留最近 4000 个
    st["total"] = int(st.get("total") or 0) + 1
    if not fresh:
        st["zero"] = int(st.get("zero") or 0) + 1
    return len(fresh)


def stats(ctx: Any) -> dict:
    st = _store(ctx)
    total = int(st.get("total") or 0)
    zero = int(st.get("zero") or 0)
    return {"calls": total, "zero_gain": zero,
            "zero_ratio": (zero / total) if total else 0.0,
            "endpoints": len(st.get("resp") or {})}


def _spawn(coro: Any) -> None:
    """把"写事实"这类副作用丢给事件循环，别阻塞同步的 note_call。

    `note_call` 是同步函数（工具返回后立刻跑），不能 await；但事实必须真落库。
    有运行中的循环 → create_task；没有（纯同步测试/脚本）→ 直接关掉协程，不报错。
    """
    import asyncio
    import contextlib

    with contextlib.suppress(Exception):
        loop = asyncio.get_running_loop()
        loop.create_task(coro)
        return
    with contextlib.suppress(Exception):
        coro.close()


def _shape(text: str) -> tuple[int, int, str]:
    """响应"形态"：长度桶 + 结果条数 + 首条键集合哈希。

    为什么要形态而不是全等：28 题里 `q=CVE` 返回 2 条(328B)、`q[$regex]=` 返回 0 条(15B) ——
    两者都 200、内容都合法，**差异本身就是证据**（说明参数被解析、查询被改写）。
    只比对"完全相同"永远抓不到这种情况。
    """
    import json as _json

    body = str(text or "")
    n = 0
    keys = ""
    try:
        data = _json.loads(body[body.find("{"): body.rfind("}") + 1] or "{}")
        if isinstance(data, dict):
            for k in ("results", "data", "items", "rows", "list"):
                v = data.get(k)
                if isinstance(v, list):
                    n = len(v)
                    if v and isinstance(v[0], dict):
                        keys = ",".join(sorted(v[0].keys())[:8])
                    break
    except Exception:
        pass
    bucket = 0 if not body.strip() else (1 if len(body) < 64 else
                                        min(9, len(body) // 200 + 2))
    return bucket, n, keys


def note_response(ctx: Any, method: str, url: str, text: str) -> str:
    """记一次响应；三种情况会给模型提示：

    1. 同端点同响应累计到阈值 → 落"恒定响应"事实（信息增益 0）；
    2. **同端点、不同输入的响应形态不同** → 落"响应差异"事实（差异即证据）；
    3. 都没有 → 静默。

    为什么写成事实而不是纯提示：事实会进图、进 planner 上下文、进最终报告；
    提示只在当前意图里活一轮。（实测 44 次重复就是"没人告诉过它这件事已经知道了"。）
    """
    key = f"{str(method or 'GET').upper()} {str(url or '')[:180]}"
    st = _store(ctx)
    book = st.setdefault("resp", {})
    ent = book.get(key) or {"fp": "", "n": 0, "until": 0.0, "shape": None, "diff_until": 0.0}
    fp = fingerprint(text)
    shape = _shape(text)
    store = getattr(ctx, "store", None)

    # ---- 形态差异（差异即证据）----
    # ❗按**去掉 query 的端点**比较：`q=CVE` 与 `q[$regex]=` 是同一个端点的不同输入，
    # 用完整 URL 当键就永远比不到一起（第一版就是这么错的，测试直接抓到）。
    from urllib.parse import urlsplit as _us

    with __import__("contextlib").suppress(Exception):
        _sp = _us(str(url or ""))
        _ep = f"{str(method or 'GET').upper()} {_sp.netloc}{_sp.path}"
    _ep = locals().get("_ep") or key
    shapes = st.setdefault("shapes", {})
    note = ""
    prev = shapes.get(_ep)
    if prev is not None and prev != shape and float(shapes.get(_ep + "|until") or 0) <= time.time():
        shapes[_ep + "|until"] = time.time() + SAME_TTL
        if store is not None:
            _spawn(store.record_fact(
                ctx.task_id, int(getattr(ctx, "intent_id", 0) or 0),
                f"响应差异：{_ep}",
                f"同一端点在**不同输入**下形态不同：条数 {prev[1]} → {shape[1]}，"
                f"字段集 {'一致' if prev[2] == shape[2] else '变化'}，长度桶 {prev[0]} → {shape[0]}。"
                "差异本身说明输入被应用解析/改写 —— 这是可利用信号，不要当成「没反应」。",
                synthetic=True))
        note = (f"\n\n[响应差异] `{_ep}` 在不同输入下形态不同（条数 {prev[1]}→{shape[1]}，"
                f"长度桶 {prev[0]}→{shape[0]}）。**差异就是证据**：说明参数被解析并改写了查询。"
                "下一步据此推进（换操作符/换字段/换投影把数据读出来），不要判成「无效」。\n")
    shapes[_ep] = shape

    if fp == ent.get("fp"):
        ent["n"] = int(ent.get("n") or 0) + 1
    else:
        ent["n"], ent["fp"] = 1, fp
    book[key] = ent
    if len(book) > RESP_MAX:
        for k in list(book)[: RESP_MAX // 2]:
            book.pop(k, None)

    if int(ent["n"]) < SAME_AFTER or float(ent.get("until") or 0) > time.time():
        return note
    ent["until"] = time.time() + SAME_TTL
    ent["n"] = 0                                  # 冷却后重新累计
    if store is not None:
        _spawn(store.record_fact(
            ctx.task_id, int(getattr(ctx, "intent_id", 0) or 0),
            f"恒定响应：{key}（{SAME_AFTER} 次相同）",
            f"该端点在同一参数下返回了 {SAME_AFTER} 次完全相同的响应 —— "
            "再发同样的请求不会得到新信息。要么改参数/身份/路径，要么换端点。",
            synthetic=True))
    return note + (f"\n\n[同响应 {SAME_AFTER} 次] `{key}` 又返回了**完全相同**的响应。"
                   "信息增益为 0：要么改一个真正会变的参数（身份/分页/对象 id）、"
                   "要么走别的端点，要么这已经是最好的结果了 —— 把它变成结论/发现。\n")


async def note_intent_gain(ctx: Any, intent_id: int) -> None:
    """意图收尾时把"零增量次数"写回节点 detail，供 planner 的边际产出块使用。"""
    st = _store(ctx)
    zero, total = int(st.get("zero") or 0), int(st.get("total") or 0)
    if not total:
        return
    import contextlib as _cx

    with _cx.suppress(Exception):
        node = await ctx.store.get_node(int(intent_id))
        cur = str(node.get("detail") or "")
        note = f"零增量 {zero}/{total}"
        if note in cur:
            return
        await ctx.store.update_node(int(intent_id),
                                    detail=(cur + ("｜" if cur else "") + note)[:2000])
