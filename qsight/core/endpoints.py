"""建模层：把响应沉淀成**接口契约**（docs/127 L2）。

实证：16 题对 `POST /personSuggest → 200` 打了 44 次，却从没沉淀出
"它要哪些字段、要不要鉴权、返回什么结构"；13 次 `login → 401` 也没变成
"我缺哪个字段"。没有契约，规划只能靠"事实列表"平铺，看不出**欠账**。

这里维护一份 `task_memo["endpoints"]`（跨意图共享、随 memo 续存）：

```
METHOD URL -> {status, params, resp_keys, auth, n, forms}
```

三个用途：
1. planner 看见"哪些接口已建模、哪些参数还没试"（欠账驱动）；
2. 同一接口的重复调用有据可查（配合 perception 的恒定响应事实）；
3. 收尾时能直接列出"摸清了什么"，而不是让模型回忆。
"""

from __future__ import annotations

import contextlib
import json
import re
from typing import Any, Iterable

#: 每个任务最多建模多少个接口
MAX_ENDPOINTS = 120
#: 每个接口最多记多少个参数/响应键
MAX_FIELDS = 24
#: 响应里看起来"可当参数用"的键（其余键只做结构记录）
_PARAMISH = re.compile(r"(?i)(id|key|token|uid|user|name|path|file|url|page|size|sort|q|query|"
                       r"cmd|action|type|lang|code|flag|secret|debug|admin|role)")


def _memo(ctx: Any) -> dict:
    memo = getattr(ctx, "task_memo", None)
    if not isinstance(memo, dict):
        extra = getattr(ctx, "extra", None)
        memo = extra.setdefault("task_memo", {}) if isinstance(extra, dict) else {}
    return memo.setdefault("endpoints", {})


def _json_keys(blob: str, depth: int = 0) -> set[str]:
    """从 JSON 里抽键名（最多两层，够用且不炸）。不是 JSON 就返回空。"""
    out: set[str] = set()
    try:
        data = json.loads(blob)
    except Exception:
        return out
    stack = [(data, 0)]
    while stack:
        cur, d = stack.pop()
        if d > 2:
            continue
        if isinstance(cur, dict):
            for k, v in cur.items():
                if isinstance(k, str) and len(k) <= 60:
                    out.add(k)
                if isinstance(v, (dict, list)):
                    stack.append((v, d + 1))
        elif isinstance(cur, list):
            # 列表**不增加层级**：`{"data":{"list":[{"id":..}]}}` 里 id 属于第 2 层，
            # 不是第 3 层 —— 否则最常见的那种"数组包对象"结构一个键都抽不到。
            for v in cur[:5]:
                if isinstance(v, (dict, list)):
                    stack.append((v, d))
    return out


def _req_fields(body: str) -> set[str]:
    """从请求体里抽字段：JSON 键，或 `a=1&b=2` 形式的参数名。"""
    b = (body or "").strip()
    if not b:
        return set()
    keys = _json_keys(b)
    if keys:
        return keys
    if "=" in b:
        return {seg.split("=", 1)[0].strip() for seg in b.split("&") if "=" in seg}
    return set()


def param_candidates(ctx: Any) -> dict[str, str]:
    """页面/JS/表单里挖到的真实参数候选（name -> 来源），不是已试参数。"""
    memo = getattr(ctx, "task_memo", None)
    if not isinstance(memo, dict):
        extra = getattr(ctx, "extra", None)
        memo = extra.setdefault("task_memo", {}) if isinstance(extra, dict) else {}
    raw = memo.get("param_candidates")
    if not isinstance(raw, dict):
        return {}
    return {str(k): str(v) for k, v in raw.items() if str(k).strip()}


def note_param_candidates(ctx: Any, names: Iterable[str], *, source: str = "mine_params",
                          endpoint: str = "") -> int:
    """Record mined parameter names globally and (optionally) under one endpoint."""
    memo = getattr(ctx, "task_memo", None)
    if not isinstance(memo, dict):
        extra = getattr(ctx, "extra", None)
        memo = extra.setdefault("task_memo", {}) if isinstance(extra, dict) else {}
    store = memo.setdefault("param_candidates", {})
    added = 0
    for raw in names or ():
        name = str(raw or "").strip().lstrip("$")
        if not name or len(name) > 48 or name in store:
            continue
        store[name] = f"{source}" + (f"@{endpoint}" if endpoint else "")
        added += 1
    if endpoint:
        key = key_of("GET", endpoint)
        book = memo.setdefault("endpoints", {})
        ent = book.get(key) or {"status": 0, "params": [], "resp_keys": [], "auth": False,
                                "n": 0, "codes": []}
        cur = list(ent.get("candidate_params") or [])
        for raw in names or ():
            name = str(raw or "").strip().lstrip("$")
            if name and name not in cur and len(cur) < MAX_FIELDS:
                cur.append(name)
        ent["candidate_params"] = cur
        ent["candidate_source"] = source
        book[key] = ent
        if len(book) > MAX_ENDPOINTS:
            for k in list(book)[: MAX_ENDPOINTS // 2]:
                book.pop(k, None)
    return added


def key_of(method: str, url: str) -> str:
    from urllib.parse import urlsplit

    with contextlib.suppress(Exception):
        sp = urlsplit(url)
        path = sp.path or "/"
        return f"{str(method or 'GET').upper()} {sp.netloc}{path}"[:300]
    return f"{str(method or 'GET').upper()} {str(url)[:200]}"


def note(ctx: Any, method: str, url: str, status: int, *, req_body: str = "",
         resp_text: str = "") -> None:
    """更新一个接口的契约（幂等累加）。"""
    key = key_of(method, url)
    book = _memo(ctx)
    ent = book.get(key) or {"status": 0, "params": [], "resp_keys": [], "auth": False,
                            "n": 0, "codes": []}
    codes = list(ent.get("codes") or [])
    if status and status not in codes:
        codes = (codes + [int(status)])[-6:]
    ent["codes"] = codes
    if status:
        ent["status"] = int(status)
    ent["n"] = int(ent.get("n") or 0) + 1
    # 4xx 计数（docs/173 P0-3）：只有路径**猜错**的比例能证明"该去做入口发现了"。
    if int(status or 0) >= 400:
        ent["f4"] = int(ent.get("f4") or 0) + 1
    if int(status or 0) in (401, 403):
        ent["auth"] = True
    params = set(ent.get("params") or []) | _req_fields(req_body)
    resp_keys = set(ent.get("resp_keys") or []) | _json_keys(resp_text or "")
    ent["params"] = sorted(params)[:MAX_FIELDS]
    ent["resp_keys"] = sorted(resp_keys)[:MAX_FIELDS]
    book[key] = ent
    if len(book) > MAX_ENDPOINTS:
        for k in list(book)[: MAX_ENDPOINTS // 2]:
            book.pop(k, None)


def summary(ctx: Any, *, limit: int = 10) -> str:
    """给 planner 看的"接口契约"块（没有内容就返回空串）。"""
    book = _memo(ctx)
    if not book:
        return ""
    rows: list[str] = []
    for key, ent in sorted(book.items(), key=lambda kv: -int(kv[1].get("n") or 0))[:limit]:
        codes = "/".join(str(c) for c in (ent.get("codes") or [])[-3:]) or str(ent.get("status") or "?")
        params = "、".join(ent.get("params") or []) or "（还没试过参数）"
        keys = "、".join((ent.get("resp_keys") or [])[:6]) or "—"
        auth = "需要身份" if ent.get("auth") else "未要求身份"
        untried = [k for k in (ent.get("resp_keys") or []) if _PARAMISH.search(k)
                   and k not in (ent.get("params") or [])][:4]
        cand = [k for k in (ent.get("candidate_params") or [])
                if k not in (ent.get("params") or [])][:6]
        rows.append(f"- `{key}` 状态 {codes}；调用 {ent.get('n')} 次；{auth}；"
                    f"试过参数：{params}；响应键：{keys}"
                    + (f"；**页面/JS 参数候选（未测）**：{'、'.join(cand)}" if cand else "")
                    + (f"；**没用过的可试键**：{'、'.join(untried)}" if untried else ""))
    return ("\n\n## 接口契约（系统建模，客观）\n" + "\n".join(rows)
            + "\n优先把「没用过的可试键」和「调用 1 次就停下的接口」补完 —— "
              "这是已知的欠账，比开新路径更可能有产出。")


async def coverage(store: Any, task_id: str, *, limit: int = 8) -> str:
    """已发现但**未测**的资产（欠账）。`untested_assets` 早就有了，缺的是让它进上下文。"""
    with contextlib.suppress(Exception):
        rows = await store.untested_assets(task_id, limit=limit) or []
        if not rows:
            return ""
        items = []
        for r in rows[:limit]:
            v = str(r.get("value") or r.get("url") or "")[:80]
            if v:
                items.append(f"`{v}`")
        if not items:
            return ""
        return ("\n\n## 已发现但没测过（欠账）\n- " + "、".join(items)
                + "\n这些是从页面/JS/流量里真的拿到的入口，测试它们的命中率远高于猜新路径。")
    return ""
