"""推理层：**未闭合的环**（docs/127 L3）。

实证：一小时里假设写了 18–31 条、发现 1 条、flag 0 个；假设写了不验、验了不回头改。
根因是上下文里只有"事实列表"和"计数"，没有"哪条链还缺什么"。

这里把三类未闭合的东西摆到一行：
* 未证明的目标（还差什么证据）；
* 仍然 open 的假设（判据/下一步是什么）；
* 尚未独立验证的发现（缺的是"第二种手段复现"）。
"""

from __future__ import annotations

import contextlib
from typing import Any

#: 最多列多少条（再多 planner 也读不完）
LIMIT = 10


def _short(text: Any, n: int = 70) -> str:
    s = " ".join(str(text or "").split())
    return s[:n] + ("…" if len(s) > n else "")


def _missing_from(detail: str, payload: dict) -> str:
    """从假设的 detail/payload 里抽"缺什么"。

    优先用模型自己写的 `requires`/`missing`（结构化），否则从文本里找"缺/需要/未"。
    """
    for key in ("requires", "missing", "blocked_by", "precondition"):
        v = payload.get(key)
        if isinstance(v, (list, tuple)):
            items = [_short(x, 40) for x in v if str(x).strip()]
            if items:
                return "、".join(items[:3])
        elif isinstance(v, str) and v.strip():
            return _short(v, 60)
    import re

    m = re.search(r"(缺[^，。；\n]{2,40}|需要[^，。；\n]{2,40}|未[^，。；\n]{2,30})", detail or "")
    return m.group(1) if m else ""


async def open_loops(store: Any, task_id: str, *, limit: int = LIMIT) -> str:
    """给 planner 的"未闭合的环"块（没内容返回空串）。"""
    rows: list[str] = []
    with contextlib.suppress(Exception):
        goals = await store.list_nodes(task_id, kind="goal", limit=12) or []
        for g in goals:
            if str(g.get("state") or "") in ("proven", "done"):
                continue
            rows.append(f"- 目标未证明：{_short(g.get('summary'), 60)}")
    with contextlib.suppress(Exception):
        for h in (await store.open_hypotheses(task_id, limit=6)) or []:
            # `open_hypotheses` 只回 id/text/criterion/…；条件信息可能在 payload 或判据里
            payload = h.get("payload") if isinstance(h.get("payload"), dict) else {}
            miss = _missing_from(str(h.get("criterion") or h.get("detail") or ""), payload)
            rows.append(f"- 假设待验 H#{h.get('id')}：{_short(h.get('text'), 56)}"
                        + (f"（缺：{miss}）" if miss else "（写清判据再验，或给结局）"))
    with contextlib.suppress(Exception):
        for f in (await store.unreviewed_findings(task_id, limit=6)) or []:
            rows.append(f"- 发现未闭环 #{f.get('id')}：{_short(f.get('title'), 56)}"
                        "（缺：用**不同手段**独立复现一次）")
    if not rows:
        return ""
    return ("\n\n## 未闭合的环（客观）\n" + "\n".join(rows[:limit])
            + "\n优先补「缺的那一项」，而不是开新方向：一条链只有闭合了才算产出。")
