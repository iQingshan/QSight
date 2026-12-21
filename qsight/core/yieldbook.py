"""产出记账（docs/173 P0-1）：把"事实"分成**有信息量**和**只是确认没有**两类。

为什么必须分：实测事实里 36% 是「不存在 / 不可达 / 越界 / 不可利用 / 占位」——
它们被当成产出，于是 `yield_rate` 看起来正常、收口闸永远能过，空转被合法化
（c-07 用 97 次收口换 99 条事实、0 个请求、0 分）。

这里只做两件事：
* `mark(ctx, summary, detail)`：记一笔（按 task_memo，跨意图共享）；
* `stats(ctx)`：返回 `(productive, no_yield)`，供收口闸与规划层判断。
"""

from __future__ import annotations

import re
from typing import Any

#: 否定/封闭型结论的特征词（越少越好：只认明确的"没有"语义）
NEGATIVE = re.compile(
    r"(不存在|不可达|连不上|无法访问|无攻击面|不可利用|越界|已排除|判死|无有效|"
    r"没有发现|未被利用|无注入|被拦截|no route|unreachable|not found|n/a)", re.I)


def is_negative(text: str) -> bool:
    """这条结论是不是"确认没有"型（没有新增信息量）。"""
    return bool(NEGATIVE.search(str(text or "")))


def _book(ctx: Any) -> dict:
    tm = getattr(ctx, "task_memo", None)
    if not isinstance(tm, dict):
        extra = getattr(ctx, "extra", None)
        tm = extra.setdefault("task_memo", {}) if isinstance(extra, dict) else {}
    book = tm.setdefault("yield", {})
    if not isinstance(book, dict):
        book = {}
        tm["yield"] = book
    return book


def mark(ctx: Any, summary: str, detail: str = "") -> bool:
    """记一条事实的产出属性，返回"是否有信息量"。"""
    pos = not is_negative(f"{summary} {detail}")
    book = _book(ctx)
    key = "productive" if pos else "no_yield"
    book[key] = int(book.get(key) or 0) + 1
    return pos


def stats(ctx: Any) -> tuple[int, int]:
    book = _book(ctx)
    return int(book.get("productive") or 0), int(book.get("no_yield") or 0)


def note(ctx: Any, *, min_productive: int = 2) -> str:
    """产出画像（给规划/收口看的客观事实）。"""
    pos, neg = stats(ctx)
    if pos + neg < 4:
        return ""
    if pos >= min_productive:
        return ""
    return (f"\n\n## 产出画像（客观）\n本任务已记 {pos + neg} 条事实，其中**有信息量的只有 {pos} 条**，"
            f"{neg} 条是「不存在/不可达/越界」型结论 —— 它们不算探索进展。\n"
            "下一步要**换成能拿到新数据的动作**：换身份（`credential_id`）、换参数维度、"
            "换端点（`list_untested_assets`）、或换目标端口；继续确认「没有」不会得分。")
