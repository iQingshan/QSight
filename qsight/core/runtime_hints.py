"""运行期人工提示的一小块共享状态（docs/124 §2.6）。

`add_runtime_hint` 原来是 `graphs/task.py` 的模块级函数，而 `core/tools.py`
（`add_hint` 工具）要 import 它 —— 于是 **core 反向依赖 graphs**，
并且和 `graphs.task → core.tools` 一起构成了整个仓库唯一的 import 环。

状态本身与"图"无关：一个 task_id → 待消费的提示列表。放在 core 里，
两个方向都变成"依赖 core"，环就断了。
"""

from __future__ import annotations

#: task_id -> [message]（对话里 add_hint 写入，下一轮 plan 消费后清空）
_RUNTIME_HINTS: dict[str, list[str]] = {}
#: 单个任务最多攒多少条（防止无脑刷提示把 planner 上下文顶爆）
MAX_HINTS = 32


def add_hint(task_id: str, message: str) -> None:
    text = str(message or "").strip()[:1000]
    if not task_id or not text:
        return
    bucket = _RUNTIME_HINTS.setdefault(str(task_id), [])
    bucket.append(text)
    if len(bucket) > MAX_HINTS:
        del bucket[:-MAX_HINTS]


def take_hints(task_id: str) -> list[str]:
    """取走并清空（plan 每轮消费一次）。"""
    return _RUNTIME_HINTS.pop(str(task_id or ""), [])


def peek(task_id: str) -> list[str]:
    """看一眼不清空（观测接口用）。"""
    return list(_RUNTIME_HINTS.get(str(task_id or ""), []))
