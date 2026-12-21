"""把平台进度写回任务设置（收尾闸门依赖它）。

实现已下沉到 `core/flags.remember_progress`（docs/124 §2.6）：
`core/tools.py` 提交成功后要写进度，而 core 不该反向依赖 bench。
这里保留同名函数作转发，arena / tests 的老调用点不变。
"""

from __future__ import annotations

from typing import Any

from qsight.core.flags import remember_progress as remember  # noqa: F401


async def remember_compat(store: Any, task_id: str, res: dict[str, Any]) -> str:
    """显式别名：给"想用新名字"的调用点用。"""
    return await remember(store, task_id, res)
