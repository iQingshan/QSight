"""任务级安全模式：授权渗透中的只读/反破坏约束。

这不是“提示词建议”，而是工具层硬门禁：一旦任务处于只读模式，
GET/HEAD/OPTIONS 之外的 HTTP 方法，以及常见的目标侧写操作命令都会被拒绝。
本地工作区文件操作仍允许（分析/写证据），但不得用 shell 对目标做删改。
"""

from __future__ import annotations

import re
from typing import Any

_KEY = "task.safety.read_only"
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

_NET_MUTATE = re.compile(
    r"(?is)\b(?:curl|wget|http)\b.*?"
    r"(?:\s-X\s*(?:POST|PUT|PATCH|DELETE)\b|\s--request\s*(?:POST|PUT|PATCH|DELETE)\b|"
    r"\s(?:-d|--data|--data-raw|--data-binary|-F|--form|-T|--upload-file|"
    r"--post-data|--post-file)\b)")


async def set_read_only(store: Any, task_id: str, enabled: bool = True,
                        *, note: str = "") -> None:
    with __import__("contextlib").suppress(Exception):
        await store.set_setting(f"{_KEY}.{task_id}", "1" if enabled else "0")
        if note:
            await store.add_activity(
                task_id, 0, 0, "system", "安全模式",
                f"只读授权渗透：{note}" if enabled else f"解除只读模式：{note}",
                kind="system")


async def is_read_only(store: Any, task_id: str) -> bool:
    try:
        v = await store.get_setting(f"{_KEY}.{task_id}", "0")
        return str(v or "").strip().lower() in {"1", "true", "yes", "read_only", "readonly"}
    except Exception:
        return False


def mutating_http_method(method: str) -> bool:
    return str(method or "GET").upper() not in SAFE_METHODS


def destructive_shell(command: str) -> bool:
    """只拦“经网络删除/修改目标”的命令；本地工作区写文件不在内。"""
    cmd = str(command or "")
    if not cmd:
        return False
    if _NET_MUTATE.search(cmd):
        return True
    # 常见的删改数据库/文件命令，若携带目标连接信息，视为目标写操作。
    if re.search(r"(?i)\b(?:mysql|psql|sqlite3|redis-cli|mongo)\b.*"
                 r"(?:drop\s+table|delete\s+from|update\s+\w+\s+set|truncate|flushall|del\s+)",
                 cmd):
        return True
    return False
