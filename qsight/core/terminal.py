"""核心小工具：id、终止原因、错误类型。"""

from __future__ import annotations

import secrets
import time
from typing import Literal

TerminalReason = Literal[
    "completed",
    "no_result",
    "blocked",
    "model_error",
    "cancelled",
    "timeout",
    "killed_by_planner",
    "awaiting_approval",
]

TASK_STATUS = Literal["queued", "running", "paused", "done", "failed", "stopped",
                      "timed_out", "interrupted"]


def new_task_id() -> str:
    return f"t_{int(time.time()):x}{secrets.token_hex(3)}"


def new_node_key() -> str:
    return secrets.token_hex(6)


def thread_id(task_id: str, kind: str, suffix: str | int = "") -> str:
    """LangGraph 线程命名（严格约定，见 docs/05 §2）。

    planner 每轮一个新线程；worker 一条意图一个线程。
    """
    base = f"task:{task_id}:{kind}"
    return f"{base}:{suffix}" if suffix != "" else base


class QSightError(Exception):
    code = "internal_error"
    status = 500

    def __init__(self, message: str, *, hint: str = "") -> None:
        super().__init__(message)
        self.message = message
        self.hint = hint


class NotFound(QSightError):
    code, status = "not_found", 404


class InvalidRequest(QSightError):
    code, status = "invalid_request", 400


class ScopeViolation(QSightError):
    """越界访问：反制防护的第一道闸。"""

    code, status = "scope_violation", 403


class GuardDenied(QSightError):
    code, status = "guard_denied", 403


class BudgetExceeded(QSightError):
    code, status = "budget_exceeded", 429
