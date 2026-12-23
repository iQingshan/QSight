"""生效配置的单一视图（docs/81 B3）。

**问题**：配置有三个来源——`Settings`（代码默认 + `.env`）、DB `settings` 表、
以及运行时 `setattr` 热改。合并逻辑散在 `api/routes/settings.py` 与 `engine/runner.py`，
"改了没生效"只能靠读代码判断。

**做法**：`effective(settings, db_values)` 返回 `{key: (value, source)}`，
`source ∈ {"default", "env", "db", "runtime"}`。所有读配置的入口只信这一份。

判定 `env` 的方式：`Settings` 由 pydantic-settings 从 `QS_*` 读取，字段一旦被
环境变量覆盖就很难反向判断，所以这里用"该字段对应 `QS_<NAME>` 是否存在"来标注来源
（够用且不引入新依赖；不确定的环境变量一律按 default 处理，不猜）。
"""

from __future__ import annotations

import os
from typing import Any

#: **唯一**的可改配置清单：路由白名单、/settings/effective 的 editable 标记、
#: 前端设置页都从这里取。曾经存在两份（routes/settings.py 一份、这里一份），
#: 结果新加的 chain_* 只进了一份 —— 界面上显示"不可编辑"，实际却可改。
EDITABLE = frozenset({
    # 预算 / 并发
    "worker_count", "max_rounds", "max_steps", "planner_max_intents", "wake_debounce_ms",
    "task_timeout_s", "task_token_budget", "chat_max_turns",
    "task_max_llm_calls", "task_budget_hard",
    # 上下文预算（直接影响每次调用的输入 token，进而影响首 token 延迟）
    "history_budget_chars", "history_keep_tail", "output_handle_chars", "settle_turns",
    # 工具 / 沙箱 / 网络
    "tool_timeout_s", "tool_output_kb", "req_per_sec", "req_per_min",
    "bash_enabled", "bash_requires_approval", "task_sandbox",
    "sandbox_backend", "sandbox_image", "sandbox_network", "sandbox_cpus",
    "sandbox_memory_mb", "sandbox_pids", "proxy_enabled",
    # 安全
    "allow_private_targets", "approval_ttl_s", "operator_takeover_enabled",
    # OAST 带外回连：目标可达的回调基地址（后台设置热更新，随 target 环境变化）
    "oast_base_url",
    # RAG
    "rag_enabled", "rag_top_k",
    # 能力：链式派生（docs/84）
    "chain_derive_enabled", "chain_max_depth", "chain_max_derived",
    # 资源：checkpoint 保留（docs/82）
    "checkpoint_keep_per_thread", "checkpoint_keep_done", "checkpoint_gc_interval_s",
})
#: 兼容旧名（内部还有引用）
EDITABLE_HINT = EDITABLE

_SECRET_HINTS = ("key", "token", "password", "secret")


def _is_secret(key: str) -> bool:
    low = key.lower()
    return any(h in low for h in _SECRET_HINTS)


def effective(settings: Any, db_values: dict[str, Any] | None = None,
              *, runtime: dict[str, Any] | None = None) -> dict[str, dict[str, Any]]:
    """返回每个键的生效值与来源。

    优先级：runtime（本次进程内 setattr 过的）> db > env > default。
    DB 里存在但 Settings 没有的键会被忽略（避免历史脏键污染）。
    """
    db_values = db_values or {}
    runtime = runtime or {}
    out: dict[str, dict[str, Any]] = {}
    fields = getattr(settings, "model_fields", None) or getattr(settings, "__fields__", {})
    for key in fields:
        value = getattr(settings, key, None)
        source = "default"
        env_key = f"QS_{key.upper()}"
        if env_key in os.environ:
            source = "env"
        if key in db_values and db_values[key] is not None and db_values[key] != "":
            value, source = db_values[key], "db"
        if key in runtime:
            value, source = runtime[key], "runtime"
        item: dict[str, Any] = {"value": "<hidden>" if _is_secret(key) else value,
                                "source": source,
                                "editable": key in EDITABLE_HINT}
        if key in db_values:
            item["db_value"] = "<hidden>" if _is_secret(key) else db_values[key]
        out[key] = item
    # DB 里有、Settings 里没有的键：明确报出来（通常是拼错或已废弃）
    orphans = sorted(k for k in db_values if k not in fields)
    if orphans:
        out["_orphans"] = {"value": orphans, "source": "db", "editable": False}
    return out


def diff_note(rows: dict[str, dict[str, Any]]) -> list[str]:
    """把"DB/运行时值与默认不同"的键列出来——排查"改了没生效"的第一现场。"""
    out = []
    for key, item in rows.items():
        if key.startswith("_"):
            continue
        if item["source"] in ("db", "runtime"):
            out.append(f"{key} = {item['value']!r}（来自 {item['source']}）")
    return out
