"""独立上下文的子 Agent（docs/266；参考 DSH subagent：自己的消息/工具上下文，回传结构化结果）。

不是"同一 worker 换个提示"：子 Agent 会创建新的 ToolContext + 新的 worker 子图调用，
父 worker 只收到结构化结果（role/terminal/self_eval/writes），不共享消息历史。
深度限制 1 层，防递归；子 Agent 不挂 subagent_run。
"""

from __future__ import annotations

import contextlib
import json
import uuid
from typing import Any

from pydantic import BaseModel, Field


def _role_hint() -> str:
    try:
        from qsight.core import roles as _roles

        return "/".join(_roles.role_names())
    except Exception:
        return "source_auditor/business_tester/protocol_tester/verifier/coverage_manager/chain_owner"


class SubagentArgs(BaseModel):
    role: str = Field(description="子 Agent 角色：" + _role_hint())
    objective: str = Field(description="独立子任务目标（越具体越好；子 Agent 看不到父对话，只看到这段目标）")
    max_steps: int = Field(default=10, description="子 Agent 步数上限（4..30）")


def _summary(result: dict[str, Any]) -> str:
    if not isinstance(result, dict):
        return str(result)[:400]
    se = result.get("self_eval") or {}
    bits = [f"terminal={result.get('terminal') or 'unknown'}",
            f"steps={result.get('steps', 0)}",
            f"writes={result.get('facts', 0)}f/{result.get('assets', 0)}a/{result.get('findings', 0)}d"]
    if se.get("done") is not None:
        bits.append(f"done={bool(se.get('done'))}")
    if se.get("blocked_by"):
        bits.append(f"blocked_by={str(se.get('blocked_by'))[:160]}")
    if se.get("next_hint"):
        bits.append(f"next_hint={str(se.get('next_hint'))[:160]}")
    return " · ".join(bits)


async def run_subagent(*, model: Any, parent_ctx: Any, role: str, objective: str,
                       max_steps: int = 10,
                       allowed_tools: set[str] | None = None) -> dict[str, Any]:
    import importlib

    from qsight.core import event_log, roles

    # importlib：避免 worker ↔ subagents 模块级 import 环（由结构测试守住）
    build_worker_subgraph = importlib.import_module("qsight.graphs.worker").build_worker_subgraph

    role = roles.normalize_role(str(role or "").strip())
    objective = str(objective or "").strip()
    if not roles.valid(role) or role == "worker":
        return {"ok": False, "error": f"未知或不可用子 Agent 角色：{role!r}"}
    if not objective:
        return {"ok": False, "error": "需要 objective（子 Agent 只看到这段目标）"}
    # task-25：父角色硬边界 —— 哪些角色允许派生哪些子角色。advisory 只留痕，
    # enforce 直接拒绝；child 自己的工具面仍会由 _instrument 的 role_policy 复核。
    try:
        from qsight.core import role_policy as _rp

        _parent_role = _rp.actual_role(parent_ctx, default="worker")
        _child_ok, _child_why = _rp.check_child_role(_parent_role, role)
        _child_mode = _rp.mode(getattr(parent_ctx, "settings", None))
        if not _child_ok:
            with contextlib.suppress(Exception):
                await event_log.append(
                    parent_ctx.store, parent_ctx.task_id, "role.child_denied",
                    {"parent_role": _parent_role, "child_role": role,
                     "reason": _child_why, "mode": _child_mode},
                    actor=_parent_role, ref=f"subagent:{role}")
            if _child_mode == "enforce":
                return {"ok": False,
                        "error": (f"[角色边界] 父角色 {_parent_role} 不能派生 "
                                  f"`{role}`（{_child_why}）。请改用允许的子角色，"
                                  "或在当前角色内完成。")}
    except Exception:  # noqa: BLE001 - policy must not break legacy subagents
        pass
    depth = int((getattr(parent_ctx, "extra", None) or {}).get("subagent_depth") or 0)
    if depth >= 1:
        return {"ok": False, "error": "子 Agent 不再嵌套另一层 subagent（depth>=1）"}
    steps = max(4, min(30, int(max_steps or 10)))
    sid = "sa_" + uuid.uuid4().hex[:12]
    _parent_extra = getattr(parent_ctx, "extra", None) or {}
    parent_sub = str(_parent_extra.get("subagent_id") or "")
    parent_role = str(_parent_extra.get("role") or "worker")
    parent_intent = int(getattr(parent_ctx, "intent_id", 0) or 0)
    child = parent_ctx.derive(intent_id=0, worker=f"subagent:{role}")
    child.extra["role"] = role
    child.extra["allow_subagent"] = False
    child.extra["subagent_depth"] = depth + 1
    child.extra["subagent_id"] = sid
    if role in ("chain_owner", "exploit_builder"):
        child.extra["exploit_mode"] = True
    with contextlib.suppress(Exception):
        await event_log.append(
            child.store, child.task_id, "handoff.issued",
            {"id": sid, "parent_subagent_id": parent_sub, "parent_intent_id": parent_intent,
             "parent_role": parent_role, "role": role, "objective": objective[:300],
             "depth": depth + 1},
            actor=parent_role, ref=f"subagent:{sid}")
    try:
        # 新图/新消息序列；子 Agent 看不到父 worker 的 messages
        worker = build_worker_subgraph(model=model, ctx=child, max_steps=steps,
                                       prompt="", allowed_tools=allowed_tools)
        payload = {"role": role}
        state = {"intent": {"id": 0, "summary": objective[:300], "payload": payload},
                 "intent_id": 0, "payload": payload}
        cfg = {"configurable": {"thread_id": f"subagent:{role}:{uuid.uuid4().hex[:10]}"},
               "recursion_limit": max(60, steps * 12)}
        out = await worker.ainvoke(state, cfg)
        rows = (out or {}).get("results") or []
        r = dict(rows[0]) if rows and isinstance(rows[0], dict) else {
            "terminal": (out or {}).get("terminal_reason"), "steps": steps}
        se = dict(r.get("self_eval") or {})
        _sum = _summary(r)
        with contextlib.suppress(Exception):
            await event_log.append(
                child.store, child.task_id, "handoff.finished",
                {"id": sid, "role": role, "ok": True, "summary": _sum,
                 "self_eval": se, "parent_intent_id": parent_intent},
                actor=role, ref=f"subagent:{sid}")
        return {"ok": True, "subagent_id": sid, "role": role, "summary": _sum,
                "self_eval": se, "result": r}
    except Exception as exc:                                  # noqa: BLE001
        _err = f"{type(exc).__name__}: {str(exc)[:240]}"
        with contextlib.suppress(Exception):
            await event_log.append(
                child.store, child.task_id, "handoff.finished",
                {"id": sid, "role": role, "ok": False, "error": _err,
                 "parent_intent_id": parent_intent},
                actor=role, ref=f"subagent:{sid}")
        return {"ok": False, "subagent_id": sid, "role": role, "error": _err}


def make_subagent_tool(*, model: Any, parent_ctx: Any,
                       allowed_tools: set[str] | None = None) -> Any:
    """给 worker 挂一个 subagent_run 工具（结构化返回，独立上下文）。"""
    from langchain_core.tools import StructuredTool

    async def _run(role: str = "", objective: str = "", max_steps: int = 10) -> str:
        res = await run_subagent(model=model, parent_ctx=parent_ctx, role=role,
                                 objective=objective, max_steps=max_steps,
                                 allowed_tools=allowed_tools)
        if len(json.dumps(res, ensure_ascii=False, default=str)) > 6000:
            res = {k: res[k] for k in ("ok", "role", "summary", "self_eval", "error") if k in res}
        return json.dumps(res, ensure_ascii=False, default=str)[:8000]

    tool = StructuredTool.from_function(
        coroutine=_run, name="subagent_run",
        description=("派一个独立上下文的专业子 Agent：它只看到 objective，用自己的工具集跑完后返回结构化 "
                     "self_eval/writes；适合源码审计、业务逻辑、协议/Agent、独立验证等可隔离子任务。"),
        args_schema=SubagentArgs)
    tool.metadata = {**(tool.metadata or {}), "source": "custom", "orchestrator": True}
    return tool
