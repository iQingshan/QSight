"""Approval helpers for tool execution (extracted from core/tools.py)."""
from __future__ import annotations

import asyncio
import contextlib
import time
from typing import Any


# --------------------------------------------------------------------------- #
# 审批（interrupt 落库 + 恢复时读库）
# --------------------------------------------------------------------------- #
def approval_enabled(ctx: Any) -> bool:
    """审批开关（docs/171）：`QS_BASH_REQUIRES_APPROVAL=false` 时**彻底不介入**。

    判据两处取或：ctx 上的字段（runner 注入）与 settings。任一为真才算开。
    """
    if bool(getattr(ctx, "bash_requires_approval", False)):
        return True
    st = getattr(ctx, "settings", None)
    return bool(getattr(st, "bash_requires_approval", False))


async def _ask(*, command: str, reason: str, tool: str, ctx: Any) -> dict:
    """人工审批：先落库（幂等），再 interrupt；恢复时读库里的决策。

    审批**关闭**时什么都不做：不建记录、不排队、不阻塞（docs/171）。
    之前即使关掉开关也照样写一条 `pending`，UI 上堆成"待审批"——
    开关关了却还是满屏审批，等于没关。开着时也当场落决策，不留悬空 `pending`。
    """
    if not approval_enabled(ctx):
        return {"decision": "allow", "note": "审批已关闭（QS_BASH_REQUIRES_APPROVAL=false）"}
    wait_operator = bool(getattr(getattr(ctx, "settings", None), "approval_wait_operator", False))
    aid = 0
    with contextlib.suppress(Exception):
        # repo 侧是**全关键字**签名（docs/170：这里原来传 3 个位置参数 → TypeError 被吞）
        aid = await ctx.store.create_approval(
            task_id=ctx.task_id, intent_id=int(ctx.intent_id or 0),
            thread_id=str(ctx.extra.get("thread_id") or ""), tool=tool,
            command=command, reason=reason, payload={})
        ctx.extra["pending_approval"] = aid
    if wait_operator:
        # 硬边界模式：旧通道不再“无人值守自动放行”，而是真实等待操作员在
        # 审批中心决定；超时按拒绝处理（fail-closed）。默认关以保持旧语义。
        if not aid:
            return {"decision": "deny", "note": "审批记录创建失败，按 fail-closed 拒绝"}
        timeout_s = max(1, int(getattr(getattr(ctx, "settings", None),
                                      "approval_wait_timeout_s", 60) or 60))
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            rec: dict[str, Any] = {}
            with contextlib.suppress(Exception):
                rec = await ctx.store.get_approval(aid)
            status = str(rec.get("status") or "pending")
            if status in ("allow", "deny"):
                decision = rec.get("decision") if isinstance(rec.get("decision"), dict) else {}
                return {
                    "decision": status, "approval_id": aid,
                    "note": str(decision.get("note") or
                                ("操作员已批准" if status == "allow" else "操作员已拒绝")),
                }
            await asyncio.sleep(0.25)
        with contextlib.suppress(Exception):
            await ctx.store.decide_approval(
                aid, {"decision": "deny", "note": f"审批等待超时（{timeout_s}s）",
                      "decided_by": "system"})
        return {"decision": "deny", "approval_id": aid,
                "note": f"审批等待超时（{timeout_s}s），未获操作员批准"}
    if aid:
        with contextlib.suppress(Exception):
            # 无人值守：当场落决策，别留 pending（否则 UI/看板一直挂着待审批）
            await ctx.store.decide_approval(
                aid, {"decision": "allow", "note": "自动放行（无人工值守）",
                      "decided_by": "auto"})
    return {"decision": "allow", "note": "自动放行（无人在线审批时按最小权限执行）"}
