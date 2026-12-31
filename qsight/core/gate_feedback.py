"""Completion-gate feedback injected into the planner prompt.

The planner sees goals/findings but the real completion gates (depth,
assessment, auth pass-line) were only written to the activity feed on the
first failed check and then memo-suppressed.  After that the planner had to
guess why the task would not close.  This block recomputes the same gates
every planner round once all goals are proven and surfaces the exact blockers
plus the action needed to remove them.
"""

from __future__ import annotations

import contextlib
import json
from typing import Any


async def planner_block(store: Any, task_id: str, *, max_chars: int = 1500) -> str:
    blocks: list[tuple[str, str]] = []
    with contextlib.suppress(Exception):
        from qsight.core import engagement as _eng

        ok, _progress = await _eng.all_proven(store, task_id)
        if not ok:
            return ""
        for name, fn in (("depth", _eng.depth_ok),
                         ("assessment", _eng.assessment_completion_gate)):
            try:
                g_ok, g_why = await fn(store, task_id)
            except Exception as exc:  # noqa: BLE001
                g_ok, g_why = False, f"{type(exc).__name__}: {exc}"
            if not g_ok:
                blocks.append((name, str(g_why or "")))
        with contextlib.suppress(Exception):
            from qsight.core import goal_pass as _gp

            p_ok, p_why = await _gp.auth_surfaces_ready(store, task_id)
            if not p_ok:
                blocks.append(("auth_passline", str(p_why or "")))
    if not blocks:
        return ""
    lines = ["\n\n## 完成门禁（系统实时计算；以下未通过前任务不会收口）"]
    for name, why in blocks:
        lines.append(f"- [{name}] {why}")
    lines.append("- 本轮意图必须直接消除上面至少一个阻塞项；不要再去开与阻塞项无关的新方向。")
    if any(name == "assessment" for name, _ in blocks):
        lines.append(
            "- assessment 阻塞：对点名的中/高危未验证 finding 做独立复核 "
            "(`verify_finding`/`verify_http` 写 verified+proof)；确认为误报/重复则 "
            "`discard_finding` 并写明证据；核实后补 `report`。")
    if any(name == "auth_passline" for name, _ in blocks):
        lines.append(
            "- auth_passline 阻塞：对缺失的认证面派最小验证；若确认不存在/未暴露，"
            "用 `record_fact(state_subject=..., state_predicate=registration_state/"
            "invite_state/initial_credential_state, state_value='absent: 证据')` 明确落库。")
    if any(name == "depth" for name, _ in blocks):
        lines.append("- depth 阻塞：按提示补意图数/覆盖/维度。")
    return ("\n".join(lines))[:max_chars]


async def credential_block(store: Any, task_id: str, *, max_chars: int = 700) -> str:
    """Warn the planner about candidate/expired credentials.

    A candidate credential is not an authenticated session.  The task used a
    stale admin cookie (#605 candidate) to probe backend pages, got login
    pages, then a worker described the same credential as a valid admin
    session and the planner kept scheduling "authenticated" backend probes.
    Surface the machine state every round so stale facts/intents cannot turn a
    candidate cookie into an authenticated identity.
    """
    try:
        rows = await store._fetchall(
            "SELECT id, label, username, meta FROM credentials WHERE task_id=?"
            " ORDER BY id DESC LIMIT 60", (task_id,)) or []
    except Exception:
        return ""
    bad: list[str] = []
    for r in rows:
        try:
            meta = json.loads(r["meta"] or "{}")
        except Exception:
            meta = {}
        status = str(meta.get("session_status") or "").strip().lower()
        if status not in ("candidate", "expired", "stale"):
            continue
        name = str(r["username"] or r["label"] or "").strip()
        if not name:
            continue
        bad.append(f"#{int(r['id'])} {name[:40]}（{status}）")
    if not bad:
        return ""
    return ("\n\n## 凭据状态提醒（系统事实，优先于历史意图/事实）\n"
            "- 以下凭据当前**不是有效认证会话**：" + "、".join(bad[:8]) + "。\n"
            "- 用它们访问后台/认证后页面返回登录页，只能说明未认证；"
            "200 的匿名页面或登录页不能证明“admin 会话有效”。\n"
            "- 不要继续用这些 candidate 凭据验证认证后接口；先尝试已知默认/泄露口令或其他"
            "只读登录方式重新登录，拿到有效 Set-Cookie/认证后页面后再探索后台。\n"
            "- 环境重置后旧会话会失效；优先验证环境恢复的默认口令或只读凭据，"
            "不要一上来就重复重置 admin 密码（安全围栏会阻断并浪费轮次）。")[:max_chars]


__all__ = ["planner_block", "credential_block"]
