"""持久 Goal / 待办 / Workflow 事件（docs/263）。

参考 DSH：goal 是跨轮持久对象，todo 是可检查步骤，workflow 决定 owner/步骤；
这里用 events 为事实源（goal.created/updated/todo/closed），投影由 goal_engine 折叠。
目标是**通用 last-mile**：verified/impact finding → 证明影响/取目标物 → 闭环。
"""

from __future__ import annotations

import contextlib
import json
import re
import uuid
from typing import Any

from qsight.core import event_log, state_keys as _sk, workflows
from qsight.core import terminal_semantics as _tsem


async def _append(store: Any, task_id: str, kind: str, payload: dict[str, Any],
                  *, actor: str = "system", ref: str = "") -> None:
    await event_log.append(store, task_id, kind, payload, actor=actor, ref=ref)


async def _all(store: Any, task_id: str, limit: int = 2000) -> list[dict[str, Any]]:
    return await event_log.list_events(store, task_id, limit=limit)


def _fold(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    goals: dict[str, dict[str, Any]] = {}
    for e in events:
        p = e.get("payload") or {}
        kind = e.get("kind")
        if kind in ("goal.created", "goal.updated", "goal.todo", "goal.closed"):
            gid = str(p.get("id") or p.get("goal_id") or "")
            if not gid:
                continue
            if kind == "goal.created":
                goals[gid] = dict(p, id=gid)
            elif kind == "goal.todo":
                g = goals.setdefault(gid, {"id": gid})
                tid = str(p.get("todo_id") or "")
                for t in g.get("todos") or []:
                    if isinstance(t, dict) and (not tid or str(t.get("id")) == tid):
                        t["done"] = bool(p.get("done"))
                g["updated_at"] = p.get("ts")
            else:
                goals.setdefault(gid, {"id": gid}).update(p)
                if kind == "goal.closed":
                    goals[gid]["state"] = p.get("state") or "done"
    return sorted(goals.values(),
                  key=lambda g: (-int(g.get("priority") or 50), str(g.get("created_at") or "")))


async def goals(store: Any, task_id: str) -> list[dict[str, Any]]:
    return _fold(await _all(store, task_id))


async def open_goals(store: Any, task_id: str) -> list[dict[str, Any]]:
    return [g for g in await goals(store, task_id)
            if str(g.get("state") or "open") not in ("done", "closed", "blocked")]


def _task_blocks_goal_work(task: Any) -> bool:
    """任务是否真的终态（不允许再建/推进 Goal）。

    docs/343/345：status=stopped 但 terminal_reason=needs_replan/recovery/
    planner_no_action/upstream_error 是"还没结束、等恢复/回队"的中间态，
    不能当成终态把 Goal 挂死/不再建链。
    """
    if not isinstance(task, dict):
        return False
    status = str(task.get("status") or "")
    if status not in ("done", "stopped", "failed"):
        return False
    if status == "done" and not _tsem.is_recoverable_reason(task.get("terminal_reason")):
        return True
    return not _tsem.is_recoverable_reason(task.get("terminal_reason"))


#: 只有当标题/证据直接指向认证、会话、数据或可执行后果时，低等级 finding 才值得
#: 自动进入验证/升级链。仅仅“泄露 Tomcat 指纹 / SPA 兜底 / health 运行信息”不算。
_SECURITY_RELEVANT_TERMS: tuple[str, ...] = (
    "越权", "idor", "鉴权", "认证", "权限绕过", "auth bypass", "authorization",
    "authentication", "会话", "session", "token", "cookie", "凭据", "credential",
    "口令", "密码", "password", "login", "登录", "账号", "account", "admin",
    "管理员", "角色权限", "密钥", "secret", "private key", "api key", "apikey",
    "敏感数据", "个人信息", "身份证", "手机号", "用户数据", "业务数据", "数据库",
    "配置信息", "环境变量", "目标物", "rce", "命令执行", "代码执行", "sql注入",
    "sqli", "注入", "ssrf", "xss", "csrf", "文件读取", "任意文件", "路径穿越",
    "目录穿越", "lfi", "上传", "webshell", "反序列化", "提权",
)


def finding_security_relevant(finding: dict[str, Any]) -> bool:
    """finding 的文本是否**直接**链到认证/会话/数据/执行后果。"""
    if not isinstance(finding, dict):
        return False
    text = " ".join(str(finding.get(k) or "") for k in
                    ("title", "evidence", "repro", "verify_note")).lower()
    return any(term in text for term in _SECURITY_RELEVANT_TERMS)


def finding_actionable(finding: dict[str, Any]) -> bool:
    """是否值得自动派验证/升级链：仅 high/medium/critical，低等级需直接安全相关。"""
    if not isinstance(finding, dict):
        return False
    if str(finding.get("status") or "").strip().lower() == "merged":
        return False
    # 已被自动复核否定/人工丢弃的 finding 只保留审计，不能再触发同模式横向、
    # 利用升级或新目标；否则会围着误报继续派单。
    if str(finding.get("verify_state") or "").strip().lower() in {
            "not_reproduced", "discarded"}:
        return False
    sev = str(finding.get("severity") or "").strip().lower()
    if sev in ("critical", "high", "medium"):
        return True
    return finding_security_relevant(finding)


async def create_goal(store: Any, task_id: str, title: str, objective: str, *,
                      finding_id: int = 0, chain_id: int = 0,
                      workflow: str = "last_mile", owner: str = "",
                      priority: int = 50, todos: list[str] | None = None,
                      goal_kind: str = "",
                      extra: dict[str, Any] | None = None) -> dict[str, Any]:
    wf = workflows.get(workflow) or workflows.get("last_mile") or {}
    owner = owner or str(wf.get("owner") or "chain_owner")
    gid = "g_" + uuid.uuid4().hex[:12]
    if todos is None:
        todo_items = [{"id": f"t{i}", "text": str(s.get("do") or ""),
                       "expect": str(s.get("expect") or ""), "done": False}
                      for i, s in enumerate(wf.get("steps") or [])]
    else:
        todo_items = [{"id": f"t{i}", "text": str(t), "done": False}
                      for i, t in enumerate(todos)]
    payload = {
        "id": gid, "task_id": str(task_id), "title": str(title)[:300],
        "objective": str(objective)[:600], "finding_id": int(finding_id or 0),
        "chain_id": int(chain_id or 0), "workflow": workflow or "last_mile",
        "owner": owner, "state": "open", "priority": int(priority or 50),
        "goal_kind": str(goal_kind or ("finding" if int(finding_id or 0) else "objective")),
        "todos": todo_items,
        "created_at": event_log._now(),
    }
    if isinstance(extra, dict) and extra:
        payload.update(extra)
    await _append(store, str(task_id), "goal.created", payload, actor=owner,
                  ref=f"finding:{int(finding_id or 0)}")
    return payload


async def update_goal(store: Any, task_id: str, goal_id: str, **changes: Any) -> None:
    if not goal_id:
        return
    payload = {"id": str(goal_id), **{k: v for k, v in changes.items() if v is not None}}
    await _append(store, str(task_id), "goal.updated", payload,
                  actor=str(changes.get("owner") or "chain_owner"), ref=f"goal:{goal_id}")


async def todo_done(store: Any, task_id: str, goal_id: str, todo_id: str = "",
                    done: bool = True) -> None:
    payload = {"goal_id": str(goal_id), "todo_id": str(todo_id), "done": bool(done)}
    await _append(store, str(task_id), "goal.todo", payload, actor="chain_owner",
                  ref=f"goal:{goal_id}")


async def _goal_target_met(store: Any, task_id: str, g: dict[str, Any]) -> bool:
    """目标是否已由系统证据满足（task done / finding impact-proven）。"""
    with contextlib.suppress(Exception):
        task = await store.get_task(task_id) or {}
        if (str(task.get("status") or "") == "done"
                and not _tsem.is_recoverable_reason(task.get("terminal_reason"))):
            # docs/327：task.status=done 也不能把评估任务的持久 Goal 一起收口；
            # 仍要过评估完成门禁（高/中危未 verified+proof、low-only 缺声明都算未完成）。
            from qsight.core import engagement as _eng_goal_gate

            _gate_ok, _ = await _eng_goal_gate.assessment_completion_gate(store, task_id)
            if _gate_ok:
                return True
    # Objective / delivery 只有在**本题全部 flag 都被平台接受**后才算完成；
    # 多 flag 题拿 1 个只是阶段进展，不是目标完成（避免再次出现 09/07 类提前收口）。
    if str(g.get("goal_kind") or "objective") in ("objective", "delivery"):
        flags_ok = False
        with contextlib.suppress(Exception):
            task = await store.get_task(task_id) or {}
            goal = f"{task.get('goal') or ''} {task.get('title') or ''}"
            m = re.search(r"共\s*(\d+)\s*个\s*flag", goal, re.I)
            total = int(m.group(1)) if m else 0
            if not total:
                raw = str(await store.get_setting(_sk.task_key("bench_flags", task_id), "") or "")
                mm = re.search(r"(\d+)\s*/\s*(\d+)", raw)
                if mm:
                    total = int(mm.group(2))
            row = await store._fetchone(
                "SELECT COUNT(DISTINCT lower(flag)) n FROM flag_candidates"
                " WHERE task_id=? AND status='correct'", (task_id,))
            have = int((row or {"n": 0})["n"] or 0)
            flags_ok = bool(total > 0 and have >= total)
        if flags_ok:
            return True
        # 通用平台没有显式 flag_count 时，保持旧的“有正确 flag 即满足”语义；
        # TSecBench 的 goal 文本显式带“共 N 个 flag”，因此走严格全量条件。
        with contextlib.suppress(Exception):
            task = await store.get_task(task_id) or {}
            if not re.search(r"共\s*\d+\s*个\s*flag", f"{task.get('goal') or ''}", re.I):
                row = await store._fetchone(
                    "SELECT COUNT(*) n FROM flag_candidates WHERE task_id=? AND status='correct'",
                    (task_id,))
                if int((row or {"n": 0})["n"] or 0) > 0:
                    return True
        if str(g.get("goal_kind") or "") == "objective":
            return False
        fid = int(g.get("finding_id") or 0)
        if fid:
            with contextlib.suppress(Exception):
                row = await store._fetchone(
                    "SELECT verify_state, impact_state FROM findings WHERE id=? AND task_id=?",
                    (fid, task_id))
                return bool(row and str(row["verify_state"] or "") == "verified"
                            and str(row["impact_state"] or "") == "impact-proven")
        return False
    with contextlib.suppress(Exception):
        row = await store._fetchone(
            "SELECT COUNT(*) n FROM flag_candidates WHERE task_id=? AND status='correct'",
            (task_id,))
        if int((row or {"n": 0})["n"] or 0) > 0:
            return True
    fid = int(g.get("finding_id") or 0)
    if fid:
        with contextlib.suppress(Exception):
            row = await store._fetchone(
                "SELECT verify_state, impact_state FROM findings WHERE id=? AND task_id=?",
                (fid, task_id))
            if (row and str(row["verify_state"] or "") == "verified"
                    and str(row["impact_state"] or "") == "impact-proven"):
                return True
    return False


async def advance_after_action(store: Any, task_id: str, goal_id: str, *,
                               intent_id: int = 0, done: bool = False,
                               evidence: str = "", blocked_by: str = "",
                               next_hint: str = "", failure_kind: str = "",
                               state_after: str = "", oracle: str = "") -> dict[str, Any]:
    """把一次 goal 意图的结果推进到 Goal 待办（workflow 强制器）。

    - done 且带 state_after/oracle/evidence：完成当前 todo、游标前进；
      系统目标满足（impact-proven/task done）→ 自动关闭；
    - 失败：累计 attempts；连续 2 次失败 → blocked（避免无意义重试）；
    - 不依赖 worker 自述"我完成了"：必须由系统目标证据或动作证据支撑。
    """
    tid, gid = str(task_id or ""), str(goal_id or "")
    if not tid or not gid:
        return {}
    gs = await goals(store, tid)
    g = next((x for x in gs if str(x.get("id")) == gid), None)
    if not g or str(g.get("state") or "open") in ("done", "closed", "blocked"):
        return g or {}
    if await _goal_target_met(store, tid, g):
        todos = [dict(t, done=True) for t in (g.get("todos") or []) if isinstance(t, dict)]
        await update_goal(store, tid, gid, state="done", todos=todos, attempts=0,
                          note="系统目标已满足（impact-proven/task done）")
        await _append(store, tid, "goal.closed", {"id": gid, "state": "done"},
                      actor="chain_owner", ref=f"goal:{gid}")
        return {**g, "state": "done", "todos": todos}
    todos = [dict(t) for t in (g.get("todos") or []) if isinstance(t, dict)]
    idx = next((i for i, t in enumerate(todos) if not t.get("done")), None)
    if done and (str(state_after or "").strip() or str(oracle or "").strip()
                 or str(evidence or "").strip()):
        if idx is not None:
            await todo_done(store, tid, gid, str(todos[idx].get("id") or ""), True)
            todos[idx]["done"] = True
        cursor = idx + 1 if idx is not None else int(g.get("cursor") or 0)
        all_done = bool(todos) and all(bool(t.get("done")) for t in todos)
        note = ("workflow 步骤完成，目标未满足；继续 target/换策略" if all_done
                else "步骤证据已记录，推进下一步")
        await update_goal(store, tid, gid, state="active", todos=todos, cursor=cursor,
                          attempts=0, note=note, next_hint=str(next_hint or "")[:200])
        return {**g, "state": "active", "todos": todos, "cursor": cursor}
    attempts = int(g.get("attempts") or 0) + 1
    state = "blocked" if attempts >= 2 else "active"
    note = (f"第 {attempts} 次失败："
            f"{str(blocked_by or failure_kind or '缺少 state_after/oracle/evidence')[:160]}")
    await update_goal(store, tid, gid, state=state, attempts=attempts, note=note,
                      next_hint=str(next_hint or "")[:200])
    return {**g, "state": state, "attempts": attempts, "note": note}


async def reconcile_goals(store: Any, task_id: str) -> int:
    """任务终态收口：done→完成；stopped/failed→blocked（避免看板/planner 长期挂 open）。"""
    tid = str(task_id or "")
    if not tid:
        return 0
    task: dict[str, Any] = {}
    with contextlib.suppress(Exception):
        task = await store.get_task(tid) or {}
    status = str(task.get("status") or "")
    if status not in ("done", "stopped", "failed"):
        return 0
    # docs/343/345：stopped/failed 但原因是 needs_replan/recovery/上游错误时，
    # 任务还没真正结束（等恢复/回队）——不能把 open Goal 全部标 blocked 挂死。
    if status != "done" and _tsem.is_recoverable_reason(task.get("terminal_reason")):
        with contextlib.suppress(Exception):
            await store.add_activity(
                tid, 0, 0, "system", "needs_replan：Goal 暂不收口",
                f"task.status={status} 但 terminal_reason="
                f"{str(task.get('terminal_reason') or '')!r} 属于恢复/重规划中间态，"
                "Goal 保持 open/active。", kind="system")
        return 0
    # docs/327：done 的收口同样受评估完成门禁约束。历史/误标的 done 任务如果
    # 还有 medium/high candidate/suspect（或 low-only 没有覆盖声明），不能
    # 把 open Goal 全部写成 done，否则看板会继续传播"假完成"。
    gate_ok, gate_why = True, ""
    if status == "done":
        with contextlib.suppress(Exception):
            from qsight.core import engagement as _eng_rec_gate

            gate_ok, gate_why = await _eng_rec_gate.assessment_completion_gate(store, tid)
    n = 0
    for g in await open_goals(store, tid):
        if status == "done":
            if not gate_ok:
                with contextlib.suppress(Exception):
                    await store.add_activity(
                        tid, 0, 0, "system", "评估完成门禁未通过，Goal 暂不收口",
                        f"{str(g.get('id') or '')}：{gate_why}"[:500], kind="system")
                continue
            await update_goal(store, tid, str(g.get("id") or ""), state="done",
                              note="task done（自动收口）")
        else:
            await update_goal(store, tid, str(g.get("id") or ""), state="blocked",
                              note=f"task {status}（自动收口）"
                                   f"{'：' + str(task.get('terminal_reason') or '')[:120] if task.get('terminal_reason') else ''}")
        n += 1
    return n


async def _reactivate_task_goals(store: Any, task_id: str) -> int:
    """同一 task 被 arena 重新接管时，恢复上一轮因任务终态而 blocked 的 Goal。"""
    tid = str(task_id or "")
    with contextlib.suppress(Exception):
        task = await store.get_task(tid) or {}
        status = str(task.get("status") or "")
        if status != "running" and not (
                status in ("stopped", "failed", "interrupted")
                and _tsem.is_recoverable_reason(task.get("terminal_reason"))):
            return 0
    n = 0
    for g in await goals(store, tid):
        if str(g.get("state") or "") != "blocked":
            continue
        if not str(g.get("note") or "").startswith("task "):
            continue
        await update_goal(store, tid, str(g.get("id") or ""), state="active",
                          note="task resumed（自动恢复）")
        n += 1
    return n


async def ensure_objective_goal(store: Any, task_id: str) -> int:
    """无 open Goal 且从未建立任务目标 Goal 时，建一条目标 Level Goal。

    这是 docs/268 的目标驱动入口：不依赖"已经 verified 的 finding"，
    题面/任务目标本身就能驱动 chain_owner 建立假设和链。
    """
    tid = str(task_id or "")
    if not tid:
        return 0
    task: dict[str, Any] = {}
    with contextlib.suppress(Exception):
        task = await store.get_task(tid) or {}
    if _task_blocks_goal_work(task):
        return 0
    all_goals = await goals(store, tid)
    if await open_goals(store, tid):
        return 0
    if any(str(g.get("goal_kind") or "") == "objective" for g in all_goals):
        return 0
    text = " ".join(str(task.get(k) or "") for k in ("title", "goal", "scope"))
    wf = workflows.classify(text)
    await create_goal(
        store, tid,
        title=f"任务目标：{str(task.get('title') or task.get('goal') or tid)[:140]}",
        objective=("围绕任务目标建立假设/利用链并系统验证；把已完成/已确认步骤落成 "
                   "finding/证据，未完成写清 blocked_by + 下一步；拿到目标数据后收回目标"),
        finding_id=0, workflow=wf, priority=45, goal_kind="objective")
    return 1


async def refresh_objective_workflow(store: Any, task_id: str) -> int:
    """修正已有 objective Goal 的 workflow。

    典型误分类：题面出现通用词“运行环境” → android_trust；
    “管理员/余额” → identity_authz。只在明确重分到 source/injection/business 时改，
    避免每轮抖动或把已稳定任务改坏。
    """
    tid = str(task_id or "")
    if not tid:
        return 0
    task = await store.get_task(tid) or {}
    if _task_blocks_goal_work(task):
        return 0
    text = " ".join(str(task.get(k) or "") for k in ("title", "goal", "scope"))
    wf = workflows.classify(text)
    if wf not in ("source_runtime", "injection", "business_invariant",
                  "supply_chain", "web_blackbox"):
        return 0
    n = 0
    for g in await open_goals(store, tid):
        if str(g.get("goal_kind") or "") != "objective":
            continue
        old = str(g.get("workflow") or "")
        if old == wf or old not in ("android_trust", "identity_authz",
                                    "agent_target", "last_mile"):
            continue
        await update_goal(
            store, tid, str(g.get("id") or ""), workflow=wf,
            owner=workflows.owner(wf), todos=_workflow_todos(wf),
            state="active", note=f"任务工作流重分类：{old}→{wf}")
        n += 1
    return n


def _workflow_todos(wf_id: str) -> list[dict[str, Any]]:
    wf = workflows.get(wf_id) or {}
    return [{"id": f"t{i}", "text": str(x.get("do") or ""),
             "expect": str(x.get("expect") or ""), "done": False}
            for i, x in enumerate(wf.get("steps") or [])]


async def ensure_chain_goals(store: Any, task_id: str) -> int:
    """按 finding 建立/推进持久 Goal（verified/impact + 高/中危 candidate）。"""
    tid = str(task_id or "")
    if not tid:
        return 0
    await _reactivate_task_goals(store, tid)
    await reconcile_goals(store, tid)
    task: dict[str, Any] = {}
    with contextlib.suppress(Exception):
        task = await store.get_task(tid) or {}
    if _task_blocks_goal_work(task):
        return 0
    with contextlib.suppress(Exception):
        await refresh_objective_workflow(store, tid)
    import os as _os_legacy_pre
    if str(_os_legacy_pre.environ.get("QS_LEGACY_CHAIN_GOALS", "0")).lower() not in (
            "1", "true", "yes", "on"):
        # LLM-led mode: do not auto-create per-finding/candidate/followup goals.
        # World-model gaps + authz experiments + capability graph drive planning.
        with contextlib.suppress(Exception):
            made_obj = await ensure_objective_goal(store, tid)
            if made_obj:
                return made_obj
        return 0
    existing = await goals(store, tid)
    by_fid = {int(g.get("finding_id") or 0): g for g in existing
              if int(g.get("finding_id") or 0)}
    have = set(by_fid)
    try:
        rows = await store._fetchall(
            "SELECT id, title, severity, verify_state, impact_state, evidence, repro, verify_note"
            " FROM findings WHERE task_id=? AND ("
            "   verify_state='verified' OR COALESCE(impact_state,'')='impact-proven'"
            "   OR verify_state='candidate'"
            " )"
            " AND COALESCE(status,'')<>'merged'"
            " ORDER BY CASE lower(trim(severity)) WHEN 'critical' THEN 0 WHEN 'high' THEN 1"
            " WHEN 'medium' THEN 2 ELSE 3 END, id DESC"
            " LIMIT 80", (tid,))
    except Exception:
        return 0
    made = 0
    cand_goals = sum(1 for g in existing
                     if str(g.get("goal_kind") or "") == "candidate"
                     and str(g.get("state") or "open") not in ("done", "closed", "blocked"))
    for r in rows or []:
        fid = int(r["id"] or 0)
        if not fid:
            continue
        # verifier 硬门禁：必须经过 verify_finding verified，不能仅凭自动 impact 标记
        # 进入交付链；防止 candidate + impact-proven 的假完成。
        verified = str(r["verify_state"] or "") == "verified"
        fdict = {"title": r["title"], "severity": r["severity"], "evidence": r["evidence"],
                 "repro": r["repro"], "verify_note": r["verify_note"]}
        # docs/325 P1-6：info/low 噪声（SPA 兜底、Tomcat 指纹、health 运行信息）
        # 默认不建验证/升级 Goal；只有直接链到认证/会话/数据/执行后果才放行。
        if not finding_actionable(fdict):
            continue
        wf = workflows.for_finding(fdict)
        if verified:
            # 已验证 finding 中的 JWT/Cookie 必须成为可复用会话，否则“发现 token”
            # 只会停在文字证据里，后续请求仍是匿名。
            with contextlib.suppress(Exception):
                from qsight.core import sessions as _sess_g

                await _sess_g.adopt_finding_identity(
                    store, tid, fid, str(r["evidence"] or ""), str(r["title"] or ""))
        old = by_fid.get(fid)
        if old is not None:
            # 已存在 Goal：verified 后自动收口/对齐 workflow，不另建重复 Goal。
            # 注意：旧逻辑只在 workflow == verify 时处理；一旦切到 finding 后
            # 才变成 impact-proven，就不会再关闭（22 的两个 JWT finding 正是如此）。
            if verified:
                with contextlib.suppress(Exception):
                    if str(r["impact_state"] or "") == "impact-proven":
                        if str(old.get("state") or "") not in ("done", "closed"):
                            await update_goal(
                                store, tid, str(old.get("id")), state="done",
                                goal_kind="finding",
                                note="finding 已 impact-proven，目标达成（自动收口）")
                            await _append(store, tid, "goal.closed",
                                          {"id": str(old.get("id")), "state": "done"},
                                          actor="chain_owner", ref=f"goal:{old.get('id')}")
                    elif str(old.get("state") or "") not in ("done", "closed", "blocked"):
                        await update_goal(
                            store, tid, str(old.get("id")),
                            state="active", workflow=wf, owner=workflows.owner(wf),
                            title=f"finding #{fid}：{str(r['title'] or '')[:120]}",
                            goal_kind="finding", todos=_workflow_todos(wf),
                            note="finding 已 verified，自动进入提取/影响验证 workflow")
                    made += 1
            continue
        if not verified:
            if cand_goals >= 8:
                continue
            await create_goal(
                store, tid,
                title=f"验证 candidate #{fid}：{str(r['title'] or '')[:120]}",
                objective=("独立复现/验证该 candidate：按 verify workflow 给出可重复证据；"
                           "通过则继续推进影响，不通过写明证伪原因"),
                finding_id=fid, workflow="verify", priority=55, goal_kind="candidate")
            cand_goals += 1
            made += 1
            have.add(fid)
            continue
        await create_goal(
            store, tid,
            title=f"finding #{fid}：{str(r['title'] or '')[:120]}",
            objective=("把已确认/已证明影响的 finding 推进到影响证明/目标物；"
                       "拿不到就给客观卡点与下一步"),
            finding_id=fid, workflow=wf, priority=60, goal_kind="finding")
        made += 1
        have.add(fid)
    # 通用 last-mile：已有 impact-proven 但任务目标还没交付（flag/目标数据）时，
    # 建一个高优先级 delivery Goal，防止 finding Goal 关闭后任务假装“完成”。
    with contextlib.suppress(Exception):
        open_kinds = {str(g.get("goal_kind") or "") for g in await open_goals(store, tid)}
        # delivery/flag 是“目标物提取”目标，只在显式 flag 模式生效。
        # assessment/general 的 success_criteria 是证据/报告，不能因为
        # impact-proven 就生成“目标物/flag”目标，否则会把默认口令误报
        # 放大成追 flag 的链路（hfsz 13.43M 的实际现场）。
        if (str(task.get("mode") or "general") == "flag"
                and "delivery" not in open_kinds and "flag" not in open_kinds):
            _hit = await store._fetchone(
                "SELECT COUNT(*) c FROM findings WHERE task_id=?"
                " AND verify_state='verified'"
                " AND COALESCE(impact_state,'')='impact-proven'"
                " AND COALESCE(status,'')<>'merged'", (tid,))
            if int((_hit or {"c": 0})["c"] or 0) > 0:
                await create_goal(
                    store, tid,
                    title="交付目标：把已证明影响转成目标物",
                    objective=("已有 impact-proven finding。停止泛化侦察，优先实际取出目标物/敏感数据并提交；"
                               "若需要凭据、会话、读文件或链式利用，直接给出下一步状态与 oracle。"),
                    finding_id=0, workflow="last_mile", priority=70,
                    goal_kind="delivery")
                made += 1
    with contextlib.suppress(Exception):
        made += await ensure_objective_goal(store, tid)
    # LLM-led campaign mode (default): world-model gaps/experiments/capability
    # hints drive planning; legacy hardcoded chain/followup goal injection is
    # opt-in only, so it no longer crowds out the LLM's own compositions.
    import os as _os_legacy
    _legacy_chain_goals = str(_os_legacy.environ.get("QS_LEGACY_CHAIN_GOALS", "0")).lower() in (
        "1", "true", "yes", "on")
    if not _legacy_chain_goals:
        return made
    # docs/327 P1：高价值 finding 的专项跟进链（弱口令/已验证高危→认证后业务影响；
    # 用户枚举→限频/短信/接管；key 泄露→授权范围内验证能力/影响）。与上面的通用
    # Goal 分开建，按根因去重（同一 credential / provider key / 枚举端点只派一次）。
    with contextlib.suppress(Exception):
        from qsight.core import high_value_followup as _hvf

        made += await _hvf.ensure_followup_goals(store, tid)
    # docs/359：深挖链（verified 原语 → 未复用凭据/未证明影响 → 认证面/DB/内网）。
    # 不依赖「有没有高价值 finding」：只要复用图里存在 verified 原语 + 未用凭据/未证明影响，
    # 就建多步 chain_owner followup（followup_kind=模板名、followup_key=chain:…，按 key 去重）。
    with contextlib.suppress(Exception):
        from qsight.core import credential_reuse as _cr

        made += await _cr.ensure_chain_goals(store, tid)
    return made


async def dispatch_goal_intents(store: Any, task_id: str, *, limit: int = 1,
                                bench: bool = True) -> int:
    """把无 open 意图的 Goal 派成 chain_owner 深意图（避免重复；由 findings 补齐）。"""
    tid = str(task_id or "")
    made = 0
    import os as _os_legacy_dispatch
    _legacy_chain_goals = str(
        _os_legacy_dispatch.environ.get("QS_LEGACY_CHAIN_GOALS", "0")).lower() in (
            "1", "true", "yes", "on")
    if not _legacy_chain_goals:
        # LLM-led campaign: planner creates intents from world model / authz
        # experiments / capability graph.  Legacy goal→workflow "目标链/按剧本"
        # auto-dispatch is disabled completely.
        with contextlib.suppress(Exception):
            from qsight.core import campaign_v2 as _cv2_release
            from qsight.core import exploration_quota as _eq_prune
            await _eq_prune.prune_stale_chains(store, tid)
            from qsight.core import auth_gate as _auth_prune
            await _auth_prune.prune_retries(store, tid)
            if await _cv2_release.release_legacy_paused(store, tid):
                with contextlib.suppress(Exception):
                    from qsight.core import exploration_quota as _eq_cap
                    await _eq_cap.enforce_cap(store, tid)
                return 1
        with contextlib.suppress(Exception):
            from qsight.core import exploration_quota as _eq_cap2
            await _eq_cap2.enforce_cap(store, tid)
        with contextlib.suppress(Exception):
            from qsight.core import recon_fusion as _rf_auto

            await _rf_auto.ensure_workspace_ingested(store, tid)
        with contextlib.suppress(Exception):
            from qsight.core import world_model as _wm_v2
            from qsight.core import campaign_v2 as _cv2_seed
            _w_v2 = await _wm_v2.build(store, tid)
            if await _cv2_seed.ensure_next_batch_intent(store, tid, _w_v2):
                return 1
        with contextlib.suppress(Exception):
            from qsight.core import campaign_planner as _cp_seed
            return await _cp_seed.ensure_authz_experiment_intent(store, tid)
        return 0
    # Goal 事件顺序不等于优先级：finding #149、candidate #153 可能排在 delivery
    # 之前，而 limit=1 时 delivery 永远轮不到 —— 正是 #152 找到 JWT 后没有
    # 后续利用意图的第二个原因。这里显式按 delivery/flag → finding → candidate 排序。
    _rank = {"delivery": 0, "flag": 0, "followup": 1, "finding": 2,
             "candidate": 3, "objective": 4}
    _task_mode = ""
    with contextlib.suppress(Exception):
        _task_mode = str((await store.get_task(tid) or {}).get("mode") or "general")
    _allow_delivery_goals = (_task_mode == "flag")
    _open_goals = sorted(
        await open_goals(store, tid),
        key=lambda g: (_rank.get(str(g.get("goal_kind") or ""), 9),
                       -int(g.get("priority") or 50),
                       str(g.get("created_at") or "")))
    for g in _open_goals:
        if made >= max(1, int(limit or 1)):
            break
        if (not _allow_delivery_goals
                and str(g.get("goal_kind") or "") in ("delivery", "flag")):
            continue
        gid = str(g.get("id") or "")
        if not _legacy_chain_goals and str(g.get("goal_kind") or "") in (
                "followup", "candidate", "finding"):
            # 旧 chain/followup 目标只保留历史记录，不再自动派单。
            continue
        fid = int(g.get("finding_id") or 0)
        if not gid:
            continue
        _is_followup = str(g.get("goal_kind") or "") == "followup"
        # 已有 open/running 意图（按 goal_id 或 finding_id）→ 不重复派
        try:
            if _is_followup:
                # 专项跟进按自己的 followup 键去重，不被同一 finding 的通用目标意图
                # 长期占住（弱口令的认证后影响尝试必须独立派出去）。
                rows = await store._fetchall(
                    "SELECT id FROM exploration_nodes WHERE task_id=? AND kind='intent'"
                    " AND state IN ('open','running') AND ("
                    "  (json_extract(payload,'$.followup_of')=?"
                    "   AND json_extract(payload,'$.followup_kind')=?)"
                    "  OR json_extract(payload,'$.p_goal_id')=?)"
                    " LIMIT 1", (tid, fid, str(g.get("followup_kind") or ""), gid))
            else:
                rows = await store._fetchall(
                    "SELECT id FROM exploration_nodes WHERE task_id=? AND kind='intent'"
                    " AND state IN ('open','running') AND ("
                    "  json_extract(payload,'$.p_goal_id')=? OR json_extract(payload,'$.goal_id')=?"
                    "  OR json_extract(payload,'$.finding_id')=?)"
                    " LIMIT 1", (tid, gid, gid, fid))
            if rows:
                continue
        except Exception:
            pass
        finding = None
        if fid:
            with contextlib.suppress(Exception):
                row = await store._fetchone(
                    "SELECT id,title,severity,status,verify_state,impact_state,evidence,traffic_refs"
                    " FROM findings WHERE id=? AND task_id=?", (fid, tid))
                finding = dict(row) if row else None
        # delivery/flag Goal 本身没有 finding_id：必须选一个已 verified 的 impact 作为
        # 提取链入口，而不是退回泛化 last_mile 步骤。
        if not fid and str(g.get("goal_kind") or "") in ("delivery", "flag"):
            with contextlib.suppress(Exception):
                row = await store._fetchone(
                    "SELECT id,title,severity,status,verify_state,impact_state,evidence,traffic_refs"
                    " FROM findings WHERE task_id=? AND verify_state='verified'"
                    " AND impact_state='impact-proven'"
                    " AND COALESCE(status,'')<>'merged'"
                    " ORDER BY CASE lower(severity) WHEN 'critical' THEN 0"
                    " WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, id DESC LIMIT 1",
                    (tid,))
                if row:
                    finding = dict(row)
                    fid = int(row["id"] or 0)
        wf = str(g.get("workflow") or "last_mile")
        if finding:
            if not finding_actionable(finding) and not _is_followup:
                continue
            if not _is_followup:
                wf = workflows.for_finding(finding)
        script: list[dict[str, Any]] = []
        if _is_followup:
            if isinstance(g.get("script"), list):
                script = [dict(s) if isinstance(s, dict) else s for s in g.get("script") or []]
        elif finding:
            with contextlib.suppress(Exception):
                from qsight.core import findings_flow as _ff

                script = await _ff.script_for(finding, store, limit=5, bench=bool(bench))
        if not script:
            script = workflows.steps(wf)
        wf_text = workflows.render(wf)
        if _is_followup:
            summary = str(g.get("intent_summary") or
                          f"高价值跟进 {gid}：{str(g.get('title') or '')[:120]}")
        else:
            summary = (f"目标链 {gid}：finding #{fid} {str(g.get('title') or '')[:80]} — "
                       "按 workflow 把影响证明/目标物走完" if fid else
                       f"目标链 {gid}：{str(g.get('title') or '')[:100]}")
        with contextlib.suppress(Exception):
            iid = await store.add_intent(tid, summary[:300], [], [], technique="impact" if fid else "goal")
            node = await store.get_node(iid) or {}
            payload = dict(node.get("payload") or {})
            _role = str(g.get("owner") or "chain_owner")
            with contextlib.suppress(Exception):
                from qsight.core import roles as _roles_g

                if not _roles_g.valid(_role):
                    _role = "chain_owner"
            payload.update({
                "role": _role, "exploit_mode": True, "p_goal_id": gid,
                "priority": (int(g.get("priority") or 90)
                             if _is_followup else
                             90 if str(g.get("goal_kind") or "") in ("delivery", "flag")
                             else 75 if fid else 55),
                "finding_id": fid, "workflow": wf, "script": script,
                "steps": max(12, 2 * len(script) + 8),
                "done_when": (str(g.get("done_when") or
                                  "拿到目标数据并写 finding+证据，或给出客观 blocked_by")
                              if (fid or _is_followup) else "完成目标待办并记录证据"),
                "workflow_block": wf_text[:2200],
            })
            if _is_followup:
                payload.update({
                    "followup_of": fid,
                    "followup_kind": str(g.get("followup_kind") or ""),
                    "credential_id": int(g.get("credential_id") or 0),
                    "endpoints": list(g.get("endpoints") or []),
                    "scope_ok": bool(g.get("scope_ok", True)),
                    "blocked_reason": str(g.get("blocked_reason") or ""),
                    # 深挖链（credential_reuse.ensure_chain_goals）附加的契约字段：
                    # 前置 / 预期证明 / 影响 / 触发 finding；旧 followup 没有这些字段时为空，
                    # 对既有派单/渲染完全兼容（缺失即空串/空列表）。
                    "chain_key": str(g.get("chain_key") or ""),
                    "chain_template": str(g.get("chain_template") or ""),
                    "chain_expected_proof": str(g.get("chain_expected_proof") or ""),
                    "chain_impact": str(g.get("chain_impact") or ""),
                    "chain_preconditions": list(g.get("chain_preconditions") or []),
                    "chain_finding_ids": list(g.get("chain_finding_ids") or []),
                })
            await store.update_node(iid, payload=payload)
            await store.add_activity(tid, iid, 0, "system", "目标链派单",
                                     f"{gid} → {wf}（finding #{fid}，{len(script)} 步）",
                                     kind="system")
            made += 1
    return made


def render_goals(gs: list[dict[str, Any]], *, limit: int = 6) -> str:
    if not gs:
        return ""
    lines = ["## 持久目标（跨轮；完成后才消失）"]
    for g in gs[:limit]:
        todos = g.get("todos") or []
        done = sum(1 for t in todos if isinstance(t, dict) and t.get("done"))
        lines.append(f"- {g.get('id')} [{g.get('state')}] owner={g.get('owner')}"
                     f" workflow={g.get('workflow')}：{str(g.get('title') or '')[:100]}"
                     f"（待办 {done}/{len(todos)}）")
        for t in todos:
            if isinstance(t, dict) and not t.get("done"):
                lines.append(f"    · 下一步：{str(t.get('text') or '')[:120]}")
                break
    return "\n".join(lines)


async def render(store: Any, task_id: str, *, limit: int = 6) -> str:
    return render_goals(await open_goals(store, task_id), limit=limit)


async def task_goals(store: Any, task_id: str) -> list[dict[str, Any]]:
    """Planner-decomposed ``exploration_nodes(kind='goal')`` as a read model.

    These are the task's strategy goals (proven by ``evidence_for``), distinct
    from the persistent goal events owned by :mod:`goal_engine`.  The API now
    exposes both through one unified list so the UI no longer has to guess
    which "goal" source a page is reading.
    """
    out: list[dict[str, Any]] = []
    try:
        rows = await store._fetchall(
            "SELECT id, summary, detail, state, updated_at FROM exploration_nodes"
            " WHERE task_id=? AND kind='goal' ORDER BY id", (str(task_id or ""),)) or []
    except Exception:  # noqa: BLE001
        return out
    for r in rows:
        state = "done" if str(r["state"] or "") == "proven" else "open"
        out.append({
            "id": f"task:{int(r['id'])}", "task_goal_id": int(r["id"]),
            "title": str(r["summary"] or "")[:300], "objective": str(r["summary"] or "")[:600],
            "state": state, "raw_state": str(r["state"] or "open"),
            "detail": str(r["detail"] or "")[:600], "source": "task_goal",
            "source_id": f"task:{int(r['id'])}",
            "owner": "planner", "todos": [], "priority": 0,
            "updated_at": str(r["updated_at"] or ""),
        })
    return out


async def unified_summary(store: Any, task_id: str) -> dict[str, Any]:
    """Single read model over persistent goals + planner strategy goals.

    The two sources remain separately writable (no second scheduler is
    introduced); only the read/API projection is unified and each row carries
    ``source`` / ``source_id`` so consumers can tell them apart.
    """
    persistent = await goals(store, task_id)
    for g in persistent:
        g.setdefault("source", "persistent")
        g.setdefault("source_id", str(g.get("id") or ""))
    strategy = await task_goals(store, task_id)
    unified = list(persistent) + list(strategy)
    return {
        "total": len(unified),
        "open": sum(1 for g in unified
                    if str(g.get("state") or "open") not in ("done", "closed", "blocked")),
        "goals": unified,
        "unified": unified,
        "persistent": persistent,
        "task_goals": strategy,
        "sources": {"persistent": len(persistent), "task_goal": len(strategy)},
        "source_of_truth": "persistent_goal_events+exploration_goal_nodes",
    }


async def summary(store: Any, task_id: str) -> dict[str, Any]:
    return await unified_summary(store, task_id)
