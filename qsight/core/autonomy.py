"""任务级分级自治 + AI 主导决策简报 + 自治计分卡。

这是“模型主导认知、系统负责约束”的最小内核：

* **observe**：只读观察，安全围栏拒绝任何状态变更；
* **guarded**（默认）：现有语义——只读/可逆自动，破坏性/批量需显式 grant；
* **bounded**：操作员可预置 standing grants（明确 tool/action/target/object_ids，
  短 TTL/小额度）；范围内自主推进，超范围仍需 grant；
* **delegated**：更长的 standing grant TTL/额度，仍不允许通配 tool/action/target，
  且不可逆/批量始终受安全围栏约束。

standing grants 只能由操作员通过 ``set_profile`` / API 创建（本模块不会自动授予），
模式切回 ``guarded``/``observe`` 时撤销此前由自治配置创建的 grant。

``strategy_brief`` 给 planner 一段紧凑的“自主决策协议”：当前自治边界、
当前主线下一步、未验证高危缺口、策略记忆、行动前自检问题；它是**决策输入**，
不替代 planner 的判断，也不绕过 proof gate。
"""

from __future__ import annotations

import contextlib
import json
import time
from typing import Any, Iterable, Mapping

from qsight.core import safety_fence as _sf
from qsight.core import state_keys as _sk

MODES: tuple[str, ...] = ("observe", "guarded", "bounded", "delegated")
DEFAULT_MODE = "guarded"
MAX_STANDING_GRANTS = 10
AUTONOMY_NOTE_PREFIX = "autonomy:"


def profile_key(task_id: Any) -> str:
    return _sk.task_key("autonomy_profile", str(task_id or "").strip())


def _row_int(row: Any, key: str, default: int = 0) -> int:
    if row is None:
        return default
    try:
        return int(row[key] or 0)
    except Exception:
        try:
            return int(row.get(key) or 0)
        except Exception:
            return default


def normalize_mode(value: Any) -> str:
    raw = str(value or "").strip().lower()
    if raw not in MODES:
        raise ValueError(f"未知自治级别：{value!r}；可选 {', '.join(MODES)}")
    return raw


async def get_profile(store: Any, task_id: str, *, settings: Any = None) -> dict[str, Any]:
    tid = str(task_id or "").strip()
    raw: Any = {}
    if store is not None and tid:
        with contextlib.suppress(Exception):
            raw = await store.get_setting(profile_key(tid), {}) or {}
    if not isinstance(raw, Mapping):
        raw = {}
    mode = str(raw.get("mode") or DEFAULT_MODE).strip().lower()
    if mode not in MODES:
        mode = DEFAULT_MODE
    return {
        "task_id": tid, "mode": mode,
        "standing_grants": list(raw.get("standing_grants") or []),
        "grant_ids": list(raw.get("grant_ids") or []),
        "updated_at": str(raw.get("updated_at") or ""),
        "updated_by": str(raw.get("updated_by") or ""),
        "note": str(raw.get("note") or ""),
    }


async def profile_mode(store: Any, task_id: str) -> str:
    with contextlib.suppress(Exception):
        return str((await get_profile(store, task_id)).get("mode") or DEFAULT_MODE)
    return DEFAULT_MODE


def _clean_grant(template: Mapping[str, Any], *, mode: str, limits: Any) -> dict[str, Any]:
    tool = str(template.get("tool") or "").strip()
    action = str(template.get("action") or "").strip()
    target = str(template.get("target") or "").strip()
    method = str(template.get("method") or "").strip().upper()
    if not tool or tool == "*":
        raise ValueError("自治 standing grant 必须指定明确 tool（不允许 * 通配）")
    if not action or action == "*":
        raise ValueError("自治 standing grant 必须指定明确 action（不允许 * 通配）")
    if not target or target == "*":
        raise ValueError("自治 standing grant 必须指定明确 target（不允许 * 通配）")
    object_ids = [str(x).strip() for x in (template.get("object_ids") or []) if str(x).strip()]
    allow_mass = bool(template.get("allow_mass"))
    if allow_mass and not object_ids:
        raise ValueError("allow_mass=true 的 standing grant 必须列 object_ids（不能无限批量）")
    max_actions = max(1, min(200, int(template.get("max_actions") or 1)))
    ttl_s = max(1, min(86400, int(template.get("ttl_s") or 600)))
    if mode == "bounded":
        if max_actions > 20:
            raise ValueError("bounded 模式单条 standing grant 最多 20 个动作")
        if ttl_s > 3600:
            raise ValueError("bounded 模式 standing grant TTL 最多 3600 秒")
    if max_actions > 200:
        max_actions = 200
    return {
        "tool": tool, "action": action, "target": target, "method": method,
        "object_ids": object_ids[:60], "max_actions": max_actions,
        "ttl_s": ttl_s, "allow_mass": allow_mass,
        "note": str(template.get("note") or "")[:200],
    }


async def set_profile(
    store: Any, task_id: str, *, mode: str = DEFAULT_MODE,
    standing_grants: Iterable[Mapping[str, Any]] | None = None,
    actor: str = "operator", note: str = "", settings: Any = None,
    limits: Any = None,
) -> dict[str, Any]:
    """Set task autonomy mode; standing grants are created only by this operator action."""
    tid = str(task_id or "").strip()
    if not tid:
        raise ValueError("task_id 不能为空")
    mode = normalize_mode(mode)
    lim = limits or _sf.SafetyLimits.from_settings(settings)
    templates = [dict(x) for x in (standing_grants or []) if isinstance(x, Mapping)]
    if mode == "observe" and templates:
        raise ValueError("observe 模式是只读观察，不能配置 standing grants")
    if templates and mode not in ("bounded", "delegated"):
        raise ValueError("standing grants 只允许在 bounded/delegated 模式配置；guarded 请使用单次授权")
    if len(templates) > MAX_STANDING_GRANTS:
        raise ValueError(f"standing grants 最多 {MAX_STANDING_GRANTS} 条")
    cleaned = [_clean_grant(t, mode=mode, limits=lim) for t in templates]
    # Remove grants created by a previous autonomy profile; manual grants remain.
    with contextlib.suppress(Exception):
        for g in await _sf.list_grants(store, tid):
            if str(g.get("note") or "").startswith(AUTONOMY_NOTE_PREFIX):
                await _sf.revoke_grant(store, tid, str(g.get("id") or ""), actor=actor)
    created: list[dict[str, Any]] = []
    for i, g in enumerate(cleaned):
        gg = await _sf.grant_approval(
            store, tid, tool=g["tool"], action=g["action"], target=g["target"],
            method=g["method"], object_ids=g["object_ids"], max_actions=g["max_actions"],
            ttl_s=g["ttl_s"], allow_mass=g["allow_mass"], granted_by=actor,
            note=f"{AUTONOMY_NOTE_PREFIX}{mode}:{g['note'] or i}",
            limits=lim,
        )
        created.append({
            **g, "note": f"{AUTONOMY_NOTE_PREFIX}{mode}:{g['note'] or i}",
            "id": str(gg.get("id") or ""),
        })
    profile = {
        "mode": mode,
        "standing_grants": cleaned,
        "grant_ids": [str(g.get("id") or "") for g in created],
        "updated_at": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime()),
        "updated_by": str(actor or "operator")[:60],
        "note": str(note or "")[:300],
    }
    await store.set_setting(profile_key(tid), profile)
    with contextlib.suppress(Exception):
        await store.add_activity(
            tid, 0, 0, "safety", "设置自治级别",
            f"mode={mode}；standing grants={len(created)}；操作员={actor}"
            + (f"；{note[:120]}" if note else ""), kind="safety")
    return {**profile, "task_id": tid, "grants": created}


_MODE_POLICY = {
    "observe": "只读观察：禁止任何写/状态变更；先做侦察、证据和假设，不派写/破坏性意图。",
    "guarded": "默认：只读/可逆自动；破坏性/批量需先 request_safety_grant 或等操作员授权。"
               "已有有效 grant 的精确范围内可直接执行，不要重复申请同一范围。",
    "bounded": "bounded：操作员已预置 standing grants；在每条 grant 的 tool/action/target/"
               "object_ids 精确范围内可自主推进，无需逐动作等待；超范围仍需申请。",
    "delegated": "delegated：在 standing grants 范围内自主推进完整利用链；"
                 "越界/不可逆/批量仍受安全围栏，不能假设或尝试超出范围的授权。",
}


async def strategy_brief(store: Any, task_id: str, *, settings: Any = None,
                         max_chars: int = 1800) -> str:
    """Compact AI-led decision protocol for the planner (no network/no writes)."""
    tid = str(task_id or "").strip()
    if not tid:
        return ""
    profile = await get_profile(store, tid, settings=settings)
    mode = str(profile.get("mode") or DEFAULT_MODE)
    task: dict[str, Any] = {}
    with contextlib.suppress(Exception):
        task = await store.get_task(tid) or {}
    nxt: dict[str, Any] = {}
    with contextlib.suppress(Exception):
        from qsight.core import exploit_builder as _eb

        nxt = await _eb.next_action(store, tid) or {}
    active_grants: list[Any] = []
    with contextlib.suppress(Exception):
        active_grants = list(await _sf.list_grants(store, tid) or [])
    verified = unverified_hot = 0
    with contextlib.suppress(Exception):
        r = await store._fetchone(
            "SELECT"
            " SUM(CASE WHEN verify_state='verified' AND proof_level>=3"
            " AND TRIM(COALESCE(evidence_quotes,''))<>'' THEN 1 ELSE 0 END) v,"
            " SUM(CASE WHEN severity IN ('critical','high')"
            " AND COALESCE(verify_state,'candidate') NOT IN"
            " ('verified','not_reproduced','discarded','refuted') THEN 1 ELSE 0 END) h"
            " FROM findings WHERE task_id=? AND COALESCE(status,'')<>'merged'", (tid,))
        verified = _row_int(r, "v")
        unverified_hot = _row_int(r, "h")
    memory = ""
    with contextlib.suppress(Exception):
        from qsight.core import strategy_memory as _sm

        memory = await _sm.render_advice(store, tid, limit=2, max_chars=520)
    lines = ["## 自主决策协议（AI 主导判断；系统负责约束、证据与回放）",
             f"- 自治级别：**{mode}**；有效 grant {len(active_grants)} 条；"
             f"已验证+proof {verified} 条；未验证高/危 {unverified_hot} 条。",
             f"- 边界：{_MODE_POLICY.get(mode, _MODE_POLICY[DEFAULT_MODE])}"]
    action_text = str(nxt.get("text") or "").strip()
    if action_text:
        lines.append(f"- 当前主线下一步：{action_text[:300]}")
    elif not nxt.get("kind"):
        lines.append("- 当前没有主线：若方向已明朗，先用 start_mainline 写下目标与当前假设；"
                     "若还在侦察，先补真实攻击面再立主线。")
    crit: dict[str, Any] = {}
    with contextlib.suppress(Exception):
        crit = await store.get_setting(
            _sk.task_key("last_critique", tid), {}) or {}
    if isinstance(crit, dict) and str(crit.get("note") or "").strip():
        _dropped_n = len(crit.get("dropped") or [])
        _revised_n = len(crit.get("revised") or {})
        lines.append(
            f"- 上一轮独立 Critic 复核（第 {crit.get('round', '?')} 轮）："
            f"{str(crit.get('note'))[:260]}；删除 {_dropped_n} 条、改写 {_revised_n} 条"
            + ("；曾建议全删但系统保留原文防停滞" if crit.get("kept_original") else "")
            + "（独立视角，仅作参考，不是指令/事实）")
    lines += [
        "- 行动前自检（由模型自己回答，不要求输出给操作员）：①这个动作在验证/证伪哪条假设？"
        "②预期观测与失败判据是什么？③这是最便宜且信息量最大的下一步吗？"
        "④如果失败，换哪个变量而不是重复同族？",
        "- 行动后自检：结果是否改变了假设、攻击图谱、证据或覆盖？没有就切换策略，不要用同义重述刷意图。",
    ]
    block = "\n".join(lines)
    if memory:
        block += "\n\n" + memory
    block += "\n\n以上是决策输入，不是事实；所有结论仍以当前任务的请求/响应与 proof gate 为准。"
    return block[: max(600, int(max_chars or 1800))]


async def scorecard(store: Any, task_id: str, *, settings: Any = None) -> dict[str, Any]:
    """Small autonomy/observation scorecard (read-only)."""
    tid = str(task_id or "").strip()
    profile = await get_profile(store, tid, settings=settings)
    approvals: list[Any] = []
    with contextlib.suppress(Exception):
        approvals = list(await store._fetchall(
            "SELECT status, decision FROM approvals WHERE task_id=?", (tid,)) or [])
    auto = human = 0
    for r in approvals:
        try:
            decision = json.loads(str(r["decision"] or "{}"))
        except Exception:
            decision = {}
        if str(decision.get("decided_by") or "").lower() == "auto":
            auto += 1
        else:
            human += 1
    state: dict[str, Any] = {}
    with contextlib.suppress(Exception):
        state = await store.get_setting(_sf.state_key(tid), {}) or {}
    decisions = state.get("decisions") if isinstance(state.get("decisions"), dict) else {}
    blocked = sum(int(decisions.get(k) or 0) for k in
                  ("approval_required", "repeat_blocked", "write_burst", "write_loop", "deny"))
    active_grants = 0
    with contextlib.suppress(Exception):
        active_grants = len(await _sf.list_grants(store, tid) or [])
    chain_intents = strategy_memories = 0
    strategy_positive = strategy_negative = 0
    with contextlib.suppress(Exception):
        r = await store._fetchone(
            "SELECT COUNT(*) c FROM exploration_nodes WHERE task_id=? AND kind='intent'"
            " AND summary LIKE '%命中后升级%'", (tid,))
        chain_intents = _row_int(r, "c")
    # 策略记忆 v2：优先统计独立的 strategy_memory 表（positive + negative），
    # 兼容旧数据（仅 knowledge kind='strategy'）。
    try:
        r = await store._fetchone(
            "SELECT COUNT(*) c,"
            " COALESCE(SUM(CASE WHEN outcome='positive' THEN 1 ELSE 0 END),0) p,"
            " COALESCE(SUM(CASE WHEN outcome='negative' THEN 1 ELSE 0 END),0) n"
            " FROM strategy_memory WHERE task_id=?", (tid,))
        strategy_memories = _row_int(r, "c")
        strategy_positive = _row_int(r, "p")
        strategy_negative = _row_int(r, "n")
    except Exception:
        with contextlib.suppress(Exception):
            r = await store._fetchone(
                "SELECT COUNT(*) c FROM knowledge WHERE task_id=? AND kind='strategy'", (tid,))
            strategy_memories = _row_int(r, "c")
    verified_proof = impact_proven = 0
    with contextlib.suppress(Exception):
        r = await store._fetchone(
            "SELECT"
            " SUM(CASE WHEN verify_state='verified' AND proof_level>=3"
            " AND TRIM(COALESCE(evidence_quotes,''))<>'' THEN 1 ELSE 0 END) v,"
            " SUM(CASE WHEN COALESCE(impact_state,'')='impact-proven' THEN 1 ELSE 0 END) i"
            " FROM findings WHERE task_id=? AND COALESCE(status,'')<>'merged'", (tid,))
        verified_proof = _row_int(r, "v")
        impact_proven = _row_int(r, "i")
    total_decisions = auto + human
    return {
        "task_id": tid, "mode": profile.get("mode") or DEFAULT_MODE,
        "autonomy_ratio": round(auto / total_decisions, 3) if total_decisions else None,
        "auto_decisions": auto, "human_interventions": human,
        "active_grants": active_grants,
        "standing_grants": len(profile.get("standing_grants") or []),
        "safety": {
            "approved": int(decisions.get("approved") or 0),
            "canary": int(decisions.get("canary") or 0),
            "blocked": blocked,
            "destructive_executed": int(state.get("destructive_executed") or 0),
        },
        "chain_followups": chain_intents,
        "strategy_memories": strategy_memories,
        "strategy_positive": strategy_positive,
        "strategy_negative": strategy_negative,
        "verified_proof": verified_proof, "impact_proven": impact_proven,
    }


__all__ = [
    "MODES", "DEFAULT_MODE", "profile_key", "normalize_mode", "get_profile",
    "profile_mode", "set_profile", "strategy_brief", "scorecard",
]
