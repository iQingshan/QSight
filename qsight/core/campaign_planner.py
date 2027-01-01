"""Structured LLM-led campaign plan: schema, validation, experiment results.

The plan is a *reasoning contract*, not a script: hypotheses/actions must cite
world-model gaps, capabilities or authz experiment cards.  Any fixed chain is
only an optional reference; validation never requires a particular exploit
sequence.
"""

from __future__ import annotations

import contextlib
import json
import re
from datetime import datetime, timezone
from typing import Any

PLAN_SCHEMA = 1
ALLOWED_SOURCES = {"world_gap", "authz_experiment", "capability", "observation", "operator_focus"}
VERDICTS = {"violated", "passed", "inconclusive"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def draft_plan(world: dict[str, Any]) -> dict[str, Any]:
    """A draft skeleton for operator/LLM; not an automatic execution plan."""
    exps = world.get("experiments") or []
    gaps = world.get("gaps") or []
    hyps = []
    for i, e in enumerate(exps[:4], 1):
        hyps.append({
            "id": f"H{i}",
            "statement": f"验证授权不变量：{e.get('invariant')}（{e.get('endpoint')}）",
            "source": "authz_experiment", "experiment_id": e.get("id", ""),
            "capability_needed": "identity_contrast",
            "preconditions": [f"{e.get('actor_a')} 与 {e.get('actor_b')} 的请求上下文可用"],
            "expected_evidence": "两个身份对同一对象的响应差异（状态/字段/对象范围）",
            "failure_criterion": "两身份响应一致且无越权/业务影响信号",
            "priority": e.get("priority", 85),
        })
    for i, g in enumerate(gaps[:3], len(hyps) + 1):
        hyps.append({
            "id": f"H{i}", "statement": str(g.get("text") or "")[:240],
            "source": "world_gap", "capability_needed": "evidence_or_verification",
            "preconditions": ["目标可达且在 scope/ROE 内"],
            "expected_evidence": "可复现请求/响应或明确 gap",
            "failure_criterion": "无法建立前置或证据不足", "priority": 80,
        })
    actions = []
    for h in hyps[:4]:
        actions.append({
            "intent": h["statement"][:180],
            "hypothesis_id": h["id"],
            "preferred_tool": "http_request / verify_finding / probe_matrix",
            "evidence_required": True,
            "safety": "只读优先；写入仅单对象 canary；遵守 scope/ROE",
        })
    return {
        "schema": PLAN_SCHEMA,
        "primary_objective": str((world.get("campaign") or {}).get("next_focus", [""])[0]
                                 if (world.get("campaign") or {}).get("next_focus") else "推进下一条未证明目标")[:300],
        "hypotheses": hyps, "actions": actions,
        "note": "DRAFT：LLM 可改写；chain/模板只是参考，不是固定执行顺序。",
    }


def validate_plan(doc: Any, world: dict[str, Any]) -> dict[str, Any]:
    """Return {ok, errors, warnings, plan}.  No side effects."""
    errors: list[str] = []
    warnings: list[str] = []
    if not isinstance(doc, dict):
        return {"ok": False, "errors": ["plan must be a JSON object"], "warnings": [], "plan": {}}
    plan = dict(doc)
    if not str(plan.get("primary_objective") or "").strip():
        errors.append("primary_objective is required")
    exps = {str(e.get("id") or "") for e in (world.get("experiments") or [])}
    gaps = [str(g.get("text") or "") for g in (world.get("gaps") or [])]
    hyps = plan.get("hypotheses")
    if not isinstance(hyps, list) or not hyps:
        errors.append("hypotheses must be a non-empty list")
        hyps = []
    ids: set[str] = set()
    clean_hyps = []
    for i, h in enumerate(hyps[:20]):
        if not isinstance(h, dict):
            errors.append(f"hypotheses[{i}] must be an object"); continue
        hid = str(h.get("id") or f"H{i + 1}")
        if hid in ids:
            errors.append(f"duplicate hypothesis id: {hid}")
        ids.add(hid)
        src = str(h.get("source") or "")
        if src not in ALLOWED_SOURCES:
            errors.append(f"{hid}: source must be one of {sorted(ALLOWED_SOURCES)}")
        statement = str(h.get("statement") or "").strip()
        if len(statement) < 4:
            errors.append(f"{hid}: statement required")
        if not str(h.get("expected_evidence") or "").strip():
            errors.append(f"{hid}: expected_evidence required (cannot plan without an oracle)")
        if not str(h.get("failure_criterion") or "").strip():
            errors.append(f"{hid}: failure_criterion required")
        if src == "authz_experiment":
            eid = str(h.get("experiment_id") or "")
            if eid and exps and eid not in exps:
                warnings.append(f"{hid}: experiment_id {eid} not in current world experiments")
        clean_hyps.append({**h, "id": hid, "statement": statement[:300]})
    actions = plan.get("actions")
    if not isinstance(actions, list) or not actions:
        errors.append("actions must be a non-empty list")
        actions = []
    clean_actions = []
    for i, a in enumerate(actions[:20]):
        if not isinstance(a, dict):
            errors.append(f"actions[{i}] must be an object"); continue
        if not str(a.get("intent") or "").strip():
            errors.append(f"actions[{i}]: intent required")
        if str(a.get("hypothesis_id") or "") not in ids:
            errors.append(f"actions[{i}]: hypothesis_id must reference a hypothesis")
    plan["hypotheses"] = clean_hyps
    plan["actions"] = actions
    plan["schema"] = PLAN_SCHEMA
    return {"ok": not errors, "errors": errors, "warnings": warnings, "plan": plan}


async def load_results(store: Any, task_id: str) -> dict[str, Any]:
    try:
        doc = await store.get_setting(f"task.authz_experiment_results.{task_id}", {})
        return doc if isinstance(doc, dict) else {}
    except Exception:
        return {}


async def record_experiment_result(store: Any, task_id: str, experiment_id: str,
                                   verdict: str, *, note: str = "", finding_id: int = 0,
                                   evidence_ref: str = "") -> dict[str, Any]:
    verdict = str(verdict or "").strip().lower()
    if verdict not in VERDICTS:
        return {"ok": False, "error": f"verdict must be one of {sorted(VERDICTS)}"}
    eid = str(experiment_id or "").strip()
    if not eid:
        return {"ok": False, "error": "experiment_id required"}
    results = await load_results(store, task_id)
    rec = {"experiment_id": eid, "verdict": verdict, "note": str(note or "")[:1000],
           "finding_id": int(finding_id or 0), "evidence_ref": str(evidence_ref or "")[:200],
           "recorded_at": _now()}
    results[eid] = rec
    await store.set_setting(f"task.authz_experiment_results.{task_id}", results)
    await store.add_activity(
        task_id, 0, 0, "system", "越权实验结论",
        f"{eid} → {verdict}" + (f"；{note[:200]}" if note else ""), kind="system")
    await store.audit("authz.experiment.result", {"task_id": task_id, **rec})
    return {"ok": True, "result": rec}


async def save_plan(store: Any, task_id: str, doc: Any, world: dict[str, Any]) -> dict[str, Any]:
    res = validate_plan(doc, world)
    if not res["ok"]:
        return {"ok": False, "errors": res["errors"], "warnings": res["warnings"]}
    await store.set_setting(f"task.campaign.plan.{task_id}", res["plan"])
    await store.add_activity(
        task_id, 0, 0, "system", "战役计划已更新",
        f"{len(res['plan'].get('hypotheses') or [])} 个假设 / {len(res['plan'].get('actions') or [])} 个动作；"
        f"目标：{str(res['plan'].get('primary_objective') or '')[:160]}", kind="system")
    await store.audit("campaign.plan.save", {"task_id": task_id,
                                              "hypotheses": len(res["plan"].get("hypotheses") or []),
                                              "actions": len(res["plan"].get("actions") or [])})
    return {"ok": True, "plan": res["plan"], "warnings": res["warnings"]}


async def ensure_authz_experiment_intent(store: Any, task_id: str) -> int:
    """Campaign hard-priority: seed one open intent for an unverdicted authz card.

    Prompt-only "please run the experiment" was not enough in live tests, so the
    campaign runtime deterministically guarantees that at least one pending
    authz experiment is handed to a worker.  This is not an exploit script:
    the intent only instructs the worker to invoke `run_authz_experiment` and
    the LLM still chooses parameters/identities and judges evidence.
    """
    from qsight.core import world_model as _wm
    try:
        world = await _wm.build(store, task_id)
    except Exception:
        return 0
    exps = list(world.get("experiments") or [])
    if not exps:
        return await _seed_impact_gap(store, task_id, world)
    results = world.get("experiment_results") or {}
    pending = [e for e in exps if str(e.get("id") or "") not in results]
    if not pending:
        return await _seed_impact_gap(store, task_id, world)
    # Finding-first: cap authz experiment seeds per task; after a few
    # inconclusive attempts, spend budget on verification/impact of findings.
    _seeded = 0
    with contextlib.suppress(Exception):
        _r = await store._fetchone(
            "SELECT COUNT(*) c FROM exploration_nodes WHERE task_id=? AND kind='intent'"
            " AND technique LIKE 'authz_experiment%'", (task_id,))
        _seeded = int((_r or {"c": 0})["c"] or 0)
    if _seeded >= 3:
        return await _seed_impact_gap(store, task_id, world)
    # Authz precondition: with anonymous-only identities every differential
    # experiment is guaranteed to be meaningless.  Establish a real session /
    # second identity first; do not spend budget on anonymous self-comparison.
    _asum = (world.get("authorization") or {}).get("summary") or {}
    _auth_n = int(_asum.get("authenticated") or 0)
    if _auth_n == 0:
        _rows = []
        with contextlib.suppress(Exception):
            _rows = await store._fetchall(
                "SELECT id,state,payload FROM exploration_nodes WHERE task_id=? AND kind='intent'"
                " AND state IN ('open','running','paused')", (task_id,)) or []
        for _r in _rows:
            try:
                _p = json.loads(_r["payload"] or "{}")
            except Exception:
                _p = {}
            if _p.get("campaign_identity_seed"):
                return 0
        _iid = await store.add_intent(
            task_id,
            "建立有效登录身份/会话（authz 前置）：找登录面并用已有凭据/默认口令/会话复用/注册等方式"
            "获取至少一个有效登录身份，写回 credential/session；再执行 authz 实验。不要用匿名自比自。",
            [], [], technique="identity_seed")
        _node = await store.get_node(_iid) or {}
        _pl = dict(_node.get("payload") or {})
        _pl.update({"campaign_identity_seed": True, "campaign_hard_priority": True,
                    "priority": 99, "steps": 16, "source": "authz_precondition",
                    "mainline_role": "evidence", "role": "evidence", "purpose": "evidence",
                    "evidence_only": True,
                    "done_when": "已取得有效登录会话/第二个身份并写回；若确实无法登录，写清缺什么"})
        await store.update_node(_iid, payload=_pl)
        with contextlib.suppress(Exception):
            await store.add_activity(task_id, _iid, 0, "system", "身份/会话前置自动派单",
                                     "authz 实验存在但 authenticated=0 → 先建立有效登录身份/会话，再执行越权对照；"
                                     "避免匿名自比自产生无意义 inconclusive。", kind="system")
            await store.audit("authz.identity.seed", {"task_id": task_id, "intent_id": _iid})
        return 1
    # Idempotent: an open/running/paused intent for the same card is already queued.
    rows = []
    blocked_eids: set[str] = set()
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT id,state,payload FROM exploration_nodes WHERE task_id=? AND kind='intent'"
            " AND state IN ('open','running','paused','blocked','cancelled')", (task_id,))
    for r in rows or []:
        try:
            p = json.loads(r["payload"] or "{}")
        except Exception:
            p = {}
        if str(p.get("experiment_id") or "") in {str(e.get("id")) for e in pending}:
            if str(r.get("state") if isinstance(r, dict) else r["state"]) in ("blocked", "cancelled"):
                blocked_eids.add(str(p.get("experiment_id") or ""))
            else:
                return 0
        _row_state = str(r["state"] if "state" in r.keys() else "")
        if (str(p.get("preferred_tool") or "") == "run_authz_experiment"
                and _row_state not in ("blocked", "cancelled")):
            return 0
    # Skip cards whose experiment intent was already blocked/cancelled; try the
    # next unverdicted card (usually anonymous_contrast / business_state).
    candidates = [e for e in pending if str(e.get("id") or "") not in blocked_eids]
    if not candidates:
        return await _seed_impact_gap(store, task_id, world)
    candidates.sort(key=lambda e: (0 if str(e.get("kind") or "") in ("anonymous_contrast", "business_state") else 1,
                                   -int(e.get("priority") or 0)))
    card = candidates[0]
    eid = str(card.get("id") or "")
    summary = (f"执行 authz 实验 {eid}：调用 run_authz_experiment(experiment_id=\"{eid}\")，"
               f"用匿名+已存凭据做差分并回写 verdict；不变量：{str(card.get('invariant') or '')[:80]}；"
               f"对象：{str(card.get('endpoint') or '')[:90]}")
    # Per-experiment technique keeps intent_churn from collapsing a new
    # content-addressed card into an old blocked card for the same endpoint.
    iid = await store.add_intent(task_id, summary[:300], [], [],
                                 technique=f"authz_experiment:{eid}")
    node = await store.get_node(iid) or {}
    payload = dict(node.get("payload") or {})
    payload.update({
        "experiment_id": eid, "preferred_tool": "run_authz_experiment",
        "priority": 99, "steps": 12, "source": "authz_experiment",
        # mainline_role=evidence: mainline sequence gate must not pause this
        # campaign hard-priority experiment behind unrelated exploration steps.
        # role=coverage_manager: valid runtime role whose tool surface now
        # includes run_authz_experiment (previously role="evidence" fell through
        # to infer_role -> business_tester, which the role guard denied).
        "mainline_role": "evidence", "role": "coverage_manager", "purpose": "evidence",
        "evidence_only": True,
        "done_when": "已调用 run_authz_experiment 并把 violated/passed/inconclusive verdict 回写；有离群差异需原文复核",
        "campaign_hard_priority": True,
    })
    await store.update_node(iid, payload=payload)
    with contextlib.suppress(Exception):
        await store.add_activity(
            task_id, iid, 0, "system", "authz 实验自动派单",
            f"实验卡 {eid} 尚无 verdict → 已强制生成意图，优先调用 run_authz_experiment；"
            f"不变量：{str(card.get('invariant') or '')[:100]}", kind="system")
        await store.audit("authz.experiment.seed", {"task_id": task_id, "experiment_id": eid, "intent_id": iid})
    return 1


async def _seed_impact_gap(store: Any, task_id: str, world: dict[str, Any]) -> int:
    """LLM-led impact follow-up: seed one verified/unproven finding impact gap."""
    gaps = [g for g in (world.get("gaps") or []) if isinstance(g, dict)
            and g.get("kind") == "verify_or_impact" and g.get("finding_id")]
    if not gaps:
        return 0
    rows = []
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT state,payload FROM exploration_nodes WHERE task_id=? AND kind='intent'", (task_id,)) or []
    attempts: dict[int, int] = {}
    active_gap = False
    for r in rows:
        try:
            p = json.loads(r["payload"] or "{}")
        except Exception:
            p = {}
        if p.get("campaign_world_gap"):
            with contextlib.suppress(Exception):
                _fid0 = int(p.get("finding_id") or 0)
                attempts[_fid0] = attempts.get(_fid0, 0) + 1
            if str(r["state"] or "") in ("open", "running", "paused"):
                active_gap = True
    if active_gap:
        return 0
    # Bounded retry: up to 2 targeted attempts per finding.  Completed/blocked
    # attempts count, so no infinite loop; one failed attempt no longer drops
    # a verified finding's impact forever.
    candidates = [g for g in gaps if attempts.get(int(g.get("finding_id") or 0), 0) < 2]
    if not candidates:
        return 0
    g = candidates[0]
    fid = int(g.get("finding_id") or 0)
    summary = (f"证明 finding #{fid} 的真实影响：{str(g.get('text') or '')[:140]}；"
               "用最小请求/响应原文证明对象、数据、权限或业务后果；写回 verify/impact 与证据。")
    iid = await store.add_intent(task_id, summary[:300], [], [], technique="impact_upgrade")
    node = await store.get_node(iid) or {}
    p = dict(node.get("payload") or {})
    p.update({"campaign_world_gap": True, "finding_id": fid,
              "impact_attempt": attempts.get(fid, 0) + 1,
              "campaign_hard_priority": True,
              "priority": 96, "steps": 16, "source": "world_gap",
              "mainline_role": "evidence", "role": "evidence", "purpose": "evidence",
              "evidence_only": True,
              "done_when": "已用最小独立证据证明 finding 的真实影响（impact-proven），或写清 blocked 原因"})
    await store.update_node(iid, payload=p)
    with contextlib.suppress(Exception):
        await store.add_activity(task_id, iid, 0, "system", "影响缺口自动派单",
                                 f"finding #{fid} verified 但 impact 未证明 → 生成 impact 升级意图（源自 world gap）。",
                                 kind="system")
        await store.audit("campaign.world_gap.seed", {"task_id": task_id, "finding_id": fid, "intent_id": iid})
    return 1


__all__ = ["draft_plan", "validate_plan", "record_experiment_result", "save_plan",
           "ensure_authz_experiment_intent",
           "load_results", "PLAN_SCHEMA", "ALLOWED_SOURCES", "VERDICTS"]
