"""2027 frontier integration API.

只读视图为主；写操作只有明确的操作员动作：导出 artifact、记录人工验收、
证据快照回填、long-horizon shadow 同步、记忆撤回。所有安全等级开关仍由
``Settings`` / 设置 API 控制；这里不绕过 scope、审批或 evidence gate。
"""

from __future__ import annotations

import asyncio
import contextlib
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

router = APIRouter(prefix="/api", tags=["frontier"])


def _state(request: Request) -> tuple[Any, Any]:
    return request.app.state.store, request.app.state.settings


async def _task_or_404(store: Any, task_id: str) -> Any:
    try:
        return await store.get_task(task_id)
    except Exception as exc:
        raise HTTPException(404, detail=f"task not found: {task_id}") from exc


def _allowed_bundle_path(raw: str, settings: Any) -> Path:
    """Only allow agent-security bundle paths inside QSight-managed roots.

    The endpoint is local/operator-facing but should not become an arbitrary
    filesystem reader for API clients. Workspace/data/skills remain available
    for the normal use-cases (auditing a generated prompt/tool/skill bundle).
    """
    p = Path(raw).expanduser()
    if not p.is_absolute():
        p = (Path.cwd() / p)
    p = p.resolve()
    roots = [Path(settings.data_dir).resolve(), Path(settings.workspace_dir).resolve(),
             (Path.cwd() / "skills").resolve()]
    if getattr(settings, "skills_dir", None):
        roots.append(Path(settings.skills_dir).resolve())
    if not any(p == r or r in p.parents for r in roots):
        raise HTTPException(403, detail="agent-security path is outside allowed roots")
    if not p.exists():
        raise HTTPException(404, detail=f"path not found: {raw}")
    return p


# --------------------------------------------------------------------------- #
# overview
# --------------------------------------------------------------------------- #
@router.get("/frontier/status")
async def frontier_status(request: Request) -> dict[str, Any]:
    from qsight.core import frontier_status as _fs

    store, settings = _state(request)
    return await _fs.status(store=store, settings=settings)


# --------------------------------------------------------------------------- #
# task artifacts, acceptance, evidence snapshots, campaign, shadow
# --------------------------------------------------------------------------- #
class ArtifactExportBody(BaseModel):
    public: bool = True
    include_evidence: bool = False
    include_events: bool = True
    include_trace: bool = True
    reason: str = Field(default="api", max_length=120)


@router.get("/tasks/{task_id}/artifact")
async def preview_task_artifact(task_id: str, request: Request, public: bool = True) -> dict[str, Any]:
    store, settings = _state(request)
    await _task_or_404(store, task_id)
    from qsight.core import run_artifact as _ra

    manifest = await _ra.build_run_manifest(
        store, task_id, public=public, include_evidence=not public, settings=settings)
    return {"ok": True, "task_id": task_id, "public": public, "manifest": manifest}


_SUMMARY_KEYS = (
    "task_id", "status", "rounds", "wall_s", "tokens", "calls", "llm_calls",
    "verified_proof_backed", "verified_raw", "verified", "tokens_per_verified",
    "verified_per_million_tokens", "time_to_verified_s", "verified_at_source",
    "finish_intent_return_rate", "finish_intent_return_rate_pct",
    "worker_concurrency_avg", "worker_concurrency_peak",
    "worker_prompt_tokens_avg", "worker_prompt_tokens_p95", "merged_rate",
    "proof_coverage", "safety_events", "safety_tool_events", "guard_pre_blocks",
)


@router.get("/tasks/{task_id}/run-summary")
async def get_task_run_summary(task_id: str, request: Request) -> dict[str, Any]:
    store, _ = _state(request)
    task = await _task_or_404(store, task_id)
    from qsight.core import acceptance as _acc
    from qsight.core import evidence_snapshot as _es
    from qsight.core.run_scorecard import task_scorecard

    sc = await task_scorecard(store, task)
    summary = {k: sc.get(k) for k in _SUMMARY_KEYS if k in sc}
    acceptance: dict[str, Any] = {}
    snapshots: dict[str, Any] = {}
    with contextlib.suppress(Exception):
        acceptance = await _acc.acceptance_summary(store, task_id)
    with contextlib.suppress(Exception):
        snapshots = await _es.stats(store, task_id)
    return {"task_id": task_id, "scorecard": summary, "acceptance": acceptance,
            "evidence_snapshots": snapshots}


@router.post("/tasks/{task_id}/artifact")
async def export_task_artifact(task_id: str, body: ArtifactExportBody, request: Request) -> dict[str, Any]:
    store, settings = _state(request)
    await _task_or_404(store, task_id)
    from qsight.core import run_artifact as _ra

    return await _ra.export_run_artifact(
        store, task_id, public=body.public, include_evidence=body.include_evidence,
        include_events=body.include_events, include_trace=body.include_trace,
        settings=settings, reason=body.reason)


class AcceptanceBody(BaseModel):
    reviewer: str = Field(default="operator", max_length=120)
    decision: str = Field(default="accepted", max_length=32)
    notes: str = Field(default="", max_length=4000)
    report_digest: str = Field(default="", max_length=128)
    evidence_digest: str = Field(default="", max_length=128)


@router.get("/tasks/{task_id}/acceptance")
async def get_task_acceptance(task_id: str, request: Request, limit: int = 50) -> dict[str, Any]:
    store, _ = _state(request)
    await _task_or_404(store, task_id)
    from qsight.core import acceptance as _acc

    limit = max(1, min(500, int(limit or 50)))
    return {
        "task_id": task_id,
        "summary": await _acc.acceptance_summary(store, task_id),
        "items": await _acc.list_acceptances(store, task_id, limit=limit),
    }


@router.post("/tasks/{task_id}/acceptance")
async def record_task_acceptance(task_id: str, body: AcceptanceBody, request: Request) -> dict[str, Any]:
    store, _ = _state(request)
    await _task_or_404(store, task_id)
    from qsight.core import acceptance as _acc

    try:
        result = await _acc.record_acceptance(
            store, task_id, reviewer=body.reviewer, decision=body.decision,
            notes=body.notes, report_digest=body.report_digest,
            evidence_digest=body.evidence_digest)
    except ValueError as exc:
        raise HTTPException(400, detail=str(exc)) from exc
    return {"ok": True, "task_id": task_id,
            "record": result.get("record", result), "acceptance": result,
            "summary": await _acc.acceptance_summary(store, task_id)}


@router.get("/tasks/{task_id}/evidence-snapshots")
async def get_evidence_snapshots(task_id: str, request: Request, limit: int = 100) -> dict[str, Any]:
    store, _ = _state(request)
    await _task_or_404(store, task_id)
    from qsight.core import evidence_snapshot as _es

    limit = max(1, min(1000, int(limit or 100)))
    return {
        "task_id": task_id,
        "stats": await _es.stats(store, task_id),
        "items": await _es.list_snapshots(store, task_id, limit=limit, include_bodies=False),
    }


@router.post("/tasks/{task_id}/evidence-snapshots/backfill")
async def backfill_evidence_snapshots(task_id: str, request: Request, limit: int = 500) -> dict[str, Any]:
    store, _ = _state(request)
    await _task_or_404(store, task_id)
    from qsight.core import evidence_snapshot as _es

    result = await _es.backfill(store, task_id, limit=max(1, min(2000, int(limit or 500))))
    return {"ok": True, "task_id": task_id, "result": result,
            "stats": await _es.stats(store, task_id)}


@router.get("/tasks/{task_id}/campaign")
async def get_campaign(task_id: str, request: Request, include_business: bool = False,
                       extra_tasks: str = "") -> dict[str, Any]:
    store, _ = _state(request)
    await _task_or_404(store, task_id)
    from qsight.core import multi_host_campaign as _mh

    extra = tuple(x.strip() for x in str(extra_tasks or "").split(",") if x.strip())
    return await _mh.build_campaign(
        store, task_id, task_ids=extra, include_business=include_business,
        follow_links=True, use_shared_graph=True)


@router.get("/tasks/{task_id}/longhorizon")
async def get_longhorizon_shadow(task_id: str, request: Request) -> dict[str, Any]:
    store, settings = _state(request)
    await _task_or_404(store, task_id)
    from qsight.core import longhorizon_shadow as _lh

    # Read-only by default: GET never creates/advances canonical state.
    return await _lh.shadow_report(
        store, task_id, sync=False, advance=False, project_terminal=False,
        settings=settings)


@router.post("/tasks/{task_id}/longhorizon/sync")
async def sync_longhorizon_shadow(task_id: str, request: Request) -> dict[str, Any]:
    store, settings = _state(request)
    await _task_or_404(store, task_id)
    from qsight.core import longhorizon_shadow as _lh

    await _lh.sync_state(store, task_id=task_id, settings=settings)
    report = await _lh.shadow_report(
        store, task_id, sync=False, advance=False, project_terminal=False,
        settings=settings)
    return {"ok": True, "task_id": task_id, "report": report}


# --------------------------------------------------------------------------- #
# benchmarks
# --------------------------------------------------------------------------- #
@router.get("/frontier/bench/registry")
async def bench_registry(bench: str = "", include_tasks: bool = False) -> dict[str, Any]:
    from qsight.bench import registry as _br

    return _br.registry_manifest(bench=bench or None, include_tasks=include_tasks)


@router.get("/frontier/bench/artifacts")
async def bench_artifacts() -> dict[str, Any]:
    from qsight.bench import artifacts as _ba

    return {"items": _ba.list_artifacts(), "root": str(_ba.DEFAULT_ROOT)}


@router.post("/frontier/bench/artifacts/verify")
async def bench_artifact_verify(body: dict[str, Any]) -> dict[str, Any]:
    from qsight.bench import artifacts as _ba

    run_id = str(body.get("run_id") or "").strip()
    if not run_id:
        raise HTTPException(400, detail="run_id is required")
    try:
        _ba.validate_run_id(run_id)
        entries = [x for x in _ba.list_artifacts() if str(x.get("run_id") or "") == run_id]
    except Exception as exc:
        raise HTTPException(400, detail=str(exc)) from exc
    if not entries:
        raise HTTPException(404, detail=f"benchmark artifact not found: {run_id}")
    return _ba.verify_artifact(entries[0]["path"])


@router.post("/frontier/bench/artifacts/compare")
async def bench_artifact_compare(body: dict[str, Any]) -> dict[str, Any]:
    from qsight.bench import artifacts as _ba

    baseline = str(body.get("baseline") or "").strip()
    candidate = str(body.get("candidate") or "").strip()
    if not baseline or not candidate:
        raise HTTPException(400, detail="baseline and candidate are required")
    try:
        return _ba.compare_artifacts(baseline, candidate, record=False)
    except Exception as exc:
        raise HTTPException(400, detail=str(exc)) from exc


@router.get("/frontier/bench/artifacts/{run_id}")
async def bench_artifact_show(run_id: str, with_tasks: bool = False) -> dict[str, Any]:
    from qsight.bench import artifacts as _ba

    try:
        return _ba.show_artifact(run_id, with_tasks=with_tasks)
    except Exception as exc:
        raise HTTPException(404, detail=str(exc)) from exc


# --------------------------------------------------------------------------- #
# agent security / recipes
# --------------------------------------------------------------------------- #
@router.get("/frontier/agent-security/catalog")
async def agent_security_catalog() -> dict[str, Any]:
    from qsight.core import agent_security_pack as _asp

    return {
        "schema": _asp.SCHEMA, "module": "qsight.core.agent_security_pack",
        "owasp_reference": _asp.OWASP_REFERENCE,
        "owasp": _asp.owasp_catalog(),
        "check_count": len(_asp.CHECKS),
        "limitations": list(_asp.LIMITATIONS),
        "validation": _asp.validate(),
    }


@router.post("/frontier/agent-security/assess")
async def agent_security_assess(body: dict[str, Any], request: Request) -> dict[str, Any]:
    _, settings = _state(request)
    from qsight.core import agent_security_pack as _asp

    bundle = body.get("bundle")
    raw_path = str(body.get("path") or "").strip()
    if bundle is None and not raw_path:
        raise HTTPException(400, detail="provide a bundle object or a managed path")
    if bundle is not None and not isinstance(bundle, (dict, list)):
        raise HTTPException(400, detail="bundle must be an object or array")
    target = str(body.get("target") or "")
    include_live_bridge = bool(body.get("include_live_bridge", False))
    if raw_path:
        source: Any = _allowed_bundle_path(raw_path, settings)
    else:
        source = bundle
    card = await asyncio.to_thread(
        _asp.assess, source, target=target, include_live_bridge=include_live_bridge)
    return card.as_dict()


@router.post("/frontier/agent-security/mcp-audit")
async def mcp_audit_tools(body: dict[str, Any]) -> dict[str, Any]:
    from qsight.core import mcp_audit as _ma

    tools = body.get("tools")
    config = body.get("config")
    if tools is None:
        raise HTTPException(400, detail="tools is required")
    if config is not None and not isinstance(config, dict):
        raise HTTPException(400, detail="config must be an object")
    return _ma.audit_tools(tools, config=config,
                           server_name=str(body.get("server_name") or ""))


@router.get("/frontier/recipes")
async def recipes_catalog(tag: str = "", tech: str = "", status: str = "",
                          oracle: bool | None = None) -> dict[str, Any]:
    from qsight.core import recipe_registry as _rr

    filters: dict[str, Any] = {}
    if tag:
        filters["tag"] = tag
    if tech:
        filters["tech"] = tech
    if status:
        filters["status"] = status
    if oracle is not None:
        filters["oracle"] = oracle
    return {"items": _rr.catalog(**filters), "validation": _rr.validation_report(),
            "coverage": _rr.coverage()}


@router.get("/frontier/recipes/{key}")
async def recipe_show(key: str) -> dict[str, Any]:
    from qsight.core import recipe_registry as _rr

    item = _rr.show_recipe(key)
    if item is None:
        raise HTTPException(404, detail=f"recipe not found: {key}")
    return item


# --------------------------------------------------------------------------- #
# memory / skills
# --------------------------------------------------------------------------- #
@router.get("/frontier/memory/audit")
async def memory_audit(request: Request, limit: int = 500) -> dict[str, Any]:
    store, _ = _state(request)
    from qsight.core import memory_governance as _mg

    return await _mg.audit_knowledge(store, limit=max(1, min(2000, int(limit or 500))))


@router.post("/frontier/memory/withdraw")
async def memory_withdraw(body: dict[str, Any], request: Request) -> dict[str, Any]:
    store, _ = _state(request)
    from qsight.core import memory_governance as _mg

    tid = str(body.get("task_id") or body.get("source_task_id") or "").strip()
    kid = int(body.get("knowledge_id") or 0)
    if not tid and not kid:
        raise HTTPException(400, detail="task_id or knowledge_id is required")
    result = await _mg.withdraw_task_knowledge(
        store, task_id=tid, source_task_id=tid, knowledge_id=kid,
        reason=str(body.get("reason") or "operator withdraw")[:500])
    return {"ok": bool(result.get("ok", True)), "result": result}


@router.get("/frontier/skills/audit")
async def skills_audit(request: Request, mode: str = "") -> dict[str, Any]:
    _, settings = _state(request)
    from qsight.core import skill_provenance as _sp

    chosen = mode or str(getattr(settings, "skill_provenance_mode", "advisory") or "advisory")
    if chosen not in {"off", "advisory", "enforce"}:
        raise HTTPException(400, detail="mode must be off/advisory/enforce")
    report = await asyncio.to_thread(_sp.audit_skills, settings.data_dir, mode=chosen,
                                     settings=settings)
    return {**report, "schema": "qsight.skill_provenance.audit/1.0"}
