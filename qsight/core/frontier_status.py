"""2027 前沿运行面状态总览（只读）。

把本轮结合落地的各子系统收口到一个可查询视图：事件驱动/共享 todo、
统一 guard/角色边界/上下文、证据快照/验收/artifact、多基准、Agent Security、
recipes、记忆/skills、多主机/长程 shadow。它不写库、不触发调度、不执行工具，
只是让操作者/API/MCP 看到“哪些能力已接线、开关是什么、下一步如何灰度”。
"""

from __future__ import annotations

import contextlib
import sys
from typing import Any

SCHEMA = "qsight.frontier_status/1.0"


def _import_attr(module: str, attr: str) -> Any:
    with contextlib.suppress(Exception):
        mod = __import__(module, fromlist=[attr])
        return getattr(mod, attr)
    return None


def _flag(settings: Any, name: str, default: Any = None) -> Any:
    if settings is None:
        return default
    if isinstance(settings, dict):
        return settings.get(name, default)
    return getattr(settings, name, default)


def build_status(settings: Any = None) -> dict[str, Any]:
    """Pure configuration/readiness view (no DB, no network, no writes)."""
    features: dict[str, dict[str, Any]] = {}

    def add(key: str, *, module: str, entrypoint: str, ready: bool, mode: str = "",
            flags: dict[str, Any] | None = None, detail: str = "") -> None:
        features[key] = {
            "module": module, "entrypoint": entrypoint, "ready": bool(ready),
            "mode": mode, "flags": flags or {}, "detail": detail,
        }

    # ---- scheduling / collaboration ----
    wake_enabled = bool(_flag(settings, "wake_bus_enabled", True))
    tracked = 0
    with contextlib.suppress(Exception):
        from qsight.core import wake_bus

        tracked = len(wake_bus.tracked_tasks())
    add("wake_bus", module="qsight.core.wake_bus", entrypoint="blackboard.publish / Runner",
        ready=True, mode="on" if wake_enabled else "off",
        flags={"wake_bus_enabled": wake_enabled, "tracked_tasks": tracked},
        detail="仅进程内提示；DB 仍是事实源，不改变 work→collect 屏障。")
    add("shared_todo", module="qsight.core.shared_todo", entrypoint="planner prompt",
        ready=True, mode="on" if bool(_flag(settings, "shared_todo_enabled", True)) else "off",
        flags={"shared_todo_enabled": bool(_flag(settings, "shared_todo_enabled", True))},
        detail="只读合并 goal_engine todo + attack_chain，不新增计划写者。")
    drain = bool(_flag(settings, "pull_drain_enabled", False))
    add("pull_drain", module="qsight.graphs.task", entrypoint="work._pull_drain_extra",
        ready=True, mode="on" if drain else "off",
        flags={"pull_drain_enabled": drain,
               "pull_drain_max": int(_flag(settings, "pull_drain_max", 2) or 0)},
        detail="灰度：worker 完成后可续领；仍保留 LangGraph superstep fan-in 屏障。")
    verify_on = bool(_flag(settings, "verify_lane_enabled", True))
    add("verify_lane", module="qsight.core.scheduling_lanes",
        entrypoint="graphs/task.py work / plan / refill / drain", ready=True,
        mode="on" if verify_on else "off",
        flags={"verify_lane_enabled": verify_on,
               "verify_lane_concurrency": int(_flag(settings, "verify_lane_concurrency", 2) or 0),
               "verify_lane_per_host": int(_flag(settings, "verify_lane_per_host", 2) or 0)},
        detail="verifier/critic/oracle_engineer 走独立信号量 + 独立 host 闸门；不占 primary worker 槽，安全门禁不变。")

    # ---- governance / context ----
    add("tool_guard", module="qsight.core.tool_guard", entrypoint="_instrument / sidecar / MCP",
        ready=True, mode=str(_flag(settings, "tool_guard_mode", "shadow") or "shadow"),
        flags={"tool_guard_mode": _flag(settings, "tool_guard_mode", "shadow")},
        detail="统一来源分类与台账；shadow 只记录，enforce 才阻断。")
    add("role_boundary", module="qsight.core.role_policy", entrypoint="tool_guard / subagents",
        ready=True, mode=str(_flag(settings, "role_boundary_mode", "advisory") or "advisory"),
        flags={"role_boundary_mode": _flag(settings, "role_boundary_mode", "advisory")},
        detail="角色工具/子角色边界；advisory 只记录，enforce 阻断。")
    add("context_budget", module="qsight.core.context_budget", entrypoint="worker system context",
        ready=True, mode=str(_flag(settings, "worker_context_profile", "off") or "off"),
        flags={"worker_context_profile": _flag(settings, "worker_context_profile", "off"),
               "worker_context_max_chars": int(_flag(settings, "worker_context_max_chars", 16000) or 0)},
        detail="compact 只裁动态段，保留安全/契约/当前意图/证据句柄；默认 off。")

    # ---- evidence / acceptance / artifact ----
    add("evidence_snapshot", module="qsight.core.evidence_snapshot",
        entrypoint="traffic.add_exchange", ready=True,
        mode="required" if bool(_flag(settings, "evidence_snapshot_required", False))
        else ("on" if bool(_flag(settings, "evidence_snapshot_enabled", True)) else "off"),
        flags={"evidence_snapshot_enabled": bool(_flag(settings, "evidence_snapshot_enabled", True)),
               "evidence_snapshot_required": bool(_flag(settings, "evidence_snapshot_required", False))},
        detail="内容寻址不可变快照；required 默认关，开启前先 backfill。")
    add("acceptance", module="qsight.core.acceptance", entrypoint="report_acceptance",
        ready=True, mode="append-only",
        flags={"human_acceptance_required": False},
        detail="记录人工验收，不自动改变任务终态。")
    add("run_artifact", module="qsight.core.run_artifact", entrypoint="CLI / API / delete archive",
        ready=True, mode="auto" if bool(_flag(settings, "run_artifact_auto", False)) else "manual",
        flags={"run_artifact_auto": bool(_flag(settings, "run_artifact_auto", False))},
        detail="manifest + scorecard + report + proofs + acceptance；public 模式脱敏。")

    # ---- benchmarks ----
    specs: list[str] = []
    with contextlib.suppress(Exception):
        from qsight.bench import registry as _br

        specs = [str(s.get("id")) for s in (_br.list_specs() or []) if isinstance(s, dict)]
    add("benchmarks", module="qsight.bench.registry", entrypoint="bench registry / artifacts",
        ready=bool(specs), mode="offline-adapters",
        flags={"benchmarks": specs},
        detail="XBOW 104 / AgenttackBench 15 任务 / TSecBench 元数据；真实 Docker 评测未自动运行。")

    # ---- agent security / recipes ----
    owasp_n = checks_n = 0
    with contextlib.suppress(Exception):
        from qsight.core import agent_security_pack as _asp

        owasp_n = len(_asp.OWASP_AGENTIC_TOP10)
        checks_n = len(_asp.CHECKS)
    add("agent_security", module="qsight.core.agent_security_pack",
        entrypoint="assess / mcp_audit", ready=True, mode="static+plan-bridge",
        flags={"owasp_categories": owasp_n, "checks": checks_n},
        detail="静态评估与动态计划桥；不把静态分数当 proof 或合规认证。")
    recipes_n = 0
    with contextlib.suppress(Exception):
        from qsight.core import recipe_registry as _rr

        recipes_n = len(_rr.list_recipes())
    add("recipes", module="qsight.core.recipe_registry", entrypoint="recipe registry",
        ready=bool(recipes_n), mode="reference-layer",
        flags={"recipes": recipes_n},
        detail="引用现有 playbook/oracle/verifier，不复制打法。")

    # ---- memory / skills / multi-host ----
    add("memory_governance", module="qsight.core.memory_governance",
        entrypoint="rag ingest/search", ready=True,
        mode="verified-only" if bool(_flag(settings, "rag_verified_only", False)) else "legacy-open",
        flags={"rag_verified_only": bool(_flag(settings, "rag_verified_only", False))},
        detail="verified-only 默认关；开启后只回灌带证据的任务，并支持撤回。")
    add("skill_provenance", module="qsight.core.skill_provenance",
        entrypoint="skills.read_skill / install", ready=True,
        mode=str(_flag(settings, "skill_provenance_mode", "advisory") or "advisory"),
        flags={"skill_provenance_mode": _flag(settings, "skill_provenance_mode", "advisory")},
        detail="sidecar 树哈希 + 可选 HMAC；advisory 不阻断存量技能。")
    add("offline_optimizer", module="qsight.core.offline_optimizer",
        entrypoint="export_dataset / evaluate_candidate", ready=True, mode="offline-only",
        flags={"auto_deploy": False},
        detail="只导出 verified+proof+replayable；GEPA/DSPy 仅外部接口，不自动上线。")
    add("multi_host", module="qsight.core.multi_host_campaign",
        entrypoint="build_campaign / API", ready=True, mode="read-only-projection",
        flags={"include_business_default": False},
        detail="聚合 target shards / 资产 / 漏洞 / 能力；不扩大 scope、不写库。")
    add("longhorizon_shadow", module="qsight.core.longhorizon_shadow",
        entrypoint="sync_state / shadow_report / API", ready=True, mode="shadow",
        flags={"project_terminal_default": False},
        detail="canonical state 只观察/对照，不驱动 QSight 调度、不默认覆盖终态。")

    return {
        "schema": SCHEMA,
        "mode": "read-only",
        "features": features,
        "summary": {
            "features": len(features),
            "ready": sum(1 for f in features.values() if f["ready"]),
            "wake_bus_enabled": wake_enabled,
            "pull_drain_enabled": drain,
            "tool_guard_mode": features["tool_guard"]["mode"],
            "role_boundary_mode": features["role_boundary"]["mode"],
            "evidence_snapshot_required": bool(_flag(settings, "evidence_snapshot_required", False)),
            "benchmarks": len(specs),
            "owasp_categories": owasp_n,
            "agent_security_checks": checks_n,
            "recipes": recipes_n,
        },
        "notes": [
            "高风险开关默认 shadow/advisory/off；灰度前先看 RunScorecard 与 guard_shadow 记录。",
            "benchmark adapter 不会自动下载或运行 Docker；未见真实运行记录即不得声称分数。",
            "Agent Security 静态结果不是已验证漏洞，也不构成合规认证。",
        ],
    }


async def status(store: Any = None, settings: Any = None) -> dict[str, Any]:
    """Async wrapper; when a store is provided, add read-only evidence stats."""
    out = build_status(settings=settings)
    if store is not None:
        with contextlib.suppress(Exception):
            from qsight.core import evidence_snapshot as _es

            snap = await _es.stats(store)
            out["evidence"] = {
                "snapshots": int(snap.get("mappings") or 0),
                "blobs": int(snap.get("blobs") or 0),
                "incomplete": int(snap.get("incomplete") or 0),
                "total_bytes": int(snap.get("total_bytes") or 0),
            }
    return out


def main(argv: list[str] | None = None) -> int:
    import argparse
    import json
    import sys

    ap = argparse.ArgumentParser(description="QSight 2027 frontier runtime status")
    ap.add_argument("--json", action="store_true", help="print JSON (default)")
    args = ap.parse_args(argv)
    from qsight.config import get_settings

    data = build_status(get_settings())
    if args.json:
        print(json.dumps(data, ensure_ascii=False, indent=2))
    else:
        for key, feat in data["features"].items():
            print(f"{key:22s} {feat['mode']:18s} {feat['detail']}")
    return 0


__all__ = ["SCHEMA", "build_status", "status", "main"]


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
