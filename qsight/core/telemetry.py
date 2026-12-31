"""Per-task operational telemetry: latency, token/call cost, funnel, safety."""

from __future__ import annotations

import contextlib
from datetime import datetime, timezone
from typing import Any


def _age_s(start: str, end: str) -> float | None:
    try:
        a = datetime.fromisoformat(str(start).replace("Z", "+00:00"))
        b = datetime.fromisoformat(str(end).replace("Z", "+00:00"))
        if a.tzinfo is None:
            a = a.replace(tzinfo=timezone.utc)
        if b.tzinfo is None:
            b = b.replace(tzinfo=timezone.utc)
        return round(max(0.0, (b - a).total_seconds()), 1)
    except Exception:
        return None


async def task_telemetry(store: Any, task: dict[str, Any]) -> dict[str, Any]:
    tid = str(task.get("id") or "")
    created = str(task.get("created_at") or task.get("started_at") or "")
    out: dict[str, Any] = {"task_id": tid, "wall_s": None,
                           "tokens": int(task.get("token_used") or 0),
                           "rounds": int(task.get("rounds") or 0),
                           "tool_calls": 0, "tool_failed": 0, "tool_ms": 0,
                           "llm_calls": 0, "llm_prompt_tokens": 0,
                           "llm_completion_tokens": 0, "llm_latency_ms": 0,
                           "tokens_per_verified": 0, "tokens_per_impact": 0,
                           "tokens_per_round": 0, "prompt_tokens_avg": 0,
                           "prompt_tokens_p95": 0, "llm_latency_ms_avg": 0,
                           "source_first_blocks": 0, "stale_credentials": 0,
                           "first_finding_s": None, "first_verified_s": None,
                           "first_impact_s": None, "intent_states": {},
                           "top_tools": [], "by_role": [], "safety_events": 0,
                           "replay_uncertain": []}
    with contextlib.suppress(Exception):
        r = await store._fetchone(
            "SELECT SUM(ok=1) ok, SUM(ok=0) bad, COUNT(*) n, COALESCE(SUM(ms),0) ms "
            "FROM tool_runs WHERE task_id=?", (tid,))
        out.update({"tool_calls": int(r["n"] or 0), "tool_failed": int(r["bad"] or 0),
                    "tool_ms": int(r["ms"] or 0)})
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT tool,COUNT(*) n,SUM(ok) ok,AVG(ms) avg_ms,MAX(ms) max_ms "
            "FROM tool_runs WHERE task_id=? GROUP BY tool ORDER BY n DESC LIMIT 12", (tid,))
        out["top_tools"] = [{"tool": x["tool"], "calls": int(x["n"] or 0),
                             "ok": int(x["ok"] or 0),
                             "avg_ms": round(float(x["avg_ms"] or 0), 1),
                             "max_ms": int(x["max_ms"] or 0)} for x in rows or []]
    with contextlib.suppress(Exception):
        r = await store._fetchone(
            "SELECT COUNT(*) n,COALESCE(SUM(prompt_tokens),0) p,"
            "COALESCE(SUM(completion_tokens),0) c,COALESCE(SUM(latency_ms),0) l "
            "FROM llm_records WHERE task_id=?", (tid,))
        out.update({"llm_calls": int(r["n"] or 0), "llm_prompt_tokens": int(r["p"] or 0),
                    "llm_completion_tokens": int(r["c"] or 0),
                    "llm_latency_ms": int(r["l"] or 0)})
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT role,COUNT(*) n,COALESCE(SUM(prompt_tokens+completion_tokens),0) tok,"
            "COALESCE(AVG(latency_ms),0) lat FROM llm_records WHERE task_id=? "
            "GROUP BY role ORDER BY tok DESC", (tid,))
        out["by_role"] = [{"role": x["role"], "calls": int(x["n"] or 0),
                           "tokens": int(x["tok"] or 0),
                           "avg_latency_ms": round(float(x["lat"] or 0), 1)} for x in rows or []]
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT COALESCE(state,'') s,COUNT(*) n FROM exploration_nodes "
            "WHERE task_id=? AND kind='intent' GROUP BY state", (tid,))
        out["intent_states"] = {str(x["s"]): int(x["n"]) for x in rows or []}
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT id,created_at,verify_state,impact_state FROM findings "
            "WHERE task_id=? AND COALESCE(status,'')<>'merged' ORDER BY id", (tid,))
        for x in rows or []:
            for k, cond in (("first_finding_s", True),
                            ("first_verified_s", str(x["verify_state"]) in ("verified", "impact-proven")),
                            ("first_impact_s", str(x["impact_state"]) in ("impact-proven", "proven"))):
                if cond and out.get(k) is None:
                    out[k] = _age_s(created, str(x["created_at"] or ""))
        nv = sum(1 for x in rows or [] if str(x["verify_state"]) in ("verified", "impact-proven"))
        ni = sum(1 for x in rows or [] if str(x["impact_state"]) in ("impact-proven", "proven"))
        out["tokens_per_verified"] = round(out["tokens"] / nv) if nv else 0
        out["tokens_per_impact"] = round(out["tokens"] / ni) if ni else 0
    with contextlib.suppress(Exception):
        r = await store._fetchone(
            "SELECT COUNT(*) n FROM tool_runs WHERE task_id=? AND decision<>'allow'", (tid,))
        out["safety_events"] = int(r["n"] or 0)
    with contextlib.suppress(Exception):
        out["tokens_per_round"] = round(out["tokens"] / out["rounds"]) if out["rounds"] else 0
        _llm = [int(r["p"] or 0) for r in await store._fetchall(
            "SELECT prompt_tokens p FROM llm_records WHERE task_id=? ORDER BY prompt_tokens", (tid,)) or []]
        if _llm:
            out["prompt_tokens_avg"] = round(sum(_llm) / len(_llm))
            out["prompt_tokens_p95"] = _llm[min(len(_llm) - 1, int(len(_llm) * 0.95))]
            out["llm_latency_ms_avg"] = round(out["llm_latency_ms"] / max(1, out["llm_calls"]))
    with contextlib.suppress(Exception):
        from qsight.core import replay_policy
        out["replay_uncertain"] = await replay_policy.uncertain(store, tid)
    with contextlib.suppress(Exception):
        from qsight.core import auth_gate
        out["auth"] = await auth_gate.analyze(store, tid)
        out["stale_credentials"] = int((out["auth"] or {}).get("stale_credentials") or 0)
    with contextlib.suppress(Exception):
        r = await store._fetchone(
            "SELECT COUNT(*) n FROM activity WHERE task_id=? AND body LIKE '%Source-first%'", (tid,))
        out["source_first_blocks"] = int((r or {"n": 0})["n"] or 0)
    with contextlib.suppress(Exception):
        from qsight.core import dual_graph
        out["anchor_coverage"] = await dual_graph.anchor_stats(store, tid)
    with contextlib.suppress(Exception):
        from qsight.core import evidence_integrity
        out["evidence_integrity"] = await evidence_integrity.integrity_report(store, tid)
    with contextlib.suppress(Exception):
        r = await store._fetchone("SELECT COUNT(*) n FROM gate_assertions WHERE enabled=1")
        out["gate_assertions"] = int((r or {"n": 0})["n"] or 0)
    with contextlib.suppress(Exception):
        row = await store._fetchone(
            "SELECT MAX(created_at) t FROM activity WHERE task_id=?", (tid,))
        out["wall_s"] = _age_s(created, str((row or {"t": ""})["t"] or ""))
    with contextlib.suppress(Exception):
        from qsight.core.quality_metrics import task_quality

        out["quality"] = await task_quality(store, tid)
    return out


__all__ = ["task_telemetry"]
