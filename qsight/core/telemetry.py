"""Per-task operational telemetry: latency, token/call cost, funnel, safety.

口径说明（2026-01 修正）
------------------------
* **time-to-verified 不再用 ``findings.created_at``**（那是“上报时间”，会把
  time-to-verified 算小），也**不直接用 ``findings.updated_at``**（它可能被
  后续合并/编辑/反证刷新，会把时间算大）。对当前仍为 verified 的 finding：

  1. ``activity`` 中最新一条 ``复核发现 #<id>：<state>`` 若为 verified /
     impact-proven → 用该事件的 ``created_at``（source=``activity``，
     confidence=``high``；若同一 finding 的 ProofObject ``created_at`` 与该事件
     相差 > 5s，降为 ``medium`` 并在记录里标 ``proof_consistent=False``）。
  2. 无可用事件（没有事件，或最新事件是 not_reproduced/其他非 verified 状态，
     与当前 verify_state 不一致）→ 用绑定到同一 ``finding_id`` 的最新
     ProofObject ``created_at``（source=``proof_object``，confidence=``medium``）。
  3. 无事件且无 ProofObject → 退回 ``findings.updated_at``
     （source=``finding.updated_at``，confidence=``low``，``fallback=True``；
     该时间可能晚于实际验证，属于上界估计）。
  4. 以上都没有 → ``verified_at=None`` / ``time_to_verified_s=None``，
     source=``none``；**绝不**回退到 ``created_at``。

  任务级 ``first_verified_s`` / ``time_to_verified_s`` 优先取
  **proof-backed verified**（``proof_level>=3`` 且 ``evidence_quotes`` 非空）中
  最早的验证时间；若没有任何 proof-backed 的可用时间，才退到 raw verified，
  并通过 ``first_verified_basis`` 标出 ``proof_backed`` / ``raw_verified_only`` /
  ``none``。raw 口径另存 ``first_verified_raw_s`` 作对照。

* **tokens** 优先取 ``llm_records`` 的 prompt+completion 之和（与
  ``quality_metrics`` 一致）；无 llm 记录时才退到 ``tasks.token_used``，并带
  ``tokens_source``。
* **tokens_per_verified / verified_per_million_tokens** 主口径优先 proof-backed
  verified，raw 口径保留为 ``*_raw``；``tokens_per_impact`` 同理。
* **safety_events** 沿用历史口径 = ``tool_runs.decision <> 'allow'`` 总数；
  另给 ``safety_tool_events``（``safety:*``）、``guard_pre_blocks``（``pre_block:*``）
  与 ``safety_by_decision`` 明细，避免“安全拦截”与“预算/质量预检”混在一起。
"""

from __future__ import annotations

import contextlib
import math
import re
import statistics
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping

from qsight.core.quality_metrics import (
    IMPACT_PROVEN_STATES,
    VERIFIED_STATES,
    is_proof_backed,
)

#: ``复核发现 #<id>：<state>``（兼容全角/半角冒号与首尾空白）；与
#: ``db/repos/findings.py`` / ``core/contradiction.py`` 写入/解析的格式一致。
REVIEW_EVENT_RE = re.compile(r"^复核发现\s*#\s*(\d+)\s*[：:]\s*(\S+)\s*$")
REVIEW_EVENT_LIKE = "复核发现 #%"
_VERIFIED_EVENT_STATES = frozenset({"verified", "impact-proven"})
#: ProofObject.created_at 与 activity 验证事件允许的偏差（秒）；超过即标记不一致。
PROOF_EVENT_TOLERANCE_S = 5.0


# --------------------------------------------------------------------------- #
# Small helpers (also reused by core/run_scorecard.py)
# --------------------------------------------------------------------------- #
def _field(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, Mapping):
        return obj.get(key, default)
    try:
        return obj[key]
    except Exception:
        pass
    try:
        return getattr(obj, key, default)
    except Exception:
        return default


def parse_ts(value: Any) -> datetime | None:
    """Parse an ISO-8601 timestamp to an aware UTC datetime; None on failure."""
    if isinstance(value, datetime):
        dt = value
    else:
        text = str(value or "").strip()
        if not text:
            return None
        try:
            dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except Exception:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def format_ts(value: Any) -> str:
    """Normalize a timestamp to UTC ISO-8601 (empty string when invalid)."""
    dt = parse_ts(value)
    return dt.isoformat() if dt is not None else ""


def _age_s(start: Any, end: Any) -> float | None:
    try:
        a = parse_ts(start)
        b = parse_ts(end)
        if a is None or b is None:
            return None
        return round(max(0.0, (b - a).total_seconds()), 1)
    except Exception:
        return None


def percentile(values: Iterable[Any], q: float) -> float | None:
    """Nearest-rank percentile (deterministic, no interpolation)."""
    vals: list[float] = []
    for v in values or []:
        try:
            vals.append(float(v))
        except (TypeError, ValueError):
            continue
    if not vals:
        return None
    vals.sort()
    qq = max(0.0, min(100.0, float(q)))
    idx = max(0, min(len(vals) - 1, math.ceil(qq / 100.0 * len(vals)) - 1))
    return vals[int(idx)]


def task_start(task: Mapping[str, Any] | Any) -> tuple[datetime | None, str, str]:
    """Return ``(start_dt, start_iso, source)`` preferring ``started_at``.

    ``started_at`` is the actual run start; ``created_at`` is the fallback for
    tasks that never started.  Mirrors ``core/eval_ops.py``'s start convention.
    """
    for key in ("started_at", "created_at"):
        raw = _field(task, key, "")
        dt = parse_ts(raw)
        if dt is not None:
            return dt, dt.isoformat(), key
    return None, "", "none"


def token_totals(task: Mapping[str, Any] | Any,
                 llm_rows: Iterable[Any] | None) -> dict[str, Any]:
    """Resolve total tokens from ``llm_records`` (authoritative) vs tasks row."""
    rows = list(llm_rows or [])
    prompt = completion = llm_calls = failed = 0
    for r in rows:
        llm_calls += 1
        prompt += int(_field(r, "prompt_tokens", 0) or 0)
        completion += int(_field(r, "completion_tokens", 0) or 0)
        if not int(_field(r, "ok", 1) or 0):
            failed += 1
    llm_tokens = prompt + completion
    task_tokens = int(_field(task, "token_used", 0) or 0)
    if llm_tokens > 0 or llm_calls > 0:
        tokens = llm_tokens
        source = "llm_records"
        if llm_tokens == 0 and task_tokens > 0:
            # llm_records 全为 0 token（例如失败调用没拿到 usage）但任务有累计值时，
            # 不静默丢成本；显式标注来源回退，避免 KPI 显示 0。
            tokens = task_tokens
            source = "tasks.token_used(llm_records tokens=0)"
    else:
        tokens = task_tokens
        source = "tasks.token_used"
    return {
        "tokens": int(tokens), "tokens_source": source,
        "llm_tokens": int(llm_tokens), "prompt_tokens": int(prompt),
        "completion_tokens": int(completion), "llm_calls": int(llm_calls),
        "llm_failed": int(failed), "task_token_used": int(task_tokens),
    }


def parse_review_events(activity_rows: Iterable[Any] | None) -> dict[int, list[dict[str, Any]]]:
    """Map finding id -> chronological review events from activity rows.

    Only rows whose title matches ``复核发现 #<id>：<state>`` are accepted; each
    event keeps its ``activity_id`` and ``created_at`` so verification time is
    traceable to a concrete visible event.
    """
    out: dict[int, list[dict[str, Any]]] = {}
    for row in activity_rows or []:
        title = str(_field(row, "title", "") or "").strip()
        m = REVIEW_EVENT_RE.match(title)
        if not m:
            continue
        at = format_ts(_field(row, "created_at", ""))
        if not at:
            continue
        fid = int(m.group(1))
        out.setdefault(fid, []).append({
            "finding_id": fid,
            "state": m.group(2),
            "at": at,
            "activity_id": int(_field(row, "id", 0) or 0),
            "title": title,
        })
    for fid in out:
        out[fid].sort(key=lambda e: (parse_ts(e["at"]), e["activity_id"]))
    return out


def proof_times_by_finding(proof_rows: Iterable[Any] | None) -> dict[int, list[dict[str, Any]]]:
    """Map finding id -> ProofObject timestamps (sorted oldest -> newest)."""
    out: dict[int, list[dict[str, Any]]] = {}
    for p in proof_rows or []:
        try:
            fid = int(_field(p, "finding_id", 0) or 0)
        except (TypeError, ValueError):
            fid = 0
        at = format_ts(_field(p, "created_at", ""))
        if fid <= 0 or not at:
            continue
        out.setdefault(fid, []).append({
            "finding_id": fid,
            "at": at,
            "proof_id": str(_field(p, "proof_id", "") or ""),
            "proof_level": int(_field(p, "proof_level", 0) or 0),
            "verifier": str(_field(p, "verifier", "") or ""),
        })
    for fid in out:
        out[fid].sort(key=lambda e: (parse_ts(e["at"]), e["proof_id"]))
    return out


def _latest_backing_proof(plist: list[dict[str, Any]]) -> dict[str, Any] | None:
    if not plist:
        return None
    backing = [p for p in plist if p.get("proof_level", 0) >= 3]
    return backing[-1] if backing else plist[-1]


def resolve_verification_events(findings: Iterable[Any] | None,
                                activity_rows: Iterable[Any] | None,
                                proofs: Iterable[Any] | None) -> list[dict[str, Any]]:
    """Resolve a verification timestamp + provenance for each verified finding.

    Current verified = non-merged findings whose ``verify_state`` is in
    :data:`quality_metrics.VERIFIED_STATES`.  Findings that were once verified
    but are now not_reproduced/discarded are excluded (and any stale
    ``verified`` event for them is ignored).  Never uses ``created_at``.
    """
    events = parse_review_events(activity_rows)
    pmap = proof_times_by_finding(proofs)
    out: list[dict[str, Any]] = []
    for f in findings or []:
        state = str(_field(f, "verify_state", "") or "")
        if state not in VERIFIED_STATES:
            continue
        if str(_field(f, "status", "") or "").strip().lower() == "merged":
            continue
        try:
            fid = int(_field(f, "id", 0) or 0)
        except (TypeError, ValueError):
            fid = 0
        evs = events.get(fid, [])
        latest = evs[-1] if evs else None
        proof = _latest_backing_proof(pmap.get(fid, []))
        updated_at = format_ts(_field(f, "updated_at", ""))
        rec: dict[str, Any] = {
            "finding_id": fid,
            "title": str(_field(f, "title", "") or "")[:120],
            "verify_state": state,
            "proof_backed": bool(is_proof_backed(f)),
            "verified_at": "",
            "source": "none",
            "confidence": "none",
            "fallback": False,
            "note": "",
            "activity_at": latest["at"] if latest else "",
            "activity_state": latest["state"] if latest else "",
            "activity_id": latest["activity_id"] if latest else None,
            "review_event_state": latest["state"] if latest else "",
            "review_event_at": latest["at"] if latest else "",
            "proof_at": proof["at"] if proof else "",
            "proof_id": proof["proof_id"] if proof else "",
            "proof_level": proof["proof_level"] if proof else None,
            "proof_consistent": None,
            "updated_at": updated_at,
            "created_at": format_ts(_field(f, "created_at", "")),
        }
        if latest is not None and latest["state"] in _VERIFIED_EVENT_STATES:
            rec["verified_at"] = latest["at"]
            rec["source"] = "activity"
            rec["confidence"] = "high"
            if proof is not None:
                a = parse_ts(latest["at"])
                b = parse_ts(proof["at"])
                if a is not None and b is not None:
                    diff = abs((a - b).total_seconds())
                    consistent = diff <= PROOF_EVENT_TOLERANCE_S
                    rec["proof_consistent"] = consistent
                    if not consistent:
                        rec["confidence"] = "medium"
                        rec["note"] = (
                            f"activity 验证事件与 ProofObject created_at 相差 {diff:.0f}s，"
                            "以可见 activity 事件为准，置信度降为 medium")
            elif not rec["proof_backed"]:
                rec["note"] = "无 ProofObject 绑定；当前 finding 非 proof-backed，仅作 raw 对照"
        elif proof is not None:
            rec["verified_at"] = proof["at"]
            rec["source"] = "proof_object"
            rec["confidence"] = "medium"
            if latest is not None:
                rec["note"] = (
                    f"最新 activity 复核事件为 {latest['state']}（与当前 verify_state="
                    f"{state} 不一致），改用绑定 ProofObject created_at")
            else:
                rec["note"] = "无可见复核事件，使用绑定 ProofObject created_at"
        elif updated_at:
            rec["verified_at"] = updated_at
            rec["source"] = "finding.updated_at"
            rec["confidence"] = "low"
            rec["fallback"] = True
            rec["note"] = (
                "无复核事件且无绑定 ProofObject；退回 updated_at（可能晚于实际验证，"
                "是上界估计，可能高估 time-to-verified）")
        else:
            rec["note"] = "无复核事件、无 ProofObject、无 updated_at；不回退 created_at"
        out.append(rec)
    out.sort(key=lambda r: (
        parse_ts(r["verified_at"]) if r["verified_at"] else datetime.max.replace(tzinfo=timezone.utc),
        r["finding_id"],
    ))
    return out


def resolve_impact_events(findings: Iterable[Any] | None,
                          proofs: Iterable[Any] | None) -> list[dict[str, Any]]:
    """Resolve impact-proven timestamps (ProofObject preferred, updated_at fallback).

    There is no visible per-finding activity event for impact-proven state, so
    the fallback chain is ProofObject.created_at -> findings.updated_at (low
    confidence) -> none.  Never uses findings.created_at.
    """
    pmap = proof_times_by_finding(proofs)
    out: list[dict[str, Any]] = []
    for f in findings or []:
        state = str(_field(f, "impact_state", "") or "").lower()
        if state not in IMPACT_PROVEN_STATES:
            continue
        if str(_field(f, "status", "") or "").strip().lower() == "merged":
            continue
        try:
            fid = int(_field(f, "id", 0) or 0)
        except (TypeError, ValueError):
            fid = 0
        proof = _latest_backing_proof(pmap.get(fid, []))
        updated_at = format_ts(_field(f, "updated_at", ""))
        rec: dict[str, Any] = {
            "finding_id": fid,
            "title": str(_field(f, "title", "") or "")[:120],
            "impact_state": state,
            "proof_backed": bool(is_proof_backed(f)),
            "impact_at": "",
            "source": "none",
            "confidence": "none",
            "fallback": False,
            "proof_at": proof["at"] if proof else "",
            "proof_id": proof["proof_id"] if proof else "",
            "updated_at": updated_at,
        }
        if proof is not None:
            rec.update(impact_at=proof["at"], source="proof_object", confidence="medium")
        elif updated_at:
            rec.update(impact_at=updated_at, source="finding.updated_at",
                       confidence="low", fallback=True)
        out.append(rec)
    out.sort(key=lambda r: (
        parse_ts(r["impact_at"]) if r["impact_at"] else datetime.max.replace(tzinfo=timezone.utc),
        r["finding_id"],
    ))
    return out


# --------------------------------------------------------------------------- #
# Telemetry
# --------------------------------------------------------------------------- #
async def task_telemetry(store: Any, task: dict[str, Any]) -> dict[str, Any]:
    tid = str(task.get("id") or "")
    start_dt, start_at, start_source = task_start(task)
    created = str(task.get("created_at") or task.get("started_at") or "")
    task_tokens = int(task.get("token_used") or 0)
    out: dict[str, Any] = {
        "task_id": tid,
        "wall_s": None,
        "start_at": start_at,
        "start_source": start_source,
        "finished_at": str(task.get("finished_at") or ""),
        "end_at": "",
        "end_source": "none",
        "tokens": task_tokens,
        "task_token_used": task_tokens,
        "tokens_source": "tasks.token_used",
        "rounds": int(task.get("rounds") or 0),
        "tool_calls": 0, "tool_failed": 0, "tool_ms": 0,
        "llm_calls": 0, "llm_failed": 0, "llm_prompt_tokens": 0,
        "llm_completion_tokens": 0, "llm_latency_ms": 0,
        "tokens_per_verified": 0, "tokens_per_verified_raw": 0,
        "tokens_per_verified_basis": "proof_backed",
        "verified_per_million_tokens": 0.0,
        "verified_per_million_tokens_raw": 0.0,
        "tokens_per_impact": 0, "tokens_per_impact_raw": 0,
        "tokens_per_impact_basis": "proof_backed",
        "tokens_per_round": 0, "prompt_tokens_avg": 0,
        "prompt_tokens_median": 0, "prompt_tokens_p95": 0,
        "llm_latency_ms_avg": 0,
        "source_first_blocks": 0, "stale_credentials": 0,
        "first_finding_s": None, "first_finding_at": "",
        "first_verified_s": None, "time_to_verified_s": None,
        "first_verified_at": "", "first_verified_source": "none",
        "first_verified_confidence": "none", "first_verified_finding_id": None,
        "first_verified_basis": "none", "first_verified_raw_s": None,
        "verified_at": "", "verified_at_source": "none",
        "verified_at_confidence": "none", "verified_at_finding_id": None,
        "verified_at_basis": "none",
        "verified_raw": 0, "verified_proof": 0, "verified_proof_backed": 0,
        "impact_proven": 0, "impact_proven_with_proof": 0,
        "first_impact_s": None, "first_impact_at": "",
        "first_impact_source": "none", "first_impact_confidence": "none",
        "first_impact_finding_id": None, "first_impact_basis": "none",
        "verification_events": [], "impact_events": [],
        "intent_states": {},
        "top_tools": [], "by_role": [], "safety_events": 0,
        "safety_tool_events": 0, "guard_pre_blocks": 0,
        "safety_activity_events": 0, "safety_by_decision": {},
        "replay_uncertain": [],
    }
    # ---- tool runs ------------------------------------------------------ #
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
        rows = await store._fetchall(
            "SELECT decision,COUNT(*) n FROM tool_runs WHERE task_id=? GROUP BY decision", (tid,))
        by_decision = {str(x["decision"] or ""): int(x["n"] or 0) for x in rows or []}
        non_allow = {k: v for k, v in by_decision.items() if k and k != "allow"}
        out["safety_events"] = sum(non_allow.values())
        out["safety_by_decision"] = non_allow
        out["safety_tool_events"] = sum(
            v for k, v in by_decision.items() if k.startswith("safety:"))
        out["guard_pre_blocks"] = sum(
            v for k, v in by_decision.items() if k.startswith("pre_block:"))
    # ---- llm records ---------------------------------------------------- #
    llm_rows: list[Any] = []
    with contextlib.suppress(Exception):
        llm_rows = list(await store._fetchall(
            "SELECT ts,role,purpose,prompt_tokens,completion_tokens,latency_ms,ok "
            "FROM llm_records WHERE task_id=? ORDER BY id", (tid,)) or [])
        totals = token_totals(task, llm_rows)
        out.update({
            "tokens": totals["tokens"], "tokens_source": totals["tokens_source"],
            "task_token_used": totals["task_token_used"],
            "llm_calls": totals["llm_calls"], "llm_failed": totals["llm_failed"],
            "llm_prompt_tokens": totals["prompt_tokens"],
            "llm_completion_tokens": totals["completion_tokens"],
            "llm_latency_ms": int(sum(int(_field(x, "latency_ms", 0) or 0)
                                      for x in llm_rows)),
        })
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
    # ---- findings / verified & impact events ---------------------------- #
    findings: list[Any] = []
    activity_rows: list[Any] = []
    proofs: list[Any] = []
    with contextlib.suppress(Exception):
        findings = list(await store._fetchall(
            "SELECT id,title,COALESCE(evidence,'') evidence,COALESCE(root_cause,'') root_cause,"
            " COALESCE(verify_state,'') verify_state,COALESCE(impact_state,'') impact_state,"
            " COALESCE(proof_level,0) proof_level,COALESCE(evidence_quotes,'') evidence_quotes,"
            " COALESCE(severity,'') severity,COALESCE(status,'') status,"
            " COALESCE(verify_note,'') verify_note,"
            " COALESCE(root_cause_key,'') root_cause_key,"
            " COALESCE(traffic_refs,'[]') traffic_refs,"
            " COALESCE(created_at,'') created_at,COALESCE(updated_at,'') updated_at"
            " FROM findings WHERE task_id=? ORDER BY id", (tid,)) or [])
    with contextlib.suppress(Exception):
        activity_rows = list(await store._fetchall(
            "SELECT id,title,created_at FROM activity WHERE task_id=? AND title LIKE ?"
            " ORDER BY id", (tid, REVIEW_EVENT_LIKE)) or [])
    with contextlib.suppress(Exception):
        from qsight.core import proof_object as _po
        proofs = list(await _po.get_proof_chain(store, tid) or [])
    if findings:
        rows = [f for f in findings
                if str(_field(f, "status", "") or "").strip().lower() != "merged"]
        recs = resolve_verification_events(rows, activity_rows, proofs)
        out["verification_events"] = recs
        out["verified_raw"] = len(recs)
        out["verified_proof"] = sum(1 for r in recs if r.get("proof_backed"))
        out["verified_proof_backed"] = out["verified_proof"]
        proof_timed = [r for r in recs if r.get("proof_backed") and r.get("verified_at")]
        raw_timed = [r for r in recs if r.get("verified_at")]
        primary = proof_timed
        basis = "proof_backed"
        if not primary:
            primary = raw_timed
            basis = "raw_verified_only" if primary else "none"
        if primary:
            earliest = min(primary, key=lambda r: (parse_ts(r["verified_at"]), r["finding_id"]))
            first_s = _age_s(start_dt, earliest["verified_at"]) if start_dt else None
            out.update({
                "first_verified_s": first_s,
                "time_to_verified_s": first_s,
                "first_verified_at": earliest["verified_at"],
                "first_verified_source": earliest["source"],
                "first_verified_confidence": earliest["confidence"],
                "first_verified_finding_id": earliest["finding_id"],
                "first_verified_basis": basis,
                "verified_at": earliest["verified_at"],
                "verified_at_source": earliest["source"],
                "verified_at_confidence": earliest["confidence"],
                "verified_at_finding_id": earliest["finding_id"],
                "verified_at_basis": basis,
            })
        if raw_timed:
            raw_earliest = min(raw_timed, key=lambda r: (parse_ts(r["verified_at"]), r["finding_id"]))
            out["first_verified_raw_s"] = (
                _age_s(start_dt, raw_earliest["verified_at"]) if start_dt else None)
        # first finding (report time) — separate from verified time
        f_times = [(parse_ts(_field(f, "created_at", "")), f) for f in rows]
        f_times = [(dt, f) for dt, f in f_times if dt is not None]
        if f_times:
            first_dt, _ = min(f_times, key=lambda x: x[0])
            out["first_finding_at"] = first_dt.isoformat()
            out["first_finding_s"] = _age_s(start_dt, first_dt) if start_dt else None
        # impact-proven (no visible per-finding event; proof -> updated_at fallback)
        irecs = resolve_impact_events(rows, proofs)
        out["impact_events"] = irecs
        out["impact_proven"] = len(irecs)
        out["impact_proven_with_proof"] = sum(1 for r in irecs if r.get("proof_backed"))
        iproof = [r for r in irecs if r.get("proof_backed") and r.get("impact_at")]
        iraw = [r for r in irecs if r.get("impact_at")]
        iprimary = iproof
        ibasis = "proof_backed"
        if not iprimary:
            iprimary = iraw
            ibasis = "raw_impact_only" if iprimary else "none"
        if iprimary:
            iearliest = min(iprimary, key=lambda r: (parse_ts(r["impact_at"]), r["finding_id"]))
            out.update({
                "first_impact_s": (_age_s(start_dt, iearliest["impact_at"]) if start_dt else None),
                "first_impact_at": iearliest["impact_at"],
                "first_impact_source": iearliest["source"],
                "first_impact_confidence": iearliest["confidence"],
                "first_impact_finding_id": iearliest["finding_id"],
                "first_impact_basis": ibasis,
            })
    elif activity_rows:
        # findings query returned nothing (or failed); still expose parsed events.
        out["verification_events"] = []
    # ---- safety activity + end timestamp + source-first ---------------- #
    with contextlib.suppress(Exception):
        r = await store._fetchone(
            "SELECT COUNT(*) n FROM activity WHERE task_id=?"
            " AND (kind='safety' OR title LIKE '[安全围栏]%')", (tid,))
        out["safety_activity_events"] = int((r or {"n": 0})["n"] or 0)
    with contextlib.suppress(Exception):
        r = await store._fetchone(
            "SELECT COUNT(*) n, MAX(created_at) t FROM activity WHERE task_id=?", (tid,))
        out["source_first_blocks"] = 0
        act_max = str((r or {"t": ""})["t"] or "")
        if act_max:
            out["_activity_max"] = act_max
    with contextlib.suppress(Exception):
        r = await store._fetchone(
            "SELECT COUNT(*) n FROM activity WHERE task_id=? AND body LIKE '%Source-first%'", (tid,))
        out["source_first_blocks"] = int((r or {"n": 0})["n"] or 0)
    # end = finished_at (if terminal) else the latest observable event
    end_raw, end_source = "", "none"
    finished_at = format_ts(task.get("finished_at"))
    if finished_at:
        end_raw, end_source = finished_at, "tasks.finished_at"
    else:
        candidates: list[tuple[datetime, str, str]] = []
        if out.get("_activity_max"):
            dt = parse_ts(out["_activity_max"])
            if dt:
                candidates.append((dt, format_ts(dt), "activity.created_at"))
        llm_ts = [parse_ts(_field(x, "ts", "")) for x in llm_rows]
        llm_ts = [t for t in llm_ts if t is not None]
        if llm_ts:
            dt = max(llm_ts)
            candidates.append((dt, format_ts(dt), "llm_records.ts"))
        with contextlib.suppress(Exception):
            tr = await store._fetchone(
                "SELECT MAX(created_at) t FROM tool_runs WHERE task_id=?", (tid,))
            dt = parse_ts((tr or {"t": ""})["t"])
            if dt:
                candidates.append((dt, format_ts(dt), "tool_runs.created_at"))
        upd = parse_ts(task.get("updated_at"))
        if upd:
            candidates.append((upd, format_ts(upd), "tasks.updated_at"))
        if candidates:
            dt, end_raw, end_source = max(candidates, key=lambda x: x[0])
        elif start_dt:
            end_raw, end_source = format_ts(start_dt), "tasks.started_at"
    out.pop("_activity_max", None)
    out["end_at"] = end_raw
    out["end_source"] = end_source
    if start_dt is not None and end_raw:
        out["wall_s"] = _age_s(start_dt, end_raw)
    elif created and end_raw:
        # legacy fallback (no parseable start) — keep wall meaningful
        out["wall_s"] = _age_s(created, end_raw)
    # ---- token ratios --------------------------------------------------- #
    with contextlib.suppress(Exception):
        tokens = int(out.get("tokens") or 0)
        n_proof = int(out.get("verified_proof") or 0)
        n_raw = int(out.get("verified_raw") or 0)
        ni_proof = int(out.get("impact_proven_with_proof") or 0)
        ni_raw = int(out.get("impact_proven") or 0)
        out["tokens_per_verified"] = round(tokens / n_proof) if n_proof else 0
        out["tokens_per_verified_raw"] = round(tokens / n_raw) if n_raw else 0
        out["verified_per_million_tokens"] = (
            round(n_proof * 1_000_000 / tokens, 2) if tokens else 0.0)
        out["verified_per_million_tokens_raw"] = (
            round(n_raw * 1_000_000 / tokens, 2) if tokens else 0.0)
        out["tokens_per_impact"] = round(tokens / ni_proof) if ni_proof else 0
        out["tokens_per_impact_raw"] = round(tokens / ni_raw) if ni_raw else 0
        out["tokens_per_verified_basis"] = "proof_backed"
        out["tokens_per_impact_basis"] = "proof_backed"
    with contextlib.suppress(Exception):
        out["tokens_per_round"] = (
            round(out["tokens"] / out["rounds"]) if out["rounds"] else 0)
        prompts = [int(_field(x, "prompt_tokens", 0) or 0) for x in llm_rows]
        if prompts:
            out["prompt_tokens_avg"] = round(sum(prompts) / len(prompts))
            out["prompt_tokens_median"] = round(statistics.median(prompts), 1)
            p95 = percentile(prompts, 95)
            out["prompt_tokens_p95"] = int(p95) if p95 is not None else 0
            out["llm_latency_ms_avg"] = round(out["llm_latency_ms"] / max(1, out["llm_calls"]))
    with contextlib.suppress(Exception):
        from qsight.core import replay_policy
        out["replay_uncertain"] = await replay_policy.uncertain(store, tid)
    with contextlib.suppress(Exception):
        from qsight.core import auth_gate
        out["auth"] = await auth_gate.analyze(store, tid)
        out["stale_credentials"] = int((out["auth"] or {}).get("stale_credentials") or 0)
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
        from qsight.core.quality_metrics import task_quality

        out["quality"] = await task_quality(store, tid)
        q = out.get("quality") or {}
        if q:
            # Reconcile counts with quality_metrics (single source of truth for
            # verified / proof-backed / impact counts), then keep ratios aligned.
            n_proof = int(q.get("proof_verified") or 0)
            n_raw = int(q.get("verified") or 0)
            ni_proof = int(q.get("impact_proven_with_proof") or 0)
            ni_raw = int(q.get("impact_proven") or 0)
            out["verified_proof"] = n_proof
            out["verified_proof_backed"] = n_proof
            out["verified_raw"] = n_raw
            out["impact_proven_with_proof"] = ni_proof
            out["impact_proven"] = ni_raw
            tokens = int(out.get("tokens") or 0)
            out["tokens_per_verified"] = round(tokens / n_proof) if n_proof else 0
            out["tokens_per_verified_raw"] = round(tokens / n_raw) if n_raw else 0
            out["verified_per_million_tokens"] = (
                round(n_proof * 1_000_000 / tokens, 2) if tokens else 0.0)
            out["verified_per_million_tokens_raw"] = (
                round(n_raw * 1_000_000 / tokens, 2) if tokens else 0.0)
            out["tokens_per_impact"] = round(tokens / ni_proof) if ni_proof else 0
            out["tokens_per_impact_raw"] = round(tokens / ni_raw) if ni_raw else 0
            if not out.get("first_verified_basis"):
                out["first_verified_basis"] = "none"
    return out


__all__ = [
    "PROOF_EVENT_TOLERANCE_S", "REVIEW_EVENT_LIKE", "REVIEW_EVENT_RE",
    "format_ts", "parse_review_events", "parse_ts", "percentile",
    "proof_times_by_finding", "resolve_impact_events", "resolve_verification_events",
    "task_start", "task_telemetry", "token_totals",
]
