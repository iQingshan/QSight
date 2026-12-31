"""Auditable per-run scorecard for QSight tasks + delete-time snapshots.

The scorecard is the single aggregation layer for "what did this run cost and
what did it prove":

* tokens / calls / rounds / wall (token-per-wall, token-per-round)
* verified (proof-backed primary + raw comparison), impact-proven, proof
  coverage, tokens-per-verified, verified-per-1M-tokens
* time-to-verified from visible review events / ProofObjects (never from
  ``findings.created_at``; see :mod:`qsight.core.telemetry` for the rule)
* ``finish_intent`` return rate (tool-level rejects + role-handoff rejects)
* worker LLM concurrency (interval = ``ts - latency_ms`` -> ``ts``) and worker
  prompt-token avg / median / P95
* token cost by role / purpose (token-based; QSight has no price table)
* merged/duplicate finding rate and safety/guard counters

CLI::

    python -m qsight.core.run_scorecard --db data/qsight.db --task t_xxx
    python -m qsight.core.run_scorecard --snapshot data/bench/runs/t_xxx.json

The CLI opens SQLite read-only (``mode=ro``) and never mutates run data.
``archive_task_snapshot`` writes a self-contained JSON snapshot before
``Manager.delete``; the snapshot embeds the compact llm/tool rows, findings,
activity, proofs and computed quality/telemetry/scorecard so KPIs can be
recomputed offline after the task rows are gone.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import sqlite3
import statistics
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping

from qsight.core.quality_metrics import (
    summarize_quality,
    task_quality,
    task_quality_sync,
)
from qsight.core.telemetry import (
    format_ts,
    parse_ts,
    percentile,
    resolve_impact_events,
    resolve_verification_events,
    task_start,
    task_telemetry,
    token_totals,
)

SCORECARD_SCHEMA = "qsight.run_scorecard/1.0"
SNAPSHOT_SCHEMA = "qsight.run_snapshot/1.0"
REPORT_SCHEMA = "qsight.run_scorecard.report/1.0"

#: Roles counted as "worker" for worker concurrency / prompt-token stats.
WORKER_ROLES: frozenset[str] = frozenset({"worker"})
#: Activity title prefix of role-handoff rejection (core/role_handoff.py).
HANDOFF_REJECT_PREFIX = "角色交接被拒"

DEFINITIONS: dict[str, str] = {
    "tokens": (
        "优先 llm_records 的 prompt_tokens+completion_tokens 之和；无 llm 记录时退回 "
        "tasks.token_used，并带 tokens_source。"),
    "verified": (
        "主口径 verified=proof-backed verified（非 merged、verify_state 为 verified/"
        "impact-proven、proof_level>=3 且 evidence_quotes 非空）；raw verify_state 计数见 "
        "verified_raw。"),
    "tokens_per_verified": (
        "tokens / verified_proof_backed；raw 对照见 tokens_per_verified_raw。"),
    "verified_per_million_tokens": (
        "verified_proof_backed * 1e6 / tokens；raw 对照见 verified_per_million_tokens_raw。"),
    "time_to_verified_s": (
        "任务 start（started_at 优先，否则 created_at）到最早的 proof-backed verified 验证"
        "时间的秒数；验证时间优先取 activity 中最新一条 `复核发现 #<id>：verified` 事件，"
        "其次取绑定 ProofObject.created_at，最后才退回 findings.updated_at（低置信、可能高估）；"
        "绝不使用 findings.created_at。无可用时间则为 null，不伪造。"),
    "finish_intent_return_rate": (
        "(tool_runs 中 tool='finish_intent' 且 ok=0 的次数 + activity 中标题以 "
        "`角色交接被拒` 开头的次数) / (tool_runs 中 tool='finish_intent' 的总次数)。"
        "角色交接被拒发生在 finish_intent 已返回 ok=1 之后，二者不重复计数。"),
    "worker_concurrency_avg": (
        "role='worker' 的 llm_records 区间 [ts-latency_ms, ts] 在任务墙钟窗口内的并集时长 "
        "/ 窗口秒数；峰值=同一时刻重叠区间数最大值（端点相接不算重叠）。latency_ms<=0 的调用"
        "不计入并发（另给 worker_zero_latency_calls）。同时给出按 worker LLM 活跃跨度"
        "（最早开始 -> 最晚结束）计算的平均并发 `worker_concurrency_avg_over_llm_span`。"),
    "worker_concurrency_peak": "role='worker' LLM 调用区间在任务墙钟窗口内的最大重叠数。",
    "worker_prompt_tokens_median": "role='worker' 的 prompt_tokens 中位数。",
    "worker_prompt_tokens_p95": "role='worker' 的 prompt_tokens 最近秩 P95（ceil(0.95*n)-1）。",
    "by_role/by_purpose": (
        "按 role / purpose 聚合 token 成本（无单价表，成本以 token 计）、调用数、token 占比、"
        "平均 prompt、平均/总延迟。"),
    "merged_rate": (
        "status='merged' 的 finding 数 / 该任务全部 finding 数（含 merged）；"
        "duplicate_merge_events 为 activity 中同根因合并事件数；duplicate_rate 为 merged_rate "
        "的别名。"),
    "safety_events": (
        "tool_runs.decision<>'allow' 总数（与 telemetry.safety_events 一致）；"
        "safety_tool_events=decision 以 safety: 开头，guard_pre_blocks=decision 以 pre_block: "
        "开头；safety_activity_events=activity kind='safety' 或标题以 [安全围栏] 开头；"
        "safety_audit_events=audit 中 action 以 safety. 开头的任务相关记录。"),
}


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def _g(obj: Any, key: str, default: Any = None) -> Any:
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


def _d(obj: Any) -> dict[str, Any]:
    if isinstance(obj, Mapping):
        return dict(obj)
    to_dict = getattr(obj, "to_dict", None)
    if callable(to_dict):
        try:
            converted = to_dict()
            if isinstance(converted, Mapping):
                return dict(converted)
        except Exception:
            pass
    try:
        return dict(obj)
    except Exception:
        return {}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _num(value: Any, digits: int = 1) -> float:
    return round(float(value or 0.0), digits)


def _pct_value(values: list[float], q: float) -> int | float:
    p = percentile(values, q)
    if p is None:
        return 0
    return int(p) if float(p).is_integer() else round(p, 1)


def _int(obj: Any, key: str, default: int = 0) -> int:
    try:
        return int(_g(obj, key, default) or 0)
    except (TypeError, ValueError):
        return int(default)


def _compact_llm(row: Any) -> dict[str, Any]:
    return {
        "id": _g(row, "id", 0),
        "ts": str(_g(row, "ts", "") or ""),
        "role": str(_g(row, "role", "") or ""),
        "role_detail": str(_g(row, "role_detail", "") or ""),
        "purpose": str(_g(row, "purpose", "") or ""),
        "provider": str(_g(row, "provider", "") or ""),
        "model": str(_g(row, "model", "") or ""),
        "prompt_tokens": _int(row, "prompt_tokens"),
        "completion_tokens": _int(row, "completion_tokens"),
        "latency_ms": _int(row, "latency_ms"),
        "ok": _int(row, "ok", 1),
    }


def _compact_tool(row: Any) -> dict[str, Any]:
    return {
        "id": _g(row, "id", 0),
        "intent_id": _int(row, "intent_id"),
        "tool": str(_g(row, "tool", "") or ""),
        "ok": _int(row, "ok", 1),
        "ms": _int(row, "ms"),
        "decision": str(_g(row, "decision", "allow") or "allow"),
        "error": str(_g(row, "error", "") or ""),
        "created_at": str(_g(row, "created_at", "") or ""),
    }


# --------------------------------------------------------------------------- #
# Time window + concurrency
# --------------------------------------------------------------------------- #
def _task_window(task: Mapping[str, Any], activity: Iterable[Any],
                 llm_records: Iterable[Any], tool_runs: Iterable[Any]) -> dict[str, Any]:
    start_dt, start_at, start_source = task_start(task)
    finished = parse_ts(_g(task, "finished_at", ""))
    if finished is not None:
        end_dt, end_source = finished, "tasks.finished_at"
    else:
        cands: list[tuple[datetime, str]] = []
        for a in activity or []:
            dt = parse_ts(_g(a, "created_at", ""))
            if dt is not None:
                cands.append((dt, "activity.created_at"))
        for r in llm_records or []:
            dt = parse_ts(_g(r, "ts", ""))
            if dt is not None:
                cands.append((dt, "llm_records.ts"))
        for r in tool_runs or []:
            dt = parse_ts(_g(r, "created_at", ""))
            if dt is not None:
                cands.append((dt, "tool_runs.created_at"))
        upd = parse_ts(_g(task, "updated_at", ""))
        if upd is not None:
            cands.append((upd, "tasks.updated_at"))
        if cands:
            end_dt, end_source = max(cands, key=lambda x: x[0])
        elif start_dt is not None:
            end_dt, end_source = start_dt, "tasks.started_at"
        else:
            end_dt, end_source = None, "none"
    wall_s: float | None = None
    if start_dt is not None and end_dt is not None:
        wall_s = round(max(0.0, (end_dt - start_dt).total_seconds()), 1)
    return {
        "start_dt": start_dt, "start_at": start_at, "start_source": start_source,
        "end_dt": end_dt,
        "end_at": end_dt.isoformat() if end_dt is not None else "",
        "end_source": end_source,
        "wall_s": wall_s,
    }


def _concurrency(rows: Iterable[Any], window: tuple[datetime, datetime] | None,
                 *, window_source: str) -> dict[str, Any]:
    """Concurrency of LLM call intervals ``[ts - latency_ms, ts]``.

    Only positive-latency calls form intervals; zero-latency calls are counted
    separately (they carry no measurable duration).  Intervals are clipped to
    the task wall window when given; otherwise the observed LLM span is used.
    """
    zero = invalid = 0
    parsed: list[tuple[datetime, datetime]] = []
    for r in rows or []:
        end = parse_ts(_g(r, "ts", ""))
        if end is None:
            invalid += 1
            continue
        latency = max(0, _int(r, "latency_ms"))
        if latency <= 0:
            zero += 1
            continue
        parsed.append((end - timedelta(milliseconds=latency), end))
    win = window
    src = window_source
    if win is None and parsed:
        win = (min(s for s, _ in parsed), max(e for _, e in parsed))
        src = "llm_span"
    intervals: list[tuple[datetime, datetime]] = []
    excluded = 0
    for s, e in parsed:
        if win is not None:
            cs, ce = max(s, win[0]), min(e, win[1])
            if ce <= cs:
                excluded += 1
                continue
            intervals.append((cs, ce))
        else:
            intervals.append((s, e))
    busy = sum((e - s).total_seconds() for s, e in intervals)
    full_busy = sum((e - s).total_seconds() for s, e in parsed)
    llm_span_s = ((max(e for _, e in parsed) - min(s for s, _ in parsed)).total_seconds()
                  if parsed else 0.0)
    events: list[tuple[datetime, int]] = []
    for s, e in intervals:
        events.append((s, 1))
        events.append((e, -1))
    # At equal timestamps process endings before starts: touching intervals do
    # not count as overlap.
    events.sort(key=lambda x: (x[0], x[1]))
    cur = peak = 0
    for _, delta in events:
        cur = max(0, cur + delta)
        peak = max(peak, cur)
    win_s = (win[1] - win[0]).total_seconds() if win is not None else 0.0
    avg = round(busy / win_s, 3) if win_s > 0 else 0.0
    avg_span = round(full_busy / llm_span_s, 3) if llm_span_s > 0 else 0.0
    return {
        "avg": avg,
        "peak": int(peak),
        "busy_s": round(busy, 1),
        "busy_unclipped_s": round(full_busy, 1),
        "llm_span_s": round(llm_span_s, 1),
        "avg_over_llm_span": avg_span,
        "window_s": round(win_s, 1) if win_s > 0 else 0.0,
        "window_source": src if win is not None else "none",
        "intervals": len(intervals),
        "excluded_intervals": excluded,
        "zero_latency_calls": zero,
        "invalid_ts_calls": invalid,
    }


# --------------------------------------------------------------------------- #
# Cost aggregation
# --------------------------------------------------------------------------- #
def _cost_rows(rows: Iterable[Any], key: str) -> list[dict[str, Any]]:
    groups: dict[str, dict[str, Any]] = {}
    for r in rows or []:
        name = str(_g(r, key, "") or "")
        g = groups.setdefault(name, {
            "calls": 0, "failed": 0, "prompt_tokens": 0, "completion_tokens": 0,
            "tokens": 0, "latency_ms": 0,
        })
        g["calls"] += 1
        if not _int(r, "ok", 1):
            g["failed"] += 1
        prompt = _int(r, "prompt_tokens")
        completion = _int(r, "completion_tokens")
        g["prompt_tokens"] += prompt
        g["completion_tokens"] += completion
        g["tokens"] += prompt + completion
        g["latency_ms"] += _int(r, "latency_ms")
    total = sum(g["tokens"] for g in groups.values()) or 0
    out: list[dict[str, Any]] = []
    for name, g in groups.items():
        calls = g["calls"] or 1
        out.append({
            key: name,
            "calls": g["calls"],
            "failed": g["failed"],
            "prompt_tokens": g["prompt_tokens"],
            "completion_tokens": g["completion_tokens"],
            "tokens": g["tokens"],
            "token_share": round(g["tokens"] / total, 4) if total else 0.0,
            "avg_prompt_tokens": round(g["prompt_tokens"] / calls, 1),
            "avg_completion_tokens": round(g["completion_tokens"] / calls, 1),
            "latency_ms": g["latency_ms"],
            "avg_latency_ms": round(g["latency_ms"] / calls, 1),
        })
    out.sort(key=lambda x: (-int(x["tokens"]), str(x[key])))
    return out


# --------------------------------------------------------------------------- #
# Pure scorecard builder (from already-fetched rows)
# --------------------------------------------------------------------------- #
def build_scorecard(
    *,
    task: Mapping[str, Any] | Any,
    findings: Iterable[Any] | None = None,
    activity: Iterable[Any] | None = None,
    llm_records: Iterable[Any] | None = None,
    tool_runs: Iterable[Any] | None = None,
    proofs: Iterable[Any] | None = None,
    quality: Mapping[str, Any] | None = None,
    credentials: Iterable[Any] | None = None,
    corrections: Iterable[Any] | None = None,
    audit_rows: Iterable[Any] | None = None,
    exchange_count: int | None = None,
    generated_at: str | None = None,
) -> dict[str, Any]:
    """Compute a scorecard from pre-fetched rows (pure, no DB access)."""
    task_d = _d(task)
    findings_l = [_d(r) for r in (findings or [])]
    activity_l = [_d(r) for r in (activity or [])]
    llm_l = [_compact_llm(r) for r in (llm_records or [])]
    tool_l = [_compact_tool(r) for r in (tool_runs or [])]
    proofs_l = [_d(p) for p in (proofs or [])]
    audit_l = [_d(r) for r in (audit_rows or [])]
    tid = str(_g(task_d, "id", "") or "")
    win = _task_window(task_d, activity_l, llm_l, tool_l)
    start_dt = win["start_dt"]
    wall_s = win["wall_s"]
    totals = token_totals(task_d, llm_l)
    tokens = int(totals["tokens"])
    llm_calls = int(totals["llm_calls"])

    if quality is None:
        quality = summarize_quality(
            findings=findings_l, credentials=list(credentials or []),
            corrections=list(corrections or []), proofs=proofs_l,
            tokens=tokens if tokens else int(totals["llm_tokens"]),
            llm_calls=llm_calls)
    q = dict(quality or {})
    verified_raw = int(q.get("verified") or 0)
    verified_proof = int(q.get("proof_verified") or 0)
    impact_proven = int(q.get("impact_proven") or 0)
    impact_proof = int(q.get("impact_proven_with_proof") or 0)

    tokens_per_verified = round(tokens / verified_proof) if verified_proof else 0
    tokens_per_verified_raw = round(tokens / verified_raw) if verified_raw else 0
    verified_per_million = round(verified_proof * 1_000_000 / tokens, 2) if tokens else 0.0
    verified_per_million_raw = round(verified_raw * 1_000_000 / tokens, 2) if tokens else 0.0
    tokens_per_impact = round(tokens / impact_proof) if impact_proof else 0
    tokens_per_impact_raw = round(tokens / impact_proven) if impact_proven else 0
    rounds = _int(task_d, "rounds")
    tokens_per_round = round(tokens / rounds) if rounds else 0
    tokens_per_wall = round(tokens / wall_s, 1) if wall_s else 0.0
    tokens_per_call = round(tokens / llm_calls, 1) if llm_calls else 0.0

    # ---- time-to-verified (event / ProofObject; never created_at) -------- #
    recs = resolve_verification_events(findings_l, activity_l, proofs_l)
    proof_timed = [r for r in recs if r.get("proof_backed") and r.get("verified_at")]
    raw_timed = [r for r in recs if r.get("verified_at")]
    primary = proof_timed
    basis = "proof_backed"
    if not primary:
        primary = raw_timed
        basis = "raw_verified_only" if primary else "none"
    earliest = (min(primary, key=lambda r: (parse_ts(r["verified_at"]), r["finding_id"]))
                if primary else None)
    time_to_verified_s: float | None = None
    verified_at = verified_at_source = verified_at_confidence = ""
    verified_at_finding_id: int | None = None
    if earliest is not None:
        verified_at = earliest["verified_at"]
        verified_at_source = earliest["source"]
        verified_at_confidence = earliest["confidence"]
        verified_at_finding_id = earliest["finding_id"]
        if start_dt is not None:
            dt = parse_ts(verified_at)
            if dt is not None:
                time_to_verified_s = round(max(0.0, (dt - start_dt).total_seconds()), 1)
    from_created_s: float | None = None
    created_dt = parse_ts(_g(task_d, "created_at", ""))
    if earliest is not None and created_dt is not None:
        dt = parse_ts(earliest["verified_at"])
        if dt is not None:
            from_created_s = round(max(0.0, (dt - created_dt).total_seconds()), 1)
    raw_earliest = (min(raw_timed, key=lambda r: (parse_ts(r["verified_at"]), r["finding_id"]))
                    if raw_timed else None)
    first_verified_raw_s: float | None = None
    if raw_earliest is not None and start_dt is not None:
        dt = parse_ts(raw_earliest["verified_at"])
        if dt is not None:
            first_verified_raw_s = round(max(0.0, (dt - start_dt).total_seconds()), 1)
    no_time = [r for r in recs if not r.get("verified_at")]
    fallback_updated = [r for r in recs if r.get("source") == "finding.updated_at"]

    # impact-proven time (ProofObject -> updated_at fallback) for reference
    irecs = resolve_impact_events(findings_l, proofs_l)
    iproof = [r for r in irecs if r.get("proof_backed") and r.get("impact_at")]
    iraw = [r for r in irecs if r.get("impact_at")]
    iprimary = iproof or iraw
    ibasis = "proof_backed" if iproof else ("raw_impact_only" if iraw else "none")
    first_impact_s: float | None = None
    first_impact_at = first_impact_source = first_impact_confidence = ""
    first_impact_finding_id: int | None = None
    if iprimary and start_dt is not None:
        ie = min(iprimary, key=lambda r: (parse_ts(r["impact_at"]), r["finding_id"]))
        first_impact_at = ie["impact_at"]
        first_impact_source = ie["source"]
        first_impact_confidence = ie["confidence"]
        first_impact_finding_id = ie["finding_id"]
        dt = parse_ts(ie["impact_at"])
        if dt is not None:
            first_impact_s = round(max(0.0, (dt - start_dt).total_seconds()), 1)

    # first finding report time (separate from verification time)
    non_merged = [f for f in findings_l
                  if str(_g(f, "status", "") or "").strip().lower() != "merged"]
    f_times = [(parse_ts(_g(f, "created_at", "")), f) for f in non_merged]
    f_times = [(dt, f) for dt, f in f_times if dt is not None]
    first_finding_at = ""
    first_finding_s: float | None = None
    if f_times:
        fdt, _ = min(f_times, key=lambda x: x[0])
        first_finding_at = fdt.isoformat()
        if start_dt is not None:
            first_finding_s = round(max(0.0, (fdt - start_dt).total_seconds()), 1)

    # ---- finish_intent return rate -------------------------------------- #
    fi_rows = [r for r in tool_l if str(r.get("tool") or "") == "finish_intent"]
    fi_attempts = len(fi_rows)
    fi_ok = sum(1 for r in fi_rows if int(r.get("ok") or 0))
    fi_tool_rejected = fi_attempts - fi_ok
    fi_err: dict[str, int] = {}
    for r in fi_rows:
        if not int(r.get("ok") or 0):
            key = str(r.get("error") or "").strip() or "(no error)"
            fi_err[key] = fi_err.get(key, 0) + 1
    role_handoff_rejected = sum(
        1 for a in activity_l
        if str(_g(a, "title", "") or "").strip().startswith(HANDOFF_REJECT_PREFIX))
    fi_returned = fi_tool_rejected + role_handoff_rejected
    fi_rate = round(fi_returned / fi_attempts, 4) if fi_attempts else 0.0

    # ---- worker concurrency + prompt stats ------------------------------- #
    worker_l = [r for r in llm_l if str(r.get("role") or "").strip().lower() in WORKER_ROLES]
    con_window = (win["start_dt"], win["end_dt"]) if (
        win["start_dt"] is not None and win["end_dt"] is not None and wall_s) else None
    wconc = _concurrency(worker_l, con_window,
                         window_source="task_wall" if con_window else "none")
    aconc = _concurrency(llm_l, con_window,
                         window_source="task_wall" if con_window else "none")
    w_prompts = [int(r.get("prompt_tokens") or 0) for r in worker_l]
    w_completions = [int(r.get("completion_tokens") or 0) for r in worker_l]
    w_latency = [int(r.get("latency_ms") or 0) for r in worker_l]
    worker_prompt_avg = round(sum(w_prompts) / len(w_prompts), 1) if w_prompts else 0.0
    worker_prompt_median = round(statistics.median(w_prompts), 1) if w_prompts else 0.0
    worker_prompt_p95 = _pct_value(w_prompts, 95) if w_prompts else 0
    worker_prompt_total = sum(w_prompts)
    worker_prompt_max = max(w_prompts) if w_prompts else 0

    # ---- role / purpose cost -------------------------------------------- #
    by_role = _cost_rows(llm_l, "role")
    # role_detail 是 worker 的真实子角色（verifier/chain_owner/…）；旧记录为空时
    # 回落到 role，保证历史数据也可分组。
    by_role_detail = _cost_rows(
        [{**r, "role_detail": str(r.get("role_detail") or r.get("role") or "")}
         for r in llm_l],
        "role_detail",
    )
    by_purpose = _cost_rows(llm_l, "purpose")

    # ---- merged / duplicate --------------------------------------------- #
    total_all = len(findings_l)
    merged_n = sum(1 for f in findings_l
                   if str(_g(f, "status", "") or "").strip().lower() == "merged")
    merged_rate = round(merged_n / total_all, 4) if total_all else 0.0
    duplicate_merge_events = 0
    duplicate_skip_events = 0
    for a in activity_l:
        title = str(_g(a, "title", "") or "")
        if "合并" in title and ("同根因" in title or "duplicate" in title.lower()):
            duplicate_merge_events += 1
        if title.startswith("跳过重复侦察"):
            duplicate_skip_events += 1

    # ---- safety / guard -------------------------------------------------- #
    by_decision: dict[str, int] = {}
    for r in tool_l:
        dec = str(r.get("decision") or "allow")
        by_decision[dec] = by_decision.get(dec, 0) + 1
    non_allow = {k: v for k, v in by_decision.items() if k and k != "allow"}
    safety_events_total = sum(non_allow.values())
    safety_tool_events = sum(v for k, v in by_decision.items() if k.startswith("safety:"))
    guard_pre_blocks = sum(v for k, v in by_decision.items() if k.startswith("pre_block:"))
    safety_activity_events = sum(
        1 for a in activity_l
        if str(_g(a, "kind", "") or "") == "safety"
        or str(_g(a, "title", "") or "").startswith("[安全围栏]"))
    safety_audit_events: int | None = (
        sum(1 for a in audit_l if str(_g(a, "action", "") or "").startswith("safety."))
        if audit_rows is not None else None)

    # ---- tool aggregates ------------------------------------------------- #
    tool_ok = sum(1 for r in tool_l if int(r.get("ok") or 0))
    tool_failed = len(tool_l) - tool_ok
    tool_ms = sum(int(r.get("ms") or 0) for r in tool_l)
    tool_groups: dict[str, dict[str, Any]] = {}
    for r in tool_l:
        name = str(r.get("tool") or "")
        g = tool_groups.setdefault(name, {
            "calls": 0, "ok": 0, "failed": 0, "ms": 0, "max_ms": 0,
        })
        g["calls"] += 1
        g["ms"] += int(r.get("ms") or 0)
        g["max_ms"] = max(g["max_ms"], int(r.get("ms") or 0))
        if int(r.get("ok") or 0):
            g["ok"] += 1
        else:
            g["failed"] += 1
    tools_by_tool = [
        {"tool": name, **g, "avg_ms": round(g["ms"] / max(1, g["calls"]), 1)}
        for name, g in tool_groups.items()
    ]
    tools_by_tool.sort(key=lambda x: (-int(x["calls"]), str(x["tool"])))

    llm_latency_ms = sum(int(r.get("latency_ms") or 0) for r in llm_l)
    llm_span_latency_s = round(llm_latency_ms / 1000.0, 1)

    warnings: list[str] = []
    if recs and not proof_timed:
        warnings.append(
            f"verified={len(recs)} 但无 proof-backed 可用时间；time_to_verified 使用 raw "
            f"verified 事件（basis={basis}）。")
    if fallback_updated:
        warnings.append(
            f"{len(fallback_updated)} 条 verified finding 无复核事件/ProofObject，"
            "time_to_verified 退回 updated_at（低置信，可能高估）。")
    if no_time:
        warnings.append(
            f"{len(no_time)} 条 verified finding 无任何可用验证时间；未用 created_at 伪造。")
    if not worker_l:
        warnings.append("无 role='worker' 的 llm_records：worker 并发/prompt 统计为 0。")
    if fi_attempts == 0 and role_handoff_rejected:
        warnings.append(
            f"finish_intent attempts=0 但角色交接被拒={role_handoff_rejected}；退回率无法定分母，记 0。")
    if fi_attempts and fi_returned > fi_attempts:
        warnings.append(
            f"finish_intent 退回次数({fi_returned})大于调用次数({fi_attempts})：可能有角色交接"
            "被拒并未对应 finish_intent tool_run；退回率可能 >100%，请结合原始计数解读。")
    if non_allow and (safety_tool_events + guard_pre_blocks) != safety_events_total:
        warnings.append(
            "存在未知非 allow decision 前缀：safety_tool_events+guard_pre_blocks != safety_events。")

    return {
        "schema": SCORECARD_SCHEMA,
        "generated_at": generated_at or _utc_now(),
        "task_id": tid,
        "title": str(_g(task_d, "title", "") or ""),
        "status": str(_g(task_d, "status", "") or ""),
        "mode": str(_g(task_d, "mode", "") or ""),
        "terminal_reason": str(_g(task_d, "terminal_reason", "") or ""),
        "start_at": win["start_at"],
        "start_source": win["start_source"],
        "end_at": win["end_at"],
        "end_source": win["end_source"],
        "finished_at": format_ts(_g(task_d, "finished_at", "")),
        "wall_s": wall_s,
        "rounds": rounds,
        # ---- tokens / calls ---------------------------------------------
        "tokens": tokens,
        "tokens_source": totals["tokens_source"],
        "task_token_used": int(totals["task_token_used"]),
        "llm_tokens": int(totals["llm_tokens"]),
        "prompt_tokens": int(totals["prompt_tokens"]),
        "completion_tokens": int(totals["completion_tokens"]),
        "calls": llm_calls,
        "llm_calls": llm_calls,
        "llm_failed": int(totals["llm_failed"]),
        "llm_ok": llm_calls - int(totals["llm_failed"]),
        "llm_latency_ms": llm_latency_ms,
        "llm_latency_s": llm_span_latency_s,
        "llm_avg_latency_ms": round(llm_latency_ms / llm_calls, 1) if llm_calls else 0.0,
        "tool_calls": len(tool_l),
        "tool_ok": tool_ok,
        "tool_failed": tool_failed,
        "tool_ms": tool_ms,
        "tool_avg_ms": round(tool_ms / len(tool_l), 1) if tool_l else 0.0,
        "tool_by_tool": tools_by_tool,
        # ---- verified / impact ------------------------------------------
        "verified": verified_proof,
        "verified_proof_backed": verified_proof,
        "proof_verified": verified_proof,
        "verified_raw": verified_raw,
        "proof_coverage": q.get("proof_coverage", 0.0),
        "impact_proven": impact_proven,
        "impact_proven_with_proof": impact_proof,
        "impact_proven_rate": q.get("impact_proven_rate", 0.0),
        "proof_objects": q.get("proof_objects", 0),
        "chain_proof_coverage": q.get("chain_proof_coverage", 0.0),
        "high_critical_verified_proof": q.get("high_critical_verified_proof", 0),
        "unverified_high_critical": q.get("unverified_high_critical", 0),
        "verified_takeover_without_valid_admin_session": q.get(
            "verified_takeover_without_valid_admin_session", 0),
        "verified_claim_downgrades": q.get("verified_claim_downgrades", 0),
        "tokens_per_verified_basis": "proof_backed",
        "tokens_per_verified": tokens_per_verified,
        "tokens_per_verified_raw": tokens_per_verified_raw,
        "tokens_per_proof_verified": tokens_per_verified,
        "tokens_per_impact": tokens_per_impact,
        "tokens_per_impact_raw": tokens_per_impact_raw,
        "tokens_per_round": tokens_per_round,
        "tokens_per_call": tokens_per_call,
        "tokens_per_wall_second": tokens_per_wall,
        "verified_per_million_tokens": verified_per_million,
        "verified_per_million_tokens_raw": verified_per_million_raw,
        # ---- time-to-verified -------------------------------------------
        "time_to_verified_s": time_to_verified_s,
        "time_to_verified_from_created_s": from_created_s,
        "verified_at": verified_at,
        "verified_at_source": verified_at_source or "none",
        "verified_at_confidence": verified_at_confidence or "none",
        "verified_at_finding_id": verified_at_finding_id,
        "verified_at_basis": basis,
        "first_verified_s": time_to_verified_s,
        "first_verified_raw_s": first_verified_raw_s,
        "first_finding_s": first_finding_s,
        "first_finding_at": first_finding_at,
        "first_impact_s": first_impact_s,
        "first_impact_at": first_impact_at,
        "first_impact_source": first_impact_source or "none",
        "first_impact_confidence": first_impact_confidence or "none",
        "first_impact_finding_id": first_impact_finding_id,
        "first_impact_basis": ibasis,
        "verification_events": recs,
        "impact_events": irecs,
        "verified_without_timestamp": len(no_time),
        # ---- finish_intent ----------------------------------------------
        "finish_intent_attempts": fi_attempts,
        "finish_intent_ok": fi_ok,
        "finish_intent_tool_rejected": fi_tool_rejected,
        "finish_intent_role_handoff_rejected": role_handoff_rejected,
        "finish_intent_returned": fi_returned,
        "finish_intent_return_rate": fi_rate,
        "finish_intent_return_rate_pct": round(fi_rate * 100, 2),
        "finish_intent_tool_error_breakdown": fi_err,
        "finish_intent_basis": (
            "tool_runs.tool='finish_intent' ok=0 + activity title prefix '角色交接被拒' / "
            "tool_runs.tool='finish_intent' attempts"),
        # ---- concurrency / prompt ---------------------------------------
        "worker_roles": sorted(WORKER_ROLES),
        "worker_llm_calls": len(worker_l),
        "worker_concurrency_avg": wconc["avg"],
        "worker_concurrency_peak": wconc["peak"],
        "worker_busy_s": wconc["busy_s"],
        "worker_concurrency_avg_over_llm_span": wconc["avg_over_llm_span"],
        "worker_concurrency_llm_span_s": wconc["llm_span_s"],
        "worker_concurrency_window_s": wconc["window_s"],
        "worker_concurrency_window_source": wconc["window_source"],
        "worker_concurrency_intervals": wconc["intervals"],
        "worker_concurrency_excluded_intervals": wconc["excluded_intervals"],
        "worker_zero_latency_calls": wconc["zero_latency_calls"],
        "llm_concurrency_avg": aconc["avg"],
        "llm_concurrency_peak": aconc["peak"],
        "llm_busy_s": aconc["busy_s"],
        "llm_concurrency_avg_over_llm_span": aconc["avg_over_llm_span"],
        "llm_concurrency_llm_span_s": aconc["llm_span_s"],
        "worker_prompt_tokens_total": worker_prompt_total,
        "worker_prompt_tokens_avg": worker_prompt_avg,
        "worker_prompt_tokens_median": worker_prompt_median,
        "worker_prompt_tokens_p95": worker_prompt_p95,
        "worker_prompt_tokens_max": worker_prompt_max,
        "worker_completion_tokens_avg": (
            round(sum(w_completions) / len(w_completions), 1) if w_completions else 0.0),
        "worker_latency_ms_avg": (
            round(sum(w_latency) / len(w_latency), 1) if w_latency else 0.0),
        "prompt_tokens_p95_method": "nearest_rank: ceil(0.95*n)-1",
        # ---- cost by role / purpose -------------------------------------
        "cost_basis": "tokens (no price table configured; latency reported separately)",
        "by_role": by_role,
        "by_role_detail": by_role_detail,
        "by_purpose": by_purpose,
        # ---- merged / duplicate -----------------------------------------
        "findings_total_including_merged": total_all,
        "findings_canonical": len(non_merged),
        "merged_findings": merged_n,
        "merged_rate": merged_rate,
        "duplicate_rate": merged_rate,
        "duplicate_merge_events": duplicate_merge_events,
        "duplicate_skip_events": duplicate_skip_events,
        # ---- safety / guard ---------------------------------------------
        "safety_events": safety_events_total,
        "safety_tool_events": safety_tool_events,
        "guard_pre_blocks": guard_pre_blocks,
        "safety_activity_events": safety_activity_events,
        "safety_audit_events": safety_audit_events,
        "safety_by_decision": non_allow,
        # ---- misc counts -------------------------------------------------
        "exchanges_count": int(exchange_count or 0),
        "audit_rows_count": len(audit_l) if audit_rows is not None else None,
        "warnings": warnings,
        "definitions": DEFINITIONS,
    }


# --------------------------------------------------------------------------- #
# Async loaders
# --------------------------------------------------------------------------- #
async def _fetch_audit(store: Any, tid: str) -> list[dict[str, Any]]:
    rows: list[Any] = []
    with contextlib.suppress(Exception):
        rows = list(await store._fetchall(
            "SELECT ts,actor,action,detail FROM audit WHERE detail LIKE ? ORDER BY id",
            (f"%{tid}%",)) or [])
    return [_d(r) for r in rows]


async def task_scorecard(store: Any, task: Mapping[str, Any] | str, *,
                         quality: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Compute the scorecard for one task from a live Store."""
    task_d = await store.get_task(task) if isinstance(task, str) else _d(task)
    tid = str(task_d.get("id") or "")
    findings = list(await store._fetchall(
        "SELECT * FROM findings WHERE task_id=? ORDER BY id", (tid,)) or [])
    activity = list(await store._fetchall(
        "SELECT id,seq,intent_id,worker,kind,title,body,created_at FROM activity"
        " WHERE task_id=? ORDER BY id", (tid,)) or [])
    llm = list(await store._fetchall(
        "SELECT id,ts,role,purpose,provider,model,prompt_tokens,completion_tokens,"
        "latency_ms,ok FROM llm_records WHERE task_id=? ORDER BY id", (tid,)) or [])
    tools = list(await store._fetchall(
        "SELECT id,intent_id,tool,ok,ms,decision,error,created_at FROM tool_runs"
        " WHERE task_id=? ORDER BY id", (tid,)) or [])
    proofs: list[Any] = []
    with contextlib.suppress(Exception):
        from qsight.core import proof_object as _po
        proofs = list(await _po.get_proof_chain(store, tid) or [])
    audit_l = await _fetch_audit(store, tid)
    exchange_count = 0
    with contextlib.suppress(Exception):
        r = await store._fetchone(
            "SELECT COUNT(*) n FROM exchanges WHERE task_id=?", (tid,))
        exchange_count = int((r or {"n": 0})["n"] or 0)
    credentials: list[Any] = []
    corrections: list[Any] = []
    with contextlib.suppress(Exception):
        credentials = [dict(r) for r in await store._fetchall(
            "SELECT id,username,meta FROM credentials WHERE task_id=?", (tid,)) or []]
    with contextlib.suppress(Exception):
        corrections = [dict(r) for r in await store._fetchall(
            "SELECT old_status,new_status FROM claim_corrections WHERE task_id=?",
            (tid,)) or []]
    if quality is None:
        quality = await task_quality(store, tid)
    return build_scorecard(
        task=task_d, findings=findings, activity=activity, llm_records=llm,
        tool_runs=tools, proofs=proofs, quality=quality,
        credentials=credentials, corrections=corrections,
        audit_rows=audit_l, exchange_count=exchange_count)


# --------------------------------------------------------------------------- #
# Sync/read-only loaders (CLI + quality board)
# --------------------------------------------------------------------------- #
def _proofs_from_conn(conn: sqlite3.Connection, tid: str) -> list[dict[str, Any]]:
    proofs: list[dict[str, Any]] = []
    try:
        prow = conn.execute(
            "SELECT value FROM settings WHERE key=?", (f"proof.v2.{tid}",)).fetchone()
        if prow is not None:
            doc = json.loads(prow["value"] or "{}")
            if isinstance(doc, dict):
                proofs = [dict(x) for x in (doc.get("items") or []) if isinstance(x, Mapping)]
    except Exception:  # noqa: BLE001 - corrupt/absent proof doc must not break scorecard
        proofs = []
    return proofs


def _row_dicts(rows: Iterable[Any]) -> list[dict[str, Any]]:
    return [_d(r) for r in rows or []]


def task_scorecard_sync(conn: sqlite3.Connection, task_id: str) -> dict[str, Any] | None:
    """Synchronous scorecard from a read-only SQLite connection (Row factory)."""
    tid = str(task_id or "")
    conn.row_factory = sqlite3.Row
    trow = conn.execute("SELECT * FROM tasks WHERE id=?", (tid,)).fetchone()
    if trow is None:
        return None
    task_d = dict(trow)
    findings = _row_dicts(conn.execute(
        "SELECT * FROM findings WHERE task_id=? ORDER BY id", (tid,)).fetchall())
    activity = _row_dicts(conn.execute(
        "SELECT id,seq,intent_id,worker,kind,title,body,created_at FROM activity"
        " WHERE task_id=? ORDER BY id", (tid,)).fetchall())
    llm = _row_dicts(conn.execute(
        "SELECT id,ts,role,purpose,provider,model,prompt_tokens,completion_tokens,"
        "latency_ms,ok FROM llm_records WHERE task_id=? ORDER BY id", (tid,)).fetchall())
    tools = _row_dicts(conn.execute(
        "SELECT id,intent_id,tool,ok,ms,decision,error,created_at FROM tool_runs"
        " WHERE task_id=? ORDER BY id", (tid,)).fetchall())
    proofs = _proofs_from_conn(conn, tid)
    quality = task_quality_sync(conn, tid)
    audit_l: list[dict[str, Any]] = []
    try:
        audit_l = _row_dicts(conn.execute(
            "SELECT ts,actor,action,detail FROM audit WHERE detail LIKE ? ORDER BY id",
            (f"%{tid}%",)).fetchall())
    except sqlite3.OperationalError:
        audit_l = []
    exchange_count = 0
    try:
        erow = conn.execute(
            "SELECT COUNT(*) n FROM exchanges WHERE task_id=?", (tid,)).fetchone()
        exchange_count = int(erow["n"] or 0) if erow is not None else 0
    except sqlite3.OperationalError:
        exchange_count = 0
    credentials: list[dict[str, Any]] = []
    corrections: list[dict[str, Any]] = []
    try:
        credentials = _row_dicts(conn.execute(
            "SELECT id,username,meta FROM credentials WHERE task_id=?", (tid,)).fetchall())
    except sqlite3.OperationalError:
        credentials = []
    try:
        corrections = _row_dicts(conn.execute(
            "SELECT old_status,new_status FROM claim_corrections WHERE task_id=?",
            (tid,)).fetchall())
    except sqlite3.OperationalError:
        corrections = []
    return build_scorecard(
        task=task_d, findings=findings, activity=activity, llm_records=llm,
        tool_runs=tools, proofs=proofs, quality=quality,
        credentials=credentials, corrections=corrections,
        audit_rows=audit_l, exchange_count=exchange_count)


def collect(db_path: str | Path, *, task_ids: list[str] | None = None,
            limit: int = 10) -> list[dict[str, Any]]:
    """Read-only scorecards for selected/latest tasks from ``db_path``."""
    path = Path(db_path).resolve()
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        if task_ids:
            marks = ",".join("?" for _ in task_ids)
            rows = [dict(r) for r in conn.execute(
                f"SELECT id FROM tasks WHERE id IN ({marks})", tuple(task_ids)).fetchall()]
            by_id = {r["id"]: r for r in rows}
            ids = [t for t in task_ids if t in by_id]
        else:
            ids = [str(r["id"]) for r in conn.execute(
                "SELECT id FROM tasks ORDER BY created_at DESC LIMIT ?",
                (max(1, int(limit or 1)),)).fetchall()]
        out: list[dict[str, Any]] = []
        for tid in ids:
            sc = task_scorecard_sync(conn, tid)
            if sc is not None:
                out.append(sc)
        return out
    finally:
        conn.close()


# --------------------------------------------------------------------------- #
# Snapshot archive (delete-time audit) + offline recompute
# --------------------------------------------------------------------------- #
async def _count_rows(store: Any, sql: str, args: tuple[Any, ...]) -> int | None:
    try:
        r = await store._fetchone(sql, args)
        return int((r or {"n": 0})["n"] or 0)
    except Exception:
        return None


async def archive_task_snapshot(store: Any, task_id: str, *, runs_dir: str | Path,
                                reason: str = "delete",
                                archived_at: str | None = None) -> dict[str, Any]:
    """Write a self-contained audit snapshot for ``task_id`` to ``runs_dir``.

    Returns ``{"ok": bool, "path": ..., "bytes": ..., "error": ...}``; never
    raises (callers must be able to continue deletion on archive failure).
    The write is atomic (temp file + ``os.replace``) inside ``runs_dir``.
    """
    tid = str(task_id or "")
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", tid) or "unknown"
    run_dir = Path(runs_dir)
    path = run_dir / f"{safe}.json"
    ts = archived_at or _utc_now()
    result: dict[str, Any] = {
        "ok": False, "task_id": tid, "path": str(path), "reason": reason,
        "archived_at": ts, "bytes": 0, "error": "",
    }
    tmp: Path | None = None
    try:
        task = await store.get_task(tid)
        findings = [_d(r) for r in await store._fetchall(
            "SELECT * FROM findings WHERE task_id=? ORDER BY id", (tid,)) or []]
        activity = [_d(r) for r in await store._fetchall(
            "SELECT id,seq,intent_id,worker,kind,title,body,created_at FROM activity"
            " WHERE task_id=? ORDER BY id", (tid,)) or []]
        llm_rows = [_compact_llm(r) for r in await store._fetchall(
            "SELECT id,ts,role,purpose,provider,model,prompt_tokens,completion_tokens,"
            "latency_ms,ok FROM llm_records WHERE task_id=? ORDER BY id", (tid,)) or []]
        tool_rows = [_compact_tool(r) for r in await store._fetchall(
            "SELECT id,intent_id,tool,ok,ms,decision,error,created_at FROM tool_runs"
            " WHERE task_id=? ORDER BY id", (tid,)) or []]
        proofs: list[dict[str, Any]] = []
        with contextlib.suppress(Exception):
            from qsight.core import proof_object as _po
            for p in (await _po.get_proof_chain(store, tid) or []):
                if isinstance(p, Mapping):
                    proofs.append(dict(p))
                elif hasattr(p, "to_dict"):
                    proofs.append(dict(p.to_dict()))
        audit_l = await _fetch_audit(store, tid)
        credentials: list[dict[str, Any]] = []
        with contextlib.suppress(Exception):
            # Deliberately excludes password/token/cookie/headers: quality needs
            # only username + session status meta.
            credentials = [_d(r) for r in await store._fetchall(
                "SELECT id,username,label,roles,meta FROM credentials WHERE task_id=?"
                " ORDER BY id", (tid,)) or []]
        corrections: list[dict[str, Any]] = []
        with contextlib.suppress(Exception):
            corrections = [_d(r) for r in await store._fetchall(
                "SELECT old_status,new_status,created_at FROM claim_corrections"
                " WHERE task_id=? ORDER BY rowid", (tid,)) or []]
        exchange_count = 0
        with contextlib.suppress(Exception):
            r = await store._fetchone(
                "SELECT COUNT(*) n FROM exchanges WHERE task_id=?", (tid,))
            exchange_count = int((r or {"n": 0})["n"] or 0)
        tel = await task_telemetry(store, task)
        quality = tel.get("quality") if isinstance(tel, dict) else None
        if not isinstance(quality, Mapping):
            quality = await task_quality(store, tid)
        sc = build_scorecard(
            task=task, findings=findings, activity=activity, llm_records=llm_rows,
            tool_runs=tool_rows, proofs=proofs, quality=quality,
            credentials=credentials, corrections=corrections,
            audit_rows=audit_l, exchange_count=exchange_count, generated_at=ts)
        counts: dict[str, Any] = {
            "findings": len(findings), "activity": len(activity),
            "llm_records": len(llm_rows), "tool_runs": len(tool_rows),
            "exchanges": exchange_count, "proofs": len(proofs),
            "audit_rows": len(audit_l),
            "credentials": _none_ok(await _count_rows(
                store, "SELECT COUNT(*) n FROM credentials WHERE task_id=?", (tid,))),
            "claim_corrections": _none_ok(await _count_rows(
                store, "SELECT COUNT(*) n FROM claim_corrections WHERE task_id=?", (tid,))),
            "exploration_nodes": _none_ok(await _count_rows(
                store, "SELECT COUNT(*) n FROM exploration_nodes WHERE task_id=?", (tid,))),
            "exploration_edges": _none_ok(await _count_rows(
                store, "SELECT COUNT(*) n FROM exploration_edges WHERE task_id=?", (tid,))),
            "exploration_anchors": _none_ok(await _count_rows(
                store, "SELECT COUNT(*) n FROM exploration_anchors WHERE task_id=?", (tid,))),
            "task_assets": _none_ok(await _count_rows(
                store, "SELECT COUNT(*) n FROM task_assets WHERE task_id=?", (tid,))),
            "approvals": _none_ok(await _count_rows(
                store, "SELECT COUNT(*) n FROM approvals WHERE task_id=?", (tid,))),
            "intelligence": _none_ok(await _count_rows(
                store, "SELECT COUNT(*) n FROM intelligence WHERE task_id=?", (tid,))),
            "retests": _none_ok(await _count_rows(
                store, "SELECT COUNT(*) n FROM retests WHERE task_id=?", (tid,))),
            "evidence_events": _none_ok(await _count_rows(
                store, "SELECT COUNT(*) n FROM evidence_events WHERE task_id=?", (tid,))),
            "chat_sessions": _none_ok(await _count_rows(
                store, "SELECT COUNT(*) n FROM chat_sessions WHERE task_id=?", (tid,))),
        }
        snapshot: dict[str, Any] = {
            "schema": SNAPSHOT_SCHEMA,
            "kind": "qsight.bench.run_snapshot",
            "task_id": tid,
            "archived_at": ts,
            "reason": reason,
            "task": task,
            "findings": findings,
            "proofs": proofs,
            "activity": activity,
            "credentials": credentials,
            "claim_corrections": corrections,
            "llm_records": {
                "count": len(llm_rows), "tokens": int(totals_sum(llm_rows)),
                "failed": sum(1 for r in llm_rows if not int(r.get("ok") or 0)),
                "rows": llm_rows,
            },
            "tool_runs": {
                "count": len(tool_rows),
                "failed": sum(1 for r in tool_rows if not int(r.get("ok") or 0)),
                "rows": tool_rows,
            },
            "exchanges": {"count": exchange_count},
            "audit": audit_l,
            "counts": counts,
            "quality": dict(quality or {}),
            "telemetry": tel,
            "scorecard": sc,
        }
        run_dir.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + f".tmp-{os.getpid()}")
        text = json.dumps(snapshot, ensure_ascii=False, indent=2, default=str)
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, path)
        tmp = None
        result.update(ok=True, bytes=len(text.encode("utf-8")), archived_at=ts)
        return result
    except Exception as exc:  # noqa: BLE001 - archive failure must not block delete
        result["error"] = f"{type(exc).__name__}: {exc}"
        return result
    finally:
        if tmp is not None:
            with contextlib.suppress(Exception):
                tmp.unlink()


def _none_ok(value: int | None) -> int | None:
    return value


def totals_sum(llm_rows: Iterable[Any]) -> int:
    return sum(_int(r, "prompt_tokens") + _int(r, "completion_tokens") for r in llm_rows)


def scorecard_from_snapshot(snapshot: Mapping[str, Any]) -> dict[str, Any]:
    """Recompute the scorecard from an archived snapshot (no DB needed)."""
    snap = dict(snapshot or {})
    task = snap.get("task") or {}
    llm_block = snap.get("llm_records") or {}
    tool_block = snap.get("tool_runs") or {}
    llm_rows = llm_block.get("rows") if isinstance(llm_block, Mapping) else llm_block
    tool_rows = tool_block.get("rows") if isinstance(tool_block, Mapping) else tool_block
    ex_block = snap.get("exchanges") or {}
    exchange_count = int(ex_block.get("count") or 0) if isinstance(ex_block, Mapping) else 0
    sc = build_scorecard(
        task=task,
        findings=snap.get("findings") or [],
        activity=snap.get("activity") or [],
        llm_records=llm_rows or [],
        tool_runs=tool_rows or [],
        proofs=snap.get("proofs") or [],
        quality=snap.get("quality") or None,
        credentials=snap.get("credentials") or [],
        corrections=snap.get("claim_corrections") or [],
        audit_rows=snap.get("audit") if snap.get("audit") is not None else [],
        exchange_count=exchange_count,
    )
    sc["recomputed_from_snapshot"] = True
    sc["snapshot_archived_at"] = str(snap.get("archived_at") or "")
    sc["snapshot_schema"] = str(snap.get("schema") or "")
    if not sc.get("task_id"):
        sc["task_id"] = str(snap.get("task_id") or "")
    return sc


# --------------------------------------------------------------------------- #
# Markdown rendering
# --------------------------------------------------------------------------- #
def _fmt_pct(rate: Any) -> str:
    try:
        return f"{float(rate) * 100:.2f}%"
    except (TypeError, ValueError):
        return "0.00%"


def _render_one(sc: Mapping[str, Any], *, heading: str = "##") -> list[str]:
    def v(key: str, default: Any = 0) -> Any:
        val = sc.get(key, default)
        return default if val is None else val

    lines = [
        f"{heading} `{v('task_id', '')}` — {str(v('title', '') or '')[:120]}",
        "",
        f"- 状态：{v('status', '')}｜rounds={v('rounds', 0)}｜wall={v('wall_s', 0)}s"
        f"（start={v('start_at', '') or 'n/a'} / end={v('end_at', '') or 'n/a'}）",
        f"- tokens：{int(v('tokens', 0)):,}（source={v('tokens_source', '')}）；"
        f"calls={v('llm_calls', 0)}（失败 {v('llm_failed', 0)}）；"
        f"tools={v('tool_calls', 0)}（失败 {v('tool_failed', 0)}）；"
        f"exchanges={v('exchanges_count', 0)}",
        f"- 验证：proof-backed verified={v('verified', 0)} / raw={v('verified_raw', 0)}；"
        f"impact-proven={v('impact_proven', 0)}（有 proof {v('impact_proven_with_proof', 0)}）；"
        f"proof coverage={v('proof_coverage', 0)}",
        f"- 成本效率：tokens/verified={int(v('tokens_per_verified', 0)):,}"
        f"（raw {int(v('tokens_per_verified_raw', 0)):,}）；"
        f"verified/1M tokens={v('verified_per_million_tokens', 0)}"
        f"（raw {v('verified_per_million_tokens_raw', 0)}）；"
        f"tokens/wall={v('tokens_per_wall_second', 0)}/s；"
        f"tokens/round={int(v('tokens_per_round', 0)):,}",
        f"- time-to-verified：{v('time_to_verified_s', None)}s"
        f"（verified_at={v('verified_at', '') or 'n/a'}；source={v('verified_at_source', 'none')}；"
        f"confidence={v('verified_at_confidence', 'none')}；finding=#{v('verified_at_finding_id', 'n/a')}；"
        f"basis={v('verified_at_basis', 'none')}；raw earliest={v('first_verified_raw_s', None)}s；"
        f"from created={v('time_to_verified_from_created_s', None)}s）",
        f"- finish_intent 退回率：{_fmt_pct(v('finish_intent_return_rate', 0))}"
        f"（attempts={v('finish_intent_attempts', 0)}；tool ok=0 {v('finish_intent_tool_rejected', 0)}；"
        f"角色交接被拒 {v('finish_intent_role_handoff_rejected', 0)}；"
        f"returned={v('finish_intent_returned', 0)}）",
        f"- worker 并发：avg={v('worker_concurrency_avg', 0)} / peak={v('worker_concurrency_peak', 0)}"
        f"（worker calls={v('worker_llm_calls', 0)}；busy={v('worker_busy_s', 0)}s；"
        f"window={v('worker_concurrency_window_s', 0)}s/{v('worker_concurrency_window_source', 'none')}）；"
        f"全角色 avg={v('llm_concurrency_avg', 0)} / peak={v('llm_concurrency_peak', 0)}",
        f"- worker prompt tokens：avg={v('worker_prompt_tokens_avg', 0)} / "
        f"median={v('worker_prompt_tokens_median', 0)} / P95={v('worker_prompt_tokens_p95', 0)}"
        f"（total={int(v('worker_prompt_tokens_total', 0)):,}；max={v('worker_prompt_tokens_max', 0)}）",
        f"- merged/duplicate：merged={v('merged_findings', 0)}/{v('findings_total_including_merged', 0)}"
        f"（rate={_fmt_pct(v('merged_rate', 0))}）；merge events={v('duplicate_merge_events', 0)}；"
        f"skip dup recon={v('duplicate_skip_events', 0)}",
        f"- safety/guard：non-allow tool events={v('safety_events', 0)}"
        f"（safety: {v('safety_tool_events', 0)}；pre_block: {v('guard_pre_blocks', 0)}；"
        f"activity safety={v('safety_activity_events', 0)}；audit safety={v('safety_audit_events', None)}）",
    ]
    roles = sc.get("by_role") or []
    if roles:
        lines += ["", "**按 role 成本（token 口径）**", "",
                  "| role | calls | tokens | share | avg prompt | avg latency ms |",
                  "| --- | ---: | ---: | ---: | ---: | ---: |"]
        for g in roles:
            lines.append(
                f"| {g.get('role', '')} | {g.get('calls', 0)} | {int(g.get('tokens', 0)):,} | "
                f"{_fmt_pct(g.get('token_share', 0))} | {g.get('avg_prompt_tokens', 0)} | "
                f"{g.get('avg_latency_ms', 0)} |")
    role_details = sc.get("by_role_detail") or []
    if role_details:
        lines += ["", "**按真实子角色成本（token 口径；旧记录 role_detail 为空时回落到 role）**", "",
                  "| role_detail | calls | tokens | share | avg prompt | avg latency ms |",
                  "| --- | ---: | ---: | ---: | ---: | ---: |"]
        for g in role_details[:20]:
            lines.append(
                f"| {g.get('role_detail', '')} | {g.get('calls', 0)} | "
                f"{int(g.get('tokens', 0)):,} | {_fmt_pct(g.get('token_share', 0))} | "
                f"{g.get('avg_prompt_tokens', 0)} | {g.get('avg_latency_ms', 0)} |")
    purpose = sc.get("by_purpose") or []
    if purpose:
        lines += ["", "**按 purpose 成本（Top 10，token 口径）**", "",
                  "| purpose | calls | tokens | share |",
                  "| --- | ---: | ---: | ---: |"]
        for g in purpose[:10]:
            lines.append(
                f"| {g.get('purpose', '')} | {g.get('calls', 0)} | "
                f"{int(g.get('tokens', 0)):,} | {_fmt_pct(g.get('token_share', 0))} |")
    events = sc.get("verification_events") or []
    if events:
        lines += ["", "**验证事件（按验证时间）**", "",
                  "| finding | verified_at | source | confidence | proof_backed | note |",
                  "| --- | --- | --- | --- | --- | --- |"]
        for e in events:
            note = str(e.get("note", "") or "").replace("|", "\\|")[:100]
            lines.append(
                f"| #{e.get('finding_id')} | {e.get('verified_at') or 'n/a'} | "
                f"{e.get('source')} | {e.get('confidence')} | "
                f"{'yes' if e.get('proof_backed') else 'no'} | {note} |")
    warns = sc.get("warnings") or []
    if warns:
        lines += ["", "**warnings**", ""] + [f"- {w}" for w in warns]
    lines.append("")
    return lines


def render_scorecard_markdown(items: Mapping[str, Any] | Iterable[Mapping[str, Any]], *,
                              title: str = "QSight Run Scorecard") -> str:
    runs = [items] if isinstance(items, Mapping) else list(items or [])
    lines = [
        f"# {title}",
        "",
        f"- 生成时间（UTC）：{_utc_now()}",
        "- 数据来源：任务库只读计算或删除前归档快照；口径见 `qsight/core/run_scorecard.py` "
        "与 `qsight/core/telemetry.py`。",
        "- 这是内部可审计记分卡（成本、验证时间、并发、安全），不是外部基准结论。",
        "",
    ]
    if not runs:
        lines.append("（无数据）")
    for sc in runs:
        lines += _render_one(sc)
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Read-only QSight run scorecard (DB read-only or archived snapshot)")
    ap.add_argument("--db", default="data/qsight.db", help="SQLite database path (read-only)")
    ap.add_argument("--task", action="append", default=[], help="task id (repeatable)")
    ap.add_argument("--limit", type=int, default=10, help="latest N tasks when --task omitted")
    ap.add_argument("--snapshot", action="append", default=[],
                    help="archived snapshot JSON path (repeatable; offline recompute)")
    ap.add_argument("--format", choices=["json", "md"], default="json")
    ap.add_argument("--out", default="", help="write output to this path")
    args = ap.parse_args(argv)
    try:
        if args.snapshot:
            items = []
            for sp in args.snapshot:
                snap = json.loads(Path(sp).read_text(encoding="utf-8"))
                items.append(scorecard_from_snapshot(snap))
        else:
            items = collect(args.db, task_ids=args.task or None,
                            limit=max(1, int(args.limit)))
    except Exception as exc:  # noqa: BLE001 - CLI should print a clean error
        print(f"run_scorecard: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    if args.task and not args.snapshot and not items:
        print(f"run_scorecard: no task found: {', '.join(args.task)}", file=sys.stderr)
        return 1
    if args.format == "md":
        text = render_scorecard_markdown(items)
    else:
        text = json.dumps(
            {"schema": REPORT_SCHEMA, "generated_at": _utc_now(), "runs": items},
            ensure_ascii=False, indent=2)
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
        print(f"wrote {out} ({len(items)} runs)")
    else:
        print(text)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
