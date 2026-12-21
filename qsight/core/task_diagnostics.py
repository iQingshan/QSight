"""Task-level diagnostics summary for docs/359 P1-1/P1-2/P1-4.

One helper / CLI that answers the three questions docs/359 could not answer
from the planner log alone:

* are the new cognition hooks (``task.info_value.*``, ``task.evidence_events.*``,
  ``task.evidence_applicability.*``) actually producing durable state?
* why were intents cancelled / blocked (duplicate vs budget vs mainline vs
  error vs user vs gate), and how many oracle errors occurred?
* where did a reproduced verification fail to become a verified finding
  (verify → finding conversion gap)?

It also carries the coverage / verified / report readiness signal from
``task_convergence`` — the signal is informational and never forces a stop by
itself.

CLI::

    python -m qsight.core.task_diagnostics --task t_1a298addee4
    python -m qsight.core.task_diagnostics --task t_1a298addee4 --json
    python -m qsight.core.task_diagnostics --task t_1a298addee4 --db data/qsight.db

Python::

    from qsight.core import task_diagnostics as td
    diag = await td.collect(store, task_id)
    text = td.render(diag)

The CLI opens SQLite read-only; it never writes the task DB.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import datetime as _dt
import json
import os
import re
import sqlite3
import sys
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from qsight.core import intent_dedupe as _idp
from qsight.core import state_keys as _sk
from qsight.core import task_convergence as _tc

__all__ = [
    "SCHEMA_VERSION",
    "VERIFY_TOOLS",
    "collect",
    "render",
    "snapshot",
    "diagnostics_key",
    "main",
]

SCHEMA_VERSION = 1

VERIFY_TOOLS: tuple[str, ...] = (
    "verify_finding", "verify_sqli", "verify_http", "verify_ssrf",
    "verify_business", "verify_timing", "verify_evm",
)

_RECORDED_RE = re.compile(
    r"已记录复核结论\s*[:：]?\s*#\s*(\d+)\s*(?:→|->|=>)\s*([A-Za-z_\-]+)")
_VERDICT_RE = re.compile(r'"verdict"\s*:\s*"([^"]+)"')
_ERROR_RE = re.compile(r"ERROR\s*[:：]?\s*([^\n]{0,180})", re.I)

_VERIFIED_STATES = {"verified", "confirmed", "reproduced", "impact-proven", "impact_proven"}
_NON_VERIFIED_FINDING_STATES = {"candidate", "unverified", "suspect", "suspected", "unknown", ""}
_REPRODUCED_VERDICTS = {"reproduced", "reproducible", "confirmed", "verified", "true", "positive"}

_ORACLE_TITLES_LIKE = ("run_oracle", "oracle_auto", "oracle_lab", "blind_extract")


def _now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")


def diagnostics_key(task_id: Any) -> str:
    """Settings key for an optional persisted diagnostics snapshot."""
    return _sk.task_key("diagnostics", str(task_id or "").strip())


def _clip(value: Any, limit: int = 140) -> str:
    text = " ".join(str(value or "").split())
    if limit <= 0:
        return ""
    return text if len(text) <= limit else text[: max(0, limit - 1)] + "…"


def _loads(raw: Any, default: Any = None) -> Any:
    if isinstance(raw, (dict, list)):
        return raw
    if isinstance(raw, (bytes, bytearray)):
        with contextlib.suppress(Exception):
            raw = raw.decode("utf-8", "ignore")
    if isinstance(raw, str) and raw.strip():
        with contextlib.suppress(Exception):
            return json.loads(raw)
    return default


def _mapping(raw: Any) -> dict[str, Any]:
    got = _loads(raw, None)
    return dict(got) if isinstance(got, Mapping) else {}


async def _rows(store: Any, sql: str, args: Sequence[Any] = ()) -> list[dict[str, Any]]:
    try:
        got = await store._fetchall(sql, tuple(args))
        return [dict(r) for r in (got or []) if isinstance(r, Mapping) or hasattr(r, "keys")]
    except Exception:                                            # noqa: BLE001
        return []


async def _one(store: Any, sql: str, args: Sequence[Any] = ()) -> dict[str, Any]:
    try:
        got = await store._fetchone(sql, tuple(args))
        return dict(got) if got is not None else {}
    except Exception:                                            # noqa: BLE001
        return {}


async def _setting(store: Any, key: str, default: Any = None) -> Any:
    try:
        got = await store.get_setting(key, default)
        return got if got is not None else default
    except Exception:                                            # noqa: BLE001
        return default


async def _task(store: Any, task_id: str) -> dict[str, Any]:
    try:
        got = await store.get_task(task_id)
        if isinstance(got, Mapping):
            return dict(got)
    except Exception:                                            # noqa: BLE001
        pass
    return await _one(store, "SELECT * FROM tasks WHERE id=?", (task_id,))


def _parse_verify_body(body: Any) -> dict[str, Any]:
    text = str(body or "")
    m = _RECORDED_RE.search(text)
    if m:
        result = m.group(2).strip().lower()
        return {"outcome": f"recorded_{result}", "finding_id": int(m.group(1)),
                "result": result, "verdict": result}
    if "暂不记为 verified" in text:
        return {"outcome": "gate_refused"}
    if re.search(r'"verdict"\s*:\s*"reproduced"', text, re.I):
        return {"outcome": "reproduced", "verdict": "reproduced"}
    if re.search(r"ERROR\s*[:：]", text) or text.lstrip().startswith("ERROR"):
        em = _ERROR_RE.search(text)
        err = _clip(em.group(1) if em else text, 120)
        return {"outcome": "error", "error": err}
    vm = _VERDICT_RE.search(text)
    if vm:
        v = vm.group(1).strip().lower()
        return {"outcome": v or "unknown", "verdict": v or "unknown"}
    return {"outcome": "other"}


# --------------------------------------------------------------------------- #
# oracle errors
# --------------------------------------------------------------------------- #
def _oracle_category(message: str) -> str:
    low = str(message or "").lower()
    if any(k in low for k in ("必填", "缺少", "缺参数", "参数校验", "positive/negative", "invalid",
                              "未知 oracle", "需要 ")):
        return "invalid_arguments"
    if "stable" in low or "对照" in low:
        return "no_stable_control"
    if "unstable" in low or "不稳定" in low:
        return "unstable"
    if any(k in low for k in ("耗尽", "已终止重试", "exhausted", "所有模式")):
        return "exhausted_retry"
    return "other_error"


async def _oracle_diagnostics(store: Any, task_id: str) -> dict[str, Any]:
    out: dict[str, Any] = {
        "ledger": {"events": 0, "unresolved": 0, "exhausted": 0, "blocked": 0,
                   "by_failure_code": {}, "by_oracle_kind": {}, "by_reason": {},
                   "last_at": "", "last_reason": ""},
        "activity": {"calls": 0, "errors": 0, "invalid_arguments": 0,
                     "no_stable_control": 0, "unstable": 0, "exhausted": 0,
                     "stable": 0, "error_reasons": {}},
        "tool_runs": {"total": 0, "failed": 0, "by_tool": {}},
        "errors_total": 0,
        "errors_by_category": {},
    }
    raw = await _setting(store, _sk.task_key("oracle_failures", task_id), None)
    doc = _mapping(raw)
    events = [dict(e) for e in (doc.get("events") or []) if isinstance(e, Mapping)]
    by_reason: Counter[str] = Counter()
    by_code: Counter[str] = Counter()
    by_kind: Counter[str] = Counter()
    unresolved = exhausted = blocked = 0
    for ev in events:
        reason = _clip(ev.get("reason"), 120) or "unspecified"
        by_reason[reason] += 1
        for code in (ev.get("failure_codes") or ev.get("failure_code") or []):
            by_code[str(code)] += 1
        if ev.get("oracle_kind"):
            by_kind[str(ev["oracle_kind"])] += 1
        if ev.get("blocked"):
            blocked += 1
        if ev.get("exhausted"):
            exhausted += 1
        if not ev.get("resolved") and not ev.get("blocked"):
            unresolved += 1
    last = events[-1] if events else {}
    out["ledger"] = {
        "events": len(events),
        "unresolved": unresolved,
        "exhausted": exhausted,
        "blocked": blocked,
        "by_failure_code": dict(by_code.most_common()),
        "by_oracle_kind": dict(by_kind.most_common()),
        "by_reason": dict(by_reason.most_common(10)),
        "last_at": str(last.get("at") or doc.get("updated_at") or ""),
        "last_reason": _clip(last.get("reason"), 160),
    }

    titles = ",".join("?" for _ in _ORACLE_TITLES_LIKE)
    acts = await _rows(
        store,
        f"SELECT id, intent_id, title, body, created_at FROM activity"
        f" WHERE task_id=? AND (title LIKE '%oracle%' OR title IN ({titles}))"
        f" ORDER BY id", (task_id, *_ORACLE_TITLES_LIKE))
    err_reasons: Counter[str] = Counter()
    for row in acts:
        body = str(row.get("body") or "")
        low = body.lower()
        out["activity"]["calls"] += 1
        is_err = bool(re.search(r"ERROR\s*[:：]", body)) or body.lstrip().startswith("ERROR")
        if is_err:
            out["activity"]["errors"] += 1
            em = _ERROR_RE.search(body)
            msg = _clip(em.group(1) if em else body, 120) or "oracle_error"
            err_reasons[msg] += 1
            cat = _oracle_category(msg)
            out["activity"][cat] += 1
        if "unstable" in low or "不稳定" in body:
            out["activity"]["unstable"] += 1
        if "已终止重试" in body or "exhausted" in low or "耗尽" in body:
            out["activity"]["exhausted"] += 1
        if ("stable" in low or "稳定" in body) and "unstable" not in low and "不稳定" not in body:
            out["activity"]["stable"] += 1
    out["activity"]["error_reasons"] = dict(err_reasons.most_common(10))

    runs = await _rows(
        store,
        "SELECT tool, ok, COUNT(*) n FROM tool_runs WHERE task_id=?"
        " AND (tool LIKE '%oracle%' OR tool='blind_extract') GROUP BY tool, ok",
        (task_id,))
    by_tool: Counter[str] = Counter()
    for row in runs:
        tool = str(row.get("tool") or "")
        n = int(row.get("n") or 0)
        by_tool[tool] += n
        if not int(row.get("ok") or 0):
            out["tool_runs"]["failed"] += n
    out["tool_runs"]["total"] = sum(by_tool.values())
    out["tool_runs"]["by_tool"] = dict(by_tool.most_common())

    out["errors_total"] = int(out["activity"]["errors"]) + int(out["tool_runs"]["failed"])
    # 只把真正的 error 行分组：unstable / exhausted-retry 是单独的过程信号，
    # 不计入 errors_total 的分子（否则分类合计会大于错误总数）。
    cats = {
        "invalid_arguments": out["activity"]["invalid_arguments"],
        "no_stable_control": out["activity"]["no_stable_control"],
        "other_error": max(0, int(out["activity"]["errors"]) - int(out["activity"]["invalid_arguments"])
                           - int(out["activity"]["no_stable_control"])),
    }
    if out["tool_runs"]["failed"]:
        cats["tool_run_failed"] = int(out["tool_runs"]["failed"])
    out["errors_by_category"] = {k: int(v) for k, v in cats.items() if v}
    return out


# --------------------------------------------------------------------------- #
# findings + verify -> finding conversion
# --------------------------------------------------------------------------- #
async def _findings_rows(store: Any, task_id: str) -> list[dict[str, Any]]:
    full = await _rows(
        store,
        "SELECT id, intent_id, title, severity, status, verify_state, impact_state,"
        " COALESCE(proof_level,0) proof_level, COALESCE(report,'') report"
        " FROM findings WHERE task_id=? AND COALESCE(status,'')<>'merged'"
        " ORDER BY id", (task_id,))
    if full:
        return full
    return await _rows(
        store,
        "SELECT id, intent_id, title, severity, status, verify_state, impact_state"
        " FROM findings WHERE task_id=? AND COALESCE(status,'')<>'merged'"
        " ORDER BY id", (task_id,))


async def _verify_diagnostics(store: Any, task_id: str) -> dict[str, Any]:
    rows = await _findings_rows(store, task_id)
    findings: list[dict[str, Any]] = []
    by_verify: Counter[str] = Counter()
    by_impact: Counter[str] = Counter()
    by_status: Counter[str] = Counter()
    findings_by_id: dict[int, dict[str, Any]] = {}
    findings_by_intent: dict[int, list[dict[str, Any]]] = defaultdict(list)
    high_medium = high_medium_verified = verified_total = impact_total = 0
    verified_without_report: list[int] = []
    fixed_unverified: list[dict[str, Any]] = []
    for row in rows:
        fid = int(row.get("id") or 0)
        vs = str(row.get("verify_state") or "candidate").strip().lower() or "candidate"
        imp = str(row.get("impact_state") or "suspected").strip().lower() or "suspected"
        sev = str(row.get("severity") or "medium").strip().lower() or "medium"
        status = str(row.get("status") or "open").strip().lower() or "open"
        intent_id = int(row.get("intent_id") or 0)
        rec = {
            "id": fid, "intent_id": intent_id, "severity": sev, "status": status,
            "verify_state": vs, "impact_state": imp,
            "proof_level": int(row.get("proof_level") or 0),
            "has_report": bool(str(row.get("report") or "").strip()),
            "title": _clip(row.get("title"), 140),
        }
        findings.append(rec)
        findings_by_id[fid] = rec
        if intent_id:
            findings_by_intent[intent_id].append(rec)
        by_verify[vs] += 1
        by_impact[imp] += 1
        by_status[status] += 1
        if vs == "verified":
            verified_total += 1
            if not rec["has_report"]:
                verified_without_report.append(fid)
        if imp in ("impact-proven", "proven"):
            impact_total += 1
        if sev in ("critical", "high", "medium"):
            high_medium += 1
            if vs == "verified":
                high_medium_verified += 1
        if status == "fixed" and vs != "verified":
            fixed_unverified.append({"finding_id": fid, "verify_state": vs, "title": rec["title"]})

    # verification attempts from activity
    placeholders = ",".join("?" for _ in VERIFY_TOOLS)
    acts = await _rows(
        store,
        f"SELECT id, intent_id, title, body, created_at FROM activity"
        f" WHERE task_id=? AND title IN ({placeholders}) ORDER BY id",
        (task_id, *VERIFY_TOOLS))
    attempts: list[dict[str, Any]] = []
    by_tool: Counter[str] = Counter()
    by_outcome: Counter[str] = Counter()
    for row in acts:
        info = _parse_verify_body(row.get("body"))
        tool = str(row.get("title") or "")
        rec = {
            "activity_id": int(row.get("id") or 0),
            "intent_id": int(row.get("intent_id") or 0),
            "tool": tool,
            "at": str(row.get("created_at") or ""),
            "outcome": str(info.get("outcome") or "other"),
            "finding_id": int(info.get("finding_id") or 0),
            "body": _clip(row.get("body"), 180),
        }
        attempts.append(rec)
        by_tool[tool] += 1
        by_outcome[rec["outcome"]] += 1

    # docs/359 P0-2: verify_* / retester bridge activities record the promoted
    # finding explicitly (`finding #N gate=verified`) and proof gaps record the
    # handling intent.  Use them to avoid flagging a verifier intent that
    # successfully promoted a finding owned by another (original) intent.
    bridge_verified: dict[int, set[int]] = defaultdict(set)
    gap_handled_intents: set[int] = set()
    bridge_acts = await _rows(
        store,
        "SELECT intent_id, title, body FROM activity WHERE task_id=?"
        " AND intent_id>0 AND (title LIKE '%独立复现%' OR title LIKE '%验证回写缺口%')"
        " ORDER BY id DESC LIMIT 300", (task_id,))
    for row in bridge_acts:
        iid = int(row.get("intent_id") or 0)
        title = str(row.get("title") or "")
        body = str(row.get("body") or "")
        if "验证回写缺口" in title or "proof gap" in body.lower():
            gap_handled_intents.add(iid)
            continue
        m = re.search(r"finding #(\d+)", body)
        if m and "gate=verified" in body:
            f = findings_by_id.get(int(m.group(1)))
            if (f and f["verify_state"] == "verified"
                    and int(f.get("proof_level") or 0) >= 3):
                bridge_verified[iid].add(int(m.group(1)))

    retests_rows = await _rows(
        store,
        "SELECT id, finding_id, verdict, status, COALESCE(note,'') note,"
        " COALESCE(evidence,'') evidence FROM retests WHERE task_id=? ORDER BY id",
        (task_id,))
    retest_by_verdict: Counter[str] = Counter()
    retest_by_status: Counter[str] = Counter()
    for r in retests_rows:
        retest_by_verdict[str(r.get("verdict") or "unknown").lower()] += 1
        retest_by_status[str(r.get("status") or "unknown").lower()] += 1

    events = await _rows(
        store,
        "SELECT kind, payload, ref, created_at FROM engagement_events"
        " WHERE task_id=? AND kind IN ('finding.verified','finding.suspect',"
        "'finding.reported','finding.discarded','finding.impact') ORDER BY id",
        (task_id,))
    event_counts: Counter[str] = Counter()
    verified_event_ids: list[int] = []
    for ev in events:
        kind = str(ev.get("kind") or "")
        event_counts[kind] += 1
        if kind == "finding.verified":
            p = _mapping(ev.get("payload"))
            fid = int(p.get("finding_id") or 0)
            if not fid:
                m = re.search(r"finding:(\d+)", str(ev.get("ref") or ""))
                fid = int(m.group(1)) if m else 0
            if fid:
                verified_event_ids.append(fid)

    gaps: list[dict[str, Any]] = []
    seen_keys: set[tuple[Any, ...]] = set()

    def _gap(kind: str, **kw: Any) -> None:
        key = (kind, kw.get("finding_id", 0), kw.get("intent_id", 0), kw.get("tool", ""))
        if key in seen_keys:
            return
        seen_keys.add(key)
        gaps.append({"kind": kind, **kw})

    # A. verify_finding said "#N → verified" but the finding row is not verified.
    for a in attempts:
        if a["outcome"] == "recorded_verified" and a.get("finding_id"):
            f = findings_by_id.get(int(a["finding_id"]))
            if not f or f["verify_state"] != "verified":
                _gap("recorded_verified_not_reflected", finding_id=int(a["finding_id"]),
                     intent_id=a["intent_id"], tool=a["tool"],
                     detail=f"activity #{a['activity_id']} 记录 verified，但 finding 状态为 "
                            f"{f['verify_state'] if f else 'missing'}")
        if a["outcome"] == "recorded_suspect" and a.get("finding_id"):
            f = findings_by_id.get(int(a["finding_id"]))
            if f and f["verify_state"] in ("candidate", "unverified"):
                _gap("writeback_suspect_left_candidate", finding_id=int(a["finding_id"]),
                     intent_id=a["intent_id"], tool=a["tool"],
                     detail=f"verify_finding 写回 suspect，但 finding 仍为 {f['verify_state']}")

    # B. finding.verified event exists but the row is no longer verified.
    for fid in sorted(set(verified_event_ids)):
        f = findings_by_id.get(fid)
        if not f or f["verify_state"] != "verified":
            _gap("verified_event_not_reflected", finding_id=fid,
                 detail=f"finding.verified 事件存在，但 finding 状态为 "
                        f"{f['verify_state'] if f else 'missing'}")

    # C. verifier tool returned reproduced, but no verified finding is linked to
    #    the executing intent (and optionally no finding at all).
    repro_by_intent: dict[int, set[str]] = defaultdict(set)
    for a in attempts:
        if a["outcome"] == "reproduced" and a["intent_id"]:
            repro_by_intent[a["intent_id"]].add(a["tool"])
    for iid, tools in sorted(repro_by_intent.items()):
        linked = findings_by_intent.get(iid, [])
        if not any(f["verify_state"] == "verified" for f in linked):
            if bridge_verified.get(iid):
                continue
            if iid in gap_handled_intents:
                continue
            _gap("reproduced_verify_not_converted", intent_id=iid,
                 tool=",".join(sorted(tools)),
                 linked_findings=[f["id"] for f in linked],
                 detail=f"意图 #{iid} 的 {'/'.join(sorted(tools))} 返回 reproduced，但关联 finding "
                        f"{[f['id'] for f in linked] or '无'} 仍未 verified")
    for a in attempts:
        if a["outcome"] == "reproduced" and not a["intent_id"]:
            _gap("reproduced_verify_not_converted", tool=a["tool"],
                 detail=f"activity #{a['activity_id']} 返回 reproduced 但缺少 intent 关联")

    # D. finding-level: candidate/unverified finding whose intent produced a
    #    reproduced verification.
    for f in findings:
        if f["verify_state"] in _NON_VERIFIED_FINDING_STATES and f["intent_id"] in repro_by_intent:
            _gap("candidate_with_reproduced_verification", finding_id=f["id"],
                 intent_id=f["intent_id"], tool=",".join(sorted(repro_by_intent[f["intent_id"]])),
                 detail=f"finding #{f['id']} 为 {f['verify_state']}，但其意图 #{f['intent_id']} "
                        f"的验证已 reproduced")

    # E. retests reproduced but finding not verified.
    for r in retests_rows:
        fid = int(r.get("finding_id") or 0)
        verdict = str(r.get("verdict") or "").lower()
        status = str(r.get("status") or "").lower()
        if verdict in _REPRODUCED_VERDICTS and status in ("done", "completed", ""):
            f = findings_by_id.get(fid)
            if f and f["verify_state"] != "verified":
                _gap("retest_reproduced_not_verified", finding_id=fid,
                     detail=f"retest verdict={verdict}，但 finding 仍为 {f['verify_state']}")

    # F. disposition conflicts (fixed cannot stand in for verification).
    for f in fixed_unverified:
        _gap("disposition_fixed_but_unverified", finding_id=f["finding_id"],
             detail=f"status=fixed 但 verify_state={f['verify_state']}：{f['title']}")

    # G. verified findings missing report / weak proof (report readiness).
    for fid in verified_without_report:
        f = findings_by_id.get(fid, {})
        _gap("verified_finding_missing_report", finding_id=fid,
             detail=f"finding #{fid} verified 但 report 为空")
    for f in findings:
        if f["verify_state"] == "verified" and f["proof_level"] and f["proof_level"] < 3:
            _gap("verified_low_proof_level", finding_id=f["id"],
                 detail=f"finding #{f['id']} verified 但 proof_level={f['proof_level']} (<3)")

    gaps.sort(key=lambda g: (0 if "not_converted" in g["kind"] or "not_reflected" in g["kind"] else 1,
                             g["kind"], int(g.get("finding_id") or 0), int(g.get("intent_id") or 0)))
    by_kind = Counter(g["kind"] for g in gaps)
    conversion = {
        "verified_findings": verified_total,
        "high_medium_verified": high_medium_verified,
        "reproduced_attempts": sum(1 for a in attempts if a["outcome"] == "reproduced"),
        "reproduced_intents": len(repro_by_intent),
        "reproduced_intents_not_converted": int(by_kind.get("reproduced_verify_not_converted") or 0),
        "candidate_with_reproduced_verification": int(
            by_kind.get("candidate_with_reproduced_verification") or 0),
        "recorded_verified_not_reflected": int(
            by_kind.get("recorded_verified_not_reflected") or 0),
        "verified_event_not_reflected": int(by_kind.get("verified_event_not_reflected") or 0),
        "retest_reproduced_not_verified": int(
            by_kind.get("retest_reproduced_not_verified") or 0),
        "gap_count": len(gaps),
        "by_kind": dict(by_kind.most_common()),
    }

    return {
        "findings": {
            "total": len(findings),
            "verified": verified_total,
            "impact_proven": impact_total,
            "high_medium": high_medium,
            "high_medium_verified": high_medium_verified,
            "by_verify_state": dict(by_verify.most_common()),
            "by_impact_state": dict(by_impact.most_common()),
            "by_status": dict(by_status.most_common()),
            "fixed_but_unverified": fixed_unverified[:20],
            "verified_without_report": verified_without_report[:20],
            "items": findings[:60],
        },
        "attempts": {
            "total": len(attempts),
            "by_tool": dict(by_tool.most_common()),
            "by_outcome": dict(by_outcome.most_common()),
            "items": attempts[-50:],
        },
        "retests": {
            "total": len(retests_rows),
            "by_verdict": dict(retest_by_verdict.most_common()),
            "by_status": dict(retest_by_status.most_common()),
        },
        "events": dict(event_counts.most_common()),
        "conversion": conversion,
        "gaps": gaps[:40],
    }


# --------------------------------------------------------------------------- #
# runtime cognition hooks
# --------------------------------------------------------------------------- #
async def _runtime_state(store: Any, task_id: str) -> dict[str, Any]:
    out: dict[str, Any] = {"info_value": {"present": False},
                           "intent_priority": {"present": False},
                           "evidence_events": {"present": False},
                           "evidence_events_planner_view": {"present": False},
                           "evidence_events_planner_view_alias": {"present": False},
                           "evidence_events_audit_view": {"present": False},
                           "evidence_applicability": {"present": False}}

    def _meta(raw: Any) -> tuple[bool, dict[str, Any]]:
        if raw is None:
            return False, {}
        doc = _mapping(raw)
        if not doc:
            return True, {"value_type": type(raw).__name__}
        meta: dict[str, Any] = {"present": True}
        for k in ("generated_at", "updated_at", "created_at", "tick", "schema", "task_id"):
            if doc.get(k) not in (None, ""):
                meta[k] = doc[k]
        return True, meta

    raw = await _setting(store, _sk.task_key("info_value", task_id), None)
    present, meta = _meta(raw)
    if present:
        doc = _mapping(raw)
        out["info_value"] = {
            "present": True, **meta,
            "candidates": len(doc.get("candidates") or []),
            "top": [{
                "id": str(x.get("id") or x.get("intent_id") or ""),
                "text": _clip(x.get("text") or x.get("summary"), 80),
                "priority": round(float(x.get("priority") or 0), 3),
            } for x in (doc.get("candidates") or [])[:3] if isinstance(x, Mapping)],
        }

    # Scenario-aware intent priority snapshot (task.intent_priority.<tid>).
    raw = await _setting(store, _sk.task_key("intent_priority", task_id), None)
    present, meta = _meta(raw)
    if present:
        doc = _mapping(raw)
        scen = doc.get("scenario") if isinstance(doc.get("scenario"), Mapping) else {}
        enum = doc.get("enumeration") if isinstance(doc.get("enumeration"), Mapping) else {}
        applied = doc.get("applied") if isinstance(doc.get("applied"), Mapping) else {}
        out["intent_priority"] = {
            "present": True, **meta,
            "scenario": str(scen.get("primary") or doc.get("scenario_primary") or ""),
            "scenario_label": str(scen.get("label") or doc.get("scenario_label") or ""),
            "confidence": round(float(scen.get("confidence") or 0.0), 3),
            "secondary": list(scen.get("secondary") or [])[:3],
            "candidates": len(doc.get("candidates") or []),
            "enumeration": {
                "count": int(enum.get("count") or 0),
                "ratio": float(enum.get("ratio") or 0.0),
                "avg_repetition": float(enum.get("avg_repetition") or 0.0),
            },
            "applied": {k: int(_mapping(applied).get(k) or 0)
                        for k in ("open", "updated", "skipped")},
            "top": [{
                "id": str(x.get("id") or ""),
                "text": _clip(x.get("text") or x.get("summary"), 80),
                "priority": round(float(x.get("priority") or 0), 3),
                "scenario": str(x.get("scenario") or ""),
                "is_enumeration": bool(x.get("is_enumeration")),
            } for x in (doc.get("candidates") or [])[:3] if isinstance(x, Mapping)],
        }

    for label, key_name in (("evidence_events", "evidence_events"),
                            ("evidence_events_planner_view", "evidence_events_planner_view"),
                            ("evidence_events_planner_view_alias",
                             "evidence_events_planner_view_alias"),
                            ("evidence_events_audit_view", "evidence_events_audit_view")):
        raw = await _setting(store, _sk.task_key(key_name, task_id), None)
        present, meta = _meta(raw)
        if not present:
            continue
        doc = _mapping(raw)
        info: dict[str, Any] = {"present": True, **meta}
        if label == "evidence_events":
            info.update({"event_count": int(doc.get("event_count") or len(doc.get("events") or []) or 0),
                         "seq": int(doc.get("seq") or 0)})
        elif label in ("evidence_events_planner_view", "evidence_events_planner_view_alias"):
            info.update({"event_count": int(doc.get("event_count") or 0),
                         "source_seq": int(doc.get("source_seq") or 0),
                         "headline": _clip(doc.get("headline"), 120)})
        else:
            # docs/359 storage fix：settings 里 audit_view 只剩轻量元数据
            # （events_count），完整事件列表在 evidence_event_projections 表；
            # 旧格式仍带 events 列表，保持兼容。
            raw_events = doc.get("events")
            ev_count = doc.get("events_count")
            if ev_count is None:
                ev_count = len(raw_events) if isinstance(raw_events, list) else 0
            info.update({"events": int(ev_count or 0),
                         "chain": doc.get("chain") if isinstance(doc.get("chain"), Mapping) else {},
                         "gaps": len(doc.get("gaps") or [])})
        out[label] = info

    raw = await _setting(store, _sk.task_key("evidence_applicability", task_id), None)
    present, meta = _meta(raw)
    if present:
        doc = _mapping(raw)
        summary = doc.get("summary") if isinstance(doc.get("summary"), Mapping) else {}
        out["evidence_applicability"] = {
            "present": True, **meta,
            "summary": {k: v for k, v in summary.items() if isinstance(v, (int, float, str, bool))},
        }
    return out


# --------------------------------------------------------------------------- #
# safety fence status (core/safety_fence.py)
# --------------------------------------------------------------------------- #
async def _safety_diagnostics(store: Any, task_id: str, *, settings: Any = None) -> dict[str, Any]:
    """Read-only snapshot of the impact-safety fence state for one task."""
    from qsight.core import safety_fence as _sf

    try:
        return await _sf.status(store, task_id, settings=settings)
    except Exception as exc:  # noqa: BLE001 - diagnostics must stay readable
        return {"task_id": task_id, "error": f"{type(exc).__name__}: {exc}",
                "has_blocks": False, "blocked_total": 0, "needs_attention": False}


# --------------------------------------------------------------------------- #
# collect / render / persist
# --------------------------------------------------------------------------- #
async def collect(store: Any, task_id: Any, *, settings: Any = None,
                  config: Mapping[str, Any] | None = None,
                  nodes: Any = None) -> dict[str, Any]:
    """Build the full task diagnostics summary (read-only)."""
    tid = str(task_id or "").strip()
    task = await _task(store, tid) if tid else {}
    cancellations = await _idp.cancellation_stats(store, tid, nodes=nodes)
    oracle = await _oracle_diagnostics(store, tid)
    verification = await _verify_diagnostics(store, tid)
    runtime = await _runtime_state(store, tid)
    safety = await _safety_diagnostics(store, tid, settings=settings)
    readiness = await _tc.assess_readiness(store, tid, settings=settings, config=config,
                                           task=task)
    warnings: list[str] = []
    if not task:
        warnings.append(f"task row not found: {tid}")
    if not runtime["info_value"].get("present"):
        warnings.append("task.info_value.* missing (tick/record_evidence hook not run yet)")
    if not runtime["evidence_events"].get("present"):
        warnings.append("task.evidence_events.* missing (tick/record_evidence hook not run yet)")
    if not runtime["evidence_applicability"].get("present"):
        warnings.append("task.evidence_applicability.* missing (tick/record_evidence hook not run yet)")
    if verification["conversion"]["gap_count"]:
        warnings.append(
            f"verify->finding conversion gaps: {verification['conversion']['gap_count']} "
            f"({', '.join(f'{k}={v}' for k, v in verification['conversion']['by_kind'].items())})")
    if oracle["errors_total"]:
        warnings.append(f"oracle errors: {oracle['errors_total']} "
                        f"({', '.join(f'{k}={v}' for k, v in oracle['errors_by_category'].items())})")
    if cancellations["cancelled"]["total"] + cancellations["blocked"]["total"]:
        warnings.append(
            f"intents cancelled={cancellations['cancelled']['total']} "
            f"blocked={cancellations['blocked']['total']}")
    if int(safety.get("blocked_total") or 0):
        decisions = safety.get("decisions") if isinstance(safety.get("decisions"), Mapping) else {}
        warnings.append(
            "safety fence blocked "
            f"{int(safety.get('blocked_total') or 0)} action(s) "
            f"({', '.join(f'{k}={v}' for k, v in decisions.items() if k in ('approval_required', 'repeat_blocked', 'write_burst', 'write_loop', 'deny'))})")
    return {
        "schema": SCHEMA_VERSION,
        "task_id": tid,
        "generated_at": _now_iso(),
        "task": {
            "title": str(task.get("title") or ""),
            "goal": _clip(task.get("goal"), 500),
            "status": str(task.get("status") or ""),
            "rounds": int(task.get("rounds") or 0),
            "plan_rounds": int(task.get("plan_rounds") or 0),
            "token_used": int(task.get("token_used") or 0),
            "terminal_reason": str(task.get("terminal_reason") or ""),
        },
        "intents": {
            "total": cancellations["total_intents"],
            "by_state": cancellations["by_state"],
        },
        "cancellations": cancellations,
        "oracle": oracle,
        "verification": verification,
        "readiness": readiness,
        "runtime_state": runtime,
        "safety": safety,
        "warnings": warnings,
    }


def render(diag: Mapping[str, Any] | None, *, max_chars: int = 12000) -> str:
    """Render a diagnostics summary as a compact human/CLI report."""
    if not isinstance(diag, Mapping) or not diag:
        return ""
    task = diag.get("task") if isinstance(diag.get("task"), Mapping) else {}
    lines: list[str] = [f"# 任务诊断 · {diag.get('task_id') or '?'}"]
    lines.append(
        f"- 任务：{_clip(task.get('title'), 80)} ｜ status={task.get('status') or '?'}"
        f" ｜ rounds={task.get('rounds', 0)} ｜ tokens={task.get('token_used', 0)}"
        + (f" ｜ terminal={task.get('terminal_reason')}" if task.get("terminal_reason") else ""))
    if task.get("goal"):
        lines.append(f"- 目标：{_clip(task.get('goal'), 220)}")

    canc = diag.get("cancellations") if isinstance(diag.get("cancellations"), Mapping) else {}
    lines.append("")
    lines.append(_idp.render_cancellation_report(canc))

    oracle = diag.get("oracle") if isinstance(diag.get("oracle"), Mapping) else {}
    led = oracle.get("ledger") if isinstance(oracle.get("ledger"), Mapping) else {}
    act = oracle.get("activity") if isinstance(oracle.get("activity"), Mapping) else {}
    runs = oracle.get("tool_runs") if isinstance(oracle.get("tool_runs"), Mapping) else {}
    lines.append("")
    lines.append("## Oracle 错误（ledger + activity）")
    lines.append(
        f"- 错误总数 **{oracle.get('errors_total', 0)}**："
        + ("、".join(f"{k} {v}" for k, v in (oracle.get("errors_by_category") or {}).items()) or "无"))
    lines.append(
        f"- oracle_failures ledger：events {led.get('events', 0)} ｜ unresolved {led.get('unresolved', 0)}"
        f" ｜ exhausted {led.get('exhausted', 0)} ｜ blocked {led.get('blocked', 0)}"
        + (f" ｜ last={_clip(led.get('last_reason'), 100)}" if led.get("last_reason") else ""))
    lines.append(
        f"- activity：calls {act.get('calls', 0)} ｜ errors {act.get('errors', 0)}"
        f" ｜ invalid_args {act.get('invalid_arguments', 0)}"
        f" ｜ no_stable_control {act.get('no_stable_control', 0)}"
        f" ｜ unstable {act.get('unstable', 0)} ｜ exhausted_retry {act.get('exhausted', 0)}"
        f" ｜ stable {act.get('stable', 0)}")
    if act.get("error_reasons"):
        lines.append("  - 错误原因：" + "；".join(
            f"`{_clip(k, 70)}` ×{v}" for k, v in list(act["error_reasons"].items())[:6]))
    lines.append(f"- tool_runs：total {runs.get('total', 0)} ｜ failed {runs.get('failed', 0)}")

    ver = diag.get("verification") if isinstance(diag.get("verification"), Mapping) else {}
    f = ver.get("findings") if isinstance(ver.get("findings"), Mapping) else {}
    att = ver.get("attempts") if isinstance(ver.get("attempts"), Mapping) else {}
    conv = ver.get("conversion") if isinstance(ver.get("conversion"), Mapping) else {}
    gaps = ver.get("gaps") if isinstance(ver.get("gaps"), list) else []
    lines.append("")
    lines.append("## 验证 → Finding 转化")
    lines.append(
        f"- findings {f.get('total', 0)}：verified {f.get('verified', 0)}"
        f"（高/中危 {f.get('high_medium_verified', 0)}/{f.get('high_medium', 0)}）"
        f" ｜impact-proven {f.get('impact_proven', 0)} ｜by_verify={f.get('by_verify_state') or {}}")
    if f.get("fixed_but_unverified"):
        lines.append("  - ⚠ status=fixed 但未 verified："
                     + "、".join(f"#{x.get('finding_id')}({x.get('verify_state')})"
                                for x in f["fixed_but_unverified"]))
    lines.append(
        f"- 验证调用 {att.get('total', 0)}：by_tool={att.get('by_tool') or {}}"
        f" ｜by_outcome={att.get('by_outcome') or {}}")
    lines.append(
        f"- 转化缺口 **{conv.get('gap_count', 0)}**："
        + ("、".join(f"{k} {v}" for k, v in (conv.get("by_kind") or {}).items()) or "无"))
    for g in gaps[:12]:
        lines.append(f"  - `{g.get('kind')}` {_clip(g.get('detail'), 180)}")

    readiness = diag.get("readiness") if isinstance(diag.get("readiness"), Mapping) else {}
    lines.append("")
    lines.append(_tc.render(readiness, max_chars=1000))
    rt = diag.get("runtime_state") if isinstance(diag.get("runtime_state"), Mapping) else {}
    lines.append("")
    lines.append("## 运行时认知设置在库状态")
    iv = rt.get("info_value") if isinstance(rt.get("info_value"), Mapping) else {}
    ipr = rt.get("intent_priority") if isinstance(rt.get("intent_priority"), Mapping) else {}
    ee = rt.get("evidence_events") if isinstance(rt.get("evidence_events"), Mapping) else {}
    pv = rt.get("evidence_events_planner_view") if isinstance(rt.get("evidence_events_planner_view"), Mapping) else {}
    ea = rt.get("evidence_applicability") if isinstance(rt.get("evidence_applicability"), Mapping) else {}
    lines.append(
        f"- info_value：{'present' if iv.get('present') else 'MISSING'}"
        + (f" ｜candidates {iv.get('candidates', 0)} ｜{iv.get('generated_at', '')}" if iv.get("present") else ""))
    lines.append(
        f"- intent_priority：{'present' if ipr.get('present') else 'MISSING'}"
        + (f" ｜场景 {ipr.get('scenario') or '?'}"
           f"（{ipr.get('scenario_label') or '?'}，置信 {ipr.get('confidence', 0)}）"
           f" ｜候选 {ipr.get('candidates', 0)}"
           f" ｜低价值枚举 {(ipr.get('enumeration') or {}).get('count', 0)}"
           if ipr.get("present") else ""))
    lines.append(
        f"- evidence_events：{'present' if ee.get('present') else 'MISSING'}"
        + (f" ｜events {ee.get('event_count', 0)} ｜seq {ee.get('seq', 0)}" if ee.get("present") else ""))
    lines.append(
        f"- evidence_events_planner_view：{'present' if pv.get('present') else 'MISSING'}"
        + (f" ｜events {pv.get('event_count', 0)} ｜seq {pv.get('source_seq', 0)}" if pv.get("present") else ""))
    lines.append(
        f"- evidence_applicability：{'present' if ea.get('present') else 'MISSING'}"
        + (f" ｜summary {ea.get('summary') or {}}" if ea.get("present") else ""))
    safety = diag.get("safety") if isinstance(diag.get("safety"), Mapping) else {}
    if safety:
        sc = safety.get("counts") if isinstance(safety.get("counts"), Mapping) else {}
        sd = safety.get("decisions") if isinstance(safety.get("decisions"), Mapping) else {}
        sw = safety.get("writes") if isinstance(safety.get("writes"), Mapping) else {}
        lines.append("")
        lines.append("## 安全围栏（impact safety fence）")
        if safety.get("error"):
            lines.append(f"- 状态读取失败：{_clip(safety.get('error'), 160)}")
        else:
            lines.append(
                f"- 拦截 **{int(safety.get('blocked_total') or 0)}** 次（"
                + ("、".join(f"{k}={v}" for k, v in sd.items()
                              if k in ("approval_required", "repeat_blocked", "write_burst",
                                       "write_loop", "deny")) or "无")
                + f"）｜ 审批放行 {int(safety.get('approved_total') or 0)}"
                + f" ｜ 单对象 canary {int(safety.get('canary_total') or 0)}")
            lines.append(
                f"- 影响计数：destructive {int(sc.get('destructive') or 0)}"
                f"（已执行 {int(safety.get('destructive_executed') or 0)}）"
                f" ｜ credential-changing {int(sc.get('credential-changing') or 0)}"
                f" ｜ reversible {int(sc.get('reversible') or 0)}"
                f" ｜ 活动授权 {len(safety.get('active_grants') or [])} 条")
            lines.append(
                f"- 写入预算：窗口 {sw.get('window_s', '?')}s ｜ 近期 {sw.get('recent', 0)}"
                f"/{sw.get('burst_limit', '?')} ｜ 同目标上限 {sw.get('same_target_limit', '?')}"
                f" ｜ 累计写入对象 {sw.get('total', 0)}")
            lev = safety.get("last_event") if isinstance(safety.get("last_event"), Mapping) else None
            if lev:
                lines.append(
                    f"- 最近事件：{lev.get('effect') or '?'} · {lev.get('impact') or '-'}"
                    f" · {lev.get('tool') or '?'} {lev.get('kind') or ''}"
                    f" · {_clip(lev.get('target'), 100)}")
    warnings = diag.get("warnings") if isinstance(diag.get("warnings"), list) else []
    if warnings:
        lines.append("")
        lines.append("## 警告")
        lines.extend(f"- {w}" for w in warnings)
    text = "\n".join(x for x in lines if x is not None) + "\n"
    cap = int(max_chars or 0)
    if cap and len(text) > cap:
        text = text[: max(0, cap - 1)].rstrip() + "…"
    return text


async def snapshot(store: Any, task_id: Any, *, persist: bool = False,
                   settings: Any = None, config: Mapping[str, Any] | None = None,
                   nodes: Any = None) -> dict[str, Any]:
    """Collect, optionally persist to ``task.diagnostics.<tid>``, and return."""
    diag = await collect(store, task_id, settings=settings, config=config, nodes=nodes)
    if persist:
        with contextlib.suppress(Exception):
            await store.set_setting(diagnostics_key(diag["task_id"]), diag)
    return diag


# --------------------------------------------------------------------------- #
# read-only CLI
# --------------------------------------------------------------------------- #
class _ReadOnlyStore:
    """Tiny async store facade over a read-only SQLite connection."""

    def __init__(self, path: Path) -> None:
        uri = Path(path).resolve().as_uri() + "?mode=ro"
        self.path = Path(path)
        self.con = sqlite3.connect(uri, uri=True, timeout=10.0)
        self.con.row_factory = sqlite3.Row
        self.con.execute("PRAGMA query_only=ON")

    async def _fetchall(self, sql: str, args: Sequence[Any] = ()) -> list[dict[str, Any]]:
        cur = self.con.execute(sql, tuple(args))
        try:
            return [dict(r) for r in cur.fetchall()]
        finally:
            cur.close()

    async def _fetchone(self, sql: str, args: Sequence[Any] = ()) -> dict[str, Any] | None:
        cur = self.con.execute(sql, tuple(args))
        try:
            row = cur.fetchone()
            return dict(row) if row is not None else None
        finally:
            cur.close()

    async def get_setting(self, key: str, default: Any = None) -> Any:
        row = await self._fetchone("SELECT value FROM settings WHERE key=?", (key,))
        if row is None:
            return default
        raw = row.get("value")
        got = _loads(raw, None)
        return got if got is not None else (raw if raw is not None else default)

    async def get_task(self, task_id: str) -> dict[str, Any]:
        row = await self._fetchone("SELECT * FROM tasks WHERE id=?", (task_id,))
        return row or {}

    def close(self) -> None:
        with contextlib.suppress(Exception):
            self.con.close()


def _default_db() -> Path:
    env = os.environ.get("QSIGHT_DB") or os.environ.get("QS_TASK_DIAGNOSTICS_DB")
    if env:
        return Path(env)
    p = Path("data/qsight.db")
    if p.exists():
        return p
    with contextlib.suppress(Exception):
        from qsight.config import get_settings

        base = getattr(get_settings(), "data_dir", None)
        if base:
            return Path(base) / "qsight.db"
    return p


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m qsight.core.task_diagnostics",
        description="docs/359 task diagnostics: oracle errors, cancellations, verify->finding gaps, readiness")
    parser.add_argument("--db", default=None, help="qsight.db path (default: QSIGHT_DB or data/qsight.db)")
    parser.add_argument("--task", "--task-id", dest="task_id", required=True, help="task id")
    parser.add_argument("--json", action="store_true", help="print the full JSON summary")
    parser.add_argument("--out", default="", help="write output to a file (UTF-8)")
    parser.add_argument("--max-chars", type=int, default=12000, help="text output cap")
    args = parser.parse_args(argv)
    db_path = Path(args.db).expanduser() if args.db else _default_db()
    if not db_path.is_file():
        msg = f"DB 不存在：{db_path}"
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if args.json else msg,
              file=sys.stderr)
        return 2
    store = _ReadOnlyStore(db_path)
    try:
        try:
            diag = asyncio.run(collect(store, args.task_id))
        except Exception as exc:                             # noqa: BLE001
            msg = f"诊断失败：{type(exc).__name__}: {exc}"
            print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if args.json else msg,
                  file=sys.stderr)
            return 1
        if not diag.get("task") and not diag.get("intents", {}).get("total"):
            msg = f"任务不存在：{args.task_id}（db={db_path}）"
            print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if args.json else msg,
                  file=sys.stderr)
            return 2
        text = (json.dumps(diag, ensure_ascii=False, indent=2) if args.json
                else render(diag, max_chars=args.max_chars))
        if args.out:
            out = Path(args.out)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(text, encoding="utf-8")
        print(text)
        return 0
    finally:
        store.close()


if __name__ == "__main__":
    raise SystemExit(main())
