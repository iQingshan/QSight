"""Read-only capability metrics computed from the Store.

This module only *reads* existing rows.  It never writes, migrates, creates
tables or touches task/execution state, so it is safe to call from a GET
endpoint or a benchmark script while tasks are running.

The metrics cover the evidence/capability quality loop (docs/316, docs/317):

* finding verification states and a **precision proxy**;
* quote / proof-level / Proof Object completeness of verified findings;
* stored Proof Object counts and policy verification;
* retest verdicts / statuses;
* hypothesis states and Bayesian posterior aggregates;
* capability ledger states (held / required / closed);
* task-lease counters (same four headline numbers as ``task_leases.metrics``);
* token / tool cost per finding (and per verified finding).

No ground-truth labels exist in the Store, so "precision" is a proxy:
``verified / (verified + not_reproduced + discarded)``.  Pending findings
(``unverified`` / ``candidate`` / ...) and ``suspect`` verdicts are excluded
from that denominator.  Ratios with a zero denominator are returned as
``None`` (not 0.0) so callers can tell "no data" from "zero".
"""

from __future__ import annotations

import contextlib
import json
import math
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any

try:  # Optional: metrics still work if the proof module cannot be imported.
    from qsight.core import proof_object as _proof_object
except Exception:  # pragma: no cover - import should normally succeed
    _proof_object = None

_MIN_PROOF_LEVEL = int(getattr(_proof_object, "MIN_VERIFIED_LEVEL", 3) or 3)

DEFINITIONS: dict[str, str] = {
    "precision_proxy": (
        "verified / (verified + not_reproduced + discarded); ground-truth labels "
        "are unavailable. Pending and suspect findings are excluded."
    ),
    "quote_completeness": (
        "verified findings with non-empty evidence_quotes / verified findings"
    ),
    "proof_level_completeness": (
        f"verified findings with proof_level >= {_MIN_PROOF_LEVEL} / verified findings"
    ),
    "proof_completeness": (
        "verified findings with a stored Proof Object that passes "
        "offline_verify(require_verified=True) / verified findings"
    ),
    "hypothesis_posterior": (
        "mean of finite payload.posterior values in [0, 1] over exploration_nodes "
        "with kind='hypothesis'"
    ),
    "capabilities": (
        "exploration fact nodes with payload.subtype='capability', grouped by "
        "payload.status (default 'held'); held_verified requires payload.verified"
    ),
    "cost": (
        "tokens = tasks.token_used; tool_calls = tool_runs rows; llm_tokens = "
        "llm_records prompt+completion tokens (reported separately, not added)"
    ),
    "leases": (
        "global task_leases snapshot: running/stale active leases, durable queue "
        "size and cumulative recovery events"
    ),
}


# --------------------------------------------------------------------------- #
# small helpers
# --------------------------------------------------------------------------- #
def _ratio(numerator: float, denominator: float) -> float | None:
    try:
        num, den = float(numerator), float(denominator)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(num) or not math.isfinite(den) or den <= 0:
        return None
    return round(num / den, 4)


def _mean(values: list[float]) -> float | None:
    if not values:
        return None
    total = sum(values)
    if not math.isfinite(total):
        return None
    return round(total / len(values), 4)


def _number(value: Any) -> float | None:
    if value is None or isinstance(value, (bool, complex, bytes)):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return number if math.isfinite(number) else None


def _probability(value: Any) -> float | None:
    number = _number(value)
    if number is None or not 0.0 <= number <= 1.0:
        return None
    return number


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "y", "verified"}
    return False


def _payload(raw: Any) -> dict[str, Any]:
    """Best-effort JSON-object decode (payloads may be dicts or strings)."""
    value = raw
    for _ in range(3):
        if isinstance(value, dict):
            return value
        if isinstance(value, str) and value.strip():
            try:
                value = json.loads(value)
            except (TypeError, ValueError):
                return {}
        else:
            return {}
    return value if isinstance(value, dict) else {}


def _dicts(rows: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for row in rows or []:
        try:
            out.append(dict(row))
        except Exception:  # noqa: BLE001 - a malformed row must not break metrics
            continue
    return out


async def _rows(store: Any, sql: str, args: tuple = ()) -> list[dict[str, Any]]:
    """Run a read-only query; missing optional tables/columns yield ``[]``."""
    if store is None:
        return []
    try:
        return _dicts(await store._fetchall(sql, args))
    except Exception:  # noqa: BLE001 - optional table/column, old schema, ...
        return []


def _proof_key(task_id: str) -> str:
    if _proof_object is not None:
        try:
            return _proof_object.proof_setting_key(task_id)
        except Exception:  # noqa: BLE001
            pass
    return f"proof.v2.{str(task_id or '').strip() or '_global'}"


def _proof_stats(raw_doc: Any) -> dict[str, Any]:
    """Count stored Proof Objects and check their verified-proof policy.

    Private ``_linked_findings`` / ``_verified_findings`` sets are used to
    compute per-finding completeness and are stripped from the public output.
    """
    doc = raw_doc
    for _ in range(3):
        if isinstance(doc, str) and doc.strip():
            try:
                doc = json.loads(doc)
            except (TypeError, ValueError):
                doc = None
                break
        else:
            break
    items: list[dict[str, Any]] = []
    if isinstance(doc, dict) and isinstance(doc.get("items"), list):
        items = [it for it in doc["items"] if isinstance(it, dict)]
    stats: dict[str, Any] = {
        "total": len(items), "verified": 0, "with_quotes": 0,
        "with_retests": 0, "with_evidence_refs": 0, "invalid": 0,
        "unlinked": 0, "linked_findings": 0,
    }
    linked: set[int] = set()
    verified_linked: set[int] = set()
    if _proof_object is not None:
        for item in items:
            try:
                proof = _proof_object.proof_from_dict(item)
            except Exception:  # noqa: BLE001 - count corrupt certificates, keep going
                stats["invalid"] += 1
                continue
            try:
                fid = int(getattr(proof, "finding_id", 0) or 0)
            except (TypeError, ValueError):
                fid = 0
            if fid > 0:
                linked.add(fid)
            else:
                stats["unlinked"] += 1
            quotes = getattr(proof, "quotes", None) or []
            if any(str(q).strip() for q in quotes):
                stats["with_quotes"] += 1
            if getattr(proof, "retests", None):
                stats["with_retests"] += 1
            if getattr(proof, "evidence_refs", None):
                stats["with_evidence_refs"] += 1
            try:
                ok = bool(_proof_object.offline_verify(
                    proof, require_verified=True).ok)
            except Exception:  # noqa: BLE001
                ok = False
            if ok:
                stats["verified"] += 1
                if fid > 0:
                    verified_linked.add(fid)
    stats["linked_findings"] = len(linked)
    stats["_linked_findings"] = linked
    stats["_verified_findings"] = verified_linked
    return stats


def _public_proofs(stats: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in stats.items() if not str(k).startswith("_")}


def _lease_summary(lease_rows: list[dict[str, Any]],
                   recovery_rows: list[dict[str, Any]],
                   queue_rows: list[dict[str, Any]],
                   now: float) -> dict[str, Any]:
    running = stale = released = recovered_leases = 0
    for row in lease_rows:
        state = str(row.get("state") or "")
        expires = _number(row.get("expires_at")) or 0.0
        if state == "active":
            if expires > now:
                running += 1
            else:
                stale += 1
        elif state == "released":
            released += 1
        elif state == "recovered":
            recovered_leases += 1
    recovered_events = 0
    for row in recovery_rows:
        try:
            recovered_events += int(row.get("n") or 0)
        except (TypeError, ValueError):
            continue
    return {
        "running": running,
        "stale": stale,
        "queue": len(queue_rows),
        "recovered": recovered_events,
        "active": running + stale,
        "released": released,
        "recovered_leases": recovered_leases,
        "now": now,
    }


# --------------------------------------------------------------------------- #
# per-task item
# --------------------------------------------------------------------------- #
def _task_item(task: dict[str, Any], finding_rows: list[dict[str, Any]],
               hypothesis_rows: list[dict[str, Any]],
               capability_rows: list[dict[str, Any]],
               proofs: dict[str, Any], retest_rows: list[dict[str, Any]],
               tool_row: dict[str, Any] | None, llm_row: dict[str, Any] | None,
               lease_row: dict[str, Any] | None, recoveries: int, queued: bool,
               now: float) -> dict[str, Any]:
    # ---- findings ---------------------------------------------------------
    by_verify: Counter = Counter()
    by_status: Counter = Counter()
    by_impact: Counter = Counter()
    quote_complete = proof_level_complete = 0
    verified_ids: set[int] = set()
    for row in finding_rows:
        state = str(row.get("verify_state") or "unverified").strip() or "unverified"
        by_verify[state] += 1
        by_status[str(row.get("status") or "open").strip() or "open"] += 1
        by_impact[str(row.get("impact_state") or "suspected").strip() or "suspected"] += 1
        if state == "verified":
            try:
                verified_ids.add(int(row.get("id") or 0))
            except (TypeError, ValueError):
                pass
            if str(row.get("evidence_quotes") or "").strip():
                quote_complete += 1
            try:
                if int(row.get("proof_level") or 0) >= _MIN_PROOF_LEVEL:
                    proof_level_complete += 1
            except (TypeError, ValueError):
                pass
    verified = by_verify.get("verified", 0)
    not_reproduced = by_verify.get("not_reproduced", 0)
    discarded = by_verify.get("discarded", 0)
    suspect = by_verify.get("suspect", 0)
    decided = verified + not_reproduced + discarded
    reviewed = decided + suspect
    total = len(finding_rows)
    linked_findings = proofs.get("_linked_findings") or set()
    verified_proof_findings = proofs.get("_verified_findings") or set()
    any_proof_complete = len(verified_ids & linked_findings)
    object_complete = len(verified_ids & verified_proof_findings)
    findings = {
        "total": total,
        "by_verify_state": dict(by_verify),
        "by_status": dict(by_status),
        "by_impact_state": dict(by_impact),
        "verified": verified,
        "not_reproduced": not_reproduced,
        "discarded": discarded,
        "suspect": suspect,
        "reviewed": reviewed,
        "decided": decided,
        "pending": max(0, total - reviewed),
        "precision_proxy": _ratio(verified, decided),
        "quote_complete": quote_complete,
        "quote_completeness": _ratio(quote_complete, verified),
        "proof_level_complete": proof_level_complete,
        "proof_level_completeness": _ratio(proof_level_complete, verified),
        "verified_with_any_proof": any_proof_complete,
        "proof_object_complete": object_complete,
        "proof_completeness": _ratio(object_complete, verified),
    }

    # ---- hypotheses -------------------------------------------------------
    h_by_state: Counter = Counter()
    posteriors: list[float] = []
    priors: list[float] = []
    confidences: list[float] = []
    for row in hypothesis_rows:
        state = str(row.get("state") or "open").strip() or "open"
        h_by_state[state] += 1
        payload = _payload(row.get("payload"))
        posterior = _probability(payload.get("posterior"))
        prior = _probability(payload.get("prior"))
        confidence = _probability(payload.get("confidence"))
        if posterior is not None:
            posteriors.append(posterior)
        if prior is not None:
            priors.append(prior)
        if confidence is not None:
            confidences.append(confidence)
    hypotheses = {
        "total": len(hypothesis_rows),
        "active": h_by_state.get("open", 0) + h_by_state.get("testing", 0),
        "by_state": dict(h_by_state),
        "with_posterior": len(posteriors),
        "mean_posterior": _mean(posteriors),
        "with_prior": len(priors),
        "mean_prior": _mean(priors),
        "with_confidence": len(confidences),
        "mean_confidence": _mean(confidences),
    }

    # ---- capability ledger ------------------------------------------------
    c_by_status: Counter = Counter()
    verified_caps = held_verified = held_unverified = 0
    for row in capability_rows:
        payload = _payload(row.get("payload"))
        if str(payload.get("subtype") or "") != "capability":
            continue
        status = str(payload.get("status") or "held").strip().lower() or "held"
        c_by_status[status] += 1
        is_verified = _truthy(payload.get("verified"))
        if is_verified:
            verified_caps += 1
        if status == "held":
            if is_verified:
                held_verified += 1
            else:
                held_unverified += 1
    cap_total = sum(c_by_status.values())
    held = c_by_status.get("held", 0)
    required = c_by_status.get("required", 0)
    closed = c_by_status.get("closed", 0)
    capabilities = {
        "total": cap_total,
        "held": held,
        "required": required,
        "closed": closed,
        "other": max(0, cap_total - held - required - closed),
        "held_verified": held_verified,
        "held_unverified": held_unverified,
        "verified": verified_caps,
        "by_status": dict(c_by_status),
    }

    # ---- retests ----------------------------------------------------------
    r_by_verdict: Counter = Counter()
    r_by_status: Counter = Counter()
    retested: set[int] = set()
    verified_retested: set[int] = set()
    verified_reproduced: set[int] = set()
    for row in retest_rows:
        try:
            fid = int(row.get("finding_id") or 0)
        except (TypeError, ValueError):
            fid = 0
        verdict = str(row.get("verdict") or "unknown").strip() or "unknown"
        status = str(row.get("status") or "unknown").strip() or "unknown"
        r_by_verdict[verdict] += 1
        r_by_status[status] += 1
        if fid > 0:
            retested.add(fid)
        if fid in verified_ids:
            verified_retested.add(fid)
            if verdict == "reproduced":
                verified_reproduced.add(fid)
    retests = {
        "total": len(retest_rows),
        "by_verdict": dict(r_by_verdict),
        "by_status": dict(r_by_status),
        "reproduced": r_by_verdict.get("reproduced", 0),
        "completed": r_by_status.get("done", 0),
        "running": r_by_status.get("running", 0),
        "findings_retested": len(retested),
        "verified_findings_retested": len(verified_retested),
        "verified_findings_reproduced": len(verified_reproduced),
    }

    # ---- cost -------------------------------------------------------------
    tool = tool_row or {}
    llm = llm_row or {}
    tokens = int(_number(task.get("token_used")) or 0)
    tool_calls = int(_number(tool.get("calls")) or 0)
    tool_failures = int(_number(tool.get("failures")) or 0)
    llm_tokens = int(_number(llm.get("tokens")) or 0)
    llm_calls = int(_number(llm.get("calls")) or 0)
    cost = {
        "tokens": tokens,
        "tool_calls": tool_calls,
        "tool_failures": tool_failures,
        "llm_tokens": llm_tokens,
        "llm_calls": llm_calls,
        "tokens_per_finding": _ratio(tokens, total),
        "tools_per_finding": _ratio(tool_calls, total),
        "tokens_per_verified": _ratio(tokens, verified),
        "tools_per_verified": _ratio(tool_calls, verified),
    }

    # ---- lease (per task) -------------------------------------------------
    lease: dict[str, Any] | None = None
    if lease_row:
        state = str(lease_row.get("state") or "")
        expires = _number(lease_row.get("expires_at")) or 0.0
        lease = {
            "state": state,
            "held": state == "active" and expires > now,
            "expired": state == "active" and expires <= now,
            "owner": str(lease_row.get("owner") or ""),
            "attempt": int(_number(lease_row.get("attempt")) or 0),
            "expires_at": expires,
            "heartbeat_at": _number(lease_row.get("heartbeat_at")) or 0.0,
            "released_at": _number(lease_row.get("released_at")),
            "recovered_at": _number(lease_row.get("recovered_at")),
            "recoveries": int(recoveries),
            "queued": bool(queued),
        }

    return {
        "task_id": str(task.get("id") or ""),
        "title": task.get("title"),
        "status": task.get("status"),
        "created_at": task.get("created_at"),
        "findings": findings,
        "proofs": _public_proofs(proofs),
        "retests": retests,
        "hypotheses": hypotheses,
        "capabilities": capabilities,
        "cost": cost,
        "lease": lease,
    }


# --------------------------------------------------------------------------- #
# aggregate summary
# --------------------------------------------------------------------------- #
def _aggregate(items: list[dict[str, Any]], leases: dict[str, Any]) -> dict[str, Any]:
    f_keys = ("total", "verified", "not_reproduced", "discarded", "suspect",
              "reviewed", "decided", "pending", "quote_complete",
              "proof_level_complete", "verified_with_any_proof",
              "proof_object_complete")
    p_keys = ("total", "verified", "with_quotes", "with_retests",
              "with_evidence_refs", "invalid", "unlinked", "linked_findings")
    r_keys = ("total", "reproduced", "completed", "running",
              "findings_retested", "verified_findings_retested",
              "verified_findings_reproduced")
    c_keys = ("tokens", "tool_calls", "tool_failures", "llm_tokens", "llm_calls")
    cap_keys = ("total", "held", "required", "closed", "other",
                "held_verified", "held_unverified", "verified")
    f = {k: 0 for k in f_keys}
    p = {k: 0 for k in p_keys}
    r = {k: 0 for k in r_keys}
    c = {k: 0 for k in c_keys}
    caps = {k: 0 for k in cap_keys}
    fv: Counter = Counter()
    fs: Counter = Counter()
    fi: Counter = Counter()
    rv: Counter = Counter()
    rs: Counter = Counter()
    hv: Counter = Counter()
    cv: Counter = Counter()
    h_total = h_active = h_post = h_prior = h_conf = 0
    post_sum = prior_sum = conf_sum = 0.0
    for item in items:
        findings = item.get("findings") or {}
        proofs = item.get("proofs") or {}
        retests = item.get("retests") or {}
        hypotheses = item.get("hypotheses") or {}
        capabilities = item.get("capabilities") or {}
        cost = item.get("cost") or {}
        for key in f_keys:
            f[key] += int(findings.get(key) or 0)
        for key in p_keys:
            p[key] += int(proofs.get(key) or 0)
        for key in r_keys:
            r[key] += int(retests.get(key) or 0)
        for key in c_keys:
            c[key] += int(cost.get(key) or 0)
        for key in cap_keys:
            caps[key] += int(capabilities.get(key) or 0)
        fv.update(findings.get("by_verify_state") or {})
        fs.update(findings.get("by_status") or {})
        fi.update(findings.get("by_impact_state") or {})
        rv.update(retests.get("by_verdict") or {})
        rs.update(retests.get("by_status") or {})
        hv.update(hypotheses.get("by_state") or {})
        cv.update(capabilities.get("by_status") or {})
        h_total += int(hypotheses.get("total") or 0)
        h_active += int(hypotheses.get("active") or 0)
        n_post = int(hypotheses.get("with_posterior") or 0)
        n_prior = int(hypotheses.get("with_prior") or 0)
        n_conf = int(hypotheses.get("with_confidence") or 0)
        h_post += n_post
        h_prior += n_prior
        h_conf += n_conf
        post_sum += float(hypotheses.get("mean_posterior") or 0.0) * n_post
        prior_sum += float(hypotheses.get("mean_prior") or 0.0) * n_prior
        conf_sum += float(hypotheses.get("mean_confidence") or 0.0) * n_conf

    findings_summary = {
        **f,
        "by_verify_state": dict(fv),
        "by_status": dict(fs),
        "by_impact_state": dict(fi),
        "precision_proxy": _ratio(f["verified"], f["decided"]),
        "quote_completeness": _ratio(f["quote_complete"], f["verified"]),
        "proof_level_completeness": _ratio(
            f["proof_level_complete"], f["verified"]),
        "proof_completeness": _ratio(
            f["proof_object_complete"], f["verified"]),
    }
    proofs_summary = {**p}
    retests_summary = {**r, "by_verdict": dict(rv), "by_status": dict(rs)}
    hypotheses_summary = {
        "total": h_total,
        "active": h_active,
        "by_state": dict(hv),
        "with_posterior": h_post,
        "mean_posterior": round(post_sum / h_post, 4) if h_post else None,
        "with_prior": h_prior,
        "mean_prior": round(prior_sum / h_prior, 4) if h_prior else None,
        "with_confidence": h_conf,
        "mean_confidence": round(conf_sum / h_conf, 4) if h_conf else None,
    }
    capabilities_summary = {**caps, "by_status": dict(cv)}
    cost_summary = {
        **c,
        "tokens_per_finding": _ratio(c["tokens"], f["total"]),
        "tools_per_finding": _ratio(c["tool_calls"], f["total"]),
        "tokens_per_verified": _ratio(c["tokens"], f["verified"]),
        "tools_per_verified": _ratio(c["tool_calls"], f["verified"]),
    }
    return {
        "tasks": len(items),
        "findings": findings_summary,
        "proofs": proofs_summary,
        "retests": retests_summary,
        "hypotheses": hypotheses_summary,
        "capabilities": capabilities_summary,
        "cost": cost_summary,
        "leases": dict(leases),
    }


# --------------------------------------------------------------------------- #
# public API
# --------------------------------------------------------------------------- #
async def task_metrics(store: Any, task_id: str) -> dict[str, Any]:
    """Return the metrics item for one task (zeros when the task is unknown)."""
    data = await overview(store, limit_tasks=1, task_id=str(task_id or ""))
    if data.get("tasks"):
        return data["tasks"][0]
    return _task_item(
        {"id": str(task_id or ""), "title": None, "status": None},
        [], [], [], _proof_stats(None), [], None, None, None, 0, False, time.time())


async def overview(store: Any, *, limit_tasks: int = 200,
                   task_id: str | None = None) -> dict[str, Any]:
    """Compute capability metrics for recent tasks (or one task).

    Args:
        store: a ``qsight.db.store.Store`` (or a compatible object exposing
            ``_fetchall`` and task read methods).
        limit_tasks: maximum number of most-recent tasks to scan (1..500).
        task_id: restrict to this task; when empty, scan ``limit_tasks`` tasks.

    Returns:
        ``{"generated_at", "task_id", "definitions", "summary", "tasks"}``.
        The summary aggregates all scanned tasks; ``leases`` in the summary is
        always the global lease snapshot.  No write/SQL-DDL is performed.
    """
    now = time.time()
    generated_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    wanted = str(task_id or "").strip()
    tasks: list[dict[str, Any]] = []
    if store is not None:
        if wanted:
            with contextlib.suppress(Exception):
                row = await store.get_task(wanted)
                if row:
                    tasks = [dict(row)]
        else:
            try:
                limit = max(1, min(int(limit_tasks or 200), 500))
            except (TypeError, ValueError):
                limit = 200
            with contextlib.suppress(Exception):
                tasks = _dicts(await store.list_tasks(limit=limit))
    # Drop duplicates / empty ids while preserving the newest-first order.
    seen: set[str] = set()
    clean: list[dict[str, Any]] = []
    for task in tasks:
        tid = str(task.get("id") or "")
        if tid and tid not in seen:
            seen.add(tid)
            clean.append(task)
    tasks = clean
    ids = [str(t["id"]) for t in tasks]
    id_args = tuple(ids)

    f_by: dict[str, list[dict[str, Any]]] = defaultdict(list)
    h_by: dict[str, list[dict[str, Any]]] = defaultdict(list)
    c_by: dict[str, list[dict[str, Any]]] = defaultdict(list)
    ret_by: dict[str, list[dict[str, Any]]] = defaultdict(list)
    proof_by: dict[str, dict[str, Any]] = {}
    tool_by: dict[str, dict[str, Any]] = {}
    llm_by: dict[str, dict[str, Any]] = {}
    lease_by: dict[str, dict[str, Any]] = {}
    rec_by: dict[str, int] = {}
    queued_ids: set[str] = set()

    lease_rows: list[dict[str, Any]] = []
    recovery_rows: list[dict[str, Any]] = []
    queue_rows: list[dict[str, Any]] = []

    # ---- global lease snapshot (tables may not exist yet: read-only) ----
    lease_rows = await _rows(
        store, "SELECT task_id, state, owner, expires_at, attempt,"
               " heartbeat_at, released_at, recovered_at FROM task_leases")
    recovery_rows = await _rows(
        store, "SELECT task_id, COUNT(*) AS n FROM task_lease_recoveries"
               " GROUP BY task_id")
    queue_rows = await _rows(store, "SELECT task_id FROM task_queue")
    lease_by = {str(r.get("task_id") or ""): r for r in lease_rows}
    for row in recovery_rows:
        try:
            rec_by[str(row.get("task_id") or "")] = int(row.get("n") or 0)
        except (TypeError, ValueError):
            continue
    queued_ids = {str(r.get("task_id") or "") for r in queue_rows}

    if ids:
        ph = ",".join("?" * len(ids))
        # ---- findings (fallback for older schemas without proof columns) -----
        frows = await _rows(
            store,
            f"SELECT id, task_id, verify_state, status, impact_state,"
            f" evidence_quotes, proof_level FROM findings"
            f" WHERE task_id IN ({ph}) AND COALESCE(status,'') <> 'merged'", id_args)
        if not frows:
            frows = await _rows(
                store,
                f"SELECT id, task_id, verify_state, status FROM findings"
                f" WHERE task_id IN ({ph}) AND COALESCE(status,'') <> 'merged'", id_args)
        finding_task: dict[int, str] = {}
        for row in frows:
            tid = str(row.get("task_id") or "")
            f_by[tid].append(row)
            try:
                finding_task[int(row.get("id") or 0)] = tid
            except (TypeError, ValueError):
                continue

        # ---- hypotheses ------------------------------------------------------
        for row in await _rows(
                store,
                f"SELECT task_id, state, payload FROM exploration_nodes"
                f" WHERE kind='hypothesis' AND task_id IN ({ph})", id_args):
            h_by[str(row.get("task_id") or "")].append(row)

        # ---- capabilities (JSON1 prefilter, Python fallback) -----------------
        try:
            raw_rows = await store._fetchall(
                f"SELECT task_id, payload FROM exploration_nodes"
                f" WHERE kind='fact' AND task_id IN ({ph})"
                f" AND json_valid(payload)"
                f" AND json_extract(payload,'$.subtype')='capability'", id_args)
            crows = _dicts(raw_rows)
        except Exception:  # noqa: BLE001 - JSON1 unavailable or malformed payload
            crows = await _rows(
                store,
                f"SELECT task_id, payload FROM exploration_nodes"
                f" WHERE kind='fact' AND task_id IN ({ph})", id_args)
        for row in crows:
            c_by[str(row.get("task_id") or "")].append(row)

        # ---- stored proof chains (settings proof.v2.<task>) ------------------
        key_to_tid: dict[str, str] = {}
        for tid in ids:
            key_to_tid[_proof_key(tid)] = tid
        keys = list(key_to_tid)
        key_ph = ",".join("?" * len(keys))
        proof_docs: dict[str, Any] = {}
        for row in await _rows(
                store,
                f"SELECT key, value FROM settings WHERE key IN ({key_ph})",
                tuple(keys)):
            tid = key_to_tid.get(str(row.get("key") or ""))
            if tid is not None:
                proof_docs[tid] = row.get("value")
        for tid in ids:
            proof_by[tid] = _proof_stats(proof_docs.get(tid))

        # ---- retests (task_id may be empty on legacy retest rows) ------------
        retrows = await _rows(
            store,
            "SELECT r.finding_id AS finding_id, r.task_id AS retest_task_id,"
            " r.verdict AS verdict, r.status AS status"
            " FROM retests r LEFT JOIN findings f ON f.id = r.finding_id"
            f" WHERE r.task_id IN ({ph}) OR f.task_id IN ({ph})",
            id_args + id_args)
        scope = set(ids)
        for row in retrows:
            try:
                fid = int(row.get("finding_id") or 0)
            except (TypeError, ValueError):
                fid = 0
            owner = finding_task.get(fid)
            if owner not in scope:
                owner = str(row.get("retest_task_id") or "")
            if owner in scope:
                ret_by[owner].append(row)

        # ---- tool runs / llm records ----------------------------------------
        for row in await _rows(
                store,
                f"SELECT task_id, COUNT(*) AS calls,"
                f" COALESCE(SUM(CASE WHEN ok=0 THEN 1 ELSE 0 END),0) AS failures"
                f" FROM tool_runs WHERE task_id IN ({ph}) GROUP BY task_id",
                id_args):
            tool_by[str(row.get("task_id") or "")] = row
        for row in await _rows(
                store,
                f"SELECT task_id, COUNT(*) AS calls,"
                f" COALESCE(SUM(COALESCE(prompt_tokens,0)"
                f"+COALESCE(completion_tokens,0)),0) AS tokens"
                f" FROM llm_records WHERE task_id IN ({ph}) GROUP BY task_id",
                id_args):
            llm_by[str(row.get("task_id") or "")] = row

    leases = _lease_summary(lease_rows, recovery_rows, queue_rows, now)
    items = [
        _task_item(
            task, f_by.get(tid, []), h_by.get(tid, []), c_by.get(tid, []),
            proof_by.get(tid) or _proof_stats(None), ret_by.get(tid, []),
            tool_by.get(tid), llm_by.get(tid), lease_by.get(tid),
            rec_by.get(tid, 0), tid in queued_ids, now)
        for task in tasks
        for tid in [str(task["id"])]
    ]
    return {
        "generated_at": generated_at,
        "task_id": wanted or None,
        "definitions": dict(DEFINITIONS),
        "summary": _aggregate(items, leases),
        "tasks": items,
    }


__all__ = ["DEFINITIONS", "overview", "task_metrics"]
