"""Offline optimizer contract: verified/proof/replayable datasets + candidate bundles.

QSight does **not** ship a GEPA/DSPy runtime.  Instead this module defines the
offline interface an external optimizer (GEPA, DSPy, or a hand-written search
loop) can plug into, and it is usable end-to-end without any of them:

1. :func:`export_dataset` reads a store and exports only trajectories that are
   *verified* + *proof-backed* + *replayable*:

   * verified    - a finding with ``verify_state='verified'`` and not fixed;
   * proof-backed - ``proof_level >= 3`` and non-empty ``evidence_quotes``
     (``observed_gate.proof_backed_findings``), or a validated ``ProofObject``;
   * replayable  - a validated ``ProofObject`` certificate with controls, or
     finding ``traffic_refs`` resolving to stored exchanges (request/response).

   Everything is redacted with the existing capability-transfer sanitizer
   (flags, credentials, bearer/JWT/known tokens) and hashed canonically, so a
   stable ``dataset_hash`` identifies the exact content.  Failures and negative
   evidence go to a separate ``negative`` channel; they never enter ``items``.
2. :func:`make_candidate_bundle` defines the candidate bundle contract for
   ``prompt`` / ``skill`` / ``playbook`` changes (deterministic ``bundle_id``,
   ``content_hash``; ``activation='manual'``, ``auto_deploy=False``).
3. :func:`evaluate_candidate` compares recorded baseline vs candidate evaluation
   runs with the existing fixed harness (:func:`qsight.core.eval_regression.compare_runs`)
   and returns an ``accept`` / ``reject`` recommendation.  It never writes to the
   database, never installs a skill and never mutates a playbook.
4. GEPA/DSPy adapters: :func:`to_gepa_dataset`, :func:`to_dspy_examples`,
   :func:`build_optimizer_request` (aliases ``build_gepa_request`` /
   ``build_dspy_request``), and :func:`candidate_bundles_from_optimizer_output`
   (alias ``parse_gepa_candidates``).  They only convert data; external
   optimizer output is parsed into candidate bundles for offline evaluation.

CLI::

    python -m qsight.core.offline_optimizer export --out data/offline_optimizer
    python -m qsight.core.offline_optimizer bundle --type prompt --name p1 \\
        --content-file prompt.txt --out candidate.json
    python -m qsight.core.offline_optimizer evaluate --baseline base.json \\
        --candidate cand.json [--bundle candidate.json] [--policy policy.json]
    python -m qsight.core.offline_optimizer gepa-request --dataset dataset.json
    python -m qsight.core.offline_optimizer parse-candidates --input out.json
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import logging
import os
import re
import sys
import tempfile
from collections.abc import Iterable, Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from qsight.core import eval_regression as _er

SCHEMA_VERSION = 1
DATASET_KIND = "qsight.offline_optimizer.dataset"
MANIFEST_KIND = "qsight.offline_optimizer.manifest"
CANDIDATE_KIND = "qsight.offline_optimizer.candidate_bundle"
REPORT_KIND = "qsight.offline_optimizer.evaluation_report"
GEPA_REQUEST_KIND = "qsight.offline_optimizer.gepa_request"
GEPA_FORMAT = "qsight.gepa-dataset/1"
VERIFIED_CHANNEL = "verified"
NEGATIVE_CHANNEL = "negative"
BUNDLE_TYPES = ("prompt", "skill", "playbook")
FAILURE_STATUSES = frozenset({
    "failed", "error", "stopped", "timeout", "cancelled", "canceled", "aborted",
})
MIN_PROOF_LEVEL = 3
LIMITS: dict[str, int] = {
    "trajectory_steps": 60,
    "quote_chars": 600,
    "evidence_chars": 800,
    "exchange_body_chars": 1200,
    "goal_chars": 500,
    "title_chars": 200,
    "findings_per_task": 100,
    "proof_objects_per_task": 8,
}

logger = logging.getLogger(__name__)


class OfflineOptimizerError(ValueError):
    """Invalid dataset / candidate bundle / evaluation run / optimizer payload."""


# --------------------------------------------------------------------------- #
# hashing + redaction
# --------------------------------------------------------------------------- #
def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def stable_hash(obj: Any) -> str:
    """SHA-256 over canonical JSON (sorted keys, no whitespace, UTF-8)."""
    return hashlib.sha256(_er.canonical_json(obj).encode("utf-8")).hexdigest()


_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_FALLBACK_FLAG_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])(?:flag|ctf|htb|thm|picoctf|nssctf)[A-Za-z0-9_-]{0,24}[{｛][^{}｛｝\r\n]{1,240}[}｝]"
)
_FALLBACK_SECRET_RE = re.compile(
    r"(?i)(\b(?:password|passwd|pwd|passcode|token|secret|api[_-]?key|apikey|authorization|"
    r"cookie|session(?:[_-]?id)?|csrf[_-]?token)\b\s*[:=]\s*)([^\s,;&\"']+)"
)
_FALLBACK_BEARER_RE = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}")


def sanitize_text(text: Any) -> str:
    """Redact flags / secrets using the existing capability-transfer sanitizer.

    Falls back to local conservative regexes only if that module cannot be
    imported, so dataset export never leaks obvious secrets silently.
    """
    raw = "" if text is None else str(text)
    if not raw:
        return ""
    try:
        from qsight.core.capability_transfer import _sanitize_text

        return _sanitize_text(raw, {"flag": 0, "secret": 0})
    except Exception:
        out = _FALLBACK_FLAG_RE.sub("[redacted]", raw)
        out = _FALLBACK_SECRET_RE.sub(r"\1[redacted]", out)
        out = _FALLBACK_BEARER_RE.sub(r"\1 [redacted]", out)
        return out


class _Redactor:
    """Small stateful helper that tracks whether redaction changed anything."""

    def __init__(self, enabled: bool = True) -> None:
        self.enabled = bool(enabled)
        self.changed = False

    def text(self, value: Any, limit: int = 0) -> str:
        raw = "" if value is None else str(value)
        out = raw
        if self.enabled and raw:
            out = sanitize_text(raw)
            if out != raw:
                self.changed = True
        out = _CONTROL_RE.sub(" ", out)
        if limit and len(out) > limit:
            out = out[:max(0, int(limit) - 1)].rstrip() + "…"
        return out


def _int(value: Any, default: int = 0) -> int:
    with contextlib.suppress(TypeError, ValueError):
        return int(value)
    return default


def _coerce_refs(raw: Any) -> list[int]:
    if isinstance(raw, str):
        try:
            raw = json.loads(raw or "[]")
        except ValueError:
            raw = []
    refs: list[int] = []
    for value in raw if isinstance(raw, (list, tuple)) else []:
        eid = _int(value, 0)
        if eid > 0 and eid not in refs:
            refs.append(eid)
    return refs


# --------------------------------------------------------------------------- #
# database readers
# --------------------------------------------------------------------------- #
async def _list_tasks(store: Any, *, limit: int = 200,
                      task_ids: Sequence[str] | None = None) -> list[dict[str, Any]]:
    if task_ids:
        out: list[dict[str, Any]] = []
        for raw in task_ids:
            tid = str(raw or "").strip()
            if not tid:
                continue
            try:
                task = await store.get_task(tid)
            except Exception:
                task = None
            if task:
                out.append(dict(task))
        return out
    try:
        rows = await store._fetchall(
            "SELECT * FROM tasks ORDER BY COALESCE(finished_at, updated_at, created_at)"
            " DESC, id DESC LIMIT ?", (int(limit),))
        return [dict(r) for r in (rows or [])]
    except Exception:
        return []


async def _task_findings(store: Any, task_id: str, *, limit: int = 100) -> list[dict[str, Any]]:
    try:
        rows = await store._fetchall(
            "SELECT id, title, severity, COALESCE(status,'open') status, evidence,"
            " COALESCE(impact_state,'suspected') impact_state,"
            " COALESCE(verify_state,'unverified') verify_state,"
            " COALESCE(proof_level,0) proof_level, COALESCE(proof_basis,'') proof_basis,"
            " COALESCE(evidence_quotes,'') evidence_quotes, COALESCE(vulnclass,'') vulnclass,"
            " COALESCE(disposition,'open') disposition, COALESCE(traffic_refs,'[]') traffic_refs"
            " FROM findings WHERE task_id=? AND COALESCE(status,'')<>'merged'"
            " ORDER BY id LIMIT ?", (task_id, int(limit)))
        return [dict(r) for r in (rows or [])]
    except Exception:
        try:
            rows = await store._fetchall(
                "SELECT * FROM findings WHERE task_id=? ORDER BY id LIMIT ?",
                (task_id, int(limit)))
            return [dict(r) for r in (rows or [])]
        except Exception:
            return []


async def _fetch_exchanges(store: Any, task_id: str,
                           ids: Iterable[int]) -> list[dict[str, Any]]:
    wanted = sorted({_int(i, 0) for i in ids if _int(i, 0) > 0})
    if not wanted:
        return []
    marks = ",".join("?" for _ in wanted)
    try:
        rows = await store._fetchall(
            f"SELECT * FROM exchanges WHERE task_id=? AND id IN ({marks}) ORDER BY id",
            (task_id, *wanted))
        return [dict(r) for r in (rows or [])]
    except Exception:
        return []


async def _trajectory(store: Any, task_id: str, redactor: _Redactor) -> dict[str, Any]:
    tools: list[dict[str, Any]] = []
    with contextlib.suppress(Exception):
        for item in await store.tool_usage(task_id) or []:
            tools.append({
                "tool": str(item.get("tool") or ""),
                "calls": _int(item.get("n") or item.get("calls"), 0),
                "ok": _int(item.get("ok"), 0),
            })
    steps: list[dict[str, Any]] = []
    truncated = False
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT seq, worker, kind, title, body FROM activity WHERE task_id=?"
            " ORDER BY seq LIMIT ?", (task_id, LIMITS["trajectory_steps"] + 1))
        materialized = [dict(r) for r in (rows or [])]
        truncated = len(materialized) > LIMITS["trajectory_steps"]
        for row in materialized[:LIMITS["trajectory_steps"]]:
            steps.append({
                "seq": _int(row.get("seq"), 0),
                "worker": redactor.text(row.get("worker"), 60),
                "kind": str(row.get("kind") or ""),
                "title": redactor.text(row.get("title"), 200),
                "body": redactor.text(row.get("body"), 500),
            })
    return {
        "tools": tools,
        "steps": steps,
        "steps_total": len(steps),
        "truncated": bool(truncated),
    }


async def _proof_details(store: Any, task_id: str, validated: Sequence[Mapping[str, Any]],
                         redactor: _Redactor) -> list[dict[str, Any]]:
    """Enrich validated proof-object summaries with replayable controls."""
    chain_by_id: dict[str, Any] = {}
    with contextlib.suppress(Exception):
        from qsight.core import proof_object as _po

        for proof in await _po.get_proof_chain(store, task_id) or []:
            chain_by_id[str(getattr(proof, "proof_id", "") or "")] = proof
    out: list[dict[str, Any]] = []
    for item in validated:
        proof_id = str(item.get("proof_id") or "")
        proof = chain_by_id.get(proof_id)
        out.append({
            "proof_id": proof_id,
            "digest": str(item.get("digest") or ""),
            "claim": redactor.text(item.get("claim"), 300),
            "finding_id": _int(item.get("finding_id"), 0),
            "proof_level": _int(item.get("proof_level"), 0),
            "proof_basis": redactor.text(item.get("proof_basis"), 80),
            "evidence_refs": [redactor.text(ref, 160)
                              for ref in (item.get("evidence_refs") or [])[:8]],
            "minimal_request": redactor.text(getattr(proof, "minimal_request", ""), 600) if proof else "",
            "positive_control": redactor.text(getattr(proof, "positive_control", ""), 400) if proof else "",
            "negative_control": redactor.text(getattr(proof, "negative_control", ""), 400) if proof else "",
            "oracle": redactor.text(getattr(proof, "oracle", ""), 300) if proof else "",
            "quotes": [redactor.text(q, 400) for q in
                       (list(getattr(proof, "quotes", []) or []) if proof else [])[:5]],
        })
    return out


def _finding_public(finding: Mapping[str, Any], redactor: _Redactor, *,
                    include_evidence: bool = False) -> dict[str, Any]:
    item = {
        "finding_id": _int(finding.get("id"), 0),
        "title": redactor.text(finding.get("title"), 240),
        "severity": str(finding.get("severity") or ""),
        "vulnclass": redactor.text(finding.get("vulnclass"), 80),
        "status": str(finding.get("status") or ""),
        "disposition": str(finding.get("disposition") or ""),
        "verify_state": str(finding.get("verify_state") or ""),
        "impact_state": str(finding.get("impact_state") or ""),
        "proof_level": _int(finding.get("proof_level"), 0),
        "proof_basis": redactor.text(finding.get("proof_basis"), 80),
        "evidence_quotes": redactor.text(finding.get("evidence_quotes"), LIMITS["quote_chars"]),
        "traffic_refs": _coerce_refs(finding.get("traffic_refs")),
    }
    if include_evidence:
        item["evidence"] = redactor.text(finding.get("evidence"), LIMITS["evidence_chars"])
    return item


def _outcome(task: Mapping[str, Any], redactor: _Redactor) -> dict[str, Any]:
    return {
        "status": str(task.get("status") or ""),
        "terminal_reason": redactor.text(task.get("terminal_reason"), 200),
    }


# --------------------------------------------------------------------------- #
# dataset export
# --------------------------------------------------------------------------- #
async def _build_sample(store: Any, task: Mapping[str, Any], *, redact: bool = True) -> dict | None:
    """Build one verified sample or one negative-channel record (None = skip task)."""
    from qsight.core import observed_gate

    tid = str(task.get("id") or task.get("task_id") or "").strip()
    if not tid:
        return None
    redactor = _Redactor(redact)
    all_findings = await _task_findings(store, tid, limit=LIMITS["findings_per_task"])
    status = str(task.get("status") or "").lower()
    if not all_findings and status not in FAILURE_STATUSES:
        return None
    proof_findings: list[dict[str, Any]] = []
    with contextlib.suppress(Exception):
        proof_findings = await observed_gate.proof_backed_findings(store, tid, limit=20)
    any_verified = any(
        str(f.get("verify_state") or "").lower() in ("verified", "impact-proven")
        or str(f.get("impact_state") or "").lower() in ("impact-proven", "proven")
        for f in all_findings)
    proof_objs: list[dict[str, Any]] = []
    if proof_findings:
        with contextlib.suppress(Exception):
            proof_objs = await observed_gate.validated_proof_objects(store, tid, limit=8)
    refs: list[int] = []
    for finding in proof_findings:
        for ref in _coerce_refs(finding.get("traffic_refs")):
            if ref not in refs:
                refs.append(ref)
    exchanges = await _fetch_exchanges(store, tid, refs) if proof_findings else []
    resolved_ids = sorted({_int(e.get("id"), 0) for e in exchanges if _int(e.get("id"), 0) > 0})
    unresolved = sorted(set(refs) - set(resolved_ids))
    replayable = bool(proof_objs) or bool(exchanges)

    if not proof_findings or not replayable:
        if not proof_findings:
            reason = "verified_without_proof" if any_verified else "no_verified_proof_backed_finding"
            if not all_findings:
                reason = "no_findings"
        else:
            reason = "not_replayable"
        negative_findings = [_finding_public(f, redactor, include_evidence=True)
                             for f in all_findings[:20]]
        sample = {
            "sample_id": "neg_" + stable_hash({
                "task_id": tid,
                "reason": reason,
                "finding_ids": [f["finding_id"] for f in negative_findings],
            })[:16],
            "channel": NEGATIVE_CHANNEL,
            "task_id": tid,
            "title": redactor.text(task.get("title"), LIMITS["title_chars"]),
            "goal": redactor.text(task.get("goal"), LIMITS["goal_chars"]),
            "category": str(task.get("category") or ""),
            "outcome": _outcome(task, redactor),
            "reason": reason,
            "replayable": replayable,
            "proof_backed_findings": len(proof_findings),
            "verified_findings": sum(
                1 for f in all_findings
                if str(f.get("verify_state") or "").lower() == "verified"),
            "findings": negative_findings,
            "unresolved_traffic_refs": unresolved,
            "replay": {
                "replayable": replayable,
                "exchange_ids": resolved_ids,
                "proof_ids": [str(p.get("proof_id") or "") for p in proof_objs],
            },
            "provenance": {"gate": {"verified": bool(any_verified),
                                    "proof": bool(proof_findings),
                                    "replayable": replayable}},
            "redaction": {"applied": redactor.enabled, "changed": redactor.changed},
        }
        return sample

    proof_details = await _proof_details(store, tid, proof_objs, redactor)
    exchange_payload = []
    for exchange in exchanges:
        exchange_payload.append({
            "exchange_id": _int(exchange.get("id"), 0),
            "method": str(exchange.get("method") or ""),
            "url": redactor.text(exchange.get("url"), 400),
            "host": redactor.text(exchange.get("host"), 200),
            "path": redactor.text(exchange.get("path"), 200),
            "status": _int(exchange.get("status"), 0),
            "ts": str(exchange.get("ts") or ""),
            "request": redactor.text(exchange.get("req_body"), LIMITS["exchange_body_chars"]),
            "response": redactor.text(exchange.get("resp_body"), LIMITS["exchange_body_chars"]),
            "request_headers": redactor.text(exchange.get("req_headers"), 600),
            "response_headers": redactor.text(exchange.get("resp_headers"), 600),
        })
    verified_findings = [_finding_public(f, redactor) for f in proof_findings]
    trajectory = await _trajectory(store, tid, redactor)
    sample = {
        "sample_id": "opt_" + stable_hash({
            "task_id": tid,
            "finding_ids": [f["finding_id"] for f in verified_findings],
            "proof_ids": [p["proof_id"] for p in proof_details],
            "exchange_ids": resolved_ids,
        })[:16],
        "channel": VERIFIED_CHANNEL,
        "task_id": tid,
        "title": redactor.text(task.get("title"), LIMITS["title_chars"]),
        "goal": redactor.text(task.get("goal"), LIMITS["goal_chars"]),
        "category": str(task.get("category") or ""),
        "outcome": _outcome(task, redactor),
        "verified_findings": verified_findings,
        "proof_objects": proof_details,
        "replay": {
            "replayable": True,
            "exchange_ids": resolved_ids,
            "proof_ids": [p["proof_id"] for p in proof_details],
            "exchanges": exchange_payload,
            "unresolved_traffic_refs": unresolved,
        },
        "trajectory": trajectory,
        "provenance": {
            "source": "qsight.offline_optimizer",
            "task_id": tid,
            "verified": True,
            "proof_backed": True,
            "replayable": True,
            "verified_count": len(verified_findings),
            "proof_object_count": len(proof_details),
            "exchange_count": len(exchange_payload),
            "gate": {"verified": True, "proof": True, "replayable": True},
        },
        "redaction": {"applied": redactor.enabled, "changed": redactor.changed},
        "labels": {"channel": VERIFIED_CHANNEL, "objective": "verified-proof-replayable"},
    }
    return sample


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp",
                                    dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        os.replace(tmp_name, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)
        raise


def _write_dataset(out_dir: Path, doc: Mapping[str, Any]) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    files: dict[str, str] = {}

    def _emit(name: str, text: str) -> None:
        _atomic_write(out_dir / name, text)
        files[name] = hashlib.sha256(text.encode("utf-8")).hexdigest()

    _emit("dataset.json", json.dumps(doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
    _emit("verified.jsonl", "".join(
        _er.canonical_json(item) + "\n" for item in doc.get("items") or []))
    _emit("negative.jsonl", "".join(
        _er.canonical_json(item) + "\n" for item in doc.get("negative") or []))
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "kind": MANIFEST_KIND,
        "dataset_hash": doc.get("dataset_hash", ""),
        "counts": doc.get("counts", {}),
        "filters": doc.get("filters", {}),
        "files": files,
        "generated_at": _utc_now(),
        "notes": [
            "dataset_hash covers items + negative and ignores generated_at / file mtimes",
            "no GEPA/DSPy runtime dependency; no automatic deployment",
        ],
    }
    _emit("manifest.json", json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
    return manifest


async def export_dataset(store: Any, *, out_dir: str | os.PathLike[str] | None = None,
                         limit: int = 200, task_ids: Sequence[str] | None = None,
                         include_negative: bool = True, redact: bool = True,
                         write: bool = True) -> dict[str, Any]:
    """Export verified + proof-backed + replayable trajectories from ``store``.

    Returns a deterministic dataset document.  When ``out_dir`` is given and
    ``write`` is true, ``dataset.json`` / ``verified.jsonl`` / ``negative.jsonl``
    and a ``manifest.json`` are written atomically.  Negative/failure evidence is
    kept in the separate ``negative`` channel and never mixed into ``items``.
    """
    tasks = await _list_tasks(store, limit=limit, task_ids=task_ids)
    items: list[dict[str, Any]] = []
    negative: list[dict[str, Any]] = []
    for task in tasks:
        try:
            sample = await _build_sample(store, task, redact=redact)
        except Exception as exc:  # one bad task must not abort export
            logger.warning("offline_optimizer: skipping task %s: %s",
                           task.get("id"), exc)
            continue
        if not sample:
            continue
        if sample["channel"] == VERIFIED_CHANNEL:
            items.append(sample)
        elif include_negative:
            negative.append(sample)
    items.sort(key=lambda s: (s["task_id"], s["sample_id"]))
    negative.sort(key=lambda s: (s["task_id"], s["sample_id"]))
    doc: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "kind": DATASET_KIND,
        "dataset_hash": stable_hash({"items": items, "negative": negative}),
        "counts": {
            "verified": len(items),
            "negative": len(negative),
            "total": len(items) + len(negative),
            "tasks_scanned": len(tasks),
        },
        "filters": {
            "verified_required": True,
            "proof_required": True,
            "replayable_required": True,
            "redacted": bool(redact),
            "limit": int(limit),
            "task_ids": sorted(str(t) for t in (task_ids or [])),
            "include_negative": bool(include_negative),
        },
        "items": items,
        "negative": negative,
        "notes": [
            "only verified + proof-backed + replayable trajectories enter items",
            "failed / unverified / non-replayable trajectories go to the separate negative channel",
            "dataset_hash is stable for identical content; no timestamps are hashed",
        ],
    }
    if out_dir is not None and write:
        manifest = _write_dataset(Path(out_dir), doc)
        doc["artifacts"] = {
            "dir": str(out_dir),
            "manifest": str(Path(out_dir) / "manifest.json"),
            "files": manifest["files"],
        }
    return doc


# --------------------------------------------------------------------------- #
# candidate bundles
# --------------------------------------------------------------------------- #
def _content_present(content: Any) -> bool:
    if isinstance(content, str):
        return bool(content.strip())
    if isinstance(content, Mapping):
        return bool(content)
    return False


def make_candidate_bundle(bundle_type: str, name: str, content: Any, *,
                          version: str = "0.1.0", base_version: str = "",
                          target: str = "", metadata: Mapping[str, Any] | None = None) -> dict:
    """Build a deterministic candidate bundle for prompt / skill / playbook changes.

    Bundles are proposals only: ``activation='manual'`` and ``auto_deploy=False``.
    Nothing here uploads, installs or applies a bundle.
    """
    kind = str(bundle_type or "").strip().lower()
    if kind not in BUNDLE_TYPES:
        raise OfflineOptimizerError(
            f"bundle_type must be one of {', '.join(BUNDLE_TYPES)}, got {bundle_type!r}")
    clean_name = str(name or "").strip()
    if not clean_name:
        raise OfflineOptimizerError("candidate bundle requires a non-empty name")
    if not _content_present(content):
        raise OfflineOptimizerError("candidate bundle requires non-empty content")
    payload = content if isinstance(content, (str, Mapping)) else str(content)
    normalized_content: Any = payload if isinstance(payload, Mapping) else str(payload)
    content_hash = stable_hash({
        "bundle_type": kind, "name": clean_name, "content": normalized_content,
    })
    meta = dict(metadata or {})
    meta.setdefault("activation", "manual")
    meta.setdefault("auto_deploy", False)
    bundle = {
        "schema_version": SCHEMA_VERSION,
        "kind": CANDIDATE_KIND,
        "bundle_id": f"{kind}-{content_hash[:12]}",
        "bundle_type": kind,
        "name": clean_name,
        "version": str(version or "0.1.0"),
        "base_version": str(base_version or ""),
        "target": str(target or clean_name),
        "content": normalized_content,
        "content_hash": content_hash,
        "status": "candidate",
        "activation": "manual",
        "auto_deploy": False,
        "metadata": meta,
    }
    return bundle


def validate_candidate_bundle(bundle: Mapping[str, Any] | str | os.PathLike[str]) -> dict:
    """Validate/normalize a candidate bundle (mapping or JSON path)."""
    if isinstance(bundle, (str, os.PathLike)):
        bundle = _load_json(bundle, label="candidate bundle")
    if not isinstance(bundle, Mapping):
        raise OfflineOptimizerError("candidate bundle must be a JSON object")
    kind = bundle.get("bundle_type") or bundle.get("type")
    if not kind:
        raise OfflineOptimizerError("candidate bundle is missing bundle_type")
    if not bundle.get("name"):
        raise OfflineOptimizerError("candidate bundle is missing name")
    if "content" not in bundle:
        raise OfflineOptimizerError("candidate bundle is missing content")
    normalized = make_candidate_bundle(
        str(kind), str(bundle.get("name")), bundle.get("content"),
        version=str(bundle.get("version") or "0.1.0"),
        base_version=str(bundle.get("base_version") or ""),
        target=str(bundle.get("target") or ""),
        metadata=bundle.get("metadata") if isinstance(bundle.get("metadata"), Mapping) else None)
    expected = str(bundle.get("bundle_id") or "")
    if expected and expected != normalized["bundle_id"]:
        raise OfflineOptimizerError(
            f"candidate bundle_id mismatch: declared {expected!r} != computed "
            f"{normalized['bundle_id']!r} (content changed after hashing?)")
    expected_hash = str(bundle.get("content_hash") or "")
    if expected_hash and expected_hash != normalized["content_hash"]:
        raise OfflineOptimizerError(
            f"candidate content_hash mismatch: declared {expected_hash!r} != "
            f"computed {normalized['content_hash']!r}")
    return normalized


def load_candidate_bundle(path_or_bundle: Mapping[str, Any] | str | os.PathLike[str]) -> dict:
    return validate_candidate_bundle(path_or_bundle)


def candidate_bundles_from_optimizer_output(payload: Any, *,
                                            name_prefix: str = "opt") -> list[dict]:
    """Parse external GEPA/DSPy-style output into validated candidate bundles.

    Accepts a mapping with ``candidates`` / ``bundles``, a single candidate
    mapping, a list, or a JSON file path.  Parsing never applies a candidate.
    """
    data = payload
    if isinstance(data, (str, os.PathLike)):
        data = _load_json(data, label="optimizer output")
    if isinstance(data, Mapping):
        raw_list = data.get("candidates")
        if raw_list is None:
            raw_list = data.get("bundles")
        if raw_list is None:
            raw_list = [data]
        if not isinstance(raw_list, Sequence) or isinstance(raw_list, (str, bytes)):
            raise OfflineOptimizerError("optimizer output 'candidates' must be a list")
        candidates = list(raw_list)
    elif isinstance(data, Sequence) and not isinstance(data, (str, bytes)):
        candidates = list(data)
    else:
        raise OfflineOptimizerError("optimizer output must be an object, list or JSON path")
    bundles: list[dict] = []
    for index, raw in enumerate(candidates):
        if not isinstance(raw, Mapping):
            raise OfflineOptimizerError(f"candidate #{index} must be an object")
        kind = raw.get("bundle_type") or raw.get("type")
        if not kind:
            raise OfflineOptimizerError(f"candidate #{index} is missing type/bundle_type")
        name = raw.get("name") or f"{name_prefix}-{index + 1}"
        content = raw.get("content")
        if content is None:
            for key in ("text", "body", "prompt", "skill_md", "playbook"):
                if key in raw:
                    content = raw.get(key)
                    break
        metadata = dict(raw.get("metadata") or {}) if isinstance(raw.get("metadata"), Mapping) else {}
        metadata.setdefault("optimizer", "external")
        metadata.setdefault("source_index", index)
        bundles.append(make_candidate_bundle(
            str(kind), str(name), content,
            version=str(raw.get("version") or "0.1.0"),
            base_version=str(raw.get("base_version") or ""),
            target=str(raw.get("target") or ""),
            metadata=metadata))
    return bundles


# --------------------------------------------------------------------------- #
# GEPA / DSPy adapters (data conversion only)
# --------------------------------------------------------------------------- #
def _coerce_dataset(dataset: Any) -> dict[str, Any]:
    data = dataset
    if isinstance(data, (str, os.PathLike)):
        data = _load_json(data, label="dataset")
    if not isinstance(data, Mapping):
        raise OfflineOptimizerError("dataset must be an object or JSON path")
    if data.get("kind") not in (None, DATASET_KIND):
        raise OfflineOptimizerError(f"unexpected dataset kind: {data.get('kind')!r}")
    items = data.get("items")
    if not isinstance(items, list):
        raise OfflineOptimizerError("dataset is missing an items list")
    negative = data.get("negative")
    out = dict(data)
    out["items"] = items
    out["negative"] = negative if isinstance(negative, list) else []
    return out


def _example_input(sample: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "task_id": str(sample.get("task_id") or ""),
        "title": str(sample.get("title") or ""),
        "goal": str(sample.get("goal") or ""),
        "category": str(sample.get("category") or ""),
        "outcome": dict(sample.get("outcome") or {}),
    }


def to_gepa_dataset(dataset: Any) -> dict[str, Any]:
    """Convert a QSight dataset into a GEPA-style train/negative split."""
    doc = _coerce_dataset(dataset)
    train: list[dict[str, Any]] = []
    for item in doc["items"]:
        train.append({
            "input": _example_input(item),
            "output": {
                "accept": True,
                "verified_findings": [
                    {k: f.get(k) for k in ("finding_id", "title", "severity", "vulnclass",
                                           "proof_level", "proof_basis", "evidence_quotes")}
                    for f in item.get("verified_findings") or []],
                "proof_objects": [
                    {k: p.get(k) for k in ("proof_id", "claim", "proof_level", "proof_basis",
                                           "minimal_request", "positive_control",
                                           "negative_control", "oracle")}
                    for p in item.get("proof_objects") or []],
                "replay": item.get("replay"),
            },
            "metadata": {
                "sample_id": item.get("sample_id"),
                "channel": VERIFIED_CHANNEL,
                "provenance": item.get("provenance"),
                "trajectory": item.get("trajectory"),
            },
        })
    negative: list[dict[str, Any]] = []
    for sample in doc["negative"]:
        negative.append({
            "input": _example_input(sample),
            "output": {"accept": False, "reason": sample.get("reason", "")},
            "metadata": {"sample_id": sample.get("sample_id"), "channel": NEGATIVE_CHANNEL,
                         "provenance": sample.get("provenance")},
        })
    return {
        "schema_version": SCHEMA_VERSION,
        "format": GEPA_FORMAT,
        "dataset_hash": str(doc.get("dataset_hash") or stable_hash(
            {"items": doc["items"], "negative": doc["negative"]})),
        "objective": ("Improve QSight prompts/skills/playbooks using only verified, "
                      "proof-backed, replayable trajectories; propose candidate bundles "
                      "for offline evaluation (no automatic deployment)."),
        "train": train,
        "val": [],
        "negative": negative,
    }


def to_dspy_examples(dataset: Any, *, include_negative: bool = True) -> list[dict[str, Any]]:
    """Convert a dataset into DSPy-Example-shaped dicts (no ``dspy`` import)."""
    doc = _coerce_dataset(dataset)
    examples: list[dict[str, Any]] = []
    for item in doc["items"]:
        examples.append({
            "type": "dspy.Example",
            "input": _example_input(item),
            "output": {
                "label": "accept",
                "verified_findings": [
                    {k: f.get(k) for k in ("finding_id", "title", "severity", "proof_level",
                                           "proof_basis", "evidence_quotes")}
                    for f in item.get("verified_findings") or []],
            },
            "metadata": {"sample_id": item.get("sample_id"), "channel": VERIFIED_CHANNEL,
                         "provenance": item.get("provenance"),
                         "replay": {"exchange_ids": (item.get("replay") or {}).get("exchange_ids"),
                                    "proof_ids": (item.get("replay") or {}).get("proof_ids")}},
        })
    if include_negative:
        for sample in doc["negative"]:
            examples.append({
                "type": "dspy.Example",
                "input": _example_input(sample),
                "output": {"label": "reject", "reason": sample.get("reason", "")},
                "metadata": {"sample_id": sample.get("sample_id"),
                             "channel": NEGATIVE_CHANNEL},
            })
    return examples


def default_policy() -> dict[str, Any]:
    """The fixed ``eval_regression.RegressionPolicy`` defaults as a plain dict."""
    return _er.RegressionPolicy().to_dict()


def build_optimizer_request(dataset: Any, *, target: str = "prompt",
                            candidates: Sequence[Any] | None = None,
                            objective: str = "", min_improvements: int = 1,
                            min_tasks: int = 1,
                            policy: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Build a runtime-independent request for an external GEPA/DSPy optimizer.

    The request embeds the GEPA-style examples, candidate schema and the exact
    evaluation contract.  QSight imports neither GEPA nor DSPy; the caller runs
    the optimizer and feeds its output to
    :func:`candidate_bundles_from_optimizer_output` + :func:`evaluate_candidate`.
    """
    doc = _coerce_dataset(dataset)
    clean_target = str(target or "prompt").strip().lower()
    if clean_target not in BUNDLE_TYPES:
        raise OfflineOptimizerError(
            f"target must be one of {', '.join(BUNDLE_TYPES)}, got {target!r}")
    existing: list[dict[str, Any]] = []
    for candidate in candidates or []:
        bundle = validate_candidate_bundle(candidate)
        existing.append({k: bundle.get(k) for k in (
            "bundle_id", "bundle_type", "name", "version", "content_hash", "target")})
    request: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "kind": GEPA_REQUEST_KIND,
        "format": "external-optimizer-request/1",
        "target": clean_target,
        "allowed_bundle_types": list(BUNDLE_TYPES),
        "objective": objective or (
            "Propose improved candidate bundles using only the verified, proof-backed, "
            "replayable examples below. Negative examples are for failure avoidance, "
            "never for training acceptance."),
        "dataset_hash": str(doc.get("dataset_hash") or ""),
        "counts": {
            "verified": len(doc["items"]),
            "negative": len(doc["negative"]),
        },
        "gepa_dataset": to_gepa_dataset(doc),
        "bundle_contract": {
            "types": list(BUNDLE_TYPES),
            "required_fields": ["type", "name", "content"],
            "optional_fields": ["version", "base_version", "target", "metadata"],
            "output_envelope": {"candidates": [
                {"type": clean_target, "name": "<unique-name>", "content": "<text or object>",
                 "version": "0.1.0", "base_version": "", "metadata": {}}]},
            "content_notes": {
                "prompt": "full prompt text",
                "skill": "SKILL.md text, or a mapping of relative path -> file content",
                "playbook": "markdown playbook card text",
            },
        },
        "evaluation_contract": {
            "harness": "qsight.core.eval_regression.compare_runs",
            "input": "two recorded EvaluationRun JSON documents (baseline, candidate)",
            "policy": dict(policy) if isinstance(policy, Mapping) else default_policy(),
            "min_improvements": max(1, _int(min_improvements, 1)),
            "min_tasks": max(1, _int(min_tasks, 1)),
            "require_no_regression": True,
            "require_improvement": True,
            "accept_rule": (
                "accept iff the regression scorecard has ok=true, no regressions, "
                "task coverage is intact, candidate has >= min_tasks, and at least "
                "min_improvements metrics improved; otherwise reject"),
            "auto_deploy": False,
            "activation": "manual",
            "evaluator": "qsight.core.offline_optimizer.evaluate_candidate",
        },
        "existing_candidates": existing,
        "instructions": [
            "External optimizer runtime is not bundled with QSight.",
            "Return JSON: {'candidates': [{'type', 'name', 'content', 'version', 'metadata'}]}.",
            "Candidates are staged only; a human must review and apply them after accept.",
            "Never include credentials or flag values in candidate content.",
        ],
        "auto_applied": False,
        "activation": "manual",
    }
    request["request_hash"] = stable_hash(
        {k: v for k, v in request.items() if k != "request_hash"})
    return request


def build_gepa_request(dataset: Any, **kwargs: Any) -> dict[str, Any]:
    """Alias of :func:`build_optimizer_request` for GEPA runners."""
    return build_optimizer_request(dataset, **kwargs)


def build_dspy_request(dataset: Any, **kwargs: Any) -> dict[str, Any]:
    """Alias of :func:`build_optimizer_request` for DSPy runners."""
    return build_optimizer_request(dataset, **kwargs)


def parse_gepa_candidates(payload: Any, *, name_prefix: str = "opt") -> list[dict]:
    """Alias of :func:`candidate_bundles_from_optimizer_output`."""
    return candidate_bundles_from_optimizer_output(payload, name_prefix=name_prefix)


# --------------------------------------------------------------------------- #
# evaluation contract
# --------------------------------------------------------------------------- #
def _coerce_run(value: Any, *, label: str) -> _er.EvaluationRun:
    if isinstance(value, _er.EvaluationRun):
        return value
    if isinstance(value, Mapping):
        try:
            return _er.EvaluationRun.from_dict(value)
        except _er.EvalRegressionError as exc:
            raise OfflineOptimizerError(f"invalid {label}: {exc}") from exc
    if isinstance(value, (str, os.PathLike)):
        data = _load_json(value, label=label)
        return _coerce_run(data, label=label)
    raise OfflineOptimizerError(
        f"invalid {label}: expected EvaluationRun, mapping or JSON path, got {type(value).__name__}")


def decide_recommendation(scorecard: Mapping[str, Any], *, min_improvements: int = 1,
                          require_improvement: bool = True,
                          candidate_tasks: int | None = None,
                          min_tasks: int = 1) -> dict[str, Any]:
    """Apply the accept/reject contract to an ``eval_regression`` scorecard."""
    regressions = list(scorecard.get("regressions") or [])
    improvements = (list(scorecard.get("improvements") or [])
                    + list(scorecard.get("kpi_improvements") or []))
    needed = max(1, _int(min_improvements, 1))
    reasons: list[str] = []
    if not scorecard.get("ok"):
        names = [str(r.get("metric") or "") for r in regressions[:8]]
        reasons.append("regression" + (":" + ",".join(names) if names else ""))
    if candidate_tasks is not None and _int(candidate_tasks, 0) < max(1, _int(min_tasks, 1)):
        reasons.append(f"too_few_tasks:{_int(candidate_tasks, 0)}<{max(1, _int(min_tasks, 1))}")
    if require_improvement and len(improvements) < needed:
        reasons.append(
            "no_improvement" if needed == 1
            else f"insufficient_improvements:{len(improvements)}<{needed}")
    accepted = not reasons
    return {
        "recommendation": "accept" if accepted else "reject",
        "accepted": accepted,
        "reasons": reasons,
        "improvements": improvements,
        "regressions": regressions,
        "min_improvements": needed,
        "require_improvement": bool(require_improvement),
        "candidate_tasks": candidate_tasks,
        "min_tasks": max(1, _int(min_tasks, 1)),
    }


def _run_summary(run: _er.EvaluationRun) -> dict[str, Any]:
    return {
        "run_id": run.run_id,
        "label": run.label,
        "blind": bool(run.blind),
        "replay": bool(run.replay),
        "replay_of": run.replay_of,
        "task_count": len(run.tasks),
    }


def evaluate_candidate(baseline: Any, candidate: Any, *, policy: Any = None,
                       bundle: Any = None, min_improvements: int = 1,
                       require_improvement: bool = True,
                       min_tasks: int = 1) -> dict[str, Any]:
    """Compare baseline vs candidate with the fixed harness and recommend accept/reject.

    ``baseline`` / ``candidate`` may be ``EvaluationRun`` objects, mappings, or
    JSON paths.  ``bundle`` (optional) is a candidate bundle mapping or path; it
    is only recorded in the report.  Nothing is applied or persisted.
    """
    base_run = _coerce_run(baseline, label="baseline")
    cand_run = _coerce_run(candidate, label="candidate")
    if isinstance(policy, _er.RegressionPolicy):
        pol = policy
    else:
        try:
            pol = _er.RegressionPolicy.from_dict(policy)
        except _er.EvalRegressionError as exc:
            raise OfflineOptimizerError(f"invalid evaluation policy: {exc}") from exc
    try:
        scorecard = _er.compare_runs(base_run, cand_run, pol)
    except _er.EvalRegressionError as exc:
        raise OfflineOptimizerError(f"evaluation failed: {exc}") from exc
    decision = decide_recommendation(
        scorecard, min_improvements=min_improvements,
        require_improvement=require_improvement,
        candidate_tasks=len(cand_run.tasks), min_tasks=min_tasks)
    bundle_summary: dict[str, Any] | None = None
    if bundle is not None:
        normalized = validate_candidate_bundle(bundle)
        bundle_summary = {k: normalized.get(k) for k in (
            "bundle_id", "bundle_type", "name", "version", "base_version",
            "content_hash", "target", "activation", "auto_deploy")}
    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "kind": REPORT_KIND,
        "recommendation": decision["recommendation"],
        "accepted": decision["accepted"],
        "reasons": decision["reasons"],
        "improvements": decision["improvements"],
        "regressions": decision["regressions"],
        "baseline": _run_summary(base_run),
        "candidate": _run_summary(cand_run),
        "scorecard": scorecard,
        "scorecard_fingerprint": scorecard.get("fingerprint", ""),
        "policy": scorecard.get("policy", pol.to_dict()),
        "harness": {
            "module": "qsight.core.eval_regression",
            "function": "compare_runs",
            "fixed": True,
            "offline": True,
        },
        "contract": {
            "min_improvements": decision["min_improvements"],
            "require_improvement": decision["require_improvement"],
            "min_tasks": decision["min_tasks"],
            "require_no_regression": True,
            "accept_rule": (
                "accept iff scorecard.ok and at least min_improvements metrics improved; "
                "any regression or missing task coverage rejects"),
        },
        "bundle_id": bundle_summary["bundle_id"] if bundle_summary else "",
        "bundle": bundle_summary,
        "activation": "manual",
        "auto_applied": False,
        "applied": False,
        "notes": [
            "recommendation only: no prompt/skill/playbook/DB changes were made",
            "review the scorecard and promote candidates manually if accepted",
        ],
    }
    report["evaluation_hash"] = stable_hash(
        {k: v for k, v in report.items() if k != "evaluation_hash"})
    return report


# --------------------------------------------------------------------------- #
# JSON / CLI helpers
# --------------------------------------------------------------------------- #
def _load_json(value: Any, *, label: str) -> Any:
    path = Path(value)
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        raise OfflineOptimizerError(f"cannot read {label} {path}: {exc}") from exc


def _print_json(obj: Any) -> None:
    print(json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=True))


def _default_db_path() -> Path:
    try:
        from qsight.config import get_settings

        return Path(get_settings().data_dir) / "qsight.db"
    except Exception:
        return Path(os.environ.get("QS_DATA_DIR", "").strip() or "data") / "qsight.db"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m qsight.core.offline_optimizer",
        description="Offline optimizer contract: export verified trajectories, define "
                    "candidate bundles, evaluate baseline vs candidate.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    export = sub.add_parser("export", help="export verified+proof+replayable dataset")
    export.add_argument("--db", default=None, help="path to qsight.db (default: data/qsight.db)")
    export.add_argument("--out", default=None, help="output directory")
    export.add_argument("--limit", type=int, default=200)
    export.add_argument("--task-id", action="append", default=None)
    export.add_argument("--no-negative", action="store_true")

    bundle = sub.add_parser("bundle", help="create a candidate bundle JSON")
    bundle.add_argument("--type", required=True, choices=list(BUNDLE_TYPES))
    bundle.add_argument("--name", required=True)
    bundle.add_argument("--content-file", default=None)
    bundle.add_argument("--content", default=None)
    bundle.add_argument("--version", default="0.1.0")
    bundle.add_argument("--base-version", default="")
    bundle.add_argument("--target", default="")
    bundle.add_argument("--out", default=None)

    evaluate = sub.add_parser("evaluate", help="compare baseline vs candidate runs")
    evaluate.add_argument("--baseline", required=True, help="baseline EvaluationRun JSON")
    evaluate.add_argument("--candidate", required=True, help="candidate EvaluationRun JSON")
    evaluate.add_argument("--policy", default=None, help="regression policy JSON")
    evaluate.add_argument("--bundle", default=None, help="candidate bundle JSON (recorded only)")
    evaluate.add_argument("--min-improvements", type=int, default=1)
    evaluate.add_argument("--min-tasks", type=int, default=1)
    evaluate.add_argument("--out", default=None, help="write report JSON here")
    evaluate.add_argument("--allow-reject", action="store_true",
                          help="exit 0 even when the recommendation is reject")

    request = sub.add_parser("gepa-request", help="build external optimizer request JSON")
    request.add_argument("--dataset", required=True)
    request.add_argument("--target", default="prompt", choices=list(BUNDLE_TYPES))
    request.add_argument("--bundle", action="append", default=None,
                         help="existing candidate bundle JSON (repeatable)")
    request.add_argument("--out", default=None)

    parse = sub.add_parser("parse-candidates", help="parse external optimizer output")
    parse.add_argument("--input", required=True)
    parse.add_argument("--out", default=None)
    return parser


async def _run_export(args: argparse.Namespace) -> dict[str, Any]:
    from qsight.db.store import Store

    db_path = Path(args.db) if args.db else _default_db_path()
    store = Store(db_path)
    await store.init()
    try:
        return await export_dataset(
            store, out_dir=args.out, limit=args.limit,
            task_ids=args.task_id, include_negative=not args.no_negative)
    finally:
        with contextlib.suppress(Exception):
            await store.close()


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point.  Returns 0 ok/accepted, 1 rejected/failed, 2 input error."""
    for stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(Exception):
            stream.reconfigure(encoding="utf-8", errors="replace")
    args = _build_parser().parse_args(list(argv) if argv is not None else None)
    try:
        if args.command == "export":
            import asyncio

            doc = asyncio.run(_run_export(args))
            if args.out:
                _print_json({
                    "ok": True,
                    "dataset_hash": doc["dataset_hash"],
                    "counts": doc["counts"],
                    "artifacts": doc.get("artifacts", {}),
                })
            else:
                _print_json(doc)
            return 0
        if args.command == "bundle":
            content = args.content
            if args.content_file:
                content = Path(args.content_file).read_text(encoding="utf-8")
            candidate = make_candidate_bundle(
                args.type, args.name, content, version=args.version,
                base_version=args.base_version, target=args.target)
            text = json.dumps(candidate, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
            if args.out:
                _atomic_write(Path(args.out), text)
                _print_json({"ok": True, "bundle_id": candidate["bundle_id"],
                             "content_hash": candidate["content_hash"], "out": args.out})
            else:
                sys.stdout.write(text)
            return 0
        if args.command == "evaluate":
            data = _load_json(args.bundle, label="candidate bundle") if args.bundle else None
            report = evaluate_candidate(
                args.baseline, args.candidate, policy=args.policy, bundle=data,
                min_improvements=args.min_improvements, min_tasks=args.min_tasks)
            text = json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
            if args.out:
                _atomic_write(Path(args.out), text)
            sys.stdout.write(text)
            if report["accepted"]:
                return 0
            return 0 if args.allow_reject else 1
        if args.command == "gepa-request":
            dataset = _load_json(args.dataset, label="dataset")
            bundles = [_load_json(path, label="candidate bundle")
                       for path in (args.bundle or [])]
            request = build_optimizer_request(dataset, target=args.target,
                                              candidates=bundles)
            text = json.dumps(request, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
            if args.out:
                _atomic_write(Path(args.out), text)
                _print_json({"ok": True, "request_hash": request["request_hash"],
                             "out": args.out})
            else:
                sys.stdout.write(text)
            return 0
        if args.command == "parse-candidates":
            bundles = candidate_bundles_from_optimizer_output(args.input)
            payload = {"candidates": bundles, "count": len(bundles),
                       "auto_applied": False}
            text = json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
            if args.out:
                _atomic_write(Path(args.out), text)
                _print_json({"ok": True, "count": len(bundles),
                             "bundle_ids": [b["bundle_id"] for b in bundles],
                             "auto_applied": False, "out": args.out})
            else:
                sys.stdout.write(text)
            return 0
        return 2
    except (OfflineOptimizerError, _er.EvalRegressionError, OSError, ValueError) as exc:
        print(f"offline_optimizer: error: {exc}", file=sys.stderr)
        return 2


__all__ = [
    "BUNDLE_TYPES", "CANDIDATE_KIND", "DATASET_KIND", "GEPA_REQUEST_KIND",
    "MANIFEST_KIND", "NEGATIVE_CHANNEL", "REPORT_KIND", "SCHEMA_VERSION",
    "VERIFIED_CHANNEL", "OfflineOptimizerError", "build_dspy_request",
    "build_gepa_request", "build_optimizer_request",
    "candidate_bundles_from_optimizer_output", "decide_recommendation",
    "default_policy", "evaluate_candidate", "export_dataset", "load_candidate_bundle",
    "main", "make_candidate_bundle", "parse_gepa_candidates", "sanitize_text",
    "stable_hash", "to_dspy_examples", "to_gepa_dataset", "validate_candidate_bundle",
]


if __name__ == "__main__":  # pragma: no cover - exercised through subprocess/CLI tests
    raise SystemExit(main())
