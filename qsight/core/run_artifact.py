"""Unified, reproducible run artifact (manifest + evidence + report + scorecard).

The artifact is a self-contained directory::

    <out>/manifest.json          schema, harness/models/budget, evidence digests,
                                 cost/safety/acceptance/scorecard summaries,
                                 files[] with sha256 + manifest_digest
    <out>/manifest.sha256        external hash of manifest_digest
    <out>/report.md              latest task report (redacted in --public mode)
    <out>/findings.json          finding rows
    <out>/proofs.json            full ProofObject chain
    <out>/scorecard.json         RunScorecard (tokens, time-to-verified, safety...)
    <out>/trace.json             activity + compact llm/tool/audit trace
    <out>/evidence_events.json   hash-chained evidence-event stream (full only)
    <out>/evidence_snapshots.json snapshot index (full: metadata; public: no URL/body)
    <out>/evidence/snapshots/*.json  content-addressed snapshots (full only)
    <out>/acceptance.json        report-level human acceptance records

``--public`` strips raw request/response bodies, headers, and masks common
secret/password/token/cookie/header patterns; the artifact still records the
sha256 digests of the original evidence and the original report digest.

``verify_run_artifact`` works offline (no DB): it re-hashes every listed file,
recomputes the manifest digest, checks proof/evidence-event hash chains (full
artifacts), and recomputes snapshot digests + the evidence digest.  Public
artifacts verify file integrity + manifest digest and report that raw evidence
was intentionally omitted.

CLI::

    python -m qsight.core.run_artifact export --task t_xxx [--out DIR] [--public]
    python -m qsight.core.run_artifact verify DIR
    python -m qsight.core.run_artifact list [--root DIR]
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping

ARTIFACT_SCHEMA = "qsight.run_artifact/1.0"
KIND = "qsight.run_artifact"
MANIFEST_NAME = "manifest.json"
MANIFEST_HASH_NAME = "manifest.sha256"
DEFAULT_ROOT = Path("data") / "run_artifacts"
_REPO_ROOT = Path(__file__).resolve().parents[2]

__all__ = [
    "ARTIFACT_SCHEMA", "KIND", "MANIFEST_NAME", "MANIFEST_HASH_NAME", "DEFAULT_ROOT",
    "redact_text", "sanitize", "evidence_digest_for_task",
    "build_run_manifest", "export_run_artifact", "verify_run_artifact",
    "list_artifacts", "default_artifact_dir", "main",
]


# --------------------------------------------------------------------------- #
# small helpers
# --------------------------------------------------------------------------- #
def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _sha256_text(text: Any) -> str:
    return hashlib.sha256((("" if text is None else str(text)).encode("utf-8"))).hexdigest()


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)


def _json_bytes(value: Any, *, pretty: bool = True) -> bytes:
    text = (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2, default=str)
            if pretty else _canonical_json(value))
    return (text + "\n").encode("utf-8")


def _as_text(value: Any) -> str:
    if value is None:
        return ""
    return str(value)


def _as_int(value: Any, default: int = 0) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return int(default)


def _safe_name(value: Any) -> str:
    text = re.sub(r"[^A-Za-z0-9_.-]", "_", str(value or "")) or "unknown"
    return text[:120]


def _repo_root() -> Path:
    return _REPO_ROOT


def _setting_value(store: Any, name: str, default: Any = None, *,
                   settings: Any = None) -> Any:
    for holder in (settings, getattr(store, "settings", None)):
        if holder is None:
            continue
        if isinstance(holder, Mapping):
            if name in holder and holder.get(name) is not None:
                return holder.get(name)
        elif hasattr(holder, name):
            value = getattr(holder, name)
            if value is not None:
                return value
    env_name = "QS_" + str(name).upper()
    if env_name in os.environ:
        return os.environ.get(env_name)
    try:
        from qsight.config import get_settings

        resolved = get_settings()
        if hasattr(resolved, name):
            value = getattr(resolved, name)
            if value is not None:
                return value
    except Exception:                                            # noqa: BLE001
        pass
    return default


# --------------------------------------------------------------------------- #
# Public redaction (never used for full audit artifacts)
# --------------------------------------------------------------------------- #
_SENSITIVE_KEY_EXACT = frozenset({
    "password", "passwd", "pwd", "pass", "secret", "token", "access_token",
    "refresh_token", "id_token", "api_key", "apikey", "authorization",
    "proxy_authorization", "cookie", "cookies", "set_cookie", "set-cookie",
    "session", "session_id", "sessionid", "jsessionid", "phpsessid",
    "csrf", "csrf_token", "csrftoken", "x-api-key", "x-auth-token",
    "private_key", "client_secret", "req_headers", "resp_headers",
    "request_headers", "response_headers",
})
_SENSITIVE_KEY_SUFFIX = (
    "_password", "_passwd", "_pwd", "_secret", "_token", "_api_key", "_apikey",
    "_cookie", "_cookies", "_authorization", "_private_key", "_session_id",
)

_REDACT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # JSON-ish key/value first so the result stays valid-ish text.
    (re.compile(r'(?i)"(password|passwd|pwd|secret|token|access_token|refresh_token|'
                r'api_key|apikey|authorization|cookie|cookies|set-cookie|session|'
                r'sessionid|jsessionid|phpsessid|csrf|csrftoken|client_secret)"\s*:\s*"[^"]*"'),
     r'"\1":"<redacted>"'),
    (re.compile(r"(?i)\b(authorization|proxy-authorization|cookie|set-cookie|"
                r"x-api-key|x-auth-token)\s*:\s*[^\r\n]+"), r"\1: <redacted>"),
    (re.compile(r"(?i)\b(password|passwd|pwd|secret|token|access_token|refresh_token|"
                r"api_key|apikey|session|sessionid|jsessionid|phpsessid|csrf|csrftoken)"
                r"\s*[:=]\s*[\"']?[^\s&;,\"'}\]\r\n]+"), r"\1=<redacted>"),
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{6,}"), "Bearer <redacted>"),
    (re.compile(r"://[^/\s:@]+:[^/\s@]+@"), "://<redacted>@"),
    (re.compile(r"(密码|口令|令牌|密钥|凭证)\s*[:：=]\s*[^\s，。；;]+"), r"\1=<redacted>"),
    (re.compile(r"flag\{[^}]{0,160}\}", re.I), "flag{<redacted>}"),
)


def redact_text(value: Any) -> str:
    """Mask common secret/password/token/cookie/header values in free text."""
    text = _as_text(value)
    for pat, repl in _REDACT_PATTERNS:
        text = pat.sub(repl, text)
    return text


def _is_sensitive_key(key: Any) -> bool:
    norm = str(key or "").strip().lower().replace("-", "_")
    if norm in _SENSITIVE_KEY_EXACT:
        return True
    if norm in ("tokens", "prompt_tokens", "completion_tokens", "token_budget",
                "token_used", "llm_tokens", "total_tokens"):
        return False
    return any(norm.endswith(sfx) for sfx in _SENSITIVE_KEY_SUFFIX)


def sanitize(value: Any) -> Any:
    """Recursively redact sensitive keys/strings (for public artifacts)."""
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for k, v in value.items():
            if _is_sensitive_key(k):
                out[str(k)] = "<redacted>"
            else:
                out[str(k)] = sanitize(v)
        return out
    if isinstance(value, (list, tuple, set)):
        return [sanitize(v) for v in value]
    if isinstance(value, str):
        return redact_text(value)
    return value


# --------------------------------------------------------------------------- #
# Evidence / report digests
# --------------------------------------------------------------------------- #
def _evidence_digest_from(snapshot_digests: Iterable[Any], proof_chain: Mapping[str, Any],
                          events_head: Any, events_count: Any) -> str:
    payload = {
        "schema": "qsight.evidence_digest/1.0",
        "snapshot_digests": sorted(str(x) for x in (snapshot_digests or []) if str(x or "")),
        "proof_chain_digest": str((proof_chain or {}).get("chain_digest") or ""),
        "proof_chain_length": _as_int((proof_chain or {}).get("length"), 0),
        "proof_head_digest": str((proof_chain or {}).get("head_digest") or ""),
        "evidence_events_head": str(events_head or ""),
        "evidence_events_count": _as_int(events_count, 0),
    }
    return hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


async def _proof_chain_info(store: Any, task_id: str) -> tuple[list[Any], dict[str, Any]]:
    info: dict[str, Any] = {"length": 0, "ok": True, "head_digest": "",
                            "chain_digest": "", "errors": []}
    try:
        from qsight.core import proof_object as _po

        chain = list(await _po.get_proof_chain(store, task_id) or [])
        info["length"] = len(chain)
        if not chain:
            return [], info
        cv = _po.verify_chain(chain, require_verified=False)
        info.update({"ok": bool(cv.ok), "head_digest": str(cv.head_digest or ""),
                     "chain_digest": str(cv.chain_digest or ""),
                     "errors": list(cv.errors or [])[:20]})
        return chain, info
    except Exception as exc:                                     # noqa: BLE001
        info["ok"] = False
        info["errors"] = [f"{type(exc).__name__}: {exc}"[:200]]
        return [], info


async def _events_info(store: Any, task_id: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    info: dict[str, Any] = {"count": 0, "ok": True, "head": "", "first_seq": 0,
                            "last_seq": 0, "errors": []}
    try:
        from qsight.core import evidence_events as _ee

        stream = await _ee.get_stream(store, task_id)
        events = list(stream.get("events") or [])
        cv = _ee.verify_chain(events)
        info.update({"count": len(events), "ok": bool(cv.get("ok")),
                     "head": str(cv.get("head") or ""),
                     "first_seq": _as_int(cv.get("first_seq"), 0),
                     "last_seq": _as_int(cv.get("last_seq"), 0),
                     "errors": list(cv.get("errors") or [])[:20]})
        return events, info
    except Exception as exc:                                     # noqa: BLE001
        info["ok"] = False
        info["errors"] = [f"{type(exc).__name__}: {exc}"[:200]]
        return [], info


async def evidence_digest_for_task(store: Any, task_id: str) -> str:
    """Hash of the task's evidence identity: snapshots + proof chain + event head."""
    from qsight.core import evidence_snapshot as _es

    try:
        snap = await _es.snapshot_digests(store, task_id)
    except Exception:                                            # noqa: BLE001
        snap = []
    _chain, chain_info = await _proof_chain_info(store, task_id)
    _events, events_info = await _events_info(store, task_id)
    return _evidence_digest_from(snap, chain_info, events_info.get("head"),
                                 events_info.get("count"))


async def _latest_report(store: Any, task_id: str, *, settings: Any = None) -> dict[str, Any]:
    out: dict[str, Any] = {"body": "", "source": "", "id": 0, "title": "", "path": ""}
    try:
        row = await store._fetchone(
            "SELECT id,title,body FROM knowledge WHERE task_id=? AND kind='report'"
            " ORDER BY id DESC LIMIT 1", (task_id,))
        if row is not None:
            d = dict(row)
            body = str(d.get("body") or "")
            if body:
                out.update({"body": body, "source": "knowledge:report",
                            "id": int(d.get("id") or 0), "title": str(d.get("title") or "")})
                return out
    except Exception:                                            # noqa: BLE001
        pass
    # Fallback: final_report state path (may exist when knowledge write failed).
    try:
        from qsight.reports.final_report import get_report_state

        rs = await get_report_state(store, task_id)
        path = str((rs or {}).get("report_path") or "")
        if path and Path(path).is_file():
            body = Path(path).read_text(encoding="utf-8", errors="replace")
            if body:
                out.update({"body": body, "source": "report_state:path", "path": path})
                return out
    except Exception:                                            # noqa: BLE001
        pass
    # Fallback: workspace/task/report.md.
    ws = None
    for holder in (settings, getattr(store, "settings", None)):
        if holder is not None and getattr(holder, "workspace_dir", None):
            ws = getattr(holder, "workspace_dir")
            break
    if ws is not None:
        p = Path(ws) / str(task_id) / "report.md"
        with contextlib.suppress(Exception):
            if p.is_file():
                body = p.read_text(encoding="utf-8", errors="replace")
                if body:
                    out.update({"body": body, "source": "workspace:report.md", "path": str(p)})
    return out


# --------------------------------------------------------------------------- #
# Harness metadata
# --------------------------------------------------------------------------- #
def _git_info() -> dict[str, Any]:
    info: dict[str, Any] = {"head": "", "dirty": None, "commit_date": "", "subject": ""}
    root = _repo_root()
    for args, key in (
        (["git", "rev-parse", "HEAD"], "head"),
        (["git", "log", "-1", "--format=%cs"], "commit_date"),
        (["git", "log", "-1", "--format=%s"], "subject"),
    ):
        with contextlib.suppress(Exception):
            res = subprocess.run(args, cwd=str(root), capture_output=True, text=True,
                                 timeout=5, check=False)
            if res.returncode == 0:
                info[key] = str(res.stdout or "").strip()[:300]
    with contextlib.suppress(Exception):
        res = subprocess.run(["git", "status", "--porcelain"], cwd=str(root),
                             capture_output=True, text=True, timeout=5, check=False)
        if res.returncode == 0:
            info["dirty"] = bool(str(res.stdout or "").strip())
    return info


def _prompt_hashes() -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    base = _repo_root() / "prompts"
    if not base.is_dir():
        return out
    with contextlib.suppress(Exception):
        for p in sorted(base.rglob("*")):
            if not p.is_file() or p.suffix not in (".md", ".j2", ".txt", ".json"):
                continue
            rel = str(p.relative_to(base)).replace("\\", "/")
            out.append({"path": rel, "sha256": _sha256_bytes(p.read_bytes()),
                        "bytes": p.stat().st_size})
    return out


def _harness_info() -> dict[str, Any]:
    version = ""
    with contextlib.suppress(Exception):
        from qsight import __version__ as _v

        version = str(_v)
    version_file = ""
    with contextlib.suppress(Exception):
        version_file = (_repo_root() / "VERSION").read_text(encoding="utf-8").strip()
    return {
        "schema": ARTIFACT_SCHEMA,
        "qsight_version": version,
        "version_file": version_file,
        "git": _git_info(),
        "python": platform.python_version(),
        "platform": platform.system(),
        "prompts": _prompt_hashes(),
        "captured_at": _utc_now(),
    }


async def _models_info(store: Any, task_id: str) -> dict[str, Any]:
    resolved: dict[str, Any] = {}
    audit_n = 0
    try:
        rows = await store._fetchall(
            "SELECT ts,action,detail FROM audit WHERE action='llm.resolve' ORDER BY id DESC LIMIT 50")
        for row in rows or []:
            d = dict(row)
            try:
                detail = json.loads(str(d.get("detail") or "{}"))
            except (TypeError, ValueError):
                continue
            if not isinstance(detail, dict) or str(detail.get("task_id") or "") != str(task_id):
                continue
            audit_n += 1
            def _pick(src: Any) -> dict[str, Any]:
                if not isinstance(src, dict):
                    return {}
                return {k: src.get(k) for k in
                        ("source", "name", "provider", "model", "role", "tier")
                        if src.get(k) not in (None, "")}
            planner = {k: detail.get(k) for k in
                       ("source", "name", "provider", "model", "role", "tier")
                       if detail.get(k) not in (None, "")}
            entry: dict[str, Any] = {"planner": planner,
                                     "worker": _pick(detail.get("worker")),
                                     "strong": _pick(detail.get("strong")),
                                     "reviewer": _pick(detail.get("reviewer"))}
            for extra in ("exploit", "oracle_engineer", "goals"):
                if extra in detail:
                    entry[extra] = _pick(detail.get(extra))
            resolved = entry
            break
    except Exception:                                            # noqa: BLE001
        pass
    observed: list[dict[str, Any]] = []
    try:
        rows = await store._fetchall(
            "SELECT role,provider,model,COUNT(*) n,"
            " COALESCE(SUM(COALESCE(prompt_tokens,0)+COALESCE(completion_tokens,0)),0) tokens"
            " FROM llm_records WHERE task_id=? GROUP BY role,provider,model"
            " ORDER BY n DESC", (task_id,))
        for r in rows or []:
            d = dict(r)
            observed.append({"role": str(d.get("role") or ""),
                             "provider": str(d.get("provider") or ""),
                             "model": str(d.get("model") or ""),
                             "calls": _as_int(d.get("n")),
                             "tokens": _as_int(d.get("tokens"))})
    except Exception:                                            # noqa: BLE001
        pass
    return {"resolved": resolved, "resolved_source": "audit:llm.resolve" if audit_n else "",
            "audit_events": audit_n, "observed": observed}


def _budget_info(store: Any, task: dict[str, Any], *, settings: Any = None) -> dict[str, Any]:
    keys = (
        "max_rounds", "task_max_llm_calls", "task_token_budget", "token_budget",
        "task_budget_hard", "adaptive_stop_action", "adaptive_stagnation_rounds",
        "adaptive_stagnation_stop_rounds", "adaptive_wrapup_ratio", "worker_count",
        "max_inflight_per_host", "evidence_snapshot_enabled",
        "evidence_snapshot_required", "require_proof_cert", "strict_goal_evidence",
        "run_artifact_auto", "mode", "success_criteria",
    )
    cfg: dict[str, Any] = {}
    for k in keys:
        val = _setting_value(store, k, None, settings=settings)
        if val is not None:
            cfg[k] = val
    task_scope = task.get("scope")
    if isinstance(task_scope, str):
        with contextlib.suppress(Exception):
            task_scope = json.loads(task_scope)
    return {
        "task": {k: task.get(k) for k in
                 ("token_budget", "deadline_at", "max_workers", "rounds",
                  "mode", "success_criteria", "status", "terminal_reason")
                 if task.get(k) is not None},
        "settings": cfg,
        "tokens_used": _as_int(task.get("token_used")),
        "scope": task_scope if isinstance(task_scope, list) else [],
    }


# --------------------------------------------------------------------------- #
# Data collection
# --------------------------------------------------------------------------- #
async def _collect(store: Any, task_id: str, *, settings: Any = None,
                   include_evidence: bool = True, include_events: bool = True,
                   include_trace: bool = True) -> dict[str, Any]:
    from qsight.core import run_scorecard as _rs

    task = await store.get_task(task_id)
    scorecard = await _rs.task_scorecard(store, task_id)
    findings_rows: list[dict[str, Any]] = []
    with contextlib.suppress(Exception):
        findings_rows = [dict(r) for r in await store._fetchall(
            "SELECT * FROM findings WHERE task_id=? ORDER BY id", (task_id,)) or []]
    proof_chain, proof_info = await _proof_chain_info(store, task_id)
    proof_dicts = []
    for p in proof_chain:
        with contextlib.suppress(Exception):
            proof_dicts.append(p.to_dict() if hasattr(p, "to_dict") else dict(p))
    # Always read the event head for the evidence digest; only the raw events are
    # omitted from the export when ``include_events`` is False.
    events, events_info = await _events_info(store, task_id)
    if not include_events:
        events = []
    from qsight.core import evidence_snapshot as _es

    snapshots = await _es.list_snapshots(store, task_id, limit=100000, include_bodies=False)
    snap_digests = await _es.snapshot_digests(store, task_id)
    snapshot_blobs: list[dict[str, Any]] = []
    if include_evidence:
        snapshot_blobs = await _es.list_snapshots(
            store, task_id, limit=100000, include_bodies=True)
    report = await _latest_report(store, task_id, settings=settings)
    acceptance_summary: dict[str, Any] = {"state": "pending", "total": 0}
    acceptance_items: list[dict[str, Any]] = []
    with contextlib.suppress(Exception):
        from qsight.core import acceptance as _acc

        acceptance_summary = await _acc.acceptance_summary(store, task_id)
        acceptance_items = await _acc.list_acceptances(store, task_id, limit=500)
    trace: dict[str, Any] = {"activity": [], "llm_records": [], "tool_runs": [], "audit": []}
    if include_trace:
        try:
            trace["activity"] = [dict(r) for r in await store._fetchall(
                "SELECT id,seq,intent_id,worker,kind,title,body,created_at FROM activity"
                " WHERE task_id=? ORDER BY id", (task_id,)) or []]
        except Exception:                                        # noqa: BLE001
            pass
        try:
            trace["llm_records"] = [dict(r) for r in await store._fetchall(
                "SELECT id,ts,role,purpose,provider,model,prompt_tokens,completion_tokens,"
                "latency_ms,ok FROM llm_records WHERE task_id=? ORDER BY id", (task_id,)) or []]
        except Exception:                                        # noqa: BLE001
            pass
        try:
            trace["tool_runs"] = [dict(r) for r in await store._fetchall(
                "SELECT id,intent_id,tool,ok,ms,decision,error,created_at FROM tool_runs"
                " WHERE task_id=? ORDER BY id", (task_id,)) or []]
        except Exception:                                        # noqa: BLE001
            pass
        try:
            trace["audit"] = [dict(r) for r in await store._fetchall(
                "SELECT ts,actor,action,detail FROM audit ORDER BY id") or []
                if str(tid_in_detail(r, task_id))][:5000]
        except Exception:                                        # noqa: BLE001
            pass
    models = await _models_info(store, task_id)
    budget = _budget_info(store, task, settings=settings)
    evidence_digest = _evidence_digest_from(snap_digests, proof_info,
                                            events_info.get("head"), events_info.get("count"))
    return {
        "task": task, "scorecard": scorecard, "findings": findings_rows,
        "proofs": proof_dicts, "proof_info": proof_info, "events": events,
        "events_info": events_info, "snapshots": snapshots, "snapshot_blobs": snapshot_blobs,
        "snapshot_digests": snap_digests, "report": report,
        "acceptance_summary": acceptance_summary, "acceptance_items": acceptance_items,
        "trace": trace, "models": models, "budget": budget,
        "evidence_digest": evidence_digest,
    }


def tid_in_detail(row: Any, task_id: str) -> str:
    """Best-effort task-id membership test for an audit row (used for trace export)."""
    try:
        detail = row["detail"] if not isinstance(row, Mapping) else row.get("detail")
    except Exception:                                            # noqa: BLE001
        detail = ""
    text = str(detail or "")
    return task_id if task_id and task_id in text else ""


# --------------------------------------------------------------------------- #
# Manifest / export
# --------------------------------------------------------------------------- #
def default_artifact_dir(task_id: str, root: Any = None) -> Path:
    base = Path(root) if root is not None else DEFAULT_ROOT
    return base / _safe_name(task_id)


def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".tmp-{os.getpid()}")
    tmp.write_bytes(data)
    os.replace(tmp, path)


def _cleanup_old(out_dir: Path, old_manifest: Any, new_paths: set[str]) -> list[str]:
    removed: list[str] = []
    if not isinstance(old_manifest, Mapping):
        return removed
    for entry in old_manifest.get("files") or []:
        if not isinstance(entry, Mapping):
            continue
        rel = str(entry.get("path") or "").replace("\\", "/")
        if not rel or rel in new_paths or rel.startswith("/") or ".." in Path(rel).parts:
            continue
        target = (out_dir / rel).resolve()
        if out_dir.resolve() not in target.parents:
            continue
        if target.is_file():
            with contextlib.suppress(Exception):
                target.unlink()
                removed.append(rel)
    # Remove empty directories below out_dir (best-effort).
    with contextlib.suppress(Exception):
        for d in sorted([p for p in out_dir.rglob("*") if p.is_dir()],
                        key=lambda p: len(p.parts), reverse=True):
            with contextlib.suppress(Exception):
                if not any(d.iterdir()):
                    d.rmdir()
    return removed


async def export_run_artifact(store: Any, task_id: str, *,
                              out_dir: Any = None, public: bool = False,
                              include_evidence: bool = True, include_events: bool = True,
                              include_trace: bool = True, settings: Any = None,
                              reason: str = "manual", root: Any = None) -> dict[str, Any]:
    """Export a unified, hashed run artifact.  Returns manifest metadata or raises."""
    tid = str(task_id or "").strip()
    if not tid:
        raise ValueError("task_id is required")
    out = Path(out_dir) if out_dir is not None else default_artifact_dir(tid, root=root)
    out.mkdir(parents=True, exist_ok=True)
    old_manifest = None
    with contextlib.suppress(Exception):
        old_manifest = json.loads((out / MANIFEST_NAME).read_text(encoding="utf-8"))
    collected = await _collect(
        store, tid, settings=settings, include_evidence=include_evidence,
        include_events=include_events, include_trace=include_trace)
    task = collected["task"]
    scorecard = collected["scorecard"]
    report_body = str(collected["report"].get("body") or "")
    report_export = redact_text(report_body) if public else report_body
    findings_export: Any = collected["findings"]
    proofs_export: Any = collected["proofs"]
    trace_export: Any = collected["trace"]
    scorecard_export: Any = scorecard
    acceptance_export: Any = {"summary": collected["acceptance_summary"],
                              "items": collected["acceptance_items"]}
    if public:
        findings_export = sanitize(findings_export)
        proofs_export = sanitize(proofs_export)
        trace_export = sanitize(trace_export)
        scorecard_export = sanitize(scorecard_export)
        acceptance_export = sanitize(acceptance_export)
    # Snapshot index: never expose raw headers/bodies; public also drops URL.
    snap_index: list[dict[str, Any]] = []
    for s in collected["snapshots"]:
        item = {
            "digest": str(s.get("digest") or ""),
            "exchange_id": _as_int(s.get("exchange_id")),
            "method": str(s.get("method") or ""),
            "status": _as_int(s.get("status")),
            "req_len": _as_int(s.get("req_len")),
            "resp_len": _as_int(s.get("resp_len")),
            "complete": bool(s.get("complete", 1)),
            "created_at": str(s.get("created_at") or s.get("mapped_at") or ""),
        }
        if not public:
            item["url"] = str(s.get("url") or "")
            item["task_id"] = str(s.get("task_id") or "")
        snap_index.append(item)
    events_info = collected["events_info"]
    events_export: dict[str, Any] = {
        "schema": "qsight.evidence_events/1.0", "task_id": tid,
        "head": events_info.get("head", ""), "count": events_info.get("count", 0),
        "chain": {k: events_info.get(k) for k in ("ok", "first_seq", "last_seq", "errors")},
    }
    if not public and include_events:
        events_export["events"] = collected["events"]
    elif public:
        events_export["events_redacted"] = True
    else:
        events_export["events_omitted"] = True

    files: dict[str, bytes] = {}
    files["report.md"] = report_export.encode("utf-8")
    files["findings.json"] = _json_bytes(findings_export)
    files["proofs.json"] = _json_bytes(proofs_export)
    files["scorecard.json"] = _json_bytes(scorecard_export)
    files["trace.json"] = _json_bytes(trace_export)
    files["evidence_events.json"] = _json_bytes(events_export)
    files["evidence_snapshots.json"] = _json_bytes(snap_index)
    files["acceptance.json"] = _json_bytes(acceptance_export)
    raw_evidence_included = bool(include_evidence and not public)
    snapshot_files: list[dict[str, Any]] = []
    if raw_evidence_included:
        for blob in collected["snapshot_blobs"]:
            digest = str(blob.get("digest") or "")
            if not re.fullmatch(r"[0-9a-f]{64}", digest):
                continue
            payload = {
                "schema": "qsight.evidence_snapshot/1.0",
                "digest": digest,
                "method": str(blob.get("method") or ""),
                "url": str(blob.get("url") or ""),
                "status": _as_int(blob.get("status")),
                "req_headers": str(blob.get("req_headers") or ""),
                "resp_headers": str(blob.get("resp_headers") or ""),
                "req_body": str(blob.get("req_body") or ""),
                "resp_body": str(blob.get("resp_body") or ""),
                "req_len": _as_int(blob.get("req_len")),
                "resp_len": _as_int(blob.get("resp_len")),
                "complete": bool(blob.get("complete", 1)),
                "truncation_reason": str(blob.get("truncation_reason") or ""),
                "created_at": str(blob.get("created_at") or ""),
            }
            rel = f"evidence/snapshots/{digest}.json"
            files[rel] = _json_bytes(payload)
            snapshot_files.append({"path": rel, "digest": digest,
                                   "complete": bool(payload["complete"])})

    file_entries = [
        {"path": rel, "sha256": _sha256_bytes(data), "bytes": len(data)}
        for rel, data in sorted(files.items())
    ]
    report_sha = _sha256_bytes(files["report.md"])
    harness = _harness_info()
    task_public = sanitize(task) if public else task
    manifest: dict[str, Any] = {
        "schema": ARTIFACT_SCHEMA,
        "kind": KIND,
        "task_id": tid,
        "created_at": _utc_now(),
        "reason": str(reason or "manual"),
        "public": bool(public),
        "raw_evidence_included": raw_evidence_included,
        "task": task_public,
        "scope": sanitize(collected["budget"].get("scope") or []) if public
                 else collected["budget"].get("scope") or [],
        "harness": harness,
        "models": sanitize(collected["models"]) if public else collected["models"],
        "budget": sanitize(collected["budget"]) if public else collected["budget"],
        "evidence": {
            "digest": collected["evidence_digest"],
            "snapshot_count": len(collected["snapshot_digests"]),
            "snapshot_digests": list(collected["snapshot_digests"]),
            "snapshots_index": "evidence_snapshots.json",
            "snapshot_files": snapshot_files,
            "proofs_file": "proofs.json",
            "proof_chain": collected["proof_info"],
            "evidence_events": events_info,
            "evidence_events_file": "evidence_events.json",
            "events_included": bool(include_events and not public),
            "raw_evidence_included": raw_evidence_included,
            "exchanges_count": _as_int((scorecard or {}).get("exchanges_count"), 0),
        },
        "report": {
            "path": "report.md", "sha256": report_sha, "bytes": len(files["report.md"]),
            "source_sha256": _sha256_text(report_body) if report_body else "",
            "exists": bool(report_body), "source": str(collected["report"].get("source") or ""),
        },
        "findings": {"path": "findings.json", "sha256": _sha256_bytes(files["findings.json"]),
                     "count": len(collected["findings"])},
        "proofs": {"path": "proofs.json", "sha256": _sha256_bytes(files["proofs.json"]),
                   "count": len(collected["proofs"]), "redacted": bool(public)},
        "scorecard": {"path": "scorecard.json", "schema": "qsight.run_scorecard/1.0",
                      "sha256": _sha256_bytes(files["scorecard.json"])},
        "trace": {"path": "trace.json", "sha256": _sha256_bytes(files["trace.json"]),
                  "activity": len(collected["trace"].get("activity") or []),
                  "llm_records": len(collected["trace"].get("llm_records") or []),
                  "tool_runs": len(collected["trace"].get("tool_runs") or []),
                  "redacted": bool(public)},
        "acceptance": {"path": "acceptance.json",
                       "sha256": _sha256_bytes(files["acceptance.json"]),
                       "summary": (sanitize(collected["acceptance_summary"]) if public
                                   else collected["acceptance_summary"])},
        "cost": {
            "tokens": _as_int((scorecard or {}).get("tokens"), 0),
            "calls": _as_int((scorecard or {}).get("calls"), 0),
            "llm_calls": _as_int((scorecard or {}).get("llm_calls"), 0),
            "tool_calls": _as_int((scorecard or {}).get("tool_calls"), 0),
            "tokens_per_verified": (scorecard or {}).get("tokens_per_verified"),
            "verified_per_million_tokens": (scorecard or {}).get("verified_per_million_tokens"),
            "by_role": (scorecard or {}).get("by_role"),
            "by_purpose": (scorecard or {}).get("by_purpose"),
            "basis": (scorecard or {}).get("cost_basis"),
        },
        "safety": {k: (scorecard or {}).get(k) for k in
                   ("safety_events", "safety_tool_events", "guard_pre_blocks",
                    "safety_activity_events", "safety_audit_events", "safety_by_decision")},
        "verification": {k: (scorecard or {}).get(k) for k in
                         ("verified", "verified_raw", "proof_verified", "impact_proven",
                          "time_to_verified_s", "verified_at", "verified_at_source",
                          "verified_at_confidence", "verified_at_basis",
                          "finish_intent_return_rate")},
        "files": file_entries,
    }
    if public:
        manifest = sanitize(manifest)
        # Structural values must survive sanitisation (hex/paths are not secret).
        manifest["schema"] = ARTIFACT_SCHEMA
        manifest["kind"] = KIND
        manifest["task_id"] = tid
        manifest["public"] = True
        manifest["raw_evidence_included"] = False
        manifest["evidence"]["snapshot_digests"] = list(collected["snapshot_digests"])
        manifest["evidence"]["digest"] = collected["evidence_digest"]
        manifest["evidence"]["proof_chain"] = collected["proof_info"]
        manifest["evidence"]["evidence_events"] = events_info
        manifest["evidence"]["events_included"] = False
        manifest["evidence"]["raw_evidence_included"] = False
        manifest["report"]["source_sha256"] = _sha256_text(report_body) if report_body else ""
        if not report_body:
            manifest["report"]["source_sha256"] = ""
    digest = _sha256_bytes(_canonical_json(manifest).encode("utf-8"))
    manifest["manifest_digest"] = digest
    # Write data files first, manifest last.
    for rel, data in sorted(files.items()):
        _atomic_write(out / rel, data)
    _atomic_write(out / MANIFEST_NAME, _json_bytes(manifest))
    _atomic_write(out / MANIFEST_HASH_NAME, (digest + "\n").encode("utf-8"))
    removed = _cleanup_old(out, old_manifest, set(files) | {MANIFEST_NAME, MANIFEST_HASH_NAME})
    return {
        "ok": True, "task_id": tid, "path": str(out), "manifest": str(out / MANIFEST_NAME),
        "manifest_digest": digest, "public": bool(public),
        "raw_evidence_included": raw_evidence_included,
        "files": [e["path"] for e in file_entries],
        "removed_stale_files": removed,
        "report_digest": _sha256_text(report_body) if report_body else "",
        "evidence_digest": collected["evidence_digest"],
        "created_at": manifest["created_at"],
    }


async def build_run_manifest(store: Any, task_id: str, *, public: bool = False,
                             include_evidence: bool = True, settings: Any = None) -> dict[str, Any]:
    """Return only the manifest dict (no files written, no DB mutation)."""
    tid = str(task_id or "")
    collected = await _collect(store, tid, settings=settings,
                               include_evidence=include_evidence, include_events=True,
                               include_trace=True)
    # Reuse export's manifest shape without writing by calling the pure parts.
    # (Kept deliberately simple: an in-memory export to a temporary dir would be
    # surprising; this builder mirrors the important top-level fields.)
    task = sanitize(collected["task"]) if public else collected["task"]
    return {
        "schema": ARTIFACT_SCHEMA, "kind": KIND, "task_id": tid,
        "created_at": _utc_now(), "public": bool(public),
        "task": task,
        "scope": (sanitize(collected["budget"].get("scope") or []) if public
                  else collected["budget"].get("scope") or []),
        "harness": _harness_info(),
        "models": sanitize(collected["models"]) if public else collected["models"],
        "budget": sanitize(collected["budget"]) if public else collected["budget"],
        "evidence": {
            "digest": collected["evidence_digest"],
            "snapshot_count": len(collected["snapshot_digests"]),
            "snapshot_digests": list(collected["snapshot_digests"]),
            "proof_chain": collected["proof_info"],
            "evidence_events": collected["events_info"],
            "raw_evidence_included": bool(include_evidence and not public),
        },
        "report": {"sha256": _sha256_text(collected["report"].get("body") or ""),
                   "exists": bool(collected["report"].get("body")),
                   "source": collected["report"].get("source") or ""},
        "acceptance": {"summary": sanitize(collected["acceptance_summary"]) if public
                       else collected["acceptance_summary"]},
        "cost": {k: (collected["scorecard"] or {}).get(k) for k in
                 ("tokens", "calls", "llm_calls", "tool_calls", "tokens_per_verified",
                  "verified_per_million_tokens")},
        "safety": {k: (collected["scorecard"] or {}).get(k) for k in
                   ("safety_events", "safety_tool_events", "guard_pre_blocks")},
        "verification": {k: (collected["scorecard"] or {}).get(k) for k in
                         ("verified", "verified_raw", "proof_verified", "impact_proven",
                          "time_to_verified_s", "verified_at_source", "finish_intent_return_rate")},
    }


# --------------------------------------------------------------------------- #
# Offline verification
# --------------------------------------------------------------------------- #
def _safe_relpath(out_dir: Path, rel: str) -> Path | None:
    rel = str(rel or "").replace("\\", "/")
    if not rel or rel.startswith("/") or ".." in Path(rel).parts:
        return None
    target = (out_dir / rel).resolve()
    root = out_dir.resolve()
    if target != root and root not in target.parents:
        return None
    return target


def verify_run_artifact(target: Any) -> dict[str, Any]:
    """Verify an exported artifact offline (manifest hash, files, chains, snapshots)."""
    p = Path(target)
    out_dir = (p / "." if p.is_dir() else p.parent)
    manifest_path = p if p.is_file() else out_dir / MANIFEST_NAME
    errors: list[str] = []
    warnings: list[str] = []
    info: dict[str, Any] = {
        "ok": False, "path": str(out_dir), "task_id": "", "public": False,
        "manifest_digest": "", "computed_manifest_digest": "",
        "files_checked": 0, "errors": errors, "warnings": warnings,
        "proof_chain_ok": None, "evidence_events_ok": None,
        "snapshots_checked": 0, "evidence_digest_ok": None,
    }
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:                                     # noqa: BLE001
        errors.append(f"cannot read manifest: {type(exc).__name__}: {exc}")
        return info
    if not isinstance(manifest, dict):
        errors.append("manifest is not a JSON object")
        return info
    info["task_id"] = str(manifest.get("task_id") or "")
    info["public"] = bool(manifest.get("public"))
    if manifest.get("schema") != ARTIFACT_SCHEMA or manifest.get("kind") != KIND:
        errors.append(f"unsupported artifact schema/kind: {manifest.get('schema')!r}/{manifest.get('kind')!r}")
    stated = str(manifest.get("manifest_digest") or "")
    body = {k: v for k, v in manifest.items() if k != "manifest_digest"}
    computed = _sha256_bytes(_canonical_json(body).encode("utf-8"))
    info["manifest_digest"] = stated
    info["computed_manifest_digest"] = computed
    if not stated or stated != computed:
        errors.append("manifest digest mismatch: manifest content changed after export")
    # External checksum file (optional, but must agree if present).
    hpath = out_dir / MANIFEST_HASH_NAME
    if hpath.is_file():
        with contextlib.suppress(Exception):
            ext = hpath.read_text(encoding="utf-8").strip().split()[0]
            if ext != stated:
                errors.append("manifest.sha256 does not match manifest_digest")
    # Files.
    listed: set[str] = set()
    for entry in manifest.get("files") or []:
        if not isinstance(entry, Mapping):
            continue
        rel = str(entry.get("path") or "")
        listed.add(rel)
        fp = _safe_relpath(out_dir, rel)
        if fp is None:
            errors.append(f"unsafe file path in manifest: {rel!r}")
            continue
        if not fp.is_file():
            errors.append(f"missing file: {rel}")
            continue
        data = fp.read_bytes()
        info["files_checked"] += 1
        if len(data) != _as_int(entry.get("bytes"), len(data)):
            errors.append(f"file size mismatch: {rel}")
        if _sha256_bytes(data) != str(entry.get("sha256") or ""):
            errors.append(f"file sha256 mismatch: {rel}")
    # Report / findings / proofs / scorecard presence expected by schema.
    for rel in ("report.md", "findings.json", "proofs.json", "scorecard.json"):
        if rel not in listed:
            errors.append(f"manifest does not list required file: {rel}")
    # Proof chain (offline).  Public exports are redacted and cannot be re-hashed.
    if not info["public"]:
        try:
            from qsight.core import proof_object as _po

            proofs_raw = json.loads((out_dir / "proofs.json").read_text(encoding="utf-8"))
            chain = [_po.proof_from_dict(x) for x in (proofs_raw or [])]
            if chain:
                cv = _po.verify_chain(chain, require_verified=False)
                chain_ok = bool(cv.ok)
                chain_digest = str(cv.chain_digest or "")
                head_digest = str(cv.head_digest or "")
            else:
                # proof_object.verify_chain([]) is intentionally an error; an
                # empty chain is a valid "no certificates" state for an artifact.
                chain_ok = True
                chain_digest = ""
                head_digest = ""
            info["proof_chain_ok"] = chain_ok
            stated_chain = (manifest.get("evidence") or {}).get("proof_chain") or {}
            if bool(stated_chain.get("ok")) != chain_ok:
                errors.append("proof chain status differs from manifest")
            if str(stated_chain.get("chain_digest") or "") and \
                    str(stated_chain.get("chain_digest")) != chain_digest:
                errors.append("proof chain digest differs from manifest")
            if str(stated_chain.get("head_digest") or "") and \
                    str(stated_chain.get("head_digest")) != head_digest:
                errors.append("proof chain head differs from manifest")
            if not chain_ok:
                errors.append("proof chain verification failed")
        except Exception as exc:                                 # noqa: BLE001
            errors.append(f"cannot verify proofs.json: {type(exc).__name__}: {exc}")
    else:
        info["proof_chain_ok"] = None
        warnings.append("public artifact: raw proof evidence was redacted; chain cannot be re-hashed offline")
    # Evidence-event chain (only when raw events were included).
    events_included = bool((manifest.get("evidence") or {}).get(
        "events_included", not info["public"]))
    if not info["public"] and events_included:
        try:
            from qsight.core import evidence_events as _ee

            ev_doc = json.loads((out_dir / "evidence_events.json").read_text(encoding="utf-8"))
            events = list((ev_doc or {}).get("events") or [])
            cv = _ee.verify_chain(events)
            info["evidence_events_ok"] = bool(cv.get("ok"))
            stated_ev = (manifest.get("evidence") or {}).get("evidence_events") or {}
            if bool(stated_ev.get("ok")) != bool(cv.get("ok")):
                errors.append("evidence_events chain status differs from manifest")
            if str(stated_ev.get("head") or "") != str(cv.get("head") or ""):
                errors.append("evidence_events head differs from manifest")
            if not cv.get("ok"):
                errors.append("evidence_events chain verification failed")
        except Exception as exc:                                 # noqa: BLE001
            errors.append(f"cannot verify evidence_events.json: {type(exc).__name__}: {exc}")
    else:
        info["evidence_events_ok"] = None
        if not events_included:
            warnings.append("raw evidence events were not included; chain was not re-hashed offline")
    # Snapshot blobs + evidence digest (full only for digest recompute from content).
    evidence = manifest.get("evidence") or {}
    raw_included = bool(manifest.get("raw_evidence_included"))
    if not info["public"] and raw_included:
        from qsight.core import evidence_snapshot as _es

        for entry in evidence.get("snapshot_files") or []:
            if not isinstance(entry, Mapping):
                continue
            rel = str(entry.get("path") or "")
            digest = str(entry.get("digest") or "")
            fp = _safe_relpath(out_dir, rel)
            if fp is None or not fp.is_file():
                errors.append(f"missing snapshot blob: {rel}")
                continue
            try:
                blob = json.loads(fp.read_text(encoding="utf-8"))
                computed_snap = _es.payload_digest(_es.canonical_payload(
                    method=blob.get("method"), url=blob.get("url"), status=blob.get("status"),
                    req_headers=blob.get("req_headers"), resp_headers=blob.get("resp_headers"),
                    req_body=blob.get("req_body"), resp_body=blob.get("resp_body")))
                info["snapshots_checked"] += 1
                if computed_snap != digest:
                    errors.append(f"snapshot digest mismatch: {rel}")
                if not bool(blob.get("complete", 1)):
                    errors.append(f"snapshot is incomplete/truncated: {rel}")
                if _as_int(blob.get("req_len")) != len(str(blob.get("req_body") or "")) or \
                        _as_int(blob.get("resp_len")) != len(str(blob.get("resp_body") or "")):
                    errors.append(f"snapshot length mismatch: {rel}")
            except Exception as exc:                             # noqa: BLE001
                errors.append(f"invalid snapshot blob {rel}: {type(exc).__name__}: {exc}")
        stated_digests = sorted(str(x) for x in (evidence.get("snapshot_digests") or []))
        actual_digests = sorted(str(e.get("digest") or "") for e in
                                (evidence.get("snapshot_files") or []) if isinstance(e, Mapping))
        if stated_digests != actual_digests:
            errors.append("evidence.snapshot_digests does not match exported snapshot blobs")
    elif not raw_included:
        warnings.append("raw evidence was not included in this artifact; snapshot content was not re-hashed")
    # Evidence digest is computable from manifest metadata for both full and public.
    try:
        recomputed = _evidence_digest_from(
            evidence.get("snapshot_digests") or [],
            evidence.get("proof_chain") or {},
            (evidence.get("evidence_events") or {}).get("head"),
            (evidence.get("evidence_events") or {}).get("count"))
        info["evidence_digest_ok"] = recomputed == str(evidence.get("digest") or "")
        if not info["evidence_digest_ok"]:
            errors.append("evidence digest mismatch")
    except Exception as exc:                                     # noqa: BLE001
        errors.append(f"cannot recompute evidence digest: {type(exc).__name__}: {exc}")
    info["ok"] = not errors
    info["files_listed"] = len(listed)
    info["raw_evidence_included"] = bool(manifest.get("raw_evidence_included"))
    return info


# --------------------------------------------------------------------------- #
# List / CLI
# --------------------------------------------------------------------------- #
def _artifact_summary(path: Path) -> dict[str, Any] | None:
    try:
        m = json.loads((path / MANIFEST_NAME).read_text(encoding="utf-8"))
    except Exception:                                            # noqa: BLE001
        return None
    if not isinstance(m, dict):
        return None
    return {"path": str(path), "task_id": str(m.get("task_id") or ""),
            "created_at": str(m.get("created_at") or ""),
            "public": bool(m.get("public")), "schema": str(m.get("schema") or ""),
            "manifest_digest": str(m.get("manifest_digest") or ""),
            "raw_evidence_included": bool(m.get("raw_evidence_included")),
            "report_sha256": str((m.get("report") or {}).get("sha256") or ""),
            "evidence_digest": str((m.get("evidence") or {}).get("digest") or ""),
            "manifest": str(path / MANIFEST_NAME)}


def list_artifacts(root: Any = None) -> list[dict[str, Any]]:
    base = Path(root) if root is not None else DEFAULT_ROOT
    out: list[dict[str, Any]] = []
    if not base.is_dir():
        return out
    for child in sorted(base.iterdir()):
        if child.is_dir():
            item = _artifact_summary(child)
            if item is not None:
                out.append(item)
    out.sort(key=lambda x: (x.get("created_at") or "", x.get("task_id") or ""), reverse=True)
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="QSight reproducible run artifact")
    sub = ap.add_subparsers(dest="cmd", required=True)
    ex = sub.add_parser("export", help="export a run artifact")
    ex.add_argument("--db", default="data/qsight.db")
    ex.add_argument("--task", required=True)
    ex.add_argument("--out", default="")
    ex.add_argument("--root", default="")
    ex.add_argument("--public", action="store_true")
    ex.add_argument("--no-evidence", action="store_true")
    ex.add_argument("--no-events", action="store_true")
    ex.add_argument("--no-trace", action="store_true")
    ex.add_argument("--format", choices=["json", "text"], default="text")
    vf = sub.add_parser("verify", help="offline verify an artifact directory/manifest")
    vf.add_argument("path")
    vf.add_argument("--format", choices=["json", "text"], default="text")
    ls = sub.add_parser("list", help="list artifacts under a root")
    ls.add_argument("--root", default="")
    ls.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    if args.cmd == "verify":
        res = verify_run_artifact(args.path)
        if args.format == "json":
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            print(f"{'OK' if res.get('ok') else 'FAIL'} {res.get('task_id')} "
                  f"files={res.get('files_checked')} manifest={res.get('manifest_digest','')[:16]}")
            for e in res.get("errors") or []:
                print(f"  ERROR: {e}")
            for w in res.get("warnings") or []:
                print(f"  WARN: {w}")
        return 0 if res.get("ok") else 1

    if args.cmd == "list":
        items = list_artifacts(args.root or None)
        if args.json:
            print(json.dumps(items, ensure_ascii=False, indent=2))
        else:
            for it in items:
                print(f"{it['created_at']}  {it['task_id']}  "
                      f"{'public' if it['public'] else 'full'}  {it['path']}")
            if not items:
                print("(no artifacts)")
        return 0

    # export
    async def _run_export() -> dict[str, Any]:
        from qsight.db.store import Store

        st = Store(Path(args.db))
        await st.init()
        try:
            return await export_run_artifact(
                st, args.task,
                out_dir=(args.out or None),
                root=(args.root or None),
                public=bool(args.public),
                include_evidence=not bool(args.no_evidence),
                include_events=not bool(args.no_events),
                include_trace=not bool(args.no_trace),
                reason="cli")
        finally:
            with contextlib.suppress(Exception):
                await st.close()

    try:
        res = asyncio.run(_run_export())
    except Exception as exc:                                     # noqa: BLE001
        print(f"run_artifact export: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    if args.format == "json":
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"exported {res['task_id']} -> {res['path']}")
        print(f"manifest_digest={res['manifest_digest']} public={res['public']} "
              f"files={len(res['files'])} evidence_digest={res['evidence_digest'][:16]}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
