"""Web-focused KPI / reporting (read-only, deterministic).

Why this module exists
----------------------
The evaluation round is tracked across several families of tasks; only the Web
slice is actionable for the Web-focused capability work (docs/356).  Aggregate
``eval_ops`` numbers mix Web and non-Web tasks (e.g. TCP memory-safety and
firmware/reverse-engineering challenges), which hides the Web solve rate and
pollutes tool-adoption / evidence-funnel numbers.

This module computes a **Web-only** scorecard from the same persisted data that
``eval_ops`` uses (tasks, findings, flag candidates, tool runs, arena state):

* Web scope is decided from **description / type / category** with generic
  keyword cues (firmware, embedded, executable + reverse engineering, TCP line
  protocol, memory safety, ...).  There is **no task-code / family-code
  hardcoding**; a task called ``a-01`` with a firmware description is non-Web,
  a task called ``z-99`` with a Web description is Web.  Unknown/empty
  descriptions fail open (kept in Web scope, counted as ``unknown_kept``) so
  legacy tasks are not silently dropped.
* Web-only ``attempted / solved / score``: ``attempted`` = Web tasks present in
  the DB (same convention as the round reports: created Web tasks); ``solved``
  = platform-accepted flag / arena solved (or, for non-benchmark tasks without
  arena data, the declared goal-achieved); ``score`` counts only solved Web
  tasks and ``max_score`` is the Web slice of the round's total score.
* Evidence funnel: findings rows ``candidate`` -> ``verified`` ->
  ``verified_with_proof`` (proof_level >= 3 + evidence_quotes) ->
  ``impact_proven``; ``retracted`` is reported separately.
* Tool adoption: calls, task count, adoption rate over attempted Web tasks and
  OK rate per tool.  Zero-call tracked tools are included so missing routing is
  visible instead of disappearing.
* Time-to-proof: seconds from ``started_at`` to the first proof-backed
  verified finding or impact-proven finding; also reported separately for
  verified (any), verified-with-proof, impact-proven and accepted flag.
* Flag-vs-finding alignment: 2x2 matrix of platform-solved tasks vs tasks with
  at least one verified finding (both / flag-only / verified-only / neither),
  plus candidate-only and report-coverage counts.

Safety
------
* Read-only: DB opened with ``mode=ro``; no task/finding/flag state is changed.
* Secrets: flag values are never selected or emitted; only counts / ids /
  statuses.  Evidence quotes are only inspected for emptiness.
* Pure computation: ``compute_web_kpi(snapshot)`` works on an in-memory
  snapshot, so it can be tested without a DB.

CLI
---
::

    python -m qsight.core.web_kpi report [--db PATH] [--tmp-dir DIR]
        [--snapshot snapshot.json] [--format markdown|json] [--out PATH]
        [--append REPORT.md] [--numbered] [--tracked-tools a,b,c]
    python -m qsight.core.web_kpi snapshot [--db PATH] [--out PATH]

``--append`` is idempotent: the section is appended only when the Web KPI
marker/heading is not already present.  The module is also wired into
``qsight.reports.final_report.finalize_assessment_report`` as an opt-in
round-level appendix (``include_web_kpi=True`` or a pre-rendered
``web_kpi_section``).
"""

from __future__ import annotations

import argparse
import contextlib
import json
import math
import re
import sqlite3
import sys
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from qsight.core import eval_ops
from qsight.core.proof_gate import verified_with_proof

__all__ = [
    "SCHEMA_VERSION",
    "WEB_KPI_KIND",
    "WEB_KPI_SECTION_MARKER",
    "WEB_KPI_SECTION_HEADING",
    "FINAL_WEB_KPI_SECTION_HEADING",
    "REPORT_SECTION_HEADINGS",
    "ADOPTION_TOOLS",
    "NON_WEB_CATEGORIES",
    "WEB_CATEGORIES",
    "WebKpiError",
    "classify_web_scope",
    "is_web_scope",
    "load_web_kpi_snapshot",
    "compute_web_kpi",
    "render_web_kpi_section",
    "append_web_kpi_section",
    "has_web_kpi_section",
    "main",
]

SCHEMA_VERSION = 1
WEB_KPI_KIND = "qsight.web_kpi"

WEB_KPI_SECTION_MARKER = "<!-- qsight:web-kpi:v1 -->"
WEB_KPI_SECTION_HEADING = "## Web 聚焦 KPI（仅 Web 范围）"
FINAL_WEB_KPI_SECTION_HEADING = "## 10. Web 聚焦 KPI（仅 Web 范围）"
REPORT_SECTION_HEADINGS: tuple[str, ...] = (
    WEB_KPI_SECTION_HEADING,
    FINAL_WEB_KPI_SECTION_HEADING,
    "## 10. Web 聚焦 KPI",
    "## Web 聚焦 KPI",
)

#: Tools whose adoption is tracked by default (docs/356 §5.3 "新工具采用").
#: ``http_request`` is the baseline transport and is still reported under
#: ``tool_adoption.tools``; it is not part of the tracked "new tool" list.
ADOPTION_TOOLS: tuple[str, ...] = (
    "browser",
    "bin_inspect",
    "source_audit",
    "run_oracle",
    "graph_walk",
    "template_probe",
    "race_experiment",
    "blind_extract",
)

#: Explicit task/item categories that are definitely not Web.
NON_WEB_CATEGORIES: frozenset[str] = frozenset({
    "internal", "intranet", "source", "mobile", "android", "ios", "pwn",
    "binary", "reverse", "reversing", "rev", "crypto", "cryptography",
    "firmware", "embedded", "iot", "hardware", "forensics", "misc", "network",
    "kernel", "stego", "blockchain", "wireless", "radio", "rf", "ics", "scada",
})
#: Explicit task/item categories that are definitely Web.
WEB_CATEGORIES: frozenset[str] = frozenset({
    "web", "webapp", "web-app", "web_app", "api", "application", "http",
})
#: Category/type fields consulted for explicit Web vs non-Web overrides.
_CATEGORY_FIELDS: tuple[str, ...] = (
    "category", "type", "task_type", "scope_type", "kind",
)
#: Text fields consulted for generic description/type classification.
_TEXT_FIELDS: tuple[str, ...] = (
    "description", "summary", "goal", "title", "name", "category", "type",
    "task_type", "scope_type", "kind", "family", "tags", "labels",
    "success_criteria", "scope", "difficulty",
)
#: Boolean metadata overrides (explicit scope statements win over heuristics).
_BOOL_FIELDS: tuple[str, ...] = ("web", "is_web", "web_relevant", "in_web_scope")

#: Strong non-Web cues.  ``binary`` alone is intentionally NOT a cue: a Web
#: upload/evasion task can mention binary artefacts.  Only "executable file"
#: plus reverse-engineering / firmware / memory-safety / raw-protocol cues
#: exclude a task.  Order matters: it is the reported primary reason.
_STRONG_NON_WEB: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("firmware", re.compile(r"固件|firmware", re.I)),
    ("embedded", re.compile(
        r"嵌入式|\bembedded\b|\bmcu\b|\biot\b|物联网|单片机|智能门锁|智能终端", re.I)),
    ("reverse_engineering", re.compile(
        r"逆向分析|逆向工程|反编译|反汇编|\breverse[\s_-]*engineer|\bdecompil|\bdisassembl",
        re.I)),
    ("binary_artifact", re.compile(
        r"可执行文件|二进制文件|\bexecutable\s+file\b|\belf\s+(?:file|binary|executable|sample)\b"
        r"|\bpe\s+file\b", re.I)),
    ("memory_safety", re.compile(
        r"内存安全|内存破坏|内存漏洞|memory\s+(?:safety|corruption|bug)|buffer\s+overflow"
        r"|缓冲区溢出|内存越界|越界写|越界读|use[\s_-]*after[\s_-]*free|\buaf\b"
        r"|栈溢出|堆溢出|整数溢出|格式化字符串", re.I)),
    ("raw_protocol", re.compile(
        r"\btcp\b[^。.;\n]{0,12}(?:行|line)?\s*协议|\btcp\s+(?:line\s+)?protocol\b"
        r"|\braw\s+(?:tcp|udp|socket)\b", re.I)),
    ("pwn", re.compile(r"\bpwn\b|binary\s+exploitation|二进制利用", re.I)),
)
#: Web indicators, used for reason reporting and for cases where a description
#: mentions a raw protocol *and* Web nouns.
_WEB_HINTS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("http", re.compile(r"https?://|\bhttps?\b|\burl\b|\bwww\.", re.I)),
    ("web", re.compile(
        r"\bweb\b|web\s*(?:应用|服务|站点|页面)|网页|网站|站点|官网|门户", re.I)),
    ("ui", re.compile(
        r"页面|前端|后台|管理后台|控制台|面板|登录|登陆|注册|上传|下载|浏览器|browser", re.I)),
    ("api", re.compile(r"\bapi\b|接口|webhook|graphql|restful", re.I)),
    ("session", re.compile(r"cookie|session|jwt|oauth|token|csrf", re.I)),
)

#: Categories whose value is too generic to override the text classifier.
_NEUTRAL_CATEGORIES: frozenset[str] = frozenset({
    "", "general", "assessment", "bench", "benchmark", "tsecbench", "eval",
    "challenge", "ctf", "unknown", "other", "default",
})


class WebKpiError(ValueError):
    """Invalid input for the Web KPI / reporting module."""


# --------------------------------------------------------------------------- #
# small deterministic helpers
# --------------------------------------------------------------------------- #
def _norm(value: Any) -> str:
    return str(value or "").strip().lower()


def _int(value: Any, default: int = 0) -> int:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return default


def _round(value: float | int | None, digits: int = 6) -> float | int | None:
    if value is None:
        return None
    rounded = round(float(value), digits)
    return int(rounded) if rounded.is_integer() else rounded


def _rate(num: float, den: float) -> float:
    return float(num) / float(den) if den else 0.0


def _parse_ts(value: Any) -> datetime | None:
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        dt = value
    else:
        try:
            text = str(value).strip()
            if text.endswith("Z"):
                text = text[:-1] + "+00:00"
            dt = datetime.fromisoformat(text)
        except (TypeError, ValueError):
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _iso_or_none(dt: datetime | None) -> str | None:
    return dt.astimezone(timezone.utc).isoformat() if dt is not None else None


def _seconds_between(start: datetime | None, end: datetime | None) -> float | None:
    if start is None or end is None:
        return None
    return round((end - start).total_seconds(), 3)


def _time_stats(values: Iterable[Any]) -> dict[str, Any]:
    clean = sorted(
        float(v) for v in values
        if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)
    )
    if not clean:
        return {
            "available": 0, "mean_s": None, "median_s": None,
            "p90_s": None, "min_s": None, "max_s": None,
        }
    n = len(clean)
    mid = n // 2
    median = clean[mid] if n % 2 else (clean[mid - 1] + clean[mid]) / 2.0
    p90 = clean[min(n - 1, max(0, math.ceil(0.9 * n) - 1))]
    return {
        "available": n,
        "mean_s": round(sum(clean) / n, 3),
        "median_s": round(median, 3),
        "p90_s": round(p90, 3),
        "min_s": round(clean[0], 3),
        "max_s": round(clean[-1], 3),
    }


# --------------------------------------------------------------------------- #
# snapshot loading (DB read-only; richer than the eval_ops snapshot)
# --------------------------------------------------------------------------- #
def _connect_ro(db_path: str | Path) -> sqlite3.Connection:
    path = Path(db_path)
    uri = "file:" + str(path.resolve()).replace("\\", "/") + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def _select_all(conn: sqlite3.Connection, sql: str) -> list[dict[str, Any]]:
    cur = conn.execute(sql)
    try:
        return [dict(row) for row in cur.fetchall()]
    finally:
        with contextlib.suppress(Exception):
            cur.close()


def _enrich_snapshot(conn: sqlite3.Connection, snapshot: dict[str, Any]) -> None:
    """Overlay richer columns needed by the Web KPI (never flag values)."""
    warnings: list[str] = snapshot.setdefault("warnings", [])
    with contextlib.suppress(sqlite3.Error):
        snapshot["tasks"] = _select_all(
            conn,
            "SELECT id, title, goal, scope, category, success_criteria, status,"
            " terminal_reason, created_at, updated_at, started_at, finished_at, mode,"
            " rounds, token_used FROM tasks ORDER BY id",
        )
    with contextlib.suppress(sqlite3.Error):
        snapshot["findings"] = _select_all(
            conn,
            "SELECT id, task_id, title, severity, status, verify_state, impact_state,"
            " proof_level, verified_by, proof_basis, evidence_quotes, report,"
            " created_at, updated_at FROM findings ORDER BY id",
        )
    try:
        snapshot["tool_runs"] = _select_all(
            conn,
            "SELECT id, task_id, tool, ok, ms, created_at FROM tool_runs ORDER BY id",
        )
    except sqlite3.Error as exc:                                # noqa: BLE001
        snapshot["tool_runs"] = []
        warnings.append(f"web_kpi: tool_runs unavailable: {type(exc).__name__}")
    try:
        snapshot["reports"] = _select_all(
            conn,
            "SELECT task_id, COUNT(*) AS count, MAX(id) AS last_id FROM knowledge"
            " WHERE kind='report' GROUP BY task_id ORDER BY task_id",
        )
    except sqlite3.Error as exc:                                # noqa: BLE001
        snapshot["reports"] = []
        warnings.append(f"web_kpi: knowledge reports unavailable: {type(exc).__name__}")


def load_web_kpi_snapshot(
    db_path: str | Path | None = None,
    tmp_dir: str | Path | None = None,
    *,
    probe_pids: bool = False,
) -> dict[str, Any]:
    """Load a read-only snapshot enriched for Web KPI computation.

    The base snapshot (arena state / activity / oracle runs / settings /
    warnings) is collected through :func:`eval_ops.load_ops_snapshot`; tasks,
    findings and ``tool_runs`` are then re-read with the columns this module
    needs.  No flag value / secret column is selected.
    """
    try:
        snapshot = eval_ops.load_ops_snapshot(
            db_path=db_path, tmp_dir=tmp_dir, probe_pids=probe_pids)
    except sqlite3.Error as exc:
        raise WebKpiError(f"cannot open database: {exc}") from exc
    except eval_ops.OpsDiagnosticsError as exc:
        raise WebKpiError(str(exc)) from exc
    conn = _connect_ro(str(snapshot.get("db_path") or db_path or ""))
    try:
        _enrich_snapshot(conn, snapshot)
    finally:
        with contextlib.suppress(Exception):
            conn.close()
    snapshot["web_kpi_enriched"] = True
    return snapshot


def _load_snapshot_json(path: str | Path) -> dict[str, Any]:
    target = Path(path)
    if not target.exists():
        raise WebKpiError(f"snapshot file not found: {target}")
    try:
        payload = json.loads(target.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as exc:
        raise WebKpiError(f"cannot read snapshot {target}: {exc}") from exc
    if not isinstance(payload, Mapping):
        raise WebKpiError("snapshot JSON must be an object")
    return dict(payload)


# --------------------------------------------------------------------------- #
# generic Web scope classifier
# --------------------------------------------------------------------------- #
def _as_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, Mapping):
        return " ".join(_as_text(v) for v in value.values())
    if isinstance(value, (list, tuple, set, frozenset)):
        return " ".join(_as_text(v) for v in value)
    return str(value)


def _source_fields(task: Mapping[str, Any] | None,
                   arena_item: Mapping[str, Any] | None) -> tuple[list[str], list[str], bool | None]:
    """Collect category values, text chunks and optional explicit bool."""
    cats: list[str] = []
    chunks: list[str] = []
    explicit: bool | None = None
    for source in (task, arena_item):
        if not isinstance(source, Mapping):
            continue
        for key in _BOOL_FIELDS:
            got = source.get(key)
            if isinstance(got, bool) and explicit is None:
                explicit = got
        for key in _CATEGORY_FIELDS:
            got = _norm(source.get(key))
            if got:
                cats.append(got)
        for key in _TEXT_FIELDS:
            if key in _CATEGORY_FIELDS:
                continue
            text = _as_text(source.get(key))
            if text.strip():
                chunks.append(text)
    return cats, chunks, explicit


def _shared_scope_decision(probe: Mapping[str, Any]) -> dict[str, Any] | None:
    """Best-effort reuse of the shared Web-scope classifier, if present.

    ``engagement_scheduler`` owns the runtime scope filter.  When its public
    helpers exist we consult them first (after explicit category / strong cue
    checks) so scheduling and reporting agree; if the module or API is not
    available yet, the local generic classifier below is authoritative.
    """
    try:
        from qsight.core import engagement_scheduler as sched  # local import: avoid cycle
    except Exception:                                           # noqa: BLE001
        return None
    fn = getattr(sched, "web_scope_of", None) or getattr(sched, "classify_work_scope", None)
    if not callable(fn):
        return None
    try:
        decision = fn(probe)
    except Exception:                                           # noqa: BLE001
        return None
    scope = getattr(decision, "scope", None)
    in_scope = getattr(decision, "in_scope", None)
    reason = getattr(decision, "reason", "")
    matched = getattr(decision, "matched", ()) or ()
    if isinstance(decision, Mapping):
        scope = decision.get("scope", scope)
        in_scope = decision.get("in_scope", in_scope)
        reason = decision.get("reason", reason)
        matched = decision.get("matched", matched) or ()
    if scope not in {"web", "non_web", "unknown"}:
        return None
    if not isinstance(in_scope, bool):
        in_scope = scope != "non_web"
    return {
        "scope": scope,
        "in_scope": in_scope,
        "reason": str(reason or f"shared:{scope}"),
        "matched": tuple(str(x) for x in matched),
    }


def _decision(web: bool, *, scope: str, reason: str,
              matched: Sequence[str] = (), source: str = "text") -> dict[str, Any]:
    return {
        "web": bool(web),
        "in_scope": bool(web),
        "scope": scope,
        "reason": reason,
        "matched": list(dict.fromkeys(str(m) for m in matched)),
        "source": source,
    }


def classify_web_scope(
    task: Mapping[str, Any] | None = None,
    arena_item: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Classify one unit as Web / non-Web from description & type only.

    The decision order is:

    1. explicit boolean metadata (``web`` / ``is_web`` / ``web_relevant``);
    2. explicit non-Web category/type (``source``, ``mobile``, ``pwn``, ...);
    3. strong non-Web description cues (firmware, embedded, executable +
       reverse-engineering, TCP line protocol, memory safety, ...);
    4. explicit Web category/type (``web`` / ``api`` / ``application``);
    5. shared ``engagement_scheduler`` scope classifier when available;
    6. local Web indicators -> Web; otherwise fail-open unknown -> Web.

    Returns a JSON-friendly decision with ``web``, ``scope`` (``web`` /
    ``non_web`` / ``unknown``), ``in_scope``, ``reason``, ``matched`` and
    ``source``.  No task/family code is ever inspected.
    """
    cats, chunks, explicit = _source_fields(task, arena_item)
    text = "\n".join(chunks)

    if explicit is not None:
        if explicit:
            return _decision(True, scope="web", reason="metadata:web", source="metadata")
        return _decision(False, scope="non_web", reason="metadata:non_web", source="metadata")

    for cat in cats:
        if cat in NON_WEB_CATEGORIES:
            return _decision(False, scope="non_web", reason=f"category:{cat}",
                             matched=[f"category:{cat}"], source="category")

    strong_matches: list[str] = []
    for key, pattern in _STRONG_NON_WEB:
        if pattern.search(text):
            strong_matches.append(key)
    if strong_matches:
        return _decision(
            False, scope="non_web", reason=f"text:{strong_matches[0]}",
            matched=[f"text:{m}" for m in strong_matches], source="text",
        )

    for cat in cats:
        if cat in WEB_CATEGORIES:
            return _decision(True, scope="web", reason=f"category:{cat}",
                             matched=[f"category:{cat}"], source="category")

    hint_matches: list[str] = [
        key for key, pattern in _WEB_HINTS if pattern.search(text)
    ]

    # If a shared classifier is present, prefer it for the web/non_web call;
    # map ``unknown`` to our fail-open local decision so reports stay stable.
    probe: dict[str, Any] = {}
    for source in (task, arena_item):
        if isinstance(source, Mapping):
            for key in ("title", "goal", "description", "summary", "name",
                        "category", "type", "task_type", "family", "tags", "scope"):
                if key in source and key not in probe:
                    probe[key] = source.get(key)
    shared = _shared_scope_decision(probe)
    if shared is not None and shared["scope"] in {"web", "non_web"}:
        return _decision(
            shared["scope"] == "web",
            scope=shared["scope"],
            reason=f"shared:{shared['reason']}",
            matched=shared["matched"],
            source="shared",
        )

    if hint_matches:
        return _decision(
            True, scope="web", reason=f"text:{hint_matches[0]}",
            matched=[f"text:{m}" for m in hint_matches], source="text",
        )
    return _decision(
        True, scope="unknown", reason="unknown_keep", matched=(), source="fail_open")


def is_web_scope(
    task: Mapping[str, Any] | None = None,
    arena_item: Mapping[str, Any] | None = None,
) -> bool:
    """True when the unit belongs to the Web scope (unknown fails open)."""
    return bool(classify_web_scope(task, arena_item).get("web"))


# --------------------------------------------------------------------------- #
# snapshot structure helpers
# --------------------------------------------------------------------------- #
def _arena_items(arena_state: Any) -> list[dict[str, Any]]:
    """Normalize arena items (dict or list) like ``eval_ops._arena_items``."""
    items: list[dict[str, Any]] = []
    if not isinstance(arena_state, Mapping):
        return items
    raw = arena_state.get("items")
    if isinstance(raw, Mapping):
        for key, value in raw.items():
            if not isinstance(value, Mapping):
                continue
            item = dict(value)
            item["code"] = str(item.get("code") or item.get("unique_code") or key)
            item["task_id"] = str(item.get("task_id") or "")
            items.append(item)
    elif isinstance(raw, (list, tuple)):
        for index, value in enumerate(raw):
            if not isinstance(value, Mapping):
                continue
            item = dict(value)
            item["code"] = str(item.get("code") or item.get("unique_code") or f"#{index}")
            item["task_id"] = str(item.get("task_id") or "")
            items.append(item)
    return items


def _group_by_task(rows: Iterable[Any]) -> dict[str, list[Mapping[str, Any]]]:
    out: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for row in rows:
        if isinstance(row, Mapping):
            tid = str(row.get("task_id") or "")
            if tid:
                out[tid].append(row)
    return out


def _event_ts(row: Mapping[str, Any], *, kind: str) -> datetime | None:
    if kind == "impact":
        keys = ("impact_proven_at", "impact_at", "updated_at", "created_at")
    else:
        keys = ("verified_at", "verify_at", "updated_at", "created_at")
    for key in keys:
        ts = _parse_ts(row.get(key))
        if ts is not None:
            return ts
    return None


def _is_impact(row: Mapping[str, Any]) -> bool:
    return _norm(row.get("impact_state")) in {"impact-proven", "proven"}


def _proof_events(
    findings_rows: Sequence[Mapping[str, Any]],
    node_rows: Sequence[Mapping[str, Any]],
) -> tuple[list[datetime], list[datetime]]:
    """Strict proof event times for one task: (verified_with_proof, impact)."""
    verified_times: list[datetime] = []
    impact_times: list[datetime] = []
    for row in findings_rows:
        if verified_with_proof(row):
            ts = _event_ts(row, kind="verify")
            if ts is not None:
                verified_times.append(ts)
        if _is_impact(row):
            ts = _event_ts(row, kind="impact")
            if ts is not None:
                impact_times.append(ts)
    for node in node_rows:
        if _norm(node.get("kind")) != "finding":
            continue
        payload = node.get("payload")
        if isinstance(payload, str):
            try:
                payload = json.loads(payload)
            except (TypeError, ValueError):
                payload = {}
        row = dict(payload) if isinstance(payload, Mapping) else {}
        if not row.get("verify_state") and _norm(node.get("state")) == "verified":
            row["verify_state"] = "verified"
        has_finding_id = row.get("finding_id") is not None
        if not has_finding_id and verified_with_proof(row):
            ts = (_parse_ts(row.get("verified_at") or row.get("verify_at"))
                  or _parse_ts(node.get("updated_at") or node.get("created_at")))
            if ts is not None:
                verified_times.append(ts)
        if _is_impact(row):
            ts = (_parse_ts(row.get("impact_proven_at") or row.get("impact_at"))
                  or _parse_ts(node.get("updated_at") or node.get("created_at")))
            if ts is not None:
                impact_times.append(ts)
    return verified_times, impact_times


def _verified_proof_count(
    findings_rows: Sequence[Mapping[str, Any]],
    node_rows: Sequence[Mapping[str, Any]],
) -> int:
    """Count proof-backed verified findings without double counting node mirrors."""
    count = sum(1 for row in findings_rows if verified_with_proof(row))
    finding_ids = {_int(row.get("id"), 0) for row in findings_rows}
    for node in node_rows:
        if _norm(node.get("kind")) != "finding":
            continue
        payload = node.get("payload")
        if isinstance(payload, str):
            try:
                payload = json.loads(payload)
            except (TypeError, ValueError):
                payload = {}
        row = dict(payload) if isinstance(payload, Mapping) else {}
        if _int(row.get("finding_id"), 0) in finding_ids and row.get("finding_id") is not None:
            continue
        if not row.get("verify_state") and _norm(node.get("state")) == "verified":
            row["verify_state"] = "verified"
        if verified_with_proof(row):
            count += 1
    return count


# --------------------------------------------------------------------------- #
# Web KPI computation
# --------------------------------------------------------------------------- #
def _item_flag_counts(item: Mapping[str, Any]) -> tuple[int, int]:
    total = item.get("total_flags")
    if total is None:
        total = item.get("flag_count")
    return _int(item.get("correct_flags"), 0), _int(total, 0)


def _item_solved(item: Mapping[str, Any] | None) -> bool:
    if not isinstance(item, Mapping):
        return False
    if _norm(item.get("status")) == "solved":
        return True
    correct, total = _item_flag_counts(item)
    return total > 0 and correct >= total


def _item_max_score(item: Mapping[str, Any] | None) -> int:
    if not isinstance(item, Mapping):
        return 0
    for key in ("total_score", "max_score", "score_total"):
        value = item.get(key)
        if value is not None:
            return max(0, _int(value, 0))
    return 0


def _started_at(task: Mapping[str, Any] | None, item: Mapping[str, Any] | None) -> datetime | None:
    for source in (task, item):
        if not isinstance(source, Mapping):
            continue
        ts = (_parse_ts(source.get("started_at")) or _parse_ts(source.get("first_started_at"))
              or _parse_ts(source.get("created_at")))
        if ts is not None:
            return ts
    return None


def _unit_label(unit: Mapping[str, Any]) -> str:
    code = str(unit.get("code") or "").strip()
    tid = str(unit.get("task_id") or "").strip()
    return code or tid or str(unit.get("unit_id") or "?")


def _build_unit(
    *,
    task: Mapping[str, Any] | None,
    item: Mapping[str, Any] | None,
    metrics: Mapping[str, Any] | None,
    decision: Mapping[str, Any],
    findings_rows: Sequence[Mapping[str, Any]],
    node_rows: Sequence[Mapping[str, Any]],
    tool_rows: Sequence[Mapping[str, Any]],
    report_count: int,
) -> dict[str, Any]:
    tid = str((task or {}).get("id") or (item or {}).get("task_id") or "")
    code = str((item or {}).get("code") or "")
    attempted = task is not None
    m = metrics if isinstance(metrics, Mapping) else {}
    has_arena = item is not None

    accepted_flags = max(0, _int(m.get("flags_accepted"), 0))
    arena_score = max(0, _int(m.get("arena_score"), 0))
    arena_status = _norm((item or {}).get("status"))
    arena_complete = bool(has_arena and _item_solved(item))
    arena_solved = bool(has_arena and arena_status == "solved")
    declared = bool(m.get("flag_achieved"))
    accepted = bool(accepted_flags > 0 or arena_score > 0 or arena_complete)
    # For benchmark units the platform result is authoritative (incl. accepted
    # flags on an item whose arena terminal status still says "submitted").
    # For standalone general tasks without arena data, the declared outcome is
    # all we have.
    solved = accepted if has_arena else declared
    score = arena_score if solved else 0
    max_score = _item_max_score(item) if has_arena else 0

    verification_times, impact_times = _proof_events(findings_rows, node_rows)
    start = _started_at(task, item)
    proof_times = verification_times + impact_times
    proof_at = min(proof_times) if proof_times else None
    first_proof_verified = min(verification_times) if verification_times else None
    first_impact = min(impact_times) if impact_times else None

    started = bool(
        (task or {}).get("started_at")
        or (item or {}).get("started_at")
        or (item or {}).get("first_started_at")
        or arena_status not in {"", "not_run", "pending", "queued"}
        or _int((item or {}).get("attempt"), 0) > 0
    )
    tool_names = sorted({
        str(row.get("tool") or "").strip()
        for row in tool_rows if str(row.get("tool") or "").strip()
    })
    title = str(
        (task or {}).get("title") or (item or {}).get("title")
        or (item or {}).get("name") or code or tid or "?"
    )

    return {
        "unit_id": tid or f"arena:{code or len(findings_rows)}",
        "task_id": tid,
        "code": code,
        "title": title,
        "attempted": attempted,
        "started": started if attempted else False,
        "status": str((task or {}).get("status") or ""),
        "arena_status": arena_status,
        "terminal_reason": str((task or {}).get("terminal_reason") or ""),
        "web": bool(decision.get("web")),
        "scope": str(decision.get("scope") or ""),
        "scope_reason": str(decision.get("reason") or ""),
        "scope_matched": list(decision.get("matched") or []),
        "scope_source": str(decision.get("source") or ""),
        "solved": bool(solved),
        "accepted": bool(accepted),
        "declared_flag_achieved": declared,
        "arena_solved": arena_solved,
        "score": int(score),
        "max_score": int(max_score),
        "arena_reported_score": int(arena_score),
        "accepted_flags": int(accepted_flags),
        "flag_candidates": max(0, _int(m.get("flag_candidates"), 0)),
        "candidates": max(0, _int(m.get("candidates"), 0)),
        "verified": max(0, _int(m.get("verified"), 0)),
        "verified_with_proof": int(_verified_proof_count(findings_rows, node_rows)),
        "impact_proven": max(0, _int(m.get("impact_proven"), 0)),
        "retracted": max(0, _int(m.get("retracted"), 0)),
        "verified_rate": m.get("verified_rate"),
        "impact_proven_rate": m.get("impact_proven_rate"),
        "wall_seconds": m.get("wall_seconds"),
        "time_to_first_fact_s": m.get("time_to_first_fact_s"),
        "time_to_first_finding_s": m.get("time_to_first_finding_s"),
        "time_to_first_verified_s": m.get("time_to_first_verified_s"),
        "time_to_first_impact_proven_s": m.get("time_to_first_impact_proven_s"),
        "time_to_first_flag_s": m.get("time_to_first_flag_s"),
        "first_verified_at": m.get("first_verified_at"),
        "first_impact_proven_at": m.get("first_impact_proven_at"),
        "first_flag_at": m.get("first_flag_at"),
        "started_at": _iso_or_none(start),
        "time_to_first_verified_with_proof_s": _seconds_between(start, first_proof_verified),
        "time_to_proof_s": _seconds_between(start, proof_at),
        "proof_at": _iso_or_none(proof_at),
        "report_count": int(report_count),
        "tools_used": tool_names,
        "tool_calls": len(tool_rows),
    }


def _tool_adoption(
    attempted_units: Sequence[Mapping[str, Any]],
    tool_rows: Sequence[Mapping[str, Any]],
    tracked_tools: Sequence[str],
) -> dict[str, Any]:
    attempted_ids = [str(u.get("task_id") or "") for u in attempted_units if u.get("task_id")]
    ids = set(attempted_ids)
    n_tasks = len(attempted_ids)
    filtered = [r for r in tool_rows if isinstance(r, Mapping) and str(r.get("task_id") or "") in ids]
    by_tool_tasks: dict[str, set[str]] = defaultdict(set)
    by_tool_calls: Counter[str] = Counter()
    by_tool_ok: Counter[str] = Counter()
    by_tool_ms: Counter[str] = Counter()
    for row in filtered:
        tool = str(row.get("tool") or "").strip()
        if not tool:
            continue
        by_tool_calls[tool] += 1
        if row.get("ok"):
            by_tool_ok[tool] += 1
        by_tool_ms[tool] += max(0, _int(row.get("ms"), 0))
        by_tool_tasks[tool].add(str(row.get("task_id") or ""))
    total_calls = sum(by_tool_calls.values())

    def _stat(tool: str) -> dict[str, Any]:
        calls = int(by_tool_calls.get(tool, 0))
        task_count = len(by_tool_tasks.get(tool, ()))
        ok = int(by_tool_ok.get(tool, 0))
        return {
            "tool": tool,
            "calls": calls,
            "tasks": task_count,
            "adoption_rate": _round(_rate(task_count, n_tasks), 6),
            "ok_calls": ok,
            "ok_rate": _round(_rate(ok, calls), 6) if calls else None,
            "ms": int(by_tool_ms.get(tool, 0)),
        }

    tracked = [_stat(str(tool)) for tool in tracked_tools]
    all_tools = {
        tool: _stat(tool)
        for tool in sorted(by_tool_calls, key=lambda t: (-by_tool_calls[t], t))
    }
    tracked_set = set(tracked_tools)
    untracked = [stat for tool, stat in all_tools.items() if tool not in tracked_set]
    tracked_task_sets: set[str] = set()
    for tool in tracked_tools:
        tracked_task_sets |= by_tool_tasks.get(tool, set())

    return {
        "attempted_tasks": n_tasks,
        "total_calls": total_calls,
        "tasks_with_tool_runs": len({tid for tool in by_tool_tasks for tid in by_tool_tasks[tool]}),
        "tracked_tools": list(tracked_tools),
        "tracked": tracked,
        "tasks_with_tracked_tool": len(tracked_task_sets),
        "tracked_tool_adoption_rate": _round(_rate(len(tracked_task_sets), n_tasks), 6),
        "untracked_calls": int(sum(stat["calls"] for stat in untracked)),
        "untracked_tools": untracked,
        "tools": all_tools,
    }


def compute_web_kpi(
    snapshot: Mapping[str, Any],
    *,
    tracked_tools: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Compute the Web-only scorecard from a snapshot (pure, deterministic).

    Accepts an ``eval_ops`` snapshot or the enriched snapshot returned by
    :func:`load_web_kpi_snapshot`.  Missing optional sections degrade to zero
    counts rather than raising.
    """
    if not isinstance(snapshot, Mapping):
        raise WebKpiError("snapshot must be an object")
    try:
        metrics = eval_ops.compute_ops_metrics(snapshot)
    except eval_ops.OpsDiagnosticsError as exc:
        raise WebKpiError(str(exc)) from exc
    per_task: Mapping[str, Mapping[str, Any]] = metrics.get("per_task") or {}

    tasks = sorted(
        (dict(t) for t in (snapshot.get("tasks") or []) if isinstance(t, Mapping)),
        key=lambda t: str(t.get("id") or ""),
    )
    task_by_id = {str(t.get("id") or ""): t for t in tasks if str(t.get("id") or "")}
    items = _arena_items(snapshot.get("arena_state"))
    item_by_task: dict[str, Mapping[str, Any]] = {}
    items_without_task: list[Mapping[str, Any]] = []
    for item in sorted(items, key=lambda it: str(it.get("code") or "")):
        tid = str(item.get("task_id") or "")
        if tid and tid in task_by_id and tid not in item_by_task:
            item_by_task[tid] = item
        elif not tid or tid not in task_by_id:
            items_without_task.append(item)

    findings_by_task = _group_by_task(snapshot.get("findings") or [])
    nodes_by_task = _group_by_task(
        [n for n in (snapshot.get("nodes") or []) if isinstance(n, Mapping)
         and _norm(n.get("kind")) == "finding"]
    )
    tool_rows = snapshot.get("tool_runs")
    tool_rows = [r for r in tool_rows if isinstance(r, Mapping)] if isinstance(tool_rows, list) else []
    tool_by_task = _group_by_task(tool_rows)
    report_counts: Counter[str] = Counter()
    for row in snapshot.get("reports") or []:
        if not isinstance(row, Mapping):
            continue
        tid = str(row.get("task_id") or "")
        if tid:
            count = _int(row.get("count") or row.get("report_count") or 1, 1)
            report_counts[tid] = max(report_counts[tid], max(1, count))

    web_units: list[dict[str, Any]] = []
    excluded_units: list[dict[str, Any]] = []

    def _add(unit: dict[str, Any]) -> None:
        if unit.get("web"):
            web_units.append(unit)
        else:
            excluded_units.append({
                "unit_id": unit.get("unit_id"),
                "task_id": unit.get("task_id"),
                "code": unit.get("code"),
                "title": unit.get("title"),
                "attempted": bool(unit.get("attempted")),
                "scope": unit.get("scope"),
                "reason": unit.get("scope_reason"),
                "matched": list(unit.get("scope_matched") or []),
                "source": unit.get("scope_source"),
            })

    for task in tasks:
        tid = str(task.get("id") or "")
        item = item_by_task.get(tid)
        decision = classify_web_scope(task, item)
        unit = _build_unit(
            task=task,
            item=item,
            metrics=per_task.get(tid),
            decision=decision,
            findings_rows=findings_by_task.get(tid, []),
            node_rows=nodes_by_task.get(tid, []),
            tool_rows=tool_by_task.get(tid, []),
            report_count=int(report_counts.get(tid, 0)),
        )
        _add(unit)

    for index, item in enumerate(items_without_task):
        decision = classify_web_scope(None, item)
        code = str(item.get("code") or f"#{index}")
        tid = str(item.get("task_id") or "")
        unit = _build_unit(
            task=None,
            item=item,
            metrics=None,
            decision=decision,
            findings_rows=findings_by_task.get(tid, []) if tid else [],
            node_rows=nodes_by_task.get(tid, []) if tid else [],
            tool_rows=[],
            report_count=int(report_counts.get(tid, 0)) if tid else 0,
        )
        unit["unit_id"] = tid or f"arena:{code}"
        _add(unit)

    web_units.sort(key=lambda u: (str(u.get("code") or ""), str(u.get("task_id") or "")))
    excluded_units.sort(key=lambda u: (str(u.get("code") or ""), str(u.get("unit_id") or "")))
    attempted = [u for u in web_units if u.get("attempted")]
    solved_units = [u for u in attempted if u.get("solved")]

    scope_total = len(web_units) + len(excluded_units)
    web_scope = len(web_units)
    attempted_n = len(attempted)
    solved_n = len(solved_units)
    score = sum(int(u.get("score") or 0) for u in solved_units)
    max_score = sum(int(u.get("max_score") or 0) for u in web_units)
    attempted_max_score = sum(int(u.get("max_score") or 0) for u in attempted)
    arena_solved = sum(1 for u in attempted if u.get("arena_solved"))
    accepted_n = sum(1 for u in attempted if u.get("accepted"))
    started_n = sum(1 for u in attempted if u.get("started"))
    arena_counts = Counter(
        str(u.get("arena_status") or ("unknown" if u.get("attempted") else "not_run"))
        for u in attempted
    )
    excluded_reasons = Counter(
        str(u.get("reason") or "unknown") for u in excluded_units
    )
    unknown_kept = sum(
        1 for u in web_units if str(u.get("scope") or "") == "unknown"
    )

    # --- evidence funnel ---------------------------------------------------
    candidates = sum(int(u.get("candidates") or 0) for u in attempted)
    verified = sum(int(u.get("verified") or 0) for u in attempted)
    verified_proof = sum(int(u.get("verified_with_proof") or 0) for u in attempted)
    impact = sum(int(u.get("impact_proven") or 0) for u in attempted)
    retracted = sum(int(u.get("retracted") or 0) for u in attempted)
    candidate_tasks = sum(1 for u in attempted if int(u.get("candidates") or 0) > 0)
    verified_tasks = sum(1 for u in attempted if int(u.get("verified") or 0) > 0)
    verified_proof_tasks = sum(1 for u in attempted if int(u.get("verified_with_proof") or 0) > 0)
    impact_tasks = sum(1 for u in attempted if int(u.get("impact_proven") or 0) > 0)
    # candidate-only findings: neither verified, nor impact-proven, nor retracted
    candidate_only_findings = 0
    for u in attempted:
        rows = findings_by_task.get(str(u.get("task_id") or ""), [])
        for row in rows:
            if (_norm(row.get("verify_state")) == "verified"
                    or _norm(row.get("verify_state")) in {
                        "not-reproduced", "not_reproduced", "retracted", "false-positive",
                        "false_positive", "discarded", "invalid", "refuted", "rejected"}
                    or _is_impact(row)):
                continue
            candidate_only_findings += 1
    funnel = {
        "candidate": candidates,
        "candidates": candidates,
        "candidate_only": candidate_only_findings,
        "verified": verified,
        "verified_with_proof": verified_proof,
        "impact": impact,
        "impact_proven": impact,
        "retracted": retracted,
        "candidate_tasks": candidate_tasks,
        "verified_tasks": verified_tasks,
        "verified_with_proof_tasks": verified_proof_tasks,
        "impact_proven_tasks": impact_tasks,
        "verified_rate": _round(_rate(verified, candidates), 6),
        "proof_verified_rate": _round(_rate(verified_proof, candidates), 6),
        "impact_proven_rate": _round(_rate(impact, candidates), 6),
        "impact_proven_given_verified": _round(_rate(impact, verified), 6),
        "verified_with_proof_rate": _round(_rate(verified_proof, verified), 6),
    }

    # --- tool adoption -----------------------------------------------------
    tracked = tuple(tracked_tools) if tracked_tools else ADOPTION_TOOLS
    tool_adoption = _tool_adoption(attempted, tool_rows, tracked)
    # A snapshot without any tool_runs section genuinely has "no data"; do not
    # pretend every tracked tool was called zero times when the section is
    # simply absent.
    tool_adoption["data_present"] = any(
        key in snapshot for key in ("tool_runs", "oracle_tool_runs")
    )

    # --- time-to-proof -----------------------------------------------------
    proof_stats = _time_stats(u.get("time_to_proof_s") for u in attempted)
    time_to_proof = {
        "definition": (
            "seconds from task started_at (fallback created_at) to the earliest "
            "proof-backed verified finding (verify_state=verified and proof_level>=3 and "
            "non-empty evidence_quotes) or impact-proven finding (impact_state in "
            "{impact-proven, proven}); accepted flags are reported separately as time-to-flag"
        ),
        "proof": proof_stats,
        "verified_with_proof": _time_stats(
            u.get("time_to_first_verified_with_proof_s") for u in attempted),
        "verified": _time_stats(
            u.get("time_to_first_verified_s") for u in attempted),
        "impact_proven": _time_stats(
            u.get("time_to_first_impact_proven_s") for u in attempted),
        "flag": _time_stats(
            u.get("time_to_first_flag_s") for u in attempted),
        "per_task": {
            str(u.get("task_id")): {
                "started_at": u.get("started_at"),
                "proof_at": u.get("proof_at"),
                "time_to_proof_s": u.get("time_to_proof_s"),
                "time_to_first_verified_s": u.get("time_to_first_verified_s"),
                "time_to_first_verified_with_proof_s": u.get(
                    "time_to_first_verified_with_proof_s"),
                "time_to_first_impact_proven_s": u.get("time_to_first_impact_proven_s"),
                "time_to_first_flag_s": u.get("time_to_first_flag_s"),
            }
            for u in attempted
        },
    }

    # --- flag vs finding alignment -----------------------------------------
    both_ids: list[str] = []
    flag_only_ids: list[str] = []
    verified_only_ids: list[str] = []
    neither_ids: list[str] = []
    candidate_only_ids: list[str] = []
    solved_with_proof_ids: list[str] = []
    solved_with_report_ids: list[str] = []
    verified_with_report_ids: list[str] = []
    for u in attempted:
        label = _unit_label(u)
        solved = bool(u.get("solved"))
        has_verified = int(u.get("verified") or 0) > 0
        has_candidates = int(u.get("candidates") or 0) > 0
        has_report = int(u.get("report_count") or 0) > 0
        if solved and has_verified:
            both_ids.append(label)
        elif solved and not has_verified:
            flag_only_ids.append(label)
        elif has_verified and not solved:
            verified_only_ids.append(label)
        else:
            neither_ids.append(label)
        if has_candidates and not has_verified and not solved:
            candidate_only_ids.append(label)
        if solved and int(u.get("verified_with_proof") or 0) > 0:
            solved_with_proof_ids.append(label)
        if solved and has_report:
            solved_with_report_ids.append(label)
        if has_verified and has_report:
            verified_with_report_ids.append(label)

    judged = len(both_ids) + len(flag_only_ids) + len(verified_only_ids)
    flag_finding_alignment = {
        "definition": (
            "Web attempted tasks split by platform-solved vs >=1 verified finding: "
            "both / flag_only (solved, no verified finding) / verified_only "
            "(verified finding, not solved) / neither; candidate_only = has findings "
            "but neither verified nor solved. alignment_rate = both / (both + flag_only "
            "+ verified_only)."
        ),
        "both": len(both_ids),
        "flag_only": len(flag_only_ids),
        "verified_only": len(verified_only_ids),
        "neither": len(neither_ids),
        "candidate_only_tasks": len(candidate_only_ids),
        "both_tasks": both_ids,
        "flag_only_tasks": flag_only_ids,
        "verified_only_tasks": verified_only_ids,
        "neither_tasks": neither_ids,
        "candidate_only_task_list": candidate_only_ids,
        "alignment_rate": _round(_rate(len(both_ids), judged), 6) if judged else None,
        "flag_evidence_coverage": (
            _round(_rate(len(both_ids), solved_n), 6) if solved_n else None),
        "verified_conversion_rate": (
            _round(_rate(len(both_ids), len(both_ids) + len(verified_only_ids)), 6)
            if (len(both_ids) + len(verified_only_ids)) else None),
        "solved_with_verified_proof": len(solved_with_proof_ids),
        "solved_with_verified_proof_tasks": solved_with_proof_ids,
        "solved_with_report": len(solved_with_report_ids),
        "solved_without_report": solved_n - len(solved_with_report_ids),
        "verified_with_report": len(verified_with_report_ids),
        "accepted_flags": sum(int(u.get("accepted_flags") or 0) for u in attempted),
        "verified_findings": verified,
        "impact_findings": impact,
        "candidate_findings": candidates,
    }

    # --- per-task view (Web attempted only) ---------------------------------
    per_web_task: dict[str, dict[str, Any]] = {}
    for u in attempted:
        tid = str(u.get("task_id") or "")
        per_web_task[tid] = {
            "unit_id": u.get("unit_id"),
            "task_id": tid,
            "code": u.get("code"),
            "title": u.get("title"),
            "status": u.get("status"),
            "arena_status": u.get("arena_status"),
            "terminal_reason": u.get("terminal_reason"),
            "solved": bool(u.get("solved")),
            "accepted": bool(u.get("accepted")),
            "score": int(u.get("score") or 0),
            "max_score": int(u.get("max_score") or 0),
            "accepted_flags": int(u.get("accepted_flags") or 0),
            "candidates": int(u.get("candidates") or 0),
            "verified": int(u.get("verified") or 0),
            "verified_with_proof": int(u.get("verified_with_proof") or 0),
            "impact_proven": int(u.get("impact_proven") or 0),
            "retracted": int(u.get("retracted") or 0),
            "time_to_proof_s": u.get("time_to_proof_s"),
            "time_to_first_verified_s": u.get("time_to_first_verified_s"),
            "time_to_first_verified_with_proof_s": u.get(
                "time_to_first_verified_with_proof_s"),
            "time_to_first_impact_proven_s": u.get("time_to_first_impact_proven_s"),
            "time_to_first_flag_s": u.get("time_to_first_flag_s"),
            "report_count": int(u.get("report_count") or 0),
            "tool_calls": int(u.get("tool_calls") or 0),
            "tools_used": list(u.get("tools_used") or []),
            "scope_reason": u.get("scope_reason"),
        }

    payload: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "kind": WEB_KPI_KIND,
        "as_of": snapshot.get("captured_at"),
        "scope": {
            "definition": (
                "Web scope is inferred from description/type/category with generic cues "
                "(firmware, embedded/MCU/IoT, reverse engineering, executable artefacts, "
                "TCP line protocol, memory safety, pwn); no family/task code is inspected. "
                "Unknown descriptions fail open and are counted as unknown_kept."
            ),
            "total_units": scope_total,
            "total_tasks": len(tasks),
            "web_units": web_scope,
            "web_tasks_attempted": attempted_n,
            "web_tasks_not_attempted": web_scope - attempted_n,
            "excluded_non_web_units": len(excluded_units),
            "excluded_non_web_tasks": sum(1 for u in excluded_units if u.get("attempted")),
            "excluded_reasons": dict(sorted(excluded_reasons.items())),
            "unknown_kept": unknown_kept,
        },
        "web": {
            "attempted": attempted_n,
            "started": started_n,
            "not_started": attempted_n - started_n,
            "solved": solved_n,
            "accepted": accepted_n,
            "solved_rate": _round(_rate(solved_n, attempted_n), 6),
            "solved_rate_of_scope": _round(_rate(solved_n, web_scope), 6),
            "score": int(score),
            "max_score": int(max_score),
            "attempted_max_score": int(attempted_max_score),
            "score_rate": _round(_rate(score, max_score), 6),
            "score_rate_attempted": _round(_rate(score, attempted_max_score), 6),
            "score_per_solved": _round(_rate(score, solved_n), 2) if solved_n else None,
            "arena_solved": int(arena_solved),
            "arena_status_counts": dict(sorted(arena_counts.items())),
            "pending_submitted": int(arena_counts.get("submitted", 0)),
        },
        # Convenience top-level aliases for quick consumers / scripts.
        "web_attempted": attempted_n,
        "web_solved": solved_n,
        "web_score": int(score),
        "web_max_score": int(max_score),
        "web_solved_rate": _round(_rate(solved_n, attempted_n), 6),
        "web_score_rate": _round(_rate(score, max_score), 6),
        "web_units": web_scope,
        "excluded_non_web": len(excluded_units),
        "funnel": funnel,
        "tool_adoption": tool_adoption,
        "time_to_proof": time_to_proof,
        "flag_finding_alignment": flag_finding_alignment,
        "per_task": per_web_task,
        "excluded": excluded_units,
        "definitions": {
            "attempted": "Web units with a task row in the DB (created Web tasks).",
            "solved": (
                "Platform-accepted outcome: accepted flag / arena solved / arena score > 0. "
                "For tasks without arena data, the declared goal-achieved outcome is used. "
                "A bare terminal self-claim never overrides a non-solved arena item."
            ),
            "score": (
                "Arena score of solved Web tasks only; max_score is the sum of total_score "
                "over all Web units (scope denominator); attempted_max_score excludes "
                "Web units without a task row."
            ),
            "verified_with_proof": (
                "finding rows with verify_state=verified, proof_level>=3 and non-empty "
                "evidence_quotes (proof_gate.verified_with_proof)."
            ),
            "tool_adoption": (
                "Tracked tools are reported even with zero calls. adoption_rate = distinct "
                "attempted Web tasks that called the tool / attempted Web tasks; ok_rate = "
                "ok calls / calls."
            ),
            "alignment": (
                "both = solved and has >=1 verified finding; flag_only = solved without a "
                "verified finding; verified_only = verified finding without a solved flag."
            ),
        },
    }
    return payload


# --------------------------------------------------------------------------- #
# Markdown report section
# --------------------------------------------------------------------------- #
def _pct(n: Any, d: Any) -> str:
    num = float(n or 0)
    den = float(d or 0)
    if den <= 0:
        return "—"
    return f"{100.0 * num / den:.1f}%"


def _secs(value: Any) -> str:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return "—"
    value = float(value)
    if value < 120:
        return f"{value:.1f}s"
    return f"{value / 60.0:.1f}min（{value:.0f}s）"


def _ids(items: Sequence[Any], limit: int = 12) -> str:
    vals = [str(x) for x in items if str(x)]
    if not vals:
        return "—"
    shown = "、".join(vals[:limit])
    if len(vals) > limit:
        shown += f" …（共 {len(vals)} 个）"
    return shown


def _stat_row(label: str, stats: Mapping[str, Any]) -> str:
    return (
        f"| {label} | {stats.get('available', 0)} | {_secs(stats.get('mean_s'))} | "
        f"{_secs(stats.get('median_s'))} | {_secs(stats.get('p90_s'))} | "
        f"{_secs(stats.get('min_s'))} | {_secs(stats.get('max_s'))} |"
    )


def _excluded_summary(kpi: Mapping[str, Any], limit: int = 12) -> str:
    excluded = kpi.get("excluded")
    if not isinstance(excluded, list) or not excluded:
        return "无"
    parts: list[str] = []
    for row in excluded:
        if not isinstance(row, Mapping):
            continue
        label = str(row.get("code") or row.get("task_id") or row.get("unit_id") or "?")
        reason = str(row.get("reason") or "").split(":", 1)[-1] or "non_web"
        parts.append(f"{label}（{reason}）")
    if not parts:
        return "无"
    shown = "、".join(parts[:limit])
    if len(parts) > limit:
        shown += f" …（共 {len(parts)} 个）"
    return shown


def render_web_kpi_section(
    kpi: Mapping[str, Any],
    *,
    numbered: bool = False,
    include_marker: bool = True,
    limit: int = 12,
) -> str:
    """Render the Web-only KPI block as Markdown (deterministic).

    ``numbered=True`` produces the ``## 10.`` / ``### 10.x`` headings used when
    appending to the assessment final report; otherwise plain ``##`` headings
    are used for standalone reports / CLI output.
    """
    if not isinstance(kpi, Mapping):
        raise TypeError("render_web_kpi_section expects a Web KPI mapping")
    scope = kpi.get("scope") if isinstance(kpi.get("scope"), Mapping) else {}
    web = kpi.get("web") if isinstance(kpi.get("web"), Mapping) else {}
    funnel = kpi.get("funnel") if isinstance(kpi.get("funnel"), Mapping) else {}
    tools = kpi.get("tool_adoption") if isinstance(kpi.get("tool_adoption"), Mapping) else {}
    timing = kpi.get("time_to_proof") if isinstance(kpi.get("time_to_proof"), Mapping) else {}
    align = (kpi.get("flag_finding_alignment")
             if isinstance(kpi.get("flag_finding_alignment"), Mapping) else {})

    prefix = "10." if numbered else ""
    head = FINAL_WEB_KPI_SECTION_HEADING if numbered else WEB_KPI_SECTION_HEADING

    def sub(n: int, title: str) -> str:
        return f"### {prefix}{n} {title}" if numbered else f"### {title}"

    lines: list[str] = []
    if include_marker:
        lines += [WEB_KPI_SECTION_MARKER, ""]
    lines += [
        head,
        "",
        "> 本章节由 `qsight.core.web_kpi` 依据任务/题目描述与类型、findings、flag 候选、"
        "tool_runs 与 arena 状态确定性生成（只读，不改写任务或 finding）。"
        "Web 范围按描述/类型关键词判定（固件、嵌入式、逆向、可执行文件、TCP 行协议、"
        "内存安全、pwn 等非 Web 特征排除），**不按题号/家族代码硬编码**；"
        "描述不足/无明确 Web 线索时 fail-open 保留并计入 `unknown_kept`。"
        "`candidate` 只是未验证疑点；`verified_with_proof` 需 proof_level≥3 且 "
        "evidence_quotes 非空；flag 值不进入本报告。",
        "",
    ]

    # --- 1. scope & solve --------------------------------------------------
    excluded_reasons = scope.get("excluded_reasons") or {}
    reason_text = "、".join(
        f"{str(k).split(':', 1)[-1]}={v}" for k, v in excluded_reasons.items()
    ) or "无"
    arena_counts = web.get("arena_status_counts") or {}
    status_text = "、".join(f"{k}={v}" for k, v in arena_counts.items()) or "无"
    submitted_note = ""
    if web.get("pending_submitted"):
        submitted_note = (
            f"；arena 终态 `submitted` {web.get('pending_submitted')}（其中已接受 flag 的"
            f"计入 accepted/solved，终态 `solved` 为 {web.get('arena_solved')}；"
            "两者差异可由对账时序解释）"
        )
    lines += [
        sub(1, "Web 范围与解题（solved / attempted / score）"),
        "",
        f"- 范围判定：总单元 {scope.get('total_units', 0)}（有任务 {scope.get('total_tasks', 0)}）"
        f" → **Web {scope.get('web_units', 0)}**（有任务/attempted "
        f"{scope.get('web_tasks_attempted', 0)}，未建任务 "
        f"{scope.get('web_tasks_not_attempted', 0)}）· 排除非 Web "
        f"{scope.get('excluded_non_web_units', 0)}（其中有任务 "
        f"{scope.get('excluded_non_web_tasks', 0)}）；unknown_kept "
        f"{scope.get('unknown_kept', 0)}。",
        f"- 排除依据（主因）：{reason_text}。排除不等于已排除风险，只是不计入 Web 能力分母。",
        f"- 排除任务（代码/主因）：{_excluded_summary(kpi, limit)}。",
        f"- **Web solved {web.get('solved', 0)} / attempted {web.get('attempted', 0)} = "
        f"{_pct(web.get('solved', 0), web.get('attempted', 0))}**"
        f"（占 Web 范围 {_pct(web.get('solved', 0), scope.get('web_units', 0))}）；"
        f"已启动 {web.get('started', 0)}，未启动 {web.get('not_started', 0)}。",
        f"- **Web score {web.get('score', 0)} / {web.get('max_score', 0)} = "
        f"{_pct(web.get('score', 0), web.get('max_score', 0))}**"
        f"（仅已建任务分母 {web.get('attempted_max_score', 0)}："
        f"{_pct(web.get('score', 0), web.get('attempted_max_score', 0))}）；"
        f"每解出 1 题平均 {web.get('score_per_solved') if web.get('score_per_solved') is not None else '—'} 分。",
        f"- arena 终态分布：{status_text}{submitted_note}。",
        "",
    ]

    # --- 2. funnel ---------------------------------------------------------
    lines += [
        sub(2, "证据漏斗（candidate → verified → impact-proven）"),
        "",
        f"- candidate（findings 行）：**{funnel.get('candidate', 0)}**，涉及 "
        f"{funnel.get('candidate_tasks', 0)} 个 Web 任务；其中 candidate-only "
        f"{funnel.get('candidate_only', 0)} 条（既未 verified 也未 impact-proven）。",
        f"- verified：**{funnel.get('verified', 0)}** / {funnel.get('candidate', 0)} = "
        f"{_pct(funnel.get('verified', 0), funnel.get('candidate', 0))}"
        f"（{funnel.get('verified_tasks', 0)} 个任务）；其中 verified+proof "
        f"(proof_level≥3 + evidence_quotes) **{funnel.get('verified_with_proof', 0)}**"
        f"（{funnel.get('verified_with_proof_tasks', 0)} 个任务）。",
        f"- impact-proven：**{funnel.get('impact_proven', 0)}** / "
        f"{funnel.get('candidate', 0)} = "
        f"{_pct(funnel.get('impact_proven', 0), funnel.get('candidate', 0))}；"
        f"在 verified 中占比 "
        f"{_pct(funnel.get('impact_proven', 0), funnel.get('verified', 0))}"
        f"；retracted/not_reproduced {funnel.get('retracted', 0)}。",
        "",
    ]

    # --- 3. tool adoption --------------------------------------------------
    lines += [sub(3, "工具采用率（tool adoption）"), ""]
    tracked = tools.get("tracked") if isinstance(tools.get("tracked"), list) else []
    if not tools.get("data_present"):
        lines += ["- 快照未包含 `tool_runs` 数据：以下跟踪工具按 0 次展示，采用率不可据此判断。", ""]
    if tracked:
        lines += [
            "| 工具 | 调用 | 涉及任务 | 采用率（/attempted） | 成功率 |",
            "| --- | ---: | ---: | ---: | ---: |",
        ]
        for stat in tracked:
            if not isinstance(stat, Mapping):
                continue
            lines.append(
                f"| `{stat.get('tool')}` | {stat.get('calls', 0)} | {stat.get('tasks', 0)} | "
                f"{_pct(stat.get('tasks', 0), tools.get('attempted_tasks', 0))} | "
                f"{_pct(stat.get('ok_calls', 0), stat.get('calls', 0))} |"
            )
        lines += [""]
    lines += [
        f"- 全部工具调用 {tools.get('total_calls', 0)} 次，涉及 "
        f"{tools.get('tasks_with_tool_runs', 0)} / {tools.get('attempted_tasks', 0)} 个 Web 任务；"
        f"任一跟踪工具被采用的任务 {tools.get('tasks_with_tracked_tool', 0)} 个"
        f"（{_pct(tools.get('tasks_with_tracked_tool', 0), tools.get('attempted_tasks', 0))}）。",
    ]
    untracked = tools.get("untracked_tools") if isinstance(tools.get("untracked_tools"), list) else []
    top_other = [u for u in untracked if isinstance(u, Mapping) and u.get("calls")][:6]
    if top_other:
        lines.append(
            "- 未纳入跟踪列表的高频工具（baseline）："
            + "、".join(f"`{u.get('tool')}` {u.get('calls', 0)} 次/{u.get('tasks', 0)} 任务"
                       for u in top_other)
            + f"；未跟踪工具合计 {tools.get('untracked_calls', 0)} 次。"
        )
    lines += [""]

    # --- 4. time-to-proof --------------------------------------------------
    lines += [
        sub(4, "时间到证明（time-to-proof；自 started_at 起）"),
        "",
        "| 指标 | 可用任务 | 平均 | 中位 | P90 | 最小 | 最大 |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
        _stat_row("time-to-proof（verified+proof 或 impact-proven）", timing.get("proof") or {}),
        _stat_row("verified+proof", timing.get("verified_with_proof") or {}),
        _stat_row("verified（含 proof 不足的 verified 标记）", timing.get("verified") or {}),
        _stat_row("impact-proven", timing.get("impact_proven") or {}),
        _stat_row("time-to-flag（accepted flag / arena solved）", timing.get("flag") or {}),
        "",
        "- 定义：" + str(timing.get("definition") or "—") + "。没有对应事件的任务不计入可用数，"
        "不用 0 填充；样本少时 mean 仅作参考。",
        "",
    ]

    # --- 5. alignment ------------------------------------------------------
    lines += [
        sub(5, "Flag vs Finding 对齐（平台解出 vs 已验证证据）"),
        "",
        "| 类别 | 任务数 | 含义 |",
        "| --- | ---: | --- |",
        f"| both | {align.get('both', 0)} | 已解出且有 ≥1 条 verified finding |",
        f"| flag_only | {align.get('flag_only', 0)} | 已解出但没有任何 verified finding |",
        f"| verified_only | {align.get('verified_only', 0)} | 有 verified finding 但未解出 |",
        f"| neither | {align.get('neither', 0)} | 既未解出也无 verified finding |",
        f"| candidate_only | {align.get('candidate_only_tasks', 0)} | 仅有 candidate/suspect，未验证也未解出 |",
        "",
        f"- alignment_rate = both / (both + flag_only + verified_only) = "
        f"**{_pct(align.get('both', 0), (align.get('both', 0) or 0) + (align.get('flag_only', 0) or 0) + (align.get('verified_only', 0) or 0))}**"
        f"（{align.get('alignment_rate') if align.get('alignment_rate') is not None else '—'}）；"
        f"已解出任务中有 verified 证据的比例 "
        f"{_pct(align.get('both', 0), web.get('solved', 0))}；"
        f"有 verified finding 的任务中最终解出的比例 "
        f"{_pct(align.get('both', 0), (align.get('both', 0) or 0) + (align.get('verified_only', 0) or 0))}。",
        f"- 平台 accepted flag 合计 {align.get('accepted_flags', 0)} 个 vs verified findings "
        f"{align.get('verified_findings', 0)} 条 / impact-proven "
        f"{align.get('impact_findings', 0)} 条 / candidate {align.get('candidate_findings', 0)} 条。",
        f"- 已解出且 verified+proof 的任务 {align.get('solved_with_verified_proof', 0)} 个；"
        f"已解出且有任务级报告 {align.get('solved_with_report', 0)} 个（缺报告 "
        f"{align.get('solved_without_report', 0)} 个）；verified 且有报告 "
        f"{align.get('verified_with_report', 0)} 个。",
        f"- flag-only 任务（解出但无 verified finding）：{_ids(align.get('flag_only_tasks') or [], limit)}。",
        f"- verified-only 任务（verified 但未解出）：{_ids(align.get('verified_only_tasks') or [], limit)}。",
        f"- candidate-only 任务：{_ids(align.get('candidate_only_task_list') or [], limit)}。",
        "",
        "> 解读：`flag_only` 比例高说明解题/拿 flag 没有沉淀为可复用的验证证据；"
        "`verified_only` 高说明证据未转成平台结果；candidate-only 多说明发现未闭环。"
        "本表只陈述库内事实，不把 candidate 算作 verified。",
        "",
    ]
    return "\n".join(lines).rstrip() + "\n"


def has_web_kpi_section(markdown: Any) -> bool:
    """Whether the report already contains the Web KPI section (marker/title)."""
    text = str(markdown or "")
    if WEB_KPI_SECTION_MARKER in text:
        return True
    return any(heading in text for heading in REPORT_SECTION_HEADINGS)


def append_web_kpi_section(
    markdown: Any,
    section: Any,
    *,
    numbered: bool = True,
) -> str:
    """Append the Web KPI section to a Markdown report (idempotent).

    ``section`` may be a rendered string or a Web KPI mapping.  If the marker
    or heading is already present, the report is returned unchanged.
    """
    text = str(markdown or "")
    if isinstance(section, Mapping):
        section_text = render_web_kpi_section(section, numbered=numbered)
    else:
        section_text = str(section or "")
    if not section_text.strip():
        return text
    if has_web_kpi_section(text):
        return text
    sep = "" if not text or text.endswith("\n\n") else ("\n" if text.endswith("\n") else "\n\n")
    return text + sep + section_text.rstrip() + "\n"


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m qsight.core.web_kpi",
        description=(
            "Read-only Web-only KPI report: web scope, solved/attempted/score, evidence "
            "funnel, tool adoption, time-to-proof and flag-vs-finding alignment."
        ),
    )
    parser.add_argument("command", nargs="?", choices=["report", "snapshot"], default="report",
                        help="report (default) or dump the enriched snapshot")
    parser.add_argument("--db", default=None, help="path to qsight.db (default from settings)")
    parser.add_argument("--tmp-dir", default=None, help="directory with keeper/guard state files")
    parser.add_argument("--snapshot", default=None,
                        help="read a saved snapshot JSON instead of the live DB (offline)")
    parser.add_argument("--format", choices=["markdown", "json"], default="markdown",
                        help="output format for report (default: markdown)")
    parser.add_argument("--out", default=None, help="also write output to this path")
    parser.add_argument("--append", default=None,
                        help="append/replace the section in an existing Markdown report (idempotent)")
    parser.add_argument("--numbered", action="store_true",
                        help="use the assessment final-report numbering (## 10 / ### 10.x)")
    parser.add_argument("--tracked-tools", default=None,
                        help="comma-separated tool names overriding the default adoption list")
    parser.add_argument("--no-pid-check", action="store_true",
                        help="do not probe keeper/guard pid liveness")
    return parser


def _write_text(path: str | None, text: str) -> None:
    if not path:
        return
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point: 0 ok, 2 invalid input / unreadable DB."""
    args = _build_parser().parse_args(list(argv) if argv is not None else None)
    try:
        if args.snapshot:
            snapshot = _load_snapshot_json(args.snapshot)
        else:
            snapshot = load_web_kpi_snapshot(
                args.db, args.tmp_dir, probe_pids=not args.no_pid_check)
        if args.command == "snapshot":
            text = eval_ops.report_to_json(snapshot)
            _write_text(args.out, text + "\n")
            print(text)
            return 0
        tracked: tuple[str, ...] | None = None
        if args.tracked_tools:
            tracked = tuple(x.strip() for x in str(args.tracked_tools).split(",") if x.strip())
        kpi = compute_web_kpi(snapshot, tracked_tools=tracked)
        if args.format == "json":
            if args.append:
                raise WebKpiError("--append only supports --format markdown")
            text = eval_ops.report_to_json(kpi)
            _write_text(args.out, text + "\n")
            print(text)
            return 0
        section = render_web_kpi_section(kpi, numbered=bool(args.numbered))
        text = section
        if args.append:
            target = Path(args.append)
            old = target.read_text(encoding="utf-8") if target.exists() else ""
            text = append_web_kpi_section(old, section, numbered=bool(args.numbered))
            _write_text(args.append, text)
        _write_text(args.out, text if text.endswith("\n") else text + "\n")
        print(text)
        return 0
    except (WebKpiError, OSError, json.JSONDecodeError, sqlite3.Error,
            eval_ops.OpsDiagnosticsError) as exc:
        print(f"web_kpi: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":                                          # pragma: no cover
    for _stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(Exception):
            _stream.reconfigure(encoding="utf-8", errors="replace")
    raise SystemExit(main())
