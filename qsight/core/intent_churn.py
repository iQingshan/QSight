"""Intent churn controls: cancellation stats, family/retry caps, no-redispatch (docs/359 P1-2).

docs/359 observed **87 cancelled / 19 blocked** intents versus only **14 done**
on one task: most planner directions never produced anything and were then
re-queued with slightly different wording.  Commit 38b777a already added the
canonical six-field direction key and cancellation-reason statistics in
``intent_dedupe``.  This module turns that ledger into an executable churn
policy, a planner block and a report/CLI:

* **family caps** — the same path family (``/api/files`` …) may consume at most
  ``family_cap`` intents in total and ``family_active_cap`` at a time;
* **retry caps** — the same canonical direction (identical six-field key) may
  be attempted at most ``retry_cap`` times across all states;
* **blocked / closed never redispatched** — a candidate sharing a blocked or
  closed direction's key is refused; an *active* duplicate is merged into the
  in-flight intent instead of creating a new node;
* **dedupe** — reuses ``intent_dedupe``'s
  ``target|endpoint|parameter|method|technique|evidence_gap`` key;
* **cancellation reason stats** — delegated to ``intent_dedupe`` so this CLI,
  the diagnostics CLI and the planner block agree on categories.

Integration points
------------------
* ``qsight.graphs.planner_context._intent_gate_impl`` calls :func:`gate` before
  the existing family rule.  The family cap itself stays in that rule so the
  planner keeps its dimension menu; the gate adds canonical dedupe,
  blocked/closed no-redispatch and retry caps.  ``_intent_gate_impl`` passes
  ``check_family=False``.
* ``Store.add_intent`` calls :func:`precheck` so that blocked/closed directions
  are never reopened even when no ``intent_gate_hook`` is bound (CLI / worker /
  tests); active duplicates are merged by returning the active intent id.
* ``solver_controller._refresh_runtime_views`` persists a snapshot under
  ``task.intent_churn.<task_id>``.

Everything is failure-tolerant: missing tables / odd rows degrade to an empty
report instead of raising.

CLI::

    python -m qsight.core.intent_churn --task t_1a298addee4
    python -m qsight.core.intent_churn --task t_1a298addee4 --json
    python -m qsight.core.intent_churn --task t_1a298addee4 --db data/qsight.db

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
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

from qsight.core import intent_dedupe as _idp
from qsight.core import state_keys as _sk

__all__ = [
    "SCHEMA_VERSION",
    "DEFAULT_FAMILY_CAP",
    "DEFAULT_FAMILY_ACTIVE_CAP",
    "DEFAULT_RETRY_CAP",
    "resolve_limits",
    "family_of",
    "exemptions_for",
    "analyze_rows",
    "evaluate_rows",
    "decide",
    "admit",
    "precheck",
    "gate",
    "check",
    "collect",
    "snapshot",
    "churn_report",
    "render_report",
    "render",
    "planner_context",
    "render_planner_context",
    "main",
]

SCHEMA_VERSION = 1

#: Max intents per path family across the whole task (same default as the
#: planner's historical ``family_max``).
DEFAULT_FAMILY_CAP = 3
#: Max *in-flight* (open/running/…) intents per path family.
DEFAULT_FAMILY_ACTIVE_CAP = 1
#: Max attempts for one canonical six-field direction across all states.
DEFAULT_RETRY_CAP = 2

ACTIVE_STATES = _idp.ACTIVE_STATES
BLOCKED_STATES = _idp.BLOCKED_STATES
CLOSED_STATES = _idp.CLOSED_STATES
#: ``cancelled`` is reported separately, so do not count it twice under closed.
_OTHER_CLOSED_STATES = frozenset(CLOSED_STATES - {"cancelled", "canceled"})
DONE_STATES = frozenset({"done", "completed", "complete", "success", "succeeded", "finished"})
FAILED_STATES = frozenset({"failed", "failure", "error", "timeout"})

_LIMIT_ENV = {
    "family_cap": "QS_INTENT_FAMILY_CAP",
    "family_active_cap": "QS_INTENT_FAMILY_ACTIVE_CAP",
    "retry_cap": "QS_INTENT_RETRY_CAP",
}

#: Same "finding-derived" exemptions the planner's family rule already grants
#: (docs/296): a verified finding / credential / goal-chain follow-up must not
#: be killed by an old family counter.
_FINDING_DERIVED_RE = re.compile(
    r"(目标链\s+g_|升级验证\s*[:：]|用漏洞\s*#\d+|利用\s*#\d+|凭据利用|会话获取|"
    r"finding\s*#?\d+|#\d+[^。；]{0,80}(?:JWT|token|会话|凭据|越权)|credential_id\s*=\s*\d+)",
    re.I)
_CHAIN_STEP_RE = re.compile(r"^推进链\s+chain#\d+", re.I)

_CATEGORY_LABELS = {
    "duplicate": "重复", "budget": "预算/上限", "mainline": "主线/阶段",
    "error": "错误/失败", "user": "人工/停止", "expiry": "过期",
    "gate": "规则/门禁", "other": "其它",
}


# --------------------------------------------------------------------------- #
# small coercions
# --------------------------------------------------------------------------- #
def _now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")


def _clip(value: Any, limit: int = 120) -> str:
    text = " ".join(str(value or "").split())
    if limit <= 0:
        return ""
    return text if len(text) <= limit else text[: max(0, limit - 1)] + "…"


def _int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _settings_get(settings: Any, names: Sequence[str]) -> Any:
    for name in names:
        if isinstance(settings, Mapping):
            if name in settings and settings.get(name) is not None:
                return settings.get(name)
        elif settings is not None and hasattr(settings, name):
            got = getattr(settings, name)
            if got is not None:
                return got
    return None


def resolve_limits(settings: Any = None, config: Mapping[str, Any] | None = None) -> dict[str, int]:
    """Resolve caps from env → settings → explicit ``config`` (later wins)."""
    out = {
        "family_cap": DEFAULT_FAMILY_CAP,
        "family_active_cap": DEFAULT_FAMILY_ACTIVE_CAP,
        "retry_cap": DEFAULT_RETRY_CAP,
    }
    for key, env_name in _LIMIT_ENV.items():
        raw = os.environ.get(env_name)
        if raw not in (None, ""):
            with contextlib.suppress(Exception):
                out[key] = int(float(raw))
    for key, names in (
        ("family_cap", ("intent_family_cap", "family_cap")),
        ("family_active_cap", ("intent_family_active_cap", "family_active_cap")),
        ("retry_cap", ("intent_retry_cap", "retry_cap")),
    ):
        got = _settings_get(settings, names)
        if got is not None:
            with contextlib.suppress(Exception):
                out[key] = int(float(got))
    if isinstance(config, Mapping):
        for key in list(out):
            if config.get(key) is not None:
                with contextlib.suppress(Exception):
                    out[key] = int(float(config.get(key)))
    out["family_cap"] = max(0, int(out["family_cap"]))
    out["family_active_cap"] = max(0, int(out["family_active_cap"]))
    out["retry_cap"] = max(0, int(out["retry_cap"]))
    return out


# --------------------------------------------------------------------------- #
# row helpers / analysis
# --------------------------------------------------------------------------- #
def _payload_of(row: Any) -> dict[str, Any]:
    return _idp._payload_of(row)


def _summary_of(row: Mapping[str, Any]) -> str:
    return str(row.get("summary") or "")


def _state_of(row: Mapping[str, Any]) -> str:
    return str(row.get("state") or "").strip().lower()


def _key_of(row: Mapping[str, Any]) -> str:
    payload = _payload_of(row)
    stored = str(payload.get("dedupe_key") or "").strip()
    if stored:
        return stored
    return _idp.key_from_item(payload, _summary_of(row))


def family_of(summary: Any, payload: Mapping[str, Any] | None = None) -> str:
    """Path family (``/api/files``) for a direction; explicit payload wins."""
    p = payload if isinstance(payload, Mapping) else {}
    explicit = str(p.get("family") or p.get("family_key") or "").strip().lower()
    if explicit:
        return explicit
    with contextlib.suppress(Exception):
        from qsight.core import normalize as _nz

        fam = str(_nz.family_of(str(summary or "")) or "").strip().lower()
        if fam:
            return fam
        ep = str(p.get("endpoint") or "").strip()
        if ep:
            return str(_nz.family_of(ep) or "").strip().lower()
    return ""


def exemptions_for(text: Any) -> set[str]:
    """Cap exemptions derived from the candidate text (same spirit as rule 2)."""
    t = str(text or "")
    if _CHAIN_STEP_RE.match(t):
        return {"family_cap", "family_active_cap"}
    exempt: set[str] = set()
    if _FINDING_DERIVED_RE.search(t):
        exempt |= {"family_cap", "family_active_cap"}
    return exempt


def _empty_row() -> dict[str, Any]:
    return {"total": 0, "active": 0, "blocked": 0, "closed": 0, "done": 0,
            "cancelled": 0, "failed": 0, "ids": []}


def analyze_rows(rows: Iterable[Any], *, limits: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Pure aggregation of intent rows into states / families / retry keys."""
    lim = dict(limits) if isinstance(limits, Mapping) else resolve_limits()
    clean = [dict(r) for r in (rows or []) if isinstance(r, Mapping)]
    by_state: Counter[str] = Counter()
    fams: dict[str, dict[str, Any]] = {}
    keys: dict[str, dict[str, Any]] = {}
    blocked: list[dict[str, Any]] = []
    closed: list[dict[str, Any]] = []
    for row in clean:
        state = _state_of(row) or "unknown"
        by_state[state] += 1
        payload = _payload_of(row)
        summary = _summary_of(row)
        fam = family_of(summary, payload) or "(unclassified)"
        key = _key_of(row)
        iid = _int(row.get("id"))
        fb = fams.setdefault(fam, {**_empty_row(), "family": fam, "sample": _clip(summary, 120),
                                    "keys": set()})
        fb["total"] += 1
        fb["ids"].append(iid)
        if state in ACTIVE_STATES:
            fb["active"] += 1
        elif state in BLOCKED_STATES:
            fb["blocked"] += 1
        elif state in _OTHER_CLOSED_STATES:
            fb["closed"] += 1
        elif state in DONE_STATES:
            fb["done"] += 1
        elif state in FAILED_STATES:
            fb["failed"] += 1
        if state in ("cancelled", "canceled"):
            fb["cancelled"] += 1
        if key:
            fb["keys"].add(key)
            kb = keys.setdefault(key, {"key": key, "attempts": 0, "states": Counter(),
                                       "ids": [], "family": fam,
                                       "summary": _clip(summary, 120)})
            kb["attempts"] += 1
            kb["states"][state] += 1
            kb["ids"].append(iid)
        reason = str(payload.get("gate_cancelled") or payload.get("blocked_kind")
                     or payload.get("paused_by") or payload.get("blocked_reason") or "").strip()
        if not reason:
            reason = _clip(row.get("detail"), 100) or state
        entry = {"id": iid, "state": state, "key": key, "family": fam,
                 "summary": _clip(summary, 140), "reason": _clip(reason, 120)}
        if state in BLOCKED_STATES:
            blocked.append(entry)
        elif state in CLOSED_STATES:
            closed.append(entry)

    families: list[dict[str, Any]] = []
    for fb in fams.values():
        fb["keys"] = sorted(fb["keys"])[:6]
        fb["ids"] = sorted(i for i in fb["ids"] if i)[:12]
        families.append(fb)
    families.sort(key=lambda f: (-int(f["total"]), str(f["family"])))
    retries = []
    for kb in keys.values():
        kb["states"] = dict(kb["states"].most_common())
        kb["ids"] = kb["ids"][:12]
        retries.append(kb)
    retries.sort(key=lambda k: (-int(k["attempts"]), str(k["key"])))
    blocked.sort(key=lambda x: -int(x["id"] or 0))
    closed.sort(key=lambda x: -int(x["id"] or 0))
    return {
        "total": len(clean),
        "by_state": dict(by_state.most_common()),
        "active": sum(int(v) for k, v in by_state.items() if k in ACTIVE_STATES),
        "blocked": sum(int(v) for k, v in by_state.items() if k in BLOCKED_STATES),
        "closed": sum(int(v) for k, v in by_state.items() if k in _OTHER_CLOSED_STATES),
        "done": sum(int(v) for k, v in by_state.items() if k in DONE_STATES),
        "cancelled": int(by_state.get("cancelled", 0) + by_state.get("canceled", 0)),
        "families": families,
        "retries": retries,
        "blocked_directions": blocked[:12],
        "closed_directions": closed[:12],
        "limits": lim,
    }


def _ledger_from_rows(rows: Iterable[Any]) -> dict[str, Any]:
    """Reproduce ``intent_dedupe.load_ledger``'s buckets without a store."""
    active: dict[str, dict[str, Any]] = {}
    blocked: dict[str, dict[str, Any]] = {}
    closed: dict[str, dict[str, Any]] = {}
    for raw in rows or []:
        if not isinstance(raw, Mapping):
            continue
        iid = _int(raw.get("id"))
        if iid <= 0:
            continue
        state = _state_of(raw)
        payload = _payload_of(raw)
        key = _key_of(raw)
        if not key:
            continue
        entry = {"id": iid, "state": state or "open",
                 "summary": _clip(raw.get("summary"), 140), "dedupe_key": key,
                 "reason": str(payload.get("gate_cancelled") or payload.get("blocked_kind")
                               or payload.get("paused_by") or "")[:80]}
        if state in ACTIVE_STATES:
            active.setdefault(key, entry)
        elif state in BLOCKED_STATES:
            blocked.setdefault(key, entry)
        elif state in CLOSED_STATES or payload.get("gate_cancelled"):
            closed.setdefault(key, entry)
    return {"active": active, "blocked": blocked, "closed": closed,
            "counts": {"active": len(active), "blocked": len(blocked), "closed": len(closed)}}


def _reason_text(code: str, *, dup: Mapping[str, Any] | None, fam: str, stats: Mapping[str, Any],
                 limits: Mapping[str, Any], fields: Mapping[str, Any]) -> str:
    d = dup if isinstance(dup, Mapping) else {}
    who = f"#{d.get('id')} [{d.get('state')}]：{_clip(d.get('summary'), 90)}" if d else ""
    if code == "duplicate_active":
        return ("跳过重复意图（同目标/端点/参数/方法/技术/证据缺口）：已在途 " + who +
                "。已合并在途意图，不新建；请直接推进在途意图或换一个维度。")
    if code == "blocked_not_redispatched":
        return ("该方向已 blocked，不再重派：" + who +
                "。必须换端点/参数/方法/技术/证据缺口之一，或补充新证据后另开方向。")
    if code == "closed_not_redispatched":
        return ("该方向已关闭/取消，不再重派：" + who +
                "。换端点/参数/方法/技术/证据缺口之一，不要换措辞重推同键。")
    if code == "retry_cap":
        return (f"同一方向已重试 {stats.get('key_attempts', 0)} 次（重试上限 "
                f"{limits.get('retry_cap')}）：{_clip(d.get('summary') or fields.get('key'), 90)}。"
                "换端点/参数/方法/技术/证据缺口之一再派。")
    if code == "family_active_cap":
        return (f"同族 `{fam}` 已有 {stats.get('family_active', 0)} 条在途（上限 "
                f"{limits.get('family_active_cap')}）：先推进在途意图，不要并发铺同族。")
    if code == "family_cap":
        return (f"同族 `{fam}` 已派 {stats.get('family_total', 0)} 条（上限 "
                f"{limits.get('family_cap')}）：换族/换维度/换端点，不要换措辞继续撞同族。")
    return ""


# --------------------------------------------------------------------------- #
# admission decision
# --------------------------------------------------------------------------- #
def evaluate_rows(rows: Iterable[Any], summary: str = "", *, technique: str = "",
                  item: Mapping[str, Any] | None = None,
                  limits: Mapping[str, Any] | None = None,
                  check_family: bool = True, check_retry: bool = True,
                  exempt: Iterable[str] | None = None, force: bool = False) -> dict[str, Any]:
    """Pure admission decision for one candidate against already-loaded rows."""
    lim = dict(limits) if isinstance(limits, Mapping) else resolve_limits()
    clean = [dict(r) for r in (rows or []) if isinstance(r, Mapping)]
    text = str(summary or "")
    it = dict(item) if isinstance(item, Mapping) else {}
    if technique and not it.get("technique"):
        it["technique"] = str(technique)
    fields = _idp.dedupe_fields(text, it)
    key = str(fields.get("key") or "")
    if it.get("dedupe_key"):
        key = str(it.get("dedupe_key")).strip()
    fam = family_of(text, it) or ""
    ex = set(exempt or []) | exemptions_for(text)

    family_total = family_active = 0
    key_attempts = 0
    for r in clean:
        rpayload = _payload_of(r)
        rfam = family_of(_summary_of(r), rpayload)
        rstate = _state_of(r)
        if fam and rfam == fam:
            family_total += 1
            if rstate in ACTIVE_STATES:
                family_active += 1
        if key and _key_of(r) == key:
            key_attempts += 1

    stats = {"family_total": family_total, "family_active": family_active,
             "key_attempts": key_attempts}
    base: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "admit": True,
        "allowed": True,
        "action": "allow",
        "reason_code": "ok",
        "reason": "",
        "key": key,
        "fields": {f: str(fields.get(f) or "") for f in _idp.DEDUPE_FIELDS},
        "family": fam,
        "stats": stats,
        "thresholds": lim,
        "exemptions": sorted(ex),
        "duplicate": None,
        "duplicate_id": 0,
    }

    # 1) canonical dedupe / blocked-closed no-redispatch (force/exempt cannot bypass).
    if key:
        dup = _idp.duplicate_of(_ledger_from_rows(clean), key)
        if dup:
            kind = str(dup.get("kind") or "")
            code = {"active": "duplicate_active", "blocked": "blocked_not_redispatched",
                    "closed": "closed_not_redispatched"}.get(kind, "duplicate_active")
            base.update({
                "admit": False,
                "allowed": False,
                "action": "merge" if kind == "active" else "block",
                "reason_code": code,
                "duplicate": dup,
                "duplicate_id": _int(dup.get("id")),
            })
            base["reason"] = _reason_text(code, dup=dup, fam=fam, stats=stats, limits=lim,
                                          fields=base["fields"])
            return base

    # 2) caps (force / explicit exemptions bypass these only).
    def _block(code: str, **extra: Any) -> dict[str, Any]:
        base.update({"admit": False, "allowed": False, "action": "block", "reason_code": code,
                     **extra})
        base["reason"] = _reason_text(code, dup=None, fam=fam, stats=stats, limits=lim,
                                      fields=base["fields"])
        return base

    if check_family and fam and not force:
        if "family_active_cap" not in ex and lim["family_active_cap"] > 0 \
                and family_active >= lim["family_active_cap"]:
            return _block("family_active_cap")
        if "family_cap" not in ex and lim["family_cap"] > 0 \
                and family_total >= lim["family_cap"]:
            return _block("family_cap")
    if check_retry and key and not force and "retry_cap" not in ex \
            and lim["retry_cap"] > 0 and key_attempts >= lim["retry_cap"]:
        return _block("retry_cap")
    return base


async def _intent_rows(store: Any, task_id: str, *, limit: int = 2000) -> list[dict[str, Any]]:
    tid = str(task_id or "").strip()
    if not tid or store is None:
        return []
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT id, state, summary, detail, payload FROM exploration_nodes"
            " WHERE task_id=? AND kind='intent' ORDER BY id DESC LIMIT ?", (tid, int(limit)))
        return [dict(r) for r in (rows or [])]
    with contextlib.suppress(Exception):
        rows = await store.list_nodes(tid, kind="intent", limit=int(limit))
        return [dict(r) for r in (rows or []) if isinstance(r, Mapping)]
    return []


async def decide(store: Any, task_id: Any, summary: str = "", *, technique: str = "",
                 item: Mapping[str, Any] | None = None,
                 settings: Any = None, config: Mapping[str, Any] | None = None,
                 check_family: bool = True, check_retry: bool = True,
                 exempt: Iterable[str] | None = None, force: bool = False,
                 rows: Iterable[Any] | None = None) -> dict[str, Any]:
    """Evaluate one candidate and return the explainable admission decision."""
    lim = resolve_limits(settings, config)
    # Fast path: a generic candidate without a canonical direction key cannot
    # duplicate / retry-cap; skip loading the intent ledger when family checks
    # are not requested (precheck / planner gate).
    if not check_family:
        probe = dict(item) if isinstance(item, Mapping) else {}
        if technique and not probe.get("technique"):
            probe["technique"] = str(technique)
        probe_fields = _idp.dedupe_fields(str(summary or ""), probe)
        if not probe_fields.get("key"):
            return {
                "schema": SCHEMA_VERSION, "admit": True, "allowed": True,
                "action": "allow", "reason_code": "ok", "reason": "",
                "key": "", "fields": {f: "" for f in _idp.DEDUPE_FIELDS},
                "family": family_of(str(summary or ""), probe) or "",
                "stats": {"family_total": 0, "family_active": 0, "key_attempts": 0},
                "thresholds": lim, "exemptions": sorted(exemptions_for(summary)),
                "duplicate": None, "duplicate_id": 0,
            }
    loaded = list(rows) if rows is not None else await _intent_rows(store, str(task_id or ""))
    return evaluate_rows(loaded, summary, technique=technique, item=item, limits=lim,
                         check_family=check_family, check_retry=check_retry,
                         exempt=exempt, force=force)


#: Dict-returning aliases (``gate``/``check`` return ``(bool, reason)``).
admit = decide


async def precheck(store: Any, task_id: Any, summary: str = "", *, technique: str = "",
                   item: Mapping[str, Any] | None = None,
                   settings: Any = None, config: Mapping[str, Any] | None = None,
                   rows: Iterable[Any] | None = None) -> dict[str, Any]:
    """``Store.add_intent`` fallback: dedupe + blocked/closed + retry cap.

    Family caps are left to the planner gate (``gate``) so that generic
    programmatic intents keep the old family exemption rules; the strict
    "blocked/closed never redispatched" and canonical-dedupe guarantees hold
    for *every* caller.
    """
    return await decide(store, task_id, summary, technique=technique, item=item,
                        settings=settings, config=config, check_family=False,
                        check_retry=True, rows=rows)


async def gate(store: Any, task_id: Any, summary: str = "", *, technique: str = "",
               item: Mapping[str, Any] | None = None, family_max: int = 3,
               check_family: bool = False, settings: Any = None,
               config: Mapping[str, Any] | None = None,
               rows: Iterable[Any] | None = None) -> tuple[bool, str]:
    """Planner gate helper: ``(admit?, reason_text)``."""
    lim = resolve_limits(settings, config)
    lim["family_cap"] = max(0, int(family_max or lim["family_cap"]))
    if not check_family:
        probe = dict(item) if isinstance(item, Mapping) else {}
        if technique and not probe.get("technique"):
            probe["technique"] = str(technique)
        if not _idp.dedupe_fields(str(summary or ""), probe).get("key"):
            return True, ""
    loaded = list(rows) if rows is not None else await _intent_rows(store, str(task_id or ""))
    result = evaluate_rows(loaded, summary, technique=technique, item=item, limits=lim,
                           check_family=bool(check_family), check_retry=True)
    if result.get("admit"):
        return True, ""
    return False, str(result.get("reason") or "意图 churn 控制拒绝")


check = gate


# --------------------------------------------------------------------------- #
# report
# --------------------------------------------------------------------------- #
async def collect(store: Any, task_id: Any, *, settings: Any = None,
                  config: Mapping[str, Any] | None = None,
                  rows: Iterable[Any] | None = None) -> dict[str, Any]:
    """Full churn report: cancellation reasons + family/retry cap exposure."""
    tid = str(task_id or "").strip()
    loaded = [dict(r) for r in rows] if rows is not None else await _intent_rows(store, tid)
    limits = resolve_limits(settings, config)
    info = analyze_rows(loaded, limits=limits)
    cancellations = await _idp.cancellation_stats(store, tid, nodes=loaded)
    fams = info["families"]
    families_over = [
        {k: f.get(k) for k in ("family", "total", "active", "blocked", "closed", "done",
                               "cancelled", "ids", "sample")}
        | {"over_by": max(0, int(f.get("total") or 0) - int(limits["family_cap"]))}
        for f in fams
        if f.get("family") != "(unclassified)"
        and int(limits["family_cap"]) > 0
        and int(f.get("total") or 0) >= int(limits["family_cap"])
    ]
    families_active = [
        {k: f.get(k) for k in ("family", "total", "active", "blocked", "closed", "ids")}
        for f in fams
        if f.get("family") != "(unclassified)"
        and int(limits["family_active_cap"]) > 0
        and int(f.get("active") or 0) >= int(limits["family_active_cap"])
    ]
    retry_over = [
        {"key": k.get("key"), "attempts": k.get("attempts"), "states": k.get("states"),
         "ids": k.get("ids"), "summary": k.get("summary"), "family": k.get("family"),
         "over_by": max(0, int(k.get("attempts") or 0) - int(limits["retry_cap"]))}
        for k in info["retries"]
        if int(limits["retry_cap"]) > 0 and int(k.get("attempts") or 0) >= int(limits["retry_cap"])
    ]
    total = int(info["total"])
    terminal = int(info["cancelled"]) + int(info["blocked"]) + int(info["closed"])
    done = int(info["done"])
    report: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "task_id": tid,
        "generated_at": _now_iso(),
        "total_intents": total,
        "by_state": info["by_state"],
        "done": done,
        "cancelled": int(info["cancelled"]),
        "blocked": int(info["blocked"]),
        "closed": int(info["closed"]),
        "active": int(info["active"]),
        "churn_count": terminal,
        "churn_rate": round(terminal / total, 3) if total else 0.0,
        "cancellations": cancellations,
        "limits": limits,
        "families": fams[:20],
        "families_over_cap": families_over[:15],
        "families_at_active_cap": families_active[:15],
        "retry_over_cap": retry_over[:20],
        "blocked_directions": info["blocked_directions"],
        "closed_directions": info["closed_directions"],
    }
    recs: list[str] = []
    if total and terminal > done:
        recs.append(f"churn 高于完成：cancelled+blocked+closed={terminal} > done={done}；"
                    "先补/关在途方向，少铺新意图。")
    cats = (cancellations.get("cancelled") or {}).get("by_category") or {}
    if cats:
        top = "、".join(f"{_CATEGORY_LABELS.get(k, k)} {v}" for k, v in list(cats.items())[:3])
        recs.append(f"取消原因 Top：{top}；重复类从 dedupe 键根治，预算类改用覆盖/验证优先级。")
    if families_over:
        recs.append("已达 family 上限：" + "、".join(
            f"`{f['family']}`×{f['total']}" for f in families_over[:5]) +
            "；这些族下一轮不得换措辞重派，需换族/换维度。")
    if retry_over:
        recs.append("已达重试上限：同一方向键 " + "、".join(
            f"×{k['attempts']}" for k in retry_over[:5]) +
            "；必须改变端点/参数/方法/技术/证据缺口之一。")
    if info["blocked_directions"] or info["closed_directions"]:
        recs.append(f"blocked {len(info['blocked_directions'])} / closed "
                    f"{len(info['closed_directions'])} 条同键方向禁止重派。")
    report["recommendations"] = recs
    return report


async def snapshot(store: Any, task_id: Any, *, persist: bool = True, settings: Any = None,
                   config: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Collect and optionally persist to ``task.intent_churn.<task_id>``."""
    report = await collect(store, task_id, settings=settings, config=config)
    if persist:
        with contextlib.suppress(Exception):
            await store.set_setting(_sk.task_key("intent_churn", report["task_id"]), report)
    return report


def render_report(report: Mapping[str, Any] | None, *, max_chars: int = 12000) -> str:
    """Render a churn report as a compact human/CLI text block."""
    if not isinstance(report, Mapping) or not report:
        return ""
    r = report
    lines: list[str] = [f"# 意图 churn 控制报告 · {r.get('task_id') or '?'}"]
    lim = r.get("limits") if isinstance(r.get("limits"), Mapping) else {}
    lines.append(
        f"- 意图总数 {r.get('total_intents', 0)}：cancelled {r.get('cancelled', 0)}"
        f" ｜ blocked {r.get('blocked', 0)} ｜ closed {r.get('closed', 0)}"
        f" ｜ done {r.get('done', 0)} ｜ active {r.get('active', 0)}"
        f" ｜ churn率 {float(r.get('churn_rate') or 0) * 100:.1f}%")
    lines.append(
        f"- 控制阈值：family_cap={lim.get('family_cap')} ｜ family_active_cap="
        f"{lim.get('family_active_cap')} ｜ retry_cap={lim.get('retry_cap')}")
    by_state = r.get("by_state") if isinstance(r.get("by_state"), Mapping) else {}
    if by_state:
        lines.append("- 状态分布：" + " ｜ ".join(f"{k} {v}" for k, v in by_state.items()))

    canc = r.get("cancellations") if isinstance(r.get("cancellations"), Mapping) else {}
    with contextlib.suppress(Exception):
        ctext = _idp.render_cancellation_report(canc)
        if ctext:
            lines.extend(["", ctext])

    fams = r.get("families_over_cap") if isinstance(r.get("families_over_cap"), list) else []
    lines.append("")
    lines.append(f"## Family 上限（cap={lim.get('family_cap')}）")
    if fams:
        for f in fams[:12]:
            lines.append(
                f"- `{f.get('family')}` 共 {f.get('total', 0)} 条（active {f.get('active', 0)}"
                f" / blocked {f.get('blocked', 0)} / closed {f.get('closed', 0)}"
                f" / done {f.get('done', 0)}）超限 {f.get('over_by', 0)}："
                f"{_clip(f.get('sample'), 70)}")
        lines.append("- 规则：已达上限的族不得换措辞重派；必须换族/换维度/换端点。")
    else:
        lines.append("- 无 family 达到上限。")
    act = r.get("families_at_active_cap") if isinstance(r.get("families_at_active_cap"), list) else []
    if act:
        lines.append("- 在途已满的族：" + "、".join(
            f"`{f.get('family')}`({f.get('active')}/{lim.get('family_active_cap')})" for f in act[:8]))

    retries = r.get("retry_over_cap") if isinstance(r.get("retry_over_cap"), list) else []
    lines.append("")
    lines.append(f"## 重试上限（cap={lim.get('retry_cap')}）")
    if retries:
        for k in retries[:10]:
            lines.append(
                f"- 同一方向已尝试 {k.get('attempts')} 次：`{_clip(k.get('key'), 90)}`"
                f" ← {_clip(k.get('summary'), 60)}（states={k.get('states') or {}}）")
        lines.append("- 规则：同键达到重试上限后不再派；改变 端点/参数/方法/技术/证据缺口 之一。")
    else:
        lines.append("- 无方向键达到重试上限。")

    lines.append("")
    lines.append("## blocked / closed 方向（同键禁止重派）")
    blk = r.get("blocked_directions") if isinstance(r.get("blocked_directions"), list) else []
    cls = r.get("closed_directions") if isinstance(r.get("closed_directions"), list) else []
    if blk:
        lines.append("- blocked：" + "；".join(
            f"#{x.get('id')} `{_clip(x.get('family'), 30)}` {_clip(x.get('reason'), 50)}"
            for x in blk[:8]))
    if cls:
        lines.append("- closed：" + "；".join(
            f"#{x.get('id')} `{_clip(x.get('family'), 30)}` {_clip(x.get('reason'), 50)}"
            for x in cls[:8]))
    if not blk and not cls:
        lines.append("- 无。")

    recs = r.get("recommendations") if isinstance(r.get("recommendations"), list) else []
    if recs:
        lines.append("")
        lines.append("## 建议")
        lines.extend(f"- {x}" for x in recs)

    text = "\n".join(x for x in lines if x is not None) + "\n"
    cap = int(max_chars or 0)
    if cap and len(text) > cap:
        text = text[: max(0, cap - 1)].rstrip() + "…"
    return text


async def planner_context(store: Any, task_id: Any, *, settings: Any = None,
                          config: Mapping[str, Any] | None = None,
                          max_chars: int = 1000, limit: int = 8) -> str:
    """Compact planner block: cancellation reasons + saturated families/keys."""
    try:
        report = await collect(store, task_id, settings=settings, config=config)
    except Exception:                                            # noqa: BLE001
        return ""
    if not report or not report.get("total_intents"):
        return ""
    lim = report.get("limits") if isinstance(report.get("limits"), Mapping) else {}
    canc = report.get("cancellations") if isinstance(report.get("cancellations"), Mapping) else {}
    csec = canc.get("cancelled") if isinstance(canc.get("cancelled"), Mapping) else {}
    bsec = canc.get("blocked") if isinstance(canc.get("blocked"), Mapping) else {}
    ccats = csec.get("by_category") if isinstance(csec.get("by_category"), Mapping) else {}
    bcats = bsec.get("by_category") if isinstance(bsec.get("by_category"), Mapping) else {}
    lines = ["## 意图 churn 控制（docs/359 P1-2；状态，不是建议）",
             f"- 意图 {report.get('total_intents', 0)}：cancelled {report.get('cancelled', 0)}"
             f"（" + ("、".join(f"{_CATEGORY_LABELS.get(k, k)} {v}" for k, v in list(ccats.items())[:5])
                      or "无") + "）"
             f" ｜blocked {report.get('blocked', 0)}（"
             + ("、".join(f"{_CATEGORY_LABELS.get(k, k)} {v}" for k, v in list(bcats.items())[:4])
                or "无") + "）"
             f" ｜done {report.get('done', 0)} ｜churn率 {float(report.get('churn_rate') or 0) * 100:.0f}%"]
    fams = report.get("families_over_cap") or []
    if fams:
        lines.append(f"- 已达 family 上限（{lim.get('family_cap')}），**禁止再派同族/同骨架**："
                     + "、".join(f"`{f.get('family')}`×{f.get('total')}" for f in fams[:limit]))
    retries = report.get("retry_over_cap") or []
    if retries:
        lines.append(f"- 已达重试上限（{lim.get('retry_cap')}）：同键不再重派 → "
                     + "；".join(f"`{_clip(k.get('key'), 46)}`×{k.get('attempts')}"
                                 for k in retries[: max(1, limit // 2)]))
    blk = report.get("blocked_directions") or []
    cls = report.get("closed_directions") or []
    if blk or cls:
        lines.append(
            f"- blocked {len(blk)} / closed {len(cls)} 条：同键不再重派；换端点/参数/方法/技术/"
            "证据缺口之一。"
            + (" 例：" + "；".join(f"#{x.get('id')} `{_clip(x.get('family'), 26)}`"
                                  for x in (blk[:3] + cls[:2])))
            if (blk or cls) else "")
    lines.append("- 规则：同方向最多尝试 "
                 f"{lim.get('retry_cap')} 次；family 最多 {lim.get('family_cap')} 条；"
                 "被 blocked/closed 的键永远不再派；换维度必须是**新键**（端点/参数/方法/技术/证据缺口）。")
    text = "\n".join(lines)
    cap = int(max_chars or 0)
    if cap and len(text) > cap:
        text = text[: max(0, cap - 1)].rstrip() + "…"
    return text


#: Friendly aliases (report / rendering naming used by other modules).
churn_report = collect
render = render_report
render_planner_context = planner_context


# --------------------------------------------------------------------------- #
# read-only CLI
# --------------------------------------------------------------------------- #
class _ReadOnlyStore:
    """Tiny async store facade over a read-only SQLite connection."""

    def __init__(self, path: Path) -> None:
        uri = Path(path).resolve().as_uri() + "?mode=ro"
        self.path = Path(path)
        self.con = sqlite3.connect(uri, uri=True, timeout=10.0, check_same_thread=False)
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
        try:
            got = json.loads(raw) if isinstance(raw, str) and raw.strip() else raw
        except Exception:                                        # noqa: BLE001
            got = raw
        return got if got is not None else (raw if raw is not None else default)

    def close(self) -> None:
        with contextlib.suppress(Exception):
            self.con.close()


def _default_db() -> Path:
    env = os.environ.get("QSIGHT_DB") or os.environ.get("QS_INTENT_CHURN_DB")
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


def _run_sync(factory: Any) -> Any:
    """Run an async CLI job; safe both inside and outside a running event loop."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(factory())
    import concurrent.futures

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(lambda: asyncio.run(factory())).result()


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m qsight.core.intent_churn",
        description="docs/359 intent churn report: cancellation reasons, family/retry caps, "
                    "blocked/closed no-redispatch")
    parser.add_argument("--db", default=None, help="qsight.db path (default: QSIGHT_DB or data/qsight.db)")
    parser.add_argument("--task", "--task-id", dest="task_id", required=True, help="task id")
    parser.add_argument("--json", action="store_true", help="print the full JSON report")
    parser.add_argument("--out", default="", help="write output to a file (UTF-8)")
    parser.add_argument("--max-chars", type=int, default=12000, help="text output cap")
    parser.add_argument("--family-cap", type=int, default=DEFAULT_FAMILY_CAP)
    parser.add_argument("--family-active-cap", type=int, default=DEFAULT_FAMILY_ACTIVE_CAP)
    parser.add_argument("--retry-cap", type=int, default=DEFAULT_RETRY_CAP)
    args = parser.parse_args(argv)
    db_path = Path(args.db).expanduser() if args.db else _default_db()
    if not db_path.is_file():
        msg = f"DB 不存在：{db_path}"
        print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if args.json else msg,
              file=sys.stderr)
        return 2
    store = _ReadOnlyStore(db_path)
    try:
        async def _run() -> tuple[dict[str, Any], bool]:
            rep = await collect(
                store, args.task_id,
                config={"family_cap": args.family_cap,
                        "family_active_cap": args.family_active_cap,
                        "retry_cap": args.retry_cap})
            exists = True
            if not rep.get("total_intents"):
                row = await store._fetchone("SELECT id FROM tasks WHERE id=?", (args.task_id,))
                exists = row is not None
            return rep, exists

        try:
            report, exists = _run_sync(_run)
        except Exception as exc:                             # noqa: BLE001
            msg = f"churn 报告失败：{type(exc).__name__}: {exc}"
            print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if args.json else msg,
                  file=sys.stderr)
            return 1
        if not exists:
            msg = f"任务不存在或没有意图：{args.task_id}（db={db_path}）"
            print(json.dumps({"ok": False, "error": msg}, ensure_ascii=False) if args.json
                  else msg, file=sys.stderr)
            return 2
        text = (json.dumps(report, ensure_ascii=False, indent=2) if args.json
                else render_report(report, max_chars=args.max_chars))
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
