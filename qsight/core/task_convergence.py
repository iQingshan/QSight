"""Coverage / verification / report readiness and opt-in auto-cutoff (docs/359 P1-4).

docs/359 §P1-4 observed a task still ``running`` with an open-ended goal
("find all reproducible vulnerabilities").  Hard-stopping on coverage alone
would silently drop unexplored surface, so this module separates **readiness**
from **cutoff**:

* ``coverage``  — known endpoints tested vs target + workflow-required dims;
* ``verified``  — verified findings (preferring high/medium);
* ``report``    — whether a report exists / is pending / can be generated;
* ``ready``     — all three are true (strict);
* ``cutoff_ready`` — coverage + verified are true and a report exists or there
  is something to report (so stopping will not lose the report).

An open-ended goal (``所有可复现漏洞`` / ``find all vulnerabilities`` ...) is
detected explicitly.  Cutoff is **disabled by default**; it only becomes
``should_stop=True`` when explicitly configured::

    QS_TASK_AUTO_CUTOFF=1                    # enable for finite goals
    QS_TASK_AUTO_CUTOFF_OPEN_GOAL=1          # also allow cutoff for open-ended goals
    QS_TASK_COVERAGE_TARGET=0.8              # default 0.8
    QS_TASK_MIN_VERIFIED=1                   # default 1 high/medium verified finding

The same keys may be supplied as settings attributes (``task_auto_cutoff``,
``auto_cutoff``, ``task_auto_cutoff_open_goal``, ``auto_cutoff_open_goal``,
``task_coverage_target``, ``coverage_target``, ``task_min_verified``,
``min_verified_high_medium``) or in the ``config`` mapping passed to
``assess_readiness``.  ``solver_controller`` passes its config through and only
forces wrapup when ``should_stop`` is true; a default open-ended task therefore
keeps running and merely exposes the readiness signal.

Public API
----------
``goal_is_open_ended(text)`` / ``describe_goal(goal)``
``resolve_config(settings=None, config=None)``
``assess_readiness(store, task_id, *, settings=None, config=None, task=None)``
``render(signal, *, max_chars=800)``
"""

from __future__ import annotations

import contextlib
import datetime as _dt
import json
import os
import re
from collections.abc import Mapping
from typing import Any

from qsight.core import state_keys as _sk

__all__ = [
    "SCHEMA_VERSION",
    "OPEN_GOAL_PATTERNS",
    "DEFAULT_COVERAGE_TARGET",
    "DEFAULT_MIN_VERIFIED",
    "goal_is_open_ended",
    "describe_goal",
    "resolve_config",
    "assess_readiness",
    "render",
    "readiness_key",
]

SCHEMA_VERSION = 1

DEFAULT_COVERAGE_TARGET = 0.8
DEFAULT_MIN_VERIFIED = 1

#: Generic open-ended / "all findings" goal wording (Chinese + English).
OPEN_GOAL_PATTERNS: tuple[re.Pattern[str], ...] = tuple(re.compile(p, re.I) for p in (
    r"所有.{0,10}(?:可复现)?(?:的)?漏洞",
    r"全部.{0,10}(?:可复现)?(?:的)?漏洞",
    r"发现.{0,8}(?:并确认)?.{0,6}所有",
    r"尽可能.{0,12}(?:多|全面).{0,8}(?:漏洞|问题|入口|资产|面)",
    r"不设上限",
    r"持续.{0,6}(?:挖掘|探索|发现|测试)",
    r"\ball\s+(?:reproducible\s+)?vulnerabilit",
    r"\bfind\s+all\b",
    r"\bas\s+many\b",
    r"\bevery\s+(?:possible\s+)?vulnerabilit",
    r"\bopen[\s-]?ended\b",
    r"\bunlimited\b",
))

_ENV_NAMES = {
    "auto_cutoff": "QS_TASK_AUTO_CUTOFF",
    "auto_cutoff_open_goal": "QS_TASK_AUTO_CUTOFF_OPEN_GOAL",
    "coverage_target": "QS_TASK_COVERAGE_TARGET",
    "min_verified_high_medium": "QS_TASK_MIN_VERIFIED",
}


def _now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")


def _truthy(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    return str(value).strip().lower() in ("1", "true", "yes", "on", "y", "enabled", "enable")


def _number(value: Any, default: float) -> float:
    try:
        out = float(value)
    except (TypeError, ValueError):
        return default
    return out if out == out else default


def readiness_key(task_id: Any) -> str:
    """Settings key holding the last readiness snapshot (``task.readiness.<tid>``)."""
    return _sk.task_key("readiness", str(task_id or "").strip())


def goal_is_open_ended(text: Any) -> bool:
    """True when the goal asks for "all" findings / has no bounded acceptance."""
    s = str(text or "")
    return any(rx.search(s) for rx in OPEN_GOAL_PATTERNS)


def describe_goal(goal: Any) -> dict[str, Any]:
    text = str(goal or "")
    matched: list[str] = []
    for rx in OPEN_GOAL_PATTERNS:
        m = rx.search(text)
        if m and m.group(0) not in matched:
            matched.append(m.group(0))
    return {
        "open_ended": bool(matched),
        "matched": matched[:4],
        "reason": ("goal asks for all/open-ended findings; auto-cutoff is opt-in"
                   if matched else "goal has no open-ended wording"),
    }


def resolve_config(settings: Any = None, config: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Resolve auto-cutoff knobs from env → settings → explicit config (later wins)."""
    cfg: dict[str, Any] = {
        "auto_cutoff": _truthy(os.environ.get(_ENV_NAMES["auto_cutoff"]), False),
        "auto_cutoff_open_goal": _truthy(os.environ.get(_ENV_NAMES["auto_cutoff_open_goal"]), False),
        "coverage_target": _number(os.environ.get(_ENV_NAMES["coverage_target"]),
                                   DEFAULT_COVERAGE_TARGET),
        "min_verified_high_medium": int(_number(os.environ.get(_ENV_NAMES["min_verified_high_medium"]),
                                                DEFAULT_MIN_VERIFIED)),
    }
    if settings is not None:
        def _attr(*names: str) -> Any:
            for n in names:
                if isinstance(settings, Mapping):
                    if n in settings and settings.get(n) is not None:
                        return settings.get(n)
                elif hasattr(settings, n) and getattr(settings, n) is not None:
                    return getattr(settings, n)
            return None

        for key, names in (
            ("auto_cutoff", ("task_auto_cutoff", "auto_cutoff")),
            ("auto_cutoff_open_goal", ("task_auto_cutoff_open_goal", "auto_cutoff_open_goal")),
            ("coverage_target", ("task_coverage_target", "coverage_target")),
            ("min_verified_high_medium", ("task_min_verified", "min_verified_high_medium")),
        ):
            got = _attr(*names)
            if got is None:
                continue
            if key in ("auto_cutoff", "auto_cutoff_open_goal"):
                cfg[key] = _truthy(got, bool(cfg[key]))
            elif key == "coverage_target":
                cfg[key] = _number(got, float(cfg[key]))
            else:
                cfg[key] = int(_number(got, float(cfg[key])))
    if isinstance(config, Mapping):
        for key in list(cfg):
            if key not in config or config.get(key) is None:
                continue
            val = config.get(key)
            if key in ("auto_cutoff", "auto_cutoff_open_goal"):
                cfg[key] = _truthy(val, bool(cfg[key]))
            elif key == "coverage_target":
                cfg[key] = _number(val, float(cfg[key]))
            else:
                cfg[key] = int(_number(val, float(cfg[key])))
    cfg["coverage_target"] = max(0.0, min(1.0, float(cfg["coverage_target"])))
    cfg["min_verified_high_medium"] = max(0, int(cfg["min_verified_high_medium"]))
    return cfg


# --------------------------------------------------------------------------- #
# signals
# --------------------------------------------------------------------------- #
async def _task_row(store: Any, task_id: str) -> dict[str, Any]:
    try:
        row = await store.get_task(task_id)
        if isinstance(row, Mapping):
            return dict(row)
    except Exception:                                            # noqa: BLE001
        pass
    try:
        row = await store._fetchone("SELECT * FROM tasks WHERE id=?", (task_id,))
        if row is not None:
            return dict(row)
    except Exception:                                            # noqa: BLE001
        pass
    return {}


async def _get_setting(store: Any, key: str, default: Any = None) -> Any:
    try:
        raw = await store.get_setting(key, default)
        return raw if raw is not None else default
    except Exception:                                            # noqa: BLE001
        return default


async def _scalar(store: Any, sql: str, args: tuple[Any, ...], default: int = 0) -> int:
    try:
        row = await store._fetchone(sql, args)
        if row is None:
            return default
        return int(row["n"] if isinstance(row, Mapping) else row[0] or 0)
    except Exception:                                            # noqa: BLE001
        return default


async def _coverage_signal(store: Any, task_id: str, target: float) -> dict[str, Any]:
    out: dict[str, Any] = {
        "target": round(float(target), 3),
        "coverage": 0.0,
        "known": 0,
        "tested": 0,
        "untested": 0,
        "dim_coverage": 0.0,
        "dim_coverage_core": 0.0,
        "repeat_ratio": 0.0,
        "workflow": "",
        "required": [],
        "missing": [],
        "requirements_ready": False,
        "ready": False,
    }
    try:
        from qsight.core import coverage as _cov

        g = await _cov.gaps(store, task_id) or {}
    except Exception as exc:                                     # noqa: BLE001
        out["error"] = f"{type(exc).__name__}: {exc}"
        return out
    known = list(g.get("known") or [])
    out.update({
        "coverage": round(float(g.get("coverage") or 0), 3),
        "known": len(known),
        "tested": int(g.get("n_tested") or 0),
        "untested": len(g.get("untested") or []),
        "dim_coverage": round(float(g.get("dim_coverage") or 0), 3),
        "dim_coverage_core": round(float(g.get("dim_coverage_core") or 0), 3),
        "repeat_ratio": float(g.get("repeat_ratio") or 0),
        "workflow": str(g.get("workflow") or ""),
        "required": [str(x) for x in (g.get("required") or [])][:12],
        "missing": [str(x) for x in (g.get("missing") or [])][:12],
        "requirements_ready": bool(g.get("ready")),
    })
    out["ready"] = bool(
        known
        and float(out["coverage"]) >= float(target)
        and bool(out["requirements_ready"])
    )
    return out


async def _verified_signal(store: Any, task_id: str, minimum: int) -> dict[str, Any]:
    out: dict[str, Any] = {
        "total": 0,
        "verified": 0,
        "impact_proven": 0,
        "candidate": 0,
        "suspect": 0,
        "unverified": 0,
        "not_reproduced": 0,
        "high_medium": 0,
        "high_medium_verified": 0,
        "min_verified_high_medium": int(minimum),
        "by_verify_state": {},
        "by_impact_state": {},
        "fixed_but_unverified": 0,
        "ready": False,
    }
    try:
        rows = await store._fetchall(
            "SELECT id, severity, status, verify_state, impact_state, proof_level,"
            " COALESCE(report,'') report FROM findings WHERE task_id=?"
            " AND COALESCE(status,'') <> 'merged'", (task_id,)) or []
    except Exception as exc:                                     # noqa: BLE001
        out["error"] = f"{type(exc).__name__}: {exc}"
        return out
    by_v: dict[str, int] = {}
    by_i: dict[str, int] = {}
    for row in rows:
        r = dict(row)
        sev = str(r.get("severity") or "medium").strip().lower()
        vs = str(r.get("verify_state") or "candidate").strip().lower()
        imp = str(r.get("impact_state") or "suspected").strip().lower()
        by_v[vs] = by_v.get(vs, 0) + 1
        by_i[imp] = by_i.get(imp, 0) + 1
        out["total"] += 1
        if vs == "verified":
            out["verified"] += 1
        if imp in ("impact-proven", "proven"):
            out["impact_proven"] += 1
        if vs == "candidate":
            out["candidate"] += 1
        elif vs == "suspect":
            out["suspect"] += 1
        elif vs == "unverified":
            out["unverified"] += 1
        elif vs in ("not_reproduced", "not-reproduced", "false_positive", "discarded"):
            out["not_reproduced"] += 1
        if sev in ("critical", "high", "medium"):
            out["high_medium"] += 1
            if vs == "verified":
                out["high_medium_verified"] += 1
        if str(r.get("status") or "").strip().lower() == "fixed" and vs != "verified":
            out["fixed_but_unverified"] += 1
    out["by_verify_state"] = dict(sorted(by_v.items()))
    out["by_impact_state"] = dict(sorted(by_i.items()))
    if out["high_medium"] > 0:
        out["ready"] = out["high_medium_verified"] >= int(minimum)
    else:
        # No high/medium finding exists in the task: any verified finding counts.
        out["ready"] = out["verified"] >= int(minimum)
    if int(minimum) == 0:
        out["ready"] = True
    return out


async def _report_signal(store: Any, task_id: str, *, findings_total: int,
                         facts_total: int) -> dict[str, Any]:
    out: dict[str, Any] = {
        "present": False,
        "ready": False,
        "pending": False,
        "report_id": 0,
        "generated_at": "",
        "fallback": False,
        "last_error": "",
        "reportable": bool(findings_total or facts_total),
    }
    raw = await _get_setting(store, f"task.report.{task_id}", None)
    if isinstance(raw, str) and raw.strip():
        with contextlib.suppress(Exception):
            raw = json.loads(raw)
    if isinstance(raw, Mapping):
        rid = 0
        with contextlib.suppress(Exception):
            rid = int(raw.get("report_id") or 0)
        out.update({
            "present": bool(rid or raw.get("generated_at") or raw.get("report_link")
                            or raw.get("report_path") or raw.get("updated_at")),
            "pending": bool(raw.get("report_pending")),
            "report_id": rid,
            "generated_at": str(raw.get("generated_at") or ""),
            "fallback": bool(raw.get("fallback")),
            "last_error": str(raw.get("last_error") or "")[:300],
        })
    out["ready"] = bool(out["present"] and not out["pending"] and (out["report_id"] or out["generated_at"]))
    # Declared terminal state may already carry a report artifact link even if
    # the settings row was migrated/lost; treat a terminal finished task as ready.
    task = await _task_row(store, task_id)
    status = str(task.get("status") or "").strip().lower()
    if status in ("done", "completed", "finished") and not out["present"]:
        out["ready"] = True
        out["present"] = True
    out["reportable"] = bool(out["reportable"] or out["ready"])
    return out


async def assess_readiness(store: Any, task_id: Any, *, settings: Any = None,
                           config: Mapping[str, Any] | None = None,
                           task: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Compute the readiness / auto-cutoff signal (read-only; never forces stop)."""
    tid = str(task_id or "").strip()
    cfg = resolve_config(settings, config)
    task_row = dict(task) if isinstance(task, Mapping) else await _task_row(store, tid)
    goal_text = " ".join(str(task_row.get(k) or "") for k in ("goal", "success_criteria"))
    if not goal_text.strip():
        goal_text = str(task_row.get("title") or "")
    goal = describe_goal(goal_text)

    cov = await _coverage_signal(store, tid, float(cfg["coverage_target"]))
    ver = await _verified_signal(store, tid, int(cfg["min_verified_high_medium"]))
    facts_total = await _scalar(
        store, "SELECT COUNT(*) n FROM exploration_nodes WHERE task_id=? AND kind='fact'",
        (tid,), 0)
    rep = await _report_signal(store, tid, findings_total=int(ver.get("total") or 0),
                               facts_total=facts_total)

    strict_ready = bool(cov.get("ready") and ver.get("ready") and rep.get("ready"))
    cutoff_ready = bool(cov.get("ready") and ver.get("ready") and rep.get("reportable"))
    configured = bool(cfg["auto_cutoff"])
    open_goal = bool(goal.get("open_ended"))
    allow_open = bool(cfg["auto_cutoff_open_goal"])
    should_stop = bool(cutoff_ready and configured and (not open_goal or allow_open))

    if should_stop:
        reason = "convergence_ready"
    elif cutoff_ready and open_goal and not allow_open:
        reason = "open_goal_not_forced"
    elif cutoff_ready and not configured:
        reason = "auto_cutoff_disabled"
    elif not cov.get("ready"):
        reason = "coverage_not_ready"
    elif not ver.get("ready"):
        reason = "verified_not_ready"
    else:
        reason = "report_not_ready"
    return {
        "schema": SCHEMA_VERSION,
        "task_id": tid,
        "generated_at": _now_iso(),
        "goal": {**goal, "open_ended": open_goal},
        "coverage": cov,
        "verified": ver,
        "report": rep,
        "facts_total": facts_total,
        "ready": strict_ready,
        "cutoff_ready": cutoff_ready,
        "configured": {
            "auto_cutoff": configured,
            "auto_cutoff_open_goal": allow_open,
            "coverage_target": cfg["coverage_target"],
            "min_verified_high_medium": cfg["min_verified_high_medium"],
        },
        "should_stop": should_stop,
        "reason": reason,
        "notes": ([
            "open-ended goal: readiness is reported but cutoff is disabled unless "
            "QS_TASK_AUTO_CUTOFF=1 and QS_TASK_AUTO_CUTOFF_OPEN_GOAL=1"
        ] if open_goal and not should_stop else []),
    }


def render(signal: Mapping[str, Any] | None, *, max_chars: int = 800) -> str:
    """Compact planner/CLI text for a readiness signal (bounded)."""
    cap = int(max_chars or 0)
    if cap <= 0 or not isinstance(signal, Mapping) or not signal:
        return ""
    cov = signal.get("coverage") if isinstance(signal.get("coverage"), Mapping) else {}
    ver = signal.get("verified") if isinstance(signal.get("verified"), Mapping) else {}
    rep = signal.get("report") if isinstance(signal.get("report"), Mapping) else {}
    goal = signal.get("goal") if isinstance(signal.get("goal"), Mapping) else {}
    conf = signal.get("configured") if isinstance(signal.get("configured"), Mapping) else {}
    lines = ["## 收敛/就绪信号（coverage + verified + report）"]
    lines.append(
        f"- 目标：{'开放式（all/尽可能）' if goal.get('open_ended') else '非开放式'}"
        f" ｜ auto_cutoff={'on' if conf.get('auto_cutoff') else 'off'}"
        f" ｜ 允许开放式自动停={'on' if conf.get('auto_cutoff_open_goal') else 'off'}")
    lines.append(
        f"- 覆盖：{float(cov.get('coverage') or 0) * 100:.1f}%（目标 "
        f"{float(cov.get('target') or 0) * 100:.0f}%）｜已测 {cov.get('tested', 0)}/{cov.get('known', 0)}"
        f" ｜缺 {','.join(cov.get('missing') or []) or '无'}"
        f" ｜{'达标' if cov.get('ready') else '未达标'}")
    lines.append(
        f"- 验证：verified {ver.get('verified', 0)}（高/中危 {ver.get('high_medium_verified', 0)}"
        f"/{ver.get('high_medium', 0)}）｜impact-proven {ver.get('impact_proven', 0)}"
        f" ｜candidate {ver.get('candidate', 0)} ｜{'达标' if ver.get('ready') else '未达标'}")
    lines.append(
        f"- 报告：{'ready' if rep.get('ready') else 'pending' if rep.get('pending') else '未生成'}"
        f" ｜可生成={'yes' if rep.get('reportable') else 'no'}"
        + (f" ｜last_error={str(rep.get('last_error'))[:60]}" if rep.get("last_error") else ""))
    lines.append(
        f"- 结论：ready={bool(signal.get('ready'))} ｜ cutoff_ready={bool(signal.get('cutoff_ready'))}"
        f" ｜ should_stop={bool(signal.get('should_stop'))} ｜ reason={signal.get('reason') or ''}")
    for note in signal.get("notes") or []:
        lines.append(f"- 注：{note}")
    text = "\n".join(lines)
    if len(text) > cap:
        text = text[: max(0, cap - 1)].rstrip() + "…"
    return text
