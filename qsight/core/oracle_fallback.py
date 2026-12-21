"""Unstable Oracle Auto -> oracle failure record -> switch oracle type / block hypothesis.

``oracle_auto`` already falls back across the configured modes
(``file/status/length/time``) and only records a stable verdict into
``oracle_gate``.  What was missing is what happens *after* every configured mode
has been tried and none separated the positive/negative controls:

* the failure is recorded as an **oracle failure** (its own ledger, plus a
  narrow ``negative_evidence`` record when a store is available).  It is never
  written as a stable ``oracle_gate`` control, so the gate stays shut;
* the response suggests at most **one** explicit fallback oracle *type*
  (``callback`` / ``file`` / ``boolean`` / ``timing``) with a concrete next
  action; once that one fallback is used and fails again (or the same plan is
  repeated), the current hypothesis is **blocked** via
  ``hypothesis_engine.block_hypothesis`` and the next action points at
  ``hypothesis_engine.next_action`` / ``unblock_mainline`` / a new oracle type;
* identical retries are bounded: the runtime refuses to re-probe an exhausted
  plan unless the caller explicitly asks for one bounded ``retry``; a repeated
  plan is escalated to a block instead of looping.

The module is generic (no challenge names / endpoints / file names) and every
side write (negative evidence, mainline evidence, hypothesis block) is
best-effort so a minimal test context without ``store`` still works.  Oracle
gate state is **never** touched here: only a stable control may release it.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
from datetime import datetime, timezone
from typing import Any, Mapping, Sequence

SCHEMA_VERSION = 1
ORACLE_FAILURE_MEMO_KEY = "oracle_fallback"
SETTING_KEY_PREFIX = "task.oracle_failures"

#: Bounded bookkeeping so repeated failures cannot grow forever / loop.
MAX_EVENTS = 30
MAX_CLAIMS = 2
PENDING_TTL_S = 1800.0

#: Oracle *types* suggested after the automatic modes (status/length/time/...)
#: are exhausted.  ``timing`` is deliberately distinct from the auto ``time``
#: mode: it means a re-calibrated, explicitly-thresholded timing oracle.
FALLBACK_TYPES = ("callback", "file", "boolean", "timing")
#: Unstable -> only ONE explicit fallback is allowed.  A second exhausted
#: failure in the same hypothesis/plan scope must switch hypothesis or oracle
#: type instead of being offered another fallback.
MAX_FALLBACKS_PER_HYPOTHESIS = 1
MAX_FAILURES_PER_HYPOTHESIS = MAX_FALLBACKS_PER_HYPOTHESIS + 1
FALLBACK_LABELS = {
    "callback": "带外回调 oracle（callback / OAST）",
    "file": "本地文件/落盘标记 oracle（file）",
    "boolean": "布尔命中 oracle（boolean / 固定标记）",
    "timing": "显式阈值/延迟 oracle（timing）",
}
FALLBACK_TYPE_ALIASES = {
    "callbacks": "callback", "oast": "callback", "oob": "callback",
    "out_of_band": "callback", "out-of-band": "callback", "http_callback": "callback",
    "file_oracle": "file", "file-oracle": "file", "local_file": "file",
    "artifact": "file", "file_read": "file",
    "bool": "boolean", "match": "boolean", "marker": "boolean", "hit_miss": "boolean",
    "time": "timing", "time_based": "timing", "time-based": "timing",
    "delay": "timing", "timing_oracle": "timing",
}

#: Verdict codes that mean "the controls did not separate" (an oracle failure).
#: Procedural / stale results are handled separately and never recorded here.
FAILURE_CODES = frozenset({
    "positive_miss", "negative_hit", "insufficient_separation",
    "inconsistent_output", "invalid_observation", "unstable",
})
NON_FAILURE_CODES = frozenset({"epoch_mismatch", "insufficient_repeats", "no_modes"})

#: Next-action kinds surfaced to solver/worker.
KIND_SWITCH = "switch_oracle"
KIND_BLOCK = "block_hypothesis"
KIND_NEW_DIRECTION = "new_direction"
KIND_REPLAN = "replan"
KIND_FIX_CONTROLS = "fix_controls"
KIND_STABLE = "stable"


# --------------------------------------------------------------------------- #
# small generic helpers
# --------------------------------------------------------------------------- #
def _now_iso(ts: float | None = None) -> str:
    stamp = time.time() if ts is None else float(ts)
    return datetime.fromtimestamp(stamp, timezone.utc).isoformat(timespec="seconds")


def _as_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return int(default)


def _as_float(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return float(default)


def _short(text: Any, limit: int = 240) -> str:
    s = re.sub(r"\s+", " ", str(text or "")).strip()
    return s if len(s) <= limit else s[: max(0, limit - 1)] + "…"


def _seq(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value] if value.strip() else []
    if isinstance(value, Mapping):
        return [str(k) for k in value]
    try:
        return [str(x) for x in value]
    except TypeError:
        return [str(value)]


def normalize_fallback_type(value: Any) -> str:
    """Normalize an oracle-type hint (e.g. ``oast`` -> ``callback``)."""
    key = str(value or "").strip().lower()
    key = FALLBACK_TYPE_ALIASES.get(key, key)
    return key if key in FALLBACK_TYPES else ""


def setting_key(task_id: Any) -> str:
    """settings key for the oracle-failure ledger (single source: state_keys)."""
    tid = str(task_id or "")
    try:
        from qsight.core import state_keys as _sk

        return _sk.task_key("oracle_failures", tid)
    except Exception:                                            # noqa: BLE001
        return f"{SETTING_KEY_PREFIX}.{tid}"


# --------------------------------------------------------------------------- #
# persisted document
# --------------------------------------------------------------------------- #
def _empty_doc(task_id: Any = "") -> dict[str, Any]:
    return {
        "schema": SCHEMA_VERSION,
        "task_id": str(task_id or ""),
        "seq": 0,
        "updated_at": "",
        "events": [],
        "last": None,
    }


def _coerce_doc(raw: Any, task_id: Any = "") -> dict[str, Any]:
    data: Any = raw
    for _ in range(4):
        if isinstance(data, str) and data.strip():
            try:
                data = json.loads(data)
                continue
            except Exception:                                    # noqa: BLE001
                data = None
        break
    if not isinstance(data, Mapping):
        return _empty_doc(task_id)
    events = [dict(e) for e in (data.get("events") or []) if isinstance(e, Mapping)]
    ids = [_as_int(e.get("id"), 0) for e in events]
    return {
        "schema": SCHEMA_VERSION,
        "task_id": str(data.get("task_id") or task_id or ""),
        "seq": max([_as_int(data.get("seq"), 0), *ids, len(events)]),
        "updated_at": str(data.get("updated_at") or ""),
        "events": events[-MAX_EVENTS:],
        "last": dict(events[-1]) if events else None,
    }


async def load_document(store: Any, task_id: Any) -> dict[str, Any]:
    """Read the oracle-failure ledger from ``store`` (empty doc on any error)."""
    tid = str(task_id or "")
    if store is None or not tid:
        return _empty_doc(tid)
    raw: Any = None
    try:
        raw = await store.get_setting(setting_key(tid), None)
    except Exception:                                            # noqa: BLE001
        return _empty_doc(tid)
    return _coerce_doc(raw, tid)


async def save_document(store: Any, task_id: Any, doc: Mapping[str, Any]) -> bool:
    tid = str(task_id or "")
    if store is None or not tid:
        return False
    clean = _coerce_doc(dict(doc or {}), tid)
    clean["updated_at"] = _now_iso()
    clean["events"] = clean["events"][-MAX_EVENTS:]
    clean["last"] = dict(clean["events"][-1]) if clean["events"] else None
    try:
        await store.set_setting(setting_key(tid), clean)
        return True
    except Exception:                                            # noqa: BLE001
        return False


def _memo_doc(ctx: Any) -> dict[str, Any] | None:
    memo = getattr(ctx, "task_memo", None)
    if not isinstance(memo, dict):
        extra = getattr(ctx, "extra", None)
        if isinstance(extra, dict) and isinstance(extra.get("task_memo"), dict):
            memo = extra["task_memo"]
    if not isinstance(memo, dict):
        return None
    raw = memo.get(ORACLE_FAILURE_MEMO_KEY)
    if not isinstance(raw, Mapping):
        return None
    return _coerce_doc(raw)


def _put_memo_doc(ctx: Any, doc: Mapping[str, Any]) -> None:
    memo = getattr(ctx, "task_memo", None)
    if not isinstance(memo, dict):
        extra = getattr(ctx, "extra", None)
        if isinstance(extra, dict) and isinstance(extra.get("task_memo"), dict):
            memo = extra["task_memo"]
    if isinstance(memo, dict):
        memo[ORACLE_FAILURE_MEMO_KEY] = _coerce_doc(dict(doc or {}))


def get_document(ctx: Any) -> dict[str, Any]:
    """Synchronous read of the in-memory ledger (``ctx.task_memo``)."""
    return _memo_doc(ctx) or _empty_doc(getattr(ctx, "task_id", ""))


# --------------------------------------------------------------------------- #
# suggestions
# --------------------------------------------------------------------------- #
def _suggestion(kind: str, *, match: str = "") -> dict[str, Any]:
    marker = str(match or "").strip() or "<固定标记>"
    if kind == "callback":
        why = ("状态/长度/耗时在正/负对照间无法稳定分离时，带外回连（DNS/HTTP 回调计数）"
               "是独立于响应差异的判据，能确认 payload 是否真的执行。")
        action = (
            "换 callback：用现有回调/OAST 工具生成唯一回连地址，把 payload 改成会触发回连的构造，"
            "重新做正/负对照（用回调计数作为 callback 模式的观测，或以回连标记做 run_oracle(action=\"control\", "
            "match=\"<回连标记>\", ...)）；stable 前 oracle_gate 仍拦截批量提取。")
        params = {"oracle_type": "http", "match": "<回连标记>"}
    elif kind == "file":
        why = ("若 payload 能写入/读取目标侧本地文件，用只由正对照产生的固定文件内容做布尔判据，"
               "不依赖响应状态/长度/耗时是否稳定。")
        action = (
            "换 file：选一个只由正对照产生、负对照不产生的固定标记，用 "
            "run_oracle(action=\"auto\", modes=\"file\", match=\"<固定标记>\", "
            "target_file=\"<目标侧可读文件>\", ...) 重新建立正/负对照；stable 前不得批量提取。")
        params = {"modes": "file", "match": marker}
    elif kind == "boolean":
        why = ("把 oracle 降为布尔命中：显式指定正对照必含、负对照必不含的固定标记（或显式 hit_statuses），"
               "避免依赖自动推导的数值差值/阈值。")
        action = (
            "换 boolean：选一个正对照必含、负对照必不含的固定标记（或显式 hit_statuses），用 "
            "run_oracle(action=\"control\", match=\"<固定标记>\", ...) 或 "
            "run_oracle(action=\"auto\", modes=\"status\", mode_params={\"status\": "
            "{\"hit_statuses\": [...]}}, ...) 重做正/负对照；stable 前不得批量提取。")
        params = {"match": marker}
    else:  # timing
        why = ("若只能用时间差，改用带明显延迟的正对照并显式设定 threshold_s / min_gap_s，"
               "不要沿用自动推导阈值；必要时增大 repeats 并确认负对照没有同等延迟。")
        action = (
            "换 timing：为 time 模式显式给 threshold_s 与足够大的 min_gap_s（必要时在 payload 中加可观测延迟），"
            "用 run_oracle(action=\"auto\", modes=\"time\", mode_params={\"time\": "
            "{\"threshold_s\": ..., \"min_gap_s\": ...}}, ...) 重做正/负对照；stable 前不得批量提取。")
        params = {"modes": "time", "mode_params": {"time": {"threshold_s": 0, "min_gap_s": 0}}}
    return {
        "type": kind,
        "label": FALLBACK_LABELS.get(kind, kind),
        "why": why,
        "next_action": action,
        "params_hint": params,
        "requires_stable_control": True,
    }


def suggest_oracle_types(
    *,
    tried_modes: Sequence[str] | None = None,
    already_suggested: Sequence[str] | None = None,
    match: str = "",
) -> list[dict[str, Any]]:
    """Return untried fallback oracle types (``callback``/``file``/``boolean``/``timing``).

    ``tried_modes`` are the auto modes already executed (e.g. ``status``,
    ``length``, ``time``, ``file``); ``already_suggested`` are fallback types
    offered by earlier failures for the same hypothesis, so the same suggestion
    is not repeated forever.  ``time`` being tried does **not** hide ``timing``:
    the latter means an explicitly re-calibrated timing oracle.
    """
    tried = {str(m).strip().lower() for m in (tried_modes or []) if str(m).strip()}
    done = {normalize_fallback_type(x) for x in (already_suggested or [])}
    done.discard("")
    out: list[dict[str, Any]] = []
    for kind in FALLBACK_TYPES:
        if kind in done or kind in tried:
            continue
        out.append(_suggestion(kind, match=match))
    return out


# --------------------------------------------------------------------------- #
# hypothesis / mainline context resolution
# --------------------------------------------------------------------------- #
def _claims_match(a: Any, b: Any) -> bool:
    na = re.sub(r"[\s，,。；;、.!！?？:：/\\_\-|]+", "", str(a or "").lower())
    nb = re.sub(r"[\s，,。；;、.!！?？:：/\\_\-|]+", "", str(b or "").lower())
    if not na or not nb:
        return False
    if na == nb or na in nb or nb in na:
        return True
    ga = {na[i:i + 2] for i in range(len(na) - 1)}
    gb = {nb[i:i + 2] for i in range(len(nb) - 1)}
    if not ga or not gb:
        return False
    inter = len(ga & gb)
    return inter / min(len(ga), len(gb)) >= 0.7


async def _resolve_hypothesis(
    store: Any,
    task_id: str,
    *,
    hypothesis_id: str = "",
    hypothesis: str = "",
) -> tuple[str, str]:
    """Best-effort current hypothesis: explicit hint -> mainline-bound -> top active."""
    hid = str(hypothesis_id or "").strip()
    claim = str(hypothesis or "").strip()
    if store is None or not task_id:
        return hid, claim
    try:
        from qsight.core import hypothesis_engine as _he

        hyps = [dict(h) for h in (await _he.list_hypotheses(store, task_id) or [])
                if isinstance(h, Mapping)]
    except Exception:                                            # noqa: BLE001
        hyps = []
    if hid:
        for h in hyps:
            if str(h.get("id") or "") == hid:
                return hid, claim or str(h.get("hypothesis") or "")
        return hid, claim
    mainline_claim = ""
    try:
        from qsight.core import exploit_builder as _eb

        ml = await _eb.get_mainline(store, task_id)
        mainline_claim = str((ml or {}).get("current_hypothesis") or "").strip()
    except Exception:                                            # noqa: BLE001
        mainline_claim = ""
    attack = [h for h in hyps if str(h.get("role") or "attack") != "guard"]
    bound = [h for h in attack if h.get("mainline_bound")]
    if bound:
        ordered = sorted(bound, key=lambda h: (
            0 if str(h.get("status") or "") in ("new", "probing") else 1,
            -_as_int(h.get("priority"), 0), _as_int(h.get("rank"), 0)))
        if mainline_claim:
            ordered.sort(key=lambda h: 0 if _claims_match(h.get("hypothesis"), mainline_claim) else 1)
        pick = ordered[0]
        return str(pick.get("id") or ""), mainline_claim or str(pick.get("hypothesis") or "")
    if mainline_claim:
        matches = [h for h in attack if _claims_match(h.get("hypothesis"), mainline_claim)]
        if matches:
            pick = matches[0]
            return str(pick.get("id") or ""), mainline_claim
    active = [h for h in attack if str(h.get("status") or "new") in ("new", "probing")]
    if active:
        pick = sorted(active, key=lambda h: (
            -_as_int(h.get("priority"), 0), _as_int(h.get("rank"), 0)))[0]
        return str(pick.get("id") or ""), str(pick.get("hypothesis") or "") or mainline_claim
    return "", claim or mainline_claim


# --------------------------------------------------------------------------- #
# failure recording (negative evidence / mainline evidence)
# --------------------------------------------------------------------------- #
def _failure_codes(result: Mapping[str, Any]) -> list[str]:
    codes: list[str] = []
    for attempt in (result.get("attempts") or []):
        if not isinstance(attempt, Mapping) or attempt.get("stable"):
            continue
        code = str(attempt.get("code") or "")
        if code and code not in codes:
            codes.append(code)
    if not codes:
        code = str(result.get("code") or "")
        if code:
            codes.append(code)
    return codes


def _fingerprint(*, session_id: str, epoch: str, target: str, predicate: str,
                 oracle_kind: str, tried_modes: Sequence[str],
                 params_sig: str = "") -> str:
    raw = "\x1f".join([
        str(session_id or ""), str(epoch or ""), str(target or ""),
        str(predicate or ""), str(oracle_kind or ""), ",".join(tried_modes),
        str(params_sig or ""),
    ])
    return "of1_" + hashlib.sha1(raw.encode("utf-8", "ignore")).hexdigest()[:16]


def _params_signature(plan: Mapping[str, Any]) -> str:
    """Fingerprint the effective control rules so retuned mode_params count as a new attempt."""
    try:
        blob = json.dumps(plan.get("modes") or {}, sort_keys=True, ensure_ascii=False,
                          default=str)
        return hashlib.sha1(blob.encode("utf-8", "ignore")).hexdigest()[:10]
    except Exception:                                            # noqa: BLE001
        return ""


def plan_fingerprint(
    plan: Mapping[str, Any], transport: Mapping[str, Any] | None = None,
) -> str:
    """Fingerprint of an auto plan's oracle identity (predicate + modes + rules)."""
    tried = [str(m) for m in (plan.get("mode_order") or []) if str(m).strip()]
    return _fingerprint(
        session_id=str(plan.get("session_id") or ""), epoch=str(plan.get("epoch") or ""),
        target=str(plan.get("target") or ""), predicate=str(plan.get("predicate") or ""),
        oracle_kind=str((transport or {}).get("oracle_type") or "http"),
        tried_modes=tried, params_sig=_params_signature(plan))


def _event_scope_key(event: Mapping[str, Any]) -> str:
    stored = str(event.get("scope_key") or "")
    if stored:
        return stored
    hid = str(event.get("hypothesis_id") or "")
    if hid:
        return "hyp:" + hid
    return "fp:" + str(event.get("fingerprint") or "")


async def _record_negative(
    store: Any,
    task_id: str,
    *,
    event: Mapping[str, Any],
    hypothesis: str = "",
) -> int | None:
    if store is None or not task_id:
        return None
    try:
        from qsight.core import negative_evidence as _ne

        tried = [str(m) for m in (event.get("tried_modes") or [])]
        codes = [str(c) for c in (event.get("failure_codes") or [])]
        target = str(event.get("target") or "")
        conclusion = (
            f"Oracle Auto 在模式 {','.join(tried) or '-'} 上均未获得稳定正/负分离"
            f"（codes={','.join(codes) or 'unstable'}；predicate={_short(event.get('predicate'), 120)}）。"
            "这是 oracle/判据不可区分或不可复现的记录，不等于目标假设被否证；"
            "在重新建立 stable 正/负对照前，oracle_gate 保持关闭，不得批量提取。"
        )
        payload: dict[str, Any] = {
            "target": target,
            "direction": "oracle unstable: " + _short(
                event.get("predicate") or ",".join(tried), 200),
            "dimensions": ["baseline"],
            "attempts": max(1, len(tried)),
            "repetitions": max(1, _as_int(event.get("repeats"), 1)),
            "confidence": 0.35,
            "conclusion": conclusion,
            "source": "oracle_auto.oracle_failure",
            "metadata": {
                "oracle_failure_id": event.get("id"),
                "fingerprint": event.get("fingerprint"),
                "tried_modes": tried,
                "failure_codes": codes,
                "next_action_kind": (event.get("next_action") or {}).get("kind"),
                "gate_bypassed": False,
            },
        }
        hid = str(event.get("hypothesis_id") or "")
        if hid:
            payload["candidate_id"] = hid
        if hypothesis or hid:
            payload["hypotheses"] = [hypothesis or hid]
        rec = await _ne.record_negative(store, task_id, **payload)
        return _as_int((rec or {}).get("id"), 0) or None
    except Exception:                                            # noqa: BLE001
        return None


async def _record_mainline_evidence(
    store: Any,
    task_id: str,
    *,
    event: Mapping[str, Any],
) -> bool:
    if store is None or not task_id:
        return False
    try:
        from qsight.core import exploit_builder as _eb

        ml = await _eb.get_mainline(store, task_id)
        if not isinstance(ml, Mapping):
            return False
        na = event.get("next_action") if isinstance(event.get("next_action"), Mapping) else {}
        text = (
            f"Oracle Auto 未稳定（oracle failure #{event.get('id')}）："
            f"tried={','.join(str(m) for m in (event.get('tried_modes') or [])) or '-'}；"
            f"codes={','.join(str(c) for c in (event.get('failure_codes') or [])) or '-'}；"
            f"下一步={_short(na.get('action'), 360)}"
        )
        await _eb.record_evidence(
            store, task_id, evidence=text, step_id="", kind="oracle_failure",
            source="oracle_auto", supports=False,
            data={
                "oracle_failure_id": event.get("id"),
                "fingerprint": event.get("fingerprint"),
                "tried_modes": list(event.get("tried_modes") or []),
                "failure_codes": list(event.get("failure_codes") or []),
                "next_action": dict(na) if isinstance(na, Mapping) else {},
                "gate_bypassed": False,
            },
        )
        return True
    except Exception:                                            # noqa: BLE001
        return False


async def _block_current_hypothesis(
    store: Any,
    task_id: str,
    *,
    hypothesis_id: str,
    reason: str,
    evidence: str,
) -> tuple[bool, str]:
    """Call ``hypothesis_engine.block_hypothesis`` (idempotent); return (ok, error)."""
    hid = str(hypothesis_id or "").strip()
    if not hid or store is None or not task_id:
        return False, "no_store_or_hypothesis_id"
    try:
        from qsight.core import hypothesis_engine as _he

        cur = await _he.get_hypothesis(store, task_id, hid)
        if isinstance(cur, Mapping) and str(cur.get("status") or "") == "blocked":
            return True, ""
        await _he.block_hypothesis(store, task_id, hid, reason=reason, evidence=evidence)
        return True, ""
    except Exception as exc:                                     # noqa: BLE001
        return False, f"{type(exc).__name__}: {_short(exc, 120)}"


# --------------------------------------------------------------------------- #
# record_oracle_failure: one exhausted Oracle Auto attempt
# --------------------------------------------------------------------------- #
async def record_oracle_failure(
    ctx: Any = None,
    *,
    store: Any = None,
    task_id: str = "",
    plan: Mapping[str, Any] | None = None,
    result: Mapping[str, Any] | None = None,
    transport: Mapping[str, Any] | None = None,
    scopes: Sequence[str] | None = None,
    hypothesis_id: str = "",
    hypothesis: str = "",
    fallback_type: str = "",
    now: float | None = None,
) -> dict[str, Any]:
    """Record an exhausted/unstable Oracle Auto attempt and pick the response.

    Returns the stored **event** mapping.  It never records anything through
    ``oracle_gate.record_oracle``; ``gate_bypassed`` is always ``False``.
    """
    store = store or getattr(ctx, "store", None)
    tid = str(task_id or getattr(ctx, "task_id", "") or getattr(ctx, "session_id", "") or "")
    plan = dict(plan or {})
    result = dict(result or {})
    transport = dict(transport or {})
    ts = float(time.time() if now is None else now)

    attempts = [a for a in (result.get("attempts") or []) if isinstance(a, Mapping)]
    tried_modes = [str(m) for m in (result.get("tried_modes") or []) if str(m).strip()]
    if not tried_modes:
        tried_modes = [str(a.get("mode") or "") for a in attempts if str(a.get("mode") or "")]
    tried_modes = list(dict.fromkeys(tried_modes))
    codes = _failure_codes(result)
    if not codes:
        codes = [str(result.get("code") or "unstable")]
    verdict = result.get("verdict") if isinstance(result.get("verdict"), Mapping) else {}
    reason = str(result.get("reason") or verdict.get("reason") or "")
    predicate = str(plan.get("predicate") or "")
    session_id = str(plan.get("session_id") or getattr(ctx, "session_id", "") or "")
    epoch = str(plan.get("epoch") or result.get("epoch") or "")
    target = str(plan.get("target") or "")
    oracle_kind = str(transport.get("oracle_type") or "http")
    repeats = _as_int(plan.get("repeats") or verdict.get("repeats"), 0)
    scope_list = [str(x) for x in (scopes or []) if str(x)]
    match = str(((plan.get("modes") or {}).get("file") or {}).get("marker") or "")

    hid, claim = await _resolve_hypothesis(
        store, tid, hypothesis_id=hypothesis_id, hypothesis=hypothesis)
    doc = (await load_document(store, tid)) if (store is not None and tid) else (
        _memo_doc(ctx) or _empty_doc(tid))
    if not doc.get("events") and ctx is not None:
        memo = _memo_doc(ctx)
        if memo is not None:
            doc = memo
    events = [dict(e) for e in (doc.get("events") or []) if isinstance(e, Mapping)]

    used_type = normalize_fallback_type(fallback_type)
    params_sig = _params_signature(plan)
    # ``base_fp`` must match ``oracle_fallback.plan_fingerprint(plan, transport)``
    # (used by ``blocked_plan``): use the plan's full mode_order instead of the
    # possibly subset ``tried_modes`` so re-planning identical arguments is
    # detected as the same plan.
    base_fp = plan_fingerprint(plan, transport)
    fp_modes = list(tried_modes)
    if used_type:
        fp_modes.append(f"fallback:{used_type}")
    fp = (base_fp if not used_type else _fingerprint(
        session_id=session_id, epoch=epoch, target=target, predicate=predicate,
        oracle_kind=oracle_kind, tried_modes=fp_modes, params_sig=params_sig))
    scope_key = ("hyp:" + hid) if hid else ("fp:" + base_fp)
    prior_scope = [e for e in events
                   if not e.get("resolved") and _event_scope_key(e) == scope_key]
    same_before = sum(1 for e in prior_scope if str(e.get("fingerprint") or "") == fp)
    failures_before = len(prior_scope)
    # Only the type actually *offered* / used in earlier failures is consumed;
    # ``suggested_types`` (all remaining candidates) stays informational.
    prior_used = [str(e.get("fallback_type") or "") for e in prior_scope if e.get("fallback_type")]
    prior_suggested = list(prior_used)
    tried_for_suggest = list(dict.fromkeys([*tried_modes, *[t for t in prior_used if t]]))
    if used_type:
        tried_for_suggest.append(used_type)
    suggestions = suggest_oracle_types(
        tried_modes=tried_for_suggest, already_suggested=prior_suggested, match=match)

    fallbacks_used = failures_before
    fallback_allowed = bool(fallbacks_used < MAX_FALLBACKS_PER_HYPOTHESIS)
    escalate = (same_before >= 1 or not fallback_allowed or not suggestions)
    if same_before >= 1:
        why = "同一 oracle/判据/模式组合已经失败过，禁止原样重复"
        if not fallback_allowed:
            why += "；唯一一次 fallback 已用尽，必须换 hypothesis 或换 oracle 类型"
    elif not fallback_allowed:
        why = (f"唯一一次 fallback 已用尽（允许 {MAX_FALLBACKS_PER_HYPOTHESIS} 次）；"
               "必须换 hypothesis 或换 oracle 类型")
    elif not suggestions:
        why = "没有未尝试的 fallback oracle 类型"
    else:
        why = "允许一次显式 fallback：自动切换 oracle 类型"

    seq = _as_int(doc.get("seq"), 0) + 1
    fallback = suggestions[0] if (not escalate and suggestions) else None
    blocked = False
    block_error = ""
    mainline_evidence = False
    plan_binding: dict[str, str] = {}
    try:
        from qsight.core import oracle_gate as _gate

        plan_binding = _gate.plan_binding(plan, transport)
        # Any later same-plan unstable result revokes/downgrades old stable
        # records (runtime also appends an explicit unstable downgrade record).
        _gate.invalidate_stable(
            ctx, fingerprint=plan_binding.get("fingerprint", ""),
            plan_hash=plan_binding.get("plan_hash", ""),
            session_id=plan_binding.get("session_id", ""),
            target=plan_binding.get("target", ""),
            predicate=plan_binding.get("predicate", ""),
            reason=f"later same-plan unstable (oracle failure #{seq}): {why}",
            now=ts)
    except Exception:                                             # noqa: BLE001
        plan_binding = {}
    event: dict[str, Any] = {
        "id": seq,
        "at": _now_iso(ts),
        "at_ts": ts,
        "task_id": tid,
        "session_id": session_id,
        "epoch": epoch,
        "fingerprint": fp,
        "base_fingerprint": base_fp,
        "plan_hash": plan_binding.get("plan_hash", ""),
        "plan_fingerprint": plan_binding.get("fingerprint", ""),
        "scope_key": scope_key,
        "target": target,
        "predicate": predicate,
        "oracle_kind": oracle_kind,
        "tried_modes": tried_modes,
        "failure_codes": codes,
        "reason": _short(reason, 400),
        "repeats": repeats,
        "scopes": scope_list,
        "match": _short(match, 200),
        "hypothesis_id": hid,
        "hypothesis": claim,
        "fallback_type": str(fallback["type"]) if fallback else "",
        "fallback_allowed": bool(not escalate and fallback is not None),
        "fallback_limit": MAX_FALLBACKS_PER_HYPOTHESIS,
        "fallbacks_used": fallbacks_used,
        "fallbacks_remaining": (max(0, MAX_FALLBACKS_PER_HYPOTHESIS - fallbacks_used)
                                if not escalate else 0),
        "suggested_types": [str(s["type"]) for s in suggestions],
        "suggestions": suggestions[:4],
        "attempt_before": failures_before,
        "same_fingerprint_before": same_before,
        "blocked": False,
        "block_error": "",
        "negative_id": None,
        "mainline_evidence": False,
        "gate_recorded": False,
        "gate_bypassed": False,
        "oracle_gate_open": False,
        "resolved": False,
        "claims": 0,
    }

    if escalate:
        block_reason = (
            f"Oracle Auto 连续失败（oracle failure #{seq}）：tried="
            f"{','.join(tried_modes) or '-'}；codes={','.join(codes) or '-'}；{why}。"
            "同一 oracle/判据无法稳定区分正负对照，停止重试，改换 oracle 类型或假设。")
        blocked, block_error = await _block_current_hypothesis(
            store, tid, hypothesis_id=hid, reason=block_reason,
            evidence=f"oracle_failure:{seq} fingerprint={fp} tried={tried_modes}")
        kind = KIND_BLOCK if blocked else KIND_NEW_DIRECTION
        block_note = (
            f"当前假设 {hid} 已在 hypothesis_engine 标记 blocked；请按 hypothesis_engine.next_action "
            "改用下一候选假设，或 unblock_mainline(hypothesis=新假设) 后再验证；不要继续重试同一 oracle/判据"
            if blocked else
            "当前没有可自动 block 的假设（无 store/假设账本或状态迁移不允许）；请改换 oracle 类型、"
            "payload 或方向，建立新的可判定假设；不要继续重试同一 oracle/判据"
        )
        next_action = {
            "kind": kind,
            "source": "oracle_fallback",
            "action": (
                f"Oracle Auto 在 {','.join(tried_modes) or '-'} 上均未稳定"
                f"（tried={','.join(tried_modes) or '-'}；codes={','.join(codes) or '-'}；{why}）。"
                f"{block_note}。"
                "oracle_gate 仍未放行：不得批量提取，新 oracle 必须重新通过正/负对照。"),
            "reason": why,
            "fallback_type": "",
            "fallback": None,
            "fallback_allowed": False,
            "fallback_limit": MAX_FALLBACKS_PER_HYPOTHESIS,
            "fallbacks_used": fallbacks_used,
            "fallbacks_remaining": 0,
            "hypothesis_id": hid,
            "hypothesis": claim,
            "blocked": bool(blocked),
            "block_error": block_error,
            "tried_modes": tried_modes,
            "failure_codes": codes,
            "exhausted": True,
            "retry_same_plan": False,
            "gate_bypassed": False,
            "oracle_gate_open": False,
        }
    else:
        assert fallback is not None
        next_action = {
            "kind": KIND_SWITCH,
            "source": "oracle_fallback",
            "action": (
                f"Oracle Auto 在 {','.join(tried_modes) or '-'} 上均未获得稳定正/负分离"
                f"（codes={','.join(codes) or '-'}）；不要原样重跑。"
                f"下一步：改用 {fallback['type']} oracle —— {fallback['next_action']} "
                "oracle_gate 仍未放行：禁止批量提取；新 oracle 必须重新做正/负对照（stable 后才会写入门禁）。"),
            "reason": why,
            "fallback_type": str(fallback["type"]),
            "fallback": fallback,
            "fallback_allowed": True,
            "fallback_limit": MAX_FALLBACKS_PER_HYPOTHESIS,
            "fallbacks_used": fallbacks_used,
            "fallbacks_remaining": max(0, MAX_FALLBACKS_PER_HYPOTHESIS - fallbacks_used),
            "hypothesis_id": hid,
            "hypothesis": claim,
            "blocked": False,
            "block_error": "",
            "tried_modes": tried_modes,
            "failure_codes": codes,
            "exhausted": True,
            "retry_same_plan": False,
            "gate_bypassed": False,
            "oracle_gate_open": False,
        }
    event["blocked"] = bool(blocked)
    event["block_error"] = block_error
    event["next_action"] = next_action
    event["next_oracle_type"] = str(fallback["type"]) if fallback else ""

    if event["negative_id"] is None:
        event["negative_id"] = await _record_negative(
            store, tid, event=event, hypothesis=claim)
    event["mainline_evidence"] = await _record_mainline_evidence(store, tid, event=event)

    events.append(event)
    doc["events"] = events[-MAX_EVENTS:]
    doc["seq"] = seq
    doc["last"] = dict(event)
    doc["updated_at"] = _now_iso(ts)
    if store is not None and tid:
        await save_document(store, tid, doc)
    if ctx is not None:
        _put_memo_doc(ctx, doc)
    return event


# --------------------------------------------------------------------------- #
# runtime-facing response
# --------------------------------------------------------------------------- #
def _replan_action(reason: str) -> dict[str, Any]:
    return {
        "kind": KIND_REPLAN,
        "source": "oracle_fallback",
        "action": (
            f"oracle_auto 计划已过期/尚未绑定当前目标（{_short(reason, 160)}）："
            "不会继续探测。请用当前 session/target 重新 run_oracle(action=\"plan\", ...) "
            "或 action=\"auto\"；oracle_gate 仍未放行。"),
        "reason": reason,
        "fallback_type": "",
        "fallback": None,
        "exhausted": False,
        "retry_same_plan": True,
        "gate_bypassed": False,
        "oracle_gate_open": False,
    }


def _fix_controls_action(reason: str) -> dict[str, Any]:
    return {
        "kind": KIND_FIX_CONTROLS,
        "source": "oracle_fallback",
        "action": (
            f"对照次数不足/无效（{_short(reason, 160)}），这不是 oracle 不可用："
            "请不要降低 repeats；按计划至少 3 次正/负重复后重跑 run_oracle(action=\"run\")。"
            "oracle_gate 仍未放行。"),
        "reason": reason,
        "fallback_type": "",
        "fallback": None,
        "exhausted": False,
        "retry_same_plan": True,
        "gate_bypassed": False,
        "oracle_gate_open": False,
    }


async def respond_to_unstable(
    ctx: Any = None,
    *,
    store: Any = None,
    task_id: str = "",
    plan: Mapping[str, Any] | None = None,
    result: Mapping[str, Any] | None = None,
    transport: Mapping[str, Any] | None = None,
    scopes: Sequence[str] | None = None,
    hypothesis_id: str = "",
    hypothesis: str = "",
    fallback_type: str = "",
    now: float | None = None,
) -> dict[str, Any]:
    """Public runtime hook: respond to an Oracle Auto run that did not stabilise.

    Stable results resolve open failure events and return ``kind=stable``;
    stale epochs / procedural shortfalls are **not** recorded as oracle
    failures.  A genuinely exhausted, unstable run is recorded and answered
    with a switch-or-block ``next_action``.
    """
    store = store or getattr(ctx, "store", None)
    tid = str(task_id or getattr(ctx, "task_id", "") or getattr(ctx, "session_id", "") or "")
    plan = dict(plan or {})
    result = dict(result or {})
    if result.get("stable"):
        resolved = 0
        if store is not None and tid:
            resolved = await resolve_open_failures(store, tid, plan=plan, now=now)
        return {
            "handled": False, "kind": KIND_STABLE, "exhausted": False,
            "resolved": resolved, "next_action": None,
            "gate_bypassed": False, "oracle_gate_open": False,
        }
    code = str(result.get("code") or "")
    codes = _failure_codes(result)
    if code == "epoch_mismatch" or "epoch_mismatch" in codes:
        na = _replan_action("epoch mismatch")
        return {"handled": False, "kind": KIND_REPLAN, "exhausted": False,
                "next_action": na, "event": None, "event_id": None,
                "gate_bypassed": False, "oracle_gate_open": False}
    if not (result.get("attempts") or []) or code == "no_modes":
        na = _replan_action(str(result.get("reason") or "no modes"))
        return {"handled": False, "kind": KIND_REPLAN, "exhausted": False,
                "next_action": na, "event": None, "event_id": None,
                "gate_bypassed": False, "oracle_gate_open": False}
    meaningful = [c for c in codes if c not in NON_FAILURE_CODES]
    if not meaningful:
        na = _fix_controls_action(str(result.get("reason") or ",".join(codes)))
        return {"handled": False, "kind": KIND_FIX_CONTROLS, "exhausted": False,
                "next_action": na, "event": None, "event_id": None,
                "gate_bypassed": False, "oracle_gate_open": False}
    if result.get("next_mode"):
        # A later fallback mode is still available; not exhausted yet.
        na = {
            "kind": KIND_SWITCH, "source": "oracle_fallback",
            "action": f"当前模式未稳定，按计划继续尝试 fallback mode={result.get('next_mode')}。",
            "fallback_type": str(result.get("next_mode") or ""), "fallback": None,
            "exhausted": False, "retry_same_plan": True,
            "gate_bypassed": False, "oracle_gate_open": False,
        }
        return {"handled": False, "kind": KIND_SWITCH, "exhausted": False,
                "next_action": na, "event": None, "event_id": None,
                "gate_bypassed": False, "oracle_gate_open": False}

    event = await record_oracle_failure(
        ctx, store=store, task_id=tid, plan=plan, result=result,
        transport=transport, scopes=scopes, hypothesis_id=hypothesis_id,
        hypothesis=hypothesis, fallback_type=fallback_type, now=now)
    na = dict(event.get("next_action") or {})
    return {
        "handled": True,
        "kind": str(na.get("kind") or ""),
        "exhausted": True,
        "event": event,
        "event_id": event.get("id"),
        "fingerprint": event.get("fingerprint"),
        "next_action": na,
        "fallback": na.get("fallback"),
        "fallback_type": str(na.get("fallback_type") or ""),
        "fallback_allowed": bool(na.get("fallback_allowed")),
        "fallback_limit": int(na.get("fallback_limit") or MAX_FALLBACKS_PER_HYPOTHESIS),
        "fallbacks_used": int(na.get("fallbacks_used") or 0),
        "fallbacks_remaining": int(na.get("fallbacks_remaining") or 0),
        "next_oracle_type": str(event.get("next_oracle_type") or ""),
        "suggested_types": list(event.get("suggested_types") or []),
        "tried_modes": list(event.get("tried_modes") or []),
        "failure_codes": list(event.get("failure_codes") or []),
        "hypothesis_id": str(event.get("hypothesis_id") or ""),
        "hypothesis": str(event.get("hypothesis") or ""),
        "hypothesis_blocked": bool(event.get("blocked")),
        "block_error": str(event.get("block_error") or ""),
        "negative_id": event.get("negative_id"),
        "mainline_evidence": bool(event.get("mainline_evidence")),
        "gate_recorded": False,
        "gate_bypassed": False,
        "oracle_gate_open": False,
    }


# --------------------------------------------------------------------------- #
# resolution / pending / claims
# --------------------------------------------------------------------------- #
async def resolve_open_failures(
    store: Any, task_id: Any, *, plan: Mapping[str, Any] | None = None,
    now: float | None = None,
) -> int:
    """Mark open failure events resolved after a later stable control record."""
    tid = str(task_id or "")
    if store is None or not tid:
        return 0
    doc = await load_document(store, tid)
    target = str((plan or {}).get("target") or "")
    changed = 0
    stamp = _now_iso(now)
    for event in doc.get("events") or []:
        if event.get("resolved"):
            continue
        if target and event.get("target") and str(event.get("target")) != target:
            continue
        event["resolved"] = True
        event["resolved_at"] = stamp
        event["resolved_by"] = "stable_oracle"
        changed += 1
    if changed:
        await save_document(store, tid, doc)
    return changed


def _event_pending(event: Mapping[str, Any], *, now: float, max_age_s: float) -> bool:
    if event.get("resolved"):
        return False
    if _as_int(event.get("claims"), 0) >= MAX_CLAIMS:
        return False
    at_ts = _as_float(event.get("at_ts"), 0.0)
    if at_ts > 0 and max_age_s > 0 and (now - at_ts) > max_age_s:
        return False
    na = event.get("next_action") if isinstance(event.get("next_action"), Mapping) else {}
    return str(na.get("kind") or "") in (KIND_SWITCH, KIND_BLOCK, KIND_NEW_DIRECTION)


def pending_event(
    doc: Mapping[str, Any] | None,
    *,
    mainline: Mapping[str, Any] | None = None,
    hypotheses: Sequence[Mapping[str, Any]] | None = None,
    now: float | None = None,
    max_age_s: float | None = None,
) -> dict[str, Any] | None:
    """Return the latest unclaimed oracle fallback event relevant to ``mainline``."""
    if not isinstance(doc, Mapping):
        return None
    events = [e for e in (doc.get("events") or []) if isinstance(e, Mapping)]
    if not events:
        return None
    ts = float(time.time() if now is None else now)
    age = float(PENDING_TTL_S if max_age_s is None else max_age_s)
    ml_claim = str((mainline or {}).get("current_hypothesis") or "") if isinstance(mainline, Mapping) else ""
    bound_ids: set[str] = set()
    for h in (hypotheses or []):
        if isinstance(h, Mapping) and h.get("mainline_bound"):
            bound_ids.add(str(h.get("id") or ""))
    for event in reversed(events):
        if not _event_pending(event, now=ts, max_age_s=age):
            continue
        hid = str(event.get("hypothesis_id") or "")
        if hid and (ml_claim or bound_ids):
            related = hid in bound_ids or (
                ml_claim and _claims_match(event.get("hypothesis"), ml_claim))
            if not related:
                continue
        return dict(event)
    return None


async def pending_for_task(
    store: Any, task_id: Any, *, mainline: Mapping[str, Any] | None = None,
    hypotheses: Sequence[Mapping[str, Any]] | None = None, now: float | None = None,
) -> dict[str, Any] | None:
    doc = await load_document(store, task_id)
    return pending_event(doc, mainline=mainline, hypotheses=hypotheses, now=now)


async def blocked_plan(
    ctx: Any = None, plan: Mapping[str, Any] | None = None,
    transport: Mapping[str, Any] | None = None, *, store: Any = None,
    task_id: str = "", hypothesis_id: str = "",
) -> dict[str, Any] | None:
    """Return an unresolved block event for the *same* plan fingerprint, if any.

    The runtime consults this before probing so that re-planning identical
    arguments (a fresh ``oracle_auto`` state) cannot bypass the block and loop.
    Changing predicate / modes / mode_params / target_epoch changes the
    fingerprint and is allowed; an explicit ``retry`` does not override a block.
    Supplying a different ``hypothesis_id`` also releases the block (the
    documented "one fallback then switch hypothesis or oracle type" escape).
    """
    store = store or getattr(ctx, "store", None)
    tid = str(task_id or getattr(ctx, "task_id", "") or "")
    if store is None or not tid or not isinstance(plan, Mapping):
        return None
    fp = plan_fingerprint(plan, transport)
    current_hid = str(hypothesis_id or "")
    doc = await load_document(store, tid)
    for event in reversed(doc.get("events") or []):
        if event.get("resolved"):
            continue
        event_hid = str(event.get("hypothesis_id") or "")
        if current_hid and event_hid and event_hid != current_hid:
            continue
        na = event.get("next_action") if isinstance(event.get("next_action"), Mapping) else {}
        # A blocked hypothesis is the primary signal.  Even without a store/
        # hypothesis id, the second failure (unique fallback used up) must stop
        # identical re-planning of the same base plan.
        fallback_exhausted = (
            na.get("fallback_allowed") is False
            and str(na.get("kind") or "") in (KIND_BLOCK, KIND_NEW_DIRECTION))
        if not event.get("blocked") and not fallback_exhausted:
            continue
        if str(event.get("base_fingerprint") or event.get("fingerprint") or "") == fp:
            return dict(event)
    return None


async def claim_action(
    *,
    store: Any = None, ctx: Any = None, task_id: str = "",
    event_id: Any = None, fingerprint: str = "", now: float | None = None,
) -> dict[str, Any] | None:
    """Bounded acknowledgement: each failure is surfaced at most ``MAX_CLAIMS`` times."""
    store = store or getattr(ctx, "store", None)
    tid = str(task_id or getattr(ctx, "task_id", "") or "")
    if store is None or not tid:
        return None
    doc = await load_document(store, tid)
    target: dict[str, Any] | None = None
    for event in reversed(doc.get("events") or []):
        if event_id not in (None, "") and str(event.get("id")) == str(event_id):
            target = event
            break
        if event_id in (None, "") and fingerprint and str(event.get("fingerprint")) == fingerprint:
            target = event
            break
    if target is None or target.get("resolved"):
        return None
    claims = _as_int(target.get("claims"), 0)
    if claims >= MAX_CLAIMS:
        return None
    target["claims"] = claims + 1
    target["last_claimed_at"] = _now_iso(now)
    doc["last"] = dict(doc["events"][-1]) if doc.get("events") else None
    await save_document(store, tid, doc)
    return dict(target)


# --------------------------------------------------------------------------- #
# read-side summary (solver / exploit_builder / prompt rendering)
# --------------------------------------------------------------------------- #
def summarize_document(doc: Mapping[str, Any] | None) -> dict[str, Any]:
    """Compact, serialisable summary of the oracle-failure ledger."""
    events = [e for e in ((doc or {}).get("events") or []) if isinstance(e, Mapping)]
    unresolved = [e for e in events if not e.get("resolved")]
    last = dict(events[-1]) if events else None
    last_unresolved = dict(unresolved[-1]) if unresolved else None
    pending = pending_event(doc)
    chosen = pending or last_unresolved or last
    na = (chosen or {}).get("next_action") if isinstance((chosen or {}).get("next_action"), Mapping) else {}
    last_na = (last or {}).get("next_action") if isinstance((last or {}).get("next_action"), Mapping) else {}
    return {
        "events": len(events),
        "unresolved": len(unresolved),
        "blocked": sum(1 for e in events if e.get("blocked")),
        "last_event_id": (last or {}).get("id"),
        "last_at": (last or {}).get("at"),
        "last_kind": str(last_na.get("kind") or ""),
        "tried_modes": list((last or {}).get("tried_modes") or []),
        "failure_codes": list((last or {}).get("failure_codes") or []),
        "fallback_limit": int((chosen or {}).get("fallback_limit") or MAX_FALLBACKS_PER_HYPOTHESIS),
        "fallbacks_used": int((chosen or {}).get("fallbacks_used") or 0),
        "fallback_allowed": bool((chosen or {}).get("fallback_allowed")),
        "suggested_types": list((chosen or {}).get("suggested_types") or []),
        "hypothesis_id": str((chosen or {}).get("hypothesis_id") or ""),
        "pending": bool(pending),
        "pending_event_id": (pending or {}).get("id"),
        "next_action": dict(na) if na else None,
        "gate_bypassed": False,
        "oracle_gate_open": False,
    }


def compact_fallback(na_or_event: Mapping[str, Any] | None) -> dict[str, Any]:
    """Trim a next_action / event for solver tick output (bounded text)."""
    if not isinstance(na_or_event, Mapping):
        return {}
    na = na_or_event.get("next_action") if isinstance(na_or_event.get("next_action"), Mapping) else na_or_event
    return {
        "kind": str(na.get("kind") or ""),
        "action": _short(na.get("action"), 420),
        "fallback_type": str(na.get("fallback_type") or ""),
        "fallback_allowed": bool(na.get("fallback_allowed")),
        "fallback_limit": int(na.get("fallback_limit") or MAX_FALLBACKS_PER_HYPOTHESIS),
        "fallbacks_used": int(na.get("fallbacks_used") or 0),
        "hypothesis_id": str(na.get("hypothesis_id") or ""),
        "blocked": bool(na.get("blocked", False)),
        "gate_bypassed": False,
        "oracle_gate_open": False,
    }


__all__ = [
    "SCHEMA_VERSION", "ORACLE_FAILURE_MEMO_KEY", "FALLBACK_TYPES",
    "FAILURE_CODES", "MAX_EVENTS", "MAX_FALLBACKS_PER_HYPOTHESIS",
    "MAX_FAILURES_PER_HYPOTHESIS", "MAX_CLAIMS",
    "KIND_SWITCH", "KIND_BLOCK", "KIND_NEW_DIRECTION", "KIND_REPLAN",
    "KIND_FIX_CONTROLS", "KIND_STABLE", "normalize_fallback_type", "setting_key",
    "load_document", "save_document", "get_document", "suggest_oracle_types",
    "record_oracle_failure", "respond_to_unstable", "resolve_open_failures",
    "pending_event", "pending_for_task", "claim_action", "summarize_document",
    "compact_fallback", "plan_fingerprint", "blocked_plan",
]
