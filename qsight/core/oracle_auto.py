"""Oracle Auto: automated experiment planning, stability validation and chunked extraction.

This module is the *automation layer* on top of :mod:`qsight.core.oracle_lab`
and :mod:`qsight.core.oracle_gate`.  Nothing here executes a command or sends
a request: callers inject a probe callback / observations, exactly like
``oracle_lab.run_oracle``.  All decisions are generic (no challenge names,
endpoints, secrets or file names are baked in).

Workflow
--------
1. ``plan_experiment(...)`` designs positive/negative controls for the chosen
   oracle modes, binds the plan to a session/target epoch and prepares an
   extraction state.
2. ``run_experiment(plan, probe)`` (or ``validate_experiment_with_probe`` for a
   single mode) runs the controls through the injected probe and applies the
   stability rules; unstable modes automatically fall back to the next mode in
   the plan (``time`` -> ``status`` -> ``length`` -> ``callback`` -> ``file``
   by default).
3. ``next_extraction_chunk(state)`` returns a *bounded* batch of candidate
   probes for fixed-prefix / base64 / hex / cut extraction and
   ``apply_extraction_chunk(state, chunk, hits)`` commits the observed hits and
   advances the chunked progress.  Changing the target or session invalidates
   the epoch: stale plans, chunks and validations are rejected fail-closed.

Fallback oracle modes
---------------------
* ``time`` - elapsed seconds (``2.1``) or ``{"elapsed_s": 2.1}`` /
  ``{"duration_ms": 2100}``; hit rule: threshold / minimum gap.
* ``status`` - HTTP/DB status (``200``) or ``{"status": 200}``; hit rule:
  ``hit_statuses`` or auto-diff against the negative control.
* ``length`` - body length (``512``) or ``{"length": 512}``; hit rule:
  threshold / baseline+delta / auto-diff.
* ``callback`` - OAST callback count/list (``2``, ``[event, ...]``,
  ``{"hits": 2}``); hit rule: count >= ``min_hits`` (default 1).
* ``file`` - local artifact (``"content"`` / path text / ``{"content": ...}``);
  hit rule: ``marker`` substring, or explicit ``hit`` / ``exists``.

All modes additionally require every positive control to hit and every
negative control to miss, over at least ``MIN_REPEATS`` (3) repeats, with no
denied/errored observations.

Epoch binding
-------------
An epoch token (``make_epoch``) is derived from ``session_id + target +
target_epoch`` (the last one is an optional caller-supplied state marker such
as a task run id or a target fingerprint).  Every plan, control validation,
extraction chunk and gate record carries the token.  Passing a different
``epoch=`` (or applying a chunk from another plan) is rejected without probing
or mutating state.

Gate integration
----------------
``record_gate_control(ctx, plan, verdict)`` writes a gate-compatible, stable
positive/negative record through ``oracle_gate.record_oracle`` (task_memo), so
the existing ``oracle_gate`` releases the same target for batch extraction.
Only a stable, epoch-matching verdict is ever recorded.
"""
from __future__ import annotations

import base64
import hashlib
import inspect
import json
import math
import re
import shlex
import statistics
import time
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import urlsplit

from qsight.core import oracle_lab as _ol

ORACLE_AUTO_VERSION = 1

#: Number of repeats used for control stability (mirrors oracle_gate).
DEFAULT_REPEATS = 3
MIN_REPEATS = 3
MAX_REPEATS = 5
HARD_MAX_REPEATS = 10

#: Fallback oracle modes, in the default try-order.
MODES = ("time", "status", "length", "callback", "file")
MODE_ALIASES = {
    "timing": "time", "time_based": "time", "time-based": "time", "delay": "time", "sleep": "time",
    "status_code": "status", "status-code": "status", "http_status": "status", "code": "status",
    "len": "length", "content_length": "length", "content-length": "length", "response_length": "length",
    "callbacks": "callback", "oast": "callback", "oob": "callback", "dns": "callback",
    "http_callback": "callback", "out_of_band": "callback",
    "file_read": "file", "file-oracle": "file", "file_oracle": "file", "local_file": "file",
}

DEFAULT_CHARSET = _ol.DEFAULT_EXTRACTION_CHARS
B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="

#: Extraction strategies supported by the chunked state machine.
STRATEGIES = ("fixed-prefix", "base64-fixed", "base64-stream", "hex-fixed", "cut-char")
_STRATEGY_ALIASES = {
    "fixed-prefix": "fixed-prefix", "fixed": "fixed-prefix", "prefix": "fixed-prefix",
    "fixed_prefix": "fixed-prefix",
    "base64-fixed": "base64-fixed", "base64_fixed": "base64-fixed",
    "base64-stream": "base64-stream", "base64_stream": "base64-stream",
    "base64": "base64",
    "hex-fixed": "hex-fixed", "hex_fixed": "hex-fixed", "hex": "hex-fixed",
    "cut-char": "cut-char", "cut_char": "cut-char", "cut": "cut-char",
}

DEFAULT_CHUNK_SIZE = 16
MAX_CHUNK_SIZE = 64
DEFAULT_MAX_LENGTH = 80
MAX_MAX_LENGTH = 512
DEFAULT_MAX_TOTAL_CANDIDATES = 2000
MAX_TOTAL_CANDIDATE_CAP = 20000

#: State machine terminal / resumable statuses.
TERMINAL_STATUSES = ("complete", "exhausted", "ambiguous", "inconsistent")
RESUMABLE_STATUSES = ("max_length", "budget_exhausted")

_DENIED_PREFIXES = (
    "[拒绝]", "[只读安全模式]", "[审批未通过]", "[越界", "[目标已达成]",
    "ERROR: 需要", "ERROR: 参数", "ERROR: 缺少", "ERROR: 缺参数",
    "ERROR: missing", "ERROR: invalid", "ERROR: url",
)


# --------------------------------------------------------------------------- #
# small generic helpers
# --------------------------------------------------------------------------- #
def _num(value: Any, default: float = 0.0) -> float:
    if isinstance(value, bool):
        return float(int(value))
    try:
        out = float(value)
    except (TypeError, ValueError):
        return float(default)
    if not math.isfinite(out):
        return float(default)
    return out


def _to_float(value: Any) -> float | None:
    """Parse a time value (number, numeric string, ``2s`` / ``200ms``)."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        out = float(value)
        return out if math.isfinite(out) else None
    if isinstance(value, str):
        text = value.strip().lower()
        if not text:
            return None
        scale = 1.0
        if text.endswith("ms"):
            text, scale = text[:-2].strip(), 0.001
        elif text.endswith("s"):
            text = text[:-1].strip()
        try:
            out = float(text) * scale
        except ValueError:
            return None
        return out if math.isfinite(out) else None
    return None


def _pop_first(params: dict[str, Any], *keys: str, default: Any = None) -> Any:
    for key in keys:
        if key in params:
            return params.pop(key)
    return default


def _normalize_mode(value: Any) -> str:
    key = str(value or "").strip().lower()
    if key in MODES:
        return key
    if key in MODE_ALIASES:
        return MODE_ALIASES[key]
    raise ValueError(f"unknown oracle mode {value!r}; expected one of: {', '.join(MODES)}")


def _clamp_int(value: Any, default: int, low: int, high: int) -> int:
    try:
        out = int(value)
    except (TypeError, ValueError):
        out = int(default)
    return max(low, min(high, out))


# --------------------------------------------------------------------------- #
# session / target epoch binding
# --------------------------------------------------------------------------- #
def make_epoch(session_id: Any, target: Any, target_epoch: Any = "") -> str:
    """Return a stable token binding a plan to one session and target epoch.

    ``target_epoch`` is an optional caller-controlled marker (task run id,
    target build/version fingerprint, login/session epoch, ...).  Any change to
    ``session_id``, ``target`` or ``target_epoch`` produces a different token,
    which invalidates old plans, validations and extraction chunks.
    """
    session = str(session_id or "").strip()
    tgt = str(target or "").strip()
    if not session:
        raise ValueError("session_id is required for epoch binding")
    if not tgt:
        raise ValueError("target is required for epoch binding")
    payload = json.dumps(
        {"v": ORACLE_AUTO_VERSION, "session": session, "target": tgt,
         "target_epoch": str(target_epoch or "").strip()},
        sort_keys=True, ensure_ascii=False,
    )
    return "oa1_" + hashlib.sha256(payload.encode("utf-8")).hexdigest()[:24]


def verify_epoch(epoch: Any, session_id: Any, target: Any, target_epoch: Any = "") -> bool:
    """True only when ``epoch`` was derived from exactly this binding."""
    try:
        return str(epoch or "") == make_epoch(session_id, target, target_epoch)
    except ValueError:
        return False


#: Extraction keys that describe the *plan* (configuration) rather than the
#: mutable progress of a run.  ``plan_hash`` deliberately ignores ``position``,
#: ``offset``, ``status``, ``result`` and timestamps so the identity of a plan
#: stays stable across plan -> run -> extract.
_PLAN_HASH_EXTRACTION_KEYS = (
    "strategy", "prefix", "charset", "target_file", "probe_template",
    "chunk_size", "max_length", "expected_length", "stop_suffix",
    "max_total_candidates",
)


def plan_identity(plan: Mapping[str, Any]) -> dict[str, Any]:
    """Canonical configuration of an oracle plan (no volatile progress fields)."""
    ext = plan.get("extraction") if isinstance(plan.get("extraction"), Mapping) else {}
    ext_cfg = {key: ext.get(key) for key in _PLAN_HASH_EXTRACTION_KEYS
               if key in ext}
    metadata = plan.get("metadata") if isinstance(plan.get("metadata"), Mapping) else {}
    return {
        "version": plan.get("version"),
        "session_id": str(plan.get("session_id") or ""),
        "target": str(plan.get("target") or ""),
        "target_epoch": str(plan.get("target_epoch") or ""),
        "epoch": str(plan.get("epoch") or ""),
        "predicate": str(plan.get("predicate") or ""),
        "template": str(plan.get("template") or ""),
        "repeats": plan.get("repeats"),
        "min_repeats": plan.get("min_repeats"),
        "max_repeats": plan.get("max_repeats"),
        "mode_order": list(plan.get("mode_order") or []),
        "modes": plan.get("modes") or {},
        "skipped_modes": plan.get("skipped_modes") or {},
        "metadata": dict(metadata),
        "extraction": ext_cfg,
    }


def plan_hash(plan: Mapping[str, Any]) -> str:
    """Stable content hash of an oracle plan (target + predicate + controls).

    Used both for the result cache/dedupe key and to bind a stable gate record
    to the exact plan that produced it.  Volatile extraction progress and
    timestamps are excluded.
    """
    blob = json.dumps(plan_identity(plan), sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"), default=str)
    return "oph_" + hashlib.sha256(blob.encode("utf-8", "ignore")).hexdigest()[:24]


def oracle_fingerprint(*, session_id: Any, epoch: Any, target: Any,
                       predicate: Any, plan_hash: Any) -> str:
    """Gate fingerprint binding one plan identity to session + target epoch."""
    raw = "\x1f".join([
        str(session_id or ""), str(epoch or ""), str(target or ""),
        str(predicate or ""), str(plan_hash or ""),
    ])
    return "ofp_" + hashlib.sha256(raw.encode("utf-8", "ignore")).hexdigest()[:20]


# --------------------------------------------------------------------------- #
# observation normalisation / classification
# --------------------------------------------------------------------------- #
def _observation_invalid(mode: str, obs: Any) -> str | None:
    """Detect denied / errored observations that must never count as hits."""
    if isinstance(obs, Mapping):
        for key in ("denied", "blocked", "approval_required", "rejected"):
            if obs.get(key) is True:
                return f"observation marked {key}"
        if obs.get("error"):
            return f"observation error: {str(obs.get('error'))[:120]}"
        if obs.get("ok") is False:
            data_keys = ("status", "status_code", "code", "length", "len", "content", "text", "output",
                         "elapsed_s", "elapsed", "duration_s", "duration_ms", "hits", "count",
                         "callbacks", "exists", "hit", "found", "matches")
            if not any(key in obs for key in data_keys):
                return "observation marked ok=False"
        return None
    if mode != "file" and isinstance(obs, str):
        text = obs.lstrip()
        if text.startswith("ERROR:"):
            return "observation is an error text"
        for prefix in _DENIED_PREFIXES:
            if text.startswith(prefix):
                return f"observation denied ({prefix})"
    return None


def _as_time(obs: Any) -> float | None:
    if isinstance(obs, Mapping):
        for key in ("elapsed_ms", "duration_ms", "latency_ms", "time_ms", "ms"):
            if key in obs and obs[key] is not None:
                value = _to_float(obs[key])
                return None if value is None else value / 1000.0
        for key in ("elapsed_s", "elapsed", "duration_s", "duration", "seconds", "time_s",
                    "latency_s", "time", "t"):
            if key in obs and obs[key] is not None:
                return _to_float(obs[key])
        return None
    return _to_float(obs)


def _as_status(obs: Any) -> int | None:
    if isinstance(obs, bool) or obs is None:
        return None
    if isinstance(obs, (int, float)):
        return int(obs)
    if isinstance(obs, str):
        text = obs.strip()
        if re.fullmatch(r"\d{3}", text):
            return int(text)
        match = re.match(r"^(?:HTTP/[\d.]+\s+)?(\d{3})(?:\s|$)", text, re.IGNORECASE)
        return int(match.group(1)) if match else None
    if isinstance(obs, Mapping):
        for key in ("status", "status_code", "statusCode", "code", "http_status"):
            if key in obs and obs[key] is not None:
                value = obs[key]
                if isinstance(value, bool):
                    continue
                if isinstance(value, str) and value.strip().isdigit():
                    return int(value.strip())
                try:
                    return int(value)
                except (TypeError, ValueError):
                    continue
        return None
    return None


def _as_length(obs: Any) -> int | None:
    if isinstance(obs, bool) or obs is None:
        return None
    if isinstance(obs, (int, float)):
        return int(obs)
    if isinstance(obs, str):
        text = obs.strip()
        if re.fullmatch(r"-?\d+", text):
            return int(text)
        return None
    if isinstance(obs, Mapping):
        for key in ("length", "len", "content_length", "body_length", "body_len", "size",
                    "chars", "bytes"):
            if key in obs and obs[key] is not None:
                value = obs[key]
                if isinstance(value, bool):
                    continue
                if isinstance(value, str) and re.fullmatch(r"-?\d+", value.strip()):
                    return int(value.strip())
                try:
                    return int(value)
                except (TypeError, ValueError):
                    continue
        for key in ("content", "body", "text", "output", "data", "response"):
            if isinstance(obs.get(key), (str, bytes, bytearray)):
                value = obs[key]
                return len(value)
        return None
    return None


def _as_callback_count(obs: Any) -> int:
    if obs is None:
        return 0
    if isinstance(obs, bool):
        return 1 if obs else 0
    if isinstance(obs, (int, float)):
        return max(0, int(obs))
    if isinstance(obs, (list, tuple, set, frozenset)):
        return len(obs)
    if isinstance(obs, str):
        text = obs.strip()
        if not text:
            return 0
        if text.isdigit():
            return int(text)
        return 1
    if isinstance(obs, Mapping):
        if "hit" in obs:
            return 1 if obs.get("hit") else 0
        for key in ("hits", "count", "callback_hits", "callbacks", "events", "records",
                    "requests", "urls", "tokens", "data", "items"):
            if key not in obs or obs[key] is None:
                continue
            value = obs[key]
            if isinstance(value, (list, tuple, set, frozenset, Mapping)):
                return len(value)
            if isinstance(value, bool):
                return 1 if value else 0
            if isinstance(value, str):
                text = value.strip()
                if text.isdigit():
                    return int(text)
                return 1 if text else 0
            try:
                return max(0, int(value))
            except (TypeError, ValueError):
                continue
        return 0
    return 0


def _file_hit(obs: Any, marker: str) -> bool:
    """Classify a local-artifact observation for the ``file`` oracle mode."""
    if isinstance(obs, Mapping):
        if "hit" in obs:
            return bool(obs.get("hit"))
        content: Any = None
        for key in ("content", "text", "output", "body", "data", "file_content", "value"):
            if key in obs and obs[key] is not None:
                content = obs[key]
                break
        if content is not None:
            if isinstance(content, (bytes, bytearray)):
                content = bytes(content).decode("utf-8", "replace")
            text = content if isinstance(content, str) else str(content)
            if marker:
                return marker in text
            return bool(text.strip())
        for key in ("exists", "found", "present", "ok"):
            if key in obs:
                return bool(obs.get(key))
        return False
    if isinstance(obs, bool):
        return obs
    if isinstance(obs, (bytes, bytearray)):
        obs = bytes(obs).decode("utf-8", "replace")
    if isinstance(obs, (list, tuple, set, frozenset)):
        text = "\n".join(str(item) for item in obs)
        return (marker in text) if marker else bool(text.strip())
    text = obs if isinstance(obs, str) else str(obs or "")
    if marker:
        return marker in text
    return bool(text.strip())


# --------------------------------------------------------------------------- #
# control design
# --------------------------------------------------------------------------- #
def _mode_rule(mode: str, params: Mapping[str, Any]) -> dict[str, Any]:
    """Normalise mode-specific observation / stability parameters."""
    p = dict(params or {})
    rule: dict[str, Any] = {}

    if mode == "time":
        direction = str(_pop_first(p, "direction", default="higher") or "higher").strip().lower()
        if direction not in ("higher", "lower"):
            raise ValueError("time direction must be 'higher' or 'lower'")
        rule["direction"] = direction
        min_gap = _pop_first(p, "min_gap_s", "min_gap", "margin_s", default=None)
        rule["min_gap_s"] = max(0.0, _num(min_gap, 0.2))
        threshold = _pop_first(p, "threshold_s", "threshold", "min_elapsed_s", default=None)
        if threshold is None:
            threshold_ms = _pop_first(p, "threshold_ms", default=None)
            if threshold_ms is not None:
                threshold = _num(threshold_ms, 0.0) / 1000.0
        delay = _pop_first(p, "delay_s", default=None)
        if threshold is not None:
            rule["threshold_s"] = max(0.0, _num(threshold, 0.0))
        elif delay is not None:
            delay_s = max(0.0, _num(delay, 0.0))
            rule["delay_s"] = delay_s
            if delay_s > 0:
                rule["threshold_s"] = round(max(rule["min_gap_s"], delay_s * 0.5), 4)
        # otherwise the threshold is derived from the observed controls at validation time

    elif mode == "status":
        hit_statuses = _pop_first(p, "hit_statuses", "hit_status", "statuses", default=None)
        if hit_statuses is not None:
            if isinstance(hit_statuses, (str, int)):
                hit_statuses = [hit_statuses]
            values: list[int] = []
            for item in hit_statuses:
                try:
                    values.append(int(item))
                except (TypeError, ValueError) as exc:
                    raise ValueError(f"hit_statuses contains a non-integer value: {item!r}") from exc
            if not values:
                raise ValueError("hit_statuses must not be empty")
            rule["hit_statuses"] = sorted(set(values))
        # otherwise the positive status is derived and the negative must differ (auto-diff)

    elif mode == "length":
        threshold = _pop_first(p, "threshold", "min_length", "length_threshold", default=None)
        baseline = _pop_first(p, "baseline_length", "baseline", default=None)
        delta = _pop_first(p, "min_delta", "delta", default=None)
        min_gap = _pop_first(p, "min_gap_chars", "min_gap", "margin_chars", default=None)
        direction = _pop_first(p, "direction", default=None)
        if direction is None:
            if threshold is not None:
                direction = "higher"
            elif delta is not None:
                direction = "different"
            else:
                direction = "higher"
        direction = str(direction).strip().lower()
        if direction not in ("higher", "lower", "different"):
            raise ValueError("length direction must be 'higher', 'lower' or 'different'")
        rule["direction"] = direction
        rule["min_gap_chars"] = max(1, int(_num(min_gap, 4)))
        if threshold is not None:
            rule["threshold"] = int(_num(threshold, 0))
        if baseline is not None:
            rule["baseline_length"] = int(_num(baseline, 0))
        if delta is not None:
            rule["min_delta"] = int(_num(delta, 0))
        if (direction == "different" and "threshold" not in rule
                and "baseline_length" not in rule and "min_delta" not in rule):
            rule["min_delta"] = rule["min_gap_chars"]
        if min_gap is None and delta is not None:
            # a deliberately small delta must not be rejected by the default margin
            rule["min_gap_chars"] = max(1, min(rule["min_gap_chars"],
                                               int(_num(delta, rule["min_gap_chars"]))))

    elif mode == "callback":
        min_hits = _pop_first(p, "min_hits", "min_callbacks", "min_hit_count", default=None)
        rule["min_hits"] = max(1, int(_num(min_hits, 1)))
        window = _pop_first(p, "window_s", default=None)
        if window is not None:
            rule["window_s"] = max(0.0, _num(window, 0.0))

    elif mode == "file":
        marker = _pop_first(p, "marker", "contains", "needle", default=None)
        if marker is not None:
            rule["marker"] = str(marker)
        path = _pop_first(p, "path", default=None)
        if path is not None:
            rule["path"] = str(path)

    if p:
        rule["extra"] = p
    return rule


def design_controls(
    *,
    predicate: str = "",
    template: str = "{payload}",
    positive: str = "",
    negative: str = "",
    modes: Sequence[str] | None = None,
    mode_params: Mapping[str, Mapping[str, Any]] | None = None,
    condition_pair: Sequence[str] | None = None,
    repeats: int = DEFAULT_REPEATS,
    max_repeats: int = MAX_REPEATS,
) -> dict[str, Any]:
    """Design positive/negative controls and per-mode fallback rules.

    ``positive`` / ``negative`` are payloads inserted into ``template`` at the
    ``{payload}`` placeholder (or full probes when the template is empty).
    Per-mode ``mode_params[mode]`` may override ``positive`` / ``negative``,
    provide ``positive_probe`` / ``negative_probe`` (full probes) or generate
    payloads from ``effect`` / ``positive_effect`` / ``negative_effect``
    templates containing ``{condition}`` (conditions come from
    ``condition_pair``; default SQL-ish ``("1=1", "1=2")``).

    Returns a dict with ``modes`` (mode -> control spec), ``mode_order``,
    ``skipped_modes`` and the resolved repeat settings.
    """
    tpl = str(template or "")
    if tpl and "{payload}" not in tpl:
        raise ValueError("template must contain the {payload} placeholder (or be empty)")
    if condition_pair is None:
        conditions = ("1=1", "1=2")
    else:
        pair = [str(x) for x in condition_pair]
        if len(pair) != 2 or not pair[0] or not pair[1] or pair[0] == pair[1]:
            raise ValueError("condition_pair must be two distinct non-empty condition strings")
        conditions = (pair[0], pair[1])

    max_rep = max(MIN_REPEATS, min(HARD_MAX_REPEATS, int(max_repeats or MAX_REPEATS)))
    base_repeats = max(MIN_REPEATS, min(max_rep, int(repeats or DEFAULT_REPEATS)))

    normalised_params: dict[str, dict[str, Any]] = {}
    if mode_params:
        if not isinstance(mode_params, Mapping):
            raise TypeError("mode_params must be a mapping of mode -> parameter mapping")
        for raw_mode, raw in mode_params.items():
            key = _normalize_mode(raw_mode)
            if not isinstance(raw, Mapping):
                raise TypeError(f"mode_params[{raw_mode!r}] must be a mapping")
            normalised_params[key] = dict(raw)

    requested = list(dict.fromkeys(_normalize_mode(m) for m in (modes or MODES)))
    controls: dict[str, dict[str, Any]] = {}
    skipped: dict[str, str] = {}

    for mode in requested:
        p = dict(normalised_params.get(mode, {}))
        mode_template = str(p.pop("template", "") or tpl)
        if mode_template and "{payload}" not in mode_template:
            raise ValueError(f"template for mode {mode!r} must contain the {{payload}} placeholder")
        mode_repeats = base_repeats
        if "repeats" in p:
            mode_repeats = max(MIN_REPEATS, min(max_rep, int(p.pop("repeats") or base_repeats)))

        effect = str(p.pop("effect", "") or "")
        pos_effect = str(p.pop("positive_effect", "") or effect)
        neg_effect = str(p.pop("negative_effect", "") or effect)
        pos_payload = str(p.pop("positive", "") or "")
        neg_payload = str(p.pop("negative", "") or "")
        pos_probe = str(p.pop("positive_probe", "") or "")
        neg_probe = str(p.pop("negative_probe", "") or "")

        if not pos_payload and pos_effect:
            pos_payload = pos_effect.replace("{condition}", conditions[0])
        if not neg_payload and neg_effect:
            neg_payload = neg_effect.replace("{condition}", conditions[1])
        if not pos_payload and positive != "":
            pos_payload = str(positive)
        if not neg_payload and negative != "":
            neg_payload = str(negative)

        if not pos_probe and pos_payload:
            pos_probe = mode_template.replace("{payload}", pos_payload) if mode_template else pos_payload
        if not neg_probe and neg_payload:
            neg_probe = mode_template.replace("{payload}", neg_payload) if mode_template else neg_payload

        if not pos_probe or not neg_probe:
            skipped[mode] = "missing positive/negative control payload"
            continue

        rule = _mode_rule(mode, p)
        order = len(controls) + 1
        controls[mode] = {
            "mode": mode,
            "order": order,
            "repeats": mode_repeats,
            "positive": pos_payload or pos_probe,
            "negative": neg_payload or neg_probe,
            "positive_probe": pos_probe,
            "negative_probe": neg_probe,
            "template": mode_template or "{payload}",
            "rule": rule,
            "expect": {"positive": "hit", "negative": "miss"},
            "criterion": (f"all {mode_repeats} positives hit and all {mode_repeats} negatives miss "
                          f"with deterministic, separated observations"),
        }

    if not controls:
        detail = "; ".join(f"{m}: {why}" for m, why in skipped.items()) or "no modes requested"
        raise ValueError("no oracle mode has a complete positive/negative control pair " + f"({detail})")

    mode_order = [m for m in requested if m in controls]
    return {
        "predicate": str(predicate or ""),
        "template": tpl,
        "repeats": base_repeats,
        "min_repeats": MIN_REPEATS,
        "max_repeats": max_rep,
        "mode_order": mode_order,
        "modes": controls,
        "skipped_modes": skipped,
    }


# --------------------------------------------------------------------------- #
# extraction specifications (fixed-prefix / base64 / hex / cut)
# --------------------------------------------------------------------------- #
def extraction_specs(prefix: str = "", charset: str | None = None, *,
                     target: str = "/flag") -> list[dict[str, Any]]:
    """Auto-generated fixed-prefix / base64 / hex / cut extraction specs.

    Thin wrapper around :func:`oracle_lab.extraction_specs` with
    ``include_cut=True`` so the four extraction families listed above are
    always present.  ``base64-fixed`` is only emitted when the known prefix is
    already byte-aligned; otherwise a ``base64-stream`` position spec is
    returned instead.
    """
    return _ol.extraction_specs(prefix, charset, target=target, include_cut=True)


# --------------------------------------------------------------------------- #
# chunked extraction state machine
# --------------------------------------------------------------------------- #
def _normalize_charset(strategy: str, charset: str | None) -> str:
    if strategy == "base64-stream":
        return B64_ALPHABET
    raw = DEFAULT_CHARSET if charset is None or charset == "" else str(charset)
    for bad in ("\n", "\r", "\x00"):
        if bad in raw:
            raise ValueError("charset must not contain newline / carriage-return / NUL characters")
    seen: list[str] = []
    for char in raw:
        if char not in seen:
            seen.append(char)
    if not seen:
        raise ValueError("charset must not be empty")
    if strategy == "base64-fixed":
        for char in seen:
            if len(char.encode("utf-8")) != 1:
                raise ValueError("base64-fixed requires single-byte charset candidates "
                                 f"(got {char!r})")
    return "".join(seen)


def _b64_decode_groups(stream: str) -> bytes | None:
    """Decode only complete 4-char base64 groups; ``None`` on invalid data."""
    usable = (len(stream) // 4) * 4
    if usable <= 0:
        return b""
    try:
        return base64.b64decode(stream[:usable], validate=True)
    except Exception:                                            # noqa: BLE001
        return None


def _merge_stream_prefix(state: Mapping[str, Any], decoded: bytes) -> tuple[str, bool]:
    """Merge decoded bytes with the known prefix; flag a mismatch."""
    known = str(state.get("known_prefix") or "").encode("utf-8")
    if known and not (known.startswith(decoded) or decoded.startswith(known)):
        return str(state.get("prefix") or ""), False
    merged = decoded if len(decoded) >= len(known) else known
    try:
        return merged.decode("utf-8"), True
    except UnicodeDecodeError:
        return merged.decode("utf-8", "replace"), True


def _apply_bounds(state: dict[str, Any], *, allow_stop_suffix: bool = True) -> None:
    """Advance status to complete / max_length / active based on current prefix."""
    prefix = str(state.get("prefix") or "")
    strategy = str(state.get("strategy") or "")
    expected = int(state.get("expected_length") or 0)
    stop_suffix = str(state.get("stop_suffix") or "")
    max_length = int(state.get("max_length") or 0)

    if expected:
        done = len(prefix) >= expected
        if strategy == "base64-stream" and done:
            # the full UTF-8 prefix must also be covered by the base64 stream
            need = 4 * ((len(prefix.encode("utf-8")) + 2) // 3)
            done = len(str(state.get("stream") or "")) >= need
        if done:
            state["status"] = "complete"
            state["result"] = prefix[:expected] if len(prefix) > expected else prefix
            state["stop_reason"] = f"expected_length {expected} reached"
            return
    if allow_stop_suffix and stop_suffix and prefix.endswith(stop_suffix):
        state["status"] = "complete"
        state["result"] = prefix
        state["stop_reason"] = f"stop_suffix {stop_suffix!r} reached"
        return
    if max_length and len(prefix) >= max_length:
        state["status"] = "max_length"
        state["stop_reason"] = (f"max_length {max_length} reached; raise max_length above "
                                f"known_length ({len(prefix)}) to continue")
        return
    state["status"] = "active"
    state["stop_reason"] = ""


def _advance_hit(state: dict[str, Any], candidate: str) -> None:
    """Apply exactly one hit candidate and advance the cursor."""
    strategy = str(state["strategy"])
    state["offset"] = 0
    prefix = str(state.get("prefix") or "")

    if strategy in ("fixed-prefix", "hex-fixed", "cut-char"):
        state["prefix"] = prefix + candidate
        state["position"] = len(state["prefix"]) + 1
        _apply_bounds(state, allow_stop_suffix=True)
        return

    if strategy == "base64-fixed":
        state["prefix"] = prefix + candidate
        # One aligned base64 group was appended: from here on the known
        # plaintext prefix is a whole number of 3-byte groups, so the base64
        # stream prefix is fully determined and extraction can continue
        # character-by-character over the base64 stream.
        stream = base64.b64encode(str(state["prefix"]).encode("utf-8")).decode("ascii")
        state["stream"] = stream
        state["strategy"] = "base64-stream"
        state["charset"] = B64_ALPHABET
        state["position"] = len(stream) + 1
        _apply_bounds(state, allow_stop_suffix=True)
        return

    if strategy == "base64-stream":
        stream = str(state.get("stream") or "") + candidate
        state["stream"] = stream
        state["position"] = len(stream) + 1
        decoded = _b64_decode_groups(stream)
        if decoded is None:
            state["status"] = "inconsistent"
            state["stop_reason"] = "base64 stream could not be decoded (invalid padding or characters)"
            return
        merged, ok = _merge_stream_prefix(state, decoded)
        if not ok:
            state["status"] = "inconsistent"
            state["stop_reason"] = "decoded base64 stream does not match the known prefix"
            return
        state["prefix"] = merged
        _apply_bounds(state, allow_stop_suffix=False)
        return

    raise ValueError(f"unsupported extraction strategy: {strategy!r}")


def _advance_no_hit(state: dict[str, Any], count: int) -> None:
    """Advance after a full chunk of candidates missed."""
    strategy = str(state["strategy"])
    charset = str(state["charset"])
    state["offset"] = int(state.get("offset") or 0) + count

    if state["offset"] < len(charset):
        state["status"] = "active"
        state["stop_reason"] = ""
        return

    # The complete charset missed at the current position.
    if strategy == "cut-char":
        if not state.get("prefix"):
            state["status"] = "exhausted"
            state["stop_reason"] = ("no cut character matched at position 1 "
                                    "(empty target, incomplete charset or unstable oracle)")
        else:
            prefix = str(state.get("prefix") or "")
            expected = int(state.get("expected_length") or 0)
            if expected and len(prefix) < expected:
                state["status"] = "inconsistent"
                state["stop_reason"] = (f"end of data after {len(prefix)} chars but "
                                        f"expected_length is {expected}")
            else:
                state["status"] = "complete"
                state["result"] = prefix
                state["stop_reason"] = (f"no candidate matched at position {state.get('position')}; "
                                        "end of data presumed")
        return

    if strategy == "base64-stream":
        stream = str(state.get("stream") or "")
        if not stream:
            state["status"] = "exhausted"
            state["stop_reason"] = ("no base64 character matched at position 1 "
                                    "(empty target or unstable oracle)")
            return
        if len(stream) % 4 != 0:
            state["status"] = "exhausted"
            state["stop_reason"] = (f"base64 stream ended after {len(stream)} chars "
                                    "(not on a 4-char group boundary)")
            return
        decoded = _b64_decode_groups(stream)
        if decoded is None:
            state["status"] = "inconsistent"
            state["stop_reason"] = "base64 stream could not be decoded at end of data"
            return
        known = str(state.get("known_prefix") or "").encode("utf-8")
        if known and not decoded.startswith(known):
            state["status"] = "inconsistent"
            state["stop_reason"] = "decoded base64 stream does not start with the known prefix"
            return
        try:
            text = decoded.decode("utf-8")
        except UnicodeDecodeError:
            text = decoded.decode("utf-8", "replace")
        expected = int(state.get("expected_length") or 0)
        if expected and len(text) < expected:
            state["status"] = "inconsistent"
            state["stop_reason"] = (f"base64 stream ended after {len(text)} chars but "
                                    f"expected_length is {expected}")
            return
        state["prefix"] = text
        state["result"] = text
        state["status"] = "complete"
        state["stop_reason"] = "end of base64 stream"
        return

    state["status"] = "exhausted"
    state["stop_reason"] = (f"no candidate in charset matched at position {state.get('position')} "
                            "(prefix may be wrong, charset incomplete or oracle unstable)")


def _progress(state: Mapping[str, Any]) -> dict[str, Any]:
    charset = str(state.get("charset") or "")
    offset = int(state.get("offset") or 0)
    candidates_done = int(state.get("candidates_done") or 0)
    max_total = int(state.get("max_total_candidates") or 0)
    prefix = str(state.get("prefix") or "")
    return {
        "strategy": str(state.get("strategy") or ""),
        "status": str(state.get("status") or ""),
        "prefix": prefix,
        "position": int(state.get("position") or 1),
        "offset": offset,
        "charset_total": len(charset),
        "charset_remaining": max(0, len(charset) - offset),
        "known_length": len(prefix),
        "chunks": int(state.get("chunks") or 0),
        "candidates_done": candidates_done,
        "remaining_budget": max(0, max_total - candidates_done),
        "max_total_candidates": max_total,
        "chunk_size": int(state.get("chunk_size") or 0),
        "max_length": int(state.get("max_length") or 0),
        "expected_length": int(state.get("expected_length") or 0),
        "stop_suffix": str(state.get("stop_suffix") or ""),
        "stream": str(state.get("stream") or ""),
        "result": str(state.get("result") or ""),
        "complete": str(state.get("status") or "") == "complete",
    }


def _default_probe(strategy: str, *, match: str, candidate: str, position: int,
                   target_file: str) -> str:
    target = shlex.quote(str(target_file or "/flag"))
    if strategy == "fixed-prefix":
        return f"grep -qF -- {shlex.quote(match)} {target}"
    if strategy == "hex-fixed":
        return f"xxd -p {target} | tr -d '\\n' | grep -qF -- {shlex.quote(match)}"
    if strategy == "base64-fixed":
        return f"base64 -w0 {target} | tr -d '\\n' | grep -qF -- {shlex.quote(match)}"
    if strategy == "base64-stream":
        return (f"base64 -w0 {target} | tr -d '\\n' | cut -c {int(position)} "
                f"| grep -qF -- {shlex.quote(candidate)}")
    if strategy == "cut-char":
        return f"cut -c {int(position)} {target} | grep -qF -- {shlex.quote(candidate)}"
    raise ValueError(f"unsupported extraction strategy: {strategy!r}")


_PLACEHOLDER_RE = re.compile(r"\{([a-zA-Z_][a-zA-Z0-9_]*)\}")


def _render_probe_template(template: str, values: Mapping[str, str]) -> str:
    def _replace(match: re.Match[str]) -> str:
        key = match.group(1)
        return values[key] if key in values else match.group(0)

    return _PLACEHOLDER_RE.sub(_replace, template)


def _cursor(state: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "strategy": str(state.get("strategy") or ""),
        "prefix": str(state.get("prefix") or ""),
        "position": int(state.get("position") or 1),
        "offset": int(state.get("offset") or 0),
        "stream": str(state.get("stream") or ""),
        "chunks": int(state.get("chunks") or 0),
        "candidates_done": int(state.get("candidates_done") or 0),
    }


def _resolve_state(value: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise TypeError("expected an extraction state or a plan mapping")
    state = value.get("extraction") if isinstance(value.get("extraction"), Mapping) else value
    if not isinstance(state, dict):
        raise TypeError("extraction state must be a mutable dict")
    required = ("strategy", "charset", "epoch", "prefix", "position", "offset")
    if any(key not in state for key in required):
        raise ValueError("not an oracle_auto extraction state; build one with "
                         "plan_experiment() or build_extraction_state()")
    return state


def build_extraction_state(
    *,
    session_id: Any,
    target: Any,
    target_epoch: Any = "",
    strategy: str = "fixed-prefix",
    prefix: str = "",
    charset: str | None = None,
    target_file: str = "/flag",
    probe_template: str = "",
    max_length: int = DEFAULT_MAX_LENGTH,
    expected_length: int = 0,
    stop_suffix: str = "",
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    max_total_candidates: int = DEFAULT_MAX_TOTAL_CANDIDATES,
) -> dict[str, Any]:
    """Create an epoch-bound, chunked extraction state.

    ``prefix`` is the already-known plaintext prefix (empty when unknown).
    ``strategy``:

    * ``fixed-prefix`` - test ``prefix + candidate`` with a fixed-string oracle;
    * ``hex-fixed``    - test ``hex(prefix + candidate)``;
    * ``base64-fixed`` - test ``base64(prefix + candidate)``; requires
      ``(len(prefix_bytes) + 1) % 3 == 0`` and switches to ``base64-stream``
      after the aligned group is resolved;
    * ``base64-stream`` - extract the base64 character stream position by
      position, decoding complete 4-char groups as progress;
    * ``cut-char``     - extract plaintext character at ``position`` (1-based);
    * ``base64``       - auto-select ``base64-fixed`` when aligned, otherwise
      ``base64-stream``.

    ``expected_length`` / ``stop_suffix`` allow an early, exact completion;
    ``max_length`` and ``max_total_candidates`` are hard safety bounds.  The
    returned state is JSON-serialisable and mutated in place by
    :func:`apply_extraction_chunk`.
    """
    session = str(session_id or "").strip()
    tgt = str(target or "").strip()
    if not session or not tgt:
        raise ValueError("session_id and target are required for extraction epoch binding")
    epoch = make_epoch(session, tgt, target_epoch)

    raw_strategy = str(strategy or "fixed-prefix").strip().lower()
    if raw_strategy not in _STRATEGY_ALIASES:
        raise ValueError(f"unknown extraction strategy {strategy!r}; expected one of: "
                         f"{', '.join(STRATEGIES)} (or 'base64')")
    strategy = _STRATEGY_ALIASES[raw_strategy]

    known_prefix = str(prefix or "")
    for bad in ("\n", "\r", "\x00"):
        if bad in known_prefix:
            raise ValueError("prefix must not contain newline / carriage-return / NUL characters")
    stop_suffix = str(stop_suffix or "")
    for bad in ("\n", "\r", "\x00"):
        if bad in stop_suffix:
            raise ValueError("stop_suffix must not contain newline / carriage-return / NUL characters")

    prefix_bytes = known_prefix.encode("utf-8")
    aligned = (len(prefix_bytes) + 1) % 3 == 0
    if strategy == "base64":
        strategy = "base64-fixed" if aligned else "base64-stream"
    if strategy == "base64-fixed" and not aligned:
        raise ValueError("strategy 'base64-fixed' requires (len(prefix_bytes) + 1) % 3 == 0; "
                         "use strategy='base64-stream' or 'base64' for automatic selection")

    charset_value = _normalize_charset(strategy, charset)
    target_file = str(target_file or "/flag")
    probe_template = str(probe_template or "")

    max_len = _clamp_int(max_length, DEFAULT_MAX_LENGTH, 1, MAX_MAX_LENGTH)
    expected = _clamp_int(expected_length, 0, 0, MAX_MAX_LENGTH)
    if expected and expected < len(known_prefix):
        raise ValueError("expected_length must be >= len(prefix) (the prefix is already known)")
    if expected > max_len:
        max_len = expected
    chunk = _clamp_int(chunk_size, DEFAULT_CHUNK_SIZE, 1, MAX_CHUNK_SIZE)
    budget = _clamp_int(max_total_candidates, DEFAULT_MAX_TOTAL_CANDIDATES, 1, MAX_TOTAL_CANDIDATE_CAP)

    if strategy == "base64-stream":
        align_len = (len(prefix_bytes) // 3) * 3
        stream = base64.b64encode(prefix_bytes[:align_len]).decode("ascii")
        position = len(stream) + 1
    elif strategy == "base64-fixed":
        stream = ""
        position = len(known_prefix) + 1
    else:
        stream = ""
        position = len(known_prefix) + 1

    state: dict[str, Any] = {
        "version": ORACLE_AUTO_VERSION,
        "kind": "oracle_auto.extraction",
        "epoch": epoch,
        "session_id": session,
        "target": tgt,
        "target_epoch": str(target_epoch or "").strip(),
        "strategy": strategy,
        "known_prefix": known_prefix,
        "prefix": known_prefix,
        "charset": charset_value,
        "target_file": target_file,
        "probe_template": probe_template,
        "chunk_size": chunk,
        "max_length": max_len,
        "expected_length": expected,
        "stop_suffix": stop_suffix,
        "max_total_candidates": budget,
        "position": position,
        "offset": 0,
        "stream": stream,
        "chunks": 0,
        "candidates_done": 0,
        "status": "ready",
        "result": "",
        "stop_reason": "",
        "created_at": time.time(),
        "updated_at": time.time(),
    }

    if known_prefix:
        # The supplied prefix is exact plaintext, so early-completion checks can
        # be applied directly (even for base64-stream, where the encoded stream
        # may not yet cover every known byte).
        if expected and len(known_prefix) >= expected:
            state["status"] = "complete"
            state["result"] = known_prefix[:expected]
            state["stop_reason"] = f"expected_length {expected} reached"
        elif stop_suffix and known_prefix.endswith(stop_suffix):
            state["status"] = "complete"
            state["result"] = known_prefix
            state["stop_reason"] = f"stop_suffix {stop_suffix!r} reached"
        elif max_len and len(known_prefix) >= max_len:
            state["status"] = "max_length"
            state["stop_reason"] = (f"max_length {max_len} reached; raise max_length above "
                                    f"known_length ({len(known_prefix)}) to continue")

    return state


def next_extraction_chunk(
    state_or_plan: Mapping[str, Any],
    *,
    epoch: str | None = None,
    limit: int | None = None,
) -> dict[str, Any]:
    """Generate the next *bounded* extraction chunk without mutating state.

    Parameters
    ----------
    state_or_plan:
        The state returned in ``plan["extraction"]`` or any extraction state.
    epoch:
        The current session/target epoch.  When supplied it must equal the
        state epoch, otherwise an ``epoch_mismatch`` result with no candidates
        is returned (nothing is sent and state is untouched).
    limit:
        Optional cap on the chunk size (``1..chunk_size``).

    Returns a chunk with at most ``chunk_size`` (and at most 64) candidate
    probes.  Each candidate carries ``candidate``, ``match``, ``position`` and
    a rendered ``probe`` (a safe shell command by default, or the plan's
    ``probe_template`` with ``{match}`` / ``{candidate}`` / ``{position}`` /
    ``{prefix}`` / ``{target}`` substituted).  Pass the same chunk to
    :func:`apply_extraction_chunk` with the observed hits.

    ``ok`` is True only when a candidate chunk is returned.  A terminal state
    (including a successful ``complete``) returns ``ok=False`` with
    ``done=True`` and ``code`` set to the state status; for ``complete`` read
    ``state["result"]``.  ``max_length`` / ``budget_exhausted`` return
    ``ok=False, resumable=True`` until the caller raises the corresponding
    bound in the state.
    """
    state = _resolve_state(state_or_plan)
    supplied = None if epoch is None else str(epoch)
    state_epoch = str(state.get("epoch") or "")
    if state_epoch == "" or (supplied is not None and supplied != state_epoch):
        return {
            "ok": False,
            "kind": "oracle_auto.chunk",
            "code": "epoch_mismatch",
            "status": "rejected",
            "done": False,
            "resumable": False,
            "candidates": [],
            "size": 0,
            "epoch": state_epoch,
            "supplied_epoch": supplied,
            "reason": ("epoch mismatch: extraction state belongs to another session/target epoch; "
                       f"supplied {supplied!r} != state {state_epoch!r}"),
            "progress": _progress(state),
        }

    status = str(state.get("status") or "ready")
    base = {
        "kind": "oracle_auto.chunk",
        "epoch": state_epoch,
        "session_id": str(state.get("session_id") or ""),
        "target": str(state.get("target") or ""),
        "target_epoch": str(state.get("target_epoch") or ""),
        "strategy": str(state.get("strategy") or ""),
        "chunk_index": int(state.get("chunks") or 0) + 1,
        "progress": _progress(state),
    }

    if status in TERMINAL_STATUSES:
        # `ok` means "a candidate chunk is available"; finished states (even a
        # successful `complete`) return ok=False + done=True so naive
        # `while chunk["ok"]` loops terminate.  Read state["result"] / `code`.
        return {**base, "ok": False, "code": status, "status": status, "done": True,
                "resumable": False, "candidates": [], "size": 0,
                "reason": str(state.get("stop_reason") or f"extraction already {status}")}

    max_total = int(state.get("max_total_candidates") or 0)
    candidates_done = int(state.get("candidates_done") or 0)
    remaining = max_total - candidates_done
    if remaining <= 0:
        return {**base, "ok": False, "code": "budget_exhausted", "status": "budget_exhausted",
                "done": False, "resumable": True, "candidates": [], "size": 0,
                "reason": (f"max_total_candidates {max_total} reached; raise max_total_candidates "
                           "to continue")}

    max_len = int(state.get("max_length") or 0)
    prefix = str(state.get("prefix") or "")
    if max_len and len(prefix) >= max_len:
        return {**base, "ok": False, "code": "max_length", "status": "max_length",
                "done": False, "resumable": True, "candidates": [], "size": 0,
                "reason": (f"max_length {max_len} reached; raise max_length above "
                           f"known_length ({len(prefix)}) to continue")}

    charset = str(state.get("charset") or "")
    offset = int(state.get("offset") or 0)
    configured = _clamp_int(state.get("chunk_size"), DEFAULT_CHUNK_SIZE, 1, MAX_CHUNK_SIZE)
    size = configured
    if limit is not None:
        size = min(size, _clamp_int(limit, configured, 1, MAX_CHUNK_SIZE))
    size = min(size, remaining, max(0, len(charset) - offset))
    if size <= 0:
        return {**base, "ok": False, "code": "no_candidates", "status": "exhausted",
                "done": True, "resumable": False, "candidates": [],
                "size": 0, "reason": "charset exhausted at the current position"}

    strategy = str(state.get("strategy") or "")
    position = int(state.get("position") or 1)
    probe_template = str(state.get("probe_template") or "")
    target_file = str(state.get("target_file") or "/flag")
    candidates: list[dict[str, Any]] = []
    for index, candidate in enumerate(charset[offset:offset + size], start=1):
        if strategy == "fixed-prefix":
            match = prefix + candidate
        elif strategy == "hex-fixed":
            match = (prefix + candidate).encode("utf-8").hex()
        elif strategy == "base64-fixed":
            match = base64.b64encode((prefix + candidate).encode("utf-8")).decode("ascii").rstrip("=")
        else:                               # base64-stream / cut-char
            match = candidate
        if probe_template:
            probe = _render_probe_template(probe_template, {
                "match": match, "candidate": candidate, "position": str(position),
                "prefix": prefix, "target": target_file, "strategy": strategy,
            })
        else:
            probe = _default_probe(strategy, match=match, candidate=candidate,
                                   position=position, target_file=target_file)
        candidates.append({
            "index": index,
            "candidate": candidate,
            "match": match,
            "position": position,
            "probe": probe,
            "strategy": strategy,
            "epoch": state_epoch,
        })

    effective_status = status
    if status in RESUMABLE_STATUSES:
        effective_status = "active"
    if effective_status == "complete":       # defensive; completed states returned above
        effective_status = "ready"
    return {
        **base,
        "ok": True,
        "code": "chunk",
        "status": effective_status,
        "done": False,
        "resumable": False,
        "size": len(candidates),
        "candidates": candidates,
        "cursor": _cursor(state),
        "progress": _progress(state),
        "next": "apply_extraction_chunk",
    }


def _normalize_hits(hits: Any, candidates: Sequence[str]) -> list[str] | None:
    """Map ``hits`` to candidate characters; ``None`` when unmappable."""
    if hits is None:
        return []
    out: list[str] = []
    if isinstance(hits, Mapping):
        items: list[Any] = [key for key, value in hits.items() if value]
    elif isinstance(hits, str):
        items = [hits] if hits else []
    elif isinstance(hits, (bytes, bytearray)):
        items = [bytes(hits).decode("utf-8", "ignore")]
    else:
        try:
            seq = list(hits)
        except TypeError:
            return None
        if seq and all(isinstance(item, bool) for item in seq):
            if len(seq) != len(candidates):
                return None
            return [candidate for candidate, hit in zip(candidates, seq) if hit]
        if seq and all(isinstance(item, int) and not isinstance(item, bool) for item in seq):
            items = []
            for index in seq:
                if not (0 <= index < len(candidates)):
                    return None
                items.append(candidates[index])
        else:
            items = seq
    for item in items:
        if isinstance(item, bool) or item is None:
            return None
        if isinstance(item, int):
            if not (0 <= item < len(candidates)):
                return None
            candidate = candidates[item]
        else:
            candidate = str(item)
            if candidate not in candidates:
                return None
        if candidate not in out:
            out.append(candidate)
    return out


def apply_extraction_chunk(
    state_or_plan: Mapping[str, Any],
    chunk: Mapping[str, Any],
    hits: Any = None,
    *,
    epoch: str | None = None,
) -> dict[str, Any]:
    """Commit observed hits for ``chunk`` and advance extraction progress.

    ``hits`` accepts: a candidate character / iterable of candidate characters,
    a mapping ``{candidate: bool}``, a list of bools aligned with the chunk, or
    0-based candidate indices.  Exactly one hit advances the prefix/position;
    no hit moves the charset offset; two or more hits mark the state
    ``ambiguous``.  A stale chunk (cursor or epoch changed) or a hit outside
    the chunk is rejected without mutating state.
    """
    state = _resolve_state(state_or_plan)
    if not isinstance(chunk, Mapping):
        raise TypeError("chunk must be the mapping returned by next_extraction_chunk()")
    state_epoch = str(state.get("epoch") or "")
    supplied = None if epoch is None else str(epoch)
    chunk_epoch = str(chunk.get("epoch") or "")

    def _reject(code: str, reason: str) -> dict[str, Any]:
        return {
            "ok": False,
            "kind": "oracle_auto.apply",
            "code": code,
            "status": str(state.get("status") or ""),
            "done": str(state.get("status") or "") in TERMINAL_STATUSES,
            "epoch": state_epoch,
            "strategy": str(state.get("strategy") or ""),
            "hits": [],
            "hit": "",
            "progress": _progress(state),
            "result": str(state.get("result") or ""),
            "reason": reason,
        }

    if supplied is not None and supplied != state_epoch:
        return _reject("epoch_mismatch", f"epoch mismatch: supplied {supplied!r} != state {state_epoch!r}")
    if chunk_epoch and chunk_epoch != state_epoch:
        return _reject("epoch_mismatch", "chunk belongs to another session/target epoch")

    chunk_candidates = chunk.get("candidates")
    if not isinstance(chunk_candidates, list) or not chunk_candidates:
        return _reject("invalid_chunk", "chunk has no candidates")
    try:
        candidate_chars = [str(item.get("candidate") if isinstance(item, Mapping) else "")
                            for item in chunk_candidates]
    except Exception:                                            # noqa: BLE001
        return _reject("invalid_chunk", "chunk candidates are malformed")
    if any(not char for char in candidate_chars) or len(set(candidate_chars)) != len(candidate_chars):
        return _reject("invalid_chunk", "chunk candidates are malformed or duplicated")

    if str(state.get("status") or "") in TERMINAL_STATUSES:
        return _reject("stale_chunk", f"extraction is already {state.get('status')}")
    if int(chunk.get("chunk_index") or 0) != int(state.get("chunks") or 0) + 1:
        return _reject("stale_chunk", "chunk_index does not match the current extraction cursor")
    chunk_cursor = chunk.get("cursor")
    if isinstance(chunk_cursor, Mapping) and dict(chunk_cursor) != _cursor(state):
        return _reject("stale_chunk", "chunk cursor does not match the current extraction state")

    parsed_hits = _normalize_hits(hits, candidate_chars)
    if parsed_hits is None:
        return _reject("invalid_hits", "hits cannot be mapped to candidates in this chunk")

    state["chunks"] = int(state.get("chunks") or 0) + 1
    state["candidates_done"] = int(state.get("candidates_done") or 0) + len(candidate_chars)
    state["updated_at"] = time.time()

    if len(parsed_hits) > 1:
        state["status"] = "ambiguous"
        state["stop_reason"] = (f"multiple candidates hit at position {state.get('position')}: "
                                + ", ".join(repr(c) for c in parsed_hits))
    elif len(parsed_hits) == 1:
        _advance_hit(state, parsed_hits[0])
    else:
        _advance_no_hit(state, len(candidate_chars))

    if (state["status"] == "active"
            and state["candidates_done"] >= int(state.get("max_total_candidates") or 0)):
        state["status"] = "budget_exhausted"
        state["stop_reason"] = (f"max_total_candidates {state.get('max_total_candidates')} reached; "
                                "raise max_total_candidates to continue")

    status = str(state["status"])
    done = status in TERMINAL_STATUSES
    code = "advanced"
    if status == "complete":
        code = "complete"
    elif status in ("exhausted", "ambiguous", "inconsistent"):
        code = status
    elif status in ("max_length", "budget_exhausted"):
        code = status
    return {
        "ok": True,
        "kind": "oracle_auto.apply",
        "code": code,
        "status": status,
        "done": done,
        "epoch": state_epoch,
        "strategy": str(state.get("strategy") or ""),
        "hits": parsed_hits,
        "hit": parsed_hits[0] if parsed_hits else "",
        "progress": _progress(state),
        "result": str(state.get("result") or ""),
        "reason": str(state.get("stop_reason") or ""),
    }


# --------------------------------------------------------------------------- #
# plan_experiment
# --------------------------------------------------------------------------- #
_EXTRACTION_KEYS = frozenset({
    "strategy", "prefix", "charset", "chars", "target_file", "target", "probe_template",
    "max_length", "expected_length", "stop_suffix", "chunk_size", "max_total_candidates",
})


def plan_experiment(
    *,
    session_id: Any,
    target: Any,
    target_epoch: Any = "",
    predicate: str = "",
    template: str = "{payload}",
    positive: str = "",
    negative: str = "",
    modes: Sequence[str] | None = None,
    mode_params: Mapping[str, Mapping[str, Any]] | None = None,
    condition_pair: Sequence[str] | None = None,
    repeats: int = DEFAULT_REPEATS,
    max_repeats: int = MAX_REPEATS,
    charset: str | None = None,
    extraction: Mapping[str, Any] | None = None,
    metadata: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Plan a complete oracle experiment (controls + fallback order + extraction).

    The plan is bound to ``epoch = make_epoch(session_id, target, target_epoch)``
    and carries:

    * ``modes`` / ``mode_order`` - designed positive/negative controls for
      each usable fallback oracle mode, with its observation rule and repeat
      count;
    * ``extraction`` - the initial chunked extraction state (strategy, prefix,
      charset, bounds, epoch);
    * ``skipped_modes`` - modes that had no complete control payload pair.

    ``extraction`` accepts keys ``strategy``, ``prefix``, ``charset`` (or
    ``chars``), ``target_file`` (or ``target``), ``probe_template``,
    ``max_length``, ``expected_length``, ``stop_suffix``, ``chunk_size`` and
    ``max_total_candidates``.
    """
    session = str(session_id or "").strip()
    tgt = str(target or "").strip()
    if not session:
        raise ValueError("session_id is required to plan an oracle experiment")
    if not tgt:
        raise ValueError("target is required to plan an oracle experiment")
    epoch = make_epoch(session, tgt, target_epoch)

    controls = design_controls(
        predicate=predicate, template=template, positive=positive, negative=negative,
        modes=modes, mode_params=mode_params, condition_pair=condition_pair,
        repeats=repeats, max_repeats=max_repeats,
    )

    ext_cfg = dict(extraction or {})
    unknown = set(ext_cfg) - _EXTRACTION_KEYS
    if unknown:
        raise ValueError(f"unknown extraction config key(s): {', '.join(sorted(unknown))}; "
                         f"accepted: {', '.join(sorted(_EXTRACTION_KEYS))}")
    if "chars" in ext_cfg and "charset" not in ext_cfg:
        ext_cfg["charset"] = ext_cfg.pop("chars")
    else:
        ext_cfg.pop("chars", None)
    if "target" in ext_cfg and "target_file" not in ext_cfg:
        ext_cfg["target_file"] = ext_cfg.pop("target")
    else:
        ext_cfg.pop("target", None)
    if charset is not None and "charset" not in ext_cfg:
        ext_cfg["charset"] = charset

    state = build_extraction_state(session_id=session, target=tgt, target_epoch=target_epoch,
                                   **ext_cfg)

    plan: dict[str, Any] = {
        "version": ORACLE_AUTO_VERSION,
        "kind": "oracle_auto.plan",
        "session_id": session,
        "target": tgt,
        "target_epoch": str(target_epoch or "").strip(),
        "epoch": epoch,
        "predicate": str(predicate or ""),
        "template": controls["template"],
        "repeats": controls["repeats"],
        "min_repeats": controls["min_repeats"],
        "max_repeats": controls["max_repeats"],
        "mode_order": controls["mode_order"],
        "modes": controls["modes"],
        "skipped_modes": controls["skipped_modes"],
        "extraction": state,
        "metadata": dict(metadata or {}),
        "created_at": time.time(),
        "notes": [
            "Run every control payload `repeats` times; all positives must hit and all negatives "
            "must miss, otherwise the mode is unstable and the next fallback mode should be tried.",
            "Validation/extraction is bound to plan['epoch'] (session + target + target_epoch); "
            "stale epochs are rejected without probing or mutating state.",
            "Only a stable, epoch-matching verdict may be passed to record_gate_control(ctx, plan, "
            "verdict) to release oracle_gate for batch extraction.",
        ],
    }
    return plan


# --------------------------------------------------------------------------- #
# stability evaluation
# --------------------------------------------------------------------------- #
def _assess_mode(mode: str, rule: Mapping[str, Any], pos_raw: Sequence[Any],
                 neg_raw: Sequence[Any], *, repeats: int) -> dict[str, Any]:
    rule = dict(rule or {})
    invalid: list[str] = []
    for index, obs in enumerate(pos_raw):
        why = _observation_invalid(mode, obs)
        if why:
            invalid.append(f"positive[{index}]: {why}")
    for index, obs in enumerate(neg_raw):
        why = _observation_invalid(mode, obs)
        if why:
            invalid.append(f"negative[{index}]: {why}")

    pos_hits: list[bool] = []
    neg_hits: list[bool] = []
    pos_vals: list[Any] = []
    neg_vals: list[Any] = []
    threshold: Any = None
    gap: float | None = None
    min_gap: float | None = None
    derived = False
    consistent = True
    effective: dict[str, Any] = {}

    if mode == "time":
        pos_vals = [_as_time(obs) for obs in pos_raw]
        neg_vals = [_as_time(obs) for obs in neg_raw]
        for index, value in enumerate(pos_vals):
            if value is None:
                invalid.append(f"positive[{index}]: unreadable elapsed time observation")
        for index, value in enumerate(neg_vals):
            if value is None:
                invalid.append(f"negative[{index}]: unreadable elapsed time observation")
        direction = str(rule.get("direction") or "higher").strip().lower()
        min_gap = float(_num(rule.get("min_gap_s"), 0.2))
        explicit = rule.get("threshold_s")
        ok_vals = (bool(pos_vals) and bool(neg_vals)
                   and all(v is not None for v in pos_vals) and all(v is not None for v in neg_vals))
        if explicit is None and ok_vals:
            derived = True
            if direction == "higher":
                gap = float(min(pos_vals) - max(neg_vals))
                threshold = (min(pos_vals) + max(neg_vals)) / 2.0
            else:
                gap = float(min(neg_vals) - max(pos_vals))
                threshold = (max(pos_vals) + min(neg_vals)) / 2.0
        elif explicit is not None:
            threshold = float(_num(explicit, 0.0))
            if ok_vals:
                if direction == "higher":
                    gap = float(min(pos_vals) - max(neg_vals))
                else:
                    gap = float(min(neg_vals) - max(pos_vals))
        if threshold is not None and ok_vals:
            if direction == "higher":
                pos_hits = [v is not None and v >= threshold for v in pos_vals]
                neg_hits = [v is not None and v >= threshold for v in neg_vals]
            else:
                pos_hits = [v is not None and v <= threshold for v in pos_vals]
                neg_hits = [v is not None and v <= threshold for v in neg_vals]
        else:
            pos_hits = [False] * len(pos_vals)
            neg_hits = [False] * len(neg_vals)
        effective = {
            "direction": direction,
            "threshold_s": None if threshold is None else round(float(threshold), 4),
            "threshold_derived": derived,
            "min_gap_s": min_gap,
        }

    elif mode == "status":
        pos_vals = [_as_status(obs) for obs in pos_raw]
        neg_vals = [_as_status(obs) for obs in neg_raw]
        for index, value in enumerate(pos_vals):
            if value is None:
                invalid.append(f"positive[{index}]: unreadable status observation")
        for index, value in enumerate(neg_vals):
            if value is None:
                invalid.append(f"negative[{index}]: unreadable status observation")
        hit_statuses = rule.get("hit_statuses")
        if hit_statuses:
            allowed = {int(x) for x in hit_statuses}
            pos_hits = [v is not None and v in allowed for v in pos_vals]
            neg_hits = [v is not None and v in allowed for v in neg_vals]
            threshold = sorted(allowed)
            effective = {"hit_statuses": sorted(allowed), "auto_diff": False}
        else:
            derived = True
            present = [v for v in pos_vals if v is not None]
            pos_set = set(present)
            consistent = len(pos_set) == 1 if present else False
            ref = present[0] if present else None
            pos_hits = [v is not None and v == ref for v in pos_vals]
            neg_hits = [v is not None and v in pos_set for v in neg_vals]
            threshold = ref
            effective = {"hit_statuses": sorted(pos_set), "auto_diff": True}

    elif mode == "length":
        pos_vals = [_as_length(obs) for obs in pos_raw]
        neg_vals = [_as_length(obs) for obs in neg_raw]
        for index, value in enumerate(pos_vals):
            if value is None:
                invalid.append(f"positive[{index}]: unreadable length observation")
        for index, value in enumerate(neg_vals):
            if value is None:
                invalid.append(f"negative[{index}]: unreadable length observation")
        direction = str(rule.get("direction") or "higher").strip().lower()
        if direction not in ("higher", "lower", "different"):
            direction = "higher"
        threshold = rule.get("threshold")
        baseline = rule.get("baseline_length")
        delta = rule.get("min_delta")
        min_gap = float(max(1, int(_num(rule.get("min_gap_chars"), 4))))
        ok_vals = (bool(pos_vals) and bool(neg_vals)
                   and all(v is not None for v in pos_vals) and all(v is not None for v in neg_vals))
        if direction == "different":
            base = baseline if baseline is not None else threshold
            if base is None and ok_vals:
                base = int(statistics.median(neg_vals))
                derived = True
            step = int(delta) if delta is not None else int(min_gap)
            effective = {
                "direction": "different",
                "baseline_length": base,
                "min_delta": step,
                "min_gap_chars": int(min_gap),
                "baseline_derived": bool(base is not None and baseline is None
                                         and threshold is None),
            }
            if base is not None:
                threshold = int(base)
                pos_hits = [v is not None and abs(v - base) >= step for v in pos_vals]
                neg_hits = [v is not None and abs(v - base) >= step for v in neg_vals]
                if ok_vals:
                    gap = float(min(abs(v - base) for v in pos_vals)
                                - max(abs(v - base) for v in neg_vals))
            else:
                threshold = None
                pos_hits = [False] * len(pos_vals)
                neg_hits = [False] * len(neg_vals)
        else:
            if threshold is None and baseline is not None and delta is not None:
                threshold = (int(baseline) + int(delta) if direction == "higher"
                             else int(baseline) - int(delta))
                derived = True
            if threshold is None:
                derived = True
                if ok_vals:
                    if direction == "higher":
                        gap = float(min(pos_vals) - max(neg_vals))
                        threshold = int(round((min(pos_vals) + max(neg_vals)) / 2.0))
                    else:
                        gap = float(min(neg_vals) - max(pos_vals))
                        threshold = int(round((max(pos_vals) + min(neg_vals)) / 2.0))
                else:
                    threshold = None
            else:
                threshold = int(threshold)
                if ok_vals:
                    if direction == "higher":
                        gap = float(min(pos_vals) - max(neg_vals))
                    else:
                        gap = float(min(neg_vals) - max(pos_vals))
            if threshold is not None:
                if direction == "higher":
                    pos_hits = [v is not None and v >= threshold for v in pos_vals]
                    neg_hits = [v is not None and v >= threshold for v in neg_vals]
                else:
                    pos_hits = [v is not None and v <= threshold for v in pos_vals]
                    neg_hits = [v is not None and v <= threshold for v in neg_vals]
            else:
                pos_hits = [False] * len(pos_vals)
                neg_hits = [False] * len(neg_vals)
            effective = {
                "direction": direction,
                "threshold": threshold,
                "threshold_derived": derived,
                "min_gap_chars": int(min_gap),
            }
            if baseline is not None:
                effective["baseline_length"] = int(baseline)
            if delta is not None:
                effective["min_delta"] = int(delta)

    elif mode == "callback":
        pos_vals = [_as_callback_count(obs) for obs in pos_raw]
        neg_vals = [_as_callback_count(obs) for obs in neg_raw]
        min_hits = max(1, int(_num(rule.get("min_hits"), 1)))
        pos_hits = [count >= min_hits for count in pos_vals]
        neg_hits = [count >= min_hits for count in neg_vals]
        threshold = min_hits
        effective = {"min_hits": min_hits}
        if rule.get("window_s") is not None:
            effective["window_s"] = float(_num(rule.get("window_s"), 0.0))

    elif mode == "file":
        marker = str(rule.get("marker") or "")
        pos_hits = [_file_hit(obs, marker) for obs in pos_raw]
        neg_hits = [_file_hit(obs, marker) for obs in neg_raw]
        pos_vals = list(pos_hits)
        neg_vals = list(neg_hits)
        threshold = marker or None
        effective = {"marker": marker}
        if rule.get("path") is not None:
            effective["path"] = str(rule.get("path"))

    else:                                                    # pragma: no cover - mode is validated earlier
        raise ValueError(f"unknown oracle mode: {mode!r}")

    n_pos, n_neg = len(pos_raw), len(neg_raw)
    pos_ok = sum(1 for hit in pos_hits if hit)
    neg_ok = sum(1 for hit in neg_hits if hit)
    problems: list[str] = []
    if invalid:
        problems.append("invalid control observation(s): " + "; ".join(invalid[:2]))
    if n_pos < repeats or n_neg < repeats:
        problems.append(f"need at least {repeats} positive and {repeats} negative observations "
                        f"(got {n_pos}/{n_neg})")
    if not consistent:
        problems.append("positive control outputs varied between repeats (oracle not deterministic)")
    if pos_ok != n_pos:
        problems.append(f"positive controls hit {pos_ok}/{n_pos}")
    if neg_ok != 0:
        problems.append(f"negative controls hit {neg_ok}/{n_neg}")
    if gap is not None and min_gap is not None and gap < min_gap:
        problems.append(f"control separation {gap:g} < required {min_gap:g}")

    stable = not problems
    if stable:
        code = "ok"
        reason = (f"positive hits and negative misses consistent across "
                  f"{max(n_pos, n_neg)} control repeats")
    else:
        if invalid:
            code = "invalid_observation"
        elif n_pos < repeats or n_neg < repeats:
            code = "insufficient_repeats"
        elif not consistent:
            code = "inconsistent_output"
        elif neg_ok:
            code = "negative_hit"
        elif pos_ok != n_pos:
            code = "positive_miss"
        elif gap is not None and min_gap is not None and gap < min_gap:
            code = "insufficient_separation"
        else:                                                    # pragma: no cover - defensive
            code = "unstable"
        reason = "; ".join(problems)

    return {
        "stable": stable,
        "code": code,
        "reason": reason,
        "positive_values": pos_vals,
        "negative_values": neg_vals,
        "positive_hits": list(pos_hits),
        "negative_hits": list(neg_hits),
        "positive_ok": pos_ok,
        "negative_ok": n_neg - neg_ok,
        "threshold": threshold,
        "gap": None if gap is None else round(float(gap), 4),
        "min_gap": min_gap,
        "derived_threshold": derived,
        "consistent": consistent,
        "effective_rule": effective,
        "invalid_observations": invalid,
    }


def validate_experiment(
    plan: Mapping[str, Any],
    mode: str,
    positives: Sequence[Any],
    negatives: Sequence[Any],
    *,
    epoch: str | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Evaluate repeated positive/negative observations and return a verdict.

    ``positives`` / ``negatives`` are the raw observations returned for the
    control payloads (seconds, status codes, lengths, callback counts/lists,
    file contents or ``{...}`` mappings - see the module docstring).  The
    verdict is ``stable`` only when:

    * the epoch matches the plan (when ``epoch`` is supplied) and the plan's
      own epoch is intact;
    * at least the planned number of repeats was observed on both sides;
    * no observation was denied / errored / unreadable;
    * every positive hits, every negative misses, and outputs are
      deterministic (auto-diffed status);
    * numeric modes are separated by the required margin.

    Unstable verdicts carry ``next_mode`` (the next fallback in the plan) and
    ``code`` for machine handling.  An epoch mismatch returns
    ``classification='rejected'`` with ``next_mode=None`` and is never
    recordable in the gate.

    Callers should pass the *current* ``epoch`` (``make_epoch(session_id,
    target, target_epoch)``) so that a plan created under an old target epoch
    is rejected; omitting it only verifies the plan's internal binding.
    """
    if not isinstance(plan, Mapping) or plan.get("kind") != "oracle_auto.plan":
        raise ValueError("plan must be the mapping returned by plan_experiment()")
    mode_key = _normalize_mode(mode)
    modes = plan.get("modes") or {}
    if mode_key not in modes:
        raise ValueError(f"mode {mode_key!r} is not part of this plan; available: "
                         f"{', '.join(str(m) for m in modes)}")
    spec = modes[mode_key]
    if isinstance(positives, (str, bytes, bytearray, Mapping)) or isinstance(
            negatives, (str, bytes, bytearray, Mapping)):
        raise TypeError("positives/negatives must be sequences of observations, e.g. [2.1, 2.0, 2.2]")
    pos_list = list(positives)
    neg_list = list(negatives)

    plan_epoch = str(plan.get("epoch") or "")
    plan_epoch_ok = verify_epoch(plan_epoch, plan.get("session_id", ""), plan.get("target", ""),
                                 plan.get("target_epoch", ""))
    supplied = None if epoch is None else str(epoch)
    epoch_ok = bool(plan_epoch_ok and (supplied is None or supplied == plan_epoch))
    expected = max(1, int(spec.get("repeats") or plan.get("repeats") or DEFAULT_REPEATS))
    ts = time.time() if now is None else float(now)

    order = [str(m) for m in (plan.get("mode_order") or [])]
    idx = order.index(mode_key) if mode_key in order else -1
    fallbacks = order[idx + 1:] if idx >= 0 else []

    base: dict[str, Any] = {
        "version": ORACLE_AUTO_VERSION,
        "kind": "oracle_auto.verdict",
        "mode": mode_key,
        "predicate": str(plan.get("predicate") or ""),
        "epoch": plan_epoch,
        "epoch_ok": epoch_ok,
        "supplied_epoch": supplied,
        "session_id": str(plan.get("session_id") or ""),
        "target": str(plan.get("target") or ""),
        "target_epoch": str(plan.get("target_epoch") or ""),
        "repeats": expected,
        "at": ts,
    }

    if not epoch_ok:
        return {
            **base,
            "stable": False,
            "classification": "rejected",
            "code": "epoch_mismatch",
            "reason": ("epoch mismatch: plan epoch does not match the supplied/current "
                       "session+target epoch; re-plan the experiment"),
            "positive_ok": 0,
            "positive_total": len(pos_list),
            "negative_ok": 0,
            "negative_total": len(neg_list),
            "positive_hits": [],
            "negative_hits": [],
            "measurements": {"positive": [], "negative": []},
            "threshold": None,
            "gap": None,
            "min_gap": None,
            "derived_threshold": False,
            "effective_rule": {},
            "invalid_observations": [],
            "next_mode": None,
            "fallback_modes": [],
            "gate_eligible": False,
        }

    assess = _assess_mode(mode_key, dict(spec.get("rule") or {}), pos_list, neg_list,
                          repeats=expected)
    stable = bool(assess["stable"])
    # Missing repeats are a procedural problem (rerun the same mode), not
    # evidence that this oracle mode is unusable: do not suggest a fallback.
    next_mode = (fallbacks[0] if (not stable and fallbacks
                                  and assess["code"] != "insufficient_repeats") else None)
    return {
        **base,
        "stable": stable,
        "classification": "stable" if stable else "unstable",
        "code": assess["code"],
        "reason": assess["reason"],
        "positive_ok": int(assess["positive_ok"]),
        "positive_total": len(pos_list),
        "negative_ok": int(assess["negative_ok"]),
        "negative_total": len(neg_list),
        "positive_hits": assess["positive_hits"],
        "negative_hits": assess["negative_hits"],
        "measurements": {"positive": assess["positive_values"],
                          "negative": assess["negative_values"]},
        "threshold": assess["threshold"],
        "gap": assess["gap"],
        "min_gap": assess["min_gap"],
        "derived_threshold": bool(assess["derived_threshold"]),
        "effective_rule": assess["effective_rule"],
        "invalid_observations": assess["invalid_observations"],
        "next_mode": next_mode,
        "fallback_modes": fallbacks,
        "gate_eligible": stable,
    }


# --------------------------------------------------------------------------- #
# automated probe execution / fallback
# --------------------------------------------------------------------------- #
def _probe_arity(probe: Callable[..., Any]) -> int:
    """How many positional arguments the injected probe accepts (1..3)."""
    try:
        signature = inspect.signature(probe)
    except (TypeError, ValueError):
        return 3
    count = 0
    for param in signature.parameters.values():
        if param.kind is inspect.Parameter.VAR_POSITIONAL:
            return 3
        if param.kind in (inspect.Parameter.POSITIONAL_ONLY,
                          inspect.Parameter.POSITIONAL_OR_KEYWORD):
            count += 1
    return count


async def _invoke_probe(probe: Callable[..., Any], text: str, positive: bool,
                        mode: str) -> Any:
    arity = _probe_arity(probe)
    if arity <= 1:
        result = probe(text)
    elif arity == 2:
        result = probe(text, positive)
    else:
        result = probe(text, positive, mode)
    if inspect.isawaitable(result):
        result = await result
    return result


async def validate_experiment_with_probe(
    plan: Mapping[str, Any],
    mode: str,
    probe: Callable[..., Any],
    *,
    epoch: str | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Run one mode's controls through ``probe`` and validate the observations.

    ``probe`` is called with ``(probe_text, positive[, mode])`` where
    ``probe_text`` is the rendered ``positive_probe`` / ``negative_probe`` from
    the plan; it may be sync or async and returns the raw observation for the
    mode (seconds, status, length, callback count/list, file content / dict).
    A probe exception becomes an errored observation (never a hit).  The epoch
    is checked *before* anything is probed, so stale experiments never touch
    the target.
    """
    if not isinstance(plan, Mapping) or plan.get("kind") != "oracle_auto.plan":
        raise ValueError("plan must be the mapping returned by plan_experiment()")
    mode_key = _normalize_mode(mode)
    modes = plan.get("modes") or {}
    if mode_key not in modes:
        raise ValueError(f"mode {mode_key!r} is not part of this plan; available: "
                         f"{', '.join(str(m) for m in modes)}")
    supplied = None if epoch is None else str(epoch)
    plan_epoch = str(plan.get("epoch") or "")
    plan_intact = verify_epoch(plan_epoch, plan.get("session_id", ""), plan.get("target", ""),
                               plan.get("target_epoch", ""))
    if not plan_intact or (supplied is not None and supplied != plan_epoch):
        # Reject before probing: a stale epoch must not send traffic.
        return validate_experiment(plan, mode_key, [], [], epoch=epoch, now=now)

    spec = modes[mode_key]
    repeats = max(1, int(spec.get("repeats") or plan.get("repeats") or DEFAULT_REPEATS))
    positives: list[Any] = []
    negatives: list[Any] = []
    for _ in range(repeats):
        for positive in (True, False):
            if positive:
                text = str(spec.get("positive_probe") or spec.get("positive") or "")
            else:
                text = str(spec.get("negative_probe") or spec.get("negative") or "")
            try:
                observation = await _invoke_probe(probe, text, positive, mode_key)
            except Exception as exc:                             # noqa: BLE001
                observation = {"error": f"{type(exc).__name__}: {str(exc)[:160]}"}
            (positives if positive else negatives).append(observation)
    return validate_experiment(plan, mode_key, positives, negatives, epoch=epoch, now=now)


def _unstable_fallback(
    plan: Mapping[str, Any],
    attempts: Sequence[Mapping[str, Any]],
    tried_modes: Sequence[str],
    *,
    stable: bool,
    exhausted: bool,
) -> dict[str, Any]:
    """Pure next-type hints after all configured modes failed (no side effects).

    The runtime bridge turns this into ``oracle_fallback.respond_to_unstable``
    (failure ledger + optional hypothesis block); keeping the hint pure lets
    direct ``run_experiment`` callers see the same suggestion without touching
    the gate or any store.
    """
    codes: list[str] = []
    for attempt in attempts:
        if attempt.get("stable"):
            continue
        code = str(attempt.get("code") or "")
        if code and code not in codes:
            codes.append(code)
    if stable or not exhausted:
        return {"codes": codes, "types": [], "action": None}
    types: list[str] = []
    action: dict[str, Any] | None = None
    try:
        from qsight.core import oracle_fallback as _ofb

        match = str(((plan.get("modes") or {}).get("file") or {}).get("marker") or "")
        suggestions = _ofb.suggest_oracle_types(tried_modes=tried_modes, match=match)
        types = [str(s.get("type") or "") for s in suggestions]
        if suggestions:
            first = suggestions[0]
            action = {
                "kind": "switch_oracle",
                "source": "oracle_fallback",
                "fallback_type": str(first.get("type") or ""),
                "action": str(first.get("next_action") or ""),
                "why": str(first.get("why") or ""),
                "gate_bypassed": False,
                "oracle_gate_open": False,
            }
        else:
            action = {
                "kind": "new_direction",
                "source": "oracle_fallback",
                "fallback_type": "",
                "action": ("没有未尝试的 fallback oracle 类型：停止重试当前 oracle/判据，"
                           "改换 payload/方向或假设；oracle_gate 仍未放行。"),
                "why": "no untried fallback type",
                "gate_bypassed": False,
                "oracle_gate_open": False,
            }
    except Exception:                                            # noqa: BLE001
        pass
    return {"codes": codes, "types": types, "action": action}


async def run_experiment(
    plan: Mapping[str, Any],
    probe: Callable[..., Any],
    *,
    epoch: str | None = None,
    modes: Sequence[str] | None = None,
    ctx: Any = None,
    record: bool = True,
    scopes: Sequence[str] | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Automated workflow: run controls in fallback order until one is stable.

    Modes from ``plan['mode_order']`` are tried in order (or the subset in
    ``modes``).  Unstable/denied modes fall back to the next one;
    ``epoch_mismatch`` stops immediately (nothing else is probed).  On a
    stable verdict, if ``ctx`` is provided and ``record`` is true, the verdict
    is recorded for ``oracle_gate`` via :func:`record_gate_control` (pass
    ``scopes`` to override the default target-derived gate scopes, e.g. when
    the epoch target is a local file but the probe reaches a host).

    Returns ``stable``, the winning/last ``verdict``, all ``attempts`` (full
    verdicts), ``tried_modes``, ``mode`` (winning mode or ``""``) and
    ``gate_recorded``.
    """
    if not isinstance(plan, Mapping) or plan.get("kind") != "oracle_auto.plan":
        raise ValueError("plan must be the mapping returned by plan_experiment()")
    if modes is not None:
        wanted = [_normalize_mode(m) for m in modes]
        missing = [m for m in wanted if m not in (plan.get("modes") or {})]
        if missing:
            raise ValueError(f"requested modes are not part of this plan: {', '.join(missing)}")
        order = list(dict.fromkeys(wanted))
    else:
        order = [str(m) for m in (plan.get("mode_order") or [])]

    attempts: list[dict[str, Any]] = []
    verdict: dict[str, Any] | None = None
    for mode_key in order:
        verdict = await validate_experiment_with_probe(plan, mode_key, probe, epoch=epoch, now=now)
        attempts.append(verdict)
        if verdict.get("stable") or verdict.get("code") == "epoch_mismatch":
            break

    stable = bool(verdict and verdict.get("stable"))
    gate_recorded = False
    if stable and ctx is not None and record:
        gate_recorded = record_gate_control(
            ctx, plan, verdict, epoch=epoch, scopes=scopes) is not None
    tried_modes = [str(v.get("mode") or "") for v in attempts]
    exhausted = bool(
        not stable and verdict is not None
        and verdict.get("code") != "epoch_mismatch"
        and verdict.get("next_mode") is None)
    fallback = _unstable_fallback(plan, attempts, tried_modes, stable=stable,
                                  exhausted=exhausted)
    if verdict is None:
        return {
            "kind": "oracle_auto.result",
            "stable": False,
            "code": "no_modes",
            "mode": "",
            "reason": "plan has no modes to try",
            "verdict": {},
            "attempts": [],
            "tried_modes": [],
            "epoch": str(plan.get("epoch") or ""),
            "epoch_ok": False,
            "gate_recorded": False,
            "next_mode": None,
            "exhausted": False,
            "unstable_codes": [],
            "suggested_oracle_types": [],
            "fallback_action": None,
        }
    return {
        "kind": "oracle_auto.result",
        "stable": stable,
        "code": str(verdict.get("code") or ("" if stable else "unstable")),
        "mode": str(verdict.get("mode") or "") if stable else "",
        "reason": str(verdict.get("reason") or ""),
        "verdict": verdict,
        "attempts": attempts,
        "tried_modes": tried_modes,
        "epoch": str(plan.get("epoch") or ""),
        "epoch_ok": bool(verdict.get("epoch_ok")),
        "gate_recorded": bool(gate_recorded),
        "next_mode": None if stable else verdict.get("next_mode"),
        # Pure hints for callers that use run_experiment directly (the runtime
        # bridge records the failure + blocks a hypothesis through
        # oracle_fallback.respond_to_unstable).  Never a gate release.
        "exhausted": exhausted,
        "unstable_codes": fallback["codes"],
        "suggested_oracle_types": fallback["types"],
        "fallback_action": fallback["action"],
    }


# --------------------------------------------------------------------------- #
# oracle_gate integration (minimal: reuse oracle_gate.record_oracle)
# --------------------------------------------------------------------------- #
def _scopes_for_target(target: Any) -> list[str]:
    """Host scope(s) compatible with ``oracle_gate._gate_scopes``."""
    text = str(target or "").strip().lower()
    if not text:
        return ["local"]
    if text.startswith(("http://", "https://")):
        netloc = urlsplit(text).netloc.rsplit("@", 1)[-1].strip().lower()
        if netloc:
            return [netloc]
    first = text.split("/", 1)[0].split("?", 1)[0]
    if re.fullmatch(r"(?:localhost|[a-z0-9-]+(?:\.[a-z0-9-]+)+|"
                    r"\d{1,3}(?:\.\d{1,3}){3})(?::\d{2,5})?", first):
        return [first]
    return ["local"]


def record_gate_control(
    ctx: Any,
    plan: Mapping[str, Any],
    verdict: Mapping[str, Any],
    *,
    scopes: Sequence[str] | None = None,
    epoch: str | None = None,
) -> dict[str, Any] | None:
    """Record a stable auto-validation so ``oracle_gate`` releases the target.

    Only a verdict with ``stable=True``, ``epoch_ok=True`` and an epoch equal
    to the plan's is recorded; everything else returns ``None`` (the gate
    stays closed).  The record has the same shape as ``run_oracle`` records
    (stable, positive/negative counts, scopes, at, ...) plus epoch/session
    metadata and is appended through ``oracle_gate.record_oracle(ctx, ...)``.
    Returns the saved record, or ``None`` when not recorded (unstable verdict
    or a context without ``task_memo``).  Pass the current ``epoch`` to also
    reject a verdict produced under a stale target epoch.
    """
    if not isinstance(plan, Mapping) or plan.get("kind") != "oracle_auto.plan":
        raise ValueError("plan must be the mapping returned by plan_experiment()")
    if not isinstance(verdict, Mapping):
        return None
    if not verdict.get("stable") or not verdict.get("epoch_ok"):
        return None
    if verdict.get("code") not in ("ok", None):
        return None
    plan_epoch = str(plan.get("epoch") or "")
    if str(verdict.get("epoch") or "") != plan_epoch:
        return None
    if epoch is not None and str(epoch) != plan_epoch:
        return None
    if not verify_epoch(plan_epoch, plan.get("session_id", ""), plan.get("target", ""),
                        plan.get("target_epoch", "")):
        return None

    mode_key = str(verdict.get("mode") or "")
    spec = (plan.get("modes") or {}).get(mode_key) or {}
    measurements = verdict.get("measurements") or {}
    pos_vals = list(measurements.get("positive") or [])
    neg_vals = list(measurements.get("negative") or [])
    plan_scopes = sorted(str(x) for x in (scopes if scopes is not None
                                          else _scopes_for_target(plan.get("target"))))
    p_hash = plan_hash(plan)
    fingerprint = oracle_fingerprint(
        session_id=plan.get("session_id", ""), epoch=plan_epoch,
        target=plan.get("target", ""), predicate=plan.get("predicate", ""),
        plan_hash=p_hash)
    record: dict[str, Any] = {
        "predicate": str(plan.get("predicate") or ""),
        "oracle_type": f"auto:{mode_key}",
        "mode": mode_key,
        "match": "",
        "template": str(plan.get("template") or ""),
        "repeats": int(verdict.get("repeats") or spec.get("repeats")
                       or plan.get("repeats") or 0),
        "stable": True,
        "classification": "stable",
        "positive_ok": int(verdict.get("positive_ok") or 0),
        "positive_total": int(verdict.get("positive_total") or 0),
        "negative_ok": int(verdict.get("negative_ok") or 0),
        "negative_total": int(verdict.get("negative_total") or 0),
        "reason": str(verdict.get("reason") or ""),
        "scopes": plan_scopes,
        "at": time.time(),
        "positives": [str(v)[:300] for v in pos_vals][:12],
        "negatives": [str(v)[:300] for v in neg_vals][:12],
        "source": "oracle_auto",
        "epoch": plan_epoch,
        "session_id": str(plan.get("session_id") or ""),
        "target": str(plan.get("target") or ""),
        "target_epoch": str(plan.get("target_epoch") or ""),
        "effective_rule": dict(verdict.get("effective_rule") or {}),
        "plan_hash": p_hash,
        "fingerprint": fingerprint,
        "plan_fingerprint": fingerprint,
        "invalidated": False,
    }
    from qsight.core import oracle_gate

    return oracle_gate.record_oracle(ctx, record)


# --------------------------------------------------------------------------- #
# runtime helpers: classify one probe observation, expose extraction progress
# --------------------------------------------------------------------------- #
def extraction_progress(state_or_plan: Mapping[str, Any]) -> dict[str, Any]:
    """Public copy of the bound extraction progress for a state or plan."""
    return dict(_progress(_resolve_state(state_or_plan)))


def observation_hit(mode: str, rule_or_verdict: Mapping[str, Any],
                    observation: Any) -> bool:
    """Return True only when one observation hits a *stable* verdict's rule.

    ``rule_or_verdict`` may be a full verdict from :func:`validate_experiment`,
    a plan mode spec (``{"rule": {...}}``) or an ``effective_rule`` mapping.
    Denied / errored / unreadable observations never hit.  The rules mirror
    :func:`_assess_mode`, so chunked extraction classifies candidates with
    exactly the same threshold that was validated for the controls.
    """
    if not isinstance(rule_or_verdict, Mapping):
        return False
    eff = rule_or_verdict.get("effective_rule")
    if not isinstance(eff, Mapping):
        eff = rule_or_verdict.get("rule")
    if not isinstance(eff, Mapping):
        eff = rule_or_verdict
    try:
        mode_key = _normalize_mode(mode)
    except ValueError:
        return False
    if _observation_invalid(mode_key, observation) is not None:
        return False

    if mode_key == "time":
        value = _as_time(observation)
        threshold = eff.get("threshold_s")
        if value is None or threshold is None:
            return False
        direction = str(eff.get("direction") or "higher").strip().lower()
        return value <= float(threshold) if direction == "lower" else value >= float(threshold)

    if mode_key == "status":
        value = _as_status(observation)
        if value is None:
            return False
        allowed = eff.get("hit_statuses")
        if not allowed:
            return False
        try:
            return value in {int(item) for item in allowed}
        except (TypeError, ValueError):
            return False

    if mode_key == "length":
        value = _as_length(observation)
        if value is None:
            return False
        direction = str(eff.get("direction") or "higher").strip().lower()
        if direction == "different":
            base = eff.get("baseline_length")
            if base is None:
                base = eff.get("threshold")
            if base is None:
                return False
            step = eff.get("min_delta")
            if step is None:
                step = eff.get("min_gap_chars")
            return abs(value - int(base)) >= max(1, int(_num(step, 1)))
        threshold = eff.get("threshold")
        if threshold is None:
            return False
        return value <= int(threshold) if direction == "lower" else value >= int(threshold)

    if mode_key == "callback":
        min_hits = max(1, int(_num(eff.get("min_hits"), 1)))
        return _as_callback_count(observation) >= min_hits

    if mode_key == "file":
        return _file_hit(observation, str(eff.get("marker") or ""))
    return False


__all__ = [
    "MODES",
    "STRATEGIES",
    "DEFAULT_REPEATS",
    "DEFAULT_CHARSET",
    "B64_ALPHABET",
    "make_epoch",
    "verify_epoch",
    "plan_identity",
    "plan_hash",
    "oracle_fingerprint",
    "design_controls",
    "plan_experiment",
    "validate_experiment",
    "validate_experiment_with_probe",
    "run_experiment",
    "extraction_specs",
    "build_extraction_state",
    "next_extraction_chunk",
    "apply_extraction_chunk",
    "record_gate_control",
    "extraction_progress",
    "observation_hit",
]
