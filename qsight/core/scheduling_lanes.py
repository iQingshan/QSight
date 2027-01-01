"""Scheduling lanes for verification vs exploration/exploitation intents.

Why
---
Verifier/critic/oracle intents are often short, high-value, and arrive late in
a round.  Sharing the same ``worker_count`` semaphore with exploration means a
few verification turns can keep the primary discovery/exploitation lane idle.
This module classifies intents into:

* ``primary`` — exploration / exploitation / evidence gathering;
* ``verify``  — independent verification / critic / oracle-building intents.

The task graph gives the verify lane its own semaphore and per-host gate, so it
does not occupy the primary worker slots.  Safety gates, endpoint mutex and
LLM concurrency remain shared.

Classification follows the same deterministic role inference used by the
worker factory (``roles.infer_role``), plus an explicit payload lane override
(``scheduling_lane`` / ``work_lane`` / ``lane``).  No target or benchmark names
are considered here.
"""

from __future__ import annotations

from typing import Any, Mapping

LANE_PRIMARY = "primary"
LANE_VERIFY = "verify"

#: Roles whose core job is independent verification/review/oracle construction.
VERIFY_ROLES: frozenset[str] = frozenset({"verifier", "critic", "oracle_engineer"})

_LANE_ALIASES: dict[str, str] = {
    "primary": LANE_PRIMARY,
    "explore": LANE_PRIMARY,
    "exploration": LANE_PRIMARY,
    "exploit": LANE_PRIMARY,
    "worker": LANE_PRIMARY,
    "verify": LANE_VERIFY,
    "verification": LANE_VERIFY,
    "verifier": LANE_VERIFY,
    "review": LANE_VERIFY,
    "critic": LANE_VERIFY,
    "oracle": LANE_VERIFY,
    "proof": LANE_VERIFY,
}


def normalize_lane(value: Any) -> str:
    """Return ``primary``/``verify`` or ``""`` for an unknown value."""
    text = str(value or "").strip().lower().replace("-", "_")
    return _LANE_ALIASES.get(text, "")


def classify_lane(summary: Any = "", payload: Mapping[str, Any] | None = None, *,
                  infer: bool = True) -> str:
    """Classify one intent into the primary or verify lane.

    Explicit payload metadata wins; otherwise the same deterministic
    ``roles.infer_role`` used by the worker factory decides.  Any inference
    failure falls back to ``primary`` (never makes work disappear).
    """
    p = payload if isinstance(payload, Mapping) else {}
    for key in ("scheduling_lane", "work_lane", "lane"):
        lane = normalize_lane(p.get(key))
        if lane:
            return lane
    if not infer:
        return LANE_PRIMARY
    try:
        from qsight.core import roles as _roles

        role = str(_roles.infer_role(str(summary or ""), dict(p)) or "")
    except Exception:  # noqa: BLE001 - classification must never block work
        role = ""
    return LANE_VERIFY if role in VERIFY_ROLES else LANE_PRIMARY


def is_verification_intent(summary: Any = "", payload: Mapping[str, Any] | None = None) -> bool:
    return classify_lane(summary, payload) == LANE_VERIFY


def verify_lane_enabled(settings: Any) -> bool:
    """Default on; missing settings means enabled (pure unit tests/old fixtures)."""
    return bool(getattr(settings, "verify_lane_enabled", True))


def verify_lane_capacity(primary_capacity: Any, settings: Any) -> int:
    """Global verify slots.  Disabled -> 0; otherwise clamp to primary capacity."""
    if not verify_lane_enabled(settings):
        return 0
    try:
        primary = max(1, int(primary_capacity or 0))
    except (TypeError, ValueError):
        primary = 1
    try:
        configured = int(getattr(settings, "verify_lane_concurrency", 2) or 2)
    except (TypeError, ValueError):
        configured = 2
    return max(1, min(configured, primary))


def verify_lane_per_host(settings: Any) -> int:
    """Per-host verify slots; 0 means no separate per-host cap."""
    if not verify_lane_enabled(settings):
        return 0
    try:
        return max(0, int(getattr(settings, "verify_lane_per_host", 2) or 0))
    except (TypeError, ValueError):
        return 2


def total_capacity(primary_capacity: Any, settings: Any) -> int:
    """Primary slots + verify slots (verify disabled => primary only)."""
    try:
        primary = max(1, int(primary_capacity or 0))
    except (TypeError, ValueError):
        primary = 1
    return primary + verify_lane_capacity(primary, settings)


def lane_limits(primary_capacity: Any, settings: Any) -> dict[str, int] | None:
    """Lane caps for ``blackboard.claim(lane_limits=...)``; None when disabled."""
    if not verify_lane_enabled(settings):
        return None
    try:
        primary = max(1, int(primary_capacity or 0))
    except (TypeError, ValueError):
        primary = 1
    return {LANE_PRIMARY: primary, LANE_VERIFY: verify_lane_capacity(primary, settings)}


__all__ = [
    "LANE_PRIMARY", "LANE_VERIFY", "VERIFY_ROLES",
    "normalize_lane", "classify_lane", "is_verification_intent",
    "verify_lane_enabled", "verify_lane_capacity", "verify_lane_per_host",
    "total_capacity", "lane_limits",
]
