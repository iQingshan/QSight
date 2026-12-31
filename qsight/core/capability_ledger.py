"""Generic exploitation capability ledger.

This is intentionally *not* a vulnerability tool: a capability is a power the
agent has obtained (holder / verb / object) with evidence and confidence, not
a scanner or a list of mandatory probe templates.  It stores capabilities as
ordinary exploration fact nodes with payload subtype=capability, so existing
graph/evidence/report code continues to work.
"""

from __future__ import annotations

import contextlib
import json
from collections.abc import Iterable, Mapping
from typing import Any


def _payload(n: dict[str, Any]) -> dict[str, Any]:
    p = n.get("payload") or {}
    if isinstance(p, str):
        with contextlib.suppress(Exception):
            p = json.loads(p)
    return p if isinstance(p, dict) else {}


def _coerce_proving_ids(value: Any) -> list[int]:
    """Normalise ``proving_ids`` (list/tuple/set/comma string) to positive ints."""
    if value is None or isinstance(value, bool):
        return []
    if isinstance(value, str):
        tokens: list[Any] = value.replace("#", ",").split(",")
    elif isinstance(value, Mapping):
        return _coerce_proving_ids(value.get("proving_ids"))
    elif isinstance(value, Iterable):
        tokens = list(value)
    else:
        tokens = [value]
    out: list[int] = []
    for token in tokens:
        if isinstance(token, bool):
            continue
        if isinstance(token, int):
            num = token
        elif isinstance(token, float):
            if not token.is_integer():
                continue
            num = int(token)
        else:
            raw = str(token or "").strip().lstrip("#")
            if not raw.isdigit():
                continue
            num = int(raw)
        if num > 0 and num not in out:
            out.append(num)
    return out


def _capability_status(payload: Any) -> str:
    if not isinstance(payload, Mapping):
        return ""
    # record_fact persists the status as ``status``; tool-argument callers may
    # use the ``capability_status`` spelling.  Accept both, prefer the explicit.
    raw = payload.get("capability_status")
    if raw is None or str(raw).strip() == "":
        raw = payload.get("status")
    return str(raw or "").strip().lower()


def _looks_like_proving_ids(value: str) -> bool:
    raw = str(value or "").strip()
    return bool(raw) and any(ch.isdigit() for ch in raw) and all(
        ch.isdigit() or ch in ",# " for ch in raw)


async def unverified_proving_finding_ids(
    store: Any,
    task_id: str,
    capability: Mapping[str, Any] | str | None = None,
    proving_ids: Any = None,
    *,
    capability_status: str | None = None,
    status: str | None = None,
) -> list[int]:
    """Return proving finding ids that are *not* verified, for record_fact gating.

    The helper answers one question: a capability being recorded as ``held``
    cites ``proving_ids``; which of those citations are findings in this task
    that are not in ``verify_state='verified'``?

    * Only ``held`` (or legacy ``holding``) capabilities are checked; any other
      status returns ``[]`` (``required``/``closed`` are not claims of power).
      When neither a capability payload nor an explicit status is supplied
      (e.g. only a bare ``proving_ids`` list), the check is fail-closed and
      assumes ``held``; pass the real status whenever it is known.
    * ``proving_ids`` may freely contain non-finding node ids (facts, etc.);
      only ids that resolve to rows of this task's ``findings`` table count.
      Ids belonging to another task's finding are ignored as well, so a
      citation is never misclassified just because the integer exists elsewhere.
    * A finding whose ``verify_state`` is missing/empty or anything other than
      ``verified`` is reported as unverified.  Returned ids preserve the
      citation order and are de-duplicated.
    * Call forms: pass the capability payload as the third positional argument
      (``capability={"status": "held", "proving_ids": [...]}``), pass the bare
      proving-id list/string, or pass ``capability_status=...`` /
      ``proving_ids=...`` explicitly.

    Best-effort like the rest of this module: if the store cannot be queried
    the helper returns ``[]`` rather than breaking record_fact.
    """
    if isinstance(capability, str):
        if capability_status is None and not _looks_like_proving_ids(capability):
            capability_status = capability
        elif proving_ids is None:
            proving_ids = capability
        capability = None
    elif capability is not None and not isinstance(capability, Mapping):
        # Tolerate a bare proving-id list/string as the third positional arg.
        if proving_ids is None:
            proving_ids = capability
        capability = None
    payload = capability if isinstance(capability, Mapping) else None
    resolved_status = capability_status if capability_status is not None else status
    if resolved_status is None:
        # No status context at all (bare proving ids): fail closed as held.
        resolved_status = _capability_status(payload) if payload is not None else "held"
    if str(resolved_status or "").strip().lower() not in {"held", "holding"}:
        return []
    if proving_ids is None and payload is not None:
        proving_ids = payload.get("proving_ids")
    ids = _coerce_proving_ids(proving_ids)
    tid = str(task_id or "").strip()
    fetch = getattr(store, "_fetchall", None)
    if not ids or not tid or not callable(fetch):
        return []
    rows: list[Any] = []
    with contextlib.suppress(Exception):
        placeholders = ",".join("?" for _ in ids)
        rows = await fetch(
            "SELECT id, verify_state FROM findings WHERE task_id=? AND id IN ("
            + placeholders + ")", (tid, *ids)) or []
    present: set[int] = set()
    verified: set[int] = set()
    for row in rows or []:
        with contextlib.suppress(Exception):
            fid = int(row["id"])
            present.add(fid)
            if str(row["verify_state"] or "").strip().lower() == "verified":
                verified.add(fid)
    return [fid for fid in ids if fid in present and fid not in verified]


async def unverified_proving_findings(
    store: Any,
    task_id: str,
    capability: Mapping[str, Any] | str | None = None,
    proving_ids: Any = None,
    *,
    capability_status: str | None = None,
    status: str | None = None,
) -> list[int]:
    """Alias for :func:`unverified_proving_finding_ids`."""
    return await unverified_proving_finding_ids(
        store, task_id, capability, proving_ids,
        capability_status=capability_status, status=status)


async def states(store: Any, task_id: str) -> dict[int, str]:
    """Return capability-id -> held/required/closed for planner hard gates."""
    out: dict[int, str] = {}
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT id, payload FROM exploration_nodes WHERE task_id=? AND kind='fact'"
            " ORDER BY id DESC LIMIT 300", (task_id,))
        for r in rows or []:
            p = _payload(dict(r))
            if str(p.get("subtype") or "") == "capability":
                out[int(r["id"])] = str(p.get("status") or "held")
    return out


async def render(store: Any, task_id: str) -> str:
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT id, summary, payload FROM exploration_nodes WHERE task_id=?"
            " AND kind='fact' ORDER BY id DESC LIMIT 300", (task_id,))
        caps = []
        for r in rows or []:
            p = _payload(dict(r))
            if str(p.get("subtype") or "") != "capability":
                continue
            caps.append((r["id"], p))
            if len(caps) >= 12:
                break
        if not caps:
            return ""
        lines = ["## 能力账本（held=已取得；required=还缺；closed=已证明不可达）"]
        for nid, p in reversed(caps):
            proof = p.get("proving_ids") or p.get("traffic_refs") or []
            verified = "✓" if p.get("verified") else "未验证"
            lines.append(
                f"- #{nid} [{p.get('status') or 'held'}] {p.get('holder') or '?'} "
                f"{p.get('verb') or '?'} {p.get('object') or '?'}"
                f"（{verified}; evidence={str(p.get('evidence') or '')[:90]}）。")
            if proof:
                lines.append(f"  proving: {str(proof)[:160]}")
        lines.append("目标链只能消费 held+verified 的能力；required 是下一步要取得的；"
                     "closed 不得再消费。能力是攻击者已具备的 power，不是 scope 权限。")
        return "\n" + "\n".join(lines)
    return ""
