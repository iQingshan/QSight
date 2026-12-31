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
import re
from collections.abc import Iterable, Mapping
from typing import Any

try:
    from qsight.core.proof_gate import proof_sufficient as _fields_proof_sufficient
except Exception:  # pragma: no cover - import-safe fallback, mirrors proof_gate
    def _fields_proof_sufficient(proof_level: Any, evidence_quotes: Any) -> bool:
        try:
            level = int(proof_level or 0)
        except (TypeError, ValueError):
            level = 0
        return level >= 3 and bool(str(evidence_quotes or "").strip())


#: Finding columns needed by the capability proof gate.  ``proof_level`` and
#: ``evidence_quotes`` are the same fields ``proof_gate.proof_sufficient`` uses.
_GATE_COLUMNS = "id, verify_state, proof_level, evidence_quotes"
_META_COLUMNS = (
    "id, verify_state, proof_level, evidence_quotes, proof_basis,"
    " COALESCE(verify_note,'') verify_note, COALESCE(updated_at,'') updated_at"
)
#: Mirrors the ``proof_id=...`` suffix written to ``findings.verify_note`` by
#: ``proof_gate``; used only as a metadata fallback when the proof chain has no
#: certificate linked to a finding.
_PROOF_ID_IN_NOTE_RE = re.compile(r"proof_id=([A-Za-z0-9_.:\-]+)")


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


def _as_int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool):
        return int(value)
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _row_get(row: Any, key: str, default: Any = "") -> Any:
    """Read a column from a sqlite Row / mapping without assuming one type."""
    try:
        value = row[key]
    except (KeyError, IndexError, TypeError):
        getter = getattr(row, "get", None)
        value = getter(key, default) if callable(getter) else default
    return default if value is None else value


def _finding_proof_flags(row: Any) -> dict[str, Any]:
    """Return the proof-gate verdict for a ``findings`` row.

    A proving finding is only *proof-backed* when it is both
    ``verify_state='verified'`` and carries sufficient proof fields
    (``proof_level >= 3`` and non-empty ``evidence_quotes``).  A missing
    ``proof_level``/``evidence_quotes`` column (older row shape) is treated as
    insufficient rather than silently accepted.
    """
    state = str(_row_get(row, "verify_state") or "").strip().lower()
    level = _as_int(_row_get(row, "proof_level", 0), 0)
    quotes = str(_row_get(row, "evidence_quotes") or "")
    fields_ok = bool(_fields_proof_sufficient(level, quotes))
    return {
        "verify_state": state,
        "proof_level": level,
        "has_evidence_quotes": bool(quotes.strip()),
        "proof_sufficient": fields_ok,
        "proof_backed": bool(state == "verified" and fields_ok),
    }


async def _fetch_finding_rows(store: Any, task_id: str, ids: list[int], *,
                              meta: bool = False) -> list[Any] | None:
    """Fetch ``findings`` rows for this task; ``None`` means query failed."""
    tid = str(task_id or "").strip()
    fetch = getattr(store, "_fetchall", None)
    if not ids or not tid or not callable(fetch):
        return None
    marks = ",".join("?" for _ in ids)
    attempts = [_META_COLUMNS, _GATE_COLUMNS] if meta else [_GATE_COLUMNS]
    for columns in attempts:
        try:
            rows = await fetch(
                f"SELECT {columns} FROM findings WHERE task_id=? AND id IN ({marks})",
                (tid, *ids))
            return list(rows or [])
        except Exception:
            continue
    return None


async def _proof_index_by_finding(store: Any, task_id: str,
                                  finding_ids: set[int]) -> dict[int, Any]:
    """Map finding id -> newest stored ProofObject, best-effort.

    Only certificates already present in this task's proof chain count.  The
    helper never validates the certificate (that is ``proof_object``'s job);
    it only exposes real metadata and never fabricates a ``proof_id``.
    """
    out: dict[int, Any] = {}
    if not finding_ids or not callable(getattr(store, "get_setting", None)):
        return out
    try:
        from qsight.core import proof_object as _po

        chain = await _po.get_proof_chain(store, task_id)
    except Exception:
        return out
    for proof in chain or []:
        try:
            fid = int(getattr(proof, "finding_id", 0) or 0)
            pid = str(getattr(proof, "proof_id", "") or "")
        except Exception:
            continue
        if fid in finding_ids and pid:
            out[fid] = proof  # chain order is oldest -> newest; keep newest
    return out


async def unverified_proving_finding_ids(
    store: Any,
    task_id: str,
    capability: Mapping[str, Any] | str | None = None,
    proving_ids: Any = None,
    *,
    capability_status: str | None = None,
    status: str | None = None,
) -> list[int]:
    """Return proving finding ids that are not *proof-backed*, for gating.

    The helper answers one question: a capability being recorded as ``held``
    cites ``proving_ids``; which of those citations are findings in this task
    that are **not** verified with sufficient proof?

    A finding is accepted as a valid proof for a held capability only when
    **both** conditions hold:

    * ``verify_state == 'verified'``; and
    * ``proof_level >= 3`` **and** ``evidence_quotes`` is non-empty (the same
      predicate as :func:`qsight.core.proof_gate.proof_sufficient`).

    A finding that merely claims ``verified`` with ``proof_level`` below 3 or
    empty ``evidence_quotes`` is therefore still reported as unusable.  A
    stored ``ProofObject`` is never allowed to override missing finding proof
    fields (fail-closed); see :func:`proving_proof_meta` for its metadata.

    * Only ``held`` (or legacy ``holding``) capabilities are checked; any other
      status returns ``[]`` (``required``/``closed`` are not claims of power).
      When neither a capability payload nor an explicit status is supplied
      (e.g. only a bare ``proving_ids`` list), or a payload mapping has no
      status key at all, the check is fail-closed and assumes ``held``
      (``states()`` uses the same default); pass the real status whenever it
      is known.  An explicitly empty/other status is not checked.
    * ``proving_ids`` may freely contain non-finding node ids (facts, etc.);
      only ids that resolve to rows of this task's ``findings`` table count.
      Ids belonging to another task's finding are ignored as well, so a
      citation is never misclassified just because the integer exists elsewhere.
    * A finding whose ``verify_state`` is missing/empty or anything other than
      ``verified`` is reported as unusable, as is a verified finding whose
      proof fields are insufficient (including a row shape without the proof
      columns).  Returned ids preserve the citation order and are
      de-duplicated.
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
        # Missing status context (bare proving ids, or a payload that simply
        # omits the status key): fail closed as held, like states() does.
        if payload is not None and any(
                key in payload for key in ("capability_status", "status")):
            resolved_status = _capability_status(payload)
        else:
            resolved_status = "held"
    if str(resolved_status or "").strip().lower() not in {"held", "holding"}:
        return []
    if proving_ids is None and payload is not None:
        proving_ids = payload.get("proving_ids")
    ids = _coerce_proving_ids(proving_ids)
    tid = str(task_id or "").strip()
    if not ids or not tid:
        return []
    rows = await _fetch_finding_rows(store, tid, ids)
    if rows is None:
        # Best-effort: an unqueryable store must not break record_fact.
        return []
    present: set[int] = set()
    proven: set[int] = set()
    for row in rows or []:
        with contextlib.suppress(Exception):
            fid = int(row["id"])
            present.add(fid)
            if _finding_proof_flags(row)["proof_backed"]:
                proven.add(fid)
    return [fid for fid in ids if fid in present and fid not in proven]


async def proving_proof_meta(
    store: Any,
    task_id: str,
    proving_ids: Any = None,
    *,
    capability: Mapping[str, Any] | None = None,
) -> dict[int, dict[str, Any]]:
    """Return lightweight proof metadata for each cited proving finding.

    Intended for ``record_fact`` / capability-ledger write paths that want to
    persist or render *why* a held capability is proof-backed.  The return
    value is an insertion-ordered ``dict`` keyed by finding id (citations
    order); non-finding ids, ids of another task's findings and ids that do
    not exist are omitted.  An unqueryable / minimal store returns ``{}``
    (best-effort).

    ``proving_ids`` accepts the same shapes as
    :func:`unverified_proving_finding_ids` (list/tuple/set, comma/``#``
    string, a capability payload mapping, or a single int).  When it is
    omitted the ``proving_ids`` of ``capability`` is used.

    Each entry contains only values that really exist in the store or in the
    task's proof chain; nothing is invented:

    * ``finding_id`` / ``verify_state`` / ``proof_level`` / ``proof_basis``:
      copied from the finding row (``proof_level`` defaults to 0);
    * ``has_evidence_quotes`` / ``proof_sufficient`` / ``proof_backed``: the
      same proof-gate verdict used by :func:`unverified_proving_finding_ids`
      (``proof_backed`` = verified + sufficient proof fields);
    * ``proof_id``: ``proof_id`` of the newest stored ``ProofObject`` linked to
      this finding, else a ``proof_id=...`` recorded in ``verify_note``, else
      ``""``; ``proof_id_source`` says which (``"proof_object"`` /
      ``"verify_note"`` / ``""``);
    * ``proof_object_linked`` / ``proof_object_level`` / ``proof_created_at``:
      whether the task proof chain has a certificate for this finding, its
      ``proof_level`` and ``created_at`` (not re-validated here);
    * ``verified_at``: the linked certificate's ``created_at`` when present,
      else ``""``.  There is no ``findings.verified_at`` column, so this is
      never fabricated;
    * ``time_source`` / ``finding_updated_at``: ``"proof.created_at"`` when
      ``verified_at`` is available, otherwise ``"finding.updated_at"`` (with
      the row's ``updated_at``) when the store exposes it, else ``""``.

    A stored ProofObject is metadata only: it does **not** make an otherwise
    unproven finding pass the gate (fail-closed).
    """
    if isinstance(proving_ids, Mapping):
        if capability is None:
            capability = proving_ids
        proving_ids = proving_ids.get("proving_ids")
    if proving_ids is None and isinstance(capability, Mapping):
        proving_ids = capability.get("proving_ids")
    ids = _coerce_proving_ids(proving_ids)
    tid = str(task_id or "").strip()
    if not ids or not tid:
        return {}
    rows = await _fetch_finding_rows(store, tid, ids, meta=True)
    if not rows:
        return {}
    rows_by_id: dict[int, Any] = {}
    for row in rows:
        with contextlib.suppress(Exception):
            fid = int(row["id"])
            if fid in ids:
                rows_by_id[fid] = row
    if not rows_by_id:
        return {}
    proof_index = await _proof_index_by_finding(store, tid, set(rows_by_id))
    out: dict[int, dict[str, Any]] = {}
    for fid in ids:
        row = rows_by_id.get(fid)
        if row is None:
            continue
        flags = _finding_proof_flags(row)
        proof = proof_index.get(fid)
        proof_id = str(getattr(proof, "proof_id", "") or "") if proof is not None else ""
        proof_source = "proof_object" if proof_id else ""
        if not proof_id:
            note = str(_row_get(row, "verify_note", "") or "")
            match = _PROOF_ID_IN_NOTE_RE.search(note)
            if match:
                proof_id = match.group(1)
                proof_source = "verify_note"
        proof_created_at = (
            str(getattr(proof, "created_at", "") or "") if proof is not None else "")
        finding_updated_at = str(_row_get(row, "updated_at", "") or "")
        if proof_created_at:
            verified_at, time_source = proof_created_at, "proof.created_at"
        elif finding_updated_at:
            verified_at, time_source = "", "finding.updated_at"
        else:
            verified_at, time_source = "", ""
        out[fid] = {
            "finding_id": fid,
            "verify_state": flags["verify_state"],
            "proof_level": flags["proof_level"],
            "proof_basis": str(_row_get(row, "proof_basis", "") or ""),
            "has_evidence_quotes": flags["has_evidence_quotes"],
            "proof_sufficient": flags["proof_sufficient"],
            "proof_backed": flags["proof_backed"],
            "proof_id": proof_id,
            "proof_id_source": proof_source,
            "proof_object_linked": bool(proof is not None),
            "proof_object_level": _as_int(
                getattr(proof, "proof_level", 0) if proof is not None else 0, 0),
            "proof_created_at": proof_created_at,
            "verified_at": verified_at,
            "time_source": time_source,
            "finding_updated_at": finding_updated_at,
        }
    return out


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
