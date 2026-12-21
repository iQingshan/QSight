"""Best-effort writeback of source_first observations into runtime tracks.

``source_first.record_observation`` / ``record_proof_ref`` persist the source
audit checklist state (``task.source_first.<id>``).  Previously that state was
only visible to the planner's source-first block; the code-path evidence never
reached the other runtime consumers.  This module fans one observation out,
without ever failing the caller:

* **fact**: ``store.record_fact`` (deduped by summary) so the observation is
  queryable, counts as evidence in recall and is visible to hypothesis_engine;
* **exploit_builder**: ``note_intent_artifact`` records the observation on the
  current mainline step (evidence only, never advances the step);
* **world_state**: ``world_state_hooks.note_source_observation`` adds a
  ``source:<id>`` note and persists the snapshot so the planner sees it;
* **hypothesis_engine**: one ``sync`` after the fact/world writes so the new
  evidence is reconciled into hypothesis evidence/ranking.

All hooks are generic (no challenge names / paths) and every failure is
swallowed: writeback must never block ``read_file`` / ``source_audit``.
"""
from __future__ import annotations

import contextlib
from collections.abc import Iterable, Mapping
from typing import Any

__all__ = ["write_observation", "write_observations"]


def _summary(rec: Mapping[str, Any]) -> tuple[str, str, bool]:
    ref = str(rec.get("ref") or rec.get("file") or "").strip()
    note = str(rec.get("note") or rec.get("evidence") or "").strip()
    kind = str(rec.get("kind") or "observation").strip().lower()
    # proof_ref records carry a "prf-" id (and an ``evidence`` field) but no
    # ``kind`` field; observations carry ``kind``.
    is_proof = (kind in ("proof_ref", "proof")
                or str(rec.get("id") or "").startswith("prf-"))
    label = "源码证据" if is_proof else "源码观察"
    summary = f"{label}：{note[:120]}"
    detail = f"{ref}；{note[:700]}"
    return summary, detail, is_proof


async def _hypothesis_sync(store: Any, task_id: str) -> dict[str, Any]:
    try:
        from qsight.core import hypothesis_engine as _he

        doc = await _he.sync(store, task_id)
        if not isinstance(doc, Mapping):
            return {"synced": False}
        return {
            "synced": True,
            "revision": int(doc.get("revision") or 0),
            "hypotheses": len(doc.get("hypotheses") or []),
        }
    except Exception:                                              # noqa: BLE001
        return {"synced": False}


async def write_observation(store: Any, task_id: Any, rec: Any, *, intent_id: Any = 0,
                            sync_hypothesis: bool = True) -> dict[str, Any]:
    """Fan one source observation/proof ref out to facts/builder/world/hypotheses."""
    out: dict[str, Any] = {"fact_id": 0, "exploit_builder": {}, "world_state": {},
                           "hypothesis": {}}
    tid = str(task_id or "").strip()
    if store is None or not tid or not isinstance(rec, Mapping):
        return out
    ref = str(rec.get("ref") or rec.get("file") or "").strip()
    note = str(rec.get("note") or rec.get("evidence") or "").strip()
    if not ref or not note:
        return out
    rec_id = str(rec.get("id") or "").strip() or ref
    iid = 0
    with contextlib.suppress(TypeError, ValueError):
        iid = int(intent_id or 0)
    summary, detail, is_proof = _summary(rec)

    # 1) fact (store dedupes by summary; no duplicate facts on repeated hooks)
    with contextlib.suppress(Exception):
        fid = await store.record_fact(tid, iid, summary, detail)
        out["fact_id"] = int(fid or 0)

    # 2) exploit_builder: evidence on the bound mainline step (never advance)
    with contextlib.suppress(Exception):
        from qsight.core import exploit_builder as _eb

        res = await _eb.note_intent_artifact(
            store, tid, iid,
            kind=("source_proof" if is_proof else "source_observation"),
            ref_id=out.get("fact_id") or rec_id,
            text=summary, detail=detail,
            supports=True, advance=False, source=f"source_first:{rec_id}",
        )
        if isinstance(res, Mapping):
            out["exploit_builder"] = dict(res)

    # 3) world_state note (persisted; idempotent by source:<rec id>)
    with contextlib.suppress(Exception):
        from qsight.core import world_state_hooks as _wsh

        info = await _wsh.note_source_observation(store, tid, rec)
        if isinstance(info, Mapping):
            out["world_state"] = dict(info)

    # 4) hypothesis_engine reconciliation (sees the fact + world state above)
    if sync_hypothesis:
        out["hypothesis"] = await _hypothesis_sync(store, tid)
    return out


async def write_observations(store: Any, task_id: Any, recs: Iterable[Any], *,
                             intent_id: Any = 0) -> list[dict[str, Any]]:
    """Fan a batch of observations out and run one hypothesis sync for the batch."""
    out: list[dict[str, Any]] = []
    for rec in recs or ():
        if isinstance(rec, Mapping):
            out.append(await write_observation(store, task_id, rec,
                                               intent_id=intent_id, sync_hypothesis=False))
    if out:
        info = await _hypothesis_sync(store, str(task_id or ""))
        for item in out:
            item["hypothesis"] = dict(info)
    return out
