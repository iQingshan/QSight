"""Proof Object 2.0 wiring helpers (extracted from core/tools.py)."""
from __future__ import annotations

import contextlib
import json
import re
from typing import Any


# --------------------------------------------------------------------------- #
# Proof Object 2.0 wiring (docs/323): a verified finding also yields an
# auditable certificate.  Everything below is best-effort: a proof failure must
# never change whether verify_finding succeeds.
# --------------------------------------------------------------------------- #
def _proof_url_in_text(text: Any) -> str:
    match = re.search(r"https?://[^\s'\"<>)\]}]+", str(text or ""))
    return match.group(0).rstrip(".,;，。；）】") if match else ""


def _proof_exchange_ids(finding: dict, recent_ids: list[int], limit: int = 5) -> list[int]:
    """Prefer the finding's bound traffic_refs, else fall back to recent exchange ids."""
    raw = finding.get("traffic_refs")
    if isinstance(raw, str):
        try:
            raw = json.loads(raw or "[]")
        except Exception:
            raw = []
    out: list[int] = []
    for source in (raw if isinstance(raw, (list, tuple)) else [], recent_ids or []):
        for value in source:
            try:
                eid = int(value)
            except Exception:
                continue
            if eid > 0 and eid not in out:
                out.append(eid)
            if len(out) >= limit:
                return out
        if out:
            return out
    return out


async def _proof_scope_asset(ctx: Any, finding: dict, exchange_ids: list[int]) -> str:
    """Resolve the certificate scope from the finding asset, evidence, or task."""
    store = ctx.store
    owners: list[int] = []
    for value in (finding.get("intent_id"), ctx.intent_id):
        try:
            owner = int(value or 0)
        except Exception:
            continue
        if owner and owner not in owners:
            owners.append(owner)
    for owner in owners:
        with contextlib.suppress(Exception):
            row = await store._fetchone(
                "SELECT a.url AS url, a.value AS value FROM exploration_anchors ea"
                " JOIN assets a ON a.id=ea.asset_id WHERE ea.task_id=? AND ea.node_id=?"
                " ORDER BY a.id LIMIT 1", (ctx.task_id, owner))
            if row:
                for key in ("url", "value"):
                    value = str(row[key] or "").strip()
                    if value:
                        return value[:512]
    for key in ("evidence", "report", "repro"):
        url = _proof_url_in_text(finding.get(key))
        if url:
            return url[:512]
    for eid in exchange_ids:
        with contextlib.suppress(Exception):
            row = await store._fetchone(
                "SELECT url FROM exchanges WHERE task_id=? AND id=?", (ctx.task_id, eid))
            if row and str(row["url"] or "").strip():
                return str(row["url"]).strip()[:512]
    with contextlib.suppress(Exception):
        row = await store._fetchone(
            "SELECT a.url AS url, a.value AS value FROM task_assets ta"
            " JOIN assets a ON a.id=ta.asset_id WHERE ta.task_id=?"
            " ORDER BY a.last_seen DESC LIMIT 1", (ctx.task_id,))
        if row:
            for key in ("url", "value"):
                value = str(row[key] or "").strip()
                if value:
                    return value[:512]
    with contextlib.suppress(Exception):
        task = await store.get_task(ctx.task_id)
        scope = task.get("scope") if isinstance(task, dict) else None
        if isinstance(scope, str):
            try:
                scope = json.loads(scope)
            except Exception:
                scope = [scope]
        if isinstance(scope, (list, tuple)):
            for item in scope:
                if str(item or "").strip():
                    return str(item).strip()[:512]
    return f"finding:{int(finding.get('id') or 0)}"


async def _proof_capabilities(ctx: Any) -> list[str]:
    """Held capability-ledger entries, when the task has any."""
    labels: list[str] = []
    raw = ctx.extra.get("capabilities") if isinstance(getattr(ctx, "extra", None), dict) else None
    if raw is None:
        raw = getattr(ctx, "capabilities", None)
    if isinstance(raw, str):
        raw = [raw]
    if isinstance(raw, dict):
        raw = list(raw.values())
    if isinstance(raw, (list, tuple)):
        for item in raw:
            if isinstance(item, dict):
                text = " ".join(str(item.get(key) or "").strip()
                                 for key in ("verb", "object")).strip()
                text = text or str(item.get("name") or item.get("label")
                                   or item.get("id") or "").strip()
            else:
                text = str(item or "").strip()
            if text and text not in labels:
                labels.append(text[:240])
    rows: list[Any] = []
    with contextlib.suppress(Exception):
        rows = await ctx.store._fetchall(
            "SELECT id, summary, payload FROM exploration_nodes WHERE task_id=?"
            " AND kind='fact' ORDER BY id DESC LIMIT 100", (ctx.task_id,))
    for row in rows or []:
        payload = row["payload"] if "payload" in row.keys() else None
        if isinstance(payload, str):
            try:
                payload = json.loads(payload or "{}")
            except Exception:
                payload = {}
        if not isinstance(payload, dict) or str(payload.get("subtype") or "") != "capability":
            continue
        if str(payload.get("status") or "held").strip().lower() != "held":
            continue
        label = " ".join(str(payload.get(key) or "").strip() for key in ("verb", "object")).strip()
        if not label:
            label = str(payload.get("evidence") or row["summary"] or "").strip()
        if label and label not in labels:
            labels.append(label[:240])
    return labels


async def _store_verified_finding_proof(ctx: Any, finding_id: int, *,
                                        positive: str = "", negative: str = "",
                                        oracle: str = "", evidence_quotes: str = "",
                                        proof_level: int = 0, proof_basis: str = "",
                                        counterevidence: str = "") -> Any | None:
    """Build and store a ProofObject for a finding verify_finding just verified.

    Returns the stored ProofObject, or ``None`` when the evidence is not strong
    enough to form a certificate (or any proof error occurs).  Never raises.
    """
    try:
        from qsight.core import proof_object as _po

        row = await ctx.store._fetchone(
            "SELECT * FROM findings WHERE task_id=? AND id=?", (ctx.task_id, int(finding_id)))
        if not row:
            return None
        finding = dict(row)
        recent_ids: list[int] = []
        with contextlib.suppress(Exception):
            recent = await ctx.store._fetchall(
                "SELECT id FROM exchanges WHERE task_id=? ORDER BY id DESC LIMIT 200",
                (ctx.task_id,))
            recent_ids = [int(r["id"]) for r in recent or []]
        exchange_ids = _proof_exchange_ids(finding, recent_ids)
        if not exchange_ids:
            return None
        quotes = [line.strip() for line in str(evidence_quotes or "").splitlines()
                  if len(line.strip()) >= _po.MIN_QUOTE_LEN]
        if not quotes:
            return None
        intent_id = int(ctx.intent_id or 0)
        worker = str(getattr(ctx, "worker", "") or "worker")
        verifier = f"intent:{intent_id}" if intent_id else worker
        scope = await _proof_scope_asset(ctx, finding, exchange_ids)
        minimal_request = (str(finding.get("evidence") or "").strip()
                           or str(finding.get("repro") or "").strip()
                           or str(finding.get("report") or "").strip()
                           or f"finding #{int(finding_id)}")
        capabilities = await _proof_capabilities(ctx)
        proof = _po.build_proof_object(
            claim=str(finding.get("title") or "").strip() or f"finding #{int(finding_id)}",
            scope_asset=scope,
            minimal_request=minimal_request[:4000],
            positive_control=str(positive or ""),
            negative_control=str(negative or ""),
            oracle=str(oracle or ""),
            counterevidence=str(counterevidence or ""),
            proof_level=int(proof_level or 0),
            proof_basis=str(proof_basis or ""),
            evidence_refs=[f"exchange:{eid}" for eid in exchange_ids],
            quotes=quotes,
            capabilities_used=capabilities,
            verifier=verifier,
            created_by=worker,
            task_id=str(ctx.task_id or ""),
            finding_id=int(finding_id),
            extra={"intent_id": intent_id, "verifier_intent_id": intent_id,
                   "verified_by": intent_id, "worker": worker,
                   "source": "verify_finding"},
        )
        stored = await _po.store_proof(
            ctx.store, ctx.task_id, proof, require_verified=True, actor=worker,
            intent_id=intent_id)
        # Attach the certificate identity to the finding's verifier note while
        # keeping the note within its 1000-char storage budget.
        suffix = f"\nproof_id={stored.proof_id} proof_digest={stored.certificate_digest}"
        note_row = await ctx.store._fetchone(
            "SELECT COALESCE(verify_note,'') AS verify_note FROM findings"
            " WHERE task_id=? AND id=?", (ctx.task_id, int(finding_id)))
        old_note = str(note_row["verify_note"] or "") if note_row else ""
        new_note = old_note[: max(0, 1000 - len(suffix))] + suffix
        await ctx.store._exec(
            "UPDATE findings SET verify_note=? WHERE task_id=? AND id=?",
            (new_note[:1000], ctx.task_id, int(finding_id)))
        return stored
    except Exception:
        return None

