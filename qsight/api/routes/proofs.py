"""Proof Object 2.0 的读取端点：任务证书列表、单证书、finding 证书。

证书本身由 ``verify_finding`` 成功复核后写入（``settings[proof.v2.<task>]``
的哈希链 + activity 审计副本）。这里只读：返回摘要、完整证书、离线校验结果、
哈希链校验结果；``verify=1`` 时额外用 ``verify_against_store`` 核对每条 evidence
ref 与逐字 quote 在库内仍然存在。
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request

from qsight.core import proof_object as po

router = APIRouter(prefix="/api/tasks", tags=["proofs"])


def _offline_payload(result: po.VerificationResult) -> dict[str, Any]:
    return {
        "ok": bool(result.ok), "verified": bool(result.verified),
        "digest_ok": bool(result.digest_ok), "schema_ok": bool(result.schema_ok),
        "structural_ok": bool(result.structural_ok), "policy_ok": bool(result.policy_ok),
        "digest": result.digest, "computed_digest": result.computed_digest,
        "errors": list(result.errors), "warnings": list(result.warnings),
    }


def _chain_payload(result: po.ChainVerification) -> dict[str, Any]:
    return {
        "ok": bool(result.ok), "verified": bool(result.verified),
        "length": int(result.length), "head_digest": result.head_digest,
        "chain_digest": result.chain_digest,
        "errors": list(result.errors[:20]), "warnings": list(result.warnings[:20]),
    }


def _store_payload(result: po.StoreVerification) -> dict[str, Any]:
    return {
        "ok": bool(result.ok), "resolved_refs": int(result.resolved_refs),
        "total_refs": int(result.total_refs),
        "quotes_matched": int(result.quotes_matched),
        "quotes_checked": int(result.quotes_checked),
        "missing_refs": list(result.missing_refs),
        "missing_quotes": list(result.missing_quotes),
        "errors": list(result.errors[:20]), "warnings": list(result.warnings[:20]),
    }


async def _full_verify(store: Any, task_id: str, proof: po.ProofObject) -> tuple[dict, dict]:
    """Offline + store-backed verification payloads for one certificate."""
    offline = po.offline_verify(proof, require_verified=True)
    against = await po.verify_against_store(store, task_id, proof, require_verified=True)
    return _offline_payload(offline), _store_payload(against)


@router.get("/{task_id}/proofs")
async def list_task_proofs(
    task_id: str, request: Request, finding_id: int | None = None,
    verified_only: bool = False, newest_first: bool = False,
    limit: int | None = Query(default=None, ge=0, le=500),
) -> dict:
    """任务已存证明证书列表（摘要 + 链校验；完整证书用单证书端点）。"""
    store = request.app.state.store
    await store.get_task(task_id)
    chain = await po.get_proof_chain(store, task_id)
    chain_result = po.verify_chain(chain, require_verified=False)
    items = list(chain)
    if finding_id is not None:
        items = [p for p in items if int(p.finding_id or 0) == int(finding_id)]
    if verified_only:
        items = [p for p in items
                 if po.offline_verify(p, require_verified=True).ok]
    if newest_first:
        items = list(reversed(items))
    total = len(items)
    if limit is not None:
        items = items[:limit]
    out: list[dict[str, Any]] = []
    for p in items:
        offline = po.offline_verify(p, require_verified=True)
        summary = po.proof_summary(p, verified=bool(offline.ok and offline.verified))
        out.append({**summary, "verification": _offline_payload(offline)})
    return {
        "task_id": task_id, "items": out, "total": total,
        "chain": _chain_payload(chain_result),
        "proofs_n": len(chain),
        "verified_n": sum(1 for p in chain
                          if po.offline_verify(p, require_verified=True).ok),
    }


@router.get("/{task_id}/proofs/{proof_id}")
async def get_task_proof(task_id: str, proof_id: str, request: Request,
                         verify: int = 1) -> dict:
    """单张证书：摘要 + 完整 certificate JSON + 离线校验（verify=1 时加库内校验）。"""
    store = request.app.state.store
    await store.get_task(task_id)
    chain = await po.get_proof_chain(store, task_id)
    proof = next((p for p in chain if p.proof_id == proof_id), None)
    if proof is None:
        raise HTTPException(status_code=404, detail=f"证明证书 {proof_id} 不存在")
    chain_result = po.verify_chain(chain, require_verified=False)
    offline = po.offline_verify(proof, require_verified=True)
    data: dict[str, Any] = {
        "ok": True, "task_id": task_id, "proof_id": proof.proof_id,
        "proof": proof.to_dict(),
        "summary": po.proof_summary(proof, verified=bool(offline.ok and offline.verified)),
        "verification": _offline_payload(offline),
        "chain": _chain_payload(chain_result),
    }
    if verify:
        against = await po.verify_against_store(store, task_id, proof,
                                                require_verified=True)
        data["store_verification"] = _store_payload(against)
    return data


@router.get("/{task_id}/findings/{fid}/proof")
async def finding_proof(task_id: str, fid: int, request: Request,
                        verify: int = 1) -> dict:
    """某条 finding 的证明证书（全部 + 最新一张），供 finding 详情页展示。"""
    store = request.app.state.store
    await store.get_task(task_id)
    row = await store._fetchone(
        "SELECT id, title, verify_state FROM findings WHERE task_id=? AND id=?",
        (task_id, int(fid)))
    if row is None:
        raise HTTPException(status_code=404, detail=f"发现 #{fid} 不存在")
    chain = await po.get_proof_chain(store, task_id)
    chain_result = po.verify_chain(chain, require_verified=False)
    proofs = [p for p in chain if int(p.finding_id or 0) == int(fid)]
    items: list[dict[str, Any]] = []
    for p in proofs:
        offline = po.offline_verify(p, require_verified=True)
        entry: dict[str, Any] = {
            "proof": p.to_dict(),
            "summary": po.proof_summary(p, verified=bool(offline.ok and offline.verified)),
            "verification": _offline_payload(offline),
        }
        if verify:
            against = await po.verify_against_store(store, task_id, p,
                                                    require_verified=True)
            entry["store_verification"] = _store_payload(against)
        items.append(entry)
    latest = items[-1] if items else None
    return {
        "ok": True, "task_id": task_id, "finding_id": int(fid),
        "finding": dict(row),
        "proof": latest["proof"] if latest else None,
        "summary": latest["summary"] if latest else None,
        "items": items, "total": len(items),
        "chain": _chain_payload(chain_result),
    }
