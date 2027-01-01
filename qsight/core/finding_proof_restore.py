"""Restore proof-backed findings that were falsely downgraded by merge/audit.

The contradiction audit and auto-merge are correction layers; a bug in either
must not silently erase a valid verification.  This module is the inverse
repair for one incident (task ``t_1a2d0c77ba7``):

* restore specific findings only when a valid, independently sealed
  ``ProofObject`` exists for that finding and the whole certificate chain
  verifies offline;
* rebuild the verification note from the proof / original approved note,
  dropping false ``[反证审计]`` / ``[反证传播]`` / ``[合并保护]`` suffixes;
* optionally reset merged children whose negative state was merely inherited
  from another finding back to ``candidate`` (never to a fabricated proof);
* repair the claims ledger, fact_state, paused dependent intents and write
  activity + decision receipts for audit.

It never modifies the proof chain or invents a certificate, and never touches
findings that are not explicitly listed by the operator.  CLI defaults to a
throw-away copy (dry-run); ``--apply`` first takes a SQLite online backup.

Usage::

    python -m qsight.core.finding_proof_restore --db data/qsight.db \\
        --task t_1a2d0c77ba7 \\
        --restore 5,9,13,14,17,19 --restore-merged 4 \\
        --reset-candidates 6,11,12,16
    python -m qsight.core.finding_proof_restore ... --apply
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import hashlib
import json
import re
import sqlite3
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence


REPAIR_MARK = "[修复]"
_CONTAM_RE = re.compile(
    r"\n(?:\[反证审计[^\n]*|\[反证传播\][^\n]*|\[合并保护\][^\n]*|"
    r"\[belief invalidated\][^\n]*|\[已并入 #\d+\]|\[修复\][^\n]*)")
_PROOF_LINE_RE = re.compile(r"proof_id=([A-Za-z0-9_.:-]+)")
_PARENT_RE = re.compile(r"\[已并入 #\d+\]")


class RestoreError(RuntimeError):
    """Refuse to repair when a precondition (proof/chain/target) is not met."""


def _stamp() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def backup_sqlite(db_path: Path | str, *, backup_root: Path | str | None = None) -> dict[str, Any]:
    """SQLite online backup to a fresh directory; returns manifest info."""
    src_path = Path(db_path).resolve()
    if not src_path.is_file():
        raise FileNotFoundError(src_path)
    root = Path(backup_root).resolve() if backup_root else src_path.parent
    root.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d_%H%M%S")
    out_dir = root / f"backup_{stamp}_before_proof_restore"
    suffix = 1
    while out_dir.exists():
        suffix += 1
        out_dir = root / f"backup_{stamp}_before_proof_restore_{suffix}"
    out_dir.mkdir(parents=True)
    dst_path = out_dir / "qsight.db"
    src = sqlite3.connect(str(src_path), timeout=30.0)
    dst = sqlite3.connect(str(dst_path))
    try:
        with dst:
            src.backup(dst, pages=512, sleep=0.05)
        dst.execute("PRAGMA journal_mode=DELETE")
        integrity = str(dst.execute("PRAGMA integrity_check").fetchone()[0])
        dst.commit()
    finally:
        src.close()
        dst.close()
    if integrity != "ok":
        raise RestoreError(f"backup integrity_check failed: {integrity}")
    info = {
        "path": str(dst_path),
        "dir": str(out_dir),
        "bytes": dst_path.stat().st_size,
        "sha256": hashlib.sha256(dst_path.read_bytes()).hexdigest(),
        "integrity_check": integrity,
    }
    (out_dir / "backup_manifest.json").write_text(
        json.dumps(info, ensure_ascii=False, indent=2), encoding="utf-8")
    return info


def _proof_base(proof: Any) -> str:
    """Human-readable verification summary from the certificate itself."""
    parts: list[str] = []
    pos = str(getattr(proof, "positive_control", "") or "").strip()
    neg = str(getattr(proof, "negative_control", "") or "").strip()
    oracle = str(getattr(proof, "oracle", "") or "").strip()
    if pos:
        parts.append("独立复核仍可复现：\n正对照：" + pos)
    if neg:
        parts.append("负对照：" + neg)
    if oracle:
        parts.append("oracle：" + oracle)
    if not parts:
        parts.append(str(getattr(proof, "claim", "") or "").strip())
    return "\n".join(parts)


def _compose_note(row: dict[str, Any], proof: Any, *, keep_parent: bool,
                  extra: str = "") -> str:
    note = str(row.get("verify_note") or "")
    m = _CONTAM_RE.search(note)
    base = (note[:m.start()] if m else note).strip()
    referenced = _PROOF_LINE_RE.findall(base)
    if (not base or "[修复]" in base
            or (referenced and set(referenced) != {str(proof.proof_id)})):
        # The canonical's note was overwritten by a merged child's proof (or
        # the note is another finding's): rebuild from this proof object.
        base = _proof_base(proof)
    proof_line = (f"proof_id={proof.proof_id} "
                  f"proof_digest={proof.certificate_digest}")
    if f"proof_id={proof.proof_id}" not in base:
        base = base + "\n" + proof_line
    parent = " ".join(_PARENT_RE.findall(note)) if keep_parent else ""
    marker = f"[修复] {_stamp()} 误伤恢复：因合并/反证误传播恢复为 verified；来源 ProofObject {proof.proof_id}" \
             f"（{getattr(proof, 'verifier', '')}）；未修改证书链。"
    suffix_parts = [part for part in (parent, marker, extra) if part]
    suffix = "\n".join(suffix_parts)
    room = 1000 - len(suffix) - 1
    if len(base) > room:
        base = base[:max(0, room)].rstrip()
    return (base + "\n" + suffix).strip()[:1000]


def _candidate_note(row: dict[str, Any]) -> str:
    """Clean note for an inherited-negative child reset to candidate."""
    note = str(row.get("verify_note") or "")
    parent = " ".join(_PARENT_RE.findall(note))
    marker = (f"[修复] {_stamp()} 误伤恢复：旧负向状态来自合并继承的复核，不是本 finding 自身结论；"
              "撤销为 candidate 待独立复核（未恢复成 verified/proof）。")
    if "独立复核 finding #" in note:
        core = "旧负向状态继承自被合并 finding 的复核，不是本 finding 自身结论；撤销为 candidate 待复核。"
    else:
        gaps = [ln for ln in note.splitlines() if ln.startswith("[proof gap:")]
        core = "\n".join(gaps)
    parts = [part for part in (core, parent, marker) if part]
    return "\n".join(parts)[:1000]


async def _latest_proofs(store: Any, task_id: str) -> tuple[dict[int, Any], list[Any]]:
    from qsight.core import proof_object as po

    chain = await po.get_proof_chain(store, task_id)
    if not chain:
        raise RestoreError("no proof chain for task")
    verdict = po.verify_chain(chain, require_verified=False)
    if not verdict.ok:
        raise RestoreError(f"proof chain invalid: {verdict.errors[:3]}")
    latest: dict[int, Any] = {}
    for proof in chain:
        fid = int(getattr(proof, "finding_id", 0) or 0)
        if fid:
            latest[fid] = proof
    return latest, chain


async def _row(store: Any, task_id: str, fid: int) -> dict[str, Any]:
    r = await store._fetchone(
        "SELECT * FROM findings WHERE task_id=? AND id=?", (task_id, int(fid)))
    if not r:
        raise RestoreError(f"finding #{fid} not in task {task_id}")
    return dict(r)


async def restore_finding(store: Any, task_id: str, fid: int, proof: Any, *,
                          open_it: bool) -> dict[str, Any]:
    from qsight.core import decision_receipts as dr
    from qsight.core import fact_state
    from qsight.core import proof_object as po

    row = await _row(store, task_id, fid)
    verdict = po.offline_verify(proof, require_verified=True)
    if not (verdict.ok and verdict.verified):
        raise RestoreError(f"finding #{fid} proof {proof.proof_id} failed offline verify: "
                           f"{verdict.errors[:3]}")
    if int(proof.finding_id) != int(fid):
        raise RestoreError(f"proof {proof.proof_id} belongs to #{proof.finding_id}, not #{fid}")
    target_status = "open" if open_it else str(row.get("status") or "merged")
    if not open_it and target_status != "merged":
        target_status = "merged"
    quotes = "\n".join(str(q) for q in list(getattr(proof, "quotes", []) or []))[:4000]
    impact = ("impact-proven"
              if str(row.get("impact_state") or "").lower() == "impact-proven"
              else "vulnerable")
    note = _compose_note(row, proof, keep_parent=not open_it)
    old_state = str(row.get("verify_state") or "")
    already = (str(row.get("status") or "") == target_status
               and old_state == "verified"
               and int(row.get("proof_level") or 0) == int(proof.proof_level)
               and str(row.get("proof_basis") or "") == str(proof.proof_basis)
               and REPAIR_MARK in str(row.get("verify_note") or "")
               and f"proof_id={proof.proof_id}" in str(row.get("verify_note") or ""))
    changed = not already
    if changed:
        now = _stamp()
        await store._exec(
            "UPDATE findings SET status=?, verify_state='verified', impact_state=?,"
            " proof_level=?, proof_basis=?, evidence_quotes=?, verify_note=?,"
            " verified_by=?, updated_at=? WHERE task_id=? AND id=?",
            (target_status, impact, int(proof.proof_level), str(proof.proof_basis),
             quotes, note, int(getattr(proof, "intent_id", 0) or row.get("verified_by") or 0),
             now, task_id, int(fid)))
        await store.db.commit()
        await store.add_activity(
            task_id, 0, 0, "system", f"修复误伤 finding #{fid}",
            f"依据 ProofObject {proof.proof_id}（{proof.verifier}，PoE {proof.proof_level}，"
            f"offline_verify=通过，证书链完整）恢复 {old_state or '?'}→verified；"
            f"proof_level=0→{proof.proof_level}；status→{target_status}；未修改证书链。",
            kind="system")
        await dr.record(
            store, task_id, decision="restore_false_refutation",
            rule="proof_object+offline_verify: 修复合并极性/反证作用域/新鲜度误判",
            evidence_refs=[f"finding:{fid}", f"proof:{proof.proof_id}"],
            affected=f"finding:{fid}",
            changed=f"verify_state={old_state or '?'}->verified; "
                    f"proof_level={int(row.get('proof_level') or 0)}->{proof.proof_level}; "
                    f"status={row.get('status')}->{target_status}")
    # claims ledger is a projection: correct an earlier false "refuted".
    with contextlib.suppress(Exception):
        cl = await store._fetchone(
            "SELECT id,status FROM claims WHERE task_id=? AND source=? ORDER BY id DESC LIMIT 1",
            (task_id, f"finding:{fid}"))
        if cl and str(cl["status"] or "") != "verified":
            from qsight.core import claims

            await claims.correct(
                store, task_id, int(cl["id"]), new_status="verified",
                reason=(f"{REPAIR_MARK}：原反证系合并/作用域误判；"
                        f"ProofObject {proof.proof_id} 离线校验通过且证书链完整"),
                evidence_refs=[f"finding:{fid}", f"proof:{proof.proof_id}"],
                affected=f"finding:{fid}")
    with contextlib.suppress(Exception):
        await fact_state.ensure_tables(store)
        await store._exec(
            "UPDATE fact_state SET status='active', updated_at=? WHERE task_id=?"
            " AND source_kind='finding' AND source_id=? AND status!='active'",
            (_stamp(), task_id, int(fid)))
    return {"finding_id": int(fid), "proof_id": proof.proof_id,
            "proof_level": int(proof.proof_level), "status": target_status,
            "changed": changed, "old_state": old_state}


async def reset_candidate(store: Any, task_id: str, fid: int) -> dict[str, Any]:
    from qsight.core import decision_receipts as dr

    row = await _row(store, task_id, fid)
    old_state = str(row.get("verify_state") or "")
    note = _candidate_note(row)
    already = (old_state == "candidate"
               and int(row.get("proof_level") or 0) == 0
               and REPAIR_MARK in str(row.get("verify_note") or ""))
    changed = not already
    if changed:
        await store._exec(
            "UPDATE findings SET verify_state='candidate', proof_level=0, proof_basis='',"
            " evidence_quotes='', impact_state='suspected', verify_note=?, updated_at=?"
            " WHERE task_id=? AND id=?",
            (note, _stamp(), task_id, int(fid)))
        await store.db.commit()
        await store.add_activity(
            task_id, 0, 0, "system", f"撤销继承负向 finding #{fid}",
            f"旧 verify_state={old_state or '?'} 来自合并继承而非自身复核；"
            "重置为 candidate（无 proof），等待独立复核。", kind="system")
        await dr.record(
            store, task_id, decision="reset_inherited_negative",
            rule="merge_polarity_split: 正向/负向不再自动合并；无自有负向复核不继承否定",
            evidence_refs=[f"finding:{fid}"], affected=f"finding:{fid}",
            changed=f"verify_state={old_state or '?'}->candidate; proof_level=0; "
                    f"status={row.get('status')} (unchanged)")
    return {"finding_id": int(fid), "changed": changed, "old_state": old_state,
            "status": str(row.get("status") or "")}


async def reopen_intents(store: Any, task_id: str, restored_ids: set[int]) -> list[int]:
    reopened: list[int] = []
    rows = await store._fetchall(
        "SELECT id,state,summary,payload FROM exploration_nodes WHERE task_id=?"
        " AND kind='intent' AND state='paused'", (task_id,)) or []
    for r in rows:
        try:
            p = json.loads(r["payload"] or "{}")
        except Exception:
            p = {}
        reason = str(p.get("invalidated_reason") or "")
        if not any(f"#{fid}" in reason or f"finding #{fid}" in reason for fid in restored_ids):
            continue
        for key in ("paused_by", "invalidated_reason"):
            p.pop(key, None)
        p["reopened_after_repair"] = True
        await store.update_node(int(r["id"]), state="open", payload=p)
        reopened.append(int(r["id"]))
    if reopened:
        await store.add_activity(
            task_id, 0, 0, "system", "恢复被误伤暂停的意图",
            f"反证撤销后重新打开：{', '.join('#' + str(x) for x in reopened)}",
            kind="system")
    return reopened


def _ints(raw: str) -> list[int]:
    out: list[int] = []
    for part in str(raw or "").replace("，", ",").split(","):
        part = part.strip().lstrip("#")
        if part.isdigit() and int(part) not in out:
            out.append(int(part))
    return out


async def repair_database(db_path: Path | str, *, task_id: str,
                          restore: Sequence[int], restore_merged: Sequence[int],
                          reset_candidates: Sequence[int]) -> dict[str, Any]:
    from qsight.db.store import Store

    st = Store(Path(db_path))
    await st.init()
    try:
        latest, chain = await _latest_proofs(st, task_id)
        restored: list[dict[str, Any]] = []
        candidates: list[dict[str, Any]] = []
        for fid in restore:
            proof = latest.get(int(fid))
            if proof is None:
                raise RestoreError(f"no ProofObject for finding #{fid}; refusing to restore")
            restored.append(await restore_finding(st, task_id, int(fid), proof, open_it=True))
        for fid in restore_merged:
            proof = latest.get(int(fid))
            if proof is None:
                raise RestoreError(f"no ProofObject for merged finding #{fid}; refusing to restore")
            restored.append(await restore_finding(st, task_id, int(fid), proof, open_it=False))
        for fid in reset_candidates:
            candidates.append(await reset_candidate(st, task_id, int(fid)))
        reopened = await reopen_intents(st, task_id, {int(x) for x in restore})
        # task-44: the repair writes verified findings directly (it never
        # replays on_state_committed), so an independent verify:finding:N
        # question can stay open even though its finding is verified again.
        # Reconcile it best-effort; repair_database holds no write/state lock
        # here, and control-plane failures must not undo or fail the repair.
        verify_reconciled: dict[str, Any] = {"resolved": []}
        with contextlib.suppress(Exception):
            from qsight.core import control_plane as _cp_restore
            _recon = await _cp_restore.reconcile_verify_questions(st, task_id)
            if isinstance(_recon, dict):
                verify_reconciled = _recon
        # Keep the canonical finding_state projection in sync with the repaired
        # findings.  Without this a stale candidate/refuted world_state row
        # could survive the repair (the planner reads world_state), and a later
        # authority-2 candidate write would no longer be fenced by the verified
        # state.  Runs after the reconcile above so that reconciliation still
        # reports what it resolved from the restored findings row; best effort.
        for _item in restored:
            with contextlib.suppress(Exception):
                from qsight.core import world_state_v2 as _ws_restore
                _fid_r = int(_item.get("finding_id") or 0)
                _pid_r = str(_item.get("proof_id") or "")
                if not _fid_r:
                    continue
                await _ws_restore.record_state(
                    st, task_id, subject=f"finding:{_fid_r}",
                    predicate="finding_state",
                    value=f"verified/{_pid_r or 'proof'}"[:180], status="active",
                    evidence_refs=([f"finding:{_fid_r}"]
                                   + ([f"proof:{_pid_r}"] if _pid_r else [])),
                    source=f"proof:{_pid_r or 'restore'}", confidence=0.9,
                    authority=_ws_restore.AUTHORITY_PROOF, entity_kind="finding")
        return {"task_id": task_id, "chain_length": len(chain),
                "restored": restored, "candidates": candidates,
                "reopened_intents": reopened,
                "verify_reconciled": verify_reconciled}
    finally:
        await st.close()


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="依据 ProofObject 恢复被合并/反证误伤的 finding（默认 dry-run）")
    parser.add_argument("--db", default="data/qsight.db")
    parser.add_argument("--task", required=True)
    parser.add_argument("--restore", default="", help="逗号分隔：恢复为 open+verified 的 finding id")
    parser.add_argument("--restore-merged", default="", help="逗号分隔：保留 merged、仅恢复验证等级的 id")
    parser.add_argument("--reset-candidates", default="", help="逗号分隔：撤销继承否定、重置为 candidate")
    parser.add_argument("--apply", action="store_true", help="写入 --db；否则只在临时副本 dry-run")
    parser.add_argument("--backup-root", default="", help="备份目录（默认 --db 所在目录）")
    parser.add_argument("--summary-out", default="")
    args = parser.parse_args(argv)
    db_path = Path(args.db).resolve()
    if not db_path.is_file():
        print(json.dumps({"ok": False, "error": f"DB not found: {db_path}"}, ensure_ascii=False))
        return 2
    summary: dict[str, Any] = {"ok": True, "db": str(db_path), "task": args.task,
                               "mode": "apply" if args.apply else "dry-run"}
    kwargs = dict(task_id=args.task, restore=_ints(args.restore),
                  restore_merged=_ints(args.restore_merged),
                  reset_candidates=_ints(args.reset_candidates))
    try:
        if args.apply:
            root = Path(args.backup_root).resolve() if args.backup_root else None
            summary["backup"] = backup_sqlite(db_path, backup_root=root)
            summary["result"] = asyncio.run(repair_database(db_path, **kwargs))
        else:
            with tempfile.TemporaryDirectory(prefix="qsight_restore_dry_") as tmp:
                copy = backup_sqlite(db_path, backup_root=tmp)
                summary["copy"] = copy["path"]
                summary["result"] = asyncio.run(repair_database(copy["path"], **kwargs))
    except Exception as exc:  # noqa: BLE001
        summary["ok"] = False
        summary["error"] = f"{type(exc).__name__}: {exc}"
    text = json.dumps(summary, ensure_ascii=False, indent=2)
    if args.summary_out:
        out = Path(args.summary_out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
    print(text)
    return 0 if summary.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
