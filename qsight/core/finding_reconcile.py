"""docs/359 P0-2 / P1-3 存量 finding 对账（可重复执行、默认 dry-run）。

解决两类历史数据问题：

1. **既有重复 finding**：早期版本按标题/首个 URL 去重，同一根因会被写成多条
   （docs/359 的 #18/#19/#20、#16/#17、#10/#12、#14 等）。这里用
   ``target + vulnclass/漏洞族 + endpoint + parameter + root_cause`` 重新聚类，
   把重复行并入 canonical：affected_endpoints 取并集、evidence/quotes/traffic_refs
   取并集、severity 只升不降、verification 取最强来源；被并入行 ``status='merged'``，
   不再进入有效指标/报告。
2. **disposition/status 归一**：``fixed`` 只允许 proof-backed verified；
   旧 ``fixed + candidate/unverified`` → ``verify_state=not_reproduced`` +
   ``disposition=open`` + ``status=open``（discarded 保留）。写路径见
   :meth:`qsight.db.repos.findings.FindingsRepo.normalize_finding_dispositions`。

安全性：

* 不加 ``--apply`` 时在临时 SQLite 快照上完整模拟，不触碰源库；
* ``apply`` 默认先用 SQLite online backup 做一致性备份（``--no-backup`` 可关）；
* 合并前先做证明门禁/状态归一；合并走 ``Store.merge_findings``，会写 activity
  审计行；幂等，重复运行不会产生新变化。

用法::

    python -m qsight.core.finding_reconcile audit --db data/qsight.db
    python -m qsight.core.finding_reconcile apply --db data/qsight.db
    python -m qsight.core.finding_reconcile --db data/qsight.db --apply --task-id t_xxx
    python -m qsight.core.finding_reconcile apply --db copy/qsight.db --no-backup
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import re
import sqlite3
import tempfile
import time
from collections import Counter
from pathlib import Path
from typing import Any, Iterable, Sequence

from qsight.core.proof_gate import proof_sufficient
from qsight.db.rows import (
    _finding_identity,
    _finding_root_cause_tokens,
    _finding_same_cause,
)

MERGE_NOTE = "docs/359 对账：同根因重复 finding 合并"
_MERGED_INTO_RE = re.compile(r"\[已并入 #(\d+)\]")
_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_IMPACT_RANK = {"suspected": 0, "vulnerable": 1, "impact-proven": 2}
_TRACKED_FIELDS = ("status", "disposition", "verify_state", "impact_state")


# --------------------------------------------------------------------------- #
# 纯函数：身份 / canonical / 聚类
# --------------------------------------------------------------------------- #
def _norm(value: Any) -> str:
    return str(value or "").strip().lower()


def _row_identity(row: dict[str, Any]) -> dict[str, Any]:
    """给既有行重建结构化身份（与 report_finding_ex 写入时同一套函数）。"""
    return _finding_identity(
        str(row.get("title") or ""), str(row.get("evidence") or ""),
        target=str(row.get("target") or ""), endpoint=str(row.get("endpoint") or ""),
        parameter=str(row.get("parameter") or ""),
        vulnclass=str(row.get("vulnclass") or ""),
        root_cause=str(row.get("root_cause") or ""),
    )


def _json_list(value: Any) -> list[str]:
    raw = value
    if isinstance(raw, str):
        try:
            raw = json.loads(raw) if raw.strip() else []
        except (TypeError, ValueError):
            raw = []
    if not isinstance(raw, (list, tuple, set)):
        return []
    out: list[str] = []
    for item in raw:
        text = str(item or "").strip().lower()
        if text and text not in out:
            out.append(text)
    return out


def _int_refs(value: Any) -> list[int]:
    raw = value
    if isinstance(raw, str):
        try:
            raw = json.loads(raw) if raw.strip() else []
        except (TypeError, ValueError):
            raw = []
    if not isinstance(raw, (list, tuple, set)):
        return []
    out: list[int] = []
    for item in raw:
        try:
            eid = int(item)
        except (TypeError, ValueError):
            continue
        if eid not in out:
            out.append(eid)
    return out


def _canonical_key(row: dict[str, Any]) -> tuple:
    """canonical 选择：最强验证 > severity > 影响级 > fixed-verified > 证据完整度。"""
    verify = _norm(row.get("verify_state"))
    proof_ok = (verify == "verified"
                and proof_sufficient(row.get("proof_level"), row.get("evidence_quotes")))
    return (
        1 if proof_ok else 0,
        1 if verify == "verified" else 0,
        _SEVERITY_RANK.get(_norm(row.get("severity")), -1),
        _IMPACT_RANK.get(_norm(row.get("impact_state")), -1),
        1 if _norm(row.get("disposition")) == "fixed" and proof_ok else 0,
        len(str(row.get("evidence") or "").strip()),
        len(_json_list(row.get("affected_endpoints"))),
        len(_int_refs(row.get("traffic_refs"))),
        -int(row.get("id") or 0),
    )


def _pair_reason(a: dict[str, Any], b: dict[str, Any],
                 ai: dict[str, Any], bi: dict[str, Any]) -> dict[str, Any] | None:
    """两条有效 finding 是否同一根因；返回可审计的原因（不是则 None）。

    判定复用报告写入路径的 ``_finding_same_cause``（同一套根因身份/参数冲突/
    漏洞族规则），保证"新上报会合并的两条"与"存量对账会合并的两条"一致。
    """
    try:
        same = _finding_same_cause(
            str(a.get("title") or ""), str(a.get("evidence") or ""),
            str(b.get("title") or ""), str(b.get("evidence") or ""),
            a_identity=ai, b_identity=bi)
    except Exception:                                       # noqa: BLE001
        same = False
    if not same:
        return None
    af, bf = str(ai.get("family") or ""), str(bi.get("family") or "")
    av, bv = _norm(ai.get("vulnclass")), _norm(bi.get("vulnclass"))
    aeps = set(ai.get("endpoints") or []) | set(_json_list(a.get("affected_endpoints")))
    beps = set(bi.get("endpoints") or []) | set(_json_list(b.get("affected_endpoints")))
    ta = _finding_root_cause_tokens(str(ai.get("root_cause") or ""))
    tb = _finding_root_cause_tokens(str(bi.get("root_cause") or ""))
    overlap = len(ta & tb) / max(1, min(len(ta), len(tb))) if ta and tb else 0.0
    aep, bep = str(ai.get("endpoint") or ""), str(bi.get("endpoint") or "")
    return {
        "family": af or bf or "other",
        "same_vulnclass": bool(av and bv and av == bv),
        "vulnclasses": sorted({x for x in (av, bv) if x}),
        "endpoint_overlap": sorted(
            x for x in (aeps & beps) if x
        ) or ([e for e in (aep, bep) if e][:2]),
        "parameters": [list(ai.get("params") or []), list(bi.get("params") or [])],
        "root_cause_overlap": round(float(overlap), 2),
    }


def find_duplicate_groups(rows: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """按同根因把有效 finding 聚类；返回每组 canonical / duplicates / 判定原因。"""
    active = [dict(r) for r in rows
              if _norm(r.get("status")) != "merged"]
    if len(active) < 2:
        return []
    idents = [_row_identity(r) for r in active]
    parent = list(range(len(active)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    def union(i: int, j: int) -> None:
        ri, rj = find(i), find(j)
        if ri != rj:
            parent[rj] = ri

    pair_reasons: dict[tuple[int, int], dict[str, Any]] = {}
    for i in range(len(active)):
        for j in range(i + 1, len(active)):
            reason = _pair_reason(active[i], active[j], idents[i], idents[j])
            if reason is not None:
                pair_reasons[(i, j)] = reason
                union(i, j)
    comps: dict[int, list[int]] = {}
    for i in range(len(active)):
        comps.setdefault(find(i), []).append(i)
    groups: list[dict[str, Any]] = []
    for members in comps.values():
        if len(members) < 2:
            continue
        member_rows = [active[i] for i in members]
        canonical = max(member_rows, key=_canonical_key)
        canonical_id = int(canonical["id"])
        dup_rows = sorted(
            (r for r in member_rows if int(r["id"]) != canonical_id),
            key=lambda r: int(r["id"]))
        reasons: list[dict[str, Any]] = []
        member_ids = {int(r["id"]) for r in member_rows}
        for (i, j), reason in pair_reasons.items():
            if int(active[i]["id"]) in member_ids and int(active[j]["id"]) in member_ids:
                reasons.append({
                    "a": int(active[i]["id"]), "b": int(active[j]["id"]),
                    **reason,
                })
        groups.append({
            "task_id": str(canonical.get("task_id") or ""),
            "canonical": _brief(canonical),
            "duplicates": [_brief(r) for r in dup_rows],
            "duplicate_ids": [int(r["id"]) for r in dup_rows],
            "family": str(idents[members[0]].get("family") or ""),
            "affected_endpoints_union": sorted({
                ep for r in member_rows
                for ep in (set(_json_list(r.get("affected_endpoints")))
                           | set(_row_identity(r).get("endpoints") or []))
                if ep
            }),
            "pair_reasons": reasons,
        })
    groups.sort(key=lambda g: (g["task_id"], int(g["canonical"]["id"])))
    return groups


def _brief(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": int(row.get("id") or 0),
        "task_id": str(row.get("task_id") or ""),
        "title": str(row.get("title") or "")[:180],
        "severity": _norm(row.get("severity")) or "medium",
        "status": _norm(row.get("status")) or "open",
        "disposition": _norm(row.get("disposition")) or "open",
        "verify_state": _norm(row.get("verify_state")) or "unverified",
        "impact_state": _norm(row.get("impact_state")) or "suspected",
        "proof_level": int(row.get("proof_level") or 0),
        "evidence_quotes_chars": len(str(row.get("evidence_quotes") or "").strip()),
        "traffic_refs": len(_int_refs(row.get("traffic_refs"))),
    }


# --------------------------------------------------------------------------- #
# DB 快照 / 备份
# --------------------------------------------------------------------------- #
def _copy_sqlite(src: Path, dst: Path) -> dict[str, Any]:
    """SQLite online backup：含 WAL 中已提交内容，源库只读不改。"""
    src_path = Path(src).resolve()
    dst_path = Path(dst).resolve()
    if not src_path.is_file():
        raise FileNotFoundError(src_path)
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    if dst_path.exists():
        dst_path.unlink()
    scon = sqlite3.connect(str(src_path), timeout=30.0)
    dcon = sqlite3.connect(str(dst_path))
    try:
        with dcon:
            scon.backup(dcon, pages=512, sleep=0.05)
        dcon.execute("PRAGMA journal_mode=DELETE")
        integrity = str(dcon.execute("PRAGMA integrity_check").fetchone()[0])
        dcon.commit()
    finally:
        scon.close()
        dcon.close()
    if integrity != "ok":
        raise RuntimeError(f"SQLite 快照 integrity_check 失败：{integrity}")
    return {
        "path": str(dst_path),
        "bytes": dst_path.stat().st_size,
        "sha256": hashlib.sha256(dst_path.read_bytes()).hexdigest(),
        "integrity_check": integrity,
    }


def backup_database(db_path: Path | str, *, backup_root: Path | str | None = None) -> dict[str, Any]:
    """apply 前的可还原备份；返回 manifest（目录下另写 backup_manifest.json）。"""
    src_path = Path(db_path).resolve()
    root = Path(backup_root).resolve() if backup_root else src_path.parent
    root.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d_%H%M%S")
    out_dir = root / f"backup_{stamp}_before_docs359_finding_reconcile"
    suffix = 1
    while out_dir.exists():
        suffix += 1
        out_dir = root / f"backup_{stamp}_before_docs359_finding_reconcile_{suffix}"
    out_dir.mkdir(parents=True)
    info = _copy_sqlite(src_path, out_dir / "qsight.db")
    info["dir"] = str(out_dir)
    info["created_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    (out_dir / "backup_manifest.json").write_text(
        json.dumps(info, ensure_ascii=False, indent=2), encoding="utf-8")
    return info


# --------------------------------------------------------------------------- #
# 读状态 / 摘要
# --------------------------------------------------------------------------- #
def read_finding_rows(db_path: Path | str, task_id: str = "") -> list[dict[str, Any]]:
    """用原生 sqlite3 读取（不触发 Store.init 的自动迁移）。"""
    path = Path(db_path)
    if not path.is_file():
        return []
    con = sqlite3.connect(str(path), timeout=30.0)
    con.row_factory = sqlite3.Row
    try:
        sql = "SELECT * FROM findings"
        args: tuple[Any, ...] = ()
        if task_id:
            sql += " WHERE task_id=?"
            args = (task_id,)
        sql += " ORDER BY id"
        return [dict(r) for r in con.execute(sql, args).fetchall()]
    except sqlite3.Error:
        return []
    finally:
        con.close()


def summarize_rows(rows: Iterable[dict[str, Any]]) -> dict[str, Any]:
    rows = [dict(r) for r in rows]
    active = [r for r in rows if _norm(r.get("status")) != "merged"]
    merged = [r for r in rows if _norm(r.get("status")) == "merged"]
    return {
        "total": len(rows),
        "active": len(active),
        "merged": len(merged),
        "active_by_verify_state": dict(Counter(
            _norm(r.get("verify_state")) or "unverified" for r in active)),
        "active_by_disposition": dict(Counter(
            _norm(r.get("disposition")) or "open" for r in active)),
        "active_by_status": dict(Counter(
            _norm(r.get("status")) or "open" for r in active)),
        "active_by_severity": dict(Counter(
            _norm(r.get("severity")) or "medium" for r in active)),
    }


def _existing_merged(rows: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for r in rows:
        if _norm(r.get("status")) != "merged":
            continue
        m = _MERGED_INTO_RE.search(str(r.get("verify_note") or ""))
        out.append({
            "id": int(r.get("id") or 0),
            "task_id": str(r.get("task_id") or ""),
            "merged_into": int(m.group(1)) if m else 0,
            "title": str(r.get("title") or "")[:140],
        })
    return out


def _row_changes(before: Sequence[dict[str, Any]],
                 after: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    after_by_id = {int(r.get("id") or 0): r for r in after}
    out: list[dict[str, Any]] = []
    for b in before:
        fid = int(b.get("id") or 0)
        a = after_by_id.get(fid)
        if not a:
            continue
        changes = {
            key: [b.get(key), a.get(key)]
            for key in _TRACKED_FIELDS
            if str(b.get(key) or "") != str(a.get(key) or "")
        }
        if changes:
            out.append({
                "id": fid, "task_id": str(b.get("task_id") or ""),
                "title": str(b.get("title") or "")[:120],
                "changes": changes,
            })
    return out


# --------------------------------------------------------------------------- #
# Store 级对账
# --------------------------------------------------------------------------- #
async def reconcile_store(store: Any, task_id: str = "", *,
                          apply: bool = True, note: str = MERGE_NOTE) -> dict[str, Any]:
    """在已 init 的 Store 上找重复并合并。``apply=False`` 时只报告不写入。"""
    scope = " WHERE task_id=?" if task_id else ""
    args: tuple[Any, ...] = (task_id,) if task_id else ()
    rows = [dict(r) for r in await store._fetchall(
        "SELECT * FROM findings" + scope + " ORDER BY id", args)]
    groups = find_duplicate_groups(rows)
    merges: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    canonical_ids: set[int] = set()
    for group in groups:
        canonical_id = int(group["canonical"]["id"])
        dup_ids = [int(x) for x in group["duplicate_ids"]]
        canonical_ids.add(canonical_id)
        entry: dict[str, Any] = {
            "task_id": group["task_id"], "canonical_id": canonical_id,
            "duplicate_ids": dup_ids, "canonical_title": group["canonical"]["title"],
        }
        if not apply:
            entry.update({"applied": False, "planned": True})
            merges.append(entry)
            continue
        try:
            result = await store.merge_findings(
                group["task_id"], canonical_id, dup_ids, note=note)
            entry.update({
                "applied": True,
                "canonical_id": int(result.get("id") or canonical_id),
                "merged_ids": [int(x) for x in result.get("merged_ids") or []],
                "severity": result.get("severity"),
                "verify_state": result.get("verify_state"),
                "impact_state": result.get("impact_state"),
                "proof_level": result.get("proof_level"),
                "affected_endpoints": result.get("affected_endpoints") or [],
                "evidence_added": bool(result.get("evidence_added")),
            })
        except Exception as exc:                            # noqa: BLE001
            entry.update({"applied": False, "error": f"{type(exc).__name__}: {exc}"})
            errors.append({"canonical_id": canonical_id, "duplicate_ids": dup_ids,
                           "error": entry["error"]})
        merges.append(entry)
    normalization_changed = 0
    if apply:
        for tid in sorted({group["task_id"] for group in groups}):
            normalization_changed += int(
                await store.normalize_finding_dispositions(tid) or 0)
    return {
        "groups": groups,
        "merges": merges,
        "errors": errors,
        "canonical_ids": sorted(canonical_ids),
        "normalization_changed": normalization_changed,
        "changed": bool(any(m.get("applied") for m in merges) or normalization_changed),
    }


async def _run_on_path(db_path: Path, *, task_id: str = "") -> dict[str, Any]:
    """完整执行：raw before → Store.init（归一并迁移）→ 合并 → raw after。"""
    from qsight.db.store import Store

    before_rows = read_finding_rows(db_path, task_id)
    store = Store(Path(db_path).resolve())
    await store.init()
    try:
        scope = " WHERE task_id=?" if task_id else ""
        args: tuple[Any, ...] = (task_id,) if task_id else ()
        pre_rows = [dict(r) for r in await store._fetchall(
            "SELECT * FROM findings" + scope + " ORDER BY id", args)]
        result = await reconcile_store(store, task_id, apply=True)
    finally:
        await store.close()
    after_rows = read_finding_rows(db_path, task_id)
    normalization_changes = _row_changes(before_rows, pre_rows)
    merge_changes = _row_changes(pre_rows, after_rows)
    merged_row_ids = {
        int(x) for m in result.get("merges") or []
        for x in (m.get("merged_ids") or []) if m.get("applied")
    }
    for item in merge_changes:
        if item["id"] in merged_row_ids:
            item["reason"] = "merged"
        else:
            item["reason"] = "merge_retained_verification"
    return {
        "before": summarize_rows(before_rows),
        "after": summarize_rows(after_rows),
        "existing_merged": _existing_merged(before_rows),
        "groups": result["groups"],
        "merges": result["merges"],
        "errors": result["errors"],
        "normalization_changes": normalization_changes,
        "merge_changes": merge_changes,
        "merged_row_ids": sorted(merged_row_ids),
        "changed": bool(result["changed"] or normalization_changes),
    }


async def reconcile_database(
    db_path: Path | str, *, apply: bool = False, backup: bool = True,
    backup_root: Path | str | None = None, task_id: str = "",
    keep_copy: bool = False,
) -> dict[str, Any]:
    """CLI/helper 上层入口。默认 audit：在临时快照上模拟，不写源库。"""
    src = Path(db_path).resolve()
    if not src.is_file():
        return {"ok": False, "error": f"DB 不存在：{src}"}
    task_id = str(task_id or "").strip()
    if apply:
        backup_info = backup_database(src, backup_root=backup_root) if backup else None
        result = await _run_on_path(src, task_id=task_id)
        result.update({
            "ok": True, "db": str(src), "mode": "apply", "applied": True,
            "simulated": False, "backup": backup_info,
        })
        return result
    tmp_ctx: Any = None
    try:
        if keep_copy:
            tmp_ctx = tempfile.mkdtemp(prefix="qsight_finding_reconcile_audit_")
            copy_dir = Path(tmp_ctx)
        else:
            tmp_ctx = tempfile.TemporaryDirectory(
                prefix="qsight_finding_reconcile_audit_")
            copy_dir = Path(tmp_ctx.name)
        copy_info = _copy_sqlite(src, copy_dir / "qsight.db")
        result = await _run_on_path(Path(copy_info["path"]), task_id=task_id)
        result.update({
            "ok": True, "db": str(src), "mode": "audit", "applied": False,
            "simulated": True,
            "copy": {k: copy_info[k] for k in ("bytes", "sha256", "integrity_check")},
        })
        if keep_copy:
            result["copy"]["dir"] = str(copy_dir)
        return result
    finally:
        if tmp_ctx is not None and not keep_copy:
            tmp_ctx.cleanup()


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="docs/359 存量 finding 对账：合并同根因重复 + 归一 disposition/status")
    parser.add_argument("action", nargs="?", choices=["audit", "apply"], default="audit",
                        help="audit=在临时快照模拟（默认）；apply=写 --db")
    parser.add_argument("--db", default="data/qsight.db", help="SQLite 库路径")
    parser.add_argument("--apply", action="store_true",
                        help="等同于 action=apply；写入 --db 前默认做一致性备份")
    parser.add_argument("--task-id", default="", help="只处理该任务（默认全部任务）")
    parser.add_argument("--no-backup", action="store_true",
                        help="apply 时不做备份（仅用于已自行备份/副本）")
    parser.add_argument("--backup-root", default="",
                        help="备份目录根（默认与 --db 同目录）")
    parser.add_argument("--summary-out", default="", help="把 JSON 摘要另存到该文件")
    parser.add_argument("--keep-copy", action="store_true",
                        help="audit 时保留临时快照（配合 --summary-out 查看）")
    parser.add_argument("--quiet", action="store_true", help="不打印 JSON 到 stdout")
    args = parser.parse_args(argv)
    apply = bool(args.apply or args.action == "apply")
    db_path = Path(args.db).resolve()
    if not db_path.is_file():
        summary: dict[str, Any] = {"ok": False, "error": f"DB 不存在：{db_path}"}
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        return 2
    try:
        summary = asyncio.run(reconcile_database(
            db_path, apply=apply, backup=not args.no_backup,
            backup_root=(args.backup_root or None), task_id=args.task_id,
            keep_copy=bool(args.keep_copy and not apply)))
    except Exception as exc:                               # noqa: BLE001
        summary = {"ok": False, "db": str(db_path), "mode": "apply" if apply else "audit",
                   "error": f"{type(exc).__name__}: {exc}"}
    text = json.dumps(summary, ensure_ascii=False, indent=2)
    if args.summary_out:
        out = Path(args.summary_out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
    if not args.quiet:
        print(text)
    return 0 if summary.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
