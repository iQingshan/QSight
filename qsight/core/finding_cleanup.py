"""docs/360 P0-2：存量 finding 脏端点 / 自动敏感字段误报清理（默认 dry-run）。

背景
----
旧版 finding 身份/合并逻辑有两类脏数据：

1. **junk endpoints**：从 HTML 标签（``</title>``/``<script>``）、CDN URL、
   RCE 命令输出（``cat /etc/passwd``）里抽出来的 ``/title``、``/script``、
   ``https://cdn.tailwindcss.com``、``/etc/passwd`` 被写进 ``affected_endpoints``，
   还被当成跨端点同根因的证据，导致 #6 把 /login、/password_reset、/admin
   一并吞进来。
2. **false-positive finding**：``_auto_cand`` 旧实现只要响应里出现 ``password``
   等**字段名**就报 ``疑似敏感信息暴露``，于是登录/找回密码/管理页的
   ``<input name="password">`` 都成了 candidate（#6/#8/#9/#15）。

本模块**只清理存量数据**（新写入路径见 rows.py 的端点抽取/合并规则与
tools_support._auto_cand 的值检测）：

* 按标题 + 证据中真实 URL/请求行 + 显式 endpoint 重算 ``affected_endpoints``；
  不再从 HTML/命令输出/响应正文里抽路径。
* 对"自动候选 + 只有字段名出现、没有真实敏感值（非占位）"的活跃 finding：
  ``verify_state=discarded``（误报；审计保留行与 note）、清理受影响端点/参数，
  不参与报告/指标。
* 顺带回填空缺的结构化身份列（endpoint/parameter/vulnclass/root_cause/
  dedupe_key/root_cause_key/affected_endpoints），供覆盖矩阵/复测优先级使用。

用法::

    python -m qsight.core.finding_cleanup audit --db data/qsight.db
    python -m qsight.core.finding_cleanup apply --db data/qsight.db
    python -m qsight.core.finding_cleanup apply --db copy.db --task-id t_xxx --no-backup
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import re
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any, Iterable, Sequence

from qsight.core.finding_reconcile import (
    _copy_sqlite,
    backup_database,
    read_finding_rows,
    summarize_rows,
)
from qsight.db.base import now
from qsight.db.rows import (
    _finding_endpoint_is_junk,
    _finding_identity,
    _finding_sensitive_value_hits,
)

CLEANUP_NOTE_MARK = "[误报清理]"
_CANONICAL_EVIDENCE_SEP_RE = re.compile(
    r"\n---\n(?:同根因合并|合并受影响端点|finding #\d+)")

#: 允许被本清理更新的列（固定白名单，值来自 plan 的 after 字段）。
_UPDATABLE_COLUMNS = (
    "status", "disposition", "verify_state", "impact_state", "verify_note",
    "target", "endpoint", "parameter", "vulnclass", "root_cause",
    "dedupe_key", "root_cause_key", "affected_endpoints",
)


def _norm(value: Any) -> str:
    return str(value or "").strip().lower()


def canonical_evidence_part(evidence: Any) -> str:
    """合并前的 canonical 证据段（去掉旧版合并追加的重复证据段）。"""
    text = str(evidence or "")
    m = _CANONICAL_EVIDENCE_SEP_RE.search(text)
    return text[:m.start()] if m else text


def classify_false_positive(row: dict[str, Any]) -> dict[str, Any] | None:
    """识别旧 ``_auto_cand`` 生成的"仅字段名"型敏感字段误报。

    只在同时满足以下条件时判误报，避免误伤真实泄露：

    * 标题是自动候选格式 ``疑似敏感信息暴露：... 返回 ... 等字段``；
    * 证据里有旧的 ``命中敏感字段：`` 标记（旧 auto_cand 写的）；
    * 全证据中**没有**任何"敏感字段 = 非占位真实值"（JSON/表单/key=value）；
    * 有弱信号之一：HTML 页面/表单、命令输出路径、``url=file://`` 路径。
    """
    title = str(row.get("title") or "")
    ev = str(row.get("evidence") or "")
    if not title.startswith("疑似敏感信息暴露"):
        return None
    if "命中敏感字段" not in ev:
        return None
    # 只看 canonical 段：合并进来的别的 finding（如 #12 的 SQLi 改密证据）可能带真实
    # 密码字面量，但那不是这条 auto_candidate 自己的证据，不能据此把它洗成真漏洞。
    canon = canonical_evidence_part(ev)
    if _finding_sensitive_value_hits(canon):
        return None
    signals: list[str] = []
    if re.search(r"<!doctype\s+html|<html[\s>]|<input\b|<form\b|<script\b", canon, re.I):
        signals.append("html_page_or_form_field_names")
    if re.search(
            r"(?:^|[\n\s`])(?:cat|tail|head|ls|sed|awk|grep|find|stat)\b[^\n]{0,100}"
            r"/(?:etc|var|proc|usr|bin|sbin|home|root|tmp)/", canon, re.I):
        signals.append("command_output_filesystem_path")
    if re.search(r"[?&]url=file://", canon, re.I):
        signals.append("url_parameter_file_scheme")
    if not signals:
        return None
    return {
        "kind": "auto_sensitive_field_false_positive",
        "signals": signals,
        "why": (
            "响应只出现 password/passwd 等字段名或命令回显/URL 文本，"
            "未返回任何非占位敏感值（旧 auto_cand 按字段名误报）。"
        ),
        "canonical_evidence": canon,
    }


def _identity_for_row(row: dict[str, Any], evidence: str) -> dict[str, Any]:
    # 清理时只认证据里的真实 URL/请求行（bare_evidence=False）；正文里顺带提到的
    # 旁支端点（/robots.txt、/internal/...）不保留，避免清理完又带回来。
    return _finding_identity(
        str(row.get("title") or ""), evidence,
        target=str(row.get("target") or ""),
        endpoint=str(row.get("endpoint") or ""),
        parameter="", vulnclass=str(row.get("vulnclass") or ""),
        root_cause=str(row.get("root_cause") or ""),
        bare_evidence=False,
    )


def plan_row_cleanup(row: dict[str, Any]) -> dict[str, Any] | None:
    """计算单条活跃 finding 的清理方案；无需改动返回 None。"""
    if _norm(row.get("status")) == "merged":
        return None
    fid = int(row.get("id") or 0)
    title = str(row.get("title") or "")
    evidence = str(row.get("evidence") or "")
    fp = classify_false_positive(row)
    scan_evidence = fp["canonical_evidence"] if fp else evidence
    ident = _identity_for_row(row, scan_evidence)

    new_eps = [str(ep) for ep in (ident.get("endpoints") or []) if ep]
    if not new_eps:
        ep0 = _norm(row.get("endpoint"))
        if ep0 and not _finding_endpoint_is_junk(ep0, bare_path=True):
            new_eps = [ep0]
    new_params = [str(p) for p in (ident.get("params") or []) if p]
    old_params = [p for p in str(row.get("parameter") or "").split(",") if p.strip()]
    if not new_params and not fp:
        new_params = old_params

    old_endpoint = _norm(row.get("endpoint"))
    endpoint = old_endpoint if (old_endpoint and old_endpoint in new_eps) else str(
        ident.get("endpoint") or (new_eps[0] if new_eps else old_endpoint))
    target = str(row.get("target") or ident.get("target") or "")
    # 缺 vulnclass 时用"漏洞族"（确定性分类）回填，而不是 _finding_kind 的粗粒度
    # 兜底（#11 文件删除曾被派生为 exposure）。
    vulnclass = str(row.get("vulnclass") or ident.get("family")
                    or ident.get("vulnclass") or "")
    root_cause = str(row.get("root_cause") or ident.get("root_cause") or "")
    params_csv = ",".join(new_params)
    dedupe_key = "|".join((target, endpoint, params_csv, vulnclass, root_cause))
    root_cause_key = "|".join((target, params_csv, vulnclass, root_cause))

    after: dict[str, Any] = {}
    if old_endpoint != endpoint:
        after["endpoint"] = endpoint
    old_target = str(row.get("target") or "")
    if not old_target.strip() and target:
        after["target"] = target
    old_param = str(row.get("parameter") or "")
    if old_param != params_csv:
        after["parameter"] = params_csv
    old_vc = str(row.get("vulnclass") or "")
    if not old_vc.strip() and vulnclass:
        after["vulnclass"] = vulnclass
    old_rc = str(row.get("root_cause") or "")
    if not old_rc.strip() and root_cause:
        after["root_cause"] = root_cause
    old_dk = str(row.get("dedupe_key") or "")
    if old_dk != dedupe_key:
        after["dedupe_key"] = dedupe_key
    old_rk = str(row.get("root_cause_key") or "")
    if old_rk != root_cause_key:
        after["root_cause_key"] = root_cause_key

    old_eps_raw = row.get("affected_endpoints")
    old_eps: list[str] = []
    if isinstance(old_eps_raw, str):
        with contextlib.suppress(Exception):
            old_eps = [str(x) for x in (json.loads(old_eps_raw) if old_eps_raw.strip() else [])]
    elif isinstance(old_eps_raw, (list, tuple)):
        old_eps = [str(x) for x in old_eps_raw]
    old_eps_l = [e.strip().lower() for e in old_eps if str(e).strip()]
    if old_eps_l != new_eps:
        after["affected_endpoints"] = json.dumps(new_eps, ensure_ascii=False)

    if fp:
        if _norm(row.get("verify_state")) != "discarded":
            after["verify_state"] = "discarded"
        if _norm(row.get("impact_state")) not in ("suspected", ""):
            after["impact_state"] = "suspected"
        old_note = str(row.get("verify_note") or "")
        suffix = (
            f"{CLEANUP_NOTE_MARK} {fp['why']} 原因信号：{','.join(fp['signals'])}；"
            "原合并的 /login、/password_reset、/admin 等非本 finding 端点已移除。"
            "标记 verify_state=discarded（不参与报告/指标），保留行与原始证据供审计。")
        new_note = old_note
        if suffix not in new_note:
            if len(new_note) + 1 + len(suffix) > 1000:
                new_note = new_note[:max(0, 1000 - len(suffix) - 1)].rstrip()
            new_note = (new_note + "\n" + suffix) if new_note else suffix
        if new_note != old_note:
            after["verify_note"] = new_note
        after.setdefault("status", "open")
        after.setdefault("disposition", "open")
        # 若原本就是 open，不必写；上面 setdefault 只是保证 after 里带出字段用于展示。
        if _norm(row.get("status")) == "open":
            after.pop("status", None)
        if _norm(row.get("disposition")) == "open":
            after.pop("disposition", None)

    before_for_changes: dict[str, Any] = {}
    for key in after:
        if key == "affected_endpoints":
            before_for_changes[key] = old_eps_l
        else:
            before_for_changes[key] = row.get(key)
    changes = {
        key: [before_for_changes.get(key, ""), after[key]]
        for key in after
    }
    if not changes:
        return None
    dropped = [e for e in old_eps_l if e not in new_eps]
    added = [e for e in new_eps if e not in old_eps_l]
    return {
        "id": fid,
        "task_id": str(row.get("task_id") or ""),
        "title": title[:160],
        "false_positive": fp,
        "before": {
            "verify_state": _norm(row.get("verify_state")) or "unverified",
            "affected_endpoints": old_eps_l,
            "parameter": str(row.get("parameter") or ""),
            "endpoint": old_endpoint,
        },
        "after": {
            "verify_state": after.get("verify_state", _norm(row.get("verify_state")) or "unverified"),
            "affected_endpoints": new_eps,
            "parameter": params_csv,
            "endpoint": endpoint,
        },
        "dropped_endpoints": dropped,
        "added_endpoints": added,
        "changes": changes,
        "update": after,
    }


def plan_cleanup(rows: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """纯函数：给全部 finding 行生成清理计划（不写库）。"""
    plans: list[dict[str, Any]] = []
    for raw in rows or []:
        row = dict(raw)
        plan = plan_row_cleanup(row)
        if plan is not None:
            plans.append(plan)
    fps = [p for p in plans if p.get("false_positive")]
    endpoint_plans = [
        p for p in plans
        if p["before"]["affected_endpoints"] != p["after"]["affected_endpoints"]
    ]
    return {
        "plans": plans,
        "false_positives": [
            {"id": p["id"], "task_id": p["task_id"], "title": p["title"],
             "signals": p["false_positive"]["signals"],
             "why": p["false_positive"]["why"],
             "endpoints_before": p["before"]["affected_endpoints"],
             "endpoints_after": p["after"]["affected_endpoints"]}
            for p in fps
        ],
        "endpoint_cleanup": [
            {"id": p["id"], "task_id": p["task_id"],
             "dropped": p["dropped_endpoints"], "added": p["added_endpoints"],
             "affected_endpoints": p["after"]["affected_endpoints"]}
            for p in endpoint_plans
        ],
        "identity_backfills": [
            {"id": p["id"],
             "fields": sorted(k for k in p["changes"]
                              if k in ("endpoint", "target", "parameter", "vulnclass",
                                       "root_cause", "dedupe_key", "root_cause_key"))}
            for p in plans
            if any(k in p["changes"] for k in (
                "endpoint", "target", "parameter", "vulnclass", "root_cause",
                "dedupe_key", "root_cause_key"))
        ],
        "counts": dict(Counter(
            "false_positive" if p.get("false_positive")
            else "endpoint_cleanup" if p["before"]["affected_endpoints"] != p["after"]["affected_endpoints"]
            else "identity_backfill"
            for p in plans)),
        "changed": bool(plans),
    }


async def cleanup_store(store: Any, task_id: str = "", *,
                        apply: bool = True) -> dict[str, Any]:
    """在已 init 的 Store 上清理；``apply=False`` 只报告不写入。"""
    scope = " WHERE task_id=?" if task_id else ""
    args: tuple[Any, ...] = (task_id,) if task_id else ()
    rows = [dict(r) for r in await store._fetchall(
        "SELECT * FROM findings" + scope + " ORDER BY id", args)]
    plan = plan_cleanup(rows)
    applied = 0
    if apply:
        ts = now()
        async with store._write_lock:
            for item in plan["plans"]:
                update = {k: v for k, v in item["update"].items()
                          if k in _UPDATABLE_COLUMNS}
                if not update:
                    continue
                cols = ", ".join(f"{k}=?" for k in update)
                await store.db.execute(
                    "UPDATE findings SET " + cols + ", updated_at=? WHERE id=?",
                    (*update.values(), ts, int(item["id"])))
                applied += 1
            await store.db.commit()
        for item in plan["false_positives"]:
            with contextlib.suppress(Exception):
                await store.add_activity(
                    item["task_id"], 0, 0, "system",
                    "误报清理：敏感字段自动候选判为 discarded",
                    f"#{item['id']} {item['why']}（{','.join(item['signals'])}）；"
                    f"受影响端点 {item['endpoints_before']} → {item['endpoints_after']}",
                    kind="system")
        if plan["endpoint_cleanup"]:
            with contextlib.suppress(Exception):
                sample = "；".join(
                    f"#{p['id']} 移除 {p['dropped']}"
                    for p in plan["endpoint_cleanup"][:12] if p["dropped"])
                if sample:
                    await store.add_activity(
                        (task_id or plan["endpoint_cleanup"][0]["task_id"]), 0, 0,
                        "system", "端点清理：移除 junk/非本 finding 端点",
                        sample[:900], kind="system")
    return {**plan, "applied": bool(applied and apply),
            "applied_count": applied if apply else 0}


async def _run_cleanup_on_path(db_path: Path, *, task_id: str = "") -> dict[str, Any]:
    """完整执行：raw before → Store.init（含状态修复）→ 清理 → raw after。"""
    from qsight.db.store import Store

    before_rows = read_finding_rows(db_path, task_id)
    store = Store(Path(db_path).resolve())
    await store.init()
    try:
        result = await cleanup_store(store, task_id, apply=True)
    finally:
        await store.close()
    after_rows = read_finding_rows(db_path, task_id)
    before_state = {int(r["id"]): (str(r.get("verify_state") or ""),
                                   str(r.get("affected_endpoints") or "[]"))
                    for r in before_rows}
    state_changes: list[dict[str, Any]] = []
    for r in after_rows:
        fid = int(r["id"])
        b = before_state.get(fid)
        if not b:
            continue
        cur = (str(r.get("verify_state") or ""), str(r.get("affected_endpoints") or "[]"))
        if b != cur:
            state_changes.append({
                "id": fid, "task_id": str(r.get("task_id") or ""),
                "title": str(r.get("title") or "")[:120],
                "verify_state": [b[0], cur[0]],
                "affected_endpoints_changed": b[1] != cur[1],
            })
    return {
        "before": summarize_rows(before_rows),
        "after": summarize_rows(after_rows),
        "state_changes": state_changes,
        "false_positives": result["false_positives"],
        "endpoint_cleanup": result["endpoint_cleanup"],
        "identity_backfills": result["identity_backfills"],
        "plans": result["plans"],
        "counts": result["counts"],
        "applied": bool(result.get("applied")),
        "applied_count": int(result.get("applied_count") or 0),
        "changed": bool(state_changes or result["applied_count"]),
    }


async def cleanup_database(
    db_path: Path | str, *, apply: bool = False, backup: bool = True,
    backup_root: Path | str | None = None, task_id: str = "",
    keep_copy: bool = False,
) -> dict[str, Any]:
    """CLI/helper 入口。默认 audit 在临时快照上模拟，不写源库。"""
    src = Path(db_path).resolve()
    if not src.is_file():
        return {"ok": False, "error": f"DB 不存在：{src}"}
    task_id = str(task_id or "").strip()
    if apply:
        backup_info = (backup_database(src, backup_root=backup_root,
                                       label="docs360_finding_cleanup")
                       if backup else None)
        result = await _run_cleanup_on_path(src, task_id=task_id)
        result.update({"ok": True, "db": str(src), "mode": "apply", "applied": True,
                       "simulated": False, "backup": backup_info})
        return result
    tmp_ctx: Any = None
    try:
        if keep_copy:
            tmp_ctx = tempfile.mkdtemp(prefix="qsight_finding_cleanup_audit_")
            copy_dir = Path(tmp_ctx)
        else:
            tmp_ctx = tempfile.TemporaryDirectory(
                prefix="qsight_finding_cleanup_audit_")
            copy_dir = Path(tmp_ctx.name)
        copy_info = _copy_sqlite(src, copy_dir / "qsight.db")
        result = await _run_cleanup_on_path(Path(copy_info["path"]), task_id=task_id)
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


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="docs/360 存量 finding 清理：junk endpoints / 自动敏感字段误报")
    parser.add_argument("action", nargs="?", choices=["audit", "apply"], default="audit",
                        help="audit=在临时快照模拟（默认）；apply=写 --db（默认先备份）")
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
                        help="audit 时保留临时快照")
    parser.add_argument("--quiet", action="store_true", help="不打印 JSON 到 stdout")
    args = parser.parse_args(argv)
    apply = bool(args.apply or args.action == "apply")
    db_path = Path(args.db).resolve()
    if not db_path.is_file():
        print(json.dumps({"ok": False, "error": f"DB 不存在：{db_path}"},
                         ensure_ascii=False, indent=2))
        return 2
    try:
        summary = asyncio.run(cleanup_database(
            db_path, apply=apply, backup=not args.no_backup,
            backup_root=(args.backup_root or None), task_id=args.task_id,
            keep_copy=bool(args.keep_copy and not apply)))
    except Exception as exc:                               # noqa: BLE001
        summary = {"ok": False, "db": str(db_path),
                   "mode": "apply" if apply else "audit",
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
