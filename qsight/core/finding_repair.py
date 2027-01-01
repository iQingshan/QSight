"""docs/327 存量数据整改：重复 finding 合并 + 评估类旧任务按完成门禁复核。

这次整改（2026-12-17，库 ``data/qsight.db``）只做两类事：

1. 用 ``store.merge_findings`` 把已确认同根因的重复 finding 并入
   ``verified + proof_level>=3 + evidence_quotes 非空`` 的较优 canonical 行：
   ``#236 -> #238``、``#239 -> #240``；
2. 用当前的 ``engagement.assessment_completion_gate`` 重新评估两个旧的评估任务：
   - T2 ``t_1a282b49ba3``：合并后只剩 low；原库没有任务级 report，
     门禁要求“未发现高/中危 + 覆盖/缺口”声明 → 依据库内已有 finding/覆盖台账
     确定性补录一份任务级报告（不调用模型、不发起新探测）；
   - T3 ``t_1a282c256d5``：#241 medium **candidate** 未达到 verified+proof，
     门禁不通过 → 任务由 ``done / goals_proven`` 改为
     ``stopped / needs_review``（``error`` 写明门禁原因），finding 本身不动。

幂等性：每个动作都先读现状，只有“尚未生效”才写库。第二次运行不产生任何
行级变更。CLI 默认 dry-run（在临时副本上执行），``--apply`` 才写真实库，且写前
必先用 SQLite online backup 做一致性备份。

用法::

    python -m qsight.core.finding_repair --db data/qsight.db --apply
    python -m qsight.core.finding_repair --db data/qsight.db            # dry-run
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

T2_LOW_ONLY_TASK_ID = "t_1a282b49ba3"
T3_MEDIUM_CANDIDATE_TASK_ID = "t_1a282c256d5"

#: (task_id, duplicate_id, canonical_id)。canonical 由 :func:`canonical_key` 从
#: 两条 verified+proof 行里选较优者：影响级别 > proof 引用流量/引文/报告完整度。
DEFAULT_MERGES: tuple[tuple[str, int, int], ...] = (
    ("t_1a2826c2dd3", 236, 238),
    (T2_LOW_ONLY_TASK_ID, 239, 240),
)
DEFAULT_LOW_ONLY_TASK_IDS: tuple[str, ...] = (T2_LOW_ONLY_TASK_ID,)
DEFAULT_GATE_REVIEW_TASK_IDS: tuple[str, ...] = (T3_MEDIUM_CANDIDATE_TASK_ID,)

NEEDS_REVIEW_REASON = "needs_review"
MERGE_NOTE = "存量整改 docs/327：同根因重复 finding 合并"
REPORT_MARKER = "<!-- qsight:finding-repair-327:assessment-report:v1 -->"
REPORT_TAGS = ["report", "deliverable", "finding-repair-327"]

_HIGH_MEDIUM = {"critical", "high", "medium"}
_IMPACT_RANK = {"suspected": 0, "vulnerable": 1, "impact-proven": 2}
_MERGED_INTO_RE = re.compile(r"\[已并入 #(\d+)\]")


class RemediationError(RuntimeError):
    """数据与整改前提不符时抛错，绝不猜测/覆盖。"""


# --------------------------------------------------------------------------- #
# canonical 选择
# --------------------------------------------------------------------------- #
def _int_refs(raw: Any) -> list[int]:
    if isinstance(raw, (list, tuple)):
        values = raw
    else:
        try:
            values = json.loads(str(raw or "[]"))
        except (TypeError, ValueError):
            values = []
    if not isinstance(values, list):
        return []
    out: list[int] = []
    for value in values:
        try:
            out.append(int(value))
        except (TypeError, ValueError):
            continue
    return out


def canonical_key(row: dict[str, Any]) -> tuple:
    """“最可信的那一行”的排序键（越大越优）。

    先看是否真 verified+proof，再看 proof_level、影响级别证据、绑定的真实流量数、
    evidence_quotes、报告与证据完整度；全相等时保留较早的一行。
    """
    from qsight.core import proof_gate

    return (
        1 if proof_gate.verified_with_proof(row) else 0,
        int(row.get("proof_level") or 0),
        _IMPACT_RANK.get(str(row.get("impact_state") or "").strip().lower(), -1),
        len(set(_int_refs(row.get("traffic_refs")))),
        len(str(row.get("evidence_quotes") or "").strip()),
        len(str(row.get("report") or "").strip()),
        len(str(row.get("evidence") or "").strip()),
        -int(row.get("id") or 0),
    )


def choose_canonical(rows: Sequence[dict[str, Any]]) -> dict[str, Any]:
    if not rows:
        raise ValueError("no candidate rows")
    return max(rows, key=canonical_key)


# --------------------------------------------------------------------------- #
# 备份
# --------------------------------------------------------------------------- #
def backup_sqlite(db_path: Path | str, *, backup_root: Path | str | None = None) -> dict[str, Any]:
    """SQLite online backup（包含 WAL 中已提交内容）到独立快照文件。

    返回 ``{path, dir, bytes, sha256, integrity_check, counts}``；不修改源库。
    """
    src_path = Path(db_path).resolve()
    if not src_path.is_file():
        raise FileNotFoundError(src_path)
    root = Path(backup_root).resolve() if backup_root else src_path.parent
    root.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d_%H%M%S")
    out_dir = root / f"backup_{stamp}_before_finding_repair_327"
    suffix = 1
    while out_dir.exists():
        suffix += 1
        out_dir = root / f"backup_{stamp}_before_finding_repair_327_{suffix}"
    out_dir.mkdir(parents=True)
    dst_path = out_dir / "qsight.db"
    src = sqlite3.connect(str(src_path), timeout=30.0)
    dst = sqlite3.connect(str(dst_path))
    try:
        with dst:
            src.backup(dst, pages=512, sleep=0.05)
        dst.execute("PRAGMA journal_mode=DELETE")
        integrity = str(dst.execute("PRAGMA integrity_check").fetchone()[0])
        tables = [str(r[0]) for r in dst.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
        counts = {name: int(dst.execute(f'SELECT COUNT(*) FROM "{name}"').fetchone()[0])
                  for name in tables}
        dst.commit()
    finally:
        src.close()
        dst.close()
    if integrity != "ok":
        raise RemediationError(f"备份 integrity_check 失败：{integrity}")
    info = {
        "path": str(dst_path),
        "dir": str(out_dir),
        "bytes": dst_path.stat().st_size,
        "sha256": hashlib.sha256(dst_path.read_bytes()).hexdigest(),
        "integrity_check": integrity,
        "counts": counts,
    }
    (out_dir / "backup_manifest.json").write_text(
        json.dumps(info, ensure_ascii=False, indent=2), encoding="utf-8")
    return info


# --------------------------------------------------------------------------- #
# DB 读取小工具
# --------------------------------------------------------------------------- #
async def _raw_finding(store: Any, finding_id: int) -> dict[str, Any] | None:
    row = await store._fetchone("SELECT * FROM findings WHERE id=?", (int(finding_id),))
    return dict(row) if row else None


async def _task_findings(store: Any, task_id: str, *, include_merged: bool = True) -> list[dict[str, Any]]:
    rows = await store._fetchall("SELECT * FROM findings WHERE task_id=? ORDER BY id", (task_id,))
    out = [dict(r) for r in rows or []]
    if not include_merged:
        out = [r for r in out if str(r.get("status") or "").strip().lower() != "merged"]
    return out


async def _blocked_hot(store: Any, task_id: str) -> list[dict[str, Any]]:
    """与 assessment_completion_gate 同口径：未达到 verified+proof 且非否定的高/中危。"""
    from qsight.core import engagement, proof_gate

    rows = await _task_findings(store, task_id, include_merged=False)
    blocked: list[dict[str, Any]] = []
    for row in rows:
        if str(row.get("severity") or "").strip().lower() not in _HIGH_MEDIUM:
            continue
        if proof_gate.verified_with_proof(row):
            continue
        state = str(row.get("verify_state") or "candidate").strip().lower()
        if state in engagement._NEGATIVE_VERIFY_STATES:
            continue
        blocked.append(row)
    return blocked


def _finding_summary(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": int(row["id"]),
        "task_id": row.get("task_id"),
        "status": row.get("status"),
        "severity": row.get("severity"),
        "verify_state": row.get("verify_state"),
        "impact_state": row.get("impact_state"),
        "proof_level": row.get("proof_level"),
        "traffic_refs": _int_refs(row.get("traffic_refs")),
        "evidence_quotes_chars": len(str(row.get("evidence_quotes") or "")),
        "report_chars": len(str(row.get("report") or "")),
    }


def _task_state(task: dict[str, Any]) -> dict[str, Any]:
    return {key: task.get(key) for key in ("status", "terminal_reason", "error", "finished_at", "updated_at")}


# --------------------------------------------------------------------------- #
# 1) 合并重复 finding
# --------------------------------------------------------------------------- #
async def _merge_one(store: Any, task_id: str, duplicate_id: int, canonical_id: int) -> dict[str, Any]:
    from qsight.core import proof_gate

    canonical = await _raw_finding(store, canonical_id)
    duplicate = await _raw_finding(store, duplicate_id)
    base: dict[str, Any] = {
        "task_id": task_id, "canonical_id": int(canonical_id), "duplicate_id": int(duplicate_id),
    }
    if canonical is None or duplicate is None:
        raise RemediationError(f"finding 不存在：canonical=#{canonical_id} duplicate=#{duplicate_id}")
    if canonical.get("task_id") != task_id or duplicate.get("task_id") != task_id:
        raise RemediationError(
            f"task 不匹配：期望 {task_id}，#{canonical_id}={canonical.get('task_id')}，"
            f"#{duplicate_id}={duplicate.get('task_id')}")
    if str(duplicate.get("status") or "").strip().lower() == "merged":
        if f"[已并入 #{int(canonical_id)}]" in str(duplicate.get("verify_note") or ""):
            return {**base, "action": "already_merged", "changed": False,
                    "canonical": _finding_summary(canonical), "duplicate": _finding_summary(duplicate)}
        raise RemediationError(
            f"#{duplicate_id} 已被并入其它 finding，verify_note 未指向 #{canonical_id}，拒绝重复合并")
    if str(canonical.get("status") or "").strip().lower() == "merged":
        raise RemediationError(f"canonical #{canonical_id} 自身已是 merged，拒绝合并")
    if not proof_gate.verified_with_proof(canonical):
        raise RemediationError(f"canonical #{canonical_id} 不是 verified+proof 支撑的行，不能作为 canonical")
    if canonical_key(duplicate) > canonical_key(canonical):
        raise RemediationError(
            f"canonical 选择可疑：#{canonical_id} key={canonical_key(canonical)} "
            f"< #{duplicate_id} key={canonical_key(duplicate)}")
    before = {"canonical": _finding_summary(canonical), "duplicate": _finding_summary(duplicate)}
    result = await store.merge_findings(
        task_id, int(canonical_id), [int(duplicate_id)], note=MERGE_NOTE)
    after_canonical = await _raw_finding(store, canonical_id)
    after_duplicate = await _raw_finding(store, duplicate_id)
    if not after_canonical or not after_duplicate:
        raise RemediationError("merge_findings 后无法读回 finding")
    if str(after_duplicate.get("status") or "").lower() != "merged" or \
            f"[已并入 #{int(canonical_id)}]" not in str(after_duplicate.get("verify_note") or ""):
        raise RemediationError(f"merge_findings 未把 #{duplicate_id} 标为并入 #{canonical_id}")
    if not proof_gate.verified_with_proof(after_canonical):
        raise RemediationError(f"merge 后 canonical #{canonical_id} 不再 verified+proof")
    return {**base, "action": "merged", "changed": True, "before": before,
            "merge_result": result, "canonical": _finding_summary(after_canonical),
            "duplicate": _finding_summary(after_duplicate)}


# --------------------------------------------------------------------------- #
# 2) T2 low-only：确定性补录任务级报告
# --------------------------------------------------------------------------- #
def _workspace_report_path(task: dict[str, Any], workspace_root: Path) -> Path | None:
    raw = str(task.get("workspace") or "").strip()
    if not raw:
        return None
    base = workspace_root.resolve()
    candidate = Path(raw)
    if not candidate.is_absolute():
        candidate = base / candidate
    try:
        candidate = candidate.resolve()
        candidate.relative_to(base)
    except (OSError, ValueError):
        return None
    return candidate / "report.md"


def _write_report_md(task: dict[str, Any], body: str, workspace_root: Path | None) -> str:
    """与 generate_task_report 一致落盘 workspace/report.md；不覆盖已有他人生成物。"""
    if workspace_root is None:
        return ""
    path = _workspace_report_path(task, workspace_root)
    if path is None:
        return ""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            previous = path.read_text(encoding="utf-8", errors="ignore")
            if REPORT_MARKER not in previous:
                return ""                      # 不覆盖已有的模型/人工报告
        path.write_text(body, encoding="utf-8")
        return str(path)
    except OSError:
        return ""


async def build_assessment_report(store: Any, task_id: str, *, supplement: bool = False) -> str:
    """根据库内既有 finding、验证状态与覆盖台账，确定性生成 docs/327 报告正文。

    只陈述库内可核对的事实：不调用模型、不新增探测、不改 finding 验证状态。
    """
    from qsight.core import engagement
    from qsight.reports.generator import _assessment_report_section

    task = await store.get_task(task_id)
    rows = await _task_findings(store, task_id)
    active = [r for r in rows if str(r.get("status") or "").strip().lower() != "merged"]
    merged = [r for r in rows if str(r.get("status") or "").strip().lower() == "merged"]
    counts = Counter(str(r.get("severity") or "").strip().lower() for r in active)
    hot = [r for r in active if str(r.get("severity") or "").strip().lower() in _HIGH_MEDIUM]
    confirmed_hot = [r for r in hot if proof_gate_ok(r)]
    if confirmed_hot:
        # 正常情况下 gate 已通过，不会走补录；保守拒绝生成互相矛盾的“无高危”声明。
        raise RemediationError(f"任务存在已确认的高/中危 finding，不能生成 low-only 报告：{task_id}")
    scope = task.get("scope")
    if isinstance(scope, (list, tuple)):
        scope_text = "、".join(str(x) for x in scope)
    else:
        scope_text = str(scope or "")

    lines: list[str] = [REPORT_MARKER, ""]
    if supplement:
        lines += [
            "# 漏洞评估报告补充声明（存量整改 docs/327）",
            "",
            "> 原任务级报告保留了正文，但缺少 docs/327 完成门禁要求的显式声明。本节由 "
            "`qsight.core.finding_repair` **依据数据库已有 finding、验证记录与覆盖台账确定性补充**，"
            "未发起新探测、未调用模型、未改写 finding 的验证状态。",
            "",
        ]
    else:
        lines += [
            "# 漏洞评估报告（存量整改补录）",
            "",
            "> 本报告由 `qsight.core.finding_repair` 在 docs/327 存量整改中**依据数据库已有 finding、"
            "验证记录与覆盖台账确定性补录**；未发起新探测、未调用模型、未改写 finding 的验证状态。",
            "",
        ]
    lines += [
        f"- 任务 ID：`{task_id}`",
        f"- 范围：{scope_text or '（未记录）'}",
        "- 补录原因：任务以 `done / goals_proven` 收口时缺少任务级评估报告；当前门禁要求 "
        "low-only 评估的报告必须显式声明“未发现高/中危”，并列出覆盖范围与未覆盖/未验证缺口。",
        "",
        "## 1. 高/中危结论",
        "",
    ]
    if hot:
        lines += [
            "本次评估台账中的高/中危 finding 均为已证伪/丢弃（not_reproduced/discarded 等否定状态），"
            "**未发现已确认的高/中危漏洞**；没有 verified+proof 的 critical/high/medium finding。",
        ]
    elif active:
        lines += [
            "**未发现高/中危漏洞。** 当前任务有效 finding 中没有 critical / high / medium 条目，"
            "已登记的严重级别为：" + "、".join(f"{k or 'unknown'} {v} 条" for k, v in sorted(counts.items())) + "。",
        ]
    else:
        lines += [
            "**未发现高/中危漏洞。** 当前任务没有已登记的 finding（既无已确认高/中危，也无未验证高/中危候选）。",
        ]
    lines += [
        "",
        "> 限定：以上只描述本次评估已登记的 finding，不代表目标已经被完整覆盖；未测入口/未试维度等 "
        "覆盖缺口见第 3 节。低危 finding 不因本报告而升级为高/中危。",
        "",
        "## 2. 已登记的 finding（库内现状）",
        "",
    ]
    for row in active:
        refs = _int_refs(row.get("traffic_refs"))
        lines.append(
            f"- **#{int(row['id'])} [{str(row.get('severity') or '').lower()}]** "
            f"{str(row.get('title') or '').strip()} — verify_state=`{row.get('verify_state')}`，"
            f"proof_level={int(row.get('proof_level') or 0)}，impact_state=`{row.get('impact_state')}`；"
            f"traffic_refs={refs}；evidence_quotes={len(str(row.get('evidence_quotes') or '').strip())} 字符。"
            " 该 finding 的原始证据、复现步骤、单条 finding 报告（含修复建议）见 findings 表对应行，未改写。")
    if not active:
        lines.append("- （无）")
    if merged:
        lines += ["", "已并入 canonical 的重复 finding（`status=merged`，仅留痕，不再作为独立 finding 计数或报告）：", ""]
        for row in merged:
            match = _MERGED_INTO_RE.search(str(row.get("verify_note") or ""))
            target = f" → 并入 #{match.group(1)}" if match else ""
            lines.append(
                f"- #{int(row['id'])}{target}：{str(row.get('title') or '').strip()}"
                "（原始证据/report 仍留在 merged 行，不拼接进 canonical 报告）")
    lines += ["", await _assessment_report_section(store, task_id, active), ""]
    return "\n".join(lines)


def proof_gate_ok(row: dict[str, Any]) -> bool:
    from qsight.core import proof_gate

    return proof_gate.verified_with_proof(row)


async def _ensure_low_only_report(store: Any, task_id: str, *, workspace_root: Path | None) -> dict[str, Any]:
    from qsight.core import engagement

    ok, why = await engagement.assessment_completion_gate(store, task_id)
    entry: dict[str, Any] = {"task_id": task_id, "gate_before": {"ok": ok, "why": why}, "actions": []}
    if ok:
        return entry
    blocked = await _blocked_hot(store, task_id)
    if blocked:
        # 有未验证高/中危：不能写“未发现高/中危”，只能转人工复核（由调用方处理）。
        entry["blocked_hot"] = [f"#{int(r['id'])} {r.get('severity')}/{r.get('verify_state')}" for r in blocked]
        return entry
    task = await store.get_task(task_id)
    existing = await engagement.task_report_text(store, task_id)
    supplement = bool(existing.strip())
    body = await build_assessment_report(store, task_id, supplement=supplement)
    body = body[:20000]
    title_prefix = "报告补充" if supplement else "报告"
    title = f"{title_prefix}：{(task.get('title') or task_id)[:40]}（存量整改 docs/327 补录）"
    kid = await store.add_knowledge(
        title=title[:300], body=body, kind="report", tags=list(REPORT_TAGS), task_id=task_id)
    report_path = ""
    if not supplement:
        report_path = _write_report_md(task, body, workspace_root)
    seq = await store.add_activity(
        task_id, 0, 0, "system", "存量整改：补齐评估任务报告",
        f"新增 knowledge#{kid}（kind=report，{len(body)} 字符）：显式声明未发现高/中危漏洞并列出覆盖与缺口；"
        "依据既有 finding 与覆盖台账确定性生成，未调用模型、未发起新探测。",
        kind="system")
    ok2, why2 = await engagement.assessment_completion_gate(store, task_id)
    entry["actions"].append({
        "action": "add_supplement_report" if supplement else "add_report", "changed": True,
        "knowledge_id": kid, "chars": len(body), "report_path": report_path,
        "activity_rowid": seq, "gate_after_write": {"ok": ok2, "why": why2},
    })
    entry["gate_after_write"] = {"ok": ok2, "why": why2}
    return entry


# --------------------------------------------------------------------------- #
# 3) 门禁未过的旧 done 任务：转 stopped / needs_review（不改 finding）
# --------------------------------------------------------------------------- #
async def _mark_needs_review(store: Any, task_id: str, why: str) -> dict[str, Any]:
    task = await store.get_task(task_id)
    # 这段文本必须是“当前任务状态无关”的常量式表述：第一次整改后 status 已是
    # stopped/needs_review，重跑时若还引用旧 status 拼 error 会误判成需要再写一次。
    error_text = (
        f"{why}｜存量整改 docs/327：按当前完成门禁，done/goals_proven 收口不成立，转人工复核；"
        "未修改任何 finding 的 verify_state/impact_state/proof_level。"
    )[:4000]
    changed = False
    status_or_reason_changed = (
        task.get("status") != "stopped" or task.get("terminal_reason") != NEEDS_REVIEW_REASON)
    if status_or_reason_changed:
        # 用 store API：写 status / terminal_reason，并把 finished_at 更新为本次整改时间
        await store.set_task_status(task_id, "stopped", reason=NEEDS_REVIEW_REASON)
        changed = True
    if str(task.get("error") or "") != error_text:
        await store._exec("UPDATE tasks SET error=? WHERE id=?", (error_text, task_id))
        changed = True
    activity_rowid = 0
    if changed:
        activity_rowid = await store.add_activity(
            task_id, 0, 0, "system", "存量整改：评估完成门禁未通过，转人工复核",
            f"{why}；原 {task.get('status')}/{task.get('terminal_reason')} → stopped/{NEEDS_REVIEW_REASON}。"
            "需独立复核该高/中危 finding（或按新证据重跑）；本次不改 finding 状态。",
            kind="system")
    return {
        "action": "mark_needs_review", "changed": changed,
        "before": _task_state(task), "after": _task_state(await store.get_task(task_id)),
        "activity_rowid": activity_rowid,
    }


async def _remediate_gate_task(store: Any, task_id: str, *, workspace_root: Path | None) -> dict[str, Any]:
    from qsight.core import engagement

    task = await store.get_task(task_id)
    ok, why = await engagement.assessment_completion_gate(store, task_id)
    entry: dict[str, Any] = {"task_id": task_id, "gate_before": {"ok": ok, "why": why}, "actions": []}
    if ok:
        entry["gate_after"] = {"ok": True, "why": why}
        return entry
    entry.update(await _ensure_low_only_report(store, task_id, workspace_root=workspace_root))
    ok2, why2 = await engagement.assessment_completion_gate(store, task_id)
    if ok2:
        entry["gate_after"] = {"ok": True, "why": why2}
        return entry
    # 补录后仍不满足（例如存在未验证高/中危）：不能保留 done/goals_proven
    mark = await _mark_needs_review(store, task_id, why2)
    entry["actions"].append(mark)
    entry["gate_after"] = {"ok": False, "why": why2}
    return entry


async def _review_if_gate_failed(store: Any, task_id: str) -> dict[str, Any]:
    from qsight.core import engagement

    task = await store.get_task(task_id)
    ok, why = await engagement.assessment_completion_gate(store, task_id)
    entry: dict[str, Any] = {"task_id": task_id, "gate_before": {"ok": ok, "why": why}, "actions": []}
    if ok:
        entry["gate_after"] = {"ok": True, "why": why}
        return entry
    # 如果任务仍被标成成功收尾（done 且 goals_proven 等），按门禁改为 needs_review。
    # 已经是 stopped/needs_review（上次整改已处理）时 _mark_needs_review 是幂等 no-op。
    mark = await _mark_needs_review(store, task_id, why)
    entry["actions"].append(mark)
    entry["gate_after"] = {"ok": False, "why": why}
    return entry


# --------------------------------------------------------------------------- #
# 顶层入口
# --------------------------------------------------------------------------- #
def _parse_merge_spec(value: str) -> tuple[str, int, int]:
    """Parse one ``TASK:DUP:CANON`` merge selector.

    The old script baked incident task/finding ids into ``DEFAULT_MERGES``.
    Operators now pass the same tuple explicitly, e.g.
    ``--merge t_abc:236:238`` (``#`` prefixes are tolerated).
    """

    parts = [p.strip().lstrip("#") for p in str(value or "").split(":")]
    if len(parts) != 3 or not parts[0]:
        raise ValueError(f"invalid --merge value: {value!r} (expected TASK:DUP:CANON)")
    try:
        duplicate_id, canonical_id = int(parts[1]), int(parts[2])
    except ValueError as exc:
        raise ValueError(f"invalid --merge ids: {value!r}") from exc
    if duplicate_id <= 0 or canonical_id <= 0 or duplicate_id == canonical_id:
        raise ValueError(f"invalid --merge ids: {value!r}")
    return parts[0], duplicate_id, canonical_id


async def remediate_store(
    store: Any,
    *,
    merges: Iterable[tuple[str, int, int]] = DEFAULT_MERGES,
    low_only_task_ids: Iterable[str] = DEFAULT_LOW_ONLY_TASK_IDS,
    gate_review_task_ids: Iterable[str] = DEFAULT_GATE_REVIEW_TASK_IDS,
    workspace_root: Path | None = None,
) -> dict[str, Any]:
    """在已初始化的 Store 上执行整改；幂等。返回 JSON-able 摘要。"""
    from qsight.core import engagement

    report: dict[str, Any] = {"merges": [], "tasks": {}, "changed": False}
    for task_id, duplicate_id, canonical_id in merges:
        item = await _merge_one(store, str(task_id), int(duplicate_id), int(canonical_id))
        report["merges"].append(item)
        report["changed"] = report["changed"] or bool(item.get("changed"))
    done_tasks: set[str] = set()
    for task_id in low_only_task_ids:
        if task_id in done_tasks:
            continue
        done_tasks.add(task_id)
        task = await store.get_task(task_id)
        entry = await _remediate_gate_task(store, str(task_id), workspace_root=workspace_root)
        entry["task_mode"] = task.get("mode")
        entry["task_after"] = _task_state(await store.get_task(task_id))
        report["tasks"][str(task_id)] = entry
        report["changed"] = report["changed"] or any(a.get("changed") for a in entry["actions"])
    for task_id in gate_review_task_ids:
        if task_id in done_tasks:
            continue
        done_tasks.add(task_id)
        task = await store.get_task(task_id)
        entry = await _review_if_gate_failed(store, str(task_id))
        entry["task_mode"] = task.get("mode")
        entry["task_after"] = _task_state(await store.get_task(task_id))
        report["tasks"][str(task_id)] = entry
        report["changed"] = report["changed"] or any(a.get("changed") for a in entry["actions"])
    # 最终 gate 复核留证
    report["gate_after"] = {}
    for task_id in list(report["tasks"]):
        ok, why = await engagement.assessment_completion_gate(store, task_id)
        report["gate_after"][task_id] = {"ok": ok, "why": why}
    return report


async def remediate_database(db_path: Path | str, **kwargs: Any) -> dict[str, Any]:
    """打开 Store、执行、关闭（调用方负责需要时先备份）。"""
    from qsight.db.store import Store

    store = Store(Path(db_path).resolve())
    await store.init()
    try:
        return await remediate_store(store, **kwargs)
    finally:
        await store.close()


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="docs/327 存量 finding 合并与评估门禁整改")
    parser.add_argument("--db", default="data/qsight.db", help="SQLite 库路径")
    parser.add_argument("--apply", action="store_true", help="写入 --db；不加则只在临时副本上 dry-run")
    parser.add_argument("--summary-out", default="", help="把 JSON 摘要另存到该文件")
    parser.add_argument(
        "--merge", action="append", default=None, metavar="TASK:DUP:CANON",
        help="显式重复 finding 合并项，可重复。给出任一显式选择参数后不再自动使用默认清单。")
    parser.add_argument(
        "--low-only-task", action="append", default=None, metavar="TASK",
        help="按评估门禁复核的 low-only 任务，可重复")
    parser.add_argument(
        "--gate-review-task", action="append", default=None, metavar="TASK",
        help="仅按完成门禁复核（不补报告）的任务，可重复")
    parser.add_argument(
        "--defaults", action="store_true",
        help="显式使用内置历史默认清单（与 --merge/--low-only-task/--gate-review-task 同时给出时追加）")
    return parser


def _selection_from_args(args: argparse.Namespace) -> dict[str, Any]:
    """Resolve CLI selectors without mutating the module defaults.

    With no selector flags the legacy incident list is used (backward
    compatible).  Any explicit selector replaces the defaults for all three
    categories unless ``--defaults`` is also passed.
    """

    explicit = (
        args.merge is not None
        or args.low_only_task is not None
        or args.gate_review_task is not None
    )
    use_defaults = bool(args.defaults) or not explicit
    merges: list[tuple[str, int, int]] = []
    low_only: list[str] = []
    gate_review: list[str] = []
    if use_defaults:
        merges.extend(DEFAULT_MERGES)
        low_only.extend(DEFAULT_LOW_ONLY_TASK_IDS)
        gate_review.extend(DEFAULT_GATE_REVIEW_TASK_IDS)
    for raw in args.merge or []:
        merges.append(_parse_merge_spec(raw))
    for raw in args.low_only_task or []:
        task_id = str(raw or "").strip()
        if not task_id:
            raise ValueError("--low-only-task requires a task id")
        low_only.append(task_id)
    for raw in args.gate_review_task or []:
        task_id = str(raw or "").strip()
        if not task_id:
            raise ValueError("--gate-review-task requires a task id")
        gate_review.append(task_id)
    return {"merges": tuple(merges), "low_only_task_ids": tuple(low_only),
            "gate_review_task_ids": tuple(gate_review)}


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    db_path = Path(args.db).resolve()
    if not db_path.is_file():
        print(json.dumps({"ok": False, "error": f"DB 不存在：{db_path}"}, ensure_ascii=False))
        return 2
    summary: dict[str, Any] = {"ok": True, "db": str(db_path), "mode": "apply" if args.apply else "dry-run"}
    try:
        selection = _selection_from_args(args)
        summary["selection"] = {
            "merges": [list(x) for x in selection["merges"]],
            "low_only_task_ids": list(selection["low_only_task_ids"]),
            "gate_review_task_ids": list(selection["gate_review_task_ids"]),
        }
        if args.apply:
            summary["backup"] = backup_sqlite(db_path)
            summary["result"] = asyncio.run(remediate_database(
                db_path, workspace_root=db_path.parent.parent, **selection))
        else:
            with tempfile.TemporaryDirectory(prefix="qsight_repair_dry_") as tmp:
                copy_info = backup_sqlite(db_path, backup_root=tmp)
                summary["copy"] = {"path": copy_info["path"]}
                summary["result"] = asyncio.run(remediate_database(
                    copy_info["path"], **selection))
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
