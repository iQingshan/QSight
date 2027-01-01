"""评估类任务终稿报告：停止 / 超时 / 收尾时自动生成（docs/348、docs/350）。

为什么需要它
------------
评估任务（``mode=assessment``，不是 flag 任务）的成功标准不是拿到 flag，而是：

* 高/中危 finding 有报告；
* 输出证据索引、修复建议和未确认缺口；
* 不要求 flag。

但此前只有手动调用 ``generate_task_report`` 才会出任务级报告：用户停止
（``user_stop``）、``wrapup``、超时、正常终态收口都不会留下完整交付物，
未验证的 candidate 更可能在一份空报告里被误读成"没问题"。

这个模块做的是**确定性的终稿兜底**：
* 只读数据库（findings / 验证状态 / proof / 覆盖台账 / 流水），不调用模型、
  不发起新探测、不改写任何 finding 的 verify_state / proof / impact_state；
* candidate / suspect 永远只作为未验证缺口列出，绝不写成 verified / 已确认；
* 幂等：每个评估任务只自动生成一份终稿（knowledge 标签 ``assessment-final``）。

入口：``finalize_assessment_report(store, task_id, reason=...)``。
接线：``Manager.stop`` / ``TaskRunner.stop`` / ``TaskRunner.start`` 的超时与失败
分支 / ``TaskRunner._settle`` 的终态分支。

docs/351：终稿默认追加通用 Engagement 账本（覆盖 / 缺口 / 基础设施 / 结果），
可用 ``include_engagement_ledger=False`` 关闭或传入已构建的 ``engagement_ledger``；
章节已存在时幂等不重复，账本构建失败只降级为空章节、不影响既有终稿。
"""

from __future__ import annotations

import contextlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

FINAL_REPORT_MARKER = "<!-- qsight:assessment-final-report:v1 -->"
FINAL_REPORT_TAG = "assessment-final"
FINAL_REPORT_TITLE_PREFIX = "评估终稿报告"
#: 模板兜底报告的标记/标签（docs/358 P2：汇总失败用模板兜底，可被 retry 升级）。
FALLBACK_REPORT_MARKER = "<!-- qsight:assessment-final-fallback:v1 -->"
FINAL_REPORT_FALLBACK_TAG = "assessment-final-fallback"
#: 运行中门禁前置报告（low-only）：在 goals_done 之前确定性登记，用于打破
#: “任务级报告只在终态 finalize 生成、完成门禁却要求报告”的循环依赖。
#: 与终稿 tag 分开，终态 finalize 仍会生成/刷新正式终稿。
RUNTIME_REPORT_TAG = "assessment-runtime"
RUNTIME_REPORT_TITLE_PREFIX = "评估任务级报告"
#: 终态优先报告状态：按任务存 settings（不新增 tasks 列/迁移）。
REPORT_STATE_KEY = "task.report.{task_id}"

_HIGH_MEDIUM = ("critical", "high", "medium")
_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_NEGATIVE_STATES = {
    "not_reproduced", "not-reproduced", "notreproduced", "discarded", "false_positive",
    "false-positive", "invalid", "refuted", "rejected",
}

_REASON_LABELS = {
    "goals_proven": "目标达成，正常收尾",
    "goals_unmet": "收尾（目标未全部证明）",
    "user_stop": "用户手动停止",
    "stopped_by_user": "用户手动停止",
    "timeout": "任务超时",
    "wrapup": "预算收敛（wrapup）",
    "budget_exhausted": "预算耗尽",
    "window_end": "评测窗口结束",
    "window_ended": "评测窗口结束",
    "eval_window_end": "评测窗口结束",
    "target_unhealthy": "目标不可用",
    "container_lost": "目标容器丢失",
    "failed": "任务失败",
    # docs/354：低层 yield / no-signal / interrupted 不是能力失败。
    "yield_time": "阶段让位（时间片/预算到点，不是失败）",
    "yield_no_gain": "阶段让位（无新进展，不是失败）",
    "yield_exit": "阶段让位（产出收敛，不是失败）",
    "cold_exit": "阶段让位（冷启动退出，不是失败）",
    "triage_signal_deferred": "triage 有信号让位（等待深挖）",
    "triage_no_signal": "triage 无信号（归档待二遍，不是终态）",
    "triage_yielded": "triage 让位（等待续跑）",
    "deep_yielded": "deep 让位（等待二遍）",
    "second_pass_pending": "二遍待执行/被中断（可恢复）",
    "interrupted": "任务被中断（待恢复，不是能力失败）",
    "stopped": "任务停止（未完成缺口）",
    "runtime_gate": "运行中门禁前置报告（非终态）",
}

_PRIORITY = {
    "critical": "P0（立即）",
    "high": "P0（立即）",
    "medium": "P1（尽快）",
    "low": "P2（排期）",
    "info": "P3（加固/记录）",
}

#: 基于标题/证据关键词的修复建议兜底（没有模型生成的单条报告时也能给出可落地建议）。
_FIX_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"弱口令|弱密码|默认口令|默认密码|默认凭据|初始密码|weak\s*(?:password|credential)|"
                r"default\s*(?:password|credential)|hardcoded.{0,6}(?:password|credential)", re.I),
     "强制修改弱口令/默认口令并禁用默认账号；启用 MFA、登录失败限速与口令复杂度策略；"
     "排查同口令复用范围并检查已登录会话。"),
    (re.compile(r"未授权|越权|IDOR|idor|跨用户|跨租户|水平权限|垂直权限|权限绕过|"
                r"authorization|authz|privilege\s+escalation", re.I),
     "在服务端对每个对象/接口做身份与归属校验（不得仅靠前端隐藏或客户端传参判断权限）；"
     "补充匿名/低权/跨用户回归用例，复核同权限模型的其它入口。"),
    (re.compile(r"SQL\s*注入|sqli|sql\s*injection|盲注", re.I),
     "使用参数化查询/预编译语句，禁止拼接 SQL；对输入做类型与白名单校验，"
     "并复核同参数/同组件接口是否存在同类注入。"),
    (re.compile(r"命令注入|命令执行|RCE|远程代码执行|代码执行|表达式注入|模板注入|"
                r"command\s+injection|code\s+execution|ssti", re.I),
     "禁止将用户输入拼入命令/模板/表达式，改用固定参数或白名单；收敛执行权限与出站能力，"
     "复核同类入口与同组件版本。"),
    (re.compile(r"XSS|跨站脚本|script\s+injection", re.I),
     "按输出上下文做编码，启用 CSP，富文本使用白名单清洗；回归验证存储型与反射型入口。"),
    (re.compile(r"文件上传|任意文件写|webshell|upload", re.I),
     "限制上传类型/大小与存储目录，重命名为非可执行后缀，禁止上传目录解析执行；"
     "校验内容类型与服务端二次确认。"),
    (re.compile(r"路径遍历|目录遍历|任意文件读|文件读取|文件下载|file\s*(?:read|download)|"
                r"path\s+traversal|LFI", re.I),
     "对路径做规范化并限制在固定根目录/白名单内，拒绝 `..` 与绝对路径；"
     "最小化文件读取权限并复核下载/附件入口。"),
    (re.compile(r"SSRF|服务端请求伪造|任意 URL 访问|任意URL访问", re.I),
     "限制出站目标为白名单，禁止访问内网/元数据地址，对回调与重定向做二次校验；"
     "对解析后的真实 IP 再判定一次。"),
    (re.compile(r"CSRF|跨站请求伪造", re.I),
     "关键操作增加 CSRF token / SameSite / Origin 校验，避免仅依赖 Cookie 认证。"),
    (re.compile(r"密钥|敏感信息|信息泄露|硬编码|泄露|配置暴露|源码泄露|token|secret|password|"
                r"api[_-]?key|credential|leak|exposure", re.I),
     "从源码/配置/响应中移除密钥与敏感信息，立即轮换已泄露凭据并收紧访问权限；"
     "排查同源 JS、构建产物与历史备份中的同类泄露。"),
    (re.compile(r"信息|info|提示|枚举|用户名|账号", re.I),
     "减少差异化错误与多余字段回显，统一响应结构并增加速率限制/验证码，"
     "避免可批量枚举账号或状态。"),
)

_REMEDIATION_HEADING = re.compile(
    r"(?im)^#{1,6}\s*(?:修复建议|修复方案|修复措施|修复指引|Remediation|Recommendation|Fix)"
    r"[^\n]*$")
_ANY_HEADING = re.compile(r"(?m)^#{1,6}\s+\S")


# --------------------------------------------------------------------------- #
# 小工具
# --------------------------------------------------------------------------- #
def _txt(value: Any, limit: int = 0) -> str:
    text = str(value or "").replace("\r", " ").replace("\n", " ").strip()
    if limit and len(text) > limit:
        return text[: max(1, limit - 1)] + "…"
    return text


def _severity(row: dict[str, Any]) -> str:
    return str(row.get("severity") or "").strip().lower()


def _state(row: dict[str, Any]) -> str:
    return str(row.get("verify_state") or "candidate").strip().lower()


def _int_list(raw: Any) -> list[int]:
    if isinstance(raw, (list, tuple)):
        items = raw
    else:
        text = str(raw or "").strip()
        if not text:
            return []
        try:
            items = json.loads(text)
        except Exception:                                    # noqa: BLE001
            items = re.findall(r"\d+", text)
    out: list[int] = []
    for item in items if isinstance(items, (list, tuple, set)) else []:
        try:
            out.append(int(item))
        except (TypeError, ValueError):
            continue
    return out


async def _proof_list(store: Any, task_id: str) -> list[Any]:
    try:
        from qsight.core import proof_object as _po

        return list(await _po.list_proofs(store, task_id) or [])
    except Exception:                                        # noqa: BLE001
        return []


def _proof_map(proofs: list[Any]) -> dict[int, list[dict[str, Any]]]:
    out: dict[int, list[dict[str, Any]]] = {}
    for proof in proofs:
        try:
            fid = int(getattr(proof, "finding_id", 0) or 0)
            refs = list(getattr(proof, "evidence_refs", None) or [])
            out.setdefault(fid, []).append({
                "proof_id": str(getattr(proof, "proof_id", "") or ""),
                "proof_level": int(getattr(proof, "proof_level", 0) or 0),
                "digest": str(getattr(proof, "certificate_digest", "") or ""),
                "evidence_refs": refs,
            })
        except Exception:                                    # noqa: BLE001
            continue
    return out


def _proof_refs_text(items: list[dict[str, Any]], limit: int = 8) -> str:
    if not items:
        return "无"
    parts: list[str] = []
    for item in items[:limit]:
        pid = item.get("proof_id") or "?"
        extra = ""
        refs = item.get("evidence_refs") or []
        if refs:
            extra = "，evidence_refs=" + "、".join(_txt(_proof_ref_value(r), 48) for r in refs[:6])
        parts.append(f"`{pid}`（proof_level={item.get('proof_level', 0)}{extra}）")
    if len(items) > limit:
        parts.append(f"…另 {len(items) - limit} 份")
    return "；".join(parts)


def _proof_ref_value(ref: Any) -> str:
    if isinstance(ref, dict):
        for key in ("id", "ref", "url", "kind", "type", "quote", "evidence_ref"):
            if ref.get(key):
                return f"{key}={ref.get(key)}"
        return json.dumps(ref, ensure_ascii=False, sort_keys=True)
    return str(ref)


def _finding_evidence_refs(finding: dict[str, Any],
                           proofs: list[dict[str, Any]]) -> list[str]:
    refs: list[str] = []
    for tid in _int_list(finding.get("traffic_refs")):
        refs.append(f"traffic#{tid}")
    for item in proofs:
        pid = item.get("proof_id")
        if pid:
            refs.append(f"proof:{pid}")
        for r in item.get("evidence_refs") or []:
            refs.append(f"proof-ref:{_proof_ref_value(r)}")
    if str(finding.get("evidence_quotes") or "").strip():
        refs.append(f"quotes:{len(str(finding.get('evidence_quotes')))}chars")
    return refs


def _report_remediation(report: str) -> str:
    """从单条 finding 的报告里提取「修复建议」小节（若有）。"""
    text = str(report or "")
    if not text.strip():
        return ""
    matches = list(_REMEDIATION_HEADING.finditer(text))
    if not matches:
        return ""
    start = matches[-1].end()
    nxt = _ANY_HEADING.search(text, start)
    block = text[start:nxt.start() if nxt else None].strip()
    lines = [ln.rstrip() for ln in block.splitlines() if ln.strip()]
    block = " ".join(ln.strip() for ln in lines[:8])
    return _txt(block, 700)


def _rule_fix(finding: dict[str, Any]) -> str:
    blob = " ".join([
        str(finding.get("title") or ""),
        str(finding.get("evidence") or "")[:1200],
        str(finding.get("report") or "")[:1200],
    ])
    for pat, advice in _FIX_RULES:
        if pat.search(blob):
            return advice
    return ("按该 finding 的根因修复（服务端输入/输出校验、最小权限与鉴权边界），"
            "修复后用最小请求/响应回归验证，并补充自动化测试。")


def _fix_advice(finding: dict[str, Any], *, candidate: bool) -> str:
    existing = _report_remediation(str(finding.get("report") or ""))
    advice = existing or _rule_fix(finding)
    if candidate:
        prefix = ("【未验证候选·先验证再修复】先独立复现并补齐 proof_level>=3 与 "
                  "evidence_quotes；确认前不得按已确认漏洞对外表述或排期定级。")
        return prefix + " " + advice
    if not existing:
        return "（单条 finding 报告缺失，以下为按标题/证据生成的修复建议；需补齐正式报告）" + advice
    return advice


def _fallback_finding_report(finding: dict[str, Any]) -> str:
    """Deterministic single-finding report used only when ``report`` is empty.

    This is deliberately labelled as system-generated: it never claims to be an
    LLM report and never changes verify_state/proof.  It preserves evidence,
    quotes, root cause, minimal reproduction and remediation so the high/medium
    single-report gate has substantive (auditable) content.
    """
    fid = int(finding.get("id") or 0)
    title = _txt(finding.get("title") or f"finding #{fid}", 220)
    state = _state(finding) or "unverified"
    sev = _severity(finding)
    proof_level = int(finding.get("proof_level") or 0)
    quotes = str(finding.get("evidence_quotes") or "").strip()
    proof_ok = state == "verified" and proof_level >= 3 and bool(quotes)
    status_label = "已确认（verified+proof）" if proof_ok else f"未验证候选/疑点（{state}）"
    lines = [
        f"# finding #{fid}：{title}",
        "",
        f"- 严重级别：{sev}",
        f"- 验证状态：{status_label}；verify_state=`{state}`，"
        f"proof_level={proof_level}，proof_basis=`{finding.get('proof_basis') or ''}`",
        f"- 影响状态：`{finding.get('impact_state') or ''}`",
        f"- 端点/参数：`{finding.get('endpoint') or '-'}` / `{finding.get('parameter') or '-'}`",
        "",
        "> 本报告由系统在终稿阶段按库内既有记录确定性补全（非模型撰写），"
        "不改变 finding 的 verify_state / proof_level / impact_state。"
        + ("" if proof_ok else
           " 当前未达到 verified+proof，仅为未验证候选/疑点，不得对外表述为已确认漏洞。"),
        "",
        "## 漏洞证据",
        "",
        _txt(finding.get("evidence") or "（无）", 6000),
        "",
        "## 逐字证据引用",
        "",
        _txt(quotes or "（无）", 4000),
        "",
        "## 根因",
        "",
        _txt(finding.get("root_cause") or "（未记录）", 2000),
        "",
        "## 最小复现",
        "",
        _txt(finding.get("repro") or "（未记录最小请求/步骤）", 4000),
        "",
        "## 修复建议",
        "",
        _rule_fix(finding),
        "",
    ]
    return "\n".join(lines)


async def _backfill_missing_finding_reports(store: Any, task_id: str) -> list[int]:
    """Fill empty ``findings.report`` for high/medium findings before final report.

    Returns the finding ids that were filled.  Safe to call repeatedly; only
    rows with an empty report are touched and verify/proof columns are not
    modified.
    """
    filled: list[int] = []
    rows = await store._fetchall(
        "SELECT id,title,COALESCE(severity,'') severity,COALESCE(verify_state,'') verify_state,"
        " COALESCE(impact_state,'') impact_state,COALESCE(proof_level,0) proof_level,"
        " COALESCE(proof_basis,'') proof_basis,COALESCE(evidence,'') evidence,"
        " COALESCE(evidence_quotes,'') evidence_quotes,COALESCE(repro,'') repro,"
        " COALESCE(root_cause,'') root_cause,COALESCE(endpoint,'') endpoint,"
        " COALESCE(parameter,'') parameter,COALESCE(vulnclass,'') vulnclass,"
        " COALESCE(report,'') report"
        " FROM findings WHERE task_id=? AND lower(COALESCE(severity,''))"
        " IN ('critical','high','medium') AND COALESCE(status,'')<>'merged'"
        " AND COALESCE(report,'')=''"
        # 负向 finding 不要求正向报告（与 assessment_report_gate 同口径）：
        # 不在这里为 not_reproduced/discarded 等补写正向报告，也不刷新其 updated_at。
        " AND lower(COALESCE(verify_state,'')) NOT IN"
        " ('not_reproduced','not-reproduced','notreproduced','discarded',"
        "  'false_positive','false-positive','invalid','refuted','rejected')"
        " ORDER BY id", (str(task_id or ''),)) or []
    for rr in rows:
        r = dict(rr)
        fid = int(r.get("id") or 0)
        if not fid:
            continue
        md = _fallback_finding_report(r)
        await store._exec(
            "UPDATE findings SET report=?, updated_at=strftime('%Y-%m-%dT%H:%M:%S+00:00','now')"
            " WHERE task_id=? AND id=? AND COALESCE(report,'')=''",
            (md[:20000], str(task_id or ''), fid))
        with contextlib.suppress(Exception):
            await store.add_activity(
                str(task_id or ''), 0, 0, "system", "已补全单条 finding 报告（系统确定性）",
                f"finding #{fid}：{len(md)} 字符；未调用模型，不改变 verify/proof；"
                "内容来自库内证据/引用/复现记录。", kind="system")
        filled.append(fid)
    return filled


async def _merge_covered_auto_candidates(store: Any, task_id: str) -> list[int]:
    """Mark legacy auto-candidates merged when an explicit finding covers the endpoint.

    New candidates are already suppressed in ``tools_support._auto_cand``; this
    cleans up rows created before that rule so they do not inflate report gaps.
    Only unverified ``auto_candidate`` rows with a high/medium/critical explicit
    finding on the same endpoint are touched.
    """
    from qsight.core.tools_support import _auto_candidate_covered

    rows = [dict(r) for r in await store._fetchall(
        "SELECT id,title,COALESCE(status,'') status,COALESCE(origin,'') origin,"
        " COALESCE(endpoint,'') endpoint,COALESCE(severity,'') severity,"
        " COALESCE(verify_state,'') verify_state"
        " FROM findings WHERE task_id=? ORDER BY id", (str(task_id or ''),)) or []]
    merged: list[int] = []
    for r in rows:
        title = str(r.get("title") or "")
        origin = str(r.get("origin") or "").strip().lower()
        status = str(r.get("status") or "").strip().lower()
        state = str(r.get("verify_state") or "").strip().lower()
        if not (origin == "auto_candidate" or title.startswith("疑似敏感信息暴露")):
            continue
        if status in ("merged", "discarded") or state in ("verified", "impact-proven"):
            continue
        cover = _auto_candidate_covered(rows, r.get("endpoint") or "")
        if not cover or cover == int(r.get("id") or 0):
            continue
        fid = int(r.get("id") or 0)
        await store._exec(
            "UPDATE findings SET status='merged', updated_at=strftime('%Y-%m-%dT%H:%M:%S+00:00','now')"
            " WHERE task_id=? AND id=?", (str(task_id or ''), fid))
        with contextlib.suppress(Exception):
            await store.add_activity(
                str(task_id or ''), 0, 0, "system", "自动候选取缔/合并",
                f"auto_candidate #{fid} 与显式 finding #{cover} 同端点"
                f"（{r.get('endpoint') or '-'}），标记 merged，不再计入报告缺口。",
                kind="system")
        merged.append(fid)
    return merged


def _reason_label(reason: str) -> str:
    return _REASON_LABELS.get(str(reason or "").strip(), str(reason or "收尾"))


async def _assessment_report_section(store: Any, task_id: str, findings: list[dict]) -> str:
    """docs/327：评估任务报告的确定性覆盖/缺口声明。

    这段由系统根据 findings 状态与覆盖台账生成，不交给模型改写：低危-only 任务
    必须有显式"未发现高/中危"声明；存在未验证高/中危 candidate/suspect 时必须
    列为缺口，绝不能被模型写成"无高危"。

    （原先定义在 ``reports/generator.py``；为消除 generator ↔ final_report 的
    import 环，迁到这里，并由 generator re-export 保持旧导入路径可用。）
    """
    from qsight.core import proof_gate as _pg

    # 报告正文只取前 max_findings 条，但完成门禁按全部 finding 判定；
    # 声明章节必须看全量，避免漏掉第 9 条 medium candidate 而误写"无高危"。
    all_findings = findings
    try:
        all_findings = await store.list_findings(task_id, limit=500)
    except Exception:                                        # noqa: BLE001
        pass
    hot = [f for f in all_findings
           if str(f.get("severity") or "").strip().lower() in ("critical", "high", "medium")]
    negative = {"not_reproduced", "not-reproduced", "notreproduced", "discarded",
                "false_positive", "false-positive", "invalid", "refuted", "rejected"}
    confirmed = [f for f in hot if _pg.verified_with_proof(f)]
    blocked = [f for f in hot
               if not _pg.verified_with_proof(f)
               and str(f.get("verify_state") or "candidate").strip().lower() not in negative]
    lines = ["## 评估覆盖与缺口声明（系统汇总，非模型推断）", ""]
    if blocked:
        lines.append("- 高/中危结论：存在未验证的高/中危疑点，属于完成缺口，不是已确认漏洞：")
        for f in blocked[:12]:
            lines.append(
                f"  - #{int(f['id'])} [{str(f.get('severity') or '').lower()}｜"
                f"{str(f.get('verify_state') or 'candidate')}｜"
                f"{str(f.get('impact_state') or 'suspected')}] {str(f.get('title') or '')[:120]}")
    elif confirmed:
        lines.append(
            f"- 高/中危结论：已确认 {len(confirmed)} 条高/中危 finding，"
            "均已 verified+proof（proof_level>=3 且 evidence_quotes 非空）。")
    else:
        lines.append(
            "- 高/中危结论：未发现高/中危漏洞（未发现已确认的 critical/high/medium "
            "finding；已证伪/丢弃的高/中危疑点不计为漏洞）。")
    gaps: dict[str, Any] = {}
    try:
        from qsight.core import coverage as _cov

        gaps = await _cov.gaps(store, task_id) or {}
    except Exception:                                        # noqa: BLE001
        gaps = {}
    known = list(gaps.get("known") or [])
    untested = list(gaps.get("untested") or [])
    coverage = float(gaps.get("coverage") or 0.0)
    dims = gaps.get("dims") or {}
    tried_dims = [str(k) for k, v in dims.items() if str(k) != "baseline" and v]
    lines.append(
        f"- 覆盖统计：已知入口 {len(known)} 个，已测 {int(gaps.get('n_tested') or 0)} 个，"
        f"覆盖率 {coverage:.0%}；已试维度 {len(tried_dims)} 个"
        + (f"（{', '.join(tried_dims)}）" if tried_dims else "（无维度数据）") + "。")
    gap_parts: list[str] = []
    if untested:
        gap_parts.append("未测入口：" + "、".join(str(x)[:80] for x in untested[:12]))
    missing = [str(x) for x in (gaps.get("missing") or [])]
    if missing:
        gap_parts.append("覆盖门禁缺口：" + "、".join(missing[:12]))
    zero_dims = [str(k) for k in dims if str(k) != "baseline" and not dims.get(k)]
    if zero_dims:
        gap_parts.append("未试维度：" + "、".join(zero_dims))
    if not gaps:
        gap_parts.append("覆盖台账不可用（无覆盖数据），不能据此声称完整覆盖")
    elif not gap_parts:
        gap_parts.append("覆盖台账未记录未测入口/未试维度；范围外目标与未确认疑点仍属后续依赖")
    lines.append("- 覆盖缺口：" + "；".join(gap_parts))
    lines.append("- 说明：存在 candidate/suspect 时不得作出评估完成的结论；未验证疑点不计为已确认漏洞。")
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# 数据装载
# --------------------------------------------------------------------------- #
async def _all_findings(store: Any, task_id: str) -> list[dict[str, Any]]:
    try:
        rows = await store.list_findings(task_id, limit=1000, include_merged=True)
        return [dict(r) for r in rows or []]
    except Exception:                                        # noqa: BLE001
        try:
            rows = await store._fetchall(
                "SELECT * FROM findings WHERE task_id=? ORDER BY id", (task_id,))
            return [dict(r) for r in rows or []]
        except Exception:                                    # noqa: BLE001
            return []


async def _task_counts(store: Any, task_id: str) -> dict[str, int]:
    out = {"exchanges": 0, "facts": 0}
    for key, sql in (
        ("exchanges", "SELECT COUNT(*) n FROM exchanges WHERE task_id=?"),
        ("facts", "SELECT COUNT(*) n FROM exploration_nodes WHERE task_id=? AND kind='fact'"),
    ):
        with contextlib.suppress(Exception):
            row = await store._fetchone(sql, (task_id,))
            if row is not None:
                out[key] = int((row["n"] if isinstance(row, dict) else row[0]) or 0)
    return out


async def _cover_gaps_safe(store: Any, task_id: str) -> dict[str, Any]:
    try:
        from qsight.core import coverage as _cov

        return dict(await _cov.gaps(store, task_id) or {})
    except Exception:                                        # noqa: BLE001
        return {}


async def _existing_final_report(store: Any, task_id: str) -> dict[str, Any] | None:
    try:
        row = await store._fetchone(
            "SELECT id, title, COALESCE(body,'') body, COALESCE(tags,'') tags"
            " FROM knowledge"
            " WHERE task_id=? AND kind='report' AND tags LIKE ? ORDER BY id DESC LIMIT 1",
            (task_id, f"%{FINAL_REPORT_TAG}%"))
        if row:
            return dict(row) if not isinstance(row, dict) else row
    except Exception:                                        # noqa: BLE001
        pass
    return None


# --------------------------------------------------------------------------- #
# 报告正文
# --------------------------------------------------------------------------- #
def _stats(active: list[dict[str, Any]]) -> dict[str, Any]:
    from qsight.core import proof_gate as _pg

    hot = [f for f in active if _severity(f) in _HIGH_MEDIUM]
    confirmed = [f for f in active if _pg.verified_with_proof(f)]
    confirmed_hot = [f for f in hot if _pg.verified_with_proof(f)]
    negative = [f for f in active if _state(f) in _NEGATIVE_STATES]
    candidates = [f for f in active
                  if not _pg.verified_with_proof(f) and _state(f) not in _NEGATIVE_STATES]
    hot_candidates = [f for f in candidates if _severity(f) in _HIGH_MEDIUM]
    unbacked_verified = [f for f in active
                         if _state(f) == "verified" and not _pg.verified_with_proof(f)]
    # 负向 finding 是“验证后排除”，不要求正向报告；仍在 negative 清单中单列。
    missing_hot_reports = [
        f for f in hot
        if _state(f) not in _NEGATIVE_STATES
        and not str(f.get("report") or "").strip()
    ]
    return {
        "hot": hot,
        "confirmed": confirmed,
        "confirmed_hot": confirmed_hot,
        "negative": negative,
        "candidates": candidates,
        "hot_candidates": hot_candidates,
        "unbacked_verified": unbacked_verified,
        "missing_hot_reports": missing_hot_reports,
    }


def _finding_line(f: dict[str, Any], proofs: dict[int, list[dict[str, Any]]],
                  *, label: str) -> str:
    fid = int(f["id"])
    ps = proofs.get(fid, [])
    refs = _finding_evidence_refs(f, ps)
    report_chars = len(str(f.get("report") or "").strip())
    ref_text = "、".join(refs[:12]) if refs else "无（未绑定流量/引文/Proof）"
    return (
        f"- **#{fid}** [{_severity(f) or 'unknown'}] {_txt(f.get('title'), 140)} — {label}；"
        f"verify_state=`{_state(f)}`，impact_state=`{_txt(f.get('impact_state') or 'suspected', 40)}`，"
        f"disposition=`{_txt(f.get('disposition') or f.get('status') or 'open', 20)}`，"
        f"proof_level={int(f.get('proof_level') or 0)}，report={'有' if report_chars else '缺失'}"
        f"（{report_chars} 字符）；证据引用：{ref_text}"
    )


def _build_body(task: dict[str, Any], task_id: str, *, reason: str,
                active: list[dict[str, Any]], merged: list[dict[str, Any]],
                proofs: dict[int, list[dict[str, Any]]], counts: dict[str, int],
                coverage: dict[str, Any], section: str,
                engagement_section: str = "",
                web_kpi_section: str = "",
                quality: dict[str, Any] | None = None) -> str:
    from qsight.core import engagement as _eng

    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    title = _txt(task.get("title") or task_id, 160)
    goal = _txt(task.get("goal") or "", 800)
    scope = task.get("scope")
    scope_text = "、".join(str(x) for x in scope) if isinstance(scope, (list, tuple)) else _txt(scope, 500)
    criteria_text = _txt(task.get("success_criteria") or "", 800)
    reason_text = _reason_label(reason)
    st = _stats(active)
    confirmed = st["confirmed"]
    confirmed_hot = st["confirmed_hot"]
    candidates = st["candidates"]
    hot_candidates = st["hot_candidates"]
    negative = st["negative"]
    unbacked = st["unbacked_verified"]
    missing_hot_reports = st["missing_hot_reports"]

    lines: list[str] = [
        FINAL_REPORT_MARKER,
        "",
        f"# 漏洞评估终稿报告：{title}",
        "",
        f"- 任务 ID：`{task_id}`",
        f"- 生成时间（UTC）：{now}",
        f"- 生成原因：`{reason}`（{reason_text}）",
        f"- 任务状态：status=`{task.get('status') or ''}`，terminal_reason=`{task.get('terminal_reason') or ''}`",
        f"- 评估范围：{scope_text or '（未记录）'}",
        f"- 任务目标：{goal or '（未记录）'}",
        f"- 成功标准：{criteria_text or '（未单独填写；按 assessment 模板：高/中危 finding 有报告；输出证据索引、修复建议和未确认缺口；不要求 flag）'}",
        "",
        "> 说明：本报告由 QSight 在任务停止/超时/收尾时**依据数据库既有记录确定性生成**，"
        "不调用模型、不发起新探测、不改写任何 finding 的 `verify_state` / `proof_level` / "
        "`impact_state`。`candidate/suspect/unverified` 一律只算未验证疑点，**不得表述为已验证"
        "（verified）或已确认漏洞**；`verified` 只有在同时满足 `proof_level>=3` 且 "
        "`evidence_quotes` 非空时才在本报告中记为已确认（verified+proof）。",
        "",
        "## 1. 结论摘要",
        "",
        f"- 有效 finding：{len(active)} 条（另有已并入的重复 finding {len(merged)} 条，仅留痕）。",
        f"- 已确认（verified+proof）：{len(confirmed)} 条"
        + (f"，其中高/中危 {len(confirmed_hot)} 条。" if confirmed_hot else "。"),
        f"- 未验证候选/疑点（列入缺口）：{len(candidates)} 条"
        + (f"，其中高/中危候选 {len(hot_candidates)} 条（均未达到 verified+proof，不是已确认漏洞）。"
           if hot_candidates else "。"),
        f"- 已证伪/否定（not_reproduced/discarded 等）：{len(negative)} 条。",
        f"- 证据规模：任务流量记录 {int(counts.get('exchanges') or 0)} 条，"
        f"观测事实 {int(counts.get('facts') or 0)} 条；Proof Object 证书 {sum(len(v) for v in proofs.values())} 份。",
        "",
    ]
    if hot_candidates:
        lines += [
            f"> **未完成/存在缺口**：仍有 {len(hot_candidates)} 条未验证的高/中危候选"
            f"（{'、'.join('#' + str(int(f['id'])) for f in hot_candidates[:12])}），"
            "已列入下方缺口；其状态不是 verified，不能据此作出评估完成的结论。",
            "",
        ]
    elif unbacked:
        lines += [
            f"> **证据不足**：有 {len(unbacked)} 条 finding 自称 verified 但缺 proof"
            f"（proof_level<3 或 evidence_quotes 为空），本报告按未验证处理："
            f"{'、'.join('#' + str(int(f['id'])) for f in unbacked[:12])}。",
            "",
        ]
    if missing_hot_reports:
        lines += [
            f"> **成功标准未满足**：高/中危 finding 缺少单条报告："
            f"{'、'.join('#' + str(int(f['id'])) for f in missing_hot_reports[:12])}。",
            "",
        ]

    # ---- 2. 已确认 ------------------------------------------------------ #
    lines += ["## 2. 已确认 finding（verified + proof）", ""]
    if confirmed:
        for f in sorted(confirmed, key=lambda x: (_SEVERITY_ORDER.get(_severity(x), 9), int(x["id"]))):
            lines.append(_finding_line(f, proofs, label="已确认（verified+proof）"))
    else:
        lines.append("- （无）没有任何 finding 同时满足 verify_state=verified、proof_level>=3 且 evidence_quotes 非空。")
    lines.append("")

    # ---- 3. 未验证候选 / 疑点 ------------------------------------------ #
    lines += [
        "## 3. 未验证候选与疑点（缺口；不得表述为 verified）",
        "",
        "以下 finding 尚未达到 verified+proof（含 candidate/suspect/unverified 以及证据不足的 verified）："
        "它们只是疑点/缺口，**不是已确认漏洞**，不得在对外结论中写成“已验证/已确认”。",
        "",
    ]
    if candidates:
        for f in sorted(candidates, key=lambda x: (_SEVERITY_ORDER.get(_severity(x), 9), int(x["id"]))):
            extra = ""
            if _state(f) == "verified":
                extra = "；自称 verified 但缺 proof（proof_level<3 或 evidence_quotes 为空），按未验证处理"
            lines.append(_finding_line(
                f, proofs, label=f"未验证候选（{_state(f)}）——列入缺口{extra}"))
    if unbacked:
        ids = {int(f["id"]) for f in candidates}
        rest = [f for f in unbacked if int(f["id"]) not in ids]
        for f in rest:
            lines.append(_finding_line(f, proofs, label="自称 verified 但缺 proof——按未验证列入缺口"))
    if not candidates and not unbacked:
        lines.append("- （无）")
    lines.append("")

    # ---- 4. 已证伪/否定 -------------------------------------------------- #
    lines += ["## 4. 已证伪/否定 finding（不计为漏洞）", ""]
    if negative:
        for f in negative:
            lines.append(_finding_line(f, proofs, label=f"已证伪/否定（{_state(f)}）"))
    else:
        lines.append("- （无）")
    if merged:
        lines += ["", "已并入 canonical 的重复 finding（`status=merged`，仅留痕，不计入结论）：", ""]
        for f in merged[:30]:
            lines.append(f"- #{int(f['id'])}：{_txt(f.get('title'), 120)}")
    lines.append("")

    # ---- 5. 证据索引 ----------------------------------------------------- #
    lines += [
        "## 5. 证据索引（evidence refs，库内可核对）",
        "",
        "| finding | 等级 | 验证状态 | 真实流量引用 | 引文/Proof 引用 | 单条报告 |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for f in sorted(active, key=lambda x: int(x["id"])):
        fid = int(f["id"])
        ps = proofs.get(fid, [])
        traffic = _int_list(f.get("traffic_refs"))
        traffic_text = "、".join(f"traffic#{i}" for i in traffic[:12]) or "无"
        quote = str(f.get("evidence_quotes") or "").strip()
        proof_text = _proof_refs_text(ps)
        if quote:
            proof_text = f"quotes({len(quote)} 字符)：{_txt(quote, 70)}；{proof_text}"
        report_chars = len(str(f.get("report") or "").strip())
        lines.append(
            f"| #{fid} | {_severity(f) or 'unknown'} | {_state(f)} | {traffic_text} | "
            f"{_txt(proof_text, 240)} | {'有（' + str(report_chars) + ' 字符）' if report_chars else '缺失'} |")
    if not active:
        lines.append("| （无 finding） | - | - | - | - | - |")
    lines += [
        "",
        f"- 任务流量记录：{int(counts.get('exchanges') or 0)} 条；观测事实：{int(counts.get('facts') or 0)} 条；"
        f"Proof Object 证书：{sum(len(v) for v in proofs.values())} 份。",
        "- 证据缺口：`traffic_refs` 为空表示 finding 未绑定真实流量；`evidence_quotes` 为空或 "
        "`proof_level<3` 表示证据不足以记为 verified+proof。",
        "",
    ]

    # ---- 6. 覆盖与缺口 ---------------------------------------------------- #
    lines += ["## 6. 覆盖与缺口（coverage / gaps）", "", section.strip(), ""]
    gap_lines: list[str] = []
    if hot_candidates:
        gap_lines.append(
            "未验证高/中危候选（列入缺口，不计为已确认漏洞）："
            + "、".join(f"#{int(f['id'])} [{_severity(f)}/{_state(f)}]" for f in hot_candidates[:20]))
    if missing_hot_reports:
        gap_lines.append(
            "高/中危 finding 缺少单条报告（成功标准缺口）："
            + "、".join(f"#{int(f['id'])}" for f in missing_hot_reports[:20]))
    other_candidates = [f for f in candidates if f not in hot_candidates]
    if other_candidates:
        gap_lines.append(
            "其它未验证/信息级疑点（同样列入缺口）："
            + "、".join(f"#{int(f['id'])} [{_severity(f)}/{_state(f)}]" for f in other_candidates[:20]))
    traffic_gap = [f for f in active if not _int_list(f.get("traffic_refs"))]
    if traffic_gap:
        gap_lines.append(
            "证据缺口——未绑定真实流量（traffic_refs 为空）："
            + "、".join(f"#{int(f['id'])}" for f in traffic_gap[:20]))
    quote_gap = [f for f in active
                 if _state(f) == "verified" and not str(f.get("evidence_quotes") or "").strip()]
    if quote_gap:
        gap_lines.append(
            "证据缺口——verified 但 evidence_quotes 为空："
            + "、".join(f"#{int(f['id'])}" for f in quote_gap[:20]))
    if quality:
        _chain_gap_ids: list[int] = []
        for _x in (quality.get("impact_proven_chain_gap_ids") or []):
            try:
                _chain_gap_ids.append(int(_x))
            except (TypeError, ValueError):
                continue
        if _chain_gap_ids:
            gap_lines.append(
                "证据缺口——impact-proven 链式声明未绑定真实影响响应（且无 chain_steps "
                "ProofObject）：" + "、".join(f"#{x}" for x in _chain_gap_ids[:20]))
    known = list(coverage.get("known") or [])
    untested = list(coverage.get("untested") or [])
    missing_cov = [str(x) for x in (coverage.get("missing") or [])]
    dims = coverage.get("dims") or {}
    zero_dims = [str(k) for k in dims if str(k) != "baseline" and not dims.get(k)]
    if untested:
        gap_lines.append("未测入口：" + "、".join(_txt(x, 80) for x in untested[:20]))
    if missing_cov:
        gap_lines.append("覆盖门禁缺口：" + "、".join(missing_cov[:20]))
    if zero_dims:
        gap_lines.append("未试维度：" + "、".join(zero_dims))
    if not coverage:
        gap_lines.append("覆盖台账不可用（无覆盖数据），不能据此声称完整覆盖。")
    if reason and reason not in ("goals_proven",):
        gap_lines.append(
            f"任务以 `{reason}`（{reason_text}）结束，未走到 goals_proven；"
            "未完成的验证/覆盖项均按缺口保留。")
    if gap_lines:
        lines += ["### 结构化缺口清单", ""] + [f"- {x}" for x in gap_lines] + [""]
    lines += [
        f"- 覆盖统计：已知入口 {len(known)} 个，已测 {int(coverage.get('n_tested') or 0)} 个，"
        f"覆盖率 {float(coverage.get('coverage') or 0.0):.0%}；未测入口 {len(untested)} 个。",
        "",
    ]

    # ---- 7. 修复建议 ------------------------------------------------------ #
    lines += [
        "## 7. 修复建议（fixes；按 finding，优先修复已确认项，候选先验证再排期）",
        "",
    ]
    if active:
        _confirmed_ids = {int(f["id"]) for f in confirmed}
        for f in sorted(
                active,
                key=lambda x: (
                    0 if int(x["id"]) in _confirmed_ids else 1,
                    _SEVERITY_ORDER.get(_severity(x), 9),
                    int(x["id"]),
                )):
            is_negative = _state(f) in _NEGATIVE_STATES
            is_candidate = (not is_negative) and int(f["id"]) not in _confirmed_ids
            sev = _severity(f) or "unknown"
            prio = _PRIORITY.get(sev, "P2（排期）")
            if is_negative:
                label = f"已证伪/否定（{_state(f)}）"
                advice = ("该 finding 已证伪/否定，不计为漏洞，无需按漏洞修复；保留复核记录，"
                          "若后续出现新的可复现证据再重开验证。")
            else:
                label = "未验证候选" if is_candidate else "已确认（verified+proof）"
                advice = _fix_advice(f, candidate=is_candidate)
            lines.append(
                f"- **#{int(f['id'])} [{sev}] {_txt(f.get('title'), 120)}**"
                f"（{label}；优先级 {prio if not is_negative else '不排期（已否定）'}）：{advice}")
    else:
        lines.append("- 本次评估没有已登记 finding，无针对具体漏洞的修复项。")
    lines += [
        "",
        "> 修复建议来源：优先提取单条 finding 报告中的「修复建议」小节；"
        "缺失时按标题/证据关键词给出兜底建议。候选 finding 的建议仅为验证通过后的加固方向，"
        "不代表漏洞已确认。",
        "",
    ]

    # ---- 8. 评估成功标准核对 ---------------------------------------------- #
    candidate_gap_ok = True
    if hot_candidates:
        body_so_far = "\n".join(lines)
        candidate_gap_ok = (
            all(f"#{int(f['id'])}" in body_so_far for f in hot_candidates)
            and not _eng.has_no_high_statement(body_so_far)
        )
    checks: list[tuple[str, bool, str]] = [
        ("medium_high_finding_report", not missing_hot_reports,
         ("高/中危 finding 均有单条报告" if not missing_hot_reports else
          "高/中危 finding 缺少报告：" + "、".join(f"#{int(f['id'])}" for f in missing_hot_reports[:20]))),
        ("unverified_candidate_in_gaps", candidate_gap_ok,
         ("未验证高/中危候选已列入缺口，结论口径为存在未验证疑点："
          + ("、".join(f"#{int(f['id'])}" for f in hot_candidates[:20]) if hot_candidates else "无高/中危候选"))
         if candidate_gap_ok else
         "存在未验证高/中危候选但未正确列入缺口或出现否定性误述，需修正报告"),
        ("hot_verified_with_proof", not hot_candidates,
         ("没有未验证的高/中危候选" if not hot_candidates else
          "仍有未验证高/中危候选（未达到 verified+proof）：" + "、".join(
              f"#{int(f['id'])} {_severity(f)}/{_state(f)}" for f in hot_candidates[:20]))),
        ("evidence_index", True, "已输出 finding 级证据索引（traffic_refs、evidence_quotes、proof 引用）"),
        ("fixes", True, f"已输出 {len(active)} 条 finding 的修复建议（含候选先验证再修复）"),
        ("no_flag_required", True, "assessment 任务不以 flag/目标物判定成功；不要求提交 flag"),
    ]
    met = all(ok for _, ok, _ in checks)
    lines += [
        "## 8. 评估成功标准核对",
        "",
        "成功标准（assessment 模板）：高/中危 finding 有报告；输出证据索引、修复建议和未确认缺口；不要求 flag。",
        "",
    ]
    for key, ok, detail in checks:
        lines.append(f"- [{'通过' if ok else '未通过'}] `{key}`：{detail}")
    lines += [
        "",
        f"- **评估成功标准：{'已满足' if met else '未满足（存在缺口，详见第 3/6/8 节）'}**",
        "",
    ]
    if quality:
        q = quality
        _chain_gap_ids = []
        for _x in (q.get("impact_proven_chain_gap_ids") or []):
            try:
                _chain_gap_ids.append(int(_x))
            except (TypeError, ValueError):
                continue
        _chain_gap_text = (
            "（gap finding：" + "、".join(f"#{x}" for x in _chain_gap_ids[:20]) + "）"
            if _chain_gap_ids else "")
        lines += [
            "## 质量、证明一致性与成本指标（系统计算，可核对）",
            "",
            f"- findings(不含 merged)={int(q.get('findings_total') or 0)}；"
            f"verified={int(q.get('verified') or 0)}；"
            f"proof_verified={int(q.get('proof_verified') or 0)}；"
            f"proof_coverage={q.get('proof_coverage', 0)}。",
            f"- impact_proven={int(q.get('impact_proven') or 0)}；"
            f"impact_proven_with_proof={int(q.get('impact_proven_with_proof') or 0)}；"
            f"impact_proven_rate={q.get('impact_proven_rate', 0)}。",
            f"- impact_proven_chain_claim={int(q.get('impact_proven_chain_claim') or 0)}；"
            f"impact_proven_with_chain_proof={int(q.get('impact_proven_with_chain_proof') or 0)}；"
            f"impact_proven_chain_gap={int(q.get('impact_proven_chain_gap') or 0)}"
            + _chain_gap_text
            + f"；impact_proven_chain_claim_without_chain_steps="
            f"{int(q.get('impact_proven_chain_claim_without_chain_steps') or 0)}；"
            f"impact_proven_chain_bound_by_traffic="
            f"{int(q.get('impact_proven_chain_bound_by_traffic') or 0)}。",
            f"- proof_objects={int(q.get('proof_objects') or 0)}；"
            f"proofs_with_chain_steps={int(q.get('proofs_with_chain_steps') or 0)}；"
            f"chain_steps_total={int(q.get('chain_steps_total') or 0)}；"
            f"chain_proof_coverage={q.get('chain_proof_coverage', 0)}。",
            f"- verified_distinct_root_causes={int(q.get('verified_distinct_root_causes') or 0)}"
            f"（verified={int(q.get('verified') or 0)}，"
            f"去重比={q.get('verified_distinct_root_causes_rate', 0)}）。",
            f"- high_critical={int(q.get('high_critical_total') or 0)}；"
            f"refuted_high_critical={int(q.get('refuted_high_critical') or 0)}；"
            f"assessable_high_critical={int(q.get('assessable_high_critical') or 0)}；"
            f"high_critical_verified_proof={int(q.get('high_critical_verified_proof') or 0)}"
            f"（rate={q.get('high_critical_verified_proof_rate', 0)}，"
            f"assessable_rate={q.get('high_critical_verified_proof_rate_assessable', 0)}）；"
            f"unverified_high_critical={int(q.get('unverified_high_critical') or 0)}。",
            f"- refuted={int(q.get('refuted') or 0)}；"
            f"verified_claim_downgrades={int(q.get('verified_claim_downgrades') or 0)}。",
            f"- verified_takeover_claims={int(q.get('verified_takeover_claims') or 0)}；"
            f"takeover_without_valid_admin_session="
            f"{int(q.get('verified_takeover_without_valid_admin_session') or 0)}；"
            f"valid_admin_session={'有' if q.get('valid_admin_session') else '无'}。",
            f"- 成本：tokens={int(q.get('tokens') or 0):,}；LLM_calls={int(q.get('llm_calls') or 0)}；"
            f"tokens_per_verified={int(q.get('tokens_per_verified') or 0):,}；"
            f"tokens_per_impact={int(q.get('tokens_per_impact') or 0):,}；"
            f"verified_per_million_tokens={q.get('verified_per_million_tokens', 0)}。",
            "",
            "> 说明：以上是状态一致性/成本指标（proof 是否齐全、高危是否验证、接管声明是否有当前有效会话等），"
            "不等同于完整 ground-truth precision；merged finding 不计入统计；具体 finding 状态见第 2/3/4 节。",
            "",
        ]
    body = "\n".join(lines)
    # docs/351：可选追加通用 Engagement 账本（覆盖 / 缺口 / 基础设施 / 结果），
    # 放在结尾分隔线之前，保持终稿收尾语最后出现。追加是幂等的：章节已存在
    # （标记或标题）时不再重复；空章节保持原报告不变。
    if engagement_section and engagement_section.strip():
        try:
            from qsight.core import engagement_ledger as _el

            body = _el.append_report_section(body, engagement_section, numbered=True)
        except Exception:                                    # noqa: BLE001
            # 账本章节是增量交付，失败不能破坏既有终稿。
            pass
    # docs/356：可选追加 Web-only KPI 章节（轮次级附录；显式开启或由调用方注入）。
    if web_kpi_section and web_kpi_section.strip():
        try:
            from qsight.core import web_kpi as _wk

            body = _wk.append_web_kpi_section(body, web_kpi_section, numbered=True)
        except Exception:                                    # noqa: BLE001
            # 增量交付失败不能破坏既有终稿。
            pass
    body = body.rstrip() + (
        "\n\n---\n\n"
        "本报告为停止/超时/收尾时自动生成的确定性终稿；不替代人工复核，"
        "也不改变任何 finding 的验证状态。\n"
    )
    return body


async def _engagement_section(
    store: Any,
    task_id: str,
    *,
    ledger: Any = None,
) -> tuple[str, dict[str, Any] | None]:
    """生成 Engagement 账本章节；任何异常都降级为空（不阻断终稿生成）。"""
    try:
        from qsight.core import engagement_ledger as _el

        if ledger is None:
            ledger = await _el.build(store, task_id, current_report=True)
        section = _el.render_report_section(ledger, numbered=True)
        summary = ledger.summary() if hasattr(ledger, "summary") else None
        return section, (summary if isinstance(summary, dict) else None)
    except Exception as exc:                                 # noqa: BLE001
        return "", {"error": f"{type(exc).__name__}: {exc}"}


def _write_workspace_report(task_id: str, body: str, workspace_dir: Any) -> str:
    if not workspace_dir:
        return ""
    try:
        root = Path(str(workspace_dir)) / str(task_id)
        root.mkdir(parents=True, exist_ok=True)
        primary = root / "report.md"
        target = primary
        if primary.exists():
            try:
                previous = primary.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                previous = ""
            if FINAL_REPORT_MARKER not in previous:
                target = root / "final_report.md"      # 不覆盖模型/人工报告
        target.write_text(body, encoding="utf-8")
        return str(target)
    except OSError:
        return ""


# --------------------------------------------------------------------------- #
# 入口
# --------------------------------------------------------------------------- #
async def _generate_assessment_report(
    store: Any,
    task_id: str,
    *,
    reason: str = "",
    workspace_dir: Any = None,
    force: bool = False,
    write_workspace: bool = True,
    include_engagement_ledger: bool = True,
    engagement_ledger: Any = None,
    include_web_kpi: bool = False,
    web_kpi_section: str = "",
    runtime: bool = False,
) -> dict[str, Any]:
    """在评估任务停止/超时/收尾时自动生成确定性的终稿任务报告（幂等）。

    返回结构::

        {"ok": bool, "generated": bool, "skipped": bool, "task_id": str,
         "reason": str, "knowledge_id": int, "path": str, "markdown": str,
         "counts": {...}, "candidate_ids": [...], "hot_candidate_ids": [...],
         "missing_report_ids": [...], "success_criteria": {"met": bool, "checks": [...]},
         "gate_before": {"ok": bool, "why": str}, "gate_after": {"ok": bool, "why": str},
         "engagement_ledger": dict | None, "web_kpi": dict | None}

    非评估任务返回 ``generated=False``（不写任何东西）。已生成过终稿时幂等返回。
    """
    from qsight.core import engagement as _eng

    task_id = str(task_id or "")
    try:
        task = await store.get_task(task_id) if task_id else None
    except Exception as exc:                                 # noqa: BLE001
        return {"ok": False, "generated": False, "task_id": task_id,
                "reason": f"get_task_failed: {type(exc).__name__}: {exc}"}
    if not task:
        return {"ok": False, "generated": False, "task_id": task_id, "reason": "task_not_found"}
    if not _eng.is_assessment_task(task):
        return {"ok": True, "generated": False, "skipped": True, "task_id": task_id,
                "reason": "not_assessment"}

    if not runtime:
        # 单条 finding 报告门禁：高/中危仍无 report 时，先用库内证据做确定性补全。
        # 在既有报告幂等检查之前执行：这样重试/强制重生时门禁也能看到补全结果。
        # runtime（运行中门禁前置）路径不执行这两个写库副作用：它只登记任务级
        # 报告来打破 low-only 门禁循环，不能顺手合并候选或改动 finding.updated_at。
        with contextlib.suppress(Exception):
            await _merge_covered_auto_candidates(store, task_id)
        with contextlib.suppress(Exception):
            await _backfill_missing_finding_reports(store, task_id)

        if not force:
            existing = await _existing_final_report(store, task_id)
            if existing:
                return {
                    "ok": True, "generated": False, "skipped": True, "task_id": task_id,
                    "reason": "already_generated", "knowledge_id": int(existing.get("id") or 0),
                    "markdown": str(existing.get("body") or ""),
                }

    eff_reason = str(reason or task.get("terminal_reason") or task.get("status") or "finalize")
    rows = await _all_findings(store, task_id)
    active = [r for r in rows if str(r.get("status") or "").strip().lower() != "merged"]
    merged = [r for r in rows if str(r.get("status") or "").strip().lower() == "merged"]
    proofs = _proof_map(await _proof_list(store, task_id))
    counts = await _task_counts(store, task_id)
    coverage = await _cover_gaps_safe(store, task_id)
    quality: dict[str, Any] = {}
    try:
        from qsight.core.quality_metrics import task_quality as _task_quality

        quality = await _task_quality(store, task_id)
    except Exception:
        quality = {}

    try:
        status_before = await _eng.assessment_success_status(store, task_id)
        gate_before = {
            "ok": bool(status_before.get("met")),
            "why": str((status_before.get("completion_gate") or {}).get("why")
                       or (status_before.get("report_gate") or {}).get("why") or ""),
        }
    except Exception as exc:                                 # noqa: BLE001
        status_before = {}
        gate_before = {"ok": False, "why": f"status_check_failed: {type(exc).__name__}"}

    try:
        section = await _assessment_report_section(store, task_id, active)
    except Exception as exc:                                 # noqa: BLE001
        section = ("## 评估覆盖与缺口声明（系统汇总，非模型推断）\n\n"
                   f"- 覆盖台账生成失败（{type(exc).__name__}）；不能据此声称完整覆盖，"
                   "未验证候选见第 3 节。")

    # docs/351：可选追加 Engagement 账本（覆盖 / 缺口 / 基础设施 / 结果）。
    # 默认开启；可用 include_engagement_ledger=False 关闭，或传入已构建的
    # engagement_ledger。生成失败只降级为空章节，不影响既有终稿内容。
    ledger_section = ""
    ledger_summary: dict[str, Any] | None = None
    if include_engagement_ledger or engagement_ledger is not None:
        ledger_section, ledger_summary = await _engagement_section(
            store, task_id, ledger=engagement_ledger)

    # docs/356：可选 Web-only KPI 章节（轮次级附录）。默认关闭，不改变既有终稿；
    # include_web_kpi=True 时从 store 所在 DB 只读计算，或由调用方直接注入已渲染
    # 的 web_kpi_section。失败只降级为空章节，不影响既有终稿。
    web_kpi_text = str(web_kpi_section or "")
    web_kpi_summary: dict[str, Any] | None = None
    if include_web_kpi or web_kpi_text.strip():
        try:
            from qsight.core import web_kpi as _wk

            if not web_kpi_text.strip():
                db_path = getattr(store, "path", None) or getattr(
                    getattr(store, "settings", None), "db_path", None)
                snapshot = _wk.load_web_kpi_snapshot(db_path, probe_pids=False)
                kpi = _wk.compute_web_kpi(snapshot)
                web_kpi_text = _wk.render_web_kpi_section(kpi, numbered=True)
                web_kpi_summary = {
                    "web_units": kpi["scope"]["web_units"],
                    "attempted": kpi["web"]["attempted"],
                    "solved": kpi["web"]["solved"],
                    "solved_rate": kpi["web"]["solved_rate"],
                    "score": kpi["web"]["score"],
                    "max_score": kpi["web"]["max_score"],
                    "score_rate": kpi["web"]["score_rate"],
                    "excluded_non_web": kpi["scope"]["excluded_non_web_units"],
                    "verified": kpi["funnel"]["verified"],
                    "impact_proven": kpi["funnel"]["impact_proven"],
                }
            else:
                web_kpi_summary = {"injected": True}
        except Exception as exc:                             # noqa: BLE001
            web_kpi_text = ""
            web_kpi_summary = {"error": f"{type(exc).__name__}: {exc}"}

    body = _build_body(
        task, task_id, reason=eff_reason, active=active, merged=merged,
        proofs=proofs, counts=counts, coverage=coverage, section=section,
        engagement_section=ledger_section,
        web_kpi_section=web_kpi_text, quality=quality,
    )
    # docs/358 P2：绝不允许「报告正文为空却写成功」（交由调用方模板兜底）。
    if not str(body or "").strip():
        return {"ok": False, "generated": False, "task_id": task_id,
                "reason": "report_empty_body"}

    # 最终自检：有未验证高/中危候选时，报告绝不能出现“未发现高/中危”的否定声明。
    st = _stats(active)
    if st["hot_candidates"] and _eng.has_no_high_statement(body):
        return {
            "ok": False, "generated": False, "task_id": task_id,
            "reason": "report_claims_no_high_with_unverified_candidate",
            "hot_candidate_ids": [int(f["id"]) for f in st["hot_candidates"]],
        }

    path = ""
    if write_workspace:
        ws = workspace_dir if workspace_dir is not None else getattr(
            getattr(store, "settings", None), "workspace_dir", None)
        path = _write_workspace_report(task_id, body, ws)

    if runtime:
        title = (f"{RUNTIME_REPORT_TITLE_PREFIX}：{_txt(task.get('title') or task_id, 40)}"
                 f"（{_reason_label(eff_reason)}）")
        tags = ["report", "deliverable", RUNTIME_REPORT_TAG]
    else:
        title = (f"{FINAL_REPORT_TITLE_PREFIX}：{_txt(task.get('title') or task_id, 40)}"
                 f"（{_reason_label(eff_reason)}）")
        tags = ["report", "deliverable", FINAL_REPORT_TAG]
    knowledge_id = 0
    try:
        knowledge_id = int(await store.add_knowledge(
            title=title[:300], body=body[:60000], kind="report",
            tags=tags, task_id=task_id) or 0)
    except Exception as exc:                                 # noqa: BLE001
        return {"ok": False, "generated": False, "task_id": task_id,
                "reason": f"add_knowledge_failed: {type(exc).__name__}: {exc}"}
    if knowledge_id <= 0:
        return {"ok": False, "generated": False, "task_id": task_id,
                "reason": "add_knowledge_returned_empty_id"}

    try:
        await store.add_activity(
            task_id, 0, 0, "system",
            ("评估任务级报告已生成（运行中门禁前置）" if runtime else "评估终稿报告已生成"),
            f"原因 {eff_reason}（{_reason_label(eff_reason)}）：knowledge#{knowledge_id}，"
            f"{len(body)} 字符；已确认 {len(st['confirmed'])} 条，"
            f"未验证候选 {len(st['candidates'])} 条（其中高/中危 {len(st['hot_candidates'])} 条）。"
            f"与 finding 验证状态无关，未改写 verify_state。",
            kind="system")
    except Exception:                                        # noqa: BLE001
        pass

    try:
        status_after = await _eng.assessment_success_status(store, task_id)
        gate_after = {
            "ok": bool(status_after.get("met")),
            "why": str((status_after.get("completion_gate") or {}).get("why")
                       or (status_after.get("report_gate") or {}).get("why") or ""),
        }
    except Exception as exc:                                 # noqa: BLE001
        status_after = {}
        gate_after = {"ok": False, "why": f"status_check_failed: {type(exc).__name__}"}

    checks = list((status_after or {}).get("checks")
                  or (status_before or {}).get("checks") or [])
    sc_met = bool((status_after or {}).get("met")) if status_after else bool(gate_after.get("ok"))
    return {
        "ok": True,
        "generated": True,
        "skipped": False,
        "runtime": bool(runtime),
        "task_id": task_id,
        "reason": eff_reason,
        "reason_label": _reason_label(eff_reason),
        "knowledge_id": knowledge_id,
        "path": path,
        "markdown": body,
        "chars": len(body),
        "counts": {
            "total": len(active), "merged": len(merged),
            "confirmed": len(st["confirmed"]), "confirmed_hot": len(st["confirmed_hot"]),
            "candidates": len(st["candidates"]), "hot_candidates": len(st["hot_candidates"]),
            "negative": len(st["negative"]),
            "missing_hot_reports": len(st["missing_hot_reports"]),
        },
        "candidate_ids": [int(f["id"]) for f in st["candidates"]],
        "hot_candidate_ids": [int(f["id"]) for f in st["hot_candidates"]],
        "missing_report_ids": [int(f["id"]) for f in st["missing_hot_reports"]],
        "success_criteria": {
            "met": sc_met,
            "checks": checks,
            "gaps": list((status_after or {}).get("gaps") or []),
        },
        "gate_before": gate_before,
        "gate_after": gate_after,
        "engagement_ledger": ledger_summary,
        "web_kpi": web_kpi_summary,
    }


async def _existing_runtime_report(store: Any, task_id: str) -> dict[str, Any] | None:
    """最近一份运行中门禁前置报告（tags 含 assessment-runtime）。"""
    try:
        row = await store._fetchone(
            "SELECT id, title, COALESCE(body,'') body, COALESCE(tags,'') tags"
            " FROM knowledge WHERE task_id=? AND kind='report' AND tags LIKE ?"
            " ORDER BY id DESC LIMIT 1",
            (str(task_id or ""), f"%{RUNTIME_REPORT_TAG}%"))
        if row:
            return dict(row) if not isinstance(row, dict) else row
    except Exception:                                        # noqa: BLE001
        pass
    return None


async def ensure_runtime_assessment_report(
    store: Any,
    task_id: str,
    *,
    reason: str = "runtime_gate",
) -> dict[str, Any]:
    """在 ``goals_done`` 之前为 low-only 评估任务确定性登记任务级报告（幂等）。

    解决的问题：``assessment_completion_gate`` 对“仅低危/信息或仅有负向结论”的
    评估任务要求任务级报告（显式“未发现高/中危” + 覆盖/缺口），但旧实现只在
    终态 finalize 里写报告 → ``goals_done`` 永远等报告、报告永远等
    ``goals_done``，形成循环依赖。

    约束：
    - 只读 finding/覆盖/证明后生成确定性正文；不调用模型、不写 tasks 终态、
      不改 finding 的 verify/proof/impact 状态；
    - 仅当存在已证明 goal、**没有**未验证/未证明的高/中危候选、也**没有**已确认
      的高/中危 finding 时才生成；有 blocked 高/中危 candidate 时一律跳过，
      交给原完成门禁继续阻塞，绝不提前收口；
    - 复用 ``_generate_assessment_report(runtime=True)`` 的确定性逻辑（覆盖/缺口
      章节、finding 清单、证据索引），但使用独立 ``assessment-runtime`` tag：
      终态 finalize 仍会生成/刷新正式终稿，且本函数幂等。
    """
    from qsight.core import engagement as _eng

    tid = str(task_id or "")
    base: dict[str, Any] = {"ok": True, "generated": False, "skipped": True,
                            "runtime": True, "task_id": tid, "reason": ""}
    if not tid:
        return {**base, "ok": False, "reason": "missing_task_id"}
    try:
        task = await store.get_task(tid)
    except Exception as exc:                                 # noqa: BLE001
        return {**base, "ok": False,
                "reason": f"get_task_failed: {type(exc).__name__}: {exc}"}
    if not task:
        return {**base, "ok": False, "reason": "task_not_found"}
    try:
        if not _eng.is_assessment_task(task):
            return {**base, "reason": "not_assessment"}
    except Exception as exc:                                 # noqa: BLE001
        return {**base, "ok": False,
                "reason": f"assessment_check_failed: {type(exc).__name__}: {exc}"}
    # 所有 goal 节点必须已 proven；report 只服务于“目标已证明、门禁待过”的收口。
    try:
        goal_rows = await store._fetchall(
            "SELECT state FROM exploration_nodes WHERE task_id=? AND kind='goal'", (tid,))
    except Exception:                                        # noqa: BLE001
        goal_rows = []
    if not goal_rows:
        return {**base, "reason": "no_goal_nodes"}
    for _g in goal_rows:
        _g_state = _g.get("state") if isinstance(_g, dict) else _g["state"]
        if str(_g_state or "") != "proven":
            return {**base, "reason": "goals_not_all_proven"}
    # 已有正式终稿或运行中报告：幂等跳过，不重复写 knowledge/不刷新任何时间戳。
    try:
        if await _existing_final_report(store, tid):
            return {**base, "reason": "final_report_exists"}
    except Exception:                                        # noqa: BLE001
        pass
    existing = await _existing_runtime_report(store, tid)
    if existing:
        return {**base, "reason": "already_generated",
                "knowledge_id": int(existing.get("id") or 0),
                "markdown": str(existing.get("body") or ""),
                "idempotent": True}
    rows = await _all_findings(store, tid)
    active = [r for r in rows
              if str(r.get("status") or "").strip().lower() != "merged"]
    st = _stats(active)
    # 有未验证/未证明高/中危候选：这是完成缺口，绝不能生成“未发现高/中危”报告
    # 来提前收口。保持原门禁行为（继续验证）。
    if st["hot_candidates"]:
        return {**base, "reason": "hot_candidates_pending",
                "hot_candidate_ids": [int(f["id"]) for f in st["hot_candidates"]]}
    # 有已确认高/中危：走 per-finding report 门禁，不需要 low-only 任务级报告。
    if st["confirmed_hot"]:
        return {**base, "reason": "has_confirmed_hot",
                "confirmed_hot_ids": [int(f["id"]) for f in st["confirmed_hot"]]}
    try:
        res = await _generate_assessment_report(
            store, tid, reason=reason, force=False, write_workspace=False,
            include_engagement_ledger=False, runtime=True)
    except Exception as exc:                                 # noqa: BLE001
        return {**base, "ok": False,
                "reason": f"runtime_report_failed: {type(exc).__name__}: {exc}"}
    if not isinstance(res, dict):
        return {**base, "ok": False, "reason": "runtime_report_invalid"}
    if res.get("generated"):
        return {**res, "runtime": True}
    if str(res.get("reason") or "") in ("not_assessment", "already_generated"):
        return {**base, "reason": str(res.get("reason"))}
    return {**base, "ok": bool(res.get("ok", False)),
            "generated": bool(res.get("generated", False)),
            "skipped": bool(res.get("skipped", True)),
            "reason": str(res.get("reason") or "not_generated")}


# --------------------------------------------------------------------------- #
# docs/358 P2：终态优先 + 报告 pending/retry + 模板兜底 + report 状态入 task state
# --------------------------------------------------------------------------- #
def report_state_key(task_id: str) -> str:
    """报告状态在 settings 里的键：``task.report.<task_id>``。"""
    return REPORT_STATE_KEY.format(task_id=str(task_id or ""))


def _utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _empty_report_state(task_id: str = "") -> dict[str, Any]:
    return {
        "task_id": str(task_id or ""),
        #: 是否还没有可用终稿（失败/生成中为 True；有正文或模板兜底后为 False）。
        "report_pending": False,
        "report_id": 0,
        "report_link": "",
        "report_path": "",
        "last_error": "",
        "last_error_at": "",
        "attempts": 0,
        "fallback": False,
        "reason": "",
        "started_at": "",
        "generated_at": "",
        "updated_at": "",
    }


async def get_report_state(store: Any, task_id: str) -> dict[str, Any]:
    """读取任务终稿状态（``task.report.<tid>``）；不存在/损坏时返回默认结构。"""
    task_id = str(task_id or "")
    state = _empty_report_state(task_id)
    try:
        raw = await store.get_setting(report_state_key(task_id), {})
    except Exception:                                        # noqa: BLE001
        raw = {}
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except (TypeError, ValueError):
            raw = {}
    if isinstance(raw, dict):
        for key in state:
            if key in raw:
                state[key] = raw[key]
    state["task_id"] = task_id
    try:
        state["report_id"] = int(state.get("report_id") or 0)
    except (TypeError, ValueError):
        state["report_id"] = 0
    try:
        state["attempts"] = int(state.get("attempts") or 0)
    except (TypeError, ValueError):
        state["attempts"] = 0
    state["report_pending"] = bool(state.get("report_pending"))
    state["fallback"] = bool(state.get("fallback"))
    for key in ("report_link", "report_path", "last_error", "last_error_at", "reason",
                "started_at", "generated_at", "updated_at"):
        state[key] = str(state.get(key) or "")
    return state


async def _write_report_state(store: Any, task_id: str,
                              patch: dict[str, Any]) -> dict[str, Any]:
    state = await get_report_state(store, task_id)
    state.update(patch or {})
    state["task_id"] = str(task_id or "")
    state["updated_at"] = _utc_iso()
    try:
        await store.set_setting(report_state_key(task_id), state)
    except Exception:                                        # noqa: BLE001
        pass
    return state


def _report_link(knowledge_id: int) -> str:
    """报告入口链接：``/api/reports`` 列表按 id 返回正文（无独立单篇路由）。"""
    kid = int(knowledge_id or 0)
    return f"/api/reports?report_id={kid}" if kid > 0 else ""


def _report_fields(state: dict[str, Any]) -> dict[str, Any]:
    """把报告状态摊平进返回 dict（调用方/UI 可直接用）。"""
    return {
        "report_state": state,
        "report_pending": bool(state.get("report_pending")),
        "report_id": int(state.get("report_id") or 0),
        "report_link": str(state.get("report_link") or ""),
        "report_path": str(state.get("report_path") or ""),
        "fallback": bool(state.get("fallback")),
        "last_error": str(state.get("last_error") or ""),
    }


async def _mark_report_attempt(store: Any, task_id: str,
                               reason: str) -> dict[str, Any]:
    """生成前先落 pending（崩溃在生成途中也能看出报告未完成）。"""
    state = await get_report_state(store, task_id)
    state = await _write_report_state(store, task_id, {
        "report_pending": True,
        "last_error": "",
        "last_error_at": "",
        "fallback": False,
        "reason": str(reason or ""),
        "attempts": int(state.get("attempts") or 0) + 1,
        "started_at": _utc_iso(),
    })
    await _sync_longhorizon_report(
        store, task_id, status="pending",
        report_id=state.get("report_id") or "",
        link=state.get("report_link") or "", last_error="")
    return state


async def _mark_report_ready(store: Any, task_id: str, *, knowledge_id: int,
                             path: str = "", fallback: bool = False,
                             last_error: str = "", reason: str = "") -> dict[str, Any]:
    kid = int(knowledge_id or 0)
    now = _utc_iso()
    prev = await get_report_state(store, task_id)
    # 幂等重复调用不刷新首次生成时间；模板兜底的 last_error 保留原始失败时间。
    generated_at = now
    if (reason == "already_generated"
            and int(prev.get("report_id") or 0) == kid and prev.get("generated_at")):
        generated_at = str(prev["generated_at"])
    err_text = str(last_error or "")[:2000]
    err_at = now if err_text else ""
    if (reason == "already_generated" and err_text
            and prev.get("last_error") == err_text and prev.get("last_error_at")):
        err_at = str(prev["last_error_at"])
    state = await _write_report_state(store, task_id, {
        "report_pending": False,
        "report_id": kid,
        "report_link": _report_link(kid),
        "report_path": str(path or ""),
        "fallback": bool(fallback),
        "last_error": err_text,
        "last_error_at": err_at,
        "reason": str(reason or ""),
        "generated_at": generated_at,
    })
    await _sync_longhorizon_report(
        store, task_id, status="ready", report_id=kid,
        link=state.get("report_link") or "", last_error="")
    return state


async def _mark_report_failed(store: Any, task_id: str, error: str,
                              reason: str = "") -> dict[str, Any]:
    """记录失败：没有可用报告时置 report_pending=True；已有旧报告则保留旧报告。"""
    state = await get_report_state(store, task_id)
    has_report = bool(int(state.get("report_id") or 0))
    now = _utc_iso()
    patch: dict[str, Any] = {
        "last_error": str(error or "report_generation_failed")[:2000],
        "last_error_at": now,
        "reason": str(reason or ""),
        "report_pending": not has_report,
    }
    state = await _write_report_state(store, task_id, patch)
    await _sync_longhorizon_report(
        store, task_id, status="failed", report_id=state.get("report_id") or "",
        link=state.get("report_link") or "", last_error=str(error or ""))
    return state


async def _sync_longhorizon_report(store: Any, task_id: str, *, status: str,
                                   report_id: Any = "", link: str = "",
                                   last_error: str = "") -> None:
    """可选同步 longhorizon_state 的 ``state["report"]``（模块不存在时静默跳过）。"""
    try:
        from qsight.core import longhorizon_state as _lhs
    except Exception:                                        # noqa: BLE001
        return
    try:
        cls = getattr(_lhs, "TaskStateStore", None)
        if cls is None:
            return
        st = cls(store)
        getter = getattr(st, "get", None)
        if getter is not None and await getter(task_id) is None:
            return                               # 没有 longhorizon 状态就不凭空创建
        recorder = getattr(st, "record_report", None)
        if recorder is None:
            return
        payload = {
            "status": "pending" if status == "pending" else
                      "ready" if status == "ready" else "failed",
            "report_id": str(report_id or ""),
            "link": str(link or ""),
            "last_error": str(last_error or ""),
        }
        try:
            await recorder(task_id, **payload)
        except TypeError:
            await recorder(task_id, payload["status"], report_id=payload["report_id"],
                           last_error=payload["last_error"], link=payload["link"])
    except Exception:                                        # noqa: BLE001
        return


def _looks_fallback_report(row: Any) -> bool:
    if not isinstance(row, dict):
        try:
            row = dict(row)
        except Exception:                                    # noqa: BLE001
            return False
    return (FINAL_REPORT_FALLBACK_TAG in str(row.get("tags") or "")
            or FALLBACK_REPORT_MARKER in str(row.get("body") or ""))


def _describe_report_failure(value: Any) -> str:
    if isinstance(value, dict):
        reason = str(value.get("reason") or "").strip()
        return (reason or "report_generation_failed")[:2000]
    return str(value or "report_generation_failed")[:2000]


def _build_template_body(task: dict[str, Any], task_id: str, *, reason: str,
                         error: str) -> str:
    """完整终稿生成失败时的确定性模板兜底（不调用模型、不改任何 finding 状态）。"""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    title = _txt(task.get("title") or task_id, 160)
    error_text = _txt(error or "report_generation_failed", 500)
    lines = [
        FINAL_REPORT_MARKER,
        FALLBACK_REPORT_MARKER,
        "",
        f"# 漏洞评估终稿报告（模板兜底）：{title}",
        "",
        f"- 任务 ID：`{task_id}`",
        f"- 生成时间（UTC）：{now}",
        f"- 生成原因：`{reason}`（{_reason_label(reason)}）",
        f"- 任务状态：status=`{task.get('status') or ''}`，"
        f"terminal_reason=`{task.get('terminal_reason') or ''}`",
        "",
        "> 说明：完整终稿在收尾时生成失败或未通过自检，本报告是**确定性模板兜底**，"
        "用于证明任务已先进入终态并保留失败原因；不调用模型、不发起新探测、不改变任何 "
        "finding 的 `verify_state` / `proof_level` / `impact_state`。",
        "",
        "## 1. 任务终态",
        "",
        f"- 任务已先写入终态：status=`{task.get('status') or ''}`，"
        f"terminal_reason=`{task.get('terminal_reason') or ''}`。",
        f"- 收尾原因：`{reason}`（{_reason_label(reason)}）。",
        "",
        "## 2. 完整终稿生成失败摘要",
        "",
        f"- 失败原因：{error_text}",
        "- 已记录 `report_pending` / `last_error`，可调用报告重试入口重新生成完整终稿。",
        "",
        "## 3. 覆盖与缺口声明（模板兜底）",
        "",
        "- 覆盖缺口：本模板未汇总 finding 清单、证据索引、修复建议与覆盖缺口，"
        "在完整终稿重试成功前不得据此作出评估完成结论。",
        "- 证据索引：请以数据库中的 findings / proof / coverage / 流量记录为准，"
        "并重试生成完整终稿。",
        "- 未验证疑点：仍按缺口处理，不得表述为已验证；本模板不改变任何 finding 状态。",
        "",
        "---",
        "",
        "本报告为模板兜底，不替代人工复核，也不改变任何 finding 的验证状态。",
    ]
    return "\n".join(lines) + "\n"


async def _template_fallback_or_fail(
    store: Any,
    task_id: str,
    task: dict[str, Any],
    reason: str,
    error: str,
    *,
    workspace_dir: Any = None,
    write_workspace: bool = True,
) -> dict[str, Any]:
    """富报告失败后写模板兜底；模板也写不进去才保留 report_pending。"""
    error_text = str(error or "report_generation_failed")[:2000]
    body = ""
    try:
        body = _build_template_body(task, task_id, reason=reason, error=error_text)
    except Exception as exc:                                 # noqa: BLE001
        body = (f"{FINAL_REPORT_MARKER}\n\n# 漏洞评估终稿报告（模板兜底）\n\n"
                f"- 任务 ID：`{task_id}`\n- 生成原因：`{reason}`\n"
                f"- 生成失败：{_txt(error_text, 300)}\n")
    path = ""
    if write_workspace:
        try:
            ws = workspace_dir if workspace_dir is not None else getattr(
                getattr(store, "settings", None), "workspace_dir", None)
            path = _write_workspace_report(task_id, body, ws)
        except Exception:                                    # noqa: BLE001
            path = ""
    try:
        title = (f"{FINAL_REPORT_TITLE_PREFIX}（模板兜底）："
                 f"{_txt(task.get('title') or task_id, 40)}（{_reason_label(reason)}）")
        kid = int(await store.add_knowledge(
            title=title[:300], body=body[:60000], kind="report",
            tags=["report", "deliverable", FINAL_REPORT_TAG,
                  FINAL_REPORT_FALLBACK_TAG], task_id=task_id) or 0)
        if kid <= 0:
            raise RuntimeError("add_knowledge returned empty id")
    except Exception as exc2:                                # noqa: BLE001
        full_error = (f"{error_text} | template_fallback_failed: "
                      f"{type(exc2).__name__}: {exc2}")[:2000]
        state = await _mark_report_failed(store, task_id, full_error, reason)
        return {
            "ok": False, "generated": False, "skipped": False, "task_id": task_id,
            "reason": "report_pending", "error": full_error,
            **_report_fields(state),
        }
    try:
        await store.add_activity(
            task_id, 0, 0, "system", "评估终稿报告模板兜底",
            f"完整终稿生成失败（{_txt(error_text, 300)}）；已写入模板兜底报告 "
            f"knowledge#{kid}（{len(body)} 字符）。任务终态不受影响。",
            kind="system")
    except Exception:                                        # noqa: BLE001
        pass
    state = await _mark_report_ready(
        store, task_id, knowledge_id=kid, path=path, fallback=True,
        last_error=error_text, reason=reason)
    return {
        "ok": True, "generated": True, "skipped": False, "task_id": task_id,
        "reason": reason, "reason_label": _reason_label(reason),
        "knowledge_id": kid, "path": path, "markdown": body, "chars": len(body),
        "fallback": True, "fallback_reason": error_text, "error": error_text,
        **_report_fields(state),
    }


async def finalize_assessment_report(
    store: Any,
    task_id: str,
    *,
    reason: str = "",
    workspace_dir: Any = None,
    force: bool = False,
    write_workspace: bool = True,
    include_engagement_ledger: bool = True,
    engagement_ledger: Any = None,
    include_web_kpi: bool = False,
    web_kpi_section: str = "",
    ensure_terminal: bool = True,
) -> dict[str, Any]:
    """评估任务终稿：**先确保终态落库，再生成报告**（docs/358 P2；幂等、失败不抛）。

    相对旧实现新增的保证：

    1. 终态优先：若任务还没落终态且给了允许的终态原因，先 ``set_task_status`` 写终态，
       再生成报告；可恢复原因（needs_replan/recovery 等）不生成终稿。
    2. 生成前先写 ``task.report.<tid>`` 的 ``report_pending=True``（attempts+1）；
       失败时写 ``last_error``，**不改变任务终态**，并保留可重试入口
       :func:`retry_task_report`（再次调用本函数也会重试）。
    3. 完整终稿失败（构造异常 / 自检失败 / add_knowledge 失败）→ 写确定性模板兜底
       报告（``fallback=True``，保留 ``last_error``）；模板也失败才保持 pending。
    4. 成功后状态写入 ``report_id`` / ``report_link`` / ``report_path`` /
       ``generated_at`` / ``fallback`` / ``last_error``；返回值同样带这些字段。

    非评估任务返回 ``generated=False``（不写任何东西）。已有终稿且 ``force=False`` 时
    幂等返回 ``already_generated``（并补齐/修复 report 状态）。
    """
    from qsight.core import engagement as _eng
    from qsight.core import terminal_semantics as _tsem

    task_id = str(task_id or "")
    try:
        task = await store.get_task(task_id) if task_id else None
    except Exception as exc:                                 # noqa: BLE001
        return {"ok": False, "generated": False, "task_id": task_id,
                "reason": f"get_task_failed: {type(exc).__name__}: {exc}"}
    if not task:
        return {"ok": False, "generated": False, "task_id": task_id,
                "reason": "task_not_found"}
    try:
        is_assessment = _eng.is_assessment_task(task)
    except Exception as exc:                                 # noqa: BLE001
        return {"ok": False, "generated": False, "task_id": task_id,
                "reason": f"assessment_check_failed: {type(exc).__name__}: {exc}"}
    if not is_assessment:
        return {"ok": True, "generated": False, "skipped": True, "task_id": task_id,
                "reason": "not_assessment"}

    state = await get_report_state(store, task_id)
    eff_reason = str(reason or task.get("terminal_reason") or task.get("status")
                     or "finalize")
    # ---- 1) 先写终态（terminal-first）----------------------------------- #
    if not _tsem.task_is_terminal(task):
        if _tsem.is_recoverable_reason(eff_reason):
            return {"ok": True, "generated": False, "skipped": True,
                    "task_id": task_id, "reason": "recoverable_not_terminal",
                    **_report_fields(state)}
        status_now = str(task.get("status") or "").strip().lower()
        if (not ensure_terminal or not eff_reason
                or eff_reason in {status_now, "finalize"}):
            return {"ok": True, "generated": False, "skipped": True,
                    "task_id": task_id, "reason": "terminal_not_established",
                    **_report_fields(state)}
        try:
            new_status = _tsem.terminal_status(eff_reason)
            await store.set_task_status(task_id, new_status, reason=eff_reason)
            task = await store.get_task(task_id)
        except Exception as exc:                             # noqa: BLE001
            # 终态都写不进去时绝不先写报告：留给调用方/重试，避免「报告有、终态无」。
            return {"ok": False, "generated": False, "task_id": task_id,
                    "reason": f"terminal_write_failed: {type(exc).__name__}: {exc}",
                    **_report_fields(state)}

    # ---- 2) 幂等：已有终稿则修复/补齐状态并返回 -------------------------- #
    if not force:
        try:
            existing = await _existing_final_report(store, task_id)
        except Exception:                                    # noqa: BLE001
            existing = None
        if existing:
            kid = int(existing.get("id") or 0)
            fallback = _looks_fallback_report(existing)
            state = await _mark_report_ready(
                store, task_id, knowledge_id=kid, path=str(state.get("report_path") or ""),
                fallback=fallback,
                last_error=(str(state.get("last_error") or "") if fallback else ""),
                reason="already_generated")
            return {
                "ok": True, "generated": False, "skipped": True, "task_id": task_id,
                "reason": "already_generated", "knowledge_id": kid,
                "markdown": str(existing.get("body") or ""),
                **_report_fields(state),
            }

    # ---- 3) 先写 pending，再尝试生成 ------------------------------------- #
    await _mark_report_attempt(store, task_id, eff_reason)
    try:
        res = await _generate_assessment_report(
            store, task_id, reason=eff_reason, workspace_dir=workspace_dir,
            force=force, write_workspace=write_workspace,
            include_engagement_ledger=include_engagement_ledger,
            engagement_ledger=engagement_ledger, include_web_kpi=include_web_kpi,
            web_kpi_section=web_kpi_section)
    except Exception as exc:                                 # noqa: BLE001
        res = {"ok": False, "generated": False, "task_id": task_id,
               "reason": f"{type(exc).__name__}: {exc}"}

    rich_ok = (
        isinstance(res, dict) and bool(res.get("ok")) and bool(res.get("generated"))
        and int(res.get("knowledge_id") or 0) > 0
        and bool(str(res.get("markdown") or "").strip())
    )
    if rich_ok:
        kid = int(res.get("knowledge_id") or 0)
        state = await _mark_report_ready(
            store, task_id, knowledge_id=kid, path=str(res.get("path") or ""),
            fallback=False, last_error="", reason=eff_reason)
        return {**res, **_report_fields(state)}
    if (isinstance(res, dict) and res.get("ok") and res.get("generated")
            and not rich_ok):
        # 绝不出现「正文为空 / knowledge_id=0 却写成功」：按失败走模板兜底。
        res = {**res, "ok": False,
               "reason": "report_empty_or_missing_knowledge_id"}

    if isinstance(res, dict) and res.get("ok") and res.get("skipped"):
        if res.get("reason") == "already_generated":
            # 并发/竞态：另一个调用刚写完终稿；补齐状态并按幂等返回。
            kid = int(res.get("knowledge_id") or 0)
            try:
                existing = await _existing_final_report(store, task_id)
            except Exception:                                # noqa: BLE001
                existing = None
            _fb = _looks_fallback_report(existing or {})
            state = await _mark_report_ready(
                store, task_id, knowledge_id=kid or int((existing or {}).get("id") or 0),
                path=str(state.get("report_path") or ""),
                fallback=_fb,
                last_error=(str(state.get("last_error") or "") if _fb else ""),
                reason="already_generated")
            return {**res, **_report_fields(state)}
        return res

    # ---- 4) 富报告失败：模板兜底，兜底也失败才标 pending ----------------- #
    error_text = _describe_report_failure(res)
    return await _template_fallback_or_fail(
        store, task_id, task, eff_reason, error_text,
        workspace_dir=workspace_dir, write_workspace=write_workspace)


async def retry_task_report(
    store: Any,
    task_id: str,
    *,
    reason: str = "",
    workspace_dir: Any = None,
    force: bool = False,
    write_workspace: bool = True,
    include_engagement_ledger: bool = True,
    engagement_ledger: Any = None,
    include_web_kpi: bool = False,
    web_kpi_section: str = "",
) -> dict[str, Any]:
    """报告重试入口（docs/358 P2）：仅对已进入终态的任务重试，不会把运行中任务写停。

    * ``report_pending=True`` 且无报告 → 重新生成；
    * 只有模板兜底报告（``fallback=True``）→ 自动 ``force`` 升级为完整终稿；
    * 已有完整报告且 ``force=False`` → 幂等返回 ``already_generated``；
    * 非终态 / 可恢复任务 → 返回 ``task_not_terminal``，不写终态、不写报告。
    """
    from qsight.core import terminal_semantics as _tsem

    task_id = str(task_id or "")
    state = await get_report_state(store, task_id)
    try:
        task = await store.get_task(task_id) if task_id else None
    except Exception as exc:                                 # noqa: BLE001
        return {"ok": False, "generated": False, "task_id": task_id,
                "reason": f"get_task_failed: {type(exc).__name__}: {exc}",
                **_report_fields(state)}
    if not task:
        return {"ok": False, "generated": False, "task_id": task_id,
                "reason": "task_not_found", **_report_fields(state)}
    if not _tsem.task_is_terminal(task):
        return {"ok": False, "generated": False, "skipped": True,
                "task_id": task_id, "reason": "task_not_terminal",
                **_report_fields(state)}
    eff_reason = str(reason or task.get("terminal_reason") or "finalize")
    need_force = bool(force or state.get("fallback"))
    return await finalize_assessment_report(
        store, task_id, reason=eff_reason, workspace_dir=workspace_dir,
        force=need_force, write_workspace=write_workspace,
        include_engagement_ledger=include_engagement_ledger,
        engagement_ledger=engagement_ledger, include_web_kpi=include_web_kpi,
        web_kpi_section=web_kpi_section, ensure_terminal=False)
