"""通用渗透的完成语义（docs/216 P0-A）：**证据说话，不是 flag 说话**。

为什么
------
这一轮通用任务（`visitor.tesa.cn` / `smartlink.tesa.cn`）跑出来是这样：

* 目标分解写得很对（指纹 / 入口矩阵 / 利用链 / 影响 / 报告），
* 但下游所有"完成/收口"机制只认 flag：`objective.met()` 读的是 `bench_flags` 进度，
  `prove_all_goals()` 唯一的自动入口在 `flags.try_submit()` 命中之后，
  `chains.steps_for()` 末步是「提交 flag」，剧本末步是「取目标物 → submit_flag」。
* 结果：13 条意图在追一个**不存在的 flag**，5 个目标全部停在 open，任务只能等超时；
  真正拿到的 4 条漏洞一条也没有转成"影响证据 + 结论"。

设计
----
* `task_mode()` / `mode_of()`：`bench`（有平台题号）或 `engagement`（真实场景）。
* `goal_kind()`：目标归类，归类决定"什么算证明"。
* `evidence_for()`：只查库，判断某个目标的证据够不够。
* `prove_by_evidence()`：把证据已满足的目标标成 proven（幂等）。
* `check_completion()`：全部目标有证据 → 标记达成 → 立刻停（评测任务不走这里）。
* `impact_step()` / `ladder()` / `login_playbook()`：通用模式的"最后一公里"与对照矩阵文案。
"""

from __future__ import annotations

import contextlib
import json
import re
from typing import Any

from qsight.core import observed_gate as _og
from qsight.core import proof_gate as _pg

#: 目标类型（按语义分类，不按题型）
KINDS = ("fingerprint", "surface", "vuln_chain", "impact", "dump", "report", "access",
         "findall")

_KIND_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    # access 必须排在最前（docs/227）：实测「取得服务器权限或 web 权限（可写 shell、
    # 可执行命令）」因为没命中任何模式而落到默认 surface，被"活入口 18 个"直接证明 →
    # 任务 6 分钟就 goals_proven 收口，而目标（拿权限）根本没完成。
    ("access", re.compile(r"(取得.{0,8}权限|获取.{0,8}权限|拿到.{0,8}权限|服务器权限|"
                          r"web\s*权限|可写\s*shell|拿\s*shell|getshell|webshell|"
                          r"权限获取|提权|接管|控制服务器|管理员权限|后台权限)")),
    # findall（docs/248 P0-1）：目标是"发现所有漏洞/全面评估"，不是拿权限/flag。
    ("findall", re.compile(r"(发现.{0,10}(所有|全部).{0,4}漏洞|找全.{0,6}漏洞|漏洞清查|"
                           r"全面.{0,6}(评估|检查|漏洞|扫描)|完整.{0,6}安全(评估|测试)|"
                           r"完整.{0,6}渗透测试|覆盖.{0,8}所有.{0,4}(漏洞|入口))")),
    ("report", re.compile(r"(结论|报告|汇总|交付|总结|修复建议|remediation)")),
    # vuln_chain 必须排在 dump 之前（docs/222 P0-2）："未授权/越权漏洞 + PoC"里带"导出"这类词，
    # 以前会被判成 dump，而 dump 又硬要求 critical/high → 这类目标永远不满足。
    # surface 要排在 vuln_chain 之前（docs/227）："识别攻击面与入口（…参数注入点…）"
    # 以前因为含"注入"被判成 vuln_chain（要 finding），现在按"攻击面/入口清单"识别。
    ("surface", re.compile(r"(攻击面|攻击入口|入口清单|(?:识别|枚举|验证|整理|列出).{0,14}入口|"
                           r"入口.{0,6}(枚举|识别|清单)|路由清单|接口清单)")),
    ("vuln_chain", re.compile(r"(利用链|PoC|poc|中高危|漏洞|越权|未授权|IDOR|idor|注入|"
                              r"命令执行|文件读取|SSRF|XSS)")),
    ("dump", re.compile(r"(敏感数据|文件内容|全部数据|dump|泄露的数据|数据本身|导出全部)")),
    ("fingerprint", re.compile(r"(指纹|版本|框架|中间件|技术栈|CMS|组件|可达)")),
)


def task_mode(task: dict[str, Any] | None = None, *, title: str = "") -> str:
    """`bench` = 有平台题号/评分；其余一律 `engagement`（真实授权测试）。"""
    blob = f"{title or ''} {(task or {}).get('title') or ''} {(task or {}).get('code') or ''}"
    if "TSecBench" in blob or re.search(r"\[[A-Za-z0-9]+\]|bctf\d{4}", blob):
        return "bench"
    return "engagement"


def mode_of(ctx: Any) -> str:
    """上下文里的模式（同步读 memo；没设过就按 engagement 处理并写回）。"""
    extra = getattr(ctx, "extra", None)
    memo = extra.setdefault("task_memo", {}) if isinstance(extra, dict) else None
    if isinstance(memo, dict):
        m = memo.get("mode")
        if m in ("bench", "engagement"):
            return m
        memo["mode"] = "engagement"
    return "engagement"


def set_mode(ctx: Any, mode: str) -> None:
    extra = getattr(ctx, "extra", None)
    if isinstance(extra, dict):
        extra.setdefault("task_memo", {})["mode"] = str(mode or "engagement")


async def ensure_mode(ctx: Any) -> str:
    """从任务标题确认模式（一次查库，之后走 memo）。"""
    mode = mode_of(ctx)
    if mode == "bench":
        return mode
    with contextlib.suppress(Exception):
        row = await ctx.store._fetchone("SELECT title FROM tasks WHERE id=?", (ctx.task_id,))
        if row and task_mode(None, title=str(row["title"] or "")) == "bench":
            set_mode(ctx, "bench")
            return "bench"
    return mode_of(ctx)


def is_bench(ctx: Any) -> bool:
    return mode_of(ctx) == "bench"


async def mode_for_task(store: Any, task_id: str) -> str:
    """按任务标题判模式（没有 ctx 的路径用这个：链推进、planner 上下文都只拿得到 store）。"""
    try:
        row = await store._fetchone("SELECT title FROM tasks WHERE id=?", (task_id,))
        title = str((row or {"title": ""})["title"] or "")
    except Exception:                                        # noqa: BLE001
        title = ""
    return task_mode(None, title=title)


def goal_kind(summary: str, payload: dict | None = None) -> str:
    """目标 → 类型（可被 payload.kind 覆盖）。"""
    if isinstance(payload, dict) and payload.get("kind") in KINDS:
        return str(payload["kind"])
    text = str(summary or "")
    for kind, pat in _KIND_PATTERNS:
        if pat.search(text):
            return kind
    # 默认别再用 surface（最松：几个 2xx 就成立）——落到 vuln_chain（要带流量的 finding）
    return "vuln_chain"


def is_assessment_task(task: dict[str, Any] | None) -> bool:
    """漏洞评估类任务（不是 TSecBench，也不绑定某个题目）。"""
    t = task or {}
    if str(t.get("mode") or "") == "assessment":
        return True
    text = " ".join(str(t.get(k) or "") for k in ("title", "goal"))
    return any(x in text for x in ("漏洞评估", "所有可复现漏洞", "全面漏洞评估",
                                   "确认目标范围内所有可复现"))


async def assessment_report_gate(store: Any, task_id: str) -> tuple[bool, str]:
    """评估类任务的收尾质量门：高危/中危必须有报告，不能 candidate-only 完成。

    这是从三个已完成任务复盘出来的通用约束：
    - 教育test1 只有 medium candidate、report 为空，2 轮就 done；
    - 颖投的 medium candidate 曾长期没有报告；
    - 报告与 finding 是同一交付物的两面，缺一面就不算评估完成。

    2027-01-01 收口修复：负向 finding（not_reproduced/discarded/refuted 等）是
    “经过验证后排除”的结论，不要求再写正向漏洞报告；否则一个真正被证伪的
    medium/high 会永久卡住报告门禁（t1 #15 即此事故）。负向 finding 仍保留在
    findings 与 final_report 的“已证伪/否定”清单中，不当作已确认漏洞。
    """
    task: dict[str, Any] = {}
    with contextlib.suppress(Exception):
        task = await store.get_task(task_id) or {}
    if not is_assessment_task(task):
        return True, ""
    rows: list[dict[str, Any]] = []
    with contextlib.suppress(Exception):
        rows = [dict(r) for r in await store._fetchall(
            "SELECT id, severity, verify_state, report FROM findings"
            " WHERE task_id=? AND lower(severity) IN ('critical','high','medium')"
            " AND COALESCE(status,'')<>'merged'"
            " ORDER BY id", (task_id,))]
    missing = [
        int(r["id"]) for r in rows
        if str(r.get("verify_state") or "").strip().lower() not in _NEGATIVE_VERIFY_STATES
        and not str(r.get("report") or "").strip()
    ]
    if missing:
        return (False, "评估收尾门禁：高/中危 finding（非否定结论）缺少报告："
                       + "、".join(f"#{i}" for i in missing[:8]))
    return True, ""


# docs/327：评估类任务的完成门禁不能只看"目标都 proven"或"报告非空"。
# 高/中危 candidate/suspect 必须变成 verified + proof；如果整份评估确认只有
# low/info（没有 verified 的高/中危），任务报告必须明确写出"未发现高/中危"，
# 并列出覆盖面与缺口——否则 `goals_proven / done` 会把"尚未验证"误读成
# "评估完成且没有更多问题"。这两组信息必须来自任务级报告，不能靠 finding
# 的 severity 或 verify_state 字段自己推断"没问题"。
_NEGATIVE_VERIFY_STATES = {
    "not_reproduced", "not-reproduced", "notreproduced", "discarded", "false_positive",
    "false-positive", "invalid", "refuted", "rejected",
}
_HIGH_MEDIUM = ("critical", "high", "medium")

_NO_HIGH_STATEMENT_CN = re.compile(
    r"(?:未发现|未确认|未检出|未识别到?|没有发现|没发现|未见|不存在|无)\s*"
    r"(?:任何\s*)?(?:已?确认(?:的)?\s*)?"
    r"(?:(?:高危?|中危?|严重)(?:\s*[/、,，和与及或]\s*(?:高危?|中危?|严重))*|"
    r"高\s*[/、,，和与及或]\s*中(?:危)?|中\s*[/、,，和与及或]\s*高(?:危)?|中高(?:危)?)"
    r"(?:级别|危)?(?:及以上)?(?:的)?"
    r"(?:漏洞|问题|风险|finding|发现|缺陷|条目)?",
    re.I)
_NO_HIGH_STATEMENT_CN_REV = re.compile(
    r"(?:高危?|中危?|严重|高\s*[/、,，和与及或]\s*中(?:危)?|中高(?:危)?)"
    r"[^。\n；;]{0,20}?(?:未发现|未确认|未检出|没有发现|为\s*0|0\s*条)",
    re.I)
_SEVERITY_EN = r"(?:critical|high|medium)(?:[-\s]?(?:severity|risk))?"
_NO_HIGH_STATEMENT_EN = re.compile(
    r"\b(?:no|none|zero|without|not\s+found|there\s+(?:are|were)\s+no)\s+"
    r"(?:any\s+)?(?:confirmed\s+|verified\s+)?"
    r"(?:" + _SEVERITY_EN + r"(?:[\s/,、&+-]+(?:or|and)?\s*" + _SEVERITY_EN + r")*)\s*"
    r"(?:findings?|vulnerabilit(?:y|ies)|issues?|risks?|problems?|bugs?)?\b",
    re.I)
_NO_HIGH_STRUCTURED = re.compile(
    r"no[_-]?high(?:[_-]?(?:or[_-]?medium)?)?[_-]?statement\s*[:=]\s*true",
    re.I)

_COVERAGE_MARKERS = re.compile(
    r"(?:覆盖|已测|已检查|已扫描|测试范围|检查范围|评估范围|已知入口|入口清单|入口总数|"
    r"coverage|covered|tested|test\s+scope|assessed\s+scope)", re.I)
_GAP_MARKERS = re.compile(
    r"(?:缺口|未覆盖|未测试|未测|未验证|未确认|未检查|未能验证|待补充|待确认|"
    r"已知限制|限制条件|后续|依赖|遗留|超出范围|不在(?:本次)?范围|候选|疑点|"
    r"gaps?|untested|not\s+covered|not\s+verified|unverified|limitations?|follow[- ]?up|"
    r"out\s+of\s+scope|candidate|suspect)", re.I)


def has_no_high_statement(text: Any) -> bool:
    """报告是否**显式**声明"未发现高/中危"（中英文与结构化标记均可）。

    只认明确的否定声明；"发现 medium candidate" / "高/中危未验证" 都不算。
    """
    value = str(text or "")
    if not value.strip():
        return False
    if _NO_HIGH_STRUCTURED.search(value):
        return True
    return bool(_NO_HIGH_STATEMENT_CN.search(value)
                or _NO_HIGH_STATEMENT_CN_REV.search(value)
                or _NO_HIGH_STATEMENT_EN.search(value))


def has_coverage_gap_statement(text: Any) -> bool:
    """报告是否列出覆盖面，并说明未覆盖/未验证/后续依赖等缺口。"""
    value = str(text or "")
    return bool(value.strip()
                and _COVERAGE_MARKERS.search(value)
                and _GAP_MARKERS.search(value))


async def task_report_text(store: Any, task_id: str) -> str:
    """任务级报告正文（knowledge kind=report，按写入时间倒序合并最近 5 份）。"""
    parts: list[str] = []
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT body FROM knowledge WHERE task_id=? AND kind='report'"
            " ORDER BY id DESC LIMIT 5", (task_id,))
        parts = [str(r["body"] or "") for r in (rows or [])]
    return "\n\n".join(p for p in parts if p.strip())


async def assessment_completion_gate(store: Any, task_id: str) -> tuple[bool, str]:
    """docs/327 评估任务完成门禁。

    返回 ``(ok, why)``：

    * 高/中危 ``candidate/suspect``（或 verified 但 proof 不足）→ 必须继续验证，
      不得 goals_proven/done；
    * 高/中危全部 ``verified + proof_level>=3 + evidence_quotes`` → 允许收口；
    * 没有高/中危（只剩 low/info）→ 必须有任务级报告，且报告显式写
      "未发现高/中危"并交代覆盖与缺口，否则不得把低危当成评估完成。
    """
    task: dict[str, Any] = {}
    with contextlib.suppress(Exception):
        task = await store.get_task(task_id) or {}
    if not is_assessment_task(task):
        # Non-assessment tasks normally return early (legacy semantics).  When
        # the opt-in hardening flags are on, still enforce them here because
        # task.collect/finalize call this gate whenever ``goals_done`` is true.
        # Flags off => zero change for existing general/bench tasks.
        _ngate = await _pg.proof_cert_gate(store, task_id)
        _shadow = await _pg.proof_gate_shadow_enabled(store, task_id)
        if _ngate.strict_goal:
            _sg_ok, _sg_why = await _pg.strict_goal_evidence_gate(store, task_id)
            if not _sg_ok:
                if _shadow:
                    await _pg.note_proof_gate_shadow(
                        store, task_id, gate="strict_goal_evidence", why=_sg_why)
                else:
                    return (False, _sg_why)
        if _ngate.active:
            try:
                _nrows = [dict(r) for r in await store._fetchall(
                    "SELECT id, severity, verify_state, proof_level,"
                    " COALESCE(evidence_quotes,'') evidence_quotes,"
                    " COALESCE(traffic_refs,'[]') traffic_refs"
                    " FROM findings WHERE task_id=? AND COALESCE(status,'')<>'merged'"
                    " ORDER BY id", (task_id,))]
            except Exception as exc:                           # noqa: BLE001
                return (False, f"完成门禁加固：读取 findings 失败（{type(exc).__name__}）")
            bad: list[str] = []
            for _r in _nrows:
                if not _pg.verified_with_proof(_r):
                    continue
                _ok, _why = await _ngate.check(_r)
                if not _ok:
                    bad.append(f"#{int(_r.get('id') or 0)} {_why}")
            if bad:
                _why_bad = ("完成门禁加固：verified+proof finding 缺少可离线验证的 "
                            "ProofObject 或完整证据快照，暂不得 goals_proven/done："
                            + "；".join(bad[:6]))
                if _shadow:
                    await _pg.note_proof_gate_shadow(
                        store, task_id, gate="proof_cert/snapshot", why=_why_bad)
                else:
                    return (False, _why_bad)
        return True, ""
    # strict_goal_evidence (default off): proven goals must carry evidence whose
    # text is target-relevant.  This runs here so collect/finalize/check_completion
    # all see the same verdict for assessment tasks.
    _sg_ok, _sg_why = await _pg.strict_goal_evidence_gate(store, task_id)
    if not _sg_ok:
        _shadow = await _pg.proof_gate_shadow_enabled(store, task_id)
        if _shadow:
            await _pg.note_proof_gate_shadow(
                store, task_id, gate="strict_goal_evidence", why=_sg_why)
        else:
            return (False, _sg_why)
    _cert_gate = await _pg.proof_cert_gate(store, task_id)
    _shadow = await _pg.proof_gate_shadow_enabled(store, task_id)
    try:
        rows = [dict(r) for r in await store._fetchall(
            "SELECT id, title, severity, verify_state, impact_state, proof_level,"
            " COALESCE(evidence_quotes,'') evidence_quotes,"
            " COALESCE(traffic_refs,'[]') traffic_refs, COALESCE(report,'') report"
            " FROM findings WHERE task_id=? AND COALESCE(status,'')<>'merged'"
            " ORDER BY id", (task_id,))]
    except Exception as exc:                                # noqa: BLE001
        return (False, f"评估完成门禁：读取 findings 失败（{type(exc).__name__}）")
    hot = [r for r in rows
           if str(r.get("severity") or "").strip().lower() in _HIGH_MEDIUM]
    blocked: list[tuple[dict[str, Any], str]] = []
    confirmed: list[dict[str, Any]] = []
    for r in hot:
        _ok, _why = await _cert_gate.check(r)
        if _ok:
            confirmed.append(r)
            continue
        state = str(r.get("verify_state") or "candidate").strip().lower()
        if state in _NEGATIVE_VERIFY_STATES:
            continue
        if _shadow and _cert_gate.active and _pg.verified_with_proof(r):
            # Grayscale: the base verification/proof-quote predicate passed; only
            # the newly-enabled certificate/snapshot requirement failed.  Record
            # it instead of blocking until operators confirm no false positives.
            await _pg.note_proof_gate_shadow(
                store, task_id, gate="proof_cert/snapshot", why=_why)
            confirmed.append(r)
            continue
        blocked.append((r, _why))
    if blocked:
        detail = "、".join(
            f"#{int(r['id'])} {str(r.get('severity') or '').lower()}/"
            f"{str(r.get('verify_state') or 'candidate')}"
            + (f"（{why}）" if why else "")
            for r, why in blocked[:8])
        return (False,
                "评估完成门禁：高/中危 finding 尚未 verified+proof，"
                f"不得 goals_proven/done：{detail}；"
                "需独立复核为 verified 且 proof_level>=3、evidence_quotes 非空")
    if confirmed:
        # 评估成功标准（assessment 模板）：高/中危 finding 必须有报告。
        # 之前只有 findall 的 evidence_for 调 assessment_report_gate，普通评估
        # 任务在 verified+proof 后即使单条报告为空也能 goals_proven —— 成功标准
        # 没有真正被执行。这里把报告要求并入完成门禁（同一口径）。
        okr, whyr = await assessment_report_gate(store, task_id)
        if not okr:
            return (False, whyr)
        return (True,
                f"评估完成门禁：高/中危 finding {len(confirmed)} 条均已 verified+proof")
    report = await task_report_text(store, task_id)
    if not report.strip():
        return (False,
                "评估完成门禁：当前仅有低危/信息 finding（或没有 finding），"
                "缺少任务级报告；报告必须显式声明“未发现高/中危”并列出覆盖与缺口")
    if not has_no_high_statement(report):
        return (False,
                "评估完成门禁：只有低危/信息 finding 时，任务报告必须显式声明"
                "“未发现高/中危”（no high/medium statement）")
    if not has_coverage_gap_statement(report):
        return (False,
                "评估完成门禁：任务报告必须同时列出覆盖范围与未覆盖/未验证缺口"
                "（coverage/gaps）")
    return (True,
            "评估完成门禁：仅低危/信息 finding，任务报告已显式声明"
            "未发现高/中危并列出覆盖与缺口")


async def assessment_success_status(store: Any, task_id: str) -> dict[str, Any]:
    """评估任务「成功标准」的结构化核对（供终稿报告 / 停止收尾复用）。

    成功标准来自 assessment 模板：**高/中危 finding 有报告；输出证据索引、修复建议
    和未确认缺口；不要求 flag**。这里只读取库内现状（不写库、不改 finding）：

    * ``report_gate``：高/中危 finding 是否有单条报告（``assessment_report_gate``）；
    * ``completion_gate``：未验证高/中危 candidate 是否仍阻塞完成
      （``assessment_completion_gate``；candidate 只能进缺口，不能写成 verified）；
    * ``candidate_ids`` / ``hot_candidate_ids``：未验证候选（缺口）清单；
    * ``missing_report_ids``：缺单条报告的高/中危 finding（成功标准缺口）；
    * ``checks`` / ``gaps``：可直接渲染进报告的核对项与缺口说明。

    非评估任务返回 ``applicable=False, met=True``（不干扰其它模式）。
    """
    task: dict[str, Any] = {}
    with contextlib.suppress(Exception):
        task = await store.get_task(task_id) or {}
    if not is_assessment_task(task):
        return {
            "applicable": False, "met": True, "checks": [], "gaps": [],
            "candidate_ids": [], "hot_candidate_ids": [], "confirmed_hot_ids": [],
            "missing_report_ids": [], "negative_ids": [], "total": 0,
            "report_gate": {"ok": True, "why": ""},
            "completion_gate": {"ok": True, "why": ""},
        }
    rows: list[dict[str, Any]] = []
    try:
        rows = [dict(r) for r in await store._fetchall(
            "SELECT id, severity, verify_state, proof_level,"
            " COALESCE(evidence_quotes,'') evidence_quotes,"
            " COALESCE(traffic_refs,'[]') traffic_refs, COALESCE(report,'') report"
            " FROM findings WHERE task_id=? AND COALESCE(status,'')<>'merged'"
            " ORDER BY id", (task_id,))]
    except Exception:                                        # noqa: BLE001
        rows = []
    _cert_gate = await _pg.proof_cert_gate(store, task_id)
    hot = [r for r in rows
           if str(r.get("severity") or "").strip().lower() in _HIGH_MEDIUM]
    negative_ids = [int(r["id"]) for r in rows
                    if str(r.get("verify_state") or "").strip().lower() in _NEGATIVE_VERIFY_STATES]
    # 负向 finding 不要求正向报告（与 assessment_report_gate 同一口径）。
    missing_report_ids = [
        int(r["id"]) for r in hot
        if str(r.get("verify_state") or "").strip().lower() not in _NEGATIVE_VERIFY_STATES
        and not str(r.get("report") or "").strip()
    ]
    candidates: list[dict[str, Any]] = []
    confirmed_hot: list[dict[str, Any]] = []
    for _r in rows:
        _ok = await _cert_gate.ok(_r)
        if _ok:
            if str(_r.get("severity") or "").strip().lower() in _HIGH_MEDIUM:
                confirmed_hot.append(_r)
            continue
        if str(_r.get("verify_state") or "candidate").strip().lower() \
                not in _NEGATIVE_VERIFY_STATES:
            candidates.append(_r)
    hot_candidates = [r for r in candidates
                      if str(r.get("severity") or "").strip().lower() in _HIGH_MEDIUM]
    try:
        report_ok, report_why = await assessment_report_gate(store, task_id)
    except Exception as exc:                                 # noqa: BLE001
        report_ok, report_why = False, f"评估报告门禁异常：{type(exc).__name__}: {exc}"
    try:
        completion_ok, completion_why = await assessment_completion_gate(store, task_id)
    except Exception as exc:                                 # noqa: BLE001
        completion_ok, completion_why = False, f"评估完成门禁异常：{type(exc).__name__}: {exc}"

    gaps: list[str] = []
    if missing_report_ids:
        gaps.append("高/中危 finding 缺少单条报告（成功标准未满足）："
                    + "、".join(f"#{i}" for i in missing_report_ids[:20]))
    for r in hot_candidates:
        gaps.append(
            f"未验证高/中危候选（列入缺口，不计为已确认漏洞）：#{int(r['id'])} "
            f"{str(r.get('severity') or '').lower()}/{str(r.get('verify_state') or 'candidate')}")
    if not completion_ok and not hot_candidates and completion_why:
        gaps.append(completion_why)
    if not report_ok and report_why and not missing_report_ids:
        gaps.append(report_why)

    hot_ids = [int(r["id"]) for r in hot_candidates]
    checks = [
        {"id": "medium_high_finding_report", "ok": not missing_report_ids,
         "detail": ("高/中危 finding（非否定结论）均有单条报告" if not missing_report_ids else
                    "高/中危 finding（非否定结论）缺少报告：" + "、".join(
                        f"#{i}" for i in missing_report_ids[:20]))},
        {"id": "unverified_candidate_in_gaps", "ok": True,
         "detail": ("未验证候选列入缺口（candidate 不写成 verified）："
                    + "、".join(f"#{i}" for i in hot_ids[:20]))
         if hot_ids else "无未验证高/中危候选"},
        {"id": "hot_verified_with_proof", "ok": not hot_ids,
         "detail": ("没有未验证的高/中危候选" if not hot_ids else
                    "仍有未验证高/中危候选（未达到 verified+proof）：" + "、".join(
                        f"#{int(r['id'])} {str(r.get('severity') or '').lower()}/"
                        f"{str(r.get('verify_state') or 'candidate')}" for r in hot_candidates[:20]))},
        {"id": "completion_gate", "ok": bool(completion_ok),
         "detail": completion_why or "评估完成门禁通过"},
        {"id": "report_gate", "ok": bool(report_ok),
         "detail": report_why or "评估报告门禁通过"},
    ]
    # candidate 在缺口里只作“未验证”陈述；成功标准是否满足由 report/completion 门禁
    # 与候选缺口清单共同决定（输出证据索引/修复建议由终稿报告生成器负责）。
    met = bool(report_ok and completion_ok)
    return {
        "applicable": True,
        "met": met,
        "checks": checks,
        "gaps": gaps,
        "candidate_ids": [int(r["id"]) for r in candidates],
        "hot_candidate_ids": hot_ids,
        "confirmed_hot_ids": [int(r["id"]) for r in confirmed_hot],
        "negative_ids": negative_ids,
        "missing_report_ids": missing_report_ids,
        "total": len(rows),
        "report_gate": {"ok": bool(report_ok), "why": report_why},
        "completion_gate": {"ok": bool(completion_ok), "why": completion_why},
    }


async def evidence_for(store: Any, task_id: str, kind: str) -> tuple[bool, str]:
    """这个类型的证据够不够（只查库，不猜）。返回 (是否满足, 证据说明)。"""
    async def one(sql: str, *a: Any) -> Any:
        # 归一（docs/218 P0-1）：只要 1 个参数且是 tuple，就展开 —— aiosqlite 绑参
        # 不接受嵌套 tuple，会抛 ProgrammingError 并被上层的 suppress 静默吞掉。
        if len(a) == 1 and isinstance(a[0], (tuple, list)):
            a = tuple(a[0])
        return await store._fetchone(sql, a)

    # docs/359 P0-1：目标自动证明只认 verified+proof finding / 有效 ProofObject
    # （以及平台 flag 进度）；2xx、资产数、finding 计数都不再单独构成 proof。
    try:
        _proof_findings = await _og.proof_backed_findings(store, task_id, limit=50)
    except Exception:                                        # noqa: BLE001
        _proof_findings = []
    # require_proof_cert / evidence_snapshot_required (default off): findings
    # without an offline-valid ProofObject / intact snapshots cannot count as
    # proof for any evidence kind below.
    if _proof_findings:
        try:
            _proof_findings = await _pg.filter_proof_backed_findings(
                store, task_id, _proof_findings)
        except Exception:                                    # noqa: BLE001
            # Fail-closed: if flag evaluation/gate loading breaks, do not let
            # unvalidated findings count as proof.
            _proof_findings = []
    try:
        _proof_objects = await _og.validated_proof_objects(store, task_id, limit=8)
    except Exception:                                        # noqa: BLE001
        _proof_objects = []
    _has_proof = bool(_proof_findings or _proof_objects)
    _proof_why = (f"verified+proof finding {len(_proof_findings)} 条 / "
                  f"有效 ProofObject {len(_proof_objects)} 个")

    if kind == "fingerprint":
        # assets 没有 task_id 列（通过 task_assets 关联）—— 以前这里 SQL 直接报
        # `no such column: task_id`，被上层 suppress 吞掉 → revalidate 永远跑不完（docs/231）。
        # docs/322：指纹事实只算**可复核**的 observed 事实（payload.observed=true 且
        # provenance 仍能对上 exchange/activity）—— 模型自述/输入回显/来源已失效的
        # 未观察事实不能证明"可达/指纹"目标；真实 2xx/3xx 流量仍可直接证明。
        r = await one(
            "SELECT (SELECT COUNT(*) FROM task_assets ta JOIN assets a ON a.id=ta.asset_id"
            "        WHERE ta.task_id=?) a,"
            " (SELECT COUNT(*) FROM exchanges WHERE task_id=?"
            "   AND status BETWEEN 200 AND 399) x", task_id, task_id)
        d = dict(r) if r else {}
        a = int(d.get("a") or 0)
        x = int(d.get("x") or 0)
        f = await _og.observed_fact_count(
            store, task_id, any_of=("endpoint", "指纹", "框架", "server"))
        # docs/359 P0-1：2xx/资产/observed 事实计数不再自动证明可达/指纹目标；
        # 必须有 verified+proof finding 或有效 ProofObject。计数只用于说明。
        return (_has_proof,
                f"{_proof_why}；资产 {a} 个 / 指纹事实 {f} 条 / 2xx-3xx 流量 {x} 条"
                "（后三者不作为 proof）")

    if kind == "access":
        # docs/230：权限类目标必须**真的拿到东西**——已复核 + 文本里出现"拿权"证据词
        # （命令执行/回显/shell/写文件/登录成功/管理员/会话）。**不能**只看 severity：
        # 实测一条 high 的"硬编码 AES 密钥泄露"（信息泄露，没登录成功）把
        # "取得服务器权限或 Web 应用权限"证明成了真 → 6 分钟收口。
        _mk = ("命令执行", "命令回显", "执行命令", "shell", "webshell", "rce",
               "写入文件", "写文件", "文件写入", "上传成功", "任意文件写",
               "登录成功", "成功登录", "已登录", "拿到会话", "获得会话", "会话已获取",
               "管理员权限", "管理员身份", "后台权限", "后台登录", "越权访问后台",
               "越权读取", "跨用户", "跨租户")
        n = 0
        for _r in _proof_findings:
            _blob = f"{_r.get('title') or ''} {_r.get('evidence') or ''}".lower()
            if any(m.lower() in _blob for m in _mk):
                n += 1
        # 有效 ProofObject 本身也是 proof（docs/359：finding verified OR proof object valid）
        for _p in _proof_objects:
            _claim = str(_p.get("claim") or "").lower()
            if any(m.lower() in _claim for m in _mk):
                n += 1
        return (n >= 1, f"权限类硬证据（verified+proof finding / 有效 ProofObject）{n} 条")

    if kind == "findall":
        # 全面评估类目标：**看覆盖面和检查面，不看是否拿到 flag/权限**（docs/248 P0-1）。
        # 已知入口覆盖 ≥80%（已知 <3 时免检）且至少试过 4 个检查维度才算"找全了"；
        # 有未复核 finding 不阻挡"评估完成"（报告会带疑点），但没有 finding 也允许完成——
        # 目标本身就是"把该看的都看过、把确认的都写上"。
        try:
            from qsight.core import coverage as _cov_f

            g = await _cov_f.gaps(store, task_id)
            known = len(g.get("known") or [])
            cov = float(g.get("coverage") or 0.0)
            dims = sum(1 for d, v in (g.get("dims") or {}).items()
                       if d != "baseline" and v)
            ok = ((known < 3 or cov >= 0.8) and dims >= 4)
            if not ok:
                return (False, f"覆盖 {cov:.0%}（已知入口 {known}）· 已试维度 {dims}/6（需 ≥4）")
            okr, whyr = await assessment_report_gate(store, task_id)
            if not okr:
                return (False, whyr)
            # docs/327：覆盖达标 + 报告非空还不够；高/中危 candidate/suspect
            # 不能算"找全了"。评估完成门禁不通过 → 这个目标也不能算 proven。
            okg, whyg = await assessment_completion_gate(store, task_id)
            if not okg:
                return (False, whyg)
            return (True, f"覆盖 {cov:.0%}（已知入口 {known}）· 已试维度 {dims}/6（需 ≥4）")
        except Exception as exc:                            # noqa: BLE001
            return (False, f"findall evidence error: {type(exc).__name__}")

    if kind == "surface":
        r = await one(
            "SELECT COUNT(DISTINCT path) p, COUNT(*) n FROM exchanges WHERE task_id=?"
            " AND status BETWEEN 200 AND 399", task_id)
        p = int((r or {"p": 0})["p"] or 0)
        n = int((r or {"p": 0, "n": 0})["n"] or 0)
        # docs/359 P0-1：2xx 命中的入口数不能证明目标；需 verified+proof 或证明证书。
        return (_has_proof,
                f"{_proof_why}；活入口 {p} 个 / 2xx-3xx {n} 条（仅作覆盖说明，不作 proof）")

    if kind == "vuln_chain":
        # docs/327：candidate/suspect（或 verified 但无 proof）的高/中危 finding
        # 只是"疑点"，不能证明"已确认一条可复现利用链/PoC"。必须 verified+proof。
        n_linked = sum(1 for r in _proof_findings if r.get("traffic_refs"))
        n = n_linked + len(_proof_objects)
        return (n >= 1, f"带真实流量/证据引用的 verified+proof finding {n_linked} 条 / "
                        f"有效 ProofObject {len(_proof_objects)} 个")

    if kind == "impact":
        # docs/327：不再因为 severity=high 或"曾经 verified"就证明影响。
        n = len(_proof_findings) + len(_proof_objects)
        return (n >= 1, f"verified+proof 漏洞 {len(_proof_findings)} 条 / "
                        f"有效 ProofObject {len(_proof_objects)} 个")

    if kind == "dump":
        # docs/222 P0-2：不再硬要求 critical/high —— 越权/信息泄露挖出来大多是 medium，
        # 只要"已复核（verified+proof）或有效 ProofObject"就算证明。
        n = len(_proof_findings) + len(_proof_objects)
        return (n >= 1, f"已复核（verified+proof）finding {len(_proof_findings)} 条 / "
                        f"有效 ProofObject {len(_proof_objects)} 个")

    if kind == "report":
        # docs/322/359：报告/结论事实只算可复核 observed；且必须同时有
        # verified+proof finding 或有效 ProofObject —— 仅「有 finding 数 / 有报告事实」
        # 不再自动证明报告类目标。
        r = await one(
            "SELECT COUNT(*) fd FROM findings WHERE task_id=?"
            " AND COALESCE(status,'') <> 'merged'", (task_id,))
        fd = int((r or {"fd": 0})["fd"] or 0)
        f = await _og.observed_fact_count(
            store, task_id, any_of=("report", "报告", "结论"))
        return (f >= 1 and _has_proof,
                f"报告/结论 observed 事实 {f} 条；{_proof_why}；"
                f"finding 总数 {fd} 条（仅计数，不作 proof）")

    return (False, "")


async def revalidate(store: Any, task_id: str) -> list[int]:
    """把"已 proven 但按当前判据证据不再成立"的目标退回 open（docs/231）。

    实因：判据被收紧（access 不再认 severity 捷径 / 自动复测不再把 200 当复现）后，
    旧数据里那些靠松判据标成 proven 的目标会一直挂着 → 续跑时立刻又 goals_proven 收口。
    """
    rows = await store._fetchall(
        "SELECT id, summary, COALESCE(payload,'{}') payload FROM exploration_nodes"
        " WHERE task_id=? AND kind='goal' AND state='proven'", (task_id,))
    back: list[int] = []
    for g in rows or []:
        try:
            payload = json.loads(g["payload"] or "{}") or {}
        except Exception:                                   # noqa: BLE001
            payload = {}
        kind = goal_kind(str(g["summary"] or ""), payload)
        try:
            ok, why = await evidence_for(store, task_id, kind)
        except Exception as exc:                            # noqa: BLE001
            await _note_error(store, task_id, f"revalidate#{g['id']} {type(exc).__name__}: {exc}")
            continue
        if ok:
            continue
        with contextlib.suppress(Exception):
            await store.update_node(int(g["id"]), state="open")
        with contextlib.suppress(Exception):
            await store.add_activity(
                task_id, int(g["id"]), 0, "system", "目标回退（证据不足）",
                f"#{g['id']} {kind}：按当前判据 {why} → 退回 open，继续测", kind="system")
        back.append(int(g["id"]))
    return back


async def depth_ok(store: Any, task_id: str) -> tuple[bool, str]:
    """收口前的"深度门槛"（docs/231）：别 6 分钟、19 条意图就宣布目标达成。

    三个条件都要满足：
      * 已完成意图 ≥ 10；
      * 已知入口覆盖率 ≥ 60%（已知入口 < 4 时免检）；
      * 至少试过 2 个维度（参数 / 身份 / 方法 / 注入 / 文件 / 业务动作）。
    """
    try:
        row = await store._fetchone(
            "SELECT (SELECT COUNT(*) FROM exploration_nodes WHERE task_id=? AND kind='intent'"
            "        AND state IN ('done','blocked')) n,"
            "       (SELECT COUNT(*) FROM exploration_nodes WHERE task_id=? AND kind='fact') f",
            (task_id, task_id))
        n = int((row or {"n": 0})["n"] or 0)
        from qsight.core import coverage as _cov_d

        g = await _cov_d.gaps(store, task_id)
        known = len(g.get("known") or [])
        cov = float(g.get("coverage") or 0.0)
        dims = sum(1 for d, v in (g.get("dims") or {}).items() if d != "baseline" and v)
        why = (f"意图 {n}（需 ≥10）· 覆盖 {cov:.0%}（需 ≥60%，已知入口 {known}）"
               f"· 已试维度 {dims}（需 ≥2）")
        if known == 0 and dims == 0:
            return True, "no coverage data yet"          # 没有覆盖数据（纯资产/离线）→ 不做深度门槛
        ok = (n >= 10 and (known < 4 or cov >= 0.6) and dims >= 2)
        return ok, why
    except Exception as exc:                                # noqa: BLE001
        return True, f"depth check skipped: {exc}"


async def prove_by_evidence(store: Any, task_id: str) -> list[tuple[int, str]]:
    """把所有证据已满足的 open 目标标成 proven。返回 [(goal_id, 证据)]。

    docs/218 P0-1：单目标失败不能拖垮整轮（逐目标 try），失败要留痕（`_note_error`），
    不再用 blanket suppress 把 ProgrammingError 吞成"什么都没发生"。
    """
    # 先按当前判据复核已证明的目标（docs/231）：判据收紧后旧的误证要退回 open
    with contextlib.suppress(Exception):
        from qsight.core import oracle_quality as _oq_audit
        await _oq_audit.audit_rce_findings(store, task_id)
    with contextlib.suppress(Exception):
        await revalidate(store, task_id)
    goals = await store._fetchall(
        "SELECT id, summary, COALESCE(payload,'{}') payload FROM exploration_nodes"
        " WHERE task_id=? AND kind='goal' AND COALESCE(state,'open')<>'proven'", (task_id,))
    done: list[tuple[int, str]] = []
    for g in goals or []:
        try:
            payload: dict = {}
            with contextlib.suppress(Exception):
                payload = json.loads(g["payload"] or "{}") or {}
            kind = goal_kind(str(g["summary"] or ""), payload)
            ok, why = await evidence_for(store, task_id, kind)
            if not ok:
                continue
            # 证据判据已在 evidence_for 里按 observed/verified 过滤；这里用显式系统
            # 来源落库（evidence 串是判据摘要，不是 #id 引用）。docs/322。
            from qsight.core import observed_gate as _og

            okp, _whyp = await _og.prove_goal(
                store, task_id, int(g["id"]), f"[{kind}] {why}",
                system=True, source="engagement.evidence_for")
            if not okp:
                await _note_error(store, task_id, f"prove#{g['id']} rejected: {_whyp}")
                continue
            with contextlib.suppress(Exception):
                await store.add_activity(task_id, int(g["id"]), 0, "system",
                                         "目标已证明（证据）", f"#{g['id']} {kind}：{why}",
                                         kind="system")
            done.append((int(g["id"]), why))
        except Exception as exc:                              # noqa: BLE001
            await _note_error(store, task_id, f"prove#{g['id']} {type(exc).__name__}: {exc}")
    return done


async def _note_error(store: Any, task_id: str, text: str) -> None:
    """证据判据出错必须留痕（docs/218 P0-1）：被吞掉的异常这次直接吃掉了整个完成判据。"""
    with contextlib.suppress(Exception):
        await store.add_activity(
            task_id, 0, 0, "system", "目标证明出错",
            f"{str(text)[:200]}（只记一次，下轮继续尝试）", kind="system")


async def all_proven(store: Any, task_id: str) -> tuple[bool, str]:
    r = await store._fetchone(
        "SELECT COUNT(*) n, SUM(CASE WHEN state='proven' THEN 1 ELSE 0 END) p"
        " FROM exploration_nodes WHERE task_id=? AND kind='goal'", (task_id,))
    n = int((r or {"n": 0})["n"] or 0)
    p = int((r or {"n": 0, "p": 0})["p"] or 0)
    return (n > 0 and p >= n, f"{p}/{n}")


async def closure_cooldown_gate(store: Any, task_id: str) -> tuple[bool, str]:
    """Shared by BOTH collection closure paths (check_completion and
    task.collect): a fresh finding/merge must get at least one following
    planner round and a quiet window before goals_proven."""
    with contextlib.suppress(Exception):
        _r = await store._fetchone(
            "SELECT MAX(updated_at) u FROM findings WHERE task_id=?", (task_id,))
        _u = str((_r or {"u": ""})["u"] or "")
        if _u:
            _fresh = await store._fetchone(
                "SELECT 1 x FROM findings WHERE task_id=? AND "
                "datetime(updated_at) >= datetime('now','-300 seconds') LIMIT 1",
                (task_id,))
            if _fresh:
                return False, "最近 300 秒内 finding/证据有更新，先保留一轮利用/影响跟进"
            _lr = await store._fetchone(
                "SELECT MAX(created_at) t FROM activity WHERE task_id=? "
                "AND title LIKE '规划第 %'", (task_id,))
            _lt = str((_lr or {"t": ""})["t"] or "")
            if _lt and str(_lt) <= str(_u):
                return False, "最近 finding 更新后还没有新的规划轮次；先进入下一轮再判断是否收口"
    return True, ""


async def check_completion(ctx: Any, *, allow_stop: bool = True) -> bool:
    """通用任务的完成判据：全部目标有证据 → 立刻收口（评测任务不走这里）。"""
    await ensure_mode(ctx)
    if is_bench(ctx):
        return False
    # 显式 flag 契约：只有平台/候选提交确认全部 flag 才算完成；
    # 普通 finding/impact/report 不能把 flag 任务提前收口。
    with contextlib.suppress(Exception):
        _task = await ctx.store.get_task(ctx.task_id) or {}
        if str(_task.get("mode") or "") == "flag":
            from qsight.core import objective as _obj_flag
            from qsight.core import state_keys as _sk_flag

            _prog = str(await ctx.store.get_setting(
                _sk_flag.task_key("bench_flags", ctx.task_id), "") or "")
            _c, _t = _obj_flag.parse_progress(_prog)
            if not (_t > 0 and _c >= _t):
                return False
            if allow_stop:
                await _obj_flag.stop_soon(ctx, reason="all_flags_submitted")
            return True
    try:
        proved = await prove_by_evidence(ctx.store, ctx.task_id)
        ok, prog = await all_proven(ctx.store, ctx.task_id)
    except Exception as exc:                                  # noqa: BLE001
        await _note_error(ctx.store, ctx.task_id,
                          f"check_completion {type(exc).__name__}: {exc}")
        return False
    if not ok:
        return False
    # 深度门槛（docs/231）：目标都"有证据"不等于"测够了" —— 意图数 / 覆盖率 / 维度
    _d_ok, _d_why = await depth_ok(ctx.store, ctx.task_id)
    if not _d_ok:
        _flag = "depth_gate_noted"
        tmemo = (getattr(ctx, "extra", None) or {}).get("task_memo")
        if isinstance(tmemo, dict) and not tmemo.get(_flag):
            tmemo[_flag] = 1
            with contextlib.suppress(Exception):
                await ctx.store.add_activity(
                    ctx.task_id, 0, 0, "system", "深度不足，暂不收口",
                    f"{_d_why} —— 继续派「端点补齐 / 参数发散 / 对照矩阵 / 升级验证」等补深度",
                    kind="system")
        return False
    # docs/327：评估类任务的完成门禁。目标全 proven 但仍有高/中危
    # candidate/suspect，或 low-only 却没有显式覆盖/缺口声明 → 不能收口。
    # 2027-01-01 收口修复：low-only 任务级报告不能只在终态 finalize 里生成，
    # 否则“完成门禁要求报告、报告却等 goals_done 后才写”形成循环依赖。
    # 在 goals_done 判定前由运行路径确定性登记 knowledge report（不写终态、
    # 不改 finding；有 blocked 高/中危 candidate 时 helper 会拒绝生成）。
    with contextlib.suppress(Exception):
        from qsight.reports.final_report import ensure_runtime_assessment_report

        await ensure_runtime_assessment_report(ctx.store, ctx.task_id)
    _g_ok, _g_why = await assessment_completion_gate(ctx.store, ctx.task_id)
    if not _g_ok:
        _flag = "assessment_gate_noted"
        tmemo = (getattr(ctx, "extra", None) or {}).get("task_memo")
        if isinstance(tmemo, dict) and not tmemo.get(_flag):
            tmemo[_flag] = 1
            with contextlib.suppress(Exception):
                await ctx.store.add_activity(
                    ctx.task_id, 0, 0, "system", "评估完成门禁未通过，暂不收口",
                    f"{_g_why} —— 继续验证高/中危 finding，或补齐任务报告的"
                    "“未发现高/中危”声明与覆盖/缺口",
                    kind="system")
        return False
    # strict_goal_evidence (default off): proven goals need target-relevant proof.
    _sg_ok, _sg_why = await _pg.strict_goal_evidence_gate(ctx.store, ctx.task_id)
    if not _sg_ok:
        if await _pg.proof_gate_shadow_enabled(ctx.store, ctx.task_id,
                                              settings=getattr(ctx, "settings", None)):
            await _pg.note_proof_gate_shadow(
                ctx.store, ctx.task_id, gate="strict_goal_evidence", why=_sg_why)
            _sg_ok = True
    if not _sg_ok:
        _flag = "strict_goal_evidence_noted"
        tmemo = (getattr(ctx, "extra", None) or {}).get("task_memo")
        if isinstance(tmemo, dict) and not tmemo.get(_flag):
            tmemo[_flag] = 1
            with contextlib.suppress(Exception):
                await ctx.store.add_activity(
                    ctx.task_id, 0, 0, "system", "严格目标证据门禁未通过，暂不收口",
                    f"{_sg_why} —— 证明文本必须与目标相关；请补充目标相关证据",
                    kind="system")
        return False
    # Goal pass-line: auth surfaces (registration/login/session) must be
    # evidenced or formally blocked; a login page alone cannot prove them.
    with contextlib.suppress(Exception):
        from qsight.core import goal_pass as _gp
        _p_ok, _p_why = await _gp.auth_surfaces_ready(ctx.store, ctx.task_id)
        if not _p_ok:
            with contextlib.suppress(Exception):
                from qsight.core import decision_receipts as _dr
                await _dr.record(ctx.store, ctx.task_id, decision="goal_not_closed",
                                 rule="auth surface pass line", affected=_p_why,
                                 changed="goals_proven blocked until pass line met")
            with contextlib.suppress(Exception):
                await ctx.store.add_activity(
                    ctx.task_id, 0, 0, "system", "Goal pass line 未通过",
                    f"{_p_why} —— 不能以登录页代替注册/登录面", kind="system")
            return False
    # Closing cooldown: a finding/merge/verify that just changed must get one
    # exploitation follow-up window before goals_proven stops the run.  The old
    # path could close in the same second as "#146 merged into #138", leaving
    # obvious RCE/reset follow-ups unexamined.
    with contextlib.suppress(Exception):
        _r = await ctx.store._fetchone(
            "SELECT MAX(updated_at) u FROM findings WHERE task_id=?", (ctx.task_id,))
        _u = str((_r or {"u": ""})["u"] or "")
        if _u:
            _fresh = await ctx.store._fetchone(
            "SELECT 1 x FROM findings WHERE task_id=? AND "
                "datetime(updated_at) >= datetime('now','-300 seconds') LIMIT 1",
                (ctx.task_id,))
            if _fresh:
                _flag = "closure_cooldown_noted"
                _tm = (getattr(ctx, "extra", None) or {}).get("task_memo")
                if isinstance(_tm, dict) and not _tm.get(_flag):
                    _tm[_flag] = 1
                    with contextlib.suppress(Exception):
                        await ctx.store.add_activity(
                            ctx.task_id, 0, 0, "system", "收口冷却：刚有新发现",
                            "最近 300 秒内 finding/证据有更新，先保留一轮利用/影响跟进；"
                            "等情报冷却后再 goals_proven。", kind="system")
                return False
        # Also require at least one planner round AFTER the last finding update;
        # otherwise the same round that discovers/merges a finding can close
        # before anyone evaluates follow-up exploitation.
        with contextlib.suppress(Exception):
            _lr = await ctx.store._fetchone(
                "SELECT MAX(created_at) t FROM activity WHERE task_id=? "
                "AND title LIKE '规划第 %'", (ctx.task_id,))
            _lt = str((_lr or {"t": ""})["t"] or "")
            if _u and _lt and str(_lt) <= str(_u):
                _flag = "closure_round_noted"
                _tm = (getattr(ctx, "extra", None) or {}).get("task_memo")
                if isinstance(_tm, dict) and not _tm.get(_flag):
                    _tm[_flag] = 1
                    with contextlib.suppress(Exception):
                        await ctx.store.add_activity(
                            ctx.task_id, 0, 0, "system", "收口冷却：等待下一轮",
                            "最近 finding 更新后还没有新的规划轮次；先进入下一轮再判断是否收口。",
                            kind="system")
                return False
    from qsight.core import objective as _obj

    if not _obj.is_met(ctx):
        await _obj.mark_met(ctx, value=f"目标证据齐备 {prog}")
    with contextlib.suppress(Exception):
        await ctx.store.add_activity(
            ctx.task_id, 0, 0, "system", "全部目标已有证据 → 收口",
            f"进度 {prog}；本次新证明 {len(proved)} 个。按「结论 + 报告」收尾，不再开新面。",
            kind="system")
    if allow_stop:
        await _obj.stop_soon(ctx, reason="evidence_satisfied")
    return True


# --------------------------------------------------------------------- #
# 文案：通用模式下的"最后一公里"与证据梯子
# --------------------------------------------------------------------- #
_FLAG_PROTECT = (("submit_flag", "\x00SUB"), ("flag_hunt", "\x00HUNT"), ("flag_candidates", "\x00CAND"))


def scrub_flag(text: str) -> str:
    """通用模式下把上下文里的 "flag" 换成 "目标物"（docs/218 P0-2）。

    旧事实里全是「无 flag → 方向封闭」，进了 planner/worker 上下文以后模型就照着继续找 flag。
    工具名（submit_flag / flag_hunt）要保护，不能改。
    """
    s = str(text or "")
    if "flag" not in s.lower():
        return s
    for a, b in _FLAG_PROTECT:
        s = s.replace(a, b)
    import re as _re

    s = _re.sub(r"flag\s*\{[^}]{0,80}\}", "目标物", s, flags=_re.I)
    s = _re.sub(r"flag", "目标物", s, flags=_re.I)
    for a, b in _FLAG_PROTECT:
        s = s.replace(b, a)
    return s


def impact_step() -> str:
    """取代「取目标物 + submit_flag」的通用写法。"""
    return ("证明影响：用这条链读到**不该读**的数据（他人对象/配置/文件/命令回显），"
            "把请求与响应原文写进 `report_finding` 的 evidence；"
            "读到敏感内容（账号、密钥、身份信息）再 `record_fact` 并附原文")


def last_step() -> str:
    from qsight.core import objective as _obj  # noqa: F401  (保持依赖方向)

    return impact_step()


def ladder(entry: str = "") -> list[dict[str, Any]]:
    """每条入口的对照矩阵：一次跑完，判据是"响应差异"，不是"有没有 flag"。"""
    head = f"（入口 `{entry}`）" if entry else ""
    return [
        {"n": 1, "do": f"基线：匿名/身份A 正常请求{head}，记下状态码、长度、关键字段",
         "expect": "有可比基线"},
        {"n": 2, "do": "换标识：id/uid/orderNo 换成相邻值（±1、其它人、越界值）各一次",
         "expect": "返回他人数据或差异（越权/IDOR）"},
        {"n": 3, "do": "换身份：去掉凭据 / 换身份B / 换低权角色重放同一请求",
         "expect": "匿名/低权仍 200 且拿到数据 = 未授权访问"},
        {"n": 4, "do": "形状/注入：参数位换类型（数组/对象/单引号/编码）、换方法、"
                       "必要时 `probe_format`",
         "expect": "报错回显、布尔差异、长度差、延时"},
        {"n": 5, "do": "取证：把命中的最小请求 + 响应原文写进 `report_finding`"
                       "（title 写根因），敏感内容再 `record_fact`",
         "expect": "finding 有 evidence 与 traffic_refs"},
    ]


def login_playbook(url: str = "") -> list[dict[str, Any]]:
    """登录接口通用剧本（docs/224 P0-3：补「字段名 / 验证码 / 加密口令」三步）。

    实测：`/jeecgboot/sys/login` 打了 23 次没拿到会话 —— 该接口要 **用户名 + 加密口令 +
    验证码（checkKey/checkCode）**，而旧剧本只会 `probe_format` + 试弱口令。
    """
    tgt = url or "登录接口"
    return [
        {"n": 1, "do": f"`probe_format(url=\"{tgt}\")` 确认接受 JSON 还是表单",
         "expect": "哪种形状 200"},
        {"n": 2, "do": f"读登录页 / 同源 JS / 已有事实，抄下**登录字段名**："
                       "username、password、captcha / checkCode / checkKey / captchaId / sign / "
                       "encrypt 之类；响应若给 key/iv（如 getEncryptedString）一并记下",
         "expect": "列出该登录接口要求的完整字段清单"},
        {"n": 3, "do": f"按字段清单组装并 POST `{tgt}`：有加密/签名就先算（`bash` 用 node/openssl），"
                       "有验证码就先取（GET 验证码接口，或识别为固定值/可复用）；"
                       "先试真实/默认口令，再试注册/找回流程",
         "expect": "返回 token / Set-Cookie / 302 / success:true"},
        {"n": 4, "do": "登录失败两次就**不要再盲试弱口令** —— 回到第 2 步：换字段名、换验证码来源、"
                       "换加密方式（这是形状问题，不是口令问题）",
         "expect": "明确是形状/验证码/加密哪一环卡住"},
        {"n": 5, "do": "拿到会话 → `record_credential`，立刻用它访问一个需要鉴权的接口",
         "expect": "200 且拿到数据"},
        {"n": 6, "do": "再用匿名（不带凭据）重放同一接口", "expect": "越权/未授权可判定"},
    ]


def encrypted_login_playbook(url: str, key_url: str = "", algo: str = "") -> list[dict[str, Any]]:
    """带加密口令的登录剧本（docs/218 P1-2）：已经拿到硬编码 key/iv 的站点直接用。

    实测：`/sys/getEncryptedString` 返回固定 AES key/iv（finding #5），但意图一直停在
    "弱口令字典"和"取 flag"上，从没做过「取 key → 加密口令 → 提交登录」这条直路。
    """
    tgt = url or "登录接口"
    k = key_url or "取密钥接口（见 finding 证据里的 URL）"
    a = algo or "该站点用的加密算法（证据里写了就用那个）"
    return [
        {"n": 1, "do": f"取密钥：GET `{k}`，把 key/iv 原文记下来", "expect": "拿到 key/iv 明文"},
        {"n": 2, "do": f"用 `bash` 按 {a} 加密候选口令（环境有 node："
                       "`node -e \"crypto...\"`，或 `openssl enc`；输出 base64/hex）",
         "expect": "得到可提交的密文"},
        {"n": 3, "do": f"POST `{tgt}`：username + 密文密码（必要时带验证码字段），"
                       "再看返回是否有 token / Set-Cookie / success:true",
         "expect": "登录成功，拿到会话"},
        {"n": 4, "do": "会话落库（`record_credential`），立刻用它访问一个鉴权接口",
         "expect": "200 且拿到数据"},
        {"n": 5, "do": "再用匿名（不带凭据）重放同一鉴权接口", "expect": "未授权/越权可判定"},
    ]


async def encrypted_login_targets(store: Any, task_id: str, *, limit: int = 1
                                  ) -> list[dict[str, str]]:
    """哪个登录入口 + 哪条 finding 能拼出"加密口令登录"剧本（docs/218 P1-2）。"""
    out: list[dict[str, str]] = []
    try:
        frows = await store._fetchall(
            "SELECT id, title, evidence FROM findings WHERE task_id=? AND ("
            "  lower(COALESCE(title,'')||' '||COALESCE(evidence,'')) LIKE '%密钥%'"
            "  OR lower(COALESCE(title,'')||' '||COALESCE(evidence,'')) LIKE '%aes%'"
            "  OR lower(COALESCE(title,'')||' '||COALESCE(evidence,'')) LIKE '%encrypt%'"
            "  OR lower(COALESCE(title,'')||' '||COALESCE(evidence,'')) LIKE '%加密%'"
            "  OR lower(COALESCE(title,'')||' '||COALESCE(evidence,'')) LIKE '%key%'"
            ") AND COALESCE(status,'') <> 'merged' ORDER BY id DESC LIMIT 3", (task_id,))
        lrows = await store._fetchall(
            "SELECT path, url FROM exchanges WHERE task_id=? AND lower(path) LIKE '%login%'"
            " AND method='POST' ORDER BY id DESC LIMIT 3", (task_id,))
        intents = await store._fetchall(
            "SELECT summary FROM exploration_nodes WHERE task_id=? AND kind='intent'", (task_id,))
        seen = " ".join(str(r["summary"] or "") for r in intents or [])
    except Exception:                                        # noqa: BLE001
        return []
    if not frows or not lrows:
        return []
    if "加密口令登录" in seen:
        return []
    f = frows[0]
    import re as _re

    _u = _re.findall(r"https?://[^\s'\"<>)]{4,200}", f"{f['title']} {f['evidence']}")
    out.append({"url": str(lrows[0]["url"] or lrows[0]["path"] or ""),
                "key_url": (_u[0] if _u else ""),
                "finding": str(f["id"]),
                "title": str(f["title"])[:80]})
    return out[:limit]


async def contrast_targets(store: Any, task_id: str, *, limit: int = 2) -> list[dict[str, str]]:
    """还没做过"对照"的活入口（docs/218 P0-3）。

    判据（只看库）：2xx 出现的次数 ≥2、去重后的 URL 变体 <4（说明没换过 id/身份/形状），
    且还没派过 `对照矩阵：<path>` 的意图。
    """
    out: list[dict[str, str]] = []
    try:
        rows = await store._fetchall(
            "SELECT path, COUNT(*) n, COUNT(DISTINCT url) u, MAX(url) sample"
            " FROM exchanges WHERE task_id=? AND status BETWEEN 200 AND 399"
            " AND path NOT LIKE '%login%' AND path NOT LIKE '%auth%'"
            " GROUP BY path HAVING n>=2 AND u<4 ORDER BY n DESC LIMIT 30", (task_id,))
        intents = await store._fetchall(
            "SELECT summary FROM exploration_nodes WHERE task_id=? AND kind='intent'", (task_id,))
        seen = " ".join(str(r["summary"] or "") for r in intents or [])
    except Exception:                                        # noqa: BLE001
        return []
    for r in rows or []:
        p = str(r["path"] or "")
        if not p or f"对照矩阵：{p}" in seen:
            continue
        out.append({"path": p, "url": str(r["sample"] or "")})
        if len(out) >= limit:
            break
    return out
