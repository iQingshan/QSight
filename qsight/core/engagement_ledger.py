"""通用 Engagement 账本（docs/351）：覆盖 × 结果 × 缺口 × 基础设施的统一账本。

为什么需要它
------------
docs/351 复盘指出的通用问题：

* 覆盖（资产/入口清单）与结果（findings/flag）分散在多张表里，没有单一账本；
* ``candidate`` 容易被当成 ``verified``，flag 成功容易替代证据与报告；
* 基础设施故障（目标不可达、容器丢失、依赖挂掉）与能力失败混在一起统计；
* 未尝试的资产在收尾时消失，报告只写"这一处没打进去"。

这个模块只做**确定性读账**（只读数据库，不发起探测、不改写 finding 状态）：

* ``OutcomeLedger``: 统一结果台账。每条结果有 ``objective_type``
  （``flag`` / ``verified_vulnerability`` / ``data_artifact`` / ``access_level``）、
  ``status``（``accepted`` / ``verified`` / ``impact_proven`` / ``candidate`` /
  ``not_reproduced``）、证据引用、finding/proof/report 关联；
* ``CoverageItem`` / ``EngagementLedger``: 以任务范围 + assets + world 状态为
  资产清单，逐项标注 ``attempted`` / ``not_attempted`` / ``unhealthy`` /
  ``solved`` / ``verified`` / ``impact_proven`` / ``gap``；
* 基础设施异常（``infra``）与能力/交付缺口（``capability`` 等）分账；
* ``render_report_section`` / ``append_report_section``: 生成并安全追加
  覆盖 / 缺口 / 基础设施 / 结果报告章节（幂等、不重复）。
* ``build`` 支持一个或多个 ``task_id``（``task_ids=[...]``），从 Store 的
  tasks / assets / world_state / findings / flag_candidates / proofs /
  knowledge(report) / exchanges / tool_runs / host_health 读取。

安全口径
--------
* ``candidate`` 永远只是未验证疑点，不计入 verified/confirmed；
* 只有 finding 同时满足 ``verify_state=verified``、``proof_level>=3`` 且
  ``evidence_quotes`` 非空（复用 ``proof_gate.verified_with_proof``）才算
  ``verified``；其中 ``impact_state=impact-proven`` 且未被 proof_gate 降级
  的才算 ``impact_proven``；
* flag 候选值不写入账本/报告（只保留 ``flag_candidate:#id`` 引用），避免
  报告泄露答案；``accepted`` 仅由已接受/已同步的候选状态得出；
* 未尝试、不健康、候选分别记账，不能互相冒充"没有问题"。
"""

from __future__ import annotations

import contextlib
import json
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable, Iterator, Mapping, Sequence
from urllib.parse import urlsplit

from qsight.core import stage_semantics as _stage

# --------------------------------------------------------------------------- #
# 常量
# --------------------------------------------------------------------------- #
#: 统一结果类型（docs/351 §7）。
OBJECTIVE_TYPES: tuple[str, ...] = (
    "flag",
    "verified_vulnerability",
    "data_artifact",
    "access_level",
)

#: 统一结果状态（docs/351 §7）。
OUTCOME_STATUSES: tuple[str, ...] = (
    "accepted",
    "verified",
    "impact_proven",
    "candidate",
    "not_reproduced",
)

#: 覆盖项状态（docs/351 §1/§11）。
COVERAGE_STATES: tuple[str, ...] = (
    "attempted",
    "not_attempted",
    "unhealthy",
    "solved",
    "verified",
    "impact_proven",
    "gap",
)

#: 失败/缺口分类：基础设施与能力失败分开。
FAILURE_CLASSES: tuple[str, ...] = (
    "infra",
    "capability",
    "not_attempted",
    "budget",
    "window",
    "yield",
    "no_signal",
    "process",
    "resolved",
    "attempted",
)

#: 缺口类别（报告分节用）。
GAP_CATEGORIES: tuple[str, ...] = (
    "coverage",
    "capability",
    "infra",
    "evidence",
    "report",
    "process",
    "yield",
    "no_signal",
)

#: 已出结果 / 已尝试的覆盖状态。
ATTEMPTED_COVERAGE_STATES: tuple[str, ...] = (
    "attempted",
    "gap",
    "solved",
    "verified",
    "impact_proven",
)
RESOLVED_COVERAGE_STATES: tuple[str, ...] = ("solved", "verified", "impact_proven")
CONFIRMED_OUTCOME_STATUSES: tuple[str, ...] = ("verified", "impact_proven")

#: docs/354 阶段产出 / 分账桶（从 stage_semantics 重新导出，账本/报告统一口径）。
STAGE_OUTCOMES: tuple[str, ...] = _stage.STAGE_OUTCOMES
STAGE_BUCKETS: tuple[str, ...] = _stage.STAGE_BUCKETS
TERMINAL_REASON_TO_STAGE: dict[str, str] = _stage.TERMINAL_REASON_TO_STAGE
normalize_stage_outcome = _stage.normalize_stage_outcome
resolve_stage_outcome = _stage.resolve_stage_outcome
stage_outcome_for_task = _stage.stage_outcome_for_task
stage_outcome_bucket = _stage.stage_outcome_bucket
stage_failure_class = _stage.stage_failure_class
summarize_stage_outcomes = _stage.summarize_stage_outcomes
describe_stage_outcome = _stage.describe_stage_outcome

#: 这些终止原因属于基础设施/环境，不是模型能力失败。
INFRA_TERMINAL_REASONS: frozenset[str] = frozenset({
    "target_unhealthy", "container_lost", "target_down", "environment_unhealthy",
    "infra_failure", "host_unreachable", "unreachable", "target_lost",
})
#: 预算/时间收敛类终止原因（非能力失败）。
BUDGET_TERMINAL_REASONS: frozenset[str] = frozenset({
    "budget_exhausted", "wrapup", "token_budget", "round_budget", "timeout",
    "timed_out", "max_rounds", "budget_limit",
})
#: 平台/评测窗口结束类终止原因（非能力失败）。
WINDOW_TERMINAL_REASONS: frozenset[str] = frozenset({
    "window_end", "window_ended", "eval_window_end", "window_expired",
    "platform_window_end",
})
#: 正常收尾类终止原因。
RESOLVED_TERMINAL_REASONS: frozenset[str] = frozenset({
    "goals_proven", "solved", "done", "completed", "success", "all_flags_submitted",
})
#: world_state 里表示"连接失败/不健康"的 stale reason。
INFRA_STALE_REASONS: frozenset[str] = frozenset({
    "connection_failures", "connection_failure", "health_failed", "target_unhealthy",
    "host_unreachable", "unreachable", "container_lost", "target_down",
})
#: 视为"已证伪/否定"的 finding 状态（不写成 verified）。
NEGATIVE_VERIFY_STATES: frozenset[str] = frozenset({
    "not_reproduced", "not-reproduced", "notreproduced", "discarded",
    "false_positive", "false-positive", "invalid", "refuted", "rejected",
    "disproved", "false",
})
#: flag 候选状态映射。
_FLAG_ACCEPTED = frozenset({"synced", "accepted", "correct", "solved", "submitted", "ok", "valid"})
_FLAG_REJECTED = frozenset({"rejected", "invalid", "refuted", "failed", "not_reproduced"})

#: 报告章节稳定标记与标题（追加时据此判重）。
REPORT_SECTION_MARKER = "<!-- qsight:engagement-ledger:v1 -->"
REPORT_SECTION_HEADING = "## Engagement 账本（覆盖 / 缺口 / 基础设施 / 结果）"
FINAL_REPORT_SECTION_HEADING = "## 9. Engagement 账本（覆盖 / 缺口 / 基础设施 / 结果）"
REPORT_SECTION_HEADINGS: tuple[str, ...] = (
    REPORT_SECTION_HEADING, FINAL_REPORT_SECTION_HEADING,
    "## 9. Engagement 账本", "## Engagement 账本",
)

# --------------------------------------------------------------------------- #
# 小工具
# --------------------------------------------------------------------------- #
_UTC = timezone.utc
_URL_RE = re.compile(r"https?://[^\s'\"<>()\[\]{}）】，。；;]+", re.I)
_FLAG_TEXT_RE = re.compile(r"(?:\bflag\b|flag\s*候选|目标物|提交物)", re.I)
_ACCESS_TEXT_RE = re.compile(
    r"(权限|越权|未授权|提权|接管|getshell|webshell|\bshell\b|命令执行|代码执行|"
    r"远程代码执行|\brce\b|管理员|后台|登录成功|成功登录|会话|session|token|"
    r"access[_\s-]?level|privilege|admin|account\s+takeover|authentication\s+bypass)",
    re.I,
)
_DATA_TEXT_RE = re.compile(
    r"(敏感数据|数据泄露|数据泄漏|导出.{0,8}数据|读取.{0,8}数据|用户数据|数据库|"
    r"文件内容|任意文件读|文件读取|读取文件|源码|密钥|凭据|dump|exfiltrat|"
    r"data\s+artifact|read\s+(?:arbitrary\s+)?file|disclosure|records|download|export)",
    re.I,
)


def _now() -> str:
    return datetime.now(_UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _txt(value: Any, limit: int = 0) -> str:
    text = " ".join(str(value or "").replace("\r", " ").replace("\n", " ").split())
    if limit and len(text) > limit:
        return text[: max(1, limit - 1)] + "…"
    return text


def _cell(value: Any, limit: int = 0) -> str:
    """Markdown 表格单元：转义竖线、压平换行。"""
    text = _txt(value, limit)
    return text.replace("|", "\\|")


def _to_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _int_list(raw: Any) -> list[int]:
    if isinstance(raw, (list, tuple, set)):
        items: Any = raw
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
            value = int(item)
        except (TypeError, ValueError):
            continue
        if value not in out:
            out.append(value)
    return out


def _as_dict(value: Any) -> dict[str, Any]:
    if isinstance(value, Mapping):
        return dict(value)
    if isinstance(value, str) and value.strip():
        with contextlib.suppress(Exception):
            parsed = json.loads(value)
            if isinstance(parsed, dict):
                return parsed
    return {}


def _as_list(value: Any) -> list[Any]:
    if isinstance(value, (list, tuple, set)):
        return list(value)
    if isinstance(value, str) and value.strip():
        with contextlib.suppress(Exception):
            parsed = json.loads(value)
            if isinstance(parsed, (list, tuple)):
                return list(parsed)
    return []


def _task_list(task_id: str | Iterable[str] | None, task_ids: Iterable[str] | None) -> list[str]:
    out: list[str] = []
    if isinstance(task_id, (list, tuple, set)):
        raw_values: list[Any] = list(task_id)
    elif task_id:
        raw_values = [task_id]
    else:
        raw_values = []
    if task_ids:
        raw_values.extend(list(task_ids))
    for value in raw_values:
        tid = str(value or "").strip()
        if tid and tid not in out:
            out.append(tid)
    return out


def _path_norm(path: Any) -> str:
    text = str(path or "/").strip()
    if not text:
        return "/"
    if not text.startswith("/"):
        text = "/" + text
    text = text.rstrip("/")
    return text or "/"


def _split_target(value: Any) -> tuple[str, int, str]:
    """从 URL / host:port / 裸 host / 路径中取 (host, port, path)。"""
    raw = str(value or "").strip()
    if not raw:
        return "", 0, "/"
    if raw.startswith("/"):
        return "", 0, _path_norm(raw.split("?", 1)[0])
    candidate = raw
    if "://" not in candidate:
        candidate = "http://" + candidate
    try:
        parts = urlsplit(candidate)
        host = (parts.hostname or "").strip().lower()
        try:
            port = int(parts.port or 0)
        except (TypeError, ValueError):
            port = 0
        path = _path_norm(parts.path or "/")
        return host, port, path
    except Exception:                                        # noqa: BLE001
        return "", 0, "/"


def _norm_url(value: Any) -> str:
    """规范化 URL：小写 scheme/host、去默认端口、去 query/fragment、去尾斜杠。"""
    raw = str(value or "").strip()
    if not raw:
        return ""
    if raw.startswith("/"):
        return _path_norm(raw.split("?", 1)[0])
    candidate = raw if "://" in raw else "http://" + raw
    try:
        parts = urlsplit(candidate)
        scheme = (parts.scheme or "http").lower()
        host = (parts.hostname or "").strip().lower()
        if not host:
            return raw.rstrip("/").lower()
        port = parts.port
        default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
        netloc = host + (f":{port}" if port and not default_port else "")
        path = _path_norm(parts.path or "/")
        return f"{scheme}://{netloc}{path}"
    except Exception:                                        # noqa: BLE001
        return raw.rstrip("/").lower()


def _target_parts(value: Any) -> tuple[str, str, int, str]:
    raw = str(value or "").strip()
    if not raw:
        return "", "", 0, ""
    host, port, path = _split_target(raw)
    return _norm_url(raw), host, port, _path_norm(path)


def _host_compatible(issue_host: str, item_host: str) -> bool:
    a = str(issue_host or "").strip().lower()
    b = str(item_host or "").strip().lower()
    if not a or not b:
        return False
    if a == b:
        return True
    if a.startswith("*.") and b.endswith(a[1:]):
        return True
    if b.startswith("*.") and a.endswith(b[1:]):
        return True
    return False


def _extract_urls(text: Any, *, limit: int = 8) -> list[str]:
    out: list[str] = []
    for match in _URL_RE.finditer(str(text or "")):
        value = match.group(0).rstrip(".,;:、）】")
        if value and value not in out:
            out.append(value)
        if len(out) >= limit:
            break
    return out


def _mask_flag(value: Any) -> str:
    """flag 候选值不落账：只返回固定脱敏占位。"""
    return "（值已脱敏，仅保留候选引用）" if str(value or "").strip() else "（空）"


def normalize_objective_type(value: Any, *, default: str = "") -> str:
    """把别名归一为 ``OBJECTIVE_TYPES`` 之一；未知返回 ``default``（默认空串）。"""
    text = str(value or "").strip().lower().replace("-", "_").replace(" ", "_")
    aliases = {
        "vulnerability": "verified_vulnerability",
        "verified_vuln": "verified_vulnerability",
        "verified_vulnerabilities": "verified_vulnerability",
        "vuln": "verified_vulnerability",
        "data": "data_artifact",
        "artifact": "data_artifact",
        "data_artifacts": "data_artifact",
        "access": "access_level",
        "access_levels": "access_level",
        "privilege": "access_level",
        "privilege_level": "access_level",
        "flag_candidate": "flag",
        "flags": "flag",
    }
    if text in OBJECTIVE_TYPES:
        return text
    return aliases.get(text, default)


def normalize_outcome_status(value: Any) -> str:
    """把别名归一为 ``OUTCOME_STATUSES`` 之一；未知返回空串。"""
    text = str(value or "").strip().lower().replace("-", "_").replace(" ", "_")
    aliases = {
        "impact": "impact_proven",
        "impactproven": "impact_proven",
        "notreproduced": "not_reproduced",
        "refuted": "not_reproduced",
        "false_positive": "not_reproduced",
        "discarded": "not_reproduced",
        "suspect": "candidate",
        "unverified": "candidate",
        "unconfirmed": "candidate",
    }
    if text in OUTCOME_STATUSES:
        return text
    return aliases.get(text, "")


def classify_objective_type(text: Any, *, default: str = "verified_vulnerability") -> str:
    """按目标文案做**通用语义**归类（不绑定题名/家族/flag 格式）。"""
    value = str(text or "")
    if not value.strip():
        return default
    if _FLAG_TEXT_RE.search(value):
        return "flag"
    if _ACCESS_TEXT_RE.search(value):
        return "access_level"
    if _DATA_TEXT_RE.search(value):
        return "data_artifact"
    return default


def classify_failure(
    *,
    terminal_reason: Any = "",
    host_unreachable: bool = False,
    service_down: bool = False,
    transport_failed: bool = False,
    outcome_status: Any = "",
    attempted: bool = False,
    resolved: bool = False,
) -> str:
    """把失败/结束原因分到 infra / capability / not_attempted / budget / window / process。

    ``infra``（目标不健康、不可达、服务 down、容器丢失等）与 ``capability``
    （有尝试但未形成 verified 结果）分开；未尝试不算能力失败，预算/窗口结束
    也不算能力失败。
    """
    status = normalize_outcome_status(outcome_status)
    if resolved or status in ("accepted", "verified", "impact_proven"):
        return "resolved"
    reason = str(terminal_reason or "").strip().lower()
    if (reason in INFRA_TERMINAL_REASONS or host_unreachable or service_down
            or transport_failed):
        return "infra"
    if reason in BUDGET_TERMINAL_REASONS:
        return "budget"
    if reason in WINDOW_TERMINAL_REASONS:
        return "window"
    if reason in RESOLVED_TERMINAL_REASONS:
        return "resolved"
    # docs/354：yield/no-signal 是独立的非能力失败分类，不能混进 capability。
    # 预算/窗口类原因已在上方归入 budget/window（保留既有口径）。
    if reason in _stage.INTERRUPTED_REASONS:
        # interrupted → second_pass_pending：与 stage_failure_class 的 no_signal 分账一致。
        return "no_signal"
    if reason in _stage.NO_SIGNAL_REASONS:
        return "no_signal"
    if reason in _stage.YIELD_REASONS:
        return "yield"
    if status in ("candidate", "not_reproduced") or attempted:
        return "capability"
    return "not_attempted"


# --------------------------------------------------------------------------- #
# 数据模型
# --------------------------------------------------------------------------- #
@dataclass
class CoverageItem:
    """资产/入口清单中的一项及其覆盖状态。"""

    key: str = ""
    task_id: str = ""
    asset: str = ""
    asset_type: str = "asset"
    state: str = "not_attempted"
    source: str = "asset"
    asset_id: int | None = None
    attempts: int = 0
    tool_attempts: int = 0
    last_status: int = 0
    outcome_ids: list[str] = field(default_factory=list)
    finding_ids: list[int] = field(default_factory=list)
    evidence_refs: list[str] = field(default_factory=list)
    reason: str = ""
    infra: bool = False
    infra_reason: str = ""
    world_status: str = ""

    def __post_init__(self) -> None:
        state = str(self.state or "").strip().lower()
        if state not in COVERAGE_STATES:
            raise ValueError(f"unknown coverage state: {self.state!r}")
        self.state = state
        self.asset = str(self.asset or "")
        self.asset_type = str(self.asset_type or "asset")
        self.source = str(self.source or "asset")

    @property
    def attempted(self) -> bool:
        """是否真的尝试过（attempted 及更高状态；unhealthy/not_attempted 不算）。"""
        return self.state in ATTEMPTED_COVERAGE_STATES

    @property
    def resolved(self) -> bool:
        return self.state in RESOLVED_COVERAGE_STATES

    @property
    def failure_class(self) -> str:
        """单项覆盖的失败分类；未验证候选默认记 capability，除非有 infra 证据。"""
        if self.state == "unhealthy":
            return "infra"
        if self.state == "gap":
            return "infra" if self.infra else "capability"
        if self.state == "not_attempted":
            return "not_attempted"
        if self.state in RESOLVED_COVERAGE_STATES:
            return "resolved"
        return "attempted"

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["attempted"] = self.attempted
        data["resolved"] = self.resolved
        data["failure_class"] = self.failure_class
        return data


@dataclass
class ObjectiveOutcome:
    """统一结果（docs/351 §7）：一个目标/漏洞/数据/权限结果的账本记录。"""

    objective: str = ""
    objective_type: str = "verified_vulnerability"
    status: str = "candidate"
    evidence_refs: list[str] = field(default_factory=list)
    finding_id: int | None = None
    proof_id: str = ""
    report_id: int | None = None
    asset: str = ""
    task_id: str = ""
    severity: str = ""
    impact_state: str = ""
    intent_id: int = 0
    flag_candidate_id: int | None = None
    source: str = "finding"
    key: str = ""
    finding_report: bool = False
    report_chars: int = 0
    proof_level: int = 0
    traffic_refs: list[int] = field(default_factory=list)
    coverage_keys: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        otype = normalize_objective_type(self.objective_type)
        if not otype:
            raise ValueError(f"unknown objective type: {self.objective_type!r}")
        self.objective_type = otype
        status = normalize_outcome_status(self.status)
        if not status:
            raise ValueError(f"unknown outcome status: {self.status!r}")
        self.status = status
        self.objective = str(self.objective or "")
        self.evidence_refs = [str(x) for x in (self.evidence_refs or []) if str(x)]
        self.traffic_refs = [int(x) for x in (self.traffic_refs or [])]
        self.finding_report = bool(self.finding_report)
        self.report_chars = int(self.report_chars or 0)
        self.proof_level = int(self.proof_level or 0)
        if self.finding_id is not None:
            self.finding_id = int(self.finding_id)
        if self.flag_candidate_id is not None:
            self.flag_candidate_id = int(self.flag_candidate_id)
        if self.report_id is not None:
            self.report_id = int(self.report_id)

    @property
    def confirmed(self) -> bool:
        """verified 或 impact_proven 才算已确认；candidate/accepted 不算。"""
        return self.status in CONFIRMED_OUTCOME_STATUSES

    @property
    def is_verified(self) -> bool:
        return self.status == "verified"

    @property
    def is_impact_proven(self) -> bool:
        return self.status == "impact_proven"

    @property
    def is_accepted(self) -> bool:
        return self.status == "accepted"

    @property
    def is_candidate(self) -> bool:
        return self.status == "candidate"

    @property
    def is_not_reproduced(self) -> bool:
        return self.status == "not_reproduced"

    def label(self) -> str:
        """简短可读标识（finding #id / flag 候选 #id）。"""
        if self.finding_id is not None:
            return f"finding #{self.finding_id}"
        if self.flag_candidate_id is not None:
            return f"flag 候选 #{self.flag_candidate_id}"
        return self.objective or self.key or "objective"

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["confirmed"] = self.confirmed
        data["is_verified"] = self.is_verified
        data["is_impact_proven"] = self.is_impact_proven
        data["is_accepted"] = self.is_accepted
        data["is_candidate"] = self.is_candidate
        data["is_not_reproduced"] = self.is_not_reproduced
        return data


#: 兼容别名：文档里也把单条结果叫 Outcome / ObjectiveOutcome。
Outcome = ObjectiveOutcome


@dataclass
class Gap:
    """缺口条目：未尝试覆盖、未验证候选、证据/报告缺失、基础设施异常等。"""

    category: str = "coverage"
    detail: str = ""
    failure_class: str = "capability"
    task_id: str = ""
    subject: str = ""
    refs: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        category = str(self.category or "coverage").strip().lower()
        if category not in GAP_CATEGORIES:
            category = "process"
        self.category = category
        fclass = str(self.failure_class or "capability").strip().lower()
        if fclass not in FAILURE_CLASSES:
            fclass = "process"
        self.failure_class = fclass
        self.detail = str(self.detail or "")
        self.subject = str(self.subject or "")
        self.refs = [str(x) for x in (self.refs or []) if str(x)]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


#: 兼容别名。
GapItem = Gap


@dataclass
class InfraIssue:
    """基础设施异常记录（独立于能力失败；``capability`` 恒为 False）。"""

    kind: str = "infra"
    target: str = ""
    detail: str = ""
    task_id: str = ""
    evidence_refs: list[str] = field(default_factory=list)
    failure_class: str = "infra"
    capability: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# --------------------------------------------------------------------------- #
# OutcomeLedger
# --------------------------------------------------------------------------- #
class OutcomeLedger:
    """统一结果台账：收集/检索 ``ObjectiveOutcome``，并给出可审计汇总。"""

    def __init__(
        self,
        outcomes: Iterable[ObjectiveOutcome | Mapping[str, Any]] | None = None,
        *,
        task_id: str = "",
    ) -> None:
        self.task_id = str(task_id or "")
        self.outcomes: list[ObjectiveOutcome] = []
        for item in outcomes or []:
            self.add(item)

    # -- 容器协议 --------------------------------------------------------- #
    def __len__(self) -> int:
        return len(self.outcomes)

    def __iter__(self) -> Iterator[ObjectiveOutcome]:
        return iter(self.outcomes)

    def __getitem__(self, index: int) -> ObjectiveOutcome:
        return self.outcomes[index]

    def __bool__(self) -> bool:
        return bool(self.outcomes)

    # -- 写入 ------------------------------------------------------------- #
    def add(
        self,
        outcome: ObjectiveOutcome | Mapping[str, Any],
        **overrides: Any,
    ) -> ObjectiveOutcome:
        """新增一条结果；``key`` 相同且内容不同的冲突显式报错（不静默覆盖）。"""
        if isinstance(outcome, ObjectiveOutcome):
            if overrides:
                data = asdict(outcome)
                data.update(overrides)
                obj = ObjectiveOutcome(**data)
            else:
                obj = outcome
        elif isinstance(outcome, Mapping):
            data = dict(outcome)
            data.update(overrides)
            obj = ObjectiveOutcome(**data)
        else:
            raise TypeError("outcome must be ObjectiveOutcome or mapping")
        if not obj.key:
            obj.key = f"{obj.task_id or self.task_id}|{obj.source}:{obj.label()}"
        if obj.key:
            existing = self.get(obj.key)
            if existing is not None:
                same = {k: v for k, v in asdict(existing).items() if k != "key"} == {
                    k: v for k, v in asdict(obj).items() if k != "key"
                }
                if same:
                    return existing
                raise ValueError(
                    f"conflicting outcome for key {obj.key!r}: "
                    f"{existing.status}/{existing.objective_type} vs "
                    f"{obj.status}/{obj.objective_type}"
                )
        self.outcomes.append(obj)
        return obj

    def extend(self, outcomes: Iterable[ObjectiveOutcome | Mapping[str, Any]]) -> None:
        for item in outcomes:
            self.add(item)

    def get(self, key: str) -> ObjectiveOutcome | None:
        for item in self.outcomes:
            if item.key == key:
                return item
        return None

    def record(
        self,
        objective: str,
        *,
        objective_type: str = "verified_vulnerability",
        status: str = "candidate",
        **fields: Any,
    ) -> ObjectiveOutcome:
        """快捷写入（构造参数见 ``ObjectiveOutcome``）。"""
        return self.add(ObjectiveOutcome(
            objective=objective, objective_type=objective_type, status=status, **fields,
        ))

    # -- 查询 ------------------------------------------------------------- #
    def by_status(self, status: str) -> list[ObjectiveOutcome]:
        wanted = normalize_outcome_status(status) or str(status or "").strip().lower()
        return [o for o in self.outcomes if o.status == wanted]

    def by_type(self, objective_type: str) -> list[ObjectiveOutcome]:
        wanted = normalize_objective_type(objective_type) or str(objective_type or "").strip().lower()
        return [o for o in self.outcomes if o.objective_type == wanted]

    def accepted(self) -> list[ObjectiveOutcome]:
        return self.by_status("accepted")

    def verified(self) -> list[ObjectiveOutcome]:
        return self.by_status("verified")

    def impact_proven(self) -> list[ObjectiveOutcome]:
        return self.by_status("impact_proven")

    def candidate(self) -> list[ObjectiveOutcome]:
        return self.by_status("candidate")

    def not_reproduced(self) -> list[ObjectiveOutcome]:
        return self.by_status("not_reproduced")

    def confirmed(self) -> list[ObjectiveOutcome]:
        """``verified`` + ``impact_proven``（已确认；``accepted`` 单独计）。"""
        return [o for o in self.outcomes if o.confirmed]

    def gaps(self) -> list[ObjectiveOutcome]:
        """未验证候选（candidate）——只进缺口，不计为已确认。"""
        return self.candidate()

    def unresolved(self) -> list[ObjectiveOutcome]:
        return self.candidate()

    def counts(self) -> dict[str, int]:
        out = {status: 0 for status in OUTCOME_STATUSES}
        for item in self.outcomes:
            out[item.status] = out.get(item.status, 0) + 1
        return out

    def type_counts(self) -> dict[str, dict[str, int]]:
        out = {otype: {status: 0 for status in OUTCOME_STATUSES} for otype in OBJECTIVE_TYPES}
        for item in self.outcomes:
            row = out.setdefault(item.objective_type, {s: 0 for s in OUTCOME_STATUSES})
            row[item.status] = row.get(item.status, 0) + 1
        return out

    def summary(self) -> dict[str, Any]:
        counts = self.counts()
        confirmed = self.confirmed()
        return {
            "total": len(self.outcomes),
            "counts": counts,
            "by_type": self.type_counts(),
            "confirmed": len(confirmed),
            "verified": counts.get("verified", 0),
            "impact_proven": counts.get("impact_proven", 0),
            "accepted": counts.get("accepted", 0),
            "candidate": counts.get("candidate", 0),
            "not_reproduced": counts.get("not_reproduced", 0),
            "gaps": counts.get("candidate", 0),
            "report_missing": sum(1 for o in confirmed if not o.finding_report),
            "proof_missing": sum(1 for o in confirmed if not o.proof_id),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "summary": self.summary(),
            "outcomes": [o.to_dict() for o in self.outcomes],
        }

    def render(self, *, limit: int = 40, show_task: bool = False) -> str:
        return _render_outcomes(self, limit=limit, show_task=show_task)


# --------------------------------------------------------------------------- #
# EngagementLedger
# --------------------------------------------------------------------------- #
class EngagementLedger:
    """Engagement 单一账本：覆盖清单 + 结果台账 + 缺口 + 基础设施异常 + 报告。"""

    def __init__(
        self,
        task_ids: Iterable[str] | str | None = None,
        *,
        current_report: bool = False,
    ) -> None:
        if isinstance(task_ids, str):
            self.task_ids = [task_ids] if task_ids else []
        else:
            self.task_ids = [str(t) for t in (task_ids or []) if str(t)]
        self.current_report = bool(current_report)
        self.generated_at: str = _now()
        self.tasks: list[dict[str, Any]] = []
        self.coverage: list[CoverageItem] = []
        self.outcomes = OutcomeLedger()
        self.infra: list[InfraIssue] = []
        self.gaps: list[Gap] = []
        self.reports: list[dict[str, Any]] = []
        # docs/354：每个任务的阶段产出（低层 terminal_reason → WorkItem 语义）。
        self.stage_outcomes: list[dict[str, Any]] = []

    # -- 兼容属性 --------------------------------------------------------- #
    @property
    def coverage_items(self) -> list[CoverageItem]:
        return self.coverage

    @property
    def infra_issues(self) -> list[InfraIssue]:
        return self.infra

    @property
    def items(self) -> list[CoverageItem]:
        return self.coverage

    @property
    def report_ids(self) -> list[int]:
        return [int(r.get("id") or 0) for r in self.reports if r.get("id")]

    @property
    def has_task_report(self) -> bool:
        return bool(self.reports) or self.current_report

    # -- 写入 ------------------------------------------------------------- #
    def add_task(self, task: Mapping[str, Any] | None) -> None:
        if not task:
            return
        tid = str(task.get("id") or "")
        if tid and tid not in self.task_ids:
            self.task_ids.append(tid)
        stage_outcome = _stage.stage_outcome_for_task(
            dict(task),
            outcomes=list(self.outcomes.by_task(tid)) if hasattr(self.outcomes, "by_task") else (),
        )
        if not stage_outcome and str(task.get("status") or "").strip().lower() in (
                "queued", "running", "paused", "new", "starting", "pending"):
            stage_outcome = ""
        data = {
            "id": tid,
            "title": str(task.get("title") or ""),
            "status": str(task.get("status") or ""),
            "terminal_reason": str(task.get("terminal_reason") or ""),
            "mode": str(task.get("mode") or ""),
            "goal": str(task.get("goal") or ""),
            "stage_outcome": stage_outcome,
            "stage_bucket": _stage.stage_outcome_bucket(stage_outcome),
            "stage_label": _stage.describe_stage_outcome(stage_outcome),
        }
        self.tasks = [t for t in self.tasks if str(t.get("id") or "") != tid] + [data]
        if stage_outcome:
            self.set_stage_outcome(
                tid, stage_outcome,
                terminal_reason=str(task.get("terminal_reason") or ""),
                stage=str(task.get("stage") or task.get("current_stage") or ""),
            )

    def set_stage_outcome(
        self,
        task_id: str,
        outcome: Any,
        *,
        terminal_reason: Any = "",
        stage: Any = "",
        detail: str = "",
        source: str = "engagement_ledger",
    ) -> dict[str, Any]:
        """登记/更新一个任务的阶段产出（docs/354 §7.2）。"""
        tid = str(task_id or "")
        raw = str(outcome or "")
        normalized = _stage.normalize_stage_outcome(raw)
        # 允许空产出（任务仍未终态）；未知非空值按 gap 保守记账。
        if raw.strip() and not normalized:
            normalized = "gap"
        bucket = _stage.stage_outcome_bucket(normalized)
        record: dict[str, Any] = {
            "task_id": tid,
            "stage_outcome": normalized,
            "stage_bucket": bucket,
            "label": _stage.describe_stage_outcome(normalized),
            "terminal_reason": str(terminal_reason or ""),
            "stage": _stage.normalize_stage(stage),
            "detail": str(detail or ""),
            "source": str(source or ""),
        }
        self.stage_outcomes = [
            r for r in self.stage_outcomes if str(r.get("task_id") or "") != tid
        ] + [record]
        for task in self.tasks:
            if str(task.get("id") or "") == tid:
                task["stage_outcome"] = normalized
                task["stage_bucket"] = bucket
                task["stage_label"] = record["label"]
                if terminal_reason:
                    task["terminal_reason"] = str(terminal_reason)
        return record

    def stage_outcome_for_task(self, task_id: str) -> str:
        """取某个任务已登记的阶段产出；未知返回空串。"""
        tid = str(task_id or "")
        for record in self.stage_outcomes:
            if str(record.get("task_id") or "") == tid:
                return str(record.get("stage_outcome") or "")
        return ""

    def stage_summary(self) -> dict[str, Any]:
        """阶段产出汇总：计数 + 分账桶 + 比率 + 逐任务明细。"""
        summary = _stage.summarize_stage_outcomes(self.stage_outcomes)
        tasks = [dict(r) for r in self.stage_outcomes]
        summary["tasks"] = tasks
        return summary

    def stage_outcome_counts(self) -> dict[str, int]:
        """各阶段产出的任务计数（docs/354 §7.2）。"""
        return dict(self.stage_summary().get("counts") or {})

    def stage_bucket_counts(self) -> dict[str, int]:
        """能力缺口 / 基础设施 / 让位 / 无信号 / 已确认 / 进行中分账计数。"""
        return dict(self.stage_summary().get("buckets") or {})

    def add_item(self, item: CoverageItem) -> CoverageItem:
        self.coverage.append(item)
        return item

    def add_outcome(self, outcome: ObjectiveOutcome | Mapping[str, Any], **kwargs: Any) -> ObjectiveOutcome:
        return self.outcomes.add(outcome, **kwargs)

    def add_gap(self, gap: Gap | Mapping[str, Any], **kwargs: Any) -> Gap:
        if isinstance(gap, Gap):
            obj = gap
        elif isinstance(gap, Mapping):
            data = dict(gap)
            data.update(kwargs)
            obj = Gap(**data)
        else:
            raise TypeError("gap must be Gap or mapping")
        self.gaps.append(obj)
        return obj

    def add_infra(self, issue: InfraIssue | Mapping[str, Any], **kwargs: Any) -> InfraIssue:
        if isinstance(issue, InfraIssue):
            obj = issue
        elif isinstance(issue, Mapping):
            data = dict(issue)
            data.update(kwargs)
            obj = InfraIssue(**data)
        else:
            raise TypeError("issue must be InfraIssue or mapping")
        self.infra.append(obj)
        return obj

    def add_report(self, report: Mapping[str, Any] | None) -> None:
        if report:
            self.reports.append(dict(report))

    # -- 查询 ------------------------------------------------------------- #
    def coverage_counts(self) -> dict[str, int]:
        out = {state: 0 for state in COVERAGE_STATES}
        for item in self.coverage:
            out[item.state] = out.get(item.state, 0) + 1
        return out

    def outcome_counts(self) -> dict[str, int]:
        return self.outcomes.counts()

    def failure_class_counts(self) -> dict[str, int]:
        out = {cls: 0 for cls in FAILURE_CLASSES}
        for gap in self.gaps:
            out[gap.failure_class] = out.get(gap.failure_class, 0) + 1
        return out

    def gap_category_counts(self) -> dict[str, int]:
        out = {cat: 0 for cat in GAP_CATEGORIES}
        for gap in self.gaps:
            out[gap.category] = out.get(gap.category, 0) + 1
        return out

    def attempted_count(self) -> int:
        return sum(1 for item in self.coverage if item.attempted)

    def coverage_rate(self) -> float:
        total = len(self.coverage)
        return round(self.attempted_count() / total, 4) if total else 0.0

    def infra_failure_rate(self) -> float:
        total = len(self.coverage) or 1
        return round(min(1.0, len(self.infra) / total), 4)

    def report_completeness(self) -> float:
        confirmed = self.outcomes.confirmed()
        need = len(confirmed) + 1
        have = sum(1 for o in confirmed if o.finding_report) + (1 if self.has_task_report else 0)
        return round(have / need, 4) if need else 1.0

    def gap_completeness(self) -> float:
        open_items = [
            it for it in self.coverage
            if it.state in ("not_attempted", "unhealthy", "gap")
        ]
        covered: set[str] = set()
        for gap in self.gaps:
            for ref in gap.refs:
                if ref.startswith("coverage:"):
                    covered.add(ref.split(":", 1)[1])
        if not open_items:
            return 1.0
        return round(sum(1 for it in open_items if it.key in covered) / len(open_items), 4)

    def false_closure_rate(self) -> float:
        """candidate 从未计入 confirmed，因此账本口径的误收口率为 0。"""
        return 0.0

    def kpis(self) -> dict[str, Any]:
        counts = self.outcome_counts()
        attempted = self.attempted_count()
        total = len(self.coverage)
        stages = self.stage_summary()
        return {
            "coverage_rate": self.coverage_rate(),
            "attempted_items": attempted,
            "not_attempted_items": sum(
                1 for it in self.coverage if it.state == "not_attempted"),
            "unhealthy_items": sum(1 for it in self.coverage if it.state == "unhealthy"),
            "verified_findings": counts.get("verified", 0),
            "impact_proven": counts.get("impact_proven", 0),
            "confirmed_outcomes": counts.get("verified", 0) + counts.get("impact_proven", 0),
            "candidate_outcomes": counts.get("candidate", 0),
            "accepted_outcomes": counts.get("accepted", 0),
            "not_reproduced_outcomes": counts.get("not_reproduced", 0),
            "report_completeness": self.report_completeness(),
            "infra_failure_rate": self.infra_failure_rate(),
            "gap_completeness": self.gap_completeness(),
            "false_closure_rate": self.false_closure_rate(),
            "coverage_total": total,
            # docs/354 §8：能力 / 基础设施 / 让位 / 无信号分开度量。
            "stage_total": stages.get("total", 0),
            "triage_yielded": int((stages.get("counts") or {}).get("triage_yielded", 0)),
            "deep_yielded": int((stages.get("counts") or {}).get("deep_yielded", 0)),
            "triage_no_signal": int((stages.get("counts") or {}).get("triage_no_signal", 0)),
            "second_pass_pending": int(
                (stages.get("counts") or {}).get("second_pass_pending", 0)),
            "infra_failed": int((stages.get("counts") or {}).get("infra_failed", 0)),
            "capability_gap": int((stages.get("counts") or {}).get("gap", 0)),
            "yield_rate": stages.get("yield_rate", 0.0),
            "no_signal_rate": stages.get("no_signal_rate", 0.0),
            "capability_gap_rate": stages.get("capability_gap_rate", 0.0),
            "stage_resolved_rate": stages.get("resolved_rate", 0.0),
        }

    def counts(self) -> dict[str, Any]:
        stages = self.stage_summary()
        return {
            "coverage_total": len(self.coverage),
            "coverage": self.coverage_counts(),
            "outcome_total": len(self.outcomes),
            "outcomes": self.outcome_counts(),
            "infra": len(self.infra),
            "gaps": len(self.gaps),
            "failure_classes": self.failure_class_counts(),
            "stage_outcomes": stages.get("counts", {}),
            "stage_buckets": stages.get("buckets", {}),
        }

    def summary(self) -> dict[str, Any]:
        stages = self.stage_summary()
        return {
            "task_ids": list(self.task_ids),
            "generated_at": self.generated_at,
            "current_report": self.current_report,
            "tasks": [dict(t) for t in self.tasks],
            "coverage": {
                "total": len(self.coverage),
                "counts": self.coverage_counts(),
                "attempted": self.attempted_count(),
                "not_attempted": sum(1 for it in self.coverage if it.state == "not_attempted"),
                "unhealthy": sum(1 for it in self.coverage if it.state == "unhealthy"),
                "coverage_rate": self.coverage_rate(),
                "items": [it.to_dict() for it in self.coverage],
            },
            "outcomes": self.outcomes.summary(),
            "outcome_items": [o.to_dict() for o in self.outcomes],
            "infra": {
                "count": len(self.infra),
                "infra_failure_rate": self.infra_failure_rate(),
                "issues": [issue.to_dict() for issue in self.infra],
            },
            "gaps": {
                "total": len(self.gaps),
                "by_category": self.gap_category_counts(),
                "by_failure_class": self.failure_class_counts(),
                "items": [gap.to_dict() for gap in self.gaps],
            },
            "reports": [dict(r) for r in self.reports],
            "diagnostics": dict(getattr(self, "diagnostics", {}) or {}),
            "stage_outcomes": stages,
            "kpis": self.kpis(),
        }

    def to_dict(self) -> dict[str, Any]:
        return self.summary()

    # -- 渲染 ------------------------------------------------------------- #
    def render(
        self,
        *,
        heading: str | None = None,
        numbered: bool = False,
        include_marker: bool = True,
        limit: int = 40,
    ) -> str:
        return render_report_section(
            self, heading=heading, numbered=numbered,
            include_marker=include_marker, limit=limit,
        )

    def render_report_section(
        self,
        *,
        heading: str | None = None,
        numbered: bool = True,
        include_marker: bool = True,
        limit: int = 40,
    ) -> str:
        return render_report_section(
            self, heading=heading, numbered=numbered,
            include_marker=include_marker, limit=limit,
        )

    def ensure_appended(self, markdown: str, *, numbered: bool = True) -> str:
        section = self.render_report_section(numbered=numbered)
        return append_report_section(markdown, section, numbered=numbered)

    @classmethod
    async def from_store(
        cls,
        store: Any,
        task_id: str | Iterable[str] | None = None,
        *,
        task_ids: Iterable[str] | None = None,
        **kwargs: Any,
    ) -> "EngagementLedger":
        return await build(store, task_id, task_ids=task_ids, **kwargs)


# --------------------------------------------------------------------------- #
# 文本/语义辅助
# --------------------------------------------------------------------------- #
def _verified_with_proof(row: Mapping[str, Any]) -> bool:
    try:
        from qsight.core import proof_gate as _pg

        return bool(_pg.verified_with_proof(row))
    except Exception:                                        # noqa: BLE001
        return (
            str(row.get("verify_state") or "").strip().lower() == "verified"
            and _to_int(row.get("proof_level")) >= 3
            and bool(str(row.get("evidence_quotes") or "").strip())
        )


def _effective_impact(row: Mapping[str, Any]) -> str:
    try:
        from qsight.core import proof_gate as _pg

        value = _pg.effective_impact_state(str(row.get("impact_state") or "suspected"), row)
        return str(value or "").strip().lower().replace("_", "-")
    except Exception:                                        # noqa: BLE001
        return str(row.get("impact_state") or "").strip().lower().replace("_", "-")


def _proof_ref_value(ref: Any) -> str:
    if isinstance(ref, Mapping):
        for key in ("id", "ref", "url", "kind", "type", "quote", "evidence_ref"):
            if ref.get(key):
                return f"{key}={ref.get(key)}"
        return json.dumps(dict(ref), ensure_ascii=False, sort_keys=True)
    return str(ref)


def _proof_refs(proofs: Sequence[Any]) -> tuple[str, list[str]]:
    """返回 (最新 proof_id, 证据引用列表)。"""
    proof_ids: list[str] = []
    refs: list[str] = []
    for proof in proofs:
        pid = str(getattr(proof, "proof_id", "") or "")
        if pid:
            proof_ids.append(pid)
            refs.append(f"proof:{pid}")
        for raw in getattr(proof, "evidence_refs", None) or []:
            value = _proof_ref_value(raw)
            if value and f"proof-ref:{value}" not in refs:
                refs.append(f"proof-ref:{value}")
    return (proof_ids[-1] if proof_ids else ""), refs


def _finding_objective_type(text: str, status: str) -> str:
    """finding 的目标类型：只有影响已证明时才细分数据/权限，否则统一 verified_vulnerability。"""
    if status != "impact_proven":
        return "verified_vulnerability"
    otype = classify_objective_type(text, default="verified_vulnerability")
    return "verified_vulnerability" if otype == "flag" else otype


def outcome_from_finding(
    row: Mapping[str, Any],
    *,
    proofs: Sequence[Any] = (),
    task_id: str = "",
    report_id: int | None = None,
    report_ids: Sequence[int] = (),
) -> ObjectiveOutcome:
    """把一条 finding 行确定性地转成 ``ObjectiveOutcome``（不写库、不猜）。"""
    fid = _to_int(row.get("id")) or None
    task = str(task_id or row.get("task_id") or "")
    title = str(row.get("title") or "").strip() or (f"finding #{fid}" if fid else "finding")
    evidence = str(row.get("evidence") or "")
    report = str(row.get("report") or "")
    quotes = str(row.get("evidence_quotes") or "").strip()
    verify_state = str(row.get("verify_state") or "unverified").strip().lower()
    row_status = str(row.get("status") or "").strip().lower()
    finding_report = bool(report.strip())
    report_chars = len(report.strip())

    if verify_state in NEGATIVE_VERIFY_STATES or row_status in NEGATIVE_VERIFY_STATES:
        status = "not_reproduced"
    elif _verified_with_proof(row):
        effective = _effective_impact(row)
        status = "impact_proven" if effective == "impact-proven" else "verified"
    else:
        status = "candidate"

    objective_type = _finding_objective_type(f"{title} {evidence} {report}", status)
    if status == "not_reproduced":
        objective_type = "verified_vulnerability"
    traffic = _int_list(row.get("traffic_refs"))
    proof_id, proof_refs = _proof_refs(proofs)
    refs: list[str] = [f"traffic#{eid}" for eid in traffic[:24]]
    refs.extend(proof_refs[:24])
    if quotes:
        refs.append(f"quotes:{len(quotes)}chars")
    if finding_report and fid is not None:
        refs.append(f"finding-report:#{fid}")
    rid = int(report_id) if report_id else None
    if rid is None and report_ids:
        rid = int(report_ids[-1])
    if rid:
        refs.append(f"report:#{rid}")

    return ObjectiveOutcome(
        objective=title[:300],
        objective_type=objective_type,
        status=status,
        evidence_refs=refs,
        finding_id=fid,
        proof_id=proof_id,
        report_id=rid,
        task_id=task,
        severity=str(row.get("severity") or "").strip().lower(),
        impact_state=str(row.get("impact_state") or "").strip().lower(),
        intent_id=_to_int(row.get("intent_id")),
        source="finding",
        key=f"{task}|finding:{fid}" if fid else f"{task}|finding:{_txt(title, 60)}",
        finding_report=finding_report,
        report_chars=report_chars,
        proof_level=_to_int(row.get("proof_level")),
        traffic_refs=traffic,
    )


def outcome_from_flag(
    row: Mapping[str, Any],
    *,
    task_id: str = "",
    report_id: int | None = None,
    report_ids: Sequence[int] = (),
) -> ObjectiveOutcome:
    """把一条 flag 候选行转成 ``ObjectiveOutcome``；**不把候选值写入账本**。"""
    cid = _to_int(row.get("id")) or None
    task = str(task_id or row.get("task_id") or "")
    raw = str(row.get("status") or "pending").strip().lower()
    if raw in _FLAG_ACCEPTED:
        status = "accepted"
    elif raw in _FLAG_REJECTED:
        status = "not_reproduced"
    else:
        status = "candidate"
    rid = int(report_id) if report_id else (int(report_ids[-1]) if report_ids else None)
    refs = [f"flag_candidate:#{cid}"] if cid else ["flag_candidate"]
    if rid:
        refs.append(f"report:#{rid}")
    if status == "accepted":
        label = "flag 目标物（候选已接受）"
    elif status == "not_reproduced":
        label = "flag 目标物（候选被拒绝/否定）"
    else:
        label = "flag 目标物（候选待确认）"
    if cid:
        label += f" #{cid}"
    return ObjectiveOutcome(
        objective=label,
        objective_type="flag",
        status=status,
        evidence_refs=refs,
        finding_id=None,
        report_id=rid,
        task_id=task,
        intent_id=_to_int(row.get("intent_id")),
        flag_candidate_id=cid,
        source="flag_candidate",
        key=f"{task}|flag:{cid}" if cid else f"{task}|flag:{_txt(row.get('source') or 'x', 40)}",
    )


# --------------------------------------------------------------------------- #
# Store 读取（全部容错，缺表/缺方法降级为空）
# --------------------------------------------------------------------------- #
async def _safe_task(store: Any, task_id: str) -> dict[str, Any]:
    fn = getattr(store, "get_task", None)
    if callable(fn):
        try:
            row = await fn(task_id)
            if row:
                return dict(row) if not isinstance(row, dict) else row
        except Exception:                                    # noqa: BLE001
            pass
    try:
        row = await store._fetchone("SELECT * FROM tasks WHERE id=?", (task_id,))
        if row:
            return dict(row)
    except Exception:                                        # noqa: BLE001
        pass
    return {}


async def _safe_assets(store: Any, task_id: str) -> list[dict[str, Any]]:
    fn = getattr(store, "list_assets", None)
    if callable(fn):
        try:
            rows = await fn(task_id, limit=1000)
            return [dict(r) if not isinstance(r, dict) else r for r in rows or []]
        except Exception:                                    # noqa: BLE001
            pass
    try:
        rows = await store._fetchall(
            "SELECT a.* FROM assets a JOIN task_assets ta ON a.id=ta.asset_id"
            " WHERE ta.task_id=? ORDER BY a.id", (task_id,))
        out: list[dict[str, Any]] = []
        for r in rows or []:
            item = dict(r)
            item["meta"] = _as_dict(item.get("meta"))
            out.append(item)
        return out
    except Exception:                                        # noqa: BLE001
        return []


async def _safe_world(store: Any, task_id: str) -> dict[str, Any]:
    try:
        from qsight.core import world_state as _ws

        ws = await _ws.WorldState.build_from_store(
            store, task_id, persist=False, check_stale=False, include_health=True,
        )
        return ws.snapshot() or {}
    except Exception:                                        # noqa: BLE001
        return {}


async def _safe_exchanges(store: Any, task_id: str, *, limit: int = 5000) -> list[dict[str, Any]]:
    try:
        rows = await store._fetchall(
            "SELECT id, method, url, host, path, status FROM exchanges WHERE task_id=?"
            " ORDER BY id LIMIT ?", (task_id, max(1, int(limit))))
        return [dict(r) for r in rows or []]
    except Exception:                                        # noqa: BLE001
        return []


async def _safe_tool_runs(store: Any, task_id: str, *, limit: int = 3000) -> list[dict[str, Any]]:
    try:
        rows = await store._fetchall(
            "SELECT id, tool, ok, target, error, created_at FROM tool_runs"
            " WHERE task_id=? AND decision='allow' AND target!='' ORDER BY id LIMIT ?",
            (task_id, max(1, int(limit))))
        return [dict(r) for r in rows or []]
    except Exception:                                        # noqa: BLE001
        return []


async def _safe_findings(store: Any, task_id: str) -> list[dict[str, Any]]:
    fn = getattr(store, "list_findings", None)
    if callable(fn):
        with contextlib.suppress(TypeError):
            try:
                rows = await fn(task_id, limit=1000, include_merged=True)
                return [dict(r) if not isinstance(r, dict) else r for r in rows or []]
            except Exception:                                # noqa: BLE001
                pass
        try:
            rows = await fn(task_id, limit=1000)
            return [dict(r) if not isinstance(r, dict) else r for r in rows or []]
        except Exception:                                    # noqa: BLE001
            pass
    try:
        rows = await store._fetchall(
            "SELECT * FROM findings WHERE task_id=? ORDER BY id", (task_id,))
        return [dict(r) for r in rows or []]
    except Exception:                                        # noqa: BLE001
        return []


async def _safe_proofs(store: Any, task_id: str) -> list[Any]:
    try:
        from qsight.core import proof_object as _po

        return list(await _po.list_proofs(store, task_id) or [])
    except Exception:                                        # noqa: BLE001
        return []


async def _safe_flags(store: Any, task_id: str) -> list[dict[str, Any]]:
    try:
        rows = await store._fetchall(
            "SELECT id, task_id, intent_id, status, note, created_at FROM flag_candidates"
            " WHERE task_id=? ORDER BY id", (task_id,))
        return [dict(r) for r in rows or []]
    except Exception:                                        # noqa: BLE001
        return []


async def _safe_anchors(store: Any, task_id: str) -> dict[int, list[int]]:
    out: dict[int, list[int]] = {}
    try:
        rows = await store._fetchall(
            "SELECT node_id, asset_id FROM exploration_anchors WHERE task_id=?", (task_id,))
        for r in rows or []:
            node = _to_int(r["node_id"])
            asset = _to_int(r["asset_id"])
            if node and asset:
                out.setdefault(node, [])
                if asset not in out[node]:
                    out[node].append(asset)
    except Exception:                                        # noqa: BLE001
        pass
    return out


async def _safe_reports(store: Any, task_id: str) -> list[dict[str, Any]]:
    try:
        rows = await store._fetchall(
            "SELECT id, title, tags, created_at FROM knowledge"
            " WHERE task_id=? AND kind='report' ORDER BY id", (task_id,))
        out: list[dict[str, Any]] = []
        for r in rows or []:
            item = dict(r)
            item["id"] = _to_int(item.get("id"))
            item["tags"] = _as_list(item.get("tags"))
            item["title"] = str(item.get("title") or "")
            out.append(item)
        return out
    except Exception:                                        # noqa: BLE001
        return []


async def _safe_host_health(store: Any, task_id: str) -> list[dict[str, Any]]:
    fn = getattr(store, "host_health", None)
    if not callable(fn):
        return []
    try:
        rows = await fn(task_id, min_fails=2, limit=20)
        return [dict(r) if not isinstance(r, dict) else r for r in rows or []]
    except Exception:                                        # noqa: BLE001
        return []


# --------------------------------------------------------------------------- #
# 构建：覆盖清单 + 结果台账 + 缺口/基础设施
# --------------------------------------------------------------------------- #
def _item_for_asset(tid: str, asset: Mapping[str, Any]) -> CoverageItem | None:
    raw = str(asset.get("value") or "").strip()
    url = str(asset.get("url") or "").strip()
    target = url or raw
    if not target:
        return None
    aid = _to_int(asset.get("id")) or None
    key = f"{tid}|asset:{aid if aid else _norm_url(target) or target}"
    return CoverageItem(
        key=key,
        task_id=tid,
        asset=target[:400],
        asset_type=str(asset.get("type") or "asset").strip().lower()[:40],
        source="asset",
        asset_id=aid,
    )


def _item_for_service(tid: str, service: Mapping[str, Any]) -> CoverageItem:
    skey = str(service.get("key") or _txt(service.get("url") or service.get("value"), 120))
    target = str(service.get("url") or service.get("value") or skey)
    return CoverageItem(
        key=f"{tid}|world-service:{skey}",
        task_id=tid,
        asset=target[:400],
        asset_type="service",
        source="world",
        asset_id=_to_int(service.get("asset_id")) or None,
        world_status=str(service.get("status") or ""),
    )


def _item_for_route(tid: str, route: Mapping[str, Any]) -> CoverageItem:
    rkey = str(route.get("key") or route.get("url") or "")
    return CoverageItem(
        key=f"{tid}|world-route:{rkey}",
        task_id=tid,
        asset=str(route.get("url") or route.get("path") or rkey)[:400],
        asset_type="route",
        source="world",
        asset_id=None,
        world_status=str(route.get("status") or ""),
    )


def _item_parts(item: CoverageItem) -> tuple[str, str, int, str]:
    return _target_parts(item.asset)


def _exchange_parts(row: Mapping[str, Any]) -> tuple[str, str, int, str]:
    url = str(row.get("url") or "")
    host = str(row.get("host") or "").strip().lower()
    path = _path_norm(row.get("path") or "/")
    if url:
        ukey, uhost, uport, upath = _target_parts(url)
        return ukey, (host or uhost), uport, path
    if not host:
        return "", "", 0, path
    return f"http://{host}{path}", host, 0, path


def _match_parts(
    item_parts: tuple[str, str, int, str],
    ex_parts: tuple[str, str, int, str],
) -> bool:
    """判断一次请求是否落在某个覆盖项上（精确 URL / 同 host+路径前缀 / 同 host 根项）。"""
    iurl, ihost, iport, ipath = item_parts
    eurl, ehost, eport, epath = ex_parts
    if not ihost and not iurl:
        return False
    if iurl and eurl and iurl == eurl:
        return True
    if not ihost or not ehost or not _host_compatible(ihost, ehost):
        return False
    if iport and eport and iport != eport:
        return False
    ipath = _path_norm(ipath)
    epath = _path_norm(epath)
    if ipath == "/":
        return True
    base = ipath.rstrip("/")
    if epath == base or epath.startswith(base + "/"):
        return True
    if iurl and eurl and eurl.startswith(iurl + "/"):
        return True
    return False


def _match_target_to_items(value: Any, items: Sequence[CoverageItem]) -> set[str]:
    ex_parts = _target_parts(value)
    if not ex_parts[1] and not ex_parts[0]:
        return set()
    out: set[str] = set()
    for item in items:
        if _match_parts(_item_parts(item), ex_parts):
            out.add(item.key)
    return out


def _scope_items(task: Mapping[str, Any]) -> list[str]:
    raw = task.get("scope")
    values = _as_list(raw) if not isinstance(raw, (list, tuple)) else list(raw)
    out: list[str] = []
    for value in values:
        text = str(value or "").strip()
        if text and text not in out:
            out.append(text)
    return out


def _new_item(
    items: list[CoverageItem],
    item_by_key: dict[str, CoverageItem],
    item: CoverageItem,
) -> CoverageItem:
    existing = item_by_key.get(item.key)
    if existing is not None:
        return existing
    items.append(item)
    item_by_key[item.key] = item
    return item


def _task_terminal_reason(task: Mapping[str, Any]) -> str:
    tr = str(task.get("terminal_reason") or "").strip().lower()
    if tr:
        return tr
    status = str(task.get("status") or "").strip().lower()
    if status in ("timed_out", "timeout"):
        return "timeout"
    # docs/354：status 本身就是低层终态时（interrupted / stopped / failed / done）
    # 也保留为原因，交由 stage_semantics 映射，不再丢弃成“无原因”。
    if status in ("interrupted", "stopped", "failed", "done", "solved", "completed"):
        return status
    err = str(task.get("error") or "").strip().lower()
    if err:
        for key in INFRA_TERMINAL_REASONS:
            if key in err:
                return key
        if "unhealthy" in err or "container lost" in err or "connection refused" in err:
            return "target_unhealthy"
    return ""


async def _build_task(
    store: Any,
    tid: str,
    ledger: EngagementLedger,
    *,
    include_world: bool = True,
    include_reports: bool = True,
    include_flag_candidates: bool = True,
    extra_objectives: Sequence[ObjectiveOutcome | Mapping[str, Any]] = (),
    stage_hints: Mapping[str, Any] | None = None,
) -> None:
    task = await _safe_task(store, tid)
    ledger.add_task(task or {"id": tid})
    terminal_reason = _task_terminal_reason(task)
    stage_hint = dict(stage_hints or {})
    assets = await _safe_assets(store, tid)
    world = await _safe_world(store, tid) if include_world else {}
    exchanges = await _safe_exchanges(store, tid)
    tool_runs = await _safe_tool_runs(store, tid)
    all_findings = await _safe_findings(store, tid)
    proofs = await _safe_proofs(store, tid)
    flags = await _safe_flags(store, tid) if include_flag_candidates else []
    anchors = await _safe_anchors(store, tid)
    reports = await _safe_reports(store, tid) if include_reports else []
    health = await _safe_host_health(store, tid)

    merged_findings = [
        f for f in all_findings
        if str(f.get("status") or "").strip().lower() == "merged"
    ]
    active_findings = [
        f for f in all_findings
        if str(f.get("status") or "").strip().lower() != "merged"
    ]
    report_ids = [int(r["id"]) for r in reports if r.get("id")]
    report_id = report_ids[-1] if report_ids else None

    # ---- 1) 资产清单：assets + world(services/routes) + task.scope ---------- #
    items: list[CoverageItem] = []
    item_by_key: dict[str, CoverageItem] = {}
    item_by_asset: dict[int, CoverageItem] = {}
    url_items: dict[str, list[CoverageItem]] = {}

    def register(item: CoverageItem) -> CoverageItem:
        got = _new_item(items, item_by_key, item)
        if got.asset_id and got.asset_id not in item_by_asset:
            item_by_asset[got.asset_id] = got
        ukey = _norm_url(got.asset)
        if ukey and ukey not in url_items:
            url_items[ukey] = []
        if ukey and got not in url_items[ukey]:
            url_items[ukey].append(got)
        return got

    for asset in assets:
        item = _item_for_asset(tid, asset)
        if item is not None:
            register(item)

    services = _as_dict(world.get("services"))
    routes = _as_dict(world.get("routes"))
    for skey, service in services.items():
        if not isinstance(service, Mapping):
            continue
        aid = _to_int(service.get("asset_id")) or 0
        existing = item_by_asset.get(aid) if aid else None
        if existing is not None:
            existing.world_status = str(service.get("status") or existing.world_status or "")
        # 没有任何 service 项时（即使已有同 host 的 endpoint 项）补一条 service 清单项。
        has_service = any(
            it.asset_type == "service" and it.task_id == tid
            and _host_compatible(str(service.get("host") or ""), _item_parts(it)[1])
            and (not _to_int(service.get("port")) or not _item_parts(it)[2]
                 or _to_int(service.get("port")) == _item_parts(it)[2])
            for it in items
        )
        if not has_service:
            register(_item_for_service(tid, service))

    for rkey, route in routes.items():
        if not isinstance(route, Mapping):
            continue
        url = str(route.get("url") or "")
        if not url:
            continue
        targets = url_items.get(_norm_url(url)) or []
        if targets:
            for it in targets:
                it.world_status = str(route.get("status") or it.world_status or "")
            continue
        register(_item_for_route(tid, route))

    scopes = _scope_items(task)
    if scopes:
        existing_hosts = [(it, *_item_parts(it)) for it in items]
        for raw in scopes:
            surl, shost, sport, spath = _target_parts(raw)
            covered = False
            for it, iurl, ihost, iport, ipath in existing_hosts:
                if shost and _host_compatible(shost, ihost):
                    if spath and spath != "/" and ihost == shost:
                        base = spath.rstrip("/")
                        if not (ipath == base or ipath.startswith(base + "/") or iurl == surl):
                            continue
                    covered = True
                    break
                if surl and iurl and (iurl == surl or iurl.startswith(surl + "/")):
                    covered = True
                    break
            if not covered:
                item = CoverageItem(
                    key=f"{tid}|scope:{len(items)}:{_txt(raw, 80)}",
                    task_id=tid, asset=raw[:400], asset_type="scope", source="scope",
                )
                register(item)
                existing_hosts.append((item, *_item_parts(item)))

    # ---- 2) 尝试记录：exchanges / tool_runs ------------------------------- #
    exchange_items: dict[int, set[str]] = {}
    for ex in exchanges:
        eid = _to_int(ex.get("id"))
        if not eid:
            continue
        eparts = _exchange_parts(ex)
        matched = [it for it in items if _match_parts(_item_parts(it), eparts)]
        for it in matched:
            it.attempts += 1
            it.last_status = _to_int(ex.get("status"))
            ref = f"traffic#{eid}"
            if ref not in it.evidence_refs and len(it.evidence_refs) < 24:
                it.evidence_refs.append(ref)
            exchange_items.setdefault(eid, set()).add(it.key)

    for run in tool_runs:
        rid = _to_int(run.get("id")) or 0
        target = str(run.get("target") or "")
        if not target:
            continue
        tparts = _target_parts(target)
        if not tparts[1] and not tparts[0]:
            continue
        for it in items:
            if not _match_parts(_item_parts(it), tparts):
                continue
            it.tool_attempts += 1
            ref = f"tool-run#{rid}" if rid else "tool-run"
            if ref not in it.evidence_refs and len(it.evidence_refs) < 28:
                it.evidence_refs.append(ref)

    # ---- 3) 基础设施异常（独立于能力失败）-------------------------------- #
    infra_by_key: dict[tuple[str, str, int], InfraIssue] = {}
    infra_hosts: set[tuple[str, int]] = set()

    def mark_infra(issue: InfraIssue, *, host: str = "", port: int = 0) -> InfraIssue:
        host = (host or "").strip().lower()
        port = int(port or 0)
        if host and issue.kind != "task_terminal":
            key = ("host", host, port)
        else:
            key = ("raw", issue.kind, 0)
        existing = infra_by_key.get(key)
        if existing is not None:
            merged_refs = list(existing.evidence_refs)
            for ref in issue.evidence_refs:
                if ref not in merged_refs:
                    merged_refs.append(ref)
            existing.evidence_refs = merged_refs
            if len(issue.detail) > len(existing.detail):
                existing.detail = issue.detail
                existing.kind = issue.kind
            target = existing
        else:
            infra_by_key[key] = issue
            ledger.add_infra(issue)
            target = issue
        if host:
            infra_hosts.add((host, port))
            if issue.kind != "task_terminal":
                for it in items:
                    _, ihost, iport, _ = _item_parts(it)
                    if _host_compatible(host, ihost) and not (port and iport and port != iport):
                        it.infra = True
                        it.infra_reason = it.infra_reason or issue.detail or issue.kind
        return target

    for skey, service in services.items():
        if not isinstance(service, Mapping):
            continue
        reason = str(service.get("stale_reason") or "")
        down = str(service.get("status") or "").strip().lower() == "down"
        stale_infra = bool(service.get("stale")) and reason in INFRA_STALE_REASONS
        if not down and not stale_infra:
            continue
        svc_host = str(service.get("host") or "")
        svc_port = _to_int(service.get("port"))
        if not svc_host:
            svc_host, svc_port, _ = _split_target(skey)
        detail = str(service.get("evidence") or "").strip()
        if not detail:
            detail = f"service={skey} status={service.get('status') or 'down'} stale_reason={reason or 'n/a'}"
        mark_infra(
            InfraIssue(
                kind="service_down", target=str(skey), detail=detail[:300], task_id=tid,
                evidence_refs=[f"world-service:{skey}"],
            ),
            host=svc_host, port=svc_port,
        )

    for rkey, route in routes.items():
        if not isinstance(route, Mapping):
            continue
        reason = str(route.get("stale_reason") or "")
        if not (route.get("stale") and reason in INFRA_STALE_REASONS):
            continue
        url = str(route.get("url") or rkey)
        rhost, rport, _ = _split_target(url)
        if not rhost:
            continue
        for it in items:
            _, ihost, iport, _ = _item_parts(it)
            if _host_compatible(rhost, ihost) and not (rport and iport and rport != iport):
                it.infra = True
                it.infra_reason = it.infra_reason or (
                    f"route stale: {reason}（{_txt(url, 80)}）"
                )
        if (rhost, rport) not in infra_hosts:
            mark_infra(
                InfraIssue(
                    kind="route_stale", target=url[:300],
                    detail=f"route stale_reason={reason}", task_id=tid,
                    evidence_refs=[f"world-route:{rkey}"],
                ),
                host=rhost, port=rport,
            )

    for row in health:
        if not row.get("unreachable"):
            continue
        target = str(row.get("target") or "").strip()
        if not target:
            continue
        hhost, hport, _ = _split_target(target)
        if not hhost:
            continue
        if not any(
            _host_compatible(hhost, _item_parts(it)[1])
            and not (hport and _item_parts(it)[2] and hport != _item_parts(it)[2])
            for it in items
        ):
            register(CoverageItem(
                key=f"{tid}|host-health:{hhost}:{hport}",
                task_id=tid, asset=target[:400], asset_type="target", source="host_health",
            ))
        detail = (
            f"目标 {target} 不可达：连续失败 {_to_int(row.get('fail'))} 次；"
            f"最后成功 {row.get('last_ok') or '无'}；最后失败 {row.get('last_fail') or '?'}"
        )
        mark_infra(
            InfraIssue(
                kind="host_unreachable", target=target[:300], detail=detail, task_id=tid,
                evidence_refs=[f"host-health:{target}"],
            ),
            host=hhost, port=hport,
        )

    terminal_infra = terminal_reason in INFRA_TERMINAL_REASONS
    if terminal_infra:
        mark_infra(InfraIssue(
            kind="task_terminal", target=tid,
            detail=f"任务终止原因 `{terminal_reason}` 属于基础设施/目标环境异常，不是能力失败",
            task_id=tid, evidence_refs=[f"task:{tid}"],
        ))
        for it in items:
            it.infra = True
            it.infra_reason = it.infra_reason or f"task terminal_reason={terminal_reason}"

    # ---- 4) 结果台账：findings + flag_candidates + extra ---------------- #
    proofs_by_finding: dict[int, list[Any]] = {}
    for proof in proofs:
        fid = _to_int(getattr(proof, "finding_id", 0))
        if fid:
            proofs_by_finding.setdefault(fid, []).append(proof)

    local_outcomes: list[ObjectiveOutcome] = []
    for row in active_findings:
        try:
            outcome = outcome_from_finding(
                row,
                proofs=proofs_by_finding.get(_to_int(row.get("id")), []),
                task_id=tid, report_id=report_id, report_ids=report_ids,
            )
        except Exception:                                    # noqa: BLE001
            continue
        local_outcomes.append(outcome)
    for row in flags:
        try:
            local_outcomes.append(outcome_from_flag(
                row, task_id=tid, report_id=report_id, report_ids=report_ids,
            ))
        except Exception:                                    # noqa: BLE001
            continue
    for extra in extra_objectives:
        try:
            if isinstance(extra, ObjectiveOutcome):
                obj = ObjectiveOutcome(**asdict(extra))
            elif isinstance(extra, Mapping):
                obj = ObjectiveOutcome(**dict(extra))
            else:
                continue
        except Exception:                                    # noqa: BLE001
            continue
        if not obj.task_id:
            obj.task_id = tid
        if obj.task_id != tid:
            continue
        if not obj.key:
            obj.key = f"{tid}|explicit:{len(local_outcomes)}"
        if obj.report_id is None:
            obj.report_id = report_id
        local_outcomes.append(obj)

    # ---- 4b) 阶段产出（docs/354）：低层 terminal_reason → WorkItem 语义 ------- #
    # 证据（verified/impact）优先于低层停止原因；没有结果证据时再按阶段/原因映射。
    task_stage_ctx = dict(task or {"id": tid})
    if terminal_reason and not task_stage_ctx.get("terminal_reason"):
        task_stage_ctx["terminal_reason"] = terminal_reason
    stage_outcome = _stage.stage_outcome_for_task(
        task_stage_ctx,
        outcomes=[o.status for o in local_outcomes],
        stage_hints=stage_hint,
    )
    stage_reason = terminal_reason or str(
        stage_hint.get("watch_exit") or stage_hint.get("terminal_reason")
        or task_stage_ctx.get("watch_exit") or ""
    ).strip().lower()
    stage_name = str(
        stage_hint.get("stage") or stage_hint.get("current_stage")
        or task_stage_ctx.get("stage") or ""
    )
    ledger.set_stage_outcome(
        tid, stage_outcome,
        terminal_reason=stage_reason,
        stage=stage_name,
        detail=str(stage_hint.get("detail") or stage_hint.get("gap_reason") or ""),
        source="build",
    )

    # ---- 5) 结果 → 覆盖项映射 --------------------------------------------- #
    def prefer_specific(keys: set[str]) -> set[str]:
        """当精确/子路径项命中时，不把同一请求同时归到该 host 的根 service/scope 项。"""
        specific = {
            k for k in keys
            if k in item_by_key and _item_parts(item_by_key[k])[3] != "/"
        }
        return specific or keys

    finding_items: dict[int, set[str]] = {}
    for row in active_findings:
        fid = _to_int(row.get("id"))
        if not fid:
            continue
        keys: set[str] = set()
        for eid in _int_list(row.get("traffic_refs")):
            keys |= exchange_items.get(eid, set())
        for aid in anchors.get(_to_int(row.get("intent_id")), []):
            asset_item = item_by_asset.get(aid)
            if asset_item is not None:
                keys.add(asset_item.key)
        text = " ".join(
            str(row.get(k) or "") for k in ("title", "evidence", "report")
        )
        for url in _extract_urls(text):
            keys |= _match_target_to_items(url, items)
        finding_items[fid] = prefer_specific({k for k in keys if k in item_by_key})

    for outcome in local_outcomes:
        keys: set[str] = set()
        explicit_keys = {ck for ck in outcome.coverage_keys if ck in item_by_key}
        if outcome.finding_id is not None:
            keys |= finding_items.get(int(outcome.finding_id), set())
        if outcome.finding_id is None and outcome.intent_id:
            for aid in anchors.get(outcome.intent_id, []):
                asset_item = item_by_asset.get(aid)
                if asset_item is not None:
                    keys.add(asset_item.key)
        keys |= explicit_keys
        if outcome.asset and not keys:
            norm = _norm_url(outcome.asset)
            for it in url_items.get(norm, []):
                keys.add(it.key)
        keys = {k for k in keys if k in item_by_key}
        keys = prefer_specific(keys) | explicit_keys
        if keys:
            outcome.coverage_keys = sorted(set(outcome.coverage_keys) | keys)
            if not outcome.asset:
                outcome.asset = item_by_key[sorted(keys)[0]].asset
        for key in keys:
            it = item_by_key[key]
            if outcome.key not in it.outcome_ids:
                it.outcome_ids.append(outcome.key)
            if outcome.finding_id is not None and outcome.finding_id not in it.finding_ids:
                it.finding_ids.append(int(outcome.finding_id))
        ledger.outcomes.add(outcome)

    # ---- 6) 覆盖状态（结果优先 > gap > unhealthy > attempted > 未尝试）---- #
    outcome_by_key = {o.key: o for o in local_outcomes}
    for it in items:
        statuses = [outcome_by_key[k].status for k in it.outcome_ids if k in outcome_by_key]
        if "impact_proven" in statuses:
            it.state = "impact_proven"
        elif "verified" in statuses:
            it.state = "verified"
        elif "accepted" in statuses:
            it.state = "solved"
        elif "candidate" in statuses:
            it.state = "gap"
        elif it.infra:
            it.state = "unhealthy"
        elif it.attempts > 0 or it.tool_attempts > 0 or it.outcome_ids:
            it.state = "attempted"
        else:
            it.state = "not_attempted"
        if not it.reason:
            labels = [outcome_by_key[k].label() for k in it.outcome_ids if k in outcome_by_key]
            if it.state == "impact_proven":
                it.reason = "impact_proven：" + "、".join(labels[:4])
            elif it.state == "verified":
                it.reason = "verified：" + "、".join(labels[:4])
            elif it.state == "solved":
                it.reason = "accepted：" + "、".join(labels[:4])
            elif it.state == "gap":
                it.reason = "未验证候选/缺口：" + "、".join(labels[:4])
            elif it.state == "unhealthy":
                it.reason = it.infra_reason or "目标不健康（infra）"
            elif it.state == "attempted":
                it.reason = (
                    f"已尝试 {it.attempts + it.tool_attempts} 次（流量 {it.attempts}/工具 "
                    f"{it.tool_attempts}），未形成 verified 结果"
                )
            else:
                it.reason = "无流量/工具尝试记录"
        ledger.add_item(it)

    # ---- 7) 缺口（覆盖/能力/证据/报告/过程）+ 基础设施缺口 ---------------- #
    def add_gap(category: str, failure_class: str, detail: str, *,
                subject: str = "", refs: Sequence[str] = ()) -> Gap:
        gap = Gap(
            category=category, failure_class=failure_class, detail=detail,
            task_id=tid, subject=subject, refs=list(refs),
        )
        ledger.add_gap(gap)
        return gap

    task_has_inventory = bool(items)
    if not task_has_inventory:
        add_gap(
            "coverage", "process",
            "资产/目标清单为空（assets、task.scope、world 均无条目）："
            "无法枚举覆盖面，不能据此判断不存在遗漏或风险。",
            subject=tid,
        )

    for it in items:
        if it.state == "not_attempted":
            add_gap(
                "coverage", "not_attempted",
                f"未尝试资产：{_txt(it.asset, 120)}（{it.asset_type}；无流量/工具尝试记录）。",
                subject=it.asset, refs=[f"coverage:{it.key}"],
            )
        elif it.state == "unhealthy":
            add_gap(
                "infra", "infra",
                f"不健康资产：{_txt(it.asset, 120)}（{_txt(it.reason, 140)}）；"
                "基础设施异常，不计为能力失败。",
                subject=it.asset,
                refs=[f"coverage:{it.key}"] + it.evidence_refs[:4],
            )
        elif it.state == "gap":
            # 候选结果缺口会在下面逐条登记；这里只保证覆盖项被缺口引用。
            if not any(
                outcome_by_key[k].status == "candidate"
                for k in it.outcome_ids if k in outcome_by_key
            ):
                add_gap(
                    "capability", "capability",
                    f"未验证覆盖缺口：{_txt(it.asset, 120)}（存在候选/未确认结果，"
                    "未达到 verified+proof）。",
                    subject=it.asset, refs=[f"coverage:{it.key}"],
                )

    for outcome in local_outcomes:
        refs = list(outcome.evidence_refs)
        cov_refs = [f"coverage:{k}" for k in outcome.coverage_keys]
        for ref in cov_refs:
            if ref not in refs:
                refs.append(ref)
        has_traffic = any(str(r).startswith("traffic#") for r in outcome.evidence_refs)
        if outcome.finding_id is not None and not has_traffic:
            add_gap(
                "evidence", "process",
                f"{outcome.label()} 未绑定真实流量（traffic_refs 为空）；证据可复核性不足。",
                subject=outcome.objective, refs=[f"finding:#{outcome.finding_id}"],
            )
        if outcome.status == "candidate":
            inf = any(
                item_by_key[k].infra for k in outcome.coverage_keys if k in item_by_key
            )
            add_gap(
                "capability", "infra" if inf else "capability",
                f"未验证结果：{outcome.label()}（{outcome.objective_type}/{outcome.status}）"
                "未达到 verified+proof，未验证候选不计为已确认漏洞。",
                subject=outcome.objective, refs=refs,
            )
        elif outcome.status in CONFIRMED_OUTCOME_STATUSES and outcome.finding_id is not None:
            if not outcome.finding_report:
                add_gap(
                    "report", "process",
                    f"已确认 {outcome.label()} 缺少单条 finding 报告（report 字段为空）；"
                    "成功标准/交付缺口。",
                    subject=outcome.objective,
                    refs=[f"finding:#{outcome.finding_id}"] + cov_refs,
                )
            if not outcome.proof_id:
                add_gap(
                    "evidence", "process",
                    f"已确认 {outcome.label()} 未找到可审计的 Proof Object 证书"
                    "（仅有 finding 字段级 proof_level/evidence_quotes）。",
                    subject=outcome.objective,
                    refs=[f"finding:#{outcome.finding_id}"] + outcome.evidence_refs[:6],
                )
        if outcome.finding_id is not None and not outcome.coverage_keys:
            add_gap(
                "coverage", "process",
                f"{outcome.label()} 未能映射到资产清单（traffic_refs/anchors/URL 均未命中）；"
                "覆盖归属待人工核对。",
                subject=outcome.objective,
                refs=[f"finding:#{outcome.finding_id}"],
            )

    if not reports and not ledger.current_report and (items or local_outcomes):
        add_gap(
            "report", "process",
            "任务级报告缺失：knowledge 中没有 kind=report 记录；"
            "报告是所有目标的最终交付物。",
            subject=tid,
        )

    gap_reason = terminal_reason or stage_reason
    if gap_reason:
        if gap_reason in INFRA_TERMINAL_REASONS or stage_outcome == "infra_failed":
            add_gap(
                "infra", "infra",
                f"任务终止原因 `{gap_reason}` 属于基础设施/目标环境异常，"
                "不是能力失败；相关覆盖项按不健康/缺口保留。",
                subject=tid, refs=[f"task:{tid}"],
            )
        elif gap_reason in BUDGET_TERMINAL_REASONS:
            add_gap(
                "process", "budget",
                f"任务因 `{gap_reason}` 预算/时间收敛结束；未完成项按缺口保留，"
                "预算耗尽/超时不计为能力失败。",
                subject=tid, refs=[f"task:{tid}"],
            )
        elif gap_reason in WINDOW_TERMINAL_REASONS:
            add_gap(
                "process", "window",
                f"任务因 `{gap_reason}` 平台/评测窗口结束；未完成项按缺口保留，"
                "窗口结束不计为能力失败。",
                subject=tid, refs=[f"task:{tid}"],
            )
        elif stage_outcome in _stage.YIELD_STAGE_OUTCOMES:
            # docs/354：yield 不是失败，不能写进 capability，也不是终态。
            add_gap(
                "yield", "yield",
                f"任务低层终止原因 `{gap_reason}` 映射为阶段产出 `{stage_outcome}`："
                f"{_stage.describe_stage_outcome(stage_outcome)}；"
                "属于阶段预算/时间片让位，不计为能力失败，仍可续跑/二遍恢复。",
                subject=tid, refs=[f"task:{tid}"],
            )
        elif stage_outcome in _stage.NO_SIGNAL_STAGE_OUTCOMES:
            # docs/354：triage_no_signal / second_pass_pending 不是能力失败终态。
            add_gap(
                "no_signal", "no_signal",
                f"任务低层终止原因 `{gap_reason}` 映射为阶段产出 `{stage_outcome}`："
                f"{_stage.describe_stage_outcome(stage_outcome)}；"
                "属于无信号归档/待二遍（或被中断待续），不是能力失败终态，"
                "仍有二遍恢复机会。",
                subject=tid, refs=[f"task:{tid}"],
            )
        elif gap_reason not in RESOLVED_TERMINAL_REASONS:
            add_gap(
                "process", "process",
                f"任务以 `{gap_reason}` 结束（非 infra 分类）；"
                "未完成的验证/覆盖项按缺口保留。",
                subject=tid, refs=[f"task:{tid}"],
            )

    for report in reports:
        ledger.add_report(report)

    # 合并后的重复 finding 只留痕，不产生结果；数量在诊断字段中保留。
    ledger.diagnostics = getattr(ledger, "diagnostics", {})
    ledger.diagnostics[tid] = {
        "findings_total": len(all_findings),
        "findings_active": len(active_findings),
        "findings_merged": len(merged_findings),
        "flag_candidates": len(flags),
        "exchanges": len(exchanges),
        "tool_runs": len(tool_runs),
        "coverage_items": len(items),
    }


async def build(
    store: Any,
    task_id: str | Iterable[str] | None = None,
    *,
    task_ids: Iterable[str] | None = None,
    include_world: bool = True,
    include_reports: bool = True,
    include_flag_candidates: bool = True,
    current_report: bool = False,
    objectives: Sequence[ObjectiveOutcome | Mapping[str, Any]] | None = None,
    stage_hints: Mapping[str, Mapping[str, Any]] | None = None,
) -> EngagementLedger:
    """从 Store 构建 Engagement 账本（只读；一个或多个 task_id）。

    ``task_id`` 可为单个 id 或 id 列表；``task_ids`` 可再补充多个。``current_report``
    表示"本账本用于即将写入的终稿报告"，此时任务级报告视为已交付，不登记
    "任务级报告缺失"缺口。``objectives`` 允许调用方注入额外结果（例如外部
    目标定义），按 ``task_id`` 归属；未提供时仅从库内 finding/flag 候选派生。
    ``stage_hints`` 可按 task_id 提供阶段提示（``stage`` / ``watch_exit`` /
    ``second_pass_queued`` / ``second_pass_exhausted`` 等，见
    ``stage_semantics.stage_outcome_for_task``），用于把低层 ``yield_time`` 等
    原因映射为 ``triage_yielded`` / ``deep_yielded`` / ``second_pass_pending``。
    """
    tids = _task_list(task_id, task_ids)
    ledger = EngagementLedger(tids, current_report=current_report)
    ledger.diagnostics = {}                                  # type: ignore[attr-defined]
    extra_all = list(objectives or [])
    hint_map = stage_hints if isinstance(stage_hints, Mapping) else {}
    _flat_hint_keys = {
        "stage", "current_stage", "work_item_stage", "work_item_state",
        "watch_exit", "watch_reason", "gap_reason", "yield_reason",
        "terminal_reason", "reason",
        "signal", "has_signal", "triage_attempts", "deep_attempts",
        "second_pass_attempts", "second_pass_max_attempts",
        "second_pass_queued", "second_pass_exhausted", "hard_stop",
        "budget_exhausted", "infra_failed", "stage_outcome", "work_item",
    }
    flat_hint = hint_map if (hint_map and not any(
        str(k) in tids for k in hint_map) and any(k in _flat_hint_keys for k in hint_map)) else {}
    for tid in tids:
        extra_for = []
        for item in extra_all:
            try:
                obj_tid = (
                    str(item.get("task_id") or "") if isinstance(item, Mapping)
                    else str(getattr(item, "task_id", "") or "")
                )
            except Exception:                                # noqa: BLE001
                obj_tid = ""
            if not obj_tid or obj_tid == tid:
                extra_for.append(item)
        await _build_task(
            store, tid, ledger,
            include_world=include_world,
            include_reports=include_reports,
            include_flag_candidates=include_flag_candidates,
            extra_objectives=extra_for,
            stage_hints=(hint_map.get(tid) if tid in hint_map else (flat_hint or None)),
        )
    ledger.generated_at = _now()
    return ledger


#: 便捷别名。
build_engagement_ledger = build
build_ledger = build


# --------------------------------------------------------------------------- #
# 报告章节渲染
# --------------------------------------------------------------------------- #
_STATE_ORDER = {
    "impact_proven": 0, "verified": 1, "solved": 2, "gap": 3,
    "unhealthy": 4, "attempted": 5, "not_attempted": 6,
}
_OUTCOME_ORDER = {
    "impact_proven": 0, "verified": 1, "accepted": 2, "candidate": 3, "not_reproduced": 4,
}
_FAILURE_ORDER = {
    "infra": 0, "capability": 1, "not_attempted": 2, "report": 3,
    "evidence": 4, "budget": 5, "window": 6, "yield": 7, "no_signal": 8,
    "process": 9,
}


def _outcome_ref_row(outcome: ObjectiveOutcome, *, show_task: bool) -> str:
    finding = ""
    if outcome.finding_id is not None:
        finding = f"#{outcome.finding_id}"
    elif outcome.flag_candidate_id is not None:
        finding = f"flag 候选 #{outcome.flag_candidate_id}"
    proof = ""
    if outcome.proof_id:
        proof = f"`{_cell(outcome.proof_id, 30)}`"
        if outcome.proof_level:
            proof += f"（L{outcome.proof_level}）"
    if outcome.finding_id is not None:
        report = f"有（{outcome.report_chars} 字符）" if outcome.finding_report else "缺"
    else:
        report = "—"
    refs = "、".join(_cell(r, 36) for r in outcome.evidence_refs[:6]) or "无"
    cells = [
        _cell(outcome.objective, 70),
        outcome.objective_type,
        f"`{outcome.status}`",
        finding or "—",
        proof or "—",
        report,
        refs,
    ]
    if show_task:
        cells.insert(0, f"`{_cell(outcome.task_id, 24)}`")
    return "| " + " | ".join(cells) + " |"


def _render_outcomes(ledger: OutcomeLedger, *, limit: int = 40, show_task: bool = False) -> str:
    counts = ledger.counts()
    by_type = ledger.type_counts()
    lines: list[str] = [
        f"- 结果计数：accepted={counts.get('accepted', 0)} · verified={counts.get('verified', 0)}"
        f" · impact_proven={counts.get('impact_proven', 0)} · candidate={counts.get('candidate', 0)}"
        f" · not_reproduced={counts.get('not_reproduced', 0)}（合计 {len(ledger)}）",
    ]
    type_parts: list[str] = []
    for otype in OBJECTIVE_TYPES:
        row = by_type.get(otype) or {}
        n = sum(int(v) for v in row.values())
        if not n:
            continue
        detail = "/".join(
            f"{s}={int(row.get(s) or 0)}" for s in OUTCOME_STATUSES if int(row.get(s) or 0)
        )
        type_parts.append(f"{otype} {n}（{detail}）")
    if type_parts:
        lines.append("- 按目标类型：" + "；".join(type_parts))
    if not ledger.outcomes:
        lines.append("- 结果清单为空：库内没有 finding 或 flag 候选记录；不能据此判断不存在风险。")
        return "\n".join(lines)

    header = ["目标（objective）", "类型", "状态", "finding", "proof", "单条报告", "证据引用"]
    if show_task:
        header.insert(0, "任务")
    lines += [
        "",
        "| " + " | ".join(header) + " |",
        "| " + " | ".join(["---"] * len(header)) + " |",
    ]
    ordered = sorted(
        ledger.outcomes,
        key=lambda o: (
            _OUTCOME_ORDER.get(o.status, 9),
            o.task_id,
            o.finding_id if o.finding_id is not None else 10 ** 9,
            o.flag_candidate_id if o.flag_candidate_id is not None else 10 ** 9,
            o.objective,
        ),
    )
    for outcome in ordered[: max(1, limit)]:
        lines.append(_outcome_ref_row(outcome, show_task=show_task))
    if len(ordered) > limit:
        lines.append(f"\n- …另有 {len(ordered) - limit} 条结果未列出。")

    candidates = ledger.candidate()
    if candidates:
        lines.append(
            "- 未验证候选（candidate，仅计入缺口，不是已确认漏洞）："
            + "、".join(o.label() for o in candidates[:12])
            + ("…" if len(candidates) > 12 else "")
        )
    rejected = ledger.not_reproduced()
    if rejected:
        lines.append(
            "- 已证伪/否定（not_reproduced，不计为漏洞）："
            + "、".join(o.label() for o in rejected[:12])
            + ("…" if len(rejected) > 12 else "")
        )
    return "\n".join(lines)


def _render_coverage(ledger: EngagementLedger, *, limit: int = 40) -> str:
    counts = ledger.coverage_counts()
    total = len(ledger.coverage)
    attempted = ledger.attempted_count()
    show_task = len(ledger.task_ids) > 1
    lines: list[str] = [
        f"- 覆盖统计：清单 {total} 项；已尝试（含已出结果）{attempted} 项"
        f"（覆盖率 {ledger.coverage_rate():.0%}）；未尝试 {counts.get('not_attempted', 0)} 项"
        f"；不健康 {counts.get('unhealthy', 0)} 项。",
        "- 状态分布："
        + " · ".join(f"{s}={counts.get(s, 0)}" for s in COVERAGE_STATES),
    ]
    if not total:
        lines.append(
            "- 覆盖清单为空（无 assets / task.scope / world 条目）："
            "无法枚举覆盖面，不能据此声称完整覆盖。"
        )
        return "\n".join(lines)
    header = ["资产/目标", "类型", "来源", "状态", "尝试（流量/工具）", "关联结果", "说明"]
    if show_task:
        header.insert(0, "任务")
    lines += [
        "",
        "| " + " | ".join(header) + " |",
        "| " + " | ".join(["---"] * len(header)) + " |",
    ]
    outcome_by_key = {o.key: o for o in ledger.outcomes}
    ordered = sorted(
        ledger.coverage,
        key=lambda it: (_STATE_ORDER.get(it.state, 9), it.task_id, it.asset.lower(), it.key),
    )
    for it in ordered[: max(1, limit)]:
        related: list[str] = []
        for okey in it.outcome_ids[:4]:
            o = outcome_by_key.get(okey)
            related.append(o.label() if o else okey)
        if not related and it.finding_ids:
            related = [f"#{fid}" for fid in it.finding_ids[:4]]
        cells = [
            _cell(it.asset, 72),
            _cell(it.asset_type, 18),
            it.source,
            f"`{it.state}`",
            f"{it.attempts}/{it.tool_attempts}",
            "、".join(related) or "—",
            _cell(it.reason, 76),
        ]
        if show_task:
            cells.insert(0, f"`{_cell(it.task_id, 24)}`")
        lines.append("| " + " | ".join(cells) + " |")
    if len(ordered) > limit:
        lines.append(f"\n- …另有 {len(ordered) - limit} 项覆盖未列出。")
    return "\n".join(lines)


def _render_classification(ledger: EngagementLedger, *, limit: int = 20) -> str:
    fcounts = ledger.failure_class_counts()
    lines: list[str] = [
        f"- 基础设施异常（infra）：{len(ledger.infra)} 项"
        f"（infra_failure_rate={ledger.infra_failure_rate():.0%}），"
        "独立于能力失败统计。",
    ]
    for issue in ledger.infra[: max(1, limit)]:
        refs = "、".join(_cell(r, 40) for r in issue.evidence_refs[:4])
        lines.append(
            f"  - [`{issue.kind}`] {_cell(issue.target, 90)}：{_cell(issue.detail, 180)}"
            + (f"（{refs}）" if refs else "")
        )
    if len(ledger.infra) > limit:
        lines.append(f"  - …另有 {len(ledger.infra) - limit} 项基础设施异常未列出。")
    parts = [
        f"{cls}={fcounts.get(cls, 0)}"
        for cls in ("capability", "not_attempted", "report", "evidence", "budget",
                    "window", "yield", "no_signal", "process")
        if fcounts.get(cls, 0)
    ]
    lines.append(
        "- 缺口/失败分类："
        + (" · ".join(parts) if parts else "当前没有登记非 infra 缺口")
        + "；其中 capability 才计入能力失败；yield 为让位待续、no_signal 为无信号待二遍，"
        "均不计为能力失败；not_attempted 不得表述为已排除风险。"
    )
    return "\n".join(lines)


def _render_gaps(ledger: EngagementLedger, *, limit: int = 40) -> str:
    gaps = [g for g in ledger.gaps if g.category != "infra"]
    lines: list[str] = []
    if not gaps:
        lines.append(
            "- 非基础设施缺口：当前未登记（仅表示库内没有可列出的缺口，"
            "不等于不存在遗漏；未尝试项与未验证候选见覆盖/结果清单）。"
        )
    else:
        ordered = sorted(
            gaps,
            key=lambda g: (
                _FAILURE_ORDER.get(g.failure_class, 9),
                g.task_id,
                g.category,
                g.detail,
            ),
        )
        for gap in ordered[: max(1, limit)]:
            refs = "、".join(_cell(r, 44) for r in gap.refs[:5])
            lines.append(
                f"- [{gap.category}/{gap.failure_class}] {_cell(gap.detail, 220)}"
                + (f"（refs：{refs}）" if refs else "")
            )
        if len(ordered) > limit:
            lines.append(f"- …另有 {len(ordered) - limit} 条缺口未列出。")
    return "\n".join(lines)


def _render_task_lines(ledger: EngagementLedger) -> list[str]:
    if not ledger.tasks:
        return []
    out: list[str] = []
    for task in ledger.tasks:
        tid = str(task.get("id") or "")
        status = str(task.get("status") or "")
        reason = str(task.get("terminal_reason") or "")
        title = _txt(task.get("title") or "", 90)
        stage_outcome = str(task.get("stage_outcome") or "")
        if not stage_outcome:
            stage_outcome = ledger.stage_outcome_for_task(tid)
        stage_text = ""
        if stage_outcome:
            stage_text = (
                f"；阶段产出=`{stage_outcome}`（{_stage.stage_outcome_bucket(stage_outcome)}："
                f"{_stage.describe_stage_outcome(stage_outcome)}）"
            )
        out.append(
            f"- 任务 `{_cell(tid, 48)}`：{title or '（未命名）'}；"
            f"status=`{status or '-'}`，terminal_reason=`{reason or '-'}`{stage_text}"
        )
    return out


def _render_stage_semantics(ledger: EngagementLedger, *, limit: int = 40) -> str:
    """docs/354 §7.2：把低层停止状态翻译成阶段产出，并分开四类非解决结果。"""
    stages = ledger.stage_summary()
    counts = stages.get("counts") or {}
    buckets = stages.get("buckets") or {}
    lines: list[str] = [
        f"- 阶段产出统计（任务级，共 {int(stages.get('total') or 0)} 个）："
        + " · ".join(f"{name}={int(counts.get(name, 0))}" for name in _stage.STAGE_OUTCOMES),
        "- 分账口径："
        f"resolved={int(buckets.get('resolved', 0))}（verified/impact，已确认） · "
        f"infra={int(buckets.get('infra', 0))}（基础设施/目标不健康，不计能力失败） · "
        f"yield={int(buckets.get('yield', 0))}（让位/时间片到点，待续跑，不是失败） · "
        f"no_signal={int(buckets.get('no_signal', 0))}（triage 无信号/二遍待执行，不是能力失败终态） · "
        f"capability_gap={int(buckets.get('capability_gap', 0))}（已尝试但未形成 verified/impact 的能力缺口） · "
        f"in_progress={int(buckets.get('in_progress', 0))}（进行中/未终态）。",
        "- 比率："
        f"yield_rate={float(stages.get('yield_rate') or 0):.0%} · "
        f"no_signal_rate={float(stages.get('no_signal_rate') or 0):.0%} · "
        f"infra_failure_rate={float(stages.get('infra_failure_rate') or 0):.0%} · "
        f"capability_gap_rate={float(stages.get('capability_gap_rate') or 0):.0%} · "
        f"resolved_rate={float(stages.get('resolved_rate') or 0):.0%}。",
        "- 口径说明：数据库 `stopped` / `terminal_reason=yield_time` 只是低层执行状态，"
        "上表已翻译为阶段产出：`yield_time` → `triage_yielded` / `deep_yielded`（按阶段），"
        "`triage_no_signal` → `triage_no_signal`（选中二遍/被中断 → `second_pass_pending`），"
        "`target_unhealthy`/`container_lost` → `infra_failed`，`interrupted` → `second_pass_pending`，"
        "`stopped`/`user_stop` → `gap`；有 verified/impact 结果证据时以证据为准。"
        "yield / no_signal / infra 均不计入 capability 失败；triage_no_signal 与 "
        "second_pass_pending 不是终态，二遍仍可恢复。",
    ]
    tasks = stages.get("tasks") or []
    if tasks:
        lines.append("- 逐任务阶段映射：")
        for record in tasks[: max(1, limit)]:
            tid = str(record.get("task_id") or "")
            outcome = str(record.get("stage_outcome") or "")
            bucket = str(record.get("stage_bucket") or _stage.stage_outcome_bucket(outcome))
            reason = str(record.get("terminal_reason") or "")
            lines.append(
                f"  - `{_cell(tid, 48)}`：`{reason or '-'}` → `{outcome or '-'}`"
                f"（{bucket}；{_stage.describe_stage_outcome(outcome)}）"
            )
        if len(tasks) > limit:
            lines.append(f"  - …另有 {len(tasks) - limit} 个任务未列出。")
    else:
        lines.append("- 逐任务阶段映射：当前没有任务阶段记录。")
    return "\n".join(lines)


def _render_report_lines(ledger: EngagementLedger) -> list[str]:
    lines: list[str] = []
    if ledger.reports:
        parts = [
            f"`knowledge#{int(r.get('id') or 0)}`（{_txt(r.get('title') or '', 50)}）"
            for r in ledger.reports[-5:]
        ]
        lines.append(
            f"- 任务级报告：{len(ledger.reports)} 份；"
            + "、".join(parts)
            + ("…" if len(ledger.reports) > 5 else "")
        )
    elif ledger.current_report:
        lines.append("- 任务级报告：本终稿（当前正在写入 knowledge kind=report）。")
    else:
        lines.append("- 任务级报告：库内尚无 knowledge kind=report 记录（交付缺口）。")
    confirmed = ledger.outcomes.confirmed()
    if confirmed:
        with_report = sum(1 for o in confirmed if o.finding_report)
        with_proof = sum(1 for o in confirmed if o.proof_id)
        lines.append(
            f"- 已确认结果（verified/impact_proven）{len(confirmed)} 条："
            f"单条 finding 报告 {with_report}/{len(confirmed)} 条；"
            f"Proof Object 证书 {with_proof}/{len(confirmed)} 条。"
        )
    else:
        lines.append("- 已确认结果（verified/impact_proven）：0 条；不能把候选或未尝试项写成已确认。")
    return lines


def render_report_section(
    ledger: EngagementLedger | None,
    *,
    heading: str | None = None,
    numbered: bool = False,
    include_marker: bool = True,
    limit: int = 40,
) -> str:
    """渲染覆盖 / 缺口 / 基础设施 / 结果报告章节（Markdown）。

    ``numbered=True`` 使用终稿报告兼容的 ``## 9.`` 与 ``### 9.x`` 编号；
    否则使用无编号标题。``ledger is None`` 返回空串（调用方据此跳过追加）。
    """
    if ledger is None:
        return ""
    if not isinstance(ledger, EngagementLedger):
        raise TypeError("render_report_section expects an EngagementLedger")
    show_task = len(ledger.task_ids) > 1
    head = heading or (FINAL_REPORT_SECTION_HEADING if numbered else REPORT_SECTION_HEADING)
    prefix = "9." if numbered else ""
    sub = (lambda n, title: f"### {prefix}{n} {title}") if numbered else (
        lambda n, title: f"### {title}"
    )
    lines: list[str] = []
    if include_marker:
        lines += [REPORT_SECTION_MARKER, ""]
    lines += [
        head,
        "",
        "> 本账本由系统依据任务、资产/世界状态、findings、proof、flag 候选与报告记录"
        "确定性生成（只读，不改写 finding 状态）；只陈述库内可核对事实。"
        "`candidate` 仅为未验证疑点；基础设施异常单列，不计入能力失败；"
        "低层 `stopped/yield_time` 等执行状态翻译为阶段产出（yield / no_signal / "
        "infra / capability gap 分开），不计入能力失败；"
        "未尝试项不得表述为已排除风险。",
        "",
    ]
    task_lines = _render_task_lines(ledger)
    if task_lines:
        lines += ["### 任务" if not numbered else f"### {prefix}0 任务", ""] + task_lines + [""]

    lines += [sub(1, "结果清单（Outcome）"), ""]
    lines += _render_outcomes(ledger.outcomes, limit=limit, show_task=show_task).splitlines()
    lines += ["", *_render_report_lines(ledger), ""]

    lines += [sub(2, "覆盖清单（Coverage）"), ""]
    lines += _render_coverage(ledger, limit=limit).splitlines()
    lines += [""]

    lines += [sub(3, "基础设施异常 vs 能力失败（Infra / Capability）"), ""]
    lines += _render_classification(ledger, limit=max(1, min(20, limit))).splitlines()
    lines += [""]

    lines += [sub(4, "缺口清单（Gaps；infra 见上节）"), ""]
    lines += _render_gaps(ledger, limit=limit).splitlines()
    lines += [""]

    lines += [sub(5, "阶段产出与让位/无信号语义（Stage / Yield）"), ""]
    lines += _render_stage_semantics(ledger, limit=limit).splitlines()
    lines += [""]
    return "\n".join(lines).rstrip() + "\n"


def has_report_section(markdown: Any) -> bool:
    """报告是否已经包含 Engagement 账本章节（按标记或标题判重）。"""
    text = str(markdown or "")
    if REPORT_SECTION_MARKER in text:
        return True
    return any(h in text for h in REPORT_SECTION_HEADINGS)


def append_report_section(
    markdown: Any,
    section: Any,
    *,
    numbered: bool = True,
) -> str:
    """把章节**追加**到报告末尾；已存在（标记或标题）则原样返回（幂等）。"""
    text = str(markdown or "")
    if isinstance(section, EngagementLedger):
        section_text = section.render_report_section(numbered=numbered)
    else:
        section_text = str(section or "")
    if not section_text.strip():
        return text
    if has_report_section(text):
        return text
    sep = "" if not text or text.endswith("\n\n") else ("\n" if text.endswith("\n") else "\n\n")
    return text + sep + section_text.rstrip() + "\n"


__all__ = [
    "OBJECTIVE_TYPES",
    "OUTCOME_STATUSES",
    "COVERAGE_STATES",
    "FAILURE_CLASSES",
    "GAP_CATEGORIES",
    "ATTEMPTED_COVERAGE_STATES",
    "RESOLVED_COVERAGE_STATES",
    "CONFIRMED_OUTCOME_STATUSES",
    "INFRA_TERMINAL_REASONS",
    "BUDGET_TERMINAL_REASONS",
    "WINDOW_TERMINAL_REASONS",
    "INFRA_STALE_REASONS",
    "NEGATIVE_VERIFY_STATES",
    "STAGE_OUTCOMES",
    "STAGE_BUCKETS",
    "TERMINAL_REASON_TO_STAGE",
    "REPORT_SECTION_MARKER",
    "REPORT_SECTION_HEADING",
    "FINAL_REPORT_SECTION_HEADING",
    "CoverageItem",
    "ObjectiveOutcome",
    "Outcome",
    "OutcomeLedger",
    "EngagementLedger",
    "Gap",
    "GapItem",
    "InfraIssue",
    "normalize_objective_type",
    "normalize_outcome_status",
    "classify_objective_type",
    "classify_failure",
    "normalize_stage_outcome",
    "resolve_stage_outcome",
    "stage_outcome_for_task",
    "stage_outcome_bucket",
    "stage_failure_class",
    "summarize_stage_outcomes",
    "describe_stage_outcome",
    "outcome_from_finding",
    "outcome_from_flag",
    "build",
    "build_engagement_ledger",
    "build_ledger",
    "render_report_section",
    "append_report_section",
    "has_report_section",
]
