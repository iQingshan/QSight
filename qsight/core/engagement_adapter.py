"""通用评估 → WorkItem 适配器（docs/354 §6）。

把**任意 general assessment**（Web 渗透 / 代码审计 / 固件 / AI 应用 / 网络…）的
任务范围 + assets + world routes + exchanges + findings 映射为可调度的 WorkItem：

* :func:`build_work_items` — 从 Store / EngagementLedger 构建 WorkItem 列表；
* :func:`build_engagement_plan` — 汇总覆盖 / 证据等级 / 信号 / 目标健康 /
  凭据（observed vs usable）/ 队列 / second-pass / 缺口；
* :func:`render_planner_context` — 给 planner 的紧凑、只读、无秘钥上下文块。

设计口径（与 docs/354 一致，且只服务通用评估，不依赖 TSecBench / arena / task.py）：

* **证据等级来自 Store 的可验证事实，不由模型自报**：
  ``impact``（账本 outcome=impact_proven）> ``verified``（verified / accepted flag）
  > ``partial``（candidate finding，或已验证可用的 credential）> ``weak``
  （仅有尝试/流量、negative finding、仅观察到 credential）> ``none``。
* **observed != usable**：仅捕获到 token/cookie 只算 observed；只有
  ``meta.last_login_status`` 为 2xx/3xx（真实登录成功）或显式 validated 标记
  才升为 usable；usable credential 也只到 partial，不冒充 verified 漏洞。
* **partial != verified / candidate != impact**：candidate finding 最高 partial；
  impact 必须由账本判定为 impact_proven。
* **infra != capability**：目标不健康（world down/stale、host_health、infra
  terminal）单列 ``health=unhealthy`` / ``state=infra_failed``，不计能力失败。
* **只读**：不写 findings、不发起探测、不改任务状态；复用
  :mod:`qsight.core.engagement_ledger` 的确定性读账。
* **可选 EngagementScheduler**：若 :mod:`qsight.core.engagement_scheduler`
  可用，则复用其 WorkItem / EvidenceGrade / SignalLevel / 预算 / second-pass
  选择；不可用时使用本模块内的等价回退类型，仍可独立工作。

所有对 planner 渲染的文本都会经过秘钥脱敏（credential 的 password/token/cookie、
flag 值、Bearer/Authorization/token=... 形式），且不会输出凭据原文。
"""

from __future__ import annotations

import contextlib
import copy
import hashlib
import inspect
import re
import time
from dataclasses import dataclass, field, fields, is_dataclass
from datetime import datetime, timezone
from enum import Enum
from types import SimpleNamespace
from typing import Any, Iterable, Mapping, Sequence, get_args, get_origin, get_type_hints
from urllib.parse import urlsplit

# --------------------------------------------------------------------------- #
# 可选依赖：EngagementScheduler（纯政策层，可能由其它模块提供）
# --------------------------------------------------------------------------- #
_SCHEDULER_AVAILABLE = False
_SCHEDULER_IMPORT_ERROR = ""
try:  # pragma: no cover - 取决于各分支是否已落地 scheduler
    from qsight.core import engagement_scheduler as _scheduler_mod
    from qsight.core.engagement_scheduler import (
        EngagementScheduler,
        EvidenceGrade,
        EvidenceSignal,
        SignalLevel,
        SchedulerPolicy,
        WorkItem,
        WorkState,
    )
    _SCHEDULER_AVAILABLE = True
except Exception as exc:  # noqa: BLE001 - 没有 scheduler 时仍必须可独立工作
    _scheduler_mod = None  # type: ignore[assignment]
    _SCHEDULER_IMPORT_ERROR = f"{type(exc).__name__}: {exc}"
    EngagementScheduler = None  # type: ignore[assignment]
    EvidenceSignal = None  # type: ignore[assignment]
    SchedulerPolicy = None  # type: ignore[assignment]

    class EvidenceGrade(str, Enum):  # type: ignore[no-redef]
        """证据等级：none -> weak -> partial -> verified -> impact。"""

        NONE = "none"
        WEAK = "weak"
        PARTIAL = "partial"
        VERIFIED = "verified"
        IMPACT = "impact"

    class SignalLevel(str, Enum):  # type: ignore[no-redef]
        """信号等级：none / weak / emerging / strong。"""

        NONE = "none"
        WEAK = "weak"
        EMERGING = "emerging"
        STRONG = "strong"

    class WorkState(str, Enum):  # type: ignore[no-redef]
        """docs/354 §2 通用状态机的当前状态（本适配器只读推导，不做迁移）。"""

        NEW = "new"
        HEALTH_CHECK = "health_check"
        TRIAGE = "triage"
        DEEP = "deep"
        SECOND_PASS = "second_pass"
        VERIFIED = "verified"
        IMPACT = "impact"
        GAP = "gap"
        INFRA_FAILED = "infra_failed"


# --------------------------------------------------------------------------- #
# 常量
# --------------------------------------------------------------------------- #
#: 证据等级（覆盖 none -> impact 的完整序）。
EVIDENCE_GRADES: tuple[str, ...] = ("none", "weak", "partial", "verified", "impact")
#: 信号等级（与 scheduler 的 SignalLevel 对齐）。
SIGNAL_LEVELS: tuple[str, ...] = ("none", "weak", "emerging", "strong")
#: 目标健康。
HEALTH_STATES: tuple[str, ...] = ("unknown", "healthy", "unhealthy")
#: 凭据状态：observed 是"看到了"，usable 是"验证过可用"，两者严格分开。
CREDENTIAL_STATES: tuple[str, ...] = ("none", "observed", "usable")
#: 通用状态机当前状态（docs/354 §2；不含只存在于 scheduler 运行期的迁移动作）。
WORK_STATES: tuple[str, ...] = (
    "new", "health_check", "triage", "deep", "second_pass",
    "verified", "impact", "gap", "infra_failed",
)

_GRADE_RANK: dict[str, int] = {g: i for i, g in enumerate(EVIDENCE_GRADES)}
_LEVEL_RANK: dict[str, int] = {lvl: i for i, lvl in enumerate(SIGNAL_LEVELS)}
_SEVERITY_RANK: dict[str, int] = {
    "critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1, "": 0,
}
_SEVERITY_IMPACT: dict[str, float] = {
    "critical": 1.0, "high": 0.8, "medium": 0.55, "low": 0.25, "info": 0.1, "": 0.0,
}
_GRADE_STRENGTH: dict[str, float] = {
    "none": 0.0, "weak": 0.25, "partial": 0.5, "verified": 0.8, "impact": 1.0,
}
_GRADE_SIGNAL: dict[str, str] = {
    "none": "none", "weak": "weak", "partial": "emerging",
    "verified": "strong", "impact": "strong",
}
#: 与 scheduler 默认策略（docs/354 §7.3）一致的兜底预算（秒）。
_DEFAULT_BUDGET: dict[str, float] = {
    "triage_s": 600.0, "deep_s": 2400.0, "second_pass_s": 900.0,
    "hard_stop_s": 3600.0,
}
#: 无 scheduler 时 second-pass 的默认 Top N。
_SECOND_PASS_TOP_N = 3

#: 视为"明确结果"的 outcome 状态（verified / impact_proven / accepted）。
_RESOLVED_OUTCOME_STATUSES = frozenset({"verified", "impact_proven", "accepted"})

_GENERIC_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)\bflag\{[^}\s]{1,300}\}"), "flag{[redacted]}"),
    (re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=\-]{6,}"), r"\1 [redacted]"),
    (re.compile(r"(?i)\b(basic)\s+[A-Za-z0-9+/=]{8,}"), r"\1 [redacted]"),
    (re.compile(
        r"(?i)\b(access[_-]?token|refresh[_-]?token|id[_-]?token|token|password|passwd|pwd|"
        r"cookie|set-cookie|secret|api[_-]?key|authorization)\s*[=:]\s*[^\s,;，；]{3,}"),
     r"\1=[redacted]"),
)
_URL_RE = re.compile(r"https?://[^\s'\"<>()\[\]{}）】，。；;]+", re.I)

#: `_item_to_dict` 的规范化字段（无论 WorkItem 来自 scheduler 还是回退类型，
#: 输出的 dict 都带这些键；scheduler WorkItem 没有的扩展字段放进 metadata）。
_ITEM_DEFAULTS: dict[str, Any] = {
    "id": "", "task_id": "", "asset": "", "asset_type": "asset", "asset_id": None,
    "scope_ref": "", "title": "", "source": "asset", "coverage_key": "",
    "state": "new", "evidence_grade": "none", "signal_level": "none",
    "signal": {}, "budget": {}, "attempts": 0, "health": "unknown",
    "finding_ids": [], "outcome_refs": [], "outcomes": [], "evidence_refs": [],
    "observed_credentials": [], "usable_credentials": [],
    "observed_only_credentials": [], "observed_only_count": 0,
    "credential_state": "none",
    "credential_usable": False, "credential_observed": False,
    "observed_credentials_count": 0, "usable_credentials_count": 0,
    "exchange_attempts": 0, "tool_attempts": 0, "last_status": 0,
    "http_statuses": {}, "infra": False, "infra_reason": "", "reason": "",
    "world_status": "", "discovered": False, "progress": 0.0,
    "second_pass_eligible": False, "yield_reason": "", "gap_reason": "",
    "terminal_reason": "", "metadata": {}, "updated_at": 0.0,
}


# --------------------------------------------------------------------------- #
# 回退 WorkItem（scheduler 不可用时）
# --------------------------------------------------------------------------- #
@dataclass
class _FallbackWorkItem:
    """scheduler 不可用时的最小 WorkItem（字段与 scheduler.WorkItem 兼容 + 扩展）。"""

    id: str = ""
    asset: str = ""
    scope_ref: str = ""
    state: Any = "new"
    evidence_grade: Any = "none"
    signal: dict[str, Any] = field(default_factory=dict)
    budget: dict[str, Any] = field(default_factory=dict)
    attempts: int = 0
    health: str = "unknown"
    signal_level: Any = "none"
    progress: float = 0.0
    second_pass_eligible: bool = False
    yield_reason: str = ""
    gap_reason: str = ""
    terminal_reason: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)
    updated_at: float = 0.0
    # --- 适配器扩展字段（scheduler.WorkItem 会把这些放进 metadata） ---
    task_id: str = ""
    asset_type: str = "asset"
    asset_id: int | None = None
    title: str = ""
    source: str = "asset"
    coverage_key: str = ""
    finding_ids: list[int] = field(default_factory=list)
    outcome_refs: list[str] = field(default_factory=list)
    outcomes: list[dict[str, Any]] = field(default_factory=list)
    evidence_refs: list[str] = field(default_factory=list)
    observed_credentials: list[str] = field(default_factory=list)
    usable_credentials: list[str] = field(default_factory=list)
    observed_only_credentials: list[str] = field(default_factory=list)
    credential_state: str = "none"
    credential_usable: bool = False
    credential_observed: bool = False
    observed_credentials_count: int = 0
    usable_credentials_count: int = 0
    exchange_attempts: int = 0
    tool_attempts: int = 0
    last_status: int = 0
    http_statuses: dict[str, int] = field(default_factory=dict)
    infra: bool = False
    infra_reason: str = ""
    reason: str = ""
    world_status: str = ""
    discovered: bool = False

    def __post_init__(self) -> None:
        self.id = str(self.id)
        if not isinstance(self.signal, dict):
            self.signal = dict(self.signal or {})
        if not isinstance(self.budget, dict):
            self.budget = dict(self.budget or {})
        if not isinstance(self.metadata, dict):
            self.metadata = dict(self.metadata or {})

    def to_dict(self) -> dict[str, Any]:
        return {f.name: _plain(getattr(self, f.name, None)) for f in fields(self)}


if not _SCHEDULER_AVAILABLE:
    WorkItem = _FallbackWorkItem  # type: ignore[assignment,misc]


if _SCHEDULER_AVAILABLE:
    @dataclass
    class _AdapterWorkItem(WorkItem):  # type: ignore[valid-type,misc]
        """scheduler.WorkItem 的适配器扩展（isinstance 仍是 scheduler.WorkItem）。

        额外把 adapter 事实（asset_type / finding_ids / credential 区分 / 健康等）
        作为真正字段挂上，``to_dict()`` 与属性访问都能拿到；scheduler 只读它认识
        的字段，因此不受影响。
        """

        task_id: str = ""
        asset_type: str = "asset"
        asset_id: int | None = None
        title: str = ""
        source: str = "asset"
        coverage_key: str = ""
        finding_ids: list[int] = field(default_factory=list)
        outcome_refs: list[str] = field(default_factory=list)
        outcomes: list[dict[str, Any]] = field(default_factory=list)
        evidence_refs: list[str] = field(default_factory=list)
        observed_credentials: list[str] = field(default_factory=list)
        usable_credentials: list[str] = field(default_factory=list)
        observed_only_credentials: list[str] = field(default_factory=list)
        credential_state: str = "none"
        credential_usable: bool = False
        credential_observed: bool = False
        observed_credentials_count: int = 0
        usable_credentials_count: int = 0
        exchange_attempts: int = 0
        tool_attempts: int = 0
        last_status: int = 0
        http_statuses: dict[str, int] = field(default_factory=dict)
        infra: bool = False
        infra_reason: str = ""
        reason: str = ""
        world_status: str = ""
        discovered: bool = False
else:  # pragma: no cover - 没有 scheduler 时用回退类型
    _AdapterWorkItem = _FallbackWorkItem  # type: ignore[assignment,misc]


# --------------------------------------------------------------------------- #
# 小工具
# --------------------------------------------------------------------------- #
def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _as_dict(value: Any) -> dict[str, Any]:
    if isinstance(value, Mapping):
        return dict(value)
    if not value:
        return {}
    if isinstance(value, str):
        import json

        try:
            got = json.loads(value)
            return got if isinstance(got, dict) else {}
        except (TypeError, ValueError):
            return {}
    return {}


def _as_list(value: Any) -> list[Any]:
    if isinstance(value, (list, tuple, set)):
        return list(value)
    if isinstance(value, str) and value.strip().startswith("["):
        import json

        try:
            got = json.loads(value)
            return got if isinstance(got, list) else []
        except (TypeError, ValueError):
            return []
    return []


def _as_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _as_float(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    return str(value or "").strip().lower() in {
        "1", "true", "yes", "y", "on", "ok", "valid", "verified", "usable",
    }


def _plain(value: Any) -> Any:
    """把 dataclass / Enum / Mapping 递归转成可 JSON 化的纯 Python 值。"""
    if isinstance(value, Enum):
        return value.value
    if is_dataclass(value) and not isinstance(value, type):
        return {f.name: _plain(getattr(value, f.name, None)) for f in fields(value)}
    if isinstance(value, Mapping):
        return {str(k): _plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_plain(v) for v in value]
    return value


def _looks_like_ledger(obj: Any) -> bool:
    return (obj is not None and hasattr(obj, "coverage")
            and hasattr(obj, "outcomes") and not hasattr(obj, "get_task"))


def _looks_like_plan(obj: Any) -> bool:
    return isinstance(obj, Mapping) and "items" in obj and "task_id" in obj


def _scheduler_default(scheduler: Any = None) -> Any:
    """返回调用方给的 scheduler，或默认 EngagementScheduler（不可用则 None）。"""
    if scheduler is not None:
        return scheduler
    if _SCHEDULER_AVAILABLE and EngagementScheduler is not None:
        try:
            return EngagementScheduler()
        except Exception:  # noqa: BLE001
            return None
    return None


def _scheduler_policy_budget(scheduler: Any) -> dict[str, float]:
    base = dict(_DEFAULT_BUDGET)
    policy = getattr(scheduler, "policy", None)
    if policy is None:
        return base
    budget_for = getattr(policy, "budget_for", None)
    if callable(budget_for):
        for stage, key in (("triage", "triage_s"), ("deep", "deep_s"),
                           ("second_pass", "second_pass_s")):
            try:
                got = budget_for(stage) or {}
                if got.get("budget_s"):
                    base[key] = float(got["budget_s"])
            except Exception:  # noqa: BLE001
                pass
    try:
        if getattr(policy, "hard_stop_s", None):
            base["hard_stop_s"] = float(policy.hard_stop_s)
    except Exception:  # noqa: BLE001
        pass
    return base


# --------------------------------------------------------------------------- #
# 脱敏 / URL / 主机工具
# --------------------------------------------------------------------------- #
def _scrub(text: Any, secrets: Sequence[str] = ()) -> str:
    """去掉已知秘钥值与常见 token/flag 形态；用于所有对 planner 的渲染。"""
    out = str(text or "")
    known = sorted({str(s) for s in (secrets or ()) if s and len(str(s)) >= 4},
                   key=len, reverse=True)
    for secret in known:
        out = out.replace(secret, "[redacted]")
    for pattern, repl in _GENERIC_SECRET_PATTERNS:
        out = pattern.sub(repl, out)
    return out


def _redact_generic(text: Any) -> str:
    return _scrub(text)


def _clip(text: Any, limit: int = 200) -> str:
    value = str(text or "")
    return value if len(value) <= limit else value[: max(0, limit - 1)] + "…"


def _public_target(value: Any, limit: int = 240) -> str:
    """URL/host 的脱敏展示形态：去 userinfo、query、fragment（防 token 入上下文）。"""
    raw = str(value or "").strip()
    if not raw:
        return ""
    candidate = raw
    if "://" not in candidate:
        first = candidate.split("/", 1)[0]
        tail = first.rsplit(":", 1)[-1] if ":" in first else ""
        if (first.lower().startswith("localhost") or "." in first
                or (bool(tail) and tail.isdigit())):
            candidate = "http://" + candidate
        else:
            # 非 URL（如 finding:#2 / flag:#3 / src/app.py）：不能把 # 当 fragment 截掉
            return raw.split("?", 1)[0][:limit]
    try:
        sp = urlsplit(candidate)
        host = sp.hostname or ""
        if not host:
            return raw.split("?", 1)[0].split("#", 1)[0][:limit]
        try:
            port = sp.port
        except Exception:  # noqa: BLE001
            port = None
        netloc = host
        if ":" in host and not host.startswith("["):
            netloc = f"[{host}]"
        if port:
            netloc += f":{port}"
        path = sp.path or ""
        out = f"{sp.scheme}://{netloc}{path}" if "://" in raw else f"{netloc}{path}"
        return out[:limit]
    except Exception:  # noqa: BLE001
        return raw.split("?", 1)[0][:limit]


def _host_of(value: Any) -> str:
    """仅对 URL / host[:port] 取值；普通路径（如 src/app.py）返回空。"""
    raw = str(value or "").strip()
    if not raw:
        return ""
    candidate = raw
    if "://" not in candidate:
        first = candidate.split("/", 1)[0]
        tail = first.rsplit(":", 1)[-1] if ":" in first else ""
        if not (first.lower().startswith("localhost") or "." in first
                or (bool(tail) and tail.isdigit())):
            return ""
        candidate = "http://" + candidate
    try:
        host = (urlsplit(candidate).hostname or "").strip().lower()
    except Exception:  # noqa: BLE001
        return ""
    return host


def _host_matches(a: Any, b: Any) -> bool:
    left, right = _host_of(a), _host_of(b)
    if not left or not right:
        return False
    if left == right:
        return True
    if left.startswith("*.") and right.endswith(left[1:]):
        return True
    if right.startswith("*.") and left.endswith(right[1:]):
        return True
    return False


def _first_url(text: Any) -> str:
    match = _URL_RE.search(str(text or ""))
    return match.group(0) if match else ""


def _dedupe(values: Iterable[Any]) -> list[Any]:
    out: list[Any] = []
    for value in values:
        if value not in out:
            out.append(value)
    return out


# --------------------------------------------------------------------------- #
# 数据读取（全部只读、容错）
# --------------------------------------------------------------------------- #
async def _safe_task(store: Any, task_id: str) -> dict[str, Any]:
    fn = getattr(store, "get_task", None)
    if callable(fn):
        try:
            row = await fn(task_id)
            if row:
                return dict(row) if not isinstance(row, dict) else row
        except Exception:  # noqa: BLE001
            pass
    try:
        row = await store._fetchone("SELECT * FROM tasks WHERE id=?", (task_id,))
        if row:
            return dict(row)
    except Exception:  # noqa: BLE001
        pass
    return {}


async def _safe_exchanges(store: Any, task_id: str, *, limit: int = 5000) -> list[dict[str, Any]]:
    try:
        rows = await store._fetchall(
            "SELECT id, method, url, host, path, status FROM exchanges WHERE task_id=?"
            " ORDER BY id LIMIT ?", (task_id, max(1, int(limit))))
        return [dict(r) for r in rows or []]
    except Exception:  # noqa: BLE001
        pass
    fn = getattr(store, "list_exchanges", None)
    if callable(fn):
        try:
            rows = await fn(task_id=task_id, limit=max(1, int(limit)))
            return sorted((dict(r) for r in rows or []), key=lambda r: _as_int(r.get("id")))
        except Exception:  # noqa: BLE001
            return []
    return []


async def _safe_credentials(store: Any, task_id: str, *, limit: int = 500) -> list[dict[str, Any]]:
    fn = getattr(store, "list_credentials", None)
    if callable(fn):
        for kwargs in ({"limit": limit}, {}):
            try:
                rows = await fn(task_id, **kwargs)
                return [dict(r) if not isinstance(r, dict) else r for r in rows or []]
            except TypeError:
                continue
            except Exception:  # noqa: BLE001
                break
    try:
        rows = await store._fetchall(
            "SELECT * FROM credentials WHERE task_id=? ORDER BY id LIMIT ?",
            (task_id, max(1, int(limit))))
        return [dict(r) for r in rows or []]
    except Exception:  # noqa: BLE001
        return []


async def _collect_secrets(store: Any, task_id: str) -> list[str]:
    """收集用于渲染脱敏的秘钥值（绝不输出；只用于替换）。"""
    if store is None or not task_id:
        return []
    values: list[str] = []
    for row in await _safe_credentials(store, task_id):
        for key in ("password", "token", "cookie"):
            value = str(row.get(key) or "").strip()
            if len(value) >= 4:
                values.append(value)
        for header in (_as_dict(row.get("headers")) or {}).values():
            text = str(header or "").strip()
            if len(text) >= 6:
                values.append(text)
            for match in re.finditer(
                    r"(?i)\b(?:bearer|basic|token)\s+([A-Za-z0-9._~+/=\-]{6,})", text):
                values.append(match.group(1))
    try:
        rows = await store._fetchall(
            "SELECT flag FROM flag_candidates WHERE task_id=?", (task_id,))
        for row in rows or []:
            value = str(dict(row).get("flag") or "").strip()
            if len(value) >= 4:
                values.append(value)
    except Exception:  # noqa: BLE001
        pass
    return sorted(set(values), key=len, reverse=True)


async def _load_ledger(store: Any, task_id: str) -> Any:
    try:
        from qsight.core import engagement_ledger as _el

        return await _el.EngagementLedger.from_store(store, task_id)
    except Exception:  # noqa: BLE001
        return None


async def _persisted_world_doc(store: Any, task_id: str) -> dict[str, Any]:
    """只读读取 world_state 落盘快照（不触发任何写入；缺省设置/坏数据返回 {}）。"""
    if store is None or not task_id:
        return {}
    try:
        from qsight.core.world_state import STATE_KEY_PREFIX

        key = f"{STATE_KEY_PREFIX}{task_id}"
    except Exception:  # noqa: BLE001
        key = f"world_state:{task_id}"
    getter = getattr(store, "get_setting", None)
    if callable(getter):
        try:
            doc = await getter(key, None)
            if isinstance(doc, Mapping):
                return dict(doc)
        except Exception:  # noqa: BLE001
            pass
    try:
        row = await store._fetchone("SELECT value FROM settings WHERE key=?", (key,))
        if row:
            import json

            doc = json.loads(dict(row).get("value") or "{}")
            return doc if isinstance(doc, dict) else {}
    except Exception:  # noqa: BLE001
        pass
    return {}


async def _world_extras_and_overlay(
    store: Any, task_id: str, coverage: Sequence[Any],
) -> tuple[list[Any], dict[str, dict[str, Any]]]:
    """只读补齐 world_state 落盘快照里的 routes/services 与健康标记。

    EngagementLedger 以 ``persist=False`` 读世界状态（只取 DB 实体），因此仅落盘在
    ``world_state:<task>`` 快照里的路由/服务（如 mark_route / mark_service_down）
    不会进入 coverage。这里：

    * 未被 coverage 覆盖的 route/service → 补成 WorkItem 来源；
    * 已被 coverage 覆盖但快照标记 down/stale → 返回 overlay（按 coverage key），
      在不改动 ledger 对象的前提下修正该 WorkItem 的 world_status / health。
    """
    doc = await _persisted_world_doc(store, task_id)
    if not doc:
        return [], {}
    try:
        from qsight.core.engagement_ledger import INFRA_STALE_REASONS
    except Exception:  # noqa: BLE001
        INFRA_STALE_REASONS = frozenset({
            "connection_failures", "connection_failure", "health_failed",
            "target_unhealthy", "host_unreachable", "unreachable",
            "container_lost", "target_down",
        })
    out: list[Any] = []
    overlay: dict[str, dict[str, Any]] = {}
    base = list(coverage)

    def _matched(target: str) -> list[Any]:
        if not target:
            return []
        return _match_exchange_items(
            {"url": target, "host": _host_of(target),
             "path": urlsplit(_public_target(target, 500)).path or "/"},
            base,
        )

    def _overlay_for(matched: Sequence[Any], *, status: str, infra: bool,
                     reason: str) -> None:
        for item in matched:
            key = str(getattr(item, "key", "") or "")
            if not key:
                continue
            entry = overlay.setdefault(key, {"world_status": "", "infra": False,
                                             "infra_reason": ""})
            if status:
                entry["world_status"] = status
            if infra:
                entry["infra"] = True
                entry["infra_reason"] = entry["infra_reason"] or reason

    routes = doc.get("routes") if isinstance(doc.get("routes"), dict) else {}
    for rkey, route in routes.items():
        if not isinstance(route, Mapping):
            continue
        url = str(route.get("url") or "")
        if not url:
            continue
        reason = str(route.get("stale_reason") or "")
        stale_infra = bool(route.get("stale")) and reason in INFRA_STALE_REASONS
        status = str(route.get("status") or "")
        down = status.strip().lower() in {"down", "unhealthy", "failed"}
        infra_reason = (f"world route down/stale: {reason or status or 'down'}")
        matched = _matched(url)
        if matched:
            _overlay_for(matched, status=status, infra=stale_infra or down,
                         reason=infra_reason)
            continue
        item = _synthetic_item(
            key=f"{task_id}|world-route:{rkey}", task_id=task_id,
            asset=_public_target(url, 240) or url[:240], asset_type="route",
            source="world", state="not_attempted",
            reason="world route (persisted)",
        )
        item.world_status = status
        if stale_infra or down:
            item.infra = True
            item.infra_reason = infra_reason
        out.append(item)
        base.append(item)

    services = doc.get("services") if isinstance(doc.get("services"), dict) else {}
    for skey, service in services.items():
        if not isinstance(service, Mapping):
            continue
        svc_url = str(service.get("url") or "")
        host = str(service.get("host") or "")
        port = _as_int(service.get("port"))
        target = svc_url or (f"http://{host}:{port}/" if host and port else
                             (f"http://{host}/" if host else str(skey)))
        reason = str(service.get("stale_reason") or "")
        stale_infra = bool(service.get("stale")) and reason in INFRA_STALE_REASONS
        status = str(service.get("status") or "")
        down = status.strip().lower() in {"down", "unhealthy", "failed"}
        infra_reason = (f"world service down/stale: {reason or status or 'down'}")
        matched = _matched(target)
        if matched:
            _overlay_for(matched, status=status, infra=stale_infra or down,
                         reason=infra_reason)
            continue
        item = _synthetic_item(
            key=f"{task_id}|world-service:{skey}", task_id=task_id,
            asset=_public_target(target, 240) or target[:240], asset_type="service",
            source="world", state="not_attempted",
            reason="world service (persisted)",
        )
        item.world_status = status
        if stale_infra or down:
            item.infra = True
            item.infra_reason = infra_reason
        out.append(item)
        base.append(item)
    return out, overlay


def _task_scopes(task: Mapping[str, Any] | None) -> list[str]:
    raw: Any = (task or {}).get("scope")
    if isinstance(raw, str):
        values = _as_list(raw) or ([raw] if raw.strip() else [])
    else:
        values = _as_list(raw)
    out: list[str] = []
    for value in values:
        text = str(value or "").strip()
        if text and text not in out:
            out.append(text)
    return out


def _is_bench_task(task: Mapping[str, Any] | None) -> bool:
    """TSecBench / arena 任务不走通用评估适配器（docs/354：general assessment only）。"""
    if not task:
        return False
    category = str(task.get("category") or "").strip().lower()
    if category in {"bench", "tsecbench"}:
        return True
    mode = str(task.get("mode") or "").strip().lower()
    if mode in {"bench"}:
        return True
    blob = f"{task.get('title') or ''} {task.get('code') or ''}"
    if "TSecBench" in blob or re.search(r"bctf\d{4}", blob, re.I):
        return True
    # arena 导入的 TSecBench 任务：mode=flag 且标题带 [题号]
    if mode == "flag" and re.search(r"\[[A-Za-z0-9_-]{1,24}\]", blob):
        return True
    return False


# --------------------------------------------------------------------------- #
# ledger 私有匹配工具（复用同一套 URL/host 语义；不可用则回退本地）
# --------------------------------------------------------------------------- #
def _match_exchange_items(exchange: Mapping[str, Any], items: Sequence[Any]) -> list[Any]:
    try:
        from qsight.core.engagement_ledger import (
            _exchange_parts, _item_parts, _match_parts,
        )

        parts = _exchange_parts(exchange)
        return [it for it in items if _match_parts(_item_parts(it), parts)]
    except Exception:  # noqa: BLE001
        pass
    host = str(exchange.get("host") or "").strip().lower() or _host_of(exchange.get("url"))
    path = str(exchange.get("path") or "/").split("?", 1)[0]
    if path and not path.startswith("/"):
        path = "/" + path
    out: list[Any] = []
    for it in items:
        ihost = _host_of(getattr(it, "asset", ""))
        if not host or not ihost or not _host_matches(host, ihost):
            continue
        ipath = urlsplit(_public_target(getattr(it, "asset", ""), 500)).path or "/"
        base = (ipath or "/").rstrip("/")
        if not base or path == base or path.startswith(base + "/"):
            out.append(it)
    return out


def _exchange_norm(exchange: Mapping[str, Any]) -> str:
    """exchange 的规范化端点键（去 query；同 host+path 归并）。"""
    try:
        from qsight.core.engagement_ledger import _exchange_parts

        url, host, port, path = _exchange_parts(exchange)
        if url:
            return str(url)
        if host:
            return f"http://{host}{path or '/'}"
    except Exception:  # noqa: BLE001
        pass
    url = str(exchange.get("url") or "")
    path = str(exchange.get("path") or "/").split("?", 1)[0] or "/"
    host = str(exchange.get("host") or "").strip().lower() or _host_of(url)
    if host:
        return f"http://{host}{path if path.startswith('/') else '/' + path}"
    return url.split("?", 1)[0]


def _public_ref(ref: Any) -> str:
    text = str(ref or "")
    for prefix in ("world-service:", "world-route:"):
        if text.startswith(prefix):
            return prefix + _public_target(text[len(prefix):], 140)
    if text.startswith("http://") or text.startswith("https://"):
        return _public_target(text, 180)
    return text


# --------------------------------------------------------------------------- #
# 凭据：observed vs usable（严格区分）
# --------------------------------------------------------------------------- #
def _credential_meta(row: Mapping[str, Any]) -> dict[str, Any]:
    meta = _as_dict(row.get("meta"))
    for key in ("token_expires_at", "token_issued_at", "portal", "user_id", "username",
                "last_login_status", "last_login_at", "status", "state"):
        value = row.get(key)
        if value not in (None, "", 0, 0.0, "0", "[]", "{}"):
            meta[key] = value
    return meta


def _credential_usable(row: Mapping[str, Any], now: float | None = None) -> bool:
    """只有"验证过可用"的凭据才算 usable；仅捕获到 token/cookie 不算。

    判定依据（全部来自 Store 的 credential 行）：
    * 明确的否定状态/过期 token -> False；
    * 显式 validated 标记（meta.usable/verified/validated/...）-> True；
    * ``meta.last_login_status`` 为 200..399（真实登录成功）-> True；
    * 其他（只有 token/cookie/密码，未验证）-> False（observed）。
    """
    now_ts = float(now if now is not None else time.time())
    meta = _credential_meta(row)
    for key in ("invalid", "expired", "revoked", "blocked"):
        if _truthy(meta.get(key)):
            return False
    status = str(meta.get("status") or meta.get("credential_state")
                 or meta.get("auth_state") or "").strip().lower()
    if status in {"expired", "invalid", "blocked", "revoked", "stale", "dead", "disabled"}:
        return False
    token = str(row.get("token") or "")
    expires = _as_float(meta.get("token_expires_at"))
    if token and expires and now_ts >= expires - 2.0:
        return False
    for key in ("usable", "verified", "validated", "login_ok", "auth_verified",
                "tested_ok", "verified_usable"):
        if _truthy(meta.get(key)):
            return True
    if status in {"usable", "verified", "valid", "validated", "tested_ok"}:
        return True
    last_status = _as_int(meta.get("last_login_status"))
    if 200 <= last_status < 400:
        return True
    return False


def _credential_reason(row: Mapping[str, Any], usable: bool) -> str:
    if usable:
        return "login_success_or_validated"
    meta = _credential_meta(row)
    token = str(row.get("token") or "")
    expires = _as_float(meta.get("token_expires_at"))
    if token and expires and float(time.time()) >= expires - 2.0:
        return "token_expired"
    last = _as_int(meta.get("last_login_status"))
    if last >= 400:
        return "login_failed"
    if last:
        return "login_status_unknown"
    return "captured_not_validated"


def _credential_record(row: Mapping[str, Any], now: float | None = None) -> dict[str, Any]:
    """凭据的公开记录（无 password/token/cookie/headers 原值）。"""
    cid = _as_int(row.get("id"))
    meta = _credential_meta(row)
    usable = _credential_usable(row, now)
    endpoint = str(row.get("endpoint") or "")
    portal = str(meta.get("portal") or "")
    host = _host_of(endpoint) or _host_of(portal)
    raw_user = str(row.get("username") or meta.get("username") or "")
    raw_label = str(row.get("label") or "")
    secret_values = [str(row.get(k) or "") for k in ("password", "token", "cookie")
                     if str(row.get(k) or "")]

    def _safe_cred_text(value: str, limit: int) -> str:
        text = value
        for secret in secret_values:
            if text and text == secret:
                return "[redacted]"
            if len(secret) >= 4 and secret in text:
                text = text.replace(secret, "[redacted]")
        return _clip(text, limit)

    return {
        "ref": f"credential:#{cid}" if cid else "credential:?",
        "id": cid,
        "label": _safe_cred_text(raw_label, 80),
        "username": _safe_cred_text(raw_user, 120),
        "portal": _clip(portal, 120),
        "host": host,
        "endpoint": _public_target(endpoint, 160),
        "state": "usable" if usable else "observed",
        "usable": usable,
        "has_token": bool(row.get("token")),
        "has_cookie": bool(row.get("cookie")),
        "has_password": bool(row.get("password")),
        "last_login_status": _as_int(meta.get("last_login_status")),
        "reason": _credential_reason(row, usable),
    }


# --------------------------------------------------------------------------- #
# 证据等级 / 信号 / 健康
# --------------------------------------------------------------------------- #
def _outcome_status(outcome: Any) -> str:
    return str(getattr(outcome, "status", "") or "").strip().lower()


def _outcome_public(outcome: Any) -> dict[str, Any]:
    finding_id = getattr(outcome, "finding_id", None)
    flag_id = getattr(outcome, "flag_candidate_id", None)
    refs = [str(r) for r in (getattr(outcome, "evidence_refs", None) or [])]
    return {
        "ref": str(getattr(outcome, "key", "") or ""),
        "finding_id": _as_int(finding_id) if finding_id is not None else None,
        "flag_candidate_id": _as_int(flag_id) if flag_id is not None else None,
        "status": _outcome_status(outcome),
        "severity": str(getattr(outcome, "severity", "") or "").strip().lower(),
        "objective_type": str(getattr(outcome, "objective_type", "") or ""),
        "proof_level": _as_int(getattr(outcome, "proof_level", 0)),
        "has_traffic": any(r.startswith("traffic#") for r in refs),
        "objective": _clip(_redact_generic(getattr(outcome, "objective", "") or ""), 120),
    }


def _max_severity(outcomes: Sequence[Any]) -> str:
    best = ""
    for outcome in outcomes:
        sev = str(getattr(outcome, "severity", "") or "").strip().lower()
        if _SEVERITY_RANK.get(sev, 0) > _SEVERITY_RANK.get(best, 0):
            best = sev
    return best


def _outcome_counts(outcomes: Sequence[Any]) -> dict[str, int]:
    counts = {"impact_proven": 0, "verified": 0, "accepted": 0, "candidate": 0,
              "not_reproduced": 0, "other": 0}
    for outcome in outcomes:
        status = _outcome_status(outcome)
        if status in counts:
            counts[status] += 1
        else:
            counts["other"] += 1
    return counts


def _base_grade(item: Any, outcomes: Sequence[Any]) -> tuple[str, list[str]]:
    """按 Store/账本事实给出证据等级（不由模型自报）。"""
    counts = _outcome_counts(outcomes)
    if counts["impact_proven"]:
        return "impact", ["impact_proven outcome"]
    if counts["verified"] or counts["accepted"]:
        reasons = []
        if counts["verified"]:
            reasons.append(f"verified finding ({counts['verified']})")
        if counts["accepted"]:
            reasons.append(f"accepted flag ({counts['accepted']})")
        return "verified", reasons
    if counts["candidate"]:
        return "partial", [f"candidate finding ({counts['candidate']})"]
    if counts["not_reproduced"]:
        return "weak", [f"not_reproduced finding ({counts['not_reproduced']})"]
    infra = bool(getattr(item, "infra", False)) or str(
        getattr(item, "state", "") or "").strip().lower() == "unhealthy"
    if infra:
        return "none", ["target unhealthy / infra"]
    attempts = _item_attempts(item)
    if attempts > 0 or str(getattr(item, "state", "") or "").strip().lower() in {
            "attempted", "gap"}:
        return "weak", [f"attempted {attempts}x, no verified result"]
    return "none", ["no attempt/evidence"]


def _item_attempts(item: Any) -> int:
    return max(0, _as_int(getattr(item, "attempts", 0))) + max(
        0, _as_int(getattr(item, "tool_attempts", 0)))


def _status_histogram(statuses: Sequence[int]) -> dict[str, int]:
    hist: dict[str, int] = {}
    for status in statuses:
        code = _as_int(status)
        key = str(code) if code else "none"
        hist[key] = hist.get(key, 0) + 1
    return hist


_HEALTHY_WORLD = frozenset({
    "ok", "up", "healthy", "running", "open", "auth_required", "verified",
})
_UNHEALTHY_WORLD = frozenset({
    "down", "unhealthy", "failed", "stale", "closed", "invalid", "error",
})


def _health_for(item: Any, statuses: Sequence[int], grade: str) -> str:
    """目标健康（docs/354 §5.1）：先看显式 infra 证据，再看真实 HTTP 可达性。"""
    if bool(getattr(item, "infra", False)) or str(
            getattr(item, "state", "") or "").strip().lower() == "unhealthy":
        return "unhealthy"
    world = str(getattr(item, "world_status", "") or "").strip().lower()
    if any(200 <= _as_int(s) < 500 for s in statuses):
        return "healthy"
    if world in _HEALTHY_WORLD:
        return "healthy"
    if world in _UNHEALTHY_WORLD:
        return "unhealthy"
    if grade in ("verified", "impact"):
        return "healthy"
    if statuses:
        codes = [_as_int(s) for s in statuses]
        if all(code >= 500 for code in codes):
            if len(codes) >= 2:
                return "unhealthy"
            return "healthy" if grade == "partial" else "unknown"
        if all(code <= 0 for code in codes):
            return "unhealthy" if len(codes) >= 2 else "unknown"
        return "healthy" if grade == "partial" else "unknown"
    attempts = _item_attempts(item)
    if attempts > 0:
        return "unknown"
    return "unknown"


def _signal_payload(
    *, grade: str, outcomes: Sequence[Any], statuses: Sequence[int],
    attempts: int, credential_state: str, usable_count: int,
    observed_count: int, health: str, reasons: Sequence[str],
    discovered: bool,
) -> tuple[dict[str, Any], str, float]:
    """构建 EvidenceSignal 兼容字段 + 扩展字段，返回 (signal, level, score)。"""
    counts = _outcome_counts(outcomes)
    severity = _max_severity(outcomes)
    verified = bool(counts["verified"] or counts["accepted"])
    impact = bool(counts["impact_proven"])
    candidate = bool(counts["candidate"])
    usable = credential_state == "usable"
    # observed = 已看到但未验证可用（与 usable 互斥；usable 单独计）
    observed = credential_state == "observed" or observed_count > 0
    weak_attempted = grade == "weak" and attempts > 0 and not candidate and not observed
    progress_base = {"none": 0.0, "weak": 0.25, "partial": 0.55,
                     "verified": 0.85, "impact": 1.0}[grade]
    progress_delta = min(1.0, progress_base + min(0.1, attempts * 0.02))
    expected_impact = _SEVERITY_IMPACT.get(severity, 0.0)
    novelty = 0.1 if attempts == 0 else 0.03
    evidence: dict[str, Any] = {
        # --- strong ---
        "verified": verified,
        "impact_proven": impact,
        "severity": severity,
        "oracle_stable": False,
        "objective_artifact_read": bool(counts["accepted"]),
        "credential_usable": usable,
        # --- emerging ---
        "medium_finding": bool(candidate and severity == "medium"),
        "objective_candidate": candidate,
        "source_map_complete": False,
        "reproducible_differential": False,
        "state_established": False,
        "artifact_parsed": False,
        "oracle_partial": False,
        "chain_step": False,
        # --- weak ---
        "credential_observed": observed,
        "assets_enumerated": False,
        "static_reads": 1 if weak_attempted else 0,
        "single_anomaly": bool(weak_attempted),
        # --- scoring ---
        "progress_delta": round(progress_delta, 4),
        "expected_impact": round(expected_impact, 4),
        "novelty": novelty,
        "cost": 0.0,
    }
    level = _GRADE_SIGNAL.get(grade, "none")
    score = 0.0
    if _SCHEDULER_AVAILABLE and _scheduler_mod is not None:
        with contextlib.suppress(Exception):
            level = _scheduler_mod.classify_signal(evidence).value
            score = float(_scheduler_mod.signal_score(evidence))
    if not score:
        score = (0.4 * _GRADE_STRENGTH.get(grade, 0.0)
                 + 0.3 * progress_delta
                 + 0.2 * expected_impact
                 + 0.1 * novelty)
    score = round(max(0.0, min(1.0, score)), 4)

    signal: dict[str, Any] = dict(evidence)
    signal.update({
        "level": level,
        "score": score,
        "grade": grade,
        "reasons": list(reasons),
        "outcomes": [_outcome_public(o) for o in outcomes],
        "outcome_counts": counts,
        "finding_ids": sorted({_as_int(getattr(o, "finding_id", 0))
                               for o in outcomes
                               if getattr(o, "finding_id", None) is not None}),
        "statuses": _status_histogram(statuses),
        "attempts": attempts,
        "credential_state": credential_state,
        "observed_credentials": observed_count,
        "usable_credentials": usable_count,
        "health": health,
        "discovered": bool(discovered),
    })
    return signal, level, score


def _grade_with_credentials(
    grade: str, reasons: Sequence[str], credential_state: str,
) -> tuple[str, list[str]]:
    """credential 只做有限的证据升级：usable 最高到 partial，observed 最高到 weak。"""
    out = list(reasons)
    if credential_state == "usable" and _GRADE_RANK.get(grade, 0) < _GRADE_RANK["partial"]:
        return "partial", out + ["usable credential"]
    if credential_state in ("observed", "usable") and grade == "none":
        return "weak", out + ["credential observed (not validated)"]
    return grade, out


def _state_for(grade: str, health: str, second_pass: bool = False) -> str:
    """由证据等级 + 健康推导当前 WorkState（只表达现状，不执行迁移）。"""
    if grade in ("verified", "impact"):
        return grade
    if health == "unhealthy" and grade in ("none", "weak"):
        return "infra_failed"
    if second_pass:
        return "second_pass"
    if grade == "partial":
        return "deep"
    if grade == "weak":
        return "triage"
    return "new"


def _work_item_id(task_id: str, coverage_key: str, asset: str) -> str:
    basis = f"{task_id}|{coverage_key or asset}"
    digest = hashlib.sha1(basis.encode("utf-8", "replace")).hexdigest()[:12]
    return f"wi-{digest}"


def _scope_ref_for(asset: str, asset_type: str, scopes: Sequence[str], task_id: str) -> str:
    """把资产归属到最具体的 task.scope 项；没有 scope 时回退 task:<id>。"""
    raw_scopes = [str(s) for s in scopes if str(s).strip()]
    if not raw_scopes:
        return f"task:{task_id}"
    if asset_type == "scope" and asset in raw_scopes:
        return _public_target(asset, 200) or asset
    try:
        from qsight.core.engagement_ledger import _host_compatible, _target_parts
    except Exception:  # noqa: BLE001
        _host_compatible = None  # type: ignore[assignment]
        _target_parts = None  # type: ignore[assignment]
    if _target_parts is None:
        ahost = _host_of(asset)
        best = ""
        for scope in raw_scopes:
            shost = _host_of(scope)
            if ahost and shost and (_host_matches(ahost, shost)):
                if len(scope) > len(best):
                    best = scope
        if not best:
            for scope in raw_scopes:
                base = str(scope).rstrip("/")
                if base and (str(asset) == base or str(asset).startswith(base + "/")):
                    if len(scope) > len(best):
                        best = scope
        return _public_target(best, 200) if best else f"task:{task_id}"
    aurl, ahost, aport, apath = _target_parts(asset)
    best = ""
    best_len = -1
    for scope in raw_scopes:
        surl, shost, sport, spath = _target_parts(scope)
        matched = False
        if shost and ahost and _host_compatible(shost, ahost):
            if not (sport and aport and sport != aport):
                base = spath.rstrip("/")
                if spath and spath != "/":
                    matched = bool(apath == base or apath.startswith(base + "/"))
                else:
                    matched = True
        if not matched and surl and aurl:
            base = surl.rstrip("/")
            matched = aurl == surl or aurl.startswith(base + "/")
        if matched and len(spath if shost else surl) > best_len:
            best = scope
            best_len = len(spath if shost else surl)
    if not best:
        # 非 URL 资产（repo 路径 / 模块名）按原始前缀匹配 scope
        for scope in raw_scopes:
            base = str(scope).rstrip("/")
            if base and (str(asset) == base or str(asset).startswith(base + "/")):
                if len(scope) > best_len:
                    best = scope
                    best_len = len(scope)
    return _public_target(best, 200) if best else f"task:{task_id}"


# --------------------------------------------------------------------------- #
# WorkItem 构造 / 规范化
# --------------------------------------------------------------------------- #
def _coerce_annotation(annotation: Any, value: Any) -> Any:
    if isinstance(annotation, type) and issubclass(annotation, Enum):
        if isinstance(value, annotation):
            return value
        try:
            return annotation(value)
        except Exception:  # noqa: BLE001
            try:
                return annotation[str(value or "").strip().upper()]
            except Exception:  # noqa: BLE001
                return value
    origin = get_origin(annotation)
    if origin is not None:
        for arg in get_args(annotation):
            if isinstance(arg, type) and issubclass(arg, Enum):
                return _coerce_annotation(arg, value)
    return value


def _construct_work_item(payload: Mapping[str, Any]) -> Any:
    """优先构造 scheduler.WorkItem 的适配器子类；失败回退本地类型。"""
    cls: Any = _AdapterWorkItem
    if not _SCHEDULER_AVAILABLE or cls is _FallbackWorkItem:
        data = {k: v for k, v in payload.items() if k in _FallbackWorkItem.__dataclass_fields__}
        try:
            return _FallbackWorkItem(**data)
        except Exception:  # noqa: BLE001
            return None
    try:
        signature = inspect.signature(cls)
        accepted = {
            name for name, param in signature.parameters.items()
            if param.kind in (param.POSITIONAL_OR_KEYWORD, param.KEYWORD_ONLY)
        }
        hints: dict[str, Any] = {}
        with contextlib.suppress(Exception):
            hints = get_type_hints(cls)
        kwargs: dict[str, Any] = {}
        extras: dict[str, Any] = {}
        for key, value in payload.items():
            if key == "metadata":
                continue
            if key in accepted:
                kwargs[key] = _coerce_annotation(hints.get(key), value)
            else:
                extras[key] = value
        if "metadata" in accepted:
            meta = dict(payload.get("metadata") or {})
            meta.update(extras)
            kwargs["metadata"] = meta
        item = cls(**kwargs)
        for key, value in extras.items():
            with contextlib.suppress(Exception):
                setattr(item, key, value)
        return item
    except Exception:  # noqa: BLE001 - 任何构造失败都回退，不让适配器崩
        data = {k: v for k, v in payload.items() if k in _FallbackWorkItem.__dataclass_fields__}
        try:
            return _FallbackWorkItem(**data)
        except Exception:  # noqa: BLE001
            return None


def _item_to_dict(item: Any) -> dict[str, Any]:
    """把 scheduler.WorkItem / 回退 WorkItem / mapping 归一化成完整 dict。"""
    if isinstance(item, Mapping):
        data = dict(item)
    elif is_dataclass(item) and not isinstance(item, type):
        data = {f.name: getattr(item, f.name, None) for f in fields(item)}
    elif hasattr(item, "to_dict") and callable(getattr(item, "to_dict")):
        try:
            data = dict(item.to_dict())
        except Exception:  # noqa: BLE001
            data = {}
    else:
        data = dict(vars(item)) if hasattr(item, "__dict__") else {}
    data = _plain(data)
    meta = data.get("metadata") if isinstance(data.get("metadata"), Mapping) else {}
    for key, value in meta.items():
        if key not in data or data.get(key) in (None, "", [], {}):
            data[key] = _plain(value)
    signal = data.get("signal") if isinstance(data.get("signal"), Mapping) else {}
    signal = dict(signal)
    for key, default in _ITEM_DEFAULTS.items():
        if key == "signal":
            continue
        if key not in data or data.get(key) is None:
            if key in signal and key not in ("signal",):
                data[key] = _plain(signal[key])
            else:
                data[key] = copy.deepcopy(default)
    grade = str(data.get("evidence_grade") or "none").strip().lower()
    if grade not in _GRADE_RANK:
        grade = "none"
    data["evidence_grade"] = grade
    state = str(data.get("state") or "new").strip().lower()
    if state not in WORK_STATES:
        state = "new"
    data["state"] = state
    level = str(data.get("signal_level") or signal.get("level") or "").strip().lower()
    if level not in _LEVEL_RANK:
        level = _GRADE_SIGNAL.get(grade, "none")
    data["signal_level"] = level
    signal.setdefault("level", level)
    signal.setdefault("grade", grade)
    signal.setdefault("score", 0.0)
    signal.setdefault("reasons", [])
    data["signal"] = signal
    health = str(data.get("health") or "unknown").strip().lower()
    if health not in HEALTH_STATES:
        health = "unknown"
    data["health"] = health
    cred_state = str(data.get("credential_state") or "none").strip().lower()
    if cred_state not in CREDENTIAL_STATES:
        cred_state = "none"
    data["credential_state"] = cred_state
    data["observed_credentials_count"] = max(
        _as_int(data.get("observed_credentials_count")),
        len(data.get("observed_credentials") or []))
    data["usable_credentials_count"] = max(
        _as_int(data.get("usable_credentials_count")),
        len(data.get("usable_credentials") or []))
    data["observed_only_count"] = max(
        _as_int(data.get("observed_only_count")),
        len(data.get("observed_only_credentials") or []))
    data["credential_usable"] = bool(
        data.get("credential_usable")) or data["usable_credentials_count"] > 0
    data["credential_observed"] = bool(
        data.get("credential_observed")) or data["observed_credentials_count"] > 0
    data["has_usable_credential"] = data["credential_usable"]
    data["has_observed_credential"] = data["credential_observed"]
    # 派生别名（便于 planner / 外部读取）
    data.setdefault("grade", grade)
    data["grade"] = grade
    data["target"] = data.get("asset") or ""
    data["target_health"] = health
    if not data.get("title"):
        data["title"] = f"{data.get('asset_type') or 'asset'}:{data.get('target') or ''}"[:200]
    return data


def _sort_key_dict(data: Mapping[str, Any]) -> tuple[Any, ...]:
    grade = str(data.get("evidence_grade") or "none")
    signal = data.get("signal") if isinstance(data.get("signal"), Mapping) else {}
    level = str(data.get("signal_level") or signal.get("level") or "none")
    score = _as_float(signal.get("score"))
    asset = str(data.get("asset") or "")
    return (-_GRADE_RANK.get(grade, 0), -_LEVEL_RANK.get(level, 0), -score,
            -_as_int(data.get("attempts")), asset, str(data.get("id") or ""))


# --------------------------------------------------------------------------- #
# 构建：WorkItem 列表
# --------------------------------------------------------------------------- #
def _synthetic_item(
    *, key: str, task_id: str, asset: str, asset_type: str, source: str,
    evidence_refs: Sequence[str] = (), outcome_ids: Sequence[str] = (),
    finding_ids: Sequence[int] = (), attempts: int = 0,
    state: str = "attempted", reason: str = "",
) -> SimpleNamespace:
    return SimpleNamespace(
        key=key, task_id=task_id, asset=asset, asset_type=asset_type,
        asset_id=None, source=source, attempts=int(attempts), tool_attempts=0,
        last_status=0, outcome_ids=list(outcome_ids), finding_ids=list(finding_ids),
        evidence_refs=list(evidence_refs), reason=reason, infra=False,
        infra_reason="", world_status="", state=state,
    )


def _standalone_item(task_id: str, outcome: Any) -> SimpleNamespace:
    """未被任何 coverage 覆盖的 finding/flag/objective → 独立 WorkItem 来源。"""
    finding_id = getattr(outcome, "finding_id", None)
    flag_id = getattr(outcome, "flag_candidate_id", None)
    refs = [_public_ref(r) for r in (getattr(outcome, "evidence_refs", None) or [])][:24]
    if finding_id is not None:
        fid = _as_int(finding_id)
        key = f"{task_id}|finding:{fid}"
        url = _public_target(_first_url(getattr(outcome, "objective", "")) or
                             getattr(outcome, "asset", ""), 200)
        asset = url or f"finding:#{fid}"
        asset_type = "finding"
    elif flag_id is not None:
        cid = _as_int(flag_id)
        key = f"{task_id}|flag:{cid}"
        asset = f"flag:#{cid}"
        asset_type = "flag"
    else:
        digest = hashlib.sha1(str(getattr(outcome, "key", "") or "").encode(
            "utf-8", "replace")).hexdigest()[:10]
        key = f"{task_id}|outcome:{digest}"
        asset = _public_target(getattr(outcome, "asset", ""), 200) or "objective"
        asset_type = "objective"
    traffic = [_as_int(x) for x in (getattr(outcome, "traffic_refs", None) or []) if _as_int(x)]
    return _synthetic_item(
        key=key, task_id=task_id, asset=asset, asset_type=asset_type,
        source="finding" if finding_id is not None else (
            "flag" if flag_id is not None else "objective"),
        evidence_refs=refs, outcome_ids=[str(getattr(outcome, "key", "") or "")],
        finding_ids=[_as_int(finding_id)] if finding_id is not None else [],
        attempts=min(3, len(traffic)), state="",
    )


async def build_work_items(
    store: Any = None,
    task_id: str | None = None,
    *,
    ledger: Any = None,
    scheduler: Any = None,
    include_bench: bool = False,
    include_credentials: bool = True,
    include_exchanges: bool = True,
    now: float | None = None,
) -> list[Any]:
    """从 Store（或已构建的 EngagementLedger）构建通用评估 WorkItem 列表。

    :param store: Store；也可直接传 EngagementLedger（此时 task_id 可省略）。
    :param task_id: 任务 id；缺省取 ledger.task_ids[0]。
    :param ledger: 已有 EngagementLedger（避免重复读账）；未提供则从 Store 构建。
    :param scheduler: 可选 EngagementScheduler（复用其预算策略）；缺省用默认实例。
    :param include_bench: 默认 False —— TSecBench/arena 任务返回空（通用评估专用）。
    :param include_credentials: 默认 True —— 读取 credentials 并区分 observed/usable。
    :param include_exchanges: 默认 True —— 读取 exchanges 以推算尝试/响应/目标健康。
    :returns: WorkItem 列表（scheduler 可用时为 scheduler.WorkItem），按证据等级/信号排序。
    """
    tid = str(task_id or "")
    if _looks_like_ledger(store) and ledger is None:
        ledger, store = store, None
    if ledger is None:
        if store is None or not tid:
            return []
        ledger = await _load_ledger(store, tid)
        if ledger is None:
            return []
    ledger_tids = [str(x) for x in (getattr(ledger, "task_ids", None) or []) if str(x)]
    if not tid:
        tid = ledger_tids[0] if ledger_tids else ""
    if not tid:
        return []

    task: dict[str, Any] = {}
    if store is not None:
        task = await _safe_task(store, tid)
    if not task:
        ledger_tasks = list(getattr(ledger, "tasks", None) or [])
        for row in ledger_tasks:
            if str(row.get("id") or "") == tid:
                task = dict(row)
                break
        if not task and ledger_tasks:
            task = dict(ledger_tasks[0])
    if _is_bench_task(task) and not include_bench:
        return []

    sched = _scheduler_default(scheduler)
    budget = _scheduler_policy_budget(sched)
    now_ts = float(now if now is not None else time.time())

    coverage = [
        it for it in (getattr(ledger, "coverage", None)
                      or getattr(ledger, "items", None) or [])
        if not str(getattr(it, "task_id", "") or "") or str(getattr(it, "task_id", "")) == tid
    ]
    # 只读补齐落盘 world_state 中未进入 ledger coverage 的 routes/services
    if store is not None:
        raw_coverage = list(coverage)
        world_extras, world_overlay = await _world_extras_and_overlay(
            store, tid, raw_coverage)
        adjusted_coverage: list[Any] = []
        for cov_item in raw_coverage:
            overlay = world_overlay.get(str(getattr(cov_item, "key", "") or ""))
            if overlay:
                # 不改 ledger 的 CoverageItem；在副本上叠加持久化 world 健康标记
                cov_copy = copy.copy(cov_item)
                if overlay.get("infra"):
                    cov_copy.infra = True
                    cov_copy.infra_reason = (
                        str(getattr(cov_copy, "infra_reason", "") or "")
                        or str(overlay.get("infra_reason") or ""))
                if overlay.get("world_status"):
                    cov_copy.world_status = str(overlay["world_status"])
                adjusted_coverage.append(cov_copy)
            else:
                adjusted_coverage.append(cov_item)
        coverage = adjusted_coverage + world_extras
    scopes = _task_scopes(task)
    if not scopes:
        scopes = [str(getattr(it, "asset", "") or "") for it in coverage
                  if str(getattr(it, "source", "") or "") == "scope"
                  and str(getattr(it, "asset", "") or "").strip()]

    exchanges = (await _safe_exchanges(store, tid)
                 if (store is not None and include_exchanges) else [])
    cred_records = ([_credential_record(row, now_ts)
                     for row in await _safe_credentials(store, tid)]
                    if (store is not None and include_credentials) else [])
    # 供 build_engagement_plan 复用（不落库；只是本次读账的公开摘要）。
    # 仅在真正读到 Store credentials 时覆盖，避免仅凭 ledger 重建时清空已有摘要。
    if store is not None and include_credentials:
        with contextlib.suppress(Exception):
            ledger._engagement_adapter_credentials = cred_records

    outcomes: list[Any] = []
    for outcome in (getattr(ledger, "outcomes", None) or []):
        otid = str(getattr(outcome, "task_id", "") or "")
        if not otid or otid == tid:
            outcomes.append(outcome)
    outcome_by_key = {str(getattr(o, "key", "") or ""): o for o in outcomes}

    # ---- 1) exchanges → coverage 项尝试/响应；未覆盖的交换单独成项 ---------- #
    ex_stats: dict[int, dict[str, list[int]]] = {id(it): {"ids": [], "statuses": []}
                                                 for it in coverage}
    exchange_matches: dict[int, list[Any]] = {}
    grouped_unmatched: dict[str, list[dict[str, Any]]] = {}
    for exchange in exchanges:
        eid = _as_int(exchange.get("id"))
        matched = _match_exchange_items(exchange, coverage)
        if matched:
            if eid:
                exchange_matches[eid] = list(matched)
            for item in matched:
                stats = ex_stats[id(item)]
                if eid and eid not in stats["ids"]:
                    stats["ids"].append(eid)
                stats["statuses"].append(_as_int(exchange.get("status")))
            continue
        norm = _exchange_norm(exchange)
        if norm:
            grouped_unmatched.setdefault(norm, []).append(exchange)

    synthetic: dict[str, SimpleNamespace] = {}
    synthetic_statuses: dict[str, list[int]] = {}
    exchange_to_synthetic: dict[int, str] = {}
    for norm, rows in grouped_unmatched.items():
        key = f"{tid}|exchange:{norm}"
        ids = [eid for eid in (_as_int(r.get("id")) for r in rows) if eid]
        statuses = [_as_int(r.get("status")) for r in rows]
        asset = _public_target(
            str(rows[0].get("url") or "") or norm, 240) or norm[:240]
        item = _synthetic_item(
            key=key, task_id=tid, asset=asset, asset_type="endpoint",
            source="exchange", attempts=len(rows),
            evidence_refs=[f"traffic#{eid}" for eid in ids][:16],
            state="attempted", reason="discovered from exchanges",
        )
        item.last_status = statuses[-1] if statuses else 0
        synthetic[key] = item
        synthetic_statuses[key] = statuses
        for eid in ids:
            exchange_to_synthetic[eid] = key
    for eid, key in exchange_to_synthetic.items():
        exchange_matches.setdefault(eid, []).append(synthetic[key])

    # ---- 2) 未被 coverage 映射的 findings / flags → 附加到 discovered 项 ------ #
    for outcome in outcomes:
        coverage_keys = [str(k) for k in (getattr(outcome, "coverage_keys", None) or [])
                         if str(k)]
        if coverage_keys:
            continue
        traffic = [_as_int(x) for x in (getattr(outcome, "traffic_refs", None) or [])
                   if _as_int(x)]
        hit_items: list[Any] = []
        seen_item_ids: set[int] = set()
        for eid in traffic:
            for matched_item in exchange_matches.get(eid, []):
                if id(matched_item) in seen_item_ids:
                    continue
                seen_item_ids.add(id(matched_item))
                hit_items.append(matched_item)
        if hit_items:
            for item in hit_items:
                okey = str(getattr(outcome, "key", "") or "")
                if okey and okey not in item.outcome_ids:
                    item.outcome_ids.append(okey)
                o_fid = getattr(outcome, "finding_id", None)
                if o_fid is not None and _as_int(o_fid) not in item.finding_ids:
                    item.finding_ids.append(_as_int(o_fid))
            continue
        standalone = _standalone_item(tid, outcome)
        if standalone.outcome_ids and standalone.outcome_ids[0]:
            synthetic.setdefault(standalone.key, standalone)

    all_items = list(coverage) + list(synthetic.values())
    for key, item in synthetic.items():
        ex_stats[id(item)] = {
            "ids": [exchange_to_synthetic_eid for exchange_to_synthetic_eid, k
                    in exchange_to_synthetic.items() if k == key],
            "statuses": synthetic_statuses.get(key, []),
        }

    # ---- 3) credential 匹配（host 级；username/portal 只是展示） -------------- #
    item_hosts = {id(it): _host_of(getattr(it, "asset", "")) for it in all_items}
    known_hosts = {h for h in item_hosts.values() if h}
    matched_by_item: dict[int, list[dict[str, Any]]] = {id(it): [] for it in all_items}
    for record in cred_records:
        rec_host = str(record.get("host") or "")
        for item in all_items:
            ihost = item_hosts.get(id(item), "")
            if not ihost:
                continue
            if rec_host:
                ok = _host_matches(rec_host, ihost)
            else:
                ok = len(known_hosts) == 1
            if ok:
                matched_by_item[id(item)].append(record)

    # ---- 4) 逐项评分并构造 WorkItem ----------------------------------------- #
    built: list[Any] = []
    for item in all_items:
        key = str(getattr(item, "key", "") or "")
        raw_asset = str(getattr(item, "asset", "") or "")
        asset = _public_target(raw_asset, 240) or raw_asset[:240]
        asset_type = str(getattr(item, "asset_type", "") or "asset").strip().lower()[:40]
        source = str(getattr(item, "source", "") or "asset").strip().lower()[:40]
        is_synthetic = (id(item) in {id(x) for x in synthetic.values()}
                        or source == "world")

        outs = [outcome_by_key[k] for k in (getattr(item, "outcome_ids", None) or [])
                if k in outcome_by_key]
        stats = ex_stats.get(id(item), {"ids": [], "statuses": []})
        statuses = list(stats["statuses"])
        ex_n = len(stats["ids"])
        attempts = max(_item_attempts(item), ex_n)
        tool_attempts = _as_int(getattr(item, "tool_attempts", 0))
        last_status = _as_int(getattr(item, "last_status", 0))
        if not last_status and statuses:
            last_status = statuses[-1]

        creds = matched_by_item.get(id(item), [])
        # 两个互斥桶：observed（看到但未验证可用）与 usable（验证过可用）
        observed_refs = [str(c["ref"]) for c in creds if not c.get("usable")]
        usable_refs = [str(c["ref"]) for c in creds if c.get("usable")]
        observed_only_refs = list(observed_refs)
        cred_state = ("usable" if usable_refs else
                      ("observed" if observed_refs else "none"))

        grade, reasons = _base_grade(item, outs)
        grade, reasons = _grade_with_credentials(grade, reasons, cred_state)
        health = _health_for(item, statuses, grade)
        if len(outs) and grade in ("verified", "impact") and not getattr(item, "infra", False):
            health = "healthy"
        state = _state_for(grade, health)
        second_pass_eligible = bool(
            state == "triage" and grade == "weak" and attempts > 0)
        if second_pass_eligible:
            reasons = list(reasons) + ["second-pass candidate"]

        signal, level, score = _signal_payload(
            grade=grade, outcomes=outs, statuses=statuses, attempts=attempts,
            credential_state=cred_state, usable_count=len(usable_refs),
            observed_count=len(observed_refs), health=health, reasons=reasons,
            discovered=is_synthetic,
        )

        # 证据引用：coverage/exchange 的 refs + outcome 的 refs（统一脱敏形态）
        refs: list[str] = []
        raw_refs = list(getattr(item, "evidence_refs", None) or [])
        for outcome in outs:
            raw_refs.extend(list(getattr(outcome, "evidence_refs", None) or []))
        for raw in raw_refs:
            safe = _public_ref(raw)
            if safe and safe not in refs:
                refs.append(safe)
            if len(refs) >= 24:
                break

        finding_ids = sorted({_as_int(x) for x in
                              (list(getattr(item, "finding_ids", None) or [])
                               + [_as_int(getattr(o, "finding_id", 0)) for o in outs
                                  if getattr(o, "finding_id", None) is not None])
                              if _as_int(x)})
        outcome_refs = [str(getattr(o, "key", "") or "") for o in outs if getattr(o, "key", "")]
        infra_reason = _clip(_redact_generic(getattr(item, "infra_reason", "") or ""), 200)
        reason_labels = list(reasons)
        if health == "unhealthy" and "target unhealthy / infra" not in reason_labels:
            reason_labels.append("target unhealthy")

        metadata: dict[str, Any] = {
            "task_id": tid,
            "asset_type": asset_type,
            "asset_id": getattr(item, "asset_id", None),
            "title": f"{asset_type}:{asset}"[:200],
            "source": source,
            "coverage_key": key,
            "finding_ids": finding_ids,
            "outcome_refs": outcome_refs,
            "outcomes": [_outcome_public(o) for o in outs],
            "evidence_refs": refs,
            "observed_credentials": observed_refs,
            "usable_credentials": usable_refs,
            "observed_only_credentials": observed_only_refs,
            "credential_state": cred_state,
            "credential_usable": bool(usable_refs),
            "credential_observed": bool(observed_refs),
            "observed_credentials_count": len(observed_refs),
            "usable_credentials_count": len(usable_refs),
            "exchange_attempts": ex_n,
            "tool_attempts": tool_attempts,
            "last_status": last_status,
            "http_statuses": _status_histogram(statuses),
            "infra": bool(getattr(item, "infra", False)),
            "infra_reason": infra_reason,
            "reason": _clip("；".join(str(r) for r in reason_labels), 240),
            "world_status": str(getattr(item, "world_status", "") or "")[:40],
            "discovered": is_synthetic,
            "observations": {
                "exchanges": statuses,
                "methods": [],
            },
        }
        payload: dict[str, Any] = {
            "id": _work_item_id(tid, key, raw_asset),
            "asset": asset,
            "scope_ref": _scope_ref_for(raw_asset, asset_type, scopes, tid),
            "state": state,
            "evidence_grade": grade,
            "signal": signal,
            "budget": dict(budget),
            "attempts": attempts,
            "health": health,
            "signal_level": level,
            "progress": round(min(4.0, attempts * 1.0 + float(signal["progress_delta"])), 3),
            "second_pass_eligible": second_pass_eligible,
            "yield_reason": "",
            "gap_reason": "",
            "terminal_reason": "",
            "metadata": metadata,
            "updated_at": now_ts,
        }
        # 回退类型直接接受扩展字段；scheduler.WorkItem 通过 metadata 承载
        payload.update(metadata)
        work_item = _construct_work_item(payload)
        if work_item is not None:
            built.append(work_item)

    # 稳定排序：证据等级 -> 信号等级 -> 分数 -> 尝试次数 -> asset -> id
    try:
        built.sort(key=lambda it: _sort_key_dict(_item_to_dict(it)))
    except Exception:  # noqa: BLE001
        pass
    with contextlib.suppress(Exception):
        ledger.work_items = built
    return built


# --------------------------------------------------------------------------- #
# 构建：Engagement Plan（覆盖 / 信号 / 健康 / 凭据 / 队列 / second-pass）
# --------------------------------------------------------------------------- #
def _count_values(values: Iterable[str], universe: Sequence[str] = ()) -> dict[str, int]:
    out = {key: 0 for key in universe}
    for value in values:
        out[str(value or "")] = out.get(str(value or ""), 0) + 1
    return out


def _ledger_compact(ledger: Any) -> dict[str, Any] | None:
    if ledger is None:
        return None
    out: dict[str, Any] = {
        "task_ids": [str(x) for x in (getattr(ledger, "task_ids", None) or [])],
        "generated_at": str(getattr(ledger, "generated_at", "") or ""),
    }
    kpis = getattr(ledger, "kpis", None)
    if callable(kpis):
        with contextlib.suppress(Exception):
            out["kpis"] = _plain(kpis())
    summary = getattr(ledger, "counts", None)
    if callable(summary):
        with contextlib.suppress(Exception):
            out["counts"] = _plain(summary())
    gaps: list[dict[str, Any]] = []
    for gap in (getattr(ledger, "gaps", None) or [])[:30]:
        try:
            row = gap.to_dict() if hasattr(gap, "to_dict") else dict(gap)
        except Exception:  # noqa: BLE001
            continue
        gaps.append({
            "category": str(row.get("category") or ""),
            "failure_class": str(row.get("failure_class") or ""),
            "subject": _clip(_redact_generic(row.get("subject") or ""), 120),
            "detail": _clip(_redact_generic(row.get("detail") or ""), 220),
            "refs": [str(r) for r in (row.get("refs") or [])][:8],
        })
    out["gaps"] = gaps
    infra: list[dict[str, Any]] = []
    for issue in (getattr(ledger, "infra", None) or [])[:20]:
        try:
            row = issue.to_dict() if hasattr(issue, "to_dict") else dict(issue)
        except Exception:  # noqa: BLE001
            continue
        infra.append({
            "kind": str(row.get("kind") or ""),
            "target": _clip(_redact_generic(row.get("target") or ""), 160),
            "detail": _clip(_redact_generic(row.get("detail") or ""), 200),
            "failure_class": str(row.get("failure_class") or "infra"),
            "capability": bool(row.get("capability", False)),
        })
    out["infra"] = infra
    with contextlib.suppress(Exception):
        out["reports"] = len(getattr(ledger, "reports", None) or [])
    return out


def _second_pass_fallback(item_dicts: Sequence[Mapping[str, Any]],
                          limit: int = _SECOND_PASS_TOP_N) -> list[str]:
    cands = [
        d for d in item_dicts
        if str(d.get("evidence_grade")) in ("none", "weak")
        and str(d.get("state")) in ("triage", "second_pass")
        and _as_int(d.get("attempts")) > 0
        and str(d.get("health")) != "unhealthy"
    ]
    def _score(d: Mapping[str, Any]) -> float:
        signal = d.get("signal") if isinstance(d.get("signal"), Mapping) else {}
        progress = min(1.0, _as_float(d.get("progress")) / 4.0)
        return (0.4 * _GRADE_STRENGTH.get(str(d.get("evidence_grade")), 0.0)
                + 0.3 * progress
                + 0.2 * _as_float(signal.get("expected_impact"))
                + 0.1 * _as_float(signal.get("novelty")))
    cands.sort(key=lambda d: (-_score(d), str(d.get("asset") or ""), str(d.get("id"))))
    return [str(d.get("id")) for d in cands[:max(1, int(limit))]]


def _scheduler_plan(
    scheduler: Any, items: Sequence[Any], item_dicts: Sequence[Mapping[str, Any]],
    *, top_n: int = _SECOND_PASS_TOP_N,
) -> tuple[dict[str, Any], list[str] | None]:
    """可选 scheduler 集成：预算 / actionable / second-pass；返回 (section, ids)。"""
    sched = _scheduler_default(scheduler)
    section: dict[str, Any] = {
        "available": bool(_SCHEDULER_AVAILABLE or scheduler is not None),
        "impl": type(sched).__name__ if sched is not None else "",
        "import_error": _SCHEDULER_IMPORT_ERROR,
        "second_pass_ids": [],
        "actionable_ids": [],
    }
    if sched is None:
        return section, None
    policy = getattr(sched, "policy", None)
    if policy is not None:
        with contextlib.suppress(Exception):
            section["policy"] = {
                "triage_s": float(getattr(policy, "triage_s", 0) or 0),
                "deep_s": float(getattr(policy, "deep_s", 0) or 0),
                "second_pass_s": float(getattr(policy, "second_pass_s", 0) or 0),
                "hard_stop_s": float(getattr(policy, "hard_stop_s", 0) or 0),
                "second_pass_top_n": int(getattr(policy, "second_pass_top_n", 0) or 0),
            }
    items_map = {str(getattr(it, "id", "") or ""): it for it in items}
    second_pass_ids: list[str] | None = None
    try:
        sp_fn = getattr(sched, "second_pass_candidates", None)
        if callable(sp_fn) and items_map:
            candidates = sp_fn(items_map, limit=top_n)
            second_pass_ids = [str(getattr(c, "id", "") or "") for c in candidates or []
                               if str(getattr(c, "id", "") or "")]
            section["second_pass_ids"] = second_pass_ids
            section["second_pass_scores"] = {
                str(getattr(c, "id", "")): round(_as_float(getattr(c, "score", 0.0)), 4)
                for c in candidates or []}
    except Exception as exc:  # noqa: BLE001
        section["second_pass_error"] = f"{type(exc).__name__}: {exc}"
        second_pass_ids = None
    try:
        prune_fn = getattr(sched, "prune_pending", None)
        if callable(prune_fn) and items_map:
            # scheduler 的 pending 项是 WorkItem/带 id 的对象（纯字符串没有 .id）。
            pending = list(items)
            kept = prune_fn(pending, items_map)
            actionable_ids: list[str] = []
            for kept_item in kept or []:
                if isinstance(kept_item, Mapping):
                    got_id = str(kept_item.get("id") or "")
                else:
                    got_id = str(getattr(kept_item, "id", "") or "")
                if got_id:
                    actionable_ids.append(got_id)
            section["actionable_ids"] = actionable_ids
    except Exception as exc:  # noqa: BLE001
        section["actionable_error"] = f"{type(exc).__name__}: {exc}"
    # 若 scheduler 选择结果为空，但存在 weak 尝试项，仍用 scheduler 兼容口径补选
    if second_pass_ids is None:
        second_pass_ids = _second_pass_fallback(item_dicts, limit=top_n)
    return section, second_pass_ids


async def build_engagement_plan(
    store: Any = None,
    task_id: str | None = None,
    *,
    ledger: Any = None,
    scheduler: Any = None,
    items: Sequence[Any] | None = None,
    include_bench: bool = False,
    include_credentials: bool = True,
    include_exchanges: bool = True,
    top_n: int = _SECOND_PASS_TOP_N,
    now: float | None = None,
) -> dict[str, Any]:
    """构建通用评估计划（纯只读汇总；不修改任务/finding/ledger）。

    返回 dict 包含：``items`` / ``work_items``（规范化后的 WorkItem）、``counts``、
    ``coverage``、``evidence``、``signals``、``health``、``credentials``（observed
    vs usable 分开）、``ledger``（EngagementLedger 摘要）、``scheduler``（可选
    EngagementScheduler 结果）、``queue`` / ``actions`` / ``second_pass`` /
    ``infra_retry`` / ``gaps``。
    """
    tid = str(task_id or "")
    if _looks_like_ledger(store) and ledger is None:
        ledger, store = store, None
    if _looks_like_plan(store) and items is None and ledger is None:
        # 已经是一份 plan：直接补齐/规范化后返回副本（幂等）
        data = copy.deepcopy(dict(store))
        return data

    if items is None:
        if ledger is None and store is not None and tid:
            ledger = await _load_ledger(store, tid)
        if not tid and ledger is not None:
            tids = [str(x) for x in (getattr(ledger, "task_ids", None) or []) if str(x)]
            tid = tids[0] if tids else ""
        items = await build_work_items(
            store, tid or None, ledger=ledger, scheduler=scheduler,
            include_bench=include_bench,
            include_credentials=include_credentials,
            include_exchanges=include_exchanges, now=now,
        )
    else:
        items = list(items)
        if not tid:
            for it in items:
                got = str(getattr(it, "task_id", "") or "")
                if got:
                    tid = got
                    break

    task: dict[str, Any] = {}
    if store is not None and tid:
        task = await _safe_task(store, tid)
    if not task and ledger is not None:
        for row in (getattr(ledger, "tasks", None) or []):
            if str(row.get("id") or "") == tid:
                task = dict(row)
                break
        if not task and getattr(ledger, "tasks", None):
            task = dict(ledger.tasks[0])
    bench_skipped = bool(_is_bench_task(task) and not include_bench)
    if bench_skipped:
        items = []

    raw_items = list(items)
    item_dicts = [_item_to_dict(it) for it in raw_items]
    item_dicts.sort(key=_sort_key_dict)

    # ---- 汇总 --------------------------------------------------------------- #
    by_state = _count_values((str(d.get("state")) for d in item_dicts), WORK_STATES)
    by_grade = _count_values((str(d.get("evidence_grade")) for d in item_dicts),
                             EVIDENCE_GRADES)
    by_level = _count_values((str(d.get("signal_level")) for d in item_dicts),
                             SIGNAL_LEVELS)
    by_health = _count_values((str(d.get("health")) for d in item_dicts), HEALTH_STATES)
    by_cred = _count_values((str(d.get("credential_state")) for d in item_dicts),
                            CREDENTIAL_STATES)
    attempted = sum(
        1 for d in item_dicts
        if _as_int(d.get("attempts")) > 0
        or str(d.get("evidence_grade")) in ("partial", "verified", "impact"))
    total = len(item_dicts)

    resolved_ids = [str(d.get("id")) for d in item_dicts
                    if str(d.get("evidence_grade")) in ("verified", "impact")
                    or str(d.get("state")) in ("verified", "impact")]
    infra_ids = [str(d.get("id")) for d in item_dicts
                 if str(d.get("health")) == "unhealthy"
                 and str(d.get("evidence_grade")) in ("none", "weak")]
    resolved_set = set(resolved_ids)
    infra_set = set(infra_ids)

    sched = _scheduler_default(scheduler)
    scheduler_section, second_pass_ids = _scheduler_plan(
        scheduler, raw_items, item_dicts, top_n=top_n)
    if scheduler_section.get("actionable_ids"):
        actionable_set = set(scheduler_section["actionable_ids"])
    else:
        actionable_set = {str(d.get("id")) for d in item_dicts
                          if str(d.get("id")) not in resolved_set
                          and str(d.get("id")) not in infra_set
                          and str(d.get("state")) not in ("gap", "second_pass")}
    # 队列：可行动项按证据等级/信号排序（scheduler 过滤 terminal/infra）
    queue_dicts = [d for d in item_dicts
                   if str(d.get("id")) in actionable_set
                   and str(d.get("state")) not in ("second_pass",)]
    queue = [str(d.get("id")) for d in queue_dicts]
    triage_queue = [str(d.get("id")) for d in queue_dicts
                    if str(d.get("state")) in ("new", "health_check", "triage")]
    deep_queue = [str(d.get("id")) for d in queue_dicts
                  if str(d.get("state")) == "deep"]
    if second_pass_ids is None:
        second_pass_ids = _second_pass_fallback(item_dicts, limit=top_n)
    second_pass_ids = [i for i in second_pass_ids
                       if i not in resolved_set and i not in infra_set][:max(1, int(top_n))]
    # 队列中不重复放 second-pass（单独列；scheduler 会在预算窗口打开时调）
    second_pass_set = set(second_pass_ids)
    queue = [i for i in queue if i not in second_pass_set]
    triage_queue = [i for i in triage_queue if i not in second_pass_set]
    deep_queue = [i for i in deep_queue if i not in second_pass_set]

    actions: list[dict[str, Any]] = []
    by_id = {str(d.get("id")): d for d in item_dicts}
    for item_id in queue[:40]:
        row = by_id.get(item_id, {})
        signal = row.get("signal") if isinstance(row.get("signal"), Mapping) else {}
        actions.append({
            "item_id": item_id,
            "asset": row.get("asset") or "",
            "asset_type": row.get("asset_type") or "asset",
            "state": row.get("state") or "new",
            "evidence_grade": row.get("evidence_grade") or "none",
            "signal_level": row.get("signal_level") or "none",
            "signal_score": _as_float(signal.get("score")),
            "health": row.get("health") or "unknown",
            "credential_state": row.get("credential_state") or "none",
            "attempts": _as_int(row.get("attempts")),
            "reason": row.get("reason") or "",
        })

    # ---- 凭据摘要（observed vs usable；只公开非秘钥字段） ------------------- #
    cred_records: list[dict[str, Any]] = []
    fetched = False
    if store is not None and tid and include_credentials:
        cred_records = [_credential_record(row, now)
                        for row in await _safe_credentials(store, tid)]
        fetched = True
    if not fetched and ledger is not None:
        cred_records = list(getattr(ledger, "_engagement_adapter_credentials", None) or [])
    if not fetched and not cred_records:
        seen_refs: set[str] = set()
        for d in item_dicts:
            # 无 store/ledger 时只能从 item 上的摘要重建（不含密码/token）
            for field_name in ("observed_credentials", "usable_credentials"):
                for ref in (d.get(field_name) or []):
                    ref = str(ref)
                    if ref in seen_refs:
                        continue
                    seen_refs.add(ref)
                    cred_records.append({
                        "ref": ref, "id": _as_int(ref.split("#")[-1]),
                        "label": "", "username": "", "portal": "", "host": "",
                        "endpoint": "", "usable": field_name == "usable_credentials",
                        "state": "usable" if field_name == "usable_credentials" else "observed",
                        "has_token": False, "has_cookie": False, "has_password": False,
                        "last_login_status": 0, "reason": "",
                    })
    # 两个互斥桶：observed（看到但未验证可用）与 usable（验证过可用）；
    # observed + usable == 全部记录，便于 "observed vs usable" 直接对账。
    observed_only = [r for r in cred_records if not r.get("usable")]
    usable_records = [r for r in cred_records if r.get("usable")]
    observed_records = list(observed_only)
    cred_state = ("usable" if usable_records else
                  ("observed" if observed_records else "none"))
    credentials_summary = {
        "state": cred_state,
        "observed": observed_records,
        "usable": usable_records,
        "observed_only": observed_only,
        "observed_count": len(observed_records),
        "usable_count": len(usable_records),
        "observed_only_count": len(observed_only),
        "total_count": len(cred_records),
        "note": "observed != usable：observed 是已看到但未验证可用的凭据；"
                "usable 才代表登录成功/可访问受保护资源（last_login_status "
                "2xx/3xx 或显式 validated）。两者互斥。",
    }

    # ---- 缺口（ledger 缺口语义 + 未覆盖 WorkItem） -------------------------- #
    ledger_compact = _ledger_compact(ledger)
    gaps: list[dict[str, Any]] = list((ledger_compact or {}).get("gaps") or [])
    for d in item_dicts:
        grade = str(d.get("evidence_grade") or "none")
        if grade in ("none", "weak") and str(d.get("health")) != "unhealthy":
            gaps.append({
                "category": "coverage" if grade == "none" and _as_int(d.get("attempts")) == 0
                else "capability",
                "failure_class": "not_attempted" if grade == "none"
                and _as_int(d.get("attempts")) == 0 else "capability",
                "subject": _clip(_redact_generic(d.get("asset") or ""), 120),
                "detail": f"WorkItem {d.get('id')} state={d.get('state')} "
                          f"grade={grade} attempts={d.get('attempts')}",
                "refs": [f"work-item:{d.get('id')}"],
            })
    gap_counts: dict[str, int] = {}
    for gap in gaps:
        key = str(gap.get("failure_class") or "process")
        gap_counts[key] = gap_counts.get(key, 0) + 1

    plan: dict[str, Any] = {
        "kind": "general_assessment_plan",
        "schema": "qsight.engagement_plan.v1",
        "adapter": "engagement_adapter",
        "task_id": tid,
        "generated_at": _now_iso(),
        "mode": str(task.get("mode") or "general") if task else "general",
        "bench_skipped": bench_skipped,
        "task": {
            "id": tid,
            "title": _clip(_redact_generic(task.get("title") or ""), 160),
            "status": str(task.get("status") or ""),
            "terminal_reason": str(task.get("terminal_reason") or ""),
            "mode": str(task.get("mode") or ""),
            "category": str(task.get("category") or ""),
        },
        "scope": [_public_target(s, 200) for s in _task_scopes(task)],
        "items": item_dicts,
        "work_items": item_dicts,
        "counts": {
            "total": total,
            "by_state": by_state,
            "by_grade": by_grade,
            "by_signal_level": by_level,
            "by_health": by_health,
            "by_credential_state": by_cred,
        },
        "coverage": {
            "total": total,
            "attempted": attempted,
            "not_attempted": total - attempted,
            "coverage_rate": round(attempted / total, 4) if total else 0.0,
            "by_state": by_state,
            "verified": by_grade.get("verified", 0),
            "impact": by_grade.get("impact", 0),
            "partial": by_grade.get("partial", 0),
            "weak": by_grade.get("weak", 0),
            "none": by_grade.get("none", 0),
        },
        "evidence": {
            "by_grade": by_grade,
            "grades": list(EVIDENCE_GRADES),
            "none": by_grade.get("none", 0),
            "weak": by_grade.get("weak", 0),
            "partial": by_grade.get("partial", 0),
            "verified": by_grade.get("verified", 0),
            "impact": by_grade.get("impact", 0),
        },
        "evidence_grades": by_grade,
        "signals": {
            "by_level": by_level,
            "strong": by_level.get("strong", 0),
            "emerging": by_level.get("emerging", 0),
            "weak": by_level.get("weak", 0),
            "none": by_level.get("none", 0),
        },
        "signal_levels": by_level,
        "health": {
            "by_state": by_health,
            "healthy": by_health.get("healthy", 0),
            "unhealthy": by_health.get("unhealthy", 0),
            "unknown": by_health.get("unknown", 0),
            "unhealthy_item_ids": infra_ids,
        },
        "target_health": {
            "by_state": by_health,
            "healthy": by_health.get("healthy", 0),
            "unhealthy": by_health.get("unhealthy", 0),
            "unknown": by_health.get("unknown", 0),
            "unhealthy_item_ids": infra_ids,
        },
        "credentials": credentials_summary,
        "credential_summary": credentials_summary,
        "ledger": ledger_compact,
        "scheduler": scheduler_section,
        "queue": queue,
        "actions": actions,
        "next_actions": actions,
        "triage_queue": triage_queue,
        "deep_queue": deep_queue,
        "second_pass": second_pass_ids,
        "resolved": resolved_ids,
        "infra_retry": infra_ids,
        "gaps": gaps[:40],
        "gap_counts": gap_counts,
        "skipped_reason": "bench_task: general assessment adapter only" if bench_skipped else "",
    }
    with contextlib.suppress(Exception):
        if ledger is not None:
            ledger.engagement_plan = plan
    return plan


# --------------------------------------------------------------------------- #
# 渲染：planner 只读上下文块（紧凑、secret-free）
# --------------------------------------------------------------------------- #
def _safe_evidence_refs(item: Mapping[str, Any], limit: int = 3) -> list[str]:
    out: list[str] = []
    for ref in (item.get("evidence_refs") or []):
        safe = _public_ref(ref)
        if safe and safe not in out:
            out.append(safe)
        if len(out) >= limit:
            break
    return out


def _render_plan(plan: Mapping[str, Any], *, limit: int = 8, max_chars: int = 2800,
                 secrets: Sequence[str] = ()) -> str:
    items = list(plan.get("items") or [])
    if not items:
        return ""
    total = len(items)
    lim = max(1, int(limit or 1))
    shown = items[:lim]
    coverage = plan.get("coverage") if isinstance(plan.get("coverage"), Mapping) else {}
    evidence = plan.get("evidence") if isinstance(plan.get("evidence"), Mapping) else {}
    signals = plan.get("signals") if isinstance(plan.get("signals"), Mapping) else {}
    health = plan.get("health") if isinstance(plan.get("health"), Mapping) else {}
    creds = plan.get("credentials") if isinstance(plan.get("credentials"), Mapping) else {}
    lines: list[str] = [
        "## Engagement WorkItems（通用评估：覆盖 → 证据分级 → 信号深挖 → 二遍；只读）",
        f"- task={plan.get('task_id') or ''} items={total} "
        f"coverage={coverage.get('attempted', 0)}/{total} "
        f"({_as_float(coverage.get('coverage_rate')):.0%}) | "
        f"grade: impact={evidence.get('impact', 0)} verified={evidence.get('verified', 0)} "
        f"partial={evidence.get('partial', 0)} weak={evidence.get('weak', 0)} "
        f"none={evidence.get('none', 0)}",
        f"- signal: strong={signals.get('strong', 0)} emerging={signals.get('emerging', 0)} "
        f"weak={signals.get('weak', 0)} none={signals.get('none', 0)} | "
        f"health: healthy={health.get('healthy', 0)} unhealthy={health.get('unhealthy', 0)} "
        f"unknown={health.get('unknown', 0)} | credentials: observed={creds.get('observed_count', 0)} "
        f"usable={creds.get('usable_count', 0)}（observed != usable）",
    ]
    second_pass = [str(x) for x in (plan.get("second_pass") or [])]
    if second_pass:
        lines.append(f"- second_pass candidates: {', '.join(second_pass[:lim])}")
    infra_retry = [str(x) for x in (plan.get("infra_retry") or [])]
    if infra_retry:
        lines.append(f"- infra_retry（目标不健康，不计能力失败）: {', '.join(infra_retry[:lim])}")
    gap_counts = plan.get("gap_counts") if isinstance(plan.get("gap_counts"), Mapping) else {}
    if gap_counts:
        lines.append("- gaps: " + ", ".join(
            f"{k}={v}" for k, v in sorted(gap_counts.items())))
    lines.append("### WorkItems（按证据等级/信号排序；observed/usable 已分开）")
    for item in shown:
        signal = item.get("signal") if isinstance(item.get("signal"), Mapping) else {}
        bits = [
            f"- {item.get('id') or ''}",
            f"[{item.get('state') or 'new'}/{item.get('evidence_grade') or 'none'}]",
            f"{item.get('asset_type') or 'asset'} {item.get('asset') or ''}",
            f"health={item.get('health') or 'unknown'}",
            f"signal={item.get('signal_level') or signal.get('level') or 'none'}"
            f"({_as_float(signal.get('score')):.2f})",
        ]
        if str(item.get("credential_state") or "none") != "none":
            bits.append(
                f"cred usable={_as_int(item.get('usable_credentials_count'))}"
                f"/observed={_as_int(item.get('observed_credentials_count'))}")
        if _as_int(item.get("attempts")):
            bits.append(f"attempts={_as_int(item.get('attempts'))}")
        refs = _safe_evidence_refs(item, 3)
        if refs:
            bits.append("refs=" + ",".join(refs))
        lines.append(" · ".join(bits))
    if total > len(shown):
        lines.append(f"- … 另有 {total - len(shown)} 个 WorkItem 未展开")
    text = "\n".join(lines)
    if len(text) > max_chars:
        cut = text[:max(0, max_chars - 24)]
        if "\n" in cut:
            cut = cut.rsplit("\n", 1)[0]
        text = cut + "\n…（已截断）"
    return _scrub(text, secrets)


async def render_planner_context(
    store: Any = None,
    task_id: str | None = None,
    *,
    plan: Mapping[str, Any] | None = None,
    ledger: Any = None,
    scheduler: Any = None,
    limit: int = 8,
    max_chars: int = 2800,
    top_n: int = _SECOND_PASS_TOP_N,
) -> str:
    """渲染给 planner 的紧凑只读块（secret-free）；无 WorkItem / 任务缺失返回 ""。

    调用方式：
    * ``await render_planner_context(store, task_id)``：现场构建 plan 后渲染；
    * ``await render_planner_context(plan=plan)`` 或
      ``await render_planner_context(plan)``：直接渲染已有 plan（不读库）；
    * ``store`` 也可以是 EngagementLedger。
    """
    secrets: list[str] = []
    source = store
    if plan is None and isinstance(source, Mapping) and _looks_like_plan(source):
        plan = source
        source = None
    if plan is None:
        if source is None and ledger is None:
            return ""
        plan = await build_engagement_plan(
            source, task_id, ledger=ledger, scheduler=scheduler,
            top_n=top_n,
        )
    if not isinstance(plan, Mapping) or not plan.get("items"):
        return ""
    tid = str(plan.get("task_id") or task_id or "")
    if source is not None and tid:
        secrets = await _collect_secrets(source, tid)
    return _render_plan(plan, limit=limit, max_chars=max_chars, secrets=secrets)


# 兼容别名（沿用其它 planner 上下文模块的命名习惯）。
render_planner_note = render_planner_context
build_plan = build_engagement_plan


__all__ = [
    "EVIDENCE_GRADES", "SIGNAL_LEVELS", "HEALTH_STATES", "CREDENTIAL_STATES",
    "WORK_STATES", "WorkItem", "EvidenceGrade", "SignalLevel", "WorkState",
    "EngagementScheduler",
    "build_work_items", "build_engagement_plan", "build_plan",
    "render_planner_context", "render_planner_note",
]
