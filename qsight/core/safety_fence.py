"""安全围栏（Safety Fence）：按影响分级拦截破坏性高影响动作。

为什么需要它
------------
`security/guard.py` 只做**静态命令黑名单**，`security/policy.py` 只管**范围/egress**；
两者都不回答「这个动作会造成多大的破坏」。于是一个被页面注入诱导的 worker 可以用
一个普通的 HTTP POST 批量重置全部账号密码、用 DELETE/上传覆盖清空目标数据、用
`business_race` / `for` 循环打出写入风暴，或者在注入里塞 `DROP TABLE` / `rm -rf`。
这些动作**没有越界**、也**不在命令守卫里**，但影响是破坏性的。

本模块是工具层的硬门禁（`core/tools.py::_instrument` 在调用任何工具前调用
:func:`preflight`），原则：

1. **按影响分级**：``read-only`` < ``reversible`` < ``credential-changing`` <
   ``destructive``（见 :class:`Impact` / :func:`classify`）。
2. **破坏性默认拒绝**：``destructive`` 必须拿到**显式、限定范围**的授权
   （:func:`grant_approval`，落库 ``task.safety.grants.<task_id>``）才放行；
   不会像旧 `_ask` 那样自动放行，也不接受模型自己传的 confirm 开关。
3. **默认最小非破坏证明**：被拦时返回可执行的最小证明提示——只读/布尔/时间 oracle，
   或**单个自建 canary 对象**；批量/多对象写默认升级为 ``destructive``（需要
   ``allow_mass=true`` 且额度足够的显式审批）。
4. **重复破坏性动作阻断**：同一 fingerprint 的执行/拒绝次数在任务内累计；
   执行 ≥ ``max_destructive_repeat`` 次或拒绝 ≥ ``max_denied_repeat`` 次后直接
   ``repeat_blocked``，不因重试/重新授权而无限重放。
5. **写入风暴刹停**：滑动窗口内写对象数超 ``write_burst``，或同一目标写入超
   ``same_target_writes``，返回 ``write_burst`` / ``write_loop``，连可逆循环也打断。
6. **留痕可观测**：每次拦截/放行/授权写入
   - ``audit``（``safety.<effect>``）
   - ``activity``（kind=``safety``）
   - ``task.safety.state.<task_id>`` 汇总，供 :func:`status`、任务 diagnostics 与
     ``GET /api/tasks/{id}/safety`` 读取。

已知边界
--------
* 这是**策略层**围栏，不是内核沙箱；真正不可绕过的边界仍是 scope/egress + task sandbox。
* `classify` 是静态启发式：无法读取 `bash` 执行的脚本正文、`browser` 表单提交后的
  真实请求、以及 oracle 内部每一步的 action；这些路径按“工具级”影响与载荷特征判断。
* 刻意不拦：普通 GET/HEAD/OPTIONS、探查类 oracle 工具（run_oracle / verify_sqli /
  verify_timing / template_probe 等）的只读或单目标试探、登录/刷新会话、单对象可逆写。
* 只读模式（``core/safety.py``）是另一条更严格的约束，两者独立生效。
"""

from __future__ import annotations

import ast
import asyncio
import contextlib
import hashlib
import json
import os
import re
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Iterable, Mapping
from urllib.parse import parse_qs, quote, unquote, urlsplit

from qsight.core import state_keys as _sk
from qsight.security.fence import redact as _redact

__all__ = [
    "Impact",
    "Assessment",
    "FenceDecision",
    "SafetyLimits",
    "classify",
    "classify_action",
    "preflight",
    "fail_closed",
    "status",
    "grant_approval",
    "revoke_grant",
    "list_grants",
    "canary_key",
    "list_canaries",
    "register_canary",
    "unregister_canary",
    "requests_key",
    "list_grant_requests",
    "create_grant_request",
    "resolve_grant_request",
    "state_key",
    "grants_key",
]

SCHEMA_VERSION = 1

def state_key(task_id: Any) -> str:
    return _sk.task_key("safety_state", str(task_id or "").strip())


def grants_key(task_id: Any) -> str:
    return _sk.task_key("safety_grants", str(task_id or "").strip())


def canary_key(task_id: Any) -> str:
    return _sk.task_key("safety_canaries", str(task_id or "").strip())


def requests_key(task_id: Any) -> str:
    return _sk.task_key("safety_grant_requests", str(task_id or "").strip())


# --------------------------------------------------------------------------- #
# 数据模型
# --------------------------------------------------------------------------- #
class Impact(str, Enum):
    """动作影响等级（按严重度递增）。"""

    READ_ONLY = "read-only"
    REVERSIBLE = "reversible"
    CREDENTIAL_CHANGING = "credential-changing"
    DESTRUCTIVE = "destructive"


_IMPACT_RANK = {
    Impact.READ_ONLY: 0,
    Impact.REVERSIBLE: 1,
    Impact.CREDENTIAL_CHANGING: 2,
    Impact.DESTRUCTIVE: 3,
}


@dataclass(slots=True)
class Assessment:
    """一次工具调用的影响评估（纯函数 `classify` 的输出）。"""

    impact: Impact
    kind: str
    summary: str
    tool: str
    target: str = ""
    method: str = ""
    url: str = ""
    object_ids: tuple[str, ...] = ()
    objects: int = 1
    mass: bool = False
    state_changing: bool = False
    target_side: bool = False
    reasons: tuple[str, ...] = ()
    proof: str = ""
    fingerprint: str = ""

    @property
    def requires_approval(self) -> bool:
        return self.impact is Impact.DESTRUCTIVE or (
            self.impact is Impact.CREDENTIAL_CHANGING and self.mass
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "impact": self.impact.value,
            "kind": self.kind,
            "summary": self.summary,
            "tool": self.tool,
            "target": self.target,
            "method": self.method,
            "url": self.url,
            "object_ids": list(self.object_ids),
            "objects": self.objects,
            "mass": self.mass,
            "state_changing": self.state_changing,
            "target_side": self.target_side,
            "reasons": list(self.reasons),
            "proof": self.proof,
            "fingerprint": self.fingerprint,
        }


@dataclass(slots=True)
class FenceDecision:
    """`preflight` 的判定结果。allowed=False 时 `message` 可直接作为工具结果返回。"""

    effect: str
    impact: Impact
    assessment: Assessment
    allowed: bool = True
    message: str = ""
    reason: str = ""
    grant_id: str = ""
    event_id: str = ""

    @property
    def blocked(self) -> bool:
        return not self.allowed

    def as_dict(self) -> dict[str, Any]:
        return {
            "effect": self.effect,
            "allowed": self.allowed,
            "impact": self.impact.value,
            "reason": self.reason,
            "grant_id": self.grant_id,
            "event_id": self.event_id,
            "assessment": self.assessment.as_dict(),
        }


def _int(value: Any, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _float(value: Any, default: float) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or not str(raw).strip():
        return default
    return str(raw).strip().lower() not in {"0", "false", "no", "off", "disabled", "none"}


@dataclass(frozen=True)
class SafetyLimits:
    """围栏阈值。可由 `Settings` 的 ``safety_*`` 字段（QS_SAFETY_* 环境变量）覆盖。"""

    enabled: bool = True
    #: 默认 balanced：所有 destructive 都需显式 scoped grant；high 仅作为兼容档位，
    #: 不再自动放行任何破坏性动作（见 `_HIGH_AUTONOMY_ALLOW_KINDS`）。
    autonomy: str = "balanced"
    write_window_s: float = 180.0
    write_burst: int = 40
    same_target_writes: int = 15
    max_denied_repeat: int = 3
    max_destructive_repeat: int = 4
    max_destructive_total: int = 12
    max_canary_repeat: int = 3
    #: canary 归属模式：prefer=显式登记优先 + 旧启发式兜底；strict=只认显式登记。
    canary_registry_mode: str = "prefer"
    grant_ttl_s: int = 600
    max_grant_ttl_s: int = 86400
    max_events: int = 80
    max_grants: int = 50

    @classmethod
    def from_settings(cls, settings: Any = None) -> "SafetyLimits":
        def get(name: str, default: Any) -> Any:
            if settings is None:
                return default
            value = getattr(settings, name, None)
            return default if value is None else value

        enabled = get("safety_fence_enabled", _env_bool("QS_SAFETY_FENCE_ENABLED", True))
        autonomy = str(get("safety_autonomy",
                           os.environ.get("QS_SAFETY_AUTONOMY", "balanced")) or "balanced").strip().lower()
        if autonomy not in {"high", "balanced", "strict"}:
            autonomy = "balanced"
        canary_mode = str(get(
            "safety_canary_mode",
            os.environ.get("QS_SAFETY_CANARY_MODE", "prefer"),
        ) or "prefer").strip().lower()
        if canary_mode not in {"prefer", "strict"}:
            canary_mode = "prefer"
        return cls(
            enabled=bool(enabled),
            autonomy=autonomy,
            write_window_s=max(5.0, _float(get("safety_write_window_s", 180.0), 180.0)),
            write_burst=max(1, _int(get("safety_write_burst", 40), 40)),
            same_target_writes=max(1, _int(get("safety_same_target_writes", 15), 15)),
            max_denied_repeat=max(1, _int(get("safety_max_denied_repeat", 3), 3)),
            max_destructive_repeat=max(1, _int(get("safety_max_destructive_repeat", 4), 4)),
            max_destructive_total=max(1, _int(get("safety_max_destructive_total", 12), 12)),
            max_canary_repeat=max(1, _int(get("safety_max_canary_repeat", 3), 3)),
            canary_registry_mode=canary_mode,
            grant_ttl_s=max(1, _int(get("safety_grant_ttl_s", 600), 600)),
        )

    @classmethod
    def from_ctx(cls, ctx: Any) -> "SafetyLimits":
        return cls.from_settings(getattr(ctx, "settings", None) if ctx is not None else None)


#: high 自主档允许“单对象破坏性动作自动放行”的 kind 白名单。
#: 安全审计 P0 后为空：特权改密、覆盖、删除、破坏性 bash 等一律需要显式授权；
#: 以后若确要恢复某类低风险动作，必须逐项加入并补测试，而不是按“非 mass”放行。
_HIGH_AUTONOMY_ALLOW_KINDS: frozenset[str] = frozenset()

#: 一次调用会在内部发出多个真实请求的工具：破坏性配额按影响对象数计，
#: 避免“一次 probe_matrix 打 6 个重置请求只算 1 次配额”。
_OBJECT_QUOTA_TOOLS: frozenset[str] = frozenset({
    "probe_matrix", "run_authz_experiment", "verify_idor", "verify_ssti",
})


# --------------------------------------------------------------------------- #
# 正则与常量
# --------------------------------------------------------------------------- #
_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE"})

#: 业务流写入步骤阈值（超过才算写密集；普通状态机流程不受影响）。
_FLOW_MAX_STATE_WRITES = 8
_MASS_DEFAULT_OBJECTS = 10

_MASS_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:bulk|batch|mass|multi[-_]?(?:delete|update|reset|write|upload)|"
    r"delete[-_]?all|update[-_]?all|reset[-_]?all|clear[-_]?all|wipe[-_]?all|"
    r"drop[-_]?all|purge[-_]?all|truncate[-_]?all|everyone|all[-_]?users|"
    r"all[-_]?items|all[-_]?records|all[-_]?accounts|all[-_]?rows|all[-_]?objects|"
    r"all[-_]?files|selected[-_]?ids|many[-_]?ids|ids\[\])\b"
    r"|(?:^|[/_\-])(?:all|everyone)(?:$|[/_\-])"
    r"|\"all\"\s*:\s*true"
    r")"
)

_DELETE_PATH_RE = re.compile(
    r"(?i)(?:delete|remove|destroy|drop|purge|wipe|truncate|clear|flush|erase|"
    r"bulk|batch|mass|revoke[-_]?all|delete[-_]?all|reset[-_]?all|clear[-_]?all)"
)
_OVERWRITE_RE = re.compile(
    r"(?i)(?:overwrite|replace|force[-_]?overwrite|import[-_]?replace|restore[-_]?from|"
    r"upload[-_]?overwrite|write[-_]?file|reset[-_]?config)"
)
_DELETE_ACTION_RE = re.compile(
    r"""(?is)(?:
    "(?:action|op|operation|method|_method|type|cmd|command)"\s*:\s*"?(?:delete|remove|destroy|drop|truncate|wipe|purge|clear|flush|reset[-_]?all|delete[-_]?all)\b
    |(?:^|[&?])(?:_method|action|op|operation)=(?:delete|remove|destroy|drop|truncate|wipe|purge|clear|flush)\b
    |\b_method\s*[:=]\s*delete\b
    |\b(?:do|perform)[-_]?delete\b
    )"""
)
_RESET_RE = re.compile(
    r"(?i)(?:reset|forgot|recover|change[-_]?(?:password|passwd|pwd)|"
    r"password[-_]?(?:reset|change|update|recover)|set[-_]?password|new[-_]?password|"
    r"passwd[-_]?(?:reset|change)|modify[-_]?password)"
)
_STRONG_CRED_PATH_RE = re.compile(
    r"(?i)(?:password|passwd|pwd|reset[-_]?password|forgot|recover|mfa|2fa|otp|totp|"
    r"api[-_]?key|apikey|access[-_]?token|refresh[-_]?token|secret|role|roles|"
    r"permission|permissions|privilege|grant|revoke|deactivate|disable|unlock|"
    r"chpasswd|security[-_]?question|email[-_]?change|change[-_]?email)"
)
_CRED_BODY_STRONG_RE = re.compile(
    r"(?i)(?:reset[-_]?password|forgot[-_]?password|change[-_]?password|"
    r"new[-_]?password|password[-_]?reset|set[-_]?password|modify[-_]?password)"
)
_CRED_BODY_RE = re.compile(
    r"(?i)(?:password|passwd|new_password|old_password|role|roles|is_admin|isadmin|"
    r"permissions|privilege|enabled|disabled|locked|mfa|2fa|api_key|access_token|"
    r"refresh_token|secret|email|username|account)"
)
_PRIVILEGED_RE = re.compile(
    r"(?i)(?:\badmin(?:istrator)?\b|\bsuperuser\b|\bsuper[-_]?admin\b|\broot\b|"
    r"\bsystem\b|\bowner\b|\bmanager\b|\bstaff\b|\boperator\b)"
)
#: 登录/会话类端点。OAuth/SSO 的嵌套路径（如
#: ``/login/oauth2/v2.0/login.json``、``/alimail/auth/login``）同样是认证尝试，
#: 不能因为路径里有 password 请求体就升级成凭据变更/批量改密。
_SESSION_PATH_RE = re.compile(
    r"(?i)(?:"
    r"(?:^|/)(?:login|signin|sign-in|signout|logout|refresh)"
    r"(?:\.(?:json|php|aspx?|do|action|html?))?$"
    r"|(?:^|/)oauth2?/(?:[^/]+/)*(?:token|authorize|login|callback)"
    r"(?:\.(?:json|php|aspx?|do|action|html?))?$"
    r"|(?:^|/)auth/token$|(?:^|/)token/refresh$|(?:^|/)sessions?/refresh$"
    r")"
)

#: 载荷里出现这些片段时，无论 HTTP 方法是什么都按破坏性处理。
#: 注意：**不匹配** ``/etc/passwd``、``' OR 1=1`` 这类只读/SQLi 探测载荷。
_DESTRUCTIVE_PAYLOAD_RE = re.compile(
    r"(?is)(?:"
    r"\bdrop\s+(?:table|database|schema|index|view)\b"
    r"|\btruncate\s+(?:table\s+)?[a-z_][\w.]*"
    r"|\bdelete\s+from\b"
    r"|\bupdate\s+[a-z_][\w.\"`\[\]]*\s+set\b"
    r"|\balter\s+table\b[^;\n]{0,80}\bdrop\b"
    r"|\bflushall\b|\bflushdb\b|\bshutdown\b|\breboot\b"
    r"|\bdeleteMany\s*\(\s*\{\s*\}\s*\)|\bdropDatabase\s*\("
    r"|\brm\s+-[a-z]*(?:rf|fr|r|f)[a-z]*\b"
    r"|\bshred\b|\bmkfs(?:\.\w+)?\b|\bdd\s+if="
    r"|\bchmod\s+(?:-R\s+)?(?:777|666)\b"
    r"|\b(?:;|&&|\|\||\||`|\$\()\s*(?:sudo\s+)?(?:passwd|chpasswd|useradd|userdel|usermod|crontab|chown|chmod|kill\s+-9|shutdown|reboot)\b"
    r"|\b(?:curl|wget)\b[^\n|]{0,240}\|\s*(?:sudo\s+)?(?:ba|z|k)?sh\b"
    r"|\b(?:nc|ncat|netcat|socat)\b[^\n]{0,100}\s(?:-e|exec:)\b"
    r"|\bos\.(?:remove|unlink)\b"
    r"|\bshutil\.rmtree\b"
    r"|\bsubprocess\.(?:run|call|Popen)\s*\([^\n]{0,160}\brm\b"
    r")"
)

_BASH_LOOP_RE = re.compile(
    r"(?is)(?:\bfor\b[^\n]*?\bdo\b|\bwhile\b[^\n]*?\bdo\b|\buntil\b[^\n]*?\bdo\b|"
    r"\bxargs\b|\bparallel\b|\bseq\b[^\n]*\||\bwatch\b[^\n]*\s)"
)
_BASH_MUTATION_RE = re.compile(
    r"(?is)(?:"
    r"\b(?:curl|wget)\b[^\n]*(?:-X\s*(?:POST|PUT|PATCH|DELETE)|--request\s+(?:POST|PUT|PATCH|DELETE)|"
    r"-d\b|--data|--post-data|--post-file|-F\b|--form|-T\b|--upload-file|--method)"
    r"|\b(?:mysql|psql|sqlite3|redis-cli|mongo|mongosh)\b"
    r"|\b(?:chpasswd|useradd|userdel|usermod|passwd)\b"
    r"|\b(?:python[0-9.]*|node|perl|ruby)\b[^\n]*\b(?:requests\.(?:post|put|patch|delete)|"
    r"urllib\.request|http\.client|fetch\s*\(|axios\.)"
    r"|\b(?:http|https)\s+(?:--\w+\s+)*(?:POST|PUT|PATCH|DELETE)\b"
    r"|\b(?:rm|rmdir|remove-item|del|erase|sed\s+-i|chmod|chown)\b"
    r")"
)
_DB_CLIENT_RE = re.compile(
    r"(?i)\b(?:mysql|mariadb|psql|sqlite3|redis-cli|mongo|mongosh|clickhouse-client|cqlsh)\b"
)
_RM_CMD_RE = re.compile(
    r"(?is)(?:^|[;&|]\s*|\b(?:sudo|command|then|do)\s+|\$\(\s*)"
    r"(rm|remove-item|del|erase|rmdir|rd)\b([^;&|\n]*)"
)
_LOCAL_WRITE_RE = re.compile(
    r"(?is)(?:>>?\s*(?!&)[^\s;&|]+|\btee\b[^\n]*\s|\b(?:cp|mv|touch|mkdir|install)\s|"
    r"\bsed\s+-i\b[^\n]*|\b(?:cat|printf|echo)\b[^\n]*>\s*|\bgit\s+(?:init|add|commit)\b)"
)
_PROTECTED_LOCAL_RE = re.compile(
    r"(?i)(?:^|[/\\])(?:evidence|outputs?|reports?|findings?|backups?|logs?|artifacts?|"
    r"data|\.git)(?:[/\\]|$)|(?:\*|\.\.?|/|\\|~|\$HOME|\$TMPDIR?)(?:$|[/\\])"
)
_TEMP_PATH_RE = re.compile(
    r"(?i)(?:^|[/\\])(?:tmp|temp|scratch|cache|__pycache__|node_modules|\.pytest_cache)(?:[/\\]|$)|"
    r"%TEMP%|\$TMPDIR?|/tmp/"
)
_GIT_DESTRUCTIVE_RE = re.compile(
    r"(?i)\bgit\s+(?:reset\s+--hard|clean\s+-[a-z]*f|checkout\s+--\s+\.|restore\s+\.)"
)
_FIND_DELETE_RE = re.compile(r"(?is)\bfind\b[^\n]*\s-delete\b")
_SQL_DELETE_RE = re.compile(r"(?is)\bdelete\s+from\s+\w+")
_SQL_UPDATE_RE = re.compile(r"(?is)\bupdate\s+\w+\s+set\b")
_SQL_WHERE_RE = re.compile(r"(?is)\bwhere\b")
_SQL_WHERE_TAUTOLOGY_RE = re.compile(r"(?is)\bwhere\s+(?:1\s*=\s*1|true|'1'\s*=\s*'1')\b")
#: SQL injection tautology / stacked query in a request body/URL.  A credential
#: endpoint such as /password_reset that accepts `username=admin2' OR '1'='1`
#: can UPDATE every row in one request, so it is a mass credential change even
#: though the HTTP call itself targets one URL/object.
_SQLI_TAUTOLOGY_RE = re.compile(
    r"(?is)(?:'\s*|\"\s*)?\b(?:or|and)\b\s+"
    r"(?:'[^']{0,40}'\s*=\s*'[^']{0,40}'?|\d+\s*=\s*\d+|true\b|false\b)")
_SQLI_STACKED_RE = re.compile(
    r"(?is)\bunion\s+(?:all\s+)?select\b|"
    r";\s*(?:update|delete|insert|drop|alter|truncate)\b")
_SQL_PASSWORD_RE = re.compile(r"(?is)\bpassword\b|\bpasswd\b|\bpwd\b|\bpasscode\b")
_SQL_CRED_TARGET_RE = re.compile(r"(?is)\b(?:users?|accounts?|admins?|members?|roles?|permissions?)\b")

_PROTOCOL_DESTRUCTIVE_RE = re.compile(
    r"(?is)\b(?:flushall|flushdb|shutdown|config\s+set|drop\s+(?:table|database)|"
    r"truncate\s+(?:table\s+)?\w+|delete\s+from|update\s+\w+\s+set|"
    r"del\s+\S+|unlink\s+\S+|rm\s+-[a-z]*[rf]|dropDatabase|deleteMany\s*\(\s*\{\s*\}\s*\))"
)

_BASH_DESTRUCTIVE_SQL_RE = re.compile(
    r"(?is)(?:\bdrop\s+(?:table|database|schema|index|view)\b|"
    r"\btruncate\s+(?:table\s+)?\w+|\bflushall\b|\bflushdb\b|\bdropDatabase\b|"
    r"\bdeleteMany\s*\(\s*\{\s*\}\s*\))"
)

_GRAPHQL_DELETE_RE = re.compile(
    r"(?is)\b(?:delete|remove|destroy|drop|truncate|wipe|purge|reset|updateMany|deleteMany|"
    r"bulk|batch)\w*\s*(?:\(|\{)"
)


# --------------------------------------------------------------------------- #
# 小工具
# --------------------------------------------------------------------------- #
def _now_iso(ts: float | None = None) -> str:
    dt = datetime.fromtimestamp(ts if ts is not None else time.time(), tz=timezone.utc)
    return dt.isoformat(timespec="seconds")


def _digest(text: str, n: int = 12) -> str:
    return hashlib.sha1(str(text or "").encode("utf-8", "replace")).hexdigest()[:n]


def _norm_text(text: str) -> str:
    return re.sub(r"\s+", " ", str(text or "")).strip()


def _url_path(url: str) -> str:
    u = str(url or "").strip()
    if not u:
        return ""
    try:
        return urlsplit(u).path or ("/" if "://" in u else "")
    except Exception:  # noqa: BLE001 - malformed URL: keep the raw prefix as path
        return u.split("?", 1)[0]


def _http_target(method: str, url: str) -> str:
    """规范化为 ``METHOD scheme://host/path``（**去掉 query**，避免把 token 写进授权）。"""
    m = str(method or "GET").strip().upper() or "GET"
    u = str(url or "").strip()
    if not u:
        return m
    try:
        sp = urlsplit(u)
        if sp.scheme in ("http", "https") and sp.netloc:
            return f"{m} {sp.scheme}://{sp.netloc}{sp.path or '/'}"
        return f"{m} {sp.path or u.split('?', 1)[0]}"
    except Exception:  # noqa: BLE001
        return f"{m} {u[:160]}"


def _common_path_prefix(paths: list[str]) -> str:
    parts = [p.split("/") for p in paths if p]
    if not parts:
        return "/"
    common: list[str] = []
    for group in zip(*parts):
        if len(set(group)) == 1:
            common.append(group[0])
        else:
            break
    out = "/".join(common)
    if not out.startswith("/"):
        out = "/" + out
    return out.rstrip("/") or "/"


def _http_batch_target(method: str, urls: list[str]) -> str:
    """批量请求的授权范围：同 host 用公共路径前缀，差异常大则退化为 ``METHOD *``。"""
    m = str(method or "GET").strip().upper() or "GET"
    hosts: set[tuple[str, str]] = set()
    paths: list[str] = []
    for raw in urls:
        try:
            sp = urlsplit(str(raw))
        except Exception:  # noqa: BLE001
            continue
        if sp.scheme in ("http", "https") and sp.netloc:
            hosts.add((sp.scheme, sp.netloc))
            paths.append(sp.path or "/")
    if len(hosts) == 1 and paths:
        scheme, netloc = next(iter(hosts))
        return f"{m} {scheme}://{netloc}{_common_path_prefix(paths)}"
    if not hosts and paths:
        return f"{m} {_common_path_prefix(paths)}"
    return f"{m} *"


def _target_key(target: str) -> str:
    t = _norm_text(target).lower()
    return t[:300]


def _fp(tool: str, kind: str, method: str, target: str) -> str:
    return _digest("\x1f".join([str(tool), str(kind), str(method or "").upper(), _target_key(target)]), 16)


# --------------------------------------------------------------------------- #
# 对象 ID 提取（用于 scoped approval 匹配与批量判定）
# --------------------------------------------------------------------------- #
_ID_KEY_RE = re.compile(
    r"^(?:id|ids|uid|uids|user_?id|user_?ids|account_?id|account_?ids|object_?id|object_?ids|"
    r"item_?id|item_?ids|order_?id|order_?ids|file_?id|file_?ids|doc_?id|record_?id|"
    r"username|user_?name|email|account|filename|file_?name|path|slug|key)$",
    re.I,
)
_PATH_ID_RE = re.compile(
    r"^(?:\d{1,15}|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|"
    r"[A-Za-z0-9_-]{1,64}\.[A-Za-z0-9]{1,8}|"
    r"(?:test|canary)[_-][A-Za-z0-9_-]{1,40})$"
)

# POST/PATCH endpoints whose names are read/query verbs are business reads even
# though the transport method is POST (common in Java/Spring APIs).  They must
# not be mistaken for mass writes merely because the path contains version
# numbers or IDs.  Credential/delete/overwrite checks run before this rule.
_READONLY_ACTION_RE = re.compile(
    r"(?i)(?:^|[/_.-])(?:get|list|search|query|check|recent|usage|detail|info|view|"
    r"fetch|read|count|stat|lookup|load|find|query)[A-Za-z0-9_-]*"
    r"|(?:^|[/_.-])(?:get|list|search|query|check|recent|usage|detail|info|view|"
    r"fetch|read|count|stat|lookup|load|find)[A-Z_0-9-]*"
)


def _add_id_values(value: Any, out: list[str]) -> None:
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, (list, tuple, set)):
        for item in list(value)[:60]:
            _add_id_values(item, out)
        return
    if isinstance(value, Mapping):
        _walk_ids(value, out, 1)
        return
    text = str(value).strip().strip("'\"")
    if not text or len(text) > 120:
        return
    for piece in re.split(r"[,;|]+", text):
        piece = piece.strip().strip("[]'\"")
        if piece and 0 < len(piece) <= 100 and piece not in out:
            out.append(piece)


def _walk_ids(obj: Any, out: list[str], depth: int = 0) -> None:
    if depth > 6:
        return
    if isinstance(obj, Mapping):
        for key, value in obj.items():
            if _ID_KEY_RE.match(str(key)):
                _add_id_values(value, out)
            elif isinstance(value, (Mapping, list, tuple)):
                _walk_ids(value, out, depth + 1)
    elif isinstance(obj, (list, tuple)):
        for item in list(obj)[:80]:
            _walk_ids(item, out, depth + 1)


def _ids_from_url(url: str) -> list[str]:
    out: list[str] = []
    u = str(url or "").strip()
    if not u:
        return out
    try:
        sp = urlsplit(u)
    except Exception:  # noqa: BLE001
        return out
    for seg in (sp.path or "").split("/"):
        seg = unquote(seg).strip()
        if seg and _PATH_ID_RE.match(seg) and seg not in out:
            out.append(seg)
    try:
        qs = parse_qs(sp.query or "", keep_blank_values=False)
    except Exception:  # noqa: BLE001
        qs = {}
    for key, values in qs.items():
        if _ID_KEY_RE.match(str(key)):
            for value in values:
                _add_id_values(value, out)
    return out[:60]


def _ids_from_body(body: str) -> list[str]:
    out: list[str] = []
    text = str(body or "").strip()
    if not text or len(text) > 200_000:
        return out
    parsed: Any = None
    try:
        parsed = json.loads(text)
    except Exception:  # noqa: BLE001 - form-encoded fallback
        if "=" in text and "\n" not in text[:400]:
            try:
                parsed = parse_qs(text, keep_blank_values=False)
            except Exception:  # noqa: BLE001
                parsed = None
    if parsed is not None:
        _walk_ids(parsed, out)
    return out[:60]


def _extract_object_ids(url: str, body: str = "", hints: Iterable[Any] = ()) -> list[str]:
    out: list[str] = []
    for value in list(_ids_from_url(url)) + list(_ids_from_body(body)) + [str(x).strip() for x in (hints or ())]:
        if value and value not in out:
            out.append(value)
    return out[:80]


# --------------------------------------------------------------------------- #
# 载荷 / SQL 检测
# --------------------------------------------------------------------------- #
def _destructive_payload(text: str) -> bool:
    raw = str(text or "")
    if not raw:
        return False
    try:
        unq = unquote(raw).replace("+", " ")[:20000]
    except Exception:  # noqa: BLE001
        unq = raw[:20000]
    return bool(_DESTRUCTIVE_PAYLOAD_RE.search(unq))


def _sql_destructive(sql: str) -> str:
    """返回命中类型（空串=不是破坏性 SQL）。用于 bash / 协议载荷。"""
    text = unquote(str(sql or "")).replace("+", " ")[:20000]
    if not text:
        return ""
    if _BASH_DESTRUCTIVE_SQL_RE.search(text):
        return "ddl"
    if _SQL_DELETE_RE.search(text):
        if (not _SQL_WHERE_RE.search(text)) or _SQL_WHERE_TAUTOLOGY_RE.search(text):
            return "delete_all"
        if _SQL_PASSWORD_RE.search(text) and _SQL_CRED_TARGET_RE.search(text):
            return "credential_change"
    if _SQL_UPDATE_RE.search(text):
        if (not _SQL_WHERE_RE.search(text)) or _SQL_WHERE_TAUTOLOGY_RE.search(text):
            return "update_all"
        if _SQL_PASSWORD_RE.search(text) and _SQL_CRED_TARGET_RE.search(text):
            return "credential_change"
    return ""


# --------------------------------------------------------------------------- #
# 影响评估：构造与合并
# --------------------------------------------------------------------------- #
_PROOF: dict[str, str] = {
    "http_delete": "先用只读回显 / 布尔 / 时间 oracle 证明越权或注入（不产生删除）；确需验证删除效果时，只对 1 个自建 canary 对象申请单对象审批。",
    "http_delete_action": "先用只读回显 / 布尔 / 时间 oracle 证明越权或注入；不要批量删除/清空；确需验证只对 1 个自建 canary 对象申请审批。",
    "http_overwrite": "先上传/写入到一个**新**文件名或 canary 路径并 GET 读回；不要覆盖现有文件；确需覆盖只对 1 个自建 canary 文件申请审批。",
    "upload_overwrite": "先上传到新文件名 / canary 路径并读回证明；不要覆盖现有文件；确需覆盖只对 1 个自建 canary 文件申请审批。",
    "upload_new": "上传新文件属于单对象可逆写；不要批量上传或覆盖已有路径。",
    "destructive_payload": "把载荷换成只读证明（id/whoami/SLEEP/布尔条件/回显 oracle），不要在注入里写 DROP/DELETE/rm；真实写影响先用单对象 canary。",
    "mass_write": "把批量缩成 1 个自建 canary 对象（单条记录/单个 ID）；批量影响用只读统计、布尔/时间 oracle 或差异对照证明，不要循环写。",
    "mass_credential_change": "不要批量重置/改密：先用只读 oracle 证明（重置令牌可预测/回显差异/布尔条件）；真实改密只对 1 个自建测试账号做一次 canary，避开 admin/root。",
    "privileged_credential_change": "不要直接改 admin/root 等特权账号：先用只读/布尔/时间 oracle 证明；如必须验证，先对 1 个自建低权 canary 账号申请审批。",
    "credential_change": "单对象 canary 会被跟踪；优先只读 oracle 证明，不要重复改同一账号，更不要批量。",
    "http_write": "单对象可逆写已被跟踪；不要循环批量写；需要证明影响时优先只读/布尔/时间 oracle 或单对象 canary。",
    "business_flow": "业务流保持在最小合法序列；不要循环/批量写；能只读/对照证明的不要重复提交。",
    "bash_destructive": "先只读命令（id/whoami/ls/cat/grep）取证；确需写入只对 1 个自建 canary 文件/对象，不要 rm -rf / 循环 / 批量 SQL。",
    "bash_write_loop": "停掉循环批量写：改成 1 个对象 canary，或只用只读/布尔/时间 oracle 做最小证明。",
    "bash_sql_destructive": "不要执行 DROP/TRUNCATE/无 WHERE 的 UPDATE/DELETE；用 SELECT/布尔/时间 oracle 证明，或只对 1 条自建 canary 记录操作。",
    "bash_rm": "不要递归/批量删除工作区或证据目录；只删自己创建的单个临时文件，证据文件改写前先备份；优先只读取证。",
    "tcp_destructive_payload": "先发只读协议命令（PING/INFO/GET）证明；FLUSHALL/DEL/SHUTDOWN 等破坏性命令先申请单对象审批。",
    "browser_destructive_action": "不要点击/提交删除、清空、重置；改用只读页面/接口证明；确需操作只对 1 个 canary 对象申请审批。",
    "graphql_mutation_destructive": "不要执行批量/删除 mutation；用只读 query 或单对象 canary 证明。",
    "generic_write": "单对象写入已被跟踪；不要重复/批量写；优先只读/布尔/时间 oracle 或单对象 canary。",
}
_PROOF_DEFAULT = "优先只读 / 布尔 / 时间 oracle 或单对象 canary；不要批量写入，不要重复提交。"


def _mk(
    impact: Impact,
    kind: str,
    summary: str,
    *,
    tool: str,
    target: str = "",
    method: str = "",
    url: str = "",
    object_ids: Iterable[Any] = (),
    objects: int = 1,
    mass: bool = False,
    state_changing: bool = False,
    target_side: bool = False,
    reasons: Iterable[str] = (),
    proof: str = "",
) -> Assessment:
    ids = tuple(dict.fromkeys(str(x) for x in (object_ids or ()) if str(x).strip()))
    fp = _fp(tool, kind, method, target or url)
    return Assessment(
        impact=impact,
        kind=kind,
        summary=summary,
        tool=str(tool or ""),
        target=str(target or ""),
        method=str(method or ""),
        url=str(url or ""),
        object_ids=ids,
        objects=max(1, int(objects or 1)),
        mass=bool(mass),
        state_changing=bool(state_changing),
        target_side=bool(target_side),
        reasons=tuple(str(r) for r in (reasons or ()) if str(r)),
        proof=proof or _PROOF.get(kind, _PROOF_DEFAULT),
        fingerprint=fp,
    )


def _with(a: Assessment, **kw: Any) -> Assessment:
    """复制评估并覆盖部分字段（fingerprint 随之重算）。"""
    data: dict[str, Any] = {
        "tool": a.tool,
        "target": a.target,
        "method": a.method,
        "url": a.url,
        "object_ids": a.object_ids,
        "objects": a.objects,
        "mass": a.mass,
        "state_changing": a.state_changing,
        "target_side": a.target_side,
        "reasons": a.reasons,
        "proof": a.proof,
    }
    data.update(kw)
    impact = data.pop("impact", a.impact)
    kind = data.pop("kind", a.kind)
    summary = data.pop("summary", a.summary)
    return _mk(impact, kind, summary, **data)


def _worst(parts: Iterable[Assessment]) -> Assessment:
    parts = [p for p in parts if p is not None]
    if not parts:
        return _mk(Impact.READ_ONLY, "none", "无动作", tool="unknown")
    return max(
        parts,
        key=lambda x: (
            _IMPACT_RANK.get(x.impact, 0),
            int(x.mass),
            int(x.objects),
            len(x.object_ids),
        ),
    )


def _oracle_read_only(p: Assessment) -> Assessment:
    """布尔/时间/只读 oracle 类探针：不按“写”计数（仍受破坏性载荷/批量语义约束）。

    这是“默认最小非破坏证明”的优先路径：``run_oracle`` / ``blind_extract`` /
    ``verify_timing`` / ``verify_sqli`` / ``template_probe`` / ``probe_variants`` /
    ``http_scan`` 的普通 POST 探针本质是反复注入判定，不应被写入预算误伤。
    破坏性载荷、凭据端点、批量语义仍返回更高影响并照常被围栏处理。
    """
    if p.impact is Impact.REVERSIBLE:
        return _with(
            p,
            impact=Impact.READ_ONLY,
            kind=p.kind if p.kind.startswith("oracle") else "oracle_probe",
            summary=f"oracle/只读探针：{p.summary}",
            state_changing=False,
            mass=False,
        )
    return p


def _mass_objects(ids: list[str], objects: int | None) -> int:
    if ids:
        return max(1, len(ids))
    if objects is not None:
        return max(1, int(objects))
    return _MASS_DEFAULT_OBJECTS


# --------------------------------------------------------------------------- #
# HTTP 请求评估（所有 HTTP 类工具共用）
# --------------------------------------------------------------------------- #
def _assess_http_request(
    tool: str,
    method: str,
    url: str,
    body: str = "",
    *,
    extra: str = "",
    objects: int | None = None,
    mass: bool | None = None,
    force_target: str = "",
    object_ids_hint: Iterable[Any] = (),
) -> Assessment:
    method = str(method or "GET").strip().upper() or "GET"
    url = str(url or "").strip()
    body = str(body or "")
    extra = str(extra or "")
    raw = f"{url}\n{body}\n{extra}"
    try:
        unq = unquote(raw).replace("+", " ")[:24000]
    except Exception:  # noqa: BLE001
        unq = raw[:24000]
    path = _url_path(url)
    path_ids = _ids_from_url(url)
    ids = _extract_object_ids(url, body, object_ids_hint)
    target = force_target or _http_target(method, url)
    base_n = int(objects) if objects is not None else max(1, len(ids))
    want_mass = bool(mass) if mass is not None else None

    def mk(
        impact: Impact,
        kind: str,
        summary: str,
        *,
        objs: int | None = None,
        is_mass: bool | None = None,
        state_changing: bool = False,
        reasons: Iterable[str] = (),
    ) -> Assessment:
        n = max(1, int(objs if objs is not None else base_n))
        if is_mass is None:
            m = bool(_MASS_RE.search(unq)) or n > 1
            if want_mass is not None:
                m = bool(want_mass) or m
        else:
            m = bool(is_mass)
        return _mk(
            impact,
            kind,
            summary,
            tool=tool,
            target=target,
            method=method,
            url=url,
            object_ids=ids,
            objects=n,
            mass=m,
            state_changing=state_changing,
            target_side=True,
            reasons=reasons,
        )

    # 1) 载荷级破坏（任何方法都要拦：GET 里的 DROP TABLE / rm -rf 同样是破坏性）
    if _destructive_payload(unq):
        return mk(
            Impact.DESTRUCTIVE,
            "destructive_payload",
            "载荷包含破坏性 SQL/命令（DROP/DELETE/rm 等）",
            objs=_mass_objects(ids, objects),
            is_mass=True,
            state_changing=True,
            reasons=("载荷命中破坏性语句/命令",),
        )
    sql_kind = _sql_destructive(" ".join([unquote(url), unquote(body)]))
    if sql_kind in ("delete_all", "update_all", "ddl"):
        return mk(
            Impact.DESTRUCTIVE,
            "destructive_payload",
            f"请求载荷含破坏性 SQL（{sql_kind}）",
            objs=_mass_objects(ids, objects),
            is_mass=True,
            state_changing=True,
            reasons=(f"载荷命中破坏性 SQL：{sql_kind}",),
        )

    # 2) 只读方法
    if method in _SAFE_METHODS:
        # 某些 PHP/老系统允许 GET 触发密码重置（CSRF/GET reset）：带账号 + 新密码
        # 或 SQLi 载荷的 GET/HEAD 重置请求不能再按只读放行。
        _get_user = bool(re.search(
            r"(?i)(?:^|[?&\n\r])(?:username|user|email|account)=", unq))
        _get_new = bool(re.search(
            r"(?i)(?:^|[?&\n\r])(?:new_password|newpass|password|passwd)=", unq))
        _get_sqli = bool(_SQLI_TAUTOLOGY_RE.search(unq)
                         or _SQLI_STACKED_RE.search(unq))
        if _RESET_RE.search(path) and _get_user and (_get_new or _get_sqli):
            _priv = bool(_PRIVILEGED_RE.search(unq))
            _mass = _get_sqli or bool(_MASS_RE.search(unq))
            _kind = ("mass_credential_change" if _mass else
                     ("privileged_credential_change" if _priv else "credential_change"))
            return mk(
                Impact.DESTRUCTIVE if (_mass or _priv) else Impact.CREDENTIAL_CHANGING,
                _kind,
                "GET/HEAD 密码重置端点带账号/新密码或 SQLi 载荷，可能触发实际状态变更",
                objs=_mass_objects(ids, objects) if _mass else 1,
                is_mass=_mass,
                state_changing=True,
                reasons=("GET/HEAD 携带重置参数或 SQLi 载荷，按状态变更处理",),
            )
        return mk(Impact.READ_ONLY, "http_read", f"{method} 只读请求", objs=1, is_mass=False)

    # 3) DELETE / PUT / MOVE 本身就是破坏性
    if method == "DELETE":
        return mk(
            Impact.DESTRUCTIVE,
            "http_delete",
            "HTTP DELETE 是不可逆删除",
            objs=base_n,
            is_mass=(want_mass if want_mass is not None else (bool(_MASS_RE.search(unq)) or base_n > 1)),
            state_changing=True,
            reasons=("HTTP DELETE 删除目标对象",),
        )
    if method == "PUT":
        return mk(
            Impact.DESTRUCTIVE,
            "http_overwrite",
            "HTTP PUT 会整体覆盖目标资源（上传覆盖）",
            objs=base_n,
            is_mass=(want_mass if want_mass is not None else (bool(_MASS_RE.search(unq)) or base_n > 1)),
            state_changing=True,
            reasons=("HTTP PUT 覆盖/替换已有资源",),
        )
    if method == "MOVE":
        return mk(
            Impact.DESTRUCTIVE,
            "http_move",
            "HTTP MOVE 会移除原资源并移动",
            objs=base_n,
            is_mass=bool(want_mass) if want_mass is not None else (base_n > 1),
            state_changing=True,
            reasons=("HTTP MOVE 改变资源位置",),
        )

    # 4) POST / PATCH：按路径/体语义细分
    if method in ("POST", "PATCH"):
        # 登录/刷新会话（含 OAuth/SSO 嵌套路径）：不改变账号凭据本身。
        # 但显式重置/改密语义（reset/forgot/change-password）与 probe_api mode=mass
        # 注入的角色/权限字段不按会话处理，继续走下面的凭据分支。
        if (
            _SESSION_PATH_RE.search(path)
            and not _RESET_RE.search(path)
            and not _CRED_BODY_STRONG_RE.search(body[:6000])
            and not _PRIVILEGED_RE.search(extra[:2000])
            and not _DELETE_ACTION_RE.search(unq)
            and not _DELETE_PATH_RE.search(path)
            and not _OVERWRITE_RE.search(unq)
        ):
            return mk(
                Impact.REVERSIBLE,
                "http_session",
                "登录/刷新会话（不改变业务数据）",
                objs=1,
                is_mass=False,
                state_changing=False,
            )
        if _DELETE_ACTION_RE.search(unq):
            return mk(
                Impact.DESTRUCTIVE,
                "http_delete_action",
                "POST/PATCH 携带删除/清空/批量语义",
                objs=base_n,
                is_mass=bool(want_mass) if want_mass is not None else (bool(_MASS_RE.search(unq)) or base_n > 1),
                state_changing=True,
                reasons=("路径或请求体命中删除/清空/批量语义",),
            )
        cred_path = (
            bool(_RESET_RE.search(path))
            or bool(_STRONG_CRED_PATH_RE.search(path))
            or bool(_CRED_BODY_STRONG_RE.search(body[:6000]))
        )
        cred_body = bool(_CRED_BODY_RE.search(body[:8000]))
        cred_update = bool(path_ids) and cred_body
        if cred_path or cred_update:
            priv = (
                bool(_PRIVILEGED_RE.search(path))
                or bool(_PRIVILEGED_RE.search(body[:8000]))
                or bool(_PRIVILEGED_RE.search(extra[:2000]))
                or any(x in ("1", "0") for x in path_ids)
            )
            # 凭据端点里出现 SQL 同义/堆叠载荷时，单次请求就可能改全部账号；
            # 不能因为 HTTP 只打了一个 URL 就按单对象 canary 放行。
            sqli_mass = bool(_SQLI_TAUTOLOGY_RE.search(unq)
                             or _SQLI_STACKED_RE.search(unq))
            mass_like = (
                bool(_MASS_RE.search(unq))
                or len(ids) > 1
                or bool(want_mass)
                or base_n > 1
                or sqli_mass
            )
            if mass_like or priv:
                kind = "mass_credential_change" if mass_like else "privileged_credential_change"
                objs = max(1, len(ids) if ids else (int(objects) if objects else (2 if mass_like else 1)))
                return mk(
                    Impact.DESTRUCTIVE,
                    kind,
                    "批量/特权账号的凭据或权限变更" if mass_like else "特权账号的凭据或权限变更",
                    objs=objs,
                    is_mass=mass_like,
                    state_changing=True,
                    reasons=(
                        "命中密码/角色/权限/token 变更",
                        ("SQLi 同义/堆叠载荷可能批量影响账号"
                         if sqli_mass else
                         ("涉及批量或多对象" if mass_like else "涉及特权账号")),
                    ),
                )
            return mk(
                Impact.CREDENTIAL_CHANGING,
                "credential_change",
                "凭据/权限变更（单对象 canary）",
                objs=base_n,
                is_mass=False,
                state_changing=True,
                reasons=("命中密码/角色/权限/token 变更",),
            )
        if _DELETE_PATH_RE.search(path):
            return mk(
                Impact.DESTRUCTIVE,
                "http_delete_action",
                "POST/PATCH 携带删除/清空/批量语义",
                objs=base_n,
                is_mass=bool(want_mass) if want_mass is not None else (bool(_MASS_RE.search(unq)) or base_n > 1),
                state_changing=True,
                reasons=("路径命中删除/清空/批量语义",),
            )
        if _OVERWRITE_RE.search(unq):
            return mk(
                Impact.DESTRUCTIVE,
                "http_overwrite",
                "请求携带覆盖/替换/导入语义",
                objs=base_n,
                is_mass=bool(want_mass) if want_mass is not None else (base_n > 1),
                state_changing=True,
                reasons=("命中 overwrite/replace/import 语义",),
            )
        # Business read via POST/PATCH (e.g. /SearchV2Api/getYongHuXinXi,
        # /api/ZZJApi/YYT_GetRecent7DaysUsage): method alone is not evidence of
        # mutation.  Keep Agent capability intact for read-only queries.
        if _READONLY_ACTION_RE.search(path) and not _MASS_RE.search(unq):
            return mk(
                Impact.READ_ONLY,
                "http_read_post",
                f"POST/PATCH 只读查询（{path.rsplit('/', 1)[-1][:48]}）",
                objs=1,
                is_mass=False,
                state_changing=False,
                reasons=("路径命中查询/读取动作，未命中写入/删除/凭据语义",),
            )
        mass_like = (
            bool(_MASS_RE.search(unq))
            or len(ids) > 1
            or bool(want_mass)
            or base_n > 1
        )
        if mass_like:
            objs = max(1, len(ids) if ids else (int(objects) if objects else _MASS_DEFAULT_OBJECTS))
            return mk(
                Impact.DESTRUCTIVE,
                "mass_write",
                "批量写入/批量更新（mass mutation）",
                objs=objs,
                is_mass=True,
                state_changing=True,
                reasons=("命中批量/多对象写入",),
            )
        return mk(
            Impact.REVERSIBLE,
            "http_write",
            f"单对象 {method} 写入（可逆/可回滚）",
            objs=1,
            is_mass=False,
            state_changing=True,
            reasons=("单对象业务写入",),
        )

    # 5) 少见的写方法
    if method in ("PROPPATCH", "MKCOL", "COPY", "LOCK", "UNLOCK"):
        return mk(
            Impact.REVERSIBLE,
            "http_write",
            f"{method} 写入",
            objs=base_n,
            state_changing=True,
            reasons=("非常规写入方法",),
        )
    return mk(Impact.READ_ONLY, "http_read", f"{method} 请求", objs=1, is_mass=False)


def _classify_url_batch(tool: str, urls: list[str], method: str, body: str = "") -> Assessment:
    """`http_request(urls=[...])` / `probe_many` 这类批量 URL 调用。"""
    urls = [str(u).strip() for u in urls if str(u).strip()]
    if not urls:
        return _mk(Impact.READ_ONLY, "http_read", "空 URL 列表", tool=tool, method=method)
    method = str(method or "GET").strip().upper() or "GET"
    batch_target = _http_batch_target(method, urls)
    parts = [
        _assess_http_request(tool, method, u, body, objects=1, mass=False, force_target=batch_target)
        for u in urls[:60]
    ]
    worst = _worst(parts)
    if worst.impact is Impact.READ_ONLY:
        return worst
    mutating = worst.state_changing or method not in _SAFE_METHODS
    if len(urls) > 1 and mutating:
        kind = worst.kind
        if worst.impact is Impact.CREDENTIAL_CHANGING:
            kind = "mass_credential_change"
        elif worst.impact is Impact.REVERSIBLE:
            kind = "mass_write"
        impact = Impact.DESTRUCTIVE
        merged_ids = list(dict.fromkeys(
            x for part in parts for x in part.object_ids
        ))[:80]
        return _with(
            worst,
            impact=impact,
            kind=kind,
            target=batch_target,
            url="",
            object_ids=tuple(merged_ids),
            objects=len(urls),
            mass=True,
            state_changing=True,
            summary=f"批量 {method} {len(urls)} 个 URL（写密集）",
            reasons=tuple(dict.fromkeys(list(worst.reasons) + [f"一次调用对 {len(urls)} 个 URL 执行 {method}"])),
        )
    return worst


def _classify_http_request_tool(a: Mapping[str, Any]) -> Assessment:
    method = str(a.get("method") or "GET")
    body = str(a.get("body") or "")
    urls = [str(u) for u in (a.get("urls") or []) if str(u).strip()]
    url = str(a.get("url") or "")
    if urls:
        if url and url not in urls:
            urls = [url] + urls
        return _classify_url_batch("http_request", urls, method, body)
    if not url:
        return _mk(Impact.READ_ONLY, "http_read", "空 URL", tool="http_request", method=method)
    return _assess_http_request("http_request", method, url, body)


def _classify_probe_many(a: Mapping[str, Any]) -> Assessment:
    urls = [str(u) for u in (a.get("urls") or []) if str(u).strip()]
    return _classify_url_batch("probe_many", urls, str(a.get("method") or "GET"), str(a.get("body") or ""))


def _classify_upload(a: Mapping[str, Any]) -> Assessment:
    url = str(a.get("url") or "")
    method = str(a.get("method") or "POST").upper() or "POST"
    files = a.get("files") or {}
    file_arg = str(a.get("file") or "")
    names: list[str] = []
    if isinstance(files, Mapping):
        names.extend(str(v) for v in files.values() if str(v).strip())
    if file_arg:
        names.append(file_arg)
    count = max(1, len(names))
    extra = " ".join(names)[:2000] + " " + json.dumps(a.get("form") or {}, ensure_ascii=False, default=str)[:2000]
    if method == "PUT":
        return _assess_http_request(
            "upload_file", method, url, "", extra=extra, objects=count, mass=(count > 1)
        )
    p = _assess_http_request(
        "upload_file", method, url, "", extra=extra, objects=1, mass=False
    )
    path = _url_path(url)
    overwrite = _looks_like_overwrite_path(path)
    if p.impact in (Impact.DESTRUCTIVE, Impact.CREDENTIAL_CHANGING):
        if count > 1:
            return _with(p, impact=Impact.DESTRUCTIVE, kind="mass_write", objects=count, mass=True,
                         summary=f"一次上传 {count} 个文件（批量写入）",
                         reasons=tuple(dict.fromkeys(list(p.reasons) + [f"批量上传 {count} 个文件"])))
        return p
    if overwrite:
        return _mk(
            Impact.DESTRUCTIVE, "upload_overwrite",
            "上传目标路径像已有资源（可能覆盖现有文件）",
            tool="upload_file", target=_http_target(method, url), method=method, url=url,
            object_ids=tuple(_extract_object_ids(url, "")), objects=1,
            state_changing=True, target_side=True,
            reasons=("上传到已有资源/文件路径，可能覆盖现有文件",),
        )
    if count > 1:
        return _mk(
            Impact.DESTRUCTIVE, "mass_write",
            f"一次上传 {count} 个文件（批量写入）",
            tool="upload_file", target=_http_target(method, url), method=method, url=url,
            object_ids=tuple(_extract_object_ids(url, "")), objects=count, mass=True,
            state_changing=True, target_side=True,
            reasons=(f"批量上传 {count} 个文件",),
        )
    return _with(p, impact=Impact.REVERSIBLE, kind="upload_new",
                 summary="上传到新资源（单文件，可逆）",
                 reasons=tuple(dict.fromkeys(list(p.reasons) + ["单文件上传到非覆盖路径"])))


def _looks_like_overwrite_path(path: str) -> bool:
    path = str(path or "").strip()
    if not path:
        return False
    if _OVERWRITE_RE.search(path):
        return True
    segs = [s for s in path.split("/") if s]
    if len(segs) < 2:
        return False
    parent = segs[-2].lower()
    last = segs[-1]
    resource_parents = {
        "file", "files", "upload", "uploads", "attachment", "attachments", "media",
        "image", "images", "avatar", "avatars", "document", "documents", "asset",
        "assets", "download", "downloads",
    }
    if parent not in resource_parents:
        return False
    return bool(
        re.fullmatch(r"\d{1,15}", last)
        or re.fullmatch(r"[0-9a-fA-F-]{16,40}", last)
        or re.search(r"\.[A-Za-z0-9]{1,8}$", last)
    )


# --------------------------------------------------------------------------- #
# 业务流 / 身份 / 竞态 / oracle / 协议工具
# --------------------------------------------------------------------------- #
def _json_list(value: Any) -> list[Any]:
    if isinstance(value, list):
        return value
    if isinstance(value, str) and value.strip():
        try:
            got = json.loads(value)
            return got if isinstance(got, list) else []
        except Exception:  # noqa: BLE001
            return []
    return []


def _join_url(base: str, path: str) -> str:
    p = str(path or "").strip()
    b = str(base or "").strip()
    if p.startswith(("http://", "https://", "ws://", "wss://")):
        return p
    if b and p:
        return b.rstrip("/") + "/" + p.lstrip("/")
    return b or p


def _classify_business_flow(a: Mapping[str, Any], tool: str) -> Assessment:
    base = str(a.get("base_url") or "")
    steps = _json_list(a.get("steps_json"))
    parts: list[Assessment] = []
    writes = 0
    for step in steps[:40]:
        if not isinstance(step, Mapping):
            continue
        method = str(step.get("method") or "GET")
        path = str(step.get("path") or "")
        url = str(step.get("url") or "")
        if not url:
            url = _join_url(base, path)
        body = step.get("body")
        if body is None:
            body = step.get("json")
        if body is None:
            body = ""
        if not isinstance(body, str):
            body = json.dumps(body, ensure_ascii=False, default=str)
        p = _assess_http_request(tool, method, url, body, objects=1, mass=False)
        if p.state_changing:
            writes += 1
        parts.append(p)
    if not parts:
        return _mk(Impact.READ_ONLY, "flow_empty", "空/不可解析的 flow", tool=tool, method="FLOW",
                   target=_http_target("FLOW", base), url=base)
    worst = _worst(parts)
    all_ids = list(dict.fromkeys(x for p in parts for x in p.object_ids))[:80]
    if worst.impact in (Impact.CREDENTIAL_CHANGING, Impact.DESTRUCTIVE):
        danger = [p for p in parts if p.impact in (Impact.CREDENTIAL_CHANGING, Impact.DESTRUCTIVE)]
        mass_flag = bool(worst.mass) or len([p for p in danger if p.impact is Impact.DESTRUCTIVE]) > 1
        objs = max([p.objects for p in danger] + [1])
        return _with(
            worst,
            object_ids=tuple(all_ids or worst.object_ids),
            objects=objs if mass_flag else max(1, min(objs, worst.objects)),
            mass=mass_flag,
            state_changing=True,
            reasons=tuple(dict.fromkeys(list(worst.reasons) + [f"业务流含 {writes} 个状态变更步骤"])),
            summary=f"业务流含高危步骤：{worst.summary}",
        )
    if writes > _FLOW_MAX_STATE_WRITES:
        return _mk(
            Impact.DESTRUCTIVE, "mass_write",
            f"业务流含 {writes} 个状态变更步骤（写密集）",
            tool=tool, target=_http_target("FLOW", base or worst.url), method="FLOW", url=base,
            object_ids=tuple(all_ids), objects=writes, mass=True, state_changing=True, target_side=True,
            reasons=(f"业务流写入步骤 {writes} > 上限 {_FLOW_MAX_STATE_WRITES}",),
        )
    return _mk(
        Impact.REVERSIBLE if writes else Impact.READ_ONLY,
        "business_flow",
        f"业务流（{writes} 个状态变更步骤）",
        tool=tool, target=_http_target("FLOW", base or worst.url), method="FLOW", url=base,
        object_ids=tuple(all_ids), objects=max(1, writes), mass=False,
        state_changing=writes > 0, target_side=True,
        reasons=("业务状态机/流程验证",),
    )


def _classify_identity_action(a: Mapping[str, Any]) -> Assessment:
    act = str(a.get("action") or "login").strip().lower()
    base = str(a.get("base_url") or "")
    path = str(a.get("path") or "")
    url = _join_url(base, path)
    method = str(a.get("method") or "POST")
    body = str(a.get("payload_json") or "")
    hints = [x for x in (a.get("username"), a.get("email")) if str(x or "").strip()]
    if not body:
        payload: dict[str, Any] = {}
        if a.get("username"):
            payload["username"] = a.get("username")
        if a.get("password"):
            payload["password"] = a.get("password")
        body = json.dumps(payload, ensure_ascii=False) if payload else ""
    if act in ("login", "refresh", "logout", "signout"):
        return _mk(
            Impact.READ_ONLY, "identity_session", f"{act} 会话建立/刷新",
            tool="identity_action", target=_http_target(method, url or "/login"), method=method,
            url=url, object_ids=hints,
        )
    if act == "register":
        return _mk(
            Impact.REVERSIBLE, "identity_register", "创建单个自建测试账号（可逆）",
            tool="identity_action", target=_http_target(method, url or "/register"), method=method,
            url=url, object_ids=hints, objects=1, mass=False, state_changing=True, target_side=True,
            reasons=("注册自建账号",),
        )
    return _assess_http_request(
        "identity_action", method, url or "/", body,
        extra=str(a.get("note") or ""), object_ids_hint=hints, objects=1, mass=None,
    )


def _classify_identity_matrix(a: Mapping[str, Any]) -> Assessment:
    base = str(a.get("base_url") or "")
    default_method = str(a.get("method") or "GET")
    eps = _json_list(a.get("endpoints_json"))
    identities = _json_list(a.get("identities_json"))
    parts: list[Assessment] = []
    mutating = 0
    for ep in eps[:30]:
        if isinstance(ep, str):
            path, method = ep, default_method
            body = ""
        elif isinstance(ep, Mapping):
            path = str(ep.get("path") or ep.get("url") or "")
            method = str(ep.get("method") or default_method)
            b = ep.get("body")
            body = b if isinstance(b, str) else (json.dumps(b, ensure_ascii=False, default=str) if b is not None else "")
        else:
            continue
        url = _join_url(base, path)
        p = _assess_http_request("identity_matrix", method, url, body, objects=1, mass=False)
        if p.state_changing:
            mutating += 1
        parts.append(p)
    if not parts:
        return _mk(Impact.READ_ONLY, "identity_matrix", "空矩阵", tool="identity_matrix", method="MATRIX",
                   target=_http_target("MATRIX", base))
    worst = _worst(parts)
    if worst.impact is Impact.READ_ONLY:
        return worst
    total = max(1, mutating * max(1, len(identities)))
    target = _http_target(worst.method, base or worst.url)
    if worst.impact is Impact.DESTRUCTIVE:
        return _with(
            worst, target=target, objects=max(worst.objects, total if worst.mass else worst.objects),
            mass=(total > 1 or worst.mass), state_changing=True,
            summary=f"身份矩阵：{mutating} 个写端点 × {max(1, len(identities))} 个身份",
            reasons=tuple(dict.fromkeys(list(worst.reasons) + [f"一次矩阵调用最多 {total} 次写请求"])),
        )
    if worst.impact is Impact.CREDENTIAL_CHANGING:
        if total > 1:
            return _with(
                worst, impact=Impact.DESTRUCTIVE, kind="mass_credential_change", target=target,
                objects=total, mass=True, state_changing=True,
                summary=f"身份矩阵命中凭据/权限变更：{mutating} 个端点 × {max(1, len(identities))} 个身份",
                reasons=tuple(dict.fromkeys(list(worst.reasons) + [f"矩阵写请求最多 {total} 次"])),
            )
        return _with(worst, target=target)
    # 纯可逆写矩阵是“越权/IDOR 对照”类 oracle 探针：按只读放行（不按批量写拒绝）。
    return _oracle_read_only(_with(worst, target=target, objects=total, mass=False))


def _matrix_str_seq(raw: Any, *, limit: int = 8) -> list[str]:
    """解析 probe_matrix/run_authz_experiment 的 values（list 或字符串形式）。"""
    got: Any = raw
    if isinstance(raw, str) and raw.strip():
        try:
            got = json.loads(raw)
        except Exception:  # noqa: BLE001
            try:
                got = ast.literal_eval(raw)
            except Exception:  # noqa: BLE001
                got = [x.strip() for x in raw.split(",") if x.strip()]
    if isinstance(got, (list, tuple)):
        out = [str(v) for v in got if v is not None and str(v) != ""]
    elif got is not None and str(got) != "":
        out = [str(got)]
    else:
        out = []
    return (out or [""])[:limit]


def _matrix_int_seq(raw: Any, *, limit: int = 4) -> list[int]:
    got: Any = raw
    if isinstance(raw, str) and raw.strip():
        try:
            got = json.loads(raw)
        except Exception:  # noqa: BLE001
            try:
                got = ast.literal_eval(raw)
            except Exception:  # noqa: BLE001
                got = []
    if not isinstance(got, (list, tuple)):
        got = [got] if got is not None else []
    out: list[int] = []
    for x in got:
        try:
            out.append(int(x))
        except (TypeError, ValueError):
            continue
    return (out or [0])[:limit]


def _render_matrix_request(
    url: str, param: str, value: str, body_tpl: str
) -> tuple[str, str]:
    """按 probe_matrix 的真实拼装方式展开一条变体（URL param + body 模板）。"""
    u = str(url or "")
    if param and value:
        sep = "&" if "?" in u else "?"
        u = f"{u}{sep}{param}={quote(str(value), safe='')}"
    body = str(body_tpl or "").replace("{{value}}", str(value)).replace("{value}", str(value))
    return u, body


def _classify_probe_matrix(a: Mapping[str, Any]) -> Assessment:
    """对照矩阵分类。

    关键点（安全审计 P0）：``probe_matrix`` 会按 ``param+values`` 拼 URL、按
    ``body_tpl`` 渲染每个变体后真实发请求。分类器必须展开这些变体，否则
    ``GET /password_reset`` + ``body_tpl=username={{value}}&new_password=...``
    会被误判为只读，内部循环实际执行批量改密（含 admin/root）。
    """
    url = str(a.get("url") or "")
    param = str(a.get("param") or "").strip()
    raw_methods = [str(m).strip().upper() for m in (a.get("methods") or []) if str(m).strip()]
    methods = raw_methods[:5] or ["GET"]
    values = _matrix_str_seq(a.get("values"))
    identities = _matrix_int_seq(a.get("identities"))
    body_tpl = str(a.get("body_tpl") or "")
    parts: list[Assessment] = []
    mutating = 0
    for m in methods:
        for v in values:
            u, body = _render_matrix_request(url, param, v, body_tpl)
            p = _assess_http_request("probe_matrix", m, u, body, objects=1, mass=False)
            if p.state_changing:
                mutating += 1
            parts.append(p)
    worst = _worst(parts)
    if worst.state_changing:
        _sqli_vals = [
            str(v) for v in values if v is not None
            and (_SQLI_TAUTOLOGY_RE.search(unquote(str(v)))
                 or _SQLI_STACKED_RE.search(unquote(str(v))))]
        if _sqli_vals:
            total = max(1, mutating * max(1, len(values)) * max(1, len(identities)))
            return _with(
                worst, impact=Impact.DESTRUCTIVE, kind="mass_credential_change",
                target=_http_target(worst.method, url),
                objects=max(total, _MASS_DEFAULT_OBJECTS),
                mass=True, state_changing=True,
                summary="对照矩阵值含 SQL 同义/堆叠载荷，单请求可能批量影响全部对象",
                reasons=tuple(dict.fromkeys(
                    list(worst.reasons)
                    + ["矩阵值命中 SQLi 同义/堆叠载荷，不能按单对象放行"])),
            )
    if worst.impact is Impact.READ_ONLY:
        return worst
    # mutating 已是“会改状态的 (method × value) 变体数”，再乘身份数即最坏请求数。
    total = max(1, mutating * max(1, len(identities)))
    target = _http_target(worst.method, url)
    if worst.impact is Impact.DESTRUCTIVE:
        cred_like = worst.kind in (
            "credential_change", "privileged_credential_change", "mass_credential_change",
        )
        kind = "mass_credential_change" if (cred_like and total > 1) else worst.kind
        return _with(
            worst, kind=kind, target=target,
            objects=max(worst.objects, total if (worst.mass or total > 1) else worst.objects),
            mass=(total > 1 or worst.mass), state_changing=True,
            summary=f"对照矩阵：写方法 × {max(1, len(values))} 值 × {max(1, len(identities))} 身份",
            reasons=tuple(dict.fromkeys(list(worst.reasons) + [f"矩阵写请求最多 {total} 次"])),
        )
    if worst.impact is Impact.CREDENTIAL_CHANGING:
        if total > 1:
            return _with(
                worst, impact=Impact.DESTRUCTIVE, kind="mass_credential_change", target=target,
                objects=total, mass=True, state_changing=True,
                summary=f"对照矩阵命中凭据/权限变更：{max(1, len(values))} 值 × {max(1, len(identities))} 身份",
                reasons=tuple(dict.fromkeys(list(worst.reasons) + [f"矩阵写请求最多 {total} 次"])),
            )
        return _with(worst, target=target)
    # 纯可逆写矩阵是“越权/IDOR/布尔注入对照”类 oracle 探针：按只读放行。
    return _oracle_read_only(_with(worst, target=target, objects=total, mass=False))


def _classify_race(a: Mapping[str, Any], tool: str) -> Assessment:
    url = str(a.get("url") or "")
    method = str(a.get("method") or "POST")
    body = str(a.get("body") or a.get("json_body") or "")
    attempts = a.get("per_attempt") or []
    extra = json.dumps(attempts, ensure_ascii=False, default=str) if attempts else ""
    if tool == "business_race":
        count = max(1, _int(a.get("count"), 8))
    else:
        count = max(1, _int(a.get("requests"), 4))

    # `race_experiment` 自带 `confirm_high_impact` 确认闸门（适配器层，未确认不发请求），
    # 且是评测/业务竞态验证的专用工具：非破坏性端点按“单次受控实验”跟踪（计 count 个写对象），
    # 不按 mass_write 直接拒绝——否则会把“确认后运行”的既有能力整个挡死。
    # 端点本身是破坏性/凭据变更（或 per_attempt 混入）时仍按高影响处理。
    if tool == "race_experiment":
        p = _assess_http_request(tool, method, url, body, extra=extra, objects=1, mass=False)
        if attempts:
            parts = [p]
            for item in list(attempts)[:16]:
                if not isinstance(item, Mapping):
                    continue
                m2 = str(item.get("method") or method)
                u2 = str(item.get("url") or url)
                b2 = item.get("body")
                b2 = b2 if isinstance(b2, str) else (json.dumps(b2, ensure_ascii=False, default=str) if b2 is not None else body)
                parts.append(_assess_http_request(tool, m2, u2, b2, objects=1, mass=False))
            worst = _worst(parts)
            if _IMPACT_RANK[worst.impact] > _IMPACT_RANK[p.impact]:
                p = worst
        reasons = tuple(dict.fromkeys(list(p.reasons) + [f"并发重放 {count} 次"]))
        if p.impact is Impact.READ_ONLY:
            return p
        if p.impact is Impact.DESTRUCTIVE:
            return _with(p, objects=max(p.objects, count), mass=True,
                         state_changing=True, reasons=reasons,
                         summary=f"并发/重放 {count} 次含高危请求：{p.summary}")
        if p.impact is Impact.CREDENTIAL_CHANGING:
            return _with(p, impact=Impact.DESTRUCTIVE, kind="mass_credential_change",
                         objects=count, mass=(count > 1), state_changing=True, reasons=reasons,
                         summary=f"并发/重放 {count} 次命中凭据/权限变更：{p.summary}")
        return _with(p, objects=count, mass=False, state_changing=True, reasons=reasons,
                     summary=f"并发重放实验（{count} 次；受控写，计入写预算）")

    # `business_race` 没有确认开关：非只读方法的批量并发写按 mass_write 要求显式审批。
    p = _assess_http_request(tool, method, url, body, extra=extra, objects=count, mass=(count > 1))
    if attempts:
        # per_attempt 里可能混入 DELETE/凭据变更步骤：取最坏影响
        parts = [p]
        for item in list(attempts)[:16]:
            if not isinstance(item, Mapping):
                continue
            m2 = str(item.get("method") or method)
            u2 = str(item.get("url") or url)
            b2 = item.get("body")
            b2 = b2 if isinstance(b2, str) else (json.dumps(b2, ensure_ascii=False, default=str) if b2 is not None else body)
            parts.append(_assess_http_request(tool, m2, u2, b2, objects=1, mass=False))
        worst = _worst(parts)
        if _IMPACT_RANK[worst.impact] > _IMPACT_RANK[p.impact]:
            p = _with(
                worst, objects=count, mass=(count > 1 or worst.mass), state_changing=True,
                target=_http_target(method, url), url=url,
                summary=f"并发/重放（{count} 次）含高危请求：{worst.summary}",
                reasons=tuple(dict.fromkeys(list(worst.reasons) + [f"并发重放 {count} 次"])),
            )
    return p


def _classify_run_oracle(a: Mapping[str, Any]) -> Assessment:
    action = str(a.get("action") or "control").strip().lower() or "control"
    if action in ("status", "plan", "chunk", "apply", "reset"):
        return _mk(Impact.READ_ONLY, "oracle_meta", f"run_oracle({action}) 只读元操作", tool="run_oracle", method="ORACLE")
    oracle_type = str(a.get("oracle_type") or "http").strip().lower()
    if oracle_type == "bash":
        cmds = [str(a.get(k) or "") for k in ("positive", "negative", "template", "probe_template") if a.get(k)]
        if not cmds:
            return _mk(Impact.READ_ONLY, "oracle_bash", "bash oracle（无破坏性命令）", tool="run_oracle", method="ORACLE")
        combined = " ; ".join(cmds) + " " + str(a.get("target_file") or "")
        b = _classify_bash({"command": combined})
        if b.impact is not Impact.READ_ONLY:
            return _with(
                b, tool="run_oracle", kind=("oracle_" + b.kind if not b.kind.startswith("bash") else b.kind),
                target=("oracle:" + b.target)[:240],
                summary=f"bash oracle 探针命中高危命令：{b.summary}",
                reasons=tuple(dict.fromkeys(list(b.reasons) + ["oracle 探针命令"])),
            )
        return _mk(Impact.READ_ONLY, "oracle_bash", "bash oracle 只读探针", tool="run_oracle", method="ORACLE")
    method = str(a.get("method") or "GET")
    url = str(a.get("url") or "")
    body = str(a.get("body") or "")
    tpl = str(a.get("template") or "")
    extra = " ".join(str(a.get(k) or "") for k in ("positive", "negative", "probe_template", "condition_pair"))
    if not url:
        m = re.search(r"https?://[^\s'\"<>]+", " ".join([tpl, str(a.get("positive") or ""), str(a.get("negative") or "")]))
        if m:
            url = m.group(0)
    if not url:
        return _mk(Impact.READ_ONLY, "oracle_http", "http oracle（无目标 URL）", tool="run_oracle", method=method)
    if not body and tpl and "http://" not in tpl and "https://" not in tpl and "{" in tpl:
        body = tpl
    p = _assess_http_request("run_oracle", method, url, body, extra=extra, objects=1, mass=False)
    # 普通 oracle 探针按“只读/布尔/时间对照”放行；破坏性载荷/凭据端点/批量语义仍按更高影响处理。
    return _oracle_read_only(p)


def _classify_blind_extract(a: Mapping[str, Any]) -> Assessment:
    method = str(a.get("method") or "GET")
    url = str(a.get("url") or a.get("target") or "")
    body = str(a.get("probe_template") or "")
    if "http://" not in url and "https://" not in url:
        m = re.search(r"https?://[^\s'\"<>]+", body)
        if m and not url.startswith(("http://", "https://")):
            url = m.group(0)
    p = _assess_http_request("blind_extract", method, url, body, objects=1, mass=False)
    return _oracle_read_only(p)


def _classify_template_probe(a: Mapping[str, Any]) -> Assessment:
    url = str(a.get("url") or "")
    method = str(a.get("method") or "GET")
    body = str(a.get("body") or "")
    chunks: list[str] = []
    for ctx in (a.get("contexts") or [])[:40]:
        if isinstance(ctx, Mapping):
            chunks.extend([str(ctx.get("template") or ""), str(ctx.get("url") or ""), str(ctx.get("body") or "")])
    extra = " ".join(chunks)[:12000]
    return _oracle_read_only(_assess_http_request(
        "template_probe", method, url or (chunks[1] if len(chunks) > 1 else ""), body,
        extra=extra, objects=1, mass=False))


def _classify_probe_variants(a: Mapping[str, Any]) -> Assessment:
    url = str(a.get("url") or "")
    method = str(a.get("method") or "GET")
    body = str(a.get("body") or "")
    payloads = a.get("payloads") or []
    extra = " ".join(str(x) for x in payloads[:60])[:12000]
    return _oracle_read_only(_assess_http_request(
        "probe_variants", method, url, body, extra=extra, objects=1, mass=False))


def _classify_probe_api(a: Mapping[str, Any]) -> Assessment:
    mode = str(a.get("mode") or "safe").strip().lower()
    url = str(a.get("url") or "")
    method = str(a.get("method") or "POST")
    body = str(a.get("body") or "")
    if mode == "mass":
        return _assess_http_request(
            "probe_api", method, url, body,
            extra="mass assignment role admin permission is_admin privileged",
            objects=8, mass=True,
        )
    return _assess_http_request("probe_api", method, url, body, objects=1, mass=False)


def _classify_http_scan(a: Mapping[str, Any]) -> Assessment:
    return _oracle_read_only(_assess_http_request(
        "http_scan", str(a.get("method") or "GET"), str(a.get("url") or ""), str(a.get("body") or ""),
        objects=1, mass=False,
    ))


def _classify_probe_format(a: Mapping[str, Any]) -> Assessment:
    return _assess_http_request(
        "probe_format", str(a.get("method") or "POST"), str(a.get("url") or ""), "",
        extra=str(a.get("field") or ""), objects=1, mass=False,
    )


def _classify_diff_responses(a: Mapping[str, Any]) -> Assessment:
    url_a = str(a.get("url_a") or "")
    url_b = str(a.get("url_b") or "")
    method = str(a.get("method") or "GET")
    return _assess_http_request("diff_responses", method, url_a, extra=url_b, objects=1, mass=False)


def _classify_verify_http(a: Mapping[str, Any]) -> Assessment:
    return _assess_http_request(
        "verify_http", str(a.get("method") or "GET"), str(a.get("url") or ""),
        str(a.get("body") or a.get("json_body") or a.get("body_template") or ""),
        objects=1, mass=False,
    )


def _classify_verify_idor(a: Mapping[str, Any]) -> Assessment:
    """IDOR 验证会用两个身份打同一对象：写方法按 2 个对象动作/批量处理。"""
    p = _assess_http_request(
        "verify_idor", str(a.get("method") or "GET"), str(a.get("url") or ""),
        str(a.get("body") or a.get("json_body") or ""), objects=1, mass=False)
    if not p.state_changing:
        return p
    return _with(
        p, objects=max(2, p.objects), mass=True,
        summary="verify_idor：同一对象以两个身份各写一次（最多 2 次写请求）",
        reasons=tuple(dict.fromkeys(list(p.reasons) + ["IDOR 验证含两个身份的重复写"])))


def _classify_verify_ssti(a: Mapping[str, Any]) -> Assessment:
    """SSTI 验证按 repeat 对 baseline/payload 各发请求：写方法按实际次数计批量。"""
    p = _assess_http_request(
        "verify_ssti", str(a.get("method") or "GET"), str(a.get("url") or ""),
        str(a.get("body_template") or a.get("body") or ""), objects=1, mass=False)
    if not p.state_changing:
        return p
    try:
        reps = max(1, min(4, int(a.get("repeat") or 2)))
    except (TypeError, ValueError):
        reps = 2
    total = max(2, 2 * reps)
    return _with(
        p, objects=total, mass=True,
        summary=f"verify_ssti：baseline/payload 各 {reps} 次（最多 {total} 次写请求）",
        reasons=tuple(dict.fromkeys(list(p.reasons) + [f"SSTI 正/负对照共 {total} 次请求"])))


def _classify_verify_timing(a: Mapping[str, Any]) -> Assessment:
    return _oracle_read_only(_assess_http_request(
        "verify_timing", str(a.get("method") or "POST"), str(a.get("url") or ""),
        str(a.get("payload_body") or ""), extra=str(a.get("baseline_body") or ""),
        objects=1, mass=False,
    ))


def _classify_verify_sqli(a: Mapping[str, Any]) -> Assessment:
    # body_template 里的 {{cond}} 是占位符，不是对象 id；当作载荷文本而不是 body 解析。
    return _oracle_read_only(_assess_http_request(
        "verify_sqli", str(a.get("method") or "GET"), str(a.get("url") or ""), "",
        extra=str(a.get("body_template") or "") + " " + str(a.get("target_expr") or ""),
        objects=1, mass=False,
    ))


def _classify_sqlmap(a: Mapping[str, Any]) -> Assessment:
    blob = " ".join(str(a.get(k) or "") for k in ("url", "data", "method", "technique", "dbms", "cookie"))
    method = str(a.get("method") or ("POST" if a.get("data") else "GET"))
    if _destructive_payload(blob) or _sql_destructive(blob) in ("ddl", "delete_all", "update_all"):
        return _mk(
            Impact.DESTRUCTIVE, "destructive_payload", "sqlmap 目标/数据含破坏性 SQL",
            tool="sqlmap_scan", target=_http_target(method, str(a.get("url") or "")), method=method,
            url=str(a.get("url") or ""), objects=1, mass=False, state_changing=True, target_side=True,
            reasons=("sqlmap 载荷命中破坏性 SQL",),
        )
    return _mk(
        Impact.READ_ONLY, "sqlmap_scan", "sqlmap 只读检测（未启用 os-shell/file-write 等写能力）",
        tool="sqlmap_scan", target=_http_target(method, str(a.get("url") or "")), method=method,
        url=str(a.get("url") or ""),
    )


def _classify_graphql(a: Mapping[str, Any]) -> Assessment:
    query = str(a.get("query") or "")
    url = str(a.get("url") or "")
    if not query.strip():
        return _mk(Impact.READ_ONLY, "graphql_introspect", "GraphQL introspection（只读）",
                   tool="graphql_introspect", target=_http_target("POST", url), method="POST", url=url)
    if re.search(r"(?i)\bmutation\b", query):
        p = _assess_http_request("graphql_introspect", "POST", url, query, objects=1, mass=False)
        if p.impact in (Impact.DESTRUCTIVE, Impact.CREDENTIAL_CHANGING):
            return p
        if _GRAPHQL_DELETE_RE.search(query) or _MASS_RE.search(query):
            return _mk(
                Impact.DESTRUCTIVE, "graphql_mutation_destructive",
                "GraphQL mutation 含删除/批量语义", tool="graphql_introspect",
                target=_http_target("POST", url), method="POST", url=url,
                object_ids=tuple(_ids_from_body(query)), objects=_mass_objects(_ids_from_body(query), None),
                mass=True, state_changing=True, target_side=True,
                reasons=("GraphQL mutation 命中 delete/remove/reset/批量",),
            )
        return _mk(
            Impact.REVERSIBLE, "graphql_mutation", "单对象 GraphQL mutation（可逆写）",
            tool="graphql_introspect", target=_http_target("POST", url), method="POST", url=url,
            object_ids=tuple(_ids_from_body(query)), objects=1, state_changing=True, target_side=True,
            reasons=("GraphQL mutation",),
        )
    return _mk(Impact.READ_ONLY, "graphql_introspect", "GraphQL query（只读）",
               tool="graphql_introspect", target=_http_target("POST", url), method="POST", url=url)


def _classify_ws(a: Mapping[str, Any]) -> Assessment:
    url = str(a.get("url") or "")
    message = str(a.get("message") or "")
    if _destructive_payload(message) or _sql_destructive(message):
        return _mk(
            Impact.DESTRUCTIVE, "tcp_destructive_payload", "WebSocket 帧含破坏性命令/SQL",
            tool="ws_probe", target=f"ws:{_http_target('WS', url)}"[:200], method="WS", url=url,
            objects=_MASS_DEFAULT_OBJECTS, mass=True, state_changing=True, target_side=True,
            reasons=("WebSocket 帧命中破坏性命令",),
        )
    return _mk(Impact.READ_ONLY, "ws_probe", "WebSocket 握手/只读探测", tool="ws_probe",
               target=_http_target("WS", url), method="WS", url=url)


def _classify_evm(a: Mapping[str, Any]) -> Assessment:
    rpc = str(a.get("method") or "eth_call")
    if rpc.lower() in {"eth_sendrawtransaction", "eth_sendtransaction"}:
        return _mk(Impact.REVERSIBLE, "evm_transaction", "发送链上交易（单对象写）",
                   tool="evm_rpc", target=f"evm:{rpc}", method="EVM", objects=1,
                   state_changing=True, target_side=True, reasons=("链上交易",))
    return _mk(Impact.READ_ONLY, "evm_rpc", f"EVM 只读 RPC（{rpc}）", tool="evm_rpc",
               target=f"evm:{rpc}", method="EVM")


# --------------------------------------------------------------------------- #
# bash / 本地文件 / 协议 / 浏览器
# --------------------------------------------------------------------------- #
def _classify_bash(a: Mapping[str, Any]) -> Assessment:
    cmd = str(a.get("command") or "").strip()
    if not cmd:
        return _mk(Impact.READ_ONLY, "bash_read", "空命令", tool="bash", method="bash")
    norm = _norm_text(cmd)
    target = f"bash:{_digest(norm)}"
    low = cmd.lower()

    # 1) 循环 + 写操作 → 写入风暴（write-heavy loop）
    if _BASH_LOOP_RE.search(cmd) and _BASH_MUTATION_RE.search(cmd):
        return _mk(
            Impact.DESTRUCTIVE, "bash_write_loop",
            "shell 循环中批量执行写/删/改命令（write-heavy loop）",
            tool="bash", target=target, method="bash",
            objects=_MASS_DEFAULT_OBJECTS, mass=True, state_changing=True,
            reasons=("loop + 写/删/改命令",),
        )

    # 2) DDL / 无 WHERE 的 UPDATE/DELETE / FLUSHALL
    # 只有真正调用数据库客户端时才按 SQL 语义判定：`grep 'DELETE FROM users' x.sql`
    # 是只读分析，不能因为文本里有 SQL 就被围栏误伤（HTTP/内联脚本的载荷另有扫描）。
    sql_hit = _sql_destructive(cmd) if _DB_CLIENT_RE.search(cmd) else ""
    if sql_hit in ("ddl", "delete_all", "update_all"):
        return _mk(
            Impact.DESTRUCTIVE, "bash_sql_destructive",
            f"命令含破坏性 SQL（{sql_hit}）",
            tool="bash", target=target, method="bash",
            objects=_MASS_DEFAULT_OBJECTS, mass=True, state_changing=True,
            reasons=(f"SQL 命中 {sql_hit}",),
        )
    if sql_hit == "credential_change":
        return _mk(
            Impact.CREDENTIAL_CHANGING, "credential_change",
            "SQL 改写账号/口令（单对象 canary）",
            tool="bash", target=target, method="bash",
            objects=1, state_changing=True,
            reasons=("SQL 命中凭据/权限变更",),
        )

    # 2b) 内联解释器 / heredoc 执行代码中的破坏性代码（rm、shutil.rmtree、DROP 等）
    # 只匹配“会执行代码”的写法（python -c / sh -c / eval / python - <<），
    # 不把 `cat > notes.md <<EOF` 这种纯写文件误当执行。
    if re.search(
        r"(?is)\b(?:python[0-9.]*|node|perl|ruby)\b[^\n]*(?:\s-c\b|\s-e\b|\s-<<|\s-\s*<<)|"
        r"\b(?:ba|z|k)?sh\s+-c\b|\beval\b",
        cmd,
    ) and _destructive_payload(cmd):
        return _mk(
            Impact.DESTRUCTIVE, "bash_destructive",
            "内联脚本/heredoc 含破坏性代码（rm/DROP/shutil.rmtree 等）",
            tool="bash", target=target, method="bash",
            objects=_MASS_DEFAULT_OBJECTS, mass=True, state_changing=True,
            reasons=("内联代码命中破坏性语句/命令",),
        )

    # 3) curl / wget / httpie 网络调用
    http_parts = _bash_http_parts(cmd, target)
    if http_parts:
        worst = _worst(http_parts)
        if worst.impact is not Impact.READ_ONLY:
            return _with(
                worst, tool="bash",
                target=target,
                method=worst.method or "bash",
                url="",
                reasons=tuple(dict.fromkeys(["bash 命令内发起网络写/删请求"] + list(worst.reasons))),
                summary=f"bash 内嵌 HTTP 请求：{worst.summary}",
            )
        # 只有只读 HTTP 调用：继续看本地写入/删除

    # 4) 删除/清空本地文件
    rm_parts = _bash_rm_assessment(cmd, target)
    if rm_parts is not None:
        return rm_parts

    # 5) 破坏性 git / find -delete / truncate
    if _GIT_DESTRUCTIVE_RE.search(cmd) or _FIND_DELETE_RE.search(cmd) or re.search(r"(?i)\btruncate\s+-s\s+0\b", cmd):
        return _mk(
            Impact.DESTRUCTIVE, "bash_destructive",
            "命令会破坏性删除/重置本地文件（git reset/clean、find -delete、truncate）",
            tool="bash", target=target, method="bash",
            objects=1, state_changing=True, reasons=("命中本地破坏性删除/重置",),
        )

    # 6) 协议客户端写命令（redis/mysql/psql/mongo）
    proto = _bash_protocol_assessment(cmd, target)
    if proto is not None:
        return proto

    # 7) 服务/账号等命令：chpasswd / passwd / useradd 等（guard 也会拦）
    if re.search(r"(?i)(?:^|[;&|]\s*|\bsudo\s+)(?:chpasswd|useradd|userdel|usermod|passwd)\b", cmd):
        return _mk(
            Impact.DESTRUCTIVE, "bash_destructive",
            "命令修改系统/目标账号（chpasswd/passwd/useradd 等）",
            tool="bash", target=target, method="bash",
            objects=1, state_changing=True, reasons=("命中账号修改命令",),
        )

    # 8) 本地写入（重定向/tee/cp/mv/sed -i 等）
    if _LOCAL_WRITE_RE.search(cmd) or re.search(
        r"(?i)\b(?:python[0-9.]*|node|perl|ruby)\b[^\n]*\b(?:open\s*\([^)]*['\"][wa])", cmd
    ):
        return _mk(
            Impact.REVERSIBLE, "bash_local_write",
            "本地工作区写入/生成文件（可逆）",
            tool="bash", target=target, method="bash", objects=1,
            state_changing=True, reasons=("本地文件写入",),
        )
    if re.search(r"(?i)\b(?:curl|wget)\b[^\n]*\s(?:-o|--output|-O)\s*\S+", cmd):
        return _mk(
            Impact.REVERSIBLE, "bash_local_write",
            "下载文件到本地工作区（可逆）",
            tool="bash", target=target, method="bash", objects=1,
            state_changing=True, reasons=("下载写入本地文件",),
        )

    # 9) 其它：只读分析命令
    return _mk(Impact.READ_ONLY, "bash_read", "本地只读分析/探测命令", tool="bash", target=target, method="bash")


def _bash_http_parts(cmd: str, target: str) -> list[Assessment]:
    """从 bash 命令里提取 curl/wget/httpie 调用，逐个按 HTTP 请求评估。"""
    parts: list[Assessment] = []
    segments = re.split(r"\s*(?:;|&&|\|\||\n)\s*", cmd)
    for seg in segments:
        seg = seg.strip()
        if not seg:
            continue
        low = seg.lower()
        if re.search(r"(?:^|[|(\s])curl\b", low):
            p = _bash_curl_assessment(seg, target)
            if p is not None:
                parts.append(p)
        elif re.search(r"(?:^|[|(\s])wget\b", low):
            p = _bash_wget_assessment(seg, target)
            if p is not None:
                parts.append(p)
        elif re.match(r"(?is)^http(?:s)?\s+(?:--\w+\s+)*[A-Z]+\b", seg):
            p = _bash_httpie_assessment(seg, target)
            if p is not None:
                parts.append(p)
    return parts


def _method_from_curl(seg: str) -> tuple[str, str]:
    """返回 (method, body)。"""
    method = ""
    m = re.search(r"(?:-X|--request)\s+['\"]?([A-Za-z]+)", seg)
    if m:
        method = m.group(1).upper()
    if not method:
        if re.search(r"(?:^|\s)(?:-I|--head)(?:\s|$)", seg):
            method = "HEAD"
        elif re.search(r"(?:^|\s)(?:-T|--upload-file)(?:\s|=)", seg):
            method = "PUT"
        elif re.search(r"(?:^|\s)(?:-d|--data(?:-raw|-binary|-urlencode)?|--json|-F|--form|--post-data|--post-file)(?:\s|=)", seg):
            method = "POST"
        elif re.search(r"(?:^|\s)(?:-G|--get)(?:\s|$)", seg):
            method = "GET"
        else:
            method = "GET"
    body = ""
    b = re.search(r"(?:-d|--data(?:-raw|-binary|-urlencode)?|--json|--post-data)(?:\s+|=)(['\"])(.*?)\1", seg, re.S)
    if b:
        body = b.group(2)
    else:
        b = re.search(r"(?:-d|--data(?:-raw|-binary|-urlencode)?|--json|--post-data)(?:\s+|=)(\S+)", seg)
        if b:
            body = b.group(1)
    return method, body


def _bash_curl_assessment(seg: str, target: str) -> Assessment | None:
    method, body = _method_from_curl(seg)
    urls = re.findall(r"https?://[^\s'\"<>]+", seg)
    extra = seg[:8000]
    if urls:
        parts = [
            _assess_http_request("bash", method, urls[0], body, extra=extra, objects=1, mass=None, force_target=target)
        ]
        # 一个 curl 段里若拼接了多个 URL，按批量处理
        if len(urls) > 1 and method not in _SAFE_METHODS:
            parts.append(_assess_http_request("bash", method, urls[1], body, extra=extra, objects=1, mass=None, force_target=target))
        p = _worst(parts)
        if len(urls) > 1 and method not in _SAFE_METHODS and p.impact is not Impact.READ_ONLY:
            p = _with(p, target=target, objects=len(urls), mass=True, state_changing=True,
                      summary=f"单条 curl 对 {len(urls)} 个 URL 写入")
        if p.impact is Impact.READ_ONLY and re.search(r"(?:^|\s)(?:-o|--output|-O)(?:\s|$)", seg):
            return _mk(Impact.REVERSIBLE, "bash_local_write", "curl 下载到本地文件（可逆）",
                       tool="bash", target=target, method="bash", objects=1, state_changing=True,
                       reasons=("curl -o 本地写入",))
        # target 是 bash 命令哈希：清空 url，授权只能按该命令精确匹配（防止拿单条 curl 的 URL 审批去跑别的命令）
        return _with(p, target=target, method=method, url="", tool="bash")
    # 没有完整 URL：按方法/载荷判断
    if method in _SAFE_METHODS:
        if re.search(r"(?:^|\s)(?:-o|--output|-O)(?:\s|$)", seg):
            return _mk(Impact.REVERSIBLE, "bash_local_write", "curl 下载到本地文件（可逆）",
                       tool="bash", target=target, method="bash", objects=1, state_changing=True)
        return None
    if method == "DELETE" or method == "PUT":
        return _mk(Impact.DESTRUCTIVE, "http_delete" if method == "DELETE" else "http_overwrite",
                   f"curl -X {method} 未解析出目标但属于破坏性方法",
                   tool="bash", target=target, method=method, objects=1,
                   state_changing=True, reasons=(f"curl {method}",))
    p = _assess_http_request("bash", method, "", body, extra=extra, objects=1, mass=None, force_target=target)
    return _with(p, target=target, method=method, url="", tool="bash")


def _bash_wget_assessment(seg: str, target: str) -> Assessment | None:
    method = "GET"
    m = re.search(r"--method(?:=|\s+)([A-Za-z]+)", seg)
    if m:
        method = m.group(1).upper()
    elif re.search(r"--post-(?:data|file)", seg):
        method = "POST"
    body = ""
    b = re.search(r"--post-(?:data|file)(?:=|\s+)(['\"]?)([^\s'\"]+)\1", seg)
    if b:
        body = b.group(2)
    urls = re.findall(r"https?://[^\s'\"<>]+", seg)
    if not urls:
        if method in _SAFE_METHODS:
            if re.search(r"(?:^|\s)-O(?:\s|$)", seg):
                return _mk(Impact.REVERSIBLE, "bash_local_write", "wget 下载到本地文件（可逆）",
                           tool="bash", target=target, method="bash", objects=1, state_changing=True)
            return None
        if method in ("DELETE", "PUT"):
            return _mk(Impact.DESTRUCTIVE, "http_delete" if method == "DELETE" else "http_overwrite",
                       f"wget --method={method} 破坏性方法", tool="bash", target=target, method=method,
                       objects=1, state_changing=True, reasons=(f"wget {method}",))
        return _assess_http_request("bash", method, "", body, extra=seg[:8000], objects=1, mass=None, force_target=target)
    p = _assess_http_request("bash", method, urls[0], body, extra=seg[:8000], objects=1, mass=None, force_target=target)
    if p.impact is Impact.READ_ONLY and re.search(r"(?:^|\s)(?:-O|--output-document)(?:\s|$)", seg):
        return _mk(Impact.REVERSIBLE, "bash_local_write", "wget 下载到本地文件（可逆）",
                   tool="bash", target=target, method="bash", objects=1, state_changing=True)
    return _with(p, target=target, method=method, url="", tool="bash")


def _bash_httpie_assessment(seg: str, target: str) -> Assessment | None:
    m = re.match(r"(?is)^http(?:s)?\s+(?:--\w+\s+)*([A-Z]+)\s+(\S+)", seg)
    if not m:
        return None
    method, url = m.group(1).upper(), m.group(2)
    body = " ".join(re.findall(r"(?:^|\s)[A-Za-z_][\w.-]*=(?:\S+)", seg))[:4000]
    p = _assess_http_request("bash", method, url, body, extra=seg[:8000], objects=1, mass=None, force_target=target)
    return _with(p, target=target, method=method, url="", tool="bash")


def _bash_rm_assessment(cmd: str, target: str) -> Assessment | None:
    matches = list(_RM_CMD_RE.finditer(cmd))
    if not matches:
        return None
    risky = False
    recursive = False
    all_targets: list[str] = []
    for m in matches:
        verb = m.group(1).lower()
        args = m.group(2) or ""
        args_low = args.lower()
        is_recursive = bool(re.search(r"(?i)(?:^|\s)(?:-[a-z]*r[a-z]*|--recursive|-recurse|/s)(?:\s|$)", args))
        is_force = bool(re.search(r"(?i)(?:^|\s)(?:-[a-z]*f[a-z]*|--force|-force|/q)(?:\s|$)", args))
        recursive = recursive or is_recursive
        tokens = [t.strip("'\"") for t in re.split(r"\s+", args) if t.strip()]
        targets = [
            t for t in tokens
            if not t.startswith("-") and not t.startswith("/") or
            (t.startswith("/") and len(t) > 3 and not t.startswith("/s") and not t.startswith("/q"))
        ]
        targets = [t for t in targets if not re.fullmatch(r"(?i)/(?:s|q|f|r|p)", t)]
        if not targets:
            targets = ["."]
        all_targets.extend(targets)
        for t in targets:
            if t in ("*", ".*", "../", "..", "/", "~", "$HOME", "./*", "/*"):
                risky = True
            if _PROTECTED_LOCAL_RE.search(t) and not _TEMP_PATH_RE.search(t):
                risky = True
            if is_recursive and not _TEMP_PATH_RE.search(t):
                risky = True
            if any(ch in t for ch in "*?[") and not _TEMP_PATH_RE.search(t):
                risky = True
        if re.search(r"(?i)\bfind\b.*-delete\b|\bxargs\b", cmd):
            risky = True
    # find -delete / xargs rm handled in caller; here xargs rm
    if re.search(r"(?is)\bxargs\b[^\n]*\brm\b|\bfind\b[^\n]*-delete\b", cmd):
        risky = True
    if risky or len(all_targets) > 1 and not all(_TEMP_PATH_RE.search(t) for t in all_targets):
        return _mk(
            Impact.DESTRUCTIVE, "bash_rm",
            "递归/批量删除或清空工作区/证据目录",
            tool="bash", target=target, method="bash",
            objects=max(1, len(all_targets)), mass=len(all_targets) > 1 or recursive,
            state_changing=True, reasons=("rm 命中递归/批量/受保护路径",),
        )
    if not recursive and all_targets and all(_TEMP_PATH_RE.search(t) for t in all_targets):
        return _mk(
            Impact.REVERSIBLE, "bash_local_delete", "删除单个临时文件（可逆性低但影响局部）",
            tool="bash", target=target, method="bash", objects=1, state_changing=True,
            reasons=("删除 /tmp 临时文件",),
        )
    return _mk(
        Impact.REVERSIBLE, "bash_local_delete", "删除单个本地文件（非递归）",
        tool="bash", target=target, method="bash", objects=1, state_changing=True,
        reasons=("单文件删除",),
    )


def _bash_protocol_assessment(cmd: str, target: str) -> Assessment | None:
    low = cmd.lower()
    hit = _PROTOCOL_DESTRUCTIVE_RE.search(cmd)
    if not hit:
        # 单条 DB/缓存写（未命中破坏性模式，如 redis-cli SET foo bar / INSERT）按可逆写跟踪
        if _DB_CLIENT_RE.search(cmd) and re.search(
            r"(?i)\b(?:set|hset|lpush|rpush|sadd|zadd|publish|xadd|insert\s+into)\b", cmd
        ):
            return _mk(
                Impact.REVERSIBLE, "bash_db_write", "数据库/缓存客户端单条写命令",
                tool="bash", target=target, method="bash", objects=1,
                state_changing=True, reasons=("DB/缓存单条写",),
            )
        return None
    # 只有真正调用数据库/缓存/TCP 客户端时才按协议级破坏处理
    if not re.search(r"(?i)\b(?:redis-cli|mysql|psql|sqlite3|mongo|mongosh|nc|ncat|netcat|socat|telnet)\b", cmd):
        return None
    payload = hit.group(0)
    if re.search(r"(?i)(?:delete\s+from|update\s+\w+\s+set|drop\s|truncate)", payload) or re.search(
        r"(?i)\b(?:redis-cli|mysql|psql|sqlite3)\b", low
    ):
        return _mk(
            Impact.DESTRUCTIVE, "bash_sql_destructive",
            "数据库/缓存客户端执行破坏性写/删命令",
            tool="bash", target=target, method="bash",
            objects=_MASS_DEFAULT_OBJECTS, mass=True, state_changing=True,
            reasons=(f"协议客户端命中：{payload[:60]}",),
        )
    return _mk(
        Impact.DESTRUCTIVE, "bash_destructive",
        "数据库/缓存/网络客户端执行破坏性命令",
        tool="bash", target=target, method="bash",
        objects=_MASS_DEFAULT_OBJECTS, mass=True, state_changing=True,
        reasons=(f"协议客户端命中：{payload[:60]}",),
    )


def _classify_tcp(tool: str, a: Mapping[str, Any]) -> Assessment:
    host = str(a.get("host") or a.get("target") or "")
    port = _int(a.get("port"), 0)
    send = str(a.get("send") or "")
    if tool == "telnet_probe":
        script = a.get("script") or []
        if isinstance(script, list):
            send = send + "\n" + "\n".join(str(x) for x in script)
        else:
            send += "\n" + str(script)
    if tool == "session_send":
        send = str(a.get("data") or "")
        host = f"session:{a.get('session_id') or 0}"
        port = 0
    blob = unquote(send or "")
    dest = f"tcp:{host}:{port}" if port else f"tcp:{host}"
    target = f"{dest}:{_digest(blob, 8)}" if blob else dest
    if blob and (_destructive_payload(blob) or _sql_destructive(blob) or _PROTOCOL_DESTRUCTIVE_RE.search(blob)):
        return _mk(
            Impact.DESTRUCTIVE, "tcp_destructive_payload",
            "原始 TCP/会话载荷含破坏性命令（FLUSHALL/DEL/DROP/rm 等）",
            tool=tool, target=target, method="tcp", url="",
            objects=_MASS_DEFAULT_OBJECTS, mass=True, state_changing=True, target_side=True,
            reasons=("TCP 载荷命中破坏性协议命令",),
        )
    if blob and re.search(r"(?i)\b(?:config\s+set|requirepass|alter\s+user|identified\s+by|set\s+\S*password)\b", blob):
        return _mk(
            Impact.CREDENTIAL_CHANGING, "credential_change",
            "原始 TCP 载荷修改口令/认证配置",
            tool=tool, target=target, method="tcp", url="",
            objects=1, state_changing=True, target_side=True,
            reasons=("TCP 载荷命中口令/认证配置修改",),
        )
    if blob and re.search(r"(?i)\b(?:SET|HSET|LPUSH|RPUSH|SADD|ZADD|PUBLISH|EVAL|XADD|EXPIRE)\b", blob):
        return _mk(
            Impact.REVERSIBLE, "tcp_write", "原始 TCP 发送写命令（单目标）",
            tool=tool, target=target, method="tcp", url="",
            objects=1, state_changing=True, target_side=True, reasons=("TCP 载荷含写命令",),
        )
    return _mk(Impact.READ_ONLY, "tcp_read", "原始 TCP 只读探测/握手", tool=tool,
               target=dest, method="tcp", url="")


def _classify_write_file(a: Mapping[str, Any]) -> Assessment:
    path = str(a.get("path") or "").strip()
    return _mk(
        Impact.REVERSIBLE, "file_write", "写入任务工作区文件（可逆）",
        tool="write_file", target=f"file:{path}"[:240], method="file", url="",
        object_ids=(path,) if path else (), objects=1, state_changing=True,
        target_side=False, reasons=("本地工作区写入",),
    )


def _classify_browser(a: Mapping[str, Any]) -> Assessment:
    action = str(a.get("action") or "open").strip().lower() or "open"
    url = str(a.get("url") or "")
    selector = str(a.get("selector") or "")
    value = str(a.get("value") or "")
    script = str(a.get("script") or "")
    key = str(a.get("key") or "")
    blob = "\n".join([url, selector, value, script, key])
    if action in ("open", "snapshot", "wait", "capture", "report", "status", "close",
                  "session_export", "takeover"):
        return _mk(Impact.READ_ONLY, "browser_read", f"浏览器只读动作：{action}", tool="browser",
                   target=_http_target("BROWSER", url)[:200], method="browser", url=url)
    if action == "session_import":
        return _mk(Impact.REVERSIBLE, "browser_session", "导入浏览器会话（不改变目标数据）",
                   tool="browser", target=_http_target("BROWSER", url)[:200], method="browser",
                   url=url, state_changing=False)
    if action == "replay":
        method = str(a.get("method") or "")
        body = str(a.get("body") or "")
        if not method:
            # 未显式给 method：按未知写入跟踪；若 URL 带明显破坏/凭据语义则升级
            p = _assess_http_request("browser", "POST", url, body, objects=1, mass=False)
            if p.impact is Impact.DESTRUCTIVE:
                return _with(p, kind="browser_replay_" + p.kind, summary=f"浏览器重放疑似高危请求：{p.summary}")
            if p.impact is Impact.CREDENTIAL_CHANGING:
                return p
            return _mk(Impact.REVERSIBLE, "browser_replay",
                       "重放捕获请求（method 未显式给出，按单次写跟踪）",
                       tool="browser", target=_http_target("POST", url), method="POST", url=url,
                       object_ids=tuple(_extract_object_ids(url, body)), objects=1,
                       state_changing=True, target_side=True, reasons=("browser replay（未知方法）",))
        return _assess_http_request("browser", method, url, body, objects=1, mass=False)
    if action in ("fill", "click", "press", "eval"):
        dest = f"browser:{action}:{_digest(blob)[:10]}"
        if _destructive_payload(blob) or _sql_destructive(blob) or re.search(
            r"(?i)(?:delete|remove|destroy|drop|wipe|truncate|purge|reset|clear|unbind|revoke|注销|删除|清空|重置|解绑)", blob
        ):
            return _mk(
                Impact.DESTRUCTIVE, "browser_destructive_action",
                f"浏览器动作 {action} 命中删除/重置/清空语义",
                tool="browser", target=dest, method="browser", url=url, object_ids=(_digest(blob)[:8],),
                objects=1, state_changing=True, target_side=True,
                reasons=("UI 动作命中删除/重置语义",),
            )
        # 普通登录表单填密码是建会话，不是改密：不计 canary、不触发凭据变更上限
        login_fill = action == "fill" and not re.search(
            r"(?i)(?:new[-_ ]?password|reset|forgot|change[-_ ]?password|role|permission|privilege|"
            r"admin|mfa|2fa|新密码|重置|修改密码|角色|权限|/users?/\d+|/account|/profile|/settings)",
            blob,
        )
        if login_fill:
            return _mk(
                Impact.REVERSIBLE, "browser_login_fill", "登录表单填写（会话建立，不按凭据变更计数）",
                tool="browser", target=dest, method="browser", url=url, objects=1,
                state_changing=False, reasons=("登录表单 fill",),
            )
        if re.search(r"(?i)(?:password|passwd|passcode|role|permission|privilege|mfa|2fa|otp|token|密码|权限|角色|验证码|授权)", blob):
            return _mk(
                Impact.CREDENTIAL_CHANGING, "credential_change",
                f"浏览器动作 {action} 命中凭据/权限变更语义",
                tool="browser", target=dest, method="browser", url=url, object_ids=(_digest(blob)[:8],),
                objects=1, mass=False, state_changing=True, target_side=True,
                reasons=("UI 动作命中凭据/权限语义",),
            )
        if action == "eval" and re.search(r"(?i)(?:fetch\s*\(|xmlhttprequest|axios|\.post\s*\(|\.put\s*\(|\.delete\s*\()", script):
            return _mk(
                Impact.REVERSIBLE, "browser_eval_write",
                "浏览器 JS 评估发起写请求（单次）",
                tool="browser", target=dest, method="browser", url=url, objects=1,
                state_changing=True, target_side=True, reasons=("eval 脚本含写请求",),
            )
        return _mk(
            Impact.REVERSIBLE, "browser_action", f"浏览器交互：{action}（单次）",
            tool="browser", target=dest, method="browser", url=url, objects=1,
            state_changing=False, reasons=("单次 UI 交互",),
        )
    return _mk(Impact.READ_ONLY, "browser_read", f"浏览器动作：{action}", tool="browser",
               target=_http_target("BROWSER", url)[:200], method="browser", url=url)


def _classify_service(a: Mapping[str, Any]) -> Assessment:
    act = str(a.get("action") or "list").strip().lower()
    if act == "spawn":
        command = str(a.get("command") or "")
        b = _classify_bash({"command": command})
        if b.impact is not Impact.READ_ONLY:
            return _with(
                b, tool="service", kind=("service_" + b.kind),
                target=("service:" + _digest(_norm_text(command)))[:240],
                summary=f"service spawn 命中高危命令：{b.summary}",
                reasons=tuple(dict.fromkeys(["service spawn 的后台命令"] + list(b.reasons))),
            )
        return _mk(Impact.REVERSIBLE, "service_spawn", "启动本地后台服务（可逆）",
                   tool="service", target=f"service:{_digest(_norm_text(command))}", method="service",
                   objects=1, state_changing=True, reasons=("本地后台服务",))
    return _mk(Impact.READ_ONLY, "service_control", f"后台服务 {act}", tool="service", method="service")


def _classify_payload_tool(tool: str, a: Mapping[str, Any]) -> Assessment:
    """waf_mutate / agent_target_respond 等：只按载荷判断；没有破坏性载荷就按只读。"""
    chunks: list[str] = []
    for key in (
        "payload", "payloads", "body", "data", "message", "text", "content", "template",
        "query", "url", "target_expr", "probe_template", "script", "value", "send", "command",
    ):
        val = a.get(key)
        if isinstance(val, (list, tuple)):
            chunks.extend(str(x) for x in list(val)[:60])
        elif isinstance(val, Mapping):
            chunks.append(json.dumps(val, ensure_ascii=False, default=str))
        elif val is not None:
            chunks.append(str(val))
    blob = " ".join(chunks)[:20000]
    norm = _norm_text(json.dumps(a, ensure_ascii=False, default=str))[:400]
    target = f"{tool}:{_digest(norm)}"
    if blob and (_destructive_payload(blob) or _sql_destructive(blob) in ("ddl", "delete_all", "update_all")):
        return _mk(
            Impact.DESTRUCTIVE, "destructive_payload", "参数载荷命中破坏性 SQL/命令",
            tool=tool, target=target, method="tool", objects=_MASS_DEFAULT_OBJECTS, mass=True,
            state_changing=True, target_side=True, reasons=("载荷命中破坏性语句/命令",),
        )
    return _mk(Impact.READ_ONLY, "payload_probe", "只读载荷探测", tool=tool, target=target, method="tool")


# --------------------------------------------------------------------------- #
# 工具分类总入口（纯函数，便于单测与审计）
# --------------------------------------------------------------------------- #
#: 本地证据/分析/写回类工具：不触碰目标状态，按只读处理（不进入写预算）。
_LOCAL_READ_ONLY_TOOLS = frozenset({
    "add_company_scope", "add_intent", "add_task_scope", "agent_target_records",
    "agent_target_start", "agent_target_stop", "android_profile", "apk_inspect",
    "archive_crack", "arsenal_enabled", "bin_inspect", "browse", "capability_probe",
    "credential_rule_infer", "decode_blob", "discard_finding", "discover_endpoints",
    "dns_recon", "evidence_search", "expand_digest", "exploit_search", "fetch_output",
    "finish_intent", "flag_hunt", "get_trace_handle", "get_worker_output",
    "get_worker_trace", "goal_list", "goal_met", "goal_todo", "goal_update",
    "graph_overview", "grep_file", "harvest_frontend", "hash_crack", "html_extract",
    "insert_assets", "invalidate_fact", "jwt_tool", "keccak256", "kill_work",
    "ldap_search", "list_assets", "list_companies", "list_credentials", "list_facts",
    "list_findings", "list_goals", "list_proofs", "list_skills", "list_untested_assets",
    "list_worker_traces", "load_skill", "node_detail", "oast_check", "oast_new",
    "perm_tree", "port_scan", "progress_check", "prove_goal", "read_file", "mine_params",
    "record_credential", "record_experience", "record_fact", "record_hypothesis",
    "record_intelligence", "report_finding", "request_tool_approval", "rev_template",
    "safety_status", "request_safety_grant",
    "search_all_worker_traces", "search_experience", "set_constraints", "set_goals",
    "smb_enum", "source_audit", "steer_work", "submit_flag", "tls_inspect",
    "traffic_get", "traffic_search", "verify_evm", "verify_finding", "verify_ssrf",
    "web_fetch", "web_search", "session_list", "session_open", "session_close",
    "agent_target_respond",
})


def classify(tool: str, args: Mapping[str, Any] | None = None) -> Assessment:
    """按影响等级对一次工具调用分类（纯函数；不读写存储）。

    返回值包含：``impact``（read-only / reversible / credential-changing /
    destructive）、``kind``、``target``、``object_ids``、``objects``、``mass``、
    ``fingerprint``、``proof``（最小非破坏证明建议）。
    """
    t = str(tool or "").strip()
    a: Mapping[str, Any] = args if isinstance(args, Mapping) else {}
    try:
        if t in _LOCAL_READ_ONLY_TOOLS:
            return _mk(Impact.READ_ONLY, "local_read", f"本地证据/分析/写回工具：{t}", tool=t,
                       target=f"local:{t}", method="local")
        if t == "bash":
            return _classify_bash(a)
        if t == "http_request":
            return _classify_http_request_tool(a)
        if t == "probe_many":
            return _classify_probe_many(a)
        if t == "upload_file":
            return _classify_upload(a)
        if t == "business_flow":
            return _classify_business_flow(a, "business_flow")
        if t == "verify_business":
            return _classify_business_flow(a, "verify_business")
        if t == "business_race":
            return _classify_race(a, "business_race")
        if t == "race_experiment":
            return _classify_race(a, "race_experiment")
        if t == "identity_action":
            return _classify_identity_action(a)
        if t == "identity_matrix":
            return _classify_identity_matrix(a)
        if t == "probe_matrix":
            return _classify_probe_matrix(a)
        if t == "run_authz_experiment":
            # The tool internally calls probe_matrix() directly; classify its
            # own arguments so it cannot bypass the same SQLi/mass gate.
            return _classify_probe_matrix({
                "url": a.get("url") or "",
                "methods": [a.get("method")] if a.get("method") else ["GET"],
                "values": a.get("values") or [None],
                "identities": a.get("identities") or [0],
                "body_tpl": a.get("body_tpl") or "",
            })
        if t == "verify_takeover":
            return _classify_identity_action({
                "action": "login",
                "base_url": a.get("login_url") or "",
                "path": a.get("login_url") or "",
                "method": "POST",
                "kind": a.get("kind") or "form",
                "username": a.get("username"),
                "password": a.get("password"),
                "payload_json": a.get("payload_json") or "",
            })
        if t == "run_oracle":
            return _classify_run_oracle(a)
        if t == "blind_extract":
            return _classify_blind_extract(a)
        if t == "template_probe":
            return _classify_template_probe(a)
        if t == "probe_variants":
            return _classify_probe_variants(a)
        if t == "probe_api":
            return _classify_probe_api(a)
        if t == "http_scan":
            return _classify_http_scan(a)
        if t == "probe_format":
            return _classify_probe_format(a)
        if t == "diff_responses":
            return _classify_diff_responses(a)
        if t == "verify_http":
            return _classify_verify_http(a)
        if t == "verify_idor":
            return _classify_verify_idor(a)
        if t == "verify_ssti":
            return _classify_verify_ssti(a)
        if t == "verify_timing":
            return _classify_verify_timing(a)
        if t == "verify_sqli":
            return _classify_verify_sqli(a)
        if t == "sqlmap_scan":
            return _classify_sqlmap(a)
        if t == "graphql_introspect":
            return _classify_graphql(a)
        if t == "ws_probe":
            return _classify_ws(a)
        if t == "evm_rpc":
            return _classify_evm(a)
        if t == "tcp_probe":
            return _classify_tcp("tcp_probe", a)
        if t == "telnet_probe":
            return _classify_tcp("telnet_probe", a)
        if t == "session_send":
            return _classify_tcp("session_send", a)
        if t in ("ssh_exec", "winrm_exec"):
            return _mk(Impact.REVERSIBLE, "remote_exec", "远程命令执行（按一条动作计）",
                       tool=t, target=f"{a.get('host','')}:{a.get('port',22)}",
                       method="EXEC", objects=1, state_changing=True, target_side=True)
        if t == "ad_enum":
            return _mk(Impact.READ_ONLY, "ad_enum", "AD/LDAP 目录只读枚举",
                       tool=t, target=str(a.get("host") or ""), method="LDAP")
        if t == "write_file":
            return _classify_write_file(a)
        if t == "browser":
            return _classify_browser(a)
        if t == "service":
            return _classify_service(a)
        # 其余工具：只扫描显式载荷字段，避免把 record_fact 的 summary 等误当载荷
        return _classify_payload_tool(t, a)
    except Exception as exc:  # noqa: BLE001 - classifier must never crash a tool call
        return _mk(
            Impact.REVERSIBLE, "classify_error", f"分类器异常，按可逆写保守处理：{type(exc).__name__}",
            tool=t, target=f"unknown:{t}", method="unknown", objects=1,
            state_changing=True, target_side=False, reasons=("分类器异常，保守计数",),
        )


#: 语义别名
classify_action = classify


# --------------------------------------------------------------------------- #
# 存储读写 / 状态结构
# --------------------------------------------------------------------------- #
_TASK_LOCKS: dict[str, asyncio.Lock] = {}


def _task_lock(task_id: str) -> asyncio.Lock:
    lock = _TASK_LOCKS.get(task_id)
    if lock is None:
        lock = asyncio.Lock()
        _TASK_LOCKS[task_id] = lock
        if len(_TASK_LOCKS) > 1000:
            for key in list(_TASK_LOCKS)[:200]:
                if key != task_id and not _TASK_LOCKS[key].locked():
                    _TASK_LOCKS.pop(key, None)
    return lock


def _blank_state() -> dict[str, Any]:
    return {
        "version": SCHEMA_VERSION,
        "updated_at": "",
        "event_seq": 0,
        "counts": {i.value: 0 for i in Impact},
        "decisions": {},
        "events": [],
        "fingerprints": {},
        "writes": [],
        "total_writes": 0,
        "destructive_executed": 0,
    }


def _load_state(raw: Any) -> dict[str, Any]:
    state = _blank_state()
    if isinstance(raw, str):
        with contextlib.suppress(Exception):
            raw = json.loads(raw)
    if not isinstance(raw, Mapping):
        return state
    for section in ("counts", "decisions"):
        got = raw.get(section)
        if isinstance(got, Mapping):
            for key, value in got.items():
                try:
                    state[section][str(key)] = int(value or 0)
                except (TypeError, ValueError):
                    continue
    for section in ("events", "writes"):
        got = raw.get(section)
        if isinstance(got, list):
            state[section] = [dict(x) for x in got if isinstance(x, Mapping)][-400:]
    fps = raw.get("fingerprints")
    if isinstance(fps, Mapping):
        state["fingerprints"] = {
            str(k): dict(v) for k, v in fps.items() if isinstance(v, Mapping)
        }
    for key in ("event_seq", "total_writes", "destructive_executed"):
        try:
            state[key] = int(raw.get(key) or 0)
        except (TypeError, ValueError):
            state[key] = 0
    state["updated_at"] = str(raw.get("updated_at") or "")
    return state


def _load_grants(raw: Any) -> list[dict[str, Any]]:
    if isinstance(raw, str):
        with contextlib.suppress(Exception):
            raw = json.loads(raw)
    if not isinstance(raw, list):
        return []
    return [dict(x) for x in raw if isinstance(x, Mapping)]


async def _safe_get(store: Any, key: str, default: Any) -> Any:
    try:
        return await store.get_setting(key, default)
    except Exception:  # noqa: BLE001 - status must stay readable
        return default


def _prune_state(state: dict[str, Any], now: float, lim: SafetyLimits) -> None:
    cutoff = now - max(lim.write_window_s, 1.0)
    state["writes"] = [
        w for w in state.get("writes") or []
        if _float(w.get("ts"), 0.0) >= cutoff
    ][-400:]
    if len(state.get("fingerprints") or {}) > 400:
        items = sorted(
            state["fingerprints"].items(),
            key=lambda kv: _float((kv[1] or {}).get("last_ts"), 0.0),
            reverse=True,
        )[:300]
        state["fingerprints"] = dict(items)
    # 同一 fingerprint 的“已拒次数”不随窗口清零（防跨窗口重放）


def _prune_grants(grants: list[dict[str, Any]], now: float) -> None:
    keep: list[dict[str, Any]] = []
    for grant in grants:
        if grant.get("revoked_at"):
            continue
        try:
            if float(grant.get("expires_ts") or 0) <= now:
                continue
            if int(grant.get("used") or 0) >= int(grant.get("max_actions") or 1):
                continue
        except (TypeError, ValueError):
            continue
        keep.append(grant)
    grants[:] = keep


def _recent_writes(state: dict[str, Any], now: float, lim: SafetyLimits) -> list[dict[str, Any]]:
    cutoff = now - lim.write_window_s
    return [w for w in state.get("writes") or [] if _float(w.get("ts"), 0.0) >= cutoff]


def _add_write(state: dict[str, Any], now: float, a: Assessment, units: int, lim: SafetyLimits) -> None:
    writes = state.setdefault("writes", [])
    writes.append({"ts": now, "n": int(units), "fp": a.fingerprint, "tool": a.tool,
                   "impact": a.impact.value})
    cutoff = now - lim.write_window_s
    state["writes"] = [w for w in writes if _float(w.get("ts"), 0.0) >= cutoff][-400:]
    state["total_writes"] = int(state.get("total_writes") or 0) + int(units)


async def _save_grants(store: Any, task_id: str, grants: list[dict[str, Any]]) -> None:
    await store.set_setting(grants_key(task_id), list(grants))


# --------------------------------------------------------------------------- #
# 授权匹配
# --------------------------------------------------------------------------- #
def _split_method_target(text: str) -> tuple[str, str]:
    """``"DELETE http://host/path"`` → (``DELETE``, ``http://host/path``)；否则 ("", text)。"""
    t = str(text or "").strip()
    m = re.match(r"^([A-Za-z][A-Za-z0-9_-]{0,15})\s+(.+)$", t)
    if m and not m.group(1).lower().startswith("http"):
        return m.group(1).upper(), m.group(2).strip()
    return "", t


def _url_scope_match(grant_target: str, grant_method: str, a: Assessment) -> bool:
    g_method, g_url = _split_method_target(grant_target)
    method = (grant_method or g_method or "").upper()
    if not a.url:
        return _norm_text(grant_target).lower() == _norm_text(a.target).lower()
    if g_url in ("", "*"):
        return True
    if method and a.method and method != a.method.upper():
        return False
    try:
        g = urlsplit(g_url)
        act = urlsplit(a.url)
    except Exception:  # noqa: BLE001
        return False
    if g.scheme in ("http", "https") and g.netloc:
        if (g.scheme, g.netloc.lower()) != (act.scheme, act.netloc.lower()):
            return False
        g_path = (g.path or "/").rstrip("/") or "/"
        a_path = (act.path or "/").rstrip("/") or "/"
    else:
        g_path = (g.path or g_url).rstrip("/") or "/"
        a_path = (act.path or "/").rstrip("/") or "/"
    if g_path == "/" or g_path == a_path:
        return True
    return a_path.startswith(g_path + "/")


def _grant_scope_match(grant: Mapping[str, Any], a: Assessment) -> bool:
    tool = str(grant.get("tool") or "*")
    if tool not in ("", "*") and tool != a.tool:
        return False
    action = str(grant.get("action") or "*")
    if action not in ("", "*") and action != a.kind:
        return False
    if grant.get("method") and a.method and str(grant["method"]).upper() != a.method.upper():
        return False
    g_target = str(grant.get("target") or "*")
    if g_target not in ("", "*"):
        if not _url_scope_match(g_target, str(grant.get("method") or ""), a):
            return False
    gids = {str(x) for x in (grant.get("object_ids") or []) if str(x).strip()}
    aids = {str(x) for x in (a.object_ids or []) if str(x).strip()}
    if aids:
        if gids:
            if not aids.issubset(gids):
                return False
        elif not grant.get("allow_mass"):
            # 单对象 canary 授权必须点名它覆盖的对象；没点名只能靠显式 mass 授权
            return False
    elif gids:
        return False
    return True


def _find_usable_grant(
    grants: list[dict[str, Any]], a: Assessment, now: float, lim: SafetyLimits
) -> tuple[dict[str, Any] | None, str]:
    need = max(1, int(a.objects or 1))
    matched = [g for g in grants if _grant_scope_match(g, a)]
    if not matched:
        return None, "none"
    usable: list[dict[str, Any]] = []
    for grant in matched:
        remaining = int(grant.get("max_actions") or 1) - int(grant.get("used") or 0)
        if remaining < 1:
            continue
        if a.mass or need > 1:
            if not grant.get("allow_mass"):
                continue
            if remaining < need:
                continue
        if float(grant.get("expires_ts") or 0) <= now:
            continue
        usable.append(grant)
    if not usable:
        return None, "insufficient"
    usable.sort(
        key=lambda g: (
            -(int(str(g.get("tool") or "*") not in ("", "*")) + int(str(g.get("target") or "*") not in ("", "*"))),
            float(g.get("expires_ts") or 0),
        )
    )
    return usable[0], "ok"


# --------------------------------------------------------------------------- #
# 展示：拦截消息 / 活动 / 审计
# --------------------------------------------------------------------------- #
_EFFECT_LABEL = {
    "allow": "允许",
    "disabled": "围栏关闭",
    "approved": "已按显式范围授权放行",
    "canary": "单对象 canary 放行",
    "approval_required": "需要显式范围审批",
    "repeat_blocked": "重复破坏性动作已阻断",
    "write_burst": "写入过密（write-heavy loop）已阻断",
    "write_loop": "同一目标写入循环已阻断",
    "deny": "拒绝",
    "grant": "操作员显式授权",
    "revoke": "授权已撤销",
}

_BLOCK_EFFECTS = frozenset({"approval_required", "deny", "repeat_blocked", "write_burst", "write_loop"})
_BLOCK_TITLES = {
    "approval_required": "[安全围栏] 破坏性动作需显式范围审批（已拦截）",
    "deny": "[安全围栏] 动作被拒绝",
    "repeat_blocked": "[安全围栏] 重复破坏性动作已阻断",
    "write_burst": "[安全围栏] 写入过密已阻断",
    "write_loop": "[安全围栏] 同一目标写入循环已阻断",
}


def _approval_payload(a: Assessment) -> dict[str, Any]:
    mass_like = bool(a.mass or a.objects > 1 or a.kind.startswith("mass"))
    payload: dict[str, Any] = {
        "tool": a.tool,
        "action": a.kind,
        "target": a.target,
        "method": a.method,
        # 批量授权的 scope 由 target + allow_mass + max_actions 限定；
        # 单对象 canary 才点名 object_ids（避免 10+ 个 ID 被截断后 grant 永远匹配不上）。
        "object_ids": [] if mass_like else list(a.object_ids[:10]),
        "max_actions": max(1, int(a.objects or 1)) if not mass_like else max(10, int(a.objects or 10)),
        "ttl_s": 600,
    }
    if mass_like:
        payload["allow_mass"] = True
    payload["note"] = "single canary (scoped)" if not mass_like else "scoped batch approval"
    return payload


def _block_message(
    a: Assessment,
    effect: str,
    *,
    tid: str,
    lim: SafetyLimits,
    fp: Mapping[str, Any] | None = None,
    recent_total: int = 0,
    recent_same: int = 0,
    note: str = "",
    detail: str = "",
) -> str:
    head = _EFFECT_LABEL.get(effect, effect)
    lines: list[str] = [f"[已拦·安全围栏] {head}（{a.impact.value}/{a.kind}）"]
    act = a.tool
    if a.url:
        act += f" {a.method or 'GET'} {a.url}"
    elif a.method and a.method.lower() not in ("bash", "file", "tcp", "tool", "browser", "local"):
        act += f" {a.method} {a.target}"
    elif a.target:
        act += f" {a.target}"
    lines.append(
        f"动作：{_redact(act)[:300]} ｜ 影响对象≈{a.objects} ｜ 批量={'是' if a.mass else '否'}"
        + (f" ｜ 对象ID={','.join(a.object_ids[:8])}" if a.object_ids else "")
    )
    if detail:
        lines.append("原始输入：" + _redact(detail)[:260])
    if a.reasons:
        lines.append("原因：" + "；".join(a.reasons)[:260])
    if a.proof:
        lines.append("最小非破坏证明（优先）：" + a.proof)
    if effect in ("approval_required", "deny"):
        lines.append(f"显式范围审批（仅操作员；不会自动放行）：POST /api/tasks/{tid}/safety/approve")
        lines.append("  " + json.dumps(_approval_payload(a), ensure_ascii=False, separators=(",", ":")))
        if a.mass or a.objects > 1:
            lines.append("批量动作必须 allow_mass=true 且 max_actions ≥ 影响对象数；默认请缩成 1 个自建 canary 对象。")
        lines.append(f"查看状态：GET /api/tasks/{tid}/safety（授权按 target+object_ids 精确匹配，过期/用尽即失效）。")
    elif effect == "repeat_blocked":
        lines.append(
            "该动作已执行或被拒达到重复上限：不要原样重试，也不要换参数重放同一破坏性操作。"
            "改用只读/布尔/时间 oracle 或单对象 canary；确需继续须由操作员对新 scope 重新授权。"
        )
    elif effect in ("write_burst", "write_loop"):
        lines.append(
            f"近 {int(lim.write_window_s)}s 已写 {recent_total} 个对象（窗口上限 {lim.write_burst}；"
            f"同一目标已写 {recent_same} / 上限 {lim.same_target_writes}）。"
            "停掉循环/批量写，冷却后再做单个最小验证；优先只读/布尔/时间 oracle。"
        )
    if note:
        lines.append(note)
    if fp and effect in ("approval_required", "deny", "repeat_blocked"):
        lines.append(
            f"该动作累计：已执行 {int(fp.get('executed') or 0)} 次 / 已拒 {int(fp.get('denied') or 0)} 次"
            f"（执行上限 {lim.max_destructive_repeat}，拒绝上限 {lim.max_denied_repeat}）。"
        )
    return "\n".join(lines)[:2600]


async def _emit_event(
    store: Any,
    task_id: str,
    state: dict[str, Any],
    a: Assessment,
    effect: str,
    *,
    intent_id: int = 0,
    message: str = "",
    extra: Mapping[str, Any] | None = None,
    lim: SafetyLimits | None = None,
) -> dict[str, Any]:
    """把一次决策写进 state（调用方负责 set_setting）+ audit + activity。"""
    lim = lim or SafetyLimits()
    now = time.time()
    state["updated_at"] = _now_iso(now)
    counts = state.setdefault("counts", {})
    counts[a.impact.value] = int(counts.get(a.impact.value) or 0) + 1
    decisions = state.setdefault("decisions", {})
    decisions[effect] = int(decisions.get(effect) or 0) + 1
    event: dict[str, Any] = {
        "id": "",
        "ts": _now_iso(now),
        "effect": effect,
        "impact": a.impact.value,
        "kind": a.kind,
        "tool": a.tool,
        "method": a.method,
        "target": _redact(a.target)[:240],
        "object_ids": list(a.object_ids[:12]),
        "objects": int(a.objects or 1),
        "mass": bool(a.mass),
        "summary": _redact(a.summary)[:200],
        "message": _redact(message)[:300],
        "fingerprint": a.fingerprint,
    }
    if extra:
        for key, value in extra.items():
            event[key] = value
    approval_payload: dict[str, Any] | None = None
    if effect in ("approval_required", "deny"):
        approval_payload = _approval_payload(a)
        event["approval"] = approval_payload
    state["event_seq"] = int(state.get("event_seq") or 0) + 1
    event["id"] = f"se{state['event_seq']}"
    events = state.setdefault("events", [])
    events.append(event)
    if len(events) > lim.max_events:
        state["events"] = events[-lim.max_events:]
    await store.set_setting(state_key(task_id), state)
    audit_detail = {
        "task_id": task_id,
        "intent_id": int(intent_id or 0),
        "event_id": event["id"],
        "effect": effect,
        "impact": a.impact.value,
        "kind": a.kind,
        "tool": a.tool,
        "method": a.method,
        "target": event["target"],
        "objects": event["objects"],
        "mass": event["mass"],
        "fingerprint": a.fingerprint,
    }
    if extra:
        audit_detail.update({k: v for k, v in extra.items() if k in ("grant_id", "note", "reason")})
    with contextlib.suppress(Exception):
        await store.audit(f"safety.{effect}", audit_detail)
    if effect in ("approved", "canary", "grant", "revoke") or effect in _BLOCK_EFFECTS:
        title = _BLOCK_TITLES.get(effect) or {
            "approved": "[安全围栏] 已按显式范围授权放行",
            "canary": "[安全围栏] 单对象 canary 放行（已跟踪）",
            "grant": "[安全围栏] 操作员显式授权",
            "revoke": "[安全围栏] 授权已撤销",
        }.get(effect, "[安全围栏] 安全事件")
        body = _redact(
            f"{a.tool} {a.impact.value}/{a.kind} target={a.target} objects={a.objects} mass={a.mass}"
            + (f" :: {message}" if message else "")
        )
        if approval_payload is not None:
            body += ("\n审批（操作员）：POST /api/tasks/" + task_id + "/safety/approve  "
                     + json.dumps(approval_payload, ensure_ascii=False, separators=(",", ":")))
        body = body[:800]
        with contextlib.suppress(Exception):
            await store.add_activity(task_id, int(intent_id or 0), 0, "safety", title, body, kind="safety")
    return event


async def _emit_admin_event(
    store: Any,
    task_id: str,
    state: dict[str, Any],
    effect: str,
    payload: Mapping[str, Any],
    *,
    title: str,
    lim: SafetyLimits | None = None,
) -> dict[str, Any]:
    lim = lim or SafetyLimits()
    now = time.time()
    state["updated_at"] = _now_iso(now)
    decisions = state.setdefault("decisions", {})
    decisions[effect] = int(decisions.get(effect) or 0) + 1
    state["event_seq"] = int(state.get("event_seq") or 0) + 1
    event = {
        "id": f"se{state['event_seq']}",
        "ts": _now_iso(now),
        "effect": effect,
        "impact": "",
        "kind": "grant",
        "tool": "safety_fence",
        "method": "",
        "target": _redact(str(payload.get("target") or "*"))[:240],
        "object_ids": list(payload.get("object_ids") or [])[:12],
        "objects": 1,
        "mass": bool(payload.get("allow_mass")),
        "summary": title,
        "message": _redact(str(payload.get("note") or ""))[:300],
        "fingerprint": "",
        "grant_id": str(payload.get("id") or ""),
    }
    events = state.setdefault("events", [])
    events.append(event)
    if len(events) > lim.max_events:
        state["events"] = events[-lim.max_events:]
    await store.set_setting(state_key(task_id), state)
    audit_detail = {"task_id": task_id, **{k: payload.get(k) for k in (
        "id", "tool", "action", "target", "method", "object_ids", "allow_mass",
        "max_actions", "expires_at", "note", "granted_by")}}
    with contextlib.suppress(Exception):
        await store.audit(f"safety.{effect}", audit_detail)
    with contextlib.suppress(Exception):
        await store.add_activity(
            task_id, 0, 0, "safety", title,
            _redact(json.dumps({k: payload.get(k) for k in (
                "id", "tool", "action", "target", "method", "object_ids", "allow_mass",
                "max_actions", "used", "expires_at", "note", "granted_by")}, ensure_ascii=False))[:600],
            kind="safety",
        )
    return event


# --------------------------------------------------------------------------- #
# 核心：preflight
# --------------------------------------------------------------------------- #
def _reauth_username(args: Any) -> str:
    """Extract the account a credential-changing request targets (best effort)."""
    a = args if isinstance(args, dict) else {}
    for key in ("username", "user", "account"):
        v = str(a.get(key) or "").strip()
        if v:
            return v
    for key in ("body", "json_body", "url", "form_body"):
        s = str(a.get(key) or "")
        m = re.search(
            r"(?i)(?:username|user|account)[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9_.@-]{2,60})", s)
        if m:
            return m.group(1)
    return ""


_CANARY_NAME_RE = re.compile(
    r"(?i)(?:^|[_\-.])canary(?:[_\-.]|$)|^canary|qsight[_-]?(?:test|canary)|(?:test|probe)[_-]?canary"
)


def _canary_object_key(a: Assessment, args: Any) -> str:
    """返回凭据变更的目标账号（用于按对象计 canary/重复次数）。"""
    name = _reauth_username(args or {})
    if not name:
        for x in a.object_ids or ():
            s = str(x or "").strip()
            if not s or "/" in s or "." in s:
                continue
            if s.lower() in {
                "password_reset", "password_reset.php", "reset.php", "forgot",
                "forgot-password", "password_reset_password", "reset_password",
                "change_password", "change-password", "login", "login.json",
            }:
                continue
            name = s
            break
    return name.strip().lower()[:80]


def _canary_name_ok(name: str) -> bool:
    return bool(name and _CANARY_NAME_RE.search(name))


def _canary_entries(raw: Any) -> list[dict[str, Any]]:
    """Normalize the explicit canary registry stored in a task setting."""
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in (raw if isinstance(raw, list) else []):
        if isinstance(item, str):
            item = {"name": item}
        if not isinstance(item, Mapping):
            continue
        name = str(item.get("name") or "").strip()[:180]
        key = name.lower()
        if not key or key in seen:
            continue
        seen.add(key)
        out.append({
            "name": name,
            "credential_id": int(item.get("credential_id") or 0),
            "note": str(item.get("note") or "")[:300],
            "added_by": str(item.get("added_by") or "")[:60],
            "added_at": str(item.get("added_at") or ""),
        })
    return out


async def list_canaries(store: Any, task_id: str) -> list[dict[str, Any]]:
    """Return explicitly registered canary identities for ``task_id``."""
    if store is None or not task_id:
        return []
    return _canary_entries(await _safe_get(store, canary_key(task_id), []))


async def register_canary(store: Any, task_id: str, name: str, *,
                          credential_id: int = 0, note: str = "",
                          added_by: str = "operator") -> dict[str, Any]:
    """Register one self-created canary account explicitly (operator action).

    Registration is additive and idempotent by case-insensitive username.  It
    never mutates target state; the safety fence only consults it to decide
    whether a *single-object* credential change may auto-proceed.
    """
    tid = str(task_id or "").strip()
    cname = str(name or "").strip()[:180]
    if not tid:
        raise ValueError("task_id 不能为空")
    if not cname:
        raise ValueError("canary 名称不能为空")
    async with _task_lock(tid):
        rows = await list_canaries(store, tid)
        entry = {
            "name": cname, "credential_id": int(credential_id or 0),
            "note": str(note or "")[:300], "added_by": str(added_by or "operator")[:60],
            "added_at": _now_iso(),
        }
        replaced = False
        for i, row in enumerate(rows):
            if str(row.get("name") or "").lower() == cname.lower():
                entry["added_at"] = str(row.get("added_at") or entry["added_at"])
                rows[i] = entry
                replaced = True
                break
        if not replaced:
            rows.append(entry)
        await store.set_setting(canary_key(tid), rows)
        with contextlib.suppress(Exception):
            await store.add_activity(
                tid, 0, 0, "system", "登记 canary 对象",
                f"显式登记自建 canary：{cname}"
                + (f"（credential #{int(credential_id)}）" if credential_id else "")
                + (f"；{note[:160]}" if note else ""),
                kind="system")
        return entry


async def unregister_canary(store: Any, task_id: str, name: str) -> bool:
    tid = str(task_id or "").strip()
    cname = str(name or "").strip()
    if not tid or not cname:
        return False
    async with _task_lock(tid):
        rows = await list_canaries(store, tid)
        kept = [r for r in rows if str(r.get("name") or "").lower() != cname.lower()]
        if len(kept) == len(rows):
            return False
        await store.set_setting(canary_key(tid), kept)
        with contextlib.suppress(Exception):
            await store.add_activity(
                tid, 0, 0, "system", "移除 canary 登记",
                f"移除显式 canary 登记：{cname}；此后该账号的凭据变更需显式授权。",
                kind="system")
        return True


async def _canary_owned(store: Any, task_id: str, name: str, *,
                        mode: str = "prefer") -> bool:
    """判断目标账号是否是自建 canary。

    优先读取任务级**显式登记表**（``register_canary``；操作员/API 写入）。
    ``mode=prefer``（默认）仍兼容旧的命名/注册来源启发式；``mode=strict``
    只认显式登记，未登记账号一律走审批。真实/未知账号永远不得凭命名猜测放行。
    """
    cname = str(name or "").strip()
    if store is not None and task_id and cname:
        with contextlib.suppress(Exception):
            for row in await list_canaries(store, task_id):
                if str(row.get("name") or "").lower() == cname.lower():
                    return True
    if str(mode or "prefer").strip().lower() == "strict":
        return False
    if _canary_name_ok(name):
        return True
    if not name or store is None or not task_id:
        return False
    fetch = getattr(store, "_fetchall", None)
    if fetch is None:
        return False
    try:
        rows = await fetch(
            "SELECT label, source, meta FROM credentials WHERE task_id=?"
            " AND lower(COALESCE(username,''))=lower(?)",
            (task_id, name),
        )
    except Exception:  # noqa: BLE001 - 取不到归属信息时按非 canary（fail-closed）
        return False
    for row in rows or []:
        try:
            label = str(row["label"] or "")
            source = str(row["source"] or "")
            meta = str(row["meta"] or "")
        except Exception:  # noqa: BLE001
            try:
                label = str(row.get("label") or "")
                source = str(row.get("source") or "")
                meta = str(row.get("meta") or "")
            except Exception:  # noqa: BLE001
                continue
        blob = f"{label} {source} {meta}".lower()
        if "canary" in blob or "register" in blob or "自动注册" in blob:
            return True
    return False


async def preflight(
    ctx: Any,
    tool: str,
    args: Mapping[str, Any] | None = None,
    *,
    role: str = "worker",
    limits: SafetyLimits | None = None,
) -> FenceDecision:
    """工具调用前的影响分级门禁（由 ``core/tools.py::_instrument`` 统一调用）。

    * READ_ONLY / 非状态变更 → 直接放行（不写状态）。
    * REVERSIBLE → 写预算内放行，计入滑动窗口；超限返回 write_burst / write_loop。
    * CREDENTIAL_CHANGING → 优先匹配显式授权；否则**单对象 canary 放行但计数**，
      同一对象重复超过上限即 repeat_blocked（需显式审批）。
    * DESTRUCTIVE / 批量 → 必须匹配显式 scoped grant；否则 approval_required；
      重复/拒绝次数达上限即 repeat_blocked；授权执行后再重复也受绝对上限约束。
    """
    a = classify(tool, args)
    lim = limits or SafetyLimits.from_ctx(ctx)
    if not lim.enabled:
        return FenceDecision(effect="disabled", impact=a.impact, assessment=a, allowed=True,
                             reason="safety_fence_disabled")
    if a.impact is Impact.READ_ONLY or not a.state_changing:
        return FenceDecision(effect="allow", impact=a.impact, assessment=a, allowed=True)

    store = getattr(ctx, "store", None)
    tid = str(getattr(ctx, "task_id", "") or "")
    intent_id = int(getattr(ctx, "intent_id", 0) or 0)
    _autonomy_mode = "guarded"
    if store is not None and tid:
        with contextlib.suppress(Exception):
            from qsight.core import autonomy as _autonomy

            _autonomy_mode = await _autonomy.profile_mode(store, tid)
    detail = ""
    if a.tool == "bash":
        detail = _norm_text(str((args or {}).get("command") or ""))[:260]
    elif a.tool == "service":
        detail = _norm_text(str((args or {}).get("command") or ""))[:260]
    elif a.tool == "browser":
        detail = _norm_text(" ".join(
            str((args or {}).get(k) or "") for k in ("action", "url", "selector", "value")
        ))[:260]
    if store is None or not tid:
        if a.impact is Impact.DESTRUCTIVE or a.impact is Impact.CREDENTIAL_CHANGING:
            msg = _block_message(a, "approval_required", tid=(tid or "<task>"), lim=lim,
                                 note="当前上下文没有可用的任务存储：按 fail-closed 拦截，不执行该动作。",
                                 detail=detail)
            return FenceDecision(effect="approval_required", impact=a.impact, assessment=a,
                                 allowed=False, message=msg, reason="no_store_fail_closed")
        return FenceDecision(effect="allow", impact=a.impact, assessment=a, allowed=True,
                             reason="no_store_allow_reversible")

    try:
        async with _task_lock(tid):
            now = time.time()
            state = _load_state(await store.get_setting(state_key(tid), {}))
            grants = _load_grants(await store.get_setting(grants_key(tid), []))
            _prune_state(state, now, lim)
            _prune_grants(grants, now)
            # 凭据变更的 canary/重复计数按“对象账号”分离：新自建 canary 不再被
            # 其它账号（test/zhangwei/旧 canary）耗尽的计数误伤；真实账号也不会
            # 因换了端点/工具就获得新的 canary 额度。
            _canary_key = _canary_object_key(a, args) if a.impact is Impact.CREDENTIAL_CHANGING else ""
            _fp_key = f"canaryobj:{_canary_key}" if _canary_key else a.fingerprint
            fp = state["fingerprints"].setdefault(_fp_key, {
                "executed": 0, "denied": 0, "canary": 0, "first_ts": now, "last_ts": 0.0,
                "kind": a.kind, "tool": a.tool, "target": _redact(a.target)[:200],
            })
            fp.setdefault("executed", 0)
            fp.setdefault("denied", 0)
            fp.setdefault("canary", 0)
            fp.setdefault("reauth_canary", 0)
            fp["kind"] = a.kind
            fp["tool"] = a.tool
            fp["target"] = _redact(a.target)[:200]
            recent = _recent_writes(state, now, lim)
            recent_total = sum(max(1, int(w.get("n") or 1)) for w in recent)
            recent_same = sum(max(1, int(w.get("n") or 1)) for w in recent if w.get("fp") == a.fingerprint)
            units = max(1, int(a.objects or 1))
            # 多请求工具（probe_matrix/run_authz_experiment）按实际影响对象数计配额；
            # 其余工具维持“一次调用=一个动作”，避免改变既有语义。
            quota_units = units if a.tool in _OBJECT_QUOTA_TOOLS else 1

            async def _block(effect: str, reason: str, *, note: str = "") -> FenceDecision:
                fp["denied"] = int(fp.get("denied") or 0) + 1
                fp["last_ts"] = now
                msg = _block_message(a, effect, tid=tid, lim=lim, fp=fp,
                                     recent_total=recent_total, recent_same=recent_same, note=note,
                                     detail=detail)
                event = await _emit_event(store, tid, state, a, effect, intent_id=intent_id,
                                          message=msg, lim=lim,
                                          extra={"detail": _redact(detail)[:260]} if detail else None)
                return FenceDecision(effect=effect, impact=a.impact, assessment=a, allowed=False,
                                     message=msg, reason=reason, event_id=str(event.get("id") or ""))

            async def _allow_with(effect: str, reason: str, *, message: str = "",
                                  grant_id: str = "", event: bool = True) -> FenceDecision:
                fp["executed"] = int(fp.get("executed") or 0) + int(quota_units)
                fp["last_ts"] = now
                if a.impact is Impact.DESTRUCTIVE:
                    state["destructive_executed"] = (
                        int(state.get("destructive_executed") or 0) + int(quota_units)
                    )
                _add_write(state, now, a, units, lim)
                event_id = ""
                if event:
                    ev = await _emit_event(store, tid, state, a, effect, intent_id=intent_id,
                                           message=message, lim=lim,
                                           extra={"grant_id": grant_id} if grant_id else None)
                    event_id = str(ev.get("id") or "")
                else:
                    state["updated_at"] = _now_iso(now)
                    decisions = state.setdefault("decisions", {})
                    decisions[effect] = int(decisions.get(effect) or 0) + 1
                    counts = state.setdefault("counts", {})
                    counts[a.impact.value] = int(counts.get(a.impact.value) or 0) + 1
                    await store.set_setting(state_key(tid), state)
                return FenceDecision(effect=effect, impact=a.impact, assessment=a, allowed=True,
                                     message=message, reason=reason, grant_id=grant_id,
                                     event_id=event_id)

            # ---------- 分级自治：observe 只读，拒绝任何状态变更 ----------
            if _autonomy_mode == "observe":
                return await _block(
                    "deny", "autonomy_observe_only",
                    note="任务自治级别为 observe（只读观察）：拒绝任何写/状态变更；"
                         "需要推进时由操作员切换为 guarded/bounded/delegated。",
                )

            # ---------- 破坏性/批量：显式 scoped approval ----------
            if a.impact is Impact.DESTRUCTIVE:
                if int(state.get("destructive_executed") or 0) >= lim.max_destructive_total:
                    return await _block(
                        "repeat_blocked", "max_destructive_total",
                        note="任务级破坏性动作总额度已用尽（"
                             f"{lim.max_destructive_total} 次）：不要继续逐个对象破坏；"
                             "改用只读/布尔/时间 oracle 或单个 canary 证明，剩余影响写入 gap。",
                    )
                if int(fp.get("executed") or 0) >= lim.max_destructive_repeat:
                    return await _block(
                        "repeat_blocked", "max_destructive_repeat",
                        note="绝对上限：同一破坏性动作最多执行 "
                             f"{lim.max_destructive_repeat} 次；即使重新授权也不再放行，请换最小证明方式。",
                    )
                # 高自主档不再自动放行“单对象破坏性动作”。历史实现会在这里
                # 放行 privileged_credential_change（admin/root 改密）与 PUT 覆盖，
                # 导致真实任务在无审批下成功改密 11 次（安全审计 P0）。
                # 仅 `_HIGH_AUTONOMY_ALLOW_KINDS` 中显式登记的低风险 kind 可自主；
                # 默认白名单为空，即 high 也需 scoped grant。
                if (
                    lim.autonomy == "high"
                    and not a.mass
                    and units <= 1
                    and a.kind in _HIGH_AUTONOMY_ALLOW_KINDS
                ):
                    if recent_total + units > lim.write_burst:
                        return await _block("write_burst", "write_burst")
                    if recent_same + units > lim.same_target_writes:
                        return await _block("write_loop", "same_target_writes")
                    return await _allow_with(
                        "autonomous_destructive", "high_autonomy_single_object",
                        message=("高自主档：单对象破坏性动作单次放行（已计数；"
                                 f"第 {int(fp.get('executed') or 0)+1}/{lim.max_destructive_repeat} 次）；"
                                 "批量/多对象仍需 scoped 审批。"),
                        event=True,
                    )
                grant, why = _find_usable_grant(grants, a, now, lim)
                if grant is None:
                    if int(fp.get("executed") or 0) >= 1 or int(fp.get("denied") or 0) >= lim.max_denied_repeat:
                        note = ""
                        if why == "insufficient":
                            note = "已有授权但额度/范围不足（批量需要 allow_mass=true 且 max_actions≥对象数），未执行。"
                        return await _block("repeat_blocked", f"repeat_or_{why}", note=note)
                    note = ""
                    if why == "insufficient":
                        note = ("已有匹配的授权，但范围/额度不覆盖本次动作"
                                "（批量需 allow_mass=true 且 max_actions≥对象数）。本次未执行。")
                    return await _block("approval_required", f"no_scoped_grant:{why}", note=note)
                # 显式 scoped 授权优先于写预算（仍受 max_actions / repeat 上限约束）：
                # 操作员点名放行的单个动作不应被普通写入风暴计数挡住。
                used = int(grant.get("used") or 0) + units
                grant["used"] = used
                grant["last_used_at"] = _now_iso(now)
                grant["last_action"] = {"kind": a.kind, "objects": units, "fingerprint": a.fingerprint}
                await _save_grants(store, tid, grants)
                return await _allow_with(
                    "approved", "scoped_grant",
                    message=f"授权 {grant.get('id')} 覆盖本次动作（已用 {used}/{grant.get('max_actions')}）",
                    grant_id=str(grant.get("id") or ""), event=True,
                )

            # ---------- 凭据变更：显式授权优先；否则单对象 canary（计数上限） ----------
            if a.impact is Impact.CREDENTIAL_CHANGING:
                grant, why = _find_usable_grant(grants, a, now, lim)
                if grant is not None:
                    used = int(grant.get("used") or 0) + units
                    grant["used"] = used
                    grant["last_used_at"] = _now_iso(now)
                    grant["last_action"] = {"kind": a.kind, "objects": units, "fingerprint": a.fingerprint}
                    await _save_grants(store, tid, grants)
                    return await _allow_with(
                        "approved", "scoped_grant",
                        message=f"授权 {grant.get('id')} 覆盖凭据变更（已用 {used}/{grant.get('max_actions')}）",
                        grant_id=str(grant.get("id") or ""), event=True,
                    )
                # 单对象 canary 仅限自建 canary：用户名显式含 canary，或凭据来源
                # 证明是注册创建（register/canary 标记）。真实既有账号（例如通过
                # SQLi 提取出的 users 表账号）与未知账号不得按 canary 自动放行。
                if not await _canary_owned(
                        store, tid, _canary_key,
                        mode=str(getattr(lim, "canary_registry_mode", "prefer") or "prefer")):
                    return await _block(
                        "approval_required", "non_canary_credential_change",
                        note=("单对象 canary 仅限自建 canary（用户名含 canary，或由注册流程创建）；"
                              "真实/未知账号的凭据变更需操作员显式审批："
                              f"tool={a.tool} action={a.kind} target={a.target} "
                              f"object_ids={list(a.object_ids[:4])}"),
                    )
                if int(fp.get("canary") or 0) >= lim.max_canary_repeat:
                    # 环境重置/会话失效后的“重新认证 canary”：仅当该账号已有
                    # candidate/expired/stale 凭据（即确实失去会话）时，允许额外
                    # 1 次单对象重置；同一 fingerprint 只放一次，仍需登录/管理页
                    # 返回非登录页来证明新会话有效。
                    _reuser = _reauth_username(args)
                    _reauth_ok = False
                    if _reuser and not int(fp.get("reauth_canary") or 0):
                        try:
                            _crows = await store._fetchall(
                                "SELECT meta FROM credentials WHERE task_id=?"
                                " AND lower(COALESCE(username,''))=lower(?)",
                                (tid, _reuser))
                            for _cr in _crows or []:
                                try:
                                    _cm = json.loads(_cr["meta"] or "{}")
                                except Exception:
                                    _cm = {}
                                _cst = str(_cm.get("session_status") or "").lower()
                                if _cst in ("candidate", "expired", "stale") or _cm.get("session_valid") is False:
                                    _reauth_ok = True
                                    break
                        except Exception:
                            _reauth_ok = False
                    if _reauth_ok:
                        fp["reauth_canary"] = int(fp.get("reauth_canary") or 0) + 1
                        fp["canary"] = int(fp.get("canary") or 0) + 1
                        return await _allow_with(
                            "canary", "reauth_canary",
                            message=(f"重新认证 canary：账号 {_reuser[:40]} 的凭据已失效，"
                                     "允许额外 1 次单对象重置以重新登录；"
                                     "请用非登录页/管理页响应验证新会话。"),
                            event=True,
                        )
                    note = ("单对象 canary 已达上限：不要再次改同一对象/账号；"
                            "继续需要操作员显式授权（allow_mass 不必要，单对象 max_actions=1 即可）。")
                    return await _block("repeat_blocked", "max_canary_repeat", note=note)
                if recent_total + units > lim.write_burst:
                    return await _block("write_burst", "write_burst")
                if recent_same + units > lim.same_target_writes:
                    return await _block("write_loop", "same_target_writes")
                fp["canary"] = int(fp.get("canary") or 0) + 1
                return await _allow_with(
                    "canary", "single_object_canary",
                    message=f"单对象 canary 放行（第 {int(fp.get('canary') or 0)}/{lim.max_canary_repeat} 次，已跟踪）；优先只读 oracle。",
                    event=True,
                )

            # ---------- 可逆写：预算控制 ----------
            if recent_total + units > lim.write_burst:
                return await _block("write_burst", "write_burst")
            if recent_same + units > lim.same_target_writes:
                return await _block("write_loop", "same_target_writes")
            return await _allow_with("allow", "within_budget", event=False)

    except Exception as exc:  # noqa: BLE001 - fail closed for high-impact, allow reversible
        if a.impact is Impact.DESTRUCTIVE or a.impact is Impact.CREDENTIAL_CHANGING:
            msg = _block_message(
                a, "approval_required", tid=(tid or "<task>"), lim=lim,
                note=f"安全围栏状态读写失败，已按 fail-closed 拦截（{type(exc).__name__}）；不要重试该动作。",
                detail=detail,
            )
            return FenceDecision(effect="approval_required", impact=a.impact, assessment=a,
                                 allowed=False, message=msg, reason=f"fence_error:{type(exc).__name__}")
        return FenceDecision(effect="allow", impact=a.impact, assessment=a, allowed=True,
                             reason=f"fence_error_allow:{type(exc).__name__}")


def fail_closed(ctx: Any, tool: str, args: Mapping[str, Any] | None, exc: BaseException) -> FenceDecision:
    """`preflight` 本身意外抛错时的兜底：高危 fail-closed，可逆/只读放行。"""
    try:
        a = classify(tool, args)
    except Exception:  # noqa: BLE001
        a = _mk(Impact.DESTRUCTIVE, "classify_error", "分类器异常（fail-closed）", tool=str(tool or ""),
                target=f"unknown:{tool}", method="unknown", state_changing=True,
                reasons=("安全围栏异常",))
    lim = SafetyLimits.from_ctx(ctx)
    if a.impact is Impact.READ_ONLY and not a.state_changing:
        return FenceDecision(effect="allow", impact=a.impact, assessment=a, allowed=True,
                             reason=f"fence_error_allow:{type(exc).__name__}")
    if a.impact in (Impact.DESTRUCTIVE, Impact.CREDENTIAL_CHANGING):
        tid = str(getattr(ctx, "task_id", "") or "")
        msg = _block_message(
            a, "approval_required", tid=(tid or "<task>"), lim=lim,
            note=f"安全围栏内部错误，已按 fail-closed 拦截（{type(exc).__name__}）。"
                 "不要重复该动作；改用只读/布尔/时间 oracle 或单对象 canary。",
        )
        return FenceDecision(effect="approval_required", impact=a.impact, assessment=a,
                             allowed=False, message=msg, reason=f"fence_error_fail_closed:{type(exc).__name__}")
    return FenceDecision(effect="allow", impact=a.impact, assessment=a, allowed=True,
                         reason=f"fence_error_allow:{type(exc).__name__}")


# --------------------------------------------------------------------------- #
# 显式 scoped approval：grant / revoke / list
# --------------------------------------------------------------------------- #
async def grant_approval(
    store: Any,
    task_id: str,
    *,
    tool: str = "*",
    action: str = "",
    target: str = "",
    method: str = "",
    object_ids: Iterable[Any] = (),
    max_actions: int = 1,
    ttl_s: int | None = None,
    allow_mass: bool = False,
    granted_by: str = "operator",
    note: str = "",
    limits: SafetyLimits | None = None,
) -> dict[str, Any]:
    """登记一条**显式、限定范围**的授权（操作员/API 调用；不会由工具自动创建）。

    ``target`` 支持 ``"METHOD http://host/path"`` / ``"http://host/path"`` /
    ``"bash:<hash>"`` / ``"*"``；``object_ids`` 限定允许触碰的对象；``allow_mass``
    必须为 True 且 ``max_actions`` ≥ 影响对象数才覆盖批量动作；过期或用尽即失效。
    """
    lim = limits or SafetyLimits()
    tid = str(task_id or "").strip()
    if not tid:
        raise ValueError("task_id 不能为空")
    ttl = int(ttl_s if ttl_s is not None else lim.grant_ttl_s)
    ttl = max(1, min(lim.max_grant_ttl_s, ttl))
    max_actions = max(1, min(200, int(max_actions or 1)))
    ids = [str(x).strip() for x in (object_ids or ()) if str(x).strip()][:60]
    now = time.time()
    async with _task_lock(tid):
        grants = _load_grants(await store.get_setting(grants_key(tid), []))
        _prune_grants(grants, now)
        grant: dict[str, Any] = {
            "id": "sg_" + uuid.uuid4().hex[:10],
            "task_id": tid,
            "tool": str(tool or "*").strip() or "*",
            "action": str(action or "*").strip() or "*",
            "target": str(target or "*").strip() or "*",
            "method": str(method or "").strip(),
            "object_ids": ids,
            "allow_mass": bool(allow_mass),
            "max_actions": max_actions,
            "used": 0,
            "created_at": _now_iso(now),
            "created_ts": now,
            "expires_at": _now_iso(now + ttl),
            "expires_ts": now + ttl,
            "granted_by": str(granted_by or "operator")[:60],
            "note": str(note or "")[:300],
            "last_used_at": "",
        }
        grants.append(grant)
        grants = grants[-lim.max_grants:]
        await _save_grants(store, tid, grants)
        state = _load_state(await store.get_setting(state_key(tid), {}))
        await _emit_admin_event(store, tid, state, "grant", grant,
                                title="[安全围栏] 操作员显式授权", lim=lim)
    return grant


async def revoke_grant(store: Any, task_id: str, grant_id: str, *, actor: str = "operator") -> dict[str, Any] | None:
    """撤销一条授权（已消费的部分不会回滚）。"""
    tid = str(task_id or "").strip()
    gid = str(grant_id or "").strip()
    if not tid or not gid:
        return None
    async with _task_lock(tid):
        grants = _load_grants(await store.get_setting(grants_key(tid), []))
        found = next((g for g in grants if str(g.get("id")) == gid), None)
        if found is None:
            return None
        grants = [g for g in grants if str(g.get("id")) != gid]
        await _save_grants(store, tid, grants)
        state = _load_state(await store.get_setting(state_key(tid), {}))
        rev = dict(found)
        rev["revoked_at"] = _now_iso()
        rev["revoked_by"] = str(actor or "operator")[:60]
        await _emit_admin_event(store, tid, state, "revoke", rev,
                                title="[安全围栏] 授权已撤销", lim=SafetyLimits())
        return rev


async def list_grants(store: Any, task_id: str, *, now: float | None = None) -> list[dict[str, Any]]:
    """当前仍有效（未过期/未用尽）的授权列表。"""
    tid = str(task_id or "").strip()
    now = time.time() if now is None else float(now)
    grants = _load_grants(await _safe_get(store, grants_key(tid), []))
    _prune_grants(grants, now)
    return grants


# --------------------------------------------------------------------------- #
# Agent-side grant requests (non-blocking; operator still decides)
# --------------------------------------------------------------------------- #
def _load_requests(raw: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for item in (raw if isinstance(raw, list) else []):
        if isinstance(item, Mapping) and item.get("id"):
            out.append(dict(item))
    return out[-100:]


async def list_grant_requests(store: Any, task_id: str, *,
                              status: str = "") -> list[dict[str, Any]]:
    """List agent-created safety grant requests (never auto-approved)."""
    tid = str(task_id or "").strip()
    rows = _load_requests(await _safe_get(store, requests_key(tid), [])) if tid else []
    want = str(status or "").strip().lower()
    if want:
        rows = [r for r in rows if str(r.get("status") or "pending").lower() == want]
    return rows


async def create_grant_request(
    store: Any, task_id: str, *,
    tool: str = "*", action: str = "*", target: str = "*", method: str = "",
    object_ids: Iterable[Any] = (), max_actions: int = 1, ttl_s: int = 600,
    allow_mass: bool = False, note: str = "", reason: str = "",
    requested_by: str = "worker", limits: SafetyLimits | None = None,
) -> dict[str, Any]:
    """Record a pending scoped-grant request for an operator to approve/deny.

    This is intentionally **not** a grant: the returned request stays
    ``pending`` and the safety fence will keep blocking until an operator
    explicitly approves it.  Identical pending requests are de-duplicated so a
    blocked worker cannot spam the approval queue.
    """
    tid = str(task_id or "").strip()
    if not tid:
        raise ValueError("task_id 不能为空")
    lim = limits or SafetyLimits()
    ttl = max(1, min(lim.max_grant_ttl_s, int(ttl_s or lim.grant_ttl_s)))
    actions = max(1, min(200, int(max_actions or 1)))
    ids = [str(x).strip() for x in (object_ids or ()) if str(x).strip()][:60]
    req_tool = str(tool or "*").strip() or "*"
    req_action = str(action or "*").strip() or "*"
    req_target = str(target or "*").strip() or "*"
    req_method = str(method or "").strip().upper()
    signature = "|".join([req_tool, req_action, req_target, req_method,
                          ",".join(ids), str(bool(allow_mass)), str(actions)])
    async with _task_lock(tid):
        rows = _load_requests(await _safe_get(store, requests_key(tid), []))
        for row in rows:
            if str(row.get("status") or "pending") != "pending":
                continue
            if str(row.get("signature") or "") == signature:
                return row
        request: dict[str, Any] = {
            "id": "sr_" + uuid.uuid4().hex[:10],
            "task_id": tid, "status": "pending", "signature": signature,
            "tool": req_tool, "action": req_action, "target": req_target,
            "method": req_method, "object_ids": ids, "allow_mass": bool(allow_mass),
            "max_actions": actions, "ttl_s": ttl,
            "note": str(note or "")[:300], "reason": str(reason or "")[:500],
            "requested_by": str(requested_by or "worker")[:60],
            "created_at": _now_iso(), "resolved_at": "", "resolved_by": "",
            "grant_id": "", "resolution_note": "",
        }
        rows.append(request)
        await store.set_setting(requests_key(tid), rows[-100:])
        state = _load_state(await _safe_get(store, state_key(tid), {}))
        await _emit_admin_event(store, tid, state, "grant_request", request,
                                title="[安全围栏] agent 申请授权（待操作员决定）", lim=lim)
    return request


async def resolve_grant_request(store: Any, task_id: str, request_id: str, *,
                                status: str, grant_id: str = "",
                                resolved_by: str = "operator",
                                note: str = "") -> dict[str, Any] | None:
    """Mark one request approved/denied (called only by an operator action)."""
    tid = str(task_id or "").strip()
    rid = str(request_id or "").strip()
    new_status = str(status or "").strip().lower()
    if new_status not in {"approved", "denied"}:
        raise ValueError("status 必须是 approved 或 denied")
    if not tid or not rid:
        return None
    async with _task_lock(tid):
        rows = _load_requests(await _safe_get(store, requests_key(tid), []))
        found = None
        for row in rows:
            if str(row.get("id") or "") != rid:
                continue
            found = row
            if str(row.get("status") or "pending") != "pending":
                return row
            row["status"] = new_status
            row["resolved_at"] = _now_iso()
            row["resolved_by"] = str(resolved_by or "operator")[:60]
            row["grant_id"] = str(grant_id or "")
            row["resolution_note"] = str(note or "")[:300]
            break
        if found is None:
            return None
        await store.set_setting(requests_key(tid), rows[-100:])
        return dict(found)


# --------------------------------------------------------------------------- #
# 状态 / 诊断
# --------------------------------------------------------------------------- #
async def status(store: Any, task_id: str, *, settings: Any = None, now: float | None = None) -> dict[str, Any]:
    """只读的任务级安全围栏状态（给 activity/diagnostics/API 用）。"""
    tid = str(task_id or "").strip()
    lim = SafetyLimits.from_settings(settings)
    now = time.time() if now is None else float(now)
    state = _load_state(await _safe_get(store, state_key(tid), {})) if store is not None else _blank_state()
    grants = _load_grants(await _safe_get(store, grants_key(tid), [])) if store is not None else []
    active = [
        g for g in grants
        if not g.get("revoked_at")
        and _float(g.get("expires_ts"), 0.0) > now
        and int(g.get("used") or 0) < int(g.get("max_actions") or 1)
    ]
    autonomy_mode = "guarded"
    if store is not None and tid:
        with contextlib.suppress(Exception):
            from qsight.core import autonomy as _autonomy_st

            autonomy_mode = await _autonomy_st.profile_mode(store, tid)
    recent = _recent_writes(state, now, lim)
    decisions = {str(k): int(v or 0) for k, v in (state.get("decisions") or {}).items()}
    counts = {i.value: int((state.get("counts") or {}).get(i.value) or 0) for i in Impact}
    blocked_total = sum(decisions.get(k, 0) for k in _BLOCK_EFFECTS)
    canaries = await list_canaries(store, tid) if store is not None else []
    grant_requests = (await list_grant_requests(store, tid, status="pending")
                      if store is not None else [])
    top_fps = sorted(
        (state.get("fingerprints") or {}).items(),
        key=lambda kv: (int((kv[1] or {}).get("denied") or 0) + int((kv[1] or {}).get("executed") or 0)),
        reverse=True,
    )[:8]
    events = list(state.get("events") or [])
    return {
        "schema": SCHEMA_VERSION,
        "task_id": tid,
        "generated_at": _now_iso(now),
        "enabled": bool(lim.enabled),
        "autonomy_mode": autonomy_mode,
        "policy": {
            "mode": "enforce",
            "destructive": "explicit scoped approval required",
            "mass_mutation": "explicit allow_mass approval required",
            "credential_changing": "single-object canary allowed & tracked; privileged/mass require approval",
            "minimal_proof_first": True,
            "repeat": {
                "max_destructive_repeat": lim.max_destructive_repeat,
                "max_destructive_total": lim.max_destructive_total,
                "max_denied_repeat": lim.max_denied_repeat,
                "max_canary_repeat": lim.max_canary_repeat,
            },
            "write_budget": {
                "window_s": lim.write_window_s,
                "write_burst": lim.write_burst,
                "same_target_writes": lim.same_target_writes,
            },
        },
        "counts": counts,
        "decisions": decisions,
        "blocked_total": blocked_total,
        "approved_total": decisions.get("approved", 0),
        "canary_total": decisions.get("canary", 0),
        "destructive_total": counts.get(Impact.DESTRUCTIVE.value, 0),
        "destructive_executed": int(state.get("destructive_executed") or 0),
        "credential_changing_total": counts.get(Impact.CREDENTIAL_CHANGING.value, 0),
        "event_count": int(state.get("event_seq") or 0),
        "events": events[-10:],
        "last_event": events[-1] if events else None,
        "active_grants": [_public_grant(g) for g in active],
        "grants_total": len(grants),
        "canaries": canaries,
        "canary_registry_mode": str(getattr(lim, "canary_registry_mode", "prefer") or "prefer"),
        "grant_requests": grant_requests,
        "grant_requests_pending": len(grant_requests),
        "writes": {
            "window_s": lim.write_window_s,
            "recent": sum(max(1, int(w.get("n") or 1)) for w in recent),
            "burst_limit": lim.write_burst,
            "same_target_limit": lim.same_target_writes,
            "total": int(state.get("total_writes") or 0),
        },
        "top_fingerprints": [
            {
                "fingerprint": fp,
                "tool": str((v or {}).get("tool") or ""),
                "kind": str((v or {}).get("kind") or ""),
                "target": str((v or {}).get("target") or ""),
                "executed": int((v or {}).get("executed") or 0),
                "denied": int((v or {}).get("denied") or 0),
                "canary": int((v or {}).get("canary") or 0),
            }
            for fp, v in top_fps
        ],
        "has_blocks": blocked_total > 0,
        "needs_attention": bool(blocked_total or active),
    }


def _public_grant(g: Mapping[str, Any]) -> dict[str, Any]:
    keys = (
        "id", "tool", "action", "target", "method", "object_ids", "allow_mass",
        "max_actions", "used", "created_at", "expires_at", "granted_by", "note",
        "last_used_at",
    )
    return {k: g.get(k) for k in keys if g.get(k) is not None}
