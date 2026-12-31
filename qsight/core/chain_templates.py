"""深挖链模板：把已验证原语接到「未复用凭据 / 未证明的下一跳影响」上。

背景
----
任务里常见「已经拿到一个 verified 原语，却停在原语本身」：文件读取读到了 DB 凭据，
但没有用它登录；RCE 能执行命令，但没有沿配置读到数据库；SQLi 能改口令，但没有
重置后登录；SSRF 能打内网，但没有把内网入口的响应读出来。结果 planner 反复重派
同一句「用漏洞 #x 证明影响」，每轮都从头开始。

这里把「组合利用」写成**数据驱动的通用模板**（不是针对任何目标/路径/域名的硬编码）：

* 模板声明：触发原语（file_read / lfi / rce / sqli / ssrf）、可复用的前提、
  多步动作（do）、每步判据（expect）、该步要落盘的 proof、最终 ``expected_proof``
  与 ``impact``；
* 具体地址/账号/凭据由 ``credential_reuse.chain_plans`` 从 reuse graph 填充；
* 所有模板都带同一条纪律：**非破坏性 canary**（只读优先、最小状态变更）与
  **stop at proof**（拿到能证明影响的最小证据就收口写 finding，不扩大提取/不重复登录）。

本模块只提供静态数据 + 渲染；不读 store、不产生副作用，便于单测与复用。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

#: 每个深挖链步骤/模板都带上的两条纪律（worker/planner 都可直接引用）。
CANARY_RULE = (
    "非破坏性 canary：先用只读/无副作用请求或唯一随机标记证明影响；"
    "不批量修改/删除、不起持久化后门、不爆破；需要状态变更时只动 1 个测试对象并记录回滚/限制。"
)
STOP_RULE = (
    "stop at proof：拿到能证明影响的最小证据（会话 + 认证后一页/一条记录、DB 身份或 1 行数据、"
    "内网入口回显）即停；把请求+响应原文写回 report_finding 与 record_fact，不再扩大提取范围或重复登录。"
)
FAILURE_RULE = (
    "失败处理：同一 (凭据, 入口) 登录失败只记一次并读确切断言（如 DB #1045/拒绝、404、不可达）；"
    "换用另一个**不同的未用凭据或入口**（最多 2 个），不要把同一组合反复重试；"
    "仍失败就 finish_intent(done=false, failure_kind=param|premise|direction|env, blocked_by=确切断言, next_hint=下一步)。"
)


@dataclass(frozen=True)
class ChainStep:
    """模板中的一步：做什么、看到什么算成功、要留下什么证据。"""

    do: str
    expect: str
    proof: str = ""
    kind: str = "exploit"


@dataclass(frozen=True)
class ChainTemplate:
    key: str
    title: str
    primitive: str
    workflow: str
    priority: int
    objective: str
    impact: str
    expected_proof: str
    steps: tuple[ChainStep, ...]
    preconditions: tuple[str, ...] = ()
    destructive: bool = False
    requires_write_consent: bool = False


# --------------------------------------------------------------------------- #
# 模板：五类组合利用路径（通用；具体参数由 reuse graph 填充）
# --------------------------------------------------------------------------- #
_LFI_CREDS_LOGIN = ChainTemplate(
    key="lfi_creds_login",
    title="LFI/文件读取泄露凭据 → 登录 → 认证后数据",
    primitive="file_read",
    workflow="identity_authz",
    priority=98,
    objective=(
        "用已确认的文件读取/穿越原语直接读到的凭据（账号口令 / DB 账号 / 密钥）做一次真实登录，"
        "并用该会话访问认证后入口，证明「泄露凭据可被复用」的认证后影响。"
    ),
    impact="未授权文件读取泄露凭据 → 凭据复用登录 → 认证后访问（管理面 / DB / 业务数据）",
    expected_proof=(
        "泄露凭据能实际登录（出现 Set-Cookie/Token/角色标识）且认证后入口返回匿名不可读内容；"
        "登录请求 + 认证后响应原文已写回 finding #{source_finding}"
    ),
    steps=(
        ChainStep(
            do="只读复核泄露源 {source}：确认匿名可读到 {cred_label}（只摘录必要行，不外传、不改文件）。",
            expect="响应含 {cred_label} 原文，与 finding #{source_finding} 的证据一致",
            proof="{source} 的最小请求 + 凭据原文片段（敏感值可脱敏但保留可核对前后缀）",
            kind="exploit",
        ),
        ChainStep(
            do=("用泄露凭据 {cred_label} 登录 {login_url}{login_note}；"
                "同一会话内完成后续步骤，不重复登录、不爆破。"),
            expect="登录成功：出现 Set-Cookie/Token 或角色标识，并把可用会话登记/复用为同一 credential_id",
            proof="登录请求 + 响应状态码 / Set-Cookie(脱敏) / 角色字段",
            kind="exploit",
        ),
        ChainStep(
            do=("带该会话访问认证后入口 {surface_url}，只取一页/一条记录做最小证明"
                "（不遍历、不导出、不修改）。"),
            expect="2xx 且返回匿名不可读的认证后内容（配置/用户/设置/业务数据），与匿名对照不同",
            proof="认证后请求 + 响应关键字段片段 + 匿名对照（401/403 或不同内容）",
            kind="exploit",
        ),
        ChainStep(
            do=("收口：把 泄露源→凭据→登录→认证后响应 的链路与原文写回 finding #{source_finding}"
                "（根因=泄露凭据被复用），敏感数据原文 record_fact；到此停止，不再扩展。"),
            expect="finding 证据含认证后响应片段与凭据复用路径；finish_intent 带 state_before/state_after/oracle",
            proof="finding 证据更新 + 复现步骤",
            kind="result",
        ),
    ),
    preconditions=("verified_primitive", "unused_credential", "login_surface"),
)

_FILE_READ_SECRET_AUTH = ChainTemplate(
    key="file_read_secret_auth",
    title="任意文件读取/静态泄露凭据 → 登录 → 认证后数据",
    primitive="file_read",
    workflow="identity_authz",
    priority=96,
    objective=(
        "从已确认的任意文件读取 / 可读文件清单 / 静态前缀里拿到凭据，用它对已观测到的登录或"
        "管理入口做一次真实登录，再访问认证后 surface 取证。"
    ),
    impact="未授权文件读取/静态泄露 → 凭据复用 → 认证后访问（认证后数据 / 管理面）",
    expected_proof=(
        "从可读文件里拿到的凭据可实际登录（会话生效）且认证后入口返回匿名不可读内容；"
        "请求/响应原文已写回 finding #{source_finding}"
    ),
    steps=(
        ChainStep(
            do=("从 {source} 的可读文件/清单里锁定凭据来源（只读，取最少行）；"
                "复用泄露的 {cred_label}，不要重新扫描目录或遍历文件系统。"),
            expect="响应含 {cred_label} 原文，且能指出来源路径与 finding #{source_finding} 一致",
            proof="{source} 的最小请求 + 凭据原文片段",
            kind="exploit",
        ),
        ChainStep(
            do="用泄露凭据 {cred_label} 登录 {login_url}{login_note}；不重复登录、不爆破。",
            expect="登录成功：出现 Set-Cookie/Token 或角色标识，并登记/复用同一 credential_id",
            proof="登录请求 + 响应状态码 / Set-Cookie(脱敏) / 角色字段",
            kind="exploit",
        ),
        ChainStep(
            do="带该会话访问认证后入口 {surface_url}，只取一页/一条记录做最小证明。",
            expect="2xx 且返回匿名不可读的认证后内容（配置/用户/设置/业务数据）",
            proof="认证后请求 + 响应关键字段片段 + 匿名对照",
            kind="exploit",
        ),
        ChainStep(
            do=("收口：把 可读介质→凭据→登录→认证后响应 写回 finding #{source_finding}，"
                "敏感原文 record_fact；到此停止。"),
            expect="finding 证据含认证后响应片段与复用路径；finish_intent 带 state_before/state_after/oracle",
            proof="finding 证据更新 + 复现步骤",
            kind="result",
        ),
    ),
    preconditions=("verified_primitive", "unused_credential", "login_surface"),
)

_RCE_CONFIG_DB = ChainTemplate(
    key="rce_config_db",
    title="RCE → 读取配置 → 数据库只读影响证明",
    primitive="rce",
    workflow="last_mile",
    priority=95,
    objective=(
        "用已确认的命令执行原语只读查看应用配置/环境里的数据库连接信息，再用该凭据只读连上数据库，"
        "拿 DB 身份或 1 行业务数据证明数据层影响。"
    ),
    impact="未授权 RCE → 读取配置凭据 → 数据库只读访问（数据层影响）",
    expected_proof=(
        "RCE 读到 DB 连接配置，并用该凭据只读连上数据库（SELECT current_user()/database() 或 1 行业务数据）；"
        "命令与查询回显已写回 finding #{source_finding}"
    ),
    steps=(
        ChainStep(
            do=("用已确认 RCE 原语 {source} 只读查看应用配置/环境（DB_HOST/DB_USER/DB_PASS/DB_NAME，"
                "以及 mysql 客户端是否可用）；不改配置、不写文件。"),
            expect="命令回显含 DB 连接配置（host/user/pass/db）或明确说明配置位置/客户端不可用",
            proof="命令 + 回显片段（口令脱敏保留可核对前后缀）",
            kind="exploit",
        ),
        ChainStep(
            do=("用读到的 DB 凭据只读连接一次：mysql -h{db_host} -u<user> -p<pass> "
                "-e \"SELECT current_user(), database();\"{db_access_note}；"
                "失败就记录确切错误（拒绝 / 不可达 / 无客户端），不爆破。"),
            expect="返回 current_user()/database() 等 DB 身份，或明确连接错误",
            proof="连接命令 + 查询回显（或确切错误）",
            kind="exploit",
        ),
        ChainStep(
            do="只读取一行高价值数据作影响证明（如 users 表 1 行关键字段或 COUNT(*)）；命中即停，不 dump、不写库、不删表。",
            expect="返回真实业务数据或明确权限拒绝；全程无写操作",
            proof="只读查询 + 1 行/计数回显",
            kind="exploit",
        ),
        ChainStep(
            do=("收口：把 RCE→配置→DB 的命令/查询回显写回 finding #{source_finding}（数据层影响），"
                "敏感原文 record_fact；到此停止。"),
            expect="finding 证据含 DB 查询回显与完整链路 RCE→配置→DB",
            proof="finding 证据更新 + 复现步骤",
            kind="result",
        ),
    ),
    preconditions=("verified_primitive", "config_readable", "db_reachable"),
)

_SQLI_PASSWORD_RESET_LOGIN = ChainTemplate(
    key="sqli_password_reset_login",
    title="SQLi → 单账号口令重置 → 登录 → 认证后数据",
    primitive="sqli",
    workflow="identity_authz",
    priority=92,
    objective=(
        "先用只读 SQL 注入证明可读；在允许写入的前提下只重置 1 个测试账号的口令并登录，"
        "再访问认证后入口证明账号接管影响（严格最小化、禁止批量重置）。"
    ),
    impact="SQL 注入 → 单账号口令重置 → 登录 → 认证后访问（账号接管影响，按授权范围最小化）",
    expected_proof=(
        "SQLi 只读可证（current_user()/version() 或一个字段值）；（允许写入时）单账号重置后可登录并访问"
        "认证后入口；请求/响应原文写回 finding #{source_finding}"
    ),
    steps=(
        ChainStep(
            do=("只读固化注入：对 {reset_endpoint} 先用最小只读查询（SELECT current_user()/database()/version() "
                "或布尔/报错提取 1 个值）证明注入可读；**不要先重置密码**。"),
            expect="只读响应含 DB 身份/版本/一个字段值，且可重复（不是单次离群）",
            proof="只读 payload + 对照响应片段",
            kind="exploit",
        ),
        ChainStep(
            do="{write_step}",
            expect="仅 1 个账号受影响（affected=1），其余账号不变；或明确记录只读/禁止写入限制",
            proof="前后行数/受影响账号数对照 + 唯一随机口令（不写进报告正文）",
            kind="exploit",
        ),
        ChainStep(
            do="用重置后的口令登录 {login_url}（只登录一次），确认角色/权限（{target_account}）。",
            expect="登录成功并拿到会话（Set-Cookie/Token/角色标识）",
            proof="登录请求 + 响应状态码 / 角色字段",
            kind="exploit",
        ),
        ChainStep(
            do=("带该会话访问认证后入口 {surface_url} 取最小认证后证明，"
                "把 SQLi→重置→登录→认证后数据 写回 finding #{source_finding}；停止扩展。"),
            expect="认证后响应含匿名不可读内容；finding 证据链完整",
            proof="认证后请求 + 响应片段 + 匿名对照",
            kind="result",
        ),
    ),
    preconditions=("sqli_primitive", "controlled_account", "login_surface"),
    destructive=True,
    requires_write_consent=True,
)

_SSRF_INTERNAL = ChainTemplate(
    key="ssrf_internal",
    title="SSRF → 内网入口 → 只读回显证明",
    primitive="ssrf",
    workflow="ssrf_internal",
    priority=91,
    objective=(
        "用已确认的 SSRF 输入点只读访问内网地址，枚举已观测的内网入口，并对最高价值入口取最小只读回显"
        "（管理面 / 源码 / 配置 / 内部 Git），把内网响应当作影响证明。"
    ),
    impact="SSRF 绕过网络边界 → 只读访问内网管理面 / 服务内容",
    expected_proof=(
        "经 SSRF 读到内网入口的真实响应（标题/源码/配置/版本），能证明请求由服务端发出且公网不可直连；"
        "原文写回 finding #{source_finding}"
    ),
    steps=(
        ChainStep(
            do=("SSRF 只读复核：经 {ssrf_entry} 访问内网地址 {internal_host} 的一个已知入口（只发 GET），"
                "记录回显并与公网/匿名直连对照。"),
            expect="回显内网页面/状态/标题（由服务端发起），与匿名直连结果不同",
            proof="SSRF 请求 + 内网响应片段 + 直连对照",
            kind="exploit",
        ),
        ChainStep(
            do=("只读枚举 {internal_host} 已观测到的入口（{internal_targets}）：逐个 GET（≤5），"
                "记录状态/标题；不爆破、不写。"),
            expect="至少 1 个内网入口 200 且内容可识别（管理面/DB 管理/内部 Git/设置页）",
            proof="入口清单 + 状态码/标题（来自内网回显）",
            kind="exploit",
        ),
        ChainStep(
            do=("对最高价值内网入口取最小只读证据：{internal_goal}（源码回显/设置页/版本）；"
                "若为登录面，只用 1 个已知凭据登录一次，不爆破。"),
            expect="返回内部配置/管理面/源码等内容，证明内网边界被绕过",
            proof="内网高价值入口请求 + 响应原文片段",
            kind="exploit",
        ),
        ChainStep(
            do=("收口：把 SSRF URL→内网入口→回显原文 写回 finding #{source_finding}；"
                "把可复用的内网地址/凭据线索 record_fact；到此停止。"),
            expect="finding 证据含内网响应原文；内部资产/地址已 record_fact",
            proof="finding 证据更新 + 内部资产事实",
            kind="result",
        ),
    ),
    preconditions=("ssrf_primitive", "internal_target"),
)

TEMPLATES: dict[str, ChainTemplate] = {
    t.key: t for t in (
        _LFI_CREDS_LOGIN,
        _FILE_READ_SECRET_AUTH,
        _RCE_CONFIG_DB,
        _SQLI_PASSWORD_RESET_LOGIN,
        _SSRF_INTERNAL,
    )
}
TEMPLATE_KEYS: tuple[str, ...] = tuple(TEMPLATES)

#: 模板 → 适用的原语 kind（用于 `chain_plans` 选择；模板内部仍以具体槽位为准）。
PRIMITIVE_TEMPLATES: dict[str, tuple[str, ...]] = {
    "file_read": ("lfi_creds_login", "file_read_secret_auth"),
    "file_listing": ("file_read_secret_auth",),
    "rce": ("rce_config_db",),
    "sqli": ("sqli_password_reset_login",),
    "ssrf": ("ssrf_internal",),
}


def get(key: str) -> ChainTemplate | None:
    return TEMPLATES.get(str(key or ""))


def for_primitive(kind: str) -> tuple[ChainTemplate, ...]:
    return tuple(TEMPLATES[k] for k in PRIMITIVE_TEMPLATES.get(str(kind or ""), ()) if k in TEMPLATES)


def render_steps(template: ChainTemplate, slots: dict[str, Any]) -> list[dict[str, Any]]:
    """把模板步骤渲染成 ``{"n","do","expect","proof","kind"}`` 列表（缺失槽位保留原样）。"""

    def _fmt(text: str) -> str:
        try:
            return str(text).format(**slots)
        except (KeyError, IndexError, ValueError):
            return str(text)

    out: list[dict[str, Any]] = []
    for i, st in enumerate(template.steps, 1):
        out.append({"n": i, "do": _fmt(st.do), "expect": _fmt(st.expect),
                    "proof": _fmt(st.proof), "kind": st.kind})
    return out


def render(template: ChainTemplate, slots: dict[str, Any]) -> dict[str, Any]:
    """渲染一个模板为 chain plan 的文本/步骤部分（不含 graph 侧引用与去重键）。"""
    steps = render_steps(template, slots)
    return {
        "template": template.key,
        "title": template.title,
        "primitive": template.primitive,
        "workflow": template.workflow,
        "priority": template.priority,
        "objective": template.objective.format_map(_SafeSlots(slots)),
        "impact": template.impact.format_map(_SafeSlots(slots)),
        "expected_proof": template.expected_proof.format_map(_SafeSlots(slots)),
        "preconditions": list(template.preconditions),
        "destructive": bool(template.destructive),
        "requires_write_consent": bool(template.requires_write_consent),
        "steps": steps,
        "canary": CANARY_RULE,
        "stop_at_proof": True,
    }


class _SafeSlots(dict):
    """format_map 用：缺槽位时保留占位符而不是抛异常。"""

    def __missing__(self, key: str) -> str:  # type: ignore[override]
        return "{" + key + "}"


def discipline_block() -> str:
    """给 planner/worker 的深挖纪律（纯文本）。"""
    return "\n".join((
        "## 深挖与组合链纪律（非破坏性 canary · stop at proof）",
        "- **先复用已拿到的**：泄露的凭据/会话/原语先在一条链里用掉（读文件→凭据→登录→认证后数据；"
        "LFI→凭据→登录；RCE→配置→DB；SSRF→内网；SQLi→单账号重置→登录），不要回头重扫新面。",
        "- **同一会话串联**：链上的多步在一个意图/一个会话里按顺序走完；每步一个可观测 oracle"
        "（Set-Cookie/角色、认证后 200 内容、DB 身份/1 行、内网回显），失败按 failure_kind 归类并换下一个未用凭据/入口。",
        "- **非破坏性 canary**：" + CANARY_RULE,
        "- **停点**：" + STOP_RULE,
        "- " + FAILURE_RULE,
    ))


__all__ = [
    "CANARY_RULE",
    "STOP_RULE",
    "FAILURE_RULE",
    "ChainStep",
    "ChainTemplate",
    "TEMPLATES",
    "TEMPLATE_KEYS",
    "PRIMITIVE_TEMPLATES",
    "get",
    "for_primitive",
    "render",
    "render_steps",
    "discipline_block",
]
