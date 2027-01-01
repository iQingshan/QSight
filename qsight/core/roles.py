"""专业角色（docs/263；参考 DSH presets/subagents 的 scoped profile）。

不是多开模型：角色是**附加提示词 + 附加工具集 + 后续 workflow 语义**，由框架按
意图 payload.role 或通用特征注入；不隐藏 worker 原有核心工具（只增不减）。

高价值角色的完整定义（提示词变体 / 验收产物 / 交接 schema / 通用信号路由）在
``core/role_specialists.py``；这里把它合并进统一的 ``ROLES`` 字典，让
runner/subagents/worker/skill_router 继续只依赖 roles 这一层。
"""

from __future__ import annotations

import re
from typing import Any

from qsight.core import role_specialists as _specialists

ROLES: dict[str, dict[str, Any]] = {
    "chain_owner": {
        "name": "链拥有者 / 利用工程师",
        "prompt": (
            "你对一条已验证 finding 的**最后一步**负责：不是再找新面，而是把已知漏洞/影响"
            "推进到下一跳影响：先看有没有未复用凭据（泄露账号/口令/DB 配置/内部地址）或未证明的"
            "下一跳，把泄露凭据真正用于登录/查询/访问（文件读取→凭据→登录→认证后数据；LFI→凭据→登录；"
            "RCE→配置→DB；SSRF→内网回显；SQLi→单账号重置→登录）。每步先写 state_before，再做动作，"
            "写 state_after 与 oracle；优先复用现有会话/凭据/链，不重派已 blocked 的同族探索。"
            "非破坏性 canary：只读/最小状态变更优先，SQLi 写入只动 1 个测试账号（禁止批量），不删库/"
            "不写后门/不爆破；拿到能证明影响的最小证据（会话+认证后一页/一行/回显）就 report_finding + "
            "record_fact 收口（stop at proof），不扩大提取；同一 (凭据,入口) 失败一次即换下一个未用"
            "凭据/入口（最多 2 个），仍失败明确 blocked_by 与确切错误，不要用“试过了”结束。"
        ),
        "tools": ("run_oracle", "blind_extract", "graph_walk", "template_probe",
                  "race_experiment", "session_open", "session_send", "session_list", "business_flow",
                  "business_race", "evm_rpc", "agent_target_start", "agent_target_records",
                  "waf_mutate", "oast_new", "oast_check", "probe_matrix", "verify_finding",
                  "probe_api",
                  "credential_rule_infer",
                  "record_credential", "read_file", "grep_file",
                  "goal_list", "goal_update", "goal_todo", "subagent_run",
                  "identity_action", "identity_matrix",
                  "verify_http", "verify_ssrf", "verify_session", "verify_takeover",
                  "verify_business", "verify_timing", "verify_evm",
                  "verify_sqli", "verify_idor", "verify_ssti", "asset_search", "mine_params",
                  "vuln_matrix"),
    },
    "source_auditor": {
        "name": "源码审计",
        "prompt": (
            "你只对“输入→校验/过滤→sink→运行时验证”的因果链负责。先用 source_audit/read_file/"
            "grep_file 定位路由与 sink，写出文件:行与数据流；再用真实请求验证，"
            "只把有运行时证据的写成 finding。源码候选不是结论；不要盲目扫全量文件。"
        ),
        "tools": ("source_audit", "read_file", "grep_file", "apk_inspect", "bin_inspect",
                  "rev_template", "decode_blob", "http_request", "probe_format", "diff_responses",
                  "subagent_run"),
    },
    "business_tester": {
        "name": "业务逻辑 / 组合",
        "prompt": (
            "你负责业务状态机与不变量：先还原合法流程与约束，再用 business_flow 跑最小合法序列，"
            "用 business_race 做并发/重复/重放，检查数量、金额、库存、次数、权限是否违背不变量。"
            "每步输出客观字段；离群结果必须独立复现并证明影响，别停在“似乎可绕过”。"
        ),
        "tools": ("business_flow", "business_race", "race_experiment", "session_open", "session_send",
                  "session_list", "http_request", "probe_matrix", "probe_format", "diff_responses",
                  "record_credential", "oast_new", "oast_check", "subagent_run",
                  "identity_action", "identity_matrix"),
    },
    "api_tester": {
        "name": "API / 请求体探测",
        "prompt": (
            "你负责 REST/JSON/form 组件的字段级验证：先用 probe_api 从响应提取 schema，"
            "再对关键字段做缺失/空值/类型/对象 ID/权限字段变异，并做匿名/低权/高权对照。"
            "把请求体组件、字段、认证、响应差异和覆盖写回；不能只打 URL。"
        ),
        "tools": ("probe_api", "probe_matrix", "probe_format", "http_request",
                  "credential_rule_infer",
                  "diff_responses", "traffic_search", "traffic_get", "session_open",
                  "session_send", "session_list", "record_credential", "identity_action",
                  "identity_matrix", "record_fact", "report_finding", "verify_http",
                  "verify_idor", "mine_params", "vuln_matrix", "load_skill", "subagent_run"),
    },
    "protocol_tester": {
        "name": "协议 / Agent / 合约 / 移动端",
        "prompt": (
            "你负责协议与运行时边界：Agent-as-target 用 agent_target_start 搭 fake endpoint 观测/"
            "替换模型协议；合约用 evm_rpc/keccak256 只读验证状态与随机性；"
            "Android 先 apk_inspect/source_audit 还原设备/环境检测与接口，再按真实协议重放；"
            "WAF 用 waf_mutate 做解析差分；遇到 JS/风控挑战先 browse/session 取得挑战 cookie 并复用，"
            "不要在缺 cookie 时反复重放同一业务接口。所有方案必须落到可观测 oracle/flag。"
        ),
        "tools": ("agent_target_start", "agent_target_records", "agent_target_stop",
                  "agent_target_respond", "evm_rpc", "keccak256", "android_profile",
                 "apk_inspect", "bin_inspect", "waf_mutate", "session_open", "session_send",
                  "tcp_probe", "source_audit", "read_file", "grep_file", "browse",
                  "subagent_run"),
    },
    "verifier": {
        "name": "独立验证",
        "prompt": (
            "你负责独立确认 finding 的级别：疑点/可复现/影响已证明。必须重放最小请求并核对证据；"
            "状态码/长度差异不算影响，只有读到不该读的数据、状态变化、执行/flag 才算 impact。"
            "记录错误/缺口并给下一步；不要修改原始证据来迁就结论。"
        ),
        "tools": ("verify_finding", "discard_finding", "diff_responses", "traffic_get",
                  "http_request", "session_list", "report_finding", "evidence_search",
                  "subagent_run", "identity_action", "identity_matrix",
                  "verify_ssrf", "verify_http", "verify_session", "verify_takeover",
                  "verify_business", "verify_timing", "verify_evm",
                  "verify_sqli", "verify_idor", "verify_ssti"),
    },
    "coverage_manager": {
        "name": "覆盖管理",
        "prompt": (
            "你负责端点 × 身份 × 维度覆盖：从 JS/源码/OpenAPI/GraphQL/APK/已观测流量补入口，"
            "建身份池并对每个入口做匿名/普通/低权/高权对照；每次只补高价值缺口，"
            "避免在同一入口/同一组合重复。把新入口与覆盖变化写 record_fact/资产并进入 finding 验证。"
        ),
        "tools": ("discover_endpoints", "harvest_frontend", "graphql_introspect", "source_audit",
                  "graph_walk",
                  "probe_matrix", "probe_variants", "probe_many", "session_open", "session_send",
                  "session_list", "record_credential", "http_request", "read_file",
                  "identity_action", "identity_matrix",
                  # Campaign V2 deterministic batch / authz experiment intents are
                  # classified as coverage_manager (覆盖/入口/矩阵/身份对照).  These
                  # tools must be on the role surface or the runtime role guard
                  # rejects every campaign_v2_batch call (12/12 observed).
                  "campaign_v2_batch", "run_authz_experiment", "asset_search", "mine_params",
                  "vuln_matrix"),
    },
    "worker": {"name": "执行者", "prompt": "", "tools": ()},
}

# 高价值角色 overlay：新角色直接加入；已有的 source_auditor/verifier 用专业化提示词，
# 工具取「旧角色 ∪ 专业化子集」（只增不减，老测试/老配置仍然可达）。
for _key, _rspec in _specialists.ROLES.items():
    _legacy = ROLES.get(_key)
    if _legacy is None:
        ROLES[_key] = {"name": _rspec.name, "prompt": _rspec.prompt,
                       "tools": tuple(_rspec.tools)}
    else:
        ROLES[_key] = {
            "name": _legacy.get("name") or _rspec.name,
            "prompt": _rspec.prompt,
            "tools": tuple(dict.fromkeys([*_legacy.get("tools", ()), *_rspec.tools])),
        }

_ROLE_ORDER = ("verifier", "source_auditor", "business_tester", "api_tester", "protocol_tester",
               "coverage_manager", "chain_owner")

#: 明确的「复核/证伪」措辞优先走旧 verifier，避免被 oracle/critic 信号抢走。
_STRONG_VERIFY_RE = re.compile(r"复核|独立验证|独立复验|复验|误报|证伪|独立复现", re.I)

#: 报告/结论类意图的 technique：这类意图要产出汇总报告，不是独立复核。
#: 命中的意图直接回落 worker，避免 ``role_handoff`` 强制要求 verifier 的 verdict 产物。
_REPORT_TECHNIQUE_RE = re.compile(
    r"^(?:final[\s_-]*)?report(?:ing)?$|^conclusions?$|^final[\s_-]*conclusions?$", re.I)

#: 明确的报告/结论交付措辞（不含单纯的「复现/验证」字样）。
#: 交付物是报告/结论，而不是重放验证：即使摘要里出现「复现步骤」「复核结果」等
#: 内容性描述，也不应把整个意图判成 verifier。
_REPORT_INTENT_RE = re.compile(
    r"形成(?:最终|正式)?(?:结论|报告)|汇总结论|结论汇总|"
    r"(?:生成|撰写|编写|输出|整理|提交|产出|写)(?:一份|最终|汇总|总体|复核|正式)?报告|"
    r"最终报告|汇总报告|总结报告|报告生成|"
    r"\bfinal[\s_-]*report\b|"
    r"\b(?:generate|write|produce|compile|draft)\b.{0,24}\breport\b|"
    r"\b(?:summari[sz]e|form|draw)\b.{0,24}\bconclusions?\b",
    re.I,
)


def is_report_intent(summary: str = "", payload: dict[str, Any] | None = None) -> bool:
    """判断意图是否为报告/结论类（按 technique 或明确的交付措辞）。

    这类意图只汇总已有结论，不应套用 verifier 的 verdict/claim_under_test/replay
    交接约束，也不应因摘要里顺带出现「复现步骤」而被 ``infer_role`` 判成 verifier。
    """
    p = payload if isinstance(payload, dict) else {}
    tech = re.sub(r"[\s-]+", "_", str(p.get("technique") or "").strip())
    if tech and _REPORT_TECHNIQUE_RE.search(tech):
        return True
    return bool(_REPORT_INTENT_RE.search(str(summary or "")))


_TRIGGERS: dict[str, re.Pattern[str]] = {
    "verifier": re.compile(r"复核|验证|复现|影响已证明|证伪|误报|verify|impact|reproduce", re.I),
    "source_auditor": re.compile(r"源码|审计|数据流|反编译|逆向|apk|dex|elf|固件|sink|"
                                 r"校验|过滤|source", re.I),
    "business_tester": re.compile(r"下单|支付|订单|库存|余额|优惠券|券|结算|金额|核销|限购|"
                                  r"组合购|抽奖|点赞|工作流|并发|竞态|race|不变量", re.I),
    # Cost guard (task-40): only API/request-shape signals infer api_tester.
    # Generic discovery wording such as 表单 / 字段 / 请求体 / 初始密码 used to
    # match here and turned ordinary page/JS enumeration intents into
    # api_tester, which then had to satisfy probe_api/role gates.  Those
    # generic words are intentionally absent; API-specific markers (api/rest/
    # json/form, probe_api/probe_format, content-type, mass assignment, ...)
    # still classify.  The worker also skips the required-tool finish gate for
    # an *inferred* api_tester (see graphs/worker.py + toolkit.finish_intent).
    "api_tester": re.compile(r"(?:^|[^a-z])(?:api|rest|json|form)(?:[^a-z]|$)|接口|"
                             r"probe_(?:api|format)|content-type|mass.?assignment|批量赋值",
                             re.I),
    "protocol_tester": re.compile(r"agent|智能体|模型端点|prompt|llm|合约|solidity|evm|eth_|"
                                  r"blockhash|keccak|android|可信设备|attestation|证书|pinning|"
                                  r"native|so 文件|waf|parser|宽字节|协议", re.I),
    "coverage_manager": re.compile(r"覆盖|端点|入口|清单|补测|参数发散|授权矩阵|会话获取|"
                                   r"身份对照|js 路由|openapi|graphql|harvest", re.I),
    "chain_owner": re.compile(r"取目标物|证明影响|利用|exploit|payload|rce|ssti|命令执行|读文件|"
                              r"提权|接管|continuing|管理员|admin|flag", re.I),
}


def valid(role: str) -> bool:
    return normalize_role(role) in ROLES


def role_names() -> list[str]:
    """全部可选角色 key（含高价值专业化角色，供 subagent 参数描述/UI 选择）。"""
    return list(ROLES)


def normalize_role(role: str) -> str:
    """别名归一（oracle/browser/exploit/strategy 等），未知值原样返回。"""
    return _specialists.normalize_role(role)


def infer_role(summary: str = "", payload: dict[str, Any] | None = None) -> str:
    p = payload if isinstance(payload, dict) else {}
    for _k in ("role", "specialist", "role_specialist"):
        _cand = normalize_role(str(p.get(_k) or ""))
        if _cand and valid(_cand):
            return _cand
    text = str(summary or "")
    # 报告/结论类意图优先回落 worker：产出是报告而不是独立复核，不能因摘要里的
    # 「复现步骤」等字样命中 verifier 触发词，进而被 role_handoff 要求 verdict。
    # 显式 payload.role 已在上面处理；真正的复核/验证意图（无报告交付措辞）仍走
    # 下面的 verifier 路径。
    if is_report_intent(text, p):
        return "worker"
    if p.get("finding_id") or p.get("exploit_mode"):
        return "chain_owner"
    # 明确复核语义优先于 oracle/critic；其余新角色只按通用意图形态选，不绑定目标。
    if _STRONG_VERIFY_RE.search(text):
        return "verifier"
    _pick = _specialists.select_role(text, only=_specialists.NEW_ROLE_KEYS)
    if _pick and _pick != "worker":
        return _pick
    for r in _ROLE_ORDER:
        if _TRIGGERS[r].search(text):
            return r
    return "worker"


def prompt_for(role: str, variant: str = "") -> str:
    r = normalize_role(role)
    if r in _specialists.ROLES:
        return _specialists.prompt_for(r, variant)
    r = ROLES.get(r)
    return str(r.get("prompt") or "") if r else ""


def name_for(role: str) -> str:
    r = ROLES.get(normalize_role(role))
    return str(r.get("name") or role or "worker") if r else str(role or "worker")


def tools_for(role: str) -> tuple[str, ...]:
    r = ROLES.get(normalize_role(role))
    return tuple(r.get("tools") or ()) if r else ()


REQUIRED_TOOLS: dict[str, tuple[str, ...]] = {
    "verifier": ("verify_finding", "verify_ssrf", "verify_http", "verify_session",
                 "verify_takeover", "verify_business",
                 "verify_timing", "verify_evm", "verify_sqli", "verify_idor", "verify_ssti"),
    "business_tester": ("business_flow", "business_race", "verify_business"),
    "source_auditor": ("source_audit", "read_file", "grep_file", "apk_inspect", "bin_inspect"),
    "api_tester": ("probe_api", "probe_matrix", "probe_format", "identity_action"),
    "coverage_manager": ("identity_action", "identity_matrix", "probe_matrix", "probe_many",
                         "harvest_frontend", "discover_endpoints",
                         "campaign_v2_batch", "run_authz_experiment"),
}


def required_tools(role: str) -> tuple[str, ...]:
    r = normalize_role(role)
    if r in _specialists.ROLES:
        return tuple(dict.fromkeys([*REQUIRED_TOOLS.get(r, ()),
                                    *_specialists.required_tools(r)]))
    return tuple(REQUIRED_TOOLS.get(r, ()))


_CHECKLIST: dict[str, str] = {
    "chain_owner": ("完成前自检：state_before/state_after/oracle 至少给出可观测变化；"
                    "已验证原语泄露的凭据/会话真的被复用（或写明被拒的确切错误）；"
                    "非破坏性 canary、拿到最小证明即停；目标满足就收回 Goal，失败写 blocked_by + next_hint。"),
    "source_auditor": ("完成前自检：必须落到 输入→校验→sink→运行时证据；"
                       "优先用 source_audit/read_file/grep_file，候选必须经过真实请求验证。"),
    "business_tester": ("完成前自检：有合法基线、状态字段、最少一条不变量/并发/重放变异；"
                        "优先用 business_flow/business_race/identity_action/verify_business。"),
    "api_tester": ("完成前自检：至少提取一次请求体/响应 schema，覆盖至少一个字段的缺失/空/类型或"
                   "权限字段变异，并做身份对照；只有字段级响应差异才算候选影响。"),
    "protocol_tester": ("完成前自检：有可观测 oracle；合约用 evm_rpc/verify_evm，"
                        "Agent 用 agent_target_*，WAF 用 waf_mutate，Android 标明动态能力缺口。"),
    "verifier": ("完成前自检：至少用一次类别 verify_* 或 verify_finding；"
                 "状态码/长度差异不等于影响；结论必须绑定可重复响应/数据证据。"),
    "coverage_manager": ("完成前自检：按 workflow 覆盖门禁补身份/业务/注入等缺口；"
                         "优先用 identity_action/identity_matrix/business_flow，不重复同一请求。"),
}


def render(role: str, variant: str = "") -> str:
    r = normalize_role(role)
    if r in _specialists.ROLES:
        return _specialists.render(r, variant)
    p = prompt_for(r, variant)
    if not p:
        return ""
    extra = _CHECKLIST.get(r, "")
    if "subagent_run" in tools_for(r):
        extra += (" 复杂且可隔离的子任务（源码审计/业务剖析/独立验证）必须实际调用 "
                  "`subagent_run`，不能自己在同一段上下文里既当执行者又当复核者；"
                  "收到结构化 self_eval/evidence 后写入 chain/finding/goal。")
    return f"## 角色：{name_for(r)}\n{p}" + (f"\n\n{extra}" if extra.strip() else "")
