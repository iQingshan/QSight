"""高价值角色专业化（role specialization）：提示词 / 工具子集 / 验收产物 / 交接 schema。

设计约束（与 docs/263 的 roles.py 一脉相承，但更聚焦「高价值角色的可验收交付」）：

- **通用**：路由只依据意图形态与可观测性信号（盲信号、浏览器渲染、源码数据流、
  最后一步利用、结论反证、路线取舍、独立验证），不写死任何目标、产品、题面、路径、
  域名或 flag 形态。换一个目标，规则与提示词原样适用。
- **可选中**：``payload["role"]`` / ``payload["specialist"]`` / 参数 ``requested`` 显式
  选择优先；否则按 ``ROLE_SELECTORS`` 通用信号推断；全不命中回落到 ``worker``。
  提示词支持 ``full`` / ``concise`` 两个变体（payload ``role_variant`` 也可选）。
- **只增不减**：角色只是附加提示词 + 附加工具 + 验收约束，不削减 worker 核心工具；
  工具名必须来自 ``agents.T_WORKER``（真实工具面），由测试钉住。
- **可验收**：每个角色声明至少三件 acceptance artifact，并带 evidence_refs；
  交接输入/输出是标准 JSON Schema 子集，``validate_handoff`` 可直接校验。
- **数据驱动**：``ROLES`` 是唯一事实来源；roles.py 合并它，agents.py 用它生成
  agent 配置默认值，skill_router.py 用它绑定方法论技能，worker 渲染它作为角色块。
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping

STR = "string"
ARR = "array"
BOOL = "boolean"
INT = "integer"

#: 用户的「高价值角色」清单（稳定顺序，供 UI / 测试 / select_role 使用）。
HIGH_VALUE_ROLES: tuple[str, ...] = (
    "strategist",
    "oracle_engineer",
    "exploit_builder",
    "source_auditor",
    "browser_client",
    "verifier",
    "critic",
)
#: 本次新增、尚未在旧 roles.py 中出现的角色（roles.infer_role 的推断候选）。
NEW_ROLE_KEYS: tuple[str, ...] = (
    "strategist",
    "oracle_engineer",
    "exploit_builder",
    "browser_client",
    "critic",
)
#: 旧 roles.py 已注册、可通过显式 payload 透传的角色；让 select_role 可独立使用。
PASSTHROUGH_ROLES: frozenset[str] = frozenset({
    "worker", "chain_owner", "business_tester", "api_tester", "protocol_tester",
    "coverage_manager",
})
#: 显式/自然语言别名（统一转小写下划线后匹配）。
ROLE_ALIASES: dict[str, str] = {
    "strategist": "strategist",
    "strategy": "strategist",
    "strategic": "strategist",
    "planner_role": "strategist",
    "oracle_engineer": "oracle_engineer",
    "oracle": "oracle_engineer",
    "oracle_engineering": "oracle_engineer",
    "exploit_builder": "exploit_builder",
    "exploit": "exploit_builder",
    "exploitation": "exploit_builder",
    "source_auditor": "source_auditor",
    "auditor": "source_auditor",
    "source-audit": "source_auditor",
    "source_audit": "source_auditor",
    "browser_client": "browser_client",
    "browser": "browser_client",
    "browserclient": "browser_client",
    "verifier": "verifier",
    "verify": "verifier",
    "verification": "verifier",
    "critic": "critic",
    "red_team": "critic",
    "redteam": "critic",
}


def normalize_role(role: str) -> str:
    """把别名/大小写/连字符归一到规范角色 key；未知值原样（小写去空格）返回。"""
    raw = str(role or "").strip()
    if not raw:
        return ""
    norm = re.sub(r"[\s\-]+", "_", raw.lower())
    return ROLE_ALIASES.get(norm, raw)


# --------------------------------------------------------------------------- #
# JSON Schema 小工具（只使用标准 JSON Schema 子集，零外部依赖）
# --------------------------------------------------------------------------- #
def _f(desc: str, type_: str = STR, *, enum: Iterable[str] | None = None,
       items: dict[str, Any] | None = None, min_length: int | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {"type": type_, "description": desc}
    if enum is not None:
        out["enum"] = list(enum)
    if items is not None:
        out["items"] = items
    if min_length is not None:
        out["minLength"] = int(min_length)
    return out


def _obj(required: Iterable[str], properties: Mapping[str, Any], *,
         title: str = "", description: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {
        "type": "object",
        "required": list(required),
        "properties": dict(properties),
        "additionalProperties": True,
    }
    if title:
        out["title"] = title
    if description:
        out["description"] = description
    return out


def _arr(desc: str) -> dict[str, Any]:
    return _f(desc, ARR, items={"type": STR})


@dataclass(frozen=True, slots=True)
class ArtifactSpec:
    """一个验收产物：完成前必须能给出、且可回指证据的结构化产物。"""

    id: str
    title: str
    description: str
    fields: tuple[str, ...] = ()
    evidence_refs: bool = True

    def schema(self) -> dict[str, Any]:
        props: dict[str, Any] = {name: _f(f"{self.title} · {name}") for name in self.fields}
        if self.evidence_refs:
            props["evidence_refs"] = _arr("支撑本产物的证据引用（traffic/activity/finding/trace 句柄或原文定位）")
        return _obj(self.fields, props, title=self.title, description=self.description)


def _art(aid: str, title: str, desc: str, fields: Iterable[str], *,
         evidence: bool = True) -> ArtifactSpec:
    return ArtifactSpec(id=aid, title=title, description=desc,
                        fields=tuple(fields), evidence_refs=evidence)


@dataclass(frozen=True, slots=True)
class RoleSpec:
    key: str
    name: str
    summary: str
    prompt: str
    tools: tuple[str, ...]
    required_tools: tuple[str, ...]
    acceptance: tuple[ArtifactSpec, ...]
    handoff_in: dict[str, Any]
    handoff_out: dict[str, Any]
    selectors: tuple[str, ...] = ()
    concise: str = ""
    skills: tuple[str, ...] = ()
    self_check: str = ""
    exploit_mode: bool = False
    min_steps: int = 28


def _build_role(*, key: str, name: str, summary: str, prompt: str, concise: str,
                tools: Iterable[str], required_tools: Iterable[str],
                acceptance: Iterable[ArtifactSpec], selectors: Iterable[str],
                skills: Iterable[str], self_check: str,
                input_extra: Mapping[str, Any] | None = None,
                exploit_mode: bool = False, min_steps: int = 28) -> RoleSpec:
    arts = tuple(acceptance)
    in_props: dict[str, Any] = {
        "objective": _f("本次交接要达成的目标；子 Agent 只能看到这份交接，必须自包含"),
        "context": _f("已知上下文：目标范围、已确认事实、已尝试方向与结果"),
        "evidence_refs": _arr("可回查的证据句柄（traffic/finding/activity/trace）"),
        "constraints": _f("限制：授权范围、身份、步数/预算、禁止事项"),
        "done_when": _f("可观测的完成判据"),
        "handoff_from": _f("交接方角色或意图标识"),
        "artifact_refs": _arr("已产出的验收产物/记录引用"),
    }
    if input_extra:
        in_props.update(dict(input_extra))
    handoff_in = _obj(["objective"], in_props, title=f"{key} handoff input",
                      description="父角色/意图交给本角色的自包含任务描述")
    out_props: dict[str, Any] = {
        "role": _f("角色 key（固定为本角色）", enum=[key]),
        "done": _f("是否按验收产物完成（未完成请填 blocked_by 与 next_hint）", BOOL),
        "summary": _f("一句话结论：完成了什么 / 卡在哪"),
        "evidence_refs": _arr("本交接引用的证据句柄"),
        "blocked_by": _f("受阻原因（未完成时必填）"),
        "next_hint": _f("下一步可执行动作（含目标/接口/参数/判据）"),
    }
    for art in arts:
        out_props[art.id] = art.schema()
    handoff_out = _obj(
        ["role", "done", "summary", "evidence_refs", *[a.id for a in arts]], out_props,
        title=f"{key} handoff output",
        description="角色交回的结构化结果：验收产物 + 证据引用 + 阻塞/下一步")
    return RoleSpec(
        key=key, name=name, summary=summary, prompt=prompt.strip(), concise=concise.strip(),
        tools=tuple(dict.fromkeys(str(t) for t in tools)),
        required_tools=tuple(dict.fromkeys(str(t) for t in required_tools)),
        acceptance=arts, handoff_in=handoff_in, handoff_out=handoff_out,
        selectors=tuple(selectors), skills=tuple(skills), self_check=self_check.strip(),
        exploit_mode=bool(exploit_mode), min_steps=int(min_steps),
    )


# --------------------------------------------------------------------------- #
# 角色定义：prompt / tools / acceptance / handoff / selectors / skills
# --------------------------------------------------------------------------- #
_ROLES: dict[str, RoleSpec] = {}


def _register(spec: RoleSpec) -> None:
    _ROLES[spec.key] = spec


_register(_build_role(
    key="strategist",
    name="策略规划 / 路线取舍",
    summary="盘点证据、选择下一条最高信息路线、明确放弃与交接；不亲自堆请求。",
    prompt="""\
你不亲自堆请求。你的职责是在一条意图内做**路线取舍**：先盘点已有证据、假设与覆盖缺口，
再决定下一步投入哪条路线、放弃哪条、何时交给执行角色。
- 先读：`list_findings` / `list_assets` / `node_detail` / `get_worker_trace` /
  `search_all_worker_traces` / `traffic_search` / `evidence_search` / `goal_list`；
  不重复已 blocked 或已被证据排除的方向。
- 产出一个可执行选择：`chosen`（下一步动作 + 负责角色 + 预算）、`rejected`（至少一条被否路线
  及证据）、`stop_condition`（出现什么观察就停/换线）。
- 证据不足时先补信息或交接给对应角色；不要凭直觉断言漏洞，任何结论都要能回指证据引用。
- 完成时把可交接目标写进 `handoff_plan`（to_role / objective / expected_artifact），
  由后续角色执行；受阻则 `finish_intent(done=false, blocked_by=..., next_hint=...)`。""",
    concise="你是策略规划者：只做路线取舍与下一步选择。先读证据，再给出 chosen / rejected / "
            "next_action / stop_condition，并明确交给哪个角色；不重复已排除方向。",
    tools=(
        "list_findings", "list_assets", "node_detail", "get_worker_trace",
        "search_all_worker_traces", "traffic_search", "traffic_get", "evidence_search",
        "goal_list", "goal_update", "goal_todo", "record_hypothesis", "search_experience",
        "record_experience", "exploit_search", "read_file", "write_file", "load_skill",
        "list_skills", "invalidate_fact", "subagent_run", "record_fact", "report_finding",
        "finish_intent",
    ),
    required_tools=("record_hypothesis", "goal_update", "goal_todo", "evidence_search",
                    "invalidate_fact", "search_experience"),
    acceptance=(
        _art("situation", "当前局面", "已有事实、未知项、约束与已排除方向",
             ("goal", "established", "unknown", "constraints", "ruled_out")),
        _art("route_decision", "路线决定", "选择与放弃都必须有依据，且可观测何时停",
             ("chosen", "rejected", "rationale", "next_action", "stop_condition")),
        _art("handoff_plan", "交接计划", "明确下一角色、目标与期望产物，保证可执行",
             ("to_role", "objective", "expected_artifact"), evidence=False),
    ),
    selectors=(
        r"策略(?:选择|规划|复盘|判断|取舍)|制定策略|路线(?:选择|取舍|规划)|选择路线|换线|"
        r"切换(?:路线|方向)|放弃(?:该|这条)?方向|主攻方向|资源分配|下一步(?:规划|优先级|做什么)|"
        r"优先级排序|止损|僵局|卡住|没有进展|投入产出|strateg(?:y|ic|ise|ize)|route selection|"
        r"next best|triage|prioriti[sz]e|stalled|dead ?end",
    ),
    skills=("strategist",),
    self_check="完成前自检：`situation` / `route_decision` / `handoff_plan` 齐全；"
               "chosen 有证据依据，rejected 至少一条，stop_condition 可观测；不重复已排除路线。",
    input_extra={
        "candidate_routes": _arr("待比较的候选路线/方向（可多条）"),
        "step_budget": _f("本意图可用的步数/预算"),
    },
))


_register(_build_role(
    key="oracle_engineer",
    name="Oracle 设计 / 盲信号提取",
    summary="为不回显、噪声大或布尔/时延/带外信号构造可重复对照的 oracle，并受控提取。",
    prompt="""\
你负责为**不回显 / 不确定 / 噪声大**的信号构造可重复、可对照的 oracle，并据此提取结论。
- 先把待证命题写成二值条件（true / false）：设计正对照（条件应成立）与负对照（条件应不成立），
  必要时用已知真/假样本标定；同时记录基线、阈值/间隔与重复次数。
- 用 `run_oracle` / `probe_matrix` 做受控对照，`probe_many` / `diff_responses` 比较；
  带外信号用 `oast_new` / `oast_check`；至少重复 2–3 次，避免把单次差异当成影响。
- 正负对照稳定后**优先用 `blind_extract`** 按 chunk 提取（rule 直接用 run_oracle 的
  stable verdict / effective_rule），不要手写逐字符 bash 循环；oracle 不稳定时回到
  `run_oracle` 换 oracle 类型/重做对照（不要重复同一 payload）。
- 逐字符/逐位提取时固定编码、字符集与顺序，每轮只变一个变量；失败就换编码或条件，
  不重复同一 payload。
- oracle 只能证明“信号存在”；要写成 finding 还需要可复现的影响证据
  （读到数据 / 状态变化 / 执行 / 目标物）；没有影响证据就标为候选或 `record_fact`。
- 收尾给出 `oracle_design` / `calibration` / `extraction` 三件产物；
  无法构造稳定 oracle 时写 `blocked_by` 与下一步。""",
    concise="你是 oracle 工程师：为盲/弱信号写二值命题，做正负对照与重复，标定基线和阈值，"
            "再固定编码逐位提取；单次差异不是影响。",
    tools=(
        "run_oracle", "blind_extract", "probe_matrix", "probe_many", "probe_variants", "probe_format",
        "diff_responses", "probe_api", "oast_new", "oast_check", "traffic_get",
        "traffic_search", "http_request", "bash", "read_file", "write_file", "record_fact",
        "report_finding", "finish_intent", "subagent_run", "load_skill",
    ),
    required_tools=("run_oracle", "probe_matrix", "diff_responses", "oast_check"),
    acceptance=(
        _art("oracle_design", "Oracle 定义", "二值命题、可观测信号、正负对照与阈值必须可复现",
             ("claim", "signal", "positive_control", "negative_control", "baseline",
              "threshold", "trials", "encoding")),
        _art("calibration", "标定记录", "记录实际观测、分离度、噪声与置信度，不夸大单次结果",
             ("observations", "separation", "confidence", "caveats")),
        _art("extraction", "提取结果", "编码、字符集、下一探测与已得结果；失败给出替代条件",
             ("method", "charset", "next_probe", "result")),
    ),
    selectors=(
        r"盲注|盲打|盲信号|不回显|无回显|回显(?:差异|不稳定)|布尔(?:条件|判断|oracle)|"
        r"时间盲|时延盲|oracle|逐字符|逐位|按字符|字符(?:提取|枚举|爆破)|字母表|"
        r"二分(?:法|查找|提取)|真值表|truth ?table|条件表达式|条件成立|条件不成立|"
        r"时延阈值|基线噪声|正负对照|正(?:例|对照).{0,16}负(?:例|对照)|负(?:例|对照).{0,16}正(?:例|对照)",
    ),
    skills=("oracle-engineer",),
    self_check="完成前自检：至少一对正/负对照与一次重复；记录基线、阈值与样本数；"
               "单次差异不得写成影响；提取固定编码与字符集。",
    input_extra={
        "claim": _f("待构造 oracle 的二值命题（true/false）"),
        "channel": _f("可观测通道：响应差异 / 时延 / 状态 / 回连 / 数据变化"),
    },
))


_register(_build_role(
    key="exploit_builder",
    name="利用构建 / 最后一步",
    summary="把已验证漏洞推进成最小利用链：显式状态转移、每步 oracle、影响证据闭环。",
    prompt="""\
你负责把**已验证的漏洞/影响**推进成最小利用链，拿到目标数据、状态变化或目标物。
- 先明确 `state_before`（身份/会话/数据/权限）与目标 `state_after`；每一步只改一个变量，
  并写明 `oracle`（状态码/长度/时延/回连/数据变化）。
- **先复用，再开新面**：已有 verified 原语时先看还有没有未复用凭据/未证明的下一跳影响 ——
  文件读取/泄露→用其中凭据登录→带会话访问认证后入口；LFI→凭据→登录；RCE→配置→DB；
  SSRF→内网入口回显；SQLi→单账号重置→登录。把泄露的账号口令/DB 配置/内部地址真正用起来，
  不要停回原语本身，也不要回头重扫同族新面。
- **非破坏性 canary**：只读/最小状态变更优先（`SELECT current_user()`、1 行或计数、一页/一条记录、
  一个内网入口回显）；不批量修改/删除、不写后门、不 dump 全库、不爆破。SQL 注入先只读证明；
  确需写入时只重置 1 个测试账号为唯一随机口令（禁止 `OR 1=1` 批量），记录 affected=1 与回滚/限制。
- **stop at proof**：拿到能证明影响的最小证据（会话+角色、认证后一页/一条记录、DB 身份或 1 行、
  内网回显）就 `report_finding`（根因 + 请求/响应原文）+ `record_fact` + `finish_intent`
  （state_before / state_after / oracle）收口；不扩大提取、不反复登录同一组合。
- **凭据失败不循环**：同一 (凭据,入口) 最多试 1 次并记录确切错误（被拒/401/404/不可达）；
  换下一个不同的未用凭据或入口（最多 2 个）；仍失败写 `blocked_by` + `failure_kind`。
- 优先复用已有会话、凭据、接口与同族成功步骤（`session_open` / `session_send`、
  `traffic_search`、`get_worker_trace`），不重跑已失败的同 payload；必要时用 `probe_matrix`
  做身份/参数对照，`identity_action` 建立身份；`upload_file` / `jwt_tool` / `waf_mutate` /
  `business_flow` / `evm_rpc` / `agent_target_start` 等按实际信号选用。
- 每步都把实际请求与响应证据留下：`report_finding`（带影响与请求/响应原文）、
  `record_fact`（数据原文）、`finish_intent` 的 state_before / state_after / oracle。
- 能力工具优先于手写脚本：对象 ref/related 关系用 `graph_walk`，模板/渲染点用
  `template_probe`，并发/幂等/重放用 `race_experiment`，稳定盲 oracle 用
  `blind_extract`；oracle 不稳定时用 `run_oracle` 重做对照。
- 卡住必须给 `blocked_by`（缺会话/缺前置/缺参数/范围限制）与可执行的 `next_hint`，
  别用“试过了”或空 done 结束。""",
    concise="你是利用构建者：先复用已验证原语泄露的凭据/会话（文件读取→登录→认证后数据、RCE→配置→DB、"
            "SSRF→内网、SQLi→单账号重置→登录），以非破坏性 canary 拿到最小证明即停；"
            "同 (凭据,入口) 失败一次换下一个；受阻写 blocked_by + next_hint。",
    tools=(
        "run_oracle", "blind_extract", "graph_walk", "template_probe", "race_experiment",
        "session_open", "session_send", "session_list", "probe_matrix", "probe_api",
        "probe_format", "probe_variants", "upload_file", "jwt_tool", "waf_mutate",
        "identity_action", "identity_matrix", "business_flow", "business_race", "evm_rpc",
        "keccak256", "agent_target_start", "agent_target_records", "agent_target_respond",
        "agent_target_stop", "oast_new", "oast_check", "credential_rule_infer",
        "record_credential", "list_credentials", "read_file", "write_file", "grep_file",
        "bash", "traffic_get", "traffic_search", "evidence_search", "goal_list",
        "goal_update", "goal_todo", "subagent_run", "load_skill", "exploit_search",
        "rev_template", "apk_inspect", "bin_inspect", "verify_finding", "verify_http",
        "verify_idor", "verify_ssti", "mine_params", "vuln_matrix",
        "http_request", "report_finding", "record_fact", "finish_intent",
    ),
    required_tools=("probe_matrix", "session_open", "identity_action", "business_flow",
                    "evm_rpc", "agent_target_start", "waf_mutate", "upload_file",
                    "verify_finding", "verify_http"),
    acceptance=(
        _art("exploit_plan", "利用计划", "前置条件、最小步骤与每步 oracle，给出失败回退",
             ("chain", "prerequisites", "state_before", "state_after", "oracle", "fallback")),
        _art("execution_trace", "执行记录", "逐步记录实际动作、观测与状态变化，不跳步",
             ("steps", "result", "state_before", "state_after", "oracle")),
        _art("impact_proof", "影响证明", "影响类型、可回指的数据/状态证据与可复现性",
             ("impact", "impact_type", "data_ref", "reproducibility", "limitations")),
    ),
    selectors=(
        r"利用链|利用构建|构造利用|利用脚手架|链式利用|武器化|exploit_builder|exploit builder|"
        r"最后一步|末端利用|状态转移|state_before|state_after|从已验证到影响|"
        r"已验证.{0,16}(?:取|读|执行|拿|外带)|数据外带|读取目标数据|取数链|利用脚本|"
        r"payload ?链|拿到?目标物|取目标物|证明影响|深挖链|凭据复用|复用凭据|"
        r"组合利用|非破坏性\s*canary|stop\s+at\s+proof",
    ),
    skills=("exploit-builder",),
    self_check="完成前自检：state_before / state_after / oracle 可观测；每步有请求/响应证据；"
               "未复用凭据已真正用于登录/查询（或写明被拒）；非破坏性 canary、拿到最小证明即停；"
               "未反复登录同一组合；受阻写 blocked_by + next_hint。",
    input_extra={
        "finding_ref": _f("已验证 finding / 证据引用"),
        "state_before": _f("利用前的身份/会话/数据/权限状态"),
        "preconditions": _f("已具备的前置条件（会话、凭据、入口、字段）"),
    },
    exploit_mode=True, min_steps=40,
))


_register(_build_role(
    key="source_auditor",
    name="源码审计 / 数据流",
    summary="定位 输入→校验/过滤→sink 的可达数据流，用真实请求做运行时验证。",
    prompt="""\
你负责把源码/包/二进制里的**输入→校验/过滤→sink**因果链查清，并回到运行时验证。
- 先定位源码与可达入口：`source_audit` / `read_file` / `grep_file` / `harvest_frontend` /
  `discover_endpoints` / `apk_inspect` / `bin_inspect` / `rev_template` / `decode_blob`；
  只读必要文件，不盲扫全量。
- 每个候选写清 `文件:行`、输入源、校验/过滤点、sink、前置条件与可绕过点；
  区分静态候选与已证实漏洞。
- 渲染/模板/主题类 sink 先 `template_probe` 发算术指纹确认求值 vs 反射；ref/related
  关系接口用 `graph_walk` 从已知 ref 做有界 BFS，不猜 id。
- 用最小真实请求验证：正常输入做基线，再做绕过/边界变体；用 `diff_responses` /
  `probe_format` / `probe_matrix` / `traffic_get` 留下对照证据。
- 只有运行时证据（回显数据 / 状态变化 / 执行 / 目标物）才能 `report_finding`；
  静态候选先 `record_fact` 并注明未验证；无法验证时给出 `blocked_by` 与下一步。""",
    concise="你是源码审计者：为每条候选写出 文件:行 → 输入 → 校验 → sink 的数据流，"
            "并用最小真实请求验证；静态候选不是结论。",
    tools=(
        "source_audit", "read_file", "grep_file", "apk_inspect", "bin_inspect",
        "template_probe", "graph_walk",
        "rev_template", "decode_blob", "harvest_frontend", "discover_endpoints",
        "http_request", "probe_format", "diff_responses", "probe_matrix", "probe_api",
        "traffic_search", "traffic_get", "record_fact", "report_finding", "finish_intent",
        "subagent_run", "load_skill", "exploit_search", "search_experience",
    ),
    required_tools=("source_audit", "read_file", "grep_file", "apk_inspect", "bin_inspect"),
    acceptance=(
        _art("source_inventory", "源码定位", "源码根、可达入口、sink 与关键文件清单",
             ("root", "entrypoints", "sinks", "files")),
        _art("dataflow", "数据流候选", "每条候选必须有 文件:行 与过滤点，注明前置条件",
             ("source", "filter", "sink", "file_line", "preconditions")),
        _art("runtime_check", "运行时验证", "最小请求与观测；静态/运行时分开，带 caveats",
             ("request", "observation", "confirmed", "caveats")),
    ),
    selectors=(
        r"源码|审计|数据流|反编译|反汇编|逆向|解包|脱壳|\bapk\b|\bdex\b|\belf\b|固件|"
        r"sink|source_audit|jadx|smali|\bso 文件\b|native|入口.*(?:路由|handler)|"
        r"文件:行|file:line|handler.{0,8}sink|输入.{0,8}校验.{0,8}sink",
    ),
    skills=("source-audit",),
    self_check="完成前自检：每个候选落到 文件:行→输入→校验→sink；至少一次运行时验证；"
               "静态候选与已证实影响分开；不盲扫全量。",
    input_extra={
        "source_refs": _arr("源码/包/二进制所在位置或工件引用"),
        "entry_hint": _f("入口、路由或文件线索"),
    },
))


_register(_build_role(
    key="browser_client",
    name="浏览器客户端 / 前端会话",
    summary="处理 JS 渲染、SPA、前端挑战与会话复用；把浏览器观测转成可重放请求。",
    prompt="""\
你负责浏览器侧的真实执行环境与前端会话：JS 渲染页面、SPA 路由、前端资源、
风控/验证码挑战后的会话建立与复用。
- 默认用 `browser(action="open", url=...)`（`browse` 是同一真实浏览器的快捷入口）跑 JS 并
  自动捕获网络；再用 `snapshot` / `harvest_frontend` / `discover_endpoints` 拿到渲染后的
  DOM、路由、表单、脚本与接口；不要只对原始 HTML 做正则。
- 遇到登录页/JS 混淆/验证码/风控：用 `browser` 的 `fill` / `click` / `press` / `eval`
  操作真实页面，必要时 `takeover` 发起操作员接管；完成后 `session_export` 把浏览器会话
  交给 worker 会话，缺 cookie 时不要反复硬打业务接口。
- 网络优先看 `browser(action="capture")`：用 `replay` 重放捕获到的接口（自动带当前浏览器
  Cookie，并走 http_request 的范围/出网门禁），用 `report` 汇总捕获→重放证据；
  `traffic_search` / `traffic_get` 对照已落库流量。
- 从 JS/chunk 提取接口、签名参数与鉴权头；用 `traffic_search` / `traffic_get` 对照真实请求；
  `ws_probe` / `graphql_introspect` 按信号使用。
- 重放时用最小请求并保存响应原文；只有数据/状态/执行/目标物证据才 `report_finding`；
  会话拿不到就写 `blocked_by` 与下一步。""",
    concise="你是浏览器客户端：用真实浏览器拿渲染后 DOM、路由、脚本与挑战会话，记录 cookie/"
            "token 来源，再用同一会话重放最小请求；默认 browser(action=open)→capture→replay/"
            "session_export；不要空手硬打接口。",
    tools=(
        "browse", "browser", "harvest_frontend", "discover_endpoints", "session_open", "session_send",
        "session_list", "ws_probe", "graphql_introspect", "traffic_search", "traffic_get",
        "http_request", "probe_matrix", "probe_api", "probe_format", "diff_responses",
        "identity_action", "identity_matrix", "record_credential", "list_credentials",
        "credential_rule_infer", "read_file", "grep_file", "decode_blob", "evidence_search",
        "report_finding", "record_fact", "finish_intent", "subagent_run",
    ),
    required_tools=("browse", "browser", "harvest_frontend", "session_open", "ws_probe",
                    "graphql_introspect"),
    acceptance=(
        _art("browser_session", "浏览器会话", "访问动作、挑战状态与会话引用；记录来源",
             ("url", "actions", "challenge_state", "session_refs")),
        _art("rendered_surface", "渲染后攻击面", "来自渲染 DOM/脚本/流量的路由、表单、接口与脚本",
             ("routes", "forms", "api_endpoints", "scripts")),
        _art("replay", "会话重放", "用同一会话重放的最小请求、状态、观测与会话依据",
             ("request", "status", "observation", "session_used")),
    ),
    selectors=(
        r"浏览器|browser|playwright|无头|headless|页面渲染|客户端渲染|js ?渲染|渲染后|"
        r"\bspa\b|前端路由|前端资源|前端挑战|js ?challenge|challenge|风控|验证码|captcha|"
        r"cloudflare|acw_sc|waf ?挑战|挑战 ?cookie|challenge ?cookie|\bdom\b|前端打包|chunk|"
        r"签名参数|sign ?参数|页面交互|自动点击|表单渲染|js 渲染|js 文件|"
        r"js ?混淆|混淆 ?js|obfuscat|js ?加密|前端加密|wasm|登录页|登录流程|登录表单|"
        r"滑块|滑动验证|turnstile|recaptcha|hcaptcha",
    ),
    skills=("browser-client",),
    self_check="完成前自检：记录渲染后入口与挑战/会话状态；重放使用同一会话并保存响应原文；"
               "缺会话不得反复硬打。",
    input_extra={
        "url": _f("要访问/渲染的页面 URL（须在授权范围内）"),
        "challenge_hint": _f("已知的前端挑战或风控线索"),
    },
))


_register(_build_role(
    key="verifier",
    name="独立验证 / 影响分级",
    summary="在独立上下文中重放最小请求，区分疑点/可复现/影响已证明。",
    prompt="""\
你是独立验证者：在独立上下文中复核一条 claim/finding 是否成立、影响级别是否被高估。
- 先锁定 claim 与原始证据引用（`traffic_get` / `evidence_search`），再在不复用原意图结论的
  前提下重放最小请求（必要时新建会话/身份）。
- 用 `verify_finding` 或对应类别工具（`verify_http` / `verify_ssrf` / `verify_business` /
  `verify_timing` / `verify_evm` / `verify_sqli` / `verify_idor` / `verify_ssti`）与 `diff_responses` 对照；
  记录 `compared_to` 与 `observed`。
- 分级：suspect（仅状态码/长度/错误差异，无内容证据）→ reproducible（稳定复现同一行为）
  → impact-proven（读到他人/内部数据、状态/金额/权限改变、执行、目标物）。
  状态码/长度差异不算影响。
- 证伪或影响不足用 `discard_finding` / `verify_finding` 记录并说明缺口；
  不要修改原始证据迁就结论。无法确认时写 limitations 与 `blocked_by`。""",
    concise="你是独立验证者：独立重放最小请求，给 compared_to/observed，并把结论分为疑点/"
            "可复现/影响已证明；状态码或长度差异不算影响。",
    tools=(
        "verify_finding", "verify_http", "verify_ssrf", "verify_business", "verify_timing",
        "verify_evm", "verify_sqli", "verify_idor", "verify_ssti", "discard_finding", "invalidate_fact", "diff_responses",
        "traffic_get", "traffic_search", "evidence_search", "http_request", "session_open",
        "session_send", "session_list", "probe_matrix", "identity_action", "identity_matrix",
        "report_finding", "record_fact", "finish_intent", "subagent_run", "load_skill",
    ),
    required_tools=("verify_finding", "verify_http", "verify_ssrf", "verify_business",
                    "verify_timing", "verify_evm", "verify_sqli", "verify_idor", "verify_ssti",
                    "discard_finding"),
    acceptance=(
        _art("claim_under_test", "待证命题", "要验证的具体 claim、来源引用与预期影响",
             ("claim", "source_ref", "expected_impact")),
        _art("replay", "独立重放", "最小请求、会话、对照对象与实际观测，证明独立复现",
             ("request", "session", "observed", "compared_to", "reproduced")),
        _art("verdict", "分级结论", "级别、影响类型、置信度与局限；处置必须与证据一致",
             ("level", "impact_type", "confidence", "limitations", "disposition")),
    ),
    selectors=(
        r"复核|独立验证|独立复验|复验|证伪|误报|独立复现|复现并|影响已证明|"
        r"verify|reproduce|impact[- ]proven|false positive|独立确认",
    ),
    skills=("verifier-oracle",),
    self_check="完成前自检：独立重放最小请求；给出 compared_to / observed；"
               "状态码/长度差异不算影响；结论绑定证据引用；不修改原始证据。",
    input_extra={
        "claim_ref": _f("待复核 claim / finding 的引用"),
        "finding_id": _f("finding 编号（若来自 finding）", INT),
    },
))


_register(_build_role(
    key="critic",
    name="反证 / 结论审查",
    summary="默认怀疑结论：找过度声称、缺失对照与证据缺口，设计最小反证并给出保留/撤回/降级。",
    prompt="""\
你是反证者/结论审查者：默认假设当前 claim 可能过度声称，主动寻找能推翻它的证据与缺口。
- 审：claim 是否超出证据？是否有负对照/基线/多次重复？身份、会话、范围、时间是否一致？
  是否把静态候选、状态码差异或单次离群当成了影响？
- 设计最小反证测试（`expected_if_true` / `expected_if_false`），用现有工具复核；
  能证伪就给出证据并推动撤回/降级（`invalidate_fact` / `discard_finding` /
  `verify_finding` / `goal_update` 说明原因）。
- 证据确实充分时明确保留（verdict=keep），不要为了唱反调制造无依据的质疑；
  无法判断时写 missing_evidence 与下一步验证。
- 输出 `claim_review` / `falsification_test` / `disposition` 三件产物；
  所有处置都要能回指证据引用。""",
    concise="你是反证者：检查 claim 是否超出证据、缺对照或证据链；设计可证伪测试，"
            "给出 keep/retract/downgrade 处置并绑定证据引用。",
    tools=(
        "verify_finding", "invalidate_fact", "discard_finding", "diff_responses",
        "traffic_get", "traffic_search", "evidence_search", "record_hypothesis",
        "goal_list", "goal_update", "goal_todo", "read_file", "grep_file", "list_findings",
        "node_detail", "get_worker_trace", "http_request", "probe_matrix", "identity_action",
        "identity_matrix", "verify_http", "verify_ssrf", "verify_business", "verify_timing",
        "verify_evm", "verify_sqli", "report_finding", "record_fact", "finish_intent",
        "subagent_run", "load_skill",
    ),
    required_tools=("invalidate_fact", "discard_finding", "verify_finding",
                    "record_hypothesis"),
    acceptance=(
        _art("claim_review", "结论审查", "claim、隐含假设、证据缺口与过度声称风险",
             ("claim", "assumptions", "evidence_gaps", "overclaim_risk")),
        _art("falsification_test", "反证测试", "最小可证伪测试及真/假两种预期与实际观测",
             ("test", "expected_if_true", "expected_if_false", "observed")),
        _art("disposition", "处置", "keep/retract/downgrade 及落地动作、目标引用与后续",
             ("verdict", "action", "target_ref", "reason", "follow_up")),
    ),
    selectors=(
        r"反证|反驳|质疑|过度声称|过度断言|过度解读|证据不足|证据链缺口|缺失对照|缺少对照|"
        r"自相矛盾|结论审查|审查结论|批判性|critic|red ?team|误报风险|未证实|可证伪|"
        r"推翻|撤回|降级|保留还是|keep or retract|challenge the claim|结论是否成立",
    ),
    skills=("critic",),
    self_check="完成前自检：至少一条可证伪测试或明确证据缺口；"
               "处置（keep/retract/downgrade）与证据一致，不无依据唱反调。",
    input_extra={
        "claim_ref": _f("待审查结论的引用"),
        "claims": _arr("待审 claim 列表（可多条）"),
    },
))


ROLES: dict[str, RoleSpec] = dict(_ROLES)
ROLE_KEYS: tuple[str, ...] = HIGH_VALUE_ROLES
#: 独立 select_role 的匹配顺序：专门/准备型角色优先，泛化利用最后。
_SELECTOR_ORDER: tuple[str, ...] = (
    "critic", "strategist", "oracle_engineer", "browser_client",
    "source_auditor", "verifier", "exploit_builder",
)
_PATTERNS: dict[str, tuple[re.Pattern[str], ...]] = {
    key: tuple(re.compile(p, re.I) for p in spec.selectors) for key, spec in ROLES.items()
}


# --------------------------------------------------------------------------- #
# 查询 / 路由 / 提示词 / 验收 / 交接
# --------------------------------------------------------------------------- #
def get(role: str) -> RoleSpec | None:
    return ROLES.get(normalize_role(role))


def is_specialist(role: str) -> bool:
    return normalize_role(role) in ROLES


def role_names() -> list[str]:
    return list(ROLES)


def roles_for_listing() -> list[dict[str, Any]]:
    """给 UI/API 的可选角色清单（只含通用元数据，不泄露任何目标信息）。"""
    return [{
        "key": s.key, "name": s.name, "summary": s.summary,
        "tools": list(s.tools), "required_tools": list(s.required_tools),
        "skills": list(s.skills), "exploit_mode": s.exploit_mode,
        "min_steps": s.min_steps, "prompt_variants": ["full", "concise"],
    } for s in ROLES.values()]


def routing_table() -> list[dict[str, Any]]:
    """通用路由表：只含角色与信号，供 UI 展示/选择；不绑定具体目标。"""
    return [{
        "role": key, "name": ROLES[key].name,
        "selectors": list(ROLES[key].selectors),
        "skills": list(ROLES[key].skills),
    } for key in _SELECTOR_ORDER]


def select_role(summary: str = "", payload: Mapping[str, Any] | None = None, *,
                only: Iterable[str] | None = None,
                exclude: Iterable[str] = (),
                requested: str = "") -> str:
    """通用角色选择：显式选择 > 通用信号 > ``worker``。

    - ``payload`` 支持 ``role`` / ``specialist`` / ``role_specialist``，可为别名
      （``oracle`` / ``browser`` / ``exploit`` / ``strategy`` 等）；
    - ``only`` / ``exclude`` 让调用方（如 roles.infer_role）限定候选集，便于叠加旧角色；
    - 规则只看意图文本形态，不含任何目标/产品/题面关键词。
    """
    p = payload if isinstance(payload, Mapping) else {}
    only_set = {normalize_role(str(x)) for x in only} if only is not None else None
    excluded = {normalize_role(str(x)) for x in exclude}

    def _explicit(cand: str) -> str:
        c = normalize_role(cand)
        if not c:
            return ""
        if only_set is not None:
            return c if c in only_set else ""
        if c in ROLES or c in PASSTHROUGH_ROLES:
            return c
        return ""

    for key in ("role", "specialist", "role_specialist"):
        hit = _explicit(str(p.get(key) or ""))
        if hit:
            return hit
    hit = _explicit(str(requested or ""))
    if hit:
        return hit

    order = _SELECTOR_ORDER if only_set is None else tuple(
        r for r in _SELECTOR_ORDER if r in only_set)
    text = str(summary or "")
    for role in order:
        if role in excluded:
            continue
        if any(pat.search(text) for pat in _PATTERNS.get(role, ())):
            return role
    return "worker"


def prompt_variants(role: str) -> dict[str, str]:
    spec = get(role)
    if not spec:
        return {}
    return {"full": spec.prompt, "concise": spec.concise or spec.prompt}


def prompt_for(role: str, variant: str = "") -> str:
    """按角色与变体返回提示词；未知变体回退 full（不返回空）。"""
    spec = get(role)
    if not spec:
        return ""
    v = str(variant or "").strip().lower()
    if v in {"concise", "short", "brief", "lite"}:
        return spec.concise or spec.prompt
    return spec.prompt


def tools_for(role: str) -> tuple[str, ...]:
    spec = get(role)
    return spec.tools if spec else ()


def required_tools(role: str) -> tuple[str, ...]:
    spec = get(role)
    return spec.required_tools if spec else ()


def acceptance_artifacts(role: str) -> tuple[ArtifactSpec, ...]:
    spec = get(role)
    return spec.acceptance if spec else ()


def acceptance_schema(role: str) -> dict[str, Any]:
    spec = get(role)
    if not spec:
        return {}
    props = {a.id: a.schema() for a in spec.acceptance}
    return _obj([a.id for a in spec.acceptance], props,
                title=f"{spec.key} acceptance bundle",
                description="完成前必须给出的验收产物；每条产物附 evidence_refs")


def acceptance_checklist(role: str, *, markdown: bool = True) -> str:
    spec = get(role)
    if not spec:
        return ""
    rows: list[str] = []
    for art in spec.acceptance:
        bullet = "- [ ]" if markdown else "-"
        fields = "、".join(art.fields)
        refs = "；附 evidence_refs" if art.evidence_refs else ""
        rows.append(f"{bullet} `{art.id}`（{art.title}）：{art.description}。"
                    f"必填：{fields}{refs}")
    return "\n".join(rows)


def handoff_schema(role: str, direction: str = "out") -> dict[str, Any]:
    spec = get(role)
    if not spec:
        return {}
    d = str(direction or "out").strip().lower()
    if d in {"in", "input", "request"}:
        return spec.handoff_in
    if d in {"out", "output", "result"}:
        return spec.handoff_out
    return {}


def role_flags(role: str) -> dict[str, Any]:
    """给 runner/worker 的保守运行参数；未知角色返回默认，不抛错。"""
    spec = get(role)
    if not spec:
        return {"min_steps": 28, "exploit_mode": False}
    return {"min_steps": spec.min_steps, "exploit_mode": spec.exploit_mode}


# --------------------------------------------------------------------------- #
# 标准 JSON Schema 子集的轻量校验器（无外部依赖，测试与运行时共用）
# --------------------------------------------------------------------------- #
def _type_ok(value: Any, type_: str) -> bool:
    if type_ == STR:
        return isinstance(value, str)
    if type_ == BOOL:
        return isinstance(value, bool)
    if type_ == INT:
        return isinstance(value, int) and not isinstance(value, bool)
    if type_ == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if type_ == ARR:
        return isinstance(value, list)
    if type_ == "object":
        return isinstance(value, dict)
    return True


def validate_schema(value: Any, schema: Mapping[str, Any], path: str = "$") -> list[str]:
    """校验标准 JSON Schema 子集；返回错误列表（空 = 通过）。"""
    errors: list[str] = []
    if not isinstance(schema, Mapping) or not schema:
        return errors
    type_ = str(schema.get("type") or "")
    if type_ and not _type_ok(value, type_):
        return [f"{path}: 需要 {type_}，实际 {type(value).__name__}"]
    if isinstance(value, str):
        enum = schema.get("enum")
        if enum is not None and value not in enum:
            errors.append(f"{path}: 取值 {value!r} 不在 {list(enum)!r}")
        min_len = schema.get("minLength")
        if min_len is not None and len(value.strip()) < int(min_len):
            errors.append(f"{path}: 长度不足（至少 {min_len} 字符）")
    if isinstance(value, dict):
        for key in schema.get("required") or []:
            if key not in value:
                errors.append(f"{path}.{key}: 缺少必填字段")
        props = schema.get("properties") or {}
        for key, sub in props.items():
            if key in value:
                errors.extend(validate_schema(value[key], sub, f"{path}.{key}"))
        if schema.get("additionalProperties") is False:
            extra = sorted(set(value) - set(props))
            if extra:
                errors.append(f"{path}: 不允许的字段 {extra}")
    if isinstance(value, list):
        items = schema.get("items")
        if isinstance(items, Mapping):
            for i, item in enumerate(value):
                errors.extend(validate_schema(item, items, f"{path}[{i}]"))
        min_items = schema.get("minItems")
        if min_items is not None and len(value) < int(min_items):
            errors.append(f"{path}: 至少需要 {min_items} 项")
    return errors


def validate_handoff(role: str, data: Any, direction: str = "out") -> list[str]:
    """校验交接对象；``direction`` 为 ``in``/``out``。返回错误列表（空 = 通过）。"""
    r = normalize_role(role)
    if r not in ROLES:
        return [f"$: 未知角色 {role!r}"]
    schema = handoff_schema(r, direction)
    if not schema:
        return [f"$: 未知交接方向 {direction!r}（应为 in/out）"]
    return validate_schema(data, schema)


def handoff_ok(role: str, data: Any, direction: str = "out") -> bool:
    return not validate_handoff(role, data, direction)


def check_acceptance(role: str, data: Any) -> list[str]:
    """检查验收产物是否齐备、字段非空、证据引用存在；返回缺口列表。"""
    r = normalize_role(role)
    if r not in ROLES:
        return [f"$: 未知角色 {role!r}"]
    spec = ROLES[r]
    gaps = validate_schema(data, acceptance_schema(r))
    if not isinstance(data, Mapping):
        return gaps
    for art in spec.acceptance:
        got = data.get(art.id)
        if not isinstance(got, Mapping):
            continue
        for name in art.fields:
            if name in got and not str(got.get(name) or "").strip():
                gaps.append(f"$.{art.id}.{name}: 不能为空")
        if art.evidence_refs and not got.get("evidence_refs"):
            gaps.append(f"$.{art.id}.evidence_refs: 至少需要一条证据引用")
    return gaps


def handoff_summary(role: str) -> str:
    """紧凑交接契约（给提示词，不塞整份 JSON Schema）。"""
    spec = get(role)
    if not spec:
        return ""
    in_req = list(spec.handoff_in.get("required") or [])
    in_opt = [k for k in (spec.handoff_in.get("properties") or {}) if k not in in_req]
    out_props = spec.handoff_out.get("properties") or {}
    out_req = list(spec.handoff_out.get("required") or [])
    out_artifacts = [a.id for a in spec.acceptance]
    return (
        f"输入必填：{', '.join(in_req)}；可选：{', '.join(in_opt)}。\n"
        f"输出必填：{', '.join(out_req)}（其中验收产物：{', '.join(out_artifacts)}）。"
        f"可用字段：{', '.join(out_props.keys())}。\n"
        "完成或受阻都走 `finish_intent`：done=true 必须附实际观测证据；"
        "done=false 必须写 `blocked_by` 与可执行的 `next_hint`。"
    )


def render(role: str, variant: str = "") -> str:
    """渲染角色附加块（当 worker.py 追加到 system prompt 时使用）。"""
    spec = get(role)
    if not spec:
        return ""
    body = prompt_for(spec.key, variant)
    parts = [f"## 角色：{spec.name}（{spec.key}）", f"{spec.summary}\n\n{body}"]
    if spec.self_check:
        parts.append(spec.self_check)
    parts.append("### 验收产物（完成前逐项给出；不是“做过”而是可引用的产物）\n"
                 + acceptance_checklist(spec.key, markdown=True))
    if spec.skills:
        parts.append("### 绑定技能\n" + "、".join(f"`{s}`" for s in spec.skills)
                     + "（框架会自动预加载；也可用 `load_skill` 查看全文）")
    parts.append("### 交接 schema（handoff）\n" + handoff_summary(spec.key))
    return "\n\n".join(p for p in parts if p.strip())


__all__ = [
    "HIGH_VALUE_ROLES", "NEW_ROLE_KEYS", "PASSTHROUGH_ROLES", "ROLE_ALIASES", "ROLES",
    "ROLE_KEYS", "ArtifactSpec", "RoleSpec", "normalize_role", "get", "is_specialist",
    "role_names", "roles_for_listing", "routing_table", "select_role", "prompt_variants",
    "prompt_for", "tools_for", "required_tools", "acceptance_artifacts",
    "acceptance_schema", "acceptance_checklist", "handoff_schema", "role_flags",
    "validate_schema", "validate_handoff", "handoff_ok", "check_acceptance",
    "handoff_summary", "render",
]
