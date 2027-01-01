"""通用 Web 渗透能力包（Web capability pack）：结构化打法 / 阶段 / oracle / 证据 / 工具路由。

为什么需要它
------------
Web 轮的复盘结论很一致：平台不缺「发现候选」的提示，缺的是**从候选取证到稳定影响**的
可执行路线，以及把已有能力工具真正用起来。本模块把通用 Web 能力写成一份**纯数据**的包：

* 11 个能力域：认证/会话、访问控制（IDOR/BOLA/租户）、SQLi/NoSQLi、命令注入/盲、
  SSTI/模板、文件 LFI/上传、SSRF/回调、业务状态/竞态、AI Web（工作流/模型 API/RAG/
  提示注入）、浏览器捕获→重放、盲 oracle 构造与提取；
* 每个能力域都有**有序阶段**（每阶段：目标 / 动作 / 观测信号 / 证据 / oracle / 工具 / 出口），
  以及能力域级的证据要求、oracle 要求、检测信号与首选工具路线；
* 选择只按文本特征打分（中文/英文通用词），**不写死任何目标、产品、路径、题号或
  benchmark 家族代号**；没命中就返回空，不往 planner 上下文里灌噪声。

边界
----
* 这是规划/路由数据，不是执行器：不发起任何网络请求、不读文件、不跑子进程。
* 「候选」「一次 200」「页面能打开」都不算成立：每个结论都要求正/负对照与可回查证据。
* 工具名只允许真实 worker/AI 工具（见 :func:`validate`），不发明调不到的名字。

对外入口
--------
``PLAYBOOKS`` / ``playbook_ids()`` / ``get_playbook(key)`` / ``catalog()``
    能力域清单与按 id 取用。
``select(text, limit=2)`` / ``names_for(text)``
    按文本命中打分选能力域（低于 ``MIN_SCORE`` 不命中）。
``render(text, limit=2, max_chars=900)``
    worker/planner 可用的紧凑打法块（命中才返回）。
``brief_text(store, task_id)`` / ``planner_context(store, task_id, brief=None)``
    planner 用的可选紧凑上下文（只对 Web 特征任务出现；任何异常返回空串）。
``recommend_tool(text, available=None)``
    只对**明确机制信号**给出的能力工具采用建议，形状与 ``core/tool_adoption`` 一致；
    普通 Web 词汇（如只有 "SQL injection / login form"）不硬推工具。由 ``tool_adoption``
    作为通用规则之后的补充调用。
``specialist_role(text, only=None, exclude=(), current="")``
    按能力域给出已有 specialist 角色建议（不会新造角色）；仅供调用方选用。
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

SCHEMA = "qsight.web_capability_pack.v1"

#: 低于该得分的文本不命中任何 Web 能力域（避免普通「页面/请求/参数」造成噪声）。
MIN_SCORE = 2

DEFAULT_LIMIT = 2
DEFAULT_MAX_CHARS = 900
PLANNER_MAX_CHARS = 760

#: 允许出现在能力包里的角色（必须是 role_specialists 已有 key）。
KNOWN_ROLES: tuple[str, ...] = (
    "exploit_builder", "oracle_engineer", "browser_client", "verifier", "source_auditor",
)

#: 真实 worker 工具名（test 会与 agents.T_WORKER 对齐；顺序仅作展示）。
KNOWN_TOOLS: tuple[str, ...] = (
    "browser", "browse", "http_request", "probe_matrix", "probe_many", "probe_variants",
    "probe_api", "probe_format", "identity_action", "identity_matrix", "session_open",
    "session_send", "session_list", "jwt_tool", "perm_tree", "run_oracle",
    "template_probe", "graph_walk", "race_experiment", "blind_extract", "business_flow",
    "business_race", "verify_business", "verify_http", "verify_ssrf", "verify_sqli",
    "verify_timing", "verify_finding", "source_audit", "read_file", "grep_file",
    "upload_file", "oast_new", "oast_check", "traffic_search", "traffic_get",
    "harvest_frontend", "discover_endpoints", "mine_params", "waf_mutate", "sqlmap_scan",
    "verify_idor", "verify_ssti", "vuln_matrix",
    "record_credential", "list_credentials", "report_finding",
)

#: 通用收口纪律（能力包所有条目共享；渲染时只出现一次）。
COMMON_RULES: tuple[str, ...] = (
    "候选/单次 200/页面能打开都不算成立：先正/负对照各≥3 次再扩大，结论必须带请求+响应证据引用。",
    "一次只改一个变量（对象 id / 身份 / 参数位 / 编码 / 顺序）；同时改多项时差异无法归因。",
    "已有一个稳定 oracle 就复用；oracle 不稳定先修 oracle（run_oracle），不要手写逐字符循环。",
    "每个 finding 写清影响、最小复现步骤、证据引用与限制；受阻写 blocked_by + 可执行 next_hint。",
)


def _t(pattern: str, weight: int) -> tuple[re.Pattern[str], int]:
    return (re.compile(pattern, re.I), int(weight))


@dataclass(frozen=True)
class WebStage:
    """一个能力域内的有序阶段：目标、动作、观测信号、证据、oracle、工具与出口。"""

    id: str
    title: str
    goal: str
    actions: tuple[str, ...]
    signals: tuple[str, ...] = ()
    evidence: tuple[str, ...] = ()
    oracle: str = ""
    tools: tuple[str, ...] = ()
    exit: str = ""

    @property
    def detection_signals(self) -> tuple[str, ...]:
        """阶段级检测信号（``signals`` 的可读别名）。"""
        return self.signals

    @property
    def evidence_requirements(self) -> tuple[str, ...]:
        return self.evidence

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "title": self.title, "goal": self.goal,
            "actions": list(self.actions), "signals": list(self.signals),
            "evidence": list(self.evidence), "oracle": self.oracle,
            "tools": list(self.tools), "exit": self.exit,
        }


@dataclass(frozen=True)
class WebPlaybook:
    """一个通用 Web 能力域：触发词 + 阶段 + 证据/oracle 要求 + 工具路线 + 角色建议。"""

    id: str
    title: str
    category: str
    summary: str
    triggers: tuple[tuple[re.Pattern[str], int], ...]
    stages: tuple[WebStage, ...]
    signals: tuple[str, ...]
    evidence: tuple[str, ...]
    oracle: tuple[str, ...]
    tools: tuple[str, ...]
    role: str = "exploit_builder"
    order: int = 0

    @property
    def detection_signals(self) -> tuple[str, ...]:
        """能力域级检测信号。"""
        return self.signals

    @property
    def evidence_requirements(self) -> tuple[str, ...]:
        return self.evidence

    @property
    def oracle_requirements(self) -> tuple[str, ...]:
        return self.oracle

    @property
    def preferred_tools(self) -> tuple[str, ...]:
        return self.tools

    @property
    def stage_ids(self) -> tuple[str, ...]:
        return tuple(st.id for st in self.stages)

    def score(self, text: Any) -> int:
        low = str(text or "").lower()
        total = 0
        for pat, weight in self.triggers:
            n = len(pat.findall(low))
            if n:
                total += int(weight) * min(n, 3)
        return total

    def stage(self, stage_id: str) -> WebStage | None:
        for st in self.stages:
            if st.id == stage_id:
                return st
        return None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "title": self.title, "category": self.category,
            "summary": self.summary, "role": self.role,
            "signals": list(self.signals), "evidence": list(self.evidence),
            "oracle": list(self.oracle), "tools": list(self.tools),
            "stages": [s.to_dict() for s in self.stages],
        }

    def card(self) -> dict[str, Any]:
        """紧凑目录卡：不含完整阶段正文，供 UI / 日志 / 测试浏览。"""
        return {
            "id": self.id, "title": self.title, "category": self.category,
            "summary": self.summary, "role": self.role, "tools": list(self.tools),
            "stages": [{"id": s.id, "title": s.title, "goal": s.goal} for s in self.stages],
        }


PLAYBOOKS: tuple[WebPlaybook, ...] = (
    # ------------------------------------------------------------------ #
    # 1) 认证 / 会话 / 身份生命周期
    # ------------------------------------------------------------------ #
    WebPlaybook(
        id="auth_session",
        title="认证/会话与身份生命周期",
        category="auth",
        summary="先建立正/负身份基线，再查会话建立、维持、轮换与令牌校验的薄弱点；登录跳转或 200 都不算证据。",
        triggers=(
            _t(r"认证绕过|鉴权绕过|登录绕过|auth(?:entication|orization)?[\s_-]*bypass|"
               r"会话(?:固定|劫持|复用|伪造|接管)|session[\s_-]*(?:fixation|hijack|reuse|forg|takeover)|"
               r"jwt|json\s*web\s*token|oauth2?|oidc|csrf|xsrf|2fa|mfa|验证码绕过|captcha[\s_-]*bypass|"
               r"弱口令|默认口令|weak[\s_-]*password|default[\s_-]*credential|密码重置|忘记密码|"
               r"password[\s_-]*reset|token[\s_-]*(?:伪造|重放|复用|泄露|生命周期)|账号接管|account[\s_-]*takeover",
               5),
            _t(r"登录|login|signin|sign[\s_-]?in|注册|register|session|cookie|会话|验证码|captcha|"
               r"多角色|角色切换|身份切换|权限提升|提权|令牌|token|refresh[\s_-]*token|access[\s_-]*token|"
               r"bearer|身份|账号|admin|管理员", 2),
            _t(r"认证|鉴权|auth|角色|role|permission|权限|邀请|invite|邮箱验证|otp|totp|邮件", 1),
        ),
        stages=(
            WebStage(
                id="baseline",
                title="身份基线与入口清单",
                goal="列出登录/注册/重置/邀请/OAuth/JWT 等取得或提升身份的入口，建立匿名与合法身份的响应基线。",
                actions=(
                    "枚举入口与字段：登录、注册、重置、邀请、刷新令牌、OAuth/OIDC 回调、管理面；只记录页面/JS/文档里真实出现的地址。",
                    "用合法身份与错误口令各打一次登录，保存请求、响应、Set-Cookie/Authorization 与跳转链。",
                    "记录成功/失败的稳定差异：状态码、跳转目标、Cookie 名、响应字段（如 id/role/tenant）。",
                ),
                signals=("登录响应设置会话 Cookie 或返回 token", "错误提示区分用户不存在/密码错误",
                         "Set-Cookie 缺 HttpOnly/Secure/SameSite 或会话 id 可预测",
                         "存在邀请码/重置 token/验证码/OAuth state 参数"),
                evidence=("登录成功与失败的原始请求+响应（含全部 Set-Cookie/Authorization）",
                          "已登记凭据或会话 id 引用（secret 不写进结论正文）"),
                oracle="同一请求在无会话/错误会话下被拒（401/403 或回登录页），在有效会话下稳定返回身份专属字段（如 /me 的 id/role）；正负各重复≥3 次。",
                tools=("http_request", "identity_action", "record_credential", "browser", "jwt_tool"),
                exit="能稳定区分已认证/未认证/不同身份，并把可用会话登记为凭据后再测令牌与会话生命周期。",
            ),
            WebStage(
                id="session_lifecycle",
                title="会话生命周期与令牌校验",
                goal="检查会话是否轮换、失效、绑定与可伪造；JWT 先解码再验签，自定义 token 找签名/校验弱点。",
                actions=(
                    "登录前后、改密/权限变更/登出后复用旧 Cookie/token，验证旧会话是否真正失效。",
                    "解码 JWT/OAuth token 的 header/payload，检查 alg=none、弱密钥、kid/jku 注入、aud/iss/tenant 校验；用 jwt_tool 验证可行路线。",
                    "检查 CSRF/Origin/Referer、SameSite、验证码/2FA 是否可跳过或重放；每个假设只改一个变量。",
                ),
                signals=("登出/改密后旧会话仍可用", "同一会话在权限变化后不轮换",
                         "JWT header 含 alg/kid/jku 或 payload 含 role/tenant/uid",
                         "重置/验证码 token 可预测、可复用、无绑定或可篡改"),
                evidence=("改密/登出前后的同一会话请求对照", "token 原文/解码结果与验证请求（敏感值可脱敏，但要可回查）"),
                oracle="旧会话失效后同一请求必须被拒；伪造/改写 token 必须能与合法 token 响应区分，并至少用另一条等价请求复现。",
                tools=("jwt_tool", "session_open", "session_send", "browser", "http_request"),
                exit="会话/令牌类候选要么被稳定证伪，要么拿到可复现的身份提升/接管证据并写入 finding。",
            ),
            WebStage(
                id="identity_escalation",
                title="身份/角色提升与接管闭环",
                goal="把会话或令牌弱点变成可证明的更高身份，并以目标数据/权限差异收口。",
                actions=(
                    "用低权/匿名/旧会话调用只有高权/本人可用的接口，对比状态与字段。",
                    "拿到新身份后回读身份专属数据（个人资料/管理列表），保存 state_before/state_after。",
                    "把可复现请求链写入 finding，带证据引用；失败写清 blocked_by（缺验证码/缺会话/缺角色）。",
                ),
                signals=("低权 token 能访问管理员或他人资源", "注册/资料更新可写入 role/is_admin/tenant 等敏感字段",
                         "OAuth state/redirect 可被替换为可控值"),
                evidence=("低权/高权或他人身份的两份响应，显示同一对象/接口的可访问性差异",
                          "状态字段与回读数据证明身份已提升/已接管"),
                oracle="越权成立 = 低权身份得到高权身份专属数据或可写效果，且换回匿名/原身份后失败；不接受仅 200 或页面标题变化。",
                tools=("identity_action", "identity_matrix", "browser", "http_request", "verify_finding"),
                exit="身份提升链有请求、响应、回读证据；报告写入 finding 并提交目标物（若适用）。",
            ),
        ),
        signals=("登录响应设置会话/token 且成功与失败存在可区分差异",
                 "会话在登出/改密/权限变化后仍有效或可预测",
                 "JWT/OAuth/自定义 token 的 header/payload 可解码且可被改写或复用",
                 "验证码/2FA/CSRF 校验可被跳过、重放或替换"),
        evidence=("登录成功/失败的原始请求+响应（含 Set-Cookie/Authorization）",
                  "同一会话在过期/登出/改密前后的对照请求",
                  "token 解码/伪造结果与对应请求响应",
                  "身份提升后的回读数据与 state_before/state_after"),
        oracle=("身份成功必须由身份专属字段或专属接口响应证明，不能只看登录页 200 或跳转。",
                "会话/令牌伪造必须与合法 token 在相同请求上产生可区分结果，并重复≥3 次。"),
        tools=("browser", "http_request", "jwt_tool", "identity_action", "session_open", "record_credential"),
        role="exploit_builder",
        order=0,
    ),
    # ------------------------------------------------------------------ #
    # 2) 访问控制：IDOR / BOLA / 多租户
    # ------------------------------------------------------------------ #
    WebPlaybook(
        id="access_control",
        title="访问控制：IDOR/BOLA/多租户",
        category="access_control",
        summary="从已观测对象引用与关系出发，用双身份对照证明“换对象/租户/角色就拿到本不该看的数据”；200 与页面存在不算越权。",
        triggers=(
            _t(r"idor|bola|bfla|不安全的直接对象|水平越权|垂直越权|"
               r"越权(?:读取|修改|访问|删除|操作)|对象级授权|object[\s_-]*level\s*authori[sz]ation|"
               r"访问控制(?:绕过|缺陷)|authori[sz]ation\s*bypass|权限校验(?:绕过|缺失)|"
               r"跨租户|租户隔离|多租户", 5),
            _t(r"租户|tenant|workspace|工作区|对象\s*(?:id|引用|归属)|object\s*(?:id|ref|owner)|"
               r"他人(?:数据|对象|订单|资料|文档)|别人的|引用|ref\b|related|关系图|关联查询|图遍历|遍历|"
               r"权限矩阵|身份矩阵|identity[\s_-]*matrix|角色矩阵|impersonat|扮演|归属", 3),
            _t(r"越权|权限|角色|role|id\s*(?:遍历|枚举)|枚举\s*id|对照|差异|兄弟对象", 1),
        ),
        stages=(
            WebStage(
                id="matrix",
                title="身份与对象矩阵",
                goal="画清匿名/低权/所有者/其他用户/管理员几类身份，以及可观测的对象/租户引用来源。",
                actions=(
                    "列出所有能取得或切换身份的入口与已登记凭据，固定每个身份的会话。",
                    "从响应、列表、关联查询、JS/文档里收集真实对象 id/ref/tenant，不从 1 开始猜。",
                    "为每个候选接口准备合法基线，以及“只改身份”或“只改对象”的对照请求。",
                ),
                signals=("响应出现 id/uid/owner_id/tenant_id/workspace_id/ref 等归属字段",
                         "列表/详情/导出/关联查询/附件/搜索返回同一类对象",
                         "接口同时接受 path/query/body 中的对象 id 或 tenant 参数"),
                evidence=("每个身份对应的会话/凭据引用", "对象 id 的来源（哪条响应/列表）与归属证据"),
                oracle="所有者访问自己的对象成功；改动身份或对象 id 后要么稳定被拒（403/404），要么稳定返回他人对象内容；对照正负各≥3 次。",
                tools=("probe_matrix", "identity_matrix", "perm_tree", "graph_walk", "http_request", "browser"),
                exit="矩阵每行（接口×身份×对象）都有明确允许/拒绝结果，并锁定“改一个变量就出现数据差异”的候选。",
            ),
            WebStage(
                id="graph_probe",
                title="有界关系遍历与对象级探测",
                goal="沿已观测 ref/关系边做有界遍历，找对象图里的兄弟节点、租户越界与状态链。",
                actions=(
                    "把已知 ref/完整 URL 交给 graph_walk，限定 max_depth/max_nodes/max_edges，并记录每条边的来源。",
                    "对同一路径并行替换 path/query/body 里的对象 id、tenant、owner 字段，一次只改一个维度。",
                    "关注批量、导出、附件、分享链接、搜索/统计等“同对象多入口”，用同一身份交叉验证。",
                ),
                signals=("relations/edges/items 等字段可展开到新 ref", "同一 id 在不同路由/方法/参数位都可定位对象",
                         "批量/导出接口返回比其他入口更多字段", "share/export/attachment 链接绕过鉴权"),
                evidence=("已观测 ref → 边 → 新对象的完整链与每跳请求响应",
                          "越权对照：同一接口、同一请求体、只改对象 id 或身份"),
                oracle="遍历到的节点必须是目标返回的数据，不是猜测的 200 壳；越权看响应中的他人数据字段，不看状态码或长度单独变化。",
                tools=("graph_walk", "probe_matrix", "http_request", "traffic_search", "verify_idor", "verify_http"),
                exit="越权对象数据可回读、可重复；转入影响面扩大或 finding 收口。",
            ),
            WebStage(
                id="impact",
                title="影响面与收口",
                goal="把“能读一个对象”扩成可证明的租户/权限影响，并固化证据。",
                actions=(
                    "用不同身份/不同对象重复最小对照至少 3 次，换开关参数验证稳定性。",
                    "在授权范围内取最小必要数据证明影响（他人资料/租户数据/管理字段），不过度外带。",
                    "以 state_before/state_after、双身份响应与对象归属写 finding，附 traffic 引用。",
                ),
                signals=("越权读取到密码哈希/密钥/管理字段/其他租户数据", "同一缺陷可写（修改/删除/分享）造成状态变化",
                         "普通用户能看到管理员菜单或审批流"),
                evidence=("越权目标数据的最小片段（可脱敏）+归属性证据",
                          "匿名/低权/所有者/他人四类对照中至少两类不同结果", "finding 的请求/响应引用"),
                oracle="影响 = 数据或状态确实跨身份变化：对象属于 B 但 A 读到/改了；正负对照仍成立，换回合法身份后权限恢复。",
                tools=("verify_idor", "verify_finding", "verify_http", "probe_matrix", "graph_walk", "report_finding"),
                exit="finding 证据闭环（URL/方法/身份/对象/响应/复现次数），必要时提交目标物并收口。",
            ),
        ),
        signals=("响应/列表/关联查询暴露对象 id、owner、tenant、workspace 等归属字段",
                 "同一对象可经多个入口（详情/导出/附件/分享/批量/搜索）访问",
                 "只替换对象 id 或租户参数后返回内容发生变化",
                 "低权/匿名身份能读取或修改本应属于他人/高权的资源"),
        evidence=("对象 id 的观测来源与归属证据（哪条响应、哪个字段）",
                  "至少两身份对同一接口的对照请求+响应（仅改身份或仅改对象）",
                  "越权数据片段与可回查的 traffic/response 引用",
                  "state_before / state_after 或写入后的回读结果"),
        oracle=("越权必须由“更换对象/身份后数据或状态真实变化”证明；相同 200、页面标题、长度小差异都不算。",
                "先验证合法所有者能正常访问，再验证他人/低权失败；正负各≥3 次并排除缓存/个性化干扰。"),
        tools=("verify_idor", "graph_walk", "probe_matrix", "identity_matrix", "perm_tree", "http_request", "browser"),
        role="exploit_builder",
        order=1,
    ),
    # ------------------------------------------------------------------ #
    # 3) SQLi / NoSQLi 与盲注提取
    # ------------------------------------------------------------------ #
    WebPlaybook(
        id="sqli_nosqli",
        title="SQLi / NoSQLi 与盲注提取",
        category="input_injection",
        summary="先找可判定差分（布尔/算术/时延/报错/回显），正负重复对照后再稳定提取；单引号报错或一次长度变化不算注入。",
        triggers=(
            _t(r"sql\s*注入|sqli|sql\s*injection|nosql\s*注入|nosqli|nosql\s*injection|盲注|时间盲|"
               r"布尔盲注|union\s*(?:select|查询)|报错注入|堆叠查询|二阶注入|宽字节注入|"
               r"\$ne\b|\$gt\b|\$regex\b|\$where\b|mongodb\s*注入|mongo\s*注入", 5),
            _t(r"sqlmap|数据库|database|查询参数|where\s*条件|order\s*by|information_schema|"
               r"sleep\s*\(|benchmark\s*\(|单引号|引号闭合|布尔|盲|注入点|injection\s*point|union|"
               r"nosql|mongo|json\s*操作符|操作符注入", 2),
            _t(r"sql|查询|search|过滤|条件|参数|筛选|排序", 1),
        ),
        stages=(
            WebStage(
                id="differential",
                title="构造可判定的注入差分",
                goal="固定真实参数与合法基线，用成对条件/算术/时延/报错载荷证明服务端在求值。",
                actions=(
                    "记录合法基线的状态、长度、关键字段与时延；每次只改一个参数位或一种编码。",
                    "对同一参数发正/负条件对（真/假布尔、随机算术、sleep 0 vs N）并各重复≥3 次。",
                    "SQLi 试布尔/算术/UNION/报错/时间；NoSQLi 试 $ne/$gt/$regex/$where、数组与 JSON 类型混淆；保留原始响应。",
                ),
                signals=("真/假条件在状态、长度、关键字段或时延上稳定分离", "数据库报错指纹（语法/驱动错误）随参数值变化",
                         "NoSQL 对象/数组注入让条件恒真或返回额外记录", "排序/筛选/投影参数改变返回集"),
                evidence=("合法基线+正/负载荷的完整请求与响应", "同一差分重复≥3 次的结果；时延需基线与阈值",
                          "受影响的参数名、位置（query/body/header/path）与编码"),
                oracle="正/负条件必须稳定分离（各≥3 次，真假条件可互换）；时延类用随机延迟与阈值，不能凭单次抖动；优先用固定标记或字段值。",
                tools=("probe_matrix", "run_oracle", "sqlmap_scan", "http_request"),
                exit="有一个稳定 oracle；始终不稳定时停止换值，改用 run_oracle 重做对照或换模式。",
            ),
            WebStage(
                id="extract",
                title="稳定提取数据或证明影响",
                goal="用已验证 oracle 取数据库/记录/凭据的最小证据，再决定是否扩大。",
                actions=(
                    "盲/无回显：先用 run_oracle 固定规则与字符集，再用 blind_extract 分块提取（保存 state 续跑）。",
                    "回显/UNION/报错：按列数、类型、库名→表→列→值的最小顺序读，避免整库 dump。",
                    "NoSQL：用投影/正则/条件提取其他记录或绕过登录，并回读数据验证。",
                ),
                signals=("响应出现库名/表名/列名/记录字段或稳定编码", "盲提取每字符候选命中唯一且可复现",
                         "登录条件恒真后进入新会话或角色"),
                evidence=("提取数据原文/固定编码与对应探针响应", "oracle_gate/verdict 或正负对照结果；blind_extract 的 state/进度",
                          "最小影响（读取到的记录/认证绕过状态变化）"),
                oracle="提取值与原始记录可交叉验证；每个字符/块至少一次独立重放；不能用“响应变长”直接当数据。",
                tools=("run_oracle", "blind_extract", "sqlmap_scan", "probe_matrix", "http_request", "verify_sqli"),
                exit="拿到目标数据或明确影响并写 finding；oracle 不稳定则写清阻塞并换参数位/编码/机制。",
            ),
            WebStage(
                id="closure",
                title="证据固化与收口",
                goal="把注入结论落成可复现的 finding，避免只留在候选或一次响应里。",
                actions=(
                    "整理最小复现：入口、参数、正/负载荷、oracle 规则、重复次数与目标数据。",
                    "用 verify_sqli/verify_finding 或独立重放复核一次，记录限制（WAF、编码、权限、数据量）。",
                    "写入 finding（含请求/响应引用与影响），提交目标物并收口。",
                ),
                signals=("同一 payload 两次以上稳定命中", "提取数据与库内记录/登录状态对应"),
                evidence=("最小复现请求与响应原文", "oracle 对照与提取结果", "finding 证据引用与影响说明"),
                oracle="结论必须回指到稳定 oracle 与目标数据；仅报错或仅响应长度差异不得写成注入影响。",
                tools=("verify_sqli", "verify_finding", "report_finding", "run_oracle"),
                exit="finding 证据闭环，未证实的候选降级为线索并写清下一步。",
            ),
        ),
        signals=("同一参数的真/假条件在状态、长度、字段或时延上稳定分离",
                 "数据库/驱动报错指纹随参数值变化且可重现",
                 "NoSQL 操作符/数组/类型混淆使条件恒真或返回额外记录",
                 "排序/筛选/投影/分页参数导致返回集异常变化"),
        evidence=("合法基线与正/负样本的请求+响应原文",
                  "重复≥3 次的差分结果（时延含阈值与基线）",
                  "提取数据的固定编码/明文与对应探针",
                  "受影响参数位置（query/body/header/path）与编码方式"),
        oracle=("布尔/算术差分须正负各≥3 次且可互换；时延类用 sleep 0 vs N 与阈值，不靠单次抖动。",
                "提取阶段必须绑定 stable oracle（oracle_gate/verdict），每字符/块可独立重放。"),
        tools=("run_oracle", "blind_extract", "probe_matrix", "sqlmap_scan", "http_request"),
        role="exploit_builder",
        order=2,
    ),
    # ------------------------------------------------------------------ #
    # 4) 命令注入（回显 / 时间 / 带外 / 盲）
    # ------------------------------------------------------------------ #
    WebPlaybook(
        id="command_injection",
        title="命令注入（回显/时间/带外/盲）",
        category="input_injection",
        summary="确认输入进入命令执行层后，先做可控、可重复的判定（回显标记/时延/回连/写文件），再升级到读目标物；单次超时或报错不算 RCE。",
        triggers=(
            _t(r"命令注入|命令执行|command\s*injection|os\s*command|远程命令执行|任意命令|命令拼接|"
               r"shell\s*注入|盲命令|linux\s*命令|windows\s*命令|\brce\b|\bcode\s*execution\b|"
               r"exec\s*\(|system\s*\(|popen\b|subprocess", 5),
            _t(r"ping|nslookup|traceroute|诊断|diag|主机名|hostname|命令参数|shell|sleep\s*\(|时间盲|"
               r"回连|带外|\boob\b|反连|curl|wget|whoami|cat\s+/etc|cmd\.exe|powershell|/bin/sh|"
               r";id\b|&&|\|\|", 3),
            _t(r"命令|执行|注入|payload|编码|过滤|绕\s*waf|分隔符", 1),
        ),
        stages=(
            WebStage(
                id="oracle",
                title="建立命令执行 oracle",
                goal="先证明输入到达命令执行层：回显标记、时间差、回连或可读文件四选一，并排除普通反射/模板求值。",
                actions=(
                    "从报错/功能/源码/前端请求找可疑参数（ping、诊断、文件名、压缩、备份、模板、导入）。",
                    "先发无副作用的算术/固定标记回显；无回显则发 sleep 0 vs N 的时间对照，再试唯一 token 回连。",
                    "每个判据正负各重复≥3 次；记录载荷、编码、时间基线、阈值，排除网络抖动。",
                ),
                signals=("响应出现命令输出/标记而非输入原样", "sleep 载荷使响应稳定延迟，0 秒载荷不延迟",
                         "回连收到唯一 token 与可预期 User-Agent/时间", "错误页泄露命令拼接或 shell 语法"),
                evidence=("命中载荷与原始请求/响应", "时间对照的基线/阈值/重复样本或 callback 记录（含唯一 token）",
                          "与反射、SSTI、SSRF 的区分证据"),
                oracle="命令执行必须由独立通道证明：固定标记回显、稳定时延差（0 vs N，≥3 次）、唯一回调或写文件后回读；单次报错/超时不算。",
                tools=("run_oracle", "oast_new", "oast_check", "http_request", "template_probe"),
                exit="oracle 稳定后进入提取；不稳定则先用 run_oracle 重做正负对照，不要手写逐字符循环。",
            ),
            WebStage(
                id="blind_extract",
                title="盲/无回显提取",
                goal="在已稳定 oracle 上按字符集提取命令输出/文件内容，控制长度与噪声。",
                actions=(
                    "用 run_oracle 固定谓词、字符集与正负条件，确认 stable verdict。",
                    "用 blind_extract 分块提取前缀/字符集并保存 state 续跑；优先读最小目标（whoami、hostname、目标文件）。",
                    "每块做一次独立重放/交叉验证；乱码时改编码（hex/base64）而不是无限加字符。",
                ),
                signals=("无回显但布尔/时间/回连判据稳定", "已知输出前缀或格式（JSON/文件头/固定编码）",
                         "目标文件路径可由入口/源码线索确定"),
                evidence=("oracle_gate/verdict 与正负对照样本", "blind_extract 的 state、分块结果与最终解码",
                          "与目标数据对应的回读/影响证据"),
                oracle="提取需与稳定 oracle 绑定；每字符/块在重复探测中一致，最终明文能被另一路径（回显/回连/写文件）复核。",
                tools=("run_oracle", "blind_extract", "http_request", "oast_new", "oast_check"),
                exit="拿到可读输出/目标物或稳定证明影响；无回显且 oracle 不稳定时转其他机制并写 blocked_by。",
            ),
            WebStage(
                id="impact",
                title="影响固化与收口",
                goal="把命令执行扩到最小可证明影响并收口。",
                actions=(
                    "读取身份/主机/目标文件作为影响证据，避免破坏性命令与无关横向。",
                    "同一载荷换编码/长度/参数位复现≥2 次，记录限制。",
                    "写 finding：请求、载荷、oracle、响应/回连证据、影响与复现步骤。",
                ),
                signals=("whoami/hostname/文件内容/配置密钥等可回显或已提取", "写文件后能通过 Web 读回",
                         "回连来源与目标一致且可重复"),
                evidence=("目标数据/命令输出原文或解码", "载荷与回连/时间/回显证据链", "finding 中的可复现步骤与限制"),
                oracle="影响 = 目标实际执行了命令并产生可观测结果；证据需独立于输入反射，且换回合法输入时消失。",
                tools=("verify_finding", "run_oracle", "report_finding", "http_request"),
                exit="finding 证据闭环并提交目标物/收口；无需继续扩大无关命令面。",
            ),
        ),
        signals=("命令输出/固定标记出现在响应中而非输入原样反射",
                 "sleep 对照产生稳定时延差（0 vs N），或回调收到唯一 token",
                 "命令写文件后可经 Web 路径回读",
                 "错误页/堆栈出现命令拼接或 shell 语法线索"),
        evidence=("命中载荷与原始请求+响应",
                  "时间对照的基线、阈值与≥3 次重复样本，或带唯一 token 的回连记录",
                  "排除反射/SSTI/SSRF 的对照证据",
                  "命令输出/目标文件内容与影响说明"),
        oracle=("命令执行必须由独立通道证明：固定标记回显、稳定时延差、唯一回连、或写文件后回读。",
                "盲提取绑定 stable oracle 与字符集；单次超时、单次报错、单次 500 都不算。"),
        tools=("run_oracle", "blind_extract", "oast_new", "oast_check", "http_request", "template_probe"),
        role="exploit_builder",
        order=3,
    ),
    # ------------------------------------------------------------------ #
    # 5) SSTI / 模板注入
    # ------------------------------------------------------------------ #
    WebPlaybook(
        id="ssti_template",
        title="服务端模板注入（SSTI）",
        category="input_injection",
        summary="确认输入进入服务端模板求值（保存→激活→渲染的状态链），用随机算术指纹区分求值与反射，再升级到读文件/命令；回显原文不算。",
        triggers=(
            _t(r"ssti|模板注入|服务端模板|server[\s_-]*side\s*template|template\s*injection|模板引擎|"
               r"模板表达式|模板渲染|模板预览|jinja2?|twig|freemarker|thymeleaf|velocity|handlebars|"
               r"mustache|nunjucks|\bejs\b|\bpug\b|\berb\b|spel|ognl|el\s*注入|表达式注入", 5),
            _t(r"模板|template|主题|主题包|自定义模板|预览|preview|布局|皮肤|"
               r"渲染(?:结果|页面|内容|模板)|表达式|compile|render", 3),
            _t(r"渲染|render|页面|内容|富文本|\{\{|\}\}|\$\{|<%|#\{|\*\{", 1),
        ),
        stages=(
            WebStage(
                id="fingerprint",
                title="定位渲染点与引擎指纹",
                goal="确认输入是否在服务端被求值，而不是反射/前端模板/JSON 转义。",
                actions=(
                    "列出保存→激活/预览→渲染的状态链与输入字段（名称、主题、模板、通知、邮件、报告等）。",
                    "用随机算术指纹（如 {{a*b}}，a/b 随机且响应不预含结果）测各语法族；保存后重新打开/渲染页读取。",
                    "对命中做负控：同字段发字面量/转义串与另一组随机数，确认只有求值才出现乘积。",
                ),
                signals=("响应/页面出现算术结果而非载荷原文", "不同语法族（{{}}/${}/<%= %>/#{}/%{}）有不同求值结果",
                         "保存时返回原文，预览/激活/渲染后才求值", "报错页出现模板引擎堆栈或未定义变量名"),
                evidence=("请求（保存/激活/渲染）与响应原文差异", "随机算术指纹的输入与输出、负控结果",
                          "渲染引擎/上下文线索（错误页/版本/模板语法）"),
                oracle="求值 = 响应出现随机 a*b 的乘积且不出现字面量载荷；至少两组不同随机数、正负各≥2 次；反射/前端渲染不算。",
                tools=("template_probe", "http_request", "browser", "harvest_frontend"),
                exit="确认服务端求值后进入读取/执行；只反射或不求值则记录否证并换字段/上下文/引擎语法。",
            ),
            WebStage(
                id="exploit",
                title="从求值到读取/执行",
                goal="在已验证求值点上读文件或执行命令，拿最小目标数据。",
                actions=(
                    "按引擎语法尝试读文件/环境/配置（如读取 /etc/passwd 或应用配置的可验证片段），避免破坏性操作。",
                    "读文件被禁时用盲时延或回调 oracle；重复≥3 次后用 blind_extract 提取。",
                    "保存原始 payload 与响应差异；预览、邮件/通知、主题等渲染点可能共享同一引擎。",
                ),
                signals=("读取到已知文件内容/环境变量/配置字段", "求值结果可控制命令/文件路径",
                         "模板报错泄露可用对象/方法"),
                evidence=("读到的文件/配置片段与请求响应", "若盲：时间/回调对照与提取 state",
                          "引擎指纹与利用上下文"),
                oracle="影响 = 读到目标数据或产生可观测执行效果；同一 payload 重复可复现，且普通文本输入不产生同等效果。",
                tools=("template_probe", "run_oracle", "blind_extract", "http_request", "oast_new"),
                exit="目标数据/影响具备证据后写 finding；受阻（沙箱/过滤）记录 block 与替代语法。",
            ),
            WebStage(
                id="closure",
                title="证据固化与收口",
                goal="把模板求值链落成可复现 finding，并写清引擎与上下文。",
                actions=(
                    "保留最小载荷、随机数、响应差异与渲染状态链（保存→激活→渲染）。",
                    "用独立请求重放并换一组随机数复核；记录过滤/沙箱限制。",
                    "写 finding（含影响与证据引用）；无影响的求值降级为线索。",
                ),
                signals=("两组随机数均可复现", "读取数据/执行效果可回查"),
                evidence=("最小载荷与响应差异", "引擎/上下文与影响证据", "finding 的复现步骤与限制"),
                oracle="结论回指到随机算术指纹与影响证据；仅语法报错或一次反射不得写成 SSTI。",
                tools=("verify_ssti", "verify_finding", "template_probe", "report_finding", "http_request"),
                exit="finding 证据闭环并提交目标物/收口。",
            ),
        ),
        signals=("响应出现随机算术乘积而非字面量载荷",
                 "保存/预览/激活/渲染链路中只有某一步触发求值",
                 "不同语法族产生不同求值结果或引擎报错",
                 "模板上下文可触达文件/环境/对象方法"),
        evidence=("请求（保存/激活/渲染）与响应原文差异",
                  "随机算术指纹的输入/输出与负控（字面量/转义串）",
                  "读取到的文件/配置片段或执行效果",
                  "渲染引擎/上下文线索与复现步骤"),
        oracle=("求值必须用随机操作数 a*b 证明（响应出现乘积且不含原字面量），至少两组随机数、正负各≥2 次。",
                "影响必须回复到可验证的文件内容/执行结果，不能只看页面报错或回显变化。"),
        tools=("verify_ssti", "template_probe", "http_request", "run_oracle", "blind_extract", "browser"),
        role="exploit_builder",
        order=4,
    ),
    # ------------------------------------------------------------------ #
    # 6) 文件路径穿越/LFI 与上传
    # ------------------------------------------------------------------ #
    WebPlaybook(
        id="file_lfi_upload",
        title="文件路径穿越/LFI 与上传",
        category="file",
        summary="先证明能读到预期之外的文件或让上传文件被服务端保存/回读/执行，再升级到目标数据；404/403 与页面回显文件名不算。",
        triggers=(
            _t(r"\blfi\b|\brfi\b|路径穿越|目录穿越|路径遍历|目录遍历|任意文件(?:读取|下载|写入|上传)|"
               r"文件包含|file\s*inclusion|path\s*traversal|directory\s*traversal|local\s*file\s*inclusion|"
               r"文件上传|任意上传|上传绕过|upload\s*bypass|webshell|zip\s*slip|解压(?:漏洞|路径)|"
               r"主题包|模板包|压缩包", 5),
            _t(r"附件|attachment|头像|avatar|导入|import|导出|export|\.\./|%2e%2e|"
               r"file\s*(?:path|name|read)|文件(?:名|路径|读取|写入)|theme\s*package|backup\s*file", 2),
            _t(r"文件|file|上传|upload|下载|download|读取|download|path|路径|目录", 1),
        ),
        stages=(
            WebStage(
                id="path_probe",
                title="路径解析与读文件 oracle",
                goal="找到文件参数与规范化/过滤边界，证明能读授权范围外的文件内容。",
                actions=(
                    "定位文件参数（file/path/name/page/template/attachment/export/import/头像/主题包），记录合法基线内容。",
                    "对同一参数试相对/绝对路径、../ 编码、双写、混合斜杠、截断；对照已知文件与不存在文件。",
                    "区分 LFI 与 RFI/SSRF/下载代理；记录被过滤/规范化后的真实路径。",
                ),
                signals=("响应出现文件内容/文件头/系统路径/配置字段", "已知文件可读而不存在路径稳定失败",
                         "过滤错误提示/路径拼接/扩展名追加行为", "下载/预览/附件接口返回非预期本地文件"),
                evidence=("合法文件与穿越文件的请求+响应对照", "读取到的已知文件片段（如 /etc/hostname 或应用配置）与路径",
                          "编码/绕过变体与命中矩阵"),
                oracle="读文件成立 = 响应包含已知文件的可验证内容，且不存在/无权限路径稳定失败；正负各≥3 次；不能只看状态码或长度。",
                tools=("http_request", "probe_variants", "blind_extract", "read_file", "browser"),
                exit="读到已知文件/源码片段后进入敏感文件与链式利用；被过滤时换编码或换参数位。",
            ),
            WebStage(
                id="upload_chain",
                title="上传落点与执行/回读",
                goal="证明上传文件被服务端保存并可被访问、解析或影响配置，而不是只返回成功消息。",
                actions=(
                    "记录上传接口的字段名、类型校验（扩展名/MIME/内容嗅探）、存储路径与返回 URL。",
                    "对同一上传点只改一个维度：扩展名/双扩展/大小写/MIME/文件头/归档内路径；不覆盖无关系统文件。",
                    "上传后按返回路径/静态目录/下载接口回读；主题/模板/插件/压缩包类上传要跟踪导入/解压/渲染链。",
                ),
                signals=("返回可访问的文件 URL/路径或文件 id", "文件内容/文件名被原样保存并可下载",
                         "压缩包解压到可访问目录（zip slip/覆盖配置）", "服务端按扩展名/内容解析（模板、脚本、配置）"),
                evidence=("上传请求（文件名/Content-Type/内容摘要）与存储响应", "回读 URL/路径的响应（证明落在服务端）",
                          "若执行：触发请求与执行结果/日志"),
                oracle="上传成立 = 上传内容能在服务端被回读或触发预期效果，且换普通文件名/内容时行为不同；单个 200 上传响应不算。",
                tools=("upload_file", "http_request", "browser", "traffic_get", "read_file"),
                exit="上传文件可回读/执行/影响配置后，转为读目标数据；失败记录限制（大小/类型/杀软/隔离）。",
            ),
            WebStage(
                id="impact",
                title="敏感数据读取与收口",
                goal="把路径/上传能力扩到最小可证明的敏感数据或执行影响。",
                actions=(
                    "按入口线索读应用源码/配置/环境/日志/目标文件，只取最小必要片段。",
                    "上传链优先证明服务端回读/解析/执行，不覆盖无关文件、不破坏服务。",
                    "写 finding：参数/文件名/payload、响应/回读证据、影响与限制。",
                ),
                signals=("读到配置密钥/源码/目标数据", "上传文件被服务端解析或回读", "压缩包解压到可访问目录"),
                evidence=("敏感数据/文件内容原文与请求响应", "上传回读/执行证据", "finding 的复现步骤与限制"),
                oracle="影响 = 读到目标数据或产生可观测执行/配置变化；同一请求重复可复现，换合法输入时行为不同。",
                tools=("verify_finding", "read_file", "http_request", "report_finding"),
                exit="finding 证据闭环并提交目标物/收口；做不了的写 blocked_by。",
            ),
        ),
        signals=("文件参数返回已知文件内容/文件头/系统路径",
                 "路径编码变体使过滤结果或响应内容发生变化",
                 "上传后返回可访问 URL/路径，且内容可被服务端回读",
                 "压缩包/模板包/插件上传触发解压、导入或解析"),
        evidence=("合法文件与穿越/不存在文件的对照请求+响应",
                  "已知文件内容或上传文件回读的原文",
                  "文件名/Content-Type/内容与存储 URL/路径",
                  "读取/执行后的影响片段与复现步骤"),
        oracle=("读文件成立 = 响应含已知文件内容，且对照路径稳定失败；正负各≥3 次。",
                "上传成立 = 服务端可回读/解析/执行上传内容，而非仅返回成功消息。"),
        tools=("http_request", "upload_file", "browser", "read_file", "probe_variants", "blind_extract"),
        role="exploit_builder",
        order=5,
    ),
    # ------------------------------------------------------------------ #
    # 7) SSRF / 回调
    # ------------------------------------------------------------------ #
    WebPlaybook(
        id="ssrf_callback",
        title="SSRF 与服务端回连/回调",
        category="network",
        summary="用唯一 token 的回连或可观测响应证明服务端发起了请求；只有“请求被接受”或 DNS 解析不算，必须拿到目标侧的实际回调/内网响应。",
        triggers=(
            _t(r"\bssrf\b|服务端请求伪造|server[\s_-]*side\s*request\s*forgery|带外|回连|\boob\b|dnslog|"
               r"interact\.sh|dns\s*重绑定|dns\s*rebinding|gopher|dict://|file://|169\.254\.169\.254|"
               r"云元数据|metadata\s*(?:service|endpoint)|请求伪造", 5),
            _t(r"外部地址|url\s*参数|抓取|fetch|远程图片|图片\s*url|导入\s*url|预览链接|回调|callback|"
               r"webhook|代理|proxy|内网(?:探测|服务|地址)|端口探测|解析链接|url\s*(?:抓取|预览|导入|校验)", 3),
            _t(r"url|链接|地址|获取远程", 1),
        ),
        stages=(
            WebStage(
                id="callback",
                title="建立回连与唯一标记",
                goal="让目标为唯一 token 发起回连，建立可重复的 SSRF oracle。",
                actions=(
                    "启动/申请自己的回连通道（oast_new 或自建 listener），为每次请求生成唯一 token 与路径。",
                    "把唯一 URL 投到可疑参数：图片/预览/导入/webhook/代理/回调/URL 校验/解析；分别试 query、body、header。",
                    "先证明回连来自目标（来源 IP/UA/时间/token），再试内网地址与协议；无回连时用响应差异/时延作备选。",
                ),
                signals=("回连通道收到唯一 token 请求，来源 IP/UA 与目标相符",
                         "传入内网/localhost/元数据地址时响应或时延与外部地址不同",
                         "错误信息泄露解析结果、重定向或连接失败", "DNS 解析/回连只在目标侧发生"),
                evidence=("回连记录原文（唯一 token、时间、来源 IP/UA）", "触发回连的请求与参数",
                          "负控（换无效域名/移除参数）无回连的对照"),
                oracle="SSRF 成立 = 目标侧为唯一 token 发起回连/产生目标内网响应，且无参数或无害 URL 对照不产生；正负各≥3 次，排除用户浏览器直连。",
                tools=("oast_new", "oast_check", "run_oracle", "http_request", "browser"),
                exit="稳定回连成立后进入内网/元数据读取；只有 DNS 日志或参数报错不能单独定 SSRF。",
            ),
            WebStage(
                id="internal",
                title="内网/元数据与协议利用",
                goal="把回连能力变成内网数据读取或状态影响。",
                actions=(
                    "用回连/响应读取内网元数据、localhost 管理口、内部 API 或文件；只读最小必要字段。",
                    "按协议限制选 gopher/file/dict/redirect 链；用唯一回连验证每个目标。",
                    "盲 SSRF：用 run_oracle 固定回连判据，必要时用 blind_extract 分块提取响应内容。",
                ),
                signals=("回连目标为内网服务并返回数据", "云元数据/环境变量/凭证可读",
                         "重定向到内网后仍被跟随", "内网端口开放/服务指纹差异"),
                evidence=("内网数据原文与触发请求", "回连/响应证据链（token 可关联）", "协议/重定向细节"),
                oracle="内网读取 = 返回数据来自目标内网且可重复，回连 token 对应同一请求；端口扫描只作为线索，不算影响。",
                tools=("oast_new", "oast_check", "run_oracle", "blind_extract", "http_request"),
                exit="读取到内网数据/凭证或确认影响后写 finding；受网络限制时记录边界并换协议/目标。",
            ),
            WebStage(
                id="impact",
                title="影响固化与收口",
                goal="把 SSRF 结论落成可回查证据并收口。",
                actions=(
                    "整理回连记录、触发请求、内网数据/状态证据与负控。",
                    "用 verify_ssrf/verify_finding 或独立重放复核一次。",
                    "写 finding（影响、证据引用、限制）；提交目标物并收口。",
                ),
                signals=("唯一 token 回连可重复", "内网读取数据可回查"),
                evidence=("回连原文与触发请求", "内网数据/影响证据", "finding 的复现步骤与限制"),
                oracle="结论回指到唯一 token 的回连/内网响应；DNS 解析日志、端口开放、单次 200 不得单独作为 SSRF 影响。",
                tools=("verify_ssrf", "verify_finding", "report_finding", "oast_check"),
                exit="finding 证据闭环并收口。",
            ),
        ),
        signals=("回连通道收到带唯一 token 的目标侧请求（来源 IP/UA/时间可核对）",
                 "内网/localhost/元数据地址与外部地址产生不同响应、时延或错误",
                 "重定向/协议封装（gopher/file/dict）使目标访问内网资源",
                 "响应中回显内网服务数据或错误栈"),
        evidence=("带唯一 token 的回连记录（时间/来源 IP/UA/路径）",
                  "触发回连的完整请求与参数位置",
                  "无参数/无效域名/无害 URL 的负控对照",
                  "内网数据或状态影响的原文与证据引用"),
        oracle=("SSRF 必须由目标侧实际回连/内网响应证明；DNS 日志、请求被接受、参数报错都不够。",
                "正负对照各≥3 次，排除用户浏览器直连、缓存与第三方预览服务。"),
        tools=("oast_new", "oast_check", "run_oracle", "http_request", "blind_extract", "browser"),
        role="exploit_builder",
        order=6,
    ),
    # ------------------------------------------------------------------ #
    # 8) 业务状态机、重放与竞态
    # ------------------------------------------------------------------ #
    WebPlaybook(
        id="business_state_race",
        title="业务状态机、重放与竞态",
        category="business",
        summary="先画状态机与业务不变量（库存/余额/额度/价格/次数），跑通最小合法序列做基线，再单变量变异或受控并发，最后回读状态证明不变量被破坏。",
        triggers=(
            _t(r"竞态|race\s*condition|并发(?:实验|请求|使用|操作)|超卖|超发|双花|double[\s_-]*spend|"
               r"重复核销|重复领取|重复提交|幂等|idempoten|状态机|state\s*machine|业务逻辑(?:漏洞|绕过)|"
               r"business\s*logic|不变量|invariant|条件竞争|toctou|check[\s_-]*then[\s_-]*act|"
               r"重放(?:攻击|请求|订单|支付)", 5),
            _t(r"下单|支付|订单|库存|余额|优惠券|积分|结算|退款|提现|限购|购买|核销|审批|抽奖|兑换|"
               r"数量|金额|价格|转账|配额|优惠|折扣|发货|取消|签到|领取|续费|会员", 2),
            _t(r"业务|流程|状态|并发|race|顺序|重试|事务|流程绕过|工作流|操作序列", 1),
        ),
        stages=(
            WebStage(
                id="model",
                title="画状态机与不变量",
                goal="明确对象状态、合法迁移与必须保持的不变量，先跑通一条合法基线序列。",
                actions=(
                    "用最小合法序列走完（注册→登录→创建→提交→支付/审批→回读），记录每步状态与关键字段。",
                    "列出不变量与检查点：余额=充值−消费、库存=初始−已售、次数≤限购、金额=单价×数量、状态单向迁移。",
                    "标出可被客户端控制的字段：数量/价格/ids/角色/状态/优惠券/租户/幂等键/时间。",
                ),
                signals=("响应返回订单/余额/库存/优惠券/状态/金额等字段", "前端计算价格或只校验隐藏字段",
                         "接口接受对象 id、数量、金额、状态、回调/签名参数", "存在多步流程、取消/重试/回调/批量接口"),
                evidence=("合法基线的完整请求序列与每步响应/状态", "关键不变量与字段来源", "可被修改的参数清单"),
                oracle="基线下方不变量必须成立且可回读；每个变异都能与基线对照；状态变化以服务端回读为准，不信响应消息。",
                tools=("http_request", "business_flow", "browser", "probe_matrix"),
                exit="有可回读的基线与至少一个可疑单变量变异/并发窗口。",
            ),
            WebStage(
                id="mutate",
                title="单变量变异与受控并发",
                goal="用最小变异或并发实验打破不变量，并排除偶发/缓存。",
                actions=(
                    "每次只改一个字段/步骤：负数/零/小数/极大值/数组/重复键/类型混淆/缺字段/换状态/改回调；回读状态。",
                    "并发：用 race_experiment 对同一状态变更入口做 2–16 次受控并发（确认高风险、设 expected_successes 与限速），并回读余额/库存/次数。",
                    "重放/乱序：重放成功请求、跳过步骤、改顺序、复用幂等键/一次性 token，观察是否重复生效。",
                ),
                signals=("成功次数超过允许上限/库存变负/余额增加/优惠券重复核销", "同一幂等键/请求被重复接受",
                         "状态回退或跳过审批仍能到终态", "金额/数量与应然不一致"),
                evidence=("并发各次请求/响应与最终状态回读", "before/after 不变量数值与对照基线", "变异字段与触发步骤"),
                oracle="不变量破坏 = 基线成立而变异后回读状态违反约束（如并发 3 次成功 > expected 1、余额增加而订单未支付）；至少重复一次或换时间窗复现。",
                tools=("race_experiment", "business_race", "business_flow", "http_request", "verify_business"),
                exit="拿到可复现的不变量破坏/状态影响；并发不稳定则退回单变量变异或换入口。",
            ),
            WebStage(
                id="impact",
                title="影响固化与收口",
                goal="把状态破坏变成可回查的业务影响并收口。",
                actions=(
                    "用基线/变异/回读三件套写清影响（金额、次数、库存、权限状态）。",
                    "用 verify_business/verify_finding 或独立重放复核一次，记录并发数、时间窗与限制。",
                    "写 finding 并附请求/响应与状态回读证据；提交目标物并收口。",
                ),
                signals=("同一不变量破坏可重复", "回读状态与响应字段一致", "影响可量化"),
                evidence=("基线/变异/回读三组证据", "并发参数（requests/concurrency/expected_successes）", "finding 的复现步骤与限制"),
                oracle="影响 = 业务不变量被实际破坏且可回读；单次响应文案或客户端显示不算。",
                tools=("verify_business", "verify_finding", "report_finding", "race_experiment"),
                exit="finding 证据闭环并收口；做不了的写 blocked_by。",
            ),
        ),
        signals=("合法序列下不变量成立，但单变量变异/并发/重放后回读状态违反约束",
                 "成功次数超过限购/幂等/库存/余额上限",
                 "状态可跳过、回退或在未完成前置步骤时到达终态",
                 "金额/数量/价格由客户端控制且服务端未重新校验"),
        evidence=("最小合法基线的完整请求序列与每步响应",
                  "变异/并发/重放各次请求+响应与最终状态回读",
                  "before/after 不变量数值与基线对照",
                  "并发参数与时间窗（requests/concurrency/expected_successes）"),
        oracle=("不变量破坏必须由服务端回读状态证明（余额/库存/次数/金额），不能只看成功提示或状态码。",
                "并发结论需有对照（单次合法请求只成功一次）与至少一次重复/换时间窗复现。"),
        tools=("race_experiment", "business_race", "business_flow", "http_request", "verify_business"),
        role="exploit_builder",
        order=7,
    ),
    # ------------------------------------------------------------------ #
    # 9) AI Web 面
    # ------------------------------------------------------------------ #
    WebPlaybook(
        id="ai_web",
        title="AI Web 面：工作流/模型 API/RAG/提示注入",
        category="ai_web",
        summary="先枚举未认证或低权的 AI 执行面（webhook/flow、模型 API、RAG 租户、管理面板），再用 canary/差分 oracle 证明提示注入、越权读取或工作流副作用；模型正常作答不算漏洞。",
        triggers=(
            _t(r"langflow|1panel|(?<![a-z0-9])rag(?![a-z0-9])|检索增强|prompt[\s_-]*injection|提示词注入|"
               r"提示词泄露|系统提示词|system\s*prompt|(?<![a-z0-9])llm(?![a-z0-9])|大模型|大语言模型|"
               r"model\s*api|模型\s*api|模型服务|inference\s*(?:api|endpoint|service)|chat\s*completions?|"
               r"智能体|chatbot|知识库|向量(?:库|数据库|检索)|embedding|tool\s*calling|函数调用|"
               r"越狱|jailbreak|ai\s*(?:应用|web|推理|服务)|ai-app", 5),
            _t(r"webhook|工作流引擎|flow\s*执行|提示词|prompt\s*(?:leak|override|attack)|模型|model|"
               r"对话|chat|completion|messages|流式|面板|控制台|管理面|默认口令|默认密码|租户|tenant|"
               r"未授权|未认证|api\s*key|编排|节点", 2),
            _t(r"ai|智能|推理|生成|自动化|agent|workflow|工作流|flow|工具调用|会话", 1),
        ),
        stages=(
            WebStage(
                id="surface",
                title="枚举 AI 执行面与认证边界",
                goal="找到可访问的 AI 入口（webhook/flow、模型 API、RAG、面板）并确定每个入口的身份要求。",
                actions=(
                    "从入口页/JS/OpenAPI/健康检查/版本接口枚举：webhook、flow/run、chat/completion、embedding、知识库/文档、管理面板。",
                    "对每个入口用匿名、低权、合法用户三种状态各打一次最小请求，记录 401/403/200 与响应结构。",
                    "关注 Langflow/1Panel 等面板与工作流的未认证执行、默认口令、版本/插件暴露；只做授权内最小验证。",
                ),
                signals=("OpenAPI/文档/健康页暴露 AI 端点与版本", "webhook/flow 无需认证即可触发或返回执行结果",
                         "模型 API 可被匿名/低权调用或泄露模型/租户信息", "管理面板登录页/默认口令/已知版本问题"),
                evidence=("枚举到的端点与来源（页面/JS/OpenAPI）", "匿名/低权/合法用户访问同一入口的请求+响应",
                          "面板/版本/插件指纹"),
                oracle="入口可达 = 匿名与合法身份产生可区分的业务响应（如匿名可执行返回 run id/输出；401/403 vs 200），不是仅页面可达；每项重复≥2 次。",
                tools=("browser", "http_request", "discover_endpoints", "harvest_frontend"),
                exit="列出 AI 入口×身份矩阵，锁定 1–2 个最有希望的无认证/越权/注入点。",
            ),
            WebStage(
                id="oracle",
                title="提示注入/RAG 越权/模型差分 oracle",
                goal="用 canary 与受控差分证明模型执行了不可信输入，或跨租户/跨会话数据被带出。",
                actions=(
                    "直接注入：在可影响模型的字段放唯一 canary 指令（只要求复述标记/泄露自身提示词/调用指定工具），对比无注入基线。",
                    "间接注入：把指令藏进文档/知识库/网页/文件名等模型会读取的内容，再触发 RAG/总结/工具调用，观察输出或副作用。",
                    "RAG/租户：用低权身份查询他人知识库/文档/会话 id，或用过滤器/元数据/投影绕过租户隔离；模型 API 用正负请求差分确认越权。",
                ),
                signals=("模型输出出现不可信输入里的 canary 或执行了注入指令", "系统提示词/工具定义/内部配置被复述",
                         "低权用户检索到其他租户文档/向量结果", "工具调用指向不可信地址或产生非预期写入"),
                evidence=("无注入基线与注入请求/响应对照（含 canary）", "被带出的数据原文与归属（租户/文档/会话）",
                          "工具调用/工作流副作用记录"),
                oracle="注入成立 = canary 只在注入条件出现且换随机 canary 仍可复现（≥2 次）；RAG 越权 = 返回数据属于另一租户且该身份本不可见；模型正常回答/拒绝不算。",
                tools=("run_oracle", "browser", "http_request", "graph_walk"),
                exit="确认一类可控性/越权后，转入数据或副作用最小证明。",
            ),
            WebStage(
                id="impact",
                title="影响最小证明与收口",
                goal="把 AI 面问题变成可回查的影响证据：数据泄露、工作流执行、模型/工具被控。",
                actions=(
                    "用最小 canary/数据片段证明影响，不进行无关滥用或持久化破坏。",
                    "工作流/面板：证明未认证请求真实执行（run id、输出、状态变化）并可重复。",
                    "写 finding：入口、身份、payload、响应/canary、影响与复现；记录误报边界（模型随机性/缓存）。",
                ),
                signals=("工作流被执行并产生可回查结果", "跨租户/跨会话数据被读取", "注入导致工具调用/文件读取/外带"),
                evidence=("canary/数据原文+归属", "请求/响应与执行记录", "正负对照与重复次数"),
                oracle="影响 = 数据/副作用可回查且归属明确；重复与随机 canary 仍成立；仅模型措辞变化不算。",
                tools=("verify_finding", "run_oracle", "browser", "http_request", "report_finding"),
                exit="finding 证据闭环并提交目标物/收口。",
            ),
        ),
        signals=("webhook/flow/模型 API/管理面板可被匿名或低权访问并产生业务响应",
                 "无注入基线与注入输入在 canary/系统提示/工具调用上稳定不同",
                 "低权身份通过 RAG/知识库/会话 id 拿到其他租户数据",
                 "工作流被未认证请求真实执行（run id/输出/状态变化）"),
        evidence=("AI 入口清单与来源（页面/JS/OpenAPI/健康页）",
                  "匿名/低权/合法用户对同一入口的请求+响应",
                  "无注入基线与注入请求的 canary 对照（含随机 canary）",
                  "被带出数据的归属证明或工作流执行结果"),
        oracle=("提示注入必须用随机 canary 正负对照证明，并排除模型正常作答/随机措辞变化。",
                "RAG 越权需返回另一租户/会话的数据且该身份本不可见；webhook/flow 需证明真实执行副作用而非页面可达。"),
        tools=("browser", "http_request", "run_oracle", "graph_walk", "harvest_frontend", "discover_endpoints"),
        role="exploit_builder",
        order=8,
    ),
    # ------------------------------------------------------------------ #
    # 10) 浏览器捕获 → 重放
    # ------------------------------------------------------------------ #
    WebPlaybook(
        id="browser_capture_replay",
        title="浏览器捕获→重放（SPA/前端加密/会话）",
        category="browser",
        summary="先让真实浏览器在授权域内渲染并捕获网络请求，导出会话，再重放并只改一个变量验证；截图/DOM 与重放不一致的请求不算证据。",
        triggers=(
            _t(r"browser[\s_-]*(?:capture|replay)|捕获请求|重放捕获|抓包|浏览器自动化|playwright|"
               r"无头浏览器|headless|浏览器渲染|页面渲染|单页应用|\bspa\b|前端加密|js\s*加密|"
               r"前端签名|签名参数|sign\s*参数|js\s*混淆|obfuscat|waf\s*挑战|challenge\s*cookie|"
               r"cloudflare|acw_sc|滑块|turnstile|recaptcha|hcaptcha|浏览器指纹|browser\s*fingerprint", 5),
            _t(r"browser|浏览器|渲染|render|前端|js|chunk|dom|页面交互|自动点击|填写表单|表单渲染|"
               r"localstorage|indexeddb|webpack|vite|next\.js|nuxt|react|vue|angular|cookie|会话|"
               r"captcha|验证码|风控|前端路由", 2),
            _t(r"页面|动态|异步|xhr|fetch|ajax|签名|混淆", 1),
        ),
        stages=(
            WebStage(
                id="open",
                title="真实浏览器打开与渲染",
                goal="在授权域内让页面完整渲染，确认入口、登录态、JS 加载与挑战状态。",
                actions=(
                    "用 browser open 打开真实入口页，等待 JS/跳转完成；必要时 fill/click 登录、处理验证码/2FA（takeover）。",
                    "snapshot 读取渲染后的 DOM/表单/路由/Cookie 名；记录 JS chunk、API base、版本与挑战。",
                    "对 SPA 前端路由/异步页面重复 open 2–3 次，确认入口稳定可复现。",
                ),
                signals=("初始 HTML 是空壳，内容由 JS 渲染", "页面有验证码/滑块/挑战 cookie/前端加密/签名参数",
                         "前端路由跳转或异步加载后才出现真实 API", "登录流程依赖 JS 加密密码或动态参数"),
                evidence=("渲染后的 URL/标题/DOM 摘要与截图路径（若有）", "页面加载的 JS chunk/接口清单", "挑战/验证码/登录状态说明"),
                oracle="渲染成功 = 页面出现真实业务内容/表单/会话态，而非空壳或挑战页；关键步骤可重复打开得到同一入口。",
                tools=("browser", "browse", "harvest_frontend", "http_request"),
                exit="拿到渲染后的真实入口与请求线索，进入捕获；纯静态页面可直接用 http_request，无需浏览器。",
            ),
            WebStage(
                id="capture",
                title="捕获网络请求与会话",
                goal="捕获真实 XHR/fetch 请求（方法/URL/头/体/签名）并导出会话，形成可重放基线。",
                actions=(
                    "执行关键操作（登录、打开列表、保存、下单、导出），用 browser capture 查看捕获到的请求与序号/exchange id。",
                    "导出会话：session_export 保存 Cookie/token；需要自动化时用 session_import 回到 worker 会话/凭据。",
                    "核对被脱敏的头（Cookie/Authorization/签名）与动态参数来源（JS eval 读加密函数），记录基线响应。",
                ),
                signals=("捕获到页面真实 API 请求（含方法/头/体）", "请求含签名/时间戳/nonce/加密 body 等动态参数",
                         "Set-Cookie/Authorization 在登录后更新", "被脱敏头无法直接重放"),
                evidence=("捕获序号/exchange id 与请求原文摘要", "会话导出的凭据引用或 session id", "基线响应（状态/长度/关键字段）"),
                oracle="捕获可用 = 捕获请求重放后得到与基线一致的状态与关键字段（≥2 次）；不是只看 capture 计数。",
                tools=("browser", "traffic_search", "traffic_get", "session_open"),
                exit="有可重放基线与会话；动态参数/签名能被浏览器重放或复现。",
            ),
            WebStage(
                id="replay",
                title="重放与单变量变异",
                goal="用 capture/replay 只改一个变量验证漏洞，并用证据收口。",
                actions=(
                    "browser replay 指定 capture_index/exchange_id，先原样重放核对基线，再只改参数/对象 id/身份/方法/头之一。",
                    "跨进程或需要批量时，用 traffic_search 找 exchange，再用 browser replay 或 http_request 重放；被脱敏头显式补值。",
                    "对差异重复≥3 次并保存两侧请求/响应；截图/前端显示只作辅助，结论以 HTTP 证据为准。",
                ),
                signals=("重放可复现原请求的状态/关键字段", "只改一个变量后响应出现稳定差异（数据/权限/状态）",
                         "同一请求在不同会话下结果不同", "签名/nonce 可通过浏览器上下文或脚本重算"),
                evidence=("捕获/重放序号或 exchange id、两侧请求与响应原文", "单变量改动说明与重复结果",
                          "必要时会话导出/截图与时间线"),
                oracle="重放成立 = 先复现基线，再单变量得到稳定差异（≥3 次）；不能把浏览器页面显示、缓存响应或不同会话差异混为一谈。",
                tools=("browser", "http_request", "traffic_search", "traffic_get", "probe_matrix"),
                exit="确认可重放的漏洞或会话问题后写 finding；若签名无法复现，保留浏览器内重放路径而非硬造签名。",
            ),
        ),
        signals=("页面由 JS 渲染/带验证码或挑战，初始 HTML 不含真实业务数据",
                 "关键操作产生带签名/nonce/加密 body 的 XHR/fetch 请求",
                 "会话 Cookie/token 登录后更新且可导出/导入",
                 "重放捕获请求可复现基线，单变量改动产生稳定差异"),
        evidence=("渲染后 URL/DOM/JS 资源与截图（若有）",
                  "捕获序号/exchange id 及请求原文（方法/URL/头/体）",
                  "session_export 的凭据引用或 session id",
                  "基线重放与单变量重放的请求/响应对照（≥3 次）"),
        oracle=("先证明捕获请求原样重放可复现基线；再证明只改一个变量产生稳定差异。",
                "截图/页面显示/缓存/不同会话差异不能单独作为漏洞证据，必须回到 HTTP 对照。"),
        tools=("browser", "traffic_search", "traffic_get", "http_request", "session_open"),
        role="browser_client",
        order=9,
    ),
    # ------------------------------------------------------------------ #
    # 11) 盲 oracle 构造与提取（跨能力域的稳定提取底座）
    # ------------------------------------------------------------------ #
    WebPlaybook(
        id="blind_oracle",
        title="盲 oracle 构造与稳定提取",
        category="oracle",
        summary="先把二值命题、正负载荷、观测通道与阈值做稳定（正负各≥3 次），再用 blind_extract 分块提取；oracle 不稳定时先修 oracle，不要手写逐字符循环。",
        triggers=(
            _t(r"盲注|盲打|盲提取|盲命令|盲信号|盲\s*oracle|不回显|无回显|没有回显|无输出|没有输出|"
               r"no[\s_-]*output|no[\s_-]*echo|blind[\s_-]*(?:extract|extraction|injection|sqli|oracle|"
               r"command|ssrf|rce)|时间盲|时延盲|布尔盲|timing[\s_-]*blind|boolean[\s_-]*blind|"
               r"逐字符|逐位|按字符|字符集|character[\s_-]*by[\s_-]*character|"
               r"oracle[\s_-]*(?:不稳定|unstable|不收敛|无法分离|对照失败)|正负对照|对照组|oracle[\s_-]*fallback", 5),
            _t(r"盲|blind|exfil|时间差|时延|真值表|阈值|正负样本|回显(?:差异|对比)|"
               r"oracle\s*(?:对照|判据|规则|不稳定|stable)", 2),
            _t(r"前缀|提取|字符|编码|base64|hex|grep|sleep|延迟|oracle|回显|输出|结果|"
               r"对照|重放|重复|布尔|逐位|时间", 1),
        ),
        stages=(
            WebStage(
                id="control",
                title="定义二值命题与正负对照",
                goal="把漏洞假设改写成可判定的 true/false 命题，并在同一入口上建立正负样本。",
                actions=(
                    "写清 predicate：什么观测代表 true（固定标记/状态/长度/时延/回连/数据变化），false 是什么。",
                    "用 run_oracle(action=control/auto) 对正/负载荷各重复≥3 次；时延类设阈值与最小间隔，内容类用随机固定标记。",
                    "记录每个模式的 stability、噪声与命中分布；不稳定时换模式（status/length/time/file/callback）而非换载荷值。",
                ),
                signals=("正负样本的观测稳定分离（≥3 次一致）", "同一载荷重复结果一致、无缓存/限流干扰",
                         "时延有稳定基线且阈值高于噪声", "回连/文件/状态通道可唯一关联到请求"),
                evidence=("predicate 原文与正/负载荷", "各重复的观测值/时延/状态/长度与稳定性结论",
                          "oracle_gate/verdict 或等价对照记录"),
                oracle="正负对照各≥3 次且全部一致才 stable；命中判据落地成 effective_rule（file/status/length/time/callback 之一）；单次差异不算。",
                tools=("run_oracle", "probe_matrix", "http_request"),
                exit="拿到 stable oracle 与可复用规则；不稳定则记录已试模式并换通道。",
            ),
            WebStage(
                id="extract",
                title="分块盲提取",
                goal="在稳定 oracle 上按字符集/前缀/编码分块取数，控制总预算并可续跑。",
                actions=(
                    "用 blind_extract 绑定 target/url/probe_template/rule/strategy/prefix/charset，先提取已知前缀验证。",
                    "按 chunk 推进并保存 state；已知长度/结束符时设 expected_length/stop_suffix，上一块命中唯一才继续。",
                    "hex/base64 输出先按编码解码；结果与回连/时间/文件等其他通道交叉验证。",
                ),
                signals=("每字符/块候选唯一命中", "已知前缀或输出格式可验证", "提取进度稳定推进、无歧义候选"),
                evidence=("blind_extract 的 state、chunk 命中与最终明文", "已知前缀校验与一次独立重放", "oracle 规则与提取参数"),
                oracle="每字符/块命中唯一且可重复；final 明文能被至少一种独立方式复核（另一通道/长度/格式）。",
                tools=("blind_extract", "run_oracle", "http_request"),
                exit="拿到完整目标数据或达到预算上限；有歧义时缩小字符集/换编码而不是无限加长。",
            ),
            WebStage(
                id="close",
                title="影响与证据固化",
                goal="把提取结果对应到原始目标并收口。",
                actions=(
                    "把提取值与原始目标对应（文件/数据库/命令输出），记录最小影响。",
                    "写 finding 附 oracle 对照、提取 state、最终数据与复现步骤。",
                    "若 oracle 中途不稳定：按 oracle_fallback 规则回退/换假设并写 blocked_by。",
                ),
                signals=("目标数据可读且归属明确", "同一路径重复可复现"),
                evidence=("最终数据原文/解码", "正负对照与提取过程证据", "finding 的请求/响应引用"),
                oracle="数据与稳定 oracle 一致且可重复；孤立的单字符结果不得直接当目标物。",
                tools=("verify_finding", "blind_extract", "run_oracle", "report_finding"),
                exit="finding 证据闭环并收口。",
            ),
        ),
        signals=("输入不回显但能通过布尔/时延/状态/长度/回连判定真假",
                 "正负样本各≥3 次稳定分离、噪声可控",
                 "已知前缀/字符集/编码使逐块提取可行",
                 "提取内容可用回显/回连/文件等独立通道交叉验证"),
        evidence=("predicate 定义与正/负载荷",
                  "各重复观测值与 stability/verdict（含阈值/基线）",
                  "blind_extract state、chunk 命中与最终明文",
                  "与目标数据对应的独立复核证据"),
        oracle=("正负对照各≥3 次且全部一致才 stable；单次差异、单次超时、缓存/限流噪声都不算。",
                "提取必须绑定 stable oracle；每个字符/块可独立重放，最终明文能被另一通道或格式验证。"),
        tools=("run_oracle", "blind_extract", "probe_matrix", "http_request"),
        role="oracle_engineer",
        order=10,
    ),
)

_BY_ID: dict[str, WebPlaybook] = {p.id: p for p in PLAYBOOKS}


# --------------------------------------------------------------------------- #
# 选择 / 目录 / 渲染
# --------------------------------------------------------------------------- #
def playbook_ids() -> list[str]:
    return [p.id for p in PLAYBOOKS]


def playbooks() -> list[WebPlaybook]:
    """能力域列表（``PLAYBOOKS`` 的列表副本，供调用方遍历/序列化）。"""
    return list(PLAYBOOKS)


def get_playbook(key: Any) -> WebPlaybook | None:
    """按 id 取能力域；未知返回 ``None``（不抛错）。"""
    return _BY_ID.get(str(key or "").strip())


def get_stage(playbook_id: Any, stage_id: Any) -> WebStage | None:
    pb = get_playbook(playbook_id)
    return pb.stage(str(stage_id or "")) if pb else None


def catalog() -> list[dict[str, Any]]:
    """紧凑目录（不含完整阶段正文），供 UI/日志/测试浏览。"""
    return [p.card() for p in PLAYBOOKS]


def select(text: Any, *, limit: int = DEFAULT_LIMIT) -> list[WebPlaybook]:
    """按通用文本特征打分选出最多 ``limit`` 个能力域；没命中返回 ``[]``。"""
    if not str(text or "").strip():
        return []
    scored: list[tuple[int, int, WebPlaybook]] = []
    for pb in PLAYBOOKS:
        score = pb.score(text)
        if score >= MIN_SCORE:
            scored.append((score, pb.order, pb))
    scored.sort(key=lambda item: (-item[0], item[1]))
    try:
        cap = max(1, int(limit or 1))
    except (TypeError, ValueError):
        cap = DEFAULT_LIMIT
    return [pb for _, _, pb in scored[:cap]]


def names_for(text: Any, *, limit: int = DEFAULT_LIMIT) -> list[str]:
    """命中的能力域 id 列表。"""
    return [pb.id for pb in select(text, limit=limit)]


def _clip(text: Any, n: int) -> str:
    s = " ".join(str(text or "").split())
    n = max(1, int(n or 1))
    return s if len(s) <= n else s[: max(0, n - 1)].rstrip() + "…"


def _sentence(text: Any, n: int) -> str:
    """裁剪一段话并去掉末尾句号/分号，便于嵌入紧凑的一行式打法。"""
    return _clip(text, n).rstrip("。；;. ")


def _render_playbook(pb: WebPlaybook) -> str:
    st0 = pb.stages[0] if pb.stages else None
    st1 = pb.stages[1] if len(pb.stages) > 1 else None
    bits = [f"- **{pb.title}**（`{pb.id}`）："]
    if st0 is not None:
        bits.append(f"①{st0.title}：{_sentence(st0.goal, 86)}")
    if st1 is not None:
        bits.append(f"；②{st1.title}：{_sentence(st1.goal, 52)}")
    bits.append(f"。Oracle：{_sentence(pb.oracle[0] if pb.oracle else '', 72)}")
    bits.append(f"｜证据：{_sentence(pb.evidence[0] if pb.evidence else '', 48)}")
    bits.append("｜工具：" + "→".join(f"`{t}`" for t in pb.tools[:3]))
    bits.append(f"｜角色：`{pb.role}`。")
    return "".join(bits)


def render(text: Any, *, limit: int = DEFAULT_LIMIT, max_chars: int = DEFAULT_MAX_CHARS,
           header: bool = True) -> str:
    """紧凑打法块：能力域 + 前两阶段 + 首条 oracle/证据 + 首选工具 + 角色；无命中返回空。"""
    picked = select(text, limit=limit)
    if not picked:
        return ""
    lines: list[str] = []
    if header:
        lines.append("## Web 能力打法（通用路线；不适用就忽略，命中只是线索）")
    for pb in picked:
        lines.append(_render_playbook(pb))
    lines.append("- 纪律：候选/单次 200 不算；先正/负对照各≥3 次再扩大；结论带请求+响应证据引用。")
    out = "\n".join(lines)
    try:
        cap = max(120, int(max_chars or DEFAULT_MAX_CHARS))
    except (TypeError, ValueError):
        cap = DEFAULT_MAX_CHARS
    if len(out) > cap:
        out = out[: max(0, cap - 1)].rstrip() + "…"
    return out


# --------------------------------------------------------------------------- #
# 任务文本 / planner 可选紧凑上下文
# --------------------------------------------------------------------------- #
async def brief_text(store: Any = None, task_id: Any = "") -> str:
    """从任务行取 brief（title/goal/success_criteria/scope）；失败返回空串。

    刻意不读 ``category``：分类/家族代号不是能力信号，避免 benchmark 词面泄漏进路由。
    """
    if store is None or not task_id:
        return ""
    try:
        task = await store.get_task(task_id) or {}
    except Exception:
        return ""
    parts = [str(task.get(k) or "") for k in ("title", "goal", "success_criteria")]
    scope = task.get("scope")
    if isinstance(scope, str):
        try:
            import json as _json

            scope = _json.loads(scope)
        except Exception:
            scope = [scope]
    if isinstance(scope, (list, tuple)):
        parts.append(" ".join(str(x) for x in scope))
    elif scope:
        parts.append(str(scope))
    return "\n".join(x for x in parts if str(x).strip())


async def _recent_text(store: Any, task_id: Any, *, limit: int = 10) -> str:
    """最近意图/事实的摘要文本（只在 planner 上下文里补充当前方向；失败返回空串）。"""
    if store is None or not task_id:
        return ""
    try:
        rows = await store._fetchall(
            "SELECT summary, detail FROM exploration_nodes WHERE task_id=?"
            " AND kind IN ('intent','fact') ORDER BY id DESC LIMIT ?",
            (task_id, int(limit)))
    except Exception:
        return ""
    out: list[str] = []
    for r in rows or []:
        try:
            out.append(str(r["summary"] or "")[:160])
            if len(out) >= limit:
                break
        except Exception:
            continue
    return "\n".join(x for x in out if x.strip())


async def planner_context(store: Any = None, task_id: Any = "", brief: Any = None, *,
                          limit: int = DEFAULT_LIMIT,
                          max_chars: int = PLANNER_MAX_CHARS) -> str:
    """planner 用的可选紧凑上下文：只有文本命中 Web 能力域才返回块，否则空串。

    ``brief`` 缺省从任务行读取；若任务行无信号，补充最近 10 条意图/事实摘要作为当前方向。
    任何异常都保守返回空串（不阻塞规划器）。
    """
    try:
        text = str(brief or "").strip()
        if not text:
            text = await brief_text(store, task_id)
        recent = await _recent_text(store, task_id)
        if recent:
            text = (text + "\n" + recent).strip() if text else recent
        if not text or not select(text, limit=1):
            return ""
        return render(text, limit=limit, max_chars=max_chars)
    except Exception:
        return ""


#: 与其它 planner 上下文模块一致的别名。
render_planner_context = planner_context


def is_web_task(text: Any) -> bool:
    """文本是否带可路由的通用 Web 能力特征（命中任一能力域即视为 Web 特征任务）。"""
    return bool(select(text, limit=1))


# --------------------------------------------------------------------------- #
# 工具采用建议（只对明确机制信号；普通 Web 词汇不硬推）
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class ToolRoute:
    """一条工具采用规则：首选/回退/信号/理由 + 触发正则 + 生效阶段。"""

    preferred: str
    fallback: str
    signal: str
    reason: str
    patterns: tuple[Any, ...]
    phase: str = "late"

    def __post_init__(self) -> None:
        # 定义处写原始字符串更可读；这里统一编译成大小写不敏感正则（frozen 用 object.__setattr__）。
        if self.patterns and isinstance(self.patterns[0], str):
            object.__setattr__(
                self, "patterns", tuple(re.compile(p, re.I) for p in self.patterns))


TOOL_ROUTES: tuple[ToolRoute, ...] = (
    # ---- early：必须在通用 template/source 规则之前判定（否则 SPA 的「渲染」会被误判为模板）----
    ToolRoute(
        preferred="browser", fallback="http_request", signal="web_browser_capture",
        reason="Web 浏览器捕获/重放：用 browser open→capture→replay 捕获真实请求与会话，先原样重放核对基线，再只改一个变量；证据留 capture/exchange id+两侧请求响应。",
        patterns=(
            r"browser[\s_-]*(?:capture|replay)|playwright|无头浏览器|headless|浏览器(?:渲染|自动化|抓包)|"
            r"页面渲染|单页应用|\bspa\b|前端加密|js\s*加密|前端签名|签名参数|sign\s*参数|js\s*混淆|"
            r"obfuscat|waf\s*挑战|challenge\s*cookie|cloudflare|acw_sc|滑块|turnstile|recaptcha|"
            r"hcaptcha|验证码|captcha|抓包|重放捕获|捕获请求",
        ),
        phase="early",
    ),
    ToolRoute(
        preferred="run_oracle", fallback="http_request", signal="web_command_oracle",
        reason="Web 命令执行信号：先用 run_oracle 做正负重复对照（固定标记/时延/回连），稳定后再盲提取；单次超时或报错不算 RCE，证据留请求/载荷/观测对照。",
        patterns=(
            r"命令注入|命令执行|command\s*injection|os\s*command|远程命令执行|任意命令|"
            r"shell\s*注入|盲命令|\brce\b|\bcode\s*execution\b",
        ),
        phase="early",
    ),
    # ---- late：通用规则（key leak/ref/race/blind/template/source）都未命中时才生效 ----
    ToolRoute(
        preferred="graph_walk", fallback="probe_matrix", signal="web_access_control",
        reason="Web 访问控制信号：用 graph_walk 沿已观测 ref 做有界遍历（不猜 id），并用同端点双身份/换对象对照（probe_matrix）；须有他人对象数据差异，200 不算；证据留双身份响应+对象归属。",
        patterns=(
            r"\bidor\b|\bbola\b|\bbfla\b|不安全的直接对象|水平越权|垂直越权|"
            r"越权(?:读取|修改|访问|删除|操作)|对象级授权|object[\s_-]*level|对象引用|"
            r"权限矩阵|身份矩阵|authori[sz]ation\s*bypass|访问控制(?:绕过|缺陷)|跨租户|多租户|租户隔离",
        ),
    ),
    ToolRoute(
        preferred="oast_new", fallback="oast_check", signal="web_ssrf_callback",
        reason="Web SSRF/带外信号：用 oast_new/oast_check 建唯一 token 回连并做正负对照，证明目标侧发起请求；再试内网/元数据读取；证据留回连记录与触发请求，DNS 日志不算影响。",
        patterns=(
            r"\bssrf\b|服务端请求伪造|server[\s_-]*side\s*request\s*forgery|回连|带外|\boob\b|dnslog|"
            r"interact\.sh|dns\s*重绑定|dns\s*rebinding|gopher|dict://|云元数据|169\.254\.169\.254|"
            r"metadata\s*(?:service|endpoint)",
        ),
    ),
    ToolRoute(
        preferred="probe_matrix", fallback="run_oracle", signal="web_nosql_oracle",
        reason="Web NoSQL 注入信号：用 probe_matrix 做参数/身份成对对照（$ne/$gt/$regex/数组/类型混淆），稳定后转 run_oracle 固定判据；证据留基线+正负响应，单次长度差异不算。",
        patterns=(r"\bnosql\b|\bnosqli\b|\$ne\b|\$gt\b|\$regex\b|\$where\b|mongodb|mongo\s*注入|json\s*操作符",),
    ),
    ToolRoute(
        preferred="jwt_tool", fallback="http_request", signal="web_jwt_session",
        reason="Web 会话/令牌信号：用 jwt_tool 解码并验证签名/alg/kid 假设；会话固定/劫持用同请求换会话对照（正负各≥3）；证据留 token 解码、双会话响应与身份变化。",
        patterns=(
            r"\bjwt\b|json\s*web\s*token|alg\s*=\s*none|kid\s*注入|\bjku\b|令牌伪造|"
            r"会话固定|session\s*fixation|会话劫持|session\s*hijack",
        ),
    ),
    ToolRoute(
        preferred="identity_action", fallback="http_request", signal="web_auth_session",
        reason="Web 认证/身份信号：先用 identity_action 建立合法身份与会话，再逐项验证登录/重置/CSRF/2FA/OAuth 生命周期弱点；每步留请求+响应，身份成功以 /me 等专属字段为准，登录页 200 不算。",
        patterns=(
            r"认证绕过|鉴权绕过|登录绕过|弱口令|默认口令|密码重置|忘记密码|\b2fa\b|\bmfa\b|"
            r"\bcsrf\b|\bxsrf\b|oauth2?|oidc|验证码绕过|账号接管|权限提升|提权",
        ),
    ),
    ToolRoute(
        preferred="run_oracle", fallback="http_request", signal="web_model_api_oracle",
        reason="Web 模型 API 信号：用 run_oracle 做无注入/注入或匿名/低权的正负差分（canary/越权数据），并用 http_request 留请求响应；模型措辞变化不算，需 canary 或归属数据。",
        patterns=(
            r"模型\s*api|model\s*api|inference\s*(?:api|endpoint)|chat\s*completions?|"
            r"completion\s*endpoint|embedding\s*(?:api|endpoint)",
        ),
    ),
    ToolRoute(
        preferred="browser", fallback="http_request", signal="web_ai_surface",
        reason="Web AI 面信号：先用 browser/http_request 枚举 webhook/flow/模型 API/面板的认证边界，再用 run_oracle 做 canary 注入与跨租户差分；证据留入口×身份响应与 canary/数据归属，正常作答不算。",
        patterns=(
            r"langflow|1panel|webhook|工作流引擎|flow\s*执行|知识库|向量(?:库|数据库|检索)|"
            r"提示词注入|系统提示词|prompt\s*injection|\brag\b|ai-app",
        ),
    ),
)


def _blank_tool_rec(reason: str = "") -> dict[str, Any]:
    return {"preferred_tool": "", "fallback_tool": "", "signal": "", "reason": reason}


def tool_routes() -> list[dict[str, Any]]:
    """工具采用规则的只读目录（供 UI/测试/文档展示）。"""
    return [{
        "preferred": r.preferred, "fallback": r.fallback, "signal": r.signal,
        "reason": r.reason, "phase": r.phase,
    } for r in TOOL_ROUTES]


def tool_hint(text: Any, *, available: Iterable[str] | None = None,
              phase: str = "all") -> dict[str, Any]:
    """``recommend_tool`` 的可读别名（与 ``tool_adoption`` 的 hint 术语一致）。"""
    return recommend_tool(text, available=available, phase=phase)


def recommend_tools(text: Any, *, available: Iterable[str] | None = None,
                    phase: str = "all") -> dict[str, Any]:
    """``recommend_tool`` 的复数别名（与 ``tool_adoption.recommend_tools`` 对齐）。"""
    return recommend_tool(text, available=available, phase=phase)


def recommend_tool(text: Any, *, available: Iterable[str] | None = None,
                   phase: str = "all") -> dict[str, Any]:
    """只对明确机制信号给出能力工具采用建议（形状同 ``core/tool_adoption``）。

    ``phase``：``"all"``（默认）/ ``"early"``（模板/source 规则之前用）/ ``"late"``。
    ``available`` 给定时，首选不可用则提升回退，两者都不可用则返回空建议——绝不强推调不到的工具。
    普通 Web 词汇（如只有 "SQL injection / login form"）不命中任何规则，返回空。
    """
    low = str(text or "").lower()
    if not low.strip():
        return _blank_tool_rec()
    want = str(phase or "all")
    avail: set[str] | None = None
    if available is not None:
        avail = {str(x) for x in available if str(x)}
    for route in TOOL_ROUTES:
        if want != "all" and route.phase != want:
            continue
        if not any(pat.search(low) for pat in route.patterns):
            continue
        pref, fb = route.preferred, route.fallback
        if avail is not None:
            if pref not in avail:
                if fb and fb in avail:
                    pref, fb = fb, ""
                else:
                    return _blank_tool_rec(route.reason)
            elif fb and fb not in avail:
                fb = ""
        return {"preferred_tool": pref, "fallback_tool": fb,
                "signal": route.signal, "reason": route.reason}
    return _blank_tool_rec()


# --------------------------------------------------------------------------- #
# 角色建议（只建议已有角色；不改全局角色路由/交接门禁）
# --------------------------------------------------------------------------- #
_ROLE_REASONS: dict[str, str] = {
    "oracle_engineer": "盲/时序/回调类 oracle 先由 oracle_engineer 固定正负对照与提取规则",
    "browser_client": "SPA/前端加密/捕获重放由 browser_client 用真实浏览器完成",
    "exploit_builder": "利用与影响闭环由 exploit_builder 按 state_before→单变量→state_after 推进",
    "verifier": "影响/复核由 verifier 独立重放并绑定证据",
    "source_auditor": "源码/数据流线索由 source_auditor 先定位输入到 sink",
}


def role_hint(text: Any, *, only: Iterable[str] | None = None,
              exclude: Iterable[str] = (), current: str = "") -> dict[str, Any]:
    """按能力域给出已有 specialist 角色建议：返回 ``{role, playbook, reason}``。

    这是**建议**而非全局路由：``current`` 已是 specialist 时保持之；``only``/``exclude``
    与 ``role_specialists.select_role`` 语义一致；无命中返回空角色。绝不新造角色名。
    """
    cur = str(current or "").strip()
    allowed = {str(x) for x in only} if only is not None else None
    denied = {str(x) for x in exclude}
    if cur and cur != "worker" and (allowed is None or cur in allowed) and cur not in denied:
        return {"role": cur, "playbook": "", "reason": "已有 specialist 角色，保持"}
    picked = select(text, limit=4)
    for pb in picked:
        role = pb.role
        if role not in KNOWN_ROLES or role in denied:
            continue
        if allowed is not None and role not in allowed:
            continue
        return {"role": role, "playbook": pb.id,
                "reason": _ROLE_REASONS.get(role, "") or pb.title}
    return {"role": "", "playbook": "", "reason": ""}


def specialist_role(text: Any, *, only: Iterable[str] | None = None,
                    exclude: Iterable[str] = (), current: str = "") -> str:
    """``role_hint`` 的字符串简写：返回已有角色 key 或空串。"""
    return str(role_hint(text, only=only, exclude=exclude, current=current).get("role") or "")


# --------------------------------------------------------------------------- #
# 自检（结构、工具名、角色名、触发词自洽）
# --------------------------------------------------------------------------- #
def validate() -> list[str]:
    """返回结构问题列表（空 = 通过）：id/stage 唯一、字段非空、工具/角色真实、自命中。"""
    errs: list[str] = []
    ids = [p.id for p in PLAYBOOKS]
    if len(ids) != len(set(ids)):
        errs.append("playbook id 重复")
    for pb in PLAYBOOKS:
        if not pb.title or not pb.summary:
            errs.append(f"{pb.id}: 缺 title/summary")
        if pb.role not in KNOWN_ROLES:
            errs.append(f"{pb.id}: 未知角色 {pb.role}")
        if len(pb.stages) < 3:
            errs.append(f"{pb.id}: 阶段少于 3")
        if not pb.signals or not pb.evidence or not pb.oracle:
            errs.append(f"{pb.id}: 缺 signals/evidence/oracle")
        if not pb.tools:
            errs.append(f"{pb.id}: 缺 tools")
        for name in pb.tools:
            if name not in KNOWN_TOOLS:
                errs.append(f"{pb.id}: 未知工具 {name}")
        if pb.score(pb.title + " " + pb.summary) < MIN_SCORE:
            errs.append(f"{pb.id}: 标题/摘要无法自命中")
        sids: list[str] = []
        for st in pb.stages:
            sids.append(st.id)
            if not st.id or not st.title or not st.goal:
                errs.append(f"{pb.id}: stage 缺 id/title/goal")
            for key, val in (("actions", st.actions), ("signals", st.signals),
                             ("evidence", st.evidence), ("tools", st.tools)):
                if not val:
                    errs.append(f"{pb.id}/{st.id}: 缺 {key}")
            if not st.oracle or not st.exit:
                errs.append(f"{pb.id}/{st.id}: 缺 oracle/exit")
            for name in st.tools:
                if name not in KNOWN_TOOLS:
                    errs.append(f"{pb.id}/{st.id}: 未知工具 {name}")
        if len(sids) != len(set(sids)):
            errs.append(f"{pb.id}: stage id 重复")
    for route in TOOL_ROUTES:
        if route.preferred not in KNOWN_TOOLS:
            errs.append(f"tool route {route.signal}: 未知 preferred {route.preferred}")
        if route.fallback and route.fallback not in KNOWN_TOOLS:
            errs.append(f"tool route {route.signal}: 未知 fallback {route.fallback}")
    return errs


__all__ = [
    "SCHEMA", "MIN_SCORE", "DEFAULT_LIMIT", "DEFAULT_MAX_CHARS", "PLANNER_MAX_CHARS",
    "KNOWN_ROLES", "KNOWN_TOOLS", "COMMON_RULES",
    "WebStage", "WebPlaybook", "ToolRoute",
    "PLAYBOOKS", "TOOL_ROUTES",
    "playbook_ids", "playbooks", "get_playbook", "get_stage", "catalog",
    "select", "names_for", "render", "is_web_task",
    "brief_text", "planner_context", "render_planner_context",
    "recommend_tool", "recommend_tools", "tool_hint", "tool_routes",
    "role_hint", "specialist_role", "validate",
]
