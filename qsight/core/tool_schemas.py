"""worker/planner 工具的**参数模型**（docs/124 §2.4 的安全切片）。

从 `core/tools.py` 搬出来：纯 Pydantic 模型、零逻辑，搬移不改行为，
但让 tools.py 瘦了约 290 行，棘轮才有往下调的空间 ——
下一步拆 http 系时，这些模型不用跟着一起搬。

字段描述就是模型看到的 schema，改文案等于改提示词。
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class GraphOverviewArgs(BaseModel):
    include_coverage: bool = True
class AddIntentArgs(BaseModel):
    summary: str = Field(description="一条意图：验证什么、在哪个资产上、预期产出什么事实")
    asset_ids: list[int] = Field(default_factory=list, description="锚定的资产 id")
    parents: list[int] = Field(default_factory=list, description="派生自哪些节点 id")
    goal_id: int = Field(default=0, description="这条意图服务哪个未证明目标（态势里目标行的 #id）")
    parent_intent: int = Field(default=0, description="从哪条意图派生（①→② 的链）")
    depends_on: list[int] = Field(default_factory=list,
                                 description="前置意图 id；未完成前这条不会开跑")
class ListFactsArgs(BaseModel):
    limit: int = Field(default=20, ge=1, le=100)
class ProveGoalArgs(BaseModel):
    goal_id: int
    evidence: str
    proof_id: str = Field(
        default="",
        description="可选：list_proofs 里的证明证书 id（po_...）。给了就直接引用该已存 "
                    "Proof Object 证书作为目标证据；证书必须通过哈希链与库内证据校验")
class ListProofsArgs(BaseModel):
    finding_id: int = Field(default=0, ge=0, description="只看某条漏洞的证书；0=全部")
    limit: int = Field(default=10, ge=1, le=50)
class RecordFactArgs(BaseModel):
    summary: str = Field(description="一句话事实，例如：/api/login 存在布尔盲注")
    detail: str = Field(default="", description="原始证据：payload、响应片段、时间戳")
    asset_ids: list[int] = Field(default_factory=list)
    capability_status: str = Field(default="", description="可选：held / required / closed；填写则保存为能力账本条目")
    capability_holder: str = Field(default="", description="持有/需要该能力的攻击者身份")
    capability_verb: str = Field(default="", description="能做什么（如 read_object / execute_command）")
    capability_object: str = Field(default="", description="对什么对象/资源")
    capability_precondition: str = Field(default="", description="可选前提")
    capability_proving: str = Field(default="", description="可选：证明它的 finding/fact/节点 id，逗号分隔")
    provenance_ref: str = Field(default="", description="可选：exchange:<id> 或 activity:<id>（也接受 #123 / exchange#123 / activity#123 自动归一化）；必须配 observed_quote，证明来自真实响应/工具输出")
    observed_quote: str = Field(default="", description="可选：从 provenance_ref 响应/输出逐字复制的一行，用于 input-echo 防护")
    state_subject: str = Field(default="", description="可选：结构化状态主体（如 admin / /password_reset / 10.0.0.1）")
    state_predicate: str = Field(default="", description="可选：状态谓词（credential_state / login_outcome / session_state / file_access / upload_state / command_execution / authz_state / finding_state）")
    state_value: str = Field(default="", description="可选：状态当前值")
    state_status: str = Field(default="", description="可选：active / refuted / superseded；留空按事实语义自动判定")
class InsertAssetsArgs(BaseModel):
    assets: list[dict[str, Any]] = Field(description="原始资产数组：{type,value,url,ip,port,...}")
class ReportFindingArgs(BaseModel):
    title: str
    severity: str = Field(description="critical/high/medium/low/info")
    evidence: str = Field(default="", description="可复现证据：请求 + 响应关键片段")
    detail: str = Field(default="", description="结构化详情（可选）：复现步骤 / 影响 / 修复建议")
    vulnclass: str = Field(default="", description="可选：漏洞类型/根因类别，如 sql_injection / sensitive_field_exposure")
    root_cause: str = Field(default="", description="可选：根因短语；同一 target+root_cause 的多个端点会合并为一条 finding，端点进 affected_endpoints")
    endpoint: str = Field(default="", description="可选：主端点路径（缺省从 evidence 提取）")
    parameter: str = Field(default="", description="可选：受影响参数（缺省从 URL query / body 提取）")
class ListAssetsArgs(BaseModel):
    limit: int = Field(default=50, ge=1, le=200)
class SearchTracesArgs(BaseModel):
    query: str = Field(default="", description="关键词（activity 标题/正文、tool 名/target/error）")
    tool: str = Field(default="", description="只看某个工具（子串），如 http_request / bash；留空=不限")
    intent: int = Field(default=0, ge=0, description="只看某条意图 id；0=跨 worker（默认排除当前意图）")
    exclude_intent: int = Field(default=0, ge=0, description="额外排除的意图 id；0=不额外排除")
    limit: int = Field(default=10, ge=1, le=50)
class GetTraceHandleArgs(BaseModel):
    handle: str = Field(description="@trace 句柄，如 @trace:a:123 / @trace:t:45 / @trace:x:7 / @trace:f:9 / @trace:e:<out_id>")
    offset: int = Field(default=0, ge=0, description="分段读取起点；0 且 limit=0 时只返回有界摘要")
    limit: int = Field(default=0, ge=0, le=4000, description="分段读取长度；0=摘要；单次最多 4000 字符")
class HttpRequestArgs(BaseModel):
    method: str = Field(default="GET", description="GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS")
    url: str = Field(default="", description="完整 URL，必须在任务授权范围内")
    urls: list[str] = Field(default_factory=list,
                            description="批量：一次探测多个 URL（最多 20 个），比逐个请求省大量步数")
    headers: dict[str, str] = Field(default_factory=dict)
    body: str = Field(default="", description="请求体。表单 a=1&b=2 需 Content-Type: "
                                              "application/x-www-form-urlencoded；JSON 需 application/json")
    timeout_s: int = Field(default=30, ge=1, le=120)
    follow_redirects: bool = True
    compare_with: str = Field(default="", description="可选：另一个 URL。给了就对比两响应的状态/长度"
                                                     "（布尔盲注、越权判据）")
    credential_id: int = Field(default=0, description="可选：list_credentials 里的 id，自动带该凭据的"
                                                     " Cookie / Authorization")
    anonymous: bool = Field(default=False, description="匿名基线：强制不自动带任何同 host 凭据/"
                                                       "Cookie/session；越权对照的匿名请求必须置 true")
    force: bool = Field(default=False, description="强制真的发出去。默认同签名近期打过就复用上次结果；"
                                                  "要看时序变化/重放时置 true")
    detail: str = Field(default="auto", description="正文详略：auto（摘要+头尾）/ full（完整，"
                                                   "上限 output）/ summary（只要摘要）")
    session_id: int = Field(default=0, description="可选：用 session_open 建的 http 会话，"
                                                  "自动带它的 Cookie/Header，并把新 Cookie 写回会话")
class HttpScanArgs(BaseModel):
    url: str = Field(description="完整 URL（含查询串），必须在任务授权范围内")
    param: str = Field(default="", description="要探测的参数名；空 = 自动取查询串里的第一个参数")
    kind: str = Field(default="auto",
                      description="xss / sqli / traversal / idor / headers / exposure（备份/robots）"
                                  " / weak_cred（默认口令） / auto（前五项）")
    method: str = Field(default="GET", description="GET/POST/PUT/PATCH。表单登录、JSON 接口用 POST")
    body: str = Field(default="", description="POST/PUT 的请求体模板（a=1&b=2 或 JSON）。给了就只替换 "
                                             "param 的值，其余字段保持原样 —— 登录后再测参数必须带上会话字段")
    headers: dict[str, str] = Field(default_factory=dict,
                                    description="附加头（Content-Type / Cookie / Authorization 等）")
    payloads: list[str] = Field(default_factory=list,
                                description="自定义 payload（最多 8 个，覆盖内置字典）")
    max_payloads: int = Field(default=6, ge=1, le=12)
    timeout_s: int = Field(default=20, ge=1, le=60)
class ProbeManyArgs(BaseModel):
    """批量探测的参数：同一批（同 host / 同族路径）一次打完。"""

    urls: list[str] = Field(default_factory=list,
                            description="要探测的 URL 列表（1~40 个）。同一批探测请一次给全，"
                                        "比逐个 http_request 省大量步数")
    asset_ids: list[int] = Field(
        default_factory=list,
        description="直接用已登记的资产 id 当目标（不用手抄 URL）。"
                    "discover_endpoints / insert_assets 返回的 id 可以原样传进来，"
                    "系统会展开成 URL；与 urls 合并去重。")
    method: str = Field(default="GET")
    headers: dict[str, str] = Field(default_factory=dict)
    body: str = Field(default="")
    credential_id: int = Field(default=0, description="带某个已登记凭据的 Cookie/Authorization")
    concurrency: int = Field(default=6, ge=1, le=12)
    timeout_s: int = Field(default=20, ge=1, le=60)
    total_timeout_s: int = Field(default=30, ge=1, le=120,
                                 description="整批探测的墙钟总上限（秒），到点立即止损并返回已有结果")
    follow_redirects: bool = True
class SkillListArgs(BaseModel):
    pass
class SkillArgs(BaseModel):
    name: str
    file: str = "SKILL.md"
class SqlmapArgs(BaseModel):
    url: str = Field(description="带参数的完整 URL，如 http://host/item?id=1")
    data: str = Field(default="", description="POST 表单体（GET 留空）")
    method: str = Field(default="", description="POST/PUT，GET 留空")
    level: int = Field(default=2, ge=1, le=3)
    risk: int = Field(default=1, ge=1, le=2)
    technique: str = Field(default="BEUSTQ", description="注入类型：B布尔/E报错/U联合/S堆叠/T时间/Q内联")
    dbms: str = Field(default="", description="已知 DBMS 可加速，如 sqlite/mysql")
    cookie: str = Field(default="", description="带会话时传 Cookie，便于测登录后的注入点")
    enum_dbs: bool = Field(default=True, description="是否顺带枚举数据库名")
    timeout_s: int = Field(default=180, ge=30, le=600)
class TcpProbeArgs(BaseModel):
    host: str = Field(description="目标主机/IP（必须在任务授权范围内）")
    port: int = Field(ge=1, le=65535)
    send: str = Field(default="", description="要发送的数据（文本；二进制用 hex）")
    hex_payload: bool = Field(default=False, description="send 是否是 hex 字符串")
    telnet: bool = Field(default=False,
                         description="是否自动完成 Telnet 选项协商（IAC 应答），拿到登录提示再发送 send")
    read_timeout_s: float = Field(default=3.0, ge=0.2, le=30)
    max_bytes: int = Field(default=8192, ge=64, le=65536)
    note: str = Field(default="", description="这步想验证什么（写进活动流）")
class FlagHuntArgs(BaseModel):
    text: str = Field(default="", description="要检索的文本（例如刚读到的源码/配置/日志内容）")
    path: str = Field(default="", description="工作区内的文件或目录；留空则扫整个工作区")
    max_files: int = Field(default=40, description="目录扫描时最多读多少个文件")


class SubmitFlagArgs(BaseModel):
    flag: str = Field(description="完整 flag 原文，形如 flag{...}")
    code: str = Field(default="", description="题目编号（留空则用任务绑定的题号）")
    note: str = Field(default="", description="拿到 flag 的简要说明（可选）")
    direct: bool = Field(default=False,
                         description="直接提交到平台。默认只登记候选，"
                                     "由编排层（signalman）统一校验后提交，避免重复/错值")
class BashArgs(BaseModel):
    command: str = Field(description="要执行的 shell 命令")
    timeout_s: int = Field(default=60, ge=1, le=600)
    reason: str = Field(default="", description="为什么需要执行（审批时展示）")
class ReadFileArgs(BaseModel):
    path: str = Field(description="相对于任务工作区的路径")
class WriteFileArgs(BaseModel):
    path: str
    content: str
class ApprovalArgs(BaseModel):
    command: str
    reason: str = ""
class SafetyStatusArgs(BaseModel):
    pass
class RequestSafetyGrantArgs(BaseModel):
    tool: str = Field(default="*", description="被拦工具名（如 http_request / bash / probe_matrix）或 *")
    action: str = Field(default="*", description="安全分类 kind（如 http_delete / bash_destructive）或 *")
    target: str = Field(default="*", description="动作目标（METHOD URL / bash:<hash> / *）；从拦截文案复制，越精确越易获批")
    method: str = Field(default="", description="可选 HTTP/动作方法")
    object_ids: list[str] = Field(default_factory=list, description="本次授权的对象范围（canary 对象 id）；批量动作必须列出")
    max_actions: int = Field(default=1, ge=1, le=200, description="申请覆盖的总动作/对象数（批量需与 allow_mass 一起）")
    ttl_s: int = Field(default=600, ge=1, le=86400, description="申请有效期（秒）")
    allow_mass: bool = Field(default=False, description="批量/多对象动作必须为 true")
    note: str = Field(default="", description="给操作员看的备注（为什么是这个对象）")
    reason: str = Field(default="", description="为什么必须执行该动作、最小证明是什么")
class SearchExperienceArgs(BaseModel):
    query: str = Field(description="要找的经验：目标类型、技术栈、失败模式")
    limit: int = Field(default=5, ge=1, le=10)
class RecordExperienceArgs(BaseModel):
    title: str = Field(description="一句话经验标题")
    body: str = Field(description="可复用的做法/坑：什么有效、什么无效、下次怎么做")
    tags: list[str] = Field(default_factory=list)
class ListFindingsArgs(BaseModel):
    limit: int = Field(default=20, ge=1, le=100)
class NodeDetailArgs(BaseModel):
    node_id: int
class WorkerTraceArgs(BaseModel):
    intent_id: int
    limit: int = Field(default=50, ge=1, le=200)
class ListCompaniesArgs(BaseModel):
    pass
class CompanyScopeArgs(BaseModel):
    company: str = Field(description="公司名称（不存在则创建）")
    value: str = Field(description="域名 / CIDR / 关键词")
    kind: str = Field(default="domain", description="domain/cidr/keyword")
class TaskScopeArgs(BaseModel):
    value: str
    kind: str = "domain"
class ListGoalsArgs(BaseModel):
    pass
class ListUntestedArgs(BaseModel):
    limit: int = Field(default=30, ge=1, le=200)
class SetGoalsArgs(BaseModel):
    goals: list[str] = Field(description="新增的最终目标（可验证的结论）")
class ConstraintsArgs(BaseModel):
    allow: list[str] = Field(default_factory=list)
    deny: list[str] = Field(default_factory=list)
class IntelArgs(BaseModel):
    kind: str = Field(default="lead", description="credential/lead/sensitive")
    title: str
    body: str = ""
class InvalidateFactArgs(BaseModel):
    node_id: int = Field(description="要标记失效的事实节点 id（list_facts 里的 #id）")
    reason: str = Field(min_length=2, description="为什么失效：被新证据推翻/前提已变")
    hard: bool = Field(default=True, description="true=被推翻(refuted)；false=前提待重核(stale)")
class VerifyFindingArgs(BaseModel):
    finding_id: int = Field(description="要复核的发现 id（list_findings 里的 id）")
    result: str = Field(description="verified / not_reproduced / suspect")
    note: str = Field(default="", description="新取得的基线/证明/负对照：必须是你这次实测得到的")
    positive: str = Field(default="", description="正对照：有效输入/正确凭据的响应或状态（verified 必填）")
    negative: str = Field(default="", description="负对照：相同请求形状下的错误/反例响应；不能只重放同一响应（verified 必填）")
    oracle: str = Field(default="", description="因果判据：为什么正负差异只能由这个漏洞解释（verified 必填）")
    evidence_quotes: str = Field(default="", description="证据逐字引用：从绑定响应/命令输出中原样复制的关键行，换行分隔")
    evidence_exchange_ids: str = Field(
        default="",
        description="可选：绑定真实 exchange id（逗号分隔）。给出后系统从这些响应的原文自动抽取逐字 quotes；仍可同时提供 evidence_quotes。")
    proof_level: int = Field(default=0, ge=0, le=4, description="证据强度 PoE：0 无；1 报错/差异；2 结构操纵；3 真实数据；4 关键影响")
    proof_basis: str = Field(default="", description="executed-live / executed-lab / static-analysis-unexecuted")
    counterevidence: str = Field(default="", description="已排查的反证/失败对照；没有就写清未排查")
class CredentialArgs(BaseModel):
    label: str = Field(default="", description="用途说明，例如「后台 admin」")
    username: str = Field(default="", description="账号")
    password: str = Field(default="", description="密码")
    token: str = Field(default="", description="Token / API Key（含 Bearer 前缀则原样）")
    cookie: str = Field(default="", description="完整 Cookie 串")
    endpoint: str = Field(default="", description="登录/使用地址")
    protocol: str = Field(default="", description="http/https/tcp…")
    source: str = Field(min_length=2, description="凭据出现的原文片段（用于校验，禁止编造）")
class HarvestArgs(BaseModel):
    url: str = Field(description="入口页面 URL（SPA 首页或登录页）")
    max_chunks: int = Field(default=40, description="最多下载多少个 JS chunk")
class MineParamsArgs(BaseModel):
    url: str = Field(description="入口页面 URL（SPA 首页或登录页）")
    max_chunks: int = Field(default=24, description="最多下载多少个 JS chunk")
    max_candidates: int = Field(default=120, description="最多返回多少个参数候选")
class VulnMatrixArgs(BaseModel):
    mode: str = Field(default="run", description="plan=只生成/排序测试矩阵；run=执行高优矩阵行")
    classes: str = Field(default="", description="可选：逗号分隔的漏洞类；留空=全部（sqli,xss,ssti,ssrf,cmdi,file_read,idor,business_logic）")
    max_rows: int = Field(default=8, ge=1, le=30, description="本次最多执行的矩阵行（类多样化选择）")
    timeout_s: float = Field(default=15.0, ge=2, le=60, description="单请求超时秒")
    max_payloads: int = Field(default=4, ge=1, le=8, description="每个参数/类最多注入几个载荷")
    include_identities: bool = Field(default=True, description="是否把已登记会话凭据作为身份维度")
    auto_report: bool = Field(default=True, description="命中信号自动写 auto_candidate finding（medium 封顶）")
    auto_chain: bool = Field(default=True, description="命中后自动投递利用链 follow-up intent")
class PermTreeArgs(BaseModel):
    url: str = Field(description="入口页面 URL")
    max_chunks: int = Field(default=40, description="最多下载多少个 JS chunk")
class BrowseArgs(BaseModel):
    url: str = Field(description="要渲染的页面地址")
    wait_ms: int = Field(default=1500, description="等 JS 执行的时间（毫秒）")
    max_chars: int = Field(default=6000, description="回传正文/HTML 的字符上限")
    screenshot: bool = Field(default=False,
                             description="截图并存到任务工作区（视觉取证：弹窗/验证码/布局）")
class BrowserArgs(BaseModel):
    """Worker-facing shared-browser adapter: render / interact / capture / replay / handoff."""

    action: Literal["open", "snapshot", "fill", "click", "press", "eval", "wait",
                    "capture", "report", "replay", "session_export", "session_import",
                    "takeover", "status", "close"] = Field(
        default="open",
        description="open=真实浏览器渲染并捕获; snapshot=看当前DOM/表单/Cookie名; fill/click/press/eval/wait=页面交互; capture/report=已捕获网络请求; replay=重放捕获请求; session_export/session_import=浏览器与worker会话/Cookie双向交接; takeover=发起验证码/2FA操作员接管; status/close=状态/关闭")
    url: str = Field(default="", description="open 必填：要渲染的页面 URL；replay 可选：目标 URL；session_import 可选：cookie 目标 URL")
    selector: str = Field(default="", description="fill/click/press/wait 的 CSS 选择器（登录表单/按钮/验证码输入框）")
    value: str = Field(default="", description="fill 的输入值；press 未给 key 时作为按键")
    script: str = Field(default="", description="eval 的 JS 表达式（读加密函数/签名参数/页面状态）")
    key: str = Field(default="", description="press 的按键名（默认 Enter）")
    wait_ms: int = Field(default=1200, ge=0, le=30000, description="页面动作后等待 JS/跳转的毫秒数")
    max_chars: int = Field(default=6000, ge=500, le=30000, description="回传正文/HTML 的字符上限")
    screenshot: bool = Field(default=False, description="动作后截图并存到任务工作区（验证码/布局/弹窗取证）")
    limit: int = Field(default=30, ge=1, le=200, description="capture/report/status 展示的捕获条数")
    capture_index: int = Field(default=0, description="replay：要重放的捕获序号（1 起，见 capture 输出；0=最新）")
    exchange_id: int = Field(default=0, description="replay：直接重放某条已存在 exchange（traffic_search 得到；跨重启可用）")
    method: str = Field(default="", description="replay：覆盖 HTTP 方法（默认用捕获请求的方法）")
    body: str = Field(default="", description="replay：覆盖请求体（默认用捕获请求体）")
    headers: dict[str, str] = Field(default_factory=dict, description="replay：补充/覆盖请求头；被脱敏([redacted])的头不会自动重放，需显式给值或走 session_export/credential")
    cookie: str = Field(default="", description="session_import：Cookie 头原文（如 'sid=abc; theme=dark'），配合 url")
    cookies: dict[str, str] = Field(default_factory=dict, description="session_import：{name: value} Cookie 映射，配合 url")
    session_id: int = Field(default=0, description="replay/session_import：worker 会话 id；session_export 可传已有 id 更新")
    credential_id: int = Field(default=0, description="replay/session_import：worker 凭据 id（同源 Cookie/Token 自动注入）")
    timeout_s: int = Field(default=30, ge=1, le=120, description="replay 超时（秒）")
    follow_redirects: bool = Field(default=False, description="replay 是否跟随重定向（默认否，保留对照基线）")
    phase: str = Field(default="browser", description="takeover：captcha | sms | 2fa | browser")
    reason: str = Field(default="", description="takeover：简短原因；不要写验证码/密码/Cookie")
    label: str = Field(default="", description="session_export：会话/凭据标签")
    path: str = Field(default="", description="report：可选；把报告写到任务工作区内的相对文件名（如 browser-report.md）")
class WsProbeArgs(BaseModel):
    url: str = Field(description="ws:// / wss:// / http(s):// 形式的 WebSocket 地址")
    message: str = Field(default="", description="握手成功后要发的一帧文本（空=只握手）")
    origin: str = Field(default="", description="自定义 Origin 头；空=按目标主机推断")
    extra_headers: dict[str, str] = Field(default_factory=dict)
    timeout_s: int = Field(default=10, ge=1, le=60)
class GraphqlArgs(BaseModel):
    url: str = Field(description="GraphQL endpoint（常见 /graphql、/api/graphql、/v1/graphql）")
    headers: dict[str, str] = Field(default_factory=dict)
    credential_id: int = Field(default=0)
    query: str = Field(default="", description="自定义查询；空=完整 introspection")
    timeout_s: int = Field(default=20, ge=1, le=60)
class ExploitSearchArgs(BaseModel):
    query: str = Field(description="要查的关键词：CVE 编号、产品名、框架名 + 版本")
    limit: int = Field(default=5, description="最多返回几条公开 PoC")


class WebFetchArgs(BaseModel):
    url: str = Field(default="", description="要取正文的 http(s) URL")
    max_chars: int = Field(default=6000, description="最多返回多少字符（500–20000）")


class RevTemplateArgs(BaseModel):
    kind: str = Field(default="elf",
                      description="模板类型：elf / pe / xor / crc / rc4 / struct / strings / "
                                  "pattern / stack")
    detail: str = Field(default="", description="补充说明：目标架构、已知疑似算法、偏移等")
class DiscardFindingArgs(BaseModel):
    finding_id: int = Field(default=0, description="要丢弃的漏洞记录 id")
    reason: str = Field(default="", description="为什么证明不了")
class OastNewArgs(BaseModel):
    label: str = Field(default="", description="备注：这条回连是用在哪里的")
class OastCheckArgs(BaseModel):
    token: str = Field(description="oast_new 返回的 token")
class ProbeFormatArgs(BaseModel):
    url: str = Field(description="要探测的接口地址（不带参数也行）")
    method: str = Field(default="POST", description="POST/PUT/PATCH")
    field: str = Field(default="", description="若已知字段名就填，会用它构造各形态的 body")


class ProbeApiArgs(BaseModel):
    """通用请求体探测：JSON/form 的字段缺失、空值、类型与 mass assignment。"""

    url: str = Field(description="接口地址")
    method: str = Field(default="POST", description="POST/PUT/PATCH；GET 只取 schema")
    body: str = Field(default="", description="请求体模板；JSON 对象字符串或 a=1&b=2")
    content_type: str = Field(default="application/json",
                              description="application/json 或 application/x-www-form-urlencoded")
    keys: list[str] = Field(default_factory=list,
                            description="只测这些字段（可写 $.user.id 或字段名）；留空=全部")
    credential_id: int = Field(default=0, description="要带的凭据 id；0=匿名")
    mode: str = Field(default="safe", description="schema=只取结构；safe=缺失/空/类型；mass=加敏感字段")
    limit: int = Field(default=8, ge=1, le=20, description="最多变异多少个")
    timeout_s: int = Field(default=20, ge=1, le=60)


class CredentialRuleArgs(BaseModel):
    """样例驱动的默认口令/校验位规则逆推。"""

    samples: list[dict[str, Any]] = Field(
        default_factory=list,
        description="每项包含输入字段与 output（如 {'emp_id':'...','join_date':'...','output':'zj'}）")
    targets: list[dict[str, Any]] = Field(
        default_factory=list, description="目标账号的输入字段，用于生成候选口令/校验位")
    output_key: str = Field(default="output", description="要逆推的输出字段名")
    max_candidates: int = Field(default=8, ge=1, le=20)


class ProbeMatrixArgs(BaseModel):
    """一次跑完"对照矩阵"（docs/216 P0-B）：越权/IDOR/布尔注入都靠它。"""

    url: str = Field(description="基线地址（可以带已有参数）")
    param: str = Field(default="", description="要换值的参数名，例如 id / uid / orderNo")
    values: list[str] = Field(default_factory=list,
                              description="要试的取值（相邻 id、其它人的 id、越界值），最多 8 个")
    identities: list[int] = Field(default_factory=list,
                                  description="要试的身份：0=匿名；其它填 credential_id（最多 4 个）")
    methods: list[str] = Field(default_factory=list,
                               description="要试的方法（留空=原方法），最多 3 个")
    body_tpl: str = Field(default="", description="body 模板；用 {{value}} 代表当前取值")
    timeout_s: int = Field(default=20, ge=1, le=60)
    total_timeout_s: int = Field(default=30, ge=1, le=120,
                                 description="整组矩阵的墙钟总上限（秒），到点立即止损并返回已有结果")


class AuthzRunArgs(BaseModel):
    """执行一张越权/业务逻辑实验卡并回写 verdict。"""

    experiment_id: str = Field(default="", description="authz 实验卡 id，例如 authz-1；留空则只做临时矩阵")
    url: str = Field(default="", description="留空时从实验卡端点读取；否则直接指定")
    param: str = Field(default="", description="要换值的参数名（可空）")
    values: list[str] = Field(default_factory=list, description="要试的取值；可空")
    identities: list[int] = Field(default_factory=list,
                                  description="身份 credential_id 列表；0=匿名；留空=匿名+已存凭据")
    method: str = Field(default="", description="请求方法；留空=GET")
    body_tpl: str = Field(default="", description="body 模板，{{value}} 代表当前取值")
    timeout_s: int = Field(default=20, ge=1, le=60)
    total_timeout_s: int = Field(default=30, ge=1, le=120)


class ReconFusionArgs(BaseModel):
    """源码/JS/source map/OpenAPI 联合建模并写入世界模型。"""

    path: str = Field(default="", description="任务工作区内的源码/JS/source map/OpenAPI 文件路径")
    text: str = Field(default="", description="直接传入文本（OpenAPI JSON / JS / HTML）")
    base_url: str = Field(default="", description="目标 base URL；留空取任务 scope")
    source: str = Field(default="", description="来源说明，如 frontend bundle / openapi")


class CampaignV2BatchArgs(BaseModel):
    """执行当前 Campaign V2 批量任务（由 intent payload 决定 batch）。"""

    pass


class DiscoverArgs(BaseModel):
    url: str = Field(description="要分析的页面 URL（首页/登录页/任意响应页）")
    follow_js: bool = Field(default=True, description="是否跟进同源 JS 文件再挖一轮")
    max_js: int = Field(default=4, ge=0, le=8, description="最多跟进几个 JS 文件")
    limit: int = Field(default=30, ge=1, le=60, description="最多返回多少个路径")
class GoalMetArgs(BaseModel):
    evidence: str
    proof_id: str = Field(
        default="",
        description="可选：用已存 Proof Object 证书（list_proofs 的 id）作为全部目标的证据")
class TrafficSearchArgs(BaseModel):
    query: str = ""
    host: str = ""
    limit: int = Field(default=10, ge=1, le=50)
class TrafficGetArgs(BaseModel):
    exchange_id: int
class ExpandDigestArgs(BaseModel):
    digest_id: int
class WorkerOutputArgs(BaseModel):
    intent_id: int
class KillWorkArgs(BaseModel):
    intent_id: int
class SteerWorkArgs(BaseModel):
    intent_id: int
    message: str


class RunOracleArgs(BaseModel):
    """Oracle Lab：盲 oracle 的正/负重复对照 + oracle_auto 自动计划/分块提取。

    ``action="control"``（默认）保持旧用法：正/负各重复 ≥3 次，stable 后放行同目标
    批量提取。``action="auto"`` 一次完成 计划 → 自动正/负对照（按 modes 顺序回退）→
    把 stable verdict 写入既有 oracle_gate → 自动提取第一个 chunk；之后反复
    ``action="extract"`` 推进分块提取并查看 ``state``。
    """

    action: str = Field(
        default="control",
        description="control（默认：旧版正/负对照）| auto（计划+对照+自动提取）| plan（只建计划/提取状态）| "
                    "run（跑对照；stable 后自动写入 oracle_gate）| extract（自动执行下一批 chunk）| "
                    "chunk（只返回下一批候选探针，不执行）| apply（提交上批 chunk 的 hits）| "
                    "status（查看计划/分块进度）| reset（清除 oracle_auto 状态）。"
                    "同 target+predicate+plan hash 重复调用返回 duplicate_result（不重跑）；"
                    "调用前先 action=status 查看已有计划/对照状态。")
    predicate: str = Field(
        default="",
        description="一句话判据：这个 oracle 证明什么（如：响应含 PING_OK 表示命令执行条件成立）。"
                    "action=control/plan/auto 必填；缺 predicate/positive/negative 时工具预检直接返回 "
                    "ERROR 并说明如何补全，不会创建计划、登记对照或发探测请求")
    positive: str = Field(
        default="",
        description="正对照 payload；或 template 留空时，完整的正对照 URL/请求体/命令（auto/plan 必填）")
    negative: str = Field(
        default="",
        description="负对照 payload；或 template 留空时，完整的负对照 URL/请求体/命令（auto/plan 必填）")
    oracle_type: str = Field(
        default="http", description="http（走 http_request，受范围/egress 校验）或 bash（走 bash，受守卫/沙箱/审批约束）")
    match: str = Field(
        default="",
        description="正对照响应/输出必须包含、负对照必须不包含的固定子串（如 PING_OK）。"
                    "留空则要求正/负原始输出各重复一致且互不相同；建议显式给固定标记")
    template: str = Field(
        default="",
        description="含 {payload} 占位符的模板：http 时可为 URL 或请求体；bash 时为命令。"
                    "推荐用模板；留空则 positive/negative 必须是完整 URL/命令。")
    url: str = Field(default="", description="http 目标 URL；template 是请求体或 payload 是请求体时必填")
    method: str = Field(default="GET", description="http 方法；template 是请求体且未显式指定时自动用 POST")
    headers: dict[str, str] = Field(default_factory=dict, description="http 附加头（Cookie/Authorization 等）")
    body: str = Field(default="", description="可选：http 请求体模板（可含 {payload}）")
    credential_id: int = Field(default=0, description="可选：复用已登记凭据的 Cookie/Authorization")
    timeout_s: int = Field(default=30, ge=1, le=300, description="单次探针超时秒数")
    repeats: int = Field(default=3, ge=1, le=5,
                         description="正/负各重复次数；≥3 且全部重复一致才可能判 stable")
    prefix: str = Field(
        default="", description="可选：已知固定前缀（如 flag{）；用于自动生成 fixed-prefix/base64/hex 的逐候选 match 表")
    target: str = Field(default="/flag", description="可选：提取目标路径，用于生成提取 spec")
    characters: str = Field(
        default="", description="可选：候选字符集；留空使用 a-zA-Z0-9{}_-")
    modes: Any = Field(
        default="",
        description="action=auto/plan：自动对照模式的尝试顺序（逗号分隔或列表），如 "
                    "\"file,status,length,time\"。支持 file（响应/输出含固定 match）、status（HTTP 状态或 "
                    "bash 退出码差异）、length（响应/输出长度差异）、time（耗时阈值）。留空：有 match 时 "
                    "file→status→length→time；否则 status→length→time。")
    mode_params: Any = Field(
        default=None,
        description="action=auto/plan：按模式覆盖参数（JSON 对象），如 "
                    "{\"time\": {\"threshold_s\": 1.5, \"min_gap_s\": 0.3}, "
                    "\"status\": {\"hit_statuses\": [200]}, \"length\": {\"direction\": \"different\"}}；"
                    "也可给某模式单独的 positive/negative/effect 模板")
    condition_pair: Any = Field(
        default=None,
        description="action=auto/plan：生成 effect 模板时替换 {condition} 的一对条件，如 [\"1=1\", \"1=2\"]")
    max_repeats: int = Field(default=5, ge=3, le=10,
                             description="action=auto/plan：允许的最大重复次数（默认 5；repeats 默认 3）")
    extraction_strategy: str = Field(
        default="",
        description="action=auto/plan：分块提取策略：fixed-prefix（默认）| base64（自动选 fixed/stream）| "
                    "base64-fixed | base64-stream | hex-fixed | cut-char")
    charset: str = Field(
        default="",
        description="action=auto/plan：提取候选字符集；留空用 a-zA-Z0-9{}_-（base64-stream 固定 base64 字母表）")
    target_file: str = Field(
        default="", description="action=auto/plan：bash 默认探针读取的目标文件（如 /flag；默认取 target）")
    probe_template: str = Field(
        default="",
        description="action=auto/plan：自定义每个候选的探针模板，可用 {match}/{candidate}/{position}/"
                    "{prefix}/{target}。http 自动提取必填（渲染后是 URL 或请求体）；bash 留空用内置 grep/cut 探针")
    max_length: int = Field(
        default=0, description="action=auto/plan：提取最大长度（0=默认 80）；action=extract 时传更大值可续跑 max_length")
    expected_length: int = Field(
        default=0, description="action=auto/plan：已知/预期明文总长度（达到即 complete；0=未知）")
    stop_suffix: str = Field(
        default="", description="action=auto/plan：明文结束标记（如 }；prefix 以其结尾即 complete）")
    chunk_size: int = Field(
        default=0, description="action=auto/plan：每批候选探针数（0=默认 16，最大 64）")
    max_total_candidates: int = Field(
        default=0, description="action=auto/plan：候选探针总预算（0=默认 2000）；action=extract 时传更大值可续跑")
    max_chunks: int = Field(
        default=0, description="action=extract/auto：本次最多自动跑几个 chunk（0=1，最大 8）")
    hits: Any = Field(
        default=None,
        description="action=apply：命中的候选；字符串按候选字符（逗号分隔，如 \"a,b\"），列表里的整数按 0-based "
                    "chunk 下标（如 [0,3]）；无命中传 \"\" 或 []")
    chunk_index: int = Field(
        default=0, description="action=apply：可选；必须与上次 action=chunk 返回的 chunk_index 一致")
    target_epoch: str = Field(
        default="", description="action=auto/plan：可选的目标世代标记（如任务 run id / 目标指纹）；变化会使旧计划/分块失效")
    record: bool = Field(
        default=True, description="action=run/auto：stable 时是否写入 oracle_gate（默认 True，只有 stable 才会写入）")
    hypothesis_id: str = Field(
        default="", description="可选：当前主线假设 id；oracle 连续不稳定时据此通过 hypothesis_engine 阻塞该假设。"
                                "留空则自动取主线绑定/最高优先级假设")
    fallback_type: str = Field(
        default="", description="可选：本次实际改用过的 fallback oracle 类型（callback|file|boolean|timing）；"
                                "用于避免重复建议同一类型")
    retry: bool = Field(
        default=False, description="action=run/auto/control：同一计划最多一次显式 retry=True（唯一 fallback/复验）重跑；"
                                   "用尽后默认返回 duplicate_result/终止重试，必须换 hypothesis 或换 oracle 类型；"
                                   "oracle_gate 不会因此放行")


# --------------------------------------------------------------------------- #
# 通用能力适配器（core/tools_adapters.py）
# 这四个工具只是把 core/capability_adapters.py 的既有适配器接到 worker 的真实 I/O；
# 参数模型集中放这里，tools_adapters 只做绑定/传输/证据组装。
# --------------------------------------------------------------------------- #
class GraphWalkArgs(BaseModel):
    starts: list[str] = Field(
        default_factory=list,
        description="起始 ref 列表（已观察到的 id/url；不要猜）。ref 经 url_template 变成 URL，"
                    "或直接给完整 http(s) URL")
    url_template: str = Field(
        default="",
        description="ref→URL 模板，含 {ref}（如 http://host/api/items/{ref}）；"
                    "留空则每个 ref 必须是完整 http(s) URL。没有 {ref} 时当基址拼接")
    next_key: str = Field(
        default="",
        description="可选：只从这个 JSON 顶层字段（如 relations/items/links）读邻居，结果最可控；"
                    "留空自动从关系容器/带 ref 的对象里抽边")
    headers: dict[str, str] = Field(default_factory=dict, description="附加请求头")
    max_depth: int = Field(default=2, ge=0, le=8, description="BFS 最大深度（0=只取 starts）")
    max_nodes: int = Field(default=12, ge=1, le=512, description="最多取多少个节点（含 starts）")
    max_edges: int = Field(default=48, ge=1, le=4096, description="最多记录多少条边")
    max_errors: int = Field(default=4, ge=1, le=32, description="累计 fetch/解析错误上限")
    max_seconds: float = Field(default=20.0, ge=1.0, le=300.0, description="整次遍历时间上限（秒）")
    timeout_s: int = Field(default=15, ge=1, le=120, description="单次 GET 超时秒数")
    follow_redirects: bool = Field(default=True, description="是否跟随 3xx（默认跟随）")
    evidence_max_chars: int = Field(default=400, ge=64, le=4000,
                                    description="每个节点/边证据的快照字符上限")


class TemplateProbeArgs(BaseModel):
    contexts: list[dict[str, Any]] = Field(
        default_factory=list,
        description="注入上下文数组；每项至少 {template:'...{payload}...', url|param|body 之一}。"
                    "可选 id/encoding(raw/url/html/json)/method/headers/body/param。"
                    "例：[{id:'q',template:'{payload}',encoding:'url',url:'http://h/s?q={payload}'}]")
    url: str = Field(
        default="",
        description="简写/默认 URL：contexts 为空时只建一个上下文；可含 {payload} 或配合 param。"
                    "也可作为 contexts 中相对 url 的基址")
    param: str = Field(
        default="",
        description="简写/默认查询参数名：url 不含 {payload} 时把 probe.payload 追加为 ?param=...")
    template: str = Field(default="{payload}",
                          description="简写上下文的 payload 模板（必须含 {payload}；可加前后缀）")
    encoding: str = Field(
        default="",
        description="简写/默认编码：raw/url/html/json；留空默认 raw（同适配器；httpx 会编码 URL，"
                    "reflected 按原文比对）。URL 注入值含 &/#/空格 或 WAF 要求整段编码时显式设 url")
    method: str = Field(default="GET", description="简写/默认 HTTP 方法")
    headers: dict[str, str] = Field(default_factory=dict, description="简写/默认请求头")
    body: str = Field(default="", description="简写/默认请求体模板（可含 {payload}；不含则原样发送）")
    syntaxes: list[str] = Field(
        default_factory=list,
        description="限定语法族：curly/dollar-brace/erb/hash-brace/star-brace（可写模板名）；留空=全部")
    arithmetic: list[int] = Field(
        default_factory=lambda: [137, 211],
        description="算术指纹[a,b]，期望响应出现 a*b；默认 137,211→28907（模板里不能已含该积）")
    max_probes: int = Field(default=16, ge=1, le=256, description="最多生成/发送多少探针")
    stop_on_first: bool = Field(default=True, description="确认 evaluated 后立即停止后续探针")
    concurrency: int = Field(default=1, ge=1, le=8, description="并发发送数（>1 时命中后未发探针可能跳过）")
    timeout_s: int = Field(default=15, ge=1, le=120, description="单次请求超时秒数")
    follow_redirects: bool = Field(default=False, description="是否跟随 3xx（默认否，避免吞掉回显页）")
    evidence_max_chars: int = Field(default=400, ge=120, le=4000,
                                    description="每个探针响应证据快照上限")


class RaceExperimentArgs(BaseModel):
    url: str = Field(description="要并发/重放的状态变更目标 URL（必须授权；默认 scope 只覆盖它）")
    method: str = Field(default="POST", description="状态变更方法：POST/PUT/PATCH/DELETE")
    headers: dict[str, str] = Field(default_factory=dict, description="共同请求头/Cookie/Authorization")
    body: str = Field(default="", description="共同请求体（每次默认原样发送；可用 per_attempt 改）")
    requests: int = Field(default=4, ge=2, le=16, description="总请求次数（2..16，受 Gate 预算约束）")
    concurrency: int = Field(default=3, ge=2, le=8, description="同时在途请求数（2..8）")
    per_attempt: list[dict[str, Any]] = Field(
        default_factory=list,
        description="可选逐次覆盖：第 i 项可含 url/method/body/headers；用于换幂等键/参数值/身份。"
                    "未覆盖的尝试沿用公共字段")
    scope: list[str] = Field(
        default_factory=list,
        description="可选：显式放行范围（Gate 用的 URL/host/路径前缀）；留空=[url]（只允许这一个入口）")
    expected_successes: int = Field(
        default=-1, ge=-1, le=32,
        description="业务不变量：允许的 2xx 成功次数上限。>=0 时 successes > 它 → violated=true；"
                    "-1=只记录观察，不下违约结论")
    confirm_high_impact: bool = Field(
        default=False,
        description="并发写请求属于高风险：必须显式 true 才放行；false 时 Gate 返回 confirmation_required 且不发请求")
    rate_per_second: float = Field(default=2.0, ge=0.1, le=10.0, description="Gate 令牌桶速率（请求/秒）")
    timeout_s: int = Field(default=10, ge=1, le=30, description="单请求超时秒数")
    max_wait_s: float = Field(default=5.0, ge=0.0, le=60.0, description="等待限流令牌的最长秒数")
    stop_on_status: list[int] = Field(
        default_factory=lambda: [401, 403, 429],
        description="出现这些状态码后停止继续调度未发尝试（默认 401/403/429）")
    follow_redirects: bool = Field(default=False, description="是否跟随 3xx（默认否）")
    evidence_max_chars: int = Field(default=600, ge=120, le=4000,
                                    description="每次尝试 request/response 证据快照上限")


class BlindExtractArgs(BaseModel):
    target: str = Field(
        default="", description="oracle 目标标识（URL 或稳定 target 名），用于 epoch 绑定；"
                               "也作为 body 型探针的默认基址。留空用 url 或任务 id；传 state 续跑时可留空")
    url: str = Field(
        default="", description="可选：HTTP 探针基址（probe_template 渲染成请求体时打这个 URL）；"
                               "留空用 target（若为完整 URL）")
    method: str = Field(default="GET", description="基方法；body 型探针在 GET 下自动改 POST")
    headers: dict[str, str] = Field(default_factory=dict, description="HTTP 附加头")
    probe_template: str = Field(
        default="",
        description="候选探针文本模板，可用 {match}/{candidate}/{position}/{prefix}/{target}；"
                    "渲染结果是完整 URL 就 GET 它，否则作为 body 发到 url/target。"
                    "HTTP 提取必填（如 http://h/s?q={match}）")
    mode: str = Field(
        default="", description="命中判据模式：time|status|length（来自已验证的 run_oracle 对照）；"
                               "rule 里带 mode 时可留空")
    rule: Any = Field(
        default=None,
        description="已稳定验证的判定规则（run_oracle 的 verdict/effective_rule，对象或 JSON 字符串），"
                    "如 {effective_rule:{direction:'higher',threshold:120}}（length 模式）")
    state: Any = Field(
        default=None,
        description="可选：上次 blind_extract 输出里的 state（或 oracle_auto plan/提取状态，对象或 JSON 字符串）用于续跑")
    session_id: str = Field(
        default="", description="epoch 会话 id；留空用当前任务/会话 id（同任务多次调用可续跑同一状态）")
    strategy: str = Field(
        default="fixed-prefix",
        description="提取策略：fixed-prefix|hex-fixed|base64|base64-fixed|base64-stream|cut-char")
    prefix: str = Field(default="", description="已知明文前缀（如 flag{）；fixed-prefix 用它拼 match")
    charset: str = Field(
        default="", description="候选字符集；留空用 oracle_auto 默认（a-zA-Z0-9{}_- 等）")
    target_file: str = Field(default="/flag", description="bash 默认探针的目标文件（HTTP 下仅作 {target} 占位）")
    max_length: int = Field(default=80, ge=1, le=512, description="提取最大长度（硬上限 512）")
    expected_length: int = Field(default=0, ge=0, le=512, description="预期明文总长度（达到即 complete；0=未知）")
    stop_suffix: str = Field(default="", description="明文结束标记（如 }；到达即 complete）")
    chunk_size: int = Field(default=16, ge=1, le=64, description="每批候选探针数（1..64）")
    max_total_candidates: int = Field(default=2000, ge=1, le=20000, description="候选探针总预算（硬上限 20000）")
    max_chunks: int = Field(default=4, ge=1, le=512, description="本次最多推进几个 chunk")
    max_candidates: int = Field(default=0, ge=0, le=20000, description="本次候选探针上限（0=不限，仍受总预算约束）")
    concurrency: int = Field(default=1, ge=1, le=8, description="批内并发探针数（1..8）")
    timeout_s: int = Field(default=15, ge=1, le=120, description="单次 HTTP 探针超时秒数")
    follow_redirects: bool = Field(default=False, description="是否跟随 3xx（默认否）")
    evidence_max_chars: int = Field(default=400, ge=120, le=4000,
                                    description="每候选 observation 快照上限")


class AssetSearchArgs(BaseModel):
    """按任务 scope 调用 FOFA/Hunter/Quake 做资产测绘并自动导入有效资产。"""

    providers: list[str] = Field(
        default_factory=list,
        description="可选：fofa / hunter / quake 子集；留空=用设置里已启用的 provider",
    )
    raw_query: str = Field(
        default="",
        description="可选：自定义原始查询；留空按 scope 根域自动生成（如 domain=\"xx.com\"）",
    )
    query_template: str = Field(
        default="",
        description="可选查询模板，{domain} 代表根域；留空用各 provider 默认模板",
    )
    max_results: int = Field(
        default=0, ge=0, le=500,
        description="最多处理多少条/单 provider；0=使用设置默认值",
    )
