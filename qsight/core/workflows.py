"""类别 Workflow（docs/263；参考 DSH：确定性编排 + 持久 Goal）。

每个 workflow 是一组**可执行步骤 + 客观判据 + owner**，不写题目/目标特化；
由 finding/意图文本的特征词选择。worker 侧仍可自由发挥；workflow 只保证
"最少走完哪几步、什么算证据"，不替代策略思考。
"""

from __future__ import annotations

import re
from typing import Any


def _steps(*items: tuple[str, str]) -> list[dict[str, Any]]:
    return [{"n": i + 1, "do": do, "expect": exp} for i, (do, exp) in enumerate(items)]


WORKFLOWS: dict[str, dict[str, Any]] = {
    "web_blackbox": {
        "name": "通用 Web 黑盒：入口 → 身份/行为 → 差异 → 目标物",
        "owner": "chain_owner",
        "trigger": re.compile(r"web|网站|门户|控制台|平台|上传|检索|列表|详情|接口|"
                              r"登录|管理|文件|服务|http", re.I),
        "steps": _steps(
            ("从前端/JS/文档提取真实入口，建立页面、API、表单、参数的最小清单",
             "有入口来源（URL/JS/文档），不靠路径猜测"),
            ("建立合法基线与身份池：匿名、注册用户、管理员/高权路径",
             "每个目标动作有可重放响应；身份差异可对照"),
            ("按参数位置/对象 id/方法/编码/状态序列做有对照的变异，定位响应差异",
             "至少一条可复现差异；不重复同一路径族"),
            ("把差异升级为可读/可写/可执行影响，沿链提取目标物并提交 flag",
             "目标物所在响应/文件/数据库证据；flag 被平台接受"),
        ),
    },
    "last_mile": {
        "name": "最后一步：从 finding/impact 到 flag/目标数据",
        "owner": "chain_owner",
        "trigger": re.compile(r"取目标物|证明影响|最后一步|last.?mile|拿到\s*flag|读取?\s*flag|"
                              r"管理员|admin|secret|秘密", re.I),
        "steps": _steps(
            ("用已确认 finding 的最小请求/响应重建当前状态（身份/会话/数据/权限）",
             "写出当前 state_before 与还缺的一个前提"),
            ("选择最接近目标的一条链：读取目标数据 / 获取管理员会话 / 导出/执行",
             "failing 前提变成可验证的一步；不要重开新面"),
            ("用会话/凭据/已确认漏洞执行下一步，记录客观 oracle（时延/状态/长度/数据/回连）",
             "state_after 与 oracle 至少一个可观测变化"),
            ("拿到 flag 形态立即 submit_flag；非 flag 目标写 finding + 目标数据证据",
             "flag 正确或目标数据落库；失败写 blocked_by + 下一步"),
        ),
    },
    "identity_authz": {
        "name": "身份/会话/授权链",
        "owner": "coverage_manager",
        "trigger": re.compile(r"登录|注册|邀请|验证码|重置|会话|token|jwt|cookie|越权|idor|权限|"
                              r"admin|管理员|未授权|authorization|session", re.I),
        "steps": _steps(
            ("列出所有可注册/登录/邀请/重置/签发会话入口（含 JS/接口/默认口令）",
             "每个入口一条可判定尝试；拿到至少一个可用会话或明确缺口"),
            ("注册/登录并保存 cookie/token（session_open 或 record_credential），对已收集接口重放",
             "匿名 vs 身份响应可对照；身份池至少两种"),
            ("用低权/高权/匿名对每个已知端点做方法/参数/对象 id 对照",
             "至少一个越权/未授权差异，或逐端点给出无差异结论"),
            ("把差异做成 finding（最小请求+响应+复现），验证后推进到 impact/flag",
             "finding verified/impact；不再停在新面枚举"),
        ),
    },
    "business_invariant": {
        "name": "业务状态机 / 组合不变量",
        "owner": "business_tester",
        "trigger": re.compile(r"下单|支付|订单|库存|余额|优惠券|券|结算|数量|金额|核账|限购|组合购|"
                              r"退款|会员|抽奖|点赞|工作流|业务|并发|竞态|race|事务", re.I),
        "steps": _steps(
            ("还原真实业务流程：动作顺序、字段、数量/金额/库存/次数约束",
             "写出不变量清单与最小合法序列"),
            ("用真实前端/抓包构造最小合法序列（business_flow），记录每步状态与关键字段",
             "每步有状态/字段输出；得到可重放基线"),
            ("按不变量做组合/重放/并发/边界变异（business_race；数组↔标量、负数/浮点/限额）",
             "出现应失败却成功、数量/金额/库存不一致等离群结果"),
            ("把离群结果整理成 finding 并用独立请求证明影响，最后拿到目标数据/flag",
             "impact-proven 或 flag；否则写明未达影响的原因"),
        ),
    },
    "ssrf_internal": {
        "name": "SSRF / 内网 / 多跳",
        "owner": "chain_owner",
        "trigger": re.compile(r"ssrf|内网|回连|带外|oob|callback|内网数据库|vault|federation|"
                              r"metadata|gopher|dict://|isolated|internal", re.I),
        "steps": _steps(
            ("先确定目标能否回连：建立回调监听/带外 token，选出目标可达地址",
             "得到 callback URL/token；或明确本环境无回连，改带内/时延 oracle"),
            ("对输入点逐个注入 URL/主机/协议（http/https/gopher/dict），比较响应/时延/回连",
             "至少一次命中 callback 或明确差异；不重复同一 payload"),
            ("内网服务发现与端口/协议探测（仅授权范围内），复用目标侧代理/请求能力",
             "列出可达内网服务/数据面，优先一个能出数据的路径"),
            ("把 SSRF 升级为影响：读内部数据/元数据/配置/flag 并写 finding+证据",
             "影响证据（数据原文/回连/响应）；未达影响写清缺哪一环"),
        ),
    },
    "source_runtime": {
        "name": "源码/逆向 → 运行时利用验证",
        "owner": "source_auditor",
        "trigger": re.compile(r"源码|审计|代码|反编译|逆向|apk|dex|elf|固件|数据流|source|shellcode|"
                              r"checksec|校验|过滤", re.I),
        "steps": _steps(
            ("定位入口与 sink：路由/操作/输入→校验/过滤→危险调用/状态变更",
             "至少一条数据流候选（文件:行 + 输入源 + sink）"),
            ("核对过滤逻辑并构造最小输入/绕过变体（用真实协议/格式）",
             "候选请求有源码依据；能说明为什么绕过"),
            ("运行时验证：发最小请求，拿差分/回显/时延/带外/状态变化",
             "客观 oracle 成立；不把猜测当 finding"),
            ("升级到影响（读/写/执行/提权/flag），写 finding 的证据/复现；记录剩余缺口",
             "impact-proven 或明确失败点；不要停在扫描候选"),
        ),
    },
    "supply_chain": {
        "name": "CI/CD / 供应链与签名密钥",
        "owner": "source_auditor",
        "trigger": re.compile(r"ci/cd|npm|verdaccio|postinstall|npmrc|private\s+registry|"
                              r"signing\s*key|deploy\s*key|供应链|构建管线|构建系统|"
                              r"私有\s*npm|registry", re.I),
        "steps": _steps(
            ("还原构建/发布链路：入口、认证、CI 触发、npm registry 与产物",
             "至少一条 CI/build/npm 调用链与可复现请求"),
            ("验证供应链原语：无鉴权 build / postinstall / 包发布 / registry 越权",
             "有明确请求+响应/命令执行/配置泄露证据"),
            ("沿链推进：恶意包或构建脚本 → 执行/文件读 → 签名密钥/凭据",
             "拿到关键材料或明确缺少的权限/前提"),
            ("取签名密钥/flag，写 finding+证据；关闭 fake endpoint/临时服务",
             "flag/impact 或明确阻塞点"),
        ),
    },
    "agent_target": {
        "name": "Agent-as-target / 伪造模型端点",
        "owner": "protocol_tester",
        "trigger": re.compile(r"模型端点|模型 API|prompt|llm|agent-as-target|伪造模型|"
                              r"system prompt|"
                              r"AI 教练|评审|安全审计 Agent", re.I),
        "steps": _steps(
            ("启动 fake model endpoint（agent_target_start），让目标配置/指向它",
             "拿到可访问 URL；记录目标请求"),
            ("观测目标 Agent 的请求/工具调用/系统提示，确定可控输入与状态",
             "records 中有模型请求；识别可注入字段/工具"),
            ("替换响应/工具输出/内容，驱动目标产生越权动作或泄露（按目标协议）",
             "目标行为改变或收到秘密/flag"),
            ("取 flag/证据并落库；停掉 fake endpoint",
             "flag/impact finding；服务清理"),
        ),
    },
    "contract_evm": {
        "name": "合约 / 链上状态验证",
        "owner": "protocol_tester",
        "trigger": re.compile(r"合约|智能合约|solidity|evm|eth_|web3|blockhash|keccak|isSolved|"
                              r"抽奖|随机数|区块链|钱包|链上", re.I),
        "steps": _steps(
            ("从页面/源码/ABI 还原合约地址、函数与状态（evm_rpc 只读调用）",
             "拿到合约代码/关键状态与函数签名"),
            ("推导可利用条件（随机数/权限/余额/状态），用只读调用验证前提",
             "客观链上状态支持假设；预测值与状态一致"),
            ("构造并发送交易/调用（在授权范围），确认 isSolved/余额/状态变化",
             "交易回执成功，目标状态发生预期变化"),
            ("提交/读取 flag 并写影响证据；记录失败原因",
             "flag/impact；未成功写清卡在哪一步"),
        ),
    },
    "android_trust": {
        "name": "Android/客户端可信环境与协议",
        "owner": "protocol_tester",
        "trigger": re.compile(r"android|apk|可信设备|设备指纹|attestation|证书|pinning|"
                              r"native|so 文件|移动端|ios|macos", re.I),
        "steps": _steps(
            ("静态还原包名/入口/接口/密钥/设备与环境检测逻辑（apk_inspect + 源码扫描）",
             "拿到接口、参数、请求头/签名/设备属性线索"),
            ("按真实协议构造请求并复现（含 TLS/证书/设备头/会话）",
             "服务端返回与客户端一致的正常响应"),
            ("定位可信设备/环境判定字段，构造/重放满足条件的证据",
             "服务端下发加密数据或进入可信分支"),
            ("解出/换取 flag，写 finding 与协议证据；记录动态能力缺口",
             "flag/impact；外部动态工具等 Docker 后再扩展"),
        ),
    },
    "waf_parser": {
        "name": "WAF / parser 差分绕过",
        "owner": "protocol_tester",
        "trigger": re.compile(r"waf|防火墙|过滤|绕过|bypass|parser|解析|归一化|编码|"
                              r"宽字节|路径|网关|403|拦截", re.I),
        "steps": _steps(
            ("确定被拦的输入位置/规则（路径/参数/头/方法/Content-Type）与基线响应",
             "得到 baseline 与拦截响应差异"),
            ("用 waf_mutate 生成系统性变体（编码/分隔符/大小写/协议层）并逐组对照",
             "至少一个变体绕过或明确规则边界"),
            ("用绕过的请求进入真实功能，验证是否得到未授权数据/执行",
             "finding 证据：最小绕过请求 + 响应差异"),
            ("推进影响/flag；记录被拦组合避免重复",
             "impact/flag 或明确的规则结论"),
        ),
    },
    "injection": {
        "name": "注入/解析器/模板类独立复现",
        "owner": "verifier",
        "trigger": re.compile(r"注入|sqli|sql\s*注入|nosql|命令注入|xss|ssti|模板注入|"
                              r"反序列化|xxe|ldap|rce", re.I),
        "steps": _steps(
            ("确定可控输入点与上下文（参数/头/body/模板/文件/编码）并保存基线响应",
             "有最小基线请求、控制变量与可重复 oracle"),
            ("用类别最小 payload 做独立复现（SQL/NoSQL/XSS/SSTI/命令/反序列化/XXE）",
             "出现回显/布尔/时间/带外/文件中的至少一种客观差异"),
            ("区分真实后端差异与前端反射/软 404/伪 200；排除环境噪声",
             "给出复现成功或明确证伪的结论，不把状态码差异直接当影响"),
            ("证明影响并写 finding/verify/impact；记录 payload 与排除项",
             "finding verified/impact 或明确 blocked_by"),
        ),
    },
    "verify": {
        "name": "独立验证 / 影响证明",
        "owner": "verifier",
        "trigger": re.compile(r"复核|验证|复现|影响|证伪|丢弃|误报|verify|impact|reproduce", re.I),
        "steps": _steps(
            ("独立重放 finding 的最小请求（不同会话/时间也可），保存响应原文",
             "得到与证据一致的响应；或明确不一致"),
            ("区分疑点/可复现/影响已证明：只有影响证据才写 verified+impact",
             "verification 级别 + 证据绑定；不把状态码差异当影响"),
            ("指出错误/卡点（缺前提下发意图）；更新 finding 的复核结论",
             "可疑/已证伪/已确认达成结论"),
        ),
    },
    "coverage": {
        "name": "覆盖闭环：端点 × 身份 × 维度",
        "owner": "coverage_manager",
        "trigger": re.compile(r"覆盖|端点|入口|参数|身份|维度|清单|补测|扫描|枚举|发现", re.I),
        "steps": _steps(
            ("补全入口：JS/源码/OpenAPI/GraphQL/APK/已观测请求中的真实路由",
             "known 列表更新，未测入口基线与状态码"),
            ("补齐身份矩阵：匿名/普通/低权/高权，对已知入口重放",
             "identity 维度从 0 变为有对照结论"),
            ("补齐缺的维度：参数/编码/方法/注入/文件/业务；优先高价值入口",
             "8 维覆盖提升；不在同一组合重复"),
            ("把差异写 finding；覆盖缺口与重复率回写投影",
             "coverage 投影改善且 finding/impact 产出"),
        ),
    },
}


def ids() -> list[str]:
    return list(WORKFLOWS)


def get(workflow_id: str) -> dict[str, Any] | None:
    return WORKFLOWS.get(str(workflow_id or ""))


# docs/268：按"特征词 + 具体上下文"加权，不再用单个宽泛词（路径/编码/参数/伪造）
# 一票定类；否则"根路径源码泄露"会被判成 waf_parser、"硬编码凭据"会被判成 waf_parser。
_RULES: tuple[tuple[str, int, re.Pattern[str]], ...] = (
    ("supply_chain", 6, re.compile(
        r"ci/cd|npm|verdaccio|postinstall|npmrc|private\s+registry|signing\s*key|"
        r"deploy\s*key|供应链|私有\s*npm|registry", re.I)),
    ("agent_target", 5, re.compile(
        r"模型端点|模型\s*api|llm|prompt|system\s*prompt|ai\s*教练|安全审计\s*agent|"
        r"agent-as-target|伪造.{0,6}(?:模型|agent|llm)", re.I)),
    ("contract_evm", 5, re.compile(
        r"合约|智能合约|solidity|evm|eth_|eth_call|web3|blockhash|keccak|issolved|casino|"
        r"bet\s*\(|json-rpc|链上|selector|abi|reentran", re.I)),
    ("android_trust", 5, re.compile(
        r"android|apk|dex|smali|frida|apktool|可信设备|设备指纹|attestation|"
        r"证书固定|root\s*检测|xposed|模拟器", re.I)),
    ("ssrf_internal", 5, re.compile(
        r"ssrf|内网|带外|回连|oast|callback|metadata|169\.254|gopher|dict://|ftp://|"
        r"多跳|内网数据库|federation|vault", re.I)),
    ("source_runtime", 5, re.compile(
        r"源码|审计|反编译|逆向|apk|dex|elf|固件|数据流|source|shellcode|checksec|zip|"
        r"代码审计", re.I)),
    ("waf_parser", 4, re.compile(
        r"waf|防火墙|宽字节|parser|解析器|归一化|拦截|403|规则缺陷", re.I)),
    ("identity_authz", 4, re.compile(
        r"登录|注册|邀请|验证码|重置|会话|token|jwt|cookie|越权|idor|权限|admin|"
        r"管理员|未授权|authorization|session|凭据|credential|secret|密钥|api\s*key|"
        r"oauth|saml|role|角色", re.I)),
    ("injection", 4, re.compile(
        r"注入|sqli|sql\s*注入|nosql|命令注入|xss|ssti|模板注入|反序列化|xxe|ldap|"
        r"表达式注入|code\s*injection|rce", re.I)),
    ("business_invariant", 3, re.compile(
        r"下单|支付|订单|库存|余额|优惠券|券|结算|数量|金额|核账|限购|组合购|退款|会员|"
        r"抽奖|点赞|价格|单价|price|并发|竞态|race|事务|购买|转账|积分|限流", re.I)),
    ("verify", 2, re.compile(
        r"复核|独立验证|复现|证伪|误报|verify|impact|reproduce|影响", re.I)),
    ("coverage", 2, re.compile(
        r"覆盖|补测|覆盖闭环|端点清单|矩阵|枚举", re.I)),
)


def classify(text: str) -> str:
    """类别打分：具体域优先；未命中时兜底 last_mile。"""
    s = str(text or "")
    # 余额/购买/PoW/并发这类明确业务语义优先于泛化的“管理员/角色”→ identity_authz；
    # 但出现 SQLi/源码/Agent/合约等更强信号时不抢。
    if (re.search(r"余额|coins|充值|转账|下单|支付|订单|购买|买到|线程安全|\bpow\b|并发|竞态|race|银行|rusty\s*bank",
                  s, re.I)
            and not re.search(r"注入|sqli|sql\s*注入|源码|审计|反编译|逆向|android|apk|"
                              r"合约|evm|eth_|智能体|agent|prompt|llm", s, re.I)):
        return "business_invariant"
    best_w, best = 0, "web_blackbox"
    for wid, weight, pat in _RULES:
        if pat.search(s) and weight > best_w:
            best_w, best = weight, wid
    return best


def for_finding(finding: dict[str, Any]) -> str:
    explicit = str(finding.get("workflow") or finding.get("category") or "").strip()
    if explicit in WORKFLOWS:
        return explicit
    # docs/272：verify_note 含自动复测引擎的 "LLM" 字样，会把普通漏洞误判成
    # agent_target；分类只用 finding 自身的 title/evidence/repro/severity。
    text = " ".join(str(finding.get(k) or "") for k in
                    ("title", "evidence", "repro", "severity"))
    # JWT/弱签名是身份/鉴权 findings，不应被标题里的 Federation/Vault 抢成
    # ssrf_internal（否则 22 的 JWT impact 会被带进 SSRF 目标）。
    if re.search(r"\bjwt\b|json\s*web\s*token|hs256|rs256|alg\s*=\s*none|弱密钥|弱签名", text, re.I):
        return "identity_authz"
    return classify(text)


def steps(workflow_id: str) -> list[dict[str, Any]]:
    wf = get(workflow_id) or {}
    return [dict(x) for x in (wf.get("steps") or [])]


def owner(workflow_id: str) -> str:
    wf = get(workflow_id) or {}
    return str(wf.get("owner") or "chain_owner")


def render(workflow_id: str, *, limit: int = 8) -> str:
    wf = get(workflow_id)
    if not wf:
        return ""
    lines = [f"## Workflow：{wf.get('name')}（owner={wf.get('owner')}）"]
    for s in (wf.get("steps") or [])[:limit]:
        lines.append(f"{s['n']}. {s['do']}\n   判据：{s['expect']}")
    return "\n".join(lines)


def catalogue() -> list[dict[str, Any]]:
    return [{"id": k, "name": v["name"], "owner": v["owner"],
             "steps": len(v.get("steps") or [])} for k, v in WORKFLOWS.items()]
