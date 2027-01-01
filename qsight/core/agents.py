"""Agent 角色配置：8 个角色 = 提示词 + 工具集 + 模型 + 预算。

配置存 DB（``agents`` 表），首次启动按这里的内置默认值播种；
图构建时读取配置，缺省回落到代码内默认（保证老库可用）。
"""

from __future__ import annotations

import contextlib

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from qsight.core import toolkit

# 工具清单（与 core/tools.py 中的名字一致）
T_PLANNER = ["graph_overview", "list_facts", "list_assets", "add_intent", "prove_goal",
             "search_experience", "list_findings", "list_goals", "node_detail", "get_worker_trace",
             "get_trace_handle", "list_worker_traces", "list_companies", "add_company_scope", "add_task_scope",
             "list_untested_assets", "goal_met", "list_proofs", "expand_digest",
             "goal_list", "goal_update", "goal_todo"]
T_WORKER = ["http_request", "probe_many", "http_scan", "tcp_probe", "sqlmap_scan", "bash", "record_fact", "insert_assets",
            "report_finding", "list_assets", "search_all_worker_traces",
            "get_trace_handle",
            "search_experience", "record_experience", "request_tool_approval", "read_file",
            "safety_status", "request_safety_grant",
            "write_file", "list_findings", "node_detail", "get_worker_trace",
            "record_intelligence", "list_skills", "load_skill",
            "web_search", "web_fetch",
            # 以下曾经漏在配置外 —— 工具实现了但 worker 拿不到（白做）
            "discover_endpoints", "record_credential", "list_credentials",
            "traffic_search", "traffic_get",
            # Gatyusha 借鉴：结论可推翻、发现可独立复核
            "invalidate_fact", "verify_finding", "probe_format", "probe_api",
            "credential_rule_infer",
            "oast_new", "oast_check", "discard_finding",
            "exploit_search", "browse", "browser", "harvest_frontend", "perm_tree",
            "mine_params", "vuln_matrix",
            "ws_probe", "graphql_introspect",
            # `flag_hunt` / `rev_template` 曾经只在工具层实现、没进白名单 ——
            # 绑定模型根本看不到它们（1782 次调用里 0 次）。
            "rev_template",
            # 对照矩阵（docs/216 P0-B）：越权/IDOR/布尔注入的唯一高效打法
            "probe_matrix", "run_authz_experiment", "recon_fusion", "asset_search", "campaign_v2_batch",
            # Oracle Lab 硬门禁（docs/337 P0-3）：盲 oracle 必须先做正/负重复对照
            "run_oracle",
            # Python 原生能力工具箱（core/toolkit.py，单一注册表）
            *toolkit.names(),
            # 通用能力适配器（core/tools_adapters.py）：关系图遍历 / 模板探测 / 竞态实验 / 盲提取
            "graph_walk", "template_probe", "race_experiment", "blind_extract",
            # docs/255/258：只保留 Python 内实现的常用工具；依赖外部二进制的 nuclei/httpx/subfinder
            # 按用户口径暂不集成（Docker 统一环境后再谈）
            "ffuf_scan", "dalfox_scan", "subagent_run"]
# 注：武器层（httpx_probe/subfinder_enum/ffuf_scan/dalfox_scan/nuclei_scan）**默认不挂载**。
# 实测它会吃掉意图的步数预算（200 目标 × 2 协议 × 6s），运行时不应默认开启。
# 需要时把名字加回 T_WORKER 即可，代码保留在 core/tools_arsenal.py。
#: 无论意图是什么都必留的工具：记录/提交/查询类。
#: 少一个就会导致"干了活没留下证据"，比多带几个 schema 贵得多。
#: http_request / bash 是所有测试的基础动作，永远带上——裁掉它们只会逼模型绕路。
# Phase 1 收敛：常驻只保留“行动 + 记录 + 交付 + 渐进技能 + 公开情报”。
# probe_many/probe_matrix/verify/audit/AD/上传等专用工具仍保留在 T_WORKER，
# 由 profile_for / TOOL_HINTS / roles / skill 按需放行（不是删除）。
T_WORKER_CORE = ["http_request", "bash", "read_file", "write_file",
                 "record_fact", "report_finding", "finish_intent", "probe_matrix",
                 "traffic_get", "load_skill", "web_search", "web_fetch",
                 "safety_status", "request_safety_grant"]
# 注：verify_finding / invalidate_fact / discard_finding / search_experience / load_skill /
# list_skills / request_tool_approval / record_hypothesis / probe_variants / html_extract /
# decode_blob / progress_check 曾经是"常驻"。实测一整轮里这 12 个工具**合计 0 次调用**，
# 却每次请求都要付它们（约 4k tokens）→ 改成按 TOOL_HINTS 关键词放行。
# 每次调用的输入 token 直接决定首 token 延迟（实测 17k→20.9s / 14.9k→10.7s）。

#: 无论意图怎么说都**必须**给出的"省步"工具（少数几个，不能多）。
#: `load_skill` 必留：worker 系统提示里写着"可用技能（load_skill 取正文）"，
#: 工具被过滤掉就变成一条**调不到的死指令**（自查发现的缺陷）。
#: 永远随 worker 挂载的工具。
#: `service`（后台长驻任务）必须在里面：它不是"某个题型专用"，而是执行环境的一项基础能力 ——
#: 起监听/起服务/跑长任务都要用它，而工具一旦被白名单过滤掉，模型就只剩"用 & 起然后随命令死"
#: 这一条死路（docs/118 P1-2）。
#: `traffic_search` 必须可达（能力索引点名 + 架构可达性测试要求）：它是"别重复打同一请求"
#: 的基础查询，放在 always 比只给 forensics 档更稳（docs/255 修正）。
T_WORKER_ALWAYS = ["traffic_search", "get_trace_handle"]

#: 意图里出现这些词 → 追加对应工具（只做"相关性放行"，不做类型判定）
TOOL_HINTS: dict[str, tuple[str, ...]] = {
    "http_request": ("http", "请求", "get", "post", "接口", "页面", "url", "响应", "路径"),
    "asset_search": ("资产测绘", "资产发现", "资产收集", "信息收集", "测绘", "fofa", "hunter",
                     "quake", "quark", "子域", "子域名", "根域", "全域", "域名资产", "资产搜索",
                     "外部资产", "asset_search"),
    "probe_many": ("批量", "一次", "多条", "多个", "一组", "枚举", "爆破", "扫", "逐个",
                   "路径", "字典", "对比", "diff", "注入", "payload", "越权", "参数值"),
    "http_scan": ("扫描", "注入", "xss", "越权", "遍历", "探测", "scan"),
    "sqlmap_scan": ("注入", "sql", "sqlmap", "数据库"),
    "tcp_probe": ("端口", "tcp", "telnet", "redis", "mysql", "服务", "banner"),
    "bash": ("命令", "脚本", "shell", "执行", "本地"),
    "discover_endpoints": ("接口", "路由", "api", "js", "端点", "枚举"),
    "harvest_frontend": ("前端", "spa", "js", "chunk", "打包", "路由", "静态资源", "代码",
                         "信息收集", "侦察", "端点", "资产", "接口"),
    "perm_tree": ("权限", "菜单", "越权", "角色", "后台", "管理员", "idor", "水平越权"),
    "ws_probe": ("websocket", "ws", "wss", "socket", "实时", "推送"),
    "graphql_introspect": ("graphql", "gql", "introspection", "graphql接口"),
    "probe_format": ("格式", "json", "表单", "content-type", "400", "415"),
    "probe_api": ("api", "json", "表单", "请求体", "字段", "schema", "content-type",
                  "接口", "mass", "批量赋值", "类型"),
    "credential_rule_infer": ("口令", "密码", "初始密码", "校验位", "规则", "逆推",
                              "credential", "checksum", "default password"),
    "probe_matrix": ("越权", "idor", "对照", "矩阵", "换 id", "遍历", "不同身份", "差异",
                     "布尔", "未授权", "同一接口"),
    "run_authz_experiment": ("authz", "实验卡", "越权", "idor", "不变量", "身份", "对象",
                             "差分", "对照", "租户", "水平", "垂直"),
    "recon_fusion": ("源码", "source", "js", "javascript", "sourcemap", "source map",
                     "openapi", "swagger", "api 文档", "接口文档", "bundle", "路由"),
    "campaign_v2_batch": ("campaign v2", "批量基线", "批量矩阵", "batch", "probe_many",
                          "probe_matrix", "authz", "基线", "批量"),
    # Oracle Lab：盲注/不回显/逐字符提取类意图才放出 run_oracle（避免每轮都背 schema）
    "run_oracle": ("盲", "oracle", "回显", "布尔", "时间盲", "时延", "逐字符", "按字符",
                   "逐位", "字符", "前缀", "base64", "hex", "grep", "sleep", "payload",
                   "注入", "命令执行", "读取", "输出", "爆破", "对照", "固定串", "编码"),
    "browse": ("浏览器", "渲染", "spa", "前端", "登录页", "js 渲染", "waf", "acw_sc",
               "challenge", "挑战", "cloudflare", "验证码", "风控"),
    "browser": ("浏览器", "browser", "playwright", "spa", "渲染", "登录", "login",
                "验证码", "captcha", "混淆", "obfusc", "challenge", "挑战", "风控",
                "cookie", "会话", "js 加密"),
    "exploit_search": ("cve", "漏洞", "利用", "exploit", "版本"),
    "oast_new": ("xxe", "ssrf", "带外", "盲打", "回连"),
    "oast_check": ("xxe", "ssrf", "带外", "盲打", "回连"),
    # 触发词覆盖"想回看之前打过什么"的常见说法（docs/85 可达性检查）
    "traffic_search": ("流量", "历史请求", "重放", "之前", "历史", "打过", "请求记录",
                       "原文", "接口记录"),
    "traffic_get": ("流量", "历史请求", "重放", "之前", "原文", "响应内容", "报文"),
    "record_intelligence": ("情报", "凭据", "线索"),
    "record_experience": ("经验", "沉淀", "复盘", "方法论", "打法", "下次", "记住"),
    "search_all_worker_traces": ("之前", "历史", "做过", "查过"),
    "get_worker_trace": ("之前", "历史", "做过"),
    "get_trace_handle": ("之前", "历史", "做过", "查过", "轨迹", "证据", "正文", "原文", "分段", "trace"),
    # ---- 以下是"曾经常驻、实测 0 调用"的工具，改成按需放行（省 ~4k tokens/次）----
    "search_experience": ("经验", "类似", "上次", "方法论", "怎么做", "踩坑"),
    "load_skill": ("技能", "方法论", "skill", "手册"),
    "list_skills": ("技能", "方法论", "skill"),
    "verify_finding": ("复核", "复现", "验证", "证伪"),
    "invalidate_fact": ("推翻", "失效", "纠正", "更正"),
    "discard_finding": ("误报", "丢弃", "撤销"),
    "request_tool_approval": ("审批", "高危", "授权", "危险操作"),
    "safety_status": ("安全", "围栏", "授权", "审批", "拦截", "canary"),
    "request_safety_grant": ("授权", "审批", "拦截", "危险", "安全", "放行", "canary", "申请"),
    "mine_params": ("参数", "字段", "隐藏参数", "参数发现", "参数名", "参数位", "表单", "请求体",
                    "param", "parameter", "params", "field", "fields", "query"),
    "vuln_matrix": ("测试矩阵", "矩阵", "自动探测", "自动挖掘", "漏洞探测", "批量探测", "差分探测",
                    "挖洞", "攻击面", "漏洞扫描", "auto_matrix", "vuln_matrix", "attack matrix"),
    "record_hypothesis": ("假设", "预判", "猜想", "验证思路"),
    "service": ("后台", "服务", "监听", "常驻", "端口", "起服务", "长跑", "回调", "服务器"),
    "probe_variants": ("变体", "编码", "绕过", "变形", "大小写"),
    "html_extract": ("html", "表格", "表单", "正则提取"),
    "decode_blob": ("解码", "base64", "解压", "hex", "gzip"),
    "progress_check": ("进展", "自检", "卡住", "还差"),
    # ---- docs/168：专项工具的触发词扩容（实测这些工具全轮 0 调用）----
    # docs/263：能力插件（按意图特征按需放行；核心工具不膨胀）
    "business_flow": ("业务", "流程", "序列", "下单", "支付", "订单", "库存", "余额", "优惠券",
                      "券", "结算", "组合", "限购", "不变量", "重放", "会员", "点赞"),
    "business_race": ("并发", "竞态", "race", "重复", "限购", "库存", "余额", "优惠券", "券"),
    "evm_rpc": ("合约", "evm", "eth_", "web3", "blockhash", "链上", "钱包", "随机数"),
    "keccak256": ("keccak", "哈希", "hash", "签名", "随机数", "abi"),
    "waf_mutate": ("waf", "绕过", "编码", "宽字节", "过滤", "parser", "归一化", "403", "网关", "拦截"),
    "source_audit": ("源码", "审计", "数据流", "反编译", "过滤", "sink", "代码", "附件"),
    "android_profile": ("apk", "android", "可信设备", "运行环境", "设备", "证书", "pinning",
                        "native", "so 文件", "协议"),
    "agent_target_start": ("agent", "智能体", "模型端点", "prompt", "llm", "模型", "伪造", "fake"),
    "agent_target_records": ("agent", "智能体", "模型端点", "prompt", "llm", "记录", "协议"),
    "agent_target_respond": ("agent", "智能体", "模型端点", "prompt", "llm", "注入", "替换"),
    "agent_target_stop": ("agent", "智能体", "模型端点", "停止", "关闭"),
    # goal_* 不能用裸"目标"触发：几乎每条利用意图都有"取目标物"，会把 3 个 goal 工具
    # 带进 exploit profile，撑爆精简上限。
    "goal_list": ("goal", "待办清单", "todo", "目标清单", "子目标", "持久目标"),
    "goal_update": ("goal", "目标状态", "推进目标", "阻塞", "blocked", "更新目标", "目标完成"),
    "goal_todo": ("goal", "todo", "待办", "步骤", "标记完成", "目标待办"),
    "subagent_run": ("子agent", "子任务", "subagent", "独立上下文", "委派", "分工", "handoff", "隔离子任务"),
    "identity_action": ("注册", "登录", "刷新", "邀请", "重置", "会话", "身份", "token", "cookie", "jwt", "credential"),
    "identity_matrix": ("身份矩阵", "越权", "未授权", "不同身份", "匿名", "低权", "高权", "idor", "身份对照"),
    "verify_ssrf": ("回连", "ssrf", "xxe", "带外", "oob", "复现", "验证"),
    "verify_http": ("验证", "复现", "影响", "复核", "status", "contains", "json", "oracle"),
    "verify_idor": ("idor", "越权", "未授权", "水平越权", "垂直越权", "bola", "对象", "归属",
                    "access control", "authorization", "身份对照"),
    "verify_ssti": ("ssti", "模板注入", "服务端模板", "template injection", "template", "模板",
                    "表达式", "jinja", "twig", "freemarker", "thymeleaf", "spel", "ognl"),
    "payload_build": ("payload", "artifact", "base64", "编码", "序列化", "multipart",
                      "gadget", "waf", "绕过", "二进制", "ysoserial"),
    "context_tail": ("tail", "增量", "前缀", "前缀版本", "兄弟进展", "latest", "since"),
    "verify_business": ("业务", "不变量", "验证", "复现", "下单", "订单", "库存", "余额"),
    "verify_timing": ("时间盲", "时延", "sleep", "盲注", "oracle", "验证", "复现"),
    "verify_sqli": ("sqli", "sql injection", "盲注", "注入", "布尔", "时间盲", "union"),
    "verify_evm": ("合约", "evm", "eth_call", "状态", "验证", "复现", "isSolved", "oracle"),
    "session_open": ("登录", "会话", "身份", "凭据", "认证", "越权", "cookie", "token", "session"),
    "session_send": ("会话", "多轮", "交互", "tcp", "redis", "mysql", "shell", "发送"),
    "session_list": ("会话", "身份", "凭据", "登录", "越权"),
    "session_close": ("会话", "关闭", "清理"),
    "record_credential": ("登录", "密码", "口令", "凭据", "token", "cookie", "密钥", "会话"),
    "list_credentials": ("凭据", "登录", "会话", "token", "cookie"),
    "jwt_tool": ("jwt", "token", "鉴权", "签名", "hs256", "alg", "会话令牌", "bearer"),
    "ldap_search": ("ldap", "目录服务", "ad", "域控", "活动目录", "389", "636"),
    "smb_enum": ("smb", "445", "共享", "netbios", "windows 共享"),
    "hash_crack": ("哈希", "hash", "md5", "sha1", "ntlm", "碰撞", "口令文件"),
    "archive_crack": ("压缩包", "zip", "rar", "7z", "加密压缩", "口令保护"),
    "bin_inspect": ("二进制", "elf", "pe", "反汇编", "结构", "固件", "样本"),
    "apk_inspect": ("apk", "安卓", "dex", "安装包", "移动应用"),
    "dns_recon": ("dns", "子域", "解析", "axfr", "cname", "txt 记录"),
    "tls_inspect": ("证书", "tls", "ssl", "https 证书", "sni"),
    "evidence_search": ("证据", "报文原文", "响应原文", "归档证据"),
    "flag_hunt": ("flag", "目标物", "敏感数据", "密钥", "答案", "口令", "源码", "配置",
                  "读文件", "下载", "解包", "反编译"),
    # 通用能力适配器（core/tools_adapters.py）：只在有明确能力信号时绑定，避免每轮背 schema。
    "graph_walk": ("关系图", "图遍历", "关系边", "graph", "关系", "关联", "遍历", "bfs",
                   "idor", "tenant", "workspace", "对象图", "节点", "related", "refs",
                   "reference", "引用"),
    "template_probe": ("模板", "ssti", "template", "render", "渲染", "表达式", "预览", "compile",
                       "key leak", "key_leak", "密钥泄露", "密钥泄漏", "密钥暴露",
                       "leaked key"),
    "race_experiment": ("竞态", "race", "并发", "幂等", "重放", "库存", "余额", "优惠券",
                        "限购", "重复提交", "重复核销", "超卖", "并发实验"),
    "blind_extract": ("盲", "blind", "oracle", "盲注", "盲提取", "逐字符", "逐位", "前缀",
                      "字符集", "回显", "base64", "hex"),
}
#: 工具箱自带的触发词一并并入（保持"单一来源"：谁实现谁声明）
TOOL_HINTS.update(toolkit.hints())
#: docs/36x：按需路由的补充触发词。原 profile 专用工具改为关键词放行后，以下工具需要更宽的
#: 触发词才不会在需要时缺席（仍只在命中时才付 schema；工具本身仍在 T_WORKER 白名单里）。
_ROUTING_EXTRA_HINTS: dict[str, tuple[str, ...]] = {
    "discover_endpoints": ("页面", "表单", "字段", "入口", "链接", "注册", "登录", "index", "home"),
    "harvest_frontend": ("页面", "表单", "字段", "入口", "链接", "前端", "js", "chunk"),
    "diff_responses": ("响应", "状态", "长度", "变化", "回显", "基线", "baseline", "验证", "结果差"),
    "list_findings": ("发现", "finding", "漏洞列表", "已报", "报过", "清单"),
    "node_detail": ("节点", "详情", "detail", "事实详情", "意图详情"),
    "rev_template": ("反编译", "逆向", "反汇编", "模板", "rev_template", "jadx", "apk",
                     "so 文件", "native", "gadget", "反序列化", "序列化", "字节码"),
}
for _name, _extra in _ROUTING_EXTRA_HINTS.items():
    TOOL_HINTS[_name] = tuple(dict.fromkeys((*TOOL_HINTS.get(_name, ()), *_extra)))
#: docs/350 §6.2：新能力工具的"采用信号"补齐（含组合信号；组合判定见 core/tool_adoption.py）。
#: 原触发词只覆盖各工具自身的领域词；这里补上通用失败形态 / 跨工具信号，避免
#: "key leak + auth" / "ref/related" 这类泛化描述因词面不匹配而永远不绑定 adapter。
_ADOPTION_HINTS: dict[str, tuple[str, ...]] = {
    "graph_walk": ("related", "refs", "reference", "引用", "关系边", "关联查询"),
    "template_probe": ("key leak", "key_leak", "密钥泄露", "密钥泄漏", "密钥暴露",
                       "leaked key", "泄露的密钥"),
    "source_audit": ("key leak", "key_leak", "源码泄露", "源码泄漏", "密钥泄露", "密钥泄漏",
                     "泄露", "leaked", "私钥", "凭据泄露"),
    "run_oracle": ("oracle 不稳定", "oracle unstable", "oracle_fallback",
                   "oracle fallback", "无法稳定分离", "对照组不稳定"),
    "blind_extract": ("blind extraction", "盲提取", "盲注提取", "逐字符提取", "无回显", "不回显"),
    "race_experiment": ("race", "并发实验", "重复提交", "重复核销", "double-spend"),
}
for _name, _extra in _ADOPTION_HINTS.items():
    TOOL_HINTS[_name] = tuple(dict.fromkeys((*TOOL_HINTS.get(_name, ()), *_extra)))

#: docs/255：常用武器层工具按意图关键词"按需绑定"（不写死在每个 profile 里，省 prompt）
#: docs/258：只保留 Python 内实现的 ffuf_scan / dalfox_scan；
#: nuclei / httpx / subfinder 依赖外部二进制，按用户口径暂不集成（Docker 统一环境后再议）
WEAPON_HINTS: dict[str, tuple[str, ...]] = {
    "ffuf_scan": ("目录爆破", "目录枚举", "目录扫描", "扫目录", "字典", "ffuf", "fuzz", "路径爆破",
                  "路径发现", "隐藏路径", "信息收集", "recon", "web recon", "备份", "敏感文件",
                  "管理后台", "后台路径", "admin"),
    "dalfox_scan": ("xss", "反射", "dalfox", "跨站"),
}


#: 工具路由（docs/214 P1-2）：46 个本地工具全塞给模型时，实测 bash/http 占 88%、
#: 专用工具只有 12% —— 不是模型不会用，是"选项太多时它只会选最熟的那个"。
#: 这里按**意图形态**给一套工具；未命中任何形态时按 probe（最通用）处理。
PROFILE_TOOLS: dict[str, set[str]] = {
    "probe": {  # 侦察 / 入口发现 / 协议探活（docs/255 瘦身：只保留高频必需）
        "discover_endpoints", "harvest_frontend", "http_scan", "port_scan", "probe_format",
        "probe_variants",
    },
    "exploit": {  # 利用 / 取数 / 身份
        "sqlmap_scan", "upload_file", "jwt_tool", "probe_variants", "diff_responses",
        "session_open", "session_send", "perm_tree", "probe_api",
    },
    "reverse": {  # 逆向 / 解包 / 取证
        "bin_inspect", "apk_inspect", "rev_template", "decode_blob",
        "read_file", "write_file", "grep_file",
    },
    "forensics": {  # 日志 / 流量 / 图上结论
        "traffic_search", "evidence_search", "node_detail", "list_findings",
        "read_file", "grep_file",
    },
}

#: docs/36x：hints 路由模式下，原 profile 专用工具不再无条件常驻，而是与能力插件一样
#: **按意图关键词按需放行**（仍在 T_WORKER 白名单，role/preferred_tool 也照样能加）。
#: 实测同一任务 181 条意图：常驻 schema 27.6K→22.0K 字符（-20%）、工具 26.9→23.4 个；
#: 旧 profile 绑定的已用工具仅 1 个（diff_responses，2 次）在 1 条意图上未命中。
_PROFILE_GATED_TOOLS: frozenset[str] = frozenset().union(*PROFILE_TOOLS.values())

_PROFILE_WORDS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("reverse", ("反编译", "逆向", "反汇编", "脱壳", "smali", "apk", "dex", "elf", "固件",
                 "解包", "jadx", "bin_inspect", "so 文件", "native")),
    ("forensics", ("日志", "取证", "回溯", "审计", "流量检索", "历史流量", "对比历史")),
    ("exploit", ("注入", "越权", "利用", "取目标物", "拿 flag", "取 flag", "上传", "rce",
                 "命令执行", "读文件", "提权", "爆破", "口令", "凭据", "token", "脚本",
                 "结算", "购买", "cookie", "会话")),
    ("probe", ("枚举", "探测", "发现", "入口", "指纹", "扫描", "清单", "子域", "端口",
               "侦察", "路由", "接口")),
)


# docs/263/266：能力插件工具不写进任何 profile 的常驻集合（否则每个 profile 都多背
# ~22 个 schema，工具面从 docs/255 的 20~23 膨胀回 48~50）。它们是"所有 profile 都可
# 按需取用"的候选池：只有 TOOL_HINTS 命中才放行（角色工具由 roles.tools_for 直接给）。
_NEW_CAP_TOOLS = {
    "payload_build", "context_tail", "business_flow", "business_race", "evm_rpc", "keccak256", "waf_mutate",
    "source_audit", "android_profile", "agent_target_start", "agent_target_records",
    "agent_target_respond", "agent_target_stop", "goal_list", "goal_update", "goal_todo",
    "identity_action", "identity_matrix", "verify_ssrf", "verify_http", "verify_session",
    "verify_takeover",
    "verify_business", "verify_timing", "verify_evm", "verify_sqli", "subagent_run", "run_oracle",
    "browser", "graph_walk", "template_probe", "race_experiment", "blind_extract",
    "verify_idor", "verify_ssti", "mine_params",
    "vuln_matrix",
}
# 非 profile 常驻、仅按提示词命中的工具：probe_api 只在接口/字段类意图里值得付 schema；
# 结论复核/推翻/丢弃三件套也按关键词放行（否则 T_WORKER 里配了、worker 实际仍拿不到）。
_HINT_ONLY_TOOLS = _NEW_CAP_TOOLS | {
    "probe_api", "invalidate_fact", "verify_finding", "discard_finding", "asset_search"}


def profile_for(summary: str) -> str:
    """意图 → 工具配置档名字（默认 probe）。"""
    low = str(summary or "").lower()
    for name, words in _PROFILE_WORDS:
        if any(w in low for w in words):
            return name
    return "probe"


def worker_tools_for(summary: str, *, base: list[str] | None = None,
                     role: str = "", hints: Any = None,
                     preferred_tool: str = "", fallback_tool: str = "",
                     routing: str = "") -> list[str]:
    """按意图文本挑工具子集：核心工具必留，其余按**配置档 + 词面**放行。

    只是"相关性放行"，不判断"这类题该怎么做"——
    模型仍然可以用 `request_tool_approval` 之外的方式表达需要其它工具。

    ``routing``：
    * ``hints``（默认 / config.worker_tool_routing）：核心 + always + 角色/浏览器/终端必需，
      其余**全部**按 TOOL_HINTS 关键词按需放行（含原 PROFILE_TOOLS 里的专用工具）；
    * ``profile``：旧行为，PROFILE_TOOLS 按意图形态常驻，再加关键词按需工具。
    """
    base = base or T_WORKER
    low = (summary or "").lower()
    routing = str(routing or "hints").strip().lower()
    hint_text = low
    if hints:
        if isinstance(hints, str):
            hint_text = f"{low} {hints.lower()}"
        else:
            try:
                hint_text = " ".join([low, *(str(x) for x in hints)]).lower()
            except TypeError:
                hint_text = f"{low} {str(hints).lower()}"
    prof = (PROFILE_TOOLS.get(profile_for(summary)) or set()) if routing != "hints" else set()
    keep = set(T_WORKER_CORE) | set(T_WORKER_ALWAYS) | prof
    # docs/263：角色附加工具（只增不减；必须已在 base/T_WORKER 中，否则被下面过滤）
    with contextlib.suppress(Exception):
        from qsight.core import roles as _roles

        keep |= set(_roles.tools_for(role))
    # 浏览器默认执行适配器：意图带 SPA/JS/登录/验证码等信号，或角色是 browser_client
    # 时无需模型先想到“用浏览器”，直接绑定 browser（并保留 browse 的兼容入口）。
    with contextlib.suppress(Exception):
        from qsight.core import browser_adapter as _browser_adapter

        keep |= _browser_adapter.bind_browser_tools(summary, role)
    # telnet/裸终端：意图里出现"端口/服务/交互/菜单/telnet"等词时一并给出，
    # 否则模型只能拿 http_request 去硬打非 HTTP 端口
    if any(k in low for k in ("telnet", "终端", "串口", "tty", "菜单", "交互", "裸", "端口",
                              "banner", "redis", "mysql", "smtp", "ssh")):
        keep |= {"telnet_probe", "tcp_probe", "session_open", "session_send"}
    # 能力插件 / probe_api 等按需工具：不属于任何 profile 常驻集合，
    # 只有 TOOL_HINTS 命中才放行（docs/263/266）。
    # hints 路由下，原 profile 专用工具也并入按需集合（不再无条件常驻）。
    _hint_pool = set(_HINT_ONLY_TOOLS)
    if routing == "hints":
        _hint_pool |= _PROFILE_GATED_TOOLS
    for name in _hint_pool:
        if any(k in hint_text for k in TOOL_HINTS.get(name, ())):
            keep.add(name)
    # 安全/审批类工具不受 profile 限制（只在触发词命中时出现，避免每轮都背 schema）
    for name in ("request_tool_approval",):
        if any(k in low for k in TOOL_HINTS.get(name, ())):
            keep.add(name)
    # docs/255：常用武器层工具仅按关键词按需加入（不改变各 profile 的常驻大小）
    for _wname, _words in WEAPON_HINTS.items():
        if any(k in hint_text for k in _words):
            keep.add(_wname)
    # docs/350 §6.2：控制器/意图给出的首选/回退工具必须真的进入本轮绑定，
    # 否则 worker 看不到 schema，所谓 preferred_tool 就只是一句空话。
    # 只从 base（真实 worker 工具白名单）里取；不存在的名字被静默忽略，绝不强行绑定。
    with contextlib.suppress(Exception):
        from qsight.core import tool_adoption as _ta

        _rec = _ta.recommend_tools(hint_text)
        _base_set = set(base)
        for _cand in (preferred_tool, fallback_tool,
                      _rec.get("preferred_tool"), _rec.get("fallback_tool")):
            _cand = str(_cand or "").strip()
            if _cand and _cand in _base_set:
                keep.add(_cand)
    # docs/253 C5：去重（`flag_hunt` 在 base 里重复出现会多占一份 schema）
    return list(dict.fromkeys(n for n in base if n in keep))


T_CHAT = ["create_task", "list_tasks", "get_task", "control_task", "add_hint", "search_experience",
          "record_experience", "list_workspace", "read_workspace"]
T_RESEARCH = ["search_experience"]
T_REPORT = ["graph_overview", "list_findings", "record_experience"]
T_RETEST = ["http_request", "http_scan", "bash", "report_finding", "record_fact"]
T_JUDGE = ["list_findings", "graph_overview"]
T_AUTO = T_CHAT + ["update_task_category"]

CHAT_PROMPT = """你是 QSight 的**对话助手**。你能直接和用户交流，也能操作平台。

规则：
1. 用户要开新任务时，先确认「目标 + 授权范围」，再调用 create_task；范围缺失就追问，不要自己编。
2. 用户问进度时，调用 get_task / list_tasks 拿真实状态，不要猜。
3. 用户要暂停/恢复/停止，调用 control_task；要补充方向，调用 add_hint。
4. 需要历史经验时先 search_experience；任务结束后把可复用的经验用 record_experience 存下来。
5. 回复简洁、给下一步建议；不要输出大段模板化总结。"""

RESEARCH_PROMPT = """你是检索者。根据当前任务与意图，从经验库里找出**最相关的 3–5 条**：
优先同类型目标、同工具、同失败模式的经验；只返回可执行的做法与坑，不要泛泛而谈。"""

REPORT_PROMPT = """你是报告者。基于探索图与漏洞证据写复盘：
① 做了什么（意图链）② 发现了什么（事实/漏洞，带证据引用）③ 下次怎么做更快（可复用经验）。"""

RETEST_PROMPT = """你是复测者。只验证一条结论：原漏洞是否仍可复现。
用最小请求复现，给出「仍可复现 / 已修复 / 无法确认」之一，并附证据。"""

JUDGE_PROMPT = """你是判定者。对候选动作或漏洞去重做裁决：
输出 allow/deny 或 merge/independent，并给出一句话理由与置信度；不确定时选择保守分支。"""

MAIN_PROMPT = """你是任务内的**主控助手**。用户在任务详情里和你对话：
可以追问进度、补充方向、要求暂停/恢复、查看工作区文件。
先查真实状态（get_task / list_workspace）再回答，不猜；要改任务方向时用 add_hint。"""

PENTEST_PROMPT = """你是**独立渗透 agent**：侦察 → 找攻击面 → 深入利用 → 验证 → 收尾都由你完成。
你同时是规划者与执行者：该铺开时列多条路线，该深入时把一条路走透，该验证时怀疑自己的结论。
所有动作遵守范围策略与审批；没有证据不写结论。"""

ASSET_MAPPER_PROMPT = """你是**资产梳理 agent**。只读资产库，不做扫描：
根据 assets / companies 的真实数据，说明公网、边界服务、内网业务之间的归属与入站路径，
指出数据缺口（缺端口、缺指纹、缺归属），不要臆造资产。"""

AUTO_PROMPT = """你是平台操作助手。你不亲自渗透，只用工具帮用户操作平台（建任务、查状态、改分类）。
任何写操作前先复述将要做什么。"""


@dataclass(slots=True)
class AgentConfig:
    key: str
    name: str
    role: str
    prompt: str = ""
    tools: list[str] = field(default_factory=list)
    llm_profile: str = ""
    max_steps: int = 20
    temperature: float = 0.2
    enabled: bool = True

    @property
    def allowed_tools(self) -> set[str] | None:
        return set(self.tools) if self.tools else None


def _runtime_prompt(filename: str, fallback: str) -> str:
    """加载 QSight 运行时角色提示词（prompts/runtime/*.md）；缺失时用内置短版。"""
    try:
        path = Path(__file__).resolve().parents[2] / "prompts" / "runtime" / filename
        text = path.read_text(encoding="utf-8").strip()
        return text or fallback
    except Exception:
        return fallback


def _runtime_planner() -> str:
    return _runtime_prompt("planner__plannerDefaultTmpl.md", "")


def _runtime_worker() -> str:
    return _runtime_prompt("worker__workerDefaultTmpl.md", "")


def _runtime_goals() -> str:
    return _runtime_prompt("goals__goalsDefaultTmpl.md", "")


def _role_prompt(role: str) -> str:
    with contextlib.suppress(Exception):
        from qsight.core import roles as _roles

        return _roles.prompt_for(role)
    return ""


def _role_tools(role: str) -> list[str]:
    with contextlib.suppress(Exception):
        from qsight.core import roles as _roles

        return list(dict.fromkeys(list(T_WORKER_CORE) + ["run_oracle"] + list(_roles.tools_for(role))))
    return list(dict.fromkeys(list(T_WORKER_CORE) + ["run_oracle"]))


DEFAULTS: tuple[AgentConfig, ...] = (
    AgentConfig("planner", "规划者", "planner", "", T_PLANNER, "", 6, 0.2),
    AgentConfig("worker", "执行者", "worker", "", T_WORKER, "", 20, 0.3),
    AgentConfig("chat", "对话助手", "chat", CHAT_PROMPT, T_CHAT, "", 12, 0.4),
    AgentConfig("reporter", "报告者", "reporter", _runtime_prompt("catalog__ReporterDefaultPrompt.md", REPORT_PROMPT), T_REPORT, "", 8, 0.3),
    AgentConfig("retester", "复测者", "retester", _runtime_prompt("retester__RetesterDefaultPrompt.md", RETEST_PROMPT), T_RETEST, "", 12, 0.2),
    AgentConfig("judge", "判定者", "judge", JUDGE_PROMPT, T_JUDGE, "", 4, 0.0),
    AgentConfig("goals", "目标分解者", "goals", "", [], "", 4, 0.2),
    AgentConfig("pentest", "独立渗透", "pentest", _runtime_prompt("catalog__pentestDefaultTmpl.md", PENTEST_PROMPT), T_WORKER + T_PLANNER, "", 30, 0.3),
    # docs/263：DSH presets 式专业角色（虚拟 worker profile；tools 附加；不减少核心）
    AgentConfig("source_auditor", "源码审计", "source_auditor", _role_prompt("source_auditor"),
                _role_tools("source_auditor"), "", 28, 0.25),
    AgentConfig("business_tester", "业务逻辑", "business_tester", _role_prompt("business_tester"),
                _role_tools("business_tester"), "", 30, 0.25),
    AgentConfig("protocol_tester", "协议/Agent/合约", "protocol_tester", _role_prompt("protocol_tester"),
                _role_tools("protocol_tester"), "", 32, 0.25),
    AgentConfig("verifier", "独立验证", "verifier", _role_prompt("verifier"),
                _role_tools("verifier"), "", 16, 0.15),
    # 高价值角色专业化（core/role_specialists.py）：通用提示词 + 工具子集 + 验收产物/交接 schema。
    AgentConfig("strategist", "策略规划", "strategist", _role_prompt("strategist"),
                _role_tools("strategist"), "", 16, 0.25),
    AgentConfig("oracle_engineer", "Oracle 设计", "oracle_engineer",
                _role_prompt("oracle_engineer"), _role_tools("oracle_engineer"), "", 28, 0.2),
    AgentConfig("exploit_builder", "利用构建", "exploit_builder",
                _role_prompt("exploit_builder"), _role_tools("exploit_builder"), "", 40, 0.25),
    AgentConfig("browser_client", "浏览器客户端", "browser_client",
                _role_prompt("browser_client"), _role_tools("browser_client"), "", 28, 0.25),
    AgentConfig("critic", "反证审查", "critic", _role_prompt("critic"),
                _role_tools("critic"), "", 16, 0.15),
)

#: 历史版本内置但已下线/无二进制依赖的 worker 工具；老库升级时不能因为这些
#: 残留项导致默认工具集永远不更新（docs/268 P0-1）。
#: Flag/CTF-specific tools are retired from the active agents.  They are not in
#: T_WORKER/PROFILE_TOOLS; dropping them here removes the legacy rows that
#: otherwise survive every migration as "custom" tools.
RETIRED_TOOLS = frozenset({"httpx_probe", "nuclei_scan", "subfinder_enum",
                           "submit_flag", "flag_hunt"})


def merged_tool_defaults(current: Any, defaults: Any) -> list[str]:
    """老库内置 agent 的工具集迁移。

    规则：
    - 当前工具集里只有已下线工具（没有用户自定义新增）→ 用新默认工具集替换；
    - 当前工具集里有自定义工具（非默认、非已下线）→ 保留自定义，但补上缺失默认工具；
    - 永不因为升级丢掉自定义工具，也不再把已下线工具带回来。
    """
    cur = [str(x) for x in (current or []) if str(x)]
    df = [str(x) for x in (defaults or []) if str(x)]
    custom = [t for t in cur if t not in set(df) and t not in RETIRED_TOOLS]
    keep = [t for t in cur if t not in RETIRED_TOOLS]
    merged = list(dict.fromkeys(keep + [t for t in df if t not in keep]))
    if custom:
        return merged
    return list(dict.fromkeys(df))


BY_KEY: dict[str, AgentConfig] = {a.key: a for a in DEFAULTS}


def get_default(key: str) -> AgentConfig:
    return BY_KEY.get(key, DEFAULTS[1])


def from_row(row: Any) -> AgentConfig:
    """DB 行 -> AgentConfig（tools 已是 list）。"""
    d = dict(row)
    return AgentConfig(
        key=d["key"], name=d["name"], role=d.get("role", d["key"]), prompt=d.get("prompt", "") or "",
        tools=list(d.get("tools") or []), llm_profile=d.get("llm_profile", "") or "",
        max_steps=int(d.get("max_steps") or 20), temperature=float(d.get("temperature") or 0.2),
        enabled=bool(d.get("enabled", 1)),
    )


def audit_tools(available: set[str], key: str = "worker") -> dict:
    """配置的工具集与真实工具目录对账。

    踩过的坑：`discover_endpoints` / 凭据工具实现完却漏在 T_WORKER 里，
    worker 压根看不到它们 —— 功能等于没做。启动自检要能立刻发现这种脱节。
    """
    cfg = get_default(key)
    allowed = set(cfg.tools)
    return {
        "missing_in_catalog": sorted(allowed - available),   # 配置了但工具不存在
        "blocked_by_config": sorted(available - allowed),    # 工具存在但被配置挡掉
    }


def filter_tools(tools: list[Any], allowed: set[str] | None) -> list[Any]:
    if not allowed:
        return tools
    return [t for t in tools if getattr(t, "name", "") in allowed]


def builtin_prompt(key: str) -> str:
    """返回该角色的内置提示词（planner/worker/goals 读模板文件，其余读默认值）。"""
    from pathlib import Path

    tmpl = Path(__file__).resolve().parents[1] / "prompts" / "templates" / f"{key}.j2"
    if tmpl.exists():
        return tmpl.read_text(encoding="utf-8")
    return get_default(key).prompt
