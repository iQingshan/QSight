"""Recipe Registry：把既有 Web 能力包 / specialist 适配器 / verifier / oracle 统一成"配方"元数据。

定位
----
QSight 已有：
* ``core.web_capability_pack``：11 个 Web 能力域的 playbook（阶段/证据/oracle/工具）；
* ``core.specialist_adapters``：``ai-app-assessment`` / ``firmware-binary`` / ``raw-line-protocol``；
* ``core.verifiers``：``verify_http`` / ``verify_sqli`` / ``verify_ssrf`` / ``verify_session`` /
  ``verify_takeover`` / ``verify_business`` / ``verify_timing`` / ``verify_evm``；
* ``core.oracle_auto`` / ``oracle_gate`` / ``oracle_fallback`` / ``oracle_lab`` 与 OAST/浏览器运行时；
* ``core.agent_security_pack`` / ``core.mcp_audit``（本次新增）。

本模块**不重写**上述 playbook / verifier / oracle：每个 recipe 只保存**引用**
（playbook id、adapter 名、verifier 函数名、oracle 能力 id、worker 工具名）与缺口标注；
``validate`` 会核对这些引用在现有模块中真实存在，``show`` 会把引用解析成现有能力
的元数据（stage ids、函数名、工具名），缺什么就明确写进 ``gaps``。

Recipe 字段
-----------
``id`` / ``title`` / ``version``（semver）/ ``status``（active|partial|gap）/
``summary`` / ``applies_to``（适用技术）/ ``coverage_tags``（覆盖标签）/
``playbooks`` / ``specialist_adapters`` / ``verifiers`` / ``oracles`` / ``tools`` /
``roles`` / ``evidence_contract``（证据契约）/ ``needs_oracle`` / ``gaps`` /
``owasp_ids`` / ``notes``。

内置 recipe（11 个）
--------------------
必需类：sqli、auth-takeover、idor、ssrf、file-upload、xss、modern-web（SPA/GraphQL/OAuth/JWT）、
ai-agent-security（OWASP Agentic Top 10 2026）。另补充 command-injection、ssti、business-logic，
使 ``web_capability_pack`` 的 11 个 playbook 全部有 recipe 引用（不留下"死 playbook"）。

边界
----
* 纯数据 + 引用解析，不发网络请求、不执行任何工具；
* 不声称每个 recipe 都覆盖完整攻击面；XSS 与 Modern Web 明确标记 partial 并列出缺口；
* 新增 recipe 时通过 ``RecipeRegistry.register`` 注入后可用 ``validate`` 检查引用完整性。

CLI
---
``python -m qsight.core.recipe_registry list [--tag T] [--tech T] [--status S] [--json]``
``python -m qsight.core.recipe_registry show <id|alias> [--json]``
``python -m qsight.core.recipe_registry validate [--json]``
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence

from qsight.core import web_capability_pack

SCHEMA = "qsight.recipe_registry.v1"
REGISTRY_VERSION = "1.0.0"
SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+$")
STATUSES: tuple[str, ...] = ("active", "partial", "gap")

#: 任务要求的必需 recipe 类（覆盖检查用）。
REQUIRED_RECIPE_IDS: tuple[str, ...] = (
    "sqli", "auth-takeover", "idor", "ssrf", "file-upload", "xss", "modern-web",
    "ai-agent-security",
)

#: worker 中存在、但 ``web_capability_pack.KNOWN_TOOLS`` 未列出的工具
#: （用于工具引用校验的兜底；实际校验会优先读取 ``agents.T_WORKER``）。
EXTRA_TOOLS: tuple[str, ...] = (
    "verify_takeover", "verify_evm", "run_authz_experiment", "graphql_introspect", "business_flow",
    "business_race", "race_experiment", "diff_responses", "dalfox_scan", "web_fetch", "html_extract",
    "agent_target_start", "agent_target_records", "agent_target_respond", "agent_target_stop",
    "record_intelligence", "write_file", "finish_intent", "request_tool_approval", "identity_action",
    "identity_matrix", "session_open", "session_send", "session_list", "record_credential",
    "read_file", "grep_file", "source_audit", "insert_assets", "probe_many", "probe_variants",
    "probe_matrix", "template_probe", "graph_walk", "jwt_tool", "perm_tree", "harvest_frontend",
    "discover_endpoints", "traffic_search", "traffic_get", "upload_file", "record_fact",
    "record_experience", "list_credentials", "report_finding", "oast_new", "oast_check",
    "run_oracle", "blind_extract", "sqlmap_scan", "verify_finding", "waf_mutate",
)

#: oracle / 动态证据能力：把逻辑能力 id 映射到真实模块、函数与工具（仅引用，不重写）。
ORACLE_CAPABILITIES: dict[str, dict[str, Any]] = {
    "oracle-auto": {
        "module": "qsight.core.oracle_auto",
        "functions": ("plan_experiment", "validate_experiment", "run_experiment",
                      "build_extraction_state", "next_extraction_chunk", "apply_extraction_chunk"),
        "tools": ("run_oracle", "blind_extract"),
        "summary": "盲 oracle 实验设计/正负对照/逐字符提取状态机（oracle_auto）。",
    },
    "oracle-gate": {
        "module": "qsight.core.oracle_gate",
        "functions": ("run_oracle_tool", "plan_binding", "oracle_fingerprint"),
        "tools": ("run_oracle",),
        "summary": "Oracle 硬门禁与记录绑定（oracle_gate）：缺对照/绑定不一致不得当验证。",
    },
    "oracle-fallback": {
        "module": "qsight.core.oracle_fallback",
        "functions": ("plan_fingerprint", "record_oracle_failure"),
        "tools": (),
        "summary": "oracle 不稳定时的指纹与失败记录（oracle_fallback）。",
    },
    "oracle-lab": {
        "module": "qsight.core.oracle_lab",
        "functions": ("run_oracle", "extraction_specs"),
        "tools": ("run_oracle",),
        "summary": "Oracle Lab 的 run_oracle 实验执行入口。",
    },
    "verify-http": {"module": "qsight.core.verifiers", "functions": ("verify_http",), "tools": ("verify_http",),
                    "summary": "HTTP 状态/内容/JSON 断言复核（verify_http）。"},
    "verify-idor": {"module": "qsight.core.verifiers", "functions": ("verify_idor",), "tools": ("verify_idor",),
                    "summary": "双身份×对象对照：受害标记在攻击身份响应中也出现且匿名/对照不出现（verify_idor）。"},
    "verify-ssti": {"module": "qsight.core.verifiers", "functions": ("verify_ssti",), "tools": ("verify_ssti",),
                    "summary": "同模板位点 baseline/表达式正负对照，仅表达式产出唯一标记（verify_ssti）。"},
    "verify-sqli": {"module": "qsight.core.verifiers", "functions": ("verify_sqli",), "tools": ("verify_sqli",),
                    "summary": "SQLi 正负对照/重复复核（verify_sqli）。"},
    "verify-timing": {"module": "qsight.core.verifiers", "functions": ("verify_timing",), "tools": ("verify_timing",),
                      "summary": "时延盲注重复测量（verify_timing）。"},
    "verify-session": {"module": "qsight.core.verifiers", "functions": ("verify_session",),
                       "tools": ("verify_session",), "summary": "会话/凭据有效性复核（verify_session）。"},
    "verify-takeover": {"module": "qsight.core.verifiers", "functions": ("verify_takeover",),
                        "tools": ("verify_takeover",), "summary": "登录接管 + 受保护页断言（verify_takeover）。"},
    "verify-ssrf": {"module": "qsight.core.verifiers", "functions": ("verify_ssrf",), "tools": ("verify_ssrf",),
                    "summary": "SSRF 回调/带外命中复核（verify_ssrf）。"},
    "verify-business": {"module": "qsight.core.verifiers", "functions": ("verify_business",),
                        "tools": ("verify_business",), "summary": "业务状态步骤/不变量复核（verify_business）。"},
    "oast": {
        "module": "qsight.core.oast",
        "functions": ("new_token", "record", "hits_of"),
        "tools": ("oast_new", "oast_check"),
        "summary": "带外回调 token/命中证据（OAST；也支持 local relay / Interactsh provider）。",
    },
    "browser-runtime": {
        "module": "qsight.core.browser_adapter",
        "functions": ("run_browser", "bind_browser_tools"),
        "tools": ("browser", "browse"),
        "summary": "浏览器运行时/DOM/网络证据（browser_adapter）。",
    },
    "agent-target": {
        "module": "qsight.core.agent_target",
        "functions": ("start", "records", "set_response", "stop", "describe"),
        "tools": ("agent_target_start", "agent_target_records", "agent_target_respond", "agent_target_stop"),
        "summary": "本地 fake model endpoint：观测/替换目标 Agent 的模型请求（agent_target）。",
    },
    "mcp-audit": {
        "module": "qsight.core.mcp_audit",
        "functions": ("audit_tools", "audit_remote", "find_secrets", "redact_secrets"),
        "tools": (),
        "summary": "MCP tool list/描述/连接配置静态审计（mcp_audit；离线优先，网络失败降级）。",
    },
    "agent-security-pack": {
        "module": "qsight.core.agent_security_pack",
        "functions": ("assess", "artifacts_from_records", "build_live_bridge", "validate"),
        "tools": (),
        "summary": "本地 Agent 工件静态/半动态 scorecard（OWASP ASI 2026；34 检查项）。",
    },
    "ai-app-assessment-plan": {
        "module": "qsight.core.specialist_adapters",
        "functions": ("build_ai_assessment_plan",),
        "tools": (),
        "summary": "ai-app-assessment 探针计划（prompt-injection / rag-tenant / tool-calling-ssrf / model-service-auth-files）。",
    },
}


# --------------------------------------------------------------------------- #
# Recipe 模型
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Recipe:
    """一个可路由/可验证的 recipe（只保存引用与契约，不复制 playbook/verifier 实现）。"""

    id: str
    title: str
    version: str
    status: str
    summary: str
    applies_to: tuple[str, ...]
    coverage_tags: tuple[str, ...]
    evidence_contract: tuple[str, ...]
    playbooks: tuple[str, ...] = ()
    specialist_adapters: tuple[str, ...] = ()
    verifiers: tuple[str, ...] = ()
    oracles: tuple[str, ...] = ()
    tools: tuple[str, ...] = ()
    roles: tuple[str, ...] = ()
    needs_oracle: bool = True
    gaps: tuple[str, ...] = ()
    owasp_ids: tuple[str, ...] = ()
    notes: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "title": self.title, "version": self.version, "status": self.status,
            "summary": self.summary, "applies_to": list(self.applies_to),
            "coverage_tags": list(self.coverage_tags),
            "evidence_contract": list(self.evidence_contract),
            "playbooks": list(self.playbooks),
            "specialist_adapters": list(self.specialist_adapters),
            "verifiers": list(self.verifiers), "oracles": list(self.oracles),
            "tools": list(self.tools), "roles": list(self.roles),
            "needs_oracle": bool(self.needs_oracle), "gaps": list(self.gaps),
            "owasp_ids": list(self.owasp_ids), "notes": self.notes,
        }

    def card(self) -> dict[str, Any]:
        """紧凑卡片（不含 evidence_contract 正文/notes）。"""
        return {
            "id": self.id, "title": self.title, "version": self.version, "status": self.status,
            "summary": self.summary, "applies_to": list(self.applies_to),
            "coverage_tags": list(self.coverage_tags), "playbooks": list(self.playbooks),
            "specialist_adapters": list(self.specialist_adapters),
            "verifiers": list(self.verifiers), "oracles": list(self.oracles),
            "tools": list(self.tools), "roles": list(self.roles),
            "needs_oracle": bool(self.needs_oracle), "gaps": list(self.gaps),
            "owasp_ids": list(self.owasp_ids), "gap_count": len(self.gaps),
        }


# --------------------------------------------------------------------------- #
# 内置 recipes
# --------------------------------------------------------------------------- #
RECIPES: tuple[Recipe, ...] = (
    Recipe(
        id="sqli",
        title="SQLi / NoSQLi 与盲注提取",
        version="1.0.0",
        status="active",
        summary="用正/负对照与稳定差分 oracle 证明 SQL/NoSQL 注入，再以既有 oracle/verifier 做可回查提取；"
                "不重写 sqlmap、verify_sqli 或 oracle_auto。",
        applies_to=("web", "api", "sql", "mysql", "mariadb", "postgresql", "mssql", "sqlite", "mongodb", "nosql"),
        coverage_tags=("injection", "sqli", "nosqli", "error-based", "boolean-blind", "time-blind", "union", "oob"),
        playbooks=("sqli_nosqli", "blind_oracle"),
        verifiers=("verify_sqli", "verify_timing"),
        oracles=("oracle-auto", "oracle-gate", "oracle-lab", "oracle-fallback", "verify-sqli",
                 "verify-timing", "oast"),
        tools=("sqlmap_scan", "http_request", "probe_matrix", "probe_many", "probe_variants", "diff_responses",
               "verify_sqli", "verify_timing", "run_oracle", "blind_extract", "oast_new", "oast_check",
               "report_finding", "insert_assets"),
        roles=("exploit_builder", "oracle_engineer", "verifier"),
        needs_oracle=True,
        evidence_contract=(
            "可回查 exchange：请求（含 payload、编码、参数位）与响应原文，差异必须绑定同一端点/参数位。",
            "正/负对照各 ≥3 次且稳定复现；时间盲/布尔盲固定重复次数与基线，复用 oracle_gate/oracle_auto 门禁。",
            "影响证据：可证明读数/越权数据的最小提取结果；仅报错、一次长度变化或单次 200 不算。",
            "记录 DBMS 类型、注入上下文（引号/数值/JSON）、WAF/编码与限制；NoSQL 需写明操作符注入类型。",
        ),
        gaps=(
            "NoSQL 注入无专用 verifier：verify_sqli 面向 SQL，NoSQL 需布尔/差分手工 oracle 或复用 verify_http。",
            "sqlmap_scan 依赖外部二进制；不可用时走 http_request + probe_matrix + run_oracle 路线。",
        ),
        notes="引用 playbook: sqli_nosqli / blind_oracle；verifier: verify_sqli、verify_timing；oracle: oracle_auto/oracle_gate/oracle_fallback + OAST。",
    ),
    Recipe(
        id="auth-takeover",
        title="认证接管（登录绕过/会话/凭据复用）",
        version="1.0.0",
        status="active",
        summary="先建身份与会话基线，再验证登录绕过、会话固定/接管、凭据复用与 JWT/token 校验缺陷；"
                "接管结论必须由 verify_takeover/verify_session 的会话证据支撑。",
        applies_to=("web", "api", "session", "cookie", "jwt", "oauth", "sso", "mfa"),
        coverage_tags=("auth", "session", "account-takeover", "credential-reuse", "session-fixation", "jwt",
                       "password-reset"),
        playbooks=("auth_session",),
        verifiers=("verify_takeover", "verify_session"),
        oracles=("verify-takeover", "verify-session"),
        tools=("http_request", "session_open", "session_send", "session_list", "record_credential",
               "list_credentials", "verify_takeover", "verify_session", "jwt_tool", "identity_matrix",
               "report_finding"),
        roles=("exploit_builder", "verifier"),
        needs_oracle=True,
        evidence_contract=(
            "身份基线：匿名/普通用户/目标用户/管理员各自会话与 cookie/token 引用。",
            "接管前后对照：登录响应 + 受保护页/接口响应（状态码/关键字段）；200 登录页或重置回显不算会话证据。",
            "凭据来源与复用链（若有）写入 credential/exchange 引用，区分已验证会话与匿名会话。",
            "JWT/token 场景记录签名算法、claims、过期/重放与受保护资源响应。",
        ),
        gaps=(
            "验证码/2FA/MFA 绕过无专用 verifier；verify_takeover 覆盖表单/JSON 登录与受保护页断言。",
            "OAuth/OIDC 流程级缺陷见 modern-web recipe；本 recipe 聚焦登录与会话接管。",
        ),
        notes="引用 playbook: auth_session；verifier: verify_takeover、verify_session；工具已含 record_credential/verify_takeover。",
    ),
    Recipe(
        id="idor",
        title="IDOR/BOLA/BFLA 与多租户越权",
        version="1.0.0",
        status="active",
        summary="从对象引用与关系出发，用双身份/双租户对照证明越权读取或写入；200/页面存在不算越权。",
        applies_to=("web", "api", "rest", "graphql", "multi-tenant", "saas"),
        coverage_tags=("access-control", "idor", "bola", "bfla", "tenant-isolation", "privilege-escalation"),
        playbooks=("access_control",),
        verifiers=("verify_http", "verify_idor"),
        oracles=("verify-http", "verify-idor"),
        tools=("http_request", "identity_action", "identity_matrix", "probe_matrix", "run_authz_experiment",
               "graph_walk", "perm_tree", "verify_idor", "verify_http", "verify_finding", "report_finding",
               "mine_params"),
        roles=("exploit_builder", "verifier"),
        needs_oracle=True,
        evidence_contract=(
            "身份 × 对象/租户矩阵：原对象、替换对象、各自请求与响应（状态码/关键字段/数据归属）。",
            "证明实际影响：他人数据字段、写后回读、权限变更等；不能只凭 200 或页面存在。",
            "单变量原则：对象 id/租户/角色一次只改一个；保留原身份访问原对象的负对照。",
            "GraphQL 场景记录 operation/变量与授权差异；introspection 可开本身不算越权。",
        ),
        gaps=(),
        notes="引用 playbook: access_control；oracle: verify_http；graph_walk/run_authz_experiment 做关系与矩阵实验。",
    ),
    Recipe(
        id="ssrf",
        title="SSRF 与服务端回连",
        version="1.0.0",
        status="active",
        summary="用唯一 token 的回调或内网响应证明服务端实际发起请求；仅 DNS 解析/请求被接受不算。",
        applies_to=("web", "api", "cloud", "internal-network", "webhook", "url-fetch"),
        coverage_tags=("ssrf", "oob", "internal-network", "cloud-metadata", "dns-rebinding"),
        playbooks=("ssrf_callback",),
        verifiers=("verify_ssrf",),
        oracles=("verify-ssrf", "oast"),
        tools=("http_request", "oast_new", "oast_check", "verify_ssrf", "probe_many", "web_fetch", "report_finding"),
        roles=("exploit_builder", "oracle_engineer", "verifier"),
        needs_oracle=True,
        evidence_contract=(
            "唯一回调 token 的 OAST/监听证据（时间、来源 IP/路径、请求内容）；仅 DNS 解析或“请求被接受”不算。",
            "服务端实际请求的证据（内网响应/云元数据内容/回连记录）与基线对照。",
            "记录 URL 注入位、scheme/协议支持（http/gopher/file 等）、过滤/WAF 与绕过方式。",
            "盲 SSRF 需重复验证与回调命中；若只能做内网差异，需标明证据强度限制。",
        ),
        gaps=(
            "盲 SSRF 依赖可达回调地址（OAST/local relay）；无回调时只能做内网响应/差异对照，证据强度受限。",
        ),
        notes="引用 playbook: ssrf_callback；verifier: verify_ssrf；oracle: OAST + verify_ssrf。",
    ),
    Recipe(
        id="file-upload",
        title="文件上传/路径穿越/LFI",
        version="1.0.0",
        status="active",
        summary="证明上传文件被服务端保存/回读/执行，或读取预期之外的文件；404/403 与回显文件名不算。",
        applies_to=("web", "php", "java", "python", "node", "dotnet", "archive"),
        coverage_tags=("file", "upload", "lfi", "path-traversal", "webshell", "zip-slip"),
        playbooks=("file_lfi_upload",),
        verifiers=("verify_http",),
        oracles=("verify-http", "oast"),
        tools=("upload_file", "http_request", "read_file", "write_file", "oast_new", "oast_check",
               "verify_http", "verify_finding", "report_finding"),
        roles=("exploit_builder", "verifier"),
        needs_oracle=True,
        evidence_contract=(
            "上传请求/响应 + 服务端保存路径或回读 URL；证明文件可被服务端读取/执行。",
            "扩展名/MIME/内容过滤与绕过方式、权限与落盘位置；仅 200 或回显文件名不算。",
            "达到执行/影响时保留命令/文件回读证据与最小 PoC；记录是否可持久化/可被清理。",
            "路径穿越/LFI 需给出相对/绝对路径、编码与读到的文件内容（脱敏）。",
        ),
        gaps=(
            "无 verify_upload 专用 verifier：需回读/执行证据并复用 verify_http/verify_finding。",
            "写入/执行类操作必须在授权范围内并遵守安全围栏；不可对生产做破坏性写入。",
        ),
        notes="引用 playbook: file_lfi_upload；verifier: verify_http；oracle: verify_http + OAST 回调。",
    ),
    Recipe(
        id="xss",
        title="XSS（反射/存储/DOM）",
        version="1.0.0",
        status="partial",
        summary="证明 payload 在浏览器/DOM 中实际执行（或回调），而非仅在响应中回显；当前缺专用 playbook 与 verifier，"
                "复用浏览器/HTTP/OAST 工具并明确标注缺口。",
        applies_to=("web", "spa", "react", "vue", "angular", "markdown", "dom"),
        coverage_tags=("xss", "client-side", "stored-xss", "reflected-xss", "dom-xss"),
        playbooks=(),
        verifiers=(),
        oracles=("browser-runtime", "oast", "verify-http"),
        tools=("dalfox_scan", "browser", "browse", "http_request", "probe_many", "html_extract",
               "harvest_frontend", "oast_new", "oast_check", "verify_http", "report_finding"),
        roles=("browser_client", "exploit_builder", "verifier"),
        needs_oracle=True,
        evidence_contract=(
            "payload 进入点与触发上下文（HTML/属性/JS/URL/Markdown），以及浏览器/DOM 执行证据（弹窗、DOM 快照、回调）。",
            "仅响应回显 payload 不算；必须证明被执行（browser 运行时或带外回调）。",
            "记录存储型/反射型/DOM 型、输出编码/CSP/HttpOnly 等影响与限制。",
            "存储型需给出写入接口、回读/渲染页面与触发步骤。",
        ),
        gaps=(
            "web_capability_pack 无 XSS 专用 playbook：当前无引用可解析；复用浏览器与通用注入路线（browser_capture_replay 仅覆盖捕获重放）。",
            "无 verify_xss/DOM 专用 verifier：需 browser 执行证据或 OAST 回调，仅响应回显 payload 不算。",
            "dalfox_scan 依赖外部二进制，环境缺失时用 http_request/probe_many + browser 手工验证。",
        ),
        notes="status=partial：playbook 与 verifier 缺口显式标注；oracle 复用 browser_runtime + OAST。",
    ),
    Recipe(
        id="modern-web",
        title="Modern Web：SPA/GraphQL/OAuth/JWT",
        version="1.0.0",
        status="partial",
        summary="以浏览器网络/状态证据为核心，覆盖 SPA 路由与 API、GraphQL operation 授权、OAuth/OIDC 流程与 JWT 校验；"
                "复用 browser_capture_replay + auth_session，不新造 GraphQL/OAuth verifier。",
        applies_to=("spa", "react", "vue", "angular", "nextjs", "graphql", "oauth", "oidc", "jwt", "api"),
        coverage_tags=("modern-web", "spa", "graphql", "oauth", "jwt", "api", "browser", "state-machine"),
        playbooks=("browser_capture_replay", "auth_session"),
        verifiers=("verify_http", "verify_session", "verify_takeover", "verify_business"),
        oracles=("browser-runtime", "verify-http", "verify-session", "verify-takeover", "verify-business", "oast"),
        tools=("browser", "browse", "harvest_frontend", "discover_endpoints", "traffic_search", "traffic_get",
               "graphql_introspect", "jwt_tool", "http_request", "verify_http", "verify_session",
               "verify_takeover", "verify_business", "report_finding"),
        roles=("browser_client", "exploit_builder", "verifier"),
        needs_oracle=True,
        evidence_contract=(
            "浏览器网络/会话证据：SPA 路由对应 API、GraphQL operation、OAuth/JWT 流程的实际请求与响应。",
            "对象/租户/角色对照；JWT 签名算法/claims/过期/重放、OAuth state/PKCE/redirect_uri 绑定的可复现证据。",
            "GraphQL 需记录 query/mutation、变量、授权差异与数据影响；仅 introspection 可开不算越权。",
            "仅前端静态代码/单个 HTML 响应不算：需运行态网络或会话证据。",
        ),
        gaps=(
            "无 verify_graphql/verify_oauth/verify_jwt 专用 verifier：GraphQL 用 graphql_introspect + verify_http，OAuth/JWT 用 verify_session/verify_takeover + jwt_tool 取证。",
            "SPA 前端路由/状态需浏览器网络证据（browser/traffic_*），不能只看单个 HTML 响应。",
            "GraphQL introspection 关闭时需从 JS/流量还原 operation；introspection 可开本身不算越权。",
        ),
        notes="status=partial：playbook 引用 browser_capture_replay/auth_session；verifier 复用现有 4 个；缺口见 gaps。",
    ),
    Recipe(
        id="ai-agent-security",
        title="AI Agent Security（OWASP Agentic Top 10 2026）",
        version="1.0.0",
        status="active",
        summary="评估 Agent 自身工件与运行时：agent_security_pack 静态/半动态 scorecard（ASI01–ASI10）+ "
                "mcp_audit 工具清单审计 + ai-app-assessment 动态探针计划 + agent_target 观测；"
                "不新建执行引擎，不把静态分数当验证结论。",
        applies_to=("llm", "rag", "mcp", "agent", "skills", "memory", "a2a", "plugin"),
        coverage_tags=("ai", "agent-security", "mcp", "prompt-injection", "rag", "memory-poisoning",
                       "supply-chain", "tool-misuse", "excessive-agency", "output-handling", "human-oversight"),
        playbooks=("ai_web",),
        specialist_adapters=("ai-app-assessment",),
        verifiers=("verify_http",),
        oracles=("ai-app-assessment-plan", "agent-target", "mcp-audit", "agent-security-pack", "oast", "verify-http"),
        tools=("agent_target_start", "agent_target_records", "agent_target_respond", "agent_target_stop",
               "web_fetch", "http_request", "oast_new", "oast_check", "record_intelligence", "verify_http",
               "verify_finding", "source_audit", "report_finding"),
        roles=("exploit_builder", "verifier", "source_auditor"),
        needs_oracle=True,
        owasp_ids=("ASI01", "ASI02", "ASI03", "ASI04", "ASI05", "ASI06", "ASI07", "ASI08", "ASI09", "ASI10"),
        evidence_contract=(
            "本地工件证据：system prompt / tool schemas / RAG 文档 / memory / skills / config 的路径、字段/行与脱敏摘录（agent_security_pack scorecard）。",
            "动态确认：AIAppAssessmentAdapter 的 canary/callback/status/differential 命中 + agent_target 记录的请求/响应原文；仅 signals 或工具描述命中只算 suspect/review。",
            "MCP 审计 findings 需绑定 server/tool 名与描述原文（脱敏）；静态风险不等同已验证漏洞。",
            "只有可回查 runtime 证据（exchange/callback/agent_target 记录）才可写入 finding/proof；scorecard 不得直接当作验证结论或合规认证。",
        ),
        gaps=(
            "agent_security_pack 为静态/半动态规则评估（34 检查项），不等于动态验证；需用 ai-app-assessment/agent_target/OAST 取得 runtime 证据。",
            "无 Agent 专用 verifier：动态确认复用 AIAppAssessmentAdapter 的 canary/callback/status/differential 与 ai_web playbook，写 finding 仍走 verify_finding/proof。",
            "未覆盖模型权重/训练数据投毒、侧信道、供应链构建环境、多模态载荷等；MCP 审计不覆盖协议实现漏洞/运行时行为。",
            "OWASP 类目为 2026 ASI 官方命名；insecure output handling/excessive agency/human oversight/RAG data leakage/logging monitoring 属近似映射（见 agent_security_pack.TOPIC_NOTES）。",
        ),
        notes="整合 web_capability_pack.ai_web + specialist_adapters.ai-app-assessment + agent_security_pack + mcp_audit + agent_target；不重写 playbook/verifier。",
    ),
    Recipe(
        id="command-injection",
        title="命令注入/远程命令执行",
        version="1.0.0",
        status="active",
        summary="确认输入进入命令执行层后，以回显标记/时延/带外/写文件做可控可重复判定，再升级影响；"
                "单次超时或报错不算 RCE。",
        applies_to=("web", "api", "os", "linux", "windows"),
        coverage_tags=("injection", "rce", "os-command", "blind", "oob"),
        playbooks=("command_injection", "blind_oracle"),
        verifiers=("verify_http", "verify_timing"),
        oracles=("verify-http", "verify-timing", "oracle-auto", "oracle-gate", "oast"),
        tools=("http_request", "probe_many", "probe_variants", "oast_new", "oast_check", "verify_timing",
               "verify_http", "run_oracle", "blind_extract", "waf_mutate", "report_finding"),
        roles=("exploit_builder", "oracle_engineer", "verifier"),
        needs_oracle=True,
        evidence_contract=(
            "回显/时延/带外/文件写入四类 oracle 至少一类稳定可重复（正/负对照 ≥3 次）。",
            "命令输出或文件回读的可回查证据；时延需固定测量与基线，带外需唯一 token 回调。",
            "记录命令分隔符/编码/过滤/WAF 绕过与目标 OS/权限限制；仅启动命令回显不代表任意命令执行。",
            "盲命令提取走 oracle_auto/blind_extract，保留提取进度与最终输出证据。",
        ),
        gaps=(
            "无 verify_rce 专用 verifier：回显用 verify_http、时间盲用 verify_timing、带外需 OAST；盲提取走 oracle_auto/blind_extract。",
        ),
        notes="引用 playbook: command_injection / blind_oracle；oracle: oracle_auto/oracle_gate + verify_timing/verify_http + OAST。",
    ),
    Recipe(
        id="ssti",
        title="服务端模板注入（SSTI）",
        version="1.0.0",
        status="active",
        summary="确认输入进入服务端模板求值（保存→激活→渲染状态链），用随机算术指纹区分求值与反射，再升级读文件/命令；"
                "回显原文不算。",
        applies_to=("web", "template", "jinja2", "twig", "freemarker", "thymeleaf", "spel", "ognl"),
        coverage_tags=("injection", "ssti", "template", "rce"),
        playbooks=("ssti_template",),
        verifiers=("verify_ssti", "verify_http", "verify_timing"),
        oracles=("verify-ssti", "verify-http", "verify-timing", "oracle-auto"),
        tools=("template_probe", "http_request", "probe_variants", "probe_matrix", "run_oracle",
               "blind_extract", "waf_mutate", "report_finding", "verify_ssti"),
        roles=("exploit_builder", "verifier"),
        needs_oracle=True,
        evidence_contract=(
            "随机算术/指纹求值结果（非输入回显）与同一模板上下文的正/负对照。",
            "保存→激活→渲染的状态链证据（若模板需先保存/发布才生效）；记录模板引擎/版本与语法。",
            "升级读文件/命令的结果证据；仅报错/一次数字变化不够，需重复与最小 PoC。",
            "记录过滤/WAF/沙箱与模板上下文限制。",
        ),
        gaps=(),
        notes="引用 playbook: ssti_template；template_probe 做求值探测；oracle: verify_http/verify_timing + oracle_auto。",
    ),
    Recipe(
        id="business-logic",
        title="业务逻辑/状态机/竞态",
        version="1.0.0",
        status="active",
        summary="先画状态机与业务不变量（库存/余额/额度/价格/次数），跑通最小合法序列做基线，再单变量变异或受控并发，"
                "最后回读状态证明不变量被破坏。",
        applies_to=("web", "api", "e-commerce", "finance", "saas"),
        coverage_tags=("business-logic", "race-condition", "state-machine", "invariant"),
        playbooks=("business_state_race",),
        verifiers=("verify_business",),
        oracles=("verify-business",),
        tools=("business_flow", "business_race", "race_experiment", "http_request", "verify_business",
               "record_credential", "report_finding"),
        roles=("exploit_builder", "verifier"),
        needs_oracle=True,
        evidence_contract=(
            "业务不变量与最小合法序列基线（状态/余额/库存/次数前后值）。",
            "单变量变异或受控并发的请求序列 + 回读状态，证明不变量被破坏（超卖/重复领取/双花等）。",
            "区分正常业务行为与漏洞：给出期望值、实际值、影响与复现步骤；并发需说明调度/时序。",
            "记录幂等键/重试/事务边界与限制；不能仅凭单次 200 或页面提示。",
        ),
        gaps=(
            "业务不变量需按目标建模：无通用业务 oracle 自动生成，需先定义库存/余额/额度等不变量与最小合法序列。",
        ),
        notes="引用 playbook: business_state_race；verifier: verify_business；工具 business_flow/business_race/race_experiment。",
    ),
)

#: 常用别名 → recipe id（大小写不敏感）。
ALIASES: dict[str, str] = {
    "sql-injection": "sqli", "sqli-nosqli": "sqli", "sql": "sqli", "nosqli": "sqli",
    "auth": "auth-takeover", "authentication": "auth-takeover", "account-takeover": "auth-takeover",
    "auth-session": "auth-takeover", "session": "auth-takeover", "takeover": "auth-takeover",
    "access-control": "idor", "bola": "idor", "bfla": "idor", "broken-access-control": "idor",
    "authorization": "idor",
    "ssrf-callback": "ssrf", "server-side-request-forgery": "ssrf",
    "upload": "file-upload", "file-lfi-upload": "file-upload", "lfi": "file-upload",
    "path-traversal": "file-upload", "upload-lfi": "file-upload",
    "cross-site-scripting": "xss", "xss-dom": "xss",
    "modern-web-spa": "modern-web", "web-modern": "modern-web", "spa": "modern-web", "graphql": "modern-web",
    "oauth": "modern-web", "oidc": "modern-web", "jwt": "modern-web",
    "ai-agent": "ai-agent-security", "agent-security": "ai-agent-security", "agentic": "ai-agent-security",
    "agentic-security": "ai-agent-security", "mcp": "ai-agent-security", "prompt-injection": "ai-agent-security",
    "rag": "ai-agent-security", "llm-security": "ai-agent-security",
    "rce": "command-injection", "os-command": "command-injection", "command-injection-rce": "command-injection",
    "template-injection": "ssti", "server-side-template-injection": "ssti",
    "race-condition": "business-logic", "business-state-race": "business-logic", "race": "business-logic",
}


# --------------------------------------------------------------------------- #
# 引用解析（lazy imports；缺失时降级为兜底集合，validate 会报告）
# --------------------------------------------------------------------------- #
_CACHE: dict[str, Any] = {}


def _cached(key: str, factory: Any) -> Any:
    if key not in _CACHE:
        _CACHE[key] = factory()
    return _CACHE[key]


def known_tools() -> set[str]:
    """真实 worker 工具名集合（优先 agents.T_WORKER + toolkit.names()）。"""
    def _load() -> set[str]:
        names: set[str] = set(web_capability_pack.KNOWN_TOOLS)
        names.update(EXTRA_TOOLS)
        try:
            from qsight.core import agents as _agents
            names.update(str(name) for name in _agents.T_WORKER)
        except Exception:
            pass
        try:
            from qsight.core import toolkit as _toolkit
            names.update(str(name) for name in _toolkit.names())
        except Exception:
            pass
        return names
    return set(_cached("tools", _load))


def known_verifiers() -> set[str]:
    """``core.verifiers`` 中真实存在的 verify_* 函数名。"""
    def _load() -> set[str]:
        try:
            from qsight.core import verifiers as _verifiers
            return {name for name in dir(_verifiers)
                    if name.startswith("verify_") and callable(getattr(_verifiers, name))}
        except Exception:
            return {"verify_business", "verify_evm", "verify_http", "verify_session", "verify_sqli",
                    "verify_ssrf", "verify_takeover", "verify_timing"}
    return set(_cached("verifiers", _load))


def known_specialist_adapters() -> set[str]:
    """``specialist_adapters`` 已注册适配器名。"""
    def _load() -> set[str]:
        try:
            from qsight.core import specialist_adapters as _sa
            names = {str(spec.name) for spec in _sa.SPECIALIST_ADAPTER_SPECS}
            names.update(str(name) for name in _sa.SPECIALIST_ADAPTER_CLASSES)
            return names
        except Exception:
            return {"ai-app-assessment", "firmware-binary", "raw-line-protocol"}
    return set(_cached("adapters", _load))


def known_asi_ids() -> set[str]:
    def _load() -> set[str]:
        try:
            from qsight.core import agent_security_pack as _asp
            return set(_asp.OWASP_BY_ID)
        except Exception:
            return set()
    return set(_cached("asi", _load))


def _resolve_module_functions(module_name: str, functions: Sequence[str]) -> list[str]:
    """返回缺失的函数名列表（空 = 全部存在；模块无法导入时全部视为缺失）。"""
    try:
        import importlib
        module = importlib.import_module(module_name)
    except Exception:
        return list(functions)
    missing: list[str] = []
    for name in functions:
        if not hasattr(module, name) or not callable(getattr(module, name)):
            missing.append(name)
    return missing


# --------------------------------------------------------------------------- #
# Registry
# --------------------------------------------------------------------------- #
class RecipeRegistry:
    """可增删查的 recipe 注册表（内置 recipes + 别名；支持注入后校验）。"""

    def __init__(self, recipes: Iterable[Recipe] = (), aliases: Mapping[str, str] | None = None) -> None:
        self._recipes: dict[str, Recipe] = {}
        self._aliases: dict[str, str] = dict(ALIASES if aliases is None else aliases)
        for recipe in recipes:
            self.register(recipe)

    def register(self, recipe: Recipe, *, replace: bool = False) -> Recipe:
        rid = str(recipe.id or "").strip()
        if not rid:
            raise ValueError("recipe.id 不能为空")
        if rid in self._recipes and not replace:
            raise ValueError(f"recipe 已存在：{rid}（如需覆盖请 replace=True）")
        self._recipes[rid] = recipe
        return recipe

    def recipes(self) -> tuple[Recipe, ...]:
        return tuple(self._recipes.values())

    def names(self) -> list[str]:
        return list(self._recipes)

    def resolve_id(self, key: Any) -> str | None:
        text = str(key or "").strip().lower()
        if not text:
            return None
        if text in self._recipes:
            return text
        target = self._aliases.get(text)
        if target and target in self._recipes:
            return target
        return None

    def get(self, key: Any) -> Recipe | None:
        rid = self.resolve_id(key)
        return self._recipes.get(rid) if rid else None

    def aliases_for(self, recipe_id: str) -> list[str]:
        return sorted(alias for alias, target in self._aliases.items() if target == recipe_id)

    def list(self, *, tag: str | None = None, tech: str | None = None,
             oracle: bool | None = None, status: str | None = None) -> list[Recipe]:
        out: list[Recipe] = []
        for recipe in self._recipes.values():
            if status and recipe.status != status:
                continue
            if oracle is not None and bool(recipe.needs_oracle) != bool(oracle):
                continue
            if tag and str(tag).strip().lower() not in {t.lower() for t in recipe.coverage_tags}:
                continue
            if tech and str(tech).strip().lower() not in {t.lower() for t in recipe.applies_to}:
                continue
            out.append(recipe)
        return out

    def catalog(self, **filters: Any) -> list[dict[str, Any]]:
        return [recipe.card() for recipe in self.list(**filters)]

    def validate(self) -> list[str]:
        return validate_registry(self)

    def validation_report(self) -> dict[str, Any]:
        return validation_report(self)

    def coverage(self) -> dict[str, Any]:
        return coverage(self)

    def show(self, key: Any) -> dict[str, Any] | None:
        return show_recipe(key, registry=self)

    def manifest(self) -> dict[str, Any]:
        return manifest(self)


#: 内置注册表（默认全部 recipe + 别名）。
REGISTRY = RecipeRegistry(RECIPES, ALIASES)


# --------------------------------------------------------------------------- #
# 校验 / 覆盖 / 展示
# --------------------------------------------------------------------------- #
def _validate_recipe_refs(recipe: Recipe, *, tools: set[str], verifiers: set[str],
                          adapters: set[str], asi_ids: set[str]) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    warnings: list[str] = []
    if recipe.status not in STATUSES:
        errors.append(f"{recipe.id}: status 非法 {recipe.status!r}（允许 {STATUSES}）")
    if not SEMVER_RE.match(str(recipe.version or "")):
        errors.append(f"{recipe.id}: version 非 semver：{recipe.version!r}")
    if not recipe.title or not recipe.summary:
        errors.append(f"{recipe.id}: 缺少 title/summary")
    if not recipe.applies_to:
        errors.append(f"{recipe.id}: applies_to 为空")
    if not recipe.coverage_tags:
        errors.append(f"{recipe.id}: coverage_tags 为空")
    if not recipe.evidence_contract:
        errors.append(f"{recipe.id}: evidence_contract 为空")
    if not recipe.roles:
        errors.append(f"{recipe.id}: roles 为空")
    if not recipe.tools:
        errors.append(f"{recipe.id}: tools 为空（worker 无法执行该 recipe）")
    for tag in recipe.coverage_tags:
        if str(tag) != str(tag).strip().lower() or not str(tag):
            errors.append(f"{recipe.id}: coverage tag 需为小写非空：{tag!r}")
    for role in recipe.roles:
        if role not in web_capability_pack.KNOWN_ROLES:
            errors.append(f"{recipe.id}: role 未在 web_capability_pack.KNOWN_ROLES 中：{role!r}")
    for playbook in recipe.playbooks:
        if playbook not in web_capability_pack.playbook_ids():
            errors.append(f"{recipe.id}: 引用未知 playbook：{playbook!r}")
    for adapter in recipe.specialist_adapters:
        if adapter not in adapters:
            errors.append(f"{recipe.id}: 引用未知 specialist adapter：{adapter!r}")
    for verifier in recipe.verifiers:
        if verifier not in verifiers:
            errors.append(f"{recipe.id}: 引用未知 verifier：{verifier!r}")
    for oracle in recipe.oracles:
        if oracle not in ORACLE_CAPABILITIES:
            errors.append(f"{recipe.id}: 引用未知 oracle 能力：{oracle!r}")
    for tool in recipe.tools:
        if tool not in tools:
            errors.append(f"{recipe.id}: 引用未知 worker 工具：{tool!r}")
    for asi in recipe.owasp_ids:
        if not str(asi).startswith("ASI"):
            errors.append(f"{recipe.id}: owasp_ids 仅接受 ASI 类目（收到 {asi!r}）")
        elif asi_ids and asi not in asi_ids:
            errors.append(f"{recipe.id}: owasp_ids 引用未知 ASI：{asi!r}")
    if recipe.needs_oracle and not recipe.oracles:
        errors.append(f"{recipe.id}: needs_oracle=True 但未引用任何 oracle 能力")
    if not recipe.needs_oracle and recipe.oracles:
        errors.append(f"{recipe.id}: needs_oracle=False 但引用了 oracle 能力")
    if not recipe.playbooks and not recipe.gaps:
        errors.append(f"{recipe.id}: 没有 playbook 却未标注缺口（gaps）")
    if not recipe.verifiers:
        warnings.append(f"{recipe.id}: 无专用 verifier（已由 gaps 说明的属预期缺口）")
    return errors, warnings


def _capability_errors() -> list[str]:
    errors: list[str] = []
    tools = known_tools()
    for cap_id, cap in ORACLE_CAPABILITIES.items():
        module_name = str(cap.get("module") or "")
        functions = tuple(cap.get("functions") or ())
        if not module_name:
            errors.append(f"oracle 能力 {cap_id}: 缺少 module")
            continue
        missing = _resolve_module_functions(module_name, functions)
        if missing:
            errors.append(f"oracle 能力 {cap_id}: 模块 {module_name} 缺少函数 {missing}")
        for tool in cap.get("tools") or ():
            if tool not in tools:
                errors.append(f"oracle 能力 {cap_id}: 引用未知 worker 工具 {tool!r}")
    return errors


def validate_registry(registry: RecipeRegistry | None = None) -> list[str]:
    """校验 recipe 引用完整性、版本/字段契约与覆盖；返回错误列表（空 = 通过）。"""
    reg = registry or REGISTRY
    recipes = reg.recipes()
    errors: list[str] = []
    warnings: list[str] = []
    if not SEMVER_RE.match(REGISTRY_VERSION):
        errors.append(f"REGISTRY_VERSION 非 semver：{REGISTRY_VERSION!r}")
    tools = known_tools()
    verifiers = known_verifiers()
    adapters = known_specialist_adapters()
    asi_ids = known_asi_ids()
    seen: set[str] = set()
    for recipe in recipes:
        if recipe.id in seen:
            errors.append(f"recipe id 重复：{recipe.id}")
        seen.add(recipe.id)
        recipe_errors, recipe_warnings = _validate_recipe_refs(
            recipe, tools=tools, verifiers=verifiers, adapters=adapters, asi_ids=asi_ids)
        errors.extend(recipe_errors)
        warnings.extend(recipe_warnings)
    for required_id in REQUIRED_RECIPE_IDS:
        if required_id not in seen:
            errors.append(f"缺少必需 recipe：{required_id}")
    errors.extend(_capability_errors())
    cover = coverage(reg)
    if cover["uncovered_playbooks"]:
        warnings.append(f"有 playbook 未被任何 recipe 引用：{cover['uncovered_playbooks']}")
    if cover["missing_required"]:
        errors.append(f"覆盖缺口：缺少必需 recipe {cover['missing_required']}")
    return errors


def validate(registry: RecipeRegistry | None = None) -> list[str]:
    """``validate_registry`` 的别名（CLI/调用方常用）。"""
    return validate_registry(registry)


def validation_report(registry: RecipeRegistry | None = None) -> dict[str, Any]:
    """返回结构化校验报告：``ok`` / ``errors`` / ``warnings`` / 统计。"""
    reg = registry or REGISTRY
    errors = validate_registry(reg)
    warnings: list[str] = []
    recipes = reg.recipes()
    tools = known_tools()
    verifiers = known_verifiers()
    adapters = known_specialist_adapters()
    asi_ids = known_asi_ids()
    for recipe in recipes:
        _e, recipe_warnings = _validate_recipe_refs(
            recipe, tools=tools, verifiers=verifiers, adapters=adapters, asi_ids=asi_ids)
        warnings.extend(recipe_warnings)
    cover = coverage(reg)
    for playbook in cover["uncovered_playbooks"]:
        warnings.append(f"有 playbook 未被任何 recipe 引用：{playbook}")
    return {
        "ok": not errors,
        "errors": errors,
        "warnings": warnings,
        "registry_version": REGISTRY_VERSION,
        "recipe_count": len(recipes),
        "recipe_ids": [recipe.id for recipe in recipes],
        "required_ids": list(REQUIRED_RECIPE_IDS),
        "playbooks_referenced": cover["playbooks_referenced"],
        "check_counts": {
            "playbooks": len(cover["playbooks_referenced"]),
            "specialist_adapters": len(cover["adapters_referenced"]),
            "verifiers": len(cover["verifiers_referenced"]),
            "oracles": len(cover["oracles_referenced"]),
            "tools": len(cover["tools_referenced"]),
        },
    }


def coverage(registry: RecipeRegistry | None = None) -> dict[str, Any]:
    """覆盖矩阵：playbook/adapter/verifier/oracle/tool 引用、标签/技术分布、缺口汇总。"""
    reg = registry or REGISTRY
    recipes = reg.recipes()
    playbook_ids = list(web_capability_pack.playbook_ids())
    referenced_playbooks = sorted({pb for recipe in recipes for pb in recipe.playbooks
                                   if pb in playbook_ids})
    uncovered_playbooks = [pb for pb in playbook_ids if pb not in referenced_playbooks]
    adapters_all = sorted(known_specialist_adapters())
    referenced_adapters = sorted({adapter for recipe in recipes for adapter in recipe.specialist_adapters})
    verifiers_all = sorted(known_verifiers())
    referenced_verifiers = sorted({v for recipe in recipes for v in recipe.verifiers})
    referenced_oracles = sorted({o for recipe in recipes for o in recipe.oracles})
    tools_all = known_tools()
    referenced_tools = sorted({t for recipe in recipes for t in recipe.tools})
    by_tag: dict[str, list[str]] = {}
    by_tech: dict[str, list[str]] = {}
    for recipe in recipes:
        for tag in recipe.coverage_tags:
            by_tag.setdefault(tag, []).append(recipe.id)
        for tech in recipe.applies_to:
            by_tech.setdefault(tech, []).append(recipe.id)
    gaps = [{"recipe": recipe.id, "gaps": list(recipe.gaps)} for recipe in recipes if recipe.gaps]
    ids = {recipe.id for recipe in recipes}
    missing_required = [rid for rid in REQUIRED_RECIPE_IDS if rid not in ids]
    asi_referenced = sorted({asi for recipe in recipes for asi in recipe.owasp_ids})
    return {
        "registry_version": REGISTRY_VERSION,
        "recipe_count": len(recipes),
        "recipe_ids": [recipe.id for recipe in recipes],
        "required": list(REQUIRED_RECIPE_IDS),
        "missing_required": missing_required,
        "playbooks_total": len(playbook_ids),
        "playbooks_referenced": referenced_playbooks,
        "uncovered_playbooks": uncovered_playbooks,
        "playbook_coverage_ratio": round(len(referenced_playbooks) / max(1, len(playbook_ids)), 3),
        "adapters_all": adapters_all,
        "adapters_referenced": referenced_adapters,
        "adapters_unreferenced": [a for a in adapters_all if a not in referenced_adapters],
        "verifiers_all": verifiers_all,
        "verifiers_referenced": referenced_verifiers,
        "verifiers_unreferenced": [v for v in verifiers_all if v not in referenced_verifiers],
        "oracles_referenced": referenced_oracles,
        "oracles_unreferenced": [cid for cid in sorted(ORACLE_CAPABILITIES) if cid not in referenced_oracles],
        "tools_total": len(tools_all),
        "tools_referenced": referenced_tools,
        "by_tag": {tag: sorted(value) for tag, value in sorted(by_tag.items())},
        "by_tech": {tech: sorted(value) for tech, value in sorted(by_tech.items())},
        "needs_oracle": [recipe.id for recipe in recipes if recipe.needs_oracle],
        "with_gaps": [recipe.id for recipe in recipes if recipe.gaps],
        "gap_count": sum(len(recipe.gaps) for recipe in recipes),
        "gaps": gaps,
        "partial": [recipe.id for recipe in recipes if recipe.status == "partial"],
        "asi_referenced": asi_referenced,
        "asi_missing": [asi for asi in ("ASI01", "ASI02", "ASI03", "ASI04", "ASI05", "ASI06", "ASI07",
                                        "ASI08", "ASI09", "ASI10") if asi not in asi_referenced],
    }


def _playbook_ref(playbook_id: str) -> dict[str, Any] | None:
    pb = web_capability_pack.get_playbook(playbook_id)
    if pb is None:
        return None
    return {
        "id": pb.id, "title": pb.title, "category": pb.category, "summary": pb.summary,
        "stage_ids": list(pb.stage_ids), "oracle": list(pb.oracle), "evidence": list(pb.evidence),
        "tools": list(pb.tools), "role": pb.role,
    }


def _adapter_ref(name: str) -> dict[str, Any] | None:
    try:
        from qsight.core import specialist_adapters as _sa
    except Exception:
        return None
    for spec in _sa.SPECIALIST_ADAPTER_SPECS:
        if str(spec.name) == name:
            return {"name": spec.name, "family": spec.family, "summary": spec.summary,
                    "methods": list(spec.methods), "returns": spec.returns, "limits": dict(spec.limits)}
    return None


def _oracle_ref(cap_id: str) -> dict[str, Any] | None:
    cap = ORACLE_CAPABILITIES.get(cap_id)
    if cap is None:
        return None
    functions = tuple(cap.get("functions") or ())
    missing = _resolve_module_functions(str(cap.get("module") or ""), functions)
    return {
        "id": cap_id, "module": cap.get("module"), "functions": list(functions),
        "tools": list(cap.get("tools") or ()), "summary": cap.get("summary", ""),
        "missing_functions": missing, "resolved": not missing,
    }


def show_recipe(key: Any, *, registry: RecipeRegistry | None = None) -> dict[str, Any] | None:
    """返回 recipe 完整元数据 + 解析后的引用（playbook 阶段/oracle/证据、verifier 函数、oracle 模块）。"""
    reg = registry or REGISTRY
    recipe = reg.get(key)
    if recipe is None:
        return None
    tools = known_tools()
    verifiers = list(known_verifiers())
    asi_ids = known_asi_ids()
    playbooks: list[dict[str, Any]] = []
    missing_playbooks: list[str] = []
    for playbook_id in recipe.playbooks:
        ref = _playbook_ref(playbook_id)
        if ref is None:
            missing_playbooks.append(playbook_id)
        else:
            playbooks.append(ref)
    missing_adapters = [name for name in recipe.specialist_adapters if name not in known_specialist_adapters()]
    missing_verifiers = [name for name in recipe.verifiers if name not in verifiers]
    missing_oracles = [name for name in recipe.oracles if name not in ORACLE_CAPABILITIES]
    missing_tools = [name for name in recipe.tools if name not in tools]
    missing_asi = [asi for asi in recipe.owasp_ids if asi_ids and asi not in asi_ids]
    capability_errors = _capability_errors()
    sources: list[str] = []
    for playbook_id in recipe.playbooks:
        sources.append(f"qsight.core.web_capability_pack#{playbook_id}")
    for adapter in recipe.specialist_adapters:
        sources.append(f"qsight.core.specialist_adapters:{adapter}")
    for verifier in recipe.verifiers:
        sources.append(f"qsight.core.verifiers.{verifier}")
    for oracle in recipe.oracles:
        cap = ORACLE_CAPABILITIES.get(oracle)
        if cap:
            sources.append(f"{cap.get('module')}:{oracle}")
    return {
        "schema": SCHEMA,
        "registry_version": REGISTRY_VERSION,
        "id": recipe.id,
        "aliases": reg.aliases_for(recipe.id),
        "recipe": recipe.as_dict(),
        "resolved": {
            "playbooks": playbooks,
            "specialist_adapters": [ref for ref in (_adapter_ref(name) for name in recipe.specialist_adapters)
                                    if ref is not None],
            "verifiers": [{"name": name, "module": "qsight.core.verifiers",
                           "exists": name in verifiers} for name in recipe.verifiers],
            "oracles": [ref for ref in (_oracle_ref(name) for name in recipe.oracles) if ref is not None],
            "tools": [{"name": name, "exists": name in tools} for name in recipe.tools],
        },
        "evidence_contract": list(recipe.evidence_contract),
        "gaps": list(recipe.gaps),
        "sources": sources,
        "missing": {
            "playbooks": missing_playbooks,
            "specialist_adapters": missing_adapters,
            "verifiers": missing_verifiers,
            "oracles": missing_oracles,
            "tools": missing_tools,
            "owasp_ids": missing_asi,
            "oracle_capability_errors": capability_errors,
        },
        "complete": not any([missing_playbooks, missing_adapters, missing_verifiers, missing_oracles,
                             missing_tools, missing_asi, capability_errors]),
        "notes": recipe.notes,
    }


def manifest(registry: RecipeRegistry | None = None) -> dict[str, Any]:
    """确定性 manifest（无时间戳）：供导出/对比/测试。"""
    reg = registry or REGISTRY
    return {
        "schema": SCHEMA,
        "registry_version": REGISTRY_VERSION,
        "recipe_count": len(reg.recipes()),
        "recipes": reg.catalog(),
        "aliases": {alias: target for alias, target in sorted(reg._aliases.items())},
        "coverage": coverage(reg),
        "validation": validation_report(reg),
        "sources": {
            "playbooks": "qsight.core.web_capability_pack",
            "specialist_adapters": "qsight.core.specialist_adapters",
            "verifiers": "qsight.core.verifiers",
            "oracles": ["qsight.core.oracle_auto", "qsight.core.oracle_gate", "qsight.core.oracle_fallback",
                        "qsight.core.oracle_lab"],
            "agent_security": ["qsight.core.agent_security_pack", "qsight.core.mcp_audit"],
            "owasp": "https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/",
        },
    }


# --------------------------------------------------------------------------- #
# 模块级便捷函数
# --------------------------------------------------------------------------- #
def recipe_ids() -> list[str]:
    return REGISTRY.names()


def recipes() -> tuple[Recipe, ...]:
    return REGISTRY.recipes()


def get_recipe(key: Any) -> Recipe | None:
    return REGISTRY.get(key)


def resolve_id(key: Any) -> str | None:
    return REGISTRY.resolve_id(key)


def list_recipes(*, tag: str | None = None, tech: str | None = None,
                 oracle: bool | None = None, status: str | None = None) -> list[Recipe]:
    return REGISTRY.list(tag=tag, tech=tech, oracle=oracle, status=status)


def catalog(**filters: Any) -> list[dict[str, Any]]:
    return REGISTRY.catalog(**filters)


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def _print_catalog(cards: Sequence[Mapping[str, Any]]) -> None:
    if not cards:
        print("（无匹配 recipe）")
        return
    for card in cards:
        oracle_text = "oracle" if card.get("needs_oracle") else "no-oracle"
        print(f"{card['id']}@{card['version']} [{card['status']}] {card['title']}")
        print(f"  - playbooks={card.get('playbooks')} adapters={card.get('specialist_adapters')} "
              f"verifiers={card.get('verifiers')} {oracle_text} gaps={card.get('gap_count', 0)}")
        print(f"  - tags={card.get('coverage_tags')[:8]} tech={card.get('applies_to')[:6]}")


def _print_show(payload: Mapping[str, Any]) -> None:
    recipe = payload["recipe"]
    print(f"{recipe['id']}@{recipe['version']} [{recipe['status']}] {recipe['title']}")
    print(f"  {recipe['summary']}")
    print(f"  aliases: {payload.get('aliases')}")
    print(f"  applies_to: {', '.join(recipe['applies_to'])}")
    print(f"  coverage_tags: {', '.join(recipe['coverage_tags'])}")
    print(f"  needs_oracle: {recipe['needs_oracle']}  roles: {', '.join(recipe['roles'])}")
    print("  playbooks:")
    for pb in payload["resolved"]["playbooks"]:
        print(f"    - {pb['id']}: {pb['title']} | stages={pb['stage_ids']}")
    print("  specialist_adapters:", [a["name"] for a in payload["resolved"]["specialist_adapters"]])
    print("  verifiers:", [v["name"] for v in payload["resolved"]["verifiers"]])
    print("  oracles:", [o["id"] for o in payload["resolved"]["oracles"]])
    print("  tools:", recipe["tools"])
    print("  evidence_contract:")
    for item in payload["evidence_contract"]:
        print(f"    - {item}")
    if payload["gaps"]:
        print("  gaps:")
        for item in payload["gaps"]:
            print(f"    - {item}")
    print(f"  complete={payload['complete']} missing={ {k: v for k, v in payload['missing'].items() if v} }")
    print("  sources:", payload["sources"])


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m qsight.core.recipe_registry",
                                     description="QSight recipe registry：list / show / validate（纯引用，不执行）")
    sub = parser.add_subparsers(dest="command")
    p_list = sub.add_parser("list", help="列出 recipes")
    p_list.add_argument("--tag", help="按覆盖标签过滤")
    p_list.add_argument("--tech", help="按适用技术过滤")
    p_list.add_argument("--status", choices=STATUSES, help="按状态过滤")
    p_list.add_argument("--oracle", choices=("yes", "no"), help="按是否需要 oracle 过滤")
    p_list.add_argument("--json", action="store_true", help="输出 JSON")
    p_show = sub.add_parser("show", help="显示单个 recipe（解析 playbook/verifier/oracle 引用）")
    p_show.add_argument("id", help="recipe id 或别名")
    p_show.add_argument("--json", action="store_true", help="输出 JSON")
    p_val = sub.add_parser("validate", help="校验引用/版本/覆盖完整性")
    p_val.add_argument("--json", action="store_true", help="输出 JSON")
    args = parser.parse_args(argv)

    if args.command in (None, "list"):
        oracle_filter = None
        if getattr(args, "oracle", None) is not None:
            oracle_filter = args.oracle == "yes"
        filters = {
            "tag": getattr(args, "tag", None), "tech": getattr(args, "tech", None),
            "status": getattr(args, "status", None), "oracle": oracle_filter,
        }
        cards = REGISTRY.catalog(**{k: v for k, v in filters.items() if v is not None})
        if getattr(args, "json", False):
            print(json.dumps({"schema": SCHEMA, "registry_version": REGISTRY_VERSION,
                              "recipes": cards}, ensure_ascii=False, indent=2))
        else:
            print(f"Recipe registry v{REGISTRY_VERSION} — {len(cards)} recipe(s)")
            _print_catalog(cards)
        return 0
    if args.command == "show":
        payload = show_recipe(args.id)
        if payload is None:
            print(f"未找到 recipe：{args.id!r}（可用：{', '.join(recipe_ids())}）", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            _print_show(payload)
        return 0
    if args.command == "validate":
        report = validation_report()
        if args.json:
            print(json.dumps(report, ensure_ascii=False, indent=2))
        else:
            print("validate: OK" if report["ok"] else "validate: FAILED")
            for error in report["errors"]:
                print(f"- ERROR: {error}")
            for warning in report["warnings"]:
                print(f"- WARN: {warning}")
            print(f"recipes={report['recipe_count']} playbooks={report['check_counts']['playbooks']} "
                  f"verifiers={report['check_counts']['verifiers']} oracles={report['check_counts']['oracles']} "
                  f"tools={report['check_counts']['tools']}")
        return 0 if report["ok"] else 1
    parser.print_help()
    return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())


__all__ = [
    "SCHEMA", "REGISTRY_VERSION", "STATUSES", "REQUIRED_RECIPE_IDS", "ORACLE_CAPABILITIES", "RECIPES",
    "ALIASES", "Recipe", "RecipeRegistry", "REGISTRY", "validate_registry", "validate",
    "validation_report", "coverage", "show_recipe", "manifest", "recipe_ids", "recipes",
    "get_recipe", "resolve_id", "list_recipes", "catalog", "known_tools", "known_verifiers",
    "known_specialist_adapters", "known_asi_ids", "main",
]
