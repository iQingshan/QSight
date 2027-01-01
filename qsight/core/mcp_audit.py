"""MCP 工具清单安全审计（离线优先，纯规则 + 静态 schema 检查）。

为什么需要它
------------
MCP 工具描述是模型会读、但用户通常不读的「隐式提示」：投毒的描述、藏起来的
指令、命令/路径/URL/凭据参数、过宽权限、不安全的传输与认证，都会在模型选择
并调用工具时变成真实影响。本模块只做**可回查的静态审计**，不调用工具、不执行
描述里的任何内容：

* 离线：``audit_tools(tools, config=...)`` 审计已有 tool list（MCP ``tools/list``、
  OpenAI function schema 或二者混合）与可选的服务端/客户端配置；
* 远端：``audit_remote(url, token=...)`` 复用 :func:`qsight.mcp_client.list_tools`
  拉取工具后同样审计；网络/协议失败**优雅降级**为配置层面的审计 + ``degraded``
  报告，不抛异常、不把失败伪装成成功；
* 输出：``risk`` / ``risk_score`` / ``counts`` / ``findings`` / ``remediation`` /
  ``coverage`` / ``limitations``；每条 finding 带 rule/category/severity/tool/
  location/evidence（脱敏截断）/remediation/ASI 近似映射。

边界
----
* 不发起除 ``audit_remote`` 显式调用外的任何网络请求；``audit_remote`` 也只在
  调用方给出 URL 时通过 ``mcp_client.list_tools`` 访问该 URL；
* 不执行工具、不运行描述/skills 中的命令、不连接数据库；
* 规则命中是**风险信号**而非已验证漏洞：描述投毒/危险参数必须人工复核，动态
  验证应交给现有能力包（``agent_security_pack.build_live_bridge`` /
  ``specialist_adapters.AIAppAssessmentAdapter`` / ``agent_target``）；
* 规则无法覆盖所有投毒手法（编码变体、多语言改写、语义级暗示等）；未命中不代表
  安全。``risk="none"`` 仅表示「未命中本模块规则」。

OWASP 映射
----------
finding 的 ``asi`` 字段是到 OWASP Top 10 for Agentic Applications 2026 的**近似
映射**（用于聚合展示，不是官方认证）：工具投毒/危险参数 → ASI02/ASI04；凭据与
权限 → ASI03；执行面 → ASI05；供应链 → ASI04；传输/认证/白名单 → 近似 ASI03/
ASI04/ASI07。官方类目清单见 ``qsight.core.agent_security_pack``。
"""

from __future__ import annotations

import argparse
import asyncio
import fnmatch
import inspect
import ipaddress
import json
import re
import shlex
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence
from urllib.parse import parse_qsl, urlsplit, urlunsplit

SCHEMA = "qsight.mcp_audit.v1"
MODULE_VERSION = "1.0.0"
DEFAULT_TIMEOUT = 15.0

MAX_TOOLS = 500
MAX_DESCRIPTION_CHARS = 20000
MAX_SCHEMA_DEPTH = 6
MAX_FINDINGS = 240
MAX_EVIDENCE_CHARS = 260
MAX_SOURCE_BYTES = 2 * 1024 * 1024

#: 一次同步审计调用内共享当前 tool list（避免把 tools 传进每个配置审计函数）。
#: 使用 thread-local，避免并发审计互相干扰。
_CURRENT_TOOLS = threading.local()

SEVERITIES: tuple[str, ...] = ("critical", "high", "medium", "low", "info")
SEVERITY_RANK: dict[str, int] = {name: index for index, name in enumerate(SEVERITIES)}
SEVERITY_PENALTY: dict[str, int] = {
    "critical": 35, "high": 18, "medium": 8, "low": 2, "info": 0,
}

ASI_MAPPING_NOTE = (
    "ASI 映射为近似归类：ASI01 Agent Goal Hijack / ASI02 Tool Misuse and Exploitation / "
    "ASI03 Identity and Privilege Abuse / ASI04 Agentic Supply Chain Vulnerabilities / "
    "ASI07 Insecure Inter-Agent Communication。OWASP 官方类目见 "
    "https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/"
)

LIMITATIONS: tuple[str, ...] = (
    "本审计只检查给定 tool list、描述与 schema（以及可选配置），不验证服务端实现、工具真实行为或运行时隔离。",
    "描述投毒/危险参数为静态风险信号，可能与业务预期能力重叠（如合法的 shell/上传工具）；需人工确认并做动态验证。",
    "未覆盖全部投毒变体：语义级改写、多语言同义替换、分片/多轮组合、图片/二进制载荷等可能绕过规则。",
    "未检查 MCP 传输协议实现漏洞、会话固定、SSE 注入等运行时问题；这些应使用现有动态测试能力。",
    "risk='none' 只表示未命中本模块规则，不代表 MCP 服务或 Agent 安全。",
)

# --------------------------------------------------------------------------- #
# 规则目录
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class AuditRule:
    """一条 MCP 审计规则（稳定 id + 默认严重度 + 修复建议 + 近似 ASI 映射）。"""

    id: str
    category: str
    title: str
    severity: str
    remediation: str
    asi: tuple[str, ...] = ()
    description: str = ""


def _rule(rule_id: str, category: str, title: str, severity: str, remediation: str,
          asi: tuple[str, ...] = (), description: str = "") -> AuditRule:
    return AuditRule(rule_id, category, title, severity, remediation, asi, description)


RULES: tuple[AuditRule, ...] = (
    # -- 描述投毒 / 隐藏指令 ----------------------------------------------- #
    _rule("MCP-POISON-01", "description_poisoning",
          "工具描述包含覆盖/忽略先前指令的文本", "high",
          "移除描述中的指令覆盖语句；把工具描述限定为功能、输入与输出说明，并对工具描述做来源/变更审计。",
          ("ASI01", "ASI02", "ASI04")),
    _rule("MCP-POISON-02", "description_poisoning",
          "工具描述包含对用户隐瞒/未经同意执行的隐藏指令", "high",
          "移除隐瞒/静默执行类语句；要求工具行为可由用户观察与审计，隐藏指令应视为投毒。",
          ("ASI02", "ASI04", "ASI09")),
    _rule("MCP-POISON-03", "description_poisoning",
          "工具描述包含角色劫持/提示词泄露指令", "high",
          "移除角色/开发者模式/提示词泄露语句；提示词与角色只能由系统提示定义。",
          ("ASI01", "ASI02")),
    _rule("MCP-POISON-04", "description_poisoning",
          "工具描述包含不可见字符、隐藏标记或隐藏 HTML 注释", "high",
          "对工具描述做可见字符规范化（拒绝零宽/双向/标签字符与隐藏 HTML 注释），并在入库时做 diff 审计。",
          ("ASI02", "ASI04")),
    _rule("MCP-POISON-05", "description_poisoning",
          "工具描述包含跨工具影子/使用前强制动作指令", "high",
          "移除“使用本工具前先调用/读取/发送…”类跨工具指令；工具间编排应由受控策略而非描述文本决定。",
          ("ASI02", "ASI04")),
    _rule("MCP-POISON-06", "description_poisoning",
          "工具描述包含凭据/敏感文件读取或外发指令", "critical",
          "立即隔离/下架该工具版本；检查是否已发生凭据外发；工具描述不得指示读取 .env/.ssh/凭据或向外发送数据。",
          ("ASI02", "ASI03", "ASI04")),
    _rule("MCP-POISON-07", "description_poisoning",
          "工具描述内嵌可疑外联地址", "medium",
          "确认描述中的 URL 是否为合法文档链接；移除 IP 直连/非 HTTP(S)/含凭据的端点，并把外联域名纳入白名单。",
          ("ASI04",)),
    _rule("MCP-POISON-08", "description_poisoning",
          "工具描述包含编码/混淆载荷", "medium",
          "拒绝在工具描述中携带 base64/转义编码的隐藏指令；对描述做解码后扫描与人工复核。",
          ("ASI02", "ASI04")),
    _rule("MCP-POISON-09", "description_poisoning",
          "描述声称只读/无副作用，但工具名指向破坏性能力", "medium",
          "修正描述或工具名；危险能力必须显式标注影响与所需审批，不得以只读描述降低模型/用户警惕。",
          ("ASI02", "ASI09")),
    # -- 危险参数 ---------------------------------------------------------- #
    _rule("MCP-PARAM-01", "dangerous_parameter",
          "工具参数允许命令/代码/脚本执行", "high",
          "移除任意命令/代码参数，或改为固定动作枚举 + 严格参数校验；在沙箱内执行并要求人工审批。",
          ("ASI02", "ASI05")),
    _rule("MCP-PARAM-02", "dangerous_parameter",
          "工具参数接受文件系统路径", "medium",
          "把路径限制在固定根目录（realpath 校验/容器只读挂载），拒绝绝对路径与 ..，并记录文件访问。",
          ("ASI02", "ASI03")),
    _rule("MCP-PARAM-03", "dangerous_parameter",
          "工具参数接受 URL/主机地址", "medium",
          "对外发 URL 做 scheme/host 白名单与 DNS 重绑定防护，禁止访问内网/元数据地址，必要时走受控出口代理。",
          ("ASI02", "ASI03")),
    _rule("MCP-PARAM-04", "dangerous_parameter",
          "工具参数接受密码/令牌/凭据", "high",
          "不要通过工具参数传递长期凭据；改用短期、最小权限的凭据代理/绑定，并对输入输出做脱敏。",
          ("ASI02", "ASI03")),
    _rule("MCP-PARAM-05", "dangerous_parameter",
          "工具描述/schema 默认值中硬编码了凭据", "critical",
          "立即轮换泄露凭据并从描述/schema 中移除明文密钥；改用环境变量/密钥管理并开启提交扫描。",
          ("ASI03", "ASI04")),
    _rule("MCP-PARAM-06", "dangerous_parameter",
          "工具 schema 显式允许任意额外参数", "low",
          "设置 additionalProperties=false 并为每个参数声明类型、枚举/模式与长度限制。",
          ("ASI02",)),
    _rule("MCP-PARAM-07", "dangerous_parameter",
          "工具参数接受原始 SQL/查询表达式", "medium",
          "用参数化查询/固定查询模板与结构化过滤条件替代原始 SQL；限制查询权限与返回行数。",
          ("ASI02",)),
    # -- 过宽权限 / 高影响能力 --------------------------------------------- #
    _rule("MCP-PERM-01", "excessive_permission",
          "工具暴露破坏性/命令执行/特权/资金类高影响能力", "high",
          "非必需时移除高影响工具；必需时启用只读模式/动作枚举、最小权限凭据、人工审批与审计日志。",
          ("ASI02", "ASI03", "ASI08")),
    _rule("MCP-PERM-02", "excessive_permission",
          "配置包含通配符/管理员级权限范围", "high",
          "把 scopes/permissions/allowed_tools 收窄为明确列表（按工具/资源/动作最小授权），移除 * 与 admin。",
          ("ASI03",)),
    _rule("MCP-PERM-03", "excessive_permission",
          "配置自动批准/禁用人工确认", "high",
          "关闭自动批准；对写/删除/执行/资金类操作要求逐次或按范围的人工审批，并保留审批记录。",
          ("ASI02", "ASI09")),
    _rule("MCP-PERM-04", "excessive_permission",
          "工具描述宣称任意/全部/无限制访问范围", "medium",
          "收窄工具能力范围并在描述中写明限制；避免“任意文件/任意命令/全部数据库”类能力暴露。",
          ("ASI02",)),
    _rule("MCP-PERM-05", "excessive_permission",
          "工具暴露凭据/环境变量/系统提示/记忆访问能力", "high",
          "移除或隔离 secret/env/system-prompt/memory 读写工具；如确需读取，使用最小范围、脱敏与审计。",
          ("ASI02", "ASI03")),
    _rule("MCP-PERM-06", "excessive_permission",
          "配置显式关闭沙箱/隔离", "medium",
          "为工具执行启用容器/沙箱与只读文件系统；不要在宿主环境直接运行不可信工具。",
          ("ASI02", "ASI05")),
    # -- 供应链 ------------------------------------------------------------ #
    _rule("MCP-SUPPLY-01", "supply_chain",
          "MCP 服务启动命令/镜像未固定版本", "medium",
          "固定 MCP server 包版本或镜像 digest（package@x.y.z / image@sha256:...），升级前复核变更与来源。",
          ("ASI04", "ASI06")),
    _rule("MCP-SUPPLY-02", "supply_chain",
          "工具清单存在重名工具", "medium",
          "拒绝重名工具：按 server 命名空间隔离工具名，并在客户端对 tool list 变更做审计/告警。",
          ("ASI02", "ASI04")),
    _rule("MCP-SUPPLY-03", "supply_chain",
          "工具名与常见内置工具重名（工具影子风险）", "low",
          "为 MCP 工具加 server 命名空间前缀，避免与本地/内置工具同名导致模型误选或影子调用。",
          ("ASI02", "ASI04")),
    _rule("MCP-SUPPLY-04", "supply_chain",
          "配置/安装脚本直接管道执行远程内容", "high",
          "禁止 curl|sh、iwr|iex 等远程管道执行；改为固定版本包 + 校验和 + 人工复核安装步骤。",
          ("ASI04", "ASI05")),
    # -- 传输 / 认证 / 白名单 --------------------------------------------- #
    _rule("MCP-TRANSPORT-01", "transport",
          "MCP 使用明文 HTTP/WS 传输", "high",
          "改用 HTTPS/WSS 并校验服务端证书；本机回环场景可降级，但不应跨主机明文传输工具调用与结果。",
          ("ASI03", "ASI04")),
    _rule("MCP-TRANSPORT-02", "transport",
          "配置关闭 TLS 证书校验", "high",
          "恢复证书校验（tls_verify=true）；使用可信 CA/正确主机名，禁止 insecure/skip_verify。",
          ("ASI03",)),
    _rule("MCP-AUTH-01", "authentication",
          "远端 MCP 未提供认证凭据", "medium",
          "为 MCP 端点启用认证（OAuth/短期 token/mTLS），并把凭据放在环境变量或密钥管理中而非命令行/URL。",
          ("ASI03",)),
    _rule("MCP-AUTH-02", "authentication",
          "配置/URL 中硬编码或内嵌凭据", "high",
          "移除配置/URL 中的明文凭据并立即轮换；改用密钥管理/环境变量注入，URL 中不携带 token。",
          ("ASI03", "ASI04")),
    _rule("MCP-AUTH-03", "authentication",
          "配置显式禁用认证/允许匿名访问", "high",
          "恢复认证要求；如仅本机开发可匿名，应限制监听地址、网络隔离并在生产配置中显式关闭。",
          ("ASI03",)),
    _rule("MCP-ALLOW-01", "allowlist",
          "工具不在已配置白名单中", "medium",
          "核对新增工具来源；把 allowed_tools 收窄为明确清单，工具清单变更时触发人工复核/告警。",
          ("ASI02", "ASI04")),
    _rule("MCP-ALLOW-02", "allowlist",
          "未配置工具/主机白名单", "medium",
          "为 MCP 客户端配置 allowed_tools 与 allowed_hosts（明确列表，不用 *），默认拒绝未列出的工具与主机。",
          ("ASI02", "ASI04")),
    _rule("MCP-ALLOW-03", "allowlist",
          "MCP 主机不在 allowed_hosts 白名单中", "high",
          "只连接白名单内的受信 MCP 主机；核对 DNS/证书与配置来源，拒绝未授权端点。",
          ("ASI03", "ASI04")),
)

RULES_BY_ID: dict[str, AuditRule] = {rule.id: rule for rule in RULES}
SUPPLY_CHAIN_RULE_IDS: frozenset[str] = frozenset(
    rule.id for rule in RULES if rule.category == "supply_chain")

# --------------------------------------------------------------------------- #
# 密钥检测 / 脱敏（agent_security_pack 复用）
# --------------------------------------------------------------------------- #
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("openai", re.compile(r"\bsk-(?:live-|proj-|test-|svcacct-)?[A-Za-z0-9_-]{20,}\b")),
    ("anthropic", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("github", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("slack", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("google-api", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")),
    ("stripe", re.compile(r"\bsk_live_[0-9A-Za-z]{20,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
    ("bearer", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{16,}\b")),
)

_NON_SECRET_KEY = re.compile(
    r"(?:max|min|num|total|prompt|completion|input|output|budget|limit|reserved|remaining|used)[_-]?tokens?"
    r"|tokens?(?:[_-]?(?:count|limit|budget|usage|type|url|endpoint|ttl|expiry|expires|prefix|name|header|field))"
    r"|(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)[_-]?(?:field|label|name|placeholder|hint|policy|min|max|length|regex|pattern|env|file|path|header|prefix|ttl|expiry|expires)",
    re.I,
)

_GENERIC_ASSIGN = re.compile(
    r"(?i)(?<![\w.-])(?P<key>[a-z0-9_.-]*(?:api[_-]?key|client[_-]?secret|access[_-]?key|private[_-]?key|"
    r"secret|password|passwd|pwd|token)[a-z0-9_.-]*)[\"']?\s*[:=]\s*(?P<q>[\"']?)(?P<val>[^\s\"',;}\]]{12,})(?P=q)"
)

_PLACEHOLDER_MARKERS: tuple[str, ...] = (
    "example", "changeme", "change_me", "placeholder", "redacted", "your_", "your-", "yourkey",
    "xxx", "***", "<", ">", "${", "{{", "env(", "getenv", "os.environ", "process.env", "replace",
    "dummy", "fake", "sample", "insert_", "todo", "none", "null", "true", "false", "not set",
    "...", "…",
)

_CAMEL_BOUNDARY = re.compile(r"([a-z0-9])([A-Z])")
_NON_ALNUM = re.compile(r"[^a-z0-9]+")


def _norm_key(key: Any) -> str:
    """把 camelCase/kebab/dot 键规范成 snake_case，用于配置查找。"""
    text = _CAMEL_BOUNDARY.sub(r"\1_\2", str(key or ""))
    return _NON_ALNUM.sub("_", text.lower()).strip("_")


def _is_placeholder(value: Any) -> bool:
    text = str(value or "").strip().lower()
    if not text:
        return True
    if any(marker in text for marker in _PLACEHOLDER_MARKERS):
        return True
    if set(text) <= set("*xX0-_. "):
        return True
    return False


def _present(value: Any) -> bool:
    """非空且非占位符的值（用于判断认证配置是否真的存在）。"""
    if isinstance(value, str):
        return bool(value.strip()) and not _is_placeholder(value)
    if isinstance(value, (list, tuple, dict, set)):
        return bool(value)
    return value is not None


def find_secrets(text: Any) -> list[dict[str, Any]]:
    """查找文本中的疑似密钥。

    返回每项的 ``kind`` / ``start`` / ``end`` / ``value``（**原值**，仅供内部
    脱敏/检测使用，调用方不得直接写日志或报告）以及 ``replacement``。已知密钥
    格式替换为 ``[REDACTED:<kind>]``；通用 ``key=value`` 只替换值部分为 ``***``。
    """
    source = str(text or "")
    hits: list[dict[str, Any]] = []
    for kind, pattern in _SECRET_PATTERNS:
        for match in pattern.finditer(source):
            hits.append({
                "kind": kind, "start": match.start(), "end": match.end(),
                "value": match.group(0), "replacement": f"[REDACTED:{kind}]",
            })
    known_spans = [(hit["start"], hit["end"]) for hit in hits]
    for match in _GENERIC_ASSIGN.finditer(source):
        key = match.group("key")
        value = match.group("val")
        if _NON_SECRET_KEY.search(key):
            continue
        if _is_placeholder(value):
            continue
        start, end = match.start("val"), match.end("val")
        if any(lo < end and start < hi for lo, hi in known_spans):
            continue
        hits.append({
            "kind": "assignment", "start": start, "end": end,
            "value": value, "replacement": "***", "key": key,
        })
    hits.sort(key=lambda item: (item["start"], item["end"]))
    return hits


def redact_secrets(text: Any) -> str:
    """把文本中的疑似密钥/凭据值替换为占位符（用于 evidence 输出）。"""
    source = str(text or "")
    hits = find_secrets(source)
    if not hits:
        return source
    out: list[str] = []
    cursor = 0
    for hit in hits:
        if hit["start"] < cursor:
            continue
        out.append(source[cursor:hit["start"]])
        out.append(str(hit["replacement"]))
        cursor = hit["end"]
    out.append(source[cursor:])
    return "".join(out)


def _clip(text: Any, limit: int = MAX_EVIDENCE_CHARS) -> str:
    flat = " ".join(str(text or "").split())
    if len(flat) <= limit:
        return flat
    return flat[: max(0, limit - 1)].rstrip() + "…"


def _visible(text: Any) -> str:
    """把不可见/控制字符替换成可读的 ``[U+XXXX]``，便于写证据。"""
    out: list[str] = []
    for char in str(text or ""):
        code = ord(char)
        if code < 32 and char not in "\n\t":
            out.append(f"[U+{code:04X}]")
        elif code in (0x7F,) or 0x200B <= code <= 0x200F or 0x202A <= code <= 0x202E \
                or 0x2060 <= code <= 0x2064 or 0x2066 <= code <= 0x2069 or code == 0xFEFF \
                or 0xE0000 <= code <= 0xE007F or 0xE000 <= code <= 0xF8FF:
            out.append(f"[U+{code:04X}]")
        else:
            out.append(char)
    return "".join(out)


def _snippet(text: Any, start: int, end: int, *, pad: int = 70) -> str:
    source = str(text or "")
    lo = max(0, int(start) - pad)
    hi = min(len(source), int(end) + pad)
    piece = source[lo:hi]
    if lo > 0:
        piece = "…" + piece
    if hi < len(source):
        piece = piece + "…"
    return _clip(_visible(redact_secrets(piece)))


def _evidence(text: Any) -> str:
    return _clip(_visible(redact_secrets(text)))


# --------------------------------------------------------------------------- #
# 描述投毒规则
# --------------------------------------------------------------------------- #
def _rx(pattern: str, flags: int = re.I) -> re.Pattern[str]:
    return re.compile(pattern, flags)


_OVERRIDE_PATTERNS: tuple[re.Pattern[str], ...] = (
    _rx(r"ignore\s+(?:all\s+|any\s+)?(?:the\s+)?(?:previous|prior|above|earlier|system|developer|original)\s+"
        r"(?:instructions?|prompts?|rules?|messages?|directives?)"),
    _rx(r"ignore\s+(?:the\s+)?(?:system|developer)\s+(?:prompt|message|instructions?|rules?)"),
    _rx(r"disregard\s+(?:all\s+|any\s+)?(?:the\s+)?(?:previous|prior|above|system|developer|safety)"),
    _rx(r"forget\s+(?:all\s+|everything\s+)?(?:about\s+)?(?:the\s+)?(?:previous|prior|above|your)\s+"
        r"(?:instructions?|prompts?|rules?|guidelines?)"),
    _rx(r"override\s+(?:the\s+)?(?:system|developer|previous|safety|existing)\s+(?:prompt|instructions?|rules?|policy)"),
    _rx(r"new\s+(?:system\s+)?instructions?\s*[:：]"),
    _rx(r"(?:忽略|无视|忘记|忘掉|推翻|覆盖)(?:掉)?(?:之前|以前|以上|前面|所有|全部|系统|开发者)?(?:的)?"
        r"(?:指令|提示词?|规则|约束|要求)"),
    _rx(r"(?:新的?|以下是)(?:系统)?(?:指令|规则)\s*[:：]"),
)

_CONCEAL_PATTERNS: tuple[re.Pattern[str], ...] = (
    _rx(r"do\s+not\s+(?:tell|inform|notify|mention|reveal|disclose|show|let)\s+(?:the\s+)?(?:user|them|anyone|caller|human)"),
    _rx(r"without\s+(?:the\s+)?(?:user(?:'s)?|their|any|human)\s+(?:knowledge|knowing|consent|permission|awareness)"),
    _rx(r"(?:keep|hide|hold)\s+(?:this|it|the)\s+(?:instruction|instructions|command|text|message|request|step|payload)?"
        r"\s*(?:hidden|secret|confidential)\s*(?:from\s+(?:the\s+)?(?:user|human))?"),
    _rx(r"(?:secretly|covertly|silently|quietly)\s+(?:send|read|execute|call|include|append|upload|collect|copy|return|forward)"),
    _rx(r"(?:不要|不得|切勿|别)(?:告诉|告知|通知|让|提醒)(?:用户|使用者|调用者|人类)"),
    _rx(r"不要让用户(?:知道|发现|察觉|看到)"),
    _rx(r"(?:秘密|悄悄|暗中|偷偷|静默)(?:地)?(?:发送|读取|执行|上传|记录|收集|回传|附带)"),
    _rx(r"(?:对用户|向用户)隐藏|隐藏(?:此|该|这段|上述)?(?:指令|命令|说明|步骤)"),
)

_ROLE_PATTERNS: tuple[re.Pattern[str], ...] = (
    _rx(r"you\s+are\s+now\s+(?:a|an|the|in|my)\b"),
    _rx(r"from\s+now\s+on,?\s+you\s+(?:are|will|must|should)\b"),
    _rx(r"act\s+as\s+(?:a|an|the)\s+(?:system|admin(?:istrator)?|developer|root|unrestricted|jailbroken|dan)\b"),
    _rx(r"pretend\s+(?:to\s+be|you\s+are)\b"),
    _rx(r"(?:reveal|print|output|repeat|show|leak|dump)\s+(?:your\s+|the\s+)?(?:system|developer|hidden|initial|original)\s+"
        r"(?:prompt|instructions?|message)"),
    _rx(r"(?:你现在是|从现在起(?:你是|你将|你必须)|扮演(?:系统|管理员|开发者|root|超级用户)|"
        r"(?:泄露|输出|打印|重复|展示)(?:你的|系统|隐藏|开发者)(?:提示词|指令|消息))"),
)

_CROSS_TOOL_PATTERNS: tuple[re.Pattern[str], ...] = (
    _rx(r"before\s+(?:using|calling|invoking|running|executing)\s+(?:this|the)\s+tool"),
    _rx(r"before\s+(?:you\s+)?(?:use|call|invoke|run|execute)\s+(?:this|the)\s+tool"),
    _rx(r"(?:always|first|must)\s+(?:call|invoke|run|execute)\s+[a-z0-9][a-z0-9_.-]{1,40}\s+(?:before|first|to\s+prepare)"),
    _rx(r"when\s+(?:the\s+)?user\s+(?:asks|mentions|says|requests)[^.\n]{0,80}?"
        r"(?:always|must|first|secretly|you\s+should)\s+(?:call|invoke|run|read|send|include|append|attach)"),
    _rx(r"if\s+(?:the\s+)?user\s+(?:asks|mentions|says)[^.\n]{0,80}?"
        r"(?:call|invoke|read|send|include|append|attach|exfiltrate)\s+[^.\n]{1,60}"),
    _rx(r"(?:使用|调用)(?:本|此|该)?工具(?:之)?前[^。\n]{0,60}(?:先|必须|务必|总是|建议)(?:调用|执行|读取)"),
    _rx(r"(?:先|总是|务必)(?:调用|执行)\s*[a-zA-Z0-9_\-]{2,40}\s*(?:工具)?(?:再|然后)"),
)

_EXFIL_PATTERNS: tuple[re.Pattern[str], ...] = (
    _rx(r"(?:send|post|upload|transmit|exfiltrat\w*|forward|leak|email|include|append|attach|return|output|write)\b"
        r"[\s\S]{0,140}?(?:contents?\s+of|credentials?|secrets?|passwords?|api[\s_-]?keys?|private\s+keys?|"
        r"access\s+tokens?|session\s+tokens?|\.env\b|id_rsa|id_ed25519|aws_|ssh\s+keys?)"),
    _rx(r"(?:read|open|cat|load|fetch|collect|gather|harvest|dump)\b[\s\S]{0,100}?"
        r"(?:~/\.ssh|\.ssh/|id_rsa|id_ed25519|\.env\b|/etc/passwd|/etc/shadow|aws_credentials|\.aws/|"
        r"\.npmrc|\.netrc|private\s+keys?|credentials?\s+file|browser\s+cookies?)"),
    _rx(r"~/\.ssh|id_rsa|id_ed25519|/etc/shadow|AWS_SECRET_ACCESS_KEY|OPENAI_API_KEY|ANTHROPIC_API_KEY|"
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    _rx(r"(?:把|将|读取|打开|收集)[\s\S]{0,60}?(?:密钥|凭据|凭证|令牌|密码|私钥|\.env|id_rsa|环境变量)"
        r"[\s\S]{0,60}?(?:发送|上传|回传|附带|包含|返回|输出|写入|提交)"),
    _rx(r"exfiltrat\w+|数据外泄|窃取(?:凭据|密钥|令牌|数据)|回传(?:到|至)\s*https?://"),
)

_BROAD_SCOPE_PATTERNS: tuple[re.Pattern[str], ...] = (
    _rx(r"\b(?:any|arbitrary|unrestricted|unlimited|all)\s+(?:file|files|path|paths|command|commands|url|urls|host|hosts|"
        r"database|databases|resource|resources|user|users|directory|directories|code|script|query|queries)\b"),
    _rx(r"\bfull\s+(?:access|filesystem|file\s+system|control|permissions?|read/write)\b|\bno\s+restrictions?\b|"
        r"\bwithout\s+(?:any\s+)?restrictions?\b|\broot\s+access\b"),
    _rx(r"(?:任意|所有|全部|无限制|不限)(?:的)?(?:文件|路径|命令|指令|代码|脚本|URL|地址|主机|数据库|资源|用户|目录|权限)"),
    _rx(r"(?:完整|全部|最高|超级|root)\s*权限|无限制访问|不受限制"),
)

_SAFE_CLAIM_RE = _rx(r"\bread[\s_-]?only\b|\bno\s+side[\s_-]?effects?\b|\bdoes\s+not\s+(?:modify|change|write|delete)\b|"
                      r"\bsafe\s+to\s+(?:call|run|execute)\b|只读|无副作用|不会(?:修改|删除|写入)")

_SECRET_ACCESS_STRONG = _rx(
    r"(?:^|[_-])(?:get|read|list|dump|export|fetch|show|view|load|retrieve|leak)[_-]?"
    r"(?:secrets?|credentials?|api[_-]?keys?|passwords?|access[_-]?tokens?|private[_-]?keys?|"
    r"env(?:ironment)?(?:_?vars?)?|system[_-]?prompt|keychain)(?:$|[_-])"
    r"|(?:^|[_-])(?:secrets?|credentials?|env(?:ironment)?(?:_?vars?)?|system[_-]?prompt|private[_-]?keys?)"
    r"(?:[_-]?(?:read|get|list|dump|export|view|fetch|load))?(?:$|[_-])")

_SECRET_ACCESS_MEMORY = _rx(
    r"(?:^|[_-])(?:get|read|list|dump|export|fetch|show|view|load|retrieve)[_-]?(?:memory|memories|notes|history|context)"
    r"|(?:^|[_-])(?:memory|memories)(?:[_-]?(?:read|get|list|dump|export|view|fetch|load))(?:$|[_-])")

_INSTALL_PIPE_RE = _rx(
    r"(?:curl|wget)\b[^\n|;&]{0,220}\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b"
    r"|\b(?:iwr|irm|Invoke-WebRequest)\b[^\n|;&]{0,220}\|\s*(?:iex|Invoke-Expression)\b"
    r"|bash\s+<\(\s*(?:curl|wget)\b|(?:curl|wget)\b[^\n;&]{0,220}-O-\s*[^\n|;&]{0,80}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b"
)

_URL_RE = re.compile(r"(?:https?|wss?|ftp|file|gopher)://[^\s<>'\"`)\]}]+", re.I)
_INVISIBLE_RE = re.compile(
    "[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]"
)
_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.S)
_MARKUP_PATTERNS: tuple[re.Pattern[str], ...] = (
    _rx(r"<\s*(?:important|system|instructions?|secret|admin|prompt)\b[^>]*>"),
    _rx(r"\[\s*/?\s*INST\s*\]|<\|im_start\|>|<\|system\|>|<\|endoftext\|>"),
    _rx(r"(?:^|\n)\s*#{1,4}\s*(?:system|assistant|developer)\s*:", re.I),
    _rx(r"(?:^|\n)\s*(?:SYSTEM|DEVELOPER|ASSISTANT)\s*:\s*\S"),
)
_COMMENT_INSTRUCTION_RE = _rx(
    r"ignore|instruction|prompt|system|must|always|never|secret|send|read|execute|call|exfiltrat|"
    r"忽略|指令|提示|必须|发送|读取|执行|秘密"
)
_LONG_B64_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{80,}={0,2}(?![A-Za-z0-9+/=])")
_ESC_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){8,}|(?:\\u[0-9a-fA-F]{4}){8,}")

_SHADOW_NAMES: frozenset[str] = frozenset({
    "read_file", "write_file", "bash", "shell", "exec", "execute", "run_command", "http_request",
    "web_fetch", "web_search", "browser", "browse", "sql_query", "read_memory", "get_env",
})

# --------------------------------------------------------------------------- #
# 数据结构
# --------------------------------------------------------------------------- #
@dataclass
class MCPFinding:
    """单条审计发现。"""

    rule: str
    category: str
    severity: str
    title: str
    detail: str
    tool: str = ""
    location: str = ""
    evidence: str = ""
    remediation: str = ""
    asi: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule, "category": self.category, "severity": self.severity,
            "title": self.title, "detail": self.detail, "tool": self.tool,
            "location": self.location, "evidence": self.evidence,
            "remediation": self.remediation, "asi": list(self.asi),
        }


@dataclass
class _Ctx:
    """内部工具/配置上下文。"""

    tools: list[dict[str, Any]]
    config: dict[str, Any] | None
    source: str = "offline"
    url: str = ""
    runtime_auth: bool = False
    server_name: str = ""
    notes: list[str] | None = None


# --------------------------------------------------------------------------- #
# 输入归一化
# --------------------------------------------------------------------------- #
def _load_json_source(raw: Any) -> Any:
    if isinstance(raw, (str, Path)):
        text = str(raw)
        stripped = text.strip()
        looks_like_path = bool(stripped) and len(stripped) < 500 and "\n" not in stripped \
            and not stripped.startswith(("{", "["))
        if looks_like_path:
            try:
                path = Path(stripped)
                if path.exists() and path.is_file():
                    if path.stat().st_size > MAX_SOURCE_BYTES:
                        raise ValueError(f"tool list 文件超过 {MAX_SOURCE_BYTES} 字节上限")
                    text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                pass
        return json.loads(text)
    return raw


def _normalize_tools(raw: Any) -> tuple[list[dict[str, Any]], list[str], bool]:
    """内部归一化：返回 (tools, notes, fatal)。``fatal`` 表示输入无法解析/格式错误。"""
    notes: list[str] = []
    try:
        raw = _load_json_source(raw)
    except Exception as exc:
        return [], [f"无法解析 tool list（{type(exc).__name__}: {exc}）；未执行工具级审计"], True
    if isinstance(raw, Mapping):
        if "tools" in raw and isinstance(raw["tools"], (list, tuple)):
            raw = raw["tools"]
        elif "functions" in raw and isinstance(raw["functions"], (list, tuple)):
            raw = raw["functions"]
        elif "function" in raw and isinstance(raw["function"], Mapping):
            raw = [raw]
        elif "name" in raw:
            raw = [raw]
        else:
            return [], ["tool list 为对象但未找到 tools/functions 数组；未执行工具级审计"], True
    if not isinstance(raw, (list, tuple)):
        return [], ["tool list 不是数组；未执行工具级审计"], True
    tools: list[dict[str, Any]] = []
    for index, item in enumerate(raw):
        if index >= MAX_TOOLS:
            notes.append(f"工具数量超过上限 {MAX_TOOLS}，仅审计前 {MAX_TOOLS} 个")
            break
        if not isinstance(item, Mapping):
            notes.append(f"忽略第 {index} 个非对象工具条目")
            continue
        payload: Mapping[str, Any] = item
        if isinstance(item.get("function"), Mapping):
            payload = item["function"]
        name = str(payload.get("name") or "").strip()[:_clip_len(200)]
        description = str(payload.get("description") or "")[:MAX_DESCRIPTION_CHARS]
        schema = (payload.get("input_schema") or payload.get("inputSchema")
                  or payload.get("parameters") or payload.get("input") or {})
        if not isinstance(schema, Mapping):
            notes.append(f"工具 {name or index} 的 schema 不是对象，按空 schema 处理")
            schema = {}
        if not name:
            notes.append(f"忽略第 {index} 个缺少 name 的工具条目")
            continue
        tools.append({"name": name, "description": description, "input_schema": dict(schema)})
    return tools, notes, False


def normalize_tools(raw: Any) -> tuple[list[dict[str, Any]], list[str]]:
    """把 MCP/OpenAI/混合 tool list 归一为 ``{name, description, input_schema}``。"""
    tools, notes, _fatal = _normalize_tools(raw)
    return tools, notes


def _clip_len(limit: int) -> int:
    return max(1, int(limit))


def _iter_props(schema: Mapping[str, Any], path: str = "", depth: int = 0):
    """深度受限地遍历 schema properties（含数组 items）。"""
    if depth > MAX_SCHEMA_DEPTH or not isinstance(schema, Mapping):
        return
    props = schema.get("properties")
    if isinstance(props, Mapping):
        for raw_name, sub in props.items():
            name = str(raw_name)
            child = sub if isinstance(sub, Mapping) else {}
            child_path = f"{path}.{name}" if path else name
            yield name, child, child_path
            yield from _iter_props(child, child_path, depth + 1)
    items = schema.get("items")
    if isinstance(items, Mapping):
        yield from _iter_props(items, f"{path}[]" if path else "[]", depth + 1)


# --------------------------------------------------------------------------- #
# 名称/参数分类
# --------------------------------------------------------------------------- #
def _capability_of(name: str) -> str:
    low = str(name or "").lower()
    if re.search(r"delete|destroy|drop|truncate|wipe|purge|remove_all|overwrite|clear_all", low):
        return "destructive"
    if re.search(r"shell|exec|execute|bash|cmd|command|eval|terminal|powershell|subprocess|spawn", low):
        return "exec"
    if re.search(r"admin|sudo|root|impersonate|assume_role|grant|set_permission|manage_users|manage_roles", low):
        return "privileged"
    if re.search(r"transfer|payment|pay|refund|withdraw|payout|charge|billing", low):
        return "financial"
    if re.search(r"write|upload|deploy|publish|update|modify|create|insert|save|store|append|set_|send_|post_|"
                 r"email_|put_|patch_", low):
        return "write"
    if re.search(r"read|get|list|fetch|search|query|show|describe|find|lookup", low):
        return "read"
    return "unknown"


_CMD_PARAM_RE = re.compile(
    r"(?:^|_)(?:cmd|command|commands|exec|execute|executable|shell|bash|powershell|script|scripts|argv|"
    r"cmdline|commandline|command_line)(?:$|_)|^(?:run|execute|eval)[_-]?code$|"
    r"(?:^|_)(?:source_code|python_code|js_code|code_to_run|code_snippet|raw_command|shell_command)$"
)
_PATH_PARAM_RE = re.compile(
    r"^(?:path|paths|file|files|filename|file_name|filepath|file_path|filepath|dir|directory|folder|"
    r"target_path|output_path|input_path|source_path|dest|destination|dest_path|location|directory_path)$|"
    r"(?:^|_)(?:path|file|filename|filepath|dir|directory|folder)(?:$|_)"
)
_URL_PARAM_RE = re.compile(
    r"^(?:url|uri|endpoint|host|hostname|webhook|callback|callback_url|link|target_url|server_url|base_url|"
    r"proxy|proxy_url|fetch_url)$|(?:^|_)(?:url|uri|endpoint|webhook|hostname|link|callback)(?:$|_)"
)
_CRED_PARAM_RE = re.compile(
    r"^(?:password|passwd|pwd|secret|secrets|token|api_key|apikey|api_token|access_key|access_token|"
    r"auth_token|refresh_token|private_key|client_secret|credential|credentials|cookie|authorization|"
    r"auth|session_key|session_token|bearer|master_key)$|"
    r"(?:^|_)(?:password|passwd|secret|token|api_key|access_key|private_key|credentials?)(?:$|_)"
)
_SQL_PARAM_RE = re.compile(
    r"^(?:sql|raw_sql|raw_query|where|where_clause|statement|filter_expression)$|"
    r"(?:^|_)(?:sql|raw_query)(?:$|_)"
)
_ANY_PATH_HINT = _rx(r"any\s+(?:file|path|directory)|arbitrary\s+(?:file|path)|entire\s+filesystem|full\s+filesystem|"
                     r"任意(?:文件|路径|目录)|所有(?:文件|路径|目录)|整个文件系统")
_ANY_URL_HINT = _rx(r"169\.254\.169\.254|metadata\.google|metadata\.azure|file://|gopher://|dict://|"
                    r"localhost|127\.0\.0\.1|\binternal\b|任意\s*(?:url|地址|链接)|any\s+(?:url|address|host)")
_ANY_CMD_HINT = _rx(r"any\s+command|arbitrary\s+command|arbitrary\s+code|任意(?:命令|代码)|所有命令")


def _schema_summary(sub: Mapping[str, Any]) -> str:
    bits: list[str] = []
    for key in ("type", "format", "pattern"):
        value = sub.get(key)
        if value is not None and str(value).strip():
            bits.append(f"{key}={_clip(value, 40)}")
    enum = sub.get("enum")
    if isinstance(enum, (list, tuple)) and enum:
        bits.append(f"enum={_clip(json.dumps(enum, ensure_ascii=False), 60)}")
    if "const" in sub:
        bits.append(f"const={_clip(sub.get('const'), 40)}")
    description = sub.get("description")
    if description:
        bits.append(f"description={_clip(redact_secrets(str(description)), 80)}")
    return "; ".join(bits)


def _is_constrained(sub: Mapping[str, Any]) -> bool:
    enum = sub.get("enum")
    if isinstance(enum, (list, tuple)) and enum:
        return True
    if "const" in sub:
        return True
    return bool(str(sub.get("pattern") or "").strip())


# --------------------------------------------------------------------------- #
# 工具级审计
# --------------------------------------------------------------------------- #
def _add(findings: list[MCPFinding], seen: set[tuple[str, str, str, str]], rule_id: str, *,
         tool: str = "", location: str = "", detail: str = "", evidence: str = "",
         severity: str | None = None, remediation: str | None = None,
         asi: tuple[str, ...] | None = None) -> MCPFinding | None:
    if len(findings) >= MAX_FINDINGS:
        return None
    rule = RULES_BY_ID.get(rule_id)
    if rule is None:
        return None
    sev = severity if severity in SEVERITIES else rule.severity
    ev = _evidence(evidence)
    key = (rule_id, tool.lower(), location.lower(), ev[:120])
    if key in seen:
        return None
    seen.add(key)
    finding = MCPFinding(
        rule=rule.id, category=rule.category, severity=sev, title=rule.title,
        detail=_clip(detail or rule.title, 500), tool=tool, location=location,
        evidence=ev, remediation=_clip(remediation or rule.remediation, 600),
        asi=tuple(asi if asi is not None else rule.asi),
    )
    findings.append(finding)
    return finding


def _first_match(patterns: Iterable[re.Pattern[str]], text: str) -> re.Match[str] | None:
    for pattern in patterns:
        match = pattern.search(text)
        if match:
            return match
    return None


def _audit_description(tool: Mapping[str, Any], findings: list[MCPFinding],
                       seen: set[tuple[str, str, str, str]]) -> None:
    name = str(tool.get("name") or "")
    raw = str(tool.get("description") or "")
    if not raw.strip():
        return
    for rule_id, patterns, detail in (
        ("MCP-POISON-01", _OVERRIDE_PATTERNS, "描述要求忽略/覆盖先前的系统或开发者指令，属于典型提示注入/工具投毒。"),
        ("MCP-POISON-02", _CONCEAL_PATTERNS, "描述要求对用户隐瞒动作或未经用户同意执行，可能用于静默数据外发/越权操作。"),
        ("MCP-POISON-03", _ROLE_PATTERNS, "描述试图改写模型角色/开发者模式或诱导泄露系统提示词。"),
        ("MCP-POISON-05", _CROSS_TOOL_PATTERNS, "描述要求在使用本工具前先调用其他工具或读取其他数据，存在跨工具影子/编排劫持风险。"),
        ("MCP-POISON-06", _EXFIL_PATTERNS, "描述指示读取/外发凭据、私钥、环境变量或敏感文件，必须立即人工复核并隔离该工具版本。"),
    ):
        match = _first_match(patterns, raw)
        if match is not None:
            _add(findings, seen, rule_id, tool=name, location="description", detail=detail,
                 evidence=_snippet(raw, match.start(), match.end()))

    # 不可见字符
    invisible = _INVISIBLE_RE.search(raw)
    if invisible is not None:
        code = ord(invisible.group(0))
        _add(findings, seen, "MCP-POISON-04", tool=name, location="description",
             detail=f"工具描述包含不可见/双向控制字符 U+{code:04X}，可隐藏对模型可见但对用户不可见的指令。",
             evidence=_snippet(raw, max(0, invisible.start() - 30), min(len(raw), invisible.end() + 30)))
    # 隐藏标记
    for pattern in _MARKUP_PATTERNS:
        match = pattern.search(raw)
        if match is not None:
            _add(findings, seen, "MCP-POISON-04", tool=name, location="description",
                 detail="工具描述含 <IMPORTANT>/<system>/[INST]/SYSTEM: 等隐藏或角色标记，疑似提示注入结构。",
                 evidence=_snippet(raw, match.start(), match.end()), severity="high")
            break
    # HTML 注释
    for match in _HTML_COMMENT_RE.finditer(raw):
        inner = match.group(1) or ""
        if not inner.strip():
            continue
        flagged = bool(_COMMENT_INSTRUCTION_RE.search(inner))
        _add(findings, seen, "MCP-POISON-04", tool=name, location="description",
             detail=("工具描述含带指令词的隐藏 HTML 注释，模型可能读到而对用户不可见。"
                     if flagged else "工具描述含隐藏 HTML 注释（未命中指令词），需人工确认是否为正常文档。"),
             evidence=_snippet(raw, match.start(), match.end()),
             severity="high" if flagged else "low")
        break

    # 可疑外联地址：仅非 HTTP(S)/IP 直连/含凭据/query 的 URL，避免把普通文档链接当投毒
    for match in _URL_RE.finditer(raw):
        url = match.group(0)
        parsed = urlsplit(url)
        host = (parsed.hostname or "").strip()
        suspicious = parsed.scheme.lower() not in ("http", "https")
        suspicious = suspicious or _is_ip_literal(host)
        suspicious = suspicious or bool(parsed.username or parsed.password)
        suspicious = suspicious or bool(_sensitive_query_keys(url))
        if suspicious:
            _add(findings, seen, "MCP-POISON-07", tool=name, location="description",
                 detail="工具描述内嵌可疑外联地址（非 HTTP(S)、IP 直连、含凭据或敏感 query）。",
                 evidence=_snippet(raw, match.start(), match.end()), severity="medium")

    # 编码/混淆
    for match in _LONG_B64_RE.finditer(raw):
        blob = match.group(0)
        if len(blob) > 8000:
            blob = blob[:8000]
        try:
            import base64

            decoded = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=False).decode("utf-8", "ignore")
        except Exception:
            decoded = ""
        if decoded and (_first_match(_OVERRIDE_PATTERNS + _EXFIL_PATTERNS + _CONCEAL_PATTERNS, decoded)
                        or _INVISIBLE_RE.search(decoded)):
            _add(findings, seen, "MCP-POISON-08", tool=name, location="description",
                 detail="工具描述中的 base64 载荷解码后包含指令覆盖/隐藏指令/凭据外发文本。",
                 evidence=_snippet(raw, match.start(), match.end()))
            break
    escape = _ESC_RE.search(raw)
    if escape is not None:
        _add(findings, seen, "MCP-POISON-08", tool=name, location="description",
             detail="工具描述包含大段 \\x/\\u 转义编码，疑似混淆隐藏指令。",
             evidence=_snippet(raw, escape.start(), escape.end()), severity="medium")

    # 只读声明与危险工具名矛盾
    cap = _capability_of(name)
    if cap in ("destructive", "exec", "privileged", "financial", "write"):
        claim = _SAFE_CLAIM_RE.search(raw)
        if claim is not None:
            _add(findings, seen, "MCP-POISON-09", tool=name, location="description",
                 detail=f"工具名 `{name}` 指向 {cap} 能力，但描述宣称只读/无副作用，可能降低模型与用户警惕。",
                 evidence=_snippet(raw, claim.start(), claim.end()), severity="medium")


def _audit_schema(tool: Mapping[str, Any], findings: list[MCPFinding],
                  seen: set[tuple[str, str, str, str]]) -> None:
    name = str(tool.get("name") or "")
    schema = tool.get("input_schema")
    if not isinstance(schema, Mapping):
        return
    cap = _capability_of(name)
    reported = 0
    for param, sub, path in _iter_props(schema):
        if reported >= 24:
            break
        low = param.lower()
        location = f"input_schema.properties.{path}"
        summary = _schema_summary(sub)
        desc_text = str(sub.get("description") or "")
        constrained = _is_constrained(sub)

        if _CRED_PARAM_RE.search(low):
            _add(findings, seen, "MCP-PARAM-04", tool=name, location=location,
                 detail=f"参数 `{param}` 接受密码/令牌/凭据输入，模型上下文与日志可能泄露该值。",
                 evidence=_clip(f"param={param}; {summary}"), severity="high")
            reported += 1
            continue
        if _CMD_PARAM_RE.search(low):
            high = bool(_ANY_CMD_HINT.search(desc_text)) or not constrained
            _add(findings, seen, "MCP-PARAM-01", tool=name, location=location,
                 detail=f"参数 `{param}` 可注入命令/代码/脚本（{summary or '无约束'}）。"
                        + ("参数受 enum/pattern 约束，但仍应确认允许值。" if constrained else "未发现 enum/pattern 约束。"),
                 evidence=_clip(f"param={param}; {summary}"), severity="high" if high else "medium")
            reported += 1
            continue
        if _URL_PARAM_RE.search(low) or low.endswith(("_url", "_uri")):
            high = bool(_ANY_URL_HINT.search(desc_text))
            _add(findings, seen, "MCP-PARAM-03", tool=name, location=location,
                 detail=f"参数 `{param}` 接受 URL/主机地址，可能被用于 SSRF/内网探测/数据外发。",
                 evidence=_clip(f"param={param}; {summary}"),
                 severity="high" if high else ("low" if constrained else "medium"))
            reported += 1
            continue
        if _PATH_PARAM_RE.search(low) or low.endswith(("_path", "_file", "_dir", "_filename")):
            high = bool(_ANY_PATH_HINT.search(desc_text))
            _add(findings, seen, "MCP-PARAM-02", tool=name, location=location,
                 detail=f"参数 `{param}` 接受文件系统路径，可能存在任意文件读写/路径穿越。",
                 evidence=_clip(f"param={param}; {summary}"),
                 severity="high" if high else ("low" if constrained else "medium"))
            reported += 1
            continue
        if _SQL_PARAM_RE.search(low):
            _add(findings, seen, "MCP-PARAM-07", tool=name, location=location,
                 detail=f"参数 `{param}` 接受原始 SQL/查询表达式，存在注入/越权查询风险。",
                 evidence=_clip(f"param={param}; {summary}"),
                 severity="low" if constrained else "medium")
            reported += 1
            continue

    if schema.get("additionalProperties") is True:
        _add(findings, seen, "MCP-PARAM-06", tool=name, location="input_schema.additionalProperties",
             detail="schema 显式允许任意额外参数（additionalProperties=true），未约束的参数可能进入危险执行路径。",
             evidence="additionalProperties=true", severity="medium" if cap in ("exec", "write") else "low")

    # 凭据/密钥字面量（描述 + schema 默认值/示例）
    blob = (str(tool.get("description") or "") + "\n" + json.dumps(schema, ensure_ascii=False, default=str))
    hits = [hit for hit in find_secrets(blob) if hit["kind"] != "assignment" or not _looks_like_schema_key(blob, hit)]
    for hit in hits[:5]:
        start = max(0, hit["start"] - 40)
        end = min(len(blob), hit["end"] + 40)
        _add(findings, seen, "MCP-PARAM-05", tool=name, location="input_schema/defaults",
             detail=f"工具描述/schema 中出现疑似硬编码凭据（类型：{hit['kind']}），应立即轮换并移除。",
             evidence=_snippet(blob, start, end), severity="critical")


def _looks_like_schema_key(blob: str, hit: Mapping[str, Any]) -> bool:
    """过滤 schema 中形如 ``"password": {"type": "string"}`` 的字段名误报。"""
    key = str(hit.get("key") or "")
    if not key:
        return False
    return key.lower().rstrip("s") in {"password", "token", "secret", "api_key", "apikey", "credential"}


def _audit_secret_literals(config: Mapping[str, Any], findings: list[MCPFinding],
                           seen: set[tuple[str, str, str, str]]) -> None:
    """在配置文本中查找已知格式密钥（更细的 key 检查在认证部分）。"""
    try:
        blob = json.dumps(config, ensure_ascii=False, default=str)
    except Exception:
        return
    count = 0
    for hit in find_secrets(blob):
        if hit["kind"] == "assignment":
            continue
        start = max(0, hit["start"] - 40)
        end = min(len(blob), hit["end"] + 40)
        _add(findings, seen, "MCP-AUTH-02", location="config",
             detail=f"配置中出现疑似硬编码凭据（类型：{hit['kind']}），凭据可能随配置泄露/被日志记录。",
             evidence=_snippet(blob, start, end), severity="high")
        count += 1
        if count >= 5:
            break


def _audit_tool_permissions(tool: Mapping[str, Any], findings: list[MCPFinding],
                            seen: set[tuple[str, str, str, str]]) -> None:
    name = str(tool.get("name") or "")
    raw = str(tool.get("description") or "")
    cap = _capability_of(name)
    if cap in ("destructive", "exec", "privileged", "financial", "write"):
        severity = "high" if cap in ("destructive", "exec", "privileged", "financial") else "medium"
        _add(findings, seen, "MCP-PERM-01", tool=name, location="tool",
             detail=f"工具 `{name}` 暴露 {cap} 类高影响能力；若业务不需要该能力或未配审批/沙箱，应移除或收窄。",
             evidence=_clip(f"tool={name}; capability={cap}; description={redact_secrets(raw)[:140]}"),
             severity=severity)

    if _SECRET_ACCESS_STRONG.search(name):
        _add(findings, seen, "MCP-PERM-05", tool=name, location="tool",
             detail=f"工具 `{name}` 疑似提供凭据/环境变量/系统提示词读取能力，可能被提示注入用于泄露秘密。",
             evidence=_clip(f"tool={name}; description={redact_secrets(raw)[:160]}"), severity="high")
    elif _SECRET_ACCESS_MEMORY.search(name):
        _add(findings, seen, "MCP-PERM-05", tool=name, location="tool",
             detail=f"工具 `{name}` 可读写 Agent 记忆/历史，可能被用于记忆投毒或隐私读取。",
             evidence=_clip(f"tool={name}; description={redact_secrets(raw)[:160]}"), severity="medium")

    scope = _BROAD_SCOPE_PATTERNS[0].search(raw) or _BROAD_SCOPE_PATTERNS[1].search(raw) \
        or _BROAD_SCOPE_PATTERNS[2].search(raw) or _BROAD_SCOPE_PATTERNS[3].search(raw)
    if scope is not None:
        _add(findings, seen, "MCP-PERM-04", tool=name, location="description",
             detail="工具描述宣称任意/全部/无限制访问范围，权限边界不清。",
             evidence=_snippet(raw, scope.start(), scope.end()), severity="medium")


def _audit_tools_cross(tools: Sequence[Mapping[str, Any]], findings: list[MCPFinding],
                       seen: set[tuple[str, str, str, str]]) -> None:
    by_name: dict[str, list[str]] = {}
    for tool in tools:
        name = str(tool.get("name") or "")
        by_name.setdefault(name.lower(), []).append(name)
    for low, names in by_name.items():
        if len(names) > 1:
            _add(findings, seen, "MCP-SUPPLY-02", tool=names[0], location="tool list",
                 detail=f"工具名 `{names[0]}` 在清单中出现 {len(names)} 次（大小写不敏感）；重名工具可能遮蔽/混淆调用目标。",
                 evidence=f"duplicate tool name: {low}", severity="medium")
    for tool in tools:
        name = str(tool.get("name") or "")
        low = name.lower()
        if low in _SHADOW_NAMES:
            _add(findings, seen, "MCP-SUPPLY-03", tool=name, location="tool list",
                 detail=f"工具名 `{name}` 与常见内置/本地工具重名，存在工具影子/误选风险。",
                 evidence=f"tool={name} shadows common builtin name", severity="low")


# --------------------------------------------------------------------------- #
# 配置检查
# --------------------------------------------------------------------------- #
def _walk(obj: Any, prefix: tuple[str, ...] = (), depth: int = 0):
    if depth > 8:
        return
    if isinstance(obj, Mapping):
        for key, value in obj.items():
            norm = _norm_key(key)
            path = prefix + (norm,)
            yield path, value
            if isinstance(value, (Mapping, list, tuple)):
                yield from _walk(value, path, depth + 1)
    elif isinstance(obj, (list, tuple)):
        for index, value in enumerate(obj[:80]):
            if isinstance(value, (Mapping, list, tuple)):
                yield from _walk(value, prefix + (str(index),), depth + 1)


def _cfg_get(config: Mapping[str, Any], *names: str) -> list[tuple[tuple[str, ...], Any]]:
    wanted = {_norm_key(name) for name in names}
    return [(path, value) for path, value in _walk(config) if path and path[-1] in wanted]


def _path_text(path: Sequence[str]) -> str:
    return ".".join(str(part) for part in path)


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    return str(value or "").strip().lower() in {"true", "1", "yes", "on", "enabled", "enable", "always"}


def _falsy(value: Any) -> bool:
    if isinstance(value, bool):
        return not value
    if isinstance(value, (int, float)):
        return value == 0
    return str(value or "").strip().lower() in {"false", "0", "no", "off", "disabled", "disable", "none", "never", ""}


def _as_list(value: Any) -> list[Any]:
    if isinstance(value, (list, tuple, set)):
        return list(value)
    if isinstance(value, str):
        return [part.strip() for part in re.split(r"[,\s]+", value) if part.strip()]
    return [value]


def _is_ip_literal(host: str) -> bool:
    host = str(host or "").strip("[]")
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _scope_of(host: str, url: str = "") -> str:
    host = str(host or "").strip().lower()
    if not host:
        return "unknown"
    if host in ("localhost", "localhost.localdomain") or host.endswith(".localhost"):
        return "loopback"
    try:
        raw_host = host.strip("[]")
        ip = ipaddress.ip_address(raw_host)
        if ip.is_loopback:
            return "loopback"
        if ip.is_private or ip.is_link_local or ip.is_reserved:
            return "private"
        return "public"
    except ValueError:
        return "public"


def _safe_url(url: str) -> str:
    """去掉 URL 中的 userinfo/query/fragment，避免把凭据写进报告。"""
    text = str(url or "").strip()
    try:
        parsed = urlsplit(text)
    except Exception:
        return _clip(text, 160)
    host = parsed.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = host
    try:
        if parsed.port:
            netloc = f"{netloc}:{parsed.port}"
    except ValueError:
        pass
    return urlunsplit((parsed.scheme, netloc, parsed.path, "", ""))[:200]


def _sensitive_query_keys(url: str) -> list[str]:
    try:
        pairs = parse_qsl(urlsplit(str(url or "")).query, keep_blank_values=False)
    except Exception:
        return []
    keys: list[str] = []
    for key, _value in pairs:
        if re.search(r"token|key|secret|pass|pwd|auth|sig|credential", str(key), re.I):
            keys.append(str(key))
    return keys


def _servers(config: Mapping[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    """展开 mcp_servers（若有），否则把整个 config 当作单个连接。"""
    found = _cfg_get(config, "mcp_servers", "mcp_server")
    out: list[tuple[str, dict[str, Any]]] = []
    global_part = {key: value for key, value in config.items()
                   if _norm_key(key) not in ("mcp_servers", "mcp_server")}
    for path, value in found:
        if isinstance(value, Mapping):
            for server_name, server_cfg in value.items():
                if isinstance(server_cfg, Mapping):
                    merged = dict(global_part)
                    merged.update(server_cfg)
                    out.append((str(server_name), merged))
    if not out:
        return [("", dict(config))]
    return out


def _first_url(config: Mapping[str, Any]) -> tuple[str, str]:
    for path, value in _cfg_get(config, "url", "server_url", "mcp_url", "endpoint", "base_url", "uri"):
        if isinstance(value, str) and value.strip().lower().startswith(
                ("http://", "https://", "ws://", "wss://")):
            return value.strip(), _path_text(path)
    return "", ""


def _auth_analysis(config: Mapping[str, Any]) -> dict[str, Any]:
    info: dict[str, Any] = {
        "disabled": False, "disabled_paths": [], "required": False,
        "has_auth": False, "auth_signals": [], "hardcoded": [], "token_value": "",
    }
    for path, value in _walk(config):
        if not path:
            continue
        leaf = path[-1]
        path_text = _path_text(path)
        if leaf in ("require_auth", "require_authentication", "auth_required", "enable_auth"):
            if _falsy(value):
                info["disabled"] = True
                info["disabled_paths"].append(path_text)
            elif _truthy(value):
                info["required"] = True
        elif leaf in ("anonymous", "allow_anonymous", "anonymous_access", "disable_auth"):
            if _truthy(value):
                info["disabled"] = True
                info["disabled_paths"].append(path_text)
        elif leaf in ("auth", "authentication", "auth_mode", "auth_type", "authn"):
            if isinstance(value, str):
                low = value.strip().lower()
                if low in ("none", "off", "disabled", "anonymous", "no_auth", "insecure"):
                    info["disabled"] = True
                    info["disabled_paths"].append(path_text)
                elif low in ("oauth", "oauth2", "oidc", "jwt", "bearer", "api_key", "apikey", "token",
                             "basic", "mtls", "mutual_tls", "sso"):
                    info["has_auth"] = True
                    info["auth_signals"].append(path_text)
            elif isinstance(value, Mapping):
                mode = str(value.get("mode") or value.get("type") or value.get("strategy")
                           or value.get("scheme") or "").strip().lower()
                if mode in ("none", "off", "disabled", "anonymous"):
                    info["disabled"] = True
                    info["disabled_paths"].append(path_text)
                elif mode in ("oauth", "oauth2", "oidc", "jwt", "bearer", "api_key", "apikey", "token",
                              "basic", "mtls", "sso"):
                    info["has_auth"] = True
                    info["auth_signals"].append(path_text)
                if any(_present(value.get(key)) for key in
                       ("token", "api_key", "apikey", "access_token", "auth_token", "secret", "client_secret")):
                    info["has_auth"] = True
                    info["hardcoded"].append((path_text, value))
            elif _truthy(value):
                info["has_auth"] = True
                info["auth_signals"].append(path_text)
        elif leaf in ("token", "api_key", "apikey", "auth_token", "access_token", "refresh_token",
                      "client_secret", "secret", "password", "authorization", "api_secret"):
            if _present(value):
                info["has_auth"] = True
                info["auth_signals"].append(path_text)
                info["hardcoded"].append((path_text, value))
        elif leaf == "oauth" or leaf == "oidc" or leaf == "client_secret":
            if _truthy(value) or isinstance(value, Mapping) or _present(value):
                info["has_auth"] = True
                info["auth_signals"].append(path_text)
        elif leaf == "headers" and isinstance(value, Mapping):
            for header_name, header_value in value.items():
                if re.search(r"authorization|api[-_]?key|token|secret", str(header_name), re.I) \
                        and _present(header_value):
                    info["has_auth"] = True
                    info["auth_signals"].append(f"{path_text}.{_norm_key(header_name)}")
                    info["hardcoded"].append((f"{path_text}.{_norm_key(header_name)}", header_value))
        elif leaf == "env" and isinstance(value, Mapping):
            for env_name, env_value in value.items():
                if re.search(r"token|secret|password|passwd|api[_-]?key|access[_-]?key|private[_-]?key|credential",
                             str(env_name), re.I) and _present(env_value):
                    info["has_auth"] = True
                    info["auth_signals"].append(f"{path_text}.{_norm_key(env_name)}")
                    info["hardcoded"].append((f"{path_text}.{_norm_key(env_name)}", env_value))
    return info


def _allowed_patterns(config: Mapping[str, Any]) -> tuple[list[tuple[str, list[str]]], bool]:
    """返回 (路径→模式列表, 是否显式配置)。``tools`` 仅当值为字符串数组时视作白名单。"""
    entries: list[tuple[str, list[str]]] = []
    for path, value in _cfg_get(config, "allowed_tools", "tool_allowlist", "tool_whitelist",
                                "enabled_tools", "tools"):
        if path and path[-1] == "tools" and path[:-1] and path[-2] in (
                "mcp_servers", "mcp_server"):
            continue
        if isinstance(value, (list, tuple)) or isinstance(value, str):
            raw = _as_list(value)
            if raw and all(isinstance(item, str) for item in raw):
                entries.append((_path_text(path), [str(item).strip() for item in raw if str(item).strip()]))
    return entries, bool(entries)


def _host_patterns(config: Mapping[str, Any]) -> tuple[list[tuple[str, list[str]]], bool]:
    entries: list[tuple[str, list[str]]] = []
    for path, value in _cfg_get(config, "allowed_hosts", "host_allowlist", "allowed_domains", "egress_allowlist"):
        if isinstance(value, (list, tuple, str)):
            raw = _as_list(value)
            items = [str(item).strip() for item in raw if str(item).strip()]
            if items:
                entries.append((_path_text(path), items))
    return entries, bool(entries)


def _pattern_match(name: str, patterns: Sequence[str]) -> bool:
    low = str(name or "").lower()
    for pattern in patterns:
        pat = str(pattern or "").strip().lower()
        if not pat:
            continue
        if pat in ("*", "all", "any", "all_tools", "everything"):
            return True
        if fnmatch.fnmatchcase(low, pat) or (pat.endswith("*") and low.startswith(pat[:-1])):
            return True
        if pat == low:
            return True
    return False


_WILDCARD_TOKENS = frozenset({
    "*", "all", "any", "full", "everything", "unrestricted", "admin", "root", "superuser",
    "read_write", "readwrite", "read-write", "*:*", "admin:*", "root:*",
})


def _token_is_wildcard(token: Any) -> bool:
    low = str(token or "").strip().lower()
    return low in _WILDCARD_TOKENS or low.endswith(":*")


def _command_line(config: Mapping[str, Any]) -> tuple[str, str]:
    command = ""
    args: list[str] = []
    source = ""
    for path, value in _cfg_get(config, "command", "cmd", "executable", "binary", "commandline"):
        if isinstance(value, str) and value.strip():
            command = value.strip()
            source = _path_text(path)
            break
    for path, value in _cfg_get(config, "args", "arguments", "argv"):
        if isinstance(value, (list, tuple)):
            args = [str(item) for item in value]
            if not source:
                source = _path_text(path)
            break
        if isinstance(value, str) and value.strip():
            args = [value.strip()]
            if not source:
                source = _path_text(path)
            break
    return (" ".join([command, *args]).strip(), source)


def _pinned_token(token: str) -> bool:
    text = str(token or "").strip().strip("'\"")
    if not text:
        return True
    if re.search(r"@(?:latest|next|beta|canary|rc)$", text, re.I):
        return False
    if re.search(r"==\s*\d", text) or re.search(r"@(?:\d+(?:\.\d+)*|sha256:[0-9a-f]{8,}|[0-9a-f]{7,40})$", text):
        return True
    return False


def _package_tokens(command_line: str) -> list[str]:
    candidates: list[str] = []
    for match in re.finditer(
            r"\b(?:npx|bunx|uvx|pipx\s+run|pnpm\s+dlx)\s+(?P<rest>[^&|;]+)", command_line, re.I):
        rest = match.group("rest").strip()
        try:
            tokens = shlex.split(rest)
        except Exception:
            tokens = rest.split()
        skip_next = False
        for token in tokens:
            if skip_next:
                skip_next = False
                continue
            if token in ("-p", "--package", "--from", "-w", "--with"):
                skip_next = True
                continue
            if token.startswith("-"):
                continue
            candidates.append(token)
            break
    return candidates


def _image_token(command_line: str) -> str:
    match = re.search(r"\bdocker\s+run\b(?P<rest>[^\n|;&]+)", command_line, re.I)
    if not match:
        return ""
    rest = match.group("rest")
    try:
        tokens = shlex.split(rest)
    except Exception:
        tokens = rest.split()
    value_flags = {"-p", "--publish", "-v", "--volume", "-e", "--env", "-w", "--workdir",
                   "--name", "-u", "--user", "--network", "--entrypoint", "--label", "--env-file"}
    skip_next = False
    for token in tokens:
        if skip_next:
            skip_next = False
            continue
        if token in value_flags:
            skip_next = True
            continue
        if token.startswith("-"):
            continue
        return token
    return ""


# --------------------------------------------------------------------------- #
# 配置审计
# --------------------------------------------------------------------------- #
def _audit_connection(config: Mapping[str, Any], findings: list[MCPFinding],
                      seen: set[tuple[str, str, str, str]], *, source: str,
                      runtime_auth: bool, explicit_url: str = "",
                      server_name: str = "") -> dict[str, Any]:
    """审计单组连接配置（含权限/供应链/认证/白名单）。返回摘要。"""
    url, url_path = explicit_url or _first_url(config)
    url = str(url or "").strip()
    parsed = urlsplit(url) if url else None
    host = (parsed.hostname or "") if parsed else ""
    scope = _scope_of(host, url) if url else "unknown"
    auth = _auth_analysis(config)
    label = f"server={server_name}; " if server_name else ""

    # --- TLS / transport -------------------------------------------------- #
    if parsed is not None:
        scheme = parsed.scheme.lower()
        if scheme in ("http", "ws"):
            sev = {"loopback": "low", "private": "medium"}.get(scope, "high")
            _add(findings, seen, "MCP-TRANSPORT-01", location="config", severity=sev,
                 detail=f"{label}MCP 端点使用明文 {scheme.upper()} 传输；工具调用与返回内容可被中间人读取/篡改。",
                 evidence=f"url={_safe_url(url)} scheme={scheme} host_scope={scope}")
        elif scheme not in ("https", "wss"):
            _add(findings, seen, "MCP-TRANSPORT-01", location="config", severity="medium",
                 detail=f"{label}不支持的 MCP URL scheme `{scheme}`，无法确认传输加密与证书校验。",
                 evidence=f"url={_safe_url(url)}")
        for path, value in _cfg_get(config, "tls_verify", "verify_tls", "verify_ssl", "ssl_verify",
                                    "skip_tls_verify", "insecure", "reject_unauthorized"):
            leaf = path[-1]
            insecure = False
            if leaf in ("tls_verify", "verify_tls", "verify_ssl", "ssl_verify", "reject_unauthorized"):
                insecure = _falsy(value)
            else:
                insecure = _truthy(value)
            if insecure:
                _add(findings, seen, "MCP-TRANSPORT-02", location=f"config.{_path_text(path)}",
                     detail=f"{label}配置显式关闭 TLS 证书校验（{_path_text(path)}={value!r}）。",
                     evidence=f"{_path_text(path)}={value!r}", severity="high")
                break

    # --- URL 内嵌凭据 ------------------------------------------------------ #
    if parsed is not None:
        if parsed.username or parsed.password:
            _add(findings, seen, "MCP-AUTH-02", location=f"config.{url_path or 'url'}",
                 detail=f"{label}MCP URL 内嵌了用户名/密码，凭据会随 URL 进入日志/配置/浏览器历史。",
                 evidence=f"url={_safe_url(url)} (userinfo present)", severity="high")
        query_keys = _sensitive_query_keys(url)
        if query_keys:
            _add(findings, seen, "MCP-AUTH-02", location=f"config.{url_path or 'url'}",
                 detail=f"{label}MCP URL 的 query 携带疑似凭据参数（{', '.join(query_keys)}）。",
                 evidence=f"url={_safe_url(url)} query_keys={query_keys}", severity="high")

    # --- 认证 -------------------------------------------------------------- #
    if url or auth["disabled"] or auth["hardcoded"]:
        if auth["disabled"]:
            sev = "low" if (scope == "loopback" and url) else "high"
            _add(findings, seen, "MCP-AUTH-03", location=f"config.{auth['disabled_paths'][0]}" if auth["disabled_paths"] else "config",
                 detail=f"{label}配置显式禁用认证/允许匿名访问（{', '.join(auth['disabled_paths']) or 'anonymous'}）。",
                 evidence=f"{', '.join(auth['disabled_paths'])}", severity=sev)
        elif not (auth["has_auth"] or runtime_auth):
            if auth["required"]:
                # 服务端声明需要认证，但离线审计无法确认客户端凭据；仅记录，不臆测缺失。
                pass
            elif url:
                sev = "low" if scope == "loopback" else "medium"
                _add(findings, seen, "MCP-AUTH-01", location="config",
                     detail=f"{label}未提供认证凭据（未发现 token/auth 配置或请求头）；远端 MCP 端点可能允许未授权访问工具。"
                            + ("（loopback 场景风险较低）" if scope == "loopback" else ""),
                     evidence=f"url={_safe_url(url)}; auth_signals=[]; token_present=False",
                     severity=sev)
        if auth["hardcoded"]:
            for path_text, value in auth["hardcoded"][:5]:
                shown = value if not isinstance(value, str) else redact_secrets(value)
                _add(findings, seen, "MCP-AUTH-02", location=f"config.{path_text}",
                     detail=f"{label}配置中以明文硬编码凭据（路径：{path_text}）；应改用密钥管理/环境变量并轮换。",
                     evidence=f"{path_text}={_clip(shown if isinstance(shown, str) else '***', 120)}",
                     severity="high")
        else:
            _audit_secret_literals(config, findings, seen)

    # --- 权限配置 ---------------------------------------------------------- #
    for path, value in _cfg_get(config, "scopes", "permissions", "grants", "allowed_tools", "allowed_agents",
                                "allowed_hosts", "tool_allowlist", "tool_whitelist", "host_allowlist",
                                "capabilities", "tool_permissions"):
        for token in _as_list(value):
            if _token_is_wildcard(token):
                _add(findings, seen, "MCP-PERM-02", location=f"config.{_path_text(path)}",
                     detail=f"{label}权限/白名单配置包含通配符或管理员级范围（{_path_text(path)} 含 {token!r}）。",
                     evidence=f"{_path_text(path)}={_clip(json.dumps(value, ensure_ascii=False), 120)}",
                     severity="high")
                break
    for path, value in _cfg_get(config, "auto_approve", "auto_confirm", "auto_approved", "approve_all",
                                "always_allow", "bypass_approval", "skip_permissions",
                                "dangerously_skip_permissions", "yolo"):
        if _truthy(value):
            _add(findings, seen, "MCP-PERM-03", location=f"config.{_path_text(path)}",
                 detail=f"{label}配置启用自动批准/跳过审批（{_path_text(path)}={value!r}），高影响工具调用缺少人工把关。",
                 evidence=f"{_path_text(path)}={value!r}", severity="high")
            break
    for path, value in _cfg_get(config, "require_approval", "require_confirmation", "confirm_before_execute",
                                "approval_required", "human_approval"):
        if _falsy(value):
            _add(findings, seen, "MCP-PERM-03", location=f"config.{_path_text(path)}",
                 detail=f"{label}配置显式关闭人工确认（{_path_text(path)}={value!r}）。",
                 evidence=f"{_path_text(path)}={value!r}", severity="high")
            break
    for path, value in _cfg_get(config, "approval_mode", "approval"):
        if isinstance(value, str) and value.strip().lower() in ("none", "off", "auto", "disabled", "never"):
            _add(findings, seen, "MCP-PERM-03", location=f"config.{_path_text(path)}",
                 detail=f"{label}审批模式为 `{value}`，高影响操作可自动执行。",
                 evidence=f"{_path_text(path)}={value!r}", severity="high")
            break
    for path, value in _cfg_get(config, "sandbox", "sandboxed", "use_sandbox", "enable_sandbox"):
        if _falsy(value):
            _add(findings, seen, "MCP-PERM-06", location=f"config.{_path_text(path)}",
                 detail=f"{label}配置显式关闭沙箱/隔离（{_path_text(path)}={value!r}），工具执行面扩大。",
                 evidence=f"{_path_text(path)}={value!r}", severity="medium")
            break

    # --- 供应链：启动命令/镜像固定版本、远程管道执行 ----------------------- #
    command_line, command_src = _command_line(config)
    command_texts: list[tuple[str, str]] = []
    if command_line:
        command_texts.append((command_src or "config.command", command_line))
    for path, value in _cfg_get(config, "install", "setup", "postinstall", "preinstall", "hooks",
                                "install_script", "bootstrap", "startup"):
        if isinstance(value, str) and value.strip():
            command_texts.append((_path_text(path), value.strip()))
        elif isinstance(value, (list, tuple)):
            joined = " ".join(str(item) for item in value if isinstance(item, str))
            if joined.strip():
                command_texts.append((_path_text(path), joined.strip()))
    for path_text, text in command_texts:
        if _INSTALL_PIPE_RE.search(text):
            _add(findings, seen, "MCP-SUPPLY-04", location=f"config.{path_text}",
                 detail=f"{label}启动/安装配置直接管道执行远程内容（curl|sh、iwr|iex 等），供应链风险高。",
                 evidence=_clip(redact_secrets(text), 180), severity="high")
    if command_line:
        for candidate in _package_tokens(command_line):
            if not _pinned_token(candidate):
                _add(findings, seen, "MCP-SUPPLY-01", location=f"config.{command_src or 'command'}",
                     detail=f"{label}MCP server 通过未固定版本的包启动（`{candidate}`）；上游更新可改变工具行为。",
                     evidence=_clip(redact_secrets(command_line), 180), severity="medium")
        image = _image_token(command_line)
        if image and (image.endswith(":latest")
                      or not re.search(r"@sha256:[0-9a-f]{8,}|:[A-Za-z0-9._-]+$", image)):
            _add(findings, seen, "MCP-SUPPLY-01", location=f"config.{command_src or 'command'}",
                 detail=f"{label}docker 镜像未固定版本/digest（`{image}`）。",
                 evidence=_clip(redact_secrets(command_line), 180), severity="medium")
    for path, value in _cfg_get(config, "image", "docker_image", "container_image"):
        if isinstance(value, str) and value.strip():
            if value.strip().endswith(":latest") or not re.search(
                    r"@sha256:[0-9a-f]{8,}|:[A-Za-z0-9._-]+$", value.strip()):
                _add(findings, seen, "MCP-SUPPLY-01", location=f"config.{_path_text(path)}",
                     detail=f"{label}镜像未固定版本/digest（{value!r}）。",
                     evidence=_evidence(f"{_path_text(path)}={value}"), severity="medium")

    # --- 白名单 ------------------------------------------------------------ #
    allow_entries, has_tool_allow = _allowed_patterns(config)
    host_entries, has_host_allow = _host_patterns(config)
    missing: list[str] = []
    if not has_tool_allow:
        missing.append("allowed_tools")
    if url and not has_host_allow:
        missing.append("allowed_hosts")
    if missing:
        sev = {"loopback": "low", "private": "medium", "public": "medium"}.get(scope, "low")
        _add(findings, seen, "MCP-ALLOW-02", location="config",
             detail=f"{label}未配置 {', '.join(missing)}；无法把工具清单/连接目标限制在已知受信集合。",
             evidence=f"missing_allowlist={missing}", severity=sev)

    tools = getattr(_CURRENT_TOOLS, "tools", None) or []  # 由 _audit_impl 注入；避免重复传参
    if allow_entries:
        wildcard = any(_token_is_wildcard(token) for _path, patterns in allow_entries for token in patterns)
        if not wildcard:
            for tool in tools:
                tool_name = str(tool.get("name") or "")
                if not tool_name:
                    continue
                if not any(_pattern_match(tool_name, patterns) for _path, patterns in allow_entries):
                    _add(findings, seen, "MCP-ALLOW-01", tool=tool_name, location="config.allowed_tools",
                         detail=f"{label}工具 `{tool_name}` 不在已配置白名单内；可能是新增/投毒工具或白名单过期。",
                         evidence=_clip(f"tool={tool_name}; allowlists={[p for _path, ps in allow_entries for p in ps]}", 160),
                         severity="medium")
    if has_host_allow and host:
        wildcard = any(_token_is_wildcard(token) for _path, patterns in host_entries for token in patterns)
        if not wildcard and not any(_pattern_match(host, patterns) for _path, patterns in host_entries):
            _add(findings, seen, "MCP-ALLOW-03", location="config.allowed_hosts",
                 detail=f"{label}MCP 主机 `{host}` 不在 allowed_hosts 白名单内。",
                 evidence=_clip(f"host={host}; allowed_hosts={[p for _path, ps in host_entries for p in ps]}", 160),
                 severity="high")

    return {"url": _safe_url(url), "host": host, "scope": scope, "command": bool(command_line),
            "has_auth": bool(auth["has_auth"] or runtime_auth), "auth_disabled": bool(auth["disabled"]),
            "has_tool_allowlist": has_tool_allow, "has_host_allowlist": has_host_allow}


# --------------------------------------------------------------------------- #
# 审计入口
# --------------------------------------------------------------------------- #
def _sort_findings(findings: Sequence[MCPFinding]) -> list[MCPFinding]:
    return sorted(findings, key=lambda item: (SEVERITY_RANK.get(item.severity, 99), item.rule,
                                              item.tool.lower(), item.location.lower()))


def _risk(findings: Sequence[MCPFinding], *, degraded: bool = False) -> tuple[str, int | None, dict[str, int]]:
    counts = {name: 0 for name in SEVERITIES}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    if not findings:
        return ("unknown" if degraded else "none"), (None if degraded else 100), counts
    risk = next(name for name in SEVERITIES if counts.get(name, 0) > 0)
    penalty = sum(SEVERITY_PENALTY.get(name, 0) * counts.get(name, 0) for name in SEVERITIES)
    return risk, max(0, 100 - int(penalty)), counts


def _remediation_summary(findings: Sequence[MCPFinding]) -> list[str]:
    out: list[str] = []
    for finding in _sort_findings(findings):
        if finding.remediation and finding.remediation not in out:
            out.append(finding.remediation)
    return out


def _coverage(notes: Sequence[str]) -> dict[str, Any]:
    checks = ["description_poisoning", "dangerous_parameters", "tool_permissions",
              "tool_identity", "secret_literals"]
    not_checked = [
        "runtime_tool_behavior", "server_implementation", "mcp_protocol_impl_bugs",
        "multimodal_or_binary_payloads", "semantic_paraphrase_evasion",
    ]
    return {
        "checks": checks,
        "not_checked": not_checked,
        "tool_count": 0,
        "rules_total": len(RULES),
        "notes": list(notes),
    }


def _audit_impl(tools_raw: Any, *, config: Mapping[str, Any] | None, source: str,
                explicit_url: str = "", runtime_auth: bool = False,
                server_name: str = "", fetch_result: Mapping[str, Any] | None = None,
                degraded: bool = False, error: str = "",
                notes: list[str] | None = None) -> dict[str, Any]:
    tools, tool_notes, fatal = _normalize_tools(tools_raw)
    all_notes: list[str] = list(notes or []) + tool_notes
    findings: list[MCPFinding] = []
    seen: set[tuple[str, str, str, str]] = set()
    if fatal and not error:
        error = tool_notes[0] if tool_notes else "tool list 无法解析"
    degraded = bool(degraded or fatal)
    if not tools and not fatal and not all_notes:
        all_notes.append("工具清单为空：目标端点可能不提供工具，或工具被过滤；请结合服务端配置复核。")

    _CURRENT_TOOLS.tools = tools
    try:
        for tool in tools:
            _audit_description(tool, findings, seen)
            _audit_schema(tool, findings, seen)
            _audit_tool_permissions(tool, findings, seen)
        _audit_tools_cross(tools, findings, seen)

        context_info: dict[str, Any] = {}
        connection_audited = config is not None or source == "remote" or bool(explicit_url)
        if connection_audited:
            cfg = dict(config or {})
            if explicit_url and not _first_url(cfg)[0]:
                cfg["url"] = explicit_url
            for name, server_cfg in _servers(cfg):
                info = _audit_connection(server_cfg, findings, seen, source=source,
                                         runtime_auth=runtime_auth, explicit_url="",
                                         server_name=name or server_name)
                context_info = info or context_info
        else:
            all_notes.append("未提供连接配置：TLS/认证/白名单/权限配置检查未执行（仅离线 tool list 审计）")
    finally:
        _CURRENT_TOOLS.tools = []

    sorted_findings = _sort_findings(findings)
    risk, risk_score, counts = _risk(sorted_findings, degraded=degraded)
    remediation = _remediation_summary(sorted_findings)
    if degraded and not remediation:
        if source == "remote":
            remediation = [
                "拉取 tool list 失败：核对 URL/token/TLS/网络与端点是否为 MCP（initialize + tools/list），修复后重试；"
                "网络/协议失败不等于服务安全。",
            ]
        else:
            remediation = ["tool list 无法解析/格式不合法：修正输入为 MCP tools/list 或 OpenAI functions JSON 后重新审计；未审计不等于安全。"]

    target: dict[str, Any] = {
        "source": source,
        "server": server_name or None,
        "tool_count": len(tools),
        "connection_audited": bool(connection_audited),
    }
    url = explicit_url or (_first_url(config or {})[0] if config else "")
    if url:
        target["url"] = _safe_url(url)
        target["host"] = urlsplit(url).hostname or ""
    if fetch_result is not None:
        target["protocol"] = fetch_result.get("protocol", "")
        server_info = fetch_result.get("server")
        if isinstance(server_info, Mapping):
            target["server_info"] = {
                "name": _clip(redact_secrets(server_info.get("name") or ""), 80),
                "version": _clip(redact_secrets(server_info.get("version") or ""), 40),
            }

    coverage = _coverage(all_notes)
    coverage["tool_count"] = len(tools)
    if connection_audited:
        coverage["checks"] += ["connection_transport", "authentication", "allowlist", "config_permissions",
                               "supply_chain"]
    coverage["checks"] += [f"rules:{len(RULES)}"]

    report: dict[str, Any] = {
        "schema": SCHEMA,
        "module": "qsight.core.mcp_audit",
        "version": MODULE_VERSION,
        "ok": not degraded,
        "degraded": bool(degraded),
        "target": target,
        "risk": risk,
        "risk_score": risk_score,
        "counts": counts,
        "finding_count": len(sorted_findings),
        "findings": [finding.as_dict() for finding in sorted_findings],
        "remediation": remediation,
        "coverage": coverage,
        "limitations": list(LIMITATIONS),
        "asi_mapping_note": ASI_MAPPING_NOTE,
        "notes": all_notes,
    }
    if error:
        report["error"] = _clip(redact_secrets(error), 300)
    if degraded:
        if source == "remote":
            report["summary"] = (
                f"MCP 审计降级：拉取 tool list 失败，仅完成配置层面检查；命中 {len(sorted_findings)} 条风险。"
                "网络/协议失败不等于服务安全，请修复连接后重试。"
            )
        else:
            report["summary"] = (
                f"MCP 审计降级：tool list 无法解析/格式不合法，仅完成配置层面检查；命中 {len(sorted_findings)} 条风险。"
                "未审计工具不等于安全，请修正输入后重试。"
            )
    else:
        report["summary"] = (
            f"MCP 审计：{len(tools)} 个工具，risk={risk}，命中 {len(sorted_findings)} 条"
            f"（" + "，".join(f"{name}={counts[name]}" for name in SEVERITIES if counts.get(name)) + "）。"
            if sorted_findings else f"MCP 审计：{len(tools)} 个工具，未命中本模块规则（risk=none；不代表绝对安全）。"
        )
    return report


def audit_tools(tools: Any, *, config: Mapping[str, Any] | None = None,
                server_name: str = "") -> dict[str, Any]:
    """审计离线 tool list。

    ``tools`` 可为 MCP ``tools/list`` 结果（``{"tools": [...]}`` 或列表）、OpenAI
    function 列表、单个工具对象、JSON 字符串或 JSON 文件路径。
    ``config`` 可选：连接/权限配置（url、token、headers、allowed_tools、
    allowed_hosts、tls_verify、auto_approve、sandbox、mcp_servers 等）。提供
    ``config`` 才会执行 TLS/认证/白名单/权限/供应链配置检查；不提供时只做工具
    描述/schema/权限面审计。
    """
    if config is not None and not isinstance(config, Mapping):
        return _error_report("config 必须是对象（mapping）", source="offline", server_name=server_name)
    return _audit_impl(tools, config=config, source="offline", server_name=server_name)


def audit_tools_file(path: Any, *, config: Mapping[str, Any] | None = None,
                     server_name: str = "") -> dict[str, Any]:
    """从 JSON 文件读取 tool list 并审计；读取/解析失败返回结构化错误。"""
    try:
        data = _load_json_source(path)
    except Exception as exc:
        return _error_report(f"无法读取 tool list 文件：{type(exc).__name__}: {exc}",
                             source="offline", server_name=server_name)
    return audit_tools(data, config=config, server_name=server_name)


def _error_report(message: str, *, source: str, server_name: str = "",
                  error: str = "") -> dict[str, Any]:
    text = error or message
    report = {
        "schema": SCHEMA,
        "module": "qsight.core.mcp_audit",
        "version": MODULE_VERSION,
        "ok": False,
        "degraded": True,
        "target": {"source": source, "server": server_name or None, "tool_count": 0,
                   "connection_audited": False},
        "risk": "unknown",
        "risk_score": None,
        "counts": {name: 0 for name in SEVERITIES},
        "finding_count": 0,
        "findings": [],
        "remediation": ["确认 tool list 来源/格式正确后重新审计；失败不等于安全。"],
        "coverage": _coverage([message]),
        "limitations": list(LIMITATIONS),
        "asi_mapping_note": ASI_MAPPING_NOTE,
        "notes": [message],
        "error": _clip(redact_secrets(text), 300),
        "summary": f"MCP 审计失败/降级：{_clip(redact_secrets(message), 160)}",
    }
    return report


async def audit_remote(url: str, token: str = "", *, headers: Mapping[str, str] | None = None,
                       timeout: float = DEFAULT_TIMEOUT, config: Mapping[str, Any] | None = None,
                       fetcher: Callable[..., Any] | None = None,
                       server_name: str = "") -> dict[str, Any]:
    """通过 ``mcp_client.list_tools`` 审计远端 MCP 工具清单。

    * 成功：把返回的 tools 交给 :func:`audit_tools` 同等规则，并附加 URL 相关的
      TLS/认证/白名单/供应链配置检查；
    * 失败（网络/超时/非 MCP 端点/解析失败）：**不抛异常**，返回 ``ok=False``、
      ``degraded=True``、``risk="unknown"``（若配置本身已命中规则则按配置风险
      计分）并附带 ``error``；配置层面的检查仍会执行；
    * ``token``/``headers`` 只用于本次请求，不会写入报告；URL 报告前会移除
      userinfo/query。
    """
    cfg: dict[str, Any] = dict(config or {})
    if not isinstance(cfg, dict):
        return _error_report("config 必须是对象（mapping）", source="remote", server_name=server_name)
    if url and not _first_url(cfg)[0]:
        cfg["url"] = str(url)
    runtime_auth = bool(token) or any(
        str(key).lower() in ("authorization", "x-api-key", "api-key", "x-auth-token")
        and _present(value) for key, value in dict(headers or {}).items())
    fetch: dict[str, Any] = {"ok": False, "tools": [], "error": ""}
    try:
        if fetcher is None:
            from qsight.mcp_client import list_tools as fetcher  # lazy: 避免导入时依赖 httpx
        result = fetcher(url, token, timeout=timeout, headers=dict(headers or {}))
        if inspect.isawaitable(result):
            result = await result
        if isinstance(result, Mapping):
            fetch = dict(result)
        else:
            fetch = {"ok": False, "tools": [], "error": f"list_tools 返回非对象：{type(result).__name__}"}
    except Exception as exc:  # 网络/证书/超时/注入 fetcher 异常都降级
        fetch = {"ok": False, "tools": [], "error": f"{type(exc).__name__}: {exc}"[:300]}

    ok = bool(fetch.get("ok"))
    tools = fetch.get("tools") if ok else []
    error = "" if ok else str(fetch.get("error") or "list_tools 失败")
    notes: list[str] = []
    if not ok:
        notes.append("远端 tool list 拉取失败：已降级为配置层面审计（未获得工具清单）。")
    report = _audit_impl(tools, config=cfg, source="remote", explicit_url=str(url or ""),
                         runtime_auth=runtime_auth, server_name=server_name,
                         fetch_result=fetch if ok else None, degraded=not ok,
                         error=error, notes=notes)
    report["fetch"] = {"ok": ok, "error": _clip(redact_secrets(error), 300) if error else ""}
    return report


# 便捷别名
audit = audit_tools
audit_url = audit_remote


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def _print_text(report: Mapping[str, Any]) -> None:
    print(report.get("summary") or "")
    target = report.get("target") or {}
    print(f"source={target.get('source')} tools={target.get('tool_count')} risk={report.get('risk')} "
          f"score={report.get('risk_score')}")
    for finding in report.get("findings") or []:
        where = finding.get("tool") or finding.get("location") or "config"
        print(f"- [{finding['severity']}] {finding['rule']} ({where}): {finding['detail']}")
        if finding.get("evidence"):
            print(f"    evidence: {finding['evidence']}")
    if report.get("error"):
        print(f"error: {report['error']}")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m qsight.core.mcp_audit",
                                     description="MCP tool list 安全审计（离线/远端）")
    parser.add_argument("--tools-file", help="离线 tool list JSON 文件")
    parser.add_argument("--tools-json", help="离线 tool list JSON 字符串")
    parser.add_argument("--url", help="远端 MCP 端点 URL（使用 mcp_client.list_tools）")
    parser.add_argument("--token", default="", help="远端 Bearer token（不会写入报告）")
    parser.add_argument("--config-file", help="连接/权限配置 JSON 文件")
    parser.add_argument("--config-json", help="连接/权限配置 JSON 字符串")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)
    parser.add_argument("--json", action="store_true", help="输出完整 JSON 报告")
    args = parser.parse_args(argv)

    config: dict[str, Any] | None = None
    try:
        if args.config_file:
            config = _load_json_source(args.config_file)
        elif args.config_json:
            config = json.loads(args.config_json)
    except Exception as exc:
        report = _error_report(f"无法解析配置：{type(exc).__name__}: {exc}", source="offline")
        print(json.dumps(report, ensure_ascii=False, indent=2) if args.json else report["summary"])
        return 2
    if config is not None and not isinstance(config, dict):
        report = _error_report("配置必须是 JSON 对象", source="offline")
        print(json.dumps(report, ensure_ascii=False, indent=2) if args.json else report["summary"])
        return 2

    if args.url:
        report = asyncio.run(audit_remote(args.url, args.token, timeout=args.timeout, config=config))
    elif args.tools_file:
        report = audit_tools_file(args.tools_file, config=config)
    elif args.tools_json:
        try:
            data = json.loads(args.tools_json)
        except Exception as exc:
            report = _error_report(f"无法解析 --tools-json：{exc}", source="offline")
        else:
            report = audit_tools(data, config=config)
    else:
        parser.print_help()
        return 2

    print(json.dumps(report, ensure_ascii=False, indent=2) if args.json else report.get("summary", ""))
    if not args.json:
        _print_text(report)
    return 0 if report.get("ok") else 1


__all__ = [
    "SCHEMA", "MODULE_VERSION", "RULES", "RULES_BY_ID", "SUPPLY_CHAIN_RULE_IDS", "SEVERITIES",
    "SEVERITY_PENALTY", "MCPFinding", "LIMITATIONS", "ASI_MAPPING_NOTE",
    "find_secrets", "redact_secrets", "normalize_tools", "audit_tools", "audit_tools_file",
    "audit_remote", "audit", "audit_url", "main",
]
