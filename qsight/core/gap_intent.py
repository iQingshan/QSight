"""docs/357 P1：缺口驱动 Intent（Goal - State → Gap → Intent → 闭环）。

为什么
------
docs/357 §2.4 / §4 P1 指出：QSight 的意图常常是"再试一个参数 / 再打一个端点"，
而不是从**目标与当前状态的差**反推"下一步最少要补什么"。本模块把这条思路落成
一个只读、纯计算的投影：

    Goal（objective / goals）
      - State（hypothesis / mainline / world / facts / findings / negative evidence）
      = Gaps（auth_session / access_idor / object_id / input_oracle /
              file_upload / privilege / impact）
      → Intent（要补哪个 gap、预期证据、失败后关闭哪个方向、首选工具）
      → 轻量优先级（evidence_gain + goal_contribution - cost - risk）

设计边界
--------
* **只读投影**：不新增表、不写 finding/hypothesis/mainline、不改任务目标；每次从
  既有事实源现算（调用方也可注入已收集的上下文避免重复读）。底层读取沿用各模块
  既有入口（如 ``world_state.snapshot`` 在启用持久化时会按既有行为刷新自身快照）。
* **不绑定任何题目/域名/路径**：所有 gap 类型都来自通用安全语义关键词与结构字段
  （preconditions / routes / findings / sessions 等），动作里的目标只取自已观测的
  world_state 路由，绝不写死目标。
* **可失败即关闭**：每个 Intent 都带 ``failure_closure``（失败后关闭哪个方向）与
  ``expected_fact_updates``（完成后哪些 fact 可更新）；被 negative evidence 的
  closed 方向或已尝试动作覆盖的 Intent 会被标记 ``closed`` / ``tried``，不作为
  候选再消费。
* **观测 ≠ 判断 ≠ 已验证**：仅观测到 cookie/token 字段不算有效会话；verified
  finding 未 impact-proven 只算 impact 缺口，不当作目标达成。

对外入口
--------
纯函数：``gap_type_for_text`` / ``goal_facets`` / ``detect_gaps`` / ``build_intents``
/ ``rank_intents`` / ``plan_from_evidence`` / ``summarize_plan`` / ``match_intent``。
异步薄适配：``collect_evidence`` / ``build_plan``（store 首参，与其它 core 模块一致）。
候选适配：``as_probe_candidates``（solver_controller 证据探针后备候选）与
``as_recovery_candidates``（exploit_builder 停滞恢复候选）；两者都排在同源既有
候选之后，不改变既有候选顺序。
"""

from __future__ import annotations

import contextlib
import copy
import hashlib
import json
import re
from collections.abc import Iterable, Mapping, Sequence
from datetime import datetime, timezone
from typing import Any

__all__ = [
    "DEFAULT_MAX_CHARS",
    "GAP_TYPES",
    "INTENT_SPECS",
    "MAX_GAPS",
    "MAX_INTENTS",
    "SCHEMA_VERSION",
    "SOURCE_TAG",
    "as_probe_candidates",
    "as_recovery_candidates",
    "build_intents",
    "build_plan",
    "collect_evidence",
    "detect_gaps",
    "gap_type_for_text",
    "gap_types_for_text",
    "goal_facets",
    "intent_specs",
    "match_intent",
    "plan_from_evidence",
    "rank_intents",
    "render",
    "spec_for",
    "summarize_plan",
]

SCHEMA_VERSION = 1
SOURCE_TAG = "gap_intent"
MAX_GAPS = 8
MAX_INTENTS = 6
DEFAULT_MAX_CHARS = 1200

#: gap 类型（顺序即展示/稳定排序顺序；与 docs/357 P1 的映射一致）。
GAP_TYPES: tuple[str, ...] = (
    "auth_session",
    "access_idor",
    "object_id",
    "input_oracle",
    "file_upload",
    "privilege",
    "impact",
)

_TYPE_ORDER = {t: i for i, t in enumerate(GAP_TYPES)}

#: 优先级 = 50 + 20 × (evidence_gain + goal_contribution - cost - risk)（docs/357 P1）。
#: 各项取值 0..1；同分时按 gap 类型顺序与 id 稳定排序。
PRIORITY_BASE = 50.0
PRIORITY_SCALE = 20.0
CLOSED_FACTOR = 0.12
TRIED_FACTOR = 0.3
FOCUS_BONUS = 2.0
#: 假设的具体 minimal_test 已尝试、只能退回 spec 通用动作时的小惩罚（泛化动作更弱）。
FALLBACK_ACTION_PENALTY = 4.0

# --------------------------------------------------------------------------- #
# Intent specs：每个 gap 类型 → 预期证据 / 失败关闭 / 首选工具 / 基础权重
# --------------------------------------------------------------------------- #
#: 工具名全部来自 worker 真实绑定集合（http_request / browser / identity_action /
#: run_oracle / blind_extract / probe_matrix / graph_walk / read_file），worker 端
#: 按实际绑定过滤，缺失时自然回退到 fallback_tool（http_request）。
INTENT_SPECS: dict[str, dict[str, Any]] = {
    "auth_session": {
        "gap_type": "auth_session",
        "label": "认证/会话缺口",
        "goal_facet": "有效身份/会话",
        "description": (
            "目标需要已认证身份或会话，但当前状态缺少可用凭据/会话，"
            "或登录态/身份上下文尚未被验证。"
        ),
        "expected_evidence": (
            "最小请求出现可判定的身份/会话差异：受保护入口由 401/403 变为 200/302，"
            "或响应/会话记录出现当前账号身份上下文；或登录结果使会话/凭据状态变为有效。"
            "记录来源、账号、时间与请求/响应摘要；仅看到 cookie/token 字段或旧会话不算。"
        ),
        "failure_closure": (
            "覆盖范围内登录/会话验证被明确拒绝（401/403、凭据失效/过期、无可用登录入口）"
            "→ 关闭 auth_session 方向，不重复登录尝试；记录阻塞并回退到 access/对象缺口。"
        ),
        "expected_fact_updates": [
            "会话/凭据状态（账号、来源、时间、有效期）",
            "受保护入口的访问结果差异（匿名 vs 已认证）",
        ],
        "preferred_tools": ["http_request", "identity_action", "browser"],
        "fallback_tool": "http_request",
        "probe_action": (
            "验证认证/会话缺口：对需要身份的入口发起一次最小请求，比较匿名与登录后"
            "（或登录前后）的状态码/响应差异，确认是否已取得有效会话"
        ),
        "evidence_gain": 0.90,
        "goal_contribution": 0.88,
        "cost": 0.25,
        "risk": 0.18,
    },
    "access_idor": {
        "gap_type": "access_idor",
        "label": "访问控制/越权缺口",
        "goal_facet": "访问控制边界（越权）",
        "description": (
            "已能访问目标，但不同身份/对象之间的访问控制边界尚未验证，"
            "或已观察到 403/拒绝访问但未确认是否可绕过。"
        ),
        "expected_evidence": (
            "用两个不同身份或对象做最小对照，观察到可复现的越权差异"
            "（A 身份可读取/修改 B 的对象，或低权限可访问高权限接口），"
            "并记录请求/响应与对象归属证据；仅 403/404 或猜测不算。"
        ),
        "failure_closure": (
            "覆盖范围内多种身份/对象组合均被一致拒绝或只返回自身数据（无越权差异）"
            "→ 关闭该 access/IDOR 方向并保留负证据；不重复同参数组合。"
        ),
        "expected_fact_updates": [
            "访问控制矩阵（身份 × 对象 × 结果）",
            "越权差异的请求/响应与对象归属证据",
        ],
        "preferred_tools": ["http_request", "browser"],
        "fallback_tool": "http_request",
        "probe_action": (
            "验证访问控制/越权缺口：用两个不同身份或对象对同一入口做最小对照，"
            "确认是否出现越权读取/修改差异"
        ),
        "evidence_gain": 0.82,
        "goal_contribution": 0.85,
        "cost": 0.30,
        "risk": 0.25,
    },
    "object_id": {
        "gap_type": "object_id",
        "label": "对象标识/归属缺口",
        "goal_facet": "对象标识与归属信息",
        "description": (
            "入口需要对象标识（ID/编号/归属），但当前缺少可验证的对象 ID 来源、"
            "归属关系或可枚举性证据。"
        ),
        "expected_evidence": (
            "对象标识被服务端识别并返回可区分的对象数据（同类对象字段/归属不同），"
            "且标识来源或规律可复现；仅 404/格式错误/空数据不算。"
        ),
        "failure_closure": (
            "枚举/替换范围内标识均无效（404/400/空数据）或不可区分 → 关闭 object_id "
            "方向，不继续盲猜；改用关联查询/引用遍历/已观测对象等有依据的来源。"
        ),
        "expected_fact_updates": [
            "对象 ID 清单与来源（参数/引用/响应字段）",
            "对象归属与可访问性结果",
        ],
        "preferred_tools": ["probe_matrix", "http_request", "graph_walk"],
        "fallback_tool": "http_request",
        "probe_action": (
            "验证对象标识/归属缺口：对已观测入口的对象标识做一次最小替换/对照"
            "（同类型对象的另一个 ID），确认服务端是否返回可区分的对象数据"
        ),
        "evidence_gain": 0.70,
        "goal_contribution": 0.70,
        "cost": 0.35,
        "risk": 0.30,
    },
    "input_oracle": {
        "gap_type": "input_oracle",
        "label": "输入/oracle 缺口",
        "goal_facet": "可复现输入判据（oracle）",
        "description": (
            "存在可控输入/候选发现，但缺少稳定可复现的判据（oracle）证明输入影响"
            "服务端行为，或正负对照无法区分。"
        ),
        "expected_evidence": (
            "同一输入点的正/负对照可稳定区分（可复现差异，或稳定盲 oracle），"
            "并能证明输入影响服务端行为；oracle 不稳定、仅一次偶然差异不算。"
        ),
        "failure_closure": (
            "正/负对照无法稳定分离或多次尝试无差异 → 关闭该输入/oracle 方向并记录"
            "负证据；不重复相同 payload，换输入点/假设或 oracle 类型。"
        ),
        "expected_fact_updates": [
            "可复现 oracle 判据（正/负对照结果与重复次数）",
            "输入点、参数/编码上下文与响应差异摘要",
        ],
        "preferred_tools": ["run_oracle", "blind_extract", "http_request"],
        "fallback_tool": "http_request",
        "probe_action": (
            "验证输入/oracle 缺口：对已观测输入点做一次最小正/负对照并重复确认差异"
            "能否稳定区分，记录判据"
        ),
        "evidence_gain": 0.85,
        "goal_contribution": 0.80,
        "cost": 0.35,
        "risk": 0.25,
    },
    "file_upload": {
        "gap_type": "file_upload",
        "label": "文件/上传缺口",
        "goal_facet": "文件/上传路径的可控效果",
        "description": (
            "目标涉及文件/上传/下载/解析等能力，或已发现上传/文件入口，"
            "但文件在服务端的可读/可写/可执行/解析效果尚未验证。"
        ),
        "expected_evidence": (
            "上传或文件路径产生服务端可观察效果（文件可被读取/写入/执行/覆盖，"
            "或解析/预览返回受控内容），并记录文件名/类型/路径与请求/响应；"
            "仅上传成功无后续影响不算。"
        ),
        "failure_closure": (
            "覆盖范围内上传/文件读写被拒绝、文件不可达或只得到无害静态内容 "
            "→ 关闭该 file/upload 方向并记录负证据；不重复同类型 payload。"
        ),
        "expected_fact_updates": [
            "上传/文件路径与可达性结果（类型、位置、权限）",
            "文件内容/执行/解析效果的证据",
        ],
        "preferred_tools": ["http_request", "browser", "read_file"],
        "fallback_tool": "http_request",
        "probe_action": (
            "验证文件/上传缺口：对已观测文件/上传入口提交一个最小无害文件，"
            "再通过可读回显/预览/访问路径确认其服务端效果"
        ),
        "evidence_gain": 0.78,
        "goal_contribution": 0.75,
        "cost": 0.35,
        "risk": 0.30,
    },
    "privilege": {
        "gap_type": "privilege",
        "label": "权限/角色提升缺口",
        "goal_facet": "高权限能力/角色",
        "description": (
            "目标需要管理员/高权限能力，或已发现管理/特权入口，"
            "但低权限身份能否取得高权限能力/角色尚未验证。"
        ),
        "expected_evidence": (
            "低权限身份在最小请求后取得高权限能力/角色（管理接口 200、出现高权限"
            "菜单/操作生效），且可重复；仅角色字段或推测不算。"
        ),
        "failure_closure": (
            "低权限身份在覆盖范围内无法提升或访问高权限资源（一致 403/无高权限差异）"
            "→ 关闭该 privilege 方向并记录负证据；不重复相同提权路径。"
        ),
        "expected_fact_updates": [
            "角色/权限上下文与实际权限差异",
            "高权限操作的效果证据（响应/状态变化）",
        ],
        "preferred_tools": ["identity_action", "http_request", "browser"],
        "fallback_tool": "http_request",
        "probe_action": (
            "验证权限/角色缺口：用低权限身份对已观测管理/特权入口发起一次最小请求，"
            "对照高权限应产生的响应/操作差异"
        ),
        "evidence_gain": 0.75,
        "goal_contribution": 0.88,
        "cost": 0.35,
        "risk": 0.35,
    },
    "impact": {
        "gap_type": "impact",
        "label": "目标级影响缺口",
        "goal_facet": "目标级影响/目标物",
        "description": (
            "目标要求读取/取得受保护数据或目标物，但当前状态尚无目标级影响证据"
            "（verified finding 未推进到 impact，或目标尚未被证明）。"
        ),
        "expected_evidence": (
            "目标级影响可复现并指向目标物/受保护数据（读取/修改目标数据、执行受控"
            "操作，或平台接受目标物/记录 impact-proven），证据可引用；仅候选/推断不算。"
        ),
        "failure_closure": (
            "覆盖范围内无法把已验证发现推进为目标级影响（数据不可达/未受控/平台不接受）"
            "→ 关闭当前 impact 方向，回退到最深的已验证前置缺口并保留负证据。"
        ),
        "expected_fact_updates": [
            "目标级影响证据（请求/响应、读取内容摘要、平台接受记录）",
            "已验证 finding → impact 的引用关系",
        ],
        "preferred_tools": ["http_request", "blind_extract", "read_file"],
        "fallback_tool": "http_request",
        "probe_action": (
            "验证目标级影响缺口：沿已验证发现做一次最小利用/读取，确认能取得目标物或"
            "受保护数据并记录可引用证据"
        ),
        "evidence_gain": 0.95,
        "goal_contribution": 1.00,
        "cost": 0.45,
        "risk": 0.35,
    },
}

#: 每个 spec 的首选工具 = preferred_tools[0]（与 worker 端 preferred_tool 字段同名，便于直接消费）。
for _spec in INTENT_SPECS.values():
    _spec["preferred_tool"] = _spec["preferred_tools"][0]

DEFAULT_GAP_TYPE = "impact"


def intent_specs() -> dict[str, dict[str, Any]]:
    """返回 Intent spec 注册表的深拷贝（供 planner/测试只读检查）。"""
    return copy.deepcopy(INTENT_SPECS)


def spec_for(gap_type: Any) -> dict[str, Any]:
    """取某个 gap 类型的 Intent spec；未知类型回退到 impact spec（保留原类型名）。"""
    key = str(gap_type or "").strip().lower()
    spec = copy.deepcopy(INTENT_SPECS.get(key) or INTENT_SPECS[DEFAULT_GAP_TYPE])
    spec["gap_type"] = key or DEFAULT_GAP_TYPE
    return spec


# --------------------------------------------------------------------------- #
# 通用文本/结构小工具
# --------------------------------------------------------------------------- #
def _lower(value: Any) -> str:
    return str(value or "").strip().lower()


def _clip(value: Any, limit: int) -> str:
    text = " ".join(str(value or "").split())
    if limit <= 0:
        return ""
    return text[:limit] if len(text) > limit else text


def _norm(value: Any) -> str:
    return re.sub(r"\s+", " ", str(value or "").strip().lower())


def _fp(value: Any) -> str:
    return _norm(value)[:200]


def _as_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, Mapping):
        return " ".join(_as_text(v) for v in value.values())
    if isinstance(value, (list, tuple, set)):
        return " ".join(_as_text(v) for v in value)
    return str(value)


def _first_text(*values: Any) -> str:
    for value in values:
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def _num(value: Any, default: float = 0.0) -> float:
    if isinstance(value, bool) or value is None:
        return default
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _push(bucket: list[Any], value: Any, limit: int) -> None:
    if value in (None, ""):
        return
    if value not in bucket:
        bucket.append(value)
    if len(bucket) > limit:
        del bucket[limit:]


def _hash8(text: Any) -> str:
    return hashlib.sha1(str(text or "").encode("utf-8", "replace")).hexdigest()[:8]


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _split_items(text: Any) -> list[str]:
    raw = str(text or "").strip()
    if not raw:
        return []
    return [p.strip() for p in re.split(r"[｜|]", raw) if p.strip()]


# --------------------------------------------------------------------------- #
# 关键词 → gap type（通用安全语义；不含任何题目/域名/路径）
# --------------------------------------------------------------------------- #
#: 匹配优先级：具体能力词优先，避免"管理员权限"被 access 的"权限"抢走。
_TYPE_MATCH_ORDER: tuple[str, ...] = (
    "file_upload", "privilege", "auth_session", "object_id", "access_idor", "input_oracle", "impact",
)

_GAP_KEYWORDS: dict[str, tuple[str, ...]] = {
    "auth_session": (
        "会话", "登录态", "登录", "认证", "鉴权", "凭据", "口令", "密码", "cookie", "session",
        "jwt", "token", "auth", "login", "sign in", "signin", "credential", "bearer", "session id",
    ),
    "access_idor": (
        "越权", "idor", "访问控制", "未授权访问", "越权访问", "越权读取", "他人数据", "他人",
        "水平越权", "垂直越权", "403", "forbidden", "access control", "broken access",
        "authorization", "authorisation", "access denied", "无权访问", "权限校验", "访问他人",
        "角色越权", "权限绕过", "access bypass", "未授权",
    ),
    "object_id": (
        "对象 id", "对象id", "object_id", "object id", "对象标识", "对象编号", "标识符",
        "id 参数", "id参数", "user_id", "order_id", "file_id", "doc_id", "item_id",
        "account_id", "对象归属", "归属信息", "id 枚举", "枚举 id", "枚举id", "猜 id", "猜id",
        "遍历 id", "identifier", "uuid", "编号遍历",
    ),
    "input_oracle": (
        "oracle", "判据", "回显", "盲注", "注入", "payload", "输入点", "正负对照", "差分",
        "ssti", "template", "模板", "主题", "渲染", "xss", "sql", "反序列化", "命令执行",
        "unstable", "无法区分", "无法分离", "fuzz", "注入点", "可控输入", "输入校验",
        "参数校验",
    ),
    "file_upload": (
        "上传", "附件", "头像", "文件", "主题包", "压缩包", "解压", "下载", "upload",
        "attachment", "avatar", "file", "download", "export", "import", "zip",
        "path traversal", "路径穿越", "任意文件", "文件读取", "文件写入", "webshell",
        "文件上传",
    ),
    "privilege": (
        "管理员", "管理后台", "后台管理", "admin", "administrator", "提权", "特权",
        "superuser", "privilege", "权限提升", "角色提升", "role escalation", "管理权限",
        "admin panel", "管理员权限", "root 权限", "越权管理",
    ),
    "impact": (
        "flag", "目标物", "目标达成", "目标级影响", "影响证明", "影响已证明", "受保护数据",
        "敏感数据", "读取目标", "拿到目标", "提交目标", "impact", "proof", "prove",
        "目标证明", "取得目标", "读取 flag", "读取flag", "目标数据",
    ),
}

#: HE/主线的结构化 precondition token → gap type（精确匹配；空串 = 已知但不是缺口）。
_TOKEN_GAP_TYPES: dict[str, str] = {
    "session": "auth_session",
    "credential": "auth_session",
    "credentials": "auth_session",
    "auth": "auth_session",
    "login": "auth_session",
    "cookie": "auth_session",
    "token": "auth_session",
    "authenticated": "auth_session",
    "business_access": "access_idor",
    "authz": "access_idor",
    "authorization": "access_idor",
    "access": "access_idor",
    "idor": "access_idor",
    "object": "object_id",
    "object_id": "object_id",
    "ownership": "object_id",
    "id": "object_id",
    "oracle": "input_oracle",
    "input": "input_oracle",
    "payload": "input_oracle",
    "validation": "input_oracle",
    "fuzz": "input_oracle",
    "upload": "file_upload",
    "file": "file_upload",
    "file_read": "file_upload",
    "file_write": "file_upload",
    "filesystem": "file_upload",
    "attachment": "file_upload",
    "admin": "privilege",
    "role": "privilege",
    "privilege": "privilege",
    "root": "privilege",
    "rbac": "privilege",
    "impact": "impact",
    "proof": "impact",
    "flag": "impact",
    # 已知但不是缺口类（避免把它们误映射到别的类型）
    "network": "",
    "service": "",
    "pivot": "",
    "internal_network": "",
    "internal_service": "",
    "connection": "",
    "goal": "",
}


def _kw_regex(keyword: str) -> re.Pattern[str]:
    kw = str(keyword or "").strip()
    if not kw:
        return re.compile(r"(?!x)x")
    esc = re.escape(kw)
    if re.fullmatch(r"[A-Za-z0-9 _-]+", kw):
        return re.compile(rf"(?<![A-Za-z0-9_]){esc}(?![A-Za-z0-9_])", re.IGNORECASE)
    return re.compile(esc, re.IGNORECASE)


_KW_PATTERNS: dict[str, tuple[tuple[str, re.Pattern[str]], ...]] = {
    t: tuple((kw, _kw_regex(kw)) for kw in kws) for t, kws in _GAP_KEYWORDS.items()
}


def gap_type_for_text(text: Any, *, token: Any = "") -> str:
    """把一段文本/结构化 token 映射到 gap 类型；无法判断返回 ``""``。

    例：``"需要有效会话"`` → ``auth_session``；``"管理员权限"`` → ``privilege``；
    ``token="session"`` → ``auth_session``；``"网络可达"`` → ``""``。
    """
    tok = _lower(token)
    if tok:
        if tok in _TOKEN_GAP_TYPES:
            return _TOKEN_GAP_TYPES[tok]
        # 允许 token 形如 "auth/session" / "need_session" 的复合写法
        for part in re.split(r"[/,;+|\s]+", tok):
            if part in _TOKEN_GAP_TYPES and _TOKEN_GAP_TYPES[part]:
                return _TOKEN_GAP_TYPES[part]
    blob = str(text or "").strip()
    if not blob:
        return ""
    for gap_type in _TYPE_MATCH_ORDER:
        for _kw, pattern in _KW_PATTERNS[gap_type]:
            if pattern.search(blob):
                return gap_type
    return ""


def _gap_type_from_hyp(*texts: Any) -> str:
    """从假设的 claim/class/minimal_test 映射 gap 类型（class 下划线转空格）。"""
    blob = " ".join(_as_text(t).replace("_", " ") for t in texts if t not in (None, ""))
    return gap_type_for_text(blob)


def gap_types_for_text(text: Any) -> list[str]:
    """返回文本命中的**全部** gap 类型（按匹配优先级；用于 negative 方向归类）。"""
    blob = str(text or "").strip()
    if not blob:
        return []
    return [t for t in _TYPE_MATCH_ORDER
            if any(p.search(blob) for _kw, p in _KW_PATTERNS[t])]


def goal_facets(goal_text: Any) -> dict[str, list[str]]:
    """从目标文本提取目标要求的能力面（gap type → 命中的关键词列表）。"""
    text = str(goal_text or "")
    if not text.strip():
        return {}
    out: dict[str, list[str]] = {}
    for gap_type in GAP_TYPES:
        matched = [kw for kw, pattern in _KW_PATTERNS[gap_type] if pattern.search(text)]
        if matched:
            out[gap_type] = matched[:4]
    return out


def _goal_text(objective: Any, goals: Any = ()) -> str:
    parts: list[str] = []
    if isinstance(objective, str) and objective.strip():
        parts.append(objective.strip())
    for g in goals or ():
        if isinstance(g, str):
            text = g.strip()
        elif isinstance(g, Mapping):
            text = _first_text(g.get("objective"), g.get("title"), g.get("text"), g.get("name"),
                               g.get("summary"))
        else:
            text = str(g or "").strip()
        if text and text not in parts:
            parts.append(text)
    return "\n".join(parts)[:4000]


def _goal_clause(goal_text: Any, keywords: Iterable[str]) -> str:
    """取目标文本中命中关键词的最短句/最前子句（用于 gap 的 Goal 侧引用）。"""
    text = str(goal_text or "").strip()
    kws = [str(k) for k in (keywords or ()) if str(k).strip()]
    if not text:
        return ""
    clauses = [c.strip() for c in re.split(r"[\n\r。；;！!？?]+", text) if c.strip()]
    for clause in clauses:
        low = clause.lower()
        if any(k.lower() in low for k in kws):
            return _clip(clause, 160)
    return _clip(clauses[0] if clauses else text, 160)


# --------------------------------------------------------------------------- #
# 状态证据归一化
# --------------------------------------------------------------------------- #
def _row_dict(raw: Any) -> dict[str, Any] | None:
    """把 Mapping / sqlite3.Row 等行对象规范成 dict；其它类型返回 None。"""
    if isinstance(raw, Mapping):
        return dict(raw)
    try:
        if hasattr(raw, "keys"):
            return dict(raw)          # sqlite3.Row 支持 keys()/[] 转 dict
    except Exception:                 # noqa: BLE001
        return None
    return None


def _items(container: Any, key: str) -> list[dict[str, Any]]:
    raw = container.get(key) if isinstance(container, Mapping) else None
    if isinstance(raw, Mapping):
        vals = raw.values()
    elif isinstance(raw, (list, tuple)):
        vals = raw
    else:
        return []
    out: list[dict[str, Any]] = []
    for v in vals:
        d = _row_dict(v)
        if d is not None:
            out.append(d)
    return out


def _looks_unmet(detail: Any) -> bool:
    text = str(detail or "").strip()
    if not text:
        return False
    return bool(re.search(
        r"需要|缺少|缺(?:少|失)?|未满足|未验证|尚未|待(?:验证|确认|获取|满足)|无效|失效|不存在|不可用|"
        r"\bneed(?:s|ed)?\b|\brequire(?:s|d)?\b|\bmissing\b|not\s+(?:met|verified|available|satisfied)|"
        r"\bexpired\b|\binvalid\b",
        text, re.IGNORECASE,
    ))


def _precondition_items(text: Any) -> list[dict[str, Any]]:
    """把 ``✔网络可达｜✘需要有效会话`` 这类前置文本拆成结构化条目。"""
    out: list[dict[str, Any]] = []
    for part in _split_items(text):
        detail = part
        satisfied: bool | None = None
        if detail[:1] in ("✔", "✓", "√"):
            satisfied = True
            detail = detail[1:].strip()
        elif detail[:1] in ("✘", "✗", "✖", "×"):
            satisfied = False
            detail = detail[1:].strip()
        elif _looks_unmet(detail):
            satisfied = False
        if detail:
            out.append({"detail": detail, "satisfied": satisfied, "token": ""})
    return out


def _step_preconditions(step: Mapping[str, Any]) -> list[dict[str, Any]]:
    raw = step.get("preconditions")
    if isinstance(raw, (list, tuple)):
        out: list[dict[str, Any]] = []
        for p in raw:
            if not isinstance(p, Mapping):
                continue
            detail = _first_text(p.get("detail"), p.get("text"), p.get("label"), p.get("token"))
            sat = p.get("satisfied") if "satisfied" in p else p.get("met")
            if sat is None and _looks_unmet(detail):
                sat = False
            out.append({
                "detail": detail, "satisfied": (bool(sat) if sat is not None else None),
                "token": str(p.get("token") or p.get("kind") or ""),
            })
        return out
    return _precondition_items(step.get("precondition"))


def _norm_fact(raw: Any) -> dict[str, Any]:
    d = _row_dict(raw)
    if d is None and isinstance(raw, str):
        d = {"summary": raw}
    if d is None:
        return {"id": 0, "summary": "", "detail": "", "text": _clip(_as_text(raw), 4000),
                "state": "open", "active": True, "payload": {}}
    payload = d.get("payload")
    if isinstance(payload, str):
        with contextlib.suppress(Exception):
            payload = json.loads(payload)
    if not isinstance(payload, Mapping):
        payload = {}
    summary = str(d.get("summary") or d.get("title") or "")
    detail = str(d.get("detail") or d.get("text") or d.get("evidence") or "")
    text = _clip(" ".join(x for x in (summary, detail, _as_text(payload)) if x), 4000)
    state = _lower(d.get("state") or ("open" if d.get("active", True) else "closed"))
    return {
        "id": d.get("id", 0), "summary": summary, "detail": detail, "text": text,
        "state": state, "active": state in ("open", "active", ""), "payload": dict(payload),
    }


def _fact_text(raw: Any) -> str:
    return _norm_fact(raw)["text"]


def _finding_text(f: Mapping[str, Any]) -> str:
    parts = [str(f.get(k) or "") for k in ("title", "evidence", "verify_note", "summary", "description")]
    return _clip(" ".join(p for p in parts if p), 2000)


def _finding_flags(f: Mapping[str, Any]) -> tuple[bool, bool]:
    """返回 (verified, impact_proven)；默认保守（未声明 verify_state 不算 verified）。"""
    status = _lower(f.get("status"))
    vs = _lower(f.get("verify_state"))
    imps = _lower(f.get("impact_state"))
    impact = imps == "impact-proven" or status == "impact-proven"
    verified = vs == "verified" or status == "verified" or impact
    return verified, impact


def _live_sessions(world: Mapping[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for s in _items(world, "sessions"):
        if s.get("stale") is True:
            continue
        state = _lower(s.get("state") or s.get("status") or "open") or "open"
        status = _lower(s.get("status") or state)
        if state in ("open", "active", "valid", "") and status not in (
                "invalid", "expired", "closed", "stale", "revoked"):
            out.append(s)
    return out


def _live_credentials(world: Mapping[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for c in _items(world, "credentials"):
        if c.get("stale") is True:
            continue
        status = _lower(c.get("status") or "unknown")
        token_state = _lower(c.get("token_state"))
        if status in ("expired", "invalid", "blocked", "revoked") or token_state == "expired":
            continue
        out.append(c)
    return out


def _world_texts(world: Mapping[str, Any]) -> list[str]:
    texts: list[str] = []
    for key in ("notes", "services", "accounts", "workspaces", "routes", "versions"):
        for ent in _items(world, key):
            if ent.get("stale") is True:
                continue
            parts = [str(ent.get(k) or "") for k in (
                "summary", "value", "evidence", "note", "kind", "service", "version", "path",
                "url", "label", "account", "tags",
            )]
            text = " ".join(p for p in parts if p).strip()
            if text:
                texts.append(_clip(text, 500))
    return texts


def _route_code(route: Mapping[str, Any]) -> int:
    try:
        return int(route.get("http_status") or 0)
    except (TypeError, ValueError):
        return 0


def _route_denied(route: Mapping[str, Any]) -> bool:
    status = _lower(route.get("status"))
    return _route_code(route) in (401, 403) or status in (
        "denied", "unauthorized", "forbidden", "401", "403")


def _route_target(route: Mapping[str, Any]) -> dict[str, Any]:
    return {k: route.get(k) for k in (
        "key", "method", "url", "path", "host", "port", "http_status", "requires_auth",
        "status", "summary", "evidence") if route.get(k) not in (None, "")}


def _route_label(route: Mapping[str, Any]) -> str:
    method = str(route.get("method") or "").upper()
    url = str(route.get("url") or route.get("path") or "").strip()
    if not url:
        host = str(route.get("host") or "").strip()
        port = route.get("port") or ""
        path = str(route.get("path") or "").strip()
        url = (f"{host}:{port}{path}" if host and port else (host or path)).strip()
    prefix = "" if method in ("", "*") else f"{method} "
    label = f"{prefix}{url}".strip()
    code = _route_code(route)
    if code:
        label += f"（HTTP {code}）"
    elif _lower(route.get("status")) in ("denied", "unauthorized", "forbidden"):
        label += f"（{route.get('status')}）"
    return _clip(label, 140)


def _target_hint(gap: Mapping[str, Any]) -> str:
    targets = [t for t in (gap.get("targets") or []) if isinstance(t, Mapping)]
    if not targets:
        return ""
    labels = [_route_label(t) for t in targets[:2]]
    return "；".join(x for x in labels if x)[:220]


def _probe_action_for(spec: Mapping[str, Any], gap: Mapping[str, Any]) -> str:
    base = str(spec.get("probe_action") or "").strip()
    hint = _target_hint(gap)
    if hint:
        return _clip(f"{base}（已观测目标：{hint}）", 300)
    return _clip(base, 300)


# --------------------------------------------------------------------------- #
# 文本相似（用于 negative closure 与 intent 的匹配）
# --------------------------------------------------------------------------- #
def _bigrams(text: Any) -> set[str]:
    s = _norm(text)
    return {s[i:i + 2] for i in range(len(s) - 1)} if len(s) > 1 else set()


def _text_overlap(a: Any, b: Any) -> bool:
    x, y = _norm(a), _norm(b)
    if len(x) < 3 or len(y) < 3:
        return False
    if x in y or y in x:
        return True
    bx, by = _bigrams(x), _bigrams(y)
    if not bx or not by:
        return False
    return len(bx & by) / min(len(bx), len(by)) >= 0.5


def _group_texts(grp: Mapping[str, Any]) -> list[str]:
    out: list[str] = []
    for key in ("direction", "conclusion", "text", "summary", "hypothesis"):
        val = grp.get(key)
        if isinstance(val, str) and val.strip():
            out.append(val.strip())
    for key in ("conclusions", "hypotheses", "texts"):
        val = grp.get(key)
        if isinstance(val, (list, tuple)):
            out.extend(str(x) for x in val if isinstance(x, (str, int, float)) and str(x).strip())
    return out


def _group_label(grp: Mapping[str, Any]) -> str:
    return _clip(_first_text(*_group_texts(grp)), 140)


def _closed_groups(negatives: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for grp in negatives or ():
        if not isinstance(grp, Mapping):
            continue
        closure = _lower(grp.get("closure") or grp.get("closure_level"))
        if closure == "closed":
            out.append(dict(grp))
    return out


# --------------------------------------------------------------------------- #
# 状态证据 → 结构化视图
# --------------------------------------------------------------------------- #
_IMPACT_OK_RE = re.compile(
    r"影响已证明|影响确认|已证明影响|目标已达成|目标已证明|目标物已取得|已取得目标|已拿到目标|"
    r"平台已接受|flag\s*被?接受|impact[\s_-]*(?:proven|confirmed|achieved)|objective[_\s-]*met|"
    r"flag\s*accepted",
    re.IGNORECASE,
)
_SESSION_OK_RE = re.compile(
    r"登录成功|已登录|已取得.{0,6}会话|会话有效|认证通过|认证成功|鉴权通过|鉴权成功|已认证|"
    r"登录态有效|session\s*(?:open|valid|active|established)|login\s+success|authenticated|"
    r"auth(?:entication)?\s+(?:ok|success|passed)",
    re.IGNORECASE,
)
_ACCESS_OK_RE = re.compile(
    r"越权(?:访问|读取|修改)?成功|已确认.{0,6}越权|idor\s+(?:confirmed|verified|found)|"
    r"越权读取到|可读取他人数据|accessed\s+other\s+user|horizontal\s+access\s+(?:confirmed|success)|"
    r"business[_\s-]?access\s+(?:confirmed|success)",
    re.IGNORECASE,
)
_OBJECT_OK_RE = re.compile(
    r"对象(?:标识|归属|id).{0,12}(?:已确认|已验证|可枚举|有效)|enumerated\s+object|"
    r"object\s+id.{0,8}(?:confirmed|valid)",
    re.IGNORECASE,
)
_FILE_OK_RE = re.compile(
    r"任意文件(?:读取|写入|上传)|文件(?:读取|写入|上传)成功|上传.{0,12}(?:解析|执行|绕过|可读)|"
    r"webshell|arbitrary\s+file\s+(?:read|write|upload)|file\s+(?:read|write|upload)\s+(?:success|confirmed)",
    re.IGNORECASE,
)
_PRIV_OK_RE = re.compile(
    r"管理员权限|提权成功|特权提升|已获得.{0,6}管理员|进入后台管理|"
    r"admin\s+(?:access|session|privilege|role).{0,12}(?:confirmed|success|obtained)|"
    r"privilege\s+escalation\s+(?:success|confirmed)|role\s+escalation\s+(?:success|confirmed)",
    re.IGNORECASE,
)
_ORACLE_UNSTABLE_RE = re.compile(
    r"oracle[\s_-]*(?:不稳定|unstable|无法分离|无法区分|对照失败|不稳定)|"
    r"(?:不稳定|unstable)[\s_-]*oracle|正负对照.{0,8}(?:不稳定|失败|无法分离)|"
    r"oracle[\s_-]*(?:auto[\s_-]*)?(?:fallback|exhausted)|oracle\s+(?:unstable|noise|not\s+stable)",
    re.IGNORECASE,
)
_AUTH_DENY_RE = re.compile(
    r"(?:401|403)\b.{0,20}(?:未授权|无权|拒绝|forbidden|unauthorized|denied)|"
    r"(?:返回|状态码|status|http|响应)\D{0,6}(?:401|403)\b|"
    r"unauthorized|forbidden|未授权访问|无权访问|拒绝访问|登录失效|会话失效|需要登录|"
    r"需要有效会话|需要认证|access denied|permission denied|session (?:expired|invalid)",
    re.IGNORECASE,
)
_ID_PARAM_RE = re.compile(
    r"(?:[?&](?:id|uid|user[_-]?id|object[_-]?id|item[_-]?id|order[_-]?id|file[_-]?id|"
    r"doc[_-]?id|account[_-]?id|pid|sid)=)|(?:/(?:\d{2,}|[0-9a-f]{8,})(?:/|$|\?))",
    re.IGNORECASE,
)
_UPLOAD_ROUTE_RE = re.compile(
    r"upload|attachment|avatar|download|export|import|/files?(?:/|$)|theme|template|zip|"
    r"上传|附件|头像|文件|下载|导入|导出|主题包",
    re.IGNORECASE,
)
_PRIV_ROUTE_RE = re.compile(
    r"(?:/|^)(?:admin|manage(?:ment)?|console|rbac|roles?|privilege|superuser|backoffice)(?:/|$|\?)|"
    r"管理员|管理后台|后台管理|提权",
    re.IGNORECASE,
)


def _admin_role(live_creds: Sequence[Mapping[str, Any]]) -> bool:
    for cred in live_creds:
        roles = cred.get("roles")
        if isinstance(roles, str):
            roles = [roles]
        if isinstance(roles, (list, tuple)):
            for role in roles:
                low = _lower(role)
                if any(x in low for x in ("admin", "superuser", "administrator", "root")):
                    return True
    return False


def _prepare(
    *,
    objective: Any = "",
    goals: Any = (),
    hypotheses: Any = (),
    mainline: Any = None,
    world: Any = None,
    facts: Any = (),
    findings: Any = (),
    negatives: Any = (),
    evidence: Any = (),
    capabilities: Any = (),
) -> dict[str, Any]:
    goal_text = _goal_text(objective, goals)
    facets = goal_facets(goal_text)
    ml = mainline if isinstance(mainline, Mapping) else None
    hyps = _hyp_views(hypotheses, ml)
    wld = world if isinstance(world, Mapping) else {}
    live_sessions = _live_sessions(wld)
    live_creds = _live_credentials(wld)
    routes = [r for r in _items(wld, "routes") if r.get("stale") is not True]
    fact_rows = [_norm_fact(f) for f in (facts or ())]
    active_fact_texts = [f["text"] for f in fact_rows if f.get("active") and f.get("text")]
    finding_rows = [d for d in (_row_dict(f) for f in (findings or ())) if d is not None]
    verified_findings: list[dict[str, Any]] = []
    impact_from_findings = False
    for f in finding_rows:
        verified, impact = _finding_flags(f)
        if impact:
            impact_from_findings = True
        if verified or impact:
            verified_findings.append(f)
    world_texts = _world_texts(wld)
    extra_texts = [_clip(_as_text(e), 600) for e in (evidence or ()) if _as_text(e).strip()]
    finding_texts = [_finding_text(f) for f in finding_rows if _finding_text(f)]
    blob = "\n".join(active_fact_texts + finding_texts + world_texts + extra_texts)
    caps = {_lower(c) for c in (capabilities or ()) if _lower(c)}
    impact_proven = bool(
        impact_from_findings or _IMPACT_OK_RE.search(blob) or "impact" in caps)
    satisfied = {
        "auth_session": bool(live_sessions) or bool(_SESSION_OK_RE.search(blob)),
        "access_idor": bool(_ACCESS_OK_RE.search(blob)),
        "object_id": bool(_OBJECT_OK_RE.search(blob)),
        "input_oracle": bool(verified_findings) or impact_proven,
        "file_upload": bool(_FILE_OK_RE.search(blob)),
        "privilege": bool(_PRIV_OK_RE.search(blob)) or _admin_role(live_creds),
        "impact": bool(impact_proven),
    }
    closed_by_type: dict[str, list[str]] = {}
    for grp in _closed_groups(negatives):
        label = _group_label(grp)
        if not label:
            continue
        for gtype in gap_types_for_text(" ".join(_group_texts(grp))):
            _push(closed_by_type.setdefault(gtype, []), label, 3)
    return {
        "goal_text": goal_text,
        "facets": facets,
        "hyps": hyps,
        "live_sessions": live_sessions,
        "live_creds": live_creds,
        "routes": routes,
        "facts": fact_rows,
        "active_fact_texts": active_fact_texts,
        "findings": finding_rows,
        "verified_findings": verified_findings,
        "impact_proven": bool(impact_proven),
        "satisfied": satisfied,
        "closed_by_type": closed_by_type,
        "caps": sorted(caps),
        "blob": blob,
    }


def _hyp_views(hypotheses: Any, mainline: Mapping[str, Any] | None = None) -> list[dict[str, Any]]:
    """把 hypothesis_engine / brief_hypotheses 的假设规范成统一视图（只读）。"""
    cur = _norm((mainline or {}).get("current_hypothesis")) if isinstance(mainline, Mapping) else ""
    out: list[dict[str, Any]] = []
    for raw in hypotheses or ():
        if isinstance(raw, str):
            raw = {"hypothesis": raw}
        if not isinstance(raw, Mapping):
            continue
        h = dict(raw)
        role = _lower(h.get("role") or "attack") or "attack"
        actions = h.get("actions") if isinstance(h.get("actions"), (list, tuple)) else []
        claim = _first_text(
            h.get("hypothesis"), h.get("summary"), h.get("claim"), h.get("title"),
            h.get("text"), h.get("name"), h.get("label"),
        )
        if not claim and actions:
            claim = _first_text(*(
                a.get("short") or a.get("action") or a.get("summary")
                for a in actions if isinstance(a, Mapping)
            ))
        minimal = _first_text(h.get("minimal_test"), h.get("next_action"), h.get("action"))
        if not minimal and actions:
            minimal = _first_text(*(
                a.get("action") or a.get("summary") or a.get("short")
                for a in actions if isinstance(a, Mapping)
            ))
        success = _first_text(
            h.get("success_criterion"), h.get("criterion"), h.get("expected_evidence"),
            h.get("done_when"),
        )
        if not success and actions:
            success = _first_text(*(
                a.get("criterion") for a in actions if isinstance(a, Mapping)
            ))
        fail = _first_text(h.get("fail_criterion"), h.get("negative_criterion"))
        cls = _first_text(h.get("class"), h.get("family"), h.get("tactic"), h.get("kind"))
        pre_raw = h.get("preconditions")
        pre: list[dict[str, Any]] = []
        if isinstance(pre_raw, (list, tuple)):
            for p in pre_raw:
                if isinstance(p, Mapping):
                    detail = _first_text(p.get("text"), p.get("detail"), p.get("label"),
                                         p.get("token"))
                    sat = p.get("met") if "met" in p else p.get("satisfied")
                    if sat is None and "met" not in p and "satisfied" not in p:
                        sat = False if _looks_unmet(detail) else None
                    pre.append({
                        "detail": detail,
                        "satisfied": (bool(sat) if sat is not None else None),
                        "token": str(p.get("token") or p.get("kind") or ""),
                    })
                elif isinstance(p, str):
                    pre.extend(_precondition_items(p))
        elif isinstance(pre_raw, str):
            pre.extend(_precondition_items(pre_raw))
        if not pre and h.get("precondition"):
            pre.extend(_precondition_items(h.get("precondition")))
        status = _lower(h.get("status") or "new") or "new"
        gtype = _gap_type_from_hyp(claim, cls, minimal)
        if not gtype:
            for pitem in pre:
                gtype = gap_type_for_text(pitem["detail"], token=pitem.get("token") or "")
                if gtype:
                    break
        out.append({
            "id": str(h.get("id") or h.get("candidate_id") or h.get("hypothesis_id") or ""),
            "hypothesis": _clip(claim, 400),
            "class": _clip(cls, 80),
            "role": role,
            "status": status,
            "minimal_test": _clip(minimal, 400),
            "success_criterion": _clip(success, 400),
            "fail_criterion": _clip(fail, 300),
            "priority": _num(h.get("priority"), 0.0),
            "gap_type": gtype,
            "preconditions": pre,
            "focus": bool(cur and claim and _norm(claim) == cur),
        })
    return out


def _merge_hyp(bucket: list[dict[str, Any]], hyp: Mapping[str, Any], limit: int = 8) -> None:
    hid = str(hyp.get("id") or "")
    claim = _norm(hyp.get("hypothesis"))
    for i, existing in enumerate(bucket):
        if (hid and str(existing.get("id") or "") == hid) or (claim and _norm(existing.get("hypothesis")) == claim):
            merged = dict(existing)
            merged["focus"] = bool(existing.get("focus") or hyp.get("focus"))
            merged["priority"] = max(_num(existing.get("priority")), _num(hyp.get("priority")))
            for key in ("minimal_test", "success_criterion", "fail_criterion", "class", "gap_type"):
                if not merged.get(key) and hyp.get(key):
                    merged[key] = hyp.get(key)
            bucket[i] = merged
            return
    if len(bucket) < limit:
        bucket.append(dict(hyp))


def _pseudo_hyp(text: Any, *, focus: bool = True) -> dict[str, Any] | None:
    claim = _clip(text, 400)
    if not claim:
        return None
    return {
        "id": "", "hypothesis": claim, "class": "", "role": "attack", "status": "probing",
        "minimal_test": "", "success_criterion": "", "fail_criterion": "", "priority": 0.0,
        "gap_type": gap_type_for_text(claim), "preconditions": [], "focus": focus,
    }


# --------------------------------------------------------------------------- #
# Gap 检测：Goal - State
# --------------------------------------------------------------------------- #
def detect_gaps(
    *,
    objective: Any = "",
    goals: Any = (),
    hypotheses: Any = (),
    mainline: Any = None,
    world: Any = None,
    facts: Any = (),
    findings: Any = (),
    negatives: Any = (),
    evidence: Any = (),
    capabilities: Any = (),
    limit: int = MAX_GAPS,
) -> list[dict[str, Any]]:
    """从目标与当前状态证据检测缺口（返回按 goal_contribution 排序的 gap 列表）。

    规则（全部通用，不绑定题目）：
      1. 主线当前步骤未满足的前置 → 对应 gap（source=mainline.precondition）；
      2. 假设未满足的前置 / 被阻塞的假设 → 对应 gap；
      3. 候选 finding → 输入/oracle 缺口；verified finding → impact 缺口；
      4. 世界状态：无有效会话 + 受保护入口/401/403 → auth 缺口；有会话仍 403 → 越权缺口；
         有凭据但无会话 → 会话未验证；已观测到上传/对象 ID/管理入口但无验证证据 → 对应缺口；
      5. 活跃 fact/观测中的 401/403、oracle 不稳定 → 对应缺口；
      6. 目标要求但状态未满足的能力面（Goal - State 的显式缺口）；
      7. 目标级影响尚未证明 → impact 缺口（始终是 Goal-State 的基线缺口）；
      8. 若除 impact 外没有任何缺口，则取映射到的最高优先级活跃假设作为下一步缺口。
    """
    p = _prepare(
        objective=objective, goals=goals, hypotheses=hypotheses, mainline=mainline,
        world=world, facts=facts, findings=findings, negatives=negatives,
        evidence=evidence, capabilities=capabilities,
    )
    goal_text = p["goal_text"]
    facets = p["facets"]
    hyps: list[dict[str, Any]] = p["hyps"]
    routes: list[dict[str, Any]] = p["routes"]
    live_sessions: list[dict[str, Any]] = p["live_sessions"]
    live_creds: list[dict[str, Any]] = p["live_creds"]
    satisfied: dict[str, bool] = p["satisfied"]
    closed_by_type: dict[str, list[str]] = p["closed_by_type"]
    blob: str = p["blob"]
    acc: dict[str, dict[str, Any]] = {}

    def add(
        gap_type: str,
        *,
        source: str,
        missing: str,
        evidence_texts: Iterable[Any] = (),
        refs: Iterable[Any] = (),
        hyp: Mapping[str, Any] | None = None,
        step: Mapping[str, Any] | None = None,
        targets: Iterable[Mapping[str, Any]] = (),
        contribution: float | None = None,
        evidence_gain: float | None = None,
    ) -> None:
        if gap_type not in INTENT_SPECS:
            return
        spec = INTENT_SPECS[gap_type]
        g = acc.get(gap_type)
        if g is None:
            g = {
                "id": f"gap-{gap_type}-{_hash8(gap_type + '|' + str(missing))}",
                "gap_type": gap_type,
                "label": spec["label"],
                "goal_facet": spec["goal_facet"],
                "goal": _goal_clause(goal_text, _GAP_KEYWORDS.get(gap_type, ()))
                        or _clip(goal_text, 160),
                "missing_items": [],
                "evidence": [],
                "evidence_refs": [],
                "sources": [],
                "hypotheses": [],
                "steps": [],
                "targets": [],
                "goal_contribution": float(spec["goal_contribution"]),
                "evidence_gain": float(spec["evidence_gain"]),
                "cost": float(spec["cost"]),
                "risk": float(spec["risk"]),
            }
            acc[gap_type] = g
        _push(g["missing_items"], _clip(missing, 160), 3)
        for ev in evidence_texts or ():
            _push(g["evidence"], _clip(ev, 240), 8)
        for ref in refs or ():
            _push(g["evidence_refs"], _clip(ref, 160), 10)
        _push(g["sources"], source, 6)
        if hyp:
            _merge_hyp(g["hypotheses"], hyp)
        if step:
            _push(g["steps"], {
                "id": str(step.get("id") or ""),
                "action": _clip(step.get("action"), 200),
                "status": str(step.get("status") or ""),
            }, 4)
        for t in targets or ():
            if isinstance(t, Mapping) and len(g["targets"]) < 4:
                _push(g["targets"], _route_target(t), 4)
        if contribution is not None:
            g["goal_contribution"] = max(float(g["goal_contribution"]), float(contribution))
        if evidence_gain is not None:
            g["evidence_gain"] = max(float(g["evidence_gain"]), float(evidence_gain))

    # ---- 1) 主线当前步骤未满足的前置 ------------------------------------- #
    if isinstance(mainline, Mapping):
        ml = mainline
        cur_hyp = _first_text(ml.get("current_hypothesis"), ml.get("hypothesis"))
        steps = _items(ml, "steps") or [
            dict(s) for s in (ml.get("steps") or []) if isinstance(s, Mapping)]
        active_steps = [s for s in steps if _lower(s.get("status")) in
                        ("active", "in_progress", "running", "probing", "")]
        pending_steps = [s for s in steps if _lower(s.get("status")) == "pending"]
        check_steps = active_steps or pending_steps
        pseudo = _pseudo_hyp(cur_hyp) if cur_hyp else None
        for step in check_steps:
            for pre in _step_preconditions(step):
                if pre.get("satisfied") is True:
                    continue
                if pre.get("satisfied") is None and not _looks_unmet(pre.get("detail")):
                    continue
                gtype = gap_type_for_text(pre.get("detail"), token=pre.get("token") or "")
                if not gtype:
                    continue
                ref = f"mainline:{ml.get('id') or '?'}/step:{step.get('id') or '?'}"
                add(
                    gtype, source="mainline.precondition", missing=pre.get("detail") or "",
                    evidence_texts=[
                        f"主线步骤 {step.get('id') or '?'} 前置未满足：{pre.get('detail') or ''}"],
                    refs=[ref], hyp=pseudo, step=step,
                    contribution=0.95, evidence_gain=0.82,
                )
        if _lower(ml.get("status")) == "blocked":
            gtype = _gap_type_from_hyp(cur_hyp, ml.get("hypothesis_class") or "",
                                       ml.get("hypothesis") or "")
            if gtype:
                add(
                    gtype, source="mainline.blocked",
                    missing=f"主线假设被阻塞：{_clip(cur_hyp or '当前假设', 100)}",
                    evidence_texts=["mainline.status=blocked：缺少可推进的下一步/证据"],
                    refs=[f"mainline:{ml.get('id') or '?'}"], hyp=pseudo,
                    contribution=0.72, evidence_gain=0.70,
                )

    # ---- 2) 假设：未满足前置 / 被阻塞的假设 ------------------------------- #
    for h in hyps:
        if h.get("role") == "guard":
            continue
        status = h.get("status")
        if status in ("falsified", "superseded"):
            continue
        added_pre = False
        for pre in h.get("preconditions") or []:
            if pre.get("satisfied") is True:
                continue
            if pre.get("satisfied") is None and not _looks_unmet(pre.get("detail")):
                continue
            gtype = gap_type_for_text(pre.get("detail"), token=pre.get("token") or "")
            if not gtype:
                continue
            add(
                gtype, source="hypothesis.precondition", missing=pre.get("detail") or "",
                evidence_texts=[
                    f"假设 {h.get('id') or '?'} 前置未满足：{pre.get('detail') or ''}"],
                refs=[f"hypothesis:{h.get('id') or '?'}"], hyp=h,
                contribution=0.85, evidence_gain=0.78,
            )
            added_pre = True
        if status == "blocked" and not added_pre:
            gtype = h.get("gap_type") or _gap_type_from_hyp(
                h.get("hypothesis"), h.get("class"), h.get("minimal_test"))
            if gtype:
                add(
                    gtype, source="hypothesis.blocked",
                    missing=f"假设被阻塞：{_clip(h.get('hypothesis') or h.get('id'), 100)}",
                    evidence_texts=[f"假设 {h.get('id') or '?'} status=blocked"],
                    refs=[f"hypothesis:{h.get('id') or '?'}"], hyp=h,
                    contribution=0.68, evidence_gain=0.70,
                )

    # ---- 3) findings：verified 未 impact → impact；候选 → 输入/oracle ------ #
    for f in p["findings"]:
        status = _lower(f.get("status"))
        if status in ("merged", "duplicate", "closed", "rejected", "invalid"):
            continue
        verified, impact = _finding_flags(f)
        if impact:
            continue
        title = _clip(_first_text(f.get("title"), f.get("summary")) or f.get("evidence") or "", 120)
        ref = f"finding:{f.get('id', '?')}"
        if verified:
            add(
                "impact", source="finding.impact_gap",
                missing="已有 verified 发现，但尚未证明目标级影响/目标物",
                evidence_texts=[f"finding#{f.get('id', '?')} verified：{title}"],
                refs=[ref], contribution=0.95, evidence_gain=0.90,
            )
        else:
            add(
                "input_oracle", source="finding.candidate",
                missing="候选发现尚未验证：缺少稳定可复现判据/证据",
                evidence_texts=[f"finding#{f.get('id', '?')} 未验证：{title}"],
                refs=[ref], contribution=0.58, evidence_gain=0.75,
            )

    # ---- 4) 活跃 fact / 观测文本里的拒绝、oracle 不稳定 ------------------- #
    for f in p["facts"]:
        if not f.get("active"):
            continue
        text = f.get("text") or ""
        if not text:
            continue
        ref = f"fact:{f.get('id', '?')}"
        if _ORACLE_UNSTABLE_RE.search(text):
            add(
                "input_oracle", source="fact.oracle",
                missing="oracle 不稳定/正负对照无法稳定区分",
                evidence_texts=[f"fact#{f.get('id', '?')}：{_clip(text, 160)}"],
                refs=[ref], contribution=0.62, evidence_gain=0.80,
            )
        if _AUTH_DENY_RE.search(text):
            if live_sessions:
                add(
                    "access_idor", source="fact.denied",
                    missing="已认证请求仍被拒绝：访问控制边界未验证/未绕过",
                    evidence_texts=[f"fact#{f.get('id', '?')}：{_clip(text, 160)}"],
                    refs=[ref], contribution=0.66, evidence_gain=0.72,
                )
            else:
                add(
                    "auth_session", source="fact.denied",
                    missing="受限入口返回未认证/拒绝：缺少有效会话",
                    evidence_texts=[f"fact#{f.get('id', '?')}：{_clip(text, 160)}"],
                    refs=[ref], contribution=0.80, evidence_gain=0.82,
                )

    # ---- 5) 世界状态：会话/凭据/路由面 ----------------------------------- #
    denied_routes = [r for r in routes if _route_denied(r)]
    needs_auth_routes = [r for r in routes if r.get("requires_auth") is True]
    code401 = [r for r in routes if _route_code(r) == 401]
    code403 = [r for r in routes if _route_code(r) == 403]
    any_denied_labels = [_route_label(r) for r in (denied_routes or needs_auth_routes)[:2]]

    if not live_sessions:
        if needs_auth_routes or code401 or code403:
            add(
                "auth_session", source="world.session",
                missing="缺少有效会话/登录态：受保护入口需要认证",
                evidence_texts=[
                    f"world 无有效 session；受限入口：{'、'.join(x for x in any_denied_labels if x) or '?'}"],
                refs=[f"route:{r.get('key') or r.get('url') or '?'}" for r in
                      (needs_auth_routes or denied_routes)[:3]],
                targets=(needs_auth_routes or denied_routes)[:2],
                contribution=0.86, evidence_gain=0.88,
            )
        elif live_creds and (facets.get("auth_session") or needs_auth_routes):
            add(
                "auth_session", source="world.session",
                missing="存在凭据但尚无已确认的有效会话（登录态未验证）",
                evidence_texts=[f"world 有 {len(live_creds)} 条有效凭据，但无 open session"],
                refs=[f"credential:{c.get('key') or c.get('id') or '?'}" for c in live_creds[:3]],
                contribution=0.82, evidence_gain=0.82,
            )
        elif facets.get("auth_session") and not satisfied.get("auth_session"):
            add(
                "auth_session", source="world.session",
                missing="目标涉及登录/会话，但当前世界状态无有效会话",
                evidence_texts=["Goal 要求登录/会话；world 无 open session 且无有效凭据"],
                contribution=0.80, evidence_gain=0.80,
            )
    else:
        if code401:
            add(
                "auth_session", source="world.session",
                missing="已有会话但入口仍返回 401：会话可能无效/权限不足",
                evidence_texts=[f"world 有 session，但入口返回 401：{_route_label(r)}" for r in code401[:2]],
                refs=[f"route:{r.get('key') or r.get('url') or '?'}" for r in code401[:3]],
                targets=code401[:2], contribution=0.78, evidence_gain=0.78,
            )
        if code403 or [r for r in denied_routes if _route_code(r) == 403 or _lower(r.get("status")) == "forbidden"]:
            deny = code403 or denied_routes
            add(
                "access_idor", source="world.access_denied",
                missing="已有会话但部分入口返回 403：访问控制边界未验证/未绕过",
                evidence_texts=[f"world 有 session，但入口拒绝访问：{_route_label(r)}" for r in deny[:2]],
                refs=[f"route:{r.get('key') or r.get('url') or '?'}" for r in deny[:3]],
                targets=deny[:2], contribution=0.84, evidence_gain=0.82,
            )

    if live_creds and not live_sessions and not any(
            r.get("requires_auth") is True for r in routes) and not denied_routes and (
            facets.get("auth_session") or "auth_session" in acc):
        add(
            "auth_session", source="world.credential",
            missing="凭据存在但尚无已确认的有效会话（登录态未验证）",
            evidence_texts=[f"world 有 {len(live_creds)} 条有效凭据但无 open session"],
            refs=[f"credential:{c.get('key') or c.get('id') or '?'}" for c in live_creds[:3]],
            contribution=0.80, evidence_gain=0.80,
        )

    # 已观测（verified / 有 http_status）的入口面 → 对应缺口
    observed_routes = [r for r in routes if r.get("verified") is True or _route_code(r) > 0
                       or r.get("http_status") not in (None, "", 0)]
    upload_routes = [r for r in observed_routes
                     if _UPLOAD_ROUTE_RE.search(f"{r.get('url') or ''} {r.get('path') or ''} "
                                                f"{r.get('summary') or ''} {r.get('evidence') or ''}")]
    if upload_routes and not satisfied.get("file_upload"):
        add(
            "file_upload", source="world.route_surface",
            missing="发现上传/文件相关入口，但文件服务端效果尚未验证",
            evidence_texts=[f"world 路由面：{_route_label(r)}" for r in upload_routes[:2]],
            refs=[f"route:{r.get('key') or r.get('url') or '?'}" for r in upload_routes[:3]],
            targets=upload_routes[:2], contribution=0.68, evidence_gain=0.74,
        )
    id_routes = [r for r in observed_routes
                 if _ID_PARAM_RE.search(str(r.get("url") or "")) or
                 _ID_PARAM_RE.search(str(r.get("path") or ""))]
    if id_routes and not satisfied.get("object_id") and "object_id" not in acc:
        add(
            "object_id", source="world.route_surface",
            missing="发现对象标识参数/路径，但对象归属与可枚举性未验证",
            evidence_texts=[f"world 路由含对象标识：{_route_label(r)}" for r in id_routes[:2]],
            refs=[f"route:{r.get('key') or r.get('url') or '?'}" for r in id_routes[:3]],
            targets=id_routes[:2], contribution=0.60, evidence_gain=0.68,
        )
    priv_routes = [r for r in observed_routes
                   if _PRIV_ROUTE_RE.search(f"{r.get('url') or ''} {r.get('path') or ''} "
                                            f"{r.get('summary') or ''}")]
    if priv_routes and not satisfied.get("privilege") and "privilege" not in acc:
        add(
            "privilege", source="world.route_surface",
            missing="发现管理/特权入口，但高权限访问尚未验证",
            evidence_texts=[f"world 路由面：{_route_label(r)}" for r in priv_routes[:2]],
            refs=[f"route:{r.get('key') or r.get('url') or '?'}" for r in priv_routes[:3]],
            targets=priv_routes[:2], contribution=0.72, evidence_gain=0.72,
        )

    # ---- 6) 目标要求但状态未满足的能力面（显式 Goal - State） -------------- #
    for gtype in ("auth_session", "access_idor", "object_id", "input_oracle",
                  "file_upload", "privilege"):
        if gtype in acc or gtype not in facets or satisfied.get(gtype):
            continue
        spec = INTENT_SPECS[gtype]
        add(
            gtype, source="objective.requirement",
            missing=f"目标要求{spec['goal_facet']}，当前状态未见满足证据",
            evidence_texts=[f"Goal：{_goal_clause(goal_text, _GAP_KEYWORDS[gtype])}"],
            contribution=0.72, evidence_gain=0.70,
        )

    # ---- 7) 目标级影响基线（Goal 非空且 State 未证明） -------------------- #
    if goal_text.strip() and not satisfied.get("impact"):
        clause = _goal_clause(goal_text, _GAP_KEYWORDS["impact"]) or _clip(goal_text, 140)
        add(
            "impact", source="objective.impact",
            missing="尚未观察到目标级影响/目标物证据（Goal 已要求，State 未满足）",
            evidence_texts=[f"Goal：{clause}"],
            contribution=1.0, evidence_gain=0.95,
        )

    # ---- 8) 没有任何执行缺口时：取最高优先级的活跃假设 -------------------- #
    if set(acc.keys()) <= {"impact"}:
        candidates = [
            h for h in hyps
            if h.get("role") != "guard" and h.get("status") in ("new", "probing")
            and h.get("gap_type") and h.get("gap_type") != "impact"
        ]
        candidates.sort(key=lambda h: (
            0 if h.get("focus") else 1, -_num(h.get("priority")), h.get("id") or ""))
        if candidates:
            top = candidates[0]
            gtype = top["gap_type"]
            add(
                gtype, source="hypothesis.active",
                missing=f"活跃假设尚未验证：{_clip(top.get('hypothesis'), 100)}",
                evidence_texts=[f"假设 {top.get('id') or '?'} 待验证：{_clip(top.get('hypothesis'), 160)}"],
                refs=[f"hypothesis:{top.get('id') or '?'}"], hyp=top,
                contribution=0.62, evidence_gain=0.70,
            )

    # ---- 收尾：合并、补 spec 字段、稳定排序 -------------------------------- #
    gaps: list[dict[str, Any]] = []
    for g in acc.values():
        spec = INTENT_SPECS[g["gap_type"]]
        missing_items = list(g.get("missing_items") or [])
        missing_text = "；".join(missing_items[:3]) or _clip(
            _goal_clause(goal_text, _GAP_KEYWORDS.get(g["gap_type"], ())), 160)
        gap = {
            "id": g["id"],
            "gap_type": g["gap_type"],
            "label": g["label"],
            "goal_facet": g["goal_facet"],
            "goal": g["goal"],
            "summary": f"Goal 需要{g['goal_facet']}；State {missing_text}",
            "missing": missing_text,
            "missing_items": missing_items,
            "evidence": list(g.get("evidence") or []),
            "evidence_refs": list(g.get("evidence_refs") or []),
            "sources": list(g.get("sources") or []),
            "source": (g.get("sources") or [""])[0],
            "hypotheses": list(g.get("hypotheses") or []),
            "steps": list(g.get("steps") or []),
            "targets": list(g.get("targets") or []),
            "goal_contribution": round(float(g["goal_contribution"]), 4),
            "evidence_gain": round(float(g["evidence_gain"]), 4),
            "cost": round(float(g["cost"]), 4),
            "risk": round(float(g["risk"]), 4),
            "expected_evidence": spec["expected_evidence"],
            "failure_closure": spec["failure_closure"],
            "expected_fact_updates": list(spec["expected_fact_updates"]),
            "preferred_tools": list(spec["preferred_tools"]),
            "preferred_tool": spec["preferred_tools"][0] if spec["preferred_tools"] else "",
            "fallback_tool": spec["fallback_tool"],
            "closed_directions": list(closed_by_type.get(g["gap_type"]) or []),
            "state": "gap",
        }
        gaps.append(gap)
    gaps.sort(key=lambda x: (
        -float(x.get("goal_contribution") or 0.0), _TYPE_ORDER.get(x["gap_type"], 99), x["id"]))
    try:
        cap = int(limit)
    except (TypeError, ValueError):
        cap = MAX_GAPS
    return gaps[:cap] if cap > 0 else gaps


# --------------------------------------------------------------------------- #
# Gap → Intent
# --------------------------------------------------------------------------- #
def _pick_hyp(hyps: Sequence[Mapping[str, Any]], cur_hyp: str) -> dict[str, Any] | None:
    cands = [h for h in hyps if h.get("status") in ("new", "probing", "blocked", "")]
    if not cands:
        cands = list(hyps)
    if not cands:
        return None

    def key(h: Mapping[str, Any]) -> tuple[Any, ...]:
        focus = 2 if h.get("focus") else (1 if cur_hyp and _norm(h.get("hypothesis")) == cur_hyp else 0)
        status = {"new": 2, "probing": 2, "blocked": 1, "": 1}.get(str(h.get("status") or ""), 0)
        return (-focus, -status, -_num(h.get("priority")), str(h.get("id") or ""),
                str(h.get("hypothesis") or ""))

    return dict(sorted(cands, key=key)[0])


def _score_intent(gain: Any, contrib: Any, cost: Any, risk: Any) -> float:
    base = _num(gain) + _num(contrib) - _num(cost) - _num(risk)
    return round(max(0.0, min(100.0, PRIORITY_BASE + PRIORITY_SCALE * base)), 2)


def build_intents(
    gaps: Sequence[Mapping[str, Any]],
    *,
    hypotheses: Any = (),
    mainline: Any = None,
    world: Any = None,
    tried: Any = (),
    limit: int | None = None,
) -> list[dict[str, Any]]:
    """把 gap 映射成最小可验证 Intent（含预期证据/失败关闭/首选工具/待更新 fact）。"""
    del world  # 目标只来自 gap 里已观测的 targets；保留参数便于将来扩展
    tried_keys = {_fp(t) for t in (tried or ()) if _fp(t)}
    cur_hyp = _norm((mainline or {}).get("current_hypothesis")) if isinstance(mainline, Mapping) else ""
    all_hyps = _hyp_views(hypotheses, mainline if isinstance(mainline, Mapping) else None)
    out: list[dict[str, Any]] = []
    for gap in gaps or ():
        if not isinstance(gap, Mapping):
            continue
        gtype = str(gap.get("gap_type") or "").strip().lower()
        if gtype not in INTENT_SPECS:
            continue
        spec = INTENT_SPECS[gtype]
        hyps = [dict(h) for h in (gap.get("hypotheses") or []) if isinstance(h, Mapping)]
        if not hyps:
            hyps = [h for h in all_hyps if h.get("gap_type") == gtype
                    and h.get("role") != "guard"
                    and h.get("status") not in ("falsified", "superseded")]
        best = _pick_hyp(hyps, cur_hyp)
        target_action = _probe_action_for(spec, gap)
        action_options: list[str] = []
        if best and best.get("minimal_test"):
            action_options.append(str(best["minimal_test"]))
        action_options.append(target_action)
        action = next((a for a in action_options if _fp(a) not in tried_keys), action_options[0])
        chosen_tried = _fp(action) in tried_keys
        fallback_action = bool(
            best and best.get("minimal_test")
            and _fp(best["minimal_test"]) != _fp(action))

        expected = str(spec["expected_evidence"])
        if best and best.get("success_criterion"):
            expected = _clip(
                f"{best['success_criterion']}；并记录：{expected}", 560)
        closure = str(spec["failure_closure"])
        if best and best.get("fail_criterion"):
            closure = _clip(f"{closure}（候选否证判据：{best['fail_criterion']}）", 440)
        direction = _first_text(
            (best or {}).get("hypothesis"), gap.get("missing"), spec["label"])
        fact_updates = list(spec["expected_fact_updates"])
        if best and best.get("id"):
            fact_updates.append(f"假设 {best['id']} 的状态回写（probing/confirmed/falsified）")
        preconds: list[dict[str, Any]] = []
        for pre in (best or {}).get("preconditions") or []:
            own_type = gap_type_for_text(pre.get("detail"), token=pre.get("token") or "")
            if own_type == gtype:
                continue  # 本 Intent 就是要补这个前置，不把它当作自身前置
            preconds.append({
                "id": f"gap_pre_{len(preconds) + 1}",
                "kind": "gap_precondition",
                "detail": str(pre.get("detail") or ""),
                "satisfied": pre.get("satisfied"),
                "source": SOURCE_TAG,
            })
        prior_closed = [str(x) for x in (gap.get("closed_directions") or []) if str(x).strip()]
        closed = bool(prior_closed and not best)
        intent = {
            "id": f"gapintent-{gtype}-{_hash8(gtype + '|' + action + '|' + str(gap.get('id') or ''))}",
            "gap_id": str(gap.get("id") or ""),
            "gap_type": gtype,
            "gap_type_label": str(spec["label"]),
            "gap": str(gap.get("summary") or gap.get("missing") or ""),
            "missing": str(gap.get("missing") or ""),
            "goal": str(gap.get("goal") or ""),
            "title": f"{spec['label']}：{_clip(gap.get('missing') or spec['goal_facet'], 80)}",
            "action": action,
            "hypothesis": direction,
            "hypothesis_id": str((best or {}).get("id") or gap.get("hypothesis_id") or ""),
            "expected_evidence": expected,
            "failure_closure": closure,
            "closes_direction": direction,
            "close_on_failure": [direction],
            "expected_fact_updates": fact_updates,
            "preferred_tools": list(spec["preferred_tools"]),
            "preferred_tool": spec["preferred_tools"][0] if spec["preferred_tools"] else "",
            "fallback_tool": spec["fallback_tool"],
            "goal_contribution": round(_num(gap.get("goal_contribution"), spec["goal_contribution"]), 4),
            "evidence_gain": round(_num(gap.get("evidence_gain"), spec["evidence_gain"]), 4),
            "cost": round(_num(gap.get("cost"), spec["cost"]), 4),
            "risk": round(_num(gap.get("risk"), spec["risk"]), 4),
            "source": SOURCE_TAG,
            "preconditions": preconds,
            "evidence": list(gap.get("evidence") or []),
            "evidence_refs": list(gap.get("evidence_refs") or []),
            "closed_directions": prior_closed,
            "closed": closed,
            "closed_by": [],
            "tried": chosen_tried,
            "fallback_action": fallback_action,
            "focus": bool((best or {}).get("focus")),
            "rank_score": 0.0,
            "priority": 0,
            "rank": 0,
        }
        out.append(intent)
    if limit is not None:
        try:
            cap = int(limit)
        except (TypeError, ValueError):
            cap = MAX_INTENTS
        out = out[:cap] if cap > 0 else out
    return out


def _intent_closed(intent: Mapping[str, Any], closed_groups: Sequence[Mapping[str, Any]]) -> list[str]:
    """返回关闭该 Intent 的 negative 方向列表（为空则未被关闭）。"""
    if intent.get("closed"):
        return [str(x) for x in (intent.get("closed_by") or intent.get("closed_directions") or [])]
    out: list[str] = []
    hid = str(intent.get("hypothesis_id") or "")
    for grp in closed_groups:
        label = _group_label(grp)
        cid = str(grp.get("candidate_id") or "")
        if hid and cid and cid == hid:
            _push(out, label or f"candidate:{cid}", 3)
            continue
        for text in _group_texts(grp):
            if (_text_overlap(text, intent.get("action"))
                    or _text_overlap(text, intent.get("hypothesis"))
                    or _text_overlap(text, intent.get("closes_direction"))):
                _push(out, label or _clip(text, 140), 3)
                break
    return out


def rank_intents(
    intents: Sequence[Mapping[str, Any]],
    *,
    negatives: Any = (),
    tried: Any = (),
) -> list[dict[str, Any]]:
    """轻量信息价值排序：``evidence_gain + goal_contribution - cost - risk``。

    * 被 negative evidence closed 的方向 → ``closed=True`` 且强降权（不作为候选）；
    * 动作已被尝试 → ``tried=True`` 且降权（不作为候选）；
    * 当前主线聚焦的假设 → +FOCUS_BONUS。
    """
    closed_groups = _closed_groups(negatives)
    tried_keys = {_fp(t) for t in (tried or ()) if _fp(t)}
    out: list[dict[str, Any]] = []
    for raw in intents or ():
        if not isinstance(raw, Mapping):
            continue
        it = dict(raw)
        closed_by = _intent_closed(it, closed_groups)
        it["closed"] = bool(closed_by)
        it["closed_by"] = closed_by[:3]
        is_tried = _fp(it.get("action")) in tried_keys or bool(it.get("tried"))
        it["tried"] = bool(is_tried)
        score = _score_intent(
            it.get("evidence_gain"), it.get("goal_contribution"), it.get("cost"), it.get("risk"))
        if it.get("focus"):
            score += FOCUS_BONUS
        if it.get("fallback_action"):
            score = max(0.0, score - FALLBACK_ACTION_PENALTY)
        if it["closed"]:
            score = max(0.0, score * CLOSED_FACTOR)
        if it["tried"]:
            score = max(0.0, score * TRIED_FACTOR)
        it["rank_score"] = round(score, 2)
        it["priority"] = int(round(score))
        out.append(it)
    out.sort(key=lambda x: (
        -float(x.get("rank_score") or 0.0), _TYPE_ORDER.get(str(x.get("gap_type") or ""), 99),
        str(x.get("id") or "")))
    for i, it in enumerate(out):
        it["rank"] = i + 1
    return out


# --------------------------------------------------------------------------- #
# 证据收集（只读；store 首参）
# --------------------------------------------------------------------------- #
def _normalize_goals(raw: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for g in raw or ():
        if isinstance(g, str):
            out.append({"id": "", "title": g, "objective": "", "state": "open"})
        elif isinstance(g, Mapping):
            out.append({
                "id": str(g.get("id") or ""),
                "title": str(g.get("title") or g.get("name") or ""),
                "objective": str(g.get("objective") or g.get("goal") or g.get("description") or ""),
                "state": str(g.get("state") or "open"),
                "priority": g.get("priority"),
            })
    return out


async def collect_evidence(
    store: Any,
    task_id: Any,
    *,
    objective: Any = "",
    brief: Any = None,
    preloaded: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """从既有事实源只读收集 Goal/State 证据；任何单一来源失败都按缺失降级。"""
    tid = str(task_id or "")
    pre = dict(preloaded or {})

    task: dict[str, Any] = {}
    if isinstance(pre.get("task"), Mapping):
        task = dict(pre["task"])
    elif store is not None and tid:
        with contextlib.suppress(Exception):
            got = await store.get_task(tid)
            if isinstance(got, Mapping):
                task = dict(got)

    objective_text = str(objective or pre.get("objective") or "").strip()
    if not objective_text:
        objective_text = str(task.get("goal") or task.get("objective") or "").strip()
    title = str(task.get("title") or "")
    scope_text = _as_text(task.get("scope"))
    brief_text = str(brief) if brief is not None else " ".join(
        x for x in (title, objective_text, scope_text) if x)

    # goals（open goals 即目标要求；读取失败则无）
    if "goals" in pre and pre.get("goals") is not None:
        goals = _normalize_goals(pre.get("goals"))
    else:
        goals = []
        if store is not None and tid:
            with contextlib.suppress(Exception):
                from qsight.core import goal_engine as _ge

                goals = _normalize_goals(await _ge.open_goals(store, tid))

    # hypotheses（优先调用方注入；否则读 hypothesis_engine 账本；再否则 brief 分析）
    if "hypotheses" in pre and pre.get("hypotheses") is not None:
        hypotheses = [dict(h) for h in (pre.get("hypotheses") or ()) if isinstance(h, Mapping)]
    else:
        hypotheses = []
        if store is not None and tid:
            with contextlib.suppress(Exception):
                from qsight.core import hypothesis_engine as _he

                doc = await _he.load(store, tid)
                if isinstance(doc, Mapping):
                    hypotheses = [dict(h) for h in (doc.get("hypotheses") or ())
                                  if isinstance(h, Mapping)]
        if not hypotheses and brief_text.strip():
            with contextlib.suppress(Exception):
                from qsight.core import brief_hypotheses as _bh

                bdoc = _bh.analyze_brief(brief_text) or {}
                hypotheses = [dict(h) for h in (bdoc.get("hypotheses") or ())
                              if isinstance(h, Mapping)]

    # mainline
    if "mainline" in pre:
        mainline = pre.get("mainline") if isinstance(pre.get("mainline"), Mapping) else None
    else:
        mainline = None
        if store is not None and tid:
            with contextlib.suppress(Exception):
                from qsight.core import exploit_builder as _eb

                ml = await _eb.get_mainline(store, tid)
                if isinstance(ml, Mapping):
                    mainline = dict(ml)

    # world state
    if "world" in pre and isinstance(pre.get("world"), Mapping):
        world = dict(pre.get("world") or {})
    else:
        world = {}
        if store is not None and tid:
            with contextlib.suppress(Exception):
                from qsight.core import world_state as _ws

                snap = await _ws.snapshot(store, tid)
                if isinstance(snap, Mapping):
                    world = dict(snap)

    # facts（active/非 active 都保留 state 供判断）
    if "facts" in pre and pre.get("facts") is not None:
        facts = [_norm_fact(f) for f in (pre.get("facts") or ())]
    else:
        facts = []
        if store is not None and tid and callable(getattr(store, "_fetchall", None)):
            with contextlib.suppress(Exception):
                rows = await store._fetchall(
                    "SELECT id, summary, detail, state, payload, created_at FROM exploration_nodes"
                    " WHERE task_id=? AND kind='fact' ORDER BY id DESC LIMIT ?", (tid, 200))
                facts = [_norm_fact(r) for r in (rows or ())]

    # findings
    if "findings" in pre and pre.get("findings") is not None:
        findings = [d for d in (_row_dict(f) for f in (pre.get("findings") or ())) if d is not None]
    else:
        findings = []
        if store is not None and tid:
            rows = None
            with contextlib.suppress(Exception):
                if callable(getattr(store, "list_findings", None)):
                    rows = await store.list_findings(tid, limit=80)
            if rows is None:
                with contextlib.suppress(Exception):
                    rows = await store._fetchall(
                        "SELECT * FROM findings WHERE task_id=?"
                        " AND COALESCE(status,'') <> 'merged' ORDER BY id DESC LIMIT ?",
                        (tid, 80))
            findings = [d for d in (_row_dict(f) for f in (rows or ())) if d is not None]

    # negative evidence（方向 closure 组）
    if "negatives" in pre and pre.get("negatives") is not None:
        negatives = [dict(g) for g in (pre.get("negatives") or ()) if isinstance(g, Mapping)]
    else:
        negatives = []
        if store is not None and tid:
            with contextlib.suppress(Exception):
                from qsight.core import negative_evidence as _ne

                groups = await _ne.direction_closures(store, tid)
                negatives = [dict(g) for g in (groups or ()) if isinstance(g, Mapping)]

    # capabilities（能力推断；拿不到就空集，不影响其余规则）
    if "capabilities" in pre and pre.get("capabilities") is not None:
        capabilities = [str(c) for c in (pre.get("capabilities") or ())]
    else:
        capabilities = []
        if facts or findings or world:
            with contextlib.suppress(Exception):
                from qsight.core import attack_chain as _ac

                live_sessions = _live_sessions(world)
                live_creds = _live_credentials(world)
                verified = [f for f in findings if _finding_flags(f)[0]]
                capabilities = sorted(_ac.infer_state(
                    facts=[f for f in facts if f.get("active")],
                    findings=verified,
                    credentials=live_creds,
                    sessions=live_sessions,
                    task=task or {"id": tid} or None,
                ))

    evidence = list(pre.get("evidence") or ())
    return {
        "task_id": tid,
        "objective": objective_text,
        "brief": _clip(brief_text, 4000),
        "goals": goals,
        "hypotheses": hypotheses,
        "mainline": mainline,
        "world": world,
        "facts": facts,
        "findings": findings,
        "negatives": negatives,
        "capabilities": capabilities,
        "evidence": evidence,
    }


def _state_summary(prepared: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "live_sessions": len(prepared.get("live_sessions") or []),
        "live_credentials": len(prepared.get("live_creds") or []),
        "routes": len(prepared.get("routes") or []),
        "verified_findings": len(prepared.get("verified_findings") or []),
        "impact_proven": bool(prepared.get("impact_proven")),
        "satisfied": {k: bool(v) for k, v in (prepared.get("satisfied") or {}).items()},
        "capabilities": list(prepared.get("caps") or []),
    }


def plan_from_evidence(
    evidence: Mapping[str, Any],
    *,
    limit: int = MAX_INTENTS,
    tried: Any = (),
) -> dict[str, Any]:
    """纯函数：已有证据 dict → 完整 gap/intent plan（不改状态、不读 store）。"""
    ev = dict(evidence or {})
    objective = ev.get("objective") or ""
    goals = ev.get("goals") or []
    hypotheses = ev.get("hypotheses") or []
    mainline = ev.get("mainline") if isinstance(ev.get("mainline"), Mapping) else None
    world = ev.get("world") if isinstance(ev.get("world"), Mapping) else {}
    facts = ev.get("facts") or []
    findings = ev.get("findings") or []
    negatives = ev.get("negatives") or []
    extra = ev.get("evidence") or []
    capabilities = ev.get("capabilities") or []
    prepared = _prepare(
        objective=objective, goals=goals, hypotheses=hypotheses, mainline=mainline,
        world=world, facts=facts, findings=findings, negatives=negatives,
        evidence=extra, capabilities=capabilities,
    )
    gaps = detect_gaps(
        objective=objective, goals=goals, hypotheses=hypotheses, mainline=mainline,
        world=world, facts=facts, findings=findings, negatives=negatives,
        evidence=extra, capabilities=capabilities, limit=MAX_GAPS,
    )
    intents = build_intents(
        gaps, hypotheses=hypotheses, mainline=mainline, world=world, tried=tried)
    ranked = rank_intents(intents, negatives=negatives, tried=tried)
    active = [it for it in ranked if not it.get("closed") and not it.get("tried")]
    try:
        cap = int(limit)
    except (TypeError, ValueError):
        cap = MAX_INTENTS
    active_limited = active[:cap] if cap > 0 else active
    out = {
        "schema": SCHEMA_VERSION,
        "source": SOURCE_TAG,
        "task_id": str(ev.get("task_id") or ""),
        "generated_at": _now_iso(),
        "goal": {
            "text": _clip(prepared["goal_text"], 400),
            "facets": sorted(prepared["facets"].keys()),
            "matched": {k: list(v) for k, v in prepared["facets"].items()},
        },
        "state": _state_summary(prepared),
        "gaps": gaps,
        "intents": ranked,
        "active_intents": active_limited,
        "closed": [it["id"] for it in ranked if it.get("closed")],
        "tried": [it["id"] for it in ranked if it.get("tried")],
    }
    out["summary"] = summarize_plan(out)
    return out


def summarize_plan(plan: Any) -> dict[str, Any]:
    """把 plan 压成适合写进 solver analysis / 活动日志的小摘要（有界）。"""
    if not isinstance(plan, Mapping):
        return {"gaps": 0, "intents": 0, "active": 0, "top": None, "types": []}
    gaps = [g for g in (plan.get("gaps") or []) if isinstance(g, Mapping)]
    intents = [i for i in (plan.get("intents") or []) if isinstance(i, Mapping)]
    active = [i for i in (plan.get("active_intents") or []) if isinstance(i, Mapping)]
    top = active[0] if active else None
    return {
        "schema": SCHEMA_VERSION,
        "source": SOURCE_TAG,
        "gaps": len(gaps),
        "intents": len(intents),
        "active": len(active),
        "closed": len([i for i in intents if i.get("closed")]),
        "tried": len([i for i in intents if i.get("tried")]),
        "types": [str(g.get("gap_type") or "") for g in gaps][:MAX_GAPS],
        "goal_facets": list((plan.get("goal") or {}).get("facets") or [])[:8],
        "top": ({
            "id": str(top.get("id") or ""),
            "gap_type": str(top.get("gap_type") or ""),
            "priority": top.get("priority"),
            "rank_score": top.get("rank_score"),
            "action": _clip(top.get("action"), 180),
            "expected_evidence": _clip(top.get("expected_evidence"), 180),
            "failure_closure": _clip(top.get("failure_closure"), 160),
            "preferred_tool": str(top.get("preferred_tool") or ""),
        } if top else None),
    }


async def build_plan(
    store: Any,
    task_id: Any,
    *,
    objective: Any = "",
    brief: Any = None,
    preloaded: Mapping[str, Any] | None = None,
    limit: int = MAX_INTENTS,
    tried: Any = (),
) -> dict[str, Any]:
    """只读构建缺口驱动 Intent 计划（solver_controller / exploit_builder 的接入点）。"""
    ev = await collect_evidence(
        store, task_id, objective=objective, brief=brief, preloaded=preloaded)
    plan = plan_from_evidence(ev, limit=limit, tried=tried)
    plan["task_id"] = str(task_id or ev.get("task_id") or "")
    return plan


# --------------------------------------------------------------------------- #
# 候选适配（solver_controller / exploit_builder）
# --------------------------------------------------------------------------- #
def _intents_of(plan_or_intents: Any) -> list[dict[str, Any]]:
    if isinstance(plan_or_intents, Mapping):
        raw = plan_or_intents.get("active_intents")
        if raw is None:
            raw = plan_or_intents.get("intents")
        return [dict(x) for x in (raw or ()) if isinstance(x, Mapping)]
    if isinstance(plan_or_intents, (list, tuple)):
        return [dict(x) for x in plan_or_intents if isinstance(x, Mapping)]
    return []


def _compact_intent(it: Mapping[str, Any]) -> dict[str, Any]:
    """附在 NextAction / candidate 上的紧凑 gap_intent 元数据（可 JSON 序列化）。"""
    return {
        "id": str(it.get("id") or ""),
        "gap_id": str(it.get("gap_id") or ""),
        "gap_type": str(it.get("gap_type") or ""),
        "label": str(it.get("gap_type_label") or ""),
        "hypothesis_id": str(it.get("hypothesis_id") or ""),
        "gap": _clip(it.get("gap"), 200),
        "missing": _clip(it.get("missing"), 160),
        "action": _clip(it.get("action"), 300),
        "expected_evidence": _clip(it.get("expected_evidence"), 420),
        "failure_closure": _clip(it.get("failure_closure"), 320),
        "closes_direction": _clip(it.get("closes_direction"), 180),
        "expected_fact_updates": [str(x) for x in (it.get("expected_fact_updates") or [])][:5],
        "preferred_tools": [str(x) for x in (it.get("preferred_tools") or [])][:5],
        "preferred_tool": str(it.get("preferred_tool") or ""),
        "fallback_tool": str(it.get("fallback_tool") or ""),
        "goal_contribution": it.get("goal_contribution"),
        "evidence_gain": it.get("evidence_gain"),
        "cost": it.get("cost"),
        "risk": it.get("risk"),
        "rank_score": it.get("rank_score"),
        "priority": it.get("priority"),
        "rank": it.get("rank"),
        "source": SOURCE_TAG,
    }


def _active_intents(plan_or_intents: Any, limit: int) -> list[dict[str, Any]]:
    if isinstance(plan_or_intents, Mapping) and plan_or_intents.get("active_intents") is not None:
        items = [dict(x) for x in (plan_or_intents.get("active_intents") or ())
                 if isinstance(x, Mapping)]
    else:
        items = [dict(x) for x in _intents_of(plan_or_intents)
                 if not x.get("closed") and not x.get("tried")]
    items = [x for x in items if not x.get("closed") and not x.get("tried")]
    try:
        cap = int(limit)
    except (TypeError, ValueError):
        cap = MAX_INTENTS
    return items[:cap] if cap > 0 else items


def as_probe_candidates(plan_or_intents: Any, *, limit: int = 3) -> list[dict[str, Any]]:
    """转成 solver_controller ``_collect_probe_candidates`` 的候选形状。

    路由优先级刻意放在既有候选带**之后**（120..290）：he_next(1000) → brief(900+) →
    world 可用(850) → HE 活跃假设(300+) → **gap 后备** → HE recovery(≤100)。
    这样只在既有方向耗尽/被拦时由缺口 Intent 兜底，不改变既有行为。
    """
    out: list[dict[str, Any]] = []
    for idx, it in enumerate(_active_intents(plan_or_intents, limit)):
        compact = _compact_intent(it)
        score = max(0.0, min(1.0, _num(it.get("rank_score")) / 100.0))
        priority = 120 + int(round(score * 160)) - min(idx, 8)
        out.append({
            "action": _clip(it.get("action"), 300),
            "hypothesis": _clip(it.get("hypothesis") or it.get("gap") or it.get("title"), 260),
            "hypothesis_id": str(it.get("hypothesis_id") or ""),
            "expected": _clip(it.get("expected_evidence"), 420),
            "negative": _clip(it.get("failure_closure"), 320),
            "fail_criterion": _clip(it.get("failure_closure"), 320),
            "preconditions": [dict(p) for p in (it.get("preconditions") or [])
                              if isinstance(p, Mapping)],
            "source": SOURCE_TAG,
            "kind": f"gap_{it.get('gap_type') or 'intent'}",
            "technique": str(it.get("gap_type") or ""),
            "priority": priority,
            "gap_intent": compact,
        })
    return out


def as_recovery_candidates(plan_or_intents: Any, *, limit: int = 4) -> list[dict[str, Any]]:
    """转成 exploit_builder 停滞恢复候选（source=gap_intent，排在引擎候选之后）。"""
    out: list[dict[str, Any]] = []
    for it in _active_intents(plan_or_intents, limit):
        pre_bits = []
        for p in it.get("preconditions") or []:
            if not isinstance(p, Mapping) or not str(p.get("detail") or "").strip():
                continue
            mark = "✔" if p.get("satisfied") is True else ("✘" if p.get("satisfied") is False else "?")
            pre_bits.append(f"{mark}{p.get('detail')}")
        out.append({
            "id": str(it.get("id") or ""),
            "hypothesis": f"[缺口 {it.get('gap_type')}] {it.get('hypothesis') or it.get('gap')}",
            "action": str(it.get("action") or ""),
            "expected_evidence": str(it.get("expected_evidence") or ""),
            "precondition": "｜".join(pre_bits)[:600],
            "class": f"gap_{it.get('gap_type')}",
            "direction": str(it.get("gap_type") or ""),
            "source": SOURCE_TAG,
            "status": "new",
            "score": round(max(0.0, min(1.0, _num(it.get("rank_score")) / 100.0)), 4),
            "priority": int(_num(it.get("priority"), 0)),
            "gap_id": str(it.get("id") or ""),
            "gap_type": str(it.get("gap_type") or ""),
            "gap_intent": _compact_intent(it),
        })
    return out


def match_intent(
    plan_or_intents: Any,
    action: Any = "",
    *,
    hypothesis_id: Any = "",
) -> dict[str, Any] | None:
    """把本轮选中动作回连到缺口 Intent（动作指纹或 hypothesis_id 命中）；返回紧凑元数据。"""
    act_fp = _fp(action)
    hid = str(hypothesis_id or "")
    for it in _intents_of(plan_or_intents):
        if it.get("closed") or it.get("tried"):
            continue
        if hid and it.get("hypothesis_id") and str(it["hypothesis_id"]) == hid:
            return _compact_intent(it)
        if act_fp and _fp(it.get("action")) == act_fp:
            return _compact_intent(it)
    return None


# --------------------------------------------------------------------------- #
# 渲染（可选：给 planner 的紧凑块；有界）
# --------------------------------------------------------------------------- #
def render(plan: Any, *, max_chars: int = DEFAULT_MAX_CHARS) -> str:
    """把 plan 渲染成有界文本块；没有 active intent 时返回 ``""``。"""
    if not isinstance(plan, Mapping):
        return ""
    items = [i for i in (plan.get("active_intents") or []) if isinstance(i, Mapping)]
    if not items:
        return ""
    lines = ["## 缺口驱动 Intent（Goal - State → Gap → Intent）"]
    goal = (plan.get("goal") or {}).get("text") if isinstance(plan.get("goal"), Mapping) else ""
    if goal:
        lines.append(f"- Goal：{_clip(goal, 140)}")
    for it in items[:3]:
        lines.append(
            f"- [P{it.get('priority', 0)}] `{it.get('gap_type')}` ← {_clip(it.get('missing'), 110)}")
        lines.append(f"  Intent：{_clip(it.get('action'), 180)}")
        if it.get("expected_evidence"):
            lines.append(f"  预期证据：{_clip(it.get('expected_evidence'), 180)}")
        if it.get("failure_closure"):
            lines.append(f"  失败关闭：{_clip(it.get('failure_closure'), 160)}")
        if it.get("preferred_tool"):
            lines.append(f"  首选工具：`{it.get('preferred_tool')}`（回退 `{it.get('fallback_tool') or ''}`）")
    text = "\n".join(lines)
    cap = int(max_chars or 0)
    if cap <= 0:
        return ""
    if len(text) > cap:
        text = text[: max(0, cap - 1)].rstrip() + "…"
    return text
