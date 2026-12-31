"""Impact 证据绑定：链式影响声明必须有绑定的真实影响响应或 chain_steps 证明。

背景（真实任务 ``t_1a2cadd17c7`` finding #8）：标题声称
"凭据复用登录 phpMyAdmin 读取全量用户表（数据泄露后果闭环）"，但 ProofObject
只绑定了 env 泄露 + phpMyAdmin 登录页（exchange 145/146/147/148），真正返回
users 表 / 共 1204 行的 130/133 既不在 ``finding.traffic_refs`` 也不在 proof。
报告阶段因此把 ``impact-proven`` 封顶为 ``vulnerable`` 并写入确定性说明。

设计原则：
- **只有链式声明才需要额外绑定**。单步泄露/直接可达（真实任务 #2/#4/#7）即使
  证据文本里出现 ``→ 200`` 也不算链式声明，不会被误伤。
- **判据是响应内容，不是证据叙述**。绑定流量里必须真的出现 users 表 / 共 N 行 /
  uid= / root:x: / flag{ / 订单 / 余额 / 手机号 / 身份证 / 银行卡 / 操作日志 /
  管理后台 等影响内容；登录页、错误页（含 4xx/5xx、重定向）一律不算。
- **既有 chain_steps ProofObject 直接算已绑定**。verify_takeover / verify_session
  产出的 ``extra.chain_steps`` 就是结构化链证明。

本模块只做判定，不写库、不改 ``verify_state`` / ProofObject。
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from typing import Any, Iterable

# --------------------------------------------------------------------------- #
# 链式声明识别
# --------------------------------------------------------------------------- #

#: 强链式信号：出现即说明 finding 声称的是"多步后果链"，而不是单步泄露。
_CHAIN_STRONG_RE = re.compile(
    r"(?:"
    r"凭据复用|复用凭据|凭据.{0,4}可?复用|复用.{0,8}(?:登录|登陆|凭据|凭证|口令|密码|账号)|"
    r"登录.{0,4}复用|"
    r"读取全量|读全表|读取全表|全量用户|全量数据|全量\s*users|"
    r"(?:后果|数据泄露|攻击|利用|证据)闭环|"
    r"利用链|攻击链|链式利用|链式影响|链式攻击|组合利用|多步利用|深挖链|"
    r"横向移动|横向渗透|"
    r"credential[\s_-]*reuse|reuse.{0,12}(?:credential|password|login)|password\s*reuse|"
    r"full\s+(?:user\s+)?(?:table|data|users)\b"
    r")",
    re.I,
)

#: "接管" 等词需要排除否定语境（"无法接管" / "未接管"）。
_TAKEOVER_RE = re.compile(r"接管|account\s+takeover|\btakeover\b", re.I)
_NEGATION_RE = re.compile(
    r"未|没有|无法|不能|失败|错误|无效|并非|不是|排除|未成功|未实现|不会|"
    r"failed|invalid|unable|not\s+successful|cannot|can't",
    re.I,
)

_ARROW_RE = re.compile(r"→|->|=>|➜|⟶")
_LOGIN_HINT_RE = re.compile(r"登录|登陆|login|sign\s*in|logged\s+in|认证后", re.I)
#: 否定式登录（"无需登录即可访问管理后台"）是单步未授权访问，不是链。
_LOGIN_NEG_RE = re.compile(
    r"(?:无需|不需要|免|不用|未|没有|无)(?:任何)?(?:登录|登陆|认证|授权|鉴权|身份)", re.I)
_DATA_HINT_RE = re.compile(
    r"users|用户表|用户数据|全量|读取|浏览表|数据库|订单|余额|手机号|身份证|银行卡|"
    r"操作日志|管理后台|后台管理|共\s*[\d,]+\s*行|\b\d[\d,]*\s+rows?\b|表\s*[:：]|"
    r"\bdata\b|\brecords?\b",
    re.I,
)
_BRIDGE_RE = re.compile(
    r"随后|然后|继而|进而|之后|接着|最后|下一步|then|next|after\s+that|followed\s+by",
    re.I,
)

_ROW_TEXT_FIELDS = ("title", "root_cause", "evidence", "evidence_quotes")


def _get(obj: Any, key: str, default: Any = "") -> Any:
    if obj is None:
        return default
    if isinstance(obj, Mapping):
        return obj.get(key, default)
    try:
        return obj[key]
    except Exception:
        return getattr(obj, key, default)


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (list, tuple, set)):
        return "\n".join(str(x) for x in value)
    return str(value)


def _row_text(row: Any, *, fields: Iterable[str] = _ROW_TEXT_FIELDS) -> str:
    return "\n".join(_text(_get(row, f, "")) for f in fields)


def _has_unnegated_takeover(text: str) -> bool:
    for m in _TAKEOVER_RE.finditer(text or ""):
        window = text[max(0, m.start() - 16): m.end() + 8]
        if _NEGATION_RE.search(window):
            continue
        return True
    return False


def _evidence_chain_claim(evidence_text: str) -> bool:
    """证据里的链式信号：强关键词，或"登录 → 读取/数据"的多阶段叙述。

    仅有 ``→ 200`` 的单步泄露（真实任务 #4/#7）不会命中：它们没有登录阶段，
    也没有强链式关键词。
    """
    blob = evidence_text or ""
    if _CHAIN_STRONG_RE.search(blob):
        return True
    if _has_unnegated_takeover(blob):
        return True
    # 去掉"无需登录/未认证"这类否定式表述，避免把单步未授权访问当链。
    cleaned = _LOGIN_NEG_RE.sub(" ", blob)
    if not _LOGIN_HINT_RE.search(cleaned):
        return False
    if not _DATA_HINT_RE.search(cleaned):
        return False
    return bool(_ARROW_RE.search(cleaned) or _BRIDGE_RE.search(cleaned))


def is_chain_claim(row: Any) -> bool:
    """True 当且仅当 finding 的标题/根因/证据声明了多步链式影响。"""
    if row is None:
        return False
    title = _text(_get(row, "title", ""))
    if _ARROW_RE.search(title):
        return True
    title_and_rest = _row_text(row)
    if _CHAIN_STRONG_RE.search(title_and_rest):
        return True
    if _has_unnegated_takeover(title_and_rest):
        return True
    return _evidence_chain_claim(_row_text(row, fields=("evidence", "evidence_quotes")))


# --------------------------------------------------------------------------- #
# ProofObject chain_steps
# --------------------------------------------------------------------------- #

def _proof_extra(proof: Any) -> Mapping[str, Any]:
    if isinstance(proof, Mapping):
        extra = proof.get("extra")
        return extra if isinstance(extra, Mapping) else {}
    extra = getattr(proof, "extra", None)
    return extra if isinstance(extra, Mapping) else {}


def _proof_steps(proof: Any) -> list[Any]:
    steps: Any = _proof_extra(proof).get("chain_steps")
    if not steps and isinstance(proof, Mapping):
        # 兼容扁平 dict（如测试/序列化摘要直接带 chain_steps）。
        steps = proof.get("chain_steps")
    if isinstance(steps, (list, tuple)) and steps:
        return list(steps)
    return []


def proof_chain_steps(proofs: Iterable[Any] | None) -> list[Any]:
    """汇总所有 ProofObject 的非空 ``extra.chain_steps``（空则返回 []）。"""
    out: list[Any] = []
    for p in proofs or []:
        out.extend(_proof_steps(p))
    return out


# --------------------------------------------------------------------------- #
# 绑定流量与影响响应判定
# --------------------------------------------------------------------------- #

#: 登录页 / 认证失败页标记（不得作为影响证据）。
_LOGIN_PAGE_RE = re.compile(
    r"(?:"
    r"name\s*=\s*[\"']?pma_(?:username|password)|"
    r"action\s*=\s*[\"'][^\"']*(?:login|signin|sign-in|/auth)[^\"']*[\"']|"
    r"<title>[^<]{0,80}(?:登录|登陆|login|sign\s*in)[^<]{0,80}</title>|"
    r"请先登录|请登录|用户登录|登录页|未登录|需要登录|"
    r"login\s+required|please\s+log\s*in|sign\s+in\s+to\s+continue|"
    r"#1045\s*[-–:：]?\s*Access\s+denied|Access\s+denied\s+for\s+user|"
    r"用户名或密码错误|账号或密码错误|密码错误|口令错误|登录失败|认证失败|"
    r"invalid\s+(?:username|password|credentials?)|incorrect\s+(?:username|password)|"
    r"wrong\s+password|login\s+failed|authentication\s+failed|not\s+logged\s+in"
    r")",
    re.I,
)

#: 错误页标记（不得作为影响证据）。
_ERROR_PAGE_RE = re.compile(
    r"(?:"
    r"<title>[^<]{0,80}(?:Not\s+Found|Forbidden|Internal\s+Server\s+Error|"
    r"Bad\s+Gateway|Service\s+Unavailable|404|403|500)[^<]{0,80}</title>|"
    r"\b404\b\s*[-:]?\s*Not\s+Found|\b403\b\s*[-:]?\s*Forbidden|"
    r"Internal\s+Server\s+Error|Bad\s+Gateway|Service\s+Unavailable|"
    r"Fatal\s+error|Parse\s+error|Uncaught\s+\w+|"
    r"Access\s+denied\s+for\s+user|#1045\s*[-–]?\s*Access\s+denied|"
    r"页面不存在|无权访问|访问被拒绝|系统错误|服务器内部错误"
    r")",
    re.I,
)

#: 高置信度影响内容：真实数据表 / 行数 / 口令文件 / flag / 带值的敏感字段。
_IMPACT_CONTENT_RE = re.compile(
    r"(?:"
    # users 表 / 行数（注意：不匹配源码里的 "CREATE TABLE users"）
    r"users\s*表|表\s*[:：]\s*`?users\b|浏览表\s*`?users\b|"
    r"\busers\s+table\b|\"users\"\s*:\s*\[|"
    r"INSERT\s+INTO\s+`?users`?\s*(?:\([^)]*\))?\s*VALUES\s*\("
    r"|共\s*[\d,]+\s*行|共\s*[\d,]+\s*条|显示第\s*\d+\s*[-–]\s*\d+\s*行|"
    r"\b\d[\d,]*\s+rows?\b|rows?\s+in\s+set|"
    r"\"(?:users?|orders?|balances?|transactions?|records?)\"\s*:\s*\[|"
    # 系统 / 账号 / 文件读取 / flag
    r"\buid\s*=\s*\d+|root:x:0:0|/etc/passwd|"
    r"[A-Za-z0-9_]{0,24}flag\{[^}]{0,120}\}|"
    r"<th>\s*username\s*</th>|<th>\s*password\s*</th>|"
    # 带实际取值的敏感业务字段（允许 HTML 表格标签/空白/冒号间隔）
    r"订单(?:号|编号)?(?:</?[A-Za-z][^>]*>|[\s:：#]){0,10}[A-Za-z0-9_-]{4,}|"
    r"余额(?:</?[A-Za-z][^>]*>|[\s:：]){0,10}[¥￥$]?[\d,]+(?:\.\d+)?|"
    r"手机号?(?:</?[A-Za-z][^>]*>|[\s:：]){0,10}1[3-9]\d{9}|"
    r"身份证(?:号)?(?:</?[A-Za-z][^>]*>|[\s:：]){0,10}\d{10,18}[0-9Xx]?|"
    r"银行卡(?:号)?(?:</?[A-Za-z][^>]*>|[\s:：]){0,10}\d{8,19}|"
    r"管理员账号(?:</?[A-Za-z][^>]*>|[\s:：]){0,10}[^\s<]+|"
    r"管理员密码(?:</?[A-Za-z][^>]*>|[\s:：]){0,10}[^\s<]+|明文密码|"
    r"order\s+(?:list|records?|details?)|balance|phone\s*number|"
    r"id\s*card|identity\s*card|bank\s*card|"
    r"admin\s+(?:dashboard|console|panel)"
    r")",
    re.I,
)

_AUDIT_LOG_RE = re.compile(r"操作日志|审计日志|audit\s*logs?", re.I)
_AUDIT_LOG_CONTEXT_RE = re.compile(
    r"(?:<table|<tr|操作人|操作时间|操作类型|操作内容|\bIP\s*地址|"
    r"\d{4}[-/]\d{1,2}[-/]\d{1,2}|共\s*[\d,]+\s*条|\b\d[\d,]*\s*rows?\b|"
    r"\"(?:actor|action|created_at|timestamp|ip)\"\s*:)", re.I)
_ADMIN_PANEL_RE = re.compile(r"管理后台|后台管理|管理面板|管理控制台|admin\s+(?:dashboard|console|panel)", re.I)
_ADMIN_PANEL_CONTEXT_RE = re.compile(
    r"(?:<table|<tr|<h[1-3][^>]*>[^<]{0,40}管理|用户管理|订单管理|系统设置|"
    r"仪表盘|数据概览|运营统计|管理面板|dashboard|console|"
    r"欢迎使用|登录成功|已登录|管理员菜单)", re.I)

#: 裸敏感词：仅在响应不像"表单壳"时才算影响（避免登录/找回密码/资料表单的
#: 标签或页脚文案误判）。订单/余额/手机号/身份证/银行卡/用户表等都属于此类。
_BARE_SENSITIVE_RE = re.compile(
    r"订单|余额|手机号|身份证|银行卡|用户表|全量用户|管理员账号|管理员密码|明文密码",
    re.I)
_FORM_RE = re.compile(r"<form\b", re.I)
_DATA_SHAPE_RE = re.compile(
    r"<table\b|<tr\b|<ul\b|<ol\b|"
    r"\"(?:data|rows|items|records|users?|orders?)\"\s*:\s*\[", re.I)

#: 源码/配置文件读取响应不是"认证后业务影响"：即便源码里嵌了 users 建表语句。
_SOURCE_FLOW_URL_RE = re.compile(
    r"(?:readsrc|readfile|read_source|show_source|source\.php|/files/read)", re.I)
_SOURCE_BODY_RE = re.compile(
    r"(?:<\?php|&lt;\?php|&amp;lt;\?php|\$assets\s*=\s*array|<script[^>]*>[^<]{0,400}\$assets\s*=)",
    re.I)

_EXCHANGE_REF_RE = re.compile(r"exchange\s*[:#]\s*(\d+)", re.I)


def _flow_id(flow: Any) -> int:
    for key in ("id", "exchange_id", "ex_id"):
        raw = _get(flow, key, None)
        try:
            eid = int(raw)
        except (TypeError, ValueError):
            continue
        if eid > 0:
            return eid
    return 0


def _flow_status(flow: Any) -> int:
    raw = _get(flow, "status", 0)
    try:
        return int(raw or 0)
    except (TypeError, ValueError):
        return 0


def _flow_body(flow: Any) -> str:
    for key in ("resp_body", "response_body", "resp_text", "response"):
        val = _get(flow, key, "")
        if val:
            return _text(val)
    return ""


def flow_has_impact_evidence(flow: Any) -> bool:
    """True 当 flow 是真实影响响应（排除登录页/错误页/3xx/4xx/5xx）。"""
    status = _flow_status(flow)
    if status >= 300:
        return False
    body = _flow_body(flow)
    if not body.strip():
        return False
    if _LOGIN_PAGE_RE.search(body):
        return False
    if _ERROR_PAGE_RE.search(body):
        return False
    url = _text(_get(flow, "url", ""))
    if _SOURCE_FLOW_URL_RE.search(url) or _SOURCE_BODY_RE.search(body):
        return False
    if _IMPACT_CONTENT_RE.search(body):
        return True
    if _BARE_SENSITIVE_RE.search(body) and not (
            _FORM_RE.search(body) and not _DATA_SHAPE_RE.search(body)):
        return True
    if _AUDIT_LOG_RE.search(body) and _AUDIT_LOG_CONTEXT_RE.search(body):
        return True
    if _ADMIN_PANEL_RE.search(body) and _ADMIN_PANEL_CONTEXT_RE.search(body):
        return True
    return False


def _traffic_ref_ids(value: Any) -> list[int]:
    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            return []
        try:
            value = json.loads(raw)
        except Exception:
            value = re.findall(r"\d+", raw)
    out: list[int] = []
    if isinstance(value, (list, tuple, set)):
        for item in value:
            try:
                eid = int(item)
            except (TypeError, ValueError):
                continue
            if eid > 0 and eid not in out:
                out.append(eid)
    return out


def _proof_exchange_ids(proof: Any) -> list[int]:
    out: list[int] = []
    refs = _get(proof, "evidence_refs", None)
    if isinstance(refs, str):
        refs = [refs]
    for ref in refs or []:
        for m in _EXCHANGE_REF_RE.finditer(_text(ref)):
            eid = int(m.group(1))
            if eid > 0 and eid not in out:
                out.append(eid)
    for step in _proof_steps(proof):
        # chain_steps 里可能带 exchange_ref / exchange_ids；它们同样是绑定流量。
        blob = _text(step) if not isinstance(step, Mapping) else "\n".join(
            _text(v) for v in step.values() if isinstance(v, (str, int)))
        for m in _EXCHANGE_REF_RE.finditer(blob):
            eid = int(m.group(1))
            if eid > 0 and eid not in out:
                out.append(eid)
    return out


def bound_exchange_ids(*, row: Any = None, flows: Iterable[Any] | None = None,
                       proofs: Iterable[Any] | None = None) -> list[int]:
    """返回绑定到该 finding 的 exchange id（traffic_refs + flows + proof 引用）。"""
    out: list[int] = []
    if row is not None:
        for eid in _traffic_ref_ids(_get(row, "traffic_refs", [])):
            if eid not in out:
                out.append(eid)
    for flow in flows or []:
        eid = _flow_id(flow)
        if eid > 0 and eid not in out:
            out.append(eid)
    for proof in proofs or []:
        for eid in _proof_exchange_ids(proof):
            if eid not in out:
                out.append(eid)
    return out


def evaluate_chain_impact(row: Any, flows: Iterable[Any] | None = None,
                          proofs: Iterable[Any] | None = None) -> dict[str, Any]:
    """判定链式 impact 是否已绑定真实影响证据。

    ``bound`` 为 True **当且仅当**：
      1. 存在带非空 ``extra.chain_steps`` 的 ProofObject；或
      2. 绑定流量（``flows``，应包含 finding.traffic_refs 与 proof 引用的
         exchange）中存在真实影响响应（users 表 / 共 N 行 / uid= / root:x: /
         flag{ / 订单 / 余额 / 手机号 / 身份证 / 银行卡 / 操作日志 / 管理后台等）。

    登录页、错误页、3xx/4xx/5xx 均不算影响证据。非链式声明（单步泄露）时
    ``chain_claim=False``，调用方不应据此封顶。
    """
    claim = is_chain_claim(row)
    steps = proof_chain_steps(proofs)
    impact_ids: list[int] = []
    for flow in flows or []:
        eid = _flow_id(flow)
        if not flow_has_impact_evidence(flow):
            continue
        if eid and eid not in impact_ids:
            impact_ids.append(eid)

    has_chain_proof = bool(steps)
    bound = bool(has_chain_proof or impact_ids)
    if has_chain_proof and impact_ids:
        bound_by = "chain_steps+impact_response"
    elif has_chain_proof:
        bound_by = "chain_steps"
    elif impact_ids:
        bound_by = "impact_response"
    else:
        bound_by = ""

    if not claim:
        reason = "非链式声明（单步泄露/直接可达类）：无需额外链式证据绑定，不参与 chain impact 封顶。"
    elif bound:
        parts: list[str] = []
        if has_chain_proof:
            parts.append(f"存在带非空 extra.chain_steps 的 ProofObject（{len(steps)} 步）")
        if impact_ids:
            parts.append("绑定流量中存在真实影响响应（exchange "
                         + ", ".join(str(x) for x in impact_ids[:12]) + "）")
        reason = "链式声明已绑定：" + "；".join(parts)
    else:
        reason = ("链式声明未绑定：Proof Object 无 extra.chain_steps，且绑定的 "
                  "traffic_refs/Proof 证据流量中没有真实影响响应"
                  "（登录页/错误页/env 泄露/凭据配置不算影响证据）。")

    return {
        "chain_claim": bool(claim),
        "bound": bool(bound),
        "chain_steps": steps,
        "impact_exchange_ids": impact_ids,
        "bound_by": bound_by,
        "reason": reason,
    }


__all__ = [
    "is_chain_claim",
    "evaluate_chain_impact",
    "flow_has_impact_evidence",
    "proof_chain_steps",
    "bound_exchange_ids",
]
