"""Proof-strength consistency gate for findings.

``verify_state='verified'`` (and an impact state of ``vulnerable`` /
``impact-proven``) is only trustworthy when the finding carries real proof
evidence: ``proof_level >= 3`` **and** non-empty ``evidence_quotes``.

This module is the single source of truth for that predicate.  Store write
paths, the auto-retest pipeline, report generation and the startup
reconciliation pass all use it instead of re-implementing their own checks.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

MIN_VERIFIED_PROOF_LEVEL = 3

#: Impact states that assert an exploitable / proven impact.
VERIFIED_IMPACT_STATES = ("vulnerable", "impact-proven")

#: SQL predicate for a finding that keeps claiming verification without enough
#: proof.  Wrap with parentheses when combining with OR.
INSUFFICIENT_PROOF_SQL = (
    "(COALESCE(proof_level,0) < 3 OR TRIM(COALESCE(evidence_quotes,'')) = '')"
)

#: SQL predicate for a verification that is actually backed by proof.
PROOF_CONSISTENT_VERIFIED_SQL = (
    "(COALESCE(verify_state,'') = 'verified' AND COALESCE(proof_level,0) >= 3"
    " AND TRIM(COALESCE(evidence_quotes,'')) <> '')"
)

PROOF_GATE_NOTE = (
    "[proof gate] verified 需要 proof_level>=3 且非空 evidence_quotes，已降为 suspect"
)

#: docs/326: a verified weak/default-credential finding (login success with
#: token + user/role evidence) is provable at ``vulnerable``.  ``impact-proven``
#: still needs authenticated business data/state evidence beyond the login
#: response itself.
CREDENTIAL_IMPACT_CAP = "vulnerable"

#: note appended when a token-expiry/401 observation is (correctly) not used to
#: downgrade a credential finding: it only says the current session is stale.
TRANSIENT_AUTH_NOTE = (
    "[proof gate] token 过期/401 只说明当前会话失效，不能当作“无认证后影响”的反证；"
    "弱口令登录成功证明保持 verified（影响级别最高 vulnerable）"
)


def _as_level(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def proof_sufficient(proof_level: Any, evidence_quotes: Any) -> bool:
    """True when the stored proof meets the verified-finding gate."""
    return (_as_level(proof_level) >= MIN_VERIFIED_PROOF_LEVEL
            and bool(str(evidence_quotes or "").strip()))


def effective_verify_state(requested_state: Any, proof_level: Any,
                           evidence_quotes: Any) -> str:
    """Normalize a requested verify state through the proof gate.

    A ``verified`` claim without sufficient proof becomes ``suspect``; every
    other state is returned unchanged.
    """
    state = str(requested_state or "").strip().lower()
    if state == "verified" and not proof_sufficient(proof_level, evidence_quotes):
        return "suspect"
    return state


def verified_with_proof(row: Mapping[str, Any] | Any) -> bool:
    """True when a finding row/dict is ``verified`` *and* proof-backed."""
    if row is None:
        return False
    try:
        state = row["verify_state"]
        level = row["proof_level"]
        quotes = row["evidence_quotes"]
    except (KeyError, IndexError, TypeError):
        getter = getattr(row, "get", None)
        if getter is None:
            return False
        state = getter("verify_state")
        level = getter("proof_level")
        quotes = getter("evidence_quotes")
    return str(state or "").strip().lower() == "verified" and proof_sufficient(level, quotes)


async def record_proof_gap(store: Any, task_id: str, finding_id: int, *,
                           source: str = "", detail: str = "",
                           intent_id: int = 0) -> None:
    """验证/复测确认成功、但 proof gate 不足以升级 verified 时留下显式缺口。

    docs/359 P0-2：不能把「验证成功但 finding 仍 candidate/suspect」静默掉。
    写一条可检索的 system activity（标题同时带中文与 ``proof gap``），并把简短
    原因追加到 finding.verify_note。全部是 best-effort，失败不影响主流程。
    """
    import contextlib

    fid = int(finding_id or 0)
    reason = str(detail or "").strip()[:700]
    body = (f"finding #{fid} 验证成功但未升级 verified（proof gap）"
            + (f"｜来源：{source}" if source else "")
            + (f"｜{reason}" if reason else ""))
    with contextlib.suppress(Exception):
        await store.add_activity(
            task_id, int(intent_id or 0), 0, "system",
            "验证回写缺口（proof gap）", body[:900], kind="system")
    with contextlib.suppress(Exception):
        from qsight.core import event_log as _elog

        await _elog.append(
            store, task_id, "finding.proof_gap",
            {"finding_id": fid, "source": str(source or "")[:80],
             "detail": reason[:400]},
            actor="system", ref=f"finding:{fid}")
    if not fid:
        return
    with contextlib.suppress(Exception):
        row = await store._fetchone(
            "SELECT COALESCE(verify_note,'') verify_note FROM findings WHERE task_id=? AND id=?",
            (task_id, fid))
        if row is not None:
            old = str(row["verify_note"] or "")
            suffix = "[" + (f"proof gap:{source} " if source else "proof gap ") + (
                reason or "proof gate 不足") + "]"
            suffix = suffix[:240]
            if suffix not in old:
                new = (old[:max(0, 1000 - len(suffix) - 1)] + "\n" + suffix)[:1000]
                await store._exec(
                    "UPDATE findings SET verify_note=? WHERE task_id=? AND id=?",
                    (new, task_id, fid))


# --------------------------------------------------------------------------- #
# Weak/default credential grading (docs/326)
# --------------------------------------------------------------------------- #

_CREDENTIAL_CONTEXT_RE = re.compile(
    r"(?:弱口令|弱密码|默认口令|默认密码|默认凭据|默认账号|初始密码|"
    r"种子(?:管理员|账号|用户|口令|密码|凭据)|"
    r"seed\s+(?:admin\s+)?(?:account|credential|password)|"
    r"default\s+(?:admin\s+)?(?:account|credential|password)|"
    r"weak\s+(?:password|credential)|valid\s+(?:default\s+|seed\s+)?credential|"
    r"credential|password|passwd|口令|密码|凭据)",
    re.I,
)

#: A 200 / ok:true / Set-Cookie / explicit login-success response.
_LOGIN_SUCCESS_RE = re.compile(
    r"(?:\"ok\"\s*:\s*true|'ok'\s*:\s*true|\bok\s*[:=]\s*true|"
    r"登录成功|登陆成功|认证成功|成功登录|login\s+(?:success(?:ful)?|succeeded)|"
    r"successful\s+login|"
    r"(?:HTTP|status|状态(?:码)?|→|->|=>)\s*[:：]?\s*200\b|\b200\s+OK\b|"
    r"set-cookie\s*:\s*[^\n]{0,200}(?:session|token|auth)|"
    r"\"(?:access_)?token\"\s*:)",
    re.I | re.S,
)

#: Session material returned by a successful login (JWT / token / cookie).
_LOGIN_SESSION_RE = re.compile(
    r"(?:eyJ[A-Za-z0-9_\-]{6,}|set-cookie\s*:|"
    r"\"?(?:access[_-]?token|token|session|sessionid|jsessionid|jwt|authorization)\"?\s*[:=]|"
    r"(?:token|cookie|session|会话|jwt)\s*(?:已|被)?(?:返回|签发|写入|保存|获得|获取|下发|建立))",
    re.I,
)

#: User identity / role evidence in the login response.
_LOGIN_IDENTITY_RE = re.compile(
    r"(?:\"user(?:Id|Name|name)?\"\s*:|loginName|userName|user_id|"
    r"\"roles?\"\s*[:=]|sys_admin|super[_-]?admin|\badmin\b|管理员|角色|权限|"
    r"用户(?:对象|信息)?\s*[:：])",
    re.I,
)

#: An authenticated request that actually goes beyond the login call.
_AUTH_ACCESS_RE = re.compile(
    r"(?:"
    r"(?:认证后|认证态|已认证|登录后|登录成功(?:之)?后)[^。\n]{0,24}?"
    r"(?:访问|请求|调用|读取|查询|拉取|获取|重放|GET|POST|PUT|PATCH|DELETE|/api|业务|接口|数据)"
    r"|(?:携带|带上|带着|带|使用|复用|用)[^。\n]{0,24}?"
    r"(?:token|cookie|session|会话|凭据|credential)[^。\n]{0,30}?"
    r"(?:访问|请求|调用|GET|POST|PUT|PATCH|DELETE|读取|查询|拉取|获取|重放|/api|业务|接口|数据)"
    r"|(?:token|cookie|session|会话|credential)[^。\n]{0,24}?"
    r"(?:访问|请求|重放|调用)[^。\n]{0,16}?"
    r"(?:GET|POST|PUT|PATCH|DELETE|/api|业务|接口|数据)"
    r"|Authorization\s*[:：=]\s*Bearer\s+\S+|Bearer\s+[A-Za-z0-9_\-.]{8,}"
    r"|(?:authenticated|authorized|post-login)\s+(?:request|replay|access|call|api)"
    r"|(?:with|using)\s+(?:the\s+)?(?:new\s+|valid\s+|authenticated\s+|admin\s+)?"
    r"(?:token|session|cookie|credential)[^.\n]{0,30}?"
    r"(?:GET|POST|access|request|api|/api|returned|200|2\d\d)"
    r")",
    re.I,
)

#: Concrete business / data evidence, not merely a login response.
_BUSINESS_DATA_RE = re.compile(
    r"(?:业务数据|敏感数据|真实数据|隐私数据|配置数据|数据库|数据泄露|越权|"
    r"未授权(?:访问|数据)|订单|用户列表|用户信息|个人信息|手机号|身份证|银行卡|"
    r"余额|库存|支付记录|流水|"
    r"读取到|读到了|拿到[^。\n]{0,12}(?:数据|配置|记录|文件)|"
    r"(?:读取|获取|拿到)[^。\n]{0,12}(?:配置|数据|记录|列表)|"
    r"返回[^。\n]{0,24}(?:数据|记录|列表|配置|订单|用户信息)|"
    r"响应[^。\n]{0,24}(?:数据|记录|列表|配置|订单)|"
    r"状态变化|修改成功|写入成功|更新成功|删除成功|创建成功|命令执行|代码执行|flag\{|"
    r"(?:business|sensitive|private|users?|orders?|configs?)\s+"
    r"(?:data|list|records?|info|details?))",
    re.I,
)

_AUTH_OK_RESULT_RE = re.compile(
    r"(?:->|=>|→|返回|响应|status|状态码?|returned|returns|returning|HTTP)\s*[:：]?\s*2\d\d\b",
    re.I,
)

_UNAUTHORIZED_RE = re.compile(
    r"(?:\b401\b|unauthori[sz]ed|未认证|未授权(?:访问)?)", re.I)
_CREDENTIAL_REJECT_RE = re.compile(
    r"(?:密码错误|用户名或密码错误|错误(?:的)?(?:密码|口令)|口令错误|凭据无效|"
    r"账号(?:或密码)?错误|账号被?锁定|锁定\s*15|wrong\s+password|"
    r"invalid\s+(?:credentials?|password)|login\s+failed|登录失败|认证失败)",
    re.I,
)
_TOKEN_EXPIRY_RE = re.compile(
    r"(?:(?:token|jwt|cookie|session|会话|凭据|credential)[^\n。]{0,30}?"
    r"(?:过期|失效|expired?|stale|旧)|"
    r"(?:过期|失效|expired?|旧)[^\n。]{0,20}?(?:token|jwt|凭据|会话))",
    re.I,
)
_FRESH_RETRY_RE = re.compile(
    r"(?:(?:重新登录|重登|再次登录|新(?:的)?\s*(?:token|会话)|fresh\s+token|relogin|re-login)"
    r".{0,80}?(?:仍|还是|依然|仍然)?\s*401|"
    r"(?:重新登录|重登|再次登录).{0,80}?(?:后|之后).{0,20}?401)",
    re.I | re.S,
)
_AUTH_CONTEXT_RE = re.compile(
    r"(?:token|jwt|cookie|session|会话|credential|凭据|authorization|bearer|"
    r"认证|权限|接口|/api)",
    re.I,
)


def _row_get(row: Any, key: str) -> Any:
    if row is None:
        return ""
    if isinstance(row, Mapping):
        return row.get(key) or ""
    try:
        return row[key] or ""
    except (KeyError, IndexError, TypeError):
        return getattr(row, key, "") or ""


def _proof_text(row: Any) -> str:
    """Text that can carry proof for a finding (title/evidence/quotes only)."""
    if isinstance(row, str):
        return row
    return "\n".join(str(_row_get(row, key)) for key in
                     ("title", "evidence", "evidence_quotes"))


def has_login_success_evidence(text: Any) -> bool:
    """True when *text* shows a credential login actually succeeded.

    Requires a credential/password context plus (1) a 200 / ok:true / explicit
    login-success response, (2) returned session material (token/JWT/cookie),
    and (3) a user/role identity (admin, userId, roles, sys_admin...).
    """
    value = str(text or "")
    return bool(
        _CREDENTIAL_CONTEXT_RE.search(value)
        and _LOGIN_SUCCESS_RE.search(value)
        and _LOGIN_SESSION_RE.search(value)
        and _LOGIN_IDENTITY_RE.search(value)
    )


def has_authenticated_business_evidence(text: Any) -> bool:
    """True when *text* contains post-login business/data access evidence.

    A login response alone (200 + token/user/roles) is explicitly not enough.
    The text must describe an authenticated request *beyond* login and either
    concrete data/business content or a 2xx result for that authenticated call.
    """
    value = str(text or "")
    access = _AUTH_ACCESS_RE.search(value)
    if not access:
        return False
    # Only look *after* the authenticated access marker: the login response's
    # own "200" (which precedes a later stale-token 401) must not count.
    tail = value[access.start():]
    return bool(_BUSINESS_DATA_RE.search(tail) or _AUTH_OK_RESULT_RE.search(tail))


def credential_login_only(row: Any) -> bool:
    """True for a weak/default-credential finding proven only by login success."""
    text = _proof_text(row)
    return bool(has_login_success_evidence(text)
                and not has_authenticated_business_evidence(text))


def transient_auth_failure(text: Any) -> bool:
    """True when 401/expired-token text is not a refutation of auth impact.

    A 401 caused by a stale/expired token (or an unreconfirmed 401 on an
    authenticated call) only says the *current session* is invalid.  It must
    not be used to claim the valid credential has no authenticated impact.
    Explicit credential rejection (wrong password) or a fresh re-login that
    still returns 401 is a substantive refutation and returns False.
    """
    value = str(text or "")
    if not _UNAUTHORIZED_RE.search(value):
        return False
    if _CREDENTIAL_REJECT_RE.search(value):
        return False
    if _FRESH_RETRY_RE.search(value):
        return False
    if _TOKEN_EXPIRY_RE.search(value):
        return True
    # Any unconfirmed 401 on top of a login-success proof is inconclusive:
    # it may be a stale token/cookie. A credential rejection or fresh re-login
    # that still fails was already handled above.
    return True


def effective_impact_state(requested_state: Any, row: Any) -> str:
    """Cap an impact-state claim using proof strength and docs/326 grading.

    * no proof_level>=3 + evidence_quotes -> ``suspected``;
    * login-only weak/default-credential proof -> at most ``vulnerable``;
    * ``impact-proven`` is kept only when authenticated business/data evidence
      is present (for credential findings).
    """
    state = str(requested_state or "suspected").strip().lower()
    if state not in ("suspected", "vulnerable", "impact-proven"):
        state = "suspected"
    level = _row_get(row, "proof_level") if not isinstance(row, str) else 0
    quotes = _row_get(row, "evidence_quotes") if not isinstance(row, str) else ""
    if not proof_sufficient(level, quotes):
        return "suspected"
    if state == "impact-proven" and credential_login_only(row):
        return CREDENTIAL_IMPACT_CAP
    return state


__all__ = [
    "MIN_VERIFIED_PROOF_LEVEL",
    "VERIFIED_IMPACT_STATES",
    "INSUFFICIENT_PROOF_SQL",
    "PROOF_CONSISTENT_VERIFIED_SQL",
    "PROOF_GATE_NOTE",
    "CREDENTIAL_IMPACT_CAP",
    "TRANSIENT_AUTH_NOTE",
    "proof_sufficient",
    "effective_verify_state",
    "verified_with_proof",
    "has_login_success_evidence",
    "has_authenticated_business_evidence",
    "credential_login_only",
    "transient_auth_failure",
    "effective_impact_state",
]
