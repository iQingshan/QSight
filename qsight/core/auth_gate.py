"""Authentication prerequisite circuit breaker.

If a task has repeated 401/403/400 login/register/session failures and no
valid credential/session exists, stop workers from looping on the same
auth retry intents.  The planner is told to look for invitation codes,
initial credentials, anonymous surfaces or source/config instead.

Adaptive to observed traffic; no challenge names or hardcoded credentials.
"""

from __future__ import annotations

import contextlib
import json
import re
from datetime import datetime, timezone
from typing import Any

_AUTH_PATH = re.compile(
    r"/(?:api/)?(?:login|signin|sign-in|register|signup|sign-up|auth|session|"
    r"password(?:/change|/reset)?|forgot)(?:[/?#]|$)", re.I)
_AUTH_RETRY = re.compile(
    r"登录|注册|login|signin|register|signup|建立.*会话|会话.*建立|"
    r"有效.*会话|认证后|password/change", re.I)
_AUTH_ALTERNATIVE = re.compile(
    r"邀请|邀请码|初始.*密码|初始凭据|默认口令|匿名|越权|invite|initial|"
    r"anonymous|source|源码|配置|token|jwt|凭据|credential|candidate|"
    r"已重置|密码已重置|已修改密码|重置后|登录验证|会话验证|"
    r"新注册账号|注册成功|新账号|注册后", re.I)
_LOGIN_GATE_TEXT = re.compile(
    r"请先登录|您还未登录|请登录|未登录|登录后(?:查看|访问)|"
    r"用户名或密码错误|账号或密码错误|密码错误|登录失败|"
    r"please\s+(?:log\s*in|sign\s*in)|login\s+required", re.I)


def is_auth_retry(summary: str) -> bool:
    t = str(summary or "")
    return bool(_AUTH_RETRY.search(t)) and not bool(_AUTH_ALTERNATIVE.search(t))


async def analyze(store: Any, task_id: str) -> dict[str, Any]:
    rows = []
    with contextlib.suppress(Exception):
        rows = [dict(r) for r in await store._fetchall(
            "SELECT url,status,method,path,resp_body,resp_len FROM exchanges WHERE task_id=? "
            "ORDER BY id DESC LIMIT 250", (task_id,)) or []]
    auth = [r for r in rows if _AUTH_PATH.search(str(r.get("url") or ""))]
    failed = [r for r in auth if str(r.get("status") or "") in ("400", "401", "403", "429")]
    # A 200 login page is a failure too.  Count login-gate responses on
    # non-auth business paths (e.g. /Rent/... returning 1168B "您还未登录").
    business = [r for r in rows if not _AUTH_PATH.search(str(r.get("url") or ""))]
    gates = [r for r in business
             if str(r.get("status") or "") == "200"
             and _LOGIN_GATE_TEXT.search(str(r.get("resp_body") or "")[:3000])]
    login_errors = [r for r in auth
                    if str(r.get("status") or "") == "200"
                    and _LOGIN_GATE_TEXT.search(str(r.get("resp_body") or "")[:3000])]
    creds = 0
    stale = 0
    with contextlib.suppress(Exception):
        grows = await store._fetchall(
            "SELECT id,username,cookie,token,meta FROM credentials WHERE task_id=?", (task_id,)) or []
        for r in grows:
            if not (str(r["cookie"] or "") or str(r["token"] or "")):
                continue
            try:
                meta = json.loads(r["meta"] or "{}")
            except Exception:
                meta = {}
            # Anonymous auto-captured PHPSESSID cookies (no username/token/role)
            # are not a usable identity; they previously made auth_gate think
            # a valid credential existed.
            if meta.get("session_status") in ("candidate", "expired", "stale"):
                stale += 1
            elif meta.get("session_status") == "verified":
                creds += 1
            elif meta.get("session_valid") is False or (
                    not str(r["username"] or "").strip()
                    and not str(r["token"] or "").strip()
                    and not str(meta.get("user_id") or "").strip()
                    and not str(meta.get("roles") or "").strip()):
                stale += 1
            else:
                creds += 1
        # Repeated login-gate responses prove the stored session is not usable
        # for business paths.  Mark credentials stale (persisted) so later
        # authz experiments do not keep presenting a dead cookie.
        # Do not write credentials while the caller holds the non-reentrant
        # write lock (blackboard.claim calls analyze() under that lock).
        if (len(gates) >= 3 and creds
                and not getattr(getattr(store, "_write_lock", None), "inside", False)):
            for r in grows:
                if not (str(r["cookie"] or "") or str(r["token"] or "")):
                    continue
                try:
                    meta = json.loads(r["meta"] or "{}")
                except Exception:
                    meta = {}
                if meta.get("session_valid") is False:
                    continue
                meta["session_valid"] = False
                meta["invalid_reason"] = "login_gate_on_business_path"
                meta["invalid_at"] = datetime.now(timezone.utc).isoformat()
                with contextlib.suppress(Exception):
                    await store._exec("UPDATE credentials SET meta=? WHERE id=?",
                                      (json.dumps(meta, ensure_ascii=False), int(r["id"])))
                creds -= 1
                stale += 1
    effective = False
    # Canonical world_state read: only a verified credential / established
    # session is an effective identity; untested candidates are not.
    with contextlib.suppress(Exception):
        from qsight.core import world_state_v2 as _ws2
        _hot = await _ws2.get_hot(store, task_id)
        _st = _hot.get("states") or []
        _verified = any(
            s.get("attribute") == "credential_state"
            and str((s.get("value") or {}).get("session_status") or "").lower() == "verified"
            for s in _st)
        _established = any(
            s.get("attribute") == "session_state"
            and any(k in str(s.get("value") or "").lower() for k in ("established", "valid", "authenticated"))
            and "unauthenticated" not in str(s.get("value") or "").lower()
            for s in _st)
        effective = bool(_verified or _established)
        creds = 1 if effective else 0
    blocked = bool((not effective) and (
        len(failed) >= 6 or len(gates) >= 3 or len(login_errors) >= 3))
    return {
        "blocked": blocked,
        "auth_attempts": len(auth),
        "auth_failures": len(failed),
        "has_credential": effective,
        "effective_credential": effective,
        "stale_credentials": stale,
        "login_gate_responses": len(gates),
        "login_error_responses": len(login_errors),
        "login_gate_last": (f"{gates[0].get('status')} {str(gates[0].get('path') or gates[0].get('url') or '')[:100]}"
                            if gates else ""),
        "last_failed": (f"{failed[0].get('status')} {str(failed[0].get('url') or '')[:120]}"
                        if failed else ""),
        "mode": "circuit_open" if blocked else "normal",
    }


def render_planner_block(state: dict[str, Any], max_chars: int = 500) -> str:
    if not state or not state.get("blocked"):
        return ""
    return (
        "## 认证前置熔断（必须换路）\n"
        f"- 已观测登录/注册/会话尝试 {state.get('auth_attempts', 0)} 次，"
        f"其中失败 {state.get('auth_failures', 0)} 次；没有有效会话凭据。\n"
        f"- 最近失败：{state.get('last_failed', '')}\n"
        "- 不要再派普通登录/注册/会话重试；优先寻找：邀请码/邀请链接、初始凭据、"
        "匿名入口、公开源码/配置、其他业务面，或换协议/端口。"
        f"（登录门禁响应 {state.get('login_gate_responses', 0)} 次；"
        f"已标记 stale credential {state.get('stale_credentials', 0)} 个）"
        "本轮把认证前置写成 blocked fact，转向可验证的新方向。"
    )[:max_chars]


async def prune_retries(store: Any, task_id: str) -> int:
    st = await analyze(store, task_id)
    if not st.get("blocked"):
        return 0
    rows = await store._fetchall(
        "SELECT id,state,summary,payload FROM exploration_nodes WHERE task_id=? "
        "AND kind='intent' AND state IN ('open','paused')", (task_id,)) or []
    n = 0
    for r in rows:
        if not is_auth_retry(str(r["summary"] or "")):
            continue
        with contextlib.suppress(Exception):
            p = json.loads(r["payload"] or "{}")
            p["expired_reason"] = "auth prerequisite circuit open"
            await store.update_node(int(r["id"]), state="expired", payload=p)
            n += 1
    if n:
        with contextlib.suppress(Exception):
            await store.add_activity(
                task_id, 0, 0, "system", "认证前置熔断",
                f"登录/注册/会话失败 {st.get('auth_failures')} 次且无会话；"
                f"过期 {n} 条重复认证重试意图，转向邀请/初始凭据/匿名/源码", kind="system")
    return n


__all__ = ["analyze", "render_planner_block", "prune_retries", "is_auth_retry"]
