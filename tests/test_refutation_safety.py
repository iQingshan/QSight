"""Regression tests for false refutation of verified findings.

Real task t_1a2d0c77ba7: verified SQLi/takeover findings were downgraded after
an unrelated CSRF finding inherited stale negative evidence through
auto-merge, had its ``updated_at`` refreshed by the merge, and then matched
loose endpoint/id scopes.
"""

from __future__ import annotations

import json

from qsight.core.contradiction import plan_contradictions

T0 = "2027-01-01T10:00:00+00:00"
T1 = "2027-01-01T11:00:00+00:00"
T2 = "2027-01-01T12:00:00+00:00"
T3 = "2027-01-01T13:00:00+00:00"
T4 = "2027-01-01T17:00:00+00:00"


def _row(fid: int, title: str, *, state: str = "verified", status: str = "open",
         updated_at: str = T1, **kw) -> dict:
    base = {
        "id": fid, "task_id": "t", "title": title, "status": status,
        "verify_state": state, "severity": "high",
        "impact_state": "impact-proven" if state == "verified" else "suspected",
        "proof_level": 3 if state == "verified" else 0,
        "proof_basis": "executed-live" if state == "verified" else "",
        "evidence": "", "evidence_quotes": "proof quote" if state == "verified" else "",
        "verify_note": "", "counterevidence": "", "endpoint": "", "root_cause": "",
        "vulnclass": "", "repro": "", "affected_endpoints": "[]", "origin": "explicit",
        "created_at": T0, "updated_at": updated_at,
    }
    base.update(kw)
    return base


def _plan(rows, events=None, **kw):
    return plan_contradictions(rows, events or {}, **kw)["plans"]


def test_inherited_negative_state_without_own_review_is_not_a_refuter():
    """#16 inherited #3's negative notes and never had its own review event."""
    target = _row(
        13,
        "未授权密码重置→登录→认证会话建立完整链：/password_reset 存明文密码，"
        "/login 直接比对明文，可接管任意用户并进入认证后台",
        endpoint="/login", vulnclass="broken_authentication",
        root_cause="密码重置后明文登录接管",
        evidence="POST /login -> 302 /dashboard；GET /dashboard 200 显示已登录",
        evidence_quotes="登录成功。", updated_at=T2)
    inherited = _row(
        16,
        "/password_reset 密码重置为 GET 提交且无 CSRF Token 校验（CSRF 可触发任意用户改密）",
        state="not_reproduced", endpoint="/password_reset", vulnclass="csrf",
        root_cause="密码重置 GET 无 CSRF Token",
        evidence="与 finding #13 同根因但独立成 CSRF 视角。/reset_password -> 404 Not Found；"
                 "/login 需 POST。",
        verify_note="[反证传播] 并入已否定 canonical #3（not_reproduced）；旧验证等级作废\n"
                    "负对照：变更 0 行；原结论已被否定",
        updated_at=T3)
    assert _plan([target, inherited], {13: ("verified", T2)}) == []


def test_negative_refuter_freshness_uses_own_review_not_merge_updated_at():
    target = _row(
        21, "未授权密码重置：/password_reset 可重置管理员密码",
        endpoint="/password_reset", vulnclass="broken_authentication",
        root_cause="无鉴权 匿名可直接 update users 重置密码",
        evidence="POST /password_reset -> 变更 1 行", updated_at=T2)
    refuter = _row(
        22, "密码重置验证：更新影响 0 行", state="not_reproduced",
        endpoint="/password_reset", vulnclass="broken_authentication",
        root_cause="无鉴权 匿名可直接 update users 重置密码",
        evidence="POST /password_reset -> 变更 0 行",
        verify_note="独立复核：变更 0 行，重置未生效", updated_at=T4)
    # Own negative review (T1) predates the target's verify (T2): ignored even
    # though a later merge bumped updated_at to T4.
    events = {21: ("verified", T2), 22: ("not_reproduced", T1)}
    assert _plan([target, refuter], events) == []
    # A *fresh* own negative review still refutes.
    events[22] = ("not_reproduced", T3)
    plans = _plan([target, refuter], events)
    assert [p["finding_id"] for p in plans] == [21]
    assert "reset_no_persistence" in plans[0]["kinds"]


def test_endpoint_404_requires_token_boundary_and_real_scope():
    """`/password_reset` must not match `/password_reset.php`; a mention of the
    target id alone no longer widens scope to an unrelated 404."""
    target = _row(
        5, "/password_reset username 参数存在 SQL 注入（MariaDB 报错回显）",
        endpoint="/password_reset", vulnclass="sql_injection",
        root_cause="username SQL 注入 extractvalue 报错",
        evidence="GET /password_reset?username=... extractvalue ...",
        evidence_quotes="XPATH syntax error: '~administrator~'", updated_at=T1)
    refuter = _row(
        3, "/password_reset 未授权任意账号密码重置（无认证/无旧密码校验）——可接管任意用户",
        state="not_reproduced", endpoint="/password_reset",
        vulnclass="broken_access_control", root_cause="密码重置未授权",
        # The target id is mentioned globally, but the 404 is far away and
        # refers to different routes: neither scope should bind.
        evidence="与 finding #5 同端点的负对照（此处只记录路由别名，不评价 SQL 注入）："
                 + "路由枚举结果见下。" * 20 +
                 " GET /password_reset.php -> 404 Not Found；"
                 "GET /reset_password -> 404 Not Found",
        updated_at=T3)
    events = {5: ("verified", T1), 3: ("not_reproduced", T2)}
    assert _plan([target, refuter], events) == []

    # A 404 on the actual primary endpoint (near the mention) still refutes.
    refuter["evidence"] = "finding #5：GET /password_reset -> 404 Not Found"
    refuter["verify_note"] = "端点 /password_reset 返回 404，不存在"
    plans = _plan([target, refuter], events)
    assert [p["finding_id"] for p in plans] == [5]
    assert "endpoint_missing" in plans[0]["kinds"]


def test_cross_family_negative_evidence_does_not_refute_other_class():
    """A CSRF finding's reset-not-persisted note must not refute SQLi."""
    target = _row(
        14, "/forgot GET 端点 username 参数存在 extractvalue 报错 SQL 注入，"
            "可提取 users 表任意字段（admin role=administrator）",
        endpoint="/forgot", vulnclass="sql_injection",
        root_cause="/forgot 密码重置接口 username 存在 extractvalue SQL 注入",
        evidence="GET /forgot?username=... extractvalue -> '~administrator~'",
        evidence_quotes="XPATH syntax error: '~administrator~'", updated_at=T1)
    csrf = _row(
        16, "/forgot 密码重置为 GET 提交且无 CSRF Token 校验（CSRF 可触发任意用户改密）",
        state="not_reproduced", endpoint="/forgot", vulnclass="csrf",
        root_cause="密码重置 GET 无 CSRF Token",
        evidence="GET /forgot 无 CSRF Token",
        verify_note="独立复核：变更 0 行，重置未生效", updated_at=T3)
    events = {14: ("verified", T1), 16: ("not_reproduced", T2)}
    assert _plan([target, csrf], events) == []


def test_merged_child_404_is_scoped_to_target_primary_endpoint():
    target = _row(
        13, "未授权密码重置→登录→认证会话建立完整链：可接管任意用户",
        endpoint="/login", vulnclass="broken_authentication",
        root_cause="密码重置后明文登录接管",
        evidence="POST /login -> 302 /dashboard；GET /dashboard 200",
        evidence_quotes="登录成功。", updated_at=T2)
    child = _row(
        19, "CSRF 密码重置 + 明文存储 → 任意用户账号接管",
        state="candidate", status="merged", endpoint="/password_reset",
        vulnclass="csrf", root_cause="GET 改密无 CSRF Token + 明文存储",
        evidence="GET /reset_password -> 404 Not Found；旧 CSRF 负证据",
        verify_note="[已并入 #13]", updated_at=T3)
    assert _plan([target, child], {13: ("verified", T2)}) == []

    # A merged child that does report a 404 on the target's own endpoint is
    # still a valid refuter.
    target2 = _row(
        31, "SQL注入：/api/old 布尔盲注可回显", endpoint="/api/old",
        vulnclass="sql_injection", root_cause="sql 注入 布尔盲注",
        evidence="GET /api/old?id=1' AND 1=1-- -", updated_at=T1)
    child2 = _row(
        32, "端点不存在：/api/old 返回 404 Not Found", state="candidate",
        status="merged", endpoint="/api/old", evidence="GET /api/old -> 404 Not Found",
        verify_note="[已并入 #31]", updated_at=T2)
    plans = _plan([target2, child2], {31: ("verified", T1)})
    assert [p["finding_id"] for p in plans] == [31]
    assert plans[0]["kind"] == "endpoint_missing"
    assert plans[0]["refuter_ids"] == [32]


def test_404_scope_uses_nearest_path_not_any_target_in_window():
    """#19's evidence has `/reset_password -> 404` and later mentions `/forgot`
    only as a positive comparison.  It must not refute a `/forgot` finding."""
    target = _row(
        9, "/forgot GET 端点 username 参数直接执行密码重置 UPDATE 并回显 SQL 语句",
        endpoint="/forgot", vulnclass="unauthorized_password_reset",
        root_cause="找回密码端点未授权执行密码重置 UPDATE 并回显 SQL",
        evidence="GET /forgot?username=admin -> 200，回显 UPDATE users SET password=...",
        evidence_quotes="UPDATE users SET password='Tide@2026'", updated_at=T1)
    refuter = _row(
        19, "CSRF 密码重置：GET 改密无 CSRF Token 校验（明文存储）",
        endpoint="/password_reset", vulnclass="csrf",
        root_cause="GET 改密无 CSRF Token + 明文存储",
        evidence="neg: GET /reset_password?username=admin -> 404 Not Found（无重置动作）；"
                 "GET /reset?username=admin -> 仅登录页；"
                 "oracle：/password_reset.php 与 /forgot 同 handler（同 3436B 页面）",
        updated_at=T2)
    assert _plan([target, refuter], {9: ("verified", T1)}) == []

    # A real 404 on the target's own endpoint still refutes.
    refuter["evidence"] = "GET /forgot?username=admin -> 404 Not Found"
    plans = _plan([target, refuter], {9: ("verified", T1)})
    assert [p["finding_id"] for p in plans] == [9]
    assert plans[0]["kind"] == "endpoint_missing"


def test_repro_new_password_does_not_make_sqli_eligible_for_reset_refutation():
    """SQLi repro samples commonly include `new_password=`; that does not make
    the SQLi claim a reset-persistence claim."""
    target = _row(
        14, "/forgot GET 端点 username 参数存在 extractvalue 报错 SQL 注入",
        endpoint="/forgot", vulnclass="sql_injection",
        root_cause="username 未过滤直接拼入 sql extractvalue 报错注入",
        evidence="GET /forgot?username=... extractvalue -> XPATH syntax error '~administrator~'",
        evidence_quotes="XPATH syntax error: '~administrator~'",
        repro="curl -s -i -X GET 'http://example.test/forgot?username=canary&new_password=Canary@2026'",
        updated_at=T1)
    reset_positive = _row(
        9, "/forgot GET 端点 username 参数直接执行密码重置 UPDATE 并回显 SQL 语句",
        endpoint="/forgot", vulnclass="unauthorized_password_reset",
        root_cause="找回密码端点未授权执行密码重置 UPDATE 并回显 SQL",
        evidence="GET /forgot?username=1 -> 响应：未命中账号，变更 0 行",
        verify_note="正对照：响应含 '未命中账号，变更 0 行' (no account matched, 0 rows changed)",
        updated_at=T2)
    plans = _plan([target, reset_positive], {14: ("verified", T1), 9: ("verified", T2)})
    assert plans == []


def test_repair_and_parent_markers_do_not_refute_canonical():
    """A verified merged child carrying the repair trail is not refutation."""
    target = _row(
        5, "/password_reset username 参数存在 SQL 注入（MariaDB 报错回显）",
        endpoint="/password_reset", vulnclass="sql_injection",
        root_cause="username SQL 注入 extractvalue 报错",
        evidence="GET /password_reset?username=... extractvalue ...",
        evidence_quotes="XPATH syntax error: '~administrator~'", updated_at=T1)
    child = _row(
        4, "POST /password_reset 响应明文回显 new_password 与完整 SQL 语句",
        status="merged", endpoint="/password_reset", vulnclass="sql_injection",
        root_cause="username SQL 注入 泄露 SQL 与字段",
        evidence="只读 extractvalue 佐证同一根因",
        verify_note=("独立复核：只读 GET extractvalue 确认 SQL 注入根因成立。\n"
                     "proof_id=po_child proof_digest=abc\n"
                     "[已并入 #5]\n"
                     "[修复] 2027-01-01T12:00:00+00:00 误伤恢复：因合并/反证误传播"
                     "恢复为 verified；旧结论曾被误报，不成立。"),
        updated_at=T2)
    assert _plan([target, child], {5: ("verified", T1)}) == []


def _cred(cid: int, username: str, password: str, *, updated_at: str,
          valid: bool = False) -> dict:
    meta = {"username": username, "session_valid": valid,
            "session_status": "verified" if valid else "candidate",
            "last_login_status": 302 if valid else 200,
            "status_reason": "verify_takeover: login + protected" if valid
                             else "login outcome: failed",
            "status_at": updated_at}
    return {"id": cid, "username": username, "password": password,
            "endpoint": "http://example.test/login", "meta": json.dumps(meta),
            "updated_at": updated_at, "created_at": T0}


def _login_fail(ex_id: int, username: str, password: str, ts: str) -> dict:
    return {"id": ex_id, "ts": ts, "method": "POST",
            "url": "http://example.test/login",
            "req_body": f"username={username}&password={password}",
            "resp_body": "<title>TideSec - 登录</title><div>用户名或密码错误</div>"}


def test_verified_takeover_with_auth_page_in_verifier_summary_is_not_refuted_by_old_password_creds():
    """#19: proof quotes captured only the reset page, but the independent
    verifier's summary and exchange show the authenticated /dashboard.  Failed
    logins with old passwords (and stale rows) must not negate that."""
    target = _row(
        19, "CSRF 密码重置 + 明文存储 → 任意用户账号接管：GET /password_reset 无 Token 改密，"
            "users 表存明文密码",
        endpoint="/password_reset", vulnclass="csrf",
        root_cause="GET 改密无 CSRF Token + 明文存储",
        evidence="GET /password_reset?username=zhangwei&new_password=Test88888 -> 200；"
                 "POST /login (zhangwei/Test88888) -> 302；GET /dashboard 200 显示已登录",
        evidence_quotes="<!DOCTYPE html>\n<form method=\"POST\" action=\"/password_reset\">",
        verify_note="LLM 独立复测仍可复现：The /dashboard page shows \"登录成功\" and "
                    "displays \"zhangwei\" as a logged-in 普通用户 (normal user). "
                    "The full chain is confirmed: GET ... new_password=Test88888 -> "
                    "Login with zhangwei/Test88888 -> /dashboard.",
        updated_at=T2)
    creds = [
        _cred(42, "zhangwei", "Test88888", updated_at=T1),   # correct reset pw, stale
        _cred(37, "zhangwei", "Canary@2026", updated_at=T3),  # old password
        _cred(43, "zhangwei", "Tide@2026", updated_at=T4),    # old password
    ]
    exchanges = [
        _login_fail(1, "zhangwei", "Canary@2026", T3),
        _login_fail(2, "zhangwei", "Tide@2026", T4),
    ]
    plans = _plan([target], {19: ("verified", T2)}, credentials=creds,
                  exchanges=exchanges)
    assert plans == []

    # Positive control: the credential for the claimed new password becomes
    # invalid *after* verification, with no authenticated-page summary -> refute.
    target["verify_note"] = "LLM 独立复测仍可复现：已复现。"
    creds[0] = _cred(42, "zhangwei", "Test88888", updated_at=T4)
    plans = _plan([target], {19: ("verified", T2)}, credentials=creds[:1],
                  exchanges=exchanges)
    assert [p["finding_id"] for p in plans] == [19]
    assert plans[0]["kind"] == "takeover_unproven"
    assert plans[0]["credential_ids"] == [42]
