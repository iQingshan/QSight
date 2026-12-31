"""Credential hygiene: anonymous PHPSESSID captures must not pose as identities.

Regression (real task ``t_1a2cadd17c7``): 20 credentials, 19 of them were
anonymous ``PHPSESSID`` auto-captures with no username, no token and
``session_status=None``; the single named ``admin`` credential was drowned in
that noise.  Anonymous sessions must still be registered (the cookie jar is
needed across intents) but marked ``anonymous_session=true`` /
``session_status=anonymous`` and never labelled as an identity capture.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from qsight.core import sessions
from qsight.db.store import Store

HOST = "target.test:8080"

LOGIN_PAGE = (
    "<!DOCTYPE html><html><head><title>TideSec - 登录</title></head><body>"
    "<form method='POST' action='/login'><input name='username'>"
    "<input type='password' name='password'><button>登 录</button></form>"
    "</body></html>"
)
# Real password_reset success page: it mentions “管理员后台「操作日志」” in a
# notice sentence, which must NOT be mistaken for an authenticated session.
RESET_PAGE = (
    "<!DOCTYPE html><html><head><title>TideSec - 找回密码</title></head><body>"
    "<p>密码重置成功，命中 1 个账号，变更 1 行</p>"
    "<p>本次请求已写入审计日志，可在管理员后台「操作日志」中查看。</p>"
    "</body></html>"
)
AUTH_PAGE = (
    "<!DOCTYPE html><html><head><title>操作日志</title></head><body>"
    "<nav><a href='/logout'>退出登录</a></nav>"
    "<p>工作台 · 当前用户：管理员</p>"
    "</body></html>"
)
# Real authenticated phpMyAdmin page (fetched at /phpmyadmin/login.php).
ADMIN_PAGE = (
    "<div class='top'>phpMyAdmin 4.8.1 · 服务器 127.0.0.1:3306 · svc_backup</div>"
    "<div class='bar'>数据库：tidesec | 表：users, assets</div>"
    "<h2>浏览表 users</h2><table><tr><td>admin</td><td>administrator</td></tr></table>"
)


def _meta(row) -> dict:
    raw = row.get("meta")
    if isinstance(raw, str):
        return json.loads(raw or "{}") or {}
    return raw or {}


@pytest.fixture
async def store(tmp_path):
    st = Store(tmp_path / "credential_hygiene.db")
    await st.init()
    try:
        yield st
    finally:
        await st.close()


async def _task(store) -> str:
    t = await store.create_task(title="credential hygiene", goal="verify anonymous capture",
                                scope=[f"http://{HOST}"])
    return t["id"]


def _ctx(task_id: str, store) -> SimpleNamespace:
    return SimpleNamespace(task_id=task_id, extra={}, store=store)


# --------------------------------------------------------------------------- #
# Pure helpers
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("text, token, meta", [
    (AUTH_PAGE, "", {}),
    ("<h1>操作日志</h1>", "", {}),
    ("当前用户：管理员", "", {}),
    ("<div>管理后台</div>", "", {}),
    ("<div>dashboard</div>", "", {}),
    ("<a href='/logout'>退出登录</a>", "", {}),
    ("<a>工作台</a>", "", {}),
    (ADMIN_PAGE, "", {}),
    ("用户名：admin", "", {}),
    ("user=admin", "", {}),
    ("role=admin", "", {}),
    ("{}", "tok_1234567890", {}),
    ("{}", "", {"username": "admin"}),
    ("{}", "", {"roles": ["admin"]}),
    ('{"user": {"id": 1, "name": "admin"}}', "", {}),
    ('{"roles": ["admin"]}', "", {}),
])
def test_auth_semantics_helper_recognizes_authenticated_responses(text, token, meta):
    assert sessions._looks_authenticated_session(
        text, token, f"http://{HOST}/", meta) is True


@pytest.mark.parametrize("text", [
    LOGIN_PAGE,
    RESET_PAGE,
    "<title>phpMyAdmin 4.8.1</title><div>数据库管理</div>",
    "Not Found",
    "APP_ENV=production\nDB_USERNAME=tidesec_bak\nASSET_ID=AST-ENV-7F3C21",
    "",
])
def test_public_and_data_pages_have_no_auth_semantics(text):
    assert sessions._looks_authenticated_session(
        text, "", f"http://{HOST}/password_reset", {}) is False


def test_reset_page_notice_with_admin_words_is_not_authenticated():
    # The exact noisy sentence from the real regression: contains 管理员 and
    # 操作日志 but is only a public notice, not an authenticated UI.
    assert "管理员" in RESET_PAGE and "操作日志" in RESET_PAGE
    assert sessions._looks_authenticated_session(RESET_PAGE) is False
    assert sessions._looks_authenticated_session(AUTH_PAGE) is True


def test_anonymous_json_placeholders_are_not_authenticated():
    for body in ('{"user": "guest", "roles": "[]"}',
                 '{"username": "", "roles": []}',
                 '{"user": null, "roles": null}'):
        assert sessions._looks_authenticated_session(body) is False, body


def test_anonymous_cookie_detection_requires_only_phpsessid():
    assert sessions._anonymous_session_cookie("PHPSESSID=abc") is True
    assert sessions._anonymous_session_cookie("phpsessid=abc; path=/") is True
    assert sessions._anonymous_session_cookie("PHPSESSID=abc; theme=dark") is False
    assert sessions._anonymous_session_cookie("JSESSIONID=abc") is False
    assert sessions._anonymous_session_cookie("") is False


def test_anonymous_decision_requires_cookie_and_no_auth_semantics():
    cookie = "PHPSESSID=abc"
    assert sessions._looks_anonymous_session(cookie, LOGIN_PAGE) is True
    assert sessions._looks_anonymous_session(cookie, RESET_PAGE) is True
    assert sessions._looks_anonymous_session(cookie, AUTH_PAGE) is False
    assert sessions._looks_anonymous_session(cookie, "", token="tok_1234567890") is False
    assert sessions._looks_anonymous_session("JSESSIONID=abc", LOGIN_PAGE) is False


# --------------------------------------------------------------------------- #
# capture() against a real throw-away store
# --------------------------------------------------------------------------- #
async def test_anonymous_phpsessid_capture_is_registered_but_marked_anonymous(store):
    tid = await _task(store)
    ctx = _ctx(tid, store)
    out = await sessions.capture(
        ctx, f"http://{HOST}/password_reset", RESET_PAGE,
        headers={"set-cookie": "PHPSESSID=anon1; path=/; HttpOnly"})

    rows = await store.list_credentials(tid)
    assert len(rows) == 1
    row = rows[0]
    meta = _meta(row)
    assert row["label"] == f"匿名会话：{HOST}"
    assert row["username"] == "" and row["token"] == ""
    assert row["cookie"] == "PHPSESSID=anon1"
    assert meta["anonymous_session"] is True
    assert meta["session_status"] == "anonymous"
    assert meta["session_status"] not in ("candidate", "verified")
    assert f"credential_id={row['id']}" in out
    assert "匿名" in out
    # Anonymous sessions are still reusable via the jar, not dropped.
    assert sessions.jar_for(ctx, f"http://{HOST}/anything") == {"PHPSESSID": "anon1"}


async def test_authenticated_cookie_capture_keeps_original_label(store):
    tid = await _task(store)
    ctx = _ctx(tid, store)
    out = await sessions.capture(
        ctx, f"http://{HOST}/ops/logs", AUTH_PAGE,
        headers={"set-cookie": "PHPSESSID=auth1; path=/"})

    rows = await store.list_credentials(tid)
    assert len(rows) == 1
    row = rows[0]
    meta = _meta(row)
    assert row["label"] == f"自动捕获：{HOST}"
    assert "anonymous_session" not in meta
    assert meta.get("session_status") != "anonymous"
    assert "[身份已捕获]" in out


async def test_token_capture_with_identity_is_not_marked_anonymous(store):
    tid = await _task(store)
    ctx = _ctx(tid, store)
    body = ('{"token": "tok_abcdefgh12345678", '
            '"user": {"username": "admin", "roles": ["admin"]}}')
    out = await sessions.capture(
        ctx, f"http://{HOST}/api/login", body,
        headers={"set-cookie": "PHPSESSID=tok1; path=/"})

    rows = await store.list_credentials(tid)
    assert len(rows) == 1
    row = rows[0]
    meta = _meta(row)
    assert row["token"] == "tok_abcdefgh12345678"
    assert row["label"] == f"自动捕获：{HOST}"
    assert "anonymous_session" not in meta
    assert meta.get("session_status") != "anonymous"
    assert meta.get("roles") == ["admin"]
    assert "[身份已捕获]" in out


async def test_named_admin_credential_is_not_relabelled_by_anonymous_capture(store):
    tid = await _task(store)
    endpoint = f"http://{HOST}/login"
    cid = await store.add_credential(
        tid, label="admin 后台管理（登录验证）", username="admin", password="Tide@2026",
        cookie="PHPSESSID=adminsess", endpoint=endpoint,
        source=f"login {endpoint} admin Tide@2026 PHPSESSID=adminsess")
    ctx = _ctx(tid, store)
    await sessions.capture(
        ctx, endpoint, LOGIN_PAGE,
        headers={"set-cookie": "PHPSESSID=anon2; path=/"})

    rows = await store.list_credentials(tid)
    assert len(rows) == 2
    named = next(r for r in rows if r["id"] == cid)
    assert named["label"] == "admin 后台管理（登录验证）"
    assert named["username"] == "admin"
    assert "anonymous_session" not in _meta(named)
    anon = next(r for r in rows if r["id"] != cid)
    assert anon["label"] == f"匿名会话：{HOST}"


async def test_repeated_anonymous_capture_is_deduped(store):
    tid = await _task(store)
    ctx = _ctx(tid, store)
    headers = {"set-cookie": "PHPSESSID=dup1; path=/"}
    await sessions.capture(ctx, f"http://{HOST}/login", LOGIN_PAGE, headers=headers)
    second = await sessions.capture(ctx, f"http://{HOST}/login", LOGIN_PAGE, headers=headers)

    rows = await store.list_credentials(tid)
    assert len(rows) == 1, "existing dedup must stay intact"
    assert "已登记过" in second
    assert f"credential_id={rows[0]['id']}" in second
    assert _meta(rows[0])["anonymous_session"] is True


async def test_anonymous_then_authenticated_same_cookie_upgrades_marker(store):
    """Login often keeps the same PHPSESSID; the row must stop being anonymous."""
    tid = await _task(store)
    ctx = _ctx(tid, store)
    headers = {"set-cookie": "PHPSESSID=upgrade1; path=/"}
    await sessions.capture(ctx, f"http://{HOST}/login", LOGIN_PAGE, headers=headers)
    await sessions.capture(ctx, f"http://{HOST}/ops/logs", AUTH_PAGE, headers=headers)

    rows = await store.list_credentials(tid)
    assert len(rows) == 1
    row = rows[0]
    meta = _meta(row)
    assert row["label"] == f"自动捕获：{HOST}"
    assert "anonymous_session" not in meta
    assert meta.get("session_status") != "anonymous"
