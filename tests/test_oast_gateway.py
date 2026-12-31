"""Tests for the standalone QSight OAST gateway (task-11).

The gateway is a separate public service (FastAPI + SQLite).  These tests use
temporary SQLite files and an injected fake clock; no real network or sleeping
is involved.  Run with::

    python -m pytest tests/test_oast_gateway.py -q
"""

from __future__ import annotations

import concurrent.futures
import json
import os
import re
import sqlite3
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

import pytest
from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from services.oast_gateway import PREFLIGHT_MARK, TOKEN_PREFIX, create_app  # noqa: E402
from services.oast_gateway.__main__ import main as gateway_main  # noqa: E402
from services.oast_gateway.store import OASTStore, TokenLimitReached, iso_utc  # noqa: E402

API_KEY = "test-oast-key-0123456789abcdef"
PUBLIC_BASE = "https://oast.example.test"
AUTH = {"Authorization": f"Bearer {API_KEY}"}
TOKEN_SHAPE = re.compile(r"^rl_[A-Za-z0-9_-]{16,64}$")
EVENT_KEYS = {"id", "ts", "method", "path", "ua", "body", "task_id", "intent_id", "label"}
START = 1_800_000_000.0  # fixed epoch: 2027-01-15T08:00:00Z


class FakeClock:
    """Deterministic clock; sums of integer seconds stay exact as floats."""

    def __init__(self, start: float = START) -> None:
        self.current = float(start)

    def __call__(self) -> float:
        return self.current

    def advance(self, seconds: float) -> float:
        self.current += float(seconds)
        return self.current


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def db_path(tmp_path: Path) -> str:
    return str(tmp_path / "oast.sqlite3")


@pytest.fixture
def app(db_path: str, clock: FakeClock):
    return create_app(
        api_key=API_KEY,
        public_base_url=PUBLIC_BASE,
        db_path=db_path,
        clock=clock,
    )


@pytest.fixture
def client(app):
    # No context manager on purpose: normal tests do not need the lifespan and
    # the unconfigured-key test relies on requests reaching the app (503).
    return TestClient(app)


# --------------------------------------------------------------------------- helpers
def make_token(client: TestClient, headers: dict[str, str] = AUTH, **body):
    resp = client.post("/api/v1/tokens", json=body, headers=headers)
    assert resp.status_code == 200, f"token creation failed: {resp.status_code} {resp.text[:300]}"
    return resp.json()


def events_of(client: TestClient, token: str, **params):
    return client.get(f"/api/v1/tokens/{token}/events", params=params, headers=AUTH)


def all_events(client: TestClient, **params):
    return client.get("/api/v1/events", params=params, headers=AUTH)


def db_scalar(db_path: str, sql: str):
    con = sqlite3.connect(db_path)
    try:
        return con.execute(sql).fetchone()[0]
    finally:
        con.close()


def db_rows(db_path: str, sql: str):
    con = sqlite3.connect(db_path)
    try:
        return con.execute(sql).fetchall()
    finally:
        con.close()


# --------------------------------------------------------------------------- public endpoints
def test_healthz_and_preflight_are_public(client: TestClient):
    r = client.get("/healthz")
    assert r.status_code == 200
    assert r.json() == {"ok": True}

    r = client.get("/oast/preflight", headers={"Origin": "https://evil.example"})
    assert r.status_code == 200
    data = r.json()
    assert data["ok"] is True
    assert data["mark"] == PREFLIGHT_MARK == "qsight-oast"
    assert data["base"] == PUBLIC_BASE
    assert data["configured"] is True
    assert r.headers["content-type"].startswith("application/json")
    # no CORS headers even when an Origin is sent
    assert "access-control-allow-origin" not in r.headers
    # neither endpoint needed (or recorded) any API key


def test_preflight_is_not_captured_as_token(client: TestClient, db_path: str, clock: FakeClock):
    # Force a DB row literally named "preflight" (the API cannot create one).
    # GET /oast/preflight must still hit the preflight route rather than being
    # treated as /oast/{token} and recorded.
    con = sqlite3.connect(db_path)
    try:
        con.execute(
            "INSERT INTO tokens (token, task_id, intent_id, label, created_at, expires_at) "
            "VALUES ('preflight', NULL, NULL, '', ?, ?)",
            (clock.current, clock.current + 600),
        )
        con.commit()
    finally:
        con.close()

    for _ in range(3):
        r = client.get("/oast/preflight")
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("application/json")
        assert r.json()["mark"] == PREFLIGHT_MARK

    assert all_events(client).json()["hits"] == []
    assert db_scalar(db_path, "SELECT COUNT(*) FROM events") == 0

    # POST /oast/preflight is not the preflight route; "preflight" is not a
    # valid token shape, so it falls through to the callback route and 404s
    # without recording anything.
    r = client.post("/oast/preflight", content=b"x")
    assert r.status_code == 404
    assert db_scalar(db_path, "SELECT COUNT(*) FROM events") == 0


# --------------------------------------------------------------------------- auth
BAD_AUTH_HEADERS = [
    None,
    {"Authorization": "Bearer wrong-key"},
    {"Authorization": "Bearer "},
    {"Authorization": "Bearer"},
    {"Authorization": "Basic " + API_KEY},
    {"Authorization": "Token " + API_KEY},
    {"X-API-Key": "wrong-key"},
    {"X-API-Key": ""},
    {"X-API-Key": API_KEY + "x"},
    {"Authorization": "Bearer wrong", "X-API-Key": "also-wrong"},
]


@pytest.mark.parametrize("headers", BAD_AUTH_HEADERS, ids=lambda h: "no-headers" if h is None else "|".join(sorted(h)))
def test_auth_failures_are_401(client: TestClient, db_path: str, headers):
    existing = make_token(client, label="protected")["token"]

    calls = [
        ("GET", "/api/v1/me", {}),
        ("POST", "/api/v1/tokens", {"json": {}}),
        ("GET", "/api/v1/events", {}),
        ("GET", f"/api/v1/tokens/{existing}/events", {}),
        ("DELETE", f"/api/v1/tokens/{existing}", {}),
    ]
    for method, url, kwargs in calls:
        r = client.request(method, url, headers=headers or {}, **kwargs)
        assert r.status_code == 401, f"{method} {url} with {headers!r} -> {r.status_code}: {r.text[:200]}"
        assert r.json()["detail"] == "unauthorized"
        assert r.headers.get("www-authenticate") == "Bearer"
        assert API_KEY not in r.text

    # Failed auth must not create tokens or delete the existing one.
    assert db_scalar(db_path, "SELECT COUNT(*) FROM tokens") == 1
    assert events_of(client, existing).status_code == 200


def test_auth_accepts_bearer_and_x_api_key(client: TestClient):
    variants = [
        {"Authorization": f"Bearer {API_KEY}"},
        {"Authorization": f"bearer {API_KEY}"},  # scheme is case-insensitive
        {"X-API-Key": API_KEY},
        {"Authorization": f"Bearer {API_KEY}", "X-API-Key": "ignored-but-present"},
        {"Authorization": "Bearer wrong", "X-API-Key": API_KEY},
    ]
    for headers in variants:
        r = client.get("/api/v1/me", headers=headers)
        assert r.status_code == 200, f"{headers!r} -> {r.status_code}: {r.text[:200]}"
        data = r.json()
        assert data["ok"] is True
        assert data["mark"] == "qsight-oast"
        assert data["public_base"] == PUBLIC_BASE
        assert data["configured"] is True
        assert data["time"].endswith("Z")
        assert API_KEY not in r.text
        assert r.headers.get("cache-control") == "no-store"

    r = client.post("/api/v1/tokens", json={"label": "via-x-api-key"}, headers={"X-API-Key": API_KEY})
    assert r.status_code == 200
    assert r.json()["token"].startswith("rl_")


def test_auth_gate_runs_before_body_parsing_and_routing(client: TestClient):
    # The auth gate wraps the whole app, so unauthenticated requests are 401
    # even when the JSON body is malformed (not 422) ...
    for headers in ({}, {"Authorization": "Bearer wrong-key"}, {"X-API-Key": "wrong-key"}):
        r = client.post(
            "/api/v1/tokens",
            content=b"{not json",
            headers={**headers, "Content-Type": "application/json"},
        )
        assert r.status_code == 401, f"{headers!r} -> {r.status_code}: {r.text[:200]}"
        assert r.json()["detail"] == "unauthorized"

    # ... and unknown /api/* paths are 401 without a key (no endpoint probing).
    r = client.get("/api/v1/does-not-exist")
    assert r.status_code == 401
    assert "not found" not in r.text.lower()

    # With a valid key those same requests reach routing / body validation.
    r = client.post(
        "/api/v1/tokens", content=b"{not json", headers={**AUTH, "Content-Type": "application/json"}
    )
    assert r.status_code == 422
    r = client.get("/api/v1/does-not-exist", headers=AUTH)
    assert r.status_code == 404
    # Unknown non-API paths stay plain 404s and never require a key.
    assert client.get("/does-not-exist").status_code == 404
    assert client.get("/api").status_code == 404


def test_unconfigured_key_fails_closed(monkeypatch, tmp_path: Path, db_path: str, clock: FakeClock):
    monkeypatch.delenv("OAST_GATEWAY_API_KEY", raising=False)
    app = create_app(api_key=None, public_base_url=PUBLIC_BASE, db_path=db_path, clock=clock)
    client = TestClient(app)

    # Public endpoints stay up, management API is explicitly unavailable (503).
    assert client.get("/healthz").status_code == 200
    assert client.get("/oast/preflight").status_code == 200
    for method, url, kwargs in [
        ("GET", "/api/v1/me", {}),
        ("POST", "/api/v1/tokens", {"json": {}}),
        ("GET", "/api/v1/events", {}),
        ("GET", "/api/v1/tokens/rl_" + "a" * 32 + "/events", {}),
        ("DELETE", "/api/v1/tokens/rl_" + "a" * 32, {}),
    ]:
        for headers in ({}, {"Authorization": "Bearer "}, {"Authorization": "Bearer anything"}, {"X-API-Key": ""}):
            r = client.request(method, url, headers=headers, **kwargs)
            assert r.status_code == 503, f"{method} {url} {headers!r} -> {r.status_code}"
            assert "not configured" in r.json()["detail"]

    # Fail-closed means nothing gets created or recorded without a key.
    assert db_scalar(db_path, "SELECT COUNT(*) FROM tokens") == 0
    assert db_scalar(db_path, "SELECT COUNT(*) FROM events") == 0

    # The ASGI lifespan refuses to start the server at all without a key.
    with pytest.raises(RuntimeError, match="OAST_GATEWAY_API_KEY"):
        with TestClient(app):
            pass

    # An explicit empty api_key overrides a configured env key (no fallback).
    monkeypatch.setenv("OAST_GATEWAY_API_KEY", API_KEY)
    app_empty = create_app(api_key="", public_base_url=PUBLIC_BASE, db_path=str(tmp_path / "u2.sqlite3"), clock=clock)
    assert TestClient(app_empty).get("/api/v1/me").status_code == 503

    # api_key=None reads the env; the env key works and is never echoed.
    app_env = create_app(api_key=None, public_base_url=PUBLIC_BASE, db_path=str(tmp_path / "u3.sqlite3"), clock=clock)
    c_env = TestClient(app_env)
    assert c_env.get("/api/v1/me").status_code == 401
    r = c_env.get("/api/v1/me", headers=AUTH)
    assert r.status_code == 200
    assert API_KEY not in r.text


def test_cli_refuses_to_start_without_key_or_bad_port(tmp_path: Path, monkeypatch):
    # In-process: missing key and invalid port both exit 2 before serving.
    monkeypatch.delenv("OAST_GATEWAY_API_KEY", raising=False)
    assert gateway_main([]) == 2
    monkeypatch.setenv("OAST_GATEWAY_API_KEY", "cli-test-key-0123456789abcdef")
    monkeypatch.setenv("OAST_GATEWAY_PORT", "not-a-port")
    assert gateway_main([]) == 2
    monkeypatch.setenv("OAST_GATEWAY_PORT", "70000")
    assert gateway_main([]) == 2

    # Actual `python -m services.oast_gateway` subprocess with no key.
    env = {k: v for k, v in os.environ.items() if k != "OAST_GATEWAY_API_KEY"}
    env["OAST_GATEWAY_DB_PATH"] = str(tmp_path / "cli.sqlite3")
    env["OAST_GATEWAY_PORT"] = "18080"
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = str(REPO_ROOT) + (os.pathsep + existing_pp if existing_pp else "")
    proc = subprocess.run(
        [sys.executable, "-m", "services.oast_gateway"],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=90,
    )
    assert proc.returncode == 2, f"stdout={proc.stdout!r} stderr={proc.stderr!r}"
    assert "OAST_GATEWAY_API_KEY" in proc.stderr
    assert "refusing to start" in proc.stderr
    assert not (tmp_path / "cli.sqlite3").exists()  # failed before touching storage


# --------------------------------------------------------------------------- create -> callback -> events
def test_register_callback_and_fetch_events(client: TestClient, db_path: str, clock: FakeClock):
    created = make_token(client, task_id=7, intent_id="intent-abc", label="xss-probe", ttl_s=120)
    token = created["token"]
    assert created["ok"] is True
    assert TOKEN_SHAPE.match(token) and token.startswith(TOKEN_PREFIX)
    assert created["url"] == f"{PUBLIC_BASE}/oast/{token}"
    assert created["expires_at"] == iso_utc(clock.current + 120)
    assert created["created_at"] == iso_utc(clock.current)
    assert created["ttl_s"] == 120
    assert created["task_id"] == 7 and isinstance(created["task_id"], int)  # type preserved
    assert created["intent_id"] == "intent-abc"
    assert created["label"] == "xss-probe"

    # GET callback on /o/ with query, UA, and auth headers that must NOT be stored.
    r = client.get(
        f"/o/{token}?probe=1&x=%E4%B8%AD",
        headers={"User-Agent": "ua-get/1.0", "Authorization": f"Bearer {API_KEY}", "X-API-Key": API_KEY, "Cookie": "sid=secret"},
    )
    assert r.status_code == 200
    assert r.headers["content-type"] == "image/gif"
    assert r.content[:6] == b"GIF89a" and len(r.content) == 42
    assert r.headers["cache-control"].startswith("no-store")
    assert "access-control-allow-origin" not in r.headers

    # POST callback on /oast/.
    r = client.post(f"/oast/{token}", content=b"hello=world", headers={"User-Agent": "ua-post/2.0", "Content-Type": "text/plain"})
    assert r.status_code == 200 and r.content[:6] == b"GIF89a"

    # Every other allowed method works on both paths; HEAD carries no body.
    extra_calls = [
        ("PUT", "/o", b"put-body"),
        ("PATCH", "/oast", b"patch-body"),
        ("DELETE", "/o", None),
        ("HEAD", "/oast", None),
        ("OPTIONS", "/o", None),
    ]
    for method, prefix, body in extra_calls:
        r = client.request(method, f"{prefix}/{token}", content=body, headers={"User-Agent": f"ua-{method.lower()}"})
        assert r.status_code == 200, f"{method} {prefix} -> {r.status_code} {r.text[:200]}"
        assert r.headers["content-type"] == "image/gif"
        if method == "HEAD":
            assert r.content == b""
            assert r.headers.get("content-length") == "42"
        else:
            assert r.content[:6] == b"GIF89a"

    resp = events_of(client, token)
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is True and data["token"] == token
    assert data["expired"] is False and data["has_more"] is False
    hits = data["hits"]
    assert [h["method"] for h in hits] == ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
    ids = [h["id"] for h in hits]
    assert ids == sorted(ids) and len(set(ids)) == 7
    assert data["next_after_id"] == ids[-1]

    for hit in hits:
        assert set(hit.keys()) == EVENT_KEYS
        assert hit["ts"] == iso_utc(clock.current)
        ts_parsed = datetime.fromisoformat(hit["ts"].replace("Z", "+00:00"))
        assert ts_parsed.tzinfo == timezone.utc
        assert hit["task_id"] == 7
        assert hit["intent_id"] == "intent-abc"
        assert hit["label"] == "xss-probe"

    first, second = hits[0], hits[1]
    assert first["method"] == "GET"
    assert first["path"] == f"/o/{token}?probe=1&x=%E4%B8%AD"  # relative path + raw query, no Host
    assert first["ua"] == "ua-get/1.0"
    assert first["body"] == ""
    assert second["method"] == "POST"
    assert second["path"] == f"/oast/{token}"
    assert second["ua"] == "ua-post/2.0" and second["body"] == "hello=world"
    assert hits[2]["body"] == "put-body" and hits[3]["body"] == "patch-body"
    head_hit = hits[5]
    assert head_hit["method"] == "HEAD" and head_hit["path"] == f"/oast/{token}" and head_hit["body"] == ""
    assert hits[6]["method"] == "OPTIONS"

    # Secrets and headers are never stored.
    stored_clob = json.dumps(db_rows(db_path, "SELECT method, path, ua, body FROM events"), ensure_ascii=False)
    for secret in (API_KEY, "sid=secret", "Authorization", "X-API-Key", "Cookie", "evil"):
        assert secret not in stored_clob

    # /api/v1/events returns the same hits plus the owning token.
    all_resp = all_events(client)
    assert all_resp.status_code == 200
    all_data = all_resp.json()
    assert [h["id"] for h in all_data["hits"]] == ids
    assert all(h["token"] == token for h in all_data["hits"])
    assert all(EVENT_KEYS <= set(h.keys()) for h in all_data["hits"])
    assert all_data["next_after_id"] == ids[-1] and all_data["has_more"] is False


def test_token_defaults_and_env_configuration(monkeypatch, tmp_path: Path, db_path: str, clock: FakeClock):
    # Explicit defaults for a token that omits everything.
    c = TestClient(create_app(api_key=API_KEY, public_base_url=PUBLIC_BASE, db_path=db_path, clock=clock))
    cfg = c.app.state.gateway_config
    assert (cfg.body_read_limit, cfg.body_store_limit, cfg.path_limit, cfg.ua_limit, cfg.method_limit) == (65536, 2000, 400, 200, 10)
    assert (cfg.default_ttl_s, cfg.max_ttl_s, cfg.expired_grace_s) == (86400, 2_592_000, 3600)

    created = make_token(c)
    assert created["ok"] is True and TOKEN_SHAPE.match(created["token"])
    assert created["ttl_s"] == 86400
    assert created["expires_at"] == iso_utc(clock.current + 86400)
    assert created["task_id"] is None and created["intent_id"] is None and created["label"] == ""
    assert created["url"] == f"{PUBLIC_BASE}/oast/{created['token']}"

    # Empty-string refs normalise to null; strings stay strings.
    empty_refs = make_token(c, task_id="", intent_id="", label="")
    assert empty_refs["task_id"] is None and empty_refs["intent_id"] is None and empty_refs["label"] == ""
    str_refs = make_token(c, task_id="task-9", intent_id="i-9", label="lbl")
    assert str_refs["task_id"] == "task-9" and str_refs["intent_id"] == "i-9"

    # Explicit constructor args override env defaults.
    override = make_token(c, ttl_s=60)
    assert override["ttl_s"] == 60

    # create_app() without api_key/public_base/db_path reads env.
    env_key = "env-key-0123456789abcdef"
    monkeypatch.setenv("OAST_GATEWAY_API_KEY", env_key)
    monkeypatch.setenv("OAST_GATEWAY_PUBLIC_BASE_URL", "https://env.example.test/")
    monkeypatch.setenv("OAST_GATEWAY_TOKEN_TTL_S", "42")
    c2 = TestClient(create_app(db_path=str(tmp_path / "env.sqlite3"), clock=clock))
    env_headers = {"Authorization": f"Bearer {env_key}"}
    me = c2.get("/api/v1/me", headers=env_headers)
    assert me.status_code == 200 and me.json()["public_base"] == "https://env.example.test"
    t = make_token(c2, headers=env_headers)
    assert t["ttl_s"] == 42 and t["expires_at"] == iso_utc(clock.current + 42)
    assert t["url"] == f"https://env.example.test/oast/{t['token']}"


# --------------------------------------------------------------------------- cursors / isolation
def test_cursor_increment_and_cross_token_isolation(client: TestClient):
    a = make_token(client, task_id="A", intent_id=1, label="alpha")["token"]
    b = make_token(client, task_id="B", intent_id=2, label="beta")["token"]
    c = make_token(client, task_id="C", intent_id=3, label="gamma")["token"]

    sequence = [
        ("/o", a, "a1"),
        ("/oast", a, "a2"),
        ("/o", b, "b1"),
        ("/o", a, "a3"),
        ("/oast", c, "c1"),
        ("/oast", b, "b2"),
    ]
    for prefix, tok, marker in sequence:
        r = client.post(f"{prefix}/{tok}", content=marker.encode())
        assert r.status_code == 200

    # ids are global and ascending: a1=1, a2=2, b1=3, a3=4, c1=5, b2=6
    hits_a = events_of(client, a).json()["hits"]
    hits_b = events_of(client, b).json()["hits"]
    hits_c = events_of(client, c).json()["hits"]
    assert [h["body"] for h in hits_a] == ["a1", "a2", "a3"]
    assert [h["id"] for h in hits_a] == [1, 2, 4]
    assert [h["body"] for h in hits_b] == ["b1", "b2"]
    assert [h["id"] for h in hits_b] == [3, 6]
    assert [h["body"] for h in hits_c] == ["c1"] and [h["id"] for h in hits_c] == [5]

    # Metadata in every hit comes from the owning token (isolation of metadata).
    for hits, task_id, intent_id, label in [(hits_a, "A", 1, "alpha"), (hits_b, "B", 2, "beta"), (hits_c, "C", 3, "gamma")]:
        assert {(h["task_id"], h["intent_id"], h["label"]) for h in hits} == {(task_id, intent_id, label)}
    # Hits never leak between tokens.
    assert {h["body"] for h in hits_a}.isdisjoint({h["body"] for h in hits_b} | {h["body"] for h in hits_c})

    # Pagination for token A: limit 2 -> [1, 2] + has_more, then [4].
    page1 = events_of(client, a, limit=2).json()
    assert [h["id"] for h in page1["hits"]] == [1, 2]
    assert page1["has_more"] is True and page1["next_after_id"] == 2
    page2 = events_of(client, a, after_id=page1["next_after_id"], limit=2).json()
    assert [h["id"] for h in page2["hits"]] == [4]
    assert page2["has_more"] is False and page2["next_after_id"] == 4
    page3 = events_of(client, a, after_id=page2["next_after_id"]).json()
    assert page3["hits"] == [] and page3["has_more"] is False and page3["next_after_id"] == 4

    # Cursor is a global id, so a cursor taken from token A still works for B.
    b_after_2 = events_of(client, b, after_id=2).json()["hits"]
    assert [h["id"] for h in b_after_2] == [3, 6]
    b_after_3 = events_of(client, b, after_id=3).json()["hits"]
    assert [h["id"] for h in b_after_3] == [6]

    # All-token feed: global ascending order, includes owning token.
    all_hits = all_events(client).json()["hits"]
    assert [h["id"] for h in all_hits] == [1, 2, 3, 4, 5, 6]
    assert [h["token"] for h in all_hits] == [a, a, b, a, c, b]
    assert all(EVENT_KEYS <= set(h.keys()) for h in all_hits)
    assert [h["body"] for h in all_hits] == ["a1", "a2", "b1", "a3", "c1", "b2"]

    all_page = all_events(client, after_id=3, limit=2).json()
    assert [h["id"] for h in all_page["hits"]] == [4, 5]
    assert all_page["has_more"] is True and all_page["next_after_id"] == 5
    all_tail = all_events(client, after_id=5).json()
    assert [h["id"] for h in all_tail["hits"]] == [6] and all_tail["has_more"] is False

    # Incremental polling: new callback for A shows up after its previous cursor.
    r = client.post(f"/o/{a}", content=b"a4")
    assert r.status_code == 200
    inc = events_of(client, a, after_id=4).json()
    assert [h["body"] for h in inc["hits"]] == ["a4"]
    assert inc["hits"][0]["id"] == 7 and inc["next_after_id"] == 7 and inc["has_more"] is False
    assert {h["body"] for h in events_of(client, a).json()["hits"]} == {"a1", "a2", "a3", "a4"}
    # ... and does not appear in B's feed.
    assert {h["body"] for h in events_of(client, b).json()["hits"]} == {"b1", "b2"}

    # Cursor beyond the last id: empty page, cursor unchanged, no error.
    beyond = events_of(client, a, after_id=999).json()
    assert beyond["hits"] == [] and beyond["next_after_id"] == 999 and beyond["has_more"] is False


# --------------------------------------------------------------------------- unknown / malformed tokens
def test_unknown_and_malformed_tokens_are_rejected_without_recording(client: TestClient, db_path: str):
    good = make_token(client, label="good")["token"]
    assert client.post(f"/o/{good}", content=b"keep-me").status_code == 200

    unknown_valid_shape = ["rl_" + "a" * 32, "rl_" + "Z" * 16]
    malformed = [
        "abc",
        "preflight",
        "rl_",
        "rl_short",
        "rl_" + "a" * 15,
        "rl_" + "A" * 65,
        "RL_" + "a" * 32,
        "rl_" + "a" * 32 + "' OR '1'='1",
        "rl_' OR 1=1--",
        "rl_<script>alert(1)</script>",
        "rl_" + "a" * 32 + "%00",
        "rl_..%2F..%2Fetc%2Fpasswd",
        "rl_" + "a b" * 8,
    ]

    for tok in unknown_valid_shape + malformed:
        encoded = quote(tok, safe="")
        for method, url in (("GET", f"/o/{encoded}"), ("POST", f"/oast/{encoded}")):
            r = client.request(method, url, content=b"evil" if method == "POST" else None)
            assert r.status_code == 404, f"{method} {url} -> {r.status_code} ({r.text[:120]})"
            # Tokens with characters that get normalised out of the URL path
            # (e.g. "<", "%2F") never reach the callback handler and get the
            # router's generic 404 instead of {"detail": "token not found"}.
            # Both are 404 and neither records anything.
            assert r.json()["detail"] in ("token not found", "Not Found")
            assert tok not in r.text

    # Nothing was recorded and no rows were injected/removed by the SQLi-style inputs.
    assert db_scalar(db_path, "SELECT COUNT(*) FROM tokens") == 1
    assert db_scalar(db_path, "SELECT COUNT(*) FROM events") == 1
    hits = events_of(client, good).json()["hits"]
    assert [h["body"] for h in hits] == ["keep-me"]
    # The all-token feed carries the same event plus its owning "token" field.
    all_hits = all_events(client).json()["hits"]
    assert [{k: v for k, v in h.items() if k != "token"} for h in all_hits] == hits
    assert [h["token"] for h in all_hits] == [good]

    # Event API and token deletion also treat unknown/malformed tokens as absent.
    for tok in unknown_valid_shape + ["abc", "preflight", "rl_' OR '1'='1"]:
        encoded = quote(tok, safe="")
        assert client.get(f"/api/v1/tokens/{encoded}/events", headers=AUTH).status_code == 404
        r = client.delete(f"/api/v1/tokens/{encoded}", headers=AUTH)
        assert r.status_code == 200 and r.json()["deleted_events"] == 0
    assert db_scalar(db_path, "SELECT COUNT(*) FROM tokens") == 1
    assert db_scalar(db_path, "SELECT COUNT(*) FROM events") == 1

    # Route edge cases never touch the good token.
    for path in ("/o/", "/oast/", f"/o/{good}/extra", "/oast/preflight/extra", "/"):
        assert client.get(path).status_code == 404, path
    assert db_scalar(db_path, "SELECT COUNT(*) FROM events") == 1
    # Unsupported methods on a valid callback URL are 405 and not recorded.
    assert client.request("TRACE", f"/o/{good}").status_code == 405
    assert db_scalar(db_path, "SELECT COUNT(*) FROM events") == 1


# --------------------------------------------------------------------------- TTL / expiration
def test_expired_token_callback_returns_410_and_is_not_recorded(client: TestClient, clock: FakeClock, db_path: str):
    created = make_token(client, label="ttl", ttl_s=30)
    token = created["token"]
    assert created["expires_at"] == iso_utc(clock.current + 30)

    assert client.get(f"/o/{token}").status_code == 200
    clock.advance(29)  # one second before expiry: still valid
    assert client.post(f"/oast/{token}", content=b"still-valid").status_code == 200
    clock.advance(1)  # now == expires_at -> expired

    for method, prefix in (("GET", "/o"), ("POST", "/oast"), ("PUT", "/o"), ("HEAD", "/oast"), ("OPTIONS", "/o")):
        r = client.request(method, f"{prefix}/{token}", content=b"too-late" if method in ("POST", "PUT") else None)
        assert r.status_code == 410, f"{method} {prefix} -> {r.status_code}"
        if method == "HEAD":
            assert r.content == b""  # HEAD responses carry no body
        else:
            assert r.json()["detail"] == "token expired"
    assert client.get(f"/o/{token}").headers["content-type"].startswith("application/json")

    # Expired callbacks were not recorded; earlier hits are still readable with expired=true.
    data = events_of(client, token)
    assert data.status_code == 200
    payload = data.json()
    assert payload["ok"] is True and payload["expired"] is True
    assert [h["body"] for h in payload["hits"]] == ["", "still-valid"]
    assert db_scalar(db_path, "SELECT COUNT(*) FROM events") == 2

    # Still within the 1h grace period: the token row is kept (no purge yet).
    clock.advance(1)
    assert db_scalar(db_path, "SELECT COUNT(*) FROM tokens") == 1
    assert events_of(client, token).status_code == 200

    # Deleting an expired token removes it and its events.
    r = client.delete(f"/api/v1/tokens/{token}", headers=AUTH)
    assert r.status_code == 200 and r.json()["deleted_events"] == 2
    assert events_of(client, token).status_code == 404
    assert client.get(f"/o/{token}").status_code == 404


def test_expired_tokens_are_purged_on_creation_and_startup(client: TestClient, clock: FakeClock, db_path: str):
    t1 = make_token(client, label="short1", ttl_s=10)["token"]
    t2 = make_token(client, label="short2", ttl_s=10)["token"]
    t3 = make_token(client, label="long", ttl_s=100_000)["token"]
    assert client.get(f"/o/{t1}").status_code == 200

    clock.advance(15)  # t1/t2 expired 5s ago (within grace); t3 alive
    assert db_scalar(db_path, "SELECT COUNT(*) FROM tokens") == 3
    t4 = make_token(client, label="mid", ttl_s=100)["token"]  # expires at +115
    # Routine cleanup only removes tokens expired for more than the 1h grace.
    assert db_scalar(db_path, "SELECT COUNT(*) FROM tokens") == 4
    assert db_scalar(db_path, "SELECT COUNT(*) FROM events") == 1

    clock.advance(3600)  # now +3615: t1/t2 expired 3605s (> grace); t4 expired 3500s (in grace)
    assert db_scalar(db_path, "SELECT COUNT(*) FROM tokens") == 4  # no background sweep until next create/start
    t5 = make_token(client, label="new", ttl_s=100)["token"]  # creation triggers cleanup of t1/t2
    assert db_scalar(db_path, "SELECT COUNT(*) FROM tokens") == 3  # t3, t4, t5 remain
    assert events_of(client, t1).status_code == 404
    assert events_of(client, t2).status_code == 404
    assert events_of(client, t3).status_code == 200
    # t4 is expired but still inside the grace window: readable, no new hits.
    assert events_of(client, t4).status_code == 200
    assert events_of(client, t4).json()["expired"] is True
    assert client.get(f"/o/{t4}").status_code == 410
    # t1's event was purged together with its token.
    assert db_scalar(db_path, "SELECT COUNT(*) FROM events") == 0
    assert [row[0] for row in db_rows(db_path, "SELECT token FROM tokens ORDER BY token")] == sorted([t3, t4, t5])

    # Restart: startup cleanup removes only tokens expired beyond the grace period.
    clock.advance(3600)  # now +7215: t4 expired 7100s (> grace); t5 expired 3500s (in grace); t3 alive
    app2 = create_app(api_key=API_KEY, public_base_url=PUBLIC_BASE, db_path=db_path, clock=clock)
    c2 = TestClient(app2)
    assert events_of(c2, t4).status_code == 404
    assert events_of(c2, t1).status_code == 404
    assert events_of(c2, t3).status_code == 200
    remaining = events_of(c2, t5)
    assert remaining.status_code == 200 and remaining.json()["expired"] is True
    assert db_scalar(db_path, "SELECT COUNT(*) FROM tokens") == 2  # t3, t5
    assert client.get(f"/o/{t5}").status_code == 410  # expired: never records again


# --------------------------------------------------------------------------- caps
def test_token_cap_evicts_expired_first_then_returns_429(tmp_path: Path, clock: FakeClock):
    db = str(tmp_path / "cap.sqlite3")
    c = TestClient(create_app(api_key=API_KEY, public_base_url=PUBLIC_BASE, db_path=db, clock=clock, max_tokens=2))

    t1 = make_token(c, label="one", ttl_s=5)["token"]
    t2 = make_token(c, label="two", ttl_s=5)["token"]
    r = c.post("/api/v1/tokens", json={"label": "three"}, headers=AUTH)
    assert r.status_code == 429
    assert "token limit" in r.json()["detail"]
    # live tokens are never evicted to make room
    assert c.get(f"/o/{t1}").status_code == 200
    assert c.get(f"/o/{t2}").status_code == 200
    assert db_scalar(db, "SELECT COUNT(*) FROM tokens") == 2

    # Once t1/t2 are expired, a create frees them even inside the 1h grace window.
    clock.advance(10)
    t3 = make_token(c, label="three", ttl_s=100)["token"]
    assert events_of(c, t1).status_code == 404
    assert events_of(c, t2).status_code == 404
    assert events_of(c, t3).status_code == 200
    assert c.get(f"/o/{t3}").status_code == 200  # live token works

    t4 = make_token(c, label="four", ttl_s=100)["token"]
    r = c.post("/api/v1/tokens", json={}, headers=AUTH)
    assert r.status_code == 429

    # Deleting one live token frees a slot again.
    assert c.delete(f"/api/v1/tokens/{t3}", headers=AUTH).status_code == 200
    t5 = make_token(c, label="five", ttl_s=100)["token"]
    assert c.get(f"/o/{t5}").status_code == 200
    assert db_scalar(db, "SELECT COUNT(*) FROM tokens") == 2  # t4, t5


def test_per_token_event_cap_keeps_newest_200(client: TestClient, db_path: str):
    token = make_token(client)["token"]
    total = 205
    for i in range(total):
        r = client.post(f"/oast/{token}", content=f"e={i}".encode())
        assert r.status_code == 200, (i, r.status_code)

    assert db_scalar(db_path, "SELECT COUNT(*) FROM events") == 200
    data = events_of(client, token).json()  # default limit=200
    hits = data["hits"]
    assert len(hits) == 200 and data["has_more"] is False
    assert data["next_after_id"] == hits[-1]["id"]
    # ids 1..205 existed; the newest 200 (ids 6..205) are kept.
    assert hits[0]["id"] == 6 and hits[-1]["id"] == 205
    assert [h["id"] for h in hits] == list(range(6, 206))
    assert [h["body"] for h in hits[:3]] == ["e=5", "e=6", "e=7"]
    assert [h["body"] for h in hits[-3:]] == ["e=202", "e=203", "e=204"]

    # Cursor still works on the trimmed window (the oldest 5 are gone for good).
    older = events_of(client, token, after_id=hits[0]["id"], limit=10).json()
    assert [h["body"] for h in older["hits"]] == [f"e={i}" for i in range(6, 16)]
    assert older["has_more"] is True
    assert events_of(client, token, after_id=hits[-1]["id"]).json()["hits"] == []


def test_global_event_cap_drops_oldest_events(tmp_path: Path, clock: FakeClock):
    db = str(tmp_path / "global.sqlite3")
    c = TestClient(create_app(api_key=API_KEY, public_base_url=PUBLIC_BASE, db_path=db, clock=clock, max_events=5))
    a = make_token(c)["token"]
    b = make_token(c)["token"]
    for i in range(4):  # ids 1..4
        assert c.post(f"/o/{a}", content=f"a{i}".encode()).status_code == 200
    for i in range(3):  # ids 5..7
        assert c.post(f"/o/{b}", content=f"b{i}".encode()).status_code == 200

    assert db_scalar(db, "SELECT COUNT(*) FROM events") == 5
    hits = all_events(c).json()["hits"]
    assert [h["id"] for h in hits] == [3, 4, 5, 6, 7]
    assert [h["body"] for h in hits] == ["a2", "a3", "b0", "b1", "b2"]
    assert [h["token"] for h in hits] == [a, a, b, b, b]
    assert [h["body"] for h in events_of(c, a).json()["hits"]] == ["a2", "a3"]
    assert [h["body"] for h in events_of(c, b).json()["hits"]] == ["b0", "b1", "b2"]


# --------------------------------------------------------------------------- truncation
def test_body_and_field_truncation(client: TestClient, clock: FakeClock):
    token = make_token(client)["token"]

    r = client.post(f"/oast/{token}", content=("x" * 3000).encode())  # 3000 ASCII chars -> store 2000
    assert r.status_code == 200
    r = client.post(f"/o/{token}", content=("中" * 1500).encode("utf-8"))  # 4500 bytes -> full 1500 chars
    assert r.status_code == 200
    r = client.post(f"/oast/{token}", content=b"A" * 70000 + b"B" * 70000)  # > 64 KiB read cap
    assert r.status_code == 200
    r = client.post(f"/oast/{token}", content=b"\xff\xfe" + b"ok")  # invalid UTF-8 is replaced, not fatal
    assert r.status_code == 200
    long_ua = "U" * 500
    long_path = f"/o/{token}?q=" + "p" * 1000
    r = client.get(long_path, headers={"User-Agent": long_ua})
    assert r.status_code == 200

    hits = events_of(client, token).json()["hits"]
    assert len(hits) == 5
    assert hits[0]["body"] == "x" * 2000 and len(hits[0]["body"]) == 2000
    assert hits[1]["body"] == "中" * 1500 and len(hits[1]["body"]) == 1500
    assert hits[2]["body"] == "A" * 2000  # never sees the "B" bytes after the 64 KiB read limit
    assert hits[3]["body"] == "\ufffd\ufffdok"
    assert hits[4]["ua"] == "U" * 200 and len(hits[4]["ua"]) == 200
    assert hits[4]["path"] == long_path[:400] and len(hits[4]["path"]) == 400
    assert hits[4]["path"].startswith(f"/o/{token}?q=ppp")
    assert hits[4]["method"] == "GET"
    # Stored values also obey the limits at the DB level.
    lengths = db_rows(db_path_of(client), "SELECT MAX(LENGTH(body)), MAX(LENGTH(ua)), MAX(LENGTH(path)) FROM events")[0]
    assert tuple(lengths) == (2000, 200, 400)


def db_path_of(client: TestClient) -> str:
    """Resolve the SQLite file used by a test client (set on app.state)."""
    return client.app.state.gateway_config.db_path


def test_body_read_limit_stops_after_configured_bytes(tmp_path: Path, clock: FakeClock):
    db = str(tmp_path / "readcap.sqlite3")
    c = TestClient(
        create_app(
            api_key=API_KEY,
            public_base_url=PUBLIC_BASE,
            db_path=db,
            clock=clock,
            body_read_limit=16,  # shrink the 64 KiB default so the read cap is observable
            body_store_limit=2000,
        )
    )
    token = make_token(c)["token"]
    r = c.post(f"/oast/{token}", content=b"A" * 10 + b"B" * 1000)
    assert r.status_code == 200
    hit = events_of(c, token).json()["hits"][0]
    assert hit["body"] == "A" * 10 + "B" * 6  # exactly the first 16 bytes were read

    # A partially-read body must not wedge the connection/next request.
    r = c.post(f"/oast/{token}", content=b"second")
    assert r.status_code == 200
    inc = events_of(c, token, after_id=1).json()["hits"]
    assert [h["body"] for h in inc] == ["second"]


# --------------------------------------------------------------------------- delete / persistence
def test_delete_token_removes_only_its_events_and_is_idempotent(client: TestClient, db_path: str):
    a = make_token(client, label="A")["token"]
    b = make_token(client, label="B")["token"]
    for i in range(3):  # ids 1, 2, 3
        assert client.post(f"/o/{a}", content=f"a{i}".encode()).status_code == 200
    assert client.post(f"/oast/{b}", content=b"b0").status_code == 200  # id 4

    r = client.delete(f"/api/v1/tokens/{a}", headers=AUTH)
    assert r.status_code == 200
    assert r.json() == {"ok": True, "token": a, "deleted_events": 3}

    # Token, callbacks and events for A are gone.
    assert client.get(f"/o/{a}").status_code == 404
    assert client.post(f"/oast/{a}", content=b"late").status_code == 404
    assert events_of(client, a).status_code == 404
    assert db_scalar(db_path, "SELECT COUNT(*) FROM tokens") == 1
    assert db_scalar(db_path, "SELECT COUNT(*) FROM events") == 1

    # Token B is untouched.
    b_hits = events_of(client, b).json()["hits"]
    assert [(h["id"], h["body"], h["label"]) for h in b_hits] == [(4, "b0", "B")]
    all_hits = all_events(client).json()["hits"]
    assert [(h["id"], h["token"]) for h in all_hits] == [(4, b)]
    assert client.get(f"/o/{b}").status_code == 200  # still records

    # DELETE is idempotent for already-deleted, unknown and malformed tokens.
    for tok in (a, "rl_" + "z" * 32, "not-a-token", "rl_' OR 1=1--"):
        r = client.delete(f"/api/v1/tokens/{quote(tok, safe='')}", headers=AUTH)
        assert r.status_code == 200, (tok, r.status_code)
        assert r.json() == {"ok": True, "token": tok, "deleted_events": 0}
    assert events_of(client, b).status_code == 200

    # AUTOINCREMENT never reuses ids, so cursors stay monotonic across deletions.
    c = make_token(client, label="C")["token"]
    assert client.post(f"/o/{c}", content=b"c0").status_code == 200
    new_hit = events_of(client, c).json()["hits"][0]
    assert new_hit["id"] > 4


def test_restart_persists_tokens_and_events(tmp_path: Path, clock: FakeClock):
    db = str(tmp_path / "restart.sqlite3")

    def build() -> TestClient:
        return TestClient(create_app(api_key=API_KEY, public_base_url=PUBLIC_BASE, db_path=db, clock=clock))

    c1 = build()
    token = make_token(c1, task_id="persist", intent_id=9, label="restart", ttl_s=10_000)["token"]
    for i in range(2):
        assert c1.post(f"/o/{token}", content=f"first-{i}".encode()).status_code == 200
    before = events_of(c1, token).json()
    assert [h["body"] for h in before["hits"]] == ["first-0", "first-1"]
    cursor = before["next_after_id"]
    assert [h["id"] for h in before["hits"]] == [1, 2]

    # "Restart": a brand-new app instance pointing at the same SQLite file.
    c2 = build()
    after = events_of(c2, token).json()
    assert after["hits"] == before["hits"]  # ids, ts, fields all preserved
    assert after["token"] == token and after["expired"] is False
    assert after["next_after_id"] == cursor and after["has_more"] is False
    assert c2.get("/api/v1/me", headers=AUTH).status_code == 200

    # The token registered before the restart still accepts callbacks; ids continue.
    r = c2.post(f"/oast/{token}", content=b"after-restart")
    assert r.status_code == 200
    inc = events_of(c2, token, after_id=cursor).json()
    assert [h["body"] for h in inc["hits"]] == ["after-restart"]
    new_hit = inc["hits"][0]
    assert new_hit["id"] == 3
    assert (new_hit["task_id"], new_hit["intent_id"], new_hit["label"]) == ("persist", 9, "restart")
    assert inc["next_after_id"] == 3

    # A second restart sees all three events and the cursor is still valid.
    c3 = build()
    final = events_of(c3, token).json()
    assert [(h["id"], h["body"]) for h in final["hits"]] == [(1, "first-0"), (2, "first-1"), (3, "after-restart")]
    assert events_of(c3, token, after_id=2).json()["hits"][0]["body"] == "after-restart"
    assert db_scalar(db, "SELECT COUNT(*) FROM tokens") == 1
    assert db_scalar(db, "SELECT COUNT(*) FROM events") == 3


def test_sqlite_wal_and_schema(app, db_path: str):
    con = sqlite3.connect(db_path)
    try:
        assert con.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
        tables = {row[0] for row in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert {"tokens", "events"} <= tables
        # Writes are durable on disk, not only in memory.
        assert con.execute("SELECT COUNT(*) FROM tokens").fetchone()[0] == 0
    finally:
        con.close()


# --------------------------------------------------------------------------- validation / config
def test_request_validation(client: TestClient, db_path: str):
    bad_bodies = [
        {"ttl_s": 0},
        {"ttl_s": -5},
        {"ttl_s": 2_592_001},  # above default max_ttl_s (30 days)
        {"ttl_s": 1.5},
        {"ttl_s": "abc"},
        {"ttl_s": None, "label": "x" * 201},
        {"task_id": "t" * 129},
        {"intent_id": "i" * 129},
        {"task_id": {"nested": 1}},
        {"label": 123},
    ]
    for body in bad_bodies:
        r = client.post("/api/v1/tokens", json=body, headers=AUTH)
        assert r.status_code == 422, f"{body!r} -> {r.status_code}: {r.text[:200]}"
    assert db_scalar(db_path, "SELECT COUNT(*) FROM tokens") == 0

    # Boundary values are accepted; unknown fields are ignored.
    r = client.post(
        "/api/v1/tokens",
        json={"label": "x" * 200, "task_id": "t" * 128, "ttl_s": 2_592_000, "unknown_field": "ignored"},
        headers=AUTH,
    )
    assert r.status_code == 200
    assert r.json()["ttl_s"] == 2_592_000 and len(r.json()["label"]) == 200

    # Malformed JSON / empty body / wrong top-level shape -> 422.
    for content in (b"{not json", b"", b"[1,2,3]", b"null"):
        r = client.post("/api/v1/tokens", content=content, headers={**AUTH, "Content-Type": "application/json"})
        assert r.status_code == 422, (content, r.status_code)

    # Query validation on both event endpoints.
    token = make_token(client)["token"]
    for params in ({"after_id": -1}, {"after_id": "abc"}, {"limit": 0}, {"limit": 501}, {"limit": "x"}):
        r = client.get("/api/v1/events", params=params, headers=AUTH)
        assert r.status_code == 422, (params, r.status_code)
        r = client.get(f"/api/v1/tokens/{token}/events", params=params, headers=AUTH)
        assert r.status_code == 422, (params, r.status_code)
    assert client.get("/api/v1/events", params={"limit": 1}, headers=AUTH).status_code == 200
    assert client.get("/api/v1/events", params={"limit": 500}, headers=AUTH).status_code == 200
    assert client.get("/api/v1/events", params={"after_id": 0, "limit": 200}, headers=AUTH).status_code == 200


def test_public_base_configuration_and_host_injection(monkeypatch, tmp_path: Path, clock: FakeClock):
    monkeypatch.delenv("OAST_GATEWAY_PUBLIC_BASE_URL", raising=False)

    # Without a configured base the gateway falls back to the request Host (dev only)
    # and advertises configured=false.
    dev = TestClient(
        create_app(api_key=API_KEY, public_base_url=None, db_path=str(tmp_path / "dev.sqlite3"), clock=clock),
        base_url="http://dev.local:8080",
    )
    pre = dev.get("/oast/preflight").json()
    assert pre["base"] == "http://dev.local:8080" and pre["configured"] is False
    me = dev.get("/api/v1/me", headers=AUTH).json()
    assert me["public_base"] == "http://dev.local:8080" and me["configured"] is False
    t = make_token(dev)
    assert t["url"] == f"http://dev.local:8080/oast/{t['token']}"

    # With a configured base, Host / X-Forwarded-Host headers cannot influence
    # token URLs, preflight or /me (no Host-header injection in production).
    cfg = TestClient(
        create_app(api_key=API_KEY, public_base_url=PUBLIC_BASE, db_path=str(tmp_path / "cfg.sqlite3"), clock=clock),
        base_url="http://attacker.example:9999",
    )
    hostile = {"Host": "evil.example", "X-Forwarded-Host": "evil2.example", "X-Forwarded-Proto": "https"}
    pre = cfg.get("/oast/preflight", headers=hostile).json()
    assert pre["base"] == PUBLIC_BASE and pre["configured"] is True
    me = cfg.get("/api/v1/me", headers={**AUTH, **hostile}).json()
    assert me["public_base"] == PUBLIC_BASE
    t = make_token(cfg)
    assert t["url"].startswith(PUBLIC_BASE + "/oast/rl_")
    assert "evil" not in t["url"] and "attacker" not in t["url"]

    # Env is used when the arg is None; trailing slash is normalised; explicit wins.
    monkeypatch.setenv("OAST_GATEWAY_PUBLIC_BASE_URL", "https://env.example.test/")
    env_app = TestClient(create_app(api_key=API_KEY, db_path=str(tmp_path / "env.sqlite3"), clock=clock))
    assert env_app.get("/oast/preflight").json()["base"] == "https://env.example.test"
    explicit_app = TestClient(
        create_app(api_key=API_KEY, public_base_url="https://explicit.example.test/", db_path=str(tmp_path / "win.sqlite3"), clock=clock)
    )
    assert explicit_app.get("/oast/preflight").json()["base"] == "https://explicit.example.test"
    # Explicit empty string means "unconfigured" (does NOT fall back to env).
    empty_app = TestClient(
        create_app(api_key=API_KEY, public_base_url="", db_path=str(tmp_path / "empty.sqlite3"), clock=clock),
        base_url="http://localhost:8080",
    )
    assert empty_app.get("/oast/preflight").json()["configured"] is False

    # Invalid configured values are rejected at startup instead of producing broken URLs.
    for bad in (
        "oast.example.test",
        "ftp://oast.example.test",
        "https://oast.example.test/oast",
        "https://user:pw@oast.example.test",
        "https://oast.example.test?x=1",
        "https://oast.example.test#frag",
        "https://oast example.test",
    ):
        with pytest.raises(ValueError):
            create_app(api_key=API_KEY, public_base_url=bad, db_path=str(tmp_path / "bad.sqlite3"), clock=clock)


def test_invalid_env_configuration_fails_fast(monkeypatch, tmp_path: Path, clock: FakeClock):
    db = str(tmp_path / "bad-env.sqlite3")

    def build(**kwargs):
        return create_app(api_key=API_KEY, db_path=db, clock=clock, **kwargs)

    monkeypatch.setenv("OAST_GATEWAY_TOKEN_TTL_S", "not-a-number")
    with pytest.raises(ValueError, match="OAST_GATEWAY_TOKEN_TTL_S"):
        build(public_base_url=PUBLIC_BASE)

    monkeypatch.setenv("OAST_GATEWAY_TOKEN_TTL_S", "99999999")
    with pytest.raises(ValueError, match="OAST_GATEWAY_TOKEN_TTL_S"):
        build(public_base_url=PUBLIC_BASE)

    monkeypatch.delenv("OAST_GATEWAY_TOKEN_TTL_S")
    monkeypatch.setenv("OAST_GATEWAY_MAX_TOKENS", "0")
    with pytest.raises(ValueError, match="OAST_GATEWAY_MAX_TOKENS"):
        build(public_base_url=PUBLIC_BASE)

    monkeypatch.delenv("OAST_GATEWAY_MAX_TOKENS")
    monkeypatch.setenv("OAST_GATEWAY_PUBLIC_BASE_URL", "not a valid url")
    with pytest.raises(ValueError, match="OAST_GATEWAY_PUBLIC_BASE_URL"):
        build()

    # In-memory SQLite is rejected explicitly (the gateway needs a persistent file).
    with pytest.raises(ValueError, match="in-memory"):
        create_app(api_key=API_KEY, public_base_url=PUBLIC_BASE, db_path=":memory:", clock=clock)


def test_no_cors_hardening_headers_and_no_docs(client: TestClient):
    # CORS preflight against the management API is never granted.
    r = client.options(
        "/api/v1/tokens",
        headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "authorization"},
    )
    assert r.status_code in (401, 405)
    for header in ("access-control-allow-origin", "access-control-allow-methods", "access-control-allow-headers", "access-control-allow-credentials"):
        assert header not in r.headers

    token = make_token(client)["token"]
    # Callback and health/preflight responses carry no CORS headers either.
    for path in (f"/o/{token}", "/healthz", "/oast/preflight"):
        r = client.get(path, headers={"Origin": "https://evil.example"})
        assert r.status_code == 200
        assert "access-control-allow-origin" not in r.headers
    # API responses: no CORS, not cacheable, key not echoed.
    r = client.get("/api/v1/me", headers={**AUTH, "Origin": "https://evil.example"})
    assert r.status_code == 200
    assert "access-control-allow-origin" not in r.headers
    assert r.headers.get("cache-control") == "no-store"
    assert API_KEY not in r.text

    r = client.get("/api/v1/me", headers={"Authorization": "Bearer wrong-key"})
    assert r.status_code == 401
    assert r.headers.get("www-authenticate") == "Bearer"
    assert API_KEY not in r.text and "wrong-key" not in r.text

    # API docs/schema are not publicly exposed.
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 404


# --------------------------------------------------------------------------- concurrency
def test_store_thread_safety_and_concurrent_token_cap(app, tmp_path: Path, clock: FakeClock):
    store: OASTStore = app.state.gateway_store
    token = make_token(TestClient(app))["token"]

    def record(i: int) -> str:
        return store.record_event(token, method="POST", path=f"/o/{token}?i={i}", ua="thread", body=f"i={i}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        outcomes = list(pool.map(record, range(160)))
    assert outcomes == ["recorded"] * 160
    hits = events_of(TestClient(app), token).json()["hits"]
    assert len(hits) == 160
    assert {h["body"] for h in hits} == {f"i={i}" for i in range(160)}
    assert [h["id"] for h in hits] == sorted(h["id"] for h in hits)

    # Concurrent registration must never exceed the token cap or return 500s.
    cap_app = create_app(
        api_key=API_KEY,
        public_base_url=PUBLIC_BASE,
        db_path=str(tmp_path / "concurrent-cap.sqlite3"),
        clock=clock,
        max_tokens=25,
    )
    cap_store: OASTStore = cap_app.state.gateway_store

    def create(_: int):
        try:
            return cap_store.create_token(label="concurrent")["token"]
        except TokenLimitReached:
            return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        created = list(pool.map(create, range(60)))
    ok = [t for t in created if t]
    assert len(ok) == 25
    assert len(set(ok)) == 25
    assert cap_store.counts()["tokens"] == 25
    assert all(TOKEN_SHAPE.match(t) for t in ok)
