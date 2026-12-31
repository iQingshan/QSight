"""Credential / session token lifecycle (docs/326 P0-1/P0-2).

One credential row is the *current authenticated session* for an account:

* ``token_issued_at`` / ``token_expires_at`` are normalised epoch seconds
  (JWT ``iat``/``exp`` are decoded without verifying the signature; explicit
  ``expires_in`` style fields from login responses are also understood);
* ``portal`` / ``user_id`` / ``roles`` describe who the session belongs to;
* the login request shape (url / method / json|form / non-secret extra fields)
  is kept in ``meta`` so a 401 can re-login with the same portal;
* a new login **updates the same row** instead of creating another token
  credential, so ``http_request(credential_id=...)`` always picks the current
  token;
* expired tokens are never attached; on a 401 the session is refreshed once
  (bounded, with cooldown / no-progress guards) and the request is replayed.

The SQL columns mirror the important fields; ``meta`` JSON holds them plus the
login recipe.  ``credential_meta(row)`` is the single read helper and accepts
either a raw sqlite row or a dict.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import re
import time
from typing import Any
from urllib.parse import urljoin, urlsplit

# Refresh a little before the hard expiry so a request in flight does not die.
TOKEN_SKEW_S = 2.0
# After a failed login do not hammer the account (429 -> lockout window).
RELOGIN_COOLDOWN_S = 30.0
RELOGIN_429_COOLDOWN_S = 900.0
MAX_PROBES = 3

_TOKEN_KEYS = ("access_token", "accessToken", "token", "jwt", "id_token", "session", "sid")
_ROLE_KEYS = ("roles", "roleList", "role_list", "roleSet", "role_set", "authorities", "role", "rolesList")
_USER_KEYS = ("user", "userInfo", "user_info", "currentUser", "current_user")
_USER_ID_KEYS = ("userId", "user_id", "uid", "id", "uid_")
_USER_NAME_KEYS = ("loginName", "login_name", "username", "userName", "user_name",
                   "account", "name", "nickname")

#: HTTP 200 is not login success: PHP/ASP.NET portals answer a failed login with
#: 200 + the login page.  Observed in production: identity_action(admin/...)
#: returned 200 with "用户名或密码错误" and was recorded as a successful login.
_LOGIN_FAIL_TEXT_RE = re.compile(
    r"用户名或密码错误|用户名或密码不正确|账号或密码错误|密码错误|登录失败|认证失败|"
    r"用户名不存在|账号不存在|账号已被禁用|登录已过期|请重新登录|"
    r"invalid\s+(?:username|password|credentials?)|incorrect\s+(?:username|password|credentials?)|"
    r"wrong\s+(?:username|password)|login\s+failed|authentication\s+failed|"
    r"invalid\s+login", re.I)


def login_response_failed(text: str, *, status: int = 0) -> bool:
    """True when a login response is an explicit failure even on HTTP 200.

    Requires a machine-readable error phrase (not merely a login form in the
    body, since some portals render both a form and a success redirect).
    """
    if not (200 <= int(status or 0) < 400):
        return True
    return bool(_LOGIN_FAIL_TEXT_RE.search(str(text or "")[:12000]))


# --------------------------------------------------------------------- #
# small parsing helpers
# --------------------------------------------------------------------- #
def _num(value: Any) -> float:
    """epoch seconds from number / numeric string / ISO datetime (0 if unknown)."""
    if value is None or isinstance(value, bool):
        return 0.0
    if isinstance(value, (int, float)):
        x = float(value)
    else:
        s = str(value).strip()
        if not s:
            return 0.0
        try:
            x = float(s)
        except Exception:                                      # noqa: BLE001
            try:
                from datetime import datetime, timezone

                dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                x = dt.timestamp()
            except Exception:                                  # noqa: BLE001
                return 0.0
    if x > 1e12:                       # milliseconds
        x /= 1000.0
    return x if x > 0 else 0.0


def _json_obj(value: Any) -> dict:
    if isinstance(value, dict):
        return value
    if isinstance(value, (str, bytes)):
        try:
            got = json.loads(value)
            return got if isinstance(got, dict) else {}
        except Exception:                                      # noqa: BLE001
            return {}
    return {}


def _roles(value: Any) -> list[str]:
    if value is None or value == "":
        return []
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return []
        try:
            got = json.loads(s)
            if isinstance(got, list):
                value = got
            else:
                value = [got]
        except Exception:                                      # noqa: BLE001
            value = re.split(r"[,;|\s]+", s)
    if isinstance(value, (list, tuple, set)):
        out: list[str] = []
        for x in value:
            if isinstance(x, dict):
                x = x.get("role") or x.get("name") or x.get("authority") or x.get("code") or ""
            s = str(x or "").strip()
            if s and s not in out:
                out.append(s)
        return out
    s = str(value).strip()
    return [s] if s else []


def _b64_json(seg: str) -> dict:
    try:
        pad = "=" * ((4 - len(seg) % 4) % 4)
        got = json.loads(base64.urlsafe_b64decode(seg + pad).decode("utf-8", "replace"))
        return got if isinstance(got, dict) else {}
    except Exception:                                          # noqa: BLE001
        return {}


def jwt_claims(token: Any) -> dict:
    """Decode the *payload* of a JWT without verifying it (returns {} otherwise)."""
    t = str(token or "").strip()
    if t.lower().startswith(("bearer ", "token ")):
        t = t.split(None, 1)[-1].strip()
    parts = t.split(".")
    if len(parts) < 2:
        return {}
    header = _b64_json(parts[0])
    if not header or not (header.get("alg") or header.get("typ") or header.get("enc")):
        return {}
    if len(parts) > 3:                 # JWE: payload is encrypted
        return {}
    return _b64_json(parts[1])


def _walk_find(obj: Any, keys: tuple[str, ...], depth: int = 0) -> Any:
    """First value for any (case-insensitive) key in a nested JSON object."""
    if depth > 8:
        return None
    low = {k.lower() for k in keys}
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in low and v not in (None, "", [], {}):
                return v
        for v in obj.values():
            got = _walk_find(v, keys, depth + 1)
            if got is not None:
                return got
    elif isinstance(obj, list):
        for v in obj[:20]:
            got = _walk_find(v, keys, depth + 1)
            if got is not None:
                return got
    return None


def _find_user_obj(obj: Any, depth: int = 0) -> dict:
    if depth > 8:
        return {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in {x.lower() for x in _USER_KEYS} and isinstance(v, dict):
                return v
        for v in obj.values():
            got = _find_user_obj(v, depth + 1)
            if got:
                return got
    elif isinstance(obj, list):
        for v in obj[:20]:
            got = _find_user_obj(v, depth + 1)
            if got:
                return got
    return {}


def _first_present(mapping: Any, keys: tuple[str, ...]) -> Any:
    if not isinstance(mapping, dict):
        return None
    low = {k.lower(): k for k in mapping}
    for k in keys:
        real = low.get(k.lower())
        if real is not None and mapping.get(real) not in (None, "", [], {}):
            return mapping.get(real)
    return None


def extract_identity(payload: Any, text: str = "", token: str = "",
                     now: float | None = None, portal: str = "") -> dict[str, Any]:
    """Extract expiry / issued-at / portal / user / roles from a login response."""
    now = float(now if now is not None else time.time())
    obj: Any = payload
    if obj is None and text:
        with contextlib.suppress(Exception):
            obj = json.loads(text)
    claims = jwt_claims(token)
    user_obj = _find_user_obj(obj)

    roles_raw = _first_present(user_obj, _ROLE_KEYS)
    if roles_raw is None:
        roles_raw = _first_present(obj, _ROLE_KEYS)
    if roles_raw is None:
        roles_raw = _first_present(claims, _ROLE_KEYS)
    roles = _roles(roles_raw)

    user_id = _first_present(user_obj, _USER_ID_KEYS)
    if user_id is None:
        user_id = _first_present(obj, _USER_ID_KEYS)
    if user_id is None:
        user_id = _first_present(claims, ("userId", "user_id", "uid", "id"))
    username = _first_present(user_obj, _USER_NAME_KEYS)
    if username is None:
        username = _first_present(obj, ("username", "loginName", "userName", "account"))
    if username is None:
        username = _first_present(claims, ("loginName", "username", "userName",
                                           "preferred_username", "sub"))

    portal_out = str(portal or "").strip()
    if not portal_out:
        portal_out = str(_first_present(obj, ("portal", "tenant", "realm"))
                         or _first_present(claims, ("portal", "tenant", "realm")) or "").strip()

    # --- expiry: JWT exp > response absolute field > response relative TTL ---
    expires = _num(claims.get("exp")) if claims else 0.0
    if not expires:
        abs_raw = _first_present(obj, ("token_expires_at", "tokenExpiresAt", "expires_at",
                                       "expiresAt", "expire_at", "expireAt", "expiration",
                                       "expirationTime", "expireTime", "exp"))
        got = _num(abs_raw)
        if got and got > now - 365 * 24 * 3600:            # looks like an absolute epoch
            expires = got
    if not expires:
        rel_raw = _first_present(obj, ("expires_in", "expiresIn", "expire_in", "expireIn",
                                       "expires_seconds", "valid_for", "validFor", "tokenExpire"))
        rel = _num(rel_raw)
        if rel and rel < 10 * 365 * 24 * 3600:             # relative seconds
            expires = now + rel
        elif rel:
            expires = rel

    issued = _num(claims.get("iat")) if claims else 0.0
    if not issued:
        issued = _num(_first_present(obj, ("token_issued_at", "tokenIssuedAt", "issued_at",
                                           "issuedAt", "iat")))
    if not issued:
        issued = now

    out: dict[str, Any] = {
        "token_expires_at": float(expires or 0.0),
        "token_issued_at": float(issued or now),
        "portal": portal_out,
        "user_id": "" if user_id is None else str(user_id),
        "user": "" if user_id is None else str(user_id),
        "roles": roles,
    }
    if username is not None:
        out["username"] = str(username)
    return out


# --------------------------------------------------------------------- #
# credential row metadata
# --------------------------------------------------------------------- #
_META_KEYS = ("token_expires_at", "token_issued_at", "portal", "user_id", "roles")


def credential_meta(row: Any) -> dict[str, Any]:
    """Merged metadata view of a ``credentials`` row (columns win over meta)."""
    if row is None:
        return {}
    try:
        d = dict(row)
    except Exception:                                          # noqa: BLE001
        return {}
    meta = _json_obj(d.get("meta"))
    for key in _META_KEYS:
        v = d.get(key)
        if v not in (None, "", 0, 0.0, "0", "[]", "{}"):
            meta[key] = v
    meta["token_expires_at"] = _num(meta.get("token_expires_at"))
    meta["token_issued_at"] = _num(meta.get("token_issued_at"))
    meta["portal"] = str(meta.get("portal") or "").strip()
    meta["user_id"] = str(meta.get("user_id") or "")
    # 兼容 "portal/user/roles" 的读法：user 是 user_id 的别名。
    meta["user"] = str(meta.get("user") or meta["user_id"] or "")
    meta["roles"] = _roles(meta.get("roles"))
    if not meta.get("username"):
        meta["username"] = str(d.get("username") or "")
    return meta


def token_hash(token: Any) -> str:
    t = str(token or "")
    return hashlib.sha1(t.encode("utf-8", "replace")).hexdigest()[:12] if t else ""


def token_expired(row: Any, now: float | None = None) -> bool:
    """True only when we *know* a token is expired; unknown expiry stays usable."""
    if not row or not (dict(row).get("token") if not isinstance(row, dict) else row.get("token")):
        return False
    meta = credential_meta(row)
    exp = _num(meta.get("token_expires_at"))
    if not exp:
        return False
    now = float(now if now is not None else time.time())
    return now >= exp - TOKEN_SKEW_S


def token_state(row: Any, now: float | None = None) -> str:
    d = dict(row) if row is not None else {}
    if not d.get("token"):
        return "none"
    meta = credential_meta(d)
    exp = _num(meta.get("token_expires_at"))
    if not exp:
        return "valid"                                  # legacy/opaque, unknown expiry
    now = float(now if now is not None else time.time())
    if now >= exp - TOKEN_SKEW_S:
        return "expired"
    return "valid"


def _as_row(row: Any) -> dict:
    if isinstance(row, dict):
        return row
    try:
        return dict(row)
    except Exception:                                          # noqa: BLE001
        return {}


def _headers_json(row: Any) -> dict:
    d = _as_row(row)
    raw = d.get("headers")
    if isinstance(raw, dict):
        return raw
    got = _json_obj(raw)
    return got if got else {}


def _token_header(token: str) -> str:
    t = str(token or "").strip()
    if t.lower().startswith(("bearer ", "basic ", "token ")):
        return t
    return f"Bearer {t}"


def headers_for_credential(row: Any, *, now: float | None = None,
                           include_expired: bool = False) -> dict[str, str]:
    """Headers for the credential's **current** token. Expired token is skipped."""
    d = _as_row(row)
    hs: dict[str, str] = {}
    token = str(d.get("token") or "")
    expired = token_expired(d, now)
    if token and (include_expired or not expired):
        hs["Authorization"] = _token_header(token)
    for k, v in _headers_json(d).items():
        if not k or v is None:
            continue
        sv = str(v)
        if expired and token and token in sv:
            continue                       # custom token header (b-token/x-api-key/...) is stale
        hs[str(k)] = sv
    if d.get("cookie"):
        hs["Cookie"] = str(d["cookie"])
    return hs


def credential_summary(row: Any, now: float | None = None) -> dict[str, Any]:
    d = _as_row(row)
    meta = credential_meta(d)
    from datetime import datetime, timezone

    def _iso(x: float) -> str:
        if not x:
            return ""
        with contextlib.suppress(Exception):
            return datetime.fromtimestamp(float(x), tz=timezone.utc).isoformat()
        return ""

    return {
        "id": int(d.get("id") or 0), "username": str(d.get("username") or ""),
        "portal": meta.get("portal") or "", "user_id": meta.get("user_id") or "",
        "roles": meta.get("roles") or [],
        "token_state": token_state(d, now),
        "token_issued_at": meta.get("token_issued_at") or 0,
        "token_expires_at": meta.get("token_expires_at") or 0,
        "token_issued_iso": _iso(meta.get("token_issued_at") or 0),
        "token_expires_iso": _iso(meta.get("token_expires_at") or 0),
    }


# --------------------------------------------------------------------- #
# lookup helpers
# --------------------------------------------------------------------- #
async def _load(ctx: Any, credential_id: int) -> dict | None:
    with contextlib.suppress(Exception):
        row = await ctx.store.get_credential(int(credential_id))
        if row and row.get("task_id") == getattr(ctx, "task_id", None):
            return dict(row)
    return None


def _login_endpoint_key(url: str) -> tuple[str, int, str] | None:
    """Normalised (host, port, path) for scoping one credential to its login endpoint."""
    raw = str(url or "").strip()
    if not raw:
        return None
    try:
        sp = urlsplit(raw)
        host = (sp.hostname or "").lower()
        if not host:
            return None
        port = sp.port or (443 if sp.scheme == "https" else 80)
        path = (sp.path or "/").rstrip("/").lower() or "/"
        return host, int(port), path
    except Exception:                                          # noqa: BLE001
        return None


def _same_login_endpoint(url_a: str, url_b: str) -> bool:
    """True when two URLs target the same login endpoint (host+port+path)."""
    a, b = _login_endpoint_key(url_a), _login_endpoint_key(url_b)
    if a is None or b is None:
        return True                       # legacy rows without a recipe URL: keep old behaviour
    return a == b


async def _find_existing(ctx: Any, *, username: str = "", password: str = "",
                         portal: str = "", credential_id: int = 0,
                         url: str = "") -> dict | None:
    """Find the account credential that a new login should update in place."""
    if credential_id:
        return await _load(ctx, int(credential_id))
    if not (username and password):
        return None
    with contextlib.suppress(Exception):
        rows = await ctx.store._fetchall(
            "SELECT * FROM credentials WHERE task_id=? AND username=? AND password=?"
            " ORDER BY id ASC", (getattr(ctx, "task_id", ""), username, password))
        rows = [dict(r) for r in (rows or [])]
        # A credential row is the session for one login endpoint.  Real task
        # t_1a2cb2a88f1 used admin/123123 against phpMyAdmin (MySQL auth), which
        # failed and downgraded the already-verified main-app /login credential.
        # Only reuse a row whose stored login_url matches the current endpoint.
        if url:
            rows = [r for r in rows
                    if not str(credential_meta(r).get("login_url") or "").strip()
                    or _same_login_endpoint(str(credential_meta(r).get("login_url") or ""), url)]
        if portal:
            for r in rows:
                if str(credential_meta(r).get("portal") or "") == str(portal):
                    return r
            # 老数据可能还没有 portal：认领那条空白凭据（保持同一 credential id）。
            for r in rows:
                if not str(credential_meta(r).get("portal") or ""):
                    return r
            return None
        if rows:
            return rows[0]
    return None


def _memo(ctx: Any) -> dict:
    memo = getattr(ctx, "extra", None)
    if not isinstance(memo, dict):
        return {}
    tm = memo.setdefault("task_memo", {})
    return tm if isinstance(tm, dict) else {}


def _relogin_book(ctx: Any) -> dict:
    tm = _memo(ctx)
    if not isinstance(tm, dict):
        return {}
    book = tm.setdefault("_cred_relogin", {})
    return book if isinstance(book, dict) else {}


# --------------------------------------------------------------------- #
# applying a login outcome (identity_action + automatic re-login share this)
# --------------------------------------------------------------------- #
def _src_base(action: str, url: str, username: str, password: str, token: str,
              cookie: str, text: str, cookies: list[str], note: str) -> str:
    return (f"identity_action action={action} url={url} username={username} "
            f"password={password} token={token} cookie={cookie} response={text[:1500]} "
            f"set-cookie={' | '.join(str(c) for c in cookies)[:800]} note={note}")


def _normalise_cookies(cookies: Any) -> str:
    """['sid=abc; Path=/', ...] -> 'sid=abc' joined (one Cookie header pair per name)."""
    jar: dict[str, str] = {}
    for ck in cookies or []:
        s = str(ck or "").strip()
        if not s:
            continue
        for part in s.splitlines():
            first = part.split(";", 1)[0].strip()
            if "=" in first:
                k, v = first.split("=", 1)
                jar[k.strip()] = v.strip()
    return "; ".join(f"{k}={v}" for k, v in jar.items())


def _guess_login_fields(payload: Any, username: str, password: str) -> tuple[str, str, dict]:
    """Find which payload keys carry the account / password; return the rest."""
    if not isinstance(payload, dict):
        return "username", "password", {}
    u_keys = ("username", "loginName", "login_name", "userName", "user_name",
              "account", "email", "user", "name", "mobile", "phone")
    p_keys = ("password", "passwd", "pwd", "pass", "passWord", "secret")
    u_field, p_field = "", ""
    # 1) prefer conventional key names
    low = {str(k).lower(): k for k in payload}
    for k in u_keys:
        if k.lower() in low:
            u_field = low[k.lower()]
            break
    for k in p_keys:
        if k.lower() in low:
            p_field = low[k.lower()]
            break
    # 2) fall back to value matching
    if not u_field and username:
        for k, v in payload.items():
            if str(v) == str(username):
                u_field = str(k)
                break
    if not p_field and password:
        for k, v in payload.items():
            if str(v) == str(password):
                p_field = str(k)
                break
    if not u_field:
        u_field = "username"
    if not p_field:
        p_field = "password"
    extra = {str(k): v for k, v in payload.items() if str(k) not in (u_field, p_field)}
    return u_field, p_field, extra


async def record_identity_outcome(
    ctx: Any, *, action: str, url: str, method: str, kind: str,
    username: str, password: str, tokens: list[str], cookies: list[str],
    text: str, status: int, payload: Any = None, headers: dict | None = None,
    note: str = "", portal: str = "", credential_id: int = 0,
    token: str = "", cookie: str = "", protocol: str = "",
    timeout_s: float = 30.0, auto: bool = False, now: float | None = None,
) -> dict[str, Any]:
    """Persist a login/register/refresh result; login success updates the same row."""
    now = float(now if now is not None else time.time())
    act = str(action or "login").lower()
    status = int(status or 0)
    ok = 200 <= status < 400
    if ok and act == "login" and login_response_failed(text, status=status):
        # 200 登录页/“用户名或密码错误”不是成功登录；不能返回 ok=true 建“有效会话”。
        ok = False
    tokens = [str(t) for t in (tokens or []) if t]
    cookies = [str(c) for c in (cookies or []) if c]
    cookie_joined = _normalise_cookies(cookies)
    # payload_json 里常带 loginName/password/portal（调用方没重复传 username/password）：
    # 从真实发出的 payload 里认领账号口令，登录成功后自动重登才有 recipe 可用。
    if isinstance(payload, dict) and (not username or not password):
        _uf, _pf, _ = _guess_login_fields(payload, username, password)
        if not username and payload.get(_uf) not in (None, ""):
            username = str(payload.get(_uf))
        if not password and payload.get(_pf) not in (None, ""):
            password = str(payload.get(_pf))
    obj = None
    with contextlib.suppress(Exception):
        obj = json.loads(text)
    portal_hint = str(portal or "").strip()
    if not portal_hint and isinstance(payload, dict):
        portal_hint = str(_first_present(payload, ("portal", "tenant", "realm")) or "").strip()
    existing = await _find_existing(ctx, username=username, password=password,
                                    portal=portal_hint, credential_id=credential_id,
                                    url=url)

    if not ok:
        meta_delta = {"last_login_at": now, "last_login_status": status,
                      "last_login_error": text[:300],
                      "session_status": "candidate", "session_valid": False,
                      "status_reason": "login outcome: failed"}
        with contextlib.suppress(Exception):
            from datetime import datetime, timezone
            meta_delta["status_at"] = datetime.now(timezone.utc).isoformat()
        if status == 429:
            meta_delta["login_blocked_until"] = now + RELOGIN_429_COOLDOWN_S
        if existing:
            meta = credential_meta(existing)
            meta.update(meta_delta)
            if not meta.get("portal") and portal_hint:
                meta["portal"] = portal_hint
            await _update_row(ctx, int(existing["id"]), meta=meta)
            with contextlib.suppress(Exception):
                from qsight.core import credential_state as _cs
                await _cs.set_status(ctx.store, ctx.task_id, int(existing["id"]),
                                     "candidate", "login outcome: failed")
            return {"ok": False, "status": status, "credential_id": int(existing["id"]),
                    "created": False, "token_changed": False, "blocked": status == 429,
                    "meta": meta}
        if username and password:
            src = _src_base(act, url, username, password, token, cookie, text, cookies, note)
            meta = {
                "token_expires_at": 0.0, "token_issued_at": 0.0, "portal": portal_hint,
                "user_id": "", "roles": [], **meta_delta,
                "login_url": url, "login_method": str(method or "POST").upper(),
                "login_kind": str(kind or "json").lower(),
                "login_timeout_s": float(timeout_s or 30),
                "login_headers": dict(headers or {}),
            }
            u_field, p_field, extra = _guess_login_fields(payload, username, password)
            meta.update({"login_user_field": u_field, "login_pass_field": p_field,
                         "login_extra": extra})
            cid = await ctx.store.add_credential(
                ctx.task_id, label=f"{act}:{username or 'identity'}", username=username,
                password=password, endpoint=url,
                protocol=protocol or ("https" if url.startswith("https") else "http"),
                source=src, meta=meta, portal=portal_hint)
            with contextlib.suppress(Exception):
                from qsight.core import credential_state as _cs
                await _cs.set_status(ctx.store, ctx.task_id, int(cid),
                                     "candidate", "login outcome: failed")
            return {"ok": False, "status": status, "credential_id": int(cid),
                    "created": True, "token_changed": False, "blocked": status == 429,
                    "meta": meta}
        return {"ok": False, "status": status, "credential_id": 0, "created": False,
                "token_changed": False, "blocked": status == 429, "meta": {}}

    old_meta = credential_meta(existing) if existing else {}
    old_token = str((existing or {}).get("token") or "")
    old_cookie = str((existing or {}).get("cookie") or "")
    old_headers = _headers_json(existing) if existing else {}

    new_token = tokens[0] if tokens else ""
    if not new_token and existing:
        # Response gave no new token (cookie-only login / refresh without rotation).
        # Keep the current token only when it is not expired.
        new_token = old_token if old_token and not token_expired(existing, now) else ""
    new_cookie = cookie_joined or (cookie if cookie else (old_cookie if existing else ""))
    if not new_cookie and existing:
        new_cookie = old_cookie

    ident = extract_identity(obj, text, token=new_token, now=now, portal=portal_hint)
    if not ident.get("portal"):
        ident["portal"] = str(old_meta.get("portal") or "")
    if not ident.get("user_id"):
        ident["user_id"] = str(old_meta.get("user_id") or "")
    if not ident.get("roles"):
        ident["roles"] = list(old_meta.get("roles") or [])
    if not ident.get("username"):
        ident["username"] = username or str((existing or {}).get("username") or "")

    token_changed = bool(new_token and new_token != old_token) or (not old_token and bool(new_token))
    exp = float(ident.get("token_expires_at") or 0.0)
    issued = float(ident.get("token_issued_at") or now)
    if existing and not token_changed:
        # Same token: don't wipe a known expiry just because a refresh response omitted it.
        if not exp:
            exp = float(old_meta.get("token_expires_at") or 0.0)
        if not tokens and old_meta.get("token_issued_at"):
            issued = float(old_meta.get("token_issued_at") or 0.0)
    if token_changed and not exp:
        exp = 0.0

    meta = dict(old_meta)
    meta.update(ident)
    meta.update({
        "token_expires_at": exp, "token_issued_at": issued,
        "last_login_at": now, "last_login_status": status,
        "login_url": url, "login_method": str(method or "POST").upper(),
        "login_kind": str(kind or "json").lower(),
        "login_timeout_s": float(timeout_s or 30),
        "login_headers": dict(headers or {}),
    })
    meta.pop("login_blocked_until", None)
    meta.pop("last_login_error", None)
    u_field, p_field, extra = _guess_login_fields(payload, username, password)
    if isinstance(payload, dict):
        meta.update({"login_user_field": u_field, "login_pass_field": p_field,
                     "login_extra": extra})
    elif old_meta.get("login_user_field") and not username:
        # refresh/custom without payload keeps previous recipe
        pass

    new_headers = dict(old_headers)
    if token_changed and old_token:
        for k, v in list(new_headers.items()):
            sv = str(v)
            if sv == old_token or sv == _token_header(old_token):
                new_headers[k] = new_token if sv == old_token else _token_header(new_token)
    if token_changed:
        meta["last_token_refreshed_at"] = now
        if auto:
            meta["relogin_count"] = int(meta.get("relogin_count") or 0) + 1
            meta["last_autologin_token_hash"] = token_hash(new_token)
    if not auto:
        # 显式重新登录开了一个新会话周期：允许之后再次自动重登一次。
        meta["last_autologin_token_hash"] = ""
    if credential_id and existing and int(existing["id"]) != int(credential_id):
        # explicit credential_id always wins
        pass

    src_line = _src_base(act, url, username, password, new_token, new_cookie,
                         text, cookies, note)
    if existing:
        cid = int(existing["id"])
        old_src = str(existing.get("source") or "")
        new_src = (old_src + "\n--- login@%.0f ---\n" % now + src_line)[-4000:] if old_src else src_line
        await _update_row(
            ctx, cid, username=username or existing.get("username") or "",
            password=password or existing.get("password") or "",
            token=new_token, cookie=new_cookie, headers=new_headers,
            endpoint=url, protocol=protocol or existing.get("protocol") or "",
            source=new_src, meta=meta)
        created = False
    else:
        src_full = (src_line + (f" cookie={cookie}" if cookie else ""))
        cid = await ctx.store.add_credential(
            ctx.task_id, label=f"{act}:{username or 'identity'}", username=username,
            password=password, token=new_token, cookie=new_cookie, headers=new_headers,
            endpoint=url, protocol=protocol or ("https" if url.startswith("https") else "http"),
            source=src_full[:4000], meta=meta)
        cid = int(cid)
        created = True
    with contextlib.suppress(Exception):
        book = _relogin_book(ctx)
        if str(cid) in book:
            book[str(cid)]["ok"] = True
            book[str(cid)]["at"] = now
    return {"ok": True, "status": status, "credential_id": cid, "created": created,
            "token_changed": token_changed, "meta": meta, "token": new_token,
            "cookie": new_cookie}


async def _update_row(ctx: Any, cid: int, **fields: Any) -> None:
    """Update a credential row; supports both repo helper and older/fake stores."""
    upd = getattr(ctx.store, "update_credential", None)
    if callable(upd):
        args = {k: v for k, v in fields.items() if k in (
            "username", "password", "token", "cookie", "headers", "endpoint",
            "protocol", "source", "meta", "portal", "user_id", "roles",
            "token_expires_at", "token_issued_at")}
        if "meta" in args:
            meta = dict(args["meta"] or {})
            args.setdefault("token_expires_at", meta.get("token_expires_at") or 0)
            args.setdefault("token_issued_at", meta.get("token_issued_at") or 0)
            args.setdefault("portal", str(meta.get("portal") or ""))
            args.setdefault("user_id", str(meta.get("user_id") or ""))
            args.setdefault("roles", meta.get("roles") or [])
        await upd(int(cid), **args)
        return
    from datetime import datetime, timezone

    sets, vals = [], []
    fields = dict(fields)
    meta = fields.pop("meta", None)
    if isinstance(meta, dict):
        fields.setdefault("token_expires_at", float(meta.get("token_expires_at") or 0))
        fields.setdefault("token_issued_at", float(meta.get("token_issued_at") or 0))
        fields.setdefault("portal", str(meta.get("portal") or ""))
        fields.setdefault("user_id", str(meta.get("user_id") or ""))
        fields.setdefault("roles", json.dumps(meta.get("roles") or [], ensure_ascii=False))
        fields["meta"] = json.dumps(meta, ensure_ascii=False, default=str)
    for k, v in fields.items():
        if k in ("headers", "roles") and isinstance(v, (dict, list)):
            v = json.dumps(v, ensure_ascii=False)
        sets.append(f"{k}=?")
        vals.append(v)
    sets.append("updated_at=?")
    vals.append(datetime.now(timezone.utc).isoformat())
    vals.append(int(cid))
    await ctx.store._exec(f"UPDATE credentials SET {', '.join(sets)} WHERE id=?", tuple(vals))


# --------------------------------------------------------------------- #
# automatic re-login (same portal / same request shape), bounded to one try
# --------------------------------------------------------------------- #
def _can_relogin(row: Any) -> tuple[bool, str]:
    d = _as_row(row)
    meta = credential_meta(d)
    if not str(d.get("username") or "") or not str(d.get("password") or ""):
        return False, "凭据没有保存 username/password"
    if not str(meta.get("login_url") or ""):
        return False, "凭据没有保存 login_url（需由 identity_action 登录创建）"
    return True, ""


async def relogin(ctx: Any, credential_id: int, *, reason: str = "",
                  now: float | None = None, force: bool = False) -> dict[str, Any]:
    """Re-login using the saved recipe, update the SAME credential (one attempt)."""
    now = float(now if now is not None else time.time())
    cid = int(credential_id or 0)
    row = await _load(ctx, cid)
    base = {"ok": False, "attempted": False, "credential_id": cid, "relogin": False,
            "token_changed": False, "status": 0, "reason": reason}
    if not row:
        return {**base, "error": f"凭据 #{cid} 不存在或不属于本任务"}
    ok_cfg, why = _can_relogin(row)
    if not ok_cfg:
        return {**base, "skipped": True, "error": why}
    meta = credential_meta(row)
    if not force and now < float(meta.get("login_blocked_until") or 0):
        return {**base, "skipped": True, "blocked": True,
                "error": "账号已被 429 锁定，冷却中；不要继续重试登录"}
    book = _relogin_book(ctx)
    last = book.get(str(cid)) if isinstance(book, dict) else None
    if not force and isinstance(last, dict) and not last.get("ok"):
        cooldown = RELOGIN_COOLDOWN_S
        with contextlib.suppress(Exception):
            if int(last.get("status") or 0) == 429:
                cooldown = RELOGIN_429_COOLDOWN_S
            if now - float(last.get("at") or 0) < cooldown:
                return {**base, "skipped": True,
                        "error": f"自动重登冷却中（上次 status={last.get('status')}）"}
    username = str(row.get("username") or "")
    password = str(row.get("password") or "")
    login_url = str(meta.get("login_url") or "")
    method = str(meta.get("login_method") or "POST").upper()
    kind = str(meta.get("login_kind") or "json").lower()
    u_field = str(meta.get("login_user_field") or "username")
    p_field = str(meta.get("login_pass_field") or "password")
    extra = meta.get("login_extra") if isinstance(meta.get("login_extra"), dict) else {}
    payload: dict[str, Any] = dict(extra or {})
    if meta.get("portal") and not any(str(k).lower() in ("portal", "tenant", "realm")
                                      for k in payload):
        payload["portal"] = meta.get("portal")
    payload[u_field] = username
    payload[p_field] = password
    h = {str(k): str(v) for k, v in (meta.get("login_headers") or {}).items()
         if str(k).lower() not in ("authorization", "cookie")} if isinstance(
             meta.get("login_headers"), dict) else {}
    timeout = float(meta.get("login_timeout_s") or 30.0)
    try:
        from qsight.core.capability_tools import _http_full

        r = await _http_full(ctx, method, login_url, headers=h,
                             json_body=payload if kind != "form" else None,
                             form=payload if kind == "form" else None,
                             timeout=timeout)
    except Exception as exc:                                   # noqa: BLE001
        r = {"ok": False, "error": f"{type(exc).__name__}: {exc}", "status": 0, "text": "",
             "set_cookies": []}
    attempted = {**base, "attempted": True}
    if not r.get("ok"):
        book[str(cid)] = {"ok": False, "at": now, "status": int(r.get("status") or 0),
                          "error": str(r.get("error") or "")[:200]}
        await _mark_login_failure(ctx, row, 0, str(r.get("error") or ""), now)
        return {**attempted, "error": str(r.get("error") or "login request failed")}
    text = str(r.get("text") or "")
    status = int(r.get("status") or 0)
    obj = None
    with contextlib.suppress(Exception):
        obj = json.loads(text)
    from qsight.core.capability_tools import _tokens_in

    tokens = _tokens_in(obj)
    cookies = list(r.get("set_cookies") or [])
    if not (200 <= status < 400):
        book[str(cid)] = {"ok": False, "at": now, "status": status,
                          "error": text[:160]}
        await _mark_login_failure(ctx, row, status, text[:300], now)
        return {**attempted, "status": status, "error": f"重登失败 HTTP {status}",
                "blocked": status == 429}
    res = await record_identity_outcome(
        ctx, action="login", url=login_url, method=method, kind=kind,
        username=username, password=password, tokens=tokens, cookies=cookies,
        text=text, status=status, payload=payload, headers=h, note=f"auto-relogin:{reason}",
        portal=str(meta.get("portal") or ""), credential_id=cid, timeout_s=timeout,
        auto=True, now=now)
    book[str(cid)] = {"ok": True, "at": now, "status": status}
    return {**attempted, **res, "relogin": True,
            "token_changed": bool(res.get("token_changed"))}


async def _mark_login_failure(ctx: Any, row: dict, status: int, error: str,
                              now: float) -> None:
    meta = credential_meta(row)
    meta["last_login_at"] = now
    meta["last_login_status"] = int(status)
    meta["last_login_error"] = str(error)[:300]
    if status == 429:
        meta["login_blocked_until"] = now + RELOGIN_429_COOLDOWN_S
    with contextlib.suppress(Exception):
        await _update_row(ctx, int(row["id"]), meta=meta)


def can_auto_relogin(row: Any) -> bool:
    return _can_relogin(row)[0]


async def preflight(ctx: Any, credential_id: int, *, url: str = "",
                    now: float | None = None) -> dict[str, Any]:
    """Before an explicit-credential request: if the token is expired, refresh once."""
    now = float(now if now is not None else time.time())
    cid = int(credential_id or 0)
    res: dict[str, Any] = {"credential_id": cid, "ok": True, "refreshed": False,
                           "note": "", "token_hash": "", "token_state": "none"}
    row = await _load(ctx, cid)
    if not row:
        res.update({"ok": False, "error": f"凭据 #{cid} 不存在或不属于本任务"})
        return res
    if token_expired(row, now):
        can, why = _can_relogin(row)
        if can:
            lg = await relogin(ctx, cid, reason="token_expired", now=now)
            res["relogin"] = lg
            if lg.get("ok"):
                res["refreshed"] = True
                row = await _load(ctx, cid) or row
                res["note"] = (f"[认证] 凭据 #{cid} 的 token 已过期 → 已用保存的账号"
                               f"自动重登 1 次（portal={credential_meta(row).get('portal') or '-'}）并换成新 token。")
            else:
                res["note"] = (f"[认证] 凭据 #{cid} 的 token 已过期，自动重登未成功（"
                               f"{lg.get('error') or '未知原因'}）；未发送过期 token。")
        else:
            res["note"] = f"[认证] 凭据 #{cid} 的 token 已过期（{why}）；未发送过期 token。"
        row = await _load(ctx, cid) or row
    res["token_state"] = token_state(row, now)
    res["token_hash"] = token_hash(row.get("token"))
    res["row"] = row
    return res


async def handle_401(ctx: Any, credential_id: int, *, body_text: str = "",
                     now: float | None = None) -> dict[str, Any]:
    """On a 401 with a token credential: re-login ONCE and report whether to replay."""
    now = float(now if now is not None else time.time())
    cid = int(credential_id or 0)
    base = {"ok": False, "attempted": False, "relogin": False, "status": 0,
            "credential_id": cid, "token_changed": False}
    row = await _load(ctx, cid)
    if not row:
        return {**base, "error": f"凭据 #{cid} 不存在或不属于本任务"}
    if not row.get("token"):
        return {**base, "skipped": True, "reason": "no_token",
                "error": "凭据没有 token（401 不是过期 token 场景）"}
    meta = credential_meta(row)
    cur_hash = token_hash(row.get("token"))
    if str(meta.get("last_autologin_token_hash") or "") == cur_hash:
        return {**base, "skipped": True, "reason": "already_relogged_this_token",
                "error": "当前 token 已经自动重登过一次且仍 401 → 判定为权限/接口拒绝"}
    can, why = _can_relogin(row)
    if not can:
        expired = token_expired(row, now)
        return {**base, "skipped": True, "reason": "no_login_recipe", "expired": expired,
                "error": f"{why}；无法自动重登"}
    lg = await relogin(ctx, cid, reason="http_401", now=now)
    if lg.get("ok"):
        return {**base, **lg, "ok": True, "relogin": True}
    return {**base, **lg, "ok": False, "relogin": False}


# --------------------------------------------------------------------- #
# login -> authenticated replay helper
# --------------------------------------------------------------------- #
async def replay_authenticated_probe(ctx: Any, credential_id: int, urls: list[str],
                                     *, method: str = "GET", timeout_s: float = 20.0,
                                     relogin_on_expired: bool = True,
                                     now: float | None = None) -> dict[str, Any]:
    """Immediately replay small authenticated probes with the credential's current token.

    At most ``MAX_PROBES`` URLs; at most ONE automatic re-login for the whole call.
    Exchanges are written to the traffic table so the model can cite them.
    """
    now = float(now if now is not None else time.time())
    cid = int(credential_id or 0)
    row = await _load(ctx, cid)
    out: dict[str, Any] = {"credential_id": cid, "ok": False, "probes": [],
                           "relogin": False, "error": ""}
    if not row:
        out["error"] = f"凭据 #{cid} 不存在或不属于本任务"
        return out
    urls2 = [str(u).strip() for u in (urls or []) if str(u).strip()][:MAX_PROBES]
    if not urls2:
        out["error"] = "没有探测 URL"
        return out
    relogged = False

    async def _maybe_refresh(reason: str) -> bool:
        nonlocal relogged, row
        if relogged or not relogin_on_expired:
            return False
        lg = await relogin(ctx, cid, reason=reason, now=now)
        if lg.get("ok"):
            relogged = True
            out["relogin"] = True
            row = await _load(ctx, cid) or row
            return True
        out["relogin_error"] = lg.get("error") or ""
        return False

    if token_expired(row, now):
        await _maybe_refresh("probe_token_expired")
        row = await _load(ctx, cid) or row
        if token_expired(row, now):
            out["error"] = "token 已过期且自动重登未成功；未发送过期 token"
    from qsight.core.capability_tools import _http_one

    for url in urls2:
        headers = headers_for_credential(row, now=now)
        sent_auth = bool(headers.get("Authorization") or headers.get("Cookie"))
        try:
            r = await _http_one(ctx, method, url, headers=headers,
                                timeout=float(timeout_s or 20))
        except Exception as exc:                               # noqa: BLE001
            r = {"ok": False, "error": f"{type(exc).__name__}: {exc}", "status": 0}
        if int(r.get("status") or 0) == 401 and row.get("token") and not relogged:
            if await _maybe_refresh("probe_401"):
                row = await _load(ctx, cid) or row
                headers = headers_for_credential(row, now=now)
                sent_auth = bool(headers.get("Authorization") or headers.get("Cookie"))
                try:
                    r = await _http_one(ctx, method, url, headers=headers,
                                        timeout=float(timeout_s or 20))
                except Exception as exc:                       # noqa: BLE001
                    r = {"ok": False, "error": f"{type(exc).__name__}: {exc}", "status": 0}
        with contextlib.suppress(Exception):
            await ctx.store.add_exchange(
                task_id=ctx.task_id, intent_id=int(getattr(ctx, "intent_id", 0) or 0),
                method=str(method or "GET").upper(), url=url,
                status=int(r.get("status") or 0), req_body="",
                resp_body=str(r.get("body") or r.get("error") or ""),
                req_headers="\n".join(f"{k}: {v}" for k, v in headers.items()),
                resp_headers="\n".join(f"{k}: {v}" for k, v in (r.get("headers") or {}).items()))
        out["probes"].append({
            "url": url, "method": str(method or "GET").upper(), "ok": bool(r.get("ok")),
            "status": int(r.get("status") or 0), "len": r.get("len"),
            "ms": r.get("ms"), "error": r.get("error") or "",
            "authenticated": sent_auth,
            "body_preview": str(r.get("body") or r.get("error") or "")[:300],
        })
    st = [p["status"] for p in out["probes"]]
    out["ok"] = any(200 <= int(s or 0) < 400 for s in st)
    out["statuses"] = st
    if out["ok"]:
        out["summary"] = (f"登录后用新 token 立即重放 {len(out['probes'])} 个探测："
                          f"{', '.join(str(s) for s in st)}"
                          + ("（期间自动重登 1 次）" if relogged else ""))
    else:
        out["summary"] = ("登录后认证探测全部失败："
                          f"{', '.join(str(s) for s in st) or out.get('error', '')}")
    return out


# alias used by callers/tests
auth_replay = replay_authenticated_probe
