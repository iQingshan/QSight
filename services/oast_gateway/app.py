"""FastAPI application for the standalone QSight OAST gateway.

The gateway is an independently deployed, public-facing callback collector.  The
main QSight application only calls it outbound (management API with a single
API key); it never needs to expose its own HTTP port to the internet.

Endpoints
---------
Public (no API key)::

    GET  /healthz
    GET  /oast/preflight
    *    /o/{token}          (GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS)
    *    /oast/{token}       (GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS)

Management API (``Authorization: Bearer <key>`` or ``X-API-Key: <key>``)::

    POST   /api/v1/tokens
    GET    /api/v1/tokens/{token}/events?after_id=0&limit=200
    GET    /api/v1/events?after_id=0&limit=200
    DELETE /api/v1/tokens/{token}
    GET    /api/v1/me

No CORS middleware is installed on purpose: browsers do not need to call the
management API, and callback URLs are not meant to be read cross-origin.
``Authorization`` / ``X-API-Key`` headers are never stored with events.
"""

from __future__ import annotations

import base64
import hmac
import json
import logging
import os
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator
from starlette.concurrency import run_in_threadpool

from .store import (
    BODY_READ_LIMIT,
    BODY_STORE_LIMIT,
    DEFAULT_EXPIRED_GRACE_S,
    DEFAULT_MAX_EVENTS,
    DEFAULT_MAX_TOKENS,
    DEFAULT_TOKEN_TTL_S,
    MAX_TOKEN_TTL_S,
    METHOD_LIMIT,
    PATH_LIMIT,
    UA_LIMIT,
    OASTStore,
    TokenLimitReached,
    iso_utc,
)

logger = logging.getLogger(__name__)

#: Fixed marker returned by ``/oast/preflight`` and ``/api/v1/me``.  The main
#: QSight app uses it to tell "our gateway" apart from a proxy that happens to
#: answer 200.  Must stay in sync with ``qsight.core.oast.PREFLIGHT_MARK``.
PREFLIGHT_MARK = "qsight-oast"

#: 1x1 transparent GIF (42 bytes).  Returned for every recorded callback.
PIXEL_GIF = base64.b64decode("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7")

#: HTTP methods accepted on callback URLs (targets may use any of them).
CALLBACK_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]

#: Limits for the management API query string.
MAX_PAGE_LIMIT = 500

#: Default SQLite location for local runs (containers override it via env).
DEFAULT_DB_PATH = "data/oast_gateway.sqlite3"

#: Environment variable names (documented in deploy/oast-gateway/.env.example).
ENV_API_KEY = "OAST_GATEWAY_API_KEY"
ENV_PUBLIC_BASE_URL = "OAST_GATEWAY_PUBLIC_BASE_URL"
ENV_DB_PATH = "OAST_GATEWAY_DB_PATH"
ENV_TOKEN_TTL_S = "OAST_GATEWAY_TOKEN_TTL_S"
ENV_MAX_TTL_S = "OAST_GATEWAY_MAX_TTL_S"
ENV_MAX_TOKENS = "OAST_GATEWAY_MAX_TOKENS"
ENV_MAX_EVENTS = "OAST_GATEWAY_MAX_EVENTS"
ENV_EXPIRED_GRACE_S = "OAST_GATEWAY_EXPIRED_GRACE_S"

_GIF_HEADERS = {
    "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
    "Pragma": "no-cache",
    "Expires": "0",
    "X-Content-Type-Options": "nosniff",
}
_JSON_NO_STORE = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}


@dataclass(frozen=True)
class GatewayConfig:
    """Resolved runtime configuration (safe to introspect; never log the key)."""

    api_key: str | None
    public_base_url: str
    db_path: str
    default_ttl_s: int
    max_ttl_s: int
    max_tokens: int
    max_events: int
    expired_grace_s: int
    body_read_limit: int
    body_store_limit: int
    path_limit: int
    ua_limit: int
    method_limit: int

    @property
    def key_configured(self) -> bool:
        return bool(self.api_key)

    @property
    def public_base_configured(self) -> bool:
        return bool(self.public_base_url)


# --------------------------------------------------------------------------- env
def _env_int(name: str, default: int, *, minimum: int | None = None, maximum: int | None = None) -> int:
    raw = os.environ.get(name)
    if raw is None or not str(raw).strip():
        value = int(default)
    else:
        try:
            value = int(str(raw).strip())
        except ValueError as exc:
            raise ValueError(f"{name} must be an integer, got {raw!r}") from exc
    if minimum is not None and value < minimum:
        raise ValueError(f"{name} must be >= {minimum}, got {value}")
    if maximum is not None and value > maximum:
        raise ValueError(f"{name} must be <= {maximum}, got {value}")
    return value


def _int_setting(
    explicit: int | None,
    env_name: str,
    default: int,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    if explicit is None:
        return _env_int(env_name, default, minimum=minimum, maximum=maximum)
    try:
        value = int(explicit)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{env_name} must be an integer, got {explicit!r}") from exc
    if minimum is not None and value < minimum:
        raise ValueError(f"{env_name} must be >= {minimum}, got {value}")
    if maximum is not None and value > maximum:
        raise ValueError(f"{env_name} must be <= {maximum}, got {value}")
    return value


def _resolve_api_key(explicit: str | None) -> str | None:
    """Resolve the single gateway API key.

    ``None`` falls back to the environment; an explicit empty string means
    "unconfigured" (it intentionally does *not* fall back to the env).  An
    empty/whitespace-only result leaves the app fail-closed.
    """
    raw = os.environ.get(ENV_API_KEY, "") if explicit is None else explicit
    key = str(raw or "").strip()
    return key or None


def _resolve_db_path(explicit: str | os.PathLike[str] | None) -> str:
    if explicit is None:
        raw = os.environ.get(ENV_DB_PATH, "")
        path = str(raw).strip() if str(raw).strip() else DEFAULT_DB_PATH
    else:
        path = str(explicit)
    if not path or path == ":memory:":
        raise ValueError("OAST_GATEWAY_DB_PATH must be a filesystem path (in-memory SQLite is not supported)")
    return path


def _resolve_public_base_url(explicit: str | None) -> str:
    """Resolve and validate the externally reachable origin.

    Missing/empty is allowed for local development only: request URLs are then
    built from the incoming ``Host`` header (which is why production must set
    ``OAST_GATEWAY_PUBLIC_BASE_URL``).  A configured value must be a bare
    ``http(s)://host[:port]`` origin: no path, query, fragment or credentials.
    """
    raw = os.environ.get(ENV_PUBLIC_BASE_URL, "") if explicit is None else explicit
    value = str(raw or "").strip()
    if not value:
        return ""
    value = value.rstrip("/")
    parts = urlsplit(value)
    if (
        parts.scheme not in ("http", "https")
        or not parts.netloc
        or parts.path not in ("", "/")
        or parts.query
        or parts.fragment
        or parts.username
        or parts.password
        or any(ch.isspace() for ch in value)
    ):
        raise ValueError(
            f"{ENV_PUBLIC_BASE_URL} must be an origin such as https://oast.example.com "
            f"(no path/query/fragment/credentials), got {value!r}"
        )
    return f"{parts.scheme}://{parts.netloc}"


# -------------------------------------------------------------------------- body
async def _read_body_limited(request: Request, limit: int) -> bytes:
    """Read at most ``limit`` bytes of the request body (never more)."""
    if limit <= 0:
        return b""
    chunks: list[bytes] = []
    remaining = limit
    try:
        async for chunk in request.stream():
            if not chunk:
                continue
            if len(chunk) >= remaining:
                chunks.append(chunk[:remaining])
                remaining = 0
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    except Exception:  # noqa: BLE001 - client aborted / malformed body: keep what arrived
        logger.debug("callback body read interrupted; recording partial body")
    return b"".join(chunks)


def _gif_response(method: str) -> Response:
    headers = dict(_GIF_HEADERS)
    headers["Content-Length"] = str(len(PIXEL_GIF))
    # HEAD must not carry a body, but advertises the same length as GET.
    content = b"" if method == "HEAD" else PIXEL_GIF
    return Response(content=content, media_type="image/gif", headers=headers)


async def _send_json(
    send: Any,
    status: int,
    payload: dict[str, Any],
    extra_headers: list[tuple[bytes, bytes]] | None = None,
) -> None:
    """Send a minimal JSON response directly from ASGI middleware."""
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers: list[tuple[bytes, bytes]] = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode("ascii")),
        (b"cache-control", b"no-store"),
        (b"x-content-type-options", b"nosniff"),
    ]
    if extra_headers:
        headers.extend(extra_headers)
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body, "more_body": False})


class ApiKeyGate:
    """Pure-ASGI authentication gate for ``/api/*``.

    The gate runs *before* routing and request-body parsing, so every
    management API request -- including unknown ``/api/...`` paths and
    malformed JSON bodies -- is authenticated first: 503 when no key is
    configured (fail-closed) and 401 on every auth failure.  Requests outside
    ``/api/`` (callbacks, preflight, healthz) pass through untouched; the gate
    never reads or rewraps the request body, so the callback streaming read
    limit is unaffected.
    """

    def __init__(self, app: Any, config: GatewayConfig) -> None:
        self.app = app
        self.config = config

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope.get("type") != "http" or not str(scope.get("path", "")).startswith("/api/"):
            await self.app(scope, receive, send)
            return

        if not self.config.api_key:
            await _send_json(send, 503, {"detail": "gateway api key is not configured"})
            return

        candidates: list[str] = []
        for raw_name, raw_value in scope.get("headers", []):
            name = raw_name.lower()
            if name == b"authorization":
                text = raw_value.decode("latin-1").strip()
                scheme, _, credential = text.partition(" ")
                if scheme.lower() == "bearer" and credential.strip():
                    candidates.append(credential.strip())
            elif name == b"x-api-key":
                text = raw_value.decode("latin-1").strip()
                if text:
                    candidates.append(text)
        expected = self.config.api_key.encode("utf-8")
        matched = False
        # Compare every candidate (no early exit) with constant-time comparison.
        for candidate in candidates:
            if hmac.compare_digest(candidate.encode("utf-8"), expected):
                matched = True
        if not matched:
            await _send_json(
                send,
                401,
                {"detail": "unauthorized"},
                extra_headers=[(b"www-authenticate", b"Bearer")],
            )
            return

        async def send_with_security_headers(message: dict[str, Any]) -> None:
            if message.get("type") == "http.response.start":
                headers = list(message.get("headers", []))
                present = {name.lower() for name, _ in headers}
                if b"cache-control" not in present:
                    headers.append((b"cache-control", b"no-store"))
                if b"x-content-type-options" not in present:
                    headers.append((b"x-content-type-options", b"nosniff"))
                message["headers"] = headers
            await send(message)

        await self.app(scope, receive, send_with_security_headers)


# ------------------------------------------------------------------------- models
class TokenCreateRequest(BaseModel):
    """Body of ``POST /api/v1/tokens``; every field is optional."""

    model_config = ConfigDict(extra="ignore")

    task_id: str | int | None = None
    intent_id: str | int | None = None
    label: str | None = Field(default=None, max_length=200)
    ttl_s: int | None = None

    @field_validator("task_id", "intent_id")
    @classmethod
    def _bounded_ref(cls, value: str | int | None) -> str | int | None:
        if isinstance(value, str) and len(value) > 128:
            raise ValueError("must be at most 128 characters")
        return value


# ---------------------------------------------------------------------- app factory
def create_app(
    api_key: str | None = None,
    public_base_url: str | None = None,
    db_path: str | os.PathLike[str] | None = None,
    *,
    clock: Callable[[], float] | None = None,
    default_ttl_s: int | None = None,
    max_ttl_s: int | None = None,
    max_tokens: int | None = None,
    max_events: int | None = None,
    expired_grace_s: int | None = None,
    body_read_limit: int = BODY_READ_LIMIT,
    body_store_limit: int = BODY_STORE_LIMIT,
    path_limit: int = PATH_LIMIT,
    ua_limit: int = UA_LIMIT,
    method_limit: int = METHOD_LIMIT,
    purge_on_start: bool = True,
) -> FastAPI:
    """Build the gateway app.

    Parameters mirror the environment variables; explicit arguments win over
    the environment.  ``api_key`` / ``public_base_url`` default to ``None``,
    meaning "read env".  An explicitly empty ``api_key`` keeps the app
    fail-closed even if the environment has a key.

    If the key is missing the app is still constructible (for tests and
    introspection) but every management API request fails with 503 and the
    ASGI lifespan refuses to start, so a misconfigured deployment can never
    serve its management API with an empty key.
    """
    resolved_max_ttl = _int_setting(max_ttl_s, ENV_MAX_TTL_S, MAX_TOKEN_TTL_S, minimum=1, maximum=MAX_TOKEN_TTL_S)
    resolved_default_ttl = _int_setting(
        default_ttl_s, ENV_TOKEN_TTL_S, DEFAULT_TOKEN_TTL_S, minimum=1, maximum=resolved_max_ttl
    )
    config = GatewayConfig(
        api_key=_resolve_api_key(api_key),
        public_base_url=_resolve_public_base_url(public_base_url),
        db_path=_resolve_db_path(db_path),
        default_ttl_s=resolved_default_ttl,
        max_ttl_s=resolved_max_ttl,
        max_tokens=_int_setting(max_tokens, ENV_MAX_TOKENS, DEFAULT_MAX_TOKENS, minimum=1),
        max_events=_int_setting(max_events, ENV_MAX_EVENTS, DEFAULT_MAX_EVENTS, minimum=1),
        expired_grace_s=_int_setting(expired_grace_s, ENV_EXPIRED_GRACE_S, DEFAULT_EXPIRED_GRACE_S, minimum=0),
        body_read_limit=max(1, int(body_read_limit)),
        body_store_limit=max(1, int(body_store_limit)),
        path_limit=max(1, int(path_limit)),
        ua_limit=max(0, int(ua_limit)),
        method_limit=max(1, int(method_limit)),
    )

    store = OASTStore(
        config.db_path,
        clock=clock,
        default_ttl_s=config.default_ttl_s,
        max_ttl_s=config.max_ttl_s,
        max_tokens=config.max_tokens,
        max_events=config.max_events,
        expired_grace_s=config.expired_grace_s,
    )
    store.init()
    if purge_on_start:
        # Routine startup cleanup: only tokens expired for more than the grace
        # period are removed, so recent events survive a restart.
        store.purge_expired()

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if not config.key_configured:
            raise RuntimeError(
                f"{ENV_API_KEY} is not configured; refusing to start the OAST gateway. "
                "Set it in the environment (see deploy/oast-gateway/.env.example)."
            )
        store.purge_expired()
        logger.info(
            "OAST gateway started: db=%s public_base=%s",
            config.db_path,
            config.public_base_url or "<unset: request-Host fallback, dev only>",
        )
        yield

    app = FastAPI(
        title="QSight OAST Gateway",
        version="0.1.0",
        docs_url=None,  # do not expose API docs / schema publicly
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
        redirect_slashes=False,
    )
    app.state.gateway_config = config
    app.state.gateway_store = store
    # Single API-key auth for every /api/* request, enforced before routing and
    # body parsing (see ApiKeyGate).  No CORS middleware is installed.
    app.add_middleware(ApiKeyGate, config=config)

    # ------------------------------------------------------------- helpers
    def public_base(request: Request) -> str:
        """Configured public origin, or the request's base URL for local dev only."""
        if config.public_base_url:
            return config.public_base_url
        return str(request.base_url).rstrip("/")

    # ---------------------------------------------------------- public: meta
    @app.get("/healthz")
    async def healthz() -> JSONResponse:
        return JSONResponse({"ok": True}, headers={"Cache-Control": "no-store"})

    @app.get("/oast/preflight")
    async def preflight(request: Request) -> JSONResponse:
        """Unauthenticated liveness marker used by the main app's connection test.

        Registered *before* the ``/oast/{token}`` callback route so it is never
        captured as a token.
        """
        return JSONResponse(
            {
                "ok": True,
                "mark": PREFLIGHT_MARK,
                "base": public_base(request),
                "configured": config.public_base_configured,
            },
            headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
        )

    # ------------------------------------------------------- public: callback
    @app.api_route("/o/{token}", methods=CALLBACK_METHODS, include_in_schema=False)
    @app.api_route("/oast/{token}", methods=CALLBACK_METHODS, include_in_schema=False)
    async def collect(token: str, request: Request) -> Response:
        """Record a callback hit and answer with a 1x1 GIF.

        Unknown / malformed tokens are 404, expired tokens are 410; neither is
        recorded.  Callback requests are unauthenticated by design (the token
        in the URL is the capability) and no request headers other than
        ``User-Agent`` are stored.
        """
        method = str(request.method or "").upper()[: config.method_limit]
        ua = (request.headers.get("user-agent") or "")[: config.ua_limit]
        raw_path = str(request.url.path or "")
        query = str(request.url.query or "")
        path = (f"{raw_path}?{query}" if query else raw_path)[: config.path_limit]
        raw_body = await _read_body_limited(request, config.body_read_limit)
        body = raw_body.decode("utf-8", "replace")[: config.body_store_limit]

        outcome = await run_in_threadpool(
            store.record_event, token, method=method, path=path, ua=ua, body=body
        )
        if outcome == "unknown":
            return JSONResponse(
                {"detail": "token not found"}, status_code=404, headers=dict(_JSON_NO_STORE)
            )
        if outcome == "expired":
            return JSONResponse(
                {"detail": "token expired"}, status_code=410, headers=dict(_JSON_NO_STORE)
            )
        return _gif_response(method)

    # --------------------------------------------------------------- API: me
    @app.get("/api/v1/me")
    async def me(request: Request) -> dict[str, Any]:
        return {
            "ok": True,
            "mark": PREFLIGHT_MARK,
            "public_base": public_base(request),
            "time": iso_utc(store.now()),
            "configured": config.public_base_configured,
        }

    # ----------------------------------------------------------- API: tokens
    @app.post("/api/v1/tokens")
    async def create_token(
        body: TokenCreateRequest,
        request: Request,
    ) -> dict[str, Any]:
        if body.ttl_s is not None and not (1 <= body.ttl_s <= config.max_ttl_s):
            raise HTTPException(
                status_code=422,
                detail=f"ttl_s must be between 1 and {config.max_ttl_s}",
                headers={"Cache-Control": "no-store"},
            )
        try:
            record = await run_in_threadpool(
                store.create_token,
                task_id=body.task_id,
                intent_id=body.intent_id,
                label=body.label or "",
                ttl_s=body.ttl_s,
            )
        except TokenLimitReached as exc:
            raise HTTPException(
                status_code=429,
                detail="token limit reached",
                headers={"Cache-Control": "no-store"},
            ) from exc
        token = record["token"]
        return {
            "ok": True,
            "token": token,
            "url": f"{public_base(request)}/oast/{token}",
            "expires_at": iso_utc(record["expires_at"]),
            "created_at": iso_utc(record["created_at"]),
            "ttl_s": record["ttl_s"],
            "task_id": record["task_id"],
            "intent_id": record["intent_id"],
            "label": record["label"],
        }

    @app.get("/api/v1/tokens/{token}/events")
    async def token_events(
        token: str,
        after_id: int = Query(default=0, ge=0),
        limit: int = Query(default=200, ge=1, le=MAX_PAGE_LIMIT),
    ) -> dict[str, Any]:
        info = await run_in_threadpool(store.get_token, token)
        if info is None:
            raise HTTPException(
                status_code=404, detail="token not found", headers={"Cache-Control": "no-store"}
            )
        hits, has_more = await run_in_threadpool(store.list_events, token, after_id=after_id, limit=limit)
        # Expired tokens keep answering with their remaining hits (until purged)
        # so a poller can drain the last events; no new hits can arrive.
        expired = float(info["expires_at"]) <= store.now()
        return {
            "ok": True,
            "token": token,
            "hits": hits,
            "next_after_id": hits[-1]["id"] if hits else after_id,
            "has_more": bool(has_more),
            "expired": bool(expired),
        }

    @app.delete("/api/v1/tokens/{token}")
    async def delete_token(
        token: str,
    ) -> dict[str, Any]:
        deleted_events = await run_in_threadpool(store.delete_token, token)
        return {"ok": True, "token": token, "deleted_events": int(deleted_events)}

    # ----------------------------------------------------------- API: events
    @app.get("/api/v1/events")
    async def all_events(
        after_id: int = Query(default=0, ge=0),
        limit: int = Query(default=200, ge=1, le=MAX_PAGE_LIMIT),
    ) -> dict[str, Any]:
        hits, has_more = await run_in_threadpool(store.list_all_events, after_id=after_id, limit=limit)
        return {
            "ok": True,
            "hits": hits,
            "next_after_id": hits[-1]["id"] if hits else after_id,
            "has_more": bool(has_more),
        }

    return app


__all__ = [
    "CALLBACK_METHODS",
    "GatewayConfig",
    "PIXEL_GIF",
    "PREFLIGHT_MARK",
    "create_app",
]
