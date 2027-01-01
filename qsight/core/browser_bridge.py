"""Shared Playwright browser / session-injection bridge for QSight tasks.

Why
---
Workers can already log in over HTTP (``core.sessions`` + credentials table) and
``core.operator_handoff`` already models the captcha/SMS/2FA/browser takeover
state machine -- but nothing drove a real browser or carried the logged-in
state in either direction.  This module is that bridge:

* one lazily-launched headless Chromium (shared by the process) with one
  isolated ``BrowserContext`` per task, shared by every worker/intent of that
  task and started on demand;
* every request/response the context makes -- including the operator's after
  a handoff -- is appended to the existing ``exchanges`` traffic table via
  ``store.add_exchange`` (or handed to an ``on_exchange`` hook);
* cookies / Playwright ``storage_state`` can be exported to and imported from
  worker sessions (``core.sessions`` / the credentials table);
* the takeover lifecycle *is* the existing operator_handoff state machine:
  ``request_takeover`` -> operator approves -> operator drives the same page ->
  handback -> the same context continues.  While a handoff is pending or
  approved the agent-facing helpers (``page``/``goto``/``screenshot``) raise
  :class:`TakeoverActive`; operator-side access passes ``as_operator=True``.

Playwright is an *optional* dependency.  Importing this module never imports
playwright and never launches anything; ``start`` raises
:class:`PlaywrightUnavailable` with an install hint when it is missing::

    pip install playwright && python -m playwright install chromium

Event-loop affinity
-------------------
Playwright async objects are bound to the loop that created them.  Call every
method of one bridge from the same running event loop (the FastAPI/uvicorn
loop in production).  ``lock(task_id)`` serialises concurrent worker actions
on the shared page.

Security notes
--------------
* Only ``http(s)`` requests are recorded.  Sensitive headers (Cookie,
  Authorization, Set-Cookie, ...) are written as ``[redacted]`` by default;
  pass ``redact_sensitive=False`` (constructor) if replayable traffic is
  required.
* Handoff ``reason``/``note`` text is short status text only; this module
  never writes cookies or storage state into handoff records.
* Request/response bodies go to the traffic store as-is (just like
  ``http_request`` already does), so an operator-submitted form may contain a
  password or OTP in the ``exchanges`` table.  Reports/knowledge must not copy
  them.
* Profiles are Playwright's in-memory per-task contexts; this module never
  touches the user's normal browser profile.

Public surface: :class:`BrowserBridge` plus module-level helpers delegating to
the process singleton :data:`bridge`.
"""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import json
import logging
import time
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import urlsplit

from qsight.core import operator_handoff as oh

try:  # optional dependency: never fail import when playwright is absent or broken
    from playwright.async_api import async_playwright as _async_playwright
except Exception:  # noqa: BLE001 - ImportError, broken wheel, missing greenlet, ...
    _async_playwright = None

logger = logging.getLogger(__name__)

PLAYWRIGHT_AVAILABLE = _async_playwright is not None
INSTALL_HINT = "pip install playwright && python -m playwright install chromium"
DEFAULT_VIEWPORT = {"width": 1280, "height": 800}
RECENT_LIMIT = 50
MAX_PENDING = 512

_SECRET_HEADERS = frozenset({
    "cookie", "set-cookie", "authorization", "proxy-authorization",
    "x-api-key", "x-auth-token", "x-csrf-token", "x-xsrf-token",
})

#: Non-network schemes that Playwright/Chromium may route internally.  They are
#: allowed without a scope/egress check; every other non-http(s) scheme is
#: aborted (task-40).
_ALLOWED_NON_HTTP_SCHEMES = frozenset({"data", "blob", "about", "chrome"})

__all__ = [
    "INSTALL_HINT",
    "PLAYWRIGHT_AVAILABLE",
    "BrowserBridge",
    "BrowserBridgeError",
    "BrowserNotFound",
    "PlaywrightUnavailable",
    "TakeoverActive",
    "TaskBrowser",
    "approve_takeover",
    "bridge",
    "close",
    "close_all",
    "deny_takeover",
    "export_cookie_header",
    "export_cookies",
    "export_storage_state",
    "export_to_worker_session",
    "flush",
    "get",
    "goto",
    "handback_takeover",
    "import_cookies",
    "import_from_worker_session",
    "import_storage_state",
    "lock",
    "normalize_cookies",
    "page",
    "playwright_available",
    "request_takeover",
    "screenshot",
    "set_intent",
    "start",
    "status",
    "sync_takeover",
    "takeover_state",
    "wait_takeover",
]


# --------------------------------------------------------------------------- #
# Errors / state
# --------------------------------------------------------------------------- #
class BrowserBridgeError(RuntimeError):
    """Base error for the shared browser bridge."""


class PlaywrightUnavailable(BrowserBridgeError):
    """Playwright is not installed (or failed to import)."""


class BrowserNotFound(BrowserBridgeError):
    """No browser context has been started for this task."""


class TakeoverActive(BrowserBridgeError):
    """The agent tried to drive a page while an operator handoff holds it."""


@dataclass
class TaskBrowser:
    """One task's shared browser context plus the state the bridge tracks."""

    task_id: str
    context: Any
    page: Any = None
    store: Any = None
    intent_id: int = 0
    capture: bool = True
    on_exchange: Callable[[dict[str, Any]], Any] | None = None
    #: Optional per-task URL scope/egress guard.  Called with the request URL;
    #: raising (sync or async) aborts the route.  None = legacy/no guard.
    url_guard: Callable[[str], Any] | None = None
    created_at: float = field(default_factory=time.time)
    pages: list[Any] = field(default_factory=list)
    pending: dict[int, dict[str, Any]] = field(default_factory=dict)
    tasks: set[asyncio.Task[Any]] = field(default_factory=set)
    recent: list[dict[str, Any]] = field(default_factory=list)
    #: URLs whose navigation/subresource request was aborted by ``url_guard``
    #: (or a disallowed scheme); never written to ``exchanges``.
    blocked: list[dict[str, Any]] = field(default_factory=list)
    blocked_urls: set[str] = field(default_factory=set)
    route_installed: bool = False
    console_errors: list[str] = field(default_factory=list)
    capture_count: int = 0
    handoff_id: str = ""
    handoff_status: str = ""
    handoff_intent: Any = None
    last_state: dict[str, Any] | None = None
    worker_session_id: int = 0
    worker_credential_id: int = 0
    closed: bool = False

    @property
    def url(self) -> str:
        return str(getattr(self.page, "url", "") or "")


# --------------------------------------------------------------------------- #
# Pure helpers
# --------------------------------------------------------------------------- #
def _http_url(url: Any) -> bool:
    return str(url or "").lower().startswith(("http://", "https://"))


def _url_scheme(url: Any) -> str:
    try:
        return str(urlsplit(str(url or "")).scheme or "").lower()
    except Exception:  # noqa: BLE001
        return ""


def _int(value: Any, default: int = 0) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return default


def _origin(url: Any) -> str:
    try:
        u = urlsplit(str(url or ""))
        return f"{u.scheme}://{u.netloc}" if u.scheme and u.netloc else ""
    except Exception:  # noqa: BLE001
        return ""


def _header_pairs(headers: Any) -> list[tuple[str, str]]:
    if not headers:
        return []
    try:
        items = headers.items() if hasattr(headers, "items") else headers
        return [(str(k), str(v)) for k, v in items]
    except Exception:  # noqa: BLE001
        return []


def _headers_text(headers: Any, *, redact: bool = True, limit: int = 8000) -> str:
    """Render headers like ``http_request`` does ("Key: Value" lines), redacting secrets."""
    lines = []
    for key, value in _header_pairs(headers):
        if redact and key.lower() in _SECRET_HEADERS:
            value = "[redacted]"
        lines.append(f"{key}: {value}")
    return "\n".join(lines)[:limit]


def _request_body(request: Any) -> str:
    for attr in ("post_data", "post_data_buffer"):
        try:
            value = getattr(request, attr, None)
        except Exception:  # noqa: BLE001
            continue
        if value is None:
            continue
        if isinstance(value, (bytes, bytearray)):
            return bytes(value).decode("utf-8", "replace")
        return str(value)
    return ""


def _request_meta(request: Any) -> dict[str, Any]:
    return {
        "method": str(getattr(request, "method", "") or "GET").upper(),
        "url": str(getattr(request, "url", "") or ""),
        "headers": getattr(request, "headers", None) or {},
        "body": _request_body(request),
        "failure": str(getattr(request, "failure", "") or ""),
    }


def _cookie_header(cookies: list[dict[str, Any]]) -> str:
    return "; ".join(
        f"{c.get('name', '')}={c.get('value', '')}"
        for c in cookies if isinstance(c, dict) and c.get("name") is not None
    )


def _flat_cookies(cookies: list[dict[str, Any]]) -> dict[str, str]:
    return {
        str(c["name"]): str(c.get("value", ""))
        for c in cookies if isinstance(c, dict) and c.get("name") is not None
    }


def _parse_cookie_string(raw: str) -> dict[str, str]:
    """Parse a worker credential's ``Cookie`` header ("a=1; b=2") into a flat map."""
    out: dict[str, str] = {}
    for part in str(raw or "").split(";"):
        if "=" not in part:
            continue
        name, value = part.split("=", 1)
        if name.strip():
            out[name.strip()] = value.strip()
    return out


def normalize_cookies(cookies: Any, *, url: str | None = None) -> list[dict[str, Any]]:
    """Accept Playwright cookie dicts, one cookie dict, or a flat ``{name: value}`` map.

    Flat maps (the shape stored in worker sessions) have no domain, so they
    require ``url=...``; each entry becomes ``{"name", "value", "url"}``.
    """
    out: list[dict[str, Any]] = []
    if isinstance(cookies, dict):
        if "name" in cookies and "value" in cookies:
            cookies = [cookies]
        else:
            if not url:
                raise BrowserBridgeError("flat cookie map needs url=... (no domain information)")
            return [
                {"name": str(k), "value": str(v), "url": url}
                for k, v in cookies.items() if str(k)
            ]
    if not isinstance(cookies, (list, tuple)):
        raise BrowserBridgeError(
            "cookies must be a list of Playwright cookie dicts or a {name: value} map")
    for raw in cookies:
        if not isinstance(raw, dict) or not raw.get("name"):
            continue
        cookie = dict(raw)
        cookie["name"] = str(cookie["name"])
        cookie["value"] = str(cookie.get("value", ""))
        if not cookie.get("url") and not cookie.get("domain"):
            if not url:
                raise BrowserBridgeError(
                    f"cookie {cookie['name']!r} needs url=... or domain/path")
            cookie["url"] = url
        elif cookie.get("domain") and not cookie.get("path") and not cookie.get("url"):
            cookie["path"] = "/"
        out.append(cookie)
    return out


def _origin_script(origin: str, items: list[dict[str, Any]]) -> str:
    """JS that restores localStorage for *origin only* (never for another origin)."""
    pairs = [
        [str(i.get("name", "")), str(i.get("value", ""))]
        for i in (items or []) if isinstance(i, dict) and str(i.get("name", ""))
    ]
    payload = json.dumps(pairs, ensure_ascii=False)
    return (
        "(() => { try { if (location.origin !== " + json.dumps(origin) + ") return; "
        "for (const [name, value] of " + payload + ") localStorage.setItem(name, value); "
        "} catch (e) {} })();"
    )


def _page_alive(page: Any) -> bool:
    try:
        closed = getattr(page, "is_closed", None)
        return not (callable(closed) and closed())
    except Exception:  # noqa: BLE001
        return True


# --------------------------------------------------------------------------- #
# Bridge
# --------------------------------------------------------------------------- #
class BrowserBridge:
    """Process-local manager of shared Playwright contexts (one per task)."""

    def __init__(self, *, headless: bool = True, playwright_factory: Callable[[], Any] | None = None,
                 launch_options: dict[str, Any] | None = None,
                 context_options: dict[str, Any] | None = None,
                 redact_sensitive: bool = True, recent_limit: int = RECENT_LIMIT) -> None:
        self.headless = bool(headless)
        self.launch_options = dict(launch_options or {})
        self.context_options = dict(context_options or {})
        self.redact_sensitive = bool(redact_sensitive)
        self.recent_limit = max(1, int(recent_limit or RECENT_LIMIT))
        self._factory = playwright_factory
        self._playwright: Any = None
        self._browser: Any = None
        self._tasks: dict[str, TaskBrowser] = {}
        self._locks: dict[str, asyncio.Lock] = {}

    # -- availability / status ------------------------------------------- #
    @staticmethod
    def playwright_available() -> bool:
        return _async_playwright is not None

    def get(self, task_id: str) -> TaskBrowser | None:
        entry = self._tasks.get(str(task_id or "").strip())
        return entry if entry is not None and not entry.closed else None

    def has(self, task_id: str) -> bool:
        return self.get(task_id) is not None

    def require(self, task_id: str) -> TaskBrowser:
        entry = self.get(task_id)
        if entry is None:
            raise BrowserNotFound(
                f"no browser context for task {task_id!r}; call start(task_id, store=...) first")
        return entry

    def task_ids(self) -> list[str]:
        return [tid for tid, entry in self._tasks.items() if not entry.closed]

    def lock(self, task_id: str) -> asyncio.Lock:
        """Per-task lock callers may hold to serialise actions on the shared page."""
        return self._locks.setdefault(str(task_id or "").strip(), asyncio.Lock())

    def set_intent(self, task_id: str, intent_id: int = 0) -> None:
        """Set the worker intent that traffic from the shared page is attributed to."""
        self.require(task_id).intent_id = _int(intent_id)

    def recent_exchanges(self, task_id: str, *, limit: int = 20) -> list[dict[str, Any]]:
        entry = self.require(task_id)
        return [dict(r) for r in entry.recent[-max(1, int(limit or 1)):]]

    def _entry_status(self, entry: TaskBrowser | None) -> dict[str, Any]:
        if entry is None:
            return {"url": "", "pages": 0, "captures": 0, "intent_id": 0,
                    "operator_active": False, "handoff_id": "", "handoff_status": ""}
        out = {
            "url": entry.url,
            "pages": len(entry.pages),
            "captures": entry.capture_count,
            "intent_id": entry.intent_id,
            "operator_active": entry.handoff_status == oh.STATUS_APPROVED,
            "handoff_id": entry.handoff_id,
            "handoff_status": entry.handoff_status,
        }
        blocked = getattr(entry, "blocked", None) or []
        if blocked:
            # Kept out of the legacy status shape until a request is actually blocked.
            out["blocked"] = len(blocked)
        return out

    def status(self, task_id: str | None = None) -> dict[str, Any]:
        """Lightweight, no-I/O status for one task or the whole bridge."""
        if task_id is not None:
            tid = str(task_id)
            entry = self.get(tid)
            return {"task_id": tid, "running": entry is not None, **self._entry_status(entry)}
        return {
            "running": self._browser is not None,
            "playwright": self.playwright_available(),
            "tasks": [{"task_id": tid, **self._entry_status(entry)}
                      for tid, entry in self._tasks.items() if not entry.closed],
        }

    # -- lifecycle -------------------------------------------------------- #
    def _make_playwright(self) -> Any:
        if self._factory is not None:
            return self._factory()
        if _async_playwright is None:
            raise PlaywrightUnavailable(
                "Playwright is not installed, so the shared browser bridge is unavailable. "
                + INSTALL_HINT)
        return _async_playwright()

    async def _ensure_browser(self) -> Any:
        if self._browser is not None:
            return self._browser
        launcher = self._make_playwright()
        started = None
        try:
            started = await launcher.start()
            browser = await started.chromium.launch(
                headless=self.headless, **self.launch_options)
        except Exception:
            if started is not None:
                with contextlib.suppress(Exception):
                    await started.stop()
            raise
        self._playwright, self._browser = started, browser
        return browser

    async def start(self, task_id: str, *, store: Any = None, intent_id: int = 0,
                    capture: bool = True,
                    on_exchange: Callable[[dict[str, Any]], Any] | None = None,
                    url_guard: Callable[[str], Any] | None = None,
                    url: str | None = None,
                    storage_state: dict[str, Any] | None = None,
                    context_options: dict[str, Any] | None = None) -> TaskBrowser:
        """Start (or reuse) the task's shared context and return it.

        Idempotent per task: later calls may update the store / intent / hook,
        optionally update the URL guard, navigate to ``url`` and import
        ``storage_state``.

        ``url_guard`` (optional) is called for every http(s) navigation and
        subresource request through a context-level ``route("**/*")`` handler;
        raising aborts the request (see ``_make_route_handler``).  Calls without
        a guard keep the legacy behaviour (no route installed).
        """
        tid = str(task_id or "").strip()
        if not tid:
            raise BrowserBridgeError("task_id is required")
        existing = self.get(tid)
        if existing is not None:
            if store is not None:
                existing.store = store
            if intent_id:
                existing.intent_id = _int(intent_id)
            if on_exchange is not None:
                existing.on_exchange = on_exchange
            if url_guard is not None:
                existing.url_guard = url_guard
                await self._install_route(existing)
            if url:
                await self.goto(tid, url)
            if storage_state:
                await self.import_storage_state(tid, storage_state)
            return existing

        browser = await self._ensure_browser()
        opts = {**self.context_options, **(context_options or {})}
        opts.setdefault("viewport", dict(DEFAULT_VIEWPORT))
        if storage_state is not None:
            opts["storage_state"] = storage_state
        context = None
        try:
            context = await browser.new_context(**opts)
            entry = TaskBrowser(task_id=tid, context=context, store=store,
                                intent_id=_int(intent_id), capture=bool(capture),
                                on_exchange=on_exchange, url_guard=url_guard)
            self._tasks[tid] = entry
            self._attach_capture(entry)
            if url_guard is not None:
                await self._install_route(entry)
            page = await context.new_page()
            entry.pages = [page]
            entry.page = page
            if url:
                await self.goto(tid, url)
            return entry
        except Exception:
            self._tasks.pop(tid, None)
            if context is not None:
                with contextlib.suppress(Exception):
                    await context.close()
            raise

    async def set_url_guard(self, task_id: str,
                            url_guard: Callable[[str], Any] | None) -> TaskBrowser:
        """Update the URL guard on an existing entry and install routing if needed."""
        entry = self.require(task_id)
        entry.url_guard = url_guard
        if url_guard is not None:
            await self._install_route(entry)
        return entry

    async def _install_route(self, entry: TaskBrowser) -> bool:
        """Install ``context.route("**/*", handler)`` once; safe on fake contexts."""
        if entry.route_installed:
            return True
        context = entry.context
        route_fn = getattr(context, "route", None)
        if not callable(route_fn):
            logger.debug("browser_bridge: context.route unavailable; url_guard not installed")
            return False
        try:
            result = route_fn("**/*", self._make_route_handler(entry))
            if inspect.isawaitable(result):
                await result
        except Exception:  # noqa: BLE001 - a broken fake/old context must not break start
            logger.debug("browser_bridge: context.route installation failed", exc_info=True)
            return False
        entry.route_installed = True
        return True

    def _make_route_handler(self, entry: TaskBrowser) -> Callable[..., Any]:
        async def _handler(route: Any, request: Any = None) -> None:
            try:
                req = request if request is not None else getattr(route, "request", None)
                url = str(getattr(req, "url", "") or getattr(route, "url", "") or "")
                scheme = _url_scheme(url)
                block_reason = ""
                block_kind = ""
                if scheme in ("http", "https"):
                    guard = entry.url_guard
                    if guard is not None:
                        try:
                            outcome = guard(url)
                            if inspect.isawaitable(outcome):
                                await outcome
                        except Exception as exc:  # noqa: BLE001 - scope/egress denial
                            block_reason = (
                                f"{type(exc).__name__}: {exc}" if str(exc)
                                else type(exc).__name__)
                            block_kind = self._denial_kind(exc)
                elif scheme in _ALLOWED_NON_HTTP_SCHEMES or scheme.startswith("chrome-"):
                    pass
                else:
                    block_reason = (
                        f"协议 {scheme or '(空)'} 不在允许范围（仅 http/https 需通过 "
                        "scope/egress 校验；data/blob/about/chrome 直接放行）")
                    block_kind = "scheme"
                if block_reason:
                    await self._block_route(entry, route, url, block_reason,
                                            kind=block_kind, request=req)
                else:
                    await self._continue_route(route)
            except Exception:  # noqa: BLE001 - never leave a routed request hanging
                logger.debug("browser_bridge: route handler failed", exc_info=True)
                await self._abort_route(route)

        return _handler

    @staticmethod
    def _denial_kind(exc: BaseException) -> str:
        name = type(exc).__name__.lower()
        text = str(exc or "").lower()
        if "egress" in name or "egress" in text:
            return "egress"
        if ("scope" in name or "violation" in name
                or "scope" in text or "越界" in str(exc or "")):
            return "scope"
        return "guard"

    @staticmethod
    def _is_blocked(entry: TaskBrowser, url: Any) -> bool:
        u = str(url or "")
        if not u:
            return False
        try:
            if u in entry.blocked_urls:
                return True
        except Exception:  # noqa: BLE001
            pass
        return any(str(b.get("url") or "") == u
                   for b in (getattr(entry, "blocked", None) or []))

    def _record_blocked(self, entry: TaskBrowser, url: str, reason: str, *,
                        kind: str = "", request: Any = None) -> bool:
        """Record a blocked URL once (duplicates only bump ``count``).

        Runs before ``route.abort()`` so any request/requestfailed event emitted
        for the aborted request is ignored by capture.
        """
        url_s = str(url or "")
        with contextlib.suppress(Exception):
            for key, meta in list(entry.pending.items()):
                if str((meta or {}).get("url") or "") == url_s:
                    entry.pending.pop(key, None)
        existing = next((b for b in entry.blocked
                         if str(b.get("url") or "") == url_s), None)
        if existing is not None:
            existing["count"] = int(existing.get("count") or 1) + 1
            entry.blocked_urls.add(url_s)
            return False
        meta = _request_meta(request) if request is not None else {}
        entry.blocked.append({
            "url": url_s,
            "reason": str(reason or "")[:600],
            "kind": kind or "guard",
            "method": str(meta.get("method")
                          or getattr(request, "method", "") or "GET").upper(),
            "resource_type": str(getattr(request, "resource_type", "") or ""),
            "at": time.time(),
            "count": 1,
        })
        entry.blocked_urls.add(url_s)
        return True

    async def _log_blocked(self, entry: TaskBrowser, url: str, reason: str, *,
                           kind: str = "", request: Any = None) -> None:
        """Write one activity row for a newly blocked URL (best effort)."""
        add = getattr(entry.store, "add_activity", None) if entry.store is not None else None
        if not callable(add):
            return
        title = "浏览器拦截越界外链/子资源"
        method = str(getattr(request, "method", "") or "GET").upper()
        resource = str(getattr(request, "resource_type", "") or "") or "request"
        body = (f"已拦截 {method} {resource} {str(url or '')[:400]}："
                f"{str(reason or '')[:400]}（route.abort；不计入 exchanges）")
        args = (entry.task_id, self._capture_intent(entry), 0, "browser", title, body)

        async def _call(*call_args: Any, **call_kwargs: Any) -> None:
            result = add(*call_args, **call_kwargs)
            if inspect.isawaitable(result):
                await result

        try:
            await _call(*args, kind="browser")
        except TypeError:
            try:
                await _call(*args)
            except Exception:  # noqa: BLE001
                logger.debug("browser_bridge: blocked activity log failed", exc_info=True)
        except Exception:  # noqa: BLE001
            logger.debug("browser_bridge: blocked activity log failed", exc_info=True)

    async def _block_route(self, entry: TaskBrowser, route: Any, url: str,
                           reason: str, *, kind: str = "",
                           request: Any = None) -> None:
        is_new = self._record_blocked(entry, url, reason, kind=kind, request=request)
        if is_new:
            await self._log_blocked(entry, url, reason, kind=kind, request=request)
        await self._abort_route(route)

    async def _continue_route(self, route: Any) -> None:
        for name in ("continue_", "continue", "fallback"):
            fn = getattr(route, name, None)
            if not callable(fn):
                continue
            try:
                result = fn()
                if inspect.isawaitable(result):
                    await result
                return
            except Exception:  # noqa: BLE001
                logger.debug("browser_bridge: route.%s failed", name, exc_info=True)
        await self._abort_route(route)

    async def _abort_route(self, route: Any) -> None:
        fn = getattr(route, "abort", None)
        if not callable(fn):
            return
        try:
            result = fn()
            if inspect.isawaitable(result):
                await result
        except Exception:  # noqa: BLE001
            logger.debug("browser_bridge: route.abort failed", exc_info=True)

    async def close_task(self, task_id: str) -> bool:
        """Flush captures and close one task's context; the browser stays warm."""
        tid = str(task_id or "").strip()
        entry = self._tasks.pop(tid, None)
        if entry is None:
            return False
        await self._flush_entries([entry])
        entry.closed = True
        entry.pending.clear()
        self._locks.pop(tid, None)
        with contextlib.suppress(Exception):
            await entry.context.close()
        return True

    async def close_all(self) -> None:
        """Close every context, the browser, and the Playwright driver."""
        entries = list(self._tasks.values())
        self._tasks.clear()
        await self._flush_entries(entries)
        for entry in entries:
            entry.closed = True
            entry.pending.clear()
            with contextlib.suppress(Exception):
                await entry.context.close()
        self._locks.clear()
        browser, playwright = self._browser, self._playwright
        self._browser = self._playwright = None
        if browser is not None:
            with contextlib.suppress(Exception):
                await browser.close()
        if playwright is not None:
            with contextlib.suppress(Exception):
                await playwright.stop()

    stop = close_all

    async def __aenter__(self) -> BrowserBridge:
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.close_all()

    # -- pages ------------------------------------------------------------ #
    async def _pick_page(self, entry: TaskBrowser) -> Any:
        candidates = [entry.page, *reversed(entry.pages),
                      *reversed(list(getattr(entry.context, "pages", []) or []))]
        for page in candidates:
            if page is not None and _page_alive(page):
                entry.page = page
                return page
        page = await entry.context.new_page()
        if page not in entry.pages:
            entry.pages.append(page)
        entry.page = page
        return page

    async def _guard_agent(self, entry: TaskBrowser) -> None:
        rec = await self._reconcile_handoff(entry)
        status = str((rec or {}).get("status") or entry.handoff_status)
        if entry.store is not None and status not in (oh.STATUS_PENDING, oh.STATUS_APPROVED):
            # a handoff opened straight through the HTTP API (not via this bridge) still gates us
            with contextlib.suppress(Exception):
                recs = await oh.list_handoffs(entry.store, task_id=entry.task_id, limit=20)
                active = next((r for r in recs
                               if r.get("status") in (oh.STATUS_PENDING, oh.STATUS_APPROVED)),
                              None)
                if active is not None:
                    self._apply_handoff(active)
                    status = str(active.get("status") or "")
        if entry.handoff_id and status in (oh.STATUS_PENDING, oh.STATUS_APPROVED):
            raise TakeoverActive(
                f"operator handoff {entry.handoff_id} for task {entry.task_id!r} is {status}; "
                "wait for handback/denial (wait_takeover) -- pass as_operator=True only for "
                "operator-side access")

    async def page(self, task_id: str, *, as_operator: bool = False) -> Any:
        """Return the task's current shared page (newest live page / popup)."""
        entry = self.require(task_id)
        if not as_operator:
            await self._guard_agent(entry)
        return await self._pick_page(entry)

    async def goto(self, task_id: str, url: str, *, as_operator: bool = False,
                   **kwargs: Any) -> Any:
        page = await self.page(task_id, as_operator=as_operator)
        return await page.goto(str(url), **kwargs)

    async def screenshot(self, task_id: str, *, full_page: bool = False,
                         as_operator: bool = False, **kwargs: Any) -> bytes:
        """PNG bytes of the current page (for an operator UI live view)."""
        page = await self.page(task_id, as_operator=as_operator)
        return await page.screenshot(full_page=full_page, **kwargs)

    # -- capture: context events -> traffic store / hook ------------------ #
    def _attach_capture(self, entry: TaskBrowser) -> None:
        context = entry.context

        def on_page(page: Any) -> None:
            if entry.closed or page is None:
                return
            if page not in entry.pages:
                entry.pages.append(page)
            entry.page = page
            self._attach_page_diagnostics(entry, page)

        with contextlib.suppress(Exception):
            context.on("page", on_page)
        if not entry.capture:
            return
        handlers = {
            "request": lambda request: self._on_request(entry, request),
            "response": lambda response: self._on_response(entry, response),
            "requestfailed": lambda request: self._on_request_failed(entry, request),
        }
        for event, handler in handlers.items():
            try:
                context.on(event, handler)
            except Exception:  # noqa: BLE001
                logger.debug("browser_bridge: context.on(%r) unavailable", event, exc_info=True)

    def _attach_page_diagnostics(self, entry: TaskBrowser, page: Any) -> None:
        """Collect page console errors (SPA hydration/JS challenge debugging)."""
        if page is None or not callable(getattr(page, "on", None)):
            return

        def _add(text: Any) -> None:
            msg = str(text or "").strip()
            if not msg:
                return
            entry.console_errors.append(msg[:400])
            del entry.console_errors[:-20]

        def on_console(message: Any) -> None:
            try:
                if str(getattr(message, "type", "") or "").lower() == "error":
                    _add(getattr(message, "text", "") or message)
            except Exception:  # noqa: BLE001
                pass

        def on_pageerror(error: Any) -> None:
            with contextlib.suppress(Exception):
                _add(error)

        for event, handler in (("console", on_console), ("pageerror", on_pageerror)):
            with contextlib.suppress(Exception):
                page.on(event, handler)

    def _on_request(self, entry: TaskBrowser, request: Any) -> None:
        url = str(getattr(request, "url", "") or "")
        if entry.closed or not _http_url(url) or self._is_blocked(entry, url):
            return
        try:
            pending = entry.pending
            if len(pending) >= MAX_PENDING:
                pending.pop(next(iter(pending)))
            pending[id(request)] = _request_meta(request)
        except Exception:  # noqa: BLE001
            logger.debug("browser_bridge: request capture failed", exc_info=True)

    def _on_response(self, entry: TaskBrowser, response: Any) -> None:
        if entry.closed:
            return
        try:
            request = getattr(response, "request", None)
            pending = entry.pending.pop(id(request), None) if request is not None else None
            url = str(getattr(request, "url", "") or getattr(response, "url", "") or "")
            if self._is_blocked(entry, url):
                return
            # freeze the intent now: queued writes must not pick up a later handoff
            intent_id = self._capture_intent(entry)
            self._schedule(entry, self._record_response(entry, response, pending, intent_id))
        except Exception:  # noqa: BLE001
            logger.debug("browser_bridge: response event failed", exc_info=True)

    def _on_request_failed(self, entry: TaskBrowser, request: Any) -> None:
        url = str(getattr(request, "url", "") or "")
        if entry.closed or not _http_url(url) or self._is_blocked(entry, url):
            with contextlib.suppress(Exception):
                entry.pending.pop(id(request), None)
            return
        try:
            meta = entry.pending.pop(id(request), None) or _request_meta(request)
            intent_id = self._capture_intent(entry)
            self._schedule(entry, self._record_failure(entry, meta, intent_id, request))
        except Exception:  # noqa: BLE001
            logger.debug("browser_bridge: requestfailed event failed", exc_info=True)

    def _schedule(self, entry: TaskBrowser, coro: Any) -> None:
        try:
            task = asyncio.get_running_loop().create_task(coro)
        except RuntimeError:
            coro.close()
            return
        entry.tasks.add(task)

        def done(finished: asyncio.Task[Any]) -> None:
            entry.tasks.discard(finished)
            if not finished.cancelled():
                with contextlib.suppress(Exception):
                    finished.exception()

        task.add_done_callback(done)

    async def _record_response(self, entry: TaskBrowser, response: Any,
                               pending: dict[str, Any] | None = None,
                               intent_id: int | None = None) -> None:
        try:
            request = getattr(response, "request", None)
            url = str(getattr(request, "url", "") or getattr(response, "url", "") or "")
            if not _http_url(url):
                return
            if self._is_blocked(entry, url):
                return
            meta = pending or (_request_meta(request) if request is not None else {})
            # Playwright's ``headers`` property hides credentials by design: the
            # Cookie request header and Set-Cookie response headers are only in
            # the async ``all_headers()`` view.  Pull that view when present so
            # the recorded (and redacted) headers match what the context really
            # sent and received; fakes without it keep the plain mapping.
            req_headers = meta.get("headers") or {}
            resp_headers = getattr(response, "headers", None) or {}
            if request is not None:
                with contextlib.suppress(Exception):
                    all_request_headers = getattr(request, "all_headers", None)
                    if callable(all_request_headers):
                        req_headers = await all_request_headers() or req_headers
            with contextlib.suppress(Exception):
                all_response_headers = getattr(response, "all_headers", None)
                if callable(all_response_headers):
                    resp_headers = await all_response_headers() or resp_headers
            body = ""
            with contextlib.suppress(Exception):
                body = await response.text()
            await self._emit(entry, {
                "method": str(meta.get("method") or "GET").upper(),
                "url": url,
                "status": _int(getattr(response, "status", 0)),
                "req_body": str(meta.get("body") or ""),
                "resp_body": "" if body is None else str(body),
                "req_headers": req_headers,
                "resp_headers": resp_headers,
            }, intent_id=intent_id)
        except Exception:  # noqa: BLE001
            logger.debug("browser_bridge: response capture failed", exc_info=True)

    async def _record_failure(self, entry: TaskBrowser, meta: dict[str, Any],
                              intent_id: int | None = None,
                              request: Any = None) -> None:
        try:
            url = str(meta.get("url") or "")
            if not _http_url(url):
                return
            if self._is_blocked(entry, url):
                return
            req_headers = meta.get("headers") or {}
            if request is not None:
                with contextlib.suppress(Exception):
                    all_request_headers = getattr(request, "all_headers", None)
                    if callable(all_request_headers):
                        req_headers = await all_request_headers() or req_headers
            await self._emit(entry, {
                "method": str(meta.get("method") or "GET").upper(),
                "url": url,
                "status": 0,
                "req_body": str(meta.get("body") or ""),
                "resp_body": "",
                "req_headers": req_headers,
                "resp_headers": {},
                "error": str(meta.get("failure") or "request failed"),
            }, intent_id=intent_id)
        except Exception:  # noqa: BLE001
            logger.debug("browser_bridge: failure capture failed", exc_info=True)

    async def _emit(self, entry: TaskBrowser, exchange: dict[str, Any],
                    intent_id: int | None = None) -> None:
        record: dict[str, Any] = {
            "task_id": entry.task_id,
            "intent_id": self._capture_intent(entry) if intent_id is None else _int(intent_id),
            "method": exchange.get("method", "GET"),
            "url": exchange["url"],
            "status": _int(exchange.get("status", 0)),
            "req_body": str(exchange.get("req_body") or "")[:100_000],
            "resp_body": str(exchange.get("resp_body") or "")[:200_000],
            "req_headers": _headers_text(exchange.get("req_headers"),
                                         redact=self.redact_sensitive),
            "resp_headers": _headers_text(exchange.get("resp_headers"),
                                          redact=self.redact_sensitive),
        }
        if exchange.get("error"):
            record["error"] = exchange["error"]
        if self._is_blocked(entry, record["url"]):
            return

        hook = entry.on_exchange
        if hook is not None:
            try:
                result = hook(dict(record))
                if inspect.isawaitable(result):
                    await result
            except Exception:  # noqa: BLE001
                logger.debug("browser_bridge: on_exchange hook failed", exc_info=True)

        add = getattr(entry.store, "add_exchange", None) if entry.store is not None else None
        if callable(add):
            try:
                await add(
                    task_id=entry.task_id, intent_id=_int(record["intent_id"]),
                    method=record["method"], url=record["url"], status=record["status"],
                    req_body=record["req_body"], resp_body=record["resp_body"],
                    req_headers=record["req_headers"], resp_headers=record["resp_headers"])
            except Exception:  # noqa: BLE001
                logger.debug("browser_bridge: store.add_exchange failed", exc_info=True)

        entry.capture_count += 1
        entry.recent.append(record)
        if len(entry.recent) > self.recent_limit:
            del entry.recent[:-self.recent_limit]

    def _capture_intent(self, entry: TaskBrowser) -> int:
        if entry.handoff_id and entry.handoff_status in (oh.STATUS_PENDING, oh.STATUS_APPROVED):
            if entry.handoff_intent is not None:
                return _int(entry.handoff_intent, _int(entry.intent_id))
        return _int(entry.intent_id)

    async def _flush_entries(self, entries: list[TaskBrowser]) -> None:
        for _ in range(4):
            pending = [task for entry in entries for task in list(entry.tasks)
                       if not task.done()]
            if not pending:
                return
            await asyncio.gather(*pending, return_exceptions=True)

    async def flush(self, task_id: str | None = None) -> None:
        """Await queued capture writes (all tasks, or one)."""
        if task_id is not None:
            entry = self.get(task_id)
            await self._flush_entries([entry] if entry is not None else [])
        else:
            await self._flush_entries(list(self._tasks.values()))

    # -- session state: cookies / storage_state --------------------------- #
    async def export_cookies(self, task_id: str, *,
                             urls: list[str] | str | None = None) -> list[dict[str, Any]]:
        """Playwright cookie dicts for the context (optionally scoped to URLs)."""
        entry = self.require(task_id)
        if isinstance(urls, str):
            urls = [urls]
        raw = await (entry.context.cookies(list(urls)) if urls else entry.context.cookies())
        return [dict(c) for c in (raw or []) if isinstance(c, dict)]

    async def export_cookie_header(self, task_id: str, *, url: str | None = None) -> str:
        """``Cookie`` header value usable by a worker's HTTP request."""
        cookies = await self.export_cookies(task_id, urls=[url] if url else None)
        return _cookie_header(cookies)

    async def import_cookies(self, task_id: str, cookies: Any, *,
                             url: str | None = None) -> int:
        """Add cookies to the context; returns how many were added."""
        entry = self.require(task_id)
        normalized = normalize_cookies(cookies, url=url)
        if not normalized:
            return 0
        await entry.context.add_cookies(normalized)
        return len(normalized)

    async def export_storage_state(self, task_id: str) -> dict[str, Any]:
        """Playwright ``storage_state`` (cookies + localStorage origins) of the task."""
        entry = self.require(task_id)
        state = dict(await entry.context.storage_state() or {})
        state["cookies"] = list(state.get("cookies") or [])
        state.setdefault("origins", [])
        entry.last_state = state
        return state

    async def import_storage_state(self, task_id: str, state: dict[str, Any], *,
                                   url: str | None = None,
                                   restore_origins: bool = True) -> dict[str, int]:
        """Apply cookies and (origin-guarded) localStorage from Playwright storage_state.

        Cookies are added to the existing context; localStorage entries are
        installed as an init script for future navigations and evaluated on
        pages already at that origin.  The script checks ``location.origin`` so
        one origin's values can never be written into another origin.
        """
        entry = self.require(task_id)
        if not isinstance(state, dict):
            raise BrowserBridgeError(
                "storage_state must be a dict like {'cookies': [...], 'origins': [...]}")
        added = 0
        if state.get("cookies"):
            added = await self.import_cookies(task_id, state["cookies"], url=url)
        origins = 0
        if restore_origins:
            origins = await self._restore_origins(entry, state.get("origins") or [])
        return {"cookies": added, "origins": origins}

    async def _restore_origins(self, entry: TaskBrowser, origins: Any) -> int:
        if not isinstance(origins, (list, tuple)):
            return 0
        pages: list[Any] = []
        for page in [entry.page, *entry.pages,
                     *list(getattr(entry.context, "pages", []) or [])]:
            if page is not None and page not in pages and _page_alive(page):
                pages.append(page)
        applied = 0
        for rec in origins:
            if not isinstance(rec, dict):
                continue
            origin = str(rec.get("origin") or "").rstrip("/")
            items = rec.get("localStorage") or []
            if not origin or not items:
                continue
            script = _origin_script(origin, items)
            with contextlib.suppress(Exception):
                await entry.context.add_init_script(script)
            for page in pages:
                with contextlib.suppress(Exception):
                    if _origin(getattr(page, "url", "")) == origin:
                        await page.evaluate(script)
            applied += 1
        return applied

    # -- worker session bridging ------------------------------------------ #
    async def export_to_worker_session(self, task_id: str, *, url: str | None = None,
                                       store: Any = None, label: str = "",
                                       session_id: int | None = None) -> dict[str, Any]:
        """Write the browser's login state where workers can consume it.

        * registers/updates an ``http`` session in ``store.sessions`` whose
          ``data`` matches ``core.sessions.open_http`` and is also put into the
          in-process session registry, so ``http_request(session_id=...)`` works
          immediately;
        * registers the same-origin cookie header as a task credential, which
          ``core.sessions.auto_headers`` then attaches automatically;
        * returns ``cookie`` / ``cookies`` / ``storage_state`` for callers that
          only want the raw values.
        """
        entry = self.require(task_id)
        store = store if store is not None else entry.store
        page_url = url or entry.url or ""
        cookies = await self.export_cookies(task_id, urls=[page_url] if page_url else None)
        flat = _flat_cookies(cookies)
        header = _cookie_header(cookies)
        state = await self.export_storage_state(task_id)
        result: dict[str, Any] = {
            "task_id": entry.task_id, "url": page_url, "cookie": header,
            "cookies": flat, "storage_state": state,
            "session_id": 0, "credential_id": 0,
        }
        if store is None:
            return result

        name = label or f"browser:{_origin(page_url) or entry.task_id}"
        data: dict[str, Any] = {
            "cookies": flat, "headers": {}, "storage_state": state,
            "url": page_url, "source": "browser_bridge",
        }
        sid = 0
        if session_id:
            getter = getattr(store, "get_session", None)
            rec = await getter(int(session_id)) if callable(getter) else None
            if rec is not None and str(rec.get("task_id")) == entry.task_id:
                sid = int(session_id)
                old = rec.get("data")
                data = {**old, **data} if isinstance(old, dict) else data
                with contextlib.suppress(Exception):
                    await store.update_session(sid, data=data)
        if not sid:
            add_session = getattr(store, "add_session", None)
            if callable(add_session):
                with contextlib.suppress(Exception):
                    sid = await add_session(
                        task_id=entry.task_id, kind="http", target=page_url,
                        label=name, data=data) or 0
        if sid:
            result["session_id"] = int(sid)
            entry.worker_session_id = int(sid)
            with contextlib.suppress(Exception):
                from qsight.core.sessions import LiveSession, put

                put(LiveSession(session_id=int(sid), kind="http", target=page_url, data=data))
        cid = 0
        add_credential = getattr(store, "add_credential", None)
        if callable(add_credential) and header:
            with contextlib.suppress(Exception):
                cid = await add_credential(
                    entry.task_id, label=name, cookie=header[:2000],
                    endpoint=page_url[:300], protocol="http") or 0
        if cid:
            result["credential_id"] = int(cid)
            entry.worker_credential_id = int(cid)
        return result

    async def import_from_worker_session(self, task_id: str, *, session_id: int | None = None,
                                         credential_id: int | None = None, store: Any = None,
                                         url: str | None = None) -> dict[str, Any]:
        """Inject a worker session's cookies/storage into the task's browser context."""
        entry = self.require(task_id)
        store = store if store is not None else entry.store
        if store is None:
            raise BrowserBridgeError("import_from_worker_session needs store=...")
        if not session_id and not credential_id:
            raise BrowserBridgeError("session_id or credential_id is required")
        result: dict[str, Any] = {"cookies": 0, "origins": 0, "source": ""}
        target = url or ""
        if session_id:
            getter = getattr(store, "get_session", None)
            if not callable(getter):
                raise BrowserBridgeError("store does not support worker sessions (no get_session)")
            rec = await getter(int(session_id))
            if rec is None:
                raise BrowserBridgeError(f"worker session {session_id} not found")
            if str(rec.get("task_id")) != entry.task_id:
                raise BrowserBridgeError(f"worker session {session_id} belongs to another task")
            data = rec.get("data") if isinstance(rec.get("data"), dict) else {}
            target = target or str(rec.get("target") or "")
            state = data.get("storage_state")
            if isinstance(state, dict):
                counts = await self.import_storage_state(task_id, state, url=target or None)
                result.update(cookies=counts["cookies"], origins=counts["origins"])
            else:
                flat = data.get("cookies") or {}
                if isinstance(flat, dict) and flat:
                    if not target:
                        raise BrowserBridgeError(
                            "worker session has no target; pass url=... to import its cookies")
                    result["cookies"] = await self.import_cookies(task_id, flat, url=target)
            result["source"] = "session"
            return result

        getter = getattr(store, "get_credential", None)
        if not callable(getter):
            raise BrowserBridgeError("store does not support credentials (no get_credential)")
        cred = await getter(int(credential_id))
        if cred is None:
            raise BrowserBridgeError(f"credential {credential_id} not found")
        if str(cred.get("task_id")) != entry.task_id:
            raise BrowserBridgeError(f"credential {credential_id} belongs to another task")
        target = target or str(cred.get("endpoint") or "")
        pairs = _parse_cookie_string(str(cred.get("cookie") or ""))
        if pairs:
            if not target:
                raise BrowserBridgeError(
                    "credential has no endpoint; pass url=... to import its cookies")
            result["cookies"] = await self.import_cookies(task_id, pairs, url=target)
        result["source"] = "credential"
        return result

    # -- operator takeover hooks (operator_handoff state machine) --------- #
    def _apply_handoff(self, rec: dict[str, Any] | None) -> None:
        if not isinstance(rec, dict):
            return
        entry = self._tasks.get(str(rec.get("task_id") or ""))
        if entry is None:
            return
        entry.handoff_id = str(rec.get("id") or "")
        entry.handoff_status = str(rec.get("status") or "")
        entry.handoff_intent = rec.get("intent_id")

    async def _reconcile_handoff(self, entry: TaskBrowser) -> dict[str, Any] | None:
        if not entry.handoff_id or entry.store is None:
            return None
        rec = await oh.get_handoff(entry.store, entry.handoff_id)
        if rec is not None:
            self._apply_handoff(rec)
        return rec

    def _handoff_store(self, store: Any, handoff_id: str | None = None) -> Any:
        """Fall back to the store the task's browser was started with."""
        if store is not None:
            return store
        for entry in self._tasks.values():
            if entry.store is not None and (handoff_id is None or entry.handoff_id == handoff_id):
                return entry.store
        return None

    async def request_takeover(self, store: Any, task_id: str, *, phase: str = "browser",
                               intent_id: Any = None, reason: str = "",
                               requested_by: str = "agent") -> dict[str, Any]:
        """Open an operator handoff for this task's browser (reuses an active one).

        Phases are operator_handoff's canonical ones (captcha/sms/2fa/browser,
        aliases accepted).  The agent-facing page calls stay gated from now
        until the handoff is handed back or denied.
        """
        entry = self.require(task_id)
        if store is None:
            store = entry.store
        with contextlib.suppress(oh.HandoffError):
            for rec in await oh.list_handoffs(store, task_id=entry.task_id, limit=20):
                if rec.get("status") in (oh.STATUS_PENDING, oh.STATUS_APPROVED):
                    self._apply_handoff(rec)
                    return rec
        rec = await oh.request_handoff(
            store, entry.task_id, phase,
            intent_id=entry.intent_id if intent_id is None else intent_id,
            reason=reason, requested_by=requested_by)
        self._apply_handoff(rec)
        return rec

    async def approve_takeover(self, store: Any, handoff_id: str, *, actor: str = "operator",
                               note: str = "") -> dict[str, Any]:
        """Approve a pending handoff and mark the page as operator-controlled."""
        store = self._handoff_store(store, handoff_id)
        rec = await oh.approve_handoff(store, handoff_id, actor=actor, note=note)
        self._apply_handoff(rec)
        return rec

    async def deny_takeover(self, store: Any, handoff_id: str, *, actor: str = "operator",
                            note: str = "") -> dict[str, Any]:
        """Deny a pending handoff; the agent-facing gate is released."""
        store = self._handoff_store(store, handoff_id)
        rec = await oh.deny_handoff(store, handoff_id, actor=actor, note=note)
        self._apply_handoff(rec)
        return rec

    async def handback_takeover(self, store: Any, handoff_id: str, *, actor: str = "operator",
                                note: str = "", export: bool = True) -> dict[str, Any]:
        """Hand the page back; the same context continues and its state is refreshed.

        With ``export=True`` (default) the post-takeover storage_state is
        stored on the task entry (``entry.last_state``) and can be fetched via
        ``export_storage_state`` / ``export_to_worker_session``.
        """
        store = self._handoff_store(store, handoff_id)
        rec = await oh.handback_handoff(store, handoff_id, actor=actor, note=note)
        self._apply_handoff(rec)
        entry = self._tasks.get(str(rec.get("task_id") or ""))
        if export and entry is not None and not entry.closed:
            with contextlib.suppress(Exception):
                await self.export_storage_state(entry.task_id)
        return rec

    async def wait_takeover(self, store: Any, handoff_id: str, *, until: str = "closed",
                            timeout: float | None = None,
                            interval: float = 0.2) -> dict[str, Any]:
        """Poll a handoff record without blocking the event loop.

        ``until='decided'`` returns once approved or denied; ``until='closed'``
        returns once denied or handed back.  The task entry's operator gate is
        updated on every poll.  Raises ``asyncio.TimeoutError`` on timeout.
        """
        if until not in ("decided", "closed"):
            raise BrowserBridgeError("until must be 'decided' or 'closed'")
        store = self._handoff_store(store, handoff_id)
        deadline = None if timeout is None else time.monotonic() + max(0.0, float(timeout))
        step = max(0.01, float(interval))
        while True:
            rec = await oh.get_handoff(store, handoff_id)
            if rec is None:
                raise oh.HandoffError(f"handoff not found: {handoff_id!r}")
            self._apply_handoff(rec)
            status = rec.get("status")
            if until == "decided" and status != oh.STATUS_PENDING:
                return rec
            if until == "closed" and status in (oh.STATUS_DENIED, oh.STATUS_HANDED_BACK):
                return rec
            if deadline is not None and time.monotonic() >= deadline:
                raise asyncio.TimeoutError(
                    f"timed out waiting for handoff {handoff_id!r} "
                    f"(status={status!r}, until={until!r})")
            await asyncio.sleep(step)

    async def sync_takeover(self, store: Any, task_id: str) -> dict[str, Any] | None:
        """Attach the task's active (pending/approved) or newest handoff to its context."""
        entry = self.require(task_id)
        if store is None:
            store = entry.store
        recs = await oh.list_handoffs(store, task_id=entry.task_id, limit=20)
        if not recs:
            return None
        rec = next((r for r in recs
                    if r.get("status") in (oh.STATUS_PENDING, oh.STATUS_APPROVED)), recs[0])
        self._apply_handoff(rec)
        return rec

    async def takeover_state(self, store: Any, task_id: str) -> dict[str, Any]:
        """Operator-UI friendly snapshot: handoff record + gate + live browser state."""
        entry = self.get(task_id)
        rec: dict[str, Any] | None = None
        if entry is not None:
            rec = await self.sync_takeover(store, task_id)
        else:
            with contextlib.suppress(Exception):
                recs = await oh.list_handoffs(store, task_id=task_id, limit=20)
                rec = next((r for r in recs
                            if r.get("status") in (oh.STATUS_PENDING, oh.STATUS_APPROVED)),
                           recs[0] if recs else None)
        status = str((rec or {}).get("status") or "")
        return {
            "task_id": task_id,
            "browser": entry is not None,
            "url": entry.url if entry is not None else "",
            "handoff": rec,
            "handoff_id": (rec or {}).get("id", ""),
            "handoff_status": status,
            "operator_active": status == oh.STATUS_APPROVED,
            "agent_blocked": status in (oh.STATUS_PENDING, oh.STATUS_APPROVED),
            "captures": entry.capture_count if entry is not None else 0,
        }


# --------------------------------------------------------------------------- #
# Process singleton + module-level helpers
# --------------------------------------------------------------------------- #
bridge = BrowserBridge()


def playwright_available() -> bool:
    return BrowserBridge.playwright_available()


def get(task_id: str) -> TaskBrowser | None:
    return bridge.get(task_id)


def status(task_id: str | None = None) -> dict[str, Any]:
    return bridge.status(task_id)


def set_intent(task_id: str, intent_id: int = 0) -> None:
    bridge.set_intent(task_id, intent_id)


def lock(task_id: str) -> asyncio.Lock:
    return bridge.lock(task_id)


async def start(task_id: str, **kwargs: Any) -> TaskBrowser:
    return await bridge.start(task_id, **kwargs)


async def page(task_id: str, **kwargs: Any) -> Any:
    return await bridge.page(task_id, **kwargs)


async def goto(task_id: str, url: str, **kwargs: Any) -> Any:
    return await bridge.goto(task_id, url, **kwargs)


async def screenshot(task_id: str, **kwargs: Any) -> bytes:
    return await bridge.screenshot(task_id, **kwargs)


async def close(task_id: str) -> bool:
    return await bridge.close_task(task_id)


async def close_all() -> None:
    await bridge.close_all()


async def flush(task_id: str | None = None) -> None:
    await bridge.flush(task_id)


async def export_cookies(task_id: str, **kwargs: Any) -> list[dict[str, Any]]:
    return await bridge.export_cookies(task_id, **kwargs)


async def export_cookie_header(task_id: str, **kwargs: Any) -> str:
    return await bridge.export_cookie_header(task_id, **kwargs)


async def import_cookies(task_id: str, cookies: Any, **kwargs: Any) -> int:
    return await bridge.import_cookies(task_id, cookies, **kwargs)


async def export_storage_state(task_id: str) -> dict[str, Any]:
    return await bridge.export_storage_state(task_id)


async def import_storage_state(task_id: str, state: dict[str, Any],
                               **kwargs: Any) -> dict[str, int]:
    return await bridge.import_storage_state(task_id, state, **kwargs)


async def export_to_worker_session(task_id: str, **kwargs: Any) -> dict[str, Any]:
    return await bridge.export_to_worker_session(task_id, **kwargs)


async def import_from_worker_session(task_id: str, **kwargs: Any) -> dict[str, Any]:
    return await bridge.import_from_worker_session(task_id, **kwargs)


async def request_takeover(store: Any, task_id: str, **kwargs: Any) -> dict[str, Any]:
    return await bridge.request_takeover(store, task_id, **kwargs)


async def approve_takeover(store: Any, handoff_id: str, **kwargs: Any) -> dict[str, Any]:
    return await bridge.approve_takeover(store, handoff_id, **kwargs)


async def deny_takeover(store: Any, handoff_id: str, **kwargs: Any) -> dict[str, Any]:
    return await bridge.deny_takeover(store, handoff_id, **kwargs)


async def handback_takeover(store: Any, handoff_id: str, **kwargs: Any) -> dict[str, Any]:
    return await bridge.handback_takeover(store, handoff_id, **kwargs)


async def wait_takeover(store: Any, handoff_id: str, **kwargs: Any) -> dict[str, Any]:
    return await bridge.wait_takeover(store, handoff_id, **kwargs)


async def sync_takeover(store: Any, task_id: str) -> dict[str, Any] | None:
    return await bridge.sync_takeover(store, task_id)


async def takeover_state(store: Any, task_id: str) -> dict[str, Any]:
    return await bridge.takeover_state(store, task_id)
