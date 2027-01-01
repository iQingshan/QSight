"""Worker-facing default browser execution adapter.

Why
---
``core.browser_bridge`` already owned a shared Playwright context per task,
traffic capture, cookie/storage-state handoff and operator takeover, yet no
worker tool called it: ``browse`` was a plain HTTP GET, so generic SPA /
JS-obfuscated / login / captcha tasks never ran their JavaScript.  This module
is the missing worker-facing layer:

* ``action="open"`` renders a page in the task's shared context (JS executed;
  title/text/links/scripts/forms/localStorage/Cookie names surfaced) and every
  HTTP request/response goes to the existing ``exchanges`` table;
* ``action="fill" / "click" / "press" / "eval" / "wait"`` drive the rendered
  page (login forms, SPA navigation, JS challenges, obfuscated flows);
* ``action="capture" / "report"`` list what the browser actually requested and
  build a replay-oriented report; ``action="replay"`` re-issues one captured
  request through the same ``http_request`` function (scope + egress gate +
  credential injection + ledger stay intact), attaching the browser's current
  cookie for that URL, and records the result;
* ``action="session_export" / "session_import"`` hand the browser login state
  to worker sessions/credentials and back.  Both a raw ``Cookie`` header /
  ``{name: value}`` map and an existing ``session_id`` / ``credential_id`` are
  accepted -- nothing here is target-specific;
* ``action="takeover"`` opens the existing operator handoff for captcha / SMS /
  2FA / browser challenges, and ``status`` reports the live gate.

No new persistent state: contexts, traffic and session rows all belong to
``browser_bridge`` + ``Store``.  The adapter is a thin, mock-testable layer.
Results never print cookie values or secrets: export returns names + ids only.
"""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import json
import re
import time
from pathlib import Path
from typing import Any, Awaitable, Callable
from urllib.parse import urlsplit

from qsight.core import browser_bridge as bb

__all__ = [
    "BROWSER_ACTIONS",
    "BrowserAdapter",
    "BrowserAdapterError",
    "browser_signals",
    "should_bind_browser",
    "run_browser",
    "bind_browser_tools",
]

#: Browser signals that must be enough to bind the browser adapter for a worker,
#: independently of the browser_client role.  Kept generic (no target names).
_BROWSER_SIGNAL_RE = re.compile(
    r"浏览器|browser|playwright|无头|headless|页面渲染|客户端渲染|js\s*渲染|渲染后|"
    r"\bspa\b|单页应用|单页|前端|js\s*challenge|challenge|风控|验证码|"
    r"captcha|cloudflare|acw_sc|waf\s*挑战|挑战\s*cookie|challenge\s*cookie|\bdom\b|"
    r"前端打包|chunk|签名参数|sign\s*参数|页面交互|自动点击|表单渲染|js\s*文件|"
    r"js\s*混淆|混淆\s*js|obfuscat|js\s*加密|前端加密|加密\s*js|js\s*壳|wasm|"
    r"登录页|登录流程|登录接口|登录表单|登录|login\b|sign\s*in|signin|"
    r"滑块|滑动验证|人机验证|turnstile|recaptcha|hcaptcha|短信验证|2fa|otp|"
    r"cookie|会话",
    re.I,
)

#: Actions accepted by the worker tool (aliases are resolved in ``run``).
BROWSER_ACTIONS = (
    "open", "snapshot", "fill", "click", "press", "eval", "wait",
    "capture", "report", "replay",
    "session_export", "session_import", "takeover", "status", "close",
)

#: Headers that must never be copied from a capture into a replay: either
#: hop-by-hop, recomputed by httpx, or redacted by the bridge (value
#: ``[redacted]`` is skipped separately).
_HOP_HEADERS = frozenset({
    "host", "content-length", "connection", "keep-alive", "proxy-connection",
    "transfer-encoding", "upgrade", "accept-encoding", "te", "trailer",
})

_SNAPSHOT_JS = """(() => {
  try {
    const uniq = (arr) => [...new Set(arr)];
    const txt = (document.body ? document.body.innerText : "") || "";
    return {
      title: document.title || "",
      text: txt.slice(0, 30000),
      html_len: document.documentElement ? document.documentElement.outerHTML.length : 0,
      links: uniq([...document.querySelectorAll("a[href]")].map((a) => a.href)).slice(0, 80),
      scripts: uniq([...document.querySelectorAll("script[src]")].map((s) => s.src)).slice(0, 60),
      forms: [...document.querySelectorAll("form")].slice(0, 12).map((f) => ({
        action: f.action, method: f.method, id: f.id || "",
        inputs: [...f.querySelectorAll("input,select,textarea,button")].map((i) => ({
          name: i.name || i.id || "", type: i.type || "",
          placeholder: i.placeholder || "",
          value: i.type === "password" ? "" : (i.value || ""),
        })).slice(0, 20),
      })),
      storage_keys: Object.keys(localStorage || {}).slice(0, 40),
      cookies: (document.cookie || "").split(";").filter(Boolean)
        .map((c) => c.trim().split("=")[0]).slice(0, 40),
      body_html_head: document.body ? document.body.innerHTML.slice(0, 8000) : "",
    };
  } catch (e) { return {error: String(e).slice(0, 200)}; }
})()"""


class BrowserAdapterError(RuntimeError):
    """Invalid adapter input (bad action, missing capture, missing url, ...)."""


def _int(value: Any, default: int = 0) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return default


def _clip(text: Any, limit: int = 600) -> str:
    s = str(text if text is not None else "")
    return s if len(s) <= limit else s[: max(0, limit - 1)] + "…"


def _host(url: Any) -> str:
    try:
        return str(urlsplit(str(url or "")).hostname or "")
    except Exception:  # noqa: BLE001
        return ""


def _parse_cookie_header(raw: Any) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in str(raw or "").split(";"):
        if "=" not in part:
            continue
        name, value = part.split("=", 1)
        if name.strip():
            out[name.strip()] = value.strip()
    return out


def _headers_from_text(raw: Any) -> dict[str, str]:
    """Parse the bridge's ``"Key: Value"`` header text (skip empty/redacted)."""
    out: dict[str, str] = {}
    for line in str(raw or "").splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key, value = key.strip(), value.strip()
        if not key or not value or value == "[redacted]":
            continue
        out[key] = value
    return out


def browser_signals(summary: str) -> bool:
    """True when an intent summary carries generic browser-execution signals."""
    return bool(_BROWSER_SIGNAL_RE.search(str(summary or "")))


def should_bind_browser(summary: str, role: str = "") -> bool:
    """Default binding rule: browser signals OR the browser_client role."""
    if browser_signals(summary):
        return True
    try:
        from qsight.core import roles as _roles

        return _roles.normalize_role(str(role or "")) == "browser_client"
    except Exception:  # noqa: BLE001
        return str(role or "").strip().lower() in ("browser", "browser_client", "browserclient")


def bind_browser_tools(summary: str, role: str = "") -> set[str]:
    """Worker tool names to add for browser tasks (``browser`` + legacy ``browse``)."""
    return {"browser", "browse"} if should_bind_browser(summary, role) else set()


def _json_text(value: Any, limit: int = 4000) -> str:
    try:
        text = json.dumps(value, ensure_ascii=False, default=str)
    except Exception:  # noqa: BLE001
        text = str(value)
    return _clip(text, limit)


class BrowserAdapter:
    """One worker call against the task's shared browser context."""

    def __init__(self, ctx: Any, *, bridge: Any = None,
                 http_fn: Callable[..., Awaitable[str]] | None = None) -> None:
        self.ctx = ctx
        self._bridge = bridge
        self.http_fn = http_fn

    # -- context helpers --------------------------------------------------- #
    @property
    def bridge(self) -> Any:
        return self._bridge if self._bridge is not None else bb.bridge

    @property
    def task_id(self) -> str:
        return str(getattr(self.ctx, "task_id", "") or "").strip()

    @property
    def store(self) -> Any:
        return getattr(self.ctx, "store", None)

    @property
    def intent_id(self) -> int:
        return _int(getattr(self.ctx, "intent_id", 0))

    @property
    def memo(self) -> dict[str, Any]:
        """Task-level scratch for replay/report history (survives worker calls)."""
        try:
            tm = getattr(self.ctx, "task_memo", None)
            if isinstance(tm, dict):
                box = tm.setdefault("browser_adapter", {})
                if isinstance(box, dict):
                    return box
        except Exception:  # noqa: BLE001
            pass
        ex = getattr(self.ctx, "extra", None)
        if isinstance(ex, dict):
            box = ex.setdefault("browser_adapter", {})
            if isinstance(box, dict):
                return box
        return {}

    def _check_scope(self, url: str) -> None:
        policy = getattr(self.ctx, "policy", None)
        if policy is not None and hasattr(policy, "check_url"):
            policy.check_url(str(url))

    def _entry(self) -> Any:
        try:
            return self.bridge.get(self.task_id)
        except Exception:  # noqa: BLE001
            return None

    async def _ensure_context(self) -> Any:
        entry = self._entry()
        if entry is not None:
            with contextlib.suppress(Exception):
                self.bridge.set_intent(self.task_id, self.intent_id)
            if getattr(entry, "store", None) is None and self.store is not None:
                entry.store = self.store
            # task-40：已有上下文也要更新/安装 scope guard。优先走 bridge 的
            # set_url_guard（会装 route），fake bridge 没有该 API 时退回直接
            # 更新 entry.url_guard 并由 bridge 安装路由。
            _guard = self._check_scope
            _updated = False
            _setter = getattr(self.bridge, "set_url_guard", None)
            if callable(_setter):
                try:
                    _res = _setter(self.task_id, _guard)
                    if inspect.isawaitable(_res):
                        await _res
                    _updated = True
                except Exception:  # noqa: BLE001
                    _updated = False
            if not _updated:
                with contextlib.suppress(Exception):
                    entry.url_guard = _guard
                _installer = getattr(self.bridge, "_install_route", None)
                if callable(_installer):
                    with contextlib.suppress(Exception):
                        _res = _installer(entry)
                        if inspect.isawaitable(_res):
                            await _res
            return entry
        try:
            entry = await self.bridge.start(
                self.task_id, store=self.store, intent_id=self.intent_id,
                url_guard=self._check_scope)
        except bb.BrowserBridgeError:
            raise
        except Exception as exc:  # noqa: BLE001 - missing chromium/broken launch
            raise bb.PlaywrightUnavailable(
                "无法启动共享 Playwright/Chromium："
                f"{type(exc).__name__}: {_clip(str(exc), 240)}") from exc
        return entry

    async def _page(self) -> Any:
        return await self.bridge.page(self.task_id)

    async def _settle(self, page: Any, wait_ms: Any) -> None:
        ms = max(0, min(_int(wait_ms), 30000))
        if not ms:
            return
        waiter = getattr(page, "wait_for_timeout", None)
        if callable(waiter):
            with contextlib.suppress(Exception):
                await waiter(ms)
                return
        await asyncio.sleep(ms / 1000.0)

    async def _record(self, tool: str, ok: bool, started: float, target: str = "") -> None:
        store = self.store
        recorder = getattr(store, "record_tool_run", None)
        if not callable(recorder):
            return
        with contextlib.suppress(Exception):
            await recorder(
                self.task_id, self.intent_id, tool, bool(ok),
                int((time.monotonic() - started) * 1000),
                "allow" if ok else "deny", target=target)

    def _nav_status(self, resp: Any, final_url: str) -> int:
        status = 0
        if isinstance(resp, dict):
            status = _int(resp.get("status"))
        elif resp is not None:
            status = _int(getattr(resp, "status", 0))
        if status:
            return status
        try:
            for rec in reversed(self.bridge.recent_exchanges(self.task_id, limit=20)):
                if rec.get("url") == final_url and rec.get("status"):
                    return _int(rec["status"])
        except Exception:  # noqa: BLE001
            pass
        return 0

    # -- page snapshot ----------------------------------------------------- #
    async def _cookie_names(self, url: str = "") -> list[str]:
        names: set[str] = set()
        try:
            cookies = await self.bridge.export_cookies(
                self.task_id, urls=[url] if url else None)
            for c in cookies or []:
                if isinstance(c, dict) and c.get("name"):
                    names.add(str(c["name"]))
        except Exception:  # noqa: BLE001
            pass
        return sorted(names)

    async def _snapshot(self, page: Any, max_chars: int = 6000) -> dict[str, Any]:
        final_url = str(getattr(page, "url", "") or "")
        data: Any = None
        evaluate = getattr(page, "evaluate", None)
        if callable(evaluate):
            with contextlib.suppress(Exception):
                data = await evaluate(_SNAPSHOT_JS)
        if not isinstance(data, dict):
            data = {}
        title = str(data.get("title") or "")
        if not title:
            title_fn = getattr(page, "title", None)
            if callable(title_fn):
                with contextlib.suppress(Exception):
                    title = str(await title_fn())
        html = str(data.get("body_html_head") or "")
        if not html:
            content_fn = getattr(page, "content", None)
            if callable(content_fn):
                with contextlib.suppress(Exception):
                    html = str(await content_fn() or "")
        text = str(data.get("text") or "")
        if not text and html:
            text = re.sub(r"<[^>]+>", " ", html)
            text = re.sub(r"\s+", " ", text).strip()
        cap = max(500, min(_int(max_chars, 6000), 30000))
        cookies = await self._cookie_names(final_url)
        for name in data.get("cookies") or []:
            if name and str(name) not in cookies:
                cookies.append(str(name))
        return {
            "url": final_url,
            "title": title,
            "text": text[:cap],
            "html_head": html[: min(cap, 12000)],
            "html_len": _int(data.get("html_len"), len(html)),
            "links": [str(x) for x in (data.get("links") or [])][:40],
            "scripts": [str(x) for x in (data.get("scripts") or [])][:25],
            "forms": data.get("forms") if isinstance(data.get("forms"), list) else [],
            "storage_keys": [str(x) for x in (data.get("storage_keys") or [])][:30],
            "cookies": cookies[:40],
            "console_errors": list(getattr(self._entry(), "console_errors", []) or [])[-10:],
            "error": str(data.get("error") or ""),
        }

    def _format_snapshot(self, snap: dict[str, Any], *, requested_url: str,
                         status: int, max_chars: int, entry: Any = None,
                         warning: str = "", shot_path: str = "") -> str:
        final_url = snap.get("url") or requested_url
        lines: list[str] = []
        if status:
            lines.append(f"GET {requested_url} -> {status}")
        else:
            lines.append(f"渲染 {requested_url}（未取得 HTTP 状态码；SPA/导航可能由前端完成）")
        if final_url and final_url != requested_url:
            lines.append(f"最终 URL: {final_url}")
        lines.append(f"标题: {snap.get('title') or '-'}  | html_len={snap.get('html_len') or 0}")
        if warning:
            lines.append(f"导航告警: {warning}")
        if snap.get("error"):
            lines.append(f"页面脚本告警: {snap['error']}")
        if snap.get("text"):
            lines.append("正文:\n" + str(snap["text"])[:max_chars])
        if snap.get("links"):
            lines.append("链接（前 25）:\n" + "\n".join(f"- {x}" for x in snap["links"][:25]))
        if snap.get("scripts"):
            lines.append("脚本（前 20）:\n" + "\n".join(f"- {x}" for x in snap["scripts"][:20]))
        if snap.get("forms"):
            lines.append("表单: " + _json_text(snap["forms"], 900))
        if snap.get("console_errors"):
            lines.append("控制台错误（前 8）:\n"
                         + "\n".join(f"- {e}" for e in snap["console_errors"][:8]))
        if snap.get("storage_keys") or snap.get("cookies"):
            lines.append(f"localStorage 键: {snap.get('storage_keys') or []} | "
                         f"Cookie 名: {snap.get('cookies') or []}")
        captures = _int(getattr(entry, "capture_count", 0))
        lines.append(
            f"网络捕获: {captures} 条（`action=\"capture\"` 查看，`action=\"replay\"` 重放；"
            "Cookie 值不打印，用 session_export 交接到 worker 会话）")
        blocked = list(getattr(entry, "blocked", None) or [])
        if blocked:
            sample = ", ".join(str(b.get("url") or "")[:90] for b in blocked[:3])
            lines.append(
                f"越界拦截: {len(blocked)} 个 URL（scope/egress 未通过，已 route.abort，"
                f"未计入 exchanges；例如 {sample}）")
        if shot_path:
            lines.append(f"截图: {shot_path}")
        return "\n".join(lines)

    # -- actions ----------------------------------------------------------- #
    async def open_page(self, url: str = "", wait_ms: int = 1200, max_chars: int = 6000,
                        screenshot: bool = False, **_: Any) -> str:
        url = str(url or "").strip()
        if not url:
            return "ERROR: action=open 需要 url"
        if not url.lower().startswith(("http://", "https://")):
            return "ERROR: 只支持 http(s) URL"
        try:
            self._check_scope(url)
        except Exception as exc:  # ScopeViolation
            return f"ERROR: 越界/不允许访问 `{url[:140]}`：{exc}"

        entry = await self._ensure_context()
        resp: Any = None
        warning = ""
        try:
            resp = await self.bridge.goto(self.task_id, url, wait_until="domcontentloaded")
        except bb.TakeoverActive:
            raise
        except bb.BrowserBridgeError:
            raise
        except Exception as exc:  # noqa: BLE001 - timeout / net error: snapshot may still help
            warning = f"{type(exc).__name__}: {_clip(str(exc), 240)}"

        page = await self._page()
        final_url = str(getattr(page, "url", "") or "")
        if warning and not final_url.lower().startswith(("http://", "https://")):
            return f"ERROR: 页面渲染失败 `{url[:140]}`：{warning}"
        await self._settle(page, wait_ms)
        with contextlib.suppress(Exception):
            await self.bridge.flush(self.task_id)
        status = self._nav_status(resp, final_url)
        with contextlib.suppress(Exception):
            self.memo["last_status"] = status
            self.memo["last_url"] = final_url or url
        snap = await self._snapshot(page, max_chars)
        shot_path = ""
        if screenshot:
            try:
                png = bytes(await self.bridge.screenshot(self.task_id, full_page=True))
                path = Path(getattr(self.ctx, "workdir", ".") or ".") / (
                    f"browser-{int(time.time() * 1000)}.png")
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(png)
                shot_path = str(path)
            except Exception as exc:  # noqa: BLE001
                shot_path = f"（截图失败：{type(exc).__name__}: {_clip(str(exc), 120)}）"
        return self._format_snapshot(
            snap, requested_url=url, status=status, max_chars=max_chars,
            entry=entry, warning=warning, shot_path=shot_path)

    async def snapshot_page(self, max_chars: int = 6000, screenshot: bool = False,
                            **_: Any) -> str:
        entry = self._entry()
        if entry is None:
            return "ERROR: 还没有浏览器上下文；先 `browser(action=\"open\", url=...)`"
        page = await self._page()
        await self._settle(page, 0)
        snap = await self._snapshot(page, max_chars)
        status = 0
        try:
            recs = self.bridge.recent_exchanges(self.task_id, limit=20)
            for rec in reversed(recs):
                if rec.get("url") == snap.get("url") and rec.get("status"):
                    status = _int(rec["status"])
                    break
        except Exception:  # noqa: BLE001
            pass
        shot_path = ""
        if screenshot:
            try:
                png = bytes(await self.bridge.screenshot(self.task_id, full_page=True))
                path = Path(getattr(self.ctx, "workdir", ".") or ".") / (
                    f"browser-{int(time.time() * 1000)}.png")
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(png)
                shot_path = str(path)
            except Exception as exc:  # noqa: BLE001
                shot_path = f"（截图失败：{type(exc).__name__}: {_clip(str(exc), 120)}）"
        return self._format_snapshot(
            snap, requested_url=str(snap.get("url") or ""), status=status,
            max_chars=max_chars, entry=entry, shot_path=shot_path)

    async def _interact(self, action: str, selector: str = "", value: str = "",
                        key: str = "", wait_ms: int = 400, max_chars: int = 6000,
                        **_: Any) -> str:
        entry = self._entry()
        if entry is None:
            return "ERROR: 还没有浏览器上下文；先 `browser(action=\"open\", url=...)`"
        selector = str(selector or "").strip()
        page = await self._page()
        try:
            if action == "fill":
                if not selector:
                    return "ERROR: action=fill 需要 selector（CSS 选择器）"
                fill = getattr(page, "fill", None)
                if callable(fill):
                    await fill(selector, str(value))
                else:
                    await page.locator(selector).fill(str(value))
            elif action == "click":
                if not selector:
                    return "ERROR: action=click 需要 selector（CSS 选择器）"
                click = getattr(page, "click", None)
                if callable(click):
                    await click(selector)
                else:
                    await page.locator(selector).click()
            elif action == "press":
                press = getattr(page, "press", None)
                k = str(key or value or "Enter")
                if selector and callable(press):
                    await press(selector, k)
                else:
                    await page.keyboard.press(k)
            else:
                return f"ERROR: 不支持的交互 action={action!r}"
        except Exception as exc:  # noqa: BLE001
            return (f"ERROR: {action} 失败（selector={selector!r}）："
                    f"{type(exc).__name__}: {_clip(str(exc), 240)}")
        await self._settle(page, wait_ms)
        with contextlib.suppress(Exception):
            await self.bridge.flush(self.task_id)
        final_url = str(getattr(page, "url", "") or "")
        warning = ""
        if final_url.lower().startswith(("http://", "https://")):
            try:
                self._check_scope(final_url)
            except Exception as exc:  # noqa: BLE001
                warning = f"页面已跳到授权范围外：{exc}"
        snap = await self._snapshot(page, max_chars)
        status = 0
        try:
            for rec in reversed(self.bridge.recent_exchanges(self.task_id, limit=20)):
                if rec.get("url") == final_url and rec.get("status"):
                    status = _int(rec["status"])
                    break
        except Exception:  # noqa: BLE001
            pass
        head = (f"已完成 {action}：{selector or '-'}"
                + (f" = {_clip(value, 80)}" if value else ""))
        if warning:
            head += f"\n[警告] {warning}"
        return head + "\n" + self._format_snapshot(
            snap, requested_url=final_url, status=status, max_chars=max_chars, entry=entry)

    async def eval_page(self, script: str = "", max_chars: int = 6000, **_: Any) -> str:
        entry = self._entry()
        if entry is None:
            return "ERROR: 还没有浏览器上下文；先 `browser(action=\"open\", url=...)`"
        script = str(script or "").strip()
        if not script:
            return "ERROR: action=eval 需要 script（JS 表达式）"
        page = await self._page()
        try:
            result = await page.evaluate(script)
        except Exception as exc:  # noqa: BLE001
            return f"ERROR: eval 失败：{type(exc).__name__}: {_clip(str(exc), 240)}"
        return "eval 结果:\n" + _json_text(result, max(500, min(_int(max_chars, 6000), 30000)))

    async def wait_page(self, wait_ms: int = 0, selector: str = "", **_: Any) -> str:
        entry = self._entry()
        if entry is None:
            return "ERROR: 还没有浏览器上下文；先 `browser(action=\"open\", url=...)`"
        page = await self._page()
        selector = str(selector or "").strip()
        if selector:
            fn = getattr(page, "wait_for_selector", None)
            if callable(fn):
                try:
                    await fn(selector, timeout=max(500, min(_int(wait_ms, 5000), 30000)))
                except Exception as exc:  # noqa: BLE001
                    return f"ERROR: 等待 selector={selector!r} 超时/失败：{_clip(str(exc), 200)}"
        await self._settle(page, wait_ms)
        return await self.snapshot_page()

    async def capture_items(self, *, limit: int = 50) -> list[dict[str, Any]]:
        """Chronological (oldest -> newest) metadata for captured HTTP requests."""
        entry = self._entry()
        if entry is None:
            return []
        n = max(1, min(_int(limit, 50), 200))
        try:
            recent = self.bridge.recent_exchanges(self.task_id, limit=200)
        except Exception:  # noqa: BLE001
            return []
        all_recent = list(recent or [])
        offset = max(0, len(all_recent) - n)
        recent = all_recent[offset:]
        items: list[dict[str, Any]] = []
        for idx, rec in enumerate(recent, offset + 1):
            raw_req = str(rec.get("req_headers") or "")
            req_h = _headers_from_text(raw_req)
            resp_h = {k.lower(): v for k, v in _headers_from_text(rec.get("resp_headers")).items()}
            # Auth headers are redacted in the stored text (value "[redacted]"), so
            # detect them from the raw header names instead of the filtered map.
            has_auth = bool(re.search(
                r"(?im)^\s*(authorization|cookie|x-api-key|x-auth-token|x-csrf-token|"
                r"x-xsrf-token)\s*:", raw_req))
            items.append({
                "index": idx,
                "method": str(rec.get("method") or "GET").upper(),
                "url": str(rec.get("url") or ""),
                "status": _int(rec.get("status")),
                "intent_id": _int(rec.get("intent_id")),
                "req_bytes": len(str(rec.get("req_body") or "")),
                "resp_bytes": len(str(rec.get("resp_body") or "")),
                "req_content_type": req_h.get("Content-Type", ""),
                "resp_content_type": resp_h.get("content-type", ""),
                "has_auth": has_auth,
                "error": str(rec.get("error") or ""),
            })
        return items

    def _capture_report(self, items: list[dict[str, Any]], *, limit: int = 50) -> str:
        if not items:
            return "（浏览器尚未捕获到 HTTP 请求：先 `action=\"open\"` 并做页面交互）"
        lines = [f"浏览器网络捕获（最近 {len(items)} 条，按时间序，序号可用于 replay）"]
        for it in items[-max(1, _int(limit, 50)):]:
            extra = ""
            if it["error"]:
                extra += f" error={it['error']}"
            if it["req_bytes"]:
                extra += f" req={it['req_bytes']}B"
            if it["resp_bytes"]:
                extra += f" resp={it['resp_bytes']}B"
            if it["has_auth"]:
                extra += " auth=yes"
            if it["req_content_type"]:
                extra += f" ct={_clip(it['req_content_type'], 40)}"
            lines.append(f"- #{it['index']} {it['method']} {it['url']} -> {it['status']}{extra}")
        endpoints: dict[str, int] = {}
        for it in items:
            key = f"{it['method']} {it['url'].split('?')[0]}"
            endpoints[key] = endpoints.get(key, 0) + 1
        lines.append("去重端点（前 20）:")
        for key, count in list(endpoints.items())[:20]:
            lines.append(f"- {key} ×{count}")
        lines.append("下一步: `action=\"replay\" capture_index=<#>` 用同一会话重放；"
                     "`action=\"report\"` 汇总捕获+重放+会话。")
        return "\n".join(lines)

    async def capture_report(self, limit: int = 50, **_: Any) -> str:
        items = await self.capture_items(limit=limit)
        return self._capture_report(items, limit=limit)

    async def report_text(self, limit: int = 50, path: str = "", **_: Any) -> str:
        items = await self.capture_items(limit=limit)
        lines = ["## 浏览器捕获→重放报告", f"task={self.task_id} 捕获条数={len(items)}"]
        lines.append(self._capture_report(items, limit=limit))
        replays = list(self.memo.get("replays") or [])[-20:]
        if replays:
            lines.append("\n### 重放记录")
            for r in replays:
                lines.append(
                    f"- #{r.get('capture_index') or '-'} {r.get('method')} {r.get('url')} "
                    f"-> HTTP {r.get('status') or 0} (ok={r.get('ok')}, "
                    f"exchange#{r.get('exchange_id') or 0})")
        else:
            lines.append("\n（还没有重放记录；用 action=\"replay\" 重放一条捕获请求）")
        sessions = list(self.memo.get("sessions") or [])[-5:]
        if sessions:
            lines.append("\n### 会话交接")
            for s in sessions:
                lines.append(
                    f"- {s.get('direction') or 'export'}: session_id={s.get('session_id') or 0}, "
                    f"credential_id={s.get('credential_id') or 0}, "
                    f"cookie_names={s.get('cookie_names') or []}")
        entry = self._entry()
        if entry is not None:
            lines.append(
                f"\n当前页面: {getattr(entry, 'url', '') or '-'} | "
                f"handoff={getattr(entry, 'handoff_status', '') or 'none'}")
        body = "\n".join(lines)
        target = str(path or "").strip()
        if target:
            try:
                base = Path(getattr(self.ctx, "workdir", ".") or ".").resolve()
                out = (base / target).resolve()
                out.relative_to(base)  # reject path traversal / absolute outside workdir
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_text(body + "\n", encoding="utf-8")
                body += f"\n\n报告已写入: {out}"
            except Exception as exc:  # noqa: BLE001
                body += f"\n\n（报告写入失败：{type(exc).__name__}: {_clip(str(exc), 120)}）"
        return body

    async def _resolve_capture(self, *, capture_index: int = 0, exchange_id: int = 0,
                               url: str = "", method: str = "") -> dict[str, Any]:
        """Find one captured request: exchange id, 1-based index, URL, or latest."""
        if exchange_id:
            getter = getattr(self.store, "get_exchange", None)
            rec = await getter(int(exchange_id)) if callable(getter) else None
            if not rec:
                raise BrowserAdapterError(f"exchange#{exchange_id} 不存在")
            if str(rec.get("task_id") or "") != self.task_id:
                raise BrowserAdapterError(f"exchange#{exchange_id} 属于其它任务，拒绝重放")
            return {
                "source": "exchange", "exchange_id": _int(exchange_id), "index": 0,
                "method": str(rec.get("method") or "GET").upper(),
                "url": str(rec.get("url") or ""),
                "req_headers": str(rec.get("req_headers") or ""),
                "req_body": str(rec.get("req_body") or ""),
            }
        recent: list[dict[str, Any]] = []
        if self._entry() is not None:
            with contextlib.suppress(Exception):
                recent = list(self.bridge.recent_exchanges(self.task_id, limit=200))
        method = str(method or "").strip().upper()
        chosen: dict[str, Any] | None = None
        idx = 0
        if capture_index:
            idx = _int(capture_index)
            if idx < 1 or idx > len(recent):
                raise BrowserAdapterError(
                    f"capture_index={capture_index} 超出范围（当前可重放 1..{len(recent)}；"
                    "先 action=\"capture\" 查看序号，或给 exchange_id）")
            chosen = recent[idx - 1]
        elif url:
            target = str(url)
            cands = [r for r in recent if str(r.get("url") or "") == target]
            if not cands:
                cands = [r for r in recent if str(r.get("url") or "").startswith(target)]
            if not cands:
                cands = [r for r in recent if target in str(r.get("url") or "")]
            if method:
                cands = [r for r in cands if str(r.get("method") or "").upper() == method]
            if cands:
                chosen = cands[-1]
                idx = next((i for i, r in enumerate(recent, 1) if r is chosen), 0)
            else:
                if not method:
                    raise BrowserAdapterError(
                        f"没有匹配 url={target!r} 的浏览器捕获；"
                        "用 action=\"capture\" 查看，或改用 exchange_id")
                # Explicit url + method: replay that request with the browser's
                # current cookie (no captured headers/body to inherit).
                return {"source": "explicit", "exchange_id": 0, "index": 0,
                        "method": method or "GET", "url": target,
                        "req_headers": "", "req_body": ""}
        else:
            if not recent:
                raise BrowserAdapterError(
                    "没有可重放的浏览器捕获；先 action=\"open\"，或用 exchange_id 指定流量")
            chosen = recent[-1]
            idx = len(recent)
            if method:
                matches = [r for r in recent
                           if str(r.get("method") or "").upper() == method]
                if matches:
                    chosen = matches[-1]
                    idx = next((i for i, r in enumerate(recent, 1) if r is chosen), 0)
        rec = chosen or {}
        return {
            "source": "capture", "exchange_id": 0, "index": idx,
            "method": str(rec.get("method") or method or "GET").upper(),
            "url": str(rec.get("url") or url or ""),
            "req_headers": str(rec.get("req_headers") or ""),
            "req_body": str(rec.get("req_body") or ""),
        }

    async def _replay_headers(self, capture: dict[str, Any], target_url: str, *,
                              headers: dict[str, str] | None = None,
                              session_id: int = 0, credential_id: int = 0) -> dict[str, str]:
        out: dict[str, str] = {}
        for k, v in _headers_from_text(capture.get("req_headers") or "").items():
            if k.lower() in _HOP_HEADERS:
                continue
            out[k] = v
        for k, v in (headers or {}).items():
            key = str(k or "").strip()
            if not key:
                continue
            if v is None or str(v) == "":
                out.pop(key, None)
                for old in [x for x in out if x.lower() == key.lower()]:
                    out.pop(old, None)
                continue
            out[key] = str(v)
            for old in [x for x in out if x.lower() == key.lower() and x != key]:
                out.pop(old, None)
        low = {k.lower() for k in out}
        if "cookie" not in low and not session_id and not credential_id:
            ck = ""
            with contextlib.suppress(Exception):
                ck = await self.bridge.export_cookie_header(self.task_id, url=target_url)
            if ck:
                out["Cookie"] = ck
        return out

    async def _direct_http(self, method: str, url: str, headers: dict[str, str],
                           body: str, timeout_s: int, follow_redirects: bool) -> tuple[int, str, int]:
        """Replay fallback when no ``http_request`` callback was supplied (e.g. API)."""
        from qsight.core import safety
        from qsight.core.egress_policy import EgressDenied, denial_text

        with contextlib.suppress(Exception):
            if (await safety.is_read_only(self.store, self.task_id)
                    and safety.mutating_http_method(method)):
                raise BrowserAdapterError(
                    f"[只读安全模式] 禁止重放 {method} {url[:100]}：只允许 GET/HEAD/OPTIONS")
        try:
            self._check_scope(url)
        except Exception as exc:  # noqa: BLE001
            raise BrowserAdapterError(f"重放越界 `{url[:140]}`：{exc}") from exc
        client_fn = getattr(self.ctx, "client", None)
        if not callable(client_fn):
            raise BrowserAdapterError("没有可用的 HTTP 客户端（缺少 ctx.client）")
        client = client_fn()
        try:
            resp = await client.request(
                method, url, content=body.encode("utf-8") if body else None,
                headers=headers, follow_redirects=follow_redirects,
                timeout=float(timeout_s or 30))
        except EgressDenied as exc:
            raise BrowserAdapterError(
                f"[越界·egress] 重放未发出：{denial_text(exc.decision)}") from exc
        except Exception as exc:  # noqa: BLE001
            raise BrowserAdapterError(
                f"重放失败：{type(exc).__name__}: {_clip(str(exc), 200)}") from exc
        text = resp.text or ""
        eid = 0
        add = getattr(self.store, "add_exchange", None)
        if callable(add):
            with contextlib.suppress(Exception):
                eid = await add(
                    task_id=self.task_id, intent_id=self.intent_id,
                    method=method, url=url, status=resp.status_code,
                    req_body=body or "", resp_body=text,
                    req_headers="\n".join(f"{k}: {v}" for k, v in headers.items()),
                    resp_headers="\n".join(f"{k}: {v}" for k, v in dict(resp.headers or {}).items()))
        return int(resp.status_code), text, _int(eid)

    async def _replay(self, *, capture_index: int = 0, exchange_id: int = 0,
                      url: str = "", method: str = "", body: str = "",
                      headers: dict[str, str] | None = None, session_id: int = 0,
                      credential_id: int = 0, timeout_s: int = 30,
                      follow_redirects: bool = False, **_: Any) -> dict[str, Any]:
        cap = await self._resolve_capture(
            capture_index=capture_index, exchange_id=exchange_id, url=url, method=method)
        target = str(cap.get("url") or url or "").strip()
        if not target:
            raise BrowserAdapterError("无法确定重放 URL")
        verb = str(method or cap.get("method") or "GET").upper()
        use_body = str(body) if body else str(cap.get("req_body") or "")
        hdrs = await self._replay_headers(
            cap, target, headers=headers, session_id=_int(session_id),
            credential_id=_int(credential_id))
        sid = _int(session_id)
        cid = _int(credential_id)
        eid = 0
        if self.http_fn is not None:
            out = await self.http_fn(
                url=target, method=verb, body=use_body, headers=hdrs,
                credential_id=cid, session_id=str(sid or ""), force=True,
                follow_redirects=bool(follow_redirects), timeout_s=_int(timeout_s, 30))
            out = str(out or "")
            m = re.search(r"->\s*HTTP\s+(\d{3})", out)
            status = _int(m.group(1)) if m else 0
            if not status:
                m2 = re.search(r"\bHTTP\s+(\d{3})\b", out)
                status = _int(m2.group(1)) if m2 else 0
            em = re.search(r"exchange#(\d+)", out)
            eid = _int(em.group(1)) if em else 0
            ok = bool(status) or (bool(out) and not out.lstrip().startswith(("ERROR", "[越界", "[只读")))
        else:
            status, text, eid = await self._direct_http(
                verb, target, hdrs, use_body, _int(timeout_s, 30), bool(follow_redirects))
            out = (f"{verb} {target} -> HTTP {status}（{len(text)}B）"
                   + (f" exchange#{eid}" if eid else "") + f"\n\n{text[:4000]}")
            ok = True
        record = {
            "capture_index": _int(cap.get("index")), "exchange_id": eid,
            "method": verb, "url": target, "status": status, "ok": bool(ok),
            "at": time.time(), "output": out[:4000],
        }
        replays = self.memo.setdefault("replays", [])
        if isinstance(replays, list):
            replays.append(record)
            del replays[:-50]
        return record

    async def replay_text(self, **kw: Any) -> str:
        rec = await self.replay(**kw)
        head = (f"重放 "
                + (f"#{rec['capture_index']} " if rec.get("capture_index") else "")
                + f"{rec['method']} {rec['url']} -> HTTP {rec['status'] or 0}")
        if rec.get("exchange_id"):
            head += f" exchange#{rec['exchange_id']}"
        head += f"（{'成功' if rec.get('ok') else '失败/需检查'}；已写入 exchanges）"
        out = str(rec.get("output") or "")
        # Keep the replay output bounded but include status body / hint for the model.
        return head + "\n" + _clip(out, 5000)

    async def replay(self, **kw: Any) -> dict[str, Any]:
        """Structured replay (used by the API route); raises on invalid input."""
        return await self._replay(**kw)

    # -- session handoff --------------------------------------------------- #
    async def export_session(self, *, url: str = "", label: str = "",
                             session_id: int = 0, **_: Any) -> dict[str, Any]:
        entry = self._entry()
        if entry is None:
            raise BrowserAdapterError(
                "还没有浏览器上下文；先 action=\"open\" 完成登录/渲染，再导出会话")
        target = str(url or getattr(entry, "url", "") or "")
        result = await self.bridge.export_to_worker_session(
            self.task_id, url=target or None, store=self.store, label=str(label or ""),
            session_id=_int(session_id) or None)
        names = sorted(str(k) for k in (result.get("cookies") or {}).keys())
        payload = {
            "task_id": self.task_id, "url": target,
            "session_id": _int(result.get("session_id")), "credential_id": _int(result.get("credential_id")),
            "cookie_names": names, "cookie_count": len(names),
        }
        sessions = self.memo.setdefault("sessions", [])
        if isinstance(sessions, list):
            sessions.append({"direction": "export", **payload, "at": time.time()})
            del sessions[:-10]
        return payload

    async def import_session(self, *, session_id: int = 0, credential_id: int = 0,
                             cookie: str = "", cookies: dict[str, str] | None = None,
                             url: str = "", **_: Any) -> dict[str, Any]:
        entry = self._entry()
        if entry is None:
            entry = await self._ensure_context()
        target = str(url or getattr(entry, "url", "") or "")
        pairs: dict[str, str] = {}
        if isinstance(cookies, dict):
            pairs.update({str(k): str(v) for k, v in cookies.items() if str(k)})
        if cookie:
            pairs.update(_parse_cookie_header(cookie))
        payload: dict[str, Any] = {
            "task_id": self.task_id, "url": target, "cookies": 0, "origins": 0,
            "source": "", "cookie_names": [],
        }
        if pairs:
            if not target:
                raise BrowserAdapterError("导入 cookie 需要 url（确定 cookie 的域）")
            n = await self.bridge.import_cookies(self.task_id, pairs, url=target)
            payload.update(cookies=_int(n), source="cookie", cookie_names=sorted(pairs))
        elif _int(session_id) or _int(credential_id):
            got = await self.bridge.import_from_worker_session(
                self.task_id, session_id=_int(session_id) or None,
                credential_id=_int(credential_id) or None, store=self.store,
                url=target or None)
            payload.update(cookies=_int(got.get("cookies")), origins=_int(got.get("origins")),
                           source=str(got.get("source") or ""))
            payload["cookie_names"] = await self._cookie_names(target)
        else:
            raise BrowserAdapterError(
                "需要 cookie= / cookies= 或 session_id= / credential_id= 之一")
        sessions = self.memo.setdefault("sessions", [])
        if isinstance(sessions, list):
            sessions.append({"direction": "import",
                             "session_id": _int(session_id),
                             "credential_id": _int(credential_id), **payload, "at": time.time()})
            del sessions[:-10]
        return payload

    # -- operator takeover / status --------------------------------------- #
    async def request_takeover(self, *, phase: str = "browser", reason: str = "",
                               **_: Any) -> dict[str, Any]:
        settings = getattr(self.ctx, "settings", None)
        if settings is not None and not bool(getattr(settings, "operator_takeover_enabled", True)):
            raise BrowserAdapterError("operator takeover 已在配置中关闭")
        if self._entry() is None:
            await self._ensure_context()
        rec = await self.bridge.request_takeover(
            self.store, self.task_id, phase=str(phase or "browser"),
            intent_id=self.intent_id, reason=str(reason or ""))
        return rec

    async def status_payload(self, *, limit: int = 20) -> dict[str, Any]:
        st: dict[str, Any] = {}
        try:
            st = dict(self.bridge.status(self.task_id) or {})
        except Exception as exc:  # noqa: BLE001
            st = {"running": False, "status_error": f"{type(exc).__name__}: {exc}"}
        entry = self._entry()
        names: list[str] = []
        if entry is not None:
            names = await self._cookie_names(str(getattr(entry, "url", "") or ""))
        try:
            items = await self.capture_items(limit=limit) if entry is not None else []
        except Exception:  # noqa: BLE001
            items = []
        payload = {
            "task_id": self.task_id, "running": entry is not None,
            "playwright": bool(getattr(self.bridge, "playwright_available", lambda: False)()),
            "url": str(st.get("url") or (getattr(entry, "url", "") if entry is not None else "") or ""),
            "pages": _int(st.get("pages")), "captures": _int(st.get("captures")),
            "intent_id": _int(st.get("intent_id")),
            "operator_active": bool(st.get("operator_active")),
            "handoff_id": str(st.get("handoff_id") or ""),
            "handoff_status": str(st.get("handoff_status") or ""),
            "cookie_names": names, "recent_captures": items,
        }
        blocked = list(getattr(entry, "blocked", None) or [])
        if blocked:
            payload["blocked"] = [dict(b) for b in blocked[-20:]]
            payload["blocked_count"] = len(blocked)
        if st.get("status_error"):
            payload["status_error"] = st["status_error"]
        return payload

    async def status_text(self, limit: int = 20, **_: Any) -> str:
        payload = await self.status_payload(limit=limit)
        if not payload["running"]:
            hint = ("Playwright 可用；" if payload["playwright"] else
                    "Playwright 不可用（" + bb.INSTALL_HINT + "）；")
            return (f"浏览器上下文: 未启动。{hint}用 `action=\"open\" url=...` 启动真实浏览器并渲染页面。")
        lines = [
            f"浏览器上下文: 运行中 | url={payload['url'] or '-'} | 页面 {payload['pages']} | "
            f"捕获 {payload['captures']} 条 | intent={payload['intent_id']}",
            f"Cookie 名: {payload['cookie_names'] or []}",
            f"操作员接管: {payload['handoff_status'] or 'none'}"
            + (f" ({payload['handoff_id']})" if payload["handoff_id"] else ""),
        ]
        if payload.get("blocked_count"):
            lines.append(f"越界拦截: {payload['blocked_count']} 个 URL")
        if payload["recent_captures"]:
            lines.append(self._capture_report(payload["recent_captures"], limit=min(limit, 20)))
        return "\n".join(lines)

    # -- dispatch ---------------------------------------------------------- #
    async def run(self, action: str = "open", **kw: Any) -> str:
        tool = str(kw.pop("_tool", "browser") or "browser")
        started = time.monotonic()
        act = str(action or "open").strip().lower()
        aliases = {"goto": "open", "visit": "open", "render": "open",
                   "dom": "snapshot", "network": "capture", "captures": "capture",
                   "export": "session_export", "import": "session_import",
                   "handoff": "takeover", "takeover_request": "takeover"}
        act = aliases.get(act, act)
        target = ""
        ok = False
        try:
            if act == "open":
                target = str(kw.get("url") or "")
                out = await self.open_page(**kw)
            elif act == "snapshot":
                out = await self.snapshot_page(**kw)
            elif act in ("fill", "click", "press"):
                out = await self._interact(act, **kw)
            elif act == "eval":
                out = await self.eval_page(**kw)
            elif act == "wait":
                out = await self.wait_page(**kw)
            elif act == "capture":
                out = await self.capture_report(**kw)
            elif act == "report":
                out = await self.report_text(**kw)
            elif act == "replay":
                target = str(kw.get("url") or "")
                out = await self.replay_text(**kw)
            elif act == "session_export":
                res = await self.export_session(**kw)
                out = ("会话已导出到 worker 会话/凭据（Cookie 值不打印）："
                       f"session_id={res['session_id']} credential_id={res['credential_id']} "
                       f"cookie 名={res['cookie_names']} url={res['url'] or '-'}\n"
                       "后续 `http_request(session_id=" + str(res["session_id"]) + ")` 可直接复用；"
                       "`browser(action=\"report\")` 可汇总。")
            elif act == "session_import":
                res = await self.import_session(**kw)
                out = ("会话已导入浏览器："
                       f"source={res['source'] or '-'} cookies={res['cookies']} "
                       f"origins={res['origins']} cookie 名={res['cookie_names']} "
                       f"url={res['url'] or '-'}\n"
                       "下一步 `action=\"open\" url=...` 看登录态；或 `action=\"snapshot\"`。")
            elif act == "takeover":
                rec = await self.request_takeover(**kw)
                out = ("已发起操作员接管："
                       f"handoff_id={rec.get('id')} phase={rec.get('phase')} "
                       f"status={rec.get('status')} intent_id={rec.get('intent_id')}\n"
                       "等待操作员在接管队列批准并完成验证码/2FA/登录后 handback；"
                       "期间 agent 页面操作会被 gate 拦（这是预期）。"
                       "之后用 `action=\"snapshot\"`/`capture` 继续，并 `session_export` 复用会话。")
            elif act == "status":
                out = await self.status_text(**kw)
            elif act == "close":
                closed = await self.bridge.close_task(self.task_id)
                out = ("浏览器上下文已关闭（捕获已 flush）。" if closed
                       else "没有可关闭的浏览器上下文。")
            else:
                out = ("ERROR: 未知 action=" + repr(act) + "；支持: "
                       + ", ".join(BROWSER_ACTIONS))
            ok = not str(out).lstrip().startswith("ERROR")
        except bb.PlaywrightUnavailable as exc:
            msg = str(exc)
            out = f"ERROR: 浏览器不可用：{msg}"
            if bb.INSTALL_HINT not in msg:
                out += "\n" + bb.INSTALL_HINT
        except bb.TakeoverActive as exc:
            out = ("ERROR: 操作员接管中：" + _clip(str(exc), 240)
                   + "。等待 handback 后再操作；可 action=\"status\" 查看 gate。")
        except bb.BrowserNotFound as exc:
            out = f"ERROR: 还没有浏览器上下文（{_clip(str(exc), 160)}）；先 action=\"open\" url=..."
        except bb.BrowserBridgeError as exc:
            out = f"ERROR: 浏览器桥错误：{_clip(str(exc), 260)}"
        except BrowserAdapterError as exc:
            out = f"ERROR: {_clip(str(exc), 300)}"
        except Exception as exc:  # noqa: BLE001
            out = f"ERROR: browser {act} 失败：{type(exc).__name__}: {_clip(str(exc), 240)}"
        finally:
            try:
                entry = self._entry()
                target = target or str(getattr(entry, "url", "") or "")
                if not target and act in ("capture", "report", "status"):
                    target = str(self.memo.get("last_url") or "")
                await self._record(tool, ok, started, target=_host(target))
            except Exception:  # noqa: BLE001
                pass
        return str(out)


async def run_browser(ctx: Any, *, bridge: Any = None,
                      http_fn: Callable[..., Awaitable[str]] | None = None,
                      **kwargs: Any) -> str:
    """Entry point used by the worker tool / API (never raises for user errors)."""
    return await BrowserAdapter(ctx, bridge=bridge, http_fn=http_fn).run(**kwargs)
