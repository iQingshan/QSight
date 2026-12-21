"""World State 事件化：把真实运行时事件写入 / 失效 ``qsight.core.world_state``。

docs/337 §3.2 / §7 P0-2 的落地：World State 不能只是"每轮从 DB 重建的只读视图"，
而要在真实事件发生时自动更新，并且失效粘性可跨进程重建。

事件源（全部走本模块，工具/图/重绑方只加一行调用）::

    # tools.py::_instrument（每个 worker / planner 工具调用之后）
    await world_state_hooks.observe_tool(ctx.store, ctx.task_id, _name, kw, text)

    # runner.py::_on_update（每个 LangGraph 节点更新：intake/plan/work/collect/...）
    await world_state_hooks.on_graph_update(self.store, self.task_id, node, payload)

    # runner.py::rebind_target（容器换号/重建后）
    await world_state_hooks.on_rebind(self.store, self.task_id, entries)

    # manager.py 的 activity 回调（"目标地址迁移" 等活动，进程内无 runner 时也能失效）
    await world_state_hooks.on_activity(self.store, task_id, activity)

覆盖的事件（docs/337 §3.2）:

* **host health failure**：``sync`` 每次重建都应用 ``host_health``（连续失败的主机
  级联服务/端口/会话/路由/工作区/版本 stale），并落盘；
* **port / service success**：``tcp_probe`` / ``port_scan`` / ``http_request`` /
  ``browse`` / ``ws_probe`` 的成功结果 → ``mark_port(open)`` / ``mark_service_up``
  （HTTP 响应带 ``Server`` 头时顺带记录版本）；
* **login / register**：``identity_action``（action=login/register/refresh）与登录
  形态的 ``http_request`` → 账号有效/无效、会话失效、路由状态；
* **import / mount**：成功的 import / upload / mount / activate / unmount 请求
  → ``notes``（导入/上传资源）与 ``workspaces``（mount/mounted）；
* **route 4xx / 5xx**：每个 HTTP 状态都写 ``routes``（ok / auth_required /
  not_found / error），并保持服务为 up（有响应 = 端口/服务可达）；
* **notes relations**：JSON 响应里的 notes/items/related/relations 图 -->
  ``notes`` + ``edges``（``note:<ref>`` 节点，关系边保留 kind）。

失效（自动、持久）:

* **target epoch / address change**：``on_graph_update`` / ``on_rebind`` 比较
  persisted / 内存中的旧 epoch 与当前 ``targets.current_target_epoch``；旧地址
  上的服务/端口/会话/路由/工作区/版本由 ``WorldState._apply_epoch_invalidation``
  失效，notes 由本模块补标 stale；
* **container restart（同地址）**：``source in {container_lost, restart, ...}``
  且 epoch 前进时，即使地址没变，也按 ``kind="restart"`` 级联失效（累加
  restart_count），并把该 host 上的 notes 一起标 stale；
* **persist**：模块会把 ``world_state_persist`` 设为 true，并显式保存
  ``world_state:<task_id>`` 快照（不保存密码/token/cookie：快照本身已脱敏），
  因此 planner 的 ``build_from_store`` 下一轮能读到事件后的活状态，进程重启后
  失效粘性仍在。

设计约束：**所有入口都吞异常、绝不阻断工具 / 图执行**；解析失败只跳过该事件。
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import re
import time
from collections.abc import Iterable, Mapping
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

from qsight.core import world_state as wsmod

__all__ = [
    "PERSIST_SETTING",
    "observe_tool",
    "on_graph_update",
    "on_rebind",
    "on_restart",
    "on_activity",
    "sync",
    "reconcile",
    "live_state",
    "note_source_observation",
    "reset_cache",
]

PERSIST_SETTING = wsmod.PERSIST_SETTING
#: ``targets.bump_target_epoch`` 的 source 里哪些代表"目标真的重启/重建了"。
#: adopt/resume/existing_task 是管理动作，不代表目标状态失效。
_RESTART_SOURCES = frozenset({
    "container_lost", "restart", "restarted", "reboot", "container_restart",
    "relaunch", "recreate", "recreated", "restart_target", "migration",
})
#: 同地址 restart 只对这些 source 触发（migration 的旧地址由 epoch 逻辑处理）。
_SAME_ADDR_RESTART_SOURCES = frozenset({
    "container_lost", "restart", "restarted", "reboot", "container_restart",
    "relaunch", "recreate", "recreated", "restart_target",
})
#: 高频 http 事件下的最小落盘间隔（秒）；失效/登录/挂载等重要事件强制立刻落盘。
_PERSIST_MIN_INTERVAL_S = 1.5
_MAX_CACHE = 128

#: task_id -> {"store", "ws", "saved", "dirty"}
_CACHE: dict[str, dict[str, Any]] = {}
_LOCKS: dict[str, asyncio.Lock] = {}


# --------------------------------------------------------------------------- #
# 小工具
# --------------------------------------------------------------------------- #
def _num(value: Any) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def _lock(task_id: str) -> asyncio.Lock:
    key = str(task_id)
    lk = _LOCKS.get(key)
    if lk is None:
        lk = asyncio.Lock()
        _LOCKS[key] = lk
    return lk


def reset_cache() -> None:
    """清空进程内 WorldState 缓存（测试/任务回收用；不删已落盘快照）。"""
    _CACHE.clear()


def _cached(store: Any, task_id: str) -> dict[str, Any] | None:
    ent = _CACHE.get(str(task_id))
    if ent is not None and ent.get("store") is store:
        return ent
    return None


def _remember(task_id: str, ent: dict[str, Any]) -> None:
    _CACHE[str(task_id)] = ent
    if len(_CACHE) > _MAX_CACHE:
        for key in list(_CACHE)[: len(_CACHE) - _MAX_CACHE]:
            _CACHE.pop(key, None)


async def _ensure_persist(store: Any) -> None:
    """事件化后的世界状态必须让 planner 的 ``build_from_store`` 能看到。

    ``build_from_store(persist=None)`` 默认跟随全局 setting；这里把开关打开，
    使 planner 的只读路径也叠加持久化标记（与 docs/335 的"可选持久化"兼容：
    显式调用 ``build_from_store(persist=False)`` 仍可强制纯读 DB）。
    """
    try:
        cur = await store.get_setting(PERSIST_SETTING, None)
    except Exception:                                              # noqa: BLE001
        return
    if isinstance(cur, bool):
        if cur:
            return
    elif str(cur or "").strip().lower() in ("1", "true", "yes", "on"):
        return
    with contextlib.suppress(Exception):
        await store.set_setting(PERSIST_SETTING, True)


async def _flush(ent: dict[str, Any], *, force: bool = False) -> bool:
    """按节流间隔保存快照；``force`` 时立刻保存。"""
    if not force and (time.monotonic() - float(ent.get("saved") or 0.0)) < _PERSIST_MIN_INTERVAL_S:
        return False
    try:
        ok = bool(await ent["ws"].save())
    except Exception:                                              # noqa: BLE001
        ok = False
    if ok:
        ent["saved"] = time.monotonic()
        ent["dirty"] = False
    return ok


async def _load(store: Any, task_id: str, *, at: Any = None) -> dict[str, Any]:
    """取（必要时重建）进程内 WorldState；读入已持久化失效标记。"""
    ent = _cached(store, task_id)
    if ent is not None:
        return ent
    await _ensure_persist(store)
    prev_epoch: dict[str, Any] = {}
    with contextlib.suppress(Exception):
        doc = await store.get_setting(f"{wsmod.STATE_KEY_PREFIX}{task_id}", None)
        if isinstance(doc, Mapping) and isinstance(doc.get("target_epoch"), Mapping):
            prev_epoch = dict(doc["target_epoch"])
    if not prev_epoch:
        # 没有落盘快照时（进程刚重启）：当前 epoch 若标记了重启类 source，按
        # "上一世代 = 当前 - 1" 处理；否则执行首个事件时可能漏掉同地址 restart。
        with contextlib.suppress(Exception):
            cur0 = await _epoch_doc(store, task_id)
            if cur0 and str(cur0.get("source") or "").strip().lower() in _RESTART_SOURCES:
                prev_epoch = {"epoch": max(0, int(_num(cur0.get("epoch"))) - 1),
                              "addrs": list(cur0.get("old") or [])}
    ws = await wsmod.WorldState.build_from_store(
        store, task_id, persist=True, now=at, check_stale=False)
    ws._persist_enabled = False                  # 由本模块按节流/强制显式保存
    # saved=0：缓存加载后的第一个事件立刻落盘，之后的高频事件按间隔节流。
    ent = {"store": store, "task_id": str(task_id), "ws": ws,
           "saved": 0.0, "dirty": False}
    _remember(str(task_id), ent)
    if prev_epoch:
        with contextlib.suppress(Exception):
            info = await _apply_epoch_restart(ws, prev_epoch, dict(ws.target_epoch or {}),
                                              {}, at=at)
            if info:
                await ws.save()
    return ent


def _iso(at: Any = None) -> str:
    with contextlib.suppress(Exception):
        return wsmod._iso(at)
    return ""


def _hostport(url: Any) -> str:
    p = wsmod._parse_target(url)
    if not p.get("host"):
        return ""
    return wsmod._hostport(str(p["host"]), int(p.get("port") or 0))


def _same_addr(a: Any, b: Any) -> bool:
    pa, pb = wsmod._parse_target(a), wsmod._parse_target(b)
    if not pa.get("host") or str(pa["host"]) != str(pb.get("host")):
        return False
    return not pa.get("port") or not pb.get("port") or int(pa["port"]) == int(pb["port"])


def _same_host(a: Any, b: Any) -> bool:
    pa, pb = wsmod._parse_target(a), wsmod._parse_target(b)
    return bool(pa.get("host")) and str(pa["host"]) == str(pb.get("host"))


def _parse_json_text(text: Any) -> Any:
    """从工具输出/响应体里尽力解析 JSON（容忍前后缀、截断的尾部）。"""
    raw = str(text or "").strip()
    if not raw or raw[0] not in "{[":
        return None
    if len(raw) > 300_000:
        raw = raw[:300_000]
    try:
        return json.loads(raw)
    except Exception:                                              # noqa: BLE001
        pass
    start = raw.find("{")
    if start < 0:
        start = raw.find("[")
    if start < 0:
        return None
    try:
        obj, _end = json.JSONDecoder().raw_decode(raw[start:])
        return obj
    except Exception:                                              # noqa: BLE001
        return None


def _json_from_output(text: Any) -> Any:
    """工具输出常带前缀（``GET url -> HTTP 200...``）：找一段行首 JSON 再解析。"""
    raw = str(text or "")
    with contextlib.suppress(Exception):
        m = re.search(r"(?m)^[ \t]*([{\[])", raw)
        if m:
            return _parse_json_text(raw[m.start(1):])
    return None


def _as_mapping(blob: Any) -> dict[str, Any]:
    """JSON object 或 urlencoded 表单 -> dict（解析不了返回空 dict）。"""
    if isinstance(blob, Mapping):
        return dict(blob)
    s = str(blob or "").strip()
    if not s or len(s) > 100_000:
        return {}
    if s[:1] == "{":
        with contextlib.suppress(Exception):
            obj = json.loads(s)
            if isinstance(obj, Mapping):
                return dict(obj)
    out: dict[str, Any] = {}
    if "=" in s and "\n" not in s[:400]:
        with contextlib.suppress(Exception):
            for k, v in parse_qsl(s, keep_blank_values=True):
                out.setdefault(k, v)
    return out


_ACCOUNT_KEYS = ("username", "user_name", "account", "email", "login", "user")
_ACCOUNT_NESTS = ("user", "profile", "account", "data", "session", "identity", "result")


def _walk_account(obj: Any, depth: int = 0) -> str:
    if depth > 3:
        return ""
    if isinstance(obj, Mapping):
        for k in _ACCOUNT_KEYS:
            v = obj.get(k)
            if isinstance(v, str) and v.strip() and len(v.strip()) <= 120:
                return v.strip()
        for k in _ACCOUNT_NESTS:
            v = obj.get(k)
            if isinstance(v, Mapping):
                got = _walk_account(v, depth + 1)
                if got:
                    return got
    elif isinstance(obj, (list, tuple)):
        for v in list(obj)[:3]:
            got = _walk_account(v, depth + 1)
            if got:
                return got
    return ""


def _account_from_args(ws: Any, args: Any) -> str:
    if not isinstance(args, Mapping):
        return ""
    cid = args.get("credential_id") or args.get("cred_id") or 0
    if _num(cid) > 0:
        cred = (getattr(ws, "credentials", {}) or {}).get(str(int(_num(cid))))
        if cred and cred.get("account"):
            return str(cred["account"])
    sid = args.get("session_id") or 0
    if _num(sid) > 0:
        sess = (getattr(ws, "sessions", {}) or {}).get(str(int(_num(sid))))
        if sess and sess.get("account"):
            return str(sess["account"])
    for k in _ACCOUNT_KEYS:
        v = args.get(k)
        if isinstance(v, str) and v.strip():
            return v.strip()[:120]
    for k in ("fields", "form", "json", "data"):
        v = args.get(k)
        if isinstance(v, Mapping):
            got = _walk_account(v)
            if got:
                return got
    for k in ("body", "payload_json"):
        v = args.get(k)
        if isinstance(v, str) and v.strip():
            got = _walk_account(_as_mapping(v))
            if got:
                return got
    return ""


def _extract_account(ws: Any, args: Any, text: str = "", exchange_body: str = "") -> str:
    acct = _account_from_args(ws, args)
    if acct:
        return acct
    for blob in (exchange_body, text):
        if not blob:
            continue
        obj = _parse_json_text(blob) if str(blob).lstrip()[:1] in "{[" else None
        if obj is not None:
            got = _walk_account(obj)
            if got:
                return got
    with contextlib.suppress(Exception):
        m = re.search(r"""(?i)(?:^|[?&{\s,"'])(?:username|user_name|account|email|login)["']?\s*[:=]\s*["']?([^\s"',&}]{1,80})""", str(text or ""))
        if m:
            return m.group(1)
    return ""


# --------------------------------------------------------------------------- #
# 动作 / 语义识别
# --------------------------------------------------------------------------- #
_ACTION_KEYS = ("action", "op", "operation", "cmd", "mode", "do", "verb", "task", "type")
_PATH_VERBS = frozenset({
    "import", "upload", "mount", "activate", "apply", "load", "publish", "unmount",
    "deactivate", "uninstall", "save", "preview", "render", "login", "signin",
    "signup", "register", "activate-theme", "mount-theme",
})
_MOUNT_VERBS = frozenset({"mount", "activate", "apply", "load", "publish", "deploy", "install"})
_STRONG_MOUNT_VERBS = frozenset({"mount", "activate", "unmount", "deactivate"})
_UNMOUNT_VERBS = frozenset({"unmount", "deactivate", "uninstall"})
_AUTH_VERBS = frozenset({"login", "signin", "sign-in", "auth", "authenticate"})
_REGISTER_VERBS = frozenset({"register", "signup", "sign-up"})


def _action_tokens(method: str, url: str, args: Any) -> set[str]:
    """从 URL 路径/查询、显式 action 参数、请求体里提取动作词（小写）。"""
    toks: set[str] = set()

    def add(v: Any) -> None:
        s = str(v or "").strip().lower()
        if s and re.fullmatch(r"[a-z][a-z0-9_-]{1,24}", s):
            toks.add(s)

    if isinstance(args, Mapping):
        for k in _ACTION_KEYS:
            add(args.get(k))
    blobs: list[str] = [str(url or "")]
    if isinstance(args, Mapping):
        for k in ("body", "payload_json"):
            if isinstance(args.get(k), str) and str(args[k]).strip():
                blobs.append(str(args[k]))
        for k in ("fields", "form", "json", "data"):
            v = args.get(k)
            if isinstance(v, Mapping):
                for kk in _ACTION_KEYS:
                    add(v.get(kk))
    for i, blob in enumerate(blobs):
        if not blob:
            continue
        with contextlib.suppress(Exception):
            sp = urlsplit(blob if "://" in blob else (
                "//" + blob if blob.startswith("/") else blob))
            for seg in re.split(r"[/_.-]+", (sp.path or "").lower()):
                if seg in _PATH_VERBS:
                    toks.add(seg)
            for k, v in parse_qsl(sp.query or "", keep_blank_values=True):
                if k.lower() in _ACTION_KEYS:
                    add(v)
        if i > 0:                                  # body：可能是表单或 JSON
            for k, v in _as_mapping(blob).items():
                if str(k).lower() in _ACTION_KEYS:
                    add(v)
    return toks


def _auth_action(method: str, url: str, args: Any) -> str:
    """登录/注册请求识别（只认写方法；GET 页面不算）。"""
    if str(method or "").upper() in ("GET", "HEAD", "OPTIONS"):
        return ""
    toks = _action_tokens(method, url, args)
    if toks & _REGISTER_VERBS:
        return "register"
    if toks & _AUTH_VERBS:
        return "login"
    with contextlib.suppress(Exception):
        sp = urlsplit(url if "://" in url else "//" + url)
        base = re.sub(r"\.(php|html?|aspx?|jsp|do|action)$", "",
                      (sp.path or "").rstrip("/").rsplit("/", 1)[-1].lower())
        if base in _REGISTER_VERBS:
            return "register"
        if base in _AUTH_VERBS:
            return "login"
    return ""


def _login_text_failed(text: Any) -> bool:
    low = str(text or "")[:1200].lower()
    return any(x in low for x in (
        "invalid password", "incorrect password", "wrong password", "invalid credentials",
        "bad credentials", "login failed", "authentication failed", "sign in failed",
        "用户名或密码错误", "密码错误", "登录失败", "认证失败",
    ))


def _negative_mount(text: Any) -> bool:
    low = str(text or "")[:2000].lower()
    return any(x in low for x in (
        "nothing mounted", "nothing is mounted", "not mounted", "no theme mounted",
        "theme not mounted", "nothing active", "no active theme",
        "未挂载", "没有挂载", "尚未挂载", "未激活",
    ))


def _response_failed(text: Any, obj: Any = None) -> bool:
    if isinstance(obj, Mapping):
        for k in ("ok", "success"):
            if k in obj and obj[k] is False:
                return True
        if "error" in obj and obj.get("error") not in (None, "", False, 0, {}, []):
            return True
    low = str(text or "")[:800].lower()
    return any(x in low for x in (
        "invalid password", "incorrect password", "login failed", "authentication failed",
        "permission denied", "not authorized", "unauthorized", "forbidden",
    ))


def _resource_name(args: Any, body_obj: Any, url: str) -> str:
    """尽力取导入/上传/挂载的资源名（theme/pack/name/...）。"""
    def pick(obj: Any) -> str:
        if not isinstance(obj, Mapping):
            return ""
        for key in ("name", "theme", "theme_name", "pack", "pack_name", "title",
                    "slug", "workspace", "mount", "path", "file", "filename"):
            v = obj.get(key)
            if isinstance(v, str) and v.strip():
                return v.strip()[:120]
        return ""

    got = pick(args)
    if got:
        return got
    if isinstance(args, Mapping):
        for key in ("fields", "form", "json", "data"):
            got = pick(args.get(key))
            if got:
                return got
        for key in ("files",):
            v = args.get(key)
            if isinstance(v, Mapping):
                for val in v.values():
                    if isinstance(val, str) and val.strip():
                        return val.strip().replace("\\", "/").rsplit("/", 1)[-1][:120]
            elif isinstance(v, list):
                for item in v:
                    if isinstance(item, Mapping):
                        got = str(item.get("filename") or "").strip()
                        if got:
                            return got[:120]
        v = args.get("file")
        if isinstance(v, str) and v.strip():
            return v.strip().replace("\\", "/").rsplit("/", 1)[-1][:120]
        for key in ("body", "payload_json"):
            v = args.get(key)
            if isinstance(v, str) and v.strip():
                got = pick(_as_mapping(v))
                if got:
                    return got
    got = pick(body_obj)
    if got:
        return got
    with contextlib.suppress(Exception):
        sp = urlsplit(url if "://" in url else "//" + url)
        for k, v in parse_qsl(sp.query or "", keep_blank_values=True):
            if k.lower() in ("name", "theme", "pack", "title", "slug", "workspace", "mount", "path"):
                if v.strip():
                    return v.strip()[:120]
    return ""


# --------------------------------------------------------------------------- #
# 账号 / 登录 / 注册
# --------------------------------------------------------------------------- #
async def _apply_identity(ws: Any, *, action: str, ok: bool, status: int, url: str,
                          method: str, account: str, at: Any = None,
                          evidence: str = "", credential_id: int = 0) -> dict[str, Any]:
    action = str(action or "login").lower()
    acct = str(account or "").strip()[:120]
    if not acct:
        return {}
    host = _hostport(url)
    ev = (evidence or f"{action} status={status} {method} {url}")[:400]
    if ok:
        with contextlib.suppress(Exception):
            await ws.mark_account(acct, valid=True, credential_id=int(_num(credential_id)),
                                  evidence=ev, at=at)
        if action in ("register", "signup", "sign-up"):
            with contextlib.suppress(Exception):
                await ws.add_note(f"account:{acct}", f"账号 {acct} 注册成功", kind="account",
                                  value=url, account=acct, host=host, evidence=ev, at=at)
        elif action in ("login", "signin", "sign-in", "auth", "refresh"):
            with contextlib.suppress(Exception):
                await ws.add_note(f"account:{acct}", f"账号 {acct} 登录成功",
                                  kind="account", value=url, account=acct, host=host,
                                  evidence=ev, at=at)
        return {"account": acct, "valid": True, "force": True}
    if action in ("register", "signup", "sign-up"):
        # 注册失败（重名/参数错）不代表已有账号失效，只留资源说明，不碰会话。
        with contextlib.suppress(Exception):
            await ws.add_note(f"account:{acct}", f"账号 {acct} 注册未成功（HTTP {int(_num(status))}）",
                              kind="account", value=url, account=acct, host=host,
                              evidence=ev, at=at)
        return {"account": acct, "valid": False, "force": True}
    reason = "login_blocked" if int(_num(status)) == 429 else "login_failed"
    with contextlib.suppress(Exception):
        await ws.invalidate_sessions(account=acct, reason=reason, evidence=ev, at=at,
                                     invalidate_credentials=True)
    return {"account": acct, "valid": False, "reason": reason, "force": True}


# --------------------------------------------------------------------------- #
# import / mount / unmount
# --------------------------------------------------------------------------- #
def _mount_target(args: Any, body_obj: Any, url: str) -> str:
    got = ""
    if isinstance(args, Mapping):
        for key in ("mount", "mount_path", "path", "dir", "target", "theme", "name",
                    "theme_name", "pack", "pack_name", "slug"):
            v = args.get(key)
            if isinstance(v, str) and v.strip():
                got = v.strip()[:120]
                break
        if not got:
            for key in ("body", "payload_json"):
                v = args.get(key)
                if isinstance(v, str) and v.strip():
                    m = _as_mapping(v)
                    for kk in ("mount", "mount_path", "path", "dir", "target", "theme",
                               "name", "theme_name", "pack", "pack_name", "slug"):
                        if isinstance(m.get(kk), str) and m[kk].strip():
                            got = str(m[kk]).strip()[:120]
                            break
                if got:
                    break
    if not got and isinstance(body_obj, Mapping):
        for key in ("mounted", "mount", "mount_path", "active_theme", "theme", "name",
                    "theme_name", "pack", "pack_name", "slug", "path"):
            v = body_obj.get(key)
            if isinstance(v, str) and v.strip():
                got = v.strip()[:120]
                break
    if not got:
        with contextlib.suppress(Exception):
            sp = urlsplit(url if "://" in url else "//" + url)
            for k, v in parse_qsl(sp.query or "", keep_blank_values=True):
                if k.lower() in ("mount", "path", "theme", "name", "pack", "slug") and v.strip():
                    got = v.strip()[:120]
                    break
    return got


async def _apply_import_mount(ws: Any, *, method: str, url: str, args: Any, text: str,
                              body_obj: Any, account: str, at: Any = None,
                              evidence: str = "",
                              extra_tokens: Iterable[str] = ()) -> dict[str, Any]:
    """成功的 import/upload/mount/activate/unmount 请求 -> notes + workspaces。"""
    p = wsmod._parse_target(url)
    host = wsmod._hostport(str(p.get("host") or ""), int(p.get("port") or 0)) if p.get("host") else ""
    tokens = _action_tokens(method, url, args)
    for t in extra_tokens:
        s = str(t or "").strip().lower()
        if s:
            tokens.add(s)
    ws_key = str(account or ws.active_workspace or "task")[:120] or "task"
    low = str(text or "").lower()
    ev = (evidence or f"{method} {url} -> {str(text or '')[:160]}")[:400]
    name = _resource_name(args, body_obj, url)
    out: dict[str, Any] = {}

    # 1) import / upload：资源 + 工作区上有新产物
    if "import" in tokens or "upload" in tokens:
        kind = "import" if "import" in tokens else "upload"
        label = name or ("import" if kind == "import" else "upload")
        with contextlib.suppress(Exception):
            await ws.add_note(f"{kind}:{label}", f"{'已导入' if kind == 'import' else '已上传'} {label}",
                              kind=kind, value=str(url)[:300], account=account,
                              workspace=ws_key, host=host, tags=[kind], evidence=ev, at=at)
        with contextlib.suppress(Exception):
            await ws.set_workspace(ws_key, note=("已导入 " if kind == "import" else "已上传 ") + label,
                                   account=account, host=host, evidence=ev, at=at)
        out.update({"imported": label, "workspace": ws_key, "force": True})
        if "mount" not in tokens and "activate" not in tokens:
            return out

    # 2) unmount / deactivate
    if tokens & _UNMOUNT_VERBS:
        with contextlib.suppress(Exception):
            await ws.set_workspace(ws_key, mounted=False, account=account, host=host,
                                   note="已卸载/停用", evidence=ev, at=at)
        out.update({"mounted": False, "workspace": ws_key, "force": True})
        return out

    # 3) render/preview 返回 "Nothing mounted" -> 工作区未挂载
    path_hint = f"{url} {str((args or {}).get('path') if isinstance(args, Mapping) else '')}".lower()
    renderish = any(k in path_hint for k in ("render", "preview", "theme", "mount", "studio",
                                             "template", "active", "workspace"))
    if _negative_mount(low) and renderish:
        with contextlib.suppress(Exception):
            await ws.set_workspace(ws_key, mounted=False, account=account, host=host,
                                   note="渲染/预览显示未挂载", evidence=ev, at=at)
        out.update({"mounted": False, "workspace": ws_key, "force": True})
        return out

    # 4) mount / activate / apply / load / publish：绑定到工作区
    mountish = bool(tokens & _STRONG_MOUNT_VERBS)
    if not mountish and (tokens & _MOUNT_VERBS):
        ctx_hint = any(k in path_hint for k in ("theme", "workspace", "template", "pack",
                                                "mount", "active", "render", "studio"))
        ctx_hint = ctx_hint or any(k in low for k in ("mounted", "activated", "active theme",
                                                      "已挂载", "已激活", "已发布主题"))
        mountish = ctx_hint
    if not mountish:
        return out
    target = _mount_target(args, body_obj, url) or name or "current"
    with contextlib.suppress(Exception):
        await ws.set_workspace(ws_key, mount=target, mounted=True, account=account,
                               host=host, note=f"已挂载/激活 {target}", evidence=ev, at=at)
    with contextlib.suppress(Exception):
        await ws.add_note(f"theme:{target}", f"主题/模板 {target} 已挂载/激活", kind="theme",
                          value=str(url)[:300], account=account, workspace=ws_key,
                          host=host, tags=["theme", "mounted"], evidence=ev, at=at)
    out.update({"mounted": True, "mount": target, "workspace": ws_key, "force": True})
    return out


# --------------------------------------------------------------------------- #
# JSON notes / relations -> notes + edges
# --------------------------------------------------------------------------- #
_NOTE_ID_KEYS = ("ref", "id", "slug", "key", "uuid", "note_id", "node_id", "memo_id")
_NOTE_TEXT_KEYS = ("title", "label", "name", "summary", "subject", "headline")
_NOTE_BODY_KEYS = ("body", "content", "text", "value", "description", "message", "memo",
                   "detail", "html")
_REL_KEYS = ("related", "relations", "rel", "links", "linked", "refs", "children",
             "parent", "neighbors", "targets", "edges", "connections")
_EDGE_SRC_KEYS = ("src", "from", "source", "from_ref", "parent")
_EDGE_DST_KEYS = ("dst", "to", "target", "dest", "destination", "child", "to_ref")
_EDGE_KIND_KEYS = ("kind", "type", "relation", "rel", "label", "name")
_NOTE_CTX_HINTS = ("note", "item", "record", "node", "memo", "post", "message", "related",
                   "theme", "pack", "board", "comment", "resource")


def _scalar_id(v: Any) -> str:
    if isinstance(v, bool) or v is None:
        return ""
    if isinstance(v, (str, int)):
        s = str(v).strip()
        if s and len(s) <= 120 and "\n" not in s and not s.startswith("{"):
            return s
    return ""


def _note_id(d: Any) -> str:
    if not isinstance(d, Mapping):
        return ""
    for k in _NOTE_ID_KEYS:
        sid = _scalar_id(d.get(k))
        if sid:
            return sid
    return ""


def _note_field(d: Any, keys: Iterable[str]) -> str:
    if not isinstance(d, Mapping):
        return ""
    for k in keys:
        v = d.get(k)
        if isinstance(v, str) and v.strip():
            return v.strip()
    return ""


def _is_edge_dict(d: Any) -> bool:
    if not isinstance(d, Mapping):
        return False
    src = any(_scalar_id(d.get(k)) for k in _EDGE_SRC_KEYS)
    dst = any(_scalar_id(d.get(k)) for k in _EDGE_DST_KEYS)
    return src and dst


def _collect_notes(obj: Any, limit: int = 30) -> list[tuple[str, Mapping[str, Any]]]:
    notes: list[tuple[str, Mapping[str, Any]]] = []
    seen: set[str] = set()

    def walk(node: Any, ctx: str = "", depth: int = 0) -> None:
        if depth > 7 or len(notes) >= limit:
            return
        if isinstance(node, Mapping):
            nid = _note_id(node)
            text = _note_field(node, _NOTE_TEXT_KEYS)
            body = _note_field(node, _NOTE_BODY_KEYS)
            ctx_hint = any(h in str(ctx or "").lower() for h in _NOTE_CTX_HINTS)
            if nid and not _is_edge_dict(node) and (text or body or ctx_hint):
                if nid not in seen:
                    seen.add(nid)
                    notes.append((nid, node))
                for k in _REL_KEYS:
                    if k in node and isinstance(node[k], (Mapping, list, tuple)):
                        walk(node[k], k, depth + 1)
                return
            for k, v in node.items():
                if isinstance(v, (Mapping, list, tuple)):
                    walk(v, str(k), depth + 1)
        elif isinstance(node, (list, tuple)):
            for item in list(node)[:80]:
                walk(item, ctx, depth + 1)

    walk(obj)
    return notes


def _relation_target_ids(val: Any, depth: int = 0) -> list[str]:
    out: list[str] = []
    if depth > 4:
        return out
    if isinstance(val, str):
        raw = val.strip()
        if not raw:
            return out
        if raw[:1] in "{[":
            with contextlib.suppress(Exception):
                return _relation_target_ids(json.loads(raw), depth + 1)
        for part in re.split(r"[,\s;]+", raw):
            sid = _scalar_id(part)
            if sid and sid not in out:
                out.append(sid)
    elif isinstance(val, Mapping):
        if _is_edge_dict(val):
            return out
        sid = _note_id(val)
        if sid and sid not in out:
            out.append(sid)
        for k in ("to", "target", "dst", "dest", "slug", "key", "uuid"):
            sid = _scalar_id(val.get(k))
            if sid and sid not in out:
                out.append(sid)
        for k in ("related", "relations", "items", "notes", "nodes", "data"):
            if k in val:
                for x in _relation_target_ids(val[k], depth + 1):
                    if x not in out:
                        out.append(x)
    elif isinstance(val, (list, tuple)):
        for x in list(val)[:80]:
            for y in _relation_target_ids(x, depth + 1):
                if y not in out:
                    out.append(y)
    return out[:40]


def _base_ref_from_url(url: str) -> str:
    with contextlib.suppress(Exception):
        sp = urlsplit(url if "://" in url else "//" + url)
        for k, v in parse_qsl(sp.query or "", keep_blank_values=True):
            if k.lower() in ("ref", "note", "note_id", "node", "slug") and v.strip():
                return v.strip()[:120]
        m = re.search(r"/(?:notes?|memos?|items?|records?|nodes?|posts?)/([^/?#]+)", sp.path or "")
        if m:
            ref = unquote(m.group(1)).strip()
            if ref.lower() not in ("related", "relations", "list", "all", "search", "new",
                                   "publish", "create", "index"):
                return ref[:120]
    return ""


def _extract_note_graph(obj: Any, url: str) -> tuple[list[tuple[str, Mapping[str, Any]]],
                                                       list[tuple[str, str, str]], str]:
    notes = _collect_notes(obj)
    edges: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str, str]] = set()

    def add_edge(src: Any, dst: Any, kind: str = "related") -> None:
        a, b = _scalar_id(src), _scalar_id(dst)
        if not a or not b or a == b:
            return
        k = (str(kind or "related")[:40])
        sig = (a, b, k)
        if sig in seen or len(edges) >= 60:
            return
        seen.add(sig)
        edges.append(sig)

    for nid, node in notes:
        for relkey in _REL_KEYS:
            if relkey not in node:
                continue
            val = node.get(relkey)
            if relkey in ("edges", "links") and isinstance(val, list) and any(
                    isinstance(x, Mapping) and _is_edge_dict(x) for x in val):
                continue
            for tid in _relation_target_ids(val):
                add_edge(nid, tid, relkey)

    def walk_edges(node: Any, depth: int = 0) -> None:
        if depth > 7:
            return
        if isinstance(node, Mapping):
            if _is_edge_dict(node):
                src = next((_scalar_id(node.get(k)) for k in _EDGE_SRC_KEYS
                            if _scalar_id(node.get(k))), "")
                dst = next((_scalar_id(node.get(k)) for k in _EDGE_DST_KEYS
                            if _scalar_id(node.get(k))), "")
                kind = next((str(node.get(k)) for k in _EDGE_KIND_KEYS
                             if node.get(k) not in (None, "")), "related")
                add_edge(src, dst, str(kind))
                return
            for v in node.values():
                if isinstance(v, (Mapping, list, tuple)):
                    walk_edges(v, depth + 1)
        elif isinstance(node, (list, tuple)):
            for item in list(node)[:80]:
                walk_edges(item, depth + 1)

    walk_edges(obj)
    base_ref = _base_ref_from_url(url)
    root_nid = _note_id(obj) if isinstance(obj, Mapping) else ""
    if base_ref and not root_nid and isinstance(obj, Mapping):
        for k in _REL_KEYS:
            if k in obj:
                for tid in _relation_target_ids(obj.get(k)):
                    add_edge(base_ref, tid, "related")
    return notes, edges, base_ref


async def _apply_note_graph(ws: Any, *, obj: Any, method: str, url: str, host: str,
                            account: str, at: Any = None, evidence: str = "") -> dict[str, Any]:
    notes, edges, base_ref = _extract_note_graph(obj, url)
    if not notes and not edges:
        return {}
    ev = (evidence or f"{method} {url}")[:400]
    n_notes = n_edges = 0
    for nid, node in notes[:30]:
        title = _note_field(node, _NOTE_TEXT_KEYS) or nid
        body = _note_field(node, _NOTE_BODY_KEYS)
        tags = ["note"]
        if "related" in str(url).lower():
            tags.append("related")
        with contextlib.suppress(Exception):
            await ws.add_note(f"note:{nid}", title[:240], kind="note", value=body[:2000],
                              account=account, host=host, tags=tags, evidence=ev, at=at)
            n_notes += 1
    for src, dst, kind in edges[:60]:
        with contextlib.suppress(Exception):
            await ws.record_graph_edge(f"note:{src}", f"note:{dst}", kind or "related",
                                       summary=f"来自 {method} {url}"[:200], evidence=ev, at=at)
            n_edges += 1
    out: dict[str, Any] = {}
    if n_notes:
        out["notes"] = n_notes
    if n_edges:
        out["edges"] = n_edges
    if out:
        out["force"] = True
    return out


# --------------------------------------------------------------------------- #
# 单个 HTTP 观测 -> 世界状态
# --------------------------------------------------------------------------- #
_SERVER_RE = re.compile(r"(?im)^\s*server\s*:\s*([^\r\n]+)")
_VER_RE = re.compile(r"([A-Za-z][A-Za-z0-9_.\-]*)(?:/([0-9][0-9A-Za-z._\-]*))?")


def _server_header(headers: Any) -> tuple[str, str]:
    if not headers or not isinstance(headers, str):
        return "", ""
    m = _SERVER_RE.search(headers[:4000])
    if not m:
        return "", ""
    val = m.group(1).strip()[:120]
    mm = _VER_RE.match(val)
    if not mm:
        return "", ""
    svc = (mm.group(1) or "").strip()[:80]
    ver = (mm.group(2) or "").strip()[:80]
    return svc, ver


async def _apply_http_event(ws: Any, *, method: str, url: str, status: int, args: Any,
                            text: str, exchange_body: str = "",
                            exchange_headers: str = "", account: str = "",
                            at: Any = None, evidence: str = "",
                            identity: Mapping[str, Any] | None = None,
                            extra_tokens: Iterable[str] = ()) -> dict[str, Any]:
    method = str(method or (args.get("method") if isinstance(args, Mapping) else "") or "GET").upper()
    url = str(url or (args.get("url") if isinstance(args, Mapping) else "") or "").strip()
    status = int(_num(status))
    if not url or "://" not in url or not url.startswith(("http://", "https://")):
        return {}
    p = wsmod._parse_target(url)
    if not p.get("host"):
        return {}
    host, port = str(p["host"]), int(p.get("port") or 0)
    hostport = wsmod._hostport(host, port)
    ev = (evidence or f"HTTP {status} {method} {url}")[:400]
    body_text = str(exchange_body or "")
    body_obj = _parse_json_text(body_text) if body_text.lstrip()[:1] in "{[" else None
    if body_obj is None:
        body_obj = _json_from_output(text)
    if not account:
        account = _extract_account(ws, args, text, body_text)
    out: dict[str, Any] = {"url": url, "method": method, "status": status}
    # 记录事件前的 stale 状态：一次成功复核把 stale 清掉时要立刻落盘，
    # 否则 planner 的 build_from_store 会先读到旧的"失效"快照。
    was_stale = bool((getattr(ws, "services", {}) or {}).get(hostport, {}).get("stale"))
    with contextlib.suppress(Exception):
        _rk = wsmod._route_fields(method, url)["key"]
        was_stale = was_stale or bool((getattr(ws, "routes", {}) or {}).get(_rk, {}).get("stale"))

    # 1) 可达 = 服务 up + 端口 open；Server 头带版本则顺手记录
    svc_name, version = _server_header(exchange_headers)
    with contextlib.suppress(Exception):
        await ws.mark_service_up(url, version=(version or None), service=svc_name,
                                 evidence=ev, at=at)
    if port > 0:
        with contextlib.suppress(Exception):
            await ws.mark_port(host, port, "open", service=svc_name, evidence=ev, at=at)

    # 2) 路由状态（2xx/3xx=ok，401/403=auth_required，404=not_found，5xx=error）
    with contextlib.suppress(Exception):
        await ws.mark_route(method, url, http_status=status, account=account,
                            evidence=ev, at=at)
    if was_stale:
        out["force"] = True

    # 3) 登录/注册语义（identity_action 给出明确 action；否则从请求形态推断）
    if identity is not None:
        i_action = str(identity.get("action") or "login").lower()
        i_ok = bool(identity.get("ok"))
        i_status = int(_num(identity.get("status") or status))
        i_acct = str(identity.get("account") or account or "")
        cid = int(_num(identity.get("credential_id")))
        res = await _apply_identity(ws, action=i_action, ok=i_ok, status=i_status, url=url,
                                    method=method, account=i_acct, at=at, evidence=ev,
                                    credential_id=cid)
        if res:
            out.update(res)
            out["force"] = True
    else:
        a_action = _auth_action(method, url, args)
        if a_action and status:
            a_ok = 200 <= status < 400
            if a_ok and _login_text_failed(text):
                a_ok = False
            if account:
                res = await _apply_identity(ws, action=a_action, ok=a_ok, status=status,
                                            url=url, method=method, account=account,
                                            at=at, evidence=ev)
                if res:
                    out.update(res)
                    out["force"] = True

    # 4) import / mount：只有成功响应才推进状态
    if identity is None and 200 <= status < 400:
        ok_body = not _response_failed(text, body_obj)
        if ok_body:
            im = await _apply_import_mount(ws, method=method, url=url, args=args,
                                           text=text, body_obj=body_obj, account=account,
                                           at=at, evidence=ev, extra_tokens=extra_tokens)
            if im:
                out.update(im)

    # 5) JSON 响应里的 notes + relations 图
    if 200 <= status < 400 and body_obj is not None:
        ng = await _apply_note_graph(ws, obj=body_obj, method=method, url=url,
                                     host=hostport, account=account, at=at, evidence=ev)
        if ng:
            out.update(ng)
    return out


# --------------------------------------------------------------------------- #
# 工具输出解析
# --------------------------------------------------------------------------- #
_SINGLE_HTTP_RE = re.compile(
    r"(?m)\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE)\s+(https?://\S+?)\s*(?:->|→)\s*HTTP\s+(\d{3})")
_BROWSE_RE = re.compile(
    r"(?m)\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(https?://\S+?)\s*(?:->|→)\s*(\d{3})\b")
_BATCH_RE = re.compile(r"(?m)^\s*-\s+(https?://\S+?)\s*(?:→|->)\s*(\d{3})\b")
_WS_RE = re.compile(r"(?m)(https?://\S+?)\s*(?:→|->)\s*HTTP\s+(\d{3})\b")
_EXCHANGE_RE = re.compile(r"exchange#(\d+)")
_DEFINITIVE_DOWN_RE = re.compile(r"结论：\s*([^\s*]+)\s*\*\*没有可用的服务监听\*\*")
_TCP_OK_RE = re.compile(r"(?m)^TCP\s+(\S+?):(\d+)\s*[（(]")
_PORT_LINE_RE = re.compile(r"(?m)^\s*-\s+(\d{1,5})\s+(\S*)\s*(.*)$")


def _tool_http_events(tool: str, args: Any, text: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if tool == "browser":
        act = str((args or {}).get("action") or "open").lower()
        if act in ("capture", "report", "status", "session_export", "session_import",
                   "takeover", "close"):
            return []       # summaries of past captures are not new HTTP events
    if tool in ("http_request", "upload_file"):
        for m in _SINGLE_HTTP_RE.finditer(text):
            out.append({"method": m.group(1).upper(), "url": m.group(2).rstrip(".,;"),
                        "status": int(m.group(3))})
        if not out and tool == "http_request":
            for m in _BATCH_RE.finditer(text):
                out.append({"method": str((args or {}).get("method") or "GET").upper(),
                            "url": m.group(1).rstrip(".,;"), "status": int(m.group(2))})
    elif tool == "probe_many":
        for m in _BATCH_RE.finditer(text):
            out.append({"method": str((args or {}).get("method") or "GET").upper(),
                        "url": m.group(1).rstrip(".,;"), "status": int(m.group(2))})
    elif tool in ("browse", "browser"):
        for m in _BROWSE_RE.finditer(text):
            out.append({"method": m.group(1).upper(), "url": m.group(2).rstrip(".,;"),
                        "status": int(m.group(3))})
    elif tool == "ws_probe":
        for m in _WS_RE.finditer(text):
            out.append({"method": "GET", "url": m.group(1).rstrip(".,;"),
                        "status": int(m.group(2))})
    if len(out) == 1:
        em = _EXCHANGE_RE.search(text)
        if em:
            out[0]["exchange_id"] = int(em.group(1))
    return out[:40]


async def _exchange_payload(store: Any, task_id: str, eid: int) -> tuple[str, str]:
    if not eid:
        return "", ""
    try:
        row = await store.get_exchange(eid)
    except Exception:                                              # noqa: BLE001
        return "", ""
    if not isinstance(row, Mapping):
        return "", ""
    if str(row.get("task_id") or "") and str(row.get("task_id")) != str(task_id):
        return "", ""
    return str(row.get("resp_body") or ""), str(row.get("resp_headers") or "")


def _tool_event_names() -> frozenset[str]:
    return frozenset({
        "http_request", "upload_file", "browse", "browser", "ws_probe", "probe_many",
        "tcp_probe", "port_scan", "identity_action", "identity_matrix",
        "record_credential",
    })


_EVENT_TOOLS = _tool_event_names()


async def _dispatch_tool(store: Any, task_id: str, ent: dict[str, Any], tool: str,
                         args: Any, text: str, at: Any = None) -> dict[str, Any]:
    ws = ent["ws"]
    name = str(tool or "").strip()
    a = args if isinstance(args, Mapping) else {}
    out: dict[str, Any] = {}

    # ---- identity_action：JSON 结果里 action/status/url/credential_id 齐全 ----
    if name == "identity_action":
        data = _parse_json_text(text)
        if not isinstance(data, Mapping):
            data = {}
        url = str(data.get("url") or "")
        if not url:
            base = str(a.get("base_url") or "").rstrip("/")
            path = str(a.get("path") or "")
            url = path if path.startswith(("http://", "https://")) else (
                f"{base}/{path.lstrip('/')}" if base and path else "")
        if not url:
            return {}
        status = int(_num(data.get("status")))
        action = str(data.get("action") or a.get("action") or "login").lower()
        ok = bool(data.get("ok")) if "ok" in data else (200 <= status < 400)
        acct = _account_from_args(ws, a) or _walk_account(data)
        cid = int(_num(data.get("credential_id") or a.get("credential_id")))
        if not acct and cid:
            row = (getattr(ws, "credentials", {}) or {}).get(str(cid))
            acct = str((row or {}).get("account") or "")
        identity = {"action": action, "ok": ok, "status": status,
                    "account": acct, "credential_id": cid}
        ev = f"identity_action {action} ok={ok} status={status} {url}"[:400]
        out = await _apply_http_event(ws, method=str(a.get("method") or "POST").upper(),
                                      url=url, status=status, args=a, text=text,
                                      account=acct, at=at, evidence=ev, identity=identity)
        out["force"] = True
        return out

    # ---- 网络 / HTTP 观测 ----
    if name in ("http_request", "upload_file", "browse", "browser", "ws_probe", "probe_many"):
        events = _tool_http_events(name, a, text)
        if not events:
            # 明确的"没有可用的服务监听"结论（http_request / tcp_probe 的 net_conclusion）
            m = _DEFINITIVE_DOWN_RE.search(text)
            if m:
                target = m.group(1).strip()
                p = wsmod._parse_target(target)
                if p.get("host"):
                    await ws.invalidate_port(str(p["host"]), int(p.get("port") or 0),
                                             kind="connection", evidence=str(text)[:300],
                                             at=at)
                    return {"invalidated": target, "force": True}
            return {}
        extra: list[str] = []
        if name == "upload_file":
            extra = ["upload"]
        for e in events:
            ex_body, ex_headers = await _exchange_payload(store, task_id, int(e.get("exchange_id") or 0))
            res = await _apply_http_event(
                ws, method=e["method"], url=e["url"], status=e["status"], args=a,
                text=text, exchange_body=ex_body, exchange_headers=ex_headers,
                at=at, evidence=f"{e['method']} {e['url']} -> HTTP {e['status']}",
                extra_tokens=extra)
            for k, v in res.items():
                if k == "force":
                    out["force"] = True
                elif isinstance(v, int) and k in ("notes", "edges"):
                    out[k] = int(out.get(k) or 0) + v
                elif v not in (None, "", False):
                    out.setdefault(k, v)
        if not out:
            out["routes"] = len(events)
        if events:
            ent["dirty"] = True
        return out

    # ---- tcp_probe：成功 = 端口开放；结论=无监听 = 端口失效 ----
    if name == "tcp_probe":
        m = _TCP_OK_RE.search(text)
        if m:
            host, port = m.group(1), int(m.group(2))
            body = text[m.end():].strip()
            ev = f"tcp_probe {host}:{port} 连接成功" + (f"；banner={body[:80]}" if body else "")
            with contextlib.suppress(Exception):
                await ws.mark_port(host, port, "open", evidence=ev, at=at)
            with contextlib.suppress(Exception):
                await ws.mark_service_up(f"{host}:{port}", evidence=ev, at=at)
            ent["dirty"] = True
            return {"port": f"{host}:{port}", "open": True}
        m = _DEFINITIVE_DOWN_RE.search(text)
        if m:
            p = wsmod._parse_target(m.group(1).strip())
            if p.get("host"):
                with contextlib.suppress(Exception):
                    await ws.invalidate_port(str(p["host"]), int(p.get("port") or 0),
                                             kind="connection", evidence=str(text)[:300], at=at)
                ent["dirty"] = True
                return {"port": f"{p['host']}:{p.get('port')}", "open": False, "force": True}
        return {}

    # ---- port_scan：逐行解析开放端口 ----
    if name == "port_scan":
        host = str(a.get("host") or "").strip()
        if not host:
            return {}
        opened = 0
        for m in _PORT_LINE_RE.finditer(text):
            try:
                port = int(m.group(1))
            except ValueError:
                continue
            if port <= 0 or port > 65535:
                continue
            guess = str(m.group(2) or "").strip()
            banner = str(m.group(3) or "").strip()[:120]
            ev = f"port_scan {host}:{port} open" + (f"；{banner}" if banner else "")
            with contextlib.suppress(Exception):
                await ws.mark_port(host, port, "open", service=guess if guess else "",
                                   evidence=ev, at=at)
            opened += 1
        if opened:
            ent["dirty"] = True
            return {"ports": opened, "host": host}
        return {}

    # ---- identity_matrix：JSON rows 里每个 endpoint 的状态 ----
    if name == "identity_matrix":
        data = _parse_json_text(text)
        if not isinstance(data, Mapping):
            return {}
        base = str(a.get("base_url") or "").rstrip("/")
        rows = data.get("rows") or []
        n = 0
        for row in rows[:30]:
            if not isinstance(row, Mapping):
                continue
            endpoint = str(row.get("endpoint") or "").strip()
            if not endpoint:
                continue
            url = endpoint if endpoint.startswith(("http://", "https://")) else (
                f"{base}/{endpoint.lstrip('/')}" if base else "")
            if not url:
                continue
            statuses = [int(_num(x.get("status"))) for x in (row.get("identities") or [])
                        if isinstance(x, Mapping) and _num(x.get("status")) > 0]
            if not statuses:
                continue
            method = str(row.get("method") or a.get("method") or "GET").upper()
            with contextlib.suppress(Exception):
                await ws.mark_service_up(url, evidence=f"identity_matrix {method} {url}", at=at)
            with contextlib.suppress(Exception):
                await ws.mark_route(method, url, http_status=statuses[0],
                                    evidence=f"identity_matrix {method} {url} -> {statuses[0]}", at=at)
            n += 1
        if n:
            ent["dirty"] = True
            return {"routes": n}
        return {}

    # ---- record_credential：只登记资源（不把未验证口令当有效登录） ----
    if name == "record_credential":
        m = re.search(r"#(\d+)", text)
        acct = str(a.get("username") or "").strip()[:120]
        if not m:
            return {}
        cid = m.group(1)
        endpoint = str(a.get("endpoint") or "")
        with contextlib.suppress(Exception):
            await ws.add_note(f"credential:{cid}", f"凭据 #{cid}" + (f"（账号 {acct}）" if acct else ""),
                              kind="credential", value=endpoint[:300], account=acct,
                              host=_hostport(endpoint) if endpoint else "",
                              evidence=str(text)[:200], at=at)
        ent["dirty"] = True
        return {"credential": int(cid), "force": True}

    return out


# --------------------------------------------------------------------------- #
# 对外入口：工具观测
# --------------------------------------------------------------------------- #
async def observe_tool(store: Any, task_id: str, tool: str, args: Any = None,
                       text: Any = "", *, at: Any = None) -> dict[str, Any]:
    """把一个真实工具调用结果接入 WorldState（失败静默，不抛异常）。

    调用点：``tools.py::_instrument``（worker / planner 的所有工具统一包装）。
    只处理与目标状态有关的工具；其余工具零开销直接返回 ``{}``。
    """
    name = str(tool or "").strip()
    tid = str(task_id or "").strip()
    if not name or not tid or name not in _EVENT_TOOLS:
        return {}
    async with _lock(tid):
        try:
            ent = await _load(store, tid, at=at)
            out = await _dispatch_tool(store, tid, ent, name, args or {}, str(text or ""), at=at)
            if out:
                await _flush(ent, force=bool(out.get("force")))
            return out
        except Exception:                                          # noqa: BLE001
            return {}


# --------------------------------------------------------------------------- #
# 目标世代 / 地址迁移 / 重启
# --------------------------------------------------------------------------- #
async def _epoch_doc(store: Any, task_id: str) -> dict[str, Any]:
    with contextlib.suppress(Exception):
        raw = await store.get_setting(f"{task_id}:target_epoch", "")
        doc = wsmod._setting_obj(raw, {})
        if isinstance(doc, Mapping) and doc:
            return dict(doc)
    with contextlib.suppress(Exception):
        from qsight.core import targets as _tg

        doc = await _tg.current_target_epoch(store, task_id)
        if isinstance(doc, Mapping) and doc:
            return dict(doc)
    return {}


def _mark_notes_stale(ws: Any, addrs: Iterable[Any], *, reason: str, evidence: str,
                      at: Any = None) -> int:
    """把 host 落在受影响地址上的 notes 标 stale（重启/换地址后旧资源不再可信）。"""
    targets = [wsmod._parse_target(a) for a in addrs if str(a or "").strip()]
    targets = [t for t in targets if t.get("host")]
    if not targets:
        return 0
    at_iso = _iso(at)
    n = 0
    for note in (getattr(ws, "notes", {}) or {}).values():
        if not isinstance(note, dict):
            continue
        host = str(note.get("host") or "").strip()
        if not host:
            continue
        nh = wsmod._parse_target(host)
        if not nh.get("host"):
            continue
        hit = any(str(nh["host"]) == str(t["host"]) and (
            not nh.get("port") or not t.get("port") or int(nh["port"]) == int(t["port"]))
            for t in targets)
        if hit:
            note["stale"] = True
            note["stale_reason"] = str(reason or "stale")[:200]
            note["invalidated_at"] = at_iso
            note["evidence"] = str(evidence or "")[:500]
            note["updated_at"] = at_iso
            n += 1
    return n


async def _apply_epoch_restart(ws: Any, prev_epoch: Mapping[str, Any],
                               cur_epoch: Mapping[str, Any], hint: Mapping[str, Any],
                               *, at: Any = None) -> dict[str, Any]:
    """epoch 前进时的失效：旧地址由 build 处理；同地址 restart 在这里补级联。"""
    cur_no = int(_num(cur_epoch.get("epoch")))
    prev_no = int(_num(prev_epoch.get("epoch")))
    if cur_no <= prev_no:
        return {}
    source = str((hint or {}).get("source") or cur_epoch.get("source") or "").strip().lower()
    cur_addrs = [str(x) for x in ((hint or {}).get("new_addrs") or cur_epoch.get("addrs") or [])
                 if str(x).strip()]
    old_addrs = [str(x) for x in ((hint or {}).get("old_addrs") or cur_epoch.get("old") or [])
                 if str(x).strip()]
    ev = f"目标世代 {prev_no}->{cur_no}（source={source or '?'}）"[:300]
    out: dict[str, Any] = {}
    if source in _RESTART_SOURCES:
        same = [a for a in cur_addrs if any(_same_addr(a, o) for o in old_addrs)]
        restart_targets = same if source in _SAME_ADDR_RESTART_SOURCES else []
        if source in _SAME_ADDR_RESTART_SOURCES and not old_addrs:
            restart_targets = list(cur_addrs)
        if restart_targets:
            for addr in restart_targets:
                with contextlib.suppress(Exception):
                    await ws.invalidate_service(
                        addr, kind="restart", reason="restart",
                        evidence=f"{ev}；同地址容器重启/重建", at=at)
            n = _mark_notes_stale(ws, restart_targets, reason="restart",
                                  evidence=f"{ev}；同地址容器重启/重建", at=at)
            out.update({"restart_invalidated": restart_targets, "stale_notes": n})
            return out
    # 旧地址：build 已按 epoch/old/addr_map 标 stale；这里补 notes 的失效标记
    cur_hosts = [wsmod._parse_target(a) for a in cur_addrs]

    def _is_old(addr: str) -> bool:
        pa = wsmod._parse_target(addr)
        if not pa.get("host"):
            return False
        return not any(str(pa["host"]) == str(c["host"]) and (
            not pa.get("port") or not c.get("port") or int(pa["port"]) == int(c["port"]))
            for c in cur_hosts if c.get("host"))
    old_only = [a for a in old_addrs if _is_old(a)]
    with contextlib.suppress(Exception):
        for old_addr, _new_addr in (getattr(ws, "addr_map", {}) or {}).items():
            if _is_old(str(old_addr)) and str(old_addr) not in old_only:
                old_only.append(str(old_addr))
    if old_only:
        reason = "target_epoch_changed" if source in _RESTART_SOURCES else "old_address"
        n = _mark_notes_stale(ws, old_only, reason=reason, evidence=ev, at=at)
        out.update({"stale_notes": n, "old_addresses": old_only})
    # 地址换了（非 restart source）也要让旧 host 的 notes 一起失效
    if source not in _RESTART_SOURCES and old_only and "old_addresses" not in out:
        out["old_addresses"] = old_only
    if out:
        out["epoch"] = cur_no
    return out


async def sync(store: Any, task_id: str, *, at: Any = None,
               restart_hint: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """从一个任务的真实 DB 重建活状态：epoch/addr_map 失效 + host_health + TTL + 落盘。

    幂等；失败静默；同时把最新 WorldState 放进进程内缓存供后续事件增量更新。
    """
    tid = str(task_id or "").strip()
    if not tid:
        return {}
    async with _lock(tid):
        try:
            await _ensure_persist(store)
            prev = _cached(store, tid)
            prev_epoch: dict[str, Any] = {}
            if prev is not None:
                prev_epoch = dict(prev["ws"].target_epoch or {})
                if prev.get("dirty"):
                    await _flush(prev, force=True)
            else:
                with contextlib.suppress(Exception):
                    doc = await store.get_setting(f"{wsmod.STATE_KEY_PREFIX}{tid}", None)
                    if isinstance(doc, Mapping) and isinstance(doc.get("target_epoch"), Mapping):
                        prev_epoch = dict(doc["target_epoch"])
            if not prev_epoch:
                # 还没落盘过：用当前 epoch 的 old 作为参考（容器换号但旧快照丢失时）
                cur0 = await _epoch_doc(store, tid)
                if cur0:
                    prev_epoch = {"epoch": max(0, int(_num(cur0.get("epoch"))) - 1),
                                  "addrs": list(cur0.get("old") or [])}
            ws = await wsmod.WorldState.build_from_store(
                store, tid, persist=True, now=at, check_stale=True)
            ws._persist_enabled = False
            cur_epoch = dict(ws.target_epoch or {})
            info: dict[str, Any] = {}
            with contextlib.suppress(Exception):
                info = await _apply_epoch_restart(ws, prev_epoch, cur_epoch,
                                                  restart_hint or {}, at=at)
            if info:
                with contextlib.suppress(Exception):
                    await ws.save()
            ent = {"store": store, "task_id": tid, "ws": ws,
                   "saved": time.monotonic(), "dirty": False}
            _remember(tid, ent)
            out = {"ok": True, "task_id": tid,
                   "epoch": int(_num(cur_epoch.get("epoch")))}
            out.update(info)
            return out
        except Exception:                                          # noqa: BLE001
            return {}


reconcile = sync


async def live_state(store: Any, task_id: str, *, at: Any = None) -> Any:
    """同步一次事件后返回**活**的 WorldState 对象（planner 渲染路径用）。

    先 ``sync``（对齐 epoch/health/TTL、落盘），再返回进程内缓存对象；这样
    planner 既能看到刚发生、尚未到节流落盘时间的工具事件，也不会用一份旧的
    DB 重建结果覆盖事件快照。失败返回 ``None``。
    """
    try:
        await sync(store, task_id, at=at)
        ent = _cached(store, task_id)
        return ent["ws"] if ent is not None else None
    except Exception:                                              # noqa: BLE001
        return None


async def note_source_observation(store: Any, task_id: str, observation: Any, *,
                                  at: Any = None) -> dict[str, Any]:
    """把一条 source_first 观察写进 WorldState 的 ``notes``（资源图）并落盘。

    复用事件化的持久化路径（``_ensure_persist`` + 显式 ``save``），因此 planner 的
    ``build_from_store(persist=None)`` 下一轮就能看到 ``source:<ref>`` 笔记；同一
    观察重复调用按 key 幂等覆盖。失败静默返回 ``{}``（绝不阻断工具）。
    """
    tid = str(task_id or "").strip()
    rec: dict[str, Any] = dict(observation) if isinstance(observation, Mapping) else {}
    if not tid or not rec:
        return {}
    ref = str(rec.get("ref") or rec.get("file") or "").strip()
    note = str(rec.get("note") or rec.get("evidence") or "").strip()
    if not ref or not note:
        return {}
    rec_id = str(rec.get("id") or "").strip()
    key = "source:" + (rec_id or ref)
    kind = str(rec.get("kind") or "observation")[:32]
    try:
        async with _lock(tid):
            ent = await _load(store, tid, at=at)
            ws = ent["ws"]
            summary = f"源码{('证据' if kind == 'proof_ref' else '观察')} {ref} [{kind}] {note[:140]}"
            tag_vals = ["source_first", kind]
            item_id = str(rec.get("item_id") or "").strip()
            if item_id:
                tag_vals.append(item_id)
            await ws.add_note(
                key, summary, kind="source", value=note[:1200],
                evidence=str(rec.get("ref") or ref)[:300], tags=tag_vals, at=at)
            ent["dirty"] = True
            ok = await _flush(ent, force=True)
            return {"ok": bool(ok), "key": key}
    except Exception:                                              # noqa: BLE001
        return {}


async def on_rebind(store: Any, task_id: str, scope: Iterable[Any] | None = None, *,
                    old: Iterable[Any] | None = None, new: Iterable[Any] | None = None,
                    source: str = "", at: Any = None) -> dict[str, Any]:
    """容器换号/重启后的重绑：epoch 前进 -> 旧地址/同地址重启失效 + 落盘。"""
    tid = str(task_id or "").strip()
    if not tid:
        return {}
    cur = await _epoch_doc(store, tid)
    old_addrs = [str(x) for x in (old if old is not None else (cur.get("old") or []))
                 if str(x).strip()]
    new_addrs = [str(x) for x in (new if new is not None else (cur.get("addrs") or scope or []))
                 if str(x).strip()]
    hint = {
        "source": str(source or cur.get("source") or ""),
        "old_addrs": old_addrs,
        "new_addrs": new_addrs,
    }
    return await sync(store, tid, at=at, restart_hint=hint)


async def on_restart(store: Any, task_id: str, target: str = "", *, reason: str = "restart",
                     evidence: str = "", at: Any = None) -> dict[str, Any]:
    """显式"目标重启"信号：级联失效 services/ports/sessions/routes/workspaces/versions/notes。"""
    tid = str(task_id or "").strip()
    if not tid:
        return {}
    async with _lock(tid):
        try:
            ent = await _load(store, tid, at=at)
            ws = ent["ws"]
            ev = (evidence or f"目标重启信号（{reason}）")[:400]
            addrs: list[str] = []
            if str(target or "").strip():
                addrs = [str(target).strip()]
            else:
                cur = ws.target_epoch if isinstance(ws.target_epoch, Mapping) else {}
                addrs = [str(x) for x in (cur.get("addrs") or []) if str(x).strip()]
                if not addrs:
                    addrs = [str(k) for k in (ws.services or {})]
            changed: list[str] = []
            for addr in addrs:
                with contextlib.suppress(Exception):
                    await ws.invalidate_service(addr, kind="restart", reason=reason,
                                                evidence=ev, at=at)
                    changed.append(addr)
            n = _mark_notes_stale(ws, addrs, reason=reason, evidence=ev, at=at)
            ent["dirty"] = True
            await _flush(ent, force=True)
            return {"ok": True, "invalidated": changed, "stale_notes": n}
        except Exception:                                          # noqa: BLE001
            return {}


# --------------------------------------------------------------------------- #
# activity 事件（manager 的 store.on_activity 回调）
# --------------------------------------------------------------------------- #
_RESTART_TITLE_RE = re.compile(
    r"(?:^|[\s:：，,。])(?:目标|服务|容器|平台|环境)?(?:重启|重新启动|restart|reboot)(?:$|[\s:：，,。])"
    r"|容器失效|container_lost|target_restart|target_restarted", re.I)
_MIGRATION_TITLE = "目标地址迁移"


def _split_addrs(val: Any) -> list[str]:
    out: list[str] = []
    for part in re.split(r"[,，、;；\s]+", str(val or "")):
        p = part.strip()
        if p and p not in ("—", "-", "（未知）", "(未知)", "未知", "none"):
            out.append(p)
    return out


def _parse_migration_body(body: str) -> dict[str, Any]:
    info: dict[str, Any] = {}
    with contextlib.suppress(Exception):
        m = re.search(r"epoch\s*=\s*(\d+)", body)
        if m:
            info["epoch"] = int(m.group(1))
        m = re.search(r"source\s*=\s*([^\s,，;；]+)", body)
        if m:
            info["source"] = m.group(1).strip()
        m = re.search(r"旧\s*=\s*(.*?)\s+新\s*=", body)
        if m:
            info["old_addrs"] = _split_addrs(m.group(1))
        m = re.search(r"新\s*=\s*(.*)$", body)
        if m:
            info["new_addrs"] = _split_addrs(m.group(1))
    return info


async def on_activity(store: Any, task_id: str, activity: Any = None, *,
                      at: Any = None, **fields: Any) -> dict[str, Any]:
    """activity 级事件入口：只认目标地址迁移 / 重启类活动，其余零开销返回。

    由 manager 把 ``store.on_activity`` 转发到本函数（另见 runner._on_update 的
    节点事件）；即使任务当前没有 runner，也能把"地址迁移/重启"失效落盘。
    """
    act: dict[str, Any] = dict(activity) if isinstance(activity, Mapping) else {}
    act.update(fields)
    tid = str(act.get("task_id") or task_id or "").strip()
    if not tid:
        return {}
    try:
        kind = str(act.get("kind") or "").strip().lower()
        title = str(act.get("title") or "")
        body = str(act.get("body") or "")
        if kind == "restart" or _MIGRATION_TITLE in title or "target_rebind" in body:
            info = _parse_migration_body(body)
            old_addrs = info.get("old_addrs")
            new_addrs = info.get("new_addrs")
            # 迁移活动 body 没写全时，退回 epoch setting 当前值（已含 old/addrs）
            return await on_rebind(store, tid, old=old_addrs if old_addrs else None,
                                   new=new_addrs if new_addrs else None,
                                   source=str(info.get("source") or ""), at=at)
        if kind in ("restart", "target_restart") or _RESTART_TITLE_RE.search(title):
            addrs = _extract_targets_from_text(f"{title}\n{body}")
            return await on_restart(store, tid, target=addrs[0] if len(addrs) == 1 else "",
                                    reason="restart", evidence=f"{title} {body}"[:400], at=at)
        return {}
    except Exception:                                              # noqa: BLE001
        return {}


def _extract_targets_from_text(text: str) -> list[str]:
    out: list[str] = []
    with contextlib.suppress(Exception):
        for m in re.finditer(r"https?://[^\s，,；;）)」\]]+", str(text or "")):
            u = m.group(0).rstrip(".,;")
            if u and u not in out:
                out.append(u)
    return out


async def on_graph_update(store: Any, task_id: str, node: str, payload: Any = None, *,
                          at: Any = None) -> dict[str, Any]:
    """LangGraph 节点更新事件（runner._on_update 调用）。

    每次更新都做一次 ``sync``：应用 host_health 失败、TTL 过期、目标 epoch/地址
    变化，并把事件后的活状态落盘；随后 planner 的 world_state 渲染即可读到。
    """
    try:
        return await sync(store, task_id, at=at)
    except Exception:                                              # noqa: BLE001
        return {}
