"""可观测的安全钩子：把「静默 suppress」换成「失败可见的降级」。

背景（docs/343 P1 / docs/345 §10）：``graphs/task.py`` / ``solver_controller.py``
里大量可选认知钩子（world_state / hypothesis_engine / solver_controller.tick …）
写成 ``with contextlib.suppress(Exception):``。任何异常都被吞掉，规划者只能看到
"这一块没出现"，却不知道是"没有内容"还是"代码炸了"——于是同一个 bug 能潜伏很久。

本模块提供一个**不会让任务崩溃**的统一包装：

* :func:`safe_hook` —— 执行一个同步/异步钩子；异常时返回 ``default``，并把
  **失败活动（activity）+ 降级计数器（settings）+ 指标（hook_metrics）** 落库。
* :func:`hook_metrics` / :func:`fallback_count` —— 读回调用数、失败数、降级次数、
  每个钩子的最后一次错误，用于评测/看板/复盘。
* :func:`load_hook_state` / :func:`reset_hook_state` —— 状态读写与测试/维护。

设计约束：

* **通用**：不绑定任何目标、题号、域名、角色或模块名；钩子名由调用方给出。
* **不吞取消**：``asyncio.CancelledError`` / ``KeyboardInterrupt`` 等 BaseException
  原样抛出；只捕获普通 ``Exception``。
* **日志自身也安全**：计数/活动写入失败只影响可观测性，不影响钩子返回值；
  进程内内存计数仍保留（哪怕 store 完全坏掉）。
* **可集成**：无第三方依赖；store 只需有可选的 ``get_setting`` / ``set_setting`` /
  ``add_activity``（同步或异步均可），便于在 task.py / worker / solver_controller
  任何位置接入。
"""

from __future__ import annotations

import asyncio
import copy
import importlib
import inspect
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Mapping

#: 失败/降级状态的 settings 键（每任务一份，只存失败相关计数，成功路径零写入）。
SAFE_HOOK_SETTING_KEY = "task.hooks.fallbacks.{task_id}"
#: 失败活动的标题前缀（``has_activity(task_id, "认知钩子降级")`` 可直接查到）。
ACTIVITY_TITLE = "认知钩子降级"
_VERSION = 1
MAX_HOOK_NAME = 120
MAX_ERROR = 400
MAX_DETAIL = 600
MAX_HOOKS = 64
MAX_ACTIVITY_BODY = 1200

_LOCKS: dict[tuple[int, str], asyncio.Lock] = {}
_MEMORY: dict[tuple[int, str], dict[str, Any]] = {}


# --------------------------------------------------------------------------- #
# 数据结构
# --------------------------------------------------------------------------- #
@dataclass(slots=True)
class HookResult:
    """一次安全钩子执行的结果。

    ``ok=False`` 时 ``value`` 是调用方给的降级默认值（``default``），
    ``fallback=True`` 且 ``fallback_count`` 是**本任务累计**降级次数。
    """

    name: str
    ok: bool = True
    value: Any = None
    error: str = ""
    error_type: str = ""
    elapsed_ms: int = 0
    fallback: bool = False
    fallback_count: int = 0
    source: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name, "ok": self.ok, "error": self.error,
            "error_type": self.error_type, "elapsed_ms": self.elapsed_ms,
            "fallback": self.fallback, "fallback_count": self.fallback_count,
            "source": self.source,
        }


# --------------------------------------------------------------------------- #
# 小工具
# --------------------------------------------------------------------------- #
def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _clip(value: Any, limit: int) -> str:
    text = " ".join(str(value or "").split())
    if limit <= 0:
        return ""
    return text[:limit] if len(text) > limit else text


def _as_int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool) or value is None:
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


async def _maybe_await(value: Any) -> Any:
    if inspect.isawaitable(value):
        return await value
    return value


def _lock_for(store: Any, tid: str) -> asyncio.Lock:
    key = (id(store) if store is not None else 0, tid)
    lock = _LOCKS.get(key)
    if lock is None:
        lock = asyncio.Lock()
        _LOCKS[key] = lock
    return lock


def state_key(task_id: Any) -> str:
    return SAFE_HOOK_SETTING_KEY.format(task_id=str(task_id or "").strip())


def _empty_state(task_id: str = "") -> dict[str, Any]:
    return {
        "version": _VERSION,
        "task_id": str(task_id or ""),
        "fallback_count": 0,
        "hooks": {},
        "last": {},
        "updated_at": "",
    }


def _coerce_state(raw: Any, task_id: str = "") -> dict[str, Any] | None:
    if not isinstance(raw, Mapping):
        return None
    out = _empty_state(task_id)
    out["fallback_count"] = max(0, _as_int(raw.get("fallback_count"), 0))
    hooks: dict[str, Any] = {}
    raw_hooks = raw.get("hooks")
    if isinstance(raw_hooks, Mapping):
        for name, entry in raw_hooks.items():
            if not isinstance(entry, Mapping):
                continue
            hooks[str(name)[:MAX_HOOK_NAME]] = {
                "failures": max(0, _as_int(entry.get("failures"), 0)),
                "fallback_count": max(0, _as_int(
                    entry.get("fallback_count"), _as_int(entry.get("failures"), 0))),
                "last_error": _clip(entry.get("last_error"), MAX_ERROR),
                "last_error_type": _clip(entry.get("last_error_type"), 80),
                "last_at": str(entry.get("last_at") or ""),
                "source": _clip(entry.get("source"), 160),
            }
    out["hooks"] = hooks
    last = raw.get("last")
    out["last"] = dict(last) if isinstance(last, Mapping) else {}
    out["updated_at"] = str(raw.get("updated_at") or "")
    return out


def _merge_states(primary: Mapping[str, Any] | None,
                  secondary: Mapping[str, Any] | None) -> dict[str, Any]:
    """合并 DB 状态与进程内状态：计数取较大值，错误取降级次数更多的一方。"""
    a = dict(primary or {})
    b = dict(secondary or {})
    if not a:
        return copy.deepcopy(b)
    if not b:
        return copy.deepcopy(a)
    a_count = _as_int(a.get("fallback_count"), 0)
    b_count = _as_int(b.get("fallback_count"), 0)
    newer = b if b_count > a_count else a
    out = _empty_state(str(a.get("task_id") or b.get("task_id") or ""))
    out["fallback_count"] = max(a_count, b_count)
    hooks: dict[str, Any] = {}
    for src in (a, b):
        for name, entry in (src.get("hooks") or {}).items():
            if not isinstance(entry, Mapping):
                continue
            cur = hooks.get(name) or {}
            if _as_int(entry.get("failures"), 0) > _as_int(cur.get("failures"), 0):
                hooks[name] = dict(entry)
            elif name not in hooks:
                hooks[name] = dict(entry)
    out["hooks"] = hooks
    out["last"] = dict(newer.get("last") or {})
    out["updated_at"] = str(newer.get("updated_at") or "")
    return out


async def _read_db_state(store: Any, tid: str) -> dict[str, Any] | None:
    if store is None or not tid:
        return None
    getter = getattr(store, "get_setting", None)
    if getter is None:
        return None
    try:
        raw = await _maybe_await(getter(state_key(tid), None))
    except Exception:                                          # noqa: BLE001
        return None
    return _coerce_state(raw, tid)


async def load_hook_state(store: Any, task_id: Any) -> dict[str, Any]:
    """读取某任务的钩子降级状态（DB + 进程内合并；从不抛错）。"""
    tid = str(task_id or "").strip()
    db = await _read_db_state(store, tid)
    mem = (_MEMORY.get((id(store) if store is not None else 0, tid)) or {}).get("state")
    mem_state = _coerce_state(mem, tid) if isinstance(mem, Mapping) else None
    state = _merge_states(db, mem_state)
    state["task_id"] = tid
    return state


async def reset_hook_state(store: Any, task_id: Any) -> None:
    """清空某任务的钩子降级状态（测试/维护；失败不抛）。"""
    tid = str(task_id or "").strip()
    key = (id(store) if store is not None else 0, tid)
    async with _lock_for(store, tid):
        mem = _MEMORY.get(key)
        if mem is not None:
            mem["state"] = None
            mem["calls"] = 0
            mem["calls_ok"] = 0
        if store is not None and tid:
            setter = getattr(store, "set_setting", None)
            if setter is not None:
                try:
                    await _maybe_await(setter(state_key(tid), _empty_state(tid)))
                except Exception:                              # noqa: BLE001
                    pass


def _bump_call(store: Any, tid: str, *, ok: bool | None = None) -> None:
    key = (id(store) if store is not None else 0, tid)
    mem = _MEMORY.setdefault(key, {"calls": 0, "calls_ok": 0, "state": None})
    if ok is None:
        mem["calls"] = _as_int(mem.get("calls"), 0) + 1
    elif ok:
        mem["calls_ok"] = _as_int(mem.get("calls_ok"), 0) + 1


async def _record_failure(
    store: Any,
    tid: str,
    *,
    name: str,
    error: str,
    error_type: str,
    source: str = "",
    intent_id: int = 0,
    actor: str = "system",
    kind: str = "system",
    activity: bool = True,
    title: str = "",
    detail: Any = "",
) -> int:
    """累加降级计数 + 写 activity；任何一步失败都不向外抛。返回新的累计次数。"""
    key = (id(store) if store is not None else 0, tid)
    now = _now()
    count = 0
    async with _lock_for(store, tid):
        db = await _read_db_state(store, tid)
        mem = (_MEMORY.get(key) or {}).get("state")
        state = _merge_states(db, _coerce_state(mem, tid) if isinstance(mem, Mapping) else None)
        state["task_id"] = tid
        count = _as_int(state.get("fallback_count"), 0) + 1
        state["fallback_count"] = count
        hooks = dict(state.get("hooks") or {})
        entry = dict(hooks.get(name) or {})
        entry["failures"] = _as_int(entry.get("failures"), 0) + 1
        entry["fallback_count"] = entry["failures"]
        entry["last_error"] = error
        entry["last_error_type"] = error_type
        entry["last_at"] = now
        entry["source"] = _clip(source, 160)
        hooks[name] = entry
        if len(hooks) > MAX_HOOKS:
            # 只保留最近出错/次数最多的若干个，避免 settings 无界增长。
            ranked = sorted(hooks.items(), key=lambda kv: (
                _as_int(kv[1].get("failures"), 0), str(kv[1].get("last_at") or "")),
                reverse=True)
            hooks = dict(ranked[:MAX_HOOKS])
        state["hooks"] = hooks
        state["last"] = {
            "name": name, "error": error, "error_type": error_type,
            "at": now, "source": _clip(source, 160), "fallback_count": count,
        }
        state["updated_at"] = now
        mem_box = _MEMORY.setdefault(key, {"calls": 0, "calls_ok": 0, "state": None})
        mem_box["state"] = copy.deepcopy(state)
        persist_err = ""
        if store is not None and tid:
            setter = getattr(store, "set_setting", None)
            if setter is not None:
                try:
                    await _maybe_await(setter(state_key(tid), state))
                except Exception as exc:                      # noqa: BLE001
                    persist_err = f"{type(exc).__name__}: {exc}"[:200]
        if activity and store is not None and tid:
            adder = getattr(store, "add_activity", None)
            if adder is not None:
                try:
                    body = (f"{source or name} 执行失败，已降级为 fallback（第 {count} 次）："
                            f"{error}")
                    if detail:
                        body += f"｜{_clip(detail, MAX_DETAIL)}"
                    if persist_err:
                        body += f"｜计数落库失败：{persist_err}"
                    await _maybe_await(adder(
                        tid, int(intent_id or 0), 0, actor,
                        f"{title or ACTIVITY_TITLE}：{name}",
                        body[:MAX_ACTIVITY_BODY], kind=kind))
                except Exception:                              # noqa: BLE001
                    pass
    return count


# --------------------------------------------------------------------------- #
# 对外主入口
# --------------------------------------------------------------------------- #
async def safe_hook(
    store: Any,
    task_id: Any,
    name: str,
    fn: Callable[[], Any] | None = None,
    *,
    default: Any = None,
    source: str = "",
    intent_id: int = 0,
    actor: str = "system",
    kind: str = "system",
    activity: bool = True,
    title: str = "",
    detail: Any = "",
    on_error: Callable[[Exception], Any] | None = None,
    module: str = "",
    attr: str = "",
    args: tuple[Any, ...] = (),
    kwargs: Mapping[str, Any] | None = None,
) -> HookResult:
    """执行一个可选认知钩子；失败时降级为 ``default``，并记录活动/计数/指标。

    两种用法：

    1. ``safe_hook(store, tid, name, lambda: ...)``：直接传同步/异步函数；
    2. ``safe_hook(store, tid, name, module="qsight.core.world_state",
       attr="render_context", args=(store, tid), kwargs={...})``：由本函数内部
       ``importlib`` 导入并调用。**推荐后者**替换 task.py 里 ``with suppress:
       from qsight.core import X; ...`` —— 连 import 失败也会被记录成 fallback，
       而不会把异常漏到调用方或让 plan() 崩掉。

    只有普通 ``Exception`` 会被降级；取消/中断（BaseException）原样抛出。
    返回值是 :class:`HookResult`：调用方用 ``result.value`` 拿结果；失败时它就是
    ``default``。需要「追加一段提示文本」时用更短的 :func:`safe_text`。
    """
    tid = str(task_id or "").strip()
    nm = _clip(name, MAX_HOOK_NAME) or "unnamed"
    src = _clip(source or module, 160)
    started = time.perf_counter()
    _bump_call(store, tid)
    try:
        if fn is None:
            if not module or not attr:
                raise ValueError("safe_hook 需要 fn，或同时提供 module + attr")
            mod = importlib.import_module(module)
            target = getattr(mod, attr)
            if callable(target):
                value = target(*args, **(dict(kwargs) if kwargs else {}))
            elif not args and not kwargs:
                # 模块级常量（如 exploit_builder.PLANNER_GATE_HINT）：直接取值。
                value = target
            else:
                raise TypeError(f"{module}.{attr} 不是可调用对象，不能带参数调用")
        else:
            value = fn()
        if inspect.isawaitable(value):
            value = await value
    except Exception as exc:                                   # noqa: BLE001
        err_type = type(exc).__name__
        err = _clip(f"{err_type}: {exc}", MAX_ERROR) or err_type
        count = 0
        try:
            count = await _record_failure(
                store, tid, name=nm, error=err, error_type=err_type, source=src,
                intent_id=int(intent_id or 0), actor=actor, kind=kind,
                activity=activity, title=title, detail=detail)
        except Exception:                                      # noqa: BLE001
            # 连计数/活动都写失败也不能拖垮任务；至少保证进程内降级计数仍 +1。
            key = (id(store) if store is not None else 0, tid)
            mem = _MEMORY.setdefault(key, {"calls": 0, "calls_ok": 0, "state": None})
            old = mem.get("state")
            st = _coerce_state(old, tid) if isinstance(old, Mapping) else _empty_state(tid)
            st["task_id"] = tid
            st["fallback_count"] = _as_int(st.get("fallback_count"), 0) + 1
            hk = dict(st["hooks"].get(nm) or {})
            hk["failures"] = _as_int(hk.get("failures"), 0) + 1
            hk["fallback_count"] = hk["failures"]
            hk["last_error"] = err
            hk["last_error_type"] = err_type
            hk["last_at"] = _now()
            hk["source"] = src
            st["hooks"][nm] = hk
            st["last"] = {"name": nm, "error": err, "error_type": err_type,
                          "at": hk["last_at"], "source": src,
                          "fallback_count": st["fallback_count"]}
            st["updated_at"] = hk["last_at"]
            mem["state"] = copy.deepcopy(st)
            count = st["fallback_count"]
        if on_error is not None:
            try:
                on_error(exc)
            except Exception:                                  # noqa: BLE001
                pass
        return HookResult(
            name=nm, ok=False, value=default, error=err, error_type=err_type,
            elapsed_ms=int((time.perf_counter() - started) * 1000),
            fallback=True, fallback_count=count, source=src)
    _bump_call(store, tid, ok=True)
    return HookResult(
        name=nm, ok=True, value=value,
        elapsed_ms=int((time.perf_counter() - started) * 1000), source=src)


async def safe_text(
    store: Any,
    task_id: Any,
    name: str,
    fn: Callable[[], Any] | None = None,
    *,
    default: str = "",
    prefix: str = "\n\n",
    source: str = "",
    intent_id: int = 0,
    kind: str = "planner",
    activity: bool = True,
    title: str = "",
    detail: Any = "",
    module: str = "",
    attr: str = "",
    args: tuple[Any, ...] = (),
    kwargs: Mapping[str, Any] | None = None,
) -> str:
    """``safe_hook`` 的「追加文本」快捷版：失败返回 ``default``（通常为空串）。

    替换 task.py 里最常见的静默块::

        # 旧：
        #   with contextlib.suppress(Exception):
        #       from qsight.core import world_state as _ws
        #       _wctx = await _ws.render_context(store, task_id, limit=6, max_chars=1000)
        #       if _wctx:
        #           system += "\\n\\n" + _wctx
        # 新：
        system += await _hooks.safe_text(
            store, task_id, "world_state.render_context",
            module="qsight.core.world_state", attr="render_context",
            args=(store, task_id), kwargs={"limit": 6, "max_chars": 1000},
            source="qsight.core.world_state")

    成功且返回非空文本时自动加 ``prefix``；返回非字符串/None 时按空串处理。
    """
    result = await safe_hook(
        store, task_id, name, fn, default="", source=source, intent_id=intent_id,
        kind=kind, activity=activity, title=title, detail=detail,
        module=module, attr=attr, args=args, kwargs=kwargs)
    text = result.value
    if not text:
        return default or ""
    if not isinstance(text, str):
        text = str(text)
    return (prefix or "") + text


async def hook_metrics(store: Any, task_id: Any) -> dict[str, Any]:
    """某任务的安全钩子指标（读不到就返回内存/零值，从不抛错）。

    字段：``calls`` / ``calls_ok``（进程内调用统计）、``fallback_count``
    （持久化的降级总次数，等同 ``failures``）、``hooks``（按钩子名的失败细分）、
    ``last``（最近一次降级）。成功路径不写 DB，所以 ``calls`` 只累计本进程。
    """
    tid = str(task_id or "").strip()
    state = await load_hook_state(store, tid)
    key = (id(store) if store is not None else 0, tid)
    mem = _MEMORY.get(key) or {}
    calls = max(0, _as_int(mem.get("calls"), 0))
    calls_ok = max(0, _as_int(mem.get("calls_ok"), 0))
    hooks: dict[str, dict[str, Any]] = {}
    for name, entry in (state.get("hooks") or {}).items():
        if not isinstance(entry, Mapping):
            continue
        item = dict(entry)
        item["fallback_count"] = max(_as_int(item.get("fallback_count"), 0),
                                     _as_int(item.get("failures"), 0))
        item["failures"] = item["fallback_count"]
        hooks[name] = item
    fallbacks = _as_int(state.get("fallback_count"), 0)
    return {
        "task_id": tid,
        "version": _VERSION,
        "setting_key": state_key(tid),
        "calls": calls,
        "calls_ok": calls_ok,
        "call_failures": max(0, calls - calls_ok),
        "fallback_count": fallbacks,
        "failures": fallbacks,
        "hooks": hooks,
        "by_hook": hooks,
        "last": dict(state.get("last") or {}),
        "updated_at": str(state.get("updated_at") or ""),
    }


async def fallback_count(store: Any, task_id: Any) -> int:
    """某任务累计的安全钩子降级次数（读不到时返回 0）。"""
    state = await load_hook_state(store, task_id)
    return _as_int(state.get("fallback_count"), 0)


__all__ = [
    "SAFE_HOOK_SETTING_KEY", "ACTIVITY_TITLE", "HookResult", "state_key",
    "safe_hook", "safe_text", "hook_metrics", "fallback_count",
    "load_hook_state", "reset_hook_state",
]
