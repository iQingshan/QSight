"""World State：通用目标侧状态模型（docs/335 状态漂移 / 认证状态模型缺口）。

目标服务会**重启/换号**，账号会**失效/被踢**，会话会**过期**，工作区会**掉挂载**，
路由会**从 200 变 404、从 401 变 200**。事实列表是"曾经真的"，不是"现在仍然真"：
planner 把旧会话、旧路由、旧版本当成现在可用，就会出现"一会儿行、一会儿不行"。

这里维护一份**可失效**的通用世界状态（纯异步 helper，只读写注入的 store）：

* ``services`` / ``ports``：主机端口、服务名、版本、是否已确认；
* ``accounts`` / ``credentials`` / ``sessions``：凭据是否仍有效、会话是否仍登录；
* ``workspaces``：工作区路径、挂载点、是否已挂载（主题/文件状态）；
* ``routes``：``METHOD URL -> 状态/是否需身份/所属 workspace``（发现、已验证、失效）；
* ``versions``：目标/组件版本（重启后可能变化）；
* ``notes`` + ``edges``：任务内资源/笔记图（例如 theme -> render.php -> mount 端点）。

三个关键能力（都对应 docs/335 的失败模式）：

1. **失效**：``invalidate_service`` / ``invalidate_port`` 在健康检查失败、连接失败、
   目标重启时把服务/端口标 stale，并级联旧会话/旧路由/旧版本/旧工作区；
   ``invalidate_sessions(account=...)`` 在 401/改密/被踢时按账号清会话与凭据；
   ``invalidate_stale`` 按时间戳与 TTL 把"太久没复核"的已验证项标 stale。
2. **重建**：``build_from_store(store, task_id)`` 从 store 的 tasks/assets/sessions/
   credentials、``host_health``、``target_epoch`` 重建，并叠加已持久化的失效标记
   （目标世代变化 => 旧地址上的状态整体失效）。重启进程后不会丢"哪些已失效"。
3. **给 planner 的紧凑上下文**：``render_context()`` 先列失效警告，再列服务/账号/
   路由/工作区/版本/资源图；``stale_warnings()`` 可单独用。**绝不含密码/token/cookie**。

持久化是可选的：store setting ``world_state_persist=true`` 时，``build_from_store``
把快照写到 ``world_state:<task_id>`` 并在每次失效/标记后自动保存；也可显式传
``persist=True`` 或调用 ``await ws.save()``。默认关闭（纯读）。

用法::

    from qsight.core.world_state import build_from_store

    ws = await build_from_store(store, task_id)          # 读 store 重建（只读）
    await ws.invalidate_service("10.0.0.5:8080", kind="restart")   # 重启 -> 级联失效
    await ws.mark_route("POST", "http://10.0.0.5:8080/login",
                        http_status=200, workspace="alice")       # 重新确认
    await ws.set_workspace("alice", mount="/var/www/alice", host="10.0.0.5:8080")
    await ws.record_graph_edge("theme-aur3", "render.php", "rendered_by")
    print(ws.render_context())                           # 注入 planner 的紧凑块

所有时间戳为 UTC ISO；``at=`` / ``now=`` 可注入用于测试/回放；失效标记是**粘性**的
（重建后仍在），直到显式 ``mark_service_up`` / ``mark_route`` / ``mark_account`` /
``mark_port`` 或（凭据）新的登录/签发时间晚于失效时间。不修改 task.py / prompt。
"""

from __future__ import annotations

import contextlib
import copy
import json
import re
from datetime import datetime, timezone
from typing import Any, Iterable
from urllib.parse import urlsplit

__all__ = [
    "WorldState",
    "build_from_store",
    "snapshot",
    "render_context",
    "stale_warnings",
    "PERSIST_SETTING",
    "DEFAULT_TTL_S",
]

#: 持久化开关（store settings 表里的全局 bool）
PERSIST_SETTING = "world_state_persist"
#: 全局快照键前缀（后接 task_id，与 targets 的 ``<task_id>:xxx`` 命名区分）
STATE_KEY_PREFIX = "world_state:"
#: 默认"多久没复核就失效"（秒）；只作用于"已被确认过"的状态，不碰未知项
DEFAULT_TTL_S = 1800
SCHEMA_VERSION = 1

_EPOCH_SUFFIX = ":target_epoch"
_ADDR_MAP_SUFFIX = ":addr_map"
_AUTH_SUFFIX = ":authority_addr"
_DEFAULT_WORKSPACE = "task"
_DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443, "ftp": 21, "ssh": 22}

_REASON_LABEL = {
    "restart": "目标重启",
    "health_failure": "健康检查失败",
    "connection_failure": "连接失败",
    "connection_failures": "连续连接失败",
    "ttl_expired": "长时间未复核",
    "target_epoch_changed": "目标世代已变更",
    "old_address": "旧地址已失效",
    "address_migrated": "地址已迁移",
    "session_invalidated": "会话已失效",
    "token_expired": "token 已过期",
    "login_failed": "登录失败",
    "login_blocked": "登录被限流",
    "marked_stale": "被标记为失效",
}


# --------------------------------------------------------------------------- #
# 小工具：时间、解析、settings（纯函数）
# --------------------------------------------------------------------------- #
def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _parse_ts(value: Any) -> float | None:
    """任意时间表示 -> epoch 秒；无法解析返回 None（不把未知当过期）。"""
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        dt = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    s = str(value).strip()
    if not s:
        return None
    if re.fullmatch(r"-?\d+(?:\.\d+)?", s):
        with contextlib.suppress(ValueError):
            return float(s)
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _iso(value: Any = None) -> str:
    """规范化为 UTC ISO（秒精度）。None/空 -> 当前时间；无法解析的原样返回。"""
    if value is None or value == "":
        return _utcnow().isoformat(timespec="seconds")
    if isinstance(value, (datetime, int, float)) and not isinstance(value, bool):
        ts = _parse_ts(value)
        if ts is not None:
            return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="seconds")
    s = str(value).strip()
    ts = _parse_ts(s)
    if ts is None:
        return s
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="seconds")


def _num(value: Any) -> float:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    with contextlib.suppress(TypeError, ValueError):
        return float(str(value or 0).strip() or 0)
    return 0.0


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    return str(value or "").strip().lower() in {"1", "true", "yes", "on", "y"}


def _as_dict(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    if isinstance(value, str) and value.strip():
        with contextlib.suppress(Exception):
            got = json.loads(value)
            if isinstance(got, dict):
                return got
    return {}


def _as_list(value: Any) -> list[Any]:
    if isinstance(value, list):
        return value
    if isinstance(value, str) and value.strip():
        with contextlib.suppress(Exception):
            got = json.loads(value)
            if isinstance(got, list):
                return got
    return []


def _asset_meta(a: dict[str, Any]) -> dict[str, Any]:
    """资产 meta 可能在顶层（store.insert_assets 把额外字段都塞进 meta），
    也可能调用方直接传了 ``meta={...}`` 被嵌套一层；两种都摊平。"""
    meta = _as_dict(a.get("meta"))
    nested = meta.get("meta")
    if isinstance(nested, dict):
        flat = dict(nested)
        flat.update({k: v for k, v in meta.items() if k != "meta"})
        return flat
    return meta


def _later(a: Any, b: Any) -> str:
    """两个时间里较晚的那个（规范化为 ISO）；都无效返回空串。"""
    ts_a, ts_b = _parse_ts(a), _parse_ts(b)
    if ts_a is None:
        return _iso(b) if ts_b is not None else ""
    if ts_b is None:
        return _iso(a)
    return _iso(a if ts_a >= ts_b else b)


def _is_after(a: Any, b: Any) -> bool:
    """a 是否严格晚于 b（任一方无时间戳 -> False）。"""
    ts_a, ts_b = _parse_ts(a), _parse_ts(b)
    return ts_a is not None and ts_b is not None and ts_a > ts_b


def _setting_obj(raw: Any, default: Any) -> Any:
    """store settings 里可能是 dict/list，也可能是 targets 写的 JSON 字符串。"""
    if raw is None or raw == "":
        return default
    if isinstance(raw, (dict, list)):
        return raw
    if isinstance(raw, str):
        with contextlib.suppress(Exception):
            got = json.loads(raw)
            if isinstance(got, (dict, list)):
                return got
    return default


async def _get_setting(store: Any, key: str, default: Any = None) -> Any:
    getter = getattr(store, "get_setting", None)
    if not callable(getter):
        return default
    try:
        return await getter(key, default)
    except TypeError:
        try:
            return await getter(key)
        except Exception:                                          # noqa: BLE001
            return default
    except Exception:                                              # noqa: BLE001
        return default


def _state_key(task_id: str) -> str:
    return f"{STATE_KEY_PREFIX}{task_id}"


# --------------------------------------------------------------------------- #
# 地址/键解析
# --------------------------------------------------------------------------- #
def _hostport(host: str, port: int = 0) -> str:
    h = str(host or "").strip().lower()
    if not h:
        return ""
    if ":" in h and not h.startswith("["):
        h = f"[{h}]"
    return f"{h}:{int(port)}" if int(port or 0) > 0 else h


def _parse_target(value: Any, *, port_hint: int = 0, scheme_hint: str = "") -> dict[str, Any]:
    """URL / host:port / host / /path -> {scheme,host,port,path,netloc,raw}。

    port 是**有效端口**（URL 未写端口时按 scheme 补 80/443）；裸 host 为 0。
    匹配时 host 相同、且任务目标端口为 0 或与实体端口相同/实体端口未知，即算命中。
    """
    s = str(value or "").strip()
    out: dict[str, Any] = {"raw": s, "scheme": "", "host": "", "port": 0,
                           "path": "", "netloc": ""}
    if not s:
        return out
    if "://" in s:
        with contextlib.suppress(Exception):
            sp = urlsplit(s)
            scheme = (sp.scheme or "").lower()
            host = (sp.hostname or "").lower()
            try:
                port = int(sp.port or 0)
            except ValueError:
                port = 0
            port = port or int(port_hint or 0) or _DEFAULT_PORTS.get(scheme, 0)
            out.update(scheme=scheme, host=host, port=port, path=sp.path or "/",
                       netloc=sp.netloc.lower())
            return out
    if s.startswith("/"):
        out["path"] = s.split("?", 1)[0].split("#", 1)[0] or "/"
        return out
    with contextlib.suppress(Exception):
        sp = urlsplit("//" + s)
        host = (sp.hostname or "").lower()
        try:
            port = int(sp.port or 0)
        except ValueError:
            port = 0
        scheme = (scheme_hint or "").lower()
        port = port or int(port_hint or 0) or _DEFAULT_PORTS.get(scheme, 0)
        out.update(scheme=scheme, host=host, port=port, path=sp.path or "")
        return out
    head = s.split("/", 1)[0]
    out["host"] = head.split(":", 1)[0].lower()
    out["port"] = int(port_hint or 0)
    return out


def _host_matches(target: dict[str, Any], host: Any, port: Any = 0) -> bool:
    """目标 host 相同，且端口不冲突；目标不带端口 => 命中该 host 的全部端口。"""
    th = str(target.get("host") or "").lower()
    if not th or th != str(host or "").lower():
        return False
    tp = int(target.get("port") or 0)
    sp = int(port or 0)
    if tp and sp and tp != sp:
        return False
    return True


def _clean_path(p: str) -> str:
    return (str(p or "").split("?", 1)[0].split("#", 1)[0]) or "/"


def _route_fields(method: str, url: str = "", *, path: str = "", host: str = "") -> dict[str, Any]:
    """把 (method, url/path/host) 归一成稳定的路由键与字段（去 query/fragment）。"""
    m = str(method or "GET").strip().upper() or "GET"
    raw_url = str(url or "").strip()
    raw_host = str(host or "").strip()
    scheme, h, port, p, netloc = "", "", 0, "", ""
    hp = _parse_target(raw_host) if raw_host else {
        "scheme": "", "host": "", "port": 0, "netloc": ""}
    if raw_url and "://" in raw_url:
        sp = _parse_target(raw_url)
        scheme, h, port = sp["scheme"], sp["host"], int(sp["port"] or 0)
        p, netloc = sp["path"] or "/", sp["netloc"]
    else:
        if raw_url.startswith("/"):
            p = _clean_path(raw_url)
        elif raw_url and ("/" in raw_url or ":" in raw_url):
            sp = _parse_target("//" + raw_url, scheme_hint=str(hp.get("scheme") or ""))
            h, port, p = sp["host"], int(sp["port"] or 0), sp["path"] or "/"
        elif raw_url:
            p = "/" + raw_url.lstrip("/")
        else:
            p = path or ("/" if hp.get("host") else "")
        if hp.get("host"):
            if not h:
                h = str(hp["host"])
            if hp.get("host") == h:
                scheme = str(hp.get("scheme") or "")
                port = port or int(hp.get("port") or 0)
                netloc = str(hp.get("netloc") or "")
        p = _clean_path(p) if (p or h or scheme or hp.get("host")) else ""
    if p and not p.startswith("/"):
        p = "/" + p
    if scheme:
        canon_host = netloc or _hostport(h, port)
        canon = f"{scheme}://{canon_host}{p or '/'}"
    elif h:
        canon = f"{_hostport(h, port)}{p or '/'}"
    else:
        canon = p or "/"
    return {"key": f"{m} {canon}", "method": m, "url": canon, "host": h,
            "port": int(port or 0), "path": p or "/", "scheme": scheme}


def _service_key(value: Any, *, port_hint: int = 0, scheme_hint: str = "") -> str:
    p = _parse_target(value, port_hint=port_hint, scheme_hint=scheme_hint)
    if p["host"]:
        return _hostport(p["host"], int(p["port"] or 0))
    return str(p.get("raw") or value or "")[:120]


def _status_from_http(code: int) -> str:
    if code <= 0:
        return "unknown"
    if 200 <= code < 400:
        return "ok"
    if code in (401, 403):
        return "auth_required"
    if code == 404:
        return "not_found"
    if code >= 400:
        return "error"
    return "unknown"


_ROUTE_STATUS = {
    "ok": "ok", "up": "ok", "verified": "ok", "valid": "ok", "success": "ok", "pass": "ok",
    "auth": "auth_required", "auth_required": "auth_required", "auth-required": "auth_required",
    "unauthorized": "auth_required", "forbidden": "auth_required", "login": "auth_required",
    "not_found": "not_found", "not-found": "not_found", "missing": "not_found", "dead": "not_found",
    "error": "error", "failed": "error", "fail": "error",
    "unknown": "unknown", "known": "known", "discovered": "known", "stale": "stale",
}


def _event_kind(kind: Any) -> str:
    raw = str(kind or "").strip().lower()
    if "restart" in raw or raw in ("reboot", "recreate", "recreated"):
        return "restart"
    if "connect" in raw or any(k in raw for k in ("refused", "unreach", "timeout")):
        return "connection_failure"
    if "health" in raw:
        return "health_failure"
    return raw or "invalidated"


def _mark_stale(ent: dict[str, Any], *, reason: str, evidence: str, at: str,
                status: str | None = None) -> bool:
    """把实体标 stale；不覆盖更新时间的失效记录，避免旧事件覆盖新事件。"""
    old_ts = _parse_ts(ent.get("invalidated_at"))
    new_ts = _parse_ts(at)
    if ent.get("stale") and old_ts is not None and new_ts is not None and new_ts < old_ts:
        return False
    ent["stale"] = True
    ent["stale_reason"] = str(reason or ent.get("stale_reason") or "stale")[:200]
    ent["invalidated_at"] = at
    if evidence:
        ent["evidence"] = str(evidence)[:500]
    if status:
        ent["status"] = status
    return True


def _sorted_keys(keys: Iterable[str]) -> list[str]:
    def key(k: str) -> tuple[int, str]:
        return (int(k), "") if str(k).isdigit() else (0, str(k))
    return sorted(keys, key=key)


# --------------------------------------------------------------------------- #
# WorldState
# --------------------------------------------------------------------------- #
class WorldState:
    """一份可失效的通用目标状态。构造请优先用 :meth:`build_from_store`。"""

    schema = SCHEMA_VERSION

    def __init__(self, task_id: str, *, store: Any = None, persist: bool = False) -> None:
        self.task_id = str(task_id)
        self._store = store
        self._persist_enabled = bool(persist)
        self.built_at = ""
        self.updated_at = ""
        self.target_epoch: dict[str, Any] = {}
        self.addr_map: dict[str, str] = {}
        self.active_workspace = ""
        self.services: dict[str, dict[str, Any]] = {}
        self.ports: dict[str, dict[str, Any]] = {}
        self.accounts: dict[str, dict[str, Any]] = {}
        self.credentials: dict[str, dict[str, Any]] = {}
        self.sessions: dict[str, dict[str, Any]] = {}
        self.workspaces: dict[str, dict[str, Any]] = {}
        self.routes: dict[str, dict[str, Any]] = {}
        self.versions: dict[str, dict[str, Any]] = {}
        self.notes: dict[str, dict[str, Any]] = {}
        self.edges: list[dict[str, Any]] = []
        self._note_seq = 0

    # ------------------------------------------------------------------ #
    # 构建 / 快照 / 持久化
    # ------------------------------------------------------------------ #
    @classmethod
    async def build_from_store(cls, store: Any, task_id: str, *, persist: bool | None = None,
                               now: Any = None, include_health: bool = True,
                               health_min_fails: int = 2, check_stale: bool = True,
                               max_age_s: float | None = None) -> "WorldState":
        """从 store 重建世界状态（只读；``persist`` 开启时读写快照 setting）。

        * ``persist=None``：跟随设置 ``world_state_persist``；``True/False`` 强制开关。
        * ``now``：构建/失效时间（默认当前时间；可注入以便回放/测试）。
        * 依次：DB 实体 -> 叠加持久化失效标记 -> 目标世代/旧地址失效 -> 主机不健康
          级联 -> 按 TTL 失效（``check_stale``）。任何 store 方法缺失/失败都降级为空，
          不抛异常（planner 路径不能因世界状态坏掉）。
        """
        at = _iso(now)
        if persist is None:
            persist_on = _truthy(await _get_setting(store, PERSIST_SETTING, False))
        else:
            persist_on = bool(persist)
        ws = cls(task_id, store=store, persist=persist_on)
        ws.built_at = at
        ws.updated_at = at

        persisted: dict[str, Any] = {}
        if persist_on:
            doc = _setting_obj(await _get_setting(store, _state_key(task_id), None), None)
            if isinstance(doc, dict) and str(doc.get("task_id") or task_id) == str(task_id):
                persisted = doc

        task = await _safe_get_task(store, task_id)
        assets = await _fetch_list(store, "list_assets", task_id, limit=500)
        sessions = await _fetch_list(store, "list_sessions", task_id, limit=200)
        credentials = await _fetch_list(store, "list_credentials", task_id, limit=200)
        ws.target_epoch, ws.addr_map = await ws._load_epoch(store)
        health = await _fetch_health(store, task_id, health_min_fails) if include_health else []

        ws._ingest_task(task, at)
        ws._ingest_assets(assets)
        ws._ingest_credentials(credentials, now_ts=_parse_ts(at) or 0.0)
        ws._ingest_sessions(sessions, at)
        ws._refresh_accounts()

        if persisted:
            ws._overlay_persisted(persisted)
        ws._apply_epoch_invalidation(persisted.get("target_epoch") or {}, at)
        if health:
            ws._apply_health(health, at)
        ws._refresh_accounts()

        if check_stale:
            await ws.invalidate_stale(now=at, max_age_s=max_age_s, _auto_persist=False)
        ws.updated_at = at
        await ws._maybe_persist()
        return ws

    def snapshot(self) -> dict[str, Any]:
        """只含可公开状态的深拷贝（无密码/token/cookie/请求头/source 原文）。"""
        return {
            "schema": self.schema,
            "task_id": self.task_id,
            "built_at": self.built_at,
            "updated_at": self.updated_at,
            "target_epoch": copy.deepcopy(self.target_epoch),
            "addr_map": dict(self.addr_map),
            "active_workspace": self.active_workspace,
            "services": copy.deepcopy(self.services),
            "ports": copy.deepcopy(self.ports),
            "accounts": copy.deepcopy(self.accounts),
            "credentials": copy.deepcopy(self.credentials),
            "sessions": copy.deepcopy(self.sessions),
            "workspaces": copy.deepcopy(self.workspaces),
            "routes": copy.deepcopy(self.routes),
            "versions": copy.deepcopy(self.versions),
            "notes": copy.deepcopy(self.notes),
            "edges": copy.deepcopy(self.edges),
        }

    async def save(self) -> bool:
        """把当前快照写入 ``world_state:<task_id>``（手动持久化，不受开关限制）。"""
        setter = getattr(self._store, "set_setting", None) if self._store is not None else None
        if not callable(setter):
            return False
        try:
            await setter(_state_key(self.task_id), self.snapshot())
            return True
        except Exception:                                          # noqa: BLE001
            return False

    async def persist(self) -> bool:
        return await self.save()

    async def _maybe_persist(self) -> None:
        if self._persist_enabled:
            await self.save()

    def _touch(self, at: Any = None) -> None:
        self.updated_at = _iso(at)

    # ------------------------------------------------------------------ #
    # 从 DB 摄取
    # ------------------------------------------------------------------ #
    async def _load_epoch(self, store: Any) -> tuple[dict[str, Any], dict[str, str]]:
        doc = _setting_obj(await _get_setting(store, f"{self.task_id}{_EPOCH_SUFFIX}", {}), {})
        amap_raw = _setting_obj(await _get_setting(store, f"{self.task_id}{_ADDR_MAP_SUFFIX}", {}), {})
        auth = _setting_obj(await _get_setting(store, f"{self.task_id}{_AUTH_SUFFIX}", []), [])
        epoch: dict[str, Any] = {}
        if isinstance(doc, dict) and doc:
            epoch = {
                "epoch": int(_num(doc.get("epoch"))) if doc.get("epoch") is not None else 0,
                "addrs": [str(x) for x in _as_list(doc.get("addrs")) if str(x).strip()],
                "old": [str(x) for x in _as_list(doc.get("old")) if str(x).strip()],
                "source": str(doc.get("source") or "")[:80],
                "updated_at": _iso(doc.get("updated_at")) if doc.get("updated_at") else "",
            }
        elif isinstance(auth, list) and auth:
            epoch = {"epoch": 0, "addrs": [str(x) for x in auth if str(x).strip()],
                     "old": [], "source": "authority", "updated_at": ""}
        amap: dict[str, str] = {}
        if isinstance(amap_raw, dict):
            amap = {str(k): str(v) for k, v in amap_raw.items()
                    if str(k).strip() and str(v).strip()}
        return epoch, amap

    def _ingest_task(self, task: dict[str, Any], at: str) -> None:
        ws_path = str((task or {}).get("workspace") or "").strip()
        if not ws_path:
            return
        self.workspaces[_DEFAULT_WORKSPACE] = {
            "key": _DEFAULT_WORKSPACE, "path": ws_path, "mount": "", "mounted": None,
            "account": "", "host": "", "port": 0, "note": "", "evidence": "",
            "source": "task", "stale": False, "stale_reason": "", "invalidated_at": "",
            "created_at": str(task.get("created_at") or at), "updated_at": at,
        }
        self.active_workspace = _DEFAULT_WORKSPACE

    def _ingest_assets(self, assets: list[dict[str, Any]]) -> None:
        def order(a: dict[str, Any]) -> str:
            return str(a.get("last_seen") or a.get("first_seen") or "")
        for a in sorted(assets, key=order):
            atype = str(a.get("type") or "").strip().lower()
            if atype == "service":
                self._ingest_service_asset(a)
            elif atype in ("endpoint", "surface", "url"):
                self._ingest_endpoint_asset(a)

    def _ingest_service_asset(self, a: dict[str, Any]) -> None:
        meta = _asset_meta(a)
        value = str(a.get("value") or a.get("url") or a.get("ip") or "").strip()
        url = str(a.get("url") or "").strip()
        scheme_hint = ""
        if "://" in url:
            with contextlib.suppress(Exception):
                scheme_hint = (urlsplit(url).scheme or "").lower()
        port_hint = int(_num(a.get("port")))
        parsed = _parse_target(url or value, port_hint=port_hint, scheme_hint=scheme_hint)
        if not parsed["host"] and a.get("ip"):
            parsed = _parse_target(str(a["ip"]), port_hint=port_hint, scheme_hint=scheme_hint)
        host, port = str(parsed["host"] or "").lower(), int(parsed["port"] or 0)
        scheme = str(parsed["scheme"] or scheme_hint or "").lower()
        key = _hostport(host, port) if host else str(value or url)[:120]
        if not key:
            return
        seen = _iso(a.get("last_seen") or a.get("first_seen")) if (a.get("last_seen") or a.get("first_seen")) else _iso()
        banner = str(meta.get("banner") or meta.get("server") or "").strip()
        service = str(meta.get("service") or meta.get("product") or meta.get("name")
                      or meta.get("tech") or "").strip()[:80]
        version = ""
        for k in ("version", "service_version", "product_version", "app_version"):
            if meta.get(k) not in (None, ""):
                version = str(meta[k]).strip()[:80]
                break
        if not version and banner:
            m = re.match(r"^([A-Za-z][\w.-]*)[/ ]([\w.+-]+)", banner)
            if m:
                service = service or m.group(1)[:80]
                version = m.group(2)[:80]
        if not service and banner:
            service = banner.split("/")[0].strip()[:80]
        verified = bool(a.get("verified"))
        ent = self.services.get(key)
        if ent is None:
            ent = {
                "key": key, "host": host, "port": port, "scheme": scheme,
                "value": value[:300], "url": (url or (f"{scheme}://{key}/" if scheme else value))[:300],
                "service": service, "version": version, "status": "unknown", "verified": False,
                "source": "asset", "asset_id": int(_num(a.get("id"))) or 0,
                "restart_count": 0, "generation": 0, "last_event": "",
                "stale": False, "stale_reason": "", "invalidated_at": "", "evidence": "",
                "created_at": seen, "updated_at": seen,
            }
            self.services[key] = ent
        else:
            if scheme:
                ent["scheme"] = scheme
            if value and not ent.get("value"):
                ent["value"] = value[:300]
            if url or (scheme and not ent.get("url")):
                ent["url"] = (url or f"{scheme}://{key}/")[:300]
            if service:
                ent["service"] = service
            if version and (not ent.get("version") or not ent.get("stale")):
                ent["version"] = version
            ent["asset_id"] = ent.get("asset_id") or (int(_num(a.get("id"))) or 0)
            ent["updated_at"] = _later(ent.get("updated_at"), seen) or seen
        if verified:
            ent["verified"] = True
            if ent.get("status") == "unknown":
                ent["status"] = "up"
        if port > 0:
            pkey = _hostport(host, port)
            pent = self.ports.get(pkey)
            if pent is None:
                self.ports[pkey] = {
                    "key": pkey, "host": host, "port": port, "state": "open" if verified else "unknown",
                    "service": service, "verified": verified, "evidence": "",
                    "stale": False, "stale_reason": "", "invalidated_at": "",
                    "created_at": seen, "updated_at": seen,
                }
            else:
                if service:
                    pent["service"] = pent.get("service") or service
                if verified:
                    pent["verified"] = True
                    if pent.get("state") == "unknown":
                        pent["state"] = "open"
                pent["updated_at"] = _later(pent.get("updated_at"), seen) or seen
        if version:
            self.versions[key] = {
                "key": key, "target": key, "version": version,
                "component": service or str(meta.get("component") or "")[:80],
                "source": "asset", "evidence": (banner or value)[:200],
                "stale": False, "stale_reason": "", "invalidated_at": "",
                "created_at": seen, "updated_at": seen,
            }

    def _ingest_endpoint_asset(self, a: dict[str, Any]) -> None:
        meta = _asset_meta(a)
        url = str(a.get("url") or a.get("value") or "").strip()
        if not url:
            return
        fields = _route_fields("*", url)
        seen = _iso(a.get("last_seen") or a.get("first_seen")) if (a.get("last_seen") or a.get("first_seen")) else _iso()
        verified = bool(a.get("verified"))
        key = fields["key"]
        ent = self.routes.get(key)
        if ent is None:
            ent = {
                "key": key, "method": "*", "url": fields["url"], "host": fields["host"],
                "port": fields["port"], "path": fields["path"], "status": "known",
                "http_status": 0, "requires_auth": None, "workspace": "", "account": "",
                "summary": str(meta.get("summary") or "")[:200], "evidence": "",
                "source": "asset", "verified": verified,
                "stale": False, "stale_reason": "", "invalidated_at": "",
                "created_at": seen, "updated_at": seen,
            }
            self.routes[key] = ent
        else:
            ent["host"] = ent.get("host") or fields["host"]
            ent["port"] = ent.get("port") or fields["port"]
            ent["path"] = ent.get("path") or fields["path"]
            ent["url"] = ent.get("url") or fields["url"]
            ent["verified"] = bool(ent.get("verified")) or verified
            ent["updated_at"] = _later(ent.get("updated_at"), seen) or seen
        if verified:
            ent["verified"] = True
            if ent.get("status") == "known":
                ent["status"] = "ok"

    def _ingest_credentials(self, rows: list[dict[str, Any]], *, now_ts: float) -> None:
        for c in rows:
            cid = str(c.get("id") or "").strip()
            if not cid:
                continue
            meta = _as_dict(c.get("meta"))
            username = str(c.get("username") or meta.get("username") or "").strip()
            portal = str(c.get("portal") or meta.get("portal") or "").strip()
            label = str(c.get("label") or "").strip()
            account = (username or str(meta.get("user") or meta.get("user_id") or "").strip()
                       or label or f"cred-{cid}")[:120]
            token = str(c.get("token") or "")
            cookie = str(c.get("cookie") or "")
            exp = _num(c.get("token_expires_at")) or _num(meta.get("token_expires_at"))
            issued = _num(c.get("token_issued_at")) or _num(meta.get("token_issued_at"))
            last_status = int(_num(meta.get("last_login_status")))
            last_login = _num(meta.get("last_login_at"))
            blocked_until = _num(meta.get("login_blocked_until"))
            token_state = "none"
            if token:
                token_state = "expired" if (exp > 0 and now_ts >= exp) else "valid"
            if token_state == "expired":
                status, reason = "expired", "token_expired"
            elif blocked_until > now_ts:
                status, reason = "blocked", "login_blocked"
            elif last_status >= 400:
                status, reason = "invalid", "login_failed"
            elif token_state == "valid" or 200 <= last_status < 400:
                status, reason = "valid", ""
            else:
                status, reason = "unknown", ""
            stale = status in ("expired", "invalid", "blocked")
            inv_at = ""
            if status == "expired" and exp > 0:
                inv_at = _iso(exp)
            elif status in ("invalid", "blocked") and (last_login or blocked_until):
                inv_at = _iso(last_login or blocked_until)
            updated = _later(c.get("updated_at"), c.get("created_at"))
            updated = _later(updated, _iso(issued) if issued else "")
            updated = _later(updated, _iso(last_login) if last_login else "")
            updated = updated or _iso()
            headers = _as_dict(c.get("headers"))
            roles = c.get("roles")
            if isinstance(roles, str):
                roles = _as_list(roles)
            ent = {
                "key": cid, "id": int(_num(cid)), "account": account, "label": label[:120],
                "username": username[:200], "portal": portal[:120],
                "user_id": str(c.get("user_id") or meta.get("user_id") or "")[:120],
                "roles": [str(r) for r in (roles or [])][:12],
                "endpoint": str(c.get("endpoint") or "")[:300],
                "protocol": str(c.get("protocol") or "")[:40],
                "has_password": bool(c.get("password")), "has_token": bool(token),
                "has_cookie": bool(cookie), "has_headers": bool(headers),
                "token_state": token_state,
                "expires_at": _iso(exp) if exp else "",
                "issued_at": _iso(issued) if issued else "",
                "last_login_at": _iso(last_login) if last_login else "",
                "last_login_status": last_status,
                "blocked_until": _iso(blocked_until) if blocked_until else "",
                "status": status, "stale": stale, "stale_reason": reason,
                "invalidated_at": inv_at,
                "evidence": str(meta.get("last_login_error") or "")[:200] if status == "invalid" else "",
                "source": "store", "created_at": _iso(c.get("created_at")) if c.get("created_at") else updated,
                "updated_at": updated,
            }
            self.credentials[cid] = ent

    def _account_for_username(self, username: str) -> str:
        low = str(username or "").strip().lower()
        if not low:
            return ""
        for cred in self.credentials.values():
            if str(cred.get("username") or "").lower() == low or str(cred.get("account") or "").lower() == low:
                return str(cred.get("account") or "")
        return ""

    def _ingest_sessions(self, rows: list[dict[str, Any]], at: str) -> None:
        for row in sorted(rows, key=lambda r: int(_num(r.get("id")))):
            sid = str(row.get("id") or "").strip()
            if not sid:
                continue
            data = _as_dict(row.get("data"))
            headers = _as_dict(data.get("headers"))
            target = str(row.get("target") or "")
            parsed = _parse_target(target)
            created = _iso(row.get("created_at")) if row.get("created_at") else at
            last_used = _iso(row.get("last_used_at")) if row.get("last_used_at") else ""
            updated = _later(created, last_used) or at
            raw_state = str(row.get("state") or "open").strip().lower()
            status = "open" if raw_state == "open" else ("invalid" if raw_state == "closed" else "stale")
            cookies = _as_dict(data.get("cookies"))
            has_cookie = bool(cookies) or any(str(k).lower() == "cookie" for k in headers)
            has_auth = any(str(k).lower() == "authorization" for k in headers)
            cid = str(data.get("credential_id") or data.get("cred_id")
                      or data.get("credential") or "").strip()
            if cid and cid not in self.credentials:
                cid = ""
            account = str(self.credentials[cid]["account"]) if cid else ""
            data_user = str(data.get("account") or data.get("username") or "").strip()
            if not account and data_user:
                account = self._account_for_username(data_user) or data_user[:120]
            ent: dict[str, Any] = {
                "key": sid, "id": int(_num(sid)), "kind": str(row.get("kind") or "http")[:20],
                "label": str(row.get("label") or "")[:120], "target": target[:300],
                "host": str(parsed.get("host") or ""), "port": int(parsed.get("port") or 0),
                "state": raw_state, "status": status,
                "stale": status == "stale",
                "stale_reason": "unknown_state" if status == "stale" else "",
                "invalidated_at": at if status == "stale" else "",
                "evidence": "", "account": account, "credential_id": cid,
                "workspace": str(data.get("workspace") or data.get("workspace_id") or "")[:120],
                "has_cookie": has_cookie, "has_auth": has_auth,
                "created_at": created, "last_used_at": last_used, "updated_at": updated,
            }
            if status == "open" and cid:
                cred = self.credentials[cid]
                if cred.get("status") in ("invalid", "blocked") or (
                        cred.get("status") == "expired" and has_auth):
                    _mark_stale(ent, reason=f"credential_{cred.get('status')}",
                                evidence=f"关联凭据 #{cid} 状态 {cred.get('status')}",
                                at=at, status="stale")
            self.sessions[sid] = ent

    def _refresh_accounts(self) -> None:
        """从 credentials/sessions 重算账号汇总；保留 manual 账号（无凭据/会话的失效记录）。"""
        manual = {k: v for k, v in self.accounts.items() if v.get("manual")}
        accounts: dict[str, dict[str, Any]] = {}

        def bucket(ak: str) -> dict[str, Any]:
            return accounts.setdefault(ak, {
                "key": ak, "account": ak, "username": ak, "credential_ids": [],
                "session_ids": [], "status": "unknown", "stale": False,
                "stale_reason": "", "invalidated_at": "", "evidence": "",
                "updated_at": "", "manual": False,
            })

        for cid, cred in self.credentials.items():
            ak = str(cred.get("account") or f"cred-{cid}")
            b = bucket(ak)
            if cid not in b["credential_ids"]:
                b["credential_ids"].append(cid)
            if cred.get("username"):
                b["username"] = cred["username"]
        for sid, sess in self.sessions.items():
            ak = str(sess.get("account") or "")
            if not ak:
                continue
            b = bucket(ak)
            if sid not in b["session_ids"]:
                b["session_ids"].append(sid)
        for ak, b in accounts.items():
            creds = [self.credentials[c] for c in b["credential_ids"] if c in self.credentials]
            sessions = [self.sessions[s] for s in b["session_ids"] if s in self.sessions]
            statuses = [str(c.get("status") or "unknown") for c in creds]
            if "valid" in statuses:
                st = "valid"
            elif any(x in ("expired", "invalid", "blocked") for x in statuses):
                st = "invalid"
            elif any(x == "stale" for x in statuses):
                st = "stale"
            elif creds:
                st = "unknown"
            elif any(s.get("status") == "open" for s in sessions):
                st = "session_only"
            else:
                st = "unknown"
            b["status"] = st
            inv = [str(c.get("invalidated_at") or "") for c in creds] + [
                str(s.get("invalidated_at") or "") for s in sessions]
            inv = [x for x in inv if x]
            bad_creds = [c for c in creds if c.get("stale") or c.get("status") in (
                "expired", "invalid", "blocked", "stale")]
            if st in ("invalid", "stale") or bad_creds:
                b["stale"] = True
                b["stale_reason"] = next(
                    (str(c.get("stale_reason")) for c in bad_creds if c.get("stale_reason")), "")
                b["invalidated_at"] = max(inv, key=lambda x: _parse_ts(x) or 0.0) if inv else ""
                b["evidence"] = next((str(c.get("evidence")) for c in bad_creds if c.get("evidence")), "")
            else:
                b["stale"], b["stale_reason"], b["invalidated_at"], b["evidence"] = False, "", "", ""
            times = [str(c.get("updated_at") or "") for c in creds] + [
                str(s.get("updated_at") or "") for s in sessions]
            b["updated_at"] = _latest(times)
            b["manual"] = False
        for ak, old in manual.items():
            b = accounts.get(ak)
            if b is None:
                accounts[ak] = old
            elif b["status"] in ("unknown", "session_only"):
                merged = dict(old)
                merged["credential_ids"] = b["credential_ids"]
                merged["session_ids"] = b["session_ids"]
                merged["username"] = merged.get("username") or b.get("username") or ak
                accounts[ak] = merged
        self.accounts = accounts

    # ------------------------------------------------------------------ #
    # 持久化叠加 / 目标世代 / 健康失败
    # ------------------------------------------------------------------ #
    def _overlay_persisted(self, doc: dict[str, Any]) -> None:
        """把上次落盘的失效标记/手动标记叠加到本次 DB 重建结果上（失效粘性）。"""
        old_services = doc.get("services") if isinstance(doc.get("services"), dict) else {}
        for key, old in old_services.items():
            if not isinstance(old, dict):
                continue
            ent = self.services.get(key)
            if ent is None:
                self.services[key] = copy.deepcopy(old)
                continue
            ent["restart_count"] = max(int(_num(ent.get("restart_count"))), int(_num(old.get("restart_count"))))
            ent["generation"] = max(int(_num(ent.get("generation"))), int(_num(old.get("generation"))))
            if old.get("stale"):
                for f in ("stale", "stale_reason", "invalidated_at", "evidence", "last_event"):
                    if old.get(f) not in (None, ""):
                        ent[f] = old[f]
                if old.get("status") in ("down", "stale", "unknown"):
                    ent["status"] = old["status"]
                if old.get("service") and not ent.get("service"):
                    ent["service"] = old["service"]
                if old.get("version") and not ent.get("version"):
                    ent["version"] = old["version"]
            elif old.get("status") in ("up", "down") and (
                    ent.get("status") == "unknown" or _is_after(old.get("updated_at"), ent.get("updated_at"))):
                ent["status"] = old["status"]
                ent["updated_at"] = _later(ent.get("updated_at"), old.get("updated_at")) or ent.get("updated_at", "")
                if old.get("service"):
                    ent["service"] = old["service"]
                if old.get("version"):
                    ent["version"] = old["version"]
                if old.get("evidence"):
                    ent["evidence"] = old["evidence"]
                if old.get("last_ok_at"):
                    ent["last_ok_at"] = old["last_ok_at"]

        old_ports = doc.get("ports") if isinstance(doc.get("ports"), dict) else {}
        for key, old in old_ports.items():
            if not isinstance(old, dict):
                continue
            ent = self.ports.get(key)
            if ent is None:
                self.ports[key] = copy.deepcopy(old)
                continue
            if old.get("stale"):
                for f in ("stale", "stale_reason", "invalidated_at", "evidence"):
                    if old.get(f) not in (None, ""):
                        ent[f] = old[f]
                if old.get("state") in ("closed", "filtered", "unknown", "stale"):
                    ent["state"] = old["state"]
            elif old.get("state") in ("open", "closed", "filtered") and (
                    ent.get("state") == "unknown" or _is_after(old.get("updated_at"), ent.get("updated_at"))):
                ent["state"] = old["state"]
                ent["updated_at"] = _later(ent.get("updated_at"), old.get("updated_at")) or ent.get("updated_at", "")
                if old.get("evidence"):
                    ent["evidence"] = old["evidence"]
            if old.get("verified"):
                ent["verified"] = True
            if old.get("service") and not ent.get("service"):
                ent["service"] = old["service"]

        old_routes = doc.get("routes") if isinstance(doc.get("routes"), dict) else {}
        for key, old in old_routes.items():
            if not isinstance(old, dict):
                continue
            ent = self.routes.get(key)
            if ent is None:
                self.routes[key] = copy.deepcopy(old)
                continue
            if old.get("source") == "mark":
                merged = copy.deepcopy(old)
                for f in ("method", "url", "host", "port", "path"):
                    if not merged.get(f) and ent.get(f) not in (None, "", 0):
                        merged[f] = ent[f]
                self.routes[key] = merged
            elif old.get("stale"):
                for f in ("stale", "stale_reason", "invalidated_at", "evidence"):
                    if old.get(f) not in (None, ""):
                        ent[f] = old[f]

        old_versions = doc.get("versions") if isinstance(doc.get("versions"), dict) else {}
        for key, old in old_versions.items():
            if not isinstance(old, dict):
                continue
            ent = self.versions.get(key)
            if ent is None:
                self.versions[key] = copy.deepcopy(old)
                continue
            if old.get("source") == "mark":
                merged = {**ent, **copy.deepcopy(old)}
                self.versions[key] = merged
            elif old.get("stale"):
                for f in ("stale", "stale_reason", "invalidated_at", "evidence"):
                    if old.get(f) not in (None, ""):
                        ent[f] = old[f]

        old_workspaces = doc.get("workspaces") if isinstance(doc.get("workspaces"), dict) else {}
        for key, old in old_workspaces.items():
            if not isinstance(old, dict):
                continue
            ent = self.workspaces.get(key)
            if ent is None:
                self.workspaces[key] = copy.deepcopy(old)
                continue
            merged = copy.deepcopy(old)
            if ent.get("path"):
                merged["path"] = ent["path"]
            if key == _DEFAULT_WORKSPACE:
                merged["source"] = "task"
            self.workspaces[key] = merged

        old_sessions = doc.get("sessions") if isinstance(doc.get("sessions"), dict) else {}
        for key, old in old_sessions.items():
            if not isinstance(old, dict):
                continue
            ent = self.sessions.get(key)
            if ent is None:
                if old.get("stale"):
                    self.sessions[key] = copy.deepcopy(old)
                continue
            if ent.get("status") == "invalid":
                continue                                     # DB 已关闭：本次重建为准
            if old.get("stale") or old.get("status") == "stale":
                for f in ("stale", "stale_reason", "invalidated_at", "evidence", "status"):
                    if old.get(f) not in (None, ""):
                        ent[f] = old[f]

        old_credentials = doc.get("credentials") if isinstance(doc.get("credentials"), dict) else {}
        for key, old in old_credentials.items():
            if not isinstance(old, dict):
                continue
            ent = self.credentials.get(key)
            if ent is None:
                if old.get("stale") or old.get("status") in ("invalid", "expired", "blocked"):
                    self.credentials[key] = copy.deepcopy(old)
                continue
            if old.get("stale") or old.get("status") in ("invalid", "blocked"):
                if _is_after(ent.get("updated_at"), old.get("invalidated_at")):
                    continue                                 # 失效后有新登录/新 token：本次重建为准
                for f in ("stale", "stale_reason", "invalidated_at", "evidence", "status"):
                    if old.get(f) not in (None, ""):
                        ent[f] = old[f]

        old_accounts = doc.get("accounts") if isinstance(doc.get("accounts"), dict) else {}
        for ak, old in old_accounts.items():
            if not isinstance(old, dict):
                continue
            if ak not in self.accounts or old.get("manual"):
                self.accounts[ak] = copy.deepcopy(old)

        old_notes = doc.get("notes") if isinstance(doc.get("notes"), dict) else {}
        for key, old in old_notes.items():
            if isinstance(old, dict):
                self.notes[key] = copy.deepcopy(old)
        old_edges = doc.get("edges") if isinstance(doc.get("edges"), list) else []
        seen_edges: dict[tuple[str, str, str], dict[str, Any]] = {}
        for e in old_edges:
            if not isinstance(e, dict) or not e.get("src") or not e.get("dst"):
                continue
            sig = (str(e.get("src")), str(e.get("dst")), str(e.get("kind") or "related"))
            seen_edges[sig] = copy.deepcopy(e)
        self.edges = list(seen_edges.values())
        seq = 0
        for key in self.notes:
            m = re.match(r"^note-(\d+)$", str(key))
            if m:
                seq = max(seq, int(m.group(1)))
        self._note_seq = seq

        old_active = str(doc.get("active_workspace") or "")
        if old_active and old_active in self.workspaces:
            self.active_workspace = old_active

    def _apply_epoch_invalidation(self, old_epoch: dict[str, Any], at: str) -> None:
        fresh = self.target_epoch if isinstance(self.target_epoch, dict) else {}
        old = old_epoch if isinstance(old_epoch, dict) else {}
        if not fresh and old:
            self.target_epoch = copy.deepcopy(old)
            fresh = self.target_epoch
        if not fresh:
            return
        cur_addrs = [str(x) for x in (fresh.get("addrs") or []) if str(x).strip()]
        cur_hosts = {str(_parse_target(a).get("host") or "") for a in cur_addrs}
        cur_hosts.discard("")
        stale_hosts: dict[str, tuple[str, str]] = {}
        fresh_epoch = int(_num(fresh.get("epoch")))
        old_epoch_no = int(_num(old.get("epoch")))
        if old and fresh_epoch > old_epoch_no:
            ev = (f"target epoch {old_epoch_no}->{fresh_epoch}；当前地址："
                  f"{'、'.join(cur_addrs) or '未知'}")
            for ent in (list(self.services.values()) + list(self.ports.values())
                        + list(self.routes.values()) + list(self.sessions.values())
                        + list(self.workspaces.values())):
                host = str(ent.get("host") or "")
                if host and host not in cur_hosts:
                    stale_hosts.setdefault(host, ("target_epoch_changed", ev))
        for raw in fresh.get("old") or []:
            host = str(_parse_target(raw).get("host") or "")
            if host and host not in cur_hosts:
                stale_hosts.setdefault(host, (
                    "old_address",
                    f"旧地址 {raw} 已不在当前目标世代（当前：{'、'.join(cur_addrs) or '未知'}）"))
        for old_addr, new_addr in self.addr_map.items():
            host = str(_parse_target(old_addr).get("host") or "")
            if host and host not in cur_hosts:
                stale_hosts.setdefault(host, (
                    "address_migrated", f"地址已迁移 {old_addr} -> {new_addr}，旧地址结论作废"))
        if stale_hosts:
            self._apply_stale_hosts(stale_hosts, at=at)

    def _apply_stale_hosts(self, hosts: dict[str, tuple[str, str]], *, at: str) -> dict[str, list[str]]:
        changed: dict[str, list[str]] = {"services": [], "ports": [], "sessions": [],
                                          "routes": [], "workspaces": [], "versions": []}
        for key, s in self.services.items():
            if str(s.get("host") or "") in hosts:
                reason, ev = hosts[str(s["host"])]
                if _mark_stale(s, reason=reason, evidence=ev, at=at, status="stale"):
                    changed["services"].append(key)
                s["last_event"] = s.get("last_event") or "epoch"
                s["updated_at"] = at
        for key, p in self.ports.items():
            if str(p.get("host") or "") in hosts:
                reason, ev = hosts[str(p["host"])]
                was_stale = bool(p.get("stale"))
                if _mark_stale(p, reason=reason, evidence=ev, at=at):
                    p["state"] = "unknown" if not was_stale else p.get("state", "unknown")
                    changed["ports"].append(key)
                p["updated_at"] = at
        for key, s in self.sessions.items():
            if str(s.get("host") or "") in hosts and s.get("status") != "invalid":
                reason, ev = hosts[str(s["host"])]
                if _mark_stale(s, reason=reason, evidence=ev, at=at, status="stale"):
                    changed["sessions"].append(key)
                s["updated_at"] = at
        for key, r in self.routes.items():
            if str(r.get("host") or "") in hosts:
                reason, ev = hosts[str(r["host"])]
                if _mark_stale(r, reason=reason, evidence=ev, at=at):
                    changed["routes"].append(key)
        for key, w in self.workspaces.items():
            if str(w.get("host") or "") in hosts:
                reason, ev = hosts[str(w["host"])]
                if _mark_stale(w, reason=reason, evidence=ev, at=at):
                    changed["workspaces"].append(key)
        for key, v in self.versions.items():
            vp = _parse_target(v.get("target") or key)
            hit = key in changed["services"] or (
                str(vp.get("host") or "") in hosts and _host_matches(
                    {"host": vp.get("host"), "port": vp.get("port")}, vp.get("host"), vp.get("port")))
            if hit and not v.get("stale"):
                h = str(vp.get("host") or "")
                reason, ev = hosts.get(h, ("target_epoch_changed", "目标世代/地址已变化"))
                if _mark_stale(v, reason=reason, evidence=ev, at=at):
                    changed["versions"].append(key)
                v["updated_at"] = at
        self._refresh_accounts()
        self._touch(at)
        return changed

    def _apply_health(self, health: list[dict[str, Any]], at: str) -> None:
        for row in health:
            if not row.get("unreachable"):
                continue
            target = str(row.get("target") or "").strip()
            p = _parse_target(target)
            if not p["host"]:
                continue
            fail_at = _iso(row.get("last_fail")) if row.get("last_fail") else at
            evidence = (f"连续失败 {int(_num(row.get('fail')))} 次；最后失败 {row.get('last_fail') or '?'}；"
                        f"最后成功 {row.get('last_ok') or '无'}")
            self._invalidate_target_entities(p, kind="connection_failure",
                                             reason="connection_failures",
                                             evidence=evidence, at=fail_at, create=False)

    # ------------------------------------------------------------------ #
    # 失效操作
    # ------------------------------------------------------------------ #
    def _invalidate_target_entities(self, p: dict[str, Any], *, kind: str, reason: str,
                                    evidence: str, at: str, create: bool) -> dict[str, list[str]]:
        host = str(p.get("host") or "").lower()
        port = int(p.get("port") or 0)
        raw = str(p.get("raw") or host or "")[:120]
        if host:
            matched_services = [k for k, s in self.services.items()
                                if _host_matches(p, s.get("host"), s.get("port"))]
            matched_ports = [k for k, x in self.ports.items()
                             if _host_matches(p, x.get("host"), x.get("port"))]
        else:
            matched_services = [raw] if raw and raw in self.services else []
            matched_ports = []
        if create and host and not matched_services:
            key = _hostport(host, port)
            self.services[key] = {
                "key": key, "host": host, "port": port, "scheme": str(p.get("scheme") or ""),
                "value": raw, "url": str(p.get("raw") or ""), "service": "", "version": "",
                "status": "down", "verified": False, "source": "invalidation",
                "asset_id": 0, "restart_count": 0, "generation": 0, "last_event": "",
                "stale": False, "stale_reason": "", "invalidated_at": "", "evidence": "",
                "created_at": at, "updated_at": at,
            }
            matched_services = [key]
        if not host and create and raw and raw not in self.services:
            self.services[raw] = {
                "key": raw, "host": "", "port": 0, "scheme": "", "value": raw, "url": raw,
                "service": "", "version": "", "status": "down", "verified": False,
                "source": "invalidation", "asset_id": 0, "restart_count": 0, "generation": 0,
                "last_event": "", "stale": False, "stale_reason": "", "invalidated_at": "",
                "evidence": "", "created_at": at, "updated_at": at,
            }
            matched_services = [raw]
        if create and host and port > 0 and _hostport(host, port) not in self.ports:
            pkey = _hostport(host, port)
            self.ports[pkey] = {
                "key": pkey, "host": host, "port": port, "state": "unknown", "service": "",
                "verified": False, "evidence": "", "stale": False, "stale_reason": "",
                "invalidated_at": "", "created_at": at, "updated_at": at,
            }
            matched_ports = sorted(set(matched_ports) | {pkey})
        changed: dict[str, list[str]] = {"services": [], "ports": [], "sessions": [],
                                          "routes": [], "workspaces": [], "versions": []}
        for key in matched_services:
            s = self.services[key]
            new_status = "unknown" if kind == "restart" else "down"
            is_new = _is_after(at, s.get("updated_at")) or not s.get("stale")
            if _mark_stale(s, reason=reason, evidence=evidence, at=at, status=new_status):
                changed["services"].append(key)
                if kind == "restart" and is_new:
                    s["restart_count"] = int(_num(s.get("restart_count"))) + 1
                    s["generation"] = int(_num(s.get("generation"))) + 1
                s["last_event"] = kind
                s["updated_at"] = at
        for key in matched_ports:
            x = self.ports[key]
            if _mark_stale(x, reason=reason, evidence=evidence, at=at):
                x["state"] = "unknown" if kind == "restart" else "closed"
                changed["ports"].append(key)
                x["updated_at"] = at
        for key, s in self.sessions.items():
            if s.get("status") == "invalid":
                continue
            if host and _host_matches(p, s.get("host"), s.get("port")):
                if _mark_stale(s, reason=reason, evidence=evidence, at=at, status="stale"):
                    changed["sessions"].append(key)
                    s["updated_at"] = at
        for key, r in self.routes.items():
            if host and _host_matches(p, r.get("host"), r.get("port")):
                if _mark_stale(r, reason=reason, evidence=evidence, at=at):
                    changed["routes"].append(key)
        for key, w in self.workspaces.items():
            if host and _host_matches(p, w.get("host"), w.get("port")):
                if _mark_stale(w, reason=reason, evidence=evidence, at=at):
                    changed["workspaces"].append(key)
        for key, v in self.versions.items():
            vp = _parse_target(v.get("target") or key)
            hit = key in matched_services or (
                host and _host_matches(p, vp.get("host"), vp.get("port")))
            if hit and not v.get("stale"):
                if _mark_stale(v, reason=reason, evidence=evidence, at=at):
                    changed["versions"].append(key)
                v["updated_at"] = at
        self._refresh_accounts()
        self._touch(at)
        return changed

    async def invalidate_service(self, target: str, *, kind: str = "health",
                                 reason: str = "", evidence: str = "",
                                 at: Any = None) -> dict[str, list[str]]:
        """服务失效：健康检查失败 / 连接失败 / 目标重启（``kind="restart"`` 累加重启计数）。

        级联：该 host[:port] 上的端口、会话、路由、工作区、版本一起标 stale。
        目标尚未登记时也会补一条失效服务记录（便于 planner 看到"这里刚失败过"）。
        """
        at_iso = _iso(at)
        ev = _event_kind(kind)
        why = str(reason or ev)[:200]
        p = _parse_target(target)
        res = self._invalidate_target_entities(p, kind=ev, reason=why, evidence=evidence,
                                               at=at_iso, create=True)
        await self._maybe_persist()
        return res

    async def invalidate_port(self, host: str, port: int = 0, *, kind: str = "connection",
                              reason: str = "", evidence: str = "",
                              at: Any = None) -> dict[str, list[str]]:
        """端口失效（连接失败/重启）：只影响该端口；``port=0`` 表示整个 host。"""
        hp = _parse_target(host)
        h = str(hp.get("host") or str(host or "").strip().lower())
        pt = int(port or 0) or int(hp.get("port") or 0)
        if not h:
            raise ValueError("invalidate_port requires a host or target")
        p = {"raw": _hostport(h, pt), "host": h, "port": pt,
             "scheme": str(hp.get("scheme") or ""), "path": "", "netloc": ""}
        at_iso = _iso(at)
        ev = _event_kind(kind)
        why = str(reason or ev)[:200]
        res = self._invalidate_target_entities(p, kind=ev, reason=why, evidence=evidence,
                                               at=at_iso, create=True)
        await self._maybe_persist()
        return res

    async def invalidate_sessions(self, account: str = "", *, session_ids: Any = None,
                                  credential_id: int = 0, reason: str = "session_invalidated",
                                  evidence: str = "", at: Any = None,
                                  invalidate_credentials: bool = True) -> dict[str, list[str]]:
        """按账号（或 session_ids / credential_id / 全部）让会话与凭据失效。

        典型：改密、被踢、401/403、账号锁定。默认连同该账号的凭据一起标 invalid；
        ``invalidate_credentials=False`` 只清会话（例如仅某条会话被服务端丢弃）。
        不传任何选择器 = 清掉本任务全部会话（保守）。
        """
        at_iso = _iso(at)
        why = str(reason or "session_invalidated")[:200]
        ids = {str(x) for x in (session_ids or []) if str(x).strip()}
        cid = str(int(credential_id)) if credential_id else ""
        targets: set[str] = set()
        explicit = bool(ids or cid or str(account or "").strip())
        if cid and cid in self.credentials:
            cred = self.credentials[cid]
            if cred.get("account"):
                targets.add(str(cred["account"]))
        if str(account or "").strip():
            low = str(account).strip().lower()
            matched_known = False
            for ak, acc in self.accounts.items():
                if ak.lower() == low or str(acc.get("username") or "").lower() == low:
                    targets.add(ak)
                    matched_known = True
            for ckey, cred in self.credentials.items():
                if low in (str(cred.get("username") or "").lower(),
                           str(cred.get("account") or "").lower(),
                           str(cred.get("label") or "").lower()):
                    ak = str(cred.get("account") or "")
                    if ak:
                        targets.add(ak)
                        matched_known = True
            if not matched_known:
                targets.add(str(account).strip())
        matched_sessions: list[str] = []
        for sid, s in self.sessions.items():
            if ids:
                if sid in ids:
                    matched_sessions.append(sid)
            elif cid:
                if str(s.get("credential_id") or "") == cid:
                    matched_sessions.append(sid)
            elif targets:
                if str(s.get("account") or "") in targets:
                    matched_sessions.append(sid)
            else:
                matched_sessions.append(sid)
        cred_keys: list[str] = []
        if invalidate_credentials:
            if not explicit:
                cred_keys = list(self.credentials)
            else:
                for ckey, cred in self.credentials.items():
                    if ckey == cid or (targets and str(cred.get("account") or "") in targets):
                        cred_keys.append(ckey)
        changed_sessions: list[str] = []
        for sid in matched_sessions:
            s = self.sessions[sid]
            if s.get("status") == "invalid":
                continue
            if _mark_stale(s, reason=why, evidence=evidence, at=at_iso, status="stale"):
                changed_sessions.append(sid)
            s["updated_at"] = at_iso
            if not targets and s.get("account"):
                targets.add(str(s["account"]))
        changed_creds: list[str] = []
        for ckey in cred_keys:
            cred = self.credentials[ckey]
            was_stale = bool(cred.get("stale"))
            cred["stale"] = True
            cred["status"] = "invalid"
            cred["stale_reason"] = why
            cred["invalidated_at"] = at_iso
            if evidence:
                cred["evidence"] = str(evidence)[:500]
            cred["updated_at"] = at_iso
            if not was_stale or ckey not in changed_creds:
                changed_creds.append(ckey)
        self._refresh_accounts()
        for ak in sorted(targets):
            acc = self.accounts.get(ak)
            if acc is None:
                self.accounts[ak] = {
                    "key": ak, "account": ak, "username": ak, "credential_ids": [],
                    "session_ids": [], "status": "invalid", "stale": True,
                    "stale_reason": why, "invalidated_at": at_iso, "evidence": evidence,
                    "updated_at": at_iso, "manual": True,
                }
            elif acc.get("status") in ("unknown", "session_only") and (
                    not acc.get("credential_ids") or invalidate_credentials):
                acc.update({"status": "invalid", "stale": True, "stale_reason": why,
                            "invalidated_at": at_iso, "evidence": evidence,
                            "updated_at": at_iso, "manual": True})
        self._touch(at_iso)
        await self._maybe_persist()
        return {"sessions": _sorted_keys(changed_sessions),
                "credentials": _sorted_keys(changed_creds),
                "accounts": sorted(targets)}

    async def invalidate_stale(self, *, before: Any = None, now: Any = None,
                               max_age_s: float | None = None,
                               service_ttl_s: float | None = None,
                               port_ttl_s: float | None = None,
                               session_ttl_s: float | None = None,
                               route_ttl_s: float | None = None,
                               workspace_ttl_s: float | None = None,
                               _auto_persist: bool = True) -> dict[str, list[str]]:
        """按时间戳把"太久没复核"的已确认状态标 stale（``before`` 为绝对截止时间）。

        * 默认：``now`` 往前 ``max_age_s``（默认 1800s）内没更新过的 up/open/ok/mounted 项失效；
          可按 kind 单独给 TTL；``before`` 给出时优先级最高（updated_at < before 即失效）。
        * 另外按 ``now`` 重算 token 过期与登录限流解除。
        * 只处理"曾被确认"的状态：unknown/known/未挂载/已关闭 不动。
        """
        at = _iso(now)
        now_ts = _parse_ts(at) or 0.0
        before_ts = _parse_ts(before) if before not in (None, "") else None
        base_ttl = DEFAULT_TTL_S if max_age_s is None else float(max_age_s)

        def ttl_of(specific: float | None) -> float:
            return base_ttl if specific is None else float(specific)

        def overdue(ts: Any, ttl: float) -> bool:
            t = _parse_ts(ts)
            if t is None:
                return False
            if before_ts is not None:
                return t < before_ts
            return (now_ts - t) >= ttl

        changed: dict[str, list[str]] = {"services": [], "ports": [], "sessions": [],
                                          "routes": [], "workspaces": [], "versions": [],
                                          "credentials": [], "accounts": []}
        svc_ttl = ttl_of(service_ttl_s)
        for key, s in self.services.items():
            if s.get("stale") or s.get("status") != "up":
                continue
            if overdue(s.get("updated_at"), svc_ttl):
                if _mark_stale(s, reason="ttl_expired", evidence=f"超过 {svc_ttl:g}s 未复核",
                               at=at, status="stale"):
                    changed["services"].append(key)
        port_ttl = ttl_of(port_ttl_s)
        for key, p in self.ports.items():
            if p.get("stale") or p.get("state") != "open":
                continue
            if overdue(p.get("updated_at"), port_ttl):
                if _mark_stale(p, reason="ttl_expired", evidence=f"超过 {port_ttl:g}s 未复核", at=at):
                    p["state"] = "unknown"
                    changed["ports"].append(key)
        sess_ttl = ttl_of(session_ttl_s)
        for key, s in self.sessions.items():
            if s.get("stale") or s.get("status") != "open":
                continue
            if overdue(s.get("updated_at"), sess_ttl):
                if _mark_stale(s, reason="ttl_expired", evidence=f"超过 {sess_ttl:g}s 未复核",
                               at=at, status="stale"):
                    changed["sessions"].append(key)
        route_ttl = ttl_of(route_ttl_s)
        for key, r in self.routes.items():
            if r.get("stale") or r.get("status") not in ("ok", "auth_required"):
                continue
            if overdue(r.get("updated_at"), route_ttl):
                if _mark_stale(r, reason="ttl_expired", evidence=f"超过 {route_ttl:g}s 未复核", at=at):
                    changed["routes"].append(key)
        ws_ttl = ttl_of(workspace_ttl_s)
        for key, w in self.workspaces.items():
            if w.get("stale") or w.get("mounted") is not True:
                continue
            if overdue(w.get("updated_at"), ws_ttl):
                if _mark_stale(w, reason="ttl_expired", evidence=f"超过 {ws_ttl:g}s 未复核", at=at):
                    changed["workspaces"].append(key)
        for key, v in self.versions.items():
            if v.get("stale"):
                continue
            svc = self.services.get(key)
            if svc is not None and svc.get("stale"):
                if _mark_stale(v, reason=str(svc.get("stale_reason") or "stale"),
                               evidence=str(svc.get("evidence") or "服务状态已失效"), at=at):
                    changed["versions"].append(key)
                v["updated_at"] = at
                continue
            vp = _parse_target(v.get("target") or key)
            target_port = 0
            svc_ttl_v = ttl_of(service_ttl_s)
            if vp.get("host"):
                for s in self.services.values():
                    if s.get("stale") and _host_matches(
                            {"host": vp.get("host"), "port": vp.get("port")},
                            s.get("host"), s.get("port")):
                        target_port = 1
                        break
            if target_port:
                if _mark_stale(v, reason="service_stale", evidence="关联服务已失效", at=at):
                    changed["versions"].append(key)
                v["updated_at"] = at
            elif overdue(v.get("updated_at"), svc_ttl_v):
                if _mark_stale(v, reason="ttl_expired", evidence=f"超过 {svc_ttl_v:g}s 未复核", at=at):
                    changed["versions"].append(key)
        for ckey, cred in self.credentials.items():
            exp_ts = _parse_ts(cred.get("expires_at"))
            if cred.get("has_token") and exp_ts is not None and now_ts >= exp_ts:
                if cred.get("status") != "expired":
                    cred["token_state"] = "expired"
                    cred["status"] = "expired"
                    cred["stale"] = True
                    cred["stale_reason"] = "token_expired"
                    cred["invalidated_at"] = _iso(exp_ts)
                    cred["evidence"] = "token 已过期"
                    cred["updated_at"] = at
                    if ckey not in changed["credentials"]:
                        changed["credentials"].append(ckey)
            blocked_ts = _parse_ts(cred.get("blocked_until"))
            if cred.get("status") == "blocked" and blocked_ts is not None and now_ts >= blocked_ts:
                cred["status"] = "unknown"
                cred["stale"] = False
                cred["stale_reason"] = ""
                cred["invalidated_at"] = ""
                cred["blocked_until"] = ""
                cred["updated_at"] = at
                if ckey not in changed["credentials"]:
                    changed["credentials"].append(ckey)
        before_acc = {k: (v.get("status"), bool(v.get("stale"))) for k, v in self.accounts.items()}
        self._refresh_accounts()
        for ak, acc in self.accounts.items():
            if before_acc.get(ak) != (acc.get("status"), bool(acc.get("stale"))):
                changed["accounts"].append(ak)
        self._touch(at)
        if _auto_persist:
            await self._maybe_persist()
        return changed

    # ------------------------------------------------------------------ #
    # 重新确认 / 标记
    # ------------------------------------------------------------------ #
    async def mark_service_up(self, target: str, *, version: str | None = None,
                              service: str = "", evidence: str = "",
                              at: Any = None) -> dict[str, Any]:
        """重新确认服务可用：清 stale、置 up；可选更新版本；端口置 open。"""
        at_iso = _iso(at)
        p = _parse_target(target)
        host = str(p.get("host") or "").lower()
        if host:
            keys = [k for k, s in self.services.items()
                    if _host_matches(p, s.get("host"), s.get("port"))]
        else:
            keys = [str(target)[:120]] if str(target)[:120] in self.services else []
        if not keys:
            key = _hostport(host, int(p.get("port") or 0)) if host else str(target)[:120]
            if not key:
                raise ValueError("mark_service_up requires a non-empty target")
            self.services[key] = {
                "key": key, "host": host, "port": int(p.get("port") or 0),
                "scheme": str(p.get("scheme") or ""), "value": str(target)[:300],
                "url": str(target)[:300], "service": "", "version": "", "status": "up",
                "verified": True, "source": "mark", "asset_id": 0, "restart_count": 0,
                "generation": 0, "last_event": "", "stale": False, "stale_reason": "",
                "invalidated_at": "", "evidence": "", "created_at": at_iso, "updated_at": at_iso,
            }
            keys = [key]
        first: dict[str, Any] | None = None
        for key in keys:
            ent = self.services[key]
            ent["status"] = "up"
            ent["stale"] = False
            ent["stale_reason"] = ""
            ent["invalidated_at"] = ""
            ent["last_event"] = ""
            ent["verified"] = True
            ent["updated_at"] = at_iso
            ent["last_ok_at"] = at_iso
            if evidence:
                ent["evidence"] = str(evidence)[:500]
            if service:
                ent["service"] = str(service)[:80]
            if version is not None and str(version).strip():
                ver = str(version).strip()[:120]
                ent["version"] = ver
                self.versions[key] = {
                    "key": key, "target": key, "version": ver,
                    "component": ent.get("service") or "", "source": "mark",
                    "evidence": str(evidence)[:200], "stale": False, "stale_reason": "",
                    "invalidated_at": "", "created_at": at_iso, "updated_at": at_iso,
                }
            first = first or ent
            for pkey, pent in self.ports.items():
                if _host_matches({"host": ent.get("host"), "port": ent.get("port")},
                                 pent.get("host"), pent.get("port")):
                    pent["state"] = "open"
                    pent["stale"] = False
                    pent["stale_reason"] = ""
                    pent["invalidated_at"] = ""
                    pent["verified"] = True
                    pent["updated_at"] = at_iso
        self._touch(at_iso)
        await self._maybe_persist()
        return copy.deepcopy(first or {})

    async def mark_port(self, host: str, port: int = 0, state: str = "open", *,
                        service: str = "", evidence: str = "",
                        at: Any = None) -> dict[str, Any]:
        """记录端口观测（open/closed/filtered/unknown）：open 会补服务条目并清 stale。"""
        hp = _parse_target(host)
        h = str(hp.get("host") or str(host or "").strip().lower())
        pt = int(port or 0) or int(hp.get("port") or 0)
        if not h or pt <= 0:
            raise ValueError("mark_port requires host and port")
        at_iso = _iso(at)
        raw = str(state or "open").strip().lower()
        norm = {"up": "open", "open": "open", "down": "closed", "closed": "closed",
                "filtered": "filtered", "timeout": "filtered", "unknown": "unknown"}.get(raw, raw)
        key = _hostport(h, pt)
        pent = self.ports.get(key)
        if pent is None:
            pent = {"key": key, "host": h, "port": pt, "state": norm, "service": service[:80],
                    "verified": False, "evidence": "", "stale": False, "stale_reason": "",
                    "invalidated_at": "", "created_at": at_iso, "updated_at": at_iso}
            self.ports[key] = pent
        pent.update({"state": norm, "updated_at": at_iso, "stale": False,
                     "stale_reason": "", "invalidated_at": ""})
        if service:
            pent["service"] = service[:80]
        if evidence:
            pent["evidence"] = str(evidence)[:500]
        svc = self.services.get(key)
        if norm == "open":
            pent["verified"] = True
            if svc is None:
                svc = {"key": key, "host": h, "port": pt, "scheme": "", "value": key,
                       "url": key, "service": service[:80], "version": "", "status": "up",
                       "verified": True, "source": "port_scan", "asset_id": 0,
                       "restart_count": 0, "generation": 0, "last_event": "",
                       "stale": False, "stale_reason": "", "invalidated_at": "",
                       "evidence": evidence[:500], "created_at": at_iso, "updated_at": at_iso}
                self.services[key] = svc
            else:
                svc["status"] = "up"
                svc["stale"] = False
                svc["stale_reason"] = ""
                svc["invalidated_at"] = ""
                svc["last_event"] = ""
                svc["verified"] = True
                svc["updated_at"] = at_iso
                svc["last_ok_at"] = at_iso
                if service:
                    svc["service"] = service[:80]
        elif svc is not None and norm in ("closed", "filtered"):
            svc["status"] = "down"
            svc["stale"] = False
            svc["stale_reason"] = ""
            svc["invalidated_at"] = ""
            svc["last_event"] = ""
            svc["updated_at"] = at_iso
            if evidence:
                svc["evidence"] = str(evidence)[:500]
        self._touch(at_iso)
        await self._maybe_persist()
        return copy.deepcopy(pent)

    async def mark_account(self, account: str = "", *, valid: bool = True,
                           credential_id: int = 0, evidence: str = "",
                           at: Any = None, revive_sessions: bool = True) -> dict[str, Any]:
        """重新确认账号有效性：``valid=True`` 清凭据/会话失效（过期 token 除外）；
        ``valid=False`` 标记凭据/会话失效（不改变 token 本身）。"""
        at_iso = _iso(at)
        why = "marked_valid" if valid else "marked_invalid"
        ak_target = str(account or "").strip()
        keys: set[str] = set()
        cid = str(int(credential_id)) if credential_id else ""
        if cid and cid in self.credentials:
            keys.add(str(self.credentials[cid].get("account") or ""))
        if ak_target:
            low = ak_target.lower()
            for ak in self.accounts:
                if ak.lower() == low:
                    keys.add(ak)
            for cred in self.credentials.values():
                if low in (str(cred.get("username") or "").lower(),
                           str(cred.get("account") or "").lower()):
                    keys.add(str(cred.get("account") or ""))
            keys.discard("")
            if not keys:
                keys.add(ak_target)
        cred_keys = [k for k, c in self.credentials.items()
                     if cid and k == cid or str(c.get("account") or "") in keys]
        sess_keys = [k for k, s in self.sessions.items()
                     if (cid and str(s.get("credential_id") or "") == cid)
                     or str(s.get("account") or "") in keys]
        for ckey in cred_keys:
            cred = self.credentials[ckey]
            if valid:
                if cred.get("token_state") == "expired":
                    cred["status"], cred["stale"] = "expired", True
                    cred["stale_reason"] = "token_expired"
                else:
                    cred["status"], cred["stale"] = "valid", False
                    cred["stale_reason"] = ""
                    cred["invalidated_at"] = ""
                cred["updated_at"] = at_iso
                if evidence:
                    cred["evidence"] = str(evidence)[:500]
            else:
                cred["status"], cred["stale"] = "invalid", True
                cred["stale_reason"] = why
                cred["invalidated_at"] = at_iso
                cred["updated_at"] = at_iso
                if evidence:
                    cred["evidence"] = str(evidence)[:500]
        for skey in sess_keys:
            s = self.sessions[skey]
            if valid:
                if not revive_sessions or s.get("status") != "stale":
                    continue
                still_down = any(
                    self.services.get(svc_key, {}).get("stale")
                    and _host_matches({"host": s.get("host"), "port": s.get("port")},
                                      self.services.get(svc_key, {}).get("host"),
                                      self.services.get(svc_key, {}).get("port"))
                    for svc_key in self.services)
                if still_down:
                    continue
                s["status"] = "open"
                s["stale"] = False
                s["stale_reason"] = ""
                s["invalidated_at"] = ""
                s["updated_at"] = at_iso
            elif s.get("status") != "invalid":
                s["stale"] = True
                s["status"] = "stale"
                s["stale_reason"] = why
                s["invalidated_at"] = at_iso
                s["updated_at"] = at_iso
                if evidence:
                    s["evidence"] = str(evidence)[:500]
        self._refresh_accounts()
        for ak in keys:
            acc = self.accounts.get(ak)
            if acc is None:
                self.accounts[ak] = {
                    "key": ak, "account": ak, "username": ak, "credential_ids": [],
                    "session_ids": [], "status": "valid" if valid else "invalid",
                    "stale": not valid, "stale_reason": "" if valid else why,
                    "invalidated_at": "" if valid else at_iso, "evidence": evidence,
                    "updated_at": at_iso, "manual": True,
                }
        self._touch(at_iso)
        await self._maybe_persist()
        out = self.accounts.get(next(iter(keys), ak_target), {}) if keys else {}
        if not out and ak_target:
            out = self.accounts.get(ak_target, {})
        return copy.deepcopy(out)

    async def mark_route(self, method: str = "GET", url: str = "", *, path: str = "",
                         host: str = "", status: str = "", http_status: int = 0,
                         requires_auth: bool | None = None, workspace: str = "",
                         account: str = "", summary: str = "", evidence: str = "",
                         at: Any = None) -> dict[str, Any]:
        """确认/记录一条路由：``status`` 可给 ok/auth_required/not_found/error/known/stale
        或直接给 ``http_status``；带 workspace 会挂到工作区并自动建工作区占位。"""
        at_iso = _iso(at)
        fields = _route_fields(method, url, path=path, host=host)
        key = fields["key"]
        existing = self.routes.get(key)
        now_iso = at_iso
        if not str(url or "").strip() and not str(path or "").strip() and not str(host or "").strip():
            raise ValueError("mark_route requires url, path or host")
        raw_status = str(status or "").strip().lower()
        hs = int(_num(http_status))
        if raw_status.isdigit():
            hs = hs or int(raw_status)
            raw_status = ""
        if raw_status:
            st = _ROUTE_STATUS.get(raw_status, raw_status)
        elif hs:
            st = _status_from_http(hs)
        elif existing is not None:
            st = str(existing.get("status") or "ok")
        else:
            st = "ok"
        if st == "stale":
            ent = existing or {
                "key": key, "method": fields["method"], "url": fields["url"],
                "host": fields["host"], "port": fields["port"], "path": fields["path"],
                "status": "unknown", "http_status": 0, "requires_auth": None,
                "workspace": "", "account": "", "summary": "", "evidence": "",
                "source": "mark", "verified": False, "stale": False, "stale_reason": "",
                "invalidated_at": "", "created_at": now_iso, "updated_at": now_iso,
            }
            _mark_stale(ent, reason=str(evidence or raw_status or "marked_stale"),
                        evidence=evidence, at=now_iso)
            ent["source"] = "mark"
            ent["updated_at"] = now_iso
            self.routes[key] = ent
            if workspace:
                self._ensure_workspace(workspace, at_iso)
            self._touch(now_iso)
            await self._maybe_persist()
            return copy.deepcopy(ent)
        if existing is None:
            ent = {
                "key": key, "method": fields["method"], "url": fields["url"],
                "host": fields["host"], "port": fields["port"], "path": fields["path"],
                "status": st, "http_status": 0, "requires_auth": None, "workspace": "",
                "account": "", "summary": "", "evidence": "", "source": "mark",
                "verified": st in ("ok", "auth_required"), "stale": False,
                "stale_reason": "", "invalidated_at": "", "created_at": now_iso,
                "updated_at": now_iso,
            }
            self.routes[key] = ent
        else:
            ent = existing
            ent.update({"method": fields["method"], "url": fields["url"],
                        "host": fields["host"], "port": fields["port"],
                        "path": fields["path"], "status": st, "source": "mark",
                        "verified": st in ("ok", "auth_required")})
        if hs:
            ent["http_status"] = hs
        elif raw_status and existing is not None and str(existing.get("status")) != st:
            ent["http_status"] = 0
        if requires_auth is not None:
            ent["requires_auth"] = bool(requires_auth)
        elif st == "auth_required" or hs in (401, 403):
            ent["requires_auth"] = True
        elif hs or raw_status:
            ent["requires_auth"] = False
        elif existing is not None and existing.get("requires_auth") is not None:
            ent["requires_auth"] = existing["requires_auth"]
        else:
            ent["requires_auth"] = False if st == "ok" else None
        if workspace:
            ent["workspace"] = str(workspace)[:120]
            self._ensure_workspace(str(workspace)[:120], at_iso)
        if account:
            ent["account"] = str(account)[:120]
        if summary:
            ent["summary"] = str(summary)[:200]
        if evidence:
            ent["evidence"] = str(evidence)[:500]
        ent["stale"] = False
        ent["stale_reason"] = ""
        ent["invalidated_at"] = ""
        ent["updated_at"] = now_iso
        # 具体方法被确认后，合并掉同 URL 的 "*" 占位路由
        if fields["method"] != "*":
            wildcard_key = f"* {fields['url']}"
            if wildcard_key in self.routes and wildcard_key != key:
                self.routes.pop(wildcard_key, None)
        self._touch(now_iso)
        await self._maybe_persist()
        return copy.deepcopy(ent)

    async def record_version(self, target: str, version: str, *, component: str = "",
                              source: str = "mark", evidence: str = "",
                              at: Any = None) -> dict[str, Any]:
        """记录一次观测到的版本（目标重启/迁移后应重新调用；更新关联服务）。"""
        ver = str(version or "").strip()[:120]
        if not ver:
            raise ValueError("record_version requires a non-empty version")
        at_iso = _iso(at)
        raw = str(target or "").strip()
        if not raw:
            raise ValueError("record_version requires a target")
        match = [k for k, s in self.services.items()
                 if raw == k or _host_matches(_parse_target(raw), s.get("host"), s.get("port"))]
        key = match[0] if match else (_service_key(raw) if _parse_target(raw).get("host") else raw[:120])
        ent = {
            "key": key, "target": key, "version": ver,
            "component": str(component or "")[:80], "source": str(source or "mark")[:20],
            "evidence": str(evidence or "")[:300], "stale": False, "stale_reason": "",
            "invalidated_at": "", "created_at": at_iso, "updated_at": at_iso,
        }
        self.versions[key] = ent
        svc = self.services.get(key)
        if svc is not None:
            svc["version"] = ver
            svc["updated_at"] = at_iso
            if component and not svc.get("service"):
                svc["service"] = str(component)[:80]
        self._touch(at_iso)
        await self._maybe_persist()
        return copy.deepcopy(ent)

    def _ensure_workspace(self, key: str, at: str, **fields: Any) -> dict[str, Any]:
        key = str(key or _DEFAULT_WORKSPACE)[:120]
        ent = self.workspaces.get(key)
        if ent is None:
            ent = {
                "key": key, "path": "", "mount": "", "mounted": None, "account": "",
                "host": "", "port": 0, "note": "", "evidence": "", "source": "mark",
                "stale": False, "stale_reason": "", "invalidated_at": "",
                "created_at": at, "updated_at": at,
            }
            self.workspaces[key] = ent
        for k, v in fields.items():
            if v not in (None, ""):
                ent[k] = v
        return ent

    async def set_workspace(self, key: str = "", *, path: str = "",
                            mount: str | None = None, mounted: bool | None = None,
                            account: str = "", host: str = "", active: bool | None = None,
                            note: str = "", evidence: str = "",
                            at: Any = None) -> dict[str, Any]:
        """记录工作区状态：路径、挂载点（``mount``）、是否挂载、所属账号/target。

        * ``mount`` 给了非空值 => 默认 ``mounted=True``；``mount=""`` + ``mounted=False`` 表示卸载。
        * ``host`` 关联目标；服务重启时该工作区会级联 stale（主题/文件不一定还在）。
        * ``active=True`` 设为当前工作区；首次创建且没有当前工作区时自动成为当前。
        """
        at_iso = _iso(at)
        wkey = str(key or self.active_workspace or _DEFAULT_WORKSPACE).strip()[:120] or _DEFAULT_WORKSPACE
        existing = self.workspaces.get(wkey)
        if existing is None:
            ent = self._ensure_workspace(wkey, at_iso, source="mark")
        else:
            ent = existing
        if path:
            ent["path"] = str(path)[:300]
        if mount is not None:
            ent["mount"] = str(mount)[:300]
            if mounted is None:
                mounted = bool(str(mount).strip())
        if mounted is not None:
            was_mounted = ent.get("mounted")
            ent["mounted"] = bool(mounted)
            if mounted and was_mounted is not True:
                ent["mounted_at"] = at_iso
            if mounted:
                ent["stale"] = False
                ent["stale_reason"] = ""
                ent["invalidated_at"] = ""
        if account:
            ent["account"] = str(account)[:120]
        if host:
            hp = _parse_target(host)
            ent["host"] = str(hp.get("host") or str(host)[:120])
            ent["port"] = int(hp.get("port") or 0)
        if note:
            ent["note"] = str(note)[:200]
        if evidence:
            ent["evidence"] = str(evidence)[:500]
        ent["updated_at"] = at_iso
        if active is True or (active is None and not self.active_workspace):
            self.active_workspace = wkey
        elif active is False and self.active_workspace == wkey:
            self.active_workspace = ""
        self._touch(at_iso)
        await self._maybe_persist()
        return copy.deepcopy(ent)

    async def add_note(self, key: str = "", summary: str = "", *, kind: str = "",
                       value: str = "", workspace: str = "", account: str = "",
                       host: str = "", tags: Iterable[str] | None = None,
                       evidence: str = "", at: Any = None) -> dict[str, Any]:
        """记录一条任务内笔记/资源（主题、文件、页面、激活方式、flag 等）。"""
        at_iso = _iso(at)
        ent, key = self._upsert_note(key=key, summary=summary, kind=kind, value=value,
                                     workspace=workspace, account=account, host=host,
                                     tags=tags, evidence=evidence, at=at_iso)
        self._touch(at_iso)
        await self._maybe_persist()
        return copy.deepcopy(ent)

    async def add_resource(self, key: str = "", summary: str = "", **kw: Any) -> dict[str, Any]:
        """``add_note`` 的别名（资源/笔记图里的节点）。"""
        return await self.add_note(key, summary, **kw)

    def _upsert_note(self, *, key: str = "", summary: str = "", kind: str = "",
                     value: str = "", workspace: str = "", account: str = "",
                     host: str = "", tags: Iterable[str] | None = None,
                     evidence: str = "", at: str = "") -> tuple[dict[str, Any], str]:
        at = at or _iso()
        nkey = str(key or "").strip()[:120]
        existing = self.notes.get(nkey) if nkey else None
        if not nkey:
            self._note_seq += 1
            nkey = f"note-{self._note_seq}"
            while nkey in self.notes:
                self._note_seq += 1
                nkey = f"note-{self._note_seq}"
            existing = None
        resolved_kind = str(kind or (existing or {}).get("kind") or "note")[:32]
        if existing is None:
            ent: dict[str, Any] = {
                "key": nkey, "kind": resolved_kind, "summary": str(summary or "")[:240],
                "value": str(value or "")[:4000], "workspace": str(workspace or "")[:120],
                "account": str(account or "")[:120], "host": str(host or "")[:120],
                "tags": [], "evidence": str(evidence or "")[:500], "stale": False,
                "stale_reason": "", "invalidated_at": "", "created_at": at, "updated_at": at,
            }
            self.notes[nkey] = ent
        else:
            ent = existing
            ent["kind"] = resolved_kind
            if summary:
                ent["summary"] = str(summary)[:240]
            if value:
                ent["value"] = str(value)[:4000]
            if workspace:
                ent["workspace"] = str(workspace)[:120]
            if account:
                ent["account"] = str(account)[:120]
            if host:
                ent["host"] = str(host)[:120]
            if evidence:
                ent["evidence"] = str(evidence)[:500]
            ent["updated_at"] = at
        if tags is not None:
            vals = [str(t)[:40] for t in tags if str(t).strip()]
            dedup: list[str] = []
            for t in vals:
                if t not in dedup:
                    dedup.append(t)
            ent["tags"] = dedup[:12]
        if workspace:
            self._ensure_workspace(str(workspace)[:120], at)
        return ent, nkey

    async def record_graph_edge(self, src: str, dst: str, kind: str = "related", *,
                                summary: str = "", evidence: str = "",
                                at: Any = None) -> dict[str, Any]:
        """记录资源图的一条有向边（src -> dst）；节点不存在时自动补资源占位节点。"""
        a, b = str(src or "").strip(), str(dst or "").strip()
        if not a or not b:
            raise ValueError("record_graph_edge requires src and dst")
        at_iso = _iso(at)
        for label in (a, b):
            if label not in self.notes:
                self._upsert_note(key=label, summary=label[:240], kind="resource", at=at_iso)
        ekind = str(kind or "related")[:40]
        sig = (a, b, ekind)
        edge = next((e for e in self.edges if (e.get("src"), e.get("dst"),
                                               e.get("kind")) == sig), None)
        if edge is None:
            edge = {"src": a, "dst": b, "kind": ekind, "note": str(summary or "")[:200],
                    "evidence": str(evidence or "")[:500], "created_at": at_iso,
                    "updated_at": at_iso}
            self.edges.append(edge)
        else:
            if summary:
                edge["note"] = str(summary)[:200]
            if evidence:
                edge["evidence"] = str(evidence)[:500]
            edge["updated_at"] = at_iso
        self._touch(at_iso)
        await self._maybe_persist()
        return copy.deepcopy(edge)

    # ------------------------------------------------------------------ #
    # 给 planner 的紧凑上下文 / 失效警告
    # ------------------------------------------------------------------ #
    @staticmethod
    def _reason_text(ent: dict[str, Any], evidence_chars: int = 90) -> str:
        raw = str(ent.get("stale_reason") or "stale").strip()
        label = _REASON_LABEL.get(raw)
        bits = [raw + (f"/{label}" if label else "")]
        when = str(ent.get("invalidated_at") or "")
        if when:
            bits.append(when)
        ev = str(ent.get("evidence") or "").strip()
        if ev:
            bits.append(f"证据：{ev[:evidence_chars]}")
        return "；".join(bits)

    def _warning_items(self) -> list[str]:
        items: list[str] = []
        for key in sorted(self.services):
            s = self.services[key]
            if s.get("stale"):
                items.append(f"- 服务 `{key}`（{self._reason_text(s)}）—— 旧会话/旧路由/旧版本"
                             "结论不要直接复用，先重新探测")
        for key in sorted(self.ports):
            p = self.ports[key]
            if not p.get("stale"):
                continue
            svc = self.services.get(key)
            if svc is not None and svc.get("stale"):
                continue                                      # 服务警告已覆盖同一端口
            items.append(f"- 端口 `{key}`（{self._reason_text(p)}）—— 先重扫确认再使用")
        for ckey in _sorted_keys(self.credentials):
            c = self.credentials[ckey]
            if c.get("stale"):
                acct = c.get("account") or "未知账号"
                items.append(f"- 凭据 #{ckey}（账号 `{acct}`；{self._reason_text(c, 60)}）—— "
                             "不要继续带旧 token/cookie，先重新登录确认")
        for sid in _sorted_keys(self.sessions):
            s = self.sessions[sid]
            if s.get("stale"):
                acct = s.get("account") or "未知账号"
                items.append(f"- 会话 #{sid}（账号 `{acct}`；{self._reason_text(s, 60)}）—— "
                             "不能假设仍登录；需重新登录/重建会话")
        for key in sorted(self.routes):
            r = self.routes[key]
            if r.get("stale"):
                items.append(f"- 路由 `{key}`（{self._reason_text(r)}）—— "
                             "重放确认前不要当作已知可用入口")
        for key in sorted(self.workspaces):
            w = self.workspaces[key]
            if w.get("stale"):
                items.append(f"- 工作区 `{key}`（{self._reason_text(w)}）—— "
                             "不要假设文件/主题仍已挂载，先重新确认")
        for key in sorted(self.notes):
            n = self.notes[key]
            if n.get("stale"):
                items.append(f"- 资源 `{key}`（{self._reason_text(n)}）—— "
                             "目标重启/迁移后旧资源可能已不在，先重新确认")
        for key in sorted(self.versions):
            v = self.versions[key]
            if v.get("stale"):
                items.append(f"- 版本 `{key}`={v.get('version') or '?'}（{self._reason_text(v, 60)}）"
                             " —— 重启/迁移后可能已变，先重新识别")
        for ak in sorted(self.accounts):
            a = self.accounts[ak]
            if a.get("manual") and a.get("stale"):
                items.append(f"- 账号 `{ak}`（{self._reason_text(a)}）—— "
                             "凭据/会话有效性未确认，先重新登录验证")
        return items

    def stale_warnings(self, *, limit: int = 12) -> str:
        """只输出失效警告块（没有失效项返回空串）。"""
        items = self._warning_items()
        if not items:
            return ""
        lim = max(1, int(limit or 1))
        shown = items[:lim]
        if len(items) > len(shown):
            shown.append(f"- ……另有 {len(items) - len(shown)} 条失效项未展开")
        return "### 状态失效警告（先复核，不要直接复用旧结论）\n" + "\n".join(shown)

    def _workspace_meaningful(self, key: str, w: dict[str, Any]) -> bool:
        return bool(w.get("mount") or w.get("mounted") is not None or w.get("account")
                    or w.get("host") or w.get("stale") or w.get("note")
                    or key != _DEFAULT_WORKSPACE)

    @staticmethod
    def _session_text(s: dict[str, Any]) -> str:
        if s.get("stale"):
            return "stale" + (f"（{s.get('stale_reason')}）" if s.get("stale_reason") else "")
        return str(s.get("status") or "unknown")

    def render_context(self, *, limit: int = 8, max_chars: int = 2600) -> str:
        """渲染给 planner 的紧凑世界状态块（先失效警告；没有内容返回空串）。"""
        lim = max(1, int(limit or 1))
        meaningful_ws = any(self._workspace_meaningful(k, w) for k, w in self.workspaces.items())
        has_content = bool(self.services or self.ports or self.accounts or self.credentials
                           or self.sessions or self.routes or self.versions or self.notes
                           or self.edges or meaningful_ws)
        if not has_content:
            return ""
        sections: list[str] = ["## 世界状态（World State，系统维护；失效项先复核再用）"]
        warnings = self.stale_warnings()
        if warnings:
            sections.append(warnings)

        # 服务/端口
        rows: list[str] = []
        svc_keys = sorted(self.services)
        for key in svc_keys[:lim]:
            s = self.services[key]
            name = " ".join(x for x in (str(s.get("service") or ""), str(s.get("version") or "")) if x)
            bits = [f"- `{key}`", name, "状态=" + ("stale" if s.get("stale") else str(s.get("status") or "unknown"))]
            if int(_num(s.get("restart_count"))) > 0:
                bits.append(f"重启×{int(_num(s['restart_count']))}")
            if s.get("stale") and s.get("stale_reason"):
                bits.append(f"失效:{s['stale_reason']}")
            rows.append(" ".join(x for x in bits if x))
        extra_ports = [k for k in sorted(self.ports) if k not in self.services]
        room = max(0, lim - len(rows))
        for key in extra_ports[:room]:
            p = self.ports[key]
            rows.append(f"- 端口 `{key}` 状态={'stale' if p.get('stale') else p.get('state')}")
        total_svc = len(svc_keys) + len(extra_ports)
        if rows:
            if total_svc > len(rows):
                rows.append(f"- ……另有 {total_svc - len(rows)} 个服务/端口未展开")
            sections.append("### 服务/端口\n" + "\n".join(rows))

        # 账号/凭据/会话
        rows = []
        shown_sessions: set[str] = set()
        for ak in sorted(self.accounts):
            if len(rows) >= lim:
                break
            acc = self.accounts[ak]
            parts: list[str] = []
            cred_bits: list[str] = []
            for cid in [str(x) for x in (acc.get("credential_ids") or [])][:4]:
                c = self.credentials.get(cid)
                if c is None:
                    continue
                bit = f"#{cid} {c.get('status')}"
                if c.get("stale"):
                    bit += "(stale)"
                cred_bits.append(bit)
            if cred_bits:
                parts.append("凭据 " + "、".join(cred_bits))
            sess_bits: list[str] = []
            for sid in [str(x) for x in (acc.get("session_ids") or [])][:4]:
                s = self.sessions.get(sid)
                if s is None:
                    continue
                sess_bits.append(f"#{sid} {self._session_text(s)}")
                shown_sessions.add(sid)
            if sess_bits:
                parts.append("会话 " + "、".join(sess_bits))
            head = f"- 账号 `{ak}`：{acc.get('status')}"
            if acc.get("stale") and acc.get("stale_reason"):
                head += f"（失效:{acc['stale_reason']}）"
            if parts:
                head += "；" + "；".join(parts)
            rows.append(head)
        for sid in _sorted_keys(self.sessions):
            if sid in shown_sessions:
                continue
            if len(rows) >= lim:
                break
            s = self.sessions[sid]
            rows.append(f"- 会话 #{sid}（{s.get('kind') or '?'}，{str(s.get('target') or '')[:80]}）："
                        f"{self._session_text(s)}")
        if len(self.accounts) + len(self.sessions) > len(rows) + len(shown_sessions) and len(rows) >= lim:
            rows.append("- ……更多账号/会话未展开")
        if rows:
            sections.append("### 账号/凭据/会话\n" + "\n".join(rows))

        # 工作区
        rows = []
        ws_keys = sorted(self.workspaces)
        for key in ws_keys[:lim]:
            w = self.workspaces[key]
            head = f"- `{key}`" + ("（当前）" if key == self.active_workspace else "") + "："
            parts = []
            if w.get("path"):
                parts.append(f"路径={w['path']}")
            if w.get("mount"):
                mstate = "已挂载" if w.get("mounted") else ("未挂载" if w.get("mounted") is False else "状态未知")
                parts.append(f"mount={w['mount']}（{mstate}）")
            elif w.get("mounted") is True:
                parts.append("已挂载")
            elif w.get("mounted") is False:
                parts.append("未挂载")
            if w.get("account"):
                parts.append(f"账号={w['account']}")
            if w.get("host"):
                parts.append(f"host={_hostport(str(w['host']), int(_num(w.get('port'))))}")
            if w.get("note"):
                parts.append(str(w["note"])[:80])
            if w.get("stale"):
                parts.append(f"失效:{w.get('stale_reason') or 'stale'}")
            rows.append(head + ("；".join(parts) if parts else "（空）"))
        if rows:
            if len(ws_keys) > len(rows):
                rows.append(f"- ……另有 {len(ws_keys) - len(rows)} 个工作区未展开")
            sections.append("### 工作区\n" + "\n".join(rows))

        # 路由
        rows = []
        route_keys = sorted(self.routes)
        for key in route_keys[:lim]:
            r = self.routes[key]
            bits = [f"- `{key}` → {r.get('status') or 'unknown'}"]
            if r.get("http_status"):
                bits.append(f"HTTP {r['http_status']}")
            if r.get("requires_auth") is True:
                bits.append("需身份")
            elif r.get("requires_auth") is False:
                bits.append("无需身份")
            if r.get("workspace"):
                bits.append(f"ws={r['workspace']}")
            if r.get("stale"):
                bits.append(f"失效:{r.get('stale_reason') or 'stale'}")
            rows.append(bits[0] + ("（" + "；".join(bits[1:]) + "）" if len(bits) > 1 else ""))
        if rows:
            if len(route_keys) > len(rows):
                rows.append(f"- ……另有 {len(route_keys) - len(rows)} 条路由未展开")
            sections.append("### 路由/入口\n" + "\n".join(rows))

        # 版本（服务版本已显示在服务行；这里列独立组件版本）
        rows = []
        vkeys = [k for k in sorted(self.versions) if k not in self.services]
        for key in vkeys[:lim]:
            v = self.versions[key]
            bits = [f"- `{key}` = {v.get('version') or '?'}"]
            if v.get("component"):
                bits.append(f"组件={v['component']}")
            if v.get("stale"):
                bits.append(f"失效:{v.get('stale_reason') or 'stale'}")
            rows.append("（".join(bits[:1]) + ("（" + "；".join(bits[1:]) + "）" if len(bits) > 1 else ""))
        if rows:
            sections.append("### 组件版本\n" + "\n".join(rows))

        # 笔记/资源图
        rows = []
        note_keys = sorted(self.notes)
        for key in note_keys[:lim]:
            n = self.notes[key]
            extra = []
            if n.get("workspace"):
                extra.append(f"ws={n['workspace']}")
            if n.get("account"):
                extra.append(f"账号={n['account']}")
            if n.get("stale"):
                extra.append(f"失效:{n.get('stale_reason') or 'stale'}")
            summ = str(n.get("summary") or "").strip()[:120]
            rows.append(f"- 资源 `{key}` [{n.get('kind') or 'note'}] {summ}"
                        + (f"（{'；'.join(extra)}）" if extra else ""))
        edge_limit = max(1, lim)
        for e in self.edges[:edge_limit]:
            note = str(e.get("note") or "").strip()
            rows.append(f"- 边：`{e.get('src')}` -[{e.get('kind') or 'related'}]-> `{e.get('dst')}`"
                        + (f"（{note[:80]}）" if note else ""))
        if rows:
            if len(note_keys) > min(len(note_keys), lim) or len(self.edges) > edge_limit:
                rows.append("- ……更多资源/边未展开")
            sections.append("### 笔记/资源图\n" + "\n".join(rows))

        text = "\n\n".join(sections)
        if max_chars and max_chars > 0 and len(text) > max_chars:
            suffix = "\n…（世界状态已截断）"
            text = text[: max(0, int(max_chars) - len(suffix))].rstrip() + suffix
        return text


# --------------------------------------------------------------------------- #
# store 读取小工具
# --------------------------------------------------------------------------- #
async def _safe_get_task(store: Any, task_id: str) -> dict[str, Any]:
    fn = getattr(store, "get_task", None)
    if not callable(fn):
        return {}
    try:
        row = await fn(task_id)
    except Exception:                                              # noqa: BLE001
        return {}
    if isinstance(row, dict):
        return row
    try:
        return dict(row)
    except Exception:                                              # noqa: BLE001
        return {}


async def _fetch_list(store: Any, name: str, task_id: str, *, limit: int = 200) -> list[dict[str, Any]]:
    fn = getattr(store, name, None)
    if not callable(fn):
        return []
    rows: Any = None
    try:
        rows = await fn(task_id, limit=limit)
    except TypeError:
        try:
            rows = await fn(task_id)
        except Exception:                                          # noqa: BLE001
            return []
    except Exception:                                              # noqa: BLE001
        return []
    out: list[dict[str, Any]] = []
    for r in rows or []:
        if isinstance(r, dict):
            out.append(r)
        else:
            with contextlib.suppress(Exception):
                out.append(dict(r))
    return out


async def _fetch_health(store: Any, task_id: str, min_fails: int) -> list[dict[str, Any]]:
    fn = getattr(store, "host_health", None)
    if not callable(fn):
        return []
    try:
        rows = await fn(task_id, min_fails=max(1, int(min_fails or 1)), limit=20)
    except TypeError:
        try:
            rows = await fn(task_id)
        except Exception:                                          # noqa: BLE001
            return []
    except Exception:                                              # noqa: BLE001
        return []
    out: list[dict[str, Any]] = []
    for r in rows or []:
        if isinstance(r, dict):
            out.append(r)
        else:
            with contextlib.suppress(Exception):
                out.append(dict(r))
    return out


def _latest(values: Iterable[Any]) -> str:
    """若干时间戳里最晚的一个（规范 ISO）；全无效返回空串。"""
    best = ""
    best_ts: float | None = None
    for v in values:
        ts = _parse_ts(v)
        if ts is not None and (best_ts is None or ts > best_ts):
            best_ts, best = ts, _iso(v)
    return best


# --------------------------------------------------------------------------- #
# 模块级便捷入口（供 planner_context / tools 直接接入）
# --------------------------------------------------------------------------- #
async def build_from_store(store: Any, task_id: str, **kwargs: Any) -> WorldState:
    """``WorldState.build_from_store`` 的函数式入口。"""
    return await WorldState.build_from_store(store, task_id, **kwargs)


async def snapshot(store: Any, task_id: str, **kwargs: Any) -> dict[str, Any]:
    """构建并返回世界状态快照（只读；不含秘密）。"""
    ws = await WorldState.build_from_store(store, task_id, **kwargs)
    return ws.snapshot()


async def render_context(store: Any, task_id: str, *, limit: int = 8,
                         max_chars: int = 2600, **kwargs: Any) -> str:
    """构建并渲染 planner 世界状态块（无内容返回空串）。

    未传额外构建参数（planner 的调用形态）时优先走事件化钩子的**活状态**：
    先对齐 epoch/health/TTL 并落盘，再直接渲染进程内对象，确保刚发生的工具
    事件（未到节流落盘时间）也可见，也避免用旧的 DB 重建结果覆盖事件快照。
    """
    if not kwargs:
        with contextlib.suppress(Exception):
            from qsight.core import world_state_hooks as _ws_hooks

            _live = await _ws_hooks.live_state(store, task_id)
            if _live is not None:
                return _live.render_context(limit=limit, max_chars=max_chars)
    ws = await WorldState.build_from_store(store, task_id, **kwargs)
    return ws.render_context(limit=limit, max_chars=max_chars)


async def stale_warnings(store: Any, task_id: str, *, limit: int = 12,
                         **kwargs: Any) -> str:
    """构建并只输出失效警告块。"""
    ws = await WorldState.build_from_store(store, task_id, **kwargs)
    return ws.stale_warnings(limit=limit)
