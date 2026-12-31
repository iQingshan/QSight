"""ScopeSentry 同步（v0.7）：把外部资产/任务台账拉进 QSight。

真实 HTTP 客户端：`GET {base_url}{projects_path}` 与 `{base_url}{tasks_path}`，
带 `Authorization`（Bearer 或自定义头，按配置），把返回的 JSON 里常见字段名归一化
（`id/_id`、`name/title`、`domain/scope`）。路径与字段都可配置，因为对方的 API
版本会变——把"适配"放在配置里，而不是硬编码进代码。

`sync()` 会把每个远端任务写成 QSight 任务（已存在则跳过），并把远端资产写进该任务
的 scope，供后续 planner 直接使用。
"""

from __future__ import annotations

from typing import Any

DEFAULT_PATHS = {"projects_path": "/api/project/list", "tasks_path": "/api/task/list"}
TIMEOUT = 20.0


def _headers(cfg: dict) -> dict[str, str]:
    h = {"Accept": "application/json"}
    token = str(cfg.get("token") or "")
    if token:
        if cfg.get("auth") == "header" and cfg.get("auth_header"):
            h[str(cfg["auth_header"])] = token
        else:
            h["Authorization"] = f"Bearer {token}"
    extra = cfg.get("headers") or {}
    if isinstance(extra, dict):
        h.update({str(k): str(v) for k, v in extra.items()})
    return h


def _pick(d: dict, *names: str, default: Any = "") -> Any:
    for n in names:
        if n in d and d[n] not in (None, ""):
            return d[n]
    return default


def _as_list(payload: Any, *keys: str) -> list[dict]:
    if isinstance(payload, list):
        return [x for x in payload if isinstance(x, dict)]
    if isinstance(payload, dict):
        for k in (*keys, "data", "items", "list", "rows", "result"):
            v = payload.get(k)
            if isinstance(v, list):
                return [x for x in v if isinstance(x, dict)]
            if isinstance(v, dict):
                inner = _as_list(v, *keys)
                if inner:
                    return inner
    return []


async def _get(cfg: dict, path: str, *, params: dict | None = None) -> dict:
    import httpx

    base = str(cfg.get("base_url") or "").rstrip("/")
    if not base:
        return {"ok": False, "error": "未配置 base_url", "items": []}
    url = base + (path or "")
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT, follow_redirects=True) as client:
            resp = await client.get(url, headers=_headers(cfg), params=params or {})
        if resp.status_code >= 400:
            return {"ok": False, "status": resp.status_code, "items": [],
                    "error": resp.text[:300], "url": url}
        try:
            payload = resp.json()
        except Exception:
            return {"ok": False, "status": resp.status_code, "items": [],
                    "error": "响应不是 JSON", "url": url}
        return {"ok": True, "status": resp.status_code, "payload": payload,
                "items": _as_list(payload), "url": url}
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"[:300], "items": [], "url": url}


def _cfg(cfg: dict) -> dict:
    return {**DEFAULT_PATHS, **(cfg or {})}


async def projects(cfg: dict) -> dict:
    c = _cfg(cfg)
    res = await _get(c, str(c["projects_path"]), params=c.get("projects_params") or {})
    if not res.get("ok"):
        return res
    items = [{"id": _pick(p, "id", "_id", "projectId", "key"),
              "name": _pick(p, "name", "title", "projectName", "domain"),
              "domain": _pick(p, "domain", "scope", "target", "host")} for p in res["items"]]
    return {**res, "items": items}


async def tasks(cfg: dict, *, project_id: str = "") -> dict:
    c = _cfg(cfg)
    params = dict(c.get("tasks_params") or {})
    pid = project_id or str(c.get("project_id") or "")
    if pid:
        params.setdefault("projectId", pid)
        params.setdefault("project_id", pid)
    res = await _get(c, str(c["tasks_path"]), params=params)
    if not res.get("ok"):
        return res
    items = []
    for t in res["items"]:
        scope = _pick(t, "scope", "domains", "targets", default=[])
        if isinstance(scope, str):
            scope = [s.strip() for s in scope.replace(",", "\n").splitlines() if s.strip()]
        items.append({"id": _pick(t, "id", "_id", "taskId", "key"),
                      "name": _pick(t, "name", "title", "taskName"),
                      "goal": _pick(t, "goal", "description", "remark", "name", "title"),
                      "scope": scope if isinstance(scope, list) else [],
                      "status": _pick(t, "status", "state")})
    return {**res, "items": items}


async def sync(cfg: dict, store: Any, *, project_id: str = "", limit: int = 20) -> dict:
    """把远端任务落成 QSight 任务（按远端 id 去重）。"""
    res = await tasks(cfg, project_id=project_id)
    if not res.get("ok"):
        return {"ok": False, "error": res.get("error", ""), "created": 0, "skipped": 0}
    imported = await store.get_setting("sync.scopesentry.imported", {}) or {}
    created, skipped, rows = 0, 0, []
    for t in res["items"][:limit]:
        key = str(t.get("id") or t.get("name") or "")
        if not key:
            continue
        if key in imported:
            skipped += 1
            continue
        title = str(t.get("name") or t.get("goal") or f"ScopeSentry-{key}")[:120]
        goal = str(t.get("goal") or title)[:500]
        scope = [str(s) for s in (t.get("scope") or []) if str(s).strip()]
        task = await store.create_task(title=title, goal=goal, scope=scope,
                                      category="scopesentry")
        imported[key] = task["id"]
        created += 1
        rows.append({"remote_id": key, "task_id": task["id"], "title": title})
    await store.set_setting("sync.scopesentry.imported", imported)
    await store.audit("sync.scopesentry.run", {"created": created, "skipped": skipped})
    return {"ok": True, "created": created, "skipped": skipped, "items": rows,
            "remote_total": len(res["items"])}
