"""Target sharding for multi-target engagements.

A single task with many scope targets shares one planner, one blackboard and one
worker pool.  When the planner fans out intents across all targets at once the
workers form a "swarm" on several hosts with no per-target ownership.  This
module turns a multi-target scope into one task per target host (a shard), so
each shard has its own planner/worker budget and its own scope; the process-wide
active-task gate + per-host limiter keep the shards from overwhelming the LLM
gateway or any single target.

Sharding is deliberately host-based (not port-based): two ports on the same
host share the same target/rate limiter and should not be attacked by two
independent swarms.  CIDRs, wildcards and non-URL entries stay in their own
shard because they cannot be safely split without expanding authorisation.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import re
from typing import Any
from urllib.parse import urlsplit


def shard_key(entry: Any) -> str:
    """Stable target key: hostname for URLs/host:port, else the literal entry."""
    s = str(entry or "").strip()
    if not s:
        return ""
    if "://" in s:
        try:
            host = urlsplit(s).hostname
            if host:
                return host.lower().rstrip(".")
        except Exception:
            pass
    if s.startswith("*."):
        return s.lower()
    try:
        net = ipaddress.ip_network(s, strict=False)
        if "/" in s:
            return str(net)
    except ValueError:
        pass
    if "/" not in s and " " not in s:
        host = s.split(":", 1)[0]
        return host.lower().rstrip(".")
    return s.lower()


def plan_target_shards(scope: list[str] | None) -> list[dict[str, Any]]:
    """Group authorised scope entries by target host, preserving input order.

    Returns ``[{"index": 1, "key": "host", "scope": [...]}, ...]``.  Empty /
    comment entries are ignored.  Duplicate entries are de-duplicated within a
    shard; empty scope returns ``[]``.
    """
    groups: dict[str, list[str]] = {}
    order: list[str] = []
    for raw in scope or []:
        entry = str(raw or "").strip()
        if not entry or entry.startswith("#"):
            continue
        key = shard_key(entry) or entry
        if key not in groups:
            groups[key] = []
            order.append(key)
        if entry not in groups[key]:
            groups[key].append(entry)
    return [{"index": i, "key": key, "scope": groups[key]}
            for i, key in enumerate(order, 1)]


class TargetConcurrencyGate:
    """Per-target in-flight cap (0 = disabled).

    The gate is created once per task graph and keyed by host, so a multi-target
    task cannot let one host occupy the whole global worker pool while other
    targets starve.  Unknown targets share one ``__unknown__`` slot group.
    """

    def __init__(self, per_host: int = 0) -> None:
        self.per_host = max(0, int(per_host or 0))
        self._sems: dict[str, asyncio.Semaphore] = {}

    def semaphore_for(self, host: str) -> asyncio.Semaphore | None:
        if self.per_host <= 0:
            return None
        key = str(host or "").strip().lower() or "__unknown__"
        sem = self._sems.get(key)
        if sem is None:
            sem = asyncio.Semaphore(self.per_host)
            self._sems[key] = sem
        return sem

    def active_hosts(self) -> list[str]:
        return sorted(self._sems)


_URL_RE = re.compile(r"https?://[^\s\)\]\}'\"]+", re.I)
_METHOD_PATH_RE = re.compile(
    r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+"
    r"(https?://[^\s\)\]\}'\"]+|/[A-Za-z0-9_\-./?=&%:{}\[\]]*)", re.I)


def _host_of_url(url: str) -> str:
    try:
        return str(urlsplit(str(url or "")).hostname or "").lower().rstrip(".")
    except Exception:
        return ""


def intent_endpoint(intent: dict[str, Any],
                    payload: dict[str, Any] | None = None) -> tuple[str, str, str]:
    """Extract ``(target, method, identity)`` for endpoint mutual exclusion.

    Used by the work admission path for plan-dispatched intents (which bypass
    blackboard.claim).  Returns ``("", "", "")`` when no target can be derived.
    """
    it = intent if isinstance(intent, dict) else {}
    inner = payload if isinstance(payload, dict) else {}
    meta = it.get("payload") if isinstance(it.get("payload"), dict) else {}
    text = f"{it.get('summary') or ''}\n{it.get('detail') or ''}"
    target = ""
    method = ""
    m = _METHOD_PATH_RE.search(text)
    if m:
        method = m.group(1).upper()
        target = m.group(2)
    else:
        for src in (inner, meta, it):
            if not target:
                target = str(src.get("url") or src.get("endpoint") or src.get("target") or "")
            if not method:
                method = str(src.get("method") or "")
        if not target:
            m2 = _URL_RE.search(text)
            if m2:
                target = m2.group(0)
    if not target:
        return "", "", ""
    method = (method or "GET").upper()
    identity = ""
    for src in (inner, meta, it):
        identity = str(src.get("credential_id") or src.get("identity") or "")
        if identity:
            break
    return target.rstrip(".,;)）】]"), method, identity or "anon"


async def intent_host(store: Any, task_id: str, intent: dict[str, Any],
                      payload: dict[str, Any] | None = None) -> str:
    """Best-effort target host for an intent (URL text -> assets -> single scope).

    Conservative: returns ``""`` when no host can be determined.  Callers should
    map that to a shared unknown group when a per-host cap is enabled.
    """
    it = intent if isinstance(intent, dict) else {}
    pl = payload if isinstance(payload, dict) else {}
    texts = [str(it.get("summary") or ""), str(it.get("detail") or "")]
    for key in ("url", "target", "endpoint", "base_url", "path"):
        for src in (it, pl):
            v = src.get(key)
            if isinstance(v, str) and v:
                texts.append(v)
    for text in texts:
        for m in _URL_RE.finditer(text):
            host = _host_of_url(m.group(0))
            if host:
                return host
    ids: list[int] = []
    for src in (it, pl):
        raw = src.get("asset_ids")
        if isinstance(raw, (list, tuple)):
            ids.extend(int(x) for x in raw if str(x).isdigit())
    ids = list(dict.fromkeys(ids))[:30]
    if ids:
        try:
            ph = ",".join("?" for _ in ids)
            rows = await store._fetchall(
                f"SELECT url,value FROM assets WHERE id IN ({ph})", tuple(ids)) or []
            for r in rows:
                val = r["url"] or r["value"]
                host = _host_of_url(str(val or ""))
                if host:
                    return host
        except Exception:
            pass
    try:
        row = await store._fetchone(
            "SELECT scope FROM tasks WHERE id=?", (str(task_id or ""),))
        raw_scope = row["scope"] if row is not None else ""
        scope = json.loads(raw_scope) if isinstance(raw_scope, str) and raw_scope else (raw_scope or [])
        hosts = {_host_of_url(str(x)) for x in (scope or [])}
        hosts.discard("")
        if len(hosts) == 1:
            return next(iter(hosts))
    except Exception:
        pass
    return ""


async def create_shard_tasks(
    manager: Any,
    *,
    title: str,
    goal: str,
    scope: list[str] | None,
    max_workers: int | None = None,
    category: str = "general",
    mode: str = "general",
    success_criteria: str = "",
    link: bool = True,
) -> dict[str, Any]:
    """Create one task per target host (a single shard reuses the normal path).

    The returned ``tasks`` are the created task dicts (each carrying ``shard``).
    When more than one shard is created, tasks are explicitly linked via
    ``task_relations.link_task_relation`` so a lead/verifier can find peers;
    sharing stays scope-authorised by that module.
    """
    clean_scope = [str(x).strip() for x in (scope or []) if str(x or "").strip()]
    plan = plan_target_shards(clean_scope)
    if not plan:
        return {"ok": False, "error": "scope 为空：无法分片", "count": 0, "tasks": []}
    if len(plan) == 1:
        task = await manager.create_task(
            title=(title or plan[0]["key"])[:200], goal=goal, scope=clean_scope,
            category=category, max_workers=max_workers, mode=mode,
            success_criteria=success_criteria)
        return {"ok": True, "sharded": False, "count": 1, "shard_count": 1,
                "shards": [{**plan[0], "task_id": task.get("id", "")}],
                "tasks": [{**task, "shard": plan[0]}]}

    n = len(plan)
    tasks: list[dict[str, Any]] = []
    for sh in plan:
        i = int(sh["index"])
        suffix = f" · shard {i}/{n} {sh['key']}"
        shard_title = ((title or "target").strip() + suffix)[:200]
        shard_goal = (str(goal or "").rstrip()
                      + f"\n\n[目标分片 {i}/{n}] 本任务只负责目标：{sh['key']}"
                      + f"（授权 scope：{', '.join(sh['scope'])}）。"
                      + "不要探测其它分片目标；需要跨分片关联时请写明目标与证据，由 lead 汇总。")
        task = await manager.create_task(
            title=shard_title, goal=shard_goal, scope=list(sh["scope"]),
            category=category, max_workers=max_workers, mode=mode,
            success_criteria=success_criteria)
        tasks.append({**task, "shard": sh})

    linked = 0
    if link and len(tasks) > 1:
        try:
            from qsight.core.task_relations import link_task_relation
            first_id = str(tasks[0].get("id") or "")
            for t in tasks[1:]:
                res = await link_task_relation(
                    manager.store, first_id, str(t.get("id") or ""),
                    note="target-shard peers")
                if res.get("ok"):
                    linked += 1
        except Exception:
            linked = 0

    return {
        "ok": True, "sharded": True, "count": len(tasks), "shard_count": n,
        "linked": linked,
        "shards": [{**sh, "task_id": t.get("id", "")}
                   for sh, t in zip(plan, tasks)],
        "tasks": tasks,
    }


__all__ = ["shard_key", "plan_target_shards", "create_shard_tasks",
           "TargetConcurrencyGate", "intent_host", "intent_endpoint"]
