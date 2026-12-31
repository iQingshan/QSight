"""Source / JS / source-map / OpenAPI joint modelling for the world model.

Ingests an artifact (local workspace path or raw text) and extracts:
  * OpenAPI/Swagger operations, parameters and security requirements
  * JS route strings, fetch/axios calls and API prefixes
  * source-map ``sources`` / ``sourcesContent`` hints
  * HTML forms/scripts and generic URL-like paths
Endpoints become world-model assets; the structured result is stored under
``task.recon_fusion.<task_id>`` so planner and UI can use it.
"""

from __future__ import annotations

import contextlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urljoin

_STATIC = re.compile(r"\.(?:js|mjs|css|png|jpe?g|gif|svg|ico|woff2?|ttf|map|html?)(?:\?|$)", re.I)
_ROUTE_RE = re.compile(r"""["'`]((?:https?://[^"'`\s]+)|(?:/[\w.\-~%:{}/]+))[^"'`]*["'`]""")
_FETCH_RE = re.compile(r"""(?:fetch|axios(?:\.\w+)?|\.open|url\s*[:=])\s*\(?\s*["'`]([^"'`]+)["'`]""", re.I)


def _norm_path(base: str, raw: str) -> str:
    raw = str(raw or "").strip()
    if raw.startswith(("http://", "https://")):
        u = urlsplit(raw)
        return u.path or "/"
    if raw.startswith("/"):
        return raw.split("?", 1)[0].split("#", 1)[0]
    with contextlib.suppress(Exception):
        return urlsplit(urljoin(base, raw)).path or "/"
    return raw


def _allow(path: str) -> bool:
    p = str(path or "")
    if not p.startswith("/") or len(p) < 2 or len(p) > 240:
        return False
    if p.startswith("//") or _STATIC.search(p):
        return False
    if p.count("/") == 1 and "." in p:
        return False
    return bool(re.search(r"/[A-Za-z0-9_.~%{}-]", p))


def _parse_openapi(doc: dict[str, Any], base: str) -> dict[str, Any]:
    ops: list[dict[str, Any]] = []
    servers = doc.get("servers") or []
    if servers and isinstance(servers[0], dict) and servers[0].get("url"):
        with contextlib.suppress(Exception):
            base = urljoin(base + "/", str(servers[0]["url"]))
    for path, item in (doc.get("paths") or {}).items():
        if not isinstance(item, dict):
            continue
        for method, op in item.items():
            if str(method).lower() not in ("get", "post", "put", "patch", "delete", "head", "options"):
                continue
            op = op if isinstance(op, dict) else {}
            params = []
            for p in list(op.get("parameters") or []) + list(item.get("parameters") or []):
                if isinstance(p, dict):
                    params.append({"name": p.get("name", ""), "in": p.get("in", ""),
                                   "required": bool(p.get("required"))})
            sec = op.get("security", doc.get("security"))
            ops.append({"method": str(method).upper(), "path": str(path),
                        "summary": str(op.get("summary") or op.get("operationId") or "")[:160],
                        "params": params[:20], "security": sec or []})
    return {"kind": "openapi", "title": str((doc.get("info") or {}).get("title") or "")[:120],
            "base": base, "operations": ops[:300],
            "endpoints": list(dict.fromkeys(o["path"] for o in ops))[:300]}


def _parse_sourcemap(doc: dict[str, Any], base: str) -> dict[str, Any]:
    sources = [str(s)[:240] for s in (doc.get("sources") or [])][:100]
    contents = doc.get("sourcesContent") or []
    routes: list[str] = []
    for text in contents[:50]:
        if isinstance(text, str):
            routes.extend(_extract_routes(text, base))
    uniq = list(dict.fromkeys(routes))[:300]
    return {"kind": "sourcemap", "sources": sources, "endpoints": uniq,
            "operations": [{"method": "ANY", "path": p, "params": [], "security": []} for p in uniq]}


def _extract_routes(text: str, base: str) -> list[str]:
    out: list[str] = []
    for rx in (_ROUTE_RE, _FETCH_RE):
        for m in rx.finditer(text or ""):
            p = _norm_path(base, m.group(1))
            if _allow(p):
                out.append(p)
    return list(dict.fromkeys(out))


def parse_artifact(text: str, base: str = "") -> dict[str, Any]:
    text = str(text or "")
    base = str(base or "")
    doc = None
    with contextlib.suppress(Exception):
        doc = json.loads(text) if text.lstrip().startswith(("{", "[")) else None
    if isinstance(doc, dict):
        if "openapi" in doc or "swagger" in doc:
            return _parse_openapi(doc, base)
        if doc.get("version") == 3 and "sources" in doc:
            return _parse_sourcemap(doc, base)
    routes = _extract_routes(text, base)
    forms = re.findall(r"""<form[^>]+action=["']([^"']+)["']""", text, re.I)
    for f in forms:
        p = _norm_path(base, f)
        if _allow(p):
            routes.append(p)
    routes = list(dict.fromkeys(routes))[:300]
    sm_sources = re.findall(r"""["']([^"']+\.js(?:\.map)?)["']""", text)[:60]
    return {"kind": "js" if ("function " in text or "=>" in text or "fetch(" in text or ".js" in text.lower()) else "text",
            "endpoints": routes,
            "sources": sm_sources,
            "operations": [{"method": "ANY", "path": p, "params": [], "security": []} for p in routes]}


async def ingest(store: Any, task_id: str, *, text: str = "", path: str = "",
                 base_url: str = "", source: str = "") -> dict[str, Any]:
    task = await store.get_task(task_id) or {}
    scope = task.get("scope") or []
    base = str(base_url or (scope[0] if scope else "") or "")
    content = str(text or "")
    resolved = ""
    if not content and path:
        root = Path(str(task.get("workspace") or f"data/workspaces/{task_id}")).resolve()
        cand = Path(path)
        cand = cand.resolve() if cand.is_absolute() else (root / path).resolve()
        if root not in cand.parents and cand != root:
            return {"ok": False, "error": "path must be inside the task workspace"}
        if not cand.is_file():
            return {"ok": False, "error": f"artifact not found: {path}"}
        content = cand.read_text(encoding="utf-8", errors="ignore")[:2_000_000]
        resolved = str(cand)
    if not content:
        return {"ok": False, "error": "text or path required"}
    parsed = parse_artifact(content, base)
    eps = parsed.get("endpoints") or []
    assets = [{"type": "endpoint", "value": urljoin(base.rstrip("/") + "/", e.lstrip("/"))
               if base.startswith("http") else e, "url": urljoin(base.rstrip("/") + "/", e.lstrip("/"))
               if base.startswith("http") else "", "source": "recon_fusion"} for e in eps[:150]]
    ids: list[int] = []
    with contextlib.suppress(Exception):
        ids = await store.insert_assets(task_id, assets, 0)
    doc = {
        "schema": 1, "task_id": task_id, "generated_at": datetime.now(timezone.utc).isoformat(),
        "source": source or (resolved or "inline"), "kind": parsed.get("kind"),
        "base": base, "endpoints": eps[:300], "operations": (parsed.get("operations") or [])[:300],
        "sources": parsed.get("sources") or [], "asset_ids": ids,
        "stats": {"endpoints": len(eps), "operations": len(parsed.get("operations") or []),
                  "params": sum(len(o.get("params") or []) for o in (parsed.get("operations") or [])),
                  "sources": len(parsed.get("sources") or [])},
    }
    await store.set_setting(f"task.recon_fusion.{task_id}", doc)
    with contextlib.suppress(Exception):
        await store.add_activity(task_id, 0, 0, "system", "源码/JS/API 联合建模",
                                 f"{doc['kind']}：{doc['stats']['endpoints']} 入口 / "
                                 f"{doc['stats']['operations']} 操作 / {doc['stats']['params']} 参数；"
                                 f"来源 {doc['source'][:100]}", kind="system")
        await store.audit("recon_fusion.ingest", {"task_id": task_id, **doc["stats"]})
    return {"ok": True, **doc}


async def ensure_workspace_ingested(store: Any, task_id: str) -> dict[str, Any]:
    """One-shot practical wiring: if the worker already downloaded JS/OpenAPI
    into the task workspace, ingest the best artifact before Campaign V2 plans
    the surface.  Idempotent and bounded (max 80 files, 2MB per file)."""
    existing = await store.get_setting(f"task.recon_fusion.{task_id}", {}) or {}
    if isinstance(existing, dict) and existing.get("stats", {}).get("endpoints"):
        return {"ok": True, "skipped": True}
    task = await store.get_task(task_id) or {}
    root = Path(str(task.get("workspace") or f"data/workspaces/{task_id}")).resolve()
    if not root.exists():
        return {"ok": False, "error": "workspace not found"}
    cands: list[tuple[int, Path]] = []
    for p in root.rglob("*"):
        if not p.is_file() or p.stat().st_size > 2_000_000:
            continue
        suf = p.suffix.lower()
        if suf not in (".json", ".yaml", ".yml", ".js", ".mjs", ".map", ".html", ".htm"):
            continue
        rel = str(p.relative_to(root)).replace("\\", "/")
        try:
            head = p.read_text(encoding="utf-8", errors="ignore")[:2000]
        except Exception:
            continue
        pri = 0
        if "openapi" in head.lower() or "swagger" in head.lower():
            pri = 100
        elif suf == ".map" or '"sources"' in head:
            pri = 80
        elif suf in (".js", ".mjs"):
            pri = 60
        elif suf in (".json", ".yaml", ".yml"):
            pri = 40
        else:
            pri = 20
        cands.append((pri, p))
        if len(cands) >= 80:
            break
    if not cands:
        return {"ok": False, "error": "no js/openapi artifacts"}
    cands.sort(key=lambda x: -x[0])
    _, best = cands[0]
    return await ingest(store, task_id, path=str(best.relative_to(root)).replace("\\", "/"),
                        source="workspace:auto")


__all__ = ["parse_artifact", "ingest", "ensure_workspace_ingested"]
