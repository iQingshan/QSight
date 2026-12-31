"""Worker-facing tools for the generic adapters in :mod:`qsight.core.capability_adapters`.

The adapters are deliberately passive: they never open sockets and expect the caller
to inject ``fetch_json`` / ``send`` / ``transport`` / ``probe`` callbacks.  This
module is the *only* place that connects them to a worker's real I/O:

* every outbound request goes through ``ctx.policy`` (scope), the task egress
  decision + ``ctx.client()`` event hook, and the task read-only safety mode;
* every result is a typed, JSON-serialisable model whose ``evidence`` list keeps
  the request/response/decision trail (so a worker can cite it instead of
  inventing a conclusion);
* limits are inherited from the adapters (depth/nodes/edges, probes, gate
  concurrency/budget, extraction chunks/candidates) and clamped there again.

Four stable tool names are registered (``graph_walk``, ``template_probe``,
``race_experiment``, ``blind_extract``); the argument models live in
``core/tool_schemas.py`` and ``tools.py`` only adds a lazy import + one call.
"""

from __future__ import annotations

import json
import time
from typing import Any, Literal
from urllib.parse import urljoin, urlsplit, urlunsplit

from langchain_core.tools import BaseTool, StructuredTool
from pydantic import BaseModel, Field

from qsight.core import business_logic as _bl
from qsight.core import capability_adapters as _ca
from qsight.core import tls_native as _tls_native
from qsight.core.tool_schemas import (
    BlindExtractArgs,
    GraphWalkArgs,
    RaceExperimentArgs,
    TemplateProbeArgs,
)

TOOL_NAMES: tuple[str, ...] = (
    "graph_walk", "template_probe", "race_experiment", "blind_extract",
)

_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})


# --------------------------------------------------------------------------- #
# typed structured outputs
# --------------------------------------------------------------------------- #
class CapabilityToolOutput(BaseModel):
    """Common envelope: verdict flags + the evidence trail behind them."""

    kind: str = ""
    ok: bool = False
    complete: bool = False
    stop_reason: str = ""
    summary: str = ""
    evidence: list[dict[str, Any]] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    elapsed_ms: int = 0


class GraphWalkOutput(CapabilityToolOutput):
    kind: Literal["capability.graph_walk"] = "capability.graph_walk"
    starts: list[Any] = Field(default_factory=list)
    visited: list[Any] = Field(default_factory=list)
    fetched: list[Any] = Field(default_factory=list)
    frontier: list[Any] = Field(default_factory=list)
    edges: list[dict[str, Any]] = Field(default_factory=list)
    nodes: list[dict[str, Any]] = Field(default_factory=list)
    limits: dict[str, Any] = Field(default_factory=dict)
    max_depth_reached: int = 0


class TemplateProbeOutput(CapabilityToolOutput):
    kind: Literal["capability.template_probe"] = "capability.template_probe"
    probes_generated: int = 0
    evaluated: list[str] = Field(default_factory=list)
    ambiguous: list[str] = Field(default_factory=list)
    reflected: list[str] = Field(default_factory=list)
    results: list[dict[str, Any]] = Field(default_factory=list)


class RaceExperimentOutput(CapabilityToolOutput):
    kind: Literal["capability.race_experiment"] = "capability.race_experiment"
    scope: list[str] = Field(default_factory=list)
    policy: dict[str, Any] = Field(default_factory=dict)
    plan: dict[str, Any] | None = None
    results: list[dict[str, Any]] = Field(default_factory=list)
    violations: list[str] = Field(default_factory=list)
    expected_successes: int = -1
    executed_requests: int = 0
    succeeded_requests: int = 0
    skipped_requests: int = 0
    reserved_requests: int = 0


class BlindExtractOutput(CapabilityToolOutput):
    kind: Literal["capability.blind_extract"] = "capability.blind_extract"
    status: str = ""
    result: str = ""
    value: str = ""
    prefix: str = ""
    epoch: str = ""
    strategy: str = ""
    mode: str = ""
    chunks: int = 0
    candidates_probed: int = 0
    chunk_log: list[dict[str, Any]] = Field(default_factory=list)
    progress: dict[str, Any] = Field(default_factory=dict)
    state: dict[str, Any] = Field(default_factory=dict)


def _dump(model: BaseModel) -> str:
    """Serialise a typed output model to the JSON string the worker sees."""
    data = model.model_dump() if hasattr(model, "model_dump") else model.dict()
    return json.dumps(data, ensure_ascii=False, default=str)


def _compact(value: Any, limit: int) -> Any:
    """JSON-safe bounded snapshot: parsed value when small, clipped text otherwise."""
    limit = max(32, int(limit or 400))
    try:
        text = json.dumps(value, ensure_ascii=False, default=str)
    except (TypeError, ValueError, OverflowError):
        text = str(value)
    if len(text) <= limit:
        try:
            return json.loads(text)
        except (TypeError, ValueError):
            return text
    return text[:limit] + f"...(+{len(text) - limit} chars)"


def _truthy_mapping(value: Any, name: str) -> dict[str, Any] | None:
    """Accept a mapping or a JSON-string mapping (state= / rule= from the model)."""
    if value is None or value == "":
        return None
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except Exception as exc:  # noqa: BLE001
            raise ValueError(f"{name} 不是合法 JSON：{type(exc).__name__}: {str(exc)[:160]}") from exc
    if not isinstance(value, dict):
        raise ValueError(f"{name} 需要 JSON 对象，实际是 {type(value).__name__}")
    return value


# --------------------------------------------------------------------------- #
# shared transport: the one place adapter callbacks actually touch the network
# --------------------------------------------------------------------------- #
async def _http_call(
    ctx: Any,
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    body: str = "",
    timeout_s: float = 15.0,
    follow_redirects: bool = False,
    max_chars: int = 60000,
) -> dict[str, Any]:
    """One scope/egress/read-only-checked request, returned as a small mapping.

    Raises on a policy/scope/egress denial or transport error so the passive adapter
    records it as evidence (and never mistakes a denial for a miss/hit).
    """
    from qsight.core import safety as _safety
    from qsight.core.egress_policy import denial_text, task_egress_decision
    from qsight.core.terminal import ScopeViolation

    u = str(url or "").strip()
    if not u:
        raise ValueError("url 为空")
    if not u.startswith(("http://", "https://")):
        raise ValueError(f"仅支持 http(s) URL：{u[:100]}")
    m = str(method or "GET").upper()
    if m not in _HTTP_METHODS:
        raise ValueError(f"不支持的 HTTP 方法：{m!r}")

    if await _safety.is_read_only(ctx.store, ctx.task_id) and _safety.mutating_http_method(m):
        raise PermissionError(
            f"[只读安全模式] 禁止 {m} {u[:100]}：授权渗透当前仅允许 GET/HEAD/OPTIONS；"
            "需要写目标请先解除只读模式或走人工审批")

    policy = getattr(ctx, "policy", None)
    if policy is not None:
        try:
            policy.check_url(u)
        except ScopeViolation as exc:
            raise PermissionError(f"[越界·scope] {u[:120]}：{str(exc)[:160]}") from exc

    try:
        decision = await task_egress_decision(
            ctx.store, ctx.task_id, u, settings=getattr(ctx, "settings", None))
    except Exception as exc:  # noqa: BLE001 - fail closed
        raise PermissionError(f"[越界·egress] 任务出网策略不可用：{type(exc).__name__}") from exc
    if not decision.allowed:
        approved = False
        try:
            from qsight.core.egress_approval import approved_override

            approved = bool(await approved_override(ctx.store, ctx.task_id, decision))
        except Exception:  # noqa: BLE001
            approved = False
        if not approved:
            raise PermissionError(f"[越界·egress] {denial_text(decision)}；请求未发出")

    send_headers = {str(k): str(v) for k, v in dict(headers or {}).items()}
    payload = str(body or "").encode("utf-8") if body else None
    try:
        r, _ = await _tls_native.request_with_fallback(
            ctx,
            m, u, headers=send_headers, content=payload,
            follow_redirects=bool(follow_redirects), timeout=float(timeout_s or 15))
    except PermissionError:
        raise
    except Exception as exc:  # noqa: BLE001 - adapter turns this into evidence
        raise RuntimeError(
            f"HTTP {m} {u[:120]} 失败：{type(exc).__name__}: {str(exc)[:200]}") from exc

    text = str(getattr(r, "text", "") or "")
    status = int(getattr(r, "status_code", 0) or 0)
    return {
        "status": status,
        "url": str(getattr(r, "url", "") or u),
        "body": text[:max(256, int(max_chars or 60000))],
        "length": len(text),
        "truncated": len(text) > max(256, int(max_chars or 60000)),
    }


# --------------------------------------------------------------------------- #
# graph_walk: relation-graph BFS over real JSON endpoints
# --------------------------------------------------------------------------- #
_GRAPH_REF_KEYS = ("ref", "node", "target", "id", "url", "href", "path", "key", "value")
_GRAPH_EDGE_KEYS = ("edge", "rel", "relation", "label", "kind", "type")
_GRAPH_REL_KEYS = (
    "edges", "links", "relations", "relationships", "neighbors", "neighbours",
    "related", "refs", "references", "children", "nodes", "results", "items",
    "members", "users", "data", "list", "records", "entries", "next", "next_url",
    "nextUrl", "parent", "owner",
)
_GRAPH_SKIP_KEYS = frozenset({
    "id", "name", "title", "description", "status", "type", "kind", "message",
    "error", "errors", "code", "success", "ok", "total", "count", "page", "size",
    "limit", "offset", "token", "key", "value", "detail", "timestamp", "created_at",
    "updated_at",
})


def _graph_url(ref: Any, url_template: str) -> str:
    text = str(ref)
    tpl = str(url_template or "").strip()
    if not tpl:
        return text
    if "{ref}" in tpl:
        return tpl.replace("{ref}", text)
    return tpl.rstrip("/") + "/" + text.lstrip("/")


def _graph_ref_of(mapping: Any) -> str | None:
    if not isinstance(mapping, dict):
        return None
    for key in _GRAPH_REF_KEYS:
        value = mapping.get(key)
        if value is None or isinstance(value, bool) or value == "":
            continue
        if isinstance(value, (str, int, float)):
            text = str(value).strip()
            if text and len(text) <= 500:
                return text
    return None


def _graph_edge_of(mapping: dict[str, Any], fallback: str) -> str:
    for key in _GRAPH_EDGE_KEYS:
        value = mapping.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()[:60]
    return fallback[:60]


def _graph_entries_from_list(items: Any, label: str, depth: int = 0) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    if depth > 3 or not isinstance(items, (list, tuple)):
        return out
    for item in items:
        if isinstance(item, dict):
            ref = _graph_ref_of(item)
            if ref is not None:
                out.append({"edge": _graph_edge_of(item, label), "ref": ref})
            else:
                out.extend(_graph_entries_from_mapping(item, label, depth + 1))
        elif isinstance(item, (str, int, float)) and not isinstance(item, bool):
            text = str(item).strip()
            if text:
                out.append({"edge": label[:60], "ref": text})
    return out


def _graph_entries_from_mapping(node: Any, label: str, depth: int = 0) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    if depth > 3 or not isinstance(node, dict):
        return out
    ref = _graph_ref_of(node)
    has_edge = any(key in node for key in _GRAPH_EDGE_KEYS)
    children = [v for k, v in node.items()
                if k not in _GRAPH_REF_KEYS and k not in _GRAPH_EDGE_KEYS
                and k not in ("name", "title", "description")
                and isinstance(v, (dict, list, tuple))]
    if ref is not None and (has_edge or not children):
        out.append({"edge": _graph_edge_of(node, label), "ref": ref})
        if not children:
            return out
    for key, value in node.items():
        if key in _GRAPH_REF_KEYS or key in _GRAPH_EDGE_KEYS:
            continue
        if isinstance(value, dict):
            out.extend(_graph_entries_from_mapping(value, str(key), depth + 1))
        elif isinstance(value, (list, tuple)):
            out.extend(_graph_entries_from_list(value, str(key), depth + 1))
        elif key in ("next", "next_url", "nextUrl", "href", "link") \
                and isinstance(value, str) and value.strip():
            out.append({"edge": str(key)[:60], "ref": value.strip()})
    return out


def _graph_next_refs(data: Any, next_key: str) -> list[dict[str, str]]:
    """Extract neighbour/edge entries from a fetched node without id guessing.

    ``next_key`` pins a top-level field (most predictable).  Otherwise only
    relation-like containers and objects that expose a ref key are followed;
    scalar metadata (``name``/``status``/... ) is ignored.
    """
    key = str(next_key or "").strip()
    if isinstance(data, dict):
        if key:
            if key not in data:
                return []
            value = data[key]
            if isinstance(value, dict):
                return _graph_entries_from_mapping(value, key, 0)[:128]
            if isinstance(value, (list, tuple)):
                return _graph_entries_from_list(value, key, 0)[:128]
            if isinstance(value, (str, int, float)) and not isinstance(value, bool):
                return [{"edge": key[:60], "ref": str(value).strip()}] if str(value).strip() else []
            return []
        out: list[dict[str, str]] = []
        for name, value in data.items():
            if name in _GRAPH_SKIP_KEYS:
                continue
            if name in _GRAPH_REL_KEYS:
                if isinstance(value, dict):
                    out.extend(_graph_entries_from_mapping(value, name, 0))
                elif isinstance(value, (list, tuple)):
                    out.extend(_graph_entries_from_list(value, name, 0))
                elif isinstance(value, str) and value.strip():
                    out.append({"edge": name[:60], "ref": value.strip()})
            elif isinstance(value, list) and any(
                    isinstance(item, dict) and _graph_ref_of(item) is not None
                    for item in value[:8]):
                out.extend(_graph_entries_from_list(value, name, 0))
            elif isinstance(value, dict) and _graph_ref_of(value) is not None:
                out.extend(_graph_entries_from_mapping(value, name, 0))
        return out[:128]
    if isinstance(data, (list, tuple)):
        return _graph_entries_from_list(data, "item", 0)[:128]
    return []


async def graph_walk(
    ctx: Any,
    starts: list[str] | None = None,
    url_template: str = "",
    next_key: str = "",
    headers: dict[str, str] | None = None,
    max_depth: int = 2,
    max_nodes: int = 12,
    max_edges: int = 48,
    max_errors: int = 4,
    max_seconds: float = 20.0,
    timeout_s: int = 15,
    follow_redirects: bool = True,
    evidence_max_chars: int = 400,
) -> str:
    """BFS over an injected relation graph; see the tool description for contract."""
    try:
        refs = [str(item).strip() for item in (starts or []) if str(item or "").strip()]
        if not refs:
            return "ERROR: 需要 starts（起始 ref 列表：已观察到的 id/URL，不要猜）"
        hdrs = {str(k): str(v) for k, v in dict(headers or {}).items()}
        started = time.perf_counter()

        async def _fetch(ref: Any) -> Any:
            url = _graph_url(ref, url_template)
            resp = await _http_call(
                ctx, "GET", url, headers=hdrs, timeout_s=timeout_s,
                follow_redirects=follow_redirects, max_chars=200000)
            status = int(resp["status"])
            body = str(resp["body"])
            if status >= 400:
                raise ValueError(f"HTTP {status} {url[:140]}：{body[:120]}")
            try:
                return json.loads(body)
            except Exception as exc:  # noqa: BLE001
                raise ValueError(
                    f"响应不是 JSON（HTTP {status}，{len(body)} 字符）：{body[:100]}") from exc

        def _next(data: Any, _ref: Any) -> list[dict[str, str]]:
            return _graph_next_refs(data, next_key)

        adapter = _ca.GraphTraversalAdapter(
            _fetch, _next, max_depth=max_depth, max_nodes=max_nodes,
            max_edges=max_edges, max_errors=max_errors, max_seconds=max_seconds,
            evidence_max_chars=evidence_max_chars)
        result = await adapter.run(refs)
        nodes = [{
            "ref": node.ref, "depth": node.depth, "parent": node.parent,
            "edge": node.edge, "ok": node.ok, "error": node.error,
            "data": _compact(node.data, evidence_max_chars),
        } for node in result.nodes]
        summary = (
            f"关系图遍历：{len(result.fetched)}/{len(result.visited)} 个节点成功取到 JSON，"
            f"记录 {len(result.edges)} 条边；stop_reason={result.stop_reason}，"
            f"complete={result.complete}，深度={result.max_depth_reached}")
        output = GraphWalkOutput(
            ok=bool(result.ok), complete=bool(result.complete),
            stop_reason=str(result.stop_reason), summary=summary,
            evidence=[dict(item) for item in result.evidence],
            errors=[str(item) for item in result.errors],
            elapsed_ms=int(result.elapsed_ms or (time.perf_counter() - started) * 1000),
            starts=list(result.starts), visited=list(result.visited),
            fetched=list(result.fetched), frontier=list(result.frontier),
            edges=[edge.as_dict() for edge in result.edges], nodes=nodes,
            limits=dict(result.limits or {}),
            max_depth_reached=int(result.max_depth_reached or 0))
        return _dump(output)
    except Exception as exc:  # noqa: BLE001 - worker-facing contract
        return f"ERROR: graph_walk 执行失败：{type(exc).__name__}: {str(exc)[:240]}"


# --------------------------------------------------------------------------- #
# template_probe: arithmetic-fingerprint template evaluation probes
# --------------------------------------------------------------------------- #
def _append_query(url: str, name: str, value: str) -> str:
    """Append ``name=value`` (value already encoded per context.encoding)."""
    parts = urlsplit(url)
    query = parts.query
    extra = f"{name}={value}"
    query = f"{query}&{extra}" if query else extra
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))


def _template_contexts(
    contexts: list[dict[str, Any]] | None,
    url: str,
    param: str,
    template: str,
    encoding: str,
    method: str,
    headers: dict[str, str] | None,
    body: str,
    default_url: str,
) -> list[dict[str, Any]]:
    raw = [dict(item) for item in (contexts or []) if isinstance(item, dict)]
    if contexts and not raw:
        raise ValueError("contexts 必须是对象数组")
    if not raw:
        if not str(default_url or "").strip():
            raise ValueError("需要 contexts 或 url")
        raw = [{
            "id": str(param or "ctx-1"), "template": str(template or "{payload}"),
            "url": str(default_url), "method": str(method or "GET"),
            "headers": dict(headers or {}), "body": str(body or ""),
            **({"param": str(param)} if param else {}),
            **({"encoding": str(encoding)} if encoding else {}),
        }]
    built: list[dict[str, Any]] = []
    for index, item in enumerate(raw):
        cid = str(item.get("id") or item.get("context_id") or item.get("name")
                  or f"ctx-{index + 1}")
        if not item.get("template") and not item.get("prefix") and not item.get("suffix"):
            item["template"] = "{payload}"
        if not item.get("url"):
            item["url"] = str(default_url or "")
        if not item.get("method"):
            item["method"] = str(method or "GET")
        merged_headers = {**(headers or {}), **dict(item.get("headers") or {})}
        if merged_headers:
            item["headers"] = merged_headers
        if not item.get("body") and body:
            item["body"] = str(body)
        if not item.get("encoding"):
            item["encoding"] = str(encoding or "raw").strip().lower() or "raw"
        route_url = str(item.get("url") or "")
        if not item.get("param") and "{payload}" not in route_url \
                and "{payload}" not in str(item.get("body") or ""):
            raise ValueError(
                f"context {cid!r} 没有可注入 payload 的位置：url/body 需含 {{payload}}，或给 param")
        item["id"] = cid
        built.append(item)
    return built


async def template_probe(
    ctx: Any,
    contexts: list[dict[str, Any]] | None = None,
    url: str = "",
    param: str = "",
    template: str = "{payload}",
    encoding: str = "",
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: str = "",
    syntaxes: list[str] | None = None,
    arithmetic: list[int] | None = None,
    max_probes: int = 16,
    stop_on_first: bool = True,
    concurrency: int = 1,
    timeout_s: int = 15,
    follow_redirects: bool = False,
    evidence_max_chars: int = 400,
) -> str:
    """Generate/evaluate template probes through real HTTP; see tool description."""
    try:
        default_url = str(url or "").strip()
        built = _template_contexts(
            contexts, url, param, template, encoding, method, headers, body, default_url)
        default_headers = {str(k): str(v) for k, v in dict(headers or {}).items()}
        started = time.perf_counter()

        async def _send(probe: Any) -> dict[str, Any]:
            meta = dict(probe.context or {})
            raw_url = str(meta.get("url") or "")
            body_tpl = str(meta.get("body") or "")
            payload = str(probe.payload)
            if "{payload}" in raw_url:
                target_url = raw_url.replace("{payload}", payload)
            else:
                target_url = raw_url
            param_name = str(meta.get("param") or "").strip()
            if "{payload}" not in raw_url and param_name:
                target_url = _append_query(target_url, param_name, payload)
            if not target_url.startswith(("http://", "https://")):
                base = default_url if default_url.startswith(("http://", "https://")) \
                    and "{payload}" not in default_url else ""
                if base:
                    target_url = urljoin(base if base.endswith("/") else base + "/", target_url)
            if "{payload}" in body_tpl:
                send_body = body_tpl.replace("{payload}", payload)
            else:
                send_body = body_tpl
            hdrs = {**default_headers, **{str(k): str(v) for k, v in dict(meta.get("headers") or {}).items()}}
            req_method = str(meta.get("method") or method or "GET").upper()
            return await _http_call(
                ctx, req_method, target_url, headers=hdrs, body=send_body,
                timeout_s=timeout_s, follow_redirects=follow_redirects, max_chars=200000)

        adapter = _ca.TemplateProbeAdapter(
            built, syntaxes=syntaxes or None,
            arithmetic=arithmetic if arithmetic is not None else _ca.DEFAULT_TEMPLATE_ARITHMETIC,
            max_probes=max_probes, evidence_max_chars=evidence_max_chars)
        report = await adapter.run(
            _send, stop_on_first=bool(stop_on_first), concurrency=concurrency,
            evidence_max_chars=evidence_max_chars)

        results: list[dict[str, Any]] = []
        for item in report.results:
            ev = item.evaluation
            results.append({
                "probe_id": item.probe.id, "context_id": item.probe.context_id,
                "syntax": item.probe.syntax, "expression": item.probe.expression,
                "expected": item.probe.expected, "payload": item.probe.payload,
                "encoding": item.probe.encoding, "verdict": ev.verdict,
                "evaluated": bool(ev.evaluated), "reflected": bool(ev.reflected),
                "ambiguous": bool(ev.ambiguous), "expected_hits": int(ev.expected_hits or 0),
                "literal_hits": int(ev.literal_hits or 0), "snippet": ev.snippet,
                "reason": ev.reason, "error": item.error,
                "elapsed_ms": int(item.elapsed_ms or 0),
            })
        summary = (
            f"模板探测：生成 {report.probes_generated} 个探针，evaluated={list(report.evaluated)}，"
            f"reflected={list(report.reflected)}，ambiguous={list(report.ambiguous)}；"
            f"stop_reason={report.stop_reason}")
        output = TemplateProbeOutput(
            ok=bool(report.ok), stop_reason=str(report.stop_reason), summary=summary,
            evidence=[dict(item) for item in report.evidence],
            errors=[str(item) for item in report.errors],
            elapsed_ms=int(report.elapsed_ms or (time.perf_counter() - started) * 1000),
            probes_generated=int(report.probes_generated or 0),
            evaluated=list(report.evaluated), ambiguous=list(report.ambiguous),
            reflected=list(report.reflected), results=results)
        return _dump(output)
    except Exception as exc:  # noqa: BLE001 - worker-facing contract
        return f"ERROR: template_probe 执行失败：{type(exc).__name__}: {str(exc)[:240]}"


# --------------------------------------------------------------------------- #
# race_experiment: bounded concurrent state-change experiment
# --------------------------------------------------------------------------- #
async def race_experiment(
    ctx: Any,
    url: str = "",
    method: str = "POST",
    headers: dict[str, str] | None = None,
    body: str = "",
    requests: int = 4,
    concurrency: int = 3,
    per_attempt: list[dict[str, Any]] | None = None,
    scope: list[str] | None = None,
    expected_successes: int = -1,
    confirm_high_impact: bool = False,
    rate_per_second: float = 2.0,
    timeout_s: int = 10,
    max_wait_s: float = 5.0,
    stop_on_status: list[int] | None = None,
    follow_redirects: bool = False,
    evidence_max_chars: int = 600,
) -> str:
    """Run a bounded race experiment through ProbeGate + ConcurrencyAdapter."""
    try:
        target_url = str(url or "").strip()
        if not target_url:
            return "ERROR: 需要 url（要并发/重放的状态变更入口）"
        verb = str(method or "POST").upper()
        if verb not in ("POST", "PUT", "PATCH", "DELETE"):
            return "ERROR: 参数 method 只支持状态变更方法 POST/PUT/PATCH/DELETE（读接口不需要竞态实验）"
        try:
            n = max(2, min(16, int(requests or 4)))
            conc = max(2, min(8, int(concurrency or 3), n))
            exp_success = int(expected_successes)
        except (TypeError, ValueError):
            return "ERROR: 参数 requests/concurrency/expected_successes 必须是整数"

        from qsight.core import safety as _safety

        if await _safety.is_read_only(ctx.store, ctx.task_id):
            return ("ERROR: [只读安全模式] race_experiment 会并发发送状态变更请求，当前任务仅允许只读；"
                    "请先解除只读模式或改用 GET 对照")

        common_headers = {str(k): str(v) for k, v in dict(headers or {}).items()}
        overrides = [dict(item) for item in (per_attempt or []) if isinstance(item, dict)]
        scope_entries = [str(item).strip() for item in (scope or []) if str(item or "").strip()]
        if not scope_entries:
            scope_entries = [target_url]
        stop_statuses = tuple(int(item) for item in (stop_on_status or [401, 403, 429]))
        started = time.perf_counter()

        policy = _bl.RaceProbePolicy(
            max_concurrency=conc, max_requests=n, max_total_requests=n,
            rate_per_second=rate_per_second, burst=n, timeout_s=timeout_s, max_probes=1)
        rate_limit = _bl.ProbeRateLimit(
            max_concurrency=conc, requests=n, burst=n,
            requests_per_second=float(rate_per_second), timeout_s=float(timeout_s),
            stop_on_status=stop_statuses)
        probe = _bl.RaceProbe(
            id="race-1", workflow="capability_tool", transition_id="race_experiment",
            action="race_experiment", kind="concurrent_submit", method=verb,
            endpoint=target_url, concurrency=conc, requests_total=n,
            request_template={"method": verb, "url": target_url,
                              "body": str(body or ""), "headers": common_headers},
            rate_limit=rate_limit, scope=tuple(scope_entries), scope_ok=True,
            ready_to_execute=True, requires_confirmation=True, high_impact=True,
            invariant=(f"2xx successes <= {exp_success}" if exp_success >= 0
                       else "observational only (expected_successes=-1)"),
            oracle="count 2xx responses across concurrent attempts",
            baseline_note="Fill IDs/idempotency keys from a verified single-request baseline; "
                          "placeholders must not be guessed.")
        plan = _bl.RaceProbePlan(
            probes=(probe,), policy=policy, scope=tuple(scope_entries),
            total_requests=n, max_concurrency=conc,
            notes=("capability tool: one explicit probe; gate enforces scope/confirmation/budget/rate",))

        async def _request_builder(probe_obj: Any, index: int) -> dict[str, Any]:
            request = {"method": verb, "url": target_url, "body": str(body or ""),
                       "headers": dict(common_headers)}
            if index < len(overrides):
                extra = overrides[index]
                if extra.get("method"):
                    override_method = str(extra["method"]).upper()
                    if override_method not in ("POST", "PUT", "PATCH", "DELETE"):
                        raise ValueError(
                            f"attempt {index} 的 method 只允许状态变更方法 POST/PUT/PATCH/DELETE")
                    request["method"] = override_method
                if extra.get("url"):
                    request["url"] = str(extra["url"])
                if "body" in extra:
                    request["body"] = str(extra.get("body") or "")
                if isinstance(extra.get("headers"), dict):
                    request["headers"] = {**common_headers,
                                          **{str(k): str(v) for k, v in extra["headers"].items()}}
            if not _bl.in_scope(str(request["url"]), scope_entries):
                raise ValueError(
                    f"attempt {index} 的 url 不在本次 scope 内：{str(request['url'])[:120]}")
            return request

        async def _transport(request: Any, probe_obj: Any, index: int) -> dict[str, Any]:
            return await _http_call(
                ctx, str(request.get("method") or verb),
                str(request.get("url") or target_url),
                headers=dict(request.get("headers") or {}),
                body=str(request.get("body") or ""),
                timeout_s=timeout_s, follow_redirects=follow_redirects, max_chars=4000)

        async def _evaluator(probe_obj: Any, attempts: Any) -> dict[str, Any]:
            statuses: list[int] = []
            for attempt in attempts:
                if attempt.skipped or not attempt.ok:
                    continue
                if attempt.status is not None:
                    statuses.append(int(attempt.status))
            successes = sum(1 for status in statuses if 200 <= status < 300)
            distribution: dict[str, int] = {}
            for status in statuses:
                distribution[str(status)] = distribution.get(str(status), 0) + 1
            payload: dict[str, Any] = {
                "successes": successes, "expected_successes": exp_success,
                "status_counts": distribution, "violated": False,
                "notes": ("expected_successes=-1：只记录观察，不下违约结论" if exp_success < 0
                          else f"2xx={successes}, expected_successes={exp_success}"),
            }
            if exp_success >= 0:
                payload["violated"] = successes > exp_success
            return payload

        adapter = _ca.ConcurrencyAdapter(
            policy=policy, scope=scope_entries, confirm_high_impact=bool(confirm_high_impact),
            max_gate_wait_s=max_wait_s, evidence_max_chars=evidence_max_chars)
        result = await adapter.run(
            plan, _transport, request_builder=_request_builder, evaluator=_evaluator,
            max_wait_s=max_wait_s, evidence_max_chars=evidence_max_chars)

        gate_info = ((result.results[0].gate if result.results else {}) or {})
        summary = (
            f"竞态实验：{result.executed_requests}/{n} 个请求已发送（并发上限 {conc}，"
            f"成功返回 {result.succeeded_requests}），violated={list(result.violations)}；"
            f"stop_reason={result.stop_reason}"
            + (f"；gate={gate_info.get('reason')}" if gate_info.get("reason") else ""))
        output = RaceExperimentOutput(
            ok=bool(result.ok), stop_reason=str(result.stop_reason), summary=summary,
            evidence=[dict(item) for item in result.evidence],
            errors=[str(item) for item in result.errors],
            elapsed_ms=int(result.elapsed_ms or (time.perf_counter() - started) * 1000),
            scope=[str(item) for item in result.scope],
            policy=dict(result.policy or {}), plan=result.plan,
            results=[item.as_dict() for item in result.results],
            violations=[str(item) for item in result.violations],
            expected_successes=exp_success,
            executed_requests=int(result.executed_requests or 0),
            succeeded_requests=int(result.succeeded_requests or 0),
            skipped_requests=int(result.skipped_requests or 0),
            reserved_requests=int(result.reserved_requests or 0))
        return _dump(output)
    except Exception as exc:  # noqa: BLE001 - worker-facing contract
        return f"ERROR: race_experiment 执行失败：{type(exc).__name__}: {str(exc)[:240]}"


# --------------------------------------------------------------------------- #
# blind_extract: blind-oracle chunked extraction over HTTP probes
# --------------------------------------------------------------------------- #
_BLIND_MODES = ("time", "status", "length")


async def blind_extract(
    ctx: Any,
    target: str = "",
    url: str = "",
    method: str = "GET",
    headers: dict[str, str] | None = None,
    probe_template: str = "",
    mode: str = "",
    rule: Any = None,
    state: Any = None,
    session_id: str = "",
    strategy: str = "fixed-prefix",
    prefix: str = "",
    charset: str = "",
    target_file: str = "/flag",
    max_length: int = 80,
    expected_length: int = 0,
    stop_suffix: str = "",
    chunk_size: int = 16,
    max_total_candidates: int = 2000,
    max_chunks: int = 4,
    max_candidates: int = 0,
    concurrency: int = 1,
    timeout_s: int = 15,
    follow_redirects: bool = False,
    evidence_max_chars: int = 400,
) -> str:
    """Drive BlindExtractionAdapter with HTTP probes and an oracle_auto rule."""
    try:
        started = time.perf_counter()
        state_val = _truthy_mapping(state, "state")
        rule_val = _truthy_mapping(rule, "rule")
        if rule_val is None:
            # Convenience hand-off: if run_oracle(action="run"/"auto") already left a
            # stable oracle_auto record in the shared task memo, reuse its verdict/mode.
            try:
                from qsight.core import oracle_auto_runtime as _oar

                auto_state = _oar.get_auto_state(ctx) or {}
                verdict = auto_state.get("verdict") if isinstance(auto_state, dict) else None
                if auto_state.get("stable") and isinstance(verdict, dict):
                    rule_val = dict(verdict)
                    if not str(mode or "").strip():
                        mode = str(auto_state.get("mode") or verdict.get("mode") or mode or "")
            except Exception:  # noqa: BLE001 - fallback only
                rule_val = None
        if rule_val is None:
            return ("ERROR: 需要 rule（先 run_oracle 做正/负重复对照，把 stable verdict / "
                    "effective_rule 传入；或让 run_oracle(action='run') 留下 stable 的 oracle_auto "
                    "记录由本工具自动读取；blind_extract 不自己发明判据）")

        tgt = str(target or "").strip()
        if state_val is None and not tgt:
            tgt = str(url or "").strip() or str(getattr(ctx, "task_id", "") or "").strip()
        if state_val is None and not tgt:
            return "ERROR: 需要 target（oracle 目标标识/URL，用于 epoch 绑定）"
        if state_val is None:
            sess = (str(session_id or "").strip() or str(getattr(ctx, "session_id", "") or "").strip()
                    or str(getattr(ctx, "task_id", "") or "").strip() or "capability-tool")
            adapter = _ca.BlindExtractionAdapter(
                session_id=sess, target=tgt, strategy=strategy, prefix=prefix,
                charset=(charset or None), target_file=target_file,
                probe_template=probe_template, max_length=max_length,
                expected_length=expected_length, stop_suffix=stop_suffix,
                chunk_size=chunk_size, max_total_candidates=max_total_candidates,
                mode=str(mode or ""), rule=rule_val, concurrency=concurrency,
                max_chunks=max_chunks, max_candidates=(max_candidates or None),
                evidence_max_chars=evidence_max_chars)
        else:
            adapter = _ca.BlindExtractionAdapter(
                state=state_val, rule=rule_val, mode=str(mode or ""),
                concurrency=concurrency, max_chunks=max_chunks,
                max_candidates=(max_candidates or None),
                evidence_max_chars=evidence_max_chars)

        mode_eff = str(adapter.mode or mode or "").strip().lower()
        if mode_eff not in _BLIND_MODES:
            return ("ERROR: 参数 mode 仅支持 time/status/length 的 HTTP 盲提取（给 rule 或 mode）；"
                    "callback/file 型或 bash 探针请用 run_oracle(action=\"extract\")")
        template_eff = str(adapter.state.get("probe_template") or "").strip()
        if not template_eff:
            return ("ERROR: 需要 probe_template（含 {match}/{candidate}/{position} 占位符，"
                    "渲染后是完整 URL 或请求体；HTTP 盲提取必填）")
        base_url = str(url or "").strip()
        if not base_url and tgt.startswith(("http://", "https://")):
            base_url = tgt
        if not base_url and "http://" not in template_eff and "https://" not in template_eff:
            return "ERROR: 需要 url（或 target 为完整 URL / probe_template 渲染出完整 URL）"

        hdrs = {str(k): str(v) for k, v in dict(headers or {}).items()}
        verb = str(method or "GET").upper() or "GET"
        if verb not in _HTTP_METHODS:
            return f"ERROR: 不支持的 HTTP 方法：{verb!r}"

        async def _probe(candidate: Any, _chunk: Any) -> dict[str, Any]:
            raw = str(candidate.get("probe") or "").strip()
            if raw.startswith(("http://", "https://")):
                req_url, req_method, req_body = raw, verb, ""
            else:
                if not base_url:
                    raise ValueError("probe_template 渲染结果不是 URL，且未提供 url/target")
                req_url = base_url
                req_method = verb if verb != "GET" else "POST"
                req_body = raw
            t0 = time.perf_counter()
            resp = await _http_call(
                ctx, req_method, req_url, headers=hdrs, body=req_body,
                timeout_s=timeout_s, follow_redirects=follow_redirects, max_chars=20000)
            elapsed_s = round(max(0.0, time.perf_counter() - t0), 4)
            body_text = str(resp.get("body") or "")
            return {
                "status": int(resp.get("status") or 0),
                "length": int(resp.get("length") or len(body_text)),
                "content": body_text,
                "elapsed_s": elapsed_s,
                "elapsed_ms": round(elapsed_s * 1000.0, 1),
            }

        result = await adapter.run(
            _probe, epoch=adapter.epoch, concurrency=concurrency,
            max_chunks=max_chunks, max_candidates=(max_candidates or None),
            evidence_max_chars=evidence_max_chars)
        probe_errors = [str(item) for item in result.errors
                        if str(item).startswith(("probe[", "classify["))]
        ok = bool(result.ok) and not probe_errors
        summary = (
            f"盲提取：status={result.status}，stop_reason={result.stop_reason}，"
            f"本次 {result.chunks} chunks / {result.candidates_probed} candidates，"
            f"result={result.result!r}，mode={result.mode}"
            + (f"；probe错误 {len(probe_errors)} 条（该批可能已按 miss 推进，请核对 evidence）"
               if probe_errors else ""))
        output = BlindExtractOutput(
            ok=ok, complete=bool(result.complete), stop_reason=str(result.stop_reason),
            summary=summary, evidence=[dict(item) for item in result.evidence],
            errors=[str(item) for item in result.errors],
            elapsed_ms=int((time.perf_counter() - started) * 1000),
            status=str(result.status), result=str(result.result),
            value=str(result.result), prefix=str(result.prefix), epoch=str(result.epoch),
            strategy=str(result.strategy), mode=str(result.mode),
            chunks=int(result.chunks or 0),
            candidates_probed=int(result.candidates_probed or 0),
            chunk_log=[dict(item) for item in result.chunk_log],
            progress=dict(result.progress or {}), state=dict(result.state or {}))
        return _dump(output)
    except Exception as exc:  # noqa: BLE001 - worker-facing contract
        return f"ERROR: blind_extract 执行失败：{type(exc).__name__}: {str(exc)[:240]}"


# --------------------------------------------------------------------------- #
# registration
# --------------------------------------------------------------------------- #
_DESCRIPTIONS: dict[str, str] = {
    "graph_walk": (
        "**关系图遍历**（capability_adapters: graph-traversal）：从已观察到的 ref（id/URL）出发，"
        "按被取回 JSON 里的关系边做有界 BFS，记录 (source, edge, target) 边与每个节点原文证据；"
        "max_depth/max_nodes/max_edges/max_errors/max_seconds 全部硬限，不猜 id。适合对象关系越权/IDOR、"
        "多租户关联排查、递归引用图谱；用 next_key 指定关系字段最可控。每拉一个节点会真实出网 GET。"),
    "template_probe": (
        "**模板求值探测**（capability_adapters: template-probe）：按 context × 语法族"
        "（curly/dollar-brace/erb/hash-brace/star-brace）生成算术指纹探针（默认 137*211=28907），"
        "逐个发真实请求并判定 evaluated/reflected/ambiguous；命中即停。结果含 payload、响应片段与判定，"
        "是证据不是漏洞结论。适合 SSTI/模板注入/预览渲染点；每个探针一次出网，probes 数即请求数。"),
    "race_experiment": (
        "**竞态实验**（capability_adapters: ConcurrencyAdapter + ProbeGate）：对同一状态变更入口并发/"
        "重放 N 次（逐次可覆盖 body/headers/url），记录每次状态码、长度、请求/响应片段，并在 "
        "expected_successes>=0 时判定 2xx 是否超预期（violated）。Gate 强制范围/限流/总预算；"
        "并发写请求属高风险，必须显式 confirm_high_impact=true，否则不发请求；只读模式拒绝。"
        "适合优惠券重复核销、库存/余额超卖、幂等键失效；简单一次并发重放可先用 business_race。"),
    "blind_extract": (
        "**盲 oracle 分块提取**（capability_adapters: blind-extraction）：拿已验证的 mode（time/status/"
        "length）+ rule（run_oracle 的 stable verdict/effective_rule），按 chunk 对候选字符发 HTTP 探针，"
        "命中即推进前缀直到 complete/上限；每候选的请求、观察、命中都在 evidence，state 可续跑。"
        "必须先 run_oracle 做正/负重复对照，本工具不发明判据；回连/file 或 bash 型提取请用 "
        "run_oracle(action=\"extract\")。每个候选一次出网。"),
}

_READ_ONLY_TOOLS = frozenset({"graph_walk", "template_probe"})


def build_capability_tools(ctx: Any) -> list[BaseTool]:
    """Build the four worker-facing adapter tools bound to ``ctx``."""
    entries = (
        ("graph_walk", GraphWalkArgs, graph_walk),
        ("template_probe", TemplateProbeArgs, template_probe),
        ("race_experiment", RaceExperimentArgs, race_experiment),
        ("blind_extract", BlindExtractArgs, blind_extract),
    )
    out: list[BaseTool] = []
    for name, schema, fn in entries:
        async def _run(_fn: Any = fn, **kw: Any) -> Any:
            return await _fn(ctx, **kw)

        tool = StructuredTool.from_function(
            coroutine=_run, name=name, description=_DESCRIPTIONS[name], args_schema=schema)
        tool.metadata = {**(tool.metadata or {}), "read_only": name in _READ_ONLY_TOOLS}
        out.append(tool)
    return out


__all__ = [
    "TOOL_NAMES",
    "CapabilityToolOutput",
    "GraphWalkOutput",
    "TemplateProbeOutput",
    "RaceExperimentOutput",
    "BlindExtractOutput",
    "graph_walk",
    "template_probe",
    "race_experiment",
    "blind_extract",
    "build_capability_tools",
]
