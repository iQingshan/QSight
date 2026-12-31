"""Reusable generic capability adapters distilled from domain skill cards.

Domain skill cards (graph traversal, template probing, concurrent race probes,
blind oracle extraction) describe repeatable procedures, but historically they
were only Markdown guidance.  This module turns those procedures into small,
passive, target-independent adapters that a planner/worker can call directly.

Every adapter:

* is **generic** - no target names, hosts, secrets or challenge data live here;
* is **passive** - it never opens sockets or touches the database; all I/O is
  performed by injected sync/async callbacks supplied by the caller;
* is **bounded** - node/depth/edge/probe/chunk/request budgets are clamped to
  hard upper limits and every truncated run reports ``stop_reason``;
* **returns evidence** - request/response snapshots and decisions are collected
  in the result's ``evidence`` and are JSON-serialisable via ``as_dict()``.

Adapters
--------
``GraphTraversalAdapter``
    BFS over a relation graph.  The caller injects ``fetch_json(ref)`` and
    ``next_refs(node, ref)``; the adapter tracks visited refs, edge provenance
    ``(source, edge, target)`` and stops at depth/node/edge/error limits.

``TemplateProbeAdapter``
    Generates template-evaluation probes for caller-provided contexts (one
    probe per context x syntax family), then detects whether a response shows
    the arithmetic fingerprint evaluated (for example ``{{a*b}}`` -> product)
    instead of reflected literally.  An optional async ``send(probe)`` callback
    can execute the generated probes and collect evidence.

``ConcurrencyAdapter``
    Wraps :class:`qsight.core.business_logic.ProbeGate` /
    :class:`qsight.core.business_logic.RaceProbePlan`.  It plans race probes,
    admits them through the existing gate (scope, confirmation, rate/token
    bucket and total-request budget) and executes a caller-injected async
    ``transport(request, probe, index)`` with bounded per-probe concurrency,
    ``stop_on_status`` handling, optional ``evaluator``/``readback`` callbacks
    and per-attempt evidence.

``BlindExtractionAdapter``
    Wraps the epoch-bound chunk workflow in :mod:`qsight.core.oracle_auto`
    (``next_extraction_chunk`` / ``apply_extraction_chunk``).  A caller injects
    an async ``probe(candidate, chunk)`` returning observations; hits are
    classified by a caller classifier or by a stable oracle verdict/rule
    (``oracle_auto.observation_hit``), and the adapter advances the state
    machine until completion, exhaustion or a configured limit.

Callback contract
-----------------
Callbacks may be sync or async.  Extra positional arguments are passed only up
to the number of positional parameters the callback declares; ``*args``
callbacks and ``AsyncMock`` receive the full canonical signature.  Canonical
signatures are listed on each ``*Adapter`` class and in
:func:`build_planner_context`.

``build_planner_context()`` / ``suggest_adapters()`` / ``ADAPTER_REGISTRY``
provide an optional catalog so a planner can choose an adapter from task
signals without importing private helpers.

Specialist families
------------------
The three specialist adapters (``ai-app-assessment``, ``firmware-binary`` and
``raw-line-protocol`` from :mod:`qsight.core.specialist_adapters`) are wired
into the default ``ADAPTER_REGISTRY`` / ``ADAPTER_SPECS`` / ``ADAPTER_ALIASES``
at import time, so the catalog and signal routing see them without an explicit
``install_specialist_adapters()`` call.  The wiring is isolated behind
:func:`wire_specialist_adapters`: a failed optional import only drops the
specialist entries and never breaks the generic adapters.  The default
planner catalog stays bounded (no long specialist hint prose); pass ``hints=``
to :func:`build_planner_context` to get a bounded matched hint block.
"""

from __future__ import annotations

import asyncio
import copy
import html as _html
import inspect
import json
import re
import time
from collections import deque
from collections.abc import Callable, Iterable, Mapping
from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import quote as _url_quote

from qsight.core import business_logic as _bl
from qsight.core import oracle_auto as _oa

ADAPTER_VERSION = 1


# --------------------------------------------------------------------------- #
# shared helpers
# --------------------------------------------------------------------------- #
def _clamp_int(value: Any, low: int, high: int, default: int) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        number = default
    return max(low, min(high, number))


def _clamp_float(value: Any, low: float, high: float, default: float) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        number = default
    if number != number:  # NaN
        number = default
    return max(low, min(high, number))


def _positional_arity(fn: Any) -> int:
    """Number of positional parameters accepted by ``fn`` (-1 = accept all)."""
    try:
        signature = inspect.signature(fn)
    except (TypeError, ValueError):
        return -1
    count = 0
    for param in signature.parameters.values():
        if param.kind is inspect.Parameter.VAR_POSITIONAL:
            return -1
        if param.kind in (inspect.Parameter.POSITIONAL_ONLY,
                          inspect.Parameter.POSITIONAL_OR_KEYWORD):
            count += 1
    return count


async def _acall(fn: Callable[..., Any], args: tuple[Any, ...]) -> Any:
    """Call a sync/async callback with only as many positional args as it takes."""
    arity = _positional_arity(fn)
    call_args = args if arity < 0 else args[:arity]
    result = fn(*call_args)
    if inspect.isawaitable(result):
        result = await result
    return result


def _clip_text(value: Any, limit: int = 300) -> str:
    text = str(value if value is not None else "")
    if limit <= 0 or len(text) <= limit:
        return text
    return text[:limit] + f"...(+{len(text) - limit} chars)"


def _bounded_snapshot(value: Any, limit: int = 600) -> tuple[Any, bool]:
    """Return ``(json_safe_snapshot, truncated)`` with a hard character budget."""
    limit = max(64, int(limit))
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value).decode("utf-8", "replace")
    try:
        text = json.dumps(value, ensure_ascii=False, default=str)
    except (TypeError, ValueError, OverflowError):
        text = repr(value)
    if len(text) <= limit:
        try:
            return json.loads(text), False
        except (TypeError, ValueError):
            return text, False
    return text[:limit] + f"...(+{len(text) - limit} chars)", True


def _slug(value: Any, fallback: str = "item") -> str:
    text = re.sub(r"[^0-9A-Za-z_.\-\u4e00-\u9fff]+", "_", str(value or "")).strip("_")
    return (text or fallback)[:60]


def _scope_tuple(scope: Any) -> tuple[str, ...]:
    if scope is None:
        return ()
    if isinstance(scope, str):
        return tuple(item.strip() for item in scope.replace("\r", "\n").split("\n") if item.strip())
    try:
        return tuple(str(item).strip() for item in scope if str(item).strip())
    except TypeError:
        text = str(scope).strip()
        return (text,) if text else ()


# --------------------------------------------------------------------------- #
# GraphTraversalAdapter: BFS over injected fetch_json / next_refs
# --------------------------------------------------------------------------- #
GRAPH_MAX_DEPTH = 8
GRAPH_MAX_NODES = 512
GRAPH_MAX_EDGES = 4096
GRAPH_MAX_ERRORS = 32

_REF_KEYS = ("ref", "node", "target", "id", "url", "href", "path", "key", "value")
_EDGE_KEYS = ("edge", "rel", "relation", "label", "kind", "type", "name")
_CONTAINER_KEYS = ("edges", "items", "nodes", "results", "children", "neighbors",
                   "related", "refs")


@dataclass(frozen=True)
class GraphEdge:
    """One traversed relation edge; ``source``/``edge``/``target`` is the evidence."""

    source: Any
    edge: str
    target: Any
    depth: int = 0
    target_new: bool = False
    enqueued: bool = False

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class GraphNode:
    """One visited ref, its fetched JSON (if any) and provenance."""

    ref: Any
    depth: int
    data: Any = None
    parent: Any = None
    edge: str = ""
    ok: bool = True
    error: str = ""

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class GraphTraversalResult:
    ok: bool
    complete: bool
    stop_reason: str
    starts: tuple[Any, ...] = ()
    visited: tuple[Any, ...] = ()
    fetched: tuple[Any, ...] = ()
    frontier: tuple[Any, ...] = ()
    nodes: tuple[GraphNode, ...] = ()
    edges: tuple[GraphEdge, ...] = ()
    evidence: tuple[dict[str, Any], ...] = ()
    errors: tuple[str, ...] = ()
    max_depth_reached: int = 0
    limits: dict[str, Any] = field(default_factory=dict)
    elapsed_ms: int = 0

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def _first_present(mapping: Mapping[str, Any], keys: Iterable[str]) -> tuple[Any, str]:
    for key in keys:
        if key in mapping and mapping[key] not in (None, ""):
            return mapping[key], key
    return None, ""


def _has_ref_key(mapping: Mapping[str, Any]) -> bool:
    return any(key in mapping and mapping[key] not in (None, "") for key in _REF_KEYS)


def _looks_like_entry(mapping: Mapping[str, Any]) -> bool:
    """True when a mapping is one ref/edge entry, not a ``{edge: refs}`` map.

    ``{"ref": "n1"}``, ``{"id": "n1", "rel": "owner"}`` and
    ``{"ref": "n1", "label": "user", "tags": [...]}`` are entries; a mapping
    with a ref-like key plus another key holding a collection of neighbours
    (``{"ref": "n1", "friend": ["n2"]}``) is treated as an edge-label map so
    the common ``ref``/``id`` edge labels are not swallowed.
    """
    if not _has_ref_key(mapping):
        return False
    if any(key in mapping for key in _EDGE_KEYS):
        return True
    raw_ref, _ = _first_present(mapping, _REF_KEYS)
    if isinstance(raw_ref, (list, set, frozenset)):
        return False
    for key, value in mapping.items():
        if key in _REF_KEYS or key in _CONTAINER_KEYS or key in _EDGE_KEYS:
            continue
        if isinstance(value, (list, tuple, set, frozenset)):
            return False
    return True


def _coerce_ref(value: Any) -> tuple[Any, str]:
    """Normalise a neighbour reference into a hashable ref (or describe why not)."""
    if isinstance(value, Mapping):
        raw, _ = _first_present(value, _REF_KEYS)
        if raw is None:
            return None, "mapping has no ref-like key"
        return _coerce_ref(raw)
    if value is None or isinstance(value, bool):
        return None, "empty or boolean ref"
    if isinstance(value, (str, int, float)):
        if isinstance(value, str):
            text = value.strip()
            if not text:
                return None, "empty ref string"
            return text, ""
        if isinstance(value, float) and (value != value or value in (float("inf"), float("-inf"))):
            return None, "non-finite float ref"
        return value, ""
    if isinstance(value, (bytes, bytearray)):
        text = bytes(value).decode("utf-8", "replace").strip()
        if not text:
            return None, "empty bytes ref"
        return text, ""
    if isinstance(value, tuple):
        try:
            hash(value)
        except TypeError:
            return None, "unhashable tuple ref"
        return value, ""
    return None, f"unsupported ref type {type(value).__name__}"


def _iter_neighbor_entries(raw: Any) -> Iterable[Any]:
    """Yield neighbour entry descriptors from flexible ``next_refs`` return shapes.

    Accepted shapes: a single ref, ``{"ref": ..., "edge": ...}``, a list of
    those, ``{edge_label: ref_or_refs}``, or a mapping/list container under
    ``edges`` / ``items`` / ``nodes`` / ``results`` / ``children`` /
    ``neighbors`` / ``related`` / ``refs``.
    """
    if raw is None:
        return
    if isinstance(raw, Mapping):
        if _looks_like_entry(raw):
            yield raw
            return
        expanded: list[Any] = []
        found_container = False
        for key in _CONTAINER_KEYS:
            value = raw.get(key)
            if isinstance(value, (list, tuple, set, frozenset)):
                found_container = True
                for item in value:
                    if isinstance(item, Mapping):
                        expanded.append({**item,
                                         "edge": item.get("edge") or item.get("rel") or str(key)})
                    elif isinstance(item, (list, tuple, set, frozenset)):
                        for sub in item:
                            if isinstance(sub, Mapping):
                                expanded.append({**sub,
                                                 "edge": sub.get("edge") or sub.get("rel") or str(key)})
                            else:
                                expanded.append({"edge": str(key), "ref": sub})
                    else:
                        expanded.append({"edge": str(key), "ref": item})
                if len(raw) == 1:
                    break
            elif isinstance(value, Mapping):
                found_container = True
                for item in _iter_neighbor_entries(value):
                    if isinstance(item, Mapping) and any(
                            item.get(edge_key) for edge_key in _EDGE_KEYS):
                        expanded.append(item)
                    elif isinstance(item, Mapping) and _has_ref_key(item):
                        expanded.append({**item, "edge": str(key)})
                    else:
                        expanded.append({"edge": str(key), "ref": item})
                if len(raw) == 1:
                    break
        if found_container:
            for key, value in raw.items():
                if key in _CONTAINER_KEYS or key in _EDGE_KEYS or key in _REF_KEYS:
                    continue
                if isinstance(value, Mapping):
                    expanded.append({**value,
                                     "edge": value.get("edge") or value.get("rel") or str(key)})
                elif isinstance(value, (list, tuple, set, frozenset)):
                    for item in value:
                        if isinstance(item, Mapping):
                            expanded.append({**item,
                                             "edge": item.get("edge") or item.get("rel") or str(key)})
                        else:
                            expanded.append({"edge": str(key), "ref": item})
                elif value not in (None, ""):
                    expanded.append({"edge": str(key), "ref": value})
            yield from expanded
            return
        for key, value in raw.items():
            if isinstance(value, Mapping):
                yield {**value, "edge": value.get("edge") or value.get("rel") or str(key)}
            elif isinstance(value, (list, tuple, set, frozenset)):
                for item in value:
                    if isinstance(item, Mapping):
                        yield {**item, "edge": item.get("edge") or item.get("rel") or str(key)}
                    else:
                        yield {"edge": str(key), "ref": item}
            elif value is not None and value != "":
                yield {"edge": str(key), "ref": value}
        return
    if isinstance(raw, (str, bytes, bytearray)):
        yield raw
        return
    if isinstance(raw, Iterable):
        for item in raw:
            yield from _iter_neighbor_entries(item)
        return
    yield raw


def _edge_entry(item: Any) -> tuple[str, Any, str]:
    """Turn one neighbour entry into ``(edge_label, raw_ref_value, error)``."""
    if isinstance(item, Mapping):
        if not _looks_like_entry(item):
            return "", None, "mapping entry has no ref/id/node/target/url key"
        raw_ref, _ = _first_present(item, _REF_KEYS)
        label, _ = _first_present(item, _EDGE_KEYS)
        return (str(label)[:80] if label is not None else ""), raw_ref, ""
    return "", item, ""


class GraphTraversalAdapter:
    """Bounded BFS over an injected async ``fetch_json`` / ``next_refs`` pair.

    Canonical callbacks::

        async def fetch_json(ref) -> JSON value
        async def next_refs(node, ref) -> iterable of refs and/or edge entries

    ``next_refs`` may return plain refs (``"node-b"``), mappings with
    ``ref``/``id``/``node``/``target``/``url`` plus an optional
    ``edge``/``rel``/``relation``/``label``/``kind``/``type``, an iterable of
    either, or a mapping of ``{edge_label: ref_or_refs}``.  ``fetch_json``
    errors and ``next_refs`` errors are captured as evidence and do not abort
    the traversal unless ``max_errors`` is reached.

    Stop reasons: ``exhausted`` (clean traversal, frontier empty below the
    depth bound; only then is ``complete`` true), ``exhausted_with_errors``,
    ``fetch_failed``, ``max_depth``, ``max_nodes``, ``max_edges``,
    ``max_errors``, ``time_budget`` or ``no_starts``.
    """

    def __init__(self, fetch_json: Callable[..., Any] | None = None,
                 next_refs: Callable[..., Any] | None = None, *,
                 max_depth: int = 2, max_nodes: int = 32, max_edges: int = 128,
                 max_errors: int = 6, max_seconds: float = 60.0,
                 evidence_max_chars: int = 400) -> None:
        self.fetch_json = fetch_json
        self.next_refs = next_refs
        self.max_depth = _clamp_int(max_depth, 0, GRAPH_MAX_DEPTH, 2)
        self.max_nodes = _clamp_int(max_nodes, 1, GRAPH_MAX_NODES, 32)
        self.max_edges = _clamp_int(max_edges, 1, GRAPH_MAX_EDGES, 128)
        self.max_errors = _clamp_int(max_errors, 1, GRAPH_MAX_ERRORS, 6)
        self.max_seconds = _clamp_float(max_seconds, 1.0, 300.0, 60.0)
        self.evidence_max_chars = _clamp_int(evidence_max_chars, 64, 4000, 400)

    async def run(self, starts: Any, *, fetch_json: Callable[..., Any] | None = None,
                  next_refs: Callable[..., Any] | None = None,
                  max_depth: int | None = None, max_nodes: int | None = None,
                  max_edges: int | None = None, max_errors: int | None = None,
                  max_seconds: float | None = None,
                  evidence_max_chars: int | None = None) -> GraphTraversalResult:
        fetch = fetch_json if fetch_json is not None else self.fetch_json
        nxt = next_refs if next_refs is not None else self.next_refs
        if not callable(fetch):
            raise ValueError("GraphTraversalAdapter requires a callable fetch_json(ref)")
        if not callable(nxt):
            raise ValueError("GraphTraversalAdapter requires a callable next_refs(node, ref)")

        depth_limit = (self.max_depth if max_depth is None
                       else _clamp_int(max_depth, 0, GRAPH_MAX_DEPTH, self.max_depth))
        node_limit = (self.max_nodes if max_nodes is None
                      else _clamp_int(max_nodes, 1, GRAPH_MAX_NODES, self.max_nodes))
        edge_limit = (self.max_edges if max_edges is None
                      else _clamp_int(max_edges, 1, GRAPH_MAX_EDGES, self.max_edges))
        error_limit = (self.max_errors if max_errors is None
                       else _clamp_int(max_errors, 1, GRAPH_MAX_ERRORS, self.max_errors))
        second_limit = (self.max_seconds if max_seconds is None
                        else _clamp_float(max_seconds, 1.0, 300.0, self.max_seconds))
        ev_limit = (self.evidence_max_chars if evidence_max_chars is None
                    else _clamp_int(evidence_max_chars, 64, 4000, self.evidence_max_chars))
        limits = {"max_depth": depth_limit, "max_nodes": node_limit, "max_edges": edge_limit,
                  "max_errors": error_limit, "max_seconds": second_limit}
        started = time.monotonic()

        evidence: list[dict[str, Any]] = []
        errors: list[str] = []
        if starts is None:
            raw_starts: list[Any] = []
        elif isinstance(starts, Mapping):
            raw_starts = [starts]
        elif isinstance(starts, (str, bytes, bytearray)):
            raw_starts = [starts]
        elif isinstance(starts, Iterable):
            raw_starts = list(starts)
        else:
            raw_starts = [starts]

        start_refs: list[Any] = []
        for item in raw_starts:
            ref, why = _coerce_ref(item)
            if why:
                errors.append(f"invalid_start:{why}")
                evidence.append({"kind": "graph.invalid_start",
                                 "raw": _bounded_snapshot(item, ev_limit)[0], "error": why})
                continue
            if ref not in start_refs:
                start_refs.append(ref)

        if not start_refs:
            evidence.append({"kind": "graph.stop", "stop_reason": "no_starts", "complete": False})
            return GraphTraversalResult(
                ok=False, complete=False, stop_reason="no_starts", starts=(), visited=(),
                fetched=(), frontier=(), nodes=(), edges=(), evidence=tuple(evidence),
                errors=tuple(errors), max_depth_reached=0, limits=limits,
                elapsed_ms=int((time.monotonic() - started) * 1000))

        visited_order: list[Any] = []
        visited_set: set[Any] = set()
        frontier_extra: list[Any] = []
        queue: deque[tuple[Any, int, Any, str]] = deque()
        nodes: list[GraphNode] = []
        edges: list[GraphEdge] = []
        stop_reason = ""
        start_overflow = False

        for start in start_refs:
            if len(visited_order) >= node_limit:
                frontier_extra.append(start)
                start_overflow = True
                break
            visited_set.add(start)
            visited_order.append(start)
            queue.append((start, 0, None, ""))

        while queue and not stop_reason:
            if time.monotonic() - started > second_limit:
                stop_reason = "time_budget"
                break
            ref, depth, parent_ref, in_edge = queue.popleft()
            try:
                data = await _acall(fetch, (ref, depth))
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - evidence over crash
                message = f"fetch_error:{ref}:{type(exc).__name__}: {_clip_text(exc, 240)}"
                errors.append(message)
                nodes.append(GraphNode(ref=ref, depth=depth, parent=parent_ref, edge=in_edge,
                                       ok=False, error=_clip_text(message, 400)))
                evidence.append({"kind": "graph.fetch", "ref": ref, "depth": depth,
                                 "parent": parent_ref, "edge": in_edge, "ok": False,
                                 "error": _clip_text(message, 400)})
                if len(errors) >= error_limit:
                    stop_reason = "max_errors"
                continue

            preview, preview_truncated = _bounded_snapshot(data, ev_limit)
            nodes.append(GraphNode(ref=ref, depth=depth, data=data, parent=parent_ref,
                                   edge=in_edge, ok=True))
            evidence.append({"kind": "graph.fetch", "ref": ref, "depth": depth,
                             "parent": parent_ref, "edge": in_edge, "ok": True,
                             "data": preview, "truncated": preview_truncated})

            if depth >= depth_limit:
                continue

            try:
                raw_neighbors = await _acall(nxt, (data, ref))
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                message = f"next_refs_error:{ref}:{type(exc).__name__}: {_clip_text(exc, 240)}"
                errors.append(message)
                evidence.append({"kind": "graph.next_refs_error", "ref": ref, "depth": depth,
                                 "error": _clip_text(message, 400)})
                if len(errors) >= error_limit:
                    stop_reason = "max_errors"
                continue

            for entry in _iter_neighbor_entries(raw_neighbors):
                if len(edges) >= edge_limit:
                    stop_reason = "max_edges"
                    break
                label, raw_ref, entry_error = _edge_entry(entry)
                if entry_error:
                    errors.append(f"invalid_entry:{ref}:{entry_error}")
                    evidence.append({"kind": "graph.invalid_entry", "source": ref,
                                     "error": entry_error})
                    if len(errors) >= error_limit:
                        stop_reason = "max_errors"
                        break
                    continue
                target, ref_error = _coerce_ref(raw_ref)
                if ref_error:
                    errors.append(f"invalid_ref:{ref}:{ref_error}")
                    evidence.append({"kind": "graph.invalid_ref", "source": ref, "edge": label,
                                     "raw": _bounded_snapshot(raw_ref, ev_limit)[0],
                                     "error": ref_error})
                    if len(errors) >= error_limit:
                        stop_reason = "max_errors"
                        break
                    continue

                target_new = target not in visited_set
                enqueued = False
                if target_new:
                    if len(visited_order) >= node_limit:
                        frontier_extra.append(target)
                        edges.append(GraphEdge(source=ref, edge=label, target=target,
                                               depth=depth + 1, target_new=True, enqueued=False))
                        evidence.append({"kind": "graph.edge", "source": ref, "edge": label,
                                         "target": target, "depth": depth + 1,
                                         "target_new": True, "enqueued": False})
                        stop_reason = "max_nodes"
                        break
                    visited_set.add(target)
                    visited_order.append(target)
                    queue.append((target, depth + 1, ref, label))
                    enqueued = True
                edges.append(GraphEdge(source=ref, edge=label, target=target,
                                       depth=depth + 1, target_new=target_new, enqueued=enqueued))
                evidence.append({"kind": "graph.edge", "source": ref, "edge": label,
                                 "target": target, "depth": depth + 1,
                                 "target_new": target_new, "enqueued": enqueued})

        frontier: list[Any] = []
        for ref, _depth, _parent, _edge in queue:
            if ref not in frontier:
                frontier.append(ref)
        for ref in frontier_extra:
            if ref not in frontier:
                frontier.append(ref)

        max_depth_reached = max((node.depth for node in nodes), default=0)
        fetched = tuple(node.ref for node in nodes if node.ok)
        if not stop_reason:
            if start_overflow:
                stop_reason = "max_nodes"
            elif not fetched:
                stop_reason = "fetch_failed"
            elif max_depth_reached >= depth_limit:
                stop_reason = "max_depth"
            elif errors:
                stop_reason = "exhausted_with_errors"
            else:
                stop_reason = "exhausted"
        complete = stop_reason == "exhausted"
        evidence.append({"kind": "graph.stop", "stop_reason": stop_reason, "complete": complete,
                         "visited": len(visited_order), "fetched": len(fetched),
                         "edges": len(edges), "errors": len(errors)})
        return GraphTraversalResult(
            ok=bool(fetched), complete=complete, stop_reason=stop_reason,
            starts=tuple(start_refs), visited=tuple(visited_order), fetched=fetched,
            frontier=tuple(frontier), nodes=tuple(nodes), edges=tuple(edges),
            evidence=tuple(evidence), errors=tuple(errors),
            max_depth_reached=max_depth_reached, limits=limits,
            elapsed_ms=int((time.monotonic() - started) * 1000))

    async def traverse(self, starts: Any, **kwargs: Any) -> GraphTraversalResult:
        """Alias for :meth:`run`."""
        return await self.run(starts, **kwargs)


# --------------------------------------------------------------------------- #
# TemplateProbeAdapter: template-evaluation probes for provided contexts
# --------------------------------------------------------------------------- #
TEMPLATE_MAX_PROBES = 256
TEMPLATE_MAX_CONTEXTS = 64
TEMPLATE_MAX_SYNTAXES = 16
DEFAULT_TEMPLATE_ARITHMETIC = (137, 211)  # 137 * 211 = 28907 (unlikely to be accidental)

#: Syntax families: each template contains ``{expr}`` where the arithmetic
#: expression is substituted.  Names describe the syntax shape, not a target.
TEMPLATE_SYNTAXES: tuple[dict[str, str], ...] = (
    {"name": "curly", "template": "{{{expr}}}"},          # {{expr}}
    {"name": "dollar-brace", "template": "${expr}"},       # ${expr}
    {"name": "erb", "template": "<%= {expr} %>"},           # <%= expr %>
    {"name": "hash-brace", "template": "#{expr}"},         # #{expr}
    {"name": "star-brace", "template": "*{expr}"},         # *{expr}
)
_ENCODINGS = ("raw", "url", "html", "json")


@dataclass(frozen=True)
class TemplateEvaluation:
    """Result of checking one response for template evaluation."""

    evaluated: bool
    reflected: bool
    ambiguous: bool
    verdict: str
    expected: str
    literal: str
    expected_hits: int = 0
    literal_hits: int = 0
    snippet: str = ""
    reason: str = ""

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class TemplateProbe:
    """One generated template probe for a context x syntax pair."""

    id: str
    context_id: str
    syntax: str
    expression: str
    expected: str
    payload: str
    encoding: str = "raw"
    context: Mapping[str, Any] = field(default_factory=dict, compare=False, hash=False)

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class TemplateProbeResult:
    probe: TemplateProbe
    evaluation: TemplateEvaluation
    response: Any = None
    response_truncated: bool = False
    error: str = ""
    elapsed_ms: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "probe": self.probe.as_dict(),
            "evaluation": self.evaluation.as_dict(),
            "response": self.response,
            "response_truncated": self.response_truncated,
            "error": self.error,
            "elapsed_ms": self.elapsed_ms,
        }


@dataclass(frozen=True)
class TemplateProbeReport:
    """Outcome of :meth:`TemplateProbeAdapter.run` (``ok`` = at least one send returned)."""

    ok: bool
    stop_reason: str
    probes_generated: int = 0
    results: tuple[TemplateProbeResult, ...] = ()
    evidence: tuple[dict[str, Any], ...] = ()
    evaluated: tuple[str, ...] = ()
    ambiguous: tuple[str, ...] = ()
    reflected: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()
    elapsed_ms: int = 0

    def as_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["results"] = [item.as_dict() for item in self.results]
        payload["evidence"] = list(self.evidence)
        return payload


def _to_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", "replace")
    try:
        return json.dumps(value, ensure_ascii=False, default=str)
    except (TypeError, ValueError, OverflowError):
        return str(value)


def _response_text(response: Any) -> str:
    """Extract all textual response content (body, text, headers, ...)."""
    if response is None:
        return ""
    if isinstance(response, str):
        return response
    if isinstance(response, (bytes, bytearray)):
        return bytes(response).decode("utf-8", "replace")
    if isinstance(response, Mapping):
        parts: list[str] = []
        for key in ("body", "text", "content", "response_body", "data", "result",
                    "headers", "response"):
            if key in response and response[key] is not None:
                text = _to_text(response[key])
                if text:
                    parts.append(text)
        if parts:
            return "\n".join(parts)
        return _to_text(response)
    return _to_text(response)


def _snippet_around(text: str, needle: str, width: int = 120) -> str:
    if not text:
        return ""
    if not needle:
        return _clip_text(text, width)
    index = text.find(needle)
    if index < 0:
        return _clip_text(text, width)
    half = max(10, width // 2)
    start = max(0, index - half)
    end = min(len(text), index + len(needle) + half)
    prefix = "..." if start > 0 else ""
    suffix = "..." if end < len(text) else ""
    return f"{prefix}{text[start:end]}{suffix}"


def detect_template_evaluation(response: Any, *, payload: str,
                               expected: str) -> TemplateEvaluation:
    """Decide whether ``response`` shows the arithmetic fingerprint evaluated.

    ``evaluated`` requires the expected product to be present **and** the raw
    payload to be absent.  A response that contains both is ``ambiguous``;
    one that only contains the payload is ``reflected``; neither is
    ``no_signal``.  This avoids treating a reflected payload as evaluation.
    """
    text = _response_text(response)
    payload = str(payload if payload is not None else "")
    expected = str(expected if expected is not None else "")
    expected_hits = text.count(expected) if expected else 0
    literal_hits = text.count(payload) if payload else 0

    if not text:
        verdict, evaluated, reflected, ambiguous = "empty", False, False, False
        reason = "response contained no text to evaluate"
    elif expected_hits and not literal_hits:
        verdict, evaluated, reflected, ambiguous = "evaluated", True, False, False
        reason = f"expected product {expected!r} present and raw payload absent"
    elif expected_hits and literal_hits:
        verdict, evaluated, reflected, ambiguous = "ambiguous", False, True, True
        reason = (f"both expected product {expected!r} and raw payload are present; "
                  "could be partial evaluation or an accidental match")
    elif literal_hits:
        verdict, evaluated, reflected, ambiguous = "reflected", False, True, False
        reason = "raw payload reflected verbatim without the expected product"
    else:
        verdict, evaluated, reflected, ambiguous = "no_signal", False, False, False
        reason = "neither expected product nor raw payload is present"
    needle = expected if expected_hits else (payload if literal_hits else "")
    return TemplateEvaluation(
        evaluated=evaluated, reflected=reflected, ambiguous=ambiguous, verdict=verdict,
        expected=expected, literal=payload, expected_hits=expected_hits,
        literal_hits=literal_hits, snippet=_snippet_around(text, needle), reason=reason)


def _normalize_arithmetic(arithmetic: Any) -> tuple[int, int]:
    if isinstance(arithmetic, Mapping):
        left = arithmetic.get("left", arithmetic.get("a"))
        right = arithmetic.get("right", arithmetic.get("b"))
    elif isinstance(arithmetic, (tuple, list)) and len(arithmetic) == 2:
        left, right = arithmetic
    else:
        raise ValueError("arithmetic must be a (left, right) pair of integers")
    try:
        a, b = int(left), int(right)
    except (TypeError, ValueError) as exc:
        raise ValueError("arithmetic factors must be integers") from exc
    if a < 2 or b < 2 or a > 10_000_000 or b > 10_000_000:
        raise ValueError("arithmetic factors must be integers in [2, 10000000]")
    expression = f"{a}*{b}"
    expected = str(a * b)
    if expected in expression:
        raise ValueError(
            "arithmetic product must not appear inside the expression text; choose other factors")
    return a, b


def _normalize_syntaxes(syntaxes: Any) -> tuple[dict[str, str], ...]:
    if syntaxes is None:
        return tuple(dict(item) for item in TEMPLATE_SYNTAXES)
    if isinstance(syntaxes, (str, Mapping)):
        syntaxes = [syntaxes]
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    for item in syntaxes:
        if isinstance(item, str):
            key = item.strip().lower()
            match = next((spec for spec in TEMPLATE_SYNTAXES if spec["name"] == key), None)
            if match is None:
                names = ", ".join(spec["name"] for spec in TEMPLATE_SYNTAXES)
                raise ValueError(f"unknown template syntax {item!r}; expected one of: {names}")
            spec = dict(match)
        elif isinstance(item, Mapping):
            name = str(item.get("name") or "").strip()
            template = str(item.get("template") or "")
            if not name or not template:
                raise ValueError("custom syntax needs a non-empty name and template")
            if "{expr}" not in template and "%s" not in template:
                raise ValueError("custom syntax template must contain '{expr}' (or '%s')")
            spec = {"name": name, "template": template}
        else:
            raise TypeError("syntaxes entries must be names or {name, template} mappings")
        if spec["name"] in seen:
            continue
        seen.add(spec["name"])
        out.append(spec)
        if len(out) >= TEMPLATE_MAX_SYNTAXES:
            break
    return tuple(out)


def _render_expression(template: str, expression: str) -> str:
    if "{expr}" in template:
        return template.replace("{expr}", expression)
    if "%s" in template:
        # Literal ``%`` characters are common in template syntaxes (``<%= %>``),
        # so substitute the token directly instead of using %-formatting.
        return template.replace("%s", expression)
    raise ValueError("syntax template must contain '{expr}' (or '%s')")


def _encode_payload(payload: str, encoding: str) -> str:
    if encoding == "raw":
        return payload
    if encoding == "url":
        return _url_quote(payload, safe="")
    if encoding == "html":
        return _html.escape(payload, quote=True)
    if encoding == "json":
        return json.dumps(payload, ensure_ascii=False)[1:-1]
    raise ValueError(f"unknown payload encoding {encoding!r}; expected one of: {', '.join(_ENCODINGS)}")


def _normalize_contexts(contexts: Any) -> list[dict[str, Any]]:
    if contexts is None:
        return []
    if isinstance(contexts, Mapping):
        contexts = [contexts]
    out: list[dict[str, Any]] = []
    for index, item in enumerate(contexts):
        if not isinstance(item, Mapping):
            raise TypeError("each template probe context must be a mapping")
        raw = dict(item)
        context_id = str(raw.get("id") or raw.get("context_id") or raw.get("name")
                         or f"ctx-{index + 1}").strip() or f"ctx-{index + 1}"
        template = raw.get("template")
        if template is None:
            template = f"{raw.get('prefix') or ''}{{payload}}{raw.get('suffix') or ''}"
        else:
            template = str(template)
        if "{payload}" not in template:
            raise ValueError(f"context {context_id!r}: template must contain the '{{payload}}' placeholder")
        encoding = str(raw.get("encoding") or raw.get("encode") or "raw").strip().lower()
        if encoding not in _ENCODINGS:
            raise ValueError(f"context {context_id!r}: unknown encoding {encoding!r}; "
                             f"expected one of: {', '.join(_ENCODINGS)}")
        meta = dict(raw)
        meta["id"] = context_id
        meta.setdefault("encoding", encoding)
        out.append({"id": context_id, "template": template, "encoding": encoding, "meta": meta})
        if len(out) >= TEMPLATE_MAX_CONTEXTS:
            break
    return out


class TemplateProbeAdapter:
    """Generate template-evaluation probes and detect evaluated responses.

    A *context* is a caller-supplied description of one controllable input::

        {"id": "profile.bio", "template": "prefix {payload} suffix",
         "encoding": "raw", ...any routing metadata...}

    ``template`` must contain ``{payload}`` (or use ``prefix``/``suffix``);
    ``encoding`` is one of ``raw`` / ``url`` / ``html`` / ``json``.  All other
    keys are preserved on ``probe.context`` for the caller's transport.  For
    each context and syntax family a probe is generated whose payload is the
    arithmetic expression rendered in that syntax (for example ``{{137*211}}``)
    and whose ``expected`` is the product (``"28907"``).

    Detection (:func:`detect_template_evaluation`) checks whether the response
    contains the expected product without the raw payload.  Reflected-only,
    ambiguous and empty/no-signal responses are reported explicitly.

    Optional execution::

        async def send(probe) -> response text or mapping
        report = await adapter.run(send, stop_on_first=True)

    ``run`` stops after the first confirmed evaluation (when ``concurrency=1``
    or before queued probes start) and collects per-probe evidence.
    """

    def __init__(self, contexts: Any = None, *, syntaxes: Any = None,
                 arithmetic: Any = DEFAULT_TEMPLATE_ARITHMETIC,
                 max_probes: int = 128, evidence_max_chars: int = 400) -> None:
        self.contexts = contexts
        self.syntaxes = _normalize_syntaxes(syntaxes)
        self.arithmetic = _normalize_arithmetic(arithmetic)
        self.expression = f"{self.arithmetic[0]}*{self.arithmetic[1]}"
        self.expected = str(self.arithmetic[0] * self.arithmetic[1])
        self.max_probes = _clamp_int(max_probes, 1, TEMPLATE_MAX_PROBES, 128)
        self.evidence_max_chars = _clamp_int(evidence_max_chars, 120, 8000, 400)

    def generate(self, contexts: Any = None) -> tuple[TemplateProbe, ...]:
        """Return bounded probes for the supplied (or configured) contexts."""
        ctxs = _normalize_contexts(self.contexts if contexts is None else contexts)
        probes: list[TemplateProbe] = []
        for ctx in ctxs:
            if self.expected in ctx["template"]:
                raise ValueError(
                    f"context {ctx['id']!r}: template already contains the expected product "
                    f"{self.expected!r}; choose different arithmetic")
            for syntax in self.syntaxes:
                if len(probes) >= self.max_probes:
                    break
                raw_payload = _render_expression(syntax["template"], self.expression)
                if self.expected in raw_payload:
                    raise ValueError(
                        f"syntax {syntax['name']!r}: rendered payload contains the expected "
                        f"product {self.expected!r}; choose different arithmetic")
                encoded = _encode_payload(raw_payload, ctx["encoding"])
                payload = ctx["template"].replace("{payload}", encoded)
                if self.expected in payload:
                    raise ValueError(
                        f"context {ctx['id']!r}: rendered payload contains the expected product; "
                        "choose different arithmetic")
                probe_id = (f"tpl-{len(probes) + 1:03d}-{_slug(ctx['id'], 'ctx')}-"
                            f"{_slug(syntax['name'], 'syntax')}")[:140]
                probes.append(TemplateProbe(
                    id=probe_id, context_id=ctx["id"], syntax=syntax["name"],
                    expression=self.expression, expected=self.expected, payload=payload,
                    encoding=ctx["encoding"], context=ctx["meta"]))
        return tuple(probes)

    def evaluate(self, probe: TemplateProbe, response: Any) -> TemplateEvaluation:
        """Classify one response against one probe."""
        return detect_template_evaluation(response, payload=probe.payload, expected=probe.expected)

    async def run(self, send: Callable[..., Any], contexts: Any = None, *,
                  stop_on_first: bool = True, concurrency: int = 1,
                  evidence_max_chars: int | None = None) -> TemplateProbeReport:
        """Execute generated probes through ``send(probe)`` and detect evaluation."""
        if not callable(send):
            raise TypeError("TemplateProbeAdapter.run requires a callable send(probe)")
        probes = self.generate(contexts) if contexts is not None else self.generate()
        ev_limit = (self.evidence_max_chars if evidence_max_chars is None
                    else _clamp_int(evidence_max_chars, 120, 8000, self.evidence_max_chars))
        parallel = _clamp_int(concurrency, 1, 8, 1)
        if not probes:
            return TemplateProbeReport(ok=False, stop_reason="no_contexts", probes_generated=0)
        started = time.perf_counter()
        semaphore = asyncio.Semaphore(parallel)
        stop_event = asyncio.Event()

        async def one(probe: TemplateProbe) -> tuple[TemplateProbeResult, dict[str, Any]] | None:
            if stop_on_first and stop_event.is_set():
                return None
            async with semaphore:
                if stop_on_first and stop_event.is_set():
                    return None
                t0 = time.perf_counter()
                error = ""
                response_snapshot: Any = None
                response_truncated = False
                try:
                    response = await _acall(send, (probe,))
                except asyncio.CancelledError:
                    raise
                except Exception as exc:  # noqa: BLE001 - record as evidence
                    error = f"{type(exc).__name__}: {_clip_text(exc, 240)}"
                    evaluation = TemplateEvaluation(
                        evaluated=False, reflected=False, ambiguous=False, verdict="error",
                        expected=probe.expected, literal=probe.payload,
                        reason=f"send failed: {error}")
                else:
                    response_snapshot, response_truncated = _bounded_snapshot(response, ev_limit)
                    evaluation = self.evaluate(probe, response)
                elapsed_ms = int((time.perf_counter() - t0) * 1000)
                if evaluation.evaluated:
                    stop_event.set()
                result = TemplateProbeResult(
                    probe=probe, evaluation=evaluation, response=response_snapshot,
                    response_truncated=response_truncated, error=error, elapsed_ms=elapsed_ms)
                evidence = {
                    "kind": "template.probe", "probe_id": probe.id,
                    "context_id": probe.context_id, "syntax": probe.syntax,
                    "expression": probe.expression, "expected": probe.expected,
                    "payload": probe.payload, "encoding": probe.encoding,
                    "verdict": evaluation.verdict, "evaluated": evaluation.evaluated,
                    "reflected": evaluation.reflected, "ambiguous": evaluation.ambiguous,
                    "snippet": evaluation.snippet, "response": response_snapshot,
                    "response_truncated": response_truncated, "error": error,
                    "elapsed_ms": elapsed_ms,
                }
                return result, evidence

        outcomes = await asyncio.gather(*(one(probe) for probe in probes))
        results: list[TemplateProbeResult] = []
        evidence: list[dict[str, Any]] = []
        errors: list[str] = []
        for outcome in outcomes:
            if outcome is None:
                continue
            result, entry = outcome
            results.append(result)
            evidence.append(entry)
            if result.error:
                errors.append(f"{result.probe.id}: {result.error}")
        evaluated = tuple(r.probe.id for r in results if r.evaluation.evaluated)
        ambiguous = tuple(r.probe.id for r in results if r.evaluation.ambiguous)
        reflected = tuple(r.probe.id for r in results if r.evaluation.reflected)
        if evaluated and stop_on_first:
            stop_reason = "evaluated"
        elif results and all(r.error for r in results):
            stop_reason = "send_errors"
        else:
            stop_reason = "exhausted"
        return TemplateProbeReport(
            ok=any(not result.error for result in results), stop_reason=stop_reason,
            probes_generated=len(probes), results=tuple(results), evidence=tuple(evidence),
            evaluated=evaluated, ambiguous=ambiguous, reflected=reflected,
            errors=tuple(errors), elapsed_ms=int((time.perf_counter() - started) * 1000))


# --------------------------------------------------------------------------- #
# ConcurrencyAdapter: ProbeGate / RaceProbePlan + async transport
# --------------------------------------------------------------------------- #
def _coerce_policy(policy: Any) -> _bl.RaceProbePolicy:
    if policy is None:
        return _bl.RaceProbePolicy()
    if isinstance(policy, _bl.RaceProbePolicy):
        return policy
    if isinstance(policy, Mapping):
        return _bl.RaceProbePolicy(**dict(policy))
    raise TypeError("policy must be a business_logic.RaceProbePolicy or a mapping of its fields")


def _default_request(probe: Any) -> Any:
    template = getattr(probe, "request_template", None)
    if template is None:
        return {}
    try:
        return copy.deepcopy(dict(template))
    except (TypeError, ValueError):
        return dict(template)


def _response_status(response: Any) -> int | None:
    if isinstance(response, Mapping):
        for key in ("status", "status_code", "http_status", "code"):
            value = response.get(key)
            if value is None or isinstance(value, bool):
                continue
            try:
                code = int(value)
            except (TypeError, ValueError):
                continue
            if 100 <= code <= 599:
                return code
        for key in ("response", "result"):
            nested = response.get(key)
            if isinstance(nested, Mapping):
                code = _response_status(nested)
                if code is not None:
                    return code
    return None


def _response_length(response: Any) -> int | None:
    if isinstance(response, Mapping):
        for key in ("length", "content_length", "body_length", "size"):
            value = response.get(key)
            if value is None or isinstance(value, bool):
                continue
            try:
                number = int(value)
            except (TypeError, ValueError):
                continue
            if number >= 0:
                return number
        for key in ("body", "text", "content"):
            value = response.get(key)
            if isinstance(value, str):
                return len(value)
            if isinstance(value, (bytes, bytearray)):
                return len(value)
        for key in ("response", "result"):
            nested = response.get(key)
            if isinstance(nested, Mapping):
                length = _response_length(nested)
                if length is not None:
                    return length
        return None
    if isinstance(response, str):
        return len(response)
    if isinstance(response, (bytes, bytearray)):
        return len(response)
    return None


@dataclass(frozen=True)
class ConcurrencyAttempt:
    """One dispatched (or skipped) request inside a race probe.

    ``ok`` means the transport callback returned without raising; whether the
    response was an HTTP success is reported separately by ``status``.
    """

    index: int
    ok: bool = False
    skipped: bool = False
    status: int | None = None
    length: int | None = None
    request: Any = None
    request_truncated: bool = False
    response: Any = None
    response_truncated: bool = False
    error: str = ""
    started_at: float = 0.0
    elapsed_ms: int = 0

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ConcurrencyProbeResult:
    """Gate decision, attempts, optional evaluation/readback and evidence for one probe."""

    probe_id: str
    workflow: str = ""
    transition_id: str = ""
    action: str = ""
    kind: str = ""
    method: str = ""
    endpoint: str = ""
    concurrency: int = 0
    requests_total: int = 0
    allowed: bool = False
    status: str = "gate_denied"
    gate: dict[str, Any] = field(default_factory=dict)
    waited_ms: int = 0
    violated: bool = False
    evaluation: dict[str, Any] = field(default_factory=dict)
    readback: Any = None
    readback_truncated: bool = False
    attempts: tuple[ConcurrencyAttempt, ...] = ()
    errors: tuple[str, ...] = ()
    evidence: tuple[dict[str, Any], ...] = ()
    elapsed_ms: int = 0

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ConcurrencyRunResult:
    """Outcome of :meth:`ConcurrencyAdapter.run` (``ok`` = at least one transport returned)."""

    ok: bool
    stop_reason: str
    scope: tuple[str, ...] = ()
    policy: dict[str, Any] = field(default_factory=dict)
    plan: dict[str, Any] | None = None
    results: tuple[ConcurrencyProbeResult, ...] = ()
    evidence: tuple[dict[str, Any], ...] = ()
    violations: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()
    executed_requests: int = 0
    succeeded_requests: int = 0
    skipped_requests: int = 0
    reserved_requests: int = 0
    elapsed_ms: int = 0

    def as_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["results"] = [item.as_dict() for item in self.results]
        payload["evidence"] = list(self.evidence)
        return payload


class ConcurrencyAdapter:
    """Wrap :class:`RaceProbePlan` + :class:`ProbeGate` around an async transport.

    Canonical callbacks::

        async def transport(request, probe, index) -> response mapping/value
        def request_builder(probe, index) -> request        # optional
        async def evaluator(probe, attempts) -> bool | {"violated": bool, ...}
        async def readback(probe, attempts) -> state mapping  # optional

    ``transport`` receives the request built by ``request_builder`` (default:
    a deep copy of ``probe.request_template``).  Template placeholders
    (``{{...}}``) are left untouched for the caller to fill from its verified
    baseline; ``probe`` and ``index`` are passed alongside so the caller can
    vary credentials/requests per attempt.

    Every probe is admitted through ``ProbeGate.reserve``: scope, high-impact
    confirmation, total-request budget and token-bucket rate limits are all
    enforced by the existing gate.  When the gate answers ``rate_limited`` the
    adapter waits and retries up to ``max_gate_wait_s`` (with an injectable
    ``clock``/``sleep`` for deterministic tests).  Inside an admitted probe the
    adapter sends at most ``probe.concurrency`` requests at once, never more
    than ``probe.requests_total``, and stops scheduling new attempts after a
    status listed in ``probe.rate_limit.stop_on_status``.

    ``evaluator`` turns the attempts into an invariant verdict; ``readback``
    captures independent state after the batch.  Both are optional.
    ``ConcurrencyAttempt.ok`` means the transport callback returned; HTTP
    status codes are kept in ``status`` and only ``stop_on_status`` treats them
    specially.  A probe exception is captured as evidence and never raises.
    """

    def __init__(self, *, policy: Any = None, scope: Any = (), confirm_high_impact: bool = False,
                 clock: Callable[[], float] | None = None,
                 sleep: Callable[[float], Any] | None = None,
                 max_gate_wait_s: float = 10.0,
                 evidence_max_chars: int = 600) -> None:
        self.policy = _coerce_policy(policy)
        self.scope = _scope_tuple(scope)
        self.confirm_high_impact = bool(confirm_high_impact)
        self._clock = clock or time.monotonic
        self._sleep = sleep or asyncio.sleep
        self.max_gate_wait_s = _clamp_float(max_gate_wait_s, 0.0, 60.0, 10.0)
        self.evidence_max_chars = _clamp_int(evidence_max_chars, 120, 8000, 600)
        self.gate = _bl.ProbeGate(self.policy, self.scope,
                                  confirm_high_impact=self.confirm_high_impact,
                                  clock=self._clock)

    def plan(self, model: Any, *, policy: Any = None, scope: Any = None,
             base_url: str = "", workflow: str = "") -> _bl.RaceProbePlan:
        """Plan inert race probes with the configured (or overridden) policy/scope."""
        pol = _coerce_policy(policy) if policy is not None else self.policy
        sc = _scope_tuple(scope) if scope is not None else self.scope
        return _bl.plan_race_probes(model, policy=pol, scope=sc,
                                    base_url=base_url, workflow=workflow)

    async def run(self, target: Any, transport: Callable[..., Any], *, base_url: str = "",
                  workflow: str = "", policy: Any = None, scope: Any = None,
                  gate: Any = None, request_builder: Callable[..., Any] | None = None,
                  evaluator: Callable[..., Any] | None = None,
                  readback: Callable[..., Any] | None = None,
                  max_wait_s: float | None = None, max_probes: int | None = None,
                  evidence_max_chars: int | None = None) -> ConcurrencyRunResult:
        """Plan/admit/dispatch probes and return evidence-backed results."""
        if not callable(transport):
            raise TypeError("ConcurrencyAdapter.run requires a callable transport(request, probe, index)")
        if isinstance(target, _bl.RaceProbePlan):
            plan = target
        else:
            plan = self.plan(target, policy=policy, scope=scope,
                             base_url=base_url, workflow=workflow)
        policy_obj = (_coerce_policy(policy) if policy is not None
                      else (plan.policy if isinstance(plan.policy, _bl.RaceProbePolicy)
                            else self.policy))
        gate_scope = (_scope_tuple(scope) if scope is not None
                      else (tuple(plan.scope) if plan.scope else self.scope))
        if gate is None:
            gate = _bl.ProbeGate(policy_obj, gate_scope,
                                 confirm_high_impact=self.confirm_high_impact,
                                 clock=self._clock)
        self.gate = gate
        ev_limit = (self.evidence_max_chars if evidence_max_chars is None
                    else _clamp_int(evidence_max_chars, 120, 8000, self.evidence_max_chars))
        wait_limit = (self.max_gate_wait_s if max_wait_s is None
                      else _clamp_float(max_wait_s, 0.0, 60.0, self.max_gate_wait_s))
        probes = list(plan.probes)
        capped = False
        if max_probes is not None:
            cap = max(0, int(max_probes))
            if cap < len(probes):
                probes = probes[:cap]
                capped = True
        started = time.perf_counter()
        results: list[ConcurrencyProbeResult] = []
        for probe in probes:
            results.append(await self._run_probe(
                probe, gate=gate, transport=transport, request_builder=request_builder,
                evaluator=evaluator, readback=readback, max_wait_s=wait_limit,
                evidence_max_chars=ev_limit))

        evidence: list[dict[str, Any]] = []
        top_errors: list[str] = []
        violations: list[str] = []
        for result in results:
            evidence.extend(result.evidence)
            top_errors.extend(f"{result.probe_id}: {message}" for message in result.errors)
            if result.violated:
                violations.append(result.probe_id)
        executed = sum(1 for result in results for attempt in result.attempts
                       if not attempt.skipped)
        succeeded = sum(1 for result in results for attempt in result.attempts if attempt.ok)
        skipped = sum(1 for result in results for attempt in result.attempts if attempt.skipped)
        denied_reasons = [str(result.gate.get("reason") or "") for result in results
                          if not result.allowed]
        if not probes:
            stop_reason = "no_probes"
        elif capped:
            stop_reason = "max_probes"
        elif any(reason == "total_budget_exhausted" for reason in denied_reasons):
            stop_reason = "total_budget_exhausted"
        elif results and all(not result.allowed for result in results):
            stop_reason = "gate_denied"
        else:
            stop_reason = "completed"
        gate_policy = getattr(gate, "policy", None)
        effective_scope = tuple(str(item) for item in (getattr(gate, "scope", None) or gate_scope))
        return ConcurrencyRunResult(
            ok=succeeded > 0, stop_reason=stop_reason, scope=effective_scope,
            policy=(gate_policy.as_dict() if isinstance(gate_policy, _bl.RaceProbePolicy)
                    else policy_obj.as_dict()),
            plan=plan.as_dict(), results=tuple(results), evidence=tuple(evidence),
            violations=tuple(violations), errors=tuple(top_errors),
            executed_requests=executed, succeeded_requests=succeeded,
            skipped_requests=skipped, reserved_requests=int(getattr(gate, "reserved_requests", 0) or 0),
            elapsed_ms=int((time.perf_counter() - started) * 1000))

    async def _run_probe(self, probe: Any, *, gate: Any, transport: Callable[..., Any],
                         request_builder: Callable[..., Any] | None,
                         evaluator: Callable[..., Any] | None,
                         readback: Callable[..., Any] | None,
                         max_wait_s: float, evidence_max_chars: int) -> ConcurrencyProbeResult:
        started = time.perf_counter()
        evidence: list[dict[str, Any]] = []
        errors: list[str] = []
        base_fields = {
            "probe_id": str(getattr(probe, "id", "") or ""),
            "workflow": str(getattr(probe, "workflow", "") or ""),
            "transition_id": str(getattr(probe, "transition_id", "") or ""),
            "action": str(getattr(probe, "action", "") or ""),
            "kind": str(getattr(probe, "kind", "") or ""),
            "method": str(getattr(probe, "method", "") or ""),
            "endpoint": str(getattr(probe, "endpoint", "") or ""),
            "concurrency": int(getattr(probe, "concurrency", 0) or 0),
            "requests_total": int(getattr(probe, "requests_total", 0) or 0),
        }
        waited_ms = 0
        rate_waits = 0
        wait_budget_ms = int(max_wait_s * 1000)
        decision: _bl.GateDecision | None = None
        while True:
            decision = gate.reserve(probe)
            if decision.allowed:
                break
            if decision.reason == "rate_limited" and decision.wait_ms > 0:
                if waited_ms + decision.wait_ms > wait_budget_ms:
                    decision = _bl.GateDecision(False, "rate_limit_timeout", decision.wait_ms)
                    break
                await self._sleep(decision.wait_ms / 1000.0)
                waited_ms += int(decision.wait_ms)
                rate_waits += 1
                continue
            break
        assert decision is not None
        gate_info = {
            "allowed": bool(decision.allowed), "reason": str(decision.reason or ""),
            "wait_ms": int(decision.wait_ms or 0), "waited_ms": waited_ms,
            "rate_waits": rate_waits,
        }
        evidence.append({**base_fields, "kind": "concurrency.gate", **gate_info})
        if not decision.allowed:
            return ConcurrencyProbeResult(
                **base_fields, allowed=False, status="gate_denied", gate=gate_info,
                waited_ms=waited_ms, evidence=tuple(evidence),
                elapsed_ms=int((time.perf_counter() - started) * 1000))

        total = max(0, int(base_fields["requests_total"]))
        max_in_flight = max(1, int(base_fields["concurrency"]))
        stop_statuses: set[int] = set()
        rate_limit = getattr(probe, "rate_limit", None)
        if rate_limit is not None:
            for item in getattr(rate_limit, "stop_on_status", ()) or ():
                try:
                    stop_statuses.add(int(item))
                except (TypeError, ValueError):
                    continue
        semaphore = asyncio.Semaphore(max_in_flight)
        stop_event = asyncio.Event()

        async def execute(index: int) -> ConcurrencyAttempt:
            async with semaphore:
                if stop_event.is_set():
                    return ConcurrencyAttempt(index=index, skipped=True)
                t0 = self._clock()
                started_perf = time.perf_counter()
                try:
                    if request_builder is not None:
                        request = await _acall(request_builder, (probe, index))
                    else:
                        request = _default_request(probe)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:  # noqa: BLE001
                    message = f"request_builder[{index}]: {type(exc).__name__}: {_clip_text(exc, 240)}"
                    return ConcurrencyAttempt(
                        index=index, ok=False, error=message, started_at=t0,
                        elapsed_ms=int((time.perf_counter() - started_perf) * 1000))
                request_snapshot, request_truncated = _bounded_snapshot(request, evidence_max_chars)
                try:
                    response = await _acall(transport, (request, probe, index))
                except asyncio.CancelledError:
                    raise
                except Exception as exc:  # noqa: BLE001
                    message = f"transport[{index}]: {type(exc).__name__}: {_clip_text(exc, 240)}"
                    return ConcurrencyAttempt(
                        index=index, ok=False, request=request_snapshot,
                        request_truncated=request_truncated, error=message, started_at=t0,
                        elapsed_ms=int((time.perf_counter() - started_perf) * 1000))
                elapsed_ms = int((time.perf_counter() - started_perf) * 1000)
                response_snapshot, response_truncated = _bounded_snapshot(response, evidence_max_chars)
                status = _response_status(response)
                length = _response_length(response)
                if status is not None and status in stop_statuses:
                    stop_event.set()
                return ConcurrencyAttempt(
                    index=index, ok=True, status=status, length=length,
                    request=request_snapshot, request_truncated=request_truncated,
                    response=response_snapshot, response_truncated=response_truncated,
                    started_at=t0, elapsed_ms=elapsed_ms)

        if total:
            attempts = tuple(await asyncio.gather(*(execute(index) for index in range(total))))
        else:
            attempts = ()
        for attempt in attempts:
            evidence.append({
                "kind": "concurrency.attempt", "probe_id": base_fields["probe_id"],
                "index": attempt.index, "ok": attempt.ok, "skipped": attempt.skipped,
                "status": attempt.status, "length": attempt.length, "error": attempt.error,
                "request": attempt.request, "response": attempt.response,
                "elapsed_ms": attempt.elapsed_ms,
            })
            if attempt.error:
                errors.append(attempt.error)
        attempted = [attempt for attempt in attempts if not attempt.skipped]
        skipped = [attempt for attempt in attempts if attempt.skipped]
        if not attempted:
            status = "stopped" if skipped else "empty"
        elif not skipped and all(attempt.ok for attempt in attempted):
            status = "completed"
        elif any(attempt.ok for attempt in attempted):
            status = "partial"
        else:
            status = "failed"

        evaluation: dict[str, Any] = {}
        violated = False
        if evaluator is not None:
            try:
                raw = await _acall(evaluator, (probe, attempts))
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                message = f"evaluator: {type(exc).__name__}: {_clip_text(exc, 240)}"
                errors.append(message)
                evaluation = {"violated": False, "error": message}
            else:
                if isinstance(raw, Mapping):
                    violated = bool(raw.get("violated", raw.get("confirmed", False)))
                    payload: dict[str, Any] = {"violated": violated}
                    for key, value in raw.items():
                        if key in ("violated", "confirmed"):
                            continue
                        payload[str(key)] = value
                    payload.setdefault("notes", str(raw.get("notes") or ""))
                elif isinstance(raw, bool):
                    violated = raw
                    payload = {"violated": violated, "notes": ""}
                elif raw is None:
                    violated = False
                    payload = {"violated": False, "notes": ""}
                else:
                    violated = bool(raw)
                    payload = {"violated": violated, "notes": str(raw)}
                snapshot, truncated = _bounded_snapshot(payload, evidence_max_chars)
                if isinstance(snapshot, dict):
                    evaluation = snapshot
                else:
                    evaluation = {"violated": violated, "notes": "", "raw": snapshot}
                if truncated:
                    evaluation["truncated"] = True
            evidence.append({"kind": "concurrency.evaluation", "probe_id": base_fields["probe_id"],
                             "violated": bool(violated), "evaluation": evaluation})

        readback_value: Any = None
        readback_truncated = False
        if readback is not None:
            try:
                raw_readback = await _acall(readback, (probe, attempts))
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                message = f"readback: {type(exc).__name__}: {_clip_text(exc, 240)}"
                errors.append(message)
                evidence.append({"kind": "concurrency.readback", "probe_id": base_fields["probe_id"],
                                 "ok": False, "error": message})
            else:
                readback_value, readback_truncated = _bounded_snapshot(raw_readback, evidence_max_chars)
                evidence.append({"kind": "concurrency.readback", "probe_id": base_fields["probe_id"],
                                 "ok": True, "readback": readback_value,
                                 "truncated": readback_truncated})

        return ConcurrencyProbeResult(
            **base_fields, allowed=True, status=status, gate=gate_info,
            waited_ms=waited_ms, violated=bool(violated), evaluation=evaluation,
            readback=readback_value, readback_truncated=readback_truncated,
            attempts=attempts, errors=tuple(errors), evidence=tuple(evidence),
            elapsed_ms=int((time.perf_counter() - started) * 1000))


# --------------------------------------------------------------------------- #
# BlindExtractionAdapter: oracle_auto chunk workflow
# --------------------------------------------------------------------------- #
BLIND_MAX_CHUNKS = 512
BLIND_MAX_CONCURRENCY = 8
_BLIND_CLEAN_STOPS = frozenset({
    "complete", "exhausted", "ambiguous", "inconsistent", "max_length",
    "budget_exhausted", "no_candidates", "max_chunks", "max_candidates",
})


@dataclass(frozen=True)
class BlindExtractionResult:
    """Outcome of :meth:`BlindExtractionAdapter.run`.

    ``ok`` means the chunk workflow ran without rejection or probe/classifier
    errors and stopped normally (terminal, resumable or limited); check
    ``complete`` / ``result`` for a recovered value.  ``chunks`` and
    ``candidates_probed`` count only the work done in this call, so a resumed
    run reports its own delta while ``state`` / ``progress`` are cumulative.
    """

    ok: bool
    complete: bool
    status: str
    stop_reason: str
    result: str = ""
    prefix: str = ""
    epoch: str = ""
    strategy: str = ""
    mode: str = ""
    chunks: int = 0
    candidates_probed: int = 0
    chunk_log: tuple[dict[str, Any], ...] = ()
    evidence: tuple[dict[str, Any], ...] = ()
    errors: tuple[str, ...] = ()
    progress: dict[str, Any] = field(default_factory=dict)
    state: dict[str, Any] = field(default_factory=dict)

    @property
    def value(self) -> str:
        """Alias for ``result`` (the recovered plaintext on completion)."""
        return self.result

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


class BlindExtractionAdapter:
    """Drive ``oracle_auto``'s epoch-bound extraction chunks with an async probe.

    Construction: pass an existing ``plan=`` (from
    ``oracle_auto.plan_experiment``), an existing extraction ``state=``, or the
    extraction parameters (``session_id``, ``target``, ``strategy``,
    ``prefix``, ``charset``, ``expected_length``, ``chunk_size`` ...).  External
    states are deep-copied so the adapter owns its mutable cursor.

    Canonical callbacks::

        async def probe(candidate, chunk) -> observation
        async def classifier(observation, candidate) -> bool     # optional
        async def control_probe(text, positive, mode) -> observation   # validate()

    ``candidate`` is the mapping returned by ``oracle_auto.next_extraction_chunk``
    (``candidate``, ``match``, ``position``, ``probe`` ...); ``candidate["probe"]``
    is the rendered probe text.  A probe exception becomes an errored
    observation and never counts as a hit.

    When no ``classifier`` is given, hits are classified with
    ``oracle_auto.observation_hit(mode, rule_or_verdict, observation)``; supply
    ``mode=`` plus a stable verdict / ``rule`` mapping (or call
    :meth:`validate` first, which runs ``oracle_auto.run_experiment`` on the
    attached plan and stores the winning mode + verdict).
    """

    def __init__(self, *, state: Any = None, plan: Any = None, session_id: Any = "",
                 target: Any = "", target_epoch: Any = "", strategy: str = "fixed-prefix",
                 prefix: str = "", charset: str | None = None, target_file: str = "/flag",
                 probe_template: str = "", max_length: int = _oa.DEFAULT_MAX_LENGTH,
                 expected_length: int = 0, stop_suffix: str = "",
                 chunk_size: int = _oa.DEFAULT_CHUNK_SIZE,
                 max_total_candidates: int = _oa.DEFAULT_MAX_TOTAL_CANDIDATES,
                 mode: str = "", rule: Any = None, verdict: Any = None,
                 classifier: Callable[..., Any] | None = None, concurrency: int = 1,
                 max_chunks: int = 128, max_candidates: int | None = None,
                 evidence_max_chars: int = 400) -> None:
        self._plan: dict[str, Any] | None = None
        if plan is not None:
            if not isinstance(plan, Mapping) or not isinstance(plan.get("extraction"), Mapping):
                raise ValueError("plan must be the mapping returned by oracle_auto.plan_experiment()")
            self._plan = copy.deepcopy(dict(plan))
            base_state = copy.deepcopy(dict(plan["extraction"]))
        elif state is not None:
            if not isinstance(state, Mapping):
                raise TypeError("state must be an oracle_auto extraction state or plan mapping")
            _oa.extraction_progress(state)  # validates the state shape
            if state.get("kind") == "oracle_auto.plan" and isinstance(state.get("extraction"), Mapping):
                self._plan = copy.deepcopy(dict(state))
                resolved = state["extraction"]
            elif isinstance(state.get("extraction"), Mapping):
                resolved = state["extraction"]
            else:
                resolved = state
            base_state = copy.deepcopy(dict(resolved))
        else:
            base_state = _oa.build_extraction_state(
                session_id=session_id, target=target, target_epoch=target_epoch,
                strategy=strategy, prefix=prefix, charset=charset, target_file=target_file,
                probe_template=probe_template, max_length=max_length,
                expected_length=expected_length, stop_suffix=stop_suffix,
                chunk_size=chunk_size, max_total_candidates=max_total_candidates)
        self.state: dict[str, Any] = base_state
        self.epoch = str(base_state.get("epoch") or "")
        self.mode = str(mode or "").strip()
        self.verdict: dict[str, Any] | None = dict(verdict) if isinstance(verdict, Mapping) else None
        raw_rule = rule if rule is not None else self.verdict
        self.rule: dict[str, Any] | None = dict(raw_rule) if isinstance(raw_rule, Mapping) else None
        if not self.mode:
            for source in (self.verdict, self.rule):
                if isinstance(source, Mapping) and source.get("mode"):
                    self.mode = str(source["mode"]).strip()
                    break
        self.classifier = classifier
        self.concurrency = _clamp_int(concurrency, 1, BLIND_MAX_CONCURRENCY, 1)
        self.max_chunks = _clamp_int(max_chunks, 1, BLIND_MAX_CHUNKS, 128)
        self.max_candidates = (None if max_candidates is None
                               else _clamp_int(max_candidates, 1, _oa.MAX_TOTAL_CANDIDATE_CAP, 1))
        self.evidence_max_chars = _clamp_int(evidence_max_chars, 120, 8000, 400)

    # -- state helpers -----------------------------------------------------
    def progress(self) -> dict[str, Any]:
        """Current extraction progress (public ``oracle_auto`` view)."""
        return _oa.extraction_progress(self.state)

    def next_chunk(self, *, epoch: str | None = None, limit: int | None = None) -> dict[str, Any]:
        """Return the next chunk without mutating state (delegates to oracle_auto)."""
        return _oa.next_extraction_chunk(
            self.state, epoch=self.epoch if epoch is None else str(epoch), limit=limit)

    def apply_chunk(self, chunk: Mapping[str, Any], hits: Any, *,
                    epoch: str | None = None) -> dict[str, Any]:
        """Apply observed hits to a chunk (delegates to oracle_auto)."""
        return _oa.apply_extraction_chunk(
            self.state, chunk, hits, epoch=self.epoch if epoch is None else str(epoch))

    async def validate(self, probe: Callable[..., Any], *, epoch: str | None = None,
                       modes: Any = None, ctx: Any = None, record: bool = True,
                       scopes: Any = None) -> dict[str, Any]:
        """Run oracle control validation on the attached plan (optional step).

        ``probe`` follows ``oracle_auto.run_experiment``: ``probe(text, positive,
        mode)`` returning a raw observation for the winning/attempted mode.  On a
        stable verdict the adapter stores ``mode`` and the full verdict so a
        subsequent :meth:`run` classifies hits with the validated rule.
        """
        if self._plan is None:
            raise ValueError(
                "validate() requires a plan built by oracle_auto.plan_experiment(); pass plan=...")
        result = await _oa.run_experiment(
            self._plan, probe, epoch=self.epoch if epoch is None else str(epoch),
            modes=modes, ctx=ctx, record=record, scopes=scopes)
        if result.get("stable"):
            self.mode = str(result.get("mode") or self.mode)
            verdict = result.get("verdict")
            if isinstance(verdict, Mapping):
                self.verdict = copy.deepcopy(dict(verdict))
                self.rule = self.verdict
        return result

    # -- extraction loop ---------------------------------------------------
    async def run(self, probe: Callable[..., Any], *, epoch: str | None = None,
                  classifier: Callable[..., Any] | None = None, mode: str | None = None,
                  rule: Any = None, max_chunks: int | None = None,
                  max_candidates: int | None = None, concurrency: int | None = None,
                  evidence_max_chars: int | None = None) -> BlindExtractionResult:
        """Probe chunks until the extraction is complete, exhausted or limited."""
        if not callable(probe):
            raise TypeError("BlindExtractionAdapter.run requires a callable probe(candidate, chunk)")
        clf = classifier if classifier is not None else self.classifier
        mode_eff = str(mode if mode is not None else self.mode).strip()
        rule_eff = rule if rule is not None else self.rule
        if rule_eff is not None and not isinstance(rule_eff, Mapping):
            raise TypeError("rule must be a mapping (effective rule or stable verdict)")
        if clf is None:
            if not mode_eff or not isinstance(rule_eff, Mapping):
                raise ValueError(
                    "BlindExtractionAdapter needs a hit classifier: pass classifier=..., or "
                    "mode= with a stable rule/verdict mapping")
            key = _oa.MODE_ALIASES.get(mode_eff.lower(), mode_eff.lower())
            if key not in _oa.MODES:
                raise ValueError(f"invalid oracle mode {mode_eff!r}; expected one of: "
                                 f"{', '.join(_oa.MODES)}")
        epoch_arg = self.epoch if epoch is None else str(epoch)
        chunk_limit = (self.max_chunks if max_chunks is None
                       else _clamp_int(max_chunks, 1, BLIND_MAX_CHUNKS, self.max_chunks))
        cand_limit = self.max_candidates if max_candidates is None else _clamp_int(
            max_candidates, 1, _oa.MAX_TOTAL_CANDIDATE_CAP, self.max_candidates or 1)
        parallel = (self.concurrency if concurrency is None
                    else _clamp_int(concurrency, 1, BLIND_MAX_CONCURRENCY, self.concurrency))
        ev_limit = (self.evidence_max_chars if evidence_max_chars is None
                    else _clamp_int(evidence_max_chars, 120, 8000, self.evidence_max_chars))

        evidence: list[dict[str, Any]] = []
        errors: list[str] = []
        chunk_log: list[dict[str, Any]] = []
        workflow_error = ""
        stop_reason = ""
        chunks_done = 0
        candidates_probed = 0

        async def classify(observation: Any, candidate: Mapping[str, Any]) -> bool:
            if clf is not None:
                return bool(await _acall(clf, (observation, candidate)))
            return bool(_oa.observation_hit(mode_eff, rule_eff, observation))

        while True:
            if chunks_done >= chunk_limit:
                stop_reason = "max_chunks"
                break
            next_kwargs: dict[str, Any] = {"epoch": epoch_arg}
            if cand_limit is not None:
                remaining = int(cand_limit) - candidates_probed
                if remaining <= 0:
                    stop_reason = "max_candidates"
                    break
                configured = _clamp_int(self.state.get("chunk_size"),
                                        _oa.DEFAULT_CHUNK_SIZE, 1, _oa.MAX_CHUNK_SIZE)
                next_kwargs["limit"] = min(configured, remaining)
            chunk = _oa.next_extraction_chunk(self.state, **next_kwargs)
            if not chunk.get("ok"):
                code = str(chunk.get("code") or "stopped")
                stop_reason = code
                if code not in _BLIND_CLEAN_STOPS:
                    workflow_error = code
                    errors.append(f"chunk[{code}]: {_clip_text(chunk.get('reason'), 300)}")
                break
            candidates = [item for item in (chunk.get("candidates") or [])
                          if isinstance(item, Mapping)]
            if not candidates:
                stop_reason = "no_candidates"
                break
            semaphore = asyncio.Semaphore(parallel)

            async def one(
                index: int, candidate: Mapping[str, Any],
                _chunk: Mapping[str, Any] = chunk,
            ) -> tuple[Mapping[str, Any], Any, bool, bool, str, int]:
                async with semaphore:
                    t0 = time.perf_counter()
                    observation: Any = None
                    raised = ""
                    try:
                        observation = await _acall(probe, (candidate, _chunk))
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:  # noqa: BLE001 - errored observation
                        raised = f"{type(exc).__name__}: {_clip_text(exc, 240)}"
                        observation = {"error": raised}
                    hit = False
                    if not raised:
                        try:
                            hit = bool(await classify(observation, candidate))
                        except asyncio.CancelledError:
                            raise
                        except Exception as exc:  # noqa: BLE001
                            errors.append(f"classify[{candidate.get('candidate')}]: "
                                          f"{type(exc).__name__}: {_clip_text(exc, 200)}")
                    else:
                        errors.append(f"probe[{candidate.get('candidate')}]: {raised}")
                    elapsed_ms = int((time.perf_counter() - t0) * 1000)
                    observation_snapshot, observation_truncated = _bounded_snapshot(observation, ev_limit)
                    return (candidate, observation_snapshot, observation_truncated,
                            bool(hit), raised, elapsed_ms)

            probed = await asyncio.gather(*(one(index, candidate)
                                             for index, candidate in enumerate(candidates)))
            hits: list[bool] = []
            for candidate, observation_snapshot, observation_truncated, hit, raised, elapsed_ms in probed:
                hits.append(bool(hit))
                evidence.append({
                    "kind": "blind.candidate",
                    "chunk_index": int(chunk.get("chunk_index") or 0),
                    "index": candidate.get("index"),
                    "candidate": str(candidate.get("candidate") or ""),
                    "match": candidate.get("match"),
                    "position": candidate.get("position"),
                    "probe": _clip_text(candidate.get("probe"), ev_limit),
                    "observation": observation_snapshot,
                    "observation_truncated": observation_truncated,
                    "hit": bool(hit), "error": raised, "elapsed_ms": elapsed_ms,
                })
            apply_result = _oa.apply_extraction_chunk(self.state, chunk, hits, epoch=epoch_arg)
            chunks_done += 1
            candidates_probed += len(candidates)
            hit_chars = [str(candidate.get("candidate") or "")
                         for candidate, was_hit in zip(candidates, hits) if was_hit]
            progress = _oa.extraction_progress(self.state)
            chunk_entry = {
                "kind": "blind.chunk", "chunk_index": int(chunk.get("chunk_index") or 0),
                "size": len(candidates), "hits": hit_chars,
                "apply_ok": bool(apply_result.get("ok")),
                "apply_code": str(apply_result.get("code") or ""),
                "apply_status": str(apply_result.get("status") or ""),
                "status": str(self.state.get("status") or ""),
                "prefix": str(self.state.get("prefix") or ""),
                "result": str(self.state.get("result") or ""),
                "progress": progress,
            }
            chunk_log.append(chunk_entry)
            evidence.append({**chunk_entry, "reason": _clip_text(apply_result.get("reason"), ev_limit)})
            if not apply_result.get("ok"):
                code = str(apply_result.get("code") or "apply_failed")
                workflow_error = code
                stop_reason = code
                errors.append(f"apply[{code}]: {_clip_text(apply_result.get('reason'), 300)}")
                break
            status = str(self.state.get("status") or apply_result.get("status") or "")
            if apply_result.get("done"):
                stop_reason = str(apply_result.get("code") or status or "done")
                break
            if status in ("max_length", "budget_exhausted"):
                stop_reason = status
                break

        final_status = str(self.state.get("status") or "")
        complete = final_status == "complete"
        if not stop_reason:
            stop_reason = final_status or "stopped"
        ok = (not workflow_error) and stop_reason in _BLIND_CLEAN_STOPS
        return BlindExtractionResult(
            ok=ok, complete=complete, status=final_status, stop_reason=stop_reason,
            result=str(self.state.get("result") or ""), prefix=str(self.state.get("prefix") or ""),
            epoch=self.epoch, strategy=str(self.state.get("strategy") or ""),
            mode=mode_eff, chunks=chunks_done, candidates_probed=candidates_probed,
            chunk_log=tuple(chunk_log), evidence=tuple(evidence), errors=tuple(errors),
            progress=_oa.extraction_progress(self.state), state=copy.deepcopy(self.state))


# --------------------------------------------------------------------------- #
# Optional registry / planner context
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class AdapterSpec:
    """Planner-facing description of one adapter."""

    name: str
    adapter: str
    summary: str
    callbacks: tuple[str, ...] = ()
    returns: str = ""
    methods: tuple[str, ...] = ()
    signals: tuple[str, ...] = ()
    limits: dict[str, Any] = field(default_factory=dict)
    notes: str = ""

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


ADAPTER_ALIASES: dict[str, str] = {
    "graph": "graph-traversal",
    "graph-traversal": "graph-traversal",
    "graph-idor": "graph-traversal",
    "template": "template-probe",
    "template-probe": "template-probe",
    "ssti": "template-probe",
    "concurrency": "concurrency",
    "race": "concurrency",
    "race-pow": "concurrency",
    "blind": "blind-extraction",
    "blind-extraction": "blind-extraction",
    "oracle-extraction": "blind-extraction",
}

ADAPTER_SPECS: tuple[AdapterSpec, ...] = (
    AdapterSpec(
        name="graph-traversal",
        adapter="GraphTraversalAdapter",
        summary="Bounded BFS over an injected relation graph with visited refs and "
                "(source, edge, target) evidence for object-level authorization review.",
        callbacks=("fetch_json(ref) -> JSON", "next_refs(node, ref) -> refs and/or {edge, ref} entries"),
        returns="GraphTraversalResult",
        methods=("run", "traverse"),
        signals=("graph", "related", "relation", "relationship", "edge", "node", "ref",
                 "idor", "traversal", "bfs", "tenant", "workspace", "gateway", "关系图", "遍历"),
        limits={"max_depth": GRAPH_MAX_DEPTH, "max_nodes": GRAPH_MAX_NODES,
                "max_edges": GRAPH_MAX_EDGES, "max_errors": GRAPH_MAX_ERRORS},
        notes="Pass several known start refs; follow returned edges only (no id guessing).",
    ),
    AdapterSpec(
        name="template-probe",
        adapter="TemplateProbeAdapter",
        summary="Generates template-evaluation probes per caller context and syntax family, "
                "and detects evaluated arithmetic fingerprints vs literal reflection.",
        callbacks=("send(probe) -> response (optional execution)",),
        returns="tuple[TemplateProbe, ...] / TemplateProbeReport",
        methods=("generate", "evaluate", "run"),
        signals=("template", "ssti", "render", "preview", "expression", "theme", "layout",
                 "compile", "模板", "渲染"),
        limits={"max_probes": TEMPLATE_MAX_PROBES, "max_contexts": TEMPLATE_MAX_CONTEXTS,
                "max_syntaxes": TEMPLATE_MAX_SYNTAXES},
        notes="Context template needs {payload}; expected product must not appear in the context.",
    ),
    AdapterSpec(
        name="concurrency",
        adapter="ConcurrencyAdapter",
        summary="Plans bounded race probes, admits them via business_logic.ProbeGate "
                "(scope/confirmation/rate/total budget) and runs an async transport.",
        callbacks=("transport(request, probe, index) -> response",
                   "request_builder(probe, index) -> request (optional)",
                   "evaluator(probe, attempts) -> bool|mapping (optional)",
                   "readback(probe, attempts) -> state (optional)"),
        returns="ConcurrencyRunResult",
        methods=("plan", "run"),
        signals=("race", "concurrent", "concurrency", "idempotent", "replay", "coupon",
                 "stock", "balance", "quota", "pow", "challenge", "throttle", "rate-limit",
                 "double-spend", "oversell", "竞态", "并发", "幂等", "重放", "限流"),
        limits={"max_concurrency": _bl.MAX_RACE_CONCURRENCY,
                "requests_per_probe": _bl.MAX_RACE_REQUESTS_PER_PROBE,
                "max_total_requests": _bl.MAX_RACE_TOTAL_REQUESTS,
                "max_rps": _bl.MAX_RACE_RPS, "max_probes": _bl.MAX_RACE_PROBES},
        notes="No scope means the gate denies; high-impact probes need confirm_high_impact=True.",
    ),
    AdapterSpec(
        name="blind-extraction",
        adapter="BlindExtractionAdapter",
        summary="Drives oracle_auto's epoch-bound chunk extraction with an async probe and "
                "hit classification (stable oracle verdict/rule or custom classifier).",
        callbacks=("probe(candidate, chunk) -> observation",
                   "classifier(observation, candidate) -> bool (optional)",
                   "control_probe(text, positive, mode) -> observation for validate() (optional)"),
        returns="BlindExtractionResult",
        methods=("validate", "run", "next_chunk", "apply_chunk", "progress"),
        signals=("blind", "oracle", "extraction", "chunk", "character-by-character",
                 "no-output", "oob", "callback", "timing", "injection", "exfil",
                 "盲注", "无回显", "提取", "oracle"),
        limits={"max_chunks": BLIND_MAX_CHUNKS, "max_concurrency": BLIND_MAX_CONCURRENCY,
                "max_total_candidates": _oa.MAX_TOTAL_CANDIDATE_CAP},
        notes="Validate controls first (validate()); failed/probe-error observations never hit.",
    ),
)

ADAPTER_CLASSES: dict[str, type] = {
    "graph-traversal": GraphTraversalAdapter,
    "template-probe": TemplateProbeAdapter,
    "concurrency": ConcurrencyAdapter,
    "blind-extraction": BlindExtractionAdapter,
}


def _canonical_adapter_name(name: Any) -> str:
    key = str(name or "").strip().lower()
    return ADAPTER_ALIASES.get(key, key)


class AdapterRegistry:
    """Small optional registry so callers can build adapters by capability name."""

    def __init__(self, specs: Iterable[AdapterSpec] = (),
                 factories: Mapping[str, type] | None = None) -> None:
        self._specs: dict[str, AdapterSpec] = {}
        self._factories: dict[str, type] = {}
        lookup = {(_canonical_adapter_name(key)): value for key, value in (factories or {}).items()}
        for spec in specs:
            self.register(spec, lookup.get(spec.name))

    def register(self, spec: AdapterSpec, factory: type | None = None) -> AdapterSpec:
        self._specs[spec.name] = spec
        if factory is not None:
            self._factories[spec.name] = factory
        return spec

    def names(self) -> tuple[str, ...]:
        return tuple(self._specs)

    def specs(self) -> tuple[AdapterSpec, ...]:
        return tuple(self._specs.values())

    def spec(self, name: str) -> AdapterSpec | None:
        return self._specs.get(_canonical_adapter_name(name))

    def factory(self, name: str) -> type | None:
        return self._factories.get(_canonical_adapter_name(name))

    def create(self, name: str, **kwargs: Any) -> Any:
        key = _canonical_adapter_name(name)
        factory = self._factories.get(key)
        if factory is None:
            raise KeyError(f"unknown capability adapter {name!r}; available: {', '.join(self._specs)}")
        return factory(**kwargs)

    def describe(self) -> list[dict[str, Any]]:
        return [spec.as_dict() for spec in self._specs.values()]


ADAPTER_REGISTRY = AdapterRegistry(ADAPTER_SPECS, ADAPTER_CLASSES)


def create_adapter(name: str, **kwargs: Any) -> Any:
    """Build an adapter by capability name or alias (see ``ADAPTER_ALIASES``)."""
    wire_specialist_adapters()
    return ADAPTER_REGISTRY.create(name, **kwargs)


def _signal_match(signal: str, text: str, tokens: set[str]) -> bool:
    key = signal.lower()
    if key.isascii():
        if key in tokens or key.replace("_", "-") in tokens:
            return True
        # Hyphenated signals also match their space-separated phrase, so
        # "line-protocol" matches "line protocol" and "prompt-injection"
        # matches "prompt injection" without needing a bare ambiguous token.
        return "-" in key and key.replace("-", " ") in text
    return key in text


def suggest_adapters(hints: Any = None) -> tuple[str, ...]:
    """Rank adapter names by generic capability signals in ``hints``.

    ``hints`` may be a string or an iterable of strings (task brief keywords,
    hypothesis text, ...).  With no hints all adapter names are returned in
    catalog order.  This is a lexical hint only; it never proves a capability.
    """
    wire_specialist_adapters()
    if hints is None:
        return tuple(spec.name for spec in ADAPTER_SPECS)
    text = " ".join(str(item) for item in hints) if not isinstance(hints, str) else hints
    text = text.lower()
    if isinstance(hints, str) and not text.strip():
        return tuple(spec.name for spec in ADAPTER_SPECS)
    tokens = set(re.findall(r"[a-z0-9_-]+", text))
    # Domain specialists are more specific than the generic adapters, so when
    # both match they are ranked first (e.g. "AI ... RAG ... tenant" leads with
    # ai-app-assessment rather than graph-traversal's generic "tenant" token).
    specialist_names = set(SPECIALIST_ADAPTER_NAMES)
    primary: list[str] = []
    secondary: list[str] = []
    for spec in ADAPTER_SPECS:
        if any(_signal_match(signal, text, tokens) for signal in spec.signals):
            (primary if spec.name in specialist_names else secondary).append(spec.name)
    return tuple(primary + secondary)


def build_planner_context(hints: Any = None, *,
                          max_hint_chars: int = 1600) -> dict[str, Any]:
    """Return a JSON-serialisable catalog of adapters for planner prompts/tools.

    The default catalog carries the generic + specialist adapter specs and the
    short alias map only.  Passing ``hints`` optionally adds the suggested
    adapter names and a *bounded* specialist hint block (at most
    ``max_hint_chars`` characters); the long specialist prose is never part of
    the default catalog, keeping prompt growth small.
    """
    wire_specialist_adapters()
    present_specialists = [spec.name for spec in ADAPTER_SPECS
                           if spec.name in SPECIALIST_ADAPTER_NAMES]
    catalog: dict[str, Any] = {
        "version": ADAPTER_VERSION,
        "kind": "qsight.capability_adapters.catalog",
        "adapters": [spec.as_dict() for spec in ADAPTER_SPECS],
        "aliases": dict(ADAPTER_ALIASES),
        "specialist_adapters": present_specialists,
        "notes": [
            "Adapters are passive and target-independent: inject fetch_json/next_refs, send, "
            "transport or probe callbacks.",
            "Every adapter result exposes as_dict() with evidence and stop_reason; hard limits are clamped.",
            "Use ADAPTER_REGISTRY.create(name, **kwargs) or construct the adapter class directly.",
            "Specialist families (AI app / firmware binary / raw line protocol) are wired by default; "
            "pass hints= for suggested names and a bounded specialist hint block.",
        ],
    }
    if hints is not None:
        catalog["suggested"] = list(suggest_adapters(hints))
        try:
            from qsight.core import specialist_adapters as _sa
            block = _sa.specialist_hint_block(hints, max_chars=int(max_hint_chars or 0))
        except Exception:  # optional specialist prose must never break the catalog
            block = ""
        if block:
            catalog["specialist_hints"] = block
    return catalog


#: Alias for planners that look for a catalog function.
adapter_catalog = build_planner_context


# --------------------------------------------------------------------------- #
# default specialist wiring (import-time, idempotent, failure-tolerant)
# --------------------------------------------------------------------------- #
#: Capability names of the specialist families that should be visible by default.
SPECIALIST_ADAPTER_NAMES: tuple[str, ...] = (
    "ai-app-assessment", "firmware-binary", "raw-line-protocol",
)

_SPECIALIST_WIRING_ATTEMPTED = False


def wire_specialist_adapters(*, force: bool = False) -> tuple[str, ...]:
    """Register the specialist families into the default registry.

    Idempotent and safe to call from either import order: the specialist module
    is imported lazily, a still-initializing (circular) module is skipped, and
    any failure leaves the four generic adapters untouched.  Returns the
    specialist names present in ``ADAPTER_REGISTRY`` afterwards.
    """
    global _SPECIALIST_WIRING_ATTEMPTED
    present = tuple(name for name in SPECIALIST_ADAPTER_NAMES
                    if name in ADAPTER_REGISTRY.names())
    if len(present) == len(SPECIALIST_ADAPTER_NAMES) and not force:
        _SPECIALIST_WIRING_ATTEMPTED = True
        return present
    try:
        from qsight.core import specialist_adapters as _sa
    except Exception:  # pragma: no cover - optional module must not break routing
        return present
    if not hasattr(_sa, "SPECIALIST_ADAPTER_SPECS"):
        # specialist_adapters is still executing its top-level import; it wires
        # itself at the end of its module, so do nothing here.
        return present
    _SPECIALIST_WIRING_ATTEMPTED = True
    try:
        _sa.install_specialist_adapters(ADAPTER_REGISTRY)
    except Exception:  # pragma: no cover - keep the generic registry usable
        return present
    return tuple(name for name in SPECIALIST_ADAPTER_NAMES
                 if name in ADAPTER_REGISTRY.names())


# Make the specialist families visible by default as soon as this module loads.
wire_specialist_adapters()


__all__ = [
    "ADAPTER_VERSION",
    "GRAPH_MAX_DEPTH",
    "GRAPH_MAX_NODES",
    "GRAPH_MAX_EDGES",
    "GRAPH_MAX_ERRORS",
    "TEMPLATE_MAX_PROBES",
    "TEMPLATE_SYNTAXES",
    "DEFAULT_TEMPLATE_ARITHMETIC",
    "BLIND_MAX_CHUNKS",
    "BLIND_MAX_CONCURRENCY",
    "GraphEdge",
    "GraphNode",
    "GraphTraversalResult",
    "GraphTraversalAdapter",
    "TemplateEvaluation",
    "detect_template_evaluation",
    "TemplateProbe",
    "TemplateProbeResult",
    "TemplateProbeReport",
    "TemplateProbeAdapter",
    "ConcurrencyAttempt",
    "ConcurrencyProbeResult",
    "ConcurrencyRunResult",
    "ConcurrencyAdapter",
    "BlindExtractionResult",
    "BlindExtractionAdapter",
    "AdapterSpec",
    "AdapterRegistry",
    "ADAPTER_SPECS",
    "ADAPTER_REGISTRY",
    "ADAPTER_ALIASES",
    "create_adapter",
    "build_planner_context",
    "adapter_catalog",
    "suggest_adapters",
    "SPECIALIST_ADAPTER_NAMES",
    "wire_specialist_adapters",
]
