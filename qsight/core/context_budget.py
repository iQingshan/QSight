"""Worker context budget + schema cost helpers (task-25).

The worker system prompt is assembled from many optional blocks.  At default
settings nothing here runs.  When ``settings.worker_context_profile ==
"compact"`` the worker calls :func:`compact_worker_system` once before the
first model turn:

* **pinned** sections (safety rails, OPSEC, untrusted-data rule, current
  intent, authorization boundary, write-back / finish contract, output
  ``@out:`` handles, credentials) are never dropped;
* low-value dynamic sections (old endpoint history, battle summary, tactic
  cards ...) are compressed first, then omitted if the budget still does not
  fit;
* non-pinned high-value sections (environment facts, evidence summaries) are
  capped only after lower-value sections are gone.

The trimmer is pure (no DB/global state) so it is easy to test and cannot make
network or storage side effects.  The module also provides pure schema
compression / measurement helpers; they are intentionally not wired into model
binding by default (changing tool schemas is an A/B decision).
"""

from __future__ import annotations

import json
import re
from typing import Any, Iterable, Mapping

__all__ = [
    "DEFAULT_WORKER_CONTEXT_MAX_CHARS",
    "HIGH_HEADING_MARKERS",
    "LOW_HEADING_MARKERS",
    "PINNED_HEADING_MARKERS",
    "compact_context",
    "compact_worker_context",
    "compact_json_schema",
    "compact_schema",
    "compact_tool_schema",
    "compact_tool_schemas",
    "compact_worker_system",
    "compress_schema",
    "estimate_tokens",
    "fit_worker_context",
    "fit_worker_prompt",
    "measure_schemas",
    "measure_tool_schemas",
    "profile",
    "schema_chars",
    "schema_report",
    "tool_schema_report",
    "trim_worker_context",
    "trim_worker_prompt",
    "worker_context_max_chars",
]

DEFAULT_WORKER_CONTEXT_MAX_CHARS = 16_000

#: Sections that must survive compaction (safety / contract / current intent /
#: evidence handles / credentials).  Matched as substrings of the heading.
PINNED_HEADING_MARKERS: tuple[str, ...] = (
    "边界（红线）", "假设与验证", "任务模式", "本次意图", "本次剧本",
    "边发现边写回", "最后一公里", "深挖与组合链", "怎么决定下一步动作",
    "复杂/组合场景", "收尾（必做）", "目录扫描", "战役 / 世界模型",
    "操作约束", "授权边界", "结束前必须", "完成标准", "角色：",
    "已经落盘但还没读的输出", "已登记的凭据", "锚定资产", "可用技能",
)

#: Dynamic but relatively valuable sections; capped after low-value ones.
HIGH_HEADING_MARKERS: tuple[str, ...] = (
    "你手上已有的证据", "执行环境", "本任务已确认事实", "自动绑定的方法论",
)

#: Low-value / high-churn sections: compressed first and dropped if needed.
LOW_HEADING_MARKERS: tuple[str, ...] = (
    "最近打过的入口", "入口 × 维度", "覆盖台账", "已失效的结论",
    "本任务其他意图", "作战态势", "本任务的发现", "同类方向",
    "已经打穿的端点", "相关手法卡", "本次是真实授权测试",
)

#: Medium sections that are part of a preloaded skill body; never drop them
#: (only compress) so a dangling "## 自动绑定的方法论" header is avoided.
_KEEP_MEDIUM: frozenset[str] = frozenset({"步骤", "注意"})

#: Bracket-delimited safety tail blocks emitted by prompts.renderer.
_SAFETY_PREFIXES = ("[OPSEC", "[安全围栏", "[不可信数据规则")
_PROTECTED_PINNED = (
    "[OPSEC", "[安全围栏", "[不可信数据规则", "边界（红线）", "操作约束",
    "授权边界", "本次意图", "任务模式", "完成标准", "收尾（必做）",
    "边发现边写回", "结束前必须", "已经落盘但还没读的输出", "已登记的凭据",
)

_SECTION_SPLIT = re.compile(r"(?m)^(?=## |\[OPSEC|\[安全围栏|\[不可信数据规则\])")


def worker_context_max_chars(settings: Any = None) -> int:
    raw = getattr(settings, "worker_context_max_chars", DEFAULT_WORKER_CONTEXT_MAX_CHARS)
    try:
        val = int(raw or 0)
    except (TypeError, ValueError):
        val = 0
    if val <= 0:
        val = DEFAULT_WORKER_CONTEXT_MAX_CHARS
    return val


def profile(settings: Any = None) -> str:
    """Return ``off`` or ``compact`` for worker context compression."""
    raw = str(getattr(settings, "worker_context_profile", "off") or "off").strip().lower()
    return raw if raw in {"off", "compact"} else "off"


def _heading_of(text: str) -> str:
    first = str(text or "").splitlines()[0].strip() if str(text or "").strip() else ""
    if first.startswith("## "):
        return first[3:].strip()
    return first[:80]


def _is_safety_block(first_line: str) -> bool:
    return any(str(first_line or "").lstrip().startswith(p) for p in _SAFETY_PREFIXES)


def _priority(heading: str, text: str, *, first_line: str = "") -> int:
    """0=pinned, 1=high, 2=medium, 3=low."""
    if _is_safety_block(first_line or heading):
        return 0
    if any(m in heading for m in PINNED_HEADING_MARKERS):
        return 0
    # Evidence handles are the "read it back" contract: never drop them.
    if "@out:" in str(text or "") or "evidence#" in str(text or ""):
        return 0
    if any(m in heading for m in HIGH_HEADING_MARKERS):
        return 1
    if any(m in heading for m in LOW_HEADING_MARKERS):
        return 3
    return 2


def _split_sections(text: str) -> list[dict[str, Any]]:
    raw = str(text or "")
    parts = [p for p in _SECTION_SPLIT.split(raw) if p != ""]
    if not parts:
        return []
    sections: list[dict[str, Any]] = []
    for i, chunk in enumerate(parts):
        first_line = chunk.splitlines()[0].strip() if chunk.splitlines() else ""
        heading = _heading_of(chunk) if first_line.startswith("## ") else (
            first_line[:80] if first_line else ("(preamble)" if i == 0 else "(section)")
        )
        prio = _priority(heading, chunk, first_line=first_line)
        if i == 0 and not first_line.startswith("## ") and not _is_safety_block(first_line):
            # Preamble (e.g. the worker identity paragraph) is always kept.
            heading = "(preamble)"
            prio = 0
        sections.append({
            "idx": i, "heading": heading, "text": chunk,
            "orig_len": len(chunk), "priority": prio,
            "dropped": False, "protected": any(
                str(part) in heading or str(part) in first_line
                for part in _PROTECTED_PINNED
            ),
        })
    return sections


def _clip_section(text: str, cap: int) -> tuple[str, bool]:
    """Clip a section to ``cap`` chars while keeping its heading visible."""
    raw = str(text or "")
    if len(raw) <= int(cap):
        return raw, False
    lines = raw.splitlines()
    head = lines[0] if lines else ""
    # Keep @out / evidence handles at the tail even when a pinned section is
    # clipped for an extreme budget: dropping them would make evidence unreadable.
    handles = [ln.strip() for ln in lines if "@out:" in ln or "evidence#" in ln]
    handle_tail = ("\n…[证据句柄保留] " + " | ".join(handles[:4])) if handles else ""
    body = raw[len(head):]
    note = f"\n…[已压缩：原 {len(raw)} 字符，保留摘要]"
    room = max(0, int(cap) - len(head) - len(note) - len(handle_tail))
    clipped = head + body[:room].rstrip() + handle_tail + note
    if len(clipped) > int(cap):
        tail = handle_tail + note
        clipped = head + body[:max(0, int(cap) - len(head) - len(tail))] + tail
        if len(clipped) > int(cap):
            clipped = clipped[:int(cap)]
    return clipped, True


def _total(sections: Iterable[dict[str, Any]]) -> int:
    return sum(len(s["text"]) for s in sections if not s.get("dropped"))


def compact_worker_system(text: str, *, max_chars: int = DEFAULT_WORKER_CONTEXT_MAX_CHARS,
                          low_cap_chars: int = 450, medium_cap_chars: int = 900,
                          high_cap_chars: int = 2200) -> tuple[str, dict[str, Any]]:
    """Compress worker dynamic context to ``max_chars`` while keeping pinned parts.

    Returns ``(text, report)``.  If ``text`` already fits, it is returned
    unchanged and ``report['changed']`` is False.  The report mirrors the
    planner section-budget report shape (``original_chars``, ``fitted_chars``,
    ``compressed``, ``dropped``, ``pinned_kept`` ...).
    """
    raw = str(text or "")
    max_chars = max(600, int(max_chars or DEFAULT_WORKER_CONTEXT_MAX_CHARS))
    low_cap = max(120, int(low_cap_chars or 450))
    medium_cap = max(200, int(medium_cap_chars or 900))
    high_cap = max(400, int(high_cap_chars or 2200))
    report: dict[str, Any] = {
        "changed": False, "original_chars": len(raw), "fitted_chars": len(raw),
        "max_chars": max_chars, "sections_total": 0, "sections_kept": 0,
        "compressed": [], "dropped": [], "pinned_kept": [],
        "budget_chars": max_chars, "over_budget": False,
    }
    if not raw:
        return raw, report
    if len(raw) <= max_chars:
        report["sections_total"] = len(_split_sections(raw))
        report["sections_kept"] = report["sections_total"]
        return raw, report

    sections = _split_sections(raw)
    if not sections:
        # No recognizable sections: fall back to a bounded tail truncation.
        out = raw[: max_chars - 120] + "\n…[compact profile 已截断]"
        report.update({"changed": True, "fitted_chars": len(out), "over_budget": True})
        return out, report

    note_reserve = min(260, max(160, max_chars // 8))
    budget = max(200, max_chars - note_reserve)

    def apply_clip(prio: int, cap: int) -> None:
        for s in sections:
            if s.get("dropped") or int(s["priority"]) != prio:
                continue
            new, did = _clip_section(s["text"], cap)
            if did:
                s["text"] = new

    def drop_priority(prio: int, *, skip: frozenset[str] = frozenset()) -> None:
        candidates = [
            s for s in sections
            if not s.get("dropped") and int(s["priority"]) == prio
            and s["heading"] not in skip
        ]
        candidates.sort(key=lambda s: (-len(s["text"]), -int(s["idx"])))
        for s in candidates:
            if _total(sections) <= budget:
                break
            s["dropped"] = True

    # 1) Low-value dynamic sections are compressed first.
    apply_clip(3, low_cap)
    # 2) Still over: omit low-value sections, biggest first.
    if _total(sections) > budget:
        drop_priority(3)
    # 3) Medium sections (preloaded skill bodies etc.) get compressed.
    if _total(sections) > budget:
        apply_clip(2, medium_cap)
    # 4) Still over: omit non-protected medium sections (skill steps/notes stay).
    if _total(sections) > budget:
        drop_priority(2, skip=_KEEP_MEDIUM)
    # 5) Cap high-value dynamic sections (env/evidence summaries).
    if _total(sections) > budget:
        apply_clip(1, high_cap)
    # 6) Still over: shrink high-value sections further (never drop evidence).
    if _total(sections) > budget:
        apply_clip(1, max(300, high_cap // 2))
    # 7) Last resort: shrink pinned sections, longest / least-protected first.
    if _total(sections) > budget:
        pinned = [s for s in sections if not s.get("dropped") and int(s["priority"]) == 0]
        pinned.sort(key=lambda s: (1 if s.get("protected") else 0, -len(s["text"])))
        for s in pinned:
            if _total(sections) <= budget:
                break
            excess = _total(sections) - budget
            target = max(120, len(s["text"]) - excess - 20)
            new, did = _clip_section(s["text"], target)
            if did:
                s["text"] = new

    kept = [s for s in sections if not s.get("dropped")]
    out = "\n\n".join(s["text"] for s in kept)
    # Hard safety net: guarantee the stated budget even for adversarial input.
    if len(out) > max_chars:
        out = out[: max(0, max_chars - 160)].rstrip()
        report["over_budget"] = True
        tail = "\n\n…[compact profile 触发硬上限；完整内容用 node_detail/fetch_output 取回]"
        out = out[: max(0, max_chars - len(tail))] + tail
    changed = out != raw
    if changed:
        note = (
            f"\n\n（worker compact profile：{len(raw)}→{len(out)} 字符；"
            f"压缩 {sum(1 for s in kept if len(s['text']) < s['orig_len'])} 段、"
            f"省略 {sum(1 for s in sections if s.get('dropped'))} 段；"
            "安全/契约/当前意图/证据句柄已保留，完整正文可用 node_detail/traffic_get/fetch_output 取回。）"
        )
        out = out + note
        if len(out) > max_chars:
            out = out[: max(0, max_chars - len(note))].rstrip() + note
    kept = [s for s in sections if not s.get("dropped")]
    compressed = [
        {"heading": s["heading"], "before": int(s["orig_len"]), "after": len(s["text"])}
        for s in kept if len(s["text"]) != int(s["orig_len"])
    ]
    report.update({
        "changed": changed,
        "fitted_chars": len(out),
        "sections_total": len(sections),
        "sections_kept": len(kept),
        "compressed": compressed,
        "dropped": [s["heading"] for s in sections if s.get("dropped")],
        "pinned_kept": [s["heading"] for s in kept if int(s["priority"]) == 0],
    })
    return out, report


# Common aliases for callers/tests.
trim_worker_context = compact_worker_system
fit_worker_context = compact_worker_system
compact_context = compact_worker_system
compact_worker_context = compact_worker_system
trim_worker_prompt = compact_worker_system
fit_worker_prompt = compact_worker_system


# --------------------------------------------------------------------------- #
# Schema compression / measurement (pure; not wired into model binding)
# --------------------------------------------------------------------------- #
def _clip_text(value: Any, limit: int) -> Any:
    if not isinstance(value, str):
        return value
    text = " ".join(value.split())
    limit = max(8, int(limit or 0))
    if len(text) <= limit:
        return text
    return text[: max(1, limit - 1)].rstrip() + "…"


def _compact_value(value: Any, *, description_limit: int, property_description_limit: int,
                   depth: int) -> Any:
    if isinstance(value, Mapping):
        return compact_json_schema(
            value, description_limit=description_limit,
            property_description_limit=property_description_limit, depth=depth,
        )
    if isinstance(value, list):
        return [
            _compact_value(v, description_limit=description_limit,
                           property_description_limit=property_description_limit, depth=depth)
            for v in value
        ]
    return value


def compact_json_schema(schema: Any, *, description_limit: int = 160,
                        property_description_limit: int = 80,
                        depth: int = 0) -> Any:
    """Return a copy of a JSON/OpenAI schema with long descriptions clipped.

    Structural keys (``type`` / ``properties`` / ``required`` / ``enum`` /
    ``items`` / ``anyOf`` ...) are preserved; only human-readable description
    text is shortened.  This is safe for the model's tool contract and is
    measured (not enabled) by default.
    """
    if not isinstance(schema, Mapping):
        return _compact_value(schema, description_limit=description_limit,
                              property_description_limit=property_description_limit, depth=depth)
    limit = description_limit if depth == 0 else property_description_limit
    out: dict[str, Any] = {}
    for key, val in schema.items():
        k = str(key)
        if k == "description":
            out[k] = _clip_text(val, limit)
        elif k in {"properties", "patternProperties", "$defs", "definitions"} and isinstance(val, Mapping):
            out[k] = {
                str(pk): compact_json_schema(
                    pv, description_limit=description_limit,
                    property_description_limit=property_description_limit,
                    depth=depth + 1,
                )
                for pk, pv in val.items()
            }
        elif k in {"items", "additionalProperties", "contains", "not", "if", "then", "else",
                   "anyOf", "oneOf", "allOf", "prefixItems", "parameters", "function",
                   "schema", "input_schema", "inputSchema", "returns", "output"}:
            out[k] = _compact_value(
                val, description_limit=description_limit,
                property_description_limit=property_description_limit, depth=depth + 1,
            )
        else:
            out[k] = val
    return out


def compact_schema(schema: Any, *, description_limit: int = 160,
                   property_description_limit: int = 80) -> Any:
    return compact_json_schema(
        schema, description_limit=description_limit,
        property_description_limit=property_description_limit,
    )


compress_schema = compact_schema


def schema_chars(schema: Any) -> int:
    try:
        return len(json.dumps(schema, ensure_ascii=False, default=str))
    except Exception:  # pragma: no cover - defensive
        return len(str(schema))


def estimate_tokens(text: Any) -> int:
    """Rough token estimate for relative comparisons (chars / 3; never 0)."""
    return max(1, int(len(str(text or "")) // 3) + 1)


def schema_report(schemas: Iterable[Any], *, top: int = 5) -> dict[str, Any]:
    """Summarize schema sizes; ``schemas`` may be dicts or ``(name, dict)`` pairs."""
    items: list[tuple[str, int]] = []
    for i, item in enumerate(schemas or ()):
        if isinstance(item, tuple) and len(item) == 2:
            name, schema = str(item[0]), item[1]
        else:
            schema = item
            name = (str((schema or {}).get("name") or f"tool#{i}")
                    if isinstance(schema, Mapping) else f"tool#{i}")
        items.append((name, schema_chars(schema)))
    total = sum(n for _, n in items)
    largest = sorted(items, key=lambda kv: (-kv[1], kv[0]))[: max(1, int(top or 5))]
    return {
        "count": len(items),
        "total_chars": total,
        "avg_chars": int(total / len(items)) if items else 0,
        "token_est": estimate_tokens("x" * total) if total else 0,
        "largest": [{"tool": n, "chars": c} for n, c in largest],
    }


measure_schemas = schema_report


def tool_schema_dicts(tools: Iterable[Any]) -> list[tuple[str, dict[str, Any]]]:
    """Convert LangChain tools to OpenAI function schemas (best effort)."""
    out: list[tuple[str, dict[str, Any]]] = []
    for tool in tools or ():
        name = str(getattr(tool, "name", "") or "")
        try:
            from langchain_core.utils.function_calling import convert_to_openai_tool

            schema = convert_to_openai_tool(tool)
        except Exception:  # pragma: no cover - optional dependency/path
            schema = {"name": name, "description": str(getattr(tool, "description", "") or "")}
        out.append((name, schema if isinstance(schema, dict) else {"name": name, "schema": schema}))
    return out


def measure_tool_schemas(tools: Iterable[Any], *, top: int = 5) -> dict[str, Any]:
    return schema_report(tool_schema_dicts(tools), top=top)


def tool_schema_report(tools: Iterable[Any], *, top: int = 5) -> dict[str, Any]:
    return measure_tool_schemas(tools, top=top)


def compact_tool_schema(tool: Any, *, description_limit: int = 160,
                        property_description_limit: int = 80) -> dict[str, Any]:
    """Return a compressed OpenAI schema for one tool (no binding side effects)."""
    name = str(getattr(tool, "name", "") or "")
    try:
        from langchain_core.utils.function_calling import convert_to_openai_tool

        raw = convert_to_openai_tool(tool)
    except Exception:  # pragma: no cover
        raw = {"name": name, "description": str(getattr(tool, "description", "") or "")}
    compressed = compact_json_schema(
        raw, description_limit=description_limit,
        property_description_limit=property_description_limit,
    )
    return compressed if isinstance(compressed, dict) else {"name": name, "schema": compressed}


def compact_tool_schemas(tools: Iterable[Any], *, description_limit: int = 160,
                         property_description_limit: int = 80) -> list[dict[str, Any]]:
    return [
        compact_tool_schema(t, description_limit=description_limit,
                            property_description_limit=property_description_limit)
        for t in (tools or ())
    ]
