"""worker trace / evidence 句柄：把执行轨迹与证据变成可检索、可回取的引用。

为什么要有这一层（docs/316 §5.2 / docs/312 #10 / docs/314 §5）
-------------------------------------------------------------
旧版 ``search_all_worker_traces`` 直接把 activity 的 ``body[:600]`` 拼进上下文，
``get_worker_trace`` 又把整条意图的步骤原文倒回模型：命中的那一刻很爽，代价是
每次检索都重付一遍 token，而且真正长的响应（几万字符的工具输出、HTTP 响应）
既放不下、也说不清"这条证据到底存在哪"。``tool_runs`` 里的 tool/target/error
也完全没被检索到。

这里做的是 **句柄层**，不是新的漏洞工具：

* 句柄只是一条**任务内有效、可校验的引用**，不携带大正文：

  ======================  =================================================
  ``@trace:a:<activity_id>``  activity 表的一步（worker/planner/工具活动）
  ``@trace:t:<tool_run_id>``  tool_runs 表的一次工具调用（tool/ok/ms/target/error）
  ``@trace:x:<exchange_id>``  exchanges 表的一条 HTTP 证据
  ``@trace:f:<finding_id>``   findings 表的一条漏洞证据
  ``@trace:e:<out_id>``       任意归档正文（out_store 内容寻址句柄）
  ======================  =================================================

* 搜索只返回 **句柄 + 有界预览**（单条、总量都有上限）；永远不把大正文塞回来。
* ``get_trace_handle`` 默认返回**有界摘要**；完整正文在第一次读取时归档进
  ``output_store``（``@out:<id>``），既能被 ``fetch_output`` 读，也能用
  ``offset/limit`` 分段读（单次 ≤ 4000 字符）。小正文才会整段显示。
* 任务隔离：读取时校验 ``task_id``；别的任务的句柄一律按"没找到"处理，不泄露
  存在性，也不返回正文。

接入方式（由 tools.py 的 owner 决定，本模块不自动注册任何工具）
----------------------------------------------------------------
* ``search_all_worker_traces`` → ``await search_trace_handles(ctx, query=...,
  exclude_intent=exclude_intent or ctx.intent_id, limit=limit)``
* ``get_worker_trace`` → ``await search_trace_handles(ctx, intent=intent_id,
  limit=limit, preview_chars=200)``
* 想给模型一个按句柄取详情的工具 → 注册 ``make_trace_tools(ctx)`` 里的
  ``get_trace_handle``（或把两个工具都注册；新增工具需更新 tool_surface 快照）。
* 通用证据：``archive_evidence(ctx, text)`` 得到 ``@trace:e:<id>``，
  ``get_evidence_handle(ctx, handle)`` 读回；``evidence_search`` 可直接把命中的
  activity/exchange/finding 转成 ``make_trace_handle("a"|"x"|"f", id)``。
"""

from __future__ import annotations

import re
from typing import Any, Iterable, Mapping

from qsight.core import output_store as _out_store

#: 句柄写法与解析式。只接受本模块造出来的形状，不接受任意文本/任意 SQL 片段。
TRACE_PREFIX = "@trace:"
HANDLE_RE = re.compile(r"^@?trace:([atxfe]):([0-9A-Za-z_-]{1,64})$", re.IGNORECASE)

#: out_store 的 id 形状（8–32 位十六进制）。
_OUT_ID_RE = re.compile(r"^[0-9a-f]{8,32}$")

KIND_ACTIVITY = "a"
KIND_TOOL_RUN = "t"
KIND_EXCHANGE = "x"
KIND_FINDING = "f"
KIND_EVIDENCE = "e"

KIND_NAMES = {
    KIND_ACTIVITY: "activity",
    KIND_TOOL_RUN: "tool_run",
    KIND_EXCHANGE: "exchange",
    KIND_FINDING: "finding",
    KIND_EVIDENCE: "evidence",
}

#: 搜索默认返回条数上限；再大就只会在上下文里制造新噪音。
DEFAULT_LIMIT = 8
#: 与旧 SearchTracesArgs.limit 的 le=50 对齐；真正防爆的是下面的输出预算。
MAX_RESULTS = 50
#: 搜索预览 / 详情摘要的默认长度与硬上限（客户端可调，但不能突破硬上限）。
SEARCH_PREVIEW_CHARS = 160
SUMMARY_PREVIEW_CHARS = 600
MAX_PREVIEW_CHARS = 2_000
#: 分段读取单次最多返回多少字符（与 out_store.MAX_FETCH 相比更保守）。
MAX_CHUNK = 4_000
DEFAULT_CHUNK = 2_000
#: 单次搜索输出的总字符预算（超出就截断并提示收窄条件）。
MAX_OUTPUT_CHARS = 8_000

#: source 别名 → 句柄 kind 集合。默认 "trace" 只搜 activity + tool_runs。
_SOURCE_ALIASES: dict[str, set[str]] = {
    "trace": {"a", "t"},
    "traces": {"a", "t"},
    "worker": {"a", "t"},
    "workers": {"a", "t"},
    "activity": {"a"},
    "activities": {"a"},
    "a": {"a"},
    "tool": {"t"},
    "tools": {"t"},
    "tool_run": {"t"},
    "tool_runs": {"t"},
    "toolrun": {"t"},
    "toolruns": {"t"},
    "t": {"t"},
    "exchange": {"x"},
    "exchanges": {"x"},
    "traffic": {"x"},
    "x": {"x"},
    "finding": {"f"},
    "findings": {"f"},
    "f": {"f"},
    "evidence": {"x", "f"},
    "all": {"a", "t", "x", "f"},
}


# --------------------------------------------------------------------------- #
# 句柄编解码（纯函数，不碰数据库）
# --------------------------------------------------------------------------- #
def make_trace_handle(kind: str, key: int | str) -> str:
    """造一个 ``@trace:<kind>:<key>`` 句柄；不校验数据库里是否存在。

    ``kind`` 为 a/t/x/f/e；a/t/x/f 的 ``key`` 是正整数行号，e 的 ``key`` 是
    out_store 的十六进制 id。拿到句柄后请用 ``get_trace_handle`` 校验/读取。
    """
    k = str(kind or "").strip().lower()
    if k not in KIND_NAMES:
        raise ValueError(f"未知的 trace 句柄类型：{kind!r}（应为 a/t/x/f/e）")
    raw = str(key if key is not None else "").strip()
    if k == KIND_EVIDENCE:
        if not _OUT_ID_RE.match(raw):
            raise ValueError(f"证据句柄的 key 应为 out_store id（8–32 位十六进制），收到 {key!r}")
    else:
        if not raw.isdigit() or len(raw) > 18 or int(raw) <= 0:
            raise ValueError(f"{KIND_NAMES[k]} 句柄的 key 应为正整数行号，收到 {key!r}")
    return f"{TRACE_PREFIX}{k}:{raw}"


def parse_trace_handle(handle: Any) -> tuple[str, str] | None:
    """解析并校验句柄形状；不合法返回 ``None``。合法返回 ``(kind, key)``。

    允许开头省略 ``@``、大小写 kind、首尾空白/引号/尖括号（模型复制时常带）。
    不在长文本里"找"句柄：必须整个入参就是一个句柄，避免把正文里的噪音当引用。
    """
    raw = str(handle if handle is not None else "").strip()
    raw = raw.strip("'\"`<>").strip()
    m = HANDLE_RE.fullmatch(raw)
    if not m:
        return None
    kind = m.group(1).lower()
    key = m.group(2)
    if kind == KIND_EVIDENCE:
        if not _OUT_ID_RE.fullmatch(key.lower()):
            return None
        return kind, key.lower()
    if not key.isdigit() or len(key) > 18 or int(key) <= 0:
        return None
    return kind, str(int(key))


# --------------------------------------------------------------------------- #
# 小工具：截断、SQL 参数
# --------------------------------------------------------------------------- #
def _clip(value: Any, limit: int) -> str:
    """把一段文本压成**单行有界预览**（折叠空白，不改变字符内容以外的顺序）。"""
    text = re.sub(r"\s+", " ", str(value or "")).strip()
    lim = max(8, int(limit or 8))
    if len(text) <= lim:
        return text
    cut = text[: max(1, lim - 1)].rstrip()
    return (cut + "…")[:lim]


def _head(value: Any, limit: int) -> str:
    """取正文前 ``limit`` 字符（保留换行，供详情摘要/偏移对齐）。"""
    text = str(value or "").replace("\x00", "")
    lim = max(1, int(limit or 1))
    if len(text) <= lim:
        return text
    return text[: lim - 1] + "…"


def _clamp_preview(value: Any, default: int) -> int:
    try:
        n = int(value)
    except (TypeError, ValueError):
        n = int(default)
    if n <= 0:
        n = int(default)
    return max(32, min(MAX_PREVIEW_CHARS, n))


def _clamp_limit(value: Any, default: int = DEFAULT_LIMIT) -> int:
    try:
        n = int(value)
    except (TypeError, ValueError):
        n = int(default)
    return max(1, min(MAX_RESULTS, n or default))


def _like(value: Any) -> str:
    """把用户输入转成 LIKE 模式并转义 %/_/\\：搜索词是字面量，不是通配符。"""
    raw = str(value or "")
    raw = raw.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{raw}%"


def _parse_sources(source: Any) -> set[str]:
    if isinstance(source, (list, tuple, set, frozenset)):
        tokens = [str(t).strip().lower() for t in source]
    else:
        tokens = [t.strip().lower() for t in re.split(r"[\s,;+|]+", str(source or "trace"))]
    kinds: set[str] = set()
    for token in tokens:
        kinds |= _SOURCE_ALIASES.get(token, set())
    return kinds or {"a", "t"}


def _intent_clause(intent: int, excluded: set[int]) -> tuple[str, list[int]]:
    """意图过滤：显式 ``intent>0`` 优先；否则排除一组 intent（含当前意图）。"""
    try:
        iid = int(intent or 0)
    except (TypeError, ValueError):
        iid = 0
    if iid > 0:
        return "intent_id=?", [iid]
    ex = sorted({int(v) for v in excluded if int(v) >= 0})
    if not ex:
        return "", []
    return "intent_id NOT IN (" + ",".join("?" for _ in ex) + ")", ex


async def _rows(ctx: Any, sql: str, args: Iterable[Any] = ()) -> list[dict[str, Any]]:
    """只读查询（走 store 的只读连接池）；表缺失/查询失败时静默当作无命中。"""
    fn = getattr(getattr(ctx, "store", None), "_fetchall", None)
    if fn is None:
        return []
    try:
        rows = await fn(sql, tuple(args))
    except Exception:
        return []
    return [dict(r) for r in (rows or [])]


# --------------------------------------------------------------------------- #
# 行 → 归一化条目（搜索与详情共用同一份渲染逻辑）
# --------------------------------------------------------------------------- #
def _activity_item(row: Mapping[str, Any]) -> dict[str, Any]:
    rid = int(row.get("id") or 0)
    return {
        "kind": KIND_ACTIVITY,
        "id": rid,
        "handle": make_trace_handle(KIND_ACTIVITY, rid),
        "intent_id": int(row.get("intent_id") or 0),
        "created_at": str(row.get("created_at") or ""),
        "title": str(row.get("title") or ""),
        "body": str(row.get("body") or ""),
        "worker": str(row.get("worker") or ""),
        "activity_kind": str(row.get("kind") or ""),
        "seq": int(row.get("seq") or 0),
    }


def _tool_run_item(row: Mapping[str, Any]) -> dict[str, Any]:
    rid = int(row.get("id") or 0)
    tool = str(row.get("tool") or "")
    intent_id = int(row.get("intent_id") or 0)
    ok = bool(row.get("ok"))
    ms = int(row.get("ms") or 0)
    decision = str(row.get("decision") or "")
    error = str(row.get("error") or "")
    target = str(row.get("target") or "")
    created_at = str(row.get("created_at") or "")
    lines = [
        f"tool_run #{rid} · {tool or '?'} · intent #{intent_id}",
        f"result: {'ok' if ok else 'FAIL'} · {ms}ms · decision={decision or '?'}",
    ]
    if target:
        lines.append(f"target: {target}")
    if error:
        lines.append(f"error: {error}")
    if created_at:
        lines.append(f"at: {created_at}")
    return {
        "kind": KIND_TOOL_RUN,
        "id": rid,
        "handle": make_trace_handle(KIND_TOOL_RUN, rid),
        "intent_id": intent_id,
        "created_at": created_at,
        "title": f"{tool or '?'} {'ok' if ok else 'FAIL'}",
        "body": "\n".join(lines),
        "tool": tool,
        "ok": ok,
        "ms": ms,
        "decision": decision,
        "error": error,
        "target": target,
    }


def _exchange_item(row: Mapping[str, Any]) -> dict[str, Any]:
    rid = int(row.get("id") or 0)
    method = str(row.get("method") or "").upper()
    url = str(row.get("url") or "")
    status = int(row.get("status") or 0)
    req_body = str(row.get("req_body") or "")
    resp_body = str(row.get("resp_body") or "")
    req_headers = str(row.get("req_headers") or "")
    resp_headers = str(row.get("resp_headers") or "")
    created_at = str(row.get("ts") or row.get("created_at") or "")
    intent_id = int(row.get("intent_id") or 0)
    lines = [
        f"{method} {url} -> {status}",
        f"exchange #{rid} · intent #{intent_id} · {created_at} · response {len(resp_body)} chars",
    ]
    if req_headers:
        lines += ["--- request headers ---", req_headers]
    if req_body:
        lines += ["--- request body ---", req_body]
    if resp_headers:
        lines += ["--- response headers ---", resp_headers]
    lines += ["--- response body ---", resp_body]
    return {
        "kind": KIND_EXCHANGE,
        "id": rid,
        "handle": make_trace_handle(KIND_EXCHANGE, rid),
        "intent_id": intent_id,
        "created_at": created_at,
        "title": f"{method} {url} -> {status}",
        "body": "\n".join(lines),
        "method": method,
        "url": url,
        "status": status,
        "req_body": req_body,
        "resp_body": resp_body,
    }


def _finding_item(row: Mapping[str, Any]) -> dict[str, Any]:
    rid = int(row.get("id") or 0)
    title = str(row.get("title") or "")
    evidence = str(row.get("evidence") or "")
    severity = str(row.get("severity") or "")
    status = str(row.get("status") or "")
    verify_state = str(row.get("verify_state") or "")
    intent_id = int(row.get("intent_id") or 0)
    created_at = str(row.get("created_at") or "")
    lines = [f"finding #{rid} · {title}"]
    meta = f"severity: {severity or '?'} · status: {status or '?'}"
    if verify_state:
        meta += f" · verify_state: {verify_state}"
    lines.append(meta)
    lines.append(f"intent: #{intent_id} · created_at: {created_at or '?'}")
    lines += ["--- evidence ---", evidence]
    return {
        "kind": KIND_FINDING,
        "id": rid,
        "handle": make_trace_handle(KIND_FINDING, rid),
        "intent_id": intent_id,
        "created_at": created_at,
        "title": title,
        "body": "\n".join(lines),
        "evidence": evidence,
        "severity": severity,
        "status": status,
        "verify_state": verify_state,
    }


# --------------------------------------------------------------------------- #
# 搜索：SQL 只做过滤 + 限量；输出永远有界
# --------------------------------------------------------------------------- #
async def _search_activity(ctx: Any, *, query: str, tool: str, intent: int,
                           excluded: set[int], limit: int) -> list[dict[str, Any]]:
    where = ["task_id=?"]
    args: list[Any] = [str(getattr(ctx, "task_id", "") or "")]
    clause, vals = _intent_clause(intent, excluded)
    if clause:
        where.append(clause)
        args += vals
    if tool:
        # activity 的 worker 通常是工具名（_instrument 记录），也有 worker='worker'、
        # title='flag_hunt' 这类；按 worker/title 子串匹配，不限制 kind，避免漏掉
        # 以 kind='system' 落盘的专用工具活动。
        pat = _like(tool).lower()
        where.append("(LOWER(worker) LIKE ? ESCAPE '\\'"
                     " OR LOWER(title) LIKE ? ESCAPE '\\')")
        args += [pat, pat]
    if query:
        pat = _like(query)
        where.append("(title LIKE ? ESCAPE '\\' OR body LIKE ? ESCAPE '\\'"
                     " OR worker LIKE ? ESCAPE '\\' OR kind LIKE ? ESCAPE '\\')")
        args += [pat, pat, pat, pat]
    sql = ("SELECT * FROM activity WHERE " + " AND ".join(where)
           + " ORDER BY id DESC LIMIT ?")
    rows = await _rows(ctx, sql, [*args, int(limit)])
    return [_activity_item(r) for r in rows if int(r.get("id") or 0) > 0]


async def _search_tool_runs(ctx: Any, *, query: str, tool: str, intent: int,
                            excluded: set[int], limit: int) -> list[dict[str, Any]]:
    where = ["task_id=?"]
    args: list[Any] = [str(getattr(ctx, "task_id", "") or "")]
    clause, vals = _intent_clause(intent, excluded)
    if clause:
        where.append(clause)
        args += vals
    if tool:
        where.append("LOWER(tool) LIKE ? ESCAPE '\\'")
        args.append(_like(tool).lower())
    if query:
        pat = _like(query)
        where.append("(tool LIKE ? ESCAPE '\\' OR target LIKE ? ESCAPE '\\'"
                     " OR error LIKE ? ESCAPE '\\' OR decision LIKE ? ESCAPE '\\')")
        args += [pat, pat, pat, pat]
    sql = ("SELECT * FROM tool_runs WHERE " + " AND ".join(where)
           + " ORDER BY id DESC LIMIT ?")
    rows = await _rows(ctx, sql, [*args, int(limit)])
    return [_tool_run_item(r) for r in rows if int(r.get("id") or 0) > 0]


async def _search_exchanges(ctx: Any, *, query: str, intent: int,
                            excluded: set[int], limit: int,
                            scan: int = 400) -> list[dict[str, Any]]:
    """在最近 ``scan`` 条 exchange 内检索（不扫全表；不产生任何新请求）。"""
    inner = ["task_id=?"]
    inner_args: list[Any] = [str(getattr(ctx, "task_id", "") or "")]
    clause, vals = _intent_clause(intent, excluded)
    if clause:
        inner.append(clause)
        inner_args += vals
    inner_args.append(int(scan))
    sql = ("SELECT * FROM (SELECT * FROM exchanges WHERE " + " AND ".join(inner)
           + " ORDER BY id DESC LIMIT ?)")
    args = list(inner_args)
    if query:
        pat = _like(query)
        sql += (" WHERE (url LIKE ? ESCAPE '\\' OR req_body LIKE ? ESCAPE '\\'"
                " OR resp_body LIKE ? ESCAPE '\\')")
        args += [pat, pat, pat]
    sql += " ORDER BY id DESC LIMIT ?"
    args.append(int(limit))
    rows = await _rows(ctx, sql, args)
    return [_exchange_item(r) for r in rows if int(r.get("id") or 0) > 0]


async def _search_findings(ctx: Any, *, query: str, intent: int,
                           excluded: set[int], limit: int,
                           scan: int = 200) -> list[dict[str, Any]]:
    inner = ["task_id=?"]
    inner_args: list[Any] = [str(getattr(ctx, "task_id", "") or "")]
    clause, vals = _intent_clause(intent, excluded)
    if clause:
        inner.append(clause)
        inner_args += vals
    inner_args.append(int(scan))
    sql = ("SELECT * FROM (SELECT * FROM findings WHERE " + " AND ".join(inner)
           + " ORDER BY id DESC LIMIT ?)")
    args = list(inner_args)
    if query:
        pat = _like(query)
        sql += (" WHERE (title LIKE ? ESCAPE '\\' OR evidence LIKE ? ESCAPE '\\'"
                " OR severity LIKE ? ESCAPE '\\' OR status LIKE ? ESCAPE '\\')")
        args += [pat, pat, pat, pat]
    sql += " ORDER BY id DESC LIMIT ?"
    args.append(int(limit))
    rows = await _rows(ctx, sql, args)
    return [_finding_item(r) for r in rows if int(r.get("id") or 0) > 0]


# --------------------------------------------------------------------------- #
# 渲染：引用行（搜索） vs 摘要（详情）
# --------------------------------------------------------------------------- #
def _ref_header(item: Mapping[str, Any]) -> str:
    k = str(item.get("kind") or "")
    handle = str(item.get("handle") or "")
    iid = int(item.get("intent_id") or 0)
    if k == KIND_ACTIVITY:
        body = str(item.get("body") or "")
        return (f"- {handle} · activity#{item.get('id')} · intent#{iid or '-'} · "
                f"seq={item.get('seq') or 0} · "
                f"{item.get('activity_kind') or '?'}/{item.get('worker') or '?'} · "
                f"{len(body)}B")
    if k == KIND_TOOL_RUN:
        return (f"- {handle} · tool_run#{item.get('id')} · intent#{iid or '-'} · "
                f"{item.get('tool') or '?'} · {'ok' if item.get('ok') else 'FAIL'} "
                f"{int(item.get('ms') or 0)}ms {item.get('decision') or ''}").rstrip()
    if k == KIND_EXCHANGE:
        return (f"- {handle} · exchange#{item.get('id')} · intent#{iid or '-'} · "
                f"{item.get('method') or '?'} {item.get('status') or 0} · "
                f"{_clip(item.get('url') or '', 100)} · "
                f"resp {len(str(item.get('resp_body') or ''))}B")
    if k == KIND_FINDING:
        return (f"- {handle} · finding#{item.get('id')} · intent#{iid or '-'} · "
                f"{item.get('severity') or '?'} · {item.get('status') or '?'} · "
                f"{_clip(item.get('title') or '', 80)}")
    return f"- {handle or '?'} · {_clip(item.get('title') or '', 80)}"


def _ref_preview(item: Mapping[str, Any], preview_chars: int) -> str:
    k = str(item.get("kind") or "")
    pv = max(8, int(preview_chars))
    if k == KIND_ACTIVITY:
        title = _clip(item.get("title") or "", 80)
        body = _clip(item.get("body") or "", pv)
        bits = []
        if title:
            bits.append(f"「{title}」")
        bits.append(f"预览: {body or '（空）'}")
        return "  " + " ".join(bits)
    if k == KIND_TOOL_RUN:
        bits = []
        if item.get("target"):
            bits.append(f"target={_clip(item['target'], 100)}")
        if item.get("error"):
            bits.append(f"error={_clip(item['error'], max(40, pv // 2))}")
        text = _clip(" · ".join(bits), pv) if bits else "（无 target/error）"
        return f"  预览: {text}"
    if k == KIND_EXCHANGE:
        text = _clip(item.get("resp_body") or item.get("req_body") or "", pv)
        return f"  预览: {text or '（空）'}"
    if k == KIND_FINDING:
        text = _clip(item.get("evidence") or "", pv)
        return f"  预览: {text or '（空）'}"
    return f"  预览: {_clip(item.get('body') or '', pv) or '（空）'}"


def render_trace_reference(item: Mapping[str, Any], *,
                           preview_chars: int = SEARCH_PREVIEW_CHARS) -> str:
    """把一条归一化条目渲染成**两行以内的有界引用**（句柄 + 预览）。"""
    pv = _clamp_preview(preview_chars, SEARCH_PREVIEW_CHARS)
    return _ref_header(item) + "\n" + _ref_preview(item, pv)


def _summary_header(item: Mapping[str, Any]) -> str:
    k = str(item.get("kind") or "")
    handle = str(item.get("handle") or "")
    iid = int(item.get("intent_id") or 0)
    if k == KIND_ACTIVITY:
        return (f"trace 句柄 {handle}（activity#{item.get('id')} · intent#{iid or '-'} · "
                f"seq={item.get('seq') or 0} · {item.get('activity_kind') or '?'}/"
                f"{item.get('worker') or '?'}）")
    if k == KIND_TOOL_RUN:
        return (f"trace 句柄 {handle}（tool_run#{item.get('id')} · intent#{iid or '-'} · "
                f"tool={item.get('tool') or '?'} · {'ok' if item.get('ok') else 'FAIL'} · "
                f"{int(item.get('ms') or 0)}ms · {item.get('decision') or '?'}）")
    if k == KIND_EXCHANGE:
        return (f"trace 句柄 {handle}（exchange#{item.get('id')} · intent#{iid or '-'} · "
                f"{item.get('method') or '?'} {item.get('status') or 0} · "
                f"{_clip(item.get('url') or '', 120)}）")
    if k == KIND_FINDING:
        return (f"trace 句柄 {handle}（finding#{item.get('id')} · intent#{iid or '-'} · "
                f"{item.get('severity') or '?'} · {item.get('status') or '?'} · "
                f"{_clip(item.get('title') or '', 100)}）")
    if k == KIND_EVIDENCE:
        return f"trace 证据 {handle}（通用归档正文）"
    return f"trace 句柄 {handle or '?'}"


def render_trace_summary(item: Mapping[str, Any], *,
                         preview_chars: int = SUMMARY_PREVIEW_CHARS,
                         out_handle: str = "") -> str:
    """把一条归一化条目渲染成**有界摘要**：元信息 + 正文头部 + 归档句柄。

    ``out_handle`` 是完整正文在 out_store 里的 ``@out:<id>``（为空表示未归档）。
    摘要最多显示 ``min(preview_chars, MAX_PREVIEW_CHARS)`` 个正文字符；超出部分
    不会被塞进返回值，而是提示用 ``@out:<id>`` / ``offset/limit`` 继续读。
    """
    body = str(item.get("body") or "")
    pv = _clamp_preview(preview_chars, SUMMARY_PREVIEW_CHARS)
    lines = [_summary_header(item)]
    if item.get("kind") == KIND_ACTIVITY and item.get("title"):
        lines.append(f"标题: {_clip(item['title'], 200)}")
    ts = str(item.get("created_at") or "")
    if ts:
        lines.append(f"时间: {ts}")
    lines.append(f"正文: {len(body)} 字符")
    if body:
        shown = _head(body, pv)
        truncated = len(body) > pv
        lines.append("预览: " + shown)
    else:
        shown, truncated = "", False
        lines.append("预览: （空）")
    oid = str(out_handle or "").replace("@out:", "").strip()
    if oid:
        if truncated:
            consumed = max(0, len(shown) - 1)  # _head 截断时末尾是省略号
            lines.append(
                f"…[已截断；完整正文已归档 @out:{oid}（共 {len(body)} 字符）。"
                f"用 fetch_output(id=\"{oid}\", offset={consumed}, limit={MAX_CHUNK}) 继续，"
                f"或 get_trace_handle(handle, offset=..., limit=...) 分段读，"
                f"单次最多 {MAX_CHUNK} 字符]"
            )
        else:
            lines.append(f"（正文较短，已完整显示；归档句柄 @out:{oid}）")
    elif truncated:
        lines.append(
            f"…[已截断；正文共 {len(body)} 字符。"
            f"用 get_trace_handle(handle, offset={max(0, len(shown) - 1)}, "
            f"limit={MAX_CHUNK}) 分段读]"
        )
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# 搜索入口
# --------------------------------------------------------------------------- #
async def search_trace_handles(
    ctx: Any,
    query: str = "",
    *,
    tool: str = "",
    intent: int = 0,
    exclude_intent: int = 0,
    include_self: bool = False,
    source: Any = "trace",
    limit: int = DEFAULT_LIMIT,
    preview_chars: int = SEARCH_PREVIEW_CHARS,
) -> str:
    """检索 worker 活动 / 工具调用 / 证据，返回有界预览 + 句柄。

    参数
    ----
    query : 关键词；activity 匹配 title/body/worker/kind，tool_runs 匹配
        tool/target/error/decision，exchange 匹配 url/req_body/resp_body，
        finding 匹配 title/evidence/severity/status。``%``/``_`` 按字面量处理。
    tool : 只看某个工具（子串匹配）：activity 看 ``worker``/tool 标题，
        tool_runs 看 ``tool``。给了 tool 时 evidence 来源会被跳过（避免过滤失效）。
    intent : >0 时只看这一条意图（此时忽略 exclude/自身排除，可查自己的步骤）。
    exclude_intent : 额外排除的意图 id（0=不额外排除）。
    include_self : 默认排除 ``ctx.intent_id``（与旧 ``search_all_worker_traces``
        一致）；True 时保留当前意图（以及 planner 的 intent#0 行）。
    source : ``"trace"``（默认，activity+tool_runs）、``"all"``
        （activity+tool_runs+exchange+finding）、``"evidence"``（exchange+finding），
        或 ``activity``/``tool``/``tool_run``/``exchange``/``finding`` 及逗号组合。
    limit : 最多返回多少条（1–50；输出总字符预算 8000 仍会二次截断）。
    preview_chars : 每条预览的字符上限（32–2000）。

    返回的是文本：头部说明命中/过滤条件，每条两行（句柄 + 预览），结尾给出读取
    提示。无命中时返回「无命中」+ 可操作建议；不会凭空造句柄。
    """
    q = str(query or "").strip()
    tool_f = str(tool or "").strip()
    try:
        iid = int(intent or 0)
    except (TypeError, ValueError):
        iid = 0
    lim = _clamp_limit(limit)
    pv = _clamp_preview(preview_chars, SEARCH_PREVIEW_CHARS)
    kinds = _parse_sources(source)

    excluded: set[int] = set()
    try:
        if int(exclude_intent or 0) > 0:
            excluded.add(int(exclude_intent))
    except (TypeError, ValueError):
        pass
    self_iid = int(getattr(ctx, "intent_id", 0) or 0)
    if not include_self and iid <= 0:
        excluded.add(self_iid)

    effective = set(kinds)
    evidence_skipped = False
    if tool_f and (effective & {"x", "f"}):
        # tool 过滤只对 activity/tool_runs 有定义；静默保留 exchange/finding 会让
        # 过滤失效，所以直接跳过并在头部说明。
        effective -= {"x", "f"}
        evidence_skipped = True

    items: list[dict[str, Any]] = []
    if "a" in effective:
        items += await _search_activity(ctx, query=q, tool=tool_f, intent=iid,
                                        excluded=excluded, limit=lim)
    if "t" in effective:
        items += await _search_tool_runs(ctx, query=q, tool=tool_f, intent=iid,
                                         excluded=excluded, limit=lim)
    if "x" in effective:
        items += await _search_exchanges(ctx, query=q, intent=iid,
                                         excluded=excluded, limit=lim)
    if "f" in effective:
        items += await _search_findings(ctx, query=q, intent=iid,
                                        excluded=excluded, limit=lim)

    items.sort(key=lambda it: (str(it.get("created_at") or ""),
                               int(it.get("id") or 0)), reverse=True)
    seen: set[str] = set()
    uniq: list[dict[str, Any]] = []
    for it in items:
        h = str(it.get("handle") or "")
        if h in seen:
            continue
        seen.add(h)
        uniq.append(it)
    items = uniq[:lim]

    scope = "source=" + "+".join(KIND_NAMES.get(k, k) for k in sorted(effective))
    if tool_f:
        scope += f"；tool~{_clip(tool_f, 40)}"
        if evidence_skipped:
            scope += "（tool 过滤跳过 evidence 来源）"
    if iid > 0:
        scope += f"；intent=#{iid}"
    elif excluded:
        scope += "；exclude=" + ",".join(f"#{x}" for x in sorted(excluded))
    label = _clip(q, 80) or "（空）"
    if not items:
        return (f"trace 检索「{label}」：无命中（{scope}；limit={lim}）。"
                "可换更短关键词，或放宽 tool/intent/source 过滤；本工具只查已记录数据，"
                "不会编造句柄。")

    header = f"trace 检索「{label}」：命中 {len(items)} 条（{scope}；limit={lim}）"
    lines = [header]
    used = len(header)
    shown = 0
    for it in items:
        ref = render_trace_reference(it, preview_chars=pv)
        if shown > 0 and used + len(ref) + 1 > MAX_OUTPUT_CHARS:
            break
        lines.append(ref)
        used += len(ref) + 1
        shown += 1
    lines.append(
        f"读取：get_trace_handle(handle) 看摘要；大正文用 offset/limit 分段读"
        f"（单次最多 {MAX_CHUNK} 字符）。句柄类型：a=activity / t=tool_run / "
        f"x=exchange / f=finding / e=归档证据；句柄只在当前任务内有效。"
    )
    if shown < len(items):
        lines.append(f"（输出预算已截断，只显示前 {shown} 条；请收窄 query/tool/intent）")
    return "\n".join(lines)


#: 语义更直白的别名（接入方可任选；行为完全一致）。
async def search_worker_traces(ctx: Any, query: str = "", **kwargs: Any) -> str:
    """``search_trace_handles`` 的别名：按 worker 轨迹搜索。"""
    return await search_trace_handles(ctx, query, **kwargs)


# --------------------------------------------------------------------------- #
# 读取入口
# --------------------------------------------------------------------------- #
async def _load_item(ctx: Any, kind: str, key: str) -> dict[str, Any] | None:
    """按 (kind, key) 取一行并校验任务归属；跨任务/不存在一律 None。"""
    tid = str(getattr(ctx, "task_id", "") or "")
    if not tid:
        return None
    try:
        rid = int(key)
    except (TypeError, ValueError):
        return None
    if rid <= 0:
        return None
    if kind == KIND_ACTIVITY:
        rows = await _rows(ctx, "SELECT * FROM activity WHERE task_id=? AND id=? LIMIT 1",
                           [tid, rid])
        return _activity_item(rows[0]) if rows else None
    if kind == KIND_TOOL_RUN:
        rows = await _rows(ctx, "SELECT * FROM tool_runs WHERE task_id=? AND id=? LIMIT 1",
                           [tid, rid])
        return _tool_run_item(rows[0]) if rows else None
    if kind == KIND_EXCHANGE:
        rows = await _rows(ctx, "SELECT * FROM exchanges WHERE task_id=? AND id=? LIMIT 1",
                           [tid, rid])
        return _exchange_item(rows[0]) if rows else None
    if kind == KIND_FINDING:
        rows = await _rows(ctx, "SELECT * FROM findings WHERE task_id=? AND id=? LIMIT 1",
                           [tid, rid])
        return _finding_item(rows[0]) if rows else None
    return None


def _archive_item(ctx: Any, item: Mapping[str, Any]) -> str:
    """把条目完整正文归档进 out_store，返回纯 id（失败返回 ""）。"""
    body = str(item.get("body") or "")
    if not body:
        return ""
    try:
        oid = _out_store.put(ctx, body, tag=f"trace:{item.get('kind') or 'trace'}") or ""
        root = _out_store._root(ctx)
        if not oid or root is None or not (root / f"{oid}.txt").exists():
            # put 在 IO 失败时会静默返回 id：这里确认真有归档文件，避免摘要里
            # 给出一个读不到的 @out 句柄（分段读取会退化为本地切片）。
            return ""
        return oid
    except Exception:
        return ""


def _slice_note(oid: str, body: str, offset: int, limit: int) -> str:
    """out_store 不可用时的本地兜底分段（与 out_store.read 的 note 口径一致）。"""
    total = len(body)
    off = max(0, min(int(offset or 0), total))
    lim = max(1, min(MAX_CHUNK, int(limit or DEFAULT_CHUNK)))
    chunk = body[off:off + lim]
    end = off + len(chunk)
    tail = f"@out:{oid}" if oid else "trace"
    note = f"[{tail} 共 {total} 字符，本次返回 {off}–{end}]"
    if end < total:
        note += f"\n（还有 {total - end} 字符，把 offset 设为 {end} 继续读）"
    return f"{note}\n{chunk}"


def _out_meta(ctx: Any, oid: str) -> dict[str, Any]:
    """读 out_store 的 .meta（tag/长度），用于给 @trace:e 证据显示来源标签。"""
    try:
        root = _out_store._root(ctx)
        if root is None:
            return {}
        path = root / f"{oid}.meta"
        if not path.exists():
            return {}
        raw = path.read_text(encoding="utf-8", errors="replace")
        tag, _, size = raw.partition("\t")
        return {"tag": tag, "size": int(size) if size.strip().isdigit() else 0}
    except Exception:
        return {}


def _get_evidence_handle(ctx: Any, oid: str, *, offset: int, limit: int,
                         preview_chars: int) -> str:
    """读取 ``@trace:e:<oid>``：摘要只取头部，分段读取走 out_store。"""
    if offset > 0 or limit > 0:
        lim = max(64, min(MAX_CHUNK, int(limit or DEFAULT_CHUNK)))
        got = _out_store.read(ctx, oid, offset=offset, limit=lim)
        return f"trace 证据 @trace:e:{oid} · 分段读取：\n{got}"
    pv = _clamp_preview(preview_chars, SUMMARY_PREVIEW_CHARS)
    head = _out_store.read(ctx, oid, offset=0, limit=pv)
    if head.startswith("ERROR"):
        return head
    meta = _out_meta(ctx, oid)
    lines = [f"trace 证据 @trace:e:{oid}（通用归档正文）"]
    if meta.get("tag"):
        lines.append(f"来源: {meta['tag']}")
    if meta.get("size"):
        lines.append(f"正文: {meta['size']} 字符")
    lines.append(head)
    lines.append(
        f"（用 get_trace_handle(handle, offset=..., limit=...) 或 "
        f"fetch_output(id=\"{oid}\", offset=..., limit=...) 分段读，单次最多 {MAX_CHUNK} 字符）"
    )
    return "\n".join(lines)


async def get_trace_handle(
    ctx: Any,
    handle: str = "",
    *,
    offset: int = 0,
    limit: int = 0,
    preview_chars: int = SUMMARY_PREVIEW_CHARS,
) -> str:
    """按句柄读取一条轨迹/证据：默认有界摘要，``offset/limit`` 分段读。

    * 默认（``offset=0`` 且 ``limit=0``）：元信息 + 正文头部（≤ ``preview_chars``，
      上限 2000）+ ``@out:<id>`` 归档句柄；**不返回大正文全文**。
    * 给了 ``offset>0`` 或 ``limit>0``：从完整正文的 ``offset`` 起读最多 ``limit``
      字符（单次 ≤ 4000），经 out_store 读取；out_store 不可用时退化为本地切片。
    * 句柄只在当前任务内有效；跨任务/不存在/格式错误都返回 ``ERROR: ...``。
    """
    try:
        off = max(0, int(offset or 0))
    except (TypeError, ValueError):
        return f"ERROR: offset 必须是整数，收到 {offset!r}"
    try:
        lim = int(limit or 0)
    except (TypeError, ValueError):
        return f"ERROR: limit 必须是整数，收到 {limit!r}"
    parsed = parse_trace_handle(handle)
    if parsed is None:
        return ("ERROR: trace 句柄格式不对："
                f"{_clip(handle if handle is not None else '', 80)!r}。应形如 "
                "@trace:a:123（activity）/ @trace:t:45（tool_run）/ "
                "@trace:x:7（exchange）/ @trace:f:9（finding）/ "
                "@trace:e:<12位十六进制>（通用证据）；普通 @out:<id> 请直接用 fetch_output 读。")
    kind, key = parsed
    if kind == KIND_EVIDENCE:
        return _get_evidence_handle(ctx, key, offset=off, limit=lim,
                                    preview_chars=preview_chars)

    item = await _load_item(ctx, kind, key)
    if item is None:
        return (f"ERROR: 本任务没有 trace 句柄 {item_handle(parsed)!r}"
                "（句柄只在创建它的任务内有效；先用 search_all_worker_traces / "
                "search_worker_traces 重新检索，旧编号可能已不存在）")
    body = str(item.get("body") or "")
    out_id = _archive_item(ctx, item) if body else ""

    if off > 0 or lim > 0:
        chunk_limit = max(64, min(MAX_CHUNK, lim or DEFAULT_CHUNK))
        if out_id:
            got = _out_store.read(ctx, out_id, offset=off, limit=chunk_limit)
            if got.startswith("[@out:"):
                return f"trace 句柄 {item['handle']} · 分段读取：\n{got}"
        return (f"trace 句柄 {item['handle']} · 分段读取：\n"
                + _slice_note(out_id, body, off, chunk_limit))
    return render_trace_summary(item, preview_chars=_clamp_preview(preview_chars,
                                                                  SUMMARY_PREVIEW_CHARS),
                                out_handle=(f"@out:{out_id}" if out_id else ""))


def item_handle(parsed: tuple[str, str]) -> str:
    """把 ``parse_trace_handle`` 的结果拼回标准句柄写法。"""
    kind, key = parsed
    return f"{TRACE_PREFIX}{kind}:{key}"


# --------------------------------------------------------------------------- #
# 通用证据句柄
# --------------------------------------------------------------------------- #
async def archive_evidence(
    ctx: Any,
    text: str = "",
    *,
    kind: str = "evidence",
    title: str = "",
    ref: str = "",
) -> str:
    """把任意证据正文归档进 out_store，返回 ``@trace:e:<out_id>`` 句柄。

    返回值**只有句柄**，不回显正文；正文用 ``get_trace_handle`` /
    ``get_evidence_handle`` 读取。归档内容与传入 ``text`` 逐字一致（不添头），
    因此按原文做引号/quote 校验时仍能命中。``kind``/``title``/``ref`` 只写进
    out_store 的 meta 标签，用于在摘要里显示来源。

    空正文抛 ``ValueError``（不要用空句柄骗自己"有证据"）。
    """
    body = str(text or "")
    if not body.strip():
        raise ValueError("没有可归档的正文（text 为空或只有空白）")
    tag = f"evidence:{kind or 'evidence'}"
    if title:
        tag += f":{title}"
    if ref:
        tag += f" [{ref}]"
    tag = re.sub(r"[\t\r\n]+", " ", tag)[:160]
    try:
        oid = _out_store.put(ctx, body, tag=tag)
    except Exception as exc:  # pragma: no cover - 极端 IO 异常
        raise RuntimeError(f"证据归档失败：{type(exc).__name__}: {exc}") from exc
    if not oid:
        raise RuntimeError("out_store 未返回归档 id")
    if _out_store.read_all(ctx, oid) is None:
        raise RuntimeError("证据归档失败：out_store 未能写盘（检查 data_dir 权限）")
    return make_trace_handle(KIND_EVIDENCE, oid)


async def get_evidence_handle(ctx: Any, handle: str = "", **kwargs: Any) -> str:
    """``get_trace_handle`` 的证据别名：读回 ``@trace:e:``（或任意 trace）句柄。"""
    return await get_trace_handle(ctx, handle, **kwargs)


async def create_evidence_handle(ctx: Any, text: str = "", **kwargs: Any) -> str:
    """``archive_evidence`` 的别名（统一 "create/get" 命名）。"""
    return await archive_evidence(ctx, text, **kwargs)


# --------------------------------------------------------------------------- #
# 可选：把搜索/读取包成 StructuredTool（不自动注册；由 tools.py owner 决定）
# --------------------------------------------------------------------------- #
def make_trace_tools(ctx: Any, *, include_search: bool = True) -> list[Any]:
    """造 ``search_worker_traces`` / ``get_trace_handle`` 两个只读工具。

    不自动加入任何工具列表、不修改工具面快照；需要新增工具时由 tools.py 的
    owner 显式 ``tools += make_trace_tools(ctx)`` 并在接入说明里更新快照。
    """
    try:
        from langchain_core.tools import StructuredTool
        from pydantic import BaseModel, Field
    except Exception:  # pragma: no cover - 依赖缺失时优雅退化
        return []

    class SearchWorkerTracesArgs(BaseModel):
        query: str = Field(default="", description="关键词（activity 标题/正文、tool 名/target/error）")
        tool: str = Field(default="", description="只看某个工具（子串），如 http_request / bash；留空=不限")
        intent: int = Field(default=0, description="只看某条意图 id；0=跨 worker（默认排除当前意图）")
        limit: int = Field(default=DEFAULT_LIMIT, ge=1, le=MAX_RESULTS,
                           description=f"返回条数（1–{MAX_RESULTS}）")

    class GetTraceHandleArgs(BaseModel):
        handle: str = Field(description="search 返回的 @trace: 句柄，如 @trace:a:123 / @trace:t:45")
        offset: int = Field(default=0, ge=0, description="分段读取起点；0 且 limit=0 时只返回有界摘要")
        limit: int = Field(default=0, ge=0, le=MAX_CHUNK,
                           description=f"分段读取长度；0=摘要；单次最多 {MAX_CHUNK} 字符")

    async def _search(query: str = "", tool: str = "", intent: int = 0,
                      limit: int = DEFAULT_LIMIT) -> str:
        return await search_trace_handles(ctx, query=query, tool=tool, intent=intent,
                                          limit=limit)

    async def _get(handle: str = "", offset: int = 0, limit: int = 0) -> str:
        return await get_trace_handle(ctx, handle, offset=offset, limit=limit)

    tools: list[Any] = []
    if include_search:
        t = StructuredTool.from_function(
            coroutine=_search, name="search_worker_traces",
            description=("检索其他 worker 的执行轨迹（activity + tool_runs，可按 query/tool/intent）。"
                         "只返回 @trace: 句柄 + 有界预览，不返回大正文；"
                         "要看详情用 get_trace_handle(handle)。"),
            args_schema=SearchWorkerTracesArgs)
        t.metadata = {**(t.metadata or {}), "read_only": True}
        tools.append(t)
    t2 = StructuredTool.from_function(
        coroutine=_get, name="get_trace_handle",
        description=("按 @trace: 句柄读取一条执行轨迹/证据：默认返回有界摘要（大正文只给头部 + "
                     "@out 归档句柄），offset/limit 分段读（单次最多 4000 字符）。"
                     "句柄来自 search_worker_traces / search_all_worker_traces。"),
        args_schema=GetTraceHandleArgs)
    t2.metadata = {**(t2.metadata or {}), "read_only": True}
    tools.append(t2)
    return tools


#: 同义别名，方便接入方按 build_* 命名调用。
build_trace_tools = make_trace_tools


__all__ = [
    "TRACE_PREFIX", "HANDLE_RE", "KIND_NAMES", "KIND_ACTIVITY", "KIND_TOOL_RUN",
    "KIND_EXCHANGE", "KIND_FINDING", "KIND_EVIDENCE", "DEFAULT_LIMIT", "MAX_RESULTS",
    "SEARCH_PREVIEW_CHARS", "SUMMARY_PREVIEW_CHARS", "MAX_PREVIEW_CHARS",
    "MAX_CHUNK", "DEFAULT_CHUNK", "MAX_OUTPUT_CHARS",
    "make_trace_handle", "parse_trace_handle", "item_handle",
    "render_trace_reference", "render_trace_summary",
    "search_trace_handles", "search_worker_traces",
    "get_trace_handle", "archive_evidence", "get_evidence_handle",
    "create_evidence_handle", "make_trace_tools", "build_trace_tools",
]
