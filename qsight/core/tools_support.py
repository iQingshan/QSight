"""Small shared helpers for worker/planner tools (extracted from core/tools.py)."""
from __future__ import annotations

import contextlib
from typing import Any
from urllib.parse import urlsplit

from qsight.core.tools_sandbox import _memo
from qsight.db.rows import (_SENSITIVE_VALUE_FIELDS as _SENSITIVE_KEYS,
                            _finding_sensitive_value_hits,
                            ensure_finding_origin_column)


#: 敏感字段名（docs/218 P0-4 / docs/360 P0-2）：只有**字段 = 真实值**才算命中；
#: 仅 HTML 表单字段名/命令回显里出现 `password`、`passwd` 等字样不算。


def _auto_endpoint_path(value: Any) -> str:
    s = str(value or "").strip()
    if not s:
        return ""
    if "://" in s:
        with contextlib.suppress(Exception):
            s = urlsplit(s).path or ""
    return s.split("?", 1)[0].strip().strip("/").lower()


def _auto_candidate_covered(rows: Any, path: str) -> int:
    """Return the explicit finding id that already covers this auto-candidate path."""
    target = _auto_endpoint_path(path)
    if not target:
        return 0
    for r in rows or []:
        try:
            title = str(r["title"] or "")
            origin = str(r["origin"] or "").strip().lower()
            status = str(r["status"] or "").strip().lower()
            sev = str(r["severity"] or "").strip().lower()
        except Exception:
            continue
        if origin == "auto_candidate" or title.startswith("疑似敏感信息暴露"):
            continue
        if status in ("merged", "discarded"):
            continue
        if sev not in ("critical", "high", "medium"):
            continue
        if _auto_endpoint_path(r["endpoint"]) == target:
            return int(r["id"] or 0)
    return 0


async def _auto_cand(ctx: Any, url: str, verb: str, status: int, text: str) -> None:
    """从流量反推候选 finding（docs/218 P0-4）。

    worker 从不主动 `report_finding`（实测 133 条意图里 0 次），5 条 finding 全是开局
    兜底生成的。这里补一条客观路径：**响应指纹变化 + 敏感字段** → 记一条 candidate，
    带 traffic_refs，等复测。每任务上限 8 条，同一路径只记一次，避免刷屏。

    docs/360 P0-2：旧实现只要响应里出现字段名（`password` 等）就生成 candidate，
    于是登录页/找回密码页的 `<input name="password">`、`/admin?url=file:///etc/passwd`
    的 URL 文本都被当成"敏感字段泄露"（#8/#9/#15 并被并进 #6）。现在只认
    JSON/表单/key=value 里的非占位真实值（见 ``_finding_sensitive_value_hits``）。
    """
    if not (200 <= int(status or 0) < 400) or len(text or "") < 40:
        return
    value_hits = _finding_sensitive_value_hits(text[:20000])
    if not value_hits:
        return
    hits: list[str] = []
    for hit in value_hits:
        field = str(hit.get("field") or "")
        if field and field not in hits:
            hits.append(field)
    if not hits:
        return
    memo = _memo(ctx, "auto_cand")
    path = str(url).split("//", 1)[-1].split("/", 1)[-1].split("?")[0][:120]
    if memo.get(path) or int(memo.get("_n") or 0) >= 8:
        return
    # 该路径响应指纹必须确实变过（否则只是反复读同一个公开接口）
    sigs = _memo(ctx, "resp_sigs")
    if not sigs:
        return
    from qsight.core import engagement as _eng

    if _eng.mode_of(ctx) == "bench":
        return
    # 自动候选降噪（P0）：
    # * 来源标记 ``origin='auto_candidate'``（老库懒加列；旧行按标题前缀识别）；
    # * 每任务上限 8 条：除了进程内 memo，再按库内已有 auto 候选数兜底（重启/
    #   多 worker 不会把同样的流量指纹又刷一遍）；
    # * severity 固定 medium（report 路径对 auto 来源也会封顶 medium），且 report/
    #   merge 的 canonical 选择永远优先显式 finding —— 自动候选不能吞掉显式结论。
    await ensure_finding_origin_column(ctx.store)
    # 显式 finding 已覆盖同一端点（如 #273 已确认 readsrc.php 泄露 config.inc.php）
    # 时，不再为该响应创建泛化的“疑似敏感信息暴露” auto 候选（#275 类噪音）。
    with contextlib.suppress(Exception):
        _rows = await ctx.store._fetchall(
            "SELECT id,title,COALESCE(status,'') status,COALESCE(origin,'') origin,"
            " COALESCE(endpoint,'') endpoint,COALESCE(severity,'') severity"
            " FROM findings WHERE task_id=?", (ctx.task_id,)) or []
        _cover = _auto_candidate_covered(_rows, path)
        if _cover:
            memo[path] = 1
            return
    with contextlib.suppress(Exception):
        _row = await ctx.store._fetchone(
            "SELECT COUNT(*) c FROM findings WHERE task_id=? AND ("
            " LOWER(COALESCE(origin,''))='auto_candidate' OR"
            " (COALESCE(origin,'')='' AND title LIKE '疑似敏感信息暴露%'))",
            (ctx.task_id,))
        if int((_row or {"c": 0})["c"] or 0) >= 8:
            return
    memo[path] = 1
    memo["_n"] = int(memo.get("_n") or 0) + 1
    title = f"疑似敏感信息暴露：{verb} /{path[:60]} 返回 {hits[0]} 等字段"
    ev = (f"{verb} {url}\n响应 HTTP {status}（{len(text)}B），命中敏感字段值："
          f"{'、'.join(hits[:4])}\n响应片段：{text[:400]}")
    try:
        fid = await ctx.store.report_finding(
            ctx.task_id, ctx.intent_id, title, "medium", ev, origin="auto_candidate")
    except TypeError:
        # 兼容未实现 origin kwarg 的旧 store/fake。
        fid = await ctx.store.report_finding(ctx.task_id, ctx.intent_id, title, "medium", ev)
    with contextlib.suppress(Exception):
        await ctx.store._exec(
            "UPDATE findings SET verify_state='candidate' WHERE id=? AND"
            " COALESCE(verify_state,'') IN ('','unverified')", (fid,))
        await ctx.store.add_activity(
            ctx.task_id, ctx.intent_id, 0, "system", "候选发现（流量反推）",
            f"#{fid} 响应指纹变化 + 敏感字段（{'、'.join(hits[:3])}）→ 待复测；"
            "来源=auto_candidate（默认 medium；不能成为显式 finding 的 canonical）",
            kind="system")


def _build_multipart(files: Any, fields: dict[str, str], headers: dict[str, str], *,
                     method: str = "POST") -> tuple[str, dict[str, str]]:
    """构造 multipart/form-data（docs/201 P1-1）：boundary、CRLF、文件名一次做对。

    `files` 支持三种写法：
      * `{"project": "<文本内容>"}` → 文件名为 `project`
      * `{"project": ("a.zip", "<内容>")}` → 指定文件名
      * `[{"field": "project", "filename": "a.zip", "content": "..."}]`
    """
    import uuid as _uuid

    boundary = f"----QSightForm{_uuid.uuid4().hex[:16]}"
    crlf = "\r\n"
    parts: list[str] = []
    for k, v in (fields or {}).items():
        parts.append(f"--{boundary}{crlf}"
                     f'Content-Disposition: form-data; name="{k}"{crlf}{crlf}{v}{crlf}')
    items: list[dict[str, Any]] = []
    if isinstance(files, dict):
        for k, v in files.items():
            if isinstance(v, (tuple, list)) and len(v) >= 2:
                items.append({"field": k, "filename": str(v[0]), "content": v[1]})
            else:
                items.append({"field": k, "filename": str(k), "content": v})
    elif isinstance(files, (list, tuple)):
        for f in files:
            if isinstance(f, dict):
                items.append({"field": str(f.get("field") or f.get("name") or "file"),
                              "filename": str(f.get("filename") or f.get("field") or "file"),
                              "content": f.get("content") or f.get("data") or ""})
            elif isinstance(f, (tuple, list)) and len(f) >= 2:
                items.append({"field": str(f[0]), "filename": str(f[0]), "content": f[1]})
    for it in items:
        content = it["content"]
        if isinstance(content, bytes):
            content = content.decode("utf-8", "replace")
        parts.append(f"--{boundary}{crlf}"
                     f'Content-Disposition: form-data; name="{it["field"]}"; '
                     f'filename="{it["filename"]}"{crlf}'
                     f"Content-Type: application/octet-stream{crlf}{crlf}{content}{crlf}")
    body = "".join(parts) + f"--{boundary}--{crlf}"
    hdrs = {k: v for k, v in headers.items() if k.lower() != "content-type"}
    hdrs["Content-Type"] = f"multipart/form-data; boundary={boundary}"
    return body, hdrs


async def _goal_text(ctx: "ToolContext") -> str:
    """任务题面（缓存一次；目标一致性判定要用它）。"""
    memo = _memo(ctx, "goal_text")
    v = memo.get("v")
    if v:
        return str(v)
    t = {}
    with contextlib.suppress(Exception):
        t = await ctx.store.get_task(ctx.task_id) or {}
    v = str(t.get("goal") or "")
    memo["v"] = v
    return v


async def _auto_flag_hunt(ctx: "ToolContext", text: str, *, where: str = "") -> str:
    """可读介质出现时**自动**扫一遍目标物（docs/199 P1-1）。

    为什么自动：`flag_hunt` 上线后调用数是 0 —— 工具存在不等于模型会想到。
    只要内容长得像源码/配置/DB/备份/文件系统，就在这里扫；命中直接登记 flag 候选，
    没命中就记一条 exclusion（同一份介质只记一次），避免反复扫。
    """
    from qsight.core import targets as _tg

    body = str(text or "")
    if len(body) < 16:
        return ""
    # 目标响应给出的签名 URL（如 BOS fileUrl）是有 provenance 的合法链资产；
    # 登记精确 artifact grant，而不是把整段私网放开。
    with contextlib.suppress(Exception):
        for _g in await _tg.grant_artifacts_from_text(
                ctx.store, ctx.task_id, body, source=where or "http_response"):
            ctx.policy.add_artifact_grant(_g)
    # 目标物优先（docs/206 P1-1）：只要**远端响应**里出现 flag 形态，不管它是不是
    # 源码/配置，都直接登记候选并提示提交 —— 大量题的 flag 就躺在 JSON 响应里。
    _flag_hit = _tg.scan_text(body)["flags"]
    # 内容启发（源码/配置/DB 导出），描述性关键词只作兜底（docs/200 P1-1）
    if not _flag_hit and not (_tg.looks_like_source(body) or _tg.readable_media([body[:4000]])):
        return ""
    got = _tg.scan_text(body)
    # 诱导值反制（docs/209 P0-3）：题目会故意在响应里放假 flag。
    # 识别到就写 exclusion 并**不再进候选**，否则模型会拿它反复验证（实测 4 道题栽在这）。
    if got["flags"]:
        from qsight.core import flags as _fl

        _real, _fake = [], []
        for f in got["flags"]:
            (_fake if _fl.is_decoy(f) else _real).append(f)
        if _fake:
            with contextlib.suppress(Exception):
                await ctx.store.record_fact(
                    ctx.task_id, ctx.intent_id,
                    f"诱导值：{'、'.join(x[:40] for x in _fake[:3])} 是题目故意放的假 flag",
                    "这种值形态像 placeholder/fake/sample，提交也不会记分。"
                    "**不要再围绕它做验证**，换入口继续找真 flag。", synthetic=True)
            got = {**got, "flags": _real}
    if not got["flags"] and not got["secrets"]:
        # 同一份介质只记一次"没有目标物"
        with contextlib.suppress(Exception):
            import hashlib as _h

            key = _h.sha1(body[:2000].encode("utf-8", "replace")).hexdigest()[:10]
            seen = _memo(ctx, "hunt_seen")
            if key not in seen:
                seen[key] = 1
                await ctx.store.record_fact(
                    ctx.task_id, ctx.intent_id,
                    f"可读介质（{where[:40]}）里没有 flag / 密钥线索",
                    "同一份介质不用再扫；换介质（数据库/环境变量/备份/上传目录/进程内存）或换入口。",
                    synthetic=True)
        return ""
    lines = []
    for f in got["flags"][:5]:
        with contextlib.suppress(Exception):
            await ctx.store.add_flag_candidate(
                ctx.task_id, f, intent_id=int(ctx.intent_id or 0),
                source=f"auto_flag_hunt:{where[:60]}")
        lines.append(f)
    tip = ""
    if lines:
        tip = ("\n\n[自动目标物] 这段可读介质里出现了 flag 形态的值："
               + "、".join(f"`{x}`" for x in lines)
               + "\n→ 立刻 `submit_flag(flag=...)`，并把取到它的链写成 `report_finding`。")
    if got["secrets"]:
        tip += ("\n[自动凭据线索] " + "、".join(f"`{s[:40]}`" for s in got["secrets"][:4])
                + "（用 record_credential 登记后带 credential_id 用）")
    return tip


def _scope_tool(ctx: "ToolContext"):
    """扩权工具（docs/194 P0-B）：库与**进程内策略**同时生效，worker/planner 共用。"""

    async def _add(values: list[str] | None = None, value: str = "",
                   kind: str = "", **_: Any) -> str:
        vals = list(values or []) + ([value] if value else [])
        ok = 0
        for _v in vals:
            _v = str(_v or "").strip()
            if not _v:
                continue
            with contextlib.suppress(Exception):
                await ctx.store.add_task_scope(ctx.task_id, _v, kind=kind or "domain")
                ok += 1
            with contextlib.suppress(Exception):
                if "://" in _v:
                    ctx.policy.learn_host(
                        str(_v).split("//")[-1].split("/")[0].split(":")[0],
                        source="add_task_scope")
                else:
                    ctx.policy.learn_host(str(_v).split(":")[0], source="add_task_scope")
        return (f"已把 {ok} 条纳入本任务范围，**当前进程内立即生效**；"
                "接下来直接请求它即可（不需要重启任务）。")

    return _add


def tool_profile_for(text: str) -> str:
    """按意图文本选工具档（转发到 `agents.profile_for`，保持单一来源）。"""
    with contextlib.suppress(Exception):
        from qsight.core import agents as _agents

        return _agents.profile_for(text)
    return "probe"
