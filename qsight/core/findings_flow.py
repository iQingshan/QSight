"""发现的"使用生命周期"（docs/140 R2）。

实测：18 道未完成题里躺着 **20 条 high/critical 发现**（含 2 条 critical），
一个目标物都没换出来；11 道题在最后一次高危发现之后还剩 **4–37 分钟**，
这段时间的动作是继续打新面、继续收口，就是没人拿已确认的漏洞去读一次数据。

这里把发现当成**必须被使用的资产**，而不是"写进报告就完事"的结论：

* `unused()`：还没被"用"过的 high/critical 发现（用 = 之后出现过取到数据的痕迹）；
* `note_used()`：原语/发现确实取到数据时调用，标记已使用；
* `block()`：给规划层的一段硬规则文本。
"""

from __future__ import annotations

import contextlib
from typing import Any

#: 视为"必须被使用"的严重度
HOT = ("critical", "high")


def _book(ctx: Any) -> dict:
    extra = getattr(ctx, "extra", None)
    if isinstance(extra, dict):
        return extra.setdefault("task_memo", {}).setdefault("findings_used", {})
    memo = getattr(ctx, "task_memo", None)
    if isinstance(memo, dict):
        return memo.setdefault("findings_used", {})
    return {}


async def note_used(ctx: Any) -> None:
    """取到数据的时刻：把当时仍未使用的 hot 发现全部标记为已使用。"""
    book = _book(ctx)
    if not isinstance(book, dict):
        return
    with contextlib.suppress(Exception):
        rows = await ctx.store._fetchall(
            "SELECT id FROM findings WHERE task_id=? AND lower(severity) IN ('critical','high')"
            " AND COALESCE(status,'') <> 'merged'",
            (ctx.task_id,))
        for r in rows or []:
            book[str(r["id"])] = True


async def unused(ctx: Any, *, limit: int = 6) -> list[dict]:
    """还没被使用过的 high/critical 发现（新→旧）。"""
    book = _book(ctx) if isinstance(_book(ctx), dict) else {}
    out: list[dict] = []
    with contextlib.suppress(Exception):
        rows = await ctx.store._fetchall(
            "SELECT id, title, severity, verify_state FROM findings WHERE task_id=?"
            " AND COALESCE(status,'') <> 'merged'"
            " AND lower(severity) IN ('critical','high') ORDER BY id DESC LIMIT ?",
            (ctx.task_id, limit))
        for r in rows or []:
            if not book.get(str(r["id"])):
                out.append(dict(r))
    return out


def block(items: list[dict]) -> str:
    """规划层的硬规则：这些发现还没被用过，本轮至少派一条"用它取数据"。"""
    if not items:
        return ""
    lines = "\n".join(f"- #{x['id']} [{x['severity']}/{x.get('verify_state') or ''}] "
                      f"{str(x['title'])[:90]}" for x in items[:4])
    return ("\n\n## 已确认但还没被用过的发现（必须变成数据/影响证据）\n" + lines +
            "\n本轮**至少派一条**「用它读一次目标数据（读文件/读库/读他人对象/执行回显）」的意图；"
            "拿不到就写清「缺什么」（鉴权/路径/回显/权限），不要换个新面继续扫。")


# --------------------------------------------------------------------- #
# 从 finding 生成"利用剧本"（docs/214 P0-4）
# --------------------------------------------------------------------- #
# **实测**：1782 次工具调用里 `report_finding` / `flag_hunt` / `submit_flag` **全是 0**，
# 8 条 finding 全部由系统兜底生成；29 号有 4 条同根因 finding（int32 溢出），却一次
# "用它去取 flag 并提交"都没有。洞→利用→目标物这条梯子只写在提示词里，没有任何节点强制它。
#
# 这里把它变成**派单**：只要一条 finding 有真实的成功流量（traffic_refs 里 2xx/3xx），
# 就自动生成一条带剧本的意图，剧本 = 当初那几条真实请求 + 最后一步"取目标物并提交"。
_TAKE_STEP = ("取目标物：用这条链读一次目标数据（文件/库/他人对象/命令回显），"
              "出现 flag/密钥形态就 `record_fact` + `submit_flag`；同时 `report_finding` 写根因")
_IMPACT_STEP = ("证明影响：用这条链读一次**不该读**的数据（他人对象/配置/文件/命令回显），"
                "把请求 + 响应原文写进 `report_finding`；读到敏感内容再 `record_fact` 附原文")


def _take_step(bench: bool = True) -> str:
    """通用真实场景没有 flag（docs/216 P0-A）：末步换成"证明影响"。"""
    if bench:
        return _TAKE_STEP
    from qsight.core import engagement as _eng

    return _eng.impact_step() or _IMPACT_STEP


async def script_for(finding: dict, store: Any, *, limit: int = 5,
                     bench: bool = True) -> list[dict]:
    """按 finding 绑定的真实流量拼一条剧本（同会话连续请求 + 取目标物）。"""
    refs = finding.get("traffic_refs") or "[]"
    ids: list[int] = []
    with contextlib.suppress(Exception):
        import json as _json

        ids = [int(x) for x in (_json.loads(refs) if isinstance(refs, str) else refs) if x]
    steps: list[dict] = []
    for i, eid in enumerate(ids[:limit], 1):
        ex = None
        with contextlib.suppress(Exception):
            ex = await store.get_exchange(int(eid))
        if not ex:
            continue
        method = str(ex.get("method") or "GET").upper()
        path = str(ex.get("path") or ex.get("url") or "")[:120]
        body = str(ex.get("req_body") or "")[:120]
        st = int(ex.get("status") or 0)
        steps.append({"n": i, "do": f"{method} {path}" + (f" body={body}" if body else ""),
                      "expect": f"复现 {st}（这一步是这条洞的原样重放）"})
    steps.append({"n": len(steps) + 1, "do": _take_step(bench),
                  "expect": "取到目标物或明确的失败原因" if bench else "拿到不应能读到的数据，或明确说明缺什么"})
    return steps


async def exploit_targets(store: Any, task_id: str, *, limit: int = 3) -> list[dict]:
    """还需要"被用"的 finding（有成功流量、还没派过利用意图的）。"""
    out: list[dict] = []
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT id, title, severity, status, verify_state, evidence, traffic_refs"
            " FROM findings WHERE task_id=? AND status IN ('open','verified','correct')"
            " AND COALESCE(status,'') <> 'merged'"
            # docs/253 C4：low/info 不再锚定"取目标物"链；high/critical 可直接用，
            # medium 必须 verified（低价值发现只做证据，不占利用意图）
            " AND (lower(severity) IN ('critical','high')"
            "      OR (lower(severity)='medium' AND COALESCE(verify_state,'')='verified'))"
            " ORDER BY CASE lower(severity) WHEN 'critical' THEN 0 WHEN 'high' THEN 1 ELSE 2 END,"
            " id DESC LIMIT 12", (task_id,))
        existing = await store._fetchall(
            "SELECT summary FROM exploration_nodes WHERE task_id=? AND kind='intent'", (task_id,))
        seen = " ".join(str(r["summary"] or "") for r in existing or [])
        for r in rows or []:
            f = dict(r)
            if not str(f.get("traffic_refs") or "").strip("[]"):
                continue
            if f"用漏洞 #{f['id']}" in seen:
                continue
            out.append(f)
            if len(out) >= limit:
                break
    return out


async def dispatch_exploit_intents(ctx: Any, *, limit: int = 2) -> int:
    """把"还没被用过的 finding"派成带剧本的意图（docs/214 P0-4 / 216 P0-A）。"""
    import os as _os_legacy
    if str(_os_legacy.environ.get("QS_LEGACY_CHAIN_GOALS", "0")).lower() not in (
            "1", "true", "yes", "on"):
        # LLM-led campaign: no scripted "按剧本" impact intent injection.
        return 0
    store, task_id = ctx.store, ctx.task_id
    bench = True
    with contextlib.suppress(Exception):
        from qsight.core import engagement as _eng

        await _eng.ensure_mode(ctx)
        bench = _eng.is_bench(ctx)
    made = 0
    for f in await exploit_targets(store, task_id, limit=limit):
        script = await script_for(f, store, bench=bench)
        with contextlib.suppress(Exception):
            _head = (f"用漏洞 #{f['id']} 取目标物：{str(f.get('title') or '')[:80]}"
                     "（按剧本同会话走完，拿到形态就提交）") if bench else (
                     f"用漏洞 #{f['id']} 证明影响：{str(f.get('title') or '')[:80]}"
                     "（按剧本同会话走完，命中就写 finding 取证）")
            iid = await store.add_intent(task_id, _head, [], [],
                                         technique="exploit" if bench else "impact")
            node = await store.get_node(iid) or {}
            payload = dict(node.get("payload") or {})
            payload.update({"script": script, "steps": max(8, 2 * len(script)),
                            "finding_id": int(f["id"]),
                            "done_when": ("取到目标物" if bench
                                          else "拿到不应能读到的数据/配置/他人对象，并写进 finding")})
            if not bench:
                payload["mode"] = "engagement"
            await store.update_node(iid, payload=payload)
            await store.add_activity(
                task_id, iid, 0, "system",
                f"漏洞→{'利用' if bench else '影响验证'}剧本 #{iid}",
                f"finding #{f['id']} 有真实流量，按 {len(script)} 步剧本"
                + ("去取目标物" if bench else "去证明影响"),
                kind="system")
            made += 1
    return made
