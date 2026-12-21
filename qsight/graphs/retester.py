"""复测子图：读漏洞证据 → 最小复现 → 结论回写。"""

from __future__ import annotations

import re
from typing import Any

from langchain_core.language_models import BaseChatModel
from langchain_core.messages import HumanMessage, SystemMessage
from langgraph.graph import END, START, StateGraph
from langgraph.prebuilt import ToolNode, tools_condition
from langgraph.graph.message import add_messages
from typing_extensions import Annotated, TypedDict

from qsight.core.tools import ToolContext, build_worker_tools
from qsight.llm.records import call_model

VERDICTS = {"已修复": "fixed", "仍可复现": "reproduced", "无法确认": "unknown"}


class RetestState(TypedDict, total=False):
    finding_id: int
    finding: dict
    retest_id: int
    note: str
    messages: Annotated[list[Any], add_messages]
    verdict: str
    evidence: str


def parse_verdict(text: str) -> str:
    for key, val in VERDICTS.items():
        if key in text:
            return val
    return "unknown"


# ── 复现判据（docs/212 P0-4）──────────────────────────────────────────────
# 实测误判：`GET / -> 200 (11024B, 关键串不在)` 被判 reproduced —— 状态码 200 加
# 长度变化不等于"漏洞还在"。判 reproduced 必须有可核对的证据：原来 finding 里的
# 关键串在新响应里出现，或者结论里明确写出结构/回显层面的变化。
_GENERIC_TOK = {
    "http", "https", "status", "length", "bytes", "response", "request", "header",
    "cookie", "false", "true", "null", "value", "error", "query", "param", "body",
    "server", "content", "string", "number", "object", "result", "detail", "message",
    "application", "text", "json", "html", "charset", "close", "keep-alive",
}
_KEY_RE = re.compile(r"[A-Za-z0-9_./:@\-]{6,}")
# 样板串：每份响应里都有，命中它们等于"永远复现"（HTTP/1.1 首行、通用头、MIME）
_BOILER = {
    "http/1.1", "http/1.0", "http/2", "http/2.0", "content-type", "content-length",
    "user-agent", "accept", "accept-encoding", "set-cookie", "cache-control",
    "transfer-encoding", "last-modified", "x-powered-by", "text/html",
    "application/json", "application/xml", "text/plain", "charset=utf-8", "utf-8",
    "keep-alive", "no-cache", "text/javascript", "multipart/form-data",
}
_STRUCT_HINTS = ("字段", "结构", "回显", "报错", "生效", "越权", "读取到", "返回了",
                 "注入成功", "执行了", "列出", "leaked", "echoed", "executed")
_NEG_HINTS = ("关键串不在", "关键串未出现", "关键串缺失", "不匹配", "与证据不同",
              "no match", "not found", "differs", "未包含")


def key_strings(evidence: str, limit: int = 24) -> list[str]:
    """从 finding 证据里抽"可核对的关键串"：路径段、参数名、body 里的特异性取值。"""
    out: list[str] = []
    seen: set[str] = set()

    def _ok(tok: str) -> bool:
        low = tok.lower()
        if len(tok) < 6 or low in _GENERIC_TOK or low in _BOILER or low.isdigit():
            return False
        if low.startswith("http/"):
            return False
        return True

    for m in _KEY_RE.finditer(str(evidence or "")):
        tok = m.group(0).strip("./-")
        if not _ok(tok):
            continue
        if tok.lower().startswith(("http://", "https://")):
            for seg in tok.split("/"):
                seg = seg.strip("./-")
                if _ok(seg) and seg not in seen:
                    seen.add(seg)
                    out.append(seg)
            continue
        if tok in seen:
            continue
        seen.add(tok)
        out.append(tok)
        if len(out) >= limit:
            break
    return out


def reproduced_ok(evidence: str, tool_text: str, verdict_text: str) -> bool:
    """reproduced 的证据门槛：关键串命中，或结论明确写出结构/回显变化。"""
    vt = str(verdict_text or "")
    if any(k in vt for k in _NEG_HINTS):
        return False
    hay = f"{tool_text or ''}\n{vt}"
    if any(k in hay for k in key_strings(evidence)):
        return True
    return any(s in vt for s in _STRUCT_HINTS)


def decide_verdict(verdict_text: str, evidence: str, tool_text: str) -> str:
    """模型结论 + 复核证据 → 最终 verdict。reproduced 必须过 `reproduced_ok`。"""
    verdict = parse_verdict(verdict_text)
    if verdict == "reproduced" and not reproduced_ok(evidence, tool_text, verdict_text):
        return "unknown"
    return verdict


#: 注入类发现（docs/218 P0-5）：复现必须给**差分对**，只有"200 + 字面串命中"不算。
_INJECTION_HINT = re.compile(r"(注入|injection|sqli|sql 注入|命令执行|command|rce|穿越|"
                             r"traversal|ssrf|xss|模板|ssti|ldap|nosql)", re.I)
_RESP_SIG = re.compile(r"HTTP\s*(\d{3})（(\d+)B")


def is_injection_like(title: str, evidence: str) -> bool:
    return bool(_INJECTION_HINT.search(f"{title or ''} {evidence or ''}"))


def has_differential(tool_text: str, verdict_text: str = "") -> bool:
    """复测过程中是否真的出现过"两个不同响应"（状态码/长度不同）。"""
    blob = f"{tool_text or ''}\n{verdict_text or ''}"
    sigs = {(m.group(1), m.group(2)) for m in _RESP_SIG.finditer(blob)}
    if len(sigs) >= 2:
        return True
    return any(k in blob for k in ("不同", "差异", "differs", "不一致"))


def decide_verdict_with_finding(verdict_text: str, evidence: str, tool_text: str,
                                title: str = "") -> str:
    """在 `decide_verdict` 之上再叠一层：注入类必须有差分对（docs/218 P0-5）。

    实测（docs/218 V3）：`checkOnlyUser` 的假高危就是靠 `?username=admin → 200 用户已存在`
    被判 reproduced —— 那是存在性查询，不是注入。后来 4 条意图反复证明它参数化，
    却已经烧掉一条链的预算。
    """
    v = decide_verdict(verdict_text, evidence, tool_text)
    if v == "reproduced" and is_injection_like(title, evidence + " " + tool_text):
        if not has_differential(tool_text, verdict_text):
            return "unknown"
    return v


def build_retester_graph(*, model: BaseChatModel, store: Any, ctx: ToolContext,
                         checkpointer: Any = None):
    tools = [t for t in build_worker_tools(ctx) if t.name in
             {"http_request", "bash", "record_fact", "search_experience", "run_oracle"}]
    bound = model.bind_tools(tools)

    async def load(state: RetestState) -> dict[str, Any]:
        fid = int(state["finding_id"])
        rows = await store.list_findings(None, limit=1000)
        rec = next((r for r in rows if r["id"] == fid), None) or {}
        system = (f"你是复测者。只验证一个结论：原漏洞是否仍可复现\n"
                  f"标题：{rec.get('title','')}\n等级：{rec.get('severity','')}\n证据：{rec.get('evidence','')[:1500]}\n"
                  "复现必须证明**利用/影响**，不是只拿 200 或关键词：认证/授权类要有「无会话 vs 有会话」"
                  "（或低权 vs 高权）的状态/数据差异；注入/命令类要有差分/回显/时延/带外/数据变化；"
                  "信息类要真正取到目标数据。做不到就输出「无法确认」。\n"
                  "结束时只输出一句结论，包含以下之一：已修复 / 仍可复现 / 无法确认。")
        rid = await store.record_retest_start(finding_id=fid, task_id=str(rec.get("task_id") or ""),
                                             note=str(state.get("note") or ""))
        return {"finding": rec, "retest_id": rid,
                "messages": [SystemMessage(system), HumanMessage("开始复测。")]}

    async def agent(state: RetestState) -> dict[str, Any]:
        resp = await call_model(bound, list(state.get("messages") or []), store,
                                task_id=str((state.get("finding") or {}).get("task_id") or ""),
                                role="retester", purpose=f"retest:{state.get('finding_id')}")
        return {"messages": [resp]}

    async def settle(state: RetestState) -> dict[str, Any]:
        msgs = state.get("messages") or []
        text = str(getattr(msgs[-1], "content", "")) if msgs else ""
        tool_text = "\n".join(str(getattr(m, "content", "")) for m in msgs
                              if str(getattr(m, "type", "")) == "tool")
        evidence = str((state.get("finding") or {}).get("evidence") or "")
        _title = str((state.get("finding") or {}).get("title") or "")
        verdict = decide_verdict_with_finding(text, evidence, tool_text, _title)
        fid = int(state["finding_id"])
        # docs/359 P1-3：fixed / open 是 disposition，不是 verify_state；且只有
        # proof-backed verified finding 才能被独立复测标 fixed（candidate 不得标 fixed）。
        status = "open"
        disp_result: dict = {}
        if verdict == "fixed":
            disp_result = await store.set_finding_disposition(
                str((state.get("finding") or {}).get("task_id") or ""), fid, "fixed",
                independent_retest=True,
                note=f"LLM 独立复测确认已修复：{text[:300]}")
            status = "fixed" if disp_result.get("ok") else str(
                disp_result.get("status") or "open")
            if not disp_result.get("ok"):
                from qsight.core.proof_gate import record_proof_gap

                await record_proof_gap(
                    store, str((state.get("finding") or {}).get("task_id") or ""), fid,
                    source="retester.fixed",
                    detail=str(disp_result.get("reason") or "fixed 需要 verified+proof"))
        elif verdict == "reproduced":
            disp_result = await store.set_finding_disposition(
                str((state.get("finding") or {}).get("task_id") or ""), fid, "open",
                independent_retest=True, note="LLM 独立复测仍可复现 → disposition=open")
            status = "open"
        await store.audit("finding.retest.result", {"finding_id": fid, "verdict": verdict,
                                                    "evidence": text[:500]})
        await store.record_retest_result(retest_id=int(state.get("retest_id") or 0),
                                         finding_id=fid, verdict=verdict, status=status,
                                         evidence=text[:2000])
        await store.add_activity(f"retest:{fid}", fid, 0, "retester", "复测结论",
                                 f"{verdict}：{text[:300]}", kind="system")
        return {"verdict": verdict, "evidence": text[:2000]}

    g = StateGraph(RetestState)
    g.add_node("load", load)
    g.add_node("agent", agent)
    g.add_node("tools", ToolNode(tools, handle_tool_errors=True))
    g.add_node("settle", settle)
    g.add_edge(START, "load")
    g.add_edge("load", "agent")
    g.add_conditional_edges("agent", tools_condition, {"tools": "tools", END: "settle"})
    g.add_edge("tools", "agent")
    g.add_edge("settle", END)
    return g.compile(checkpointer=checkpointer, name="retester")
