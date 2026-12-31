"""复测子图：读漏洞证据 → 最小复现 → 结论回写。"""

from __future__ import annotations

import contextlib
import json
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

#: 复测者只拿“复现所需”的最小工具集；凭据复用与登录后链路必须包含
#: list_credentials / verify_takeover / verify_session，否则独立复测只会拿
#: http_request 反复撞登录围栏。
RETESTER_TOOL_NAMES = frozenset({
    "http_request", "bash", "record_fact", "search_experience", "run_oracle",
    "list_credentials", "verify_takeover", "verify_session",
})


class RetestState(TypedDict, total=False):
    finding_id: int
    finding: dict
    retest_id: int
    note: str
    messages: Annotated[list[Any], add_messages]
    verdict: str
    evidence: str
    exchange_baseline: int
    writeback: dict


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


_SESSION_TOOL_KINDS = ("takeover", "session")
_AUTH_KIND_RE = re.compile(r'"kind"\s*:\s*"(?:takeover|session)"')
_AUTH_VERDICT_RE = re.compile(r'"verdict"\s*:\s*"authenticated"')


def _json_dict_segments(text: str) -> list[tuple[int, int, dict[str, Any]]]:
    """Return non-overlapping top-level JSON objects with their source spans."""
    s = str(text or "")
    dec = json.JSONDecoder()
    out: list[tuple[int, int, dict[str, Any]]] = []
    i = 0
    while i < len(s):
        j = s.find("{", i)
        if j < 0:
            break
        try:
            obj, end = dec.raw_decode(s, j)
        except (ValueError, json.JSONDecodeError):
            i = j + 1
            continue
        if isinstance(obj, dict):
            out.append((j, int(end), obj))
        i = max(int(end), j + 1)
    return out


def _session_tool_authenticated(tool_text: str) -> bool:
    """True only for a positive verify_takeover/verify_session authenticated result."""
    text = str(tool_text or "")
    if not (_AUTH_KIND_RE.search(text) and _AUTH_VERDICT_RE.search(text)):
        return False
    for _start, _end, obj in _json_dict_segments(text):
        if (str(obj.get("kind") or "").strip().lower() in _SESSION_TOOL_KINDS
                and str(obj.get("verdict") or "").strip().lower() == "authenticated"):
            return True
    # Tool output may be truncated or annotated around the JSON. Only accept
    # the positive verdict when it belongs to the same local result window.
    for m in _AUTH_KIND_RE.finditer(text):
        if _AUTH_VERDICT_RE.search(text[m.end():m.end() + 1500]):
            return True
    return False


def _strip_non_authenticated_session_tools(tool_text: str) -> str:
    """Do not let a failed verifier's echoed URLs/counts satisfy key-string proof."""
    text = str(tool_text or "")
    dropped: list[tuple[int, int]] = []
    for start, end, obj in _json_dict_segments(text):
        kind = str(obj.get("kind") or "").strip().lower()
        verdict = str(obj.get("verdict") or "").strip().lower()
        if verdict == "not_authenticated" or (
                kind in _SESSION_TOOL_KINDS and verdict != "authenticated"):
            dropped.append((start, end))
    if not dropped:
        return text
    parts: list[str] = []
    pos = 0
    for start, end in dropped:
        if start < pos:
            continue
        parts.append(text[pos:start])
        pos = end
    parts.append(text[pos:])
    return "".join(parts)


def reproduced_ok(evidence: str, tool_text: str, verdict_text: str) -> bool:
    """reproduced 的证据门槛：关键串命中，或结论明确写出结构/回显变化。"""
    vt = str(verdict_text or "")
    if any(k in vt for k in _NEG_HINTS):
        return False
    # verify_takeover/verify_session 的 authenticated 是完整三/两步链的
    # 结构化结论，本身就比关键词命中更强；not_authenticated 明确不算。
    if _session_tool_authenticated(tool_text):
        return True
    evidence_tool_text = _strip_non_authenticated_session_tools(tool_text)
    hay = f"{evidence_tool_text}\n{vt}"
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


async def _retester_evidence(store: Any, task_id: str, *, baseline: int,
                             evidence: str, tool_text: str) -> dict[str, Any]:
    """Collect exchanges produced by the independent retester session.

    The retester ToolContext has ``intent_id=0`` and its own HTTP session, so
    only exchanges created after ``baseline`` with intent_id=0 are candidates.
    Rows are narrowed to those whose URL / response body matches the finding's
    key strings (or the tool output the model actually saw).  The returned
    quotes are verbatim lines from the recorded response bodies.
    """
    keys = key_strings(evidence)
    out: dict[str, Any] = {"rows": [], "quotes": [], "keys": [], "exchange_ids": []}
    try:
        raw = await store._fetchall(
            "SELECT id, intent_id, method, url, status, req_body, resp_body"
            " FROM exchanges WHERE task_id=? AND id>? ORDER BY id", (task_id, baseline))
    except Exception:                                          # noqa: BLE001
        raw = []
    candidates: list[dict[str, Any]] = []
    for r in raw or []:
        row = dict(r)
        if int(row.get("intent_id") or 0) != 0:
            continue
        candidates.append(row)
    matched: list[dict[str, Any]] = []
    for row in candidates:
        blob = (str(row.get("url") or "") + "\n" + str(row.get("resp_body") or "")).lower()
        if any(k.lower() in blob for k in keys):
            matched.append(row)
    if not matched:
        for row in candidates:
            url = str(row.get("url") or "")
            body = str(row.get("resp_body") or "")
            if (url and url in tool_text) or (
                    len(body.strip()) >= 4 and body.strip()[:80] in tool_text):
                matched.append(row)
    # Keep the newest few evidence rows; older rows may be unrelated probes.
    matched = matched[-6:]
    keys_hit: list[str] = []
    quotes: list[str] = []
    for row in matched:
        body = str(row.get("resp_body") or "")
        url = str(row.get("url") or "")
        for k in keys:
            if k not in keys_hit and k.lower() in (body + "\n" + url).lower():
                keys_hit.append(k)
        for line in body.splitlines():
            line = line.strip()
            if len(line) < 4:
                continue
            if any(k.lower() in line.lower() for k in keys) or not quotes:
                if line[:240] not in quotes:
                    quotes.append(line[:240])
            if len(quotes) >= 6:
                break
        if len(quotes) >= 6:
            break
    out["rows"] = matched
    out["quotes"] = quotes[:6]
    out["keys"] = keys_hit[:8]
    out["exchange_ids"] = [int(row.get("id") or 0) for row in matched
                           if int(row.get("id") or 0) > 0]
    out["all_new"] = len(candidates)
    return out


def build_retester_graph(*, model: BaseChatModel, store: Any, ctx: ToolContext,
                         checkpointer: Any = None):
    tools = [t for t in build_worker_tools(ctx) if t.name in RETESTER_TOOL_NAMES]
    bound = model.bind_tools(tools)

    async def load(state: RetestState) -> dict[str, Any]:
        fid = int(state["finding_id"])
        rows = await store.list_findings(None, limit=1000)
        rec = next((r for r in rows if r["id"] == fid), None) or {}
        baseline = 0
        with contextlib.suppress(Exception):
            brow = await store._fetchone(
                "SELECT COALESCE(MAX(id),0) AS m FROM exchanges WHERE task_id=?",
                (str(rec.get("task_id") or ""),))
            baseline = int(brow["m"] or 0) if brow is not None else 0
        system = (f"你是复测者。只验证一个结论：原漏洞是否仍可复现\n"
                  f"标题：{rec.get('title','')}\n等级：{rec.get('severity','')}\n证据：{rec.get('evidence','')[:1500]}\n"
                  "复现必须证明**利用/影响**，不是只拿 200 或关键词：认证/授权类要有「无会话 vs 有会话」"
                  "（或低权 vs 高权）的状态/数据差异；注入/命令类要有差分/回显/时延/带外/数据变化；"
                  "信息类要真正取到目标数据。做不到就输出「无法确认」。\n"
                  "凭据复用/登录后链路优先用 verify_takeover(login_url, username, password, "
                  "protected_url, expect_contains, username_field, password_field, finding_id=0) "
                  "一次完成登录→匿名基线→认证后页面；已有凭据时先 list_credentials 取 id，再调用 "
                  "verify_session(credential_id, url, finding_id=0)。登录字段名不是 username/password "
                  "时传 username_field/password_field（如 pma_username/pma_password）。"
                  "不要反复用 http_request 撞登录围栏；200 登录页/302 跳转/重置回显不算复现。\n"
                  "结束时只输出一句结论，包含以下之一：已修复 / 仍可复现 / 无法确认。")
        rid = await store.record_retest_start(finding_id=fid, task_id=str(rec.get("task_id") or ""),
                                             note=str(state.get("note") or ""))
        return {"finding": rec, "retest_id": rid,
                "exchange_baseline": baseline,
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
        finding = state.get("finding") or {}
        evidence = str(finding.get("evidence") or "")
        _title = str(finding.get("title") or "")
        task_id = str(finding.get("task_id") or "")
        verdict = decide_verdict_with_finding(text, evidence, tool_text, _title)
        fid = int(state["finding_id"])
        from qsight.core.proof_gate import (
            promote_finding_from_verification, record_proof_gap,
            record_verification_evidence)

        # Exchanges created by this independent retester (intent_id=0, after
        # load's baseline) are the audit evidence for the verdict.
        evid = await _retester_evidence(
            store, task_id, baseline=int(state.get("exchange_baseline") or 0),
            evidence=evidence, tool_text=tool_text)
        ex_ids = list(evid.get("exchange_ids") or [])
        quotes = list(evid.get("quotes") or [])
        keys_hit = list(evid.get("keys") or [])
        keys_all = key_strings(evidence)
        wb: dict[str, Any] = {}
        # docs/359 P1-3：fixed / open 是 disposition，不是 verify_state；且只有
        # proof-backed verified finding 才能被独立复测标 fixed（candidate 不得标 fixed）。
        status = "open"
        disp_result: dict = {}
        if verdict == "fixed":
            # Fix evidence must be attached to the finding even when the
            # disposition gate refuses to mark a candidate fixed.
            fixed_block = (
                f"[retester 独立复测｜fixed]\n结论：{text[:500]}"
                + ("\n" + " ".join(f"exchange:{x}" for x in ex_ids[:10]) if ex_ids else "")
            )
            await record_verification_evidence(
                store, task_id, fid, source="retester.fixed", exchange_ids=ex_ids,
                evidence_append=fixed_block, intent_id=0, worker="retester",
                activity_title="复测证据回写（fixed）",
                activity_body=f"finding #{fid} fixed verdict；"
                              f"exchanges={ex_ids[:8]}；{text[:500]}")
            if not tool_text.strip():
                await record_proof_gap(
                    store, task_id, fid, source="retester.fixed",
                    detail="retester 判定已修复但没有任何工具输出/独立复测证据；"
                           "不标 fixed。")
                status = str(finding.get("disposition") or "open")
                wb = {"finding_id": fid, "gate": "gap", "gap": "no_tool_evidence",
                      "verify_state": str(finding.get("verify_state") or ""),
                      "exchange_refs": [f"exchange:{x}" for x in ex_ids]}
            else:
                disp_result = await store.set_finding_disposition(
                    task_id, fid, "fixed", independent_retest=True,
                    note=f"LLM 独立复测确认已修复：{text[:300]}")
                status = "fixed" if disp_result.get("ok") else str(
                    disp_result.get("status") or "open")
                if disp_result.get("ok"):
                    wb = {"finding_id": fid, "gate": "fixed",
                          "verify_state": str(disp_result.get("verify_state") or ""),
                          "exchange_refs": [f"exchange:{x}" for x in ex_ids]}
                else:
                    await record_proof_gap(
                        store, task_id, fid, source="retester.fixed",
                        detail=str(disp_result.get("reason") or "fixed 需要 verified+proof"))
                    wb = {"finding_id": fid, "gate": "gap", "gap": "fixed_requires_verified",
                          "verify_state": str(disp_result.get("verify_state") or ""),
                          "exchange_refs": [f"exchange:{x}" for x in ex_ids]}
        elif verdict == "reproduced":
            # docs/359 P0-2: reproduced must go through the same proof bridge as
            # verify_*: exchange refs + quotes -> proof gate -> store.verify_finding
            # + ProofObject, else an explicit proof gap.
            matched = bool(quotes) and (bool(keys_hit) or not keys_all)
            positive = (f"独立 retester 会话（新 HTTP 客户端/空 cookie jar）重放仍可复现："
                        f"{text[:500]}")[:900]
            negative = ("独立复测未出现「关键串不在/不匹配/已修复」等负向结论；"
                        "reproduced_ok/注入差分门槛已通过"
                        + (f"；命中关键串 {keys_hit[:5]}" if keys_hit else ""))[:900]
            oracle = ("独立会话重放 finding 证据中的最小请求，响应仍命中特异性关键串"
                      + (f" {keys_hit[:5]}" if keys_hit else "")
                      + f"（本次新增 exchange {ex_ids[:6]}）；"
                      "HTTP 200 本身不构成证明，关键串/差分/结构判据才是 oracle。")[:1200]
            wb = await promote_finding_from_verification(
                store, task_id, fid, source="retester.reproduced",
                intent_id=0, worker="retester",
                note=f"LLM 独立复测仍可复现：{text[:300]}",
                success_detail=f"独立 retester 复现 finding #{fid}：{text[:300]}",
                positive=positive, negative=negative, oracle=oracle,
                evidence_quotes="\n".join(quotes[:6]),
                proof_level=(3 if matched else 0),
                exchange_ids=ex_ids,
                retests=[f"retester: verdict=reproduced, exchanges={ex_ids[:6]}, "
                         f"keys={keys_hit[:5]}"],
                verifier="retester:independent",
                extra={"retester": True, "keys": keys_hit[:8],
                       "exchanges": ex_ids[:8], "new_exchange_count":
                       int(evid.get("all_new") or 0)})
            if wb.get("gate") != "verified":
                # Reproduced contradicts a pending fixed disposition even when
                # the proof gate cannot promote to verified.
                with contextlib.suppress(Exception):
                    await store.set_finding_disposition(
                        task_id, fid, "open", independent_retest=True,
                        note="LLM 独立复测仍可复现 → disposition 重新打开（proof gap 另记）")
            status = "open"
        await store.audit("finding.retest.result", {"finding_id": fid, "verdict": verdict,
                                                    "evidence": text[:500],
                                                    "writeback_gate": wb.get("gate", "")})
        await store.record_retest_result(retest_id=int(state.get("retest_id") or 0),
                                         finding_id=fid, verdict=verdict, status=status,
                                         evidence=text[:2000])
        wb_note = ("" if not wb else
                   f"\n[回写] gate={wb.get('gate')} verify_state={wb.get('verify_state', '')}"
                   + (f" gap={wb.get('gap')}" if wb.get("gap") else "")
                   + (f" proof_id={wb.get('proof_id')}" if wb.get("proof_id") else ""))
        await store.add_activity(task_id, 0, 0, "retester", "复测结论",
                                 f"{verdict}：{text[:300]}{wb_note}", kind="system")
        return {"verdict": verdict, "evidence": text[:2000], "writeback": wb}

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
