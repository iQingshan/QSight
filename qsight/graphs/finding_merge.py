"""归并判定子图：judge 模型判断两条漏洞是否同一根因，合并为 case。"""

from __future__ import annotations

import json
import re
from typing import Any

from langchain_core.language_models import BaseChatModel
from langchain_core.messages import HumanMessage, SystemMessage
from langgraph.graph import END, START, StateGraph
from typing_extensions import TypedDict

from qsight.llm.records import call_model


class MergeState(TypedDict, total=False):
    task_id: str
    findings: list[dict]
    decision: str
    reason: str
    case_id: int


PROMPT = """你是漏洞归并判定者。给你同一任务里的两条漏洞记录，判断是否同一实际缺陷（同根因）。
只输出 JSON：{"merge": true|false, "reason": "一句话"}。
注意：类型/名称相同不足以合并；接口、权限边界、读写影响不同应保持独立。"""


def _parse(text: str) -> tuple[bool, str]:
    m = re.search(r"\{.*\}", text or "", re.S)
    if not m:
        return False, "无法解析"
    try:
        data = json.loads(m.group(0))
    except json.JSONDecodeError:
        return False, "JSON 解析失败"
    return bool(data.get("merge")), str(data.get("reason", ""))[:300]


def build_merge_graph(*, model: BaseChatModel, store: Any):
    async def judge_pair(state: MergeState) -> dict[str, Any]:
        items = state.get("findings") or []
        if len(items) < 2:
            return {"decision": "independent", "reason": "记录不足"}
        a, b = items[0], items[1]
        text = (f"A: {a.get('title')} / {a.get('severity')} / {str(a.get('evidence'))[:400]}\n"
                f"B: {b.get('title')} / {b.get('severity')} / {str(b.get('evidence'))[:400]}")
        resp = await call_model(model, [SystemMessage(PROMPT), HumanMessage(text)], store,
                                task_id=str(state.get("task_id") or ""),
                                role="judge", purpose="merge")
        merge, reason = _parse(str(getattr(resp, "content", "")))
        return {"decision": "merged" if merge else "independent", "reason": reason}

    async def persist(state: MergeState) -> dict[str, Any]:
        if state.get("decision") != "merged":
            return {"case_id": 0}
        store_ = store
        items = await store_.get_setting("finding.cases", [])
        ids = [int(f["id"]) for f in state["findings"][:2]]
        case = {"id": len(items) + 1, "title": f"归并 {ids}", "members": ids,
                "report": "", "reason": state.get("reason", "")}
        items.append(case)
        await store_.set_setting("finding.cases", items)
        await store_.audit("finding.case.auto", {"case": case["id"], "members": ids,
                                                 "reason": state.get("reason", "")})
        return {"case_id": case["id"]}

    g = StateGraph(MergeState)
    g.add_node("judge", judge_pair)
    g.add_node("persist", persist)
    g.add_edge(START, "judge")
    g.add_edge("judge", "persist")
    g.add_edge("persist", END)
    return g.compile(name="finding_merge")
