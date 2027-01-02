"""独立 LLM Critic：在 planner 候选意图派发前做一次对抗式复核。

和 ``autonomy.strategy_brief`` 的确定性自检不同，这里是一次**独立的模型调用**
（role=``critic``，默认复用 reviewer/strong 模型档），只拿到任务目标、自治级别、
当前态势简报与候选意图，不共享 planner 的思维链。它只能建议删除/改写下述
候选 summary，不能改变任务目标、自治级别、权限或证据判定。

设计原则：

* **fail-open**：模型异常、超时、JSON 无法解析时返回 ``ok=False``，不阻断 planner；
* **防停滞**：若 Critic 建议删除全部候选，系统保留原候选并记录，避免“全删→无动作”；
* **可审计**：每次复核写入 activity（独立 Critic 复核），并可由调用方存入 task_memo；
* **有成本**：每轮有候选意图时多一次 LLM 调用，受 ``autonomy_critic_enabled`` 控制。
"""

from __future__ import annotations

import contextlib
import json
import re
from typing import Any

from langchain_core.messages import HumanMessage, SystemMessage

from qsight.llm.records import call_model

CRITIC_SYSTEM = """你是 QSight 的独立规划复核者（Critic），与 planner 相互独立。
你的职责：在候选意图被派发前，用尽量少的判断找出以下问题：
1. 同义重复：与当前在途/刚失败的意图实质相同；
2. 证据矛盾：把未验证猜测/历史结论当成当前任务事实，或与已验证证据冲突；
3. 缺少验证闭环：没有说明要验证/证伪哪条假设、预期观测或失败判据；
4. 违反自治边界：自治级别为 observe 却要求写/改/破坏，或越出 standing grant 范围；
5. 成本/信息量不划算：高成本动作却没有明确收益，或缺少具体目标地址无法执行。

约束：
- 只依据给出的任务上下文与候选；不要编造当前任务不存在的证据；
- 你只能建议删除候选、或改写候选的 summary；不要改任务目标、自治级别、权限或证据判定；
- 若候选整体合理，approve=true 且 drop/revised 为空；
- 删除/改写必须使用候选下标（从 0 开始）；
- 至少保留一条候选（系统也会在你删光时保留原文）；
- 只输出一个 JSON 对象，不要 markdown 代码块，不要解释。

输出 schema：
{"approve": true, "issues": ["问题"], "drop": [0], "revised": [{"index": 1, "summary": "改写后的可执行意图"}], "note": "一句话结论"}"""


def _parse_json(text: str) -> dict[str, Any]:
    raw = str(text or "").strip()
    if not raw:
        return {}
    if raw.startswith("```"):
        raw = re.sub(r"^```[a-zA-Z]*\s*", "", raw)
        raw = re.sub(r"\s*```$", "", raw)
    try:
        data = json.loads(raw)
        return data if isinstance(data, dict) else {}
    except Exception:
        pass
    a = raw.find("{")
    b = raw.rfind("}")
    if a >= 0 and b > a:
        try:
            data = json.loads(raw[a:b + 1])
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}
    return {}


def _int_list(value: Any, n: int) -> list[int]:
    out: list[int] = []
    if not isinstance(value, (list, tuple)):
        return out
    for x in value:
        try:
            i = int(x)
        except Exception:
            continue
        if 0 <= i < n and i not in out:
            out.append(i)
    return out


def _revised_map(value: Any, n: int) -> dict[int, str]:
    out: dict[int, str] = {}
    if not isinstance(value, (list, tuple)):
        return out
    for item in value:
        if not isinstance(item, dict):
            continue
        try:
            i = int(item.get("index"))
        except Exception:
            continue
        s = str(item.get("summary") or "").strip()
        if 0 <= i < n and s:
            out[i] = s[:300]
    return out


def apply_critique(raw_items: Any, critique: Any) -> dict[str, Any]:
    """纯函数：按 Critic 结论删除/改写候选意图；全删时保留原文防停滞。

    返回 ``{"items", "dropped", "revised", "kept_original"}``。
    """
    items = [dict(x) for x in (raw_items or []) if isinstance(x, dict)]
    n = len(items)
    crit = critique if isinstance(critique, dict) else {}
    drop = _int_list(crit.get("drop"), n)
    rev = _revised_map(crit.get("revised"), n)
    if n and len(drop) >= n:
        # 防停滞：Critic 不能把本轮候选清空。保留原文，但记录它本想全删。
        return {"items": items, "dropped": [], "revised": {},
                "kept_original": True, "proposed_drop": drop}
    out: list[dict[str, Any]] = []
    for i, it in enumerate(items):
        if i in drop:
            continue
        if i in rev:
            it["summary"] = rev[i]
        out.append(it)
    return {"items": out, "dropped": drop, "revised": rev,
            "kept_original": False, "proposed_drop": drop}


async def _safe_activity(store: Any, task_id: str, title: str, body: str) -> None:
    with contextlib.suppress(Exception):
        await store.add_activity(task_id, 0, 0, "critic", title, body, kind="planner")


async def critique_plan(
    store: Any,
    task_id: str,
    *,
    intents: Any,
    model: Any,
    settings: Any = None,
    mode: str = "guarded",
    goal: str = "",
    brief: str = "",
    previous: str = "",
    round_no: int = 0,
) -> dict[str, Any]:
    """独立复核候选意图；任何失败都 fail-open（ok=False，不阻断 planner）。"""
    raw = [dict(x) for x in (intents or []) if isinstance(x, dict)]
    if not raw:
        return {"ok": False, "reason": "no_intents", "items": raw}
    if model is None:
        return {"ok": False, "reason": "no_model", "items": raw}

    mode_txt = str(mode or "guarded")
    boundary = {
        "observe": "只读观察：任何写/状态变更都被安全围栏拒绝。",
        "guarded": "默认受护：只读/可逆自动；破坏性/批量需显式 scoped grant。",
        "bounded": "预授权：仅在操作员配置的 standing grants（明确 tool/action/target/object_ids）内自主推进；越界仍需审批。",
        "delegated": "委托推进：standing grants 内可自主走利用链；越界/不可逆/批量仍受安全围栏约束。",
    }.get(mode_txt, "默认受护。")

    lines = [
        f"## 任务目标\n{str(goal or '')[:800] or '（未提供）'}",
        f"## 当前自治级别\n{mode_txt}：{boundary}",
        "## 当前态势简报（系统提供，可能被截断，仅作上下文）\n"
        + (str(brief or "")[:2600] or "（无）"),
    ]
    if previous:
        lines.append("## 上一轮 Critic 结论（供参考，不是事实）\n" + str(previous)[:500])
    lines.append("## 候选意图（index 从 0 开始）")
    for i, it in enumerate(raw):
        lines.append(f"{i}. {str(it.get('summary') or '')[:300]}")
    lines.append("请复核并只输出符合 schema 的 JSON。")

    try:
        resp = await call_model(
            model,
            [SystemMessage(CRITIC_SYSTEM), HumanMessage("\n\n".join(lines))],
            store,
            task_id=str(task_id),
            role="critic",
            purpose=f"plan_critic#{int(round_no)}",
        )
    except Exception as exc:  # noqa: BLE001 - fail-open, planner must continue
        await _safe_activity(
            store, task_id, "独立 Critic 复核（不可用）",
            f"模型调用失败，已 fail-open 保留 planner 原候选：{type(exc).__name__}: {str(exc)[:160]}")
        return {"ok": False, "reason": "llm_error", "items": raw,
                "error": f"{type(exc).__name__}: {str(exc)[:160]}"}

    crit = _parse_json(str(getattr(resp, "content", "") or ""))
    if not crit:
        await _safe_activity(
            store, task_id, "独立 Critic 复核（解析失败）",
            "未解析到合法 JSON，已 fail-open 保留 planner 原候选。"
            f"原始输出：{str(getattr(resp, 'content', '') or '')[:160]}")
        return {"ok": False, "reason": "parse_error", "items": raw}

    applied = apply_critique(raw, crit)
    approve = bool(crit.get("approve", True))
    issues = [str(x)[:200] for x in (crit.get("issues") or []) if str(x).strip()][:8]
    note = str(crit.get("note") or "").strip()[:300]
    dropped = applied["dropped"]
    revised = applied["revised"]
    kept_original = bool(applied["kept_original"])
    if kept_original:
        approve = True
    body = (
        f"候选 {len(raw)} → {len(applied['items'])}；approve={approve}；"
        f"删除 {dropped or '无'}；改写 {sorted(revised) or '无'}；"
        + ("（曾建议全删，系统保留原文防停滞）" if kept_original else "")
        + (f"；issues：{'；'.join(issues)}" if issues else "")
        + (f"；note：{note}" if note else "")
    )
    await _safe_activity(store, task_id, "独立 Critic 复核", body)
    return {
        "ok": True,
        "approve": approve,
        "issues": issues,
        "note": note,
        "items": applied["items"],
        "dropped": dropped,
        "revised": {
            str(i): {
                "before": str(raw[i].get("summary") or "")[:300],
                "after": s,
            } for i, s in revised.items()
        },
        "kept_original": kept_original,
        "before": len(raw),
        "after": len(applied["items"]),
    }


__all__ = ["CRITIC_SYSTEM", "apply_critique", "critique_plan"]
