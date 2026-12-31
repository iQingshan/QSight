"""旁观者（supervisor）：**运行中**偶尔检查"意图有没有跑偏"，必要时直接干预。

和"事后复盘"（`insights/reflect.py`）分工不同：

| 复盘 reflect | 旁观者 supervise |
| --- | --- |
| 任务结束之后 | 任务运行中，每 2 轮 / 命中异常信号时 |
| 产出经验写知识库 | 当场 kill / steer / hint，纠正当前方向 |
| 归因"为什么没做成" | 判断"这一步该不该做、要不要换层" |

设计取舍
--------
1. **规则优先**：重复意图、连续零进展、同一 URL 反复打，这些用 SQL/内存就能判定，
   不必每轮调模型（省 token、也更快）。
2. **只在可疑时动用模型**：规则命中才让模型把"哪里不对、改成什么"说成一句可执行的话；
   模型不可用时退回规则文案。
3. **干预要保守**：kill 只针对"重复意图的后来者"；steer 只对正在跑的意图；
   hint 写给规划者下一轮消费。绝不打断一个明显在产出的事实链。
"""

from __future__ import annotations

import json
import re
from typing import Any

from langchain_core.messages import HumanMessage, SystemMessage

from qsight.llm.records import call_model

PROMPT = """你在旁观一个渗透任务的执行，只判断"当前意图方向对不对"。
给你：目标、最近意图（含状态/结论）、最近事实、异常信号。
如果信号成立，用一句话说清"哪里在打转、应该换成什么"；不成立就返回 aligned=true。

只输出 JSON：
{"aligned": true|false, "advice": "一句话纠偏（aligned=true 时为空）", "action": "ok|hint|steer"}
- hint：给规划者下一轮的方向建议
- steer：正在跑的意图需要立刻改做法
"""

#: 全局进展审查（Reviewer）。与上面的"方向偏离"是两件事：
#: 偏离检查回答"这一步该不该做"；进展审查回答"整盘棋走到哪了、下一步策略该变吗"。
#: 实测 b-01 在拿到 flag1 之后的 32 分钟里只重复同一动作 —— 那不是"某一步错了"，
#: 而是**没人从全局看**（每轮规划都只看局部态势）。
PROGRESS_PROMPT = """你在定期审查一个渗透任务的**全局进展**，为规划者提供策略层建议。
给你：目标、目标进度、意图/事实/发现计数、手法矩阵、最近被否定的方向、卡住的时长。

只回答三个问题，用 JSON 输出：
{"strategy": "一句话策略（下一步该往哪个层面使劲）",
 "stuck_on": "如果长时间没有实质进展，卡在哪一类问题（无则空)",
 "retest": ["需要重新评估的历史结论，最多 3 条"]}

判断原则（不是打法规定）：
- 看的是**产出率**而不是动作量：请求很多但事实/发现不涨，说明在空转；
- 时间也是一个信号：同一目标投入很久却无推进，通常意味着核心假设错了，
  而不是"再多打几次"；
- 如果某些历史结论是在**不同条件下**得出的（目标重启、换 IP、改了凭据），
  它们应当被重新验证，而不是当定理用。
"""

_JSON = re.compile(r"\{.*\}", re.S)


def _parse(text: str) -> dict:
    m = _JSON.search(text or "")
    if not m:
        return {}
    try:
        return json.loads(m.group(0))
    except json.JSONDecodeError:
        return {}


async def _signals(store: Any, task_id: str, round_no: int) -> dict:
    """便宜的确定性检查：重复意图 / 零进展 / 重复 URL。"""
    intents = await store.list_nodes(task_id, kind="intent", limit=300)
    norms: dict[str, list[int]] = {}
    for n in intents:
        key = re.sub(r"\s+", "", str(n["summary"]).lower())[:60]
        norms.setdefault(key, []).append(int(n["id"]))
    dup_intents = {k: v for k, v in norms.items() if len(v) >= 3}

    facts = await store.list_nodes(task_id, kind="fact", limit=200)
    last_round_facts = sum(1 for f in facts[-40:] if str(f.get("summary", "")).startswith(
        f"第{round_no}轮")) if False else 0
    zero_progress = len(facts) < round_no  # 每轮至少一条事实的经验值

    dup_urls = await store._fetchall(
        "SELECT url, COUNT(*) AS n FROM exchanges WHERE task_id=? GROUP BY url"
        " HAVING n >= 5 ORDER BY n DESC LIMIT 3", (task_id,))
    return {
        "dup_intents": list(dup_intents.keys())[:3],
        "dup_intent_ids": [ids[1:] for ids in list(dup_intents.values())[:3]],
        "zero_progress": zero_progress,
        "facts": len(facts), "intents": len(intents),
        "dup_urls": [{"url": r["url"][:100], "n": int(r["n"])} for r in dup_urls],
        "last_round_facts": last_round_facts,
    }


async def supervise(*, store: Any, task_id: str, model: Any | None, round_no: int,
                    goal: str, enabled: bool = True) -> dict:
    """跑一次旁观检查；命中异常就返回建议（调用方负责写 hint / kill / steer）。"""
    if not enabled or round_no < 2:
        return {"checked": False}
    try:
        sig = await _signals(store, task_id, round_no)
    except Exception:
        return {"checked": False}

    suspicious = bool(sig["dup_intents"] or sig["dup_urls"] or sig["zero_progress"])
    if not suspicious:
        return {"checked": True, "aligned": True, "signals": sig}

    advice = ""
    if model is not None:
        intents = await store.list_nodes(task_id, kind="intent", limit=12)
        text = (f"## 目标\n{goal}\n\n## 异常信号\n{json.dumps(sig, ensure_ascii=False)}\n\n"
                "## 最近意图\n" + "\n".join(f"- [{i['state']}] {str(i['summary'])[:120]}"
                                            for i in intents[-10:]))
        try:
            resp = await call_model(model, [SystemMessage(PROMPT), HumanMessage(text)], store,
                                    task_id=task_id, role="judge", purpose="supervise")
            data = _parse(str(getattr(resp, "content", "")))
            if data.get("advice"):
                advice = str(data["advice"])[:300]
        except Exception:
            advice = ""

    if not advice:
        parts = []
        if sig["dup_intents"]:
            parts.append(f"有 {len(sig['dup_intents'])} 组意图被重复派了 ≥3 次，换层："
                         "别再加同类意图，去用已确认的入口拿源码/凭据/更高权限")
        if sig["dup_urls"]:
            u = sig["dup_urls"][0]
            parts.append(f"{u['url']} 已被请求 {u['n']} 次且无新信息，别再重复")
        if sig["zero_progress"]:
            parts.append(f"已 {sig['intents']} 条意图只产出 {sig['facts']} 条事实，"
                         "说明方向低效，本轮必须换一条本质不同的路")
        advice = "；".join(parts)

    kill_ids = [i for ids in sig["dup_intent_ids"] for i in ids]
    result = {"checked": True, "aligned": False, "advice": advice, "signals": sig,
              "kill": kill_ids[:3]}
    await store.add_activity(task_id, 0, 0, "supervisor", "旁观者检查", advice[:800],
                             kind="planner")
    return result


async def review_progress(*, store: Any, task_id: str, model: Any | None, goal: str,
                          elapsed_s: float = 0, stalled_s: float = 0) -> dict:
    """全局进展审查：回答"整盘棋走到哪了、策略该不该变"。

    与 `supervise`（方向偏离）的区别，正是第二篇文章强调的那件事：
    **共享记忆会放大错误**，所以需要一个角色定期从全局回看，而不是每轮只看局部。
    它的产出不进 system 拼装，而是写成一条**事实**——这样它本身也会被下一次审查看到，
    形成"审查 → 结论 → 再审查"的闭环，而不是一次性喊话。
    """
    from qsight.db import techniques as _tq

    pool = await store.finding_pool(task_id, limit=5)
    mat = await _tq.matrix(store, task_id, limit=6)
    ov = await store.overview(task_id)
    refuted = await store._fetchone(
        "SELECT COUNT(*) c FROM exploration_nodes WHERE task_id=? AND kind='hypothesis'"
        " AND state='refuted'", (task_id,))
    ex = await store._fetchone(
        "SELECT COUNT(*) c, COUNT(DISTINCT url) u FROM exchanges WHERE task_id=?", (task_id,))
    n_ref = int(refuted["c"] or 0) if refuted else 0
    n_ex = int(ex["c"] or 0) if ex else 0
    n_url = int(ex["u"] or 0) if ex else 0
    goals = "\n".join(f"- [{g.state}] {str(g.text)[:100]}" for g in ov.goals[:8])
    mat_txt = _tq.render(mat, limit=6) or "（还没有手法维度数据）"
    text = (f"## 目标\n{goal}\n\n## 目标进度\n{goals}\n\n"
            f"## 计数\n- 意图 {ov.node_stats.get('intents')} / 事实 "
            f"{ov.node_stats.get('facts')} / 发现 {ov.node_stats.get('findings')}\n"
            f"- 出网请求 {n_ex} 次，不同 URL {n_url} 条\n"
            f"- 发现池：候选 {pool['candidate_n']} / 已确认 {pool['verified_n']} / "
            f"未复现 {pool['not_reproduced_n']} / 已丢弃 {pool['discarded_n']}\n"
            f"- 已被实验否定的假设 {n_ref} 条\n"
            f"- 已运行 {int(elapsed_s // 60)} 分钟，距上次实质进展 {int(stalled_s // 60)} 分钟\n"
            f"\n## 手法矩阵（哪种手法试过几次、有没有产出）\n{mat_txt}")

    advice = ""
    data: dict[str, Any] = {}
    if model is not None:
        try:
            resp = await call_model(model, [SystemMessage(PROGRESS_PROMPT), HumanMessage(text)],
                                    store, task_id=task_id, role="reviewer",
                                    purpose="review_progress")
            data = _parse(str(getattr(resp, "content", "")))
            advice = str(data.get("strategy") or "").strip()[:300]
        except Exception:
            data, advice = {}, ""
    if not advice:
        return {"checked": False}

    # 审查结论写成事实：下一轮规划会读到，且它自己也会被下一次审查重新评估
    await store.record_fact(
        task_id, 0, f"全局审查（{int(elapsed_s // 60)}min）：{advice[:120]}",
        (("卡点：" + str(data.get("stuck_on") or "") + "\n")
         if data.get("stuck_on") else "")
        + ("需重验：" + "；".join(str(x) for x in (data.get("retest") or [])[:3]) + "\n"
           if data.get("retest") else "")
        + "（这是审查者的判断，不是结论；下一轮审查会重新评估它）",
        synthetic=True)
    # 记忆失效：审查者点名的历史结论 → 降级为待验证，而不是删掉。
    # 匹配必须按**关键词**，不能按整句子串：
    # 实测审查者给的是"基于文件下载/上传/同步接口的结论需重验"这种长句，
    # 而事实的 summary 是"未授权可读取 /api/file/list"这种短句，`LIKE %长句%`
    # 永远匹配不到 —— 于是 retest 拿到 5 次全是空转，stale 一条都没标记上。
    stale_n = 0
    for item in (data.get("retest") or [])[:3]:
        kws = [w for w in re.findall(r"[\u4e00-\u9fff]{2,6}|[A-Za-z0-9_]{3,}", str(item))
               if len(w) >= 2][:6]
        if not kws:
            continue
        for row in await store._fetchall(
                "SELECT id, summary FROM exploration_nodes WHERE task_id=? AND kind='fact'"
                " AND state='open' ORDER BY id DESC LIMIT 30", (task_id,)):
            s = str(row["summary"] or "")
            hit = sum(1 for k in kws if k in s)
            if hit >= 2:                       # 至少两个关键词同时出现才认为是同一条
                with __import__("contextlib").suppress(Exception):
                    await store.update_node(int(row["id"]), state="stale")
                    stale_n += 1
                break
    if stale_n:
        await store.add_activity(
            task_id, 0, 0, "reviewer", "记忆失效：审查者点名的结论降级为待验证",
            f"{stale_n} 条事实标为 stale（保留原始观察，下次读到时提示重新确认）", kind="system")
    await store.add_activity(task_id, 0, 0, "reviewer", "全局进展审查", advice[:800],
                             kind="planner")
    return {"checked": True, "strategy": advice,
            "stuck_on": str(data.get("stuck_on") or ""),
            "retest": list(data.get("retest") or [])[:3]}
