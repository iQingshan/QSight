"""旁观者（critic）：每 N 轮独立审一次"方向对不对"，把纠偏建议喂回规划者。

为什么需要它
------------
单一 planner 容易陷进隧道视野（反复猜路径、反复读同类文件），而且它看不到"自己正在重复"。
critic 用**独立的模型调用**、只读摘要（不看原始工具输出），专门回答三个问题：

1. 最近几轮是不是在同一类动作上打转（该换层了）？
2. 有没有更高价值的路径被忽略（已识别的技术栈/已知漏洞/已确认的漏洞没往下打）？
3. 本轮计划是否偏离目标（目标要 flag，计划却在做覆盖面）？

输出写回 runtime hints，下一轮 planner 在系统提示里直接看到，形成"规划 → 执行 → 纠偏"闭环。
成本：每 N 轮 1 次调用，输入只有摘要，很便宜。
"""

from __future__ import annotations

import json
import re
from typing import Any

from langchain_core.messages import HumanMessage, SystemMessage

from qsight.llm.records import call_model

PROMPT = """你是**旁观者（critic）**，只做一件事：判断当前渗透任务的方向对不对，并给出 1–2 条纠偏建议。
你不执行、不探测，只看摘要下判断。

判断标准（按优先级）：
1. **是否在原地打转**：最近几轮是不是同一类动作（反复猜路径、反复读同类文件、反复试同类 payload）？
   如果是，明确要求"换层"：从猜 → 用已确认的入口读源码/配置拿凭据 → 用凭据访问更高权限。
2. **是否忽略了更近的路**：已识别技术栈有哪些？已确认的漏洞/凭据有没有被继续利用？
   目标要 flag 时，flag 往往在数据里（数据库、管理页、配置文件），而不是靠继续枚举路径。
3. **本轮计划是否偏离目标**：计划在做覆盖面/补测，而目标还没达成 → 提醒先打穿已有线索。

只输出 JSON：
{"aligned": true|false, "advice": ["一句话建议", "..."]}
没有明显问题时返回 {"aligned": true, "advice": []}。
"""


def _parse(text: str) -> dict:
    m = re.search(r"\{.*\}", text or "", re.S)
    if not m:
        return {"aligned": True, "advice": []}
    try:
        data = json.loads(m.group(0))
    except json.JSONDecodeError:
        return {"aligned": True, "advice": []}
    advice = [str(a).strip()[:300] for a in (data.get("advice") or []) if str(a).strip()]
    return {"aligned": bool(data.get("aligned", True)), "advice": advice[:2]}


async def review(*, model: Any, store: Any, task_id: str, goal: str, round_no: int,
                 facts: list[str], intents: list[str], planned: list[str]) -> list[str]:
    """返回纠偏建议（0~2 条）。任何异常都吞掉——旁观者不能影响主流程。"""
    text = (f"## 目标\n{goal}\n\n"
            f"## 第 {round_no} 轮\n\n"
            f"## 最近事实（摘要）\n" + ("\n".join(f"- {f[:160]}" for f in facts[-10:]) or "（无）")
            + "\n\n## 最近意图（含状态）\n" + ("\n".join(f"- {i[:160]}" for i in intents[-10:]) or "（无）")
            + "\n\n## 本轮计划\n" + ("\n".join(f"- {p[:160]}" for p in planned[:6]) or "（空）"))
    try:
        resp = await call_model(model, [SystemMessage(PROMPT), HumanMessage(text)], store,
                                task_id=task_id, role="judge", purpose="critic")
        advice = _parse(str(getattr(resp, "content", ""))).get("advice") or []
        if advice:
            await store.add_activity(task_id, 0, 0, "critic", "旁观者纠偏",
                                     "；".join(advice)[:800], kind="planner")
        return advice
    except Exception:
        return []
