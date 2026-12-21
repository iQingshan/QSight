"""Commander：跨任务的全局调度决策（docs/118 P2）。

为什么需要这一层
----------------
现有 planner 是**局部视角** —— 每轮只看自己任务内的意图和事实。没人从全局回看：

* 哪道题**快成了**（发现数在涨、开放意图不多）→ 该加资源、该催
* 哪道题**在原地打转**（闲置久、开放意图堆积）→ 该换视角或暂停
* 哪个方向的情报能**转移到**别的题

成熟做法把这条链拆成三层：**commander（决策）+ worker（执行）+ watchdog（保活）**。
我们已经有了 worker（图）和保活（`Manager._supervise_loop`），缺的是 commander。

与 planner 的分工（不要混）
--------------------------
* planner：**任务内**，每轮把方向拆成意图（执行细节，频率高、上下文长）
* commander：**跨任务**，每 1–2 分钟看一次全局（资源分配，频率低、上下文短）

安全设计（默认关闭）
--------------------
1. `commander_enabled` 默认 **False** —— 新决策层不能默认替人做决定；
2. 动作白名单：`hint` / `pause` / `resume`。**不能 kill、不能改目标、不能碰范围**；
3. 每轮最多 2 个动作；同一任务 5 分钟内不重复处理（防抖）；
4. 决策失败/解析失败只记日志，不影响任务本身；
5. 决策依据只用**客观计数**（闲置秒数、事实数、开放意图数），不让它凭空猜。
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import re
import time
from typing import Any

log = logging.getLogger("qsight.commander")

#: 允许的动作（白名单）。任何其它 kind 一律丢弃。
ALLOWED = {"hint", "pause", "resume"}

#: 同一任务两次干预的最小间隔（秒）——防抖，避免每分钟都去戳同一个任务
COOLDOWN_S = 300

#: 单轮最多执行几个动作
MAX_ACTIONS = 2

_PROMPT = """你是多任务渗透测试的**全局调度者**。你不执行任何具体操作，只做资源分配决策。

下面是各任务的客观态势（制表符分隔）：
{board}

字段含义：闲置=距上一条活动的秒数；事实=已入库结论数；意图(开放)=总数与待执行数；
假设=被提出并验证的猜测数；发现(已验)=上报数与独立复核通过数。

判据（只用这些客观信号，不要凭空推测题目内容）：
- **开放意图堆很多（>30）而事实增长慢** → 工作没被执行，应催它去执行而不是再规划
- **闲置 >600 秒** → 可能卡住或已死，应确认或暂停
- **发现数 >0 但已验 =0** → 该去复核，而不是继续找新的
- 全部健康时**不要动作**（返回空数组是正确答案）

可选动作（最多 {max_actions} 个）：
1. {{"kind":"hint","task":"<id>","content":"<一句具体、可执行的提醒，≤80 字>"}}
   hint 会作为中途纠偏塞给该任务的执行者/规划者
2. {{"kind":"pause","task":"<id>"}}   暂停一个明显在空转的任务
3. {{"kind":"resume","task":"<id>"}}  恢复一个被暂停但仍有价值的任务

只输出 JSON，不要解释、不要 markdown 代码块：
{{"actions":[...],"reason":"<一句话说明你为什么这么做，≤60 字>"}}"""


def _parse_actions(text: str) -> tuple[list[dict], str]:
    """从模型输出里抠出 JSON（容错：容忍代码块包裹、前后废话）。"""
    raw = str(text or "").strip()
    if not raw:
        return [], ""
    raw = re.sub(r"^```(?:json)?|```$", "", raw, flags=re.M).strip()
    obj: Any = None
    with contextlib.suppress(Exception):
        obj = json.loads(raw)
    if obj is None:
        m = re.search(r"\{.*\}", raw, re.S)
        if m:
            with contextlib.suppress(Exception):
                obj = json.loads(m.group(0))
    if not isinstance(obj, dict):
        return [], ""
    acts = obj.get("actions")
    rows = [a for a in (acts or []) if isinstance(a, dict)] if isinstance(acts, list) else []
    return rows, str(obj.get("reason") or "")[:120]


class Commander:
    """全局调度循环。只在启用时由 Manager 拉起。"""

    def __init__(self, *, store: Any, settings: Any, manager: Any, model: Any) -> None:
        self.store = store
        self.settings = settings
        self.manager = manager
        self.model = model
        self.interval = max(30, int(getattr(settings, "commander_interval_s", 90) or 90))
        #: task_id -> 上次干预时间（防抖）
        self._last: dict[str, float] = {}
        self._rounds = 0

    # ------------------------------------------------------------------ #
    async def loop(self, stop: asyncio.Event) -> None:
        while not stop.is_set():
            try:
                await asyncio.wait_for(stop.wait(), timeout=self.interval)
                return
            except asyncio.TimeoutError:
                pass
            except asyncio.CancelledError:
                return
            try:
                await self.tick()
            except asyncio.CancelledError:
                return
            except Exception as exc:
                log.debug("commander 轮次失败：%s: %s", type(exc).__name__, exc)

    async def tick(self) -> dict[str, Any]:
        """跑一轮：看板 → 决策 → 执行。返回给调用方诊断用的摘要。"""
        from qsight.core import board

        text = await board.render(self.store, limit=12)
        if "没有在跑的任务" in text:
            return {"ok": True, "actions": [], "reason": "无任务"}
        self._rounds += 1
        actions, reason = await self._decide(text)
        done = await self._apply(actions)
        if done or reason:
            with contextlib.suppress(Exception):
                await self.store.add_activity(
                    "", 0, 0, "system", "全局调度",
                    (reason or "") + ("；执行：" + "、".join(done) if done else "；无动作"),
                    kind="system")
        return {"ok": True, "actions": done, "reason": reason, "round": self._rounds}

    async def _decide(self, board_text: str) -> tuple[list[dict], str]:
        from langchain_core.messages import HumanMessage, SystemMessage

        from qsight.llm.records import call_model

        msgs = [SystemMessage(_PROMPT.format(board=board_text, max_actions=MAX_ACTIONS)),
                HumanMessage("现在给出你的调度决定。")]
        try:
            resp = await call_model(self.model, msgs, self.store, role="commander",
                                    purpose="dispatch", timeout_s=90)
        except Exception as exc:
            log.debug("commander 决策失败：%s: %s", type(exc).__name__, exc)
            return [], ""
        return _parse_actions(getattr(resp, "content", "") or "")

    async def _apply(self, actions: list[dict]) -> list[str]:
        now = time.time()
        done: list[str] = []
        for a in actions:
            if len(done) >= MAX_ACTIONS:
                break
            kind = str(a.get("kind") or "").strip().lower()
            tid = str(a.get("task") or "").strip()
            if kind not in ALLOWED or not tid:
                continue
            if now - float(self._last.get(tid) or 0) < COOLDOWN_S:
                continue                                  # 防抖：刚干预过
            try:
                if kind == "hint":
                    msg = str(a.get("content") or "").strip()[:200]
                    if not msg:
                        continue
                    from qsight.graphs.task import add_runtime_hint

                    add_runtime_hint(tid, f"[调度] {msg}")
                    done.append(f"hint:{tid}")
                elif kind == "pause":
                    await self.manager.pause(tid)
                    done.append(f"pause:{tid}")
                elif kind == "resume":
                    await self.manager.resume(tid)
                    done.append(f"resume:{tid}")
                else:                                     # pragma: no cover
                    continue
                self._last[tid] = now
            except Exception as exc:
                log.debug("commander 动作 %s(%s) 失败：%s", kind, tid, exc)
        return done
