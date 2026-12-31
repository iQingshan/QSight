"""进展势能（momentum）：**通用**的"快成了"判据（docs/131 第 1 项）。

用户观察到的现象：手里已经攥着半条链，planner 却按"未覆盖的新方向"继续开新面。
根因是优先级只由"flag 候选"一个事件触发，而"接近成功"的前兆一个都不认。

这里把前兆抽象成**证据类型**（与题型无关，任何目标上同义）：

| 证据 | 分值 | 为什么算"近了" |
|---|---|---|
| 拿到凭据/会话（登录成功、cookie、token） | 60 | 后面所有需要身份的链都通了 |
| 响应里出现敏感字段（secret/token/flag/config/seed…） | 50 | 数据就在手边 |
| 文件/附件被接受（上传 2xx） | 50 | 传递面打开了 |
| 已确认发现（verified/candidate） | 40 | 结论已经成型 |
| 响应存在差异（差异即证据） | 30 | 输入被解析，可继续推 |
| 恒定响应（零增益） | −20 | 这条线在空转 |

只做两件事：`score()` 算势能，`hot()` 给出"是否该提优先级"。
要不要 boost、boost 什么，由调用方（planner/collect）决定 —— 这里不规定打法。
"""

from __future__ import annotations

import contextlib
import time
from typing import Any

#: 达到这个分数视为"热"（该把资源压到这条线上）
HOT_SCORE = 60
#: 势能提示的冷却（秒），避免每轮都刷
COOLDOWN_S = 900
#: 最近多久内的证据算数（秒）
WINDOW_S = 1800

#: 敏感字段线索（客观字符串，不涉及题型）
_SENSITIVE = ("secret", "token", "flag", "apikey", "api_key", "password", "config",
              "seed", "private", "credential", "session")


async def _one(store: Any, sql: str, args: tuple) -> Any:
    try:
        return await store._fetchone(sql, args)
    except Exception:
        return None


async def score(store: Any, task_id: str) -> tuple[int, list[str]]:
    """当前势能（分 + 理由）。全部来自库里已有数据，不依赖任务类型。"""
    total = 0
    why: list[str] = []
    cut = time.strftime("%Y-%m-%dT%H:%M:%S+00:00",
                        time.gmtime(time.time() - WINDOW_S))

    cred = await _one(store, "SELECT COUNT(*) c FROM credentials WHERE task_id=? AND created_at>=?",
                      (task_id, cut))
    if int((cred or {})["c"] or 0):
        n = int(cred["c"])
        total += 60
        why.append(f"拿到 {n} 份凭据/会话")

    fnd = await _one(store, "SELECT COUNT(*) c FROM findings WHERE task_id=? AND created_at>=?"
                            " AND COALESCE(status,'') <> 'merged'", (task_id, cut))
    if int((fnd or {})["c"] or 0):
        n = int(fnd["c"])
        total += 40
        why.append(f"{n} 条发现已成型")

    up = await _one(store, "SELECT COUNT(*) c FROM tool_runs WHERE task_id=? AND tool='upload_file'"
                           " AND ok=1 AND created_at>=?", (task_id, cut))
    if int((up or {})["c"] or 0):
        total += 50
        why.append("文件已被目标接受")

    # 响应里出现敏感字段（只看最近窗口）
    hit = 0
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT resp_body FROM exchanges WHERE task_id=? AND ts>=? AND status>=200"
            " AND status<300 ORDER BY id DESC LIMIT 80", (task_id, cut))
        for r in rows:
            low = str(r["resp_body"] or "").lower()
            if any(k in low for k in _SENSITIVE):
                hit += 1
    if hit:
        total += 50
        why.append(f"{hit} 个成功响应里含敏感字段")

    # 恒定响应（零增益）扣分
    zero = await _one(store, "SELECT COUNT(*) c FROM exploration_nodes WHERE task_id=?"
                             " AND kind='fact' AND summary LIKE '恒定响应%' AND created_at>=?",
                      (task_id, cut))
    if int((zero or {})["c"] or 0):
        total -= 20
        why.append("存在恒定响应（空转）")
    return max(0, total), why


async def hot(store: Any, task_id: str, memo: Any = None) -> dict:
    """是否该把资源压到当前线上（带冷却，避免每轮都喊）。"""
    sc, why = await score(store, task_id)
    out = {"score": sc, "reasons": why, "hot": sc >= HOT_SCORE, "boost": False}
    if isinstance(memo, dict):
        last = float(memo.get("momentum_at") or 0)
        if out["hot"] and time.time() - last > COOLDOWN_S:
            memo["momentum_at"] = time.time()
            out["boost"] = True
    return out


def advice(res: dict) -> str:
    """给 planner 的一段"势能在谁那边"（只给事实与建议方向）。"""
    if not res.get("reasons"):
        return ""
    tail = ("→ 本轮把资源压到这些线上：优先「把已经拿到的东西变成结果」（用身份读数据、"
            "把差异推成结论、把候选提上去），而不是再开新面。"
            if res.get("hot") else
            "→ 目前还不是收口时机，可以继续铺，但别丢掉这些线索。")
    return ("\n\n## 进展势能（客观证据加权）\n- 分数 " + str(res["score"]) + "："
            + "；".join(res["reasons"]) + "\n" + tail)
