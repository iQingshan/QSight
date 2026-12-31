"""手法维度的覆盖与失败聚合（供 planner 判断"这类手法还值不值得试"）。

为什么需要这份东西：台账按 **URL 签名** 去重，回答的是"这个请求打过没"；
它回答不了"这类手法在这个面上试过几次、结果如何"。实测 b-02 把同一个登录页
打了 913 次（579 个不同签名）—— 在签名维度上全是"新请求"，在手法维度上
就是同一件事重复了 913 遍；而 worker 与 planner 都看不到这个事实。

设计约束（与"不写死"的要求一致）：
* `technique` 由模型在派意图时**自己写**（自由文本），这里不定义枚举、不做归一化；
* 本模块只做**计数聚合**：意图数 / 有产出的意图数 / 各类失败次数 / 涉及资产数；
* 不判断哪种手法优劣，也不产生任何"该用什么"的建议。

作为模块函数而不是 Store 方法，是为了不把 Store 撑成上帝对象
（`tests/test_structure.py` 对 Store 的方法数有硬上限）。
"""

from __future__ import annotations

import json
import re
from typing import Any

#: 只关心"说明这条路在空转"的失败码。
#: 注意 `no_hit` 不在里面：它来自 grep_file（在磁盘文件里没搜到），是**工具用错**，
#: 不代表这个手法在目标上无效；把它算进来会污染手法矩阵。越界/超时同理。
IDLE_ERRORS = {"force_loop", "duplicate_request", "blind_enumeration", "duplicate_tcp"}
UNLABELED = "（未标注）"


def _loads(raw: Any, default: Any) -> Any:
    try:
        return json.loads(raw) if raw else default
    except Exception:
        return default


PAYLOAD = r"https?://[^\s，。；)）]+|/[a-zA-Z0-9_\-./]{2,}"


def _paths_of(text: str) -> set[str]:
    """从意图摘要里抽出它打的路径（去掉 query 与末尾标点）。"""
    out: set[str] = set()
    for m in re.finditer(PAYLOAD, str(text or "")):
        u = m.group(0).rstrip("，。；:：,.;)")
        u = u.split("?")[0].lower()
        if len(u) >= 4:
            out.add(u[:120])
    return out


async def matrix(store: Any, task_id: str, *, limit: int = 12) -> list[dict]:
    """按手法聚合：`[{technique, intents, produced, fails, fails_total, targets, focus}]`。

    额外给 `focus`（手法内部的目标路径重合度）：同一手法打了 N 条意图，
    但其中有多少条其实在打**同一条路径**。实测某题 117 条意图里约 90 条是
    `/baike/api/v1/employees/me` 的编码变体 —— 数量看着多，覆盖面其实是一条线。
    """
    intents = await store._fetchall(
        "SELECT id, summary, payload FROM exploration_nodes WHERE task_id=? AND kind='intent'",
        (task_id,))
    if not intents:
        return []
    yields = await store.intent_yields(task_id, limit=2000)
    produced = {int(y["intent_id"]) for y in yields if (y["facts"] or y["findings"])}
    fails: dict[int, dict[str, int]] = {}
    for r in await store._fetchall(
            "SELECT intent_id, error, COUNT(*) c FROM tool_runs"
            " WHERE task_id=? AND ok=0 AND error<>'' GROUP BY intent_id, error", (task_id,)):
        fails.setdefault(int(r["intent_id"]), {})[str(r["error"])] = int(r["c"] or 0)

    agg: dict[str, dict] = {}
    for r in intents:
        p = _loads(r["payload"], {}) or {}
        key = str(p.get("technique") or "").strip() or UNLABELED
        a = agg.setdefault(key, {"technique": key, "intents": 0, "produced": 0,
                                 "fails": {}, "targets": set(), "_paths": {}})
        a["intents"] += 1
        if int(r["id"]) in produced:
            a["produced"] += 1
        for k, v in (fails.get(int(r["id"])) or {}).items():
            if k in IDLE_ERRORS:
                a["fails"][k] = a["fails"].get(k, 0) + v
        for aid in (p.get("asset_ids") or [])[:2]:
            a["targets"].add(int(aid))
        for path in _paths_of(str(r["summary"] or "")):
            a["_paths"][path] = a["_paths"].get(path, 0) + 1

    out: list[dict] = []
    for a in agg.values():
        a["targets"] = len(a["targets"])
        a["fails_total"] = sum(a["fails"].values())
        paths = a.pop("_paths", {})
        if paths:
            top_path, top_n = max(paths.items(), key=lambda x: x[1])
            a["focus"] = {"path": top_path[:60], "hits": top_n,
                          "distinct": len(paths)}
        else:
            a["focus"] = None
        out.append(a)
    # 失败多、产出少 → 先给 planner 看（纯客观排序，不含判断）。
    # `（未标注）` 永远排最后：它混了兜底意图、覆盖率模板、派生链，放进排序会把
    # 真正有标签的那几行挤掉，反而看不出"哪种手法在空转"。
    out.sort(key=lambda x: (x["technique"] == UNLABELED,
                            -x["fails_total"], x["produced"], -x["intents"]))
    return out[:limit]


def render(rows: list[dict], *, limit: int = 8) -> str:
    """把矩阵渲染成 planner 态势里的一小段（约 200~400 字符）。"""
    if not rows:
        return ""
    labeled = [a for a in rows if a["technique"] != UNLABELED]
    if not labeled:
        # 全都没标 technique 时，矩阵没有区分度 —— 说清楚这一点，比列一堆一样的行有用
        n = sum(a["intents"] for a in rows)
        return (f"- 本任务 {n} 条意图**都没有标注手法**，无法按手法聚合。"
                "（派意图时填 technique 就能看到'哪种手法在空转'）")
    lines: list[str] = []
    for a in labeled[:limit]:
        tail = f"，意图 {a['intents']} 条（有产出 {a['produced']}）"
        if a["targets"]:
            tail += f"，涉及资产 {a['targets']} 个"
        if a["fails_total"]:
            top = sorted(a["fails"].items(), key=lambda x: -x[1])[:3]
            tail += "；空转：" + "、".join(f"{k}×{v}" for k, v in top)
        fo = a.get("focus")
        if fo and a["intents"] >= 5 and fo["hits"] >= max(4, a["intents"] // 3) \
                and fo["distinct"] <= 3:
            # 同一手法反复打同一条路径：数量在涨、覆盖面没涨。
            # 这不是"再做几个变体"能解决的，得换层面或换入口。
            tail += (f"；⚠ 其中 {fo['hits']}/{a['intents']} 条都在打 {fo['path']}"
                     "（只覆盖少数路径）")
        lines.append(f"- 「{a['technique']}」{tail}")
    unlabeled = next((a for a in rows if a["technique"] == UNLABELED), None)
    if unlabeled and unlabeled["intents"] >= 3:
        lines.append(f"- （另有 {unlabeled['intents']} 条意图没标手法，未计入上面的聚合）")
    return "\n".join(lines)
