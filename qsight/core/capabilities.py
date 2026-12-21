"""发现闭环：任何一条"确认的发现"都必须推进到可复现/有影响，否则它只是一个假设。

## 为什么不是"能力类型表"

第一版这里有一张 `code_exec / file_read / auth_bypass / ...` 的类型表，靠关键词匹配
给发现分类，再按分类决定"要不要追"。那是**从一轮失败样本反推出来的**：
那 11 道题正好分别卡在代码执行、文件读取、越权、SSRF、弱口令上，于是类型表也长成那样。
换一批题（反序列化 gadget、缓存投毒、竞态、模板注入…）它就不认识了 —— 这是典型的
"针对评测任务优化"，不是能力。

所以这里换成一条**与题型无关**的规则：

    一条发现，只有在它之后出现了「可复现/有影响」的证据，才算闭环。

"可复现/有影响"只认客观痕迹，与题目类型无关：
* 该发现被独立复测确认（`verify_state` 不再是 candidate）；或
* 该发现之后，任务拿到了目标物（flag 候选 / 提交成功）；或
* 该发现之后，同资产上出现了新的"影响证据"事实（读到不该读的数据、执行回显等）。

反过来，**一条 candidate 发现之后什么都没发生，就是没闭环** —— 这时派生一条
"把它推进到可复现/有影响"的意图。至于"怎么推进"，交给模型，不写分支。
"""

from __future__ import annotations

import contextlib
import json
from typing import Any

#: 动作词 → 措辞标签。**只用于把意图写成人话**，不参与任何判定/分支。
_VERBS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("执行", ("执行", "rce", "code exec", "os.popen", "subprocess", "eval(", "system(",
              "命令注入", "code_exec")),
    ("读取", ("读取", "文件读", "readfile", "路径穿越", "traversal", "../", "file_read")),
    ("认证", ("登录", "认证", "凭据", "口令", "密码", "token", "jwt", "session")),
    ("越权", ("越权", "idor", "未授权", "unauthorized", "提权")),
    ("出网", ("ssrf", "回连", "带外", "jndi", "dnslog", "oob")),
    ("写入", ("写入", "上传", "覆盖", "delete", "upload", "write")),
)


def label_of(title: str, evidence: str = "") -> str:
    """给发现挑一个动作词当措辞（判不出就返回空串）。无分支用途。"""
    blob = f"{title} {evidence}".lower()
    best, hits = "", 0
    for word, keys in _VERBS:
        n = sum(1 for k in keys if k in blob)
        if n > hits:
            best, hits = word, n
    return best


def _parse(s: Any) -> Any:
    """容错解析时间戳：库里既有 ISO（带时区），也有 `datetime('now')`（无时区）。"""
    import datetime as _dt

    raw = str(s or "").strip()
    if not raw:
        return None
    with contextlib.suppress(Exception):
        d = _dt.datetime.fromisoformat(raw.replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=_dt.timezone.utc)
    return None


async def _rows(store: Any, sql: str, args: tuple) -> list[Any]:
    with contextlib.suppress(Exception):
        return await store._fetchall(sql, args) or []
    return []


async def _target_reached(store: Any, task_id: str, since: Any) -> bool:
    """since 之后，任务有没有真的拿到目标物（flag 候选 / 提交成功）。"""
    t0 = _parse(since)
    for sql in (
        "SELECT created_at FROM flag_candidates WHERE task_id=? ORDER BY id DESC LIMIT 20",
        "SELECT created_at FROM activity WHERE task_id=?"
        " AND (title LIKE '%提交成功%' OR body LIKE '%提交成功%') ORDER BY id DESC LIMIT 20",
    ):
        for r in await _rows(store, sql, (task_id,)):
            t = _parse(r["created_at"])
            if t is not None and (t0 is None or t >= t0):
                return True
    return False


async def _impact_after(store: Any, task_id: str, asset_ids: list[int], since: Any) -> bool:
    """since 之后，同资产上有没有"新的影响证据"事实（读到了/执行成功了…）。

    判据是客观的：该事实带 evidence 且不是"不可达/404/被拒绝"这类否定观察。
    """
    t0 = _parse(since)
    rows = await _rows(
        store,
        "SELECT created_at, summary, detail FROM exploration_nodes WHERE task_id=?"
        " AND kind='fact' ORDER BY id DESC LIMIT 40", (task_id,))
    for r in rows:
        t = _parse(r["created_at"])
        if t is None or (t0 is not None and t < t0):
            continue
        blob = f"{r['summary']} {r['detail']}".lower()
        if any(k in blob for k in ("不可达", "连接失败", "404", "被拒绝", "无法访问", "未发现")):
            continue
        if len(blob.strip()) > 20:
            return True
    return False


async def unclosed(store: Any, task_id: str, *, limit: int = 6) -> list[dict[str, Any]]:
    """未闭环的发现：还是 candidate，且之后既没拿到目标物、也没有影响证据。"""
    rows = await _rows(
        store,
        "SELECT id, title, severity, evidence, verify_state, created_at FROM findings"
        " WHERE task_id=? AND COALESCE(verify_state,'candidate')='candidate'"
        " AND COALESCE(status,'') <> 'merged'"
        " ORDER BY id DESC LIMIT ?", (task_id, limit))
    out: list[dict[str, Any]] = []
    for r in rows:
        if await _target_reached(store, task_id, r["created_at"]):
            continue
        if await _impact_after(store, task_id, [], r["created_at"]):
            continue
        out.append({"id": int(r["id"]), "title": str(r["title"] or ""),
                    "severity": str(r["severity"] or ""),
                    "evidence": str(r["evidence"] or ""),
                    "created_at": r["created_at"]})
    return out


async def register(ctx: Any, *, finding_id: int, title: str, evidence: str = "",
                   asset_ids: list[int] | None = None) -> int:
    """把一条发现登记成图上的记录节点（信息用，不参与判定）。幂等。"""
    if not finding_id:
        return 0
    memo = getattr(ctx, "task_memo", None)
    seen = memo.setdefault("finding_nodes", {}) if isinstance(memo, dict) else {}
    if int(finding_id) in seen:
        return int(seen[int(finding_id)])
    detail = json.dumps({"finding_id": int(finding_id), "action": label_of(title, evidence),
                         "asset_ids": asset_ids or []}, ensure_ascii=False)
    nid = 0
    with contextlib.suppress(Exception):
        nid = await ctx.store.add_node(
            ctx.task_id, "capability", f"可利用面：{str(title)[:80]}", detail=detail)
    if nid and isinstance(memo, dict):
        seen[int(finding_id)] = int(nid)
    return int(nid or 0)


async def ensure_followup(ctx: Any, row: dict[str, Any], *, goal_text: str = "") -> int:
    """为一条未闭环的发现派生"推进到可复现/有影响"的意图（按 finding_id 幂等）。"""
    fid = int(row.get("id") or 0)
    if not fid:
        return 0
    for r in await _rows(
            ctx.store,
            "SELECT id, payload FROM exploration_nodes WHERE task_id=? AND kind='intent'"
            " ORDER BY id DESC LIMIT 80", (ctx.task_id,)):
        with contextlib.suppress(Exception):
            if int(json.loads(str(r["payload"] or "{}")).get("finding_id") or 0) == fid:
                return int(r["id"])
    act = label_of(str(row.get("title") or ""), str(row.get("evidence") or ""))
    summary = (
        f"把发现 #{fid}「{str(row.get('title'))[:60]}」推进到**可复现/有影响**："
        "用一次独立的、与首次不同的手段再触发一次；拿到能证明后果的观察"
        "（读到的数据、执行回显、越权拿到的他人内容），"
        "然后 report_finding/verify_finding 把结论定下来；"
        "若目标物可直接取出，就取出并提交。只复述原证据不算推进。"
        + (f"（这条发现的方向：{act}）" if act else "")
        + (f"｜任务目标：{goal_text[:100]}" if goal_text else ""))
    iid = 0
    with contextlib.suppress(Exception):
        iid = await ctx.store.add_intent(ctx.task_id, summary[:300], [], [])
    if not iid:
        return 0
    with contextlib.suppress(Exception):
        node = await ctx.store.get_node(iid) or {}
        payload = dict(node.get("payload") or {})
        payload["finding_id"] = fid
        payload["done_when"] = ("拿到与首次不同的、能证明后果的观察（数据/回显/他人内容），"
                               "并把结论落库；重复原来的证据不算完成")
        await ctx.store.update_node(iid, payload=payload)
    with contextlib.suppress(Exception):
        await ctx.store.add_activity(
            ctx.task_id, int(getattr(ctx, "intent_id", 0) or 0), iid, "system",
            "派生后续：把发现推进到有影响", f"发现 #{fid} → 意图 #{iid}", kind="system")
    nudge = getattr(ctx, "woken", None)
    if callable(nudge):
        with contextlib.suppress(Exception):
            nudge("intent_added")
    return int(iid)


async def on_finding(ctx: Any, *, finding_id: int, title: str, evidence: str = "",
                     asset_ids: list[int] | None = None) -> str:
    """report_finding 的收口钩子：登记 → 若未闭环则派生后续 → 返回给模型看的一句提示。"""
    await register(ctx, finding_id=finding_id, title=title, evidence=evidence,
                   asset_ids=asset_ids)
    rows = await unclosed(ctx.store, ctx.task_id, limit=8)
    row = next((r for r in rows if int(r["id"]) == int(finding_id)), None)
    if row is None:
        return ""                      # 已经闭环（或有目标物），不需要追
    goal_text = ""
    with contextlib.suppress(Exception):
        task = await ctx.store.get_task(ctx.task_id) or {}
        goal_text = str(task.get("goal") or "")
    iid = await ensure_followup(ctx, row, goal_text=goal_text)
    if iid:
        return (f"\n⚠ 这条发现还是 **candidate**：还没有被独立复现、也还没换来任何后果。"
                f"已派生意图 #{iid} 把它推进到「可复现/有影响」。"
                "在它闭环之前，别把这条当成已完成，也别急着开新方向。\n")
    return "\n⚠ 这条发现还没闭环（未复现、无后果证据）：下一步先把它做实。\n"


async def panel(store: Any, task_id: str, *, limit: int = 6) -> tuple[list[dict], list[dict]]:
    """给态势用：(已闭环发现, 未闭环发现)。"""
    total = await _rows(
        store,
        "SELECT id, title, severity, verify_state FROM findings WHERE task_id=?"
        " AND COALESCE(status,'') <> 'merged'"
        " ORDER BY id DESC LIMIT ?", (task_id, limit))
    done = [{"id": int(r["id"]), "title": str(r["title"] or "")[:70],
             "severity": str(r["severity"] or "")} for r in total
            if str(r["verify_state"] or "") != "candidate"]
    gaps = await unclosed(store, task_id, limit=limit)
    return done, gaps
