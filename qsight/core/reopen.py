"""被推翻的方向可以再开（docs/142 Q3）。

真实痛点：**"被否掉的方向其实是错的否定"** —— 只试了一种编码就把 SQL 注入写成
"不存在"、只打了一个入口就说"没有别的面"。这类结论一旦落库，规划者就不再回头，
真正可行的方向被自己的结论封死。

通用做法（不看题型）：

1. 否证不是终态，而是**带证据的假设**：`refuted` 的 hypothesis 与含否定词的事实
   都记下"当时的证据"与"实体"；
2. 只要出现**新证据**与它的实体重合 ≥2，就把它标成"可复核"，并投一条复核意图
   （同一条假设最多复核 `MAX_RECHECK` 次）；
3. 复核意图里直接给出**互补手段**（否定"注入"就给盲注/时间盲注/二阶；否定"越权"
   就给换身份/换对象/换租户），不让复核变成"再打一遍一样的"。
"""

from __future__ import annotations

import contextlib
import re
from typing import Any

#: 同一条假设最多复核几次（防止无限回炉）
MAX_RECHECK = 2
#: 单题**复核意图**总预算（docs/147）：复核是补漏，不是主线
RECHECK_BUDGET = 3
#: 复核意图的优先级（docs/148 P1）：**低于探索**（探索 50/取数据 88/提交 100），
#: 实测 46% 的意图是复核、把窗口吃满 —— 复核必须排在"真正推进"的活之后
RECHECK_PRIORITY = 40
#: 判定"这是否证"的词
_NEG = re.compile(r"(不存在|无注入|不可利用|无解|已推翻|refuted|彻底关闭|已穷尽|已探透)", re.I)

#: 互补手段表：按"被否掉的是什么"给下一次该换的打法（通用）
COMPLEMENTS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(sql|注入|inject)", re.I),
     "盲注/时间盲注（sleep、benchmark）/二阶注入/换参数位（body→header→path）/换数据库方言"),
    (re.compile(r"(越权|idor|authz|访问控制)", re.I),
     "换对象 id（uuid、自增、他人对象）/换身份（低权→高权）/换租户/批量接口"),
    (re.compile(r"(上传|upload)", re.I),
     "换内容类型/双扩展名/压缩包解压/文件名注入/找落地路径"),
    (re.compile(r"(ssrf|回调|out.?of.?band)", re.I),
     "换协议（gopher/dict/file）/换内网段/换端口/云元数据/自检自己的回调端点"),
    (re.compile(r"(waf|拦截|403|过滤)", re.I),
     "换编码层（双重 URL/unicode/分块）/换方法/换网关绕过写法（大小写、`;`、`..;/`、反斜杠）"),
    (re.compile(r"(rce|命令执行|exec)", re.I),
     "换回显方式（写文件到 web 根/日志）/换带外（DNS/HTTP）/换参数拼接点/换解释器"),
    (re.compile(r"(端口|服务|port)", re.I),
     "全端口重扫/换协议探针（UDP、TLS、WinRM/RDP/SMB）/换 Host 头做 vhost"),
)


def _book(ctx: Any) -> dict:
    extra = getattr(ctx, "extra", None)
    if isinstance(extra, dict):
        return extra.setdefault("task_memo", {}).setdefault("recheck", {})
    memo = getattr(ctx, "task_memo", None)
    if isinstance(memo, dict):
        return memo.setdefault("recheck", {})
    return {}


def _tokens(text: str) -> set[str]:
    t = str(text or "").lower()
    out = set(re.findall(r"\d+\.\d+\.\d+\.\d+|/[a-z0-9_\-]{2,}|[a-z][a-z0-9_\-]{2,}", t))
    out |= {t[i:i + 2] for i in range(len(t) - 1) if "\u4e00" <= t[i] <= "\u9fff"}
    return out


def complement_for(text: str) -> str:
    """这条否证该换什么打法（通用对照表，命中第一条就给）。"""
    for pat, hint in COMPLEMENTS:
        if pat.search(str(text or "")):
            return hint
    return "换一个维度（编码/方法/参数位/身份/入口/协议），并说明这次换的维度与上次不同"


async def refuted(store: Any, task_id: str, *, limit: int = 20) -> list[dict]:
    """所有"被否掉"的东西：refuted 假设 + 带否定词的事实（带 id/created_at）。"""
    out: list[dict] = []
    with contextlib.suppress(Exception):
        out += [dict(r) for r in await store._fetchall(
            "SELECT id, summary AS title, detail, created_at FROM exploration_nodes"
            " WHERE task_id=? AND kind='hypothesis' AND state='refuted'"
            " ORDER BY id DESC LIMIT ?", (task_id, limit))]
        out += [dict(r) for r in await store._fetchall(
            "SELECT id, summary AS title, detail, created_at FROM exploration_nodes"
            " WHERE task_id=? AND kind='fact' ORDER BY id DESC LIMIT 200", (task_id,))
            if _NEG.search(f"{r['title'] or ''} {r['detail'] or ''}")]
    return out


async def _new_evidence_since(store: Any, task_id: str, since: str) -> int:
    """这条否证之后有没有**新证据**（docs/194 P1-D）。

    旧实现只看"词面重叠 ≥2"，于是同一批被否方向被反复拉回来复核
    （35 号 7 次、38 号 4 次，全部零产出）。翻案的正当理由是"有了新东西"，
    不是"又想到它了"。新证据 = 新的 exchange / 新资产 / 新凭据。
    """
    if not since:
        return 1
    n = 0
    with contextlib.suppress(Exception):
        row = await store._fetchone(
            "SELECT (SELECT COUNT(*) FROM exchanges WHERE task_id=? AND ts > ?)"
            " + (SELECT COUNT(*) FROM credentials WHERE task_id=?)"
            " + (SELECT COUNT(*) FROM assets WHERE last_task=?) AS n",
            (task_id, since, task_id, task_id))
        n = int((row or {"n": 0})["n"] or 0)
    if n > 0:
        return n
    # 全空 = 还没有任何交互证据（早期阶段/离线环境），无从判断"是否已有新证据"，
    # 允许一次，避免把翻案通道整个关死。
    with contextlib.suppress(Exception):
        row = await store._fetchone(
            "SELECT (SELECT COUNT(*) FROM exchanges WHERE task_id=?)"
            " + (SELECT COUNT(*) FROM assets WHERE last_task=?) AS n", (task_id, task_id))
        if int((row or {"n": 0})["n"] or 0) == 0:
            return 1
    return 0


async def reconsider(ctx: Any, new_text: str) -> str:
    """新证据进来时，看有没有被误否的方向值得重开。返回要贴给模型的一句话。

    限流（docs/147）：
    * 按 `(host, 打法类型)` **归并**假设，同一组合只复核 MAX_RECHECK 次；
    * 单题复核**总预算** RECHECK_BUDGET；用完就不再派（复核是补漏，不是主线）；
    * 同一组合连续两次同样结论 → 标记 `closed`，不再触发。
    """
    if not str(new_text or "").strip():
        return ""
    book = _book(ctx)
    if not isinstance(book, dict):
        return ""
    got = _tokens(new_text)
    if len(got) < 3:
        return ""
    total = int(book.get("_total") or 0)
    closed = set(book.get("_closed") or [])
    if total >= RECHECK_BUDGET:
        return ""
    # 条件化复核（docs/153 P3）：上一版"有正事就不复核"把复核压成了 0（491 条意图里 0 条）。
    # 只在两种情况下允许：①有未被使用的 high/critical 发现；②最近 3 条意图都零产出。
    with contextlib.suppress(Exception):
        hot = await ctx.store._fetchone(
            "SELECT COUNT(*) c FROM findings WHERE task_id=? AND"
            " lower(severity) IN ('critical','high')"
            " AND COALESCE(status,'') <> 'merged'", (ctx.task_id,))
        stuck = await ctx.store._fetchone(
            "SELECT COUNT(*) c FROM exploration_nodes WHERE task_id=? AND kind='intent'"
            " AND state='done' ORDER BY id DESC LIMIT 3", (ctx.task_id,))
        if int((hot or {})["c"] or 0) <= 0 and int((stuck or {})["c"] or 0) < 3:
            n = await ctx.store._fetchone(
                "SELECT COUNT(*) c FROM exploration_nodes WHERE task_id=? AND kind='intent'"
                " AND state IN ('open','running') AND summary NOT LIKE '%复核被否方向%'",
                (ctx.task_id,))
            if int((n or {})["c"] or 0) > 0:
                return ""            # 有正事、也不卡 → 不派复核
    cands = await refuted(ctx.store, ctx.task_id)
    reopened: list[dict] = []
    for c in cands:
        text = f"{c['title'] or ''} {c['detail'] or ''}"
        host = next((t for t in got if t.count(".") == 3 or "/" in t), "host")
        kind = complement_for(text)[:12]
        key = f"{host}|{kind}"
        if key in closed:
            continue
        n = int(book.get(key) or 0)
        if n >= MAX_RECHECK:
            book.setdefault("_closed", [])
            with contextlib.suppress(Exception):
                book["_closed"] = list(set(book.get("_closed") or []) | {key})
            continue
        shared = got & _tokens(text)
        # 词面重叠门槛 + **新证据门槛**（docs/194 P1-D）：两条都过才允许翻案。
        # 光有"又想到它了"不算理由 —— 35/38 两题共 11 次复核、全部零产出。
        if len(shared) < 2:
            continue
        if await _new_evidence_since(ctx.store, ctx.task_id, str(c.get("created_at") or "")) <= 0:
            book.setdefault("_closed", [])
            with contextlib.suppress(Exception):
                book["_closed"] = list(set(book.get("_closed") or []) | {key})
            continue
        book[key] = n + 1
        book["_total"] = int(book.get("_total") or 0) + 1
        reopened.append(c)
        with contextlib.suppress(Exception):
            from qsight.core import blackboard as _bb

            await _bb.publish(
                ctx.store, ctx.task_id,
                f"复核被否方向 #{c['id']}「{str(c['title'])[:60]}」：{complement_for(c['title'])}",
                priority=RECHECK_PRIORITY, detail=f"recheck={c['id']} kind={kind}",
                managed=True,
                payload_hint={"technique": "recheck",
                              "object_ids": [f"finding:{c['id']}"]})
        if len(reopened) >= 1 or int(book.get("_total") or 0) >= RECHECK_BUDGET:
            break
    if not reopened:
        return ""
    c = reopened[0]
    return ("\n\n[可以翻案] 你刚拿到的证据与之前被判死的方向有重叠："
            f"#{c['id']}「{str(c['title'])[:60]}」。\n"
            f"这次换打：{complement_for(c['title'])}。\n"
            f"（复核预算：本题已用 {book.get('_total')}/{RECHECK_BUDGET} 次）")
