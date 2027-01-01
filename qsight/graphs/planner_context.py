"""planner 上下文里的**取数块**（docs/124 §2.5）。

`plan()` 原来是一个 1303 行的函数，里面 40 处 `system +=` 把"查库 + 拼文本 + 判断语"
混在一起 —— 想验证"这条提示有没有用"只能跑完整评测，而且改一行要在一千行里找位置。

这里只搬**纯取数**的块：输入是 `(store, task_id, settings)`，输出是一段 markdown（没内容
就返回空串）。判断语仍然写在块内部（它们是这段事实的解读，跟着数据一起走）——
但**控制流**（派不派、派几条、何时收尾）全部留在 `plan()`，这里一个字都不决定。

搬出去的直接收益：每块可以单独用真实 Store 测（插几条请求 → 断言画像数字对不对），
而不是靠跑一遍任务图去猜。
"""

from __future__ import annotations

import collections
import contextlib
import json
import re
from typing import Any

from qsight.core.normalize import fingerprint_lite  # noqa: F401  （规则 3 用；曾经未定义）


def _one(store: Any, sql: str, args: tuple) -> Any:
    try:
        return store._fetchone(sql, args)
    except Exception:
        return None


async def intent_ledger(store: Any, task_id: str, settings: Any, *, min_total: int = 8) -> str:
    """意图去向：已结束 / 阻塞 / 过期未执行 / 仍待执行。

    实测零产出意图占 40%–50%，而"open 残留"里大头是**永远轮不到的过期项** ——
    只报"还有 62 条待执行"会让 planner 误以为队列在正常消化。
    """
    row = await _one(store, "SELECT COUNT(*) n, SUM(state='open') o, SUM(state='expired') e,"
                            " SUM(state='blocked') b, SUM(state='done') d"
                            " FROM exploration_nodes WHERE task_id=? AND kind='intent'",
                     (task_id,))
    if not row or int(row["n"] or 0) < min_total:
        return ""
    n = int(row["n"] or 0)
    o, e, b, d = (int(row[k] or 0) for k in ("o", "e", "b", "d"))
    out = (f"\n\n## 意图去向（客观计数）\n"
           f"- 已结束 {d}｜阻塞 {b}｜过期未执行 {e}｜仍待执行 {o}（合计 {n}）\n")
    if (e + b) > max(2, d):
        out += ("- 过期+阻塞已经超过已结束数：生成的量超过了消化能力。"
                "这轮宁可少派几条、每条多走两步，也别再铺新面。\n")
    gate = int(getattr(settings, "planner_parallel", 3) or 3)
    if o > 2 * max(1, gate):
        out += "- 待执行已超过并发闸门的 2 倍：本轮只补 1 条最有价值的方向即可。\n"
    out += ("- 每条意图都有结局才叫推进：能跑的跑掉，跑不动的在 finish_intent 里"
            "写清卡点，别让它们堆成「以后再说」。")
    # docs/359 P1-2：取消原因 + family/retry 上限 + blocked/closed 不重派。
    # 状态来自 intent_churn（复用 intent_dedupe 的六段键/取消原因口径）。
    with contextlib.suppress(Exception):
        from qsight.core import intent_churn as _churn

        _churn_block = await _churn.planner_context(store, task_id, settings=settings,
                                                    max_chars=900)
        if _churn_block:
            out += "\n\n" + _churn_block
    return out


async def blocked_ledger(store: Any, task_id: str, *, family_max: int = 3,
                         limit: int = 30) -> str:
    """把被拦候选做成 planner 的外部状态，而不是只留在 activity 日志里。

    16 号 152 轮、500 次 same_family 的根因：被拦 intent 被记录后，
    planner 下一轮看不到“这族已经耗尽”的具体清单，于是继续派同一族。
    """
    try:
        rows = await store._fetchall(
            "SELECT summary, detail, payload FROM exploration_nodes"
            " WHERE task_id=? AND kind='intent' AND state='blocked'"
            " ORDER BY id DESC LIMIT ?", (task_id, int(limit)))
    except Exception:
        rows = []
    if not rows:
        return ""
    fams: dict[str, int] = {}
    kinds: dict[str, int] = {}
    lines: list[str] = []
    for r in rows:
        summary = str(r["summary"] or "")
        try:
            payload = json.loads(r["payload"] or "{}")
        except Exception:
            payload = {}
        kind = str(payload.get("blocked_kind") or "blocked")
        why = str(payload.get("blocked_reason") or r["detail"] or "").strip()
        fam = _family_of(summary) or "(unclassified)"
        fams[fam] = fams.get(fam, 0) + 1
        kinds[kind] = kinds.get(kind, 0) + 1
        if len(lines) < 8:
            lines.append(f"- `{summary[:80]}`：{kind} — {why[:140]}")
    # 用全部 intent 的族计数判断 exhausted（包含被拦的，不能只看放行数）
    exhausted = [f for f, n in fams.items() if n >= int(family_max or 3)]
    out = ("\n\n## 被拦/已耗尽 ledger（状态，不是建议）\n"
           f"- 最近被拦 {len(rows)} 条；原因分布：" +
           "、".join(f"{k}={v}" for k, v in sorted(kinds.items(), key=lambda x: -x[1])) + "\n")
    if exhausted:
        out += ("- **已耗尽 family（禁止再派同族/同骨架）**：" +
                "、".join(f"`{f}`×{fams.get(f, 0)}" for f in exhausted[:12]) + "\n")
    if lines:
        out += "- 最近被拦候选：\n" + "\n".join(lines) + "\n"
    out += ("- 规则：被拦不是“换个措辞再试”；必须换**机理不同**的方向，或写清卡点收尾。\n"
            "- 如果本轮所有候选都属于已耗尽 family，先换目标物入口/身份/协议，"
            "不要再产生同类单点验证意图。")
    return out


async def target_epoch(store: Any, task_id: str) -> str:
    """把目标世代和失效地址摆到 planner 面前，避免继续拿旧 IP 打。"""
    out = ""
    with contextlib.suppress(Exception):
        from qsight.core import targets as _tg

        cur = await _tg.current_target_epoch(store, task_id)
        if cur:
            addrs = ", ".join(str(x) for x in (cur.get("addrs") or [])) or "（未知）"
            old = ", ".join(str(x) for x in (cur.get("old") or [])) or "—"
            out = ("\n\n## 当前目标世代（权威）\n"
                   f"- epoch={cur.get('epoch')}，当前地址：{addrs}；旧地址已失效：{old}\n"
                   "- 旧地址、旧事实/旧意图如仍出现旧 host，必须先按当前地址重定位；"
                   "不得把旧 host 当作范围违规或目标已关闭。")
    # 负证据台账（generic negative evidence）：closed 只在已测范围内禁止重复；
    # 目标世代/版本变化后旧证据自动失效，未覆盖假设必须摆在 planner 面前。
    with contextlib.suppress(Exception):
        from qsight.core import negative_evidence as _nev

        _block = await _nev.planner_context(store, task_id)
        if _block:
            out = (out + "\n\n" + _block) if out else ("\n\n" + _block)
    # 证据适用性（docs/357 P0）：旧目标/版本/会话的证据、过期证据与冲突证据
    # 必须让 planner 看见；块本身有界，无证据时不产生任何提示。
    with contextlib.suppress(Exception):
        from qsight.core import evidence_applicability as _ea

        _ev = await _ea.planner_context(store, task_id, max_chars=700, limit=4)
        if _ev:
            out = (out + "\n\n" + _ev) if out else ("\n\n" + _ev)
    # 场景化意图优先级 + 凭据复用/利用链：task.py 每轮必取 target_epoch，
    # 所以不需要改 task.py 就能进入旧 planner 路径（controller 路径由
    # solver_controller._append_planner_blocks 渲染同样的块）。两块都有界、
    # 失败安全；没有候选/没有链时不会产生任何文本。
    with contextlib.suppress(Exception):
        _sp = await intent_priority(store, task_id, limit=2, max_chars=900)
        if _sp:
            out = (out + "\n\n" + _sp) if out else ("\n\n" + _sp)
    # 覆盖矩阵：把认证态/参数/方法/技术维度上的空白与候选显式交给 planner，
    # 避免只看 URL 百分比，也避免开放式目标漏掉认证后攻击面。
    with contextlib.suppress(Exception):
        from qsight.core import coverage_matrix as _cm

        _cov = await _cm.planner_context(store, task_id, limit=8, max_chars=1800)
        if _cov:
            out = (out + "\n\n" + _cov) if out else ("\n\n" + _cov)
    # 目录扫描是可选高噪声工具：由观察自动给出 scan/defer/skip 决策，
    # 先 JS/被动、先验证 pending finding；WAF/429 时默认不扫。
    with contextlib.suppress(Exception):
        from qsight.core import recon_discovery as _rd

        _dir_decision = await _rd.planner_context(store, task_id, max_chars=1200)
        if _dir_decision:
            out = (out + "\n\n" + _dir_decision) if out else ("\n\n" + _dir_decision)
    # 战役世界模型 + 能力/效果图 + 身份越权模型：LLM 目标倒推、自主组合，
    # 不写死 exploit chain；模板只作为经验参考，不是决策门。
    with contextlib.suppress(Exception):
        from qsight.core import world_model as _wm

        _world = await _wm.planner_context(store, task_id, max_chars=4500)
        if _world:
            out = (out + "\n\n" + _world) if out else ("\n\n" + _world)
    return out


async def evidence_applicability(store: Any, task_id: str, *, max_chars: int = 760,
                                 limit: int = 5) -> str:
    """独立入口：给 planner 的证据适用性/冲突块（无记录时返回空串）。

    ``target_epoch`` 已默认附带一次（旧 planner 回退路径生效）；需要单独取时
    也可直接调用本函数。控制器路径由 ``solver_controller`` 自己取数并渲染。
    """
    with contextlib.suppress(Exception):
        from qsight.core import evidence_applicability as _ea

        return await _ea.planner_context(store, task_id, max_chars=max_chars, limit=limit)
    return ""


async def guard_loop_tripped(store: Any, task_id: str, *, limit: int = 20) -> bool:
    """连续 limit 条最近意图全 blocked，且没有可执行意图 → 硬掉头，不靠模型自觉。"""
    limit = int(limit or 0)
    if limit <= 0:
        return False
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT state FROM exploration_nodes WHERE task_id=? AND kind='intent'"
            " ORDER BY id DESC LIMIT ?", (task_id, limit))
        if len(rows) < limit:
            return False
        if any(str(r["state"] or "") != "blocked" for r in rows):
            return False
        active = await store._fetchone(
            "SELECT COUNT(*) n FROM exploration_nodes WHERE task_id=? AND kind='intent'"
            " AND state IN ('open','running')", (task_id,))
        return int((active or {"n": 0})["n"] or 0) == 0
    return False


async def request_profile(store: Any, task_id: str, *, min_requests: int = 15) -> str:
    """请求产出画像：发了多少、4xx 占比、端点是从哪来的。

    实测各题 4xx 占 82%–97%，同期 `discover_endpoints` 全库只用过 31 次 ——
    绝大多数请求是**猜**出来的。planner 看不到这个比例，就会继续派"再枚举一遍"。
    只给数字与来源，派不派由它决定。
    """
    q = await _one(store, "SELECT COUNT(*) n, SUM(status>=400 AND status<500) f,"
                          " SUM(status>=200 AND status<300) ok, COUNT(DISTINCT url) d"
                          " FROM exchanges WHERE task_id=?", (task_id,))
    if not q:
        return ""
    n = int(q["n"] or 0)
    if n < min_requests:
        return ""
    f = int(q["f"] or 0)
    u = await _one(store, "SELECT SUM(tool='discover_endpoints') de,"
                          " SUM(tool='harvest_frontend') hf FROM tool_runs WHERE task_id=?",
                   (task_id,))
    de = int((u or {})["de"] or 0) if u else 0
    hf = int((u or {})["hf"] or 0) if u else 0
    out = (f"\n\n## 请求产出画像（客观统计）\n"
           f"- 已发 {n} 个 HTTP 请求，去重 URL {int(q['d'] or 0)} 个；"
           f"2xx {int(q['ok'] or 0)} 个、4xx {f} 个（4xx 占 {f / n * 100:.0f}%）。\n")
    if f / n >= 0.7 and not (de or hf):
        out += ("- 端点来源：**还没有**从页面/JS 里提取过端点"
                f"（discover_endpoints {de} 次、harvest_frontend {hf} 次）。\n"
                "  4xx 高而端点来源为零，通常意味着路径是猜的。"
                "先派一条「拿真实端点清单」的意图（入口页 + 同源 JS），"
                "再决定测什么，比继续扩大猜测面更省步数。")
    else:
        out += f"- 端点来源：discover_endpoints {de} 次、harvest_frontend {hf} 次。"

    # 连续 4xx（docs/126 ③）：最近几个请求**全是 4xx** 时，不是在测试，是在猜。
    # 用"连续"而不是"占比"—— 前面命中过 200 说明手上是有真端点的。
    try:
        _rows = await store._fetchall(
            "SELECT status FROM exchanges WHERE task_id=? ORDER BY id DESC LIMIT 8", (task_id,))
    except Exception:
        _rows = []
    recent = [int(r["status"] or 0) for r in _rows]
    if len(recent) >= 5 and all(400 <= s < 500 for s in recent[:5]):
        out += ("\n- ⚠ 最近连续 5 个请求全是 4xx：这不是在验证漏洞，是在猜路径。"
                + ("下一轮先派一条「取真实端点清单」的意图（入口页 + 同源 JS/文档），再继续测。"
                   if not de else
                   "已经用过发现工具，那就回头看它的输出：清单里哪些端点还没测？"))
    return out


async def surface(store: Any, task_id: str) -> str:
    """已抽取的攻击面（表单/带参入口/凭据）。

    planner 看不到这些，就只能继续派"再扫一遍" —— 这是 15.7:1 的 GET:POST 比
    在规划侧的成因。
    """
    try:
        app = await store.app_model(task_id)
    except Exception:
        return ""
    surf: list[str] = []
    if app.get("forms"):
        surf.append("表单：" + "；".join(app["forms"][:4]))
    if app.get("params"):
        surf.append("带参入口：" + "、".join(app["params"][:6]))
    if app.get("credentials"):
        surf.append("已有凭据：" + "、".join(
            str(c.get("username") or c.get("label"))[:20] for c in app["credentials"][:3]))
    if not surf:
        return ""
    return ("\n\n## 已抽取的攻击面（客观事实，来自已抓到的页面）\n"
            + "\n".join(f"- {s}" for s in surf)
            + "\n往这些面上派意图（对已知参数做参数级探测、用已有凭据走登录态），"
              "比继续枚举新路径更可能有产出；派不派、怎么派由你判断。")


async def efficiency(store: Any, task_id: str, *, min_tokens: int = 500_000) -> str:
    """治理层（docs/127 L5）：同样的钱换回多少结论。

    只给两个比值，不给建议阈值：
    * 每百万 token 换回的事实数 / 发现数；
    * 当前 open 意图积压（生成 > 消化时它会一直涨）。
    """
    tok = await _one(store, "SELECT COALESCE(SUM(COALESCE(prompt_tokens,0)"
                            "+COALESCE(completion_tokens,0)),0) t FROM llm_records"
                            " WHERE task_id=?", (task_id,))
    used = int((tok["t"] if tok else 0) or 0)
    if used < min_tokens:
        return ""
    facts = await _one(store, "SELECT COUNT(*) c FROM exploration_nodes"
                              " WHERE task_id=? AND kind='fact'", (task_id,))
    finds = await _one(
        store, "SELECT COUNT(*) c FROM findings WHERE task_id=?"
               " AND COALESCE(status,'') <> 'merged'", (task_id,))
    openf = await _one(store, "SELECT COUNT(*) c FROM exploration_nodes"
                              " WHERE task_id=? AND kind='intent' AND state='open'", (task_id,))
    per_m = used / 1_000_000
    nf, nd = int((facts or {})["c"] or 0), int((finds or {})["c"] or 0)
    back = int((openf or {})["c"] or 0)
    out = (f"\n\n## 产出效率（客观）\n"
           f"- 已用 {used / 1_000_000:.1f}M tokens：换回 {nf} 条事实、{nd} 条发现 "
           f"→ 每百万 token ≈ {nf / per_m:.1f} 事实 / {nd / per_m:.2f} 发现。\n")
    if nd == 0 and per_m >= 2:
        out += ("- 到现在还没有一条发现：说明在**扩散**而不是**打穿**。"
                "把最有希望的那条链补完（缺什么补什么），比再开三个方向更值。\n")
    if back > 8:
        out += f"- 待执行意图积压 {back} 条：生成快于消化，本轮少派、多走步。"
    return out


async def flag_waiting(store: Any, task_id: str, *, bench: bool = True) -> str:
    """**已有候选 flag 就该收口**（docs/132 ②③）。

    事故：03 题 flag 候选在 36.8 分钟就落库了，但任务侧完全看不到这件事，
    继续跑了 55 分钟、359 个意图；同时"里程碑已达成但 flag 未满"每 30 秒空转一次。

    docs/216 P0-A：**通用真实场景没有 flag 这回事**（`bench=False` 时这一段整体不出现），
    改用"证据齐备 → 收口"，见 `core/engagement.py`。
    """
    if not bench:
        return ""
    """**已有候选 flag 就该收口**（docs/132 ②③，通用）。

    事故：03 题 flag 候选在 36.8 分钟就落库了，但任务侧完全看不到这件事，
    继续跑了 55 分钟、359 个意图；同时"里程碑已达成但 flag 未满"每 30 秒空转一次。
    """
    rows = await _rows(store,
                       "SELECT id, flag, status FROM flag_candidates"
                       " WHERE task_id=? AND status IN ('pending','picked')"
                       " ORDER BY id DESC LIMIT 3", (task_id,))
    if not rows:
        return ""
    got = "、".join(f"#{r['id']} `{str(r['flag'])[:44]}`（{r['status']}）" for r in rows)
    return ("\n\n## 已经有 flag 候选（最高优先）\n"
            f"- {got}\n"
            "- **立刻收口**：不要再开新方向、不要再铺侦察面。只做三件事：\n"
            "  1) 确认这个值确实来自目标响应（有就 `submit_flag`，不要重复交错值）；\n"
            "  2) 把取得它的利用链用 `report_finding` 记成可复现的发现；\n"
            "  3) `finish_intent(done=true)`，让本轮结束。\n"
            "- 如果它还没被提交，说明**提交链路有问题**（不是解题问题），报告出来而不是继续探索。")


async def discovery_gate(store: Any, task_id: str, *, min_requests: int = 8) -> str:
    """**开局门禁**（docs/131 第 4 项，通用）：还没取过真实端点清单，就别盲扫。

    实测 01：364 个请求里 282 个 4xx（77%）；03：50 个请求 47 个 4xx。
    这不是"在测试"，是"在猜" —— 而它们都还没跑过 `discover_endpoints`。
    """
    used = await _one(store, "SELECT SUM(tool='discover_endpoints') de,"
                             " SUM(tool='harvest_frontend') hf FROM tool_runs WHERE task_id=?",
                      (task_id,))
    de = int((used or {})["de"] or 0) if used else 0
    hf = int((used or {})["hf"] or 0) if used else 0
    if de or hf:
        return ""
    q = await _one(store, "SELECT COUNT(*) n, SUM(status>=400 AND status<500) f"
                          " FROM exchanges WHERE task_id=?", (task_id,))
    n = int((q or {})["n"] or 0) if q else 0
    f = int((q or {})["f"] or 0) if q else 0
    if n < min_requests:
        return ""
    return ("\n\n## 开局门禁（客观）\n"
            f"- 已经发了 {n} 个请求（其中 {f} 个 4xx），但**一次端点提取都没做**"
            "（discover_endpoints 0 次、harvest_frontend 0 次）。\n"
            "- 这更像是在猜，不是在测。下一轮先派一条「取真实端点清单」的意图："
            "入口页 + 同源 JS/静态资源，把路径和参数记下来，再逐条单点验证。")


async def closure_priority(store: Any, task_id: str) -> str:
    """**完成判据分层**（docs/131 第 6 项，通用）：证据够了就先收口。

    实测 01：19 条 confirmed、0 finding、0 flag；03：5 条发现、1 条 verified 却继续扩散。
    收口判据不能只看 flag —— "能提交的候选 / 已成型发现"同样是收口信号。
    """
    conf = await _one(store, "SELECT COUNT(*) c FROM exploration_nodes WHERE task_id=?"
                             " AND kind='hypothesis' AND state='confirmed'", (task_id,))
    n_conf = int((conf or {})["c"] or 0)
    fnd = await _one(
        store, "SELECT COUNT(*) c FROM findings WHERE task_id=?"
               " AND COALESCE(status,'') <> 'merged'", (task_id,))
    n_fnd = int((fnd or {})["c"] or 0)
    cand = await _one(store, "SELECT COUNT(*) c FROM flag_candidates WHERE task_id=?"
                             " AND status IN ('pending','picked')", (task_id,))
    n_cand = int((cand or {})["c"] or 0)
    if not (n_cand or n_fnd >= 2 or n_conf >= 3):
        return ""
    out = (f"\n\n## 收口优先级（客观）\n- confirmed {n_conf} 条｜发现 {n_fnd} 条｜flag 候选 {n_cand} 条\n")
    if n_cand:
        out += "- **有候选 flag**：先确认它是否真的来自目标响应并提交，再谈开新面。\n"
    if n_fnd >= 2:
        out += ("- 发现已经不止一条：先把它们变成能复现的结论/后果（复现命令 + 响应证据），"
                "报告与目标判定都要这一步。\n")
    if n_conf >= 3:
        out += "- 已确认方向很多但没落成发现：**先收口，别再加新方向**。\n"
    return out


async def conclusion_gap(store: Any, task_id: str, *, min_confirmed: int = 2) -> str:
    """结论落盘闸门（docs/129 P0-2）。

    28 题：confirmed 假设 25 条，`report_finding` / `record_fact` **各 0 次** ——
    结论全躺在假设 summary 里，于是 0 发现、目标永远"未证明"、报告里什么都没有。
    这里在上下文里明确点出来：有结论没落盘，先把它们变成发现。
    """
    conf = await _one(store, "SELECT COUNT(*) c FROM exploration_nodes"
                             " WHERE task_id=? AND kind='hypothesis' AND state='confirmed'",
                      (task_id,))
    n_conf = int((conf or {})["c"] or 0)
    if n_conf < min_confirmed:
        return ""
    finds = await _one(
        store, "SELECT COUNT(*) c FROM findings WHERE task_id=?"
               " AND COALESCE(status,'') <> 'merged'", (task_id,))
    if int((finds or {})["c"] or 0) > 0:
        return ""
    rows = []
    for h in (await _rows(store, "SELECT summary FROM exploration_nodes WHERE task_id=?"
                                 " AND kind='hypothesis' AND state='confirmed'"
                                 " ORDER BY id DESC LIMIT 3", (task_id,))):
        rows.append("- " + str(h["summary"] or "")[:90])
    return ("\n\n## 结论没落盘（客观）\n"
            f"- 已经有 **{n_conf} 条 confirmed 假设**，但**一条 finding 都没有**。\n"
            + "\n".join(rows)
            + "\n结论只写在假设里 = 平台、报告、收尾闸门全都看不见。"
              "下一步用 `report_finding`（带 URL/payload/响应片段）把已确认的结论落成发现；"
              "有 flag 就先 `submit_flag`。")


async def param_space(ctx: Any, *, limit: int = 3) -> str:
    """参数空间枚举提示（docs/129 P1-3）。

    28 题在 `/api/search?q=` 上打了 355 次，但几乎全是**换 q 的值**；
    没试过参数名/类型/操作符/投影。这里按已建模的接口给出"还没试过的维度"。
    """
    import contextlib as _cx

    out: list[str] = []
    global_candidates: dict[str, str] = {}
    with _cx.suppress(Exception):
        from qsight.core import endpoints as _eps

        global_candidates = _eps.param_candidates(ctx)
        book = _eps._memo(ctx)
        items = sorted(book.items(), key=lambda kv: -int(kv[1].get("n") or 0))[:limit]
        for key, ent in items:
            if int(ent.get("n") or 0) < 3:
                continue
            tried = set(ent.get("params") or [])
            mined = [str(c) for c in (ent.get("candidate_params") or [])
                     if str(c) not in tried]
            untried = [p for p in ("fields", "projection", "collection", "sort", "limit",
                                   "q[$ne]", "q[$gt]", "q[$exists]", "q[$regex]", "q[]")
                       if p not in tried]
            if not untried and not mined:
                continue
            parts: list[str] = []
            if mined:
                parts.append("页面/JS 参数候选 " + "、".join(f"`{u}`" for u in mined[:8]))
            if untried:
                parts.append("通用维度 " + "、".join(f"`{u}`" for u in untried[:6]))
            out.append(f"- `{key}`（调用 {ent.get('n')} 次）：还没试过 " + "；".join(parts))
    if not out and not global_candidates:
        return ""
    block = ("\n\n## 参数空间（还没试过的维度）\n" + "\n".join(out)
             + "\n同一个端点换**参数名/类型/操作符/投影**，比换参数值的信息量大得多；"
               "一次只改一个维度，才能把差异归因。"
               "\n需要系统化推进时，可让 worker 运行 `vuln_matrix(mode=\"run\")`："
               "自动按端点×参数×漏洞类×身份生成矩阵、执行高优差分探测，"
               "命中会写 auto_candidate 候选并投递利用链 follow-up。")
    if global_candidates:
        vals = list(global_candidates)[:18]
        block += ("\n\n### 真实参数候选（来自页面/JS/表单；由 mine_params 提取）\n- "
                  + "、".join(f"`{v}`" for v in vals)
                  + "\n这些不是已试参数；优先把它们用于 `probe_many`/`probe_matrix`/`probe_api`，"
                    "一次只测一个参数位，并先做 baseline 与身份对照。")
    return block


def rewrite_hint(text: str, reason: str) -> str:
    """被拦时给一条**可直接派的改写版**（docs/173 P2-2）。

    实测：拦截发生后 planner 只会改写措辞再派（c-04 85 条意图被拦 54 条），
    因为"为什么不行"不告诉它"那怎么办"。这里按拒绝原因直接生成新意图文本。
    """
    t = str(text or "").strip()
    first = re.split(r"[，,；;。]", t)[0][:80] if t else ""
    if "先侦察" in reason or "4xx" in reason:
        return ("改写版（直接派这条）：`harvest_frontend(url=\"<入口页>\")` 抓页面/JS/表单里的真实路径；"
                "拿到清单后再派一条 `probe_many(urls=[...])` 批量判活。")
    if "多个动作" in reason:
        one = first or "一个可判定动作"
        return (f"改写版（只保留第一个动作）：`{one}` —— done_when 写「拿到 X 且响应里出现 Y」，"
                "做完再派下一条。一条意图只做一个可判定动作。")
    if "同族" in reason:
        return ("改写版（换成批量/换维度）：`probe_many(urls=[...已发现的同类端点...])` 一次判活；"
                "或换维度：带 `credential_id` 换身份、换方法（POST/PUT）、换参数名。")
    if "判死" in reason:
        return ("改写版：换**另一个**端点（`list_untested_assets` 里挑没测过的），"
                "或换端口/身份；同一条路径不要再派。")
    if "授权范围" in reason:
        return ("改写版：在授权目标上找等价入口（同 host 的其他路径/端口），"
                "或把越界结论写成 fact 后换方向。")
    if "收敛" in reason:
        return ("改写版：验证手里已有线索 —— 带 `credential_id` 重放一次已有请求，"
                "或 `read_file`/`traffic_get` 把手上的数据读完；都做完了就收口。")
    return ""


#: 常见 HTTP 端口（用于判断"有没有 Web 面"）
_WEB_PORTS = {80, 443, 3000, 5000, 7001, 8000, 8001, 8080, 8081, 8443, 8888, 9000, 9090}
#: 常见 JSON-RPC 端口
_RPC_PORTS = {8545, 8546, 8301, 9933, 26657}


async def target_shape(store: Any, task_id: str) -> str:
    """目标形态：`web` / `rpc` / `tcp` / `unknown`（docs/186 P0-2）。

    判据只用**客观信息**：任务 scope 里的端口 + 已抓到的请求形态。
    侦察替代动作必须按这个形态给，否则会出现"对合约题推荐 harvest_frontend"这种瞎指挥。
    """
    ports: set[int] = set()
    with contextlib.suppress(Exception):
        row = await store._fetchone("SELECT scope FROM tasks WHERE id=?", (task_id,))
        for item in json.loads((row or {"scope": "[]"})["scope"] or "[]"):
            tail = str(item).rsplit(":", 1)
            if len(tail) == 2 and tail[1].isdigit():
                ports.add(int(tail[1]))
    if ports & _RPC_PORTS:
        return "rpc"
    if ports & _WEB_PORTS:
        return "web"
    if ports:
        # 非 Web 端口：看已有请求里有没有 HTML/JSON 特征
        with contextlib.suppress(Exception):
            rows = await store._fetchall(
                "SELECT method, resp_body FROM exchanges WHERE task_id=? AND status<400"
                " ORDER BY id DESC LIMIT 8", (task_id,))
            for r in rows:
                body = str(r["resp_body"] or "")[:400].lower()
                if "jsonrpc" in body:
                    return "rpc"
                if "<html" in body or "<!doctype" in body:
                    return "web"
        return "tcp"
    return "unknown"


def recon_advice(shape: str, host: str = "") -> str:
    """按目标形态给"该怎么侦察"（取代写死的 harvest_frontend）。"""
    h = host or "<入口>"
    if shape == "web":
        return ("  ① `harvest_frontend(url=\"http://" + h + "/\")` 抓页面/JS/表单里的真实路径；\n"
                "  ② `discover_endpoints()` 汇总已有请求里的接口；\n"
                "  ③ 有了清单再 `probe_many(urls=[...])` 批量判活。")
    if shape == "rpc":
        return ("  目标是 **JSON-RPC**（不是网站）：不要抓 HTML。用 `http_request` 打标准方法探面：\n"
                "  ① `POST /` body={\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_blockNumber\",\"params\":[]}\n"
                "  ② `eth_getCode`（拿合约字节码）→ `eth_getBalance` → `eth_getTransactionCount`\n"
                "  ③ 拿到字节码后用 `bin_inspect`/`rev_template` 读 dispatch 表，再构造 calldata。")
    if shape == "tcp":
        return ("  目标是**裸 TCP/自定义协议**（不是网站）：\n"
                "  ① `tcp_probe(host, port)` 看 banner；\n"
                "  ② 需要多轮交互就 `session_open(protocol=\"tcp\")` + `session_send`；\n"
                "  ③ 有菜单/提示符时按提示逐条发，别猜 HTTP 路径。")
    return ("  先用 `port_scan` / `tcp_probe` 确认这上面到底跑的是什么协议，再决定用哪类工具；"
            "不要默认它是网站。")


async def intent_gate(store: Any, task_id: str, summary: str, **kw: Any) -> tuple[bool, str]:
    """派单闸门的**对外入口**：拦截时一定附带改写版（docs/173 P2-2）。

    实测：只说"为什么不行"没用 —— planner 会改写措辞重派（c-04 85 条意图被拦 54 条）。
    所以这里统一在拒绝理由后追加一条**可直接派的替代意图文本**。
    """
    ok, why = await _intent_gate_impl(store, task_id, summary, **kw)
    if not ok and why and "改写版" not in why:
        alt = rewrite_hint(summary, why)
        if alt:
            why = why + "\n\n" + alt
    return ok, why


async def _intent_gate_impl(store: Any, task_id: str, summary: str, *, family_max: int = 3,
                      recon_calls_max: int = 0, four_xx: float = 0.7,
                      min_requests: int = 20) -> tuple[bool, str]:
    """派单前的**硬规则**（docs/161）：返回 (是否放行, 说明)。

    两条都来自日志：

    1. **4xx ≥ 70% 且侦察类工具一次没用过** → 路径基本是猜的，先派侦察意图
       （`harvest_frontend` / `discover_endpoints` / `probe_many`）。
       全库实测 4xx 58%，而侦察工具总共只用了 98 次就换回 141 条事实。
    2. **同一路径族已 ≥3 条单点验证意图** → 换文件名不是换方向，
       要求改成批量（`probe_many(urls=[...])`）或换维度。
    """
    import re as _re

    text = str(summary or "")
    # 系统自己派的"链步"不参与复合动作判定（docs/200）：
    # 一条链步本来就会同时提到"动作端点 + 验证端点"（如 export 后回读 artifact），
    # 用"多目标"把它拦掉等于把链拆碎。
    if _re.match(r"^推进链 chain#\d+", text):
        return (True, "")
    # 反证前提（task-6）：worker 已实测推翻的前提，不允许继续围绕它派同死路意图。
    # 只拦仍声称「提取/取回/查询/上一步/明文/哈希」admin 口令/密码的候选；重置密码后
    # 用已知值登录、用已有有效口令登录、只读 config.inc.php 均放行。放在其他规则之前，
    # 避免被同族/收敛等规则先拦成别的理由（那样改写版又会被引回同一条死路）。
    with contextlib.suppress(Exception):
        from qsight.core import refuted_premise as _rp_gate

        _rp_hit = await _rp_gate.refuted_premise_hit(store, task_id, text)
        if _rp_hit:
            _rp_ref, _rp_rec = _rp_hit
            return (False,
                    "这条意图仍在沿用已被推翻的前提：**" + str(_rp_ref)[:160] + "**。\n"
                    "该前提已由 worker 实测否定（"
                    + str((_rp_rec or {}).get("text") or _rp_ref)[:220] + "），"
                    "再围绕它提取/取回/查询 admin 口令只会重复空转。\n"
                    "**需要新证据、新入口或新维度**：\n"
                    "  ① 新证据：换独立来源确认 admin 口令（只读 `config.inc.php` 确认真实口令，"
                    "或 `password_reset` 重置为已知新密码后用新口令登录）；\n"
                    "  ② 新入口：换尚未验证的端点/后台入口，写清具体地址与判据；\n"
                    "  ③ 新维度：换身份/方法/参数位/编码，写清目标与判据。\n"
                    "改写版（直接派）：`用只读 config.inc.php 确认真实 admin 口令` 或 "
                    "`POST /password_reset 将 admin 密码重置为已知值 → POST /login 拿会话 → "
                    "验证后台入口`。")
    # 覆盖率 <80% 时禁止"猜路径"意图（docs/222 P0-6）：实测 404 占 27.5%，
    # 词表猜测（/backup.zip、/error、/v2/api-docs、/api/v1…）把预算烧在不存在的东西上。
    with contextlib.suppress(Exception):
        from qsight.core import coverage as _cov_g
        from qsight.core import engagement as _eng_g

        if await _eng_g.mode_for_task(store, task_id) != "bench":
            _g = await _cov_g.gaps(store, task_id)
            if _g.get("coverage", 1.0) < 0.8 and _g.get("untested") and len(_g.get("known") or []) >= 3:
                _known = set(_g.get("known") or []) | set(_g.get("tested") or [])
                _paths = {p for p in _re.findall(r"(?<![\w/])(/[\w\-.]{3,})", text)
                          if not p.lower().endswith((".js", ".css", ".png", ".ico", ".html"))}
                # 已在前端/文档里出现过的**前缀**不算猜（docs/224 P0-6）：/xas、/rest 这类
                _pref = {q.split("/")[1].lower() for q in _known if len(q.split("/")) > 1}
                _guess = {p for p in _paths
                          if p.lower().split("/")[1] not in _pref} if _paths else set()
                if _guess and not (_paths & _known):
                    return (False,
                            f"先补入口清单：已知入口覆盖率只有 {_g.get('coverage', 0):.0%}，"
                            f"这条意图提到的路径都不在已知/已打清单里（{'、'.join(list(_paths)[:3])}）。\n"
                            "词表猜路径命中率很低（实测 404 占 27.5%）。要么从已发现入口里挑一个"
                            "去补维度（参数/身份/方法/注入/文件），要么等「端点清单补齐」跑完再猜。")
    # 可执行性校验（docs/206 P0-2）：一条意图必须能落到"具体地址/主机 + 动作"。
    # 实测 blocked 意图 87% 零产出，其中大量是"复核/再看看/换维度"这类没有落点的句子 ——
    # 它们本来也做不出东西，只是把一轮 LLM 换成一条注定空转的意图。
    _has_target = bool(_re.search(
        r"(\d+\.\d+\.\d+\.\d+|localhost|[a-z0-9\-]+\.(?:com|net|org|io|cn|pro|xyz)\b"
        r"|/[\w\-.]{2,}|https?://)", text, _re.I))
    if not _has_target and _re.search(r"(复核|再看看|继续看|换维度|换个角度|进一步|深入一下)", text):
        return (False,
                "这条意图没有可执行的落点：既没有主机/地址，也没有路径或参数。\n"
                "**补一个具体目标再派**（例：`GET http://<host>/<path> 带参数 X，看状态码/字段差异`）；"
                "如果只是想说'换个维度'，那就直接写清换哪个维度、对哪个地址。")
    recon_words = ("harvest_frontend", "discover_endpoints", "probe_many", "侦察", "接口清单",
                   "端点", "js", "chunk", "目录")
    urls = _re.findall(r"https?://[^\s'\"<>)]+", text)
    is_recon = any(w in text.lower() for w in recon_words)

    # 规则 0：一条意图只做**一个可判定动作**（docs/166 / docs/168）
    # 实测单意图 15–23 个 LLM 回合、facts/intent 只有 1.2–2.2：复合动作让 worker
    # 既取证又验证还收口，一条意图吃掉半题预算。动作动词 ≥3 也算复合（隐式复合）。
    # 「多动作」的真实判据是**几个不同的可判定目标**，不是动词个数（docs/183 P0-2）。
    # 实测 bctf2026-09：21 条被拦全是"一句话交代背景 + 一个动作"被数出 3~5 个动词，
    # 而这些恰恰是正解（伪造模型响应 / 上传 zip / 读 /flag.txt）。
    _urls = _re.findall(r"https?://[^\s'\"<>)]+", text)
    _hosts = {u.split("//", 1)[-1].split("/")[0].lower() for u in _urls}
    # 同 scope 内的多个地址算**一个目标集**（docs/212 P0-3）：
    # registry(4873) 与 web(80) 本来就是"下包 → 在 web 上打"的一条链，
    # 判"多目标"等于禁止跨地址联动。
    with contextlib.suppress(Exception):
        _row = await store._fetchone("SELECT scope FROM tasks WHERE id=?", (task_id,))
        _scope_txt = str((_row or {"scope": "[]"})["scope"] or "")
        _scope_hosts = {h.lower() for h in _re.findall(r"\d+\.\d+\.\d+\.\d+(?::\d+)?", _scope_txt)}
        if _scope_hosts and _hosts and all(
                any(h.startswith(sh.split(":")[0]) for sh in _scope_hosts) for h in _hosts):
            _hosts = set()                # 全在 scope 里 → 不算"多主机"
    # 路径提取只从**纯文本**里抓，且排除**任意 scheme 的 URL**（docs/199 P0-3）：
    # 旧实现只排除了 http(s)，于是 `ldaps://127.0.0.1:636/a`、`ldap://10.254.1.89:xxx.oast.pro/p`
    # 会被拆成 "/127.0.0.1"、"/a"、"…oast.pro" 三个"目标"，把 JNDI/JWT 这类关键动作误判成复合意图
    # （实测 rule0 拦了 111 条，占 blocked 的 53%）。
    _no_url = _re.sub(r"[A-Za-z][A-Za-z0-9+.\-]*://[^\s'\"<>)，）]+", " ", text)
    # 路径必须**前面是空白/引号/括号/行首**（docs/204 P0-4）：
    # `admin/admin123`、`a/b`、`flag{...}` 里的斜杠不是 URL 路径，
    # 旧实现把它们算成目标，误杀"复核弱口令/配方"这类意图。
    _paths = {m.lower() for m in
              _re.findall(r"(?<![\w/])((?:/[A-Za-z0-9_\-.\$~%]+)+)", _no_url)}
    # 回连/内部地址不算"多个目标"：它们本来就是一条动作的参数
    _noise = _re.compile(r"^/(?:127\.0\.0\.1|localhost|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|"
                         r"0\.0\.0\.0)", _re.I)
    # 目标数按**首段**去重（docs/200）：`/api/export` 与 `/api/artifact` 是同一个应用面，
    # 一条利用步同时提到它们（动作 + 回读验证）是正常的，不是"塞了多个目标"。
    _seg = {p.split("/")[1] for p in _paths if len(p.split("/")) > 1}
    if _seg:
        _paths = _seg
    _advice = bool(_re.search(r"(应|建议|下一步|改为|转向|优先)", text))
    _compound = 0 if _advice else sum(1 for k in ("然后", "同时", "并且", "再对", "随后", "接着")
                                     if k in text)
    _verbs_all = _re.findall(r"(观察|确认|读取|提取|登录|上传|注入|越权|枚举|爆破|对比|构造|发送|写入|反汇编|解密)", text)
    _verbs = len(_verbs_all)
    # 只数**动作**动词，不数验证类（观察/确认/对比）——"构造 payload 并确认是否越权"
    # 是一个动作，不是三个（docs/204 P0-4 的反例：这条被拦掉，直接掐断链的下一步）。
    _ACTIONS = {"读取", "提取", "登录", "上传", "注入", "越权", "枚举", "爆破",
                "构造", "发送", "写入", "反汇编", "解密"}
    _acts = [v for v in _verbs_all if v in _ACTIONS]
    _uniq_verbs = len(set(_acts))          # 同一动作重复不算多动作
    # **链式利用不算复合动作**（docs/193 P0-1）：利用链天生是多步的。
    # 实测 236 条被 rule0 拦的意图里，正解链（"①POST /login 拿 sid；②POST /order/create
    # 下单；③GET /pay/gateway/cert 算 keyMaterial 伪造回调"）占了大头 —— 这条链被当成
    # "塞了多个动作"永久拦死，题也就解不出来。判据：有**编号/箭头结构**且≥2 步。
    _steps_mark = len(_re.findall(r"(?:[①②③④⑤⑥⑦⑧⑨]|(?:^|[\s（(：:])[1-9][)）.、]"
                                 r"|\bstep\s*[1-9]\b|→|=>|->)", text))
    _chain_word = any(k in text for k in ("利用链", "链路", "链条", "整条链", "打通", "打穿", "chain"))
    _chain_shaped = (_steps_mark >= 2 or _chain_word) and len(_hosts) <= 1
    if _chain_shaped:
        # 放行，但要它**自带判据**：链式意图没有 done_when 就会跑成"到处试"。
        return (True, "")
    # reset → login/session is a legitimate multi-step account-takeover chain
    # even when it mentions several endpoints (password_reset, login, /admin).
    if (len(_hosts) <= 1 and len(_paths) <= 5
            and _re.search(r"password_reset|密码重置|重置", text, _re.I)
            and _re.search(r"login|登录|会话|session|账号接管|接管", text, _re.I)):
        return (True, "")
    # Primitive data-extraction chains (RCE/LFI) naturally mention several
    # files (/etc/passwd, /flag, /var/www/html/config.php).  They are one
    # action on one host, not a multi-target spray.
    if (len(_hosts) <= 1 and len(_paths) <= 5
            and _re.search(r"file_read|任意文件读|命令执行|exec|cat\s+/|/flag|/etc/passwd|config\.php|db\.conf", text, _re.I)):
        return (True, "")
    # **基线对比 / 清单扫一遍不算复合**（docs/212 §3 实测）：
    # "对比 /debug/ 与已知路径（/、/buy、/account、/community、/transfer…）" 被数成
    # "8 个不同路径"永久拦死，而它本来就是**一个动作**（逐个打一遍看差异）。
    # 判据：单主机 + 明确的对比/枚举词 + 路径数 ≤6。
    _sweep = bool(_re.search(r"(对比|比对|基线|逐一|逐个|遍历|批量|清单|扫一遍|全测|都打一遍)",
                             text))
    if _sweep and len(_hosts) <= 1 and len(_paths) <= 6:
        return (True, "")
    # 前缀探测不算"多目标"（docs/224 P0-6）：`/xas`、`/rest`、`/api` 同主机前缀枚举
    # 是一条动作（摸清有哪些前缀存在），实测被 rule0 按"3 个不同路径"拦掉 4 条。
    if (len(_hosts) <= 1 and len(_paths) <= 5
            and _re.search(r"(前缀|枚举|探测|路由|摸清)", text)):
        return (True, "")
    # 只按**目标**判复合（docs/204 P0-4）：动作动词计数是最脆的判据 ——
    # 中文动词表噪声大，实测"构造/确认/越权"这种单端点动作被当成复合意图拦掉，
    # 直接把一条链的下一步掐断。保留"多路径 / 多主机"两条硬信号。
    if (len(_paths) >= 3 or len(_hosts) >= 2
            or (not _advice and (_compound >= 3 or _uniq_verbs >= 3))):        # 拒绝理由必须是**真正触发的那一条**（docs/193 P0-1）：旧文案一律写
        # "N 个连接词 / M 个动作动词"，而实际触发往往是"3 个不同路径" ——
        # 模型读到 "0 个连接词 / 1 个动作动词" 完全无法改正，只能换措辞重推。
        _why_parts: list[str] = []
        if len(_paths) >= 3:
            _why_parts.append(f"{len(_paths)} 个不同路径（" + "、".join(sorted(_paths)[:4]) + "）")
        if len(_hosts) >= 2:
            _why_parts.append(f"{len(_hosts)} 个不同主机")
        if not _advice and _compound >= 2:
            _why_parts.append(f"{_compound} 个并列连接词")
        if not _advice and _uniq_verbs >= 3:
            _why_parts.append(f"{_uniq_verbs} 个不同动作动词（"
                              + "、".join(sorted(set(_verbs_all))[:4]) + "）")
        return (False,
                "这条意图一次性指向了多个**互不相同的目标**："
                + "；".join(_why_parts) + "。\n"
                "二选一：①按目标拆成多条意图，每条写清 done_when"
                "（例：「GET /x 返回 200 且正文含 y」）；"
                "②如果它们本来就是一条**利用链**，就用编号写清楚"
                "（1) … 2) … 3) …，或 ①→②→③），链式意图会直接放行。")

    # 规则 1：猜路径该先侦察（docs/168：阈值下调到 4xx≥50%）
    if not is_recon and len(urls) <= 2:
        row = None
        with contextlib.suppress(Exception):
            row = await store._fetchone(
                "SELECT COUNT(*) n, SUM(status>=400 AND status<500) f FROM exchanges"
                " WHERE task_id=?", (task_id,))
        used = 0
        with contextlib.suppress(Exception):
            u = await store._fetchone(
                "SELECT COUNT(*) n FROM tool_runs WHERE task_id=? AND tool IN"
                " ('harvest_frontend','discover_endpoints','probe_many')", (task_id,))
            used = int((u or {"n": 0})["n"] or 0)
        if row:
            n = int(row["n"] or 0)
            f4 = int(row["f"] or 0)
            if n >= 8 and used <= recon_calls_max and n and f4 / n >= 0.5:
                # 按目标形态给替代；**非 HTTP 面不触发本规则**（docs/186 P0-2）
                _shape = "unknown"
                with contextlib.suppress(Exception):
                    _shape = await target_shape(store, task_id)
                if _shape in ("web", "rpc", "tcp", "unknown"):
                    _host = ""
                    with contextlib.suppress(Exception):
                        _row2 = await store._fetchone("SELECT scope FROM tasks WHERE id=?",
                                                      (task_id,))
                        _host = str(json.loads((_row2 or {"scope": "[]"})["scope"] or "[]")[0]
                                    ).split("//")[-1]
                    if _shape == "tcp":
                        # 裸 TCP 题：harvest_frontend 毫无意义，直接放行让它去探协议
                        pass
                    else:
                        return (False,
                                f"先侦察再派单：本任务已发 {n} 个请求，4xx 占 {f4 / n:.0%}，"
                                f"而侦察类工具用了 {used} 次 —— 路径基本是猜的。\n"
                                "**这一条先换成侦察**（按目标形态给，不要自己写新路径）：\n"
                                + recon_advice(_shape, _host))

    # docs/359 P1-2：canonical dedupe / blocked-closed 不再重派 / 同键重试上限。
    # family 上限仍由下面的规则 2 处理（保留维度菜单），这里只做键级 churn 控制。
    with contextlib.suppress(Exception):
        from qsight.core import intent_churn as _churn

        _churn_ok, _churn_why = await _churn.gate(
            store, task_id, text, family_max=family_max, check_family=False)
        if not _churn_ok:
            return (False, _churn_why)

    # 规则 2：同族单点验证已够多
    if urls or _re.search(r"((?:/[\w\-.$~%]+)+)", text):
        fam = _family_of(text)
        n_fam = 0
        with contextlib.suppress(Exception):
            rows = await store._fetchall(
                "SELECT summary FROM exploration_nodes WHERE task_id=? AND kind='intent'",
                (task_id,))
            n_fam = sum(1 for r in rows or [] if fam and _family_of(str(r["summary"] or "")) == fam)
        # finding/利用链派生的高优先级意图不能因为“历史同族很多”被一刀切掉。
        # 17297/17299 就是 #152 已验证后由 finding/目标链派生，却被 `/api/platform`
        # 的同族计数（43 条历史）拦住，导致 token 找到后没有后续利用意图。
        _finding_derived = bool(_re.search(
            r"(目标链\s+g_|升级验证\s*[:：]|用漏洞\s*#\d+|利用\s*#\d+|"
            r"凭据利用|会话获取|finding\s*#?\d+|#\d+[^。；]{0,80}(?:JWT|token|会话|凭据|越权)|"
            r"credential_id\s*=\s*\d+)", text, re.I))
        _reset_login_chain = bool(
            _re.search(r"password_reset|密码重置|重置", text, re.I)
            and _re.search(r"login|登录|会话|session|账号接管|接管", text, re.I))
        if fam and n_fam >= family_max and not is_recon and not _finding_derived and not _reset_login_chain:
            # 给**维度菜单**（docs/209 P1-2）并按维度放行（docs/248 P0-5）：
            # 同一族里"换维度"是新方向，不该被同族数量拦掉（ARTEX 的宽度正是靠换维度）。
            _DIM_MARKS = (
                ("方法", ("POST", "PUT", "PATCH", "DELETE", "OPTIONS")),
                ("参数位", ("body", "query", "header", "path", "cookie")),
                ("身份", ("credential", "token", "session", "cookie", "admin")),
                ("编码", ("%2e", "%2f", "%5c", "utf", "unicode", "双写", "大小写")),
                ("注入类型", ("sleep", "benchmark", "union", "1=1", "ssti", "{{")),
                ("协议", ("gopher", "file://", "dict", "ws://", "ldap")),
                ("批量", ("probe_many", "probe_matrix", "http_scan", "批量", "一次并发")))
            _tried = set()
            with contextlib.suppress(Exception):
                _rows = await store._fetchall(
                    "SELECT summary FROM exploration_nodes WHERE task_id=? AND kind='intent'",
                    (task_id,))
                _blob = " ".join(str(r["summary"] or "") for r in _rows or []).lower()
                for _k, _marks in _DIM_MARKS:
                    if any(m.lower() in _blob for m in _marks):
                        _tried.add(_k)
            _low = text.lower()
            _text_dims = {k for k, marks in _DIM_MARKS if any(m.lower() in _low for m in marks)}
            _DIMS = ["方法", "参数位", "身份", "编码", "注入类型", "协议", "批量"]
            _left = [d for d in _DIMS if d not in _tried]
            # 这条意图明确在试一个新维度 → 放行（同一端点换身份/换方法/换编码都是新方向）
            if not (_text_dims & set(_left)):
                _menu = ("这族已经试过的维度：" + ("、".join(sorted(_tried)) or "（无）")
                         + "；**还没试的**：" + ("、".join(_left) or "（都试过了，该换族）"))
                return (False,
                        f"同族已派 {n_fam} 条：`{fam}`（换文件名不算换方向）。\n"
                        + _menu + "\n"
                        "三选一：①从「还没试的」里挑一个维度，写清具体地址与判据；"
                        "②改成批量一条（`probe_many` / `http_scan`）；"
                        "③把这条记成事实并关掉这个假设。")
    # 规则 3：已经在"证否"方向上重复推（docs/162）
    # c-03 实测：6 条意图里 4 条在反复确认"Dify 后端 API 外部不可达"，措辞不同结论相同。
    _neg = ("不可达", "连不上", "无法访问", "关闭", "被拦截", "拦截了", "无注入",
            "已排除", "判死", "不存在", "no route", "unreachable")
    if not is_recon:
        try:
            facts = await store._fetchall(
                "SELECT summary, detail FROM exploration_nodes WHERE task_id=? AND kind='fact'"
                " ORDER BY id DESC LIMIT 200", (task_id,))
        except Exception:
            facts = []
        import difflib as _dl

        for f in facts or []:
            text_f = f"{f['summary'] or ''} {f['detail'] or ''}"
            if not any(k in text_f for k in _neg):
                continue
            ratio = _dl.SequenceMatcher(None, fingerprint_lite(text), fingerprint_lite(text_f)).ratio()
            if ratio >= 0.55:
                return (False,
                        "这条路已经判死过：既有事实写着「" + str(f["summary"])[:80] + "」。\n"
                        "不要换措辞重推同一条 —— 换目标（别的入口/端口/身份），"
                        "或把新的证伪条件写进 fact 再另开方向。")
    # 规则 4：被拦/被关的路径骨架直接判死（docs/167）
    # 实测 blocked 意图 71 条，同一条 `/webtools/control/xmlrpc` 换措辞反复出现。
    _sk = _closed_skeleton(text)
    if _sk and is_protected_path(text):
        _sk = ""                       # 目标物路径不判死（docs/183 P0-1）
    if _sk:
        closed = set()
        with contextlib.suppress(Exception):
            raw = await store.get_setting(_closed_key(task_id), "")
            closed = {x for x in str(raw or "").split("\n") if x}
        if _sk in closed:
            return (False, f"这条路径已经被判死过（`{_sk[:70]}`）——不要换措辞重推同一个入口。\n"
                           "换目标（别的端口/别的身份/别的入口页），或把新证据写进 fact 再开新方向。")
    # 规则 5：**扩权/请求平台**不是攻击动作（docs/170）
    # 实测 c-07：授权内确认只剩一个占位服务后，连派 6 条"请求平台/请求规划者把
    # 10.0.186.82:7860 纳入范围"——这种意图没有可执行动作，worker 只能空转，
    # 而它占的是一整个回合预算。授权边界不会因为一条意图而改变。
    _meta = ("请求平台", "请求规划者", "请规划者", "请求扩权", "申请扩权", "申请授权",
             "等待授权", "请求人工", "请人工", "向平台申请", "扩权后")
    if any(k in text for k in _meta):
        return (False,
                "这条意图在**请求改授权范围**，不是攻击动作 —— 平台不会因为一条意图扩权，"
                "worker 也执行不了它。\n"
                "要么在**当前授权内**再找一个还没试过的维度（端口 / 身份 / 参数位 / 方法 / 编码 / "
                "批量对比），要么把「授权内已无可达攻击面」写成事实并**收口**。")

    # 规则 6：意图指向的 host 全部在授权范围外（docs/170）
    # 实测 c-03：反复派"验证 127.0.0.1:5001"——每次都被策略层拦成越界，
    # 事实里也记着越界，但派单层从不看 scope，于是同一堵墙撞了十几轮。
    _hosts = []
    with contextlib.suppress(Exception):
        from qsight.core import normalize as _nz

        _hosts = _nz.hosts_in(text)
    if _hosts:
        scope = []
        with contextlib.suppress(Exception):
            row = await store._fetchone("SELECT scope FROM tasks WHERE id=?", (task_id,))
            scope = [str(x) for x in __import__("json").loads((row or {"scope": "[]"})["scope"] or "[]")]
        if scope:
            def _in_scope(h: str) -> bool:
                # Parse BOTH sides properly: scope is a URL like
                # http://target.example.com:8080/, not a bare host.  The old
                # split(":")[0] compared "target.example.com" with "http" and
                # falsely rejected every valid bare-host intent.
                from urllib.parse import urlsplit as _urlsplit
                import ipaddress as _ipaddr
                _raw = str(h or "").strip()
                if "://" in _raw:
                    hp = (_urlsplit(_raw).hostname or "").lower()
                else:
                    hp = _raw.split("/", 1)[0].split(":", 1)[0].lower()
                for s in scope:
                    _rs = str(s or "").strip()
                    # CIDR scope: check membership, not string equality.
                    if "/" in _rs and "://" not in _rs:
                        with contextlib.suppress(Exception):
                            _ip = _ipaddr.ip_address(hp)
                            if _ip in _ipaddr.ip_network(_rs, strict=False):
                                return True
                    _sp_raw = ((_urlsplit(_rs).hostname or "") if "://" in _rs
                               else _rs.split("/", 1)[0].split(":", 1)[0]).lower()
                    if _sp_raw.startswith("*."):
                        _base = _sp_raw[2:]
                        if hp == _base or hp.endswith("." + _base):
                            return True
                    elif hp and hp == _sp_raw:
                        return True
                return False

            _ssrf_payload = bool(
                _re.search(r"[?&](?:url|uri|target|next|dest|callback)=https?://", text, _re.I)
                or (_re.search(r"\bssrf\b|服务端请求", text, _re.I)
                    and _re.search(r"url\s*=|/admin\?url=", text, _re.I)))
            if not any(_in_scope(h) for h in _hosts) and not _ssrf_payload:
                return (False,
                        "这条意图的目标 `" + "`、`".join(_hosts[:3]) + "` **都不在授权范围**"
                        "（授权：" + "、".join(scope[:3]) + "）。\n"
                        "写进意图里的越界地址只会被策略层拦掉：请在授权目标上找同等价值的入口，"
                        "或把越界的结论写成事实。")

    # 规则 7：收敛模式下不许开新面（docs/173 P1-2）
    # 实测 a-05/c-03/c-08 各烧 3.5–3.9 小时、0 分：产出塌了还在按"方向"派单。
    _conv = False
    with contextlib.suppress(Exception):
        _conv, _ = await convergence(store, task_id)
    if _conv and not is_recon:
        # 只放行"验证已有线索"型：带已有的 id/凭据/已有响应引用
        if not _re.search(r"(credential_id|节点|事实|响应|已抓|已读|重放|verify_finding|收口|finish_intent)",
                          text):
            return (False,
                    "收敛模式：最近 80 个回合并没换回新东西，现在**不允许开新面**。\n"
                    + rewrite_hint(text, "收敛"))

    # 规则 8：已 [CLOSED] 的负证据方向不得原样重派（docs/337 P0）。
    # 只有 negative_evidence 派生的 closed（多维覆盖 + 重复 + 置信度过门槛）才拦；
    # narrow/partial 不拦；候选请求新维度/新身份/新参数时放行（新的信息量）。
    with contextlib.suppress(Exception):
        from qsight.core import source_negative_gates as _sng_closed

        _nok, _nwhy = await _sng_closed.closed_intent_gate(store, task_id, text)
        if not _nok:
            return (False, _nwhy)

    return True, ""


def _closed_key(task_id: str) -> str:
    """被判死骨架清单的 settings 键（集中定义，禁止手拼）。"""
    from qsight.core import state_keys as _sk

    return _sk.task_key("closed_dirs", task_id)


#: 这些路径**永远不判死**：它们是"要拿的东西"，不是"走过的入口"（docs/183 P0-1）
_PROTECTED_PATH = re.compile(
    r"(?i)(flag|secret|token|key|creds?|password|\.git|\.env|/root/|\.ssh|"
    r"upload|backup|config|debug)")


def is_protected_path(text: str) -> bool:
    """意图指向的是"目标物/敏感产物" → 不参与"路径判死"。

    实测 bctf2026-09：`/flag.txt` 被写进 closed_dirs（因为"读它没回显"），
    于后面 6 条"让 Agent 读 /flag.txt"的意图全被拦 —— 而这题的正解就是读它。
    """
    m = re.compile(r"((?:/[A-Za-z0-9_\-.$~%]+)+)").search(str(text or ""))
    if not m:
        return False
    return bool(_PROTECTED_PATH.search(m.group(1)))


def _closed_skeleton(text: str) -> str:
    """判死用的路径骨架（docs/186 P1-1）：URL 优先，裸路径必须"像端点"。

    * `http://h/api/run` → `/api/run`
    * `GET /api/auth.php` → `/api/auth.php`（带扩展名，算端点）
    * `源码/ABI`、`true/false`、`/connection` → 空（斜杠词/语义词，不是入口）
    """
    from qsight.core import normalize as _nz

    sk = _nz.url_skeleton(text)
    if not sk:
        sk = _nz.skeleton_of_text(text)
    if sk and _nz.looks_like_endpoint(sk):
        return sk
    return ""


async def running_work(store: Any, task_id: str, *, limit: int = 8) -> str:
    """在途工作（docs/177 B5）：planner 每轮必须看到"已经有人在跑什么"。

    实测 798 次规划，**100%** 的 prompt 里写着「当前没有任何 open 或 running 意图」
    —— 于是规划退化成"串行批处理"：派一批 → 全跑完 → 再规划。单题并发只有 1.31。
    """
    rows = await _rows(store, "SELECT id, state, summary, detail FROM exploration_nodes"
                              " WHERE task_id=? AND kind='intent'"
                              " AND state IN ('running','open') ORDER BY id DESC LIMIT ?",
                       (task_id, limit))
    if not rows:
        return ""
    lines = []
    for r in rows:
        iid = int(r["id"])
        # `_one` 返回 sqlite3.Row（没有 .get）→ 统一转 dict（这个坑本仓库踩过 3 次）
        steps = dict(await _one(store, "SELECT COUNT(*) n FROM tool_runs WHERE task_id=?"
                                       " AND intent_id=?", (task_id, iid)) or {})
        facts = dict(await _one(store, "SELECT COUNT(*) n FROM exploration_nodes WHERE task_id=?"
                                       " AND kind='fact' AND json_extract(payload,'$.intent_id')=?",
                                (task_id, iid)) or {})
        last = dict(await _one(store, "SELECT substr(body,1,80) b FROM activity WHERE task_id=?"
                                      " AND intent_id=? ORDER BY id DESC LIMIT 1",
                               (task_id, iid)) or {})
        lines.append(f"- #{iid} [{r['state']}] {str(r['summary'] or '')[:70]}"
                     f"｜已用 {int(steps.get('n') or 0)} 步、{int(facts.get('n') or 0)} 条事实"
                     + (f"｜最近：{str(last.get('b') or '')[:60]}" if last.get("b") else ""))
    return ("\n\n## 在途工作（**已经有人在跑**，不要重复派同一件事）\n"
            + "\n".join(lines)
            + "\n判断顺序：① 这些意图如果已经覆盖了你想派的方向 → 派**另一条**；"
              "② 想加速某条 → 派它的下一步（填 parent_intent/depends_on）；"
              "③ 判断某条已经跑偏 → 用 `steer_work`/`kill_work`（执行者也能自己用）。")


async def convergence(store: Any, task_id: str, *, window: int = 80,
                      min_productive: int = 2) -> tuple[bool, str]:
    """回合经济学：最近 `window` 个回合换回多少**有信息量**的事实（docs/173 P1-2）。

    实测：a-05 1443 回合 / 3.9 小时、c-03 3.5 小时、c-08 3.6 小时，全部 0 分；
    而事实里有 36% 是「不存在/不可达/越界」型结论 —— 它们被当成进展，于是没有任何
    收敛信号。这里只数**非否定型**事实，低于阈值就返回 True（进入收敛模式）。
    """
    rows = await _rows(store, "SELECT id FROM llm_records WHERE task_id=?"
                             " ORDER BY id DESC LIMIT ?", (task_id, window))
    if len(rows) < max(20, window // 2):
        return False, ""
    lo_id = int(min(int(r["id"]) for r in rows))
    d = await _one(store, """
        SELECT (SELECT COUNT(*) FROM exploration_nodes WHERE task_id=? AND kind='fact'
                   AND id >= ?) f,
               (SELECT COUNT(*) FROM findings WHERE task_id=?
                   AND COALESCE(status,'') <> 'merged') d,
               (SELECT COUNT(*) FROM exchanges WHERE task_id=? AND id >=
                   (SELECT COALESCE(MIN(id),0) FROM exchanges WHERE task_id=?)) e""",
                    (task_id, lo_id, task_id, task_id, task_id)) or {}
    facts = int(d.get("f") or 0)
    finds = int(d.get("d") or 0)
    if facts + finds >= min_productive:
        return False, ""
    return True, (f"\n\n## 收敛模式（客观触发）\n最近 {len(rows)} 个模型回合只换回 "
                  f"**{facts}** 条新事实、{finds} 条发现 —— 单位回合产出已经塌了。\n"
                  "接下来的意图只允许这三类（不要再开新面）：\n"
                  "  ① 验证手里**已有**的线索（带 `credential_id` / 已有 payload 重放一次）；\n"
                  "  ② 把已抓到的响应/文件**读完**（`read_file` / `traffic_get` / `node_detail`）；\n"
                  "  ③ 收口：`finish_intent(done=false, blocked_by=..., next_hint=...)` 或提交 flag。\n"
                  "开新路径的意图会被拒 —— 现在的问题不是方向不够，是每回合都在空转。")


async def yield_rate(store: Any, task_id: str, *, window: int = 40,
                     min_ratio: float = 1.0) -> str:
    """产出率（docs/166）：最近 `window` 个模型回合换回多少事实+资产。

    实测 a-05 一类题 896 个回合只换 105 条事实、0 候选；规划者看不到这个比率，
    就会一直按"方向"派单，而真正的问题是**单位回合产出已经塌了**。
    """
    rows = await _rows(store, "SELECT ts FROM llm_records WHERE task_id=?"
                             " ORDER BY id DESC LIMIT ?", (task_id, window))
    if len(rows) < window:
        return ""
    agg = await _one(store, """
        SELECT (SELECT COUNT(*) FROM exploration_nodes WHERE task_id=? AND kind='fact') f,
               (SELECT COUNT(*) FROM task_assets WHERE task_id=?) a,
               (SELECT COUNT(*) FROM llm_records WHERE task_id=?) l""",
                     (task_id, task_id, task_id))
    if not agg:
        return ""
    f, a, l = int(agg["f"] or 0), int(agg["a"] or 0), int(agg["l"] or 0)
    ratio = (f + a) / max(1, l) * 10          # 每 10 个回合换回多少条产出
    if ratio >= min_ratio * 10:
        return ""
    return (f"\n\n## 产出率（客观）\n"
            f"- 本题 {l} 个模型回合换回 事实 {f} + 资产 {a} → **每 10 回合 {ratio:.1f} 条产出**。\n"
            "- 低于 10 条说明单位回合产出已塌：别再铺新面，先①把已有结论收口成发现，"
            "或②换一类动作（侦察/批量/换协议层），或③让这道题回队、把预算给别的题。")


async def assets_and_creds(store: Any, task_id: str, *, limit: int = 8) -> str:
    """把"手上已经有的东西"预渲染进 planner 上下文（docs/168）。

    实测 planner 侧工具 0 调用（`list_untested_assets` / `list_credentials` / `list_facts`
    全 0）——规划者不会主动查，所以覆盖率一直靠猜。这里直接把它该看的摆出来。
    """
    parts: list[str] = []
    with contextlib.suppress(Exception):
        rows = await store.untested_assets(task_id, limit=limit)
        items = [str((r or {}).get("value") or (r or {}).get("url") or "")[:70] for r in rows or []]
        items = [x for x in items if x]
        if items:
            parts.append("## 范围内未测资产（覆盖率缺口）\n"
                         + "\n".join(f"- `{x}`" for x in items[:limit])
                         + "\n这些资产还没有任何意图锚定过 —— 优先从它们派单。")
    # 根域/通配符任务：给 planner 一条明确可选的资产测绘入口。外部查询只在
    # worker 真正调用 asset_search 工具时发生；这里只提示，不自动发请求。
    with contextlib.suppress(Exception):
        _trow = await store._fetchone("SELECT scope FROM tasks WHERE id=?", (task_id,))
        _scope = json.loads(((_trow or {}).get("scope") if isinstance(_trow, dict)
                             else (_trow["scope"] if _trow is not None else "[]")) or "[]")
        _domain_scope = False
        for _entry in _scope or []:
            _s = str(_entry or "").strip().lower()
            if _s.startswith("*."):
                _domain_scope = True
                break
            if not _s or "://" in _s or "/" in _s or ":" in _s:
                continue
            try:
                import ipaddress as _ipaddr
                _ipaddr.ip_address(_s)
                continue
            except Exception:  # noqa: BLE001 - not an IP: treat domain-like entries
                pass
            if "." in _s:
                _domain_scope = True
                break
        _used = await store._fetchone(
            "SELECT 1 x FROM tool_runs WHERE task_id=? AND tool='asset_search' LIMIT 1",
            (task_id,))
        if _used is None:
            _used = await store._fetchone(
                "SELECT 1 x FROM activity WHERE task_id=?"
                " AND (title='asset_search' OR title='外部测绘导入资产') LIMIT 1",
                (task_id,))
        if _domain_scope and _used is None:
            parts.append(
                "## 外部资产测绘（工具可用，尚未执行）\n"
                "本任务 scope 是根域/通配符；在逐个探测前，可先派一条意图："
                "`资产测绘：用 asset_search 收集 scope 根域的资产并入库`"
                "（摘要含“资产测绘/信息收集/测绘”会自动绑定 asset_search 工具）。"
                "worker 调用 asset_search 后会按根域查询已配置的 FOFA/Hunter/Quake，"
                "过滤范围外/无效/重复资产，把有效资产直接写入本任务资产表并唤醒后续测试；"
                "无需手动预览或导入。")
    with contextlib.suppress(Exception):
        creds = await store.list_credentials(task_id, limit=5)
        if creds:
            parts.append("## 已登记凭据（直接带，不要重新登录）\n"
                         + "\n".join(f"- #{c['id']} {str(c.get('label') or '')[:30]} "
                                     f"{str(c.get('username') or '')[:20]}" for c in creds))
    # docs/356：通用 Web 能力打法（可选、紧凑、命中才出现）。只给能力域 + 首步 +
    # oracle/证据/工具路线；不写死目标，也不对非 Web 文本注入任何文字。
    with contextlib.suppress(Exception):
        from qsight.core import web_capability_pack as _wcp

        _web = await _wcp.planner_context(store, task_id, max_chars=760)
        if _web:
            parts.append(_web)
    return "\n\n".join(parts)


async def _rows(store: Any, sql: str, args: tuple) -> list[Any]:
    try:
        return await store._fetchall(sql, args)
    except Exception:
        return []


async def endpoint_exhausted(ctx: Any, *, calls: int = 10) -> str:
    """端点消耗判据（docs/130 P1-3）：调用很多、事实没涨 → 该换维度。

    实测 21 题 `/api/me` 打了 17 次、`/api/login` 17 次、`/api/products` 12 次，
    重复率 53% —— 比"同一响应 3 次"更早的信号是"这个端点已经被摸透了"。
    """
    import contextlib as _cx

    rows: list[str] = []
    with _cx.suppress(Exception):
        from qsight.core import endpoints as _eps

        book = _eps._memo(ctx)
        for key, ent in sorted(book.items(), key=lambda kv: -int(kv[1].get("n") or 0))[:5]:
            n = int(ent.get("n") or 0)
            if n < calls:
                continue
            rows.append(f"- `{key}` 已调用 {n} 次（响应键 {len(ent.get('resp_keys') or [])} 个，"
                        f"试过参数 {len(ent.get('params') or [])} 个）")
    if not rows:
        return ""
    return ("\n\n## 端点已被摸透（客观）\n" + "\n".join(rows)
            + "\n这些端点的边际信息已经很低：换维度（参数名/类型/身份/对象 id）"
              "或转向它背后能读到的数据，比继续换参数值更有价值。")


async def family_visits(store: Any, task_id: str, *, min_same: int = 3,
                        limit: int = 6) -> str:
    """同族回访表（docs/158）：同一路径族被派了多少条意图、结果如何。

    实测（全都来自 exploration_nodes 的 summary 统计）：

    * 24 号 `/_layouts/15` 一族被派 **28 条意图**，跨 2 小时 20 分；
    * 34 号 `/studio.php` 一个文件 26 条；31 号 `/api/code` 29 条；
    * 38 号 `/proxyApi/console` 19 条。

    意图去重（blackboard.REPEAT_MAX）只认**摘要完全一致**，换个说法就绕过 ——
    于是"同一个假设换 20 种措辞"被当成 20 条独立方向，每条都消耗一整轮 worker。
    这里不做拦截，只把"这族已经来过 N 次、每次都没有新证据"摆到规划者面前。
    """
    rows = await _rows(store,
                       "SELECT summary, state FROM exploration_nodes"
                       " WHERE task_id=? AND kind='intent'", (task_id,))
    if len(rows) < min_same:
        return ""
    live = await _rows(store,
                       "SELECT DISTINCT url FROM exchanges WHERE task_id=?", (task_id,))
    tested = {" ".join(str(r["url"] or "").split("?")[0] for r in live)}
    fam = collections.Counter()
    states = collections.defaultdict(collections.Counter)
    for r in rows:
        f = _family_of(str(r["summary"] or ""))
        if not f:
            continue
        fam[f] += 1
        states[f][str(r.get("state") or "")] += 1
    hot = [(f, n) for f, n in fam.most_common(limit) if n >= min_same]
    if not hot:
        return ""
    out = ["\n\n## 同族回访（客观计数：同一路径族被派了几条意图）"]
    for f, n in hot:
        st = states[f]
        out.append(f"- `{f}`：{n} 条意图（结束 {st.get('done', 0)}｜阻塞 {st.get('blocked', 0)}"
                   f"｜过期 {st.get('expired', 0)}｜待执行 {st.get('open', 0)}）")
    top = hot[0][0]
    near = [u for u in tested if top.strip("/") in u][:3]
    if near:
        out.append(f"- 该族已实测过的地址样例：{', '.join(u[:80] for u in near)}")
    out.append("- 一族的默认路径不是独立方向：换文件名/换子目录等于**同一个假设**。"
               "这族已 ≥3 条意图仍无结论时，别再派同族单点验证，改成："
               "①从入口页/JS 提取真实端点（harvest_frontend + discover_endpoints）；"
               "②换维度（身份/参数位/方法/编码）而不是换路径名；"
               "③若这族全是 404，把「目标不是这个框架」记成事实并关掉这条假设。")
    return "\n".join(out)


def _family_of(summary: str) -> str:
    """路径族（docs/168 起统一实现在 `core/normalize.py`）。"""
    from qsight.core import normalize as _nz

    return _nz.family_of(summary)


async def exploit_pairing(store: Any, task_id: str, *, limit: int = 4) -> str:
    """漏洞→利用配对（docs/130 P0-2）。

    实测 21 题：确认了 critical「/api/login 密码校验缺失，任意密码可登录任意用户」，
    但全程 `/api/me` 返回的都是自己那条 test 用户 —— **从没用这个绕过换成 admin 身份**，
    于是拿不到"只有管理员能看的秘密表"。

    这里把"已确认但没被利用"的漏洞列出来，并给出**下一动作模板**：
    身份类 → 换身份再访问目标资源；越权类 → 换对象 id；注入类 → 提取数据。
    """
    rows = await _rows(store,
                       "SELECT id, title, severity, verify_state, evidence FROM findings"
                       " WHERE task_id=? AND severity IN ('critical','high')"
                       " AND COALESCE(status,'') <> 'merged'"
                       " ORDER BY id DESC LIMIT ?", (task_id, limit))
    if not rows:
        return ""
    out: list[str] = []
    for r in rows:
        title = str(r["title"] or "")
        low = title.lower()
        if any(k in title for k in ("认证", "登录", "密码", "鉴权", "越权")) or \
                any(k in low for k in ("auth", "login", "bypass", "idor")):
            nxt = ("→ 用这个绕过**换成 admin 身份**再访问目标资源"
                   "（先确认 admin 用户名，再任意密码登录，然后带它的会话读秘密表/管理接口）")
        elif any(k in title for k in ("遍历", "路径", "文件")) or "traversal" in low:
            nxt = "→ 用它**读出目标文件**（配置文件/密钥/flag），把内容落成事实"
        elif any(k in title for k in ("注入", "SQL", "命令")) or "inject" in low:
            nxt = "→ 用它**提取数据**（表名/列名/flag），一次只取一列并记录差异"
        else:
            nxt = "→ 用它换来**可观测的后果**（读到本不该看到的数据），再落成发现"
        out.append(f"- #{r['id']} [{r['severity']}] {title[:60]}（verify={r['verify_state']}）{nxt}")
    return ("\n\n## 已确认漏洞 → 还没被利用（客观）\n" + "\n".join(out)
            + "\n漏洞确认不等于拿到结果：**下一条意图必须是「用它」**，"
              "并把利用得到的数据写成事实/发现（有 flag 立刻 submit_flag）。")


_VERIFIER_ROUTES: tuple[tuple[tuple[str, ...], str, str], ...] = (
    (("越权", "idor", "bola", "bfla", "对象级", "水平", "垂直", "跨租户", "未授权访问", "access control"),
     "verify_idor",
     "双身份×对象对照：verify_idor(url, victim_credential_id, attacker_credential_id, "
     "expect_contains=受害对象唯一标记, control_url=对照, finding_id=N)"),
    (("ssti", "模板注入", "模板表达式", "template injection", "jinja", "twig", "freemarker", "spel", "ognl"),
     "verify_ssti",
     "先 template_probe 找随机算术指纹，再用 verify_ssti(url, method, body_template, payload, "
     "expect_contains=乘积, finding_id=N)"),
    (("sql注入", "sqli", "sql injection", "盲注", "布尔盲", "时间盲", "union"),
     "verify_sqli",
     "用 verify_sqli/verify_timing 做正/负对照并提取目标数据；不得用于密码重置/批量改密端点"),
    (("ssrf", "服务端请求伪造", "回连", "带外", "xxe"),
     "verify_ssrf",
     "先用 oast_new 生成回调，再用 verify_ssrf(oast_token, finding_id=N) 绑定回连证据"),
    (("接管", "登录成功", "管理员", "admin", "会话", "takeover", "session"),
     "verify_takeover/verify_session",
     "身份/后台访问用 verify_session(credential_id, url, expect_contains, finding_id=N)；"
     "完整登录链用 verify_takeover(login_url, username, password, protected_url, finding_id=N)"),
    (("业务", "不变量", "并发", "竞态", "订单", "库存", "余额", "优惠券", "限购"),
     "verify_business",
     "还原最小合法序列后用 verify_business(base_url, steps_json, finding_id=N) 回读状态"),
    (("上传", "webshell", "命令执行", "rce", "代码执行", "任意文件读", "文件读取", "lfi"),
     "verify_http",
     "用真实回显/读取/执行结果断言：verify_http(url, method, body, expect_contains=执行或文件内容标记, "
     "control_url=基线, finding_id=N)；仅 200/报错不算"),
)


def _verifier_for_finding(title: str, evidence: str = "", parameter: str = "") -> tuple[str, str]:
    text = f"{title or ''} {evidence or ''} {parameter or ''}".lower()
    for terms, tool, advice in _VERIFIER_ROUTES:
        if any(str(t).lower() in text for t in terms):
            return tool, advice
    return "", ""


async def verification_routing(store: Any, task_id: str, *, limit: int = 4) -> str:
    """把未验证的高危候选路由到**专用验证器**，避免停在 candidate。

    与 ``exploit_pairing``（已验证漏洞 → 下一步利用）互补：这里只列仍未 verified
    的高/危 finding，按标题/证据/参数里的机制词推荐 verify_idor / verify_ssti /
    verify_sqli / verify_ssrf / verify_session / verify_business / verify_http，
    并明确需传 finding_id 才能写回。只读、失败返回空串。
    """
    rows = await _rows(store,
                       "SELECT id, title, severity, evidence, verify_state, parameter"
                       " FROM findings WHERE task_id=? AND COALESCE(status,'')<>'merged'"
                       " AND severity IN ('critical','high')"
                       " AND COALESCE(verify_state,'candidate') NOT IN"
                       " ('verified','not_reproduced','discarded','refuted')"
                       " ORDER BY id DESC LIMIT ?", (task_id, limit))
    out: list[str] = []
    for r in rows or []:
        tool, advice = _verifier_for_finding(
            str(r["title"] or ""), str(r["evidence"] or ""), str(r["parameter"] or ""))
        if not tool:
            tool, advice = "verify_http", (
                "用 verify_http 重复请求并给出 expect_contains/expect_json 或 control_url；"
                "仅状态码/长度差异不算影响")
        out.append(f"- #{r['id']} [{r['severity']}] {str(r['title'] or '')[:70]}"
                   f"（verify={r['verify_state'] or 'candidate'}）→ **{tool}**\n  {advice}")
    if not out:
        return ""
    return ("\n\n## 未验证高危候选 → 专用验证器（客观）\n" + "\n".join(out)
            + "\n候选不是结论：优先派一条独立验证意图，使用对应 verify_* 并显式传 finding_id；"
              "若判 unknown/失败，写明缺口与下一步，不要靠重述标题把它“说成”已验证。")


async def static_dwell(store: Any, task_id: str, *, keep_min: int = 12,
                       bash_ratio: float = 0.7) -> str:
    """静/动分流（docs/152）：静态分析钻太久、0 发现 → 强制转运行期验证。

    实测 03 号：50 分钟里 585 次工具，438 次 bash（75%）、`http_request` 仅 18 次、
    `apk_inspect` 9 次、0 发现 —— 全部时间在静态侧手写解析器。
    """
    import contextlib as _c
    from datetime import datetime, timezone

    with _c.suppress(Exception):
        row = await store._fetchone(
            "SELECT started_at FROM tasks WHERE id=?", (task_id,))
        st = datetime.strptime(str(row["started_at"])[:19], "%Y-%m-%dT%H:%M:%S")
        mins = (datetime.now(timezone.utc).replace(tzinfo=None) - st).total_seconds() / 60
        if mins < keep_min:
            return ""
        f = await store._fetchone(
            "SELECT COUNT(*) c FROM findings WHERE task_id=?"
            " AND COALESCE(status,'') <> 'merged'", (task_id,))
        if int((f or {})["c"] or 0) > 0:
            return ""
        t = await store._fetchall(
            "SELECT tool FROM tool_runs WHERE task_id=? ORDER BY id DESC LIMIT 60", (task_id,))
        if not t:
            return ""
        bash = sum(1 for x in t if x["tool"] == "bash")
        ratio = bash / len(t)
        if ratio < bash_ratio:
            return ""
        return (f"\n\n## 静/动分流（客观事实：已跑 {int(mins)} 分钟、0 发现、最近 {len(t)} 次工具里"
                f" {bash} 次是 bash/脚本）\n"
                "静态侧已经钻得够深了。本轮至少派一条**运行期验证**意图（目标服务/客户端真的跑起来）：\n"
                "  · 有 APK/客户端 → 装/跑起来（adb deep link、拉起页面、抓它发的请求）\n"
                "  · 有前端产物 → 在浏览器里执行，看它调哪些接口、带什么头\n"
                "  · 有二进制/脚本 → 用真实入参跑一次，而不是继续静态读\n"
                "先拿到**运行期证据**（请求/响应/文件落地），再回头静态对照。")
    return ""


async def chain_view(store: Any, task_id: str) -> str:
    """把"链走到哪、缺哪一步"摆给规划者（docs/197 P1-2）。

    旧实现里 planner 只看到意图摘要，看不到"这条链只差最后一步"，
    于是倾向派"再确认一次"，而不是补上缺的那一步。
    """
    from qsight.core import chains as _chains

    try:
        items = await _chains.list_open(store, task_id, limit=6)
    except Exception:                                     # noqa: BLE001
        return ""
    if not items:
        return ""
    lines = ["## 进行中的利用链（优先推进，而不是再开新面）"]
    _bench = True
    with contextlib.suppress(Exception):
        from qsight.core import engagement as _eng_cv

        _bench = (await _eng_cv.mode_for_task(store, task_id)) == "bench"
    for it in items:
        pl = _chains._payload(it)
        steps = list(pl.get("steps") or [])
        if not _bench:
            steps = _chains._generic_steps(steps)
        cur = int(pl.get("cursor") or 0)
        nxt = steps[cur].get("do") if 0 <= cur < len(steps) else "（已走完，收口交付）"
        cons = "；".join(f"{c.get('on')}：{str(c.get('text'))[:40]}"
                        for c in (pl.get("constraints") or [])[:3])
        lines.append(
            f"- chain#{it['id']} {str(it.get('summary'))[:60]}"
            f"（{cur + 1}/{max(1, len(steps))}）下一步：{str(nxt)[:80]}"
            + (f"\n  已知约束：{cons}" if cons else "")
            + (f"\n  卡点：{pl.get('blocked_on')[:80]}" if pl.get("blocked_on") else ""))
    lines.append("派单要求：**至少有一条意图直接推进某条链的下一步**；"
                 "开新面之前先说清它比推进链更值。")
    return "\n".join(lines)


async def entry_list(store: Any, task_id: str, *, limit: int = 28) -> str:
    """入口清单（docs/214 P1-1）：实测 404 占 41%、唯一路径 206，而入口发现工具几乎没用过。

    规划者手上只有"计数"，看不到"哪些路径是活的、哪些是 404" —— 于是继续派"猜路径"的意图。
    这里把**去重后的真实入口**（带状态码、响应长度、是否已测过参数）直接摆给它。
    """
    try:
        rows = await store._fetchall(
            "SELECT method, path, status, MAX(resp_len) rl, COUNT(*) n"
            " FROM exchanges WHERE task_id=? GROUP BY method, path"
            " ORDER BY (status>=200 AND status<400) DESC, n DESC LIMIT 80", (task_id,))
    except Exception:                                        # noqa: BLE001
        return ""
    if not rows:
        return ""
    live, dead = [], []
    for r in rows:
        st = int(r["status"] or 0)
        line = (f"`{str(r['method'] or 'GET').upper()} {str(r['path'])[:52]}` → {st}"
                f"（{int(r['rl'] or 0)}B，打过 {r['n']} 次）")
        (live if 200 <= st < 400 else dead).append(line)
    out = ["## 入口清单（客观，去重后）",
           f"- 活入口 {len(live)} 个" + ("：" + "；".join(live[:limit]) if live else ""),
           f"- 死/拒入口 {len(dead)} 个" + ("（这些别再猜了）：" + "；".join(dead[:8]) if dead else "")]
    if len(live) < 4:
        out.append("- 活入口太少 → 先用 `harvest_frontend` / `discover_endpoints` / `probe_many` "
                   "把清单拿全，再派「打参数」的意图；**不要**派「猜 /xxx 是否存在」的意图。")
    return "\n".join(out)


async def dispatch_quality(store: Any, task_id: str) -> str:
    """派单质量反馈（docs/206 P0-2）：把"被拦意图的零产出率"直接摆给 planner。

    实测：blocked 意图 413 条里 360 条零产出（87%），done 意图只有 7%。
    这个数字本身就该让 planner 换策略 —— 不是"多派"，而是"派得更具体"。
    """
    try:
        row = await store._fetchone(
            "SELECT"
            " (SELECT COUNT(*) FROM exploration_nodes WHERE task_id=? AND kind='intent'"
            "    AND state='blocked') b,"
            " (SELECT COUNT(*) FROM exploration_nodes i WHERE task_id=? AND kind='intent'"
            "    AND i.state='blocked' AND NOT EXISTS ("
            "      SELECT 1 FROM exploration_nodes f WHERE f.task_id=i.task_id AND f.kind='fact'"
            "        AND CAST(json_extract(f.payload,'$.intent_id') AS INT)=i.id)) bz,"
            " (SELECT COUNT(*) FROM exploration_nodes WHERE task_id=? AND kind='intent'"
            "    AND state='done') d",
            (task_id, task_id, task_id))
    except Exception:                                     # noqa: BLE001
        return ""
    if not row:
        return ""
    b, bz, d = int(row["b"] or 0), int(row["bz"] or 0), int(row["d"] or 0)
    if b < 20:
        return ""
    rate = bz / max(1, b)
    if rate < 0.6:
        return ""
    return ("## 派单质量（客观统计）\n"
            f"- 被闸门拦下的意图 {b} 条，其中 **{bz} 条零产出（{rate:.0%}）**；正常完成的 {d} 条。\n"
            "- 这说明被拦的那些本来就做不出东西：本轮请**少派、派具体** —— "
            "每条意图都要有主机/路径/参数 + 可判定结果，别再派「复核/再看看/换维度」。")


async def effort_roi(store: Any, task_id: str) -> str:
    """投入产出（docs/206 P2）：花了多久、换来多少能变现的东西。

    实测：解出来的题平均 16 分钟，没解出的平均 104 分钟、82 条事实、1.3 个漏洞 ——
    "事实很多"不等于"在赚钱"。把这三个数摆给规划者，让它自己判断该继续还是收口。
    """
    try:
        row = await store._fetchone(
            "SELECT (SELECT MIN(ts) FROM llm_records WHERE task_id=?) s,"
            " (SELECT COUNT(*) FROM findings WHERE task_id=?"
            "     AND COALESCE(status,'') <> 'merged') f,"
            " (SELECT COUNT(*) FROM flag_candidates WHERE task_id=?) fc,"
            " (SELECT COUNT(*) FROM exploration_nodes WHERE task_id=? AND kind='fact') fa",
            (task_id, task_id, task_id, task_id))
    except Exception:                                     # noqa: BLE001
        return ""
    if not row or not row["s"]:
        return ""
    import datetime as _dt

    try:
        t0 = _dt.datetime.fromisoformat(str(row["s"]).strip().replace("Z", "+00:00"))
        # 旧库 llm_records.ts 来自 SQLite datetime('now')：无时区但实际是 UTC。
        # 直接减 aware now 会 TypeError，被 except 吞掉后整个 ROI 永远为空。
        if t0.tzinfo is None:
            t0 = t0.replace(tzinfo=_dt.timezone.utc)
        mins = max(1.0, (_dt.datetime.now(_dt.timezone.utc) - t0).total_seconds() / 60)
    except Exception:                                     # noqa: BLE001
        return ""
    f, fc, fa = int(row["f"] or 0), int(row["fc"] or 0), int(row["fa"] or 0)
    yield_per_h = (f + 2 * fc) / (mins / 60.0)
    return ("## 投入产出（客观）\n"
            f"- 已跑 {mins:.0f} 分钟：漏洞 {f} · flag 候选 {fc} · 事实 {fa}\n"
            f"- 变现速率 {(yield_per_h):.1f} 个/小时（漏洞记 1、flag 候选记 2）\n"
            "- 参考：本轮解出来的题平均 16 分钟；110 分钟以上还没 flag 的题基本都没解出来。"
            "速率低于 1 时，优先把已有漏洞变成 flag，而不是继续铺新面。")


async def unused_tools(store: Any, task_id: str) -> str:
    """还没用过的专用工具（docs/197 P1-1）：本轮 probe_format / exploit_search 调用都是 0 次。"""
    spec = ("probe_format", "exploit_search", "jwt_tool", "upload_file", "probe_many",
            "discover_endpoints", "harvest_frontend", "oast_new", "smb_enum",
            "archive_crack", "bin_inspect", "decode_blob")
    try:
        rows = await store._fetchall(
            "SELECT tool, COUNT(*) n FROM tool_runs WHERE task_id=? GROUP BY tool", (task_id,))
    except Exception:                                     # noqa: BLE001
        return ""
    used = {str(r["tool"]): int(r["n"] or 0) for r in rows or []}
    miss = [t for t in spec if not used.get(t)]
    if not miss or len(miss) == len(spec):
        return ""
    return ("## 本任务还没用过的专用工具\n"
            + "、".join(f"`{t}`" for t in miss[:8])
            + "\n它们比手搓 `bash`/`http_request` 便宜得多；当前形态可能正好用得上"
              "（形状探测 / CVE 检索 / 令牌解析 / 上传 / 批量判活 / 带外回连）。")


async def credential_chain_context(store: Any, task_id: str, *, max_chars: int = 900) -> str:
    """Guard-wrapped credential-reuse chain block (owned by credential_reuse.py).

    Returns ``""`` when the module/function is absent or fails, so planner
    rendering never breaks because an auxiliary block is missing.
    """
    cap = int(max_chars or 0)
    if cap <= 0:
        return ""
    try:
        from qsight.core import credential_reuse as _cr

        fn = getattr(_cr, "render_chain_context", None)
        if not callable(fn):
            return ""
        text = await fn(store, task_id, max_chars=cap)
        text = str(text or "").strip()
        if len(text) > cap:
            text = text[: max(0, cap - 1)].rstrip() + "…"
        return text
    except Exception:                                     # noqa: BLE001
        return ""


async def intent_priority(store: Any, task_id: str, *, settings: Any = None,
                          limit: int = 3, max_chars: int = 900,
                          include_chain_context: bool = True,
                          persist: bool = False, apply_to_open: bool = False,
                          stage: str = "", goal: str = "") -> str:
    """场景化意图优先级块 + 凭据复用/利用链块（有界、可失败）。

    * 第一块来自 ``qsight.core.intent_priority.planner_context``：场景检测、
      该场景的权重、top-N 场景分与低价值重复枚举降权说明；
    * 第二块来自 ``qsight.core.credential_reuse.render_chain_context``（如果
      该模块存在）：已获得的凭据/原语如何继续推进利用链。两块都失败时返回
      空串；预算不足时优先保留场景块、再按剩余额度截断链块。
    """
    cap = int(max_chars or 0)
    if cap <= 0:
        return ""
    blocks: list[str] = []

    # Does the credential-reuse block exist?  If so reserve a bounded slice of
    # the budget for it instead of letting the scenario block eat everything.
    chain_ok = False
    if include_chain_context:
        try:
            import importlib.util as _ilu

            chain_ok = _ilu.find_spec("qsight.core.credential_reuse") is not None
        except Exception:                                 # noqa: BLE001
            chain_ok = False
    reserve = min(320, max(120, cap // 3)) if chain_ok else 0
    ip_cap = max(120, cap - (reserve + 2 if reserve else 0))
    try:
        from qsight.core import intent_priority as _ip

        ip_text = await _ip.planner_context(
            store, task_id, limit=max(1, int(limit or 3)), max_chars=ip_cap,
            persist=persist, apply_to_open=apply_to_open,
            stage=stage, goal=goal)
        ip_text = str(ip_text or "").strip()
        if ip_text:
            if len(ip_text) > ip_cap:
                ip_text = ip_text[: max(0, ip_cap - 1)].rstrip() + "…"
            blocks.append(ip_text)
    except Exception:                                     # noqa: BLE001
        pass

    if chain_ok:
        used = len("\n\n".join(blocks)) if blocks else 0
        remain = cap - used - (2 if blocks else 0)
        if remain >= 80:
            chain_text = await credential_chain_context(
                store, task_id, max_chars=min(remain, 900))
            if chain_text:
                blocks.append(chain_text)

    out = "\n\n".join(blocks)
    if len(out) > cap:
        out = out[: max(0, cap - 1)].rstrip() + "…"
    return out


#: 语义别名（planner 侧按“场景优先级/凭据链”取块时都可用）。
planner_intent_priority = intent_priority
scenario_priority = intent_priority


async def budget_state(store: Any, task_id: str, settings: Any) -> tuple[str, bool]:
    """token 预算状态（task-6 恢复软预算提示）。返回 (提示文本, 是否该收敛)。

    只读 ``llm_records`` 的权威用量，不依赖自适应账本是否已回写：

    * ``task_token_budget <= 0``（未配置预算）→ 空提示、不收敛，行为不变；
    * 已用 >= ``adaptive_wrapup_ratio``（默认 0.8）→ 软收尾提示，converge=False；
    * 已用 >= 100% → 提示用尽，converge=True（由调用方写 memo；硬停仍由
      ``task.py`` 的 ``hard_token_budget_stop`` 负责，这里不重复硬停）。

    真实任务 t_1a2cadd17c7 的 6M 预算越过后 planner 仍看不到任何 token 事实
    （本函数曾整体短路成 ``return "", False``），这里恢复并前移到 80% 提前收口。
    """
    total = int(getattr(settings, "task_token_budget", 0) or 0)
    if total <= 0:
        return "", False
    row = await _one(store, "SELECT COALESCE(SUM(COALESCE(prompt_tokens,0)"
                            "+COALESCE(completion_tokens,0)),0) t"
                            " FROM llm_records WHERE task_id=?", (task_id,))
    used = int((row["t"] if row else 0) or 0)
    try:
        wrapup = float(getattr(settings, "adaptive_wrapup_ratio", 0.8) or 0.8)
    except (TypeError, ValueError):
        wrapup = 0.8
    if not (0.0 < wrapup <= 1.0):
        wrapup = 0.8
    if used < total * wrapup:
        return "", False
    ratio = used / total
    out = (f"\n\n## token 预算（客观事实）\n"
           f"- 已用 {used:,} tokens，软上限 {total:,}（{ratio * 100:.0f}%，{ratio:.2f}×）。\n"
           "- 预算已进入收尾区：**只深化已确认的线索、不开新侦察面**，优先把已有证据变成"
           "结论/发现/报告；若已有证据足以支撑目标，收尾也是合理选择。\n")
    if used >= total:
        out += ("- 已用尽软预算：本轮**不再开新方向**，最多派「把手上证据落成结论」的意图"
                "（1 条以内）；任务边界会按硬预算规则收尾。\n")
        return out, True
    out += ("- 继续派新意图会继续消耗并逼近硬上限；每多一步都要问：它是否比"
            "「把已有证据落成结论」更值。\n")
    return out, False
