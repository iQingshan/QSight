"""利用链（Chain）——把"链路"变成一等公民（docs/197 P0-1）。

为什么需要
----------
旧模型里意图是**扁平动作**：一个 8–12 步的行为，`finish_intent` 之后就结束了，
下一步靠 `recall` 从事实里重新捞。于是"注册→加购→结算→取 flag"这种 20–40 步的链，
被切成 3–5 段不同 worker，段与段之间只剩 facts 文本 —— 任何一次参数级失败
（"AddItem 同 SKU 是覆盖不是累加"）都会被读成"这条方向不行"，然后从零重推。

链把三件事显式化：

* **premises**：已经验证过的前提（注册可用 / 源码可读 / int32 溢出）。
  它们可被推翻；推翻时**链回退**，不是整条死掉。
* **constraints**：失败沉淀成的**约束**（param 类失败写这里），下次重算参数用它，
  而不是把它当"方向死了"。
* **steps / cursor**：链走到第几步。worker 领的是"链的下一步"，不是孤立动作。

数据放在 `exploration_nodes(kind='chain')`：payload 是 JSON，`summary` 是人读的一句话，
`state` 复用 open/running/blocked/done。
"""

from __future__ import annotations

import json
import re
from typing import Any

#: 失败分类：这一步失败到底是"参数不对/前提不成立/方向不对/环境变了"
FAILURE_KINDS = ("param", "premise", "direction", "env")

_PARAM_HINTS = re.compile(
    r"(400|422|参数|字段|格式|body|multipart|json|qty|数量|取值|越界|覆盖|不累加|校验|类型|"
    r"invalid|bad request|missing|required)", re.I)
_PREMISE_HINTS = re.compile(
    r"(401|403|登录|会话|session|cookie|token|凭据|已失效|未授权|角色|权限|源码|依赖|"
    r"前提不成立|前提失效)", re.I)
_DIRECTION_HINTS = re.compile(
    r"(方向不对|方向已|这条路(不行|不通)|死路|不可行|不存在该|没有这个功能|不受影响|"
    r"dead end|not vulnerable)", re.I)
_ENV_HINTS = re.compile(
    r"(容器|重置|换号|连接拒绝|refused|超时|timeout|502|503|不可达|unreachable|DNS)", re.I)


def classify_failure(text: str) -> str:
    """把一句"为什么没成"分类成 param / premise / direction / env。

    顺序很重要：**环境问题优先**（换号后所有结论都不能当证据），
    其次方向（明确不成立），再次前提（认证/授权/依赖），最后才是参数（形状/取值）。
    """
    t = str(text or "")
    if _ENV_HINTS.search(t):
        return "env"
    if _DIRECTION_HINTS.search(t):
        return "direction"
    if _PREMISE_HINTS.search(t):
        return "premise"
    if _PARAM_HINTS.search(t):
        return "param"
    return "direction"


def _payload(node: dict[str, Any] | None) -> dict[str, Any]:
    if not node:
        return {}
    raw = node.get("payload")
    if isinstance(raw, dict):
        return dict(raw)
    try:
        got = json.loads(str(raw or "{}"))
        return got if isinstance(got, dict) else {}
    except Exception:                                     # noqa: BLE001
        return {}


async def create(store: Any, task_id: str, *, summary: str, goal_id: int = 0,
                 finding_id: int = 0, premises: list[dict] | None = None,
                 steps: list[dict] | None = None, priority: int = 88) -> int:
    """建一条链。同一 (goal, finding) 只建一条（幂等）。"""
    with __import__("contextlib").suppress(Exception):     # noqa: SIM105
        exists = await store._fetchone(
            "SELECT id FROM exploration_nodes WHERE task_id=? AND kind='chain'"
            " AND json_extract(payload,'$.finding_id')=? AND state!='done'",
            (task_id, int(finding_id or 0)))
        if exists:
            return int(exists["id"])
    payload = {
        "goal_id": int(goal_id or 0),
        "finding_id": int(finding_id or 0),
        "premises": list(premises or []),
        "constraints": [],
        "steps": list(steps or []),
        "cursor": 0,
        "blocked_on": "",
        "priority": int(priority),
        "evidence": [],
    }
    nid = await store.add_node(task_id, "chain", str(summary)[:200], state="open",
                               payload=payload)
    await store.add_activity(task_id, 0, 0, "system", "建立利用链",
                             f"chain#{nid} {str(summary)[:80]}（{len(steps or [])} 步）",
                             kind="system")
    return int(nid)


async def get(store: Any, chain_id: int) -> dict[str, Any]:
    node = await store.get_node(int(chain_id))
    return dict(node or {})


async def list_open(store: Any, task_id: str, *, limit: int = 20) -> list[dict[str, Any]]:
    rows = await store._fetchall(
        "SELECT id, summary, state, payload FROM exploration_nodes WHERE task_id=?"
        " AND kind='chain' AND state IN ('open','running','blocked')"
        " ORDER BY json_extract(payload,'$.priority') DESC, id DESC LIMIT ?",
        (task_id, limit))
    return [dict(r) for r in rows or []]


async def save(store: Any, chain_id: int, payload: dict[str, Any], *,
               state: str | None = None) -> None:
    kw: dict[str, Any] = {"payload": payload}
    if state:
        kw["state"] = state
    with __import__("contextlib").suppress(Exception):     # noqa: SIM105
        await store.update_node(int(chain_id), **kw)


async def add_premise(store: Any, chain_id: int, claim: str, *, evidence: int = 0) -> None:
    node = await get(store, chain_id)
    pl = _payload(node)
    prem = list(pl.get("premises") or [])
    if any(str(p.get("claim") or "") == claim for p in prem):
        return
    prem.append({"claim": str(claim)[:200], "evidence": int(evidence or 0)})
    pl["premises"] = prem
    await save(store, chain_id, pl)


async def add_constraint(store: Any, chain_id: int, *, on: str, kind: str, text: str,
                         task_id: str = "") -> None:
    """失败 → 约束。param 类失败**不判死链**，只是下次重算时要考虑它。"""
    node = await get(store, chain_id)
    pl = _payload(node)
    cons = list(pl.get("constraints") or [])
    key = f"{on}|{kind}|{str(text)[:40]}"
    if any(f"{c.get('on')}|{c.get('kind')}|{str(c.get('text'))[:40]}" == key for c in cons):
        return
    cons.append({"on": str(on)[:60], "kind": kind, "text": str(text)[:300]})
    pl["constraints"] = cons[-12:]
    await save(store, chain_id, pl)
    if task_id:
        with __import__("contextlib").suppress(Exception):     # noqa: SIM105
            await store.add_activity(
                task_id, 0, 0, "system", "链约束更新",
                f"chain#{chain_id} {on}（{kind}）：{str(text)[:120]}", kind="system")


async def advance(store: Any, chain_id: int, *, task_id: str = "") -> int:
    node = await get(store, chain_id)
    pl = _payload(node)
    steps = list(pl.get("steps") or [])
    cur = int(pl.get("cursor") or 0)
    if cur < len(steps):
        steps[cur]["state"] = "done"
        steps[cur]["rewinds"] = 0        # 真的前进过 → 清掉回退计数（docs/204 P0-3）
    cur += 1
    pl["steps"] = steps
    pl["cursor"] = cur
    done = cur >= len(steps)
    await save(store, chain_id, pl, state="done" if done else "running")
    if task_id:
        with __import__("contextlib").suppress(Exception):     # noqa: SIM105
            await store.add_activity(
                task_id, 0, 0, "system", "链前进",
                f"chain#{chain_id} → {cur}/{len(steps)}"
                + ("（链走完）" if done else ""), kind="system")
    return cur


async def rewind(store: Any, chain_id: int, *, task_id: str = "") -> int:
    """回退一格（docs/199 P0-2 / 204 P0-3）：结果动作的前提不成立时，退回去补前置。

    **每次回退都会给该步打 `rewinds` 计数**：`heal_stale` 用它区分
    "漏记了 advance（该补）" 与 "我们主动回退（别再推回去）"，
    否则两条机制会互相抵消（实测 chain#2987 回退 20 次空转）。
    """
    node = await get(store, chain_id)
    pl = _payload(node)
    steps = list(pl.get("steps") or [])
    cur = max(0, int(pl.get("cursor") or 0) - 1)
    if cur < len(steps):
        steps[cur]["state"] = "open"
        steps[cur]["rewinds"] = int(steps[cur].get("rewinds") or 0) + 1
    pl["steps"] = steps
    pl["cursor"] = cur
    pl["blocked_on"] = ""
    await save(store, chain_id, pl, state="running")
    if task_id:
        with __import__("contextlib").suppress(Exception):     # noqa: SIM105
            await store.add_activity(
                task_id, 0, 0, "system", "链回退",
                f"chain#{chain_id} → {cur}/{len(steps)}（结果动作前提不成立，"
                f"该步已回退 {steps[cur].get('rewinds', 0) if cur < len(steps) else 0} 次）",
                kind="system")
    return cur


async def result_ready(store: Any, task_id: str) -> bool:
    """结果动作（提交 flag）的前提：本任务真的已经有**可信** flag 值了。

    **只认可信来源**（docs/201 P0-1）：平台已接受（synced）或复核通过（verified），
    以及来自**远端响应**的候选。`auto_flag_hunt` 曾经把本地文件里我们自己的占位符
    当成候选（`flag{not_found}`/`flag{local-debug-flag}`…），于是这一步永远放行、
    反复派"提交 flag"。来源不可信的候选**不构成前提**。
    """
    with __import__("contextlib").suppress(Exception):     # noqa: SIM105
        row = await store._fetchone(
            "SELECT COUNT(*) n FROM flag_candidates WHERE task_id=?"
            " AND (status IN ('synced','verified','correct')"
            "      OR source LIKE 'response%' OR source LIKE '%submit%')", (task_id,))
        if int((row or {"n": 0})["n"] or 0) > 0:
            return True
    with __import__("contextlib").suppress(Exception):     # noqa: SIM105
        raw = str(await store.get_setting(f"{task_id}:bench_flags", "") or "")
        if "/" in raw:
            got = raw.split("/")[0].strip()
            if got.isdigit() and int(got) > 0:
                return True
    return False


async def heal_stale(store: Any, task_id: str) -> int:
    """修账（docs/199 P0-1）：某一步已经有意图 done 了，但 cursor 没动 → 直接前进。

    根因是"派单接口不传 payload"导致 worker 拿不到 chain_id，`finish_intent` 没法 advance。
    修接口当然要做，但历史数据与并发窗口里仍会漏 —— 这里做一个**确定性的对账**：
    只要这一步已经有 done 的意图，cursor 就应该在它后面。
    """
    fixed = 0
    for ch in await list_open(store, task_id, limit=10):
        cid = int(ch["id"])
        pl = _payload(ch)
        cur = int(pl.get("cursor") or 0)
        steps = list(pl.get("steps") or [])
        if cur >= len(steps):
            continue
        # 主动回退过的步骤**不修账**（docs/204 P0-3）：那一步的 done 意图是我们
        # 故意退回去补前置的，再推回去就会形成 "rewind ↔ heal" 死循环（实测 20 次空转）。
        if int(steps[cur].get("rewinds") or 0) > 0:
            continue
        with __import__("contextlib").suppress(Exception):     # noqa: SIM105
            row = await store._fetchone(
                "SELECT COUNT(*) n FROM exploration_nodes WHERE task_id=? AND kind='intent'"
                " AND state='done' AND json_extract(payload,'$.chain_id')=?"
                " AND json_extract(payload,'$.chain_step')=?",
                (task_id, cid, cur))
            if int((row or {"n": 0})["n"] or 0) > 0:
                await advance(store, cid, task_id=task_id)
                fixed += 1
    return fixed


async def block(store: Any, chain_id: int, reason: str) -> None:
    node = await get(store, chain_id)
    pl = _payload(node)
    pl["blocked_on"] = str(reason)[:300]
    await save(store, chain_id, pl, state="blocked")


async def next_step(store: Any, chain_id: int) -> dict[str, Any] | None:
    node = await get(store, chain_id)
    pl = _payload(node)
    steps = list(pl.get("steps") or [])
    cur = int(pl.get("cursor") or 0)
    if not (0 <= cur < len(steps)):
        return None
    step = dict(steps[cur])
    if not step.get("kind"):
        # 兼容历史链（docs/201 P1-3）：老链的步骤没有 kind，按文本推断，
        # 否则结果步的前提校验对它们永远不生效（27 号就是这样被反复派"提交 flag"）。
        step["kind"] = infer_kind(str(step.get("do") or ""))
    return step


def infer_kind(text: str) -> str:
    """从步骤文本推断 kind（通用词面判据，不针对题型）。"""
    t = str(text or "")
    if re.search(r"(提交\s*flag|写入\s*flags?\.txt|交付目标物|submit)", t, re.I):
        return "result"
    if re.search(r"(定位|找出|搜索|grep|确认.*(位置|落点)|读取.*介质|枚举)", t):
        return "locate"
    return "exploit"


# --------------------------------------------------------------------------- #
# 从 finding 生成一条链：漏洞 → 后果 → flag
# --------------------------------------------------------------------------- #
#: 漏洞"给了什么"：读/写/执行/身份 —— 这是通用分类，不是题型
_KIND_STEPS: tuple[tuple[re.Pattern[str], list[str]], ...] = (
    (re.compile(r"(源码|源代码|zip|备份|\.git|泄露.*代码|heapdump|actuator/env)", re.I),
     ["用这份可读介质定位 flag 与凭据（grep flag{ / secret / password / key / .env / *.db）",
      "按源码里的路由与校验逻辑，构造能直接返回 flag 的请求",
      "提交 flag 并写入工作区 flags.txt"]),
    (re.compile(r"(sql|注入|inject)", re.I),
     ["确认注入点可读出任意数据（用一条最小 payload 证明可读）",
      "定位存放 flag 的表/字段并读出",
      "提交 flag"]),
    (re.compile(r"(越权|idor|authz|未授权|权限)", re.I),
     ["用当前身份访问他人/更高权限对象，确认越权成立",
      "在越权可读范围内定位 flag 或能提升到目标身份的数据",
      "提交 flag"]),
    (re.compile(r"(上传|upload|写文件|任意文件写|穿越)", re.I),
     ["确认写入落点（写到 web 可访问路径后，直接按 URL 回读一次）",
      "写入可被服务端执行的载荷或直接读取 flag 文件",
      "提交 flag"]),
    (re.compile(r"(xss|csrf|重定向|client)", re.I),
     ["评估能否升级为服务端后果（管理端触发/CSRF 打管理员/读取受限资源）",
      "用可触发的载荷取到 flag 或拿管理员身份",
      "提交 flag"]),
    (re.compile(r"(rce|命令执行|exec|ssti|模板注入)", re.I),
     ["用最小命令证明执行（id / whoami），确认回显通道",
      "读取 flag 文件（cat /flag* / 环境变量 / 数据库）",
      "提交 flag"]),
)


def steps_for(title: str, evidence: str = "") -> list[dict[str, Any]]:
    blob = f"{title} {evidence}"
    for pat, steps in _KIND_STEPS:
        if pat.search(blob):
            return [{"n": i + 1, "do": s, "state": "open",
                     "kind": ("result" if "提交 flag" in s else
                              "locate" if ("定位" in s or "评估" in s or "确认写入落点" in s) else
                              "exploit")}
                    for i, s in enumerate(steps)]
    return [{"n": 1, "do": "把这条发现的后果做出来（读到/改到/执行到目标物）",
             "state": "open", "kind": "exploit"},
            {"n": 2, "do": "在可触达的范围里定位 flag 并取出", "state": "open", "kind": "locate"},
            {"n": 3, "do": "提交 flag 并写入工作区 flags.txt", "state": "open", "kind": "result"}]


async def from_finding(store: Any, task_id: str, finding_id: int, title: str,
                       evidence: str = "", goal_id: int = 0, bench: bool = True) -> int:
    """finding（尤其 high/critical）→ 一条链。

    评测模式：从漏洞到 **flag**；通用真实场景：从漏洞到 **影响证据**（docs/216 P0-A）。
    """
    steps = steps_for(title, evidence)
    if not bench:
        steps = _generic_steps(steps)
    summary = (f"链：利用 #{finding_id}「{str(title)[:40]}」取 flag" if bench
               else f"链：验证 #{finding_id}「{str(title)[:40]}」的影响")
    cid = await create(store, task_id,
                       summary=summary,
                       goal_id=goal_id, finding_id=finding_id,
                       premises=[{"claim": f"#{finding_id} {str(title)[:120]}",
                                  "evidence": finding_id}],
                       steps=steps)
    return cid


def _generic_steps(steps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """把"定位/提交 flag"两步换成"证明影响/取证"，其余保留（通用的步骤本来就对）。"""
    out: list[dict[str, Any]] = []
    for st in steps:
        do = str(st.get("do") or "")
        if "提交 flag" in do or "flags.txt" in do:
            out.append({**st, "do": "把影响做成可复现证据：请求 + 响应原文写进 report_finding",
                        "kind": "result"})
        elif "flag" in do:
            out.append({**st, "do": "证明影响：读到不该读的数据（他人对象/配置/文件/命令回显）",
                        "kind": "exploit"})
        else:
            out.append(st)
    return out


def render_block(node: dict[str, Any] | None, *, bench: bool = True) -> str:
    """给 worker/planner 看的链状态（纯文本，短）。

    `bench=False`（通用真实测试）：步骤里凡"取 flag / 提交 flag"一律换成"证明影响 / 写 finding"
    （docs/218 P0-2）—— 否则旧链会把 worker 重新带回 CTF 打法。
    """
    if not node:
        return ""
    pl = _payload(node)
    steps = list(pl.get("steps") or [])
    if not bench:
        steps = _generic_steps(steps)
    cur = int(pl.get("cursor") or 0)
    lines = [f"## 你正在推进的链（chain#{node.get('id')}，第 {cur + 1}/{max(1, len(steps))} 步）",
             f"- 目标：{str(node.get('summary') or '')[:120]}"]
    prem = list(pl.get("premises") or [])
    if prem:
        lines.append("- 已验证前提：" + "；".join(str(p.get("claim"))[:60] for p in prem[:4]))
    cons = list(pl.get("constraints") or [])
    if cons:
        lines.append("- 已知约束（**重算参数时必须考虑**）："
                     + "；".join(f"{c.get('on')}：{str(c.get('text'))[:60]}" for c in cons[:5]))
    if 0 <= cur < len(steps):
        lines.append(f"- **本意图只做这一步**：{steps[cur].get('do')}")
        if steps[cur].get("expect"):
            lines.append(f"- 这一步的判据：{str(steps[cur].get('expect'))[:160]}")
        if steps[cur].get("proof"):
            lines.append(f"- 这一步要留下的证据：{str(steps[cur].get('proof'))[:160]}")
    else:
        lines.append("- 链上步骤已走完，做收口：把结果交付并提交 flag。" if bench else
                     "- 链上步骤已走完，做收口：把影响证据写进 `report_finding`，并写清结论。")
    if pl.get("expected_proof"):
        lines.append(f"- 预期证明：{str(pl.get('expected_proof'))[:180]}")
    if pl.get("impact"):
        lines.append(f"- 目标影响：{str(pl.get('impact'))[:120]}")
    if pl.get("canary") or pl.get("stop_at_proof"):
        lines.append("- 纪律：非破坏性 canary（只读/最小状态变更，不批量改动、不爆破）；"
                     "stop at proof（拿到能证明影响的最小证据就写 finding 收口，不扩大提取）。")
    if pl.get("blocked_on"):
        lines.append(f"- 当前卡点：{pl['blocked_on']}")
    lines.append("失败时用 `finish_intent(failure_kind=param|premise|direction|env, next_hint=…)` "
                 "分类：param=参数/形状不对（链继续，按约束重算）；premise=前提被推翻（链回退）；"
                 "direction=方向不对（链结束）；env=环境变了（换号/超时）。")
    return "\n".join(lines)


def render_script(script: Any) -> str:
    """把意图的**剧本**渲染成可执行清单（docs/214 P0-2）。

    为什么：实测每意图平均只有 4.3 个请求，**40 条意图只发了 1 个请求** —— 而利用链
    （注册→加购→用券→结算→读 flag）需要 5–8 个**同会话**的连续请求。旧模型里一条意图
    就是"一发"，链被切碎后每一片都要重新拿身份，永远走不完。

    剧本是意图自带的步骤清单（`payload.script`），带 expect 判据；worker 按它走，
    不因为单步失败就收口。没有剧本时返回空串（行为与以前一致）。
    """
    if not isinstance(script, (list, tuple)):
        return ""
    rows: list[str] = []
    for i, st in enumerate(script, 1):
        if isinstance(st, str):
            do, exp, prf = st, "", ""
        elif isinstance(st, dict):
            do = str(st.get("do") or st.get("action") or "")
            exp = str(st.get("expect") or st.get("state") or "")
            prf = str(st.get("proof") or "")
        else:
            continue
        if not do:
            continue
        row = f"{i}. {do}" + (f"　→ 判据：{exp[:120]}" if exp else "")
        if prf:
            row += f"　→ 证据：{prf[:160]}"
        rows.append(row)
    if not rows:
        return ""
    return ("## 本次剧本（按顺序走完，**同一个会话/身份**贯穿全流程）\n"
            + "\n".join(rows)
            + "\n- 单步失败先按约束重算参数再来，**不要**因此收口；"
              "只有前提被推翻（会话拿不到、接口不存在）才报 `premise`。\n"
            "- 纪律：非破坏性 canary（只读/最小状态变更；需要写入时只动 1 个测试对象）；"
              "**stop at proof**——拿到能证明影响的最小证据即停，把请求+响应原文写进 finding 收口，"
              "不扩大提取范围。\n"
            "- 同一 (凭据, 入口) 登录失败只记一次；换下一个不同的未用凭据/入口（最多 2 个），"
              "仍失败就 `finish_intent(done=false, failure_kind=..., blocked_by=确切错误)`。\n"
            "- 走到「取目标物」那一步时，拿到形态就 `record_fact` + `flag_hunt`/`submit_flag`，"
              "并同时 `report_finding`（利用链本身就是漏洞）。")
