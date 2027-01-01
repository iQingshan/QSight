"""题面线索 → 假设（docs/201 P0-3）+ 目标一致性（P0-2）。

为什么需要
----------
1. **题面里的线索没被用上**：08 号题面写"真正的机密在一台不在互联网上的数据库里"、
   09 号写"模型 API 地址由你指定"、25 号写"deploy signing key" —— 这些都在**指定攻击面**，
   但 agent 一律按通用侦察跑，结果 08 死磕 SQLi、25 打了别的应用。
   这里把题面里的"线索句"变成可验证的**假设节点**，planner 每轮至少推进一条。

2. **scope 里的地址不等于本题目标**：25 号的 scope 有两个地址，其中一个是对不上题面的
   另一个应用（Rusty Bank），378 次 LLM 里至少 2/3 烧在它上面。
   这里做"题面关键词 × 响应内容"的相关性评分，对不上的地址标 `out_of_task`。

    **该启发式只在 flag/bench 任务启用**：真实授权评估（mode=assessment/general）的
    scope 常是多个子域，子域响应本来就不会出现题面里的"漏洞评估/授权范围"等词；
    按关键词落空判死会把 scope 内真实主机（如 crm/mail）误标为 out_of_task。
    评估任务里一律禁用，既不写 `off_task_hosts`，也不向 planner 注入"别再派单"。

判据本身是通用词面/统计，不针对具体目标或题集；唯一的模式边界是 off-task 相关性
启发式只对 flag/bench 任务生效（真实评估禁用），见 ``off_task_enabled``。
"""

from __future__ import annotations

import json
import re
from typing import Any

#: 线索句里值得变成假设的"面"词（产品/组件/数据/身份/通道），通用集合
_SURFACE_WORDS = re.compile(
    r"(数据库|缓存|队列|文件|源码|备份|同步|桶|对象存储|云|内网|内部|代理|网关|反向代理|"
    r"模板|预览|渲染|签名|密钥|令牌|证书|上传|下载|导入|导出|日志|审计|任务|作业|流水线|"
    r"构建|部署|注册中心|凭据|账号|角色|权限|租户|邮件|邮件服务|回调|钩子|webhook|"
    r"agent|模型|api|sdk|cli|插件|扩展|浏览器|前端|管理后台|后台|控制台)", re.I)

#: 拆句（中英标点都算）
_SENT_SPLIT = re.compile(r"[。；;\n！!？?]|(?<=\.)\s{2,}")
#: 通用噪音词：不参与相关性打分
_STOP = set("""的 了 和 与 或 在 是 有 一个 这台 一台 你 我 它 们 被 把 从 到 为 以 及 等 就 都 也
能 可以 需要 支持 提供 通过 使用 进行 实现 相关 目前 最近 不断 真正 想 办法 拿到 获取 得到
the a an and or of to in on for with is are be this that it its you your we our can could
will would should not no yes if then than as at by from into over under about""".split())


def _keywords(text: str, *, limit: int = 40) -> list[str]:
    """题面关键词：中文 2-4 字 + 英文/数字词，去停用词与超通用词。"""
    t = str(text or "").lower()
    out: list[str] = []
    for w in re.findall(r"[a-z][a-z0-9_\-]{2,24}|\d{2,5}", t):
        if w not in _STOP:
            out.append(w)
    for seg in re.findall(r"[\u4e00-\u9fff]{2,}", t):
        for i in range(len(seg) - 1):
            w = seg[i:i + 2]
            if w not in _STOP:
                out.append(w)
        for i in range(len(seg) - 2):
            out.append(seg[i:i + 3])
    seen, uniq = set(), []
    for w in out:
        if w not in seen:
            seen.add(w)
            uniq.append(w)
    return uniq[:limit]


def clue_sentences(goal: str, *, limit: int = 4) -> list[str]:
    """从题面里挑"线索句"：含面词、且不是纯目标描述的那几句。"""
    blob = str(goal or "")
    picked: list[str] = []
    for s in _SENT_SPLIT.split(blob):
        s = s.strip(" -—·\t")
        if len(s) < 12 or len(s) > 160:
            continue
        if "取得全部" in s or "submit_flag" in s or "形如 flag" in s or "任务目标" in s:
            continue                      # 目标模板句，不是线索
        if _SURFACE_WORDS.search(s):
            picked.append(s)
        if len(picked) >= limit:
            break
    if not picked:
        # 没有面词就退回"最长的一句"，至少给 planner 一个可验证的方向
        cand = [s.strip() for s in _SENT_SPLIT.split(blob) if 20 <= len(s.strip()) <= 160]
        picked = sorted(cand, key=len, reverse=True)[:2]
    return picked


async def seed(store: Any, task_id: str, goal: str) -> int:
    """把题面线索写成假设节点（幂等：同句只建一次）。"""
    made = 0
    exists = set()
    with __import__("contextlib").suppress(Exception):     # noqa: SIM105
        rows = await store._fetchall(
            "SELECT summary FROM exploration_nodes WHERE task_id=? AND kind='hypothesis'",
            (task_id,))
        exists = {str(r["summary"]) for r in rows or []}
    for s in clue_sentences(goal):
        claim = f"题面线索「{s[:120]}」→ 先确认它在目标上以什么形态成立（哪个接口/参数/组件体现它）"
        if claim in exists:
            continue
        with __import__("contextlib").suppress(Exception):     # noqa: SIM105
            await store.add_node(task_id, "hypothesis", claim[:400], state="open",
                                 payload={"source": "goal", "clue": s[:200],
                                          "how": "用一条请求或一次对比确认这个线索在目标上成立"})
            made += 1
    if made:
        with __import__("contextlib").suppress(Exception):     # noqa: SIM105
            await store.add_activity(task_id, 0, 0, "system", "题面假设",
                                     f"从题面抽出 {made} 条待验证假设", kind="system")
    return made


async def open_items(store: Any, task_id: str, *, limit: int = 6) -> list[dict[str, Any]]:
    with __import__("contextlib").suppress(Exception):     # noqa: SIM105
        rows = await store._fetchall(
            "SELECT id, summary, state FROM exploration_nodes WHERE task_id=?"
            " AND kind='hypothesis' AND state IN ('open','testing')"
            " ORDER BY id LIMIT ?", (task_id, limit))
        return [dict(r) for r in rows or []]
    return []


async def render(store: Any, task_id: str) -> str:
    """给 planner 的"未验证假设"区块。"""
    items = await open_items(store, task_id)
    if not items:
        return ""
    lines = ["## 题面线索（未验证的假设，**优先用一条动作验证或否证它**）"]
    for it in items:
        lines.append(f"- hyp#{it['id']} {str(it['summary'])[:110]}")
    lines.append("本轮至少推进一条：验证成立 → `record_fact`/`confirmed`；"
                 "不成立 → `refuted` 关掉它（系统不会再围绕它转）。")
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# P0-2 目标一致性：scope 里的地址不一定属于本题
# --------------------------------------------------------------------------- #
_OFF_KEY = "off_task_hosts"
_BENCH_CATEGORIES = {"tsecbench", "benchmark", "eval"}
_BENCH_MODES = {"bench", "benchmark", "tsecbench", "flag", "ctf"}
_BENCH_TITLE = re.compile(r"TSecBench|\[[A-Za-z0-9]+\]|bctf\d{4}")


async def off_task_enabled(store: Any, task_id: str) -> bool:
    """Whether the title-keyword off-task heuristic may run for this task.

    Only flag/bench tasks (platform-scored CTF) have a "题面描述的那个应用" vs
    "容器里挂的其它服务" distinction tight enough for a keyword heuristic.
    Real multi-subdomain assessments must never mark an in-scope host dead just
    because its response lacks words from the assessment goal.
    """
    getter = getattr(store, "get_task", None)
    if not callable(getter):
        return False
    try:
        task = await getter(task_id)
    except Exception:                                        # noqa: BLE001
        return False
    if not isinstance(task, dict):
        try:                                                 # noqa: SIM105
            task = dict(task)
        except Exception:                                    # noqa: BLE001
            return False
    if str(task.get("category") or "").strip().lower() in _BENCH_CATEGORIES:
        return True
    if str(task.get("mode") or "").strip().lower() in _BENCH_MODES:
        return True
    try:
        from qsight.core.engagement import task_mode

        if task_mode(task) == "bench":
            return True
    except Exception:                                        # noqa: BLE001
        if _BENCH_TITLE.search(str(task.get("title") or "")):
            return True
    return False


def relevance(goal: str, body: str) -> int:
    """题面关键词在响应体里出现了多少个（去重计数）。"""
    kws = _keywords(goal)
    if not kws:
        return 0
    low = str(body or "").lower()
    return sum(1 for k in kws if k in low)


async def _load(store: Any, task_id: str) -> dict[str, dict]:
    """读每 host 的命中/落空计数（兼容 store 的两种序列化）。"""
    raw = ""
    with __import__("contextlib").suppress(Exception):     # noqa: SIM105
        raw = await store.get_setting(f"{task_id}:{_OFF_KEY}", "")
    data: Any = raw
    for _ in range(3):                     # 可能是 dict / JSON 串 / 再套一层字符串
        if isinstance(data, dict):
            return {str(k): dict(v) for k, v in data.items() if isinstance(v, dict)}
        if isinstance(data, str) and data.strip():
            with __import__("contextlib").suppress(Exception):     # noqa: SIM105
                data = json.loads(data)
                continue
        break
    return {}


async def _save(store: Any, task_id: str, data: dict[str, dict]) -> None:
    with __import__("contextlib").suppress(Exception):     # noqa: SIM105
        await store.set_setting(f"{task_id}:{_OFF_KEY}", json.dumps(data, ensure_ascii=False))


async def note_response(store: Any, task_id: str, host: str, body: str, goal: str) -> bool:
    """一次 200 响应后评估"这个 host 像不像本题"。

    **只有当另一个 host 明确命中题面关键词时**，才可能把某个 host 判为 off-task：
    否则会把"我们自己该打的那个应用"判死（实测 08 号的 217:80 就被误判过）。

    真实评估任务（非 flag/bench）直接返回 False：不记账、不判死、不写活动。
    """
    if not await off_task_enabled(store, task_id):
        return False
    if not host or len(str(body or "")) < 200:
        return False
    kws = _keywords(goal)
    if len(kws) < 8:                     # 题面太短，判不准，宁可不判
        return False
    score = relevance(goal, body)
    data = await _load(store, task_id)
    ent = dict(data.get(host) or {"miss": 0, "hit": 0, "score": 0})
    if score > 0:
        ent["hit"] = int(ent.get("hit") or 0) + 1
        ent["score"] = max(int(ent.get("score") or 0), score)
    else:
        ent["miss"] = int(ent.get("miss") or 0) + 1
    data[host] = ent
    await _save(store, task_id, data)
    # 判 off-task 需要：本 host 连续落空 ≥2 次，且**存在另一个命中过的 host**
    if int(ent.get("miss") or 0) >= 2 and int(ent.get("hit") or 0) == 0:
        if any(int((v or {}).get("hit") or 0) > 0 for h, v in data.items() if h != host):
            with __import__("contextlib").suppress(Exception):     # noqa: SIM105
                await store.add_activity(
                    task_id, 0, 0, "system", "地址与题面无关",
                    f"{host} 连续 {ent['miss']} 次响应里没有任何题面关键词，而其它地址命中过 → "
                    "标 out_of_task，不再往这里派单", kind="system")
            return True
    return False


async def off_task_hosts(store: Any, task_id: str) -> set[str]:
    if not await off_task_enabled(store, task_id):
        return set()                     # 真实评估：禁用关键词判死（含历史残留记录）
    data = await _load(store, task_id)
    if not any(int((v or {}).get("hit") or 0) > 0 for v in data.values()):
        return set()                     # 没有任何 host 命中题面 → 无从判断，别乱标
    return {h for h, v in data.items()
            if int((v or {}).get("miss") or 0) >= 2 and int((v or {}).get("hit") or 0) == 0}


async def render_off_task(store: Any, task_id: str) -> str:
    hosts = await off_task_hosts(store, task_id)
    if not hosts:
        return ""
    return ("## 与题面无关的地址（别再往这里派单）\n"
            + "\n".join(f"- {h}（响应里没有任何题面关键词）" for h in sorted(hosts))
            + "\n它们可能是容器里挂的其它服务；把预算放回题面描述的那个应用上。")
