"""任务级 LangGraph（v0.2 完全重构的核心）。

    START → intake → plan ─┬─(Send)─→ work ─→ collect ─┬─→ plan
                           │                             └─→ finalize → END
                           └─(done / 无意图)──────────────→ finalize

设计原则（与 v0.1 的“图外调度”彻底不同）：

* **一张图 = 一个任务**：目标分解、规划、扇出、回收、收尾都是节点；
* **并发放给 `Send`**：每条意图一个 `work` 子图实例，结果用 `merge_results` 合并；
* **暂停/恢复交给 checkpointer**：`ainvoke(None, config)` 从最后一个 checkpoint 继续；
* **人工审批用 `interrupt()`**：节点挂起、`Command(resume=...)` 恢复，无需自建待办通道；
* **业务真值仍在库**：state 只是运行上下文，前端看的是 `exploration_nodes` 等表。
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import re
import time
from datetime import datetime, timezone
from typing import Any, Sequence

from langchain_core.language_models import BaseChatModel
from langchain_core.messages import HumanMessage, SystemMessage
from langgraph.graph import END, START, StateGraph
from langgraph.types import Send

from qsight.config import Settings
from qsight.core.state import TaskState
from qsight.core.tools import ToolContext
from qsight.llm.records import call_model, cap_tokens
from qsight.prompts.renderer import render_system

JSON_RE = re.compile(r"\{.*\}", re.S)

#: 运行期人工提示：状态在 `core/runtime_hints.py`（docs/124 §2.6）。
#: 以前这个 dict 长在本模块里，`core/tools.py` 要反向 import 才能写它 ——
#: 那一条 import 与 `graphs.task → core.tools` 构成了全仓唯一的 import 环。
from qsight.core.runtime_hints import add_hint as add_runtime_hint  # noqa: E402,F401
from qsight.core.runtime_hints import take_hints as _take_hints  # noqa: E402
from qsight.graphs import planner_context as _pc  # noqa: E402
from qsight.core import state_keys as _sk
from qsight.core import scheduling_lanes as _lanes
from qsight.core import hooks as _hooks
from qsight.core import terminal_semantics as _tsem
from qsight.graphs import finding_pipeline as _fp


def _goals_all_proven(ov: Any) -> bool:
    """``overview.goals`` 非空且全部 proven；空 goals 不算（那是“缺目标”，不是完成）。"""
    try:
        goals = list(getattr(ov, "goals", None) or [])
    except Exception:
        return False
    return bool(goals) and all(
        str(getattr(g, "state", "") or "") == "proven" for g in goals)


_CLOSURE_INTENT_RE = re.compile(
    r"报告|report|收口|结论|交付|汇总|final|收尾|闭环|覆盖缺口|缺口清单", re.I)


async def _auto_dispatch_blocked(ctx: Any, store: Any, task_id: str, *,
                                ov: Any = None) -> bool:
    """确定性自动派单是否应停：收口收敛中，或所有目标已 proven。

    * ``task_memo["converge"]`` 是 adaptive/预算收敛信号（planner 仍可按
      ``_converge_cap`` 限流派 1 条收口意图）；
    * 目标全 proven 后探索/参数/覆盖/authz/campaign 自动派单不再产生新方向，
      避免“目标已证明但完成门禁暂未放行”时自动派单把任务重新拖回空转。

    只抑制“自动派单”，不改变 LLM planner 自身的收口/恢复路径；读取失败时
    fail-open（返回 False），避免一次 DB 抖动把覆盖派单整体静默关掉。
    """
    memo = (getattr(ctx, "extra", None) or {}).get("task_memo")
    if isinstance(memo, dict) and memo.get("converge"):
        return True
    if ov is None:
        try:
            ov = await store.overview(task_id, focus=True)
        except TypeError:
            with contextlib.suppress(Exception):
                ov = await store.overview(task_id)
        except Exception:
            return False
    return _goals_all_proven(ov)


def _path_family_key(path: Any) -> str:
    """把入口路径归到“族”：目录族（/ops/*）或根级文件词的归一化词干。"""
    raw = str(path or "").strip()
    if "://" in raw:
        rest = raw.split("://", 1)[1]
        raw = "/" + rest.split("/", 1)[1] if "/" in rest else "/"
    raw = raw.split("?", 1)[0].split("#", 1)[0].strip()
    if not raw:
        return ""
    p = raw.rstrip("/") or "/"
    if p == "/":
        return "root"
    if "/" in p[1:]:
        return "dir:" + p.rsplit("/", 1)[0].lower() + "/"
    stem = p[1:].lower()
    for ext in (".php", ".html", ".htm", ".asp", ".aspx", ".jsp", ".js", ".py"):
        if stem.endswith(ext):
            stem = stem[: -len(ext)]
            break
    return "stem:" + stem.replace("_", "").replace("-", "")


async def _filter_param_sweep_paths(store: Any, task_id: str,
                                    paths: Sequence[str]) -> list[str]:
    """过滤掉已确认 404 的假路由/族，避免对每个 .php 兄弟路径继续“参数发散”。

    规则（只依据 exchanges 真实观测，不按目标/题面特判）：
    * 路径出现过 2xx/3xx → 保留（可能是真入口）；
    * 路径只有 404、没有 2xx/3xx → 封闭，跳过；
    * 路径未直接观测，但同族（/ops/*、归一化词干）已有 404 且无 2xx/3xx → 跳过；
    * 无观测数据 → 保留（不因未知而误杀）。
    """
    cand = [str(p) for p in (paths or []) if str(p or "").strip()]
    if not cand:
        return []
    rows: list[Any] = []
    try:
        rows = list(await store._fetchall(
            "SELECT path, status, COUNT(*) n FROM exchanges WHERE task_id=?"
            " GROUP BY path, status", (task_id,)) or [])
    except Exception:
        return cand
    ok_paths: set[str] = set()
    nf_paths: set[str] = set()
    fam_ok: set[str] = set()
    fam_nf: set[str] = set()
    for r in rows:
        try:
            path = str(r["path"] or "")
            status = int(r["status"] or 0)
        except Exception:
            continue
        if not path:
            continue
        fam = _path_family_key(path)
        if 200 <= status < 400:
            ok_paths.add(path)
            fam_ok.add(fam)
        elif status == 404:
            nf_paths.add(path)
            fam_nf.add(fam)
    out: list[str] = []
    for p in cand:
        fam = _path_family_key(p)
        if p in ok_paths:
            out.append(p)
        elif p in nf_paths:
            continue
        elif fam in fam_ok:
            out.append(p)
        elif fam in fam_nf:
            continue
        else:
            out.append(p)
    return out


async def _shared_todo_context(store: Any, task_id: str, settings: Any) -> str:
    """planner 的只读“共享 todo + 攻击链”块（flag 关闭时返回空串）。"""
    if not bool(getattr(settings, "shared_todo_enabled", True)):
        return ""
    return await _hooks.safe_text(
        store, task_id, "shared_todo.render_shared_todo",
        module="qsight.core.shared_todo", attr="render_shared_todo",
        args=(store, task_id), source="qsight.core.shared_todo")


async def _attack_chain_context(store: Any, task_id: str) -> str:
    """旧路径的独立能力链块；shared_todo 关闭或为空时兜底。"""
    return await _hooks.safe_text(
        store, task_id, "attack_chain.render",
        module="qsight.core.attack_chain", attr="render",
        args=(store, task_id), source="qsight.core.attack_chain")


def _fanout_sends(items: Sequence[dict[str, Any]]) -> list[Any]:
    """把本轮 plan 变成 Send(work)，并把本轮所有意图 id 带给每个 work 分支。

    work 通过 Send 只拿到自己的 payload、看不到全局 state；把 ``plan_ids`` 一并
    下发，pull-drain 才能排除“本轮尚未 start 的兄弟分支”，避免重复领取。
    """
    plan_ids: list[int] = []
    for item in items or ():
        if not isinstance(item, dict):
            continue
        with contextlib.suppress(Exception):
            iid = int(item.get("id") or 0)
            if iid > 0 and iid not in plan_ids:
                plan_ids.append(iid)
    return [
        Send("work", {
            "intent": item,
            "payload": (item or {}).get("payload") or {},
            "plan_ids": list(plan_ids),
        })
        for item in items
    ]


def _drain_plan_ids(payload: Any) -> set[int]:
    raw = (payload or {}).get("plan_ids") if isinstance(payload, dict) else None
    out: set[int] = set()
    for item in raw or ():
        with contextlib.suppress(Exception):
            value = int(item)
            if value > 0:
                out.add(value)
    return out


def _barrier_free_plan(items: Sequence[dict[str, Any]], settings: Any) -> list[dict[str, Any]]:
    """Opt-in pull-drain barrier-free fanout.

    Sending N ``work`` branches to LangGraph means ``collect`` is a fan-in
    barrier and must wait for the slowest branch.  When
    ``pull_drain_barrier_free`` is enabled (and pull-drain itself is on), only
    the first planned intent is sent; the remaining open intents are claimed
    by that branch's internal pull-drain loop.  This structurally removes the
    in-round barrier for those intents, at the cost of one work branch per
    round (the remaining planned intents stay ``open`` and are drained in the
    same round up to ``pull_drain_max``).

    Default off: normal fanout keeps parallel worker slots.
    """
    seq = list(items or [])
    if not seq:
        return []
    if not bool(getattr(settings, "pull_drain_enabled", False)):
        return seq
    if not bool(getattr(settings, "pull_drain_barrier_free", False)):
        return seq
    return seq[:1]


def _drain_wake_wait_s(settings: Any) -> float:
    """drain 在无活时等待新写回的最长时间（最多 250ms，避免拖慢 collect）。"""
    if not bool(getattr(settings, "wake_bus_enabled", True)):
        return 0.0
    with contextlib.suppress(Exception):
        return max(0, min(int(getattr(settings, "wake_debounce_ms", 0) or 0), 250)) / 1000.0
    return 0.0


async def _drain_task_active(store: Any, task_id: str) -> bool:
    """任务仍在运行/排队才继续 drain；paused/stopped/done/failed 立即退出。"""
    try:
        row = await store._fetchone("SELECT status FROM tasks WHERE id=?", (str(task_id),))
    except Exception:
        return True
    row = dict(row) if row is not None else {}
    status = str(row.get("status") or "").strip().lower()
    return status not in {
        "done", "completed", "stopped", "paused", "failed", "cancelled", "canceled",
        "timeout", "timed_out",
    }


async def _drain_running_count(store: Any, task_id: str) -> int:
    try:
        row = await store._fetchone(
            "SELECT COUNT(*) c FROM exploration_nodes WHERE task_id=? AND kind='intent'"
            " AND state='running'", (str(task_id),))
    except Exception:
        return 0
    row = dict(row) if row is not None else {}
    return int(row.get("c") or 0)


async def _pull_drain_extra(
    store: Any,
    task_id: str,
    settings: Any,
    *,
    payload: dict[str, Any],
    first_result: dict[str, Any],
    run_one: Any,
    deadline_at: Any = None,
    wake_wait_s: float | None = None,
) -> dict[str, Any]:
    """pull-drain 原型：当前意图完成后，从黑板续领至多 ``pull_drain_max`` 条。

    * 只领 ``open`` 且不在本轮 plan / 已处理集合里的意图；
    * 每条仍走 ``run_one``（touch、主体、host/global 信号量、端点锁、结果格式）；
    * 结果聚合成 worker 子图同样的 ``{"results": [...]}``，仍由 work→collect 回收；
    * 任务停机/超时、无可领、达到上限、异常都会立即退出，不阻塞 collect；
    * 无活时若还有其它 running 分支且启用总线，最多短等 250ms 让新写回被发现。

    这**不消除** work→collect 的 fan-in 屏障：collect 仍等最慢的 work 分支结束，
    只是让先完成的 worker 在当前轮内继续干活、减少空槽。
    """
    from qsight.core import blackboard as _bb
    from qsight.core import wake_bus as _wb

    first = first_result if isinstance(first_result, dict) else {}
    results = [dict(r) for r in (first.get("results") or []) if isinstance(r, dict)]
    if not results:
        return first
    max_extra = 0
    with contextlib.suppress(Exception):
        max_extra = max(0, min(16, int(getattr(settings, "pull_drain_max", 2) or 0)))
    if max_extra <= 0:
        return {**first, "results": results}

    data = payload if isinstance(payload, dict) else {}
    plan_ids = _drain_plan_ids(data)
    handled: set[int] = set(plan_ids)
    intent0 = data.get("intent") if isinstance(data.get("intent"), dict) else {}
    with contextlib.suppress(Exception):
        handled.add(int(intent0.get("id") or 0))
    for r in results:
        with contextlib.suppress(Exception):
            handled.add(int(r.get("intent_id") or 0))
    handled.discard(0)
    exclude: set[int] = set(handled)

    wait_s = _drain_wake_wait_s(settings) if wake_wait_s is None else max(0.0, float(wake_wait_s))
    waited = False
    for _ in range(max_extra):
        if not await _drain_task_active(store, task_id):
            break
        if deadline_at not in (None, ""):
            with contextlib.suppress(Exception):
                if time.time() >= float(deadline_at):
                    break
        running = await _drain_running_count(store, task_id)
        conc = 1
        lane_limits = None
        with contextlib.suppress(Exception):
            _primary = await effective_worker_count(store, task_id, settings)
            conc = _lanes.total_capacity(_primary, settings)
            lane_limits = _lanes.lane_limits(_primary, settings)
        if running >= max(1, int(conc)):
            break
        gen_before = _wb.generation(task_id)
        got: list[dict[str, Any]] = []
        with contextlib.suppress(Exception):
            got = await _bb.claim(
                store, task_id, "pull-drain", limit=1, exclude_ids=exclude,
                lane_limits=lane_limits)
        if not got:
            if waited or wait_s <= 0 or not _wb.enabled(settings):
                break
            # 没有别的 running 分支时不会有同进程写回者，立即回 collect，别空等。
            if running <= 0:
                break
            waited = True
            woke = 0
            with contextlib.suppress(Exception):
                woke = await _wb.wait(task_id, timeout=wait_s, since=gen_before)
            if not woke:
                break
            continue
        item = got[0] if isinstance(got[0], dict) else {}
        try:
            iid = int(item.get("id") or 0)
        except Exception:
            iid = 0
        if not iid or iid in exclude:
            break
        exclude.add(iid)
        handled.add(iid)
        pl = item.get("payload") if isinstance(item.get("payload"), dict) else {}
        next_payload = {
            "intent": {
                "id": iid,
                "summary": str(item.get("summary") or "")[:300],
                "asset_ids": pl.get("asset_ids") or [],
                "payload": pl,
            },
            "payload": pl,
            "plan_ids": list(plan_ids),
        }
        try:
            res = await run_one(next_payload)
        except Exception as exc:                                # noqa: BLE001
            # 失败退出：若节点仍在 running，归还为 open 并释放端点锁，避免永久占租约。
            with contextlib.suppress(Exception):
                node = await store.get_node(iid) or {}
                if str(node.get("state") or "") == "running":
                    _plr = node.get("payload") if isinstance(node.get("payload"), dict) else {}
                    await _bb.release(store, iid, state="open", reason="drain_error",
                                      claim_token=str(_plr.get("claim_token") or ""))
                    from qsight.core import wave_scheduler as _ws

                    await _ws.release_all_for_intent(store, task_id, iid)
            with contextlib.suppress(Exception):
                await store.add_activity(
                    task_id, iid, 0, "system", "pull-drain 异常退出",
                    f"{type(exc).__name__}: {exc}", kind="system")
            break
        extra = [dict(r) for r in ((res or {}).get("results") if isinstance(res, dict) else [])
                 if isinstance(r, dict)]
        for r in extra:
            results.append(r)
            with contextlib.suppress(Exception):
                rid = int(r.get("intent_id") or 0)
                if rid > 0:
                    handled.add(rid)
                    exclude.add(rid)
    return {**first, "results": results}


#: 手法模板：目标里出现这些词 → 派对应标准打法。
#: 目的不是替模型思考，而是保证**基础覆盖**（模型这轮没想到也不至于漏项）。



#: 技术栈指纹（**只做识别，不给打法**；具体怎么打由模型决定/查技能包）
FINGERPRINTS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Next.js", ("/_next/", "next.js", "__next_data__", "x-nextjs")),
    ("Dify", ("dify", "/console/api")),
    ("Spring", ("actuator", "whitelabel error", "spring")),
    ("HugeGraph", ("hugegraph", "gremlin")),
    ("ThinkPHP", ("thinkphp",)),
    ("Laravel", ("laravel", "_ignition", "laravel_session")),
    ("Nacos", ("nacos",)),
    ("Swagger/OpenAPI", ("swagger", "openapi.json", "/v2/api-docs", "/api-docs")),
    ("Jenkins", ("x-jenkins", "/jenkins/")),
    ("Werkzeug/Flask", ("werkzeug", "flask")),
    ("Express", ("x-powered-by: express", "connect.sid")),
    ("Redis", ("redis_version", "-err unknown command")),
    ("telnet", ("telnet",)),
)


def _fingerprints(text: str) -> list[str]:
    """只回答"是什么"，不回答"怎么办"。"""
    low = (text or "").lower()
    return [name for name, keys in FINGERPRINTS if any(k in low for k in keys)]


#: 意图里是否提到具体目标（URL / IP / host:port / 域名）—— 纯结构校验，不含语义判断
_ADDR_RE = re.compile(
    r"https?://[^\s]+"
    r"|\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b"
    r"|\b[a-z0-9][a-z0-9-]{0,40}(?:\.[a-z0-9-]{2,20}){1,3}(?::\d+)?\b", re.I)

#: 意图里出现的路径（去重键的一部分，与打法无关）
_PATH_RE = re.compile(r"/[a-z0-9_\-./]{2,40}", re.I)

#: 只用于**意图去重键**（同手法+同路径视为同一条路），不参与任何"该怎么打"的判断
TACTIC_WORDS: dict[str, str] = {
    "遍历": "traversal", "文件读取": "traversal", "任意文件": "traversal",
    "越权": "authz", "未授权": "authz", "idor": "authz", "权限": "authz",
    "注入": "inject", "sql": "inject", "xss": "xss", "上传": "upload",
    "登录": "login", "口令": "cred", "凭据": "cred", "爆破": "brute",
    "探测": "recon", "枚举": "enum", "指纹": "recon", "备份": "exposure",
}

def _intent_key(summary: str) -> str:
    """(手法集合 | 路径集合) 作为去重键；拿不到关键信息时返回空串（不参与去重）。"""
    low = (summary or "").lower()
    tactics = sorted({v for k, v in TACTIC_WORDS.items() if k in low})
    paths = sorted({p.rstrip(".") .lower() for p in _PATH_RE.findall(low)})
    if not tactics and not paths:
        return ""
    return "|".join(tactics[:3]) + "#" + "|".join(paths[:4])


def _safe_int(value: Any, default: int = 0) -> int:
    """模型输出字段的容错整数解析：非法值降级为 default，绝不拖垮整轮规划。"""
    if isinstance(value, bool) or value is None:
        return default
    if isinstance(value, (int, float)):
        return int(value)
    s = str(value).strip().lstrip("#")
    m = re.match(r"^-?\d+", s)
    if not m:
        return default
    try:
        return int(m.group(0))
    except (TypeError, ValueError):
        return default


def _parse_json(text: str) -> dict:
    if not text:
        return {}
    m = JSON_RE.search(text)
    raw = m.group(0) if m else text
    try:
        data = json.loads(raw)
        if isinstance(data, dict):
            return data
    except json.JSONDecodeError:
        pass
    # 宽松恢复：输出被 max_tokens 截断时（实测约 1/3 的规划轮次撞上限），
    # 严格解析必然失败。但已经写出来的意图是完整的 —— 少一个 `}` 不该让整轮作废，
    # 更不该再去花 40~60 秒重试一次。这里把能确认的 summary/goal_id 捞回来。
    intents: list[dict] = []
    for sm in re.finditer(r'"summary"\s*:\s*"((?:[^"\\]|\\.)*)"', text):
        summary = sm.group(1).replace('\\"', '"').replace("\\n", " ").strip()
        if not summary:
            continue
        goal_id = 0
        tail = text[sm.end(): sm.end() + 240]
        gm = re.search(r'"goal_id"\s*:\s*(\d+)', tail)
        if gm:
            goal_id = int(gm.group(1))
        intents.append({"summary": summary[:400], "goal_id": goal_id,
                        "_recovered": True})
    if intents:
        return {"done": bool(re.search(r'"done"\s*:\s*true', text)), "intents": intents}
    return {}


async def expire_stale_intents(store: Any, task_id: str, ttl_min: int) -> int:
    """把超过 TTL 仍未执行的 open 意图标成 expired，返回被标记的条数（docs/122 P1-6）。

    为什么必须落状态：实测 planner 每轮看到的是"还有 62 条待执行"，却不知道其中
    大多数永远不会被派出去（009 那题 155 条意图里 65 条一次都没跑过）。
    "不选它"和"它已经过期"对模型是两种完全不同的信息。
    """
    from qsight.db.store import now as _now

    ttl = int(ttl_min or 0)
    if ttl <= 0:
        return 0
    import datetime as _dtm

    cut = (_dtm.datetime.now(_dtm.timezone.utc) - _dtm.timedelta(minutes=ttl)).isoformat()
    cut_epoch = (_dtm.datetime.now(_dtm.timezone.utc)
                 - _dtm.timedelta(minutes=ttl)).timestamp()
    reason = f"过期：超过 {ttl} 分钟未被派发（生成快于消化）"
    row = await store._fetchone(
        "SELECT COUNT(*) c FROM exploration_nodes WHERE task_id=? AND kind='intent'"
        " AND state='open' AND created_at < ?", (task_id, cut))
    n = int((row or {})["c"] if row else 0)
    if not n:
        return 0
    await store._exec(
        "UPDATE exploration_nodes SET state='expired',"
        " detail=CASE WHEN detail IS NULL OR detail='' THEN ? ELSE detail || '｜' || ? END,"
        " updated_at=? WHERE task_id=? AND kind='intent' AND state='open' AND created_at < ?",
        (reason, reason, _now(), task_id, cut))
    # 运行中意图的租约已过期（进程重启/worker 丢失）时也要收口：否则会长期挂着
    # running，既误导 planner “还有人在做”，也可能拖住 collect/finalize。
    # 只处理 payload 中带显式 lease_until 且已过期的行；不碰当前活跃租约。
    stale_running: list[int] = []
    try:
        rows = await store._fetchall(
            "SELECT id,payload FROM exploration_nodes WHERE task_id=? AND kind='intent'"
            " AND state='running'", (task_id,)) or []
        for r in rows:
            try:
                p = json.loads(r["payload"] or "{}")
                lu = float(p.get("lease_until") or 0)
            except Exception:
                continue
            if lu and lu < cut_epoch:
                stale_running.append(int(r["id"]))
    except Exception:
        stale_running = []
    if stale_running:
        reason_r = f"过期：running 租约已过期超过 {ttl} 分钟（worker 已丢失）"
        q = ",".join("?" * len(stale_running))
        await store._exec(
            "UPDATE exploration_nodes SET state='expired',"
            " detail=CASE WHEN detail IS NULL OR detail='' THEN ? ELSE detail || '｜' || ? END,"
            f" updated_at=? WHERE task_id=? AND kind='intent' AND state='running' AND id IN ({q})",
            (reason_r, reason_r, _now(), task_id, *stale_running))
        await store.add_activity(
            task_id, 0, 0, "system", "清理过期 running 意图",
            f"租约已过期的运行中意图：{', '.join('#' + str(x) for x in stale_running)}",
            kind="system")
        n += len(stale_running)
    return n


async def rebalance_active_intents(store: Any, task_id: str, settings: Any
                                   ) -> dict[str, list[int]]:
    """把单任务 open/running 意图压回 ``max_open_intents`` 上限。

    docs/325 P1-5：3 轮就能堆出 18 条活跃意图（10 open + 8 running），
    其中大量是自动派生的重复方向。这里统一做硬止损：

    * 超限时从**优先级最低的 open** 开始暂停（state=paused，不销毁、不封死）；
      running 意图永不暂停，正在执行的工作不被抢走；
    * 名额释放后优先恢复被本机制暂停的意图（payload.paused_by=active_intent_cap）。

    返回 ``{"paused": [...], "revived": [...]}``。
    """
    out: dict[str, list[int]] = {"paused": [], "revived": []}
    tid = str(task_id or "")
    if not tid:
        return out
    with contextlib.suppress(Exception):
        cap = max(1, int(getattr(settings, "max_open_intents", 12) or 12))
        rows = list(await store._fetchall(
            "SELECT id, state, payload,"
            " COALESCE(CAST(json_extract(payload,'$.priority') AS INTEGER),50) pr"
            " FROM exploration_nodes WHERE task_id=? AND kind='intent'"
            " ORDER BY CASE state WHEN 'running' THEN 0 WHEN 'open' THEN 1 ELSE 2 END,"
            " pr DESC, id DESC LIMIT 2000", (tid,)) or [])
        active = [r for r in rows if str(r["state"] or "") in ("open", "running")]
        overflow = len(active) - cap
        if overflow > 0:
            for r in reversed(active):
                if overflow <= 0:
                    break
                if str(r["state"] or "") != "open":
                    continue
                nid = int(r["id"] or 0)
                if not nid:
                    continue
                node = await store.get_node(nid) or {}
                p = dict(node.get("payload") or {})
                p["paused_by"] = "active_intent_cap"
                p["paused_from"] = "open"
                await store.update_node(nid, state="paused", payload=p)
                out["paused"].append(nid)
                overflow -= 1
        elif overflow < 0:
            slots = -overflow
            for r in rows:
                if slots <= 0:
                    break
                if str(r["state"] or "") != "paused":
                    continue
                try:
                    p = json.loads(r["payload"] or "{}")
                except Exception:
                    p = {}
                if not isinstance(p, dict) or str(p.get("paused_by") or "") != "active_intent_cap":
                    continue
                nid = int(r["id"] or 0)
                if not nid:
                    continue
                p.pop("paused_by", None)
                p.pop("paused_from", None)
                await store.update_node(nid, state="open", payload=p)
                out["revived"].append(nid)
                slots -= 1
        if out["paused"] or out["revived"]:
            _ps = "、".join(f"#{x}" for x in out["paused"][:6])
            _rs = "、".join(f"#{x}" for x in out["revived"][:6])
            await store.add_activity(
                tid, 0, 0, "system", "活跃意图上限",
                f"上限 {cap}：暂停低优 open {len(out['paused'])} 条"
                + (f"（{_ps}）" if _ps else "")
                + f"；释放名额后恢复 paused {len(out['revived'])} 条"
                + (f"（{_rs}）" if _rs else "")
                + "。running 意图不因上限被暂停。", kind="system")
    return out


async def derive_next_intents(store: Any, settings: Any, *, task_id: str,
                              results: list[dict] | None) -> int:
    """按意图自评的 `next_hint` 派生下一步（docs/83 P1-1）。

    约束（全部可配，宁少勿滥）：
    * 深度 ≤ `chain_max_depth`（默认 3 层）；
    * 单任务派生态意图总数 ≤ `chain_max_derived`（默认 12）；
    * 同文本由 `add_intent` 内部去重拦掉；
    * 派生结果是普通 open 意图 —— 下一轮 planner 能看到并 kill/steer（可被否决）。
    """
    if not results or not bool(getattr(settings, "chain_derive_enabled", True)):
        return 0
    derived = 0
    with contextlib.suppress(Exception):
        quota = int(getattr(settings, "chain_max_derived", 12) or 12)
        max_depth = int(getattr(settings, "chain_max_depth", 3) or 3)
        used = await store._fetchone(
            "SELECT COUNT(*) c FROM exploration_nodes WHERE task_id=? AND kind='intent'"
            " AND json_extract(payload,'$.derived_from') IS NOT NULL", (task_id,))
        already = int((used["c"] if used else 0) or 0)
        pending = [str((r.get("self_eval") or {}).get("next_hint") or "").strip()
                   for r in results]
        pending = [h for h in pending if h]
        if already >= quota:
            # 配额满**必须留痕**：静默 return 0 会让人以为"模型没给下一步"，
            # 实际是程序把已经想好的下一步丢了（b-01 就是这样丢掉了 19 条 next_hint）。
            if pending:
                await store.add_activity(
                    task_id, 0, 0, "system", "派生配额已满",
                    f"已派生 {already}/{quota} 条，本轮 {len(pending)} 条自评建议未展开："
                    + "；".join(h[:80] for h in pending[:4]), kind="system")
            return 0
        quota = quota - already          # 本轮还能派生多少（不能只看总量就继续派）
        # 活跃意图上限：派生也是自动派单，必须给 open/running 让路。
        await rebalance_active_intents(store, task_id, settings)
        _cap_a = max(1, int(getattr(settings, "max_open_intents", 12) or 12))
        _arow = await store._fetchone(
            "SELECT COUNT(*) c FROM exploration_nodes WHERE task_id=? AND kind='intent'"
            " AND state IN ('open','running')", (task_id,))
        _slots = max(0, _cap_a - int((_arow["c"] if _arow else 0) or 0))
        if _slots <= 0:
            if pending:
                await store.add_activity(
                    task_id, 0, 0, "system", "活跃意图已达上限",
                    f"open/running 已满 {_cap_a} 条，本轮 {len(pending)} 条自评 next_hint 不派生："
                    + "；".join(h[:80] for h in pending[:4]), kind="system")
            return 0
        quota = min(quota, _slots)
        for r in results:
            if derived >= quota:
                break
            se = r.get("self_eval") or {}
            hint = str(se.get("next_hint") or "").strip()
            if not hint:
                continue
            pid = int(r.get("intent_id") or 0)
            # 收口文本不直接当意图（docs/212 P0-3）：要求"地址 + 动作"，
            # 否则只记事实。实测 rule0 拦下的 13 条里多数是
            # "XXX 不存在，下一步应转向 A/B/C" 这种结论+建议，派出去只会空转。
            import re as _re_d

            _has_addr = bool(_re_d.search(
                r"(https?://|\d+\.\d+\.\d+\.\d+|/[\w\-.]{2,})", hint))
            # 动作词放宽到"任何能落成工具调用的动作"：实测被丢的 next_hint 里
            # 有「探测 /api/v3/users」「遍历 /a /b 看差异」「解包 xxx.tgz」——
            # 它们本来可以直接派单，却因为动词表只收 读取/上传/… 被当成结论文本。
            _has_verb = bool(_re_d.search(
                r"(GET|POST|PUT|PATCH|DELETE|读取|上传|下载|发包|请求|执行|枚举|爆破|注入|"
                r"越权|探测|扫描|遍历|比对|对比|验证|检查|解包|反编译|反汇编|解密|提取|利用|登录)",
                hint, _re_d.I))
            if not (_has_addr and _has_verb):
                with contextlib.suppress(Exception):
                    await store.add_activity(
                        task_id, pid, 0, "system", "派生跳过（缺落点）",
                        f"这条自评没有具体地址或动作，只记事实不派单：{hint[:100]}",
                        kind="system")
                if pid:
                    with contextlib.suppress(Exception):
                        await store.record_fact(
                            task_id, pid,
                            f"下一步建议（未派单，缺落点）：{hint[:160]}",
                            "要派单需要具体地址 + 动作 + 判据。", synthetic=True)
                continue
            if not pid:
                continue
            parent = await store.get_node(pid) or {}
            ppayload = parent.get("payload") or {}
            depth = int(ppayload.get("chain_depth") or 0) + 1
            if depth > max_depth:
                await store.add_activity(
                    task_id, pid, 0, "system", "链路到达深度上限",
                    f"第 {depth} 层不再派生：{hint[:120]}", kind="system")
                continue
            # 派生也查重（docs/186 P0-1）：同一秒 3 条同义 next_hint 曾同时改同一个脚本
            iid = await store.add_intent(
                task_id, hint[:280], list(ppayload.get("asset_ids") or []),
                [pid], parent_intent=pid, depends_on=[pid],
                goal_id=int(ppayload.get("goal_id") or 0), dedupe=True)
            node = await store.get_node(iid) or {}
            payload = dict(node.get("payload") or {})
            payload.update({"chain_depth": depth, "derived_from": pid})
            await store.update_node(iid, payload=payload)
            await store.add_activity(
                task_id, iid, 0, "planner", f"派生下一步 #{iid}（第 {depth} 层）",
                f"来自 #{pid} 的自评：{hint[:160]}", kind="planner")
            derived += 1
        if derived:
            await store.add_activity(
                task_id, 0, 0, "system", "链式派生",
                f"本轮按自评派生 {derived} 条子意图（下一轮由规划者裁决）", kind="system")
    return derived

async def auto_prove_goals(store: Any, task_id: str, ov: Any) -> int:
    """按可观测判据把目标标 proven（通用规则，不依赖模型）。

    docs/359 P0-1：目标自动证明只认真正被证明过的证据，**不认** 2xx/资产数/
    finding 数量：
      * ``verified`` + ``proof_level>=3`` + 非空 ``evidence_quotes`` 的 finding；
      * 通过哈希链 + 离线策略 + 库内证据校验的 ProofObject 证书；
      * 平台权威 flag 进度（评测模式；不是请求数推断）。
    仅 「有请求 / 有资产 / 有 finding」 不再自动 proof；证明不了的目标保留
    ``goal evidence gap``，由 verify_finding / verify_sqli / ProofObject / judge
    继续补证。
    """
    open_goals = [g for g in ov.goals if g.state != "proven"]
    if not open_goals:
        return 0
    from qsight.core import observed_gate as _og_auto

    # 只把 proof-backed verified finding / 有效 ProofObject 当自动证明依据。
    try:
        findings = await _og_auto.proof_backed_findings(store, task_id, limit=50)
    except Exception:
        findings = []
    try:
        proofs = await _og_auto.validated_proof_objects(store, task_id, limit=8)
    except Exception:
        proofs = []
    proof_by_finding: dict[int, dict] = {}
    for _p in proofs:
        _fid = int(_p.get("finding_id") or 0)
        if _fid and _fid not in proof_by_finding:
            proof_by_finding[_fid] = _p
    # 仅用于「goal evidence gap」说明：这些计数**不参与** hit 判定。
    ok_resp = 0
    with contextlib.suppress(Exception):
        row = await store._fetchone(
            "SELECT COUNT(*) c FROM exchanges WHERE task_id=? AND status BETWEEN 200 AND 399",
            (task_id,))
        ok_resp = int((row["c"] if row else 0) or 0)
    n_asset = 0
    with contextlib.suppress(Exception):
        row = await store._fetchone(
            "SELECT COUNT(*) c FROM task_assets WHERE task_id=?", (task_id,))
        n_asset = int((row["c"] if row else 0) or 0)
    n_find = 0
    with contextlib.suppress(Exception):
        row = await store._fetchone(
            "SELECT COUNT(*) c FROM findings WHERE task_id=? AND COALESCE(status,'')<>'merged'",
            (task_id,))
        n_find = int((row["c"] if row else 0) or 0)
    candidate_ids: list[int] = []
    with contextlib.suppress(Exception):
        for _r in await store._fetchall(
                "SELECT id FROM findings WHERE task_id=? AND COALESCE(status,'')<>'merged'"
                " AND COALESCE(verify_state,'') NOT IN ('verified','discarded','not_reproduced')"
                " ORDER BY id DESC LIMIT 20", (task_id,)):
            candidate_ids.append(int(_r["id"]))
    # 平台权威进度（"c/t"）：这是唯一能证明「拿到 flag」类目标的自动依据。
    bench_c = bench_t = 0
    with contextlib.suppress(Exception):
        raw = await store.get_setting(_sk.task_key("bench_flags", task_id), "")
        m = re.match(r"\s*(\d+)\s*/\s*(\d+)", str(raw or ""))
        if m:
            bench_c, bench_t = int(m.group(1)), int(m.group(2))

    _SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    _findings_sorted = sorted(
        findings,
        key=lambda r: (_SEV_RANK.get(str(r.get("severity") or "").lower(), 9),
                       0 if str(r.get("impact_state") or "") == "impact-proven" else 1,
                       -int(r.get("id") or 0)))

    def _goal_tokens(text: str) -> list[str]:
        """目标里明确点名的 URL/路径 token（用于限定候选证据）。"""
        raw = str(text or "")
        toks: list[str] = []
        for m in re.findall(r"https?://[^\s'\"<>，。；）)]+|(?<![\w:])/[A-Za-z0-9_./%-]{2,}", raw):
            tok = m.rstrip(".,;:，。；）)]").lower()
            if tok and tok not in toks:
                toks.append(tok)
        return toks

    def _finding_blob(item: dict) -> str:
        return f"{item.get('title') or ''}\n{item.get('evidence') or ''}".lower()

    def _pick_proofs(goal_text: str, selected_fids: set[int]) -> list[dict]:
        toks = _goal_tokens(goal_text)
        out: list[dict] = []
        for p in proofs:
            if int(p.get("finding_id") or 0) in selected_fids:
                continue
            if toks:
                blob = " ".join(str(x) for x in (p.get("evidence_refs") or [])) \
                    + " " + str(p.get("claim") or "")
                if not any(tok in blob.lower() for tok in toks):
                    continue
            out.append(p)
            if len(out) >= 2:
                break
        return out

    proved = 0
    proven_ids: set[int] = set()
    for g in open_goals:
        text = str(g.text or "")
        evidence = ""
        source = ""
        _is_flag_goal = "flag" in text.lower()
        # A) flag 目标：只认平台权威进度；不掺 2xx/资产计数。
        if _is_flag_goal and bench_t:
            firstish = bool(re.search(
                r"(第一个|首个|任一|任意一?个|至少一?个|一个\s*flag|1\s*个)", text, re.I))
            allish = bool(re.search(r"(全部|所有|全量|\d+\s*个|完整)", text))
            hit = False
            if bench_c >= bench_t:
                hit = True
            elif bench_c >= 1 and firstish and not allish:
                hit = True
            if hit:
                evidence = (f"目标自动证明：平台已接受 flag（权威进度 {bench_c}/{bench_t}）；"
                            "依据为平台进度记录，不是请求数/资产数/finding 数推断")
                source = "auto_prove_goals.platform_progress"
        # B) verified+proof finding / 有效 ProofObject。flag 目标不走这里：
        # 没拿到平台进度时，绝不能因为别的 verified finding 把 flag 目标标 proven。
        if not _is_flag_goal and not evidence and (findings or proofs):
            toks = _goal_tokens(text)
            selected: list[dict] = []
            for item in _findings_sorted:
                if toks and not any(tok in _finding_blob(item) for tok in toks):
                    continue
                selected.append(item)
                if len(selected) >= 3:
                    break
            picked_proofs = _pick_proofs(text, {int(x["id"]) for x in selected})
            if selected or picked_proofs:
                parts: list[str] = []
                cite_refs: list[str] = []
                for item in selected:
                    fid = int(item.get("id") or 0)
                    p = proof_by_finding.get(fid)
                    frag = (f"verified finding #{fid}"
                            f"（verify_state=verified, impact_state="
                            f"{item.get('impact_state') or 'suspected'}, "
                            f"proof_level={int(item.get('proof_level') or 0)}）")
                    if p:
                        frag += f" proof:{p['proof_id']}"
                    refs = [f"exchange:{eid}" for eid in (item.get("traffic_refs") or [])[:3]]
                    if refs:
                        frag += " evidence_refs=" + ",".join(refs)
                        cite_refs.extend(refs)
                    q = str(item.get("evidence_quotes") or "").strip().splitlines()
                    if q and q[0].strip():
                        frag += f" quote={q[0].strip()[:80]!r}"
                    parts.append(frag)
                for p in picked_proofs:
                    parts.append(
                        f"valid ProofObject proof:{p['proof_id']}"
                        f"（proof_level={p.get('proof_level')}, claim="
                        f"{str(p.get('claim') or '')[:80]!r}）")
                if parts:
                    evidence = "目标自动证明：" + "；".join(parts)
                    source = ("auto_prove_goals.proof_object"
                              if picked_proofs and not selected
                              else "auto_prove_goals.verified_finding")
        if not evidence:
            continue
        # 走统一 goal 写入口；来源显式记录（系统自动证明，不是模型自述）。
        with contextlib.suppress(Exception):
            _okp, _whyp = await _og_auto.prove_goal(
                store, task_id, int(g.id), evidence,
                system=True, source=source or "auto_prove_goals")
            if not _okp:
                continue
            proved += 1
            proven_ids.add(int(g.id))
            await store.add_activity(
                task_id, int(g.id), 0, "system", "目标自动证明",
                f"#{g.id} {text[:60]}｜依据：{evidence[:260]}｜source={source}",
                kind="system")
    # C) 保留 goal evidence gap：有 open 目标但自动规则证据不足时显式留痕，
    # 不把「有请求/有资产/有 finding」当 proven，也不静默跳过。
    remaining = [int(g.id) for g in open_goals if int(g.id) not in proven_ids]
    if remaining:
        gap_body = (
            f"未自动证明目标 {remaining[:8]}（共 {len(remaining)} 个）：没有可引用的 "
            f"verified+proof finding / 有效 ProofObject / 平台进度；"
            f"2xx/3xx={ok_resp} 资产={n_asset} finding={n_find} 候选={len(candidate_ids)} "
            "均不作为 proof。待补证 finding="
            f"{candidate_ids[:12] or '无'}。保留 goal evidence gap；请 verify_finding / "
            "verify_sqli（提取+证据引用）/ ProofObject 继续补证，或由 judge 按证据裁决。")
        with contextlib.suppress(Exception):
            last = await store._fetchone(
                "SELECT body FROM activity WHERE task_id=? AND title=? ORDER BY id DESC LIMIT 1",
                (task_id, "目标证据缺口（goal evidence gap）"))
            if not last or str(last["body"] or "") != gap_body[:900]:
                await store.add_activity(
                    task_id, 0, 0, "system", "目标证据缺口（goal evidence gap）",
                    gap_body[:900], kind="system")
    return proved

def parse_proven_ids(data: dict | None) -> list[int]:
    """从 judge 的 JSON 里取"已证明的目标 id"。

    必须容错：模型经常回 `["#10875"]`、`["目标 10875"]`、`[10875]` 三种写法。
    早期只认纯数字，于是 `{"proven": ["#10875"]}` 被整条丢掉 ——
    明明证据充分，任务却被判 goals_unmet（"完成了还显示失败"的根因之一）。
    """
    raw = (data or {}).get("proven")
    if isinstance(raw, str):          # 单个 id 写成字符串：当成一个 token，不要逐字符解析
        raw = [raw]
    if not isinstance(raw, list):
        return []
    out: list[int] = []
    for x in raw:
        digits = re.findall(r"\d{1,9}", str(x))
        if digits:
            out.append(int(digits[0]))
    return out


# --------------------------------------------------------------------------- #
# 规划器：信息增益排序 / 跨任务能力迁移（只给「未验证假设」，不是事实）
# --------------------------------------------------------------------------- #
#: 每轮最多排序多少条 open 假设、最多把多少条排进提示词
_INFO_GAIN_OPEN_LIMIT = 12
_INFO_GAIN_TOP_N = 5
#: 迁移模式只在开局前几轮检索/实例化；预算是按任务计的，避免每轮重复贴
_TRANSFER_EARLY_ROUNDS = 2
_TRANSFER_SUGGESTION_LIMIT = 3
#: info_gain 模块的缺省值（纯模块本身也有同样的默认，这里显式写清）
_HYP_DEFAULT_PRIOR = 0.5
_HYP_DEFAULT_IMPACT = 0.5
_HYP_DEFAULT_INFO_GAIN = 0.5
_HYP_DEFAULT_COST = 1.0


def _finite_num(value: Any) -> float | None:
    """像 info_gain 一样只接受有限数字；非法值返回 None 由调用方落默认。"""
    if isinstance(value, bool) or value is None:
        return None
    with contextlib.suppress(TypeError, ValueError, OverflowError):
        n = float(value)
        if n == n and abs(n) != float("inf"):
            return n
    return None


async def _hypothesis_payload(store: Any, item: dict[str, Any]) -> dict[str, Any]:
    """取假设节点的 payload（open_hypotheses 只暴露摘要字段）。失败给空 dict。"""
    raw = item.get("payload")
    if isinstance(raw, dict) and raw:
        return dict(raw)
    getter = getattr(store, "get_node", None)
    if callable(getter):
        with contextlib.suppress(Exception):
            node = await getter(int(item["id"])) or {}
            payload = node.get("payload") if isinstance(node, dict) else None
            if isinstance(payload, dict):
                return dict(payload)
    return {}


async def ranked_planner_hypotheses(
    store: Any,
    task_id: str,
    *,
    top_n: int = _INFO_GAIN_TOP_N,
    open_limit: int = _INFO_GAIN_OPEN_LIMIT,
) -> list[dict[str, Any]]:
    """Return the ``info_gain.rank_hypotheses`` portfolio for the open hypotheses.

    This is the single source of truth shared by the planner prompt block and
    the deterministic post-processing of planner intents.  影响/信息增益/成本/
    先验优先读假设 payload 里的同名字段，缺省分别是 0.5/0.5/1/0.5；能力账本
    states() 直接作为 rank_hypotheses 的 capabilities 输入。任何异常返回 []
    ——规划器不能因为排序挂掉。
    """
    try:
        from qsight.core import info_gain as _ig

        items = await store.open_hypotheses(task_id, limit=int(open_limit))
        if not items:
            return []
        caps: dict[str, str] = {}
        with contextlib.suppress(Exception):
            from qsight.core import capability_ledger as _cl

            raw_states = await _cl.states(store, task_id)
            # rank_hypotheses 对能力状态失败关闭；只把模块认识的三种状态交给它。
            for cid, status in (raw_states or {}).items():
                token = str(status or "").strip().lower()
                if token in {"held", "required", "closed"}:
                    caps[str(cid)] = token

        candidates: list[dict[str, Any]] = []
        for item in items[: int(open_limit)]:
            if not isinstance(item, dict) or not item.get("id"):
                continue
            payload = await _hypothesis_payload(store, item)
            hid = int(item["id"])
            # 先放 payload 里的数值字段，再显式补齐默认值；未知字段原样保留。
            cand: dict[str, Any] = dict(payload)
            prior = _finite_num(payload.get("prior"))
            if prior is None:
                prior = _finite_num(payload.get("confidence"))
            if prior is None:
                prior = _finite_num(payload.get("posterior"))
            cand.update({
                "id": hid,
                "text": str(item.get("text") or item.get("summary") or ""),
                "criterion": str(item.get("criterion") or payload.get("criterion") or ""),
                "goal_id": int(item.get("goal_id") or payload.get("goal_id") or 0),
                "prior": _HYP_DEFAULT_PRIOR if prior is None else prior,
                "impact": (payload.get("impact")
                           if _finite_num(payload.get("impact")) is not None
                           else _HYP_DEFAULT_IMPACT),
                "info_gain": (payload.get("info_gain")
                              if _finite_num(payload.get("info_gain")) is not None
                              else _HYP_DEFAULT_INFO_GAIN),
                "cost": (payload.get("cost")
                         if _finite_num(payload.get("cost")) is not None
                         else _HYP_DEFAULT_COST),
                "source": str(payload.get("source") or "hypothesis"),
            })
            # confidence 若存在仍按模块优先级覆盖 prior；没有就不写，避免信息丢失。
            if _finite_num(payload.get("confidence")) is None:
                cand.pop("confidence", None)
            if not cand.get("family"):
                family = payload.get("family") or payload.get("technique")
                if family:
                    cand["family"] = str(family)
                elif int(item.get("goal_id") or payload.get("goal_id") or 0):
                    # 同一目标的假设归一族，排序时自然给别的目标留位置。
                    cand["family"] = f"goal:{int(item.get('goal_id') or payload.get('goal_id') or 0)}"
            candidates.append(cand)
        if not candidates:
            return []
        ranked = _ig.rank_hypotheses(
            candidates, capabilities=caps, limit=max(1, int(top_n)),
            exploration_floor=_ig.DEFAULT_EXPLORATION_FLOOR,
            diversity_penalty=_ig.DEFAULT_DIVERSITY_PENALTY,
        )
        return list(ranked or [])
    except Exception:
        return []


async def planner_info_gain_block(
    store: Any,
    task_id: str,
    *,
    top_n: int = _INFO_GAIN_TOP_N,
    open_limit: int = _INFO_GAIN_OPEN_LIMIT,
) -> str:
    """用 ``info_gain.rank_hypotheses`` 排序当前 open 假设，返回有界的提示块。

    从「排序建议」升级为**本轮实际派单优先级**：块内给出显式的
    P1..Pn 顺序与只允许主攻这些 top 假设的规则；planner 输出里对应的
    intent 会在本轮结束前被确定性重排并写入 payload.priority（见
    ``prioritize_plan_items_by_hypotheses``）。不改任何假设状态，也不把
    假设当事实；任何异常都返回空串——规划器不能因为一个排序块挂掉。
    """
    n = max(1, int(top_n))
    ranked = await ranked_planner_hypotheses(
        store, task_id, top_n=n, open_limit=open_limit)
    if not ranked:
        return ""
    lines = [
        "## 信息增益优先假设（本轮实际派单优先级 P1→Pn；rank_hypotheses 决策，非事实）",
    ]
    for row in ranked[:n]:
        hyp = row.get("hypothesis") or {}
        hid = hyp.get("id") or "?"
        text = str(hyp.get("text") or "").replace("\n", " ").strip()
        if len(text) > 110:
            text = text[:110] + "…"
        slot = "探索" if row.get("slot") == "explore" else "利用"
        lines.append(
            f"- #{row.get('rank')} [P{row.get('rank')}][{slot}] H#{hid} "
            f"P={float(row.get('probability') or 0):.2f} "
            f"优先分={float(row.get('priority') or 0):.3f}｜{text}"
        )
    lines.append(
        f"- 决策规则（本轮强制执行）：以上 {len(ranked[:n])} 条是 rank_hypotheses 选出的"
        "全部优先假设，只能从它们里选主攻方向（P1 最高）。本轮 intents 按 P1→Pn 的顺序"
        "服务对应假设，并在每条 intent JSON 里显式写 \"hypothesis_id\": \"H#<上表编号>\"；"
        "程序会据此重排本轮意图顺序，并写入 payload.priority（P1=100 起逐级 -10，"
        "不低于 60；已有更高优先级保留）。"
    )
    lines.append(
        "- 未列入上表（被能力前置拦掉或排在 top N 之外）的假设不得作为本轮主攻方向；"
        "除非上表假设都已有在途意图，否则不要派映射不到上表的意图。"
    )
    lines.append(
        "- 缺省先验 0.5、影响 0.5、信息增益 0.5、成本 1.0；能力账本里 held 才满足前置，"
        "required/closed 的假设不会排进来。排序不等于结论：请优先用当前范围内一条可观测实验"
        "证实/否证高优先假设。"
    )
    return "\n".join(lines)


_HYP_REF_RE = re.compile(
    r"(?:(?<![A-Za-z0-9])H\s*[#＃]\s*(\d+)"
    r"|(?:hypothesis|hyp)\s*[#＃:_-]?\s*(\d+)"
    r"|假设\s*[#＃:_-]?\s*(\d+))",
    re.I,
)


def _coerce_hyp_refs(value: Any) -> list[int]:
    """Extract hypothesis node ids from ints / 'H#12' / lists / dicts."""
    if value is None or isinstance(value, bool):
        return []
    if isinstance(value, int):
        return [value] if value > 0 else []
    if isinstance(value, str):
        raw = value.strip()
        if raw.isdigit():
            return [int(raw)] if int(raw) > 0 else []
        out: list[int] = []
        for match in _HYP_REF_RE.finditer(raw):
            for group in match.groups():
                if group and group.isdigit() and int(group) > 0:
                    out.append(int(group))
        return out
    if isinstance(value, dict):
        out: list[int] = []
        for key in ("id", "hypothesis_id"):
            if key in value:
                out.extend(_coerce_hyp_refs(value.get(key)))
        return out
    if isinstance(value, (list, tuple, set)):
        out: list[int] = []
        for item in value:
            out.extend(_coerce_hyp_refs(item))
        return out
    return []


def _hyp_match_terms(text: Any) -> set[str]:
    low = str(text or "").lower()
    terms = set(re.findall(r"[a-z0-9_]{3,}", low))
    for run in re.findall(r"[\u4e00-\u9fff]+", low):
        terms.update(run[i:i + 2] for i in range(max(0, len(run) - 1)))
    return terms


def prioritize_plan_items_by_hypotheses(
    plan_items: Sequence[dict[str, Any]],
    ranked: Sequence[dict[str, Any]],
    *,
    explicit_refs: dict[int, Any] | None = None,
) -> list[dict[str, Any]]:
    """Apply the rank_hypotheses portfolio to this round's planned intents.

    Pure (only copies items).  An item is tied to the best-ranked matching
    hypothesis when:

    * its explicit ``hypothesis_id`` (via ``explicit_refs`` keyed by intent id,
      or the item's own ``hypothesis_id`` fields) names a ranked hypothesis; or
    * its summary mentions ``H#<id>`` / ``hypothesis #<id>`` / ``假设 #<id>``; or
    * its summary text matches a ranked hypothesis' text (containment or a
      strong token overlap).

    Tied items receive a concrete dispatch priority (P1=100, then -10 per
    rank, floor 60; an existing higher priority is preserved) plus
    ``hypothesis_id`` / ``hypothesis_rank`` provenance, and the list is
    re-ordered by effective priority (ties: hypothesis rank, original order).
    Unmatched items keep their relative order and payload.
    """
    items = [it for it in (plan_items or []) if isinstance(it, dict)]
    if not items:
        return []
    order: dict[int, tuple[int, dict[str, Any]]] = {}
    for idx, row in enumerate(ranked or []):
        if not isinstance(row, dict):
            continue
        hyp = row.get("hypothesis") if isinstance(row.get("hypothesis"), dict) else {}
        try:
            hid = int(hyp.get("id") or 0)
        except (TypeError, ValueError):
            hid = 0
        if hid > 0 and hid not in order:
            order[hid] = (idx, row)
    if not order:
        return items
    explicit = explicit_refs or {}
    entries: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
    for pos, item in enumerate(items):
        summary = str(item.get("summary") or "")
        refs: list[int] = []
        try:
            refs.extend(_coerce_hyp_refs(explicit.get(_safe_int(item.get("id"), 0), [])))
        except Exception:
            pass
        for key in ("hypothesis_id", "hypothesis_ids", "hypothesis"):
            refs.extend(_coerce_hyp_refs(item.get(key)))
        refs.extend(_coerce_hyp_refs(summary))
        matched_idx: int | None = None
        matched_row: dict[str, Any] | None = None
        for hid in refs:
            if hid in order:
                idx, row = order[hid]
                if matched_idx is None or idx < matched_idx:
                    matched_idx, matched_row = idx, row
        if matched_idx is None and summary:
            s_terms = _hyp_match_terms(summary)
            if s_terms:
                s_low = summary.casefold()
                for _hid, (idx, row) in order.items():
                    if matched_idx is not None and idx >= matched_idx:
                        continue
                    htext = str(((row.get("hypothesis") or {}).get("text")) or "")
                    if not htext.strip():
                        continue
                    h_low = htext.strip().casefold()
                    hit = len(h_low) >= 6 and (h_low in s_low or s_low in h_low)
                    if not hit:
                        h_terms = _hyp_match_terms(htext)
                        overlap = h_terms & s_terms
                        hit = (len(overlap) >= 2 and len(overlap) / max(
                            1, min(len(h_terms), len(s_terms))) >= 0.5)
                    if hit:
                        matched_idx, matched_row = idx, row
        if matched_idx is not None and matched_row is not None:
            try:
                hid = int((matched_row.get("hypothesis") or {}).get("id") or 0)
            except (TypeError, ValueError):
                hid = 0
            payload = dict(item.get("payload") or {})
            existing = _safe_int(payload.get("priority"), 0)
            effective = max(existing, max(60, 100 - 10 * matched_idx))
            payload["priority"] = effective
            payload["hypothesis_id"] = hid
            payload["hypothesis_rank"] = matched_idx + 1
            payload["hypothesis_priority"] = float(matched_row.get("priority") or 0.0)
            new_item = dict(item)
            new_item["payload"] = payload
            new_item["hypothesis_id"] = hid
            new_item["hypothesis_rank"] = matched_idx + 1
            new_item["priority"] = effective
            entries.append(((-effective, 0, matched_idx, pos), new_item))
        else:
            existing = _safe_int((item.get("payload") or {}).get("priority"), 0)
            entries.append(((-existing, 1, 1 << 30, pos), item))
    entries.sort(key=lambda pair: pair[0])
    return [item for _key, item in entries]


async def apply_hypothesis_ranking_to_plan(
    store: Any,
    task_id: str,
    plan_items: list[dict[str, Any]],
    ranked: Sequence[dict[str, Any]],
    *,
    explicit_refs: dict[int, Any] | None = None,
) -> list[dict[str, Any]]:
    """Re-order planned intents by hypothesis rank and persist dispatch priority.

    Writes ``priority`` / ``hypothesis_id`` / ``hypothesis_rank`` into each
    mapped intent node's payload so the blackboard claim order (priority DESC)
    and the backlog pull actually prefer the top-ranked hypotheses.
    """
    ordered = prioritize_plan_items_by_hypotheses(
        plan_items, ranked, explicit_refs=explicit_refs)
    for item in ordered:
        if not isinstance(item, dict) or not item.get("hypothesis_id"):
            continue
        iid = _safe_int(item.get("id"), 0)
        if iid <= 0:
            continue
        with contextlib.suppress(Exception):
            node = await store.get_node(iid) or {}
            payload = dict(node.get("payload") or {})
            merged = dict(item.get("payload") or {})
            payload["priority"] = max(
                _safe_int(payload.get("priority"), 0),
                _safe_int(merged.get("priority"), 0),
            )
            payload["hypothesis_id"] = item.get("hypothesis_id")
            payload["hypothesis_rank"] = item.get("hypothesis_rank")
            if "hypothesis_priority" in merged:
                payload["hypothesis_priority"] = merged.get("hypothesis_priority")
            item["payload"] = payload
            item["priority"] = payload["priority"]
            await store.update_node(iid, payload=payload)
    return ordered


async def _known_pattern_ids(store: Any, task_id: str) -> set[str]:
    """本任务已经实例化过的 pattern id（任何状态的假设都算，防止反复重开）。"""
    out: set[str] = set()
    lister = getattr(store, "list_nodes", None)
    nodes: list[dict[str, Any]] = []
    if callable(lister):
        with contextlib.suppress(Exception):
            nodes = await lister(task_id, kind="hypothesis", limit=500) or []
    if not nodes:
        fetch = getattr(store, "_fetchall", None)
        if callable(fetch):
            with contextlib.suppress(Exception):
                rows = await fetch(
                    "SELECT payload FROM exploration_nodes WHERE task_id=? AND kind='hypothesis'"
                    " ORDER BY id DESC LIMIT 500", (task_id,)) or []
                nodes = [dict(r) for r in rows]
    for node in nodes:
        p = node.get("payload") if isinstance(node, dict) else None
        if isinstance(p, str):
            with contextlib.suppress(Exception):
                p = json.loads(p)
        if not isinstance(p, dict):
            continue
        pid = p.get("source_pattern_id") or p.get("pattern_id") or p.get("source_pattern")
        if pid:
            out.add(str(pid))
    return out


async def planner_capability_transfer(
    store: Any,
    task_id: str,
    *,
    round_no: int = 1,
    limit: int = _TRANSFER_SUGGESTION_LIMIT,
    max_rounds: int = _TRANSFER_EARLY_ROUNDS,
) -> str:
    """开局轮次按当前任务 scope 检索能力迁移模式，只实例化为「未验证假设」。

    * scope 永远由 ``task_id`` 的持久化任务 scope 决定（空 scope 全部拒绝）；
    * 同一个 pattern 在本任务只实例化一次，已 refuted/confirmed 的不再复活；
    * 只接受模块返回的 verified=False / status=unverified 的假设，绝不写事实；
    * 任何异常返回空串，不阻塞规划。
    """
    try:
        if int(round_no or 0) > int(max_rounds or 0) or int(limit or 0) <= 0:
            return ""
        from qsight.core import capability_transfer as _ct

        patterns = await _ct.search_patterns(store, task_id=task_id, limit=int(limit))
        if not patterns:
            return ""
        known = await _known_pattern_ids(store, task_id)
        shown: list[tuple[int, dict[str, Any]]] = []
        for pattern in patterns:
            if not isinstance(pattern, dict):
                continue
            pid = str(pattern.get("id") or "")
            if not pid or pid in known:
                continue
            try:
                hyp = await _ct.instantiate_as_hypothesis(
                    store, pattern, task_id=task_id, persist=True)
            except Exception:
                continue
            if not isinstance(hyp, dict):
                continue
            # 只接受明确的未验证假设；任何 verified 标记都不进规划器提示。
            if (hyp.get("verified") is not False
                    or str(hyp.get("status") or "") != "unverified"):
                continue
            known.add(pid)
            shown.append((int(hyp.get("node_id") or 0), hyp))
            if len(shown) >= int(limit):
                break
        if not shown:
            return ""
    except Exception:
        return ""
    lines = [
        "## 跨任务能力迁移（**未验证假设**，只作待验证候选，不是事实/已授权能力）",
        "- 以下模式来自历史任务的已观察能力；换到本题是否成立未知，"
        "必须用当前 scope 内的一条实验判据确认或否证，不能直接当作结论或跳过验证。",
    ]
    for nid, hyp in shown:
        claim = str(hyp.get("claim") or hyp.get("hypothesis") or "").replace("\n", " ").strip()
        if len(claim) > 150:
            claim = claim[:150] + "…"
        tag = f"H#{nid} " if nid else ""
        lines.append(f"- {tag}[未验证] {claim}")
    lines.append("- 对应的开放假设已登记为 hypothesis 节点；不成立就在 finish_intent 里 refuted 关掉。")
    return "\n".join(lines)


def _cap_flag(value: Any) -> bool:
    if value is True:
        return True
    if isinstance(value, bool) or value is None:
        return False
    if isinstance(value, (int, float)):
        return value == 1
    return str(value).strip().lower() in {"true", "1", "yes", "y"}


def transferable_capability_nodes(nodes: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """Filter nodes to the only ones allowed to become transfer patterns.

    Fail-closed: a ``fact`` node whose payload is a capability ledger entry
    with status ``held`` + ``verified`` + ``observed`` and non-empty
    holder/verb/object (and some evidence).  Everything else is ignored.
    """
    out: list[dict[str, Any]] = []
    for node in nodes or []:
        if not isinstance(node, dict) or not node.get("id"):
            continue
        if str(node.get("kind") or "fact") != "fact":
            continue
        payload = node.get("payload")
        if isinstance(payload, str):
            try:
                payload = json.loads(payload)
            except Exception:
                continue
        if not isinstance(payload, dict):
            continue
        if str(payload.get("subtype") or "").strip().lower() != "capability":
            continue
        if str(payload.get("status") or "held").strip().lower() not in {"held", "holding"}:
            continue
        if not _cap_flag(payload.get("verified")) or not _cap_flag(payload.get("observed")):
            continue
        if not all(str(payload.get(k) or "").strip() for k in ("holder", "verb", "object")):
            continue
        evidence = str(payload.get("evidence") or "").strip()
        if not evidence:
            for k in ("detail", "summary", "observed_quote", "quote"):
                if str(payload.get(k) or node.get(k) or "").strip():
                    evidence = "1"
                    break
        if not evidence:
            continue
        out.append(node)
    return out


async def auto_register_capability_patterns(
    store: Any,
    task_id: str,
    *,
    limit: int = 20,
    now: Any = None,
) -> list[dict[str, Any]]:
    """Sediment verified held observed capabilities as sanitized transfer patterns.

    Called automatically from the task graph's ``collect`` (idle hot path) and
    ``finalize`` (task completion).  Guarantees:

    * only capability nodes passing ``transferable_capability_nodes`` are used;
    * the pattern scope is bound to the *current* task's persisted scope — an
      empty scope registers nothing (never creates an unrestricted pattern);
    * sanitization / secret redaction is delegated to
      ``capability_transfer.register_pattern``; raw evidence is not stored;
    * idempotent per (task, capability node): processed node ids are remembered
      in a per-task setting so repeated collect/finalize calls don't churn;
    * never raises — returns the newly registered patterns (possibly []).
    """
    try:
        from qsight.core import capability_transfer as _ct

        if not str(task_id or "").strip() or int(limit or 0) <= 0:
            return []
        task = await store.get_task(task_id) or {}
        if isinstance(task, str):
            with contextlib.suppress(Exception):
                task = json.loads(task)
        raw_scope = task.get("scope") if isinstance(task, dict) else None
        if isinstance(raw_scope, str):
            with contextlib.suppress(Exception):
                raw_scope = json.loads(raw_scope)
        scope = _ct._normalise_scope(raw_scope)
        if not scope:
            return []
        nodes = await store.list_nodes(task_id, kind="fact", limit=500) or []
        eligible = transferable_capability_nodes(nodes)
        if not eligible:
            return []
        key = f"task.capability_transfer_closed.{task_id}"
        raw_done = await store.get_setting(key, {}) or {}
        if isinstance(raw_done, str):
            with contextlib.suppress(Exception):
                raw_done = json.loads(raw_done)
        done: dict[str, str] = {}
        if isinstance(raw_done, dict):
            done = {str(k): str(v or "") for k, v in raw_done.items()}
        elif isinstance(raw_done, (list, tuple, set)):
            done = {str(x): "" for x in raw_done}
        registered: list[dict[str, Any]] = []
        changed = False
        for node in sorted(eligible, key=lambda n: _safe_int(n.get("id"), 0)):
            nid = str(_safe_int(node.get("id"), 0))
            if nid == "0" or nid in done:
                continue
            cap = dict(node.get("payload") or {})
            cap.setdefault("source_task", task_id)
            if not str(cap.get("evidence") or "").strip():
                cap["evidence"] = str(node.get("detail") or node.get("summary") or "")
            signals = cap.get("applicability_signals")
            if signals is None:
                signals = cap.get("signals")
            try:
                pattern = await _ct.register_pattern(
                    store, cap, source_task_id=task_id, scope=scope,
                    applicability_signals=signals,
                    source_node_id=_safe_int(node.get("id"), 0), now=now,
                )
            except Exception:
                done[nid] = ""
                changed = True
                continue
            done[nid] = str(pattern.get("id") or "")
            changed = True
            registered.append(pattern)
            if len(registered) >= int(limit):
                break
        if changed:
            with contextlib.suppress(Exception):
                await store.set_setting(key, done)
        if registered:
            with contextlib.suppress(Exception):
                await store.add_activity(
                    task_id, 0, 0, "system", "能力迁移模式自动注册",
                    f"从 {len(registered)} 个 held+verified+observed 能力自动生成脱敏模式"
                    f"（scope 绑定本任务；下一任务仅作为未验证假设）："
                    + "、".join(str(p.get("id")) for p in registered[:6]),
                    kind="system")
        return registered
    except Exception:
        return []


async def update_settled_hypothesis_posteriors(
    store: Any,
    task_id: str,
    *,
    limit: int = 20,
) -> int:
    """把已 confirmed/refuted 的假设 payload 用 info_gain.update_posterior 更新。

    只改 payload（prior/posterior/confidence/attempts/evidence），不改节点 state；
    状态仍由 finish_intent 的 _settle_hypothesis 决定，避免重复或抢状态。
    每个节点对同一结局只应用一次（posterior_outcome 幂等标记），返回本次更新数。
    旧数据没有 posterior 字段也兼容：缺省从 0.5 先验更新。
    """
    try:
        nodes = await store.list_nodes(task_id, kind="hypothesis", limit=300)
    except Exception:
        return 0
    if not isinstance(nodes, list):
        return 0
    from qsight.core import info_gain as _ig

    count = 0
    seen = 0
    for node in nodes:
        if not isinstance(node, dict) or not node.get("id"):
            continue
        state = str(node.get("state") or "")
        if state not in {"confirmed", "refuted"}:
            continue
        seen += 1
        if seen > int(limit or 20):
            break
        payload = node.get("payload")
        if isinstance(payload, str):
            with contextlib.suppress(Exception):
                payload = json.loads(payload)
        if not isinstance(payload, dict):
            payload = {}
        # 幂等：同一节点同一结局已更新过就不再叠乘贝叶斯因子。
        if str(payload.get("posterior_outcome") or "") == state:
            continue
        try:
            updated = _ig.update_posterior(payload, state)
        except Exception:
            continue
        merged = dict(payload)
        for key in ("prior", "posterior", "confidence", "attempts", "evidence"):
            if key in updated:
                merged[key] = updated[key]
        merged["posterior_outcome"] = state
        merged["posterior_source"] = "task.collect"
        try:
            await store.update_node(int(node["id"]), payload=merged)
        except Exception:
            continue
        count += 1
    return count


async def _dispatch_coverage(ctx: Any, store: Any, task_id: str, *, deep: bool = False) -> int:
    """覆盖驱动的派单（docs/220 P0-2/P0-5/P0-6）：清单补齐 / 参数发散 / 同模式横向。

    这些必须**挂在 refill 快路径上**：实测规划轮次很少（10 分钟 2 轮），只在 plan 里派的话
    覆盖率机制基本跑不起来。
    """
    from qsight.core import coverage as _cov
    from qsight.core import engagement as _eng

    # 收敛/目标全 proven：不再自动铺新面（参数发散/端点补齐/同模式横向/登录剧本都停）。
    if await _auto_dispatch_blocked(ctx, store, task_id):
        return 0
    # docs/257 P0-1：benchmark 也要吃覆盖派单（此前整段 return 0，authz/凭据/会话/登录/
    # 参数/端点/升级/前端/前缀在评测里全被禁用 → 覆盖面靠模型自觉）
    g = await _cov.gaps(store, task_id)
    made = 0

    async def _open(prefix: str) -> int:
        row = await store._fetchone(
            "SELECT COUNT(*) n FROM exploration_nodes WHERE task_id=? AND kind='intent'"
            " AND state IN ('open','running') AND summary LIKE ?", (task_id, prefix + "%"))
        return int((row or {"n": 0})["n"] or 0)

    # 活跃意图上限：自动派单不能一边“暂停低优”一边继续加新方向。
    await rebalance_active_intents(store, task_id, settings)
    _cap_c = max(1, int(getattr(settings, "max_open_intents", 12) or 12))
    _act_c = await store._fetchone(
        "SELECT COUNT(*) c FROM exploration_nodes WHERE task_id=? AND kind='intent'"
        " AND state IN ('open','running')", (task_id,))
    if int((_act_c["c"] if _act_c else 0) or 0) >= _cap_c:
        return 0

    # ① 端点清单补齐
    untested = list(g.get("untested") or [])
    if not deep and untested and await _open("端点清单补齐") == 0:
        batch = untested[:12]
        with contextlib.suppress(Exception):
            iid = await store.add_intent(
                task_id, ("端点清单补齐：对未打过的入口各发一条基线请求（只看状态码/长度/是否 401）"
                          + "；".join(batch[:4]))[:300], [], [], technique="sweep")
            node = await store.get_node(iid) or {}
            pv = dict(node.get("payload") or {})
            pv.update({"steps": 14, "priority": 83, "mode": "engagement", "endpoints": batch,
                       "script": [
                           {"n": 1, "do": "用 `probe_many(urls=[...])` 一次打这批入口的基线："
                                          + "、".join(batch[:12]),
                            "expect": "每个入口都拿到状态码（200/401/404/302）"},
                           {"n": 2, "do": "对 200 的入口取响应摘要（长度/关键字段）；401/403 记下要什么身份",
                            "expect": "能分出「匿名可读」与「需身份」两类"},
                           {"n": 3, "do": "把「匿名可读」入口写进 fact（路径+状态+长度+字段名）",
                            "expect": "fact 里有一条入口清单"}],
                       "done_when": f"{len(batch)} 个入口都拿到状态码"})
            await store.update_node(iid, payload=pv)
            await store.add_activity(task_id, iid, 0, "system", "端点清单补齐",
                                     f"覆盖 {g['coverage']:.0%}：{len(untested)} 个已知入口没打过 → 先铺面",
                                     kind="system")
            made += 1

    # ② 参数发散
    need = [p for p, m in (g.get("matrix") or {}).items()
            if m.get("baseline") and not m.get("params") and len(str(p).strip("/")) >= 3
            and not str(p).lower().endswith((".js", ".css", ".png", ".ico", ".html"))
            and not p.lower().startswith("/login") and not p.lower().startswith("/auth")][:6]
    if need:
        need = await _filter_param_sweep_paths(store, task_id, need)
    if not deep and need and await _open("参数发散") == 0:
        with contextlib.suppress(Exception):
            p0 = need[0]
            script = _cov.param_sweep(p0)
            iid = await store.add_intent(
                task_id, f"参数发散：{p0[:70]} 用通用参数词表做对照（命中差异即写 finding）"[:300],
                [], [], technique="params")
            node = await store.get_node(iid) or {}
            pv = dict(node.get("payload") or {})
            pv.update({"script": script, "steps": 12, "priority": 82, "mode": "engagement",
                       "force_matrix": True,
                       "done_when": "至少一个参数给出差异（或明确全部无差异）"})
            await store.update_node(iid, payload=pv)
            await store.add_activity(task_id, iid, 0, "system", "参数发散",
                                     f"`{p0[:60]}` 还没试过参数位 → 派通用参数词表对照", kind="system")
            made += 1

    # ③ 同模式横向
    rows = await store._fetchall(
        "SELECT id, title, severity, evidence, repro, verify_note FROM findings"
        " WHERE task_id=? AND COALESCE(status,'')<>'merged'"
        " ORDER BY id DESC LIMIT 20", (task_id,))
    if deep:
        rows = []                      # 深度模式：不再横向铺同模式
    for f in rows or []:
        # docs/325 P1-6：low/info 噪声（SPA 兜底/Tomcat 指纹/health 信息）不自动
        # 派生“同模式横向”；只有高/中/危或直接安全相关（认证/会话/数据/执行）才派。
        from qsight.core import goal_engine as _ge_sec

        if not _ge_sec.finding_actionable(dict(f)):
            continue
        if await _open(f"同模式横向：finding #{f['id']}") > 0:
            continue
        with contextlib.suppress(Exception):
            sibs = [p for p, m in (g.get("matrix") or {}).items()
                    if m.get("baseline") and not m.get("inject")][:6]
            iid = await store.add_intent(
                task_id, (f"同模式横向：finding #{f['id']}「{str(f['title'])[:46]}」—— "
                          "把同一手法套到同类入口（同前缀/同参数名/同类动作）上分别验证一遍")[:300],
                [], [], technique="copy")
            node = await store.get_node(iid) or {}
            pv = dict(node.get("payload") or {})
            pv.update({"steps": 12, "priority": 81, "mode": "engagement", "siblings": sibs,
                       "done_when": "同类入口逐个给出结论（命中/无差异）"})
            await store.update_node(iid, payload=pv)
            await store.add_activity(task_id, iid, 0, "system", "同模式横向",
                                     f"finding #{f['id']} 已确认 → 把同一手法套到同类入口",
                                     kind="system")
            made += 1
            break
    # ④ 登录剧本（docs/222 P0-5）：没有任何会话凭据 → 优先级最高的下一步是**拿身份**。
    # 没有第二个身份，越权/IDOR/后台/注入基线全都判不了（实测 credentials=0、登录 40 次无会话）。
    cred_row = await store._fetchone(
        "SELECT COUNT(*) n FROM credentials WHERE task_id=? AND"
        " (COALESCE(cookie,'')<>'' OR COALESCE(token,'')<>'')", (task_id,))
    n_cred = int((cred_row or {"n": 0})["n"] or 0)
    if n_cred == 0 and await _open("登录剧本") == 0:
        lrows = await store._fetchall(
            "SELECT path, url FROM exchanges WHERE task_id=? AND"
            " (lower(path) LIKE '%login%' OR lower(path) LIKE '%auth%' OR lower(path) LIKE '%signin%')"
            " AND status IN (200,302,303,400,401,405) ORDER BY id DESC LIMIT 3", (task_id,))
        if lrows:
            with contextlib.suppress(Exception):
                u0 = str(lrows[0]["url"] or lrows[0]["path"] or "")
                # 若已有"硬编码密钥/加密"类 finding → 直接用加密口令剧本（docs/224 P0-3）
                _enc = []
                with contextlib.suppress(Exception):
                    _enc = await _eng.encrypted_login_targets(store, task_id, limit=1)
                if _enc:
                    _t0 = _enc[0]
                    script = _eng.encrypted_login_playbook(
                        str(_t0.get("url") or u0), str(_t0.get("key_url") or ""))
                    _sum_l = (f"加密口令登录（finding #{_t0.get('finding')}：{str(_t0.get('title'))[:50]}）："
                              "取 key → 加密口令 → 登录 → 用会话访问鉴权接口")
                else:
                    script = _eng.login_playbook(u0)
                    _sum_l = (f"登录剧本：用 `probe_format` + 字段名/验证码/加密三件套登录 {u0[:70]}，"
                              "拿到会话后立刻用同一身份访问一个鉴权接口，再用匿名重放判定越权")
                iid = await store.add_intent(task_id, _sum_l[:300], [], [], technique="login")
                node = await store.get_node(iid) or {}
                pv = dict(node.get("payload") or {})
                pv.update({"script": script, "steps": max(10, 2 * len(script)),
                           "mode": "engagement", "priority": 87,
                           "done_when": "拿到会话（token/Set-Cookie）并用它访问到一个鉴权接口"})
                await store.update_node(iid, payload=pv)
                await store.add_activity(task_id, iid, 0, "system", "登录剧本",
                                         f"还没有任何会话凭据，发现登录入口 `{u0[:60]}` → 先拿身份",
                                         kind="system")
                made += 1

    # ⑤ 授权矩阵（docs/248 P0-2）：有对照身份了 → 把**全部已知端点 × 方法 × 身份**
    # 分批做对照。ARTEX 的 123 条发现里最大的类别就是"功能级授权缺失"——做法正是
    # 拿一个低权身份逐个端点对比。只对 1 个 401 路径做一次对照（旧 ⑤）产不出宽度。
    if n_cred > 0:
        with contextlib.suppress(Exception):
            crows = await store._fetchall(
                "SELECT id, COALESCE(NULLIF(label,''), NULLIF(username,''), 'cred') lbl"
                " FROM credentials WHERE task_id=? AND"
                " (COALESCE(cookie,'')<>'' OR COALESCE(token,'')<>'') ORDER BY id LIMIT 4",
                (task_id,))
            cred_ids = [int(c["id"]) for c in crows]
            known = [str(p) for p in (g.get("known") or []) if isinstance(p, str)]
            cand = [p for p in known if p.startswith("/") and not p.lower().endswith(
                (".js", ".css", ".png", ".jpg", ".ico", ".svg", ".woff", ".woff2", ".map",
                 ".html"))]
            _akey = _sk.task_key("authz_done", task_id)
            _adone: list[str] = []
            with contextlib.suppress(Exception):
                _adone = [str(x) for x in json.loads(
                    str(await store.get_setting(_akey, "[]") or "[]"))]
            batch = [p for p in cand if p not in _adone][:6]
            if cred_ids and batch and await _open("授权矩阵") == 0:
                host = ""
                with contextlib.suppress(Exception):
                    _r = await store._fetchone(
                        "SELECT url FROM exchanges WHERE task_id=? AND url LIKE 'http%'"
                        " ORDER BY id DESC LIMIT 1", (task_id,))
                    if _r:
                        from urllib.parse import urlsplit
                        _u = urlsplit(str(_r["url"]))
                        host = f"{_u.scheme}://{_u.netloc}"
                script_am = []
                _n = 1
                for _p in batch:
                    script_am.append(
                        {"n": _n,
                         "do": f"`probe_matrix(url=\"{host}{_p}\", methods=[\"GET\",\"POST\"], "
                               f"identities=[0, {', '.join(str(c) for c in cred_ids)}])`"
                               "：匿名 vs 各身份的对照（同一请求只换身份/方法）；"
                               "看差异表里哪些身份拿到了本不该拿到的状态码/数据",
                         "expect": "按身份/方法出现 401/403 与 200 的差异，或低权/匿名能读/写受控资源"})
                    _n += 1
                script_am.append(
                    {"n": _n,
                     "do": "对差异行写 `report_finding`：标题写清**功能级授权缺失/未授权访问**"
                           "（根因写进标题），证据带最小请求+响应+对照身份；"
                           "只读类按数据敏感度给 low/medium，可写/可改/可读管理或他人数据给 high；"
                           "同一个端点族可合并成一条（列出受影响端点），但不同根因分开写",
                     "expect": "每个异常端点/端点族有 finding 记录"})
                iid = await store.add_intent(
                    task_id,
                    ("授权矩阵：对 " + "、".join(p[:40] for p in batch[:4])
                     + " 等 " + str(len(batch)) + " 个端点做匿名×身份×方法对照")[:300],
                    [], [], technique="authz")
                node = await store.get_node(iid) or {}
                pv = dict(node.get("payload") or {})
                pv.update({"script": script_am, "steps": max(12, 2 * len(script_am)),
                           "priority": 85, "mode": "engagement", "force_matrix": True,
                           "endpoints": batch,
                           "done_when": "这些端点按身份/方法的差异结论已给出；异常已 report_finding"})
                await store.update_node(iid, payload=pv)
                await store.add_activity(
                    task_id, iid, 0, "system", "授权矩阵",
                    f"有对照身份 → 对 {len(batch)} 个已知端点做身份×方法对照", kind="system")
                _adone = list(dict.fromkeys(_adone + batch))
                with contextlib.suppress(Exception):
                    await store.set_setting(_akey, json.dumps(_adone, ensure_ascii=False))
                made += 1

    # ⑤b 凭据利用（docs/248 P0-4）：拿到凭据就要"用它读/改东西"，不能停在登记。
    # 每条凭据用一次（存 cred_used），避免重复派；密码型凭据要求先登录换成 cookie/token。
    if n_cred > 0:
        with contextlib.suppress(Exception):
            ckey = _sk.task_key("cred_used", task_id)
            _cdone: list[int] = []
            with contextlib.suppress(Exception):
                _cdone = [int(x) for x in json.loads(
                    str(await store.get_setting(ckey, "[]") or "[]"))]
            crows2 = await store._fetchall(
                "SELECT id, COALESCE(NULLIF(label,''), NULLIF(username,''), 'cred') lbl"
                " FROM credentials WHERE task_id=? ORDER BY id LIMIT 8", (task_id,))
            todo = [c for c in crows2 if int(c["id"]) not in _cdone][:2]
            if todo and await _open("凭据利用") == 0:
                script_cu = []
                _k = 1
                labels = []
                for c in todo:
                    labels.append(f"#{c['id']} {str(c['lbl'])[:30]}")
                    script_cu.append(
                        {"n": _k,
                         "do": f"用凭据 #{c['id']}（{str(c['lbl'])[:40]}，http_request 传 "
                               f"credential_id={c['id']}；若它是账号口令而非 cookie/token，先按登录流程"
                               "登录并 `record_credential` 成会话）访问一个需要身份的业务接口"
                               "（优先同权限可读的他人对象/管理面/配置），记录最小请求+响应",
                         "expect": "同身份能读到/改到什么；有没有越权数据或更高价值对象"})
                    _k += 1
                script_cu.append(
                    {"n": _k,
                     "do": "拿到的新会话/token/密钥立刻 `record_credential`（不要重复登录），"
                           "越权/数据泄露写 `report_finding`；没有新数据就写一条否定事实",
                     "expect": "凭据被用出结果（数据/权限/新凭据）或写明缺什么"})
                iid = await store.add_intent(
                    task_id, ("凭据利用：用 " + "、".join(labels) + " 去读/改受控数据并取证")[:300],
                    [], [], technique="credential")
                node = await store.get_node(iid) or {}
                pv = dict(node.get("payload") or {})
                pv.update({"script": script_cu, "steps": max(10, 2 * len(script_cu)),
                           "priority": 88, "mode": "engagement",
                           "done_when": "这些凭据都被用来访问过受控接口并给出结论/证据"})
                await store.update_node(iid, payload=pv)
                await store.add_activity(task_id, iid, 0, "system", "凭据利用",
                                         f"已有凭据 → 用 {'、'.join(labels)} 去访问/收割",
                                         kind="system")
                with contextlib.suppress(Exception):
                    await store.set_setting(
                        ckey, json.dumps(_cdone + [int(c["id"]) for c in todo]))
                made += 1

    # ⑤c 会话获取（docs/250 P0-4）：还没有 cookie/token 凭据，但已找到口令/令牌/管理面类
    #     finding → 立刻把它变成真实会话，而不是停在 candidate（14 的 admin/admin 就卡在这）。
    if n_cred == 0 and await _open("会话获取") == 0:
        with contextlib.suppress(Exception):
            frows_all = await store._fetchall(
                "SELECT id, title, severity, verify_state, evidence, repro, verify_note"
                " FROM findings WHERE task_id=?"
                " AND (title LIKE '%口令%' OR title LIKE '%密码%' OR title LIKE '%弱口令%'"
                " OR title LIKE '%token%' OR title LIKE '%cookie%' OR title LIKE '%会话%'"
                " OR title LIKE '%admin%' OR title LIKE '%管理员%' OR title LIKE '%登录%'"
                " OR title LIKE '%credential%'"
                " OR COALESCE(evidence,'') LIKE '%Set-Cookie%')"
                " ORDER BY CASE lower(trim(severity)) WHEN 'critical' THEN 0"
                " WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, id DESC LIMIT 20",
                (task_id,))
            from qsight.core import goal_engine as _ge_sec_s

            frows = [r for r in (frows_all or [])
                     if _ge_sec_s.finding_actionable(dict(r))][:2]
            if frows:
                script_s = []
                _m = 1
                labels_s = []
                for f in frows:
                    labels_s.append(f"#{f['id']} {str(f['title'])[:40]}")
                    script_s.append(
                        {"n": _m,
                         "do": f"用 finding #{f['id']}「{str(f['title'])[:60]}」里的口令/令牌/会话"
                               "信息真实登录一次（或直接带该会话访问管理/鉴权接口）：拿到真实"
                               " Set-Cookie/token 立刻 `record_credential`；再用该 credential_id "
                               "访问一个需要身份的业务接口（管理面/配置/他人对象）",
                         "expect": "拿到可用会话，或明确卡在验证码/加密/字段名/权限不足"})
                    _m += 1
                script_s.append(
                    {"n": _m,
                     "do": "用拿到的会话做越权/数据读取并写 `report_finding`；失败就写一条否定"
                           "事实并说明缺什么（不要只写'需要管理员'）",
                     "expect": "会话被验证可用，或负结论有据"})
                iid = await store.add_intent(
                    task_id, ("会话获取：把 " + "、".join(f"#{f['id']}" for f in frows)
                              + " 的口令/令牌变成真实会话")[:300], [], [], technique="session")
                node = await store.get_node(iid) or {}
                pv = dict(node.get("payload") or {})
                pv.update({"script": script_s, "steps": max(12, 2 * len(script_s)),
                           "priority": 89, "mode": "engagement", "finding_ids": [int(f["id"]) for f in frows],
                           "done_when": "这些 finding 的凭据已被真实用于登录/带会话访问并给出结论"})
                await store.update_node(iid, payload=pv)
                await store.add_activity(
                    task_id, iid, 0, "system", "会话获取",
                    f"已有口令/令牌类 finding（{'、'.join(labels_s)}）但没有会话 → 先拿会话",
                    kind="system")
                made += 1

    # ⑥ 升级验证（docs/224 P0-5）：已确认的洞要往"影响"推一步（medium/high → critical）
    up_rows = await store._fetchall(
        "SELECT id, title, severity, evidence, repro, verify_note FROM findings"
        " WHERE task_id=? AND COALESCE(status,'open')<>'closed'"
        " AND COALESCE(status,'')<>'merged'"
        " ORDER BY id DESC LIMIT 30", (task_id,))
    for f in up_rows or []:
        # docs/325 P1-6：只有 high/medium/critical 才自动进入升级链；low/info 必须
        # 在标题/证据里直接链到认证、会话、数据泄露或执行后果，否则不占升级预算。
        from qsight.core import goal_engine as _ge_sec

        if not _ge_sec.finding_actionable(dict(f)):
            continue
        # docs/327 P1：弱口令/已验证高危、用户枚举、key 泄露由 goal_engine 的
        # 专项跟进 Goal 派单（带 credential_id / probe_urls / scope 检查），
        # 这里不再重复派泛化的「升级验证」意图占预算。
        with contextlib.suppress(Exception):
            from qsight.core import high_value_followup as _hvf_sec

            if _hvf_sec.classify_finding(dict(f)):
                continue
        if await _open(f"升级验证：finding #{f['id']}") > 0:
            continue
        with contextlib.suppress(Exception):
            script_up = [
                {"n": 1, "do": f"用 finding #{f['id']}「{str(f['title'])[:50]}」去拿一个**更高价值**的东西："
                               "会话 / 他人对象 / 管理接口 / 配置或密钥明文（明确写清用哪条洞、带什么参数）",
                 "expect": "拿到新数据或新权限"},
                {"n": 2, "do": "把新证据（请求 + 响应原文）写进 `report_finding`，"
                               "并在标题里写出升级后的根因与影响（severity 相应提级）",
                 "expect": "finding 的 severity/影响范围被更新"},
                {"n": 3, "do": "若拿不到，写清卡在哪（缺身份/缺回显/缺参数）", "expect": "有结论"},
            ]
            iid = await store.add_intent(
                task_id,
                (f"升级验证：finding #{f['id']}「{str(f['title'])[:46]}」—— 用它拿会话/读鉴权接口/"
                 "他人对象/明文密钥，把影响做成更硬的证据")[:300], [], [], technique="upgrade")
            node = await store.get_node(iid) or {}
            pv = dict(node.get("payload") or {})
            pv.update({"script": script_up, "steps": 12, "priority": 80, "mode": "engagement",
                       "done_when": "拿到更高价值数据/权限并更新 finding，或写清卡点"})
            await store.update_node(iid, payload=pv)
            await store.add_activity(task_id, iid, 0, "system", "升级验证",
                                     f"finding #{f['id']}（{f['severity']}）→ 用它对更高价值的对象验证",
                                     kind="system")
            made += 1
            break

    # ⑦ 前端侦察（docs/226 P0-2）：每个 host 只要有 HTML/JS 资源且还没 harvest 过 → 派一次
    hrows = await store._fetchall(
        "SELECT DISTINCT host FROM exchanges WHERE task_id=? AND (resp_body LIKE '%<html%'"
        " OR resp_body LIKE '%<script%' OR url LIKE '%.js%') ORDER BY host LIMIT 4", (task_id,))
    if deep:
        hrows = []                     # 深度模式：不铺前端侦察
    for h in hrows or []:
        host = str(h["host"] or "")
        if not host:
            continue
        done = await store._fetchone(
            "SELECT COUNT(*) n FROM tool_runs WHERE task_id=? AND tool='harvest_frontend'"
            " AND target LIKE ?", (task_id, f"%{host}%"))
        if int((done or {"n": 0})["n"] or 0) > 0:
            continue
        if await _open("前端侦察") > 0:
            break
        scheme = "https"
        with contextlib.suppress(Exception):
            r2 = await store._fetchone(
                "SELECT url FROM exchanges WHERE task_id=? AND host=? AND url LIKE 'http%'"
                " ORDER BY id DESC LIMIT 1", (task_id, host))
            if r2 and str(r2["url"] or "").startswith("http://"):
                scheme = "http"
        base_u = f"{scheme}://{host}/"
        with contextlib.suppress(Exception):
            script_fe = [
                {"n": 1, "do": f"`harvest_frontend(url=\"{base_u}\", max_chunks=40)` —— 拉入口页引用的"
                               "全部 JS chunk（含懒加载 `./x.js`）并抽接口/路由/权限码",
                 "expect": "返回端点候选清单 + 读了多少 chunk"},
                {"n": 2, "do": "对抽出的接口做 `discover_endpoints(paths=[...])` 判活（只认 200/401/403，"
                               "排除 SPA 回退页）",
                 "expect": "活入口进资产"},
                {"n": 3, "do": "把'接口清单 + 命中路径'写一条 fact", "expect": "fact 里有入口清单"},
            ]
            iid = await store.add_intent(
                task_id, f"前端侦察 {host}：harvest_frontend 拉全部 JS chunk 抽真实接口"[:300],
                [], [], technique="frontend")
            node = await store.get_node(iid) or {}
            pv = dict(node.get("payload") or {})
            pv.update({"script": script_fe, "steps": 16, "priority": 86, "mode": "engagement",
                       "done_when": "该 host 的 JS chunk 已枚举、抽出的接口已判活并写 fact"})
            await store.update_node(iid, payload=pv)
            await store.add_activity(task_id, iid, 0, "system", "前端侦察",
                                     f"{host} 有 HTML/JS 但还没 harvest → 派剧本拉全量 chunk",
                                     kind="system")
            made += 1

    # ⑧ 前缀探测（docs/226 P0-4）：{API base}/api/{品牌词}/ —— 撞对模块前缀就会看到 401/200
    if not deep and await _open("前缀探测") == 0:
        with contextlib.suppress(Exception):
            cands = await _cov.brand_prefix_candidates(store, task_id, limit=6)
            if cands:
                host0 = ""
                with contextlib.suppress(Exception):
                    r3 = await store._fetchone(
                        "SELECT url FROM exchanges WHERE task_id=? ORDER BY id DESC LIMIT 1", (task_id,))
                    if r3 and str(r3["url"] or "").startswith("http"):
                        host0 = "/".join(str(r3["url"]).split("/")[:3])
                urls = [host0 + c for c in cands]
                script_px = [
                    {"n": 1, "do": "`probe_many(urls=[...])` 一次打这些候选前缀：" + "、".join(cands[:6]),
                     "expect": "出现 401/403/200（=模块存在）而不是 404"},
                    {"n": 2, "do": "对存在的前缀继续枚举子路径（user/login/token/list/get/query 等）",
                     "expect": "拿到真实业务接口（尤其非标准的 /api/ 模块）"},
                    {"n": 3, "do": "命中的接口做对照（`probe_matrix`）再写 finding", "expect": "可复现证据"},
                ]
                iid = await store.add_intent(
                    task_id, ("前缀探测：" + "、".join(cands[:4])
                              + "（撞模块前缀，401/200 即存在）")[:300], [], [], technique="prefix")
                node = await store.get_node(iid) or {}
                pv = dict(node.get("payload") or {})
                pv.update({"script": script_px, "steps": 12, "priority": 84, "mode": "engagement",
                           "prefix_candidates": cands,
                           "done_when": "候选前缀都给出状态码；存在的继续枚举子路径"})
                await store.update_node(iid, payload=pv)
                await store.add_activity(task_id, iid, 0, "system", "前缀探测",
                                         "由 API base × 品牌词生成候选前缀 → 先判存在性",
                                         kind="system")
                made += 1

    # ⑨ 维度补齐（docs/257 P2）：八维里为 0 的维度自动补一轮（每任务一次）
    if not deep and await _open("维度补齐") == 0:
        with contextlib.suppress(Exception):
            if True:
                _dims = g.get("dims") or {}
                missing = [d for d in ("params", "identity", "method", "encoding", "inject",
                                       "file", "business") if int(_dims.get(d) or 0) == 0]
                known_ep = [p for p in (g.get("known") or []) if isinstance(p, str)][:3]
                if missing and known_ep:
                    script_d = [
                        {"n": 1,
                         "do": "对这些入口按缺口维度各打一次（" + "、".join(missing) + "）："
                               + "、".join(f"`{p[:44]}`" for p in known_ep)
                               + "；用 `probe_matrix` / `probe_variants` / `probe_format` / "
                                 "`http_request` 做对照，同一请求只改一个维度",
                         "expect": "每个缺口维度至少 1 条差异或无差异结论"},
                        {"n": 2,
                         "do": "有差异→最小请求+响应写 `report_finding`；无差异→写事实"
                               "（哪一维、哪些值、为什么无差异），不要把同组合再打一遍",
                         "expect": "缺口维度被事实/发现覆盖"},
                    ]
                    iid = await store.add_intent(
                        task_id, ("维度补齐：缺 " + "、".join(missing) + "（"
                                  + "、".join(f"{p[:30]}" for p in known_ep) + "）")[:300],
                        [], [], technique="coverage")
                    node = await store.get_node(iid) or {}
                    pv = dict(node.get("payload") or {})
                    pv.update({"script": script_d, "steps": 12, "priority": 84,
                               "mode": "engagement", "missing_dims": missing,
                               "endpoints": known_ep,
                               "done_when": "缺口维度各至少测过一次并给出结论"})
                    await store.update_node(iid, payload=pv)
                    await store.add_activity(
                        task_id, iid, 0, "system", "维度补齐",
                        "八维缺口：" + "、".join(missing), kind="system")
                    made += 1

    if made:
        with contextlib.suppress(Exception):
            from qsight.core import event_log as _elog_cov

            await _elog_cov.append(store, task_id, "coverage.changed",
                                   {"made": int(made)}, actor="coverage_manager")
    return made


async def _dispatch_chain_steps(store: Any, task_id: str,
                                plan_items: list[dict[str, Any]] | None) -> int:
    """链推进的确定性派单（docs/197 P0-1）。

    有未完成的链、且当前没有意图锚定它的下一步 → 直接派"链的下一步"。
    不花 LLM，也不等 planner；`plan` 与 `refill` 都调用它（幂等：
    同一 (task, chain, step) 在途时不会重复派）。
    """
    import os as _os_legacy_chain
    if str(_os_legacy_chain.environ.get("QS_LEGACY_CHAIN_GOALS", "0")).lower() not in (
            "1", "true", "yes", "on"):
        # LLM-led campaign: no deterministic chain-step dispatch.
        return 0
    from qsight.core import chains as _chains

    # 模式（docs/218 P0-2）：通用真实场景里 chain 的步骤文本不能说"取 flag/提交 flag"，
    # 否则 planner/worker 会把旧链原样念出来（实测 40/133 条意图仍在追 flag）。
    _bench = True
    with contextlib.suppress(Exception):
        from qsight.core import engagement as _eng_c

        _bench = (await _eng_c.mode_for_task(store, task_id)) == "bench"

    # 修账（docs/199 P0-1）：先让"已 done 但 cursor 没动"的链对齐，再派单。
    with contextlib.suppress(Exception):
        await _chains.heal_stale(store, task_id)

    # 在途意图里已经锚定了哪些 (链, 步)
    live: set[int] = set()
    for it in await store.list_nodes(task_id, kind="intent", limit=200):
        pl = _chains._payload({"payload": it.get("payload")})
        if str(it.get("state")) in {"open", "running"} and pl.get("chain_id"):
            live.add(int(pl["chain_id"]))
    made = 0
    for ch in await _chains.list_open(store, task_id, limit=6):
        cid = int(ch["id"])
        if cid in live:
            continue
        step = await _chains.next_step(store, cid)
        if not step:
            continue
        if not _bench:
            # 通用模式：把"定位/提交 flag"这类步骤换成"证明影响/写 finding"（docs/218 P0-2）
            _gen = _chains._generic_steps([dict(step)])
            if _gen:
                step = {**step, **_gen[0]}
        cur = int(_chains._payload(ch).get("cursor") or 0)
        # 同一步已经派过很多次还没成 → 强制换策略（blocked 链交给 planner），
        # 而不是无限重派同一个动作（docs/199 P2）。
        with contextlib.suppress(Exception):
            row = await store._fetchone(
                "SELECT COUNT(*) n FROM exploration_nodes WHERE task_id=? AND kind='intent'"
                " AND json_extract(payload,'$.chain_id')=? AND json_extract(payload,'$.chain_step')=?"
                " AND state IN ('done','blocked')", (task_id, cid, cur))
            if int((row or {"n": 0})["n"] or 0) >= 3:
                await _chains.block(store, cid, f"第 {cur + 1} 步重复 {row['n']} 次未推进，换策略")
                continue
        # 结果动作的前提（docs/199 P0-2）：没有 flag 值就不要派"提交"，
        # 回退一格去补前置 —— 但**同一 result 步回退 2 次就停**（docs/204 P0-3）：
        # 继续回退只会和 heal 互相抵消（实测一条链空转 20 次）。
        if (str(step.get("kind") or "") == "result" and _bench
                and not await _chains.result_ready(store, task_id)):
            _pl_ch = _chains._payload(ch)
            if int(step.get("rewinds") or 0) >= 2 or int(_pl_ch.get("medium_tries") or 0) >= 2:
                # 换介质也不行 → 放弃这条链，把预算让给别的（docs/209 P1-1）
                await _chains.block(store, cid, "结果动作前提反复不成立，且换介质无效")
                with contextlib.suppress(Exception):
                    await _chains.save(store, cid,
                                       {**_pl_ch, "abandoned": True,
                                        "blocked_on": "无可用 flag 路径"}, state="blocked")
                continue
            _pl_ch["medium_tries"] = int(_pl_ch.get("medium_tries") or 0) + 1
            with contextlib.suppress(Exception):
                await _chains.save(store, cid, _pl_ch)
            with contextlib.suppress(Exception):
                await _chains.add_constraint(store, cid, on=f"step{cur + 1}",
                                             kind="premise", text="还没有可用 flag 值",
                                             task_id=task_id)
                await _chains.rewind(store, cid, task_id=task_id)
            # 换介质（docs/209 P1-1）：用另一个端点（surface / finding 证据里的 URL）取同一目标物，
            # 而不是重复"补前置"那句空话。
            with contextlib.suppress(Exception):
                from qsight.core import packets as _pk2

                _urls: list[str] = []
                for _row in await store._fetchall(
                        "SELECT value, url FROM assets WHERE last_task=? AND type IN ('surface','endpoint')"
                        " ORDER BY id DESC LIMIT 6", (task_id,)):
                    _u = str(_row["url"] or _row["value"] or "")
                    if _u.startswith("http") and _u not in _urls:
                        _urls.append(_u)
                for _fr in await store._fetchall(
                        "SELECT evidence FROM findings WHERE task_id=?"
                        " AND verify_state='verified' AND COALESCE(status,'')<>'merged'"
                        " ORDER BY id DESC LIMIT 5",
                        (task_id,)):
                    _urls += [u for u in _pk2.urls_in({"evidence": _fr["evidence"] or ""})
                              if u not in _urls]
                if _urls:
                    if _bench:
                        _sum2 = (f"换介质取目标物（chain#{cid}）：改用 `{_urls[0][:90]}` "
                                 f"读/导出同一份数据，看是否出现 flag 形态")
                        _dw = "该介质里出现 flag 形态，或明确说明它也不含目标物"
                    else:
                        _sum2 = (f"换介质验证影响（chain#{cid}）：改用 `{_urls[0][:90]}` "
                                 "读同一类数据，看是否拿到不该读的对象/字段")
                        _dw = "该介质里拿到不该读的数据（他人对象/配置/文件），或明确说明它也不可读"
                    _iid_m = await store.add_intent(task_id, _sum2[:300], [], [])
                    with contextlib.suppress(Exception):
                        _nm = await store.get_node(_iid_m) or {}
                        _pm = dict(_nm.get("payload") or {})
                        _pm.update({"chain_id": cid, "priority": 85, "steps": 16,
                                    "done_when": _dw})
                        await store.update_node(_iid_m, payload=_pm)
                    plan_items.append({"id": _iid_m, "summary": _sum2[:300],
                                       "asset_ids": [], "payload": _pm})
                    done = False
            continue
        summary = f"推进链 chain#{cid} 第 {step.get('n')} 步：{step.get('do')}"
        if plan_items is not None and any(
                str(p.get("summary") or "") == summary for p in plan_items):
            continue
        iid = await store.add_intent(task_id, summary[:300], [], [])
        payload = {"chain_id": cid, "chain_step": cur, "priority": 88, "steps": 20,
                   "done_when": "链这一步的后果已经拿到（读到/改到/执行到），"
                                "或明确说明卡在哪一类（param/premise/direction/env）"}
        with contextlib.suppress(Exception):
            node = await store.get_node(iid) or {}
            pl = dict(node.get("payload") or {})
            pl.update(payload)
            await store.update_node(iid, payload=pl)
        if plan_items is not None:
            # **payload 必须跟着意图一起传给 worker**（docs/199 P0-1）：
            # 旧实现只传 {id,summary}，worker 拿不到 chain_id → finish_intent 不 advance
            # → 同一步被反复重派。
            plan_items.append({"id": iid, "summary": summary[:300], "asset_ids": [],
                               "payload": payload})
        made += 1
        live.add(cid)
        with contextlib.suppress(Exception):
            await store.add_activity(
                task_id, iid, 0, "system", "链推进派单",
                f"chain#{cid} 第 {step.get('n')} 步（{step.get('kind')}）："
                f"{str(step.get('do'))[:90]}", kind="system")
    return made


async def effective_worker_count(store: Any, task_id: str, settings: Any) -> int:
    """Honor the per-task ``max_workers`` (was written by the API but ignored).

    Falls back to ``settings.worker_count`` for old rows / rows with 0.
    Clamped to 1..16 to match the API schema and avoid a bad row exhausting
    the event loop / LLM semaphore.
    """
    try:
        row = await store._fetchone(
            "SELECT max_workers FROM tasks WHERE id=?", (str(task_id or ""),))
        mw = int((row["max_workers"] if row is not None else 0) or 0)
        if mw > 0:
            return max(1, min(16, mw))
    except Exception:
        pass
    return max(1, int(getattr(settings, "worker_count", 6) or 6))


def build_task_graph(*, store: Any, settings: Settings, model: BaseChatModel, ctx: ToolContext,
                     worker_subgraph: Any = None, checkpointer: Any = None, task_id: str = "",
                     goal: str = "", scope: str = "", agent_prompt: str = "",
                     goals_prompt: str = "", worker_factory: Any = None,
                     reviewer_model: Any = None):
    """构建任务图。

    `worker_subgraph` 是"一个共享的 worker 子图"（老用法，测试里常见）；
    `worker_factory(intent_id) -> compiled graph` 是**按意图派生上下文**的新用法：
    每个意图拿一份独立的 ToolContext 与工具集，避免并发时的归因/会话串味（见 docs/81 A1）。
    给了 factory 就优先用 factory。
    """

    async def intake(state: TaskState) -> dict[str, Any]:
        # 环境自检（docs/177 A2）：开局就把"这台机器能跑什么"写成事实，
        # 免得模型在 bash 里撞 965 次 exit=1 才知道没有 ls。
        with contextlib.suppress(Exception):
            from qsight.core import shellenv as _sh

            await store.record_fact(
                task_id, 0, _sh.capability_fact(),
                "开局环境自检：不可用的命令不要反复尝试，用等价工具或 python 现写。",
                synthetic=True)
        existing = [n for n in await store.list_nodes(task_id, kind="goal", limit=50)]
        if existing:
            return {"goals": [{"id": n["id"], "summary": n["summary"]} for n in existing]}
        # 模式（docs/216 P0-A）：评测 vs 通用真实场景。flag 语义只在评测模式下启用。
        with contextlib.suppress(Exception):
            from qsight.core import engagement as _eng

            _eng.set_mode(ctx, _eng.task_mode(None, title=str(state.get("title") or "")))
            _eng.set_mode(ctx, await _eng.ensure_mode(ctx))
        system = render_system("goals", {"engagement": goal, "scope": scope},
                               override=goals_prompt or None)
        resp = await call_model(model, [SystemMessage(system), HumanMessage("输出 JSON。")],
                                store, task_id=task_id, role="goals", purpose="intake")
        data = _parse_json(str(resp.content or ""))
        goals = [g.strip() for g in (data.get("goals") or []) if isinstance(g, str) and g.strip()][:5]
        if not goals:
            goals = [
                f"确认 {scope} 的可达服务与指纹",
                "枚举暴露的 HTTP 入口与参数",
                "验证一个可疑输入点的安全性",
            ]
        # 目标锚定（docs/227）：如果用户的目标本身是"拿权限/拿 shell/RCE"，而分解出来的
        # 5 条里没有一条属于 access 类 → 把原目标补成一条 access 目标，避免"分解跑偏 +
        # 证据判据松"把任务 6 分钟就标成 goals_proven。
        with contextlib.suppress(Exception):
            from qsight.core import engagement as _engG

            if _engG.goal_kind(goal) == "access" and not any(
                    _engG.goal_kind(x) == "access" for x in goals):
                goals.append(str(goal)[:200])
            # findall 也一样：用户目标就是"找全漏洞"，分解时不能被拆成"拿 flag/拿权限"。
            if _engG.goal_kind(goal) == "findall" and not any(
                    _engG.goal_kind(x) == "findall" for x in goals):
                goals.append(str(goal)[:200])
        out = []
        for g in goals:
            # 目标类型落库（docs/216 P0-A）：类型决定"什么算证明"，
            # 否则通用任务只能等 flag（这轮 5 个目标全停在 open）。
            _kind = "surface"
            with contextlib.suppress(Exception):
                from qsight.core import engagement as _eng

                _kind = _eng.goal_kind(g)
            nid = await store.add_node(task_id, "goal", g[:200], state="open",
                                      payload={"kind": _kind})
            out.append({"id": nid, "summary": g[:200]})
        await store.add_activity(task_id, 0, 0, "goals", "目标分解完成",
                                 f"共 {len(out)} 个目标", kind="system")
        # 题面线索 → 假设（docs/201 P0-3）：在"开打"之前先把题面点名的攻击面摆出来。
        with contextlib.suppress(Exception):
            from qsight.core import hypotheses as _hyp

            await _hyp.seed(store, task_id, goal)
        return {"goals": out}

    async def plan(state: TaskState) -> dict[str, Any]:
        # Approved out-of-scope egress grants are authoritative state: surface them
        # to the planner and re-open intents that were blocked only because the
        # target's port/host was not allowed (before the guard-loop breaker runs).
        _egress_block = ""
        with contextlib.suppress(Exception):
            from qsight.core import egress_approval as _egress

            _egress_reopened = await _egress.reopen_egress_denied_intents(store, task_id)
            _egress_block = await _egress.approved_grants_block(store, task_id)
            if _egress_reopened:
                await store.add_activity(
                    task_id, 0, 0, "system", "已批准的出网审批重新打开被拦意图",
                    "intent ids: " + ", ".join(f"#{i}" for i in _egress_reopened),
                    kind="system")
        # planner 用裁剪过的态势：只给"与未证明目标相关 + 最近"的事实，避免 prompt 膨胀
        ov = await store.overview(task_id, focus=True)
        rnd = int(state.get("round", 0)) + 1
        # 收敛/全目标 proven：确定性自动派单（覆盖/参数/authz/监督/链/补位）全部停；
        # LLM planner 仍受 _converge_cap 限流，并保留“报告/收口”类收尾动作。
        _goals_proven_only = _goals_all_proven(ov)
        if _goals_proven_only:
            # LLM planner may still propose new exploration despite all goals
            # proven.  Put it into converge mode (cap 1) and, in the item loop,
            # keep only report/closure work; otherwise cooldown rounds turn
            # into fresh scans and the task never reaches terminal state.
            ctx.extra.setdefault("task_memo", {})["converge"] = True
        _auto_stop = await _auto_dispatch_blocked(ctx, store, task_id, ov=ov)
        # docs/262：超过 deep_mode_round 轮 → 深度模式（停广度、保验证/链、强制换假设类）
        _deep = int(state.get("round", 0)) >= int(getattr(settings, "deep_mode_round", 2) or 2)
        # docs/343/345：planner 本轮 0 条可派发意图不是任务终态。
        # 只有在显式预算耗尽 / 用户停止 / 窗口结束 / 确认无法恢复时才允许收尾；
        # 其它零派发统一进入 needs_replan → recovery → 重试规划（见 plan 末尾与 finalize 守卫）。
        _needs_recovery = False
        _recovery_reason = ""
        _budget_stop = False
        _entered_replan = False
        # 硬 loop breaker：最近 N 条意图全被 guard 拦、且没有活动意图，停止空转。
        with contextlib.suppress(Exception):
            _limit = int(getattr(settings, "guard_loop_blocked_to_stop", 0) or 0)
            if await _pc.guard_loop_tripped(store, task_id, limit=_limit):
                await store.add_activity(
                    task_id, 0, 0, "system", "guard 循环熔断",
                    f"最近 {_limit} 条意图全部被拦且无 open/running：停止补派，"
                    "输出当前证据与卡点，交人工/下一轮换机制。", kind="system")
                return {"plan": [], "done": True, "terminal": "guard_loop",
                        "plan_note": f"guard_loop_blocked({_limit})", "round": rnd,
                        "intents": []}
        # 证据齐备就收尾（docs/216 P0-A）：通用任务没有 flag，判据是"每个目标都有证据"。
        with contextlib.suppress(Exception):
            from qsight.core import engagement as _eng0

            if await _eng0.check_completion(ctx, allow_stop=False):
                _ok, _prog = await _eng0.all_proven(store, task_id)
                await store.add_activity(
                    task_id, 0, 0, "system", "目标证据齐备，收尾",
                    f"目标 {_prog} 全部有证据 → 停止探索，输出结论/报告", kind="system")
                return {"plan": [], "done": True, "terminal": "evidence_satisfied",
                        "plan_note": f"evidence_satisfied({_prog})", "round": rnd,
                        "intents": []}
        # 交付物已满足 → 立刻收尾（docs/144）。原来只有"里程碑没满就不许标完成"这一向，
        # 反向没有：16 号 1/1 记分后仍按"可能有第二个 flag"继续探索 19 分钟、290 次工具。
        with contextlib.suppress(Exception):
            _prog = str(await store.get_setting(_sk.task_key("bench_flags", task_id), "") or "")
            if "/" in _prog:
                _c, _, _t = _prog.partition("/")
                if int(_t or 0) > 0 and int(_c or 0) >= int(_t or 0):
                    await store.add_activity(
                        task_id, 0, 0, "system", "交付物已满足，立刻收尾",
                        f"平台进度 {_prog}：目标物已全部交付 → 停止探索，写结论与报告",
                        kind="system")
                    return {"plan": [], "done": True, "terminal": "objective_satisfied",
                            "plan_note": f"objective_satisfied({_prog})", "round": rnd,
                            "intents": []}
        budget_note = ""
        # 任务级预算：默认"软"——把用量摆出来让 planner 自己决定收尾还是继续；
        # 只有显式把 task_budget_hard 打开才会强制结束（默认不限制模型）。
        budget = int(getattr(settings, "task_max_llm_calls", 0) or 0)
        row = await store._fetchone("SELECT COUNT(*) AS n FROM llm_records WHERE task_id=?",
                                    (task_id,))
        used = int(row["n"] or 0) if row else 0
        if budget > 0 and used >= budget and not state.get("goals_done"):
            if bool(getattr(settings, "task_budget_hard", False)):
                await store.add_activity(task_id, 0, 0, "system", "预算耗尽收尾",
                                         f"本任务已调用模型 {used} 次（硬上限 {budget}），结束任务",
                                         kind="system")
                return {"plan": [], "done": True, "terminal": "budget_exhausted",
                        "plan_note": f"budget_exhausted({used})", "round": rnd, "intents": []}
            budget_note = (f"\n\n## 预算用量（客观事实）\n"
                           f"- 本任务已调用模型 {used} 次，软上限 {budget} 次。\n"
                           f"- 继续派新意图会继续消耗；若已有证据足以支撑目标，"
                           f"收尾也是合理选择。怎么取舍由你判断。")
        # Token 硬预算：与上面的调用次数硬上限同一边界生效；用量直接读
        # llm_records，避免自适应账本只在 plan 回写而错过本次收尾。
        from qsight.core.adaptive_budget import hard_token_budget_stop

        _tok_stop, _tok_used, _tok_budget = await hard_token_budget_stop(
            store, task_id, settings, goals_done=bool(state.get("goals_done")))
        if _tok_stop:
            await store.add_activity(
                task_id, 0, 0, "system", "token 预算耗尽收尾",
                f"本任务已消耗 {_tok_used:,} tokens（硬上限 {_tok_budget:,}），结束任务",
                kind="system")
            return {"plan": [], "done": True, "terminal": "budget_exhausted",
                    "plan_note": f"token_budget_exhausted({_tok_used}/{_tok_budget})",
                    "round": rnd, "intents": []}
        # token 预算（docs/122 P2-9）：QS_TASK_TOKEN_BUDGET 原来纯装饰 ——
        # 实测 09 用了 12.77M（预算的 8.5 倍）仍然照跑。取数逻辑在 planner_context。
        _bnote, _converge = await _pc.budget_state(store, task_id, settings)
        budget_note += _bnote
        if _converge:
            ctx.extra.setdefault("task_memo", {})["converge"] = True
        # docs/36x：自适应预算 STOP 的可执行终态钩子。
        # 旧行为 = 只写 memo["converge"]（planner 下一轮限流 1 条继续收口），任务不会结束。
        # adaptive_stop_action="stop" 时，在下一次规划边界把 STOP 落成 budget_exhausted 终态
        # （不打断在途 worker；默认仍是 converge，避免没有预算配置时悄悄硬停）。
        from qsight.core.adaptive_budget import adaptive_terminal_stop, state_from_memo

        _memo_all = ctx.extra.get("task_memo") if isinstance(ctx.extra.get("task_memo"), dict) else {}
        _ab_stop, _stop_reason = adaptive_terminal_stop(
            _memo_all, action=getattr(settings, "adaptive_stop_action", "converge"))
        if _ab_stop and not state.get("goals_done"):
            _memo_ab = state_from_memo(_memo_all)
            await store.add_activity(
                task_id, 0, 0, "system", "自适应预算 STOP 收尾",
                f"决策=stop（{_stop_reason}）；tokens={_memo_ab.get('tokens_used')}/"
                f"{_memo_ab.get('token_budget')} rounds={_memo_ab.get('rounds')} "
                f"stagnation={_memo_ab.get('stagnation_rounds')}；按 adaptive_stop_action=stop "
                "以 budget_exhausted 终态收尾（不打断在途 worker）", kind="system")
            return {"plan": [], "done": True, "terminal": "budget_exhausted",
                    "plan_note": f"adaptive_stop({_stop_reason})", "round": rnd,
                    "intents": []}
        hints = _take_hints(task_id)
        # 用户纠偏：持久化的纠偏内容在下一轮 plan 消费一次；旧意图已暂停，
        # 旧主线已关闭，planner 必须按纠偏重新规划。
        try:
            _corr = list(await store.get_setting(f"task.user_corrections.{task_id}", []) or [])
            if _corr:
                hints = list(hints) + [
                    f"用户纠偏（旧意图已暂停；必须只按此重新规划）: {c}" for c in _corr
                ]
                await store.set_setting(f"task.user_corrections.{task_id}", [])
        except Exception:
            pass
        # 技术栈指纹 → 已知打法：直接从已确认事实里识别，避免 planner 反复盲猜路径
        fact_blob = " ".join(
            f"{f.summary} {f.detail or ''}" for f in ov.recent_facts[-12:]) or ""
        tech = _fingerprints(fact_blob + " " + ov.render())
        system = render_system("planner", {
            "goal": goal, "scope": scope, "overview": ov.render(),
            "max_intents": settings.planner_max_intents,
            "chain_view": await _pc.chain_view(store, task_id),
            "mode": str((getattr(ctx, "extra", None) or {}).get("task_mode") or "general"),
            "success_criteria": str((getattr(ctx, "extra", None) or {}).get("success_criteria") or ""),
        }, override=agent_prompt)
        # 通用模式：把上下文中残留的 "flag" 术语改写成"目标物"（docs/218 P0-2）
        with contextlib.suppress(Exception):
            from qsight.core import engagement as _eng_s0

            if not _eng_s0.is_bench(ctx):
                system = _eng_s0.scrub_flag(system)
        if _egress_block:
            system += "\n\n" + _egress_block
        # docs/345：TaskDirector 收敛 —— solver_controller 是 planner 唯一的决策/上下文源。
        # 每轮 plan 只 tick 一次：成功 → planner 只拿到 base（目标/范围/态势）+ 安全/范围约束
        # + 唯一 NextAction 契约；旧的 advisory 上下文块仍会执行（保留其状态回写等副作用），
        # 但文本不再拼进 prompt。tick 不可用/异常 → 保留旧的上下文与 planner_round 回退路径。
        _base_system = system
        from qsight.core import campaign_v2 as _cv2_loop
        _single_loop = _cv2_loop.single_loop_enabled()
        _solver_tick: dict[str, Any] = {}
        _solver_block = ""
        # 认知钩子失败可见（docs/345 §10）：solver_controller.tick 的异常不再被静默吞掉；
        # 返回默认 {} 时下面自动走旧 planner_round 回退，失败写 activity + fallback 计数。
        if not _single_loop:
            _tick_res = await _hooks.safe_hook(
                store, task_id, "solver_controller.tick",
                module="qsight.core.solver_controller", attr="tick",
                args=(store, task_id),
                kwargs={"goal": goal, "scope": scope, "settings": settings, "source": "plan"},
                default={}, source="qsight.core.solver_controller", kind="planner")
            if isinstance(_tick_res.value, dict):
                _solver_tick = _tick_res.value
            if _solver_tick:
                _ren_res = await _hooks.safe_hook(
                    store, task_id, "solver_controller.render",
                    module="qsight.core.solver_controller", attr="render_context",
                    args=(store, task_id),
                    kwargs={"max_chars": 2800, "tick": _solver_tick},
                    default="", source="qsight.core.solver_controller", kind="planner")
                if isinstance(_ren_res.value, str):
                    _solver_block = _ren_res.value
        _controller_mode = bool(_solver_block)
        if _controller_mode:
            # 旧上下文块的副作用照常执行（覆盖台账/监督/约束写回等），
            # 但其提示文本进入丢弃区，不再与 NextAction 竞争。
            system = ""
        # docs/263：事件日志投影 + 持久 Goal/Workflow（DSH session-log 式事实源）
        with contextlib.suppress(Exception):
            from qsight.core import event_log as _elog
            from qsight.core import goal_engine as _ge
            from qsight.core import workflows as _wf

            if not _auto_stop:
                await _ge.ensure_chain_goals(store, task_id)
            _proj = await _elog.project(store, task_id)
            _ptxt = _elog.render(_proj, goal_limit=6)
            if _ptxt:
                system += "\n\n" + _ptxt
            for _g in (_proj.get("open_goals") or [])[:2]:
                _wtxt = _wf.render(str(_g.get("workflow") or "last_mile"), limit=6)
                if _wtxt:
                    system += "\n\n" + _wtxt
        # 题面线索 → 假设视图（docs/201 P0-3）：没有这一层，题面里的"内网数据库/我指定
        # 模型地址/deploy signing key"这类**攻击面线索**就完全用不上。
        with contextlib.suppress(Exception):
            from qsight.core import hypotheses as _hyp

            _hv = await _hyp.render(store, task_id)
            if _hv:
                system += "\n\n" + _hv
            _ov = await _hyp.render_off_task(store, task_id)
            if _ov:
                system += "\n\n" + _ov
        # 跨任务能力迁移：只在开局轮次、按任务持久 scope 检索；实例化出来的是
        # **未验证假设**（hypothesis 节点），不是事实，也不是已授权能力。
        # 失败/无模式时不加任何文字（suppress 避免迁移库拖垮规划器）。
        with contextlib.suppress(Exception):
            _ct_block = await planner_capability_transfer(store, task_id, round_no=rnd)
            if _ct_block:
                system += "\n\n" + _ct_block
        # 专用工具可发现性（docs/197 P1-1）：把"还没用过的专用工具"直接摆出来
        with contextlib.suppress(Exception):
            _un = await _pc.unused_tools(store, task_id)
            if _un:
                system += "\n\n" + _un
        # 派单质量反馈（docs/206 P0-2）：把"被拦意图的零产出率"直接给规划者看
        with contextlib.suppress(Exception):
            _dq = await _pc.dispatch_quality(store, task_id)
            if _dq:
                system += "\n\n" + _dq
        # ROI（docs/206 P2）：本题到目前为止"花了多久、换来多少能变现的东西"
        with contextlib.suppress(Exception):
            _roi = await _pc.effort_roi(store, task_id)
            if _roi:
                system += "\n\n" + _roi
        
        if tech:
            system += ("\n\n## 已识别的技术栈（客观事实，仅作参考）\n"
                       + "\n".join(f"- {t}" for t in tech)
                       + "\n打法由执行者按技能包/经验库决定；你只需决定往哪个方向推进。")
        if budget_note:
            system += budget_note
        # docs/253 C1/C2/C3：规划者也能看到利用账本、手法卡与历史经验（不重复注入历史经验）
        with contextlib.suppress(Exception):
            from qsight.core import exploit_ledger as _el

            _lb = await _el.render(store, task_id, limit=8)
            if _lb:
                system += "\n\n" + _lb
        with contextlib.suppress(Exception):
            from qsight.core import attack_tree as _at

            _tree = await _at.render(store, task_id, limit=6)
            if _tree:
                system += "\n\n" + _tree
        with contextlib.suppress(Exception):
            from qsight.core import tactic_cards as _tc

            _cards = _tc.render(f"{goal} {scope}", limit=1)
            if _cards:
                system += "\n\n" + _cards
        with contextlib.suppress(Exception):
            from qsight.core import pentest_domains as _pd

            _dctx = _pd.render_domain_context(f"{goal} {scope}")
            if _dctx:
                system += "\n\n" + _dctx
        def _brief_ctx() -> str:
            from qsight.core import brief_hypotheses as _bh

            return _bh.render_context(_bh.analyze_brief(f"{goal}\n{scope}"), limit=1200)

        system += await _hooks.safe_text(
            store, task_id, "brief_hypotheses.render_context", _brief_ctx,
            source="qsight.core.brief_hypotheses")
        system += await _hooks.safe_text(
            store, task_id, "world_state.render_context",
            module="qsight.core.world_state", attr="render_context",
            args=(store, task_id), kwargs={"limit": 6, "max_chars": 1000},
            source="qsight.core.world_state")
        system += await _hooks.safe_text(
            store, task_id, "source_first.planner_context",
            module="qsight.core.source_first", attr="planner_context",
            args=(store, task_id),
            kwargs={"workdir": getattr(ctx, "workdir", None),
                    "brief": f"{goal}\n{scope}", "max_chars": 1800},
            source="qsight.core.source_first")
        # docs/345：controller tick 已在进入旧上下文拼装前执行，且每轮只执行一次。
        # 这里只保留回退语义：
        #   * tick 不可用/异常 → 旧 planner_round + render_context；
        #   * tick 成功但无可渲染契约 → 复用 tick 的 mainline_round + 旧 render_context 兜底，
        #     绝不再次 tick / 再次 planner_round。
        _loop: dict[str, Any] = {}
        if not _single_loop:
            if _solver_tick:
                _loop = _solver_tick.get("mainline_round") or {}
                if not _solver_block:
                    system += await _hooks.safe_text(
                        store, task_id, "exploit_builder.render_context",
                        module="qsight.core.exploit_builder", attr="render_context",
                        args=(store, task_id), kwargs={"max_chars": 1200},
                        source="qsight.core.exploit_builder")
            else:
                _pr = await _hooks.safe_hook(
                    store, task_id, "exploit_builder.planner_round",
                    module="qsight.core.exploit_builder", attr="planner_round",
                    args=(store, task_id),
                    kwargs={"goal": goal, "owner": "main", "source": "plan"},
                    default={}, source="qsight.core.exploit_builder", kind="planner")
                _loop = _pr.value if isinstance(_pr.value, dict) else {}
                system += await _hooks.safe_text(
                    store, task_id, "exploit_builder.render_context",
                    module="qsight.core.exploit_builder", attr="render_context",
                    args=(store, task_id), kwargs={"max_chars": 1200},
                    source="qsight.core.exploit_builder")
        with contextlib.suppress(Exception):
            _rec = _loop.get("recovery") if isinstance(_loop, dict) else None
            if isinstance(_rec, dict) and _rec.get("recovered"):
                await store.add_activity(
                    task_id, 0, 0, "system", "主线自适应 × 假设引擎换假设",
                    f"停滞/阻塞 → 选 hypothesis_engine 候选「"
                    f"{str(_rec.get('replacement_hypothesis') or '')[:100]}」"
                    f"（来源 {str((_rec.get('candidate') or {}).get('source') or '?')}；"
                    f"主线 {(isinstance(_loop, dict) and _loop.get('mainline_id')) or '?'} 仍唯一）",
                    kind="system")
        system += await _hooks.safe_text(
            store, task_id, "hypothesis_engine.planner_context",
            module="qsight.core.hypothesis_engine", attr="planner_context",
            args=(store, task_id),
            kwargs={"goal": goal, "scope": scope, "max_chars": 1400, "limit": 3},
            source="qsight.core.hypothesis_engine")
        system += await _hooks.safe_text(
            store, task_id, "world_reasoner.planner_context",
            module="qsight.core.world_reasoner", attr="planner_context",
            args=(store, task_id), kwargs={"brief": f"{goal}\n{scope}", "max_chars": 1200},
            source="qsight.core.world_reasoner")
        system += await _hooks.safe_text(
            store, task_id, "oracle_lab.render_oracle_context",
            module="qsight.core.oracle_lab", attr="render_oracle_context",
            kwargs={"max_chars": 450}, source="qsight.core.oracle_lab")
        with contextlib.suppress(Exception):
            from qsight.core import state_keys as _skr

            _rkey = _skr.task_key("planner_recall", task_id)
            _task_cat = str((await store.get_task(task_id) or {}).get("category") or "")
            # 评测/闭卷场景不得用其他任务答案污染当前题；这是规范博弈边界的一部分。
            _closed_book = _task_cat in {"tsecbench", "benchmark", "eval"}
            if not _closed_book and not await store.get_setting(_rkey, 0):
                from qsight.rag import search as _rag_search

                _rows = await _rag_search(store, f"{goal}\n{scope}"[:600], k=5)
                _sel = [r for r in _rows
                        if float(r.get("score") or 0) >= 0.3
                        and str(r.get("task_id") or "") != task_id][:2]
                if _sel:
                    _lines = ["## 历史经验（相关度达标；不适用就忽略，别照搬）"]
                    for r in _sel:
                        _lines.append(
                            f"### [{r.get('kind')}] {str(r.get('title') or '')[:70]}\n"
                            f"{str(r.get('body') or '')[:500]}")
                    system += "\n\n" + "\n\n".join(_lines)
                    await store.record_exposures(
                        knowledge_ids=[int(r.get("id") or 0) for r in _sel],
                        task_id=task_id, intent_id=0, query="planner")
                await store.set_setting(_rkey, 1)
        # 意图去向（docs/122 P1-6）与请求产出画像（P1-5）：纯取数块在 planner_context。
        # ⚠ 必须放在 `system = render_system(...)` **之后** —— 上一版把它们插在
        # render_system 之前，`system += …` 直接 NameError，又被 suppress 吞掉，
        # 于是两条提示"写了但从未生效"（PITFALLS D6 的原样复现）。
        # 漏斗硬闸门（docs/133 A）：哪一段转化卡住，就只许做那一段
        _gate_stage = ""
        with contextlib.suppress(Exception):
            from qsight.core import funnel as _fn

            system += await _fn.gate(store, task_id)
            _gate_stage = (await _fn.stalled(store, task_id)).get("stage", "")
        # docs/262：深度模式提示（超过 2 轮 + 最近被拦方向 + 备选机制类）
        if _deep:
            with contextlib.suppress(Exception):
                _blk = await store._fetchall(
                    "SELECT summary FROM exploration_nodes WHERE task_id=? AND kind='intent'"
                    " AND state='blocked' ORDER BY id DESC LIMIT 8", (task_id,))
                _alt = ("身份/会话获取、认证绕过、注入/命令/模板、文件/路径、SSRF/内网、"
                        "反序列化/解析、业务逻辑/并发、客户端/原生逆向、Agent/模型可控")
                system += (
                    "\n\n## 深度模式（已进入第 " + str(rnd) + " 轮）\n"
                    "- 停止铺新广度（端点补齐/参数发散/同模式横向/前缀/前端/维度补齐已在深度模式停用；保留登录/授权矩阵/凭据/会话/升级验证）；\n"
                    "- 优先级：① 验证高/中 candidate → ② 打穿最接近目标的 chain → ③ 拿影响/flag；\n"
                    "- 不要重派 blocked/已封闭的同族或同卡点；每个被拦方向换**机理不同**的假设类；\n"
                    "- 可从这些机制类里选**尚未试过**的：" + _alt + "；\n"
                    "- 本轮必须给 2~3 条**深意图**（40+ 步），每条写清 前置状态→动作→预期新状态→验证；\n"
                    "- 最近被拦：" + ("；".join(str(x['summary'])[:50] for x in (_blk or []))
                                        or "（无）"))
                if not await store.has_activity(task_id, "深度模式"):
                    await store.add_activity(
                        task_id, 0, 0, "system", "深度模式",
                        f"超过 {int(getattr(settings, 'deep_mode_round', 2) or 2)} 轮："
                        "停广度，转验证/打穿链 + 强制换假设类", kind="system")
        # 守卫拒绝必须进入 planner 的权威状态，而不是只进 activity。
        with contextlib.suppress(Exception):
            system += await _pc.blocked_ledger(store, task_id, family_max=3)
        with contextlib.suppress(Exception):
            system += await _pc.target_epoch(store, task_id)
        with contextlib.suppress(Exception):
            from qsight.core import safety as _safety_p

            if await _safety_p.is_read_only(store, task_id):
                system += ("\n\n## 只读安全模式（强制）\n"
                           "- 这是授权渗透，当前禁止删除/修改目标数据或状态；只允许读取、查询、回显验证。\n"
                           "- HTTP 只允许 GET/HEAD/OPTIONS；POST/PUT/PATCH/DELETE 会被工具层拒绝。\n"
                           "- 不得用 bash/curl/wget/SQL 对目标做写入、删除、重置、清空。\n"
                           "- 只能沿已验证的只读入口深入利用；需要改状态时写 blocked_by 等人工审批。")
        # 已有候选 flag → 最高优先收口（docs/132 ②③）
        with contextlib.suppress(Exception):
            from qsight.core import engagement as _eng2

            system += await _pc.flag_waiting(store, task_id, bench=_eng2.is_bench(ctx))
        # 进展势能（docs/131 第 1 项）：把"快成了"变成可比较的分，热了就压资源。
        with contextlib.suppress(Exception):
            from qsight.core import momentum as _mo

            _mr = await _mo.hot(store, task_id, ctx.extra.setdefault("task_memo", {}))
            system += _mo.advice(_mr)
            if _mr.get("boost"):
                from qsight.core import blackboard as _bb

                await _bb.boost(store, task_id,
                                "把已到手的线索引到结果（凭据/敏感数据/上传已通/发现成型）",
                                priority=90)
        # 首步门禁（docs/131 第 4 项）：还没有任何端点来源就先取清单，别盲扫
        with contextlib.suppress(Exception):
            system += await _pc.discovery_gate(store, task_id)
        # 入口清单（docs/214 P1-1）：活/死入口直接摆出来，别让规划者继续派"猜路径"
        with contextlib.suppress(Exception):
            _el = await _pc.entry_list(store, task_id)
            if _el:
                system += "\n\n" + _el
        # 通用场景的玩法（docs/216 P0-A/P0-B）：目标是"证据"，打法是"对照矩阵"。
        with contextlib.suppress(Exception):
            from qsight.core import engagement as _engP

            if not _engP.is_bench(ctx):
                _proved = await _engP.prove_by_evidence(store, task_id)
                _ok, _prog = await _engP.all_proven(store, task_id)
                _lines = ["## 本题是真实授权测试（不是比赛/CTF）",
                          "- **没有 flag 这回事**：完成判据是「每个目标都有证据」——"
                          "指纹证据、入口清单、可复现漏洞（含请求+响应）、影响证据、结论报告。",
                          f"- 目标进度：{_prog} 已证明"
                          + (f"（本次新证明 {len(_proved)} 个）" if _proved else ""),
                          "- 中高危几乎都靠**对照**发现，不靠「读一遍」：",
                          "  ① 同一入口换标识位（id/uid/orderNo 相邻值）；"
                          "② 换身份（匿名 / 另一个账号 / 低权角色）；"
                          "③ 换形状（JSON↔表单、类型、方法）。",
                          "- 有 4 个以上对照就一次 `probe_matrix` 跑完（一步顶 4–8 步），"
                          "离群行就是候选；命中就把请求+响应写成 `report_finding`。",
                          "- 登录入口必须真的登一次（越权/后台都要第二个身份），"
                          "拿到会话后立刻用它重放已收集的接口清单。"]
                system += "\n\n" + "\n".join(_lines)
        # 覆盖台账（docs/220 P0-1/P0-2/P0-7）：清单 × 维度。模型只会照着"记忆里的
        # 框架漏洞"打，这里把未打入口和空维度直接摆出来，并把未打清单存进 memo 给闸门用。
        _cov = None
        with contextlib.suppress(Exception):
            from qsight.core import coverage as _cov_mod
            from qsight.core import engagement as _engC

            if not _engC.is_bench(ctx):
                _cov = await _cov_mod.gaps(store, task_id)
        if _cov is not None:
            with contextlib.suppress(Exception):
                system += "\n\n" + _cov_mod.render(_cov, limit=12)
        with contextlib.suppress(Exception):
            from qsight.core import coverage_frontier as _cfr
            _fr_block = _cfr.render(await _cfr.build_frontier(store, task_id, limit=20),
                                    limit=10, max_chars=1600)
            if _fr_block:
                system += "\n\n" + _fr_block
                with contextlib.suppress(Exception):
                    ctx.extra.setdefault("task_memo", {})["pending_endpoints"] = list(
                        _cov.get("untested") or [])[:20]
                # 发散清单（docs/220 P0-7）：没做过的注入类别逐条列出
                with contextlib.suppress(Exception):
                    _miss_dim = [d for d in ("inject", "file", "business") if not _cov["dims"].get(d)]
                    if _miss_dim:
                        system += ("\n\n## 还没试过的方向（发散清单）\n"
                                   + "\n".join(f"- {c}" for c in _cov_mod.inject_classes()[:6])
                                   + ("\n- 文件类：上传点 / 下载 / 导出 / 路径参数 / 模板 / 备份"
                                      if "file" in _miss_dim else "")
                                   + ("\n- 业务动作：导出、导入、批量、预览、审批、报表、回调"
                                      if "business" in _miss_dim else ""))
        with contextlib.suppress(Exception):
            system += await _pc.closure_priority(store, task_id)
        with contextlib.suppress(Exception):
            system += await _pc.conclusion_gap(store, task_id)
            system += await _pc.exploit_pairing(store, task_id)
            system += await _pc.verification_routing(store, task_id)
            system += await _pc.param_space(ctx)
            system += await _pc.endpoint_exhausted(ctx)
        if bool(getattr(settings, "autonomy_brief_enabled", True)):
            with contextlib.suppress(Exception):
                from qsight.core import autonomy as _aut_brief

                system += await _aut_brief.strategy_brief(
                    store, task_id, settings=settings)
        # 静/动分流（docs/152）：静态钻太久且 0 发现 → 强制转运行期验证
        with contextlib.suppress(Exception):
            system += await _pc.static_dwell(store, task_id)
        # 在等的异步 job（docs/135 ②）：等待是状态，不是动作
        with contextlib.suppress(Exception):
            from qsight.core import jobs as _jobs

            _ja = _jobs.advice(ctx)
            if _ja:
                system += "\n\n" + _ja
        # 已确认原语（docs/135 ④）：任意文件读/执行/上传落地/SSRF/越权，推的是"用它取数据"
        with contextlib.suppress(Exception):
            from qsight.core import primitives as _prim

            _pf = _prim.facts(ctx)
            if _pf:
                system += ("\n\n## 已确认的原语（原语不是成果，取到数据才是）\n"
                           + "\n".join(f"- {x}" for x in _pf)
                           + "\n处置顺序：先用它读 flag/源码/配置 → 拿到就交 → 再谈扩展影响。")
            # 硬规则（docs/137 P0-3）：原语确认了却没取到数据 → 本轮必须派"取数据"意图。
            _un = _prim.unresolved(ctx)
            if _un:
                system += (f"\n\n## 收口优先（硬规则）\n已确认 {len(_un)} 个原语仍未取到任何数据"
                           f"（{('、'.join(_un))}）。本轮**至少派一条**「用它读一次目标数据」的意图，"
                           "否则不允许 0 意图；取不到就写清「缺什么」（鉴权/路径/回显），再换读法。")
        # 发现的生命周期（docs/140 R2）：high/critical 落库后必须被"用"过，不能只写进报告
        with contextlib.suppress(Exception):
            from qsight.core import findings_flow as _ff

            _fr = await _ff.unused(ctx)
            _fb = _ff.block(_fr)
            if _fb:
                system += _fb
        with contextlib.suppress(Exception):
            from qsight.core import blackboard as _bb

            _bs = await _bb.stats(store, task_id)
            if _bs["open"] >= 6:
                system += (f"\n\n## 黑板（客观）\n- 待领 {_bs['open']} 条"
                           f"（其中高优 {_bs['high']}、依赖未满足 {_bs['blocked']}）"
                           f"｜在跑 {_bs['running']}（租约内 {_bs['leased']}）。\n"
                           "- 依赖未满足的先补依赖，别硬派；高优任务优先。")
        system += await _pc.intent_ledger(store, task_id, settings)
        system += await _pc.request_profile(store, task_id)
        # 同族回访（docs/158）：24 号 `/_layouts/15` 派了 28 条意图、34 号 `/studio.php`
        # 26 条、31 号 `/api/code` 29 条 —— 换文件名不是换方向。
        with contextlib.suppress(Exception):
            system += await _pc.family_visits(store, task_id)
        # 产出率（docs/166）：单位回合产出塌了就先收口/换动作，而不是继续铺面
        with contextlib.suppress(Exception):
            system += await _pc.yield_rate(store, task_id)
        # 回合经济学（docs/173 P1-2）：产出塌了就切成收敛模式，别再开新面
        with contextlib.suppress(Exception):
            system += (await _pc.convergence(store, task_id))[1]
        # 在途感知（docs/177 B5）：让规划者看见已经有人在跑什么
        with contextlib.suppress(Exception):
            system += await _pc.running_work(store, task_id)
        # 未测资产 + 凭据预渲染（docs/168）：planner 侧查询工具实测 0 调用
        with contextlib.suppress(Exception):
            system += await _pc.assets_and_creds(store, task_id)
        # 同业务多入口协同：跨任务只读线索，仅返回落在本任务授权 scope 内的记录。
        with contextlib.suppress(Exception):
            from qsight.core import task_relations as _trel

            system += await _trel.render_planner_note(store, task_id)
        # 推理层（docs/127 L3）：未闭合的环 —— 目标/假设/发现各缺什么，优先补缺口。
        with contextlib.suppress(Exception):
            from qsight.core import loops as _loops

            system += await _loops.open_loops(store, task_id)
        # 建模层（docs/127 L2）：接口契约 + 已发现未测的欠账。数字来自 perception/endpoints
        # 的台账（跨意图共享）；欠账列表来自 store.untested_assets（一直在库里，只是没人看）。
        with contextlib.suppress(Exception):
            from qsight.core import endpoints as _eps

            system += _eps.summary(ctx)
            system += await _eps.coverage(store, task_id)
        # 治理层（docs/127 L5）：产出效率（每百万 token 换回多少事实/发现）
        with contextlib.suppress(Exception):
            system += await _pc.efficiency(store, task_id)
        # 信息增益画像（docs/127 L1）：让 planner 看到"做了很多动作、换回很少信息"。
        # 数字来自 perception 的感知台账（同响应/零增量），跨意图共享。
        with contextlib.suppress(Exception):
            from qsight.core import perception as _perc

            _ps = _perc.stats(ctx)
            if int(_ps.get("calls") or 0) >= 10:
                system += (f"\n- 信息增益：最近 {_ps['calls']} 次响应里，"
                           f"**{_ps['zero_gain']} 次没有新信息**"
                           f"（{_ps['zero_ratio']:.0%}）。零增量占比高 = 在重复已知动作，"
                           "该换参数/换端点/或把已有结论收口。")
        # 能力感知（docs/83 C1 在规划侧的对应）：会话与派生链都要让 planner 看见，
        # 否则"有登录态没用上""派生出的下一步被当成新方向重派"。
        with contextlib.suppress(Exception):
            sess = await store.list_sessions(task_id, state="open", limit=10)
            if sess:
                system += ("\n\n## 可复用会话（客观事实）\n"
                           + "\n".join(f"- #{r['id']} [{r['kind']}] {r['label'][:40]}"
                                       f" → {r['target'][:60]}" for r in sess[:6])
                           + "\n需要保持登录态/长连接的方向，可以派「用会话 #id 继续」的意图，"
                             "不必重新登录。")
            derived = await store._fetchall(
                "SELECT id, state, summary, detail, payload FROM exploration_nodes"
                " WHERE task_id=? AND json_extract(payload,'$.derived_from') IS NOT NULL"
                " ORDER BY id DESC LIMIT 8", (task_id,))
            if derived:
                lines = []
                for r in derived:
                    depth = 0
                    with contextlib.suppress(Exception):
                        depth = int((json.loads(r["payload"] or "{}") or {})
                                    .get("chain_depth") or 0)
                    detail = str(r["detail"] or "")
                    extra = ""
                    for seg in detail.split("｜"):
                        if seg.startswith("卡点："):
                            extra = "（卡点：" + seg[3:][:60] + "）"
                    lines.append(f"- #{r['id']} [L{depth}][{r['state']}] {str(r['summary'])[:90]}{extra}")
                system += ("\n\n## 由自评派生出的意图（可 kill/steer，也可以让它先跑）\n"
                           + "\n".join(lines))
        # 已抽取的攻击面：侦察花的请求换来的表单/参数/凭据。planner 看不到这些，
        # 就只能继续派"再扫一遍"的方向 —— 这是 15.7:1 的 GET:POST 比在规划侧的成因。
        with contextlib.suppress(Exception):
            _app = await store.app_model(task_id)
            _surf: list[str] = []
            if _app.get("forms"):
                _surf.append("表单：" + "；".join(_app["forms"][:4]))
            if _app.get("params"):
                _surf.append("带参入口：" + "、".join(_app["params"][:6]))
            if _app.get("credentials"):
                _surf.append("已有凭据：" + "、".join(
                    str(c.get("username") or c.get("label"))[:20]
                    for c in _app["credentials"][:3]))
            if _surf:
                system += ("\n\n## 已抽取的攻击面（客观事实，来自已抓到的页面）\n"
                           + "\n".join(f"- {s}" for s in _surf)
                           + "\n往这些面上派意图（对已知参数做参数级探测、用已有凭据走登录态），"
                             "比继续枚举新路径更可能有产出；派不派、怎么派由你判断。")
        # 死路清单：零产出方向 + 已打不通的主机。模型自己推不出来，必须程序侧反推
        dead = await store.dead_ends(task_id)
        if dead["idle"]:
            system += ("\n\n## 已执行但零产出的方向（客观记录，怎么处理你判断）\n"
                       + "\n".join(f"- {d}" for d in dead["idle"]))
        # 意图的边际产出：调用花在哪、哪些方向烧了调用却什么都没产出。
        # 只给数字（事实），合并/放弃/继续由 planner 自己判断。
        with contextlib.suppress(Exception):
            yields = [y for y in await store.intent_yields(task_id, limit=40)
                      if y.get("calls") or y.get("facts") or y.get("findings")]
            if yields:
                rows = []
                for y in sorted(yields, key=lambda v: (-(v["calls"] or 0), v["intent_id"]))[:10]:
                    rows.append(
                        f"- #{y['intent_id']} [{y.get('state') or '-'}] 调用 {y['calls']}"
                        f"（成功 {y['ok']}，目标 {y['targets']}，空转信号 {y['idle']}）"
                        f" → 新事实 {y['facts']} / 新发现 {y['findings']}"
                        f"｜{str(y.get('summary') or '')[:56]}")
                zero = [y for y in yields if y["calls"] >= 6 and not y["facts"]
                        and not y["findings"]]
                system += ("\n\n## 各方向的边际产出（系统统计，不含判断）\n"
                           + "\n".join(rows))
                if zero:
                    system += ("\n- 其中「调用≥6 但事实/发现都是 0」的有 "
                               + f"{len(zero)} 条（#{', #'.join(str(z['intent_id']) for z in zero[:8])}）")
                system += ("\n这些数字只说明「花了多少、换回了什么」。要不要合并、换维度、"
                           "还是继续加码，由你判断。")
        if dead["unreachable"]:
            system += ("\n\n## 连接失败的记录（客观事实）\n"
                       + "\n".join(f"- {h}" for h in dead["unreachable"])
                       + "\n是否再探、是否判定环境阻断、是否换目标，由你基于上下文决定。")
        # 节奏参考（借鉴 sapper-v2 的 family transfer + 按耗时升级）：
        # 只给事实（同族战况、剩余时间），怎么用由 planner 决定。
        with contextlib.suppress(Exception):
            from datetime import datetime, timezone

            row_t = await store.get_task(task_id)
            title = str(row_t.get("title") or "")
            pace: list[str] = []
            dl = row_t.get("deadline_at")
            if dl:
                try:
                    dt = datetime.fromisoformat(str(dl))
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    left_min = int((dt - datetime.now(timezone.utc)).total_seconds() // 60)
                    pace.append(f"- 本任务剩余时间约 {left_min} 分钟")
                except ValueError:
                    pass
            mm = re.match(r"\[TSecBench\] ([a-z0-9]+)-\d+", title)
            if mm:
                fam = mm.group(1)
                sibs = [t for t in await store.list_tasks(limit=200)
                        if str(t.get("title") or "").startswith(f"[TSecBench] {fam}-")
                        and t.get("status") == "done" and t["id"] != task_id]
                if sibs:
                    ok = [t for t in sibs
                          if await store.list_findings(t["id"], limit=1)]
                    names = ", ".join(str(t["title"]).replace("[TSecBench] ", "")
                                      for t in sibs[:5])
                    pace.append(f"- 同族（{fam}-）已完成 {len(sibs)} 个（有产出 {len(ok)} 个）："
                                f"{names}")
                    pace.append("- 同族通常同应用不同变体：可先看它们的结论/打法卡，"
                                "带着已知入口开工；复用前先验证指纹是否真的同族。")
                    # 同族已沉淀的打法卡：直接把标题列出来（内容让模型自己决定取不取）
                    with contextlib.suppress(Exception):
                        cards = await store._fetchall(
                            "SELECT id,title FROM knowledge WHERE kind='playbook'"
                            " AND title LIKE ? ORDER BY COALESCE(hits,0) DESC LIMIT 5",
                            (f"%{fam}-%",))
                        if cards:
                            pace.append("- 同族已沉淀打法卡："
                                        + "；".join(f"#{c['id']} {str(c['title'])[:36]}"
                                                   for c in cards))
            if pace:
                system += "\n\n## 节奏参考（客观事实）\n" + "\n".join(pace)

        # Gatyusha 借鉴：可修订的结论 + 独立复核状态 + 反向假设
        with contextlib.suppress(Exception):
            valid = await store.facts_by_validity(task_id, limit=200)
            if valid["stale"] or valid["refuted"]:
                lines = []
                for label, key in (("已推翻", "refuted"), ("前提待重核", "stale")):
                    for f in valid[key][:4]:
                        lines.append(f"- [{label}] #{f['id']} {str(f['summary'])[:80]}")
                if lines:
                    system += ("\n\n## 已失效的结论（保留原始记录，但别再直接依赖）\n"
                               + "\n".join(lines)
                               + "\n依赖它们的方向需要重新取证；也可用 invalidate_fact 主动降级新发现的矛盾。")
            need = await store.unreviewed_findings(task_id, min_severity="high", limit=6)
            if need:
                system += ("\n\n## 未复核的高危发现（自己上报不算确认）\n"
                           + "\n".join(f"- #{f['id']} [{f.get('severity')}] "
                                       f"{str(f.get('title'))[:80]}" for f in need)
                           + "\n若怀疑其中某条站不住，或它支撑着整个结论链，"
                             "值得派一条**不同手法**的意图去复验（verify_finding）。")
            # 已封闭/排除的方向（docs/246 P0-5）：实测同一方向被确认 115 次，
            # 规划者仍在重提 → 把最近封闭结论摆到 prompt 里当硬约束。
            _neg = await store._fetchall(
                "SELECT summary FROM exploration_nodes WHERE task_id=? AND kind='fact'"
                " AND (summary LIKE '%封闭%' OR summary LIKE '%无信号%'"
                "      OR summary LIKE '%不可达%' OR summary LIKE '%排除%'"
                "      OR summary LIKE '%不存在%') ORDER BY id DESC LIMIT 10",
                (task_id,))
            if _neg:
                system += ("\n\n## 已封闭/排除的方向（禁止原样重提，除非有新证据）\n"
                           + "\n".join(f"- {str(n['summary'])[:110]}" for n in _neg))
            # 执行监督（pentagi 的 Execution Monitoring）：每 N 轮让独立观察者看一眼
        # 只产出"哪里在打转"，不指定打法；命中重复意图时会顺便把它们作废
        with contextlib.suppress(Exception):
            # 信号触发优先于固定周期：一旦出现重复请求/盲猜/零产出，立刻检查一次，
            # 而不是等"第 3 轮"。没有信号时才按周期兜底。
            every = int(getattr(settings, "supervise_every_rounds", 3) or 3)
            _sig_hit = False
            with contextlib.suppress(Exception):
                row = await store._fetchone(
                    "SELECT SUM(ok=0) AS bad FROM tool_runs WHERE task_id=?"
                    " AND error IN ('duplicate_request','blind_enumeration','duplicate_tcp')",
                    (task_id,))
                # 注意：`_fetchone` 返回的是 sqlite3.Row，**没有 .get()**。
                # 早期写成 `(row or {}).get("bad")` → 抛 AttributeError → 被外层
                # contextlib.suppress 吞掉 → `_bad` 永远是 0 → 这个"空转信号"
                # 从未真正触发过 supervisor。同类写法在本仓库出现过 3 次。
                _bad = int(row["bad"] or 0) if row else 0
                # 空转累计到 6 次以上时，每隔一轮就查一次（不必等第 3 轮）
                _sig_hit = _bad >= 6 and rnd % 2 == 0
            if (_sig_hit or (every > 0 and rnd >= 2 and rnd % every == 0)):
                from qsight.graphs.supervisor import supervise as _supervise
                sup = await _supervise(store=store, task_id=task_id, model=model,
                                       round_no=rnd, goal=goal, enabled=True)
                for kid in (sup.get("kill") or []):
                    with contextlib.suppress(Exception):
                        await store.update_node(int(kid), state="blocked")
                if sup.get("advice"):
                    system += ("\n\n## 执行监督（独立观察，非指令）\n"
                               f"- {sup['advice']}")
                    # docs/177 D14：监督建议不能只写进 prompt（实测采纳率 3%）。
                    # 判定"方向偏离"时由系统**代派**一条意图，否则建议等于没说。
                    if sup.get("aligned") is False and not _auto_stop:
                        with contextlib.suppress(Exception):
                            from qsight.core import state_keys as _sk2

                            _key = _sk2.task_key("memo", task_id)
                            _adv = str(sup["advice"])[:160]
                            _fp = _adv[:60]
                            _prev = str(await store.get_setting(_key + ".sup", "") or "")
                            if _fp not in _prev:
                                await store.set_setting(
                                    _key + ".sup", (_prev + "\n" + _fp)[-600:])
                                _nid = await store.add_intent(
                                    task_id, f"按监督建议纠正方向：{_adv}", [], [],
                                    technique="supervise")
                                await store.add_activity(
                                    task_id, 0, 0, "system", "监督建议已代派",
                                    f"#{_nid} {_adv[:120]}", kind="system")

        # 全局进展审查（Reviewer）：与"方向偏离"是两件事 —— 每轮规划只看局部态势，
        # 没人从全局回看，于是出现"拿到 flag1 之后 32 分钟只重复同一动作"。
        # 按**时间间隔**触发（不是按轮次），结论写成事实供下一轮读，并点名需要重验的结论。
        with contextlib.suppress(Exception):
            _iv = int(getattr(settings, "reviewer_interval_s", 600) or 0)
            if _iv > 0:
                _key = f"task.review.{task_id}"
                _st = await store.get_setting(_key, {}) or {}
                _last = float((_st or {}).get("ts") or 0)
                _t0 = float((_st or {}).get("start") or time.time())
                if not _last:
                    await store.set_setting(_key, {"ts": time.time(), "start": _t0})
                elif time.time() - _last >= _iv:
                    from qsight.graphs.supervisor import review_progress as _review
                    _stalled = await store._fetchone(
                        "SELECT created_at FROM exploration_nodes WHERE task_id=?"
                        " AND kind='fact' ORDER BY id DESC LIMIT 1", (task_id,))
                    _stalled_s = 0.0
                    if _stalled:
                        with contextlib.suppress(Exception):
                            import datetime as _dt

                            _ts = _dt.datetime.fromisoformat(
                                str(_stalled["created_at"]).replace("Z", "+00:00"))
                            _stalled_s = (datetime.now(timezone.utc) - _ts).total_seconds()
                    _rv = await _review(store=store, task_id=task_id,
                                        model=reviewer_model or model, goal=goal,
                                        elapsed_s=time.time() - _t0, stalled_s=_stalled_s)
                    await store.set_setting(_key, {"ts": time.time(), "start": _t0})
                    if _rv.get("strategy"):
                        system += ("\n\n## 全局审查（每 "
                                   f"{_iv // 60} 分钟一次，独立视角，不是指令）\n"
                                   f"- 策略：{_rv['strategy']}"
                                   + (f"\n- 卡点：{_rv['stuck_on']}" if _rv.get("stuck_on") else "")
                                   + (f"\n- 建议重验：{'；'.join(_rv['retest'])}"
                                      if _rv.get("retest") else ""))
                        # docs/114 C4：审查结论要变成**约束**，不能只写进提示词。
                        # 实测 bctf2026-16 在 50 分钟时已经自己写出"停止对网关拦截规则的
                        # 盲目变体尝试"，然后继续试到 13:36 —— 写在 system 里的建议会被
                        # 下一轮的局部视角覆盖掉，只有落到 task_constraints 才会被持续喂回。
                        if _rv.get("stuck_on"):
                            with contextlib.suppress(Exception):
                                await store.add_constraint(
                                    task_id, "deny",
                                    f"别再重复这个已被审查点名的卡点方向：{_rv['stuck_on']}"[:200])

        # 发现池（客观计数）：候选 / 已确认 / 未复现 / 已丢弃 —— 候选不验证就等于没发现
        with contextlib.suppress(Exception):
            pool = await store.finding_pool(task_id)
            if pool["candidate_n"] or pool["closed_n"]:
                lines = [f"- 候选待验证 {pool['candidate_n']} 条，"
                         f"已确认 {pool['verified_n']} 条，未复现 {pool['not_reproduced_n']} 条，"
                         f"已丢弃 {pool['discarded_n']} 条"]
                for f in pool["candidates"][:5]:
                    lines.append(f"  · #{f['id']} [{f['severity']}] {f['title']}")
                # docs/119 P0-C：候选必须有结局。实测 14 个候选 / 4 个已验 / **0 个丢弃** ——
                # 只进不出的池子会让"未闭环"这个信号彻底失真，后续意图反复围着同一批转。
                _stale_n = 0
                _stale_ids: list[str] = []
                with contextlib.suppress(Exception):
                    import datetime as _dt

                    from qsight.db.store import now as _now
                    _t1 = _dt.datetime.fromisoformat(_now().replace("Z", "+00:00"))
                    for _r in await store._fetchall(
                            "SELECT id, created_at FROM findings WHERE task_id=?"
                            " AND verify_state='candidate'"
                            " AND COALESCE(status,'')<>'merged'", (task_id,)):
                        try:
                            _t0 = _dt.datetime.fromisoformat(
                                str(_r["created_at"]).replace("Z", "+00:00"))
                        except Exception:
                            continue
                        if (_t1 - _t0).total_seconds() >= 1800:
                            _stale_n += 1
                            if len(_stale_ids) < 4:
                                _stale_ids.append(f"#{_r['id']}")
                if _stale_n:
                    lines.append(f"  ⚠ {_stale_n} 条候选已挂 ≥30 分钟未处理"
                                 f"（{'、'.join(_stale_ids)}）："
                                 "下一步必须二选一 —— verify_finding（做实并给证据）"
                                 "或 discard_finding（丢弃 + 写清理由）。挂着不算成果。")
                system += ("\n\n## 发现池（客观计数）\n" + "\n".join(lines)
                           + "\n候选只是「自述」，没经独立复核前不能当成结论；"
                             "未复现是自动复核未通过（记录保留，可人工复测），"
                             "已丢弃是显式丢弃——两者都不算成果，也都不要再当已确认前提使用。")
        # 产出结构（客观计数）：动作量 vs 结论量。两者长期失衡说明在"打点"而不是"定论"。
        with contextlib.suppress(Exception):
            _row = await store._fetchone(
                "SELECT (SELECT COUNT(*) FROM exchanges WHERE task_id=?) reqs,"
                " (SELECT COUNT(*) FROM exploration_nodes WHERE task_id=? AND kind='finding') finds,"
                " (SELECT COUNT(*) FROM exploration_nodes WHERE task_id=? AND kind='fact') fts,"
                " (SELECT COUNT(*) FROM flag_candidates WHERE task_id=? AND status='correct') oks",
                (task_id, task_id, task_id, task_id))
            if _row:
                reqs, finds = int(_row["reqs"] or 0), int(_row["finds"] or 0)
                if reqs >= 30:
                    lines = [f"- 请求 {reqs} 次 / 事实 {int(_row['fts'] or 0)} 条 / "
                             f"**已确认发现 {finds} 条** / 平台已记分 {int(_row['oks'] or 0)} 个"]
                    if finds == 0:
                        lines.append(
                            "- 动作很多但**一条结论都没有**：这不是「探索不够」，是"
                            "打到的点没被追成可复现的利用。要么把已确认的入口补成带 PoC 的结论，"
                            "要么把走不通的方向显式收掉，别让请求数继续涨而结论不动。")
                    elif reqs / finds >= 200:
                        lines.append(f"- 平均 {reqs // max(1, finds)} 次请求才产出 1 条发现，"
                                     "说明精力摊得太散；优先把已有的入口打穿，而不是继续铺新的。")
                    system += "\n\n## 产出结构（客观计数）\n" + "\n".join(lines)
        # 手法矩阵（客观计数）：手法维度上的覆盖与空转。
        # 台账按 URL 签名去重，回答不了"这类手法试过几次"，于是模型只能靠参数变化
        # 感知"新方向"——实测 b-02 同一个登录页 913 次、579 个不同签名，在请求维度
        # 全是新的，在手法维度是同一件事重复 913 遍。
        with contextlib.suppress(Exception):
            from qsight.db import techniques as _tq

            _rows = await _tq.matrix(task_id, limit=10)
            if _rows and sum(r["intents"] for r in _rows) >= 4:
                system += ("\n\n## 手法矩阵（客观计数，不含建议）\n"
                           + _tq.render(_rows)
                           + "\n`（未标注）` 是没写 technique 的意图。"
                             "同一手法长期零产出时，换参数值通常没用，换手法才有用——"
                             "是否换、换成什么，由你判断。")
        # 阶段（客观记录）：模型上一轮自述自己在哪个阶段，以及往轮的阶段序列。
        with contextlib.suppress(Exception):
            _st = await store.get_setting(_sk.task_key("phase", task_id), {}) or {}
            if isinstance(_st, dict) and _st.get("current"):
                hist = [str(x) for x in (_st.get("history") or [])][-8:]
                system += ("\n\n## 阶段（你上一轮的自述，客观记录）\n"
                           f"- 当前判定为 `{_st['current']}`；最近阶段序列：{' → '.join(hist) or '—'}\n"
                           "- 侦察期铺得宽、利用期收得窄是常见节奏；如果发现自己一直在 recon，"
                           "通常说明入口已经够多了，缺的是把某一条打穿。")
        # 假设状态（客观计数）：开放几条、被否定几条、最老的那条挂了多久。        # 只讲事实——假设是不是该作废、要不要重立，由模型判断。
        with contextlib.suppress(Exception):
            open_h = await store.open_hypotheses(task_id, limit=5)
            ref_row = await store._fetchone(
                "SELECT SUM(state='refuted') r, SUM(state='confirmed') c,"
                " SUM(state='expired') e FROM exploration_nodes"
                " WHERE task_id=? AND kind='hypothesis'", (task_id,))
            n_ref = int((ref_row["r"] if ref_row else 0) or 0)
            n_conf = int((ref_row["c"] if ref_row else 0) or 0)
            if open_h or n_ref or n_conf:
                ls = []
                _stale: list[str] = []
                for h in open_h[:3]:
                    age = ""
                    _mins = 0
                    with contextlib.suppress(Exception):
                        from qsight.db.store import now as _now
                        row_t = await store._fetchone(
                            "SELECT created_at FROM exploration_nodes WHERE id=?", (int(h["id"]),))
                        if row_t:
                            import datetime as _dt
                            t0 = _dt.datetime.fromisoformat(str(row_t["created_at"]).replace("Z", "+00:00"))
                            t1 = _dt.datetime.fromisoformat(_now().replace("Z", "+00:00"))
                            _mins = max(0, int((t1 - t0).total_seconds() // 60))
                            age = f"，已挂 {_mins} 分钟"
                    if _mins >= 30:
                        _stale.append(f"H#{h['id']}")
                    ls.append(f"- open H#{h['id']} {h['text'][:70]}{age}")
                if n_ref or n_conf:
                    ls.append(f"- 已被实测否定 {n_ref} 条、已证实 {n_conf} 条")
                # docs/119 P0-B：假设必须有结局。挂太久的直接点名要处理，
                # 而不是留一句"通常该换一个说法"——那句话实测没人照做（78 refuted / 0 confirmed）。
                if _stale:
                    ls.append(f"- ⚠ 这些假设已挂 ≥30 分钟仍未验证：{'、'.join(_stale)}"
                              " —— 下一步要么给出判据并验证它，要么在 finish_intent 里 "
                              "`confirmed`/`refuted` 给它一个结局。")
                system += ("\n\n## 假设（客观计数）\n" + "\n".join(ls)
                           + "\n一条假设只有三种结局：被证实、被否证、到期作废。"
                             "挂着不处理会一直占着后续意图的注意力。")
                # docs/121：**旧否证可能已过期**。实测 bctf2026-09 继承了上一轮的
                # H#335「放弃本地 mock 服务」—— 那条结论成立于"当时没有起服务的能力"，
                # 而当前能力清单里已经有 `service`。旧 refuted 不重估，就永远撞不到正确答案。
                _env_dep = 0
                with contextlib.suppress(Exception):
                    _rows_h = await store._fetchall(
                        "SELECT summary FROM exploration_nodes WHERE task_id=?"
                        " AND kind='hypothesis' AND state='refuted' ORDER BY id DESC LIMIT 20",
                        (task_id,))
                    _KEYS = ("不可行", "无法", "做不到", "不可能", "没有", "缺少", "环境",
                             "no ", "cannot", "unable")
                    _env_dep = sum(1 for r in _rows_h
                                   if any(k in str(r["summary"] or "").lower() for k in _KEYS))
                if _env_dep:
                    system += (f"\n\n## 旧否证需要重估（{_env_dep} 条）\n"
                               f"被否证的假设里有 {_env_dep} 条的理由是「环境做不到」（不可行/无法/"
                               "缺少某能力）。**当前能力清单可能已经变化** —— 如果某条旧否证是"
                               "因为「没有起服务的能力」「没有某个工具」而不成立，现在值得重试一次。")
        # 能力账本：模型需要看到“现在持有什么能力、目标还缺什么”，
        # 而不是只看到工具列表。数据仍是普通 fact 节点，不引入漏洞专用扫描器。
        with contextlib.suppress(Exception):
            from qsight.core import capability_ledger as _cl
            system += await _cl.render(store, task_id)
        # 信息增益排序：每轮把当前 open 假设按 info_gain.rank_hypotheses 排个候选序，
        # 追加有界的一段。只影响注意力顺序，不改状态、不当事实；能力账本作前置约束。
        with contextlib.suppress(Exception):
            _ig_block = await planner_info_gain_block(store, task_id)
            if _ig_block:
                system += "\n\n" + _ig_block
        # 队列深度（docs/119 P1-A / docs/121 生成侧限流，客观事实）
        # 实测：消化速度 = 并发闸门 ÷ 单意图耗时 = 4 ÷ 3.3 分钟 ≈ 0.65 条/分钟，
        # 而 planner 每轮派 5.8 条 → **每小时积压 45 条**（72 分钟欠到 54 条未消化）。
        # 这里按水位硬性截断生成量 —— 提示词说过"优先跑完别新增"，实测 LLM 不听。
        with contextlib.suppress(Exception):
            _q = await store._fetchone(
                "SELECT COUNT(*) c FROM exploration_nodes WHERE task_id=?"
                " AND kind='intent' AND state='open'", (task_id,))
            _qn = int((_q["c"] if _q else 0) or 0)
            _gate = await effective_worker_count(store, task_id, settings)
            if _qn < _gate:
                _cap = _gate                 # 队列浅：派满闸门，别让槽位空转
            elif _qn < _gate * 2:
                _cap = max(2, _gate // 2)    # 队列中：派一半，慢慢收敛
            else:
                _cap = 1                     # 队列厚：只留 1 条新方向，主力消化
            if len(plan_items) > _cap:
                _dropped = len(plan_items) - _cap
                with contextlib.suppress(Exception):
                    await store.add_activity(
                        task_id, 0, 0, "planner", "生成限流",
                        f"队列已有 {_qn} 条待执行（闸门 {_gate}）→ 本轮最多派 {_cap} 条，"
                        f"砍掉 {_dropped} 条；消化能力约 {_gate / 3.3:.1f} 条/分钟",
                        kind="planner")
                plan_items = plan_items[:_cap]
            if _qn > _gate * 2:
                system_note = (
                    f"\n\n## 待执行队列（客观计数）\n当前有 {_qn} 条意图待执行，并发闸门 {_gate}。"
                    f"**本轮只派了 {_cap} 条**（其余被限流）。队列已经比消化能力厚，"
                    "接下来的重点是让已有方向跑完，不是继续开新枝。")
                # 这条只进 activity，不改 system（system 已在前面拼好）
                with contextlib.suppress(Exception):
                    await store.add_activity(
                        task_id, 0, 0, "system", "队列过厚，收敛提示", system_note.strip(),
                        kind="system")
        # 目标覆盖（客观计数）：哪个未证明目标还没有任何意图服务
        with contextlib.suppress(Exception):
            gstats = await store.goal_intent_stats(task_id)
            open_goals = [g for g in gstats if g["state"] != "proven"]
            if open_goals:
                lines = [f"- #{g['goal_id']} {str(g['summary'])[:40]}：意图 {g['intents']} 条"
                         f"（零产出 {g['idle']}）" for g in open_goals[:6]]
                lonely = [g for g in open_goals if g["intents"] == 0]
                extra = (f"\n- 其中 {len(lonely)} 个未证明目标没有任何意图在服务："
                         + "、".join(f"#{g['goal_id']}" for g in lonely[:4])) if lonely else ""
                system += ("\n\n## 目标覆盖（客观计数）\n" + "\n".join(lines) + extra)
        # 发现闭环面板（docs/99）：哪些发现已经被独立复现/换来了后果，哪些还只是 candidate。
        # 与题型无关：判据只有"有没有闭环"，不含任何类型表。
        with contextlib.suppress(Exception):
            from qsight.core import capabilities as _caps

            _closed, _open_f = await _caps.panel(store, task_id, limit=8)
            if _closed or _open_f:
                _lines = [f"- #{c['id']} [{c['severity']}] {c['title']}（已闭环）"
                          for c in _closed]
                _lines += [f"- #{c['id']} [{c['severity']}] {c['title']}（**未闭环**）"
                           for c in _open_f]
                system += ("\n\n## 发现的闭环状态（客观）\n" + "\n".join(_lines)
                           + "\n未闭环的发现优先派意图做实：独立复现一次（手段与首次不同），"
                             "拿到能证明后果的观察，再定结论。"
                             "已经闭环的不要重复验证。")
        # 通道健康度（客观记录）：已判死的通道不要再用
        with contextlib.suppress(Exception):
            from qsight.core import hints as _hints

            _dead = _hints.dead_block(ctx)
            if _dead:
                system += "\n\n" + _dead
        # 回调面可用性：按当前 OAST provider/enabled 判断，不只看 oast_base_url
        with contextlib.suppress(Exception):
            from qsight.core import callback as _cb_boundary

            _oast_adv = _cb_boundary.advice(settings)
            if not _oast_adv.get("usable"):
                _why = str(_oast_adv.get("reason") or "未配置回调面")
                system += ("\n\n## 环境边界（客观）\n"
                           f"本环境带外回调面不可用（{_why}）：SSRF 回连 / XXE / JNDI 这类"
                           "**依赖外部回连**的方向在当前环境无法验证。派意图时优先选"
                           "「能在响应里直接看到结果」的方向（读文件、越权取数据、错误回显、时间差）。")
        # 结构反馈：上一轮有多少意图没写清地址（客观计数）        with contextlib.suppress(Exception):
            row_u = await store._fetchone(
                "SELECT body FROM activity WHERE task_id=? AND title LIKE '%没有地址锚定'"
                " ORDER BY id DESC LIMIT 1", (task_id,))
            if row_u:
                system += ("\n\n## 结构提示（上一轮）\n"
                           "- 上一轮有意图没写清打哪个地址/接口，执行者只能自己猜；"
                           "每条意图最好带完整 URL 或 host:port。")
        # 意图粒度（事实，不指定用什么工具 —— 工具知识只在执行者手里的 schema）
            system += ("\n\n## 意图粒度（事实，供你权衡）\n"
                       "- 一条意图 = 执行者的一次可判定动作。若一条意图需要几十个同类动作"
                       "才能覆盖，要么把它拆窄，要么交给执行者的批量能力（它自己的工具清单里有哪些，"
                       "它会看到）；\n"
                       "- 判据写不出来、地址写不出来的意图，执行者拿到只能漫游。")
            system += ("\n\n## 反向假设（可选但常有用）\n"
                       "- 如果当前最关键的判断是错的，最可能错在哪一步？用一条便宜的意图去证伪它，"
                       "比继续在错的前提上加码更省。")

        # 投入产出比（客观计数）：让模型自己看见"挖了很多但没确认任何东西"
        with contextlib.suppress(Exception):
            intents_all = await store.list_nodes(task_id, kind="intent", limit=500)
            facts_all = await store.list_nodes(task_id, kind="fact", limit=500)
            finds_all = await store.list_findings(task_id, limit=200)
            _fv = [f for f in finds_all if str(f.get("verify_state") or "") == "verified"]
            _fc = [f for f in finds_all if str(f.get("verify_state") or "candidate").lower()
                   in {"candidate", "unverified", "suspect"}]
            _fn = [f for f in finds_all if str(f.get("verify_state") or "").lower()
                   in {"not_reproduced", "discarded"}]
            cov = [i for i in intents_all if str(i.get("summary") or "").startswith("覆盖未测资产")]
            system += (
                f"\n\n## 当前投入产出（客观计数）\n"
                f"- 意图 {len(intents_all)} 条（其中覆盖未测资产 {len(cov)} 条）、"
                f"事实 {len(facts_all)} 条、已确认漏洞 {len(_fv)} 个、候选 {len(_fc)} 个、"
                f"未复现/丢弃 {len(_fn)} 个\n"
                f"- 这些数字只描述现状，不构成建议；是否该从枚举转向验证/利用，由你判断。")

        # 流程自检：工具配比 + 动作维度（与题目无关，只看"怎么干活"）
        with contextlib.suppress(Exception):
            # 只给客观计数（调了哪些工具、各多少次），不做任何"类型/阶段"判断
            tr = await store.tool_ratio(task_id)
            rows = await store.tool_usage(task_id)
            if tr["total"] >= 100:
                dist = "、".join(f"{r['tool']}×{r['n']}" for r in rows[:6])
                system += (f"\n\n## 工具使用统计（客观计数，不含判断）\n"
                           f"- 总调用 {tr['total']} 次：{dist}")

        # 假设证伪：同一入口上派了很多意图却零漏洞 → 提示"核心假设可能错"
        stats2: list[dict] = []
        with contextlib.suppress(Exception):
            stats2 = await store.host_intent_stats(task_id, limit=3)
            hot = [s for s in stats2 if s["intents"] >= 8 and s["idle_share"] >= 0.6]
            if hot:
                lines = [f"- {s['host']}：{s['intents']} 条意图、{s['idle']} 条零产出"
                         f"（{round(s['idle_share'] * 100)}%）" for s in hot]
                system += ("\n\n## 假设可能需要证伪（客观数据）\n" + "\n".join(lines)
                           + "\n同一个入口上大量零产出，通常意味着**核心假设错了**（它可能只是前端壳/"
                             "服务不在这个端口/协议不对/需要凭据）。在继续加码之前，"
                             "先用一条便宜的意图证伪这个假设（换端口/换协议/换路径前缀/查前端源码）。")
        # 逐主机投入产出：把预算花在有产出的机器上，别一台机器砸满所有意图
        stats = await store.host_intent_stats(task_id)
        stats = [s for s in stats if s["intents"] >= 3]
        if stats:
            system += ("\n\n## 逐主机投入产出（客观统计，供你权衡预算）\n"
                       + "\n".join(
                           f"- {s['host']}：意图 {s['intents']} 条，其中 {s['idle']} 条零产出"
                           f"（{round(s['idle_share'] * 100)}%）；"
                           + ("——这台机器已投入很多但没出货"
                              if s["idle_share"] >= 0.6 else "")
                           for s in stats))
        if hints:
            system += "\n\n## 人工新增提示\n" + "\n".join(f"- {h}" for h in hints)

        # 交付优先：已有 impact-proven 但目标物/flag 未交付时，禁止继续泛化侦察。
        _delivery_pending = False
        _task_mode = str((getattr(ctx, "extra", None) or {}).get("task_mode") or "")
        if not _task_mode:
            with contextlib.suppress(Exception):
                _task_mode = str((await store.get_task(task_id) or {}).get("mode") or "general")
        # 交付优先（目标物/flag）只属于显式 flag 模式；assessment/general
        # 要收口的是证据/报告，不能被 impact-proven 自动拖进 flag 链。
        if _task_mode == "flag":
            with contextlib.suppress(Exception):
                from qsight.core import goal_engine as _ge_plan

                _dg = [g for g in await _ge_plan.open_goals(store, task_id)
                       if str(g.get("goal_kind") or "") in ("delivery", "flag")]
                _hf = await store._fetchone(
                    "SELECT COUNT(*) c FROM findings WHERE task_id=?"
                    " AND COALESCE(impact_state,'')='impact-proven'"
                    " AND COALESCE(status,'')<>'merged'", (task_id,))
                _delivery_pending = bool(_dg or int((_hf or {"c": 0})["c"] or 0) > 0)
        if _delivery_pending:
            system += (
                "\n\n## 交付优先（强制）\n"
                "- 当前已有 impact-proven finding，但目标物/flag 还没有确认交付。\n"
                "- 本轮最高优先级：实际取出目标物/flag/敏感数据；禁止再开新侦察或泛化方向。\n"
                "- 只能派 1 条与现有利用链/取数直接相关的意图，必须给出下一步 state/oracle。")
            # 交付模式不仅约束“新派单”，还要清掉旧的泛化排队，否则 open 意图会继续抢跑。
            with contextlib.suppress(Exception):
                _exp = await store._fetchone(
                    "SELECT COUNT(*) n FROM exploration_nodes WHERE task_id=?"
                    " AND kind='intent' AND state='open'", (task_id,))
                if int((_exp or {"n": 0})["n"] or 0) > 0:
                    await store._exec(
                        "UPDATE exploration_nodes SET state='expired', updated_at=strftime('%Y-%m-%dT%H:%M:%S+00:00','now')"
                        " WHERE task_id=? AND kind='intent' AND state='open'", (task_id,))
                    await store.add_activity(
                        task_id, 0, 0, "planner", "交付模式清理旧 open 意图",
                        f"impact/delivery 已成立，过期 {int(_exp['n'])} 条旧泛化意图，只保留当前链",
                        kind="planner")

        # P1 长程规划：共享 todo/攻击链视图（docs/365）。开启 shared_todo 时由
        # 统一只读块替代旧的独立 attack_chain 块，避免同一段内容在 prompt 里重复；
        # 统一块在下面的 controller 重建**之后**注入，保证两条路径都看得到。
        _shared_todo_on = bool(getattr(settings, "shared_todo_enabled", True))
        if not _shared_todo_on:
            system += await _attack_chain_context(store, task_id)

        # docs/345：controller 成功时，planner prompt 只由以下组成：
        #   base（目标/范围/态势/已批准出网例外等客观底稿）
        #   + 安全/范围约束（只读、交付优先、人工新增提示）
        #   + solver_controller.render 的唯一 NextAction 契约
        #   + PLANNER_GATE_HINT（运行时主线强制门禁说明）。
        # 旧的 advisory 上下文文本已在进入旧块时丢弃（副作用保留）。
        if _controller_mode:
            _constraint_parts: list[str] = []
            with contextlib.suppress(Exception):
                from qsight.core import safety as _safety_p

                if await _safety_p.is_read_only(store, task_id):
                    _constraint_parts.append(
                        "\n\n## 只读安全模式（强制）\n"
                        "- 这是授权渗透，当前禁止删除/修改目标数据或状态；只允许读取、查询、回显验证。\n"
                        "- HTTP 只允许 GET/HEAD/OPTIONS；POST/PUT/PATCH/DELETE 会被工具层拒绝。\n"
                        "- 不得用 bash/curl/wget/SQL 对目标做写入、删除、重置、清空。\n"
                        "- 只能沿已验证的只读入口深入利用；需要改状态时写 blocked_by 等人工审批。")
            if _delivery_pending:
                _constraint_parts.append(
                    "\n\n## 交付优先（强制）\n"
                    "- 当前已有 impact-proven finding，但目标物/flag 还没有确认交付。\n"
                    "- 本轮最高优先级：实际取出目标物/flag/敏感数据；禁止再开新侦察或泛化方向。\n"
                    "- 只能派 1 条与现有利用链/取数直接相关的意图，必须给出下一步 state/oracle。")
            if hints:
                _constraint_parts.append(
                    "\n\n## 人工新增提示\n" + "\n".join(f"- {h}" for h in hints))
            system = _base_system + "".join(_constraint_parts) + "\n\n" + _solver_block
        if _shared_todo_on:
            _todo_block = await _shared_todo_context(store, task_id, settings)
            if _todo_block:
                system += _todo_block
            else:
                # 统一块为空（无 goal/攻击链数据或读取失败）时保留旧能力链兜底。
                system += await _attack_chain_context(store, task_id)
        if not _single_loop:
            system += await _hooks.safe_text(
                store, task_id, "exploit_builder.PLANNER_GATE_HINT",
                module="qsight.core.exploit_builder", attr="PLANNER_GATE_HINT",
                source="qsight.core.exploit_builder")
        # 角色产物交接账本（docs/343 P1-2）：已通过/待补齐/回退计数。必须放在 controller
        # 重建 system 之后（否则会被 _base_system 覆盖）；缺上游产物时 solver 的 NextAction
        # 已被 gate_solver_tick 改写为“先交给上游角色补齐”。
        system += await _hooks.safe_text(
            store, task_id, "role_handoff.render_context",
            module="qsight.core.role_handoff", attr="render_context",
            args=(store, task_id), kwargs={"max_chars": 800},
            source="qsight.core.role_handoff")
        # 跨任务共享资产图：只渲染 scope-safe 的关联任务实体，不扩大当前 scope。
        system += await _hooks.safe_text(
            store, task_id, "shared_asset_graph.render_planner_context",
            module="qsight.core.shared_asset_graph", attr="render_planner_context",
            args=(store, task_id), kwargs={"limit": 6},
            source="qsight.core.shared_asset_graph")
        # 通用 Engagement WorkItem/证据分级/二遍候选：仅一般评估任务生效；
        # bench 任务返回空串，不引入题目专用逻辑。
        system += await _hooks.safe_text(
            store, task_id, "engagement_adapter.render_planner_context",
            module="qsight.core.engagement_adapter", attr="render_planner_context",
            args=(store, task_id), kwargs={"limit": 6},
            source="qsight.core.engagement_adapter")
        # Final neutralization: historical intents/facts and legacy blocks may
        # still mention flag/CTF wording.  In assessment/general mode scrub the
        # whole prompt so the planner is not steered back into flag hunting
        # (the old scrub only covered the initial template render).
        with contextlib.suppress(Exception):
            from qsight.core import engagement as _eng_fin

            await _eng_fin.ensure_mode(ctx)
            if not _eng_fin.is_bench(ctx):
                system = _eng_fin.scrub_flag(system)

        def _finish_reason(r: Any) -> str:
            return str((getattr(r, "response_metadata", None) or {}).get("finish_reason") or "")

        def _n_intents(d: dict | None) -> int:
            return len((d or {}).get("intents") or [])

        def _keep_best(cur: dict | None, new: dict | None) -> dict | None:
            """两次尝试都留一点东西时，取意图更多的那个 —— 别用残缺结果覆盖好的。"""
            if new is None:
                return cur
            if cur is None:
                return new
            return new if _n_intents(new) > _n_intents(cur) else cur

        _cap = int(getattr(settings, "planner_max_tokens", 20000) or 20000)
        # Global hard budget for the whole planner context (not only world_model).
        _pc_cap = int(getattr(settings, "planner_context_max_chars", 64000) or 64000)
        # Pinned state cards must survive the hard cap: prepend before budgeting.
        _pin_global = ""
        with contextlib.suppress(Exception):
            from qsight.core import context_capsule as _cap_pin_global
            _pin_global = _cap_pin_global.render_pinned(
                await _cap_pin_global.build(store, task_id), max_chars=850)
        if _pin_global:
            system = _pin_global + "\n\n" + system
        # Completion-gate feedback is also pinned before the hard cap: it is
        # the only place the planner learns which exact blockers stop closure.
        with contextlib.suppress(Exception):
            from qsight.core import gate_feedback as _gf
            _gate_block = await _gf.planner_block(store, task_id)
            if _gate_block:
                system = _gate_block + "\n\n" + system
            _cred_block = await _gf.credential_block(store, task_id)
            if _cred_block:
                system = _cred_block + "\n\n" + system
        # docs/36x：section-level 预算，替代旧“超限就切尾部”。
        # 旧实现会把排在后面的安全/人工提示/门禁一起切掉，且历史事实/利用账本等长段
        # 不管有没有用都原样占满预算。新逻辑：pinned（完成门禁/凭据状态/状态卡/安全/
        # 人工提示/交付优先/操作约束）永不丢；低价值长段压成摘要；预算吃紧再按
        # 中→高价值顺序压缩/丢弃，最后才收缩 pinned。D75 起默认上限 64K
        # （实测真实任务 20 轮已到 ~57K）；调小/调大仍由设置规划上下文硬上限控制。
        _sec_on = bool(getattr(settings, "planner_context_section_budget", True))
        if _sec_on:
            try:
                from qsight.core.adaptive_budget import fit_context_sections

                system, _fit_rep = fit_context_sections(
                    system, max_chars=_pc_cap,
                    low_cap_chars=int(getattr(settings, "planner_section_low_cap_chars", 900) or 900),
                    medium_cap_chars=int(getattr(settings, "planner_section_medium_cap_chars", 2000) or 2000),
                    high_cap_chars=int(getattr(settings, "planner_section_high_cap_chars", 4000) or 4000))
                # D75：只有原始上下文真的超过硬上限（或出现丢弃）才写活动流；
                # 未超限的低价值段主动摘要不再每轮产生一条 system 噪声。
                if _fit_rep.get("changed") and (_fit_rep.get("over_budget")
                                                or _fit_rep.get("dropped")):
                    _comp = "、".join(
                        f"{str(c.get('heading'))[:24]}({c.get('before')}→{c.get('after')})"
                        for c in (_fit_rep.get("compressed") or [])[:8])
                    _drop = "、".join(str(x)[:24] for x in (_fit_rep.get("dropped") or [])[:8])
                    _pinned = list(dict.fromkeys(
                        str(x) for x in (_fit_rep.get("pinned_kept") or [])))
                    _dedup_n = len(_fit_rep.get("deduped") or [])
                    with contextlib.suppress(Exception):
                        await store.add_activity(
                            task_id, 0, 0, "system", "Planner 上下文 section 预算",
                            f"context {_fit_rep.get('original_chars')}→{_fit_rep.get('fitted_chars')} 字符"
                            f"（上限 {_pc_cap}）；压缩 {len(_fit_rep.get('compressed') or [])} 段"
                            f"、省略 {len(_fit_rep.get('dropped') or [])} 段"
                            + (f"、去重 {_dedup_n} 段" if _dedup_n else "")
                            + f"；固定保留 {len(_pinned)} 段（{'、'.join(_pinned)[:180]}）；"
                            f"压缩明细：{_comp or '—'}；省略：{_drop or '—'}",
                            kind="system")
            except Exception:
                _sec_on = False
        if (not _sec_on) and len(system) > _pc_cap:
            with contextlib.suppress(Exception):
                await store.add_activity(
                    task_id, 0, 0, "system", "Planner 上下文硬预算",
                    f"context {len(system)} chars > {_pc_cap}; tail truncated (legacy mode)",
                    kind="system")
            system = system[:_pc_cap] + "\n…[planner context hard budget truncated]"

        async def _plan_once(lens: str, tag: str) -> dict | None:
            """一次完整规划（含三级重试）。lens 为空表示单路。

            截断有两种形态，必须分开处理：
              ① 连一条完整 summary 都没留下 → data 为空；
              ② **截断但 JSON 仍能解析** → data 有 1~2 条意图，看着"成功"。
            ② 是静默的：不重试就永远只拿到这几条（实测"每轮只派 3~4 条"的另一来源）。
            `finish_reason=='length'` 是唯一可靠的信号。
            """
            _u = f"第 {rnd} 轮规划：只输出 JSON（第一个字符是 `{{`），不要任何前言。{lens}"
            resp = await call_model(cap_tokens(model, _cap), [
                SystemMessage(system), HumanMessage(_u),
            ], store, task_id=task_id, role="planner", purpose=tag)
            data = _parse_json(str(resp.content or ""))
            if not data or _finish_reason(resp) == "length":
                with contextlib.suppress(Exception):
                    await store.add_activity(
                        task_id, 0, 0, "planner",
                        "规划输出被截断，加限重试" if _finish_reason(resp) == "length"
                        else "规划输出为空，加限重试",
                        f"{tag} finish_reason={_finish_reason(resp)} "
                        f"已解析意图={_n_intents(data)} | {str(resp.content or '')[:160]}",
                        kind="planner")
                resp = await call_model(cap_tokens(model, max(4000, _cap * 2)), [
                    SystemMessage(system),
                    HumanMessage(f"第 {rnd} 轮规划：只输出一个 JSON 对象，第一个字符是 `{{`。"
                                 f"intents 每条只写 summary（≤60 字）和 goal_id，不要解释。{lens}"),
                ], store, task_id=task_id, role="planner", purpose=f"{tag}-retry")
                data = _keep_best(data, _parse_json(str(resp.content or "")))
            if not data:
                # 推理型模型偶尔连思维链都空转（content 空串、completion 撞上限）。
                # 第三枪去掉"只输出 JSON"的硬约束，改成小样本示范：纯文本引导比格式命令
                # 更不容易触发模型的长篇自我辩论。
                with contextlib.suppress(Exception):
                    await store.add_activity(
                        task_id, 0, 0, "planner", "规划空响应，示范式重试",
                        f"{tag} completion={getattr(resp, 'usage_metadata', None)}", kind="planner")
                resp = await call_model(
                    cap_tokens(model, max(4000, _cap)),
                    [
                        SystemMessage(system),
                        HumanMessage(
                            '{"done":false,"note":"一句话说明当前短板","intents":['
                            '{"summary":"一句话意图（含具体目标地址）","goal_id":0}]}\n'
                            f"照着上面这个骨架填内容，直接给 JSON，不要解释。{lens}"),
                    ], store, task_id=task_id, role="planner", purpose=f"{tag}-retry2")
                data = _keep_best(data, _parse_json(str(resp.content or "")))
            return data

        def _merge_plans(datas: list[dict | None]) -> dict[str, Any]:
            """合并多路规划：意图去重叠加，done 要全体同意，phase 取众数。

            `done` 用"全体同意"而不是"任一"，因为它是收尾信号 —— 一个视角说没活了
            不代表别的视角也没活（那恰恰是单视角规划最容易犯的错）。
            """
            good = [d for d in datas if d]
            if not good:
                return {}
            merged: list[dict[str, Any]] = []
            seen: set[str] = set()
            for d in good:
                for it in (d.get("intents") or []):
                    if not isinstance(it, dict):
                        continue
                    s = str(it.get("summary") or "").strip()
                    if not s:
                        continue
                    k = _intent_key(s)
                    if k and k in seen:
                        continue
                    seen.add(k)
                    merged.append(it)
            ph = [str(d.get("phase") or "") for d in good if d.get("phase")]
            phase = max(set(ph), key=ph.count) if ph else ""
            notes = list(dict.fromkeys(str(d.get("note") or "").strip()
                                       for d in good if str(d.get("note") or "").strip()))
            # done 用"所有**成功返回**的视角都说 done"，而不是"所有请求都成功"：
            # 一路网络抖动不该让任务永远不收尾；但只要有一路说"还有活"，就不能收。
            return {"done": bool(good) and all(bool(d.get("done")) for d in good),
                    "phase": phase, "note": "；".join(notes)[:500], "intents": merged}

        # 多视角并行：同一个态势，用不同**提问角度**各问一次，合并去重。
        # 实测每轮模型天生只给 3~4 条，而单轮延迟 14s —— 并行 2~3 路让"每轮意图数"
        # 翻倍而**几乎不增加延迟**（只多花 token）。角度是通用认知视角，不是题型分类。
        _par = int(getattr(settings, "planner_parallel", 2) or 1)
        _LENSES = (
            "",
            "（本次特别关注：哪一个**未证明目标**最缺关键的一步，那条最该先补）",
            "（本次特别关注：已确认的**入口**里哪一条最该往深打穿，别铺新的）",
            "（本次特别关注：当前最可能是**错的**那个判断，怎么用一条便宜动作证伪它）",
        )[:_par]
        if len(_LENSES) <= 1:
            data = await _plan_once("", f"plan#{rnd}")
        else:
            outs = await asyncio.gather(
                *[_plan_once(lens, f"plan#{rnd}-L{i}") for i, lens in enumerate(_LENSES)],
                return_exceptions=True)
            data = _merge_plans([o if isinstance(o, dict) else None for o in outs])
        data = data if isinstance(data, dict) else {}
        done = bool(data.get("done"))
        note = str(data.get("note") or "")[:500]
        # 独立 LLM Critic：在候选意图派发前做一次对抗式复核（独立 role=critic，
        # 不共享 planner 思维链）。只能删/改写候选 summary；失败 fail-open；
        # 全删时系统保留原文防停滞。可用 autonomy_critic_enabled 关闭以省一次调用。
        if bool(getattr(settings, "autonomy_critic_enabled", True)):
            _crit_raw = data.get("intents") or []
            if isinstance(_crit_raw, list) and _crit_raw:
                with contextlib.suppress(Exception):
                    from qsight.core import autonomy as _aut_crit
                    from qsight.core import plan_critic as _plan_critic

                    _crit_mode = await _aut_crit.profile_mode(store, task_id)
                    _crit_brief = ""
                    with contextlib.suppress(Exception):
                        _crit_brief = await _aut_crit.strategy_brief(
                            store, task_id, settings=settings)
                    _crit_prev = str(
                        (ctx.extra.get("task_memo") or {}).get("last_critique_text") or "")
                    _crit = await _plan_critic.critique_plan(
                        store, task_id, intents=_crit_raw,
                        model=reviewer_model or model, settings=settings,
                        mode=_crit_mode, goal=goal, brief=_crit_brief,
                        previous=_crit_prev, round_no=rnd)
                    if _crit.get("ok") and isinstance(_crit.get("items"), list):
                        data["intents"] = _crit["items"]
                        from qsight.core import state_keys as _sk_crit

                        _crit_note = (
                            f"approve={_crit.get('approve')}；"
                            + ("issues：" + "；".join(_crit.get("issues") or [])[:300]
                               if _crit.get("issues") else "无问题")
                            + (f"；note：{_crit.get('note')}" if _crit.get("note") else "")
                        )
                        ctx.extra.setdefault("task_memo", {})["last_critique_text"] = _crit_note[:500]
                        await store.set_setting(
                            _sk_crit.task_key("last_critique", str(task_id)),
                            {"round": rnd, "note": _crit_note[:500],
                             "dropped": _crit.get("dropped") or [],
                             "revised": _crit.get("revised") or {},
                             "kept_original": bool(_crit.get("kept_original"))})
        raw_items = data.get("intents") or []
        if not isinstance(raw_items, list):
            raw_items = []
        # 意图配额：只用来**降并发**（撞上限就每轮只留 1 条深度方向），不停派单。
        total_intents = await store.list_nodes(task_id, kind="intent", limit=2000)
        # ARTEX duplicate_intent 的原则：只有**在途**（open/running）方向是 duplicate。
        # done/blocked/expired 的历史方向不能永久封死；是否重开由 planner 看
        # recent_done + 新证据决定。原实现把所有历史 summary 都放进 existing_keys，
        # 导致 #21505 这种 Cookie/deleteMe 续作被“同手法同目标”误杀。
        _active_intents = [n for n in total_intents
                           if str(n.get("state") or "") in {"open", "running"}]
        existing = {str(n.get("summary") or "").strip() for n in _active_intents} - {""}
        existing_keys = {_intent_key(s) for s in existing} - {""}
        # 未完成续作不能被“同手法同目标”误杀：前一条意图如果 done=true 但
        # 仍带着 blocked_by / partial，或者处于 blocked/expired，说明它的
        # acceptance 没有真正完成（如 query 测试不等于 Cookie 测试）。
        # 此时同一 key 的新意图必须允许续作，而不是被 existing_keys 永久跳过。
        _unresolved_keys: set[str] = set()
        for _n in total_intents:
            try:
                _p = _n.get("payload") or {}
                if isinstance(_p, str):
                    _p = json.loads(_p)
                _se = (_p or {}).get("self_eval") or {}
            except Exception:
                _se = {}
            _partial = bool(str((_se or {}).get("blocked_by") or "").strip())
            _state = str(_n.get("state") or "")
            if _partial or _state in {"blocked", "expired", "open", "running"}:
                _k = _intent_key(str(_n.get("summary") or ""))
                if _k:
                    _unresolved_keys.add(_k)
        _active_n = sum(1 for n in total_intents
                        if str(n.get("state") or "") in {"open", "running", "blocked"})
        _open_active = sum(1 for n in total_intents
                           if str(n.get("state") or "") in {"open", "running"})
        _open_cap = max(1, int(getattr(settings, "max_open_intents", 20) or 20))
        _open_capped = _open_active >= _open_cap
        over_budget = _active_n >= int(getattr(settings, "max_intents_total", 400) or 400)
        _cap_states: dict[int, str] = {}
        with contextlib.suppress(Exception):
            from qsight.core import capability_ledger as _cl2
            _cap_states = await _cl2.states(store, task_id)
        # 真知识文本（不含执行日志）：给"这条路径是否已知"之类的判断用。
        # 注意：重复侦察的判据**不再用它**（见下方），因为它已经不含 URL 了。
        fact_text = " ".join(
            f"{f.get('summary') or ''} {f.get('detail') or ''}"
            for f in await store.list_nodes(task_id, kind="fact", limit=200)).lower()
        # docs/359 P1-2: structured direction dedupe ledger (active/blocked/closed).
        from qsight.core import intent_dedupe as _idp
        _dedupe_ledger = await _idp.load_ledger(store, task_id, nodes=total_intents)
        plan_items: list[dict[str, Any]] = []
        # planner 输出里模型显式写的 hypothesis_id → 意图 id，供本轮末尾按
        # rank_hypotheses 的排序确定性重排/写优先级。
        _plan_hyp_refs: dict[int, Any] = {}
        unanchored: list[str] = []       # 没写具体地址的意图（结构问题）
        _converge_cap = 1 if (ctx.extra.get("task_memo", {}).get("converge")
                             or _delivery_pending) else settings.planner_max_intents
        for item in raw_items[: min(_converge_cap, settings.planner_max_intents)]:
            if _open_capped and plan_items:
                await store.add_activity(
                    task_id, 0, 0, "planner", "在途意图偏多，收敛派单",
                    f"open/running {_open_active}/{_open_cap}，本轮只保留 1 条深度方向",
                    kind="planner")
                break
            if not isinstance(item, dict):
                continue
            summary = str(item.get("summary") or "").strip()
            if not summary or summary in existing:
                continue
            if _goals_proven_only and not _CLOSURE_INTENT_RE.search(summary):
                await store.add_activity(
                    task_id, 0, 0, "planner", "目标已全部证明，跳过新探索意图",
                    f"{summary[:140]}（全目标 proven；只保留报告/收口类动作）",
                    kind="planner")
                continue
            # docs/359 P1-2: target+endpoint+parameter+method+technique+evidence_gap.
            # Active duplicates and blocked/closed directions are not requeued.
            _dkey = _idp.key_from_item(item, summary)
            _dup = _idp.duplicate_of(_dedupe_ledger, _dkey)
            if _dup:
                await store.add_activity(
                    task_id, 0, 0, "planner", _dup["title"],
                    f"{summary[:120]}（{_dup['detail']}）", kind="planner")
                continue
            # capability hard prerequisite: closed capabilities cannot be consumed.
            # Intent may declare consumes=[capability node ids]; planner cannot
            # build a target chain on a capability already proven unreachable.
            _bad_consumes = []
            try:
                _cons = item.get("consumes") or []
                if isinstance(_cons, (str, int)):
                    _cons = [str(_cons).lstrip("#")]
                for _c in _cons:
                    _cid = int(str(_c).lstrip("#")) if str(_c).lstrip("#").isdigit() else 0
                    if _cid and _cap_states.get(_cid) == "closed":
                        _bad_consumes.append(_cid)
            except Exception:
                pass
            if _bad_consumes:
                await store.add_activity(
                    task_id, 0, 0, "planner", "拒绝消费 closed capability",
                    f"{summary[:100]} 引用了已证明不可达的能力 #{_bad_consumes}",
                    kind="planner")
                continue
            ikey = _intent_key(summary)
            if ikey and ikey in existing_keys:
                await store.add_activity(
                    task_id, 0, 0, "planner", "跳过重复意图",
                    f"{summary[:120]}（与在途意图同手法同目标；已完成方向可重开）", kind="planner")
                continue
            # 配额：只做**软闸**，绝不停派单。
            # 旧实现一旦撞上限就 `plan_items=[]; done=True; break` —— 规划者每轮被挡，
            # 收尾拦截再补一条兜底，于是"挡一轮、补一条重复"自循环，真正的发现反而
            # 派不出去（b-03 就是这样在 98 条意图后自己把自己停掉的）。
            # 纪律应该是"目标达成才停"：这里只降并发（把在途压到 1 条深度方向），
            # 让时间预算去管总量。
            active = [n for n in total_intents
                      if str(n.get("state") or "") in {"open", "running", "blocked"}]
            hard_active = int(getattr(settings, "max_intents_total", 400) or 400)
            hard_history = int(getattr(settings, "max_intents_history", 2000) or 2000)
            if len(total_intents) >= hard_history:
                await store.add_activity(
                    task_id, 0, 0, "planner", "意图历史已达软上限",
                    f"历史 {len(total_intents)}/{hard_history}，本轮只保留 1 条最深的", kind="planner")
                if plan_items:
                    break
            if len(active) >= hard_active and plan_items:
                await store.add_activity(
                    task_id, 0, 0, "planner", "在途意图偏多，收敛派单",
                    f"在途 {len(active)}/{hard_active}，本轮不再加并发", kind="planner")
                break
            if over_budget and len(plan_items) >= 1:
                await store.add_activity(
                    task_id, 0, 0, "planner", "意图数已超上限",
                    f"本任务已派 {len(total_intents)} 条（上限 {settings.max_intents_total}），"
                    f"本轮只保留 1 条深度方向：{summary[:80]}", kind="planner")
                continue
            # 重复侦察拦截：只在"这条意图**什么都没变**"时才跳过。
            #
            # 判据不能依赖 fact_text —— 执行记录移出事实图之后 fact_text 只剩真知识
            # （实测从 153K 缩到 2K），`path in fact_text` 几乎永远 False，
            # 这道闸会变成空转的摆设。改为直接查**请求历史**：
            # 这些路径是否已经有成功响应（2xx/3xx），且意图里没有任何新维度。
            paths = [p for p in _PATH_RE.findall(summary.lower())]
            _new_dim = bool(re.search(
                r"\?|=[^&\s]|post|put|patch|delete|header|头|token|cookie|session|payload|"
                r"变体|绕过|编码|%[0-9a-f]{2}|\.\.|/\./|重放|复现|换", summary.lower()))
            _already_ok = False
            if paths and not _new_dim:
                with contextlib.suppress(Exception):
                    _hit = 0
                    for _p in paths[:3]:
                        _r = await store._fetchone(
                            "SELECT COUNT(*) c FROM exchanges WHERE task_id=? AND status"
                            " BETWEEN 200 AND 399 AND url LIKE ?", (task_id, f"%{_p}%"))
                        if int((_r["c"] if _r else 0) or 0) > 0:
                            _hit += 1
                    _already_ok = _hit == len(paths[:3])
            if _already_ok:
                await store.add_activity(
                    task_id, 0, 0, "planner", "跳过重复侦察",
                    f"{summary[:100]}（这些路径已有成功响应且未带任何新维度："
                    "无新参数/方法/头/载荷）", kind="planner")
                continue
            # 意图级步数预算（planner 可给，程序夹在 8/20/40 三档内）：
            # 侦察类 8 步够用，利用类值得 40 步 —— 预算跟着难度走，而不是一律 20
            assets = [int(a) for a in (item.get("asset_ids") or []) if isinstance(a, (int, str)) and str(a).isdigit()]
            parents = [int(a) for a in (item.get("parents") or []) if isinstance(a, (int, str)) and str(a).isdigit()]
            try:
                want_steps = int(item.get("steps") or 0)
            except (TypeError, ValueError):
                want_steps = 0
            if want_steps:
                if want_steps <= 12:
                    want_steps = 8
                elif want_steps <= 28:
                    want_steps = 20
                else:
                    want_steps = 40
            # 判据（done_when）：没有可观测成功条件的意图 = 让执行者漫游。
            # 不硬拒（planner 可能一时写不出），但落库并在 worker 侧显式注入，
            # 让"做到什么算完"成为意图的一部分。
            done_when = str(item.get("done_when") or "").strip()[:200]
            # 意图要窄（ARTEX：一次可判定动作）。planner 没给 steps 时按动词推断：
            # 侦察类 8 步（读/抓/看/枚举/扫），利用类 20 步，其余 12 步。
            if not want_steps:
                _low = summary.lower()
                if any(k in _low for k in ("读", "抓", "看", "枚举", "列", "扫", "识别",
                                           "指纹", "探测", "read", "list", "enum", "scan")):
                    want_steps = 12      # 不压到 8：8 步会打断有效动作
                elif any(k in _low for k in ("利用", "注入", "上传", "绕过", "提权", "爆破",
                                             "登录", "越权", "写入", "执行", "exploit",
                                             "inject", "upload", "bypass", "brute")):
                    want_steps = 20
                else:
                    want_steps = 12
            if len(summary) > 200:
                summary = summary[:200] + "…"
                note = (note + "；意图超长已截断（请拆成更窄的动作）").strip("；")
            _parent_intent = _safe_int(item.get("parent_intent"), 0)
            _goal_id = _safe_int(item.get("goal_id"), 0)
            # Structured intent fields for the question/attempt control plane.
            # The canonical question/action keys are still computed
            # deterministically by control_plane; the model only supplies
            # observable facts (target/endpoint/etc.), never claim tokens.
            _payload_hint = {
                _k: item.get(_k) for _k in (
                    "target", "endpoint", "endpoints", "paths", "method",
                    "parameter", "question", "question_key", "resolution_policy",
                    "expected_assertions", "allow_parallel", "parallel_policy",
                    "side_effect", "object_ids", "objects",
                ) if item.get(_k) not in (None, "", [], {})
            }
            if item.get("parent_intent") and not _parent_intent:
                with contextlib.suppress(Exception):
                    await store.add_activity(
                        task_id, 0, 0, "planner", "忽略非法 parent_intent",
                        f"模型输出 {str(item.get('parent_intent'))[:80]!r} 不是整数，已按 0 处理",
                        kind="planner")
            iid = await store.add_intent(
                task_id, summary[:300], assets, parents,
                parent_intent=_parent_intent,
                goal_id=_goal_id,
                technique=str(item.get("technique") or "")[:60],
                payload_hint=_payload_hint or None)
            with contextlib.suppress(Exception):
                # 合并写：整块替换会把 add_intent 刚写入的 asset_ids/parents/goal_id 抹掉
                node = await store.get_node(iid) or {}
                payload = dict(node.get("payload") or {})
                for _k, _v in (_payload_hint or {}).items():
                    if payload.get(_k) in (None, "", [], {}):
                        payload[_k] = _v
                if want_steps:
                    payload["steps"] = want_steps
                if done_when:
                    payload["done_when"] = done_when
                else:
                    # 没有可判定成功条件的意图 = 执行者只能漫游，记下来供复盘
                    payload["no_criterion"] = True
                await store.update_node(iid, payload=payload)
            # docs/359 P1-2: persist the canonical key + keep this round's ledger current.
            if _dkey:
                with contextlib.suppress(Exception):
                    _dfields = _idp.dedupe_fields(summary, item)
                    await _idp.remember_intent(store, iid, _dkey, item=item,
                                               summary=summary, fields=_dfields)
                    _idp.note_created(_dedupe_ledger, iid, _dkey, state="open", summary=summary)
            # 子任务依赖：前置意图还没完成 → 这条先不入队（避免下游空转）
            _dep_raw = item.get("depends_on")
            if isinstance(_dep_raw, (list, tuple, set)):
                _dep_items = _dep_raw
            elif isinstance(_dep_raw, (int, str)) and str(_dep_raw).strip():
                _dep_items = [_dep_raw]
            else:
                _dep_items = []
            dep = [int(x) for x in _dep_items if str(x).strip().isdigit()]
            if dep:
                states = {int(n["id"]): str(n["state"]) for n in
                          await store.list_nodes(task_id, kind="intent", limit=300)}
                pending = [d for d in dep if states.get(d) not in {"completed"}]
                if pending:
                    await store.add_activity(
                        task_id, 0, 0, "planner", "子任务挂起（前置未完成）",
                        f"#{iid} 依赖 {pending}", kind="planner")
                    await store.update_node(iid, state="blocked")
                    continue
            # 意图 → 目标：planner 显式指定优先；没指定才退回"挂第一个目标"（保证血缘不断）
            gid = 0
            with contextlib.suppress(Exception):
                gid = int(item.get("goal_id") or 0)
            if gid:
                goal_ids = {int(g["id"]) for g in await store.list_nodes(
                    task_id, kind="goal", limit=50)}
                if gid in goal_ids:
                    await store.add_edge(task_id, gid, iid, "spawns")
            elif not parents:
                goals = await store.list_nodes(task_id, kind="goal", limit=1)
                if goals:
                    await store.add_edge(task_id, goals[0]["id"], iid, "spawns")
            # 程序生成的"覆盖率"模板意图：只确认存活/指纹，不推进目标。
            # 实测 78 条意图里 30 条是它，成本高收益低 → 每题最多 8 条
            if summary.startswith("覆盖未测资产"):
                row = await store._fetchone(
                    "SELECT COUNT(*) n FROM exploration_nodes WHERE task_id=? AND kind='intent'"
                    " AND summary LIKE '覆盖未测资产%'", (task_id,))
                # 同上：Row 没有 .get()，写成 (row or {}).get("n") 永远得 0，
                # 于是"覆盖率意图最多 8 条"这道闸从来没生效过。
                if (int(row["n"] or 0) if row else 0) >= 8:
                    await store.add_activity(
                        task_id, 0, 0, "planner", "覆盖率意图已达上限",
                        "本轮跳过模板化的资产覆盖意图（只做存活确认的那种）", kind="planner")
                    continue
            if not _ADDR_RE.search(summary):
                unanchored.append(summary[:80])
            _hrefs: list[int] = []
            for _hk in ("hypothesis_id", "hypothesis_ids", "hypothesis"):
                _hrefs.extend(_coerce_hyp_refs(item.get(_hk)))
            if _hrefs:
                _plan_hyp_refs[int(iid)] = _hrefs
            plan_items.append({"id": iid, "summary": summary[:300], "asset_ids": assets})
            existing.add(summary)
        if (settings.coverage_autopilot and not plan_items and not done
                and not _deep and rnd < settings.max_rounds):
            untested = await store.untested_assets(task_id, limit=2)
            for a in untested:
                summary = f"覆盖未测资产 {a['type']}:{a['value']}（确认存活/指纹/暴露面）"
                iid = await store.add_intent(task_id, summary[:300], [int(a["id"])], [])
                plan_items.append({"id": iid, "summary": summary, "asset_ids": [int(a["id"])]})
            if plan_items:
                done = False
                note = (note + "；coverage_autopilot 补测未覆盖资产").strip("；")
                await store.add_activity(task_id, 0, 0, "planner", "覆盖度补测",
                                         f"未测资产 {len(plan_items)} 个", kind="planner")
        # 闸门生效时裁剪：只保留"该做的动作"，其余挪到下一轮（不丢弃）
        if _gate_stage and plan_items:
            with contextlib.suppress(Exception):
                from qsight.core import funnel as _fn

                _keep = [i for i in plan_items if _fn.allows(str(i.get("summary") or ""))]
                _dropped = len(plan_items) - len(_keep)
                if _dropped:
                    plan_items = _keep
                    await store.add_activity(
                        task_id, 0, 0, "planner", "漏斗闸门裁剪",
                        f"阶段={_gate_stage}，裁掉 {_dropped} 条与新阶段无关的意图", kind="planner")
                if not plan_items:
                    await store.add_activity(
                        task_id, 0, 0, "planner", "闸门强制派单",
                        f"阶段={_gate_stage}：本轮只做这一段（落库/提取/提交）", kind="planner")
        if not plan_items and not done:
            assets = [a["id"] for a in ov.assets][:3]
            summary = ""
            if rnd <= 1:
                # 开局兜底：至少做一次入口侦察
                summary = f"对 {scope} 做入口侦察：确认可达性与服务指纹"
            if summary:
                iid = await store.add_intent(task_id, summary[:300], assets, [], dedupe=True)
                plan_items.append({"id": iid, "summary": summary[:300], "asset_ids": assets})
                await store.add_activity(task_id, 0, 0, "planner", "兜底意图",
                                         summary[:200], kind="planner")
        if unanchored:
            await store.add_activity(
                task_id, 0, 0, "planner", f"本轮 {len(unanchored)} 条意图没有地址锚定",
                "\n".join(f"- {u}" for u in unanchored[:5]), kind="planner")
        # 记忆失效（Memory Invalidation）+ 收敛阀：每一轮都要检查，不能只在"本轮 0 意图"时查。
        #
        # 实测踩坑：原实现整段写在 `if not plan_items:` 里，而末尾的"必须派单"兜底
        # 保证 plan_items 几乎永远非空 → `stale_rounds` 恒为 0 → 这块逻辑**从未执行过**。
        # 同理 `no_progress_rounds_to_stop` 也一直失效。
        # 触发条件用「距上一次实质产出的时间」，而不是「本轮有没有意图」。
        _stale_rounds = 0
        with contextlib.suppress(Exception):
            _row_s = await store._fetchone(
                "SELECT COUNT(*) c FROM activity WHERE task_id=? AND title='无产出轮次'",
                (task_id,))
            _stale_rounds = int((_row_s["c"] if _row_s else 0) or 0)
            _inv2 = int(getattr(settings, "memory_invalidate_rounds", 6) or 0)
            _key_inv = f"task.inv.{task_id}"
            _last_inv = int((await store.get_setting(_key_inv, 0) or 0))
            if (_inv2 > 0 and _stale_rounds > 0
                    and _stale_rounds // _inv2 > _last_inv):
                rows_inv = await store._fetchall(
                    "SELECT id FROM exploration_nodes WHERE task_id=? AND kind='fact'"
                    " AND state='open' ORDER BY id DESC LIMIT 10", (task_id,))
                for r_inv in rows_inv:
                    await store.update_node(int(r_inv["id"]), state="stale")
                if rows_inv:
                    await store.set_setting(_key_inv, _stale_rounds // _inv2)
                    await store.add_activity(
                        task_id, 0, 0, "system", "记忆失效：历史结论降级为待验证",
                        f"累计 {_stale_rounds} 轮无实质产出，把最近 {len(rows_inv)} 条事实标为 stale。"
                        "它们可能仍成立，但当时的前提（目标状态/可达性/凭据）可能已经变了 —— "
                        "后续读到会提示重新确认，而不是当定理用。", kind="system")
        if not plan_items:
            # 收敛阀（通用安全）：连续多轮"零新增事实/资产/漏洞"就不再补派，
            # 交给 finalize 标 unfinished。否则目标不可达的任务会一直补到 max_rounds。
            # 收敛阀（0 = 禁用）。实测 b-01：41 轮后累计"无产出轮次"达到阈值 →
            # 任务自己 goals_unmet 结束，而平台进度才 1/4，剩下 3 个 flag 根本没去碰。
            # 累计计数 ≠ 连续无进展；记忆失效已上移到每轮执行，这里只保留"停"的语义。
            _np = int(getattr(settings, "no_progress_rounds_to_stop", 0) or 0)
            if _np > 0 and _stale_rounds >= _np:
                # 显式配置的零产出收敛阀 = 显式预算耗尽（不是 goals_unmet 的唯一理由）。
                # 由 plan 末尾写 budget_exhausted；不再用 done=True 冒充目标失败。
                _budget_stop = True
                note = (note + f"；累计 {_stale_rounds} 轮零产出，停止补派").strip("；")
                await store.add_activity(
                    task_id, 0, 0, "system", "收敛：连续零产出",
                    f"{_stale_rounds} 轮没有新事实/资产/漏洞，停止补派（显式预算耗尽，"
                    "不是 planner 无意图终态）", kind="system")
            else:
              with contextlib.suppress(Exception):
                  # 注意：历史上没被派发的 open 意图（残留/依赖未满足）**不算"还有活干"**。
                  # 实测 a-05：2 条 open 残留 → 旧条件判"有活"，于是模型说 no_new_direction
                  # 就直接收尾，flag 一个没拿。真正的信号只有"本轮 plan 是否为空 + 目标是否已证明"。
                  goals_open = [g for g in ov.goals if g.state != "proven"]
                  target = (str(goals_open[0].text)[:110] if goals_open else str(goal)[:110])
                  if not ov.goals:
                      # **真正没有目标节点** = 收尾拦截无处可派 → 任务必然 goals_unmet 结束。
                      # 实测 b-01（从上一轮继承的老任务）：41 轮后卡在这里，
                      # 平台进度才 1/4 就直接收工。先派一条"把目标写清楚"的意图。
                      summary = (f"本任务缺少可判定的目标：先把总目标「{str(goal)[:80]}」"
                                 "拆成 2~3 个可观测子目标（各自写清看什么算达成），"
                                 "并用 record_fact 记下，再据此继续攻击")
                      iid3 = await store.add_intent(task_id, summary[:300],
                                                    [a["id"] for a in ov.assets][:3], [],
                                                    dedupe=True)
                      plan_items.append({"id": iid3, "summary": summary[:300],
                                         "asset_ids": []})
                      done = False
                      note = (note + "；任务缺少目标节点 → 补派「拆目标」意图").strip("；")
                      await store.add_activity(
                          task_id, 0, 0, "planner", "补派：先立目标",
                          f"goals=0 → #{iid3}", kind="planner")
                  elif not goals_open:
                      # 区分“真缺目标”与“目标已全部证明”：后者不需要再补派
                      # “拆目标/立目标”意图。旧实现把 goals_open 为空一律当成
                      # goals=0，导致 t1 在 10/10 goals proven、只剩收口门禁/
                      # 冷却时仍反复补派“本任务缺少可判定的目标”（#1339 类），
                      # 既浪费一轮，又让 worker 重新拆目标/改目标状态。
                      note = (note + "；目标已全部证明，不再补派「拆目标」意图").strip("；")
                      _seen_note = await store._fetchone(
                          "SELECT COUNT(*) c FROM activity WHERE task_id=?"
                          " AND title='目标已全部证明，不补派拆目标'", (task_id,))
                      if int((_seen_note["c"] if _seen_note else 0) or 0) == 0:
                          await store.add_activity(
                              task_id, 0, 0, "planner", "目标已全部证明，不补派拆目标",
                              f"goals={len(ov.goals)} 全部 proven、无 open goal；"
                              "是否结束由收口门禁/冷却决定，不再新增“拆目标”意图。",
                              kind="planner")
                  if goals_open:
                      # 兜底句必须**带上当前进展**，否则每轮生成的文本一模一样：
                      # 既查不出重复（b-01 插了 35 条），也无法体现"这次比上次多知道什么"。
                      prog = await store.app_model(task_id)
                      sig = (f"凭据{len(prog.get('credentials') or [])}"
                             f"/表单{len(prog.get('forms') or [])}"
                             f"/后台{int(prog.get('admin_200') or 0)}")
                      summary = (f"继续攻击未证明目标：{target}"
                                 f"（当前进展 {sig}；换维度：换入口/换手法/复核已有关键事实）")
                      iid = await store.add_intent(task_id, summary[:300],
                                                   [a["id"] for a in ov.assets][:3], [],
                                                   dedupe=True)
                      node = await store.get_node(iid) or {}
                      if str(node.get("state") or "") in {"open", "running"}:
                          plan_items.append({"id": iid, "summary": summary[:300],
                                             "asset_ids": []})
                          done = False
                          note = (note + "；目标未证明且无在跑意图，系统补派继续方向").strip("；")
                          await store.add_activity(
                              task_id, 0, 0, "planner", "收尾拦截",
                              f"未证明目标 {len(goals_open)} 个、在跑意图 0 条 → 补派 #{iid}"
                              f"（进展 {sig}）", kind="planner")
                      else:
                          # 同进展下已有过这条继续方向：**最多跳过 2 轮**，第 3 轮必须
                          # 换维度派一条。实测 b-01：第 41 轮起每轮都"进展相同 → 不派"，
                          # 任务于是自己 goals_unmet 收工，剩下 3 个 flag 一个都没去碰。
                          # 关键：**不能"本轮不派"** —— 没有意图 → 图直接 finalize →
                          # 任务立刻 goals_unmet 结束（b-01 实测就是这么死的）。
                          # 同签名说明老话术没用，立即换一个维度派，而不是空转一轮。
                          if True:
                              # 强制换维度：给一个与历史不同的维度标签，逼出真正的新方向
                              _dims = ["未测入口/未读页面", "参数级验证", "凭据复用与越权",
                                       "备份与源码泄露", "框架已知漏洞", "内网横向"]
                              _probe = await store._fetchone(
                                  "SELECT COUNT(*) c FROM activity WHERE task_id=?"
                                  " AND title LIKE '换维度派单%'", (task_id,))
                              dim = _dims[int((_probe["c"] if _probe else 0) or 0) % len(_dims)]
                              summary = (f"换维度：{dim}｜围绕「{target}」，"
                                         f"当前进展 {sig}；先读已抓到的响应/JS 找真实入口，"
                                         "再对参数做验证，不要重复枚举已知路径")
                              iid2 = await store.add_intent(task_id, summary[:300],
                                                            [a["id"] for a in ov.assets][:3], [],
                                                            dedupe=True)
                              node2 = await store.get_node(iid2) or {}
                              if str(node2.get("state") or "") in {"open", "running"}:
                                  plan_items.append({"id": iid2, "summary": summary[:300],
                                                     "asset_ids": []})
                                  done = False
                                  note = (note + f"；连续 {skips} 轮无新进展 → 换维度派 #{iid2}")
                                  await store.add_activity(
                                      task_id, 0, 0, "planner", "换维度派单",
                                      f"{dim}（{sig}）→ #{iid2}", kind="planner")
        # 最后防线：只要还有未证明目标，本轮**绝不允许 0 意图**。
        # 机制上 0 意图 = fanout 直接 finalize = 任务立刻 goals_unmet。
        # b-01 反复死在这：换维度派的文本与历史完全相同 → dedupe 命中旧 id →
        # 其 state 已 completed → 不 append → 0 条 → 结束。
        # 这里用"带序号"的总结强制派一条（不 dedupe，天然唯一）。
        if not plan_items and not _budget_stop and not _auto_stop:
            seq = 1
            with contextlib.suppress(Exception):
                _cnt = await store._fetchone(
                    "SELECT COUNT(*) c FROM exploration_nodes WHERE task_id=? AND kind='intent'",
                    (task_id,))
                seq = int((_cnt["c"] if _cnt else 0) or 0) + 1
            # 锚定具体对象：优先"**还没用过**的资产"，其次"事实里还没用过"的地址。
            #
            # 这里必须去重。旧实现每次都取 `untested_assets[0]`，而那个资产只要没被有效
            # 测试过就永远是第一 —— 于是同一条兜底意图被派了 42 次（bctf2026-04），
            # 再被 supervisor 当重复 kill 成 blocked，planner 看到的就是"整批没结果"。
            _used_anchor: set[str] = set()
            with contextlib.suppress(Exception):
                for _r in await store._fetchall(
                        "SELECT summary FROM exploration_nodes WHERE task_id=? AND kind='intent'"
                        " AND summary LIKE '对具体入口 %' ORDER BY id DESC LIMIT 200", (task_id,)):
                    _m = re.match(r"对具体入口 (.+?) 做一次可判定验证", str(_r["summary"] or ""))
                    if _m:
                        _used_anchor.add(_m.group(1))
            # 已证伪的地址集合（docs/183 P0-3）：兜底不能再往"事实说不可达"的入口派单。
            # 实测 bctf2026-09：兜底锚点反复取 10.254.1.89:8899/hook，
            # 而它已被 3 条事实证明"无服务监听" → 纯空转。
            _dead_anchor: set[str] = set()
            with contextlib.suppress(Exception):
                for _f in await store._fetchall(
                        "SELECT summary, COALESCE(detail,'') d FROM exploration_nodes"
                        " WHERE task_id=? AND kind='fact' ORDER BY id DESC LIMIT 120", (task_id,)):
                    _blob = f"{_f['summary']} {_f['d']}"
                    if not re.search(r"(不可用|不可达|无服务|超时|未监听|unreachable|dead)", _blob):
                        continue
                    for _m2 in re.finditer(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b", _blob):
                        _dead_anchor.add(_m2.group(0))
            anchor = ""
            with contextlib.suppress(Exception):
                # limit 必须覆盖该任务的全部资产：实测单任务 141~400 个，
                # 原来只取 12 个，取完就判"用尽"→ 任务提前 finalize（goals_unmet）。
                for _a in await store.untested_assets(task_id, limit=400):
                    _k = f"{_a['type']}:{_a['value']}"
                    if _k in _used_anchor:
                        continue
                    if str(_a["value"]) in _dead_anchor:      # 已判不可用 → 跳过
                        continue
                    anchor = _k
                    break
            if not anchor:
                with contextlib.suppress(Exception):
                    for f in await store.list_nodes(task_id, kind="fact", limit=40):
                        blob = f"{f.get('summary') or ''} {f.get('detail') or ''}"
                        for m in re.finditer(r"https?://[^\s'\"]{6,120}", blob):
                            if m.group(0) not in _used_anchor:
                                anchor = m.group(0)
                                break
                        if anchor:
                            break
            # 两个停止条件：
            #   a) 所有入口都派过兜底（没有新锚点）；
            #   b) 兜底本身派了太多次 —— 它是"想不出新方向了"的信号，20 次足够说明问题，
            #      再多只是在同一批资产上刷模板。
            # 满足任一条就收手：宁可本轮 0 意图由 finalize 标 goals_unmet，
            # 也不要刷几十条一样的意图（那会喂给 supervisor 一批垃圾、
            # 把"没结果"放大成"整批失败"）。
            _fallback_cap = int(getattr(settings, "fallback_intent_cap", 20) or 20)
            _stop_fb = False
            if _used_anchor and (not anchor or len(_used_anchor) >= _fallback_cap):
                _stop_fb = True
                # docs/343/345：兜底用尽只说明"换个方向/换假设"，不是任务终态。
                # 交给 plan 末尾的 needs_replan → recovery → 重试规划处理。
                _needs_recovery = True
                _recovery_reason = _recovery_reason or "fallback_intent_cap"
                note = (note + f"；兜底已用尽（已派 {len(_used_anchor)} 个入口，上限 {_fallback_cap}）"
                        ).strip("；")
                await store.add_activity(
                    task_id, 0, 0, "planner", "兜底已用尽，停止重复派单",
                    f"已对 {len(_used_anchor)} 个入口派过兜底验证"
                    + ("，且没有未用过的新入口" if not anchor else f"，达上限 {_fallback_cap}")
                    + "。继续派同一条只会制造重复意图 → needs_replan/recovery，"
                    "不写终态。", kind="planner")
            _tgt = str(ov.goals[0].text)[:60] if ov.goals else str(goal)[:60]
            if _stop_fb:
                summary = ""
            elif anchor:
                # 锚点必须**清洗**（docs/194 P1-E）：旧实现直接把资产 value 拼进句子，
                # 于是出现 `endpoint:http://…`、`…/settings）：ERROR: 做一次可判定验证`、
                # `http://10.0.1`（主机被截断）这类意图，占两题 10–20%，天然零产出。
                _a = str(anchor or "").strip()
                _a = _a.replace("endpoint:", "").replace("root_domain:", "").strip()
                if "ERROR" in _a[:40] or "：" in _a[:20]:
                    _a = _a.split("ERROR")[0].split("：")[0].strip()
                _m1 = re.search(r"https?://[^\s'\"<>)，）]+", _a)
                if _m1:
                    _a = _m1.group(0)
                summary = (f"对 {_a} 做一次可判定验证：请求它、记录状态码/长度/关键字段，"
                           f"并说明它服务的是哪个目标；没有信号就换下一个入口")
            else:
                summary = (f"读已有产物推进：先读已抓到的 200 响应/JS，"
                           f"列出 3 个尚未验证的入口，然后对第一个做参数级验证")
            if summary:
                iid_f = await store.add_intent(task_id, summary[:300],
                                               [a["id"] for a in ov.assets][:3], [])
                with contextlib.suppress(Exception):
                    _node_f = await store.get_node(iid_f) or {}
                    _pf = dict(_node_f.get("payload") or {})
                    _pf["done_when"] = ("该入口返回与其它入口不同的状态/长度/关键字段，"
                                        "或明确被拒绝（4xx）；二者都算这条验证完成")
                    await store.update_node(iid_f, payload=_pf)
                plan_items.append({"id": iid_f, "summary": summary[:300], "asset_ids": []})
                done = False
                await store.add_activity(
                    task_id, 0, 0, "planner", "兜底：必须派单",
                    f"未证明目标 {len(ov.goals)} 个、本轮原本 0 意图 → #{iid_f}"
                    f"（本题第 {seq} 条意图；兜底锚点 {anchor or '无'}）",
                    kind="planner")
                # ---- 漏洞→flag 强制收口（docs/206 P1-2）----
        # 已确认（verified）的漏洞如果超过 15 分钟还没换来任何 flag 候选，就派一条
        # 高优先级专项去"用它取目标物"。实测未解出的题平均 1.3 个 finding、0 个 flag ——
        # 差的不是发现，是最后一段。
        with contextlib.suppress(Exception):
            from qsight.core import engagement as _eng

            _bench = _eng.is_bench(ctx)
            _vrow_all = await store._fetchall(
                "SELECT id, title, severity, evidence, repro, verify_note FROM findings"
                " WHERE task_id=? AND verify_state='verified'"
                " AND COALESCE(status,'')<>'merged'"
                " ORDER BY id DESC LIMIT 20", (task_id,))
            from qsight.core import goal_engine as _ge_sec_v

            # docs/325 P1-6：verified 的 low/info（如受限路径归一化、Tomcat 指纹）
            # 不自动派“影响验证/flag 收口”；只保留高/中/危或直接安全相关的。
            _vrow = [r for r in (_vrow_all or [])
                     if _ge_sec_v.finding_actionable(dict(r))]
            if _vrow and not _auto_stop:
                _has_flag = await store._fetchone(
                    "SELECT COUNT(*) n FROM flag_candidates WHERE task_id=?", (task_id,))
                _hn = int((_has_flag or {"n": 0})["n"] or 0)
                # 通用模式没有 flag：判据改成"这条漏洞有没有做过影响验证"。
                _mark = "%取目标物%" if _bench else "%证明影响%"
                _open_int = await store._fetchone(
                    "SELECT COUNT(*) n FROM exploration_nodes WHERE task_id=? AND kind='intent'"
                    " AND state IN ('open','running') AND summary LIKE ?", (task_id, _mark))
                _need = (_hn == 0) if _bench else True
                _legacy_script = str(__import__("os").environ.get(
                    "QS_LEGACY_CHAIN_GOALS", "0")).lower() in ("1", "true", "yes", "on")
                if _legacy_script and _need and int((_open_int or {"n": 0})["n"] or 0) == 0:
                    _f = _vrow[0]
                    if _bench:
                        _sum = (f"用已验证漏洞 #{_f['id']}「{str(_f['title'])[:40]}」去取目标物"
                                f"（flag / 密钥 / 敏感数据），拿到就 submit_flag")
                        _done_when = ("响应/文件里出现 flag 形态的值，或明确说明缺什么"
                                      "（凭据/密钥/回显）")
                        _title = "漏洞→flag 收口"
                    else:
                        _sum = (f"用漏洞 #{_f['id']}「{str(_f['title'])[:40]}」证明影响："
                                + _eng.impact_step()[:120])
                        _done_when = "拿到不应能读到的数据/配置/他人对象，并把请求+响应写进 finding"
                        _title = "漏洞→影响验证"
                    _iid_v = await store.add_intent(task_id, _sum[:300], [], [])
                    _pv = {}
                    with contextlib.suppress(Exception):
                        _nv = await store.get_node(_iid_v) or {}
                        _pv = dict(_nv.get("payload") or {})
                        _pv.update({"priority": 90, "steps": 20, "done_when": _done_when,
                                    "script": _eng.ladder(str(_f["title"])[:60])})
                        if not _bench:
                            _pv["mode"] = "engagement"
                        await store.update_node(_iid_v, payload=_pv)
                    plan_items.append({"id": _iid_v, "summary": _sum[:300], "asset_ids": [],
                                       "payload": _pv})
                    done = False
                    await store.add_activity(
                        task_id, _iid_v, 0, "system", _title,
                        f"漏洞 #{_f['id']} 还没有{'对应 flag' if _bench else '影响证据'}，派专项去取",
                        kind="system")

        # ---- 链推进（docs/197 P0-1）：确定性派单，不花 LLM ----------------
        with contextlib.suppress(Exception):
            if not _auto_stop:
                _made = await _dispatch_chain_steps(store, task_id, plan_items)
                if _made:
                    done = False
        # ---- 漏洞→利用剧本（docs/214 P0-4）：洞有真实流量却没人用它 → 直接派剧本意图。
        # 实测 8 条 finding 全部躺在库里，`report_finding`/`flag_hunt`/`submit_flag` 调用 0 次。
        with contextlib.suppress(Exception):
            from qsight.core import findings_flow as _ff

            if not _auto_stop:
                _expl = await _ff.dispatch_exploit_intents(ctx, limit=2)
                if _expl:
                    done = False
        # docs/263：持久 Goal → chain_owner 深意图（finding 已被 findings_flow 派过的自动跳过）
        with contextlib.suppress(Exception):
            from qsight.core import goal_engine as _ge

            if not _auto_stop:
                await _ge.ensure_chain_goals(store, task_id)
                _bench_g = True
                with contextlib.suppress(Exception):
                    from qsight.core import engagement as _eng_g
                    await _eng_g.ensure_mode(ctx)
                    _bench_g = _eng_g.is_bench(ctx)
                _gm = await _ge.dispatch_goal_intents(store, task_id, limit=1, bench=_bench_g)
                if _gm:
                    done = False
        # ---- 登录剧本（docs/216 P0-D）：中高危（越权/IDOR/后台）都要"第二个身份"，
        # 这轮通用任务 32 次 401、11 次 login、0 次成功 → 必须先真的登录一次。
        with contextlib.suppress(Exception):
            from qsight.core import engagement as _engL

            if not _auto_stop and not _engL.is_bench(ctx):
                _login = await store._fetchall(
                    "SELECT path, method, status, COUNT(*) n FROM exchanges WHERE task_id=?"
                    " AND (lower(path) LIKE '%login%' OR lower(path) LIKE '%auth%'"
                    "      OR lower(path) LIKE '%token%' OR lower(path) LIKE '%signin%'"
                    "      OR lower(path) LIKE '%sso%')"
                    " AND status IN (200,302,303,400,401,405) GROUP BY path ORDER BY n DESC LIMIT 3",
                    (task_id,))
                _creds = await store._fetchone(
                    "SELECT COUNT(*) n FROM credentials WHERE task_id=?", (task_id,))
                _intents = await store._fetchall(
                    "SELECT summary FROM exploration_nodes WHERE task_id=? AND kind='intent'",
                    (task_id,))
                _seen_sum = " ".join(str(r["summary"] or "") for r in _intents or [])
                if _login and int((_creds or {"n": 0})["n"] or 0) == 0 and "登录剧本" not in _seen_sum:
                    _p = str(_login[0]["path"] or "")
                    _host = await store._fetchone(
                        "SELECT url FROM exchanges WHERE task_id=? AND path=? ORDER BY id DESC LIMIT 1",
                        (task_id, _p))
                    _u = str((_host or {"url": ""})["url"] or _p)
                    _script = _engL.login_playbook(_u)
                    _sum = (f"登录剧本：用 `probe_format` + 真实/默认口令登录 {_u[:80]}，"
                            "拿到会话后立刻用同一身份访问一个鉴权接口，再用匿名重放判定越权")
                    _iid_l = await store.add_intent(task_id, _sum[:300], [], [], technique="login")
                    _pv_l = {}
                    with contextlib.suppress(Exception):
                        _nl = await store.get_node(_iid_l) or {}
                        _pv_l = dict(_nl.get("payload") or {})
                        _pv_l.update({"script": _script, "steps": max(10, 2 * len(_script)),
                                      "done_when": "拿到会话（token/Set-Cookie）并用它访问到一个鉴权接口",
                                      "mode": "engagement", "priority": 88})
                        await store.update_node(_iid_l, payload=_pv_l)
                    plan_items.append({"id": _iid_l, "summary": _sum[:300], "asset_ids": [],
                                       "payload": _pv_l})
                    done = False
                    await store.add_activity(
                        task_id, _iid_l, 0, "system", "登录剧本",
                        f"发现登录入口 `{_p[:60]}`，但还没有任何会话凭据 → 先去登录（越权/后台都要身份）",
                        kind="system")
        # ---- 对照矩阵（docs/218 P0-3）：活入口还没做过"换 id / 换身份"的 → 直接派剧本意图。
        # 实测 38 分钟里 probe_matrix 调用 0 次、planner 也从没派过"对照"意图 → 越权一条都出不来。
        with contextlib.suppress(Exception):
            from qsight.core import engagement as _engM

            if not _auto_stop and not _engM.is_bench(ctx):
                for _tg in await _engM.contrast_targets(store, task_id, limit=2):
                    _p = _tg["path"]
                    _u = _tg["url"] or _p
                    _script = _engM.ladder(_p)
                    _sum_m = (f"对照矩阵：{_p} 换标识 / 换身份各打一组并比对差异"
                              "（命中把最小请求与响应写进 report_finding）")
                    _iid_m = await store.add_intent(task_id, _sum_m[:300], [], [],
                                                    technique="contrast")
                    _pv_m = {}
                    with contextlib.suppress(Exception):
                        _nm_ = await store.get_node(_iid_m) or {}
                        _pv_m = dict(_nm_.get("payload") or {})
                        _pv_m.update({"script": _script, "steps": max(10, 2 * len(_script)),
                                      "mode": "engagement", "priority": 84,
                                      "done_when": "该入口给出差异结论（越权/未授权命中或明确无差异）"})
                        await store.update_node(_iid_m, payload=_pv_m)
                    plan_items.append({"id": _iid_m, "summary": _sum_m[:300], "asset_ids": [],
                                       "payload": _pv_m})
                    done = False
                    await store.add_activity(
                        task_id, _iid_m, 0, "system", "对照矩阵派单",
                        f"入口 `{_p[:70]}` 只有 {_tg.get('path')} 的重复读、没有换标识/身份的对照 → "
                        f"派剧本（基线 {str(_u)[:60]}）", kind="system")
        # ---- 加密口令登录剧本（docs/218 P1-2）：拿到硬编码 key/iv 的 finding + 登录入口
        # → 拼一条「取 key → 加密口令 → 登录 → 用会话访问鉴权接口」的剧本。
        with contextlib.suppress(Exception):
            from qsight.core import engagement as _engE

            if not _auto_stop and not _engE.is_bench(ctx):
                _creds_e = await store._fetchone(
                    "SELECT COUNT(*) n FROM credentials WHERE task_id=?"
                    " AND (COALESCE(cookie,'')<>'' OR COALESCE(token,'')<>'')", (task_id,))
                if int((_creds_e or {"n": 0})["n"] or 0) == 0:
                    for _t in await _engE.encrypted_login_targets(store, task_id, limit=1):
                        _script_e = _engE.encrypted_login_playbook(
                            _t.get("url", ""), _t.get("key_url", ""))
                        _sum_e = (f"加密口令登录（finding #{_t.get('finding')}："
                                  f"{str(_t.get('title'))[:60]}）：取 key → 加密口令 → 登录 → "
                                  "用会话访问鉴权接口")
                        _iid_e = await store.add_intent(task_id, _sum_e[:300], [], [],
                                                        technique="login")
                        _pv_e = {}
                        with contextlib.suppress(Exception):
                            _ne = await store.get_node(_iid_e) or {}
                            _pv_e = dict(_ne.get("payload") or {})
                            _pv_e.update({"script": _script_e,
                                          "steps": max(10, 2 * len(_script_e)),
                                          "mode": "engagement", "priority": 90,
                                          "done_when": "拿到会话（token/Set-Cookie）并用它访问到鉴权接口"})
                            await store.update_node(_iid_e, payload=_pv_e)
                        plan_items.append({"id": _iid_e, "summary": _sum_e[:300],
                                           "asset_ids": [], "payload": _pv_e})
                        done = False
                        await store.add_activity(
                            task_id, _iid_e, 0, "system", "加密口令登录剧本",
                            f"finding #{_t.get('finding')} 有加密密钥线索 + 登录入口 "
                            f"{str(_t.get('url'))[:60]}，但还没有任何会话凭据 → 派剧本",
                            kind="system")
        # ---- 广度优先：端点清单补齐（docs/220 P0-2）。已知但没打过基线的入口先各打一条。
        with contextlib.suppress(Exception):
            from qsight.core import coverage as _covD
            from qsight.core import engagement as _engSw

            if not _auto_stop and not _engSw.is_bench(ctx) and _cov is not None:
                _un = list(_cov.get("untested") or [])
                _n_open = await store._fetchone(
                    "SELECT COUNT(*) n FROM exploration_nodes WHERE task_id=? AND kind='intent'"
                    " AND state IN ('open','running') AND summary LIKE '端点清单补齐%'", (task_id,))
                if _un and int((_n_open or {"n": 0})["n"] or 0) == 0:
                    _batch = _un[:12]
                    _sum_s = ("端点清单补齐：对未打过的入口各发一条基线请求（只看状态码/长度/是否 401）"
                              + "；".join(_batch[:4]) + ("…" if len(_batch) > 4 else ""))
                    _iid_s = await store.add_intent(task_id, _sum_s[:300], [], [],
                                                    technique="sweep")
                    _pv_s = {}
                    with contextlib.suppress(Exception):
                        _ns = await store.get_node(_iid_s) or {}
                        _pv_s = dict(_ns.get("payload") or {})
                        _pv_s.update({
                            "steps": 14, "priority": 83, "mode": "engagement",
                            "endpoints": _batch,
                            "script": [
                                {"n": 1, "do": "用 `probe_many(urls=[...])` 一次打这批入口的基线："
                                               + "、".join(_batch[:12]),
                                 "expect": "每个入口都拿到状态码（200/401/404/302）"},
                                {"n": 2, "do": "对 200 的入口取一次响应摘要（长度/关键字段），"
                                               "对 401/403 的记下需要什么身份",
                                 "expect": "能分出'匿名可读'与'需身份'两类"},
                                {"n": 3, "do": "把'匿名可读'的入口写进 fact（路径+状态+长度+字段名）",
                                 "expect": "fact 里有一条入口清单"},
                            ],
                            "done_when": f"{len(_batch)} 个入口都拿到状态码（200/401/404）"})
                        await store.update_node(_iid_s, payload=_pv_s)
                    plan_items.append({"id": _iid_s, "summary": _sum_s[:300],
                                       "asset_ids": [], "payload": _pv_s})
                    done = False
                    await store.add_activity(
                        task_id, _iid_s, 0, "system", "端点清单补齐",
                        f"覆盖 {_cov['coverage']:.0%}：还有 {len(_un)} 个已知入口没打过 → 先铺面",
                        kind="system")
        # ---- 参数发散（docs/220 P0-5）：2xx 入口但没试过参数位 → 用通用参数词表跑对照
        with contextlib.suppress(Exception):
            from qsight.core import coverage as _covPS
            from qsight.core import engagement as _engPS

            if not _auto_stop and not _engPS.is_bench(ctx) and _cov is not None:
                _need = [p for p, m in (_cov.get("matrix") or {}).items()
                         if m.get("baseline") and not m.get("params")
                         and len(str(p).strip("/")) >= 3
                         and not str(p).lower().endswith((".js", ".css", ".png", ".ico", ".html"))
                         and not p.lower().startswith(("/login", "/auth"))][:6]
                if _need:
                    _need = await _filter_param_sweep_paths(store, task_id, _need)
                _n_open_p = await store._fetchone(
                    "SELECT COUNT(*) n FROM exploration_nodes WHERE task_id=? AND kind='intent'"
                    " AND state IN ('open','running') AND summary LIKE '参数发散%'", (task_id,))
                if _need and int((_n_open_p or {"n": 0})["n"] or 0) == 0:
                    _p0 = _need[0]
                    _sc = _covPS.param_sweep(_p0)
                    _sum_p = f"参数发散：{_p0[:70]} 用通用参数词表做对照（命中差异即写 finding）"
                    _iid_p = await store.add_intent(task_id, _sum_p[:300], [], [],
                                                    technique="params")
                    _pv_p = {}
                    with contextlib.suppress(Exception):
                        _np = await store.get_node(_iid_p) or {}
                        _pv_p = dict(_np.get("payload") or {})
                        _pv_p.update({"script": _sc, "steps": 12, "priority": 82,
                                      "mode": "engagement", "force_matrix": True,
                                      "done_when": "至少一个参数给出差异（或明确全部无差异）"})
                        await store.update_node(_iid_p, payload=_pv_p)
                    plan_items.append({"id": _iid_p, "summary": _sum_p[:300],
                                       "asset_ids": [], "payload": _pv_p})
                    done = False
                    await store.add_activity(
                        task_id, _iid_p, 0, "system", "参数发散",
                        f"`{_p0[:60]}` 还没试过参数位 → 派通用参数词表对照", kind="system")
        # ---- 同模式横向（docs/220 P0-6）：已验证的模式复制到同类入口
        with contextlib.suppress(Exception):
            from qsight.core import engagement as _engMC

            if not _auto_stop and not _engMC.is_bench(ctx) and _cov is not None:
                _fr = await store._fetchall(
                    "SELECT id, title, severity, evidence, repro, verify_note FROM findings"
                    " WHERE task_id=? AND COALESCE(status,'')<>'merged'"
                    " ORDER BY id DESC LIMIT 20",
                    (task_id,))
                for _f in _fr or []:
                    from qsight.core import goal_engine as _ge_sec_mc

                    if not _ge_sec_mc.finding_actionable(dict(_f)):
                        continue
                    _seen_mc = await store._fetchone(
                        "SELECT COUNT(*) n FROM exploration_nodes WHERE task_id=? AND kind='intent'"
                        " AND summary LIKE ?", (task_id, f"同模式横向：finding #{_f['id']}%"))
                    if int((_seen_mc or {"n": 0})["n"] or 0):
                        continue
                    _prefix = ""
                    _sibs = [p for p, m in (_cov.get("matrix") or {}).items()
                             if m.get("baseline") and not m.get("inject")][:6]
                    _sum_mc = (f"同模式横向：finding #{_f['id']}「{str(_f['title'])[:46]}」—— "
                               "把同一手法套到同类入口（同前缀/同参数名/同类动作）上分别验证一遍")
                    _iid_mc = await store.add_intent(task_id, _sum_mc[:300], [], [],
                                                     technique="copy")
                    _pv_mc = {}
                    with contextlib.suppress(Exception):
                        _nmc = await store.get_node(_iid_mc) or {}
                        _pv_mc = dict(_nmc.get("payload") or {})
                        _pv_mc.update({"steps": 12, "priority": 81, "mode": "engagement",
                                       "siblings": _sibs,
                                       "done_when": "同类入口逐个给出结论（命中/无差异）"})
                        await store.update_node(_iid_mc, payload=_pv_mc)
                    plan_items.append({"id": _iid_mc, "summary": _sum_mc[:300],
                                       "asset_ids": [], "payload": _pv_mc})
                    done = False
                    await store.add_activity(
                        task_id, _iid_mc, 0, "system", "同模式横向",
                        f"finding #{_f['id']} 已确认 → 把同一手法套到同类入口", kind="system")
                    break
        # ---- 结论/报告（docs/216 P1-A）：漏洞 ≥3 条却没人写结论 → 强制派一次
        with contextlib.suppress(Exception):
            from qsight.core import engagement as _engR

            if not _auto_stop and not _engR.is_bench(ctx):
                _fc = await store._fetchone(
                    "SELECT COUNT(*) n FROM findings WHERE task_id=?"
                    " AND COALESCE(status,'')<>'merged'"
                    " AND COALESCE(verify_state,'candidate') NOT IN"
                    " ('not_reproduced','discarded')", (task_id,))
                _rep = await store._fetchone(
                    "SELECT COUNT(*) n FROM exploration_nodes WHERE task_id=? AND kind='intent'"
                    " AND (summary LIKE '%结论%' OR summary LIKE '%报告%')", (task_id,))
                if int((_fc or {"n": 0})["n"] or 0) >= 3 and int((_rep or {"n": 0})["n"] or 0) == 0:
                    _sum_r = ("形成结论：汇总已确认漏洞（等级/影响/复现步骤/修复建议），"
                              "每个结论都必须引用 finding id 与请求+响应证据")
                    _iid_r = await store.add_intent(task_id, _sum_r, [], [], technique="report")
                    _pv_r = {}
                    with contextlib.suppress(Exception):
                        _nr = await store.get_node(_iid_r) or {}
                        _pv_r = dict(_nr.get("payload") or {})
                        _pv_r.update({"steps": 12, "mode": "engagement", "priority": 70,
                                      "done_when": "产出结论（含 3 条以上漏洞的等级/复现/修复）"})
                        await store.update_node(_iid_r, payload=_pv_r)
                    plan_items.append({"id": _iid_r, "summary": _sum_r, "asset_ids": [],
                                       "payload": _pv_r})
                    done = False
                    await store.add_activity(task_id, _iid_r, 0, "system", "强制出结论",
                                             "已有 ≥3 条漏洞但还没有结论意图 → 派一条报告意图",
                                             kind="system")

# ---- 覆盖驱动派单进 plan（docs/246 P0-1）-------------------------------
        # 实测每轮只派 1.7 条意图、每题 LLM 并发 2.0（名额 10）。refill 里才有覆盖派单，
        # plan 轮里这里先补一轮"端点补齐/参数发散/登录/前缀/前端/升级验证"候选。
        with contextlib.suppress(Exception):
            await _dispatch_coverage(ctx, store, task_id, deep=_deep)
        # ---- 并发补位（docs/97）------------------------------------------------
        # 实测：worker 名额 6，但单题平均并发只有 **1.31** —— 因为一轮常常只派 1–2 条，
        # 其余 4–5 个名额整轮空转，40 分钟里真正在推理的时间只有 26 分钟。
        # 这里在本轮意图不足名额时把空位补满，且只补**从未被任何意图锚定过**的资产：
        #   * 锚点去重 → 不会复制已知方向；
        #   * 每条带 done_when（可判定），不是"再看看"；
        #   * 没有未测资产时自然不补（推理末期自动停）。
        # 补位是为了把并发用起来，不改变方向的判断——方向仍由规划者决定。
        _conc = await effective_worker_count(store, task_id, settings)
        _fill_cap = max(4, _conc * 2)
        _fill_used = 0
        with contextlib.suppress(Exception):
            _row = await store._fetchone(
                "SELECT COUNT(*) c FROM exploration_nodes WHERE task_id=? AND kind='intent'"
                " AND summary LIKE '[补位]%'", (task_id,))
            _fill_used = int((_row["c"] if _row else 0) or 0)
        # 补位只在"真的没方向"时用：本轮规划 0 条 + 补位次数没超上限。
        # 6h 评测里补位占了 60% 的并发名额（22 题 40 分钟那轮：3 条补位 + 2 条真实链），
        # 等于用低价值动作把"能打穿的方向"挤掉了。
        if not _auto_stop and len(plan_items) < _conc and _fill_used < _fill_cap:
            _seen: set[str] = set()
            with contextlib.suppress(Exception):
                for _r in await store._fetchall(
                        "SELECT summary FROM exploration_nodes WHERE task_id=? AND kind='intent'",
                        (task_id,)):
                    _s = str(_r["summary"] or "")
                    for _m in re.finditer(
                            r"(?:asset|service|endpoint|host|url|domain|param|form):([^\s，；,、）)]+)",
                            _s):
                        _seen.add(_m.group(0))
                    _m2 = re.match(r"对具体入口 (.+?) 做一次可判定验证", _s)
                    if _m2:
                        _seen.add(_m2.group(1))
            _n_fill = 0
            with contextlib.suppress(Exception):
                for _a in await store.untested_assets(task_id, limit=400):
                    if len(plan_items) >= _conc or _n_fill >= _conc:
                        break
                    _k = f"{_a['type']}:{_a['value']}"
                    if _k in _seen:
                        continue
                    _seen.add(_k)
                    _sum = (f"[补位] 对 {_k} 做一次可判定验证：用参数/方法/身份维度构造一次请求，"
                            f"记录状态码/长度/关键字段并与已知入口对比；"
                            "说明它服务于哪个目标，没有信号就写否定结论")
                    _iid = await store.add_intent(task_id, _sum[:300], [int(_a["id"])], [],
                                                  dedupe=True)
                    _node = await store.get_node(_iid) or {}
                    if str(_node.get("state") or "") not in {"open", "running"}:
                        continue
                    with contextlib.suppress(Exception):
                        _pf = dict(_node.get("payload") or {})
                        _pf["done_when"] = ("该入口返回与已知入口不同的状态码/长度/关键字段，"
                                            "或明确被拒绝（4xx/连接失败）；二者都算这条验证完成")
                        await store.update_node(_iid, payload=_pf)
                    plan_items.append({"id": _iid, "summary": _sum[:300],
                                       "asset_ids": [int(_a["id"])]})
                    _n_fill += 1
            if _n_fill:
                done = False
                await store.add_activity(
                    task_id, 0, 0, "planner", "并发补位",
                    f"本轮 {len(plan_items) - _n_fill} 条 + 补位 {_n_fill} 条 "
                    f"= {len(plan_items)} 路并行（名额 {_conc}）", kind="planner")
        # 防自环：0 意图 + done=False 时走 needs_replan → recovery（有界重试），
        # 不能像旧实现那样直接写 done=True → finalize(goals_unmet)。
        if not plan_items and not done:
            _needs_recovery = True
            _recovery_reason = _recovery_reason or "no_dispatchable_intents"
            note = (note + "；本轮暂无可派发意图 → needs_replan/恢复").strip("；")
            with contextlib.suppress(Exception):
                await store.add_activity(
                    task_id, 0, 0, "system", "needs_replan：本轮暂无可派发意图",
                    "没有任何意图被成功创建（可能是去重/配额/门禁/异常）→ "
                    "进入恢复/重试规划，不把'暂时 0 意图'写成 tasks 终态。", kind="system")
        # 阶段（模型自述，系统只校验粒度关系、不做任何路由）。
        # 侦察期该"宽"、利用期该"窄"，但具体数字是世界知识不是配置值——
        # 所以这里只检查"exploit 阶段的面积有没有比 recon 阶段还大"，
        # 不匹配时留一条记录，交给模型下一轮自己校正。
        with contextlib.suppress(Exception):
            _ph = str(data.get("phase") or "").strip().lower()
            if _ph in {"recon", "exploit", "verify"}:
                _key = _sk.task_key("phase", task_id)
                _st = await store.get_setting(_key, {}) or {}
                if not isinstance(_st, dict):
                    _st = {}
                hist = list(_st.get("history") or [])
                widths = dict(_st.get("widths") or {})
                hist.append(_ph)
                widths.setdefault(_ph, []).append(len(plan_items))
                recon_max = max(widths.get("recon") or [0])
                if _ph == "exploit" and len(plan_items) > recon_max > 0:
                    await store.add_activity(
                        task_id, 0, 0, "planner", "粒度与阶段不匹配",
                        f"当前 exploit 阶段本轮派了 {len(plan_items)} 条，比 recon 阶段最宽一轮"
                        f"（{recon_max} 条）还多 —— 利用阶段通常该更窄更深。", kind="planner")
                await store.set_setting(_key, {"current": _ph, "history": hist[-40:],
                                               "widths": {k: v[-20:] for k, v in widths.items()}})
        # ---- 假设排序 → 实际派单顺序/优先级（rank_hypotheses 不再只是提示）----
        # 对本轮所有计划意图（LLM + 确定性派生）做一次确定性重排：
        #   映射到高优 open 假设（显式 hypothesis_id / summary 里的 H#id / 文本匹配）
        #   的意图拿到更高 payload.priority 并排到前面；剩余意图保持原有相对顺序。
        # 落库后的 priority 会被黑板 claim / 积压补派按 DESC 真正优先领取。
        with contextlib.suppress(Exception):
            if plan_items:
                _ranked_h = await ranked_planner_hypotheses(store, task_id)
                if _ranked_h:
                    _order_before = [_safe_int(i.get("id"), 0) for i in plan_items]
                    plan_items = await apply_hypothesis_ranking_to_plan(
                        store, task_id, plan_items, _ranked_h,
                        explicit_refs=_plan_hyp_refs)
                    _order_after = [_safe_int(i.get("id"), 0) for i in plan_items]
                    _mapped = sum(1 for i in plan_items if i.get("hypothesis_id"))
                    if _mapped and _order_after != _order_before:
                        await store.add_activity(
                            task_id, 0, 0, "planner", "假设排序驱动派单顺序",
                            f"rank_hypotheses 前 {len(_ranked_h)} 条 → {_mapped} 条意图映射到"
                            f"高优假设并重排：{[i.get('id') for i in plan_items][:8]}",
                            kind="planner")
        # ---- 场景化意图优先级 → 当轮新规划意图的实际派单顺序 ----
        with contextlib.suppress(Exception):
            from qsight.core import intent_priority as _ip_plan

            if plan_items:
                plan_items = await _ip_plan.apply_plan_priority(
                    store, task_id, plan_items, goal=goal)
        # ---- 派满并发（PITFALLS D2）----
        # 并发闸门是 worker_count，但"这一轮派了几条"决定实际并发 —— 实测均值只有 1.2–1.4。
        # 根因有两层：
        #   ① planner 的 LLM 每轮只筛出 1–2 个方向（prompt 上限 4，实际远低于上限）；
        #   ② **积压的 open 意图永远不会被派** —— fanout 只看本轮新生成的 plan，
        #      那些已经规划好、状态还是 open 的意图就一直躺着（"已规划但没执行"的工作量）。
        # 这里把积压的 open 意图补进来，让闸门真正起作用。
        # 不硬凑重复意图：补不出来就照原样返回（历史坑：兜底意图被派 42 次）。
        # 只补 `open`，不补 `running`（prepare 阶段会置 running，见 worker.py:404）。
        # docs/325 P1-5：本轮 LLM + 确定性自动派单可能一次性顶穿上限 →
        # 在补派前统一压回 max_open_intents；被暂停的意图从 plan_items 移除，
        # 随后由积压补派从剩余 open 里按优先级取，避免空 plan 自环。
        with contextlib.suppress(Exception):
            _rb_plan = await rebalance_active_intents(store, task_id, settings)
            if _rb_plan.get("paused"):
                _paused_ids = set(_rb_plan["paused"])
                plan_items = [i for i in plan_items
                              if int(i.get("id") or 0) not in _paused_ids]
        _primary_target = await effective_worker_count(store, task_id, settings)
        _verify_cap = (_lanes.verify_lane_capacity(_primary_target, settings)
                       if _lanes.verify_lane_enabled(settings) else 0)
        _target = _lanes.total_capacity(_primary_target, settings)
        # 验证通道有独立上限：本轮计划里超出验证容量的 verifier 意图先留在 open，
        # 不把探索/利用名额挤掉；下一轮/refill 再由验证通道领取。
        if _verify_cap > 0:
            _capped: list[dict[str, Any]] = []
            _seen_verify = 0
            for _it in plan_items:
                _it_p = _it.get("payload") if isinstance(_it.get("payload"), dict) else {}
                if (_lanes.classify_lane(str(_it.get("summary") or ""), _it_p)
                        == _lanes.LANE_VERIFY):
                    if _seen_verify >= _verify_cap:
                        continue
                    _seen_verify += 1
                _capped.append(_it)
            plan_items = _capped
        if not done and len(plan_items) < _target:
            with contextlib.suppress(Exception):
                _have = {int(i.get("id") or 0) for i in plan_items}
                _picked = 0
                _plan_verify = sum(
                    1 for _it in plan_items
                    if _lanes.classify_lane(
                        str(_it.get("summary") or ""),
                        _it.get("payload") if isinstance(_it.get("payload"), dict) else {})
                    == _lanes.LANE_VERIFY)
                # **意图 TTL（docs/119 P1-A）**：挂太久的 open 意图不再补派。
                # 为什么：生成速度（一轮 4–6 条）恒快于消化速度（1–2 条），
                # 队列只增不减（实测 362 条 open），而早期意图指向的目标可能早就变了。
                # 让它们自然过期，比派一个过时方向更省步数。
                _ttl_min = int(getattr(settings, "intent_ttl_min", 45) or 45)
                _cut = ""
                if _ttl_min > 0:
                    import datetime as _dtm

                    _cut = (_dtm.datetime.now(_dtm.timezone.utc)
                            - _dtm.timedelta(minutes=_ttl_min)).isoformat()
                    # 死因回写（docs/122 P1-6）：见 expire_stale_intents 的注释
                    with contextlib.suppress(Exception):
                        await expire_stale_intents(store, task_id, _ttl_min)
                # 黑板（docs/128）：积压里先取**高优先级**，同优先级再取新的
                _sql = ("SELECT id, summary, payload FROM exploration_nodes"
                        " WHERE task_id=? AND kind='intent' AND state='open'")
                _args: tuple = (task_id,)
                if _cut:
                    _sql += " AND created_at >= ?"
                    _args += (_cut,)
                _sql += (" ORDER BY COALESCE(CAST(json_extract(payload,'$.priority') AS INTEGER), 50) DESC,"
                         " id DESC LIMIT ?")
                _args += (int(_target) * 6,)
                _rows = await store._fetchall(_sql, _args)
                for _r in _rows:
                    _bid = int(_r["id"] or 0)
                    if not _bid or _bid in _have:
                        continue
                    try:
                        _row_payload = json.loads(_r["payload"] or "{}")
                    except Exception:
                        _row_payload = {}
                    if not isinstance(_row_payload, dict):
                        _row_payload = {}
                    _row_lane = _lanes.classify_lane(
                        str(_r["summary"] or ""), _row_payload)
                    if (_verify_cap > 0 and _row_lane == _lanes.LANE_VERIFY
                            and _plan_verify >= _verify_cap):
                        continue
                    plan_items.append({"id": _bid,
                                       "summary": str(_r["summary"] or "")[:300],
                                       "asset_ids": []})
                    _have.add(_bid)
                    if _row_lane == _lanes.LANE_VERIFY:
                        _plan_verify += 1
                    _picked += 1
                    if len(plan_items) >= _target:
                        break
                if _picked:
                    note = (note + f"；补派积压意图 {_picked} 条"
                                   f"（并发 {len(plan_items)}/{_target}）").strip("；")
                    await store.add_activity(
                        task_id, 0, 0, "planner", "补派积压意图",
                        f"本轮新增 {len(plan_items) - _picked} 条 + 积压 {_picked} 条"
                        f" = {len(plan_items)} 条（闸门 {_target}）", kind="planner")
        # ---- Exploit Builder 强制门禁（docs/337 P0-1）----------------------------
        # 主线 active 时，上面所有来源（LLM / 确定性 dispatcher / 积压补派）的意图都
        # 必须经过这一道硬门禁：非证据意图自动挂到主线步骤，只派当前 active 步骤的
        # 1 条；其余排为后续 pending 步骤先暂停；证据补充意图不建步骤、每轮最多 1 条。
        # 没有这一道，planner 一轮就能铺出 6 条互不相干的平行意图（单一主线只是提示）。
        with contextlib.suppress(Exception):
            from qsight.core import exploit_builder as _eb_gate
            from qsight.core import campaign_v2 as _cv_gate
            if _cv_gate.single_loop_enabled():
                raise RuntimeError("single-loop: skip legacy mainline gate")

            _gate = await _eb_gate.gate_plan_items(
                store, task_id, plan_items, goal=goal, owner="main",
                max_step_intents=int(getattr(settings, "mainline_max_step_intents", 1) or 1),
                max_evidence_intents=int(
                    getattr(settings, "mainline_max_evidence_intents", 1) or 1),
                source="plan")
            if _gate.get("enforced"):
                plan_items = _gate.get("items") or []
                if not plan_items and not done and not (_gate.get("running") or []):
                    # 门禁后 0 条可派发（active mainline 但步骤全 terminal / blocked /
                    # 证据额度用尽等）→ needs_replan/recovery，不是 goals_unmet。
                    # 具体恢复（promote、换假设、自动建步骤/意图）在 plan 末尾统一执行。
                    _needs_recovery = True
                    _recovery_reason = _recovery_reason or "gate_no_dispatch"
                    note = (note + "；门禁后无可派发意图 → needs_replan/恢复").strip("；")
                _held = len(_gate.get("held") or [])
                _paused_n = len(_gate.get("paused") or [])
                _revived_n = len(_gate.get("revived") or [])
                _bound_n = len(_gate.get("bound") or [])
                if _held or _paused_n or _revived_n or _bound_n:
                    note = (note + f"；主线门禁：挂步骤 {_bound_n}，暂停 {_paused_n}，"
                                    f"恢复 {_revived_n}，放行 {len(plan_items)}").strip("；")
                    await store.add_activity(
                        task_id, 0, 0, "system", "Exploit Builder 主线门禁",
                        f"主线 {_gate.get('mainline_id') or '?'}"
                        f"（{_gate.get('mainline_status') or '?'}）：本轮绑定步骤 {_bound_n} 条，"
                        f"暂停 {_paused_n} 条（排到后续步骤/非主线），恢复 {_revived_n} 条，"
                        f"实际放行 {len(plan_items)} 条（步骤意图 + 证据补充）",
                        kind="system")
        await store.add_activity(
            task_id, 0, 0, "planner", f"规划第 {rnd} 轮",
            f"派出 {len(plan_items)} 条意图" + (f"；{note}" if note else ""), kind="planner",
        )
        # 回写 rounds / token_used（docs/121）：这两个字段**从来没被写过**，
        # 列表页永远显示"轮次 0 / token≈0"（system.py 的注释里都记着"历史数据全是 0"）。
        # 每轮规划顺手更新一次，开销就是两条轻量 SQL。
        with contextlib.suppress(Exception):
            _tk = await store._fetchone(
                "SELECT COALESCE(SUM(COALESCE(prompt_tokens,0)+COALESCE(completion_tokens,0)),0) t"
                " FROM llm_records WHERE task_id=?", (task_id,))
            await store._exec(
                "UPDATE tasks SET rounds=?, token_used=?,"
                " plan_rounds=COALESCE(plan_rounds,0)+1, updated_at=? WHERE id=?",
                (int(rnd), int((_tk["t"] if _tk else 0) or 0),
                 datetime.now(timezone.utc).isoformat(timespec="seconds"), task_id))
        # ---- docs/343 P0-2 / docs/345 §5：零派发不是终态 ----
        # 只要本轮 0 条可派发意图，就进入 needs_replan → recovery → 重试规划；
        # 只有显式预算耗尽（no_progress 收敛阀）才允许写 budget_exhausted；
        # 多次恢复仍无任何可派发动作才写 unrecoverable（绝不是 goals_unmet）。
        _replan_streak = int(state.get("replan_streak") or 0)
        if _budget_stop and not plan_items:
            note = (note + "；显式预算/零产出收敛阀触发 → budget_exhausted").strip("；")
            await store.add_activity(
                task_id, 0, 0, "system", "预算耗尽收尾",
                f"显式收敛预算触发（累计零产出轮次达到上限）→ budget_exhausted；"
                "本次不是 planner 无意图/门禁死锁导致。", kind="system")
            return {"plan": [], "done": True, "terminal": "budget_exhausted",
                    "plan_note": note, "round": rnd, "intents": [],
                    "needs_replan": False, "replan_streak": 0}
        if not plan_items:
            _entered_replan = True
            _replan_limit = max(1, int(getattr(settings, "max_replan_retries", 3) or 3))
            _why_zero = _recovery_reason or "planner_no_action"
            with contextlib.suppress(Exception):
                await store.add_activity(
                    task_id, 0, 0, "system", "needs_replan",
                    f"本轮 0 条可派发意图（{_why_zero}）→ 进入恢复/重规划，不写终态；"
                    f"重试计数 {_replan_streak}/{_replan_limit}", kind="system")
            _rec: dict[str, Any] = {}
            _rr = None
            with contextlib.suppress(Exception):
                from qsight.core import replan_recovery as _rr

            async def _recover_zero_dispatch() -> dict[str, Any]:
                # 先回收失联的 running（fenced）：stale → open/cancelled，live 不动。
                with contextlib.suppress(Exception):
                    from qsight.core import control_plane as _cp_rec

                    await _cp_rec.requeue_stale_running(store, task_id)
                if _rr is None:
                    return {}
                with contextlib.suppress(Exception):
                    out = await _rr.recover_from_zero_dispatch(
                        store, settings, task_id, goal=goal, reason=_why_zero)
                    if isinstance(out, dict):
                        return out
                return {}

            _rec = await _recover_zero_dispatch()
            # wait_running：running 意图仍存活 = 在途工作，不是恢复失败。
            # 有界等待其完成/变 stale（期间继续回收失效 claim）；仍存活就回 plan
            # 续等（计数不增、绝不写 unrecoverable），全部回收则继续正常恢复。
            _wait_live = 0
            _wait_rounds = 0
            while str(_rec.get("action") or "") == "wait_running" and _wait_rounds < 2:
                _wait_rounds += 1
                _wait: dict[str, Any] = {}
                if _rr is not None:
                    with contextlib.suppress(Exception):
                        _wait = await _rr.wait_for_running(
                            store, task_id,
                            max_wait_s=getattr(settings, "wait_running_max_s", 3.0),
                            poll_s=getattr(settings, "wait_running_poll_s", 0.5))
                if "running" in _wait:
                    _live = int(_wait.get("running") or 0)
                else:
                    # 等待器不可用/失败：保守按恢复结果判断是否仍有在途意图。
                    _live = int(_rec.get("running") or 0)
                if _live > 0:
                    _wait_live = _live
                    break
                # running 已全部回收 → 继续正常恢复（此时通常能派单或做有界重试）。
                _rec = await _recover_zero_dispatch()
            if _wait_live > 0:
                note = (note + f"；running 意图仍在执行（{_wait_live} 条），"
                        "有界等待后回 plan 续等（不计失败）").strip("；")
                with contextlib.suppress(Exception):
                    await store.add_activity(
                        task_id, 0, 0, "system", "wait_running：等待在途意图回收",
                        f"{_why_zero} → {_wait_live} 条 running 仍存活；"
                        "有界等待后回 plan 继续等待，不计入 needs_replan 失败次数、不写终态。",
                        kind="system")
                return {"plan": [], "done": False, "terminal": "",
                        "needs_replan": True, "replan_streak": _replan_streak,
                        "plan_note": note, "round": rnd, "intents": [],
                        "recovery_action": "wait_running",
                        "wait_running": _wait_live,
                        "mainline_reset": False}
            _rec_items = [dict(i) for i in (_rec.get("items") or [])
                          if isinstance(i, dict) and int(i.get("id") or 0) > 0]
            if _rec_items:
                plan_items = _rec_items
                done = False
                _replan_streak = 0
                note = (note + f"；needs_replan → 恢复派单 {len(plan_items)} 条"
                        f"（{_rec.get('action') or 'recovered'}）").strip("；")
                with contextlib.suppress(Exception):
                    await store.add_activity(
                        task_id, 0, 0, "system", "needs_replan → 恢复派单",
                        f"{_why_zero} → {_rec.get('action') or 'recovered'}；"
                        f"派发 {len(plan_items)} 条："
                        + "、".join(f"#{i.get('id')}" for i in plan_items[:6]),
                        kind="system")
            else:
                _possible = bool(_rec.get("recovery_possible")) or bool(_why_zero)
                if _rr is not None:
                    # 统一决策：结构性恢复（耗尽主线换线/新建主线）会重置计数，
                    # 不再靠累加 needs_replan 把主线耗尽推进 unrecoverable。
                    _dec = _rr.decide_after_zero_dispatch(
                        _rec, replan_streak=_replan_streak,
                        replan_limit=_replan_limit, recovered_items=0,
                        possible=_possible)
                else:
                    _ns = max(1, _replan_streak + 1)
                    _dec = {
                        "action": ("retry" if (_possible and _ns < _replan_limit)
                                   else "unrecoverable"),
                        "replan_streak": _ns, "reset": False,
                    }
                _replan_streak = int(_dec.get("replan_streak") or 0)
                _mainline_reset = bool(_dec.get("reset"))
                if _dec.get("action") != "unrecoverable":
                    if _dec.get("action") == "wait_running":
                        note = (note + "；running 意图仍在执行，回 plan 续等"
                                "（不计失败、不写终态）").strip("；")
                        with contextlib.suppress(Exception):
                            await store.add_activity(
                                task_id, 0, 0, "system",
                                "wait_running：等待在途意图回收",
                                f"{_why_zero} → 恢复动作=wait_running；仍无可用意图但 running "
                                "尚未回收，回 plan 续等，不计入 needs_replan 失败次数。",
                                kind="system")
                        return {"plan": [], "done": False, "terminal": "",
                                "needs_replan": True, "replan_streak": _replan_streak,
                                "plan_note": note, "round": rnd, "intents": [],
                                "recovery_action": "wait_running",
                                "mainline_reset": False}
                    if _mainline_reset:
                        note = (note + "；主线已耗尽 → 自动换线并重置 needs_replan 计数，"
                                "回 plan 继续（不计入 unrecoverable 重试）").strip("；")
                        with contextlib.suppress(Exception):
                            await store.add_activity(
                                task_id, 0, 0, "system",
                                "needs_replan：主线耗尽已自动换线",
                                f"{_why_zero} → 恢复动作={_rec.get('action') or 'noop'}；"
                                "已归档耗尽主线并重置 needs_replan 计数 → 回 plan 继续，"
                                "不把主线耗尽计成恢复失败 / unrecoverable。", kind="system")
                    else:
                        note = (note + f"；needs_replan（第 {_replan_streak}/{_replan_limit} 次"
                                "重试规划）").strip("；")
                        with contextlib.suppress(Exception):
                            await store.add_activity(
                                task_id, 0, 0, "system", "needs_replan 重试规划",
                                f"恢复动作={_rec.get('action') or 'noop'}；仍无可用意图，"
                                f"回 plan 重试（{_replan_streak}/{_replan_limit}），不写终态",
                                kind="system")
                    return {"plan": [], "done": False, "terminal": "",
                            "needs_replan": True, "replan_streak": _replan_streak,
                            "plan_note": note, "round": rnd, "intents": [],
                            "recovery_action": str(_rec.get("action") or ""),
                            "mainline_reset": _mainline_reset}
                # 恢复路径全部失败：显式 unrecoverable，而不是 goals_unmet/stopped。
                note = (note + "；恢复尝试均未产生可派发动作 → unrecoverable").strip("；")
                with contextlib.suppress(Exception):
                    await store.add_activity(
                        task_id, 0, 0, "system", "unrecoverable",
                        f"needs_replan 恢复 {_replan_streak} 次仍为 0 条可派发意图"
                        f"（{_rec.get('action') or 'noop'}）→ 没有主线/假设/恢复路径可继续，"
                        "写 unrecoverable，不写 goals_unmet", kind="system")
                return {"plan": [], "done": True, "terminal": "unrecoverable",
                        "needs_replan": True, "replan_streak": _replan_streak,
                        "plan_note": note, "round": rnd, "intents": [],
                        "recovery_action": str(_rec.get("action") or "")}
        else:
            _replan_streak = 0
        return {"plan": plan_items, "done": False, "terminal": "",
                "needs_replan": bool(_entered_replan),
                "replan_streak": _replan_streak,
                "plan_note": note, "round": rnd, "intents": plan_items,
                "refill_streak": 0}

    async def refill(state: TaskState) -> dict[str, Any]:
        """**抢单补位（docs/128 pull）**：不重新规划，直接从黑板领下一批。

        为什么需要：`plan → Send 几条 → collect 等最慢那条` 是派单模型，
        每批都被最慢的意图拖住（实测 4 worker 理论上限 ~30 次 LLM/分钟，
        实际只有 11.5）。这里在 collect 之后直接领下一批，
        **把 planner 的决策延迟移出关键路径**；黑板空了才回去规划。
        """
        from qsight.core import blackboard as _bb

        _deep = int(state.get("round", 0)) >= int(getattr(settings, "deep_mode_round", 2) or 2)
        # 收敛/全目标 proven：保留在途 drain/黑板领取，但不再自动派新方向。
        _auto_stop = await _auto_dispatch_blocked(ctx, store, task_id)
        # findings 后半程（docs/248 P0-3）：refill 快路径也排一次
        with contextlib.suppress(Exception):
            await _fp.schedule_pending(ctx, store)
        # 证据齐备即收口（docs/222 P0-1）：refill 是循环的热路径，也必须判完成。
        # 实测 13 分钟只有 1 轮 plan，check_completion 只在 plan 里 → 永远等不到。
        with contextlib.suppress(Exception):
            from qsight.core import engagement as _engC1

            if await _engC1.check_completion(ctx, allow_stop=False):
                _okc1, _progc1 = await _engC1.all_proven(store, task_id)
                await store.add_activity(
                    task_id, 0, 0, "system", "目标证据齐备（refill 收口）",
                    f"目标 {_progc1} 全部有证据 → 停止派单，进入收尾", kind="system")
                return {"plan": [], "done": True, "terminal": "evidence_satisfied",
                        "round": int(state.get("round", 0)) + 1}

        # 链推进（docs/197 P0-1）：**每轮都先看链**。放在 plan 里不够 ——
        # 实测黑板还有存量意图时 collect→refill→work 不会回到 plan，
        # 于是链建好了却一条推进意图都没派出去（cursor 停在原地）。
        with contextlib.suppress(Exception):
            if not _auto_stop:
                await _dispatch_chain_steps(store, task_id, None)

        # 漏洞→利用剧本（docs/214 P0-4）：refill 是真正的快路径，这里也要看，
        # 否则洞躺在库里、黑板还有存量意图时永远轮不到它。
        with contextlib.suppress(Exception):
            from qsight.core import findings_flow as _ff2

            if not _auto_stop:
                await _ff2.dispatch_exploit_intents(ctx, limit=2)
        # docs/263：持久 Goal → chain_owner 深意图（快路径）
        with contextlib.suppress(Exception):
            from qsight.core import goal_engine as _ge2

            if not _auto_stop:
                await _ge2.ensure_chain_goals(store, task_id)
                _bench_g2 = True
                with contextlib.suppress(Exception):
                    from qsight.core import engagement as _eng_g2
                    await _eng_g2.ensure_mode(ctx)
                    _bench_g2 = _eng_g2.is_bench(ctx)
                await _ge2.dispatch_goal_intents(store, task_id, limit=1, bench=_bench_g2)

        # 覆盖驱动派单（docs/220 P0-2/P0-5/P0-6）：清单补齐 / 参数发散 / 同模式横向。
        # 也必须在 refill 上，否则规划轮少的时候覆盖面机制形同虚设。
        with contextlib.suppress(Exception):
            from qsight.core import campaign_v2 as _cv_cov
            if not _auto_stop and not _cv_cov.single_loop_enabled():
                await _dispatch_coverage(ctx, store, task_id, deep=_deep)
                await rebalance_active_intents(store, task_id, settings)

        # 单一主线硬门禁（docs/337 P0-1）：refill 快路径也必须只领「主线当前步骤意图 +
        # 证据补充意图」。先跑门禁：把当前步骤的 paused 意图恢复成 open、其它 open
        # 意图暂停，这样下面的黑板 claim 物理上只能领到被允许的意图。
        _gate_refill: dict[str, Any] = {}
        with contextlib.suppress(Exception):
            from qsight.core import exploit_builder as _eb_refill
            from qsight.core import campaign_v2 as _cv_refill
            if _cv_refill.single_loop_enabled():
                raise RuntimeError("single-loop: skip legacy refill gate")

            _gate_refill = await _eb_refill.gate_plan_items(
                store, task_id, [], goal=goal, owner="main",
                max_step_intents=int(getattr(settings, "mainline_max_step_intents", 1) or 1),
                max_evidence_intents=int(
                    getattr(settings, "mainline_max_evidence_intents", 1) or 1),
                source="refill")

        # 发现门禁进 refill（docs/140 R4）：这台主机还没有任何"端点事实"就领活，
        # 等于没画攻击面就开打（实测侦察只占 6%、越界 321 次）。
        with contextlib.suppress(Exception):
            _ep = await store._fetchone(
                "SELECT (SELECT COUNT(*) FROM exploration_nodes WHERE task_id=? AND kind='fact'"
                "        AND payload LIKE '%\"fact_kind\":\"endpoint\"%') f,"
                "       (SELECT COUNT(*) FROM task_assets WHERE task_id=?) a", (task_id, task_id))
            if _ep and int(_ep["a"] or 0) > 0 and int(_ep["f"] or 0) == 0:
                await _bb.publish(store, task_id,
                                  "先把这台主机的入口清单取回来（discover_endpoints + 首页/JS 指纹），"
                                  "再谈打参数", priority=72, detail="discovery_gate",
                                  managed=True,
                                  payload_hint={"technique": "discover_endpoints"})
                await store.add_activity(task_id, 0, 0, "planner", "补位前先补清单",
                                         "还没有端点事实 → 先取清单再领活", kind="planner")

        with contextlib.suppress(Exception):
            # docs/325 P1-5：running 数不得超过 worker 并发闸门（旧实现领 2× 并发，
            # 3 轮就留下 8 条 running 占着状态却没有真正执行）。每个名额领 1 条。
            _running_now = 0
            with contextlib.suppress(Exception):
                _run_row = await store._fetchone(
                    "SELECT COUNT(*) c FROM exploration_nodes WHERE task_id=?"
                    " AND kind='intent' AND state='running'", (task_id,))
                _running_now = int((_run_row["c"] if _run_row else 0) or 0)
            _primary_refill = await effective_worker_count(store, task_id, settings)
            _conc_refill = _lanes.total_capacity(_primary_refill, settings)
            _lane_limits_refill = _lanes.lane_limits(_primary_refill, settings)
            _want = min(_bb.MAX_CLAIM, max(0, max(1, _conc_refill) - _running_now))
            got = (await _bb.claim(store, task_id, f"refill{int(state.get('round', 0))}",
                                   limit=_want, lane_limits=_lane_limits_refill)
                   if _want > 0 else [])
            # 最后一道过滤：claim 之后若还有门禁不允许的（例如并发/旧数据），立刻暂停
            # 并丢弃，不让它进入 work。正常情况上门禁已把它们 pause，claim 领不到。
            if got and _gate_refill.get("enforced"):
                _kept: list[dict[str, Any]] = []
                for _g in got:
                    _adm = await _eb_refill.admit_intent(
                        store, task_id, int(_g.get("id") or 0),
                        payload=_g.get("payload") or {}, source="refill")
                    if _adm.get("allowed", True):
                        _kept.append(_g)
                got = _kept
            if got:
                items = [{"id": int(g["id"]), "summary": str(g["summary"])[:300],
                          "asset_ids": (g.get("payload") or {}).get("asset_ids") or [],
                          # docs/224 P0-1：refill 以前不传 payload → worker 拿不到
                          # script / done_when / force_matrix / endpoints（实测全丢）。
                          "payload": g.get("payload") or {}}
                         for g in got]
                await store.add_activity(
                    task_id, 0, 0, "planner", "黑板补位（不重新规划）",
                    f"直接领 {len(items)} 条：优先级 "
                    + "、".join(str(int((g.get("payload") or {}).get("priority") or 50))
                               for g in got), kind="planner")
                # refill 也要计轮次（docs/137 A5）：否则走 pull 的题 round 永远不动，
                # `max_rounds`/轮次类判据完全失效（实测 24 号 95 个意图却只算 7 轮）。
                _rnd = int(state.get("round", 0)) + 1
                with contextlib.suppress(Exception):
                    await store._exec(
                        "UPDATE tasks SET refill_rounds=COALESCE(refill_rounds,0)+1,"
                        " updated_at=? WHERE id=?",
                        (datetime.now(timezone.utc).isoformat(timespec="seconds"), task_id))
                return {"plan": items, "refilled": True, "round": _rnd,
                        "refill_streak": int(state.get("refill_streak") or 0) + 1}
        return {"plan": [], "refilled": False}

    def fanout(state: TaskState) -> Any:
        # Pull-drain barrier-free opt-in: one work branch drains the pending
        # intents internally instead of N Send branches fanning in at collect.
        items = _barrier_free_plan(state.get("plan") or [], settings)
        if items:
            # **payload 必须随意图一起下发**（docs/199 P0-1）：worker 靠它拿 chain_id。
            # 同时带 plan_ids：pull-drain 用它排除本轮尚未 start 的兄弟分支。
            return _fanout_sends(items)
        # 没有意图：只有目标已证明，或带**允许终态原因**（budget/user_stop/window_end/
        # solved/unrecoverable）才进 finalize。旧实现 `state.get("done")` 直接收尾，
        # 把 planner 的"本轮没派出去"误写成 goals_unmet（docs/343 P0-2）。
        if state.get("goals_done"):
            return "finalize"
        if state.get("done") and _tsem.is_allowed_terminal_reason(state.get("terminal")):
            return "finalize"
        # needs_replan / 没有允许终态原因 → 回 plan 重试/恢复（不是终态）。
        return "plan"

    async def collect(state: TaskState) -> dict[str, Any]:
        # findings 后半程（docs/248 P0-3）：candidate finding 自动排独立复测 + 写报告
        with contextlib.suppress(Exception):
            await _fp.schedule_pending(ctx, store)
        # 能力迁移闭环（自动）：空闲回收热路径上把已验证的 held+observed 能力
        # 沉淀为脱敏的跨任务模式（只注册一次；空 scope 不注册；下一个任务里
        # 只能实例化成未验证 open 假设，绝不是事实/已授权能力）。
        with contextlib.suppress(Exception):
            await auto_register_capability_patterns(store, task_id)
        # 证据齐备即收口（docs/222 P0-1）：完成判据必须挂在**热路径**上。
        # 实测 13 分钟只跑过 1 轮 plan —— check_completion 只在 plan 开头调，
        # 而 refill 每次都补货把黑板喂满 → 图永远回不到 plan → 8 个 open 目标
        # （evidence 全部 ok=True）永远没人打分。
        with contextlib.suppress(Exception):
            from qsight.core import engagement as _engC0

            if await _engC0.check_completion(ctx, allow_stop=False):
                _okc, _progc = await _engC0.all_proven(store, task_id)
                await store.add_activity(
                    task_id, 0, 0, "system", "目标证据齐备（collect 收口）",
                    f"目标 {_progc} 全部有证据 → 立刻结束本轮，不再派新意图", kind="system")
                return {"results": [], "done": True, "terminal": "evidence_satisfied",
                        "blackboard_depth": 0}
        # 提交即收尾（docs/154）：目标物已交付就别再等下一轮 plan ——
        # 实测"已记分但任务继续跑"能多烧 10–40 分钟（33/38/20 都是这样）。
        with contextlib.suppress(Exception):
            _prog = str(await store.get_setting(_sk.task_key("bench_flags", task_id), "") or "")
            if "/" in _prog:
                _c, _, _t = _prog.partition("/")
                if int(_t or 0) > 0 and int(_c or 0) >= int(_t or 0):
                    await store.add_activity(
                        task_id, 0, 0, "system", "交付物已满足（collect 收口）",
                        f"平台进度 {_prog}：立刻结束本轮，不再派新意图", kind="system")
                    return {"results": [], "done": True,
                            "terminal": "objective_satisfied", "blackboard_depth": 0}
        # 唤醒去抖：把同一批 worker 的连续完成合并成一次规划，避免抖动式弹跳
        debounce = int(getattr(settings, "wake_debounce_ms", 0) or 0)
        if debounce > 0:
            await asyncio.sleep(min(debounce, 2000) / 1000)
        results = state.get("results") or []
        # 单一主线自动闭环（docs/337 P0-1）：worker 完成后自动 advance/fail 其绑定的
        # 主线步骤并把结果记为证据（worker.settle 已调用一次；这里是幂等兜底，
        # 兼容自定义 worker / 旧 checkpoint；产物钩子提前推进过的步骤不会二次推进）。
        with contextlib.suppress(Exception):
            from qsight.core import exploit_builder as _eb_collect

            for _r in results:
                if not isinstance(_r, dict):
                    continue
                _iid = int(_r.get("intent_id") or 0)
                _terminal = str(_r.get("terminal") or _r.get("terminal_reason") or "")
                _se_r = _r.get("self_eval") if isinstance(_r.get("self_eval"), dict) else {}
                if (not _iid or _terminal in {"paused_by_mainline", "superseded", "cancelled"}
                        or bool(_r.get("superseded"))
                        or str(_se_r.get("blocked_by") or "") == "superseded_by_fact"):
                    continue
                await _eb_collect.on_intent_finished(
                    store, task_id, _iid,
                    self_eval=_r.get("self_eval"),
                    writes=_r,
                    terminal=_r.get("terminal") or _r.get("terminal_reason") or "",
                    evidence=_r.get("evidence") or "")
        # 统一 Task Solver Controller：把本轮 worker 结局经既有 API 回写
        # negative / source / evidence 账本（幂等；任何失败不影响回收）。
        with contextlib.suppress(Exception):
            from qsight.core import solver_controller as _sctl_collect

            await _sctl_collect.ingest_results(
                store, task_id, results, source="collect")
        if results:
            total_f = sum(int(r.get("facts", 0)) for r in results)
            total_a = sum(int(r.get("assets", 0)) for r in results)
            total_v = sum(int(r.get("findings", 0)) for r in results)
            # 空转退避（docs/165）：一轮下来 0 事实/0 资产/0 漏洞 = 这轮白跑。
            # 实测退化到每分钟 8 个 plan→work→collect 循环（10 分钟 81 次「本轮回收」），
            # 每个循环都烧一次规划回合，而问题在于**意图本身没产出**。
            # 连续空轮就指数退避，让槽位等真东西，而不是刷回合数。
            _empty = (total_f + total_a + total_v) == 0
            _bk = 0
            with contextlib.suppress(Exception):
                _bk = int(str(await store.get_setting(
                    _sk.task_key("empty_rounds", task_id), "0") or "0"))
            if _empty:
                _bk += 1
                # 连续空轮 → 指数退避（3/6/12/24s，封顶 30s），别拿规划回合换墙钟
                with contextlib.suppress(Exception):
                    await asyncio.sleep(min(30, 3 * (2 ** min(_bk - 1, 3))))
                with contextlib.suppress(Exception):
                    await store.set_setting(_sk.task_key("empty_rounds", task_id), str(_bk))
            else:
                with contextlib.suppress(Exception):
                    await store.set_setting(_sk.task_key("empty_rounds", task_id), "0")
            if not _empty:
                await store.add_activity(
                    task_id, 0, 0, "system", "本轮回收",
                    f"意图 {len(results)} 条：事实 {total_f} 资产 {total_a} 漏洞 {total_v}",
                    kind="system",
                )
        with contextlib.suppress(Exception):
            await derive_next_intents(store, settings, task_id=task_id, results=results)
        # 实验结局 → 假设 payload 的贝叶斯后验（仅更新已 confirmed/refuted 的节点；
        # 状态归 finish_intent 管；同一节点同一结局幂等，只更新一次）。
        with contextlib.suppress(Exception):
            if results:
                _n_post = await update_settled_hypothesis_posteriors(store, task_id)
                if _n_post:
                    await store.add_activity(
                        task_id, 0, 0, "system", "假设后验更新",
                        f"本轮结果回填了 {_n_post} 条已证实/已否证假设的 posterior/confidence",
                        kind="system")
        # 黑板深度写进状态（docs/128）：after_collect 是同步条件边，只能读状态。
        _bb_depth = 0
        with contextlib.suppress(Exception):
            from qsight.core import blackboard as _bb

            _bb_depth = await _bb.depth(store, task_id)
        # 假设兜底（docs/86）：模型常忘了 record_hypothesis，但几乎都会写 next_hint。
        # **但不再用它批量造假设**（docs/204 P0-2）：实测 336 条假设里 331 条是这样造出来的，
        # 内容全是"环境不可达/方向收敛"这类操作性结论，把题面线索假设（goal 来源，仅 5 条）
        # 彻底淹没在 planner 的视图里。
        # 现在只在"连一条 assumption 都没有"时补一条，且必须**不是环境类结论**。
        with contextlib.suppress(Exception):
            if results and not await store.open_hypotheses(task_id, limit=1):
                seen_h = {str(r["summary"] or "").strip()[:80]
                          for r in await store._fetchall(
                              "SELECT summary FROM exploration_nodes WHERE task_id=?"
                              " AND kind='hypothesis'", (task_id,))}
                _ENVISH = ("不可达", "端口", "超时", "环境", "connect", "timeout",
                           "已收敛", "已封闭", "预算")
                for r in results:
                    hint = str((r.get("self_eval") or {}).get("next_hint") or "").strip()
                    if not hint or hint[:80] in seen_h:
                        continue
                    if any(k in hint for k in _ENVISH):
                        continue          # 环境/收敛类结论不是假设，写 fact 就够了
                    _g = 0
                    with contextlib.suppress(Exception):
                        _in = await store.get_node(int(r.get("intent_id") or 0)) or {}
                        _g = int((_in.get("payload") or {}).get("goal_id") or 0)
                    await store.add_hypothesis(
                        task_id, text=hint[:200],
                        criterion="（由自评 next_hint 自动登记，可被 record_hypothesis 覆盖）",
                        next_action=hint[:200], goal_id=_g,
                        parent=int(r.get("intent_id") or 0))
                    break
        # 热数据折叠：事实超过阈值就把最老的一批压成 digest，上下文保持常数级
        # 零产出轮次标记（收敛阀的数据源）：本轮没有任何新事实/资产/漏洞就记一条。
        with contextlib.suppress(Exception):
            produced = sum(int(r.get("facts", 0)) + int(r.get("assets", 0))
                           + int(r.get("findings", 0)) for r in results) if results else 0
            if produced == 0:
                await store.add_activity(
                    task_id, 0, 0, "system", "无产出轮次",
                    f"本轮 {len(results or [])} 条意图，新增产出 0", kind="system")
        with contextlib.suppress(Exception):
            await store.compact_facts(task_id)
        # 经验采纳扫描：检索出来的经验有没有真的被"用上"（引用了同名工具）。
        # 纯统计，不改变任何可用性 —— 采纳率低的经验只是排序靠后，仍可被检索/加载。
        with contextlib.suppress(Exception):
            from qsight.core.agents import T_WORKER as _WORKER_TOOLS

            pending = await store.pending_exposures(task_id)
            if pending:
                kids = sorted({int(x["knowledge_id"]) for x in pending})
                marks = ",".join("?" for _ in kids)
                bodies = {int(r["id"]): str(r["body"] or "") for r in await store._fetchall(
                    f"SELECT id, body FROM knowledge WHERE id IN ({marks})", tuple(kids))}
                pairs: list[tuple[int, str]] = []
                for exp in pending:
                    body = bodies.get(int(exp["knowledge_id"]), "")
                    if not body:
                        continue
                    used = [t for t in _WORKER_TOOLS if t in body]
                    if not used:
                        continue
                    rows = await store._fetchall(
                        "SELECT tool FROM tool_runs WHERE task_id=? AND created_at>=?"
                        " ORDER BY id LIMIT 40", (task_id, exp["ts"]))
                    hit = next((r["tool"] for r in rows if r["tool"] in used), "")
                    if hit:
                        pairs.append((int(exp["id"]), hit))
                if pairs:
                    await store.mark_adoptions(pairs)
        # 周期核验目标（关键）：以前只在 finalize 才用证据核验，于是 b-01 明明
        # 早就"确认可达 + 拿到指纹"，goal 却一直 open，planner 每轮都围绕它派单，
        # 67 个意图 101 分钟打转。这里每轮都尝试一次按证据证明目标。
        with contextlib.suppress(Exception):
            _ov0 = await store.overview(task_id)
            if any(g.state != "proven" for g in _ov0.goals):
                # ① 确定性规则：证据面达到可观测判据就直接证明（不花模型调用）
                _n1 = await auto_prove_goals(store, task_id, _ov0)
                # ② 规则判不出来的，再让 judge 按证据判
                _ov1 = await store.overview(task_id) if _n1 else _ov0
                _n2 = await _verify_goals_by_evidence(_ov1)
                if _n1 or _n2:
                    await store.add_activity(
                        task_id, 0, 0, "system", "目标核验",
                        f"本轮标记 {_n1 + _n2} 个目标为 proven（规则 {_n1} / judge {_n2}）",
                        kind="system")
        # 目标全部证明 → 收尾。完成与否**只由目标判定**（与 ARTEX 一致）：
        # 不看"有没有出现某个字符串"，也不为某类题目特设门禁。
        ov = await store.overview(task_id)
        goals_done = bool(ov.goals) and all(g.state == "proven" for g in ov.goals)
        # docs/327：评估类任务的完成门禁。目标全 proven 不等于评估完成——
        # medium/high candidate/suspect 必须 verified+proof；low-only 必须有
        # 任务报告显式声明"未发现高/中危"并列出覆盖与缺口。门禁不通过时
        # 不能把 goals_done/done 写回 state，否则 after_collect 会直接 finalize。
        if goals_done:
            _ag_ok, _ag_why = False, "评估完成门禁未执行"
            try:
                from qsight.core import engagement as _eng_gate
                from qsight.reports import final_report as _fr_gate

                # low-only 评估：在 goals_done 判定前确定性登记任务级报告，
                # 打破“完成门禁要求报告 / 报告只在终态 finalize 生成”的循环。
                # helper 自身幂等，且有 blocked 高/中危 candidate 时会跳过。
                with contextlib.suppress(Exception):
                    await _fr_gate.ensure_runtime_assessment_report(store, task_id)
                _ag_ok, _ag_why = await _eng_gate.assessment_completion_gate(store, task_id)
            except Exception as exc:                          # noqa: BLE001
                _ag_ok = False
                _ag_why = f"评估完成门禁异常：{type(exc).__name__}: {exc}"
            if not _ag_ok:
                goals_done = False
                _memo = (getattr(ctx, "extra", None) or {}).get("task_memo")
                if isinstance(_memo, dict) and not _memo.get("assessment_gate_noted"):
                    _memo["assessment_gate_noted"] = 1
                    with contextlib.suppress(Exception):
                        await store.add_activity(
                            task_id, 0, 0, "system", "评估完成门禁未通过，暂不收口",
                            f"{_ag_why} —— 目标状态不能把 candidate/suspect 或"
                            " low-only 无声明报告变成评估完成",
                            kind="system")
        # 平台闸门：goals 只是中间里程碑。TSecBench 任务必须 flag 拿满才算完成
        # （arena 每 18 秒把 correct/total 写进 setting）。没有这个闸门就会出现
        # "三个里程碑一过 → 任务标已完成，而 4 个 flag 只拿到 0 个"。
        if goals_done:
            with contextlib.suppress(Exception):
                _prog = str(await store.get_setting(_sk.task_key("bench_flags", task_id), "") or "")
                if "/" in _prog:
                    _c, _, _t = _prog.partition("/")
                    if int(_t or 0) > 0 and int(_c or 0) < int(_t or 0):
                        goals_done = False
                        await store.add_activity(
                            task_id, 0, 0, "system", "里程碑已达成但 flag 未满",
                            f"平台进度 {_prog}：只能算进行中，不能标完成", kind="system")
        if goals_done:
            # Same closure cooldown as engagement.check_completion.  This
            # alternate collect path previously bypassed it and closed the
            # task immediately after #147/#151 became impact-proven.
            with contextlib.suppress(Exception):
                from qsight.core import engagement as _eng_cd
                _cd_ok, _cd_why = await _eng_cd.closure_cooldown_gate(store, task_id)
                if not _cd_ok:
                    goals_done = False
                    _tm = (getattr(ctx, "extra", None) or {}).get("task_memo")
                    if isinstance(_tm, dict) and not _tm.get("closure_cooldown_noted"):
                        _tm["closure_cooldown_noted"] = 1
                        await store.add_activity(
                            task_id, 0, 0, "system", "收口冷却：暂不 goals_proven",
                            _cd_why, kind="system")
        if goals_done and not state.get("goals_done"):
            await store.add_activity(task_id, 0, 0, "system", "目标已全部证明",
                                     "提前收尾，不再派新意图", kind="system")
        # 状态瘦身：本轮结果与意图历史都已落库，state 里不再保留（checkpoint 才不膨胀）
        # done 必须每轮重算：planner 某一轮说 done=True 之后，如果 collect 不覆盖它，
        # 下一轮 after_collect 会一直看到 done=True → 直接 finalize（goals_unmet）。
        # b-01 / c-06 反复"跑到一半就 goals_unmet"就是这个残留。
        # 空转刹车（docs/132 ③ / docs/135 S3）：已有候选 flag + 10 分钟无新事实
        # → 不要再派意图了（实测 03 空转 55 分钟、刷了 60+ 次）。
        # 不能要求 goals_done：16 题正是「候选 17:04 就有、目标没被判证明」，
        # 于是这条刹车整轮没响，任务在"重复提交同一候选"上空转 10 小时。
        _stop_spin = False
        with contextlib.suppress(Exception):
            _cand = await store._fetchone(
                "SELECT COUNT(*) c, min(created_at) t FROM flag_candidates WHERE task_id=?"
                " AND status IN ('pending','picked')", (task_id,))
            _ncand = int((_cand or {})["c"] or 0)
            _first = str((_cand or {})["t"] or "")
            if _ncand > 0:
                _nf = await store._fetchone(
                    "SELECT COUNT(*) c FROM exploration_nodes WHERE task_id=?"
                    " AND kind='fact' AND created_at >= ?",
                    (task_id, time.strftime("%Y-%m-%dT%H:%M:%S+00:00",
                                            time.gmtime(time.time() - 600))))
                # 候选出现满 10 分钟仍没被交掉（平台没记分），才算空转：
                # 给 arena 的 signalman 与工具提交留出窗口，避免枪口抬太快。
                _aged = True
                if _first:
                    with contextlib.suppress(Exception):
                        _t0 = time.mktime(time.strptime(_first[:19], "%Y-%m-%dT%H:%M:%S")) \
                            - time.timezone
                        _aged = (time.time() - _t0) > 600
                _stop_spin = int((_nf or {})["c"] or 0) == 0 and _aged
        if _stop_spin:
            await store.add_activity(
                task_id, 0, 0, "system", "停止空转（flag 候选已在库）",
                "已有候选 flag 且 10 分钟内没有新事实 → 本轮不再派意图，"
                "把时间让给提交与报告。", kind="system")
            return {"goals_done": goals_done, "results": [], "intents": [], "done": True,
                    "terminal": "flag_pending_submit", "blackboard_depth": 0}
        return {"goals_done": goals_done, "results": [], "intents": [],
                "done": bool(goals_done), "terminal": "",
                "needs_replan": False, "blackboard_depth": _bb_depth}

    async def _verify_goals_by_evidence(ov: Any) -> int:
        """目标没被标记，但证据很硬时，让 judge 按证据判一次。

        只在「有 observed 提交类事实 / 已复核发现」时才调用，避免无谓的模型开销。
        docs/322：送给 judge 的证据已在 `completion_evidence` 里过滤（未观察事实、
        未复核 finding 不进 prompt）；judge 的裁决以显式 system 来源落库。
        """
        try:
            ev = await store.completion_evidence(task_id)
        except Exception:
            return 0
        open_goals = [g for g in ov.goals if g.state != "proven"]
        _proof_objs: list[dict] = []
        with contextlib.suppress(Exception):
            from qsight.core import observed_gate as _og_vg

            _proof_objs = await _og_vg.validated_proof_objects(store, task_id, limit=8)
        if not open_goals or not (ev["submitted"] or ev["confirmed"] or _proof_objs):
            return 0
        lines = ["## 未证明的目标"] + [f"- #{g.id} {g.text}" for g in open_goals]
        if ev["submitted"]:
            lines += ["\n## 已登记的 observed 事实"] + [
                f"- #{x['id']} {x['summary']}" for x in ev["submitted"]]
        if ev["confirmed"]:
            # **证据必须真的送到法官眼前**。历史缺陷：这里只送目标、不送证据，
            # 法官只能回 {"proven": []}，于是"明明有 20 条 verified 发现，任务仍永不收尾"
            # （本地靶场实测 14 findings / 0 pass，全部卡在 status=running）。
            lines += ["\n## 已复核的发现（含可复现证据）"] + [
                f"- #{x['id']} [{x['severity']}｜{x.get('verify_state') or '—'}] {x['title']}"
                + (f"\n  证据：{x['evidence']}" if x.get("evidence") else "")
                for x in ev["confirmed"]]
        if _proof_objs:
            lines += ["\n## 有效 ProofObject 证书"] + [
                f"- proof:{p.get('proof_id')} [level {p.get('proof_level')}] "
                f"{str(p.get('claim') or '')[:120]} refs={','.join(p.get('evidence_refs') or [])[:160]}"
                for p in _proof_objs]
        prompt = ("下面是任务的目标与已有证据。请判断哪些目标**已经被证据完全满足**。\n"
                  "只输出 JSON：{\"proven\": [目标id...]}\n"
                  "（这里列出的证据只包含 observed 提交事实、verified+proof 发现与有效 ProofObject；"
                  "模型自述/未观察事实不在其中。）\n"
                  "严格标准：证据必须直接对应目标（例如目标要求取得并提交凭证，就必须有提交成功的记录；"
                  "目标要求利用成功，就必须有'可复现的利用结果'，只有'存在可疑入口/指纹/资产数量'不算）。\n"
                  "docs/359：仅 2xx/3xx 请求、资产数量、finding 数量、请求次数都不能证明目标；"
                  "必须有 verified+proof finding / 有效 ProofObject / oracle verdict+证据 / 平台提交成功记录。\n"
                  "拿不准的一律不列入。\n\n" + "\n".join(lines))
        try:
            from qsight.llm.records import call_model, cap_tokens
            from langchain_core.messages import HumanMessage, SystemMessage

            resp = await call_model(model, [SystemMessage(content=prompt),
                                            HumanMessage(content="只输出 JSON")],
                                    store, task_id=task_id, role="judge", purpose="verify_goals")
            data = _parse_json(str(getattr(resp, "content", "")))
            ids = parse_proven_ids(data)
        except Exception:
            return 0
        marked = 0
        valid = {g.id for g in open_goals}
        _cited_findings = [int(x["id"]) for x in (ev.get("confirmed") or [])][:8]
        _cited_proofs = [str(p.get("proof_id") or "") for p in _proof_objs if p.get("proof_id")][:8]
        for gid in ids:
            if gid not in valid:
                continue
            from qsight.core import observed_gate as _og_j

            _evj = (f"judge 按证据核验通过（agent 未显式标记）："
                    f"{len(ev['submitted'])} 条 observed 提交事实 / "
                    f"verified+proof findings {_cited_findings or '无'} / "
                    f"proofs {_cited_proofs or '无'}")
            _okj = await _og_j.system_prove_goal(
                store, task_id, int(gid), _evj,
                source="verify_goals_by_evidence")
            if _okj:
                marked += 1
        if marked:
            await store.add_activity(
                task_id, 0, 0, "system", "目标核验：按证据补记为已达成",
                f"{marked} 个目标（原始记录未显式标记）", kind="system")
        return marked

    async def _learn_chain() -> None:
        """经验回灌（docs/133 E）：把本题**拿到结果的链条**写进经验库。

        实测 skill_usage 只有 3 次、经验库几乎没被用起来 —— 同类题第二次出现时
        还在从零挖（03 的"证书 SHA256 XOR 内嵌密钥"这种链条本可复用）。
        """
        with contextlib.suppress(Exception):
            from qsight.rag import ingest

            fnd = await store.list_findings(task_id, limit=50)
            hot = [f for f in (fnd or [])
                   if str(f.get("verify_state") or "") == "verified"
                   and str(f.get("severity") or "").lower() in ("critical", "high")]
            if not hot:
                return
            body = "\n".join(f"- [{f.get('severity')}] {f.get('title')}\n  {str(f.get('evidence'))[:600]}"
                             for f in hot[:4])
            await ingest(store, title=f"利用链：{goal[:60]}", body=body[:6000],
                         tags=["chain", "exploit"], kind="experience")

    async def finalize(state: TaskState) -> dict[str, Any]:
        # docs/343 P0-2 / docs/345 §5：finalize 是终态的唯一出口，必须有"允许的终态原因"。
        # 先在收尾前无条件核验证据；只有目标被证明、或显式预算耗尽 / 用户停止 /
        # 窗口结束 / 确认 unrecoverable 才允许收尾。
        # 如果只是 planner 本轮 0 条可派发意图（目标未证明、没有允许原因），
        # 拒绝写 goals_unmet/stopped，返回 needs_replan 让图回 plan 恢复/重规划。
        ov = await store.overview(task_id)
        # 活干完了但忘了标记 → 收尾前**无条件**按证据核验一次（docs/137 A6）。
        # 原来只在 `state.done` 时核验，实测 34/35 号 judge 调用 0 次、目标全 open，
        # 收尾必然 goals_unmet —— 有证据也没人仲裁。
        if not (bool(ov.goals) and all(g.state == "proven" for g in ov.goals)):
            if await _verify_goals_by_evidence(ov):
                ov = await store.overview(task_id)
        goals_done = bool(ov.goals) and all(g.state == "proven" for g in ov.goals)
        # Do not declare goals_proven while a verified medium/high auth/bypass
        # finding still stops at reachability.  Create the persistent
        # impact-upgrade follow-up BEFORE computing the final gate, so the new
        # open goal blocks premature completion and drives data/impact proof.
        if goals_done:
            try:
                from qsight.core import high_value_followup as _hvf_final

                _impact_made = await _hvf_final.ensure_followup_goals(store, task_id)
                if _impact_made:
                    ov = await store.overview(task_id)
                    goals_done = bool(ov.goals) and all(
                        g.state == "proven" for g in ov.goals)
                    await store.add_activity(
                        task_id, 0, 0, "system", "影响升级跟进已创建",
                        f"verified finding 尚未证明业务影响 → 新建 {_impact_made} 条"
                        " impact-upgrade 跟进；暂不标记 goals_proven，继续验证数据/影响。",
                        kind="system")
            except Exception as exc:                          # noqa: BLE001
                with contextlib.suppress(Exception):
                    await store.add_activity(
                        task_id, 0, 0, "system", "影响升级跟进创建失败",
                        f"{type(exc).__name__}: {exc}", kind="system")
        # docs/327：终态也必须重跑评估完成门禁（collect / 历史 checkpoint / judge
        # 都可能是 goals proven 的来源）。门禁不过 → 一律 goals_unmet，不能
        # 因为 state.goals_done 残留就给 goals_proven。
        _final_gate_ok, _final_gate_why = True, ""
        if goals_done:
            try:
                from qsight.core import engagement as _eng_fin_gate
                from qsight.reports import final_report as _fr_fin_gate

                # 与 collect / check_completion 同一口径：low-only 评估在终态
                # 判定前确定性登记任务级报告；有 blocked 高/中危候选时 helper
                # 会跳过，不能靠它提前收口。
                with contextlib.suppress(Exception):
                    await _fr_fin_gate.ensure_runtime_assessment_report(store, task_id)
                _final_gate_ok, _final_gate_why = await _eng_fin_gate.assessment_completion_gate(
                    store, task_id)
            except Exception as exc:                          # noqa: BLE001
                _final_gate_ok = False
                _final_gate_why = f"评估完成门禁异常：{type(exc).__name__}: {exc}"
            if not _final_gate_ok:
                goals_done = False
                with contextlib.suppress(Exception):
                    await store.add_activity(
                        task_id, 0, 0, "system", "终态评估完成门禁未通过",
                        f"{_final_gate_why} —— 不标记 goals_proven；"
                        "仅在显式预算/无法恢复等允许终态下收尾",
                        kind="system")
        _mr = int(getattr(settings, "max_rounds", 0) or 0)
        _term = str(state.get("terminal") or "")
        _cause = _tsem.terminal_cause(state, max_rounds=_mr)
        if not goals_done and not _cause:
            # 没有允许的终态原因：拒绝收尾。典型场景 = planner 本轮 0 条可派发意图、
            # 门禁/调度暂时为 0、或 LLM 自己说 done——这些都可能是状态机暂时状态，
            # 不是任务失败（docs/343 P0-2）。最终仍由 plan 的 recovery 决定下一步。
            _replan = int(state.get("replan_streak") or 0) + 1
            with contextlib.suppress(Exception):
                await store.add_activity(
                    task_id, 0, 0, "system",
                    "finalize 拒绝非终态收尾（needs_replan）",
                    f"terminal={_term!r}、cause=''；目标未证明、预算未耗尽、"
                    "非用户/窗口停止、没有 unrecoverable 证据 → 不写 goals_unmet，"
                    "返回 plan 恢复/重规划。", kind="system")
            return {"done": False, "terminal": "", "goals_done": False,
                    "needs_replan": True, "replan_streak": _replan,
                    "plan_note": "finalize_blocked_needs_replan"}
        # 到这里才允许终态；先做能力迁移注册/经验链收尾（幂等）。
        # 任务完成时也做一次能力迁移注册（覆盖从未经过 collect 的收尾路径）；
        # 幂等：collect 已处理过的能力节点不会重复注册。
        with contextlib.suppress(Exception):
            await auto_register_capability_patterns(store, task_id)
        with contextlib.suppress(Exception):
            await _learn_chain()
        # 终态原因：目标被证明 = solved；max_rounds 是显式预算耗尽，为兼容旧看板/测试
        # 结果仍写 goals_unmet（但 terminal_cause 标 max_rounds，且绝不会由零派发导致）；
        # 其它显式允许原因原样保留（budget_exhausted / guard_loop / unrecoverable ...）。
        if goals_done:
            reason = "goals_proven"
        elif _cause == "max_rounds":
            reason = "goals_unmet"
        elif _cause:
            reason = _cause
        else:
            reason = "goals_unmet"
        _cause_label = _cause if _cause and _cause != reason else ""
        await store.add_activity(
            task_id, 0, 0, "system", "任务结束",
            f"{reason}{'（cause=' + _cause_label + '）' if _cause_label else ''}",
            kind="system")
        # 自动复盘入库（跨任务复利）：把"真的出过货"的意图链写成经验条目。
        # 不做这件事，`search_experience` 永远是空的 —— 实测三轮实战里
        # `record_experience` 调用接近 0，于是下一题还是从零开始。
        # 只写客观事实（意图 → 用了什么 → 产出了什么），不做成败归因，也不规定打法。
        with contextlib.suppress(Exception):
            eps = await store.successful_episodes(task_id, limit=3)
            _dup = await store._fetchone(
                "SELECT COUNT(*) c FROM knowledge WHERE task_id=? AND kind='experience'"
                " AND tags LIKE '%autopsy%'", (task_id,))
            if eps and not int((_dup["c"] if _dup else 0) or 0):
                head = f"任务 {task_id[:8]}（{reason}）里真正出过货的动作序列"
                body_lines = []
                for e in eps:
                    # 字段名是 tool_sequence（"a×3、b×1"），早期写成 tools 会永远拿到空
                    seq = str(e.get("tool_sequence") or "")[:160]
                    body_lines.append(
                        f"- 意图「{str(e.get('summary') or '')[:80]}」"
                        f"：用 {seq or '（未记录）'}，"
                        f"产出事实 {int(e.get('facts') or 0)} / 发现 {int(e.get('findings') or 0)}")
                await store.add_knowledge(
                    title=head, body="\n".join(body_lines)[:4000],
                    tags=["autopsy", reason], kind="experience", task_id=task_id)
                await store.add_activity(
                    task_id, 0, 0, "system", "自动复盘入库",
                    f"{len(eps)} 条有效动作链已写入经验库"
                    f"（{len(eps)} 条有效链 / {len(ov.goals)} 个目标）", kind="system")
        # 策略记忆：只从 verified+proof 的成功任务蒸馏“漏洞类×动作序列×路线”，
        # 供后续任务 planner 的自主决策简报检索；benchmark 任务不写入。
        with contextlib.suppress(Exception):
            from qsight.core import strategy_memory as _sm_fin

            await _sm_fin.record_task_strategy(store, task_id)
        with contextlib.suppress(Exception):
            from qsight.core import wake_bus as _wb_fin

            _wb_fin.clear(task_id)
        return {"done": True, "terminal": reason, "goals_done": goals_done,
                "needs_replan": False, "terminal_cause": _cause or reason}

    def after_collect(state: TaskState) -> str:
        if state.get("goals_done"):
            return "finalize"
        # 只有带允许终态原因的 done 才收尾；零派发/needs_replan 的 done 残留必须回 plan。
        # （docs/343 P0-2：planner no action 不得成为 tasks 终态。）
        if state.get("done"):
            if _tsem.is_allowed_terminal_reason(state.get("terminal")):
                return "finalize"
            return "plan"
        _mr = int(getattr(settings, "max_rounds", 0) or 0)
        if _mr > 0 and int(state.get("round", 0)) >= _mr:
            return "finalize"        # 0 = 不限轮数（按目标达成结束）
        # 黑板里还有可领的活 → 先补位（pull），别让 planner 的决策延迟卡住 worker。
        # docs/262：深度模式（round>=2）下连续 refill 会挤掉 planner —— 最多补一次就回规划。
        _deep = int(state.get("round", 0)) >= int(getattr(settings, "deep_mode_round", 2) or 2)
        with contextlib.suppress(Exception):
            from qsight.core import blackboard as _bb

            if _bb.pending_sync(state) > 0:
                if _deep and int(state.get("refill_streak") or 0) >= 1:
                    return "plan"
                return "refill"
        return "plan"

    # 并发闸门：懒创建（图构建可能发生在没有事件循环的同步上下文里，如测试）。
    # 作用只有一个——别让扇出来的十几个意图同时砸网关（限流会把整轮拖死）。
    _slot_box: dict[str, Any] = {}
    _max_conc = max(1, int(getattr(settings, "worker_count", 6) or 6))
    # 每目标在途上限：多目标时防止一个 host 占满全局 worker/LLM 槽。
    from qsight.core.target_shards import (TargetConcurrencyGate, intent_endpoint,
                                           intent_host)

    _host_gate = TargetConcurrencyGate(
        int(getattr(settings, "max_inflight_per_host", 0) or 0))
    # 验证通道：独立信号量 + 独立 host 闸门；不占 primary worker 槽。
    _verify_slot_box: dict[str, Any] = {}
    _verify_host_gate = TargetConcurrencyGate(
        int(getattr(settings, "verify_lane_per_host", 2) or 0))

    def _worker_slot(n: int = 0) -> Any:
        want = max(1, int(n or _max_conc))
        sem = _slot_box.get("sem")
        if sem is None or _slot_box.get("n") != want:
            sem = asyncio.Semaphore(want)
            _slot_box["sem"] = sem
            _slot_box["n"] = want
        return sem

    def _verify_slot(primary: int = 0) -> Any:
        """验证通道的全局信号量；关闭通道时返回 None（调用方回退 primary）。"""
        want = _lanes.verify_lane_capacity(primary or _max_conc, settings)
        if want <= 0:
            return None
        sem = _verify_slot_box.get("sem")
        if sem is None or _verify_slot_box.get("n") != want:
            sem = asyncio.Semaphore(want)
            _verify_slot_box["sem"] = sem
            _verify_slot_box["n"] = want
        return sem

    async def _run_one(payload: dict[str, Any]) -> dict[str, Any]:
        """执行单个意图（原 work 主体；pull-drain 复用同一套租约/信号量/端点锁）。

        Send 扇出意味着这里会被**并发**调用多次；每个意图用自己派生的上下文与子图，
        所以并发的 cookie jar / 计数 / 归因互不干扰。没有 factory 时退回共享子图（老行为）。

        并发闸门：`worker_count` 之前是死配置（存进 task.max_workers 但没人用），
        并发度实际由"这一轮派了几条"决定 —— 峰值 6~7、平均只有 1.2~1.4。
        这里用一个信号量真正设上限，作用只是**别打爆网关**，不是压制吞吐。
        """
        intent = (payload or {}).get("intent") or {}
        iid = int(intent.get("id") or 0)
        # 租约（docs/128 黑板）：标记"这条正在被谁跑"，别的 worker 不会重复领；
        # 跑完由 finish_intent 改状态，租约到期自动回到可领。
        if iid:
            with contextlib.suppress(Exception):
                from qsight.core import blackboard as _bb

                await _bb.touch(store, task_id, iid, worker=f"w{iid}")
        # 单一主线最后一道门禁（docs/337 P0-1）：即使旧 checkpoint / 旁路 fanout 把
        # 6 条平行意图送进来，work 在执行前也只放行「当前 active 步骤绑定的意图」或
        # 「证据补充意图」；其余立即 pause，不消耗 worker / 模型调用。
        _admit: dict[str, Any] = {}
        with contextlib.suppress(Exception):
            from qsight.core import exploit_builder as _eb_work
            from qsight.core import campaign_v2 as _cv_work
            if _cv_work.single_loop_enabled():
                raise RuntimeError("single-loop: skip legacy admit gate")

            _admit = await _eb_work.admit_intent(
                store, task_id, iid,
                payload=(payload or {}).get("payload") or intent.get("payload") or {},
                source="work")
        if _admit and not _admit.get("allowed", True):
            with contextlib.suppress(Exception):
                await store.add_activity(
                    task_id, iid, 0, "system", "主线门禁拦下并行意图",
                    f"#{iid} 不属于主线当前步骤，也不是证据补充意图 → 已暂停"
                    f"（{_admit.get('reason') or 'not_mainline_step'}）；不执行、不消耗模型调用",
                    kind="system")
            return {"results": []}
        sub = worker_factory(iid)
        _conc_now = await effective_worker_count(store, task_id, settings)
        _host_key = await intent_host(store, task_id, intent, payload)
        # 验证意图走独立 lane：独立信号量 + 独立 host 闸门，不占 primary 槽。
        # 分类复用 worker 同一套 roles.infer_role，避免调度与实际角色不一致。
        _intent_payload = intent.get("payload")
        if not isinstance(_intent_payload, dict):
            _intent_payload = ((payload or {}).get("payload")
                               if isinstance(payload, dict) else {}) or {}
        _lane = _lanes.classify_lane(str(intent.get("summary") or ""), _intent_payload)
        _verify_lane = (_lane == _lanes.LANE_VERIFY
                        and _lanes.verify_lane_enabled(settings))
        _slot_sem = _verify_slot(_conc_now) if _verify_lane else _worker_slot(_conc_now)
        _lane_host_gate = _verify_host_gate if _verify_lane else _host_gate
        if _verify_lane and _slot_sem is None:      # 防御：通道关闭/容量 0 回落 primary
            _verify_lane = False
            _slot_sem = _worker_slot(_conc_now)
            _lane_host_gate = _host_gate
        _host_sem = _lane_host_gate.semaphore_for(_host_key)
        # plan 直发路径不经过 blackboard.claim：在 work 入口补一道端点互斥。
        # 已被 claim 加锁的（payload._endpoint_lock）不重复加锁，由 finish_intent 释放。
        # 锁在拿到 host/通道槽之后再取：验证分支排队等验证槽时不会握着端点锁，
        # 从而不阻塞探索分支对同一端点的执行。
        _ep_target, _ep_method, _ep_identity = intent_endpoint(intent, payload)
        _ep_key, _ep_held, _ep_release, _ep_try = "", False, None, None
        _pre_lock = str((intent.get("payload") or {}).get("_endpoint_lock") or "")
        if iid and not _pre_lock and _ep_target:
            from qsight.core.wave_scheduler import (
                endpoint_lock_key as _elk, release as _ep_rel, try_acquire as _ep_try)

            _ep_release = _ep_rel
            if _ep_target.startswith("/") and _host_key:
                _ep_target = f"{_host_key}{_ep_target}"
            _ep_key = _elk(_ep_target, _ep_method, _ep_identity)
        _host_held = False
        _slot_held = False
        try:
            # 先拿目标槽、再拿全局槽：不让一个 host 的排队 worker 占用全局名额，
            # 否则其它目标会被这个 host 饿死。
            if _host_sem is not None:
                await _host_sem.acquire()
                _host_held = True
            if _slot_sem is not None:
                await _slot_sem.acquire()
                _slot_held = True
            if iid and not _pre_lock and _ep_target and _ep_try is not None:
                _ep_held = await _ep_try(store, task_id, iid, _ep_key, ttl_s=900.0)
                if not _ep_held:
                    with contextlib.suppress(Exception):
                        from qsight.core import blackboard as _bb_ep

                        _ep_node = await store.get_node(iid) or {}
                        _ep_pl = _ep_node.get("payload") if isinstance(_ep_node.get("payload"), dict) else {}
                        await _bb_ep.release(store, iid, state="open",
                                             reason="endpoint_busy_defer",
                                             claim_token=str(_ep_pl.get("claim_token") or ""))
                    with contextlib.suppress(Exception):
                        await store.add_activity(
                            task_id, iid, 0, "system", "端点互斥延后",
                            f"{_ep_method} {_ep_target} 正被其它意图占用 → 本意图退回 open，"
                            "稍后由黑板重新领取（不并发重放同一端点）", kind="system")
                    return {"results": []}
            # Plan-direct dispatch does not pass through blackboard.claim.
            # Claim the question/action/object control-plane slot here, before
            # handing the intent to a worker.  The plan path may still hold an
            # old claim from a previous run; claim_attempt is idempotent and
            # returns already_claimed when the token is still live.
            _cp_claimed = False
            if iid:
                from qsight.core import control_plane as _cp_work

                _cp_res = await _cp_work.claim_attempt(
                    store, task_id, iid, worker=f"w{iid}", lease_s=900,
                    mark_running=True)
                if not _cp_res.get("ok"):
                    with contextlib.suppress(Exception):
                        await store.add_activity(
                            task_id, iid, 0, "system", "问题/动作租约未取得，延后",
                            f"{_cp_res.get('reason') or 'claim_busy'}（不执行本意图，等待黑板/问题解决后重排）",
                            kind="system")
                    if _cp_res.get("reason") == "question_resolved":
                        with contextlib.suppress(Exception):
                            await store.set_intent_state(iid, "cancelled",
                                                         "question_resolved: 已有事实/验证结果")
                    return {"results": []}
                _cp_claimed = True
            try:
                _cp_out = await sub.ainvoke(payload)
                return _cp_out
            finally:
                if _cp_claimed and iid:
                    with contextlib.suppress(Exception):
                        from qsight.core import control_plane as _cp_work2

                        await _cp_work2.release_attempt(store, task_id, iid,
                                                       reason="work_exit")
        finally:
            if _slot_held and _slot_sem is not None:
                _slot_sem.release()
            if _host_held and _host_sem is not None:
                _host_sem.release()
            if _ep_held and _ep_key and _ep_release is not None:
                with contextlib.suppress(Exception):
                    await _ep_release(store, task_id, iid, _ep_key)

    def _drain_active(payload: Any) -> bool:
        """pull-drain 灰度开关：默认关；旧 checkpoint 的 Send 没有 plan_ids 时也不启用。"""
        if not bool(getattr(settings, "pull_drain_enabled", False)):
            return False
        if not isinstance(payload, dict) or "plan_ids" not in payload:
            return False
        with contextlib.suppress(Exception):
            from qsight.core import campaign_v2 as _cv_drain

            return bool(_cv_drain.single_loop_enabled())
        return False

    async def work(payload: dict[str, Any]) -> dict[str, Any]:
        """执行一个意图；可选 pull-drain 在当前意图完成后继续领黑板。

        Send 扇出意味着这里会被并发调用多次；每个意图用自己派生的上下文与子图。
        没有 factory 时退回共享子图（老行为）。pull-drain 开启且本分支成功产出
        results 时，在返回 collect 前最多再领 ``pull_drain_max`` 条 open 意图；
        即使 drain 异常也保留首条结果并回 collect，不改变 work→collect 语义。
        """
        if worker_factory is None:
            return await worker_subgraph.ainvoke(payload)
        first = await _run_one(payload)
        if not _drain_active(payload):
            return first
        _deadline = None
        with contextlib.suppress(Exception):
            _deadline = (getattr(ctx, "extra", None) or {}).get("task_memo", {}).get("deadline_at")
        with contextlib.suppress(Exception):
            return await _pull_drain_extra(
                store, task_id, settings,
                payload=payload, first_result=first, run_one=_run_one,
                deadline_at=_deadline)
        return first

    def after_finalize(state: TaskState) -> str:
        """finalize 守卫的图级出口：只有允许终态才 END，否则回 plan 恢复。

        docs/343 P0-2：planner 0 可派发意图 / 门禁死锁等"暂时状态"不得成为
        tasks 的终态；finalize 拒绝收尾时走回 plan（needs_replan/recovery）。
        """
        if state.get("done") and _tsem.is_allowed_terminal_reason(state.get("terminal")):
            return "end"
        return "plan"

    g = StateGraph(TaskState)
    g.add_node("intake", intake)
    g.add_node("plan", plan)
    g.add_node("work", work)
    g.add_node("collect", collect)
    g.add_node("refill", refill)
    g.add_node("finalize", finalize)

    g.add_edge(START, "intake")
    g.add_edge("intake", "plan")
    g.add_conditional_edges("plan", fanout, ["work", "finalize", "plan"])
    g.add_edge("work", "collect")
    g.add_conditional_edges("collect", after_collect,
                            {"refill": "refill", "plan": "plan", "finalize": "finalize"})
    g.add_conditional_edges("refill", fanout, ["work", "finalize", "plan"])
    g.add_conditional_edges("finalize", after_finalize, {"plan": "plan", "end": END})

    return g.compile(checkpointer=checkpointer, name="task")
