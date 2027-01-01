"""Store 的 graph 域（docs/124 §2.3：按域拆 mixin，方法体零改动）。"""

from __future__ import annotations

import contextlib
import json
import re
import sqlite3
import time
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import parse_qs, urlsplit

from qsight.core.contracts import Fact, Finding, Goal, Intent, Overview, Trace
from qsight.core.flags import FLAG_RE
from qsight.core.terminal import NotFound
from qsight.db.rows import _asset_row, _intent_of, _node_row
from qsight.db.base import (
    READ_POOL, StoreBase, _ACT_NOISE, _FILE_SUFFIX, _HOST_RE, _KEY_NOISE, _TLD,
    _dumps, _hosts_in, _key_of, _loads, intent_key, now,
)


def _sk_closed(task_id: str) -> str:
    """被判死骨架清单键（docs/168，集中定义）。"""
    from qsight.core import state_keys as _sk

    return _sk.task_key("closed_dirs", task_id)


#: Bounded task-graph defaults.  A long-running task can accumulate 500+ nodes and
#: 900+ anchors (over 1 MB of JSON); the task page only ever draws a compact subset,
#: so the default API response is clipped to recent + active-mainline nodes.
GRAPH_DEFAULT_LIMIT = 160
GRAPH_MAX_LIMIT = 2000
GRAPH_DEFAULT_ANCHOR_LIMIT = 200
GRAPH_MAX_ANCHOR_LIMIT = 5000
#: Kinds always kept when present (few, and they carry the task's what/so-what).
GRAPH_CORE_KINDS = frozenset({"goal", "finding", "digest", "chain"})
#: "Active mainline": work that is still live (as opposed to done/cancelled/archived).
GRAPH_ACTIVE_INTENT_STATES = frozenset(
    {"open", "running", "paused", "blocked", "pending", "waiting", "queued"})
GRAPH_ACTIVE_FACT_STATES = frozenset({"open", "confirmed"})
GRAPH_ACTIVE_HYPOTHESIS_STATES = frozenset({"open", "confirmed"})
GRAPH_INTENT_STATE_PRIORITY = {
    "running": 0, "open": 1, "pending": 1, "waiting": 1, "queued": 1,
    "paused": 2, "blocked": 3,
}


def _graph_chunks(items: list[int], size: int = 400) -> Iterable[list[int]]:
    """Split ids so SQLite ``IN (...)`` never gets a giant parameter list."""
    for i in range(0, len(items), size):
        yield items[i:i + size]


def _select_graph_node_ids(meta: list[Any], limit: int) -> list[int]:
    """Pick a bounded, UI-friendly node subset (ids returned in ``id DESC`` order).

    ``meta`` must be rows ordered by ``id DESC``.  Priority within ``limit``:

      1. core nodes (goal / finding / digest / chain), newest first, capped at ``max(8, limit//5)``;
      2. the newest ``max(8, limit//4)`` nodes, so fresh activity is always visible;
      3. active mainline — non-terminal intents (running/open before paused/blocked),
         live facts (open/confirmed) and live hypotheses (open/confirmed), round-robin;
      4. newest remaining nodes fill whatever budget is left.

    The selection is deterministic and never includes nodes outside ``limit``.
    """
    rows = [(int(r["id"]), str(r["kind"] or ""), str(r["state"] or "")) for r in meta]
    if limit <= 0 or not rows:
        return []
    if len(rows) <= limit:
        return [i for i, _, _ in rows]
    picked: set[int] = set()

    def take(ids: Iterable[int]) -> None:
        for nid in ids:
            if len(picked) >= limit:
                return
            picked.add(int(nid))

    # 1) the core "what are we doing / what did we find" nodes
    core = [i for i, k, _ in rows if k in GRAPH_CORE_KINDS]
    take(core[:max(8, limit // 5)])
    # 2) newest slice: activity is visible even when nothing is in an active state
    take([i for i, _, _ in rows if i not in picked][:max(8, limit // 4)])
    # 3) active mainline: newest first inside each kind, live intents first
    active_intents = sorted(
        [(i, s) for i, k, s in rows if k == "intent" and s in GRAPH_ACTIVE_INTENT_STATES],
        key=lambda t: (GRAPH_INTENT_STATE_PRIORITY.get(t[1], 9), -t[0]),
    )
    queues = [
        [i for i, _ in active_intents],
        [i for i, k, s in rows if k == "fact" and s in GRAPH_ACTIVE_FACT_STATES],
        [i for i, k, s in rows if k == "hypothesis" and s in GRAPH_ACTIVE_HYPOTHESIS_STATES],
    ]
    while len(picked) < limit and any(queues):
        for q in queues:
            while q and q[0] in picked:
                q.pop(0)
            if not q or len(picked) >= limit:
                continue
            take([q.pop(0)])
    # 4) fill with the newest remaining nodes
    take([i for i, _, _ in rows if i not in picked])
    return [i for i, _, _ in rows if i in picked]


class GraphRepo(StoreBase):
    """graph 域方法。全部通过 StoreBase 的连接与写锁工作。"""

    async def add_node(self, task_id: str, kind: str, summary: str, *, detail: str = "",
                       state: str = "open", payload: dict | None = None, worker: str = "") -> int:
        ts = now()
        async with self._write_lock:
            try:
                cur = await self.db.execute(
                    "INSERT INTO exploration_nodes(task_id,kind,state,summary,detail,payload,worker,"
                    "created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)",
                    (task_id, kind, state, summary, detail, _dumps(payload or {}), worker, ts, ts),
                )
                await self.db.commit()
                return int(cur.lastrowid or 0)
            except sqlite3.IntegrityError:
                # Leave the shared write connection clean for the caller's
                # race fallback (unique (task,question,action) index).
                with contextlib.suppress(Exception):
                    await self.db.rollback()
                raise
    async def get_node(self, node_id: int) -> dict:
        row = await self._fetchone("SELECT * FROM exploration_nodes WHERE id=?", (node_id,))
        if not row:
            raise NotFound(f"节点 {node_id} 不存在")
        return _node_row(row)
    async def update_node(self, node_id: int, **fields: Any) -> None:
        allowed = {"state", "summary", "detail", "payload", "worker", "kind"}
        sets, args = [], []
        for k, v in fields.items():
            if k not in allowed:
                continue
            sets.append(f"{k}=?")
            args.append(_dumps(v) if k == "payload" else v)
        if not sets:
            return
        sets.append("updated_at=?")
        args.extend([now(), node_id])
        await self._exec(f"UPDATE exploration_nodes SET {', '.join(sets)} WHERE id=?", args)
    async def delete_node(self, task_id: str, node_id: int) -> bool:
        """删除一个节点及其边/锚点（docs/246 人工控制面：事实可删）。"""
        row = await self._fetchone(
            "SELECT id, task_id FROM exploration_nodes WHERE id=?", (int(node_id),))
        if not row or str(row["task_id"]) != str(task_id):
            return False
        await self._exec("DELETE FROM exploration_nodes WHERE id=?", (int(node_id),))
        await self._exec("DELETE FROM exploration_edges WHERE from_id=? OR to_id=?",
                         (int(node_id), int(node_id)))
        await self._exec("DELETE FROM exploration_anchors WHERE node_id=?", (int(node_id),))
        return True
    async def list_nodes(self, task_id: str, *, kind: str | None = None, limit: int = 500) -> list[dict]:
        if kind:
            rows = await self._fetchall(
                "SELECT * FROM exploration_nodes WHERE task_id=? AND kind=? ORDER BY id DESC LIMIT ?",
                (task_id, kind, limit),
            )
        else:
            rows = await self._fetchall(
                "SELECT * FROM exploration_nodes WHERE task_id=? ORDER BY id DESC LIMIT ?", (task_id, limit)
            )
        return [_node_row(r) for r in rows]
    async def add_edge(self, task_id: str, from_id: int, to_id: int, kind: str) -> None:
        await self._exec(
            "INSERT OR IGNORE INTO exploration_edges(task_id,from_id,to_id,kind) VALUES(?,?,?,?)",
            (task_id, from_id, to_id, kind),
        )
    async def graph(self, task_id: str, *, limit: int | None = None, full: bool = False,
                    anchor_limit: int | None = None, fields: str = "full") -> dict:
        """Task exploration graph for the UI (bounded by default).

        The task page only draws a compact subset, so the default response keeps
        recent nodes + the active mainline (``_select_graph_node_ids``), only edges
        whose endpoints are kept and anchors for kept nodes (capped at
        ``GRAPH_DEFAULT_ANCHOR_LIMIT``).  The response always carries totals so the
        UI can show "showing X/Y".

        ``full=True`` (``?full=1``) restores the complete graph.  An explicit
        ``limit >= total_nodes`` also returns every node and anchor.  ``limit``
        caps kept nodes (default 160, max 2000) and ``anchor_limit`` always wins
        over the default anchor cap.  ``fields="lite"`` drops the long ``detail``
        /``payload`` columns from returned nodes (the topology only draws
        summary/kind/state); it is what the task page requests.
        """
        meta = list(await self._fetchall(
            "SELECT id, kind, state FROM exploration_nodes WHERE task_id=? ORDER BY id DESC",
            (task_id,),
        ))
        total_nodes = len(meta)
        all_edges = [dict(r) for r in await self._fetchall(
            "SELECT from_id,to_id,kind FROM exploration_edges WHERE task_id=? ORDER BY id", (task_id,)
        )]
        all_anchors = [dict(r) for r in await self._fetchall(
            "SELECT node_id,asset_id FROM exploration_anchors WHERE task_id=?"
            " ORDER BY node_id, asset_id", (task_id,)
        )]
        total_anchors = len(all_anchors)

        full_mode = bool(full)
        effective_limit = total_nodes
        if full_mode or (limit is not None and int(limit) >= total_nodes):
            # ?full=1 or an explicit limit big enough to cover the task → complete view
            full_mode = True
            selected_ids = [int(r["id"]) for r in meta]
            default_anchor_cap = total_anchors
        else:
            node_limit = (GRAPH_DEFAULT_LIMIT if limit is None or int(limit) <= 0
                          else min(GRAPH_MAX_LIMIT, int(limit)))
            selected_ids = _select_graph_node_ids(meta, node_limit)
            effective_limit = min(node_limit, total_nodes)
            default_anchor_cap = GRAPH_DEFAULT_ANCHOR_LIMIT
        anchor_cap = (default_anchor_cap if anchor_limit is None
                      else max(0, min(GRAPH_MAX_ANCHOR_LIMIT, int(anchor_limit))))
        selected_set = set(selected_ids)

        # Only the kept nodes are loaded in full (meta above is lightweight).
        nodes: list[dict] = []
        for chunk in _graph_chunks(selected_ids):
            marks = ",".join("?" for _ in chunk)
            rows = await self._fetchall(
                f"SELECT * FROM exploration_nodes WHERE task_id=? AND id IN ({marks})",
                (task_id, *chunk),
            )
            nodes.extend(_node_row(r) for r in rows)
        nodes.sort(key=lambda n: int(n["id"]), reverse=True)

        edges = [e for e in all_edges
                 if int(e["from_id"]) in selected_set and int(e["to_id"]) in selected_set]
        anchors = [a for a in all_anchors if int(a["node_id"]) in selected_set][:max(0, anchor_cap)]
        truncated = (len(nodes) < total_nodes or len(edges) < len(all_edges)
                     or len(anchors) < total_anchors)
        lite = str(fields or "").strip().lower() in {"lite", "light", "summary"}
        if lite:
            keep = ("id", "kind", "state", "summary", "worker", "created_at", "updated_at")
            nodes = [{k: n[k] for k in keep if k in n} for n in nodes]
        return {
            "nodes": nodes,
            "edges": edges,
            "anchors": anchors,
            "total_nodes": total_nodes,
            "total_edges": len(all_edges),
            "total_anchors": total_anchors,
            "limit": effective_limit,
            "anchor_limit": anchor_cap,
            "full": full_mode,
            "truncated": truncated,
            "fields": "lite" if lite else "full",
        }
    async def overview(self, task_id: str, *, limit: int = 20,
                       focus: bool = False) -> Overview:
        """focus=True 时机械裁剪：事实/意图只留"未失效 + 与未证明目标有词面重叠 + 最近"的。

        目的：planner 的 prompt 不能随任务变长无限膨胀（45 条意图的任务，
        全量态势 + 注入段能到 3k+ 字符）。裁剪只看词面重叠与新旧，不做语义判断。
        """
        goals = [
            Goal(id=r["id"], text=r["summary"], state="proven" if r["state"] == "proven" else "open",
                 evidence=r["detail"] or "")
            for r in await self._fetchall(
                "SELECT * FROM exploration_nodes WHERE task_id=? AND kind='goal' ORDER BY id", (task_id,)
            )
        ]
        intents = [
            Intent(id=r["id"], summary=r["summary"], asset_ids=_loads(r["payload"], {}).get("asset_ids", []),
                   parents=_loads(r["payload"], {}).get("parents", []), state=r["state"],
                   worker=r["worker"], result=r["detail"])
            for r in await self._fetchall(
                "SELECT * FROM exploration_nodes WHERE task_id=? AND kind='intent' ORDER BY id", (task_id,)
            )
        ]
        facts = [
            Fact(id=r["id"], intent_id=_intent_of(r), summary=r["summary"],
                 detail=(r["detail"] or "")[: (500 if focus else 2000)])
            for r in await self._fetchall(
                "SELECT * FROM exploration_nodes WHERE task_id=? AND kind='fact'"
                " AND state != 'archived' ORDER BY id DESC LIMIT ?",
                (task_id, limit * 3 if focus else limit),
            )
        ]
        digests = [
            {"id": r["id"], "summary": r["summary"], "detail": r["detail"][:4000]}
            for r in await self._fetchall(
                "SELECT * FROM exploration_nodes WHERE task_id=? AND kind='digest'"
                " ORDER BY id DESC LIMIT ?", (task_id, 3 if focus else 5))
        ]
        if focus:
            # 机械裁剪：与"未证明目标"词面重叠的优先，其次按新旧；不做语义判断
            key_text = " ".join(g.text for g in goals if g.state == "open").lower()
            words = {w for w in re.findall(r"[a-z0-9]{3,}|[\u4e00-\u9fff]{2,}", key_text)}

            def _rel(f: "Fact") -> tuple:
                low = (f.summary or "").lower()
                hit = sum(1 for w in words if w in low)
                return (-hit, -f.id)

            facts = sorted(facts, key=_rel)[: max(6, limit // 2)]
            intents = [i for i in intents if i.state in {"open", "running"}]
        findings = [
            Finding(id=r["id"], intent_id=_intent_of(r), title=r["summary"],
                    severity=_loads(r["payload"], {}).get("severity", "medium"), evidence=r["detail"][:2000])
            for r in await self._fetchall(
                "SELECT * FROM exploration_nodes WHERE task_id=? AND kind='finding' ORDER BY id DESC LIMIT ?",
                (task_id, limit),
            )
        ]
        asset_count = await self._fetchone("SELECT COUNT(*) c FROM task_assets WHERE task_id=?", (task_id,))
        tested = await self._fetchone(
            "SELECT COUNT(DISTINCT asset_id) c FROM exploration_anchors WHERE task_id=?", (task_id,)
        )
        assets = await self.list_assets(task_id, limit=30)
        # UI task-detail counts are sourced from node_stats.  Count active
        # findings in the canonical findings table so merged duplicate rows
        # (which still have legacy exploration_nodes rows) do not inflate it.
        active_findings = len(findings)
        with contextlib.suppress(Exception):
            row = await self._fetchone(
                "SELECT COUNT(*) c FROM findings WHERE task_id=?"
                " AND COALESCE(status,'') <> 'merged'", (task_id,))
            if row is not None:
                active_findings = int(row["c"] or 0)
        # The facts list above is intentionally capped for recent/prompt display
        # (focus mode samples even fewer).  node_stats must report the real total
        # so UI task counts match the DB instead of the page size.
        facts_total = len(facts)
        with contextlib.suppress(Exception):
            row = await self._fetchone(
                "SELECT COUNT(*) c FROM exploration_nodes WHERE task_id=?"
                " AND kind='fact' AND state != 'archived'", (task_id,))
            if row is not None:
                facts_total = int(row["c"] or 0)
        return Overview(
            goals=goals,
            assets=[{k: a[k] for k in ("id", "type", "value", "url", "port")} for a in assets],
            open_intents=[i for i in intents if i.state == "open"],
            running_intents=[i for i in intents if i.state == "running"],
            recent_facts=list(reversed(facts)),
            recent_findings=list(reversed(findings)),
            digests=digests,
            intent_yields=await self.intent_yields(task_id),
            node_stats={
                "goals": len(goals),
                "intents": len(intents),
                "facts": facts_total,
                "findings": active_findings,
                "assets": asset_count["c"] if asset_count else 0,
            },
            coverage={
                "assets_total": asset_count["c"] if asset_count else 0,
                "assets_tested": tested["c"] if tested else 0,
            },
        )
    async def app_model(self, task_id: str, *, limit: int = 12) -> dict:
        """把散落在五张表里的客观事实汇总成"这个应用长什么样"。

        只做聚合，不做判断：端点/状态分布/凭据/表单字段/已见 flag 模式/是否进过后台。
        目的是让 worker 不必在 9k 事实里翻找"我打到哪了"。
        """
        eps = await self._fetchall(
            "SELECT a.value FROM task_assets ta JOIN assets a ON a.id=ta.asset_id"
            " WHERE ta.task_id=? AND a.type='endpoint' ORDER BY a.id DESC LIMIT ?",
            (task_id, limit))
        by_status = {int(r["status"] or 0): int(r["c"]) for r in await self._fetchall(
            "SELECT status, COUNT(*) c FROM exchanges WHERE task_id=? GROUP BY status",
            (task_id,))}
        creds = await self._fetchall(
            "SELECT label, username, endpoint FROM credentials WHERE task_id=?"
            " ORDER BY id DESC LIMIT 5", (task_id,))
        forms = await self._fetchall(
            "SELECT a.value, a.url, a.meta FROM task_assets ta JOIN assets a"
            " ON a.id=ta.asset_id WHERE ta.task_id=? AND a.type='form'"
            " ORDER BY a.id DESC LIMIT 8", (task_id,))
        params = await self._fetchall(
            "SELECT a.value FROM task_assets ta JOIN assets a ON a.id=ta.asset_id"
            " WHERE ta.task_id=? AND a.type='param' ORDER BY a.id DESC LIMIT 12", (task_id,))
        form_facts = await self._fetchall(
            "SELECT summary FROM exploration_nodes WHERE task_id=? AND kind='fact'"
            " AND (summary LIKE '%表单%' OR summary LIKE '%字段%' OR summary LIKE '%form%')"
            " ORDER BY id DESC LIMIT 3", (task_id,))
        admin_ok = await self._fetchone(
            "SELECT COUNT(*) c FROM exchanges WHERE task_id=? AND status=200 AND"
            " (path LIKE '%dashboard%' OR path LIKE '%admin%' OR path LIKE '%manage%')",
            (task_id,))
        flag_seen = await self._fetchone(
            "SELECT COUNT(*) c FROM activity WHERE task_id=? AND body LIKE '%flag{%'"
            " AND COALESCE(kind,'') <> 'tool'", (task_id,))
        form_list: list[str] = []
        for r in forms:
            fields: list[str] = []
            method = ""
            with contextlib.suppress(Exception):
                meta = json.loads(r["meta"] or "{}")
                method = str(meta.get("method") or "")
                fields = [str(f.get("n"))[:24] for f in (meta.get("fields") or [])[:6]
                          if isinstance(f, dict)]
            form_list.append((f"{method} " if method else "")
                             + str(r["value"])[:70]
                             + (f" [{'/'.join(fields)}]" if fields else ""))
        return {
            "endpoints": [str(r["value"])[:80] for r in eps],
            "by_status": by_status,
            "credentials": [{"label": r["label"], "username": r["username"],
                             "endpoint": r["endpoint"]} for r in creds],
            "forms": form_list or [str(r["summary"])[:80] for r in form_facts],
            "params": [str(r["value"])[:90] for r in params],
            "admin_200": int((admin_ok["c"] if admin_ok else 0) or 0),
            "flag_seen": int((flag_seen["c"] if flag_seen else 0) or 0),
        }
    async def get_intent(self, intent_id: int) -> Intent | None:
        r = await self._fetchone("SELECT * FROM exploration_nodes WHERE id=? AND kind='intent'", (intent_id,))
        if not r:
            return None
        p = _loads(r["payload"], {})
        return Intent(id=r["id"], summary=r["summary"], asset_ids=p.get("asset_ids", []),
                      parents=p.get("parents", []), state=r["state"], worker=r["worker"], result=r["detail"])
    async def intent_assets(self, intent_id: int) -> list[dict]:
        it = await self.get_intent(intent_id)
        if not it or not it.asset_ids:
            return []
        marks = ",".join("?" for _ in it.asset_ids)
        rows = await self._fetchall(f"SELECT * FROM assets WHERE id IN ({marks})", it.asset_ids)
        return [_asset_row(r) for r in rows]
    async def add_intent(self, task_id: str, summary: str, asset_ids: list[int],
                         parents: list[int] | None = None,
                         parent_intent: int = 0,
                         depends_on: list[int] | None = None,
                         goal_id: int = 0, dedupe: bool = False,
                         technique: str = "",
                         payload_hint: dict | None = None) -> int:
        """新增意图。

        parent_intent / depends_on 表达"子任务"结构：
        * parent_intent —— 这条是从哪条意图派生出来的（①→② 的链）
        * depends_on    —— 前置意图，未完成前这条不该开跑

        goal_id 记录"这条意图服务哪个目标"：没有它，探索视图只能说
        "派过什么"，说不出"哪个目标还没人管"。

        `dedupe=True`：程序生成的意图（兜底 / 收尾拦截）必须查重。实测 b-01 里
        同一句兜底话术被插了 **35 条**，把意图配额吃满，规划者 34 轮全被
        "意图配额已耗尽"挡住 —— 真正的发现反而派不出去。
        查重按**归一化文本**在同任务内做全量比对（不限 state）：已结束的同 key 意图
        也算重复，命中就返回它的 id，由调用方决定是否复用。
        `technique` 是**模型自己写的自由标签**（如"布尔盲注"/"路径穿越"/"弱口令"），
        系统不定义枚举、也不按它做任何路由——只用来聚合出"某种手法在这个目标面上
        试过几次、有没有产出、失败原因是什么"。没有它，模型永远只知道"这个 URL
        打过"，不知道"这类手法已经失败 20 次"（实测同一登录页 913 次、579 个签名）。

        `payload_hint` 是 planner 提供的**结构化观测字段**（target/endpoint/method/
        parameter/question/resolution_policy/expected_assertions/allow_parallel/
        side_effect/object_ids/...）：它先并入节点 payload，再参与控制面
        question_key/action_key 的确定性计算与动作去重。默认 None，老调用行为不变。
        """
        _hint: dict[str, Any] = dict(payload_hint) if isinstance(payload_hint, Mapping) else {}
        # A planner hint may carry the technique when the explicit argument is empty.
        if not technique and _hint.get("technique"):
            technique = str(_hint.get("technique") or "")[:60]
        if dedupe:
            key = intent_key(summary)
            # 语义键（docs/186 P0-1）：同文件 + 同动作 + 同关键参数 → 视为同一条意图。
            # 文本相似度挡不住"修改 x.py value 改 0"的三种说法（实测 0.14~0.45）。
            _sem = ""
            with contextlib.suppress(Exception):
                from qsight.core import normalize as _nz

                _sem = _nz.semantic_key(summary)
            if key or _sem:
                rows = await self._fetchall(
                    "SELECT id, summary FROM exploration_nodes WHERE task_id=? AND kind='intent'"
                    " ORDER BY id DESC LIMIT 400", (task_id,))
                for r in rows:
                    if key and intent_key(str(r["summary"] or "")) == key:
                        return int(r["id"])
                    if _sem:
                        with contextlib.suppress(Exception):
                            from qsight.core import normalize as _nz2

                            if _nz2.semantic_key(str(r["summary"] or "")) == _sem:
                                return int(r["id"])
        # 派单硬规则（docs/161）：钩子在 app 启动时绑到 `planner_context.intent_gate`。
        # 被拦的意图**仍然建节点**、但置 `blocked` —— 保住 `return int` 的契约，
        # 又不会被黑板领走白烧一个回合。规划者直调 store 的路径也走这里，绕不过去。
        _state, _why_txt = "open", ""
        # docs/359 P1-2：churn 控制（canonical dedupe / blocked·closed 不重派 /
        # 同键重试上限）在所有调用路径生效（CLI/worker/测试未必绑 gate hook）。
        # 在途重复 → 合并（返回已有 id，不新建）；blocked/closed/超重试 → 走 blocked。
        _churn: dict[str, Any] = {}
        _churn_fields: dict[str, Any] = {}
        with contextlib.suppress(Exception):
            from qsight.core import intent_churn as _churn_mod

            # Planner hints (target/endpoint/method/parameter/...) participate
            # in the canonical churn direction key; without a hint this is the
            # old summary/technique-only behavior.
            _churn = await _churn_mod.precheck(
                self, task_id, summary, technique=technique, item=_hint or None) or {}
            _churn_fields = dict(_churn.get("fields") or {})
            if (_churn.get("action") == "merge"
                    and int(_churn.get("duplicate_id") or 0) > 0):
                return int(_churn.get("duplicate_id"))
        _churn_reason_code = str(_churn.get("reason_code") or "")
        if _churn.get("action") == "block":
            _state = "blocked"
            _why_txt = str(_churn.get("reason") or "意图 churn 控制拒绝")[:600]
            await self.add_activity(task_id, 0, 0, "system", "派单被拦",
                                    _why_txt, kind="system")
        _hook = getattr(self, "intent_gate_hook", None)
        if _hook is not None and _state != "blocked":
            with contextlib.suppress(Exception):
                _ok, _why = await _hook(task_id, summary)
                if not _ok:
                    _state, _why_txt = "blocked", str(_why)[:600]
                    await self.add_activity(task_id, 0, 0, "system", "派单被拦",
                                            _why_txt, kind="system")
                    # 把被判死的路径骨架记进关闭清单（docs/167）：下次同骨架直接拒，
                    # 而不是让模型换措辞重推同一个入口。
                    #
                    # **只有"真的死了"才记**（docs/193 P0-2）：旧实现把**所有**被拦原因
                    # 都写进关闭清单 —— 包括"塞了多个动作""先侦察再派单""同族已够多"
                    # 这些**写法问题**（不是路径问题），于是正解路径（/api/run、/raw、
                    # /admin）被永久判死，后续再派同类一律拒，题也就解不出来了。
                    with contextlib.suppress(Exception):
                        from qsight.graphs import planner_context as _pc2

                        _dead_reason = any(k in _why_txt for k in
                                           ("判死", "已封闭", "证伪", "不存在", "越界"))
                        _sk = _pc2._closed_skeleton(summary) if _dead_reason else ""
                        if _sk and _pc2.is_protected_path(summary):
                            _sk = ""      # 目标物路径不进判死清单（docs/183 P0-1）
                        if _sk:
                            _key = _sk_closed(task_id)
                            _old = str(await self.get_setting(_key, "") or "")
                            if _sk not in _old:
                                await self.set_setting(_key, (_old + "\n" + _sk).strip()[:4000])
        _blocked_kind = ""
        if _state == "blocked":
            _blocked_kind = ("rule0_compound" if "多个" in _why_txt else
                             "rule1_recon" if "先侦察" in _why_txt else
                             "rule2_family" if "同族" in _why_txt else
                             "rule3_negative" if ("否定" in _why_txt or "证伪" in _why_txt) else
                             "rule4_closed" if ("判死" in _why_txt or "封闭" in _why_txt) else
                             "rule6_scope" if "越界" in _why_txt else
                             "other")
            # 键级 churn 拒绝使用独立的 blocked_kind，便于取消原因统计/CLI 归因。
            if "已 blocked，不再重派" in _why_txt:
                _blocked_kind = "churn_blocked_not_redispatched"
            elif "已关闭/取消，不再重派" in _why_txt:
                _blocked_kind = "churn_closed_not_redispatched"
            elif "同一方向已重试" in _why_txt:
                _blocked_kind = "churn_retry_cap"
            elif "跳过重复意图" in _why_txt:
                _blocked_kind = "churn_active_duplicate"
            elif "条在途（上限" in _why_txt:
                _blocked_kind = "churn_family_active_cap"
        _churn_payload: dict[str, Any] = {}
        _dkey = str(_churn.get("key") or _churn_fields.get("key") or "").strip()
        if _dkey:
            _churn_payload["dedupe_key"] = _dkey
            _churn_payload["dedupe_fields"] = {
                str(k): str(_churn_fields.get(k) or "")
                for k in ("target", "endpoint", "parameter", "method", "technique",
                          "evidence_gap") if k in _churn_fields
            }
        if _state == "blocked" and _churn_reason_code:
            _churn_payload["churn_reason_code"] = _churn_reason_code
        # ------------------------------------------------------------------ #
        # Question/attempt control-plane identity (task-39).
        #
        # Runs *after* the existing text/semantic dedupe, churn precheck and
        # dispatch gate so blocked/gate behavior is unchanged.  For non-blocked
        # intents we attach the canonical question/action identity to the node
        # payload, ensure the question row, and merge an exact active-action
        # duplicate (same action_key already open/running/paused) into the
        # existing intent instead of creating a second node.
        # ------------------------------------------------------------------ #
        _cp_fields: dict[str, Any] = {}
        _cp_question_key = ""
        _cp_action_key = ""
        _cp_dup_id = 0
        if _state != "blocked":
            with contextlib.suppress(Exception):
                from qsight.core import control_plane as _cp

                _ident = _cp.compute_identity(summary, _hint, technique=technique)
                _cp_question_key = str(
                    _hint.get("question_key") or _ident.get("question_key") or "")
                _cp_action_key = str(_hint.get("action_key") or _ident.get("action_key") or "")
                # Generic "think about it" intents (no target/path/parameter/body/
                # object) all share the degenerate action_key `act|global|GET|-|-|
                # <family>|-`.  Merging on that key would silently collapse
                # unrelated programmatic intents (e.g. two different
                # technique="login" summaries), so only an *identifiable* action
                # participates in add-time action merging.  Question identity is
                # still attached for every non-blocked intent.
                _action_specific = bool(_hint.get("action_key"))
                if not _action_specific:
                    _action_specific = any((
                        str(_ident.get("target") or "") not in ("", "global"),
                        bool(_ident.get("paths")),
                        str(_hint.get("parameter") or _hint.get("param") or "").strip(),
                        bool(_hint.get("body") or _hint.get("body_tpl")),
                        bool(_hint.get("object_ids") or _hint.get("objects")
                             or _hint.get("object")),
                    ))
                if _cp_action_key and _action_specific:
                    _cp_dup_id = int(await _cp.active_action_intent(
                        self, task_id, _cp_action_key,
                        question_key=_cp_question_key) or 0)
                if not _cp_dup_id:
                    await _cp.ensure_question(self, task_id, _ident, summary)
                    # Explicit planner values win; otherwise attach canonical ones.
                    for _k in ("question_key", "action_key", "resolution_policy",
                               "expected_assertions", "lane", "max_parallel",
                               "side_effect", "object_ids"):
                        if _k not in _hint or _hint.get(_k) in (None, "", []):
                            _cp_fields[_k] = _ident.get(_k)
        if _cp_dup_id:
            with contextlib.suppress(Exception):
                await self.add_activity(
                    task_id, _cp_dup_id, 0, "system", "动作重复合并",
                    f"「{str(summary)[:120]}」与意图 #{_cp_dup_id} 是同一动作"
                    f"（{_cp_action_key[:160]}）→ 复用已有意图，不新建",
                    kind="system")
            return int(_cp_dup_id)
        _node_payload = {**_hint,
                         "asset_ids": asset_ids, "parents": parents or [],
                         "parent_intent": int(parent_intent or 0),
                         "depends_on": list(depends_on or []),
                         "goal_id": int(goal_id or 0),
                         "technique": str(technique or "")[:60],
                         **_churn_payload,
                         **_cp_fields,
                         # 拦截原因结构化落库（docs/193 P0-2）：旧实现只写 detail 自然语言，
                         # payload 里没有任何可归因字段 → 450 条 blocked 无法统计、无法复活、
                         # 也无法在下一轮 plan 时把"被写法拦掉"的意图自动放回来。
                         **({"blocked_reason": _why_txt[:400],
                             "blocked_kind": _blocked_kind}
                            if _state == "blocked" else {})}
        try:
            nid = await self.add_node(
                task_id, "intent", summary, state=_state, detail=_why_txt,
                payload=_node_payload,
            )
        except sqlite3.IntegrityError:
            # Another process won the (task, question, action) race.  The
            # partial unique index is the cross-process arbiter.
            if _cp_action_key:
                _existing = int(await _cp.active_action_intent(
                    self, task_id, _cp_action_key,
                    question_key=_cp_question_key) or 0)
                if _existing:
                    with contextlib.suppress(Exception):
                        await self.add_activity(
                            task_id, _existing, 0, "system", "动作重复合并",
                            f"「{str(summary)[:120]}」与意图 #{_existing} 是同一动作"
                            f"（{_cp_action_key[:160]}）→ 复用已有意图，不新建",
                            kind="system")
                    return _existing
            raise
        for pid in parents or []:
            await self.add_edge(task_id, pid, nid, "derived_from")
        for aid in asset_ids:
            await self._exec(
                "INSERT OR IGNORE INTO exploration_anchors(task_id,node_id,asset_id) VALUES(?,?,?)",
                (task_id, nid, aid),
            )
        return nid
    async def set_intent_state(self, intent_id: int, state: str, result: str = "") -> None:
        await self.update_node(intent_id, state=state, detail=result)
    async def record_fact(self, task_id: str, intent_id: int, summary: str, detail: str = "",
                          asset_ids: list[int] | None = None, synthetic: bool = False) -> int:
        """记录事实。**同一任务内同摘要视为同一条**：只补充证据，不再新增节点。

        事实是覆盖度的分子，重复写会把"做了多少"抬成虚高；去重放存储层最可靠。
        """
        key = (summary or "").strip()
        if key:
            dup = await self._fetchone(
                "SELECT id, detail FROM exploration_nodes WHERE task_id=? AND kind='fact'"
                " AND lower(trim(summary))=? ORDER BY id LIMIT 1", (task_id, key.lower()))
            if dup:
                nid = int(dup["id"])
                extra = (detail or "")[:800]
                if extra and extra not in str(dup["detail"] or ""):
                    merged = (str(dup["detail"] or "") + "\n---\n补充：" + extra)[-8000:]
                    await self.update_node(nid, detail=merged)
                if intent_id:
                    await self.add_edge(task_id, intent_id, nid, "yields")
                return nid
        payload: dict[str, Any] = {"asset_ids": asset_ids or []}
        if intent_id:
            # 记录"这条事实是哪条意图产出的"：审计/覆盖率/零产出统计都靠它。
            # 之前只建边不写 payload，导致统计口径全空、报出 100% 零产出的假象。
            payload["intent_id"] = int(intent_id)
        if synthetic:
            # 系统兜底提炼的"过程事实"：给 planner 当上下文用，但不算意图的真实产出
            payload["synthetic"] = True
        # 实体索引（docs/119 P2-A）：把"这条事实说的是哪台主机/哪个路径/哪个参数"
        # 抽成结构化标签，planner 才能"按实体查相关结论"，而不是只会"读最近 20 条"。
        with contextlib.suppress(Exception):
            from qsight.core.entities import classify as _classify
            from qsight.core.entities import extract as _extract

            payload["fact_kind"] = _classify(summary, detail or "")
            _ents = _extract(f"{summary}\n{detail or ''}")
            if _ents:
                payload["entities"] = _ents
        nid = await self.add_node(task_id, "fact", summary, detail=detail, payload=payload)
        if intent_id:
            await self.add_edge(task_id, intent_id, nid, "yields")
        for aid in asset_ids or []:
            await self._exec(
                "INSERT OR IGNORE INTO exploration_anchors(task_id,node_id,asset_id) VALUES(?,?,?)",
                (task_id, nid, aid),
            )
        return nid
    async def invalidate_fact(self, task_id: str, node_id: int, *, by_node: int = 0,
                              reason: str = "", hard: bool = False) -> dict:
        """把一条事实标记为失效（stale=前提待重核 / refuted=被推翻）。

        Gatyusha：新证据修订旧事实时保留原始记录，并沿依赖标记需要重核的结论。
        """
        node = await self.get_node(node_id)
        if not node or node.get("task_id") != task_id:
            raise ValueError(f"节点 #{node_id} 不属于本任务")
        state = "refuted" if hard else "stale"
        raw = node.get("payload")
        payload = dict(raw) if isinstance(raw, dict) else (_loads(raw, {}) or {})
        payload.update({"invalidated_by": int(by_node or 0), "invalid_reason": (reason or "")[:400],
                        "invalidated_at": now()})
        await self.update_node(node_id, state=state, payload=payload)
        await self.add_activity(task_id, 0, 0, "system",
                                f"事实 #{node_id} 标记 {state}", (reason or "")[:400], kind="system")
        return {"node_id": node_id, "state": state}
    async def facts_by_validity(self, task_id: str, *, limit: int = 200) -> dict[str, list[dict]]:
        """按有效性给事实分组：active / stale / refuted（供 planner 与 worker 各取所需）。"""
        rows = await self.list_nodes(task_id, kind="fact", limit=limit)
        out: dict[str, list[dict]] = {"active": [], "stale": [], "refuted": []}
        for r in rows:
            st = str(r.get("state") or "open")
            key = "active" if st in {"open", ""} else ("refuted" if st == "refuted" else "stale")
            out[key].append(r)
        return out
    async def digest_stats(self, task_id: str) -> list[dict]:
        """冷区 digest 的规模与新鲜度（让 overview 能按"哪个折叠块最近有料"排序）。"""
        rows = await self._fetchall(
            "SELECT id, summary, payload, created_at FROM exploration_nodes"
            " WHERE task_id=? AND kind='digest' ORDER BY id DESC LIMIT 50", (task_id,))
        out = []
        for r in rows:
            p = _loads(r["payload"], {}) or {}
            out.append({"id": r["id"], "summary": r["summary"],
                        "member_count": int(p.get("member_count") or 0),
                        "created_at": r["created_at"]})
        out.sort(key=lambda d: (-d["member_count"], d["id"]))
        return out
    async def compact_facts(self, task_id: str, *, keep: int = 60,
                            batch: int = 25) -> dict:
        """冷热分层：把最老的一批事实折叠成一条 digest（state=archived），
        上下文只保留"最近 keep 条 + digest 摘要"，需要细节时 expand_digest 展开。

        这是长任务不再"越跑越慢越贵"的关键：事实无限增长，但喂给模型的始终是常数级。
        """
        row = await self._fetchone(
            "SELECT COUNT(*) c FROM exploration_nodes WHERE task_id=? AND kind='fact'"
            " AND state != 'archived'", (task_id,))
        total = int((row["c"] if row else 0) or 0)
        if total <= keep:
            return {"compacted": 0, "total": total}
        rows = await self._fetchall(
            "SELECT id, summary, detail FROM exploration_nodes WHERE task_id=? AND kind='fact'"
            " AND state != 'archived' ORDER BY id ASC LIMIT ?", (task_id, batch))
        if not rows:
            return {"compacted": 0, "total": total}
        ids = [int(r["id"]) for r in rows]
        summary = (f"历史事实折叠（{len(ids)} 条，#{ids[0]}~#{ids[-1]}）："
                   + "；".join(str(r["summary"])[:40] for r in rows[:8])
                   + ("…" if len(rows) > 8 else ""))
        detail = "\n".join(f"#{r['id']} {r['summary']}\n  {str(r['detail'])[:300]}"
                           for r in rows)
        nid = await self.add_node(task_id, "digest", summary[:400], detail=detail[:20000],
                                  payload={"child_ids": ids, "member_count": len(ids)},
                                  state="open")
        await self._exec(
            f"UPDATE exploration_nodes SET state='archived' WHERE id IN"
            f" ({','.join('?' for _ in ids)})", tuple(ids))
        await self.add_activity(task_id, 0, 0, "system", "上下文压缩",
                                f"折叠 {len(ids)} 条历史事实为 digest #{nid}", kind="system")
        return {"compacted": len(ids), "digest_id": nid, "total": total}
    async def prove_goal(self, goal_id: int, evidence: str, *, system: bool = False,
                         source: str = "") -> bool:
        """标记目标达成。默认必须过 observed 证据门禁（docs/322）。

        只有系统内部维护调用者（平台记分、规则自动证明、judge 按证据复核）可以显式
        传 `system=True` + `source` 跳过门禁；模型路径不暴露这个参数。
        """
        if not system:
            row = await self._fetchone(
                "SELECT task_id FROM exploration_nodes WHERE id=? AND kind='goal'",
                (int(goal_id),))
            if row is None:
                return False
            from qsight.core import observed_gate as _og

            ok, _why = await _og.evidence_supported(
                self, str(row["task_id"]), str(evidence or ""))
            if not ok:
                return False
        await self.update_node(goal_id, state="proven", detail=evidence)
        return True

    async def prove_all_goals(self, task_id: str, evidence: str, *, system: bool = False,
                              source: str = "") -> int:
        """把所有目标标 proven。默认与 prove_goal 共用同一 observed 门禁；系统维护用 system=True。"""
        if not system:
            from qsight.core import observed_gate as _og

            ok, _why = await _og.evidence_supported(self, task_id, str(evidence or ""))
            if not ok:
                return 0
        goals = await self._fetchall(
            "SELECT id FROM exploration_nodes WHERE task_id=? AND kind='goal' AND state<>'proven'",
            (task_id,))
        for g in goals:
            await self.update_node(g["id"], state="proven", detail=evidence)
        return len(goals)
    async def completion_evidence(self, task_id: str, *, limit: int = 12) -> dict:
        """收尾前收集"任务可能已经完成"的客观证据（不做判断，只摆事实）。

        * submitted:     已成功提交的凭证类 **observed** 事实（submit_flag / 提交成功）
        * confirmed:     已被独立复核确认（verify_state=verified）的发现
        * artifacts:     工作区里的产出文件（flags.* / *.txt / *.json 等小文件）

        docs/322：未观察事实（模型自述 / 输入回显）或未复核 finding 不能被送进 judge
        当作"任务已完成"的证据 —— 否则 goal_met/auto 路径会被绕过。
        """
        from qsight.core import observed_gate as _og

        rows = await self._fetchall(
            "SELECT id, summary, state, payload FROM exploration_nodes WHERE task_id=? AND kind='fact'"
            " AND (summary LIKE '%提交成功%' OR summary LIKE '%submit_flag%' OR summary LIKE '%awarded%'"
            "      OR summary LIKE '%flag{%') ORDER BY id DESC LIMIT ?",
            (task_id, int(limit) * 4))
        facts: list[dict] = []
        for r in rows or []:
            d = dict(r)
            if await _og.observed_fact_ok(self, task_id, d):
                facts.append({"id": d["id"], "summary": str(d["summary"])[:200]})
            if len(facts) >= int(limit):
                break
        findings = await self._fetchall(
            "SELECT id, title, severity, verify_state, COALESCE(evidence,'') AS evidence"
            " FROM findings WHERE task_id=? AND verify_state='verified'"
            " AND COALESCE(proof_level,0)>=3 AND TRIM(COALESCE(evidence_quotes,''))<>''"
            " AND COALESCE(status,'')<>'merged'"
            " AND COALESCE(evidence,'')<>'' ORDER BY id DESC LIMIT ?", (task_id, limit))
        return {
            "submitted": facts,
            "confirmed": [{"id": r["id"], "title": str(r["title"])[:120],
                           "severity": r["severity"],
                           "verify_state": r["verify_state"] or "",
                           "evidence": str(r["evidence"])[:200]} for r in findings],
        }
    async def goal_intent_stats(self, task_id: str) -> list[dict]:
        """每个目标被多少意图覆盖、其中多少零产出（客观统计，用于发现"没人管的目标"）。"""
        goals = await self.list_nodes(task_id, kind="goal", limit=50)
        rows = await self._fetchall(
            "SELECT from_id AS gid, to_id AS iid FROM exploration_edges"
            " WHERE task_id=? AND kind='spawns'", (task_id,))
        by_goal: dict[int, list[int]] = {}
        for r in rows:
            by_goal.setdefault(int(r["gid"]), []).append(int(r["iid"]))
        yields = await self.intent_yields(task_id, limit=500)
        produced = {int(y["intent_id"]) for y in yields if (y["facts"] or y["findings"])}
        out: list[dict] = []
        for g in goals:
            ids = by_goal.get(int(g["id"]), [])
            idle = [i for i in ids if i not in produced]
            out.append({"goal_id": int(g["id"]), "state": str(g.get("state") or "open"),
                        "summary": str(g.get("summary") or "")[:60],
                        "intents": len(ids), "idle": len(idle)})
        return out
    async def add_hypothesis(self, task_id: str, *, text: str, criterion: str = "",
                             next_action: str = "", goal_id: int = 0,
                             parent: int = 0) -> int:
        """登记一条可检验的假设（当前在赌什么、判据是什么、下一步做什么）。"""
        return await self.add_node(
            task_id, "hypothesis", text[:300], state="open",
            detail=f"判据：{criterion[:200]}\n下一步：{next_action[:200]}",
            payload={"criterion": criterion[:300], "next_action": next_action[:300],
                     "goal_id": int(goal_id or 0), "parent": int(parent or 0)})
    async def open_hypotheses(self, task_id: str, *, limit: int = 3) -> list[dict]:
        rows = await self._fetchall(
            "SELECT id, summary, detail, payload, created_at FROM exploration_nodes"
            " WHERE task_id=? AND kind='hypothesis' AND state='open'"
            " ORDER BY id DESC LIMIT ?", (task_id, limit))
        out = []
        for r in rows:
            p = _loads(r["payload"], {}) or {}
            out.append({"id": int(r["id"]), "text": str(r["summary"]),
                        "criterion": str(p.get("criterion") or ""),
                        # 假设挂着它服务的那个目标：假设被证伪时，目标也该跟着退回。
                        # 没有这条关联，就只能靠"文本关键词重合"猜，而实测两个文本
                        # 的用词可以完全不重叠（0 重叠），猜不中。
                        "goal_id": int(p.get("goal_id") or 0),
                        "next_action": str(p.get("next_action") or "")})
        return out
    async def close_hypotheses(self, task_id: str, *, reason: str = "",
                              keep_latest: int = 0) -> int:
        """关掉旧假设（保留最近 N 条）。用于"假设已被证伪/已换路线"。"""
        rows = await self._fetchall(
            "SELECT id FROM exploration_nodes WHERE task_id=? AND kind='hypothesis'"
            " AND state='open' ORDER BY id DESC", (task_id,))
        drop = [int(r["id"]) for r in rows[keep_latest:]]
        for nid in drop:
            await self.update_node(nid, state="closed")
        if drop:
            await self.add_activity(task_id, 0, 0, "system", "旧假设已关闭",
                                    f"{len(drop)} 条（{reason[:60]}）", kind="system")
        return len(drop)
    async def activity_by_intent(self, task_id: str, intent_id: int, limit: int = 100) -> list[dict]:
        rows = await self._fetchall(
            "SELECT * FROM activity WHERE task_id=? AND intent_id=? ORDER BY seq LIMIT ?",
            (task_id, intent_id, limit))
        return [dict(r) for r in rows]
    async def intent_trace_summary(self, task_id: str) -> list[dict]:
        rows = await self._fetchall(
            "SELECT intent_id, COUNT(*) AS steps, MAX(created_at) AS last_at FROM activity"
            " WHERE task_id=? AND intent_id>0 GROUP BY intent_id ORDER BY intent_id DESC LIMIT 100",
            (task_id,))
        return [dict(r) for r in rows]
    async def intent_yields(self, task_id: str, *, limit: int = 30) -> list[dict]:
        """意图产出统计（血缘）：每个意图 yields 了多少事实、proves 了多少漏洞。

        用途：让 planner 按“哪条链真的在出货”排序，而不是凭模型感觉。
        数据来自 exploration_edges：intent --yields--> fact / intent --proves--> finding。
        另外附上工具侧开销（调用次数 / 成功数 / 空转信号 / 独立目标数），
        这些只是客观量，怎么解读由模型决定。
        """
        rows = await self._fetchall(
            "SELECT e.from_id AS intent_id, n.kind, COUNT(*) AS n"
            " FROM exploration_edges e JOIN exploration_nodes n ON n.id = e.to_id"
            " WHERE e.task_id=? AND e.kind IN ('yields','proves')"
            " GROUP BY e.from_id, n.kind", (task_id,))
        agg: dict[int, dict[str, int]] = {}
        for r in rows:
            iid = int(r["intent_id"])
            d = agg.setdefault(iid, {"facts": 0, "findings": 0})
            if r["kind"] == "fact":
                d["facts"] += int(r["n"])
            elif r["kind"] == "finding":
                d["findings"] += int(r["n"])
        # 工具侧开销：不管有没有产出都算，这样"烧了一堆调用却零产出"才看得见
        cost = {int(r["intent_id"]): r for r in await self._fetchall(
            "SELECT intent_id, COUNT(*) AS calls, COALESCE(SUM(ok),0) AS ok,"
            " COUNT(DISTINCT target) AS targets,"
            " COALESCE(SUM(CASE WHEN error IN ('duplicate_request','blind_enumeration',"
            "'duplicate_tcp') THEN 1 ELSE 0 END),0) AS idle"
            " FROM tool_runs WHERE task_id=? AND intent_id>0 GROUP BY intent_id", (task_id,))}
        ids = set(agg) | set(cost)
        if not ids:
            return []
        nodes = {n["id"]: n for n in await self.list_nodes(task_id, kind="intent", limit=500)}
        def score(i: int) -> tuple:
            a = agg.get(i, {})
            c = cost.get(i)
            calls = int(c["calls"]) if c else 0
            return (-(a.get("facts", 0) + a.get("findings", 0) * 3), calls, i)
        out: list[dict] = []
        for iid in sorted(ids, key=score)[:limit]:
            node = nodes.get(iid)
            c = cost.get(iid)
            out.append({"intent_id": iid,
                        "summary": str((node or {}).get("summary", ""))[:120],
                        "state": str((node or {}).get("state", "")),
                        "facts": int(agg.get(iid, {}).get("facts", 0)),
                        "findings": int(agg.get(iid, {}).get("findings", 0)),
                        "calls": int(c["calls"]) if c else 0,
                        "ok": int(c["ok"]) if c else 0,
                        "targets": int(c["targets"]) if c else 0,
                        "idle": int(c["idle"]) if c else 0})
        return out
    async def dead_ends(self, task_id: str, *, limit: int = 8) -> dict[str, list[str]]:
        """死路清单：跑完 0 产出的意图方向 + 当前不可达主机。

        给 planner 用——这类信息模型自己推不出来，只能靠程序侧反推，
        否则它会在同一批路径上反复派单（实测零产出意图占比可达 75%）。
        """
        yields = await self.intent_yields(task_id, limit=500)
        produced = {int(y["intent_id"]) for y in yields if (y["facts"] or y["findings"])}
        # 系统兜底的过程事实（payload.synthetic）不算真实产出：
        # 否则"跑完啥也没有"的意图会被自己的过程日志洗白，死路清单就失效了。
        real = await self._fetchall(
            "SELECT DISTINCT e.from_id AS iid FROM exploration_edges e"
            " JOIN exploration_nodes n ON n.id = e.to_id"
            " WHERE e.task_id=? AND e.kind IN ('yields','proves')"
            " AND (n.kind='finding' OR COALESCE(n.payload,'') NOT LIKE '%\"synthetic\":true%')",
            (task_id,))
        produced = {int(r["iid"]) for r in real}
        # "没有事实" ≠ "这条路死了"。
        # 执行记录移出事实图之后（docs/94 #3），绝大多数正常侦察意图都不会再写事实，
        # 于是旧判据会把它们全列成死路 —— planner 会看到"几乎所有方向都失败"，
        # 反而误导。真正说明这条路走不通的是**尝试过程中的硬失败**
        # （被节流反复拦、盲枚举熔断），或者意图自己报了 blocked。
        _hard_fail: dict[int, int] = {}
        for r in await self._fetchall(
                "SELECT intent_id, COUNT(*) c FROM tool_runs WHERE task_id=? AND ok=0"
                " AND error IN ('force_loop','duplicate_request','blind_enumeration',"
                "'duplicate_tcp') GROUP BY intent_id", (task_id,)):
            _hard_fail[int(r["intent_id"])] = int(r["c"] or 0)
        intents = await self.list_nodes(task_id, kind="intent", limit=500)
        # 每条意图最后一次动作，给 planner 一个"为什么没结果"的线索
        last_act: dict[int, str] = {}
        for a in await self._fetchall(
                "SELECT intent_id, title FROM activity WHERE task_id=? AND intent_id>0"
                " ORDER BY id", (task_id,)):
            last_act[int(a["intent_id"])] = str(a["title"] or "")[:40]
        seen: set[str] = set()
        idle: list[str] = []
        hard: list[str] = []
        for i in intents:
            # blocked 也要进来：它是"明确走不通"，比 done 更该被 planner 看见
            if i["state"] not in {"done", "blocked"} or int(i["id"]) in produced:
                continue
            key = _key_of(str(i["summary"]))
            if not key or key in seen:
                continue
            seen.add(key)
            # 归因（settle 写入 intent.detail）比"最后一次动作"有用得多
            detail = str(i.get("detail") or "")
            why = detail.split("｜", 1)[1].strip()[:110] if "｜" in detail else ""
            tail = why
            if not tail:
                act = last_act.get(int(i["id"])) or ""
                tail = "" if act in _ACT_NOISE else act
            line = str(i["summary"])[:110] + (f" → {tail}" if tail else "")
            idle.append(line)
            # 分级：被节流反复拦/盲枚举熔断的，才是"这条路真的走不通"的强信号。
            # 其余只是"跑完了但没提炼出知识"——执行日志移出事实图之后这占绝大多数，
            # 混在一起会把真正的失败淹掉。
            if _hard_fail.get(int(i["id"])):
                hard.append(line)
            if len(idle) >= limit:
                break
        hosts = [h["target"] for h in await self.host_health(task_id) if h["unreachable"]]
        return {"idle": idle, "hard": hard, "unreachable": hosts}
    async def add_activity(self, task_id: str, intent_id: int, step: int, worker: str,
                           title: str, body: str, kind: str = "system") -> int:
        ts = now()
        async with self._write_lock:
            # seq 在锁内用子查询生成，避免并发写者拿到同一个号（uq_activity_seq）
            cur = await self.db.execute(
                "INSERT INTO activity(task_id,seq,intent_id,worker,kind,title,body,created_at)"
                " VALUES(?, (SELECT COALESCE(MAX(seq),0)+1 FROM activity WHERE task_id=?),"
                " ?,?,?,?,?,?)",
                (task_id, task_id, intent_id, worker, kind, title, body, ts),
            )
            await self.db.commit()
            seq = int(cur.lastrowid or 0)
            row = await self._fetchone("SELECT seq FROM activity WHERE id=?", (seq,))
            seq = int(row["seq"]) if row else seq
        if self.on_activity is not None:
            with contextlib.suppress(Exception):
                await self.on_activity({
                    "task_id": task_id, "seq": seq, "intent_id": intent_id, "worker": worker,
                    "kind": kind, "title": title, "body": body, "created_at": ts,
                })
        return seq
    async def list_activity(self, task_id: str, *, after_seq: int = 0, limit: int = 200) -> list[dict]:
        rows = await self._fetchall(
            "SELECT * FROM activity WHERE task_id=? AND seq>? ORDER BY seq LIMIT ?",
            (task_id, after_seq, limit),
        )
        return [dict(r) for r in rows]
