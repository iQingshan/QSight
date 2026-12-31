"""task-6 反证前提与依赖意图撤销回归测试。

全部用 fake store / 纯函数，不跑真实 LLM、不改数据库。
"""

from __future__ import annotations

import asyncio

from qsight.core import refuted_premise as rp

#: 真实任务 t_1a2cadd17c7 在 2026-12-31T07:15:47 记录的反证（intent #98）。
REFUTED = ('意图#98前提"admin密码为明文"被推翻：phpMyAdmin 查询显示 admin 密码被掩码为 '
           '******，db dump 为 decoy-admin 假数据，均非明文。')

#: 真实任务里 07:20:03 / 07:21:19 仍被领取的 #95 / #97（同一死路）。
INTENT_95 = '用上一步提取的admin口令POST /login，捕获Set-Cookie会话，再GET /ops/events.php验证后台'
INTENT_97 = ("用svc_backup/Bk@2024!登录phpMyAdmin，执行SELECT password FROM users "
             "WHERE username='admin'，取回admin密码哈希")
INTENT_94 = '用svc_backup/Bk@2024!登录phpMyAdmin，查询tidesec.users表admin行密码哈希，提取真实口令'
INTENT_98 = '若admin密码为明文，用该密码POST /login，拿到Set-Cookie后GET /ops/events.php验证后台'

#: #96：用 config.inc.php 取到的口令登录 admin —— 不是"从 DB 提取明文"，属于合法入口。
INTENT_96 = '用 config.inc.php 取到的口令 POST /login 登录 admin，拿 Set-Cookie'


class _FakeStore:
    """只实现 refuted_premise 用到的 store 方法，记录所有写操作。"""

    def __init__(self, nodes: list[dict] | None = None, settings: dict | None = None) -> None:
        self.nodes = {int(n["id"]): dict(n) for n in (nodes or [])}
        self.settings = dict(settings or {})
        self.activities: list[dict] = []
        self.updates: list[tuple[int, dict]] = []

    async def list_nodes(self, task_id: str, *, kind: str | None = None,
                         limit: int = 500) -> list[dict]:
        rows = [dict(n) for n in self.nodes.values()
                if kind is None or n.get("kind") == kind]
        rows.sort(key=lambda n: int(n["id"]), reverse=True)
        return rows[:limit]

    async def update_node(self, node_id: int, **fields: object) -> None:
        self.updates.append((int(node_id), dict(fields)))
        self.nodes[int(node_id)].update(fields)

    async def add_activity(self, task_id: str, intent_id: int, step: int, worker: str,
                           title: str, body: str, kind: str = "system") -> int:
        self.activities.append({"task_id": task_id, "intent_id": int(intent_id),
                                "worker": worker, "title": title, "body": body,
                                "kind": kind})
        return len(self.activities)

    async def get_setting(self, key: str, default: object = None) -> object:
        return self.settings.get(key, default)

    async def set_setting(self, key: str, value: object) -> None:
        self.settings[key] = value


def _node(iid: int, state: str, summary: str, *, kind: str = "intent",
          payload: dict | None = None) -> dict:
    return {"id": iid, "kind": kind, "state": state, "summary": summary,
            "payload": payload or {}}


# --------------------------------------------------------------------------- #
# 1) 前提匹配：只拦同死路，不误伤合法登录/重置/config 读取
# --------------------------------------------------------------------------- #
def test_premise_matches_blocks_real_admin_password_extraction_dead_ends() -> None:
    # #95（用上一步提取的口令）、#97（phpMyAdmin 取回哈希）、#94（查询+提取）、#98（明文）
    assert rp.premise_matches(REFUTED, INTENT_95) is True
    assert rp.premise_matches(REFUTED, INTENT_97) is True
    assert rp.premise_matches(REFUTED, INTENT_94) is True
    assert rp.premise_matches(REFUTED, INTENT_98) is True
    # 只换措辞的同类候选仍要拦
    for cand in (
        "查询 admin 密码哈希后登录",
        "提取管理员口令用于 POST /login",
        "取回 admin 密码明文",
        "用上一步的 admin 口令 POST /login",
        "用上一步提取的 admin 口令（已知有效）登录",
        "SELECT password FROM users WHERE username='admin' 后取回口令",
    ):
        assert rp.premise_matches(REFUTED, cand) is True, cand


def test_premise_matches_does_not_block_legit_reset_login_or_config_reads() -> None:
    legit = [
        "重置 admin 密码为已知值再登录",
        "用 /password_reset 将 admin 密码重置为 Tide@2026，再 POST /login 拿 Set-Cookie",
        "用已有有效口令登录 admin",
        "用已知的 admin 明文口令登录后台",
        "读取 /files/readsrc.php 查看 /var/www/html/inc/config.inc.php 确认真实 admin 口令",
        "读取 config.inc.php 确认 admin 口令后立即 verify_takeover 验证后台",
        INTENT_96,
        "用上一步重置得到的 admin 新密码登录后台",
        "用 config.inc.php 中取到的 admin 明文口令登录后台",
        "用 svc_backup 口令登录 phpMyAdmin 查询 users 表作为影响证据",
        "用 svc_backup/Bk@2024! 凭据登录 phpMyAdmin，读取 users 表前几行作为影响证据",
    ]
    for cand in legit:
        assert rp.premise_matches(REFUTED, cand) is False, cand


def test_premise_matches_ignores_unrelated_refutations_and_needs_admin_context() -> None:
    # 非 admin 口令类反证不触发本规则。
    assert rp.premise_matches("SQL 注入不可行：/search 参数已参数化", INTENT_95) is False
    assert rp.premise_matches("/.git/config 无参数差异", INTENT_97) is False
    # 没有 admin 字样时：默认不拦；「上一步」指代当前反证意图 / 同假设时才拦。
    vague = "用上一步提取的口令 POST /login"
    assert rp.premise_matches(REFUTED, vague) is False
    assert rp.premise_matches(REFUTED, vague, current_summary=INTENT_98) is True
    assert rp.premise_matches(REFUTED, "取回口令 POST /login", hypothesis_match=True) is True
    assert rp.premise_matches(REFUTED, "取回口令 POST /login", hypothesis_match=False) is False


# --------------------------------------------------------------------------- #
# 2) 反证记录：settings key / 去重
# --------------------------------------------------------------------------- #
def test_record_refuted_premise_persists_under_settings_key_and_dedupes() -> None:
    store = _FakeStore()
    assert rp.setting_key("t_1a2cadd17c7") == "task.refuted_premises.t_1a2cadd17c7"

    rec = asyncio.run(rp.record_refuted_premise(
        store, "t_1a2cadd17c7", REFUTED, intent_id=98, current_summary=INTENT_98,
        hypothesis_tag="H#92 该根因已闭环"))
    assert rec and rec["intent_id"] == 98
    rows = asyncio.run(rp.load_refuted_premises(store, "t_1a2cadd17c7"))
    assert len(rows) == 1
    assert rows[0]["text"] == REFUTED
    assert rows[0]["current_summary"] == INTENT_98
    assert rows[0]["hypothesis_tag"].startswith("H#92")
    assert "task.refuted_premises.t_1a2cadd17c7" in store.settings

    # 同文本（空白/大小写归一后）只更新，不堆积重复记录。
    asyncio.run(rp.record_refuted_premise(
        store, "t_1a2cadd17c7", "  " + REFUTED + "  ", intent_id=99))
    rows = asyncio.run(rp.load_refuted_premises(store, "t_1a2cadd17c7"))
    assert len(rows) == 1 and rows[0]["intent_id"] == 99

    # 空反证不落库。
    assert asyncio.run(rp.record_refuted_premise(store, "t_1a2cadd17c7", "  ")) is None
    assert len(asyncio.run(rp.load_refuted_premises(store, "t_1a2cadd17c7"))) == 1


# --------------------------------------------------------------------------- #
# 3) 撤销依赖意图：只动 open/pending/queued，跳过当前 intent 与在途 running
# --------------------------------------------------------------------------- #
def test_cancel_dependent_intents_only_cancels_open_pending_queued() -> None:
    nodes = [
        _node(90, "open", INTENT_95),                       # #95 类 → 撤销
        _node(91, "pending", INTENT_97),                    # #97 类 → 撤销
        _node(92, "queued", "查询 admin 密码哈希后登录"),     # → 撤销
        _node(93, "running", INTENT_95),                    # 在途 → 不动
        _node(94, "done", INTENT_95),                       # 已结束 → 不动
        _node(95, "blocked", INTENT_95),                    # 已阻塞 → 不动
        _node(96, "expired", INTENT_97),                    # 已过期 → 不动
        _node(97, "cancelled", INTENT_95),                  # 已取消 → 不动
        _node(100, "open", INTENT_95),                      # 当前 intent → 跳过
        _node(101, "open", "重置 admin 密码为已知值再登录"),  # 合法 → 不动
        _node(102, "open", "读取 config.inc.php 确认 admin 口令"),  # 合法 → 不动
        _node(103, "open", INTENT_96),                      # config 登录 → 不动
        _node(104, "open", "用已有有效口令登录 admin"),       # 合法 → 不动
        _node(105, "open", "查询 /ops/events.php 后台日志"),   # 无关 → 不动
        _node(106, "open", INTENT_95, kind="fact"),         # 非 intent → 不处理
        # 与反证意图同假设（payload hypothesis_id=92）且仍声称"取回口令" → 撤销
        _node(107, "open", "取回口令 POST /login", payload={"hypothesis_id": 92}),
        # 不同假设且未写 admin → 保守不拦
        _node(108, "open", "取回口令 POST /login", payload={"hypothesis_id": 77}),
        _node(109, "open", "用上一步提取的 admin 口令 POST /login"),
    ]
    store = _FakeStore(nodes)
    cancelled = asyncio.run(rp.cancel_dependent_intents(
        store, "t_1a2cadd17c7", REFUTED, current_intent_id=100,
        current_summary=INTENT_98, hypothesis_tag="H#92 该根因已闭环", hypothesis_id=92))

    assert cancelled == [90, 91, 92, 107, 109]
    # 只有被撤销的 intent 状态变为 cancelled，其余状态保持原样。
    for iid in cancelled:
        node = store.nodes[iid]
        assert node["state"] == "cancelled"
        assert node["detail"]
        payload = node["payload"]
        assert payload["cancelled_by"] == "refuted_premise"
        assert payload["refuted_premise"] == REFUTED[:300]
        assert payload["cancelled_at"] and payload["cancelled_reason"]
    unchanged = {93: "running", 94: "done", 95: "blocked", 96: "expired",
                 97: "cancelled", 100: "open", 101: "open", 102: "open",
                 103: "open", 104: "open", 105: "open", 106: "open", 108: "open"}
    for iid, state in unchanged.items():
        assert store.nodes[iid]["state"] == state, iid
    # 每个被撤销的 intent 都有 activity；未撤销的没有写入。
    assert sorted(a["intent_id"] for a in store.activities) == cancelled
    assert all(a["title"] == "前提被推翻，撤销依赖意图" for a in store.activities)
    assert store.nodes[107]["payload"]["hypothesis_id"] == 92   # 保留原 payload 字段
    assert store.nodes[100]["state"] == "open"


def test_cancel_dependent_intents_skips_when_not_admin_premise_or_empty() -> None:
    store = _FakeStore([_node(90, "open", INTENT_95)])
    assert asyncio.run(rp.cancel_dependent_intents(
        store, "t", "SQL 注入不可行")) == []
    assert asyncio.run(rp.cancel_dependent_intents(store, "t", "")) == []
    assert store.nodes[90]["state"] == "open"
    assert store.activities == []


# --------------------------------------------------------------------------- #
# 4) 派单闸门：命中反证时返回 False 且给出改写方向（新证据/新入口/新维度）
# --------------------------------------------------------------------------- #
def test_planner_gate_blocks_dead_end_with_clear_rewrite_hint() -> None:
    from qsight.graphs import planner_context as pc

    key = rp.setting_key("t_1a2cadd17c7")
    store = _FakeStore(settings={key: [{
        "text": REFUTED, "intent_id": 98, "current_summary": INTENT_98,
        "hypothesis_tag": "H#92 该根因已闭环"}]})
    ok, why = asyncio.run(pc._intent_gate_impl(store, "t_1a2cadd17c7", INTENT_95))
    assert ok is False
    assert "已被推翻的前提" in why
    assert "新证据" in why and "新入口" in why and "新维度" in why
    assert "改写版" in why and "config.inc.php" in why

    ok2, why2 = asyncio.run(pc._intent_gate_impl(store, "t_1a2cadd17c7", INTENT_97))
    assert ok2 is False and "已被推翻的前提" in why2

    # 没有记录反证时，同一候选不会被本规则拦截（此处用系统链步验证闸门正常放行，
    # 避免依赖其他规则所需的完整 store 查询面）。
    empty = _FakeStore()
    ok3, why3 = asyncio.run(pc._intent_gate_impl(empty, "t", "推进链 chain#1 下一步"))
    assert ok3 is True and why3 == ""
