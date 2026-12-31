"""SQLite 存储层（v0.1）。

连接、写锁、迁移与共享 helper（docs/124 §2.3：原来这个文件有 150 个方法）。
写入串行化（单写锁）——SQLite 单写者模型下这是最简单且无死锁的做法；
PG 后端（v0.2）会换成 asyncpg + 连接池，接口不变。
"""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import json
import re
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import parse_qs, urlsplit

import aiosqlite

from qsight.core.contracts import Fact, Finding, Goal, Intent, Overview, Trace
from qsight.core.terminal import NotFound

SCHEMA_PATH = Path(__file__).with_name("schema.sql")


_TEMPLATE_TAIL = re.compile(r"[（(]\s*换维度[:：].*?[)）]\s*$", re.S)
_PUNCT = re.compile(r"[\s，。；、！？：,.;:!?\"'`（）()\[\]【】<>《》…—\-]+")


def intent_key(summary: str) -> str:
    """意图文本的归一化去重键（只用于**程序生成**的意图查重）。

    去掉模板尾巴（"（换维度：…）"）与全部标点空白后取前 80 字。存在理由：
    b-01 里同一句兜底话术被插了 35 条，把配额吃满，规划者 34 轮全部空转。
    手法级去重（tactic|path）抓不到这种没有地址的模板句，所以需要文本级兜底。
    """
    s = _TEMPLATE_TAIL.sub("", (summary or "").strip())
    return _PUNCT.sub("", s)[:80]


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _dumps(v: Any) -> str:
    return json.dumps(v, ensure_ascii=False, separators=(",", ":"))


def _loads(v: str | None, default: Any = None) -> Any:
    if not v:
        return default
    try:
        return json.loads(v)
    except json.JSONDecodeError:
        return default


_KEY_NOISE = re.compile(r"[0-9a-f]{6,}|\d+|[\s，。、：；,.;:!?（）()【】\[\]<>\"'`]+")


def _key_of(text: str) -> str:
    """意图去重键的轻量版（store 侧用，不依赖 graphs 层）。"""
    s = _KEY_NOISE.sub("", (text or "").lower())
    return s[:80]


#: 意图文本里的主机（IP[:port] 或域名），用于按主机摊开投入产出
_HOST_RE = re.compile(
    r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{2,5})?\b"
    r"|\b[a-z0-9][a-z0-9-]{0,40}(?:\.[a-z0-9-]{2,20}){1,3}\b", re.I)
#: 活动标题噪声：这些不是"意图做了什么"，不能当归因用
_ACT_NOISE = ("意图结束", "worker 回传", "领取意图", "补记事实", "意图归因")

#: 被当成域名抓下来的文件名后缀（`/admin.php` 不是主机）
_FILE_SUFFIX = (".php", ".html", ".htm", ".js", ".css", ".json", ".xml", ".txt", ".bak",
                ".jsp", ".aspx", ".do", ".action", ".zip", ".tar", ".gz", ".log")


#: 常见 TLD：域名必须是这种形状才算主机（否则 `System.getenv` 也会被当成域名）
_TLD = {"com", "net", "org", "io", "cn", "co", "dev", "app", "xyz", "top", "site", "local",
        "internal", "lan", "cloud", "tech", "ai", "info", "biz", "me", "cc", "tv", "pro",
        "online", "store", "work", "shop", "club", "vip"}


def _hosts_in(text: str) -> list[str]:
    out: list[str] = []
    for h in _HOST_RE.findall(text or ""):
        low = h.lower()
        if low.endswith(_FILE_SUFFIX):
            continue
        if ":" not in low and low.rsplit(".", 1)[-1] not in _TLD:
            continue
        if low not in out:
            out.append(low)
    return out


def repair_knowledge_fts(path: str | Path) -> str:
    """Validate and, if needed, rebuild the external-content knowledge FTS5 index.

    Startup-safe: a healthy index is untouched; if clearing shadow tables left
    an invalid FTS5 file format, the virtual table and its sync triggers are
    dropped/recreated from their sqlite_master schema and rebuilt from
    ``knowledge``. Only the index is touched; never raises into startup.
    Returns "ok" / "repaired" / "skipped" / "failed".
    """
    path = Path(path)
    if not path.is_file():
        return "missing"
    con = sqlite3.connect(path, timeout=10, isolation_level=None)
    try:
        con.execute("PRAGMA busy_timeout=5000")
        try:
            con.execute("INSERT INTO knowledge_fts(knowledge_fts) VALUES('integrity-check')")
            return "ok"
        except sqlite3.DatabaseError as exc:
            msg = str(exc).lower()
            if "locked" in msg or "busy" in msg or "no such table" in msg:
                return "skipped"
        con.execute("BEGIN IMMEDIATE")
        try:
            rows = con.execute(
                "SELECT name, sql FROM sqlite_master WHERE type IN ('table','trigger')"
                " AND name IN ('knowledge_fts','knowledge_ai','knowledge_ad','knowledge_au')"
                " AND sql IS NOT NULL").fetchall()
            schema = {name: sql for name, sql in rows}
            if "knowledge_fts" not in schema:
                raise sqlite3.DatabaseError("knowledge_fts schema is missing")
            shadows = [r[0] for r in con.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name IN"
                " ('knowledge_fts_data','knowledge_fts_idx','knowledge_fts_docsize',"
                " 'knowledge_fts_config')").fetchall()]
            for name in ("knowledge_ai", "knowledge_ad", "knowledge_au"):
                con.execute(f"DROP TRIGGER IF EXISTS {name}")
            # DROP TABLE on a malformed FTS5 virtual table fails inside its
            # vtable destructor, so remove the schema entry + shadow tables
            # directly, then recreate the virtual table from the saved schema.
            con.execute("PRAGMA writable_schema=ON")
            try:
                con.execute(
                    "DELETE FROM sqlite_master WHERE name='knowledge_fts'"
                    " OR name LIKE 'knowledge_fts_%'")
            finally:
                con.execute("PRAGMA writable_schema=OFF")
            for name in shadows:
                con.execute(f'DROP TABLE IF EXISTS "{name}"')
            # Force this connection to reload sqlite_master before re-creating.
            version = con.execute("PRAGMA schema_version").fetchone()[0]
            con.execute(f"PRAGMA schema_version={version + 1}")
            con.execute(schema["knowledge_fts"])
            for name in ("knowledge_ai", "knowledge_ad", "knowledge_au"):
                if name in schema:
                    con.execute(schema[name])
            con.execute("INSERT INTO knowledge_fts(knowledge_fts) VALUES('rebuild')")
            con.execute("INSERT INTO knowledge_fts(knowledge_fts) VALUES('integrity-check')")
            con.execute("COMMIT")
            return "repaired"
        except sqlite3.DatabaseError:
            if con.in_transaction:
                con.execute("ROLLBACK")
            return "failed"
    except sqlite3.DatabaseError:
        return "failed"
    finally:
        con.close()


class _WriteLock:
    """写锁 + "当前是否在写事务里"的标记。

    为什么要标记：SQLite 只有一条写连接（`_db`），读如果也走它，就会被排在写后面。
    但**写事务内部**的读必须走写连接，否则读不到自己刚写、还没提交的数据。
    所以 `_fetchone/_fetchall` 按这个标记选连接：在写里 → 写连接；否则 → 只读池。
    """

    def __init__(self) -> None:
        self._lock = asyncio.Lock()
        self.depth: contextvars.ContextVar[int] = contextvars.ContextVar("qsight_w_depth", default=0)

    async def __aenter__(self) -> "_WriteLock":
        await self._lock.acquire()
        self.depth.set(self.depth.get() + 1)
        return self

    async def __aexit__(self, *_exc: Any) -> None:
        self.depth.set(max(0, self.depth.get() - 1))
        self._lock.release()

    def __call__(self):                      # 兼容 `async with self._write_lock:` 的写法
        return self

    @property
    def inside(self) -> bool:
        return self.depth.get() > 0


#: 只读连接池大小。UI 的列表/详情/活动流都走这里，不再和 agent 的写抢同一条连接。
READ_POOL = 4




class StoreBase:
    """连接与基础设施：连接/写锁/迁移/基础查询。

    域方法在 `qsight/db/repos/*.py` 的 mixin 里，`Store` 只做组合 ——
    否则 150 个方法的类永远是"下一个功能必然撞墙"的状态。
    """

    def __init__(self, path: Path) -> None:
        self.path = path
        self._db: aiosqlite.Connection | None = None
        self._reads: list[aiosqlite.Connection] = []
        self._read_i = 0
        self._write_lock = _WriteLock()
        #: 活动流钩子：async (task_id, row) -> None，由 SSE 总线注入
        self.on_activity = None
    async def init(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._db = await aiosqlite.connect(self.path)
        self._db.row_factory = sqlite3.Row
        await self._db.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))
        await self._db.commit()
        # 写入侧调优（实测一次小提交 2.98ms → 0.07ms，约 40×）：
        # 默认 synchronous=FULL 每次 commit 都 fsync，一次任务上万次小写白花 30 秒，
        # 而且这些写排在同一条连接上，UI 的读会被挡住。WAL+NORMAL 只在掉电时可能丢最后几条。
        for _p in ("PRAGMA synchronous=NORMAL", "PRAGMA cache_size=-65536",
                   "PRAGMA mmap_size=268435456", "PRAGMA busy_timeout=5000",
                   "PRAGMA wal_autocheckpoint=1000"):
            with contextlib.suppress(Exception):
                await self._db.execute(_p)
        await self._db.commit()
        # 只读连接池：UI 的列表/详情/活动流走这里。SQLite 是"单写多读"，
        # WAL 下读不会阻塞写、写也不会阻塞读 —— 前提是**读不要和写共用同一条连接**。
        # 之前所有读写都挤在 `_db` 上，跑任务时 agent 每步几次写，UI 的读就排在后面，
        # 表现就是"任务一跑，页面就转圈"。
        for _ in range(READ_POOL):
            with contextlib.suppress(Exception):
                conn = await aiosqlite.connect(self.path)
                conn.row_factory = sqlite3.Row
                for _p in ("PRAGMA query_only=1", "PRAGMA busy_timeout=5000",
                           "PRAGMA cache_size=-32768"):
                    with contextlib.suppress(Exception):
                        await conn.execute(_p)
                self._reads.append(conn)
        await self._migrate()
        # 历史清库曾直接 DELETE FTS 影子表/整表，留下 "invalid fts5 file format"。
        # 启动时先自检：健康时只读一次，坏索引则按 sqlite_master 里的 schema
        # 重建 FTS 与同步触发器；不阻塞启动，也不改 knowledge 行。
        with contextlib.suppress(Exception):
            await asyncio.to_thread(repair_knowledge_fts, self.path)
    async def _migrate(self) -> None:
        """轻量迁移：给老库补列（SQLite ADD COLUMN）。"""
        cur = await self.db.execute("PRAGMA table_info(tasks)")
        cols = {r["name"] for r in await cur.fetchall()}
        await cur.close()
        adds = {
            "deadline_at": "ALTER TABLE tasks ADD COLUMN deadline_at TEXT",
            "token_budget": "ALTER TABLE tasks ADD COLUMN token_budget INTEGER NOT NULL DEFAULT 1500000",
            "workspace": "ALTER TABLE tasks ADD COLUMN workspace TEXT NOT NULL DEFAULT ''",
            # docs/262：区分 planner 轮 / refill 补位轮（rounds 是两者之和，旧观察会被误读）
            "plan_rounds": "ALTER TABLE tasks ADD COLUMN plan_rounds INTEGER NOT NULL DEFAULT 0",
            "refill_rounds": "ALTER TABLE tasks ADD COLUMN refill_rounds INTEGER NOT NULL DEFAULT 0",
            "mode": "ALTER TABLE tasks ADD COLUMN mode TEXT NOT NULL DEFAULT 'general'",
            "success_criteria": "ALTER TABLE tasks ADD COLUMN success_criteria TEXT NOT NULL DEFAULT ''",
        }
        for name, sql in adds.items():
            if name not in cols:
                await self.db.execute(sql)
        with contextlib.suppress(Exception):
            await self.db.execute(
                "UPDATE tasks SET mode='flag' WHERE mode='general'"
                " AND title LIKE '[TSecBench]%'")
        # docs/262：老任务回填 规划/补位 轮次（新任务由 task graph 实时写）
        with contextlib.suppress(Exception):
            await self.db.execute(
                "UPDATE tasks SET"
                " plan_rounds=(SELECT COUNT(*) FROM activity a WHERE a.task_id=tasks.id"
                "                AND a.title LIKE '规划第%轮'),"
                " refill_rounds=(SELECT COUNT(*) FROM activity a WHERE a.task_id=tasks.id"
                "                  AND a.title='黑板补位（不重新规划）')"
                " WHERE plan_rounds=0 AND refill_rounds=0 AND rounds>0")
        # findings 的证据绑定：漏洞 → 复现它的流量（按复现顺序）
        cur = await self.db.execute("PRAGMA table_info(findings)")
        fcols = {r["name"] for r in await cur.fetchall()}
        await cur.close()
        if "traffic_refs" not in fcols:
            await self.db.execute(
                "ALTER TABLE findings ADD COLUMN traffic_refs TEXT NOT NULL DEFAULT '[]'")
        cur = await self.db.execute("PRAGMA table_info(knowledge)")
        kcols = {r["name"] for r in await cur.fetchall()}
        await cur.close()
        for name, sql in {
            "hits": "ALTER TABLE knowledge ADD COLUMN hits INTEGER NOT NULL DEFAULT 0",
            "last_hit_at": "ALTER TABLE knowledge ADD COLUMN last_hit_at TEXT",
        }.items():
            if name not in kcols:
                await self.db.execute(sql)
        if "report" not in fcols:
            await self.db.execute(
                "ALTER TABLE findings ADD COLUMN report TEXT NOT NULL DEFAULT ''")
        # 原始报文头（docs/196）：前端要展示"能直接粘进 Burp 重放"的完整数据包，
        # 旧实现只存了 body —— 没有 Host/Cookie/Content-Type 的包在 Burp 里发不出去。
        cur = await self.db.execute("PRAGMA table_info(exchanges)")
        ecols = {r["name"] for r in await cur.fetchall()}
        await cur.close()
        for name, sql in {
            "req_headers": "ALTER TABLE exchanges ADD COLUMN req_headers TEXT NOT NULL DEFAULT ''",
            "resp_headers": "ALTER TABLE exchanges ADD COLUMN resp_headers TEXT NOT NULL DEFAULT ''",
        }.items():
            if name not in ecols:
                await self.db.execute(sql)
        # 资产图与探索图分离：资产跨任务复用，并记录"被谁验证过"
        cur = await self.db.execute("PRAGMA table_info(assets)")
        acols = {r["name"] for r in await cur.fetchall()}
        await cur.close()
        for name, sql in {
            "first_task": "ALTER TABLE assets ADD COLUMN first_task TEXT NOT NULL DEFAULT ''",
            "last_task": "ALTER TABLE assets ADD COLUMN last_task TEXT NOT NULL DEFAULT ''",
            "verified": "ALTER TABLE assets ADD COLUMN verified INTEGER NOT NULL DEFAULT 0",
            "verified_by": "ALTER TABLE assets ADD COLUMN verified_by TEXT NOT NULL DEFAULT '[]'",
        }.items():
            if name not in acols:
                await self.db.execute(sql)
        # 工具调用记目标主机：用于判定"这台主机已经打不通了"，别让 planner 反复复测
        cur = await self.db.execute("PRAGMA table_info(tool_runs)")
        tcols = {r["name"] for r in await cur.fetchall()}
        await cur.close()
        await self.db.execute(
            "CREATE TABLE IF NOT EXISTS credentials ("
            " id INTEGER PRIMARY KEY AUTOINCREMENT, task_id TEXT NOT NULL,"
            " label TEXT NOT NULL DEFAULT '', username TEXT NOT NULL DEFAULT '',"
            " password TEXT NOT NULL DEFAULT '', token TEXT NOT NULL DEFAULT '',"
            " cookie TEXT NOT NULL DEFAULT '', endpoint TEXT NOT NULL DEFAULT '',"
            " headers TEXT NOT NULL DEFAULT '{}',"
            " protocol TEXT NOT NULL DEFAULT '', source TEXT NOT NULL DEFAULT '',"
            " created_at TEXT NOT NULL)")
        await self.db.execute(
            "CREATE INDEX IF NOT EXISTS idx_cred_task ON credentials(task_id, id DESC)")
        ccols = {r["name"] for r in await (await self.db.execute(
            "PRAGMA table_info(credentials)")).fetchall()}
        if "headers" not in ccols:
            await self.db.execute(
                "ALTER TABLE credentials ADD COLUMN headers TEXT NOT NULL DEFAULT '{}'")
        # docs/326 P0-1：凭据 = 当前会话。token 生命周期 + portal/user/roles 元数据。
        for name, sql in {
            "token_expires_at": "ALTER TABLE credentials ADD COLUMN token_expires_at REAL NOT NULL DEFAULT 0",
            "token_issued_at": "ALTER TABLE credentials ADD COLUMN token_issued_at REAL NOT NULL DEFAULT 0",
            "portal": "ALTER TABLE credentials ADD COLUMN portal TEXT NOT NULL DEFAULT ''",
            "user_id": "ALTER TABLE credentials ADD COLUMN user_id TEXT NOT NULL DEFAULT ''",
            "roles": "ALTER TABLE credentials ADD COLUMN roles TEXT NOT NULL DEFAULT '[]'",
            "meta": "ALTER TABLE credentials ADD COLUMN meta TEXT NOT NULL DEFAULT '{}'",
            "updated_at": "ALTER TABLE credentials ADD COLUMN updated_at TEXT NOT NULL DEFAULT ''",
        }.items():
            if name not in ccols:
                await self.db.execute(sql)
        # Gatyusha 借鉴：发现需要独立复核状态；经验需要可撤回状态
        fcols2 = {r["name"] for r in await (await self.db.execute(
            "PRAGMA table_info(findings)")).fetchall()}
        for name, sql in {
            "verify_state": "ALTER TABLE findings ADD COLUMN verify_state TEXT NOT NULL DEFAULT 'unverified'",
            "verified_by": "ALTER TABLE findings ADD COLUMN verified_by INTEGER NOT NULL DEFAULT 0",
            "verify_note": "ALTER TABLE findings ADD COLUMN verify_note TEXT NOT NULL DEFAULT ''",
        }.items():
            if name not in fcols2:
                await self.db.execute(sql)
        kcols2 = {r["name"] for r in await (await self.db.execute(
            "PRAGMA table_info(knowledge)")).fetchall()}
        for name, sql in {
            "status": "ALTER TABLE knowledge ADD COLUMN status TEXT NOT NULL DEFAULT 'active'",
            "retract_reason": "ALTER TABLE knowledge ADD COLUMN retract_reason TEXT NOT NULL DEFAULT ''",
        }.items():
            if name not in kcols2:
                await self.db.execute(sql)
        # 规划输出的截断是可观测指标，不是靠 token 分布反推：
        # `finish_reason='length'` 说明被上限砍了（哪怕 JSON 还能解析出一两条，
        # 那几条以外的意图已经静默丢了）；空响应时它是唯一能区分
        # "模型空转"与"额度被思维链吃满"的证据。
        lcols = {r["name"] for r in await (await self.db.execute(
            "PRAGMA table_info(llm_records)")).fetchall()}
        for name, sql in {
            "finish_reason": "ALTER TABLE llm_records ADD COLUMN finish_reason TEXT NOT NULL DEFAULT ''",
            "max_tokens": "ALTER TABLE llm_records ADD COLUMN max_tokens INTEGER NOT NULL DEFAULT 0",
            # 成本归因：worker 真实子角色（verifier/chain_owner/...）；旧库幂等补列。
            "role_detail": "ALTER TABLE llm_records ADD COLUMN role_detail TEXT NOT NULL DEFAULT ''",
        }.items():
            if name not in lcols:
                await self.db.execute(sql)
        if "target" not in tcols:
            await self.db.execute(
                "ALTER TABLE tool_runs ADD COLUMN target TEXT NOT NULL DEFAULT ''")
        # 请求台账：请求签名落库，进程重启后仍能复用"这个请求打过没有"
        ecols = {r["name"] for r in await (await self.db.execute(
            "PRAGMA table_info(exchanges)")).fetchall()}
        for name, sql in {
            "request_sig": "ALTER TABLE exchanges ADD COLUMN request_sig TEXT NOT NULL DEFAULT ''",
            "intent_id": "ALTER TABLE exchanges ADD COLUMN intent_id INTEGER NOT NULL DEFAULT 0",
        }.items():
            if name not in ecols:
                await self.db.execute(sql)
        await self.db.execute(
            "CREATE INDEX IF NOT EXISTS idx_exchanges_sig"
            " ON exchanges(task_id, request_sig, id DESC)")
        # 因果链：模型调用也要能归到意图上（docs/81 A5）
        lcols = {r["name"] for r in await (await self.db.execute(
            "PRAGMA table_info(llm_records)")).fetchall()}
        if "intent_id" not in lcols:
            await self.db.execute(
                "ALTER TABLE llm_records ADD COLUMN intent_id INTEGER NOT NULL DEFAULT 0")
        await self.db.execute(
            "CREATE INDEX IF NOT EXISTS idx_llm_intent ON llm_records(task_id, intent_id)")
        # 发现的"可重放命令"：人工复验时直接复制粘贴，不用重跑整个任务
        fcols3 = {r["name"] for r in await (await self.db.execute(
            "PRAGMA table_info(findings)")).fetchall()}
        if "repro" not in fcols3:
            await self.db.execute(
                "ALTER TABLE findings ADD COLUMN repro TEXT NOT NULL DEFAULT ''")
        # docs/257 P1-5：三级验证（suspected / vulnerable / impact-proven）
        if "impact_state" not in fcols3:
            await self.db.execute(
                "ALTER TABLE findings ADD COLUMN impact_state TEXT NOT NULL DEFAULT 'suspected'")
            await self.db.execute(
                "UPDATE findings SET impact_state='vulnerable'"
                " WHERE verify_state='verified' AND impact_state='suspected'")
            fcols3 = set(fcols3) | {"impact_state"}
        # ARTEX-style proof strength: verified 不只是一个布尔值，还要记录
        # 证据强度、证明方式、逐字 quote 与反证，供报告/审计/复核使用。
        for _pcol, _psql in (
            ("proof_level", "ALTER TABLE findings ADD COLUMN proof_level INTEGER NOT NULL DEFAULT 0"),
            ("proof_basis", "ALTER TABLE findings ADD COLUMN proof_basis TEXT NOT NULL DEFAULT ''"),
            ("evidence_quotes", "ALTER TABLE findings ADD COLUMN evidence_quotes TEXT NOT NULL DEFAULT ''"),
            ("counterevidence", "ALTER TABLE findings ADD COLUMN counterevidence TEXT NOT NULL DEFAULT ''"),
        ):
            if _pcol not in fcols3:
                await self.db.execute(_psql)
                fcols3 = set(fcols3) | {_pcol}
        # docs/359 P0-2/P1-3 + docs/360 P0-1：finding 的独立 disposition 与结构化根因
        # 身份 / affected_endpoints。老库补列；旧 status 的映射在
        # normalize_finding_dispositions 中显式完成（fixed + candidate → candidate +
        # open；**不自动判为 not_reproduced**）。
        for _dcol, _dsql in (
            ("disposition", "ALTER TABLE findings ADD COLUMN disposition TEXT NOT NULL DEFAULT 'open'"),
            ("target", "ALTER TABLE findings ADD COLUMN target TEXT NOT NULL DEFAULT ''"),
            ("endpoint", "ALTER TABLE findings ADD COLUMN endpoint TEXT NOT NULL DEFAULT ''"),
            ("parameter", "ALTER TABLE findings ADD COLUMN parameter TEXT NOT NULL DEFAULT ''"),
            ("vulnclass", "ALTER TABLE findings ADD COLUMN vulnclass TEXT NOT NULL DEFAULT ''"),
            ("root_cause", "ALTER TABLE findings ADD COLUMN root_cause TEXT NOT NULL DEFAULT ''"),
            ("dedupe_key", "ALTER TABLE findings ADD COLUMN dedupe_key TEXT NOT NULL DEFAULT ''"),
            ("root_cause_key", "ALTER TABLE findings ADD COLUMN root_cause_key TEXT NOT NULL DEFAULT ''"),
            ("affected_endpoints", "ALTER TABLE findings ADD COLUMN affected_endpoints TEXT NOT NULL DEFAULT '[]'"),
        ):
            if _dcol not in fcols3:
                await self.db.execute(_dsql)
                fcols3 = set(fcols3) | {_dcol}
        # 经验曝光/采纳率：检索出去的条目有没有真的被用上（只用于排序与统计）
        await self.db.execute(
            "CREATE TABLE IF NOT EXISTS knowledge_exposure ("
            " id INTEGER PRIMARY KEY AUTOINCREMENT, knowledge_id INTEGER NOT NULL,"
            " task_id TEXT NOT NULL DEFAULT '', intent_id INTEGER NOT NULL DEFAULT 0,"
            " query TEXT NOT NULL DEFAULT '', adopted INTEGER NOT NULL DEFAULT 0,"
            " adopted_tool TEXT NOT NULL DEFAULT '', ts TEXT NOT NULL)")
        await self.db.execute(
            "CREATE INDEX IF NOT EXISTS idx_exposure_k"
            " ON knowledge_exposure(knowledge_id, adopted)")
        # 工具输出体量：每次工具调用回给模型的字符数。
        # 这是"上下文成本"的唯一硬数据 —— 工具吃多少 token 由它算，不靠猜。
        await self.db.execute(
            "CREATE TABLE IF NOT EXISTS tool_io ("
            " id INTEGER PRIMARY KEY AUTOINCREMENT, task_id TEXT NOT NULL,"
            " intent_id INTEGER NOT NULL DEFAULT 0, role TEXT NOT NULL DEFAULT 'worker',"
            " tool TEXT NOT NULL, out_chars INTEGER NOT NULL DEFAULT 0,"
            " out_lines INTEGER NOT NULL DEFAULT 0, ms INTEGER NOT NULL DEFAULT 0,"
            " spill INTEGER NOT NULL DEFAULT 0, ts TEXT NOT NULL)")
        await self.db.execute(
            "CREATE INDEX IF NOT EXISTS idx_tool_io ON tool_io(task_id, tool)")
        # 会话对象（docs/83 P1-2）：登录态 / 长连接 / 交互 shell 的元数据。
        # 活连接在进程内 registry（sessions.py），这里只存"有哪些会话、属于谁、干什么用"。
        await self.db.execute(
            "CREATE TABLE IF NOT EXISTS sessions ("
            " id INTEGER PRIMARY KEY AUTOINCREMENT, task_id TEXT NOT NULL,"
            " label TEXT NOT NULL DEFAULT '', kind TEXT NOT NULL DEFAULT 'http',"
            " target TEXT NOT NULL DEFAULT '', state TEXT NOT NULL DEFAULT 'open',"
            " data TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL,"
            " last_used_at TEXT NOT NULL DEFAULT '')")
        await self.db.execute(
            "CREATE INDEX IF NOT EXISTS idx_sessions ON sessions(task_id, state)")
        # docs/263：事件日志（DSH session-log 式的事实源；投影由它派生）
        await self.db.execute(
            "CREATE TABLE IF NOT EXISTS engagement_events ("
            " id INTEGER PRIMARY KEY AUTOINCREMENT, task_id TEXT NOT NULL,"
            " kind TEXT NOT NULL, actor TEXT NOT NULL DEFAULT 'system',"
            " payload TEXT NOT NULL DEFAULT '{}', ref TEXT NOT NULL DEFAULT '',"
            " created_at TEXT NOT NULL)")
        await self.db.execute(
            "CREATE INDEX IF NOT EXISTS idx_engagement_events_task"
            " ON engagement_events(task_id, id)")
        # 迁移台账：记录"这个库执行过哪些结构变更"（docs/81 A4）。
        # 老库没有版本信息，无法判断结构与代码是否一致；有了台账就能报出来。
        await self.db.execute(
            "CREATE TABLE IF NOT EXISTS flag_candidates ("
            " id INTEGER PRIMARY KEY AUTOINCREMENT,"
            " task_id TEXT NOT NULL,"
            " intent_id INTEGER DEFAULT 0,"
            " flag TEXT NOT NULL,"
            " source TEXT DEFAULT '',"
            " status TEXT DEFAULT 'pending',"
            " note TEXT DEFAULT '',"
            " created_at TEXT NOT NULL,"
            " UNIQUE(task_id, flag))")
        await self.db.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations ("
            " name TEXT PRIMARY KEY, applied_at TEXT NOT NULL)")
        with contextlib.suppress(Exception):
            await self.db.execute("CREATE INDEX IF NOT EXISTS idx_flag_cand_task"
                                  " ON flag_candidates(task_id, status)")
        applied = {r["name"] for r in await (await self.db.execute(
            "SELECT name FROM schema_migrations")).fetchall()}
        # 已有的列按名字推断"历史上跑过哪些迁移"（幂等，不重复插）。
        # 注意：要在所有 ALTER 之后再读一次列 —— 前面那些 fcols 是"改之前"的快照。
        _now: dict[str, set[str]] = {}
        for _t in ("findings", "knowledge", "assets", "tool_runs", "exchanges", "llm_records"):
            with contextlib.suppress(Exception):
                _now[_t] = {r["name"] for r in await self._fetchall(f"PRAGMA table_info({_t})")}
        fcols = _now.get("findings", fcols)
        kcols = _now.get("knowledge", kcols)
        acols = _now.get("assets", acols)
        tcols = _now.get("tool_runs", tcols)
        ecols = _now.get("exchanges", ecols)
        lcols = _now.get("llm_records", lcols)
        fcols3 = fcols
        known = [
            ("001_findings_traffic_refs", "traffic_refs" in fcols),
            ("002_knowledge_hits", "hits" in kcols),
            ("003_assets_verified", "verified" in acols),
            ("004_tool_runs_target", "target" in tcols),
            ("005_findings_verify", "verify_state" in fcols),
            ("006_knowledge_status", "status" in kcols),
            ("007_exchanges_request_sig", "request_sig" in ecols),
            ("008_findings_repro", "repro" in fcols3),
            ("009_llm_intent", "intent_id" in lcols),
            ("010_findings_impact", "impact_state" in fcols3),
        ]
        for name, present in known:
            if present and name not in applied:
                await self.db.execute(
                    "INSERT OR IGNORE INTO schema_migrations(name,applied_at) VALUES(?,?)",
                    (name, now()))
        from qsight.db import asset_graph
        await asset_graph.ensure_schema(self)
        # 历史库里可能存在 proof_level=0 / 无 evidence_quotes 却仍为 verified
        # （或仍带 vulnerable / impact-proven 影响状态）的 finding。启动时按
        # 统一证明门禁修复：降为 suspect，并撤销不可信的影响状态。幂等。
        await self.reconcile_proof_consistency()
        await self.db.execute(
            "INSERT OR IGNORE INTO schema_migrations(name,applied_at) VALUES(?,?)",
            ("011_findings_proof_consistency", now()))
        # docs/359 storage fix：证据事件流/投影从 settings 大 JSON 拆到独立 SQLite 表。
        # 启动时把老库里仍内联在 settings 的事件导入（保留原 hash 链），并把旧值
        # 改写为轻量 head/投影元数据；幂等。表 DDL 已由 schema.sql 建好。
        with contextlib.suppress(Exception):
            from qsight.core import evidence_event_store as _evs
            from qsight.core import evidence_events as _eev

            await _evs.ensure_schema(self)
            await _eev.migrate_from_settings(self)
        await self.db.execute(
            "INSERT OR IGNORE INTO schema_migrations(name,applied_at) VALUES(?,?)",
            ("012_evidence_events_sqlite", now()))

        # Chat v2 / Finding Sidecar（013）：老库补列。索引必须放在 ALTER 之后，
        # 否则 executescript 在旧表上建新列索引会先于迁移失败。
        async def _add_missing(table: str, adds: dict[str, str]) -> set[str]:
            cur = await self.db.execute(f"PRAGMA table_info({table})")
            present = {r["name"] for r in await cur.fetchall()}
            await cur.close()
            for name, sql in adds.items():
                if name not in present:
                    await self.db.execute(sql)
                    present.add(name)
            return present

        await _add_missing("chat_sessions", {
            "finding_id": "ALTER TABLE chat_sessions ADD COLUMN finding_id INTEGER NOT NULL DEFAULT 0",
            "mode": "ALTER TABLE chat_sessions ADD COLUMN mode TEXT NOT NULL DEFAULT 'chat'",
            "policy": "ALTER TABLE chat_sessions ADD COLUMN policy TEXT NOT NULL DEFAULT '{}'",
            "parent_session_id": "ALTER TABLE chat_sessions ADD COLUMN parent_session_id TEXT NOT NULL DEFAULT ''",
            "metadata": "ALTER TABLE chat_sessions ADD COLUMN metadata TEXT NOT NULL DEFAULT '{}'",
        })
        await _add_missing("chat_messages", {
            "run_id": "ALTER TABLE chat_messages ADD COLUMN run_id TEXT NOT NULL DEFAULT ''",
            "status": "ALTER TABLE chat_messages ADD COLUMN status TEXT NOT NULL DEFAULT 'done'",
            "citations": "ALTER TABLE chat_messages ADD COLUMN citations TEXT NOT NULL DEFAULT '[]'",
            "tool_events": "ALTER TABLE chat_messages ADD COLUMN tool_events TEXT NOT NULL DEFAULT '[]'",
            "prompt_tokens": "ALTER TABLE chat_messages ADD COLUMN prompt_tokens INTEGER NOT NULL DEFAULT 0",
            "completion_tokens": "ALTER TABLE chat_messages ADD COLUMN completion_tokens INTEGER NOT NULL DEFAULT 0",
            "error": "ALTER TABLE chat_messages ADD COLUMN error TEXT NOT NULL DEFAULT ''",
            "meta": "ALTER TABLE chat_messages ADD COLUMN meta TEXT NOT NULL DEFAULT '{}'",
        })
        await _add_missing("findings", {
            "parent_finding_id": "ALTER TABLE findings ADD COLUMN parent_finding_id INTEGER NOT NULL DEFAULT 0",
        })
        await self.db.execute(
            "CREATE INDEX IF NOT EXISTS idx_findings_parent"
            " ON findings(parent_finding_id, id)")
        await self.db.execute(
            "CREATE INDEX IF NOT EXISTS idx_chat_msg_run"
            " ON chat_messages(session_id, run_id)")
        await self.db.execute(
            "CREATE INDEX IF NOT EXISTS idx_chat_session_finding"
            " ON chat_sessions(finding_id, updated_at DESC)")
        await self.db.execute(
            "INSERT OR IGNORE INTO schema_migrations(name,applied_at) VALUES(?,?)",
            ("013_chat_v2_sidecar", now()))
        # 成本归因：按 role+role_detail 聚合的成本查询走这条索引；列已在上面补齐。
        await self.db.execute(
            "CREATE INDEX IF NOT EXISTS idx_llm_role_detail"
            " ON llm_records(task_id, role, role_detail)")
        await self.db.execute(
            "INSERT OR IGNORE INTO schema_migrations(name,applied_at) VALUES(?,?)",
            ("014_llm_role_detail", now()))
        # 时间格式统一：把老库里 SQLite datetime('now') 写出的无时区 UTC 字符串
        # 一次性规范成带 +00:00 的 ISO-8601，避免同一列空格/T 混排导致排序错位。
        # 只改写严格的 YYYY-MM-DD HH:MM:SS(.fff) 形态；幂等。
        with contextlib.suppress(Exception):
            from qsight.db.time_migration import normalize_legacy_timestamps

            await normalize_legacy_timestamps(self, commit=False)
        await self.db.commit()
    async def close(self) -> None:
        for conn in self._reads:
            with contextlib.suppress(Exception):
                await conn.close()
        self._reads.clear()
        if self._db:
            await self._db.close()
            self._db = None
    @property
    def db(self) -> aiosqlite.Connection:
        if self._db is None:
            raise RuntimeError("store not initialized")
        return self._db
    async def _exec(self, sql: str, args: Iterable[Any] = ()) -> None:
        async with self._write_lock:
            await self.db.execute(sql, tuple(args))
            await self.db.commit()
    async def _fetchone(self, sql: str, args: Iterable[Any] = ()) -> sqlite3.Row | None:
        conn = self._db
        if not self._write_lock.inside and self._reads:
            self._read_i = (self._read_i + 1) % len(self._reads)
            conn = self._reads[self._read_i]
        cur = await conn.execute(sql, tuple(args))
        row = await cur.fetchone()
        await cur.close()
        return row
    async def _fetchall(self, sql: str, args: Iterable[Any] = ()) -> list[sqlite3.Row]:
        conn = self._db
        if not self._write_lock.inside and self._reads:
            self._read_i = (self._read_i + 1) % len(self._reads)
            conn = self._reads[self._read_i]
        cur = await conn.execute(sql, tuple(args))
        rows = await cur.fetchall()
        await cur.close()
        return list(rows)
    async def schema_state(self) -> dict:
        """当前库的结构版本（供 /api/health 与排查用）：已应用几个迁移、最后一步是什么。"""
        rows = await self._fetchall(
            "SELECT name, applied_at FROM schema_migrations ORDER BY name")
        st = getattr(self, "settings", None)
        fields = len(getattr(st, "model_fields", {}) or {}) if st is not None else 0
        return {"applied": [dict(r) for r in rows], "count": len(rows),
                "settings_fields": fields}
