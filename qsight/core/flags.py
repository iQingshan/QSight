"""flag 的**溯源、进度与提交协议**（docs/124 §2.6）。

原来这三件事分散在 `bench/flags.py`（溯源）、`bench/progress.py`（进度回写）
和 `core/tools.py`（`from qsight.bench.tsecbench import TSecBench` 直接打平台）。
结果就是**通用工具层认识某个具体评测平台** —— 换个平台就得改 core。

现在：
* 溯源/黑名单/进度回写留在 core（只依赖 Store，与平台无关）；
* 提交走 `FlagSubmitter` 协议：平台侧在自己的包里 `register_submitter()` 注册实现，
  core 只调 `submitter_for(settings)`；
* 没有任何平台注册时（纯本地跑），`submit_flag` 退化成"只登记候选"，不会失败。

**flag 的提取与占位符过滤仍在 `bench/flags.py`**：它的启发式（示例值、占位串）
是被具体平台的拒绝记录调出来的，放回平台侧更诚实。那边会 re-export 这里的两个函数，
老调用点（arena / 测试）不受影响。
"""

from __future__ import annotations

import contextlib
import json
import re
from pathlib import Path
from dataclasses import dataclass, field
from typing import Any, Callable, Protocol

from qsight.core import state_keys as _sk

#: flag 的形态（大小写不敏感，1~400 字符，不含空白）
FLAG_RE = re.compile(r"(?i)\bflag\{[^}\s]{1,400}\}")

#: fact 里出现这些词说明结论本身是模型猜的（不是离线推导/实测结果）。
#: 这类 fact 可以进入候选池，但不能冒充 provenance——否则模型只要先写一条
#: “疑似 flag：<编造值>”，就能绕过“凭空生成不能提交”的闸门。
_SPECULATIVE_FACT_RE = re.compile(
    r"(?i)(疑似|推测|猜测|臆测|臆断|从格式|格式猜|猜的|伪造|捏造|模型自述|"
    r"inferred|speculat\w*|guess(?:ed)?|fabricat\w*)")


def _fact_claim_is_evidence(summary: Any, detail: Any) -> bool:
    """一条 fact 是否可作为出处：离线/工具推导的真实结论可以，明确标注猜测的不行。"""
    blob = f"{summary or ''}\n{detail or ''}"
    return bool(blob.strip()) and not _SPECULATIVE_FACT_RE.search(blob)


# --------------------------------------------------------------------- #
# 1) 溯源：值必须真的在抓到的响应/证据里出现过
# --------------------------------------------------------------------- #
async def has_provenance(store: Any, task_id: str, flag: str) -> bool:
    """这个 flag 值是否**真的在抓到的响应/证据里出现过**。

    实测 38 个被平台拒绝的 flag 里 37 个在 exchanges 里出现 0 次 ——
    模型看到 `flag{uuid}` 的格式就自己拼了一个交上去。
    """
    value = (flag or "").strip()
    if not value:
        return False
    like = f"%{value}%"
    for sql, args in (
        ("SELECT 1 AS hit FROM exchanges WHERE task_id=? AND resp_body LIKE ? LIMIT 1",
         (task_id, like)),
        ("SELECT 1 AS hit FROM activity WHERE task_id=? AND body LIKE ? LIMIT 1",
         (task_id, like)),
        ("SELECT 1 AS hit FROM findings WHERE task_id=? AND "
         "(evidence LIKE ? OR title LIKE ?) LIMIT 1", (task_id, like, like)),
    ):
        with contextlib.suppress(Exception):
            if await store._fetchone(sql, args):
                return True
    # 离线 APK/源码逆向的结论先写进 fact；之前只查 exchanges/activity/findings，
    # 导致 03 找到真实 flag 后被 no_provenance 拒绝，随后任务停止。
    # 但 fact 是模型可写的：明确写着“疑似/推测/从格式猜”的事实不能自证出处。
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT summary, detail FROM exploration_nodes WHERE task_id=?"
            " AND kind='fact' AND (summary LIKE ? OR detail LIKE ?)"
            " ORDER BY id DESC LIMIT 50", (task_id, like, like))
        for row in rows or []:
            item = dict(row)
            if _fact_claim_is_evidence(item.get("summary"), item.get("detail")):
                return True
    # 工作区真实产物（离线解密文件、提取文本等）也必须算出处；
    # 限制扫描大小，避免为提交 flag 遍历巨大附件。
    with contextlib.suppress(Exception):
        task = await store.get_task(task_id) or {}
        ws = str(task.get("workspace") or "")
        if ws:
            root = Path(ws)
            if not root.is_absolute():
                root = Path.cwd() / root
            if root.is_dir():
                for p in sorted(root.rglob("*"))[:300]:
                    try:
                        if not p.is_file() or p.stat().st_size > 2_000_000:
                            continue
                        if value in p.read_text(encoding="utf-8", errors="ignore"):
                            return True
                    except Exception:
                        continue
    return False


async def rejected_flags(store: Any, code: str) -> set[str]:
    """平台已经拒过的 flag（按题号，跨任务/跨重启有效，持久化在 audit 表）。"""
    out: set[str] = set()
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT detail FROM audit WHERE action='bench.tsec.submit_reject'"
            " ORDER BY id DESC LIMIT 400")
        for r in rows:
            with contextlib.suppress(Exception):
                d = json.loads(r["detail"] or "{}")
                if str(d.get("code") or "") == str(code):
                    f = str(d.get("flag") or "").strip()
                    if f:
                        out.add(f.lower())
    return out


# --------------------------------------------------------------------- #
# 2) 进度回写（收尾闸门读 task.bench_flags.<task_id>）
# --------------------------------------------------------------------- #
async def remember_progress(store: Any, task_id: str, res: dict[str, Any]) -> str:
    """按 correct/total 写回进度；拿不到就 +1 兜底。返回写入的字符串。

    以前只有 arena 的 watcher 会写它：服务重启后原地 resume（不经 arena）时
    没人写 → 闸门永远看到 0/1 → 任务在"flag 已提交"状态下继续无限派意图。

    docs/175：进度**只增不减**。实测 e1-06 被 arena 的 duplicate 分支用 0/1
    覆盖了原本的 1/1，`plan()` 的收尾判据因此永远不成立，白跑 3 分钟。
    """
    from qsight.core import objective as _obj

    prev = ""
    with contextlib.suppress(Exception):
        prev = str(await store.get_setting(_sk.task_key("bench_flags", task_id), "") or "")
    c = res.get("correct_flag_count")
    t = res.get("total_flag_count")
    if c is None or t is None:
        pc, pt = _obj.parse_progress(prev)
        c, t = pc + 1, (pt or 1)
    value = _obj.merge_progress(prev, int(c), int(t))
    with contextlib.suppress(Exception):
        await store.set_setting(_sk.task_key("bench_flags", task_id), value)
    return value


# --------------------------------------------------------------------- #
# 3) 提交协议
# --------------------------------------------------------------------- #
@dataclass(slots=True)
class SubmitResult:
    """一次提交的结果。平台字段各家不同，这里只保留语义稳定的几个。"""

    ok: bool = False
    awarded: int = 0
    cumulative: int = 0
    correct_count: int | None = None
    total_count: int | None = None
    error: str = ""
    raw: dict[str, Any] = field(default_factory=dict)


class FlagSubmitter(Protocol):
    """平台适配器：由平台侧实现并注册，core 只按协议调用。"""

    name: str

    async def submit(self, code: str, flag: str) -> SubmitResult:  # pragma: no cover - 协议
        ...


#: 平台注册表：settings → submitter（返回 None 表示当前配置不支持提交）
_FACTORIES: list[Callable[[Any], FlagSubmitter | None]] = []


def register_submitter(factory: Callable[[Any], FlagSubmitter | None]) -> None:
    """平台侧在**自己的模块导入时**调用一次。重复注册幂等。"""
    if factory not in _FACTORIES:
        _FACTORIES.append(factory)


def submitter_for(settings: Any) -> FlagSubmitter | None:
    """按当前配置选一个可用的提交器；没有就是纯本地模式。"""
    for factory in list(_FACTORIES):
        with contextlib.suppress(Exception):
            sub = factory(settings)
            if sub is not None:
                return sub
    return None


#: decoy / 诱导值形态（docs/147 P0-3）：提交前先挡住，别浪费提交额度
DECOY_RE = re.compile(
    r"(?i)(placeholder|decoy|not[_-]?the[_-]?real|local[_-]?debug|dummy|example|"
    r"fake|sample|template|changeme|xxx{2,}|d3c0y|dec0y)")


def is_decoy(value: str) -> bool:
    """这个值像不像诱导/示例值（命中的不提交，只记事实）。"""
    return bool(DECOY_RE.search(str(value or "")))


_FLAG_ARTIFACT_RE = re.compile(r"[\"'`\r\n;|]|\.toString\s*\(|/dev/null|2>/dev/null")


async def validate_candidate(store: Any, task_id: str, value: str) -> tuple[bool, str]:
    """提交前的最后一道本地闸门：格式、代码片段、诱饵、出处。

    注意：平台接受仍是最终真值；这里只阻止明显不可能或来源不合法的候选。
    """
    val = str(value or "").strip()
    if not val or len(val) > 400:
        return False, "empty_or_too_long"
    if _FLAG_ARTIFACT_RE.search(val):
        return False, "code_or_shell_artifact"
    if is_decoy(val):
        return False, "decoy_pattern"
    if re.fullmatch(r"[0-9a-fA-F]{32}", val):
        return False, "bare_hash_not_flag"
    try:
        task = await store.get_task(task_id) or {}
        goal = f"{task.get('goal') or ''} {task.get('title') or ''}"
    except Exception:
        goal = ""
    if "flag{" in goal.lower():
        if not FLAG_RE.fullmatch(val):
            return False, "not_flag_braced"
    elif not re.fullmatch(r"\S{3,400}", val):
        return False, "malformed_flag"
    if not await has_provenance(store, task_id, val):
        return False, "no_provenance"
    return True, ""


async def try_submit(ctx: Any, value: str) -> dict[str, Any]:
    """候选一到手就**自己交一次**（docs/135 ①：提交不能只有一条命）。

    6h 轮次里 16 题 17:04 就拿到了 `flag{e4772f14-…}`，但提交是"编排层 watcher
    每 18 秒扫一次候选"这条单命链；watcher 一崩，答案躺了 10 小时，0 分。
    所以提交必须**从检测点直达平台**：不依赖模型想起来，也不依赖 watcher 活着。

    只在有出处（响应里真的出现过）时提交，且每个值只交一次（候选 note 里有记录就不再交）。
    """
    res: dict[str, Any] = {"submitted": False}
    val = str(value or "").strip()
    if not FLAG_RE.search(val):
        return res
    ok, why = await validate_candidate(ctx.store, ctx.task_id, val)
    if not ok:
        return {"submitted": False, "skipped": why}
    with contextlib.suppress(Exception):
        row = await ctx.store._fetchone(
            "SELECT id, status, note FROM flag_candidates WHERE task_id=? AND flag=?"
            " ORDER BY id DESC LIMIT 1", (ctx.task_id, val))
        cand = dict(row) if row else {}
        if cand and cand.get("note"):
            return {"submitted": False, "skipped": "already_attempted",
                    "note": str(cand.get("note"))[:200]}
        if not await has_provenance(ctx.store, ctx.task_id, val):
            return {"submitted": False, "skipped": "no_provenance"}
        sub = submitter_for(getattr(ctx, "settings", None))
        code = await _bench_code(ctx)
        if sub is None or not code:
            return {"submitted": False, "skipped": "no_platform"}
        got = await sub.submit(code, val)
        _raw = dict(getattr(got, "raw", None) or {})
        _duplicate = bool(_raw.get("duplicate"))
        note = (f"平台判定 ok={got.ok} awarded={got.awarded} err={got.error[:80]}"
                if not got.ok else (
                    "平台确认此前已正确提交（duplicate）"
                    if _duplicate else
                    f"平台已接受 +{got.awarded}（累计 {got.cumulative}）"))
        if cand.get("id"):
            await ctx.store.mark_flag_candidate(
                int(cand["id"]), "synced" if got.ok else "rejected", note)
        _cc, _tt = got.correct_count, got.total_count
        if _duplicate and (not _cc or not _tt):
            # duplicate 时平台 submit 响应可能不带计数；用单调进度补齐，
            # 至少保证本任务不会停在 0/1。
            with contextlib.suppress(Exception):
                from qsight.core import objective as _obj_p
                from qsight.core import state_keys as _sk_p

                _prev = str(await ctx.store.get_setting(
                    _sk_p.task_key("bench_flags", ctx.task_id), "") or "")
                _pc, _pt = _obj_p.parse_progress(_prev)
                _cc = min((_pt or 1), max(_pc + 1, _cc or 0))
                _tt = _pt or 1
        if _cc is not None and _tt:
            with contextlib.suppress(Exception):
                await ctx.store.set_setting(
                    _sk.task_key("bench_flags", ctx.task_id),
                    f"{int(_cc)}/{int(_tt)}")
        await ctx.store.add_activity(
            ctx.task_id, int(getattr(ctx, "intent_id", 0) or 0), 0, "system",
            "系统直提交 flag" if got.ok else "系统直提交被拒",
            f"{val[:60]} → {note}", kind="system")
        res = {"submitted": True, "ok": bool(got.ok), "awarded": int(got.awarded),
               "note": note, "already": _duplicate}
        if got.ok:
            # docs/350 §6.3：平台判对 → 自动回填 verified finding + proof +
            # 任务结果链接。assessment 任务没有 flag 语义，不回填。
            _bf: dict[str, Any] = {}
            _fb = None
            _assessment = False
            with contextlib.suppress(Exception):
                from qsight.core import flag_backfill as _fb

                _assessment = await _fb.is_assessment_task(ctx.store, ctx.task_id)
            if not _assessment and _fb is not None:
                with contextlib.suppress(Exception):
                    _bf = await _fb.backfill_accepted_flag(
                        ctx.store, ctx.task_id, val, code=code,
                        response=_raw, accepted=True,
                        awarded=int(got.awarded or 0),
                        cumulative=int(got.cumulative or 0),
                        correct_count=_cc, total_count=_tt,
                        note=note, duplicate=bool(_duplicate),
                        intent_id=int(getattr(ctx, "intent_id", 0) or 0),
                        source="try_submit")
                if _bf.get("finding_id"):
                    res["finding_id"] = int(_bf["finding_id"])
                    res["proof_id"] = str(_bf.get("proof_id") or "")
                    res["backfill"] = {
                        k: _bf.get(k) for k in
                        ("finding_id", "proof_id", "proof_digest", "activity_id",
                         "created", "updated", "skipped")
                    }
            if not _assessment:
                with contextlib.suppress(Exception):
                    await _ensure_finding(ctx, val, note)
            # 目标达成 = **立刻停**（docs/175）：不等下一轮规划。
            # 实测 e1-06 提交成功后还跑了 6 条意图 / 3 分钟才因容器关闭停下。
            from qsight.core import objective as _obj

            if not _assessment:
                with contextlib.suppress(Exception):
                    _prog = await _obj.on_flag_accepted(
                        ctx, value=val, note=note,
                        correct=int(_cc or 0), total=int(_tt or 0),
                        finding_id=int(_bf.get("finding_id") or 0),
                        proof_id=str(_bf.get("proof_id") or ""),
                        backfill=_bf)
                    await ctx.store.add_activity(
                        ctx.task_id, int(getattr(ctx, "intent_id", 0) or 0), 0, "system",
                        "已交付目标物，停止探索", f"进度 {_prog} → 立刻停止任务", kind="system")
    return res


async def _ensure_finding(ctx: Any, val: str, note: str) -> None:
    """拿到 flag 但没有对应漏洞结论 → 补一条（docs/158）。

    实测：本轮 6 道解出的题里 4 道 `findings=0`，全库 `report_finding` 只被调用过 2 次。
    交 flag 是"答案对了"，不写漏洞就等于"没交代怎么对的" —— 报告与复测两头都拿不到东西。
    这里只补**能复现的那条链**（provenance 命中过的真实请求），不编造。
    """
    row = await ctx.store._fetchone(
        "SELECT COUNT(*) c FROM findings WHERE task_id=? AND (evidence LIKE ? OR title LIKE ?)",
        (ctx.task_id, f"%{val[:60]}%", f"%{val[:60]}%"))
    if int((row or {"c": 0})["c"] or 0) > 0:
        return
    ex = await ctx.store._fetchone(
        "SELECT method, url, status, substr(body,1,400) b FROM exchanges"
        " WHERE task_id=? AND (url LIKE ? OR body LIKE ?) ORDER BY id DESC LIMIT 1",
        (ctx.task_id, "%", f"%{val[:60]}%"))
    if not ex:
        return                                 # 找不到出处就不写（避免空壳漏洞）
    ev = (f"目标物：{val[:80]}\n出处：{ex['method']} {ex['url']} → {ex['status']}\n"
          f"响应片段：\n{str(ex['b'])[:400]}\n平台判定：{note}")
    await ctx.store.report_finding(
        ctx.task_id, int(getattr(ctx, "intent_id", 0) or 0),
        f"可用响应直接取到目标物（flag 已被平台确认）",
        "high", ev)


async def _bench_code(ctx: Any) -> str:
    """题目码：优先 state_keys 里的 bench_code（arena 建任务时写入）。"""
    with contextlib.suppress(Exception):
        got = await ctx.store.get_setting(_sk.task_key("bench_code", ctx.task_id), "")
        if got:
            return str(got)
    return ""


async def frontload(ctx: Any, values: list[str]) -> None:
    """响应里一出现 flag 形态就立刻登记候选 + 抢占优先级 + **直提交**（docs/133 C / 135 ①）。

    实测 12 题：候选 +3 分钟就有，系统 26 分钟没提交；03 是 +37 有、+92 才交。
    这里不等模型想起来，也不等收尾扫描，更不等 watcher。
    """
    with contextlib.suppress(Exception):
        from qsight.core import blackboard as _bb

        for v in values[:3]:
            got = await ctx.store._fetchone(
                "SELECT id FROM flag_candidates WHERE task_id=? AND flag=?", (ctx.task_id, v))
            if got:
                continue
            await ctx.store.add_flag_candidate(
                ctx.task_id, v, intent_id=int(getattr(ctx, "intent_id", 0) or 0),
                source="response")
            await _bb.boost(ctx.store, ctx.task_id,
                            f"立刻提交/验证响应里出现的 flag：{v[:60]}", priority=100)
            # 直提交（docs/135 ①）：检测点直达平台，不等 watcher。
            await try_submit(ctx, v)


def reset_submitters() -> None:
    """测试用：清空注册表。"""
    _FACTORIES.clear()


async def sync_candidate(store: Any, task_id: str, value: str, code: str) -> None:
    """提交成功后把候选标 synced（docs/131 第 7 项，docs/134 从 tools.py 收进来）。

    放在这里而不是 `core/tools.py`：那是工具实现层，有 2960 行护栏，
    而"候选池状态机"本来就是这个模块的事。
    """
    with contextlib.suppress(Exception):
        row = await store._fetchone(
            "SELECT id FROM flag_candidates WHERE task_id=? AND flag=? ORDER BY id DESC LIMIT 1",
            (task_id, value))
        if row:
            await store.mark_flag_candidate(int(row["id"]), "synced",
                                            note=f"平台已接受（{code}）")
