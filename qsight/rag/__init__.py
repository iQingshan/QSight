"""RAG：经验库（FTS5 关键词 + 轻量向量召回）。

v0.4 的向量是**确定性哈希嵌入**（无外部模型、离线可用），只用于“相似经验”粗排；
接入真实 embedding 时替换 ``embed()`` 即可，存储与检索接口不变（预留 sqlite-vec）。

治理（docs/365）：写入/召回可选择经过 ``core.memory_governance`` 的
``rag_verified_only`` 闸门（默认关闭，行为不变）；证据与撤回状态记录在独立治理表，
不改变 ``knowledge`` 既有表结构。
"""

from __future__ import annotations

import contextlib
import hashlib
import logging
import math
import struct
from typing import Any

DIM = 256

logger = logging.getLogger(__name__)


def embed(text: str) -> bytes:
    """特征哈希：token -> 维度，L2 归一化后打包为 float32。"""
    vec = [0.0] * DIM
    tokens = [t for t in _tokens(text) if t]
    for tok in tokens:
        h = int.from_bytes(hashlib.blake2b(tok.encode("utf-8"), digest_size=8).digest(), "big")
        idx = h % DIM
        sign = 1.0 if (h >> 63) & 1 else -1.0
        vec[idx] += sign
    norm = math.sqrt(sum(v * v for v in vec)) or 1.0
    return struct.pack(f"<{DIM}f", *(v / norm for v in vec))


def _tokens(text: str) -> list[str]:
    out, buf = [], []
    for ch in (text or "").lower():
        if ch.isalnum():
            buf.append(ch)
        else:
            if buf:
                out.append("".join(buf))
                buf = []
    if buf:
        out.append("".join(buf))
    # 中文按二元组补充
    zh = [c for c in (text or "") if "\u4e00" <= c <= "\u9fff"]
    out.extend("".join(zh[i:i + 2]) for i in range(max(0, len(zh) - 1)))
    return out


def _unpack(vec: bytes) -> tuple[float, ...]:
    """float32 bytes → 向量元组（pgvector 字面量构造用）。"""
    return struct.unpack(f"<{DIM}f", vec)


def cosine(a: bytes, b: bytes) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    va = struct.unpack(f"<{DIM}f", a)
    vb = struct.unpack(f"<{DIM}f", b)
    return sum(x * y for x, y in zip(va, vb))


async def search(store: Any, query: str, k: int = 5, *, use_vector: bool = True,
                 verified_only: bool | None = None) -> list[dict]:
    """召回经验：优先 pgvector 语义检索，不可用时回退 FTS5 + 哈希向量。

    ``verified_only`` 默认读取 ``rag_verified_only`` 配置；开启时只召回当前仍
    有 verified / proof-backed / impact-proven 证据支撑的 active 记忆。
    """
    # 1) 语义后端（可选）：按向量召回候选 id，再回 SQLite 取全文
    settings = getattr(store, "settings", None)
    if settings is not None:
        from qsight.rag import pgvector

        index = pgvector.get_index(settings)
        if index is not None:
            hits = await index.query(query, k=max(k * 3, k))
            if hits:
                ids = [h["knowledge_id"] for h in hits]
                marks = ",".join("?" for _ in ids)
                rows = await store._fetchall(
                    f"SELECT id, kind, title, body, tags, task_id, created_at, hits"
                    f" FROM knowledge WHERE id IN ({marks})", tuple(ids))
                sim = {h["knowledge_id"]: h["sim"] for h in hits}
                out = []
                for r in rows:
                    d = dict(r)
                    d["sim"] = sim.get(int(r["id"]), 0.0)
                    out.append(d)
                out.sort(key=lambda r: -r["sim"])
                if out:
                    from qsight.core import memory_governance as _mg

                    out = await _mg.filter_knowledge_rows(
                        store, out, verified_only=verified_only)
                if out:
                    return out[:k]

    # 2) 本地后端：全库向量 + 词面重叠。
    #    为什么不再以 FTS 为主：FTS5 对中文整句几乎必然空结果（没有空格分词），
    #    实测所有中文查询都召回 0 条 —— 知识库"看起来有 128 条，实际一条都取不到"。
    rows = await store.knowledge_vectors()
    if rows:
        from qsight.core import memory_governance as _mg

        rows = await _mg.filter_knowledge_rows(store, rows, verified_only=verified_only)
    if not rows:
        return []
    qv = embed(query) if use_vector else b""
    terms = {t for t in _tokens(query) if len(t) > 1}
    # 采纳率只做"排序微调"：曝光样本 ≥3 时按 (0.8 + 0.4*rate) 缩放分数。
    # 没有样本 = 中性（1.0），所以新经验不会被压死，老经验也不会永远霸榜。
    adoption: dict[int, dict] = {}
    with contextlib.suppress(Exception):
        adoption = await store.knowledge_adoption()

    def _adopt_factor(kid: int) -> float:
        a = adoption.get(int(kid)) or {}
        exp = int(a.get("exposures") or 0)
        if exp < 3:
            return 1.0
        return 0.8 + 0.4 * (int(a.get("adopted") or 0) / exp)

    scored: list[tuple[float, dict]] = []
    for r in rows:
        if str(r.get("status") or "active") != "active":
            continue                      # 已撤回的经验不再参与召回
        text = f"{r.get('title') or ''} {r.get('body') or ''}".lower()
        lex = (sum(1 for t in terms if t in text) / len(terms)) if terms else 0.0
        sim = cosine(qv, r["embedding"]) if (use_vector and r.get("embedding")) else 0.0
        score = (0.65 * sim + 0.35 * lex) * _adopt_factor(int(r["id"]))
        if score <= 0:
            continue
        d = {k: r.get(k) for k in ("id", "kind", "title", "body", "tags", "task_id", "hits")}
        d.update({"sim": round(sim, 4), "score": round(score, 4)})
        scored.append((score, d))
    scored.sort(key=lambda x: -x[0])
    # 同一条历史经验别重复召回（同一道题跑过多次会有多条 task_summary）
    out: list[dict] = []
    seen_task: set[str] = set()
    per_kind: dict[str, int] = {}
    for _, d in scored:
        tid = str(d.get("task_id") or "")
        kind = str(d.get("kind") or "")
        if tid and tid in seen_task:
            continue
        if per_kind.get(kind, 0) >= 2:
            continue
        seen_task.add(tid)
        per_kind[kind] = per_kind.get(kind, 0) + 1
        out.append(d)
        if len(out) >= k:
            break
    if out:
        with contextlib.suppress(Exception):
            await store.bump_knowledge_hits([int(d["id"]) for d in out])
    return out


async def ingest(store: Any, *, title: str, body: str, kind: str = "experience",
                 tags: list[str] | None = None, task_id: str = "",
                 verified_only: bool | None = None, source: str = "") -> int:
    """写入一条经验/打法；返回 knowledge id（被 verified-only 闸门拦下时返回 0）。

    ``rag_verified_only`` 关闭（默认）时与原实现完全一致；开启时只有来源任务带
    verified / proof-backed / impact-proven 证据的写入会被接受。
    """
    from qsight.core import memory_governance as _mg

    try:
        decision = await _mg.authorize_write(
            store, task_id=task_id, kind=kind, source=source or "rag.ingest",
            verified_only=verified_only)
    except Exception as exc:  # never break legacy writes when the gate is off
        fail_closed = False
        with contextlib.suppress(Exception):
            fail_closed = _mg.resolve_verified_only(explicit=verified_only, store=store)
        if fail_closed:
            logger.warning("rag.ingest blocked: governance unavailable (%s)", exc)
            return 0
        decision = {"allowed": True, "gated": False, "verified_only": False,
                    "task_id": task_id, "kind": kind, "source": source or "rag.ingest",
                    "evidence": None, "evidence_state": "unverified",
                    "evidence_refs": [], "reason": "governance_unavailable"}
    if not decision.get("allowed"):
        return 0
    kid = await store.add_knowledge(title=title, body=body, kind=kind, tags=tags or [],
                                    task_id=task_id, embedding=embed(f"{title}\n{body}"),
                                    source=source or "rag.ingest", governed=True)
    with contextlib.suppress(Exception):
        await _mg.record_knowledge_provenance(
            store, int(kid or 0), task_id=task_id, kind=kind, title=title,
            decision=decision, source=source or "rag.ingest")
    return kid


async def ingest_task_summary(store: Any, task_id: str, *, status: str, facts: int,
                              findings: int, tools: list[str], suggestions: list[str],
                              verified_only: bool | None = None) -> int:
    """任务结束自动沉淀一条经验（供后续任务召回）。"""
    task = await store.get_task(task_id)
    title = f"[{status}] {task['goal'][:60]}"
    body = "\n".join([
        f"目标：{task['goal']}",
        f"范围：{', '.join(task['scope'])}",
        f"结果：状态 {status}，事实 {facts}，漏洞 {findings}，轮次 {task['rounds']}",
        f"常用工具：{', '.join(tools[:8]) or '—'}",
        f"复盘建议：{', '.join(suggestions) or '—'}",
    ])
    return await ingest(store, title=title, body=body, kind="task_summary",
                        tags=[status, *tools[:4]], task_id=task_id,
                        verified_only=verified_only, source="rag.ingest_task_summary")


def should_ingest(*, facts: int, findings: int, status: str) -> tuple[bool, str]:
    """入库闸门：只沉淀“有信息量”的任务，避免知识库被流水账淹没。

    规则（可测试、可调）：
    * 有漏洞 → 一定入库；
    * 事实 ≥ 2 → 入库（说明真的探到了东西）；
    * 其余（0–1 条事实、无漏洞）→ 不入库，只留日志。
    """
    if findings > 0:
        return True, "has_findings"
    if facts >= 2:
        return True, "enough_facts"
    return False, "low_signal"


async def already_learned(store: Any, task_id: str) -> bool:
    rows = await store.list_knowledge(limit=500)
    return any(r.get("task_id") == task_id for r in rows)


async def is_duplicate(store: Any, *, title: str, body: str, threshold: float = 0.93) -> bool:
    """与已有经验做向量相似度去重：>= threshold 视为重复，不再入库。"""
    import struct as _struct
    vecs = await store.knowledge_vectors()
    if not vecs:
        return False
    qv = embed(f"{title}\n{body}")
    for v in vecs:
        if v.get("embedding") and cosine(qv, v["embedding"]) >= threshold:
            return True
    return False
