"""pgvector 语义检索（可选后端）。

定位：**混合模式**——业务数据仍在 SQLite（或未来整体迁移到 PG），
向量单独放 Postgres+pgvector 做 ANN 检索，按 knowledge.id 对齐。

设计要点：
* 未安装 `asyncpg` 或未配置 `QS_PGVECTOR_DSN` 时 `enabled()=False`，
  `rag.search()` 自动回退到 SQLite FTS5 + 哈希向量（离线也能用）；
* 写入是 best-effort：SQLite 落库成功就算成功，向量失败只记日志，
  下次 `reindex()` 可补齐；
* 维度与 `rag.embed()` 对齐（256），换真 embedding 时两边一起改。

建表（一次性）：

    CREATE EXTENSION IF NOT EXISTS vector;
    CREATE TABLE IF NOT EXISTS knowledge_vec (
        knowledge_id BIGINT PRIMARY KEY,
        embedding    vector(256) NOT NULL,
        updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    CREATE INDEX IF NOT EXISTS idx_knowledge_vec ON knowledge_vec
        USING hnsw (embedding vector_cosine_ops);
"""

from __future__ import annotations

import logging
from typing import Any

from qsight.rag import DIM, embed

log = logging.getLogger("qsight.rag.pgvector")

SCHEMA = (
    "CREATE EXTENSION IF NOT EXISTS vector",
    "CREATE TABLE IF NOT EXISTS knowledge_vec ("
    " knowledge_id BIGINT PRIMARY KEY,"
    " embedding vector(%d) NOT NULL,"
    " updated_at TIMESTAMPTZ NOT NULL DEFAULT now())" % DIM,
    "CREATE INDEX IF NOT EXISTS idx_knowledge_vec ON knowledge_vec"
    " USING hnsw (embedding vector_cosine_ops)",
)


def _dsn(settings: Any) -> str:
    return str(getattr(settings, "pgvector_dsn", "") or "")


def available() -> bool:
    try:
        import asyncpg  # noqa: F401
        return True
    except Exception:
        return False


def enabled(settings: Any) -> bool:
    return bool(_dsn(settings)) and available()


def _vec_literal(vec: bytes) -> str:
    """float32 打包的 bytes → pgvector 字面量 '[0.1,0.2,...]'。"""
    from qsight.rag import _unpack

    return "[" + ",".join(f"{v:.6f}" for v in _unpack(vec)) + "]"


class PgVectorIndex:
    """极小的 pgvector 客户端：upsert / 查询 / 重建索引。"""

    def __init__(self, settings: Any) -> None:
        self.settings = settings
        self.dsn = _dsn(settings)
        self._pool: Any = None

    async def pool(self) -> Any:
        if self._pool is None:
            import asyncpg

            self._pool = await asyncpg.create_pool(self.dsn, min_size=1, max_size=4)
        return self._pool

    async def ensure_schema(self) -> None:
        pool = await self.pool()
        async with pool.acquire() as conn:
            for stmt in SCHEMA:
                await conn.execute(stmt)

    async def upsert(self, knowledge_id: int, vec: bytes | None = None,
                     text: str = "") -> bool:
        try:
            v = vec or embed(text)
            pool = await self.pool()
            async with pool.acquire() as conn:
                await conn.execute(
                    "INSERT INTO knowledge_vec(knowledge_id, embedding) VALUES($1,$2::vector)"
                    " ON CONFLICT (knowledge_id) DO UPDATE SET embedding=EXCLUDED.embedding,"
                    " updated_at=now()", int(knowledge_id), _vec_literal(v))
            return True
        except Exception as exc:
            log.warning("pgvector upsert 失败（不影响主流程）：%s", exc)
            return False

    async def query(self, text: str, *, k: int = 8) -> list[dict]:
        """返回 [{knowledge_id, sim}]，按余弦相似度降序。"""
        try:
            v = embed(text)
            pool = await self.pool()
            async with pool.acquire() as conn:
                rows = await conn.fetch(
                    "SELECT knowledge_id, 1 - (embedding <=> $1::vector) AS sim"
                    " FROM knowledge_vec ORDER BY embedding <=> $1::vector LIMIT $2",
                    _vec_literal(v), max(1, k))
            return [{"knowledge_id": int(r["knowledge_id"]), "sim": float(r["sim"])} for r in rows]
        except Exception as exc:
            log.warning("pgvector 查询失败，回退 SQLite 检索：%s", exc)
            return []

    async def reindex(self, store: Any, *, limit: int = 2000) -> dict:
        rows = await store._fetchall(
            "SELECT id, title, body FROM knowledge ORDER BY id DESC LIMIT ?", (limit,))
        ok = 0
        for r in rows:
            if await self.upsert(int(r["id"]), text=f"{r['title']}\n{r['body']}"):
                ok += 1
        return {"total": len(rows), "indexed": ok}

    async def close(self) -> None:
        if self._pool is not None:
            await self._pool.close()
            self._pool = None


def get_index(settings: Any) -> PgVectorIndex | None:
    return PgVectorIndex(settings) if enabled(settings) else None
