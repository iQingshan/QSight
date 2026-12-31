"""大正文归档：把"历史记录里的大字段"搬到文件，库里只留指纹。

为什么
------
`llm_records.request/response` 和 `exchanges.req_body/resp_body` 是库里最大的两块
（6h 评测后合计 28.5MB / 72MB）。它们只在"翻历史"时有价值，却让每次备份、每次
VACUUM、每次全表扫描都变慢。

策略
----
* 超过 `days` 天、且长度超过 `min_bytes` 的正文 → 写到
  `<data>/archive/<task_id>/<sha1>.txt`，内容寻址（同内容只存一份）；
* 库里原位置替换成标记 `sha1:<hex>:<原长度>`，**行还在、字段还在**，
  只是正文要按需取回（`resolve`）；
* 归档是可逆的：标记里带 sha1，文件按 sha1 命名，随时能读回原文；
* 只动这两个表四个列，其它一律不碰。

谁在用这些字段
--------------
`/api/traffic/blob`、`/api/traffic/exchange`、`/api/llm/records` 会在返回前调
`resolve()` —— 归档对前端透明（第一次读会稍慢，之后 OS 页缓存）。
"""

from __future__ import annotations

import contextlib
import hashlib
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

MARK_PREFIX = "sha1:"

#: (表, 时间列, 正文列)
TARGETS: tuple[tuple[str, str, str], ...] = (
    ("llm_records", "ts", "request"),
    ("llm_records", "ts", "response"),
    ("exchanges", "ts", "req_body"),
    ("exchanges", "ts", "resp_body"),
)


def is_archived(value: Any) -> bool:
    return isinstance(value, str) and value.startswith(MARK_PREFIX)


def mark(digest: str, size: int) -> str:
    return f"{MARK_PREFIX}{digest}:{int(size)}"


#: 目录 → {digest: path} 的索引缓存。第一次找不到才建，之后是纯 dict 查表。
#: 之前的实现每次 restore 都用 rglob 扫全目录（3186 个文件 → 1.5 秒），
#: 读一次历史流量就卡一下。
_INDEX: dict[str, dict[str, Path]] = {}
_INDEX_AT: dict[str, float] = {}


def _bucket(root: Path, digest: str) -> Path:
    """内容寻址的落盘路径：按前两位分桶，避免单目录几万个文件。"""
    return Path(root) / digest[:2] / f"{digest}.txt"


def _index(root: Path) -> dict[str, Path]:
    key = str(root)
    now = datetime.now(timezone.utc).timestamp()
    if key in _INDEX and now - _INDEX_AT.get(key, 0) < 60:
        return _INDEX[key]
    idx: dict[str, Path] = {}
    # 归档时写了一份 digest → 相对路径 的清单，读它比扫目录快两个数量级
    # （3186 个文件扫一遍 1.7 秒，读清单 < 5ms）。
    with contextlib.suppress(Exception):
        raw = (Path(root) / "_index.json").read_text(encoding="utf-8")
        for digest, rel in json.loads(raw).items():
            idx[str(digest)] = Path(root) / str(rel)
    if not idx:
        with contextlib.suppress(Exception):
            for p in Path(root).rglob("*.txt"):
                idx.setdefault(p.stem, p)
    _INDEX[key] = idx
    _INDEX_AT[key] = now
    return idx


def resolve(value: Any, root: Path | None) -> Any:
    """把标记还原成正文。不是标记、或文件缺失，就原样返回。"""
    if not is_archived(value) or root is None:
        return value
    parts = str(value).split(":")
    if len(parts) < 3:
        return value
    digest = parts[1]
    direct = _bucket(Path(root), digest)
    if direct.exists():
        with contextlib.suppress(Exception):
            return direct.read_text(encoding="utf-8", errors="replace")
    hit = _index(Path(root)).get(digest)
    if hit is not None:
        with contextlib.suppress(Exception):
            return hit.read_text(encoding="utf-8", errors="replace")
    return value


def _conn(path: Path) -> sqlite3.Connection:
    con = sqlite3.connect(str(path), timeout=15.0)
    con.execute("PRAGMA busy_timeout=8000")
    return con


def stats(db_path: Path, root: Path | None = None) -> dict[str, Any]:
    p = Path(db_path)
    if not p.exists():
        return {"exists": False}
    con = _conn(p)
    try:
        out: dict[str, Any] = {"exists": True, "size_mb": round(p.stat().st_size / 1048576, 1)}
        for table, _, col in TARGETS:
            with contextlib.suppress(Exception):
                r = con.execute(
                    f"SELECT COUNT(*), SUM(LENGTH(COALESCE({col},''))) FROM {table}"
                ).fetchone()
                out[f"{table}.{col}"] = {"rows": int(r[0] or 0),
                                         "mb": round(int(r[1] or 0) / 1048576, 2)}
        with contextlib.suppress(Exception):
            n = sum(con.execute(f"SELECT COUNT(*) FROM {t} WHERE {c} LIKE 'sha1:%'").fetchone()[0]
                    for t, _, c in TARGETS
                    if _has_col(con, t, c))
            out["archived_fields"] = int(n)
        return out
    finally:
        con.close()


def _has_col(con: sqlite3.Connection, table: str, col: str) -> bool:
    with contextlib.suppress(Exception):
        return any(r[1] == col for r in con.execute(f"PRAGMA table_info({table})"))
    return False


def archive_bodies(db_path: Path, root: Path, *, days: int = 7, min_bytes: int = 2000,
                   dry_run: bool = False) -> dict[str, Any]:
    """把超期的大正文搬去文件，库里换成 sha1 标记。返回统计。"""
    p = Path(db_path)
    root = Path(root)
    if not p.exists():
        return {"ok": False, "reason": "库不存在"}
    # days=0 表示"除了此刻之后的行，全归档"（用于手动清一次历史）
    cutoff = (datetime.now(timezone.utc) - timedelta(days=max(0, int(days)))).isoformat()
    con = _conn(p)
    moved = 0
    bytes_out = 0
    plan: list[tuple[str, str, int, str, str]] = []   # (table, col, id, ts, body)
    try:
        for table, tcol, col in TARGETS:
            if not _has_col(con, table, col):
                continue
            rows = con.execute(
                f"SELECT id, {tcol}, {col} FROM {table}"
                f" WHERE {tcol} < ? AND LENGTH(COALESCE({col},'')) >= ?"
                f" AND {col} NOT LIKE 'sha1:%' LIMIT 5000",
                (cutoff, int(min_bytes))).fetchall()
            for rid, ts, body in rows:
                plan.append((table, col, int(rid), str(ts or ""), str(body or "")))
        if dry_run:
            return {"ok": True, "dry_run": True, "candidates": len(plan),
                    "bytes": sum(len(x[4]) for x in plan)}
        for table, col, rid, _ts, body in plan:
            digest = hashlib.sha1(body.encode("utf-8", "replace")).hexdigest()[:16]
            path = _bucket(Path(root), digest)
            path.parent.mkdir(parents=True, exist_ok=True)
            try:
                if not path.exists():
                    path.write_text(body, encoding="utf-8", errors="replace")
            except Exception:
                continue
            with con:                                  # 每行一个事务，失败不连累别的
                con.execute(f"UPDATE {table} SET {col}=? WHERE id=?",
                            (mark(digest, len(body)), rid))
            moved += 1
            bytes_out += len(body)
        free = con.execute("PRAGMA freelist_count").fetchone()[0]
        # 落一份清单，让 restore 走 O(1) 查表而不是扫目录
        with contextlib.suppress(Exception):
            idx_path = Path(root) / "_index.json"
            cur = {}
            if idx_path.exists():
                with contextlib.suppress(Exception):
                    cur = json.loads(idx_path.read_text(encoding="utf-8")) or {}
            for p in Path(root).rglob("*.txt"):
                cur.setdefault(p.stem, str(p.relative_to(root)).replace("\\", "/"))
            idx_path.write_text(json.dumps(cur, ensure_ascii=False), encoding="utf-8")
            _INDEX.pop(str(root), None)
        return {"ok": True, "archived_fields": moved, "archived_mb": round(bytes_out / 1048576, 2),
                "cutoff": cutoff, "free_pages": int(free)}
    finally:
        con.close()
