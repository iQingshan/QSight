"""步骤级幂等键与 dispatch 认领（docs/358 P2 / §3.6「委派是 at-least-once」）。

问题
----
任务恢复、重试或双 watcher 时，同一 ``(task, step, attempt, intent)`` 可能被再次派发
（重复启动 / 重复提交）。仅靠意图文本去重挡不住「同一 intent 在恢复后被再次认领」，
而显式的下一次 attempt 又必须允许重跑。因此需要一个**确定性的键** + 一个**原子认领**：

    dedupe_key = f(task_id, step_id, attempt, intent_hash)

设计
----
* :func:`dedupe_key` 是纯函数，格式与 ``longhorizon_state.dispatch_key`` 完全一致::

      task:<task_id>:step:<step_id>:attempt:<n>:intent:<intent_hash>

  跨进程/跨重启稳定、可读、不含随机数；四个字段任一不同键就不同。
* :func:`intent_hash` 把意图 dict/文本归一化成稳定摘要（与
  ``longhorizon_state.intent_hash`` 同算法；可选忽略 id/state/时间等易变字段）。
* 认领记录保存在独立小表 ``step_idempotency``（首次使用惰性建表，幂等），不需要改
  ``schema.sql`` / 现有 store 迁移；无 SQL 后端时退回进程内字典，便于脚本/单测。
* :func:`claim_step_dispatch` 是唯一入口：同一键在租约内只允许一个认领者；
  已成功（succeeded）的键不再派发；``failed`` / ``released`` / 租约过期的 ``claimed``
  允许重新认领（at-least-once 重试）。每次认领生成新的 ``claim_token``，后续
  ``mark_step_succeeded`` / ``mark_step_failed`` / ``release_step_claim`` 带 token 时
  不会误伤接管者的记录。

状态机::

    (none) --claim--> claimed --succeeded--> succeeded   # 终态：同 key 不再派发
                         |--failed--------> failed        # 同 key 允许重试
                         |--release-------> released      # 同 key 允许重试
                         |--租约过期------> 可被重新认领（新 token）

注意：``attempt`` 是键的一部分。崩溃恢复/重复派发属于**同一 attempt**，用同一 key
去重；显式进入下一次 attempt 时用新 key，不会被旧 attempt 的 succeeded 挡住。
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping

__all__ = [
    "DEFAULT_CLAIM_TTL_S",
    "STATUS_CLAIMED",
    "STATUS_SUCCEEDED",
    "STATUS_FAILED",
    "STATUS_RELEASED",
    "dedupe_key",
    "compute_dedupe_key",
    "dispatch_key",
    "step_idempotency_key",
    "key_material",
    "intent_hash",
    "normalize_intent_hash",
    "VOLATILE_INTENT_KEYS",
    "dedupe_key_for_intent",
    "ensure_schema",
    "get_step_record",
    "lookup_step",
    "find_step",
    "is_step_completed",
    "is_step_dispatched",
    "is_step_duplicate",
    "claim_step_dispatch",
    "claim_intent_dispatch",
    "mark_step_succeeded",
    "mark_step_failed",
    "release_step_claim",
    "record_step_outcome",
    "reset_memory",
]

KEY_PREFIX = "task:"
DEFAULT_CLAIM_TTL_S = 900.0

STATUS_CLAIMED = "claimed"
STATUS_SUCCEEDED = "succeeded"
STATUS_FAILED = "failed"
STATUS_RELEASED = "released"

#: 视为「已成功、同 key 不再派发」的状态。
_DONE_STATUSES = frozenset({STATUS_SUCCEEDED})
#: 允许重新认领的状态（claimed 需额外判断租约过期）。
_RETRYABLE_STATUSES = frozenset({STATUS_FAILED, STATUS_RELEASED})

#: 意图 dict 的易变字段：恢复/重放后会变，但不改变「要做什么」。
#: 默认 :func:`intent_hash` 与 ``longhorizon_state.intent_hash`` 一致（全量哈希）；
#: 需要「恢复后同一意图」稳定摘要时传 ``ignore_keys=VOLATILE_INTENT_KEYS``。
VOLATILE_INTENT_KEYS = frozenset({
    "id", "intent_id", "node_id", "state", "worker", "created_at", "updated_at",
    "result", "detail", "dispatched_at", "attempt", "attempts", "retry_count",
    "last_error", "claim_token", "lease_expires_at", "status",
})
_VOLATILE_INTENT_KEYS = VOLATILE_INTENT_KEYS

_HEX_RE = re.compile(r"^[0-9a-fA-F]{16,64}$")

_DDL = (
    "CREATE TABLE IF NOT EXISTS step_idempotency ("
    " dedupe_key TEXT PRIMARY KEY,"
    " task_id TEXT NOT NULL DEFAULT '',"
    " step_id TEXT NOT NULL DEFAULT '',"
    " attempt INTEGER NOT NULL DEFAULT 1,"
    " intent_hash TEXT NOT NULL DEFAULT '',"
    " status TEXT NOT NULL DEFAULT 'claimed',"
    " owner TEXT NOT NULL DEFAULT '',"
    " claim_token TEXT NOT NULL DEFAULT '',"
    " attempts INTEGER NOT NULL DEFAULT 0,"
    " result TEXT NOT NULL DEFAULT '{}',"
    " error TEXT NOT NULL DEFAULT '',"
    " created_at TEXT NOT NULL,"
    " updated_at TEXT NOT NULL,"
    " claimed_at TEXT,"
    " lease_expires_at REAL NOT NULL DEFAULT 0,"
    " completed_at TEXT)",
    "CREATE INDEX IF NOT EXISTS idx_step_idem_task"
    " ON step_idempotency(task_id, step_id, status)",
)

#: 无 SQL 后端时的进程内记录：(scope, dedupe_key) -> record。
_MEMORY: dict[tuple[int, str], dict[str, Any]] = {}


# --------------------------------------------------------------------------- #
# 纯函数：键与摘要
# --------------------------------------------------------------------------- #
def _text(value: Any) -> str:
    return str(value if value is not None else "").strip()


def _as_attempt(attempt: Any) -> int:
    try:
        n = int(attempt)
    except (TypeError, ValueError):
        return 1
    return max(0, n)


def _canonical(value: Any) -> str:
    """稳定 JSON：排序键、紧凑、保留中文（哈希只用于相等性，不用于展示）。"""
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"),
                      default=str)


def normalize_intent_hash(intent_hash: Any) -> str:
    """规范化意图摘要：字符串原样去空白（去 ``sha256:`` 前缀）；dict/list 转成 16 位摘要。"""
    if intent_hash is None:
        return ""
    if isinstance(intent_hash, (dict, list, tuple, set)):
        return intent_hash_fn(intent_hash)
    text = _text(intent_hash)
    if text.startswith("sha256:"):
        text = text[len("sha256:"):]
    return text[:128]


def intent_hash(intent: Any, *, ignore_keys: Iterable[str] | None = None) -> str:
    """把一条意图归一化为稳定摘要（与 ``longhorizon_state.intent_hash`` 同算法）。

    * dict/list：``json.dumps(..., ensure_ascii=False, sort_keys=True, default=str)`` 后
      取 SHA-256 前 16 位（与 ``longhorizon_state.intent_hash`` 完全一致）；
    * 字符串：直接对原字符串取 SHA-256 前 16 位（不做 strip，保持同算法）；
    * ``ignore_keys``：可选忽略的 dict 字段；传 :data:`VOLATILE_INTENT_KEYS` 可得到
      「恢复/重放后相同」的稳定摘要（显式下一次 attempt 由 ``attempt`` 区分）。

    已计算的摘要字符串请直接传给 :func:`dedupe_key` / :func:`claim_intent_dispatch`
    （后二者识别 16~64 位十六进制摘要，不会二次哈希）。
    """
    value: Any = intent
    if ignore_keys is not None and isinstance(intent, Mapping):
        ignored = {str(k) for k in ignore_keys}
        value = {str(k): v for k, v in intent.items() if str(k) not in ignored}
    if isinstance(value, str):
        payload = value
    else:
        payload = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


#: 模块内别名，避免函数参数名 intent_hash 遮蔽（normalize_intent_hash 用）。
intent_hash_fn = intent_hash


def key_material(task_id: Any, step_id: Any, attempt: Any, intent_hash: Any) -> dict[str, Any]:
    """构成幂等键的四个规范化字段（排查/测试用；不直接入库）。"""
    return {
        "task_id": _text(task_id),
        "step_id": _text(step_id),
        "attempt": _as_attempt(attempt),
        "intent_hash": normalize_intent_hash(intent_hash),
    }


def dedupe_key(task_id: Any, step_id: Any, attempt: Any = 1, intent_hash: Any = "") -> str:
    """确定性步骤幂等键：``task_id + step_id + attempt + intent_hash``。

    返回 ``task:<tid>:step:<sid>:attempt:<n>:intent:<hash>``（与
    ``longhorizon_state.dispatch_key`` 一致）；同一组输入永远返回同一个键，
    任一字段不同（包括 attempt）则不同。空 task/step 也允许（仍返回稳定键），
    但 dispatch 认领前应确保字段齐全。
    """
    material = key_material(task_id, step_id, attempt, intent_hash)
    return (f"task:{material['task_id']}:step:{material['step_id']}:"
            f"attempt:{material['attempt']}:intent:{material['intent_hash']}")


#: 别名：调用方可能用不同命名；行为完全一致。
compute_dedupe_key = dedupe_key
dispatch_key = dedupe_key
step_idempotency_key = dedupe_key


def dedupe_key_for_intent(task_id: Any, step_id: Any, attempt: Any, intent: Any) -> str:
    """便捷入口：先 :func:`intent_hash`，再 :func:`dedupe_key`。

    若 ``intent`` 已是 16~64 位十六进制摘要，则原样作为 intent_hash（不二次哈希）。
    """
    if isinstance(intent, str) and _HEX_RE.match(intent.strip()):
        ih = intent.strip().lower()
    else:
        ih = intent_hash(intent)
    return dedupe_key(task_id, step_id, attempt, ih)


# --------------------------------------------------------------------------- #
# 时间 / 记录
# --------------------------------------------------------------------------- #
def _iso(ts: float) -> str:
    return datetime.fromtimestamp(float(ts), tz=timezone.utc).isoformat(timespec="seconds")


def _decode_result(raw: Any) -> Any:
    if isinstance(raw, (dict, list)):
        return raw
    text = _text(raw)
    if not text:
        return {}
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return {"value": text}


def _row_to_record(row: Any) -> dict[str, Any] | None:
    if row is None:
        return None
    d = dict(row)
    d["attempt"] = _as_attempt(d.get("attempt", 1))
    try:
        d["attempts"] = int(d.get("attempts") or 0)
    except (TypeError, ValueError):
        d["attempts"] = 0
    try:
        d["lease_expires_at"] = float(d.get("lease_expires_at") or 0.0)
    except (TypeError, ValueError):
        d["lease_expires_at"] = 0.0
    d["result"] = _decode_result(d.get("result"))
    return d


def _mem_scope(store: Any) -> int:
    return id(store) if store is not None else 0


def _sql_ready(store: Any) -> bool:
    return bool(
        store is not None
        and getattr(store, "_db", None) is not None
        and hasattr(store, "_exec")
        and hasattr(store, "_write_lock")
        and hasattr(store, "_fetchone")
        and hasattr(store, "_fetchall")
        and hasattr(store, "db")
    )


def _is_expired(record: Mapping[str, Any] | None, now_ts: float) -> bool:
    if not record or str(record.get("status") or "") != STATUS_CLAIMED:
        return False
    try:
        exp = float(record.get("lease_expires_at") or 0.0)
    except (TypeError, ValueError):
        exp = 0.0
    return exp <= now_ts


def _claim_result(key: str, *, claimed: bool, reason: str,
                  record: Mapping[str, Any] | None, now_ts: float,
                  empty: bool = False) -> dict[str, Any]:
    rec = dict(record) if record else None
    status = str((rec or {}).get("status") or "")
    return {
        "key": key,
        "claimed": bool(claimed),
        "duplicate": (not claimed) and not empty,
        "reason": reason,
        "status": status,
        "owner": str((rec or {}).get("owner") or ""),
        "claim_token": str((rec or {}).get("claim_token") or "") if claimed else "",
        "record": rec,
        "expired": _is_expired(rec, now_ts),
    }


# --------------------------------------------------------------------------- #
# 存储后端
# --------------------------------------------------------------------------- #
async def ensure_schema(store: Any) -> None:
    """惰性建 ``step_idempotency`` 表（幂等）；内存/假 store 下为 no-op。"""
    if not _sql_ready(store):
        return
    if getattr(store, "_step_idempotency_ready", False):
        return
    for ddl in _DDL:
        await store._exec(ddl)
    try:
        setattr(store, "_step_idempotency_ready", True)
    except Exception:                                            # noqa: BLE001
        pass


def reset_memory() -> None:
    """清空进程内 fallback 记录（不影响 SQLite 数据；主要供测试）。"""
    _MEMORY.clear()


async def get_step_record(store: Any, key: str) -> dict[str, Any] | None:
    """按幂等键读取记录；不存在返回 None。"""
    key = _text(key)
    if not key:
        return None
    if _sql_ready(store):
        await ensure_schema(store)
        row = await store._fetchone(
            "SELECT * FROM step_idempotency WHERE dedupe_key=?", (key,))
        return _row_to_record(row)
    rec = _MEMORY.get((_mem_scope(store), key))
    return copy.deepcopy(rec) if rec else None


lookup_step = get_step_record
find_step = get_step_record


async def is_step_completed(store: Any, key: str) -> bool:
    """该键是否已成功完成（终态；同 key 不应再派发）。"""
    rec = await get_step_record(store, key)
    return bool(rec and str(rec.get("status") or "") in _DONE_STATUSES)


async def is_step_dispatched(store: Any, key: str, *,
                             now: float | None = None) -> bool:
    """该键是否已被认领且仍有效，或已成功（用于「恢复时是否重复派发」判断）。"""
    rec = await get_step_record(store, key)
    if not rec:
        return False
    status = str(rec.get("status") or "")
    if status in _DONE_STATUSES:
        return True
    if status == STATUS_CLAIMED:
        return not _is_expired(rec, float(now if now is not None else time.time()))
    return False


async def is_step_duplicate(store: Any, key: str, *,
                            include_failed: bool = False,
                            now: float | None = None) -> bool:
    """是否应视为重复：已成功 / 租约内已被认领 /（可选）曾失败。

    默认不把 failed/released 当重复——它们正是允许重试的状态。
    """
    rec = await get_step_record(store, key)
    if not rec:
        return False
    status = str(rec.get("status") or "")
    if status in _DONE_STATUSES:
        return True
    if status == STATUS_CLAIMED:
        return not _is_expired(rec, float(now if now is not None else time.time()))
    return bool(include_failed and status in {STATUS_FAILED, STATUS_RELEASED})


def _new_record(key: str, *, status: str, owner: str, token: str,
                task_id: str, step_id: str, attempt: int, intent_hash_value: str,
                error: str, result: Any, now_ts: float, attempts: int = 1) -> dict[str, Any]:
    iso = _iso(now_ts)
    return {
        "dedupe_key": key,
        "task_id": task_id,
        "step_id": step_id,
        "attempt": attempt,
        "intent_hash": intent_hash_value,
        "status": status,
        "owner": owner,
        "claim_token": token,
        "attempts": max(1, int(attempts)),
        "result": copy.deepcopy(result) if result is not None else {},
        "error": str(error or "")[:2000],
        "created_at": iso,
        "updated_at": iso,
        "claimed_at": iso if status == STATUS_CLAIMED else None,
        "lease_expires_at": float(now_ts),
        "completed_at": iso if status == STATUS_SUCCEEDED else None,
    }


# --------------------------------------------------------------------------- #
# 认领
# --------------------------------------------------------------------------- #
async def claim_step_dispatch(
    store: Any,
    key: str = "",
    *,
    owner: str = "",
    ttl_s: float = DEFAULT_CLAIM_TTL_S,
    task_id: Any = "",
    step_id: Any = "",
    attempt: Any = 1,
    intent_hash: Any = "",
    now: float | None = None,
) -> dict[str, Any]:
    """为 ``key`` 原子认领一次 dispatch。

    返回 dict（绝不抛业务异常）::

        {"key", "claimed": bool, "duplicate": bool, "reason": str,
         "status": str, "owner": str, "claim_token": str,
         "record": {...}|None, "expired": bool}

    ``key`` 可省略：给了 ``task_id`` / ``step_id`` / ``attempt`` / ``intent_hash`` 时自动用
    :func:`dedupe_key` 计算（与 ``longhorizon_state.dispatch_key`` 同键）。

    ``reason``：``claimed`` / ``already_succeeded`` / ``in_flight`` /
    ``reclaimed_expired`` / ``retry_after_failure`` / ``retry_after_release`` /
    ``claim_race_lost`` / ``empty_key``。

    只有 ``claimed=True`` 的调用方应当真正启动/提交这一步；其余都是重复派发，
    应直接复用已有结果或跳过。租约内同 key 只允许一个认领者（并发安全）。
    """
    key = _text(key)
    now_ts = float(now if now is not None else time.time())
    if not key and (_text(task_id) or _text(step_id)):
        key = dedupe_key(task_id, step_id, attempt, intent_hash)
    if not key:
        return _claim_result("", claimed=False, reason="empty_key", record=None,
                             now_ts=now_ts, empty=True)

    owner = _text(owner)
    ttl = float(ttl_s) if ttl_s is not None else DEFAULT_CLAIM_TTL_S
    if ttl <= 0:
        ttl = DEFAULT_CLAIM_TTL_S
    token = uuid.uuid4().hex
    fields = key_material(task_id, step_id, attempt, intent_hash)
    iso = _iso(now_ts)
    expires = now_ts + ttl

    if not _sql_ready(store):
        return _mem_claim(_mem_scope(store), key, owner=owner, token=token,
                          fields=fields, iso=iso,
                          expires=expires, now_ts=now_ts)

    await ensure_schema(store)
    async with store._write_lock:
        row = await store._fetchone(
            "SELECT * FROM step_idempotency WHERE dedupe_key=?", (key,))
        rec = _row_to_record(row)
        if rec is None:
            cur = await store.db.execute(
                "INSERT OR IGNORE INTO step_idempotency("
                "dedupe_key, task_id, step_id, attempt, intent_hash, status, owner,"
                " claim_token, attempts, result, error, created_at, updated_at,"
                " claimed_at, lease_expires_at, completed_at)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (key, fields["task_id"], fields["step_id"], fields["attempt"],
                 fields["intent_hash"], STATUS_CLAIMED, owner, token, 1, "{}", "",
                 iso, iso, iso, expires, None))
            await store.db.commit()
            inserted = int(getattr(cur, "rowcount", 0) or 0) == 1
            await cur.close()
            if inserted:
                fresh = _row_to_record(await store._fetchone(
                    "SELECT * FROM step_idempotency WHERE dedupe_key=?", (key,)))
                return _claim_result(key, claimed=True, reason="claimed",
                                     record=fresh, now_ts=now_ts)
            rec = _row_to_record(await store._fetchone(
                "SELECT * FROM step_idempotency WHERE dedupe_key=?", (key,)))

        status = str((rec or {}).get("status") or "")
        if status in _DONE_STATUSES:
            return _claim_result(key, claimed=False, reason="already_succeeded",
                                 record=rec, now_ts=now_ts)
        if status == STATUS_CLAIMED and not _is_expired(rec, now_ts):
            return _claim_result(key, claimed=False, reason="in_flight",
                                 record=rec, now_ts=now_ts)

        if status == STATUS_CLAIMED:
            reason = "reclaimed_expired"
        elif status == STATUS_FAILED:
            reason = "retry_after_failure"
        elif status == STATUS_RELEASED:
            reason = "retry_after_release"
        else:                                    # 未知旧状态：保守地允许重新认领
            reason = "reclaimed"

        old_token = str((rec or {}).get("claim_token") or "")
        old_status = status
        cur = await store.db.execute(
            "UPDATE step_idempotency SET status=?, owner=?, claim_token=?,"
            " task_id=?, step_id=?, attempt=?, intent_hash=?,"
            " attempts=attempts+1, result='{}', error='',"
            " updated_at=?, claimed_at=?, lease_expires_at=?, completed_at=NULL"
            " WHERE dedupe_key=? AND status=? AND claim_token=?",
            (STATUS_CLAIMED, owner, token, fields["task_id"], fields["step_id"],
             fields["attempt"], fields["intent_hash"], iso, iso, expires,
             key, old_status, old_token))
        await store.db.commit()
        won = int(getattr(cur, "rowcount", 0) or 0) == 1
        await cur.close()
        fresh = _row_to_record(await store._fetchone(
            "SELECT * FROM step_idempotency WHERE dedupe_key=?", (key,)))
        if won:
            return _claim_result(key, claimed=True, reason=reason,
                                 record=fresh, now_ts=now_ts)
        return _claim_result(key, claimed=False, reason="claim_race_lost",
                             record=fresh, now_ts=now_ts)


def _mem_claim(scope: int, key: str, *, owner: str, token: str,
               fields: dict[str, Any], iso: str, expires: float,
               now_ts: float) -> dict[str, Any]:
    rec = _MEMORY.get((scope, key))
    if rec is None:
        rec = {
            "dedupe_key": key, "task_id": fields["task_id"],
            "step_id": fields["step_id"], "attempt": fields["attempt"],
            "intent_hash": fields["intent_hash"], "status": STATUS_CLAIMED,
            "owner": owner, "claim_token": token, "attempts": 1, "result": {},
            "error": "", "created_at": iso, "updated_at": iso,
            "claimed_at": iso, "lease_expires_at": expires, "completed_at": None,
        }
        _MEMORY[(scope, key)] = rec
        return _claim_result(key, claimed=True, reason="claimed",
                             record=rec, now_ts=now_ts)

    status = str(rec.get("status") or "")
    if status in _DONE_STATUSES:
        return _claim_result(key, claimed=False, reason="already_succeeded",
                             record=rec, now_ts=now_ts)
    if status == STATUS_CLAIMED and not _is_expired(rec, now_ts):
        return _claim_result(key, claimed=False, reason="in_flight",
                             record=rec, now_ts=now_ts)
    reason = ("reclaimed_expired" if status == STATUS_CLAIMED else
              "retry_after_failure" if status == STATUS_FAILED else
              "retry_after_release" if status == STATUS_RELEASED else "reclaimed")
    rec.update({
        "status": STATUS_CLAIMED, "owner": owner, "claim_token": token,
        "task_id": fields["task_id"], "step_id": fields["step_id"],
        "attempt": fields["attempt"], "intent_hash": fields["intent_hash"],
        "attempts": int(rec.get("attempts") or 0) + 1, "result": {}, "error": "",
        "updated_at": iso, "claimed_at": iso, "lease_expires_at": expires,
        "completed_at": None,
    })
    return _claim_result(key, claimed=True, reason=reason,
                         record=rec, now_ts=now_ts)


async def claim_intent_dispatch(
    store: Any,
    task_id: Any,
    step_id: Any,
    attempt: Any,
    intent: Any,
    *,
    owner: str = "",
    ttl_s: float = DEFAULT_CLAIM_TTL_S,
    now: float | None = None,
) -> dict[str, Any]:
    """高层便捷入口：对 ``intent`` 计算摘要和键并认领；返回值多一个 ``intent_hash``。

    ``intent`` 可以是 intent dict/文本，也可以是已计算的 16~64 位十六进制摘要
    （例如 ``longhorizon_state`` 步骤里的 ``intent_hash`` / ``default_step_intent_hash``）；
    后者原样使用，避免二次哈希导致与 ``longhorizon_state.dispatch_key`` 不一致。
    """
    if isinstance(intent, str) and _HEX_RE.match(intent.strip()):
        ih = intent.strip().lower()
    else:
        ih = intent_hash(intent)
    key = dedupe_key(task_id, step_id, attempt, ih)
    out = await claim_step_dispatch(
        store, key, owner=owner, ttl_s=ttl_s, task_id=task_id, step_id=step_id,
        attempt=attempt, intent_hash=ih, now=now)
    out["intent_hash"] = ih
    return out


# --------------------------------------------------------------------------- #
# 结果写回 / 释放
# --------------------------------------------------------------------------- #
async def _finish_sql(
    store: Any,
    key: str,
    *,
    status: str,
    result: Any,
    error: str,
    owner: str,
    claim_token: str,
    task_id: Any,
    step_id: Any,
    attempt: Any,
    intent_hash_value: Any,
    now_ts: float,
    require_claim: bool,
) -> dict[str, Any] | None:
    await ensure_schema(store)
    iso = _iso(now_ts)
    result_text = _canonical(result if result is not None else {})
    async with store._write_lock:
        rec = _row_to_record(await store._fetchone(
            "SELECT * FROM step_idempotency WHERE dedupe_key=?", (key,)))
        if rec is None:
            fields = key_material(task_id, step_id, attempt, intent_hash_value)
            new = _new_record(
                key, status=status, owner=_text(owner), token=_text(claim_token),
                task_id=fields["task_id"], step_id=fields["step_id"],
                attempt=fields["attempt"],
                intent_hash_value=fields["intent_hash"], error=error,
                result=result if result is not None else {}, now_ts=now_ts)
            await store.db.execute(
                "INSERT OR IGNORE INTO step_idempotency("
                "dedupe_key, task_id, step_id, attempt, intent_hash, status, owner,"
                " claim_token, attempts, result, error, created_at, updated_at,"
                " claimed_at, lease_expires_at, completed_at)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (key, new["task_id"], new["step_id"], new["attempt"],
                 new["intent_hash"], status, new["owner"], new["claim_token"], 1,
                 result_text, new["error"], iso, iso, new["claimed_at"],
                 float(now_ts), new["completed_at"]))
            await store.db.commit()
            return _row_to_record(await store._fetchone(
                "SELECT * FROM step_idempotency WHERE dedupe_key=?", (key,)))

        cur_token = str(rec.get("claim_token") or "")
        if require_claim and claim_token and cur_token and cur_token != _text(claim_token):
            return rec                                 # 陈旧认领者：不覆盖接管者记录
        sets = ["status=?", "result=?", "error=?", "updated_at=?"]
        args: list[Any] = [status, result_text, str(error or "")[:2000], iso]
        if status == STATUS_SUCCEEDED:
            sets += ["completed_at=?", "lease_expires_at=?"]
            args += [iso, float(now_ts)]
        elif status in {STATUS_FAILED, STATUS_RELEASED}:
            # 释放/失败的租约清零：同 key 立刻可被重试认领（不靠等待过期）。
            sets += ["completed_at=NULL", "lease_expires_at=?"]
            args += [0.0]
        if owner:
            sets.append("owner=?")
            args.append(_text(owner))
        args.append(key)
        await store.db.execute(
            f"UPDATE step_idempotency SET {', '.join(sets)} WHERE dedupe_key=?", args)
        await store.db.commit()
        return _row_to_record(await store._fetchone(
            "SELECT * FROM step_idempotency WHERE dedupe_key=?", (key,)))


async def _finish(
    store: Any,
    key: str,
    *,
    status: str,
    result: Any = None,
    error: str = "",
    owner: str = "",
    claim_token: str = "",
    task_id: Any = "",
    step_id: Any = "",
    attempt: Any = 1,
    intent_hash_value: Any = "",
    now: float | None = None,
    require_claim: bool = True,
) -> dict[str, Any] | None:
    key = _text(key)
    if not key:
        return None
    now_ts = float(now if now is not None else time.time())
    if _sql_ready(store):
        return await _finish_sql(
            store, key, status=status, result=result, error=error, owner=owner,
            claim_token=claim_token, task_id=task_id, step_id=step_id,
            attempt=attempt, intent_hash_value=intent_hash_value, now_ts=now_ts,
            require_claim=require_claim)

    scope = _mem_scope(store)
    rec = _MEMORY.get((scope, key))
    iso = _iso(now_ts)
    if rec is None:
        fields = key_material(task_id, step_id, attempt, intent_hash_value)
        rec = _new_record(
            key, status=status, owner=_text(owner), token=_text(claim_token),
            task_id=fields["task_id"], step_id=fields["step_id"],
            attempt=fields["attempt"], intent_hash_value=fields["intent_hash"],
            error=error, result=result if result is not None else {}, now_ts=now_ts)
        _MEMORY[(scope, key)] = rec
        return copy.deepcopy(rec)
    cur_token = str(rec.get("claim_token") or "")
    if require_claim and claim_token and cur_token and cur_token != _text(claim_token):
        return copy.deepcopy(rec)
    rec["status"] = status
    rec["result"] = copy.deepcopy(result) if result is not None else {}
    rec["error"] = str(error or "")[:2000]
    rec["updated_at"] = iso
    if owner:
        rec["owner"] = _text(owner)
    if status == STATUS_SUCCEEDED:
        rec["completed_at"] = iso
        rec["lease_expires_at"] = float(now_ts)
    elif status in {STATUS_FAILED, STATUS_RELEASED}:
        rec["completed_at"] = None
        rec["lease_expires_at"] = 0.0
    return copy.deepcopy(rec)


async def mark_step_succeeded(
    store: Any,
    key: str,
    *,
    result: Any = None,
    owner: str = "",
    claim_token: str = "",
    task_id: Any = "",
    step_id: Any = "",
    attempt: Any = 1,
    intent_hash: Any = "",
    now: float | None = None,
) -> dict[str, Any] | None:
    """标记该键已成功（终态）。带 ``claim_token`` 时不会覆盖已被他人接管的记录。"""
    return await _finish(
        store, key, status=STATUS_SUCCEEDED, result=result, owner=owner,
        claim_token=claim_token, task_id=task_id, step_id=step_id, attempt=attempt,
        intent_hash_value=intent_hash, now=now)


async def mark_step_failed(
    store: Any,
    key: str,
    *,
    error: str = "",
    result: Any = None,
    owner: str = "",
    claim_token: str = "",
    task_id: Any = "",
    step_id: Any = "",
    attempt: Any = 1,
    intent_hash: Any = "",
    now: float | None = None,
) -> dict[str, Any] | None:
    """标记该键本次尝试失败；记录保留且允许原 key 重新认领（at-least-once）。"""
    return await _finish(
        store, key, status=STATUS_FAILED, result=result, error=error, owner=owner,
        claim_token=claim_token, task_id=task_id, step_id=step_id, attempt=attempt,
        intent_hash_value=intent_hash, now=now)


async def release_step_claim(
    store: Any,
    key: str,
    *,
    claim_token: str = "",
    now: float | None = None,
) -> dict[str, Any] | None:
    """主动释放未完成的认领（如进程优雅退出、让位重试）；之后同 key 可被重新认领。"""
    rec = await get_step_record(store, key)
    if rec is None:
        return None
    if str(rec.get("status") or "") == STATUS_SUCCEEDED:
        return rec                                   # 已成功不释放
    cur_token = str(rec.get("claim_token") or "")
    if claim_token and cur_token and cur_token != _text(claim_token):
        return rec                                   # 陈旧 token：不释放接管者
    return await _finish(store, key, status=STATUS_RELEASED, claim_token=claim_token,
                         now=now, require_claim=False)


async def record_step_outcome(
    store: Any,
    key: str,
    *,
    status: str = STATUS_SUCCEEDED,
    result: Any = None,
    error: str = "",
    owner: str = "",
    claim_token: str = "",
    task_id: Any = "",
    step_id: Any = "",
    attempt: Any = 1,
    intent_hash: Any = "",
    now: float | None = None,
) -> dict[str, Any] | None:
    """通用写回：``status`` ∈ {succeeded, failed, released}；其它值按 failed 处理。"""
    st = _text(status).lower()
    if st not in {STATUS_SUCCEEDED, STATUS_FAILED, STATUS_RELEASED}:
        st = STATUS_FAILED
    return await _finish(
        store, key, status=st, result=result, error=error, owner=owner,
        claim_token=claim_token, task_id=task_id, step_id=step_id, attempt=attempt,
        intent_hash_value=intent_hash, now=now)
