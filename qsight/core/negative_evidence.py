"""通用 Negative Evidence（负结果证据）台账。

为什么需要
----------
实测里最常见的错误推理不是"没测出来"，而是**从一次窄测试推出全称否定**：

* 只测了 ``GET /related?ref=...`` 就下结论"SSRF 方向已封闭"；
* 只测了一个参数名/一个方法/一个身份，就断言"不存在入口"；
* 目标容器重启/换号后，旧结论还继续压制新方向。

本模块把负结果做成**带范围、可复核、会失效**的证据：

1. 一条负证据记录完整的 scope（host/port、endpoints、params、methods、identities、
   dimensions）以及 attempts/repetitions、coverage、confidence、conclusion、
   timestamp/version。
2. **closure 是派生的，不是调用方说了算**：

   * ``narrow``  —— 单一窄测试（只测 1 个维度，或覆盖很浅）；
   * ``partial`` —— 多个维度/一定覆盖，但 required 范围还没测全；
   * ``closed``  —— 只有在 ``coverage.complete`` 且维度数、重复次数、置信度都过门槛
     时才允许。**单条窄负证据永远不能成为 closed**。

3. 同一方向的多条窄负证据会**聚合**：所有 active 记录的并集覆盖完整后，才把该方向
   提升为 closed。这就是"多入口、多参数、多维度证据"才允许 closed 的机制。
4. 目标世代/版本变化（``targets.bump_target_epoch`` 或显式 ``version``）会让旧证据
   失效；失效记录保留审计但不再参与拦截。
5. ``can_block_candidate`` 只对 **closed 且覆盖候选 scope** 的候选返回 True；
   同一方向但**未测的新维度/新参数/新入口/新身份/新方法**不会被拦。
6. ``planner_context`` 把 closed 方向、可继续的新维度、以及**显式未覆盖假设**
   摆到 planner 面前，避免"closed 后又重新派同方向"和"把窄结论当全局结论"。

存储
----
全部通过 store settings 持久化，键为 ``task.negative_evidence.<task_id>``：:

    {"schema": 1, "task_id": ..., "seq": 5, "records": [...], "updated_at": "..."}

不新增表、不依赖 task.py；对 store 的唯一要求是 ``get_setting/set_setting``。
"""

from __future__ import annotations

import contextlib
import json
import math
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from typing import Any
from urllib.parse import parse_qs, urlsplit

from qsight.core.coverage import DIMS as _COVERAGE_DIMS

__all__ = [
    "CLOSED_MIN_ATTEMPTS",
    "CLOSED_MIN_CONFIDENCE",
    "CLOSED_MIN_DIMENSIONS",
    "CLOSED_MIN_REPETITIONS",
    "CLOSURE_LEVELS",
    "DIMENSIONS",
    "PARTIAL_RATIO",
    "SETTING_KEY_PREFIX",
    "aggregate_records",
    "can_block_candidate",
    "closure_of",
    "compute_coverage",
    "current_target_version",
    "derive_closure",
    "direction_closures",
    "direction_key",
    "evaluate_candidate",
    "get_negative",
    "invalidate_all",
    "invalidate_on_restart",
    "invalidate_on_target_change",
    "invalidate_stale",
    "list_negatives",
    "load_negatives",
    "planner_context",
    "record_negative",
    "render",
    "render_planner_context",
    "setting_key",
    "summary",
    "uncovered_hypotheses",
]

#: 与 ``qsight.core.coverage.DIMS`` 对齐的测试维度全集（额外维度也允许，见下）。
DIMENSIONS: tuple[str, ...] = tuple(_COVERAGE_DIMS)

CLOSURE_LEVELS: tuple[str, ...] = ("narrow", "partial", "closed")

#: closed 的最低门槛：至少 3 个维度、同条件至少 2 次尝试/2 次重复、置信度 >= 0.7。
CLOSED_MIN_DIMENSIONS = 3
CLOSED_MIN_ATTEMPTS = 2
CLOSED_MIN_REPETITIONS = 2
CLOSED_MIN_CONFIDENCE = 0.7

#: 覆盖率低于该值且维度不足时只能算 narrow。
PARTIAL_RATIO = 0.5

SETTING_KEY_PREFIX = "task.negative_evidence"

_CLOSURE_RANK = {"narrow": 0, "partial": 1, "closed": 2}
_CATEGORY_LABELS = {
    "dimensions": "维度",
    "endpoints": "端点",
    "params": "参数",
    "methods": "方法",
    "identities": "身份",
}
_HTTP_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")


# --------------------------------------------------------------------------- #
# 归一化小工具
# --------------------------------------------------------------------------- #
def setting_key(task_id: str) -> str:
    """本模块在 store settings 里的键（唯一构造入口）。"""
    with contextlib.suppress(Exception):
        from qsight.core import state_keys as _sk

        return _sk.task_key("negative_evidence", task_id)
    return f"{SETTING_KEY_PREFIX}.{str(task_id or '')}"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _is_seq(value: Any) -> bool:
    return isinstance(value, (list, tuple, set, frozenset))


def _iter_values(value: Any) -> list[Any]:
    """把 str / 单个值 / iterable 统一成 list；None -> []。"""
    if value is None:
        return []
    if isinstance(value, (str, bytes)):
        return [value]
    if isinstance(value, Mapping):
        return list(value.keys())
    if _is_seq(value):
        return list(value)
    try:
        return list(value)
    except TypeError:
        return [value]


def _norm_text(value: Any) -> str:
    return " ".join(str(value or "").strip().lower().split())


def _norm_list(value: Any, *, upper: bool = False, lower: bool = False,
               limit: int = 200) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    if isinstance(value, str) and ("," in value or "，" in value):
        raw_values = value.replace("，", ",").split(",")
    else:
        raw_values = _iter_values(value)
    for raw in raw_values:
        s = str(raw if raw is not None else "").strip()
        if not s:
            continue
        if upper:
            s = s.upper()
        elif lower:
            s = s.lower()
        s = s[:limit]
        key = s
        if key in seen:
            continue
        seen.add(key)
        out.append(s)
    return out


def _endpoint_key(value: Any) -> str:
    """端点比较键：URL -> path、去 query/fragment、去尾部斜杠；大小写保留。"""
    s = str(value or "").strip()
    if not s:
        return ""
    if "://" in s:
        with contextlib.suppress(Exception):
            u = urlsplit(s)
            s = u.path or "/"
    s = s.split("#", 1)[0].split("?", 1)[0].strip()
    if len(s) > 1:
        s = s.rstrip("/")
    return s


def _norm_endpoints(value: Any) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    if isinstance(value, str) and ("," in value or "，" in value):
        raw_values = value.replace("，", ",").split(",")
    else:
        raw_values = _iter_values(value)
    for raw in raw_values:
        s = str(raw if raw is not None else "").strip()
        if not s:
            continue
        key = _endpoint_key(s)
        if not key or key in seen:
            continue
        seen.add(key)
        out.append(s[:300])
    return out


def _norm_host(value: Any) -> str:
    s = str(value or "").strip().lower()
    if "://" in s:
        with contextlib.suppress(Exception):
            s = (urlsplit(s).hostname or "").lower()
    return s.strip("[]")


def _parse_target(value: Any) -> tuple[str, int]:
    """``host:port`` / URL / 裸 host -> (host, port)。"""
    s = str(value or "").strip()
    if not s:
        return "", 0
    if "://" in s:
        with contextlib.suppress(Exception):
            u = urlsplit(s)
            port = int(u.port or (443 if u.scheme == "https" else 80 if u.scheme == "http" else 0))
            return _norm_host(u.hostname or ""), port
    if s.startswith("[") and "]" in s:                      # [::1]:8080
        host, _, rest = s[1:].partition("]")
        if rest.startswith(":"):
            with contextlib.suppress(Exception):
                return host.lower(), int(rest[1:])
        return host.lower(), 0
    if ":" in s:
        host, _, port = s.rpartition(":")
        with contextlib.suppress(Exception):
            return _norm_host(host), int(port)
    return _norm_host(s), 0


def _as_pos_int(value: Any, default: int = 1) -> int:
    try:
        n = int(value)
    except (TypeError, ValueError):
        n = default
    return max(1, n)


def _as_confidence(value: Any, default: float = 0.5) -> float:
    if value is None or value == "":
        value = default
    try:
        c = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("confidence 必须是 0..1 的数字") from exc
    if not math.isfinite(c) or c < 0.0 or c > 1.0:
        raise ValueError("confidence 必须是 0..1 的数字")
    return round(c, 4)


def direction_key(*, host: str = "", port: int = 0, endpoints: Any = None,
                  params: Any = None, methods: Any = None, identities: Any = None,
                  direction: Any = "") -> str:
    """方向比较键；显式 direction 优先，否则由 scope 派生（不含 dimension）。"""
    d = _norm_text(direction)
    if d:
        return d
    parts = [f"{_norm_host(host)}:{int(port or 0)}"]
    eps = sorted({_endpoint_key(e) for e in _norm_endpoints(endpoints)})
    if eps:
        parts.append("ep=" + ",".join(eps))
    ps = sorted(set(_norm_list(params)))
    if ps:
        parts.append("params=" + ",".join(ps))
    ms = sorted(set(_norm_list(methods, upper=True)))
    if ms:
        parts.append("methods=" + ",".join(ms))
    ids = sorted({x.lower() for x in _norm_list(identities)})
    if ids:
        parts.append("ids=" + ",".join(ids))
    return " | ".join(parts)


def _fallback_group_key(host: str, port: int, endpoints: Any) -> str:
    """无显式 direction 时的聚合键：同 host/port + 同端点集合。"""
    eps = sorted({_endpoint_key(e) for e in _norm_endpoints(endpoints)})
    base = f"{_norm_host(host)}:{int(port or 0)}"
    return base + (" | ep=" + ",".join(eps) if eps else "")


# --------------------------------------------------------------------------- #
# 覆盖与 closed 派生（纯函数，可单测）
# --------------------------------------------------------------------------- #
def _category(tested: list[str], required: list[str]) -> dict[str, Any]:
    have = set(tested)
    missing = [x for x in required if x not in have]
    total = len(required)
    covered = total - len(missing)
    return {
        "tested": tested,
        "required": required,
        "missing": missing,
        "covered": covered,
        "total": total,
        "ratio": round(covered / total, 4) if total else 1.0,
    }


def compute_coverage(
    *,
    dimensions: Any,
    required_dimensions: Any = None,
    endpoints: Any = (),
    required_endpoints: Any = None,
    params: Any = (),
    required_params: Any = None,
    methods: Any = (),
    required_methods: Any = None,
    identities: Any = (),
    required_identities: Any = None,
    attempts: int = 1,
    repetitions: int = 1,
) -> dict[str, Any]:
    """算一份 coverage 视图：每个类别 tested/required/missing，以及 overall。

    * ``required_dimensions`` 缺省为 :data:`DIMENSIONS`（9 个维度全测才算完整）；
      显式传入时以传入集合为准（声明"本次结论只针对这些维度"）。
    * 其它类别的 ``required_*`` 缺省等于 tested（只按已声明范围算完整）；
      如果调用方要声称"多入口/多参数 full closed"，必须显式传 required_*。
    * ``ratio`` 是"已覆盖的 required 项 / 全部 required 项"（维度 + 端点 + 参数 +
      方法 + 身份一起计数），不是只算维度。
    """
    dims = _norm_list(dimensions, lower=True)
    req_dims = _norm_list(required_dimensions, lower=True) or list(DIMENSIONS)
    eps = _norm_endpoints(endpoints)
    req_eps = _norm_endpoints(required_endpoints) or list(eps)
    ps = _norm_list(params)
    req_ps = _norm_list(required_params) or list(ps)
    ms = _norm_list(methods, upper=True)
    req_ms = _norm_list(required_methods, upper=True) or list(ms)
    ids = _norm_list(identities, lower=True)
    req_ids = _norm_list(required_identities, lower=True) or list(ids)

    cats = {
        "dimensions": _category(dims, req_dims),
        "endpoints": _category(eps, req_eps),
        "params": _category(ps, req_ps),
        "methods": _category([m.upper() for m in ms], [m.upper() for m in req_ms]),
        "identities": _category([i.lower() for i in ids], [i.lower() for i in req_ids]),
    }
    total = sum(int(c["total"]) for c in cats.values())
    covered = sum(int(c["covered"]) for c in cats.values())
    missing_n = sum(len(c["missing"]) for c in cats.values())
    return {
        **cats,
        "covered": covered,
        "total": total,
        "missing": missing_n,
        "ratio": round(covered / total, 4) if total else 0.0,
        "complete": missing_n == 0,
        "attempts": _as_pos_int(attempts),
        "repetitions": _as_pos_int(repetitions),
    }


def derive_closure(
    coverage: Mapping[str, Any],
    *,
    dimensions: Any = None,
    attempts: int = 1,
    repetitions: int = 1,
    confidence: float = 0.0,
    min_dimensions: int = CLOSED_MIN_DIMENSIONS,
    min_attempts: int = CLOSED_MIN_ATTEMPTS,
    min_repetitions: int = CLOSED_MIN_REPETITIONS,
    min_confidence: float = CLOSED_MIN_CONFIDENCE,
) -> str:
    """由 coverage 派生 closure level：narrow / partial / closed。

    ``closed`` 的必要条件（缺一不可）：

    1. ``coverage.complete``（所有 required 维度/端点/参数/方法/身份都测到）；
    2. 已测维度数 >= ``min_dimensions``（默认 3）—— 单维度负结果永远只是 partial；
    3. 尝试次数/重复次数/置信度过门槛。

    否则：覆盖率达到一半、或有 >=2 个维度时算 ``partial``，其余为 ``narrow``。
    """
    cov = coverage or {}
    dims = _norm_list(
        dimensions if dimensions is not None
        else ((cov.get("dimensions") or {}).get("tested") if isinstance(cov.get("dimensions"), Mapping) else None),
        lower=True,
    )
    ratio = float(cov.get("ratio") or 0.0)
    complete = bool(cov.get("complete"))
    try:
        conf = float(confidence)
    except (TypeError, ValueError):
        conf = 0.0
    if (
        complete
        and len(dims) >= int(min_dimensions)
        and _as_pos_int(attempts) >= int(min_attempts)
        and _as_pos_int(repetitions) >= int(min_repetitions)
        and conf >= float(min_confidence)
    ):
        return "closed"
    if ratio >= PARTIAL_RATIO or len(dims) >= 2:
        return "partial"
    return "narrow"


def closure_of(record: Mapping[str, Any]) -> str:
    """取一条记录/聚合组的 closure（兼容 ``closure`` / ``closure_level``）。"""
    if not isinstance(record, Mapping):
        return "narrow"
    if str(record.get("state") or "") == "invalidated":
        return "invalidated"
    val = str(record.get("closure") or record.get("closure_level") or "").strip().lower()
    return val if val in CLOSURE_LEVELS else "narrow"


def uncovered_hypotheses(item: Mapping[str, Any]) -> list[str]:
    """列出**显式未覆盖假设** + 由 scope 缺口推导的未覆盖项（可继续验证）。

    显式 ``hypotheses`` 排在最前；随后是 required 里 missing 的维度/端点/参数/
    方法/身份；再补齐未测的规范维度；最后按 scope 给通用变体提示（换方法/换身份/
    换参数）。``closed`` 记录也可能仍带未覆盖假设——这表示 closed 只覆盖已测范围，
    这些假设不该被 closed 压制。
    """
    if not isinstance(item, Mapping):
        return []
    cov = item.get("coverage") if isinstance(item.get("coverage"), Mapping) else {}
    out: list[str] = []
    seen: set[str] = set()

    def add(text: Any) -> None:
        s = str(text or "").strip()
        if s and s not in seen:
            seen.add(s)
            out.append(s[:240])

    for h in _norm_list(item.get("hypotheses")):
        add(h)
    dim_missing: set[str] = set()
    for cat in ("dimensions", "endpoints", "params", "methods", "identities"):
        block = cov.get(cat) if isinstance(cov.get(cat), Mapping) else {}
        for miss in (block.get("missing") or []):
            if cat == "dimensions":
                dim_missing.add(str(miss).lower())
            add(f"{_CATEGORY_LABELS.get(cat, cat)} {miss} 尚未测试")
    tested_dims = {
        str(x).lower() for x in (
            (cov.get("dimensions") or {}).get("tested") if isinstance(cov.get("dimensions"), Mapping)
            else item.get("dimensions")
        ) or []
    } or {str(x).lower() for x in (item.get("dimensions") or [])}
    # 规范维度里未测的（即使不在 custom required 里）也是"同方向新维度"。
    for d in DIMENSIONS:
        if d not in tested_dims and d not in dim_missing:
            add(f"维度 {d} 尚未测试（同方向新维度，可继续，不算重复）")
    tested_methods = _norm_list(item.get("methods"), upper=True)
    if "method" in tested_dims and len(tested_methods) <= 1:
        others = [m for m in _HTTP_METHODS if m not in tested_methods]
        if others:
            add("同方向换方法（" + "/".join(others[:4]) + "）")
    tested_ids = _norm_list(item.get("identities"), lower=True)
    if "identity" in tested_dims and len(tested_ids) <= 1:
        add("同方向换身份（匿名/低权/其他账号）")
    tested_params = _norm_list(item.get("params"))
    if "params" in tested_dims and tested_params:
        add("同方向换参数（未列出的参数名/别名/嵌套字段）")
    return out


# --------------------------------------------------------------------------- #
# 持久化
# --------------------------------------------------------------------------- #
def _empty_doc(task_id: str = "") -> dict[str, Any]:
    return {"schema": 1, "task_id": str(task_id or ""), "seq": 0, "records": [],
            "updated_at": ""}


async def _load_doc(store: Any, task_id: str) -> dict[str, Any]:
    """读取台账（兼容 dict / JSON 字符串 / 纯 list 三种历史形态）。"""
    raw: Any = None
    with contextlib.suppress(Exception):
        raw = await store.get_setting(setting_key(task_id), None)
    data: Any = raw
    for _ in range(4):
        if isinstance(data, str):
            if not data.strip():
                data = None
                break
            with contextlib.suppress(Exception):
                data = json.loads(data)
                continue
            break
        break
    if isinstance(data, Mapping):
        recs = data.get("records")
        if isinstance(recs, list):
            clean = [dict(r) for r in recs if isinstance(r, Mapping)]
            seq = data.get("seq")
            try:
                seq_i = int(seq)
            except (TypeError, ValueError):
                seq_i = 0
            ids = []
            for r in clean:
                with contextlib.suppress(Exception):
                    ids.append(int(r.get("id") or 0))
            return {
                "schema": 1,
                "task_id": str(data.get("task_id") or task_id),
                "seq": max([seq_i, *ids, len(clean)]),
                "records": clean,
                "updated_at": str(data.get("updated_at") or ""),
            }
    if isinstance(data, list):
        clean = [dict(r) for r in data if isinstance(r, Mapping)]
        ids = []
        for r in clean:
            with contextlib.suppress(Exception):
                ids.append(int(r.get("id") or 0))
        return {"schema": 1, "task_id": str(task_id), "seq": max([*ids, len(clean)]),
                "records": clean, "updated_at": ""}
    return _empty_doc(task_id)


async def _save_doc(store: Any, task_id: str, doc: dict[str, Any]) -> None:
    doc["task_id"] = str(task_id or "")
    doc["updated_at"] = _now_iso()
    await store.set_setting(setting_key(task_id), doc)


async def current_target_version(store: Any, task_id: str) -> dict[str, Any]:
    """当前目标版本信息（来自 ``targets.current_target_epoch``）。

    返回 ``{"version": "epoch:N"|显式版本|"", "epoch": N|None, "addrs": [...]}``。
    未登记过目标世代时 version 为空；此时只能靠调用方显式传 version 才能判失效。
    """
    info: dict[str, Any] = {"version": "", "epoch": None, "addrs": []}
    with contextlib.suppress(Exception):
        from qsight.core import targets as _tg

        cur = await _tg.current_target_epoch(store, task_id) or {}
        if isinstance(cur, Mapping) and cur:
            epoch = int(cur.get("epoch") or 0)
            ver = str(cur.get("version") or cur.get("fingerprint") or "").strip()
            if not ver and epoch > 0:
                ver = f"epoch:{epoch}"
            info = {
                "version": ver,
                "epoch": epoch or None,
                "addrs": [str(a) for a in (cur.get("addrs") or []) if str(a).strip()],
            }
    return info


def _version_match(rec: Mapping[str, Any], v: str, e: int | None) -> bool:
    rv = str(rec.get("version") or "").strip()
    re_: int | None = None
    with contextlib.suppress(Exception):
        re_ = int(rec.get("epoch")) if rec.get("epoch") is not None else None
    # 世代变化永远算失效（即使显式 version 没变）。
    if e is not None and re_ is not None and re_ != e:
        return False
    # 自动版本（epoch:N）以 epoch 为准：同一 epoch 内的显式版本记录仍有效。
    if v.startswith("epoch:") and e is not None and re_ == e:
        return True
    if v and rv:
        return rv == v
    if e is not None:
        # 显式按 epoch 校验时，没有 epoch 的旧记录无法证明同世代 -> 失效（fail-closed）
        return re_ is not None and re_ == e
    if v:
        return False              # 当前有版本、记录没版本 -> 视为旧证据
    return True


async def _refresh_validity(store: Any, task_id: str, *, version: str | None = None,
                            epoch: int | None = None, reason: str = "") -> list[int]:
    """把与当前 version/epoch 不符的 active 记录标成 invalidated。"""
    v = str(version or "").strip()
    e: int | None
    try:
        e = int(epoch) if epoch not in (None, 0, "") else None
    except (TypeError, ValueError):
        e = None
    if not v and e is None:
        return []
    doc = await _load_doc(store, task_id)
    changed: list[int] = []
    now = _now_iso()
    for rec in doc["records"]:
        if str(rec.get("state") or "active") == "invalidated":
            continue
        if _version_match(rec, v, e):
            continue
        cur_label = v or f"epoch:{e}"
        old_label = str(rec.get("version") or "") or (
            f"epoch:{rec.get('epoch')}" if rec.get("epoch") is not None else "未登记")
        rec["state"] = "invalidated"
        rec["invalidated_at"] = now
        rec["invalidation_reason"] = (
            str(reason).strip()
            or f"目标版本/世代变化（证据版本 {old_label} ≠ 当前 {cur_label}）；旧负证据不得再作为 closed"
        )
        with contextlib.suppress(Exception):
            changed.append(int(rec.get("id") or 0))
    if changed:
        await _save_doc(store, task_id, doc)
    return changed


async def invalidate_stale(store: Any, task_id: str, *, version: str | None = None,
                           epoch: int | None = None, reason: str = "") -> list[int]:
    """目标版本/世代变化时让旧负证据失效；返回本次失效的 id 列表。

    不传 version/epoch 时自动读 ``targets.current_target_epoch``（推荐：容器重启后
    ``bump_target_epoch`` 会推进 epoch）。当前没有任何版本信息时不做失效（无从判断）。
    """
    v = str(version).strip() if version is not None else ""
    e = epoch
    if not v and e in (None, 0, ""):
        info = await current_target_version(store, task_id)
        v = str(info.get("version") or "")
        e = info.get("epoch")
    return await _refresh_validity(store, task_id, version=v or None, epoch=e, reason=reason)


async def invalidate_all(store: Any, task_id: str, *, reason: str = "target restarted") -> list[int]:
    """显式"目标重启"信号：无论版本是否变化，全部 active 负证据立刻失效。"""
    doc = await _load_doc(store, task_id)
    changed: list[int] = []
    now = _now_iso()
    for rec in doc["records"]:
        if str(rec.get("state") or "active") == "invalidated":
            continue
        rec["state"] = "invalidated"
        rec["invalidated_at"] = now
        rec["invalidation_reason"] = str(reason or "target restarted")
        with contextlib.suppress(Exception):
            changed.append(int(rec.get("id") or 0))
    if changed:
        await _save_doc(store, task_id, doc)
    return changed


async def invalidate_on_target_change(store: Any, task_id: str, *, version: str | None = None,
                                      epoch: int | None = None, reason: str = "") -> list[int]:
    """``invalidate_stale`` 的语义别名（供"目标变化"调用点使用）。"""
    return await invalidate_stale(store, task_id, version=version, epoch=epoch, reason=reason)


async def invalidate_on_restart(store: Any, task_id: str, *, reason: str = "target restarted") -> list[int]:
    """``invalidate_all`` 的语义别名（供"目标重启"调用点使用）。"""
    return await invalidate_all(store, task_id, reason=reason)


# --------------------------------------------------------------------------- #
# 记录与查询
# --------------------------------------------------------------------------- #
async def record_negative(
    store: Any,
    task_id: str,
    *,
    target: str = "",
    host: str = "",
    port: int | None = None,
    endpoints: Any = None,
    params: Any = None,
    methods: Any = None,
    identities: Any = None,
    dimensions: Any = None,
    required_dimensions: Any = None,
    required_endpoints: Any = None,
    required_params: Any = None,
    required_methods: Any = None,
    required_identities: Any = None,
    attempts: int = 1,
    repetitions: int = 1,
    confidence: float = 0.5,
    conclusion: str = "",
    direction: str = "",
    candidate_id: Any = "",
    hypotheses: Any = None,
    uncovered: Any = None,
    version: str | None = None,
    epoch: int | None = None,
    timestamp: str | None = None,
    source: str = "",
    metadata: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """记录一条负证据并返回落库后的 dict（含派生 coverage/closure）。

    必需参数只有 ``store/task_id``；scope 字段都接受逗号列表/单个值。省略
    ``dimensions`` 时按 ``["baseline"]`` 记（最窄）；省略其它 scope 字段时只覆盖
    已声明的范围（不会被当成"全局已测"）。**版本/世代**：

    * 省略 ``version``/``epoch``：自动取当前 target epoch（``epoch:N``）；
    * 显式传 ``version``：按该版本标记，并把不同版本的旧记录置为失效；
    * 记录前先刷新失效，保证旧版本记录不会混进聚合。
    """
    tid = str(task_id or "").strip()
    if not tid:
        raise ValueError("task_id 不能为空")

    thost, tport = _parse_target(target)
    h = _norm_host(host) or thost
    p: int
    if port is None or port == "":
        p = int(tport or 0)
    else:
        try:
            p = int(port)
        except (TypeError, ValueError):
            p = int(tport or 0)
    if h and not p and tport:
        p = tport

    eps = _norm_endpoints(endpoints)
    ps = _norm_list(params)
    ms = _norm_list(methods, upper=True)
    ids = _norm_list(identities, lower=True)
    dims = _norm_list(dimensions, lower=True) or ["baseline"]
    attempts_i = _as_pos_int(attempts, 1)
    repetitions_i = _as_pos_int(repetitions, 1)
    conf = _as_confidence(confidence)

    info = await current_target_version(store, tid)
    if version is None and epoch is None:
        ver = str(info.get("version") or "")
        ep = info.get("epoch")
    elif version is None:
        ep = int(epoch) if epoch is not None else None
        ver = f"epoch:{ep}" if ep is not None else ""
    else:
        ver = str(version).strip()
        ep = int(epoch) if epoch is not None else info.get("epoch")

    # 版本变化先失效旧记录（否则旧 closed 会与新版本证据聚合）。
    await _refresh_validity(store, tid, version=ver or None, epoch=ep)

    cov = compute_coverage(
        dimensions=dims,
        required_dimensions=required_dimensions,
        endpoints=eps,
        required_endpoints=required_endpoints,
        params=ps,
        required_params=required_params,
        methods=ms,
        required_methods=required_methods,
        identities=ids,
        required_identities=required_identities,
        attempts=attempts_i,
        repetitions=repetitions_i,
    )
    closure = derive_closure(cov, dimensions=dims, attempts=attempts_i,
                             repetitions=repetitions_i, confidence=conf)

    ts = str(timestamp or "").strip()
    if not ts:
        ts = _now_iso()
    explicit_hyp = _norm_list([*(_iter_values(hypotheses)), *(_iter_values(uncovered))])
    target_label = f"{h}:{p}" if h and p else (h or "")
    scope = {
        "target": target_label,
        "host": h,
        "port": p,
        "endpoints": eps,
        "params": ps,
        "methods": ms,
        "identities": ids,
        "dimensions": dims,
    }
    rec: dict[str, Any] = {
        "id": 0,
        "task_id": tid,
        # 方向：显式标签 + 派生 key（key 不包含 dimension，便于"同方向新维度"）
        "direction": str(direction or "").strip()[:300],
        "direction_key": direction_key(host=h, port=p, endpoints=eps, params=ps,
                                       methods=ms, identities=ids, direction=direction),
        "scope": scope,
        "target": target_label,
        "host": h,
        "port": p,
        "endpoints": eps,
        "params": ps,
        "methods": ms,
        "identities": ids,
        "dimensions": dims,
        "required_dimensions": cov["dimensions"]["required"],
        "required_endpoints": cov["endpoints"]["required"],
        "required_params": cov["params"]["required"],
        "required_methods": cov["methods"]["required"],
        "required_identities": cov["identities"]["required"],
        "attempts": attempts_i,
        "repetitions": repetitions_i,
        "coverage": cov,
        "confidence": conf,
        "conclusion": str(conclusion or "").strip()[:4000],
        "hypotheses": explicit_hyp,
        "timestamp": ts,
        "version": ver,
        "epoch": ep,
        "candidate_id": str(candidate_id).strip() if candidate_id not in (None, "") else "",
        "source": str(source or "").strip()[:160],
        "closure": closure,
        "closure_level": closure,
        "state": "active",
        "invalidated_at": None,
        "invalidation_reason": "",
    }
    if metadata:
        with contextlib.suppress(Exception):
            rec["metadata"] = json.loads(json.dumps(dict(metadata), ensure_ascii=False))

    doc = await _load_doc(store, tid)
    seq = int(doc.get("seq") or 0) + 1
    rec["id"] = seq
    doc["seq"] = seq
    doc["records"].append(rec)
    await _save_doc(store, tid, doc)
    return rec


# 语义别名（供调用方按习惯选择）
add_negative = record_negative
record = record_negative


async def load_negatives(
    store: Any,
    task_id: str,
    *,
    valid_only: bool = True,
    version: str | None = None,
    epoch: int | None = None,
    direction: str = "",
    candidate_id: Any = None,
) -> list[dict[str, Any]]:
    """读取负证据（默认只返回 active；会先按当前目标版本刷新失效）。"""
    await invalidate_stale(store, task_id, version=version, epoch=epoch)
    doc = await _load_doc(store, task_id)
    recs = [dict(r) for r in doc["records"]]
    if valid_only:
        recs = [r for r in recs if str(r.get("state") or "active") != "invalidated"]
    if direction:
        d = _norm_text(direction)
        recs = [r for r in recs
                if d in (_norm_text(r.get("direction")), _norm_text(r.get("direction_key")))]
    if candidate_id not in (None, ""):
        cid = str(candidate_id)
        recs = [r for r in recs if str(r.get("candidate_id") or "") == cid]
    return recs


list_negatives = load_negatives


async def get_negative(store: Any, task_id: str, negative_id: Any) -> dict[str, Any] | None:
    """按 id 取一条（含已失效记录，便于审计/重测）。"""
    for rec in await load_negatives(store, task_id, valid_only=False):
        if str(rec.get("id")) == str(negative_id):
            return rec
    return None


# --------------------------------------------------------------------------- #
# 聚合（同一方向的多条窄负证据 -> 方向级 coverage/closure）
# --------------------------------------------------------------------------- #
def _union_lists(records: Iterable[Mapping[str, Any]], key: str, *,
                 normalizer: Any = None, upper: bool = False, lower: bool = False) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for rec in records:
        if key == "endpoints":
            vals = _norm_endpoints(rec.get(key))
        else:
            vals = _norm_list(rec.get(key), upper=upper, lower=lower)
        for v in vals:
            k = normalizer(v) if normalizer else v
            if not k or k in seen:
                continue
            seen.add(k)
            out.append(v)
    return out


def _record_group_key(rec: Mapping[str, Any]) -> tuple[str, int, str, str]:
    host = _norm_host(rec.get("host"))
    try:
        port = int(rec.get("port") or 0)
    except (TypeError, ValueError):
        port = 0
    cid = str(rec.get("candidate_id") or "").strip()
    cid_key = "cid:" + cid if cid else ""
    d = _norm_text(rec.get("direction"))
    if d:
        return host, port, "dir:" + d, cid_key
    return host, port, "ep:" + _fallback_group_key(host, port, rec.get("endpoints")), cid_key


def aggregate_records(records: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """把 active 记录按方向聚合成方向级 closure 组（纯函数）。

    * 有显式 direction：按 (host, port, direction) 聚合（跨端点/参数/方法/身份）；
    * 无显式 direction：按 (host, port, 端点集合) 聚合。
    * union 所有 tested/required scope，attempts/repetitions 求和，confidence 取最小值；
      union 覆盖完整后才可能 closed。
    """
    buckets: dict[tuple[str, int, str, str], list[dict[str, Any]]] = {}
    for rec in records or []:
        if not isinstance(rec, Mapping):
            continue
        if str(rec.get("state") or "active") == "invalidated":
            continue
        buckets.setdefault(_record_group_key(rec), []).append(dict(rec))

    groups: list[dict[str, Any]] = []
    for key, recs in buckets.items():
        host, port, _, _ = key
        group_cid = str(recs[0].get("candidate_id") or "")
        direction = next((str(r.get("direction") or "").strip()
                          for r in recs if str(r.get("direction") or "").strip()), "")
        eps = _union_lists(recs, "endpoints", normalizer=_endpoint_key)
        ps = _union_lists(recs, "params")
        ms = _union_lists(recs, "methods", upper=True)
        ids = _union_lists(recs, "identities", lower=True)
        dims = _union_lists(recs, "dimensions", lower=True)
        req_dims = _union_lists(recs, "required_dimensions", lower=True)
        req_eps = _union_lists(recs, "required_endpoints", normalizer=_endpoint_key)
        req_ps = _union_lists(recs, "required_params")
        req_ms = _union_lists(recs, "required_methods", upper=True)
        req_ids = _union_lists(recs, "required_identities", lower=True)
        attempts = sum(_as_pos_int(r.get("attempts"), 1) for r in recs)
        repetitions = sum(_as_pos_int(r.get("repetitions"), 1) for r in recs)
        confidence = min((_as_confidence(r.get("confidence"), 0.0) for r in recs), default=0.0)
        cov = compute_coverage(
            dimensions=dims,
            required_dimensions=req_dims,
            endpoints=eps,
            required_endpoints=req_eps,
            params=ps,
            required_params=req_ps,
            methods=ms,
            required_methods=req_ms,
            identities=ids,
            required_identities=req_ids,
            attempts=attempts,
            repetitions=repetitions,
        )
        closure = derive_closure(cov, dimensions=dims, attempts=attempts,
                                 repetitions=repetitions, confidence=confidence)
        hypotheses = _union_lists(recs, "hypotheses")
        conclusions = []
        for r in recs:
            c = str(r.get("conclusion") or "").strip()
            if c and c not in conclusions:
                conclusions.append(c)
        rec_ids: list[int] = []
        for r in recs:
            with contextlib.suppress(Exception):
                rec_ids.append(int(r.get("id") or 0))
        rec_ids = [i for i in rec_ids if i]
        target_label = f"{host}:{port}" if host and port else (host or "")
        dkey = direction or _fallback_group_key(host, port, eps)
        scope = {
            "target": target_label,
            "host": host,
            "port": port,
            "endpoints": eps,
            "params": ps,
            "methods": ms,
            "identities": ids,
            "dimensions": dims,
        }
        groups.append({
            "direction": direction,
            "direction_key": _norm_text(dkey) if direction else dkey,
            "direction_explicit": bool(direction),
            "target": target_label,
            "host": host,
            "port": port,
            "scope": scope,
            "endpoints": eps,
            "params": ps,
            "methods": ms,
            "identities": ids,
            "dimensions": dims,
            "required_dimensions": cov["dimensions"]["required"],
            "required_endpoints": cov["endpoints"]["required"],
            "required_params": cov["params"]["required"],
            "required_methods": cov["methods"]["required"],
            "required_identities": cov["identities"]["required"],
            "attempts": attempts,
            "repetitions": repetitions,
            "confidence": confidence,
            "coverage": cov,
            "closure": closure,
            "closure_level": closure,
            "conclusion": "；".join(conclusions[:3]),
            "conclusions": conclusions,
            "hypotheses": hypotheses,
            "ids": sorted(rec_ids),
            "records": recs,
            "count": len(recs),
            "candidate_id": group_cid,
            "state": "active",
            "latest_timestamp": max((str(r.get("timestamp") or "") for r in recs), default=""),
            "version": (str(recs[0].get("version") or "") if len({str(r.get("version") or "") for r in recs}) == 1
                        else "mixed"),
        })
    groups.sort(key=lambda g: (_CLOSURE_RANK.get(str(g.get("closure")), 0),
                               -max(g.get("ids") or [0])))
    return groups


async def direction_closures(store: Any, task_id: str, *, version: str | None = None,
                             epoch: int | None = None) -> list[dict[str, Any]]:
    """当前 active 负证据按方向聚合后的 closure 视图（closed 在前）。"""
    recs = await load_negatives(store, task_id, valid_only=True, version=version, epoch=epoch)
    return aggregate_records(recs)


direction_groups = direction_closures


async def summary(store: Any, task_id: str, *, version: str | None = None,
                  epoch: int | None = None) -> dict[str, Any]:
    """台账概览：active/invalidated 计数、方向组、当前目标版本。"""
    recs = await load_negatives(store, task_id, valid_only=False, version=version, epoch=epoch)
    invalid = [r for r in recs if str(r.get("state") or "active") == "invalidated"]
    active = [r for r in recs if str(r.get("state") or "active") != "invalidated"]
    groups = aggregate_records(active)
    info = await current_target_version(store, task_id)
    return {
        "active": len(active),
        "invalidated": len(invalid),
        "total": len(recs),
        "groups": groups,
        "closed": [g for g in groups if g.get("closure") == "closed"],
        "current_version": info.get("version") or "",
        "current_epoch": info.get("epoch"),
        "setting_key": setting_key(task_id),
    }


# --------------------------------------------------------------------------- #
# 候选拦截
# --------------------------------------------------------------------------- #
def _candidate_view(candidate: Any, *, host: Any = None, port: Any = None,
                    endpoint: Any = None, endpoints: Any = None, params: Any = None,
                    methods: Any = None, identities: Any = None, dimension: Any = None,
                    dimensions: Any = None, direction: Any = None,
                    hypothesis: Any = None, candidate_id: Any = None) -> dict[str, Any]:
    cand: dict[str, Any] = {}
    if isinstance(candidate, Mapping):
        cand = dict(candidate)
    elif isinstance(candidate, str):
        cand = {"direction": candidate}
    scope = cand.get("scope") if isinstance(cand.get("scope"), Mapping) else {}

    def pick(*keys: str) -> Any:
        for key in keys:
            for src in (cand, scope):
                if key in src and src[key] not in (None, ""):
                    return src[key]
        return None

    c_host = host if host not in (None, "") else pick("host", "target_host")
    c_port = port if port not in (None, "") else pick("port", "target_port")
    c_eps = endpoints if endpoints is not None else pick("endpoints")
    if c_eps is None:
        c_eps = []
    if endpoint not in (None, ""):
        c_eps = [*_iter_values(c_eps), endpoint]
    c_eps = _norm_endpoints(c_eps)
    raw_url = pick("url")
    url_params: list[str] = []
    if raw_url:
        with contextlib.suppress(Exception):
            u = urlsplit(str(raw_url) if "://" in str(raw_url) else "http://" + str(raw_url))
            if not c_host:
                c_host = u.hostname or ""
            if c_port in (None, "", 0):
                c_port = u.port or (443 if u.scheme == "https" else 80 if u.scheme == "http" else 0)
            if not c_eps and (u.path or ""):
                c_eps = _norm_endpoints([u.path])
            if u.query:
                url_params = list(parse_qs(u.query, keep_blank_values=True).keys())
    t_host, t_port = _parse_target(pick("target"))
    c_host = _norm_host(c_host) or t_host
    if c_port in (None, ""):
        c_port = t_port
    try:
        c_port_i = int(c_port or 0)
    except (TypeError, ValueError):
        c_port_i = 0
    if not c_eps:
        c_eps = _norm_endpoints(pick("endpoint", "path"))
    c_params = params if params is not None else pick("params", "param")
    if url_params:
        c_params = [*_iter_values(c_params), *url_params]
    c_methods = methods if methods is not None else pick("methods", "method")
    c_ids = identities if identities is not None else pick("identities", "identity")
    c_dims = dimensions if dimensions is not None else pick("dimensions")
    if c_dims is None:
        c_dims = []
    if dimension not in (None, ""):
        c_dims = [*_iter_values(c_dims), dimension]
    else:
        singular_dim = pick("dimension", "dim")
        if singular_dim not in (None, ""):
            c_dims = [*_iter_values(c_dims), singular_dim]
    c_direction = direction if direction not in (None, "") else pick("direction")
    c_hyp = hypothesis if hypothesis not in (None, "") else pick("hypothesis", "uncovered_hypothesis")
    c_cid = candidate_id if candidate_id not in (None, "") else pick("candidate_id", "finding_id")
    if c_cid in (None, "") and cand.get("id") not in (None, ""):
        c_cid = cand.get("id")
    return {
        "host": _norm_host(c_host),
        "port": c_port_i,
        "endpoints": c_eps,
        "params": _norm_list(c_params),
        "methods": _norm_list(c_methods, upper=True),
        "identities": _norm_list(c_ids, lower=True),
        "dimensions": _norm_list(c_dims, lower=True),
        "direction": str(c_direction or "").strip(),
        "hypothesis": str(c_hyp or "").strip(),
        "candidate_id": str(c_cid) if c_cid not in (None, "") else "",
    }


def _scope_subset(cand: Mapping[str, Any], group: Mapping[str, Any]) -> dict[str, list[str]]:
    """候选 scope 是否被组覆盖；返回未被覆盖的增量（空 dict 即完全覆盖）。"""
    new: dict[str, list[str]] = {}
    c_eps = {_endpoint_key(e) for e in cand.get("endpoints") or []}
    g_eps = {_endpoint_key(e) for e in group.get("endpoints") or []}
    extra_eps = [e for e in cand.get("endpoints") or [] if _endpoint_key(e) not in g_eps]
    if extra_eps:
        new["endpoints"] = extra_eps
    for field in ("params", "methods", "identities", "dimensions"):
        g_vals = group.get(field) or []
        if field == "methods":
            g_set = {str(x).upper() for x in g_vals}
            extra = [x for x in cand.get(field) or [] if str(x).upper() not in g_set]
        elif field == "identities":
            g_set = {str(x).lower() for x in g_vals}
            extra = [x for x in cand.get(field) or [] if str(x).lower() not in g_set]
        else:
            g_set = {str(x) for x in g_vals}
            extra = [x for x in cand.get(field) or [] if str(x) not in g_set]
        if extra:
            new[field] = extra
    return new


def _direction_matches(cand: Mapping[str, Any], group: Mapping[str, Any]) -> bool:
    cd = _norm_text(cand.get("direction"))
    if cd:
        gd = _norm_text(group.get("direction"))
        gk = _norm_text(group.get("direction_key"))
        if group.get("direction_explicit"):
            return cd == gd or cd == gk
        if cd == gk:
            return True
        # 记录没显式 direction：候选给出 scope 时，按 fallback 聚合键比对
        fallback = _fallback_group_key(cand.get("host") or "", int(cand.get("port") or 0),
                                       cand.get("endpoints"))
        return bool(cand.get("endpoints")) and _norm_text(fallback) == gk
    if not any(cand.get(k) for k in ("endpoints", "params", "methods", "identities")):
        return False              # 无方向也无 scope：无法定位
    return True


async def evaluate_candidate(
    store: Any,
    task_id: str,
    candidate: Mapping[str, Any] | str | None = None,
    *,
    host: Any = None,
    port: Any = None,
    endpoint: Any = None,
    endpoints: Any = None,
    params: Any = None,
    methods: Any = None,
    identities: Any = None,
    dimension: Any = None,
    dimensions: Any = None,
    direction: Any = None,
    hypothesis: Any = None,
    candidate_id: Any = None,
    version: str | None = None,
    epoch: int | None = None,
) -> dict[str, Any]:
    """评估一个候选是否被 closed 负证据拦下（详细版）。

    返回 ``{"blocked": bool, "allowed": bool, "reason", "by": [id...], "group",
    "uncovered_hypotheses": [...], "new_dimensions": [...], ...}``。
    只有 **closed** 的方向组才可能拦截；narrow/partial 永远不拦。
    候选的 host/port/端点/参数/方法/身份/维度若超出该组已测范围，则**不拦**
    （同方向的新维度视为可继续验证）。候选未给 host 时不拦（无法确认范围）。
    """
    cand = _candidate_view(
        candidate, host=host, port=port, endpoint=endpoint, endpoints=endpoints,
        params=params, methods=methods, identities=identities, dimension=dimension,
        dimensions=dimensions, direction=direction, hypothesis=hypothesis,
        candidate_id=candidate_id,
    )
    recs = await load_negatives(store, task_id, valid_only=True, version=version, epoch=epoch)
    cid = cand["candidate_id"]
    usable: list[dict[str, Any]] = []
    for r in recs:
        rcid = str(r.get("candidate_id") or "")
        if rcid and rcid != cid:
            continue
        usable.append(r)
    groups = aggregate_records(usable)

    near: list[dict[str, Any]] = []
    for g in groups:
        if not cand["host"] and g.get("host"):
            near.append({"group": g, "reason": "候选未给出目标 host，无法确认落在已封闭范围内"})
            continue
        if g.get("host") and cand["host"] != g.get("host"):
            continue
        if cand["port"] and int(g.get("port") or 0) and int(cand["port"]) != int(g.get("port")):
            continue
        if not _direction_matches(cand, g):
            continue
        # 显式列出的未覆盖假设：候选正好是它 -> 不拦（必须允许补测）
        if cand.get("hypothesis"):
            un = {_norm_text(x) for x in uncovered_hypotheses(g)}
            if _norm_text(cand["hypothesis"]) in un:
                near.append({"group": g, "reason": "候选属于台账显式列出的未覆盖假设，允许补测"})
                continue
        extra = _scope_subset(cand, g)
        if extra:
            near.append({"group": g, "reason": "候选超出已测范围（新维度/新入口/新参数/新身份/新方法），允许继续",
                         "extra": extra, "new_dimensions": extra.get("dimensions") or []})
            continue
        # 候选没写维度时视为"重复已封闭方向"；写了新维度会落在上面 extra 分支。
        if g.get("closure") != "closed":
            near.append({"group": g, "reason": f"该方向只有 {g.get('closure')} 级证据，未达 closed，不能拦截"})
            continue
        return {
            "blocked": True,
            "allowed": False,
            "reason": (f"命中 closed 负证据组（{len(g.get('ids') or [])} 条记录，"
                       f"覆盖 {len(g.get('dimensions') or [])} 个已测维度）；"
                       "同一方向同一已测维度不要重复；换未测维度/参数可继续"),
            "by": list(g.get("ids") or []),
            "group": g,
            "uncovered_hypotheses": uncovered_hypotheses(g),
            "new_dimensions": [],
            "candidate": cand,
        }

    # 未拦截：挑最接近的 closed/near 组给出未覆盖假设提示
    near.sort(key=lambda x: _CLOSURE_RANK.get(str(x["group"].get("closure")), 0), reverse=True)
    best = near[0] if near else None
    new_dims = list((best or {}).get("new_dimensions") or [])
    if best and not new_dims:
        new_dims = [d for d in cand.get("dimensions") or []
                    if d not in (best["group"].get("dimensions") or [])]
    if best:
        reason = str(best.get("reason") or "未被 closed 负证据覆盖")
        unc = uncovered_hypotheses(best["group"])
    else:
        reason = "没有 closed 负证据覆盖该候选"
        unc = []
    return {
        "blocked": False,
        "allowed": True,
        "reason": reason,
        "by": [],
        "group": best.get("group") if best else None,
        "uncovered_hypotheses": unc,
        "new_dimensions": new_dims,
        "candidate": cand,
    }


async def can_block_candidate(
    store: Any,
    task_id: str,
    candidate: Mapping[str, Any] | str | None = None,
    **kw: Any,
) -> bool:
    """候选是否已被 closed 负证据拦下（bool；详见 :func:`evaluate_candidate`）。

    支持 ``can_block_candidate(store, tid, {"direction": "...", "dimension": "body",
    "host": "h", "port": 80, "endpoints": ["/x"], "params": ["q"]})``，也可用
    关键字参数（``direction=..., dimension=..., host=...``）。只返回 bool，避免
    调用方把 ``{"blocked": False}`` 误当 truthy。
    """
    res = await evaluate_candidate(store, task_id, candidate, **kw)
    return bool(res.get("blocked"))


# --------------------------------------------------------------------------- #
# planner 上下文
# --------------------------------------------------------------------------- #
def _scope_line(g: Mapping[str, Any]) -> str:
    bits: list[str] = []
    if g.get("target"):
        bits.append(str(g["target"]))
    if g.get("endpoints"):
        bits.append("端点 " + ",".join(str(x) for x in g["endpoints"][:4]))
    if g.get("params"):
        bits.append("参数 " + ",".join(str(x) for x in g["params"][:6]))
    if g.get("methods"):
        bits.append("方法 " + ",".join(str(x) for x in g["methods"][:6]))
    if g.get("identities"):
        bits.append("身份 " + ",".join(str(x) for x in g["identities"][:4]))
    return "｜".join(bits) or "（未限定）"


async def planner_context(store: Any, task_id: str, *, limit: int = 8,
                          max_chars: int = 2400, version: str | None = None,
                          epoch: int | None = None) -> str:
    """给 planner 的负证据区块（无记录时返回空串，避免注入噪音）。

    包含：closed 方向（仅已测范围，禁止重复）、partial/narrow 方向（不能当 closed）、
    每条方向的**显式未覆盖假设**（调用方传入的 ``hypotheses`` + 自动推导的缺口）、
    以及失效记录提示（目标重启/版本变化后必须重测）。
    """
    recs = await load_negatives(store, task_id, valid_only=False, version=version, epoch=epoch)
    if not recs:
        return ""
    active = [r for r in recs if str(r.get("state") or "active") != "invalidated"]
    invalid = [r for r in recs if str(r.get("state") or "active") == "invalidated"]
    groups = aggregate_records(active)
    if not groups and not invalid:
        return ""

    lines = ["## 负证据台账（Negative Evidence；覆盖不完整就不算 closed）"]
    if invalid:
        info = await current_target_version(store, task_id)
        cur = str(info.get("version") or "") or "（未登记目标世代）"
        lines.append(
            f"- **已失效 {len(invalid)} 条**（目标重启/版本变化，当前版本 {cur}）："
            "旧结论**不得再当作 closed**，也不能据此跳过重测；相关方向必须在新版本上重新取证据。")
        seen: set[str] = set()
        for r in invalid:
            c = str(r.get("conclusion") or "").strip()
            if c and c not in seen:
                seen.add(c)
                lines.append(f"  - 旧结论（已失效，需重测）：{c[:100]}")
            if len(seen) >= 3:
                break
    if groups:
        lines.append(
            "- 规则：`[CLOSED]` 只在**已测范围/维度**内禁止重复同一请求形状；"
            "同方向换未覆盖的维度/参数/入口/身份/方法仍可继续，不算重复。"
            "`[PARTIAL]`/`[NARROW]` 只是未测全的负线索，**不能当 closed**，"
            "必须按下面列出的未覆盖假设补测或换方向。")
        for g in groups[: max(0, int(limit))]:
            closure = str(g.get("closure") or "narrow")
            tag = "CLOSED" if closure == "closed" else closure.upper()
            dlabel = str(g.get("direction") or g.get("direction_key") or "（未命名方向）")
            dims = list(g.get("dimensions") or [])
            lines.append(
                f"- [{tag}] 方向「{dlabel[:80]}」｜{_scope_line(g)}｜"
                f"已测维度 {','.join(dims) or '—'}（{len(dims)} 个）｜"
                f"尝试 {int(g.get('attempts') or 0)} × 重复 {int(g.get('repetitions') or 0)}｜"
                f"置信 {float(g.get('confidence') or 0):.2f}｜证据 {int(g.get('count') or 0)} 条")
            concl = str(g.get("conclusion") or "").strip()
            if concl:
                lines.append(f"  - 结论：{concl[:160]}")
            unc = uncovered_hypotheses(g)
            if unc:
                shown = unc[:7]
                more = f"；…另 {len(unc) - len(shown)} 条" if len(unc) > len(shown) else ""
                lines.append(
                    "  - 未覆盖假设（**未覆盖，不得当作 closed 跳过；可在同方向继续验证**）："
                    + "；".join(str(x) for x in shown) + more)
            elif closure != "closed":
                lines.append("  - 未覆盖假设：未登记；仍需按 required 范围补测后才能 closed。")
    else:
        lines.append("- 暂无有效 closed 方向；旧负证据已失效，不能阻止任何候选。")
    text = "\n".join(lines)
    try:
        cap = int(max_chars)
    except (TypeError, ValueError):
        cap = 2400
    if cap > 0 and len(text) > cap:
        text = text[: max(0, cap - 18)].rstrip() + "\n…（负证据台账已截断）"
    return text


render = planner_context
render_planner_context = planner_context
