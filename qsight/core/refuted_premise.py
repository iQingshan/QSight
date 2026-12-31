"""反证前提（task-6）：记录 worker 实测推翻的前提，撤销依赖它的待执行意图，并在派单口拦截同死路重派。

真实任务 t_1a2cadd17c7：07:15:47 意图 #98 明确推翻「admin 密码为明文」，
但 #95/#97 仍分别于 07:20:03/07:21:19 被领取，继续「提取/取回 admin 口令」。

本模块刻意保守：

* 只有「admin/管理员 + 密码/口令 + 明文/哈希/提取/取回/phpmyadmin/dump」类反证才生效；
* 只拦仍声称「提取/取回/查询/上一步/明文/哈希」admin 口令/密码的候选意图；
* 重置 admin 密码后用已知值登录、用已有有效口令登录、只读 config.inc.php 均放行；
* 撤销只处理 open/pending/queued，跳过当前意图（running 的在途 worker 不被打断）。

推翻前提存在 settings key ``task.refuted_premises.<task_id>``（列表，最新在后）。
"""

from __future__ import annotations

import contextlib
import json
import re
from datetime import datetime, timezone
from typing import Any

SETTING_PREFIX = "task.refuted_premises."
#: 每任务最多保留的反证条数（足够覆盖一次任务的死路，又不会无限膨胀）。
MAX_RECORDS = 20

#: admin / 管理员（不用 \b：Python 的 \w 含中文，"admin密码" 在 n 与 密 之间没有 \b）。
_ADMIN_RE = re.compile(
    r"(?<![a-z0-9_])(?:admin|administrator)(?![a-z0-9_])|管理员|超级管理员|超管|后台账号|后台帐号",
    re.I)
_SECRET_RE = re.compile(r"密码|口令|password|passwd|pwd|passcode", re.I)

#: 反证文本必须点明「明文/哈希/提取/取回/phpMyAdmin/dump」之一，否则不当作 admin 口令前提的反证。
_REFUTE_SIGNAL_RE = re.compile(
    r"明文|哈希|散列|hash|提取|取回|查询|phpmyadmin|\bpma\b|dump|导出|拖库|掩码|masked|"
    r"decoy|假数据|select\s+password|password\s+from|users\s*表",
    re.I)

#: 候选意图仍声称在做这些动作 → 仍在围绕被推翻的前提打转。
_CAND_SIGNAL_RE = re.compile(
    r"提取|取回|查询|上一步|明文|哈希|散列|hash|select\s+password|password\s+from|"
    r"users\s*表|dump|拖库",
    re.I)

#: 合法出口 1：重置/设置新密码后用已知值登录（不拦）。
_RESET_RE = re.compile(
    r"重置|重设|改密|修改密码|password_reset|reset|设为|设置为|置为|新密码|新口令|"
    r"重置后|已重置|改成|改为|设置",
    re.I)

#: 合法出口 2：只读 config.inc.php 确认真实 admin 口令（任务目标明确允许的只读入口）。
_CONFIG_RE = re.compile(r"config\.inc\.php|config\.inc|/files/readsrc\.php", re.I)

#: 合法出口 3：明确使用「已有/已知/有效」口令登录；只有还伴随提取类动作词时才不算豁免
#: （避免「用上一步提取的口令（已知有效）」绕过）。
_KNOWN_RE = re.compile(r"已有|现有|已知|有效|既存|已重置|重置后", re.I)
_STRONG_SIGNAL_RE = re.compile(
    r"提取|取回|查询|上一步|哈希|散列|hash|select\s+password|password\s+from|"
    r"users\s*表|dump|拖库|phpmyadmin|\bpma\b",
    re.I)

#: 数据库/导出/phpMyAdmin 提取来源。命中时 config.inc.php 不再当"只读配置"豁免。
_DB_QUERY_RE = re.compile(
    r"phpmyadmin|\bpma\b|select\s+password|password\s+from|users\s*表|dump|拖库|数据库",
    re.I)


def setting_key(task_id: str) -> str:
    """settings key：``task.refuted_premises.<task_id>``。"""
    return f"{SETTING_PREFIX}{task_id}"


def _norm(text: Any) -> str:
    return re.sub(r"\s+", " ", str(text or "")).strip().lower()


def _as_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00")


def _refuted_is_admin_secret(refuted_text: str) -> bool:
    """反证是否属于「admin/管理员 口令/密码 的明文/哈希/提取」这一类。"""
    t = _norm(refuted_text)
    return bool(_ADMIN_RE.search(t) and _SECRET_RE.search(t) and _REFUTE_SIGNAL_RE.search(t))


def premise_matches(refuted_text: str, candidate_summary: str, *,
                    current_summary: str = "", hypothesis_match: bool = False) -> bool:
    """候选意图是否仍在依赖一条已被推翻的 admin 口令前提。

    ``current_summary`` 是做出反证的那条意图摘要，用于识别「上一步…」这类指代；
    ``hypothesis_match`` 表示候选与被推翻的假设同源（同 hypothesis id / 显式引用），
    此时允许候选不重复写 admin 字样，但仍必须同时出现口令词与提取类动作词。
    """
    ref = _norm(refuted_text)
    cand = _norm(candidate_summary)
    if not ref or not cand:
        return False
    if not _refuted_is_admin_secret(ref):
        return False

    # 合法出口 1：重置/设置新密码后登录。
    if _RESET_RE.search(cand):
        return False
    # 合法出口 2：只读 config.inc.php 确认真实 admin 口令（未混入 DB/dump/phpMyAdmin 提取）。
    if _CONFIG_RE.search(cand) and not _DB_QUERY_RE.search(cand):
        return False
    # 合法出口 3：用已有/已知/有效口令登录；仍带提取类动作词的不豁免。
    if _KNOWN_RE.search(cand) and not _STRONG_SIGNAL_RE.search(cand):
        return False

    # 候选必须仍与「口令/密码」有关。
    if not _SECRET_RE.search(cand):
        return False

    # 候选必须明确指向 admin 口令，或与同一被推翻假设同源。
    admin_ctx = bool(_ADMIN_RE.search(cand))
    if not admin_ctx and "上一步" in cand and _ADMIN_RE.search(_norm(current_summary)):
        admin_ctx = True
    if not admin_ctx and hypothesis_match:
        admin_ctx = True
    if not admin_ctx:
        # 必须真正指向 admin 口令（显式 admin/管理员、同假设，或"上一步"指代当前反证
        # 意图）。仅有 phpMyAdmin/DB 查询不算：用 svc_backup 等已知非管理员凭据读取
        # users 表作为影响证据是合法验证，不能被"admin 明文"反证误伤。
        return False

    return bool(_CAND_SIGNAL_RE.search(cand))


async def load_refuted_premises(store: Any, task_id: str) -> list[dict[str, Any]]:
    """读取本任务已记录的反证前提（读失败/格式不对一律当作空列表，不影响主流程）。"""
    try:
        raw = await store.get_setting(setting_key(task_id), [])
    except Exception:
        return []
    if isinstance(raw, str):
        with contextlib.suppress(Exception):
            raw = json.loads(raw)
    if not isinstance(raw, list):
        return []
    return [dict(item) for item in raw
            if isinstance(item, dict) and str(item.get("text") or "").strip()]


async def record_refuted_premise(store: Any, task_id: str, refuted_text: str, *,
                                 intent_id: int = 0, current_summary: str = "",
                                 hypothesis_tag: str = "") -> dict[str, Any] | None:
    """把 worker 的 ``refuted`` 结算成可查询的反证记录（同文本去重，最多保留 MAX_RECORDS 条）。"""
    text = str(refuted_text or "").strip()
    if not text:
        return None
    record = {
        "text": text[:600],
        "intent_id": _as_int(intent_id),
        "current_summary": str(current_summary or "")[:300],
        "hypothesis_tag": str(hypothesis_tag or "")[:240],
        "recorded_at": _now(),
    }
    rows = await load_refuted_premises(store, task_id)
    new_norm = _norm(text)
    merged: list[dict[str, Any]] = []
    replaced = False
    for row in rows:
        if _norm(row.get("text")) == new_norm:
            if replaced:
                continue
            merged.append(record)
            replaced = True
        else:
            merged.append(row)
    if not replaced:
        merged.append(record)
    merged = merged[-MAX_RECORDS:]
    with contextlib.suppress(Exception):
        await store.set_setting(setting_key(task_id), merged)
    return record


def _hypothesis_id(hypothesis_tag: str, explicit: int = 0) -> int:
    hid = _as_int(explicit)
    if hid:
        return hid
    m = re.search(r"(?:h#|#)\s*(\d+)", str(hypothesis_tag or ""), re.I)
    return _as_int(m.group(1)) if m else 0


async def cancel_dependent_intents(store: Any, task_id: str, refuted_text: str, *,
                                   current_intent_id: int = 0, current_summary: str = "",
                                   hypothesis_tag: str = "", hypothesis_id: int = 0,
                                   reason: str = "") -> list[int]:
    """撤销仍依赖被推翻前提的待执行意图。

    只处理 ``state in ('open', 'pending', 'queued')`` 的 intent；跳过当前 intent；
    已在 running 的在途 worker 不打断。逐个写 ``state='cancelled'``、detail、payload
    与 activity，返回被撤销的 intent id（升序）。
    """
    ref = str(refuted_text or "").strip()
    if not ref:
        return []
    cur_id = _as_int(current_intent_id)
    hid = _hypothesis_id(hypothesis_tag, hypothesis_id)
    rows: list[Any] = []
    # 直接查待执行三态，避免大任务里 list_nodes(limit=500) 截断掉较早的 open 意图；
    # 某些只实现公共接口的 store/测试替身没有 _fetchall，回退到 list_nodes 并在循环里过滤。
    with contextlib.suppress(Exception):
        rows = list(await store._fetchall(
            "SELECT id, summary, state, payload FROM exploration_nodes"
            " WHERE task_id=? AND kind='intent' AND state IN ('open','pending','queued')",
            (task_id,)) or [])
    if not rows:
        with contextlib.suppress(Exception):
            rows = list(await store.list_nodes(task_id, kind="intent", limit=500) or [])

    cancelled: list[int] = []
    for node in rows:
        if not isinstance(node, dict):
            with contextlib.suppress(Exception):
                node = dict(node)
            if not isinstance(node, dict):
                continue
        iid = _as_int(node.get("id"))
        if not iid or iid == cur_id:
            continue
        state = str(node.get("state") or "").strip().lower()
        if state not in ("open", "pending", "queued"):
            continue
        summary = str(node.get("summary") or "")
        payload = node.get("payload") or {}
        if not isinstance(payload, dict):
            payload = {}
        hyp_match = bool(
            hid and (
                _as_int(payload.get("hypothesis_id")) == hid
                or re.search(rf"(?:h#|#)\s*{hid}\b", summary, re.I)))
        if not premise_matches(ref, summary, current_summary=current_summary,
                               hypothesis_match=hyp_match):
            continue

        why = (str(reason or "").strip() or f"前提已被推翻，撤销依赖意图：{ref[:120]}")[:300]
        new_payload = dict(payload)
        new_payload.update({
            # gate_cancelled 让 churn/去重把它当"已取消、不再重派"，与既有取消口径一致。
            "gate_cancelled": why[:80],
            "cancelled_reason": why,
            "cancelled_at": _now(),
            "cancelled_by": "refuted_premise",
            "refuted_premise": ref[:300],
        })
        try:
            await store.update_node(iid, state="cancelled", detail=why, payload=new_payload)
        except Exception:
            continue
        cancelled.append(iid)
        with contextlib.suppress(Exception):
            await store.add_activity(
                task_id, iid, 0, "system", "前提被推翻，撤销依赖意图",
                f"#{iid} {summary[:160]}\n{why}\n依据：{ref[:300]}", kind="system")
    return sorted(cancelled)


async def refuted_premise_hit(store: Any, task_id: str,
                              candidate_summary: str) -> tuple[str, dict[str, Any]] | None:
    """派单闸门用：候选意图命中任意一条已记录反证时返回 ``(反证文本, 记录)``。"""
    cand = str(candidate_summary or "")
    if not cand.strip():
        return None
    for rec in await load_refuted_premises(store, task_id):
        ref = str(rec.get("text") or "")
        hyp_tag = str(rec.get("hypothesis_tag") or "")
        hid = _hypothesis_id(hyp_tag)
        hyp_match = bool(
            hid and re.search(rf"(?:h#|#)\s*{hid}\b", cand, re.I))
        if premise_matches(ref, cand,
                           current_summary=str(rec.get("current_summary") or ""),
                           hypothesis_match=hyp_match):
            return ref, rec
    return None
