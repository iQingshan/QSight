"""Persistent operator approval for out-of-scope egress targets.

``egress_policy`` reports a public out-of-scope host (or a disallowed port) as
``allowed=False, approval_required=True``.  This module turns that marker into
the existing ``operator_handoff`` state machine (phase ``egress``):

* :func:`request_egress_approval` consults the task's egress handoffs and, on
  first encounter of a target, opens one ``pending`` record carrying the
  structured resource ``{host, port, scheme}``.  It returns ``(False, record)``
  until an operator approves it; only an ``approved`` record returns ``True``.
* :func:`approved_override` is the read-only check used by the transport
  guard (``ToolContext._egress_guard``) so an approved exception also passes
  the per-hop gate.

One record is kept per ``(task_id, host, port)``.  ``denied`` and
``handed_back`` are terminal for that target -- no new request is opened
automatically, so an operator's refusal is not turned into queue spam.  Every
read/write error is treated as "not approved" (fail-closed).
"""

from __future__ import annotations

import asyncio
import json
import re
from datetime import datetime, timezone
from typing import Any

from qsight.core import operator_handoff as oh
from qsight.core.egress_policy import EgressDecision

__all__ = [
    "EGRESS_PHASE",
    "approved_override",
    "approved_egress_grants",
    "approved_grants_block",
    "reopen_egress_denied_intents",
    "request_egress_approval",
    "target_key",
]

EGRESS_PHASE = "egress"
REQUESTED_BY = "agent:egress"

# Serializes the "look up, else open" step so concurrent http_request calls for
# the same target do not create duplicate pending handoffs.  Only the rare
# first-encounter path takes it.
_OPEN_LOCK = asyncio.Lock()


def target_key(decision: EgressDecision) -> dict[str, Any] | None:
    """The task-scoped resource an approval covers: normalized host + port."""
    host = str(getattr(decision, "host", "") or "").strip().lower()
    if not host:
        return None
    port = getattr(decision, "port", None)
    if isinstance(port, bool) or not isinstance(port, int):
        port = None
    return {
        "host": host,
        "port": port,
        "scheme": str(getattr(decision, "scheme", "") or "").strip().lower(),
    }


def _record_port(rec: dict) -> int | None | str:
    """Return the stored port, or the sentinel ``'bad'`` when malformed."""
    target = rec.get("target")
    if not isinstance(target, dict):
        return "bad"
    port = target.get("port")
    if port is None:
        return None
    if isinstance(port, bool):
        return "bad"
    try:
        value = int(port)
    except (TypeError, ValueError):
        return "bad"
    return value if value == port else "bad"


def _matches(rec: dict, key: dict[str, Any]) -> bool:
    if rec.get("phase") != EGRESS_PHASE:
        return False
    target = rec.get("target")
    if not isinstance(target, dict):
        return False
    host = str(target.get("host") or "").strip().lower()
    port = _record_port(rec)
    return host == key["host"] and port != "bad" and port == key["port"]


async def _latest(store: Any, task_id: str, key: dict[str, Any]) -> dict | None:
    """Newest egress handoff for this task + target, or ``None``."""
    records = await oh.list_handoffs(store, task_id=task_id)
    for rec in records:                       # newest first
        if _matches(rec, key):
            return rec
    return None


async def approved_override(store: Any, task_id: Any, decision: EgressDecision) -> bool:
    """True only for an approval-required decision covered by an approved record."""
    try:
        if getattr(decision, "allowed", False):
            return False
        if not getattr(decision, "approval_required", False):
            return False
        tid = str(task_id or "").strip()
        if not tid:
            return False
        key = target_key(decision)
        if key is None:
            return False
        rec = await _latest(store, tid, key)
        return bool(rec is not None and rec.get("status") == oh.STATUS_APPROVED)
    except Exception:                         # noqa: BLE001 - fail closed on any store error
        return False


async def approved_egress_grants(store: Any, task_id: Any) -> list[dict[str, Any]]:
    """The task's *live* approved egress grants, newest record per host+port.

    Mirrors :func:`approved_override`'s lookup: the newest egress handoff for a
    host+port decides, so a later ``handed_back``/``denied`` record removes the
    grant.  Read errors return ``[]`` (never surface an unapproved target).
    """
    try:
        tid = str(task_id or "").strip()
        if not tid:
            return []
        records = await oh.list_handoffs(store, task_id=tid)
    except Exception:                         # noqa: BLE001 - fail closed
        return []
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, int | None]] = set()
    for rec in records:                       # newest first
        if rec.get("phase") != EGRESS_PHASE:
            continue
        target = rec.get("target")
        if not isinstance(target, dict):
            continue
        host = str(target.get("host") or "").strip().lower()
        port = _record_port(rec)
        if not host or port == "bad":
            continue
        key = (host, port)
        if key in seen:
            continue
        seen.add(key)
        if rec.get("status") != oh.STATUS_APPROVED:
            continue
        out.append({
            "handoff_id": str(rec.get("id") or ""),
            "task_id": tid,
            "host": host,
            "port": port,
            "scheme": str(target.get("scheme") or "").strip().lower(),
            "approved_by": str(rec.get("approved_by") or ""),
            "approved_at": str(rec.get("approved_at") or ""),
        })
    out.sort(key=lambda g: (g["host"], g["port"] if g["port"] is not None else -1))
    return out


def _grant_place(grant: dict[str, Any]) -> str:
    host, port = grant["host"], grant.get("port")
    return f"{host}:{port}" if port is not None else host


async def approved_grants_block(store: Any, task_id: Any) -> str:
    """Model-facing planner block for approved egress grants ('' when none)."""
    grants = await approved_egress_grants(store, task_id)
    if not grants:
        return ""
    lines = ["## 已批准的出网例外（操作员已批准，权威状态：目标现在允许访问）"]
    for g in grants:
        place = _grant_place(g)
        scheme = g.get("scheme") or ""
        url = f"{scheme}://{place}" if scheme else place
        by = f"，批准人 {g['approved_by']}" if g.get("approved_by") else ""
        lines.append(
            f"- 目标 host=`{g['host']}` port=`{g['port']}`（`{place}`），审批单 `{g['handoff_id']}` "
            f"status=approved{by}：**该目标现在允许访问（allowed）**。"
            f"直接对 `{url}/...` 调用 http_request / probe_many 等工具即可；"
            "工具层会按该审批单自动放行同一 host+端口，不需要再次申请审批。"
        )
    lines.append(
        "- 以上目标**不再属于“越界 / 端口不在授权范围 / 未授权”**：禁止再把它们写成越界、"
        "端口不允许或据此跳过；本轮应把已批准目标上的后续验证（接口侦察、登录/鉴权、"
        "注入、越权等）作为可执行方向派单。"
    )
    lines.append(
        "- 之前因 port_not_allowed/越界被拦且命中上述目标的旧意图已被系统重新打开"
        "（摘要前缀含“已获出网审批”），直接继续执行即可。"
    )
    return "\n".join(lines)


# Markers of an egress denial.  The strong set are the policy's own codes/reasons
# (denial_text prefixes every denial with its code); the broad set is only used
# for intents already blocked, or already open (annotation only), where the old
# "out of scope" wording must be corrected.
_DENIAL_STRONG = (
    "port_not_allowed", "out_of_scope", "is not allowed for",
    "not in this task's egress allowlist", "不在当前任务出网范围",
)
_DENIAL_BROAD = _DENIAL_STRONG + (
    "越界", "不在授权", "未授权", "授权", "仅允许",
    "not allowed by task scope",
)


def _node_payload(node: dict) -> dict:
    p = node.get("payload")
    if isinstance(p, str):
        try:
            p = json.loads(p or "{}")
        except Exception:
            p = {}
    return p if isinstance(p, dict) else {}


def _mentions_grant_target(text: str, grant: dict[str, Any]) -> bool:
    low = text.lower()
    port = grant.get("port")
    port_match = bool(port is not None
                      and re.search(rf"(?<!\d){int(port)}(?!\d)", low))
    if grant["host"] in low:
        if port is None:
            return True
        if port_match:
            return True
        scheme = str(grant.get("scheme") or "").lower()
        default = {"http": 80, "https": 443}.get(scheme)
        if default is not None and int(port) == default:
            # a default-port URL is usually written without an explicit :port
            return re.search(rf"{re.escape(grant['host'])}:\d+", low) is None
        return False
    # Host omitted: only a distinctive non-default port can identify the target
    # (default ports appear in too many unrelated intents to be safe).
    if port is not None and int(port) not in (80, 443):
        return port_match
    return False


def _denies_grant(text: str, grant: dict[str, Any], state: str) -> bool:
    low = text.lower()
    if any(m in low for m in _DENIAL_STRONG):
        return True
    port = grant.get("port")
    if port is not None:
        p = int(port)
        if re.search(
            rf"(?:port|端口)\s*[:：]?\s*{p}(?!\d)[^\n]{{0,80}}?"
            r"(?:not allowed|不允许|未允许|不在允许|不可用)", low):
            return True
        if re.search(rf"not allowed[^\n]{{0,30}}(?:port|端口)\s*{p}(?!\d)", low):
            return True
    return state in {"blocked", "open"} and any(m in low for m in _DENIAL_BROAD)


def _grant_note(grant: dict[str, Any]) -> str:
    place = _grant_place(grant)
    scheme = grant.get("scheme") or ""
    url = f"{scheme}://{place}" if scheme else place
    return (f"【已获出网审批 {grant['handoff_id']}：{place} 现已允许访问（同 host+端口），"
            f"请直接对 {url} 重试并继续本意图，不要再判为越界】")


async def reopen_egress_denied_intents(store: Any, task_id: Any, *,
                                        max_reopen: int = 12) -> list[int]:
    """Re-open blocked/denied intents whose target now has an approved grant.

    Also annotates already-open intents so their worker is told the target is
    allowed and must be retried.  Returns the ids re-opened (state -> open).
    Writes are idempotent: a node already carrying the same grant is skipped.
    """
    try:
        grants = await approved_egress_grants(store, task_id)
        if not grants:
            return []
        nodes = await store.list_nodes(str(task_id), kind="intent", limit=2000)
    except Exception:                         # noqa: BLE001 - never break planning
        return []
    reopened: list[int] = []
    for node in nodes:                        # newest first
        state = str(node.get("state") or "")
        if state not in {"blocked", "done", "expired", "open"}:
            continue
        payload = _node_payload(node)
        summary = str(node.get("summary") or "")
        blob = "\n".join((
            summary, str(node.get("detail") or ""),
            str(payload.get("blocked_reason") or ""), str(payload.get("blocked_kind") or ""),
            json.dumps(payload.get("self_eval") or {}, ensure_ascii=False),
        ))
        for grant in grants:
            if not _mentions_grant_target(blob, grant):
                continue
            prev = payload.get("egress_grant")
            if (isinstance(prev, dict)
                    and str(prev.get("handoff_id") or "") == grant["handoff_id"]
                    and prev.get("host") == grant["host"] and prev.get("port") == grant["port"]):
                continue                      # already re-opened/annotated for this grant
            if not _denies_grant(blob, grant, state):
                continue
            nid = int(node.get("id") or 0)
            if not nid:
                continue
            note = _grant_note(grant)
            new_summary = summary if note in summary else (note + " " + summary)[:400]
            payload["egress_grant"] = {
                "handoff_id": grant["handoff_id"], "host": grant["host"],
                "port": grant["port"], "scheme": grant.get("scheme") or "",
                "approved_by": grant.get("approved_by") or "",
            }
            if state == "open":
                await store.update_node(nid, summary=new_summary, payload=payload)
                break
            if len(reopened) >= max(0, int(max_reopen)):
                break
            payload.pop("blocked_kind", None)
            payload.pop("blocked_reason", None)
            payload.pop("lease_owner", None)
            payload.pop("lease_until", None)
            try:
                payload["priority"] = max(int(payload.get("priority") or 0), 100)
            except (TypeError, ValueError):
                payload["priority"] = 100
            payload["egress_grant"]["reopened"] = True
            stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
            await store.update_node(nid, state="open", summary=new_summary, payload=payload)
            # Refresh created_at: an old blocked intent must not be expired by the
            # backlog TTL before the next worker can pick it up again.
            try:
                await store._exec(
                    "UPDATE exploration_nodes SET created_at=?, updated_at=? WHERE id=?",
                    (stamp, stamp, nid))
            except Exception:                 # noqa: BLE001 - state/summary already updated
                pass
            reopened.append(nid)
            break
    return reopened


async def request_egress_approval(
    store: Any,
    task_id: Any,
    decision: EgressDecision,
    *,
    intent_id: Any = None,
    requested_by: str = REQUESTED_BY,
) -> tuple[bool, dict | None]:
    """Consult the target's approval record, opening a pending one if absent.

    Returns ``(approved, record)``.  A decision that is not approval-required
    returns ``(False, None)``; any failure also returns ``(False, None)`` so
    the caller keeps denying.  The record is never created for hard denies
    (sensitive targets, invalid targets, disallowed schemes, ...).
    """
    try:
        if getattr(decision, "allowed", False):
            return True, None
        if not getattr(decision, "approval_required", False):
            return False, None
        tid = str(task_id or "").strip()
        if not tid:
            return False, None
        key = target_key(decision)
        if key is None:
            return False, None
        async with _OPEN_LOCK:
            rec = await _latest(store, tid, key)
            if rec is not None:
                return rec.get("status") == oh.STATUS_APPROVED, rec
            place = (f"{key['host']}:{key['port']}" if key["port"] is not None
                     else key["host"])
            rec = await oh.request_handoff(
                store,
                tid,
                EGRESS_PHASE,
                intent_id=intent_id,
                reason=(f"egress {getattr(decision, 'code', 'out_of_scope')}: "
                        f"{place} not allowed by task scope"),
                requested_by=requested_by or REQUESTED_BY,
                target=key,
            )
            return False, rec
    except Exception:                         # noqa: BLE001 - fail closed, never raise into a gate
        return False, None
