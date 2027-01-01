"""Generic fact/state ledger (legacy compatibility + audit layer).

Every stateful fact is projected to:
  (subject, predicate) -> latest value/status, with append-only history.
This replaces keyword-specific "remember password reset" logic: ANY fact
whose predicate is recognized becomes a state card and supersedes stale state
with the same key.  Context builders show current active states, not a pile
of old free-text facts.

Canonical read/write path
-------------------------
The canonical state kernel is ``qsight.core.world_state_v2`` (entities /
world_state / state_history / hot_working_set, sourced from the
``evidence_events`` stream).  This module stays as a typed legacy/audit
projection: each ``ingest`` / ``invalidate_subject`` writes its fact_state row
and then projects the same transition into world_state with an event, so a
replay from events restores the canonical state without reading fact_state.
Planner/context readers use ``world_state_v2.get_hot`` / world_state; the
tables here are never dropped, they are kept for compatibility and audit.

Authority: ``ingest`` forwards source-kind authority to world_state
(fact=1 observation, finding=2 candidate, proof/verified=3).  Real
refutations (``invalidate_subject`` / ``invalidate_source``, also reached from
contradiction / belief-graph invalidation) always write authority 3 and carry
the invalidated evidence refs, so a later observation or candidate report can
never resurrect the refuted state.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import re
from typing import Any

# Generic predicate vocabulary (domain-level, not one task/one vuln).
_PREDICATES: list[tuple[str, re.Pattern[str]]] = [
    ("registration_state", re.compile(
        r"注册成功|注册完成|匿名.{0,10}(?:注册|创建账号)|创建账号|"
        r"saveValue.{0,20}success|初始密码", re.I)),
    ("credential_state", re.compile(
        r"(?:密码|password|口令).{0,12}(?:已|成功|完成|实际|已被).{0,8}(?:重置|修改|更改|更新|set|reset)|"
        r"UPDATE\s+users\s+SET\s+password|"
        r"(?:重置|修改|更改|更新).{0,8}(?:密码|password|口令).{0,12}(?:成功|完成|为\s*[A-Za-z0-9@!#$%_.-]+)", re.I)),
    ("login_outcome", re.compile(r"登录(?:成功|失败)|login\s+(?:success|failed)|用户名或密码错误", re.I)),
    ("session_state", re.compile(r"(?:会话|cookie|session|token|jwt).{0,20}(?:成功|建立|有效|无效|失败|已保存)|"
                                 r"(?:成功|建立|有效|无效|失败|已保存).{0,20}(?:会话|cookie|session|token)", re.I)),
    ("file_access", re.compile(r"读取(?:成功|到|了|出)|已读(?:取|到)|read_file|file_read|"
                               r"cat\s+/\S+.{0,20}(?:返回|=>|内容)", re.I)),
    ("upload_state", re.compile(r"上传(?:成功|完成|已上传)|upload(?:ed| success| complete)", re.I)),
    ("command_execution", re.compile(r"命令执行|rce|cmd=|任意命令|命令注入", re.I)),
    ("authz_state", re.compile(r"越权|未授权|idor|authz|身份差异|权限", re.I)),
    ("endpoint_state", re.compile(r"(?:可达|不可达|存活|开放).{0,16}(?:端口|服务|主机)|"
                                  r"(?:端口|服务|主机).{0,16}(?:可达|不可达|存活|开放)", re.I)),
    ("finding_state", re.compile(r"finding|已验证|已证伪|verified|discarded|candidate", re.I)),
]
_NEGATIVE = re.compile(r"失败|未命中|不存在|不可|无法|错误|未建立|no_result|not_reproduced|"
                       r"discarded|已否|未授权|拒绝|blocked|0\s*行|decoy|假命令|固定输出|"
                       r"仅回显|回显固定|不是\s*rce", re.I)
# Login outcome facts are projected onto credential status.  A compound fact
# that mixes success and failure (e.g. "admin/123123 仅主应用 /login 有效，
# phpMyAdmin 不成立") must not be broadcast to every credential with that
# username.  Real task t_1a2cb2a88f1 downgraded the verified /login admin
# session this way after a phpMyAdmin (MySQL) login failed.
_LOGIN_POS_RE = re.compile(
    r"登录成功|成功登录|login\s+success|logged\s+in\s+successfully|"
    r"(?<!无)有效(?!期)|可用|成功进入", re.I)
_LOGIN_NEG_RE = re.compile(
    r"登录失败|用户名或密码错误|access\s+denied|不成立|无效(?!期)|failed|"
    r"wrong\s+password|invalid\s+credentials|拒绝|未建立|仍.*登录页", re.I)
_LOGIN_PATH_RE = re.compile(
    r"(?<![\w/])(/(?:[\w\-]+/)*(?:do)?(?:login|log-in|signin|sign-in|signon|auth)(?:\.php)?)(?![\w.])",
    re.I)


def _login_outcome_scope(text: str) -> dict[str, Any] | None:
    """Return {ok, path} only for an unambiguous single-endpoint login outcome.

    Both positive and negative signals in one fact (compound comparison), or
    more than one distinct login endpoint, make the outcome ambiguous -> None.
    """
    t = str(text or "")
    pos = bool(_LOGIN_POS_RE.search(t))
    neg = bool(_LOGIN_NEG_RE.search(t))
    if pos == neg:                       # both present or neither present
        return None
    paths = {m.group(1).rstrip("/").lower() for m in _LOGIN_PATH_RE.finditer(t)}
    if len(paths) > 1:
        return None
    return {"ok": bool(pos and not neg), "path": next(iter(paths)) if paths else ""}
_KEY_VALUE = re.compile(
    r'"?(?:username|user|账号|用户名|new_password|password|密码|value|值)"?\s*[:=：]\s*"?([^\s"&,\n]{1,120})',
    re.I)
_URL = re.compile(r"https?://[^\s\)\]\"']+")
_NO_STATE = re.compile(r"响应差异|批量基线|可读介质|无差异|对照矩阵|首页为|首页无|唯一.*脚本|"
                       r"对照.*无差异|参数发散|目录列表|robots\.txt.*暴露", re.I)
_META_NO_STATE = re.compile(
    r"总目标拆分|目标拆分|S1.*S2|当前计划|下一轮|建议|待验证|待办|worker 回传|"
    r"默认目标|ERROR:|get_trace_handle|verify_finding .{0,12}失败|已达成|"
    r"准备|打算|规划|派单|意图统计|任务租约|恢复主线", re.I)


def _subject(text: str) -> str:
    m = _URL.search(text)
    if m:
        return m.group(0).rstrip(".,;，。；）】\"'")[:180].lower()
    m = re.search(r"(?:username|user|账号|用户名)\s*[=:：]\s*([A-Za-z0-9_.-]{2,50})", text, re.I)
    if m:
        return m.group(1).lower()
    for word in ("admin", "root", "guest", "user"):
        if re.search(rf"\b{word}\b", text, re.I):
            return word
    m = re.search(r"(/[A-Za-z0-9_.\-]{2,80}(?:\.php|\.js|\.json)?)", text)
    if m:
        return m.group(1).lower()
    return "global"


def _user(text: str) -> str:
    # Prefer real generated test accounts over URL placeholders like name=...
    for pat in (r'(testuser[0-9A-Za-z_-]{2,40})',
                r'(?:name|username)[=:"]+\s*"?([A-Za-z0-9][A-Za-z0-9_.-]{2,50})',
                r'(?:创建账号|新账号|账号)\s*[`"\s:：]*([A-Za-z0-9][A-Za-z0-9_.-]{2,50})'):
        m = re.search(pat, text, re.I)
        if m and m.group(1).strip(".") and m.group(1) not in ("...", "…"):
            return m.group(1)
    return ""


def _value(text: str, predicate: str) -> str:
    if predicate == "registration_state":
        u = _user(text)
        m = re.search(r"(?:初始密码|默认密码|password)\s*[：:=」\"` ]*\s*([A-Za-z0-9@!#$%_.-]{6,80})", text, re.I)
        return (f"account={u}" + (f";password={m.group(1)}" if m else "")) if u else ""
    if predicate == "credential_state":
        m = re.search(r'"new_password"\s*:\s*"([^"]+)"', text, re.I)
        if m:
            return "password=" + m.group(1)
        m = re.search(r"(?:重置为|密码为|默认密码|默认口令|改为)\s*[「\"']?([A-Za-z0-9@!#$%_.-]{6,80})", text, re.I)
        if m:
            return "password=" + m.group(1)
    if predicate == "login_outcome":
        if re.search(r"登录成功|login\s+success", text, re.I):
            return "success"
        if re.search(r"登录失败|用户名或密码错误|login\s+failed", text, re.I):
            return "failed"
    m = _KEY_VALUE.search(text)
    if m:
        return m.group(1)[:180]
    # keep a compact, generic value from the first meaningful clause
    s = re.sub(r"\s+", " ", text).strip()
    return s[:140]


def classify(text: str) -> tuple[str, str, str, str] | None:
    """Return (subject, predicate, value, status) or None if not stateful."""
    t = str(text or "").strip()
    if not t:
        return None
    if _NO_STATE.search(t):
        return None
    if _META_NO_STATE.search(t[:300]):
        return None
    # More specific outcome predicates first; credential/login state is about
    # an event, not merely a page mentioning a password field.
    for name, rx in _PREDICATES:
        if rx.search(t):
            if name == "login_outcome" and _login_outcome_scope(t) is None:
                continue
            if name == "credential_state" and re.search(
                    r"(?:表单|字段|页面|登录页|忘记密码|找回密码).{0,20}(?:密码|password)|"
                    r"(?:密码|password).{0,8}(?:字段|输入框|表单)", t, re.I):
                continue
            if name == "registration_state":
                status = "active" if re.search(r"success|创建账号|注册成功|初始密码", t, re.I) else "refuted"
                subj = _user(t) or _subject(t)
            else:
                status = "refuted" if _NEGATIVE.search(t) else "active"
                subj = _user(t) if name in ("credential_state", "login_outcome") and _user(t) else _subject(t)
            return subj, name, _value(t, name), status
    return None


async def ensure_tables(store: Any) -> None:
    with contextlib.suppress(Exception):
        await store._exec(
            "CREATE TABLE IF NOT EXISTS fact_state_history("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, task_id TEXT, state_key TEXT,"
            " subject TEXT, predicate TEXT, value TEXT, status TEXT,"
            " source_kind TEXT, source_id INTEGER, fact_id INTEGER DEFAULT 0,"
            " evidence_refs TEXT DEFAULT '[]', confidence REAL DEFAULT 0.5,"
            " created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%S+00:00','now')))")
        await store._exec(
            "CREATE TABLE IF NOT EXISTS fact_state("
            "task_id TEXT, state_key TEXT, subject TEXT, predicate TEXT, value TEXT,"
            " status TEXT, source_kind TEXT, source_id INTEGER, fact_id INTEGER DEFAULT 0,"
            " evidence_refs TEXT DEFAULT '[]', confidence REAL DEFAULT 0.5,"
            " version INTEGER DEFAULT 1, updated_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%S+00:00','now')),"
            " PRIMARY KEY(task_id,state_key))")


async def ingest(store: Any, task_id: str, text: str, *, fact_id: int = 0,
                 source_kind: str = "fact", source_id: int = 0,
                 evidence_refs: list[Any] | None = None,
                 confidence: float = 0.6,
                 subject: str = "", predicate: str = "", value: str = "",
                 status: str = "") -> dict[str, Any]:
    await ensure_tables(store)
    cls = classify(text)
    if not cls and not (subject and predicate):
        return {}
    if subject and predicate:
        cls = (subject[:180], predicate[:80], (value or "")[:180], status or "active")
    subj, pred, val, st = cls
    if status:
        st = status
    key = hashlib.sha1(f"{subj}|{pred}".encode()).hexdigest()[:16]
    refs = json.dumps(evidence_refs or ([f"{source_kind}:{source_id}"] if source_id else []),
                      ensure_ascii=False)
    with contextlib.suppress(Exception):
        async with store._write_lock:
            # Supersede previous state for the same subject+predicate.
            await store.db.execute(
                "UPDATE fact_state SET status='superseded', updated_at=strftime('%Y-%m-%dT%H:%M:%S+00:00','now') "
                "WHERE task_id=? AND state_key=? AND status='active' "
                "AND (value<>? OR status<>?)", (task_id, key, val, st))
            await store.db.execute(
                "INSERT INTO fact_state_history(task_id,state_key,subject,predicate,value,"
                "status,source_kind,source_id,fact_id,evidence_refs,confidence)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (task_id, key, subj, pred, val, st, source_kind, int(source_id or 0),
                 int(fact_id or 0), refs, float(confidence)))
            await store.db.execute(
                "INSERT INTO fact_state(task_id,state_key,subject,predicate,value,status,"
                "source_kind,source_id,fact_id,evidence_refs,confidence,version,updated_at)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,1,strftime('%Y-%m-%dT%H:%M:%S+00:00','now')) "
                "ON CONFLICT(task_id,state_key) DO UPDATE SET value=excluded.value,"
                " status=excluded.status, source_kind=excluded.source_kind,"
                " source_id=excluded.source_id, fact_id=excluded.fact_id,"
                " evidence_refs=excluded.evidence_refs, confidence=excluded.confidence,"
                " version=fact_state.version+1, updated_at=strftime('%Y-%m-%dT%H:%M:%S+00:00','now')",
                (task_id, key, subj, pred, val, st, source_kind, int(source_id or 0),
                 int(fact_id or 0), refs, float(confidence)))
            await store.db.commit()
    # Generic login outcome -> session state + credential lifecycle.
    if pred == "login_outcome":
        _scope = _login_outcome_scope(text)
        # Explicit predicate/value (e.g. state_predicate=login_outcome,
        # state_value=success, empty text) remains valid.  Only a compound text
        # with BOTH positive and negative signals is treated as ambiguous.
        if _scope is None:
            _v = str(val or "").strip().lower()
            _mixed = bool(_LOGIN_POS_RE.search(str(text or ""))
                          and _LOGIN_NEG_RE.search(str(text or "")))
            if not _mixed and _v in ("success", "failed"):
                _scope = {"ok": _v == "success", "path": ""}
        if _scope is not None:
            with contextlib.suppress(Exception):
                ok = bool(_scope.get("ok"))
                await ingest(store, task_id, "",
                             subject=subj, predicate="session_state",
                             value="established" if ok else "failed",
                             status="active" if ok else "refuted",
                             source_kind=source_kind, source_id=source_id,
                             fact_id=fact_id, evidence_refs=evidence_refs or [])
                from qsight.core import credential_state as _cs
                await _cs.set_status_for_username(
                    store, task_id, subj, "verified" if ok else "candidate",
                    "login outcome: " + ("success" if ok else "failed"),
                    url_path=str(_scope.get("path") or ""))
    # Project the canonical world state / hot working set from the existing
    # evidence_events stream (foreign projections remain rebuildable).
    with contextlib.suppress(Exception):
        from qsight.core import world_state_v2 as _ws2
        await _ws2.record_state(
            store, task_id, subject=subj, predicate=pred, value=val, status=st,
            evidence_refs=evidence_refs or ([f"{source_kind}:{source_id}"] if source_id else []),
            source=f"{source_kind}:{source_id}", confidence=confidence,
            # fact/observation=1, finding candidate=2, proof/verified=3.
            authority=_ws2.authority_for_source_kind(source_kind),
            entity_kind=("finding" if pred == "finding_state" else
                         "credential" if pred == "credential_state" else "state"))
    return {"state_key": key, "subject": subj, "predicate": pred, "value": val, "status": st}


async def invalidate_subject(store: Any, task_id: str, subject: str | None = None,
                             predicate: str | None = None, reason: str = "",
                             extra_refs: list[Any] | None = None) -> int:
    """Mark matching current states refuted and pause intents depending on them.

    The refutation is written to world_state at authority 3 (system
    invalidation) so it wins over observations/candidates; the evidence refs of
    the invalidated states (plus ``extra_refs``, e.g. the invalidating source)
    are carried on the refutation event.
    """
    await ensure_tables(store)
    n = 0
    with contextlib.suppress(Exception):
        sql = ("SELECT state_key,subject,predicate,evidence_refs FROM fact_state "
               "WHERE task_id=? AND status='active'")
        args: list[Any] = [task_id]
        if subject:
            sql += " AND subject=?"; args.append(subject)
        if predicate:
            sql += " AND predicate=?"; args.append(predicate)
        rows = await store._fetchall(sql, args) or []
        for r in rows:
            refs: list[Any] = []
            with contextlib.suppress(Exception):
                got = json.loads(r["evidence_refs"] or "[]")
                if isinstance(got, list):
                    refs = got
            # The canonical world_state row may have merged evidence from later
            # re-observations; carry those refs on the refutation too so the
            # refutation records everything it invalidates.
            _kind = ("finding" if str(r["predicate"]) == "finding_state"
                     else "credential" if str(r["predicate"]) == "credential_state"
                     else "state")
            with contextlib.suppress(Exception):
                from qsight.core import world_state_v2 as _ws_ref

                _eid = _ws_ref._entity_id(_kind, r["subject"])
                _wr = await store._fetchone(
                    "SELECT evidence_refs FROM world_state WHERE task_id=? AND entity_id=?"
                    " AND attribute=?", (task_id, _eid, r["predicate"]))
                if _wr is not None:
                    for _ref in json.loads(_wr["evidence_refs"] or "[]"):
                        if _ref not in refs:
                            refs.append(_ref)
            for extra in (extra_refs or []):
                if extra not in refs:
                    refs.append(extra)
            await store._exec(
                "UPDATE fact_state SET status='refuted', updated_at=strftime('%Y-%m-%dT%H:%M:%S+00:00','now') "
                "WHERE task_id=? AND state_key=?", (task_id, r["state_key"]))
            await store._exec(
                "INSERT INTO fact_state_history(task_id,state_key,subject,predicate,value,status,"
                "source_kind,source_id,confidence) VALUES(?,?,?,?,?,'refuted','invalidation',0,0.9)",
                (task_id, r["state_key"], r["subject"], r["predicate"], reason[:160]))
            with contextlib.suppress(Exception):
                from qsight.core import world_state_v2 as _ws_i
                await _ws_i.record_state(
                    store, task_id, subject=r["subject"], predicate=r["predicate"],
                    value={"text": reason[:160]}, status="refuted",
                    # Invalidated refs travel with the refutation; authority 3
                    # so a real refutation beats verified/candidate/fact state.
                    evidence_refs=refs, source="state_invalidated",
                    authority=_ws_i.AUTHORITY_PROOF,
                    # Match the entity_kind used by record_state/backfill; with
                    # the default "state" an invalidation of finding_state wrote
                    # state:<subject> and left finding:<subject> active forever.
                    entity_kind=_kind,
                    # Event-sourced like every other transition: without the
                    # event an invalidation would be lost on replay (world_state
                    # rebuilt from events would keep the row active forever).
                    emit_event=True, refresh_hot=False)
            n += 1
        if subject:
            ints = await store._fetchall(
                "SELECT id FROM exploration_nodes WHERE task_id=? AND kind='intent' "
                "AND state IN ('open','paused') AND (summary LIKE ? OR payload LIKE ?)",
                (task_id, f"%{subject[:80]}%", f"%{subject[:80]}%")) or []
            for x in ints:
                await store._exec(
                    "UPDATE exploration_nodes SET state='paused', payload=json_set("
                    "COALESCE(payload,'{}'), '$.paused_by','state_invalidated',"
                    " '$.invalidated_reason', ?) WHERE task_id=? AND id=?",
                    (reason[:240], task_id, int(x["id"])))
        await store.add_activity(task_id, 0, 0, "system", "状态失效传播",
                                 f"subject={subject or '*'} predicate={predicate or '*'} → refuted；"
                                 f"{n} 个状态失效", kind="system")
        with contextlib.suppress(Exception):
            from qsight.core import world_state_v2 as _ws_ir
            await _ws_ir.rebuild_hot(store, task_id)
    return n


async def invalidate_source(store: Any, task_id: str, source_kind: str,
                            source_id: int, reason: str = "") -> int:
    """Invalidate every state projected from a source (finding/proof/fact).

    Refutations use world-state authority 3 and include the invalidating
    source ref plus the evidence refs of the invalidated states.
    """
    await ensure_tables(store)
    n = 0
    src_ref = f"{source_kind}:{int(source_id or 0)}"
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT state_key,subject,predicate,value,evidence_refs FROM fact_state WHERE task_id=? "
            "AND status='active' AND source_kind=? AND source_id=?",
            (task_id, source_kind, int(source_id or 0))) or []
        for r in rows:
            n += await invalidate_subject(store, task_id, subject=r["subject"],
                                          reason=reason or f"{src_ref} invalidated",
                                          extra_refs=[src_ref])
        # finding_state rows are also keyed by finding id in value/source.
        if source_kind == "finding":
            n += await invalidate_subject(store, task_id, subject=f"finding:{source_id}",
                                          reason=reason or "finding invalidated",
                                          extra_refs=[f"finding:{source_id}"])
    return n


async def active_states(store: Any, task_id: str, *, limit: int = 24) -> list[dict[str, Any]]:
    await ensure_tables(store)
    out: list[dict[str, Any]] = []
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT state_key,subject,predicate,value,status,source_kind,source_id,"
            "fact_id,evidence_refs,confidence,version,updated_at FROM fact_state "
            "WHERE task_id=? AND status IN ('active','refuted') "
            "ORDER BY CASE status WHEN 'active' THEN 0 ELSE 1 END, updated_at DESC LIMIT ?",
            (task_id, int(limit)))
        out = [dict(r) for r in rows or []]
    return out


async def history(store: Any, task_id: str, *, limit: int = 50) -> list[dict[str, Any]]:
    await ensure_tables(store)
    out: list[dict[str, Any]] = []
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT * FROM fact_state_history WHERE task_id=? ORDER BY id DESC LIMIT ?",
            (task_id, int(limit)))
        out = [dict(r) for r in rows or []]
    return out


async def backfill(store: Any, task_id: str) -> int:
    """Project existing facts (before this state layer existed) once."""
    await ensure_tables(store)
    n = 0
    with contextlib.suppress(Exception):
        r = await store._fetchone("SELECT COUNT(*) n FROM fact_state WHERE task_id=?", (task_id,))
        if int((r or {"n": 0})["n"] or 0) > 0:
            return 0
        rows = await store._fetchall(
            "SELECT id,summary,detail,payload FROM exploration_nodes WHERE task_id=? "
            "AND kind='fact' ORDER BY id", (task_id,))
        for r in rows or []:
            text = f"{r['summary'] or ''}\n{r['detail'] or ''}"
            p = {}
            with contextlib.suppress(Exception):
                p = json.loads(r["payload"] or "{}")
            refs = [p.get("provenance_ref")] if p.get("provenance_ref") else []
            st = await ingest(store, task_id, text, fact_id=int(r["id"]),
                              source_kind="fact", source_id=int(r["id"]),
                              evidence_refs=refs)
            if st:
                n += 1
    return n


__all__ = ["ensure_tables", "classify", "ingest", "active_states", "history", "backfill"]
