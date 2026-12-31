"""Store 的 misc 域（docs/124 §2.3：按域拆 mixin，方法体零改动）。"""

from __future__ import annotations

import contextlib
import json
import re
import secrets
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import parse_qs, urlsplit

from qsight.core.contracts import Fact, Finding, Goal, Intent, Overview, Trace
from qsight.core.flags import FLAG_RE
from qsight.core.terminal import NotFound
from qsight.db.base import (
    READ_POOL, StoreBase, _ACT_NOISE, _FILE_SUFFIX, _HOST_RE, _KEY_NOISE, _TLD,
    _dumps, _hosts_in, _key_of, _loads, intent_key, now,
)


def _cred_ts(value: Any) -> float:
    """Epoch-seconds timestamp from number / numeric string / ISO datetime."""
    if value is None or isinstance(value, bool):
        return 0.0
    if isinstance(value, (int, float)):
        return float(value)
    s = str(value).strip()
    if not s:
        return 0.0
    try:
        return float(s)
    except Exception:                                      # noqa: BLE001
        try:
            dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return float(dt.timestamp())
        except Exception:                                  # noqa: BLE001
            return 0.0


def _cred_roles(value: Any) -> list[str]:
    if value is None or value == "":
        return []
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except Exception:                                  # noqa: BLE001
            value = [value]
    if isinstance(value, dict):
        value = [value.get("role") or value.get("name") or value.get("authority") or ""]
    if not isinstance(value, (list, tuple, set)):
        value = [value]
    out: list[str] = []
    for x in value:
        if isinstance(x, dict):
            x = x.get("role") or x.get("name") or x.get("authority") or x.get("code") or ""
        s = str(x or "").strip()
        if s and s not in out:
            out.append(s)
    return out


def _chat_obj(value: Any, default: Any) -> Any:
    """Chat JSON 列的宽容解析：坏数据/旧空值回落默认值，不抛给 API。"""
    if isinstance(value, (dict, list)):
        return value
    if value in (None, ""):
        return default
    try:
        parsed = json.loads(value) if isinstance(value, str) else value
    except Exception:                                      # noqa: BLE001
        return default
    return parsed if isinstance(parsed, type(default)) else default


def _chat_list(value: Any) -> list[Any]:
    out = _chat_obj(value, [])
    return out if isinstance(out, list) else []


def serialize_chat_session(row: Any) -> dict:
    """会话对外形状；旧库/坏 JSON 统一回落，新增字段向前兼容。"""
    d = dict(row or {})
    d["finding_id"] = int(d.get("finding_id") or 0)
    d["mode"] = str(d.get("mode") or "chat")
    d["policy"] = _chat_obj(d.get("policy"), {})
    d["parent_session_id"] = str(d.get("parent_session_id") or "")
    d["metadata"] = _chat_obj(d.get("metadata"), {})
    if "messages" in d:
        d["messages"] = int(d.get("messages") or 0)
    return d


def serialize_chat_message(row: Any) -> dict:
    """消息对外形状：新旧字段并存，旧 tool_calls 继续可用。"""
    d = dict(row or {})
    d["tool_calls"] = _chat_list(d.get("tool_calls"))
    d["citations"] = _chat_list(d.get("citations"))
    d["tool_events"] = _chat_list(d.get("tool_events"))
    d["status"] = str(d.get("status") or "done")
    d["run_id"] = str(d.get("run_id") or "")
    d["error"] = str(d.get("error") or "")
    d["prompt_tokens"] = int(d.get("prompt_tokens") or 0)
    d["completion_tokens"] = int(d.get("completion_tokens") or 0)
    d["total_tokens"] = d["prompt_tokens"] + d["completion_tokens"]
    d["tokens"] = d["total_tokens"]  # 兼容旧 ChatMessage.tokens / 前端归一化
    d["meta"] = _chat_obj(d.get("meta"), {})
    return d


def _proposal_title(kind: str, payload: dict, evidence_ids: list[Any]) -> str:
    if kind in {"create_task", "new_task"}:
        return "创建任务：" + str(payload.get("title") or payload.get("goal") or "")[:80]
    if kind == "control_task":
        return f"任务控制：{payload.get('action') or '?'} {payload.get('task_id') or ''}".strip()
    if kind in {"add_hint", "hint"}:
        return "给任务补充提示：" + str(payload.get("message") or "")[:60]
    if kind == "sub_finding":
        return "新增子 finding：" + str(payload.get("title") or "")[:80]
    if kind == "new_evidence":
        return f"追加证据到 finding #{int(payload.get('finding_id') or 0)}"
    if kind == "record_experience":
        return "记录经验：" + str(payload.get("title") or "")[:80]
    if kind == "promote":
        return f"提升 finding #{int(payload.get('finding_id') or 0)}"
    return str(kind or "待确认操作")


def serialize_chat_proposal(row: Any) -> dict:
    d = dict(row or {})
    payload = _chat_obj(d.get("payload"), {})
    evidence_ids = _chat_list(d.get("evidence_ids"))
    d["payload"] = payload
    d["evidence_ids"] = evidence_ids
    d["finding_id"] = int(d.get("finding_id") or 0)
    d["status"] = str(d.get("status") or "pending")
    d["title"] = _proposal_title(str(d.get("kind") or ""), payload, evidence_ids)
    summary = (
        payload.get("summary") or payload.get("message") or payload.get("goal")
        or payload.get("title") or payload.get("evidence") or ""
    )
    d["summary"] = str(summary)[:400]
    d["decided_at"] = str(d.get("decided_at") or "")
    d["applied_ref"] = str(d.get("applied_ref") or "")
    d["error"] = str(d.get("error") or "")
    return d


def serialize_sidecar_evidence(row: Any) -> dict:
    d = dict(row or {})
    d["request_payload"] = _chat_obj(d.get("request_payload"), {})
    d["response_payload"] = _chat_obj(d.get("response_payload"), {})
    d["finding_id"] = int(d.get("finding_id") or 0)
    return d


class MiscRepo(StoreBase):
    """misc 域方法。全部通过 StoreBase 的连接与写锁工作。"""

    async def add_flag_candidate(self, task_id: str, flag: str, *, intent_id: int = 0,
                                 source: str = "") -> int:
        value = (flag or "").strip()
        if not value:
            return 0
        with contextlib.suppress(Exception):
            await self._exec(
                "INSERT OR IGNORE INTO flag_candidates(task_id,intent_id,flag,source,"
                "status,created_at) VALUES(?,?,?,?,'pending',?)",
                (task_id, int(intent_id or 0), value[:400], (source or "")[:200], now()))
            row = await self._fetchone(
                "SELECT id FROM flag_candidates WHERE task_id=? AND flag=?",
                (task_id, value[:400]))
            return int(row["id"]) if row else 0
        return 0
    async def pending_flag_candidates(self, task_id: str, *, limit: int = 20) -> list[dict]:
        return [dict(r) for r in await self._fetchall(
            "SELECT * FROM flag_candidates WHERE task_id=? AND status='pending'"
            " ORDER BY id LIMIT ?", (task_id, limit))]
    async def mark_flag_candidate(self, cid: int, status: str, note: str = "") -> None:
        with contextlib.suppress(Exception):
            await self._exec(
                "UPDATE flag_candidates SET status=?, note=? WHERE id=?",
                (status[:20], (note or "")[:300], int(cid)))
    async def add_session(self, *, task_id: str, kind: str, target: str = "",
                          label: str = "", data: dict | None = None) -> int:
        ts = now()
        async with self._write_lock:
            cur = await self.db.execute(
                "INSERT INTO sessions(task_id,label,kind,target,state,data,created_at,"
                "last_used_at) VALUES(?,?,?,?,?,?,?,?)",
                (task_id, label[:120], kind[:20], target[:300], "open",
                 _dumps(data or {}), ts, ts))
            await self.db.commit()
            sid = int(cur.lastrowid or 0)
        with contextlib.suppress(Exception):
            from qsight.core import world_state_v2 as _ws_sess
            # Canonical kernel + event: session_id/kind/target/state (never
            # cookie values) become the session:<id> session_state entity.
            await _ws_sess.project_session(
                self, task_id,
                {"id": sid, "task_id": task_id, "label": label[:120],
                 "kind": kind[:20], "target": target[:300], "state": "open",
                 "data": data or {}})
        return sid
    async def get_session(self, session_id: int) -> dict | None:
        row = await self._fetchone("SELECT * FROM sessions WHERE id=?", (session_id,))
        if not row:
            return None
        d = dict(row)
        d["data"] = _loads(d.get("data"), {})
        return d
    async def list_sessions(self, task_id: str, *, state: str = "", limit: int = 50) -> list[dict]:
        sql = "SELECT * FROM sessions WHERE task_id=?"
        args: list = [task_id]
        if state:
            sql += " AND state=?"
            args.append(state)
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(limit)
        out = []
        for r in await self._fetchall(sql, tuple(args)):
            d = dict(r)
            d["data"] = _loads(d.get("data"), {})
            out.append(d)
        return out
    async def update_session(self, session_id: int, *, data: dict | None = None,
                             state: str = "") -> None:
        sets, args = [], []
        if data is not None:
            sets.append("data=?")
            args.append(_dumps(data))
        if state:
            sets.append("state=?")
            args.append(state)
        if not sets:
            return
        sets.append("last_used_at=?")
        args.extend([now(), session_id])
        await self._exec(f"UPDATE sessions SET {', '.join(sets)} WHERE id=?", args)
        # Single write hook for every session update path (sessions.close /
        # sessions.flush, toolkit.session_send, browser_bridge export) and for
        # the open/closed state transition.  Direct SQL that bypasses this
        # method must call world_state_v2.reconcile_sessions / sessions.
        # sync_world_state (or backfill) to re-project the row + emit an event.
        with contextlib.suppress(Exception):
            row = await self.get_session(int(session_id))
            if row:
                from qsight.core import world_state_v2 as _ws_sess
                await _ws_sess.project_session(
                    self, str(row.get("task_id") or ""), row)
    async def create_approval(self, *, task_id: str, intent_id: int, thread_id: str, tool: str,
                              command: str, reason: str, payload: dict) -> int:
        async with self._write_lock:
            cur = await self.db.execute(
                "INSERT INTO approvals(task_id,intent_id,thread_id,tool,command,reason,payload,"
                "status,created_at) VALUES(?,?,?,?,?,?,?, 'pending', ?)",
                (task_id, intent_id, thread_id, tool, command[:2000], reason[:1000], _dumps(payload), now()),
            )
            await self.db.commit()
            return int(cur.lastrowid or 0)
    async def list_approvals(self, *, status: str | None = None, task_id: str | None = None,
                             limit: int = 100) -> list[dict]:
        sql, args = "SELECT * FROM approvals WHERE 1=1", []
        if status:
            sql += " AND status=?"
            args.append(status)
        if task_id:
            sql += " AND task_id=?"
            args.append(task_id)
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(limit)
        rows = await self._fetchall(sql, args)
        return [dict(r) for r in rows]
    async def get_approval(self, approval_id: int) -> dict:
        row = await self._fetchone("SELECT * FROM approvals WHERE id=?", (approval_id,))
        if not row:
            raise NotFound(f"审批 {approval_id} 不存在")
        return dict(row)
    async def decide_approval(self, approval_id: int, decision: dict) -> dict:
        rec = await self.get_approval(approval_id)
        if rec["status"] != "pending":
            raise NotFound(f"审批 {approval_id} 已处理（{rec['status']}）")
        status = "allow" if decision.get("decision") == "allow" else "deny"
        await self._exec(
            "UPDATE approvals SET status=?, decision=?, decided_at=? WHERE id=?",
            (status, _dumps(decision), now(), approval_id),
        )
        return {**rec, "status": status, "decision": decision}
    async def get_setting(self, key: str, default: Any = None) -> Any:
        row = await self._fetchone("SELECT value FROM settings WHERE key=?", (key,))
        return _loads(row["value"], default) if row else default
    async def set_setting(self, key: str, value: Any) -> None:
        await self._exec(
            "INSERT INTO settings(key,value,updated_at) VALUES(?,?,?)"
            " ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
            (key, _dumps(value), now()),
        )
    async def list_profiles(self) -> list[dict]:
        rows = await self._fetchall("SELECT * FROM llm_profiles ORDER BY id")
        out = []
        for r in rows:
            d = dict(r)
            d["api_key_set"] = bool(d.pop("api_key", ""))
            out.append(d)
        return out
    async def upsert_profile(self, *, name: str, provider: str, model: str, base_url: str = "",
                             api_key: str = "", role: str = "main", enabled: bool = True) -> dict:
        # "设为默认" and edit forms do not echo the stored secret back to the
        # browser (list_profiles hides api_key).  An empty key therefore means
        # "keep the existing key", not "wipe the credential".
        if not api_key:
            prev = await self._fetchone("SELECT api_key FROM llm_profiles WHERE name=?", (name,))
            if prev is not None:
                api_key = str(prev["api_key"] or "")
        await self._exec(
            "INSERT INTO llm_profiles(name,provider,model,base_url,api_key,role,enabled,created_at)"
            " VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(name) DO UPDATE SET provider=excluded.provider,"
            " model=excluded.model, base_url=excluded.base_url, api_key=excluded.api_key,"
            " role=excluded.role, enabled=excluded.enabled",
            (name, provider, model, base_url, api_key, role, int(enabled), now()),
        )
        row = await self._fetchone("SELECT * FROM llm_profiles WHERE name=?", (name,))
        assert row
        return dict(row)
    async def audit(self, action: str, detail: dict, actor: str = "system") -> None:
        await self._exec(
            "INSERT INTO audit(ts,actor,action,detail) VALUES(?,?,?,?)",
            (now(), actor, action, _dumps(detail)),
        )
    async def list_audit(self, limit: int = 100) -> list[dict]:
        rows = await self._fetchall("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (limit,))
        return [dict(r) for r in rows]
    async def list_agents(self) -> list[dict]:
        rows = await self._fetchall("SELECT * FROM agents ORDER BY key")
        out = []
        for r in rows:
            d = dict(r)
            d["tools"] = _loads(d.get("tools"), [])
            d["enabled"] = bool(d["enabled"])
            out.append(d)
        return out
    async def get_agent(self, key: str) -> dict | None:
        row = await self._fetchone("SELECT * FROM agents WHERE key=?", (key,))
        if not row:
            return None
        d = dict(row)
        d["tools"] = _loads(d.get("tools"), [])
        d["enabled"] = bool(d["enabled"])
        return d
    async def upsert_agent(self, *, key: str, name: str, role: str, prompt: str, tools: list[str],
                           llm_profile: str = "", max_steps: int = 20,
                           temperature: float = 0.2, enabled: bool = True) -> dict:
        await self._exec(
            "INSERT INTO agents(key,name,role,prompt,tools,llm_profile,max_steps,temperature,"
            "enabled,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)"
            " ON CONFLICT(key) DO UPDATE SET name=excluded.name, role=excluded.role,"
            " prompt=excluded.prompt, tools=excluded.tools, llm_profile=excluded.llm_profile,"
            " max_steps=excluded.max_steps, temperature=excluded.temperature,"
            " enabled=excluded.enabled, updated_at=excluded.updated_at",
            (key, name, role, prompt, _dumps(tools), llm_profile, max_steps, temperature,
             int(enabled), now()),
        )
        got = await self.get_agent(key)
        assert got
        return got
    async def has_activity(self, task_id: str, title_prefix: str) -> bool:
        """任务里是否已有某类活动（用于"每任务只做一次"的一次性动作）。"""
        row = await self._fetchone(
            "SELECT 1 AS x FROM activity WHERE task_id=? AND title LIKE ? LIMIT 1",
            (task_id, f"{title_prefix}%"))
        return bool(row)
    async def add_credential(self, task_id: str, *, label: str = "", username: str = "",
                             password: str = "", token: str = "", cookie: str = "",
                             endpoint: str = "", headers: dict | None = None,
                             protocol: str = "",
                             source: str = "", token_expires_at: Any = 0,
                             token_issued_at: Any = 0, portal: str = "",
                             user_id: Any = "", roles: Any = None,
                             meta: dict | None = None, **extra: Any) -> int:
        """登记一条凭据。**字段必须能在 source 原文里找到**（防模型编造凭据）。

        docs/326 P0-1：同时保存会话元数据（过期/签发时间、portal、用户、角色），
        ``meta`` JSON 里也镜像一份并保存登录配方（供同一凭据自动重登）。
        """
        fields = [username, password, token, cookie, endpoint]
        if not any(fields):
            raise ValueError("凭据至少要有一个字段（账号/密码/Token/Cookie/地址）")
        for name, v in (("username", username), ("password", password), ("token", token),
                        ("cookie", cookie), ("endpoint", endpoint)):
            if v and source and v not in source:
                raise ValueError(f"{name} 在原文中找不到，拒绝保存（禁止编造凭据）")
        meta_d = (meta if isinstance(meta, dict) else None) or (
            extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}) or {}
        meta_d = dict(meta_d)
        exp = _cred_ts(token_expires_at or meta_d.get("token_expires_at"))
        issued = _cred_ts(token_issued_at or meta_d.get("token_issued_at"))
        portal_v = str(portal or meta_d.get("portal") or "").strip()
        user_v = str(user_id or meta_d.get("user_id") or "")
        roles_v = _cred_roles(roles if roles not in (None, "", []) else meta_d.get("roles"))
        if token and not (exp and issued and user_v and roles_v and portal_v) and "." in str(token):
            # 直接登记 JWT 时也自动带上 exp/iat/portal/user/roles（不校验签名）。
            with contextlib.suppress(Exception):
                from qsight.core.credential_lifecycle import jwt_claims

                _claims = jwt_claims(token)
                if _claims:
                    exp = exp or _cred_ts(_claims.get("exp"))
                    issued = issued or _cred_ts(_claims.get("iat"))
                    portal_v = portal_v or str(_claims.get("portal") or "").strip()
                    if not user_v:
                        user_v = str(_claims.get("userId") or _claims.get("user_id")
                                     or _claims.get("uid") or _claims.get("sub") or "")
                    if not roles_v:
                        roles_v = _cred_roles(_claims.get("roles") or _claims.get("role")
                                              or _claims.get("authorities") or [])
        meta_d.update({"token_expires_at": exp, "token_issued_at": issued,
                       "portal": portal_v, "user_id": user_v, "user": user_v,
                       "roles": roles_v})
        dup = await self._fetchone(
            "SELECT id FROM credentials WHERE task_id=? AND username=? AND password=?"
            " AND token=? AND cookie=?", (task_id, username, password, token, cookie))
        if dup:
            if exp or issued or portal_v or user_v or roles_v:
                old = await self._fetchone(
                    "SELECT meta FROM credentials WHERE id=?", (int(dup["id"]),))
                old_meta: dict = {}
                with contextlib.suppress(Exception):
                    old_meta = json.loads((old["meta"] if old else "") or "{}") or {}
                merged = dict(old_meta)
                for _k, _v in (("token_expires_at", exp), ("token_issued_at", issued),
                               ("portal", portal_v), ("user_id", user_v),
                               ("roles", roles_v)):
                    if _v not in (None, "", 0, 0.0, [], {}):
                        merged[_k] = _v
                await self.update_credential(
                    int(dup["id"]),
                    token_expires_at=_cred_ts(merged.get("token_expires_at")),
                    token_issued_at=_cred_ts(merged.get("token_issued_at")),
                    portal=str(merged.get("portal") or ""),
                    user_id=str(merged.get("user_id") or ""),
                    roles=merged.get("roles"), meta=merged)
            return int(dup["id"])
        ts = now()
        async with self._write_lock:
            cur = await self.db.execute(
                "INSERT INTO credentials(task_id,label,username,password,token,cookie,"
                "endpoint,headers,protocol,source,created_at,token_expires_at,"
                "token_issued_at,portal,user_id,roles,meta,updated_at)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (task_id, label[:120], username[:300], password[:300], token[:2000],
                 cookie[:2000], endpoint[:300],
                 __import__("json").dumps(headers or {}, ensure_ascii=False),
                 protocol[:40], source[:4000], ts, exp, issued, portal_v,
                 user_v[:300], json.dumps(roles_v, ensure_ascii=False),
                 json.dumps(meta_d, ensure_ascii=False, default=str), ts))
            await self.db.commit()
            return int(cur.lastrowid or 0)

    async def update_credential(self, cred_id: int, *, task_id: str = "",
                                **fields: Any) -> bool:
        """更新凭据（login 成功沿用同一行；也用于 token 生命周期元数据）。"""
        fields = dict(fields)
        # 直接 update token 时同样刷新会话元数据（JWT exp/iat/portal/user/roles），
        # 并清掉旧 token 的过期时间（新 token 未知过期 = 0，而不是沿用旧值）。
        if "token" in fields:
            _tok = str(fields.get("token") or "")
            _claims: dict = {}
            if _tok and "." in _tok:
                with contextlib.suppress(Exception):
                    from qsight.core.credential_lifecycle import jwt_claims

                    _claims = jwt_claims(_tok)
            fields.setdefault("token_expires_at",
                              _cred_ts(_claims.get("exp")) if _claims else 0)
            fields.setdefault("token_issued_at",
                              (_cred_ts(_claims.get("iat")) or now()) if _claims else now())
            if _claims:
                if str(_claims.get("portal") or "").strip():
                    fields.setdefault("portal", str(_claims.get("portal") or "").strip())
                _uid = (_claims.get("userId") or _claims.get("user_id")
                        or _claims.get("uid") or _claims.get("sub") or "")
                if _uid:
                    fields.setdefault("user_id", str(_uid))
                _rl = _claims.get("roles") or _claims.get("role") or _claims.get("authorities")
                if _rl:
                    fields.setdefault("roles", _rl)
        _core_keys = ("token_expires_at", "token_issued_at", "portal", "user_id", "roles")
        if any(k in fields for k in _core_keys) and "meta" not in fields:
            _old = await self._fetchone(
                "SELECT meta FROM credentials WHERE id=?", (int(cred_id),))
            _meta: dict = {}
            with contextlib.suppress(Exception):
                _meta = json.loads((_old["meta"] if _old else "") or "{}") or {}
            for _k in _core_keys:
                if _k not in fields:
                    continue
                _v = fields[_k]
                if _k == "roles":
                    _v = _cred_roles(_v)
                elif _k in ("token_expires_at", "token_issued_at"):
                    _v = _cred_ts(_v)
                elif _k == "portal":
                    _v = str(_v or "").strip()
                elif _k == "user_id":
                    _v = str(_v or "")
                _meta[_k] = _v
            fields["meta"] = _meta
        allowed = {"label", "username", "password", "token", "cookie", "endpoint",
                   "headers", "protocol", "source", "token_expires_at",
                   "token_issued_at", "portal", "user_id", "roles", "meta"}
        sets: list[str] = []
        vals: list[Any] = []
        for k, v in fields.items():
            if k not in allowed:
                continue
            if k in ("headers", "meta") and not isinstance(v, str):
                v = json.dumps(v or {}, ensure_ascii=False, default=str)
            elif k == "roles":
                v = json.dumps(_cred_roles(v), ensure_ascii=False)
                sets.append("roles=?")
                vals.append(v)
                continue
            elif k in ("token_expires_at", "token_issued_at"):
                v = _cred_ts(v)
            elif k == "token":
                v = str(v or "")[:2000]
            elif k == "cookie":
                v = str(v or "")[:2000]
            elif k == "username":
                v = str(v or "")[:300]
            elif k == "password":
                v = str(v or "")[:300]
            elif k == "endpoint":
                v = str(v or "")[:300]
            elif k == "source":
                v = str(v or "")[:4000]
            elif k == "portal":
                v = str(v or "").strip()
            elif k == "user_id":
                v = str(v or "")[:300]
            sets.append(f"{k}=?")
            vals.append(v)
        if not sets:
            return False
        sets.append("updated_at=?")
        vals.append(now())
        vals.append(int(cred_id))
        sql = f"UPDATE credentials SET {', '.join(sets)} WHERE id=?"
        if task_id:
            sql += " AND task_id=?"
            vals.append(task_id)
        async with self._write_lock:
            cur = await self.db.execute(sql, tuple(vals))
            await self.db.commit()
            return bool(cur.rowcount)

    async def list_credentials(self, task_id: str, *, limit: int = 20) -> list[dict]:
        rows = await self._fetchall(
            "SELECT id,label,username,password,token,cookie,endpoint,headers,protocol,"
            "created_at,token_expires_at,token_issued_at,portal,user_id,roles,meta"
            " FROM credentials WHERE task_id=? ORDER BY id DESC LIMIT ?", (task_id, limit))
        out: list[dict] = []
        for r in rows:
            d = dict(r)
            with contextlib.suppress(Exception):
                d["roles"] = _cred_roles(d.get("roles"))
            with contextlib.suppress(Exception):
                d["meta"] = json.loads(d.get("meta") or "{}") if isinstance(
                    d.get("meta"), str) else (d.get("meta") or {})
            out.append(d)
        return out
    async def get_credential(self, cred_id: int) -> dict | None:
        row = await self._fetchone("SELECT * FROM credentials WHERE id=?", (cred_id,))
        return dict(row) if row else None
    # ---------------- 会话 / 消息（Chat v2） ----------------
    async def create_chat_session(self, *, title: str = "新对话", task_id: str = "",
                                  finding_id: int = 0, mode: str = "chat",
                                  policy: dict | None = None,
                                  parent_session_id: str = "",
                                  metadata: dict | None = None) -> dict:
        # 保留旧签名：title/task_id 仍可单独调用；新列全部有默认值。
        # 毫秒时间戳在同一毫秒连建两会话时会撞主键；加随机后缀保持 c_<hex> 形态。
        sid = f"c_{int(time.time() * 1000):x}{secrets.token_hex(3)}"
        ts = now()
        payload = {
            "finding_id": int(finding_id or 0),
            "mode": str(mode or "chat")[:16],
            "policy": _dumps(policy or {}),
            "metadata": _dumps(metadata or {}),
        }
        async with self._write_lock:
            await self.db.execute(
                "INSERT INTO chat_sessions(id,task_id,title,created_at,updated_at,"
                "finding_id,mode,policy,parent_session_id,metadata)"
                " VALUES(?,?,?,?,?,?,?,?,?,?)",
                (sid, task_id or "", title[:120] or "新对话", ts, ts,
                 payload["finding_id"], payload["mode"], payload["policy"],
                 str(parent_session_id or "")[:64], payload["metadata"]),
            )
            await self.db.commit()
        return serialize_chat_session({
            "id": sid, "task_id": task_id or "", "title": title[:120] or "新对话",
            "finding_id": payload["finding_id"], "mode": payload["mode"],
            "policy": payload["policy"], "parent_session_id": str(parent_session_id or "")[:64],
            "metadata": payload["metadata"], "created_at": ts, "updated_at": ts,
            "messages": 0,
        })
    async def list_chat_sessions(self, limit: int = 50, *, task_id: str = "",
                                 finding_id: int | None = None,
                                 mode: str = "") -> list[dict]:
        sql = ("SELECT s.*, (SELECT COUNT(*) FROM chat_messages m WHERE m.session_id=s.id"
               " AND COALESCE(m.status,'')<>'superseded') AS messages FROM chat_sessions s WHERE 1=1")
        args: list[Any] = []
        if task_id:
            sql += " AND s.task_id=?"
            args.append(task_id)
        if finding_id is not None:
            sql += " AND s.finding_id=?"
            args.append(int(finding_id))
        if mode:
            sql += " AND s.mode=?"
            args.append(mode)
        sql += " ORDER BY s.updated_at DESC, s.id DESC LIMIT ?"
        args.append(max(1, min(int(limit or 50), 500)))
        rows = await self._fetchall(sql, args)
        return [serialize_chat_session(r) for r in rows]
    async def get_chat_session(self, session_id: str) -> dict | None:
        row = await self._fetchone("SELECT * FROM chat_sessions WHERE id=?", (session_id,))
        return serialize_chat_session(row) if row else None
    async def update_chat_session(self, session_id: str, **fields: Any) -> dict | None:
        allowed = {"title", "mode", "policy", "metadata", "parent_session_id"}
        sets: list[str] = []
        args: list[Any] = []
        for k, v in fields.items():
            if k not in allowed or v is None:
                continue
            if k == "title":
                sets.append("title=?")
                args.append(str(v)[:120])
            elif k == "mode":
                sets.append("mode=?")
                args.append(str(v)[:16])
            elif k in {"policy", "metadata"}:
                sets.append(f"{k}=?")
                args.append(_dumps(v if isinstance(v, dict) else {}))
            else:
                sets.append(f"{k}=?")
                args.append(str(v)[:64])
        if not sets:
            return await self.get_chat_session(session_id)
        sets.append("updated_at=?")
        args.append(now())
        args.append(session_id)
        await self._exec(f"UPDATE chat_sessions SET {', '.join(sets)} WHERE id=?", args)
        return await self.get_chat_session(session_id)
    async def delete_chat_session(self, session_id: str) -> bool:
        async with self._write_lock:
            await self.db.execute("DELETE FROM sidecar_evidence WHERE session_id=?", (session_id,))
            await self.db.execute("DELETE FROM chat_proposals WHERE session_id=?", (session_id,))
            await self.db.execute("DELETE FROM chat_messages WHERE session_id=?", (session_id,))
            cur = await self.db.execute("DELETE FROM chat_sessions WHERE id=?", (session_id,))
            await self.db.commit()
            return bool(cur.rowcount)
    async def add_chat_message(self, session_id: str, role: str, content: str,
                               tool_calls: list[dict] | None = None, *,
                               run_id: str = "", status: str = "done",
                               citations: list[dict] | None = None,
                               tool_events: list[dict] | None = None,
                               prompt_tokens: int = 0, completion_tokens: int = 0,
                               error: str = "", meta: dict | None = None) -> int:
        async with self._write_lock:
            cur = await self.db.execute(
                "INSERT INTO chat_messages(session_id,role,content,tool_calls,run_id,status,"
                "citations,tool_events,prompt_tokens,completion_tokens,error,meta,created_at)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (session_id, str(role or "user"), str(content or ""),
                 _dumps(tool_calls or []), str(run_id or ""), str(status or "done"),
                 _dumps(citations or []), _dumps(tool_events or []),
                 int(prompt_tokens or 0), int(completion_tokens or 0),
                 str(error or "")[:1000], _dumps(meta or {}), now()),
            )
            await self.db.execute("UPDATE chat_sessions SET updated_at=? WHERE id=?", (now(), session_id))
            await self.db.commit()
            return int(cur.lastrowid or 0)
    async def get_chat_message(self, message_id: int) -> dict | None:
        row = await self._fetchone("SELECT * FROM chat_messages WHERE id=?", (int(message_id),))
        return serialize_chat_message(row) if row else None
    async def update_chat_message(self, message_id: int, **fields: Any) -> dict | None:
        allowed = {"content", "status", "citations", "tool_events", "tool_calls",
                   "prompt_tokens", "completion_tokens", "error", "meta", "run_id"}
        sets: list[str] = []
        args: list[Any] = []
        for k, v in fields.items():
            if k not in allowed or v is None:
                continue
            if k in {"citations", "tool_events", "tool_calls"}:
                sets.append(f"{k}=?")
                args.append(_dumps(v if isinstance(v, list) else []))
            elif k == "meta":
                sets.append("meta=?")
                args.append(_dumps(v if isinstance(v, dict) else {}))
            elif k in {"prompt_tokens", "completion_tokens"}:
                sets.append(f"{k}=?")
                args.append(int(v or 0))
            elif k == "error":
                sets.append("error=?")
                args.append(str(v)[:1000])
            else:
                sets.append(f"{k}=?")
                args.append(str(v) if k != "content" else str(v or ""))
        if not sets:
            return await self.get_chat_message(message_id)
        args.append(int(message_id))
        async with self._write_lock:
            await self.db.execute(f"UPDATE chat_messages SET {', '.join(sets)} WHERE id=?", args)
            await self.db.commit()
        msg = await self.get_chat_message(message_id)
        if msg:
            await self.db.execute(
                "UPDATE chat_sessions SET updated_at=? WHERE id=?",
                (now(), msg.get("session_id", "")))
            await self.db.commit()
        return msg
    async def list_chat_messages(self, session_id: str, limit: int = 200,
                                 *, include_superseded: bool = False) -> list[dict]:
        sql = "SELECT * FROM chat_messages WHERE session_id=?"
        if not include_superseded:
            sql += " AND COALESCE(status,'')<>'superseded'"
        sql += " ORDER BY id LIMIT ?"
        rows = await self._fetchall(sql, (session_id, max(1, min(int(limit or 200), 2000))))
        return [serialize_chat_message(r) for r in rows]
    async def list_recent_chat_messages(self, session_id: str, limit: int = 40,
                                        *, before_id: int = 0) -> list[dict]:
        sql = ("SELECT * FROM chat_messages WHERE session_id=?"
               " AND COALESCE(status,'')<>'superseded'")
        args: list[Any] = [session_id]
        if before_id:
            sql += " AND id<?"
            args.append(int(before_id))
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(max(1, min(int(limit or 40), 500)))
        rows = list(await self._fetchall(sql, args))
        return [serialize_chat_message(r) for r in reversed(rows)]
    async def reconcile_chat_messages(self) -> int:
        """进程重启后，把上次残留的 streaming 标记为 interrupted（不丢已存内容）。"""
        async with self._write_lock:
            cur = await self.db.execute(
                "UPDATE chat_messages SET status='interrupted',"
                " error=CASE WHEN COALESCE(error,'')='' THEN '服务重启，上一轮输出已中断' ELSE error END"
                " WHERE status='streaming'")
            await self.db.commit()
            return int(cur.rowcount or 0)

    # ---------------- 待确认提案 / 旁路证据 ----------------
    async def create_chat_proposal(self, *, session_id: str, run_id: str = "",
                                   task_id: str = "", finding_id: int = 0,
                                   kind: str, payload: dict | None = None,
                                   evidence_ids: list[Any] | None = None,
                                   status: str = "pending", idempotency_key: str = "",
                                   error: str = "") -> dict:
        key = str(idempotency_key or "")[:120]
        async with self._write_lock:
            if key:
                row = await self._fetchone(
                    "SELECT * FROM chat_proposals WHERE session_id=? AND idempotency_key=?",
                    (session_id, key))
                if row:
                    return serialize_chat_proposal(row)
            ts = now()
            cur = await self.db.execute(
                "INSERT INTO chat_proposals(session_id,run_id,task_id,finding_id,kind,payload,"
                "evidence_ids,status,created_at,idempotency_key,error) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (session_id, str(run_id or ""), str(task_id or ""), int(finding_id or 0),
                 str(kind or ""), _dumps(payload or {}), _dumps(evidence_ids or []),
                 str(status or "pending"), ts, key, str(error or "")),
            )
            await self.db.commit()
            pid = int(cur.lastrowid or 0)
        row = await self._fetchone("SELECT * FROM chat_proposals WHERE id=?", (pid,))
        return serialize_chat_proposal(row)
    async def get_chat_proposal(self, proposal_id: int) -> dict | None:
        row = await self._fetchone("SELECT * FROM chat_proposals WHERE id=?", (int(proposal_id),))
        return serialize_chat_proposal(row) if row else None
    async def list_chat_proposals(self, *, session_id: str = "", status: str = "",
                                  limit: int = 200) -> list[dict]:
        sql = "SELECT * FROM chat_proposals WHERE 1=1"
        args: list[Any] = []
        if session_id:
            sql += " AND session_id=?"
            args.append(session_id)
        if status:
            sql += " AND status=?"
            args.append(status)
        sql += " ORDER BY id ASC LIMIT ?"
        args.append(max(1, min(int(limit or 200), 1000)))
        rows = await self._fetchall(sql, args)
        return [serialize_chat_proposal(r) for r in rows]
    async def update_chat_proposal(self, proposal_id: int, **fields: Any) -> dict | None:
        allowed = {"status", "decided_at", "applied_ref", "error", "payload",
                   "evidence_ids", "task_id", "finding_id"}
        sets: list[str] = []
        args: list[Any] = []
        for k, v in fields.items():
            if k not in allowed or v is None:
                continue
            if k in {"payload", "evidence_ids"}:
                sets.append(f"{k}=?")
                args.append(_dumps(v if isinstance(v, (dict, list)) else {}))
            elif k == "finding_id":
                sets.append("finding_id=?")
                args.append(int(v or 0))
            else:
                sets.append(f"{k}=?")
                args.append(str(v)[:1000])
        if not sets:
            return await self.get_chat_proposal(proposal_id)
        args.append(int(proposal_id))
        await self._exec(f"UPDATE chat_proposals SET {', '.join(sets)} WHERE id=?", args)
        return await self.get_chat_proposal(proposal_id)
    async def create_sidecar_evidence(self, *, session_id: str, finding_id: int = 0,
                                      call_id: str = "", tool: str = "",
                                      request_payload: dict | None = None,
                                      response_payload: dict | None = None,
                                      task_id: str = "", run_id: str = "") -> dict:
        ts = now()
        async with self._write_lock:
            cur = await self.db.execute(
                "INSERT INTO sidecar_evidence(session_id,run_id,task_id,finding_id,call_id,tool,"
                "request_payload,response_payload,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                (session_id, str(run_id or ""), str(task_id or ""), int(finding_id or 0),
                 str(call_id or "")[:80], str(tool or "")[:80],
                 _dumps(request_payload or {}), _dumps(response_payload or {}), ts),
            )
            await self.db.commit()
            eid = int(cur.lastrowid or 0)
        row = await self._fetchone("SELECT * FROM sidecar_evidence WHERE id=?", (eid,))
        return serialize_sidecar_evidence(row)
    async def get_sidecar_evidence(self, evidence_id: int) -> dict | None:
        row = await self._fetchone("SELECT * FROM sidecar_evidence WHERE id=?", (int(evidence_id),))
        return serialize_sidecar_evidence(row) if row else None
    async def list_sidecar_evidence(self, session_id: str, limit: int = 200) -> list[dict]:
        rows = await self._fetchall(
            "SELECT * FROM sidecar_evidence WHERE session_id=? ORDER BY id ASC LIMIT ?",
            (session_id, max(1, min(int(limit or 200), 1000))))
        return [serialize_sidecar_evidence(r) for r in rows]
    async def list_companies(self) -> list[dict]:
        rows = await self._fetchall(
            "SELECT c.*, (SELECT COUNT(*) FROM company_scope s WHERE s.company_id=c.id) AS scope_count"
            " FROM companies c ORDER BY c.id")
        return [dict(r) for r in rows]
    async def upsert_company(self, name: str) -> dict:
        nkey = name.strip().lower()
        await self._exec("INSERT OR IGNORE INTO companies(name,nkey,created_at) VALUES(?,?,?)",
                         (name.strip(), nkey, now()))
        row = await self._fetchone("SELECT * FROM companies WHERE nkey=?", (nkey,))
        return dict(row) if row else {}
    async def add_company_scope(self, company_id: int, value: str, kind: str = "domain") -> None:
        await self._exec(
            "INSERT OR IGNORE INTO company_scope(company_id,value,kind,created_at) VALUES(?,?,?,?)",
            (company_id, value, kind, now()))
    async def company_scope(self, company_id: int) -> list[dict]:
        rows = await self._fetchall("SELECT * FROM company_scope WHERE company_id=? ORDER BY id",
                                    (company_id,))
        return [dict(r) for r in rows]
    async def add_task_scope(self, task_id: str, value: str, kind: str = "domain") -> None:
        await self._exec(
            "INSERT OR IGNORE INTO task_scope(task_id,value,kind,source,created_at)"
            " VALUES(?,?,?, 'manual', ?)", (task_id, value, kind, now()))
    async def list_task_scope(self, task_id: str) -> list[dict]:
        rows = await self._fetchall("SELECT * FROM task_scope WHERE task_id=? ORDER BY id", (task_id,))
        return [dict(r) for r in rows]
    async def add_constraint(self, task_id: str, kind: str, pattern: str, note: str = "") -> int:
        async with self._write_lock:
            cur = await self.db.execute(
                "INSERT INTO task_constraints(task_id,kind,pattern,note,created_at) VALUES(?,?,?,?,?)",
                (task_id, kind, pattern, note, now()))
            await self.db.commit()
            return int(cur.lastrowid or 0)
    async def list_constraints(self, task_id: str) -> list[dict]:
        rows = await self._fetchall("SELECT * FROM task_constraints WHERE task_id=? ORDER BY id",
                                    (task_id,))
        return [dict(r) for r in rows]
    async def add_intelligence(self, task_id: str, *, kind: str, title: str, body: str = "",
                               intent_id: int = 0) -> int:
        async with self._write_lock:
            cur = await self.db.execute(
                "INSERT INTO intelligence(task_id,intent_id,kind,title,body,created_at)"
                " VALUES(?,?,?,?,?,?)", (task_id, intent_id, kind, title[:300], body, now()))
            await self.db.commit()
            return int(cur.lastrowid or 0)
    async def list_intelligence(self, task_id: str, limit: int = 100) -> list[dict]:
        rows = await self._fetchall(
            "SELECT * FROM intelligence WHERE task_id=? ORDER BY id DESC LIMIT ?", (task_id, limit))
        return [dict(r) for r in rows]
    async def add_side_question(self, request_id: str, event: str, payload: Any) -> dict:
        await self._exec("INSERT INTO side_questions(request_id,event,payload,ts) VALUES(?,?,?,?)",
                         (request_id, event, _dumps(payload), now()))
        return {"request_id": request_id, "event": event, "payload": payload}
    async def list_side_questions(self, request_id: str) -> list[dict]:
        rows = await self._fetchall(
            "SELECT * FROM side_questions WHERE request_id=? ORDER BY id ASC", (request_id,))
        out = []
        for r in rows:
            d = dict(r)
            d["payload"] = _loads(d.get("payload"), {})
            out.append(d)
        return out
    async def cancel_side_question(self, request_id: str, reason: str = "user_cancel") -> dict:
        events = await self.list_side_questions(request_id)
        if not events:
            return {"ok": False, "error": "request not found", "request_id": request_id}
        if any(e.get("event") == "cancelled" for e in events):
            return {"ok": True, "already": True, "request_id": request_id}
        await self.add_side_question(request_id, "cancelled", {"reason": reason})
        return {"ok": True, "request_id": request_id}
