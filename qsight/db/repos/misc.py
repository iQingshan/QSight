"""Store 的 misc 域（docs/124 §2.3：按域拆 mixin，方法体零改动）。"""

from __future__ import annotations

import contextlib
import json
import re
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
            return int(cur.lastrowid or 0)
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
    async def create_chat_session(self, *, title: str = "新对话", task_id: str = "") -> dict:
        sid = f"c_{int(time.time() * 1000):x}"
        ts = now()
        await self._exec(
            "INSERT INTO chat_sessions(id,task_id,title,created_at,updated_at) VALUES(?,?,?,?,?)",
            (sid, task_id, title[:120], ts, ts),
        )
        return {"id": sid, "task_id": task_id, "title": title, "created_at": ts, "updated_at": ts}
    async def list_chat_sessions(self, limit: int = 50) -> list[dict]:
        rows = await self._fetchall(
            "SELECT s.*, (SELECT COUNT(*) FROM chat_messages m WHERE m.session_id=s.id) AS messages"
            " FROM chat_sessions s ORDER BY s.updated_at DESC LIMIT ?", (limit,))
        return [dict(r) for r in rows]
    async def get_chat_session(self, session_id: str) -> dict | None:
        row = await self._fetchone("SELECT * FROM chat_sessions WHERE id=?", (session_id,))
        return dict(row) if row else None
    async def add_chat_message(self, session_id: str, role: str, content: str,
                               tool_calls: list[dict] | None = None) -> int:
        async with self._write_lock:
            cur = await self.db.execute(
                "INSERT INTO chat_messages(session_id,role,content,tool_calls,created_at)"
                " VALUES(?,?,?,?,?)",
                (session_id, role, content, _dumps(tool_calls or []), now()),
            )
            await self.db.execute("UPDATE chat_sessions SET updated_at=? WHERE id=?", (now(), session_id))
            await self.db.commit()
            return int(cur.lastrowid or 0)
    async def list_chat_messages(self, session_id: str, limit: int = 200) -> list[dict]:
        rows = await self._fetchall(
            "SELECT * FROM chat_messages WHERE session_id=? ORDER BY id LIMIT ?", (session_id, limit))
        out = []
        for r in rows:
            d = dict(r)
            d["tool_calls"] = _loads(d.get("tool_calls"), [])
            out.append(d)
        return out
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
