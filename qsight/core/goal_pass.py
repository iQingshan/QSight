"""Goal pass-line gate: an auth goal cannot be proven by a login page alone."""

from __future__ import annotations
import contextlib
import json
import re
from typing import Any


_NEGATIVE_SURFACE_TOKENS = (
    "absent", "not found", "not_found", "not exposed", "no such", "none",
    "不存在", "未发现", "未提供", "无注册", "未暴露", "无此入口", "没有注册",
    "no register", "no invite", "无需注册",
)

_REG_ABSENT = re.compile(
    r"(?:注册(?:面|入口|接口|功能|页面)?|/register|/signup)[^。\n]{0,80}?"
    r"(?:不存在|未发现|未暴露|未提供|缺失|关闭|不可用|(?:全部|均)?\s*(?:返回|为)?\s*(?:Apache\s*)?404)|"
    r"无注册(?:入口|面|功能)|no\s+(?:registration|signup)", re.I)
_INV_ABSENT = re.compile(
    r"(?:邀请(?:码|入口|面|功能)?|/invite)[^。\n]{0,80}?"
    r"(?:不存在|未发现|未暴露|未提供|缺失|关闭|不可用|(?:全部|均)?\s*(?:返回|为)?\s*(?:Apache\s*)?404)|"
    r"无邀请(?:入口|码|机制)|no\s+invite", re.I)
_INI_ABSENT = re.compile(
    r"(?:初始密码|初始凭据|初始口令)[^。\n]{0,60}?"
    r"(?:不存在|未发现|未提供|没有|无|随机|自设)|无初始(?:密码|凭据)|no\s+initial", re.I)
_LOGIN_OUTCOME = re.compile(r"登录(?:成功|失败)|login\s+(?:success|failed)|用户名或密码错误", re.I)
_INV_POSITIVE = re.compile(r"(?:邀请码|邀请链接|invite\s*code|invitation\s*code)", re.I)
_INI_POSITIVE = re.compile(
    r"(?:初始密码|初始凭据|初始口令|默认密码)\s*[：:=]?\s*[A-Za-z0-9@!#$%_.-]{3,}|"
    r"initial[_ ]password\s*[:=]", re.I)


async def auth_surfaces_ready(store: Any, task_id: str) -> tuple[bool, str]:
    with contextlib.suppress(Exception):
        _task: dict[str, Any] = {}
        with contextlib.suppress(Exception):
            _task = dict(await store.get_task(task_id) or {})
        # Assessment tasks use a broad template goal that mentions
        # registration/login/invite/initial credentials.  Invite and initial
        # credential surfaces are optional coverage items for a general
        # assessment: their absence belongs in the report's coverage/gaps, not
        # as a hard closure blocker (real task t1 had /register 404 evidence
        # but never a literal "邀请不存在" fact, so the pass line blocked a
        # fully proven, fully reported assessment forever).  Login and
        # registration still need an outcome; benchmark/flag tasks keep the
        # strict challenge pass-line.
        _assessment = str(_task.get("mode") or "").strip().lower() == "assessment"
        goals = await store._fetchall(
            "SELECT summary FROM exploration_nodes WHERE task_id=? AND kind='goal'", (task_id,))
        text = " ".join(str(g["summary"] or "") for g in goals or [])
        if not any(k in text for k in ("注册", "登录", "邀请", "初始凭据", "认证", "register", "login")):
            return True, ""
        rows = await store._fetchall(
            "SELECT attribute,value_json,status FROM world_state WHERE task_id=?",
            (task_id,))
        # Read every status: a tested-but-refuted outcome (e.g. login failed) or
        # an explicitly recorded "surface absent" state is evidence too.  Using
        # only active rows hid negative conclusions and let "no state at all"
        # pass the login check.
        by_attr: dict[str, list[str]] = {}
        all_values: list[str] = []
        for r in rows or []:
            try:
                val = json.loads(r["value_json"] or "{}")
            except Exception:
                val = {"text": str(r["value_json"] or "")}
            txt = str(val)
            by_attr.setdefault(str(r["attribute"]), []).append(txt)
            all_values.append(txt)
        alltxt = " ".join(all_values).lower()
        # Facts are the raw evidence behind world_state.  A fact that explicitly
        # says "注册面不存在 / 全部 404" (or the invite/initial equivalent) is a
        # valid negative conclusion even if the classifier has not projected it
        # into a typed state yet.  Read-only here; no writes from a gate check.
        fact_rows = await store._fetchall(
            "SELECT summary, detail FROM exploration_nodes WHERE task_id=? AND kind='fact'"
            " ORDER BY id DESC LIMIT 400", (task_id,)) or []
        fact_blob = "\n".join(
            f"{r['summary'] or ''}\n{r['detail'] or ''}" for r in fact_rows)
        missing: list[str] = []
        # registration surface must be explicitly known if the goal asks for it
        if any(k in text for k in ("注册", "register")):
            rv = " ".join(by_attr.get("registration_state", [])).lower()
            if not rv:
                m = _REG_ABSENT.search(fact_blob)
                if m:
                    rv = "absent: " + m.group(0)
            if not rv:
                missing.append("registration_surface: 未建模（goal 提及注册；"
                               "需记录注册入口已测，或不存在/未暴露的证据）")
            else:
                positive = any(k in rv for k in ("account=", "success", "created", "testuser"))
                negative = any(k in rv for k in _NEGATIVE_SURFACE_TOKENS)
                if not (positive or negative):
                    missing.append("registration_surface: 状态存在但无成功/不存在结论")
        # login must have an outcome or a concrete blocker; "untested" is not enough
        lv = " ".join(by_attr.get("login_outcome", [])).lower()
        bv = " ".join(by_attr.get("blocker_state", [])).lower()
        if any(k in text for k in ("登录", "login")):
            tested = any(k in lv for k in (
                "success", "failed", "error", "blocked", "denied", "timeout", "captcha", "mfa"))
            if not tested:
                tested = bool(_LOGIN_OUTCOME.search(fact_blob))
            blocked = any(k in bv for k in ("blocked", "missing", "requires", "blocked_by"))
            if not tested and not blocked:
                missing.append("login_surface: untested（尚未真实登录/未记录 blocker）")
        if not _assessment and ("邀请" in text or "invite" in text.lower()):
            inv_ok = bool(by_attr.get("invite_state")) or bool(
                _INV_POSITIVE.search(alltxt + "\n" + fact_blob)) or bool(
                _INV_ABSENT.search(fact_blob))
            if not inv_ok:
                missing.append("invite_surface: 未建模/无证据（goal 提及邀请）")
        if not _assessment and any(k in text for k in ("初始凭据", "初始密码", "初始口令")):
            ini_ok = bool(by_attr.get("initial_credential_state")) or bool(
                _INI_POSITIVE.search(alltxt + "\n" + fact_blob)) or bool(
                _INI_ABSENT.search(fact_blob))
            if not ini_ok:
                missing.append("initial_credential_surface: 未建模/无证据")
        if missing:
            return False, "；".join(missing)
        return True, ""
    return False, "goal pass-line check failed"


__all__ = ["auth_surfaces_ready"]
