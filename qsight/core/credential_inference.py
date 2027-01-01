"""Derive *candidate* credential state from password-reset facts.

Generic problem: reset was recorded as a text fact but never became a
credential, so the planner could not see "admin now has this password".
We store only candidates (session_valid=false); the planner sees them and must
verify login; they never count as an effective session.

No target/benchmark-specific passwords are hardcoded here: a credential is
only derived when the source text itself supplies both user and password in a
generic reset/default context.
"""

from __future__ import annotations

import contextlib
import json
import re
from typing import Any


def _extract(text: str) -> dict[str, str] | None:
    t = str(text or "")
    if not re.search(r"密码|password|reset|重置", t, re.I):
        return None
    if not re.search(r"重置成功|重置完成|密码重置|password_reset|UPDATE\s+users|new_password|已重置|已改为", t, re.I):
        return None
    user = ""
    for pat in (r'"username"\s*:\s*"([^"]+)"', r"(?:username|用户名|账号)\s*[=:：]\s*([A-Za-z0-9_.-]{2,40})",
                r"(?:账号|用户名)\s*(?:为|是)?\s*([A-Za-z0-9_.-]{2,40})"):
        m = re.search(pat, t, re.I)
        if m:
            user = m.group(1)
            break
    if not user and re.search(r"\badmin\b", t, re.I):
        user = "admin"
    if not user:
        return None
    pw = ""
    for pat in (r'"new_password"\s*:\s*"([^"]+)"', r"new_password\s*[=:]\s*([^\s&\"']+)",
                r"(?:重置为|密码为|默认密码|默认口令|改成了?|改为)\s*[「\"']?([A-Za-z0-9@!#$%_.-]{6,80})"):
        m = re.search(pat, t, re.I)
        if m:
            pw = m.group(1)
            break
    if not pw:
        return None
    return {"username": user, "password": pw}


async def maybe_derive(store: Any, task_id: str, text: str, *, source: str = "record_fact") -> int:
    """Return new credential id, or 0. Candidate only; never effective session."""
    parsed = _extract(text)
    if not parsed:
        return 0
    user, pw = parsed["username"], parsed["password"]
    # Only source text is accepted by add_credential provenance check; the
    # candidate is clearly marked and cannot count as an effective session.
    with contextlib.suppress(Exception):
        row = await store._fetchone(
            "SELECT id FROM credentials WHERE task_id=? AND username=? AND password=? LIMIT 1",
            (task_id, user, pw))
        if row:
            return int(row["id"] or 0)
        return int(await store.add_credential(
            task_id, label=f"candidate: reset {user}", username=user, password=pw,
            endpoint="", source=text[:4000], protocol="http",
            meta={"candidate": True, "derived_from": source,
                  "session_valid": False, "session_status": "candidate",
                  "reset_password": True}))
    return 0


__all__ = ["maybe_derive"]
