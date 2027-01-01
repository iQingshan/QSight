"""Registration-surface discovery: an actual anchor labelled 注册/立即注册/
register/signup creates an endpoint asset + one high-priority probe intent.
Generic: follows the real href instead of guessing URL paths."""

from __future__ import annotations

import contextlib
import html as _html
import re
from urllib.parse import urljoin, urlsplit

_ANCHOR = re.compile(r'<a\b[^>]*href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', re.I | re.S)
_LABEL = re.compile(r"立即注册|注册账号|注册|register|sign\s*up|signup|create\s+account|开户", re.I)
_TAG = re.compile(r"<[^>]+>")


def detect_links(text: str, base_url: str = "") -> list[dict[str, str]]:
    t = str(text or "")
    if not t or not _LABEL.search(_TAG.sub(" ", t)):
        return []
    out: list[dict[str, str]] = []
    base_host = (urlsplit(base_url).hostname or "").lower()
    for href, inner in _ANCHOR.findall(t):
        label = _html.unescape(_TAG.sub(" ", inner)).strip()
        label = re.sub(r"\s+", " ", label)
        if not _LABEL.search(label):
            continue
        href = _html.unescape(href).strip()
        u = urljoin(base_url or "http://localhost/", href)
        if base_host and (urlsplit(u).hostname or "").lower() != base_host:
            continue
        p = urlsplit(u)
        if p.scheme not in ("http", "https"):
            continue
        path = p.path + (("?" + p.query) if p.query else "")
        out.append({"url": u, "path": path, "label": label[:80]})
    return out


async def _seed(ctx, links: list[dict[str, str]]) -> None:
    from qsight.core import blackboard as _bb
    for item in links:
        with contextlib.suppress(Exception):
            await ctx.store.insert_assets(
                ctx.task_id, [{"type": "endpoint", "value": item["path"], "url": item["url"]}],
                int(getattr(ctx, "intent_id", 0) or 0))
        with contextlib.suppress(Exception):
            await ctx.store.add_intelligence(
                ctx.task_id, kind="registration_surface", title=f"注册入口 {item['label']}",
                body=item["url"], intent_id=int(getattr(ctx, "intent_id", 0) or 0))
    with contextlib.suppress(Exception):
        await _bb.publish(
            ctx.store, ctx.task_id,
            f"打开注册入口 {links[0]['url'][:160]}：提取注册表单字段/action/验证码/CA 要求，"
            "匿名提交一次并验证是否可创建账号，随后用新账号登录",
            priority=86, detail="registration_surface", managed=True)


def note(ctx, url: str, text: str) -> str:
    """Sync post-response hook: schedule endpoint/intent seeding; return hint."""
    links = detect_links(text, url)
    if not links:
        return ""
    seen = ctx.extra.setdefault("task_memo", {}).setdefault("registration_seeded", {})
    key = links[0]["path"].lower()
    if key in seen:
        return ""
    seen[key] = True
    try:
        from qsight.core.perception import _spawn
        _spawn(_seed(ctx, links))
    except Exception:
        pass
    return (f"\n\n[发现注册入口] {links[0]['label']} → {links[0]['url'][:160]}\n"
            "已投递注册面探测意图；下一步按真实链接检查注册表单/验证码/CA/匿名注册，"
            "不要只停留在登录页。")


async def seed_followup(store, task_id: str, text: str, *, source: str = "fact") -> int:
    """When a registration-success fact appears, create the account credential
    candidate and a direct follow-up intent (login / use registration session)."""
    t = str(text or "")
    if not re.search(r"注册成功|创建账号|匿名.{0,10}注册|saveValue.{0,20}success|初始密码", t, re.I):
        return 0
    u = re.search(r"(testuser[0-9A-Za-z_-]{2,40})", t, re.I) or re.search(
        r"(?:name|username)[=:]\s*([A-Za-z0-9][A-Za-z0-9_.-]{2,50})", t, re.I)
    user = u.group(1) if u else ""
    if user in ("...", "…", "test") or user.startswith("."):
        user = ""
    pw = re.search(r"(?:初始密码|默认密码|password)\s*[：:=」\"` ]*\s*([A-Za-z0-9@!#$%_.-]{6,80})", t, re.I)
    password = pw.group(1) if pw else ""
    if not user:
        return 0
    cid = 0
    with contextlib.suppress(Exception):
        row = await store._fetchone(
            "SELECT id FROM credentials WHERE task_id=? AND username=? LIMIT 1", (task_id, user))
        if row:
            cid = int(row["id"] or 0)
        elif password:
            cid = int(await store.add_credential(
                task_id, label=f"registered:{user}", username=user, password=password,
                endpoint="/Account/Login", source=t[:5000], protocol="http",
                meta={"candidate": True, "registration_surface": True,
                      "session_valid": False, "session_status": "candidate"}))
    with contextlib.suppress(Exception):
        from qsight.core import blackboard as _bb
        if await store._fetchone(
                "SELECT id FROM exploration_nodes WHERE task_id=? AND kind='intent' "
                "AND state IN ('open','running') AND payload LIKE '%registration_followup%' LIMIT 1",
                (task_id,)):
            return cid
        summary = (f"用新注册账号 {user} 登录 /Account/Login（RSA 加密密码 + CA 字段），"
                   "保存会话后访问 /OnlineApply、/Account 等认证后页面做身份/越权/业务测试；"
                   "若 CA 不可用，先用注册响应 session cookie 做认证后访问验证")
        if cid:
            summary += f"（credential_id={cid}）"
        await _bb.publish(store, task_id, summary, priority=96,
                          detail="registration_followup", managed=True)
    return cid


__all__ = ["detect_links", "note"]
