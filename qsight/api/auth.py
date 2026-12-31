"""轻量鉴权：HMAC 签名令牌（无第三方依赖）。

v0.1 默认 ``require_login=False``（单机开发）。开启后除 /api/health、/api/auth/* 外
所有 /api 都需要 ``Authorization: Bearer <token>``。
正式版会替换为 JWT + bcrypt（docs/10 §3），接口与头格式不变。
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time

from fastapi import Header, HTTPException

from qsight.config import Settings


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _unb64(s: str) -> bytes:
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)


def sign(settings: Settings, *, subject: str = "admin", ttl_s: int | None = None) -> str:
    secret = (settings.jwt_secret or settings.admin_password or "qsight-dev-secret").encode()
    exp = int(time.time()) + (ttl_s or settings.jwt_ttl_s)
    payload = _b64(json.dumps({"sub": subject, "exp": exp}, separators=(",", ":")).encode())
    sig = _b64(hmac.new(secret, payload.encode(), hashlib.sha256).digest())
    return f"{payload}.{sig}"


def verify(settings: Settings, token: str) -> dict:
    secret = (settings.jwt_secret or settings.admin_password or "qsight-dev-secret").encode()
    try:
        payload, sig = token.split(".", 1)
        expect = _b64(hmac.new(secret, payload.encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(sig, expect):
            raise ValueError("bad signature")
        data = json.loads(_unb64(payload))
        if int(data.get("exp", 0)) < time.time():
            raise ValueError("expired")
        return data
    except Exception as e:
        raise HTTPException(status_code=401, detail=f"invalid token: {e}") from e


async def require_user(settings: Settings, authorization: str | None = Header(default=None)) -> dict:
    if not settings.require_login:
        return {"sub": "anonymous"}
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="missing bearer token")
    return verify(settings, authorization.split(" ", 1)[1])
