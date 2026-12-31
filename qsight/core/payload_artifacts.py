"""Python payload artifact builders (Phase 2).

LLM chooses gadget / encoding / strategy; Python builds exact bytes, validates
locally, then the worker sends the artifact.  This avoids LLM output token
truncation on long Base64 / binary payloads.
"""

from __future__ import annotations

import base64
import gzip
import json
import urllib.parse
from typing import Any


def _to_bytes(value: Any) -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        return value.encode("utf-8", "surrogateescape")
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def build(kind: str, data: Any = None, **params: Any) -> bytes:
    k = str(kind or "").lower().strip()
    raw = _to_bytes(data)
    if k in ("raw", "bytes"):
        return raw
    if k == "json":
        return json.dumps(data if data is not None else params, ensure_ascii=False,
                          separators=(",", ":")).encode("utf-8")
    if k == "form":
        obj = data if isinstance(data, dict) else params
        return urllib.parse.urlencode({str(a): str(b) for a, b in obj.items()}).encode()
    if k == "urlencode":
        return urllib.parse.quote_from_bytes(raw, safe="").encode()
    if k == "base64":
        return base64.b64encode(raw)
    if k == "base64url":
        return base64.urlsafe_b64encode(raw).rstrip(b"=")
    if k == "hex":
        return raw.hex().encode()
    if k == "gzip":
        return gzip.compress(raw, compresslevel=int(params.get("level", 9)))
    if k == "multipart":
        boundary = str(params.get("boundary") or "----QSightBoundary7f3a")
        field = str(params.get("field") or "file")
        filename = str(params.get("filename") or "artifact.bin")
        ctype = str(params.get("content_type") or "application/octet-stream")
        head = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"{field}\"; "
                f"filename=\"{filename}\"\r\nContent-Type: {ctype}\r\n\r\n").encode()
        return head + raw + f"\r\n--{boundary}--\r\n".encode()
    raise ValueError(f"unknown artifact kind: {kind}")


def validate(kind: str, blob: bytes) -> dict[str, Any]:
    """Local structural sanity check before sending; never proves exploitation."""
    b = bytes(blob or b"")
    out = {"kind": kind, "bytes": len(b), "ok": bool(b), "warnings": []}
    if len(b) > 2_000_000:
        out["warnings"].append("large artifact >2MB; check WAF/body limits")
    if any(x in b[:200] for x in (b"${", b"{{", b"<%")):
        out["warnings"].append("template markers present")
    return out


def materialize(text: str, encoding: str = "base64") -> bytes:
    """Decode an existing encoded blob; keeps long payloads out of the prompt."""
    return base64.b64decode(text) if encoding == "base64" else bytes.fromhex(text)


__all__ = ["build", "validate", "materialize"]
