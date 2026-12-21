"""跨任务共享资产图（ARTEX-like，程序计算父链与去重）。

背景（docs/348 §3）：ARTEX 的双图里，资产图是**跨 task 共享**的：
``root_domain / subdomain / ip / service / app / endpoint``；parent-child 与去重由
程序计算，agent / worker 只提交 raw observations。QSight 已有 ``qsight/db/asset_graph.py``
（按 task 的 parent-child 边 + 历史资产导入），但那份图仍是「任务内」的；本模块补
「跨任务共享资产图」，但**不放松 scope**。

设计要点
--------
* 实体类型：``root_domain / subdomain / ip / service / app / endpoint / credential_ref``；
  key 是确定性的 ``<type>:<canonical value>``（host 小写、IP 压缩、URL 去默认端口 /
  去 fragment / 去 userinfo / 敏感 query 参数打码、service 规范成 ``host:port``）。
* 边只有一种：``derived_from``，方向 ``parent -> child``（与 ``exploration_edges`` 一致，
  即 ``child derived_from parent``）：``root_domain -> subdomain -> service -> endpoint``，
  ``ip -> service``，``service -> app``，``endpoint|service -> credential_ref``。
* 去重：同一 key 只留一个实体，多个 raw 观察（asset / fact / finding / credential）
  合并为 ``sources`` 出处；重复 ingest 幂等。parent 由程序从 URL / host:port 推导，
  不读取模型给的 parent。
* scope 边界（复用 :mod:`qsight.core.task_relations`）：
  - ingest 时只收「提交任务自己、或其同业务/显式关联任务的 effective scope 授权」的
    实体/边（fail closed；范围外第三方链接不落图）。同业务另一入口里提到、且在对方
    scope 内的目标会保留，从而真正跨任务共享；
  - 读取时按**当前任务**的 effective scope 再校验：
    * 只返回本任务或「同业务 / 显式关联任务」的观察（``include_shared`` 可关）；
    * 目标必须全部落在当前任务 scope 内；无目标的记录（如未绑定端点的凭据引用）
      要求来源任务 scope 被当前任务 scope 完全覆盖；
    * 范围外实体/边/出处/标题/标签不出现在 :func:`graph_view`，更不会出现在
      :func:`render_planner_context`；
    * 凭据只存**引用**（label / username / endpoint / credential_id），
      口令、Token、Cookie 永不入图（key 也不含秘密）。
* 持久化：``settings[key=shared_asset_graph.state]``（JSON，一次读改写，模块级
  asyncio lock 串行化）；不新增表、不新增 Store 方法。
* 渲染：:func:`render_planner_context` 给 planner 一个紧凑只读块；默认只展示
  「共享自其它任务」的实体（避免给本来就很长的 planner prompt 再加噪声），
  ``include_own=True`` 可展示本任务自己的资产链。任务内资产列表仍由原有
  ``planner_context.assets_and_creds`` 负责。

接入（最小接线，无需改其它模块）::

    from qsight.core import shared_asset_graph as _sag

    with contextlib.suppress(Exception):
        system += await _sag.render_planner_context(store, task_id)

或由 runner / worker 在写回事实、发现、资产后调用
``await _sag.ingest_task(store, task_id)``；``graph_view`` 默认会懒同步本任务与
同业务关联任务（可 ``sync=False`` 只读已持久化的图）。
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import ipaddress
import json
import re
import weakref
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping, Sequence
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from qsight.core import task_relations as _tr

#: Settings key holding the persisted shared graph (JSON).
SETTING_KEY = "shared_asset_graph.state"
GRAPH_SETTING_KEY = SETTING_KEY
GRAPH_VERSION = 1
EDGE_KIND = "derived_from"
ENTITY_TYPES = (
    "root_domain", "subdomain", "ip", "service", "app", "endpoint", "credential_ref",
)

_URL_SCHEMES = ("http", "https", "ws", "wss")
_DEFAULT_PORT = {"http": 80, "https": 443, "ws": 80, "wss": 443}
_TYPE_ORDER = {name: index for index, name in enumerate(ENTITY_TYPES)}
_RENDER_PRIORITY = {
    "endpoint": 0, "app": 1, "credential_ref": 2, "service": 3,
    "subdomain": 4, "root_domain": 5, "ip": 6,
}

# Bounds: the graph lives in one settings row, so keep it compact.  Real QSight
# tasks currently hold <= a few dozen assets / <= 100 facts, so these are generous.
_MAX_ASSETS = 1200
_MAX_FACTS = 400
_MAX_FINDINGS = 200
_MAX_CREDENTIALS = 100
_MAX_TOTAL_ENTITIES = 8000
_MAX_TOTAL_EDGES = 20000
_MAX_SOURCES_PER_ENTITY = 12
_MAX_URLS_PER_OBS = 120
_MAX_TEXT = 20000
_MAX_LABEL = 120

_BARE_HOST_RE = re.compile(
    r"(?i)(?<![a-z0-9_.@-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,12})(?![a-z0-9-])"
)
_BARE_IP_RE = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")

_LOCKS: "weakref.WeakKeyDictionary[Any, asyncio.Lock]" = weakref.WeakKeyDictionary()


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #


def _lock() -> asyncio.Lock:
    loop = asyncio.get_running_loop()
    lock = _LOCKS.get(loop)
    if lock is None:
        lock = asyncio.Lock()
        _LOCKS[loop] = lock
    return lock


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _one_line(value: Any, limit: int = _MAX_LABEL) -> str:
    text = " ".join(str(value or "").split())
    return text if len(text) <= limit else text[:limit].rstrip() + "…"


def _clean_text(value: Any, limit: int = _MAX_LABEL) -> str:
    text = " ".join(str(value or "").replace("\x00", " ").split())
    return text[:limit].strip()


def _int_or_none(value: Any) -> int | None:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return None
    return number if 0 < number <= 65535 else None


def _norm_host_text(host: Any) -> str:
    text = str(host or "").strip().lower().rstrip(".")
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    return text


def _canonical_ip(host: Any) -> str:
    text = str(host or "").strip().strip("[]")
    if not text:
        return ""
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return ""


def _valid_host(host: Any) -> str:
    """Canonical host (compressed IP or lower-case hostname); ``""`` if malformed."""
    text = _norm_host_text(host)
    if not text or len(text) > 253 or "*" in text or ".." in text:
        return ""
    if any(ch.isspace() for ch in text):
        return ""
    ip = _canonical_ip(text)
    if ip:
        return ip
    if not re.fullmatch(r"[a-z0-9_](?:[a-z0-9_.-]*[a-z0-9_])?", text):
        return ""
    return text


def canonical_host(value: Any) -> str:
    """Extract a canonical host from a URL, ``host:port``, ``[ipv6]:port`` or host."""
    text = str(value or "").strip()
    if not text:
        return ""
    if "://" in text:
        try:
            return _norm_host_text(urlsplit(text).hostname or "")
        except ValueError:
            return ""
    text = text.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0].strip()
    if text.startswith("["):
        end = text.find("]")
        return _norm_host_text(text[1:end]) if end > 0 else ""
    if "@" in text:
        text = text.rsplit("@", 1)[1]
    if text.count(":") == 1:
        head, tail = text.rsplit(":", 1)
        if tail.isdigit():
            text = head
    return _norm_host_text(text)


def _sensitive_param(name: Any) -> bool:
    key = str(name or "").strip().lower()
    if not key:
        return False
    if key in {"key", "code", "sig", "sid", "auth", "pwd", "pass", "token", "secret", "jwt", "ticket"}:
        return True
    for hint in (
        "token", "passwd", "password", "secret", "apikey", "api_key", "access_key",
        "private_key", "session", "cookie", "jwt", "signature", "credential",
        "authorization", "bearer",
    ):
        if hint in key:
            return True
    return key.endswith("_key") or key.endswith("-key") or key.startswith("key_")


def _looks_like_target(value: str) -> bool:
    """True for a query value that is itself a URL / host / IP (e.g. ``next=https://...``)."""
    text = str(value or "").strip()
    if not text:
        return False
    if "://" in text or text.startswith("//"):
        return True
    if _BARE_HOST_RE.fullmatch(text) or _BARE_IP_RE.fullmatch(text):
        return True
    if _parse_service(text):
        return True
    if "/" in text:
        head = text.split("/", 1)[0]
        if _BARE_HOST_RE.fullmatch(head) or _BARE_IP_RE.fullmatch(head) or _parse_service(head):
            return True
    return False


def _redact_query(query: str) -> str:
    if not query:
        return ""
    try:
        pairs = parse_qsl(query, keep_blank_values=True)
    except Exception:                                        # noqa: BLE001
        return query
    masked: list[tuple[str, str]] = []
    changed = False
    for name, value in pairs:
        if _sensitive_param(name) and value != "":
            masked.append((name, "***"))
            changed = True
        elif _looks_like_target(value):
            # an in-scope URL's query must not smuggle an out-of-scope target
            masked.append((name, "***"))
            changed = True
        else:
            masked.append((name, value))
    if not changed:
        return query
    # keep the mask human-readable (urlencode would turn "***" into "%2A%2A%2A")
    return urlencode(masked, doseq=True).replace("%2A", "*")


def _parse_url(raw: Any) -> dict[str, Any] | None:
    text = str(raw or "").strip()
    if "://" not in text:
        return None
    try:
        parts = urlsplit(text)
        scheme = (parts.scheme or "").lower()
        if scheme not in _URL_SCHEMES:
            return None
        host = _valid_host(parts.hostname or "")
        port = parts.port
    except ValueError:
        return None
    if not host:
        return None
    if port is None:
        port = _DEFAULT_PORT[scheme]
    if not 0 < int(port) <= 65535:
        return None
    return {"scheme": scheme, "host": host, "port": int(port),
            "path": parts.path or "/", "query": parts.query or ""}


def canonical_url(url: Any) -> str:
    """Deterministic, secret-free URL form used as endpoint key/value.

    * scheme/host lower-case, default port removed, fragment dropped;
    * userinfo (``user:pass@``) dropped; ``;jsessionid=...`` path params dropped;
    * values of sensitive query params (token/password/session/...) replaced by ``***``.
    """
    parsed = _parse_url(url)
    if parsed is None:
        return ""
    scheme, host, port = parsed["scheme"], parsed["host"], parsed["port"]
    path = parsed["path"] or "/"
    path = re.sub(r";(?:jsessionid|phpsessid|sessionid)=[^/?#;]*", "", path, flags=re.I)
    if not path.startswith("/"):
        path = "/" + path
    query = _redact_query(parsed["query"])
    netloc = f"[{host}]" if ":" in host else host
    if port != _DEFAULT_PORT[scheme]:
        netloc = f"{netloc}:{port}"
    return urlunsplit((scheme, netloc, path, query, ""))


def _service_value(host: str, port: int) -> str:
    return f"[{host}]:{int(port)}" if ":" in host else f"{host}:{int(port)}"


def _parse_service(value: Any) -> tuple[str, int] | None:
    """Parse ``host:port`` / ``[ipv6]:port`` / ``scheme://host[:port]/...`` -> (host, port)."""
    text = str(value or "").strip()
    if not text:
        return None
    if "://" in text:
        parsed = _parse_url(text)
        return (parsed["host"], parsed["port"]) if parsed else None
    head = re.split(r"[\s|,;]+", text, 1)[0].strip()
    if "://" in head:
        parsed = _parse_url(head)
        return (parsed["host"], parsed["port"]) if parsed else None
    if "/" in head:
        head = head.split("/", 1)[0]                       # bare host:port/path -> host:port
    match = re.fullmatch(r"\[([^\]]+)\]:(\d{1,5})", head)
    if match:
        host, port_text = _valid_host(match.group(1)), match.group(2)
    elif head.count(":") == 1:
        left, port_text = head.rsplit(":", 1)
        if not port_text.isdigit():
            return None
        host = _valid_host(left)
    elif head.count(":") > 1:
        left, _, port_text = head.rpartition(":")
        if not port_text.isdigit() or not _canonical_ip(left):
            return None
        host = _canonical_ip(left)
    else:
        return None
    port = _int_or_none(port_text)
    if not host or port is None:
        return None
    return host, port


def _slug(value: Any, limit: int = 48) -> str:
    text = re.sub(r"[^a-z0-9]+", "-", str(value or "").lower()).strip("-")
    return text[:limit].strip("-")


def _canonical_app_value(value: Any) -> str:
    """App identity = ``<host>:<port>|<slug(title)>`` (port included: visibility is per target)."""
    text = str(value or "").strip()
    if not text:
        return ""
    if "|" in text:
        host_part, slug_part = text.split("|", 1)
    else:
        host_part, slug_part = text, "web"
    parsed: tuple[str, int] | None
    if "://" in host_part:
        url = _parse_url(host_part)
        parsed = (url["host"], url["port"]) if url else None
    else:
        parsed = _parse_service(host_part)
    if parsed is None:
        return ""
    return f"{_service_value(*parsed)}|{_slug(slug_part) or 'web'}"


def entity_key(entity_type: Any, value: Any) -> str:
    """Deterministic entity key ``<type>:<canonical value>``; ``""`` when invalid."""
    etype = str(entity_type or "").strip().lower()
    raw = str(value or "").strip()
    if etype not in ENTITY_TYPES or not raw:
        return ""
    if etype in ("root_domain", "subdomain"):
        host = _valid_host(canonical_host(raw))
        return f"{etype}:{host}" if host else ""
    if etype == "ip":
        ip = _canonical_ip(canonical_host(raw))
        return f"ip:{ip}" if ip else ""
    if etype == "service":
        parsed = _parse_service(raw)
        return f"service:{_service_value(*parsed)}" if parsed else ""
    if etype == "endpoint":
        url = canonical_url(raw)
        return f"endpoint:{url}" if url else ""
    if etype == "app":
        app_value = _canonical_app_value(raw)
        return f"app:{app_value}" if app_value else ""
    return f"credential_ref:{raw}"


def _norm_targets(raw: Any) -> list[list[Any]]:
    out: list[list[Any]] = []
    seen: set[tuple[str, int | None]] = set()
    for item in raw or ():
        if isinstance(item, Mapping):
            host_raw, port_raw = item.get("host"), item.get("port")
        elif isinstance(item, (list, tuple)) and item:
            host_raw = item[0]
            port_raw = item[1] if len(item) > 1 else None
        else:
            continue
        host = _valid_host(canonical_host(host_raw))
        if not host:
            continue
        port = None if port_raw in (None, "") else _int_or_none(port_raw)
        if port_raw not in (None, "") and port is None:
            continue
        pair = (host, port)
        if pair in seen:
            continue
        seen.add(pair)
        out.append([host, port])
    out.sort(key=lambda pair: (pair[0], -1 if pair[1] is None else int(pair[1])))
    return out


def _union_targets(*groups: Any) -> list[list[Any]]:
    merged: list[Any] = []
    for group in groups:
        if group:
            merged.extend(group)
    return _norm_targets(merged)


def _targets_of_endpoint(raw: Any) -> list[list[Any]]:
    """Targets implied by a credential endpoint string (URL / host:port / bare host)."""
    text = str(raw or "").strip()
    if not text or text.startswith("/"):
        return []
    if "://" in text:
        parsed = _parse_url(text)
        return [[parsed["host"], parsed["port"]]] if parsed else []
    parsed_service = _parse_service(text)
    if parsed_service:
        return [[parsed_service[0], parsed_service[1]]]
    host = _valid_host(canonical_host(text))
    return [[host, None]] if host else []


def entity_targets(entity: Mapping[str, Any]) -> list[list[Any]]:
    """Program-computed authorisation targets of a stored entity (deduped, sorted)."""
    etype = str(entity.get("type") or "").strip().lower()
    if etype in ("app", "credential_ref"):
        targets = entity.get("targets")
        if not targets:
            if etype == "credential_ref":
                attrs = entity.get("attrs") if isinstance(entity.get("attrs"), Mapping) else {}
                flat: list[Any] = []
                for endpoint in attrs.get("endpoints") or ():
                    flat.extend(_targets_of_endpoint(endpoint))
                return _norm_targets(flat)
            service = _parse_service(str(entity.get("value") or "").split("|", 1)[0])
            return [[service[0], service[1]]] if service else []
        return _norm_targets(targets)
    value = entity.get("value")
    if etype in ("root_domain", "subdomain"):
        host = _valid_host(canonical_host(value))
        return [[host, None]] if host else []
    if etype == "ip":
        ip = _canonical_ip(canonical_host(value))
        return [[ip, None]] if ip else []
    if etype == "service":
        parsed = _parse_service(value)
        return [[parsed[0], parsed[1]]] if parsed else []
    if etype == "endpoint":
        parsed = _parse_url(value)
        return [[parsed["host"], parsed["port"]]] if parsed else []
    return []


def _entity_authorised(receiver: Any, source: Any, targets: Sequence[Any]) -> bool:
    """All targets must be allowed by receiver; target-less records fall back to scope coverage."""
    clean: list[tuple[str, int | None]] = []
    for item in targets or ():
        if isinstance(item, Mapping):
            host_raw, port_raw = item.get("host"), item.get("port")
        elif isinstance(item, (list, tuple)) and item:
            host_raw = item[0]
            port_raw = item[1] if len(item) > 1 else None
        else:
            continue
        host = _valid_host(canonical_host(host_raw))
        if not host:
            continue
        clean.append((host, _int_or_none(port_raw) if port_raw not in (None, "") else None))
    if clean:
        return all(receiver.allows(host, port) for host, port in clean)
    return _tr._scope_covers(receiver, source)


# --------------------------------------------------------------------------- #
# Entity drafts (pure, deterministic)
# --------------------------------------------------------------------------- #


def _draft(etype: str, value: Any, *, label: Any = "", attrs: Mapping[str, Any] | None = None,
           parents: Iterable[str] = (), targets: Any = ()) -> dict[str, Any] | None:
    etype = str(etype or "").strip().lower()
    raw_value = str(value or "").strip()
    key = entity_key(etype, raw_value)
    if not key:
        return None
    if etype == "endpoint":
        raw_value = canonical_url(raw_value)
    elif etype == "service":
        parsed = _parse_service(raw_value)
        if parsed is None:
            return None
        raw_value = _service_value(*parsed)
    elif etype == "app":
        raw_value = _canonical_app_value(raw_value)
    parent_keys: list[str] = []
    for parent in parents or ():
        text = str(parent or "")
        if text and text not in parent_keys and text != key:
            parent_keys.append(text)
    return {
        "key": key,
        "type": etype,
        "value": raw_value,
        "label": _clean_text(label, _MAX_LABEL) or raw_value,
        "attrs": dict(attrs or {}),
        "targets": _norm_targets(targets),
        "parents": parent_keys,
    }


def _dedupe_drafts(drafts: Iterable[dict[str, Any] | None]) -> list[dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for draft in drafts:
        if not draft:
            continue
        key = draft["key"]
        if key not in out:
            out[key] = draft
            continue
        existing = out[key]
        for parent in draft.get("parents") or ():
            if parent not in existing["parents"]:
                existing["parents"].append(parent)
        existing["targets"] = _union_targets(existing["targets"], draft.get("targets"))
        for name, value in (draft.get("attrs") or {}).items():
            if value and not existing["attrs"].get(name):
                existing["attrs"][name] = value
        if not existing.get("label") and draft.get("label"):
            existing["label"] = draft["label"]
    return list(out.values())


def _host_drafts(host: Any) -> list[dict[str, Any]]:
    """root_domain / subdomain / ip chain for a host (no service)."""
    clean = _valid_host(canonical_host(host))
    if not clean:
        return []
    ip = _canonical_ip(clean)
    if ip:
        draft = _draft("ip", ip, targets=[[ip, None]])
        return [draft] if draft else []
    root = _valid_host(_tr.business_key(clean) or clean) or clean
    if root == clean:
        draft = _draft("root_domain", clean, targets=[[clean, None]])
        return [draft] if draft else []
    root_draft = _draft("root_domain", root, targets=[[root, None]])
    sub_draft = _draft("subdomain", clean, parents=[root_draft["key"]] if root_draft else [],
                       targets=[[clean, None]])
    return [item for item in (root_draft, sub_draft) if item]


def _service_drafts(host: Any, port: Any) -> list[dict[str, Any]]:
    """host chain + service entity derived from the host."""
    clean = _valid_host(canonical_host(host))
    port_int = _int_or_none(port)
    if not clean or port_int is None:
        return []
    hosts = _host_drafts(clean)
    if not hosts:
        return []
    service = _draft("service", _service_value(clean, port_int), parents=[hosts[-1]["key"]],
                     targets=[[clean, port_int]])
    if not service:
        return []
    return [*hosts, service]


def _url_drafts(url: Any, *, force_endpoint: bool = False) -> list[dict[str, Any]]:
    """root/subdomain/ip -> service -> endpoint for one URL."""
    parsed = _parse_url(url)
    if parsed is None:
        return []
    host, port = parsed["host"], parsed["port"]
    drafts = _service_drafts(host, port)
    if not drafts:
        return []
    has_path = parsed["path"] not in ("", "/") or bool(parsed["query"])
    if force_endpoint or has_path:
        endpoint = _draft("endpoint", canonical_url(url), parents=[drafts[-1]["key"]],
                          targets=[[host, port]])
        if endpoint:
            drafts.append(endpoint)
    return drafts


def _meta_dict(asset: Mapping[str, Any]) -> dict[str, Any]:
    raw = asset.get("meta")
    if isinstance(raw, str) and raw.strip():
        with contextlib.suppress(Exception):
            raw = json.loads(raw)
    if not isinstance(raw, Mapping):
        return {}
    out = dict(raw)
    inner = raw.get("meta")
    if isinstance(inner, str) and inner.strip():
        with contextlib.suppress(Exception):
            inner = json.loads(inner)
    if isinstance(inner, Mapping):
        for name, value in inner.items():
            out.setdefault(name, value)
    return out


def _mentions_target(text: Any) -> bool:
    """True when free text contains a URL/host:port/hostname/IP-like token."""
    blob = str(text or "")
    if not blob or "://" in blob:
        return bool(blob)
    return bool(_tr.extract_targets(blob) or _BARE_HOST_RE.search(blob) or _BARE_IP_RE.search(blob))


def _app_drafts(asset: Mapping[str, Any]) -> list[dict[str, Any]]:
    """app asset (``value='url|title'`` or ``url`` + title in meta) -> chain + app.

    App identity = ``<host>:<port>|<slug(title)>`` -- per target (a host:port on a
    different port stays a distinct app, so a narrow receiver never loses an
    in-scope app to a merged out-of-scope target).  ``derived_from`` points at the
    service entity.  Target-like text inside a free-text title never enters the key.
    """
    value = str(asset.get("value") or "").strip()
    meta = _meta_dict(asset)
    url = str(asset.get("url") or "").strip()
    title = ""
    if "|" in value:
        left, right = value.split("|", 1)
        if "://" not in url and "://" in left:
            url = left.strip()
        title = right.strip()
    else:
        if "://" not in url and "://" in value:
            url = value
        title = str(meta.get("title") or meta.get("name") or meta.get("app_name") or "").strip()
        if not title and "://" not in value and not value.startswith("/"):
            title = value
    if "://" not in url:
        url = str(meta.get("url") or meta.get("homepage") or "").strip()
    parsed = _parse_url(url)
    if parsed is None:
        return []
    chain = _url_drafts(url)
    service_key = next((item["key"] for item in chain if item["type"] == "service"), "")
    if not service_key:
        return []
    title_clean = _clean_text(title, 100)
    # Never embed target-like text (URLs / host names) from a free-text title into the
    # app key/slug: the key is shared with receivers that may not be authorised for it.
    title_for_slug = title if title and not _mentions_target(title) else ""
    slug = _slug(title_for_slug)
    if not slug and title:
        slug = "app-" + hashlib.sha1(" ".join(title.lower().split()).encode("utf-8")).hexdigest()[:8]
    if not slug:
        slug = _slug(parsed["path"].strip("/")) or "web"
    app_value = f"{_service_value(parsed['host'], parsed['port'])}|{slug}"
    app = _draft("app", app_value, label=title_clean or app_value,
                 attrs={"title": title_clean}, parents=[service_key],
                 targets=[[parsed["host"], parsed["port"]]])
    if not app:
        return []
    return [*chain, app]


def _asset_drafts(asset: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Map one raw asset row to deterministic entity drafts + parents.

    Recognised asset types: root_domain / subdomain / ip / service / app / endpoint;
    other types (artifact / asset / surface / source / fingerprint / file ...) still
    contribute when they carry a URL or ``host:port``.  CIDRs, bare filenames and
    URL-less fingerprints are ignored (they are not target-bound entities).
    """
    atype = str(asset.get("type") or "").strip().lower()
    value = str(asset.get("value") or "").strip()
    url = str(asset.get("url") or "").strip()
    port_hint = _int_or_none(asset.get("port"))

    if atype == "app":
        return _dedupe_drafts(_app_drafts(asset))
    if atype in ("root_domain", "subdomain"):
        return _dedupe_drafts(_host_drafts(canonical_host(url or value)))
    if atype == "ip":
        raw = value or url
        if "/" in raw and "://" not in raw:
            return []                                      # CIDR is a scope rule, not an entity
        ip = _canonical_ip(canonical_host(raw))
        if not ip:
            return []
        draft = _draft("ip", ip, targets=[[ip, None]])
        return [draft] if draft else []
    if atype == "endpoint":
        drafts: list[dict[str, Any]] = []
        for candidate in (value, url):
            if candidate and "://" in candidate:
                drafts += _url_drafts(candidate, force_endpoint=True)
        if not drafts:
            head = value.split("/", 1)[0] if value else ""
            parsed = _parse_service(head)
            if parsed:
                drafts += _service_drafts(*parsed)
        return _dedupe_drafts(drafts)
    if atype == "service":
        drafts = []
        if "://" in value:
            drafts += _url_drafts(value)
        elif value:
            parsed = _parse_service(value)
            if parsed is None and port_hint is not None:
                host = _valid_host(canonical_host(value))
                if host:
                    parsed = (host, port_hint)
            if parsed:
                drafts += _service_drafts(*parsed)
        if url:
            drafts += _url_drafts(url)
        return _dedupe_drafts(drafts)
    # Generic asset kinds: contribute only when they are target-bound.
    if url and _parse_url(url):
        return _dedupe_drafts(_url_drafts(url))
    if value and "://" in value:
        return _dedupe_drafts(_url_drafts(value))
    if value:
        parsed = _parse_service(value)
        if parsed:
            return _dedupe_drafts(_service_drafts(*parsed))
    return []


def _extract_urls(blob: str) -> list[str]:
    """All URLs in a text blob (deduped by raw token; unlike extract_targets, all
    endpoints on the same host:port are kept)."""
    out: list[str] = []
    seen: set[str] = set()
    for match in _tr._URL_START_RE.finditer(blob):
        tail = _tr._URL_STOP_RE.split(_tr._clean_url_token(blob[match.start():]), 1)[0]
        raw = _tr._clean_url_token(tail)
        if raw and raw not in seen:
            seen.add(raw)
            out.append(raw)
            if len(out) >= _MAX_URLS_PER_OBS:
                break
    return out


def _text_drafts(observation: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Raw text (fact / finding / evidence) -> entities; only program-derived targets."""
    blob = str(observation.get("text") or "")[:_MAX_TEXT]
    drafts: list[dict[str, Any]] = []
    covered: set[tuple[str, int]] = set()
    if blob:
        for raw in _extract_urls(blob):
            parsed = _parse_url(raw)
            if parsed is None:
                continue
            covered.add((parsed["host"], parsed["port"]))
            drafts += _url_drafts(raw)
        for target in _tr.extract_targets(blob):
            host = _valid_host(canonical_host(target.host))
            if not host:
                continue
            port = _int_or_none(target.port)
            if port is None:
                drafts += _host_drafts(host)
                continue
            if (host, port) in covered:
                continue
            covered.add((host, port))
            drafts += _service_drafts(host, port)
    # Structured hints written by entities.extract ("host:..." / "hostport:..." / "ip:...").
    for hint in observation.get("entity_hints") or ():
        if not isinstance(hint, str) or ":" not in hint:
            continue
        kind, raw = hint.split(":", 1)
        kind = kind.strip().lower()
        if kind == "host":
            drafts += _host_drafts(canonical_host(raw))
        elif kind == "hostport":
            parsed = _parse_service(raw)
            if parsed:
                drafts += _service_drafts(*parsed)
        elif kind == "ip":
            ip = _canonical_ip(canonical_host(raw))
            if ip:
                draft = _draft("ip", ip, targets=[[ip, None]])
                if draft:
                    drafts.append(draft)
    return _dedupe_drafts(drafts)


def _endpoint_value(raw: Any) -> tuple[str, list[list[Any]], str, list[dict[str, Any]]] | None:
    """Credential endpoint -> (display endpoint, targets, parent key, chain drafts)."""
    text = str(raw or "").strip()
    if not text or text.startswith("/"):
        return None
    if "://" in text:
        parsed = _parse_url(text)
        if parsed is None:
            return None
        chain = _url_drafts(text)
        if not chain:
            return None
        return (canonical_url(text), [[parsed["host"], parsed["port"]]], chain[-1]["key"], chain)
    parsed_service = _parse_service(text)
    if parsed_service:
        chain = _service_drafts(*parsed_service)
        if not chain:
            return None
        display = _service_value(*parsed_service)
        return (display, [[parsed_service[0], parsed_service[1]]], chain[-1]["key"], chain)
    host = _valid_host(canonical_host(text))
    if host:
        chain = _host_drafts(host)
        if chain:
            return (host, [[host, None]], chain[-1]["key"], chain)
    return None


def _credential_drafts(credential: Mapping[str, Any], task_id: str = "") -> list[dict[str, Any]]:
    """Credential row -> ``credential_ref`` entity bound to its endpoint(s).

    Only non-secret fields are read/stored: label, username, endpoint, portal, id.
    The key is an opaque digest of ``task_id:credential_id`` -- never a password/token.
    """
    meta = _meta_dict(credential)
    cid = credential.get("credential_id", credential.get("id", ""))
    cid_text = str(cid or "").strip()
    label = _clean_text(credential.get("label"), 100)
    username = _clean_text(credential.get("username"), 80)
    owner = str(credential.get("task_id") or task_id or "").strip()
    raw_endpoints: list[str] = []
    for raw in (credential.get("endpoint"), credential.get("portal"),
                meta.get("portal"), meta.get("endpoint")):
        text = str(raw or "").strip()
        if text and text not in raw_endpoints:
            raw_endpoints.append(text)
    endpoints: list[str] = []
    targets: list[list[Any]] = []
    parents: list[str] = []
    chain: list[dict[str, Any]] = []
    for raw in raw_endpoints:
        info = _endpoint_value(raw)
        if info is None:
            continue
        display, item_targets, parent_key, item_chain = info
        if display not in endpoints:
            endpoints.append(display)
        targets = _union_targets(targets, item_targets)
        if parent_key and parent_key not in parents:
            parents.append(parent_key)
        chain += item_chain
    basis = f"{owner}:{cid_text}" if cid_text else f"{owner}:{label}:{username}:{'|'.join(endpoints)}"
    if not cid_text and not label and not username and not endpoints:
        return []
    digest = hashlib.sha256(basis.encode("utf-8")).hexdigest()[:16]
    attrs: dict[str, Any] = {"label": label, "username": username, "endpoints": endpoints}
    if cid_text:
        attrs["credential_id"] = cid_text
    show = label or (f"credential #{cid_text}" if cid_text else "credential")
    draft = _draft("credential_ref", digest, label=show, attrs=attrs, parents=parents, targets=targets)
    if draft is None:
        return []
    return _dedupe_drafts([*chain, draft])


def _drafts_for_observation(observation: Mapping[str, Any]) -> list[dict[str, Any]]:
    kind = str(observation.get("kind") or "").strip().lower()
    drafts: list[dict[str, Any]] = []
    if kind == "asset":
        asset = observation.get("asset")
        if isinstance(asset, Mapping):
            drafts += _asset_drafts(asset)
    elif kind == "credential":
        credential = observation.get("credential")
        if isinstance(credential, Mapping):
            drafts += _credential_drafts(credential, str(observation.get("task_id") or ""))
    elif kind == "text":
        drafts += _text_drafts(observation)
        for anchor in observation.get("anchors") or ():
            if isinstance(anchor, Mapping):
                drafts += _asset_drafts(anchor)
    return _dedupe_drafts(drafts)


def derive_entities(observation: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Pure helper: raw observation -> deterministic entity drafts (key/type/value/parents).

    ``observation`` is one of::

        {"kind": "asset", "asset": {"type": "endpoint", "value": "...", "url": "..."}}
        {"kind": "text", "text": "...", "entity_hints": ["host:..."], "anchors": [...]}
        {"kind": "credential", "credential": {"id": 1, "label": "...", "endpoint": "..."}}

    Parent keys are computed here by the program; any ``parents`` supplied in the
    raw input are ignored.  The result has no scope filtering (ingest does that).
    """
    if not isinstance(observation, Mapping):
        return []
    return [dict(item) for item in _drafts_for_observation(observation)]


def derive_edges(entities: Iterable[Mapping[str, Any]]) -> list[dict[str, str]]:
    """Pure helper: drafts -> deduped ``parent -> child`` ``derived_from`` edges."""
    keys = {str(item.get("key") or "") for item in entities if isinstance(item, Mapping)}
    edges: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for item in entities:
        if not isinstance(item, Mapping):
            continue
        child = str(item.get("key") or "")
        for parent in item.get("parents") or ():
            parent = str(parent or "")
            if not parent or not child or parent == child:
                continue
            if parent not in keys or child not in keys:
                continue
            if (parent, child) in seen:
                continue
            seen.add((parent, child))
            edges.append({"from": parent, "to": child, "kind": EDGE_KIND})
    edges.sort(key=lambda edge: (edge["from"], edge["to"]))
    return edges


# --------------------------------------------------------------------------- #
# Store reading helpers (read-only; never adds Store methods)
# --------------------------------------------------------------------------- #


async def _list_assets(store: Any, task_id: str, limit: int) -> list[dict[str, Any]]:
    lister = getattr(store, "list_assets", None)
    if callable(lister):
        with contextlib.suppress(Exception):
            rows = await lister(task_id, limit=limit)
            if rows is not None:
                return [dict(row) for row in rows][:limit]
    fetchall = getattr(store, "_fetchall", None)
    if callable(fetchall):
        with contextlib.suppress(Exception):
            rows = await fetchall(
                "SELECT a.* FROM assets a JOIN task_assets ta ON ta.asset_id=a.id"
                " WHERE ta.task_id=? ORDER BY a.last_seen DESC LIMIT ?", (task_id, limit))
            return [dict(row) for row in rows or []][:limit]
    return []


async def _assets_by_ids(store: Any, task_id: str, ids: Sequence[int]) -> list[dict[str, Any]]:
    wanted = [int(item) for item in ids if str(item).isdigit()][:200]
    if not wanted:
        return []
    fetchall = getattr(store, "_fetchall", None)
    if not callable(fetchall):
        return []
    marks = ",".join("?" * len(wanted))
    with contextlib.suppress(Exception):
        rows = await fetchall(
            "SELECT a.* FROM assets a JOIN task_assets ta ON ta.asset_id=a.id"
            f" WHERE ta.task_id=? AND a.id IN ({marks})", (task_id, *wanted))
        return [dict(row) for row in rows or []]
    return []


async def _list_facts(store: Any, task_id: str, limit: int) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    lister = getattr(store, "list_nodes", None)
    if callable(lister):
        with contextlib.suppress(Exception):
            got = await lister(task_id, kind="fact", limit=limit)
            if got is not None:
                rows = [dict(row) for row in got]
    if not rows:
        fetchall = getattr(store, "_fetchall", None)
        if callable(fetchall):
            with contextlib.suppress(Exception):
                got = await fetchall(
                    "SELECT * FROM exploration_nodes WHERE task_id=? AND kind='fact'"
                    " ORDER BY id DESC LIMIT ?", (task_id, limit))
                rows = [dict(row) for row in got or []]
    out: list[dict[str, Any]] = []
    for row in rows:
        if str(row.get("state") or "open") not in ("", "open"):
            continue                                        # stale / refuted / archived
        payload = row.get("payload")
        if isinstance(payload, str) and payload.strip():
            with contextlib.suppress(Exception):
                payload = json.loads(payload)
        row = dict(row)
        row["payload"] = payload if isinstance(payload, Mapping) else {}
        out.append(row)
    return out[:limit]


async def _list_findings(store: Any, task_id: str, limit: int) -> list[dict[str, Any]]:
    lister = getattr(store, "list_findings", None)
    if callable(lister):
        with contextlib.suppress(Exception):
            rows = await lister(task_id, limit=limit)
            if rows is not None:
                return [dict(row) for row in rows
                        if str(row.get("status") or "") != "merged"][:limit]
    fetchall = getattr(store, "_fetchall", None)
    if callable(fetchall):
        with contextlib.suppress(Exception):
            rows = await fetchall(
                "SELECT * FROM findings WHERE task_id=? AND COALESCE(status,'') <> 'merged'"
                " ORDER BY id DESC LIMIT ?", (task_id, limit))
            return [dict(row) for row in rows or []][:limit]
    return []


async def _list_credentials(store: Any, task_id: str, limit: int) -> list[dict[str, Any]]:
    lister = getattr(store, "list_credentials", None)
    if callable(lister):
        with contextlib.suppress(Exception):
            rows = await lister(task_id, limit=limit)
            if rows is not None:
                return [dict(row) for row in rows][:limit]
    fetchall = getattr(store, "_fetchall", None)
    if callable(fetchall):
        with contextlib.suppress(Exception):
            rows = await fetchall(
                "SELECT id,task_id,label,username,endpoint,portal,protocol,source,meta"
                " FROM credentials WHERE task_id=? ORDER BY id DESC LIMIT ?", (task_id, limit))
            return [dict(row) for row in rows or []][:limit]
    return []


def _safe_asset(asset: Mapping[str, Any]) -> dict[str, Any]:
    return {"type": asset.get("type"), "value": asset.get("value"), "url": asset.get("url"),
            "port": asset.get("port"), "meta": asset.get("meta")}


def _safe_credential(row: Mapping[str, Any]) -> dict[str, Any]:
    """Only non-secret credential fields leave the DB (never password/token/cookie)."""
    meta = _meta_dict(row)
    safe_meta: dict[str, Any] = {}
    for name in ("portal", "endpoint"):
        if meta.get(name):
            safe_meta[name] = meta.get(name)
    return {"id": row.get("id"), "task_id": row.get("task_id"), "label": row.get("label"),
            "username": row.get("username"), "endpoint": row.get("endpoint"),
            "portal": row.get("portal"), "meta": safe_meta}


def _wanted_sources(sources: Any) -> set[str]:
    aliases = {"asset": "assets", "fact": "facts", "finding": "findings", "credential": "credentials",
               "credentials": "credentials", "assets": "assets", "facts": "facts",
               "findings": "findings"}
    if not sources:
        return {"assets", "facts", "findings", "credentials"}
    if isinstance(sources, str):
        sources = [sources]
    return {aliases.get(str(item or "").strip().lower(), str(item or "").strip().lower())
            for item in sources}


async def collect_observations(store: Any, task_id: str, *, sources: Any = None) -> list[dict[str, Any]]:
    """Read raw observations for one task from ``assets`` / ``facts`` / ``findings`` /
    ``credentials`` (active rows only).  No derivation, no scope filtering here.
    """
    tid = str(task_id or "").strip()
    if not tid:
        return []
    wanted = _wanted_sources(sources)
    observations: list[dict[str, Any]] = []
    assets: list[dict[str, Any]] = []
    if "assets" in wanted:
        assets = await _list_assets(store, tid, _MAX_ASSETS)
        for asset in assets:
            observations.append({"kind": "asset", "source": "asset",
                                 "ref": f"asset:{asset.get('id')}", "asset": _safe_asset(asset)})
    if "facts" in wanted:
        by_id = {int(asset["id"]): asset for asset in assets if str(asset.get("id") or "").isdigit()}
        for fact in await _list_facts(store, tid, _MAX_FACTS):
            payload = fact.get("payload") if isinstance(fact.get("payload"), Mapping) else {}
            ids = [int(item) for item in (payload.get("asset_ids") or []) if str(item).isdigit()]
            missing = [item for item in ids if item not in by_id]
            for asset in await _assets_by_ids(store, tid, missing):
                by_id[int(asset["id"])] = asset
            anchors = [_safe_asset(by_id[item]) for item in ids if item in by_id]
            observations.append({
                "kind": "text", "source": "fact", "ref": f"fact:{fact.get('id')}",
                "text": "\n".join(str(fact.get(name) or "") for name in ("summary", "detail")),
                "entity_hints": payload.get("entities") or [],
                "anchors": anchors,
            })
    if "findings" in wanted:
        for finding in await _list_findings(store, tid, _MAX_FINDINGS):
            observations.append({
                "kind": "text", "source": "finding", "ref": f"finding:{finding.get('id')}",
                "text": "\n".join(str(finding.get(name) or "")
                                  for name in ("title", "evidence", "repro")),
            })
    if "credentials" in wanted:
        for credential in await _list_credentials(store, tid, _MAX_CREDENTIALS):
            observations.append({"kind": "credential", "source": "credential",
                                 "ref": f"credential:{credential.get('id')}",
                                 "credential": _safe_credential(credential)})
    return observations


async def _scope_bundle(store: Any, task_id: str, *,
                        extra_targets: Sequence[Any] = ()) -> tuple[list[str], list[list[str]]] | None:
    """``(own_effective_entries, [own_entries, related_task_entries...])``.

    A raw observation may mention a target outside the submitting task's own scope
    but inside a same-business / explicitly-linked task's scope (e.g. a 9166 task's
    finding references an 8999 URL).  Keeping those is what makes the graph
    *cross-task*: a receiver only ever sees targets its own scope authorises, and
    only from own/related tasks.  Targets outside **every** related scope are
    dropped at ingest.
    """
    relation = await _tr._relation_view(store, task_id, include_linked=True,
                                        extra_targets=extra_targets)
    if relation is None:
        return None
    my_entries, related = relation
    scopes: list[list[str]] = [list(my_entries)]
    for item in related[:16]:
        entries = list(item.get("entries") or ())
        if entries and entries not in scopes:
            scopes.append(entries)
    return list(my_entries), scopes


async def _prepare(store: Any, task_id: str, sources: Any = None, *,
                   extra_targets: Sequence[Any] = (),
                   extra_scopes: Sequence[Iterable[str]] = ()) -> dict[str, Any] | None:
    tid = str(task_id or "").strip()
    task = await _tr._get_task(store, tid)
    if task is None:
        return None
    bundle = await _scope_bundle(store, tid, extra_targets=extra_targets)
    if bundle is None:
        return None
    entries, scopes = bundle
    for scope_entries in extra_scopes or ():
        values = list(scope_entries or ())
        if values and values not in scopes:
            scopes.append(values)
    observations = await collect_observations(store, tid, sources=sources)
    return {"task_id": tid, "entries": entries, "scopes": scopes,
            "observations": observations}


# --------------------------------------------------------------------------- #
# Persistence (settings-backed)
# --------------------------------------------------------------------------- #


def _empty_graph() -> dict[str, Any]:
    return {"version": GRAPH_VERSION, "entities": {}, "edges": [], "tasks": {}}


def _normalise_graph(raw: Any) -> dict[str, Any]:
    graph = _empty_graph()
    if isinstance(raw, str) and raw.strip():
        with contextlib.suppress(Exception):
            raw = json.loads(raw)
    if not isinstance(raw, Mapping):
        return graph
    entities = raw.get("entities")
    if isinstance(entities, Mapping):
        for key, entity in entities.items():
            if not isinstance(entity, Mapping):
                continue
            item = dict(entity)
            item["key"] = str(item.get("key") or key)
            if item["key"]:
                graph["entities"][item["key"]] = item
    edges = raw.get("edges")
    if isinstance(edges, list):
        seen: set[tuple[str, str, str]] = set()
        for edge in edges:
            if not isinstance(edge, Mapping):
                continue
            parent, child = str(edge.get("from") or ""), str(edge.get("to") or "")
            kind = str(edge.get("kind") or EDGE_KIND)
            if not parent or not child or parent == child or (parent, child, kind) in seen:
                continue
            seen.add((parent, child, kind))
            graph["edges"].append({"from": parent, "to": child, "kind": kind,
                                   "first_seen": str(edge.get("first_seen") or ""),
                                   "last_seen": str(edge.get("last_seen") or "")})
    tasks = raw.get("tasks")
    if isinstance(tasks, Mapping):
        graph["tasks"] = {str(key): dict(value) for key, value in tasks.items()
                          if isinstance(value, Mapping)}
    return graph


async def _load_graph(store: Any) -> dict[str, Any]:
    getter = getattr(store, "get_setting", None)
    if not callable(getter):
        return _empty_graph()
    raw: Any = None
    with contextlib.suppress(Exception):
        raw = await getter(SETTING_KEY, None)
    return _normalise_graph(raw)


async def _save_graph(store: Any, graph: Mapping[str, Any]) -> None:
    setter = getattr(store, "set_setting", None)
    if not callable(setter):
        raise RuntimeError("store has no settings persistence")
    await setter(SETTING_KEY, graph)


async def load_graph(store: Any) -> dict[str, Any]:
    """Raw persisted graph (all tasks, **unscoped**).

    Never feed this to a model/planner directly -- use :func:`graph_view` which
    enforces the current task's scope and relation boundary.
    """
    return await _load_graph(store)


async def reset_graph(store: Any) -> dict[str, Any]:
    """Drop the persisted shared graph (maintenance / tests)."""
    async with _lock():
        await _save_graph(store, _empty_graph())
    return {"ok": True}


# --------------------------------------------------------------------------- #
# Merge / ingest
# --------------------------------------------------------------------------- #


def _merge_label(current: Any, incoming: Any) -> str:
    old = _clean_text(current, _MAX_LABEL)
    new = _clean_text(incoming, _MAX_LABEL)
    if not old:
        return new
    if not new:
        return old
    # deterministic regardless of ingest order: longer, then lexicographic
    return max((old, new), key=lambda text: (len(text), text))


def _merge_attrs(current: Mapping[str, Any], incoming: Mapping[str, Any]) -> dict[str, Any]:
    out = dict(current or {})
    for name, value in (incoming or {}).items():
        if name in ("endpoints",):
            old = [str(item) for item in (out.get(name) or []) if item]
            for item in value or []:
                text = str(item or "")
                if text and text not in old:
                    old.append(text)
            out[name] = sorted(old)
        elif name in ("label", "username", "title"):
            out[name] = _merge_label(out.get(name), value)
        elif name == "credential_id":
            if not out.get(name):
                out[name] = value
        elif value and not out.get(name):
            out[name] = value
    return out


def _merge_prepared(graph: dict[str, Any], prepared: Sequence[Mapping[str, Any]],
                    ts: str) -> tuple[dict[str, int], bool]:
    stats = {"observations": 0, "entities_added": 0, "entities_updated": 0,
             "edges_added": 0, "duplicates": 0, "skipped_out_of_scope": 0,
             "skipped_capacity": 0}
    entities = graph["entities"]
    edge_keys = {(edge.get("from"), edge.get("to"), edge.get("kind") or EDGE_KIND)
                 for edge in graph["edges"]}
    changed_any = False
    for item in prepared:
        task_id = str(item.get("task_id") or "")
        entries = item.get("entries") or ()
        observations = item.get("observations") or []
        own_scope = _tr._Scope(entries)
        allowed_scopes = [own_scope]
        for extra in item.get("scopes") or ():
            if list(extra or ()) != list(entries):
                allowed_scopes.append(_tr._Scope(extra))
        stats["observations"] += len(observations)
        seen_keys: set[str] = set()
        task_changed = False

        def _keep(draft: Mapping[str, Any]) -> bool:
            targets = draft.get("targets") or ()
            if targets:
                return any(_entity_authorised(scope, scope, targets) for scope in allowed_scopes)
            # target-less records (unbound credential refs) stay only when the
            # submitting task's own scope is usable; receivers still need coverage.
            return _entity_authorised(own_scope, own_scope, targets)

        for observation in observations:
            if not isinstance(observation, Mapping):
                continue
            drafts = _drafts_for_observation(observation)
            kept = []
            for draft in drafts:
                if _keep(draft):
                    kept.append(draft)
                else:
                    stats["skipped_out_of_scope"] += 1
            kind = str(observation.get("source") or observation.get("kind") or "observation")
            ref = str(observation.get("ref") or "")
            for draft in kept:
                key = draft["key"]
                if key in seen_keys:
                    stats["duplicates"] += 1
                seen_keys.add(key)
                entity = entities.get(key)
                if entity is None:
                    if len(entities) >= _MAX_TOTAL_ENTITIES:
                        stats["skipped_capacity"] += 1
                        continue
                    entity = {
                        "key": key, "type": draft["type"], "value": draft["value"],
                        "label": draft.get("label") or draft["value"],
                        "attrs": dict(draft.get("attrs") or {}),
                        "targets": _norm_targets(draft.get("targets")),
                        "sources": [], "first_seen": ts, "last_seen": ts,
                    }
                    entities[key] = entity
                    stats["entities_added"] += 1
                    task_changed = True
                else:
                    before = (entity.get("label"), entity.get("attrs"), _norm_targets(entity.get("targets")))
                    entity["targets"] = _union_targets(entity.get("targets"), draft.get("targets"))
                    attrs = entity.get("attrs") if isinstance(entity.get("attrs"), Mapping) else {}
                    entity["attrs"] = _merge_attrs(attrs, draft.get("attrs") or {})
                    entity["label"] = _merge_label(entity.get("label"), draft.get("label") or draft["value"])
                    after = (entity.get("label"), entity.get("attrs"), _norm_targets(entity.get("targets")))
                    if after != before:
                        entity["last_seen"] = ts
                        stats["entities_updated"] += 1
                        task_changed = True
                sources = entity.setdefault("sources", [])
                if not any(isinstance(source, Mapping)
                           and source.get("task_id") == task_id and source.get("kind") == kind
                           and source.get("ref") == ref for source in sources):
                    if len(sources) < _MAX_SOURCES_PER_ENTITY:
                        sources.append({"task_id": task_id, "kind": kind, "ref": ref})
                        entity["last_seen"] = ts
                        task_changed = True
            for draft in kept:
                child = draft["key"]
                for parent in draft.get("parents") or ():
                    parent = str(parent or "")
                    if not parent or parent == child:
                        continue
                    if parent not in entities or child not in entities:
                        continue
                    edge_key = (parent, child, EDGE_KIND)
                    if edge_key in edge_keys:
                        continue
                    if len(graph["edges"]) >= _MAX_TOTAL_EDGES:
                        stats["skipped_capacity"] += 1
                        continue
                    graph["edges"].append({"from": parent, "to": child, "kind": EDGE_KIND,
                                           "first_seen": ts, "last_seen": ts})
                    edge_keys.add(edge_key)
                    stats["edges_added"] += 1
                    task_changed = True
                    for endpoint_key in (parent, child):
                        if endpoint_key in entities:
                            entities[endpoint_key]["last_seen"] = ts
        if task_changed:
            changed_any = True
            graph.setdefault("tasks", {})[task_id] = {
                "observations": len(observations), "ingested_at": ts,
            }
    return stats, changed_any


async def _ingest_prepared(store: Any, prepared: Sequence[Mapping[str, Any]],
                           ) -> tuple[dict[str, Any], dict[str, int]]:
    ts = _now()
    async with _lock():
        graph = await _load_graph(store)
        stats, changed = _merge_prepared(graph, prepared, ts)
        if changed:
            await _save_graph(store, graph)
    return graph, stats


def _ingest_result(graph: Mapping[str, Any], task_id: str, stats: Mapping[str, int]) -> dict[str, Any]:
    return {"ok": True, "task_id": task_id, **stats,
            "entities_total": len(graph.get("entities") or {}),
            "edges_total": len(graph.get("edges") or [])}


async def ingest_task(store: Any, task_id: str, *, sources: Any = None,
                      extra_targets: Sequence[Any] = ()) -> dict[str, Any]:
    """Ingest one task's raw observations (assets/facts/findings/credentials).

    Only entities whose target is authorised by this task's own effective scope or a
    same-business / explicitly-linked task's scope are stored; facts/findings are
    reduced to targets + lineage, never copied verbatim.  Idempotent: repeated calls
    with unchanged data add nothing.  ``extra_targets`` are same-business hints
    (host / host:port / URL / IP) that affect grouping only -- never authorisation.
    """
    tid = str(task_id or "").strip()
    if not tid:
        return {"ok": False, "error": "missing_task_id"}
    prepared = await _prepare(store, tid, sources, extra_targets=extra_targets)
    if prepared is None:
        return {"ok": False, "error": "task_not_found", "task_id": tid}
    graph, stats = await _ingest_prepared(store, [prepared])
    return _ingest_result(graph, tid, stats)


async def ingest_all(store: Any, *, task_ids: Sequence[str] | None = None,
                     sources: Any = None,
                     extra_targets: Sequence[Any] = ()) -> dict[str, Any]:
    """Backfill: ingest every task (or the given task ids) into the shared graph."""
    ids: list[str]
    if task_ids is None:
        tasks = await _tr._all_tasks(store)
        ids = [str(item.get("id") or "") for item in tasks if item.get("id")]
    else:
        ids = [str(item) for item in task_ids if str(item or "").strip()]
    prepared: list[dict[str, Any]] = []
    missing: list[str] = []
    for tid in ids:
        item = await _prepare(store, tid, sources, extra_targets=extra_targets)
        if item is None:
            missing.append(tid)
        else:
            prepared.append(item)
    graph, stats = await _ingest_prepared(store, prepared)
    result = _ingest_result(graph, "", stats)
    result["task_ids"] = [item["task_id"] for item in prepared]
    result["missing"] = missing
    return result


def _coerce_observation(item: Any, index: int, task_id: str) -> dict[str, Any] | None:
    """Accept friendly raw shapes for :func:`ingest_observations`.

    * asset-like ``{type, value, url, port, meta}`` (or ``{"asset": {...}}``)
    * text-like ``{"text": "...", "entity_hints": [...]}``
    * credential-like ``{"credential": {...}}`` or ``{"kind": "credential", ...}``
    """
    if isinstance(item, str):
        return {"kind": "text", "source": "text", "ref": f"text:{index}", "text": item}
    if not isinstance(item, Mapping):
        return None
    kind = str(item.get("kind") or "").strip().lower()
    ref = str(item.get("ref") or "").strip()
    source = str(item.get("source") or "").strip()
    credential = item.get("credential")
    asset = item.get("asset")
    if kind in ("credential", "credential_ref") or isinstance(credential, Mapping):
        raw = dict(credential) if isinstance(credential, Mapping) else {
            name: item.get(name)
            for name in ("id", "credential_id", "label", "username", "endpoint", "portal", "meta")
        }
        raw.setdefault("task_id", task_id)
        return {"kind": "credential", "task_id": task_id,
                "source": source or "credential", "ref": ref or f"credential:{index}",
                "credential": raw}
    if isinstance(asset, Mapping):
        return {"kind": "asset", "source": source or "asset", "ref": ref or f"asset:{index}",
                "asset": dict(asset)}
    has_asset_fields = any(name in item for name in ("type", "value", "url"))
    if kind in ("asset", "app") or (not kind and has_asset_fields and "text" not in item):
        return {"kind": "asset", "source": source or "asset", "ref": ref or f"asset:{index}",
                "asset": dict(item)}
    if kind in ("text", "fact", "finding", "observation") or "text" in item:
        return {"kind": "text", "source": source or kind or "text", "ref": ref or f"text:{index}",
                "text": str(item.get("text") or ""),
                "entity_hints": item.get("entity_hints") or item.get("entities") or [],
                "anchors": item.get("anchors") or []}
    return None


async def ingest_observations(store: Any, task_id: str, observations: Iterable[Any],
                              *, sources: Any = None,
                              extra_targets: Sequence[Any] = ()) -> dict[str, Any]:
    """Ingest caller-supplied **raw observations** (no keys/parents from the caller).

    Raw asset observations are deduped and parented by the same program logic used
    for DB rows.  Scope is still the task's effective scope (caller cannot widen it).
    """
    tid = str(task_id or "").strip()
    if not tid:
        return {"ok": False, "error": "missing_task_id"}
    task = await _tr._get_task(store, tid)
    if task is None:
        return {"ok": False, "error": "task_not_found", "task_id": tid}
    bundle = await _scope_bundle(store, tid, extra_targets=extra_targets)
    if bundle is None:
        return {"ok": False, "error": "task_not_found", "task_id": tid}
    entries, scopes = bundle
    coerced: list[dict[str, Any]] = []
    for index, item in enumerate(observations or ()):
        observation = _coerce_observation(item, index, tid)
        if observation is not None:
            coerced.append(observation)
    prepared = {"task_id": tid, "entries": entries, "scopes": scopes, "observations": coerced}
    graph, stats = await _ingest_prepared(store, [prepared])
    return _ingest_result(graph, tid, stats)


# --------------------------------------------------------------------------- #
# Scoped view
# --------------------------------------------------------------------------- #


def _empty_view(task_id: str = "") -> dict[str, Any]:
    return {"task_id": task_id, "entities": [], "edges": [], "total": 0,
            "counts": {name: 0 for name in ENTITY_TYPES},
            "own_count": 0, "shared_count": 0, "related_task_ids": []}


def _text_is_safe(scope: Any, text: str) -> bool:
    """True when every URL/host:port/hostname/IP-like token in ``text`` is in ``scope``."""
    for target in _tr.extract_targets(text):
        if not scope.allows(target.host, target.port):
            return False
    for host in _BARE_HOST_RE.findall(text):
        if not scope.allows(host, None):
            return False
    for ip in _BARE_IP_RE.findall(text):
        if not scope.allows(ip, None):
            return False
    return True


def _safe_text(scope: Any, value: Any, limit: int = 80) -> str:
    """Shorten text; drop it if it mentions any target/hostname outside ``scope``.

    The full text (bounded) is validated *before* truncation so an out-of-scope
    target near/after the cut cannot slip through half-rendered.
    """
    full = " ".join(str(value or "").split())[:4000]
    if not full or not _text_is_safe(scope, full):
        return ""
    return _one_line(full, limit)


def _safe_value(scope: Any, value: Any) -> str:
    """Validate a canonical entity value without truncating it.

    Only URL / ``host:port`` targets are considered here (a path such as ``/v1.2.3.4``
    is not a host); query values that look like targets are already masked by
    :func:`canonical_url`, so an in-scope URL cannot smuggle an out-of-scope one.
    """
    text = str(value or "").strip()
    if not text:
        return ""
    for target in _tr.extract_targets(text):
        if not scope.allows(target.host, target.port):
            return ""
    return text


def _safe_entity(entity: Mapping[str, Any], etype: str, receiver: Any) -> dict[str, Any] | None:
    key = str(entity.get("key") or "")
    value = _safe_value(receiver, entity.get("value") or "")
    if not value:
        return None
    label = _safe_text(receiver, entity.get("label") or "", 100)
    attrs = entity.get("attrs") if isinstance(entity.get("attrs"), Mapping) else {}
    safe_attrs: dict[str, Any] = {}
    if etype == "app":
        title = _safe_text(receiver, attrs.get("title") or "", 100)
        if title:
            safe_attrs["title"] = title
        if not label:
            label = title or value
    elif etype == "credential_ref":
        endpoints: list[str] = []
        for endpoint in attrs.get("endpoints") or ():
            targets = _targets_of_endpoint(endpoint)
            if targets and _entity_authorised(receiver, receiver, targets):
                text = _safe_text(receiver, endpoint, 160)
                if text and text not in endpoints:
                    endpoints.append(text)
        safe_attrs["endpoints"] = endpoints
        for name in ("label", "username"):
            text = _safe_text(receiver, attrs.get(name) or "", 80)
            if text:
                safe_attrs[name] = text
        if attrs.get("credential_id") not in (None, ""):
            safe_attrs["credential_id"] = attrs.get("credential_id")
        label = safe_attrs.get("label") or label or (
            f"credential #{safe_attrs.get('credential_id')}" if safe_attrs.get("credential_id")
            else "credential")
    if not label:
        label = value
    return {"key": key, "type": etype, "value": value, "label": label, "attrs": safe_attrs,
            "targets": entity_targets(entity),
            "first_seen": str(entity.get("first_seen") or ""),
            "last_seen": str(entity.get("last_seen") or "")}


async def graph_view(store: Any, task_id: str, *, include_shared: bool = True,
                     include_own: bool = True, include_linked: bool = True,
                     extra_targets: Sequence[Any] = (), sync: bool = True,
                     sync_related: bool = True, max_related: int | None = 8,
                     max_entities: int = 2000) -> dict[str, Any]:
    """Scope-filtered view of the shared asset graph for ``task_id``.

    * own entities + entities observed by *related* tasks (same business via
      :mod:`task_relations`, or explicitly linked); ``include_shared=False`` -> own only;
    * every visible entity's target(s) must be authorised by the receiver's effective
      scope; target-less records additionally need the source task's whole scope to be
      covered by the receiver's scope;
    * only provenance from own/related sources is exposed;
    * edges are returned only when both endpoints are visible;
    * labels/titles/endpoint strings that mention out-of-scope targets are dropped;
    * credential refs never include password/token/cookie (not stored at all).

    ``sync=True`` lazily ingests this task (and related tasks unless
    ``sync_related=False``) before reading, so callers need no separate ingest step.
    """
    tid = str(task_id or "").strip()
    if not tid or (not include_shared and not include_own):
        return _empty_view(tid)
    relation = await _tr._relation_view(store, tid, extra_targets=extra_targets,
                                        include_linked=include_linked)
    if relation is None:
        return _empty_view(tid)
    my_entries, related_all = relation
    related = list(related_all)
    if not include_shared:
        related = []
    elif max_related is not None:
        related = related[: max(0, int(max_related))]
    if sync:
        prepared: list[dict[str, Any]] = []
        to_sync = [tid]
        if include_shared and sync_related:
            to_sync += [item["id"] for item in related]
        for source_task_id in to_sync:
            if source_task_id == tid:
                item = await _prepare(store, source_task_id, None,
                                      extra_targets=extra_targets)
            else:
                # The receiver's scope joins the allowed set so a related task's
                # mention of a receiver-authorised target survives the sync (this is
                # what makes same-business / linked cross-entry sharing work).
                item = await _prepare(store, source_task_id, None,
                                      extra_scopes=[list(my_entries)])
            if item is not None:
                prepared.append(item)
        if prepared:
            await _ingest_prepared(store, prepared)
    graph = await _load_graph(store)
    receiver = _tr._Scope(my_entries)
    scope_by_task: dict[str, Any] = {tid: my_entries}
    for item in related:
        scope_by_task[item["id"]] = item["entries"]
    related_ids = set(scope_by_task) - {tid}

    visible: list[dict[str, Any]] = []
    for key, entity in (graph.get("entities") or {}).items():
        if not isinstance(entity, Mapping):
            continue
        etype = str(entity.get("type") or "").strip().lower()
        if etype not in ENTITY_TYPES:
            continue
        if etype == "credential_ref":
            if not str(key).startswith("credential_ref:"):
                continue
        elif entity_key(etype, entity.get("value")) != key:
            continue                                          # tampered / legacy key: fail closed
        targets = entity_targets(entity)
        raw_sources = entity.get("sources") if isinstance(entity.get("sources"), list) else []
        visible_sources: list[dict[str, str]] = []
        for source in raw_sources:
            if not isinstance(source, Mapping):
                continue
            source_task = str(source.get("task_id") or "")
            if source_task == tid:
                if _entity_authorised(receiver, receiver, targets):
                    visible_sources.append({"task_id": source_task,
                                            "kind": str(source.get("kind") or ""),
                                            "ref": str(source.get("ref") or "")})
            elif include_shared and source_task in related_ids:
                source_scope = _tr._Scope(scope_by_task.get(source_task) or ())
                if _entity_authorised(receiver, source_scope, targets):
                    visible_sources.append({"task_id": source_task,
                                            "kind": str(source.get("kind") or ""),
                                            "ref": str(source.get("ref") or "")})
        if not visible_sources:
            continue
        shared = any(source["task_id"] != tid for source in visible_sources)
        if shared and not include_shared:
            continue
        if not shared and not include_own:
            continue
        safe = _safe_entity(entity, etype, receiver)
        if safe is None:
            continue
        safe["sources"] = sorted(visible_sources,
                                 key=lambda source: (source["task_id"], source["kind"], source["ref"]))
        safe["shared"] = shared
        safe["own"] = any(source["task_id"] == tid for source in visible_sources)
        visible.append(safe)

    visible.sort(key=lambda item: (_TYPE_ORDER.get(item["type"], 99), item["key"]))
    cap = max(1, int(max_entities))
    if len(visible) > cap:
        visible = visible[:cap]
    visible_keys = {item["key"] for item in visible}
    edges: list[dict[str, str]] = []
    for edge in graph.get("edges") or ():
        if not isinstance(edge, Mapping):
            continue
        parent, child = str(edge.get("from") or ""), str(edge.get("to") or "")
        if parent in visible_keys and child in visible_keys:
            edges.append({"from": parent, "to": child, "kind": str(edge.get("kind") or EDGE_KIND)})
    edges.sort(key=lambda edge: (edge["from"], edge["to"]))
    parent_map: dict[str, list[str]] = {}
    for edge in edges:
        if edge["kind"] == EDGE_KIND:
            parent_map.setdefault(edge["to"], []).append(edge["from"])
    for item in visible:
        item["parents"] = sorted(parent_map.get(item["key"], []))
    counts = {name: 0 for name in ENTITY_TYPES}
    for item in visible:
        counts[item["type"]] = counts.get(item["type"], 0) + 1
    shared_count = sum(1 for item in visible if item["shared"])
    contributing = sorted({source["task_id"] for item in visible for source in item["sources"]
                           if source["task_id"] != tid})
    return {"task_id": tid, "entities": visible, "edges": edges, "total": len(visible),
            "counts": counts, "own_count": len(visible) - shared_count,
            "shared_count": shared_count, "related_task_ids": contributing}


# --------------------------------------------------------------------------- #
# Planner context
# --------------------------------------------------------------------------- #


def _entity_line(item: Mapping[str, Any], by_key: Mapping[str, Mapping[str, Any]]) -> str:
    etype = item["type"]
    value = _one_line(item.get("value"), 140)
    label = _one_line(item.get("label"), 70)
    attrs = item.get("attrs") or {}
    if etype == "credential_ref":
        body = f"`credential_ref` {label}"
        username = _one_line(attrs.get("username"), 40)
        if username:
            body += f" user={username}"
        endpoints = attrs.get("endpoints") or []
        if endpoints:
            body += f" endpoint={_one_line(endpoints[0], 100)}"
        body += "（仅引用，不含口令/Token）"
    elif etype == "app":
        title = attrs.get("title") or label
        body = f"`app` {_one_line(title, 70)} [{value}]"
    else:
        body = f"`{etype}` {value}"
    chain: list[str] = []
    seen = {item["key"]}
    current: Mapping[str, Any] = item
    for _ in range(2):
        parents = [key for key in (current.get("parents") or [])
                   if key in by_key and key not in seen]
        if not parents:
            break
        parent = by_key[parents[0]]
        chain.append(f"`{parent['type']}` {_one_line(parent.get('value'), 80)}")
        seen.add(parent["key"])
        current = parent
    if chain:
        body += " ← " + " ← ".join(chain)
    sources = item.get("sources") or []
    if sources:
        shown = []
        for source in sources[:2]:
            ref = source.get("ref") or source.get("kind") or ""
            shown.append(f"`{source.get('task_id')}`:{ref}")
        body += f"（来源 {'、'.join(shown)}）"
    return "- " + body


async def render_planner_context(store: Any, task_id: str, *, limit: int = 8,
                                 include_shared: bool = True, include_own: bool = False,
                                 include_linked: bool = True,
                                 extra_targets: Sequence[Any] = (), sync: bool = True) -> str:
    """Compact read-only planner note for the scope-filtered shared asset graph.

    By default only entities shared from related tasks are listed (the planner
    already sees its own assets); ``include_own=True`` also shows own entities and
    ``include_shared=False`` renders own lineage only.  Returns ``""`` when there is
    nothing relevant to add, or when the task does not exist.
    """
    view = await graph_view(store, task_id, include_shared=include_shared, include_own=True,
                            include_linked=include_linked, extra_targets=extra_targets,
                            sync=sync)
    entities = view.get("entities") or []
    if not entities:
        return ""
    shared = [item for item in entities if item.get("shared")] if include_shared else []
    if not shared and not include_own:
        return ""
    cap = max(1, int(limit))
    selected = sorted(shared, key=lambda item: (_RENDER_PRIORITY.get(item["type"], 99),
                                                 item["key"]))[:cap]
    if include_own and len(selected) < cap:
        own = sorted((item for item in entities if not item.get("shared")),
                     key=lambda item: (_RENDER_PRIORITY.get(item["type"], 99), item["key"]))
        selected += own[: cap - len(selected)]
    if not selected:
        return ""
    by_key = {item["key"]: item for item in entities}
    counts = view.get("counts") or {}
    parts = [f"{name} {counts.get(name)}" for name in
             ("endpoint", "app", "credential_ref", "service", "subdomain", "root_domain", "ip")
             if counts.get(name)]
    lines = ["## 共享资产图（程序计算父链/去重；仅本任务授权 scope 内可见）",
             f"- 可见资产 {view.get('total', 0)} 个（本任务独有 {view.get('own_count', 0)}；"
             f"同业务/关联任务共享 {view.get('shared_count', 0)}）：" + " · ".join(parts)]
    for item in selected:
        lines.append(_entity_line(item, by_key))
    lines.append("- 规则：以上仅为已观测资产与 derived_from 父子链，不代表已验证/已授权；"
                 "共享不扩大本任务 scope；凭据实体只含引用，口令/Token 永不入图，"
                 "使用时按本任务授权用工具读取；范围外目标不会出现在本块。")
    return "\n\n" + "\n".join(lines)


#: Convenience alias (naming used by task_relations and planner callers).
render_planner_note = render_planner_context


__all__ = [
    "SETTING_KEY",
    "GRAPH_SETTING_KEY",
    "GRAPH_VERSION",
    "EDGE_KIND",
    "ENTITY_TYPES",
    "canonical_host",
    "canonical_url",
    "entity_key",
    "entity_targets",
    "derive_entities",
    "derive_edges",
    "collect_observations",
    "load_graph",
    "reset_graph",
    "ingest_task",
    "ingest_all",
    "ingest_observations",
    "graph_view",
    "render_planner_context",
    "render_planner_note",
]
