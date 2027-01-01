"""外部资产测绘：配置、查询计划、预览、导入与运行历史（docs/370 P0）。

职责边界
--------
* provider 协议与规范化在 :mod:`qsight.core.asset_search_providers`；
* 本模块负责：provider 配置合并/持久化（DB 覆盖 + Settings/.env 凭据）、从任务 scope
  推导根域/IP/CIDR 查询、受限拉取、ScopePolicy 过滤、去重、导入 assets/task_assets/
  资产图（合并 provenance）、activity/audit/wake_bus、以及 runs 历史；
* 只有导入会写 ``assets``；预览只写 run 摘要与预览缓存（settings 表），不写任何资产；
* 任何响应/审计/活动/资产 meta 都不包含 API key（状态只暴露 ``*_configured`` 布尔）。

导入语义（与 UI 契约一致）
--------------------------
* ``imported``：本次**新**关联到任务的资产数（== ``len(asset_ids)``）；
* ``duplicates``：选中的范围内条目里，资产此前已在任务中、或与本次更早条目重复的数量；
  这些条目的来源仍会合并进既有资产（``merged_asset_ids``），但不计入 imported；
* ``skipped`` = 越界/无效 + duplicates；``imported + skipped == len(items)``；
* 范围外的条目只计数、不落库（不自动扩大 scope）。
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import ipaddress
import re
import time
import uuid
import weakref
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlsplit

from qsight import config_view
from qsight.core import asset_search_providers as prov
from qsight.core import wake_bus
from qsight.core.asset_search_providers import (
    MAX_PAGES_HARD,
    MAX_RESULTS_HARD,
    PROVIDER_DEFS,
    PROVIDER_KINDS,
    ProviderConfig,
    ProviderError,
    build_provider,
    canonicalize_http_url,
    clamp_float,
    clamp_int,
    default_ip_template,
    default_query_template,
    host_asset_key,
    normalize_host,
    primary_asset_spec,
    provider_def,
    redact,
    render_query,
    valid_host,
    validate_base_url,
)
from qsight.security.policy import ScopePolicy

#: DB settings 键：provider 非敏感覆盖（enabled/base_url/email/query_template/...）。
SETTINGS_PROVIDERS_KEY = "asset_search.providers"
RUNS_KEY_PREFIX = "asset_search.runs."
PREVIEW_KEY_PREFIX = "asset_search.preview."

MAX_RUNS_PER_TASK = 20
MAX_PREVIEW_ITEMS = 1_500  # 3 providers × MAX_RESULTS_HARD(500)
MAX_IMPORT_ITEMS = 1_000
MAX_ERRORS = 20
DEFAULT_TEST_TARGET = "example.com"
#: 单条 run 里保留的 asset_ids 上限（只用于历史展示，完整导入结果在 import 响应里）。
MAX_RUN_ASSET_IDS = 200

_ROOT = Path(__file__).resolve().parents[2]
_ENV_LINE_RE = re.compile(r"^(?:export\s+)?QS_([A-Za-z0-9_]+)\s*=", re.M)


class ProviderConfigError(ValueError):
    """provider 配置校验失败（message 可安全返回给操作员）。"""

    def __init__(self, message: str, *, field: str = "", status: int = 422) -> None:
        super().__init__(message)
        self.message = str(message)
        self.field = str(field or "")
        self.status = int(status or 422)


# --------------------------------------------------------------------------- #
# 时间 / 环境文件
# --------------------------------------------------------------------------- #
def utc_now() -> str:
    """ISO-8601 UTC，秒精度，``Z`` 结尾（与 UI/测试约定一致）。"""
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _env_path() -> Path:
    """与设置页一致：优先 ``config_view.ENV_FILE``（测试可 monkeypatch）。"""
    env = getattr(config_view, "ENV_FILE", None)
    if env:
        return Path(env)
    return _ROOT / ".env"


def _env_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    text = str(value)
    if text == "":
        return ""
    if re.fullmatch(r"[A-Za-z0-9_./:@+\-]+", text):
        return text
    escaped = (text.replace("\\", "\\\\").replace('"', '\\"')
               .replace("\n", "\\n").replace("\r", "\\r"))
    return f'"{escaped}"'


def _persist_env(changes: dict[str, Any], *, env_path: str | Path | None = None) -> list[str]:
    """把凭据写回仓库 ``.env``（沿用设置页 ``QS_*`` 约定）；文件不存在时不新建。

    返回实际写入的 ``QS_*`` 名；写入失败不影响本次内存生效，也不抛异常。
    """
    path = Path(env_path) if env_path is not None else _env_path()
    if not changes:
        return []
    try:
        if not path.exists():
            return []
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return []
    written: list[str] = []
    for key, value in changes.items():
        env_key = f"QS_{str(key).upper()}"
        line = f"{env_key}={_env_value(value)}"
        pattern = rf"^(?:export\s+)?{re.escape(env_key)}\s*=\s*.*$"
        if re.search(pattern, text, re.M):
            text = re.sub(pattern, lambda _m, _line=line: _line, text, flags=re.M)
        else:
            if text and not text.endswith(("\n", "\r")):
                text += "\n"
            text += line + "\n"
        written.append(env_key)
    try:
        path.write_text(text, encoding="utf-8")
    except (OSError, UnicodeError):
        return []
    return written


# --------------------------------------------------------------------------- #
# provider 配置：Settings/env 默认 + DB 覆盖 + .env 凭据
# --------------------------------------------------------------------------- #
def _default_enabled_kinds(settings: Any) -> set[str]:
    raw = str(getattr(settings, "asset_search_providers", "") or "")
    wanted = {p.strip().lower() for p in raw.split(",") if p.strip()}
    known = {k for k in PROVIDER_KINDS if k in wanted}
    return known or set(PROVIDER_KINDS)


def _env_base_url(settings: Any, kind: str) -> str:
    definition = provider_def(kind)
    raw = str(getattr(settings, definition.base_url_setting, "") or definition.default_base_url)
    try:
        return validate_base_url(kind, raw)
    except ValueError:
        # 环境里的非法 base_url 不能把出站请求带偏：回落到官方默认地址。
        return definition.default_base_url


def _base_config(settings: Any, kind: str) -> ProviderConfig:
    definition = provider_def(kind)
    default_enabled = kind in _default_enabled_kinds(settings)
    email = ""
    if definition.email_setting:
        email = str(getattr(settings, definition.email_setting, "") or "")
    return ProviderConfig(
        kind=kind,
        enabled=default_enabled,
        base_url=_env_base_url(settings, kind),
        email=email.strip(),
        api_key=str(getattr(settings, definition.key_setting, "") or "").strip(),
        query_template="",
        raw_query="",
        max_results=clamp_int(getattr(settings, "asset_search_max_results", 100),
                              default=100, low=1, high=MAX_RESULTS_HARD),
        page_size=clamp_int(getattr(settings, "asset_search_page_size", 50),
                            default=50, low=1, high=100),
        max_pages=clamp_int(getattr(settings, "asset_search_max_pages", 3),
                            default=3, low=1, high=MAX_PAGES_HARD),
        timeout_s=clamp_float(getattr(settings, "asset_search_timeout_s", 15.0),
                              default=15.0, low=0.5, high=60.0),
        rate_limit_s=clamp_float(getattr(settings, "asset_search_rate_limit_s", 1.0),
                                 default=1.0, low=0.0, high=30.0),
        max_retries=clamp_int(getattr(settings, "asset_search_max_retries", 2),
                              default=2, low=0, high=5),
        retry_backoff_s=clamp_float(getattr(settings, "asset_search_retry_backoff_s", 1.0),
                                    default=1.0, low=0.0, high=10.0),
    )


def _apply_override(cfg: ProviderConfig, override: Any) -> None:
    """把 DB 里的非敏感覆盖应用到配置；不读取/不接受任何 secret 字段。"""
    if not isinstance(override, dict):
        return
    kind = cfg.kind
    if "enabled" in override:
        cfg.enabled = bool(override.get("enabled"))
    if "base_url" in override:
        raw = str(override.get("base_url") or "").strip()
        if raw:
            with contextlib.suppress(ValueError):
                cfg.base_url = validate_base_url(kind, raw)
    if "email" in override:
        cfg.email = str(override.get("email") or "").strip()[:255]
    if "query_template" in override:
        cfg.query_template = str(override.get("query_template") or "").strip()[:500]
    if "raw_query" in override:
        cfg.raw_query = str(override.get("raw_query") or "").strip()[:1_000]
    if "max_results" in override:
        cfg.max_results = clamp_int(override.get("max_results"), default=cfg.max_results,
                                    low=1, high=MAX_RESULTS_HARD)
    if "page_size" in override:
        cfg.page_size = clamp_int(override.get("page_size"), default=cfg.page_size, low=1, high=100)
    if "max_pages" in override:
        cfg.max_pages = clamp_int(override.get("max_pages"), default=cfg.max_pages,
                                  low=1, high=MAX_PAGES_HARD)
    if "timeout_s" in override:
        cfg.timeout_s = clamp_float(override.get("timeout_s"), default=cfg.timeout_s,
                                    low=0.5, high=60.0)
    if "rate_limit_s" in override:
        cfg.rate_limit_s = clamp_float(override.get("rate_limit_s"), default=cfg.rate_limit_s,
                                       low=0.0, high=30.0)
    if "max_retries" in override:
        cfg.max_retries = clamp_int(override.get("max_retries"), default=cfg.max_retries,
                                    low=0, high=5)
    if "retry_backoff_s" in override:
        cfg.retry_backoff_s = clamp_float(override.get("retry_backoff_s"),
                                          default=cfg.retry_backoff_s, low=0.0, high=10.0)


async def load_provider_configs(store: Any, settings: Any) -> dict[str, ProviderConfig]:
    """读取三家 provider 的生效配置（DB 覆盖 + env 凭据；secret 只来自 Settings）。"""
    raw = await store.get_setting(SETTINGS_PROVIDERS_KEY, {}) or {}
    overrides = raw if isinstance(raw, dict) else {}
    configs: dict[str, ProviderConfig] = {}
    for kind in PROVIDER_KINDS:
        cfg = _base_config(settings, kind)
        _apply_override(cfg, overrides.get(kind))
        configs[kind] = cfg
    return configs


def provider_status(cfg: ProviderConfig, *, settings: Any = None) -> dict[str, Any]:
    """provider 对外状态：只有 ``*_configured`` 布尔，**绝不包含** api_key/email 原文。"""
    definition = cfg.definition
    root_enabled = True
    if settings is not None:
        root_enabled = bool(getattr(settings, "asset_search_enabled", True))
    try:
        endpoint = cfg.endpoint
    except ValueError:
        endpoint = ""
    defaults = {
        "base_url": _env_base_url(settings, cfg.kind) if settings is not None
        else definition.default_base_url,
        "email": "",
        "query_template": definition.default_query_template,
        "max_results": clamp_int(getattr(settings, "asset_search_max_results", 100)
                                 if settings is not None else 100,
                                 default=100, low=1, high=MAX_RESULTS_HARD),
        "page_size": clamp_int(getattr(settings, "asset_search_page_size", 50)
                               if settings is not None else 50,
                               default=50, low=1, high=100),
        "max_pages": clamp_int(getattr(settings, "asset_search_max_pages", 3)
                               if settings is not None else 3,
                               default=3, low=1, high=MAX_PAGES_HARD),
        "timeout_s": clamp_float(getattr(settings, "asset_search_timeout_s", 15.0)
                                 if settings is not None else 15.0,
                                 default=15.0, low=0.5, high=60.0),
        "rate_limit_s": clamp_float(getattr(settings, "asset_search_rate_limit_s", 1.0)
                                    if settings is not None else 1.0,
                                    default=1.0, low=0.0, high=30.0),
    }
    return {
        "kind": cfg.kind,
        "label": definition.label,
        "enabled": bool(cfg.enabled),
        "configured": cfg.configured,
        "usable": bool(cfg.enabled and cfg.configured and root_enabled),
        "base_url": cfg.base_url or definition.default_base_url,
        "endpoint": endpoint,
        "email_configured": bool(cfg.email),
        "api_key_configured": cfg.configured,
        "query_template": cfg.query_template or definition.default_query_template,
        "raw_query": cfg.raw_query,
        "max_results": int(cfg.max_results),
        "page_size": int(cfg.page_size),
        "max_pages": int(cfg.max_pages),
        "timeout_s": float(cfg.timeout_s),
        "rate_limit_s": float(cfg.rate_limit_s),
        "max_retries": int(cfg.max_retries),
        "retry_backoff_s": float(cfg.retry_backoff_s),
        "env_key": definition.env_key,
        "defaults": defaults,
        "base_url_allowed": [h for host in definition.allow_hosts for h in (host, f"*.{host}")],
    }


async def list_providers(store: Any, settings: Any) -> dict[str, Any]:
    configs = await load_provider_configs(store, settings)
    return {
        "items": [provider_status(configs[k], settings=settings) for k in PROVIDER_KINDS],
        "generated_at": utc_now(),
    }


def _coerce_bool(value: Any, *, field: str) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, str) and value.strip().lower() in ("true", "1", "yes", "on", "false", "0", "no", "off"):
        return value.strip().lower() in ("true", "1", "yes", "on")
    raise ProviderConfigError(f"{field} 必须是布尔值", field=field)


def _coerce_int(value: Any, *, field: str, low: int, high: int) -> int:
    if isinstance(value, bool):
        raise ProviderConfigError(f"{field} 必须是整数", field=field)
    try:
        got = int(value)
    except (TypeError, ValueError):
        raise ProviderConfigError(f"{field} 必须是整数", field=field) from None
    if isinstance(value, float) and value != got:
        raise ProviderConfigError(f"{field} 必须是整数", field=field)
    if got < low or got > high:
        raise ProviderConfigError(f"{field} 必须在 {low}..{high} 之间", field=field)
    return got


def _coerce_float(value: Any, *, field: str, low: float, high: float) -> float:
    if isinstance(value, bool):
        raise ProviderConfigError(f"{field} 必须是数字", field=field)
    try:
        got = float(value)
    except (TypeError, ValueError):
        raise ProviderConfigError(f"{field} 必须是数字", field=field) from None
    if got != got:
        raise ProviderConfigError(f"{field} 必须是数字", field=field)
    if got < low or got > high:
        raise ProviderConfigError(f"{field} 必须在 {low}..{high} 之间", field=field)
    return got


def _coerce_text(value: Any, *, field: str, low: int, high: int) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ProviderConfigError(f"{field} 必须是字符串", field=field)
    text = value.strip()
    if len(text) > high:
        raise ProviderConfigError(f"{field} 长度不能超过 {high} 个字符", field=field)
    return text


async def update_provider_config(store: Any, settings: Any, kind: str,
                                 patch: dict[str, Any]) -> tuple[ProviderConfig, dict[str, Any]]:
    """局部更新 provider 配置并持久化（非敏感字段进 DB，api_key 只写 .env/内存）。

    返回 ``(生效配置, {"persisted": [...], "skipped": [...]})``。
    """
    key = str(kind or "").strip().lower()
    if key not in PROVIDER_KINDS:
        raise ProviderConfigError(f"未知的 provider：{kind}", status=404)
    definition = provider_def(key)
    patch = {k: v for k, v in (patch or {}).items() if v is not None}

    raw = await store.get_setting(SETTINGS_PROVIDERS_KEY, {}) or {}
    overrides: dict[str, dict] = {k: dict(v) for k, v in raw.items()
                                  if k in PROVIDER_KINDS and isinstance(v, dict)} if isinstance(raw, dict) else {}
    current = overrides.setdefault(key, {})
    changed: list[str] = []
    skipped: list[str] = []

    def set_field(name: str, value: Any, *, store_value: Any = ...) -> None:
        current[name] = value if store_value is ... else store_value
        changed.append(name)

    if "enabled" in patch:
        set_field("enabled", _coerce_bool(patch["enabled"], field="enabled"))
    if "base_url" in patch:
        text = _coerce_text(patch["base_url"], field="base_url", low=0, high=512)
        if text == "":
            current.pop("base_url", None)
            changed.append("base_url")
        else:
            try:
                origin = validate_base_url(key, text)
            except ValueError as exc:
                raise ProviderConfigError(str(exc), field="base_url", status=400) from None
            set_field("base_url", origin)
    if "email" in patch:
        set_field("email", _coerce_text(patch["email"], field="email", low=0, high=255))
    if "query_template" in patch:
        text = _coerce_text(patch["query_template"], field="query_template", low=0, high=500)
        if text:
            set_field("query_template", text)
        else:
            current.pop("query_template", None)
            changed.append("query_template")
    if "raw_query" in patch:
        text = _coerce_text(patch["raw_query"], field="raw_query", low=0, high=1_000)
        if text:
            set_field("raw_query", text)
        else:
            current.pop("raw_query", None)
            changed.append("raw_query")
    if "max_results" in patch:
        set_field("max_results", _coerce_int(patch["max_results"], field="max_results",
                                             low=1, high=MAX_RESULTS_HARD))
    if "page_size" in patch:
        set_field("page_size", _coerce_int(patch["page_size"], field="page_size", low=1, high=100))
    if "max_pages" in patch:
        set_field("max_pages", _coerce_int(patch["max_pages"], field="max_pages",
                                           low=1, high=MAX_PAGES_HARD))
    if "timeout_s" in patch:
        set_field("timeout_s", _coerce_float(patch["timeout_s"], field="timeout_s",
                                             low=0.5, high=60.0))
    if "rate_limit_s" in patch:
        set_field("rate_limit_s", _coerce_float(patch["rate_limit_s"], field="rate_limit_s",
                                                low=0.0, high=30.0))
    if "max_retries" in patch:
        set_field("max_retries", _coerce_int(patch["max_retries"], field="max_retries", low=0, high=5))
    if "retry_backoff_s" in patch:
        set_field("retry_backoff_s", _coerce_float(patch["retry_backoff_s"],
                                                   field="retry_backoff_s", low=0.0, high=10.0))

    persisted: list[str] = []
    api_key_updated = False
    if "api_key" in patch:
        secret = _coerce_text(patch["api_key"], field="api_key", low=0, high=512)
        if secret == "":
            skipped.append("api_key")  # 空值 = 保持现有 key，不清空
        else:
            api_key_updated = True
            setattr(settings, definition.key_setting, secret)
            persisted = _persist_env({definition.key_setting: secret})
            changed.append("api_key")
    if "email" in patch:
        # email 只写不读：接口/状态只回 email_configured；这里不写 .env（非敏感、存 DB 覆盖）。
        pass

    if current:
        overrides[key] = current
    else:
        overrides.pop(key, None)
    await store.set_setting(SETTINGS_PROVIDERS_KEY, overrides)

    configs = await load_provider_configs(store, settings)
    cfg = configs[key]
    safe_fields = sorted(set(changed))
    await store.audit("asset_search.provider.update", {
        "kind": key,
        "fields": safe_fields,
        "enabled": bool(cfg.enabled),
        "base_url": cfg.base_url,
        "email_configured": bool(cfg.email),
        "api_key_configured": cfg.configured,
        "api_key_updated": api_key_updated,
        "persisted": persisted,
        "skipped": sorted(set(skipped)),
    })
    return cfg, {"persisted": persisted, "skipped": sorted(set(skipped))}


# --------------------------------------------------------------------------- #
# scope → 查询目标
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Target:
    value: str
    type: str  # domain | url_host | ip | cidr
    root_domain: str = ""

    def as_dict(self) -> dict[str, str]:
        return {"value": self.value, "type": self.type, "root_domain": self.root_domain}


def _add_target(out: list[Target], seen: set[tuple[str, str]], value: str, ttype: str) -> None:
    value = str(value or "").strip().strip(".")
    if not value:
        return
    key = (ttype, value.lower())
    if key in seen:
        return
    seen.add(key)
    root = value if ttype in ("domain", "url_host") else ""
    out.append(Target(value=value, type=ttype, root_domain=root))


def derive_targets(scope: Iterable[str] | None) -> list[Target]:
    """从任务 scope 推导查询目标（不修改 scope）：

    * ``*.example.com`` / ``example.com`` → 根域 ``example.com``（去掉 ``*.``）；
    * ``http(s)://host/path`` → host（URL 的 host 是 IP 时按 IP 处理）；
    * IP 字面量 → IP 目标；CIDR → CIDR 目标；
    * 其它（含 ``host:port``）→ host。

    查询只由这些目标生成；引擎返回的关联域名/IP 不会进入这里（不自动扩 scope）。
    """
    out: list[Target] = []
    seen: set[tuple[str, str]] = set()
    for raw in scope or []:
        e = str(raw or "").strip()
        if not e or e.startswith("#"):
            continue
        if e.startswith(("http://", "https://")):
            try:
                host = normalize_host(urlsplit(e).hostname or "")
            except ValueError:
                host = ""
            if not host:
                continue
            if valid_host(host):
                try:
                    ipaddress.ip_address(host)
                    _add_target(out, seen, host, "ip")
                except ValueError:
                    _add_target(out, seen, host, "url_host")
            continue
        if "/" in e:
            try:
                net = ipaddress.ip_network(e, strict=False)
            except ValueError:
                # 不是 CIDR 的带斜杠条目（例如误填 host/path）：取 host 部分。
                head = e.split("/", 1)[0].strip()
                if head:
                    e = head
                else:
                    continue
            else:
                _add_target(out, seen, str(net), "cidr")
                continue
        if e.startswith("*."):
            root = normalize_host(e[2:])
            if root and not root.startswith("*") and valid_host(root):
                try:
                    ipaddress.ip_address(root)
                    _add_target(out, seen, root, "ip")
                except ValueError:
                    _add_target(out, seen, root, "domain")
            continue
        # 裸 host / host:port / [v6]:port
        host = ""
        try:
            if e.startswith("["):
                host = normalize_host(e[1:e.index("]")])
            elif e.count(":") == 1 and e.rsplit(":", 1)[1].isdigit():
                host = normalize_host(e.rsplit(":", 1)[0])
            else:
                host = normalize_host(e)
        except ValueError:
            host = normalize_host(e)
        if not host or not valid_host(host):
            continue
        try:
            ipaddress.ip_address(host)
            _add_target(out, seen, host, "ip")
        except ValueError:
            _add_target(out, seen, host, "domain")
    return out


def build_query_plan(cfg: ProviderConfig, targets: list[Target], *,
                     raw_query: str = "", query_template: str = "") -> list[dict[str, str]]:
    """为单个 provider 生成查询计划（按 (provider, query) 去重，保序）。

    优先级：请求 ``raw_query`` > 请求 ``query_template`` > provider 配置 ``raw_query`` >
    provider 配置 ``query_template`` > 内置默认模板。IP/CIDR 目标默认走各家的 ip 模板。
    """
    kind = cfg.kind
    raw = str(raw_query or "").strip()
    tmpl_override = str(query_template or "").strip()
    cfg_raw = str(cfg.raw_query or "").strip()
    cfg_tmpl = str(cfg.query_template or "").strip()
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    for target in targets:
        is_domain = target.type in ("domain", "url_host")
        if raw:
            tmpl = raw
        elif is_domain:
            tmpl = tmpl_override or cfg_raw or cfg_tmpl or default_query_template(kind)
        elif cfg_raw:
            tmpl = cfg_raw
        elif tmpl_override and any(p in tmpl_override for p in ("{target}", "{ip}", "{host}")):
            tmpl = tmpl_override
        else:
            tmpl = default_ip_template(kind)
        query = render_query(tmpl, target.value)
        if not query or query in seen:
            continue
        seen.add(query)
        out.append({
            "provider": kind,
            "query": query,
            "target": target.value,
            "target_type": target.type,
            "template": tmpl,
        })
    return out


# --------------------------------------------------------------------------- #
# ScopePolicy 判定（预览与导入共用；导入时重新计算，绝不信任客户端 in_scope）
# --------------------------------------------------------------------------- #
def policy_for(settings: Any, task: dict[str, Any]) -> ScopePolicy:
    scope = task.get("scope") or []
    if not isinstance(scope, (list, tuple)):
        scope = [str(scope)]
    return ScopePolicy.parse([str(x) for x in scope],
                             allow_private=bool(getattr(settings, "allow_private_targets", False)))


def evaluate_scope(item: dict[str, Any], policy: ScopePolicy) -> dict[str, Any]:
    """只做 host/URL host 的 range 校验与 URL 基础校验（不做 DNS/网络请求）。

    返回 ``{"in_scope": bool, "reason": str}``；原因码稳定供 UI 展示与测试断言。
    """
    host = normalize_host(item.get("host"))
    url = str(item.get("url") or "").strip()
    if not host and url:
        try:
            host = normalize_host(urlsplit(url).hostname or "")
        except ValueError:
            host = ""
    if not host:
        return {"in_scope": False, "reason": "no_host"}
    if not valid_host(host):
        return {"in_scope": False, "reason": "invalid_host"}
    if url:
        try:
            parts = urlsplit(url)
            url_host = normalize_host(parts.hostname or "")
            parts.port  # noqa: B018 - 触发非法端口校验
        except ValueError:
            return {"in_scope": False, "reason": "invalid_url"}
        if parts.scheme.lower() not in ("http", "https"):
            return {"in_scope": False, "reason": "unsupported_scheme"}
        if parts.username is not None or parts.password is not None:
            return {"in_scope": False, "reason": "invalid_url"}
        if not url_host or not valid_host(url_host):
            return {"in_scope": False, "reason": "invalid_url"}
        if url_host != host:
            return {"in_scope": False, "reason": "host_url_mismatch"}
        if not policy.host_allowed(url_host):
            return {"in_scope": False, "reason": "url_out_of_scope"}
    if not policy.host_allowed(host):
        return {"in_scope": False, "reason": "out_of_scope"}
    return {"in_scope": True, "reason": "in_scope"}


_OUT_OF_SCOPE_REASONS = frozenset({"out_of_scope", "url_out_of_scope"})
_INVALID_REASONS = frozenset({"no_host", "invalid_host", "invalid_url", "unsupported_scheme",
                              "host_url_mismatch"})


def root_domain_for_host(policy: ScopePolicy, host: str) -> str:
    """已授权 host 对应的 scope 根域（用于 root_domain 资产/展示）；IP 返回空串。

    取 ScopePolicy 里最长的匹配授权域（``*.shfuyi.com.cn`` → ``shfuyi.com.cn``）；
    URL-only scope（如 ``www.example.com``）会得到 host 本身；无匹配回落为空串。
    """
    h = normalize_host(host)
    if not h:
        return ""
    try:
        ipaddress.ip_address(h)
        return ""
    except ValueError:
        pass
    candidates: list[str] = []
    for d in list(policy.domains) + list(policy.implicit or {}):
        base = normalize_host(d)
        if not base:
            continue
        try:
            ipaddress.ip_address(base)
            continue
        except ValueError:
            pass
        if base and (h == base or h.endswith("." + base)):
            candidates.append(base)
    if candidates:
        return max(candidates, key=len)
    return ""


# --------------------------------------------------------------------------- #
# provider 并发/限速
# --------------------------------------------------------------------------- #
_PROVIDER_LOCKS: "weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, dict[str, asyncio.Lock]]" = (
    weakref.WeakKeyDictionary()
)
_LAST_CALL: "weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, dict[str, float]]" = (
    weakref.WeakKeyDictionary()
)


def _loop_dict(bucket: Any) -> dict:
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return {}
    data = bucket.get(loop)
    if data is None:
        data = {}
        bucket[loop] = data
    return data


@contextlib.asynccontextmanager
async def _provider_slot(kind: str):
    """每 provider 串行队列（同进程/同 event loop 内）。"""
    locks = _loop_dict(_PROVIDER_LOCKS)
    lock = locks.get(kind)
    if lock is None:
        lock = asyncio.Lock()
        locks[kind] = lock
    async with lock:
        yield


async def _throttle(kind: str, interval: float) -> None:
    """相邻请求最小间隔：在真正发请求前调用（429 之外的主动限速）。"""
    interval = clamp_float(interval, default=0.0, low=0.0, high=30.0)
    if interval <= 0:
        return
    state = _loop_dict(_LAST_CALL)
    last = float(state.get(kind, 0.0) or 0.0)
    if last > 0:
        wait = interval - (time.monotonic() - last)
        if wait > 0:
            await asyncio.sleep(min(wait, 30.0))
    state[kind] = time.monotonic()


# --------------------------------------------------------------------------- #
# 运行历史 / 预览缓存
# --------------------------------------------------------------------------- #
def _runs_key(task_id: str) -> str:
    return f"{RUNS_KEY_PREFIX}{task_id}"


def _preview_key(task_id: str) -> str:
    return f"{PREVIEW_KEY_PREFIX}{task_id}"


async def _load_runs(store: Any, task_id: str) -> list[dict[str, Any]]:
    raw = await store.get_setting(_runs_key(task_id), []) or []
    if not isinstance(raw, list):
        return []
    return [r for r in raw if isinstance(r, dict)]


async def _save_runs(store: Any, task_id: str, runs: list[dict[str, Any]]) -> None:
    await store.set_setting(_runs_key(task_id), runs[:MAX_RUNS_PER_TASK])


async def _append_run(store: Any, task_id: str, run: dict[str, Any]) -> None:
    runs = await _load_runs(store, task_id)
    runs = [r for r in runs if str(r.get("run_id") or "") != str(run.get("run_id") or "")]
    runs.insert(0, run)
    await _save_runs(store, task_id, runs)


async def _load_preview(store: Any, task_id: str) -> dict[str, Any]:
    raw = await store.get_setting(_preview_key(task_id), {}) or {}
    return raw if isinstance(raw, dict) else {}


async def _save_preview(store: Any, task_id: str, preview: dict[str, Any]) -> None:
    await store.set_setting(_preview_key(task_id), preview)


def _public_errors(errors: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for err in (errors or [])[:MAX_ERRORS]:
        if not isinstance(err, dict):
            continue
        out.append({
            "provider": str(err.get("provider") or "")[:32],
            "target": str(err.get("target") or "")[:255],
            "query": str(err.get("query") or "")[:500],
            "error": str(err.get("error") or "")[:300],
            "code": str(err.get("code") or "")[:40],
        })
    return out


def _run_queries(queries: list[dict[str, Any]]) -> list[dict[str, str]]:
    return [{
        "provider": str(q.get("provider") or ""),
        "query": str(q.get("query") or ""),
        "target": str(q.get("target") or ""),
        "target_type": str(q.get("target_type") or ""),
    } for q in queries[:50]]


async def list_runs(store: Any, task_id: str, *, limit: int = MAX_RUNS_PER_TASK) -> dict[str, Any]:
    await store.get_task(task_id)  # 不存在 → NotFound(404)
    runs = await _load_runs(store, task_id)
    try:
        lim = max(1, min(MAX_RUNS_PER_TASK, int(limit or MAX_RUNS_PER_TASK)))
    except (TypeError, ValueError):
        lim = MAX_RUNS_PER_TASK
    return {"items": runs[:lim], "total": len(runs)}


# --------------------------------------------------------------------------- #
# 测试连通性
# --------------------------------------------------------------------------- #
async def test_provider(store: Any, settings: Any, kind: str, query: str = "") -> dict[str, Any]:
    key = str(kind or "").strip().lower()
    if key not in PROVIDER_KINDS:
        raise ProviderConfigError(f"未知的 provider：{kind}", status=404)
    configs = await load_provider_configs(store, settings)
    cfg = configs[key]
    q = str(query or "").strip() or render_query(default_query_template(key), DEFAULT_TEST_TARGET)
    result: dict[str, Any] = {
        "ok": False, "kind": key, "query": q, "count": 0, "sample": [], "error": "",
    }
    if not cfg.configured:
        result["error"] = f"{cfg.label} 未配置 API Key"
        await store.audit("asset_search.test", {"kind": key, "query": q[:300], "ok": False,
                                               "count": 0, "error": "not_configured"})
        return result
    try:
        provider = build_provider(cfg)
    except ValueError:
        result["error"] = f"{cfg.label} base_url 配置无效（必须为 https 官方域名）"
        await store.audit("asset_search.test", {"kind": key, "query": q[:300], "ok": False,
                                               "count": 0, "error": "invalid_config"})
        return result
    size = max(1, min(int(cfg.page_size), 10))
    try:
        async with _provider_slot(key):
            await _throttle(key, cfg.rate_limit_s)
            items = await provider.test_connection(q, size=size)
    except ProviderError as exc:
        result["error"] = redact(exc.message, (cfg.api_key,)) or "provider 调用失败"
        await store.audit("asset_search.test", {"kind": key, "query": q[:300], "ok": False,
                                               "count": 0, "error": exc.code or "provider_error"})
        return result
    except Exception as exc:  # noqa: BLE001 - 对外只暴露类型名，不带请求细节/密钥
        result["error"] = f"{cfg.label} 调用失败（{type(exc).__name__}）"
        await store.audit("asset_search.test", {"kind": key, "query": q[:300], "ok": False,
                                               "count": 0, "error": "unexpected_error"})
        return result
    now = utc_now()
    sample: list[dict[str, Any]] = []
    for item in (items or [])[:size]:
        norm = dict(item)
        norm["provider"] = key
        norm["query"] = q
        norm["fetched_at"] = now
        atype, avalue = primary_asset_spec(norm)
        norm["asset_type"] = atype
        norm["asset_value"] = avalue
        sample.append(norm)
    result.update({"ok": True, "count": len(sample), "sample": sample[:5]})
    await store.audit("asset_search.test", {"kind": key, "query": q[:300], "ok": True,
                                           "count": len(sample)})
    return result


# --------------------------------------------------------------------------- #
# 预览
# --------------------------------------------------------------------------- #
def _zero_counts() -> dict[str, int]:
    return {"fetched": 0, "in_scope": 0, "dropped": 0, "duplicates": 0}


def _requested_kinds(providers: Any) -> list[str] | None:
    if providers is None:
        return None
    if isinstance(providers, str):
        parts = [providers]
    else:
        try:
            parts = list(providers)
        except TypeError:
            parts = [providers]
    out: list[str] = []
    for p in parts:
        k = str(p or "").strip().lower()
        if k and k not in out:
            out.append(k)
    return out or None


async def _existing_keys(store: Any, task_id: str) -> set[tuple[str, str]]:
    """任务已关联资产的 (type, value)（去重/重复判定与 DB 唯一键一致）。"""
    rows = await store._fetchall(
        "SELECT a.type, a.value FROM assets a JOIN task_assets ta ON ta.asset_id=a.id"
        " WHERE ta.task_id=?", (task_id,))
    out: set[tuple[str, str]] = set()
    for row in rows or []:
        try:
            out.add((str(row["type"]), str(row["value"])))
        except Exception:  # noqa: BLE001
            continue
    return out


def _item_key(provider: str, query: str, atype: str, avalue: str) -> str:
    raw = "|".join((str(provider), str(query), str(atype), str(avalue)))
    return "as_" + hashlib.sha1(raw.encode("utf-8")).hexdigest()[:16]


def _select_providers(providers: Any, configs: dict[str, ProviderConfig],
                      errors: list[dict[str, Any]]) -> list[str]:
    requested = _requested_kinds(providers)
    usable: list[str] = []
    if requested is None:
        for kind in PROVIDER_KINDS:
            cfg = configs[kind]
            if cfg.enabled and cfg.configured:
                usable.append(kind)
        if not usable:
            errors.append({"provider": "", "target": "", "query": "",
                           "error": "没有已启用且已配置 API Key 的 provider，请先在资产测绘配置中填写密钥",
                           "code": "no_provider"})
        return usable
    for kind in requested:
        cfg = configs.get(kind)
        if cfg is None:
            errors.append({"provider": kind[:32], "target": "", "query": "",
                           "error": f"未知的 provider：{kind}", "code": "unknown_provider"})
            continue
        if not cfg.configured:
            errors.append({"provider": kind, "target": "", "query": "",
                           "error": f"{cfg.label} 未配置 API Key", "code": "not_configured"})
            continue
        if not cfg.enabled:
            errors.append({"provider": kind, "target": "", "query": "",
                           "error": f"{cfg.label} 已禁用", "code": "disabled"})
            continue
        usable.append(kind)
    return usable


async def preview_assets(store: Any, settings: Any, task_id: str, *,
                         providers: Any = None, raw_query: str = "",
                         query_template: str = "", max_results: Any = None) -> dict[str, Any]:
    """执行外部检索并返回规范化 + scope 判定 + 去重结果；**不写任何资产**。"""
    task = await store.get_task(task_id)  # NotFound → 404
    ts = utc_now()
    run_id = "asr_" + uuid.uuid4().hex[:12]
    targets = derive_targets(task.get("scope") or [])
    root_domains = [t.value for t in targets if t.type in ("domain", "url_host")]
    errors: list[dict[str, Any]] = []
    queries: list[dict[str, Any]] = []
    items_out: list[dict[str, Any]] = []
    counts = _zero_counts()
    used_providers: list[str] = []
    ok = False

    def finish(*, ok_value: bool) -> dict[str, Any]:
        raw_scope = task.get("scope") or []
        scope_list = [str(x) for x in (raw_scope if isinstance(raw_scope, (list, tuple))
                                       else [raw_scope]) if str(x or "").strip()]
        run = {
            "run_id": run_id,
            "task_id": task_id,
            "status": "preview" if ok_value else "failed",
            "created_at": ts,
            "updated_at": ts,
            "fetched_at": ts,
            "providers": list(used_providers),
            "root_domains": list(root_domains),
            "queries": _run_queries(queries),
            "counts": dict(counts),
            "imported": 0,
            "skipped": 0,
            "duplicates": 0,
            "imported_at": None,
            "asset_ids": [],
            "merged_asset_ids": [],
            "errors": _public_errors(errors),
            "preview_id": run_id,
        }
        return {
            "ok": bool(ok_value),
            "task_id": task_id,
            "scope": scope_list,
            "root_domains": list(root_domains),
            "targets": [t.as_dict() for t in targets],
            "providers": list(used_providers),
            "fetched_at": ts,
            "preview_id": run_id,
            "queries": _run_queries(queries),
            "items": items_out,
            "counts": dict(counts),
            "errors": _public_errors(errors),
            "_run": run,
        }

    if not bool(getattr(settings, "asset_search_enabled", True)):
        errors.append({"provider": "", "target": "", "query": "",
                       "error": "资产测绘已被全局关闭（asset_search_enabled=false）", "code": "disabled"})
        result = finish(ok_value=False)
        run = result.pop("_run")
        await _append_run(store, task_id, run)
        await _save_preview(store, task_id, {"run_id": run_id, "created_at": ts, "items": []})
        return result

    configs = await load_provider_configs(store, settings)
    usable = _select_providers(providers, configs, errors)

    if usable and not targets:
        errors.append({"provider": "", "target": "", "query": "",
                       "error": "任务 scope 里没有可查询的域名/IP/CIDR", "code": "no_targets"})

    for kind in usable:
        cfg = configs[kind]
        plan = build_query_plan(cfg, targets, raw_query=raw_query, query_template=query_template)
        for q in plan:
            queries.append(q)

    if usable and not queries and targets:
        errors.append({"provider": "", "target": "", "query": "",
                       "error": "没有可执行的查询语句", "code": "no_query"})

    runnable = [k for k in usable if any(q["provider"] == k for q in queries)]
    if runnable:
        policy = policy_for(settings, task)
        existing = await _existing_keys(store, task_id)
        seen: set[tuple[str, str]] = set(existing)
        fetched: list[dict[str, Any]] = []
        successful_calls = 0
        requested_limit = None
        if max_results is not None:
            requested_limit = clamp_int(max_results, default=1, low=1, high=MAX_RESULTS_HARD)

        for kind in runnable:
            cfg = configs[kind]
            label = cfg.label
            limit = requested_limit if requested_limit is not None else int(cfg.max_results)
            limit = max(1, min(int(limit), MAX_RESULTS_HARD))
            try:
                provider = build_provider(cfg)
            except ValueError:
                errors.append({"provider": kind, "target": "", "query": "",
                               "error": f"{label} base_url 配置无效（必须为 https 官方域名）",
                               "code": "config_error"})
                continue
            provider_queries = [q for q in queries if q["provider"] == kind]
            page_size = max(1, min(int(cfg.page_size), limit))
            provider_count = 0
            async with _provider_slot(kind):
                for plan_q in provider_queries:
                    if provider_count >= limit:
                        break
                    qtext = plan_q["query"]
                    page = 1
                    while page <= int(cfg.max_pages) and provider_count < limit:
                        await _throttle(kind, cfg.rate_limit_s)
                        try:
                            page_items, has_more = await provider.fetch_page(
                                qtext, page=page, size=page_size)
                        except ProviderError as exc:
                            errors.append({
                                "provider": kind, "target": plan_q["target"], "query": qtext,
                                "error": redact(exc.message, (cfg.api_key,)) or "provider 调用失败",
                                "code": exc.code or "provider_error",
                            })
                            break
                        except Exception as exc:  # noqa: BLE001 - 解析/规范化异常不拖垮其它 provider
                            errors.append({
                                "provider": kind, "target": plan_q["target"], "query": qtext,
                                "error": f"{label} 响应处理失败（{type(exc).__name__}）",
                                "code": "normalize_error",
                            })
                            break
                        successful_calls += 1
                        if kind not in used_providers:
                            used_providers.append(kind)
                        for norm in page_items or []:
                            if provider_count >= limit:
                                break
                            item = dict(norm)
                            item["provider"] = kind
                            item["query"] = qtext
                            item["target"] = plan_q["target"]
                            item["fetched_at"] = ts
                            fetched.append(item)
                            provider_count += 1
                        if not has_more or not page_items:
                            break
                        page += 1

        # 规范化 → scope 判定 → 去重（先 scope 后 dedupe：越界项永远是 dropped）
        in_scope_count = 0
        dropped_count = 0
        duplicate_count = 0
        for idx, norm in enumerate(fetched):
            atype, avalue = primary_asset_spec(norm)
            host = normalize_host(norm.get("host"))
            verdict = evaluate_scope(norm, policy)
            duplicate = False
            if not verdict["in_scope"]:
                dropped_count += 1
                reason = str(verdict["reason"] or "out_of_scope")
            elif not atype or not avalue:
                dropped_count += 1
                verdict = {"in_scope": False, "reason": "no_host"}
                reason = "no_host"
            elif (atype, avalue) in seen:
                duplicate = True
                duplicate_count += 1
                reason = "duplicate"
            else:
                seen.add((atype, avalue))
                in_scope_count += 1
                reason = "in_scope"
            in_scope = bool(verdict["in_scope"])
            kind_name = str(norm.get("provider") or "")
            items_out.append({
                "uid": f"{run_id}#{idx}",
                "key": _item_key(kind_name, norm.get("query", ""), atype, avalue),
                "provider": kind_name,
                "provider_label": (PROVIDER_DEFS[kind_name].label
                                   if kind_name in PROVIDER_DEFS else kind_name),
                "query": norm.get("query", ""),
                "target": norm.get("target", ""),
                "host": host,
                "root_domain": root_domain_for_host(policy, host),
                "ip": norm.get("ip", ""),
                "port": norm.get("port"),
                "url": norm.get("url", ""),
                "title": norm.get("title", ""),
                "product": norm.get("product", ""),
                "raw_excerpt": norm.get("raw_excerpt", ""),
                "fetched_at": ts,
                "in_scope": in_scope,
                "dropped": not in_scope,
                "duplicate": bool(duplicate),
                "importable": bool(in_scope and not duplicate),
                "reason": reason,
                "asset_type": atype,
                "asset_value": avalue,
            })
        counts = {
            "fetched": len(fetched),
            "in_scope": in_scope_count,
            "dropped": dropped_count,
            "duplicates": duplicate_count,
        }
        # ok：至少有一个 provider 调用成功（空结果也算成功）；全部失败才是 false。
        ok = successful_calls > 0
        used_providers = [k for k in PROVIDER_KINDS if k in used_providers]

    result = finish(ok_value=ok)
    run = result.pop("_run")
    await _append_run(store, task_id, run)
    await _save_preview(store, task_id, {
        "run_id": run_id,
        "created_at": ts,
        "task_id": task_id,
        "items": items_out[:MAX_PREVIEW_ITEMS],
    })
    return result


# --------------------------------------------------------------------------- #
# 导入
# --------------------------------------------------------------------------- #
def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _as_port(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    try:
        port = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return port if 1 <= port <= 65535 else None


def _as_ip(value: Any) -> str:
    raw = str(value or "").strip().strip("[]")
    if not raw:
        return ""
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError:
        return ""


def _scrub_item(raw: dict[str, Any]) -> dict[str, Any]:
    """把客户端传入的导入项清洗成受控字段（忽略任何 in_scope/duplicate 标志）。"""
    url = str(raw.get("url") or "").strip()
    if url and len(url) > 1_024:
        url = url[:1_024]
    # 与预览一致的规范 URL（默认端口/fragment/大小写归一）；userinfo/非 http(s) 原样保留，
    # 交给 evaluate_scope 以 invalid_url / unsupported_scheme 拒绝。
    url = canonicalize_http_url(url)
    host = normalize_host(raw.get("host"))
    if not host and url:
        try:
            host = normalize_host(urlsplit(url).hostname or "")
        except ValueError:
            host = ""
    port = _as_port(raw.get("port"))
    if port is None and url:
        try:
            sp = urlsplit(url)
            if sp.port:
                port = _as_port(sp.port)
            elif sp.scheme.lower() in ("http", "https"):
                port = 443 if sp.scheme.lower() == "https" else 80
        except ValueError:
            pass
    ip = _as_ip(raw.get("ip"))
    if not ip and host:
        ip = _as_ip(host)
    provider = str(raw.get("provider") or "").strip().lower()
    if provider not in PROVIDER_KINDS:
        provider = "unknown"
    query = str(raw.get("query") or "").strip()[:500]
    fetched_at = str(raw.get("fetched_at") or "").strip()[:40] or utc_now()
    return {
        "host": host,
        "url": url,
        "ip": ip,
        "port": port,
        "provider": provider,
        "query": query,
        "target": str(raw.get("target") or "").strip()[:255],
        "title": re.sub(r"\s+", " ", str(raw.get("title") or "")).strip()[:300],
        "product": re.sub(r"\s+", " ", str(raw.get("product") or "")).strip()[:120],
        "raw_excerpt": re.sub(r"\s+", " ", str(raw.get("raw_excerpt") or "")).strip()[:240],
        "fetched_at": fetched_at,
    }


def _provenance(item: dict[str, Any]) -> dict[str, str]:
    return {
        "provider": str(item.get("provider") or "unknown")[:32],
        "query": str(item.get("query") or "")[:500],
        "fetched_at": str(item.get("fetched_at") or "")[:40],
        "title": str(item.get("title") or "")[:300],
        "product": str(item.get("product") or "")[:120],
        "raw_excerpt": str(item.get("raw_excerpt") or "")[:240],
    }


def _prov_ident(p: dict[str, Any]) -> tuple:
    return (p.get("provider"), p.get("query"), p.get("fetched_at"), p.get("title"), p.get("product"))


def _extend_bucket(bucket: dict[str, Any], item: dict[str, Any]) -> None:
    provs = bucket.setdefault("provs", [])
    seen = {_prov_ident(p) for p in provs if isinstance(p, dict)}
    prov = _provenance(item)
    if _prov_ident(prov) not in seen:
        provs.append(prov)
    providers = bucket.setdefault("providers", [])
    if prov["provider"] not in providers:
        providers.append(prov["provider"])


async def import_assets(store: Any, settings: Any, task_id: str, items: Any, *,
                        preview_id: str = "", run_id: str = "") -> dict[str, Any]:
    """导入用户选中的结果：重新过 scope、去重、upsert + provenance 合并 + 图谱/活动/审计/唤醒。"""
    task = await store.get_task(task_id)  # NotFound → 404
    ts = utc_now()
    policy = policy_for(settings, task)
    result: dict[str, Any] = {
        "ok": False, "task_id": task_id, "imported": 0, "skipped": 0, "duplicates": 0,
        "asset_ids": [], "merged_asset_ids": [], "out_of_scope": 0, "invalid": 0,
        "providers": [], "run_id": "", "errors": [],
    }
    if not isinstance(items, (list, tuple)):
        result["error"] = "items 必须是数组"
        return result
    input_items = [x for x in list(items)]
    if len(input_items) > MAX_IMPORT_ITEMS:
        result["error"] = f"单次导入最多 {MAX_IMPORT_ITEMS} 条，请分批导入"
        return result
    if not input_items:
        result["error"] = "未选择任何条目"
        return result

    cache = await _load_preview(store, task_id)
    cache_run = str(cache.get("run_id") or "")
    cache_items: dict[str, dict[str, Any]] = {}
    for entry in cache.get("items") or []:
        if not isinstance(entry, dict):
            continue
        for lookup in ("uid", "key"):
            value = entry.get(lookup)
            if value and str(value) not in cache_items:
                cache_items[str(value)] = entry
    requested_pid = str(preview_id or run_id or "").strip()

    candidates: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    invalid = 0
    out_of_scope = 0
    for idx, raw in enumerate(input_items):
        entry: Any = raw
        if isinstance(raw, str):
            if cache_run and (not requested_pid or requested_pid == cache_run):
                entry = cache_items.get(raw)
            else:
                entry = None
            if entry is None:
                invalid += 1
                errors.append({"provider": "", "target": "", "query": "",
                               "error": f"第 {idx + 1} 项无法解析（预览缓存已过期或 key/uid 不存在）",
                               "code": "unknown_key"})
                continue
        elif isinstance(raw, dict):
            lookup_value = raw.get("uid") or raw.get("key")
            if not raw.get("host") and not raw.get("url") and lookup_value:
                if cache_run and (not requested_pid or requested_pid == cache_run):
                    found = cache_items.get(str(lookup_value))
                    if found is not None:
                        entry = {**found, **{k: v for k, v in raw.items()
                                             if k not in ("key", "uid")}}
                    else:
                        entry = None
                else:
                    entry = None
                if entry is None:
                    invalid += 1
                    errors.append({"provider": "", "target": "", "query": "",
                                   "error": f"第 {idx + 1} 项无法解析（预览缓存已过期或 key/uid 不存在）",
                                   "code": "unknown_key"})
                    continue
        else:
            invalid += 1
            errors.append({"provider": "", "target": "", "query": "",
                           "error": f"第 {idx + 1} 项格式不合法", "code": "invalid_item"})
            continue
        if not isinstance(entry, dict):
            invalid += 1
            errors.append({"provider": "", "target": "", "query": "",
                           "error": f"第 {idx + 1} 项格式不合法", "code": "invalid_item"})
            continue
        item = _scrub_item(entry)
        verdict = evaluate_scope(item, policy)
        if not verdict["in_scope"]:
            reason = str(verdict["reason"] or "out_of_scope")
            if reason in _OUT_OF_SCOPE_REASONS:
                out_of_scope += 1
            else:
                invalid += 1
            errors.append({"provider": item["provider"], "target": item["target"],
                           "query": item["query"],
                           "error": f"第 {idx + 1} 项未导入：{reason}", "code": reason})
            continue
        atype, avalue = primary_asset_spec(item)
        if not atype or not avalue:
            invalid += 1
            errors.append({"provider": item["provider"], "target": item["target"],
                           "query": item["query"],
                           "error": f"第 {idx + 1} 项未导入：无法归一为资产", "code": "no_asset"})
            continue
        item["root_domain"] = root_domain_for_host(policy, item["host"])
        item["asset_type"] = atype
        item["asset_value"] = avalue
        candidates.append(item)

    existing = await _existing_keys(store, task_id)
    groups: dict[tuple[str, str], dict[str, Any]] = {}
    order: list[tuple[str, str]] = []
    for item in candidates:
        key = (item["asset_type"], item["asset_value"])
        group = groups.get(key)
        if group is None:
            group = {
                "primary": key,
                "first": item,
                "host": item["host"],
                "url": item["url"],
                "ip": item["ip"],
                "port": item["port"],
                "root_domain": item["root_domain"],
                "provs": [],
                "providers": [],
                "count": 0,
            }
            groups[key] = group
            order.append(key)
        group["count"] += 1
        _extend_bucket(group, item)

    imported_keys = [k for k in order if k not in existing]
    existing_keys = [k for k in order if k in existing]
    duplicate_count = sum(groups[k]["count"] for k in existing_keys)
    duplicate_count += sum(groups[k]["count"] - 1 for k in imported_keys)
    imported = len(imported_keys)

    # ---- 主资产 ----
    primary_assets: list[dict[str, Any]] = []
    for key in order:
        g = groups[key]
        atype, avalue = key
        first = g["first"]
        asset: dict[str, Any] = {
            "type": atype,
            "value": avalue,
            "url": g["url"] or None,
            "ip": g["ip"] or None,
            "port": g["port"],
            "host": g["host"],
            "root_domain": g["root_domain"],
            "source": "asset_search",
            "asset_search": g["provs"][-20:],
            "asset_search_providers": g["providers"],
        }
        if first.get("title"):
            asset["title"] = first["title"]
        if first.get("product"):
            asset["product"] = first["product"]
        primary_assets.append(asset)
    primary_ids: list[int] = []
    if primary_assets:
        primary_ids = await store.insert_assets(task_id, primary_assets, 0, merge_meta=True)
    id_by_key: dict[tuple[str, str], int] = {}
    if len(primary_ids) == len(order):
        id_by_key = {k: int(v) for k, v in zip(order, primary_ids)}
    else:  # 理论上不会发生（value 均非空）；兜底按查询回填，避免响应错位
        for k in order:
            row = await store._fetchone("SELECT id FROM assets WHERE type=? AND value=?", k)
            if row:
                id_by_key[k] = int(row["id"])
    new_asset_ids = [id_by_key[k] for k in imported_keys if k in id_by_key]
    merged_asset_ids = [id_by_key[k] for k in existing_keys if k in id_by_key]

    # ---- 辅助资产：host / root_domain（供资产图与后续规划使用）----
    host_buckets: dict[str, dict[str, Any]] = {}
    root_buckets: dict[str, dict[str, Any]] = {}
    for key in order:
        g = groups[key]
        host = g["host"]
        root = g["root_domain"]
        if host and not _is_ip(host):
            hkey = host_asset_key(host, g["port"], g["url"])
            if hkey:
                hb = host_buckets.setdefault(hkey, {
                    "host": host, "root": root, "url": g["url"] or "", "ip": g["ip"] or "",
                    "provs": [], "providers": [],
                })
                if g["url"] and not hb["url"]:
                    hb["url"] = g["url"]
                if g["ip"] and not hb["ip"]:
                    hb["ip"] = g["ip"]
                if root and not hb["root"]:
                    hb["root"] = root
                for prov_rec in g["provs"]:
                    if _prov_ident(prov_rec) not in {_prov_ident(p) for p in hb["provs"]}:
                        hb["provs"].append(prov_rec)
                    if prov_rec.get("provider") and prov_rec["provider"] not in hb["providers"]:
                        hb["providers"].append(prov_rec["provider"])
        if root:
            rb = root_buckets.setdefault(root, {"provs": [], "providers": []})
            for prov_rec in g["provs"]:
                if _prov_ident(prov_rec) not in {_prov_ident(p) for p in rb["provs"]}:
                    rb["provs"].append(prov_rec)
                if prov_rec.get("provider") and prov_rec["provider"] not in rb["providers"]:
                    rb["providers"].append(prov_rec["provider"])

    aux_assets: list[dict[str, Any]] = []
    aux_keys: list[tuple[str, str]] = []
    for hkey, hb in host_buckets.items():
        akey = ("host", hkey)
        if akey in groups:
            continue
        aux_assets.append({
            "type": "host", "value": hkey, "url": hb["url"] or None, "ip": hb["ip"] or None,
            "host": hb["host"], "root_domain": hb["root"], "source": "asset_search",
            "asset_search": hb["provs"][-20:], "asset_search_providers": hb["providers"],
        })
        aux_keys.append(akey)
    for root, rb in root_buckets.items():
        akey = ("root_domain", root)
        if akey in groups:
            continue
        aux_assets.append({
            "type": "root_domain", "value": root, "url": f"http://{root}",
            "host": root, "root_domain": root, "is_root_domain": True,
            "source": "asset_search", "asset_search": rb["provs"][-20:],
            "asset_search_providers": rb["providers"],
        })
        aux_keys.append(akey)
    aux_ids: list[int] = []
    if aux_assets:
        aux_ids = await store.insert_assets(task_id, aux_assets, 0, merge_meta=True)
    all_ids: dict[tuple[str, str], int] = dict(id_by_key)
    if len(aux_ids) == len(aux_keys):
        for k, aid in zip(aux_keys, aux_ids):
            all_ids[k] = int(aid)
    else:
        for k in aux_keys:
            row = await store._fetchone("SELECT id FROM assets WHERE type=? AND value=?", k)
            if row:
                all_ids[k] = int(row["id"])

    # ---- 资产图边：root_domain → host → service/endpoint ----
    with contextlib.suppress(Exception):
        from qsight.db import asset_graph as _ag
        for key in order:
            g = groups[key]
            pid = all_ids.get(key)
            if not pid:
                continue
            host = g["host"]
            root = g["root_domain"]
            rid = all_ids.get(("root_domain", root)) if root else None
            hid = None
            if host and not _is_ip(host):
                hkey = host_asset_key(host, g["port"], g["url"])
                hid = all_ids.get(("host", hkey)) if hkey else None
            if rid and hid:
                await _ag.add_edge(store, task_id, rid, hid, "has_host")
            if hid and pid != hid and key[0] in ("service", "endpoint", "app", "form", "fingerprint"):
                await _ag.add_edge(store, task_id, hid, pid,
                                   "has_service" if key[0] == "service" else "has_endpoint")

    providers_used = [k for k in PROVIDER_KINDS
                      if any(k in groups[g]["providers"] for g in order)]
    if any("unknown" in groups[g]["providers"] for g in order):
        providers_used.append("unknown")
    skipped = invalid + out_of_scope + duplicate_count
    result.update({
        "ok": True,
        "imported": imported,
        "skipped": skipped,
        "duplicates": duplicate_count,
        "asset_ids": new_asset_ids,
        "merged_asset_ids": merged_asset_ids,
        "out_of_scope": out_of_scope,
        "invalid": invalid,
        "providers": providers_used,
        "errors": errors[:MAX_ERRORS],
    })
    if imported == 0 and duplicate_count == 0:
        # 没有任何范围内条目（全越界/无效/空）：不写活动/资产/唤醒，只更新 run 历史。
        result["run_id"] = await _record_import_run(
            store, task_id, preview_id="", ts=ts, policy=policy, force_new=True,
            input_count=len(input_items), imported=0, skipped=skipped,
            duplicates=0, invalid=invalid, out_of_scope=out_of_scope,
            providers=providers_used, groups=groups, order=order,
            new_asset_ids=[], errors=errors)
        return result

    # ---- 活动 + 审计 + 唤醒 ----
    labels = [PROVIDER_DEFS[k].label if k in PROVIDER_DEFS else k for k in providers_used]
    roots = sorted({groups[k]["root_domain"] for k in order if groups[k]["root_domain"]})
    label_text = " / ".join(labels) or "外部测绘"
    root_text = ", ".join(roots[:5]) or "-"
    body = (
        f"从 {label_text} 检索并导入 {imported} 个在范围内资产"
        f"（{len(order)} 个唯一资产，合并 {duplicate_count} 条重复/已有来源，"
        f"跳过 {skipped - duplicate_count} 条越界或无效条目）；根域：{root_text}。"
    )
    await store.add_activity(task_id, 0, 0, "system", "外部测绘导入资产", body, kind="system")
    await store.audit("asset_search.import", {
        "task_id": task_id,
        "providers": providers_used,
        "root_domains": roots[:20],
        "imported": imported,
        "duplicates": duplicate_count,
        "skipped": skipped,
        "out_of_scope": out_of_scope,
        "invalid": invalid,
        "asset_ids": new_asset_ids[:100],
        "merged_asset_ids": merged_asset_ids[:100],
        "preview_id": requested_pid or cache_run,
    })
    if wake_bus.enabled(settings):
        wake_bus.notify(task_id, "asset_search_import", source="asset_search")

    result["run_id"] = await _record_import_run(
        store, task_id, preview_id=requested_pid or cache_run, ts=ts, policy=policy,
        input_count=len(input_items), imported=imported, skipped=skipped,
        duplicates=duplicate_count, invalid=invalid, out_of_scope=out_of_scope,
        providers=providers_used, groups=groups, order=order,
        new_asset_ids=new_asset_ids, errors=errors)
    return result


async def _record_import_run(store: Any, task_id: str, *, preview_id: str, ts: str,
                             policy: ScopePolicy, input_count: int, imported: int,
                             skipped: int, duplicates: int, invalid: int, out_of_scope: int,
                             providers: list[str], groups: dict[tuple[str, str], dict[str, Any]],
                             order: list[tuple[str, str]], new_asset_ids: list[int],
                             errors: list[dict[str, Any]], force_new: bool = False) -> str:
    """把导入结果写进 run 历史：优先更新对应的 preview run，否则新建一条。"""
    runs = await _load_runs(store, task_id)
    target_idx: int | None = None
    wanted = str(preview_id or "").strip()
    if wanted and not force_new:
        for i, run in enumerate(runs):
            if str(run.get("run_id") or "") == wanted:
                target_idx = i
                break
    if target_idx is None and not force_new:
        # 最新一条仍是 preview 的 run（没有显式 preview_id 时也归到它）
        for i, run in enumerate(runs):
            if str(run.get("status") or "") == "preview":
                target_idx = i
                break
    public_errors = _public_errors(errors)
    if target_idx is not None:
        run = dict(runs[target_idx])
        prev_imported = int(run.get("imported") or 0)
        prev_skipped = int(run.get("skipped") or 0)
        prev_dups = int(run.get("duplicates") or 0)
        total_imported = prev_imported + int(imported)
        total_skipped = prev_skipped + int(skipped)
        total_dups = prev_dups + int(duplicates)
        run["imported"] = total_imported
        run["skipped"] = total_skipped
        run["duplicates"] = total_dups
        run["updated_at"] = ts
        if total_imported > 0 or total_dups > 0:
            run["status"] = "imported"
            run["imported_at"] = ts
        elif run.get("status") == "preview":
            run["status"] = "skipped"
        existing_ids = [int(x) for x in (run.get("asset_ids") or []) if str(x).isdigit()]
        for aid in new_asset_ids or []:
            if aid not in existing_ids:
                existing_ids.append(int(aid))
        run["asset_ids"] = existing_ids[-MAX_RUN_ASSET_IDS:]
        if public_errors:
            prior = [e for e in (run.get("errors") or []) if isinstance(e, dict)]
            merged = prior + [e for e in public_errors
                              if e not in prior]
            run["errors"] = merged[:MAX_ERRORS]
        if providers and not run.get("providers"):
            run["providers"] = list(providers)
        runs[target_idx] = run
        await _save_runs(store, task_id, runs)
        return str(run.get("run_id") or "")
    run_id = "asr_" + uuid.uuid4().hex[:12]
    roots = sorted({g["root_domain"] for g in groups.values() if g.get("root_domain")})
    queries: list[dict[str, str]] = []
    seen_q: set[tuple[str, str]] = set()
    for key in order:
        for prov_rec in groups[key]["provs"]:
            qk = (str(prov_rec.get("provider") or ""), str(prov_rec.get("query") or ""))
            if qk in seen_q or not qk[1]:
                continue
            seen_q.add(qk)
            queries.append({"provider": qk[0], "query": qk[1], "target": "", "target_type": ""})
    run = {
        "run_id": run_id,
        "task_id": task_id,
        "status": "imported" if (imported > 0 or duplicates > 0) else "skipped",
        "created_at": ts,
        "updated_at": ts,
        "fetched_at": ts,
        "providers": list(providers),
        "root_domains": roots,
        "queries": queries[:50],
        "counts": {
            "fetched": int(input_count),
            "in_scope": int(imported + duplicates),
            "dropped": int(invalid + out_of_scope),
            "duplicates": int(duplicates),
        },
        "imported": int(imported),
        "skipped": int(skipped),
        "duplicates": int(duplicates),
        "imported_at": ts if (imported > 0 or duplicates > 0) else None,
        "asset_ids": [int(x) for x in (new_asset_ids or [])][-MAX_RUN_ASSET_IDS:],
        "merged_asset_ids": [],
        "errors": public_errors,
        "preview_id": wanted,
    }
    runs.insert(0, run)
    await _save_runs(store, task_id, runs)
    return run_id


async def collect_assets(
    store: Any,
    settings: Any,
    task_id: str,
    *,
    providers: Any = None,
    raw_query: str = "",
    query_template: str = "",
    max_results: Any = None,
) -> dict[str, Any]:
    """任务运行时的一步式资产测绘：检索 → scope/重复过滤 → 自动导入。

    这是 worker ``asset_search`` 工具的后端入口：调用方不需要先预览再手动勾选。
    所有 ``in_scope`` 条目（含已存在资产，用于合并 provenance）交给
    :func:`import_assets`，由后者再次做 scope 校验、去重与批量入库；越界/无效
    条目不会写入资产表。返回 ``{"ok", "preview", "import", "counts", "errors"}``。
    """
    preview = await preview_assets(
        store, settings, task_id,
        providers=providers, raw_query=raw_query,
        query_template=query_template, max_results=max_results,
    )
    items = [
        it for it in (preview.get("items") or [])
        if isinstance(it, dict) and it.get("in_scope") is True and not it.get("dropped")
    ]
    imported: dict[str, Any] = {}
    if items:
        imported = await import_assets(
            store, settings, task_id, items,
            preview_id=str(preview.get("preview_id") or ""),
        )
    errors = list(preview.get("errors") or [])
    if imported.get("errors"):
        errors.extend(imported.get("errors") or [])
    ok = bool(preview.get("ok") or imported.get("ok"))
    return {
        "ok": ok,
        "task_id": task_id,
        "preview": preview,
        "import": imported,
        "counts": preview.get("counts") or {},
        "providers": preview.get("providers") or [],
        "root_domains": preview.get("root_domains") or [],
        "errors": errors,
    }


__all__ = [
    "PREVIEW_KEY_PREFIX", "RUNS_KEY_PREFIX", "SETTINGS_PROVIDERS_KEY", "Target",
    "ProviderConfigError", "build_query_plan", "collect_assets", "derive_targets", "evaluate_scope",
    "import_assets", "list_providers", "list_runs", "load_provider_configs",
    "policy_for", "preview_assets", "provider_status", "root_domain_for_host",
    "test_provider", "update_provider_config", "utc_now",
]
