"""LLM 路由：从 DB profile / 环境配置解析出当前生效的模型。

角色分层模型路由见 ``qsight.core.model_routing``：planner/oracle/exploit 等强角色
用 ``QS_STRONG_MODEL``（或旧 ``QS_PLANNER_LLM_MODEL``），worker 等默认用
``QS_WEAK_MODEL``（或旧 ``QS_WORKER_LLM_MODEL``）。两档都未配置时回落到既有
DB profile / 当前 ``llm_model``，行为与之前一致。
"""

from __future__ import annotations

import contextlib
from collections.abc import Sequence
from typing import Any

from langchain_core.language_models.chat_models import BaseChatModel

from qsight.config import Settings
from qsight.core import model_routing
from qsight.llm import adapters, failover, probe
from qsight.llm.providers import build_chat_model


def _profile_role(value: Any) -> str:
    """把 DB profile 的 role 归一成可与 model_routing 角色比较的 key。"""
    raw = str(value or "main").strip().lower()
    if raw in {"", "main", "default"}:
        return "main"
    return model_routing.normalize_role(raw) or "main"


def _wanted_roles(role: str, roles: Sequence[str] | None) -> list[str]:
    raw = list(roles) if roles is not None else [role, "main"]
    out: list[str] = []
    for item in raw:
        key = _profile_role(item)
        if key not in out:
            out.append(key)
    return out


async def resolve_model(
    store: Any,
    settings: Settings,
    *,
    role: str = "main",
    roles: Sequence[str] | None = None,
    fallback_env: bool = True,
) -> tuple[BaseChatModel, dict]:
    """优先使用 DB 中启用的 profile（按 role），否则回落到环境配置。

    ``roles`` 可给出 profile 角色的匹配优先级（如 ``[role, "strong", "main"]``）；
    缺省等价于 ``[role, "main"]``。返回值里的 model 可能是 `FailoverModel`：DB
    里其它匹配的 enabled profile 会作为候选链 —— 主 key 被封/额度用尽时自动切换。
    """
    profiles = await store.list_profiles() if store is not None else []
    wanted = _wanted_roles(role, roles)
    ordered: list[tuple[int, dict]] = []
    seen: set[int] = set()
    for want in wanted:
        for idx, p in enumerate(profiles):
            if idx in seen or not p.get("enabled"):
                continue
            if _profile_role(p.get("role")) == want:
                ordered.append((idx, p))
                seen.add(idx)

    primary: tuple[Any, dict] | None = None
    backups: list[tuple[Any, dict]] = []
    for _idx, p in ordered:
        key = await _resolve_key(store, p["name"])
        with contextlib.suppress(Exception):
            m = build_chat_model(
                provider=p["provider"], model=p["model"], base_url=p.get("base_url", ""),
                api_key=key, temperature=settings.llm_temperature,
                timeout_s=settings.llm_timeout_s,
            )
            entry = (m, {"source": "profile", "name": p["name"], "provider": p["provider"],
                         "model": p["model"], "role": p.get("role", "main")})
            if primary is None:
                primary = entry
            else:
                backups.append(entry)
    if primary is not None:
        _m = failover.wrap([primary] + backups, store=store, label=f"resolve:{role}")
        _mg = await probe.should_merge(settings)
        return adapters.wrap(_m, _mg), primary[1]

    if not fallback_env:
        return None, {"source": "none"}

    env = build_chat_model(
        provider=settings.llm_provider, model=settings.llm_model, api_key=settings.llm_api_key,
        base_url=settings.llm_base_url, temperature=settings.llm_temperature,
        timeout_s=settings.llm_timeout_s,
    )
    meta = {"source": "env", "provider": settings.llm_provider,
            "model": settings.llm_model or settings.llm_provider}
    # 环境里也可以配一条备用链：QS_LLM_FALLBACK="provider:model,provider:model"
    for spec in _env_fallbacks(settings):
        with contextlib.suppress(Exception):
            prov, _, mdl = spec.partition(":")
            backups.append((build_chat_model(
                provider=prov, model=mdl, api_key=settings.llm_api_key,
                base_url=settings.llm_base_url, temperature=settings.llm_temperature,
                timeout_s=settings.llm_timeout_s), {"source": "env_fallback",
                                                    "provider": prov, "model": mdl}))
    _m2 = failover.wrap([(env, meta)] + backups, store=store, label=f"resolve:{role}")
    _mg2 = await probe.should_merge(settings)
    return adapters.wrap(_m2, _mg2), meta


def _env_fallbacks(settings: Settings) -> list[str]:
    raw = str(getattr(settings, "llm_fallback", "") or "")
    return [s.strip() for s in raw.split(",") if ":" in s][:4]


async def _resolve_key(store: Any, name: str) -> str:
    row = await store._fetchone("SELECT api_key FROM llm_profiles WHERE name=?", (name,))
    return (row["api_key"] if row else "") or ""


async def resolve_agent_model(store: Any, settings: Settings, cfg: dict | None = None,
                              *, role: str = "main") -> tuple[BaseChatModel, dict]:
    """按 Agent 配置的 llm_profile / 角色分层 / DB profile 解析模型。

    优先级：
    1. Agent 配置里的 ``llm_profile``（显式指定，最高）；
    2. 角色分层路由（``core.model_routing``）：强角色 → ``QS_STRONG_MODEL`` /
       ``QS_PLANNER_LLM_MODEL``，弱角色 → ``QS_WEAK_MODEL`` / ``QS_WORKER_LLM_MODEL``，
       ``reviewer`` 另可被 ``QS_REVIEWER_LLM_MODEL`` 覆盖；
    3. 都未显式配置时，沿用既有逻辑：DB profile（精确角色 → 档位 → ``main``）→
       当前环境 ``llm_model``。
    """
    norm_role = model_routing.normalize_role(role) or "main"
    tier = model_routing.tier_for_role(norm_role)
    name = (cfg or {}).get("llm_profile") or ""
    if name and store is not None:
        row = await store._fetchone("SELECT * FROM llm_profiles WHERE name=? AND enabled=1", (name,))
        if row:
            model = build_chat_model(
                provider=row["provider"], model=row["model"], base_url=row["base_url"] or "",
                api_key=(row["api_key"] or ""), temperature=settings.llm_temperature,
                timeout_s=settings.llm_timeout_s,
            )
            return model, {"source": "agent", "name": name, "provider": row["provider"],
                           "model": row["model"], "role": norm_role, "tier": tier,
                           "routing": "agent_profile"}
    if not model_routing.is_routable_role(norm_role):
        return await resolve_model(store, settings, role=norm_role)

    route = model_routing.resolve_role_route(norm_role, settings)
    legacy_tier_profile = "planner" if route["tier"] == model_routing.TIER_STRONG else "worker"
    roles: list[str] = []
    for candidate in (norm_role, route["tier"], legacy_tier_profile, "main"):
        if candidate and candidate not in roles:
            roles.append(candidate)
    # DB profiles added from Settings/模型配置 take precedence over the
    # environment tier defaults (QS_PLANNER_LLM_MODEL / QS_WORKER_LLM_MODEL).
    # Previously those env defaults were treated as "configured" and every
    # agent silently ignored a newly-added profile until .env was edited and
    # the service restarted.
    prof_model, prof_meta = await resolve_model(
        store, settings, role=norm_role, roles=roles, fallback_env=False)
    if prof_model is not None:
        meta = dict(prof_meta)
        meta.setdefault("role", norm_role)
        meta["tier"] = route["tier"]
        meta["routing"] = "db_profile_before_env_route"
        return prof_model, meta

    if route["configured"]:
        model = build_chat_model(
            provider=settings.llm_provider, model=route["model"], api_key=settings.llm_api_key,
            base_url=settings.llm_base_url, temperature=settings.llm_temperature,
            timeout_s=settings.llm_timeout_s,
        )
        return model, {"source": route["source"], "provider": settings.llm_provider,
                       "model": route["model"], "role": route["role"],
                       "tier": route["tier"], "routing": "tier"}

    model, meta = await resolve_model(store, settings, role=norm_role, roles=roles)
    meta = dict(meta)
    meta.setdefault("role", norm_role)
    meta["tier"] = route["tier"]
    meta["routing"] = "profile_or_current"
    return model, meta
