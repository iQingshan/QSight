"""角色分层模型路由（纯函数，不依赖 DB / LangChain / 网络）。

目标（docs/344、docs/345）：**想清楚的角色用强模型，机械执行默认用便宜模型**。

- **强档（strong）**：规划与高价值判断 —— ``planner`` / ``goals`` / ``strategist`` /
  ``oracle_engineer``(oracle) / ``exploit_builder``(exploit) / ``chain_owner`` /
  ``critic`` / ``verifier`` / ``reviewer``。
- **弱档（weak）**：其余角色（默认 ``worker``、源码审计、浏览器、业务/API/协议探测等）。
- **未知角色**按弱档处理（便宜 worker 默认），除非调用方显式指定强档。

模型来源优先级（均为同一 provider / key，只换模型名，与既有
``QS_PLANNER_LLM_MODEL`` / ``QS_WORKER_LLM_MODEL`` 约定一致）：

==========================  ==========================================
强档                         ``QS_STRONG_MODEL`` → ``QS_PLANNER_LLM_MODEL`` → ``QS_LLM_MODEL``
弱档                         ``QS_WEAK_MODEL`` → ``QS_WORKER_LLM_MODEL`` → ``QS_LLM_MODEL``
``reviewer`` 角色             ``QS_REVIEWER_LLM_MODEL`` → 强档链
==========================  ==========================================

只要某一档/角色显式配置了覆盖模型（``configured=True``），``llm.router`` 就按
本模块返回的模型名构建模型；都没配置时（``configured=False``）回退到既有逻辑
（DB ``llm_profiles`` 或当前 ``llm_model``），因此**默认行为与未引入路由前一致**。

DB profile（``llm_profiles.role``）也按同一套角色名匹配：精确角色 > 档位
(``strong``/``weak``) > ``main``。例如 ``role='strong'`` 的 profile 会被
oracle/exploit/planner 使用；``role='oracle'`` 会被归一为 ``oracle_engineer``。

本模块只做**纯决策**：给定角色与 settings，返回应使用的模型名/档位/来源；
不构造模型、不读写数据库、不绑定任何具体目标或题面。
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from typing import Any

__all__ = [
    "TIER_STRONG",
    "TIER_WEAK",
    "TIERS",
    "STRONG_ROLES",
    "WEAK_ROLES",
    "NON_ROUTED_ROLES",
    "ROLE_ALIASES",
    "normalize_role",
    "tier_for_role",
    "is_strong_role",
    "is_routable_role",
    "resolve_role_route",
    "model_for_role",
    "routes_for_roles",
    "routing_summary",
    "strong_roles",
    "weak_roles",
]

TIER_STRONG = "strong"
TIER_WEAK = "weak"
TIERS: tuple[str, ...] = (TIER_STRONG, TIER_WEAK)

#: 强档角色（规范名）。planner/oracle/exploit 是核心；其余为「想清楚」的判断角色。
STRONG_ROLES: frozenset[str] = frozenset({
    "planner",
    "goals",
    "strategist",
    "oracle_engineer",
    "exploit_builder",
    "chain_owner",
    "critic",
    "verifier",
    "reviewer",
})

#: 弱档角色（规范名）；未列出的已知/未知角色同样默认弱档（便宜 worker）。
WEAK_ROLES: frozenset[str] = frozenset({
    "worker",
    "source_auditor",
    "browser_client",
    "business_tester",
    "api_tester",
    "protocol_tester",
    "coverage_manager",
    "retester",
    "researcher",
    "asset_mapper",
    "reporter",
    "judge",
    "pentest",
    "chat",
})

#: 不参与分档路由的「全局/主入口」角色：沿用现有 DB profile / 当前模型逻辑。
#: 这样 ``resolve_model(store, settings)``（默认 ``role='main'``）与既有行为完全一致。
NON_ROUTED_ROLES: frozenset[str] = frozenset({"", "main", "default", "auto", "mainagent"})

#: 角色别名 → 规范名（与 ``core.role_specialists.ROLE_ALIASES`` 常用项保持一致）。
ROLE_ALIASES: dict[str, str] = {
    "strategist": "strategist",
    "strategy": "strategist",
    "strategic": "strategist",
    "planner_role": "strategist",
    "planning": "planner",
    "plan": "planner",
    "goal": "goals",
    "oracle_engineer": "oracle_engineer",
    "oracle": "oracle_engineer",
    "oracle_engineering": "oracle_engineer",
    "exploit_builder": "exploit_builder",
    "exploit": "exploit_builder",
    "exploitation": "exploit_builder",
    "chainowner": "chain_owner",
    "chain": "chain_owner",
    "source_auditor": "source_auditor",
    "auditor": "source_auditor",
    "source-audit": "source_auditor",
    "source_audit": "source_auditor",
    "browser_client": "browser_client",
    "browser": "browser_client",
    "browserclient": "browser_client",
    "verifier": "verifier",
    "verify": "verifier",
    "verification": "verifier",
    "reviewer": "reviewer",
    "review": "reviewer",
    "critic": "critic",
    "red_team": "critic",
    "redteam": "critic",
}


def normalize_role(role: Any) -> str:
    """把别名/大小写/连字符归一为规范角色 key；未知值返回小写下划线形式。

    与 ``role_specialists.normalize_role`` 一致的处理方式，但本模块不 import 它，
    保持零依赖、可被任何层（config/llm/router/engine/tests）安全引用。
    """
    raw = str(role or "").strip()
    if not raw:
        return ""
    norm = "-".join(raw.lower().split()) if " " in raw else raw.lower()
    norm = norm.replace("-", "_").replace(" ", "_")
    return ROLE_ALIASES.get(norm, norm)


def tier_for_role(role: Any) -> str:
    """返回角色的模型档位：强角色 → ``strong``，其余（含未知）→ ``weak``。"""
    norm = normalize_role(role)
    if norm in {TIER_STRONG, "cheap", "expensive", "high", "low"}:
        return TIER_STRONG if norm in {TIER_STRONG, "expensive", "high"} else TIER_WEAK
    if norm in STRONG_ROLES:
        return TIER_STRONG
    return TIER_WEAK


def is_strong_role(role: Any) -> bool:
    return tier_for_role(role) == TIER_STRONG


def is_routable_role(role: Any) -> bool:
    """该角色是否参与分档路由；``main``/空值等全局入口沿用旧逻辑。"""
    return normalize_role(role) not in NON_ROUTED_ROLES


def strong_roles() -> tuple[str, ...]:
    return tuple(sorted(STRONG_ROLES))


def weak_roles() -> tuple[str, ...]:
    return tuple(sorted(WEAK_ROLES))


def _setting(settings: Any, name: str) -> str:
    """兼容 pydantic Settings、SimpleNamespace 与普通 mapping；全部按空串兜底。"""
    if settings is None:
        return ""
    if isinstance(settings, Mapping):
        value = settings.get(name, "")
    else:
        value = getattr(settings, name, "")
    return str(value or "").strip()


def _first(values: Iterable[tuple[str, str]]) -> tuple[str, str]:
    for name, value in values:
        if value:
            return value, name
    return "", "current"


def resolve_role_route(role: Any = "worker", settings: Any = None) -> dict[str, Any]:
    """纯决策：给定角色与 settings，返回该角色应使用的模型档位/模型名/来源。

    返回字段：

    - ``role``：规范角色名（``oracle`` → ``oracle_engineer`` 等）；
    - ``tier``：``strong`` / ``weak``；
    - ``model``：选中的模型名（都没有配置时为当前 ``llm_model``，可为空）；
    - ``source``：``strong_model`` / ``weak_model`` / ``planner_llm_model`` /
      ``worker_llm_model`` / ``reviewer_llm_model`` / ``llm_model``；
    - ``configured``：是否显式配置了分档/角色覆盖（True 时调用方应直接用 ``model``；
      False 时回退到既有 DB profile / 当前模型解析）；
    - ``current_model``：``settings.llm_model``（未配置时回退到 provider 名，仅为可读）；
    - ``routable``：``main``/空等全局入口为 False。

    永不抛异常；未知角色按弱档处理。
    """
    norm = normalize_role(role)
    tier = tier_for_role(norm)
    routable = norm not in NON_ROUTED_ROLES
    current = _setting(settings, "llm_model")
    provider = _setting(settings, "llm_provider")
    base = {"role": norm or "worker", "tier": tier, "routable": routable,
            "current_model": current or provider, "model": current or provider,
            "source": "llm_model", "configured": False}
    if not routable:
        return base

    if norm == "reviewer":
        model, source = _first([
            ("reviewer_llm_model", _setting(settings, "reviewer_llm_model")),
            ("strong_model", _setting(settings, "strong_model")),
            ("planner_llm_model", _setting(settings, "planner_llm_model")),
        ])
    elif tier == TIER_STRONG:
        model, source = _first([
            ("strong_model", _setting(settings, "strong_model")),
            ("planner_llm_model", _setting(settings, "planner_llm_model")),
        ])
    else:
        model, source = _first([
            ("weak_model", _setting(settings, "weak_model")),
            ("worker_llm_model", _setting(settings, "worker_llm_model")),
        ])

    if not model:
        return base
    return {
        "role": norm or "worker",
        "tier": tier,
        "routable": True,
        "model": model,
        # review 角色命中 reviewer_llm_model 时也属于显式角色覆盖。
        "source": source,
        "configured": True,
        "current_model": current or provider,
    }


def model_for_role(
    role: Any,
    *,
    strong_model: Any = None,
    weak_model: Any = None,
    default_model: Any = None,
    role_models: Mapping[str, Any] | None = None,
) -> Any:
    """运行时挑选已构造好的模型对象（runner/子图用）。

    - ``role_models`` 可显式按角色覆盖（如 ``{"oracle_engineer": strong}``）；
    - 否则按 ``tier_for_role(role)``：强档 → ``strong_model``，弱档 → ``weak_model``；
    - 对应档位为 None 时回退 ``default_model``；再没有则返回 None。
    """
    norm = normalize_role(role)
    if role_models:
        for key in (role, norm):
            if key in role_models and role_models[key] is not None:
                return role_models[key]
    picked = strong_model if tier_for_role(norm) == TIER_STRONG else weak_model
    return picked if picked is not None else default_model


def routes_for_roles(
    settings: Any = None,
    roles: Sequence[str] | None = None,
) -> list[dict[str, Any]]:
    """返回一组角色的路由决策（默认强档 + 弱档全部角色，按角色名排序，确定性）。"""
    if roles is None:
        names = sorted(STRONG_ROLES | WEAK_ROLES | {"worker", "planner"})
    else:
        names = [normalize_role(r) for r in roles if normalize_role(r)]
    # 去重且保持排序，方便 UI / 测试做确定性对比。
    return [resolve_role_route(name, settings) for name in sorted(set(names))]


def routing_summary(settings: Any = None) -> dict[str, Any]:
    """紧凑的路由概览（供日志 / API / 排障）：两档最终模型与来源 + 角色分档。"""
    strong = resolve_role_route("planner", settings)
    weak = resolve_role_route("worker", settings)
    return {
        "strong": {"model": strong["model"], "source": strong["source"],
                   "configured": strong["configured"]},
        "weak": {"model": weak["model"], "source": weak["source"],
                 "configured": weak["configured"]},
        "strong_roles": sorted(STRONG_ROLES),
        "weak_roles": sorted(WEAK_ROLES),
        "non_routed_roles": sorted(NON_ROUTED_ROLES),
        "env": {
            "strong": "QS_STRONG_MODEL",
            "weak": "QS_WEAK_MODEL",
            "legacy_strong": "QS_PLANNER_LLM_MODEL",
            "legacy_weak": "QS_WORKER_LLM_MODEL",
            "reviewer": "QS_REVIEWER_LLM_MODEL",
        },
    }
