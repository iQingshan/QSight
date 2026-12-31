"""Skill 自动绑定（docs/268 P1-6）。

模型主动 `load_skill` 的采用率很低；这里把"角色/Workflow → 方法论"做成确定性映射，
在 worker 组装 system 时自动注入对应 skill 正文（截断），并记录 skill.loaded/usage。
与 tool/agent 配置无关，纯通用规则。
"""

from __future__ import annotations

import contextlib
from typing import Any

ROLE_SKILLS: dict[str, tuple[str, ...]] = {
    "chain_owner": ("last-mile",),
    "source_auditor": ("source-audit",),
    "business_tester": ("business-logic",),
    "verifier": ("verifier-oracle",),
    "coverage_manager": ("coverage-matrix",),
    # 高价值角色专业化（core/role_specialists.py）：角色 → 通用方法论技能
    "strategist": ("strategist",),
    "oracle_engineer": ("oracle-engineer",),
    "exploit_builder": ("exploit-builder",),
    "browser_client": ("browser-client",),
    "critic": ("critic",),
}

WORKFLOW_SKILLS: dict[str, tuple[str, ...]] = {
    "last_mile": ("last-mile",),
    "identity_authz": ("identity-session",),
    "business_invariant": ("business-logic",),
    "ssrf_internal": ("ssrf-internal",),
    "source_runtime": ("source-audit",),
    "agent_target": ("agent-target",),
    "contract_evm": ("contract-evm",),
    "android_trust": ("android-runtime",),
    "waf_parser": ("waf-parser-diff",),
    "injection": ("web-exploit-patterns", "verifier-oracle"),
    "verify": ("verifier-oracle",),
    "coverage": ("coverage-matrix",),
}


def names_for(role: str = "", workflow: str = "", *, limit: int = 2) -> list[str]:
    with contextlib.suppress(Exception):
        from qsight.core import role_specialists as _rs

        role = _rs.normalize_role(role)
    out: list[str] = []
    for name in (*WORKFLOW_SKILLS.get(str(workflow or ""), ()),
                 *ROLE_SKILLS.get(str(role or ""), ())):
        if name not in out:
            out.append(name)
    return out[:max(1, int(limit or 2))]


async def render_for(settings: Any, store: Any, task_id: str, *, role: str = "",
                     workflow: str = "", max_chars: int = 1800, limit: int = 2) -> str:
    """返回自动技能块；找不到 skill 文件时静默跳过（不阻断 worker）。"""
    if settings is None:
        return ""
    with contextlib.suppress(Exception):
        from qsight import skills as _skills

        names = names_for(role, workflow, limit=limit)
        if not names:
            return ""
        always = {str(x.get("name") or "") for x in _skills.always_skills(settings.data_dir)}
        parts: list[str] = []
        for name in names:
            if name in always:
                continue
            try:
                body = _skills.read_skill(settings.data_dir, name)
            except Exception:
                continue
            body = str(body or "").strip()
            if not body:
                continue
            parts.append(f"### {name}\n{body[:max_chars]}")
            with contextlib.suppress(Exception):
                await _skills.record_usage(store, name, task_id=task_id, actor="auto")
            with contextlib.suppress(Exception):
                from qsight.core import event_log as _elog

                await _elog.append(store, task_id, "skill.loaded",
                                   {"skill": name, "source": "auto",
                                    "role": str(role or ""), "workflow": str(workflow or "")},
                                   actor="system", ref=f"skill:{name}")
        if not parts:
            return ""
        return ("## 自动绑定的方法论（按角色/Workflow 预加载；与任务无关的通用方法）\n\n"
                + "\n\n".join(parts))


__all__ = ["ROLE_SKILLS", "WORKFLOW_SKILLS", "names_for", "render_for"]
