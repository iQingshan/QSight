"""角色产物交接（role artifact handoff）：最小、强制、可观测。

背景（docs/343 P1-2 / docs/345 §6）：角色此前只是「提示词 + 工具子集 + 路由」，
worker 仍然可能在 source-first 后自己发 payload、在 oracle 不稳定后自己乱试，
角色之间**没有产物就不算交接**。本模块把下面这条最小流水线变成可校验的门禁：

    source_auditor  -> source_map
    oracle_engineer -> oracle_verdict
    exploit_builder -> exploit_chain
    verifier        -> verdict

强制点（两处，均不崩溃任务）：

1. **worker 收口**（:func:`enforce_worker_handoff`）：角色自评 ``done=true`` 时，
   必须能在 ``self_eval`` 里找到自己的最小产物；缺产物则把 ``done`` 降级为
   ``false``、写入 ``blocked_by`` / ``next_hint`` / ``role_handoff``，退回本角色补齐
   （活动日志 + 持久化 pending/rejection + 计数）。
2. **solver 下一步**（:func:`gate_next_action` / :func:`gate_solver_tick`）：在把
   下一步交给 oracle_engineer / exploit_builder / verifier 之前，检查上游产物是否
   已通过 worker 门禁落账；缺则拒绝该动作并**回退给最早缺产物的上游角色**
   （source_auditor 没有上游，可直接执行）。同一角色连续回退超过上限后放行并标记
   ``bypass``，避免黑盒任务被永久卡死。

产物来源（用现有 ``role_specialists`` 定义，不另造一套验收）：

* **最小产物**：``artifacts.<canonical>``（如 ``artifacts.source_map``）或顶层同名键；
  按本模块的最少字段/证据要求校验。
* **完整验收产物**：``artifacts`` 里同时给出 ``role_specialists.acceptance_artifacts(role)``
  的全部 id（source_inventory/dataflow/runtime_check 等），直接复用
  ``role_specialists.check_acceptance``。

所有判断只依赖角色名与产物结构，不写死任何目标、题号、域名或题型。
"""

from __future__ import annotations

import asyncio
import copy
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping

from qsight.core import role_specialists as _rs

SCHEMA_VERSION = 1
SETTING_KEY = "task.role_handoff.{task_id}"
ACTIVITY_ACCEPTED = "角色交接通过"
ACTIVITY_REJECTED = "角色交接被拒"
ACTIVITY_HANDOFF = "角色交接回退"
ACTIVITY_BYPASS = "角色交接回退达上限"

#: 文档规定的角色 → 产物主链（也是 solver 回退时的优先级顺序）。
CHAIN: tuple[str, ...] = ("source_auditor", "oracle_engineer", "exploit_builder", "verifier")
#: 下游角色 → 直接上游角色（没有上游的 source_auditor 不在此表）。
PREREQUISITES: dict[str, str] = {CHAIN[i]: CHAIN[i - 1] for i in range(1, len(CHAIN))}
DEFAULT_MAX_HANDOFF_BACK = 3
MAX_REJECTIONS = 24
MAX_ARTIFACTS = 16
MAX_STR = 1200
MAX_LIST = 20
MAX_EVIDENCE = 12
_EVIDENCE_KEYS: tuple[str, ...] = (
    "evidence_refs", "evidence", "proof_refs", "trace", "source_ref", "source_refs",
    "file_line", "request", "compared_to", "observed", "references", "refs",
)
_META_KEYS = frozenset({
    "done", "role", "summary", "evidence_refs", "blocked_by", "next_hint", "confidence",
    "criterion", "downgraded", "failure_kind", "self_reported", "role_handoff",
    "handoff_failure", "artifacts", "role_artifacts", "acceptance", "acceptance_artifacts",
    "refuted", "confirmed", "evidence",
})
_NON_ACTIONABLE_KINDS = frozenset({"wrapup", "none", "start_mainline", ""})

_LOCKS: dict[tuple[int, str], asyncio.Lock] = {}


# --------------------------------------------------------------------------- #
# 角色 → 最小产物规范
# --------------------------------------------------------------------------- #
@dataclass(frozen=True, slots=True)
class RoleArtifactSpec:
    """一个角色的最小交接产物；``acceptance`` 直接来自 role_specialists。"""

    role: str
    artifact: str
    title: str
    description: str
    required_fields: tuple[str, ...] = ()
    any_of_fields: tuple[str, ...] = ()
    evidence_fields: tuple[str, ...] = _EVIDENCE_KEYS
    next_hint: str = ""
    example: dict[str, Any] = field(default_factory=dict)


ROLE_ARTIFACT_SPECS: dict[str, RoleArtifactSpec] = {
    "source_auditor": RoleArtifactSpec(
        role="source_auditor",
        artifact="source_map",
        title="源码地图",
        description="源码/入口/sink/数据流与运行时验证的最小交接地图",
        any_of_fields=("entrypoints", "sinks", "files", "dataflow", "candidates", "root"),
        next_hint=(
            "提交最小产物 source_map（entrypoints/sinks/files/dataflow/candidates 至少一项非空，"
            "并附 evidence_refs 或 file_line/source_refs 证据），或提交 source_auditor 的完整验收产物 "
            "source_inventory+dataflow+runtime_check；格式：finish_intent(done=true, evidence=..., "
            "artifacts={'source_map': {'entrypoints': [...], 'sinks': [...], "
            "'files': [...], 'evidence_refs': ['src/file:line']}})。"
        ),
        example={
            "entrypoints": ["/api/export"],
            "sinks": ["os.system / template render"],
            "files": ["app/export.py"],
            "dataflow": "request.param -> unvalidated -> sink",
            "evidence_refs": ["src/app/export.py:42"],
        },
    ),
    "oracle_engineer": RoleArtifactSpec(
        role="oracle_engineer",
        artifact="oracle_verdict",
        title="Oracle 判定",
        description="正/负对照、trace 与稳定性结论（可复现的盲信号判定）",
        required_fields=("positive", "negative"),
        any_of_fields=("trace", "stable", "observations", "oracle_design", "calibration", "extraction"),
        next_hint=(
            "提交最小产物 oracle_verdict（positive/negative 必填，附 trace 或 evidence_refs；"
            "stable 标明稳定性），或提交 oracle_engineer 的完整验收产物 "
            "oracle_design+calibration+extraction；格式：finish_intent(done=true, evidence=..., "
            "artifacts={'oracle_verdict': {'positive': '...', 'negative': '...', "
            "'trace': ['traffic#1'], 'stable': true}})。"
        ),
        example={
            "positive": "condition true → status 200 / body length 1342",
            "negative": "condition false → status 200 / body length 1281 (baseline)",
            "trace": ["probe#1", "probe#2"],
            "stable": True,
            "evidence_refs": ["traffic#1"],
        },
    ),
    "exploit_builder": RoleArtifactSpec(
        role="exploit_builder",
        artifact="exploit_chain",
        title="最小利用链",
        description="目标、状态转移与可回指证据组成的最小利用链",
        required_fields=("target",),
        any_of_fields=("proof_refs", "proof", "chain", "state_before", "state_after", "steps"),
        next_hint=(
            "提交最小产物 exploit_chain（target + proof_refs 必填，建议带 state_before/state_after），"
            "或提交 exploit_builder 的完整验收产物 exploit_plan+execution_trace+impact_proof；"
            "格式：finish_intent(done=true, evidence=..., artifacts={'exploit_chain': "
            "{'target': '...', 'state_before': '...', 'state_after': '...', "
            "'proof_refs': ['traffic#2']}})。"
        ),
        example={
            "target": "读取他人订单数据 / 取得目标物",
            "state_before": "anonymous",
            "state_after": "authenticated as victim / data returned",
            "proof_refs": ["traffic#2", "finding#3"],
            "oracle": "response contains victim data",
        },
    ),
    "verifier": RoleArtifactSpec(
        role="verifier",
        artifact="verdict",
        title="验证结论",
        description="独立复核后的分级结论与处置",
        required_fields=("level",),
        any_of_fields=("disposition", "impact_type", "verdict", "confidence", "limitations",
                       "evidence_refs", "evidence", "compared_to", "observed"),
        next_hint=(
            "提交最小产物 verdict（level 必填，附 disposition/impact_type/evidence_refs），"
            "或提交 verifier 的完整验收产物 claim_under_test+replay+verdict；"
            "格式：finish_intent(done=true, evidence=..., artifacts={'verdict': "
            "{'level': 'impact-proven', 'impact_type': '...', 'disposition': 'keep', "
            "'evidence_refs': ['traffic#3']}})。"
        ),
        example={
            "level": "impact-proven",
            "impact_type": "cross-tenant read",
            "disposition": "keep",
            "confidence": 0.9,
            "limitations": "single identity pair",
            "evidence_refs": ["traffic#3"],
        },
    ),
}
#: 被强制要求交付产物的角色（稳定顺序）。
GATED_ROLES: tuple[str, ...] = tuple(ROLE_ARTIFACT_SPECS)


# --------------------------------------------------------------------------- #
# 基础工具
# --------------------------------------------------------------------------- #
def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _clip(value: Any, limit: int = 400) -> str:
    text = " ".join(str(value or "").split())
    if limit <= 0:
        return ""
    return text[:limit] if len(text) > limit else text


def _as_int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool) or value is None:
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _norm(role: Any) -> str:
    try:
        return _rs.normalize_role(str(role or ""))
    except Exception:                                          # noqa: BLE001
        return str(role or "").strip().lower()


def state_key(task_id: Any) -> str:
    return SETTING_KEY.format(task_id=str(task_id or "").strip())


def _lock_for(store: Any, tid: str) -> asyncio.Lock:
    key = (id(store) if store is not None else 0, tid)
    lock = _LOCKS.get(key)
    if lock is None:
        lock = asyncio.Lock()
        _LOCKS[key] = lock
    return lock


async def _maybe_await(value: Any) -> Any:
    import inspect

    if inspect.isawaitable(value):
        return await value
    return value


def role_spec(role: Any) -> RoleArtifactSpec | None:
    """返回角色的最小产物规范；非门禁角色（strategist/worker/…）返回 ``None``。"""
    return ROLE_ARTIFACT_SPECS.get(_norm(role))


def canonical_artifact(role: Any) -> str:
    spec = role_spec(role)
    return spec.artifact if spec else ""


def acceptance_ids(role: Any) -> tuple[str, ...]:
    """现有 role_specialists 验收产物 id（数据源唯一：role_specialists.ROLES）。"""
    norm = _norm(role)
    try:
        return tuple(a.id for a in _rs.acceptance_artifacts(norm))
    except Exception:                                          # noqa: BLE001
        return ()


def artifact_example(role: Any) -> dict[str, Any]:
    spec = role_spec(role)
    return copy.deepcopy(spec.example) if spec else {}


def _is_substantive(value: Any) -> bool:
    """是否算「真的给了内容」：空串/空容器/None 不算；False/0 这类布尔/数值算。"""
    if value is None:
        return False
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, Mapping):
        return any(_is_substantive(v) for v in value.values())
    if isinstance(value, (list, tuple, set, frozenset)):
        return any(_is_substantive(v) for v in value)
    if isinstance(value, (bool, int, float)):
        return True
    return bool(str(value).strip())


def _iter_strings(value: Any, *, limit: int = 8) -> list[str]:
    out: list[str] = []
    if isinstance(value, str):
        v = value.strip()
        if v:
            out.append(v[:200])
    elif isinstance(value, Mapping):
        for v in value.values():
            for s in _iter_strings(v, limit=limit):
                out.append(s)
                if len(out) >= limit:
                    return out
    elif isinstance(value, (list, tuple, set, frozenset)):
        for v in value:
            for s in _iter_strings(v, limit=limit):
                out.append(s)
                if len(out) >= limit:
                    return out
    elif value is not None and not isinstance(value, bool):
        s = str(value).strip()
        if s:
            out.append(s[:200])
    return out[:limit]


def _bound(value: Any, *, depth: int = 0, max_depth: int = 6) -> Any:
    """把产物裁剪成可安全存进 settings 的有界副本（保留结构，截断长文本/长列表）。"""
    if depth > max_depth:
        return "…"
    if isinstance(value, str):
        return value[:MAX_STR]
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for i, (k, v) in enumerate(value.items()):
            if i >= 40:
                break
            out[str(k)[:80]] = _bound(v, depth=depth + 1, max_depth=max_depth)
        return out
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_bound(v, depth=depth + 1, max_depth=max_depth)
                for v in list(value)[:MAX_LIST]]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return str(value)[:MAX_STR]


def _evidence_refs(value: Any, *, limit: int = MAX_EVIDENCE) -> list[str]:
    """从产物/验收 bundle 中收集可回指的证据引用（去重、有界）。

    顶层有证据字段就直接取；否则递归进 bundle 里的每件验收产物（每件都带
    ``evidence_refs``），因此完整验收产物与最小产物的证据都能被带出来。
    """
    refs: list[str] = []

    def add(item: Any) -> None:
        for s in _iter_strings(item, limit=6):
            if s not in refs:
                refs.append(s)
            if len(refs) >= limit:
                return

    def walk(node: Any, depth: int = 0) -> None:
        if len(refs) >= limit or depth > 5:
            return
        if isinstance(node, Mapping):
            found = False
            for key in _EVIDENCE_KEYS:
                if key in node and _is_substantive(node.get(key)):
                    found = True
                    add(node.get(key))
                    if len(refs) >= limit:
                        return
            if not found:
                for child in node.values():
                    if isinstance(child, (Mapping, list, tuple)):
                        walk(child, depth + 1)
                    elif isinstance(child, str) and depth == 0:
                        # 标量字段本身不当作证据引用；避免把结论/描述误算成证据。
                        continue
        elif isinstance(node, (list, tuple)):
            for child in node:
                walk(child, depth + 1)

    walk(value)
    return refs[:limit]


def extract_artifacts(data: Any) -> dict[str, Any]:
    """把 ``self_eval`` / 结果里的产物展开成 ``{artifact_id: payload}``。

    支持：顶层同名键、``data["artifacts"]``（以及 ``role_artifacts`` / ``acceptance`` /
    ``acceptance_artifacts``）下的映射，或 ``[{"id": ..., ...}]`` 形式的列表。
    嵌套来源覆盖顶层同名键。
    """
    out: dict[str, Any] = {}
    if not isinstance(data, Mapping):
        return out
    for key, value in data.items():
        out[str(key)] = value
    for box_key in ("artifacts", "role_artifacts", "acceptance", "acceptance_artifacts"):
        nested = data.get(box_key)
        if isinstance(nested, Mapping):
            for key, value in nested.items():
                out[str(key)] = value
        elif isinstance(nested, (list, tuple)):
            for item in nested:
                if not isinstance(item, Mapping):
                    continue
                aid = item.get("id") or item.get("artifact") or item.get("key") or item.get("name")
                if aid:
                    out[str(aid)] = dict(item)
    return out


# --------------------------------------------------------------------------- #
# 纯校验（不碰 store，测试/预览/门禁共用）
# --------------------------------------------------------------------------- #
def _canonical_errors(spec: RoleArtifactSpec, payload: Any) -> list[str]:
    art = spec.artifact
    if not isinstance(payload, Mapping):
        return [f"{art}: 需要 object，实际 {type(payload).__name__}"]
    if not payload:
        return [f"{art}: 不能为空 object"]
    errors: list[str] = []
    for name in spec.required_fields:
        if name not in payload or not _is_substantive(payload.get(name)):
            errors.append(f"{art}.{name}: 必填且不能为空")
    if spec.any_of_fields and not any(
            name in payload and _is_substantive(payload.get(name)) for name in spec.any_of_fields):
        errors.append(f"{art}: 至少需要 {'/'.join(spec.any_of_fields)} 之一且非空")
    if spec.evidence_fields and not any(
            name in payload and _is_substantive(payload.get(name)) for name in spec.evidence_fields):
        errors.append(f"{art}: 缺少证据引用（{'/'.join(spec.evidence_fields)} 之一非空）")
    return errors


def _bundle(role: str, artifacts: Mapping[str, Any]) -> tuple[dict[str, Any], list[str]]:
    ids = list(acceptance_ids(role))
    bundle = {aid: artifacts[aid] for aid in ids if aid in artifacts}
    missing = [aid for aid in ids if aid not in artifacts]
    return bundle, missing


def _empty_decision(role: str = "") -> dict[str, Any]:
    return {
        "gated": False, "role": role, "artifact": "", "ok": True, "present": False,
        "via": "", "missing": [], "errors": [], "missing_acceptance": [],
        "acceptance_ids": [], "next_hint": "", "evidence_refs": [],
        "artifact_data": None, "required_artifact": "", "retry_role": "",
        "handoff_back_to": "",
    }


def check_role_result(role: Any, data: Any) -> dict[str, Any]:
    """校验一个角色结果是否带齐了它的最小交接产物（纯函数，不抛错）。

    返回 dict：``gated`` / ``ok`` / ``present`` / ``via``（canonical|acceptance）/
    ``missing`` / ``errors`` / ``missing_acceptance`` / ``next_hint`` /
    ``evidence_refs`` / ``artifact_data`` / ``required_artifact`` / ``retry_role``。
    """
    norm = _norm(role)
    spec = ROLE_ARTIFACT_SPECS.get(norm)
    if spec is None:
        return _empty_decision(norm)
    out = _empty_decision(norm)
    out.update({
        "gated": True, "artifact": spec.artifact,
        "required_artifact": spec.artifact, "retry_role": norm,
        "acceptance_ids": list(acceptance_ids(norm)),
    })
    artifacts = extract_artifacts(data)
    acc_ids = list(acceptance_ids(norm))
    canon_present = spec.artifact in artifacts
    canon_payload = artifacts.get(spec.artifact)
    canon_errors: list[str] = []
    if canon_present:
        canon_errors = _canonical_errors(spec, canon_payload)
    canon_ok = canon_present and not canon_errors

    bundle, missing_acc = _bundle(norm, artifacts)
    bundle_errors: list[str] = []
    bundle_ok = False
    if bundle:
        try:
            gaps = _rs.check_acceptance(norm, bundle)
            bundle_errors = [str(g) for g in (gaps or [])]
        except Exception as exc:                              # noqa: BLE001
            bundle_errors = [f"验收校验异常: {type(exc).__name__}: {exc}"]
        bundle_ok = not bundle_errors and not missing_acc

    out["present"] = bool(canon_present or bundle)
    if canon_ok:
        out.update({"ok": True, "via": "canonical", "artifact_data": _bound(canon_payload),
                    "evidence_refs": _evidence_refs(canon_payload)})
        return out
    if bundle_ok:
        out.update({"ok": True, "via": "acceptance", "artifact_data": _bound(bundle),
                    "evidence_refs": _evidence_refs(bundle)})
        return out

    # 未通过：给出尽量可执行的缺口说明。
    missing: list[str] = [spec.artifact]
    errors: list[str] = []
    if canon_present:
        errors.extend(canon_errors)
    elif not bundle:
        errors.append(
            f"{spec.artifact}: 未提交（需要 artifacts.{spec.artifact}，或完整验收产物 "
            f"{'/'.join(acc_ids)}）")
    if bundle:
        # 完整验收产物也差（check_acceptance 的 gaps 已包含缺的 id / 字段 / evidence_refs）。
        for gap in bundle_errors:
            if gap not in errors:
                errors.append(gap)
        for aid in missing_acc:
            if aid not in missing:
                missing.append(aid)
    elif not canon_present:
        for aid in acc_ids:
            if aid not in missing:
                missing.append(aid)
    elif not canon_ok:
        # 最小产物存在但字段不全：若完整验收也没给，列出缺的验收 id 作为替代路径。
        for aid in missing_acc:
            if aid not in missing:
                missing.append(aid)
    hint = spec.next_hint
    if errors:
        hint = f"{hint} 当前缺口：{'；'.join(errors[:3])}"
    out.update({
        "ok": False, "via": "", "missing": missing, "errors": errors[:8],
        "missing_acceptance": list(missing_acc), "next_hint": _clip(hint, 700),
        "artifact_data": _bound(canon_payload) if canon_present else (
            _bound(bundle) if bundle else None),
        "evidence_refs": _evidence_refs(canon_payload) if canon_present else _evidence_refs(bundle),
    })
    return out


# --------------------------------------------------------------------------- #
# 持久化状态（settings 表：task.role_handoff.<task_id>）
# --------------------------------------------------------------------------- #
def _empty_state(task_id: str = "") -> dict[str, Any]:
    return {
        "version": SCHEMA_VERSION,
        "task_id": str(task_id or ""),
        "artifacts": {},
        "pending": {},
        "rejections": [],
        "handoff_backs": {},
        "counters": {"accepted": 0, "rejected": 0, "blocked": 0, "handoff_back": 0,
                     "bypass": 0},
        "updated_at": "",
    }


def _coerce_state(raw: Any, task_id: str = "") -> dict[str, Any]:
    out = _empty_state(task_id)
    if not isinstance(raw, Mapping):
        return out
    for key in ("artifacts", "pending", "handoff_backs"):
        if isinstance(raw.get(key), Mapping):
            out[key] = copy.deepcopy(dict(raw[key]))
    if isinstance(raw.get("rejections"), list):
        out["rejections"] = [dict(x) for x in raw["rejections"][:MAX_REJECTIONS]
                             if isinstance(x, Mapping)]
    if isinstance(raw.get("counters"), Mapping):
        for key in out["counters"]:
            out["counters"][key] = max(0, _as_int(raw["counters"].get(key), 0))
    out["updated_at"] = str(raw.get("updated_at") or "")
    return out


async def _read_db_state(store: Any, tid: str) -> dict[str, Any] | None:
    if store is None or not tid:
        return None
    getter = getattr(store, "get_setting", None)
    if getter is None:
        return None
    try:
        raw = await _maybe_await(getter(state_key(tid), None))
    except Exception:                                          # noqa: BLE001
        return None
    if not isinstance(raw, Mapping):
        return None
    return _coerce_state(raw, tid)


async def _write_db_state(store: Any, tid: str, state: Mapping[str, Any]) -> bool:
    if store is None or not tid:
        return False
    setter = getattr(store, "set_setting", None)
    if setter is None:
        return False
    try:
        await _maybe_await(setter(state_key(tid), dict(state)))
        return True
    except Exception:                                          # noqa: BLE001
        return False


async def load_state(store: Any, task_id: Any) -> dict[str, Any]:
    """读取某任务的角色产物/交接状态；读不到返回空状态（从不抛错）。"""
    tid = str(task_id or "").strip()
    db = await _read_db_state(store, tid)
    return db if db is not None else _empty_state(tid)


async def reset_state(store: Any, task_id: Any) -> None:
    """清空某任务的角色交接状态（测试/维护；失败不抛）。"""
    tid = str(task_id or "").strip()
    async with _lock_for(store, tid):
        await _write_db_state(store, tid, _empty_state(tid))


async def _log_activity(store: Any, tid: str, title: str, body: str, *,
                        intent_id: int = 0, kind: str = "system",
                        actor: str = "system") -> None:
    if store is None or not tid:
        return
    adder = getattr(store, "add_activity", None)
    if adder is None:
        return
    try:
        await _maybe_await(adder(tid, int(intent_id or 0), 0, actor, title,
                                 _clip(body, 1000), kind=kind))
    except Exception:                                          # noqa: BLE001
        pass


def _artifact_ok(record: Any) -> bool:
    if not isinstance(record, Mapping):
        return False
    art = str(record.get("artifact") or "")
    return bool(art) and bool(record.get("artifact_data"))


def _artifact_record(spec: RoleArtifactSpec, decision: Mapping[str, Any], *,
                     intent_id: int = 0) -> dict[str, Any]:
    payload = decision.get("artifact_data")
    keys: list[str] = []
    if isinstance(payload, Mapping):
        keys = sorted(str(k) for k in payload.keys())[:40]
    return {
        "role": spec.role,
        "artifact": spec.artifact,
        "via": str(decision.get("via") or ""),
        "keys": keys,
        "artifact_data": copy.deepcopy(payload),
        "evidence_refs": list(decision.get("evidence_refs") or [])[:MAX_EVIDENCE],
        "intent_id": int(intent_id or 0),
        "at": _now(),
    }


def _store_handoff_record(decision: Mapping[str, Any], *, intent_id: int = 0,
                          state: str = "accepted") -> dict[str, Any]:
    out = {
        "accepted": state == "accepted",
        "status": state,
        "role": str(decision.get("role") or ""),
        "artifact": str(decision.get("artifact") or ""),
        "required_artifact": str(decision.get("required_artifact") or ""),
        "via": str(decision.get("via") or ""),
        "missing": list(decision.get("missing") or []),
        "errors": list(decision.get("errors") or [])[:6],
        "next_hint": _clip(decision.get("next_hint"), 500),
        "intent_id": int(intent_id or 0),
        "at": _now(),
    }
    if state == "rejected":
        out["retry_role"] = str(decision.get("retry_role") or decision.get("role") or "")
        out["handoff_back"] = {
            "to": out["retry_role"], "required_artifact": out["required_artifact"],
            "missing": out["missing"], "next_hint": out["next_hint"],
        }
    elif state == "accepted":
        out["evidence_refs"] = list(decision.get("evidence_refs") or [])[:MAX_EVIDENCE]
    return out


# --------------------------------------------------------------------------- #
# worker 收口门禁
# --------------------------------------------------------------------------- #
async def enforce_worker_handoff(
    store: Any,
    task_id: Any,
    role: Any,
    self_eval: Any,
    *,
    intent_id: int = 0,
    writes: Mapping[str, Any] | None = None,
    activity: bool = True,
) -> dict[str, Any]:
    """worker 收口时的角色产物门禁（``settle`` 调用；从不抛错）。

    * 非门禁角色 / ``done=false``：放行（未完成允许带 ``blocked_by`` 交回）。
    * 门禁角色且 ``done=true``：必须交付自己的最小产物；缺则把 ``self_eval.done``
      降级为 ``False``、写 ``blocked_by`` / ``next_hint`` / ``role_handoff``，
      并把拒绝与回退（重新交给本角色补齐）持久化 + 写活动 + 计数。
    * 通过时把产物落账到 ``task.role_handoff.<task_id>``，供 solver 下游门禁读取。

    返回 dict：``gated`` / ``role`` / ``artifact`` / ``accepted`` / ``status``
    （``accepted|rejected|blocked|not_required|error``）/ ``self_eval``（应写回
    worker 的自评副本）/ ``missing`` / ``errors`` / ``next_hint`` /
    ``retry_role`` / ``handoff_back_to`` / ``required_artifact`` / ``artifact_record``。
    """
    tid = str(task_id or "").strip()
    norm = _norm(role)
    spec = ROLE_ARTIFACT_SPECS.get(norm)
    data: dict[str, Any] = dict(self_eval) if isinstance(self_eval, Mapping) else {}
    iid = _as_int(intent_id, 0)
    if spec is None:
        return {
            "gated": False, "role": norm, "artifact": "", "accepted": True,
            "status": "not_required", "self_eval": data, "missing": [], "errors": [],
            "next_hint": "", "retry_role": "", "handoff_back_to": "",
            "required_artifact": "", "artifact_record": None,
        }
    try:
        return await _enforce_worker_gated(
            store, tid, spec, data, iid=iid, writes=writes, activity=activity)
    except Exception as exc:                                   # noqa: BLE001
        # 门禁自身异常不能让 worker 崩溃：按未通过处理并显式标出 error。
        fallback = dict(data)
        fallback["done"] = False
        fallback["downgraded"] = True
        fallback["blocked_by"] = _clip(
            f"角色交接门禁内部错误（{type(exc).__name__}: {exc}）；本角色 {spec.role} "
            f"需提交 {spec.artifact}", 400)
        fallback["next_hint"] = _clip(spec.next_hint, 400)
        fallback["role_handoff"] = {
            "accepted": False, "status": "error", "role": spec.role,
            "artifact": spec.artifact, "required_artifact": spec.artifact,
            "retry_role": spec.role, "handoff_back_to": spec.role,
            "intent_id": iid, "at": _now(),
            "errors": [f"{type(exc).__name__}: {exc}"[:200]],
        }
        return {
            "gated": True, "role": spec.role, "artifact": spec.artifact,
            "accepted": False, "status": "error", "self_eval": fallback,
            "missing": [spec.artifact], "errors": [f"{type(exc).__name__}: {exc}"[:200]],
            "next_hint": _clip(spec.next_hint, 400), "retry_role": spec.role,
            "handoff_back_to": spec.role, "required_artifact": spec.artifact,
            "artifact_record": None,
        }


async def _enforce_worker_gated(
    store: Any,
    tid: str,
    spec: RoleArtifactSpec,
    data: dict[str, Any],
    *,
    iid: int = 0,
    writes: Mapping[str, Any] | None = None,
    activity: bool = True,
) -> dict[str, Any]:
    now = _now()
    done = bool(data.get("done"))
    base = {
        "gated": True, "role": spec.role, "artifact": spec.artifact,
        "required_artifact": spec.artifact, "retry_role": spec.role,
        "handoff_back_to": spec.role, "artifact_record": None,
    }
    if not done:
        # 未完成是合法交回：不要求产物；只把「受阻」计数留痕，便于区分 blocked 与 rejected。
        try:
            async with _lock_for(store, tid):
                state = await _read_db_state(store, tid) or _empty_state(tid)
                state["counters"]["blocked"] = _as_int(state["counters"].get("blocked"), 0) + 1
                state["updated_at"] = now
                await _write_db_state(store, tid, state)
        except Exception:                                      # noqa: BLE001
            pass
        se = dict(data)
        se["role_handoff"] = {
            "accepted": True, "status": "blocked", "role": spec.role,
            "artifact": spec.artifact, "intent_id": iid, "at": now,
        }
        return {**base, "accepted": True, "status": "blocked", "self_eval": se,
                "missing": [], "errors": [], "next_hint": ""}

    decision = check_role_result(spec.role, data)
    if decision.get("ok"):
        record = _artifact_record(spec, decision, intent_id=iid)
        se = dict(data)
        se["role_handoff"] = _store_handoff_record(decision, intent_id=iid, state="accepted")
        se["role_artifact"] = spec.artifact
        persisted = False
        try:
            async with _lock_for(store, tid):
                state = await _read_db_state(store, tid) or _empty_state(tid)
                state["artifacts"][spec.role] = record
                state["pending"].pop(spec.role, None)
                state["handoff_backs"].pop(spec.role, None)
                state["counters"]["accepted"] = _as_int(
                    state["counters"].get("accepted"), 0) + 1
                state["updated_at"] = now
                persisted = await _write_db_state(store, tid, state)
        except Exception:                                      # noqa: BLE001
            persisted = False
        if activity:
            refs = "、".join((record.get("evidence_refs") or [])[:3]) or "（未列引用）"
            await _log_activity(
                store, tid, f"{ACTIVITY_ACCEPTED}：{spec.role} → {spec.artifact}",
                f"intent #{iid} 提交 {decision.get('via')} 产物，字段 {record.get('keys')}；"
                f"证据：{refs}；已写入角色产物账本"
                + ("" if persisted else "（持久化失败，仅内存/本次放行）"),
                intent_id=iid)
        return {**base, "accepted": True, "status": "accepted", "self_eval": se,
                "missing": [], "errors": [], "next_hint": "",
                "via": decision.get("via"), "artifact_record": record,
                "evidence_refs": list(decision.get("evidence_refs") or []),
                "persisted": persisted}

    # 缺产物：拒绝 done=true，退回本角色补齐；保留原自评里的证据与上下文。
    rec = _store_handoff_record(decision, intent_id=iid, state="rejected")
    se = dict(data)
    se["done"] = False
    se["downgraded"] = True
    se["blocked_by"] = _clip(
        f"缺少角色验收产物 {spec.artifact}（{spec.role} 交接未通过）："
        + "；".join((decision.get("errors") or [])[:2]), 400)
    se["next_hint"] = _clip(decision.get("next_hint"), 400)
    if not str(se.get("failure_kind") or "").strip():
        # 缺前置产物不是「方向死」，用 premise（前置不成立）而不是 direction。
        se["failure_kind"] = "premise"
    se["handoff_failure"] = True
    se["role_handoff"] = rec
    persisted = False
    try:
        async with _lock_for(store, tid):
            state = await _read_db_state(store, tid) or _empty_state(tid)
            prev = state["pending"].get(spec.role)
            count = _as_int((prev or {}).get("count"), 0) + 1 if isinstance(prev, Mapping) else 1
            state["pending"][spec.role] = {
                "role": spec.role, "artifact": spec.artifact,
                "required_artifact": spec.artifact, "handoff_back_to": spec.role,
                "retry_role": spec.role, "missing": list(decision.get("missing") or []),
                "errors": list(decision.get("errors") or [])[:4],
                "next_hint": _clip(decision.get("next_hint"), 500),
                "intent_id": iid, "at": now, "count": count,
            }
            state["rejections"] = ([*state.get("rejections", []), {
                "role": spec.role, "artifact": spec.artifact, "intent_id": iid,
                "missing": list(decision.get("missing") or []),
                "errors": list(decision.get("errors") or [])[:4], "at": now,
                "writes": dict(writes or {}) if isinstance(writes, Mapping) else {},
            }])[-MAX_REJECTIONS:]
            state["counters"]["rejected"] = _as_int(
                state["counters"].get("rejected"), 0) + 1
            state["updated_at"] = now
            persisted = await _write_db_state(store, tid, state)
    except Exception:                                          # noqa: BLE001
        persisted = False
    if activity:
        await _log_activity(
            store, tid, f"{ACTIVITY_REJECTED}：{spec.role} 缺 {spec.artifact}",
            f"intent #{iid} 声称 done=true，但" + "；".join((decision.get("errors") or [])[:3])
            + f"｜已退回 {spec.role} 补齐 {spec.artifact}；下一步：{_clip(decision.get('next_hint'), 300)}",
            intent_id=iid)
    return {**base, "accepted": False, "status": "rejected", "self_eval": se,
            "missing": list(decision.get("missing") or []),
            "errors": list(decision.get("errors") or []),
            "next_hint": _clip(decision.get("next_hint"), 500),
            "via": "", "persisted": persisted}


async def record_artifact(
    store: Any,
    task_id: Any,
    role: Any,
    artifact_data: Any = None,
    *,
    data: Any = None,
    intent_id: int = 0,
    activity: bool = True,
) -> dict[str, Any]:
    """手动/回填一个角色产物：等价于该角色 ``done=true`` 且提交了该产物。

    ``artifact_data`` 直接作为 ``artifacts.<canonical>``；也可传 ``data``（完整
    ``self_eval`` 形状，支持完整验收 bundle）。未通过校验时不会落账。
    """
    spec = role_spec(role)
    if spec is None:
        return {
            "gated": False, "role": _norm(role), "artifact": "", "accepted": False,
            "status": "not_required", "self_eval": {}, "missing": [], "errors": [],
            "next_hint": "", "retry_role": "", "handoff_back_to": "",
            "required_artifact": "", "artifact_record": None,
        }
    base: dict[str, Any] = dict(data) if isinstance(data, Mapping) else {}
    if artifact_data is not None:
        box = base.get("artifacts")
        box = dict(box) if isinstance(box, Mapping) else {}
        box[spec.artifact] = artifact_data
        base["artifacts"] = box
    base.setdefault("done", True)
    base["done"] = True
    return await enforce_worker_handoff(
        store, task_id, spec.role, base, intent_id=intent_id, activity=activity)


# --------------------------------------------------------------------------- #
# solver / planner 下一步门禁
# --------------------------------------------------------------------------- #
def resolve_action_role(action: Any, *, owner_role: Any = "", infer: bool = True) -> str:
    """解析一个 NextAction 的目标角色：显式字段优先，其次通用角色推断。"""
    if not isinstance(action, Mapping):
        action = {}
    explicit = owner_role
    if not explicit:
        intent = action.get("intent") if isinstance(action.get("intent"), Mapping) else {}
        explicit = (action.get("owner_role") or action.get("role") or action.get("specialist")
                    or intent.get("role") or intent.get("owner_role") or "")
    norm = _norm(explicit)
    if norm:
        return norm if norm in ROLE_ARTIFACT_SPECS else ""
    if not infer:
        return ""
    intent = action.get("intent") if isinstance(action.get("intent"), Mapping) else {}
    text = " ".join(str(x or "") for x in (
        action.get("action"), action.get("summary"), action.get("technique"),
        intent.get("summary"), intent.get("technique"),
        action.get("goal"), action.get("hypothesis")))
    text = text.strip()[:1200]
    if not text:
        return ""
    try:
        role = _rs.select_role(text)
    except Exception:                                          # noqa: BLE001
        return ""
    return role if role in ROLE_ARTIFACT_SPECS else ""


def _missing_upstream(role: str, artifacts: Mapping[str, Any]) -> list[str]:
    """返回 ``role`` 之前缺失上游产物的角色（按链条从早到晚）。"""
    if role not in CHAIN:
        return []
    out: list[str] = []
    for pre in CHAIN[:CHAIN.index(role)]:
        rec = artifacts.get(pre)
        if not _artifact_ok(rec) or str(rec.get("artifact") or "") != canonical_artifact(pre):
            out.append(pre)
    return out


def _handoff_action_text(hb_role: str, required_artifact: str, *, original: str = "",
                         next_hint: str = "") -> str:
    spec = role_spec(hb_role)
    label = spec.title if spec else hb_role
    base = (f"【角色交接回退】先交给 {hb_role}（{label}）产出 {required_artifact}，"
            f"再继续原动作")
    if original:
        base += f"：{_clip(original, 180)}"
    return _clip(base, 380)


async def gate_next_action(
    store: Any,
    task_id: Any,
    action: Any,
    *,
    owner_role: Any = "",
    infer: bool = True,
    max_handoff_back: int = DEFAULT_MAX_HANDOFF_BACK,
    artifacts: Mapping[str, Any] | None = None,
    activity: bool = True,
) -> dict[str, Any]:
    """检查一个 NextAction 的目标角色是否满足上游产物交接（从不抛错）。

    * 目标角色不是四个门禁角色（或显式指定了非门禁角色）→ ``gated=False, allowed=True``。
    * 目标角色是 ``source_auditor`` → 无上游，直接放行。
    * 目标角色是 ``oracle_engineer`` / ``exploit_builder`` / ``verifier`` → 上游产物
      必须已通过 worker 门禁落账；缺则 ``allowed=False, status='handoff_back'``，
      ``handoff_back_to`` 指向**最早缺产物**的上游角色（如缺 source_map 就回退
      source_auditor，而不是 oracle_engineer）。
    * 同一目标角色回退次数达到 ``max_handoff_back`` 后放行并标 ``status='bypass'``，
      防止黑盒任务被永久卡死。
    """
    tid = str(task_id or "").strip()
    role = resolve_action_role(action, owner_role=owner_role, infer=infer)
    base: dict[str, Any] = {
        "gated": False, "role": role, "artifact": canonical_artifact(role),
        "allowed": True, "status": "not_required", "reason": "",
        "handoff_back_to": "", "required_artifact": "", "missing": [],
        "errors": [], "next_hint": "", "upstream": [], "upstream_ready": [],
        "count": 0, "max_handoff_back": int(max_handoff_back or 0),
        "pending": None,
    }
    if not role:
        return base
    spec = ROLE_ARTIFACT_SPECS[role]
    base["gated"] = True
    base["artifact"] = spec.artifact
    base["upstream"] = list(CHAIN[:CHAIN.index(role)]) if role in CHAIN else []
    try:
        if artifacts is None:
            state = await _read_db_state(store, tid) or _empty_state(tid)
        else:
            state = _empty_state(tid)
            state["artifacts"] = copy.deepcopy(dict(artifacts))
    except Exception:                                          # noqa: BLE001
        state = _empty_state(tid)
    arts = state.get("artifacts") if isinstance(state.get("artifacts"), Mapping) else {}
    missing_roles = _missing_upstream(role, arts)
    missing_artifacts = [canonical_artifact(r) for r in missing_roles]
    base["upstream_ready"] = [r for r in base["upstream"] if r not in missing_roles]
    base["missing"] = missing_artifacts

    if not missing_roles:
        # 已满足：清掉该角色的回退计数（产物到位，不再计连续回退）。
        try:
            if artifacts is None and role in (state.get("handoff_backs") or {}):
                async with _lock_for(store, tid):
                    fresh = await _read_db_state(store, tid) or _empty_state(tid)
                    if fresh["handoff_backs"].pop(role, None) is not None:
                        fresh["updated_at"] = _now()
                        await _write_db_state(store, tid, fresh)
        except Exception:                                      # noqa: BLE001
            pass
        base.update({"allowed": True, "status": "allowed",
                     "reason": "upstream_artifacts_ready" if role in CHAIN and CHAIN.index(role) > 0
                     else "no_upstream_required"})
        return base

    hb_role = missing_roles[0]
    hb_spec = ROLE_ARTIFACT_SPECS[hb_role]
    pending = None
    try:
        async with _lock_for(store, tid):
            state = await _read_db_state(store, tid) or _empty_state(tid)
            counts = state.get("handoff_backs")
            counts = dict(counts) if isinstance(counts, Mapping) else {}
            count = _as_int(counts.get(role), 0)
            max_hb = max(0, int(max_handoff_back or 0))
            if count >= max_hb:
                # 连续回退达到上限：放行并标 bypass；计数再 +1 只用于审计/只记一次活动。
                counts[role] = count + 1
                state["handoff_backs"] = counts
                state["counters"]["bypass"] = _as_int(state["counters"].get("bypass"), 0) + 1
                state["updated_at"] = _now()
                await _write_db_state(store, tid, state)
                base.update({
                    "allowed": True, "status": "bypass", "reason": "max_handoff_back",
                    "handoff_back_to": hb_role, "required_artifact": hb_spec.artifact,
                    "next_hint": _clip(hb_spec.next_hint, 500), "count": count + 1,
                    "missing": missing_artifacts,
                })
                if activity and count == max_hb:
                    await _log_activity(
                        store, tid, f"{ACTIVITY_BYPASS}：{role}",
                        f"目标 {role} 的上游产物 {missing_artifacts} 连续回退 {count} 次仍未补齐；"
                        f"按上限 {max_hb} 放行本次动作（bypass），但交接缺口仍记录在案。",
                        kind="planner", actor="solver")
                return base
            count += 1
            counts[role] = count
            state["handoff_backs"] = counts
            pending = {
                "role": role, "artifact": spec.artifact,
                "handoff_back_to": hb_role, "required_artifact": hb_spec.artifact,
                "missing": missing_artifacts, "next_hint": _clip(hb_spec.next_hint, 500),
                "from_action": _clip(
                    (action or {}).get("action") if isinstance(action, Mapping) else "", 180),
                "count": count, "at": _now(),
            }
            state["pending"][role] = pending
            state["counters"]["handoff_back"] = _as_int(
                state["counters"].get("handoff_back"), 0) + 1
            state["updated_at"] = _now()
            await _write_db_state(store, tid, state)
    except Exception:                                          # noqa: BLE001
        pending = pending or {
            "role": role, "artifact": spec.artifact, "handoff_back_to": hb_role,
            "required_artifact": hb_spec.artifact, "missing": missing_artifacts,
            "next_hint": _clip(hb_spec.next_hint, 500), "count": 1, "at": _now(),
        }
    hint = (f"缺少上游角色产物 {'、'.join(missing_artifacts)}，不得直接执行 {role} 动作；"
            f"先交给 {hb_role} 产出 {hb_spec.artifact}。{hb_spec.next_hint}")
    base.update({
        "allowed": False, "status": "handoff_back", "reason": "missing_upstream_artifact",
        "handoff_back_to": hb_role, "required_artifact": hb_spec.artifact,
        "next_hint": _clip(hint, 700), "count": _as_int((pending or {}).get("count"), 0),
        "pending": pending,
    })
    if activity:
        await _log_activity(
            store, tid,
            f"{ACTIVITY_HANDOFF}：{role} 缺 {hb_spec.artifact} → 先交给 {hb_role}",
            f"目标动作（{role}）：{_clip((action or {}).get('action') if isinstance(action, Mapping) else '', 160)}"
            f"｜缺失上游产物：{'、'.join(missing_artifacts)}｜回退 {hb_role} 第 {base['count']} 次"
            f"（上限 {max(0, int(max_handoff_back or 0))}）",
            kind="planner", actor="solver")
    return base


async def gate_solver_tick(
    store: Any,
    task_id: Any,
    tick_result: Any,
    *,
    owner_role: Any = "",
    infer: bool = True,
    max_handoff_back: int = DEFAULT_MAX_HANDOFF_BACK,
    artifacts: Mapping[str, Any] | None = None,
    activity: bool = True,
) -> Any:
    """把角色产物门禁套到一次 solver tick 结果上（就地更新并返回；从不抛错）。

    被拒时**不改计数器/阶段**（那些在 tick 内已持久化），只把返回给 planner 的
    ``action`` / ``next_action`` 改写成「回退给上游角色补齐产物」的动作，并在
    ``gates`` 里追加 ``role_handoff`` 闸门、在 ``errors`` 里写明原因。
    通过时仅追加 ``role_handoff`` 闸门与 ``result["role_handoff"]``。
    """
    try:
        if not isinstance(tick_result, Mapping):
            return tick_result
        result: dict[str, Any] = tick_result if isinstance(tick_result, dict) else dict(tick_result)
        action_raw = result.get("action")
        action: Mapping[str, Any] = action_raw if isinstance(action_raw, Mapping) else {}
        if not action:
            return result
        # 幂等：已经是本模块上一轮改写出的「回退动作」→ 原样返回，不能把 blocked 翻成 allowed
        # （改写后的 owner_role 是上游角色，再套一次会误判为“上游可执行”）。
        if (isinstance(result.get("role_handoff"), Mapping)
                and action.get("handoff_back")):
            return result
        kind = str(action.get("kind") or action.get("type") or "")
        explicit = owner_role or action.get("owner_role") or action.get("role") or ""
        if kind in _NON_ACTIONABLE_KINDS and not explicit:
            return result
        decision = await gate_next_action(
            store, task_id, action, owner_role=owner_role, infer=infer,
            max_handoff_back=max_handoff_back, artifacts=artifacts, activity=activity)
        if not decision.get("gated"):
            return result
        # 闸门可见：去重后追加（幂等，重复调用不会叠加）。
        gates = [g for g in (result.get("gates") or []) if isinstance(g, Mapping)]
        gates = [g for g in gates if str(g.get("gate") or "") != "role_handoff"]
        gates.append({
            "gate": "role_handoff",
            "allowed": bool(decision.get("allowed")),
            "reason": str(decision.get("status") or ""),
            "role": str(decision.get("role") or ""),
            "artifact": str(decision.get("artifact") or ""),
            "handoff_back_to": str(decision.get("handoff_back_to") or ""),
            "required_artifact": str(decision.get("required_artifact") or ""),
            "missing": list(decision.get("missing") or []),
            "count": _as_int(decision.get("count"), 0),
        })
        result["gates"] = gates
        result["role_handoff"] = {
            k: v for k, v in decision.items() if k not in ("pending",)
        }
        result["role_handoff"]["pending"] = bool(decision.get("pending"))
        if not decision.get("allowed"):
            hb = str(decision.get("handoff_back_to") or "")
            hb_spec = role_spec(hb)
            required = str(decision.get("required_artifact") or (hb_spec.artifact if hb_spec else ""))
            missing = list(decision.get("missing") or [])
            new_action = dict(action)
            original = str(action.get("action") or action.get("summary") or "")
            new_action["owner_role"] = hb
            new_action["handoff_back_to"] = hb
            new_action["handoff_back"] = {
                "from": str(decision.get("role") or ""),
                "to": hb,
                "required_artifact": required,
                "missing": missing,
                "count": _as_int(decision.get("count"), 0),
                "next_hint": _clip(decision.get("next_hint"), 400),
            }
            new_action["action"] = _handoff_action_text(hb, required, original=original)
            new_action["summary"] = _clip(
                f"角色交接回退：{hb} → {required}（缺上游产物 {'、'.join(missing)}）", 200)
            new_action["reason"] = _clip(
                f"缺少上游角色产物 {'、'.join(missing)}，不得直接执行 {decision.get('role')} 动作；"
                f"先补齐 {required}", 300)
            result["action"] = new_action
            if "next_action" in result:
                result["next_action"] = dict(new_action)
            errors = list(result.get("errors") or [])
            note = _clip(
                f"role_handoff: {decision.get('role')} 缺少上游产物 {'、'.join(missing)}"
                f" → 回退 {hb} 产出 {required}", 200)
            if note not in errors:
                errors.append(note)
            result["errors"] = errors[-12:]
        return result
    except Exception as exc:                                   # noqa: BLE001
        try:
            if isinstance(tick_result, dict):
                errors = list(tick_result.get("errors") or [])
                errors.append(f"role_handoff: {type(exc).__name__}: {exc}"[:200])
                tick_result["errors"] = errors[-12:]
        except Exception:                                      # noqa: BLE001
            pass
        return tick_result


# --------------------------------------------------------------------------- #
# 提示词 / planner 上下文
# --------------------------------------------------------------------------- #
def prompt_block(role: Any) -> str:
    """给某角色 worker 的强制产物说明（追加到 system prompt；非门禁角色返回 ""）。"""
    spec = role_spec(role)
    if spec is None:
        return ""
    acc = list(acceptance_ids(spec.role))
    example = json.dumps(spec.example, ensure_ascii=False)
    req: list[str] = []
    if spec.required_fields:
        req.append("必填 " + "/".join(spec.required_fields))
    if spec.any_of_fields:
        req.append("并至少含 " + "/".join(spec.any_of_fields) + " 之一")
    if spec.evidence_fields:
        req.append("附 " + "/".join(spec.evidence_fields[:4]) + " 证据引用")
    lines = [
        f"## 角色交接产物（强制）：{spec.role} → {spec.artifact}",
        f"完成本意图必须交回「{spec.title}」（{spec.description}）。在 "
        f"`finish_intent(done=true, evidence=..., artifacts={{...}})` 的 artifacts 里提交以下任一：",
        f"- 最小产物 `{spec.artifact}`：{('；'.join(req)) or '非空对象'}。示例：`{example}`",
        f"- 或完整验收产物（role_specialists）：{', '.join(f'`{a}`' for a in acc)}"
        f"（每件都要 evidence_refs）。",
        "缺失产物时 done=true 会被系统拒绝并退回本角色补齐（`done` 自动降级 false，写入 "
        "`blocked_by`/`next_hint`）；没做完请直接 `finish_intent(done=false, blocked_by=..., "
        "next_hint=...)` 交回卡点。",
    ]
    return "\n".join(lines)


async def render_context(store: Any, task_id: Any, *, max_chars: int = 900) -> str:
    """把角色产物交接账本渲染成 planner 提示块（无记录返回 ""）。"""
    tid = str(task_id or "").strip()
    state = await load_state(store, tid)
    arts = state.get("artifacts") if isinstance(state.get("artifacts"), Mapping) else {}
    pending = state.get("pending") if isinstance(state.get("pending"), Mapping) else {}
    if not arts and not pending:
        return ""
    lines = [
        "## 角色产物交接（artifact handoff：缺上游产物不得执行下一角色）",
        "- 链条：source_map → oracle_verdict → exploit_chain → verdict；"
        "完成时在 `finish_intent(artifacts={...})` 交回；缺则回退给上游角色补齐。",
    ]
    done: list[str] = []
    for role in CHAIN:
        rec = arts.get(role)
        if _artifact_ok(rec) and str(rec.get("artifact") or "") == canonical_artifact(role):
            done.append(f"{role}→{canonical_artifact(role)}")
    if done:
        lines.append("- 已通过：" + "；".join(done))
    todo: list[str] = []
    for role in CHAIN:
        rec = arts.get(role)
        if _artifact_ok(rec):
            continue
        pend = pending.get(role) if isinstance(pending.get(role), Mapping) else {}
        item = f"{role}→{canonical_artifact(role)}"
        if pend:
            item += f"（回退 {pend.get('handoff_back_to') or role} {pend.get('count') or 1} 次）"
            hint = _clip(pend.get("next_hint"), 140)
            if hint:
                item += f"：{hint}"
        todo.append(item)
    if todo:
        lines.append("- 待补齐：" + "；".join(todo[:4]))
    counters = state.get("counters") if isinstance(state.get("counters"), Mapping) else {}
    stats = (f"通过 {counters.get('accepted', 0)}｜被拒 {counters.get('rejected', 0)}｜"
             f"回退 {counters.get('handoff_back', 0)}｜放行(上限) {counters.get('bypass', 0)}")
    lines.append(f"- 计数：{stats}")
    text = "\n".join(lines)
    cap = int(max_chars or 0)
    if cap <= 0:
        return ""
    if len(text) > cap:
        text = text[: max(0, cap - 1)].rstrip() + "…"
    return text


def role_step_verdict(
    role: Any,
    data: Any,
    *,
    attempt: Any = 1,
    max_attempts: Any = 3,
    last_feedback: str = "",
    step_id: Any = None,
    **evidence: Any,
) -> Any:
    """Opt-in independent StepVerdict for one role handoff artifact result.

    Additive adapter (docs/358 P1): it does not change any existing gate
    behaviour.  Callers that want a four-branch verdict with feedback can call
    this instead of reading :func:`check_role_result` themselves.

    * a passing artifact contributes its ``evidence_refs`` as deterministic
      evidence, and stronger caller evidence (``accepted=``, ``oracle=``,
      ``proof=``, ...) is evaluated by :mod:`qsight.core.step_verifier` with
      its normal priority; a passing artifact with no deterministic evidence
      is still only ``retry`` (the worker cannot self-certify);
    * a rejected artifact always yields ``retry`` (feedback = artifact gaps +
      next hint), escalated to ``failed`` once attempts are exhausted -- even
      if unrelated strong evidence was passed;
    * ``last_feedback`` is carried into the retry feedback.
    """
    from dataclasses import replace as _replace

    from qsight.core import step_verifier as _sv

    decision = check_role_result(role, data)
    role_name = str(decision.get("role") or role or "")
    artifact = str(decision.get("artifact") or "")
    refs = [str(ref) for ref in (decision.get("evidence_refs") or []) if str(ref).strip()]
    step = {
        "id": str(step_id or artifact or role_name or "role"),
        "title": f"{role_name}:{artifact}".strip(":") or "role artifact",
        "expected_evidence": f"通过角色产物验收 {artifact or role_name} 并附 evidence_refs",
    }
    common = {"attempt": attempt, "max_attempts": max_attempts,
              "last_feedback": last_feedback}
    if decision.get("ok"):
        evidence.setdefault("evidence_refs", refs)
        return _sv.verify_step(step, {}, **common, **evidence)

    gaps = [
        str(gap).strip()
        for gap in list(decision.get("errors") or []) + list(decision.get("missing") or [])
        if str(gap).strip()
    ]
    gate_feedback = "角色产物未通过验收：" + "；".join(gaps[:3] or ["缺少最小验收产物"])
    hint = str(decision.get("next_hint") or "").strip()
    if hint:
        gate_feedback += f"\n补齐提示：{hint}"
    verdict = _sv.verify_step(step, {}, **common)
    if verdict.verdict == _sv.VERDICT_FAILED:
        return verdict
    prior = str(last_feedback or "").strip()
    feedback = gate_feedback
    if prior and prior not in feedback:
        feedback = f"{feedback}\n上次反馈（仍需处理）：{prior}"
    feedback = (feedback + "\n" + verdict.feedback).strip()
    return _replace(
        verdict,
        reason="role artifact gate rejected: " + (gaps[0] if gaps else artifact)[:300],
        feedback=feedback[: _sv.MAX_FEEDBACK_CHARS],
        source="role_handoff",
    )


__all__ = [
    "SCHEMA_VERSION", "SETTING_KEY", "ACTIVITY_ACCEPTED", "ACTIVITY_REJECTED",
    "ACTIVITY_HANDOFF", "ACTIVITY_BYPASS", "CHAIN", "PREREQUISITES",
    "DEFAULT_MAX_HANDOFF_BACK", "GATED_ROLES", "RoleArtifactSpec",
    "ROLE_ARTIFACT_SPECS", "state_key", "role_spec", "canonical_artifact",
    "acceptance_ids", "artifact_example", "extract_artifacts", "check_role_result",
    "load_state", "reset_state", "enforce_worker_handoff", "record_artifact",
    "resolve_action_role", "gate_next_action", "gate_solver_tick",
    "prompt_block", "render_context", "role_step_verdict",
]
