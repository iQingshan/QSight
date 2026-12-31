"""Runtime bridge for :mod:`qsight.core.oracle_auto` (``run_oracle(action=...)``).

The automation layer (plan -> repeated positive/negative controls with mode
fallback -> stable verdict -> chunked extraction) is exposed through the
existing ``run_oracle`` tool so a worker can use it without new tool names:

* ``action="plan"``   - build an epoch-bound plan + extraction state;
* ``action="run"``    - run controls via the ordinary http/bash probe closures
                        (scope / egress / approval / sandbox still apply) and,
                        only when stable, record the verdict through
                        ``oracle_gate.record_oracle`` (same gate as run_oracle);
* ``action="extract"`` - execute the next bounded chunk(s) automatically with
                        the stable mode's rule and advance the state machine;
* ``action="chunk"`` / ``action="apply"`` - manual chunked extraction (inspect
                        candidate probes, then submit observed hits);
* ``action="auto"``   - plan (when arguments are supplied) + run + extract;
* ``action="status"`` / ``action="reset"``.

When every configured auto mode is exhausted without a stable verdict, the
runtime calls :func:`oracle_fallback.respond_to_unstable`: it records an oracle
failure (never an ``oracle_gate`` stable record), suggests the next oracle type
(callback/file/boolean/timing), blocks the current hypothesis after bounded
attempts, and refuses identical re-probes (one explicit ``retry=True`` on the
same state is allowed, still never releasing the gate).

State lives in ``ctx.task_memo["oracle_auto"]`` (shared across intents of the
same task, in-memory like the gate state).  Every result exposes the chunked
extraction progress (``state={...}``) and a ``next`` hint.

Nothing here bakes in challenge names, endpoints or file names.
"""
from __future__ import annotations

import json
import re
import time
from contextlib import asynccontextmanager
from typing import Any, Mapping, Sequence

from qsight.core import oracle_auto as _oa
from qsight.core import oracle_fallback as _ofb
from qsight.core import oracle_gate as _gate

AUTO_MEMO_KEY = "oracle_auto"
AUTO_ACTIONS = frozenset({
    "auto", "plan", "run", "validate", "extract", "chunk", "apply", "status", "reset",
})
#: Oracle modes the automatic probe runner can observe from http/bash results.
SUPPORTED_AUTO_MODES = ("file", "status", "length", "time")


def _as_int(value: Any, default: int = 0) -> int:
    try:
        out = int(value)
    except (TypeError, ValueError):
        return int(default)
    return out


def _short(text: Any, limit: int = 200) -> str:
    s = re.sub(r"\s+", " ", str(text or "")).strip()
    return s if len(s) <= limit else s[: max(0, limit - 1)] + "…"


@asynccontextmanager
async def _probe_flag(ctx: Any):
    """Transiently let http_request skip ledger reuse / force cap during probes.

    Mirrors ``oracle_gate.run_oracle_tool``: each control repeat (and each
    extraction candidate probe) must really reach the target, otherwise the
    observed timing / status / marker would be a cached replay.  Scope, egress
    approval and the command guard are untouched.
    """
    extra = getattr(ctx, "extra", None)
    prev = extra.get("_oracle_probe") if isinstance(extra, dict) else None
    if isinstance(extra, dict):
        extra["_oracle_probe"] = True
    try:
        yield
    finally:
        if isinstance(extra, dict):
            if prev is None:
                extra.pop("_oracle_probe", None)
            else:
                extra["_oracle_probe"] = prev


# --------------------------------------------------------------------------- #
# task_memo state
# --------------------------------------------------------------------------- #
def _memo(ctx: Any) -> dict | None:
    memo = _gate._task_memo(ctx)
    return memo if isinstance(memo, dict) else None


def _get_state(ctx: Any) -> dict | None:
    memo = _memo(ctx)
    if memo is None:
        return None
    st = memo.get(AUTO_MEMO_KEY)
    return st if isinstance(st, dict) else None


def get_auto_state(ctx: Any) -> dict | None:
    """Public read-only view of ``ctx.task_memo["oracle_auto"]`` (or None)."""
    return _get_state(ctx)


def get_extraction_state(ctx: Any) -> dict[str, Any]:
    """Public copy of the current chunked extraction progress (``{}`` if none)."""
    st = _get_state(ctx)
    if st is None or not isinstance(st.get("plan"), dict):
        return {}
    try:
        return dict(_oa.extraction_progress(st["plan"]))
    except Exception:                                             # noqa: BLE001
        return {}


def _put_state(ctx: Any, st: dict) -> bool:
    memo = _memo(ctx)
    if memo is None:
        return False
    memo[AUTO_MEMO_KEY] = st
    return True


def _session_id(ctx: Any) -> str:
    return _gate._ctx_session(ctx)


def _load_state(ctx: Any) -> tuple[dict | None, str]:
    st = _get_state(ctx)
    if st is None or not isinstance(st.get("plan"), dict):
        return None, ("还没有 oracle_auto 计划；先调用 "
                      "run_oracle(action=\"plan\", predicate=..., positive=..., negative=..., ...) "
                      "或直接 run_oracle(action=\"auto\", ...)")
    plan = st["plan"]
    if not _oa.verify_epoch(plan.get("epoch"), plan.get("session_id", ""),
                            plan.get("target", ""), plan.get("target_epoch", "")):
        return None, "oracle_auto 计划 epoch 校验失败（计划已过期/被修改）；请重新 action=\"plan\""
    if str(plan.get("session_id") or "") != _session_id(ctx):
        return None, "oracle_auto 计划属于另一个 session；请重新 action=\"plan\""
    return st, ""


# --------------------------------------------------------------------------- #
# argument parsing
# --------------------------------------------------------------------------- #
def _parse_modes(value: Any, *, match: str) -> list[str]:
    raw: list[str] = []
    if isinstance(value, str):
        raw = [x for x in re.split(r"[\s,，;；]+", value) if x]
    elif isinstance(value, (list, tuple, set)):
        raw = [str(x) for x in value if str(x).strip()]
    if not raw:
        # Cheapest / most direct first, time-based last (it needs real delay).
        raw = ["file", "status", "length", "time"] if match else ["status", "length", "time"]
    out: list[str] = []
    for item in raw:
        key = str(item or "").strip().lower()
        if key in _oa.MODE_ALIASES:
            key = _oa.MODE_ALIASES[key]
        if key == "callback":
            raise ValueError("action=auto 不支持 callback 模式（自动探针只观察 http/bash 结果）；"
                             "请用回调类工具做带外对照，或改用 file/status/length/time")
        if key not in SUPPORTED_AUTO_MODES:
            raise ValueError(f"未知 oracle 模式 {item!r}；可选：{', '.join(SUPPORTED_AUTO_MODES)}")
        if key not in out:
            out.append(key)
    return out


def _parse_mode_params(value: Any) -> dict[str, dict[str, Any]]:
    if value is None or value == "":
        return {}
    data: Any = value
    if isinstance(value, str):
        try:
            data = json.loads(value)
        except Exception as exc:                                  # noqa: BLE001
            raise ValueError("mode_params 需要 JSON 对象（mode -> 参数映射）") from exc
    if not isinstance(data, Mapping):
        raise ValueError("mode_params 需要 mode -> 参数映射")
    out: dict[str, dict[str, Any]] = {}
    for raw_mode, raw in data.items():
        if not isinstance(raw, Mapping):
            raise ValueError(f"mode_params[{raw_mode!r}] 需要参数映射")
        out[str(raw_mode)] = dict(raw)
    return out


def _parse_condition_pair(value: Any) -> Sequence[str] | None:
    if value is None or value == "" or value == []:
        return None
    if isinstance(value, str):
        text = value.strip()
        if text.startswith("["):
            try:
                value = json.loads(text)
            except Exception:                                     # noqa: BLE001
                value = None
        if value is None or isinstance(value, str):
            parts = [p.strip() for p in re.split(r"[,，;；|]+", text) if p.strip()]
            if len(parts) == 2:
                return parts
    if isinstance(value, (list, tuple)) and len(value) == 2:
        return [str(value[0]), str(value[1])]
    raise ValueError("condition_pair 需要两个不同的条件（如 [\"1=1\", \"1=2\"] 或 \"1=1,1=2\"）")


def _parse_hits(value: Any) -> Any:
    """Apply-action hits: string tokens are candidate characters; ints are indices."""
    if value is None:
        return []
    if isinstance(value, Mapping):
        return {str(k): bool(v) for k, v in value.items()}
    if isinstance(value, str):
        text = value.strip()
        if not text or text in ("[]", "[ ]", "()"):
            return []
        if text.startswith("["):
            try:
                parsed = json.loads(text)
            except Exception:                                     # noqa: BLE001
                parsed = None
            if isinstance(parsed, list):
                return _parse_hits(parsed)
        return [p.strip().strip("'\"") for p in re.split(r"[\s,，;；]+", text) if p.strip()]
    if isinstance(value, (list, tuple, set)):
        out: list[Any] = []
        for item in value:
            if isinstance(item, bool):
                out.append(item)
            elif isinstance(item, int):
                out.append(item)
            else:
                out.append(str(item))
        return out
    return [value]


# --------------------------------------------------------------------------- #
# probe transport: control payloads / extraction candidates -> raw observation
# --------------------------------------------------------------------------- #
def _transport_from(kw: Mapping[str, Any]) -> dict[str, Any]:
    kind = _gate._oracle_kind(kw.get("oracle_type") or "http")
    if kind is None:
        raise ValueError("oracle_type 只能是 http 或 bash")
    transport: dict[str, Any] = {
        "oracle_type": kind,
        "url": str(kw.get("url") or ""),
        "method": str(kw.get("method") or "GET").upper() or "GET",
        "body": str(kw.get("body") or ""),
        "headers": dict(kw.get("headers") or {}) if isinstance(kw.get("headers"), dict) else {},
        "credential_id": _as_int(kw.get("credential_id"), 0),
        "timeout_s": max(1, _as_int(kw.get("timeout_s"), 30) or 30),
        "template": str(kw.get("template") or ""),
        "target": str(kw.get("target") or "/flag"),
        "target_file": str(kw.get("target_file") or kw.get("target") or "/flag"),
        "prefix": str(kw.get("prefix") or ""),
    }
    return transport


def _check_control_args(transport: Mapping[str, Any], *, positive: str,
                        negative: str, predicate: str) -> None:
    if not str(predicate or "").strip():
        raise ValueError("predicate 必填：用一句话写清这个 oracle 的判据")
    if positive == "" or negative == "":
        raise ValueError("positive/negative 必填：给正/负对照 payload 或完整请求/命令")
    template = str(transport.get("template") or "")
    if template and "{payload}" not in template:
        raise ValueError("template 必须包含 {payload} 占位符（或留空，用 positive/negative 作为完整请求/命令）")
    if transport.get("oracle_type") == "http":
        url = str(transport.get("url") or "")
        if not url and not template and not (
                str(positive).startswith(("http://", "https://"))
                or str(negative).startswith(("http://", "https://"))):
            raise ValueError("url/template 无法构造 HTTP 探针：给含 {payload} 的 template（URL 或请求体）"
                             " + url，或把 positive/negative 写成完整 URL")
        if template and not template.startswith(("http://", "https://")) and not url:
            raise ValueError("template 是请求体时必须同时给 url")


def _plan_scopes(kind: str, transport: Mapping[str, Any], *, template: str,
                 positive: str, negative: str) -> list[str]:
    texts = [str(template or ""), str(transport.get("url") or ""),
             str(transport.get("body") or ""), str(positive or ""), str(negative or "")]
    hosts = set(_gate._hosts_from_text("\n".join(texts)))
    if kind == "http":
        hosts.discard("local")
        if not hosts:
            hosts = {h for h in _oa._scopes_for_target(
                transport.get("url") or template or transport.get("target") or "") if h != "local"}
        return sorted(hosts) if hosts else ["local"]
    return sorted(hosts) if hosts else ["local"]


def _epoch_target(kind: str, transport: Mapping[str, Any], *, template: str,
                  target: str, positive: str = "", negative: str = "") -> str:
    return _gate._binding_target(
        kind, url=transport.get("url") or "", template=template,
        positive=positive, negative=negative, target=target)


def _plan_modes(plan: Mapping[str, Any], transport: Mapping[str, Any], mode: str,
                positive: bool, text: str) -> tuple[str, str, str, str]:
    """Return (payload, template, rendered_probe, full_probe_for_direct_use)."""
    spec = (plan.get("modes") or {}).get(mode) or {}
    key = "positive" if positive else "negative"
    payload = str(spec.get(key) if spec.get(key) is not None else "")
    probe = str(spec.get(f"{key}_probe") or "") or str(text or "")
    tpl = str(spec.get("template") or "")
    plan_tpl = str(plan.get("template") or "")
    if not plan_tpl and tpl == "{payload}":
        tpl = ""
    full = ""
    if probe and payload == probe and "{payload}" in tpl and tpl != "{payload}":
        # mode_params supplied positive_probe/negative_probe directly.
        full = probe
    return payload, tpl, probe, full


def _http_control_target(plan: Mapping[str, Any], transport: Mapping[str, Any],
                         mode: str, positive: bool, text: str) -> tuple[str, str, str]:
    payload, tpl, probe, full = _plan_modes(plan, transport, mode, positive, text)
    verb = str(transport.get("method") or "GET").upper() or "GET"
    url = str(transport.get("url") or "")
    body = str(transport.get("body") or "")
    if full:
        if full.startswith(("http://", "https://")):
            return full, verb, body.replace("{payload}", payload) if body else ""
        return url, ("POST" if verb == "GET" else verb), full
    rendered = _gate._render_http_probe(payload, template=tpl, url=url, body=body, method=verb)
    if rendered is not None:
        return rendered
    if probe.startswith(("http://", "https://")):
        return probe, verb, ""
    return url, ("POST" if verb == "GET" else verb), probe


def _bash_control_command(plan: Mapping[str, Any], transport: Mapping[str, Any],
                          mode: str, positive: bool, text: str) -> str:
    payload, tpl, probe, full = _plan_modes(plan, transport, mode, positive, text)
    if full:
        return full
    cmd = _gate._render_bash_probe(payload, template=tpl)
    return cmd if cmd is not None else (probe or str(text or ""))


def _http_observation(text: Any, elapsed_s: float) -> dict[str, Any]:
    raw = str(text or "")
    if not raw.strip() or _gate._is_denied(raw):
        return {"error": raw[:240] or "empty http probe output"}
    head, sep, rest = raw.partition("\n")
    m = re.search(r"\bHTTP\s+(\d{3})\b", head) or re.search(r"->\s*HTTP\s+(\d{3})", raw)
    if not m:
        return {"error": "cannot parse HTTP status from probe output: " + raw[:180]}
    lm = re.search(r"（(\d+)\s*B[，,]", head) or re.search(r"（(\d+)\s*B[，,]", raw)
    content = rest if sep else raw
    return {
        "status": int(m.group(1)),
        "length": int(lm.group(1)) if lm else len(content),
        "content": content[:20000],
        "elapsed_s": round(max(0.0, float(elapsed_s)), 4),
        "elapsed_ms": round(max(0.0, float(elapsed_s)) * 1000.0, 1),
    }


def _bash_observation(text: Any, elapsed_s: float) -> dict[str, Any]:
    raw = str(text or "")
    if not raw.strip() or _gate._is_denied(raw):
        return {"error": raw[:240] or "empty bash probe output"}
    m = re.match(r"\s*\[exit=(-?\d+)\b[^\n]*\]", raw)
    exit_code = int(m.group(1)) if m else 0
    rest = raw[m.end():] if m else raw
    if rest.startswith("\n"):
        rest = rest[1:]
    sm = re.search(r"--- stdout ---\n?(.*?)(?:\n--- stderr ---|\Z)", rest, re.S)
    body = sm.group(1) if sm else rest
    if body.strip() == "（无输出）":
        body = ""
    return {
        "status": exit_code,
        "exit": exit_code,
        "length": len(body),
        "content": body[:20000],
        "elapsed_s": round(max(0.0, float(elapsed_s)), 4),
        "elapsed_ms": round(max(0.0, float(elapsed_s)) * 1000.0, 1),
    }


async def _run_control_probe(ctx: Any, st: dict, http_probe: Any, bash_probe: Any,
                             text: str, positive: bool, mode: str) -> dict[str, Any]:
    plan = st["plan"]
    transport = st["transport"]
    kind = str(transport.get("oracle_type") or "http")
    started = time.monotonic()
    if kind == "http":
        try:
            url, method, body = _http_control_target(plan, transport, mode, positive, text)
        except Exception as exc:                                  # noqa: BLE001
            return {"error": f"render error: {type(exc).__name__}: {exc}"}
        try:
            out = await http_probe(
                url=url, method=method, body=body,
                headers=dict(transport.get("headers") or {}),
                credential_id=int(transport.get("credential_id") or 0),
                timeout_s=int(transport.get("timeout_s") or 30),
                force=True, follow_redirects=True)
        except Exception as exc:                                  # noqa: BLE001
            return {"error": f"{type(exc).__name__}: {str(exc)[:160]}"}
        return _http_observation(out, time.monotonic() - started)
    cmd = _bash_control_command(plan, transport, mode, positive, text)
    try:
        out = await bash_probe(command=cmd,
                               timeout_s=int(transport.get("timeout_s") or 30),
                               reason="Oracle Lab auto control")
    except Exception as exc:                                      # noqa: BLE001
        return {"error": f"{type(exc).__name__}: {str(exc)[:160]}"}
    return _bash_observation(out, time.monotonic() - started)


async def _run_extraction_probe(st: dict, http_probe: Any, bash_probe: Any,
                                probe_text: str, mode: str) -> dict[str, Any]:
    transport = st["transport"]
    kind = str(transport.get("oracle_type") or "http")
    started = time.monotonic()
    raw = str(probe_text or "")
    if kind == "http":
        verb = str(transport.get("method") or "GET").upper() or "GET"
        url = str(transport.get("url") or "")
        if raw.startswith(("http://", "https://")):
            u, m, b = raw, verb, ""
        else:
            u, m, b = url, ("POST" if verb == "GET" else verb), raw
        try:
            out = await http_probe(
                url=u, method=m, body=b,
                headers=dict(transport.get("headers") or {}),
                credential_id=int(transport.get("credential_id") or 0),
                timeout_s=int(transport.get("timeout_s") or 30),
                force=True, follow_redirects=True)
        except Exception as exc:                                  # noqa: BLE001
            return {"error": f"{type(exc).__name__}: {str(exc)[:160]}"}
        return _http_observation(out, time.monotonic() - started)
    try:
        out = await bash_probe(command=raw,
                               timeout_s=int(transport.get("timeout_s") or 30),
                               reason="Oracle Lab auto extraction")
    except Exception as exc:                                      # noqa: BLE001
        return {"error": f"{type(exc).__name__}: {str(exc)[:160]}"}
    return _bash_observation(out, time.monotonic() - started)


# --------------------------------------------------------------------------- #
# text rendering
# --------------------------------------------------------------------------- #
def _state_json(plan: Mapping[str, Any]) -> str:
    try:
        prog = _oa.extraction_progress(plan)
    except Exception:                                             # noqa: BLE001
        prog = {}
    try:
        return json.dumps(prog, ensure_ascii=False, sort_keys=True, default=str)
    except Exception:                                             # noqa: BLE001
        return str(prog)


def _next_hint(plan: Mapping[str, Any], *, stable: bool, exhausted: bool = False) -> str:
    status = str((plan.get("extraction") or {}).get("status") or "")
    if status == "complete":
        return "提取已完成：result 见 state；用 submit_flag/flag_hunt 处理，别重复提取。"
    if status in ("exhausted", "ambiguous", "inconsistent"):
        return ("提取终止（%s）：检查 prefix/charset/mode_params 或提高对照稳定性后重新 "
                "action=\"plan\"；不要原样重复。" % status)
    if status in ("max_length", "budget_exhausted"):
        return ("已达上限：run_oracle(action=\"extract\", max_length=<更大值>) 或 "
                "max_total_candidates=<更大值>) 继续（其他参数不用重传）。")
    if stable:
        return "下一步：run_oracle(action=\"extract\", max_chunks=1)（或 action=\"chunk\" 后手动 apply）。"
    if exhausted:
        return ("已耗尽所有自动模式且未稳定：同一计划最多一次显式 fallback（retry=True 或按 next_action "
                "换一个 oracle 类型）；用尽后必须换 hypothesis 或换 oracle 类型；"
                "不要原样重跑。oracle_gate 仍未放行，stable 前禁止批量提取。")
    return ("下一步：带上新的 mode_params/正负对照重新 run_oracle(action=\"plan\"|\"auto\", ...)，"
            "再 action=\"run\"；或 action=\"status\" 看当前尝试记录。")


def _plan_text(st: dict[str, Any]) -> str:
    plan = st["plan"]
    transport = st["transport"]
    modes = ",".join(str(m) for m in (plan.get("mode_order") or []))
    lines = [
        "[Oracle Auto] plan 已建立：",
        f"predicate={_short(plan.get('predicate'), 160)}",
        f"epoch={plan.get('epoch')} target={plan.get('target')} "
        f"oracle_type={transport.get('oracle_type')} repeats={plan.get('repeats')}",
        f"plan_hash={_gate.plan_hash(plan)} "
        f"fingerprint={_gate.plan_binding(plan)['fingerprint']} "
        f"session_id={plan.get('session_id')}",
        f"modes={modes} scopes={','.join(st.get('scopes') or [])}",
        "state=" + _state_json(plan),
        "下一步：run_oracle(action=\"run\") 跑正/负重复对照（stable 后自动写入 oracle_gate）；"
        "也可直接 run_oracle(action=\"auto\", ...) 一次完成 plan+run+extract。",
    ]
    return "\n".join(lines)


def _fallback_text(fallback: Mapping[str, Any] | None, *, limit: int = 700) -> list[str]:
    """Render the oracle_fallback response (clear next action) for tool output."""
    if not isinstance(fallback, Mapping) or not fallback:
        return []
    na = fallback.get("next_action") if isinstance(fallback.get("next_action"), Mapping) \
        else fallback
    kind = str(na.get("kind") or fallback.get("kind") or "")
    if not kind:
        return []
    lines = [
        f"[Oracle Auto 不稳定自动响应] kind={kind} "
        f"fallback_type={na.get('fallback_type') or '-'} "
        f"hypothesis_id={na.get('hypothesis_id') or '-'} "
        f"hypothesis_blocked={bool(na.get('blocked'))} "
        f"gate_bypassed=False oracle_gate_open=False",
        "next_action=" + _short(na.get("action"), limit),
    ]
    fb = na.get("fallback") if isinstance(na.get("fallback"), Mapping) else {}
    if fb:
        lines.append(f"建议 oracle 类型：{fb.get('type')}（{fb.get('label') or ''}）｜"
                     f"为何：{_short(fb.get('why'), 220)}")
    if na.get("kind") == "block_hypothesis":
        lines.append("下一步：按 hypothesis_engine.next_action 换下一候选假设；"
                     "或 unblock_mainline(hypothesis=新假设) 后再验证。不要重试同一 oracle/判据。")
    elif na.get("kind") == "switch_oracle":
        lines.append("下一步：按上面的建议换 oracle 类型并重新做正/负对照（stable 前不能提取）；"
                     "不要原样重跑同一计划。")
    elif na.get("kind") == "new_direction":
        lines.append("下一步：停止重复当前 oracle/判据，改换 payload/方向或假设；"
                     "oracle_gate 仍未放行。")
    elif na.get("kind") in ("replan", "fix_controls"):
        lines.append("下一步：" + _short(na.get("action"), 260))
    return lines


def _run_text(st: dict[str, Any], result: Mapping[str, Any]) -> str:
    plan = st["plan"]
    verdict = result.get("verdict") or {}
    stable = bool(result.get("stable"))
    lines = [
        "[Oracle Auto] " + ("stable" if stable else "unstable") + "：",
        f"mode={result.get('mode') or '-'} tried={','.join(result.get('tried_modes') or []) or '-'} "
        f"positive {verdict.get('positive_ok')}/{verdict.get('positive_total')} "
        f"negative {verdict.get('negative_ok')}/{verdict.get('negative_total')} "
        f"repeats={verdict.get('repeats')} code={result.get('code')}",
        f"reason={_short(result.get('reason'), 240)}",
        f"epoch={plan.get('epoch')} gate_recorded={bool(result.get('gate_recorded'))} "
        f"gate_downgraded={int(st.get('gate_downgraded') or 0)} "
        f"next_mode={result.get('next_mode') or '-'} "
        f"exhausted={bool(result.get('exhausted'))} "
        f"control_probes={int(st.get('control_probes') or 0)}",
    ]
    if not stable and result.get("next_mode"):
        lines.append("fallback 未成功；检查 mode_params / 对照 payload / 目标可达性后带上新参数重新 "
                     "action=\"plan\"（或 action=\"auto\"）。")
    if not stable:
        fb = st.get("fallback") if isinstance(st.get("fallback"), Mapping) else {}
        if not fb and isinstance(result.get("fallback_action"), Mapping):
            fb = {"next_action": dict(result["fallback_action"])}
        lines.extend(_fallback_text(fb))
    lines.append("state=" + _state_json(plan))
    lines.append(_next_hint(plan, stable=stable, exhausted=bool(result.get("exhausted"))))
    return "\n".join(lines)


def _extraction_error(st: dict[str, Any], text: str) -> str:
    return (text + "\nstate=" + _state_json(st["plan"]) + "\n"
            + _next_hint(st["plan"], stable=bool(st.get("stable")),
                         exhausted=bool(st.get("exhausted"))))


async def _action_extract(ctx: Any, st: dict[str, Any], *, http_probe: Any,
                          bash_probe: Any, **kw: Any) -> str:
    plan = st["plan"]
    ext = plan.get("extraction") or {}
    if not st.get("stable") or not isinstance(st.get("verdict"), Mapping) \
            or not st["verdict"].get("stable"):
        return ("ERROR: 参数 oracle_auto 还没有 stable 对照记录；先 run_oracle(action=\"run\") "
                "完成正/负重复对照，stable 后才会写入 oracle_gate 并允许自动提取。\n"
                "state=" + _state_json(plan))
    mode = str(st.get("mode") or st["verdict"].get("mode") or "")
    if not mode:
        return "ERROR: 参数 oracle_auto 缺少 stable mode；请重新 action=\"run\""
    transport = st["transport"]
    kind = str(transport.get("oracle_type") or "http")
    _apply_bound_overrides(ext, kw)

    status = str(ext.get("status") or "ready")
    if status == "complete":
        return ("[Oracle Auto] 提取已完成：result=" + repr(str(ext.get("result") or ""))
                + "\nstate=" + _state_json(plan)
                + "\n用 submit_flag/flag_hunt 处理 result；不要重复提取。")
    if status in _oa.TERMINAL_STATUSES:
        return ("[Oracle Auto] 提取已终止：status=" + status
                + " stop_reason=" + _short(ext.get("stop_reason"), 240)
                + "\nstate=" + _state_json(plan)
                + "\n" + _next_hint(plan, stable=True))
    if status in _oa.RESUMABLE_STATUSES:
        return ("[Oracle Auto] 提取暂停（可续跑）：status=" + status
                + " stop_reason=" + _short(ext.get("stop_reason"), 240)
                + "\nstate=" + _state_json(plan)
                + "\n" + _next_hint(plan, stable=True))
    if kind == "http":
        if not str(ext.get("probe_template") or "").strip():
            return ("ERROR: 参数 http 自动提取需要 probe_template（含 {match} / {candidate} / "
                    "{position} 占位符；渲染后是 URL 或请求体）。bash 本地提取可留空用默认 grep/cut 探针。\n"
                    "state=" + _state_json(plan))
        if http_probe is None:
            return "ERROR: 参数 http 探针不可用"
    elif bash_probe is None:
        return "ERROR: 参数 bash 探针不可用"

    max_chunks = max(1, min(8, _as_int(kw.get("max_chunks"), 0) or 1))
    applied_results: list[dict[str, Any]] = []
    chunk_info: dict[str, Any] = {}
    async with _probe_flag(ctx):
        for _ in range(max_chunks):
            chunk = _oa.next_extraction_chunk(plan, epoch=plan["epoch"])
            if not chunk.get("ok"):
                chunk_info = chunk
                break
            hits: list[str] = []
            failure = ""
            for item in chunk.get("candidates") or []:
                candidate = str(item.get("candidate") or "")
                probe_text = str(item.get("probe") or "")
                st["extraction_probes"] = int(st.get("extraction_probes") or 0) + 1
                try:
                    obs = await _run_extraction_probe(st, http_probe, bash_probe,
                                                      probe_text, mode)
                except Exception as exc:                          # noqa: BLE001
                    obs = {"error": f"{type(exc).__name__}: {str(exc)[:160]}"}
                if _oa._observation_invalid(mode, obs) is not None:
                    why = str(obs.get("error") if isinstance(obs, Mapping) else obs)[:180]
                    failure = f"candidate {candidate!r} probe rejected/errored: {why}"
                    break
                if _oa.observation_hit(mode, st["verdict"], obs):
                    hits.append(candidate)
            if failure:
                # Fail closed: do not advance the chunk when a probe was denied or
                # errored (a miss would silently skip a candidate).
                applied_results.append({"ok": False, "code": "probe_error", "reason": failure,
                                        "chunk_index": chunk.get("chunk_index"), "hits": []})
                break
            applied = _oa.apply_extraction_chunk(plan, chunk, hits, epoch=plan["epoch"])
            record = {"ok": bool(applied.get("ok")), "code": applied.get("code"),
                      "chunk_index": chunk.get("chunk_index"), "hits": list(hits),
                      "status": applied.get("status"), "result": applied.get("result") or "",
                      "reason": applied.get("reason") or ""}
            applied_results.append(record)
            st["applied"] = (list(st.get("applied") or []) + [record])[-20:]
            st["updated_at"] = time.time()
            if not applied.get("ok"):
                break
            if str(ext.get("status") or "") in _oa.TERMINAL_STATUSES \
                    or str(ext.get("status") or "") in _oa.RESUMABLE_STATUSES:
                break

    st["extract_calls"] = int(st.get("extract_calls") or 0) + 1
    st["updated_at"] = time.time()
    lines = ["[Oracle Auto] extract 完成：" + _short(_applied_summary(applied_results, chunk_info), 700)]
    lines.append(f"mode={mode} extraction_probes={int(st.get('extraction_probes') or 0)} "
                 f"epoch={plan.get('epoch')} gate_recorded={bool(st.get('gate_recorded'))}")
    if ext.get("status") == "complete":
        lines.append("result=" + repr(str(ext.get("result") or "")))
    lines.append("state=" + _state_json(plan))
    lines.append(_next_hint(plan, stable=True))
    return "\n".join(lines)


def _applied_summary(applied: list[dict[str, Any]], chunk_info: Mapping[str, Any]) -> str:
    if applied:
        bits = []
        for item in applied:
            if item.get("ok"):
                bits.append(f"chunk#{item.get('chunk_index')} hits={item.get('hits') or []} "
                            f"-> {item.get('status')}")
            else:
                bits.append(f"chunk#{item.get('chunk_index')} failed: {item.get('code')} "
                            f"{_short(item.get('reason'), 160)}")
        return "; ".join(bits)
    if chunk_info:
        return (f"no chunk: code={chunk_info.get('code')} status={chunk_info.get('status')} "
                f"reason={_short(chunk_info.get('reason'), 200)}")
    return "no candidates"


def _apply_bound_overrides(ext: dict[str, Any], kw: Mapping[str, Any]) -> None:
    """Allow resuming a max_length/budget stop by raising the bound on extract."""
    ml = _as_int(kw.get("max_length"), 0)
    if ml > 0 and ml > int(ext.get("max_length") or 0):
        ext["max_length"] = min(int(getattr(_oa, "MAX_MAX_LENGTH", 512)), ml)
        if ext.get("status") == "max_length":
            ext["status"] = "active"
            ext["stop_reason"] = ""
    mt = _as_int(kw.get("max_total_candidates"), 0)
    if mt > 0 and mt > int(ext.get("max_total_candidates") or 0):
        ext["max_total_candidates"] = min(
            int(getattr(_oa, "MAX_TOTAL_CANDIDATE_CAP", 20000)), mt)
        if ext.get("status") == "budget_exhausted":
            ext["status"] = "active"
            ext["stop_reason"] = ""
    if str(kw.get("stop_suffix") or "").strip() and not str(ext.get("stop_suffix") or ""):
        ext["stop_suffix"] = str(kw.get("stop_suffix"))
    el = _as_int(kw.get("expected_length"), 0)
    if el > 0 and not int(ext.get("expected_length") or 0):
        ext["expected_length"] = min(int(getattr(_oa, "MAX_MAX_LENGTH", 512)), el)
    cs = _as_int(kw.get("chunk_size"), 0)
    if cs > 0:
        ext["chunk_size"] = max(1, min(int(getattr(_oa, "MAX_CHUNK_SIZE", 64)), cs))


def _chunk_text(st: dict[str, Any], chunk: Mapping[str, Any]) -> str:
    plan = st["plan"]
    if not chunk.get("ok"):
        return ("[Oracle Auto] 没有更多候选：code=" + str(chunk.get("code"))
                + " status=" + str(chunk.get("status"))
                + " reason=" + _short(chunk.get("reason"), 240)
                + "\nstate=" + _state_json(plan)
                + "\n" + _next_hint(plan, stable=bool(st.get("stable"))))
    lines = [f"[Oracle Auto] chunk #{chunk.get('chunk_index')} (strategy={chunk.get('strategy')}, "
             f"size={chunk.get('size')}), epoch={chunk.get('epoch')}",
             "逐候选探针（已渲染；也可用 action=\"extract\" 自动执行并推进）："]
    for index, item in enumerate(chunk.get("candidates") or []):
        lines.append(f"- [{index}] cand={item.get('candidate')!r} match={item.get('match')!r} "
                     f"pos={item.get('position')} probe={_short(item.get('probe'), 320)}")
    lines.append("state=" + _state_json(plan))
    lines.append("下一步：把命中的 cand 提交 run_oracle(action=\"apply\", hits=\"a,b\")"
                 "（无命中传 hits=\"\"）；或 run_oracle(action=\"extract\", max_chunks=1) 自动跑。")
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# preflight / cache helpers
# --------------------------------------------------------------------------- #
def _resume_args_conflict(kw: Mapping[str, Any], plan: Mapping[str, Any]) -> bool:
    """True when auto-resume args would describe a *different* plan.

    ``run_oracle(action="auto", oracle_type="bash", retry=True)`` may reasonably
    repeat the current plan's own oracle_type; only a conflicting value (or a
    new payload/template/modes) must be treated as a partial replan missing
    ``predicate``.
    """
    current_kind = str((plan.get("metadata") or {}).get("oracle_type") or "http")
    raw_kind = kw.get("oracle_type")
    if raw_kind not in (None, ""):
        kind = str(raw_kind).strip().lower() or "http"
        # "http" is the schema default, so it must not turn a resume of a bash
        # plan into a false "partial replan" error; a non-default kind that
        # differs from the current plan is still a conflict.
        if current_kind == "http":
            allowed_kinds = ("http", "https")
        else:
            allowed_kinds = ("http", current_kind)
        if kind not in allowed_kinds:
            return True
    target = str(plan.get("target") or "")
    if "target" in kw and str(kw.get("target") or "/flag").strip() not in ("", "/flag", target):
        return True
    if "target_file" in kw and str(kw.get("target_file") or "").strip() not in ("", "/flag", target):
        return True
    if "target_epoch" in kw and str(kw.get("target_epoch") or "").strip() not in (
            "", str(plan.get("target_epoch") or "")):
        return True
    if "repeats" in kw and _as_int(kw.get("repeats"), 3) not in (
            0, 3, int(plan.get("repeats") or 3)):
        return True
    if "max_repeats" in kw and _as_int(kw.get("max_repeats"), 5) not in (
            0, 5, int(plan.get("max_repeats") or 5)):
        return True
    if "prefix" in kw:
        ext = plan.get("extraction") or {}
        raw_prefix = str(kw.get("prefix") or "")
        if raw_prefix and raw_prefix != str(ext.get("prefix") or ""):
            return True
    if "mode_params" in kw and kw.get("mode_params") not in (None, "", {}, []):
        return True
    if "modes" in kw and kw.get("modes") not in (None, "", [], ()):
        raw = kw.get("modes")
        if isinstance(raw, str):
            wanted = [x.strip().lower() for x in re.split(r"[\s,，;；]+", raw) if x.strip()]
        elif isinstance(raw, (list, tuple, set)):
            wanted = [str(x).strip().lower() for x in raw if str(x).strip()]
        else:
            wanted = []
        wanted = [_oa.MODE_ALIASES.get(x, x) for x in wanted]
        if wanted != [str(x) for x in (plan.get("mode_order") or [])]:
            return True
    for key in ("positive", "negative", "template", "match", "url", "body",
                "headers", "condition_pair", "extraction_strategy", "charset",
                "characters", "probe_template", "max_length", "expected_length",
                "stop_suffix", "chunk_size", "max_total_candidates"):
        value = kw.get(key)
        if key == "headers":
            if value not in (None, {}, []):
                return True
        elif key == "condition_pair":
            if value not in (None, "", [], ()):
                return True
        elif isinstance(value, int):
            if value:
                return True
        elif value not in (None, ""):
            return True
    return False


def preflight_action(ctx: Any, action: str = "auto", **kw: Any) -> str | None:
    """Pure preflight for ``run_oracle(action=...)`` (no state writes/probes).

    Returns an actionable ``ERROR: 参数 ...`` string when the plan/control
    arguments are incomplete.  ``action="auto"`` may resume an existing plan
    with no plan arguments; any partial plan args without ``predicate`` are
    rejected rather than silently running the old plan.  On failure nothing is
    written to ``ctx.task_memo`` (no plan, no gate record, no cache entry).
    """
    act = str(action or "auto").strip().lower() or "auto"
    if act == "validate":
        act = "run"
    if act not in ("plan", "auto"):
        return None
    existing = _get_state(ctx)
    predicate = str(kw.get("predicate") or "").strip()
    if act == "auto" and existing is not None and not predicate:
        st, _why = _load_state(ctx)
        if st is not None:
            if _resume_args_conflict(kw, st["plan"]):
                return ("ERROR: 参数 缺少 predicate：要复用当前 oracle_auto 计划请只传 action=\"run\"/\"extract\"；"
                        "要新建计划请同时给 predicate+positive+negative 正/负对照。"
                        "当前状态未被修改，也不会发探测请求。")
            return None
    try:
        _make_plan(ctx, kw)
    except ValueError as exc:
        return (f"ERROR: 参数 {exc}；预检未通过：未创建/覆盖计划、未登记对照、未发探测请求。"
                " 请先构造正/负对照：predicate + positive + negative（或用 template/match 与两个不同条件），"
                " 再 action=\"plan\"|\"auto\"；可先用 action=\"status\" 查看已有计划。")
    except Exception as exc:                                      # noqa: BLE001
        return (f"ERROR: oracle_auto 计划预检失败：{type(exc).__name__}: {exc}；"
                "未修改状态，未发探测请求。")
    return None


def _auto_cache_identity(plan: Mapping[str, Any]) -> tuple[str, str, str, str]:
    target = str(plan.get("target") or "")
    predicate = str(plan.get("predicate") or "")
    p_hash = _gate.plan_hash(plan)
    return target, predicate, p_hash, _gate.cache_key(
        target=target, predicate=predicate, plan_hash=p_hash)


def _duplicate_auto_text(ctx: Any, st: dict[str, Any], entry: Mapping[str, Any]) -> str:
    """Render a cached result as ``duplicate_result`` without probing again."""
    plan = st["plan"]
    target, predicate, p_hash, key = _auto_cache_identity(plan)
    live = _get_state(ctx)
    live_plan = live.get("plan") if isinstance(live, dict) else None
    live_ok = bool(
        isinstance(live_plan, Mapping)
        and _gate.plan_hash(live_plan) == p_hash
        and str(live_plan.get("session_id") or "") == _session_id(ctx))
    scopes = list(entry.get("scopes") or []) or (
        list(live.get("scopes") or []) if live_ok else []) or ["local"]
    is_open = _gate.gate_is_open(ctx, set(str(x) for x in scopes))
    stable_now = bool(live.get("stable")) if live_ok else bool(entry.get("stable"))
    mode_now = (str(live.get("mode") or "") if live_ok else str(entry.get("mode") or "")) or "-"
    lines = [
        "[Oracle Auto] duplicate_result：相同 target+predicate+plan_hash 已有结果，未重新探测（未发新请求）。",
        f"cache_key={key} fingerprint={entry.get('fingerprint')} plan_hash={p_hash} "
        f"epoch={plan.get('epoch')} session_id={_session_id(ctx)}",
        f"cached: stable={bool(entry.get('stable'))} mode={entry.get('mode') or '-'} "
        f"classification={entry.get('classification') or '-'} "
        f"retry_used={bool(entry.get('retry_used'))} gate_open_now={is_open}",
    ]
    if live_ok:
        lines.append(
            f"current: stable={stable_now} mode={mode_now} "
            f"gate_recorded={bool(live.get('gate_recorded'))} "
            f"control_probes={int(live.get('control_probes') or 0)} "
            f"extraction_probes={int(live.get('extraction_probes') or 0)} "
            f"exhausted={bool(live.get('exhausted'))}")
        lines.append("state=" + _state_json(live["plan"]))
        if not stable_now and isinstance(live.get("fallback"), Mapping) and live["fallback"]:
            lines.extend(_fallback_text(live.get("fallback") or {}))
        lines.append(_next_hint(live["plan"], stable=stable_now,
                                exhausted=bool(live.get("exhausted"))))
    else:
        lines.append("当前 task_memo 没有与该缓存同计划的 oracle_auto 状态；"
                     "如需继续分块提取，请以相同参数 action=\"plan\" 重建计划，或 action=\"status\" 查看现有计划。")
        lines.append("cached_output=" + _short(entry.get("output"), 700))
    if stable_now and not is_open:
        lines.insert(3, "注意：结果曾为 stable，但当前 oracle_gate 未放行"
                        "（已被后续不稳定撤销/降级、过期或 epoch/plan 变更）；不要据此批量提取。")
    if not stable_now:
        lines.append("同一计划只允许一次显式 retry=True 作为 fallback/复验；用尽后必须换 hypothesis 或换 oracle 类型。")
    return "\n".join(lines)[:5000]


def _hydrate_state_from_cache(ctx: Any, st: dict[str, Any], entry: Mapping[str, Any]) -> bool:
    """Restore a stable verdict from a cached result when the gate still agrees.

    This makes ``plan -> run`` after a cached stable result usable for
    extraction: ``run`` returns ``duplicate_result`` without probing but the
    fresh plan state learns the cached stable verdict/effective rule.  Only
    done when the current gate is actually open (an invalidated/expired stable
    cache entry must never re-enable extraction).
    """
    verdict = entry.get("verdict")
    if not entry.get("stable") or not isinstance(verdict, Mapping) or not verdict.get("stable"):
        return False
    scopes = entry.get("scopes") or st.get("scopes") or ["local"]
    if not _gate.gate_is_open(ctx, {str(x) for x in scopes if str(x)} or {"local"}):
        return False
    st["stable"] = True
    st["verdict"] = dict(verdict)
    st["mode"] = str(entry.get("mode") or verdict.get("mode") or "")
    st["gate_recorded"] = bool(entry.get("gate_recorded", True))
    st["unstable"] = False
    st["exhausted"] = False
    st["last_adopted_from_cache"] = True
    return True


def _downgrade_stable_for_plan(
    ctx: Any, plan: Mapping[str, Any], result: Mapping[str, Any],
    *, scopes: Sequence[str] | None = None, now: float | None = None,
) -> int:
    """Revoke old stable records and append an unstable gate record.

    Called whenever a later run of the same plan (same fingerprint) ends
    unstable.  The old stable record is mutated to ``stable=False /
    classification='invalidated'`` and an explicit unstable record is appended
    so ``_gate_from`` sees the degraded state immediately.
    """
    binding = _gate.plan_binding(plan)
    verdict = result.get("verdict") if isinstance(result.get("verdict"), Mapping) else {}
    mode = str(result.get("mode") or verdict.get("mode") or "")
    reason = str(result.get("reason") or verdict.get("reason")
                 or result.get("code") or "unstable")
    ts = float(time.time() if now is None else now)
    revoked = _gate.invalidate_stable(
        ctx, fingerprint=binding["fingerprint"], plan_hash=binding["plan_hash"],
        session_id=binding["session_id"], target=binding["target"],
        predicate=binding["predicate"],
        reason="later same-plan unstable: " + reason[:180], now=ts)
    plan_modes = plan.get("modes") if isinstance(plan.get("modes"), Mapping) else {}
    marker = ""
    for spec in plan_modes.values():
        if isinstance(spec, Mapping):
            marker = str(((spec.get("rule") or {}) if isinstance(spec.get("rule"), Mapping)
                          else {}).get("marker") or "")
            if marker:
                break
    measurements = verdict.get("measurements") if isinstance(verdict.get("measurements"), Mapping) else {}
    record: dict[str, Any] = {
        "predicate": str(plan.get("predicate") or "")[:300],
        "oracle_type": f"auto:{mode}" if mode else "auto",
        "mode": mode,
        "match": marker[:200],
        "template": str(plan.get("template") or "")[:400],
        "repeats": int(verdict.get("repeats") or plan.get("repeats") or 0),
        "stable": False,
        "classification": "invalidated" if revoked else str(result.get("code") or "unstable"),
        "positive_ok": int(verdict.get("positive_ok") or 0),
        "positive_total": int(verdict.get("positive_total") or 0),
        "negative_ok": int(verdict.get("negative_ok") or 0),
        "negative_total": int(verdict.get("negative_total") or 0),
        "reason": ("later same-plan unstable: " + reason)[:300],
        "scopes": sorted(str(x) for x in (scopes or []) if str(x)),
        "at": ts,
        "positives": [str(v)[:300] for v in (measurements.get("positive") or [])][:12],
        "negatives": [str(v)[:300] for v in (measurements.get("negative") or [])][:12],
        "source": "oracle_auto",
        "epoch": binding["epoch"],
        "session_id": binding["session_id"],
        "target": binding["target"],
        "target_epoch": binding["target_epoch"],
        "plan_hash": binding["plan_hash"],
        "fingerprint": binding["fingerprint"],
        "plan_fingerprint": binding["fingerprint"],
        "invalidated": bool(revoked),
        "downgraded": bool(revoked),
        "revoked_records": len(revoked),
        "gate_bypassed": False,
    }
    _gate.record_oracle(ctx, record)
    return len(revoked)


# --------------------------------------------------------------------------- #
# actions
# --------------------------------------------------------------------------- #
async def _action_plan(ctx: Any, **kw: Any) -> str:
    try:
        plan, st = _make_plan(ctx, kw)
    except ValueError as exc:
        return f"ERROR: 参数 {exc}"
    except Exception as exc:                                      # noqa: BLE001
        return f"ERROR: 创建 oracle_auto 计划失败：{type(exc).__name__}: {exc}"
    existing_st, _ = _load_state(ctx)
    if existing_st is not None and _gate.plan_hash(existing_st["plan"]) == _gate.plan_hash(plan):
        return (_plan_text(existing_st)
                + "\n注意：相同 target+predicate+plan_hash 已有计划，已保留原对照/提取进度（未重置、未发探测）。")
    if not _put_state(ctx, st):
        return "ERROR: 当前上下文没有 task_memo，oracle_auto 状态无法登记"
    text = _plan_text(st)
    c_target, c_pred, c_hash, c_key = _auto_cache_identity(plan)
    cached = _gate.get_cached_result(ctx, target=c_target, predicate=c_pred, plan_hash=c_hash)
    if cached is not None:
        text += (f"\n注意：相同 target+predicate+plan_hash 已有缓存结果（cache_key={c_key}，"
                 f"stable={bool(cached.get('stable'))}）；下次 action=\"run\" 会返回 duplicate_result，"
                 "不重复探测。")
    return text


def _make_plan(ctx: Any, kw: Mapping[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    transport = _transport_from(kw)
    kind = str(transport["oracle_type"])
    positive = str(kw.get("positive") or "")
    negative = str(kw.get("negative") or "")
    match = str(kw.get("match") or "")
    predicate = str(kw.get("predicate") or "")
    template = str(transport.get("template") or "")
    _check_control_args(transport, positive=positive, negative=negative, predicate=predicate)
    modes = _parse_modes(kw.get("modes"), match=match)
    mode_params = _parse_mode_params(kw.get("mode_params"))
    if match and "file" in modes:
        file_params = mode_params.setdefault("file", {})
        if not file_params.get("marker"):
            file_params["marker"] = match
    condition_pair = _parse_condition_pair(kw.get("condition_pair"))
    repeats = max(int(_oa.MIN_REPEATS),
                  min(int(_oa.MAX_REPEATS), _as_int(kw.get("repeats"), _oa.DEFAULT_REPEATS)
                      or int(_oa.DEFAULT_REPEATS)))
    max_repeats = max(repeats,
                      min(int(getattr(_oa, "HARD_MAX_REPEATS", 10)),
                          _as_int(kw.get("max_repeats"), int(_oa.MAX_REPEATS))
                          or int(_oa.MAX_REPEATS)))
    charset = str(kw.get("charset") or kw.get("characters") or "")
    extraction: dict[str, Any] = {
        "strategy": str(kw.get("extraction_strategy") or kw.get("strategy") or "fixed-prefix"),
        "prefix": str(kw.get("prefix") or ""),
        "target_file": str(transport.get("target_file") or "/flag"),
        "probe_template": str(kw.get("probe_template") or ""),
        "max_length": _as_int(kw.get("max_length"), 0) or int(_oa.DEFAULT_MAX_LENGTH),
        "expected_length": max(0, _as_int(kw.get("expected_length"), 0)),
        "stop_suffix": str(kw.get("stop_suffix") or ""),
        "chunk_size": _as_int(kw.get("chunk_size"), 0) or int(_oa.DEFAULT_CHUNK_SIZE),
        "max_total_candidates": (_as_int(kw.get("max_total_candidates"), 0)
                                 or int(_oa.DEFAULT_MAX_TOTAL_CANDIDATES)),
    }
    if charset:
        extraction["charset"] = charset
    target_epoch = str(kw.get("target_epoch") or "")
    epoch_target = _epoch_target(kind, transport, template=template,
                                 target=str(kw.get("target") or "/flag"),
                                 positive=positive, negative=negative)
    session_id = _session_id(ctx)
    plan = _oa.plan_experiment(
        session_id=session_id, target=epoch_target, target_epoch=target_epoch,
        predicate=predicate, template=template, positive=positive, negative=negative,
        modes=modes, mode_params=mode_params or None,
        condition_pair=condition_pair, repeats=repeats, max_repeats=max_repeats,
        extraction=extraction, metadata={"oracle_type": kind, "auto": True},
    )
    scopes = _plan_scopes(kind, transport, template=template,
                          positive=positive, negative=negative)
    now = time.time()
    st: dict[str, Any] = {
        "kind": "oracle_auto.runtime",
        "version": 1,
        "plan": plan,
        # convenience mirror of plan["extraction"] (same mutable dict object)
        "extraction": plan["extraction"],
        "epoch": plan["epoch"],
        "transport": transport,
        "scopes": scopes,
        "stable": False,
        "verdict": {},
        "mode": "",
        "gate_recorded": False,
        "last_chunk": None,
        "applied": [],
        "control_probes": 0,
        "extraction_probes": 0,
        "extract_calls": 0,
        "hypothesis_id": str(kw.get("hypothesis_id") or ""),
        "unstable": False,
        "exhausted": False,
        "next_action": {},
        "fallback": {},
        "retry_used": False,
        "created_at": now,
        "updated_at": now,
    }
    return plan, st


async def _action_run(ctx: Any, st: dict[str, Any], *, http_probe: Any,
                      bash_probe: Any, **kw: Any) -> str:
    plan = st["plan"]
    transport = st["transport"]
    kind = str(transport.get("oracle_type") or "http")
    if kind == "http" and http_probe is None:
        return "ERROR: 参数 http 探针不可用"
    if kind == "bash" and bash_probe is None:
        return "ERROR: 参数 bash 探针不可用"
    st["last_duplicate"] = False
    # Global loop guard: the same plan fingerprint was already blocked after
    # repeated instability.  Re-planning identical arguments cannot re-probe;
    # changing predicate/modes/mode_params/target_epoch or the hypothesis can.
    try:
        blocked_ev = await _ofb.blocked_plan(
            ctx, plan, transport,
            hypothesis_id=str(kw.get("hypothesis_id") or st.get("hypothesis_id") or ""))
    except Exception:                                             # noqa: BLE001
        blocked_ev = None
    if blocked_ev is not None:
        if blocked_ev.get("blocked"):
            lines = [
                "[Oracle Auto] 已终止重试：相同的 oracle/判据/模式组合连续不稳定，已在 hypothesis_engine "
                f"block（oracle failure #{blocked_ev.get('id')}），不重复探测。",
            ]
        else:
            lines = [
                "[Oracle Auto] 已终止重试：同一计划唯一一次 fallback 已用尽"
                f"（oracle failure #{blocked_ev.get('id')}），不重复探测；"
                "必须换 hypothesis 或换 oracle 类型。",
            ]
        lines.extend(_fallback_text({"next_action": blocked_ev.get("next_action") or {}}))
        lines.append("retry 不会绕过该 block；请改 oracle 类型/参数或换假设后重新 "
                     "action=\"plan\"|\"auto\"；oracle_gate 仍未放行。")
        lines.append("state=" + _state_json(plan))
        return "\n".join(lines)
    # Cache/dedupe: target + predicate + plan hash.  A completed run is never
    # re-probed; the one explicit retry=True is allowed to bypass the cache
    # once (the single fallback allowance for the same plan).
    cache_target, cache_pred, cache_ph, cache_key = _auto_cache_identity(plan)
    cached = _gate.get_cached_result(
        ctx, target=cache_target, predicate=cache_pred, plan_hash=cache_ph)
    retry_req = bool(kw.get("retry"))
    consume_retry = False
    if cached is not None:
        if retry_req and not cached.get("retry_used") and not st.get("retry_used"):
            consume_retry = True
        else:
            if not st.get("stable") and not st.get("verdict"):
                _hydrate_state_from_cache(ctx, st, cached)
            st["last_duplicate"] = True
            st["cache_hit"] = cache_key
            return _duplicate_auto_text(ctx, st, cached)
    # Loop guard: an exhausted plan must not be re-probed identically.  A single
    # explicit ``retry=True`` is allowed (still bounded); otherwise re-plan with
    # new parameters / a different oracle type.
    if st.get("exhausted") and not st.get("stable"):
        if not retry_req:
            lines = ["[Oracle Auto] 已终止重试：上一次运行已耗尽所有模式且未稳定，不重复探测。"]
            lines.extend(_fallback_text(st.get("fallback") or {}))
            lines.append("要改参数/换 oracle 类型请重新 run_oracle(action=\"plan\"|\"auto\", ...)；"
                         "确需重跑同一计划最多一次：run_oracle(action=\"run\", retry=True)。"
                         "oracle_gate 仍未放行。")
            lines.append("state=" + _state_json(plan))
            return "\n".join(lines)
        if st.get("retry_used"):
            return ("[Oracle Auto] 已终止重试：同一计划的显式 retry 已用尽；"
                    "请改参数重新 action=\"plan\"|\"auto\"，或按 next_action 换 oracle 类型/假设。\n"
                    "state=" + _state_json(plan))
        consume_retry = True
    if consume_retry:
        st["retry_used"] = True
        # Consume the cached retry allowance as well, so re-planning identical
        # arguments cannot bypass the one-fallback limit.
        _gate.mark_cached_retry(ctx, cache_key)
    probes = 0

    async def _probe(text: str, positive: bool = True, mode: str = "time") -> dict[str, Any]:
        nonlocal probes
        probes += 1
        return await _run_control_probe(ctx, st, http_probe, bash_probe,
                                        str(text), bool(positive), str(mode))

    try:
        async with _probe_flag(ctx):
            result = await _oa.run_experiment(
                plan, _probe, epoch=plan["epoch"], ctx=ctx,
                record=bool(kw.get("record", True)), scopes=st.get("scopes"))
    except Exception as exc:                                      # noqa: BLE001
        return f"ERROR: 运行 oracle_auto 对照失败：{type(exc).__name__}: {exc}"
    st["control_probes"] = int(st.get("control_probes") or 0) + probes
    st["verdict"] = result.get("verdict") or {}
    st["stable"] = bool(result.get("stable"))
    st["mode"] = str(result.get("mode") or "")
    st["gate_recorded"] = bool(result.get("gate_recorded"))
    st["unstable"] = not st["stable"]
    st["gate_downgraded"] = 0
    if not st["stable"] and str(result.get("code") or "") not in ("epoch_mismatch", "no_modes"):
        # A later same-plan unstable result revokes/downgrades old stable gate
        # records and appends an explicit unstable record.
        try:
            st["gate_downgraded"] = _downgrade_stable_for_plan(
                ctx, plan, result, scopes=st.get("scopes"))
        except Exception:                                         # noqa: BLE001
            st["gate_downgraded"] = 0
    try:
        fallback = await _ofb.respond_to_unstable(
            ctx, plan=plan, result=result, transport=transport,
            scopes=st.get("scopes"),
            hypothesis_id=str(kw.get("hypothesis_id") or st.get("hypothesis_id") or ""),
            fallback_type=str(kw.get("fallback_type") or ""))
    except Exception as exc:                                      # noqa: BLE001
        fallback = {
            "handled": False, "kind": "new_direction", "exhausted": False,
            "error": f"{type(exc).__name__}: {exc}",
            "next_action": {
                "kind": "new_direction", "source": "oracle_fallback",
                "action": ("Oracle 未稳定，且记录 oracle failure 时出错；不要原样重跑："
                           "改换 oracle 类型/payload/假设，oracle_gate 仍未放行。"),
                "gate_bypassed": False, "oracle_gate_open": False,
            },
            "gate_bypassed": False, "oracle_gate_open": False,
        }
    st["fallback"] = fallback
    st["next_action"] = fallback.get("next_action") or {}
    st["exhausted"] = bool(result.get("exhausted") or fallback.get("exhausted"))
    st["hypothesis_blocked"] = bool(fallback.get("hypothesis_blocked"))
    st["next_oracle_type"] = str(
        fallback.get("next_oracle_type") or fallback.get("fallback_type")
        or (st.get("next_action") or {}).get("fallback_type") or "")
    st["last_run"] = {
        "stable": st["stable"], "code": result.get("code"),
        "mode": st["mode"], "tried_modes": list(result.get("tried_modes") or []),
        "next_mode": result.get("next_mode"),
        "exhausted": bool(st.get("exhausted")),
        "next_action_kind": str((st.get("next_action") or {}).get("kind") or ""),
        "suggested_types": list(fallback.get("suggested_types") or []),
        "hypothesis_blocked": bool(st.get("hypothesis_blocked")),
        "attempts": [{"mode": v.get("mode"), "stable": bool(v.get("stable")),
                      "code": v.get("code"), "positive_ok": v.get("positive_ok"),
                      "positive_total": v.get("positive_total"),
                      "negative_ok": v.get("negative_ok"),
                      "negative_total": v.get("negative_total")}
                     for v in (result.get("attempts") or [])][-8:],
    }
    st["updated_at"] = time.time()
    run_out = _run_text(st, result)
    try:
        binding = _gate.plan_binding(plan)
        _gate.put_cached_result(ctx, {
            "key": cache_key,
            "target": cache_target,
            "predicate": cache_pred,
            "plan_hash": cache_ph,
            "session_id": binding["session_id"],
            "fingerprint": binding["fingerprint"],
            "epoch": binding["epoch"],
            "kind": "auto",
            "stable": bool(st.get("stable")),
            "classification": str(result.get("code") or ""),
            "mode": st.get("mode") or "",
            "scopes": list(st.get("scopes") or []),
            "output": run_out,
            "retry_used": bool(st.get("retry_used")),
            "gate_recorded": bool(st.get("gate_recorded")),
            "gate_downgraded": int(st.get("gate_downgraded") or 0),
            "exhausted": bool(st.get("exhausted")),
            "verdict": st.get("verdict") or {},
        })
    except Exception:                                             # noqa: BLE001
        pass
    return run_out


async def _action_chunk(ctx: Any, st: dict[str, Any], **kw: Any) -> str:
    plan = st["plan"]
    ext = plan.get("extraction") or {}
    if not st.get("stable") or not isinstance(st.get("verdict"), Mapping) \
            or not st["verdict"].get("stable"):
        return ("ERROR: 参数 oracle_auto 还没有 stable 对照记录；先 run_oracle(action=\"run\")。\n"
                "state=" + _state_json(plan))
    _apply_bound_overrides(ext, kw)
    chunk = _oa.next_extraction_chunk(plan, epoch=plan["epoch"])
    if chunk.get("ok"):
        st["last_chunk"] = chunk
        st["updated_at"] = time.time()
    return _chunk_text(st, chunk)


async def _action_apply(ctx: Any, st: dict[str, Any], **kw: Any) -> str:
    plan = st["plan"]
    ext = plan.get("extraction") or {}
    if not st.get("stable") or not isinstance(st.get("verdict"), Mapping) \
            or not st["verdict"].get("stable"):
        return ("ERROR: 参数 oracle_auto 还没有 stable 对照记录；先 run_oracle(action=\"run\")。\n"
                "state=" + _state_json(plan))
    chunk = st.get("last_chunk")
    if not isinstance(chunk, Mapping) or not chunk.get("candidates"):
        return ("ERROR: 参数 没有待提交的 chunk；先 run_oracle(action=\"chunk\") 取一批候选。\n"
                "state=" + _state_json(plan))
    requested = _as_int(kw.get("chunk_index"), 0)
    if requested and requested != int(chunk.get("chunk_index") or 0):
        return ("ERROR: 参数 chunk_index 与当前待提交 chunk 不一致（stale）；"
                "重新 action=\"chunk\"。\nstate=" + _state_json(plan))
    parsed = _parse_hits(kw.get("hits"))
    applied = _oa.apply_extraction_chunk(plan, chunk, parsed, epoch=plan["epoch"])
    if not applied.get("ok"):
        code = str(applied.get("code") or "")
        if code != "invalid_hits":
            st["last_chunk"] = None
        return ("ERROR: 参数 apply 被拒绝（" + code + "）：" + _short(applied.get("reason"), 240)
                + "\nstate=" + _state_json(plan))
    st["last_chunk"] = None
    record = {"ok": True, "code": applied.get("code"),
              "chunk_index": chunk.get("chunk_index"),
              "hits": list(applied.get("hits") or []),
              "status": applied.get("status"), "result": applied.get("result") or "",
              "reason": applied.get("reason") or ""}
    st["applied"] = (list(st.get("applied") or []) + [record])[-20:]
    st["updated_at"] = time.time()
    lines = [f"[Oracle Auto] apply chunk #{chunk.get('chunk_index')}：hits={record['hits']} "
             f"status={applied.get('status')} result={applied.get('result')!r} "
             f"reason={_short(applied.get('reason'), 200)}",
             "state=" + _state_json(plan),
             _next_hint(plan, stable=True)]
    return "\n".join(lines)


def _status_text(ctx: Any) -> str:
    st = _get_state(ctx)
    if st is None or not isinstance(st.get("plan"), dict):
        return ("[Oracle Auto] 尚无计划（task_memo[\"oracle_auto\"] 为空）。"
                "用 run_oracle(action=\"plan\"|\"auto\", ...) 开始。")
    plan = st["plan"]
    transport = st.get("transport") or {}
    lines = [
        "[Oracle Auto] 状态：",
        f"predicate={_short(plan.get('predicate'), 160)}",
        f"epoch={plan.get('epoch')} target={plan.get('target')} "
        f"oracle_type={transport.get('oracle_type')} repeats={plan.get('repeats')}",
        f"plan_hash={_gate.plan_hash(plan)} "
        f"fingerprint={_gate.plan_binding(plan)['fingerprint']} "
        f"session_id={plan.get('session_id')}",
        f"stable={bool(st.get('stable'))} mode={st.get('mode') or '-'} "
        f"gate_recorded={bool(st.get('gate_recorded'))} "
        f"control_probes={int(st.get('control_probes') or 0)} "
        f"extraction_probes={int(st.get('extraction_probes') or 0)}",
        f"last_chunk_pending={bool(st.get('last_chunk'))} "
        f"last_chunk_index={(st.get('last_chunk') or {}).get('chunk_index', '-')}",
        "state=" + _state_json(plan),
    ]
    if isinstance(st.get("last_run"), Mapping):
        lines.append("last_run=" + json.dumps(st["last_run"], ensure_ascii=False, default=str))
    if st.get("unstable") or st.get("exhausted"):
        lines.append(f"unstable={bool(st.get('unstable'))} exhausted={bool(st.get('exhausted'))} "
                     f"hypothesis_blocked={bool(st.get('hypothesis_blocked'))}")
        lines.extend(_fallback_text(st.get("fallback") or {}))
    if isinstance(st.get("applied"), list) and st["applied"]:
        lines.append("last_applied=" + json.dumps(st["applied"][-2:], ensure_ascii=False,
                                                   default=str))
    lines.append(_next_hint(plan, stable=bool(st.get("stable")),
                            exhausted=bool(st.get("exhausted"))))
    return "\n".join(lines)


def _reset_text(ctx: Any) -> str:
    memo = _memo(ctx)
    if memo is not None:
        memo.pop(AUTO_MEMO_KEY, None)
    return "[Oracle Auto] 已清除 oracle_auto 计划/提取状态（oracle_gate 已记录的历史对照不受影响）。"


# --------------------------------------------------------------------------- #
# entry point used by oracle_gate.run_oracle_tool
# --------------------------------------------------------------------------- #
async def run_action(ctx: Any, action: str = "auto", *, http_probe: Any = None,
                     bash_probe: Any = None, **kw: Any) -> str:
    """Dispatch one ``run_oracle(action=...)`` request."""
    act = str(action or "auto").strip().lower() or "auto"
    if act == "validate":
        act = "run"
    if act not in AUTO_ACTIONS:
        return ("ERROR: 参数 action 只能是 control（默认，兼容旧用法）或 "
                + "/".join(sorted(AUTO_ACTIONS)))
    pre_err = preflight_action(ctx, act, **kw)
    if pre_err:
        return pre_err
    if act == "reset":
        return _reset_text(ctx)
    if act == "status":
        return _status_text(ctx)
    if act == "plan":
        return await _action_plan(ctx, **kw)
    if act == "auto":
        existing = _get_state(ctx)
        has_plan_args = bool(str(kw.get("predicate") or "").strip())
        if existing is not None and not has_plan_args:
            st, why = _load_state(ctx)
            if st is None:
                return "ERROR: " + why
        else:
            try:
                _plan, st_new = _make_plan(ctx, kw)
            except ValueError as exc:
                return f"ERROR: 参数 {exc}"
            except Exception as exc:                              # noqa: BLE001
                return f"ERROR: 创建 oracle_auto 计划失败：{type(exc).__name__}: {exc}"
            existing_st, _ = _load_state(ctx) if existing is not None else (None, "")
            same_plan = bool(
                existing_st is not None
                and _gate.plan_hash(existing_st["plan"]) == _gate.plan_hash(st_new["plan"]))
            if same_plan:
                # Same target+predicate+plan hash: keep extraction progress and
                # gate state instead of replacing it with a fresh plan.
                st = existing_st
            else:
                # Dedupe before replacing any existing state: a cached result is
                # returned as duplicate_result without probing or state churn.
                c_target, c_pred, c_hash, _ckey = _auto_cache_identity(st_new["plan"])
                cached = _gate.get_cached_result(
                    ctx, target=c_target, predicate=c_pred, plan_hash=c_hash)
                if cached is not None and not (
                        bool(kw.get("retry")) and not cached.get("retry_used")
                        and not st_new.get("retry_used")):
                    if existing is None and _hydrate_state_from_cache(ctx, st_new, cached):
                        if _put_state(ctx, st_new):
                            return _duplicate_auto_text(ctx, st_new, cached)
                    return _duplicate_auto_text(ctx, st_new, cached)
                if not _put_state(ctx, st_new):
                    return "ERROR: 当前上下文没有 task_memo，oracle_auto 状态无法登记"
                st = st_new
        run_out = await _action_run(ctx, st, http_probe=http_probe, bash_probe=bash_probe, **kw)
        if st.get("last_duplicate") or not st.get("stable"):
            return run_out
        ext_out = await _action_extract(ctx, st, http_probe=http_probe,
                                        bash_probe=bash_probe, **kw)
        return run_out + "\n\n" + ext_out
    st, why = _load_state(ctx)
    if st is None:
        return "ERROR: " + why
    if act == "run":
        return await _action_run(ctx, st, http_probe=http_probe, bash_probe=bash_probe, **kw)
    if act == "extract":
        return await _action_extract(ctx, st, http_probe=http_probe,
                                     bash_probe=bash_probe, **kw)
    if act == "chunk":
        return await _action_chunk(ctx, st, **kw)
    if act == "apply":
        return await _action_apply(ctx, st, **kw)
    return "ERROR: 参数 action 不支持：" + act


__all__ = ["AUTO_MEMO_KEY", "AUTO_ACTIONS", "SUPPORTED_AUTO_MODES", "run_action",
           "get_auto_state", "get_extraction_state"]
