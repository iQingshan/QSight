"""通用 API/请求体探测（JSON / form）。

不是 JSON 专用：先识别 content-type 和请求体，再按字段做缺失/空值/类型变异。
所有真实请求都经过 worker 的 http_request，因此范围校验、凭据、只读安全、
台账去重不会因为新增工具而绕过。
"""

from __future__ import annotations

import copy
import contextlib
import json
import re
from typing import Any
from urllib.parse import parse_qsl, urlencode


def json_schema(value: Any, depth: int = 0) -> Any:
    """给模型看的轻量 schema，不追求完整 JSON Schema。"""
    if depth > 3:
        return "any"
    if isinstance(value, dict):
        return {"type": "object",
                "keys": {str(k): json_schema(v, depth + 1) for k, v in list(value.items())[:40]}}
    if isinstance(value, list):
        return {"type": "array",
                "items": json_schema(value[0], depth + 1) if value else "any"}
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int):
        return "int"
    if isinstance(value, float):
        return "float"
    if value is None:
        return "null"
    return "str"


def _paths(obj: Any, prefix: str = "$", depth: int = 0) -> list[tuple[str, Any]]:
    out: list[tuple[str, Any]] = []
    if isinstance(obj, dict) and depth <= 2:
        for k, v in list(obj.items())[:60]:
            path = f"{prefix}.{k}" if prefix != "$" else f"$.{k}"
            out.append((path, v))
            if isinstance(v, (dict, list)) and depth < 2:
                out.extend(_paths(v, path, depth + 1))
    return out


def _parts(path: str) -> list[str]:
    return [p for p in path.lstrip("$").split(".") if p]


def _get(obj: Any, path: str) -> Any:
    cur = obj
    for p in _parts(path):
        if not isinstance(cur, dict) or p not in cur:
            return None
        cur = cur[p]
    return cur


def _set(obj: Any, path: str, value: Any) -> bool:
    parts = _parts(path)
    if not parts:
        return False
    cur = obj
    for p in parts[:-1]:
        if not isinstance(cur, dict) or p not in cur:
            return False
        cur = cur[p]
    if not isinstance(cur, dict):
        return False
    cur[parts[-1]] = value
    return True


def _del(obj: Any, path: str) -> bool:
    parts = _parts(path)
    if not parts:
        return False
    cur = obj
    for p in parts[:-1]:
        if not isinstance(cur, dict) or p not in cur:
            return False
        cur = cur[p]
    if isinstance(cur, dict) and parts[-1] in cur:
        del cur[parts[-1]]
        return True
    return False


_SENSITIVE = re.compile(
    r"(role|admin|isadmin|permission|owner|companyid|tenantid|userid|account|status|"
    r"verified|approved|balance|price|amount|quota)", re.I)


def _type_swap(value: Any) -> Any:
    if isinstance(value, bool):
        return not value
    if isinstance(value, int):
        return "1"
    if isinstance(value, str):
        return 1
    if isinstance(value, list):
        return {}
    if isinstance(value, dict):
        return []
    return "1"


def _mutations(base: Any, keys: list[str], *, mass: bool = False,
               limit: int = 10) -> list[tuple[str, Any]]:
    out: list[tuple[str, Any]] = []
    for path, val in _paths(base):
        if keys and not any(k == path or k == path.split(".")[-1] or k in path for k in keys):
            continue
        forms: list[tuple[str, Any]] = []
        b = copy.deepcopy(base)
        if _del(b, path):
            forms.append((f"missing:{path}", b))
        b = copy.deepcopy(base)
        if _set(b, path, None):
            forms.append((f"null:{path}", b))
        b = copy.deepcopy(base)
        if _set(b, path, _type_swap(val)):
            forms.append((f"type:{path}", b))
        if mass and _SENSITIVE.search(path):
            b = copy.deepcopy(base)
            if _set(b, path, "admin"):
                forms.append((f"mass-admin:{path}", b))
            b = copy.deepcopy(base)
            if _set(b, path, 1):
                forms.append((f"mass-1:{path}", b))
        out.extend(forms)
        if len(out) >= limit:
            break
    return out[:limit]


def _form_mutations(body: str, keys: list[str], *, limit: int = 8) -> list[tuple[str, str]]:
    pairs = parse_qsl(body, keep_blank_values=True)
    out: list[tuple[str, str]] = []
    for k, v in pairs:
        if keys and not any(x == k or x in k for x in keys):
            continue
        out.append((f"missing:{k}", urlencode([(a, b) for a, b in pairs if a != k])))
        out.append((f"empty:{k}", urlencode([(a, "" if a == k else b) for a, b in pairs])))
        if len(out) >= limit:
            break
    return out[:limit]


def _status_len(text: str) -> tuple[str, str]:
    m = re.search(r"HTTP (\d{3})（(\d+)B", str(text))
    if m:
        return m.group(1), m.group(2)
    m2 = re.search(r"HTTP (\d{3})", str(text))
    return (m2.group(1) if m2 else "ERR"), ""


def _exchange_id(text: str) -> int:
    m = re.search(r"exchange#(\d+)", str(text))
    return int(m.group(1)) if m else 0


async def probe_api(ctx: Any, http_request: Any, *, url: str = "",
                    method: str = "POST", body: str = "",
                    content_type: str = "application/json", keys: list[str] | None = None,
                    credential_id: int = 0, mode: str = "safe",
                    limit: int = 8, timeout_s: int = 20) -> str:
    """探测请求体字段，并输出响应 schema / 差异表。"""
    url = str(url or "").strip()
    if not url:
        return "ERROR: 需要 url"
    ct = str(content_type or "application/json").lower().strip()
    if "json" in ct:
        ct = "application/json"
    elif "form" in ct or "urlencoded" in ct:
        ct = "application/x-www-form-urlencoded"
    keys = [str(k) for k in (keys or []) if str(k).strip()]
    body_text = str(body or "")
    if method.upper() != "GET" and ct == "application/json" and not body_text.strip():
        body_text = "{}"
    baseline = await http_request(url=url, method=method, body=body_text,
                                  headers={"Content-Type": ct},
                                  credential_id=int(credential_id or 0),
                                  timeout_s=int(timeout_s or 20),
                                  detail="full")
    st0, ln0 = _status_len(baseline)
    eid = _exchange_id(baseline)
    resp_text = ""
    if eid:
        with contextlib.suppress(Exception):
            row = await ctx.store._fetchone(
                "SELECT resp_body FROM exchanges WHERE id=? AND task_id=?",
                (eid, ctx.task_id))
            resp_text = str(row["resp_body"] or "") if row else ""
    resp_obj: Any = None
    if resp_text:
        with contextlib.suppress(Exception):
            resp_obj = json.loads(resp_text)
    schema_txt = json.dumps(json_schema(resp_obj), ensure_ascii=False)[:2200] if resp_obj is not None else ""
    head = (f"## API 组件探测：{url[:120]}\n"
            f"基线：{method.upper()} · {ct} · HTTP {st0}{(' ' + ln0 + 'B') if ln0 else ''}"
            + (f"\n响应 schema：`{schema_txt}`" if schema_txt else
               "\n响应不是 JSON；可继续用 `probe_format` 判断请求形态。")
            + "\n字段名请用 200/明确 schema 验证；429/400 不能当作字段接受证据。")
    if str(mode).lower() == "schema" or not body_text.strip():
        return head + "\n\n要测字段：给 `body`（JSON/form）并再跑一次，mode=safe 或 mass。"
    if "json" in ct:
        try:
            base_obj = json.loads(body_text)
        except Exception as exc:  # noqa: BLE001
            return head + f"\n\nERROR: body 不是合法 JSON（{type(exc).__name__}）；先修模板。"
        if not isinstance(base_obj, dict):
            return head + "\n\n只有顶层 JSON object 做字段级探测；当前 body 不是 object。"
        muts = _mutations(base_obj, keys, mass=(str(mode).lower() == "mass"),
                          limit=max(1, min(20, int(limit or 8))))
        bodies = [(name, json.dumps(obj, ensure_ascii=False)) for name, obj in muts]
    else:
        if ct != "application/x-www-form-urlencoded":
            return head + "\n\n当前只支持 JSON/form 请求体探测。"
        muts_form = _form_mutations(body_text, keys,
                                    limit=max(1, min(20, int(limit or 8))))
        bodies = list(muts_form)
    rows: list[str] = []
    odd: list[str] = []
    for name, payload in bodies:
        out = await http_request(url=url, method=method, body=payload,
                                 headers={"Content-Type": ct},
                                 credential_id=int(credential_id or 0),
                                 timeout_s=int(timeout_s or 20), detail="summary")
        st, ln = _status_len(out)
        diff = "**不同**" if (st, ln) != (st0, ln0) else "一致"
        rows.append(f"| `{name}` | {st} | {ln} | {diff} |")
        if diff != "一致":
            odd.append(f"- `{name}` → {st} {ln}B")
    table = ["| 变体 | 状态 | 长度 | 与基线 |", "|---|---|---|---|"] + rows
    tail = ("\n\n**离群变体**：\n" + "\n".join(odd[:8])) if odd else (
        "\n\n字段级变体响应一致：这个请求体接口在这些字段上没发现差异。"
        "继续换字段（嵌套/数组/对象 id）、换身份、换 content-type。")
    if odd:
        with contextlib.suppress(Exception):
            ctx.extra["api_odd"] = list(odd[:8])
        tail += "\n\n若离群出现他人数据/权限变化/业务字段变化，写 `report_finding`；" \
                "只出现错误形态/长度变化时，先当候选并用 `verify_http` 复核。"
    return head + "\n\n" + "\n".join(table) + tail
