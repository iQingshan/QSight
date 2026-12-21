"""通用默认口令/校验位规则逆推（纯计算工具，不发目标请求）。

给定若干样本的输入字段与目标输出，搜索简单的一元/二元公式，输出能匹配全部
样本的候选规则，并生成目标账号的候选。它是“候选”，不是已验证凭据；worker
必须再通过 PoW/登录接口验证。
"""

from __future__ import annotations

import hashlib
import re
from typing import Any

_CS = "0123456789abcdefghijklmnopqrstuvwxyz"
_DATE_RE = re.compile(r"(\d{4})-(\d{2})-(\d{2})")


def _int(v: Any) -> int | None:
    try:
        return int(str(v))
    except Exception:
        return None


def _digit_sum(v: Any) -> int:
    return sum(ord(c) - 48 for c in str(v or "") if c.isdigit())


def _date_parts(v: Any) -> dict[str, int]:
    m = _DATE_RE.search(str(v or ""))
    if not m:
        return {}
    y, mo, d = (int(x) for x in m.groups())
    yy = y % 100
    # day of year: deterministic, no locale
    import datetime as _dt

    try:
        doy = _dt.date(y, mo, d).timetuple().tm_yday
    except Exception:
        doy = 0
    return {
        "year": y, "month": mo, "day": d, "yy": yy,
        "yymmdd": yy * 10000 + mo * 100 + d,
        "mmddyy": mo * 10000 + d * 100 + yy,
        "mmdd": mo * 100 + d, "md": mo + d, "doy": doy,
        "date_sum": _digit_sum(f"{y:04d}{mo:02d}{d:02d}"),
    }


def _features(row: dict[str, Any]) -> dict[str, int]:
    out: dict[str, int] = {}
    for k, raw in row.items():
        if k in ("output", "initial_password", "password"):
            continue
        name = str(k)
        s = str(raw or "")
        out[f"{name}.digit_sum"] = _digit_sum(s)
        out[f"{name}.len"] = len(s)
        iv = _int(s)
        if iv is not None:
            out[f"{name}.int"] = iv
            out[f"{name}.mod36"] = abs(iv) % 36
            try:
                out[f"{name}.b36_val"] = int(s, 36)
            except Exception:
                pass
        out[f"{name}.ord_sum"] = sum(ord(c) for c in s[:80])
        for dk, dv in _date_parts(s).items():
            out[f"{name}.{dk}"] = dv
        # hash/checksum style features (integer mod 36)
        for alg in ("md5", "sha1", "sha256"):
            out[f"{name}.{alg}_mod36"] = int(
                hashlib.new(alg, s.encode("utf-8")).hexdigest()[:12], 16) % 36
    return out


def _rules(features: list[dict[str, int]], output: list[str],
           *, max_hits: int = 6) -> list[dict[str, Any]]:
    """对输出每个字符搜索公式；每个位置保留前 max_hits 个命中规则。"""
    if not features:
        return []
    keys = sorted(set.intersection(*(set(f) for f in features)))
    if not keys:
        return []
    names = []
    for p in range(max(len(x) for x in output)):
        if any(len(x) <= p for x in output):
            break
        want = [x[p].lower() for x in output]
        hits: list[dict[str, Any]] = []
        def check(desc: str, vals: list[int]) -> None:
            if len(hits) >= max_hits:
                return
            got = [_CS[(v % 36)] if v >= 0 else _CS[v % 36] for v in vals]
            if got == want:
                hits.append({"pos": p, "rule": desc,
                             "values": vals, "chars": got})
        # unary: f (+/-/*/^ constant)
        for k in keys:
            vals = [f[k] for f in features]
            for c in range(0, 37):
                for op, fn in (("", lambda x, c=c: x),
                               ("+", lambda x, c=c: x + c),
                               ("-", lambda x, c=c: x - c),
                               ("*", lambda x, c=c: x * c),
                               ("^", lambda x, c=c: x ^ c)):
                    check(f"{k}{op}{c}" if op else k, [fn(v) for v in vals])
        # pair: a op b (+ constant)
        for i, a in enumerate(keys[:36]):
            for b in keys[i + 1:36]:
                va = [f[a] for f in features]
                vb = [f[b] for f in features]
                for c in (0, 1, 2, 3, 7, 11, 13, 17, 19, 23, 31, 36):
                    for op, fn in (("+", lambda x, y, c=c: x + y + c),
                                   ("-", lambda x, y, c=c: x - y + c),
                                   ("*", lambda x, y, c=c: x * y + c),
                                   ("^", lambda x, y, c=c: (x ^ y) + c)):
                        check(f"({a}{op}{b})+{c}",
                              [fn(x, y) for x, y in zip(va, vb)])
        names.append(hits)
    return [h for group in names for h in group]


async def credential_rule_infer(ctx: Any, *, samples: Any = None, targets: Any = None,
                                output_key: str = "output",
                                max_candidates: int = 8) -> str:
    """从样例逆推校验位/口令规则并生成候选。"""
    _s = [dict(x) for x in (samples or []) if isinstance(x, dict)]
    _t = [dict(x) for x in (targets or []) if isinstance(x, dict)]
    if not _s:
        return "ERROR: 需要 samples=[{输入字段..., output:'校验位/片段'}]"
    out_key = str(output_key or "output")
    outs = [str(x.get(out_key) or x.get("initial_password") or x.get("password") or "")
            for x in _s]
    if any(not x for x in outs):
        return "ERROR: samples 每项需要 output（要逆推的校验位/片段）"
    # samples 里的 output 不应作为特征输入
    feats = [_features({k: v for k, v in x.items() if k != out_key}) for x in _s]
    hits = _rules(feats, outs)
    if not hits:
        return ("未找到能同时匹配所有样例的简单公式。\n"
                "这说明校验位可能是复杂哈希/隐藏密钥；请补充更多样例或换数据源，"
                "不要把未能证明的猜测提交为 finding/flag。")
    # 每个位置一个最佳规则（先出现的优先）
    by_pos: dict[int, dict[str, Any]] = {}
    for h in hits:
        by_pos.setdefault(int(h["pos"]), h)
    lines = [f"匹配到 {len(by_pos)} 个输出位置规则（候选，需真实登录验证）："]
    for p in sorted(by_pos):
        h = by_pos[p]
        lines.append(f"- 第 {p + 1} 位: `{h['rule']}` → `{''.join(h['chars'])}`")
    if _t:
        need = [p for p in range(len(outs[0])) if p not in by_pos]
        if need:
            lines.append(f"- ⚠ 位置 {need} 未找到规则，不能生成完整候选")
        else:
            tfeats = [_features(x) for x in _t]
            lines.append("目标候选：")
            for row, tf in zip(_t, tfeats):
                # 用匹配到的规则描述无法直接 eval；改用每个位置的命中的公式复算。
                chars = []
                for p in range(len(outs[0])):
                    h = by_pos[p]
                    vals = [_eval_rule(str(h["rule"]), x) for x in [tf]]
                    if vals and vals[0] is not None:
                        chars.append(_CS[int(vals[0]) % 36])
                    else:
                        chars.append("?")
                lines.append(f"- {row} → `{''.join(chars)}`")
    lines.append("请用 `/api/login` + PoW/会话验证；429 时退避，不要把候选当成功。")
    return "\n".join(lines)[:8000]


def _eval_rule(rule: str, feats: dict[str, int]) -> int | None:
    """解析本模块生成的简单规则字符串（避免 eval 任意输入）。"""
    m = re.fullmatch(r"\(([^()+\-*^]+)([+\-*^])([^()+\-*^]+)\)\+(\d+)", rule)
    if m:
        a, op, b, c = m.group(1), m.group(2), m.group(3), int(m.group(4))
        if a not in feats or b not in feats:
            return None
        x, y = int(feats[a]), int(feats[b])
        v = {"+": x + y + c, "-": x - y + c,
             "*": x * y + c, "^": (x ^ y) + c}[op]
        return v
    m = re.fullmatch(r"([^()+\-*^]+)([+\-*^])(\d+)", rule)
    if m:
        a, op, c = m.group(1), m.group(2), int(m.group(3))
        if a not in feats:
            return None
        x, c = int(feats[a]), int(c)
        return {"+": x + c, "-": x - c, "*": x * c, "^": x ^ c}[op]
    if rule in feats:
        return int(feats[rule])
    return None
