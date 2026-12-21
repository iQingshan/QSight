"""docs/360 P0-3：覆盖矩阵 —— endpoint × auth_state × parameter × method × technique。

为什么需要
----------
旧 ``coverage.matrix()`` 只记"某端点打过没有 / 8 个维度布尔值"：一次 404 路径猜测
、一次 baseline GET、一次真正的 SQLi 正反对照都算"已测"；身份覆盖 (`identity`)
只是把匿名与带凭据请求混在一起，**没有单独算认证覆盖**；也没有区分：

* ``untested``      —— 该组合从未测过；
* ``negative``      —— 测过（有请求/负证据）但没有 candidate/verified 正向结论；
* ``candidate``     —— 该组合有 candidate/unverified/suspect finding；
* ``verified``      —— 该组合有 proof-backed verified finding；
* ``not_applicable``—— 该组合不适用（如无参数时做参数注入、GET 时做 body 探针）。

本模块是**只读投影**：不改库、不派单、不写 finding。输出：

``build_matrix(store, task_id)`` -> JSON-able dict
    ``endpoints`` / ``cells`` / ``auth_coverage`` / ``gaps`` / ``techniques`` ...
``summarize_matrix(matrix)`` -> 计数 + 端点覆盖 + 认证覆盖（单独）+ 缺口
``render(matrix, limit=..., max_chars=...)`` -> 给 planner 的紧凑文本
``planner_context(store, task_id, ...)`` -> async 便捷入口（lead 接线用）

CLI::

    python -m qsight.core.coverage_matrix summary --db data/qsight.db --task-id t_xxx
    python -m qsight.core.coverage_matrix matrix  --db data/qsight.db --task-id t_xxx --out matrix.json
    python -m qsight.core.coverage_matrix planner --db data/qsight.db --task-id t_xxx

设计要点
--------
* **auth_state** 独立轴：``anonymous``（请求无 Cookie/Authorization 等认证头）、
  ``authenticated``（带认证头，含 ``credential:N``）、``unknown``（finding/负证据
  没写身份时的诚实兜底）。认证覆盖单独用 ``auth_coverage`` 计算：匿名覆盖率、
  认证覆盖率、以及"匿名+认证双身份对照"覆盖率，不混进端点覆盖率。
* **technique** 采用测试手法分类（与 ``coverage.DIMS`` / 负证据 dimensions 对齐）：
  baseline / parameter_probe / body_probe / identity_contrast / method_variant /
  encoding_variant / injection / file_probe / business_logic / exposure。
  finding 的漏洞族映射到最接近的手法（SQLi/SSRF/RCE→injection，
  文件读写/删除→file_probe，越权→identity_contrast，敏感字段→exposure）。
* **status** 取最强证据：verified > candidate > negative > untested；模板生成的
  not_applicable 只在没有任何观测/发现时填充。
* exchange 推出的 negative 是"发过该组合请求、无正向 finding"（置信度 0.4）；
  negative evidence 台账 / 显式 not_reproduced/discarded finding 置信度更高。
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import re
import sqlite3
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence
from urllib.parse import parse_qs, urlsplit

from qsight.db.rows import _finding_identity, _finding_parse_params

__all__ = [
    "AUTH_STATES",
    "AUTH_STATES_ALL",
    "STATUSES",
    "TECHNIQUES",
    "DIM_TO_TECHNIQUE",
    "TECHNIQUE_LABEL",
    "build_matrix",
    "build_matrix_from_rows",
    "summarize_matrix",
    "render",
    "planner_context",
    "planner_snippet",
    "planner_context_snippet",
    "main",
]

AUTH_STATES = ("anonymous", "authenticated")
AUTH_STATES_ALL = ("anonymous", "authenticated", "unknown")
STATUSES = ("untested", "negative", "candidate", "verified", "not_applicable")
TECHNIQUES = (
    "baseline", "parameter_probe", "body_probe", "identity_contrast",
    "method_variant", "encoding_variant", "injection", "file_probe",
    "destructive_action", "business_logic", "exposure",
)
TECHNIQUE_LABEL = {
    "baseline": "基线",
    "parameter_probe": "参数探针",
    "body_probe": "请求体",
    "identity_contrast": "身份对照",
    "method_variant": "方法变体",
    "encoding_variant": "编码变体",
    "injection": "注入类",
    "file_probe": "文件类",
    "destructive_action": "破坏性动作",
    "business_logic": "业务动作",
    "exposure": "响应暴露",
}
DIM_TO_TECHNIQUE = {
    "baseline": "baseline",
    "params": "parameter_probe",
    "body": "body_probe",
    "identity": "identity_contrast",
    "method": "method_variant",
    "encoding": "encoding_variant",
    "inject": "injection",
    "file": "file_probe",
    "business": "business_logic",
}
_STATUS_RANK = {"not_applicable": -1, "untested": 0, "negative": 1,
                "candidate": 2, "verified": 3}
_ACTIVE_STATUSES = frozenset({"negative", "candidate", "verified"})
_TECH_PRIORITY = {
    "identity_contrast": 92, "injection": 90, "baseline": 86,
    "parameter_probe": 82, "file_probe": 80, "destructive_action": 84,
    "business_logic": 76,
    "body_probe": 70, "method_variant": 64, "encoding_variant": 60,
    "exposure": 56,
}
_TECH_ACTION = {
    "baseline": "先发一条无参数基线请求，记录状态码/长度/关键字段。",
    "parameter_probe": "给该参数做普通值/边界值/类型变化对照。",
    "body_probe": "用 form/JSON 请求体各重放一次，与无 body 基线对照。",
    "identity_contrast": "换匿名/低权/高权身份对同一请求做对照并保存证据。",
    "method_variant": "换 GET/POST/PUT/DELETE 等方法重放同一请求。",
    "encoding_variant": "对参数/路径做编码变体（%2e/%2f/%27 等）对照。",
    "injection": "对有差异的参数做注入正反对照（布尔/时间/回显/oracle）。",
    "file_probe": "围绕文件/路径/导出/上传参数做读取/越权/穿越对照。",
    "destructive_action": "用自有临时标记对象验证写/删/改动作是否越权，记录前后状态；不要动业务数据。",
    "business_logic": "按真实业务前置→动作→结果走一遍状态机/竞态。",
    "exposure": "检查响应是否真的返回非占位敏感值（不是字段名/页面文案）。",
}

_AUTH_HEADER_RE = re.compile(
    r"(?im)^\s*(?:cookie|authorization|proxy-authorization|x-api-key|"
    r"x-auth-token|x-access-token|token)\s*:\s*(\S.*?)\s*$")
_INJECTION_MARK_RE = re.compile(
    r"(?:'|%27|%2527|\bor\b\s+\d+\s*=\s*\d+|1\s*=\s*1|sleep\s*\(|benchmark\s*\(|"
    r"union\s+select|<script|%3cscript|\.\./|%2e%2e|\{\{|\$\{|"
    r";\s*(?:id|whoami|ls|cat)\b|\|\s*(?:id|whoami|ls|cat)\b|"
    r"file://|gopher://|dict://)", re.I)
_FILE_HINT_RE = re.compile(
    r"(?:^|/)(?:files?|upload|uploads|download|export|import|backup|backups|"
    r"attachments?|templates?|readfile|read_file)(?:/|$)|"
    r"\.(?:zip|tar|gz|tgz|pdf|xlsx?|docx?|conf|sql|bak|env|log)(?:$|[?#])|"
    r"(?:file|filename|filepath|path|template|attachment|dir|folder)=|"
    r"file://", re.I)
_BIZ_HINT_RE = re.compile(
    r"(?:export|import|batch|report|sync|preview|submit|approve|pay|order|"
    r"transfer|apply|cancel|reset|register|login|logout|upload|delete|create|"
    r"update|invite|role|permission|comment|checkout|withdraw|refund)", re.I)
_CRED_EVIDENCE_RE = re.compile(
    r"credential_id\s*=\s*(\d+)|credential\s*#?\s*(\d+)|凭据\s*#?\s*(\d+)|"
    r"credential:(\d+)", re.I)
_ANON_EVIDENCE_RE = re.compile(r"匿名|无凭据|未授权|未认证|anonymous|no\s+auth", re.I)
_AUTH_EVIDENCE_RE = re.compile(
    r"带凭据|已登录|登录后|捕获会话|凭据身份|authenticated|credential", re.I)
_REQUEST_LINE_RE = re.compile(
    r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+"
    r"(https?://[^\s)\]\"'<>，。；、（）`]+|/[^\s)\]\"'<>，。；、（）`]+)", re.I)


# --------------------------------------------------------------------------- #
# 小工具
# --------------------------------------------------------------------------- #
def _norm_path(value: Any) -> str:
    p = str(value or "").strip()
    if not p:
        return ""
    p = p.split("?", 1)[0].split("#", 1)[0].strip()
    if not p.startswith("/"):
        p = "/" + p
    p = re.sub(r"/+", "/", p)
    return (p.rstrip("/") or "/").lower() if p != "/" else "/"


def _auth_state_from_headers(headers: Any) -> str:
    raw = headers
    if isinstance(raw, str) and raw.strip().startswith("{"):
        with contextlib.suppress(Exception):
            obj = json.loads(raw)
            if isinstance(obj, dict):
                for k, v in obj.items():
                    if str(k).lower() in ("cookie", "authorization", "proxy-authorization",
                                          "x-api-key", "x-auth-token", "x-access-token",
                                          "token") and str(v or "").strip():
                        return "authenticated"
                return "anonymous"
    blob = str(raw or "")
    for m in _AUTH_HEADER_RE.finditer(blob):
        val = str(m.group(1) or "").strip().strip("'\"")
        if val and val.lower() not in ("none", "null", "-", "bearer", "{}", "[]"):
            return "authenticated"
    return "anonymous"


def _extract_params(method: str, url: str, body: Any) -> list[str]:
    names: list[str] = []

    def add(name: Any) -> None:
        k = str(name or "").strip().lower()
        if k and k not in names:
            names.append(k)

    raw_url = str(url or "")
    with contextlib.suppress(Exception):
        query = urlsplit(raw_url).query
        if not query and "?" in raw_url:
            query = raw_url.split("?", 1)[1].split("#", 1)[0]
        for k in parse_qs(query, keep_blank_values=True).keys():
            add(k)
    b = str(body or "").strip()
    if b:
        if b[:1] in "{[":
            with contextlib.suppress(Exception):
                obj = json.loads(b)
                if isinstance(obj, dict):
                    for k in obj.keys():
                        add(k)
                elif isinstance(obj, list) and obj and isinstance(obj[0], dict):
                    for k in obj[0].keys():
                        add(k)
        else:
            for k in re.findall(r"(?:^|&)([A-Za-z_][\w.\-\[\]]{0,64})=", b):
                add(k)
            for k in re.findall(r'name="([^"]{1,64})"', b):
                add(k)
    return names


def _finding_auth_states(evidence: str) -> list[str]:
    blob = str(evidence or "")
    out: list[str] = []
    if _CRED_EVIDENCE_RE.search(blob) or _AUTH_EVIDENCE_RE.search(blob):
        out.append("authenticated")
    if _ANON_EVIDENCE_RE.search(blob):
        out.append("anonymous")
    if not out:
        out.append("unknown")
    return out


def _evidence_request_methods(evidence: str, endpoint: str) -> list[str]:
    """证据里真正发向该端点的请求方法；优先带 scheme 的完整请求行。

    ``DELETE /api/files?path=...`` 这类裸路径经常只是响应里的 hint/说明，不是本
    finding 实际做过的请求；把它们当方法会让 #7（文件清单读取，verified）在
    DELETE 上也显示 verified。故有完整 URL 请求行时以完整 URL 为准。
    """
    full: list[str] = []
    bare: list[str] = []
    target = _norm_path(endpoint)
    for m in _REQUEST_LINE_RE.finditer(str(evidence or "")):
        raw = m.group(2)
        is_abs = raw.lower().startswith(("http://", "https://"))
        path = urlsplit(raw).path if is_abs else raw.split("?", 1)[0]
        if _norm_path(path) != target:
            continue
        method = str(m.group(1) or "").upper()
        bucket = full if is_abs else bare
        if method and method not in bucket:
            bucket.append(method)
    return full or bare


def _evidence_full_url_endpoints(evidence: str) -> set[str]:
    """证据里以完整 URL 真正请求过的端点（用于给 finding 限定受影响端点）。"""
    out: set[str] = set()
    for m in _REQUEST_LINE_RE.finditer(str(evidence or "")):
        raw = m.group(2)
        if not raw.lower().startswith(("http://", "https://")):
            continue
        ep = _norm_path(urlsplit(raw).path or "/")
        if ep and ep != "/":
            out.add(ep)
    return out


def _finding_technique(row: Mapping[str, Any], ident: Mapping[str, Any]) -> str:
    family = str(ident.get("family") or "")
    if family in ("sql_injection", "command_injection", "xss", "ssrf",
                  "deserialization", "open_redirect", "csrf"):
        return "injection"
    if family in ("path_traversal", "file_exposure", "file_upload", "file_deletion"):
        return "destructive_action" if family == "file_deletion" else "file_probe"
    if family in ("access_control", "weak_credential"):
        return "identity_contrast"
    if family in ("sensitive_field_exposure", "exposure", "info_disclosure",
                  "thirdparty_key_leak"):
        return "exposure"
    return "baseline"


def _proof_ok(proof_level: Any, evidence_quotes: Any) -> bool:
    try:
        level = int(proof_level or 0)
    except (TypeError, ValueError):
        level = 0
    return level >= 3 and bool(str(evidence_quotes or "").strip())


def _endpoint_matches(haystack: str, endpoint: str) -> bool:
    low = str(haystack or "").lower()
    ep = _norm_path(endpoint)
    if not ep or ep == "/":
        return False
    return ep in low


# --------------------------------------------------------------------------- #
# cell 容器
# --------------------------------------------------------------------------- #
def _new_cell(endpoint: str, auth_state: str, parameter: str, method: str,
              technique: str, status: str) -> dict[str, Any]:
    return {
        "endpoint": endpoint,
        "auth_state": auth_state,
        "parameter": parameter,
        "method": method,
        "technique": technique,
        "status": status,
        "basis": [],
        "finding_ids": [],
        "negative_ids": [],
        "exchange_ids": [],
        "attempts": 0,
        "confidence": 0.0,
        "note": "",
    }


def _cell_key(c: Mapping[str, Any]) -> tuple[str, str, str, str, str]:
    return (str(c.get("endpoint") or ""), str(c.get("auth_state") or ""),
            str(c.get("parameter") or ""), str(c.get("method") or ""),
            str(c.get("technique") or ""))


class _CellBook:
    """按 (endpoint, auth, parameter, method, technique) 聚合证据。"""

    def __init__(self) -> None:
        self.cells: dict[tuple[str, str, str, str, str], dict[str, Any]] = {}

    def get(self, endpoint: str, auth_state: str, parameter: str, method: str,
            technique: str) -> dict[str, Any] | None:
        return self.cells.get((endpoint, auth_state, parameter, method, technique))

    def ensure(self, endpoint: str, auth_state: str, parameter: str, method: str,
               technique: str) -> dict[str, Any]:
        key = (endpoint, auth_state, parameter, method, technique)
        if key not in self.cells:
            self.cells[key] = _new_cell(endpoint, auth_state, parameter, method, technique, "untested")
        return self.cells[key]

    def add_observation(self, *, endpoint: str, auth_state: str, parameter: str,
                        method: str, technique: str, status: str, basis: str,
                        confidence: float, finding_id: int = 0,
                        negative_id: int = 0, exchange_id: int = 0,
                        attempts: int = 1, note: str = "") -> dict[str, Any]:
        cell = self.ensure(endpoint, auth_state, parameter, method, technique)
        # 同格内更强状态覆盖弱状态；相同状态只累积证据。
        if _STATUS_RANK.get(status, 0) > _STATUS_RANK.get(cell["status"], 0):
            cell["status"] = status
        if cell["status"] == status or status in ("candidate", "verified"):
            cell["confidence"] = max(float(cell.get("confidence") or 0.0), float(confidence or 0.0))
        cell["attempts"] = int(cell.get("attempts") or 0) + max(1, int(attempts or 1))
        if basis and basis not in cell["basis"]:
            cell["basis"].append(basis)
        if finding_id and finding_id not in cell["finding_ids"]:
            cell["finding_ids"].append(int(finding_id))
        if negative_id and negative_id not in cell["negative_ids"]:
            cell["negative_ids"].append(int(negative_id))
        if exchange_id and exchange_id not in cell["exchange_ids"]:
            cell["exchange_ids"].append(int(exchange_id))
        if note and not cell.get("note"):
            cell["note"] = note[:240]
        return cell


# --------------------------------------------------------------------------- #
# 从 finding / 负证据 / exchange 生成 cell
# --------------------------------------------------------------------------- #
def _finding_cells(book: _CellBook, row: Mapping[str, Any]) -> dict[str, Any] | None:
    """把一条 finding 映射成 cell；返回标准化后的身份（供端点集合复用）。"""
    fid = int(row.get("id") or 0)
    title = str(row.get("title") or "")
    evidence = str(row.get("evidence") or "")
    ident = _finding_identity(
        title, evidence, target=str(row.get("target") or ""),
        endpoint=str(row.get("endpoint") or ""),
        parameter=str(row.get("parameter") or ""),
        vulnclass=str(row.get("vulnclass") or ""),
        root_cause=str(row.get("root_cause") or ""))
    endpoints = list(ident.get("endpoints") or [])
    primary = str(row.get("endpoint") or ident.get("endpoint") or (endpoints[0] if endpoints else ""))
    primary = _norm_path(primary)
    if primary and primary not in endpoints:
        endpoints.insert(0, primary)
    endpoints = [e for e in (_norm_path(x) for x in endpoints) if e and e != "/"]
    if not endpoints:
        return ident
    # 有完整 URL 请求证据时，只把"主端点 + 证据里真的请求过的端点"记为
    # candidate/verified；仅出现在 hint/正文里的端点留给模板 untested，
    # 避免把 #7 的 file_probe verified 扩散到 /api/files/upload 等未实测入口。
    full_eps = _evidence_full_url_endpoints(evidence)
    if full_eps:
        endpoints = [ep for ep in endpoints if ep == primary or ep in full_eps]
        if not endpoints:
            endpoints = [primary]
    verify = str(row.get("verify_state") or "unverified").strip().lower() or "unverified"
    if verify == "verified" and _proof_ok(row.get("proof_level"), row.get("evidence_quotes")):
        status = "verified"
        conf = 1.0
    elif verify in ("not_reproduced", "discarded"):
        status = "negative"
        conf = 0.7
    else:
        status = "candidate"
        conf = 0.7
    technique = _finding_technique(row, ident)
    finding_params = [str(p) for p in (ident.get("params") or []) if p] or ["-"]
    auths = _finding_auth_states(evidence)
    for ep in endpoints:
        if ep == primary:
            params = finding_params
        else:
            params = ["-"]
            with contextlib.suppress(Exception):
                for m in _REQUEST_LINE_RE.finditer(evidence):
                    raw = m.group(2)
                    path = urlsplit(raw).path if raw.lower().startswith(("http://", "https://")) else raw.split("?", 1)[0]
                    if _norm_path(path) != ep:
                        continue
                    got = _extract_params(m.group(1), raw, "")
                    if got:
                        params = got
                        break
        methods = _evidence_request_methods(evidence, ep)
        method_list = methods or ["*"]
        for auth in auths:
            for method in method_list:
                for param in params:
                    book.add_observation(
                        endpoint=ep, auth_state=auth, parameter=param, method=method,
                        technique=technique, status=status, basis=f"finding#{fid}",
                        confidence=conf, finding_id=fid,
                        note=("proof-backed verified" if status == "verified"
                              else f"verify_state={verify}"))
    return ident


def _negative_cells(book: _CellBook, rec: Mapping[str, Any]) -> None:
    nid = int(rec.get("id") or 0)
    endpoints = [e for e in (_norm_path(x) for x in (rec.get("endpoints") or [])) if e and e != "/"]
    if not endpoints:
        return
    params = [str(p).strip().lower() for p in (rec.get("params") or []) if str(p).strip()] or ["-"]
    methods = [str(m).strip().upper() for m in (rec.get("methods") or []) if str(m).strip()] or ["*"]
    identities = [str(i).strip().lower() for i in (rec.get("identities") or []) if str(i).strip()]
    auths: list[str] = []
    for ident in identities:
        auth = "anonymous" if ident in ("anonymous", "anon", "none", "unauthenticated") else (
            "authenticated" if ident else "unknown")
        if auth not in auths:
            auths.append(auth)
    if not auths:
        auths = ["unknown"]
    dims = [str(d).strip().lower() for d in (rec.get("dimensions") or []) if str(d).strip()]
    techniques: list[str] = []
    for dim in dims or ["baseline"]:
        tech = DIM_TO_TECHNIQUE.get(dim)
        if tech and tech not in techniques:
            techniques.append(tech)
    if not techniques:
        techniques = ["baseline"]
    conf = float(rec.get("confidence") or 0.5)
    closure = str(rec.get("closure_level") or rec.get("closure") or "")
    note = f"negative#{nid} closure={closure or '?'} source={rec.get('source') or ''}".strip()
    for ep in endpoints:
        for auth in auths:
            for method in methods:
                for param in params:
                    for tech in techniques:
                        book.add_observation(
                            endpoint=ep, auth_state=auth, parameter=param,
                            method=method, technique=tech, status="negative",
                            basis=f"negative#{nid}", confidence=conf,
                            negative_id=nid, note=note)


def _exchange_techniques(ex: Mapping[str, Any], *, params: list[str], method: str,
                         auth_state: str, endpoint_auths: set[str],
                         endpoint_methods: set[str]) -> list[str]:
    url = str(ex.get("url") or "")
    body = str(ex.get("req_body") or "")
    payload = f"{url}\n{body}"
    low_payload = payload.lower()
    path = str(ex.get("path") or "")
    techs: list[str] = []

    def add(name: str) -> None:
        if name not in techs:
            techs.append(name)

    if params == ["-"] and not body.strip():
        add("baseline")
    if params != ["-"]:
        add("parameter_probe")
    if body.strip():
        add("body_probe")
    if _INJECTION_MARK_RE.search(payload):
        add("injection")
    if _FILE_HINT_RE.search(path + " " + low_payload[:3000]):
        add("file_probe")
    if re.search(r"%[0-9a-f]{2}", url, re.I):
        add("encoding_variant")
    if method in ("POST", "PUT", "PATCH", "DELETE") or _BIZ_HINT_RE.search(path):
        add("business_logic")
    if len({str(x).upper() for x in endpoint_methods}) >= 2:
        add("method_variant")
    if len({str(x).lower() for x in endpoint_auths}) >= 2:
        add("identity_contrast")
    return techs or ["baseline"]


def _exchange_cells(book: _CellBook, exchanges: Sequence[Mapping[str, Any]],
                    soft404: set[str]) -> None:
    normalized: list[dict[str, Any]] = []
    auths_by_ep: dict[str, set[str]] = defaultdict(set)
    methods_by_ep: dict[str, set[str]] = defaultdict(set)
    for ex in exchanges:
        ep = _norm_path(ex.get("path") or "")
        if not ep or ep == "/" or ep in soft404:
            continue
        method = str(ex.get("method") or "GET").strip().upper() or "GET"
        url = str(ex.get("url") or "")
        body = str(ex.get("req_body") or "")
        auth = _auth_state_from_headers(ex.get("req_headers") or "")
        params = _extract_params(method, url, body) or ["-"]
        auths_by_ep[ep].add(auth)
        methods_by_ep[ep].add(method)
        normalized.append({"ex": ex, "ep": ep, "method": method, "auth": auth,
                           "params": params})
    for item in normalized:
        ex = item["ex"]
        ep = item["ep"]
        method = item["method"]
        auth = item["auth"]
        params = item["params"]
        ex_id = int(ex.get("id") or 0)
        techs = _exchange_techniques(
            ex, params=params, method=method, auth_state=auth,
            endpoint_auths=auths_by_ep.get(ep, set()),
            endpoint_methods=methods_by_ep.get(ep, set()))
        for tech in techs:
            for param in params:
                book.add_observation(
                    endpoint=ep, auth_state=auth, parameter=param, method=method,
                    technique=tech, status="negative",
                    basis=f"exchange#{ex_id}", confidence=0.4,
                    exchange_id=ex_id,
                    note="exchange-only negative（发过请求，无 candidate/verified）")


# --------------------------------------------------------------------------- #
# 模板：补 untested / not_applicable
# --------------------------------------------------------------------------- #
def _technique_applicable(technique: str, endpoint: str, parameter: str,
                          method: str, *, body_seen: bool = False) -> bool:
    mutating = method.upper() in ("POST", "PUT", "PATCH", "DELETE")
    if technique == "baseline":
        return parameter == "-"
    if technique == "parameter_probe":
        return parameter != "-"
    if technique == "body_probe":
        return mutating or body_seen
    if technique == "injection":
        return parameter != "-"
    if technique == "file_probe":
        return bool(_FILE_HINT_RE.search(endpoint + " " + ("" if parameter == "-" else parameter)))
    if technique == "destructive_action":
        return mutating
    if technique == "business_logic":
        return mutating or bool(_BIZ_HINT_RE.search(endpoint))
    if technique in ("identity_contrast", "method_variant", "encoding_variant", "exposure"):
        return True
    return True


def _fill_template(book: _CellBook, endpoints: Sequence[str],
                   expected_auth_states: Sequence[str], *,
                   include_untested: bool = True) -> None:
    by_ep: dict[str, dict[str, Any]] = {
        ep: {"params": {"-"}, "methods": set(), "auths": set(), "body_seen": False}
        for ep in endpoints
    }
    for cell in list(book.cells.values()):
        ep = cell["endpoint"]
        if ep not in by_ep:
            continue
        info = by_ep[ep]
        info["params"].add(cell["parameter"])
        if cell["method"] != "*":
            info["methods"].add(cell["method"])
        info["auths"].add(cell["auth_state"])
    for ep in endpoints:
        info = by_ep[ep]
        methods = sorted(info["methods"]) or ["GET"]
        params = ["-"] + sorted(p for p in info["params"] if p != "-")
        auths: list[str] = []
        for auth in [*expected_auth_states, *sorted(info["auths"])]:
            if auth not in auths:
                auths.append(auth)
        for auth in auths:
            for method in methods:
                for param in params:
                    for tech in TECHNIQUES:
                        key = (ep, auth, param, method, tech)
                        if key in book.cells:
                            continue
                        applicable = _technique_applicable(tech, ep, param, method)
                        if applicable and not include_untested:
                            continue
                        cell = _new_cell(ep, auth, param, method, tech,
                                         "untested" if applicable else "not_applicable")
                        if not applicable:
                            cell["note"] = (
                                "组合不适用：" + (
                                    "无参数时不存在参数注入/参数探针"
                                    if tech in ("injection", "parameter_probe")
                                    else "该组合不是写/删/改动作方法"
                                    if tech == "destructive_action"
                                    else "该端点/参数没有文件类线索"
                                    if tech == "file_probe"
                                    else "方法与端点无请求体/业务动作线索"
                                    if tech in ("body_probe", "business_logic")
                                    else "baseline 只针对无参数基线"
                                ))
                        book.cells[key] = cell


# --------------------------------------------------------------------------- #
# 矩阵构建 / 汇总 / 渲染
# --------------------------------------------------------------------------- #
def build_matrix_from_rows(
    *,
    task_id: str = "",
    known_endpoints: Sequence[str] = (),
    exchanges: Sequence[Mapping[str, Any]] = (),
    findings: Sequence[Mapping[str, Any]] = (),
    negatives: Sequence[Mapping[str, Any]] = (),
    soft404: Iterable[str] = (),
    max_endpoints: int = 160,
    include_untested: bool = True,
    expected_auth_states: Sequence[str] = AUTH_STATES,
) -> dict[str, Any]:
    """纯函数：从行数据构建覆盖矩阵（不访问 DB）。"""
    soft = {_norm_path(x) for x in (soft404 or []) if _norm_path(x)}
    book = _CellBook()
    finding_endpoints: list[str] = []
    for row in findings or ():
        if str(row.get("status") or "").strip().lower() == "merged":
            continue
        ident = _finding_cells(book, row)
        if ident:
            for ep in ident.get("endpoints") or []:
                ep_n = _norm_path(ep)
                if ep_n and ep_n != "/" and ep_n not in finding_endpoints:
                    finding_endpoints.append(ep_n)
    for rec in negatives or ():
        if str(rec.get("state") or "").strip().lower() == "invalidated":
            continue
        _negative_cells(book, rec)
    _exchange_cells(book, exchanges, soft)

    # 端点集合：finding 端点优先，其次 known，再其次观测到的路径；排除软 404。
    endpoints: list[str] = []
    for ep in [*finding_endpoints,
               *sorted(_norm_path(x) for x in (known_endpoints or []) if _norm_path(x)),
               *sorted({c["endpoint"] for c in book.cells.values()})]:
        if ep and ep != "/" and ep not in soft and ep not in endpoints:
            endpoints.append(ep)
    truncated = max(0, len(endpoints) - max(1, int(max_endpoints or 160)))
    endpoints = endpoints[:max(1, int(max_endpoints or 160))]
    # 只保留端点集合内的 cell（模板/观测可能来自被截断端点）。
    allowed = set(endpoints)
    book.cells = {k: c for k, c in book.cells.items() if k[0] in allowed}

    _fill_template(book, endpoints, expected_auth_states,
                   include_untested=bool(include_untested))
    cells = sorted(book.cells.values(), key=lambda c: (
        c["endpoint"], AUTH_STATES_ALL.index(c["auth_state"])
        if c["auth_state"] in AUTH_STATES_ALL else 99,
        c["parameter"], c["method"], TECHNIQUES.index(c["technique"])
        if c["technique"] in TECHNIQUES else 99))
    matrix: dict[str, Any] = {
        "schema": "qsight.coverage-matrix/1",
        "task_id": str(task_id or ""),
        "endpoints": endpoints,
        "auth_states": list(AUTH_STATES_ALL),
        "techniques": list(TECHNIQUES),
        "cells": cells,
        "truncated_endpoints": truncated,
        "include_untested": bool(include_untested),
    }
    matrix["summary"] = summarize_matrix(matrix)
    matrix["auth_coverage"] = matrix["summary"]["auth_coverage"]
    matrix["gaps"] = matrix["summary"]["gaps"]
    return matrix


def summarize_matrix(matrix: Mapping[str, Any]) -> dict[str, Any]:
    """计数 + 端点覆盖 + **单独的认证覆盖** + 优先缺口。"""
    cells = list(matrix.get("cells") or [])
    endpoints = list(matrix.get("endpoints") or [])
    n_ep = len(endpoints)
    by_status = Counter(str(c.get("status") or "") for c in cells)
    by_technique: dict[str, dict[str, int]] = {}
    by_auth: dict[str, dict[str, int]] = {}
    tested_by_auth: dict[str, set[str]] = defaultdict(set)
    tested_eps: set[str] = set()
    verified_eps: set[str] = set()
    candidate_eps: set[str] = set()
    negative_eps: set[str] = set()
    for c in cells:
        st = str(c.get("status") or "")
        tech = str(c.get("technique") or "")
        auth = str(c.get("auth_state") or "")
        ep = str(c.get("endpoint") or "")
        by_technique.setdefault(tech, {s: 0 for s in STATUSES})[st] = (
            by_technique.get(tech, {}).get(st, 0) + 1)
        by_auth.setdefault(auth, {s: 0 for s in STATUSES})[st] = (
            by_auth.get(auth, {}).get(st, 0) + 1)
        if st in _ACTIVE_STATUSES:
            tested_by_auth[auth].add(ep)
            tested_eps.add(ep)
            if st == "verified":
                verified_eps.add(ep)
            elif st == "candidate":
                candidate_eps.add(ep)
            elif st == "negative":
                negative_eps.add(ep)

    # 认证覆盖：独立于端点覆盖率计算。
    auth_by_state: dict[str, Any] = {}
    for auth in AUTH_STATES_ALL:
        tested = tested_by_auth.get(auth, set())
        auth_by_state[auth] = {
            "known_endpoints": n_ep,
            "tested_endpoints": len(tested),
            "coverage": round(len(tested) / n_ep, 3) if n_ep else 0.0,
            "untested_endpoints": sorted(set(endpoints) - tested),
            "cells": dict(by_auth.get(auth) or {s: 0 for s in STATUSES}),
        }
    anon_eps = tested_by_auth.get("anonymous", set())
    auth_eps = tested_by_auth.get("authenticated", set())
    both = anon_eps & auth_eps
    auth_coverage = {
        "by_state": auth_by_state,
        "anonymous": auth_by_state["anonymous"],
        "authenticated": auth_by_state["authenticated"],
        "contrast": {
            "both": len(both),
            "anonymous_only": len(anon_eps - auth_eps),
            "authenticated_only": len(auth_eps - anon_eps),
            "neither": max(0, n_ep - len(anon_eps | auth_eps)),
            "coverage": round(len(both) / n_ep, 3) if n_ep else 0.0,
            "both_endpoints": sorted(both),
            "missing_authenticated": sorted(set(endpoints) - auth_eps),
            "missing_anonymous": sorted(set(endpoints) - anon_eps),
        },
        "note": "认证覆盖单独计算：匿名/已认证各算覆盖率；contrast 统计同时做过"
                "匿名+认证对照的端点比例，不混入端点覆盖率。",
    }
    endpoint_coverage = {
        "known": n_ep,
        "tested": len(tested_eps),
        "coverage": round(len(tested_eps) / n_ep, 3) if n_ep else 0.0,
        "untested": sorted(set(endpoints) - tested_eps),
        "verified_endpoints": sorted(verified_eps),
        "candidate_endpoints": sorted(candidate_eps),
        "negative_only_endpoints": sorted(negative_eps - verified_eps - candidate_eps),
    }

    # 缺口：untested（applicable）+ 认证覆盖缺口。
    all_verified_eps = verified_eps
    all_candidate_eps = candidate_eps
    gaps: list[dict[str, Any]] = []
    for c in cells:
        if c.get("status") != "untested":
            continue
        ep = str(c.get("endpoint") or "")
        tech = str(c.get("technique") or "")
        auth = str(c.get("auth_state") or "")
        score = _TECH_PRIORITY.get(tech, 50)
        if ep not in tested_eps:
            score += 18
        elif ep in all_verified_eps or ep in all_candidate_eps:
            score += 6
        if auth == "authenticated" and ep not in auth_eps:
            score += 5
        param = str(c.get("parameter") or "-")
        method = str(c.get("method") or "GET")
        gaps.append({
            "endpoint": ep, "auth_state": auth, "parameter": param,
            "method": method, "technique": tech,
            "priority": min(100, int(score)),
            "reason": (
                f"{method} {ep}" + (f"（参数 {param}）" if param != "-" else "")
                + f" [{auth}] 未测 technique={tech}"
                + ("（整端点未测）" if ep not in tested_eps else "")),
            "action": _TECH_ACTION.get(tech, "补一次该组合的对照测试并记录结果。"),
        })
    gaps.sort(key=lambda g: (-int(g["priority"]), g["endpoint"], g["method"],
                             g["parameter"], g["technique"]))

    return {
        "task_id": str(matrix.get("task_id") or ""),
        "endpoint_coverage": endpoint_coverage,
        "auth_coverage": auth_coverage,
        "by_status": {s: int(by_status.get(s, 0)) for s in STATUSES},
        "by_technique": by_technique,
        "by_auth_state": by_auth,
        "cells": len(cells),
        "endpoints": n_ep,
        "truncated_endpoints": int(matrix.get("truncated_endpoints") or 0),
        "gaps": gaps[:200],
        "gap_count": len(gaps),
        "verified_endpoints": sorted(verified_eps),
        "candidate_endpoints": sorted(candidate_eps),
    }


def render(matrix: Mapping[str, Any], *, limit: int = 8,
           max_chars: int = 1800) -> str:
    """给 planner 的紧凑文本：覆盖计数 + 认证覆盖（单独）+ 优先缺口。"""
    summary = matrix.get("summary") if isinstance(matrix.get("summary"), dict) else summarize_matrix(matrix)
    n_ep = int(summary.get("endpoints") or 0)
    if not n_ep:
        return ""
    bs = summary.get("by_status") or {}
    ep_cov = summary.get("endpoint_coverage") or {}
    auth_cov = summary.get("auth_coverage") or {}
    anon = auth_cov.get("anonymous") or {}
    auth = auth_cov.get("authenticated") or {}
    contrast = auth_cov.get("contrast") or {}
    lines = [
        "## 覆盖矩阵（endpoint × auth_state × parameter × method × technique）",
        f"- 单元 {int(summary.get('cells') or 0)}：verified {bs.get('verified', 0)} · "
        f"candidate {bs.get('candidate', 0)} · negative {bs.get('negative', 0)} · "
        f"untested {bs.get('untested', 0)} · not_applicable {bs.get('not_applicable', 0)}；"
        f"端点已测 {ep_cov.get('tested', 0)}/{n_ep}（{float(ep_cov.get('coverage') or 0):.0%}）",
        f"- **认证覆盖（单独算）**：匿名 {anon.get('tested_endpoints', 0)}/{n_ep}"
        f"（{float(anon.get('coverage') or 0):.0%}）· 已认证 "
        f"{auth.get('tested_endpoints', 0)}/{n_ep}（{float(auth.get('coverage') or 0):.0%}）· "
        f"双身份对照 {contrast.get('both', 0)}/{n_ep}"
        f"（{float(contrast.get('coverage') or 0):.0%}）",
    ]
    verified_eps = summary.get("verified_endpoints") or []
    candidate_eps = summary.get("candidate_endpoints") or []
    if verified_eps or candidate_eps:
        lines.append(
            "- 有结论的端点：verified " + ("、".join(f"`{e}`" for e in verified_eps[:6]) or "无")
            + "；candidate " + ("、".join(f"`{e}`" for e in candidate_eps[:6]) or "无"))
    gaps = list(summary.get("gaps") or [])
    if gaps:
        lines.append(f"- **优先缺口**（共 {int(summary.get('gap_count') or len(gaps))} 个；"
                     "先补最高分，别反复打同一组合）：")
        shown = 0
        seen_eps: set[str] = set()
        for g in gaps:
            if shown >= max(1, int(limit)):
                break
            # 同一端点最多展示一条缺口，避免 2 个 auth × 多个 technique 刷屏。
            if g.get("endpoint") in seen_eps:
                continue
            seen_eps.add(str(g.get("endpoint") or ""))
            lines.append(
                f"  - [{g['priority']}] {g['method']} `{g['endpoint']}`"
                + (f"?{g['parameter']}" if g.get("parameter") not in ("-", "", None) else "")
                + f" · auth={g['auth_state']} · 缺 **{g['technique']}**"
                f"（{TECHNIQUE_LABEL.get(g['technique'], g['technique'])}）：{g['action']}")
            shown += 1
    lines.append(
        "- 口径：verified=proof-backed 已验证；candidate=待复核；negative=该组合测过但"
        "无正向证据（exchange-only 置信度低）；untested=未测；not_applicable=组合不适用。")
    text = "\n".join(lines)
    if len(text) > int(max_chars or 1800):
        text = text[:max(0, int(max_chars or 1800) - 1)].rstrip() + "…"
    return text


async def _load_negative_records(store: Any, task_id: str) -> list[dict[str, Any]]:
    """读 task.negative_evidence.<task_id>（只读；不触发 invalidate/写设置）。"""
    key = f"task.negative_evidence.{task_id}"
    doc: Any = None
    try:
        doc = await store.get_setting(key, None)
    except Exception:
        doc = None
    if not isinstance(doc, dict):
        return []
    return [dict(r) for r in (doc.get("records") or []) if isinstance(r, dict)]


async def _load_exchanges(store: Any, task_id: str) -> list[dict[str, Any]]:
    rows = await store._fetchall(
        "SELECT id, method, path, url, status, COALESCE(req_headers,'') req_headers,"
        " COALESCE(req_body,'') req_body FROM exchanges WHERE task_id=? ORDER BY id",
        (task_id,))
    return [dict(r) for r in (rows or [])]


async def _load_findings(store: Any, task_id: str) -> list[dict[str, Any]]:
    try:
        fn = getattr(store, "list_findings", None)
        if fn is not None:
            rows = await fn(task_id, limit=1000)
            if rows:
                return [dict(r) for r in rows]
    except Exception:
        pass
    try:
        rows = await store._fetchall(
            "SELECT * FROM findings WHERE task_id=? AND COALESCE(status,'') <> 'merged'"
            " ORDER BY id", (task_id,))
        return [dict(r) for r in (rows or [])]
    except Exception:
        return []


async def _load_known_and_soft(store: Any, task_id: str) -> tuple[list[str], set[str], list[dict[str, Any]]]:
    known: list[str] = []
    soft: set[str] = set()
    exchanges: list[dict[str, Any]] = []
    try:
        from qsight.core import coverage as _cov

        known = list(await _cov.known_endpoints(store, task_id) or [])
        soft = set(await _cov.soft404_paths(store, task_id) or set())
    except Exception:
        known = []
        soft = set()
    return known, soft, exchanges


async def build_matrix(
    store: Any, task_id: str, *, max_endpoints: int = 160,
    include_untested: bool = True,
    expected_auth_states: Sequence[str] = AUTH_STATES,
) -> dict[str, Any]:
    """异步只读入口：从 Store 读取 exchanges/findings/负证据/已知入口并构建矩阵。"""
    exchanges = await _load_exchanges(store, task_id)
    findings = await _load_findings(store, task_id)
    negatives = await _load_negative_records(store, task_id)
    known, soft, _ = await _load_known_and_soft(store, task_id)
    # 兜底：若 known_endpoints 因 store 适配失败为空，用观测路径补。
    if not known:
        known = sorted({_norm_path(e.get("path") or "") for e in exchanges} - {""})
    return build_matrix_from_rows(
        task_id=task_id, known_endpoints=known, exchanges=exchanges,
        findings=findings, negatives=negatives, soft404=soft,
        max_endpoints=max_endpoints, include_untested=include_untested,
        expected_auth_states=expected_auth_states)


async def planner_context(store: Any, task_id: str, *, limit: int = 8,
                          max_chars: int = 1800) -> str:
    """供 planner 上下文直接拼接的覆盖矩阵片段；无数据/失败返回空串。"""
    try:
        matrix = await build_matrix(store, task_id)
        return render(matrix, limit=limit, max_chars=max_chars)
    except Exception:
        return ""


#: 语义别名（供 lead 在 planner 侧按命名习惯接线）
planner_snippet = planner_context
planner_context_snippet = planner_context


# --------------------------------------------------------------------------- #
# 只读 CLI
# --------------------------------------------------------------------------- #
class _RawStore:
    """给 CLI 用的只读 SQLite 适配器（不触发 Store.init 的迁移/写入）。"""

    def __init__(self, path: Path):
        self.path = Path(path)
        self.con = sqlite3.connect(
            self.path.resolve().as_uri() + "?mode=ro", uri=True, timeout=30.0)
        self.con.row_factory = sqlite3.Row

    def close(self) -> None:
        with contextlib.suppress(Exception):
            self.con.close()

    async def _fetchall(self, sql: str, args: Sequence[Any] = ()) -> list[dict[str, Any]]:
        try:
            return [dict(r) for r in self.con.execute(sql, tuple(args)).fetchall()]
        except sqlite3.Error:
            return []

    async def _fetchone(self, sql: str, args: Sequence[Any] = ()) -> dict[str, Any] | None:
        rows = await self._fetchall(sql, args)
        return rows[0] if rows else None

    async def get_task(self, task_id: str, *args: Any, **kwargs: Any) -> dict[str, Any] | None:
        return await self._fetchone("SELECT * FROM tasks WHERE id=?", (task_id,))

    async def get_setting(self, key: str, default: Any = None) -> Any:
        row = await self._fetchone("SELECT value FROM settings WHERE key=?", (key,))
        if not row:
            return default
        try:
            return json.loads(row["value"])
        except Exception:
            return default


def _task_ids(db_path: Path, task_id: str = "") -> list[str]:
    if task_id:
        return [str(task_id).strip()]
    con = sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)
    try:
        return [str(r[0]) for r in con.execute("SELECT id FROM tasks ORDER BY id").fetchall()]
    finally:
        con.close()


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="docs/360 覆盖矩阵：endpoint × auth_state × parameter × method × technique")
    parser.add_argument("action", nargs="?", choices=["summary", "matrix", "planner"],
                        default="summary", help="summary=计数/缺口；matrix=完整单元；planner=文本")
    parser.add_argument("--db", default="data/qsight.db", help="SQLite 库路径")
    parser.add_argument("--task-id", default="", help="任务 id（默认全部任务）")
    parser.add_argument("--out", default="", help="输出文件（JSON 或 planner 文本）")
    parser.add_argument("--max-endpoints", type=int, default=160)
    parser.add_argument("--limit", type=int, default=8, help="planner 缺口条数")
    parser.add_argument("--max-chars", type=int, default=1800,
                        help="planner 片段最大字符数")
    parser.add_argument("--no-untested", action="store_true",
                        help="不生成 untested/not_applicable 模板单元（只看已观测）")
    parser.add_argument("--quiet", action="store_true", help="不打印 stdout")
    args = parser.parse_args(argv)
    db_path = Path(args.db).resolve()
    if not db_path.is_file():
        print(json.dumps({"ok": False, "error": f"DB 不存在：{db_path}"},
                         ensure_ascii=False, indent=2))
        return 2
    task_ids = _task_ids(db_path, args.task_id)

    async def _run() -> dict[str, Any]:
        store = _RawStore(db_path)
        try:
            tasks: list[dict[str, Any]] = []
            for tid in task_ids:
                matrix = await build_matrix(
                    store, tid, max_endpoints=args.max_endpoints,
                    include_untested=not args.no_untested)
                snippet = render(matrix, limit=args.limit, max_chars=args.max_chars)
                if args.action == "matrix":
                    tasks.append({"task_id": tid, "matrix": matrix,
                                  "summary": matrix.get("summary"),
                                  "planner_snippet": snippet})
                elif args.action == "planner":
                    tasks.append({"task_id": tid, "planner_snippet": snippet,
                                  "summary": matrix.get("summary")})
                else:
                    tasks.append({"task_id": tid,
                                  "summary": matrix.get("summary"),
                                  "planner_snippet": snippet})
            return {"ok": True, "db": str(db_path), "action": args.action,
                    "tasks": tasks}
        finally:
            store.close()

    try:
        result = asyncio.run(_run())
    except Exception as exc:                               # noqa: BLE001
        result = {"ok": False, "db": str(db_path), "error": f"{type(exc).__name__}: {exc}"}
    if args.action == "planner":
        text = "\n\n".join(
            (f"# 任务 {t['task_id']}\n{t['planner_snippet']}" if len(result.get("tasks") or []) > 1
             else t["planner_snippet"]) for t in (result.get("tasks") or []))
        if args.out:
            out = Path(args.out)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(text, encoding="utf-8")
        if not args.quiet:
            print(text)
        return 0 if result.get("ok") else 1
    text = json.dumps(result, ensure_ascii=False, indent=2)
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
    if not args.quiet:
        print(text)
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
