"""Question/attempt control plane for realtime world-state collaboration.

The world-state graph stores what the task currently believes.  This module
stores **work**: information questions, attempts (existing intent nodes),
leases, action claims and object locks.  It is deliberately separate from
knowledge so that resolving a question, fencing a stale worker and cancelling
duplicate probes remain deterministic DB operations.

Key invariants
--------------
* an information question has at most ``max_parallel`` active attempts
  (default 1); exact actions are further single-flight across questions;
* claiming an attempt produces a fencing ``claim_token``.  A worker that lost
  its claim can still finish/record late evidence, but cannot run new probes;
* a fact (or a verified finding state) resolves its question and cancels
  competing attempts.  Queued attempts become ``cancelled``; running attempts
  get ``cancel_requested`` and lose their claims;
* verification-lane questions use a separate ``verify:`` key and policy
  ``verified``.  Observed facts never cancel or satisfy them;
* invalidating the resolving fact/state reopens the question, without
  resurrecting blocked attempts.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import time
import uuid
from collections.abc import Iterable, Mapping
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from qsight.core import state_keys as _sk

#: Tools that may still run after a question is resolved / a claim is lost.
#: Everything outside this set is treated as a probe and blocked.  They only
#: write evidence or finish the attempt; they cannot discover new target state.
QUIESCE_ALLOW_TOOLS: frozenset[str] = frozenset({
    "finish_intent", "kill_work", "record_fact", "record_hypothesis",
    "record_intelligence", "record_credential", "insert_assets",
    "report_finding", "goal_met", "goal_update", "submit_flag",
    "list_findings", "list_assets", "list_credentials", "list_facts",
    "list_proofs", "node_detail", "traffic_get", "traffic_search",
    "fetch_output", "read_file", "write_file",
})
#: Tools a non-resolver superseded attempt may still use: finish/read/fact
#: (fact is persisted as late evidence only, without world-state projection).
QUIESCE_ALWAYS_TOOLS: frozenset[str] = frozenset({
    "finish_intent", "kill_work", "record_fact",
    "list_findings", "list_assets", "list_credentials", "list_facts",
    "list_proofs", "node_detail", "traffic_get", "traffic_search",
    "fetch_output", "read_file", "write_file",
})
#: Tools that may only run for the attempt that resolved the question (or an
#: ordinary active attempt).  A superseded/claim-lost attempt cannot create
#: findings, assets or capabilities.
QUIESCE_RESOLVER_TOOLS: frozenset[str] = QUIESCE_ALLOW_TOOLS - QUIESCE_ALWAYS_TOOLS

_ACTION_ACTIVE = ("open", "running", "paused")
_VERIFY_PREFIX = "verify:"
_EXPLORE_PREFIX = "explore:"

_TARGET_RE = re.compile(
    r"https?://[^\s'\"<>，。；）)]+|"
    r"(?<![\w.-])(?:\d{1,3}\.){3}\d{1,3}(?::\d{2,5})?|"
    r"(?<![\w.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}(?::\d{2,5})?",
    re.I,
)
_URL_RE = re.compile(r"https?://[^\s'\"<>，。；）)]+", re.I)
_PATH_RE = re.compile(r"(?<![\w:])/(?:[A-Za-z0-9_.~-]+/)*[A-Za-z0-9_.~-]*")
_FINDING_RE = re.compile(r"finding\s*#?\s*(\d+)", re.I)
_METHOD_RE = re.compile(r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b", re.I)

_FAMILY_ALIASES: dict[str, str] = {
    "baseline": "surface_baseline",
    "baseline_probe": "surface_baseline",
    "http_observation": "surface_baseline",
    "passive_recon": "surface_baseline",
    "fingerprint": "surface_baseline",
    "harvest_frontend": "frontend_routes",
    "frontend_harvest": "frontend_routes",
    "discover_endpoints": "frontend_routes",
    "ffuf_scan": "directory_discovery",
    "dir_scan": "directory_discovery",
    "dirscan": "directory_discovery",
    "directory_scan": "directory_discovery",
    "path_scan": "directory_discovery",
    "file_inspection": "file_disclosure",
    "file_leak": "file_disclosure",
    "pdf": "file_disclosure",
    "download": "file_disclosure",
    "campaign_v2_authz": "authz_contrast",
    "authz": "authz_contrast",
    "contrast": "authz_contrast",
    "id_enumeration": "authz_contrast",
    "param_probe": "parameter_probe",
    "param_fuzz": "parameter_probe",
    "param_sweep": "parameter_probe",
    "impact_proof": "exploitation",
    "exploit": "exploitation",
    "verify_finding": "verification",
    "verify_conflict": "verification",
    "recon": "recon",
    "sweep": "recon",
    "copy": "recon",
    "supervise": "recon",
}

_FAMILY_SUMMARY: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("directory_discovery", re.compile(r"目录扫描|目录枚举|ffuf|dir\s*scan|字词扫描|路径扫描", re.I)),
    ("file_disclosure", re.compile(r"pdf|元数据|文件内容|文件泄露|下载文件|file_leak|file_inspection", re.I)),
    ("frontend_routes", re.compile(r"前端|js\s*路由|script|harvest_frontend|接口路径|api\s*路径", re.I)),
    ("surface_baseline", re.compile(r"指纹|server\s*头|页面标题|首页基线|可达性|状态码", re.I)),
    ("auth_surface", re.compile(r"登录|注册|邀请|初始凭据|认证面|密码重置|会话", re.I)),
    ("parameter_probe", re.compile(r"参数(?:探测|发散|fuzz)|param|字段注入", re.I)),
    ("exploitation", re.compile(r"利用|接管|取数据|命令执行|rce|payload|影响证明", re.I)),
    ("verification", re.compile(r"验证|复核|复现|证伪|verify", re.I)),
)
_WRITE_TECH = re.compile(
    r"reset|update|delete|upload|create|register|change|privileged|credential|"
    r"write|modify|重置|修改|删除|上传|注册|改密|写入|创建|接管|重置密码",
    re.I,
)

# --------------------------------------------------------------------------- #
# DB helpers
# --------------------------------------------------------------------------- #


@asynccontextmanager
async def _write_guard(store: Any):
    lock = getattr(store, "_write_lock", None)
    if lock is not None and getattr(lock, "inside", False):
        yield
    else:
        async with lock:
            yield


def _now() -> float:
    return time.time()


def _iso_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())


def _loads(raw: Any, default: Any = None) -> Any:
    if isinstance(raw, (dict, list)):
        return raw
    try:
        return json.loads(raw or "")
    except Exception:  # noqa: BLE001
        return default


def _dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _payload(row: Any) -> dict[str, Any]:
    if row is None:
        return {}
    try:
        return dict(row)["payload"] if not isinstance(row, Mapping) else dict(row.get("payload") or {})
    except Exception:  # noqa: BLE001
        return {}


def _row_payload(row: Mapping[str, Any] | None) -> dict[str, Any]:
    if not row:
        return {}
    raw = row.get("payload")
    if isinstance(raw, dict):
        return dict(raw)
    got = _loads(raw, {})
    return dict(got) if isinstance(got, dict) else {}


def _new_token() -> str:
    return uuid.uuid4().hex[:20]


async def ensure(store: Any) -> None:
    """Create the control-plane tables (idempotent)."""
    if getattr(store, "_control_plane_ready", False):
        return
    ddl = (
        "CREATE TABLE IF NOT EXISTS questions("
        "task_id TEXT NOT NULL, question_key TEXT NOT NULL, question_text TEXT DEFAULT '',"
        " status TEXT DEFAULT 'open', resolution_policy TEXT DEFAULT 'observed',"
        " lane TEXT DEFAULT 'primary', max_parallel INTEGER DEFAULT 1, action_key TEXT DEFAULT '',"
        " expected_assertions TEXT DEFAULT '[]', priority INTEGER DEFAULT 50,"
        " resolved_by TEXT DEFAULT '', resolved_by_ref TEXT DEFAULT '',"
        " resolved_event_seq INTEGER DEFAULT 0, resolved_at TEXT DEFAULT '',"
        " created_at TEXT DEFAULT '', updated_at TEXT DEFAULT '',"
        " PRIMARY KEY(task_id, question_key))",
        "CREATE TABLE IF NOT EXISTS attempt_claims("
        "task_id TEXT NOT NULL, question_key TEXT NOT NULL, intent_id INTEGER NOT NULL,"
        " slot INTEGER NOT NULL, claim_token TEXT NOT NULL, worker TEXT DEFAULT '',"
        " lease_until REAL DEFAULT 0, created_at TEXT DEFAULT '', updated_at TEXT DEFAULT '',"
        " PRIMARY KEY(task_id, intent_id), UNIQUE(task_id, question_key, slot))",
        "CREATE TABLE IF NOT EXISTS action_claims("
        "task_id TEXT NOT NULL, action_key TEXT NOT NULL, intent_id INTEGER NOT NULL,"
        " claim_token TEXT NOT NULL, lease_until REAL DEFAULT 0, created_at TEXT DEFAULT '',"
        " updated_at TEXT DEFAULT '', PRIMARY KEY(task_id, action_key))",
        "CREATE TABLE IF NOT EXISTS object_locks("
        "task_id TEXT NOT NULL, object_key TEXT NOT NULL, intent_id INTEGER NOT NULL,"
        " claim_token TEXT NOT NULL, lease_until REAL DEFAULT 0, created_at TEXT DEFAULT '',"
        " updated_at TEXT DEFAULT '', PRIMARY KEY(task_id, object_key))",
        "CREATE TABLE IF NOT EXISTS action_waiters("
        "task_id TEXT NOT NULL, action_key TEXT NOT NULL, question_key TEXT NOT NULL,"
        " intent_id INTEGER NOT NULL, created_at TEXT DEFAULT '',"
        " PRIMARY KEY(task_id, question_key))",
        "CREATE INDEX IF NOT EXISTS idx_questions_status ON questions(task_id, status)",
        "CREATE INDEX IF NOT EXISTS idx_attempt_claims_question ON attempt_claims(task_id, question_key)",
        "CREATE INDEX IF NOT EXISTS idx_action_claims_intent ON action_claims(task_id, intent_id)",
        "CREATE INDEX IF NOT EXISTS idx_object_locks_intent ON object_locks(task_id, intent_id)",
        "CREATE INDEX IF NOT EXISTS idx_action_waiters_action ON action_waiters(task_id, action_key)",
    )
    async with _write_guard(store):
        for sql in ddl:
            await store.db.execute(sql)
        with contextlib.suppress(Exception):
            _cols = {str(dict(c).get("name") or "") for c in
                     await store._fetchall("PRAGMA table_info(questions)")}
            if "action_key" not in _cols:
                await store.db.execute(
                    "ALTER TABLE questions ADD COLUMN action_key TEXT DEFAULT ''")
        # One active intent per (task, question, action).  The same physical
        # action may serve *different* questions (those queue as action
        # waiters), but the same action cannot be duplicated for one question.
        with contextlib.suppress(Exception):
            await store.db.execute("DROP INDEX IF EXISTS uq_intent_action_active")
            await store.db.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS uq_intent_question_action_active"
                " ON exploration_nodes(task_id,"
                " json_extract(payload,'$.question_key'),"
                " json_extract(payload,'$.action_key'))"
                " WHERE kind='intent' AND state IN ('open','running','paused')"
                " AND json_extract(payload,'$.question_key') IS NOT NULL"
                " AND json_extract(payload,'$.action_key') IS NOT NULL"
                " AND json_extract(payload,'$.action_key') <> ''")
        await store.db.commit()
    with contextlib.suppress(Exception):
        setattr(store, "_control_plane_ready", True)


# --------------------------------------------------------------------------- #
# Canonical identity
# --------------------------------------------------------------------------- #


def _target_of(summary: str, payload: Mapping[str, Any]) -> str:
    for key in ("target", "host", "hostname", "domain"):
        raw = str(payload.get(key) or "").strip()
        if raw:
            if "://" in raw:
                with contextlib.suppress(Exception):
                    return (urlsplit(raw).hostname or raw).lower()
            return raw.split("/", 1)[0].split(":", 1)[0].lower()
    m = _TARGET_RE.search(str(summary or ""))
    if m:
        raw = m.group(0).strip().rstrip(".,;:，。；）)")
        if "://" in raw:
            with contextlib.suppress(Exception):
                return (urlsplit(raw).hostname or raw).split(":", 1)[0].lower()
            return raw.split(":", 1)[0].lower()
        return raw.split(":", 1)[0].lower()
    return ""


def _paths_of(summary: str, payload: Mapping[str, Any]) -> list[str]:
    text = str(summary or "")
    out: list[str] = []
    # URLs first: take their paths.
    for u in _URL_RE.findall(text):
        with contextlib.suppress(Exception):
            p = urlsplit(u).path or "/"
            if p not in out:
                out.append(p)
    # Remove URL literals before looking for bare paths; otherwise host/path
    # fragments are double-counted.
    rest = _URL_RE.sub(" ", text)
    for p in _PATH_RE.findall(rest):
        if not p or p.startswith("//") or p in ("/",):
            if p == "/" and p not in out:
                out.append(p)
            continue
        if p not in out:
            out.append(p)
    for key in ("endpoint", "path"):
        raw = str(payload.get(key) or "").strip()
        if raw:
            # Planner sometimes packs multiple endpoints into one string
            # ("/file/1.pdf,/file/5.pdf").  Split before deriving question
            # directories, otherwise the same file set looks like a different
            # question.
            for piece in re.split(r"[,，\s]+", raw):
                s = piece.strip()
                if not s:
                    continue
                with contextlib.suppress(Exception):
                    p = urlsplit(s).path if "://" in s else s
                    p = (p or "/").split("?", 1)[0]
                    if p and p not in out:
                        out.append(p)
    for key in ("endpoints", "paths", "urls"):
        vals = payload.get(key)
        if isinstance(vals, (list, tuple)):
            for raw in vals[:8]:
                s = str(raw or "").strip()
                if not s:
                    continue
                with contextlib.suppress(Exception):
                    p = urlsplit(s).path if "://" in s else s
                    p = (p or "/").split("?", 1)[0]
                    if p and p not in out:
                        out.append(p)
    return out


def _norm_technique(technique: str, summary: str) -> tuple[str, str]:
    raw = str(technique or "").strip().lower().replace("-", "_")
    family = _FAMILY_ALIASES.get(raw, "")
    if not family:
        for name, pat in _FAMILY_SUMMARY:
            if pat.search(str(summary or "")):
                family = name
                break
    if not family:
        family = raw or "general"
    return raw or family, family


def _paths_action(paths: Iterable[str]) -> list[str]:
    out: list[str] = []
    for p in paths:
        q = str(p or "").strip()
        if not q:
            continue
        q = q.split("?", 1)[0].split("#", 1)[0]
        if not q.startswith("/"):
            q = "/" + q
        if q != "/":
            q = q.rstrip("/")
        if q not in out:
            out.append(q)
    return sorted(out)[:8]


def _dirs_of(paths: Iterable[str]) -> list[str]:
    dirs: list[str] = []
    for p in paths:
        q = str(p or "/").split("?", 1)[0]
        if not q.startswith("/"):
            q = "/" + q
        if q.endswith("/") and q != "/":
            q = q[:-1]
        d = q.rsplit("/", 1)[0] if "/" in q[1:] else "/"
        d = d or "/"
        if d not in dirs:
            dirs.append(d)
    return sorted(dirs)[:4]


def _finding_id(summary: str, payload: Mapping[str, Any]) -> int:
    for key in ("finding_id", "derived_from_finding", "target_finding_id"):
        with contextlib.suppress(Exception):
            v = int(payload.get(key) or 0)
            if v > 0:
                return v
    m = _FINDING_RE.search(str(summary or ""))
    return int(m.group(1)) if m else 0


def _lane(summary: str, payload: Mapping[str, Any]) -> str:
    try:
        from qsight.core import scheduling_lanes as _lanes

        return _lanes.classify_lane(str(summary or ""), dict(payload))
    except Exception:  # noqa: BLE001
        return "primary"


def compute_identity(summary: str, payload: Mapping[str, Any] | None = None,
                     technique: str = "") -> dict[str, Any]:
    """Build question_key / action_key / resolution metadata deterministically.

    The planner may provide explicit structured fields, but the fallback is
    intentionally local and explainable: no LLM/embedding call on the hot path.
    """
    p = dict(payload or {})
    tech = str(technique or p.get("technique") or "").strip()
    target = _target_of(summary, p)
    paths = _paths_of(summary, p)
    raw_tech, family = _norm_technique(tech, summary)
    lane = _lane(summary, p)
    fid = _finding_id(summary, p)
    method = ""
    for key in ("method", "http_method"):
        if p.get(key):
            method = str(p.get(key)).upper()
            break
    if not method:
        m = _METHOD_RE.search(str(summary or ""))
        method = m.group(1).upper() if m else "GET"
    param = str(p.get("parameter") or p.get("param") or "").strip()

    explicit_q = str(p.get("question_key") or p.get("question") or "").strip()
    if explicit_q and (explicit_q.startswith(_EXPLORE_PREFIX) or explicit_q.startswith(_VERIFY_PREFIX)):
        qkey = explicit_q[:300]
    elif lane == "verify" and fid:
        qkey = f"{_VERIFY_PREFIX}finding:{fid}"
    else:
        dim = ""
        if family == "directory_discovery":
            dim = ""
        elif family == "file_disclosure":
            dim = ",".join(_dirs_of(paths))
        else:
            dim = ",".join(_paths_action(paths))
        if not dim and family not in ("directory_discovery",):
            dim = "/"
        if family in ("general", "recon") and not paths and not fid:
            # Unknown shape: don't collapse unrelated generic thoughts into
            # one question.  Fall back to the canonical action identity.
            dim = f"h:{hashlib.sha1(str(summary or '').encode('utf-8', 'ignore')).hexdigest()[:10]}"
        qkey = (f"{_VERIFY_PREFIX}" if lane == "verify" else f"{_EXPLORE_PREFIX}") + "|".join([
            target or "global", family, dim or "-",
        ])
        if fid and lane == "verify":
            qkey = f"{_VERIFY_PREFIX}finding:{fid}"
        qkey = qkey[:300]

    body = p.get("body") or p.get("body_tpl") or ""
    body_sig = hashlib.sha1(str(body).encode("utf-8", "ignore")).hexdigest()[:10] if body else ""
    raw_paths = _paths_action(paths)
    # Action identity must not collapse unrelated path-less intents (notably
    # "verify finding #1" vs "verify finding #2").  A concrete endpoint/
    # parameter/body/object makes the action shareable across questions;
    # otherwise (or for verification) the question key discriminates it.
    _raw_objs = (p.get("object_ids") or p.get("objects") or p.get("object_id")
                 or p.get("object"))
    if isinstance(_raw_objs, str):
        _objs_l = [_raw_objs]
    elif isinstance(_raw_objs, (list, tuple)):
        _objs_l = [str(x) for x in _raw_objs if str(x).strip()]
    else:
        _objs_l = []
    _identity = str(
        p.get("credential_id") or p.get("identity") or p.get("username")
        or p.get("account") or p.get("user") or "").strip()
    _specific_action = bool(
        (target and target != "global") or raw_paths or param or body or _raw_objs)
    _action_parts = [
        "act", target or "global", method, ",".join(raw_paths) or "-",
        param or "-", raw_tech or family, body_sig or "-",
        f"id:{_identity[:60]}" if _identity else "-",
        "obj:" + ",".join(sorted(_objs_l))[:120] if _objs_l else "-",
    ]
    if fid:
        _action_parts.append(f"fid:{fid}")
    if lane == "verify" or not _specific_action:
        _action_parts.append(f"q:{qkey}")
    action_key = "|".join(_action_parts)[:400]

    explicit_policy = str(p.get("resolution_policy") or "").strip().lower()
    policy = explicit_policy if explicit_policy in {"observed", "verified"} else (
        "verified" if lane == "verify" else "observed")
    expected = p.get("expected_assertions")
    if isinstance(expected, str):
        expected = [expected] if expected.strip() else []
    if not isinstance(expected, (list, tuple)):
        expected = []
    expected = [str(x)[:240] for x in expected if str(x).strip()]
    if policy == "verified" and fid:
        expected.append(f"finding:{fid}|finding_state|verified/")
    expected = list(dict.fromkeys(expected))[:12]

    allow_parallel = bool(p.get("allow_parallel") or str(p.get("parallel_policy") or "").lower() in {
        "allow2", "parallel", "two", "2",
    })
    max_parallel = 2 if allow_parallel and lane != "verify" else 1
    explicit_side = str(p.get("side_effect") or "").strip().lower()
    side_effect = explicit_side if explicit_side in {"read", "write", "destructive"} else (
        "write" if _WRITE_TECH.search(f"{tech} {summary}") else "read")
    objects_raw = p.get("object_ids") or p.get("objects") or p.get("object_id") or p.get("object")
    if isinstance(objects_raw, str):
        objects = [objects_raw]
    elif isinstance(objects_raw, (list, tuple)):
        objects = [str(x) for x in objects_raw if str(x).strip()]
    else:
        objects = []
    if not objects and side_effect != "read":
        for key in ("username", "account", "user"):
            if p.get(key):
                objects.append(str(p[key]))
    objects = list(dict.fromkeys(objects))[:20]

    return {
        "question_key": qkey,
        "action_key": action_key,
        "resolution_policy": policy,
        "expected_assertions": expected,
        "lane": lane,
        "max_parallel": max_parallel,
        "side_effect": side_effect,
        "object_ids": objects,
        "target": target,
        "aspect": family,
        "paths": raw_paths,
        "finding_id": fid,
        "technique": raw_tech or family,
    }


# --------------------------------------------------------------------------- #
# Question lifecycle
# --------------------------------------------------------------------------- #


async def ensure_question(store: Any, task_id: str, ident: Mapping[str, Any],
                          summary: str = "") -> dict[str, Any]:
    await ensure(store)
    qkey = str(ident.get("question_key") or "")
    if not qkey:
        return {}
    now = _iso_now()
    async with _write_guard(store):
        row = await store._fetchone(
            "SELECT * FROM questions WHERE task_id=? AND question_key=?", (task_id, qkey))
        if row is None:
            await store.db.execute(
                "INSERT INTO questions(task_id,question_key,question_text,status,resolution_policy,"
                " lane,max_parallel,expected_assertions,priority,created_at,updated_at)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (task_id, qkey, str(summary or "")[:600], "open",
                 str(ident.get("resolution_policy") or "observed"),
                 str(ident.get("lane") or "primary"),
                 int(ident.get("max_parallel") or 1),
                 _dumps(list(ident.get("expected_assertions") or [])), 50, now, now))
        else:
            # Existing question: keep resolution state, widen only metadata.
            exp = list(dict.fromkeys(list(_loads(row["expected_assertions"], []) or [])
                                     + list(ident.get("expected_assertions") or [])))
            await store.db.execute(
                "UPDATE questions SET expected_assertions=?,"
                " max_parallel=CASE WHEN max_parallel=1 AND ?=2 THEN 2 ELSE max_parallel END,"
                " resolution_policy=CASE WHEN resolution_policy='verified' THEN 'verified' ELSE ? END,"
                " updated_at=? WHERE task_id=? AND question_key=?",
                (_dumps(exp[:12]), int(ident.get("max_parallel") or 1),
                 str(ident.get("resolution_policy") or "observed"), now, task_id, qkey))
        with contextlib.suppress(Exception):
            await store.db.execute(
                "UPDATE questions SET action_key=? WHERE task_id=? AND question_key=?"
                " AND COALESCE(action_key,'')=''",
                (str(ident.get("action_key") or ""), task_id, qkey))
        await store.db.commit()
        row = await store._fetchone(
            "SELECT * FROM questions WHERE task_id=? AND question_key=?", (task_id, qkey))
        return dict(row or {})


async def prepare_intent(store: Any, task_id: str, summary: str,
                         payload: Mapping[str, Any] | None = None,
                         technique: str = "") -> tuple[dict[str, Any], dict[str, Any]]:
    """Compute identity, ensure the question row, and return (payload, identity)."""
    p = dict(payload or {})
    ident = compute_identity(summary, p, technique=technique)
    # Preserve explicit planner values not covered by the canonical builder.
    for key in ("question_key", "action_key", "resolution_policy", "expected_assertions",
                "lane", "max_parallel", "side_effect", "object_ids"):
        if key not in p or p.get(key) in (None, "", []):
            p[key] = ident.get(key)
    await ensure_question(store, task_id, ident, summary)
    return p, ident


async def active_action_intent(store: Any, task_id: str, action_key: str,
                               *, exclude_id: int = 0,
                               question_key: str = "") -> int:
    if not action_key:
        return 0
    await ensure(store)
    rows = await store._fetchall(
        "SELECT id,state,payload FROM exploration_nodes WHERE task_id=? AND kind='intent'"
        " AND state IN ('open','running','paused') ORDER BY id DESC LIMIT 200", (task_id,))
    for r in rows or []:
        iid = int(r["id"])
        if iid == int(exclude_id or 0):
            continue
        p = _row_payload(dict(r))
        if (str(p.get("action_key") or "") == action_key
                and (not question_key
                     or str(p.get("question_key") or "") == question_key)):
            return iid
    return 0


async def attach_intent(store: Any, task_id: str, intent_id: int, summary: str,
                        payload: Mapping[str, Any] | None = None,
                        technique: str = "") -> dict[str, Any]:
    """Attach question/action identity to an already-created intent node."""
    p = dict(payload or {})
    ident = compute_identity(summary, p, technique=technique)
    q = await ensure_question(store, task_id, ident, summary)
    p.update({k: ident.get(k) for k in (
        "question_key", "action_key", "resolution_policy", "expected_assertions",
        "lane", "max_parallel", "side_effect", "object_ids")})
    await store.update_node(int(intent_id), payload=p)
    return {"identity": ident, "question": q, "payload": p}


def auto_parallel_stall_s() -> float:
    """Seconds a single primary attempt may hold a question before a queued
    second approach is allowed automatically.  Explicit ``allow_parallel``
    still opens two slots immediately."""
    raw = os.environ.get("QSIGHT_CP_PARALLEL_STALL_S", "").strip()
    try:
        val = float(raw) if raw else 180.0
    except (TypeError, ValueError):
        val = 180.0
    return max(0.0, val)


def _iso_epoch(raw: Any) -> float:
    try:
        dt = datetime.fromisoformat(str(raw or "").replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return float(dt.timestamp())
    except Exception:  # noqa: BLE001
        return 0.0


async def _primary_stalled(store: Any, task_id: str, qkey: str, *,
                           now: float, current_intent_id: int) -> tuple[bool, int, float]:
    """Return (stalled, primary_intent_id, age_s) for the question's owner."""
    row = await store._fetchone(
        "SELECT intent_id,created_at FROM attempt_claims WHERE task_id=? AND question_key=?"
        " ORDER BY slot LIMIT 1", (task_id, qkey))
    if row is None:
        return False, 0, 0.0
    pid = int(row["intent_id"] or 0)
    if not pid or pid == int(current_intent_id or 0):
        return False, pid, 0.0
    age = now - _iso_epoch(row["created_at"])
    threshold = auto_parallel_stall_s()
    if age < threshold:
        return False, pid, age
    # Recent fact/finding from the primary means it is still producing, not stalled.
    since = datetime.fromtimestamp(now - threshold, timezone.utc).isoformat(timespec="seconds")
    recent = False
    with contextlib.suppress(Exception):
        f = await store._fetchone(
            "SELECT 1 x FROM exploration_nodes WHERE task_id=? AND kind IN ('fact','finding')"
            " AND created_at>=? AND json_extract(payload,'$.intent_id')=? LIMIT 1",
            (task_id, since, pid))
        recent = f is not None
    if not recent:
        with contextlib.suppress(Exception):
            f = await store._fetchone(
                "SELECT 1 x FROM findings WHERE task_id=? AND intent_id=? AND created_at>=? LIMIT 1",
                (task_id, pid, since))
            recent = f is not None
    return (not recent), pid, age


async def claim_attempt(store: Any, task_id: str, intent_id: int, *,
                        worker: str = "", lease_s: int = 900,
                        mark_running: bool = False,
                        extra_payload: Mapping[str, Any] | None = None,
                        auto_parallel: bool = True) -> dict[str, Any]:
    """Atomically claim a question slot, action and object locks for an intent.

    ``mark_running=True`` sets the intent state to running in the SAME commit
    as the claim rows (and merges ``extra_payload`` such as the endpoint lock),
    so a crash can never leave a live claim with an open intent or a running
    intent without its claim.  ``auto_parallel`` permits a queued second
    approach after the primary has stalled for ``auto_parallel_stall_s()``.
    """
    await ensure(store)
    now = _now()
    lease_s = max(30, int(lease_s or 900))
    _extra = dict(extra_payload or {})
    async with _write_guard(store):
        row = await store._fetchone(
            "SELECT id,state,summary,payload FROM exploration_nodes WHERE task_id=? AND id=?",
            (task_id, int(intent_id)))
        if row is None:
            return {"ok": False, "reason": "intent_missing", "payload": {}}
        node = dict(row)
        payload = _row_payload(node)
        state = str(node.get("state") or "")
        if state in {"done", "blocked", "cancelled", "expired", "stale"}:
            return {"ok": False, "reason": f"intent_{state}", "payload": payload}
        ident = compute_identity(str(node.get("summary") or ""), payload,
                                 technique=str(payload.get("technique") or ""))
        qkey = str(payload.get("question_key") or ident["question_key"])
        action_key = str(payload.get("action_key") or ident["action_key"])
        token = str(payload.get("claim_token") or "")
        # Already claimed by this attempt (e.g. blackboard claim then work
        # entry) and still owns the slot: just extend/return.
        if token:
            ex = await store._fetchone(
                "SELECT * FROM attempt_claims WHERE task_id=? AND intent_id=? AND claim_token=?",
                (task_id, int(intent_id), token))
            if ex is not None and float(ex["lease_until"] or 0) > now and str(ex["question_key"]) == qkey:
                await store.db.execute(
                    "UPDATE attempt_claims SET lease_until=?,updated_at=? WHERE task_id=? AND intent_id=?",
                    (now + lease_s, _iso_now(), task_id, int(intent_id)))
                await store.db.execute(
                    "UPDATE action_claims SET lease_until=?,updated_at=? WHERE task_id=? AND intent_id=? AND claim_token=?",
                    (now + lease_s, _iso_now(), task_id, int(intent_id), token))
                await store.db.execute(
                    "UPDATE object_locks SET lease_until=?,updated_at=? WHERE task_id=? AND intent_id=? AND claim_token=?",
                    (now + lease_s, _iso_now(), task_id, int(intent_id), token))
                # Keep the node payload's lease mirror consistent with the
                # refreshed claim rows.  ``blackboard.claim`` returns this
                # payload to the worker; a stale lease_until here would make
                # the worker's initial lease view disagree with the DB.
                payload.update({
                    "question_key": qkey,
                    "action_key": action_key,
                    "claim_token": token,
                    "claim_slot": int(ex["slot"] or 0),
                    "lease_until": now + lease_s,
                    "lease_owner": str(worker or "")[:60],
                })
                if _extra:
                    payload.update(_extra)
                if mark_running or _extra:
                    await store.db.execute(
                        "UPDATE exploration_nodes SET state=?,worker=?,payload=?,updated_at=?"
                        " WHERE task_id=? AND id=?",
                        ("running" if mark_running else str(node.get("state") or "running"),
                         str(worker or "")[:40], _dumps(payload), _iso_now(),
                         task_id, int(intent_id)))
                await store.db.commit()
                payload.setdefault("question_key", qkey)
                payload.setdefault("action_key", action_key)
                return {"ok": True, "reason": "already_claimed", "payload": payload,
                        "question_key": qkey, "claim_token": token,
                        "auto_parallel_upgraded": False}
        # Re-read / create the question row.
        qrow = await store._fetchone(
            "SELECT * FROM questions WHERE task_id=? AND question_key=?", (task_id, qkey))
        if qrow is None:
            ident2 = dict(ident, question_key=qkey, action_key=action_key)
            await store.db.execute(
                "INSERT OR IGNORE INTO questions(task_id,question_key,question_text,status,"
                " resolution_policy,lane,max_parallel,expected_assertions,priority,"
                " action_key,created_at,updated_at)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (task_id, qkey, str(node.get("summary") or "")[:600], "open",
                 str(payload.get("resolution_policy") or ident2["resolution_policy"]),
                 str(payload.get("lane") or ident2["lane"]),
                 int(payload.get("max_parallel") or ident2["max_parallel"] or 1),
                 _dumps(list(payload.get("expected_assertions") or ident2["expected_assertions"] or [])),
                 50, action_key, _iso_now(), _iso_now()))
            await store.db.commit()
            qrow = await store._fetchone(
                "SELECT * FROM questions WHERE task_id=? AND question_key=?", (task_id, qkey))
        if qrow is None:
            return {"ok": False, "reason": "question_missing", "payload": payload}
        _q_action = str(qrow["action_key"]) if "action_key" in qrow.keys() else ""
        if action_key and not _q_action:
            await store.db.execute(
                "UPDATE questions SET action_key=? WHERE task_id=? AND question_key=?",
                (action_key, task_id, qkey))
            await store.db.commit()
            qrow = await store._fetchone(
                "SELECT * FROM questions WHERE task_id=? AND question_key=?", (task_id, qkey))
        if str(qrow["status"] or "open") != "open":
            return {"ok": False, "reason": "question_resolved", "payload": payload,
                    "question_key": qkey}
        token = _new_token()
        max_parallel = max(1, int(qrow["max_parallel"] or 1))
        # Remove expired leases for this question and for the action/objects.
        await store.db.execute(
            "DELETE FROM attempt_claims WHERE task_id=? AND question_key=? AND lease_until < ?",
            (task_id, qkey, now))
        await store.db.execute(
            "DELETE FROM action_claims WHERE task_id=? AND action_key=? AND lease_until < ?",
            (task_id, action_key, now))
        slot = -1
        _auto_upgraded = False
        for cand in range(max_parallel):
            cur = await store.db.execute(
                "INSERT OR IGNORE INTO attempt_claims(task_id,question_key,intent_id,slot,"
                " claim_token,worker,lease_until,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)",
                (task_id, qkey, int(intent_id), cand, token, str(worker or "")[:60],
                 now + lease_s, _iso_now(), _iso_now()))
            if int(cur.rowcount or 0) == 1:
                slot = cand
                break
        if slot < 0 and auto_parallel and max_parallel == 1:
            # Auto second route: only when another attempt is explicitly
            # queued for this question and the primary has held it beyond the
            # stall threshold without producing a recent fact/finding.
            try:
                _stalled, _pid, _age = await _primary_stalled(
                    store, task_id, qkey, now=now, current_intent_id=int(intent_id))
                if _stalled:
                    await store.db.execute(
                        "UPDATE questions SET max_parallel=2,updated_at=?"
                        " WHERE task_id=? AND question_key=? AND max_parallel=1",
                        (_iso_now(), task_id, qkey))
                    cur = await store.db.execute(
                        "INSERT OR IGNORE INTO attempt_claims(task_id,question_key,intent_id,slot,"
                        " claim_token,worker,lease_until,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)",
                        (task_id, qkey, int(intent_id), 1, token, str(worker or "")[:60],
                         now + lease_s, _iso_now(), _iso_now()))
                    if int(cur.rowcount or 0) == 1:
                        slot = 1
                        _auto_upgraded = True
            except Exception:  # noqa: BLE001 - auto-upgrade is best effort
                slot = -1
        if slot < 0:
            await store.db.commit()
            return {"ok": False, "reason": "question_busy", "payload": payload,
                    "question_key": qkey}
        # One active exact action across all questions.
        ac = await store._fetchone(
            "SELECT intent_id,claim_token,lease_until FROM action_claims"
            " WHERE task_id=? AND action_key=?", (task_id, action_key))
        if ac is not None and int(ac["intent_id"] or 0) != int(intent_id):
            # Another attempt is already executing this exact action. Release
            # the question slot we just took and skip.
            await store.db.execute(
                "DELETE FROM attempt_claims WHERE task_id=? AND intent_id=? AND claim_token=?",
                (task_id, int(intent_id), token))
            # Same action serves another open question: park this question as
            # a waiter on the action owner.  When the owner resolves, the
            # same observation is fanned back to all waiting questions.
            await store.db.execute(
                "INSERT INTO action_waiters(task_id,action_key,question_key,intent_id,created_at)"
                " VALUES(?,?,?,?,?) ON CONFLICT(task_id,question_key) DO UPDATE SET"
                " action_key=excluded.action_key,intent_id=excluded.intent_id,"
                " created_at=excluded.created_at",
                (task_id, action_key, qkey, int(intent_id), _iso_now()))
            await store.db.commit()
            return {"ok": False, "reason": "action_busy", "payload": payload,
                    "question_key": qkey, "busy_intent": int(ac["intent_id"] or 0)}
        await store.db.execute(
            "INSERT INTO action_claims(task_id,action_key,intent_id,claim_token,lease_until,"
            " created_at,updated_at) VALUES(?,?,?,?,?,?,?)"
            " ON CONFLICT(task_id,action_key) DO UPDATE SET intent_id=excluded.intent_id,"
            " claim_token=excluded.claim_token,lease_until=excluded.lease_until,"
            " updated_at=excluded.updated_at",
            (task_id, action_key, int(intent_id), token, now + lease_s,
             _iso_now(), _iso_now()))
        await store.db.execute(
            "DELETE FROM action_waiters WHERE task_id=? AND question_key=?", (task_id, qkey))
        # Object locks for write/destructive attempts declared with objects.
        objects = list(payload.get("object_ids") or ident.get("object_ids") or [])
        if str(payload.get("side_effect") or ident.get("side_effect") or "read") != "read" and objects:
            locked: list[str] = []
            failed_obj = ""
            for obj in objects[:20]:
                okey = str(obj)[:200]
                await store.db.execute(
                    "DELETE FROM object_locks WHERE task_id=? AND object_key=? AND lease_until < ?",
                    (task_id, okey, now))
                ex = await store._fetchone(
                    "SELECT intent_id,claim_token FROM object_locks WHERE task_id=? AND object_key=?",
                    (task_id, okey))
                if ex is not None and int(ex["intent_id"] or 0) != int(intent_id):
                    failed_obj = okey
                    break
                await store.db.execute(
                    "INSERT INTO object_locks(task_id,object_key,intent_id,claim_token,lease_until,"
                    " created_at,updated_at) VALUES(?,?,?,?,?,?,?)"
                    " ON CONFLICT(task_id,object_key) DO UPDATE SET intent_id=excluded.intent_id,"
                    " claim_token=excluded.claim_token,lease_until=excluded.lease_until,"
                    " updated_at=excluded.updated_at",
                    (task_id, okey, int(intent_id), token, now + lease_s,
                     _iso_now(), _iso_now()))
                locked.append(okey)
            if failed_obj:
                for okey in locked:
                    await store.db.execute(
                        "DELETE FROM object_locks WHERE task_id=? AND object_key=? AND claim_token=?",
                        (task_id, okey, token))
                await store.db.execute(
                    "DELETE FROM action_claims WHERE task_id=? AND intent_id=? AND claim_token=?",
                    (task_id, int(intent_id), token))
                await store.db.execute(
                    "DELETE FROM attempt_claims WHERE task_id=? AND intent_id=? AND claim_token=?",
                    (task_id, int(intent_id), token))
                await store.db.commit()
                return {"ok": False, "reason": "object_busy", "payload": payload,
                        "question_key": qkey, "object": failed_obj}
        payload.update({
            "question_key": qkey,
            "action_key": action_key,
            "resolution_policy": str(payload.get("resolution_policy") or ident["resolution_policy"]),
            "lane": str(payload.get("lane") or ident["lane"]),
            "claim_token": token,
            "claim_slot": slot,
            "lease_until": now + lease_s,
            "lease_owner": str(worker or "")[:60],
        })
        if _extra:
            payload.update(_extra)
        if mark_running:
            await store.db.execute(
                "UPDATE exploration_nodes SET state='running',worker=?,payload=?,updated_at=?"
                " WHERE task_id=? AND id=?",
                (str(worker or "")[:40], _dumps(payload), _iso_now(),
                 task_id, int(intent_id)))
        else:
            await store.db.execute(
                "UPDATE exploration_nodes SET payload=?,updated_at=? WHERE task_id=? AND id=?",
                (_dumps(payload), _iso_now(), task_id, int(intent_id)))
        await store.db.commit()
    return {"ok": True, "reason": "claimed", "payload": payload,
            "question_key": qkey, "claim_token": token, "action_key": action_key,
            "slot": slot, "auto_parallel_upgraded": bool(_auto_upgraded)}


async def release_attempt(store: Any, task_id: str, intent_id: int, *,
                          reason: str = "") -> dict[str, Any]:
    """Release all claims held by this intent, fenced by its claim token."""
    await ensure(store)
    async with _write_guard(store):
        row = await store._fetchone(
            "SELECT payload FROM exploration_nodes WHERE task_id=? AND id=?",
            (task_id, int(intent_id)))
        payload = _row_payload(dict(row) if row is not None else {})
        token = str(payload.get("claim_token") or "")
        qkey = str(payload.get("question_key") or "")
        released = 0
        if token:
            for sql in (
                "DELETE FROM attempt_claims WHERE task_id=? AND intent_id=? AND claim_token=?",
                "DELETE FROM action_claims WHERE task_id=? AND intent_id=? AND claim_token=?",
                "DELETE FROM object_locks WHERE task_id=? AND intent_id=? AND claim_token=?",
            ):
                cur = await store.db.execute(sql, (task_id, int(intent_id), token))
                released += int(cur.rowcount or 0)
            payload["claim_released"] = True
            payload["claim_released_reason"] = str(reason or "")[:120]
            await store.db.execute(
                "UPDATE exploration_nodes SET payload=?,updated_at=? WHERE task_id=? AND id=?",
                (_dumps(payload), _iso_now(), task_id, int(intent_id)))
        await store.db.commit()
    return {"released": released, "question_key": qkey,
            "token": token, "payload": payload}


async def touch_attempt(store: Any, task_id: str, intent_id: int, *,
                        lease_s: int = 900, worker: str = "") -> None:
    await ensure(store)
    async with _write_guard(store):
        row = await store._fetchone(
            "SELECT payload FROM exploration_nodes WHERE task_id=? AND id=?",
            (task_id, int(intent_id)))
        payload = _row_payload(dict(row) if row is not None else {})
        token = str(payload.get("claim_token") or "")
        if not token:
            return
        until = _now() + max(30, int(lease_s or 900))
        for table in ("attempt_claims", "action_claims", "object_locks"):
            await store.db.execute(
                f"UPDATE {table} SET lease_until=?,updated_at=? WHERE task_id=? AND intent_id=? AND claim_token=?",
                (until, _iso_now(), task_id, int(intent_id), token))
        await store.db.commit()


async def pause_task_claims(store: Any, task_id: str, *,
                            reason: str = "operator_pause") -> dict[str, Any]:
    """Pause active attempts and immediately release their claims/locks.

    Running intents become ``paused`` with ``paused_by='operator_pause'`` and
    ``resume_requeue=True``; intents already marked superseded become
    ``cancelled``.  ``requeue_task_paused`` turns only our operator-paused
    intents back to open on resume.  Paused-by-mainline / state-invalidated
    intents are never touched.
    """
    await ensure(store)
    paused: list[int] = []
    cancelled: list[int] = []
    async with _write_guard(store):
        rows = await store._fetchall(
            "SELECT id,state,payload FROM exploration_nodes WHERE task_id=? AND kind='intent'"
            " AND (state='running' OR json_extract(payload,'$.claim_token') IS NOT NULL)",
            (task_id,)) or []
        for r in rows:
            iid = int(r["id"])
            p = _row_payload(dict(r))
            state = str(r["state"] or "")
            token = str(p.get("claim_token") or "")
            # Never touch an attempt paused for another reason.
            if state == "paused" and str(p.get("paused_by") or "") not in ("", "operator_pause"):
                continue
            for table in ("attempt_claims", "action_claims", "object_locks"):
                await store.db.execute(
                    f"DELETE FROM {table} WHERE task_id=? AND intent_id=?", (task_id, iid))
            p["claim_released"] = True
            p["claim_released_reason"] = str(reason or "operator_pause")[:120]
            for _k in ("claim_token", "claim_slot", "lease_owner", "lease_until"):
                p.pop(_k, None)
            if p.get("cancel_requested") or p.get("attempt_status") == "superseded":
                p["paused_by"] = ""
                p["resume_requeue"] = False
                await store.db.execute(
                    "UPDATE exploration_nodes SET state='cancelled',payload=?,updated_at=?"
                    " WHERE task_id=? AND id=?", (_dumps(p), _iso_now(), task_id, iid))
                cancelled.append(iid)
            else:
                p.update({
                    "paused_by": "operator_pause",
                    "paused_at": _iso_now(),
                    "resume_requeue": True,
                    "previous_state": state or "running",
                })
                await store.db.execute(
                    "UPDATE exploration_nodes SET state='paused',payload=?,updated_at=?"
                    " WHERE task_id=? AND id=?", (_dumps(p), _iso_now(), task_id, iid))
                paused.append(iid)
        await store.db.commit()
    with contextlib.suppress(Exception):
        await store.add_activity(
            task_id, 0, 0, "system", "暂停：释放 claim 并暂存尝试",
            f"paused={len(paused)}、cancelled={len(cancelled)}；{reason}。"
            "恢复时会重新排队并重新领取。", kind="system")
    return {"paused": paused, "cancelled": cancelled}


async def requeue_task_paused(store: Any, task_id: str, *,
                              reason: str = "operator_resume") -> dict[str, Any]:
    """Requeue only attempts paused by the operator (not mainline/state pauses)."""
    await ensure(store)
    requeued: list[int] = []
    cancelled: list[int] = []
    async with _write_guard(store):
        rows = await store._fetchall(
            "SELECT id,payload FROM exploration_nodes WHERE task_id=? AND kind='intent'"
            " AND state='paused' AND json_extract(payload,'$.paused_by')='operator_pause'"
            " AND json_extract(payload,'$.resume_requeue')=1", (task_id,)) or []
        for r in rows:
            iid = int(r["id"])
            p = _row_payload(dict(r))
            qkey = str(p.get("question_key") or "")
            qrow = None
            if qkey:
                qrow = await store._fetchone(
                    "SELECT status FROM questions WHERE task_id=? AND question_key=?",
                    (task_id, qkey))
            for _k in ("paused_by", "paused_at", "resume_requeue", "previous_state",
                       "claim_token", "claim_slot", "lease_owner", "lease_until",
                       "claim_released", "claim_released_reason", "cancel_requested",
                       "attempt_status", "superseded_by", "cancel_reason"):
                p.pop(_k, None)
            if qrow is not None and str(qrow["status"] or "open") != "open":
                p["cancelled_by"] = "question_already_resolved"
                await store.db.execute(
                    "UPDATE exploration_nodes SET state='cancelled',payload=?,updated_at=?"
                    " WHERE task_id=? AND id=?", (_dumps(p), _iso_now(), task_id, iid))
                cancelled.append(iid)
            else:
                await store.db.execute(
                    "UPDATE exploration_nodes SET state='open',payload=?,updated_at=?"
                    " WHERE task_id=? AND id=?", (_dumps(p), _iso_now(), task_id, iid))
                requeued.append(iid)
        await store.db.commit()
    with contextlib.suppress(Exception):
        await store.add_activity(
            task_id, 0, 0, "system", "恢复：重新排队操作者暂停的尝试",
            f"requeued={len(requeued)}、已解决取消={len(cancelled)}；{reason}",
            kind="system")
    if requeued:
        with contextlib.suppress(Exception):
            from qsight.core import wake_bus as _wb

            _wb.notify(task_id, "intents_requeued", source="control_plane")
    return {"requeued": requeued, "cancelled": cancelled}


async def requeue_stale_running(store: Any, task_id: str, *,
                                older_than_s: float = 0.0) -> dict[str, Any]:
    """Recover running intents whose worker claim/lease is already dead.

    This is deliberately fenced: the old worker's claim rows are deleted and
    the intent is put back to open (or cancelled if it had been superseded),
    so the old worker cannot write; a fresh worker must claim a new token.
    Live claims are never touched.  Legacy running intents without a claim
    token fall back to their payload ``lease_until`` (or are treated as orphan
    when no lease exists).
    """
    await ensure(store)
    now = _now()
    requeued: list[int] = []
    cancelled: list[int] = []
    async with _write_guard(store):
        rows = await store._fetchall(
            "SELECT id,payload FROM exploration_nodes WHERE task_id=? AND kind='intent'"
            " AND state='running'", (task_id,)) or []
        for r in rows:
            iid = int(r["id"])
            p = _row_payload(dict(r))
            token = str(p.get("claim_token") or "")
            qkey = str(p.get("question_key") or "")
            action_key = str(p.get("action_key") or "")
            claim = await store._fetchone(
                "SELECT lease_until FROM attempt_claims WHERE task_id=? AND intent_id=?",
                (task_id, iid))
            claim_alive = bool(claim and float(claim["lease_until"] or 0) > now)
            if claim_alive:
                continue
            if not token:
                try:
                    legacy_until = float(p.get("lease_until") or 0)
                except (TypeError, ValueError):
                    legacy_until = 0.0
                if legacy_until > now:
                    continue
            # A running intent with an expired/missing control-plane claim is
            # orphaned.  Revoke everything before making it claimable again.
            for table in ("attempt_claims", "action_claims", "object_locks"):
                await store.db.execute(
                    f"DELETE FROM {table} WHERE task_id=? AND intent_id=?", (task_id, iid))
            p["claim_released"] = True
            p["claim_released_reason"] = "stale_running_recovery"
            for _k in ("claim_token", "claim_slot", "lease_owner", "lease_until"):
                p.pop(_k, None)
            duplicate = None
            if qkey and action_key:
                duplicate = await store._fetchone(
                    "SELECT id FROM exploration_nodes WHERE task_id=? AND kind='intent'"
                    " AND state IN ('open','paused') AND id<>?"
                    " AND json_extract(payload,'$.question_key')=?"
                    " AND json_extract(payload,'$.action_key')=? LIMIT 1",
                    (task_id, iid, qkey, action_key))
            if p.get("cancel_requested") or p.get("attempt_status") == "superseded" or duplicate is not None:
                p["cancelled_by"] = ("duplicate_active_action" if duplicate is not None
                                     else "superseded_stale_running")
                await store.db.execute(
                    "UPDATE exploration_nodes SET state='cancelled',payload=?,updated_at=?"
                    " WHERE task_id=? AND id=?", (_dumps(p), _iso_now(), task_id, iid))
                cancelled.append(iid)
            else:
                p["requeued_from"] = "stale_running"
                p["requeued_at"] = _iso_now()
                await store.db.execute(
                    "UPDATE exploration_nodes SET state='open',payload=?,updated_at=?"
                    " WHERE task_id=? AND id=?", (_dumps(p), _iso_now(), task_id, iid))
                requeued.append(iid)
        await store.db.commit()
    if requeued or cancelled:
        with contextlib.suppress(Exception):
            await store.add_activity(
                task_id, 0, 0, "system", "回收失效 running 租约",
                f"重新排队 {len(requeued)} 条、取消 {len(cancelled)} 条（旧 claim 已撤销）",
                kind="system")
    if requeued:
        with contextlib.suppress(Exception):
            from qsight.core import wake_bus as _wb

            _wb.notify(task_id, "intents_requeued", source="control_plane")
    return {"requeued": requeued, "cancelled": cancelled}


# --------------------------------------------------------------------------- #
# Resolution / invalidation
# --------------------------------------------------------------------------- #


def _value_text(value: Any) -> str:
    if isinstance(value, dict):
        for key in ("text", "value", "summary"):
            if value.get(key) is not None:
                return str(value[key])
        return _dumps(value)
    if isinstance(value, (list, tuple)):
        return _dumps(value)
    return str(value or "")


def _expected_match(pattern: str, subject: str, predicate: str, value: str) -> bool:
    parts = [x.strip() for x in str(pattern or "").split("|")]
    if len(parts) < 3:
        return False
    subj, pred, valpfx = parts[0], parts[1], "|".join(parts[2:]).strip()
    if subj and subj not in (subject, subject.split(":", 1)[-1]):
        return False
    if pred and pred != predicate:
        return False
    if valpfx and not value.startswith(valpfx):
        return False
    return True


async def _max_seq(store: Any, task_id: str) -> int:
    row = await store._fetchone(
        "SELECT COALESCE(MAX(seq),0) m FROM evidence_events WHERE task_id=?", (task_id,))
    return int((row or {"m": 0})["m"] or 0)


async def current_seq(store: Any, task_id: str) -> int:
    """Current evidence-event watermark for a task (for worker delta baselines)."""
    await ensure(store)
    return await _max_seq(store, task_id)


async def resolve_question(store: Any, task_id: str, question_key: str, *,
                           resolved_by: str = "system", resolved_by_ref: str = "",
                           resolver_intent_id: int = 0, reason: str = "",
                           event_seq: int | None = None,
                           sync_waiters: bool = True) -> dict[str, Any]:
    """Mark a question resolved and cancel competing attempts.

    The resolving attempt keeps its claim until it settles (so it can persist
    late evidence and finish), but its probes are blocked because the question
    is no longer open.  Independent ``verify:`` questions have distinct keys
    and are therefore never touched by an observed fact.
    """
    await ensure(store)
    if not question_key:
        return {"resolved": False}
    superseded: list[int] = []
    cancelled_queued: list[int] = []
    async with _write_guard(store):
        qrow = await store._fetchone(
            "SELECT * FROM questions WHERE task_id=? AND question_key=?",
            (task_id, question_key))
        if qrow is None:
            await store.db.commit()
            return {"resolved": False, "reason": "missing"}
        if str(qrow["status"] or "open") == "resolved":
            await store.db.commit()
            return {"resolved": False, "reason": "already_resolved"}
        rows = await store._fetchall(
            "SELECT id,state,payload FROM exploration_nodes WHERE task_id=? AND kind='intent'"
            " AND state IN ('open','running','paused')"
            " AND json_extract(payload,'$.question_key')=?", (task_id, question_key)) or []
        nodes = [dict(r) for r in rows]
        if not resolver_intent_id:
            # Prefer an attempt that currently holds a claim (the verifier that
            # produced the finding_state event), otherwise any running node.
            claims = await store._fetchall(
                "SELECT intent_id FROM attempt_claims WHERE task_id=? AND question_key=?"
                " ORDER BY intent_id DESC", (task_id, question_key)) or []
            claimed_ids = {int(c["intent_id"]) for c in claims}
            for n in nodes:
                if int(n["id"]) in claimed_ids:
                    resolver_intent_id = int(n["id"])
                    break
            if not resolver_intent_id:
                for n in nodes:
                    if str(n["state"]) == "running":
                        resolver_intent_id = int(n["id"])
                        break
        seq = int(event_seq if event_seq is not None else await _max_seq(store, task_id))
        ref = resolved_by_ref or resolved_by
        await store.db.execute(
            "UPDATE questions SET status='resolved',resolved_by=?,resolved_by_ref=?,"
            " resolved_event_seq=?,resolved_at=?,updated_at=? WHERE task_id=? AND question_key=?",
            (f"intent:{resolver_intent_id}" if resolver_intent_id else resolved_by,
             ref, seq, _iso_now(), _iso_now(), task_id, question_key))
        now = _iso_now()
        for n in nodes:
            iid = int(n["id"])
            p = _row_payload(n)
            if iid == int(resolver_intent_id or 0):
                p.update({"question_resolved_by_self": True,
                          "question_resolved_ref": ref})
                await store.db.execute(
                    "UPDATE exploration_nodes SET payload=?,updated_at=? WHERE task_id=? AND id=?",
                    (_dumps(p), now, task_id, iid))
                continue
            p.update({
                "attempt_status": "superseded",
                "superseded_by": ref,
                "cancel_reason": reason or f"resolved_by:{ref}",
                "cancel_requested": True,
            })
            if str(n["state"]) == "running":
                await store.db.execute(
                    "UPDATE exploration_nodes SET payload=?,updated_at=? WHERE task_id=? AND id=?",
                    (_dumps(p), now, task_id, iid))
                superseded.append(iid)
            else:
                p["state"] = "cancelled"
                await store.db.execute(
                    "UPDATE exploration_nodes SET state='cancelled',payload=?,updated_at=?"
                    " WHERE task_id=? AND id=?", (_dumps(p), now, task_id, iid))
                cancelled_queued.append(iid)
            # Revoke all claims of competing attempts.  Their next guard call
            # fails closed and settle marks them cancelled.
            for table in ("attempt_claims", "action_claims", "object_locks"):
                await store.db.execute(
                    f"DELETE FROM {table} WHERE task_id=? AND intent_id=?", (task_id, iid))
        await store.db.commit()
    # Append a real event so workers' delta sequence and the front-end event
    # stream observe resolutions even when the resolving write was a plain
    # fact (which may not have produced a world-state transition itself).
    _ev_seq = 0
    with contextlib.suppress(Exception):
        from qsight.core import evidence_events as _ev

        _evt = await _ev.append_event(
            store, task_id, "question_resolved",
            {"question_key": question_key, "resolved_by_ref": ref,
             "resolver_intent_id": int(resolver_intent_id or 0),
             "superseded_running": superseded, "cancelled_queued": cancelled_queued,
             "reason": reason},
            actor="control_plane", ref=question_key,
            dedupe_key=f"qres:{question_key}:{seq}")
        _ev_seq = int((_evt or {}).get("seq") or 0)
    if _ev_seq:
        with contextlib.suppress(Exception):
            await store._exec(
                "UPDATE questions SET resolved_event_seq=? WHERE task_id=? AND question_key=?",
                (_ev_seq, task_id, question_key))
    _fanned: list[str] = []
    if sync_waiters:
        _fanned = await _fanout_action_waiters(
            store, task_id, question_key, resolved_by=resolved_by,
            resolved_by_ref=ref, reason=reason)
    # Side effects outside the write lock.
    for iid in superseded + cancelled_queued:
        with contextlib.suppress(Exception):
            await store.add_activity(
                task_id, iid, 0, "system", "问题已解决，尝试被取代",
                f"question={question_key[:120]} resolved_by={ref[:120]}（不再继续探测）",
                kind="system")
    with contextlib.suppress(Exception):
        await store.add_activity(
            task_id, int(resolver_intent_id or 0), 0, "system", "信息问题已解决",
            f"{question_key[:160]} → {ref[:160]}；取消排队 {len(cancelled_queued)}，"
            f"通知在途 {len(superseded)}", kind="system")
    with contextlib.suppress(Exception):
        from qsight.core import wake_bus as _wb

        _wb.notify(task_id, "question_resolved", source="control_plane")
    return {"resolved": True, "question_key": question_key, "resolved_by": ref,
            "resolver_intent_id": int(resolver_intent_id or 0),
            "superseded_running": superseded, "cancelled_queued": cancelled_queued,
            "fanned_out": _fanned, "event_seq": _ev_seq or seq}


async def _fanout_action_waiters(store: Any, task_id: str, question_key: str, *,
                                 resolved_by: str, resolved_by_ref: str,
                                 reason: str = "") -> list[str]:
    """Share one action's result with other questions parked on that action.

    The same physical action can serve multiple questions.  When the action
    owner's question is resolved, queued questions that were parked because
    the action was busy are resolved with the same evidence ref, and their
    queued attempts are cancelled.  Verification-policy questions are never
    resolved this way (they must be independently verified).
    """
    out: list[str] = []
    try:
        q = await store._fetchone(
            "SELECT action_key,resolution_policy FROM questions WHERE task_id=? AND question_key=?",
            (task_id, question_key))
        action_key = str((q or {"action_key": ""})["action_key"] or "")
        policy = str((q or {"resolution_policy": "observed"})["resolution_policy"] or "observed")
        if not action_key:
            return out
        rows = await store._fetchall(
            "SELECT question_key FROM action_waiters WHERE task_id=? AND action_key=?",
            (task_id, action_key)) or []
        for r in rows:
            wq = str(r["question_key"] or "")
            if not wq or wq == question_key:
                continue
            wqrow = await store._fetchone(
                "SELECT status,resolution_policy FROM questions WHERE task_id=? AND question_key=?",
                (task_id, wq))
            if wqrow is None or str(wqrow["status"] or "open") != "open":
                continue
            if str(wqrow["resolution_policy"] or "observed") != policy:
                continue
            # Only resolve a question that still has an open wait attempt.
            wait_intent = await store._fetchone(
                "SELECT id FROM exploration_nodes WHERE task_id=? AND kind='intent'"
                " AND state='open' AND json_extract(payload,'$.question_key')=? LIMIT 1",
                (task_id, wq))
            if wait_intent is None:
                continue
            res = await resolve_question(
                store, task_id, wq, resolved_by=resolved_by,
                resolved_by_ref=resolved_by_ref, resolver_intent_id=0,
                reason=(reason or "action result shared") + f"（同动作 {action_key[:80]}）",
                sync_waiters=False)
            if res.get("resolved"):
                out.append(wq)
        await store._exec(
            "DELETE FROM action_waiters WHERE task_id=? AND action_key=?",
            (task_id, action_key))
    except Exception:  # noqa: BLE001 - fan-out is best-effort
        return out
    return out


async def reopen_question(store: Any, task_id: str, question_key: str, *,
                          reason: str = "") -> dict[str, Any]:
    await ensure(store)
    if not question_key:
        return {"reopened": False}
    async with _write_guard(store):
        qrow = await store._fetchone(
            "SELECT status,resolved_by_ref FROM questions WHERE task_id=? AND question_key=?",
            (task_id, question_key))
        if qrow is None or str(qrow["status"] or "") != "resolved":
            await store.db.commit()
            return {"reopened": False}
        await store.db.execute(
            "UPDATE questions SET status='open',resolved_by='',resolved_by_ref='',"
            " resolved_event_seq=0,resolved_at='',updated_at=? WHERE task_id=? AND question_key=?",
            (_iso_now(), task_id, question_key))
        await store.db.commit()
    with contextlib.suppress(Exception):
        from qsight.core import evidence_events as _ev

        await _ev.append_event(
            store, task_id, "question_reopened",
            {"question_key": question_key, "reason": str(reason or "")[:240]},
            actor="control_plane", ref=question_key,
            dedupe_key=f"qreopen:{question_key}:{_iso_now()}")
    with contextlib.suppress(Exception):
        await store.add_activity(
            task_id, 0, 0, "system", "信息问题重新打开",
            f"{question_key[:160]}：{str(reason or 'resolving evidence invalidated')[:160]}",
            kind="system")
    with contextlib.suppress(Exception):
        from qsight.core import wake_bus as _wb

        _wb.notify(task_id, "question_reopened", source="control_plane")
    return {"reopened": True, "question_key": question_key}


async def on_fact_recorded(store: Any, task_id: str, intent_id: int, fact_id: int,
                           summary: str = "", detail: str = "") -> dict[str, Any]:
    """Resolve the current attempt's exploration question after a fact write."""
    await ensure(store)
    out = {"resolved": False}
    try:
        row = await store._fetchone(
            "SELECT payload FROM exploration_nodes WHERE task_id=? AND id=?",
            (task_id, int(intent_id)))
        payload = _row_payload(dict(row) if row is not None else {})
        qkey = str(payload.get("question_key") or "")
        if not qkey:
            return out
        qrow = await store._fetchone(
            "SELECT * FROM questions WHERE task_id=? AND question_key=?", (task_id, qkey))
        if qrow is None:
            return out
        if str(qrow["resolution_policy"] or "observed") == "verified":
            return out
        if qkey.startswith(_VERIFY_PREFIX):
            return out
        ref = f"fact:{int(fact_id)}"
        out = await resolve_question(
            store, task_id, qkey, resolved_by="fact", resolved_by_ref=ref,
            resolver_intent_id=int(intent_id),
            reason=f"fact #{int(fact_id)} recorded", event_seq=await _max_seq(store, task_id))
        with contextlib.suppress(Exception):
            await store.add_activity(
                task_id, 0, 0, "system", "事实提交触发问题解决",
                f"fact #{int(fact_id)} → {qkey[:140]}", kind="system")
    except Exception:  # noqa: BLE001 - control plane must not break fact writing
        return {"resolved": False}
    return out


async def on_finding_recorded(store: Any, task_id: str, intent_id: int, finding_id: int,
                              summary: str = "") -> dict[str, Any]:
    """Resolve an exploration question when its attempt reports a finding."""
    await ensure(store)
    try:
        row = await store._fetchone(
            "SELECT payload FROM exploration_nodes WHERE task_id=? AND id=?",
            (task_id, int(intent_id)))
        payload = _row_payload(dict(row) if row is not None else {})
        qkey = str(payload.get("question_key") or "")
        if not qkey or qkey.startswith(_VERIFY_PREFIX):
            return {"resolved": False}
        qrow = await store._fetchone(
            "SELECT * FROM questions WHERE task_id=? AND question_key=?", (task_id, qkey))
        if qrow is None or str(qrow["resolution_policy"] or "observed") == "verified":
            return {"resolved": False}
        ref = f"finding:{int(finding_id)}"
        out = await resolve_question(
            store, task_id, qkey, resolved_by="finding", resolved_by_ref=ref,
            resolver_intent_id=int(intent_id),
            reason=f"finding #{int(finding_id)} reported",
            event_seq=await _max_seq(store, task_id))
        if out.get("resolved"):
            with contextlib.suppress(Exception):
                await store.add_activity(
                    task_id, 0, 0, "system", "漏洞上报触发问题解决",
                    f"finding #{int(finding_id)} → {qkey[:140]}", kind="system")
        return out
    except Exception:  # noqa: BLE001
        return {"resolved": False}


async def on_fact_invalidated(store: Any, task_id: str, fact_id: int, *,
                              reason: str = "") -> dict[str, Any]:
    await ensure(store)
    ref = f"fact:{int(fact_id)}"
    rows = await store._fetchall(
        "SELECT question_key FROM questions WHERE task_id=? AND status='resolved'"
        " AND resolved_by_ref=?", (task_id, ref)) or []
    opened: list[str] = []
    for r in rows:
        res = await reopen_question(store, task_id, str(r["question_key"]),
                                    reason=reason or f"{ref} invalidated")
        if res.get("reopened"):
            opened.append(str(r["question_key"]))
    return {"reopened": opened}


async def on_state_committed(store: Any, task_id: str, *, subject: str,
                             predicate: str, value: Any, status: str,
                             version: int = 0) -> dict[str, Any]:
    """React to a world-state transition.

    Verified finding states resolve ``verify:`` questions; refuted states
    reopen questions that cited the same subject/predicate.  Generic
    ``expected_assertions`` patterns are honoured as well.
    """
    await ensure(store)
    val = _value_text(value)
    rows = await store._fetchall(
        "SELECT question_key,status,expected_assertions,resolved_by_ref FROM questions"
        " WHERE task_id=?", (task_id,)) or []
    out: dict[str, Any] = {"resolved": [], "reopened": []}
    changed = False
    # finding_state: verified/<proof> or refuted finding.
    fid = 0
    if predicate == "finding_state":
        with contextlib.suppress(Exception):
            fid = int(str(subject).split(":", 1)[-1])
    for r in rows:
        qkey = str(r["question_key"] or "")
        st = str(r["status"] or "open")
        expected = _loads(r["expected_assertions"], []) or []
        matched = any(_expected_match(str(p), subject, predicate, val) for p in expected)
        if predicate == "finding_state" and fid:
            if val.startswith("verified/") and qkey == f"{_VERIFY_PREFIX}finding:{fid}":
                matched = True
            if status == "refuted" and qkey == f"{_VERIFY_PREFIX}finding:{fid}":
                matched = True
        if not matched:
            continue
        if status != "refuted":
            if st == "open" and (str(r["resolved_by_ref"] or "") == ""):
                res = await resolve_question(
                    store, task_id, qkey, resolved_by="state",
                    resolved_by_ref=f"state:{subject}:{predicate}",
                    reason=f"state {subject} {predicate} active",
                    event_seq=await _max_seq(store, task_id))
                if res.get("resolved"):
                    out["resolved"].append(qkey)
        else:
            if st == "resolved":
                # Only reopen if the resolving ref is this state; an observed
                # fact resolution should be reopened by fact invalidation, not
                # by an unrelated state refutation.
                ref = str(r["resolved_by_ref"] or "")
                if ref == f"state:{subject}:{predicate}" or qkey.startswith(_VERIFY_PREFIX):
                    res = await reopen_question(
                        store, task_id, qkey,
                        reason=f"state {subject} {predicate} refuted")
                    if res.get("reopened"):
                        out["reopened"].append(qkey)
    out["changed"] = bool(out["resolved"] or out["reopened"])
    return out


async def reconcile_verify_questions(store: Any, task_id: str) -> dict[str, Any]:
    """Backfill/restore reconciliation for verify questions.

    A world-state rebuild or proof restore can produce a verified finding
    without replaying the original ``on_state_committed`` hook.  This scans
    still-open verification questions and resolves those whose finding is
    currently verified in either ``findings`` or the active world state.
    """
    await ensure(store)
    resolved: list[str] = []
    rows = await store._fetchall(
        "SELECT question_key,expected_assertions FROM questions"
        " WHERE task_id=? AND status='open' AND resolution_policy='verified'",
        (task_id,)) or []
    for r in rows:
        qkey = str(r["question_key"] or "")
        fids: list[int] = []
        m = re.match(r"^verify:finding:(\d+)$", qkey)
        if m:
            fids.append(int(m.group(1)))
        for pat in _loads(r["expected_assertions"], []) or []:
            mm = re.match(r"^finding:(\d+)\|finding_state\|verified/?", str(pat or ""))
            if mm:
                fids.append(int(mm.group(1)))
        for fid in list(dict.fromkeys(fids)):
            verified = False
            try:
                f = await store._fetchone(
                    "SELECT verify_state FROM findings WHERE task_id=? AND id=?",
                    (task_id, int(fid)))
                verified = bool(f and str(f["verify_state"] or "") == "verified")
            except Exception:  # noqa: BLE001
                verified = False
            if not verified:
                with contextlib.suppress(Exception):
                    ws = await store._fetchone(
                        "SELECT value_json,status FROM world_state WHERE task_id=?"
                        " AND entity_id=? AND attribute='finding_state'",
                        (task_id, f"finding:finding:{int(fid)}"))
                    if ws and str(ws["status"] or "") == "active":
                        verified = "verified/" in _value_text(
                            _decode_json_text(str(ws["value_json"] or "")))
            if not verified:
                continue
            res = await resolve_question(
                store, task_id, qkey, resolved_by="state",
                resolved_by_ref=f"state:finding:{int(fid)}:finding_state",
                resolver_intent_id=0,
                reason=f"reconcile verified finding #{int(fid)}",
                event_seq=await _max_seq(store, task_id))
            if res.get("resolved"):
                resolved.append(qkey)
            break
    return {"resolved": resolved}


def _decode_json_text(raw: Any) -> Any:
    try:
        return json.loads(str(raw or "{}"))
    except Exception:  # noqa: BLE001
        return raw


async def list_questions(store: Any, task_id: str) -> list[dict[str, Any]]:
    await ensure(store)
    rows = await store._fetchall(
        "SELECT * FROM questions WHERE task_id=? ORDER BY question_key", (task_id,))
    out = []
    for r in rows:
        d = dict(r)
        d["expected_assertions"] = _loads(d.get("expected_assertions"), [])
        out.append(d)
    return out


# --------------------------------------------------------------------------- #
# Worker-facing helpers
# --------------------------------------------------------------------------- #


async def current_question(store: Any, task_id: str, intent_id: int) -> tuple[dict[str, Any], dict[str, Any]]:
    row = await store._fetchone(
        "SELECT payload FROM exploration_nodes WHERE task_id=? AND id=?",
        (task_id, int(intent_id)))
    p = _row_payload(dict(row) if row is not None else {})
    qkey = str(p.get("question_key") or "")
    q = {}
    if qkey:
        qr = await store._fetchone(
            "SELECT * FROM questions WHERE task_id=? AND question_key=?", (task_id, qkey))
        q = dict(qr or {})
    return p, q


async def assert_tool_allowed(ctx: Any, tool: str) -> str | None:
    """Runtime guard: block probes after resolution / claim loss.

    Evidence/wrap-up tools stay callable so the attempt can persist late
    evidence and finish.  Legacy intents without a claim identity are allowed.
    """
    tool = str(tool or "")
    if tool in QUIESCE_ALWAYS_TOOLS:
        return None
    iid = int(getattr(ctx, "intent_id", 0) or 0)
    if not iid:
        return None
    store = getattr(ctx, "store", None)
    task_id = str(getattr(ctx, "task_id", "") or "")
    if store is None or not task_id:
        return None
    await ensure(store)
    info = await attempt_quiesce_info(store, task_id, iid)
    if not info.get("managed"):
        return None
    if tool in QUIESCE_RESOLVER_TOOLS and info.get("resolver"):
        return None
    if info.get("superseded") or info.get("question_resolved"):
        if info.get("question_resolved"):
            msg = ("[信息问题已解决] 该问题已由已提交的事实/验证结果解决，"
                   f"原因：{info.get('resolved_by_ref') or info.get('resolved_by') or ''}。"
                   "本尝试的探测已停止；只能 record_fact（迟到证据）/finish_intent 收尾。")
        elif info.get("cancel_requested"):
            msg = ("[尝试已被取代] 同一问题已有结果或本尝试租约失效："
                   f"{str(info.get('cancel_reason') or '')[:160]}。"
                   "不要继续探测，调用 finish_intent 结束本意图。")
        else:
            msg = ("[尝试租约已失效] 当前意图的 claim 已被释放或被其他 worker 接管；"
                   "旧 worker 不能继续探测。请用 finish_intent 结束（结果记为已取代）。")
        return msg
    if info.get("token") and not info.get("claim_ok"):
        return ("[尝试租约已失效] 当前意图的 claim 已被释放或被其他 worker 接管；"
                "旧 worker 不能继续探测。请用 finish_intent 结束（结果记为已取代）。")
    return None


async def attempt_quiesce_info(store: Any, task_id: str, intent_id: int) -> dict[str, Any]:
    """Describe whether this attempt is active, resolver, or superseded/late.

    Used by the tool guard and by ``record_fact`` to distinguish "late
    evidence" (persist the observation, no state projection/derivation) from
    an ordinary active attempt.
    """
    await ensure(store)
    try:
        payload, q = await current_question(store, task_id, int(intent_id))
    except Exception:  # noqa: BLE001
        return {"managed": False}
    qkey = str(payload.get("question_key") or "")
    token = str(payload.get("claim_token") or "")
    if not qkey and not token:
        return {"managed": False, "question_key": "", "token": ""}
    qresolved = bool(q and str(q.get("status") or "open") == "resolved")
    resolver_flag = bool(payload.get("question_resolved_by_self"))
    claim_ok = False
    if token:
        row = await store._fetchone(
            "SELECT claim_token,lease_until FROM attempt_claims WHERE task_id=? AND intent_id=?",
            (task_id, int(intent_id)))
        claim_ok = bool(
            row is not None and str(row["claim_token"] or "") == token
            and float(row["lease_until"] or 0) >= _now())
    cancel_requested = bool(
        payload.get("cancel_requested") or payload.get("attempt_status") == "superseded")
    claim_lost = bool(token and not claim_ok)
    resolver = bool(resolver_flag and claim_ok and not cancel_requested)
    superseded = bool(cancel_requested or claim_lost or (qresolved and not resolver_flag))
    return {
        "managed": True,
        "question_key": qkey,
        "token": token,
        "question_resolved": qresolved,
        "resolver": resolver,
        "claim_ok": claim_ok,
        "claim_lost": claim_lost,
        "cancel_requested": cancel_requested,
        "superseded": superseded,
        "late_evidence": bool((qresolved or superseded) and not resolver),
        "question_status": str((q or {}).get("status") or "open"),
        "resolved_by_ref": str((q or {}).get("resolved_by_ref") or ""),
        "resolved_by": str((q or {}).get("resolved_by") or ""),
        "cancel_reason": str(payload.get("cancel_reason") or ""),
    }


async def acquire_object_locks(store: Any, task_id: str, intent_id: int,
                               objects: Iterable[Any], *, reason: str = "",
                               lease_s: int = 300) -> str | None:
    """Acquire object-level write locks for the current attempt.

    Returns a block message when another live attempt owns any object.  Callers
    invoke this after the safety fence has classified a state-changing action
    and before the action is sent.
    """
    await ensure(store)
    objs = [str(x)[:200] for x in (objects or []) if str(x).strip()]
    if not objs:
        return None
    row = await store._fetchone(
        "SELECT payload FROM exploration_nodes WHERE task_id=? AND id=?",
        (task_id, int(intent_id)))
    payload = _row_payload(dict(row) if row is not None else {})
    token = str(payload.get("claim_token") or "")
    if not token:
        return None
    now = _now()
    async with _write_guard(store):
        claim = await store._fetchone(
            "SELECT claim_token FROM attempt_claims WHERE task_id=? AND intent_id=?",
            (task_id, int(intent_id)))
        if claim is None or str(claim["claim_token"] or "") != token:
            await store.db.commit()
            return "[写锁拒绝] 当前尝试已失去问题 claim（租约失效或被取代），不能执行状态变更。"
        owned: list[str] = []
        for obj in objs:
            await store.db.execute(
                "DELETE FROM object_locks WHERE task_id=? AND object_key=? AND lease_until < ?",
                (task_id, obj, now))
            ex = await store._fetchone(
                "SELECT intent_id,claim_token FROM object_locks WHERE task_id=? AND object_key=?",
                (task_id, obj))
            if ex is not None and int(ex["intent_id"] or 0) != int(intent_id):
                for o in owned:
                    await store.db.execute(
                        "DELETE FROM object_locks WHERE task_id=? AND object_key=? AND claim_token=?",
                        (task_id, o, token))
                await store.db.commit()
                return (f"[对象写锁] {obj[:80]} 正被意图 #{int(ex['intent_id'] or 0)} 占用；"
                        "同一对象不能并发写。等对方结束或改用只读 oracle。")
            await store.db.execute(
                "INSERT INTO object_locks(task_id,object_key,intent_id,claim_token,lease_until,"
                " created_at,updated_at) VALUES(?,?,?,?,?,?,?)"
                " ON CONFLICT(task_id,object_key) DO UPDATE SET intent_id=excluded.intent_id,"
                " claim_token=excluded.claim_token,lease_until=excluded.lease_until,"
                " updated_at=excluded.updated_at",
                (task_id, obj, int(intent_id), token, now + max(30, int(lease_s or 300)),
                 _iso_now(), _iso_now()))
            owned.append(obj)
        await store.db.commit()
    return None


async def finish_attempt(store: Any, task_id: str, intent_id: int, *,
                         self_eval: Mapping[str, Any] | None = None,
                         terminal: str = "") -> dict[str, Any]:
    """Release claims at settle and decide whether this attempt was superseded."""
    await ensure(store)
    se = dict(self_eval or {})
    async with _write_guard(store):
        row = await store._fetchone(
            "SELECT payload FROM exploration_nodes WHERE task_id=? AND id=?",
            (task_id, int(intent_id)))
        payload = _row_payload(dict(row) if row is not None else {})
        qkey = str(payload.get("question_key") or "")
        token = str(payload.get("claim_token") or "")
        qrow = {}
        if qkey:
            qr = await store._fetchone(
                "SELECT status,resolved_by,resolved_by_ref,resolution_policy FROM questions"
                " WHERE task_id=? AND question_key=?", (task_id, qkey))
            qrow = dict(qr or {})
        qresolved = str(qrow.get("status") or "open") == "resolved"
        cancelled = bool(payload.get("cancel_requested")
                         or payload.get("attempt_status") == "superseded")
        claim_lost = False
        if token:
            claim = await store._fetchone(
                "SELECT claim_token FROM attempt_claims WHERE task_id=? AND intent_id=?",
                (task_id, int(intent_id)))
            if claim is None or str(claim["claim_token"] or "") != token:
                claim_lost = True
            else:
                await store.db.execute(
                    "DELETE FROM attempt_claims WHERE task_id=? AND intent_id=? AND claim_token=?",
                    (task_id, int(intent_id), token))
                await store.db.execute(
                    "DELETE FROM action_claims WHERE task_id=? AND intent_id=? AND claim_token=?",
                    (task_id, int(intent_id), token))
                await store.db.execute(
                    "DELETE FROM object_locks WHERE task_id=? AND intent_id=? AND claim_token=?",
                    (task_id, int(intent_id), token))
        if qresolved and not bool(payload.get("question_resolved_by_self")) and not cancels_self(payload):
            cancelled = True
        if claim_lost:
            cancelled = True
        if cancelled:
            se["done"] = False
            se["blocked_by"] = "superseded_by_fact"
            se["next_hint"] = "同一问题已有结果/本尝试已被取代，不再重复探测"
        payload["claim_released"] = True
        if cancelled:
            payload["attempt_status"] = "superseded"
            payload["cancel_reason"] = str(payload.get("cancel_reason")
                                           or "superseded_by_fact")
        await store.db.execute(
            "UPDATE exploration_nodes SET payload=?,updated_at=? WHERE task_id=? AND id=?",
            (_dumps(payload), _iso_now(), task_id, int(intent_id)))
        await store.db.commit()
    return {"cancelled": bool(cancelled), "claim_lost": claim_lost,
            "self_eval": se, "question_key": qkey, "question_status": str(qrow.get("status") or "")}


def cancels_self(payload: Mapping[str, Any]) -> bool:
    """True when this attempt itself resolved the question (normal finish)."""
    return bool(payload.get("question_resolved_by_self"))


async def world_delta(store: Any, task_id: str, *, seen_seq: int = 0,
                      intent_id: int = 0, max_events: int = 10) -> tuple[str, int]:
    """Render world-state / question deltas since ``seen_seq`` for one worker.

    Returns ``(text, new_seen_seq)``.  No full graph is injected: only compact
    transitions and the control-plane status relevant to the current attempt.
    """
    await ensure(store)
    cur_max = 0
    lines: list[str] = []
    try:
        cur_max = await _max_seq(store, task_id)
        rows = await store._fetchall(
            "SELECT seq,kind,payload FROM evidence_events WHERE task_id=? AND seq>?"
            " AND kind IN ('world_state_set','world_state_invalidated')"
            " ORDER BY seq ASC LIMIT ?", (task_id, int(seen_seq or 0), max(1, int(max_events)))) or []
        for r in rows:
            p = _loads(r["payload"], {}) or {}
            subject = str(p.get("subject") or p.get("entity_id") or "")[:60]
            attr = str(p.get("attribute") or "")[:40]
            val = _value_text(p.get("value"))[:90]
            st = str(p.get("status") or ("refuted" if r["kind"] == "world_state_invalidated" else "active"))
            mark = "失效" if st == "refuted" else "更新"
            lines.append(f"- seq#{r['seq']} {mark} {subject} · {attr} = {val}")
        if intent_id:
            payload, q = await current_question(store, task_id, int(intent_id))
            qkey = str(payload.get("question_key") or "")
            if qkey:
                qrow = q or {}
                if qrow and str(qrow.get("status") or "open") == "resolved":
                    seq = int(qrow.get("resolved_event_seq") or 0)
                    if seq > int(seen_seq or 0) or payload.get("cancel_requested") or payload.get("attempt_status") == "superseded":
                        who = str(qrow.get("resolved_by_ref") or qrow.get("resolved_by") or "")[:100]
                        lines.append(f"- 你的问题已解决：{qkey[:100]}（{who}）")
                if payload.get("cancel_requested") or payload.get("attempt_status") == "superseded":
                    lines.append(
                        "- 本尝试已被取代："
                        f"{str(payload.get('cancel_reason') or payload.get('superseded_by') or '')[:100]}；"
                        "停止探测，仅可收尾")
                # Surface competing attempts on the same question.
                with contextlib.suppress(Exception):
                    ac = await store._fetchone(
                        "SELECT COUNT(*) c FROM attempt_claims WHERE task_id=? AND question_key=?",
                        (task_id, qkey))
                    if int((ac or {"c": 0})["c"] or 0) > 1:
                        _acn = int((ac or {"c": 0})["c"] or 0)
                        lines.append(f"- 同问题并行尝试 {_acn} 个")
                # Surface object write locks relevant to this attempt.
                with contextlib.suppress(Exception):
                    _objs = [str(x) for x in (payload.get("object_ids") or []) if str(x).strip()]
                    if _objs:
                        _ph = ",".join("?" * len(_objs))
                        _locks = await store._fetchall(
                            "SELECT object_key,intent_id FROM object_locks WHERE task_id=?"
                            f" AND object_key IN ({_ph}) ORDER BY object_key",
                            (task_id, *_objs))
                        if _locks:
                            lines.append("- 当前对象写锁：" + "；".join(
                                f"{str(x['object_key'])[:40]}→#{int(x['intent_id'] or 0)}"
                                for x in _locks[:6]))
    except Exception:  # noqa: BLE001
        pass
    if not lines:
        return "", max(int(seen_seq or 0), int(cur_max or 0))
    text = ("## 世界状态更新（自上次看到之后；只给增量，不要重放旧请求）\n"
            + "\n".join(lines[:12])
            + "\n若你的问题已有结果或尝试已被取代：停止新探测；如要保留迟到证据只用 record_fact，"
              "随后 `finish_intent` 收尾，不写新状态/不派生后续意图。")
    return text, max(int(seen_seq or 0), int(cur_max or 0))


# --------------------------------------------------------------------------- #
# Tests / diagnostics helpers
# --------------------------------------------------------------------------- #


async def question_snapshot(store: Any, task_id: str) -> dict[str, Any]:
    await ensure(store)
    qs = await list_questions(store, task_id)
    ac = [dict(r) for r in await store._fetchall(
        "SELECT * FROM attempt_claims WHERE task_id=?", (task_id,)) or []]
    aa = [dict(r) for r in await store._fetchall(
        "SELECT * FROM action_claims WHERE task_id=?", (task_id,)) or []]
    ol = [dict(r) for r in await store._fetchall(
        "SELECT * FROM object_locks WHERE task_id=?", (task_id,)) or []]
    aw = [dict(r) for r in await store._fetchall(
        "SELECT * FROM action_waiters WHERE task_id=?", (task_id,)) or []]
    return {"questions": qs, "attempt_claims": ac, "action_claims": aa,
            "object_locks": ol, "action_waiters": aw}


__all__ = [
    "QUIESCE_ALLOW_TOOLS", "compute_identity", "prepare_intent", "attach_intent",
    "ensure_question", "active_action_intent", "claim_attempt", "release_attempt",
    "touch_attempt", "pause_task_claims", "requeue_task_paused", "requeue_stale_running",
    "resolve_question", "reopen_question", "on_fact_recorded",
    "on_fact_invalidated", "on_finding_recorded", "on_state_committed", "current_seq", "current_question",
    "assert_tool_allowed", "acquire_object_locks", "finish_attempt",
    "attempt_quiesce_info", "QUIESCE_ALWAYS_TOOLS", "QUIESCE_RESOLVER_TOOLS",
    "reconcile_verify_questions", "auto_parallel_stall_s",
    "world_delta", "list_questions", "question_snapshot", "ensure",
]
