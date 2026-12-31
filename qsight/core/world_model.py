"""QSight Campaign World Model.

The single strategic view of a task: campaign objectives, target entities and
relations, available capabilities/effects, identity graph and explicit gaps.
It is a read-only projection rebuilt from durable task data (tasks, assets,
findings, credentials, constraints, goals, intents, evidence).  The planner
uses it to reason backwards from an objective; the frontend renders it as the
"战役 / 世界模型" view.
"""

from __future__ import annotations

import contextlib
import json
import re
from datetime import datetime, timezone
from typing import Any

from qsight.core import authz_experiments, authz_model, capability_graph


def _iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _loads(raw: Any, default: Any) -> Any:
    if isinstance(raw, (dict, list)):
        return raw
    try:
        return json.loads(raw) if raw else default
    except Exception:
        return default


def _host_of(url: str) -> str:
    m = re.match(r"https?://([^/]+)", str(url or ""), re.I)
    return m.group(1) if m else ""


def _cluster_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Advisory root-cause clusters: same endpoint or high title/root similarity.

    Never deletes findings; gives the planner a merge view so the same root
    cause (e.g. one SQLi reported as medium+high, or one leaked cloud token
    reported from three endpoints) is handled once.
    """
    import re as _re
    from collections import defaultdict

    _stop = {"api", "get", "post", "put", "patch", "delete", "http", "https", "www",
             "com", "php", "html", "aspx", "jsp", "backend", "frontend", "server",
             "接口", "参数", "存在", "可能", "导致", "利用", "验证", "未授权", "匿名",
             "可访问", "页面", "用户", "数据", "信息", "泄露", "漏洞", "风险", "问题"}

    def _tokens(f: dict[str, Any]) -> set[str]:
        text = " ".join(str(f.get(k) or "") for k in ("title", "root_cause", "vulnclass")).lower()
        out = {w for w in _re.findall(r"[a-z0-9_]{3,}", text) if w not in _stop}
        for run in _re.findall(r"[\u4e00-\u9fff]{2,}", text):
            out |= {run[i:i + 2] for i in range(len(run) - 1)} - _stop
        return out

    def _ep(f: dict[str, Any]) -> str:
        e = str(f.get("endpoint") or "").lower().split("?", 1)[0].rstrip("/")
        return _re.sub(r"\{[^}]+\}|/\d+(?=/|$)", "/:id", e)

    parent = list(range(len(findings)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    for i, a in enumerate(findings):
        ta, ea = _tokens(a), _ep(a)
        for j in range(i + 1, len(findings)):
            b = findings[j]
            tb, eb = _tokens(b), _ep(b)
            inter = len(ta & tb)
            jac = inter / max(1, len(ta | tb))
            same_ep = bool(ea and ea == eb)
            if (same_ep and inter >= 2) or jac >= 0.24:
                union(i, j)
    groups: dict[int, list[int]] = defaultdict(list)
    for i in range(len(findings)):
        groups[find(i)].append(i)
    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    clusters = []
    for gi, idxs in enumerate(groups.values(), 1):
        if len(idxs) < 2:
            continue
        members = [findings[i] for i in idxs]
        rep = max(members, key=lambda f: (
            sev_rank.get(str(f.get("severity") or "").lower(), 0),
            1 if str(f.get("verify_state") or "") in ("verified", "impact-proven") else 0,
            1 if str(f.get("impact_state") or "") in ("impact-proven", "proven") else 0,
            int(f.get("id") or 0)))
        clusters.append({
            "id": f"cluster-{gi}", "finding_ids": [int(f.get("id") or 0) for f in members],
            "representative_id": int(rep.get("id") or 0),
            "representative_title": str(rep.get("title") or "")[:140],
            "severity": str(rep.get("severity") or ""),
            "states": [{"id": int(f.get("id") or 0), "severity": f.get("severity"),
                        "verify": f.get("verify_state"), "impact": f.get("impact_state")}
                       for f in members],
        })
    return clusters


def is_active_finding(row: Any) -> bool:
    """能否作为能力/攻击链/规划前提的活跃 finding。

    保留在 findings 表中的 ``not_reproduced`` / ``discarded`` 只用于审计与人工复测，
    不能继续驱动规划；``merged`` 项只留痕。
    """
    status = str((row or {}).get("status") or "").strip().lower()
    verify = str((row or {}).get("verify_state") or "candidate").strip().lower()
    return status != "merged" and verify not in {"not_reproduced", "discarded"}


async def build(store: Any, task_id: str) -> dict[str, Any]:
    tid = str(task_id or "")
    task = await store.get_task(tid) or {}
    assets: list[dict[str, Any]] = []
    credentials: list[dict[str, Any]] = []
    constraints: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    goals: list[dict[str, Any]] = []
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT a.id,a.type,a.value,a.url,a.ip,a.port,a.meta "
            "FROM assets a JOIN task_assets ta ON ta.asset_id=a.id"
            " WHERE ta.task_id=? ORDER BY a.id DESC LIMIT 1000", (tid,))
        assets = [dict(r) for r in rows or []]
    with contextlib.suppress(Exception):
        credentials = [dict(r) for r in await store._fetchall(
            "SELECT id,label,username,password,token,cookie,endpoint,protocol,"
            "source,roles,portal,user_id,headers,meta FROM credentials WHERE task_id=?",
            (tid,)) or []]
    with contextlib.suppress(Exception):
        constraints = [dict(r) for r in await store._fetchall(
            "SELECT kind,pattern,note FROM task_constraints WHERE task_id=?", (tid,)) or []]
    with contextlib.suppress(Exception):
        findings = [dict(r) for r in await store._fetchall(
            "SELECT id,title,severity,status,verify_state,impact_state,proof_level,"
            "disposition,endpoint,parameter,vulnclass,root_cause,affected_endpoints,"
            "evidence,report FROM findings WHERE task_id=? ORDER BY id", (tid,)) or []]
    with contextlib.suppress(Exception):
        from qsight.core import goal_engine as _ge
        goals = list(await _ge.goals(store, tid) or [])
    intents: list[dict[str, Any]] = []
    with contextlib.suppress(Exception):
        intents = [dict(r) for r in await store._fetchall(
            "SELECT id,state,summary,payload FROM exploration_nodes WHERE task_id=?"
            " AND kind='intent' ORDER BY id DESC LIMIT 500", (tid,)) or []]
    llm_usage: list[dict[str, Any]] = []
    with contextlib.suppress(Exception):
        llm_usage = [dict(r) for r in await store._fetchall(
            "SELECT role,provider,model,COUNT(*) calls,SUM(prompt_tokens) prompt_tokens,"
            "SUM(completion_tokens) completion_tokens,SUM(latency_ms) latency_ms"
            " FROM llm_records WHERE task_id=? GROUP BY role,provider,model ORDER BY calls DESC",
            (tid,)) or []]

    # 活跃结论只包含未合并、未被反证/丢弃的 finding。
    active_findings = [f for f in findings if is_active_finding(f)]
    finding_clusters = _cluster_findings(active_findings)
    endpoints = list(dict.fromkeys(
        str(a.get("url") or a.get("value") or "") for a in assets
        if str(a.get("type") or "") in ("endpoint", "url", "web")
    ))[:400]
    hosts = list(dict.fromkeys(
        [str(h) for h in ((task.get("scope") or [])) if h]
        + [_host_of(str(a.get("url") or a.get("value") or "")) for a in assets]
    ))
    hosts = [h for h in hosts if h][:80]
    services = [{"id": f"service:{a.get('id')}", "url": str(a.get("url") or a.get("value") or ""),
                 "port": a.get("port")} for a in assets
                if str(a.get("type") or "") in ("service", "port", "url")]
    data_assets = list(dict.fromkeys(
        [str(a.get("value") or "")[:160] for a in assets
         if str(a.get("type") or "") in ("data", "file", "document", "secret", "credential")]
        + [f"finding #{f.get('id')}: {str(f.get('title') or '')[:100]}" for f in active_findings
           if re.search(r"数据|敏感|文件|档案|凭据|密钥|泄露|exposure|sensitive", str(f.get("title") or ""), re.I)]
    ))[:40]

    rf_doc: dict[str, Any] = {}
    with contextlib.suppress(Exception):
        rf_doc = await store.get_setting(f"task.recon_fusion.{tid}", {}) or {}
    rf_ops: list[dict[str, Any]] = []
    if isinstance(rf_doc, dict) and rf_doc:
        from qsight.core.recon_fusion import _norm_path
        _base = str(rf_doc.get("base") or (task.get("scope") or [""])[0] or "")
        for _op in (rf_doc.get("operations") or [])[:120]:
            if not isinstance(_op, dict):
                continue
            _p = _norm_path(_base, str(_op.get("path") or ""))
            _ep = (_base.rstrip("/") + _p) if _base.startswith("http") and _p.startswith("/") else _p
            rf_ops.append({**_op, "endpoint": _ep})
    endpoint_signals: dict[str, Any] = {}
    with contextlib.suppress(Exception):
        from urllib.parse import urlsplit as _us
        for _r in await store._fetchall(
                "SELECT url,status,req_headers FROM exchanges WHERE task_id=? ORDER BY id DESC LIMIT 500",
                (tid,)) or []:
            try:
                _path = (_us(str(_r["url"] or "")).path.rstrip("/") or "/")
                _hdr = str(_r["req_headers"] or "").lower()
                _auth = ("cookie:" in _hdr or "authorization:" in _hdr)
                _slot = endpoint_signals.setdefault(_path, {"anon": [], "auth": []})
                _slot["auth" if _auth else "anon"].append(str(_r["status"] or ""))
            except Exception:
                pass
    capability_facts: list[dict[str, Any]] = []
    with contextlib.suppress(Exception):
        for _fr in await store._fetchall(
                "SELECT id,summary,payload FROM exploration_nodes WHERE task_id=? AND kind='fact' "
                "ORDER BY id DESC LIMIT 250", (tid,)) or []:
            try:
                _fp = json.loads(_fr["payload"] or "{}")
            except Exception:
                _fp = {}
            if isinstance(_fp, dict) and _fp.get("subtype") == "capability" and _fp.get("status") == "held":
                capability_facts.append({"id": _fr["id"], "summary": _fr["summary"], "payload": _fp})
    caps = capability_graph.derive_capabilities(active_findings, credentials, capability_facts)
    authz = authz_model.build(active_findings, credentials, endpoints)
    experiments = authz_experiments.build(authz, endpoints, active_findings,
                                           operations=rf_ops, signals=endpoint_signals)
    exp_results: dict[str, Any] = {}
    with contextlib.suppress(Exception):
        from qsight.core import campaign_planner as _cp
        _all_results = await _cp.load_results(store, tid)
        _exp_ids = {str(e.get("id") or "") for e in experiments}
        # Ignore stale verdict keys from older experiment-id schemes (e.g.
        # legacy authz-1).  Only content-addressed cards that still exist count.
        exp_results = {k: v for k, v in (_all_results or {}).items() if k in _exp_ids}
        for e in experiments:
            r = exp_results.get(str(e.get("id") or ""))
            if r:
                e["result"] = r
    caps_by_kind: dict[str, int] = {}
    for c in caps:
        k = str(c.get("kind") or "")
        caps_by_kind[k] = caps_by_kind.get(k, 0) + 1

    # ---- campaign objectives (from persistent goals + task truth) ----
    objectives: list[dict[str, Any]] = []
    for g in goals:
        if not isinstance(g, dict):
            continue
        state = str(g.get("state") or "open")
        objectives.append({
            "id": str(g.get("id") or ""), "title": str(g.get("title") or "")[:160],
            "objective": str(g.get("objective") or g.get("intent_summary") or "")[:260],
            "state": state, "kind": str(g.get("goal_kind") or "objective"),
            "workflow": str(g.get("workflow") or ""), "finding_id": g.get("finding_id") or 0,
            "priority": g.get("priority") or 0,
            "done": state in ("done", "proven", "closed"),
        })
    done_n = sum(1 for g in objectives if g["done"])
    total_n = len(objectives)
    progress = round((done_n / total_n) * 100) if total_n else 0

    # ---- gaps: the planner's next best questions ----
    gaps: list[dict[str, str]] = []
    for f in active_findings:
        vs = str(f.get("verify_state") or "")
        im = str(f.get("impact_state") or "")
        if vs in ("candidate", "unverified", "suspect") or (vs == "verified" and im not in ("impact-proven", "proven", "confirmed")):
            gaps.append({
                "kind": "verify_or_impact", "severity": str(f.get("severity") or "medium"),
                "text": f"finding #{f.get('id')} 需验证/影响升级：{str(f.get('title') or '')[:100]}",
                "finding_id": str(f.get("id") or ""),
            })
    gaps.extend([{"kind": "authorization", "severity": "high", "text": g} for g in authz.get("gaps") or []])
    if not any(c["kind"] in ("file_read", "command_execution", "sql_injection", "ssrf", "identity_access")
               for c in caps):
        gaps.append({"kind": "capability", "severity": "high",
                     "text": "尚未建立任何可复用原语：先做低噪声 JS/被动/单点验证，不要开局摊大网。"})
    # recon gaps: world model should know which knowledge sources are missing
    with contextlib.suppress(Exception):
        runs: dict[str, int] = {}
        for r in await store._fetchall(
                "SELECT tool,COUNT(*) c FROM tool_runs WHERE task_id=? AND tool IN"
                " ('discover_endpoints','harvest_frontend','source_audit','browser','browse','ffuf_scan')"
                " GROUP BY tool", (tid,)):
            runs[str(r["tool"])] = int(r["c"] or 0)
        # Only call recon "missing" when the world model itself has little
        # surface; if many endpoints already exist, specific tool names are
        # an implementation detail, not a real gap.
        if len(endpoints) < 15 and not (runs.get("discover_endpoints") or runs.get("harvest_frontend")):
            gaps.append({"kind": "recon", "severity": "medium",
                         "text": "尚未完成 JS/被动入口分析：先 discover_endpoints/harvest_frontend + 首页/JS/robots。"})
        if not runs.get("source_audit") and len(endpoints) >= 15:
            gaps.append({"kind": "recon", "severity": "low",
                         "text": "尚未做源码/JS source map 建模：如有源码或 JS 产物，优先做路由→参数→鉴权→sink 映射。"})
    # chain opportunities: capabilities that unlock an unexplored effect (hints, not scripts)
    opportunities: list[str] = []
    kinds = {str(c.get("kind")) for c in caps}
    if "credential" in kinds and "session" not in kinds:
        opportunities.append("已有凭据但未见有效会话：LLM 可自行选择登录面/会话复用/身份对照路径，不要求固定链。")
    if kinds & {"file_read", "command_execution", "sql_injection", "ssrf"}:
        opportunities.append("已有可执行/读取原语：可继续证明数据/配置/凭据/内网影响（目标倒推，非固定模板）。")
    if authz.get("summary", {}).get("contrast_pairs", 0) >= 2:
        opportunities.append("已有多个身份上下文：优先做水平/垂直越权与业务状态差分。")
    if "identity_access" in kinds:
        opportunities.append("已有身份/授权相关 finding：升级到他人数据/对象/业务影响，验证对象级授权不变量。")

    # phase / stage
    stage = ""
    with contextlib.suppress(Exception):
        phase = await store.get_setting(f"task.phase.{tid}", {})
        stage = str((phase or {}).get("current") or "")
    if not stage:
        stage = ("done" if str(task.get("status")) in ("done", "failed", "stopped")
                 else "recon" if not endpoints else "exploit" if intents else "plan")

    world = {
        "schema": 1, "task_id": tid, "generated_at": _iso(),
        "task": {"id": tid, "title": task.get("title") or "", "status": task.get("status") or "",
                 "goal": str(task.get("goal") or "")[:500], "scope": task.get("scope") or [],
                 "rounds": int(task.get("rounds") or 0), "token_used": int(task.get("token_used") or 0)},
        "campaign": {
            "stage": stage, "progress": progress,
            "objectives": objectives, "objectives_done": done_n, "objectives_total": total_n,
            "roe": {"scope": task.get("scope") or [],
                    "constraints": [{"kind": c.get("kind"), "pattern": c.get("pattern"), "note": c.get("note")} for c in constraints][:40]},
            "budget": {"rounds": int(task.get("rounds") or 0), "token_used": int(task.get("token_used") or 0)},
            "operator_focus": {},
            "next_focus": [g["text"] for g in gaps[:5]] + opportunities[:2],
        },
        "entities": {
            "hosts": hosts,
            "services": services[:80],
            "endpoints": endpoints,
            "identities": authz.get("identities") or [],
            "objects": authz.get("objects") or [],
            "data_assets": data_assets,
            "credentials": [{"id": c.get("id"), "label": str(c.get("label") or c.get("username") or "")[:100],
                             "username": str(c.get("username") or "")[:80],
                             "has_password": bool(c.get("password")),
                             "has_token": bool(c.get("token") or c.get("cookie")),
                             "roles": _loads(c.get("roles"), []), "endpoint": str(c.get("endpoint") or "")[:160]}
                            for c in credentials][:40],
        },
        "relations": (
            [{"from": "scope", "to": h, "type": "in_scope"} for h in hosts[:20]]
            + [{"from": _host_of(str(e)), "to": str(e), "type": "exposes"} for e in endpoints[:80] if _host_of(str(e))]
            + [{"from": f"credential:{c.get('id')}", "to": f"identity:{c.get('id')}", "type": "represents"} for c in credentials[:20]]
        )[:180],
        "capabilities": caps,
        "capability_counts": caps_by_kind,
        "authorization": authz,
        "experiments": experiments,
        "experiment_results": exp_results,
        "campaign_plan": {
            "primary_question": (gaps[0]["text"] if gaps else "推进下一条未证明目标"),
            "open_questions": [g["text"] for g in gaps[:6]],
            "capability_opportunities": opportunities[:4],
            "recommended_experiments": [{"id": e["id"], "kind": e["kind"], "endpoint": e["endpoint"],
                                         "invariant": e["invariant"], "priority": e["priority"]}
                                        for e in experiments[:5]],
            "note": "LLM 自主目标倒推；实验卡/能力图只是输入，不是固定链；由 planner 结合世界模型决策。",
        },
        "gaps": gaps[:30],
        "opportunities": opportunities,
        "finding_clusters": finding_clusters,
        "metrics": {
            "findings": len(active_findings),
            "verified": sum(1 for f in active_findings if str(f.get("verify_state")) in ("verified", "impact-proven")),
            "impact_proven": sum(1 for f in active_findings if str(f.get("impact_state")) in ("impact-proven", "proven")),
            "verified_rate": round(100 * sum(1 for f in active_findings if str(f.get("verify_state")) in ("verified", "impact-proven")) / max(1, len(active_findings))),
            "experiments": len(experiments),
            "experiment_results": len(exp_results),
            "experiment_violated": sum(1 for r in exp_results.values() if str(r.get("verdict")) == "violated"),
            "experiment_adoption_rate": round(100 * len(exp_results) / max(1, len(experiments))),
            "finding_clusters": len(finding_clusters),
            "duplicate_findings": sum(len(c.get("finding_ids") or []) - 1 for c in finding_clusters),
        },
        "open_questions": [g["text"] for g in gaps[:8]],
        "stats": {"assets": len(assets), "endpoints": len(endpoints), "hosts": len(hosts),
                  "findings": len(active_findings), "verified": sum(
                      1 for f in active_findings if str(f.get("verify_state")) in ("verified", "impact-proven")),
                  "impact_proven": sum(1 for f in active_findings if str(f.get("impact_state")) in ("impact-proven", "proven")),
                  "credentials": len(credentials), "capabilities": len(caps),
                  "intents": len(intents)},
        "llm_usage": {
            "total_calls": sum(int(x.get("calls") or 0) for x in llm_usage),
            "prompt_tokens": sum(int(x.get("prompt_tokens") or 0) for x in llm_usage),
            "completion_tokens": sum(int(x.get("completion_tokens") or 0) for x in llm_usage),
            "by_role": llm_usage[:30],
        },
    }
    with contextlib.suppress(Exception):
        from qsight.core import foothold as _fh
        world["foothold"] = _fh.build(world)
    with contextlib.suppress(Exception):
        from qsight.core import stealth as _stealth
        world["stealth"] = await _stealth.analyze(store, tid)
    with contextlib.suppress(Exception):
        from qsight.core import auth_gate as _auth_gate
        world["auth_gate"] = await _auth_gate.analyze(store, tid)
    with contextlib.suppress(Exception):
        from qsight.core import replay_policy as _replay
        world["replay_uncertain"] = await _replay.uncertain(store, tid)
    with contextlib.suppress(Exception):
        from qsight.core import campaign_v2 as _cv2
        world["campaign_v2"] = _cv2.build(world, tid)
    with contextlib.suppress(Exception):
        from qsight.core import evidence_graph as _evg
        world["evidence_graph"] = await _evg.build(store, tid)
    with contextlib.suppress(Exception):
        from qsight.core import dual_graph as _dg
        _dg_done = await store.get_setting(f"task.dual_graph.v7.{tid}", {}) or {}
        if not _dg_done:
            _dg_stats = await _dg.backfill(store, tid)
        else:
            _dg_stats = _dg_done.get("stats") or {}
        world["dual_graph"] = _dg_stats
        _ag = await store._fetchall(
            "SELECT kind,COUNT(*) c FROM asset_edges WHERE task_id=? GROUP BY kind", (tid,))
        _at = await store._fetchall(
            "SELECT type,COUNT(*) c FROM assets WHERE id IN (SELECT asset_id FROM task_assets WHERE task_id=?)"
            " GROUP BY type", (tid,))
        world["asset_graph"] = {
            "nodes": sum(int(x["c"] or 0) for x in _at or []),
            "node_types": {str(x["type"]): int(x["c"] or 0) for x in _at or []},
            "edges": sum(int(x["c"] or 0) for x in _ag or []),
            "edge_kinds": {str(x["kind"]): int(x["c"] or 0) for x in _ag or []},
        }
    with contextlib.suppress(Exception):
        _tok = int(task.get("token_used") or 0)
        _ver = int(world["metrics"]["verified"] or 0)
        _imp = int(world["metrics"]["impact_proven"] or 0)
        world["metrics"].update({
            "token_used": _tok,
            "tokens_per_verified": round(_tok / _ver) if _ver else 0,
            "tokens_per_impact_proven": round(_tok / _imp) if _imp else 0,
            "llm_calls": world["llm_usage"]["total_calls"],
        })
    with contextlib.suppress(Exception):
        focus_doc = await store.get_setting(f"task.campaign.focus.{tid}", {}) or {}
        if isinstance(focus_doc, dict) and focus_doc:
            world["campaign"]["operator_focus"] = focus_doc
            focus_txt = str(focus_doc.get("focus") or focus_doc.get("note") or "").strip()
            if focus_txt:
                world["campaign"]["next_focus"] = [f"操作员焦点：{focus_txt}"] + world["campaign"]["next_focus"]
    with contextlib.suppress(Exception):
        rf = rf_doc
        if isinstance(rf, dict) and rf:
            world["recon_fusion"] = {
                "kind": rf.get("kind"), "source": rf.get("source"),
                "stats": rf.get("stats") or {},
                "endpoints": (rf.get("endpoints") or [])[:120],
                "operations": (rf.get("operations") or [])[:80],
                "sources": (rf.get("sources") or [])[:40],
            }
    with contextlib.suppress(Exception):
        await store.set_setting(f"task.world_model.{tid}", world)
    return world


async def planner_context(store: Any, task_id: str, *, max_chars: int = 4500) -> str:
    """Render the campaign/world model + LLM-led capability/authz blocks for planner."""
    try:
        world = await build(store, task_id)
    except Exception:
        return ""
    c = world["campaign"]
    lines = [
        "## 战役 / 目标世界模型（先读）",
        f"- 阶段：{c['stage']} ｜ 目标进度：{c['objectives_done']}/{c['objectives_total']}（{c['progress']}%）"
        f" ｜ finding：{world['stats']['findings']}（verified {world['stats']['verified']} / impact {world['stats']['impact_proven']}）",
        f"- 实体：hosts {world['stats']['hosts']} · endpoints {world['stats']['endpoints']} · identities "
        f"{world['authorization']['summary']['identities']} · objects {world['stats']['objects'] if 'objects' in world['stats'] else len(world['entities']['objects'])} · credentials {world['stats']['credentials']}",
    ]
    if c["objectives"]:
        lines.append("- 目标（未完成优先）：" + "；".join(
            f"{o['title'][:55]}[{o['state']}]" for o in c["objectives"] if not o["done"])[:5] or "全部已完成")
    if c["roe"]["constraints"]:
        lines.append("- ROE 约束：" + "；".join(str(x.get("pattern") or x.get("note") or "")[:80]
                                             for x in c["roe"]["constraints"][:4]))
    if c.get("operator_focus"):
        lines.append("- 操作员战役焦点：" + str(c["operator_focus"].get("focus") or c["operator_focus"].get("note") or "")[:300])
    if world["open_questions"]:
        lines.append("- 当前缺口/第一优先问题：")
        lines.extend(f"  - {q}" for q in world["open_questions"][:5])
    if world.get("finding_clusters"):
        lines.append("- Finding 根因簇（同根因请合并，不要重复计数）：")
        for _c in world["finding_clusters"][:5]:
            lines.append(f"  - {_c['id']}：代表 #{_c['representative_id']}；成员 "
                         f"{','.join('#' + str(x) for x in _c['finding_ids'])}；{_c['severity']}")
    _fh = world.get("foothold") or {}
    if _fh:
        lines.append(f"- 自主打点/内网：阶段={_fh.get('stage')}（{_fh.get('stage_label')}）"
                     f"；内网主机 {len(_fh.get('internal_hosts') or [])}；"
                     f"立足点 {', '.join(str(x.get('kind')) for x in (_fh.get('footholds') or [])) or '无'}")
        for _m in (_fh.get("next_moves") or [])[:4]:
            lines.append(f"  - 下一步[{_m.get('stage')}] {str(_m.get('action') or '')[:150]}"
                         f"（工具：{','.join(_m.get('suggested_tools') or [])}）")
    _v2 = world.get("campaign_v2") or {}
    if _v2:
        _c = _v2.get("counts") or {}
        lines.append(f"- Campaign V2 批量队列：入口 {_v2.get('endpoints_total', 0)}；"
                     f"基线 {_c.get('baseline', 0)} / 身份矩阵 {_c.get('authz', 0)} / 验证 {_c.get('verify', 0)}；"
                     "一个 intent = 一个批量实验，LLM 只看离群/歧义。")
    _ag = world.get("asset_graph") or {}
    if _ag:
        lines.append(f"- 双图资产层：{_ag.get('nodes', 0)} 节点 / {_ag.get('edges', 0)} 边；"
                     + "，".join(f"{k}:{v}" for k, v in list((_ag.get("edge_kinds") or {}).items())[:6]))
    _evg = (world.get("evidence_graph") or {}).get("stats") or {}
    if _evg:
        lines.append(f"- 证据图：{_evg.get('nodes', 0)} 节点 / {_evg.get('edges', 0)} 边；"
                     f"proof {_evg.get('proofs', 0)} / impact {_evg.get('impacts', 0)}；"
                     "已证/反证/未证必须区分。")
    if world.get("stealth"):
        from qsight.core import stealth as _st_txt
        _sb = _st_txt.render_planner_block(world["stealth"], max_chars=600)
        if _sb:
            lines.append("- " + _sb.replace("\n", " "))
    if world.get("auth_gate") and world["auth_gate"].get("blocked"):
        from qsight.core import auth_gate as _ag_txt
        _ab = _ag_txt.render_planner_block(world["auth_gate"], max_chars=450)
        if _ab:
            lines.append("- " + _ab.replace("\n", " "))
    if world.get("replay_uncertain"):
        _ru = world["replay_uncertain"][:4]
        lines.append("- 未确认工具副作用（重启/崩溃窗口）：" + "；".join(
            f"#{x.get('id')} {x.get('tool')} [{x.get('policy')}] {str(x.get('target') or '')[:70]}"
            for x in _ru) + "。unsafe 工具禁止盲目重试，先核对目标状态。")
    _rf = world.get("recon_fusion") or {}
    if _rf:
        _rs = _rf.get("stats") or {}
        lines.append(f"- 源码/JS/API 建模：{_rf.get('kind')} · {_rs.get('endpoints', 0)} 入口 / "
                     f"{_rs.get('operations', 0)} 操作 / {_rs.get('params', 0)} 参数；"
                     f"来源 {str(_rf.get('source') or '')[:80]}")
    if world["opportunities"]:
        lines.append("- 组合机会（LLM 自主推理，不是固定链）：" + "；".join(world["opportunities"][:3]))
    out = "\n".join(lines)
    with contextlib.suppress(Exception):
        from qsight.core import context_checkpoint as _cc
        _cp_txt = _cc.render(await _cc.build(store, task_id), max_chars=1100)
        if _cp_txt:
            out += "\n\n" + _cp_txt
    with contextlib.suppress(Exception):
        from qsight.core import context_capsule as _caps
        _caps_txt = _caps.render(await _caps.build(store, task_id), max_chars=1700)
        if _caps_txt:
            out += "\n\n" + _caps_txt
    out += "\n\n" + capability_graph.render_planner_block(world["capabilities"], max_chars=600)
    out += "\n\n" + authz_model.render_planner_block(world["authorization"], max_chars=550)
    if world.get("experiments"):
        out += "\n\n" + authz_experiments.render_planner_block(world["experiments"], max_chars=650)
        if not world.get("experiment_results"):
            out += ("\n- **本轮硬优先**：实验卡尚无任何 verdict；至少派 1 条 intent 调用 "
                    f"`run_authz_experiment(experiment_id=\"{world['experiments'][0].get('id')}\")` "
                    "并把结果回写；不要继续只做重复端点补位。")
    with contextlib.suppress(Exception):
        saved_plan = await store.get_setting(f"task.campaign.plan.{tid}", {}) or {}
        plan = saved_plan.get("plan", saved_plan) if isinstance(saved_plan, dict) else {}
        if isinstance(plan, dict) and plan.get("hypotheses"):
            lines = ["## 当前结构化战役计划（LLM 可改写并回写计划）",
                     f"- 主目标：{str(plan.get('primary_objective') or '')[:200]}"]
            for h in (plan.get("hypotheses") or [])[:5]:
                lines.append(f"- {h.get('id')}｜{h.get('source')}｜{str(h.get('statement') or '')[:130]}｜证据：{str(h.get('expected_evidence') or '')[:100]}")
            out += "\n\n" + "\n".join(lines)[:600]
    if world.get("experiment_results"):
        out += "\n\n## 实验卡已有结论（避免重复；未列出的仍待验证）\n" + "\n".join(
            f"- {eid} → {str(rec.get('verdict'))} {str(rec.get('note') or '')[:120]}"
            for eid, rec in list(world["experiment_results"].items())[:8])
    with contextlib.suppress(Exception):
        from qsight.core import context_capsule as _cap_pin
        _pin = _cap_pin.render_pinned(await _cap_pin.build(store, task_id), max_chars=850)
        if _pin:
            out = _pin + "\n\n" + out
    return out[:max_chars]


__all__ = ["build", "planner_context"]
