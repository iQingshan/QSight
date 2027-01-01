"""复盘闭环：把一次任务的运行痕迹提炼成「这类目标怎么打」的打法卡片。

闭环长这样：

    任务跑完 → distill() 提炼卡片 → 去重入库(kind=playbook)
        → 下次同类目标 prepare 时 playbook_for() 召回并注入
        → 命中计数(hits) 与成败反馈 → 卡片权重自然上浮

为什么用规则提炼而不是全靠模型：
* 规则能保证"只写真实发生过的动作"（来自 findings/facts/tool_runs），不会编；
* 便宜、可测、可复现；模型只在需要润色时可选调用。

卡片结构（Markdown，人也能读）：

    ## 目标特征
    tech: Next.js 15 / PHP   vuln: 越权, 注入
    ## 有效动作
    - 带 x-middleware-subrequest 头绕过中间件，直接拿到 /admin（命中 1 次）
    ## 陷阱（别再做）
    - 反复猜 /api/*.php（12 次全 404，0 产出）
    ## 证据
    - finding #37 [high] SQL 注入 ...
"""

from __future__ import annotations

import contextlib
import re
from collections import Counter
from typing import Any

from qsight.rag import embed, is_duplicate

#: 技术栈指纹（写进 tags，供召回时按特征匹配）
TECH_PATTERNS: tuple[tuple[str, str], ...] = (
    ("next.js", r"/_next/|__NEXT_DATA__|x-nextjs"),
    ("dify", r"dify|/console/api"),
    ("php", r"\.php\b|x-powered-by:\s*php"),
    ("spring", r"actuator|whitelabel error|spring"),
    ("hugegraph", r"hugegraph|gremlin"),
    ("nacos", r"nacos"),
    ("laravel", r"laravel|_ignition"),
    ("thinkphp", r"thinkphp"),
    ("django", r"csrfmiddlewaretoken|django"),
    ("fastapi", r"openapi\.json|/docs\b"),
    ("nginx", r"server:\s*nginx"),
    ("iis", r"microsoft-iis"),
    ("redis", r"redis_version|-err unknown command"),
    ("telnet", r"telnet|login:\s*$"),
)

#: 漏洞类（tags）
VULN_PATTERNS: tuple[tuple[str, str], ...] = (
    ("sqli", r"\bsql\b|注入|injection|union|boolean-based"),
    ("xss", r"xss|跨站|反射"),
    ("traversal", r"遍历|traversal|任意文件|lfi"),
    ("idor", r"越权|idor|未授权"),
    ("ssrf", r"ssrf|元数据|metadata|imds"),
    ("upload", r"上传|upload"),
    ("rce", r"rce|命令执行|code execution|反序列化"),
    ("cred", r"口令|密码|凭据|default credential"),
    ("exposure", r"泄露|exposure|备份|敏感文件"),
    ("authbypass", r"绕过|bypass|鉴权|中间件"),
)


def _tags_from_text(text: str) -> list[str]:
    low = (text or "").lower()
    tags = [name for name, pat in TECH_PATTERNS if re.search(pat, low, re.I)]
    tags += [name for name, pat in VULN_PATTERNS if re.search(pat, low, re.I)]
    return list(dict.fromkeys(tags))


async def distill(store: Any, task_id: str, *, verified_only: bool | None = None) -> dict | None:
    """从任务痕迹提炼一张打法卡片。信息量不足时返回 None。

    ``rag_verified_only`` 开启时，来源任务没有 verified / proof-backed /
    impact-proven 证据则不入库，返回 ``{"blocked": True, ...}``（旧行为不变）。
    """
    from qsight.core import memory_governance as _mg

    task = await store.get_task(task_id)
    try:
        decision = await _mg.authorize_write(
            store, task_id=task_id, kind="playbook", source="rag.playbook.distill",
            verified_only=verified_only)
    except Exception as exc:
        fail_closed = False
        with contextlib.suppress(Exception):
            fail_closed = _mg.resolve_verified_only(explicit=verified_only, store=store)
        if fail_closed:
            return {"blocked": True, "verified_only": True,
                    "reason": f"governance_unavailable: {type(exc).__name__}: {exc}"}
        decision = {"allowed": True, "gated": False, "verified_only": False,
                    "task_id": task_id, "kind": "playbook",
                    "source": "rag.playbook.distill", "evidence": None,
                    "evidence_state": "unverified", "evidence_refs": [],
                    "reason": "governance_unavailable"}
    if not decision.get("allowed"):
        return {"blocked": True, "verified_only": True, "task_id": task_id,
                "reason": str(decision.get("reason") or "verified_evidence_required")}
    facts = await store.list_nodes(task_id, kind="fact", limit=200)
    findings = await store.list_findings(task_id, limit=50)
    yields = await store.intent_yields(task_id)
    tools = await store.tool_usage(task_id)

    if not findings and len(facts) < 3:
        return None      # 低信号任务不沉淀

    blob = " ".join([str(task.get("goal") or "")] + [str(f["summary"]) for f in facts[:40]]
                    + [f"{f['title']} {f.get('evidence') or ''}" for f in findings[:10]])
    tags = _tags_from_text(blob)

    good: list[str] = []
    for f in findings[:6]:
        line = f"- [{f['severity']}] {str(f['title'])[:90]}"
        snippet = re.sub(r"\s+", " ", str(f.get("evidence") or ""))[:160]
        good.append(line + (f"｜{snippet}" if snippet else ""))
    for y in yields[:3]:
        if y["facts"] or y["findings"]:
            good.append(f"- 方向「{str(y['summary'])[:70]}」产出 事实 {y['facts']} / 漏洞 {y['findings']}")

    # 陷阱：意图 done 但零产出（用 intent_yields 反推）+ 失败率高的工具
    produced = {y["intent_id"] for y in yields}
    intents = await store.list_nodes(task_id, kind="intent", limit=200)
    idle = [i for i in intents if i["state"] == "done" and int(i["id"]) not in produced]
    pitfalls: list[str] = []
    if idle:
        sample = "；".join(str(i["summary"])[:50] for i in idle[:3])
        pitfalls.append(f"- {len(idle)} 条意图跑完 0 产出（{sample}）")
    for t in tools:
        calls = int(t.get("n") or t.get("calls") or 0)
        ok = int(t.get("ok") or 0)
        if calls >= 5 and ok / max(1, calls) < 0.4:
            pitfalls.append(f"- `{t['tool']}` 成功率仅 {ok}/{calls}，换个手法或换工具")

    title = f"打法：{str(task.get('goal') or '')[:40]}"
    body_parts = [
        f"## 目标特征\ntech: {', '.join(t for t in tags if t in dict(TECH_PATTERNS)) or '—'}　"
        f"vuln: {', '.join(t for t in tags if t in dict(VULN_PATTERNS)) or '—'}",
        f"\n## 目标\n{str(task.get('goal') or '')[:300]}",
        "\n## 有效动作\n" + ("\n".join(good) if good else "- （无确认产出）"),
        "\n## 陷阱（别再做）\n" + ("\n".join(pitfalls) if pitfalls else "- （无明显陷阱）"),
        f"\n## 统计\n状态 {task.get('status')}｜事实 {len(facts)}｜漏洞 {len(findings)}｜"
        f"轮次 {task.get('rounds')}｜工具 {', '.join(t['tool'] for t in tools[:5])}",
    ]
    body = "\n".join(body_parts)
    if await is_duplicate(store, title=title, body=body):
        return {"duplicate": True, "title": title}
    kid = await store.add_knowledge(title=title, body=body, kind="playbook",
                                    tags=tags or ["general"], task_id=task_id,
                                    embedding=embed(f"{title}\n{body}"))
    with contextlib.suppress(Exception):
        await _mg.record_knowledge_provenance(
            store, int(kid or 0), task_id=task_id, kind="playbook", title=title,
            decision=decision, source="rag.playbook.distill")
    await store.add_activity(task_id, 0, 0, "system", "打法已沉淀",
                             f"playbook #{kid}｜tags: {', '.join(tags[:6]) or '—'}", kind="system")
    return {"id": kid, "title": title, "tags": tags, "body": body}


async def playbook_for(store: Any, *, goal: str, scope: str = "", k: int = 3,
                       verified_only: bool | None = None) -> list[dict]:
    """按目标特征召回同类打法（tag 重叠 + FTS + 向量），并累计命中次数。

    只召回 active 卡片（已撤回的 deprecated 卡片不再参与召回）；``verified_only``
    开启时进一步要求来源任务当前仍有有效证据。
    """
    from qsight.core import memory_governance as _mg

    probe = f"{goal} {scope}"
    tags = set(_tags_from_text(probe))
    rows = await store._fetchall(
        "SELECT id, title, body, tags, task_id, hits, COALESCE(status,'active') status"
        " FROM knowledge WHERE kind='playbook' AND COALESCE(status,'active')='active'"
        " ORDER BY hits DESC, id DESC LIMIT 200")
    if rows:
        rows = await _mg.filter_knowledge_rows(store, rows, verified_only=verified_only)
    if not rows:
        return []
    scored: list[tuple[float, dict]] = []
    for r in rows:
        rtags = set(_json_list(r["tags"]))
        overlap = len(tags & rtags)
        like = 1.0 if any(t and t.lower() in str(r["body"]).lower() for t in tags) else 0.0
        # 命中数只做极轻微 tie-break：原来的 0.02×20=0.4 会让两张老卡永久霸榜
        scored.append((overlap * 2 + like + min(int(r["hits"] or 0), 20) * 0.005,
                       {"id": r["id"], "title": r["title"], "body": r["body"],
                        "tags": sorted(rtags), "overlap": overlap}))
    scored.sort(key=lambda x: -x[0])
    picked = [d for score, d in scored if score > 0][:k]
    if picked:
        with contextlib.suppress(Exception):
            await store.bump_knowledge_hits([int(d["id"]) for d in picked])
    return picked


def render(picked: list[dict]) -> str:
    if not picked:
        return ""
    parts = ["## 同类目标的历史打法（经验沉淀，先复用）"]
    for d in picked:
        parts.append(f"### {d['title']}（tags: {', '.join(d['tags'][:6]) or '—'}）\n{d['body'][:1200]}")
    return "\n\n".join(parts)


async def list_playbooks(store: Any, *, limit: int = 50,
                         include_inactive: bool = False) -> list[dict]:
    """已沉淀的打法卡片（按命中次数降序）；默认隐藏已撤回卡片。"""
    sql = (
        "SELECT id, title, body, tags, task_id, hits, created_at,"
        " COALESCE(status,'active') status, COALESCE(retract_reason,'') retract_reason"
        " FROM knowledge WHERE kind='playbook'")
    if not include_inactive:
        sql += " AND COALESCE(status,'active')='active'"
    sql += " ORDER BY COALESCE(hits,0) DESC, id DESC LIMIT ?"
    rows = await store._fetchall(sql, (limit,))
    return [{"id": r["id"], "title": r["title"], "body": r["body"],
             "tags": _json_list(r["tags"]), "task_id": r["task_id"],
             "hits": int(r["hits"] or 0), "created_at": r["created_at"],
             "status": r["status"], "retract_reason": r["retract_reason"]} for r in rows]


def _json_list(raw: Any) -> list[str]:
    import json

    if isinstance(raw, list):
        return [str(x) for x in raw]
    try:
        v = json.loads(raw or "[]")
        return [str(x) for x in v] if isinstance(v, list) else []
    except Exception:
        return []
