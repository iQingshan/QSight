"""策略记忆 v2：成功 + 失败/否定样本，以及结果加权的在线召回。

和普通 RAG 经验条目的区别：

* 成功记忆只从 ``verified + proof_level>=3 + evidence_quotes`` 的 finding 蒸馏；
* 失败/否定记忆从 ``not_reproduced/discarded/refuted`` findings、dead_ends
  （idle/hard/unreachable）与 blocked/expired 意图蒸馏；它**不是成功证据**，
  召回时明确放在“避免”区；
* 每条记忆进入独立 ``strategy_memory`` 表（含 outcome、漏洞类、知识库 id），
  ``render_advice`` 用历史同类任务的成功/失败样本计算 Laplace 成功率并加权
  排序——每完成一个任务就更新，属于**结果加权的在线策略记忆**，不是模型权重
  训练/在线梯度更新；
* benchmark/eval 任务闭卷：不写入、不召回。
"""

from __future__ import annotations

import contextlib
import json
import re
import time
from typing import Any, Iterable

CLASS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("sqli", re.compile(r"sqli|sql\s*injection|sql\s*注入|盲注|布尔盲|时间盲|union\s*select", re.I)),
    ("ssti", re.compile(r"ssti|模板注入|服务端模板|template\s*injection|jinja|twig|freemarker|thymeleaf|spel|ognl", re.I)),
    ("ssrf", re.compile(r"ssrf|服务端请求伪造|服务端请求|回连|oast", re.I)),
    ("upload", re.compile(r"文件上传|upload|webshell|上传点|任意文件上传", re.I)),
    ("rce", re.compile(r"\brce\b|命令执行|代码执行|命令注入|command\s*injection|cmd\s*injection", re.I)),
    ("idor", re.compile(r"idor|bola|bfla|越权|未授权访问|access\s*control|对象级授权|水平越权|垂直越权", re.I)),
    ("xss", re.compile(r"\bxss\b|跨站脚本|cross[-\s]*site\s*script", re.I)),
    ("file_read", re.compile(r"路径穿越|目录穿越|任意文件读|文件读取|file\s*read|path\s*traversal|lfi|local\s*file\s*inclusion", re.I)),
    ("auth", re.compile(r"弱口令|默认口令|弱密码|账号接管|会话|接管|admin|管理员|口令|密码|登录绕过|auth\s*bypass|takeover", re.I)),
    ("business_logic", re.compile(r"业务逻辑|业务不变量|订单|库存|余额|优惠券|竞态|并发|race\s*condition|business\s*logic", re.I)),
    ("general", re.compile(r"", re.I)),
)

ROUTE_BY_CLASS: dict[str, str] = {
    "sqli": "正/负对照确认 oracle → verify_sqli/verify_timing 提取最小数据 → 凭据/口令哈希/重置入口 → 单对象 canary/登录 → 管理后台。",
    "idor": "双身份×对象标记对照 → verify_idor 确认 → 换对象/租户/角色扩大读写影响 → 管理字段/他人数据。",
    "ssti": "template_probe 定位引擎与求值点 → verify_ssti 正/负对照 → 读配置/密钥 → 命令执行/OAST。",
    "ssrf": "OAST/verify_ssrf 回连绑定 → 内网/metadata/后端服务探测 → 读取最小响应/凭据 → 复用凭据访问下一跳。",
    "upload": "上传后回读确认落盘 → 访问/执行 → webshell/命令回显 → 读取目标数据。",
    "rce": "回显或时间盲确认 → 读文件/配置/凭据 → 建立会话或横向 → 写回证据。",
    "xss": "浏览器确认脚本执行/存储触发 → 判断管理后台或会话影响 → 记录最小触发链。",
    "file_read": "读配置/源码/密钥 → 登记凭据并登录 → 访问后台/业务数据；若有上传/写入口 → webshell→RCE。",
    "auth": "verify_session/verify_takeover 验证真实会话 → 访问受保护资源/业务接口 → 证明数据或权限影响。",
    "business_logic": "还原最小合法序列做 baseline → 单变量篡改/并发/重放 → 回读金额/库存/次数/权限不变量 → verify_business。",
    "general": "先建立可复现证据与正/负对照 → 证明影响 → 扩大影响 → 写回 finding 并收口。",
}

AVOID_BY_CLASS: dict[str, str] = {
    "sqli": "不要重复同一参数/同一 payload 族的报错或单次长度差异；换参数位/编码/只读 oracle，不要把单点报错当 verified。",
    "idor": "不要只凭相邻 id 返回不同正文就判越权；必须有对象专属标记、真实身份和负向对照。",
    "ssti": "不要把回显原文、页面常量 49 或报错当求值；baseline 也命中/响应相同就不是 SSTI。",
    "ssrf": "没有 OAST 回连或带内等价信号时不要下结论；不要反复打同一个不可回连的 URL。",
    "upload": "不要连续上传无回读/无执行的 webshell；先确认落盘路径、访问方式与授权边界。",
    "rce": "不要把普通命令文本/报错当命令执行；需要回显或时间盲重复对照。",
    "xss": "只反射未转义不等于可利用 XSS；需要浏览器执行/存储触发证据。",
    "file_read": "读到字段名/页面文案不等于文件读取；需要真实敏感内容或可回查的文件片段。",
    "auth": "登录页、错误文案、单次 302 不等于接管；需要非登录页的受保护响应+有效会话。",
    "business_logic": "不要在同一失败状态上重复同参数；先固定合法基线，再单变量篡改并回读不变量。",
    "general": "同一方向连续 0 产出/被拦截时，先换假设、换入口或换 oracle，不要同义重述再派单。",
}
NEGATIVE_VERIFY_STATES = (
    "not_reproduced", "not-reproduced", "notreproduced", "discarded",
    "false_positive", "false-positive", "invalid", "refuted", "rejected",
)
KNOWN_CLASSES = tuple(c for c, _ in CLASS_PATTERNS if c != "general")
STRATEGY_TABLE = "strategy_memory"

_DDL = (
    f"""CREATE TABLE IF NOT EXISTS {STRATEGY_TABLE}(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        task_id TEXT NOT NULL,
        outcome TEXT NOT NULL,
        vuln_classes TEXT NOT NULL DEFAULT '',
        body TEXT NOT NULL DEFAULT '',
        knowledge_id INTEGER DEFAULT 0,
        verified_count INTEGER DEFAULT 0,
        episode_count INTEGER DEFAULT 0,
        created_at TEXT NOT NULL DEFAULT ''
    )""",
    f"CREATE INDEX IF NOT EXISTS idx_strategy_task ON {STRATEGY_TABLE}(task_id, outcome)",
    f"CREATE INDEX IF NOT EXISTS idx_strategy_outcome ON {STRATEGY_TABLE}(outcome)",
)


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())


async def ensure_tables(store: Any) -> bool:
    if store is None:
        return False
    for sql in _DDL:
        await store._exec(sql)
    return True


def _is_bench_task(task: dict[str, Any] | None) -> bool:
    if not isinstance(task, dict):
        return False
    cat = str(task.get("category") or "").strip().lower()
    return cat in {"tsecbench", "benchmark", "eval", "bench", "xbow", "agenttack"}


def _classify_text(text: str) -> list[str]:
    found: list[str] = []
    for name, rx in CLASS_PATTERNS:
        if name == "general":
            continue
        if rx.search(str(text or "")):
            found.append(name)
    return found


def _row_get(row: Any, key: str) -> Any:
    try:
        return row[key]
    except Exception:
        return row.get(key) if hasattr(row, "get") else None


def _task_signals(task: Any, findings: Iterable[Any] = ()) -> tuple[set[str], str]:
    text = " ".join([str(_row_get(task, "title") or ""), str(_row_get(task, "goal") or "")])
    classes: set[str] = set()
    pieces = [text]
    for f in findings or ():
        ftext = " ".join(str(_row_get(f, k) or "") for k in
                         ("title", "vulnclass", "root_cause", "parameter", "evidence"))
        pieces.append(ftext)
        vc = str(_row_get(f, "vulnclass") or "").strip().lower()
        if vc in KNOWN_CLASSES:
            classes.add(vc)
    all_text = "\n".join(pieces)
    classes.update(_classify_text(all_text))
    return classes, all_text


def _ordered(classes: Iterable[str]) -> list[str]:
    cs = {str(c) for c in classes if str(c)}
    out = [c for c in KNOWN_CLASSES if c in cs]
    return out or ["general"]


async def _negative_samples(store: Any, task_id: str, negative_findings: Iterable[Any]) -> list[str]:
    out: list[str] = []
    for r in negative_findings or ():
        title = str(_row_get(r, "title") or "")[:100]
        state = str(_row_get(r, "verify_state") or "negative")
        out.append(f"否定 finding：{title}（{state}）")
    with contextlib.suppress(Exception):
        de = await store.dead_ends(task_id, limit=8) or {}
        for x in (de.get("hard") or [])[:4]:
            out.append(f"硬失败：{str(x)[:120]}")
        for x in (de.get("idle") or [])[:4]:
            out.append(f"空转无产出：{str(x)[:120]}")
        for x in (de.get("unreachable") or [])[:4]:
            out.append(f"不可达：{str(x)[:120]}")
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT summary,state FROM exploration_nodes WHERE task_id=? AND kind='intent'"
            " AND state IN ('blocked','expired') ORDER BY id DESC LIMIT 8", (task_id,)) or []
        for r in rows:
            out.append(f"意图 {r['state']}：{str(r['summary'] or '')[:120]}")
    # Keep stable/deduped order.
    return list(dict.fromkeys(out))[:12]


async def _existing(store: Any, task_id: str, outcome: str) -> int:
    with contextlib.suppress(Exception):
        r = await store._fetchone(
            f"SELECT id FROM {STRATEGY_TABLE} WHERE task_id=? AND outcome=? LIMIT 1",
            (task_id, outcome))
        return int(_row_get(r, "id") or 0)
    return 0


async def _store_memory(store: Any, task_id: str, outcome: str,
                        classes: list[str], title: str, body: str,
                        *, verified: int = 0, episodes: int = 0,
                        tags_extra: Iterable[str] = ()) -> dict[str, Any]:
    await ensure_tables(store)
    kid = 0
    with contextlib.suppress(Exception):
        kid = int(await store.add_knowledge(
            title=title, body=body, kind="strategy",
            tags=["strategy", "strategy-memory", f"outcome:{outcome}",
                  *classes, *list(tags_extra)], task_id=task_id) or 0)
    await store._exec(
        f"INSERT INTO {STRATEGY_TABLE}(task_id,outcome,vuln_classes,body,knowledge_id,"
        " verified_count,episode_count,created_at) VALUES(?,?,?,?,?,?,?,?)",
        (task_id, outcome, ",".join(classes), body[:8000], int(kid),
         int(verified), int(episodes), _now()))
    with contextlib.suppress(Exception):
        await store.add_activity(
            task_id, 0, 0, "system", "策略记忆入库",
            f"{'成功' if outcome == 'positive' else '失败/否定'}记忆：{', '.join(classes)}；"
            f"knowledge#{kid or '—'}；verified={verified}；"
            "只记录通用路线/失败模式与证据边界", kind="system")
    return {"outcome": outcome, "knowledge_id": kid, "classes": classes, "body": body[:8000]}


async def record_task_strategy(store: Any, task_id: str) -> dict[str, Any]:
    """Record both positive and negative strategy memories for a finished task.

    Positive requires verified+proof findings. Negative is distilled from
    negative findings / dead ends / blocked or expired intents even when the
    task produced no verified finding, so failures become reusable warnings.
    """
    tid = str(task_id or "").strip()
    if not tid:
        return {"recorded": False, "reason": "no_task"}
    try:
        task = await store.get_task(tid)
    except Exception:
        return {"recorded": False, "reason": "task_not_found"}
    if _is_bench_task(task):
        return {"recorded": False, "reason": "bench_closed_book"}
    await ensure_tables(store)
    rows: list[Any] = []
    with contextlib.suppress(Exception):
        rows = list(await store._fetchall(
            "SELECT id, title, severity, vulnclass, root_cause, parameter, verify_state,"
            " proof_level, evidence_quotes FROM findings WHERE task_id=?"
            " AND COALESCE(status,'')<>'merged' AND COALESCE(verify_state,'')='verified'"
            " AND COALESCE(proof_level,0)>=3 AND TRIM(COALESCE(evidence_quotes,''))<>''"
            " ORDER BY id DESC LIMIT 20", (tid,)) or [])
    neg_rows: list[Any] = []
    with contextlib.suppress(Exception):
        neg_rows = list(await store._fetchall(
            "SELECT id, title, vulnclass, root_cause, verify_state FROM findings"
            " WHERE task_id=? AND COALESCE(status,'')<>'merged'"
            " AND lower(COALESCE(verify_state,'')) IN (" +
            ",".join("?" for _ in NEGATIVE_VERIFY_STATES) + ") ORDER BY id DESC LIMIT 20",
            (tid, *NEGATIVE_VERIFY_STATES)) or [])
    negative_items = await _negative_samples(store, tid, neg_rows)
    if not rows and not negative_items:
        return {"recorded": False, "reason": "no_verified_proof"}

    pos_existing = await _existing(store, tid, "positive")
    neg_existing = await _existing(store, tid, "negative")
    _pos_ready = bool(rows) and not pos_existing
    _neg_ready = bool(negative_items) and not neg_existing
    if not _pos_ready and not _neg_ready:
        return {"recorded": False, "reason": "exists",
                "strategy_memory_ids": [x for x in (pos_existing, neg_existing) if x]}
    result: dict[str, Any] = {
        "recorded": False, "task_id": tid, "positive": False, "negative": False,
        "knowledge_id": 0, "knowledge_ids": [], "strategy_memory_ids": [],
        "verified": len(rows), "episodes": 0, "classes": [],
    }
    if rows and not pos_existing:
        classes, _all_text = _task_signals(task, rows)
        ordered = _ordered(classes)
        eps: list[dict[str, Any]] = []
        with contextlib.suppress(Exception):
            eps = list(await store.successful_episodes(tid, limit=3) or [])
        lines = [
            f"## 策略记忆（来源任务 {tid}；仅来自 verified+proof finding）",
            f"已验证发现：{len(rows)} 条；漏洞类：{', '.join(ordered)}",
        ]
        if eps:
            lines.append("### 成功动作序列（真实意图/工具台账，非推测）")
            for e in eps:
                lines.append(
                    f"- 意图「{str(e.get('summary') or '')[:100]}」"
                    f" → 工具 {str(e.get('tool_sequence') or '（未记录）')[:160]}；"
                    f"产出事实 {int(e.get('facts') or 0)} / 发现 {int(e.get('findings') or 0)}")
        else:
            lines.append("### 成功动作序列\n- 未记录到可聚类的意图链；以 finding 类型与通用路线为准。")
        lines.append("### 可复用路线（通用，不含目标专属 payload/秘密）")
        for c in ordered:
            lines.append(f"- {c}：{ROUTE_BY_CLASS.get(c, ROUTE_BY_CLASS['general'])}")
        lines.append("### 证据边界")
        lines.append("历史任务已验证的只是该任务当时的结论；当前任务必须重新观察、复现、"
                     "写入自己的 finding 证据，不能把本记忆当事实或直接作为完成证明。")
        mem = await _store_memory(
            store, tid, "positive", ordered,
            f"策略记忆：{', '.join(ordered)}（{len(rows)} verified+proof）",
            "\n".join(lines), verified=len(rows), episodes=len(eps))
        result.update({"positive": True, "knowledge_id": mem["knowledge_id"],
                       "knowledge_ids": [mem["knowledge_id"]] if mem["knowledge_id"] else [],
                       "episodes": len(eps), "classes": ordered})
        with contextlib.suppress(Exception):
            r = await store._fetchone(
                f"SELECT id FROM {STRATEGY_TABLE} WHERE task_id=? AND outcome='positive'"
                " ORDER BY id DESC LIMIT 1", (tid,))
            if r:
                result["strategy_memory_ids"].append(int(r["id"]))
    if negative_items and not neg_existing:
        ntext = "\n".join(negative_items)
        nclasses, _ = _task_signals(task, neg_rows)
        nclasses.update(_classify_text(ntext))
        ordered_n = _ordered(nclasses)
        lines = [
            f"## 失败/否定策略记忆（来源任务 {tid}；不是成功证据）",
            f"失败/否定样本 {len(negative_items)} 条；涉及漏洞类：{', '.join(ordered_n)}",
            "### 失败/无效方向（来自 dead_ends/否定 finding/阻塞意图）",
            *[f"- {x}" for x in negative_items],
            "### 避免模式（通用）",
            *[f"- {c}：{AVOID_BY_CLASS.get(c, AVOID_BY_CLASS['general'])}" for c in ordered_n],
            "### 证据边界",
            "失败只说明当前条件下该路径无效/未证明，不证明目标不存在漏洞；"
            "换任务时先确认目标/Golden 差异，不要直接复用结论或把它当负面事实。",
        ]
        mem = await _store_memory(
            store, tid, "negative", ordered_n,
            f"失败/否定策略记忆：{', '.join(ordered_n)}（{len(negative_items)} 条）",
            "\n".join(lines), verified=0, episodes=0,
            tags_extra=("negative",))
        result.update({"negative": True, "knowledge_ids": result["knowledge_ids"] +
                       ([mem["knowledge_id"]] if mem["knowledge_id"] else []),
                       "classes": list(dict.fromkeys(result["classes"] + ordered_n))})
        with contextlib.suppress(Exception):
            r = await store._fetchone(
                f"SELECT id FROM {STRATEGY_TABLE} WHERE task_id=? AND outcome='negative'"
                " ORDER BY id DESC LIMIT 1", (tid,))
            if r:
                result["strategy_memory_ids"].append(int(r["id"]))
    result["recorded"] = bool(result["positive"] or result["negative"])
    return result


def _tokens(text: str) -> set[str]:
    raw = str(text or "").lower()
    out = {t for t in re.findall(r"[a-z0-9_]{3,}", raw)}
    for seq in re.findall(r"[\u4e00-\u9fff]{2,}", raw):
        out.update(seq[i:i + 2] for i in range(len(seq) - 1))
    return out


def _rate(stats: dict[str, dict[str, int]], cls: str) -> tuple[float, int, int]:
    s = stats.get(cls) or {"positive": 0, "negative": 0}
    pos, neg = int(s.get("positive") or 0), int(s.get("negative") or 0)
    return (pos + 1.0) / (pos + neg + 2.0), pos, neg


def _excerpt(outcome: str, body: str, classes: list[str], stats: dict[str, dict[str, int]]) -> str:
    body = " ".join(str(body or "").split())
    if outcome == "positive":
        routes = re.findall(r"- ([a-z_]+)：([^。]{10,220})", body)
        if routes:
            return "；".join(f"{c}: {rt[:100]}" for c, rt in routes[:3])
        return body[:260]
    # Negative: prefer the "避免模式" lines.
    m = re.search(r"### 避免模式.*?(?:###|$)", body, re.S)
    if m:
        return m.group(0).replace("### 避免模式（通用）", "").split("###")[0].strip()[:320]
    return body[:280]


async def _render_structured(store: Any, tid: str, classes: set[str], terms: set[str],
                             *, limit: int, max_chars: int) -> str:
    rows: list[Any] = []
    with contextlib.suppress(Exception):
        rows = list(await store._fetchall(
            f"SELECT id, task_id, outcome, vuln_classes, body, knowledge_id, verified_count,"
            f" episode_count, created_at FROM {STRATEGY_TABLE} ORDER BY id DESC LIMIT 200") or [])
    if not rows:
        return ""
    stats: dict[str, dict[str, int]] = {}
    for r in rows:
        if str(_row_get(r, "task_id") or "") == tid:
            continue
        oc = str(_row_get(r, "outcome") or "")
        for c in str(_row_get(r, "vuln_classes") or "").split(","):
            c = c.strip().lower()
            if not c:
                continue
            d = stats.setdefault(c, {"positive": 0, "negative": 0})
            if oc in ("positive", "negative"):
                d[oc] = int(d.get(oc) or 0) + 1
    pos_scored: list[tuple[float, Any]] = []
    neg_scored: list[tuple[float, Any]] = []
    for r in rows:
        if str(_row_get(r, "task_id") or "") == tid:
            continue
        rclasses = {c.strip().lower() for c in str(_row_get(r, "vuln_classes") or "").split(",") if c.strip()}
        body = str(_row_get(r, "body") or "")
        blob = f"{body} {_row_get(r, 'vuln_classes') or ''}".lower()
        overlap = len(classes & rclasses)
        term_hits = sum(1 for t in terms if t and t in blob)
        if overlap <= 0 and term_hits <= 0:
            continue
        shared = list(classes & rclasses) or list(rclasses)
        rate = max((_rate(stats, c)[0] for c in shared), default=0.5)
        base = overlap * 6.0 + min(8, term_hits) * 0.4
        oc = str(_row_get(r, "outcome") or "")
        if oc == "positive":
            pos_scored.append((base + rate * 2.5, r))
        else:
            neg_scored.append((base + (1.0 - rate) * 1.5, r))
    if not pos_scored and not neg_scored:
        return ""
    pos_scored.sort(key=lambda x: (-x[0], int(_row_get(x[1], "id") or 0)))
    neg_scored.sort(key=lambda x: (-x[0], int(_row_get(x[1], "id") or 0)))
    limit = max(1, int(limit or 3))
    lines = ["## 策略记忆（结果加权在线召回；只读；历史打法不是当前事实）"]
    shown_pos = pos_scored[: max(1, limit - (1 if neg_scored else 0))]
    if shown_pos:
        lines.append("### 推荐（按同类任务历史成功率排序）")
        for _s, r in shown_pos:
            rclasses = [c.strip() for c in str(_row_get(r, "vuln_classes") or "").split(",") if c.strip()]
            cls = max(rclasses, key=lambda c: _rate(stats, c.lower())[0]) if rclasses else "general"
            rate, pos, neg = _rate(stats, cls.lower())
            lines.append(
                f"- [{cls} 成功率 {pos}/{pos + neg}] "
                f"{_excerpt('positive', str(_row_get(r, 'body') or ''), rclasses, stats)}")
    shown_neg = neg_scored[: max(1, limit - min(len(shown_pos), limit - 1)) if neg_scored else 0]
    if shown_neg:
        lines.append("### 避免（失败/否定样本；不要重复同族）")
        for _s, r in shown_neg:
            rclasses = [c.strip() for c in str(_row_get(r, "vuln_classes") or "").split(",") if c.strip()]
            cls = max(rclasses, key=lambda c: _rate(stats, c.lower())[0]) if rclasses else "general"
            rate, pos, neg = _rate(stats, cls.lower())
            lines.append(
                f"- [{cls} 历史成功 {pos}/{pos + neg}] "
                f"{_excerpt('negative', str(_row_get(r, 'body') or ''), rclasses, stats)}")
    lines.append("以上是历史结果加权的路线/反例；成功率是历史样本的 Laplace 估计，不是当前任务证据；"
                 "当前结论仍须重新验证并写回 finding。")
    return "\n".join(lines)[: max(120, int(max_chars or 650))]


async def _render_legacy(store: Any, tid: str, classes: set[str], terms: set[str],
                         *, limit: int, max_chars: int) -> str:
    rows: list[Any] = []
    with contextlib.suppress(Exception):
        rows = list(await store._fetchall(
            "SELECT id, title, body, tags, task_id FROM knowledge"
            " WHERE kind='strategy' AND COALESCE(status,'active')='active'"
            " ORDER BY id DESC LIMIT 120") or [])
    scored: list[tuple[float, Any]] = []
    for r in rows:
        if str(_row_get(r, "task_id") or "") == tid:
            continue
        body = str(_row_get(r, "body") or "")
        title = str(_row_get(r, "title") or "")
        tags = _row_get(r, "tags")
        tag_text = tags if isinstance(tags, str) else json.dumps(tags or [], ensure_ascii=False)
        blob = f"{title}\n{body}\n{tag_text}"
        overlap = len(classes & set(_classify_text(blob)))
        term_hits = sum(1 for t in terms if t and t in blob.lower())
        score = overlap * 5.0 + min(8, term_hits) * 0.4
        if score > 0:
            scored.append((score, r))
    if not scored:
        return ""
    scored.sort(key=lambda x: (-x[0], int(_row_get(x[1], "id") or 0)))
    lines = ["## 策略记忆（只读；来自其他已证明任务的通用打法，不是当前事实）"]
    for _score, r in scored[: max(1, int(limit))]:
        title = " ".join(str(_row_get(r, "title") or "").split())[:100]
        body = " ".join(str(_row_get(r, "body") or "").split())
        routes = re.findall(r"- ([a-z_]+)：([^。]{10,220})", body)
        excerpt = "；".join(f"{c}: {rt[:100]}" for c, rt in routes[:3]) if routes else body[:240]
        lines.append(f"- {title}：{excerpt}")
    lines.append("仅作路线参考；任何结论/证据必须在当前任务重新验证并写回。")
    return "\n".join(lines)[: max(120, int(max_chars or 650))]


async def render_advice(store: Any, task_id: str, *, limit: int = 3,
                        max_chars: int = 650) -> str:
    """Outcome-weighted online recall of positive + negative strategy memories."""
    tid = str(task_id or "").strip()
    if not tid:
        return ""
    task = {}
    with contextlib.suppress(Exception):
        task = await store.get_task(tid) or {}
    if _is_bench_task(task):
        return ""
    findings: list[Any] = []
    with contextlib.suppress(Exception):
        findings = list(await store._fetchall(
            "SELECT title, vulnclass, root_cause, parameter, evidence FROM findings"
            " WHERE task_id=? AND COALESCE(status,'')<>'merged' ORDER BY id DESC LIMIT 20",
            (tid,)) or [])
    classes, all_text = _task_signals(task, findings)
    terms = _tokens(all_text)
    out = await _render_structured(store, tid, classes, terms, limit=limit, max_chars=max_chars)
    if not out:
        out = await _render_legacy(store, tid, classes, terms, limit=limit, max_chars=max_chars)
    return out


__all__ = ["record_task_strategy", "render_advice", "KNOWN_CLASSES", "ROUTE_BY_CLASS",
           "AVOID_BY_CLASS", "ensure_tables", "STRATEGY_TABLE"]
