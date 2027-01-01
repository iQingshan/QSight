"""策略记忆：把已证明任务的成功轨迹蒸馏成可检索的通用打法。

和普通 RAG 经验条目的区别：

* 只从 ``verified + proof_level>=3 + evidence_quotes`` 的任务生成，避免把未验证
  猜测沉淀成“打法”；
* 记录的是**漏洞类 × 成功动作序列 × 通用利用路线**，不把目标专属 payload/秘密
  当知识四处传播；
* 由 planner 的自主决策简报检索注入（``render_advice``），只作为路线参考，
  必须说明“历史结论不是当前任务证据”。

落库仍走统一 ``Store.add_knowledge``（受 memory governance 约束）；benchmark/eval
任务不写入、不召回，遵守闭卷原则。
"""

from __future__ import annotations

import contextlib
import json
import re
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
KNOWN_CLASSES = tuple(c for c, _ in CLASS_PATTERNS if c != "general")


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


async def record_task_strategy(store: Any, task_id: str) -> dict[str, Any]:
    """Distill one task's verified outcome into a reusable strategy memory."""
    tid = str(task_id or "").strip()
    if not tid:
        return {"recorded": False, "reason": "no_task"}
    try:
        task = await store.get_task(tid)
    except Exception:
        return {"recorded": False, "reason": "task_not_found"}
    if _is_bench_task(task):
        return {"recorded": False, "reason": "bench_closed_book"}
    with contextlib.suppress(Exception):
        dup = await store._fetchone(
            "SELECT id FROM knowledge WHERE task_id=? AND kind='strategy' LIMIT 1", (tid,))
        if dup is not None:
            return {"recorded": False, "reason": "exists", "knowledge_id": int(dup["id"] or 0)}
    rows: list[Any] = []
    with contextlib.suppress(Exception):
        rows = list(await store._fetchall(
            "SELECT id, title, severity, vulnclass, root_cause, parameter, verify_state,"
            " proof_level, evidence_quotes FROM findings WHERE task_id=?"
            " AND COALESCE(status,'')<>'merged' AND COALESCE(verify_state,'')='verified'"
            " AND COALESCE(proof_level,0)>=3 AND TRIM(COALESCE(evidence_quotes,''))<>''"
            " ORDER BY id DESC LIMIT 20", (tid,)) or [])
    if not rows:
        return {"recorded": False, "reason": "no_verified_proof"}
    classes, _all_text = _task_signals(task, rows)
    ordered = [c for c in KNOWN_CLASSES if c in classes] or ["general"]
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
    body = "\n".join(lines)[:5000]
    title = f"策略记忆：{', '.join(ordered)}（{len(rows)} verified+proof）"
    try:
        kid = int(await store.add_knowledge(
            title=title, body=body, kind="strategy",
            tags=["strategy", "strategy-memory", *ordered, "autopsy"], task_id=tid) or 0)
    except Exception as exc:  # noqa: BLE001
        return {"recorded": False, "reason": f"{type(exc).__name__}: {exc}"[:160]}
    if not kid:
        return {"recorded": False, "reason": "governance_blocked"}
    with contextlib.suppress(Exception):
        await store.add_activity(
            tid, 0, 0, "system", "策略记忆入库",
            f"knowledge#{kid}：{', '.join(ordered)}；{len(eps)} 条成功动作链；"
            "只记录通用路线与证据边界，不含目标秘密", kind="system")
    return {"recorded": True, "knowledge_id": kid, "classes": ordered,
            "episodes": len(eps), "verified": len(rows)}


def _tokens(text: str) -> set[str]:
    raw = str(text or "").lower()
    out = {t for t in re.findall(r"[a-z0-9_]{3,}", raw)}
    for seq in re.findall(r"[\u4e00-\u9fff]{2,}", raw):
        out.update(seq[i:i + 2] for i in range(len(seq) - 1))
    return out


async def render_advice(store: Any, task_id: str, *, limit: int = 3,
                        max_chars: int = 650) -> str:
    """Return compact, class/keyword-relevant strategy memories for planner."""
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
        # Prefer the reusable route lines; keep the block compact.
        routes = re.findall(r"- ([a-z_]+)：([^。]{10,220})", body)
        if routes:
            excerpt = "；".join(f"{c}: {route[:100]}" for c, route in routes[:3])
        else:
            excerpt = body[:240]
        lines.append(f"- {title}：{excerpt}")
    lines.append("仅作路线参考；任何结论/证据必须在当前任务重新验证并写回。")
    return "\n".join(lines)[: max(120, int(max_chars or 650))]


__all__ = ["record_task_strategy", "render_advice", "KNOWN_CLASSES", "ROUTE_BY_CLASS"]
