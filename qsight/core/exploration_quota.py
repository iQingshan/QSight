"""Fair exploration quota: one finding/root cause must not fill all intent slots.

Previous auto-derive created one "利用 #finding" intent per critical/high
finding.  A single root cause (SQLi variants, reset variants) could produce
6+ intents, occupy `max_open_intents` and starve unseen surfaces.  This gate:
  * dedupes active derived intents by root cause (endpoint + vuln classes);
  * caps auto-derived intents to half of the open-intent budget;
  * leaves the other half for recon / new surfaces / Campaign V2 batches.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
from typing import Any
from urllib.parse import urlsplit

from qsight.core.finding_merge import _classes


def primary_class(text: str) -> str:
    cs = _classes(text)
    for p in ("rce", "upload", "ssrf", "reset", "sqli", "info"):
        if p in cs:
            return p
    return ""


def root_key(endpoint: str, title: str = "", root_cause: str = "",
             vulnclass: str = "") -> str:
    raw = str(endpoint or "").strip().lower()
    path = raw
    with contextlib.suppress(Exception):
        if "://" in raw:
            path = urlsplit(raw).path.lower()
    path = path.split("?", 1)[0].rstrip("/") or "/"
    # One primary class prevents one finding that mentions SQLi in evidence
    # text from being counted as a separate root from its upload/RCE duplicate.
    return path + "|" + (primary_class(" ".join((title, root_cause, vulnclass))) or "other")


async def _finding(store: Any, task_id: str, fid: int) -> dict[str, Any]:
    with contextlib.suppress(Exception):
        row = await store._fetchone(
            "SELECT id,status,endpoint,title,root_cause,vulnclass FROM findings "
            "WHERE id=? AND task_id=?", (int(fid), task_id))
        if row:
            return dict(row)
    return {}


async def active_split(store: Any, task_id: str) -> dict[str, Any]:
    rows = await store._fetchall(
        "SELECT id,state,payload,summary FROM exploration_nodes WHERE task_id=? "
        "AND kind='intent' AND state IN ('open','running','paused')", (task_id,)) or []
    by_root: dict[str, list[int]] = {}
    derived_total = 0
    other_total = 0
    for r in rows:
        try:
            p = json.loads(r["payload"] or "{}")
        except Exception:
            p = {}
        fid = int(p.get("derived_from_finding") or 0)
        if fid:
            f = await _finding(store, task_id, fid)
            rk = root_key(str(f.get("endpoint") or ""), str(f.get("title") or ""),
                          str(f.get("root_cause") or ""), str(f.get("vulnclass") or ""))
            by_root.setdefault(rk, []).append(int(r["id"]))
            derived_total += 1
        else:
            other_total += 1
    return {"by_root": by_root, "derived": derived_total, "other": other_total,
            "total": len(rows)}


async def can_derive(store: Any, task_id: str, finding_id: int,
                     *, max_per_root: int = 1) -> tuple[bool, str]:
    f = await _finding(store, task_id, finding_id)
    if not f or str(f.get("status") or "") == "merged":
        return False, "finding merged/missing"
    cap = max(2, int(os.environ.get("QS_MAX_OPEN_INTENTS", "12") or 12))
    derived_cap = max(1, cap // 2)
    sp = await active_split(store, task_id)
    rk = root_key(str(f.get("endpoint") or ""), str(f.get("title") or ""),
                  str(f.get("root_cause") or ""), str(f.get("vulnclass") or ""))
    same = sp["by_root"].get(rk) or []
    if len(same) >= max_per_root:
        return False, f"root {rk} already has active intent(s) {same[:3]}"
    if sp["derived"] >= derived_cap:
        return False, f"derived quota {sp['derived']}/{derived_cap} reached; reserve for new surfaces"
    return True, ""


async def enforce_cap(store: Any, task_id: str) -> dict[str, Any]:
    """Single Campaign Loop total cap: pause low-value open intents when over
    budget, preferring derived intents that exceed per-root fairness. Running
    work is never preempted. Paused-by-quota intents revive when slots free."""
    cap = max(2, int(os.environ.get("QS_MAX_OPEN_INTENTS", "12") or 12))
    rows = list(await store._fetchall(
        "SELECT id,state,payload,summary FROM exploration_nodes WHERE task_id=? "
        "AND kind='intent' AND state IN ('open','running') ORDER BY "
        "CASE state WHEN 'running' THEN 0 ELSE 1 END, id ASC", (task_id,)) or [])
    paused: list[int] = []
    revived: list[int] = []
    if len(rows) > cap:
        active = [dict(r) for r in rows]
        # Prefer pausing an open derived intent whose root already has a
        # running/earlier active intent; never touch running.
        def _fid(r: dict[str, Any]) -> int:
            with contextlib.suppress(Exception):
                return int(json.loads(r.get("payload") or "{}").get("derived_from_finding") or 0)
            return 0
        open_rows = [r for r in active if str(r.get("state") or "") == "open"]
        open_rows.sort(key=lambda r: (0 if _fid(r) else 1, int(r["id"] or 0)), reverse=False)
        for r in open_rows[: max(0, len(rows) - cap)]:
            with contextlib.suppress(Exception):
                p = json.loads(r["payload"] or "{}")
                p["paused_by"] = "root_quota"
                await store.update_node(int(r["id"]), state="paused", payload=p)
                paused.append(int(r["id"]))
    elif len(rows) < cap:
        slots = cap - len(rows)
        prows = list(await store._fetchall(
            "SELECT id,payload FROM exploration_nodes WHERE task_id=? AND kind='intent' "
            "AND state='paused' ORDER BY id ASC", (task_id,)) or [])
        for r in prows:
            if slots <= 0:
                break
            with contextlib.suppress(Exception):
                p = json.loads(r["payload"] or "{}")
                if str(p.get("paused_by") or "") != "root_quota":
                    continue
                p.pop("paused_by", None)
                await store.update_node(int(r["id"]), state="open", payload=p)
                revived.append(int(r["id"]))
                slots -= 1
    if paused or revived:
        with contextlib.suppress(Exception):
            await store.add_activity(
                task_id, 0, 0, "system", "探索配额",
                f"活跃上限 {cap}：暂停低优 open {len(paused)} 条，恢复 {len(revived)} 条；"
                "running 不抢占；为侦察/新入口保留名额。", kind="system")
    # Root fairness for planner / gap intents too: if a summary explicitly
    # references a finding (利用 #N / 证明 finding #N), keep at most one active
    # intent per root cause. Running work is preserved; only open duplicates
    # are paused (they revive when slots free).
    with contextlib.suppress(Exception):
        active_rows = list(await store._fetchall(
            "SELECT id,state,payload,summary FROM exploration_nodes WHERE task_id=? "
            "AND kind='intent' AND state IN ('open','running') ORDER BY "
            "CASE state WHEN 'running' THEN 0 ELSE 1 END, id ASC", (task_id,)) or [])
        groups: dict[str, list[dict[str, Any]]] = {}
        for r in active_rows:
            d = dict(r)
            fid = 0
            with contextlib.suppress(Exception):
                p = json.loads(d.get("payload") or "{}")
                fid = int(p.get("derived_from_finding") or 0)
            if not fid:
                m = re.search(r"(?:利用|证明)\s*(?:finding\s*)?#(\d+)", str(d.get("summary") or ""))
                fid = int(m.group(1)) if m else 0
            if not fid:
                continue
            f = await _finding(store, task_id, fid)
            if not f or str(f.get("status") or "") == "merged":
                continue
            rk = root_key(str(f.get("endpoint") or ""), str(f.get("title") or ""),
                          str(f.get("root_cause") or ""), str(f.get("vulnclass") or ""))
            groups.setdefault(rk, []).append(d)
        for rk, members in groups.items():
            if len(members) <= 1:
                continue
            for d in members[1:]:
                if str(d.get("state") or "") != "open":
                    continue
                with contextlib.suppress(Exception):
                    p = json.loads(d.get("payload") or "{}")
                    p["paused_by"] = "root_quota"
                    await store.update_node(int(d["id"]), state="paused", payload=p)
                    paused.append(int(d["id"]))
        if paused:
            with contextlib.suppress(Exception):
                await store.add_activity(
                    task_id, 0, 0, "system", "根因公平配额",
                    f"同根因只保留 1 条 active；暂停多余 open {len(paused)} 条", kind="system")
        # Secondary fairness for non-derived/planner intents that don't name
        # a finding: cap by primary attack class (max 2 active per class).
        # Running work is never preempted; only extra open duplicates pause.
        with contextlib.suppress(Exception):
            _class_groups: dict[str, list[dict[str, Any]]] = {}
            for d in active_rows:
                ca = _classes(str(d.get("summary") or ""))
                for c in ("rce", "upload", "ssrf", "reset", "sqli", "info"):
                    if c in ca:
                        _class_groups.setdefault(c, []).append(d)
                        break
            for c, members in _class_groups.items():
                if len(members) <= 2:
                    continue
                for d in members[2:]:
                    if str(d.get("state") or "") != "open":
                        continue
                    with contextlib.suppress(Exception):
                        p = json.loads(d.get("payload") or "{}")
                        p["paused_by"] = "class_quota"
                        await store.update_node(int(d["id"]), state="paused", payload=p)
                        paused.append(int(d["id"]))
            if paused:
                with contextlib.suppress(Exception):
                    await store.add_activity(
                        task_id, 0, 0, "system", "类别公平配额",
                        f"同一攻击类别最多 2 条 active；暂停多余 open {len(paused)} 条", kind="system")
    return {"cap": cap, "paused": paused, "revived": revived, "active": len(rows)}


async def prune_stale_chains(store: Any, task_id: str) -> int:
    """Generic negative-evidence → intent hygiene.

    When a recorded fact explicitly closes a chain (login after reset failed;
    diag.php is a fixed command map, not arbitrary file read), expire the
    still-open/paused intents that repeat that same chain.  Running work is
    left untouched; no new subsystem, uses the existing fact/intent tables.
    """
    import contextlib as _cl
    facts = []
    with _cl.suppress(Exception):
        facts = [dict(r) for r in await store._fetchall(
            "SELECT summary,detail FROM exploration_nodes WHERE task_id=? AND kind='fact' "
            "ORDER BY id DESC LIMIT 200", (task_id,)) or []]
    blob = "\n".join(str(f.get("summary") or "") + " " + str(f.get("detail") or "")
                     for f in facts)
    _neg = re.compile(r"失败|不一致|无法|未建立|0\s*行|已证否|已封闭|方向封闭|不成立|无差异", re.I)
    rules: list[tuple[str, re.Pattern[str]]] = []
    # reset -> login/session chain was explicitly disproven
    if (_neg.search(blob)
            and re.search(r"password_reset|重置", blob, re.I)
            and re.search(r"login|登录|会话|session", blob, re.I)):
        rules.append(("reset-login", re.compile(
            r"(?=.*(?:password_reset|重置))(?=.*(?:login|登录|会话|session|账号接管))", re.I)))
    # fixed-command RCE is not arbitrary file read
    if (_neg.search(blob) and re.search(r"diag\.php", blob, re.I)
            and re.search(r"固定|白名单|无法任意|装饰|命令映射", blob, re.I)):
        rules.append(("diag-fixed-rce", re.compile(
            r"diag\.php.*(?:file_read|任意文件读|读\s*/|cat\s+/|config|login\.php|源码)", re.I)))
    if not rules:
        return 0
    rows = await store._fetchall(
        "SELECT id,state,summary,payload FROM exploration_nodes WHERE task_id=? "
        "AND kind='intent' AND state IN ('open','paused')", (task_id,)) or []
    n = 0
    for r in rows:
        text = str(r["summary"] or "")
        hit = next((name for name, rx in rules if rx.search(text)), "")
        if not hit:
            continue
        with _cl.suppress(Exception):
            p = json.loads(r["payload"] or "{}")
            p["expired_reason"] = f"negative-evidence chain closed: {hit}"
            await store.update_node(int(r["id"]), state="expired", payload=p)
            n += 1
    if n:
        with _cl.suppress(Exception):
            await store.add_activity(
                task_id, 0, 0, "system", "无效链清理",
                f"负向事实已关闭 reset-login / fixed-RCE 链，过期 {n} 条重复 open/paused 意图",
                kind="system")
    return n


__all__ = ["primary_class", "root_key", "active_split", "can_derive", "enforce_cap",
           "prune_stale_chains"]
