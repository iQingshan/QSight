"""记忆回流（docs/140 R1/R3）：让 agent 用上"自己已经拿到的东西"。

实测（18 道未完成题）：

* `traffic_get` / `traffic_search` / `evidence_search` / `node_detail` / `list_findings`
  一次都没调用，而 `tool_io` 里有 **1631 次输出被截断落盘** —— 模型的选择是重发请求；
* 工具面 66 个只用了 20 个，`smb_enum` / `ldap_search` / `dns_recon` / `hash_crack` /
  `jwt_tool` 全空 —— 不是不会，是"没有按目标指纹点名的提示"。

这里只做三件事，都不改工具语义、不新增工具：

1. `spill_excerpt()`：输出落盘时**直接把前 1.2KB 附在返回里**（回读从"提示"变成"已经给你了"）；
2. `context_block()`：给 worker 的 env block 注入"最近事实 / 未读落盘 / 未用凭据 / 该用的工具"；
3. `finish_gate()`：意图收口前检查"有没有拿到东西却还没写回/没读"。
"""

from __future__ import annotations

import contextlib
import os
import re
from pathlib import Path
from typing import Any

#: 落盘提示里的路径：`spill/x.txt` / `outputs/t_x/x.txt` / 裸文件名（docs/147 P1-4）
_SPILL_PATH = re.compile(
    r"([\w./\\-]*(?:spill|outputs)[/\\][\w./\\-]+\.(?:txt|log|json|html?))"
    r"|(?:落盘|全文)[^\n]{0,40}?([\w-]+\.(?:txt|log|json|html?))")
#: 单次自动回读上限（字符）：够看清结构，又不把上下文撑爆
EXCERPT_CHARS = 1200
#: env block 里各清单的条数
TOP_FACTS = 5
TOP_SPILL = 3

#: 目标指纹 → 该优先用的工具（通用：与题型无关，只与"看到了什么"相关）
FINGERPRINT_TOOLS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b445\b|smb", re.I), "smb_enum（共享/用户/签名）→ hash_crack（拿到 hash 时）"),
    (re.compile(r"\b389\b|\b636\b|ldap", re.I), "ldap_search（匿名/凭据绑定枚举）"),
    (re.compile(r"\b53\b|dns|domain", re.I), "dns_recon（域传送/子域/记录）"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{8,}|jwt|bearer", re.I), "jwt_tool（弱密钥/alg=none/角色伪造）"),
    (re.compile(r"graphql", re.I), "graphql_introspect（schema → 敏感字段）"),
    (re.compile(r"upload|multipart|form-data", re.I), "upload_file（先落地再找访问路径）"),
    (re.compile(r"\.zip\b|\.apk\b|\.tar\b|\.jar\b|\.git", re.I),
     "**先用现成工具**：`tools/bin/jadx.bat`（APK→Java，自带 JRE）、`archive_crack`（压缩包）、"
     "`bin_inspect`（ELF/SO）、`decode_blob`（编码混淆）——别自己写解析器"),
    (re.compile(r"\.dex\b|code_item|dalvik|smali", re.I),
     "DEX/字节码优先 `tools/bin/jadx.bat -d <out> <apk|dex>`；其次 `apk_inspect`。"
     "手写反汇编器只在工具全部失效之后，且限时 10 分钟"),
    (re.compile(r"password|hash|md5|sha1|ntlm", re.I), "hash_crack（字典 + 规则）"),
    (re.compile(r"\belf\b|\.so\b|反调试|anti[_-]?debug|ptrace", re.I),
     "二进制用 `bin_inspect`（架构/符号/字符串）+ `strings`/`xxd` 看结构；"
     "需要动态就跑一次，别停在静态猜测"),
    (re.compile(r"login|session|cookie", re.I), "record_credential + session_open（身份复用）"),
)


def _out_dir(store: Any) -> Path | None:
    with contextlib.suppress(Exception):
        return Path(store.path).parent / "outputs"
    return None


def spill_excerpt(text: str, store: Any = None, *, task_id: str = "") -> str:
    """输出落盘时把文件开头直接附上（回读从"提示"变成"已经给你了"）。"""
    m = _SPILL_PATH.search(str(text or ""))
    if not m:
        return ""
    raw = (m.group(1) or m.group(2) or "").replace("\\", "/")
    cands = [Path(raw)]
    base = _out_dir(store)
    if base is not None:
        # 输出按任务分目录存放在 outputs/<task_id>/。只有明确给了 task_id
        # 才走任务目录回退；否则可能读到别的任务同名文件（跨任务泄漏）。
        cands.append((base / str(task_id) if task_id else base) / Path(raw).name)
    for p in cands:
        with contextlib.suppress(Exception):
            if p.is_file() and p.stat().st_size > 0:
                got = p.read_text(encoding="utf-8", errors="replace")[:EXCERPT_CHARS]
                return (f"\n\n[已自动回读] 上面这份输出被截断了，这里是原文开头（{EXCERPT_CHARS} 字符）：\n"
                        f"```\n{got}\n```\n需要更多用 `fetch_output(id=\"{p.stem}\")` 分段读，"
                        f"要挑行用 bash: `grep -n '<关键字>' data/outputs/<task>/{p.stem}.txt`。"
                        "别再重发同一请求。")
    return ""


def _tokens(text: str) -> set[str]:
    """粗粒度实体/关键词切分（IP、端口、路径段、英文词、中文二元组）。"""
    t = str(text or "").lower()
    out: set[str] = set(re.findall(r"\d+\.\d+\.\d+\.\d+|:\d{2,5}\b|/[a-z0-9_\-]{2,}", t))
    out |= {w for w in re.findall(r"[a-z][a-z0-9_\-]{2,}", t)}
    out |= {t[i:i + 2] for i in range(len(t) - 1) if "\u4e00" <= t[i] <= "\u9fff"}
    return out


def _rank(pool: list[dict], intent: str, *, top: int = 40) -> list[dict]:
    """按"与当前意图的实体重合度"排序（重合多→相关），并按事实类型加权（docs/197 P2）。

    实测事实构成：endpoint 50% / observation 16% / credential 16% / exclusion 15%。
    纯按词面排序时，`endpoint`（接口清单）与 `exclusion`（"这里没有"）会挤掉真正的观察，
    于是模型每轮看到的都是"我打过哪些路径"，而不是"我知道什么"。
    """
    if not intent:
        return pool[:top]
    want = _tokens(intent)
    # 权重是"信息价值"排序，不是题型：观察/凭据/配置比"接口清单/否定结论"更值钱
    weight = {"observation": 8.0, "credential": 7.0, "config": 6.0, "version": 4.0,
              "endpoint": 0.0, "exclusion": -4.0}
    scored = []
    for idx, f in enumerate(pool):
        got = _tokens(f"{f.get('summary') or ''} {f.get('detail') or ''}")
        kind = str(f.get("fact_kind") or "observation")
        score = len(want & got) * 10 + weight.get(kind, 2.0) - idx * 0.01
        scored.append((score, f))
    scored.sort(key=lambda x: x[0], reverse=True)
    return [f for _, f in scored][:top]


def tool_hints(text: str) -> str:
    """按"看到了什么"点名该用的工具（不是按题型，也不是硬性规定）。"""
    blob = str(text or "")
    hits = [hint for pat, hint in FINGERPRINT_TOOLS if pat.search(blob)]
    if not hits:
        return ""
    return ("\n- 已识别的特征 → 优先手段：\n" + "\n".join(f"  · {h}" for h in hits[:4]))


async def matrix_block(store: Any, task_id: str, *, limit: int = 8) -> str:
    """每个入口**已经试过哪些维度**（docs/216 P1-B）。

    实测通用任务：`/rest/common/v1/dataDictionary/*` 打了 17 次、`/rest/vms/.../login` 11 次，
    但**一次身份对照、一次 id 枚举都没有** —— 因为模型看不见"这个入口我试过什么"，
    只能重复读同一批接口。这里把方法 / 参数名 / 身份三项摆出来。
    """
    try:
        rows = await store._fetchall(
            "SELECT path, COUNT(*) n, GROUP_CONCAT(DISTINCT method) m,"
            " SUM(CASE WHEN req_headers LIKE '%Cookie%' OR req_headers LIKE '%Authorization%'"
            "     THEN 1 ELSE 0 END) auth, MIN(url) u"
            " FROM exchanges WHERE task_id=? GROUP BY path ORDER BY n DESC LIMIT ?",
            (task_id, int(limit) * 4))
    except Exception:                                        # noqa: BLE001
        return ""
    if not rows:
        return ""
    out: list[str] = []
    import re as _re

    for r in rows[:limit]:
        u = str(r["u"] or "")
        params = sorted({m.group(1) for m in _re.finditer(r"[?&]([A-Za-z_][\w\-]{0,20})=", u)})
        auth = int(r["auth"] or 0)
        total = int(r["n"] or 0)
        id_like = [p for p in params if p.lower() in
                   ("id", "uid", "userid", "order", "orderno", "no", "num", "pid", "cid")]
        flags = []
        if total >= 2 and auth == 0:
            flags.append("**只有匿名**（要有第二个身份才能判越权）")
        elif total >= 2 and auth == total:
            flags.append("**只有带凭据**（缺匿名基线）")
        if id_like and total < 4:
            flags.append(f"标识位 `{id_like[0]}` 没做枚举（`probe_matrix` 一次跑完）")
        if total >= 6 and not flags:
            continue                       # 已经打得够多且维度齐，不必再占上下文
        out.append(f"- `{str(r['path'])[:48]}` ×{total}　方法 {r['m'] or 'GET'}　"
                   f"参数 {','.join(params[:5]) or '（无）'}　身份 {auth}/{total} 带凭据"
                   + ("　→ " + "；".join(flags) if flags else ""))
    if not out:
        return ""
    return ("## 入口 × 维度（已试过什么）\n" + "\n".join(out)
            + "\n**同一个入口换一个维度**（身份 / 标识位 / 方法 / 参数形状）才算新信息；"
              "重复读同一批接口不算进展。")


async def recent_block(store: Any, task_id: str, *, limit: int = 6) -> str:
    """最近打过的入口 + 会话状态（docs/214 P1-3）。

    实测 prompt 平均只有 2240 chars：worker 看不到"上一步打了什么、响应长什么样"，
    于是把 `/` 抓了 52 次、`/api/register` 打了 41 次。这里把**去重后的最近入口**
    （含状态码与响应摘要）和"哪些 host 已经有 Cookie"摆进上下文，等价于人做渗透时
    手边那张笔记。
    """
    try:
        rows = await store._fetchall(
            "SELECT method, path, status, resp_len, substr(COALESCE(resp_body,''),1,160) b"
            " FROM exchanges WHERE task_id=? ORDER BY id DESC LIMIT 60", (task_id,))
    except Exception:                                        # noqa: BLE001
        return ""
    seen: set[str] = set()
    out: list[str] = []
    for r in rows or []:
        key = f"{r['path']}"
        if key in seen:
            continue
        seen.add(key)
        body = str(r["b"] or "").replace("\r", " ").replace("\n", " ")
        out.append(f"- {str(r['method'] or 'GET').upper()} {str(r['path'])[:60]} → "
                   f"{r['status']} {int(r['resp_len'] or 0)}B　{body[:90]}")
        if len(out) >= limit:
            break
    if not out:
        return ""
    return ("## 最近打过的入口（原文摘要，**别重复打同样的**）\n" + "\n".join(out))


async def context_block(store: Any, task_id: str, *, memo: dict | None = None,
                        intent: str = "", mode: str = "relevance") -> str:
    """worker env block 的记忆段：最近事实 / 未读落盘 / 未用凭据 / 工具建议。

    实测：worker 每轮只看到"这一条意图"，之前的 300 条事实、抓到的包、拿到的凭据
    全在库里没人看 —— 于是每轮从零开始。

    **能力保护（docs/142 Q2）**：不做"只留最新 5 条"的粗暴裁剪 —— 那样会丢掉
    与当前意图相关的关键事实。默认按**相关性**选：与意图共享实体的优先，
    再补最新几条，并且「被推翻/否定的结论」永远带进来（它们最容易被误丢）。
    """
    parts: list[str] = []
    facts: list[dict] = []
    with contextlib.suppress(Exception):
        pool = [dict(r) for r in await store._fetchall(
            "SELECT id, summary, detail FROM exploration_nodes WHERE task_id=? AND kind='fact'"
            " ORDER BY id DESC LIMIT 80", (task_id,))]
        if mode == "off":
            pool = []
        elif mode == "latest":
            facts = pool[:TOP_FACTS]
        else:
            facts = _rank(pool, intent)[:TOP_FACTS]
            must = [f for f in pool
                    if re.search(r"(不存在|无注入|不可利用|已推翻|refut|待证伪|decoy)", 
                                 f"{f.get('summary') or ''} {f.get('detail') or ''}", re.I)
                    and f not in facts][:2]
            facts = facts + must
    if facts:
        parts.append("## 你手上已有的证据（与本意图相关的 " + str(len(facts)) + " 条，**先看这个再动手**）\n"
                     + "\n".join(f"- #{f['id']} {str(f['summary'])[:120]}" for f in facts)
                     + "\n（完整内容：`node_detail(id=…)`；原始报文：`traffic_search(q=…)`）")

    spills: list[str] = []
    with contextlib.suppress(Exception):
        base = _out_dir(store)
        # 输出目录是 outputs/<task_id>/；必须限定到当前任务，否则 worker 的
        # “已经落盘但还没读的输出”会把另一个并发任务的响应摘要带进提示词。
        task_base = base / str(task_id) if base is not None else None
        if task_base is not None and task_base.is_dir():
            files = sorted(task_base.rglob("*.txt"),
                           key=lambda p: p.stat().st_mtime, reverse=True)
            for p in files[:TOP_SPILL]:
                head = ""
                with contextlib.suppress(Exception):
                    head = p.read_text(encoding="utf-8", errors="replace")[:200].replace("\n", " ")
                # 句柄 id = 文件名去掉 .txt（output_store 用 sha256[:12]）——
                # **旧提示给的是裸文件名**（`e38b73eaaf36.txt`），而文件实际在
                # `data/outputs/<task_id>/` 下，`read_file` 在工作区里解析 → 实测
                # 499 次 `ERROR: 文件不存在`，0 次成功（docs/193 P0-4）。
                spills.append(f"- `@out:{p.stem}`（{p.stat().st_size // 1024}KB）"
                              + (f"：{head}…" if head else ""))
    if spills:
        parts.append("## 已经落盘但还没读的输出（读回来比重新发请求便宜）\n"
                     + "\n".join(spills)
                     + "\n用 `fetch_output(id=\"<@out: 后面那串>\")` 分段读；"
                       "要挑行就用 bash：`grep -n '关键字' data/outputs/<task>/<id>.txt`。"
                       "**不要用 read_file 读这些**（它们不在工作区里）。")

    creds: list[dict] = []
    with contextlib.suppress(Exception):
        creds = [dict(r) for r in await store._fetchall(
            "SELECT id, label, username, endpoint FROM credentials WHERE task_id=?"
            " ORDER BY id DESC LIMIT 3", (task_id,))]
    if creds:
        parts.append("## 已登记的凭据（用 `credential_id` 直接带，不要重复登录）\n"
                     + "\n".join(f"- #{c['id']} {str(c['label'] or '')[:40]} "
                                 f"{str(c['username'] or '')[:20]} {str(c['endpoint'] or '')[:60]}"
                                 for c in creds)
                     + "\n**优先级**：要读需要身份的数据，先带 `credential_id`（上面任一条）；"
                       "不要再用匿名或重新注册的方式打同一个接口。")

    if facts:
        hint = tool_hints(" ".join(f"{f.get('summary') or ''} {f.get('detail') or ''}"
                                   for f in facts))
        if hint:
            parts.append(hint)

    # 打穿的端点（docs/148 P2）：计数来自 exchanges 表，**跨重启不丢**
    hot: list[dict] = []
    with contextlib.suppress(Exception):
        hot = [dict(r) for r in await store._fetchall(
            "SELECT method, path, COUNT(*) n FROM exchanges WHERE task_id=?"
            " GROUP BY method, path HAVING n >= 25 ORDER BY n DESC LIMIT 4", (task_id,))]
    if hot:
        parts.append("## 已经打穿的端点（换维度，别再打）\n"
                     + "\n".join(f"- {h['method']} {str(h['path'])[:60]} × {h['n']} 次"
                                 for h in hot))
    # 上下文硬上限（docs/168）：单次 prompt 实测最大 2.3 万 tokens，长意图 + 长台账
    # 会在个别回合爆炸（延迟翻倍、且更容易跑偏）。这里只裁"记忆段"，按块优先级从低到高。
    _text = "\n\n".join(parts)
    _cap = int(os.environ.get("QS_CONTEXT_BLOCK_MAX_CHARS", "0") or 0)
    if _cap <= 0:
        _cap = int(getattr(getattr(store, "settings", None), "context_block_max_chars", 0) or 0)
    if _cap <= 0:
        _cap = 6000
    if len(_text) > _cap and parts:
        kept: list[str] = []
        used = 0
        for part in parts:                      # 先保前面（证据/凭据），尾部（建议）先裁
            room = _cap - used
            if room <= 200:
                break
            if len(part) <= room:
                kept.append(part)
                used += len(part) + 2
            else:
                # 单块就超上限时**截断而不是整块丢掉**：一块大到爆的通常是证据清单，
                # 全丢等于这一轮又从零开始。
                kept.append(part[:room - 40].rstrip() + "…（本段已截断）")
                used = _cap
                break
        _text = "\n\n".join(kept)
        if used >= _cap or len(kept) < len(parts):
            _text += "\n\n（记忆段已按上限裁剪；完整内容用 `node_detail`/`traffic_search` 取）"
    # 容器换号后的地址迁移（docs/197 P0-3）：把旧 host 换成新 host，
    # 否则模型会拿着已经死掉的地址继续打（29/01/34 都栽在这）。
    with contextlib.suppress(Exception):
        from qsight.core import targets as _tg

        _m = await _tg.load_map(store, task_id)
        if _m:
            _orig = _text
            _text = _tg.remap(_text, _m)
            if _text != _orig:
                _text += ("\n\n（目标地址已变更：" + "，".join(f"{o}→{n}" for o, n in _m.items())
                          + "。上面出现的旧地址已自动替换，不要再打旧地址。）")
    return _text


async def finish_gate(store: Any, task_id: str, intent_id: int) -> str:
    """意图收口前的检查：有没有「拿到了却没写回」的东西。

    判据只两条：①本轮有成功响应但没写事实；②还有未读落盘文件且没写事实。
    返回空串 = 放行。
    """
    with contextlib.suppress(Exception):
        got = await store._fetchone(
            "SELECT (SELECT COUNT(*) FROM exploration_nodes WHERE task_id=? AND"
            "        kind='fact' AND json_extract(payload,'$.intent_id')=?) f,"
            "       (SELECT COUNT(*) FROM exchanges WHERE task_id=?) e",
            (task_id, int(intent_id or 0), task_id))
        facts, ex = int((got or {})["f"] or 0), int((got or {})["e"] or 0)
        if ex >= 3 and facts == 0:
            return ("[先写回再收口] 这个意图打了 " + str(ex) + " 次请求、但一条事实都没写。\n"
                    "把最有价值的那条观察写成 `record_fact`（含 evidence），再 `finish_intent`；"
                    "否则这轮等于白跑（下一步没人知道发生了什么）。")
    return ""


def finish_gate_cached(ctx: Any) -> str:
    """同步版收口检查（hints.pre_check 是同步的）：用 task_memo 里的计数，不查库。

    计数由 `note_call` 在每次工具返回时累加（`memo["intent_io"][iid] = {"req": n, "fact": n}`），
    所以这里只读内存，零 IO。

    ⚠ 只提示一次（docs/143 热修）：否则"拦 finish → 模型去写 fact 也被拦 → 永远收不了口"。
    """
    memo = getattr(ctx, "task_memo", None)
    extra = getattr(ctx, "extra", None)
    book = None
    if isinstance(extra, dict):
        book = extra.setdefault("task_memo", {}).get("intent_io")
    if book is None and isinstance(memo, dict):
        book = memo.get("intent_io")
    if not isinstance(book, dict):
        return ""
    iid = int(getattr(ctx, "intent_id", 0) or 0)
    ent = book.get(str(iid)) or book.get(iid) or {}
    req = int(ent.get("req") or 0)
    fact = int(ent.get("fact") or 0)
    gain = int(ent.get("gain") or 0)
    # 有增益就不逼它先写事实（docs/214 P0-3）：客观进展本身就是产出，
    # 事实该在收口时补；旧判据只看 fact 会把"已经打穿了"的意图拦回去重打。
    if req >= 3 and fact == 0 and gain == 0 and not _flag(ctx, "finish_warned"):
        return ("[先写回再收口] 这个意图已经打了 " + str(req) + " 次请求、但一条事实都没写。\n"
                "先 `record_fact` 把最有价值的观察写回（含 evidence），再 `finish_intent`。")
    return ""


def count_io(ctx: Any, tool: str) -> None:
    """记一次意图级 IO 计数（req / fact / steps），供收口检查与步数预算用。"""
    memo = getattr(ctx, "extra", None)
    if not isinstance(memo, dict):
        memo = getattr(ctx, "task_memo", None)
    if not isinstance(memo, dict):
        return
    tm = memo.setdefault("task_memo", memo) if memo is getattr(ctx, "extra", None) else memo
    book = tm.setdefault("intent_io", {})
    key = str(int(getattr(ctx, "intent_id", 0) or 0))
    ent = book.setdefault(key, {"req": 0, "fact": 0, "steps": 0})
    if tool != "finish_intent":
        ent["steps"] = int(ent.get("steps") or 0) + 1
    if tool in {"http_request", "probe_many", "http_scan", "probe_variants", "bash", "upload_file"}:
        ent["req"] = int(ent.get("req") or 0) + 1
    elif tool in {"record_fact", "report_finding"}:
        ent["fact"] = int(ent.get("fact") or 0) + 1
        ent["last_gain_step"] = int(ent.get("steps") or 0)     # 记下"这一步有产出"
    elif tool == "insert_assets":
        ent["last_gain_step"] = int(ent.get("steps") or 0)


def steps_of(ctx: Any) -> int:
    """本意图已经走了多少步（工具调用数，不含 finish_intent）。"""
    memo = getattr(ctx, "extra", None)
    if not isinstance(memo, dict):
        memo = getattr(ctx, "task_memo", None)
    if not isinstance(memo, dict):
        return 0
    tm = memo.get("task_memo") if memo is getattr(ctx, "extra", None) else memo
    if not isinstance(tm, dict):
        return 0
    ent = (tm.get("intent_io") or {}).get(str(int(getattr(ctx, "intent_id", 0) or 0))) or {}
    return int(ent.get("steps") or 0)


def mark_gain(ctx: Any, kind: str = "resp", n: int = 1) -> None:
    """记一次"客观增益"（docs/214 P0-3）。

    **为什么**：旧口径把"产出"等同于模型显式调 `record_fact`，而全局 1782 次工具调用里
    `record_fact` 只有 6 次 —— 事实绝大多数是收口时才补的。于是"正在顺利推进"的意图在
    第 8 步被判成"已写 0 条事实"直接掐死（实测这类提示刷屏，收口后换个措辞重派）。

    现在增益的判据是**客观变化**：新路径、2xx 响应、新资产、新凭据、新事实、新漏洞。
    """
    ent = _io_entry(ctx)
    if not isinstance(ent, dict) or not ent:
        return
    ent["gain"] = int(ent.get("gain") or 0) + max(1, int(n or 1))
    gains = ent.setdefault("gains", {})
    if isinstance(gains, dict):
        gains[str(kind)] = int(gains.get(str(kind)) or 0) + max(1, int(n or 1))
    ent["last_gain_step"] = int(ent.get("steps") or 0)


def seen_path(ctx: Any, path: str) -> bool:
    """这个(路径)本任务是否见过；首次见＝新信息。"""
    memo = getattr(ctx, "extra", None)
    if not isinstance(memo, dict):
        return True
    tm = memo.setdefault("task_memo", {})
    book = tm.setdefault("seen_paths", {})
    if not isinstance(book, dict):
        return True
    key = str(path or "")[:200]
    if not key:
        return True
    if key in book:
        return True
    book[key] = 1
    return False


def _io_entry(ctx: Any) -> dict:
    memo = getattr(ctx, "extra", None)
    if not isinstance(memo, dict):
        memo = getattr(ctx, "task_memo", None)
    if not isinstance(memo, dict):
        return {}
    tm = memo.get("task_memo") if memo is getattr(ctx, "extra", None) else memo
    if not isinstance(tm, dict):
        return {}
    return (tm.get("intent_io") or {}).get(str(int(getattr(ctx, "intent_id", 0) or 0))) or {}


def step_budget_note(ctx: Any, budget: int, script_len: int = 0,
                     fallback_ok: bool = False) -> str:
    """意图步数到预算：按**客观增益**伸缩，卡住就强制收口（docs/214 P0-3）。

    **旧口径的毛病**（实测）：产出只认模型显式 `record_fact`/`report_finding`，
    而 1782 次工具调用里这两者只有 6 次 —— 事实是收口时才补的（438 条里 223 条
    synthetic）。结果：一条正在推进的意图在第 8 步被报"已写 0 条事实"掐死，
    收口后换个措辞重派，整轮就是这样烧掉的。

    新口径：
    * 增益（`mark_gain`）= 新路径 / 新 2xx / 新资产 / 新凭据 / 新事实 / 新漏洞，
      每点增益 +2 步（上限 +12）；有剧本的意图额外按剧本长度放宽（`script_len`）。
    * 卡住 = **连续 4 步没有任何增益**（不再要求"先写过事实"）。
    * 文案给真实数字，不再出现"已写 0 条事实"这种误导。

    ⚠ 只能**提示一次**（docs/143 热修）：否则"拦住→不执行→还是到点"会永久死锁。
    """
    # docs/326：工具层已经证实 http_request 对该 host 超时 → 当前这步若是原始 HTTP
    # fallback（bash 里 Python socket/http.client 等），步数预算不能再把它掐掉。
    if fallback_ok:
        return ""
    if int(budget) <= 0:
        return ""
    ent = _io_entry(ctx)
    fact = int(ent.get("fact") or 0)
    gain = int(ent.get("gain") or 0)
    gains = ent.get("gains") if isinstance(ent.get("gains"), dict) else {}
    steps = steps_of(ctx)
    last_gain = int(ent.get("last_gain_step") or 0)
    idle = steps - last_gain if steps else 0
    # 事实与客观增益一起算产出：`fact` 保留旧口径（写过事实就放宽），
    # `gain` 补上"新路径/新 2xx/新凭据"这些不写字也算的进展。
    _prod = fact + gain
    eff = int(budget) + min(12, 2 * _prod + (2 if _prod else 0))
    if script_len > 0:
        eff = max(eff, min(int(script_len) * 2, 24))

    # 有剧本的意图不按"空转"提前收口（剧本本身就是计划）
    stalled = _prod > 0 and script_len <= 0 and idle >= 3 and steps >= 5
    if not stalled and steps < eff:
        return ""
    if _flag(ctx, "budget_warned"):
        return ""
    detail = "、".join(f"{k}×{v}" for k, v in list(gains.items())[:5]) or "无"
    if stalled:
        head = (f"[步数预算] 本意图已连续 {idle} 步没有新事实/新资产（共 {steps} 步，"
                f"累计增益 {gain}：{detail}）—— 再打下去只是换参数。")
    else:
        head = (f"[步数预算] 本意图已用 {steps} 步（预算 {eff}，累计增益 {gain}：{detail}；"
                f"事实 {fact}）。")
    return (head + "\n"
            "现在做收口三件事：①把已拿到的结论写成 `record_fact`（含 evidence）；"
            "②若有目标物/凭据立刻交付；③`finish_intent` 写清「还差什么」交给规划者。\n"
            "写回、交付、收口这三类工具**不受预算限制**；被限的只有继续发请求/跑命令。")


def _flag(ctx: Any, name: str) -> bool:
    """意图级一次性标记（提示只发一次，避免"拦住→不执行→还是到点"的死锁）。"""
    memo = getattr(ctx, "extra", None)
    if not isinstance(memo, dict):
        memo = getattr(ctx, "task_memo", None)
    if not isinstance(memo, dict):
        return True
    tm = memo.get("task_memo") if memo is getattr(ctx, "extra", None) else memo
    if not isinstance(tm, dict):
        return True
    book = tm.setdefault("intent_flags", {})
    key = f"{name}:{int(getattr(ctx, 'intent_id', 0) or 0)}"
    if book.get(key):
        return True
    book[key] = True
    return False
