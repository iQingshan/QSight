"""覆盖台账（docs/220 P0-1）：把"覆盖"从模型记忆驱动改成**清单 × 维度**驱动。

实测（复测两题）：
* smartlink 事实里已知端点 43 个，实打 21 个（**32 个没碰**），106 次请求里 **64 次**打在
  `checkOnlyUser` 一个端点（60%）；
* visitor 已知 87 / 实打 58；维度面上 `probe_matrix 0 · probe_format 0 · diff_responses 0`，
  越权对照 0、SSRF 0、业务动作面 0、credentials 0（没有身份对照）。

原因：第一轮意图来自模型对指纹的"记忆清单"（JeecgBoot → jmreport/checkOnlyUser），
一旦某个点有信号，全部预算吸附上去（focus fixation），没有机制把它拉回未打端点。
"""

from __future__ import annotations

import contextlib
import json
import os
import re
from pathlib import Path
from typing import Any

DIMS = ("baseline", "params", "body", "identity", "method", "encoding", "inject", "file",
        "business")
DIM_LABEL = {
    "baseline": "基线", "params": "参数", "identity": "身份对照", "method": "方法变体",
    "body": "请求体", "encoding": "编码变体", "inject": "注入类", "file": "文件类",
    "business": "业务动作",
}

#: docs/257 P0-2：编码层维度（%2e/%2f/%27/%252 等）此前没有单独记账
_ENC_MARK = re.compile(
    r"(%2e|%2f|%5c|%27|%252|%3c|%3e|%00|%u[0-9a-f]{4}|\\.\\.|//|%20%20)", re.I)

_INJECT_MARK = re.compile(
    r"('|%27|%2527|1%3D1|1=1|or%20|sleep|benchmark|\.\./|%2e%2e|\{\{|\$\{|;\s*id\b|"
    r"<script|--\s|-and-|\band\b\s+1=)", re.I)
_FILE_HINT = re.compile(
    r"(upload|download|export|import|preview|attachment|attach|/file|files?/|"
    r"template|backup|\.zip|\.tar|readFile)", re.I)
_BIZ_HINT = re.compile(
    r"(export|import|batch|report|sync|preview|submit|approve|pay|order|queryField|"
    r"execute|sql|check|verify|transfer|apply|cancel)", re.I)
_LOGIN_PAGE_RE = re.compile(
    r"<title>[^<]*(?:登录|Login|Sign\s*in)|用户名或密码错误|请先登录|您还未登录", re.I)
_ASSET_EXT = (".js", ".css", ".png", ".jpg", ".jpeg", ".svg", ".ico", ".woff", ".woff2",
              ".map", ".gif", ".txt", ".html")


def _looks_like_route(p: str) -> bool:
    """过滤"文档枚举值拼出来的伪路径"（如 `/AllowLeave/Help/InternalEmployeeAvatar/...`）。"""
    segs = [s for s in p.split("/") if s]
    if not segs or len(p) > 90:
        return False
    camel = sum(1 for s in segs if s[:1].isupper() and any(ch.islower() for ch in s))
    if camel >= 2:
        return False
    if any(s.lower().endswith(_ASSET_EXT) for s in segs):
        return False
    if any(ch in p for ch in (" ", "?", "&", "=", "（", "）", ",", ";")):
        return False
    return True


async def known_endpoints(store: Any, task_id: str, *, limit: int = 400) -> list[str]:
    """本任务"已知存在"的入口（docs/222 P0-3）。

    只认两类来源：**assets 里登记过的端点** + **真的 2xx/3xx（非软 404）的路径**。
    上一版还会用正则从 facts 里抠路径 —— 实测抠出 `/CBC/PKCS5`、`/api/`、`/api/v1`、
    `/drag/...` 这些词表/文档串，覆盖派单全打在垃圾上（50 条 endpoint 事实里 25 条是 404）。
    """
    out: set[str] = set()
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT a.value v, COALESCE(a.url,'') u FROM task_assets ta"
            " JOIN assets a ON a.id = ta.asset_id WHERE ta.task_id=?", (task_id,))
        for r in rows or []:
            v = str(r["v"] or "")
            u = str(r["u"] or "")
            cand = v if v.startswith("/") else (u if u.startswith("/") else "")
            if cand:
                out.add(cand.split("?")[0][:160])
    observed: set[str] = set()
    with contextlib.suppress(Exception):
        # 原实现用相关子查询 NOT EXISTS 对每条 exchange 再全表扫 404（1283 条时 7.5s，
        # 每轮 projector 都卡）。先在 Python 里算出 404 的 (长度, 前120字节) 签名，
        # 再对候选 O(N) 过滤，语义等价但不再 O(N²)。
        dead = await store._fetchall(
            "SELECT DISTINCT length(COALESCE(resp_body,'')) n,"
            " substr(COALESCE(resp_body,''),1,120) p"
            " FROM exchanges WHERE task_id=? AND status=404", (task_id,))
        dead_sigs = {(int(r["n"] or 0), str(r["p"] or "")) for r in (dead or [])}
        rows = await store._fetchall(
            "SELECT e.path p, length(COALESCE(e.resp_body,'')) n,"
            " substr(COALESCE(e.resp_body,''),1,120) pre"
            " FROM exchanges e WHERE e.task_id=?"
            # docs/257 P0-2：401/403/405 的路径也是"已知入口"（只是要身份/方法），
            # 之前只统计 2xx/3xx → 受保护入口从覆盖台账里消失
            " AND (e.status BETWEEN 200 AND 399 OR e.status IN (401,403,405))"
            , (task_id,))
        for r in rows or []:
            if (int(r["n"] or 0), str(r["pre"] or "")) in dead_sigs:
                continue
            if r["p"]:
                pp = str(r["p"])[:160]
                observed.add(pp)
                out.add(pp)
    # docs/257 P1-2：SPA/JS 路由也算已知入口（只从 JS/HTML 响应里抽路由形态，过滤静态资源）
    with contextlib.suppress(Exception):
        b_rows = await store._fetchall(
            "SELECT resp_body FROM exchanges WHERE task_id=?"
            " AND (url LIKE '%.js%' OR resp_headers LIKE '%javascript%'"
            "      OR resp_body LIKE '%/api/%') ORDER BY id DESC LIMIT 25", (task_id,))
        for r in b_rows or []:
            body = str(r["resp_body"] or "")
            for m in re.finditer(
                    r"[\"\'`](/[A-Za-z0-9_\-./{}:]{2,80})[\"\'`]", body):
                pth = m.group(1)
                segs = [x for x in pth.split("/") if x]
                if len(segs) < 2:
                    continue
                if _looks_like_route(pth):
                    out.add(pth[:160])
    # docs/263：source→coverage + OpenAPI/Swagger + 工作区规格（DSH 式事件/投影闭环的入口来源）
    with contextlib.suppress(Exception):
        task = await store.get_task(task_id) or {}
        ws = str(task.get("workspace") or "")
        if ws:
            from qsight.core import source_map as _sm

            for pth in _sm.route_paths(ws, limit=200):
                if _looks_like_route(pth):
                    out.add(pth[:160])
            # OpenAPI/Swagger paths（json/yaml/yml）；只读小文件、只取 / 开头键
            spec_files: list[Path] = []
            for root, dirs, files in os.walk(ws):
                dirs[:] = [d for d in dirs if d not in (".git", "node_modules", "__pycache__")]
                for fn in files:
                    if fn.lower().endswith((".json", ".yaml", ".yml", ".graphql", ".gql")):
                        spec_files.append(Path(root) / fn)
                        if len(spec_files) >= 60:
                            break
                if len(spec_files) >= 60:
                    break
            for sp in spec_files:
                try:
                    if sp.stat().st_size > 1_500_000:
                        continue
                    txt = sp.read_text(encoding="utf-8", errors="ignore")
                except Exception:
                    continue
                if sp.suffix.lower() == ".json":
                    with contextlib.suppress(Exception):
                        obj = json.loads(txt)
                        if isinstance(obj, dict) and isinstance(obj.get("paths"), dict):
                            for k in obj["paths"].keys():
                                if isinstance(k, str) and k.startswith("/") and _looks_like_route(k):
                                    out.add(k.split("?")[0][:160])
                elif sp.suffix.lower() in (".yaml", ".yml"):
                    for m in re.finditer(r"(?m)^\s{0,8}(/[^:\s#]+):", txt):
                        pth = m.group(1)
                        if _looks_like_route(pth):
                            out.add(pth[:160])
    cleaned = []
    for p in out:
        if len(p) < 2 or p in ("/", "") or not _looks_like_route(p):
            continue
        segs = [x for x in p.split("/") if x]
        # 观测到的 2xx/3xx/401/403 单段路径（如 /login、/admin）是真实入口，不算词表猜测；
        # 只对没有观测证据的资产端点保持词表过滤（docs/257 P0-2）。
        if len(segs) == 1 and segs[0].lower() in _WORDISH and p not in observed:
            continue
        cleaned.append(p)
    return sorted(cleaned)[:limit]


#: 纯词表猜测词（不是真入口）
_WORDISH = {"api", "admin", "test", "backup", "error", "actuator", "swagger-ui.html",
            "v2", "v1", "v3", "api-docs", "openapi", "health", "healthz", "status",
            "debug", "console", "manage", "manager", "login", "auth", "index", "home"}


async def matrix(store: Any, task_id: str) -> dict[str, dict[str, bool]]:
    """每个已打入口在七个维度上的状态。"""
    rows = await store._fetchall(
        "SELECT method, path, url, status, COALESCE(req_headers,'') h,"
        " COALESCE(req_body,'') b, COALESCE(resp_body,'') rb"
        " FROM exchanges WHERE task_id=? ORDER BY id", (task_id,))
    mat: dict[str, dict[str, Any]] = {}
    for r in rows or []:
        p = str(r["path"] or "")
        if not p:
            continue
        m = mat.setdefault(p, {d: False for d in DIMS} | {"_n": 0, "_methods": set(),
                                                          "_urls": set()})
        m["_n"] += 1
        m["_methods"].add(str(r["method"] or "GET").upper())
        m["baseline"] = True
        url = str(r["url"] or "")
        body = str(r["b"] or "")
        if body.strip():
            m["body"] = True
        if "?" in url and any(kv.strip() for kv in url.split("?", 1)[1].split("&")):
            m["params"] = True
        h = str(r["h"] or "").lower()
        auth = ("cookie" in h) or ("authorization" in h)
        # A request carrying a cookie but receiving the login page is NOT
        # authenticated coverage.  Candidate/stale sessions used to make
        # /ops/events.php etc. look "tested under auth" when they were only
        # anonymous login-page responses.
        login_like = bool(_LOGIN_PAGE_RE.search(str(r["rb"] or "")[:4000]))
        effective_auth = auth and not login_like
        m["_auth"] = m.get("_auth") or effective_auth
        m["_auth_seen"] = m.get("_auth_seen") or auth
        m["_login_pages"] = int(m.get("_login_pages") or 0) + (1 if login_like else 0)
        m["_anon"] = m.get("_anon") or (not auth)
        if m.get("_auth") and m.get("_anon"):
            m["identity"] = True
        if len(m["_methods"]) >= 2:
            m["method"] = True
        if _ENC_MARK.search(url or p):
            m["encoding"] = True
        if _INJECT_MARK.search(url) or _INJECT_MARK.search(body[:800]):
            m["inject"] = True
        if _FILE_HINT.search(p) or "filename=" in body[:2000]:
            m["file"] = True
        if _BIZ_HINT.search(p):
            m["business"] = True
    return mat


async def gaps(store: Any, task_id: str) -> dict[str, Any]:
    """覆盖缺口汇总（给 planner / 派单器用）。

    docs/268：除了端点×HTTP 8维，额外提供：
    - 去重请求/重复率（同一请求反复打不再虚增覆盖）；
    - 语义工具覆盖（identity/business/inject/source/contract/agent/android/verify）；
    - 按任务类型（workflow）的覆盖门禁 missing（ready 为 False 时 planner 应优先补）。
    """
    known = await known_endpoints(store, task_id)
    mat = await matrix(store, task_id)
    soft = await soft404_paths(store, task_id)
    for p in list(mat):
        if p in soft:
            mat.pop(p, None)
    known = [p for p in known if p not in soft]
    tested = set(mat)
    untested = [p for p in known if p not in tested]
    n_known = len(known) or 1
    dim_cover = {d: sum(1 for p, m in mat.items() if m.get(d)) for d in DIMS}
    auth_effective = sum(1 for p, m in mat.items() if m.get("_auth"))
    auth_seen = sum(1 for p, m in mat.items() if m.get("_auth_seen"))
    requests = sum(int(m.get("_n") or 0) for m in mat.values()) or 0

    # 去重：同一 method+path+url+body/headers 重复请求不计为新增覆盖
    try:
        ex = await store._fetchall(
            "SELECT method,path,url,COALESCE(req_body,'') b,COALESCE(req_headers,'') h"
            " FROM exchanges WHERE task_id=?", (task_id,))
        sigs = {(str(r["method"] or "").upper(), str(r["path"] or ""),
                 str(r["url"] or ""), str(r["b"] or "")[:2000], str(r["h"] or "")[:600])
                for r in (ex or [])}
        uniq = len(sigs)
    except Exception:
        uniq = 0
    repeat_ratio = round(requests / max(1, uniq), 2) if uniq else round(requests / max(1, len(mat)), 2)

    # 语义工具覆盖
    tools: dict[str, int] = {}
    try:
        for r in await store._fetchall(
                "SELECT tool, COUNT(*) n FROM tool_runs WHERE task_id=? GROUP BY tool", (task_id,)):
            tools[str(r["tool"] or "")] = int(r["n"] or 0)
    except Exception:
        tools = {}
    SEM_TOOLS = {
        "identity": ("identity_action", "identity_matrix", "session_open", "session_send"),
        "business": ("business_flow", "business_race", "verify_business"),
    "inject": ("verify_ssrf", "verify_timing", "verify_http", "verify_sqli", "waf_mutate", "probe_matrix"),
        "source": ("source_audit",),
        "contract": ("evm_rpc", "verify_evm", "keccak256"),
        "agent": ("agent_target_start", "agent_target_records", "agent_target_respond"),
        "android": ("android_profile", "apk_inspect"),
        "verify": ("verify_finding", "verify_ssrf", "verify_http", "verify_business",
                   "verify_timing", "verify_evm", "verify_sqli"),
    }
    semantic = {k: sum(int(tools.get(t) or 0) for t in names) for k, names in SEM_TOOLS.items()}

    # workflow 覆盖门禁（通用；不绑定具体题目）
    task: dict[str, Any] = {}
    try:
        task = await store.get_task(task_id) or {}
    except Exception:
        task = {}
    from qsight.core import workflows as _wf
    text = " ".join(str(task.get(k) or "") for k in ("title", "goal", "scope"))
    wf = _wf.classify(text)
    required = {
        "identity_authz": ("identity",),
        "business_invariant": ("business", "identity"),
        "ssrf_internal": ("inject", "identity"),
        "source_runtime": ("source",),
        "agent_target": ("agent",),
        "web_blackbox": ("identity", "params", "inject"),
        "supply_chain": ("source", "file"),
        "contract_evm": ("contract",),
        "android_trust": ("android",),
        "waf_parser": ("inject",),
        "injection": ("inject", "verify"),
        "verify": ("verify",),
        "coverage": ("identity", "business"),
    }.get(wf, ())
    missing: list[str] = []
    for need in required:
        if need in dim_cover and int(dim_cover.get(need) or 0) > 0:
            continue
        if int(semantic.get(need) or 0) > 0:
            continue
        missing.append(need)

    return {"known": known, "tested": tested, "untested": untested, "matrix": mat,
            "coverage": len(tested & set(known)) / n_known,
            "dims": dim_cover,
            "n_tested": len(tested),
            "auth_endpoints_effective": auth_effective,
            "auth_endpoints_seen": auth_seen,
            "dim_coverage": sum(dim_cover.values()) / max(1, len(mat) * len(DIMS)),
            "dim_coverage_core": round(sum(dim_cover.get(d, 0) for d in
                                           ("params", "identity", "method", "inject", "file", "business"))
                                       / max(1, len(mat) * 6), 3),
            "repeat_ratio": repeat_ratio,
            "unique_requests": uniq, "requests": requests,
            "tools": tools, "semantic": semantic,
            "workflow": wf, "required": list(required),
            "missing": missing, "ready": len(missing) == 0}


def render(g: dict[str, Any], *, limit: int = 12) -> str:
    """规划者看的台账文本（含"必须先补什么"）。"""
    known = g["known"]
    untested = g["untested"]
    dims = g["dims"]
    n = max(1, g["n_tested"])
    lines = ["## 覆盖台账（清单驱动，别只围着已有洞打转）",
             f"- 已知入口 **{len(known)}** 个 · 已打 **{g['n_tested']}** 个"
             f"（覆盖 {g['coverage']:.0%}）· **未打 {len(untested)}** 个"]
    if untested:
        lines.append("- 未打入口（先补基线请求，每个一条就够）："
                     + "、".join(f"`{p[:56]}`" for p in untested[:limit]))
    order = ("params", "identity", "method", "encoding", "inject", "file", "business")
    dim_txt = "　".join(f"{DIM_LABEL[d]} {dims.get(d, 0)}/{n}" for d in order)
    lines.append(f"- 维度覆盖：{dim_txt}")
    lines.append(f"- 维度覆盖率 **{float(g.get('dim_coverage') or 0):.0%}**"
                 f"（8 维 × 已知入口；每端点八维至少一次才算测过）｜"
                 f"请求/路径重复率 **{float(g.get('repeat_ratio') or 0):.1f}**")
    if float(g.get("repeat_ratio") or 0) > 8:
        lines.append("- **重复率过高**：同一批入口被反复打。下一轮强制换维度/换端点，"
                     "不要再用同一请求换措辞。")
    if not g.get("ready", True):
        lines.append("- **覆盖门禁未过**（workflow=" + str(g.get("workflow") or "?")
                     + "）：缺 " + "、".join(str(x) for x in (g.get("missing") or []))
                     + " —— 下一轮必须先补这些维度/工具证据，不能直接收口。")
    weak = [DIM_LABEL[d] for d in order if dims.get(d, 0) == 0]
    if weak:
        lines.append("- **完全没做过的维度**：" + "、".join(weak)
                     + " —— 下一轮至少各派 1 条（不同类别，不要全是同一注入点的变体）。")
    if g["coverage"] < 0.8 and untested:
        lines.append("- **覆盖率 <80%**：本轮先派「端点清单补齐」，把一个端点打到停手之前先把面铺开。")
    return "\n".join(lines)


def param_sweep(entry: str, url: str = "") -> list[dict[str, Any]]:
    """参数发散剧本（docs/220 P0-5）：用一个通用参数词表对入口做对照。"""
    e = f"`{entry}`"
    return [
        {"n": 1, "do": f"对 {e} 用通用参数词表跑对照：`probe_matrix(url=\"{url or entry}\", "
                       "param=\"<参数名>\", values=[\"1\",\"2\",\"'\"])` —— 词表："
                       "id/userId/uid/orderNo/orderId/phone/keyword/search/sql/sort/order/"
                       "filter/pageNo/pageSize/file/path/url/callback",
         "expect": "某一参数出现差异（越权/注入/报错回显）"},
        {"n": 2, "do": f"把有差异的参数记进 finding 候选（{e}），并对其余参数再跑一轮",
         "expect": "至少 1 个参数给出差异或明确无差异"},
        {"n": 3, "do": "同一参数换身份（匿名/带凭据）再跑一次对照", "expect": "越权/未授权可判定"},
    ]


def inject_classes() -> list[str]:
    """注入类要覆盖的类别（docs/220 P0-7 发散清单用）。"""
    return ["SQL（布尔/时间/报错）", "NoSQL（$ne/$gt）", "命令（; | $() `）",
            "模板（{{}} ${} <%= %>）", "表达式/SpEL（${T()}）", "LDAP/目录（*)(uid=*）",
            "路径穿越（.. / %2e%2e / ....//）", "表达式注入/JSON 结构（数组、对象、类型）"]


async def soft404_paths(store: Any, task_id: str) -> set[str]:
    """软 404：返回 200 但正文与某条 404 页完全相同（SPA 回退）。"""
    out: set[str] = set()
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT path, status, COALESCE(resp_body,'') b FROM exchanges"
            " WHERE task_id=? ORDER BY id DESC LIMIT 600", (task_id,))
        dead_sigs: set[tuple[int, str]] = set()
        for r in rows or []:
            if int(r["status"] or 0) == 404:
                b = str(r["b"] or "")
                dead_sigs.add((len(b), b[:120]))
        if not dead_sigs:
            return out
        seen_sig: dict[str, set[tuple[int, str]]] = {}
        ok_paths: set[str] = set()
        for r in rows or []:
            p = str(r["path"] or "")
            st = int(r["status"] or 0)
            if not p:
                continue
            sig = (len(str(r["b"] or "")), str(r["b"] or "")[:120])
            if st == 404:
                continue
            if 200 <= st < 400:
                ok_paths.add(p)
                seen_sig.setdefault(p, set()).add(sig)
        for p in ok_paths:
            sigs = seen_sig.get(p) or set()
            if sigs and sigs <= dead_sigs:
                out.add(p)
    return out


#: 品牌词/前缀里要剔掉的通用词
_STOP_TERMS = {"web", "http", "https", "www", "com", "cn", "net", "org", "api", "test",
               "admin", "app", "site", "prod", "dev", "uat", "demo", "渗透", "安全", "评估",
               "测试", "漏洞", "扫描", "目标", "系统", "平台", "网站", "服务"}


async def brand_prefix_candidates(store: Any, task_id: str, *, limit: int = 8) -> list[str]:
    """通用前缀派生的候选（docs/226 P0-4）：API base × 品牌词 → `{base}/api/{term}/`。

    实测：`/jeecgboot/api/` 404 但 `/jeecgboot/api/tesa/` 401 —— 只要撞对"模块前缀"
    就能看到 401/200，再顺着枚举子路径。这里不写死任何品牌/路径：
      * base 来自已抓到的事实/端点（`API_URL":"/xxx"` 这样的配置，或出现 ≥3 次的路径首段）；
      * 品牌词来自任务标题、页面 `<title>`、主机名标签；
      * 拼法只用最常见的两种：`{base}/api/{term}/`、`{base}/api/{term}`。
    """
    import json as _json
    bases: list[str] = []
    terms: list[str] = []
    with contextlib.suppress(Exception):
        row = await store._fetchone("SELECT title, goal FROM tasks WHERE id=?", (task_id,))
        blob = f"{row['title'] or ''} {row['goal'] or ''}" if row else ""
        for w in re.findall(r"[A-Za-z][A-Za-z0-9_\-]{2,20}|[\u4e00-\u9fff]{2,8}", blob):
            if w.lower() not in _STOP_TERMS and w not in terms:
                terms.append(w)
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT resp_body FROM exchanges WHERE task_id=? AND resp_body LIKE '%<title>%'"
            " ORDER BY id DESC LIMIT 5", (task_id,))
        for r in rows or []:
            m = re.search(r"<title[^>]*>([^<]{1,60})</title>", str(r["resp_body"] or ""), re.I)
            if m:
                for w in re.findall(r"[A-Za-z][A-Za-z0-9_\-]{2,20}|[\u4e00-\u9fff]{2,8}", m.group(1)):
                    if w.lower() not in _STOP_TERMS and w not in terms:
                        terms.append(w)
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT DISTINCT host FROM exchanges WHERE task_id=? LIMIT 10", (task_id,))
        for r in rows or []:
            for lab in str(r["host"] or "").split("."):
                if 2 <= len(lab) <= 20 and lab.lower() not in _STOP_TERMS and lab not in terms:
                    terms.append(lab)
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT summary, COALESCE(detail,'') d FROM exploration_nodes"
            " WHERE task_id=? AND kind='fact' ORDER BY id DESC LIMIT 200", (task_id,))
        for r in rows or []:
            for m in re.findall(r'API_URL\W{0,4}(/[\w\-./]{1,40})', f"{r['summary']} {r['d']}"):
                if m.startswith("/") and m not in bases:
                    bases.append(m.rstrip("/"))
            for m in re.findall(r'"VITE_GLOB_API_URL"\s*:\s*"([^"]+)"', f"{r['d']}"):
                if m not in bases:
                    bases.append(m.rstrip("/"))
    with contextlib.suppress(Exception):
        rows = await store._fetchall(
            "SELECT path FROM exchanges WHERE task_id=? LIMIT 400", (task_id,))
        cnt: dict[str, int] = {}
        for r in rows or []:
            seg = str(r["path"] or "").strip("/").split("/")[0]
            if seg and not seg.endswith((".js", ".css", ".html")):
                cnt[seg] = cnt.get(seg, 0) + 1
        for seg, n in sorted(cnt.items(), key=lambda kv: -kv[1]):
            if n >= 3 and f"/{seg}" not in bases:
                bases.append(f"/{seg}")
    g = await gaps(store, task_id)
    known = set(g.get("known") or []) | set(g.get("tested") or [])
    out: list[str] = []
    for b in bases[:3]:
        for t in terms[:5]:
            for cand in (f"{b}/api/{t}/", f"{b}/api/{t}"):
                if cand not in known and cand not in out:
                    out.append(cand)
    return out[:limit]
