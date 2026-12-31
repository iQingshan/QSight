"""武器层工具（探活/子域/爆破/XSS + nuclei）。

从 `core/tools.py` 拆出来的原因：`tests/test_structure.py` 的结构棘轮要求
`build_worker_tools` 与 `tools.py` 不再增长。这里只做"薄封装 + 归一化"，
真正的判定逻辑在 `qsight/seccheck/arsenal.py`（Python）与 `seccheck/bins.py`（二进制）。

设计约束（必须保持）：
* 所有出网都走 `_arsenal_fetch` → 同一个连接池、同一份台账、同一张 exchanges；
* 未安装的二进制明确报不可用，不假装执行过；
* 结果只给客观量（状态/长度/上下文/信号），结论由模型给。
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import time
from pathlib import Path
from typing import Any, Callable

from pydantic import BaseModel, Field

from qsight.core import ledger as ledger_mod
from qsight.core import tls_native as _tls_native


#: Bundled information-gathering dictionaries (wordlists/*.txt).
WORDLIST_PROFILES: dict[str, str] = {
    "auto": "dir-9.6k.txt",
    "dir": "dir-9.6k.txt",
    "backup": "Backup-5.7k.txt",
    "backup-large": "Backup-4.2w.txt",
    "admin": "admindir-1.2w.txt",
    "php": "php-3.2k.txt",
    "spring": "spring-0.4k.txt",
    "spring-small": "xiaotc-spring-0.3k.txt",
    "jsp": "jsp-4.2k.txt",
    "asp": "asp-2.6k.txt",
    "aspx": "aspx-4.8w.txt",
    "editor": "editor-4.5k.txt",
    "wordpress": "xiaotc-wordpress-7.7k.txt",
    "weblog": "xiaotc-weblog-2.5k.txt",
    "phpmyadmin": "xiaotc-phpmyadmin-6.4k.txt",
}


def _wordlist_dirs(settings: Any = None) -> list[Path]:
    dirs: list[Path] = []
    env = str(os.environ.get("QS_WORDLIST_DIR") or "").strip()
    if env:
        dirs.append(Path(env))
    # data/wordlists is the operator override; bundled project wordlists/ is the default.
    if settings is not None:
        with contextlib.suppress(Exception):
            dirs.append(Path(settings.data_dir) / "wordlists")
    dirs.append(Path(__file__).resolve().parents[2] / "wordlists")
    dirs.append(Path.cwd() / "wordlists")
    out: list[Path] = []
    for d in dirs:
        if d not in out:
            out.append(d)
    return out


def wordlist_profiles(settings: Any = None) -> list[dict[str, Any]]:
    """Available curated profiles (name -> file / path / words) for prompt hints."""
    out: list[dict[str, Any]] = []
    dirs = _wordlist_dirs(settings)
    for name, filename in WORDLIST_PROFILES.items():
        path = next((d / filename for d in dirs if (d / filename).is_file()), None)
        out.append({"profile": name, "file": filename,
                    "path": str(path) if path else "",
                    "available": bool(path)})
    return out


def read_wordlist_profile(profile: str, settings: Any = None) -> tuple[list[str], str, str]:
    """Return (words, file_name, resolved_path); empty words if profile unavailable."""
    name = str(profile or "auto").strip().lower() or "auto"
    filename = WORDLIST_PROFILES.get(name)
    if not filename:
        return [], "", ""
    for d in _wordlist_dirs(settings):
        f = d / filename
        if f.is_file():
            words = [w.strip() for w in f.read_text(encoding="utf-8", errors="ignore").splitlines()
                     if w.strip() and not w.startswith("#")]
            return words, filename, str(f)
    return [], filename, ""


class SubfinderArgs(BaseModel):
    domain: str = Field(description="根域名（example.com），或逗号分隔多个")
    recursive: bool = Field(default=False, description="递归枚举子域的子域（慢但全）")
    timeout_s: int = Field(default=120, ge=10, le=600)


class HttpxArgs(BaseModel):
    targets: list[str] = Field(default_factory=list,
                               description="主机/域名/CIDR 列表（最多 200），也可给单个 url")
    ports: str = Field(default="", description="额外探测端口，如 80,443,8080,8443")
    tech: bool = Field(default=True, description="识别技术栈/中间件（-tech-detect）")
    status: bool = Field(default=True, description="拿状态码/标题/长度")
    follow_redirects: bool = Field(default=False)
    timeout_s: int = Field(default=180, ge=10, le=600)


class NucleiArgs(BaseModel):
    targets: list[str] = Field(default_factory=list, description="URL/主机列表（最多 100）")
    templates: list[str] = Field(default_factory=list,
                                 description="模板 id 或路径（如 cves/2021/CVE-2021-44228.yaml）；空=全部模板")
    tags: str = Field(default="", description="按标签筛（rce,sqli,lfi,exposure,default-login）")
    severity: str = Field(default="", description="按等级筛（critical,high,medium）")
    rate_limit: int = Field(default=80, ge=1, le=300, description="每秒请求数上限")
    timeout_s: int = Field(default=420, ge=30, le=1800)


class FfufArgs(BaseModel):
    url: str = Field(description="目标 URL，FUZZ 关键字处会被替换，如 http://h/FUZZ")
    profile: str = Field(default="", description="预置字典档位：dir/backup/admin/php/spring/jsp/asp/aspx/editor/wordpress/weblog/phpmyadmin；与 words 二选一")
    words: list[str] = Field(default_factory=list, description="执行者根据 JS 路由/端点/指纹自行生成的候选路径；优先于 profile，如 ['backup','api/v1','admin/login']")
    basis: str = Field(default="", description="规划依据：为什么扫、目标指纹/已发现入口、期望证据、预算；必填")
    override: bool = Field(default=False, description="仅在已读目录扫描决策并确认确有必要（skip/defer 仍要扫）时置 true；必须写清 basis")
    max_words: int = Field(default=2000, ge=100, le=30000, description="本次最多请求的字典行数（默认 2000；大字典需明确提高）")
    wordlist: str = Field(default="", description="自定义字典路径（优先于 profile）；空=用内置/项目 wordlists 字典")
    method: str = Field(default="GET")
    extensions: str = Field(default="", description="追加扩展名，如 php,html,txt")
    filter_status: str = Field(default="404", description="过滤掉这些状态码，逗号分隔")
    threads: int = Field(default=40, ge=1, le=200)
    timeout_s: int = Field(default=180, ge=20, le=900)


class DalfoxArgs(BaseModel):
    url: str = Field(description="带参数的 URL 或含 FUZZ 的 URL")
    param: str = Field(default="", description="只测这个参数（空=全部）")
    payloads: list[str] = Field(default_factory=list, description="自定义 payload（可选）")
    blind: str = Field(default="", description="带外回连地址（可选，OAST URL）")
    timeout_s: int = Field(default=240, ge=30, le=900)


def _specs(ctx: Any, *, ledger_getter: Callable[[], Any]) -> list[tuple]:
    _ledger = ledger_getter
    # ------------------------------------------------------------------ #
    # 武器层：探活/子域/爆破/XSS 用 Python 内实现（走同一连接池 + 台账 +
    # exchanges，证据可回放）；nuclei 保留二进制（模板生态无 Python 等价物），
    # 但要求走记录代理，否则它的流量就是黑盒。
    # ------------------------------------------------------------------ #
    async def _arsenal_fetch(method: str, url: str, *, headers: dict[str, str] | None = None,
                             body: str | None = None, timeout_s: float = 15.0,
                             follow_redirects: bool = True) -> dict[str, Any]:
        """Python 武器层唯一的出网口：与 http_request 共用连接池、台账与证据表。"""
        ctx.policy.check_url(url)
        led = _ledger()
        sig = ledger_mod.make_sig(method.upper(), url, body or "",
                              session=ledger_mod.session_fp(ctx.extra.get("cookies")))
        t0 = time.monotonic()
        r, _ = await _tls_native.request_with_fallback(
            ctx, method.upper(), url, headers=headers or {},
            content=(body.encode() if body else None),
            follow_redirects=follow_redirects, timeout=float(timeout_s or 15))
        text = r.text if r.content else ""
        ms = int((time.monotonic() - t0) * 1000)
        with contextlib.suppress(Exception):
            ex_id = await ctx.store.add_exchange(
                task_id=ctx.task_id, intent_id=ctx.intent_id, method=method.upper(),
                url=str(r.url), status=r.status_code, req_body=body or "",
                resp_body=text, request_sig=sig)
            led.put(sig, exchange_id=ex_id, status=int(r.status_code),
                    summary=f"HTTP {r.status_code} · {len(text)}B", size=len(text), ms=ms)
        return {"status": int(r.status_code), "headers": dict(r.headers),
                "text": text, "url": str(r.url), "ms": ms}

    def _load_words(profile: str = "") -> list[str]:
        """爆破字典：项目 wordlists 档位 / data/wordlists 覆盖 / 内置小表。"""
        if profile:
            words, _fn, _path = read_wordlist_profile(
                profile, getattr(ctx, "settings", None))
            if words:
                return words
        base = Path(ctx.settings.data_dir if ctx.settings else Path.cwd()) / "wordlists"
        for name in ("common.txt", "dicc.txt", "raft-small-words.txt", "dir-9.6k.txt"):
            f = base / name
            if f.is_file():
                with contextlib.suppress(Exception):
                    words = [w.strip() for w in f.read_text(encoding="utf-8",
                                                             errors="ignore").splitlines()]
                    words = [w for w in words if w and not w.startswith("#")]
                    if words:
                        return words
        bundled = Path(__file__).resolve().parents[2] / "wordlists" / "dir-9.6k.txt"
        if bundled.is_file() and not profile:
            with contextlib.suppress(Exception):
                words = [w.strip() for w in bundled.read_text(
                    encoding="utf-8", errors="ignore").splitlines()
                    if w.strip() and not w.startswith("#")]
                if words:
                    return words
        return [
            "admin", "login", "api", "static", "assets", "uploads", "backup", "config",
            "db", "test", "dev", "old", "tmp", "logs", "robots.txt", "sitemap.xml",
            ".git/config", ".env", "phpinfo.php", "info.php", "README.md", "composer.json",
            "package.json", "swagger.json", "api/v1", "api/v2", "graphql", "console",
            "manage", "dashboard", "user", "users", "order", "orders", "file", "files",
        ]

    async def httpx_probe(targets: list[str] | None = None, ports: str = "", tech: bool = True,
                          status: bool = True, follow_redirects: bool = False,
                          timeout_s: int = 180) -> str:
        """批量探活 + 指纹（Python 内实现，走同一连接池）：状态/标题/服务器/技术栈。"""
        from qsight.seccheck import arsenal

        tgts = [str(t).strip() for t in (targets or []) if str(t).strip()][:200]
        if not tgts:
            return "ERROR: 需要 targets（主机/域名/URL 列表）"
        res = await arsenal.probe_targets(_arsenal_fetch, tgts, ports=ports, tech=tech,
                                          concurrency=24, per_host_timeout=6.0,
                                          deadline_s=min(90.0, max(20.0, len(tgts) * 1.5)),
                                          max_targets=80)
        rows = res.get("rows") or []
        await ctx.store.record_tool_run(ctx.task_id, ctx.intent_id, "httpx_probe",
                                        bool(rows), 0, "allow", target=tgts[0][:120])
        if rows:
            with contextlib.suppress(Exception):
                await ctx.store.insert_assets(ctx.task_id, [
                    {"type": "endpoint", "value": r["url"], "url": r["url"]} for r in rows[:200]])
                # 同时登记 host 资产：资产图谱（root→host→endpoint）要有中间层才连得起来
                from urllib.parse import urlsplit as _us
                _hosts = []
                for r in rows[:200]:
                    with contextlib.suppress(Exception):
                        sp = _us(r["url"])
                        if sp.hostname:
                            h = f"{sp.hostname}:{sp.port}" if sp.port else sp.hostname
                            if h not in _hosts:
                                _hosts.append(h)
                if _hosts:
                    await ctx.store.insert_assets(ctx.task_id, [
                        {"type": "host", "value": h, "url": f"http://{h}"} for h in _hosts])
                await ctx.store.insert_assets(ctx.task_id, [
                    {"type": "fingerprint", "value": f"{r['url']}|{'/'.join(r['tech'])}",
                     "url": r["url"]} for r in rows if r["tech"]][:120])
                await ctx.store.insert_assets(ctx.task_id, [
                    {"type": "app", "value": f"{r['url']}|{r['title']}", "url": r["url"]}
                    for r in rows if r["title"]][:60])
        if not rows:
            return ("探活无结果。目标数 %d；错误样本：%s"
                    % (len(tgts), "；".join(res.get("errors") or [])[:300] or "无"))
        alive = [r for r in rows if 0 < r["status"] < 500]
        lines = [f"探活 {len(rows)} 条（可用 {len(alive)}）：",
                 "#  状态  长度     服务器/技术栈                    URL -> 标题"]
        for i, r in enumerate(rows[:80], 1):
            tech_s = "/".join(r["tech"][:3]) or r["server"] or "-"
            lines.append(f"{i:<2} {r['status']:<5} {r['len']:<8} {tech_s[:30]:32} "
                         f"{r['url'][:64]} -> {r['title'][:36]}")
            if r["location"]:
                lines.append(f"   ↳ 跳转 {r['location'][:90]}")
        if res.get("errors"):
            lines.append("失败样本：" + "；".join(res["errors"][:5]))
        lines.append("\n下一步：对可用入口用 http_request 读页面（会自动抽表单/参数），"
                     "再对有参数的用 http_scan。")
        return "\n".join(lines)

    async def subfinder_enum(domain: str = "", recursive: bool = False,
                             timeout_s: int = 120) -> str:
        """子域枚举（Python 多源 + DNS 字典兜底 + 泛解析过滤），结果登记为资产。"""
        from qsight.seccheck import arsenal

        doms = [d.strip() for d in (domain or "").replace(";", ",").split(",") if d.strip()]
        if not doms:
            return "ERROR: 需要 domain（如 example.com）"
        lines: list[str] = []
        for dom in doms[:3]:
            res = await arsenal.enum_subdomains(_arsenal_fetch, dom,
                                               wordlist=_load_words()[:150],
                                               timeout_s=8.0, deadline_s=45.0)
            hosts = res.get("hosts") or []
            await ctx.store.record_tool_run(ctx.task_id, ctx.intent_id, "subfinder_enum",
                                            bool(hosts), 0, "allow", target=dom[:120])
            if hosts:
                with contextlib.suppress(Exception):
                    await ctx.store.insert_assets(ctx.task_id, [
                        {"type": "subdomain", "value": h, "url": f"http://{h}",
                         "ip": (res.get("ips") or {}).get(h, "")} for h in hosts[:200]])
            lines.append(f"{dom}: {len(hosts)} 个（DNS 确认={'是' if res.get('dns') else '否'}，"
                         f"泛解析={'有' if res.get('wildcard') else '无'}）")
            if res.get("notes"):
                lines.append("  来源：" + "；".join(res["notes"][:3]))
            lines.extend("  " + h for h in hosts[:60])
        lines.append("\n下一步：httpx_probe 批量探活这些主机（一次调用）。")
        return "\n".join(lines)

    async def nuclei_scan(targets: list[str] | None = None, templates: list[str] | None = None,
                          tags: str = "", severity: str = "", rate_limit: int = 80,
                          timeout_s: int = 420) -> str:
        """模板化漏洞扫描（nuclei 二进制）。命中只当线索，必须自己复现后再 report_finding。

        为什么只有这一项保留二进制：nuclei 的模板生态（8000+ 模板 + DSL matcher +
        flow）没有 Python 等价物。但它的请求必须走记录代理，否则不进我们的证据链。
        """
        from qsight.seccheck import bins

        bins_path = bins.find_bin("nuclei")
        if bins_path and not bins.has_nuclei_templates():
            return ("ERR_NO_TEMPLATES: nuclei 已安装但没有模板库，跑起来只会空转。"
                    "先执行 `nuclei -update-templates`（需联网），"
                    "或改用 http_scan / sqlmap_scan / dalfox_scan 做参数级探测。")
        if not bins_path:
            await ctx.store.record_tool_run(ctx.task_id, ctx.intent_id, "nuclei_scan",
                                            False, 0, "allow", "not_installed")
            return bins.missing("nuclei")
        tgts = [str(t).strip() for t in (targets or []) if str(t).strip()][:100]
        if not tgts:
            return "ERROR: 需要 targets"
        ok, bad = [], []
        for t in tgts:
            probe = t if "://" in t else f"http://{t}"
            try:
                ctx.policy.check_url(probe)
                ok.append(t)
            except Exception as exc:                  # noqa: BLE001
                bad.append(f"{t}（{exc}）")
        if not ok:
            return "ERROR: 全部目标越界：" + "；".join(bad[:5])
        args = [bins_path, "-jsonl", "-silent", "-no-color", "-duc",
                "-rate-limit", str(max(1, min(int(rate_limit), 300)))]
        proxy = str(ctx.extra.get("proxy_url") or "")
        if proxy:
            args += ["-proxy", proxy]
        for t in (templates or [])[:6]:
            args += ["-t", str(t)]
        if tags:
            args += ["-tags", tags]
        if severity:
            args += ["-severity", severity]
        lst = Path(ctx.settings.data_dir if ctx.settings else Path.cwd()) / "nuclei-targets.txt"
        with contextlib.suppress(Exception):
            lst.parent.mkdir(parents=True, exist_ok=True)
            lst.write_text("\n".join(ok) + "\n", encoding="utf-8")
        t0 = time.monotonic()
        code, out, _cut = await bins.run(args + ["-l", str(lst)], timeout_s=timeout_s)
        ms = int((time.monotonic() - t0) * 1000)
        rows = bins.parse_nuclei(bins.parse_jsonl(out))
        await ctx.store.record_tool_run(ctx.task_id, ctx.intent_id, "nuclei_scan",
                                        code == 0, ms, "allow", target=ok[0][:120])
        if not rows:
            return (f"nuclei 无命中（exit={code}，目标 {len(ok)} 个，"
                    f"模板 {','.join(templates or ['默认'])[:60]}）。"
                    "无命中不代表没漏洞：换 tags/severity，或回到手工参数级探测。")
        sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        rows.sort(key=lambda r: sev_rank.get(r["severity"].lower(), 5))
        with contextlib.suppress(Exception):
            for r in rows[:10]:
                await ctx.store.record_fact(
                    ctx.task_id, ctx.intent_id,
                    f"nuclei 命中 {r['name'] or r['template']}（{r['severity']}）"
                    f"@ {r['matched_at'][:80]}",
                    f"模板 {r['template']}｜matcher={r['matcher']}｜提取={r['extracted']}\n"
                    f"复现命令：{r['curl'][:300]}")
        lines = [f"nuclei 命中 {len(rows)} 条（按严重度）："]
        for i, r in enumerate(rows[:40], 1):
            lines.append(f"{i:<2} [{r['severity']:<8}] {r['name'][:50] or r['template'][:50]}")
            lines.append(f"    {r['matched_at'][:100]}")
            if r["extracted"]:
                lines.append(f"    提取：{'；'.join(r['extracted'][:2])[:120]}")
            if r["curl"]:
                lines.append(f"    复现：{r['curl'][:150]}")
        lines.append("\n注意：命中只是线索。report_finding 前必须自己用 http_request 再打一次确认。")
        return "\n".join(lines)

    async def ffuf_scan(url: str = "", profile: str = "", basis: str = "",
                        words: list[str] | None = None, max_words: int = 2000, wordlist: str = "",
                        method: str = "GET",
                        extensions: str = "", filter_status: str = "404",
                        threads: int = 20, timeout_s: int = 120,
                        override: bool = False) -> str:
        """规划驱动的路径发现：必须有理由、明确档位/预算，不能无脑扫。

        Python 内实现，自动识别软 404，按状态+长度分组；同一 URL+profile 不重复扫。
        """
        from qsight.seccheck import arsenal

        if not url:
            return "ERROR: 需要 url（含 FUZZ，如 http://h/FUZZ）"
        if "FUZZ" not in str(url):
            return "ERROR: url 必须包含 FUZZ 占位符（如 http://h/FUZZ）"
        basis = str(basis or "").strip()
        if len(basis) < 8:
            return ("ERROR: 目录扫描必须先规划：请填写 basis（为什么扫/指纹或已知入口/期望证据/预算），"
                    "由 planner 基于观察决定；禁止无依据随机扫目录。")
        profile = str(profile or "").strip().lower()
        custom_words = [str(w).strip().lstrip("/") for w in (words or []) if str(w).strip()]
        if custom_words:
            profile = "ai"
        elif not profile and wordlist:
            profile = "custom"
        if not profile:
            return ("ERROR: 必须给出预置 profile（dir/backup/admin/php/spring/jsp/asp/aspx/editor/"
                    "wordpress/weblog/phpmyadmin）、自定义 wordlist，或执行者自行生成的 words。")
        if profile not in ("custom", "ai") and profile not in WORDLIST_PROFILES:
            return ("ERROR: 未知 profile；可用：" + ", ".join(sorted(WORDLIST_PROFILES)))
        max_words = max(100, min(30000, int(max_words or 2000)))
        # 规划决策：先 JS/被动、先验证 pending finding；WAF/429 时默认不扫。
        from qsight.core import recon_discovery as _rd

        _decision = await _rd.assess(
            ctx.store, ctx.task_id, url=url, profile=profile,
            words=custom_words, basis=basis)
        if _decision.get("decision") in ("skip", "defer") and not override:
            return (f"ERROR: 目录扫描决策={_decision['decision']}：{_decision['reason']}。"
                    f"先完成：{_decision['first']}。"
                    "如 planner 已基于观察明确决定必须扫，请写清 basis 并传 override=true。")
        _scan_notice = (f"[目录扫描决策={_decision['decision']} · {_decision['reason']}]"
                        if _decision.get("decision") in ("skip", "defer") else "")
        # 目录扫描是计划内动作：同一任务同一 URL+profile 不重复；任务级最多 6 次。
        ledger_key = f"task.dir_scan_ledger.{ctx.task_id}"
        ledger = list(await ctx.store.get_setting(ledger_key, []) or [])
        # 自定义 AI 字典用内容 hash 作为身份：同一组词不重复，不同上下文生成的新词可以扫。
        scan_identity = profile
        if profile == "ai" or (profile == "custom" and not wordlist):
            scan_identity = profile + ":" + hashlib.sha1(
                "\n".join(custom_words or []).encode("utf-8")).hexdigest()[:12]
        elif profile == "custom" and wordlist:
            scan_identity = profile + ":" + str(wordlist)[:120]
        if any(str(x.get("url")) == url and str(x.get("identity") or x.get("profile")) == scan_identity
               for x in ledger):
            return ("ERROR: 同一 URL + profile 已执行过目录扫描；换参数/换 profile 前请先看上次结果，"
                    "不要重复请求。")
        if len(ledger) >= 6:
            return "ERROR: 本任务目录扫描预算已用尽（6 次）；请先验证已发现的离群路径，不要继续铺字典。"
        if custom_words:
            words = custom_words
        else:
            words = _load_words("" if wordlist else profile)
        if not words:
            return (f"ERROR: 字典档位 {profile!r} 不存在；可用档位："
                    + ", ".join(sorted(WORDLIST_PROFILES)))
        if wordlist:
            with contextlib.suppress(Exception):
                words = [w.strip() for w in Path(wordlist).read_text(
                    encoding="utf-8", errors="ignore").splitlines() if w.strip()]
        if not words:
            return "ERROR: 字典为空；检查 wordlist 路径或改 profile"
        words = words[:max_words]
        ledger.append({"url": url, "profile": profile, "identity": scan_identity, "words": len(words),
                       "basis": basis[:300], "ts": int(time.time())})
        await ctx.store.set_setting(ledger_key, ledger[-6:])
        res = await arsenal.brute_paths(
            _arsenal_fetch, url, words, method=method, extensions=extensions,
            filter_status=filter_status, concurrency=min(int(threads or 24), 40),
            timeout_s=min(int(timeout_s or 12), 20))
        if res.get("error"):
            return f"ERROR: {res['error']}"
        hits = res.get("hits") or []
        await ctx.store.record_tool_run(ctx.task_id, ctx.intent_id, "ffuf_scan",
                                        bool(hits), 0, "allow", target=url[:120])
        if not hits:
            return (f"无命中（试了 {res.get('words')} 条，基线长度 {res.get('baseline_len')}）。"
                    "换字典/加扩展名（php,html,js）/换路径前缀。")
        buckets: dict[tuple[int, int], list[dict]] = {}
        for r in hits:
            buckets.setdefault((r["status"], r["len"] // 128), []).append(r)
        lines = [f"命中 {len(hits)} 条（{res.get('words')} 条请求，按状态+长度分组）："]
        for (st, kb), grp in sorted(buckets.items(), key=lambda kv: len(kv[1])):
            lines.append(f"[{st} · ~{kb * 128}B] ×{len(grp)}")
            lines.extend("    " + r["url"][:110] for r in grp[:6])
        with contextlib.suppress(Exception):
            await ctx.store.insert_assets(ctx.task_id, [
                {"type": "endpoint", "value": r["url"], "url": r["url"]} for r in hits[:200]])
        lines.append("\n下一步：挑 2~3 条离群结果用 http_request 读内容（别一次全读）。")
        return ((_scan_notice + "\n") if _scan_notice else "") + "\n".join(lines)

    async def dalfox_scan(url: str = "", param: str = "", payloads: list[str] | None = None,
                          blind: str = "", timeout_s: int = 240) -> str:
        """XSS 参数探测（Python 内实现）：反射 + 上下文 + DOM sink 线索。"""
        from qsight.seccheck import arsenal

        if not url:
            return "ERROR: 需要 url（带参数或含 FUZZ）"
        res = await arsenal.xss_scan(_arsenal_fetch, url, param, payloads=payloads)
        if res.get("error"):
            return f"ERROR: {res['error']}"
        probes = res.get("probes") or []
        hot = [p for p in probes if p.get("reflected")]
        await ctx.store.record_tool_run(ctx.task_id, ctx.intent_id, "dalfox_scan",
                                        bool(hot), 0, "allow", target=url[:120])
        lines = [f"参数 {res.get('param')} · 基线 {res.get('baseline_len')}B"]
        for p in probes:
            mark = "反射" if p.get("reflected") else ("已转义" if p.get("context") == "escaped" else "无反射")
            lines.append(f"  [{mark}/{p.get('context')}] {str(p.get('payload'))[:60]}")
        if res.get("dom_sinks"):
            lines.append("DOM sink 线索：" + "、".join(res["dom_sinks"]))
        if not hot:
            lines.append("没有未转义反射。DOM 型需 browse 渲染后再看；"
                         "也可换参数名或改用 http_scan 的多家族探测。")
        else:
            lines.append("\n有反射：把这些 payload 用 http_request 再打一次留证据，"
                         "确认上下文（html/attr/script）后 report_finding。")
        return "\n".join(lines)



    return [
        ("httpx_probe", "批量探活+指纹（Python 内实现，走同一连接池）：状态/标题/服务器/技术栈。",
         HttpxArgs, httpx_probe),
        ("subfinder_enum", "子域枚举（多源 + DNS 字典 + 泛解析过滤），结果登记为资产。",
         SubfinderArgs, subfinder_enum),
        ("nuclei_scan", "模板化漏洞扫描（nuclei 二进制，走记录代理）。命中只是线索，需自行复现。",
         NucleiArgs, nuclei_scan),
        ("ffuf_scan", "规划驱动的路径/目录发现（Python，软404识别，按状态+长度分组）。"
                      "必填 basis；可用预置 profile（dir/backup/admin/php/spring/jsp/asp/aspx/editor/"
                      "wordpress/weblog/phpmyadmin）、wordlist 路径，或执行者按观察自行生成的 words=[...]"
                      "（JS 路由/端点/指纹词根）。默认最多 2000 词，同一 URL+扫描身份不重复，任务最多 6 次。"
                      "AI 可自行 fuzz 字典，不必局限预置档位；先看观察/指纹，不要无依据乱扫。",
         FfufArgs, ffuf_scan),
        ("dalfox_scan", "XSS 参数探测（Python 内实现：反射/上下文/DOM sink 线索）。",
         DalfoxArgs, dalfox_scan),
    ]


def arsenal_specs(ctx: Any, *, ledger_getter: Callable[[], Any]) -> list[tuple]:
    """返回 [(name, desc, args_model, coro_fn), ...]，由 tools.py 用 _tool() 注册。"""
    return _specs(ctx, ledger_getter=ledger_getter)
