"""LLM 接入。

QSight 支持：mock（离线演示/测试）、openai、anthropic、gemini、deepseek、openai-compatible。
mock 不是"假 agent"：它按真实协议驱动规划与执行（规划输出 JSON、执行调用真实工具），
用于离线演示、CI 与前端联调。
"""

from __future__ import annotations

import json
import re
from typing import Any, ClassVar, Sequence

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, BaseMessage, ToolMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from pydantic import Field

URL_RE = re.compile(r"https?://[^\s\"'<>\)]+")
ASSET_LINE_RE = re.compile(r"-\s*#(\d+)\s+([a-z_]+):(\S+)\s+url=(\S+)")
STATUS_RE = re.compile(r'"status":\s*(\d{3})')
ROUND_RE = re.compile(r"第\s*(\d+)\s*轮")
FACT_LINE_RE = re.compile(r"^-\s*#\d+\s+\(intent", re.M)


def _call(name: str, args: dict, cid: str) -> dict:
    return {"name": name, "args": args, "id": cid, "type": "tool_call"}


def _json(msg: dict) -> AIMessage:
    return AIMessage(content=json.dumps(msg, ensure_ascii=False))


class MockChatModel(BaseChatModel):
    """离线演示模型：确定性决策，驱动完整闭环（规划 → 侦察 → 事实 → 资产 → 收尾）。"""

    tool_names: list[str] = Field(default_factory=list)
    #: 让 /api/llm/records 能记下"用的是哪个模型"（真实 provider 由构造参数提供）
    model_name: str = "mock"

    @property
    def _llm_type(self) -> str:
        return "qsight-mock"

    def bind_tools(self, tools: Sequence[Any], **kwargs: Any) -> "MockChatModel":
        return self.model_copy(update={"tool_names": [getattr(t, "name", "") for t in tools]})

    # ------------------------------------------------------------------ #
    def _generate(self, messages: list[BaseMessage], stop: Any = None, run_manager: Any = None,
                  **kwargs: Any) -> ChatResult:
        msg = self._decide(messages)
        return ChatResult(generations=[ChatGeneration(message=msg)])

    async def _agenerate(self, messages: list[BaseMessage], stop: Any = None, run_manager: Any = None,
                         **kwargs: Any) -> ChatResult:
        return self._generate(messages, stop, run_manager, **kwargs)

    def _decide(self, messages: list[BaseMessage]) -> AIMessage:
        system = "\n".join(str(m.content) for m in messages if m.type == "system")
        human = "\n".join(str(m.content) for m in messages if m.type == "human")
        tool_msgs = [m for m in messages if isinstance(m, ToolMessage)]
        tool_text = "\n".join(str(m.content) for m in tool_msgs)
        names = set(self.tool_names)

        # 先按“是否绑定了执行工具”判角色：worker 的 prompt 里会提到“规划者”，
        # 不能靠关键词抢判。
        if "create_task" in names:
            return self._chat(system, human, tool_text)
        if "record_fact" in names or "http_request" in names:
            return self._worker(system, tool_msgs, tool_text)
        if "目标分解器" in system:
            return self._goals(system)
        if "规划者" in system:
            return self._plan(system, human)
        return AIMessage(content="（mock）无匹配角色，直接结束。")

    # ---------------- chat ----------------
    def _chat(self, system: str, human: str, tool_text: str) -> AIMessage:
        text = human or ""
        urls = URL_RE.findall(text)
        tid = re.search(r"t_[0-9a-z]+", text + " " + system)
        if tool_text.strip():
            # 工具已执行：用一句话回报，不再继续调用
            snippet = tool_text.strip().splitlines()[0][:200]
            return AIMessage(content=f"已执行：{snippet}")
        if urls and any(k in text for k in ("任务", "测", "扫", "评估", "侦察", "检查")):
            goal = text.strip()[:400]
            return AIMessage(content="", tool_calls=[_call("create_task",
                              {"goal": goal, "scope": urls[:3], "title": goal[:40]}, "c1")])
        if any(k in text for k in ("暂停", "恢复", "停止")) and tid:
            action = "pause" if "暂停" in text else ("resume" if "恢复" in text else "stop")
            return AIMessage(content="", tool_calls=[_call("control_task",
                              {"task_id": tid.group(0), "action": action}, "c2")])
        if any(k in text for k in ("状态", "进度", "任务", "怎么样")):
            return AIMessage(content="", tool_calls=[_call("list_tasks", {"limit": 10}, "c3")])
        return AIMessage(content="我在。给我「目标 + 授权范围」我就建任务；也可以问进度、暂停/恢复、查工作区文件。")

    # ---------------- goals ----------------
    def _goals(self, system: str) -> AIMessage:
        m = re.search(r"授权范围\n(.+)", system)
        scope = (m.group(1).strip() if m else "目标").split(",")[0]
        return _json({"goals": [
            f"确认 {scope} 的可达服务与指纹",
            "枚举暴露的 HTTP 入口与参数",
            "验证一个可疑输入点的安全性",
        ]})

    # ---------------- planner ----------------
    def _plan(self, system: str, human: str) -> AIMessage:
        rnd_m = ROUND_RE.search(human)
        rnd = int(rnd_m.group(1)) if rnd_m else 1
        facts = len(FACT_LINE_RE.findall(system))
        assets = ASSET_LINE_RE.findall(system)
        if rnd >= 3 and facts >= 1:
            return _json({"done": True, "note": f"已有 {facts} 条事实，目标已被证据覆盖", "intents": []})
        if not assets:
            return _json({"done": False, "note": "等待资产发现", "intents": []})
        aid, atype, value, url = assets[0]
        target = url if url not in {"-", "None"} else value
        if rnd == 1:
            return _json({
                "done": False,
                "note": "第 1 轮：入口侦察",
                "intents": [{"summary": f"对 {target} 做入口侦察：确认可达性、表单/链接参数与服务指纹",
                             "asset_ids": [int(aid)]}],
            })
        # 第 2 轮：按目标语义派一条参数级检测（真实请求由 http_scan 完成）
        low = system.lower()
        tactic = ("XSS 反射检测", "xss") if any(k in low for k in ("xss", "跨站", "反射")) else \
                 ("SQL 注入检测", "sqli") if any(k in low for k in ("sql", "注入")) else \
                 ("路径遍历检测", "traversal") if any(k in low for k in ("遍历", "文件读取", "下载")) else \
                 ("越权/IDOR 对比", "idor") if any(k in low for k in ("越权", "idor", "未授权")) else \
                 ("参数级探测", "auto")
        if "已扫描参数" in system or tactic[0] in system:
            return _json({"done": True, "note": "手法已覆盖，收尾", "intents": []})
        return _json({
            "done": False,
            "note": f"第 2 轮：{tactic[0]}",
            "intents": [{"summary": f"对 {target} 做{tactic[0]}：识别参数后用 http_scan(kind={tactic[1]}) 验证",
                         "asset_ids": [int(aid)]}],
        })

    # ---------------- worker ----------------
    PARAM_RE: ClassVar[re.Pattern[str]] = re.compile(
        r'''(?:name|id)\s*=\s*["']([a-zA-Z_][\w-]{0,30})["']''')
    SEEN_PARAM_RE: ClassVar[re.Pattern[str]] = re.compile(r'"param":\s*"([^"]+)"')

    def _worker(self, system: str, tool_msgs: list[ToolMessage], tool_text: str) -> AIMessage:
        urls = URL_RE.findall(system)
        target = urls[0].rstrip(".,)") if urls else ""
        names = set(self.tool_names)
        if not tool_msgs:
            if target and "http_request" in names:
                return AIMessage(content="", tool_calls=[_call("http_request",
                                  {"method": "GET", "url": target}, "wk-1")])
            return AIMessage(content="没有可访问的目标地址，直接收尾。")
        # 1) 已经跑过 http_scan：先看 signals（早于“已记录事实”收尾判断，
        #    否则同一轮里 record_fact+http_scan 会让它提前结束、漏报漏洞）
        scans = self._scan_outputs(tool_msgs)
        last_text = str(tool_msgs[-1].content or "") if tool_msgs else ""
        finished_writes = last_text.startswith(("已记录事实", "已上报漏洞"))
        if scans and not finished_writes:
            kinds_done = {str(s.get("kind") or "") for s in scans}
            param_scans = [s for s in scans if s.get("kind") in {"auto", "xss", "sqli",
                                                                 "traversal", "idor"}]
            scanned = {str(s.get("url") or "") for s in param_scans}
            nxt = [(u, p) for u, p in self._candidates(target, tool_text) if u not in scanned]
            # 1) 先覆盖多个端点（漏洞常挂在不同路径上），最多扫 3 个
            if nxt and len(param_scans) < 3 and "http_scan" in names:
                u, p = nxt[0]
                return AIMessage(content="", tool_calls=[_call("http_scan", {
                    "url": self._with_param(u, p), "param": p, "kind": "auto",
                }, "wk-s2")])
            # 2) 敏感文件/备份暴露
            if "exposure" not in kinds_done and "http_scan" in names:
                return AIMessage(content="", tool_calls=[_call("http_scan", {
                    "url": target, "param": "", "kind": "exposure",
                }, "wk-e1")])
            # 3) 默认口令（页面里有登录入口才试）
            login_url = self._login_url(target, tool_text)
            if login_url and "weak_cred" not in kinds_done and "http_scan" in names:
                return AIMessage(content="", tool_calls=[_call("http_scan", {
                    "url": login_url, "param": "username", "kind": "weak_cred",
                }, "wk-w1")])
            # 4) 收口：把发现写成事实 + 漏洞
            found = self._findings_from_signals(scans)
            facts = self._facts_from_scans(scans)
            calls: list[dict] = []
            if facts:
                calls.append(_call("record_fact", {"summary": facts[0][:200],
                                                   "detail": facts[1][:1500]}, "wk-d"))
            calls += [_call("report_finding",
                            {"title": f["title"], "severity": f["severity"],
                             "evidence": f["evidence"]}, f"wk-f{idx}")
                      for idx, f in enumerate(found[:8])]
            if not calls:
                tried = ", ".join(sorted({str(s.get("param") or "") for s in scans})) or "无"
                calls = [_call("record_fact", {
                    "summary": f"{target} 参数探测无异常信号（已试 {tried}）",
                    "detail": tool_text[-1200:]}, "wk-fact")]
            return AIMessage(content="", tool_calls=calls)
        if finished_writes:
            return AIMessage(content="事实已写回，收尾。")

        # 2) 拿到页面：抽取「端点 + 参数」→ 逐个跑 http_scan
        if "http_scan" in names:
            cands = self._candidates(target, tool_text)
            if cands:
                u, p = cands[0]
                params = sorted({x for _, x in cands})
                return AIMessage(content="", tool_calls=[
                    _call("record_fact", {"summary": f"{target} 暴露参数 {', '.join(params[:6])}",
                                          "detail": tool_text[:800]}, "wk-p"),
                    _call("http_scan", {"url": self._with_param(u, p), "param": p,
                                        "kind": "auto"}, "wk-s1"),
                ])
        status = STATUS_RE.search(tool_text)
        code = status.group(1) if status else "?"
        return AIMessage(content="", tool_calls=[
            _call("record_fact", {"summary": f"{target or '目标'} 返回 HTTP {code}，响应头/正文已留痕",
                                  "detail": tool_text[:1500]}, "wk-2"),
            _call("insert_assets", {"assets": [{"type": "service", "value": target,
                                                "url": target,
                                                "meta": {"status": code}}]}, "wk-3"),
        ])

    # -------- worker 辅助 --------
    @staticmethod
    def _with_param(url: str, param: str) -> str:
        if not url:
            return url
        sep = "&" if "?" in url else "?"
        if f"{param}=" in url:
            return url
        return f"{url}{sep}{param}=1"

    def _params_from(self, text: str) -> list[str]:
        out: list[str] = []
        for name in self.PARAM_RE.findall(text or ""):
            if name.lower() not in {"action", "method", "type", "class", "href", "src"} \
                    and name not in out:
                out.append(name)
        # href="/item?id=1" / action="/x?file=y" 里的查询参数
        for m in re.finditer(r"(?:href|action)\s*=\s*[\"'][^\"']*[?&]([a-zA-Z_][\w-]{0,20})=",
                             text or ""):
            if m.group(1) not in out:
                out.append(m.group(1))
        return out[:6]

    def _candidates(self, base: str, text: str) -> list[tuple[str, str]]:
        """从页面里抽出「端点 URL + 参数」候选（去重、限量）。

        参数挂在不同路径上（`/item?id=`、`/download?file=`），所以不能把参数
        拼到首页去扫 —— 必须保留各自路径。
        """
        from urllib.parse import urljoin, urlparse, parse_qs

        out: list[tuple[str, str]] = []
        seen: set[str] = set()

        def push(url: str, param: str) -> None:
            key = f"{url}|{param}"
            if not url or not param or key in seen:
                return
            seen.add(key)
            out.append((url, param))

        # a) 链接/表单里的路径 + 查询参数
        for m in re.finditer(r'(?:href|action)\s*=\s*["\']([^"\']+)["\']', text or ""):
            raw = m.group(1)
            full = urljoin(base or "", raw)
            q = parse_qs(urlparse(full).query, keep_blank_values=True)
            for name in q:
                push(full, name)
        # b) 表单 input 的 name（同路径）
        for name in self.PARAM_RE.findall(text or ""):
            if name.lower() in {"action", "method", "type", "class", "href", "src"}:
                continue
            push(base, name)
        return out[:6]

    @staticmethod
    def _scan_outputs(tool_msgs: list[ToolMessage]) -> list[dict]:
        out = []
        for m in tool_msgs:
            txt = str(m.content or "")
            if '"signals"' not in txt:
                continue
            try:
                start = txt.index("{")
                data = json.loads(txt[start:])
            except Exception:
                continue
            if isinstance(data, dict) and "signals" in data:
                out.append(data)
        return out

    @staticmethod
    def _login_url(base: str, text: str) -> str:
        from urllib.parse import urljoin

        for m in re.finditer(r'(?:href|action)\s*=\s*["\']([^"\']*(?:login|signin)[^"\']*)["\']',
                             text or "", re.I):
            return urljoin(base or "", m.group(1))
        return ""

    @staticmethod
    def _facts_from_scans(scans: list[dict]) -> tuple[str, str]:
        """把 detectors 的发现汇总成一条事实（摘要, 详情）。"""
        lines: list[str] = []
        for s in scans:
            sig = s.get("signals") or {}
            for key in ("robots_disclosure", "exposed_path", "sensitive_file",
                        "missing_security_headers", "post_auth_access"):
                for d in (sig.get(key) or [])[:3]:
                    lines.append(f"{key}: {d}")
        if not lines:
            return "", ""
        summary = "侦察发现：" + "; ".join(x.split(": ", 1)[-1][:60] for x in lines[:3])
        return summary, "\n".join(lines)[:1500]

    @staticmethod
    def _findings_from_signals(scans: list[dict]) -> list[dict]:
        """把 detectors 的 signals 变成漏洞记录（证据来自真实响应）。"""
        found: list[dict] = []
        seen: set[str] = set()
        for s in scans:
            sig = s.get("signals") or {}
            url = s.get("url", "")
            for key, detail in sig.items():
                first = (detail or [""])[0]
                if key == "xss_reflected" and "xss" not in seen:
                    seen.add("xss")
                    found.append({"title": f"反射型 XSS（{s.get('param')} 参数未转义）",
                                  "severity": "medium",
                                  "evidence": f"URL={first}；payload 原样出现在 HTML 响应中；响应片段={first[:200]}"})
                elif key in {"sql_error", "sql_boolean_diff"} and "sqli" not in seen:
                    seen.add("sqli")
                    found.append({"title": "SQL 注入（参数拼接，布尔/报错可证）",
                                  "severity": "high",
                                  "evidence": f"检测器信号 {key}={first}；URL={url}"})
                elif key == "file_read" and "traversal" not in seen:
                    seen.add("traversal")
                    found.append({"title": "目录遍历（可读取 web 目录外文件）",
                                  "severity": "high",
                                  "evidence": f"URL={first}"})
                elif key == "idor_diff" and "idor" not in seen:
                    seen.add("idor")
                    found.append({"title": "越权访问（IDOR）：可读取他人对象",
                                  "severity": "high",
                                  "evidence": f"响应差异 {first}；URL={url}"})
                elif key == "weak_credential" and "weak_cred" not in seen:
                    seen.add("weak_cred")
                    post = (sig.get("post_auth_access") or [""])[0]
                    found.append({"title": "默认口令（admin 弱密码）可直接登录",
                                  "severity": "high",
                                  "evidence": f"{first}；登录后访问管理页：{post[:200]}"})
                elif key == "sensitive_file" and "exposure" not in seen:
                    seen.add("exposure")
                    found.append({"title": "敏感文件/备份可下载（信息泄露）",
                                  "severity": "medium",
                                  "evidence": f"{first}"})
        return found



# --------------------------------------------------------------------------- #
def build_chat_model(*, provider: str, model: str, api_key: str = "", base_url: str = "",
                     temperature: float = 0.2, timeout_s: int = 120) -> BaseChatModel:
    provider = (provider or "mock").lower()
    if provider == "mock":
        return MockChatModel()
    if provider in {"openai", "deepseek", "openai-compatible"}:
        from langchain_openai import ChatOpenAI
        return ChatOpenAI(model=model or "gpt-4o-mini", api_key=api_key or "sk-none",
                          base_url=base_url or None, temperature=temperature, timeout=timeout_s,
                          max_retries=0)
    if provider == "anthropic":
        try:
            from langchain_anthropic import ChatAnthropic
        except ImportError as e:  # pragma: no cover
            raise RuntimeError("请先 pip install langchain-anthropic") from e
        return ChatAnthropic(model=model or "claude-sonnet-4-5", api_key=api_key or None,
                             base_url=base_url or None, temperature=temperature,
                             timeout=timeout_s, max_retries=0)
    if provider == "gemini":
        try:
            from langchain_google_genai import ChatGoogleGenerativeAI
        except ImportError as e:  # pragma: no cover
            raise RuntimeError("请先 pip install langchain-google-genai") from e
        return ChatGoogleGenerativeAI(model=model or "gemini-2.5-pro", google_api_key=api_key or None,
                                      temperature=temperature, timeout=timeout_s, max_retries=0)
    raise RuntimeError(f"未知 provider: {provider}")
