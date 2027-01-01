"""Worker/planner 上下文与成本优化回归测试（task-2）。

不跑真实 LLM、不读数据库：全部是纯函数/模板/配置断言。
"""

from __future__ import annotations

from pathlib import Path

from langchain_core.messages import AIMessage, HumanMessage, ToolMessage

from qsight.config import Settings
from qsight.core import agents
from qsight.core.adaptive_budget import (
    AdaptiveBudget,
    STOP,
    adaptive_terminal_stop,
    fit_context_sections,
)
from qsight.core.worker_context import (
    consecutive_blocked_steps,
    step_is_blocked,
    terminal_tool_accepted,
    tool_steps,
)
from qsight.prompts.renderer import render_system

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / "qsight" / "prompts" / "templates" / "worker.j2"


def _worker_vars(**over: object) -> dict:
    base = {
        "intent": "#1 GET http://1.2.3.4/api 探测接口与参数",
        "assets": "url:http://1.2.3.4",
        "constraints": "## 授权边界（先看这个再决定打哪）\n- 允许 URL 前缀：http://1.2.3.4",
        "max_steps": 20,
        "prior": "- #1 示例事实",
        "skills": "可用技能（load_skill 取正文）：api-recon",
        "playbook": "",
        "chain": "",
        "script": "",
        "recent": "",
        "mode": "assessment",
        "success_criteria": "至少验证一个可复现漏洞并写 finding",
        "tool_hint": "## 首选工具\n- probe_matrix",
    }
    base.update(over)
    return base


# --------------------------------------------------------------------------- #
# 1) worker 静态 prompt 压缩
# --------------------------------------------------------------------------- #
def test_worker_template_is_compressed_but_keeps_critical_guidance() -> None:
    tmpl = TEMPLATE.read_text(encoding="utf-8")
    # 基线（git HEAD）：11533 字符 / 23570 字节；压缩后应显著小于基线。
    assert len(tmpl) <= 9_500, f"worker.j2 仍过长：{len(tmpl)} chars"
    rendered = render_system("worker", _worker_vars())
    assert len(rendered) <= 9_500, f"rendered worker prompt 仍过长：{len(rendered)} chars"
    # 保留：安全/围栏、凭据、证据/完成、核心动作、模式/标准/工具提示。
    for must in (
        "边界（红线）",
        "安全围栏",
        "repeat_blocked",
        "report_finding",
        "record_fact",
        "insert_assets",
        "finish_intent",
        "evidence_exchange_ids",
        "evidence_quotes",
        "verify_finding(result=\"verified\")",
        "完成标准",
        "至少验证一个可复现漏洞并写 finding",
        "## 首选工具",
        "probe_matrix",
        "步数预算 20",
        "可用技能",
        "操作约束",
    ):
        assert must in rendered, f"worker prompt 丢失关键内容：{must}"
    # 旧的 planner-only 长段（结构化战役计划字段/chain 处理）不应再占 worker 上下文。
    assert "primary_objective" not in rendered
    assert rendered.count("## 边界（红线）") == 1


def test_worker_prompt_renders_mode_and_all_dynamic_slots() -> None:
    v = _worker_vars(mode="flag", success_criteria="提交全部 flag", script="## 剧本\n1) 2)",
                   chain="## 链\nstep", recent="## 最近入口\n- /api", playbook="## 打法\n- x")
    out = render_system("worker", v)
    for must in ("任务模式：Flag-first", "提交全部 flag", "## 剧本", "## 链", "## 最近入口",
                 "## 打法", "## 本次意图", "## 锚定资产", "## 本任务已确认事实"):
        assert must in out


# --------------------------------------------------------------------------- #
# 2) worker 工具按需路由
# --------------------------------------------------------------------------- #
def test_hints_routing_is_a_subset_of_profile_and_keeps_core() -> None:
    summaries = [
        "查看首页与 /admin 页面权限",             # 通用页面
        "盲注逐字符提取 /search 的数据库内容",     # oracle 信号
        "上传 webshell 到 /upload.php 并验证",     # 文件上传
        "审查 JWT token 会话令牌的签名校验",       # jwt
        "GET /api/login 探测接口字段与响应差异",   # API / diff
        "使用 sqlmap 对 /item?id=1 做 SQL 注入",   # sqlmap
        "对比 /a /b /c 的响应差异",               # diff_responses
    ]
    for s in summaries:
        hints = agents.worker_tools_for(s, routing="hints")
        profile = agents.worker_tools_for(s, routing="profile")
        assert len(hints) <= len(profile), s
        assert len(hints) == len(set(hints)), "工具不应重复"
        assert set(agents.T_WORKER_CORE) <= set(hints)
        assert set(agents.T_WORKER_ALWAYS) <= set(hints)
        assert set(hints) <= set(agents.T_WORKER)


def test_run_oracle_is_no_longer_unconditional_but_signals_bind_it() -> None:
    # 基线：worker._model_for 曾无条件 allow.add("run_oracle")，每次多付 ~6.3K 字符 schema。
    generic = agents.worker_tools_for("查看 /admin 页面权限", routing="hints")
    assert "run_oracle" not in generic
    for s in ("盲注逐字符提取 /search 的数据",
              "布尔盲注 oracle：响应回显逐位提取",
              "对登录接口做 SQL 注入，payload 对照",
              "读取 /flag 输出内容"):
        assert "run_oracle" in agents.worker_tools_for(s, routing="hints"), s


def test_profile_only_tools_are_reachable_by_hints() -> None:
    gated = set(agents._PROFILE_GATED_TOOLS)
    assert gated <= set(agents.T_WORKER)
    assert "upload_file" in gated and "jwt_tool" in gated and "diff_responses" in gated
    checks = {
        "上传 webshell 到 /upload.php": "upload_file",
        "审查 JWT token 的签名校验": "jwt_tool",
        "对比 /a 与 /b 的响应差异": "diff_responses",
        "对 /item?id=1 做 SQL 注入（sqlmap）": "sqlmap_scan",
        "扫描 /admin 越权遍历": "http_scan",
        "列出 /api 的字段与 JSON 格式": "probe_api",
    }
    for s, tool in checks.items():
        assert tool in agents.worker_tools_for(s, routing="hints"), f"{tool} 未按需放行：{s}"
    # profile 模式保留旧行为：按意图形态常驻整套 profile。
    prof = agents.worker_tools_for("查看首页", routing="profile")
    assert {"http_scan", "port_scan", "probe_format", "probe_variants",
            "discover_endpoints", "harvest_frontend"} <= set(prof)


# --------------------------------------------------------------------------- #
# 3) worker 早停/空转纯函数
# --------------------------------------------------------------------------- #
def _tool_step(name: str, content: str, call_id: str) -> list:
    return [
        AIMessage(content="", tool_calls=[{"name": name, "args": {}, "id": call_id, "type": "tool_call"}]),
        ToolMessage(content=content, name=name, tool_call_id=call_id),
    ]


def test_terminal_tool_accepted_only_when_self_eval_landed() -> None:
    msgs = [HumanMessage("开始"), *_tool_step("finish_intent", "已记录：done=True", "1")]
    assert terminal_tool_accepted(msgs, {"done": True}) == "finish_intent"
    assert terminal_tool_accepted(msgs, {"done": False, "blocked_by": "x"}) == "finish_intent"
    # 门禁拒绝 / 判据降级：不早停，给模型一次补证机会。
    assert terminal_tool_accepted(msgs, {}) == ""
    assert terminal_tool_accepted(msgs, {"done": False, "downgraded": True}) == ""
    # 非终态工具（即使 self_eval 存在——例如沿用旧 ctx）不触发。
    hp = [*_tool_step("http_request", "200 OK", "1")]
    assert terminal_tool_accepted(hp, {"done": True}) == ""
    kill = [*_tool_step("kill_work", "已结束本意图（blocked）", "2")]
    assert terminal_tool_accepted(kill, {"done": False, "blocked_by": "x"}) == "kill_work"


def test_consecutive_blocked_steps_and_reset_on_success() -> None:
    blocked = ("[已拦·安全围栏] 拒绝", "pre_block:同一形状 ×8", "暂不记为完成：no_increment",
               "[Oracle Lab] 已拦截")
    for content in blocked:
        assert step_is_blocked([("http_request", content)])
    # 同一步里只要有一个有效结果就不算空转。
    assert not step_is_blocked([("http_request", "200 OK"), ("http_request", "pre_block")])

    msgs = [HumanMessage("开始")]
    for i in range(3):
        msgs += _tool_step("http_request", "[已拦·安全围栏] 拒绝", f"b{i}")
    assert consecutive_blocked_steps(msgs) == 3
    # 中途出现有效结果 → 最近连续计数清零。
    msgs += _tool_step("http_request", "200 OK 页面内容", "ok")
    assert consecutive_blocked_steps(msgs) == 0
    msgs += _tool_step("http_request", "pre_block:同一形状 ×8", "b9")
    assert consecutive_blocked_steps(msgs) == 1
    # 当前刚返回、尚未执行工具的 AI 消息不计入已完成步。
    msgs.append(AIMessage(content="", tool_calls=[{"name": "http_request", "args": {}, "id": "new",
                                                   "type": "tool_call"}]))
    assert consecutive_blocked_steps(msgs) == 1


def test_tool_steps_groups_newest_first() -> None:
    msgs = [HumanMessage("开始"), *_tool_step("a", "A", "1"), *_tool_step("b", "B", "2")]
    steps = tool_steps(msgs)
    assert [s[0][0] for s in steps] == ["b", "a"]
    assert steps[0][0][1] == "B"


# --------------------------------------------------------------------------- #
# 4) planner section-level 预算
# --------------------------------------------------------------------------- #
def _section(heading: str, body: str) -> str:
    return f"## {heading}\n{body}"


def _long_planner_text() -> str:
    hist = _section("历史事实（已折叠，需要细节用 expand_digest 展开）",
                    "历史事实行：/api/v1/order 404\n" * 140)
    ledger = _section("利用账本（前几轮试过什么/卡在哪/下一步）",
                      "账本：尝试 SQL 注入但被 WAF 拦\n" * 110)
    cards = _section("相关手法卡（通用经验；只在本条意图内参考）",
                     "通用经验：先读 JS 再猜路径\n" * 80)
    assets = _section("资产", "http://10.0.0.1:8080 " * 220)
    gate = _section("完成门禁（系统实时计算；以下未通过前任务不会收口）",
                    "- [assessment] 高危 finding #12 未 verified+proof\n" * 8)
    cred = _section("凭据状态提醒（系统事实，优先于历史意图/事实）",
                    "- #605 admin（candidate）不是有效认证会话\n" * 5)
    pinned_card = _section("当前事实状态卡（高优先级；同一状态以最新为准）",
                           "- [active] finding:0 / finding_state = verified/proof\n" * 10)
    hints = _section("人工新增提示", "- 只测 /admin 与 /files 两个入口\n" * 3)
    goals = _section("目标", "证明 /files 目录遍历并取到敏感数据\n" * 6)
    blocked = _section("被拦/已耗尽 ledger（状态，不是建议）",
                       "- 最近被拦 12 条；已耗尽 family：`/files`\n" * 8)
    # 关键：人工提示/门禁/凭据/状态卡刻意放在长段之后，验证不是"切尾部"。
    return "\n\n".join(["你是 QSight 的规划者。只产出意图或目标判定。",
                        goals, assets, hist, ledger, cards, blocked,
                        gate, cred, pinned_card, hints])


def test_section_budget_keeps_pinned_and_compresses_low_value() -> None:
    raw = _long_planner_text()
    out, rep = fit_context_sections(raw, max_chars=12_000, low_cap_chars=600,
                                    medium_cap_chars=1_000, high_cap_chars=2_000)
    assert rep["changed"] is True
    assert len(out) <= 12_000
    # 固定保留：即使排在最后也不被尾部截断。
    for must in ("## 完成门禁", "## 凭据状态提醒", "## 当前事实状态卡", "## 人工新增提示",
                 "## 目标", "## 被拦/已耗尽 ledger"):
        assert must in out, f"关键段落被截掉：{must}"
    # 低价值长段压成摘要，但仍保留标题与可读摘要（不是删除）。
    for head in ("## 历史事实", "## 利用账本", "## 相关手法卡"):
        assert head in out
    assert "已压缩：原" in out
    comp_heads = {c["heading"] for c in rep["compressed"]}
    assert any("历史事实" in h for h in comp_heads)
    assert any("利用账本" in h for h in comp_heads)
    # pinned 段落不被压缩。
    pinned_after = {c["heading"] for c in rep["compressed"]}
    assert "完成门禁（系统实时计算；以下未通过前任务不会收口）" not in pinned_after
    assert "人工新增提示" not in pinned_after
    # 输出保持原始顺序（目标在资产/历史事实之前，人工提示在最后）。
    assert out.index("## 目标") < out.index("## 资产") < out.index("## 历史事实")
    assert out.index("## 历史事实") < out.index("## 人工新增提示")
    assert "section 预算" in out
    assert rep["fitted_chars"] == len(out)


def test_section_budget_proactively_caps_low_value_under_hard_cap() -> None:
    raw = _long_planner_text()
    assert len(raw) > 10_000
    out, rep = fit_context_sections(raw, max_chars=32_000, low_cap_chars=900)
    # 未超 32K，但低价值长段已被压成摘要，给关键内容腾空间。
    assert rep["changed"] is True and len(out) < len(raw)
    assert len(out) <= 32_000
    assert "## 历史事实" in out and "已压缩：原" in out
    assert "## 完成门禁" in out
    # 标题/摘要仍在，且低价值段不再占据原文长度。
    hist = out.split("## 历史事实", 1)[1].split("\n## ", 1)[0]
    assert len(hist) < 1_200


def test_section_budget_handles_extreme_overflow_and_order() -> None:
    huge_low = _section("历史经验（相关度达标；不适用就忽略）", "历史经验长文本\n" * 500)
    huge_mid = _section("攻击树 / 状态机", "状态机节点\n" * 500)
    huge_high = _section("近期事实", "近期事实行\n" * 600)
    pinned = _section("人工新增提示", "- 必须保留的人工提示\n")
    raw = "\n\n".join([huge_low, huge_mid, huge_high, pinned])
    out, rep = fit_context_sections(raw, max_chars=3_000, low_cap_chars=300,
                                    medium_cap_chars=500, high_cap_chars=700)
    assert len(out) <= 3_000
    assert "## 人工新增提示" in out and "必须保留的人工提示" in out
    assert "section 预算" in out
    assert rep["dropped"] or rep["compressed"]
    # 即使极端压缩，输出顺序仍与原文一致。
    idx = [out.find(h) for h in ("## 历史经验", "## 攻击树", "## 近期事实", "## 人工新增提示")]
    present = [i for i in idx if i >= 0]
    assert present == sorted(present)


def test_section_budget_noop_and_empty() -> None:
    raw = "## 目标\nG\n\n## 人工新增提示\n- x"
    out, rep = fit_context_sections(raw, max_chars=32_000)
    assert out == raw and rep["changed"] is False
    assert fit_context_sections("", max_chars=32_000)[0] == ""
    assert fit_context_sections("没有标题的短文本", max_chars=32_000)[0] == "没有标题的短文本"
    # 无标题的超长块也必须遵守硬上限（不会原样返回 > max_chars 的文本）。
    long_blob = "没有标题的长文本行\n" * 2_000
    out2, rep2 = fit_context_sections(long_blob, max_chars=1_000)
    assert len(out2) <= 1_000 and rep2["changed"] is True


# --------------------------------------------------------------------------- #
# 5) 预算/终止：默认不硬停；显式配置后 STOP 可落终态
# --------------------------------------------------------------------------- #
def test_budget_config_defaults_are_safe() -> None:
    from qsight.config_view import EDITABLE

    f = Settings.model_fields
    assert f["planner_context_max_chars"].default == 32_000
    assert f["planner_context_section_budget"].default is True
    # 预算默认不限制：0 表示不设 token / LLM 调用 / 墙钟上限。
    assert f["task_token_budget"].default == 0
    assert f["task_max_llm_calls"].default == 0
    assert f["task_timeout_s"].default == 0
    assert f["adaptive_stop_action"].default == "stop"       # 默认：停滞 8 轮以 budget_exhausted 收口
    assert f["task_budget_hard"].default is False
    assert f["worker_tool_routing"].default == "hints"
    assert f["worker_terminal_early_stop"].default is True
    assert f["worker_stall_blocked_steps"].default == 4
    assert f["worker_stall_min_steps"].default == 8
    # 设置页可改的预算/收敛字段必须全部通过后端白名单，否则前端保存会被静默丢弃。
    for key in (
        "task_token_budget", "task_max_llm_calls", "task_timeout_s", "task_budget_hard",
        "adaptive_budget_enabled", "adaptive_wrapup_ratio", "adaptive_stop_action",
        "adaptive_stagnation_rounds", "adaptive_stagnation_stop_rounds",
    ):
        assert key in EDITABLE


def test_effective_view_shows_budget_and_still_hides_secrets() -> None:
    from qsight.config_view import _is_secret, effective

    # token 预算/数量不是凭据：排查预算是否生效时必须能看到真实数值。
    assert _is_secret("task_token_budget") is False
    assert _is_secret("adaptive_token_budget") is False
    assert _is_secret("planner_max_tokens") is False
    assert _is_secret("llm_api_key") is True
    assert _is_secret("jwt_secret") is True
    assert _is_secret("bench_token") is True

    rows = effective(Settings(), {}, runtime={"task_token_budget": 123, "llm_api_key": "sk-test"})
    assert rows["task_token_budget"]["value"] == 123
    assert rows["task_token_budget"]["source"] == "runtime"
    assert rows["llm_api_key"]["value"] == "<hidden>"


def test_adaptive_stop_only_becomes_terminal_when_configured() -> None:
    ab = AdaptiveBudget(task_id="t_x", token_budget=100, time_budget_s=0, enabled=True)
    ab.record_tokens(150)
    assert ab.evaluate() == STOP
    memo = {"adaptive_budget": ab.state}
    # 默认 converge：只置位（由调用方写 memo["converge"]），不落终态。
    assert adaptive_terminal_stop(memo, action="converge") == (False, "")
    ok, reason = adaptive_terminal_stop(memo, action="stop")
    assert ok is True and reason == "token_budget"
    # wrapup 决策不触发终态；stop 配置下没有 stop 也不触发。
    ab2 = AdaptiveBudget(task_id="t_y", token_budget=100, time_budget_s=0, enabled=True)
    ab2.record_tokens(85)
    assert ab2.evaluate() != STOP
    assert adaptive_terminal_stop({"adaptive_budget": ab2.state}, action="stop") == (False, "")
    assert adaptive_terminal_stop({}, action="stop") == (False, "")


def test_operator_resume_clears_stop_so_task_does_not_immediately_reend() -> None:
    from types import SimpleNamespace

    from qsight.engine.runner import TaskRunner

    runner = object.__new__(TaskRunner)
    runner.ctx = SimpleNamespace(extra={"task_memo": {
        "adaptive_budget": {"decision": "stop", "stagnation_rounds": 8, "rounds": 5},
        "converge": True,
    }})
    runner._adaptive = None
    TaskRunner._reset_adaptive_for_operator(runner)
    memo = runner.ctx.extra["task_memo"]
    assert memo["adaptive_budget"]["decision"] == "continue"
    assert memo["adaptive_budget"]["stagnation_rounds"] == 0
    assert memo["adaptive_budget"]["rounds"] == 5      # 保留已用轮次/预算
    assert "converge" not in memo


def test_hard_token_budget_stops_at_plan_boundary_only_when_enabled() -> None:
    import asyncio
    from types import SimpleNamespace

    from qsight.core.adaptive_budget import hard_token_budget_stop

    class _Store:
        def __init__(self, tokens: int) -> None:
            self.tokens = tokens

        async def _fetchone(self, sql, params=()):
            return {"t": self.tokens}

    settings = SimpleNamespace(task_token_budget=100, task_budget_hard=True)
    assert asyncio.run(hard_token_budget_stop(_Store(99), "t", settings)) == (False, 99, 100)
    assert asyncio.run(hard_token_budget_stop(_Store(100), "t", settings)) == (True, 100, 100)
    assert asyncio.run(hard_token_budget_stop(_Store(150), "t", settings)) == (True, 150, 100)
    # 未启用硬停 / 已达成目标 / 未配置预算时不能擅自结束任务。
    soft = SimpleNamespace(task_token_budget=100, task_budget_hard=False)
    assert asyncio.run(hard_token_budget_stop(_Store(150), "t", soft))[0] is False
    assert asyncio.run(hard_token_budget_stop(
        _Store(150), "t", settings, goals_done=True))[0] is False
    assert asyncio.run(hard_token_budget_stop(
        _Store(150), "t", SimpleNamespace(task_token_budget=0, task_budget_hard=True)))[0] is False


# --------------------------------------------------------------------------- #
# 6) task-6：planner 重新看到 token 预算（79% 静默 / 80% 软收尾 / 100% converge）
# --------------------------------------------------------------------------- #
class _TokenStore:
    """budget_state 只读 llm_records 的 SUM(prompt_tokens+completion_tokens)。"""

    def __init__(self, tokens: int) -> None:
        self.tokens = tokens

    async def _fetchone(self, sql, params=()):
        return {"t": self.tokens}


def test_budget_state_soft_wrapup_at_80_percent_and_converge_at_100() -> None:
    import asyncio
    from types import SimpleNamespace

    from qsight.graphs.planner_context import budget_state

    settings = SimpleNamespace(task_token_budget=100, adaptive_wrapup_ratio=0.8)
    # 79%：不提示、不收敛（默认行为不变）。
    assert asyncio.run(budget_state(_TokenStore(79), "t", settings)) == ("", False)
    # 80%：开始软收尾提示，但还不置 converge。
    note80, converge80 = asyncio.run(budget_state(_TokenStore(80), "t", settings))
    assert note80 and "token 预算" in note80 and "80" in note80
    assert "收尾" in note80 and "不开新" in note80
    assert converge80 is False
    # 100%：提示用尽并要求收敛；硬停仍由 task.py 的 hard_token_budget_stop 负责。
    note100, converge100 = asyncio.run(budget_state(_TokenStore(100), "t", settings))
    assert note100 and "100" in note100 and "已用尽" in note100
    assert converge100 is True
    # 越过 100%（真实任务 6M 预算 → 7.53M）：继续提示且 converge。
    note150, converge150 = asyncio.run(budget_state(_TokenStore(150), "t", settings))
    assert note150 and "150" in note150 and converge150 is True
    # 未配置预算：保持旧行为（空提示、不收敛）。
    no_budget = SimpleNamespace(task_token_budget=0)
    assert asyncio.run(budget_state(_TokenStore(999), "t", no_budget)) == ("", False)
    # 不显式配 adaptive_wrapup_ratio 时按默认 0.8 触发。
    default_ratio = SimpleNamespace(task_token_budget=100)
    assert asyncio.run(budget_state(_TokenStore(79), "t", default_ratio)) == ("", False)
    assert asyncio.run(budget_state(_TokenStore(80), "t", default_ratio))[0] != ""
    # 可配置 wrapup 比例（0.5 → 50 触发；49 不触发）。
    half = SimpleNamespace(task_token_budget=100, adaptive_wrapup_ratio=0.5)
    assert asyncio.run(budget_state(_TokenStore(49), "t", half)) == ("", False)
    assert asyncio.run(budget_state(_TokenStore(50), "t", half))[0] != ""
    # 真实 6M 配置的边界：5.99M 只提示、6M 收敛。
    real = SimpleNamespace(task_token_budget=6_000_000, adaptive_wrapup_ratio=0.8)
    assert asyncio.run(budget_state(_TokenStore(5_990_000), "t", real))[1] is False
    assert asyncio.run(budget_state(_TokenStore(6_000_000), "t", real))[1] is True
