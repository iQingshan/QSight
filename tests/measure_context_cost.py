"""量化 before/after（不跑真实 LLM，只读本地 DB；可重复运行）。

用法（在仓库根目录）::

    python tests/measure_context_cost.py --task t_1a2c76cf68f

测量项：
1. worker.j2 静态模板/渲染后的字符数与 tiktoken 估算 tokens（before = git HEAD，after = 工作区）；
2. worker 工具绑定：旧 profile 路由（+ 无条件 run_oracle）vs 新 hints 路由，在真实意图文本上的
   平均工具数 / schema 字符数 / schema tokens；
3. 终态工具早停收益：当前任务里"第一次 finish_intent 被接受之后"仍发生的 worker LLM 调用数
   与 prompt_tokens（这些调用在新逻辑下会被跳过）；
4. planner section 预算：对 DB 里存留的 planner 请求（注意 llm_records.request 有 24K 存储截断）
   跑 fit_context_sections，显示压缩/省略明细。

DB 不存在时跳过 2/3/4，仅报告模板与 schema 数字。
"""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import statistics
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from qsight.config import Settings  # noqa: E402
from qsight.core import agents as A  # noqa: E402
from qsight.core.adaptive_budget import fit_context_sections  # noqa: E402
from qsight.core.tools import ToolContext, build_worker_tools  # noqa: E402
from qsight.prompts.renderer import render_system  # noqa: E402


def _tokens() -> object:
    try:
        import tiktoken  # type: ignore

        enc = tiktoken.get_encoding("cl100k_base")
        return lambda s: len(enc.encode(str(s or "")))
    except Exception:
        return lambda s: max(0, len(str(s or "")) // 3)


def _sample_vars() -> dict:
    return {
        "intent": "#1 GET http://1.2.3.4/api 探测接口与参数", "assets": "url:http://1.2.3.4",
        "constraints": "## 授权边界（先看这个再决定打哪）\n- 允许 URL 前缀：http://1.2.3.4",
        "max_steps": 20, "prior": "- #1 示例事实", "skills": "可用技能（load_skill 取正文）：api-recon",
        "playbook": "", "chain": "", "script": "", "recent": "", "mode": "general",
        "success_criteria": "", "tool_hint": "",
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default=str(ROOT / "data" / "qsight.db"))
    ap.add_argument("--task", default="t_1a2c76cf68f")
    args = ap.parse_args()
    tok = _tokens()
    print("=" * 78)
    print("worker.j2 静态模板")
    current = (ROOT / "qsight" / "prompts" / "templates" / "worker.j2").read_text(encoding="utf-8")
    old = ""
    try:
        old = subprocess.check_output(
            ["git", "show", "HEAD:qsight/prompts/templates/worker.j2"], cwd=str(ROOT),
            stderr=subprocess.DEVNULL).decode("utf-8")
    except Exception as exc:
        print(f"  (无法从 git HEAD 读取旧模板: {type(exc).__name__}; 只报当前值)")
    for label, tmpl in (("before(git HEAD)", old), ("after(current)", current)):
        if not tmpl:
            continue
        rendered = render_system("worker", _sample_vars(), override=tmpl)
        print(f"  {label:18s}: file {len(tmpl):6d} chars / {len(tmpl.encode('utf-8')):6d} bytes; "
              f"rendered {len(rendered):6d} chars; ~{tok(rendered):5d} tokens(cl100k)")
    if old:
        r_old = render_system("worker", _sample_vars(), override=old)
        r_new = render_system("worker", _sample_vars(), override=current)
        print(f"  delta: chars {len(r_old)} → {len(r_new)} ({len(r_new) - len(r_old):+d}, "
              f"{(len(r_new) - len(r_old)) / len(r_old) * 100:+.1f}%); "
              f"tokens {tok(r_old)} → {tok(r_new)} ({tok(r_new) - tok(r_old):+d})")

    print("=" * 78)
    print("worker 工具 schema（按当前 T_WORKER，schema = OpenAI function JSON）")
    settings = Settings(_env_file=None)
    tools = build_worker_tools(ToolContext(store=None, task_id="t_measure", settings=settings,
                                           workdir="."))
    from langchain_core.utils.function_calling import convert_to_openai_tool

    size = {t.name: len(json.dumps(convert_to_openai_tool(t), ensure_ascii=False)) for t in tools}
    stok = {t.name: tok(json.dumps(convert_to_openai_tool(t), ensure_ascii=False)) for t in tools}
    print(f"  catalog tools: {len(tools)}; total schema {sum(size.values())} chars")
    print(f"  T_WORKER={len(A.T_WORKER)}; T_WORKER_CORE={len(A.T_WORKER_CORE)}; "
          f"T_WORKER_ALWAYS={len(A.T_WORKER_ALWAYS)}; profile-gated={len(A._PROFILE_GATED_TOOLS)}")

    db = Path(args.db)
    if not db.exists():
        print(f"  (DB 不存在: {db}；跳过真实意图统计)")
        return 0
    conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    tid = args.task
    rows = conn.execute(
        "SELECT id, summary FROM exploration_nodes WHERE task_id=? AND kind='intent'", (tid,)
    ).fetchall()
    if rows:
        print(f"  task={tid} intents={len(rows)}")

        def stats(mode: str, oracle: bool) -> tuple[float, float, float]:
            ns, cs, ts = [], [], []
            for r in rows:
                names = list(dict.fromkeys(A.worker_tools_for(r["summary"] or "", routing=mode)))
                if oracle:
                    names = list(dict.fromkeys(names + ["run_oracle"]))
                ns.append(len(names))
                cs.append(sum(size.get(n, 0) for n in names))
                ts.append(sum(stok.get(n, 0) for n in names))
            return statistics.mean(ns), statistics.mean(cs), statistics.mean(ts)

        old_s = stats("profile", True)
        new_s = stats("hints", False)
        print("  before profile+always-oracle: avg tools %.1f; schema %.0f chars; ~%.0f tokens"
              % old_s)
        print("  after  hints              : avg tools %.1f; schema %.0f chars; ~%.0f tokens"
              % new_s)
        print("  delta: tools %+.1f; chars %+.0f (%.1f%%); tokens %+.0f (%.1f%%)"
              % (new_s[0] - old_s[0], new_s[1] - old_s[1],
                 (new_s[1] - old_s[1]) / old_s[1] * 100 if old_s[1] else 0,
                 new_s[2] - old_s[2], (new_s[2] - old_s[2]) / old_s[2] * 100 if old_s[2] else 0))

        # 3) 终态早停收益：first accepted finish_intent 之后的 worker 调用。
        first = {
            r["intent_id"]: r["t"].replace("T", " ")[:19]
            for r in conn.execute(
                "SELECT intent_id, MIN(created_at) t FROM tool_runs WHERE task_id=? AND "
                "tool='finish_intent' AND ok=1 GROUP BY intent_id", (tid,))
        }
        calls = toks = 0
        for iid, t in first.items():
            row = conn.execute(
                "SELECT COUNT(*) n, COALESCE(SUM(prompt_tokens),0) t FROM llm_records "
                "WHERE task_id=? AND role='worker' AND intent_id=? AND ts>?", (tid, iid, t)
            ).fetchone()
            calls += int(row["n"] or 0)
            toks += int(row["t"] or 0)
        tw = conn.execute(
            "SELECT COUNT(*) n, COALESCE(SUM(prompt_tokens),0) t FROM llm_records "
            "WHERE task_id=? AND role='worker'", (tid,)).fetchone()
        print("  early-stop: intents with accepted finish_intent=%d" % len(first))
        print("    worker calls AFTER first accepted finish: %d / %d (%.1f%%), "
              "prompt_tokens %d / %d (%.1f%%) → 新逻辑下可跳过"
              % (calls, int(tw["n"] or 0), calls / max(1, int(tw["n"] or 0)) * 100,
                 toks, int(tw["t"] or 0), toks / max(1, int(tw["t"] or 0)) * 100))

        # 4) planner section 预算（DB request 只保留前 24000 字符；做下界演示）。
        pr = conn.execute(
            "SELECT id, prompt_chars, request FROM llm_records WHERE task_id=? AND "
            "role='planner' ORDER BY id DESC LIMIT 1", (tid,)).fetchone()
        if pr and pr["request"]:
            raw = str(pr["request"])
            out, rep = fit_context_sections(raw, max_chars=32_000, low_cap_chars=900,
                                            medium_cap_chars=2_000, high_cap_chars=4_000)
            print("  planner section budget (latest stored request; stored truncated to %d chars; "
                  "full prompt_chars=%s):" % (len(raw), pr["prompt_chars"]))
            print("    %d → %d chars; compressed=%s; dropped=%s; pinned=%s"
                  % (len(raw), len(out), [(c["heading"][:18], c["before"], c["after"])
                                          for c in rep["compressed"]],
                     rep["dropped"], rep["pinned_kept"][:6]))
    else:
        print(f"  (task={tid} 没有意图；用 --task 指定其它任务)")
    conn.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
