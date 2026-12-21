"""Temporary acceptance tests for docs/359 oracle issues (no network, fake probes)."""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from qsight.core import oracle_fallback as ofb  # noqa: E402
from qsight.core import oracle_gate as gate  # noqa: E402
from qsight.core import oracle_auto_runtime as rt  # noqa: E402


class Ctx:
    def __init__(self, session_id: str = "sess-1", task_id: str = "task-1") -> None:
        self.session_id = session_id
        self.task_id = task_id
        self.extra: dict = {"task_id": task_id, "session_id": session_id}
        self.store = None
        self.policy = None
        self.settings = None

    @property
    def task_memo(self) -> dict:
        return self.extra.setdefault("_oracle_task_memo", {})


def bash_ok(command: str = "", **_kw) -> str:
    if "HIT" in command:
        return "[exit=0 5ms]\n--- stdout ---\nHIT\n"
    if "MISS" in command:
        return "[exit=0 5ms]\n--- stdout ---\nMISS\n"
    return "[exit=0 2ms]\n--- stdout ---\n"


def bash_unstable(command: str = "", **_kw) -> str:
    return "[exit=0 5ms]\n--- stdout ---\nSAME\n"


def no_probe(*_a, **_kw):
    raise AssertionError("probe must not be called")


CHECKED = []


def check(name: str, cond: bool, detail: str = "") -> None:
    CHECKED.append(name)
    print(("PASS " if cond else "FAIL ") + name + ((" :: " + detail) if detail else ""))
    if not cond:
        raise AssertionError(name + " :: " + detail)


async def test_validation_no_pollution() -> None:
    ctx = Ctx()
    out = await gate.run_oracle_tool(
        ctx, action="control", predicate="p", positive="", negative="n",
        oracle_type="bash", bash_probe=no_probe)
    check("control missing positive rejected", out.startswith("ERROR: 参数") and "positive/negative" in out, out[:120])
    check("control invalid leaves memo empty", list(ctx.task_memo.keys()) == [], repr(ctx.task_memo.keys()))

    out = await gate.run_oracle_tool(
        ctx, action="auto", predicate="p", positive="x", negative="",
        oracle_type="bash", bash_probe=no_probe)
    check("auto missing negative rejected", out.startswith("ERROR: 参数") and "positive/negative" in out, out[:120])
    check("auto invalid does not create plan/cache/gate",
          all(k not in ctx.task_memo for k in ("oracle_auto", "oracle_cache", "oracle_lab")),
          repr(ctx.task_memo.keys()))

    out = await rt.run_action(ctx, "plan", predicate="p", positive="x", negative="")
    check("plan missing negative rejected", out.startswith("ERROR: 参数"), out[:120])
    check("plan invalid leaves memo empty", list(ctx.task_memo.keys()) == [], repr(ctx.task_memo.keys()))

    # A valid plan first; then a partial auto call (positive only, no predicate) must
    # be rejected without replacing or mutating the existing plan.
    out = await rt.run_action(
        ctx, "plan", predicate="p", positive="echo HIT", negative="echo MISS",
        oracle_type="bash", match="HIT", modes="file")
    check("valid plan created", "plan 已建立" in out, out[:80])
    before = ctx.task_memo["oracle_auto"]["plan"]
    before_hash = gate.plan_hash(before)
    before_keys = sorted(ctx.task_memo.keys())
    out = await rt.run_action(ctx, "auto", positive="echo OTHER", oracle_type="bash", bash_probe=no_probe)
    check("partial auto without predicate rejected", out.startswith("ERROR: 参数") and "predicate" in out, out[:160])
    check("partial auto preserves existing plan state",
          gate.plan_hash(ctx.task_memo["oracle_auto"]["plan"]) == before_hash
          and sorted(ctx.task_memo.keys()) == before_keys
          and "oracle_cache" not in ctx.task_memo,
          repr(sorted(ctx.task_memo.keys())))
    check("resume with matching oracle_type accepted",
          rt.preflight_action(ctx, "auto", oracle_type="bash", retry=True) is None)
    check("resume with schema-default oracle_type accepted",
          rt.preflight_action(ctx, "auto", oracle_type="http", retry=True) is None)
    resume_bad = rt.preflight_action(ctx, "auto", modes="status,length", retry=True)
    check("resume with conflicting modes rejected",
          bool(resume_bad) and "predicate" in resume_bad, str(resume_bad)[:120])


async def test_control_cache_dedupe() -> None:
    ctx = Ctx("sess-cache", "task-cache")
    calls = {"n": 0}

    async def probe(**kw):
        calls["n"] += 1
        return bash_ok(kw.get("command", ""))

    kw = dict(action="control", predicate="p-cache", positive="echo HIT", negative="echo MISS",
              oracle_type="bash", match="HIT", repeats=3)
    out1 = await gate.run_oracle_tool(ctx, bash_probe=probe, **kw)
    check("control first run stable", "[Oracle Lab] stable" in out1 and calls["n"] == 6, f"calls={calls['n']} out={out1[:120]}")
    out2 = await gate.run_oracle_tool(ctx, bash_probe=probe, **kw)
    check("control duplicate_result returned", "duplicate_result" in out2 and calls["n"] == 6, f"calls={calls['n']} out={out2[:160]}")
    check("control duplicate says gate open", "oracle_gate_open=True" in out2, out2[:300])

    kw2 = dict(kw)
    kw2["predicate"] = "p-cache-2"
    out3 = await gate.run_oracle_tool(ctx, bash_probe=probe, **kw2)
    check("different predicate re-runs", "[Oracle Lab] stable" in out3 and calls["n"] == 12, f"calls={calls['n']}")

    kw3 = dict(kw)
    kw3["target"] = "/other"
    out4 = await gate.run_oracle_tool(ctx, bash_probe=probe, **kw3)
    check("different target re-runs", "[Oracle Lab] stable" in out4 and calls["n"] == 18, f"calls={calls['n']}")

    # Explicit retry=True is the one bounded fallback/revalidation allowance.
    out5 = await gate.run_oracle_tool(ctx, bash_probe=probe, retry=True, **kw)
    check("stable control explicit retry once", "[Oracle Lab] stable" in out5 and calls["n"] == 24, f"calls={calls['n']}")
    out5b = await gate.run_oracle_tool(ctx, bash_probe=probe, retry=True, **kw)
    check("stable control retry exhausted -> duplicate", "duplicate_result" in out5b and calls["n"] == 24, f"calls={calls['n']}")

    # Unstable plan: one explicit retry is allowed, then deduped again.
    unstable_kw = dict(kw)
    unstable_kw["predicate"] = "p-unstable"

    async def bad_probe(**kw):
        calls["n"] += 1
        return bash_unstable(kw.get("command", ""))

    out6 = await gate.run_oracle_tool(ctx, bash_probe=bad_probe, **unstable_kw)
    check("control unstable first run", "[Oracle Lab] unstable" in out6 and calls["n"] == 30, f"calls={calls['n']}")
    out7 = await gate.run_oracle_tool(ctx, bash_probe=bad_probe, **unstable_kw)
    check("control unstable duplicate", "duplicate_result" in out7 and calls["n"] == 30, f"calls={calls['n']}")
    out8 = await gate.run_oracle_tool(ctx, bash_probe=bad_probe, retry=True, **unstable_kw)
    check("control unstable explicit retry once", "[Oracle Lab] unstable" in out8 and calls["n"] == 36, f"calls={calls['n']}")
    out9 = await gate.run_oracle_tool(ctx, bash_probe=bad_probe, retry=True, **unstable_kw)
    check("control unstable retry exhausted -> duplicate", "duplicate_result" in out9 and calls["n"] == 36, f"calls={calls['n']}")


async def test_auto_cache_and_stable_gate() -> None:
    ctx = Ctx("sess-auto", "task-auto")
    calls = {"n": 0}

    async def probe(command="", **_kw):
        calls["n"] += 1
        return bash_ok(command)

    kw = dict(action="auto", predicate="auto-stable", positive="echo HIT", negative="echo MISS",
              oracle_type="bash", match="HIT", modes="file", repeats=3,
              chunk_size=2, max_chunks=1)
    out1 = await gate.run_oracle_tool(ctx, bash_probe=probe, **kw)
    n1 = calls["n"]
    check("auto first run stable + gate recorded",
          "[Oracle Auto] stable" in out1 and "gate_recorded=True" in out1, out1[:260])
    check("auto first run probed controls", n1 >= 6, f"calls={n1}")
    check("gate open after stable", gate.gate_is_open(ctx, {"local"}))
    rec = gate.oracle_records(ctx)[-1]
    check("stable record carries binding",
          bool(rec.get("fingerprint")) and bool(rec.get("plan_hash"))
          and rec.get("session_id") == "sess-auto" and bool(rec.get("epoch")),
          repr({k: rec.get(k) for k in ("fingerprint", "plan_hash", "session_id", "epoch")}))

    out2 = await gate.run_oracle_tool(ctx, bash_probe=probe, **kw)
    check("auto duplicate_result no re-run", "duplicate_result" in out2 and calls["n"] == n1,
          f"calls={calls['n']} vs {n1} out={out2[:200]}")
    check("auto duplicate reports open gate/live state",
          "gate_open_now=True" in out2 and "state=" in out2, out2[:400])

    out3 = await gate.run_oracle_tool(ctx, action="run", bash_probe=probe)
    check("action=run after auto is duplicate", "duplicate_result" in out3 and calls["n"] == n1,
          f"calls={calls['n']}")
    out3b = await gate.run_oracle_tool(ctx, bash_probe=probe, retry=True, **kw)
    n_retry = calls["n"]
    check("stable auto explicit retry once", "[Oracle Auto] stable" in out3b and n_retry > n1,
          f"calls={calls['n']}")
    out3c = await gate.run_oracle_tool(ctx, bash_probe=probe, retry=True, **kw)
    check("stable auto retry exhausted -> duplicate", "duplicate_result" in out3c and calls["n"] == n_retry,
          f"calls={calls['n']}")

    # A different plan for the same target/epoch must not reuse the old
    # plan's stable fingerprint.
    kw_other = dict(kw)
    kw_other["predicate"] = "auto-stable-other"
    kw_other["action"] = "plan"
    out_other = await gate.run_oracle_tool(ctx, bash_probe=no_probe, **kw_other)
    check("different plan same target closes old auto stable",
          "plan 已建立" in out_other and not gate.gate_is_open(ctx, {"local"}),
          out_other[:120])

    # New epoch/plan: old stable must not be mixed into the new plan's gate.
    kw_v2 = dict(kw)
    kw_v2["target_epoch"] = "build-v2"
    plan_kw = dict(kw_v2)
    plan_kw["action"] = "plan"
    out4 = await gate.run_oracle_tool(ctx, bash_probe=no_probe, **plan_kw)
    check("new epoch plan created", "plan 已建立" in out4, out4[:120])
    check("old-epoch stable no longer opens gate", not gate.gate_is_open(ctx, {"local"}))
    # The new plan shares target+predicate but a different plan hash -> not deduped.
    out5 = await gate.run_oracle_tool(ctx, bash_probe=probe, **kw_v2)
    check("new epoch auto runs fresh", "[Oracle Auto] stable" in out5 and calls["n"] > n1,
          f"calls={calls['n']}")


async def test_unstable_downgrades_stable_and_retry_limit() -> None:
    ctx = Ctx("sess-down", "task-down")
    calls = {"n": 0}
    mode = {"bad": False}

    async def probe(command="", **_kw):
        calls["n"] += 1
        return bash_unstable(command) if mode["bad"] else bash_ok(command)

    kw = dict(action="auto", predicate="down", positive="echo HIT", negative="echo MISS",
              oracle_type="bash", match="HIT", modes="file", repeats=3, chunk_size=1, max_chunks=1)
    out1 = await gate.run_oracle_tool(ctx, bash_probe=probe, **kw)
    check("setup stable", "[Oracle Auto] stable" in out1 and gate.gate_is_open(ctx, {"local"}), out1[:120])
    stable_fp = gate.oracle_records(ctx)[-1]["fingerprint"]
    n1 = calls["n"]
    mode["bad"] = True

    # Same exact auto args -> duplicate, not a free re-run.
    out_dup = await gate.run_oracle_tool(ctx, bash_probe=probe, **kw)
    check("unstable retry requires explicit retry / dedupe first",
          "duplicate_result" in out_dup and calls["n"] == n1, f"calls={calls['n']}")
    check("duplicate does not change gate state (still open)",
          "gate_open_now=True" in out_dup and gate.gate_is_open(ctx, {"local"}), out_dup[:300])

    # One explicit retry consumes the single fallback allowance and downgrades old stable.
    out2 = await gate.run_oracle_tool(ctx, bash_probe=probe, retry=True, **kw)
    check("explicit retry executes exactly once", calls["n"] > n1 and "[Oracle Auto] unstable" in out2,
          f"calls={calls['n']} out={out2[:260]}")
    check("later unstable revokes old stable", not gate.gate_is_open(ctx, {"local"}))
    records = gate.oracle_records(ctx)
    stable_rec = [r for r in records if r.get("fingerprint") == stable_fp]
    check("old stable record marked invalidated",
          bool(stable_rec) and stable_rec[0]["stable"] is False
          and stable_rec[0]["classification"] == "invalidated"
          and stable_rec[0].get("invalidated") is True,
          repr({k: stable_rec[0].get(k) for k in ("stable", "classification", "invalidated")}) if stable_rec else "none")
    check("downgrade record appended for same fingerprint",
          records[-1]["fingerprint"] == stable_fp and records[-1]["stable"] is False
          and records[-1].get("downgraded") is True, repr({k: records[-1].get(k) for k in ("fingerprint", "stable", "downgraded")}))
    check("unstable run reports gate_downgraded", "gate_downgraded=1" in out2, out2[:400])
    n2 = calls["n"]

    # Second explicit retry must not probe again.
    out3 = await gate.run_oracle_tool(ctx, bash_probe=probe, retry=True, **kw)
    check("second retry is refused/duplicate", calls["n"] == n2 and ("duplicate_result" in out3 or "已终止" in out3),
          f"calls={calls['n']} out={out3[:220]}")
    check("gate remains closed", not gate.gate_is_open(ctx, {"local"}))


async def test_cache_hydrates_fresh_plan_state() -> None:
    ctx = Ctx("sess-hydrate", "task-hydrate")
    calls = {"n": 0}

    async def probe(command="", **_kw):
        calls["n"] += 1
        return bash_ok(command)

    kw = dict(action="auto", predicate="hydrate", positive="echo HIT", negative="echo MISS",
              oracle_type="bash", match="HIT", modes="file", repeats=3, chunk_size=2, max_chunks=1)
    out1 = await gate.run_oracle_tool(ctx, bash_probe=probe, **kw)
    check("hydration setup stable", "[Oracle Auto] stable" in out1 and gate.gate_is_open(ctx, {"local"}), out1[:120])
    out_reset = await gate.run_oracle_tool(ctx, action="reset")
    check("reset clears auto state only", "已清除 oracle_auto" in out_reset and "oracle_auto" not in ctx.task_memo)
    plan_kw = dict(kw)
    plan_kw["action"] = "plan"
    out_plan = await gate.run_oracle_tool(ctx, bash_probe=no_probe, **plan_kw)
    check("plan after reset reuses cache hint", "plan 已建立" in out_plan and "缓存结果" in out_plan, out_plan[:200])
    n_before = calls["n"]
    out_run = await gate.run_oracle_tool(ctx, action="run", bash_probe=no_probe)
    check("run after plan is duplicate and hydrates stable state",
          "duplicate_result" in out_run and "current: stable=True" in out_run and calls["n"] == n_before,
          out_run[:400])
    out_ext = await gate.run_oracle_tool(ctx, action="extract", max_chunks=1, bash_probe=probe)
    check("extract works after hydrated duplicate", out_ext.startswith("[Oracle Auto] extract"),
          out_ext[:200])


async def test_gate_binding_fail_closed() -> None:
    ctx = Ctx("sess-bind", "task-bind")

    async def probe(command="", **_kw):
        return bash_ok(command)

    kw = dict(action="auto", predicate="bind", positive="echo HIT", negative="echo MISS",
              oracle_type="bash", match="HIT", modes="file", repeats=3, chunk_size=1, max_chunks=1)
    out = await gate.run_oracle_tool(ctx, bash_probe=probe, **kw)
    check("binding setup stable", "[Oracle Auto] stable" in out and gate.gate_is_open(ctx, {"local"}))
    rec = gate.oracle_records(ctx)[-1]

    # Wrong session context sharing the same memo must not open the gate.
    other = Ctx("sess-other", "task-bind")
    other.extra["_oracle_task_memo"] = ctx.task_memo
    check("session mismatch fails closed", not gate.gate_is_open(other, {"local"}))

    # Tampered fingerprint / missing binding fails closed on a fresh memo copy.
    import copy
    forged_memo = copy.deepcopy(ctx.task_memo)
    forged = forged_memo["oracle_lab"]["records"][-1]
    forged["fingerprint"] = "ofp_forged"
    ctx2 = Ctx("sess-bind", "task-bind")
    ctx2.extra["_oracle_task_memo"] = forged_memo
    check("fingerprint mismatch fails closed", not gate.gate_is_open(ctx2, {"local"}))

    # Directly injected legacy record (no fingerprint/epoch/session) is rejected.
    ctx3 = Ctx("sess-bind", "task-bind")
    ctx3.task_memo["oracle_lab"] = {"records": [{
        "predicate": "legacy", "stable": True, "positive_total": 3,
        "negative_total": 3, "scopes": ["local"], "at": rec["at"]}]}
    check("unbound legacy record fails closed", not gate.gate_is_open(ctx3, {"local"}))

    # A record appended through record_oracle is bound automatically and works.
    ctx4 = Ctx("sess-bind", "task-bind")
    gate.record_oracle(ctx4, {"predicate": "legacy", "stable": True, "positive_total": 3,
                              "negative_total": 3, "scopes": ["local"]})
    auto_bound = gate.oracle_records(ctx4)[-1]
    check("record_oracle auto-binds legacy record",
          bool(auto_bound.get("fingerprint")) and auto_bound.get("session_id") == "sess-bind"
          and gate.gate_is_open(ctx4, {"local"}),
          repr({k: auto_bound.get(k) for k in ("fingerprint", "epoch", "session_id", "target")}))

    # Directly appending a later unstable record for the same plan downgrades
    # the old stable record (even outside the runtime path).
    ctx5 = Ctx("sess-direct", "task-direct")
    base = {"predicate": "direct", "oracle_type": "bash", "template": "{payload}",
            "repeats": 3, "scopes": ["local"], "positive_total": 3, "negative_total": 3}
    gate.record_oracle(ctx5, {**base, "stable": True, "classification": "stable"})
    check("direct stable opens gate", gate.gate_is_open(ctx5, {"local"}))
    gate.record_oracle(ctx5, {**base, "stable": False, "classification": "unstable",
                              "positive_ok": 0, "negative_ok": 3})
    direct_recs = gate.oracle_records(ctx5)
    check("direct unstable downgrades old stable",
          not gate.gate_is_open(ctx5, {"local"})
          and direct_recs[0]["stable"] is False and direct_recs[0].get("invalidated") is True
          and direct_recs[0]["fingerprint"] == direct_recs[1]["fingerprint"],
          repr([(r.get("stable"), r.get("invalidated"), r.get("fingerprint")) for r in direct_recs]))

    # An auto plan for target A must not invalidate an unrelated target B's own
    # stable control record.
    ctx6 = Ctx("sess-cross", "task-cross")
    await rt.run_action(ctx6, "plan", predicate="target-A", positive="echo HIT",
                        negative="echo MISS", oracle_type="bash", match="HIT", modes="file")
    gate.record_oracle(ctx6, {"predicate": "target-B", "stable": True,
                              "positive_total": 3, "negative_total": 3,
                              "scopes": ["host-b.example"], "at": rec["at"]})
    check("unrelated target stable remains valid beside auto plan A",
          gate.gate_is_open(ctx6, {"host-b.example"}),
          repr([r.get("target") for r in gate.oracle_records(ctx6)]))


async def test_one_fallback_only() -> None:
    ctx = Ctx("sess-fb", "task-fb")
    plan = {
        "version": 1, "kind": "oracle_auto.plan", "session_id": "sess-fb",
        "target": "local", "target_epoch": "", "epoch": "oa1_" + "0" * 24,
        "predicate": "fb", "template": "{payload}", "repeats": 3,
        "mode_order": ["file"], "modes": {"file": {"rule": {"marker": "HIT"}}},
        "extraction": {},
    }
    # Use a real plan for fingerprint consistency.
    _p, st = rt._make_plan(ctx, dict(
        predicate="fb", positive="echo HIT", negative="echo MISS",
        oracle_type="bash", match="HIT", modes="file"))
    plan = st["plan"]
    result = {
        "stable": False, "code": "unstable", "exhausted": True,
        "mode": "", "reason": "positive controls did not separate",
        "verdict": {"stable": False, "positive_ok": 0, "positive_total": 3,
                    "negative_ok": 3, "negative_total": 3, "repeats": 3},
        "attempts": [{"mode": "file", "stable": False, "code": "positive_miss"}],
        "tried_modes": ["file"],
    }
    r1 = await ofb.respond_to_unstable(ctx, plan=plan, result=result, transport=st["transport"])
    na1 = r1["next_action"]
    check("first unstable allows one fallback",
          na1["kind"] == "switch_oracle" and na1["fallback_allowed"] is True
          and na1["fallbacks_used"] == 0 and na1["fallback_limit"] == 1
          and bool(na1["fallback_type"]), repr((na1["kind"], na1.get("fallback_type"), na1.get("fallbacks_used"))))
    r2 = await ofb.respond_to_unstable(ctx, plan=plan, result=result, transport=st["transport"])
    na2 = r2["next_action"]
    check("second unstable has no second fallback",
          na2["kind"] in ("block_hypothesis", "new_direction")
          and na2["fallback_allowed"] is False and na2["fallback_type"] == ""
          and na2["fallbacks_used"] == 1 and na2["fallback_limit"] == 1
          and "唯一一次 fallback 已用尽" in str(na2.get("reason") or ""),
          repr((na2["kind"], na2.get("fallback_type"), na2.get("fallbacks_used"), na2.get("reason"))))
    check("constant caps fallback at one",
          ofb.MAX_FALLBACKS_PER_HYPOTHESIS == 1 and ofb.MAX_FAILURES_PER_HYPOTHESIS == 2)


async def main() -> None:
    await test_validation_no_pollution()
    await test_control_cache_dedupe()
    await test_auto_cache_and_stable_gate()
    await test_unstable_downgrades_stable_and_retry_limit()
    await test_cache_hydrates_fresh_plan_state()
    await test_gate_binding_fail_closed()
    await test_one_fallback_only()
    print(f"\nALL {len(CHECKED)} CHECKS PASSED")


if __name__ == "__main__":
    asyncio.run(main())
