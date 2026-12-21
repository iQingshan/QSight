"use client";

import { useEffect, useMemo, useState } from "react";
import { api } from "@/lib/api";
import { Card, Empty, Icon, relTime, useToast } from "@/components/ui";

const DIFF_LABEL: Record<string, string> = {
  solved: "解出", running: "运行中", unfinished: "未完成", infra: "环境/重启",
  tokens: "tokens", findings: "发现", verified: "已确认", impact: "影响证明",
  report: "报告", goals: "Goal", open_goals: "未收口 Goal", events: "事件",
  verified_rate: "verified 率", impact_rate: "impact 率", report_rate: "report 率",
  auto_intents: "自动意图", intents: "意图", blocked: "阻塞意图",
};

/** 回归对比：保存能力快照、选择两次快照、查看前后差异（通用回归，不绑定具体任务）。 */
export default function EvaluationPage() {
  const [snaps, setSnaps] = useState<any[]>([]);
  const [before, setBefore] = useState("");
  const [after, setAfter] = useState("");
  const [cmp, setCmp] = useState<any>(null);
  const [label, setLabel] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const { push } = useToast();

  const load = () => {
    api.capabilitySnapshots().then((r) => {
      const items = r.items || [];
      setSnaps(items);
      if (!before && items.length >= 2) setBefore(items[items.length - 2].label);
      if (!after && items.length >= 1) setAfter(items[items.length - 1].label);
    }).catch((e) => setErr(String(e)));
  };
  useEffect(load, []);

  const save = async () => {
    setBusy(true); setErr("");
    try {
      await api.saveCapabilitySnapshot(label.trim());
      setLabel("");
      push("ok", "快照已保存");
      load();
    } catch (e) { setErr(String(e)); push("err", String(e)); }
    finally { setBusy(false); }
  };

  const compare = async () => {
    setErr("");
    try { setCmp(await api.capabilityCompare(before, after)); }
    catch (e) { setErr(String(e)); }
  };

  useEffect(() => { if (before && after) compare(); }, [before, after]);

  const diffs = useMemo(() => {
    const d = cmp?.diff || {};
    return Object.entries(d).filter(([, v]) => Number(v) !== 0);
  }, [cmp]);

  return (
    <div>
      <div className="page-head">
        <div>
          <h1>回归对比</h1>
          <div className="sub">保存基线、对比两次快照的漏洞转化 / tokens / Goal / 阻塞变化。</div>
        </div>
      </div>
      {err && <div className="banner"><Icon name="x" size={15} /> {err}</div>}

      <Card title="快照基线" extra={
        <div className="row" style={{ gap: 8 }}>
          <input value={label} onChange={(e) => setLabel(e.target.value)}
                 placeholder="基线标签（如 baseline / after-fix）" style={{ width: 220 }} />
          <button className="primary" disabled={busy} onClick={save}>
            <Icon name="plus" size={14} /> {busy ? "保存中…" : "保存当前快照"}
          </button>
          <button className="ghost icon" onClick={load} title="刷新"><Icon name="refresh" size={15} /></button>
        </div>
      }>
        {snaps.length === 0 ? (
          <Empty icon="graph" title="还没有快照" hint="先保存一次当前快照，等下一轮或改动后再保存第二次对比。" />
        ) : (
          <div className="snap-list">
            {snaps.slice().reverse().map((s) => (
              <div className="snap-row" key={s.label + s.created_at}>
                <b>{s.label}</b>
                <span className="muted">{relTime(s.created_at)}</span>
                <span className="muted mono">{s.created_at}</span>
                <span className="muted">tasks {s.summary?.tasks ?? 0} · 解出 {s.summary?.solved ?? 0} · findings {s.summary?.findings ?? 0}</span>
              </div>
            ))}
          </div>
        )}
      </Card>

      <div className="grid-2" style={{ marginTop: 14 }}>
        <Card title="对比选择">
          <div className="compare-picks">
            <label className="field">
              <span className="field-label">Before</span>
              <select value={before} onChange={(e) => setBefore(e.target.value)}>
                <option value="">选择基线</option>
                {snaps.map((s) => <option key={s.label + s.created_at} value={s.label}>{s.label} · {s.created_at}</option>)}
              </select>
            </label>
            <label className="field">
              <span className="field-label">After</span>
              <select value={after} onChange={(e) => setAfter(e.target.value)}>
                <option value="">选择对比快照</option>
                {snaps.map((s) => <option key={s.label + s.created_at} value={s.label}>{s.label} · {s.created_at}</option>)}
              </select>
            </label>
            <button onClick={compare}><Icon name="refresh" size={14} /> 重新对比</button>
          </div>
          <div className="muted" style={{ fontSize: 12, marginTop: 12, lineHeight: 1.7 }}>
            快照来自当前能力指标；对比只读，不修改任务或题目。没有快照时先保存基线。
          </div>
        </Card>

        <Card title="差异" extra={cmp?.ok ? <span className="chip chip-ok">已计算</span> : null}>
          {!cmp?.ok ? (
            <Empty icon="graph" title="选择两次快照" hint={cmp?.error || "保存两次快照并选择 before/after 后自动计算。"} />
          ) : (
            <>
              <div className="snap-pair muted">
                {cmp.before?.label || "before"} → {cmp.after?.label || "after"}
              </div>
              {diffs.length === 0 ? <div className="muted">没有变化</div> : (
                <div className="diff-list">
                  {diffs.map(([k, v]) => (
                    <div className="diff-row" key={k}>
                      <span>{DIFF_LABEL[k] || k}</span>
                      <b className={Number(v) > 0 ? "diff-up" : "diff-down"}>
                        {Number(v) > 0 ? "+" : ""}{String(v)}
                      </b>
                    </div>
                  ))}
                </div>
              )}
              {Object.keys(cmp.attribution_diff || {}).length ? (
                <div className="diff-attr">
                  <div className="muted" style={{ fontSize: 11 }}>归因变化</div>
                  <div className="row" style={{ gap: 6, flexWrap: "wrap", marginTop: 6 }}>
                    {Object.entries(cmp.attribution_diff).map(([k, v]) => (
                      <span key={k} className="chip">{k} {Number(v) > 0 ? "+" : ""}{String(v)}</span>
                    ))}
                  </div>
                </div>
              ) : null}
            </>
          )}
        </Card>
      </div>
    </div>
  );
}
