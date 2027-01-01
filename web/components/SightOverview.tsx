"use client";

import { useEffect, useState } from "react";
import { api } from "@/lib/api";
import { INTENT_STATE_LABEL, TASK_STATUS_LABEL, PHASE_LABEL, parseTime } from "@/components/ui";
import { findingVerifyLabel, findingVerifyState } from "@/lib/findingStatus";

type AnyObj = Record<string, any>;

const SEV_COLOR: Record<string, string> = {
  critical: "#ff6b81", high: "#ff9f6b", medium: "#ffc861", low: "#8ba0b8", info: "#8ba0b8",
};

function timeOf(v: any) {
  const t = parseTime(v);
  if (Number.isNaN(t)) return String(v || "").slice(0, 19);
  return new Date(t).toLocaleTimeString("zh-CN", { hour12: false });
}

/** High-signal task overview: real findings + what the agent is doing now. */
export default function SightOverview({ taskId, onOpenTab }: { taskId: string; onOpenTab?: (t: string) => void }) {
  const [d, setD] = useState<AnyObj | null>(null);
  const [pick, setPick] = useState<AnyObj | null>(null);
  const load = () => api.taskOps(taskId).then(setD).catch(() => null);
  useEffect(() => {
    load();
    const t = window.setInterval(() => { if (document.visibilityState === "visible") load(); }, 6000);
    return () => window.clearInterval(t);
  }, [taskId]);
  if (!d) return <div className="sight-skeleton"><div /><div /><div /></div>;
  const st = d.stats || {};
  const task = d.task || {};
  const doing = d.doing || {};
  const findings = (d.found?.findings || []) as AnyObj[];
  const clusters = (d.found?.clusters || []) as AnyObj[];
  const active = (doing.intents || []).filter((i: AnyObj) => i.state === "running").concat(
    (doing.intents || []).filter((i: AnyObj) => i.state !== "running")).slice(0, 6);
  const runningN = (doing.intents || []).filter((i: AnyObj) => i.state === "running").length;
  const queuedN = (doing.intents || []).filter((i: AnyObj) => i.state === "open").length;
  const sevCount: AnyObj = {};
  findings.forEach((f: AnyObj) => { const k = String(f.severity || "info").toLowerCase(); sevCount[k] = (sevCount[k] || 0) + 1; });
  const funnel = [
    { k: "发现", v: st.findings || 0, c: "var(--accent)" },
    { k: "已验证", v: st.verified || 0, c: "var(--ok)" },
    { k: "影响已证明", v: st.impact_proven || 0, c: "#b3a6ff" },
  ];
  return (
    <div className="sight-wrap">
      <section className="sight-hero">
        <div className="sight-hero-grid" />
        <div className="sight-hero-top">
          <div className="sight-eyebrow"><span className="sight-dot" /> QSIGHT / LIVE ASSESSMENT</div>
          <div className="sight-status"><span className={`sight-state ${task.status === "running" ? "on" : ""}`} />{TASK_STATUS_LABEL[String(task.status || "")] || task.status || "—"}<span className="sight-slash">/</span>{PHASE_LABEL[String(d.phase || "")] || d.phase || "侦察"}</div>
        </div>
        <h1 className="sight-title">{task.title || "漏洞评估"}</h1>
        <p className="sight-goal">{(task.goal || "").split("\n")[0].slice(0, 220)}</p>
        <div className="sight-scope">{(task.scope || []).slice(0, 4).map((s: string) => <span key={s}>{s}</span>)}</div>
        <div className="sight-metrics">
          {[
            ["挖到", st.findings || 0, "#e8eef8"], ["已验证", st.verified || 0, "#59e0b0"],
            ["影响已证", st.impact_proven || 0, "#b3a6ff"], ["独立根因", st.clusters || 0, "#5cc8ff"],
            ["活跃实验", st.active || 0, "#e8eef8"],
          ].map(([k, v, c]) => (
            <div key={String(k)} className="sight-metric">
              <div className="sight-metric-k">{k}</div>
              <div className="sight-metric-v" style={{ color: String(c) }}>{v}</div>
            </div>
          ))}
        </div>
      </section>

      <div className="sight-grid">
        <section className="sight-panel">
          <div className="sight-panel-head"><h3>验证漏斗</h3><span>FINDING → VERIFIED → IMPACT</span></div>
          <div className="sight-funnel">
            {funnel.map((f, i) => {
              const base = Math.max(1, Number(st.findings) || 0);
              const pct = i === 0 ? 100 : Math.min(100, Math.round((Number(f.v) / base) * 100));
              return (
                <div key={f.k} className="sight-funnel-row">
                  <div className="sight-funnel-label"><span>{f.k}</span><b>{f.v}</b></div>
                  <div className="sight-funnel-track"><i style={{ width: `${pct}%`, background: f.c }} /></div>
                </div>
              );
            })}
          </div>
          <div className="sight-sev">
            {["critical", "high", "medium", "low", "info"].filter(k => sevCount[k]).map(k => (
              <span key={k} style={{ color: SEV_COLOR[k] }}><i style={{ background: SEV_COLOR[k] }} />{k} <b>{sevCount[k]}</b></span>
            ))}
            {findings.length === 0 && <span className="sight-empty">暂无 finding — 正在收集证据</span>}
          </div>
          {clusters.length > 0 && (
            <div className="sight-clusters">
              <div className="sight-mini-label">ROOT CAUSE</div>
              {clusters.slice(0, 4).map((c: AnyObj) => (
                <div key={c.id} className="sight-cluster">
                  <span>#{c.representative_id}</span>
                  <div><b>{(c.finding_ids || []).map((x: number) => `#${x}`).join("  ·  ")}</b><small>{c.representative_title}</small></div>
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="sight-panel">
          <div className="sight-panel-head">
            <div className="sight-doing-title">
              <h3>正在做什么</h3>
              <button
                type="button"
                className="sight-link sight-doing-link"
                onClick={() => onOpenTab?.("questions")}
                title="打开“调度”页查看问题、尝试、动作租约与对象锁的执行明细"
              >
                执行明细 →
              </button>
            </div>
            <span>{runningN} 执行中 · {queuedN} 排队</span>
          </div>
          <div className="sight-doing">
            {active.length === 0 && <div className="sight-empty">当前没有活跃实验</div>}
            {active.map((i: AnyObj) => (
              <div key={i.id} className="sight-intent">
                <span className={`sight-intent-state ${i.state}`}>{INTENT_STATE_LABEL[String(i.state || "")] || i.state}</span>
                <div>
                  <p>{String(i.summary || "").slice(0, 170)}</p>
                  <small>#{i.id}{i.detail ? " · " + String(i.detail).replace(/\s+/g, " ").slice(0, 90) : ""}</small>
                </div>
              </div>
            ))}
          </div>
          <div className="sight-panel-head" style={{ marginTop: 18 }}><h3>最近动作</h3><span>RECENT</span></div>
          <div className="sight-feed">
            {(doing.recent || []).slice(0, 9).map((a: AnyObj, n: number) => (
              <div key={n} className="sight-feed-row">
                <time>{timeOf(a.created_at)}</time>
                <div><b>{a.title}</b><small>{String(a.body || "").replace(/\s+/g, " ").slice(0, 110)}</small></div>
              </div>
            ))}
          </div>
        </section>
      </div>

      <section className="sight-panel sight-findings">
        <div className="sight-panel-head">
          <h3>挖到了什么</h3>
          <button className="sight-link" onClick={() => onOpenTab?.("findings")}>全部发现 →</button>
        </div>
        {findings.length === 0 ? <div className="sight-empty-block">还没有 finding。任务仍在运行，证据会在这里出现。</div> :
          <div className="sight-finding-grid">
            {findings.slice(0, 6).map((f: AnyObj) => (
              <button key={f.id} className="sight-finding" onClick={() => setPick(f)}>
                <div className="sight-finding-top">
                  <span className="sight-sev-chip" style={{ color: SEV_COLOR[String(f.severity || "").toLowerCase()] || "#8ba0b8", borderColor: (SEV_COLOR[String(f.severity || "").toLowerCase()] || "#8ba0b8") + "55" }}>{f.severity}</span>
                  <span className={f.impact_state === "impact-proven" ? "sight-verified impact" : findingVerifyState(f) === "verified" ? "sight-verified" : "sight-candidate"}>
                    {f.impact_state === "impact-proven" ? "IMPACT PROVEN" : findingVerifyState(f) === "verified" ? "VERIFIED" : findingVerifyLabel(f)}
                  </span>
                  <span className="sight-fid">#{f.id}</span>
                </div>
                <h4>{f.title}</h4>
                <div className="sight-finding-meta">{f.endpoint || "—"}{f.parameter ? ` · ${f.parameter}` : ""}</div>
                <p>{String(f.evidence || "").replace(/\s+/g, " ").slice(0, 120)}</p>
                <span className="sight-open">查看证据 ↗</span>
              </button>
            ))}
          </div>}
      </section>

      {pick && (
        <div className="sight-drawer-mask" onClick={() => setPick(null)}>
          <aside className="sight-drawer" onClick={(e) => e.stopPropagation()}>
            <div className="sight-drawer-head">
              <div>
                <div className="sight-eyebrow">FINDING #{pick.id} / {String(pick.severity || "").toUpperCase()}</div>
                <h3>{pick.title}</h3>
              </div>
              <button onClick={() => setPick(null)}>×</button>
            </div>
            <div className="sight-drawer-states">
              <span title={pick.verify_state || undefined}>{findingVerifyLabel(pick)}</span>
              <span>{pick.impact_state || "—"}</span>
              {pick.in_cluster && <span>root-cause cluster</span>}
            </div>
            <div className="sight-mini-label">TARGET</div>
            <div className="sight-code">{pick.endpoint || "—"}</div>
            {pick.root_cause && <><div className="sight-mini-label">ROOT CAUSE</div><div className="sight-code">{pick.root_cause}</div></>}
            <div className="sight-mini-label">EVIDENCE</div>
            <pre className="sight-evidence">{pick.evidence || "暂无证据摘要"}</pre>
          </aside>
        </div>
      )}
    </div>
  );
}
