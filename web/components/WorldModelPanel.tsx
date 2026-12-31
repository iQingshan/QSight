"use client";

import { useEffect, useState } from "react";
import { api } from "@/lib/api";
import { Card, Empty, Icon } from "@/components/ui";

type AnyObj = Record<string, any>;

const STAGE: Record<string, string> = {
  recon: "侦察 / 世界建模", plan: "规划", exploit: "利用 / 组合", verify: "验证 / 影响", report: "报告 / 收口",
};

function Stat({ label, value, tone }: { label: string; value: any; tone?: string }) {
  return (
    <div className="kpi" style={{ padding: "12px 14px", minWidth: 92 }}>
      <div className="kpi-k" style={{ fontSize: 11.5 }}>{label}</div>
      <div className="kpi-v" style={{ fontSize: 22, color: tone || "var(--text)" }}>{value ?? 0}</div>
    </div>
  );
}

export default function WorldModelPanel({ taskId }: { taskId: string }) {
  const [world, setWorld] = useState<AnyObj | null>(null);
  const [err, setErr] = useState("");
  const [focus, setFocus] = useState("");
  const [note, setNote] = useState("");
  const [expBusy, setExpBusy] = useState("");
  const load = () => api.taskWorld(taskId).then(setWorld).catch((e) => setErr(String(e)));
  useEffect(() => {
    load();
    const on = () => load();
    window.addEventListener("qsight:task-activity", on);
    const timer = window.setInterval(() => {
      if (document.visibilityState === "visible") load();
    }, 12000);
    return () => { window.removeEventListener("qsight:task-activity", on); window.clearInterval(timer); };
  }, [taskId]);

  if (err) return <Card title="战役 / 世界模型"><Empty icon="graph" title="加载失败" hint={err} /></Card>;
  if (!world) return <Card title="战役 / 世界模型"><div className="skeleton" style={{ height: 160 }} /></Card>;

  const c = world.campaign || {};
  const s = world.stats || {};
  const authz = world.authorization || {};
  const objectives = c.objectives || [];
  const gaps = world.gaps || [];
  const caps = world.capabilities || [];
  const entities = world.entities || {};
  const metrics = world.metrics || {};
  const saveFocus = async () => {
    await api.setCampaignFocus(taskId, { focus, note });
    setFocus(""); setNote("");
    load();
  };
  const markExperiment = async (eid: string, verdict: string) => {
    setExpBusy(eid);
    try { await api.recordExperimentResult(taskId, eid, { verdict }); await load(); }
    finally { setExpBusy(""); }
  };

  return (
    <div className="stack">
      <Card title={`战役：${STAGE[c.stage] || c.stage || "—"}`}
            extra={<button className="btn ghost" onClick={load}><Icon name="refresh" size={13} /> 刷新</button>}>
        <div style={{ fontSize: 14, fontWeight: 600, lineHeight: 1.55 }}>{world.task?.goal || "—"}</div>
        <div className="world-progress" style={{ marginTop: 12 }}>
          <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12, color: "var(--muted)" }}>
            <span>目标进度 {c.objectives_done ?? 0}/{c.objectives_total ?? 0}</span>
            <span>{c.progress ?? 0}%</span>
          </div>
          <div style={{ height: 7, borderRadius: 99, background: "var(--surface-3)", marginTop: 6, overflow: "hidden" }}>
            <div style={{ width: `${c.progress ?? 0}%`, height: "100%", background: "linear-gradient(90deg,var(--accent),var(--accent-2))", borderRadius: 99 }} />
          </div>
        </div>
        <div className="row wrap" style={{ marginTop: 12, gap: 8 }}>
          {(c.roe?.scope || []).slice(0, 4).map((x: string) => <span key={x} className="chip" title={x}><Icon name="shield" size={11} /> {x}</span>)}
          {(c.roe?.constraints || []).slice(0, 3).map((x: AnyObj, i: number) => <span key={i} className="chip chip-muted">ROE {x.kind}: {String(x.pattern || x.note || "").slice(0, 32)}</span>)}
        </div>
        {c.next_focus?.length > 0 && (
          <div style={{ marginTop: 12, fontSize: 12.5, color: "var(--text-2)" }}>
            <b>下一优先：</b>{c.next_focus.slice(0, 3).join("；")}
          </div>
        )}
        <div style={{ marginTop: 12, paddingTop: 10, borderTop: "1px solid var(--line)" }}>
          <div className="label" style={{ fontSize: 11.5, color: "var(--muted)", marginBottom: 6 }}>
            操作员战役焦点（保存后下一轮 Planner 立即读取）
          </div>
          <div className="row" style={{ gap: 8, flexWrap: "wrap", alignItems: "stretch" }}>
            <input value={focus} placeholder={c.operator_focus?.focus || "例如：先证明 password_reset → 登录 → 越权数据，不要继续扫目录"}
                   onChange={(e) => setFocus(e.target.value)} style={{ flex: "1 1 360px", minWidth: 220 }} />
            <input value={note} placeholder="ROE/备注（可选）" onChange={(e) => setNote(e.target.value)} style={{ flex: "0 1 200px" }} />
            <button className="primary" onClick={saveFocus} disabled={!focus.trim() && !note.trim()}>保存焦点</button>
          </div>
          {c.operator_focus?.focus && <div className="hint" style={{ marginTop: 6 }}>当前焦点：{c.operator_focus.focus}</div>}
        </div>
      </Card>

      <div className="row wrap" style={{ gap: 10 }}>
        <Stat label="主机" value={s.hosts} /><Stat label="入口" value={s.endpoints} />
        <Stat label="身份" value={authz.summary?.identities} /><Stat label="业务对象" value={authz.summary?.objects} tone="var(--accent)" />
        <Stat label="Finding" value={s.findings} /><Stat label="已验证" value={s.verified} tone="var(--ok)" />
        <Stat label="影响已证明" value={s.impact_proven} tone="var(--ok)" /><Stat label="能力" value={s.capabilities} tone="var(--brand)" />
        <Stat label="实验已结论" value={`${metrics.experiment_results ?? 0}/${metrics.experiments ?? 0}`} tone="var(--accent)" />
        <Stat label="验证率" value={`${metrics.verified_rate ?? 0}%`} />
        <Stat label="Token" value={((metrics.token_used ?? 0) / 1e6).toFixed(2) + "M"} />
        <Stat label="Token/影响" value={metrics.tokens_per_impact_proven ? ((metrics.tokens_per_impact_proven ?? 0) / 1e6).toFixed(2) + "M" : "—"} />
        <Stat label="根因簇" value={metrics.finding_clusters ?? 0} tone="var(--brand)" />
      </div>

      <div className="grid-2">
        <Card title={`目标（${c.objectives_done ?? 0}/${c.objectives_total ?? 0}）`}>
          <div className="stack" style={{ gap: 8 }}>
            {objectives.length === 0 && <div className="muted">暂无目标</div>}
            {objectives.map((o: AnyObj) => (
              <div key={o.id} className="row" style={{ alignItems: "flex-start", gap: 10, paddingBottom: 8, borderBottom: "1px solid var(--line)" }}>
                <span className={`chip ${o.done ? "chip-ok" : ""}`}>{o.done ? "完成" : o.state || "open"}</span>
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div style={{ fontSize: 13, fontWeight: 550 }}>{o.title}</div>
                  {o.objective && <div className="muted" style={{ fontSize: 11.5, marginTop: 2 }}>{o.objective}</div>}
                </div>
              </div>
            ))}
          </div>
        </Card>

        <Card title={`当前缺口 / 待回答（${gaps.length}）`}>
          <div className="stack" style={{ gap: 8 }}>
            {gaps.length === 0 && <div className="muted">没有显式 gap。继续保持验证与证据写回。</div>}
            {gaps.slice(0, 10).map((g: AnyObj, i: number) => (
              <div key={i} className="row" style={{ alignItems: "flex-start", gap: 8 }}>
                <span className={`chip ${String(g.severity) === "high" ? "chip-bad" : "chip-muted"}`}>{g.kind}</span>
                <span style={{ fontSize: 12.5 }}>{g.text}</span>
              </div>
            ))}
          </div>
        </Card>
      </div>

      <div className="grid-2">
        <Card title={`能力 / 效果图（${(world.capability_counts && Object.keys(world.capability_counts).length) || 0} 类）`}>
          <div className="hint" style={{ marginBottom: 10 }}>能力只表示「效果 + 前置」；组合由 LLM 主导，不按固定链执行。</div>
          <div className="stack" style={{ gap: 7 }}>
            {caps.filter((x: AnyObj) => x.kind !== "web_request").slice(0, 14).map((cap: AnyObj) => (
              <div key={cap.id} className="row" style={{ gap: 8, alignItems: "flex-start" }}>
                <span className="chip chip-muted">{cap.kind}</span>
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div style={{ fontSize: 12.5 }}>{cap.label}</div>
                  <div className="muted" style={{ fontSize: 11 }}>→ {(cap.effects || []).join(", ")}{cap.verified ? " · 已验证" : ""}{cap.impact_proven ? " · impact" : ""}</div>
                </div>
              </div>
            ))}
            {caps.filter((x: AnyObj) => x.kind !== "web_request").length === 0 && <div className="muted">还没有建立可复用能力；先做 JS/被动与单点验证。</div>}
          </div>
          {(world.opportunities || []).length > 0 && (
            <div className="banner" style={{ marginTop: 12, fontSize: 12 }}>
              <b>组合机会（示例，不是固定链）：</b>{(world.opportunities || []).join("；")}
            </div>
          )}
        </Card>

        <Card title="身份 / 越权 / 业务逻辑">
          <div className="row wrap" style={{ gap: 6, marginBottom: 10 }}>
            {(authz.identities || []).map((x: AnyObj) => (
              <span key={x.id} className={`chip ${x.privileged ? "chip-bad" : x.id === "anonymous" ? "chip-muted" : "chip-ok"}`}>
                {x.label}{x.privileged ? " · 高权" : ""}{x.has_session ? " · 会话" : ""}
              </span>
            ))}
          </div>
          {(authz.invariants || []).map((v: AnyObj) => (
            <div key={v.id} className="row" style={{ gap: 8, alignItems: "flex-start", marginTop: 6 }}>
              <span className="chip chip-muted">待验证</span><span style={{ fontSize: 12.5 }}>{v.text}</span>
            </div>
          ))}
          {(authz.gaps || []).length > 0 && (
            <div className="banner" style={{ marginTop: 10, fontSize: 12 }}>
              <b>身份缺口：</b>{(authz.gaps || []).join("；")}
            </div>
          )}
          {(world.experiments || []).length > 0 && (
            <div style={{ marginTop: 12 }}>
              <div className="label" style={{ fontSize: 11.5, color: "var(--muted)", marginBottom: 6 }}>
                越权/业务逻辑差分化实验（LLM 可采纳或改写）
              </div>
              <div className="stack" style={{ gap: 6 }}>
                {(world.experiments || []).slice(0, 6).map((e: AnyObj) => (
                  <div key={e.id} style={{ padding: "7px 9px", border: "1px solid var(--line)", borderRadius: 9, background: "var(--surface-2)" }}>
                    <div style={{ fontSize: 12, fontWeight: 600 }}>
                      P{e.priority} · {e.endpoint}
                    </div>
                    <div className="muted" style={{ fontSize: 11.5, marginTop: 2 }}>
                      {e.actor_a} vs {e.actor_b} · {e.invariant}
                    </div>
                    <div style={{ fontSize: 11.5, marginTop: 3 }}>{e.how}</div>
                    {e.result?.verdict && (
                      <div style={{ fontSize: 11.5, marginTop: 4, color: e.result.verdict === "violated" ? "var(--bad)" : e.result.verdict === "passed" ? "var(--ok)" : "var(--muted)" }}>
                        已有结论：{e.result.verdict}
                      </div>
                    )}
                    <div className="row" style={{ gap: 4, marginTop: 5 }}>
                      {(["violated", "passed", "inconclusive"] as const).map((v) => (
                        <button key={v} className="btn ghost" disabled={expBusy === e.id}
                          style={{ fontSize: 10.5, padding: "2px 6px" }}
                          onClick={() => markExperiment(e.id, v)}>
                          {v === "violated" ? "越权/违反" : v === "passed" ? "通过" : "不确定"}
                        </button>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
          <div className="hint" style={{ marginTop: 10 }}>
            Actor × Action × Object × Context × State：优先做匿名/低权/高权、用户 A/B、租户 A/B、业务状态差分。
          </div>
        </Card>
      </div>

      <div className="grid-2">
        <Card title={`世界实体：入口 ${(entities.endpoints || []).length} · 主机 ${(entities.hosts || []).length}`}>
          <div className="stack" style={{ gap: 4, maxHeight: 240, overflowY: "auto" }}>
            {(entities.endpoints || []).slice(0, 24).map((e: string) => (
              <div key={e} className="mono" style={{ fontSize: 11.5, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={e}>{e}</div>
            ))}
            {(entities.endpoints || []).length === 0 && <div className="muted">尚未发现入口</div>}
          </div>
        </Card>
        <Card title="已知凭据 / 数据对象">
          <div className="stack" style={{ gap: 6 }}>
            {(entities.credentials || []).slice(0, 8).map((c2: AnyObj) => (
              <div key={c2.id} className="row" style={{ gap: 8 }}>
                <span className="chip chip-muted">{c2.has_token ? "token/session" : c2.has_password ? "password" : "credential"}</span>
                <span style={{ fontSize: 12.5 }}>{c2.label}{c2.username ? ` · ${c2.username}` : ""}</span>
              </div>
            ))}
            {(entities.credentials || []).length === 0 && <div className="muted">尚未记录凭据</div>}
            {(entities.data_assets || []).slice(0, 6).map((d: string, i: number) => (
              <div key={i} className="muted" style={{ fontSize: 11.5 }}>· {d}</div>
            ))}
          </div>
        </Card>
      </div>
    </div>
  );
}
