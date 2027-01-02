"use client";

import { useEffect, useState } from "react";
import { api } from "@/lib/api";
import { Card, Empty, Icon, Stat, StatGrid } from "@/components/ui";

type AnyObj = Record<string, any>;

const STAGE: Record<string, string> = {
  recon: "侦察 / 世界建模", plan: "规划", exploit: "利用 / 组合", verify: "验证 / 影响", report: "报告 / 收口",
};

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
  if (!world) return <Card title="战役 / 世界模型"><div className="skeleton u-height-160px"  /></Card>;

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
            extra={<button className="ghost" onClick={load}><Icon name="refresh" size={13} /> 刷新</button>}>
        <div className="text-md fw-600 u-line-height-1-55" >{world.task?.goal || "—"}</div>
        <div className="world-progress u-margin-top-12px" >
          <div className="flex justify-between text-sm text-muted">
            <span>目标进度 {c.objectives_done ?? 0}/{c.objectives_total ?? 0}</span>
            <span>{c.progress ?? 0}%</span>
          </div>
          <div className="u-height-7px u-border-radius-99px u-background-var-surface-3 u-margin-top-6px u-overflow-hidden" >
            <div className="u-height-100 u-background-5fp3qy u-border-radius-99px" style={{ width: `${c.progress ?? 0}%` }} />
          </div>
        </div>
        <div className="row wrap u-margin-top-12px u-gap-8px" >
          {(c.roe?.scope || []).slice(0, 4).map((x: string) => <span key={x} className="chip" title={x}><Icon name="shield" size={11} /> {x}</span>)}
          {(c.roe?.constraints || []).slice(0, 3).map((x: AnyObj, i: number) => <span key={i} className="chip chip-muted">ROE {x.kind}: {String(x.pattern || x.note || "").slice(0, 32)}</span>)}
        </div>
        {c.next_focus?.length > 0 && (
          <div className="mt-12 text-base text-dim">
            <b>下一优先：</b>{c.next_focus.slice(0, 3).join("；")}
          </div>
        )}
        <div className="u-margin-top-12px u-padding-top-10px u-border-top-1px-solid-var-line" >
          <div className="label text-sm text-muted mb-6">
            操作员战役焦点（保存后下一轮 Planner 立即读取）
          </div>
          <div className="row u-gap-8px flex-wrap items-stretch" >
            <input className="u-flex-1-1-360px u-min-width-220px" value={focus} placeholder={c.operator_focus?.focus || "例如：先证明 password_reset → 登录 → 越权数据，不要继续扫目录"}
                   onChange={(e) => setFocus(e.target.value)}  />
            <input className="u-flex-0-1-200px" value={note} placeholder="ROE/备注（可选）" onChange={(e) => setNote(e.target.value)}  />
            <button className="primary" onClick={saveFocus} disabled={!focus.trim() && !note.trim()}>保存焦点</button>
          </div>
          {c.operator_focus?.focus && <div className="hint u-margin-top-6px" >当前焦点：{c.operator_focus.focus}</div>}
        </div>
      </Card>

      <StatGrid>
        <Stat label="主机" value={s.hosts ?? 0} icon="server" />
        <Stat label="入口" value={s.endpoints ?? 0} icon="target" />
        <Stat label="身份" value={authz.summary?.identities ?? 0} icon="user" />
        <Stat label="业务对象" value={authz.summary?.objects ?? 0} icon="folder" tone="accent" />
        <Stat label="Finding" value={s.findings ?? 0} icon="bug" />
        <Stat label="已验证" value={s.verified ?? 0} icon="check" tone="ok" />
        <Stat label="影响已证明" value={s.impact_proven ?? 0} icon="shield" tone="ok" />
        <Stat label="能力" value={s.capabilities ?? 0} icon="bolt" tone="brand" />
        <Stat label="实验已结论" value={`${metrics.experiment_results ?? 0}/${metrics.experiments ?? 0}`} icon="activity" tone="accent" />
        <Stat label="验证率" value={`${metrics.verified_rate ?? 0}%`} icon="check" />
        <Stat label="Token" value={((metrics.token_used ?? 0) / 1e6).toFixed(2) + "M"} icon="activity" />
        <Stat label="Token/影响" value={metrics.tokens_per_impact_proven ? ((metrics.tokens_per_impact_proven ?? 0) / 1e6).toFixed(2) + "M" : "—"} icon="activity" />
        <Stat label="根因簇" value={metrics.finding_clusters ?? 0} icon="graph" tone="brand" />
      </StatGrid>

      <div className="grid-2">
        <Card title={`目标（${c.objectives_done ?? 0}/${c.objectives_total ?? 0}）`}>
          <div className="stack u-gap-8px" >
            {objectives.length === 0 && <div className="muted">暂无目标</div>}
            {objectives.map((o: AnyObj) => (
              <div key={o.id} className="row items-start u-gap-10px u-padding-bottom-8px u-border-bottom-1px-solid-var-line" >
                <span className={`chip ${o.done ? "chip-ok" : ""}`}>{o.done ? "完成" : o.state || "open"}</span>
                <div className="flex-1 u-min-width-0px" >
                  <div className="text-base u-font-weight-550" >{o.title}</div>
                  {o.objective && <div className="muted text-sm mt-2">{o.objective}</div>}
                </div>
              </div>
            ))}
          </div>
        </Card>

        <Card title={`当前缺口 / 待回答（${gaps.length}）`}>
          <div className="stack u-gap-8px" >
            {gaps.length === 0 && <div className="muted">没有显式 gap。继续保持验证与证据写回。</div>}
            {gaps.slice(0, 10).map((g: AnyObj, i: number) => (
              <div key={i} className="row items-start u-gap-8px" >
                <span className={`chip ${String(g.severity) === "high" ? "chip-bad" : "chip-muted"}`}>{g.kind}</span>
                <span className="text-base">{g.text}</span>
              </div>
            ))}
          </div>
        </Card>
      </div>

      <div className="grid-2">
        <Card title={`能力 / 效果图（${(world.capability_counts && Object.keys(world.capability_counts).length) || 0} 类）`}>
          <div className="hint u-margin-bottom-10px" >能力只表示「效果 + 前置」；组合由 LLM 主导，不按固定链执行。</div>
          <div className="stack u-gap-7px" >
            {caps.filter((x: AnyObj) => x.kind !== "web_request").slice(0, 14).map((cap: AnyObj) => (
              <div key={cap.id} className="row u-gap-8px items-start" >
                <span className="chip chip-muted">{cap.kind}</span>
                <div className="flex-1 u-min-width-0px" >
                  <div className="text-base">{cap.label}</div>
                  <div className="muted text-xs">→ {(cap.effects || []).join(", ")}{cap.verified ? " · 已验证" : ""}{cap.impact_proven ? " · impact" : ""}</div>
                </div>
              </div>
            ))}
            {caps.filter((x: AnyObj) => x.kind !== "web_request").length === 0 && <div className="muted">还没有建立可复用能力；先做 JS/被动与单点验证。</div>}
          </div>
          {(world.opportunities || []).length > 0 && (
            <div className="banner mt-12 text-sm">
              <b>组合机会（示例，不是固定链）：</b>{(world.opportunities || []).join("；")}
            </div>
          )}
        </Card>

        <Card title="身份 / 越权 / 业务逻辑">
          <div className="row wrap u-gap-6px u-margin-bottom-10px" >
            {(authz.identities || []).map((x: AnyObj) => (
              <span key={x.id} className={`chip ${x.privileged ? "chip-bad" : x.id === "anonymous" ? "chip-muted" : "chip-ok"}`}>
                {x.label}{x.privileged ? " · 高权" : ""}{x.has_session ? " · 会话" : ""}
              </span>
            ))}
          </div>
          {(authz.invariants || []).map((v: AnyObj) => (
            <div key={v.id} className="row u-gap-8px items-start u-margin-top-6px" >
              <span className="chip chip-muted">待验证</span><span className="text-base">{v.text}</span>
            </div>
          ))}
          {(authz.gaps || []).length > 0 && (
            <div className="banner mt-10 text-sm">
              <b>身份缺口：</b>{(authz.gaps || []).join("；")}
            </div>
          )}
          {(world.experiments || []).length > 0 && (
            <div className="u-margin-top-12px" >
              <div className="label text-sm text-muted mb-6">
                越权/业务逻辑差分化实验（LLM 可采纳或改写）
              </div>
              <div className="stack u-gap-6px" >
                {(world.experiments || []).slice(0, 6).map((e: AnyObj) => (
                  <div className="u-padding-7px-9px u-border-1px-solid-var-line u-border-radius-9px u-background-var-surface-2" key={e.id} >
                    <div className="text-sm fw-600">
                      P{e.priority} · {e.endpoint}
                    </div>
                    <div className="muted text-sm mt-2">
                      {e.actor_a} vs {e.actor_b} · {e.invariant}
                    </div>
                    <div className="text-sm u-margin-top-3px" >{e.how}</div>
                    {e.result?.verdict && (
                      <div className="text-sm u-margin-top-4px" style={{ color: e.result.verdict === "violated" ? "var(--bad)" : e.result.verdict === "passed" ? "var(--ok)" : "var(--muted)" }}>
                        已有结论：{e.result.verdict}
                      </div>
                    )}
                    <div className="row u-gap-4px u-margin-top-5px" >
                      {(["violated", "passed", "inconclusive"] as const).map((v) => (
                        <button key={v} className="ghost text-2xs u-padding-2px-6px" disabled={expBusy === e.id}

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
          <div className="hint u-margin-top-10px" >
            Actor × Action × Object × Context × State：优先做匿名/低权/高权、用户 A/B、租户 A/B、业务状态差分。
          </div>
        </Card>
      </div>

      <div className="grid-2">
        <Card title={`世界实体：入口 ${(entities.endpoints || []).length} · 主机 ${(entities.hosts || []).length}`}>
          <div className="stack u-gap-4px u-max-height-240px u-overflow-y-auto" >
            {(entities.endpoints || []).slice(0, 24).map((e: string) => (
              <div key={e} className="mono text-sm u-overflow-hidden u-text-overflow-ellipsis nowrap"  title={e}>{e}</div>
            ))}
            {(entities.endpoints || []).length === 0 && <div className="muted">尚未发现入口</div>}
          </div>
        </Card>
        <Card title="已知凭据 / 数据对象">
          <div className="stack u-gap-6px" >
            {(entities.credentials || []).slice(0, 8).map((c2: AnyObj) => (
              <div key={c2.id} className="row u-gap-8px" >
                <span className="chip chip-muted">{c2.has_token ? "token/session" : c2.has_password ? "password" : "credential"}</span>
                <span className="text-base">{c2.label}{c2.username ? ` · ${c2.username}` : ""}</span>
              </div>
            ))}
            {(entities.credentials || []).length === 0 && <div className="muted">尚未记录凭据</div>}
            {(entities.data_assets || []).slice(0, 6).map((d: string, i: number) => (
              <div key={i} className="muted text-sm">· {d}</div>
            ))}
          </div>
        </Card>
      </div>
    </div>
  );
}
