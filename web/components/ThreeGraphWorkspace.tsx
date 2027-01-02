"use client";

import { useEffect, useMemo, useState } from "react";
import { api } from "@/lib/api";
import { INTENT_STATE_LABEL } from "@/components/ui";

type AnyObj = Record<string, any>;
type Lens = "exploration" | "asset" | "evidence";

const LENSES: { key: Lens; label: string; sub: string }[] = [
  { key: "exploration", label: "探索图", sub: "ACTION · CAUSALITY" },
  { key: "asset", label: "资产图", sub: "TARGET · AUTHORIZATION" },
  { key: "evidence", label: "证据图", sub: "EVIDENCE · PROOF · IMPACT" },
];
const ORDER: Record<Lens, string[]> = {
  exploration: ["goal", "hypothesis", "intent", "fact", "finding"],
  asset: ["host", "service", "endpoint", "parameter", "object", "identity"],
  evidence: ["context", "evidence", "hypothesis", "finding", "proof", "impact", "proof_gap"],
};
const COLOR: Record<string, string> = {
  goal: "#b3a6ff", hypothesis: "#e6b566", intent: "#5cc8ff", fact: "#7f9bb8",
  finding: "#ff8a65", proof: "#59e0b0", impact: "#f472b6", proof_gap: "#ffc861", evidence: "#8aa7c7",
  context: "#5f7690", host: "#b3a6ff", service: "#7aa7ff", endpoint: "#5cc8ff",
  parameter: "#8aa7c7", object: "#ffb86b", identity: "#59e0b0",
};
const COLOR_FALLBACK = COLOR.evidence;
const LABEL: Record<string, string> = {
  goal: "目标", hypothesis: "假设", intent: "意图", fact: "事实", finding: "发现",
  proof: "证明", proof_gap: "证明缺口", impact: "影响", evidence: "证据", context: "上下文",
  host: "主机", service: "服务", endpoint: "入口", parameter: "参数",
  object: "对象", identity: "身份",
};

function Layout({ data, lens, onPick, zoom = 1, query = "" }: { data: AnyObj; lens: Lens; onPick: (n: AnyObj) => void; zoom?: number; query?: string }) {
  const nodes: AnyObj[] = data.nodes || [];
  const edges: AnyObj[] = data.edges || [];
  const order = ORDER[lens];
  const groups: Record<string, AnyObj[]> = {};
  order.forEach((k) => { groups[k] = []; });
  nodes.forEach((n) => { (groups[n.kind] ||= []).push(n); });
  const cols = order.filter((k) => (groups[k] || []).length);
  const colW = 228, rowH = 42, padX = 46, padY = 38;
  const maxRows = Math.max(1, ...cols.map((c) => groups[c].length));
  const width = Math.max(860, cols.length * colW + padX * 2);
  const height = Math.max(420, maxRows * rowH + padY * 2);
  const pos: Record<string, [number, number]> = {};
  cols.forEach((k, ci) => {
    const arr = groups[k];
    const gap = height / (arr.length + 1);
    arr.forEach((n, i) => { pos[n.id] = [padX + ci * colW + 88, gap * (i + 1) + 4]; });
  });
  return (
    <div className="tg-canvas-scroll">
      <svg className="tg-canvas" viewBox={`0 0 ${width / zoom} ${height / zoom}`} style={{ minWidth: width * zoom, height: height * zoom }}>
        <defs>
          <radialGradient id="tgGlow"><stop offset="0%" stopColor="var(--accent)" stopOpacity=".28" /><stop offset="100%" stopColor="var(--accent)" stopOpacity="0" /></radialGradient>
        </defs>
        {Array.from({ length: Math.ceil(width / 46) }).map((_, i) => <line key={`v${i}`} x1={i * 46} y1="0" x2={i * 46} y2={height} stroke="var(--tg-grid)" strokeWidth="1" />)}
        {Array.from({ length: Math.ceil(height / 46) }).map((_, i) => <line key={`h${i}`} x1="0" y1={i * 46} x2={width} y2={i * 46} stroke="var(--tg-grid)" strokeWidth="1" />)}
        {cols.map((k, i) => <text key={k} x={padX + i * colW + 8} y="22" className="tg-col-label" fill={COLOR[k] || COLOR_FALLBACK}>{LABEL[k] || k} · {groups[k].length}</text>)}
        {edges.map((e, i) => {
          const a = pos[e.source], b = pos[e.target];
          if (!a || !b) return null;
          const mx = (a[0] + b[0]) / 2;
          return <path key={i} d={`M ${a[0]} ${a[1]} C ${mx} ${a[1]}, ${mx} ${b[1]}, ${b[0]} ${b[1]}`}
            fill="none" stroke="var(--tg-edge)" strokeWidth="1" />;
        })}
        {cols.map((k) => groups[k].map((n) => {
          const p = pos[n.id]; const c = COLOR[n.kind] || COLOR_FALLBACK;
          const hit = !!query && String(n.label || "").toLowerCase().includes(query.toLowerCase());
          const dim = !!query && !hit;
          return (
            <g key={n.id} transform={`translate(${p[0]},${p[1]})`} className="tg-node" style={{ opacity: dim ? .2 : 1 }} onClick={() => onPick(n)}>
              <rect x="-84" y="-15" width="168" height="30" rx="8" fill="var(--tg-node-bg)" stroke={hit ? "var(--accent)" : c + "55"} strokeWidth={hit ? 1.8 : 1} />
              <circle cx="-72" cy="0" r="3.5" fill={c} />
              <text x="-62" y="4" fill="var(--tg-text)" className="tg-node-text text-2xs">{String(n.label || "").slice(0, 25)}</text>
            </g>
          );
        }))}
      </svg>
    </div>
  );
}

/** Three lenses over one task: action, target, and proof. */
export default function ThreeGraphWorkspace({ taskId, onOpenTab }: { taskId: string; onOpenTab?: (t: string) => void }) {
  const [g, setG] = useState<AnyObj | null>(null);
  const [lens, setLens] = useState<Lens>("exploration");
  const [pick, setPick] = useState<AnyObj | null>(null);
  const [zoom, setZoom] = useState(1);
  const [q, setQ] = useState("");
  const load = () => api.taskGraphs(taskId).then((d) => { setG(d); }).catch(() => null);
  useEffect(() => {
    load();
    const t = window.setInterval(() => { if (document.visibilityState === "visible") load(); }, 9000);
    return () => window.clearInterval(t);
  }, [taskId]);
  const stats = useMemo(() => g?.[lens]?.stats || {}, [g, lens]);
  if (!g) return <div className="tg-loading"><div /><div /></div>;
  const data = g[lens] || { nodes: [], edges: [] };
  const nodes: AnyObj[] = data.nodes || [];
  const kinds: Record<string, number> = {};
  nodes.forEach((n) => { kinds[n.kind] = (kinds[n.kind] || 0) + 1; });
  return (
    <div className="tg-wrap">
      <div className="tg-bar">
        <div className="tg-lenses">
          {LENSES.map((l) => (
            <button key={l.key} className={lens === l.key ? "on" : ""} onClick={() => { setLens(l.key); setPick(null); }}>
              <b>{l.label}</b><small>{l.sub}</small>
            </button>
          ))}
        </div>
        <div className="tg-stats">
          <input className="tg-search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="搜索节点…" />
          <button onClick={() => setZoom((z) => Math.max(0.6, +(z - 0.15).toFixed(2)))}>−</button>
          <button onClick={() => setZoom(1)}>{Math.round(zoom * 100)}%</button>
          <button onClick={() => setZoom((z) => Math.min(2, +(z + 0.15).toFixed(2)))}>＋</button>
          <span>{stats.nodes ?? 0} nodes</span><span>{stats.edges ?? 0} edges</span>
          {lens === "evidence" && <span>{stats.proofs ?? 0} proofs</span>}
          {lens === "evidence" && <span>{stats.impacts ?? 0} impacts</span>}
          <button onClick={load}>↻</button>
        </div>
      </div>
      <div className="tg-legend">
        {Object.entries(kinds).map(([k, v]) => (
          <span key={k}><i style={{ background: COLOR[k] || COLOR_FALLBACK }} />{LABEL[k] || k} <b>{v}</b></span>
        ))}
        {lens === "evidence" && <span className="tg-hint">悬停/点击节点查看证据 · 证据图回答“证明了什么、影响什么”</span>}
      </div>
      <div className="tg-body">
        <div className="tg-stage">
          <Layout data={data} lens={lens} onPick={setPick} zoom={zoom} query={q} />
          {!nodes.length && <div className="tg-empty">这个视角还没有图数据。运行任务后会在这里生成。</div>}
        </div>
        <aside className={`tg-side ${pick ? "open" : ""}`}>
          {pick ? (
            <>
              <div className="tg-side-kind" style={{ color: COLOR[pick.kind] || COLOR_FALLBACK }}>{LABEL[pick.kind] || pick.kind} · {String(pick.id)}</div>
              <h3>{pick.label}</h3>
              <div className="tg-side-meta">
                {pick.state && <span>{INTENT_STATE_LABEL[String(pick.state)] || pick.state}</span>}
                {pick.severity && <span>{pick.severity}</span>}
                {pick.verify && <span>{pick.verify}</span>}
                {pick.impact && <span>{pick.impact}</span>}
                {pick.event_kind && <span>{pick.event_kind}</span>}
              </div>
              <div className="tg-side-label">在图中</div>
              <p>节点 {pick.id} 属于「{LABEL[pick.kind] || pick.kind}」视角。与它相连的锚点/边决定了来源、对象与证据关系。</p>
              <button className="tg-open" onClick={() => { setPick(null); onOpenTab?.("findings"); }}>查看全部发现 →</button>
            </>
          ) : (
            <div className="tg-side-empty">
              <div className="tg-side-eyebrow">SIGHTMAP / GRAPH WORKSPACE</div>
              <h3>一眼看到行动的因果、<br />目标的边界、证明的分量。</h3>
              <p>探索图记录谁派生了谁；资产图表示主机、入口、身份与对象；证据图把 evidence、finding、proof、impact 连成可追溯的证明链。</p>
            </div>
          )}
        </aside>
      </div>
    </div>
  );
}
