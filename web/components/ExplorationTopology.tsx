"use client";
import { memo, useEffect, useMemo, useRef, useState } from "react";

/**
 * 轻量探索拓扑（docs/264/265）：不引第三方图库，纯 SVG。
 *
 * 优化：
 * - 精简模式按类型限量（避免 100+ 节点挤成一团），可切"完整"；
 * - 点击图例隐藏/显示某类节点；
 * - 非被动 wheel 监听 + preventDefault/stopPropagation：在图上滚轮只缩放，不滚动页面；
 * - 拖拽平移、滚轮缩放、悬停完整摘要。
 */
const KIND_ORDER = ["goal", "chain", "hypothesis", "intent", "fact", "finding", "asset", "digest", "other"];
const KIND_LABEL: Record<string, string> = {
  goal: "目标", chain: "链", hypothesis: "假设", intent: "意图", fact: "事实",
  finding: "发现", asset: "资产", digest: "摘要", other: "其它",
};
const KIND_COLOR: Record<string, string> = {
  goal: "#e9b949", chain: "#818cf8", hypothesis: "#c084fc", intent: "#60a5fa",
  fact: "#34d399", finding: "#f87171", asset: "#94a3b8", digest: "#a78bfa", other: "#9ca3af",
};
const COMPACT_CAP: Record<string, number> = {
  goal: 8, chain: 10, hypothesis: 8, intent: 24, fact: 14, finding: 16,
  asset: 8, digest: 6, other: 6,
};
const MAX_ALL = 200;

function kindOf(n: any): string {
  const k = String(n?.kind || "other");
  return KIND_ORDER.includes(k) ? k : "other";
}
function truncate(s: any, n = 18): string {
  const v = String(s ?? "");
  return v.length > n ? v.slice(0, n - 1) + "…" : v;
}

function ExplorationTopology({ nodes, edges, height = 500 }: {
  nodes?: any[]; edges?: any[]; height?: number;
}) {
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [compact, setCompact] = useState(true);
  const [search, setSearch] = useState("");
  const [sel, setSel] = useState<any>(null);
  const [hidden, setHidden] = useState<string[]>([]);
  const boxRef = useRef<HTMLDivElement | null>(null);
  const drag = useRef<{ x: number; y: number; ox: number; oy: number } | null>(null);

  // 非被动 wheel：React 的 onWheel 在部分浏览器是 passive，preventDefault 无效，
  // 导致"图上滚轮缩放，页面同时上下滚"（docs/265）。
  useEffect(() => {
    const el = boxRef.current;
    if (!el) return;
    const onWheel = (e: WheelEvent) => {
      e.preventDefault();
      e.stopPropagation();
      setZoom((z) => Math.min(2.5, Math.max(0.4, z * (e.deltaY < 0 ? 1.1 : 0.9))));
    };
    el.addEventListener("wheel", onWheel, { passive: false });
    return () => el.removeEventListener("wheel", onWheel);
  }, []);

  const { selected, groups, pos, visibleEdges, total, allCounts, selectedCount } = useMemo(() => {
    const all = Array.isArray(nodes) ? nodes : [];
    const allCounts: Record<string, number> = {};
    for (const n of all) {
      const k = kindOf(n);
      allCounts[k] = (allCounts[k] || 0) + 1;
    }
    const hiddenSet = new Set(hidden);
    const q = search.trim().toLowerCase();
    const visible = all.filter((n) => {
      if (hiddenSet.has(kindOf(n))) return false;
      if (!q) return true;
      const text = `${n.summary || ""} ${n.kind || ""} ${n.state || ""} #${n.id}`.toLowerCase();
      return text.includes(q);
    });
    let pick: any[] = [];
    if (q) {
      pick = visible.sort((a, b) => Number(b.id) - Number(a.id)).slice(0, MAX_ALL);
    } else if (compact) {
      const byKind: Record<string, any[]> = {};
      for (const n of visible) (byKind[kindOf(n)] ||= []).push(n);
      for (const k of KIND_ORDER) {
        const arr = (byKind[k] || []).sort((a, b) => Number(b.id) - Number(a.id))
          .slice(0, COMPACT_CAP[k] || 8);
        // 目标/链按旧→新排；其余也按旧→新，保持阅读顺序
        pick.push(...arr.reverse());
      }
    } else {
      pick = [...visible].sort((a, b) => Number(b.id) - Number(a.id)).slice(0, MAX_ALL);
    }
    const groups: Record<string, any[]> = {};
    for (const n of pick) (groups[kindOf(n)] ||= []).push(n);
    for (const k of KIND_ORDER) if (groups[k]) groups[k].sort((a, b) => Number(a.id) - Number(b.id));
    const W = 1500, H = 640, cols = KIND_ORDER.filter((k) => groups[k]);
    const pos: Record<number, { x: number; y: number; kind: string }> = {};
    cols.forEach((k, ci) => {
      const arr = groups[k] || [];
      const x = cols.length === 1 ? W / 2 : 110 + ci * ((W - 220) / Math.max(1, cols.length - 1));
      arr.forEach((n, i) => {
        const y = arr.length === 1 ? H / 2 : 70 + i * ((H - 140) / (arr.length - 1));
        pos[n.id] = { x, y, kind: k };
      });
    });
    const ids = new Set(pick.map((n) => n.id));
    const visibleEdges = (Array.isArray(edges) ? edges : []).filter((e) =>
      ids.has(e.from_id) && ids.has(e.to_id) && pos[e.from_id] && pos[e.to_id]);
    return { selected: pick, groups, pos, visibleEdges, total: all.length, allCounts,
             selectedCount: pick.length };
  }, [nodes, edges, compact, hidden, search]);

  const toggleKind = (k: string) => {
    setHidden((cur) => cur.includes(k) ? cur.filter((x) => x !== k) : [...cur, k]);
  };

  return (
    <div style={{ position: "relative" }}>
      <div className="row" style={{ gap: 6, marginBottom: 8, alignItems: "center", flexWrap: "wrap" }}>
        <span className="muted" style={{ fontSize: 12 }}>
          显示 {selectedCount}/{total} 节点 · {visibleEdges.length} 边
        </span>
        <button type="button" className={`tl-viewbtn ${compact ? "on" : ""}`}
                onClick={() => setCompact((v) => !v)} title="精简模式按类型限量；完整模式最多 200 节点">
          {compact ? "精简" : "完整"}
        </button>
        {KIND_ORDER.filter((k) => allCounts[k]).map((k) => {
          const off = hidden.includes(k);
          return (
            <button key={k} type="button" className="chip" onClick={() => toggleKind(k)}
                    title={`点击${off ? "显示" : "隐藏"}${KIND_LABEL[k]}`}
                    style={{ cursor: "pointer", opacity: off ? 0.4 : 1,
                             borderColor: `${KIND_COLOR[k]}66` }}>
              <i style={{ width: 8, height: 8, borderRadius: 9, background: KIND_COLOR[k],
                          display: "inline-block", marginRight: 5 }} />
              {KIND_LABEL[k]} {allCounts[k]}
            </button>
          );
        })}
        <span style={{ flex: 1 }} />
        <button type="button" className="ghost" onClick={() => setZoom((z) => Math.min(2.5, z * 1.15))}>＋</button>
        <button type="button" className="ghost" onClick={() => setZoom((z) => Math.max(0.4, z / 1.15))}>－</button>
        <button type="button" className="ghost" onClick={() => { setZoom(1); setPan({ x: 0, y: 0 }); }}>
          重置
        </button>
        <div className="topo-search">
          <input value={search} onChange={(e) => setSearch(e.target.value)}
                 placeholder="搜索节点 / 摘要 / 状态…" />
        </div>
      </div>
      <div ref={boxRef}
           style={{ height: height, overflow: "hidden", border: "1px solid var(--line)",
                    borderRadius: 10, background: "var(--surface-2)", cursor: "grab",
                    touchAction: "none", overscrollBehavior: "contain" }}>
        <svg
          viewBox="0 0 1500 640"
          width="100%" height="100%"
          onPointerDown={(e) => {
            const el = e.target as Element;
            if (el.closest(".topo-node")) return;
            drag.current = { x: e.clientX, y: e.clientY, ox: pan.x, oy: pan.y };
            try { (e.currentTarget as any).setPointerCapture(e.pointerId); } catch { /* noop */ }
          }}
          onPointerMove={(e) => {
            if (!drag.current) return;
            setPan({ x: drag.current.ox + (e.clientX - drag.current.x),
                     y: drag.current.oy + (e.clientY - drag.current.y) });
          }}
          onPointerUp={() => { drag.current = null; }}
          onPointerLeave={() => { drag.current = null; }}
        >
          <g transform={`translate(${pan.x} ${pan.y}) scale(${zoom})`}>
            {visibleEdges.map((e: any, i: number) => {
              const a = pos[e.from_id], b = pos[e.to_id];
              if (!a || !b) return null;
              const mx = (a.x + b.x) / 2;
              return (
                <path key={i} d={`M ${a.x} ${a.y} C ${mx} ${a.y}, ${mx} ${b.y}, ${b.x} ${b.y}`}
                      fill="none" stroke="currentColor" strokeOpacity={0.13} strokeWidth={1} />
              );
            })}
            {selected.map((n: any) => {
              const p = pos[n.id];
              if (!p) return null;
              const color = KIND_COLOR[p.kind] || "#9ca3af";
              const label = truncate(n.summary || `#${n.id}`, compact ? 13 : 22);
              const w = Math.max(28, 26 + label.length * 5.7);
              return (
                <g key={n.id} className="topo-node" transform={`translate(${p.x} ${p.y})`}
                   onClick={(e) => { e.stopPropagation(); setSel(n); }} style={{ cursor: "pointer" }}>
                  <title>{`${KIND_LABEL[p.kind] || p.kind} #${n.id} [${n.state || "-"}]\n${String(n.summary || "")}`}</title>
                  <rect x={-w / 2} y={-10} width={w} height={20} rx={10}
                        fill={`${color}1f`} stroke={`${color}99`} strokeWidth={1} />
                  <circle cx={-w / 2 + 9} cy={0} r={4}
                          fill={p.kind === "finding" ? "#f87171" : color} />
                  <text x={-w / 2 + 17} y={3.4} fontSize={9.5} fill="currentColor" opacity={0.88}>
                    {label}
                  </text>
                </g>
              );
            })}
          </g>
        </svg>
      </div>
      {sel ? (
        <aside className="topo-drawer">
          <div className="topo-drawer-head">
            <span className="chip"><i style={{ width: 8, height: 8, borderRadius: 9, background: KIND_COLOR[kindOf(sel)] || "#999", display: "inline-block", marginRight: 5 }} />{KIND_LABEL[kindOf(sel)] || kindOf(sel)} #{sel.id}</span>
            <button type="button" className="ghost icon" onClick={() => setSel(null)} title="关闭"><span aria-hidden="true">×</span></button>
          </div>
          <div className="topo-drawer-meta">
            <span>状态：{sel.state || "-"}</span>
            <span>类型：{sel.kind || "-"}</span>
          </div>
          <div className="topo-drawer-body">{String(sel.summary || "（无摘要）")}</div>
        </aside>
      ) : null}
      <div className="muted" style={{ fontSize: 11.5, marginTop: 6 }}>
        图上滚轮只缩放（不滚动页面）· 空白处拖拽平移 · 点击图例隐藏/显示类型 · 悬停节点看完整摘要。
      </div>
    </div>
  );
}

// The parent (ForceGraph) refreshes projection/timeline/goals every ~10s and
// re-renders; nodes/edges only change when TaskDetail swaps the bounded graph.
// memo keeps the whole SVG subtree from re-rendering on those unrelated ticks.
export default memo(ExplorationTopology);
