"use client";
import { memo, useEffect, useRef, useState } from "react";
import { Empty, Icon, relTime } from "@/components/ui";
import { api } from "@/lib/api";
import ExplorationTopology from "@/components/ExplorationTopology";
import VirtualList from "@/components/VirtualList";

/**
 * 探索视图 v6（docs/264）：任务目标 / 投影 / 持久 Goal / 拓扑 / 时间线 / 事件。
 *
 * 后端已有事件日志、Goal、Workflow、覆盖投影；这里把"看得到、看得懂"补上：
 *  - 拓扑：目标/链 → 假设/意图 → 事实/发现/资产（纯 SVG，可拖拽/缩放）；
 *  - 时间线：原有 planner 轮次视图；
 *  - 事件：append-only 会话日志（行动/验证/目标）。
 */
type TIntent = {
  id: number; state: string; summary: string; facts: number; findings: number;
  parent_intent?: number; derived_from?: number; chain_depth?: number;
  goal_id?: number; next_hint?: string; blocked_by?: string;
};
type TRound = { round: number; at: string; note: string; intents: TIntent[] };
type TGoal = {
  id: number; text: string; state: string; evidence: string;
  intents: number; running: number;
  proof_id?: string; proof_digest?: string;
  proofs?: { proof_id?: string; certificate_digest?: string; digest_short?: string;
    proof_level?: number; verified?: boolean; chain_ok?: boolean }[];
};
type TTask = {
  title: string; goal: string; scope: string[]; status: string;
  rounds: number; token_used: number;
};
type PGoal = {
  id: string; title: string; objective?: string; state: string; owner?: string;
  workflow?: string; finding_id?: number; priority?: number; note?: string;
  todos?: { id: string; text: string; done?: boolean }[];
};
type TEvent = { id: number; kind: string; actor?: string; ref?: string; created_at?: string; payload?: any };

const STATE_TXT: Record<string, string> = {
  open: "待领取", active: "进行中", running: "进行中", completed: "已完成", done: "已完成",
  blocked: "被阻塞", failed: "失败", stale: "已过期",
};
const TASK_TXT: Record<string, string> = {
  queued: "排队中", running: "运行中", paused: "已暂停", done: "已完成",
  failed: "失败", stopped: "已停止", awaiting_approval: "待审批",
};
// projection/timeline/goals/event-log 单次合计可达 300KB+（实测 projection 85KB、
// timeline 156KB）；旧版收到活动事件 1.5s 后就全拉一次 + 8s 轮询，把后端和主线程
// 一起打满。现在硬性下限 10s：活动事件只"预约"下一次 tick，不再逐条触发请求。
const TICK_MS = 10000;
// 轮次可展开（行高不固定），不适合固定行高 VirtualList；按窗口只渲染最近 40 轮，
// 更早的轮次点按钮再加载（避免 50+ 轮 × 展开意图的全量 DOM）。
const ROUND_PAGE = 40;
const EMPTY: any[] = [];

function eventText(e: TEvent): string {
  const p = e.payload || {};
  if (e.kind === "goal.created") return `${p.title || ""} [${p.owner || ""}]`;
  if (e.kind === "action.started") return `${p.role || "worker"}：${p.summary || ""}`;
  if (e.kind === "action.finished") {
    const bits = [`intent#${p.intent_id || 0}`, `done=${p.done ? "是" : "否"}`];
    if (p.blocked_by) bits.push(`阻塞：${p.blocked_by}`);
    if (p.next_hint) bits.push(`下一步：${p.next_hint}`);
    return `${p.role || "worker"} · ${bits.join(" · ")}`;
  }
  if (e.kind === "finding.reported") return `#${p.finding_id || 0} ${p.title || ""}`;
  if (e.kind === "finding.verified" || e.kind === "finding.discarded" || e.kind === "finding.suspect")
    return `#${p.finding_id || 0} → ${p.result || ""}`;
  if (e.kind === "finding.impact") return `#${p.finding_id || 0} 影响级别 ${p.impact_state || ""}`;
  try { return JSON.stringify(p).slice(0, 180); } catch { return ""; }
}

function kindClass(kind: string): string {
  if (kind.startsWith("finding")) return "bad";
  if (kind.startsWith("goal")) return "chip-ok";
  if (kind.startsWith("action")) return "";
  return "chip-muted";
}

function ForceGraph({ nodes, edges, height }: {
  nodes?: any[]; edges?: any[]; height?: number;
}) {
  const [rounds, setRounds] = useState<TRound[]>([]);
  const [goals, setGoals] = useState<TGoal[]>([]);
  const [task, setTask] = useState<TTask | null>(null);
  const [progress, setProgress] = useState<{ proven: number; total: number; ratio: number }>(
    { proven: 0, total: 0, ratio: 0 });
  const [sessions, setSessions] = useState<any[]>([]);
  const [projection, setProjection] = useState<any>(null);
  const [pgoals, setPgoals] = useState<PGoal[]>([]);
  const [events, setEvents] = useState<TEvent[]>([]);
  const [view, setView] = useState<"topology" | "timeline" | "events">("topology");
  const [open, setOpen] = useState<Record<number, boolean>>({});
  const [openGoal, setOpenGoal] = useState<Record<number, boolean>>({});
  const [err, setErr] = useState("");
  const [loading, setLoading] = useState(true);
  const [shownRounds, setShownRounds] = useState(ROUND_PAGE);

  useEffect(() => {
    const id = new URLSearchParams(window.location.search).get("id") || "";
    if (!id) { setLoading(false); return; }
    let alive = true;
    api.taskSessions(id).then((d: any) => { if (alive) setSessions(d?.items || []); }).catch(() => {});
    api.taskProjection(id).then((d) => { if (alive) setProjection(d); }).catch(() => {});
    api.taskEventLog(id, 80).then((d: any) => { if (alive) setEvents(d?.items || []); }).catch(() => {});
    api.taskGoals(id).then((d: any) => { if (alive) setPgoals(d?.goals || []); }).catch(() => {});
    api.timeline(id)
      .then((d: any) => {
        if (!alive) return;
        const rs: TRound[] = d?.rounds || [];
        setRounds(rs);
        setShownRounds(ROUND_PAGE);
        setGoals(d?.goals || []);
        setTask(d?.task || null);
        setProgress(d?.progress || { proven: 0, total: 0, ratio: 0 });
        const init: Record<number, boolean> = {};
        rs.forEach((_r, i) => { init[i] = i >= rs.length - 2; });
        setOpen(init);
      })
      .catch((e: any) => { if (alive) setErr(String(e)); })
      .finally(() => { if (alive) setLoading(false); });
    return () => { alive = false; };
  }, []);

  // docs/265：探索视图实时刷新（拓扑节点/边由 TaskDetail 按 graph_version 有界刷新；
  // 这里刷新投影/目标/事件/时间线）。
  // 性能约束（本次修复）：
  //  - tick 下限 10s：活动事件只预约一次 tick，不逐条拉 4 个重接口；
  //  - 后台标签页（visibilityState !== "visible"）不请求、不 setState；
  //  - 四个请求 Promise.allSettled 并发，一轮只触发一次批量 setState；
  //  - 卸载/切换 tab 时 alive=false + 清理定时器与监听，晚到的响应直接丢弃。
  useEffect(() => {
    const id = new URLSearchParams(window.location.search).get("id") || "";
    if (!id) return;
    let alive = true;
    let busy = false;
    let timer: number | undefined;
    // 首屏数据由上面的初始化 effect 拉取；实时 tick 等满 10s 再跑，避免刚打开就二次请求。
    let lastTick = Date.now();

    const tick = async () => {
      if (!alive || busy || document.visibilityState !== "visible") return;
      const now = Date.now();
      // 定时器可能比 10s 早几毫秒触发；留 0.5s 容差，避免白白错过这一轮。
      if (lastTick && now - lastTick < TICK_MS - 500) return;
      busy = true;
      lastTick = now;
      try {
        const [proj, ev, gol, tl] = await Promise.allSettled([
          api.taskProjection(id),
          api.taskEventLog(id, 80),
          api.taskGoals(id),
          api.timeline(id),
        ]);
        if (!alive) return;
        if (proj.status === "fulfilled") setProjection(proj.value);
        if (ev.status === "fulfilled") setEvents((ev.value as any)?.items || []);
        if (gol.status === "fulfilled") setPgoals((gol.value as any)?.goals || []);
        if (tl.status === "fulfilled") {
          const d: any = tl.value || {};
          setRounds(d.rounds || []);
          setGoals(d.goals || []);
          setTask(d.task || null);
          setProgress(d.progress || { proven: 0, total: 0, ratio: 0 });
        }
      } finally {
        busy = false;
      }
    };
    const schedule = (delay: number) => {
      if (timer !== undefined) return;
      timer = window.setTimeout(() => {
        timer = undefined;
        void tick();
      }, Math.max(0, delay));
    };
    const onActivity = () => {
      if (document.visibilityState !== "visible") return;
      // 事件风暴只预约"上次 tick + 10s"那一次；不因为每条活动重建拓扑。
      schedule(lastTick + TICK_MS - Date.now() + 50);
    };
    const onVisibility = () => {
      if (document.visibilityState === "visible") {
        // 回到前台时若已过期就补一次；否则继续等原定时器。
        if (!lastTick || Date.now() - lastTick >= TICK_MS) void tick();
      } else if (timer !== undefined) {
        window.clearTimeout(timer);
        timer = undefined;
      }
    };
    const interval = window.setInterval(() => { void tick(); }, TICK_MS);
    window.addEventListener("qsight:task-activity", onActivity);
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      alive = false;
      window.removeEventListener("qsight:task-activity", onActivity);
      document.removeEventListener("visibilitychange", onVisibility);
      window.clearInterval(interval);
      if (timer !== undefined) window.clearTimeout(timer);
    };
  }, []);

  if (loading) return <div className="skeleton" style={{ height: height || 420 }} />;
  if (err) return <div className="banner err">{err}</div>;

  const goalText = task?.goal || "";
  const pct = Math.round((progress.ratio || 0) * 100);
  const f = projection?.findings || {};
  const ch = projection?.chains || {};
  const cov = projection?.coverage || {};
  const openLive = pgoals.filter((g) => !["done", "closed", "blocked"].includes(String(g.state || "open")));
  const nodeCount = Array.isArray(nodes) ? nodes.length : 0;
  // 时间线只渲染最近 shownRounds 轮；索引 i 保持绝对轮次索引（open 状态按 i 存）。
  const roundStart = Math.max(0, rounds.length - shownRounds);
  const visibleRounds = rounds.slice(roundStart);

  return (
    <div className="tl">
      {/* ① 任务目标区 */}
      <section className="tl-goal-card">
        <div className="tl-goal-head">
          <span className="tl-goal-tag"><Icon name="target" size={13} /> 任务目标</span>
          {task?.status ? (
            <span className={`pill ${task.status}`}><i className="dot" />{TASK_TXT[task.status] || task.status}</span>
          ) : null}
          <span className="tl-goal-meta mono">
            {sessions.filter((x) => x.state === "open").length > 0
              ? `${sessions.filter((x) => x.state === "open").length} 个会话 · ` : ""}
            第 {task?.rounds || 0} 轮 · {(task?.token_used || 0).toLocaleString()} tokens
          </span>
        </div>
        <div className="tl-goal-text">{goalText || "（任务没有写目标）"}</div>
        {task?.scope?.length ? (
          <div className="tl-scope">
            {task.scope.slice(0, 6).map((s) => <span key={s} className="chip mono">{s}</span>)}
            {task.scope.length > 6 ? <span className="muted">+{task.scope.length - 6}</span> : null}
          </div>
        ) : null}
        {progress.total > 0 ? (
          <div className="tl-progress">
            <div className="tl-progress-bar"><i style={{ width: `${pct}%` }} /></div>
            <span className="tl-progress-txt">
              分解目标 <b>{progress.proven}</b>/{progress.total} 已证明 · {pct}%
            </span>
          </div>
        ) : null}
      </section>

      {/* 投影摘要：事件日志 + 覆盖 + chain + finding 可信度 */}
      <section className="tl-proj">
        <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>
          <span className="chip chip-muted">finding {f.total || 0}</span>
          <span className="chip chip-ok">verified {f.verified || 0}</span>
          <span className="chip">impact {f.impact || 0}</span>
          <span className="chip">report {f.report || 0}</span>
          <span className="chip chip-muted">chain {ch.done || 0}✓ / {ch.running || 0}运行 / {ch.blocked || 0}阻塞</span>
          {Object.keys(cov).length ? (
            <span className="chip">
              覆盖 {cov.tested || 0}/{cov.known || 0}（{Math.round((cov.coverage || 0) * 100)}%）· 8维 {Math.round((cov.dim_coverage || 0) * 100)}%
            </span>
          ) : null}
          <span className="chip chip-muted">事件 {projection?.events || 0}</span>
        </div>
        {openLive.length ? (
          <div className="tl-livegoals">
            {openLive.slice(0, 4).map((g) => {
              const ts = g.todos || [];
              const done = ts.filter((t) => t.done).length;
              const next = ts.find((t) => !t.done);
              return (
                <div key={g.id} className="tl-livegoal">
                  <span className="tl-state running">{g.owner || "chain_owner"}</span>
                  <span className="tl-intent-text">{g.title}</span>
                  {g.workflow ? <span className="chip chip-muted">{g.workflow}</span> : null}
                  <span className="muted" style={{ fontSize: 11.5 }}>待办 {done}/{ts.length}{next ? ` · 下一步：${next.text}` : ""}</span>
                </div>
              );
            })}
          </div>
        ) : null}
      </section>

      {/* 视图切换 */}
      <div className="tl-viewbar">
        {([
          ["topology", "拓扑图", nodeCount],
          ["timeline", "时间线", rounds.length],
          ["events", "事件日志", events.length],
        ] as [string, string, number][]).map(([k, label, n]) => (
          <button key={k} type="button" className={`tl-viewbtn ${view === k ? "on" : ""}`}
                  onClick={() => setView(k as any)}>
            {label} <span className="muted">{n}</span>
          </button>
        ))}
        <span style={{ flex: 1 }} />
        <span className="muted" style={{ fontSize: 11.5 }}>
          {view === "topology" ? "目标/链/假设/意图/事实/发现" : view === "timeline" ? "planner 轮次" : "append-only 会话日志"}
        </span>
      </div>

      {view === "topology" && (
        nodeCount ? (
          <section className="tl-topo">
            <ExplorationTopology nodes={nodes || EMPTY} edges={edges || EMPTY} height={height || 500} />
          </section>
        ) : (
          <Empty icon="graph" title="还没有拓扑节点" hint="任务跑起来后目标/意图/事实/发现会逐步出现在这里" />
        )
      )}

      {view === "events" && (
        !events.length ? <Empty title="还没有事件" hint="事件日志会记录 action / finding / goal 等 append-only 事实" /> : (
          <VirtualList
            items={[...events].reverse()}
            rowHeight={38}
            height={520}
            className="tl-events"
            render={(e: any) => (
              <div className="tl-event-row">
                <span className={`chip ${kindClass(e.kind)}`}>{e.kind}</span>
                <span className="tl-event-main">{eventText(e)}</span>
                <span className="muted mono" style={{ fontSize: 11 }}>{e.ref || ""}</span>
                <span className="muted" style={{ fontSize: 11.5 }}>{relTime(e.created_at || "")}</span>
              </div>
            )}
          />
        )
      )}

      {view === "timeline" && (
        <>
          {/* ② 分解目标 */}
          {goals.length ? (
            <section className="tl-goals">
              {goals.map((g) => {
                const exp = !!openGoal[g.id];
                return (
                  <div key={g.id} className={`tl-goal ${g.state}`}>
                    <div className="tl-goal-row" onClick={() => setOpenGoal((o) => ({ ...o, [g.id]: !o[g.id] }))}>
                      <span className={`tl-goal-dot ${g.state}`} />
                      <span className="tl-goal-id mono">#{g.id}</span>
                      <span className="tl-goal-txt">{g.text}</span>
                      <span className="tl-goal-side">
                        {g.intents ? (
                          <span className="chip chip-muted" title="服务这个目标的意图数">
                            意图 {g.intents}{g.running ? `（在跑 ${g.running}）` : ""}
                          </span>
                        ) : <span className="chip chip-muted">还没派单</span>}
                        {g.proof_id ? (
                          <span className={`chip ${g.proofs?.[0]?.verified && g.proofs?.[0]?.chain_ok ? "chip-ok" : "chip-warn"}`}
                            title={`Proof Object ${g.proof_id} · certificate_digest ${g.proof_digest || ""}`}>
                            证书 {String(g.proof_id).slice(-8)}{g.proofs?.[0]?.verified && g.proofs?.[0]?.chain_ok ? " ✓" : ""}
                          </span>
                        ) : null}
                        <span className={`chip ${g.state === "proven" ? "chip-ok" : ""}`}>
                          {g.state === "proven" ? "已证明" : "待证明"}
                        </span>
                      </span>
                    </div>
                    {exp && g.evidence ? <div className="tl-goal-ev">{g.evidence}</div> : null}
                  </div>
                );
              })}
            </section>
          ) : null}

          {/* ③ 轮次时间轴 */}
          {!rounds.length ? (
            <Empty title={goals.length ? "还没有规划轮次" : "任务还没开始"}
                   hint={goals.length
                     ? "目标已就绪，规划器还没产出第一轮意图；跑起来后这里会出现每轮判断与派单"
                     : "任务启动后会先分解目标，再按轮次派单——目标与过程都会出现在这个页面"} />
          ) : (
            <>
              {rounds.length > shownRounds ? (
                <div className="row" style={{ marginBottom: 8 }}>
                  <button type="button" className="ghost"
                          onClick={() => setShownRounds((n) => n + ROUND_PAGE)}>
                    显示更早的 {rounds.length - shownRounds} 轮（已显示最近 {Math.min(rounds.length, shownRounds)} 轮）
                  </button>
                </div>
              ) : null}
              {visibleRounds.map((r, j) => {
              const i = roundStart + j;
              const isOpen = !!open[i];
              const facts = r.intents.reduce((s, x) => s + x.facts, 0);
              const finds = r.intents.reduce((s, x) => s + x.findings, 0);
              return (
                <div key={i} className="tl-round">
                  <div className="tl-marker">
                    <span className="tl-dot" data-first={i === 0} />
                    {i < rounds.length - 1 ? <span className="tl-line" /> : null}
                  </div>
                  <div className="tl-body">
                    <div className="tl-head" onClick={() => setOpen((o) => ({ ...o, [i]: !o[i] }))}>
                      <span className={`tl-caret ${isOpen ? "open" : ""}`}><Icon name="chevron" size={12} /></span>
                      <b className="tl-round-no">{r.round > 0 ? `第 ${r.round} 轮` : "续跑"}</b>
                      <span className="muted tl-time">{relTime(r.at)}</span>
                      <span className="tl-stats">
                        <span className="chip chip-muted">意图 {r.intents.length}</span>
                        {facts ? <span className="chip">事实 {facts}</span> : null}
                        {finds ? <span className="chip chip-ok">发现 {finds}</span> : null}
                      </span>
                    </div>
                    {r.note ? <div className="tl-note">{r.note}</div> : null}
                    {isOpen && r.intents.length ? (
                      <div className="tl-intents">
                        {r.intents.map((it) => (
                          <div key={it.id} className="tl-intent">
                            <span className={`tl-state ${it.state}`}>{STATE_TXT[it.state] || it.state}</span>
                            <span className="tl-intent-text">
                              {it.derived_from ? (
                                <span className="tl-chain" title={`派生自 #${it.derived_from}`}>
                                  ↳{it.chain_depth ? `L${it.chain_depth}` : ""}{" "}
                                </span>
                              ) : null}
                              {it.summary}
                            </span>
                            <span className="tl-intent-yield">
                              {it.next_hint ? <span className="chip chip-muted" title={it.next_hint}>下一步</span> : null}
                              {it.blocked_by ? <span className="chip bad" title={it.blocked_by}>卡点</span> : null}
                              {it.facts ? <span className="muted">{it.facts} 事实</span> : null}
                              {it.findings ? <span className="chip chip-ok">{it.findings} 发现</span> : null}
                              <span className="mono muted">#{it.id}</span>
                            </span>
                          </div>
                        ))}
                      </div>
                    ) : null}
                  </div>
                </div>
              );
            })}
            </>
          )}
        </>
      )}
    </div>
  );
}

// TaskDetail re-renders on every summary refresh; nodes/edges stay the same object
// unless the bounded graph actually changed, so skip ForceGraph work in between.
export default memo(ForceGraph);
