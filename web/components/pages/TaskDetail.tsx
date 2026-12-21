"use client";
import { Fragment, useEffect, useMemo, useRef, useState } from "react";
import { api, openActivityStream } from "@/lib/api";
import type { Activity, Approval, Asset, Finding, Graph, Task } from "@/lib/types";
import { Card, Copyable, Empty, Icon, Mark, StatusPill, relTime, useToast } from "@/components/ui";
import ForceGraph from "@/components/ForceGraph";
import { FindingList } from "@/components/Findings";
import FactsPanel from "@/components/FactsPanel";
import TaskGoalBar from "@/components/TaskGoalBar";
import CoveragePanel from "@/components/CoveragePanel";
import SubagentPanel from "@/components/SubagentPanel";

type Tab = "activity" | "graph" | "findings" | "coverage" | "agents" | "facts" | "assets" | "traffic" | "approvals" | "files" | "traces";

const TAB_LABEL: Record<Tab, string> = {
  activity: "活动流", graph: "探索图", findings: "发现", coverage: "覆盖", agents: "子 Agent", facts: "事实", assets: "资产", traffic: "请求画像",
  approvals: "审批", files: "工作区", traces: "轨迹回放",
};

export default function TaskDetail({ id }: { id: string }) {
  const [task, setTask] = useState<Task | null>(null);
  const [activity, setActivity] = useState<Activity[]>([]);
  const [graph, setGraph] = useState<Graph | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [assets, setAssets] = useState<Asset[]>([]);
  const [approvals, setApprovals] = useState<Approval[]>([]);
  const [tab, setTab] = useState<Tab>("activity");
  const [files, setFiles] = useState<{ name: string; path: string; is_dir: boolean; size: number }[]>([]);
  const [dir, setDir] = useState("");
  const [preview, setPreview] = useState<{ path: string; text: string } | null>(null);
  const [err, setErr] = useState("");
  const [traces, setTraces] = useState<any[]>([]);
  const [traffic, setTraffic] = useState<any>(null);
  const [sessions, setSessions] = useState<any[]>([]);
  const [pool, setPool] = useState<any>(null);
  const [traceDetail, setTraceDetail] = useState<any[]>([]);
  const [traceOn, setTraceOn] = useState(0);
  const [steer, setSteer] = useState("");
  const [cont, setCont] = useState("");
  const feedRef = useRef<HTMLDivElement | null>(null);
  const lastSeqRef = useRef(0);        // SSE 从这里之后开始推，避免重放历史
  const graphVerRef = useRef("");      // graph 版本号，没变就不拉那 48KB
  const lastRefreshRef = useRef(0);    // 侧栏刷新节流
  const tabRef = useRef("activity");   // 当前 tab（给 interval/回调用，避免闭包过期）
  tabRef.current = tab;
  const bufRef = useRef<any[]>([]);    // SSE 缓冲：批量合并，避免每条事件都重渲染 200 行
  const { push } = useToast();

  const loadTask = () =>
    api.summary(id).then((s) => {
      setTask(s.task);
      setFindings((s.findings || []) as any);
      setAssets((s.assets || []) as any);
      setApprovals((s.approvals || []) as any);
      // counts（意图/事实/资产/漏洞）在 summary 里没有（后端为瘦身没带），
      // 从详情接口补一次；只在缺失时请求，避免每 3 秒多打一个包。
      if (!(s.task as any)?.counts) {
        api.task(id).then((full: any) => {
          if (full?.counts) {
            setTask((prev: any) => ({ ...(prev || {}), counts: full.counts,
                                      coverage: full.coverage ?? prev?.coverage }));
          }
        }).catch(() => {});
      }
      if (s.graph_version && s.graph_version !== graphVerRef.current) {
        // 只有正在看"探索图"时才拉那 200KB（gzip 后 ~42KB）；活动流页不需要它
        if (tabRef.current === "graph") {
          graphVerRef.current = s.graph_version;
          api.graph(id).then(setGraph).catch(() => {});
        }
      }
      if (s.last_seq) lastSeqRef.current = Math.max(lastSeqRef.current, s.last_seq);
    }).catch((e) => setErr(String(e)));

  // 3 秒节流：一次事件风暴最多刷一次侧栏（原来每条事件都刷 6 个请求）
  const refresh = (force = false) => {
    const now = Date.now();
    if (!force && now - lastRefreshRef.current < 3000) return;
    lastRefreshRef.current = now;
    loadTask();
    api.findingPool(id).then(setPool).catch(() => {});
  };
  const loadSide = () => refresh(true);

  const loadFiles = (p = "") => {
    api.taskFiles(id, p).then((r) => {
      setFiles(r.items.map((f) => ({ name: f.name, path: f.path, is_dir: f.is_dir, size: f.size })));
      setDir(p);
    }).catch(() => {});
  };

  useEffect(() => { if (tab === "files") loadFiles(dir); }, [tab]);
  // 切到"探索图"时才拉图（活动流页不需要那 200KB）
  useEffect(() => {
    if (tab !== "graph" || graph) return;
    api.graph(id).then(setGraph).catch(() => {});
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab, id]);
  useEffect(() => {
    if (tab !== "traffic") return;
    api.taskTraffic(id).then(setTraffic).catch(() => {});
    api.taskSessions(id).then((d: any) => setSessions(d?.items || [])).catch(() => {});
  }, [tab, id]);
  useEffect(() => {
    if (tab !== "traces") return;
    api.traces(id).then((r) => setTraces(r.items || [])).catch(() => {});
  }, [tab, id]);
  const openTrace = (intentId: number) => {
    setTraceOn(intentId);
    api.traceDetail(id, intentId).then((r) => setTraceDetail(r.items || [])).catch(() => {});
  };

  useEffect(() => {
    let alive = true;
    setActivity([]);
    lastSeqRef.current = 0;
    graphVerRef.current = "";
    bufRef.current = [];          // 切任务时清空缓冲，别把上一个任务的事件灌进来
    let es: EventSource | null = null;
    const onEvent = (a: any) => {
      // 先入缓冲，不直接 setState：实测一个任务每分钟 ~60 条事件，
      // 每条都重渲染 200 行（每行最多 1.4KB 文本）→ 主线程被占满，点击就"卡断"。
      bufRef.current.push(a);
      window.dispatchEvent(new CustomEvent("qsight:task-activity", { detail: { id } }));
      const k = String(a?.kind || "");
      if (k === "intent" || k === "finding" || k === "approval" || k === "safety" || k === "system") refresh();
    };
    // 先拿历史 + 最新 seq，再从该 seq 之后开 SSE —— 否则服务端会把 500 条历史全推过来
    api.activity(id).then((r) => {
      if (!alive) return;
      setActivity(r.items);
      lastSeqRef.current = Math.max(lastSeqRef.current, r.last_seq || 0);
      es = openActivityStream(id, onEvent, lastSeqRef.current);
    }).catch(() => {
      if (alive) es = openActivityStream(id, onEvent, 0);
    });
    refresh(true);
    // 批量刷新 feed：400ms 一次，最多 120 条；这样连续事件只触发一次渲染
    const flush = setInterval(() => {
      if (!bufRef.current.length) return;
      const batch = bufRef.current.splice(0, bufRef.current.length);
      setActivity((prev) => {
        const seen = new Set(prev.map((x) => x.seq));
        const add = batch.filter((a) => !seen.has(a.seq));
        return add.length ? [...prev, ...add].slice(-120) : prev;
      });
    }, 400);
    // SSE fallback: a proxy/EventSource hiccup must not freeze the "latest steps" view.
    const poll = setInterval(async () => {
      if (!alive || document.visibilityState !== "visible") return;
      try {
        const r = await api.activity(id, lastSeqRef.current);
        for (const item of (r.items || []) as any[]) {
          if (item?.seq) lastSeqRef.current = Math.max(lastSeqRef.current, item.seq);
          onEvent(item);
        }
      } catch { /* SSE remains primary; next poll retries */ }
    }, 5000);
    return () => { alive = false; es?.close(); clearInterval(flush); clearInterval(poll); };
  }, [id]);

  useEffect(() => {
    if (feedRef.current) feedRef.current.scrollTop = feedRef.current.scrollHeight;
  }, [activity.length, activity[activity.length - 1]?.seq]);

  const control = async (action: "pause" | "resume" | "stop") => {
    try {
      await api.control(id, action);
      push("ok", action === "pause" ? "已暂停" : action === "resume" ? "已恢复" : "已停止");
      await loadTask();
    } catch (e) { push("err", String(e)); }
  };

  const doContinue = async () => {
    try {
      await api.continueTask(id, cont.trim());
      setCont("");
      push("ok", "已继续任务");
      await loadTask();
    } catch (e) { push("err", String(e)); }
  };

  const decide = async (aid: number, d: "allow" | "deny") => {
    try {
      await api.decide(aid, d, d === "deny" ? "人工拒绝" : "人工放行");
      push("ok", d === "allow" ? "已放行" : "已拒绝");
      loadSide();
    } catch (e) { push("err", String(e)); }
  };

  const lastIntent = useMemo(
    () => [...(graph?.nodes ?? [])].reverse().find((n) => n.kind === "intent"),
    [graph],
  );

  const doSteer = async () => {
    if (!lastIntent || !steer.trim()) return;
    try {
      await api.steer(id, lastIntent.id, steer.trim());
      setSteer("");
      push("ok", "已注入纠偏指令");
    } catch (e) { push("err", String(e)); }
  };

  if (!task) {
    return <div className="stack"><div className="skeleton" style={{ height: 40, width: "40%" }} /><div className="skeleton" style={{ height: 120 }} /></div>;
  }

  const nodes = graph?.nodes ?? [];
  const byKind = (k: string) => nodes.filter((n) => n.kind === k).slice(0, 12);
  const counts = task.counts ?? {};

  return (
    <div>
      <div className="page-head">
        <div>
          <div className="row" style={{ gap: 10 }}>
            <h1>{task.title || "任务"}</h1>
            <StatusPill status={task.status} />
            {task.terminal_reason && <span className="chip">{task.terminal_reason}</span>}
          </div>
          <div className="row" style={{ gap: 12, marginTop: 8 }}>
            <Copyable text={task.id} />
            <span className="muted">·</span>
            <span className="muted" style={{ fontSize: 12.5 }}>{relTime(task.created_at)} 创建</span>
            <span className="muted">·</span>
            <span className="muted" style={{ fontSize: 12.5 }}>轮次 {task.rounds}</span>
          </div>
        </div>
        <div className="spacer" />
        <div className="row" style={{ gap: 8 }}>
          <button onClick={() => control("pause")} disabled={task.status !== "running"}><Icon name="pause" size={14} /> 暂停</button>
          <button onClick={() => control("resume")} disabled={!["paused", "stopped", "awaiting_approval"].includes(task.status)}>
            <Icon name="play" size={14} /> 恢复
          </button>
          <button className="danger" onClick={() => control("stop")} disabled={["done", "stopped"].includes(task.status)}>
            <Icon name="stop" size={14} /> 停止
          </button>
        </div>
      </div>

      {err && <div className="banner"><Icon name="x" size={15} /> {err}</div>}

      <TaskGoalBar id={id} />

      {["done", "failed", "stopped"].includes(task.status) && (
        <Card title="继续这个任务" extra={<a className="btn ghost" href={`/chat?task=${id}`}>去对话里继续</a>}>
          <div className="row" style={{ gap: 10 }}>
            <input value={cont} placeholder="补充方向或新目标；留空则按现有事实继续探索"
              onChange={(e) => setCont(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && doContinue()} />
            <button className="primary" onClick={doContinue}><Icon name="play" size={14} /> 继续</button>
          </div>
        </Card>
      )}

      <div className="row wrap" style={{ gap: 8, marginBottom: 16 }}>
        {task.scope.map((s) => <span key={s} className="chip mono">{s}</span>)}
        <span className="chip"><Icon name="target" size={13} /> 覆盖 {task.coverage?.assets_tested ?? 0}/{task.coverage?.assets_total ?? 0}</span>
        <span className="chip"><Icon name="bolt" size={13} /> token≈{task.token_used}</span>
      </div>

      <div className="cards">
        {[
          ["意图", counts.intents ?? 0, "server"],
          ["事实", counts.facts ?? 0, "activity"],
          ["资产", counts.assets ?? 0, "server"],
          ["漏洞", counts.findings ?? 0, "bug"],
        ].map(([k, v, icon]) => (
          <Card className="stat" key={String(k)}>
            <div className="k"><Icon name={String(icon)} size={15} /> {k}</div>
            <div className="v num">{v as number}</div>
          </Card>
        ))}
      </div>

      {approvals.length > 0 && (
        <Card className="card hover" title={`待审批（${approvals.length}）`} extra={<span className="chip bad">阻塞中</span>}>
          <div className="stack">
            {approvals.map((a) => (
              <div key={a.id} className="row" style={{ justifyContent: "space-between", gap: 12 }}>
                <div style={{ minWidth: 0 }}>
                  <div className="mono" style={{ color: "#ffc2cc", whiteSpace: "pre-wrap" }}>{a.command}</div>
                  <div className="muted" style={{ fontSize: 11.5, marginTop: 3 }}>{a.tool} · {a.reason || "需要人工确认"}</div>
                </div>
                <div className="row" style={{ gap: 8 }}>
                  <button className="primary" onClick={() => decide(a.id, "allow")}><Icon name="check" size={14} /> 放行</button>
                  <button className="danger" onClick={() => decide(a.id, "deny")}><Icon name="x" size={14} /> 拒绝</button>
                </div>
              </div>
            ))}
          </div>
        </Card>
      )}

      <div className="row" style={{ margin: "20px 0 12px", justifyContent: "space-between" }}>
        <div className="tabs">
          {(Object.keys(TAB_LABEL) as Tab[]).map((t) => (
            <div key={t} className={`tab ${tab === t ? "active" : ""}`} onClick={() => setTab(t)}>
              {TAB_LABEL[t]}
              {t === "approvals" && approvals.length > 0 && ` (${approvals.length})`}
            </div>
          ))}
        </div>
        <div className="row" style={{ gap: 8 }}>
          <input value={steer} placeholder="对最近一条意图注入纠偏指令…" onChange={(e) => setSteer(e.target.value)}
            style={{ width: 300 }} onKeyDown={(e) => e.key === "Enter" && doSteer()} />
          <button onClick={doSteer} disabled={!steer.trim()}><Icon name="arrow" size={14} /> 纠偏</button>
        </div>
      </div>

      {tab === "activity" && (
        <Card title={`执行过程（${activity.length} 步）`} extra={<span className="chip"><Icon name="activity" size={13} /> SSE 实时</span>}>
          {activity.length === 0 ? (
            <Empty icon="activity" title="等待事件…" hint="任务启动后，规划、执行、写回每一步都会出现在这里。" />
          ) : (
            <div className="timeline scroll-y" ref={feedRef}>
              {activity.map((a) => (
                <div key={a.seq} className={`ev ${a.kind}`}>
                  <div className="t">
                    <span className="kind">{a.kind}</span>
                    {a.title}
                  </div>
                  {a.body && <div className="b">{a.body.slice(0, 1400)}</div>}
                  <div className="meta">
                    <span>#{a.seq}</span>
                    {a.intent_id ? <span>intent {a.intent_id}</span> : null}
                    <span>{relTime(a.created_at)}</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </Card>
      )}

      {tab === "graph" && (
        graph ? (
          <Card title={`探索视图（${graph.nodes.length} 节点 / ${graph.edges.length} 边）`}
                extra={<span className="chip"><Icon name="graph" size={13} /> 拓扑 / 时间线 / 事件</span>}>
            <ForceGraph nodes={(graph.nodes || []) as any} edges={(graph.edges || []) as any} height={560} />
          </Card>
        ) : <Empty icon="graph" title="还没有探索图" hint="任务跑起来后节点会逐步出现" />
      )}

      {tab === "findings" && (
        <FindingList taskId={id} findings={findings as any} pool={pool} />
      )}

      {tab === "coverage" && (
        <CoveragePanel id={id} />
      )}

      {tab === "agents" && (
        <SubagentPanel id={id} />
      )}

      {tab === "facts" && (
        <FactsPanel taskId={id} />
      )}

      {tab === "traffic" && (
        !traffic ? <Empty title="正在读取请求画像…" /> : (
          <div className="stack">
            <Card title="请求画像" extra={
              <span className="chip">
                {traffic.summary.requests} 次请求 · 去重后 {traffic.summary.unique}
              </span>}>
              <div className="wf-stats">
                <div className="wf-stat"><b>{traffic.summary.requests}</b><span>出网请求</span></div>
                <div className="wf-stat"><b>{traffic.summary.unique}</b><span>去重后</span></div>
                <div className={`wf-stat ${traffic.summary.dup_rate > 0.3 ? "warn" : ""}`}>
                  <b>{(traffic.summary.dup_rate * 100).toFixed(0)}%</b><span>重复率</span>
                </div>
                <div className="wf-stat"><b>{(traffic.summary.avg_len / 1024).toFixed(1)}KB</b><span>平均响应</span></div>
                <div className="wf-stat"><b>{traffic.summary.hosts}</b><span>主机数</span></div>
              </div>
              <div className="wf-legend muted">
                横条长度 = 响应体量；<span className="wf-mark dup">×N</span> 表示同请求第 N 次重发。
              </div>
              <div className="wf-waterfall">
                {(traffic.timeline || []).slice(-160).map((r: any) => {
                  const maxLen = Math.max(1, ...(traffic.timeline || []).map((x: any) => x.len || 0));
                  const pct = Math.max(2, (r.len / maxLen) * 100);
                  const bad = r.status >= 400 || r.status === 0;
                  return (
                    <div className="wf-row" key={r.id}>
                      <span className="wf-status" data-bad={bad}>{r.status || "ERR"}</span>
                      <span className="wf-path mono" title={r.url}>
                        <i className="muted">{r.method}</i> {r.path}
                      </span>
                      <span className="wf-bar">
                        <i style={{ width: `${pct}%`, opacity: bad ? 0.45 : 1 }} />
                      </span>
                      <span className="wf-len muted">{r.len >= 1024 ? `${(r.len / 1024).toFixed(1)}K` : r.len}</span>
                      {r.dup > 0 && <span className="wf-mark dup">×{r.dup + 1}</span>}
                    </div>
                  );
                })}
              </div>
            </Card>

            <div className="grid-2">
              <Card title={`失败聚类（${traffic.fail_clusters.length}）`}>
                {traffic.fail_clusters.length === 0 ? <div className="muted">没有 4xx/5xx</div> : (
                  <div className="list">
                    {traffic.fail_clusters.map((f: any) => (
                      <div className="row" key={f.key}>
                        <span className="mono">{f.key}</span>
                        <span className="chip bad">×{f.count}</span>
                      </div>
                    ))}
                  </div>
                )}
              </Card>
              <Card title={`重复请求（${traffic.dup_clusters.length}）`}>
                {traffic.dup_clusters.length === 0 ? <div className="muted">没有重复请求</div> : (
                  <div className="list">
                    {traffic.dup_clusters.map((d: any) => (
                      <div className="row" key={`${d.method} ${d.url}`}>
                        <span className="mono" style={{ flex: 1, overflow: "hidden", textOverflow: "ellipsis" }}>
                          <i className="muted">{d.method}</i> {d.url}
                        </span>
                        <span className="chip">×{d.times}</span>
                      </div>
                    ))}
                  </div>
                )}
              </Card>
            </div>

            <Card title={`会话（${sessions.length}）`} extra={
              <span className="chip">{sessions.filter((x) => x.state === "open").length} 个开放</span>}>
              {sessions.length === 0 ? (
                <div className="muted">本任务还没建会话。需要保持登录态/长连接时用 `session_open`。</div>
              ) : (
                <table className="table">
                  <thead><tr><th>#</th><th>类型</th><th>目标</th><th>状态</th><th>存活</th><th>最近使用</th></tr></thead>
                  <tbody>
                    {sessions.map((x) => (
                      <tr key={x.id}>
                        <td className="mono">{x.id}</td>
                        <td><span className="chip">{x.kind}</span></td>
                        <td className="mono" style={{ maxWidth: 280, overflow: "hidden", textOverflow: "ellipsis" }}>
                          {x.label || x.target}
                        </td>
                        <td className="muted">{x.state}</td>
                        <td>{x.alive ? <span className="chip chip-ok">存活</span> : <span className="chip bad">失效</span>}</td>
                        <td className="muted">{x.last_used_at ? relTime(x.last_used_at) : "-"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </Card>

            <Card title="LLM 成本">
              <table className="table">
                <thead><tr><th>角色</th><th>调用</th><th>平均 prompt</th><th>平均输出</th><th>输出占比</th></tr></thead>
                <tbody>
                  {traffic.llm.map((l: any) => (
                    <tr key={l.role}>
                      <td><span className="chip">{l.role}</span></td>
                      <td>{l.calls}</td>
                      <td className="mono">{l.avg_prompt.toLocaleString()}</td>
                      <td className="mono">{l.avg_out.toLocaleString()}</td>
                      <td className="muted">{l.avg_prompt ? `${((l.avg_out / l.avg_prompt) * 100).toFixed(1)}%` : "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </Card>
          </div>
        )
      )}

      {tab === "assets" && (
        assets.length === 0 ? <Empty icon="server" title="暂无资产" hint="scope 种子资产与 worker 发现的资产都会出现在这里。" /> :
        <Card title={`资产（${assets.length}）`}>
          <table className="table">
            <thead><tr><th>类型</th><th>值</th><th>URL</th><th>最近出现</th></tr></thead>
            <tbody>
              {assets.map((a) => (
                <tr key={a.id}>
                  <td><span className="chip">{a.type}</span></td>
                  <td className="mono">{a.value}</td>
                  <td className="mono muted">{a.url || "-"}</td>
                  <td className="muted">{relTime(a.last_seen)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      )}

      {tab === "traces" && (
        <Card title="轨迹回放（按意图）">
          {traces.length === 0 ? <Empty title="还没有可回放的意图轨迹" /> : (
            <div className="list">
              {traces.map((t) => (
                <div key={t.intent_id} className="row" style={{ cursor: "pointer" }}
                     onClick={() => openTrace(t.intent_id)}>
                  <div style={{ flex: 1 }}>
                    <b>#{t.intent_id}</b> 步数 {t.steps} · 工具 {t.tools}
                    {t.ended_at ? ` · 结束 ${relTime(t.ended_at)}` : ""}
                  </div>
                  <span className="muted">{traceOn === t.intent_id ? "收起" : "展开"}</span>
                </div>
              ))}
            </div>
          )}
          {traceOn > 0 && (
            <div className="list" style={{ marginTop: 12 }}>
              {traceDetail.map((s2, i) => (
                <div key={i} className="row">
                  <div style={{ flex: 1 }}>
                    <div><b>{s2.worker || "system"}</b> · {s2.title}</div>
                    <pre className="mono" style={{ whiteSpace: "pre-wrap", margin: 0 }}>
                      {String(s2.body || "").slice(0, 600)}
                    </pre>
                  </div>
                </div>
              ))}
            </div>
          )}
        </Card>
      )}

      {tab === "approvals" && (
        approvals.length === 0 ? <Empty icon="approvals" title="没有待审批动作" hint="高危命令会被 graph 的 interrupt 挂起，等待你在这里放行。" /> :
        <div className="stack">
          {approvals.map((a) => (
            <Card key={a.id} title={`审批 #${a.id} · ${a.tool}`} extra={<span className="chip bad">pending</span>}>
              <pre className="mono" style={{ margin: 0, whiteSpace: "pre-wrap", color: "#ffd7de" }}>{a.command}</pre>
              <div className="muted" style={{ fontSize: 12, marginTop: 8 }}>{a.reason}</div>
              <div className="row" style={{ marginTop: 12 }}>
                <button className="primary" onClick={() => decide(a.id, "allow")}><Icon name="check" size={14} /> 放行</button>
                <button className="danger" onClick={() => decide(a.id, "deny")}><Icon name="x" size={14} /> 拒绝</button>
              </div>
            </Card>
          ))}
        </div>
      )}

      {tab === "files" && (
        <div className="grid-2" style={{ alignItems: "start" }}>
          <Card
            title={`工作区${dir ? ` / ${dir}` : ""}`}
            extra={<div className="row" style={{ gap: 6 }}>
              {dir && <button className="ghost" onClick={() => loadFiles("")}>返回根目录</button>}
              <button className="ghost icon" onClick={() => loadFiles(dir)} title="刷新"><Icon name="refresh" size={14} /></button>
            </div>}
          >
            <div className="hint" style={{ marginBottom: 8 }}>下载的文件、写出的脚本、导出报告都在这里。</div>
            {files.length === 0 ? <Empty icon="folder" title="目录为空" hint="worker 下载或写文件后会出现在这里。" /> : (
              <div className="stack" style={{ gap: 2 }}>
                {files.map((f) => (
                  <div key={f.path} className="file-row">
                    <div className="row" style={{ gap: 8, minWidth: 0 }}>
                      <Icon name={f.is_dir ? "folder" : "file"} size={15} />
                      <span
                        className="mono"
                        style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", cursor: "pointer" }}
                        onClick={() => {
                          if (f.is_dir) loadFiles(f.path);
                          else api.readTaskFile(id, f.path).then((r) => setPreview({ path: f.path, text: r.text || "[binary]" })).catch(() => {});
                        }}
                      >
                        {f.name}
                      </span>
                    </div>
                    <span className="muted" style={{ fontSize: 11 }}>{f.is_dir ? "目录" : `${(f.size / 1024).toFixed(1)} KB`}</span>
                    <div style={{ textAlign: "right" }}>
                      {!f.is_dir && (
                        <a className="btn ghost" style={{ padding: "4px 8px" }}
                          href={`/api/tasks/${id}/file/download?path=${encodeURIComponent(f.path)}`}>
                          <Icon name="download" size={13} />
                        </a>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </Card>
          <Card title={preview ? preview.path : "预览"}
            extra={preview && <button className="ghost" onClick={() => setPreview(null)}>关闭</button>}>
            {!preview ? <Empty icon="file" title="点左侧文件预览" /> : (
              <pre className="mono" style={{ maxHeight: 460, overflow: "auto", whiteSpace: "pre-wrap", margin: 0 }}>
                {preview.text.slice(0, 20000)}
              </pre>
            )}
          </Card>
        </div>
      )}
    </div>
  );
}
