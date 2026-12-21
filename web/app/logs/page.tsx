"use client";

import { useEffect, useMemo, useState } from "react";
import { api } from "@/lib/api";
import type { GlobalInsights, Suggestion, TaskInsights } from "@/lib/api";
import type { Activity, Task } from "@/lib/types";
import { Card, Empty, Icon, Mark, relTime, useInterval } from "@/components/ui";

const LEVEL_LABEL: Record<string, string> = { high: "高", medium: "中", low: "低", info: "提示" };
const KIND_LABEL: Record<string, string> = {
  all: "全部", planner: "规划", intent: "意图", tool: "工具", approval: "审批", safety: "安全", system: "系统",
};

function LogsInner() {
  const [tasks, setTasks] = useState<Task[]>([]);
  const [taskId, setTaskId] = useState("");
  const [logs, setLogs] = useState<Activity[]>([]);
  const [insight, setInsight] = useState<TaskInsights | null>(null);
  const [global, setGlobal] = useState<GlobalInsights | null>(null);
  const [kind, setKind] = useState("all");
  const [q, setQ] = useState("");
  const [who, setWho] = useState("");
  const [onlyErr, setOnlyErr] = useState(false);
  const [err, setErr] = useState("");

  useEffect(() => {
    api.tasks().then((r) => {
      setTasks(r.items);
      if (!taskId && r.items[0]) setTaskId(r.items[0].id);
    }).catch((e) => setErr(String(e)));
    api.globalInsights().then(setGlobal).catch(() => {});
  }, []);

  const load = () => {
    if (!taskId) return;
    api.taskLogs(taskId).then((r) => setLogs(r.activity)).catch((e) => setErr(String(e)));
    api.taskInsights(taskId).then(setInsight).catch(() => {});
    api.globalInsights().then(setGlobal).catch(() => {});
  };
  useEffect(load, [taskId]);
  useInterval(load, 4000);

  const filtered = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return logs.filter((a: any) => (kind === "all" || a.kind === kind)
      && (!who || a.worker === who)
      && (!onlyErr || /错误|失败|error|exception|timeout|refused|denied/i.test(`${a.title} ${a.body || ""}`))
      && (!needle || `${a.title} ${a.body || ""}`.toLowerCase().includes(needle)));
  }, [logs, kind, q, who, onlyErr]);

  const m = insight?.metrics;

  return (
    <div>
      <div className="page-head">
        <div>
          <h1>日志与洞察</h1>
          <div className="sub">agent 每一步都在这里；指标与建议由日志规则引擎生成，用于下一轮能力提升。</div>
        </div>
        <div className="spacer" />
        <select value={taskId} onChange={(e) => setTaskId(e.target.value)} style={{ width: 280 }}>
          {tasks.length === 0 && <option value="">（暂无任务）</option>}
          {tasks.map((t) => (
            <option key={t.id} value={t.id}>{t.title || t.goal.slice(0, 30)} · {t.status}</option>
          ))}
        </select>
      </div>

      <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap", marginBottom: 12 }}>
        <input className="input" placeholder="搜索日志…" value={q}
               onChange={(e) => setQ(e.target.value)} style={{ width: 220 }} />
        <select className="input" value={who} onChange={(e) => setWho(e.target.value)} style={{ width: 140 }}>
          <option value="">全部角色</option>
          <option value="planner">规划</option>
          <option value="worker">执行</option>
          <option value="system">系统</option>
          <option value="arena">评测</option>
          <option value="supervisor">监督</option>
          <option value="human">人工</option>
        </select>
        <label style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 12.5 }}>
          <input type="checkbox" checked={onlyErr} onChange={(e) => setOnlyErr(e.target.checked)} />
          只看异常
        </label>
        <span className="muted" style={{ fontSize: 12 }}>
          共 {logs.length} 条{who || onlyErr || q ? ` · 过滤后 ${filtered.length} 条` : ""}
        </span>
      </div>

      {err && <div className="banner"><Icon name="x" size={15} /> {err}</div>}

      {!taskId ? (
        <Card><Empty icon="activity" title="还没有任务日志" hint="创建任务后，这里会显示实时步骤、工具统计与改进建议。" /></Card>
      ) : (
        <>
          <div className="cards">
            <Card className="stat"><div className="k"><Icon name="activity" size={15} /> 轮次</div><div className="v num">{m?.rounds ?? "-"}</div></Card>
            <Card className="stat"><div className="k"><Icon name="target" size={15} /> 意图</div><div className="v num">{m?.intents.total ?? 0}</div><div className="d">无产出 {m?.intents.no_result ?? 0}</div></Card>
            <Card className="stat"><div className="k"><Icon name="server" size={15} /> 工具成功率</div><div className="v num">{m?.tool_success_rate != null ? `${Math.round(m.tool_success_rate * 100)}%` : "-"}</div><div className="d">平均 {m?.tool_avg_ms ?? 0}ms</div></Card>
            <Card className="stat"><div className="k"><Icon name="clock" size={15} /> 平均步数</div><div className="v num">{m?.intents.avg_steps ?? 0}</div><div className="d">峰值 {m?.intents.max_steps ?? 0}</div></Card>
            <Card className="stat"><div className="k"><Icon name="bug" size={15} /> 产出</div><div className="v num">{m?.outputs.facts ?? 0}</div><div className="d">资产 {m?.outputs.assets ?? 0} · 漏洞 {m?.outputs.findings ?? 0}</div></Card>
          </div>

          <div className="grid-2" style={{ marginTop: 18, alignItems: "start" }}>
            <Card title="能力建议" extra={<span className="chip">{insight?.suggestions.length ?? 0} 条</span>}>
              {!insight ? <div className="skeleton" style={{ height: 80 }} /> : (
                <div className="stack">
                  {insight.suggestions.map((s: Suggestion) => (
                    <div key={s.code} className={`insight ${s.level}`}>
                      <div className="row" style={{ justifyContent: "space-between" }}>
                        <div className="row" style={{ gap: 8 }}>
                          <span className={`chip ${s.level === "high" ? "bad" : s.level === "medium" ? "" : "ok"}`}>
                            {LEVEL_LABEL[s.level]}
                          </span>
                          <strong style={{ fontSize: 13 }}>{s.title}</strong>
                        </div>
                        <span className="mono muted">{s.code}</span>
                      </div>
                      <div className="muted" style={{ fontSize: 12, marginTop: 6 }}>{s.detail}</div>
                    </div>
                  ))}
                </div>
              )}
            </Card>

            <Card title="工具画像">
              {!m || m.tools.length === 0 ? <Empty icon="bolt" title="暂无工具调用" /> : (
                <table className="table">
                  <thead><tr><th>工具</th><th>调用</th><th>成功率</th><th>平均耗时</th></tr></thead>
                  <tbody>
                    {m.tools.map((t) => {
                      const rate = t.calls ? t.ok / t.calls : 0;
                      return (
                        <tr key={t.tool} className="plain">
                          <td className="mono">{t.tool}</td>
                          <td className="num">{t.calls}</td>
                          <td>
                            <div className="bar"><i style={{ width: `${Math.round(rate * 100)}%` }} /></div>
                            <span className="muted" style={{ fontSize: 11 }}>{Math.round(rate * 100)}%</span>
                          </td>
                          <td className="num">{t.avg_ms}ms</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              )}
              <div className="divider" />
              <div className="row wrap" style={{ gap: 8 }}>
                {Object.entries(m?.failures ?? {}).map(([k, v]) => (
                  <span key={k} className="chip bad">{k} · {v}</span>
                ))}
                {Object.keys(m?.failures ?? {}).length === 0 && <span className="chip ok">无异常信号</span>}
              </div>
            </Card>
          </div>

          <Card
            title={`执行日志（${filtered.length}/${logs.length}）`}
            extra={
              <div className="row" style={{ gap: 8 }}>
                <div className="segmented">
                  {Object.entries(KIND_LABEL).map(([k, label]) => (
                    <div key={k} className={kind === k ? "active" : ""} onClick={() => setKind(k)}>{label}</div>
                  ))}
                </div>
                <input value={q} placeholder="搜索日志…" onChange={(e) => setQ(e.target.value)} style={{ width: 200 }} />
              </div>
            }
          >
            {filtered.length === 0 ? <Empty icon="search" title="没有匹配的日志" /> : (
              <div className="logtable scroll-y" style={{ maxHeight: 520 }}>
                {filtered.map((a) => (
                  <div key={a.seq} className={`logrow ${a.kind}`}>
                    <div className="logmeta">
                      <span className="mono">#{a.seq}</span>
                      <span className="kind">{a.kind}</span>
                      {a.intent_id ? <span className="mono">intent {a.intent_id}</span> : null}
                      <span className="muted">{relTime(a.created_at)}</span>
                    </div>
                    <div className="logbody">
                      <div className="logtitle"><Mark text={a.title} /></div>
                      {a.body && <pre><Mark text={a.body.slice(0, 2000)} /></pre>}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </Card>

          {global && (
            <Card title="全局态势" extra={<span className="chip">{global.tasks.total} 任务</span>}>
              <div className="grid-3">
                <div>
                  <div className="muted" style={{ fontSize: 12 }}>任务状态</div>
                  {Object.entries(global.tasks).filter(([k]) => !["total", "tokens"].includes(k)).map(([k, v]) => (
                    <div key={k} className="row" style={{ justifyContent: "space-between" }}>
                      <span className="muted">{k}</span><span className="num">{v}</span>
                    </div>
                  ))}
                </div>
                <div>
                  <div className="muted" style={{ fontSize: 12 }}>高频工具</div>
                  {(global.tools ?? []).slice(0, 6).map((t) => (
                    <div key={t.tool} className="row" style={{ justifyContent: "space-between" }}>
                      <span className="mono">{t.tool}</span><span className="num">{t.calls}</span>
                    </div>
                  ))}
                </div>
                <div>
                  <div className="muted" style={{ fontSize: 12 }}>审计动作</div>
                  {(global.audit ?? []).slice(0, 6).map((a) => (
                    <div key={a.action} className="row" style={{ justifyContent: "space-between" }}>
                      <span className="mono">{a.action}</span><span className="num">{a.count}</span>
                    </div>
                  ))}
                </div>
              </div>
            </Card>
          )}
        </>
      )}
    </div>
  );
}

/** 日志与洞察页。 */
export default function LogsPage() {
  return <LogsInner />;
}
