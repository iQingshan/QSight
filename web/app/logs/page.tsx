"use client";

import { useEffect, useMemo, useState } from "react";
import { api } from "@/lib/api";
import type { GlobalInsights, Suggestion, TaskInsights } from "@/lib/api";
import type { Activity, Task } from "@/lib/types";
import { Card, Empty, Mark, Notice, PageHeader, Stat, StatGrid, TableWrap, relTime, useInterval } from "@/components/ui";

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
      <PageHeader
        title="日志与洞察"
        subtitle="agent 每一步都在这里；指标与建议由日志规则引擎生成，用于下一轮能力提升。"
        actions={
          <select className="u-width-280px" value={taskId} onChange={(e) => setTaskId(e.target.value)}  aria-label="选择任务">
            {tasks.length === 0 && <option value="">（暂无任务）</option>}
            {tasks.map((t) => (
              <option key={t.id} value={t.id}>{t.title || t.goal.slice(0, 30)} · {t.status}</option>
            ))}
          </select>
        }
      />

      <div className="flex items-center gap-8 flex-wrap mb-12">
        <input className="u-width-220px" placeholder="搜索日志…" value={q} aria-label="搜索日志"
               onChange={(e) => setQ(e.target.value)}  />
        <select className="u-width-140px" value={who} onChange={(e) => setWho(e.target.value)}  aria-label="按角色过滤">
          <option value="">全部角色</option>
          <option value="planner">规划</option>
          <option value="worker">执行</option>
          <option value="system">系统</option>
                    <option value="supervisor">监督</option>
          <option value="human">人工</option>
        </select>
        <label className="flex items-center gap-6 text-base">
          <input type="checkbox" checked={onlyErr} onChange={(e) => setOnlyErr(e.target.checked)} />
          只看异常
        </label>
        <span className="muted text-sm">
          共 {logs.length} 条{who || onlyErr || q ? ` · 过滤后 ${filtered.length} 条` : ""}
        </span>
      </div>

      {err && <Notice>{err}</Notice>}

      {!taskId ? (
        <Card><Empty icon="activity" title="还没有任务日志" hint="创建任务后，这里会显示实时步骤、工具统计与改进建议。" /></Card>
      ) : (
        <>
          <StatGrid>
            <Stat label="轮次" icon="activity" value={m?.rounds ?? "-"} />
            <Stat label="意图" icon="target" value={m?.intents.total ?? 0}
                  hint={`无产出 ${m?.intents.no_result ?? 0}`} />
            <Stat label="工具成功率" icon="server"
                  value={m?.tool_success_rate != null ? `${Math.round(m.tool_success_rate * 100)}%` : "-"}
                  hint={`平均 ${m?.tool_avg_ms ?? 0}ms`} />
            <Stat label="平均步数" icon="clock" value={m?.intents.avg_steps ?? 0}
                  hint={`峰值 ${m?.intents.max_steps ?? 0}`} />
            <Stat label="产出" icon="bug" value={m?.outputs.facts ?? 0}
                  hint={`资产 ${m?.outputs.assets ?? 0} · 漏洞 ${m?.outputs.findings ?? 0}`} />
          </StatGrid>

          <div className="grid-2 u-margin-top-18px u-align-items-start" >
            <Card title="能力建议" extra={<span className="chip">{insight?.suggestions.length ?? 0} 条</span>}>
              {!insight ? <div className="skeleton u-height-80px"  /> : (
                <div className="stack">
                  {insight.suggestions.map((s: Suggestion) => (
                    <div key={s.code} className={`insight ${s.level}`}>
                      <div className="row justify-between" >
                        <div className="row u-gap-8px" >
                          <span className={`chip ${s.level === "high" ? "bad" : s.level === "medium" ? "" : "ok"}`}>
                            {LEVEL_LABEL[s.level]}
                          </span>
                          <strong className="text-base">{s.title}</strong>
                        </div>
                        <span className="mono muted">{s.code}</span>
                      </div>
                      <div className="muted text-sm mt-6">{s.detail}</div>
                    </div>
                  ))}
                </div>
              )}
            </Card>

            <Card title="工具画像">
              {!m || m.tools.length === 0 ? <Empty icon="bolt" title="暂无工具调用" /> : (
                <TableWrap label="工具画像">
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
                              <span className="muted text-xs">{Math.round(rate * 100)}%</span>
                            </td>
                            <td className="num">{t.avg_ms}ms</td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </TableWrap>
              )}
              <div className="divider" />
              <div className="row wrap u-gap-8px" >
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
              <div className="row u-gap-8px" >
                <div className="segmented">
                  {Object.entries(KIND_LABEL).map(([k, label]) => (
                    <div key={k} className={kind === k ? "active" : ""} onClick={() => setKind(k)}>{label}</div>
                  ))}
                </div>
                <input className="u-width-200px" value={q} placeholder="搜索日志…" onChange={(e) => setQ(e.target.value)}  />
              </div>
            }
          >
            {filtered.length === 0 ? <Empty icon="search" title="没有匹配的日志" /> : (
              <div className="logtable scroll-y u-max-height-520px" >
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
                  <div className="muted text-sm">任务状态</div>
                  {Object.entries(global.tasks).filter(([k]) => !["total", "tokens"].includes(k)).map(([k, v]) => (
                    <div key={k} className="row justify-between" >
                      <span className="muted">{k}</span><span className="num">{v}</span>
                    </div>
                  ))}
                </div>
                <div>
                  <div className="muted text-sm">高频工具</div>
                  {(global.tools ?? []).slice(0, 6).map((t) => (
                    <div key={t.tool} className="row justify-between" >
                      <span className="mono">{t.tool}</span><span className="num">{t.calls}</span>
                    </div>
                  ))}
                </div>
                <div>
                  <div className="muted text-sm">审计动作</div>
                  {(global.audit ?? []).slice(0, 6).map((a) => (
                    <div key={a.action} className="row justify-between" >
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
