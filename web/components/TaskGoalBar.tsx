"use client";

import { useEffect, useMemo, useState } from "react";
import { api } from "@/lib/api";
import { Icon } from "@/components/ui";

/** 任务详情常驻目标条：一眼看到 Goal / todo / 阻塞与产出漏斗。 */
export default function TaskGoalBar({ id }: { id: string }) {
  const [goals, setGoals] = useState<any[]>([]);
  const [proj, setProj] = useState<any>(null);

  const load = () => {
    api.taskGoals(id).then((d: any) => setGoals(d?.goals || [])).catch(() => {});
    api.taskProjection(id).then(setProj).catch(() => {});
  };
  useEffect(() => {
    load();
    let timer: number | undefined;
    const on = () => {
      if (timer) return;
      timer = window.setTimeout(() => { timer = undefined; load(); }, 400);
    };
    window.addEventListener("qsight:task-activity", on);
    return () => {
      window.removeEventListener("qsight:task-activity", on);
      if (timer) window.clearTimeout(timer);
    };
  }, [id]);

  const open = useMemo(
    () => goals.filter((g) => !["done", "closed"].includes(String(g.state || ""))),
    [goals],
  );
  const primary = open[0] || goals[0];
  const todos = primary?.todos || [];
  const done = todos.filter((t: any) => t.done).length;
  const pct = todos.length ? Math.round((done / todos.length) * 100) : 0;
  const finding = proj?.findings || {};
  const cov = proj?.coverage || {};
  const state = String(primary?.state || "none");
  const stateLabel: Record<string, string> = {
    open: "待推进", active: "进行中", blocked: "已阻塞", done: "已完成", closed: "已关闭", none: "暂无 Goal",
  };

  return (
    <section className={`goalbar ${primary ? "has-goal" : ""}`}>
      <div className="goalbar-main">
        <div className="goalbar-top">
          <span className="goalbar-kicker"><Icon name="target" size={13} /> 任务目标</span>
          <span className={`goalbar-state state-${state}`}>{stateLabel[state] || state}</span>
          {primary?.source === "task_goal" ? <span className="goalbar-wf">规划分解</span> : null}
          {primary?.workflow ? <span className="goalbar-wf">{primary.workflow}</span> : null}
          {goals.length > 1 ? <span className="goalbar-more">+{goals.length - 1} 个 Goal</span> : null}
        </div>
        <div className="goalbar-title">{primary?.title || "当前任务尚未建立持久 Goal"}</div>
        <div className="goalbar-progress">
          <div className="goalbar-track"><i style={{ width: `${pct}%` }} /></div>
          <span className="mono">{done}/{todos.length}</span>
          <span className="muted">当前 todo</span>
        </div>
        {primary?.note ? <div className="goalbar-note" title={primary.note}>{primary.note}</div> : null}
        {todos.length ? (
          <div className="goalbar-todos">
            {todos.slice(0, 4).map((t: any) => (
              <span key={t.id} className={`goalbar-todo ${t.done ? "done" : ""}`}>
                <i>{t.done ? "✓" : "•"}</i> {String(t.text || "").slice(0, 42)}
              </span>
            ))}
          </div>
        ) : null}
      </div>
      <div className="goalbar-side">
        <div className="goalbar-metric"><b>{finding.total ?? 0}</b><span>findings</span></div>
        <div className="goalbar-metric"><b>{finding.verified ?? 0}</b><span>verified</span></div>
        <div className="goalbar-metric"><b>{finding.impact ?? 0}</b><span>impact</span></div>
        <div className="goalbar-metric"><b>{cov.tested ?? 0}<small>/{cov.known ?? 0}</small></b><span>coverage</span></div>
      </div>
    </section>
  );
}
