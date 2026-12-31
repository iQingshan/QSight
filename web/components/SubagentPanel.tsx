"use client";

import { useEffect, useMemo, useState } from "react";
import { api } from "@/lib/api";
import { Card, Empty, Icon, relTime } from "@/components/ui";
import { useGlobalActivity } from "@/lib/useGlobalActivity";

const ROLE_LABEL: Record<string, string> = {
  chain_owner: "链拥有者", source_auditor: "源码审计", business_tester: "业务逻辑",
  protocol_tester: "协议/Agent/合约", verifier: "独立验证", coverage_manager: "覆盖管理",
};

/** 从事件日志派生角色/子 Agent 协作视图（无需额外后端接口）。 */
export default function SubagentPanel({ id }: { id: string }) {
  const [items, setItems] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let alive = true;
    const load = () => api.taskEventLog(id, 1000)
      .then((d: any) => { if (alive) { setItems(d?.items || []); setLoading(false); } })
      .catch(() => { if (alive) setLoading(false); });
    load();
    return () => { alive = false; };
  }, [id]);
  useGlobalActivity(() => {
    api.taskEventLog(id, 1000)
      .then((d: any) => setItems(d?.items || []))
      .catch(() => {});
  }, 1500);

  const roles = useMemo(() => {
    const m: Record<string, any> = {};
    for (const e of items) {
      const p = e.payload || {};
      const role = String(p.role || (e.kind === "role.assigned" ? p.role : "") || "");
      if (!role || role === "worker") continue;
      const r = (m[role] ||= { role, started: 0, done: 0, blocked: 0, last: null });
      if (e.kind === "action.started") r.started += 1;
      if (e.kind === "action.finished") {
        r.done += 1;
        if (p.done === false || p.blocked_by) r.blocked += 1;
      }
      r.last = e;
    }
    return Object.values(m);
  }, [items]);

  const handoffs = useMemo(
    () => {
      const finished: Record<string, any> = {};
      for (const e of items) if (e.kind === "handoff.finished") finished[String((e.payload || {}).id || "")] = e.payload || {};
      return items.filter((e) => e.kind === "handoff.issued").slice(-24).reverse()
        .map((e) => ({ ...e, _finished: finished[String((e.payload || {}).id || "")] || null }));
    },
    [items],
  );

  if (loading) return <div className="skeleton" style={{ height: 150 }} />;

  return (
    <div className="stack">
      <Card title="角色分工" extra={<span className="chip"><Icon name="target" size={13} /> 事件投影</span>}>
        {roles.length === 0 ? (
          <Empty icon="target" title="还没有角色分工记录" hint="任务进入规划/验证后，role.assigned 与 action 事件会在这里汇总。" />
        ) : (
          <div className="role-grid">
            {roles.map((r) => (
              <div className="role-card" key={r.role}>
                <div className="role-head">
                  <b>{ROLE_LABEL[r.role] || r.role}</b>
                  <span className="mono muted">{r.role}</span>
                </div>
                <div className="role-stats">
                  <span>执行 {r.started}</span>
                  <span>完成 {r.done}</span>
                  <span className={r.blocked > 0 ? "role-warn" : ""}>阻塞 {r.blocked}</span>
                </div>
                <div className="role-last muted">
                  {r.last ? `${r.last.kind} · ${relTime(r.last.created_at)}` : "暂无事件"}
                </div>
              </div>
            ))}
          </div>
        )}
      </Card>

      <Card title="子 Agent Handoff" extra={<span className="muted" style={{ fontSize: 12 }}>handoff.issued</span>}>
        {handoffs.length === 0 ? (
          <Empty icon="chat" title="暂无子 Agent handoff" hint="使用 subagent_run 时，目标、角色和结果会写进事件日志。" />
        ) : (
          <div className="handoff-list">
            {handoffs.map((e) => {
              const p = e.payload || {};
              const fin = e._finished || {};
              const depth = Number(p.depth || 1);
              return (
                <div className="handoff-row" key={e.id} style={{ marginLeft: Math.max(0, depth - 1) * 18 }}>
                  <span className="handoff-tree">{p.parent_subagent_id ? "└" : "•"}</span>
                  <span className="chip">{ROLE_LABEL[p.role] || p.role || "subagent"}</span>
                  <span className="handoff-obj">{String(p.objective || "").slice(0, 140)}</span>
                  <span className={`chip ${fin.id ? (fin.ok ? "chip-ok" : "chip-muted") : "chip-warn"}`}>
                    {fin.id ? (fin.ok ? "已完成" : "失败") : "运行中/无结果"}
                  </span>
                  <span className="muted mono">{p.id || ""} · depth {p.depth || 1}</span>
                  <span className="muted">{relTime(e.created_at)}</span>
                  {fin.summary ? <span className="handoff-summary muted">结果：{String(fin.summary).slice(0, 180)}</span> : null}
                  {fin.error ? <span className="handoff-summary role-warn">错误：{String(fin.error).slice(0, 180)}</span> : null}
                </div>
              );
            })}
          </div>
        )}
      </Card>
    </div>
  );
}
