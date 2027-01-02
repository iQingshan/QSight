"use client";
import { useEffect, useState } from "react";
import { Card, Icon, PageHeader, TableWrap } from "@/components/ui";
import { api } from "@/lib/api";

export default function Page() {
  const [items, setItems] = useState<any[]>([]);
  const load = () => api.schedules().then((r) => setItems(r.items || [])).catch(() => {});
  useEffect(() => { load(); const t = setInterval(load, 10000); return () => clearInterval(t); }, []);

  return (
    <div className="page">
      <PageHeader
        title="调度"
        subtitle="定时/周期任务的排期（含暂停、立即执行）"
        actions={
          <button type="button" className="ghost" onClick={load}>
            <Icon name="refresh" size={14} /> 刷新
          </button>
        }
      />
      <Card title={`排期（${items.length}）`}>
        {items.length === 0 ? <div className="muted text-base">还没有排期任务</div> : (
          <TableWrap label="排期列表">
            <table className="table">
              <thead><tr><th>名称</th><th>频率</th><th>状态</th><th>下次执行</th></tr></thead>
              <tbody>
                {items.map((s) => (
                  <tr key={s.id ?? s.name}>
                    <td>{s.name || s.id}</td>
                    <td className="mono text-sm">{s.cron || s.interval || "-"}</td>
                    <td><span className="chip">{s.enabled === false ? "暂停" : "启用"}</span></td>
                    <td className="muted text-sm">{String(s.next_run_at || "-").slice(0, 19)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableWrap>
        )}
      </Card>
    </div>
  );
}
