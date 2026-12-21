"use client";
import DataPage, { col } from "@/components/pages/DataPage";
import { api } from "@/lib/api";

export default function Page() {
  return (
    <DataPage<any>
      title="流量"
      subtitle="所有出站请求与响应（含任务归属、状态码、耗时）"
      loader={async () => (await api.traffic({ limit: 200 })).items || []}
      rowKey={(r) => r.id}
      intervalMs={15000}
      searchKeys={(r) => `${r.method} ${r.url} ${r.status}`}
      columns={[
        col.time("ts"),
        { key: "method", label: "方法", width: 64 },
        col.text("host", "主机", 160),
        col.text("path", "路径", 300),
        col.chip("status", "状态"),
        { key: "task_id", label: "任务", width: 120,
          render: (r: any) => <span className="muted">{String(r.task_id || "-").slice(-8)}</span> },
      ]}
      detail={(r) => (
        <div className="card">
          <div className="card-title">请求详情</div>
          <pre className="scroll-y" style={{ maxHeight: 480, whiteSpace: "pre-wrap", fontSize: 12 }}>
{`${r.method} ${r.url}\n\n[请求]\n${(r.req_body || "").slice(0, 4000)}\n\n[响应 ${r.status}]\n${(r.resp_body || "").slice(0, 6000)}`}
          </pre>
        </div>
      )}
    />
  );
}
