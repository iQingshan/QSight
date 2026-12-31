"use client";
import DataPage, { col } from "@/components/pages/DataPage";
import { api } from "@/lib/api";

export default function Page() {
  return (
    <DataPage<any>
      title="归档"
      subtitle="已归档的任务（可恢复，不占运行资源）"
      loader={async () => (await api.archives()).items || []}
      rowKey={(r) => r.id ?? r.task_id}
      searchKeys={(r) => `${r.title} ${r.task_id}`}
      columns={[
        { key: "title", label: "任务", width: 320 },
        col.chip("status", "状态"),
        { key: "archived_at", label: "归档时间", width: 120,
          render: (r: any) => <span className="muted">{String(r.archived_at || "-").slice(0, 19)}</span> },
      ]}
    />
  );
}
