"use client";
import DataPage, { col } from "@/components/pages/DataPage";
import { api } from "@/lib/api";

export default function Page() {
  return (
    <DataPage<any>
      title="知识库"
      subtitle="打法卡 / 经验 / 情景记忆（向量 + 词面混合召回）"
      loader={async () => (await api.knowledge(200)).items || []}
      rowKey={(r) => r.id}
      searchKeys={(r) => `${r.title} ${r.kind}`}
      actions={<button className="btn ghost" onClick={() => api.knowledgeReindex().catch(() => {})}>重建索引</button>}
      columns={[
        { key: "id", label: "ID", width: 64 },
        col.chip("kind", "类型"),
        col.text("title", "标题", 380),
        { key: "hits", label: "命中", width: 64, render: (r: any) => String(r.hits ?? 0) },
        { key: "status", label: "状态", width: 80 },
      ]}
      detail={(r) => (
        <div className="card">
          <div className="card-title">{r.title}</div>
          <pre className="scroll-y" style={{ maxHeight: 520, whiteSpace: "pre-wrap", fontSize: 12 }}>
{r.body || "（无正文）"}
          </pre>
        </div>
      )}
    />
  );
}
