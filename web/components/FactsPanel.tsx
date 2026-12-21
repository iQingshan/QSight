"use client";

import { useEffect, useState } from "react";
import { api } from "@/lib/api";
import { Card, Empty, relTime } from "@/components/ui";

const STATE_LABEL: Record<string, string> = {
  open: "有效",
  stale: "待重核",
  refuted: "已推翻",
};

export default function FactsPanel({ taskId }: { taskId: string }) {
  const [items, setItems] = useState<any[]>([]);
  const [summary, setSummary] = useState("");
  const [detail, setDetail] = useState("");
  const [editing, setEditing] = useState<number | null>(null);
  const [edSummary, setEdSummary] = useState("");
  const [edDetail, setEdDetail] = useState("");
  const [edState, setEdState] = useState("open");
  const [err, setErr] = useState("");

  const load = () =>
    api.facts(taskId).then((r) => setItems((r.items || []) as any[])).catch((e) => setErr(String(e)));

  useEffect(() => { load(); }, [taskId]);

  const add = async () => {
    if (!summary.trim()) return;
    setErr("");
    try {
      await api.addFact(taskId, summary.trim(), detail.trim());
      setSummary(""); setDetail("");
      await load();
    } catch (e) { setErr(String(e)); }
  };

  const startEdit = (f: any) => {
    setEditing(f.id); setEdSummary(f.summary || ""); setEdDetail(f.detail || "");
    setEdState(f.state || "open");
  };

  const save = async (fid: number) => {
    setErr("");
    try {
      await api.updateFact(fid, taskId, { summary: edSummary, detail: edDetail, state: edState });
      setEditing(null);
      await load();
    } catch (e) { setErr(String(e)); }
  };

  const del = async (fid: number) => {
    setErr("");
    try {
      await api.deleteFact(fid, taskId);
      await load();
    } catch (e) { setErr(String(e)); }
  };

  return (
    <div className="stack">
      <Card title={`事实（${items.length}）`} extra={<span className="chip">人工可增/改/删</span>}>
        <div className="row" style={{ gap: 8, flexWrap: "wrap", marginBottom: 10 }}>
          <input value={summary} placeholder="新增事实摘要…" style={{ width: 320 }}
                 onChange={(e) => setSummary(e.target.value)} />
          <input value={detail} placeholder="证据/详情（可选）" style={{ width: 320 }}
                 onChange={(e) => setDetail(e.target.value)} />
          <button className="primary" onClick={add} disabled={!summary.trim()}>新增事实</button>
        </div>
        {err ? <div className="muted" style={{ color: "var(--danger, #c33)" }}>{err}</div> : null}
        {items.length === 0 ? (
          <Empty icon="search" title="还没有事实" hint="任务运行时会产生；也可以在这里人工添加一条。" />
        ) : (
          <div className="stack" style={{ gap: 8 }}>
            {items.map((f: any) => (
              <div key={f.id} className="card" style={{ padding: 10 }}>
                {editing === f.id ? (
                  <div className="stack" style={{ gap: 6 }}>
                    <input value={edSummary} onChange={(e) => setEdSummary(e.target.value)}
                           style={{ width: "100%" }} />
                    <textarea value={edDetail} rows={3} onChange={(e) => setEdDetail(e.target.value)}
                              style={{ width: "100%" }} />
                    <div className="row" style={{ gap: 8 }}>
                      <select value={edState} onChange={(e) => setEdState(e.target.value)}>
                        <option value="open">有效</option>
                        <option value="stale">待重核</option>
                        <option value="refuted">已推翻</option>
                      </select>
                      <button className="primary" onClick={() => save(f.id)}>保存</button>
                      <button onClick={() => setEditing(null)}>取消</button>
                    </div>
                  </div>
                ) : (
                  <>
                    <div className="row" style={{ justifyContent: "space-between" }}>
                      <div>
                        <span className="chip">{STATE_LABEL[f.state] || f.state || "有效"}</span>{" "}
                        <b>#{f.id}</b> {f.summary}
                      </div>
                      <div className="row" style={{ gap: 6 }}>
                        <button onClick={() => startEdit(f)}>编辑</button>
                        <button onClick={() => del(f.id)}>删除</button>
                      </div>
                    </div>
                    {f.detail ? (
                      <pre style={{ whiteSpace: "pre-wrap", margin: "6px 0 0", fontSize: 12 }}>
                        {String(f.detail).slice(0, 800)}
                      </pre>
                    ) : null}
                    <div className="muted" style={{ fontSize: 11, marginTop: 4 }}>
                      {f.payload?.manual ? "人工录入" : "系统产出"}
                      {f.created_at ? ` · ${relTime(f.created_at)}` : ""}
                    </div>
                  </>
                )}
              </div>
            ))}
          </div>
        )}
      </Card>
    </div>
  );
}
