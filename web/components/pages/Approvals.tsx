"use client";
import { useEffect, useState } from "react";
import { api } from "@/lib/api";
import type { Approval } from "@/lib/types";
import { Card, Empty, Icon, relTime, useToast } from "@/components/ui";
import { useGlobalActivity } from "@/lib/useGlobalActivity";

export default function Approvals() {
  const [pending, setPending] = useState<Approval[]>([]);
  const [history, setHistory] = useState<Approval[]>([]);
  const [err, setErr] = useState("");
  const { push } = useToast();

  const load = () => {
    api.approvals("pending").then((r) => setPending(r.items)).catch((e) => setErr(String(e)));
    api.approvals("allow").then((r) => setHistory(r.items)).catch(() => {});
  };
  useEffect(load, []);
  useGlobalActivity(load, 1200);

  const decide = async (id: number, d: "allow" | "deny") => {
    try {
      await api.decide(id, d, d === "deny" ? "人工拒绝" : "人工放行");
      push("ok", d === "allow" ? "已放行，worker 继续执行" : "已拒绝，worker 会换方向");
      load();
    } catch (e) { push("err", String(e)); }
  };

  return (
    <div>
      <div className="page-head">
        <div>
          <h1>审批</h1>
          <div className="sub">高危动作（爆破、写入、解释器执行等）在 graph 内被 interrupt 挂起，人工决策后从断点恢复。</div>
        </div>
        <div className="spacer" />
        <span className="chip bad"><Icon name="clock" size={13} /> 待处理 {pending.length}</span>
      </div>

      {err && <div className="banner"><Icon name="x" size={15} /> {err}</div>}

      {pending.length === 0 ? (
        <Card><Empty icon="check" title="没有待审批动作" hint="当 worker 请求执行高风险命令时，这里会出现卡片。" /></Card>
      ) : (
        <div className="stack">
          {pending.map((a) => (
            <Card key={a.id} className="card hover">
              <div className="row" style={{ justifyContent: "space-between", marginBottom: 10 }}>
                <div className="row" style={{ gap: 10 }}>
                  <span className="pill awaiting_approval"><i className="dot" /> 待审批</span>
                  <span className="chip">{a.tool}</span>
                  <span className="mono muted">task {a.task_id}</span>
                </div>
                <span className="muted" style={{ fontSize: 11.5 }}>{relTime(a.created_at)}</span>
              </div>
              <pre className="mono" style={{ margin: 0, padding: 12, borderRadius: 10, background: "rgba(4,8,14,0.6)",
                border: "1px solid var(--line)", whiteSpace: "pre-wrap", color: "#ffd7de" }}>{a.command}</pre>
              <div className="row" style={{ justifyContent: "space-between", marginTop: 12 }}>
                <span className="muted" style={{ fontSize: 12 }}>{a.reason || "需要人工确认风险"}</span>
                <div className="row" style={{ gap: 8 }}>
                  <button className="primary" onClick={() => decide(a.id, "allow")}><Icon name="check" size={14} /> 放行</button>
                  <button className="danger" onClick={() => decide(a.id, "deny")}><Icon name="x" size={14} /> 拒绝</button>
                </div>
              </div>
            </Card>
          ))}
        </div>
      )}

      <div style={{ marginTop: 20 }}>
        <Card title={`最近放行（${history.length}）`}>
          {history.length === 0 ? <Empty icon="clock" title="暂无历史记录" /> : (
            <table className="table">
              <thead><tr><th>任务</th><th>命令</th><th>状态</th></tr></thead>
              <tbody>
                {history.slice(0, 15).map((a) => (
                  <tr key={a.id}>
                    <td className="mono">{a.task_id}</td>
                    <td className="mono muted">{(a.command || "").slice(0, 80)}</td>
                    <td><span className="chip ok">{a.status}</span></td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>
      </div>
    </div>
  );
}
