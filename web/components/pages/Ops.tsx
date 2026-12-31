"use client";

import { useEffect, useMemo, useState } from "react";
import { api } from "@/lib/api";
import type { LlmByModel, LlmByRole, LlmByTask, LlmRecord, LlmSummary } from "@/lib/api";
import { Card, Empty, Icon, relTime, useToast } from "@/components/ui";

const ROLE_LABEL: Record<string, string> = {
  "": "全部", planner: "规划", worker: "执行", judge: "评审",
  chat: "对话", goals: "目标", reporter: "报告", researcher: "研究",
};

export function LlmPanel({ onError }: { onError: (s: string) => void }) {
  const [rows, setRows] = useState<LlmRecord[]>([]);
  const [summary, setSummary] = useState<LlmSummary | null>(null);
  const [byRole, setByRole] = useState<LlmByRole[]>([]);
  const [byModel, setByModel] = useState<LlmByModel[]>([]);
  const [byTask, setByTask] = useState<LlmByTask[]>([]);
  const [role, setRole] = useState("");
  const [open, setOpen] = useState<LlmRecord | null>(null);

  const load = () => {
    api.llmRecords({ role, limit: 80 })
      .then((r) => { setRows(r.items); setSummary(r.summary); setByRole(r.by_role); })
      .catch((e) => onError(String(e)));
    api.llmByModel().then((r) => setByModel(r.items)).catch(() => {});
    api.llmByTask().then((r) => setByTask(r.items)).catch(() => {});
  };
  useEffect(load, [role]);

  const rate = summary ? Math.round(summary.success_rate * 100) : 100;

  return (
    <>
      <div className="cards">
        <Card className="stat"><div className="k"><Icon name="bolt" size={15} /> 调用</div><div className="v num">{summary?.calls ?? 0}</div><div className="d">失败 {summary?.failures ?? 0}</div></Card>
        <Card className="stat"><div className="k"><Icon name="check" size={15} /> 成功率</div><div className="v num">{rate}%</div><div className="d">平均 {summary?.avg_ms ?? 0}ms</div></Card>
        <Card className="stat"><div className="k"><Icon name="activity" size={15} /> Token</div><div className="v num">{summary?.total_tokens ?? 0}</div><div className="d">输入 {summary?.prompt_tokens ?? 0} · 输出 {summary?.completion_tokens ?? 0}</div></Card>
        <Card className="stat"><div className="k"><Icon name="server" size={15} /> 模型</div><div className="v num">{byModel.length}</div><div className="d">{byModel[0] ? `${byModel[0].provider}/${byModel[0].model || "默认"}` : "（无）"}</div></Card>
      </div>

      <div className="grid-2" style={{ marginTop: 18, alignItems: "start" }}>
        <Card title="按角色" extra={<span className="chip">{byRole.length}</span>}>
          {byRole.length === 0 ? <Empty icon="bolt" title="还没有调用记录" hint="跑一个任务或发一句对话就会产生记录。" /> : (
            <table className="table">
              <thead><tr><th>角色</th><th>调用</th><th>失败</th><th>平均耗时</th></tr></thead>
              <tbody>
                {byRole.map((r) => (
                  <tr key={r.role} className="plain">
                    <td className="mono">{ROLE_LABEL[r.role] || r.role}</td>
                    <td className="num">{r.calls}</td>
                    <td className="num">{r.failures}</td>
                    <td className="num">{r.avg_ms}ms</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>
        <Card title="按任务" extra={<span className="chip">{byTask.length}</span>}>
          {byTask.length === 0 ? <Empty icon="tasks" title="暂无任务级调用" /> : (
            <div className="stack">
              {byTask.slice(0, 8).map((t) => (
                <div key={t.task_id || "none"} className="row" style={{ justifyContent: "space-between" }}>
                  <span style={{ fontSize: 13 }}>{t.title || "（会话/复测等）"}</span>
                  <span className="mono muted" style={{ fontSize: 12 }}>{t.calls} 次 · {t.tokens} token</span>
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>

      <Card
        title={`调用明细（${rows.length}）`}
        extra={
          <div className="segmented">
            {Object.entries(ROLE_LABEL).map(([k, label]) => (
              <div key={k || "all"} className={role === k ? "active" : ""} onClick={() => setRole(k)}>{label}</div>
            ))}
          </div>
        }
      >
        {rows.length === 0 ? <Empty icon="search" title="没有匹配记录" /> : (
          <div className="scroll-y" style={{ maxHeight: 460 }}>
            <table className="table">
              <thead><tr><th>时间</th><th>角色</th><th>用途</th><th>耗时</th><th>字符</th><th>状态</th></tr></thead>
              <tbody>
                {rows.map((r) => (
                  <tr key={r.id} onClick={() => setOpen(r)} style={{ cursor: "pointer" }}>
                    <td className="muted">{relTime(r.ts)}</td>
                    <td className="mono">{ROLE_LABEL[r.role] || r.role}</td>
                    <td className="mono">{r.purpose}</td>
                    <td className="num">{r.latency_ms}ms</td>
                    <td className="num">{r.prompt_chars}→{r.reply_chars}</td>
                    <td>{r.ok ? <span className="chip ok">成功</span> : <span className="chip bad">失败</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      {open && (
        <Card title={`调用 #${open.id} · ${open.role}/${open.purpose}`}
          extra={<button className="ghost" onClick={() => setOpen(null)}>关闭</button>}>
          <div className="row wrap" style={{ gap: 8, marginBottom: 10 }}>
            <span className="chip mono">{open.provider || "-"}/{open.model || "默认"}</span>
            <span className="chip">{open.latency_ms}ms</span>
            <span className={`chip ${open.ok ? "ok" : "bad"}`}>{open.ok ? "成功" : "失败"}</span>
            {open.task_id && <span className="chip mono">task {open.task_id}</span>}
          </div>
          {open.error && <div className="banner"><Icon name="x" size={14} /> {open.error}</div>}
          <div className="muted" style={{ fontSize: 12, marginBottom: 4 }}>请求摘录</div>
          <pre className="scroll-y" style={{ maxHeight: 220 }}>{open.request}</pre>
          <div className="muted" style={{ fontSize: 12, margin: "10px 0 4px" }}>响应摘录</div>
          <pre className="scroll-y" style={{ maxHeight: 220 }}>{open.response || "（空）"}</pre>
        </Card>
      )}
    </>
  );
}

/* ------------------------------- 流量 ------------------------------- */
