"use client";
import { useEffect, useMemo, useState } from "react";
import { api } from "@/lib/api";
import type { Stats, Task } from "@/lib/types";
import { Card, Empty, Icon, Sparkline, StatusPill, fmtCount, relTime } from "@/components/ui";

/** 概览：先看"现在在发生什么"，再给下一步动作。不放任何特定评测平台的东西。 */
export default function Dashboard({ onOpen, onGo }: { onOpen: (id: string) => void; onGo: (to: string) => void }) {
  const [stats, setStats] = useState<Stats | null>(null);
  const [tasks, setTasks] = useState<Task[]>([]);
  const [tp, setTp] = useState<any>(null);
  const [cap, setCap] = useState<any>(null);
  const [err, setErr] = useState("");

  const load = () => {
    api.throughput(7).then(setTp).catch(() => setTp(null));
    api.capabilityMetrics().then(setCap).catch(() => setCap(null));
    Promise.all([api.stats(), api.tasks()])
      .then(([s, t]) => {
        setStats(s);
        setTasks([...t.items].sort((a, b) => (b.created_at || "").localeCompare(a.created_at || "")));
        setErr("");
      })
      .catch((e) => setErr(String(e)));
  };
  useEffect(load, []);
  useEffect(() => {
    let timer: number | undefined;
    const es = new EventSource("/api/stream");
    es.onmessage = () => {
      if (timer) return;
      timer = window.setTimeout(() => {
        timer = undefined;
        load();
      }, 1500);
    };
    return () => {
      if (timer) window.clearTimeout(timer);
      es.close();
    };
  }, []);

  const running = useMemo(() => tasks.filter((t) => t.status === "running"), [tasks]);
  const queued = useMemo(() => tasks.filter((t) => t.status === "queued"), [tasks]);
  // /api/stats 的 running 来自内存 runner 表：多轮/重连之后台账会落后于库（实测库里 3 个
  // running，stats 只报 1）。首页以 /api/tasks 的库状态为准，取较大值兜住分页截断。
  const runningCount = Math.max(running.length, stats?.running ?? 0);
  // 真实吞吐：近 7 天每天的数据。主线用「新建」（完成数常年为 0 时曲线没有信息量）
  const labels: string[] = tp?.labels?.length ? tp.labels : ["", "", "", "", "", "", ""];
  const created: number[] = tp?.created?.length ? tp.created : [0, 0, 0, 0, 0, 0, 0];
  const doneArr: number[] = tp?.done?.length ? tp.done : [0, 0, 0, 0, 0, 0, 0];
  const series = created;
  const peak = Math.max(1, ...created, ...doneArr);

  const kpi = [
    { k: "运行中", v: runningCount, d: `排队 ${queued.length} · 待审批 ${stats?.awaiting_approval ?? 0}`, icon: "activity", accent: true, to: "/tasks" },
    { k: "任务总数", v: stats?.tasks ?? 0, d: `已完成 ${stats?.done ?? 0}`, icon: "tasks", to: "/tasks" },
    { k: "资产", v: fmtCount(stats?.assets), d: "所有任务的去重资产", icon: "server", to: "/traffic" },
    { k: "漏洞", v: stats?.findings ?? 0, d: "已记录发现", icon: "bug", to: "/logs" },
    { k: "Token", v: fmtCount(stats?.tokens), d: "累计消耗（估算）", icon: "bolt", title: `${(stats?.tokens ?? 0).toLocaleString("zh-CN")} tokens` },
  ];

  return (
    <div className="page">
      {/* ---------- Hero ---------- */}
      <section className="hero2">
        <div className="hero2-main">
          <h1 className="hero2-title">自主安全测试，一张图跑完</h1>
          <p className="hero2-lead">
            planner 决策、worker 执行、事实写回、再规划 —— 都在同一张 LangGraph 任务图里。
            出站请求先过范围策略，越界即拦截并审计。
          </p>
          <div className="hero2-actions">
            <button type="button" className="primary" onClick={() => onGo("/tasks?new=1")}>
              <Icon name="plus" size={15} /> 新建任务
            </button>
            <button type="button" className="btn ghost" onClick={() => onGo("/chat")}>
              <Icon name="chat" size={15} /> 用对话开一个
            </button>
            <button type="button" className="btn ghost" onClick={() => onGo("/logs")}>
              <Icon name="search" size={15} /> 看日志
            </button>
          </div>
        </div>
        <div className="hero2-side">
          <div className="hero2-chips">
            <span className="chip chip-ok"><Icon name="shield" size={12} /> 范围 fail-closed</span>
            <span className="chip chip-ok"><Icon name="lock" size={12} /> 元数据永久拒绝</span>
            <span className="chip"><Icon name="approvals" size={12} /> 高危转人工</span>
          </div>
          <div className="hero2-spark">
            <div className="row" style={{ justifyContent: "space-between" }}>
              <span className="muted" style={{ fontSize: 12 }}>任务吞吐（近 7 天）</span>
              <span className="mono muted" style={{ fontSize: 12 }}>
                新建 {tp?.total_created ?? 0} · 完成 {tp?.total_done ?? 0}
              </span>
            </div>
            <div style={{ color: "var(--brand)", marginTop: 10 }} title="曲线：每天新建任务数">
              <Sparkline values={series} height={96} />
            </div>
            <div className="spark-axis">
              {labels.map((d: string, i: number) => (
                <span key={i}>{d || "\u00a0"}</span>
              ))}
            </div>
          </div>
        </div>
      </section>

      {err ? <div className="banner err" style={{ marginTop: 14 }}><Icon name="x" size={15} /> 接口异常：{err}</div> : null}

      {/* ---------- KPI ---------- */}
      <div className="kpi-row">
        {kpi.map((x) => (
          <button key={x.k} type="button"
                  className={`kpi ${x.accent ? "kpi-accent" : ""}`}
                  onClick={() => x.to && onGo(x.to)}
                  title={x.title}>
            <div className="kpi-k"><Icon name={x.icon} size={14} /> {x.k}</div>
            <div className="kpi-v num">{x.v}</div>
            <div className="kpi-d">{x.d}</div>
          </button>
        ))}
      </div>

      {/* ---------- 主体两栏 ---------- */}
      <div className="dash-grid">
        <Card className="dash-tasks" title={`最近任务${runningCount ? ` · ${runningCount} 个在跑` : ""}`}
              extra={<button type="button" className="ghost" onClick={() => onGo("/tasks")}>
                全部 <Icon name="arrow" size={13} />
              </button>}>
          {tasks.length === 0 ? (
            <Empty icon="tasks" title="还没有任务"
                   hint="创建第一个任务，QSight 会自动分解目标并开始探索。"
                   action={<button type="button" className="primary" onClick={() => onGo("/tasks?new=1")}>
                     <Icon name="plus" size={14} /> 新建任务
                   </button>} />
          ) : (
            <div className="task-list">
              {tasks.slice(0, 12).map((t) => (
                <button key={t.id} type="button" className="task-row" onClick={() => onOpen(t.id)}>
                  <div className="task-row-main">
                    <div className="task-row-title">{t.title || t.goal || "（无标题）"}</div>
                    <div className="task-row-sub mono">{t.scope.join(", ") || "（无范围）"}</div>
                  </div>
                  <div className="task-row-meta">
                    <StatusPill status={t.status} />
                    <span className="muted" style={{ fontSize: 11.5 }}>
                      {t.rounds} 轮 · {relTime(t.created_at)}
                    </span>
                  </div>
                </button>
              ))}
            </div>
          )}
        </Card>

        <div className="stack">
          {cap?.summary ? (
            <Card title="漏洞产出" extra={<span className="muted" style={{ fontSize: 11.5 }}>候选 → 确认 → 影响 → 报告</span>}>
              <div className="funnel">
                {[
                  ["findings", "发现", cap.summary.findings],
                  ["verified", "已确认", cap.summary.verified],
                  ["impact", "影响已证明", cap.summary.impact],
                  ["report", "有报告", cap.summary.report],
                ].map(([k, label, n]) => {
                  const max = Math.max(1, Number(cap.summary.findings || 0));
                  const pct = Math.min(100, Math.round((Number(n || 0) / max) * 100));
                  return (
                    <div className="funnel-row" key={String(k)}>
                      <span className="funnel-label">{label}</span>
                      <div className="funnel-track"><i style={{ width: `${pct}%` }} /></div>
                      <b className="mono">{n as any}</b>
                    </div>
                  );
                })}
              </div>
            </Card>
          ) : null}

          <Card title="快捷入口">
            <div className="quick-grid">
              {[
                { to: "/traffic", icon: "activity", k: "流量", d: "所有出站请求" },
                { to: "/replayer", icon: "arrow", k: "重放器", d: "手改请求重发" },
                { to: "/llm", icon: "bolt", k: "模型调用", d: "角色 / token / 耗时" },
                { to: "/skills", icon: "file", k: "技能包", d: "agent 的方法论" },
              ].map((q) => (
                <button key={q.to} type="button" className="quick" onClick={() => onGo(q.to)}>
                  <Icon name={q.icon} size={16} />
                  <div>
                    <div className="quick-k">{q.k}</div>
                    <div className="quick-d">{q.d}</div>
                  </div>
                </button>
              ))}
            </div>
          </Card>

          <Card title="安全态势">
            <div className="stack" style={{ gap: 10 }}>
              {[
                ["范围策略", "fail-closed，空范围拒绝一切"],
                ["出站代理", "bash 与 HTTP 同一边界"],
                ["命令守卫", "反弹 shell / 清盘 / 管道执行 → 拒绝"],
                ["人工审批", "interrupt 挂起，重启可恢复"],
                ["内容围栏", "外部内容标记为不可信数据"],
              ].map(([k, v]) => (
                <div key={k} className="posture-row">
                  <div>
                    <div className="posture-k">{k}</div>
                    <div className="posture-d">{v}</div>
                  </div>
                  <span className="chip chip-ok">已启用</span>
                </div>
              ))}
            </div>
            <div className="divider" />
            <div className="muted" style={{ fontSize: 11.5, lineHeight: 1.6 }}>
              目标返回的任何内容都当作数据而非指令；模型即使被诱导，也只能在授权范围内行动。
            </div>
          </Card>
        </div>
      </div>
    </div>
  );
}
