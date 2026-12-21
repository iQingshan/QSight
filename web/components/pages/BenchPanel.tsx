"use client";
import { useEffect, useState } from "react";
import { Card, Empty, Icon } from "@/components/ui";
import { api } from "@/lib/api";
import { useGlobalActivity } from "@/lib/useGlobalActivity";

/**
 * 评测总览：一屏看完「分数 / 完成数 / 在跑题目 / 容器绑定」。
 * 只在配置了评测平台（tsec）时出现；没配就整块不渲染。
 */
export default function BenchPanel() {
  const [st, setSt] = useState<any>(null);
  const [chs, setChs] = useState<any[]>([]);
  const [err, setErr] = useState("");

  const load = () => {
    api.tsecStatus?.().then(setSt).catch(() => setSt(null));
    api.tsecChallenges?.().then((r: any) => {
      if (r?.items?.length) { setChs(r.items); setErr(""); }
      else if (r?.error) setErr(String(r.error));
      else setChs([]);
    }).catch((e: any) => setErr(String(e)));
  };
  useEffect(load, []);
  useGlobalActivity(load, 2500);

  if (!st?.token_set && !chs.length) return null;

  const items = (st?.state?.items || {}) as Record<string, any>;
  const solved = chs.filter((c) => Number(c.correct_flag_count || 0) >= Number(c.flag_count || 1));
  const score = solved.reduce((s, c) => s + Number(c.total_score || 0), 0);
  const total = chs.reduce((s, c) => s + Number(c.total_score || 0), 0);
  const running = Object.entries(items).filter(([, v]) => v?.status === "running");
  const queued = Object.entries(items).filter(([, v]) => v?.status === "waiting_slot");
  const byCode = Object.fromEntries(chs.map((c) => [c.unique_code, c]));

  return (
    <Card title="评测实例（TSecBench）"
          extra={
            <span className="muted" style={{ fontSize: 12 }}>
              {st?.running ? "进行中" : "未运行"} · 并发 {st?.state?.max_concurrent ?? "-"}
              {st?.state?.per_task_timeout_s === 0 ? " · 不限时" : ""}
            </span>
          }>
      {err ? (
        <div className="banner err" style={{ marginBottom: 10 }}>
          {/invalid_state|already finished|401|403/i.test(err)
            ? "评测会话已结束（平台侧 token 失效）—— 去设置里更新 QS_BENCH_TOKEN 后即可继续"
            : err}
        </div>
      ) : null}

      {chs.length ? (
      <div style={{ display: "flex", gap: 22, flexWrap: "wrap", marginBottom: 12 }}>
        <div>
          <div className="muted" style={{ fontSize: 12 }}>分数</div>
          <div className="num" style={{ fontSize: 22, fontWeight: 700 }}>
            {score}{total ? <span className="muted" style={{ fontSize: 13 }}> / {total}</span> : null}
          </div>
        </div>
        <div>
          <div className="muted" style={{ fontSize: 12 }}>已完成</div>
          <div className="num" style={{ fontSize: 22, fontWeight: 700 }}>
            {solved.length}<span className="muted" style={{ fontSize: 13 }}> / {chs.length || "-"}</span>
          </div>
        </div>
        <div>
          <div className="muted" style={{ fontSize: 12 }}>在跑</div>
          <div className="num" style={{ fontSize: 22, fontWeight: 700 }}>{running.length}</div>
        </div>
        <div>
          <div className="muted" style={{ fontSize: 12 }}>排队</div>
          <div className="num" style={{ fontSize: 22, fontWeight: 700 }}>{queued.length}</div>
        </div>
      </div>

      ) : null}

      {running.length === 0 && queued.length === 0 ? (
        <Empty title="当前没有在跑的题目" hint="点「调度」页或 /tsec/run 开一轮" />
      ) : (
        <table className="table">
          <thead><tr><th>题目</th><th>状态</th><th>容器</th><th>地址</th><th>绑定</th></tr></thead>
          <tbody>
            {[...running, ...queued].map(([code, it]) => {
              const ch = byCode[code] || {};
              const addr = (ch.container_addr || []) as string[];
              const ok = ch.container_status === "available" && addr.length > 0;
              return (
                <tr key={code}>
                  <td className="mono" style={{ width: 90 }}>{code}</td>
                  <td><span className="chip">{it?.status || "-"}</span></td>
                  <td>
                    <span className={`chip ${ok ? "chip-ok" : "chip-warn"}`}>
                      {ch.container_status || "-"}
                    </span>
                  </td>
                  <td className="mono muted" style={{ fontSize: 12 }}>{addr.join(", ") || "—"}</td>
                  <td className="muted" style={{ fontSize: 12 }}>{ok ? "OK" : "待就绪"}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
    </Card>
  );
}
