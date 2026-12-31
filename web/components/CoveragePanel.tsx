"use client";

import { useEffect, useState } from "react";
import { api } from "@/lib/api";
import { Card, Icon } from "@/components/ui";

const DIM_ORDER = ["params", "identity", "method", "encoding", "inject", "file", "business"];
const HEAT_DIMS = ["baseline", "params", "identity", "method", "encoding", "inject", "file", "business"];
const DIM_LABEL: Record<string, string> = {
  baseline: "基线", params: "参数", identity: "身份", method: "方法",
  encoding: "编码", inject: "注入", file: "文件", business: "业务",
};
const SEM_LABEL: Record<string, string> = {
  identity: "身份工具", business: "业务工具", inject: "注入/SSRF", source: "源码",
  contract: "合约", agent: "Agent 目标", android: "Android", verify: "验证",
};

/** 任务覆盖视图：端点覆盖 × 维度 × 语义工具 + 可执行缺口。 */
export default function CoveragePanel({ id }: { id: string }) {
  const [cov, setCov] = useState<any>(null);
  useEffect(() => {
    const load = () => api.taskProjection(id).then((p: any) => setCov(p?.coverage || {})).catch(() => {});
    load();
    let timer: number | undefined;
    const on = () => {
      if (timer) return;
      timer = window.setTimeout(() => { timer = undefined; load(); }, 400);
    };
    window.addEventListener("qsight:task-activity", on);
    return () => {
      window.removeEventListener("qsight:task-activity", on);
      if (timer) window.clearTimeout(timer);
    };
  }, [id]);

  if (!cov) return <div className="skeleton" style={{ height: 180 }} />;
  const dims = cov.dims || {};
  const tested = Math.max(1, Number(cov.tested || 0));
  const semantic = cov.semantic || {};
  const missing = cov.missing || [];
  const ready = cov.ready !== false;
  const matrix = cov.matrix || {};
  const heatRows = Object.entries(matrix)
    .sort(([, a], [, b]) => Number((a as any).identity) - Number((b as any).identity))
    .slice(0, 80);

  return (
    <div className="stack">
      <Card title="覆盖概览" extra={<span className="chip"><Icon name="graph" size={13} /> 通用覆盖门禁</span>}>
        <div className="cov-stats">
          {[
            ["已知入口", cov.known ?? 0, "server"],
            ["已测入口", cov.tested ?? 0, "target"],
            ["端点覆盖", `${Math.round(Number(cov.coverage || 0) * 100)}%`, "check"],
            ["维度覆盖", `${Math.round(Number(cov.dim_coverage || 0) * 100)}%`, "activity"],
            ["重复率", `${Number(cov.repeat_ratio || 0).toFixed(1)}×`, "refresh"],
          ].map(([k, v, icon]) => (
            <div key={String(k)} className="cov-stat">
              <span className="cov-k"><Icon name={String(icon)} size={13} /> {k}</span>
              <b>{v as any}</b>
            </div>
          ))}
        </div>
        <div className={`cov-gate ${ready ? "ok" : "warn"}`}>
          <div className="cov-gate-title">
            <Icon name={ready ? "check" : "bolt"} size={14} />
            {ready ? "覆盖门禁已满足" : `覆盖门禁未满足：${missing.map((x: string) => SEM_LABEL[x] || x).join("、")}`}
          </div>
          <div className="muted" style={{ fontSize: 12 }}>
            workflow：{cov.workflow || "—"} · 重复请求 / 已知入口
          </div>
        </div>
      </Card>

      <Card title="端点 × 维度热力矩阵"
            extra={<span className="muted" style={{ fontSize: 12 }}>
              {cov.matrix_total ?? heatRows.length} 个已测入口 · 显示前 {heatRows.length} 行
            </span>}>
        {heatRows.length === 0 ? (
          <div className="muted" style={{ fontSize: 12 }}>暂无逐端点矩阵（尚未产生 exchanges）</div>
        ) : (
          <div className="cov-heat-wrap">
            <table className="cov-heat">
              <thead>
                <tr>
                  <th>端点</th>
                  {HEAT_DIMS.map((d) => <th key={d} title={DIM_LABEL[d]}>{DIM_LABEL[d]}</th>)}
                </tr>
              </thead>
              <tbody>
                {heatRows.map(([path, row]) => (
                  <tr key={path}>
                    <td className="cov-heat-path mono" title={path}>{path}</td>
                    {HEAT_DIMS.map((d) => {
                      const on = Boolean((row as any)[d]);
                      return (
                        <td key={d}>
                          <span className={`cov-cell ${on ? "on" : "off"}`}
                                title={`${path} · ${DIM_LABEL[d]}：${on ? "已覆盖" : "未覆盖"}`} />
                        </td>
                      );
                    })}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <div className="cov-heat-legend muted">
          <span><i className="cov-cell on" /> 已测该维度</span>
          <span><i className="cov-cell off" /> 未测</span>
          <span>identity 未覆盖的端点排在最前，便于补身份对照</span>
        </div>
      </Card>

      <div className="grid-2">
        <Card title="HTTP 维度" extra={<span className="muted" style={{ fontSize: 12 }}>按已测入口统计</span>}>
          <div className="cov-dims">
            {DIM_ORDER.map((d) => {
              const n = Number(dims[d] || 0);
              const pct = Math.min(100, Math.round((n / tested) * 100));
              return (
                <div key={d} className="cov-dim">
                  <span>{DIM_LABEL[d]}{d === "identity" && n === 0 ? " · 未测" : ""}</span>
                  <div className="cov-bar"><i style={{ width: `${pct}%` }} /></div>
                  <b className="mono">{n}</b>
                </div>
              );
            })}
          </div>
        </Card>
        <Card title="语义工具覆盖" extra={<span className="muted" style={{ fontSize: 12 }}>实际 tool_runs 计数</span>}>
          <div className="cov-sem">
            {Object.entries(SEM_LABEL).map(([k, label]) => (
              <div key={k} className={`cov-sem-item ${Number(semantic[k] || 0) > 0 ? "used" : ""}`}>
                <span>{label}</span>
                <b className="mono">{semantic[k] ?? 0}</b>
              </div>
            ))}
          </div>
        </Card>
      </div>
    </div>
  );
}
