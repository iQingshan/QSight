"use client";
import { ReactNode, useCallback, useEffect, useState } from "react";
import { Card, Empty, Icon, Mark, relTime } from "@/components/ui";
import { useGlobalActivity } from "@/lib/useGlobalActivity";

/**
 * 通用数据页：列表 + 分页 + 统一抽屉（详情 / 新建 互斥）。
 *
 * 抽屉只有一个实例，用 mode 切换 —— 之前"新建"和"详情"各写一个抽屉，
 * 打开其中一个再点另一处就会两层叠在一起。
 */
export type Column<T> = {
  key: string;
  label: string;
  width?: number;
  render?: (row: T) => ReactNode;
};

export type DataPageProps<T> = {
  title: string;
  subtitle?: string;
  loader: () => Promise<T[]>;
  columns: Column<T>[];
  rowKey: (row: T) => string | number;
  detail?: (row: T | null) => ReactNode;
  /** 顶部「新建」按钮文案；不传则不显示 */
  createLabel?: string;
  /** 新建抽屉内容；close 由 DataPage 提供 */
  renderCreate?: (close: () => void) => ReactNode;
  actions?: ReactNode;
  emptyText?: string;
  intervalMs?: number;
  searchKeys?: (row: T) => string;
  pageSize?: number;
};

export default function DataPage<T>({
  title, subtitle, loader, columns, rowKey, detail,
  createLabel, renderCreate, actions,
  emptyText = "暂无数据", intervalMs = 0, searchKeys, pageSize,
}: DataPageProps<T>) {
  const [rows, setRows] = useState<T[]>([]);
  const [sel, setSel] = useState<T | null>(null);
  const [mode, setMode] = useState<"detail" | "create" | null>(null);
  const [q, setQ] = useState("");
  const [err, setErr] = useState("");
  const [loading, setLoading] = useState(true);
  const [page, setPage] = useState(1);

  const load = useCallback(() => {
    loader().then((r) => { setRows(r); setErr(""); }).catch((e) => setErr(String(e)))
      .finally(() => setLoading(false));
  }, [loader]);

  useEffect(() => { load(); }, [load]);
  useGlobalActivity(load, Math.max(1200, intervalMs || 1500), intervalMs > 0);

  const filtered = q && searchKeys
    ? rows.filter((r) => searchKeys(r).toLowerCase().includes(q.toLowerCase()))
    : rows;
  const PER = pageSize ?? 30;
  const pages = Math.max(1, Math.ceil(filtered.length / PER));
  const cur = Math.min(page, pages);
  const shown = filtered.slice((cur - 1) * PER, cur * PER);

  // Esc 关闭抽屉（外加 j/k 在列表里上下移动）
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") { setMode(null); setSel(null); return; }
      if (mode || !detail) return;
      if (e.key !== "j" && e.key !== "k") return;
      const idx = sel ? shown.findIndex((r) => rowKey(r) === rowKey(sel)) : -1;
      const next = e.key === "j" ? Math.min(shown.length - 1, idx + 1) : Math.max(0, idx - 1);
      if (shown[next]) { setSel(shown[next]); setMode("detail"); }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [mode, sel, shown, detail, rowKey]);

  const openDetail = (r: T) => { setSel(r); setMode("detail"); };
  const close = () => { setMode(null); setSel(null); };

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1 className="page-title">{title}</h1>
          {subtitle ? <div className="page-sub">{subtitle}</div> : null}
        </div>
        <div style={{ display: "flex", gap: 8, alignItems: "center", marginLeft: "auto" }}>
          {searchKeys ? (
            <input className="input" placeholder="搜索…" value={q}
                   onChange={(e) => { setQ(e.target.value); setPage(1); }} style={{ width: 200 }} />
          ) : null}
          {actions}
          {renderCreate ? (
            <button type="button" className="primary" onClick={() => setMode("create")}>
              <Icon name="plus" size={14} /> {createLabel || "新建"}
            </button>
          ) : null}
          <button type="button" className="btn ghost" onClick={load}>
            <Icon name="refresh" size={14} /> 刷新
          </button>
        </div>
      </div>

      {err ? <div className="banner err">{err}</div> : null}

      <Card title={`${title}（${filtered.length}）`}>
        {loading ? <div className="skeleton" style={{ height: 120 }} />
          : shown.length === 0 ? <Empty title={emptyText} />
          : (
            <table className="table">
              <thead>
                <tr>
                  {columns.map((c) => <th key={c.key} style={c.width ? { width: c.width } : undefined}>{c.label}</th>)}
                </tr>
              </thead>
              <tbody>
                {shown.map((r) => (
                  <tr key={rowKey(r)} onClick={() => detail && openDetail(r)}
                      style={{ cursor: detail ? "pointer" : "default" }}
                      className={mode === "detail" && sel && rowKey(sel) === rowKey(r) ? "row-active" : ""}>
                    {columns.map((c) => (
                      <td key={c.key} className="mono" style={{ fontSize: 12 }}>
                        {c.render ? c.render(r) : <Mark text={String((r as any)[c.key] ?? "-").slice(0, 200)} />}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          )}
      </Card>

      {filtered.length > PER ? (
        <div style={{ display: "flex", gap: 8, alignItems: "center", marginTop: 10 }}>
          <button type="button" className="btn ghost" disabled={cur <= 1}
                  onClick={() => setPage(cur - 1)}>上一页</button>
          <span className="muted" style={{ fontSize: 12 }}>第 {cur} / {pages} 页</span>
          <button type="button" className="btn ghost" disabled={cur >= pages}
                  onClick={() => setPage(cur + 1)}>下一页</button>
          <span className="muted" style={{ fontSize: 12 }}>每页 {PER} 条</span>
        </div>
      ) : null}

      {mode ? (
        <>
          <div className="drawer-mask" onClick={close} />
          <aside className="drawer" role="dialog" aria-modal="true">
            <div className="drawer-head">
              <div>
                <div className="drawer-title">
                  {mode === "create" ? (createLabel || "新建") : `${title}详情`}
                </div>
                <div className="drawer-sub">
                  {mode === "create" ? "填好后点底部按钮；留空的字段走默认值" : "按 Esc 或点右侧关闭"}
                </div>
              </div>
              <button type="button" className="ghost icon" onClick={close} title="关闭 (Esc)">
                <Icon name="x" size={16} />
              </button>
            </div>

            <div className="drawer-body">
              {mode === "create" && renderCreate
                ? <div key="create">{renderCreate(close)}</div>
                : mode === "detail" && detail && sel
                  ? <div key={String(rowKey(sel))}>{detail(sel)}</div>
                  : null}
            </div>

            <div className="drawer-foot">
              <button type="button" className="btn ghost" onClick={close}>关闭</button>
            </div>
          </aside>
        </>
      ) : null}
    </div>
  );
}

/** 常用列渲染：时间、状态、截断文本 */
export const col = {
  time: <T,>(key = "ts") => ({
    key, label: "时间", width: 92,
    render: (r: T) => <span className="muted">{relTime((r as any)[key])}</span>,
  }),
  text: <T,>(key: string, label: string, width?: number) => ({
    key, label, width,
    render: (r: T) => <span title={String((r as any)[key] ?? "")}
      style={{ display: "inline-block", maxWidth: width || 320, overflow: "hidden",
               textOverflow: "ellipsis", whiteSpace: "nowrap", verticalAlign: "bottom" }}>
      {String((r as any)[key] ?? "-")}</span>,
  }),
  chip: <T,>(key: string, label: string) => ({
    key, label, width: 96,
    render: (r: T) => <span className="chip">{String((r as any)[key] ?? "-")}</span>,
  }),
};
